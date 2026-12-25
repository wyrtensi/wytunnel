//! Forwards datagrams of a single FakeTCP connection between its UDP socket and FakeTCP socket,
//! with eBPF-aware incoming-packet-anchored keepalive (b1gbr0 × oexi), SIMD FEC, and optional
//! first-packet handshake filtering (sagan).

use crate::UDP_TTL;
use crate::fec::{self, Fec, HEADROOM};
use crate::handshake::HandshakeMatcher;
use crate::keepalive::{KeepaliveConfig, KeepaliveTimer};
use crate::metrics::Metrics;
use crate::offload;
use crate::udp;
use clap::{Arg, ArgAction, ArgMatches};
use log::{debug, error, info, trace, warn};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::time::{self, Instant};
use tokio_util::sync::CancellationToken;
use wytunnel_faketcp::Socket;

pub fn args() -> [Arg; 1] {
    [Arg::new("no_gso")
        .long("no-gso")
        .required(false)
        .help(
            "Have the kernel neither split nor merge packets for WyTunnel. By default, the Tun \
             interface and the UDP sockets pass packets in batches (GSO/GRO) if the kernel \
             supports it",
        )
        .action(ArgAction::SetTrue)]
}

/// Whether the kernel splits and merges packets, see [`args`].
pub fn gso(matches: &ArgMatches) -> bool {
    !matches.get_flag("no_gso")
}

/// Options controlling direct-mode forwarding behavior.
#[derive(Clone)]
pub struct ForwardOptions {
    pub gso: bool,
    pub keepalive: KeepaliveConfig,
    /// When `true`, drops the very first incoming payload matching `handshake_matcher` (or the
    /// first non-empty payload if `handshake_matcher` is `None`) before forwarding to UDP.
    pub filter_handshake: bool,
    pub handshake_matcher: Option<HandshakeMatcher>,
    pub metrics: Option<Arc<Metrics>>,
}

/// Outcome of awaiting the peer's optional post-handshake protocol framing packet before attaching eBPF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitialHandshakeStatus {
    /// Consumed the matching handshake packet (and flushed any coalesced data datagrams).
    Consumed,
    /// First packet was real data (mismatching `matcher`), flushed to `udp_sock` intact.
    PassThrough,
    /// No packet arrived before `timeout`; caller may keep `filter_handshake` for userspace fallback.
    TimedOut,
    /// Peer closed the connection before sending any packet.
    Closed,
}

/// Waits briefly for the peer's post-handshake first data packet BEFORE registering eBPF offload,
/// dropping the handshake packet cleanly and decoding/forwarding any coalesced trailing datagrams
/// to `udp_sock`.
pub async fn consume_initial_handshake(
    sock: &Socket,
    udp_sock: &UdpSocket,
    fec: Option<&Fec>,
    matcher: Option<&HandshakeMatcher>,
    timeout: std::time::Duration,
) -> InitialHandshakeStatus {
    let deadline = Instant::now() + timeout;
    let mut recovered = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return InitialHandshakeStatus::TimedOut;
        }
        let datagrams = match time::timeout(remaining, sock.recv_batch()).await {
            Ok(Some(d)) => d,
            Ok(None) => return InitialHandshakeStatus::Closed,
            Err(_) => return InitialHandshakeStatus::TimedOut,
        };
        if datagrams.payload().is_empty() {
            continue;
        }
        let first_matches = match matcher {
            Some(m) => datagrams.iter().next().is_some_and(|pkt| m.matches(pkt)),
            None => true,
        };
        let skip = usize::from(first_matches);
        let mut sender = udp::Sender::new(false);
        for d in datagrams.iter().skip(skip) {
            if let Some(fec) = fec {
                fec::decode(fec, d, &mut recovered, |decoded| sender.push(decoded));
            } else {
                sender.push(d);
            }
        }
        let _ = sender.flush(udp_sock).await;
        return if first_matches {
            debug!("Consumed pre-offload handshake packet on {sock}");
            InitialHandshakeStatus::Consumed
        } else {
            InitialHandshakeStatus::PassThrough
        };
    }
}

/// Forwards datagrams between `udp_sock` (connected to `udp_peer`) and `sock` until an error,
/// peer reset, keepalive exhaustion, or `UDP_TTL` inactivity.
#[allow(clippy::too_many_arguments)]
pub async fn forward(
    sock: Arc<Socket>,
    udp_sock: Arc<UdpSocket>,
    udp_peer: SocketAddr,
    fec: Option<Arc<Fec>>,
    offloaded: Option<Arc<offload::Connection>>,
    opts: ForwardOptions,
) {
    match (sock.peer_merges(), sock.merges()) {
        (true, true) => info!("Packets of {sock} pass in batches both ways"),
        (true, false) => info!("Packets sent on {sock} pass in batches"),
        (false, true) => info!("Packets received on {sock} pass in batches"),
        (false, false) => {}
    }

    if let Some(ref m) = opts.metrics {
        m.inc_active_sessions();
    }

    let quit = CancellationToken::new();
    let _quit = quit.clone().drop_guard();
    let active = Arc::new(AtomicBool::new(false));
    let incoming_notify = Arc::new(Notify::new());

    if let Some(ref fec) = fec {
        let sock = sock.clone();
        let fec = fec.clone();
        let quit = quit.clone();

        tokio::spawn(async move {
            tokio::select! {
                _ = fec.run_flusher(&sock) => quit.cancel(),
                _ = quit.cancelled() => {},
            }
        });
    }

    tokio::spawn(udp_to_tcp(
        sock.clone(),
        udp_sock.clone(),
        fec.clone(),
        active.clone(),
        opts.metrics.clone(),
        quit.clone(),
    ));
    tokio::spawn(tcp_to_udp(
        sock.clone(),
        udp_sock,
        udp_peer,
        fec.clone(),
        udp::Sender::new(opts.gso),
        active.clone(),
        incoming_notify.clone(),
        opts.filter_handshake,
        opts.handshake_matcher,
        opts.metrics.clone(),
        quit.clone(),
    ));

    let mut offloaded_tx = offloaded.as_ref().map_or(0, |c| c.tx_packets());
    let mut offloaded_rx = offloaded.as_ref().map_or(0, |c| c.rx_packets());
    let mut offloaded_last_rx_ns = offloaded.as_ref().map_or(0, |c| c.last_rx_ns());
    let mut fec_full = 0;
    let mut prev_fec_recovered = 0u64;
    let mut prev_fec_lost_groups = 0u64;

    let mut last_activity = Instant::now();
    let mut keepalive = opts.keepalive.time.map(|t| {
        KeepaliveTimer::new(
            Instant::now(),
            t,
            opts.keepalive.interval,
            opts.keepalive.retries,
        )
    });

    const EBPF_METRICS_SYNC_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

    loop {
        let now = Instant::now();
        let idle_deadline = last_activity + UDP_TTL;
        let mut next_deadline = match keepalive.as_ref() {
            Some(ka) => ka.next_deadline().min(idle_deadline),
            None => idle_deadline,
        };
        if offloaded.is_some() {
            next_deadline = next_deadline.min(now + EBPF_METRICS_SYNC_INTERVAL);
        }

        tokio::select! {
            _ = time::sleep_until(next_deadline) => {}
            _ = incoming_notify.notified() => {
                let now = Instant::now();
                if let Some(ka) = keepalive.as_mut() {
                    ka.on_incoming(now);
                }
                if active.swap(false, Ordering::Relaxed) {
                    last_activity = now;
                }
                continue;
            }
            _ = quit.cancelled() => break,
        }

        let now = Instant::now();

        // Sync eBPF offload packet counters + last_rx_ns into metrics and keepalive anchor.
        let (cur_tx, cur_rx, cur_rx_ns) = offloaded.as_ref().map_or((0, 0, 0), |c| {
            (c.tx_packets(), c.rx_packets(), c.last_rx_ns())
        });
        let delta_tx = cur_tx.wrapping_sub(offloaded_tx);
        let delta_rx = cur_rx.wrapping_sub(offloaded_rx);
        let bpf_rx_seen = delta_rx > 0 || (cur_rx_ns != 0 && cur_rx_ns != offloaded_last_rx_ns);
        offloaded_tx = cur_tx;
        offloaded_rx = cur_rx;
        offloaded_last_rx_ns = cur_rx_ns;

        if let Some(ref m) = opts.metrics {
            if delta_tx > 0 {
                m.add_tx_packets(delta_tx);
            }
            if delta_rx > 0 {
                m.add_rx_packets(delta_rx);
            }
            if let Some(ref fec) = fec {
                let snap = fec.stats_snapshot();
                let d_rec = snap.recovered.saturating_sub(prev_fec_recovered);
                let d_lost = snap.lost_groups.saturating_sub(prev_fec_lost_groups);
                if d_rec > 0 {
                    m.add_fec_recovered(d_rec);
                }
                if d_lost > 0 {
                    m.add_fec_lost_groups(d_lost);
                }
                prev_fec_recovered = snap.recovered;
                prev_fec_lost_groups = snap.lost_groups;
            }
        }

        if bpf_rx_seen {
            let mono_ns = monotonic_now_ns();
            let rx_at = if cur_rx_ns != 0 && mono_ns >= cur_rx_ns {
                now.checked_sub(std::time::Duration::from_nanos(mono_ns - cur_rx_ns))
                    .unwrap_or(now)
            } else {
                now
            };
            last_activity = last_activity.max(rx_at);
            if let Some(ka) = keepalive.as_mut() {
                ka.on_incoming(rx_at);
            }
        }
        if active.swap(false, Ordering::Relaxed) || delta_tx > 0 {
            last_activity = now;
        }

        let full = offloaded.as_ref().map_or(0, |c| c.fec_full());
        if full != fec_full {
            warn!(
                "eBPF left {} packets to WyTunnel as the FEC ring buffer was full",
                full.wrapping_sub(fec_full)
            );
            fec_full = full;
        }

        if let Some(ka) = keepalive.as_mut()
            && now >= ka.next_deadline()
        {
            if ka.probes_exhausted() {
                info!("Connection {sock} TCP keepalive retries exhausted, closing");
                if let Some(ref m) = opts.metrics {
                    m.inc_keepalive_resets();
                }
                break;
            }
            trace!(
                "Connection {sock} sending keepalive probe {}/{}",
                ka.probes_sent() + 1,
                opts.keepalive.retries
            );
            if sock.send_keepalive().await.is_none() {
                warn!("Connection {sock} failed to send keepalive probe, closing");
                if let Some(ref m) = opts.metrics {
                    m.inc_keepalive_resets();
                }
                break;
            }
            ka.probe_sent();
        }

        if now >= last_activity + UDP_TTL {
            info!(
                "Connection {sock} idle for {:?}, closing connection",
                UDP_TTL
            );
            break;
        }
    }

    if let Some(ref m) = opts.metrics {
        m.dec_active_sessions();
    }
}

fn monotonic_now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } == 0
        && ts.tv_sec >= 0
        && ts.tv_nsec >= 0
    {
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    } else {
        0
    }
}

fn mark_active(active: &AtomicBool) {
    if !active.load(Ordering::Relaxed) {
        active.store(true, Ordering::Relaxed);
    }
}

async fn udp_to_tcp(
    sock: Arc<Socket>,
    udp_sock: Arc<UdpSocket>,
    fec: Option<Arc<Fec>>,
    active: Arc<AtomicBool>,
    metrics: Option<Arc<Metrics>>,
    quit: CancellationToken,
) {
    let mut receiver = udp::Receiver::new(HEADROOM);

    loop {
        let mut bufs = tokio::select! {
            res = receiver.recv(&udp_sock) => match res {
                Ok(bufs) => bufs,
                Err(e) => {
                    debug!("Unable to receive from UDP socket of {sock}: {e}");
                    continue;
                }
            },
            _ = quit.cancelled() => return,
        };

        let count = bufs.len() as u64;
        if fec::send_datagrams(&sock, fec.as_deref(), &mut bufs)
            .await
            .is_none()
        {
            quit.cancel();
            return;
        }
        if let Some(ref m) = metrics {
            m.add_tx_packets(count);
        }
        mark_active(&active);
    }
}

#[allow(clippy::too_many_arguments)]
async fn tcp_to_udp(
    sock: Arc<Socket>,
    udp_sock: Arc<UdpSocket>,
    udp_peer: SocketAddr,
    fec: Option<Arc<Fec>>,
    mut sender: udp::Sender,
    active: Arc<AtomicBool>,
    incoming_notify: Arc<Notify>,
    mut filter_handshake: bool,
    handshake_matcher: Option<HandshakeMatcher>,
    metrics: Option<Arc<Metrics>>,
    quit: CancellationToken,
) {
    let mut recovered = Vec::new();

    loop {
        let datagrams = tokio::select! {
            res = sock.recv_batch() => match res {
                Some(datagrams) => datagrams,
                None => {
                    quit.cancel();
                    return;
                }
            },
            _ = quit.cancelled() => return,
        };

        // Any incoming fake-TCP packet (including pure keepalive ACK) refreshes liveness.
        incoming_notify.notify_one();

        if datagrams.payload().is_empty() {
            continue;
        }

        let skip_first = if filter_handshake {
            let first_matches = match handshake_matcher.as_ref() {
                Some(matcher) => datagrams
                    .iter()
                    .next()
                    .is_some_and(|pkt| matcher.matches(pkt)),
                None => true,
            };
            filter_handshake = false;
            if first_matches {
                debug!("Filtered initial handshake packet on {sock}");
                if datagrams.iter().count() <= 1 {
                    continue;
                }
                1
            } else {
                0
            }
        } else {
            0
        };

        let mut rx_count = 0u64;
        let res = match fec {
            None => {
                if skip_first == 0 {
                    rx_count = datagrams.iter().count() as u64;
                    sender
                        .send_segments(&udp_sock, datagrams.payload(), datagrams.segment_len())
                        .await
                } else {
                    for frame in datagrams.iter().skip(skip_first) {
                        rx_count += 1;
                        sender.push(frame);
                    }
                    sender.flush(&udp_sock).await
                }
            }
            Some(ref fec) => {
                for frame in datagrams.iter().skip(skip_first) {
                    rx_count += 1;
                    fec::decode(fec, frame, &mut recovered, |d| sender.push(d));
                }
                sender.flush(&udp_sock).await
            }
        };
        match res {
            Ok(()) => {}
            Err(e) if udp::is_refused(&e) => {
                debug!("Unable to send UDP packet to {udp_peer}: {e}");
                continue;
            }
            Err(e) => {
                error!("Unable to send UDP packet to {udp_peer}: {e}, closing connection");
                quit.cancel();
                return;
            }
        }
        if let Some(ref m) = metrics
            && rx_count > 0
        {
            m.add_rx_packets(rx_count);
        }
        mark_active(&active);
    }
}
