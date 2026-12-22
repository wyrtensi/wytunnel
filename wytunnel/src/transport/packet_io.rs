//! Local packet ingress/egress abstraction (`PacketIo`) decoupled from wire transport coordination.
//!
//! Keeps UDP relay adapters (`ClientUdpIo`, `ServerUdpIo`) and an in-memory test adapter
//! (`MemoryPacketIo`) independent of outer wire framing (`mux`, `codec`, `raw`, `faketcp`),
//! preparing a clean seam for L3 TUN adapters without altering the wire format.

use crate::metrics::Metrics;
use crate::utils::{connect_udp_ephemeral_now, udp_recv_pktinfo, udp_send_pktinfo};
use log::{debug, warn};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time;
use tokio_util::sync::CancellationToken;

pub const SERVER_DOWNLINK_CHANNEL_CAP: usize = 4096;
const UDP_BUF_LEN: usize = 2048;

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// A single local packet tagged with its logical multiplexing session identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundPacket {
    pub session_id: u32,
    pub payload: Vec<u8>,
}

/// Decoupled local ingress/egress interface driven by the multi-transport coordinator.
pub trait PacketIo: Send {
    /// Waits for the next local packet to forward across the active wire transport.
    /// Returns `Ok(None)` when the local side has closed cleanly.
    fn recv_outbound(&mut self) -> impl Future<Output = io::Result<Option<OutboundPacket>>> + Send;

    /// Delivers a decoded inbound packet for `session_id` to the local side.
    /// Returns `true` when the packet was accepted/forwarded locally.
    fn deliver_inbound(
        &mut self,
        session_id: u32,
        payload: Vec<u8>,
        now_sec: u64,
    ) -> impl Future<Output = bool> + Send;

    /// Periodic maintenance hook (TTL reaping, interval diagnostics, session gauges).
    fn on_reap_tick(&mut self, now_sec: u64);

    /// Graceful teardown of local state and any background reader tasks.
    fn shutdown(&mut self);
}

struct ClientUdpTable {
    next_id: u32,
    by_addr: HashMap<SocketAddr, (u32, IpAddr, u64)>,
    by_id: HashMap<u32, (SocketAddr, IpAddr, u64)>,
}

impl ClientUdpTable {
    fn new() -> Self {
        Self {
            next_id: 1,
            by_addr: HashMap::new(),
            by_id: HashMap::new(),
        }
    }

    fn get_or_insert(&mut self, addr: SocketAddr, local_dst: IpAddr, now_sec: u64) -> u32 {
        if let Some(entry) = self.by_addr.get_mut(&addr) {
            entry.1 = local_dst;
            entry.2 = now_sec;
            let id = entry.0;
            if let Some(rev) = self.by_id.get_mut(&id) {
                rev.1 = local_dst;
                rev.2 = now_sec;
            }
            return id;
        }
        let mut id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        while id == 0 || self.by_id.contains_key(&id) {
            id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1).max(1);
        }
        self.by_addr.insert(addr, (id, local_dst, now_sec));
        self.by_id.insert(id, (addr, local_dst, now_sec));
        id
    }

    fn lookup_id(&mut self, id: u32, now_sec: u64) -> Option<(SocketAddr, IpAddr)> {
        let entry = self.by_id.get_mut(&id)?;
        entry.2 = now_sec;
        let (addr, local_dst) = (entry.0, entry.1);
        if let Some(fwd) = self.by_addr.get_mut(&addr) {
            fwd.2 = now_sec;
        }
        Some((addr, local_dst))
    }

    fn reap(&mut self, now_sec: u64, ttl_secs: u64) -> usize {
        let before = self.by_id.len();
        self.by_id.retain(|_, (addr, _, last)| {
            let keep = now_sec.saturating_sub(*last) < ttl_secs;
            if !keep {
                self.by_addr.remove(addr);
            }
            keep
        });
        before - self.by_id.len()
    }

    fn len(&self) -> usize {
        self.by_id.len()
    }
}

/// Client-side UDP relay adapter mapping `(client_addr, local_dst)` to sticky `session_id`s.
pub struct ClientUdpIo {
    udp_sock: Arc<UdpSocket>,
    sessions: ClientUdpTable,
    udp_buf: [u8; UDP_BUF_LEN],
    client_ttl: Duration,
    metrics: Arc<Metrics>,
}

impl ClientUdpIo {
    pub fn new(udp_sock: Arc<UdpSocket>, client_ttl: Duration, metrics: Arc<Metrics>) -> Self {
        Self {
            udp_sock,
            sessions: ClientUdpTable::new(),
            udp_buf: [0u8; UDP_BUF_LEN],
            client_ttl,
            metrics,
        }
    }
}

impl PacketIo for ClientUdpIo {
    async fn recv_outbound(&mut self) -> io::Result<Option<OutboundPacket>> {
        loop {
            match udp_recv_pktinfo(&self.udp_sock, &mut self.udp_buf).await {
                Ok((size, client_addr, local_dst)) => {
                    let now_sec = now_epoch_secs();
                    let session_id = self.sessions.get_or_insert(client_addr, local_dst, now_sec);
                    self.metrics.set_active_sessions(self.sessions.len());
                    return Ok(Some(OutboundPacket {
                        session_id,
                        payload: self.udp_buf[..size].to_vec(),
                    }));
                }
                Err(e) => {
                    warn!("Client coordinator UDP recv error: {e}");
                }
            }
        }
    }

    async fn deliver_inbound(&mut self, session_id: u32, payload: Vec<u8>, now_sec: u64) -> bool {
        let Some((addr, local_dst)) = self.sessions.lookup_id(session_id, now_sec) else {
            return false;
        };
        udp_send_pktinfo(&self.udp_sock, &payload, addr, Some(local_dst))
            .await
            .is_ok()
    }

    fn on_reap_tick(&mut self, now_sec: u64) {
        let reaped = self.sessions.reap(now_sec, self.client_ttl.as_secs());
        if reaped > 0 {
            self.metrics.set_active_sessions(self.sessions.len());
        }
    }

    fn shutdown(&mut self) {}
}

/// Parses optional `WYTUNNEL_RAW_MAX_PEERS` peer cap.
/// Only counts peers; socket queue memory is budgeted separately by the OS.
pub(crate) fn raw_peer_budget(
    value: Option<&str>,
) -> io::Result<Option<Arc<tokio::sync::Semaphore>>> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let limit = raw
        .parse::<usize>()
        .ok()
        .filter(|&v| v > 0 && v <= tokio::sync::Semaphore::MAX_PERMITS)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "WYTUNNEL_RAW_MAX_PEERS must be a positive semaphore capacity",
            )
        })?;
    Ok(Some(Arc::new(tokio::sync::Semaphore::new(limit))))
}

struct ServerRawPeer {
    _slot: Option<tokio::sync::OwnedSemaphorePermit>,
    sock: Arc<UdpSocket>,
    last_seen_sec: AtomicU64,
    cancel: CancellationToken,
}

/// Connected UDP socket reader that tolerates transient `ConnectionRefused` ICMP errors
/// with short bounded backoff (`1 -> 2 -> 4 ms`). Outer `select!` handles cancellation.
pub(crate) async fn recv_backend(
    sock: &UdpSocket,
    buf: &mut [u8],
    metrics: &Metrics,
) -> io::Result<usize> {
    let mut delay_ms = 1u64;
    loop {
        match sock.recv(buf).await {
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                metrics.inc_backend_refused_reads();
                time::sleep(Duration::from_millis(delay_ms)).await;
                delay_ms = (delay_ms * 2).min(4);
            }
            other => return other,
        }
    }
}

pub(crate) fn try_send_downlink(
    dl_tx: &mpsc::Sender<OutboundPacket>,
    pkt: OutboundPacket,
    metrics: &Metrics,
) -> bool {
    match dl_tx.try_send(pkt) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(_)) => {
            metrics.inc_downlink_queue_drops_full();
            true
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            metrics.inc_downlink_queue_drops_closed();
            false
        }
    }
}

/// Server-side UDP backend relay adapter managing per-session ephemeral connected UDP sockets.
pub struct ServerUdpIo {
    remote_addr: SocketAddr,
    udp_fwmark: Option<u32>,
    client_ttl: Duration,
    budget: Option<Arc<tokio::sync::Semaphore>>,
    peers: HashMap<u32, Arc<ServerRawPeer>>,
    downlink_tx: mpsc::Sender<OutboundPacket>,
    downlink_rx: mpsc::Receiver<OutboundPacket>,
    metrics: Arc<Metrics>,
    shutdown: CancellationToken,
    prev_health: (u64, u64, u64, u64, u64, u64, u64, u64, u64, u64),
}

impl ServerUdpIo {
    pub fn new(
        remote_addr: SocketAddr,
        udp_fwmark: Option<u32>,
        client_ttl: Duration,
        metrics: Arc<Metrics>,
        shutdown: CancellationToken,
    ) -> io::Result<Self> {
        let configured = std::env::var_os("WYTUNNEL_RAW_MAX_PEERS");
        let limit = configured.as_ref().map(|s| s.to_string_lossy());
        Self::with_peer_limit(
            remote_addr,
            udp_fwmark,
            client_ttl,
            limit.as_deref(),
            metrics,
            shutdown,
        )
    }

    pub fn with_peer_limit(
        remote_addr: SocketAddr,
        udp_fwmark: Option<u32>,
        client_ttl: Duration,
        max_peers: Option<&str>,
        metrics: Arc<Metrics>,
        shutdown: CancellationToken,
    ) -> io::Result<Self> {
        let budget = raw_peer_budget(max_peers)?;
        let (downlink_tx, downlink_rx) = mpsc::channel(SERVER_DOWNLINK_CHANNEL_CAP);
        let prev_health = metrics.raw_health_counters();
        Ok(Self {
            remote_addr,
            udp_fwmark,
            client_ttl,
            budget,
            peers: HashMap::new(),
            downlink_tx,
            downlink_rx,
            metrics,
            shutdown,
            prev_health,
        })
    }

    fn resolve_peer(&mut self, sid: u32, now_sec: u64) -> Option<Arc<UdpSocket>> {
        if self.shutdown.is_cancelled() {
            return None;
        }
        if let Some(peer) = self.peers.get(&sid).filter(|p| !p.cancel.is_cancelled()) {
            peer.last_seen_sec.store(now_sec, Ordering::Relaxed);
            return Some(peer.sock.clone());
        }
        // A stopped receiver must not be kept alive by new uplink packets.
        if self.peers.remove(&sid).is_some() {
            self.metrics.inc_backend_reader_restarts();
            self.metrics.set_active_sessions(self.peers.len());
        }
        let slot = match &self.budget {
            Some(sem) => match sem.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    self.metrics.inc_backend_sessions_denied();
                    return None;
                }
            },
            None => None,
        };
        let sock = match connect_udp_ephemeral_now(self.remote_addr, self.udp_fwmark) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                warn!("Server coordinator failed to open UDP socket for session {sid}: {e}");
                return None;
            }
        };
        let cancel = self.shutdown.child_token();
        let peer = Arc::new(ServerRawPeer {
            _slot: slot,
            sock: sock.clone(),
            last_seen_sec: AtomicU64::new(now_sec),
            cancel: cancel.clone(),
        });
        self.peers.insert(sid, peer.clone());
        let dl_tx = self.downlink_tx.clone();
        let peer_sock = sock.clone();
        let reader_metrics = self.metrics.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; UDP_BUF_LEN];
            loop {
                tokio::select! {
                    res = recv_backend(&peer_sock, &mut buf, &reader_metrics) => match res {
                        Ok(n) => {
                            peer.last_seen_sec.store(now_epoch_secs(), Ordering::Relaxed);
                            let pkt = OutboundPacket {
                                session_id: sid,
                                payload: buf[..n].to_vec(),
                            };
                            if !try_send_downlink(&dl_tx, pkt, &reader_metrics) {
                                cancel.cancel();
                                return;
                            }
                        }
                        Err(e) => {
                            cancel.cancel();
                            debug!("Server coordinator UDP session {sid} recv error: {e}");
                            return;
                        }
                    },
                    _ = cancel.cancelled() => return,
                }
            }
        });
        Some(sock)
    }
}

impl PacketIo for ServerUdpIo {
    async fn recv_outbound(&mut self) -> io::Result<Option<OutboundPacket>> {
        Ok(self.downlink_rx.recv().await)
    }

    async fn deliver_inbound(&mut self, session_id: u32, payload: Vec<u8>, now_sec: u64) -> bool {
        let Some(sock) = self.resolve_peer(session_id, now_sec) else {
            return false;
        };
        self.metrics.set_active_sessions(self.peers.len());
        if sock.send(&payload).await.is_ok() {
            true
        } else {
            self.metrics.inc_backend_send_errors();
            false
        }
    }

    fn on_reap_tick(&mut self, now_sec: u64) {
        let ttl = self.client_ttl.as_secs();
        let cur_health = self.metrics.raw_health_counters();
        let d_denied = cur_health.0.saturating_sub(self.prev_health.0);
        let d_refused = cur_health.1.saturating_sub(self.prev_health.1);
        let d_restarts = cur_health.2.saturating_sub(self.prev_health.2);
        let d_send_err = cur_health.3.saturating_sub(self.prev_health.3);
        let d_dl_full = cur_health.4.saturating_sub(self.prev_health.4);
        let d_dl_closed = cur_health.5.saturating_sub(self.prev_health.5);
        let d_raw_tx_err = cur_health.6.saturating_sub(self.prev_health.6);
        let d_raw_tx_enobufs = cur_health.7.saturating_sub(self.prev_health.7);
        let d_raw_tx_would_block = cur_health.8.saturating_sub(self.prev_health.8);
        let d_raw_tx_oversized = cur_health.9.saturating_sub(self.prev_health.9);
        self.prev_health = cur_health;
        if (d_denied
            | d_refused
            | d_restarts
            | d_send_err
            | d_dl_full
            | d_dl_closed
            | d_raw_tx_err
            | d_raw_tx_oversized)
            != 0
        {
            warn!(
                "Server raw interval: denied={d_denied} refused_reads={d_refused} reader_restarts={d_restarts} backend_send_errors={d_send_err} dl_full={d_dl_full} dl_closed={d_dl_closed} raw_tx_errors={d_raw_tx_err} raw_tx_enobufs={d_raw_tx_enobufs} raw_tx_would_block={d_raw_tx_would_block} raw_tx_oversized={d_raw_tx_oversized}"
            );
        }
        let before = self.peers.len();
        self.peers.retain(|_, peer| {
            let keep = !peer.cancel.is_cancelled()
                && now_sec.saturating_sub(peer.last_seen_sec.load(Ordering::Relaxed)) < ttl;
            if !keep {
                peer.cancel.cancel();
            }
            keep
        });
        if self.peers.len() != before {
            self.metrics.set_active_sessions(self.peers.len());
        }
    }

    fn shutdown(&mut self) {
        for (_, peer) in self.peers.drain() {
            peer.cancel.cancel();
        }
    }
}

/// Deterministic in-memory `PacketIo` adapter for unit and integration testing without sockets.
pub struct MemoryPacketIo {
    outbound_rx: mpsc::Receiver<OutboundPacket>,
    inbound_tx: mpsc::Sender<OutboundPacket>,
    reap_ticks: Arc<AtomicU64>,
    shutdown_called: Arc<AtomicBool>,
}

/// Test-harness side of a `MemoryPacketIo` pair.
pub struct MemoryPacketIoHandle {
    outbound_tx: mpsc::Sender<OutboundPacket>,
    inbound_rx: mpsc::Receiver<OutboundPacket>,
    reap_ticks: Arc<AtomicU64>,
    shutdown_called: Arc<AtomicBool>,
}

impl MemoryPacketIo {
    pub fn pair(capacity: usize) -> (Self, MemoryPacketIoHandle) {
        let cap = capacity.max(1);
        let (outbound_tx, outbound_rx) = mpsc::channel(cap);
        let (inbound_tx, inbound_rx) = mpsc::channel(cap);
        let reap_ticks = Arc::new(AtomicU64::new(0));
        let shutdown_called = Arc::new(AtomicBool::new(false));
        (
            Self {
                outbound_rx,
                inbound_tx,
                reap_ticks: reap_ticks.clone(),
                shutdown_called: shutdown_called.clone(),
            },
            MemoryPacketIoHandle {
                outbound_tx,
                inbound_rx,
                reap_ticks,
                shutdown_called,
            },
        )
    }
}

impl MemoryPacketIoHandle {
    pub async fn push_outbound(&self, session_id: u32, payload: Vec<u8>) -> io::Result<()> {
        self.outbound_tx
            .send(OutboundPacket {
                session_id,
                payload,
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "MemoryPacketIo closed"))
    }

    pub async fn recv_inbound(&mut self) -> Option<OutboundPacket> {
        self.inbound_rx.recv().await
    }

    pub fn reap_ticks(&self) -> u64 {
        self.reap_ticks.load(Ordering::Relaxed)
    }

    pub fn shutdown_called(&self) -> bool {
        self.shutdown_called.load(Ordering::Relaxed)
    }
}

impl PacketIo for MemoryPacketIo {
    async fn recv_outbound(&mut self) -> io::Result<Option<OutboundPacket>> {
        Ok(self.outbound_rx.recv().await)
    }

    async fn deliver_inbound(&mut self, session_id: u32, payload: Vec<u8>, _now_sec: u64) -> bool {
        self.inbound_tx
            .try_send(OutboundPacket {
                session_id,
                payload,
            })
            .is_ok()
    }

    fn on_reap_tick(&mut self, _now_sec: u64) {
        self.reap_ticks.fetch_add(1, Ordering::Relaxed);
    }

    fn shutdown(&mut self) {
        self.shutdown_called.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::new_udp_reuseport;

    #[tokio::test]
    async fn memory_packet_io_round_trip_and_lifecycle() {
        let (mut io, mut handle) = MemoryPacketIo::pair(4);
        handle.push_outbound(7, b"ping".to_vec()).await.unwrap();
        let out = io.recv_outbound().await.unwrap().unwrap();
        assert_eq!(out.session_id, 7);
        assert_eq!(out.payload, b"ping");

        assert!(io.deliver_inbound(7, b"pong".to_vec(), 100).await);
        let inc = handle.recv_inbound().await.unwrap();
        assert_eq!(inc.session_id, 7);
        assert_eq!(inc.payload, b"pong");

        io.on_reap_tick(130);
        assert_eq!(handle.reap_ticks(), 1);
        assert!(!handle.shutdown_called());
        io.shutdown();
        assert!(handle.shutdown_called());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn client_udp_io_maps_sessions_and_delivers_replies() {
        let listen = new_udp_reuseport("127.0.0.1:0".parse().unwrap()).unwrap();
        let listen_addr = listen.local_addr().unwrap();
        let metrics = Metrics::new("client", "raw", false, None, 1);
        let mut io = ClientUdpIo::new(Arc::new(listen), Duration::from_secs(60), metrics.clone());

        let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        app.send_to(b"hello-client-io", listen_addr).await.unwrap();

        let pkt = time::timeout(Duration::from_secs(2), io.recv_outbound())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_ne!(pkt.session_id, 0);
        assert_eq!(pkt.payload, b"hello-client-io");

        assert!(
            io.deliver_inbound(pkt.session_id, b"reply-ok".to_vec(), now_epoch_secs())
                .await
        );
        let mut buf = [0u8; 64];
        let (n, _) = time::timeout(Duration::from_secs(2), app.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"reply-ok");

        // Reaping far in the future clears the session table.
        io.on_reap_tick(now_epoch_secs() + 120);
        assert!(
            !io.deliver_inbound(pkt.session_id, b"stale".to_vec(), now_epoch_secs() + 120)
                .await
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn server_udp_io_enforces_peer_limit_and_recovers_after_backend_restart() {
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let metrics = Metrics::new("server", "raw", false, None, 1);
        let shutdown = CancellationToken::new();
        let mut io = ServerUdpIo::with_peer_limit(
            backend_addr,
            None,
            Duration::from_secs(60),
            Some("1"),
            metrics.clone(),
            shutdown.clone(),
        )
        .unwrap();

        // First session admitted and forwarded to backend.
        let now = now_epoch_secs();
        assert!(io.deliver_inbound(1, b"req1".to_vec(), now).await);
        // Second distinct session denied by peer limit = 1.
        assert!(!io.deliver_inbound(2, b"req2".to_vec(), now).await);
        assert_eq!(metrics.raw_health_counters().0, 1);

        let mut buf = [0u8; 64];
        let (n, peer_addr) = time::timeout(Duration::from_secs(2), backend.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"req1");
        backend.send_to(b"resp1", peer_addr).await.unwrap();
        let out = time::timeout(Duration::from_secs(2), io.recv_outbound())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(out.session_id, 1);
        assert_eq!(out.payload, b"resp1");

        // Close backend, trigger ECONNREFUSED on same sid, reopen backend on same port.
        drop(backend);
        let _ = io.deliver_inbound(1, b"during-gap".to_vec(), now + 1).await;
        time::sleep(Duration::from_millis(20)).await;
        let backend2 = UdpSocket::bind(backend_addr).await.unwrap();
        assert!(
            io.deliver_inbound(1, b"after-restart".to_vec(), now + 2)
                .await
        );
        let (n2, peer_addr2) = time::timeout(Duration::from_secs(2), backend2.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n2], b"after-restart");
        assert_eq!(peer_addr2, peer_addr);
        backend2.send_to(b"resp2", peer_addr2).await.unwrap();
        let out2 = time::timeout(Duration::from_secs(2), io.recv_outbound())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(out2.session_id, 1);
        assert_eq!(out2.payload, b"resp2");
        assert!(metrics.raw_health_counters().1 > 0);

        io.shutdown();
        shutdown.cancel();
    }
}
