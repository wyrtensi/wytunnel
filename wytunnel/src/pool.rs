//! Persistent multi-stream FakeTCP tunnel pool (`--pool-size N` / `--pool-mode`).
//!
//! Key guarantees:
//! - Staggered stream startup (`150..300 ms` jitter by default) to avoid SYN bursts.
//! - Deterministic sticky client hashing (`(client_ip, client_port) -> healthy stream`),
//!   preventing per-packet reordering inside WireGuard and other UDP tunnels.
//! - Instant 0 ms failover: when any stream drops or exhausts keepalive probes, pinned clients
//!   immediately re-hash onto the remaining healthy streams while a replacement stream reconnects
//!   asynchronously with a fresh ephemeral port and random ISN.
//! - Seamless scheduled tunnel rotation (`--pool-rotate-interval`): proactively establishes
//!   replacement stream `N+1`, marks the oldest stream as draining (migrating new client packets
//!   away immediately), sends `DRAIN_NOTICE`, keeps draining in-flight return packets for
//!   `--pool-rotate-drain` seconds (default 5 s), then closes the old stream with zero user pause.

use crate::fec::{self, Fec, FecConfig, HEADROOM};
use crate::keepalive::{KeepaliveConfig, KeepaliveTimer};
use crate::metrics::Metrics;
use crate::mux::{self, FrameKind, MUX_HEADER_LEN};
use crate::utils::{connect_udp_ephemeral, udp_recv_pktinfo};
use clap::{Arg, ArgAction, ArgMatches, value_parser};
use log::{debug, error, info, trace, warn};
use rand::Rng;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify, RwLock};
use tokio::time::{self, Instant};
use tokio_util::sync::CancellationToken;
use wytunnel_faketcp::packet::MAX_PACKET_LEN;
use wytunnel_faketcp::{Socket, Stack};

/// Client-side pool configuration.
#[derive(Clone, Debug)]
pub struct ClientPoolConfig {
    /// Target number of persistent FakeTCP streams (`0` = classic per-client mode).
    pub pool_size: usize,
    /// Interval between scheduled rotations of the oldest stream (`0` = disabled).
    pub rotate_interval: Duration,
    /// Drain window before closing a rotated-out stream.
    pub rotate_drain: Duration,
    /// Minimum/maximum random jitter between consecutive initial/recovery handshakes.
    pub stagger_min: Duration,
    pub stagger_max: Duration,
    /// Idle TTL for client UDP session entries.
    pub client_ttl: Duration,
    pub fec: Option<FecConfig>,
    pub keepalive: KeepaliveConfig,
    pub handshake_packet: Option<Vec<u8>>,
    pub filter_handshake: bool,
    pub merges: bool,
}

impl ClientPoolConfig {
    pub fn args() -> [Arg; 6] {
        [
            Arg::new("pool_size")
                .long("pool-size")
                .required(false)
                .value_name("N")
                .value_parser(value_parser!(u16).range(0..=64))
                .default_value("0")
                .help(
                    "Enable persistent pre-warmed multi-stream FakeTCP pool with N tunnels \
                     (0 = classic per-client mode; 10 recommended for bridged VPN nodes)",
                ),
            Arg::new("pool_rotate_interval")
                .long("pool-rotate-interval")
                .required(false)
                .value_name("SECS")
                .value_parser(value_parser!(u64))
                .default_value("2700")
                .help(
                    "Seconds between seamless background rotations of the oldest pool tunnel \
                     (0 disables scheduled rotation; default 2700s / 45m)",
                ),
            Arg::new("pool_rotate_drain")
                .long("pool-rotate-drain")
                .required(false)
                .value_name("SECS")
                .value_parser(value_parser!(u64).range(1..=60))
                .default_value("5")
                .help("Seconds to keep draining in-flight packets on a rotated-out pool tunnel"),
            Arg::new("pool_stagger_min_ms")
                .long("pool-stagger-min-ms")
                .required(false)
                .value_name("MS")
                .value_parser(value_parser!(u64).range(0..=5000))
                .default_value("150")
                .help("Minimum startup jitter in ms between pool tunnel handshakes"),
            Arg::new("pool_stagger_max_ms")
                .long("pool-stagger-max-ms")
                .required(false)
                .value_name("MS")
                .value_parser(value_parser!(u64).range(0..=10000))
                .default_value("300")
                .help("Maximum startup jitter in ms between pool tunnel handshakes"),
            Arg::new("pool_client_ttl")
                .long("pool-client-ttl")
                .required(false)
                .value_name("SECS")
                .value_parser(value_parser!(u64).range(15..=3600))
                .default_value("180")
                .help("Idle timeout in seconds for client UDP sessions mapped onto the pool"),
        ]
    }

    pub fn from_matches(
        matches: &ArgMatches,
        fec: Option<FecConfig>,
        keepalive: KeepaliveConfig,
        handshake_packet: Option<Vec<u8>>,
        filter_handshake: bool,
        merges: bool,
    ) -> Self {
        let min_ms = *matches
            .get_one::<u64>("pool_stagger_min_ms")
            .unwrap_or(&150);
        let max_ms = (*matches
            .get_one::<u64>("pool_stagger_max_ms")
            .unwrap_or(&300))
        .max(min_ms);
        Self {
            pool_size: usize::from(*matches.get_one::<u16>("pool_size").unwrap_or(&0)),
            rotate_interval: Duration::from_secs(
                *matches
                    .get_one::<u64>("pool_rotate_interval")
                    .unwrap_or(&2700),
            ),
            rotate_drain: Duration::from_secs(
                *matches.get_one::<u64>("pool_rotate_drain").unwrap_or(&5),
            ),
            stagger_min: Duration::from_millis(min_ms),
            stagger_max: Duration::from_millis(max_ms),
            client_ttl: Duration::from_secs(
                *matches.get_one::<u64>("pool_client_ttl").unwrap_or(&180),
            ),
            fec,
            keepalive,
            handshake_packet,
            filter_handshake,
            merges,
        }
    }
}

/// Server-side pool arguments.
pub fn server_args() -> [Arg; 2] {
    [
        Arg::new("pool_mode")
            .long("pool-mode")
            .required(false)
            .action(ArgAction::SetTrue)
            .help("Enable persistent multi-stream FakeTCP pool multiplexing mode"),
        Arg::new("pool_client_ttl")
            .long("pool-client-ttl")
            .required(false)
            .value_name("SECS")
            .value_parser(value_parser!(u64).range(15..=3600))
            .default_value("180")
            .help("Idle timeout in seconds for multiplexed client UDP sockets in --pool-mode"),
    ]
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn now_epoch_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_micros() as u64)
}

fn random_jitter_duration(min: Duration, max: Duration) -> Duration {
    if max <= min {
        return min;
    }
    let min_ms = min.as_millis() as u64;
    let max_ms = max.as_millis() as u64;
    let chosen = rand::rng().random_range(min_ms..=max_ms);
    Duration::from_millis(chosen)
}

/// Computes a jittered rotation sleep duration (`±15%`) so pools across multiple nodes do not
/// rotate in lockstep.
pub fn jittered_rotation_interval(base: Duration) -> Duration {
    if base.is_zero() {
        return Duration::ZERO;
    }
    let base_ms = base.as_millis() as u64;
    let delta = (base_ms * 15) / 100;
    let low = base_ms.saturating_sub(delta).max(1000);
    let high = base_ms.saturating_add(delta).max(low);
    Duration::from_millis(rand::rng().random_range(low..=high))
}

struct PoolStream {
    id: u64,
    sock: Arc<Socket>,
    fec: Option<Arc<Fec>>,
    created_at: Instant,
    draining: AtomicBool,
    cancel: CancellationToken,
    incoming_notify: Arc<Notify>,
}

impl PoolStream {
    fn is_selectable(&self) -> bool {
        !self.draining.load(Ordering::Acquire) && !self.cancel.is_cancelled()
    }

    async fn send_mux_frame(&self, session_id: u32, kind: FrameKind, payload: &[u8]) -> bool {
        let mut buf = mux::encode_with_headroom(HEADROOM, session_id, kind, payload);
        fec::send_datagram(&self.sock, self.fec.as_deref(), &mut buf)
            .await
            .is_some()
    }
}

struct ClientRouteEntry {
    session_id: u32,
    pinned_stream_id: AtomicU64,
    last_seen_sec: AtomicU64,
}

struct ClientRegistry {
    next_session_id: AtomicU32,
    by_addr: HashMap<SocketAddr, Arc<ClientRouteEntry>>,
    by_id: HashMap<u32, SocketAddr>,
}

impl ClientRegistry {
    fn new() -> Self {
        Self {
            next_session_id: AtomicU32::new(1),
            by_addr: HashMap::new(),
            by_id: HashMap::new(),
        }
    }

    /// Lock-free hot-path lookup under a shared read lock: touches `last_seen_sec` and atomically
    /// fails over `pinned_stream_id` if the pinned stream dropped or started draining.
    fn lookup_fast(
        &self,
        client_addr: SocketAddr,
        healthy_stream_ids: &[u64],
        now_sec: u64,
    ) -> Option<(u32, u64)> {
        if healthy_stream_ids.is_empty() {
            return None;
        }
        let entry = self.by_addr.get(&client_addr)?;
        entry.last_seen_sec.store(now_sec, Ordering::Relaxed);
        let mut pinned = entry.pinned_stream_id.load(Ordering::Relaxed);
        if !healthy_stream_ids.contains(&pinned) {
            pinned = mux::select_sticky_stream(client_addr, healthy_stream_ids)?;
            entry.pinned_stream_id.store(pinned, Ordering::Relaxed);
        }
        Some((entry.session_id, pinned))
    }

    fn resolve_or_assign(
        &mut self,
        client_addr: SocketAddr,
        healthy_stream_ids: &[u64],
        now_sec: u64,
    ) -> Option<(u32, u64)> {
        if healthy_stream_ids.is_empty() {
            return None;
        }
        if let Some((sid, pinned)) = self.lookup_fast(client_addr, healthy_stream_ids, now_sec) {
            return Some((sid, pinned));
        }

        let mut session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        if session_id == 0 {
            session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        }
        let pinned_stream_id = mux::select_sticky_stream(client_addr, healthy_stream_ids)?;
        let entry = Arc::new(ClientRouteEntry {
            session_id,
            pinned_stream_id: AtomicU64::new(pinned_stream_id),
            last_seen_sec: AtomicU64::new(now_sec),
        });
        self.by_addr.insert(client_addr, entry);
        self.by_id.insert(session_id, client_addr);
        Some((session_id, pinned_stream_id))
    }

    fn set_pinned_stream(&self, client_addr: SocketAddr, stream_id: u64) {
        if let Some(entry) = self.by_addr.get(&client_addr) {
            entry.pinned_stream_id.store(stream_id, Ordering::Relaxed);
        }
    }

    fn lookup_addr(&self, session_id: u32) -> Option<SocketAddr> {
        self.by_id.get(&session_id).copied()
    }

    fn reap_idle(&mut self, now_sec: u64, ttl_sec: u64) -> usize {
        let mut expired = Vec::new();
        for (&addr, entry) in &self.by_addr {
            if now_sec.saturating_sub(entry.last_seen_sec.load(Ordering::Relaxed)) > ttl_sec {
                expired.push((addr, entry.session_id));
            }
        }
        for (addr, sid) in &expired {
            self.by_addr.remove(addr);
            self.by_id.remove(sid);
        }
        expired.len()
    }

    fn len(&self) -> usize {
        self.by_addr.len()
    }
}

struct PoolState {
    next_stream_id: AtomicU64,
    streams: RwLock<HashMap<u64, Arc<PoolStream>>>,
    /// Sorted list of currently healthy, non-draining stream IDs for sticky hashing (Arc for 0-alloc reads).
    healthy_ids: RwLock<Arc<Vec<u64>>>,
    clients: RwLock<ClientRegistry>,
    metrics: Arc<Metrics>,
    replenish_notify: Notify,
}

impl PoolState {
    fn new(metrics: Arc<Metrics>) -> Arc<Self> {
        Arc::new(Self {
            next_stream_id: AtomicU64::new(1),
            streams: RwLock::new(HashMap::new()),
            healthy_ids: RwLock::new(Arc::new(Vec::new())),
            clients: RwLock::new(ClientRegistry::new()),
            metrics,
            replenish_notify: Notify::new(),
        })
    }

    async fn recompute_healthy_ids(&self) -> (usize, usize) {
        let streams = self.streams.read().await;
        let mut healthy = Vec::new();
        let mut draining = 0usize;
        for (&id, s) in streams.iter() {
            if s.is_selectable() {
                healthy.push(id);
            } else if s.draining.load(Ordering::Acquire) && !s.cancel.is_cancelled() {
                draining += 1;
            }
        }
        healthy.sort_unstable();
        let healthy_len = healthy.len();
        *self.healthy_ids.write().await = Arc::new(healthy);
        self.metrics.set_stream_counts(healthy_len, draining);
        (healthy_len, draining)
    }

    async fn insert_stream(&self, stream: Arc<PoolStream>) {
        self.streams.write().await.insert(stream.id, stream);
        self.recompute_healthy_ids().await;
    }

    async fn remove_stream(&self, stream_id: u64, count_failover: bool) {
        let removed = self.streams.write().await.remove(&stream_id);
        if let Some(stream) = removed {
            let was_draining = stream.draining.load(Ordering::Acquire);
            stream.cancel.cancel();
            self.recompute_healthy_ids().await;
            if count_failover && !was_draining {
                self.metrics.inc_failovers();
            }
            self.replenish_notify.notify_one();
        }
    }

    async fn oldest_healthy_stream(&self) -> Option<Arc<PoolStream>> {
        let streams = self.streams.read().await;
        streams
            .values()
            .filter(|s| s.is_selectable())
            .min_by_key(|s| s.created_at)
            .cloned()
    }

    async fn get_stream(&self, stream_id: u64) -> Option<Arc<PoolStream>> {
        self.streams.read().await.get(&stream_id).cloned()
    }
}

/// Runs the persistent multi-stream FakeTCP pool on the client (bridge) side.
pub async fn run_client_pool(
    stack: Stack,
    udp_sock: Arc<UdpSocket>,
    remote_addr: SocketAddr,
    cfg: ClientPoolConfig,
    metrics: Arc<Metrics>,
    shutdown: CancellationToken,
) -> io::Result<()> {
    let stack = Arc::new(Mutex::new(stack));
    let state = PoolState::new(metrics.clone());
    let cfg = Arc::new(cfg);

    info!(
        "Starting WyTunnel persistent pool: target_streams={}, rotate_interval={:?}, drain={:?}, stagger={:?}..{:?}",
        cfg.pool_size, cfg.rotate_interval, cfg.rotate_drain, cfg.stagger_min, cfg.stagger_max
    );

    // 1. Pool maintainer (staggered startup + instant async recovery when any stream drops).
    {
        let stack = stack.clone();
        let state = state.clone();
        let udp_sock = udp_sock.clone();
        let cfg = cfg.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut backoff = Duration::from_millis(200);
            loop {
                if shutdown.is_cancelled() {
                    return;
                }
                let current_healthy = state.healthy_ids.read().await.len();
                if current_healthy < cfg.pool_size {
                    let jitter = random_jitter_duration(cfg.stagger_min, cfg.stagger_max);
                    if !jitter.is_zero() {
                        tokio::select! {
                            _ = time::sleep(jitter) => {}
                            _ = shutdown.cancelled() => return,
                        }
                    }
                    match connect_pool_stream(&stack, remote_addr, &cfg, &state, &udp_sock).await {
                        Some(stream_id) => {
                            info!(
                                "Pool stream #{stream_id} established ({}/{})",
                                state.healthy_ids.read().await.len(),
                                cfg.pool_size
                            );
                            backoff = Duration::from_millis(200);
                            continue;
                        }
                        None => {
                            warn!(
                                "Failed to open pool stream to {remote_addr}, retrying in {:?}",
                                backoff
                            );
                            tokio::select! {
                                _ = time::sleep(backoff) => {}
                                _ = shutdown.cancelled() => return,
                            }
                            backoff = (backoff * 2).min(Duration::from_secs(5));
                            continue;
                        }
                    }
                }

                tokio::select! {
                    _ = state.replenish_notify.notified() => {}
                    _ = time::sleep(Duration::from_secs(5)) => {}
                    _ = shutdown.cancelled() => return,
                }
            }
        });
    }

    // 2. Seamless background tunnel rotator (proactive N+1 -> drain oldest -> close).
    if !cfg.rotate_interval.is_zero() {
        let stack = stack.clone();
        let state = state.clone();
        let udp_sock = udp_sock.clone();
        let cfg = cfg.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            loop {
                let wait = jittered_rotation_interval(cfg.rotate_interval);
                tokio::select! {
                    _ = time::sleep(wait) => {}
                    _ = shutdown.cancelled() => return,
                }
                let Some(oldest) = state.oldest_healthy_stream().await else {
                    continue;
                };
                info!(
                    "Scheduled pool rotation: opening replacement for oldest stream #{}",
                    oldest.id
                );
                // Open replacement stream (N+1) BEFORE draining the oldest stream.
                let Some(new_id) =
                    connect_pool_stream(&stack, remote_addr, &cfg, &state, &udp_sock).await
                else {
                    warn!("Scheduled pool rotation skipped: unable to open replacement stream");
                    continue;
                };

                // Mark oldest stream draining so sticky routing immediately stops choosing it.
                oldest.draining.store(true, Ordering::Release);
                state.recompute_healthy_ids().await;
                let _ = oldest.send_mux_frame(0, FrameKind::DrainNotice, &[]).await;
                info!(
                    "Pool rotation: replacement #{new_id} live, draining stream #{} for {:?}",
                    oldest.id, cfg.rotate_drain
                );

                // Drain in-flight packets on oldest stream before teardown.
                tokio::select! {
                    _ = time::sleep(cfg.rotate_drain) => {}
                    _ = oldest.cancel.cancelled() => {}
                    _ = shutdown.cancelled() => return,
                }

                state.remove_stream(oldest.id, false).await;
                state.metrics.inc_rotations();
                info!(
                    "Pool rotation complete: closed stream #{}, active={}/{}",
                    oldest.id,
                    state.healthy_ids.read().await.len(),
                    cfg.pool_size
                );
            }
        });
    }

    // 3. Idle client session reaper.
    {
        let state = state.clone();
        let ttl_secs = cfg.client_ttl.as_secs();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut ticker = time::interval(Duration::from_secs(30));
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let now = now_epoch_secs();
                        let mut clients = state.clients.write().await;
                        let reaped = clients.reap_idle(now, ttl_secs);
                        let active = clients.len();
                        drop(clients);
                        state.metrics.set_active_sessions(active);
                        if reaped > 0 {
                            debug!("Reaped {reaped} idle client pool sessions (active={active})");
                        }
                    }
                    _ = shutdown.cancelled() => return,
                }
            }
        });
    }

    // 4. Main client UDP ingress loop: read datagram -> sticky stream -> mux DATA frame.
    let mut buf = [0u8; HEADROOM + MUX_HEADER_LEN + MAX_PACKET_LEN];
    loop {
        let (size, client_addr, _local_dst) = tokio::select! {
            res = udp_recv_pktinfo(&udp_sock, &mut buf[HEADROOM + MUX_HEADER_LEN..]) => res?,
            _ = shutdown.cancelled() => {
                info!("Shutting down client pool");
                return Ok(());
            }
        };

        let healthy = state.healthy_ids.read().await.clone();
        if healthy.is_empty() {
            trace!("Dropping client UDP datagram from {client_addr}: no healthy pool streams yet");
            continue;
        }

        let now_sec = now_epoch_secs();
        let fast = state
            .clients
            .read()
            .await
            .lookup_fast(client_addr, &healthy, now_sec);
        let resolved = match fast {
            Some(pair) => Some(pair),
            None => {
                let mut clients = state.clients.write().await;
                let res = clients.resolve_or_assign(client_addr, &healthy, now_sec);
                state.metrics.set_active_sessions(clients.len());
                res
            }
        };
        let Some((session_id, mut stream_id)) = resolved else {
            continue;
        };

        mux::write_header(&mut buf[HEADROOM..], session_id, FrameKind::Data);
        let frame_slice = &mut buf[..HEADROOM + MUX_HEADER_LEN + size];

        let mut sent = false;
        if let Some(stream) = state.get_stream(stream_id).await
            && stream.is_selectable()
        {
            sent = fec::send_datagram(&stream.sock, stream.fec.as_deref(), frame_slice)
                .await
                .is_some();
            if !sent {
                warn!("Pool stream #{stream_id} send failed; failing over client {client_addr}");
                state.remove_stream(stream_id, true).await;
            }
        }

        // Immediate 0 ms failover retry onto another healthy stream if the pinned one just died.
        if !sent {
            let fallback_healthy = state.healthy_ids.read().await.clone();
            if let Some(alt_id) = mux::select_sticky_stream(client_addr, &fallback_healthy)
                && let Some(alt_stream) = state.get_stream(alt_id).await
            {
                stream_id = alt_id;
                state
                    .clients
                    .read()
                    .await
                    .set_pinned_stream(client_addr, stream_id);
                mux::write_header(&mut buf[HEADROOM..], session_id, FrameKind::Data);
                sent = fec::send_datagram(
                    &alt_stream.sock,
                    alt_stream.fec.as_deref(),
                    &mut buf[..HEADROOM + MUX_HEADER_LEN + size],
                )
                .await
                .is_some();
            }
        }

        if sent {
            state.metrics.add_tx_packets(1);
        }
    }
}

async fn connect_pool_stream(
    stack: &Arc<Mutex<Stack>>,
    remote_addr: SocketAddr,
    cfg: &Arc<ClientPoolConfig>,
    state: &Arc<PoolState>,
    udp_sock: &Arc<UdpSocket>,
) -> Option<u64> {
    let sock = {
        let mut s = stack.lock().await;
        s.connect_merging(remote_addr, cfg.merges).await?
    };

    if let Some(ref p) = cfg.handshake_packet {
        if sock.send(p).await.is_none() {
            error!("Failed to send handshake packet on new pool stream");
            return None;
        }
        debug!("Sent handshake packet on new pool stream: {sock}");
    }

    let id = state.next_stream_id.fetch_add(1, Ordering::Relaxed);
    let fec = cfg
        .fec
        .map(|c| Arc::new(Fec::new(c, format!("pool#{id} {sock}"))));
    let stream = Arc::new(PoolStream {
        id,
        sock: Arc::new(sock),
        fec: fec.clone(),
        created_at: Instant::now(),
        draining: AtomicBool::new(false),
        cancel: CancellationToken::new(),
        incoming_notify: Arc::new(Notify::new()),
    });

    state.insert_stream(stream.clone()).await;

    // Spawn FEC flusher if enabled.
    if let Some(ref fec_arc) = fec {
        let s = stream.clone();
        let f = fec_arc.clone();
        let st = state.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = f.run_flusher(&s.sock) => {
                    st.remove_stream(s.id, true).await;
                }
                _ = s.cancel.cancelled() => {}
            }
        });
    }

    // Spawn RX task for this pool stream.
    {
        let s = stream.clone();
        let st = state.clone();
        let udp = udp_sock.clone();
        let filter_hs = cfg.filter_handshake;
        let expected_hs = cfg.handshake_packet.clone();
        tokio::spawn(async move {
            pool_client_rx_loop(s, st, udp, filter_hs, expected_hs).await;
        });
    }

    // Spawn keepalive + RTT ping watchdog for this pool stream.
    {
        let s = stream.clone();
        let st = state.clone();
        let ka_cfg = cfg.keepalive;
        tokio::spawn(async move {
            pool_client_keepalive_loop(s, st, ka_cfg).await;
        });
    }

    Some(id)
}

async fn pool_client_rx_loop(
    stream: Arc<PoolStream>,
    state: Arc<PoolState>,
    udp_sock: Arc<UdpSocket>,
    mut filter_handshake: bool,
    expected_handshake: Option<Vec<u8>>,
) {
    let mut recovered = Vec::new();
    let mut prev_fec_recovered = 0u64;
    let mut prev_fec_lost_groups = 0u64;

    loop {
        let datagrams = tokio::select! {
            res = stream.sock.recv_batch() => match res {
                Some(d) => d,
                None => {
                    info!("Pool stream #{} closed by peer", stream.id);
                    state.remove_stream(stream.id, true).await;
                    return;
                }
            },
            _ = stream.cancel.cancelled() => return,
        };

        stream.incoming_notify.notify_one();
        if datagrams.payload().is_empty() {
            continue;
        }

        let skip_first = if filter_handshake {
            let first_matches = match expected_handshake.as_deref() {
                Some(exp) => datagrams.iter().next() == Some(exp),
                None => true,
            };
            filter_handshake = false;
            if first_matches {
                debug!(
                    "Filtered server handshake packet on pool stream #{}",
                    stream.id
                );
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

        let mut decoded_frames: Vec<Vec<u8>> = Vec::new();
        match stream.fec {
            None => {
                for raw in datagrams.iter().skip(skip_first) {
                    handle_client_mux_frame(raw, &state, &udp_sock).await;
                }
            }
            Some(ref fec) => {
                for raw in datagrams.iter().skip(skip_first) {
                    fec::decode(fec, raw, &mut recovered, |d| {
                        decoded_frames.push(d.to_vec())
                    });
                }
                for frame in &decoded_frames {
                    handle_client_mux_frame(frame, &state, &udp_sock).await;
                }
                let snap = fec.stats_snapshot();
                let d_rec = snap.recovered.saturating_sub(prev_fec_recovered);
                let d_lost = snap.lost_groups.saturating_sub(prev_fec_lost_groups);
                if d_rec > 0 {
                    state.metrics.add_fec_recovered(d_rec);
                }
                if d_lost > 0 {
                    state.metrics.add_fec_lost_groups(d_lost);
                }
                prev_fec_recovered = snap.recovered;
                prev_fec_lost_groups = snap.lost_groups;
            }
        }
    }
}

async fn handle_client_mux_frame(frame: &[u8], state: &Arc<PoolState>, udp_sock: &Arc<UdpSocket>) {
    let Some(mux_frame) = mux::decode(frame) else {
        trace!("Ignoring malformed mux frame ({} bytes)", frame.len());
        return;
    };
    match mux_frame.kind {
        FrameKind::Data => {
            let target = state.clients.read().await.lookup_addr(mux_frame.session_id);
            if let Some(addr) = target {
                if let Err(e) = udp_sock.send_to(mux_frame.payload, addr).await {
                    debug!("Unable to send return UDP datagram to {addr}: {e}");
                } else {
                    state.metrics.add_rx_packets(1);
                }
            }
        }
        FrameKind::Pong => {
            if let Some(sent_us) = mux::decode_timestamp_us(mux_frame.payload) {
                let rtt_us = now_epoch_us().saturating_sub(sent_us);
                if rtt_us > 0 && rtt_us < 30_000_000 {
                    state.metrics.record_rtt_us(rtt_us);
                }
            }
        }
        FrameKind::Ping | FrameKind::DrainNotice => {}
    }
}

async fn pool_client_keepalive_loop(
    stream: Arc<PoolStream>,
    state: Arc<PoolState>,
    ka_cfg: KeepaliveConfig,
) {
    // Always run periodic RTT/liveness pings in pool mode (default every keepalive_time or 20s).
    let base_time = ka_cfg.time.unwrap_or(Duration::from_secs(20));
    let mut timer = KeepaliveTimer::new(Instant::now(), base_time, ka_cfg.interval, ka_cfg.retries);

    // Send an immediate warm-up PING right after connection to populate poolRttMs quickly.
    let mut ping_buf = mux::encode_ping(HEADROOM, now_epoch_us());
    let _ = fec::send_datagram(&stream.sock, stream.fec.as_deref(), &mut ping_buf).await;

    loop {
        let deadline = timer.next_deadline();
        tokio::select! {
            _ = time::sleep_until(deadline) => {
                if timer.probes_exhausted() {
                    warn!("Pool stream #{} keepalive retries exhausted; failing over", stream.id);
                    state.metrics.inc_keepalive_resets();
                    state.remove_stream(stream.id, true).await;
                    return;
                }
                let mut ping = mux::encode_ping(HEADROOM, now_epoch_us());
                let ok = fec::send_datagram(&stream.sock, stream.fec.as_deref(), &mut ping)
                    .await
                    .is_some();
                if !ok {
                    warn!("Pool stream #{} failed to send keepalive ping; failing over", stream.id);
                    state.metrics.inc_keepalive_resets();
                    state.remove_stream(stream.id, true).await;
                    return;
                }
                timer.probe_sent();
            }
            _ = stream.incoming_notify.notified() => {
                timer.on_incoming(Instant::now());
            }
            _ = stream.cancel.cancelled() => return,
        }
    }
}

// ============================================================================
// Server-side pool mode (`wytunnel_server --pool-mode`)
// ============================================================================

struct ServerStreamHandle {
    id: u64,
    sock: Arc<Socket>,
    fec: Option<Arc<Fec>>,
    draining: AtomicBool,
    cancel: CancellationToken,
}

impl ServerStreamHandle {
    fn is_selectable(&self) -> bool {
        !self.draining.load(Ordering::Acquire) && !self.cancel.is_cancelled()
    }
}

struct ServerPoolState {
    streams: RwLock<HashMap<u64, Arc<ServerStreamHandle>>>,
    healthy_ids: RwLock<Arc<Vec<u64>>>,
    metrics: Arc<Metrics>,
}

impl ServerPoolState {
    fn new(metrics: Arc<Metrics>) -> Arc<Self> {
        Arc::new(Self {
            streams: RwLock::new(HashMap::new()),
            healthy_ids: RwLock::new(Arc::new(Vec::new())),
            metrics,
        })
    }

    async fn recompute_healthy_ids(&self) {
        let streams = self.streams.read().await;
        let mut healthy = Vec::new();
        let mut draining = 0usize;
        for (&id, s) in streams.iter() {
            if s.is_selectable() {
                healthy.push(id);
            } else if s.draining.load(Ordering::Acquire) && !s.cancel.is_cancelled() {
                draining += 1;
            }
        }
        healthy.sort_unstable();
        let healthy_len = healthy.len();
        *self.healthy_ids.write().await = Arc::new(healthy);
        self.metrics.set_stream_counts(healthy_len, draining);
    }

    async fn insert_stream(&self, handle: Arc<ServerStreamHandle>) {
        self.streams.write().await.insert(handle.id, handle);
        self.recompute_healthy_ids().await;
    }

    async fn mark_draining(&self, stream_id: u64) {
        if let Some(handle) = self.streams.read().await.get(&stream_id) {
            handle.draining.store(true, Ordering::Release);
        }
        self.recompute_healthy_ids().await;
    }

    async fn remove_stream(&self, stream_id: u64) {
        if let Some(handle) = self.streams.write().await.remove(&stream_id) {
            handle.cancel.cancel();
        }
        self.recompute_healthy_ids().await;
    }

    async fn select_fallback_stream(&self, session_id: u32) -> Option<Arc<ServerStreamHandle>> {
        let healthy = self.healthy_ids.read().await.clone();
        let alt_id = mux::select_sticky_stream_by_id(session_id, &healthy)?;
        let stream = self.streams.read().await.get(&alt_id).cloned()?;
        if stream.is_selectable() {
            Some(stream)
        } else {
            None
        }
    }
}

struct ServerPeer {
    udp_sock: Arc<UdpSocket>,
    active_stream: Arc<RwLock<Arc<ServerStreamHandle>>>,
    last_seen_sec: Arc<AtomicU64>,
    cancel: CancellationToken,
}

/// Runs `wytunnel_server` in persistent multi-stream pool multiplexing mode.
#[allow(clippy::too_many_arguments)]
pub async fn run_server_pool(
    mut stack: Stack,
    remote_addr: SocketAddr,
    fec_config: Option<FecConfig>,
    handshake_packet: Option<Vec<u8>>,
    filter_handshake: bool,
    fwmark: Option<u32>,
    client_ttl: Duration,
    metrics: Arc<Metrics>,
    shutdown: CancellationToken,
) -> io::Result<()> {
    let peers: Arc<RwLock<HashMap<u32, Arc<ServerPeer>>>> = Arc::new(RwLock::new(HashMap::new()));
    let next_stream_id = Arc::new(AtomicU64::new(1));
    let server_state = ServerPoolState::new(metrics.clone());

    info!(
        "Starting WyTunnel server in --pool-mode (target={}, client_ttl={:?})",
        remote_addr, client_ttl
    );

    // Idle peer reaper.
    {
        let peers = peers.clone();
        let metrics = metrics.clone();
        let ttl_secs = client_ttl.as_secs();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut ticker = time::interval(Duration::from_secs(30));
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let now = now_epoch_secs();
                        let mut guard = peers.write().await;
                        let mut to_remove = Vec::new();
                        for (&sid, peer) in guard.iter() {
                            if now.saturating_sub(peer.last_seen_sec.load(Ordering::Relaxed)) > ttl_secs {
                                to_remove.push(sid);
                            }
                        }
                        for sid in &to_remove {
                            if let Some(peer) = guard.remove(sid) {
                                peer.cancel.cancel();
                            }
                        }
                        metrics.set_active_sessions(guard.len());
                    }
                    _ = shutdown.cancelled() => return,
                }
            }
        });
    }

    loop {
        let sock = tokio::select! {
            s = stack.accept() => s,
            _ = shutdown.cancelled() => {
                info!("Shutting down server pool");
                return Ok(());
            }
        };

        let id = next_stream_id.fetch_add(1, Ordering::Relaxed);
        info!("Accepted pool stream #{id}: {sock}");

        if let Some(ref p) = handshake_packet {
            if sock.send(p).await.is_none() {
                error!("Failed to send server handshake packet on pool stream #{id}");
                continue;
            }
            debug!("Sent server handshake packet on pool stream #{id}");
        }

        let fec = fec_config.map(|c| Arc::new(Fec::new(c, format!("srv-pool#{id} {sock}"))));
        let handle = Arc::new(ServerStreamHandle {
            id,
            sock: Arc::new(sock),
            fec: fec.clone(),
            draining: AtomicBool::new(false),
            cancel: CancellationToken::new(),
        });

        server_state.insert_stream(handle.clone()).await;

        if let Some(ref fec_arc) = fec {
            let h = handle.clone();
            let f = fec_arc.clone();
            let ss = server_state.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = f.run_flusher(&h.sock) => ss.remove_stream(h.id).await,
                    _ = h.cancel.cancelled() => {}
                }
            });
        }

        let peers = peers.clone();
        let ss = server_state.clone();
        let expected_hs = handshake_packet.clone();
        let shutdown_child = shutdown.clone();
        tokio::spawn(async move {
            server_pool_stream_rx(
                handle.clone(),
                ss.clone(),
                peers,
                remote_addr,
                fwmark,
                filter_handshake,
                expected_hs,
                shutdown_child,
            )
            .await;
            ss.remove_stream(handle.id).await;
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn server_pool_stream_rx(
    stream: Arc<ServerStreamHandle>,
    server_state: Arc<ServerPoolState>,
    peers: Arc<RwLock<HashMap<u32, Arc<ServerPeer>>>>,
    remote_addr: SocketAddr,
    fwmark: Option<u32>,
    mut filter_handshake: bool,
    expected_handshake: Option<Vec<u8>>,
    shutdown: CancellationToken,
) {
    let mut recovered = Vec::new();
    let mut prev_fec_recovered = 0u64;
    let mut prev_fec_lost_groups = 0u64;

    loop {
        let datagrams = tokio::select! {
            res = stream.sock.recv_batch() => match res {
                Some(d) => d,
                None => {
                    info!("Pool stream #{} closed", stream.id);
                    stream.cancel.cancel();
                    return;
                }
            },
            _ = stream.cancel.cancelled() => return,
            _ = shutdown.cancelled() => return,
        };

        if datagrams.payload().is_empty() {
            continue;
        }

        let skip_first = if filter_handshake {
            let first_matches = match expected_handshake.as_deref() {
                Some(exp) => datagrams.iter().next() == Some(exp),
                None => true,
            };
            filter_handshake = false;
            if first_matches {
                debug!(
                    "Filtered client handshake packet on pool stream #{}",
                    stream.id
                );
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

        let mut decoded_frames: Vec<Vec<u8>> = Vec::new();
        match stream.fec {
            None => {
                for raw in datagrams.iter().skip(skip_first) {
                    handle_server_mux_frame(
                        raw,
                        &stream,
                        &server_state,
                        &peers,
                        remote_addr,
                        fwmark,
                    )
                    .await;
                }
            }
            Some(ref fec) => {
                for raw in datagrams.iter().skip(skip_first) {
                    fec::decode(fec, raw, &mut recovered, |d| {
                        decoded_frames.push(d.to_vec())
                    });
                }
                for frame in &decoded_frames {
                    handle_server_mux_frame(
                        frame,
                        &stream,
                        &server_state,
                        &peers,
                        remote_addr,
                        fwmark,
                    )
                    .await;
                }
                let snap = fec.stats_snapshot();
                let d_rec = snap.recovered.saturating_sub(prev_fec_recovered);
                let d_lost = snap.lost_groups.saturating_sub(prev_fec_lost_groups);
                if d_rec > 0 {
                    server_state.metrics.add_fec_recovered(d_rec);
                }
                if d_lost > 0 {
                    server_state.metrics.add_fec_lost_groups(d_lost);
                }
                prev_fec_recovered = snap.recovered;
                prev_fec_lost_groups = snap.lost_groups;
            }
        }
    }
}

async fn handle_server_mux_frame(
    frame: &[u8],
    stream: &Arc<ServerStreamHandle>,
    server_state: &Arc<ServerPoolState>,
    peers: &Arc<RwLock<HashMap<u32, Arc<ServerPeer>>>>,
    remote_addr: SocketAddr,
    fwmark: Option<u32>,
) {
    let Some(mux_frame) = mux::decode(frame) else {
        trace!(
            "Server ignoring malformed mux frame ({} bytes)",
            frame.len()
        );
        return;
    };
    match mux_frame.kind {
        FrameKind::Ping => {
            if let Some(ts) = mux::decode_timestamp_us(mux_frame.payload) {
                let mut pong = mux::encode_pong(HEADROOM, ts);
                let _ = fec::send_datagram(&stream.sock, stream.fec.as_deref(), &mut pong).await;
            }
        }
        FrameKind::DrainNotice => {
            info!(
                "Pool stream #{} entered drain notice from client; migrating downlink",
                stream.id
            );
            server_state.mark_draining(stream.id).await;
        }
        FrameKind::Pong => {}
        FrameKind::Data => {
            let sid = mux_frame.session_id;
            let now_sec = now_epoch_secs();
            let peer = {
                let guard = peers.read().await;
                guard.get(&sid).cloned()
            };
            let peer = match peer {
                Some(p) => {
                    p.last_seen_sec.store(now_sec, Ordering::Relaxed);
                    // Only switch return path onto streams that are healthy and non-draining.
                    if stream.is_selectable() {
                        let current_id = p.active_stream.read().await.id;
                        if current_id != stream.id {
                            *p.active_stream.write().await = stream.clone();
                            debug!(
                                "Server migrated return path for client session {sid}: stream #{current_id} -> #{}",
                                stream.id
                            );
                        }
                    }
                    p
                }
                None => {
                    let (udp_sock, local_udp) =
                        match connect_udp_ephemeral(remote_addr, fwmark).await {
                            Ok(res) => res,
                            Err(e) => {
                                error!(
                                    "Unable to allocate ephemeral UDP socket for session {sid}: {e}"
                                );
                                return;
                            }
                        };
                    debug!(
                        "Allocated ephemeral UDP socket {local_udp} -> {remote_addr} for pool session {sid}"
                    );
                    let udp_sock = Arc::new(udp_sock);
                    let initial_stream = if stream.is_selectable() {
                        stream.clone()
                    } else {
                        server_state
                            .select_fallback_stream(sid)
                            .await
                            .unwrap_or_else(|| stream.clone())
                    };
                    let active_stream = Arc::new(RwLock::new(initial_stream));
                    let last_seen_sec = Arc::new(AtomicU64::new(now_sec));
                    let cancel = CancellationToken::new();
                    let new_peer = Arc::new(ServerPeer {
                        udp_sock: udp_sock.clone(),
                        active_stream: active_stream.clone(),
                        last_seen_sec: last_seen_sec.clone(),
                        cancel: cancel.clone(),
                    });

                    let mut guard = peers.write().await;
                    let inserted = guard.entry(sid).or_insert_with(|| new_peer.clone()).clone();
                    let total_peers = guard.len();
                    drop(guard);
                    server_state.metrics.set_active_sessions(total_peers);

                    if Arc::ptr_eq(&inserted, &new_peer) {
                        let ss = server_state.clone();
                        tokio::spawn(async move {
                            server_peer_return_loop(
                                sid,
                                udp_sock,
                                ss,
                                active_stream,
                                last_seen_sec,
                                cancel,
                            )
                            .await;
                        });
                    }
                    inserted
                }
            };

            if let Err(e) = peer.udp_sock.send(mux_frame.payload).await {
                debug!("Unable to forward UDP datagram for session {sid}: {e}");
            } else {
                server_state.metrics.add_rx_packets(1);
            }
        }
    }
}

async fn server_peer_return_loop(
    session_id: u32,
    udp_sock: Arc<UdpSocket>,
    server_state: Arc<ServerPoolState>,
    active_stream: Arc<RwLock<Arc<ServerStreamHandle>>>,
    last_seen_sec: Arc<AtomicU64>,
    cancel: CancellationToken,
) {
    let mut buf = [0u8; HEADROOM + MUX_HEADER_LEN + MAX_PACKET_LEN];
    loop {
        let size = tokio::select! {
            res = udp_sock.recv(&mut buf[HEADROOM + MUX_HEADER_LEN..]) => match res {
                Ok(n) => n,
                Err(e) => {
                    debug!("UDP recv error for pool session {session_id}: {e}");
                    continue;
                }
            },
            _ = cancel.cancelled() => return,
        };

        last_seen_sec.store(now_epoch_secs(), Ordering::Relaxed);
        mux::write_header(&mut buf[HEADROOM..], session_id, FrameKind::Data);

        let mut stream = active_stream.read().await.clone();
        let mut sent = false;
        if stream.is_selectable() {
            sent = fec::send_datagram(
                &stream.sock,
                stream.fec.as_deref(),
                &mut buf[..HEADROOM + MUX_HEADER_LEN + size],
            )
            .await
            .is_some();
            if !sent {
                server_state.remove_stream(stream.id).await;
            }
        }

        // Seamless 0 ms server-side failover onto another healthy stream if the current one
        // is draining or closed before the next client uplink arrives.
        if !sent && let Some(alt) = server_state.select_fallback_stream(session_id).await {
            let prev_id = stream.id;
            stream = alt;
            *active_stream.write().await = stream.clone();
            debug!(
                "Server downlink failover for session {session_id}: stream #{prev_id} -> #{}",
                stream.id
            );
            sent = fec::send_datagram(
                &stream.sock,
                stream.fec.as_deref(),
                &mut buf[..HEADROOM + MUX_HEADER_LEN + size],
            )
            .await
            .is_some();
        }

        if sent {
            server_state.metrics.add_tx_packets(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_registry_sticky_failover_and_reaping() {
        let mut reg = ClientRegistry::new();
        let c1: SocketAddr = "198.51.100.1:40001".parse().unwrap();
        let c2: SocketAddr = "198.51.100.2:40002".parse().unwrap();

        let (sid1, s1) = reg.resolve_or_assign(c1, &[1, 2, 3, 4], 100).unwrap();
        let (sid1_again, s1_again) = reg.resolve_or_assign(c1, &[1, 2, 3, 4], 105).unwrap();
        assert_eq!(sid1, sid1_again);
        assert_eq!(s1, s1_again);
        assert_eq!(reg.lookup_addr(sid1), Some(c1));

        // Remove pinned stream -> 0ms failover to remaining healthy stream while keeping same session_id!
        let remaining: Vec<u64> = [1u64, 2, 3, 4].into_iter().filter(|&x| x != s1).collect();
        let (sid1_fo, s1_fo) = reg.resolve_or_assign(c1, &remaining, 110).unwrap();
        assert_eq!(sid1_fo, sid1);
        assert_ne!(s1_fo, s1);
        assert!(remaining.contains(&s1_fo));

        let (_sid2, _) = reg.resolve_or_assign(c2, &remaining, 250).unwrap();
        assert_eq!(reg.len(), 2);

        // Reap idle after 180s: c1 (last_seen=110) expires at 300, c2 (last_seen=250) survives.
        // Lock-free read lookup hits the same pinned stream and fails over via AtomicU64 without &mut.
        assert_eq!(reg.lookup_fast(c1, &remaining, 115), Some((sid1, s1_fo)));
        let remaining2: Vec<u64> = remaining.iter().copied().filter(|&x| x != s1_fo).collect();
        let (sid1_fo2, s1_fo2) = reg.lookup_fast(c1, &remaining2, 120).unwrap();
        assert_eq!(sid1_fo2, sid1);
        assert_ne!(s1_fo2, s1_fo);
        assert!(remaining2.contains(&s1_fo2));
        assert_eq!(reg.reap_idle(300, 180), 1);
        assert_eq!(reg.len(), 1);
        assert_eq!(reg.lookup_addr(sid1), None);
    }

    #[test]
    fn rotation_jitter_stays_within_bounds() {
        let base = Duration::from_secs(2700);
        for _ in 0..50 {
            let j = jittered_rotation_interval(base);
            assert!(j >= Duration::from_secs(2295));
            assert!(j <= Duration::from_secs(3105));
        }
        assert_eq!(jittered_rotation_interval(Duration::ZERO), Duration::ZERO);
    }
}
