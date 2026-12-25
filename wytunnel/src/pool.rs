//! Persistent multi-stream FakeTCP tunnel pool (`--pool-size N` / `--pool-mode`).
//!
//! Key guarantees:
//! - Staggered stream startup (`150..300 ms` jitter by default) to avoid SYN bursts.
//! - Deterministic sticky client hashing (`(client_ip, client_port) -> healthy stream`),
//!   preventing per-packet reordering inside encapsulated UDP tunnels.
//! - Instant 0 ms failover: when any stream drops or exhausts keepalive probes, pinned clients
//!   immediately re-hash onto the remaining healthy streams while a replacement stream reconnects
//!   asynchronously with a fresh ephemeral port and random ISN.
//! - Seamless scheduled tunnel rotation (`--pool-rotate-interval`): proactively establishes
//!   replacement stream `N+1`, marks the oldest stream as draining (migrating new client packets
//!   away immediately), sends `DRAIN_NOTICE`, keeps draining in-flight return packets for
//!   `--pool-rotate-drain` seconds (default 5 s), then closes the old stream with zero user pause.

use crate::fec::{self, Fec, FecConfig, HEADROOM};
use crate::handshake::{HandshakeMatcher, HandshakeSpec, PeerRole};
use crate::keepalive::{KeepaliveConfig, KeepaliveTimer};
use crate::metrics::{ConnectMode, Metrics, StreamDirection};
use crate::mux::{self, FrameKind, MUX_HEADER_LEN};
use crate::utils::{connect_udp_ephemeral_now, udp_recv_pktinfo, udp_send_pktinfo};
use clap::{Arg, ArgAction, ArgMatches, value_parser};
use log::{debug, error, info, trace, warn};
use rand::Rng;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, MutexGuard, OnceLock, PoisonError, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, OwnedSemaphorePermit, RwLock, Semaphore, mpsc};
use tokio::time::{self, Instant};
use tokio_util::sync::CancellationToken;
use wytunnel_faketcp::packet::MAX_PACKET_LEN;
use wytunnel_faketcp::{Socket, Stack, StackDialer};

/// Default canary observation window in `auto` failback before migrating remaining streams.
pub const DEFAULT_CANARY_OBSERVE: Duration = Duration::from_secs(30);
/// Default timeout for receiving the first `PONG` on a newly opened/accepted client pool stream.
pub const DEFAULT_PONG_READY_TIMEOUT: Duration = Duration::from_secs(5);
/// Default timeout on server for receiving `POOL_HELLO` on a reverse-initiated stream.
pub const DEFAULT_SERVER_HELLO_WAIT_TIMEOUT: Duration = Duration::from_secs(10);

/// Computes the next exponential failback probe interval after a failed canary attempt,
/// capped at `max(base * 4, 600s)`.
pub fn next_failback_backoff(current: Duration, base: Duration) -> Duration {
    let cap = base.saturating_mul(4).max(Duration::from_secs(600));
    current.saturating_mul(2).min(cap)
}

/// Coordination handle allowing `transport::coordinator` to pause/resume a symmetric
/// FakeTCP pool during raw-transport failover and trigger single canary failback probes.
pub struct PoolControl {
    paused: AtomicBool,
    canary_budget: AtomicUsize,
    healthy_streams: AtomicUsize,
    wake: Notify,
    healthy_notify: Notify,
}

impl PoolControl {
    pub fn new(initially_paused: bool) -> Arc<Self> {
        Arc::new(Self {
            paused: AtomicBool::new(initially_paused),
            canary_budget: AtomicUsize::new(0),
            healthy_streams: AtomicUsize::new(0),
            wake: Notify::new(),
            healthy_notify: Notify::new(),
        })
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    pub fn set_paused(&self, paused: bool) {
        let prev = self.paused.swap(paused, Ordering::AcqRel);
        if prev != paused {
            self.wake.notify_waiters();
        }
    }

    pub fn trigger_canary(&self) {
        self.canary_budget.store(1, Ordering::Release);
        self.wake.notify_waiters();
    }

    pub fn take_canary(&self) -> bool {
        let mut cur = self.canary_budget.load(Ordering::Acquire);
        while cur > 0 {
            match self.canary_budget.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
        false
    }

    pub fn healthy_streams(&self) -> usize {
        self.healthy_streams.load(Ordering::Acquire)
    }

    pub fn set_healthy_streams(&self, count: usize) {
        self.healthy_streams.store(count, Ordering::Release);
        if count > 0 {
            self.healthy_notify.notify_waiters();
        }
    }

    pub fn notified_wake(&self) -> tokio::sync::futures::Notified<'_> {
        self.wake.notified()
    }

    pub fn notified_healthy(&self) -> tokio::sync::futures::Notified<'_> {
        self.healthy_notify.notified()
    }
}

/// Frame bridge connecting `transport::coordinator` to a symmetric FakeTCP pool leg.
pub struct PoolFrameBridge {
    pub control: Arc<PoolControl>,
    /// Outbound mux frames (without FEC headroom) sent by the coordinator over FakeTCP.
    pub tx_rx: mpsc::Receiver<Vec<u8>>,
    /// Inbound mux frames received from any healthy FakeTCP stream, forwarded to coordinator.
    pub rx_tx: mpsc::Sender<Vec<u8>>,
}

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
    pub handshake: HandshakeSpec,
    pub filter_handshake: bool,
    pub merges: bool,
    pub connect_mode: ConnectMode,
    pub auto_preferred: StreamDirection,
    pub auto_failover_delay: Duration,
    pub auto_failback: bool,
    pub auto_failback_probe: Duration,
    pub canary_observe: Duration,
    pub pong_ready_timeout: Duration,
}

impl ClientPoolConfig {
    pub fn args() -> [Arg; 12] {
        [
            Arg::new("pool_size")
                .long("pool-size")
                .required(false)
                .value_name("N")
                .value_parser(value_parser!(u16).range(0..=64))
                .default_value("0")
                .help(
                    "Enable persistent pre-warmed multi-stream FakeTCP pool with N tunnels \
                     (0 = classic per-client mode; 10 recommended for bridged overlay nodes; \
                     adds 6B mux header overhead so lower inner L3/UDP MTU by at least 6B \
                     or 16B with FEC)",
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
            Arg::new("connect_mode")
                .long("connect-mode")
                .required(false)
                .value_name("MODE")
                .value_parser(["forward", "reverse", "auto"])
                .default_value("forward")
                .help("FakeTCP connection initiation mode (forward | reverse | auto)"),
            Arg::new("auto_preferred")
                .long("auto-preferred")
                .required(false)
                .value_name("DIR")
                .value_parser(["forward", "reverse"])
                .default_value("forward")
                .help("Preferred FakeTCP initiation direction in auto mode (forward | reverse)"),
            Arg::new("auto_failover_delay")
                .long("auto-failover-delay")
                .required(false)
                .value_name("SECS")
                .value_parser(value_parser!(u64).range(5..=300))
                .default_value("15")
                .help("Seconds of degraded pool before the reserve direction refills in auto mode"),
            Arg::new("auto_failback")
                .long("auto-failback")
                .required(false)
                .action(ArgAction::SetTrue)
                .conflicts_with("no_auto_failback")
                .help("Enable smooth canary failback to the preferred direction in auto mode (default)"),
            Arg::new("no_auto_failback")
                .long("no-auto-failback")
                .required(false)
                .action(ArgAction::SetTrue)
                .help("Disable automatic failback to the preferred direction in auto mode"),
            Arg::new("auto_failback_probe")
                .long("auto-failback-probe")
                .required(false)
                .value_name("SECS")
                .value_parser(value_parser!(u64).range(30..=3600))
                .default_value("120")
                .help("Base interval in seconds between canary failback probes in auto mode"),
        ]
    }

    pub fn from_matches(
        matches: &ArgMatches,
        fec: Option<FecConfig>,
        keepalive: KeepaliveConfig,
        handshake: HandshakeSpec,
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
        let connect_mode = matches
            .get_one::<String>("connect_mode")
            .and_then(|s| ConnectMode::parse_str(s))
            .unwrap_or(ConnectMode::Forward);
        let auto_preferred = matches
            .get_one::<String>("auto_preferred")
            .and_then(|s| StreamDirection::parse_str(s))
            .unwrap_or(StreamDirection::Forward);
        let auto_failback = !matches.get_flag("no_auto_failback");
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
            handshake,
            filter_handshake,
            merges,
            connect_mode,
            auto_preferred,
            auto_failover_delay: Duration::from_secs(
                *matches.get_one::<u64>("auto_failover_delay").unwrap_or(&15),
            ),
            auto_failback,
            auto_failback_probe: Duration::from_secs(
                *matches
                    .get_one::<u64>("auto_failback_probe")
                    .unwrap_or(&120),
            ),
            canary_observe: DEFAULT_CANARY_OBSERVE,
            pong_ready_timeout: DEFAULT_PONG_READY_TIMEOUT,
        }
    }
}

/// Server-side pool configuration.
#[derive(Clone, Debug)]
pub struct ServerPoolConfig {
    pub connect_mode: ConnectMode,
    pub reverse_remote: Option<SocketAddr>,
    pub pool_size: usize,
    pub rotate_interval: Duration,
    pub rotate_drain: Duration,
    pub stagger_min: Duration,
    pub stagger_max: Duration,
    pub client_ttl: Duration,
    pub auto_preferred: StreamDirection,
    pub auto_failover_delay: Duration,
    pub auto_failback: bool,
    pub auto_failback_probe: Duration,
    pub canary_observe: Duration,
    pub hello_wait_timeout: Duration,
    pub fec: Option<FecConfig>,
    pub keepalive: KeepaliveConfig,
    pub handshake: HandshakeSpec,
    pub filter_handshake: bool,
    pub fwmark: Option<u32>,
    pub merges: bool,
}

impl ServerPoolConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn from_matches(
        matches: &ArgMatches,
        reverse_remote: Option<SocketAddr>,
        fec: Option<FecConfig>,
        keepalive: KeepaliveConfig,
        handshake: HandshakeSpec,
        filter_handshake: bool,
        fwmark: Option<u32>,
        merges: bool,
    ) -> Self {
        let min_ms = *matches
            .get_one::<u64>("pool_stagger_min_ms")
            .unwrap_or(&150);
        let max_ms = (*matches
            .get_one::<u64>("pool_stagger_max_ms")
            .unwrap_or(&300))
        .max(min_ms);
        let connect_mode = matches
            .get_one::<String>("connect_mode")
            .and_then(|s| ConnectMode::parse_str(s))
            .unwrap_or(ConnectMode::Forward);
        let auto_preferred = matches
            .get_one::<String>("auto_preferred")
            .and_then(|s| StreamDirection::parse_str(s))
            .unwrap_or(StreamDirection::Forward);
        let auto_failback = !matches.get_flag("no_auto_failback");
        Self {
            connect_mode,
            reverse_remote,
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
            auto_preferred,
            auto_failover_delay: Duration::from_secs(
                *matches.get_one::<u64>("auto_failover_delay").unwrap_or(&15),
            ),
            auto_failback,
            auto_failback_probe: Duration::from_secs(
                *matches
                    .get_one::<u64>("auto_failback_probe")
                    .unwrap_or(&120),
            ),
            canary_observe: DEFAULT_CANARY_OBSERVE,
            hello_wait_timeout: DEFAULT_SERVER_HELLO_WAIT_TIMEOUT,
            fec,
            keepalive,
            handshake,
            filter_handshake,
            fwmark,
            merges,
        }
    }
}

/// Server-side pool arguments.
pub fn server_args() -> [Arg; 13] {
    [
        Arg::new("pool_mode")
            .long("pool-mode")
            .required(false)
            .action(ArgAction::SetTrue)
            .help(
                "Enable persistent multi-stream FakeTCP pool multiplexing mode (adds 6B mux \
                 header overhead so lower inner L3/UDP MTU by at least 6B, or 16B with FEC)",
            ),
        Arg::new("pool_client_ttl")
            .long("pool-client-ttl")
            .required(false)
            .value_name("SECS")
            .value_parser(value_parser!(u64).range(15..=3600))
            .default_value("180")
            .help("Idle timeout in seconds for multiplexed client UDP sockets in --pool-mode"),
        Arg::new("connect_mode")
            .long("connect-mode")
            .required(false)
            .value_name("MODE")
            .value_parser(["forward", "reverse", "auto"])
            .default_value("forward")
            .help("FakeTCP connection initiation mode (forward | reverse | auto)"),
        Arg::new("pool_size")
            .long("pool-size")
            .required(false)
            .value_name("N")
            .value_parser(value_parser!(u16).range(0..=64))
            .default_value("0")
            .help("Target pool size for reverse/auto server-initiated streams (1..=64)"),
        Arg::new("pool_rotate_interval")
            .long("pool-rotate-interval")
            .required(false)
            .value_name("SECS")
            .value_parser(value_parser!(u64))
            .default_value("2700")
            .help("Seconds between scheduled rotations of reverse-initiated streams (0 = off)"),
        Arg::new("pool_rotate_drain")
            .long("pool-rotate-drain")
            .required(false)
            .value_name("SECS")
            .value_parser(value_parser!(u64).range(1..=60))
            .default_value("5")
            .help("Seconds to drain in-flight packets on rotated-out reverse streams"),
        Arg::new("pool_stagger_min_ms")
            .long("pool-stagger-min-ms")
            .required(false)
            .value_name("MS")
            .value_parser(value_parser!(u64).range(0..=5000))
            .default_value("150")
            .help("Minimum startup jitter in ms between reverse pool handshakes"),
        Arg::new("pool_stagger_max_ms")
            .long("pool-stagger-max-ms")
            .required(false)
            .value_name("MS")
            .value_parser(value_parser!(u64).range(0..=10000))
            .default_value("300")
            .help("Maximum startup jitter in ms between reverse pool handshakes"),
        Arg::new("auto_preferred")
            .long("auto-preferred")
            .required(false)
            .value_name("DIR")
            .value_parser(["forward", "reverse"])
            .default_value("forward")
            .help("Preferred FakeTCP initiation direction in auto mode (forward | reverse)"),
        Arg::new("auto_failover_delay")
            .long("auto-failover-delay")
            .required(false)
            .value_name("SECS")
            .value_parser(value_parser!(u64).range(5..=300))
            .default_value("15")
            .help("Seconds of degraded pool before the reserve direction refills in auto mode"),
        Arg::new("auto_failback")
            .long("auto-failback")
            .required(false)
            .action(ArgAction::SetTrue)
            .conflicts_with("no_auto_failback")
            .help(
                "Enable smooth canary failback to the preferred direction in auto mode (default)",
            ),
        Arg::new("no_auto_failback")
            .long("no-auto-failback")
            .required(false)
            .action(ArgAction::SetTrue)
            .help("Disable automatic failback to the preferred direction in auto mode"),
        Arg::new("auto_failback_probe")
            .long("auto-failback-probe")
            .required(false)
            .value_name("SECS")
            .value_parser(value_parser!(u64).range(30..=3600))
            .default_value("120")
            .help("Base interval in seconds between canary failback probes in auto mode"),
    ]
}

fn monotonic_start() -> Instant {
    static START: OnceLock<Instant> = OnceLock::new();
    *START.get_or_init(Instant::now)
}

fn now_epoch_secs() -> u64 {
    // Anchor to a non-zero monotonic offset so 0 remains a valid "unset" sentinel.
    monotonic_start().elapsed().as_secs() + 1
}

fn now_epoch_ms() -> u64 {
    monotonic_start().elapsed().as_millis() as u64 + 1_000
}

fn now_epoch_us() -> u64 {
    monotonic_start().elapsed().as_micros() as u64 + 1_000_000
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
    direction: StreamDirection,
    sock: Arc<Socket>,
    fec: Option<Arc<Fec>>,
    created_at: Instant,
    ready: AtomicBool,
    ready_notify: Arc<Notify>,
    draining: AtomicBool,
    cancel: CancellationToken,
    incoming_notify: Arc<Notify>,
}

impl PoolStream {
    fn is_selectable(&self) -> bool {
        self.ready.load(Ordering::Acquire)
            && !self.draining.load(Ordering::Acquire)
            && !self.cancel.is_cancelled()
    }

    async fn send_mux_frame(&self, session_id: u32, kind: FrameKind, payload: &[u8]) -> bool {
        let mut buf = mux::encode_with_headroom(HEADROOM, session_id, kind, payload);
        fec::send_datagram(&self.sock, self.fec.as_deref(), &mut buf)
            .await
            .is_some()
    }
}

/// How many sessions an end keeps, and which one makes room for a new one when it is full.
///
/// Uplink traffic proves nothing, as anyone can send it. A reply means that the upstream UDP peer answered
/// the session. Sessions without one are not closed early, though: after a restart every user
/// starts out that way, and one that only sends keepalives may not get a reply for long.
#[derive(Clone, Copy)]
struct SessionLimits {
    max: usize,
    /// Below this many sessions without a reply, an idle one with a reply goes first, so that new
    /// users have some time to get theirs.
    unreplied_reserve: usize,
    /// A session with a reply in the last this many seconds is never closed to make room.
    active_secs: u64,
}

/// At an estimated 12 KiB each, about 12 MiB of the 48 MiB that the panel gives the server.
const SERVER_LIMITS: SessionLimits = SessionLimits {
    max: 1024,
    unreplied_reserve: 128,
    active_secs: 30,
};

/// Entries take no socket here, so the client can keep more of them.
const CLIENT_LIMITS: SessionLimits = SessionLimits {
    max: 16384,
    unreplied_reserve: 2048,
    active_secs: 30,
};

/// Server sockets beyond the limit: those being opened, and those of closed sessions whose task
/// has not ended yet.
const SESSION_PERMIT_SLACK: usize = 128;

/// Sessions closed or refused because of [`SessionLimits`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SessionCounters {
    evicted_unreplied: u64,
    evicted_replied: u64,
    rejected: u64,
}

impl SessionCounters {
    fn count_eviction(&mut self, replied: bool) {
        if replied {
            self.evicted_replied += 1;
        } else {
            self.evicted_unreplied += 1;
        }
    }
}

trait Session {
    /// Seconds of the last reply, 0 if there was none yet.
    fn last_reply(&self) -> u64;
}

/// The session to close for a new one, `None` if all of them are in use. `unreplied` is in order
/// of creation. It may still hold a session whose first reply just came, which is skipped.
fn pick_victim<'a, T: Session + 'a>(
    limits: &SessionLimits,
    all: impl Iterator<Item = &'a Arc<T>>,
    unreplied: &BTreeMap<u64, Arc<T>>,
    next_idle_scan_sec: &mut u64,
    now_sec: u64,
) -> Option<Arc<T>> {
    if unreplied.len() < limits.unreplied_reserve && now_sec >= *next_idle_scan_sec {
        let idle = all
            .map(|s| (s.last_reply(), s))
            .filter(|&(reply, _)| reply != 0 && now_sec.saturating_sub(reply) > limits.active_secs)
            .min_by_key(|&(reply, _)| reply);
        match idle {
            Some((_, session)) => return Some(session.clone()),
            // Nothing can become idle within the same second.
            None => *next_idle_scan_sec = now_sec + 1,
        }
    }
    unreplied.values().find(|s| s.last_reply() == 0).cloned()
}

struct ClientRouteEntry {
    addr: SocketAddr,
    local_dst: IpAddr,
    session_id: u32,
    /// Order of creation, the key in [`ClientRegistry::unreplied`].
    seq: u64,
    pinned_stream_id: AtomicU64,
    last_seen_sec: AtomicU64,
    last_reply_sec: AtomicU64,
}

impl Session for ClientRouteEntry {
    fn last_reply(&self) -> u64 {
        self.last_reply_sec.load(Ordering::Acquire)
    }
}

struct ClientRegistry {
    limits: SessionLimits,
    next_session_id: u32,
    next_seq: u64,
    by_addr: HashMap<SocketAddr, Arc<ClientRouteEntry>>,
    by_id: HashMap<u32, Arc<ClientRouteEntry>>,
    unreplied: BTreeMap<u64, Arc<ClientRouteEntry>>,
    next_idle_scan_sec: u64,
    counters: SessionCounters,
}

impl ClientRegistry {
    fn new() -> Self {
        Self::with_limits(CLIENT_LIMITS)
    }

    fn with_limits(limits: SessionLimits) -> Self {
        Self {
            limits,
            // A server may still hold sessions of this client from before it restarted. Reusing
            // their IDs would send replies meant for one user to another.
            next_session_id: rand::random(),
            next_seq: 0,
            by_addr: HashMap::new(),
            by_id: HashMap::new(),
            unreplied: BTreeMap::new(),
            next_idle_scan_sec: 0,
            counters: SessionCounters::default(),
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

    /// `None` without a healthy stream, or if all sessions are in use.
    fn resolve_or_assign(
        &mut self,
        client_addr: SocketAddr,
        local_dst: IpAddr,
        healthy_stream_ids: &[u64],
        now_sec: u64,
    ) -> Option<(u32, u64)> {
        if let Some(found) = self.lookup_fast(client_addr, healthy_stream_ids, now_sec) {
            return Some(found);
        }
        let pinned_stream_id = mux::select_sticky_stream(client_addr, healthy_stream_ids)?;

        if self.by_addr.len() >= self.limits.max {
            let victim = pick_victim(
                &self.limits,
                self.by_addr.values(),
                &self.unreplied,
                &mut self.next_idle_scan_sec,
                now_sec,
            );
            let Some(victim) = victim else {
                self.counters.rejected += 1;
                return None;
            };
            self.counters.count_eviction(victim.last_reply() != 0);
            self.remove(&victim);
        }

        let session_id = self.unused_session_id();
        let seq = self.next_seq;
        self.next_seq += 1;
        let entry = Arc::new(ClientRouteEntry {
            addr: client_addr,
            local_dst,
            session_id,
            seq,
            pinned_stream_id: AtomicU64::new(pinned_stream_id),
            last_seen_sec: AtomicU64::new(now_sec),
            last_reply_sec: AtomicU64::new(0),
        });
        self.by_addr.insert(client_addr, entry.clone());
        self.by_id.insert(session_id, entry.clone());
        self.unreplied.insert(seq, entry);
        Some((session_id, pinned_stream_id))
    }

    /// The next ID that no session has. Control frames use 0.
    fn unused_session_id(&mut self) -> u32 {
        loop {
            let id = self.next_session_id;
            self.next_session_id = id.wrapping_add(1);
            if id != 0 && !self.by_id.contains_key(&id) {
                return id;
            }
        }
    }

    fn remove(&mut self, entry: &ClientRouteEntry) {
        self.by_addr.remove(&entry.addr);
        self.by_id.remove(&entry.session_id);
        self.unreplied.remove(&entry.seq);
    }

    fn set_pinned_stream(&self, client_addr: SocketAddr, stream_id: u64) {
        if let Some(entry) = self.by_addr.get(&client_addr) {
            entry.pinned_stream_id.store(stream_id, Ordering::Relaxed);
        }
    }

    /// Where a reply for `session_id` goes, and whether it is the first, after which
    /// [`ClientRegistry::mark_replied`] has to follow.
    fn note_reply(&self, session_id: u32, now_sec: u64) -> Option<(SocketAddr, IpAddr, bool)> {
        let entry = self.by_id.get(&session_id)?;
        let previous = entry.last_reply_sec.load(Ordering::Relaxed);
        if previous != now_sec {
            entry.last_reply_sec.store(now_sec, Ordering::Release);
        }
        Some((entry.addr, entry.local_dst, previous == 0))
    }

    /// Does nothing if the session was closed in the meantime.
    fn mark_replied(&mut self, session_id: u32) {
        if let Some(entry) = self.by_id.get(&session_id) {
            self.unreplied.remove(&entry.seq);
        }
    }

    fn reap_idle(&mut self, now_sec: u64, ttl_sec: u64) -> usize {
        let expired: Vec<_> = self
            .by_addr
            .values()
            .filter(|e| now_sec.saturating_sub(e.last_seen_sec.load(Ordering::Relaxed)) > ttl_sec)
            .cloned()
            .collect();
        for entry in &expired {
            self.remove(entry);
        }
        expired.len()
    }

    fn len(&self) -> usize {
        self.by_addr.len()
    }

    fn publish(&self, metrics: &Metrics) {
        publish_sessions(metrics, self.len(), self.unreplied.len(), self.counters);
    }
}

fn publish_sessions(metrics: &Metrics, active: usize, unreplied: usize, c: SessionCounters) {
    metrics.set_active_sessions(active);
    metrics.set_session_pressure(
        unreplied,
        c.evicted_unreplied,
        c.evicted_replied,
        c.rejected,
    );
}

struct PoolState {
    pool_id: u64,
    next_stream_id: AtomicU64,
    streams: RwLock<HashMap<u64, Arc<PoolStream>>>,
    /// Sorted list of currently healthy, non-draining stream IDs for sticky hashing (Arc for 0-alloc reads).
    healthy_ids: RwLock<Arc<Vec<u64>>>,
    clients: RwLock<ClientRegistry>,
    metrics: Arc<Metrics>,
    control: Option<Arc<PoolControl>>,
    bridge_rx_tx: Option<mpsc::Sender<Vec<u8>>>,
    replenish_notify: Notify,
    trim_notify: Notify,
    rotation_grace_until_ms: AtomicU64,
}

impl PoolState {
    fn new(
        metrics: Arc<Metrics>,
        control: Option<Arc<PoolControl>>,
        bridge_rx_tx: Option<mpsc::Sender<Vec<u8>>>,
    ) -> Arc<Self> {
        let pool_id = rand::random::<u64>().max(1);
        Arc::new(Self {
            pool_id,
            next_stream_id: AtomicU64::new(1),
            streams: RwLock::new(HashMap::new()),
            healthy_ids: RwLock::new(Arc::new(Vec::new())),
            clients: RwLock::new(ClientRegistry::new()),
            metrics,
            control,
            bridge_rx_tx,
            replenish_notify: Notify::new(),
            trim_notify: Notify::new(),
            rotation_grace_until_ms: AtomicU64::new(0),
        })
    }

    fn is_paused(&self) -> bool {
        self.control.as_ref().is_some_and(|c| c.is_paused())
    }

    fn set_rotation_grace(&self, duration: Duration) {
        let until = now_epoch_ms().saturating_add(duration.as_millis() as u64);
        self.rotation_grace_until_ms
            .fetch_max(until, Ordering::AcqRel);
    }

    async fn recompute_healthy_ids(&self) -> (usize, usize) {
        // Both locks are taken before the flags are read, so that a slower call cannot overwrite
        // the result of a newer one.
        let streams = self.streams.read().await;
        let mut healthy_ids = self.healthy_ids.write().await;
        let mut healthy = Vec::new();
        let mut draining = 0usize;
        let mut fwd_healthy = 0usize;
        let mut rev_healthy = 0usize;
        for (&id, s) in streams.iter() {
            if s.is_selectable() {
                healthy.push(id);
                match s.direction {
                    StreamDirection::Forward => fwd_healthy += 1,
                    StreamDirection::Reverse => rev_healthy += 1,
                }
            } else if s.draining.load(Ordering::Acquire) && !s.cancel.is_cancelled() {
                draining += 1;
            }
        }
        healthy.sort_unstable();
        let healthy_len = healthy.len();
        *healthy_ids = Arc::new(healthy);
        if let Some(ref ctrl) = self.control {
            ctrl.set_healthy_streams(healthy_len);
        } else {
            self.metrics.set_stream_counts(healthy_len, draining);
        }
        self.metrics.set_stream_directions(fwd_healthy, rev_healthy);
        (healthy_len, draining)
    }

    async fn direction_counts(&self) -> (usize, usize) {
        let streams = self.streams.read().await;
        let mut fwd = 0usize;
        let mut rev = 0usize;
        for s in streams.values() {
            if s.is_selectable() {
                match s.direction {
                    StreamDirection::Forward => fwd += 1,
                    StreamDirection::Reverse => rev += 1,
                }
            }
        }
        (fwd, rev)
    }

    async fn insert_stream(&self, stream: Arc<PoolStream>) {
        self.streams.write().await.insert(stream.id, stream);
        self.recompute_healthy_ids().await;
    }

    async fn remove_stream(&self, stream_id: u64, count_failover: bool) {
        let removed = self.streams.write().await.remove(&stream_id);
        if let Some(stream) = removed {
            let was_draining = stream.draining.load(Ordering::Acquire);
            let was_ready = stream.ready.load(Ordering::Acquire);
            stream.cancel.cancel();
            stream.ready_notify.notify_waiters();
            self.recompute_healthy_ids().await;
            if count_failover && !was_draining && was_ready {
                self.metrics.inc_failovers();
            }
            self.replenish_notify.notify_one();
        }
    }

    async fn shutdown_all(&self) {
        let streams: Vec<Arc<PoolStream>> =
            self.streams.write().await.drain().map(|(_, s)| s).collect();
        for s in streams {
            s.cancel.cancel();
            s.ready_notify.notify_waiters();
        }
        *self.healthy_ids.write().await = Arc::new(Vec::new());
        if let Some(ref ctrl) = self.control {
            ctrl.set_healthy_streams(0);
        } else {
            self.metrics.set_stream_counts(0, 0);
        }
        self.metrics.set_stream_directions(0, 0);
    }

    async fn oldest_healthy_stream(
        &self,
        direction: Option<StreamDirection>,
    ) -> Option<Arc<PoolStream>> {
        let streams = self.streams.read().await;
        streams
            .values()
            .filter(|s| s.is_selectable() && direction.is_none_or(|d| s.direction == d))
            .min_by_key(|s| s.created_at)
            .cloned()
    }

    async fn get_stream(&self, stream_id: u64) -> Option<Arc<PoolStream>> {
        self.streams.read().await.get(&stream_id).cloned()
    }

    /// Marks `target` draining, sends `DrainNotice` to the server, waits `drain_dur`, then removes it.
    fn spawn_drain_and_remove(
        self: &Arc<Self>,
        target: Arc<PoolStream>,
        drain_dur: Duration,
        count_failback: bool,
        shutdown: CancellationToken,
    ) {
        if target.draining.swap(true, Ordering::AcqRel) {
            return;
        }
        let state = self.clone();
        tokio::spawn(async move {
            state.recompute_healthy_ids().await;
            let _ = target.send_mux_frame(0, FrameKind::DrainNotice, &[]).await;
            if count_failback {
                state.metrics.inc_failbacks();
            }
            tokio::select! {
                _ = time::sleep(drain_dur) => {}
                _ = target.cancel.cancelled() => {}
                _ = shutdown.cancelled() => {}
            }
            state.remove_stream(target.id, false).await;
        });
    }

    async fn newest_healthy_reverse_age(&self) -> Option<Duration> {
        let streams = self.streams.read().await;
        streams
            .values()
            .filter(|s| s.is_selectable() && s.direction == StreamDirection::Reverse)
            .map(|s| s.created_at.elapsed())
            .min()
    }

    /// Single trimming arbiter on the client: trims excess healthy streams above `target_size`,
    /// preferring to evict non-preferred streams first.
    async fn trim_excess(
        self: &Arc<Self>,
        target_size: usize,
        preferred: StreamDirection,
        drain_dur: Duration,
        shutdown: &CancellationToken,
    ) {
        let non_preferred = match preferred {
            StreamDirection::Forward => StreamDirection::Reverse,
            StreamDirection::Reverse => StreamDirection::Forward,
        };
        let server_rotation_grace = drain_dur + Duration::from_secs(3);
        loop {
            let healthy_len = self.healthy_ids.read().await.len();
            if healthy_len <= target_size {
                break;
            }
            let grace_until = self.rotation_grace_until_ms.load(Ordering::Acquire);
            if now_epoch_ms() < grace_until && healthy_len <= target_size + 1 {
                break;
            }
            let (fwd_cnt, rev_cnt) = self.direction_counts().await;
            // When the server rotates an all-reverse pool (N -> N+1 -> DrainNotice), yield briefly
            // so the server's DrainNotice retires its chosen oldest stream without double-draining.
            if healthy_len == target_size + 1
                && fwd_cnt == 0
                && rev_cnt == healthy_len
                && self
                    .newest_healthy_reverse_age()
                    .await
                    .is_some_and(|age| age < server_rotation_grace)
            {
                break;
            }
            let has_preferred_healthy = match preferred {
                StreamDirection::Forward => fwd_cnt > 0,
                StreamDirection::Reverse => rev_cnt > 0,
            };
            let (target, is_failback) = match self.oldest_healthy_stream(Some(non_preferred)).await
            {
                Some(s) => (s, has_preferred_healthy),
                None => match self.oldest_healthy_stream(None).await {
                    Some(s) => (s, false),
                    None => break,
                },
            };
            if target.draining.swap(true, Ordering::AcqRel) {
                continue;
            }
            self.recompute_healthy_ids().await;
            let state = self.clone();
            let sd = shutdown.clone();
            tokio::spawn(async move {
                let _ = target.send_mux_frame(0, FrameKind::DrainNotice, &[]).await;
                if is_failback {
                    state.metrics.inc_failbacks();
                }
                tokio::select! {
                    _ = time::sleep(drain_dur) => {}
                    _ = target.cancel.cancelled() => {}
                    _ = sd.cancelled() => {}
                }
                state.remove_stream(target.id, false).await;
            });
        }
    }
}

/// Runs the persistent multi-stream FakeTCP pool on the client (bridge) side.
pub async fn run_client_pool(
    stack: Stack,
    udp_sock: Arc<UdpSocket>,
    remote_addr: Option<SocketAddr>,
    cfg: ClientPoolConfig,
    metrics: Arc<Metrics>,
    shutdown: CancellationToken,
) -> io::Result<()> {
    run_client_pool_inner(
        stack,
        Some(udp_sock),
        remote_addr,
        cfg,
        metrics,
        None,
        shutdown,
    )
    .await
}

/// Runs the symmetric FakeTCP pool on the client side as a coordinated mux-frame leg.
pub async fn run_client_pool_coordinated(
    stack: Stack,
    remote_addr: Option<SocketAddr>,
    cfg: ClientPoolConfig,
    metrics: Arc<Metrics>,
    bridge: PoolFrameBridge,
    shutdown: CancellationToken,
) -> io::Result<()> {
    run_client_pool_inner(
        stack,
        None,
        remote_addr,
        cfg,
        metrics,
        Some(bridge),
        shutdown,
    )
    .await
}

async fn run_client_pool_inner(
    stack: Stack,
    udp_sock: Option<Arc<UdpSocket>>,
    remote_addr: Option<SocketAddr>,
    cfg: ClientPoolConfig,
    metrics: Arc<Metrics>,
    bridge: Option<PoolFrameBridge>,
    shutdown: CancellationToken,
) -> io::Result<()> {
    metrics.set_connect_mode(cfg.connect_mode);
    let (dialer, mut listener) = stack.split();
    let (control, bridge_tx_rx, bridge_rx_tx) = match bridge {
        Some(b) => (Some(b.control), Some(b.tx_rx), Some(b.rx_tx)),
        None => (None, None, None),
    };
    let state = PoolState::new(metrics.clone(), control, bridge_rx_tx);
    let cfg = Arc::new(cfg);

    info!(
        "Starting WyTunnel persistent pool: connect_mode={}, target_streams={}, rotate_interval={:?}, drain={:?}, stagger={:?}..{:?}",
        cfg.connect_mode.as_str(),
        cfg.pool_size,
        cfg.rotate_interval,
        cfg.rotate_drain,
        cfg.stagger_min,
        cfg.stagger_max
    );

    // 1a. Reverse stream acceptor (active in `reverse` and `auto`).
    if matches!(cfg.connect_mode, ConnectMode::Reverse | ConnectMode::Auto) {
        let state = state.clone();
        let udp_sock = udp_sock.clone();
        let cfg = cfg.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            loop {
                let sock = tokio::select! {
                    s = listener.accept() => s,
                    _ = shutdown.cancelled() => return,
                };
                let state = state.clone();
                let udp_sock = udp_sock.clone();
                let cfg = cfg.clone();
                let shutdown = shutdown.clone();
                tokio::spawn(async move {
                    if let Some(stream) = attach_client_stream(
                        sock,
                        StreamDirection::Reverse,
                        &cfg,
                        &state,
                        udp_sock.as_ref(),
                        &shutdown,
                    )
                    .await
                    {
                        info!(
                            "Accepted reverse pool stream #{} ({}/{})",
                            stream.id,
                            state.healthy_ids.read().await.len(),
                            cfg.pool_size
                        );
                    }
                });
            }
        });
    }

    // 1b. Forward pool maintainer (active in `forward`, and in `auto` either as primary or as
    // delayed reserve when `auto_preferred == Reverse`).
    if let Some(target_addr) = remote_addr
        && matches!(cfg.connect_mode, ConnectMode::Forward | ConnectMode::Auto)
    {
        let dialer = dialer.clone();
        let state = state.clone();
        let udp_sock = udp_sock.clone();
        let cfg = cfg.clone();
        let shutdown = shutdown.clone();
        let is_reserve =
            cfg.connect_mode == ConnectMode::Auto && cfg.auto_preferred == StreamDirection::Reverse;
        tokio::spawn(async move {
            let mut backoff = Duration::from_millis(200);
            let mut degraded_since: Option<Instant> = None;
            loop {
                if shutdown.is_cancelled() {
                    return;
                }
                if let Some(ref ctrl) = state.control
                    && ctrl.is_paused()
                {
                    let wake = ctrl.notified_wake();
                    tokio::pin!(wake);
                    wake.as_mut().enable();
                    if ctrl.is_paused() && !ctrl.take_canary() {
                        tokio::select! {
                            _ = wake => {}
                            _ = shutdown.cancelled() => return,
                        }
                        continue;
                    }
                    if !ctrl.is_paused() {
                        continue;
                    }
                    // Canary budget consumed: attempt exactly one dial.
                    let _ = connect_pool_stream(
                        &dialer,
                        target_addr,
                        &cfg,
                        &state,
                        udp_sock.as_ref(),
                        &shutdown,
                    )
                    .await;
                    continue;
                }
                let current_healthy = state.healthy_ids.read().await.len();
                if current_healthy < cfg.pool_size {
                    if is_reserve {
                        let since = *degraded_since.get_or_insert_with(Instant::now);
                        let elapsed = since.elapsed();
                        if elapsed < cfg.auto_failover_delay {
                            let wait =
                                (cfg.auto_failover_delay - elapsed).min(Duration::from_millis(250));
                            tokio::select! {
                                _ = time::sleep(wait) => {}
                                _ = shutdown.cancelled() => return,
                            }
                            continue;
                        }
                    }
                    let jitter = random_jitter_duration(cfg.stagger_min, cfg.stagger_max);
                    if !jitter.is_zero() {
                        tokio::select! {
                            _ = time::sleep(jitter) => {}
                            _ = shutdown.cancelled() => return,
                        }
                    }
                    if state.healthy_ids.read().await.len() >= cfg.pool_size {
                        degraded_since = None;
                        continue;
                    }
                    match connect_pool_stream(
                        &dialer,
                        target_addr,
                        &cfg,
                        &state,
                        udp_sock.as_ref(),
                        &shutdown,
                    )
                    .await
                    {
                        Some(stream) => {
                            info!(
                                "Pool stream #{} established ({}/{})",
                                stream.id,
                                state.healthy_ids.read().await.len(),
                                cfg.pool_size
                            );
                            backoff = Duration::from_millis(200);
                            continue;
                        }
                        None => {
                            warn!(
                                "Failed to open pool stream to {target_addr}, retrying in {:?}",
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
                } else {
                    degraded_since = None;
                }

                tokio::select! {
                    _ = state.replenish_notify.notified() => {}
                    _ = time::sleep(Duration::from_secs(1)) => {}
                    _ = shutdown.cancelled() => return,
                }
            }
        });
    }

    // 1c. Client trimming arbiter (single source of truth for excess stream eviction).
    if matches!(cfg.connect_mode, ConnectMode::Reverse | ConnectMode::Auto) {
        let state = state.clone();
        let cfg = cfg.clone();
        let shutdown = shutdown.clone();
        let preferred = if cfg.connect_mode == ConnectMode::Reverse {
            StreamDirection::Reverse
        } else {
            cfg.auto_preferred
        };
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = state.trim_notify.notified() => {}
                    _ = time::sleep(Duration::from_secs(1)) => {}
                    _ = shutdown.cancelled() => return,
                }
                state
                    .trim_excess(cfg.pool_size, preferred, cfg.rotate_drain, &shutdown)
                    .await;
            }
        });
    }

    // 1d. Two-phase canary failback on client (`auto` with `preferred == Forward` and `auto_failback`).
    if cfg.connect_mode == ConnectMode::Auto
        && cfg.auto_preferred == StreamDirection::Forward
        && cfg.auto_failback
        && let Some(target_addr) = remote_addr
    {
        let dialer = dialer.clone();
        let state = state.clone();
        let udp_sock = udp_sock.clone();
        let cfg = cfg.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut probe_interval = cfg.auto_failback_probe;
            loop {
                tokio::select! {
                    _ = time::sleep(probe_interval) => {}
                    _ = shutdown.cancelled() => return,
                }
                if state.is_paused() {
                    continue;
                }
                let (_fwd, rev) = state.direction_counts().await;
                if rev == 0 {
                    probe_interval = cfg.auto_failback_probe;
                    continue;
                }

                // Phase 1 (Canary): open 1 preferred forward stream (must pass 1st-PONG gate).
                let failback_grace =
                    cfg.pong_ready_timeout + cfg.rotate_drain + Duration::from_secs(8);
                state.set_rotation_grace(failback_grace);
                let Some(canary) = connect_pool_stream(
                    &dialer,
                    target_addr,
                    &cfg,
                    &state,
                    udp_sock.as_ref(),
                    &shutdown,
                )
                .await
                else {
                    probe_interval = next_failback_backoff(probe_interval, cfg.auto_failback_probe);
                    debug!(
                        "Auto failback canary probe failed; backing off to {:?}",
                        probe_interval
                    );
                    continue;
                };

                // Drain 1 oldest reverse stream only if pool actually exceeds target size.
                if state.healthy_ids.read().await.len() > cfg.pool_size
                    && let Some(old_rev) = state
                        .oldest_healthy_stream(Some(StreamDirection::Reverse))
                        .await
                {
                    state.spawn_drain_and_remove(old_rev, cfg.rotate_drain, true, shutdown.clone());
                }

                // Observe canary stream for `canary_observe` (default 30s).
                let survived = tokio::select! {
                    _ = time::sleep(cfg.canary_observe) => !canary.cancel.is_cancelled() && canary.is_selectable(),
                    _ = canary.cancel.cancelled() => false,
                    _ = shutdown.cancelled() => return,
                };
                if !survived {
                    probe_interval = next_failback_backoff(probe_interval, cfg.auto_failback_probe);
                    warn!(
                        "Auto failback canary stream #{} failed within {:?}; backing off to {:?}",
                        canary.id, cfg.canary_observe, probe_interval
                    );
                    continue;
                }

                // Phase 2 (Bulk): canary survived; smoothly migrate remaining reverse streams.
                probe_interval = cfg.auto_failback_probe;
                info!(
                    "Auto failback canary stream #{} survived {:?}; migrating remaining reverse streams",
                    canary.id, cfg.canary_observe
                );
                loop {
                    if shutdown.is_cancelled() {
                        return;
                    }
                    let (_fwd, rev_left) = state.direction_counts().await;
                    if rev_left == 0 {
                        break;
                    }
                    let jitter = random_jitter_duration(cfg.stagger_min, cfg.stagger_max);
                    if !jitter.is_zero() {
                        tokio::select! {
                            _ = time::sleep(jitter) => {}
                            _ = shutdown.cancelled() => return,
                        }
                    }
                    state.set_rotation_grace(failback_grace);
                    let Some(_new_fwd) = connect_pool_stream(
                        &dialer,
                        target_addr,
                        &cfg,
                        &state,
                        udp_sock.as_ref(),
                        &shutdown,
                    )
                    .await
                    else {
                        probe_interval =
                            next_failback_backoff(probe_interval, cfg.auto_failback_probe);
                        break;
                    };
                    if state.healthy_ids.read().await.len() > cfg.pool_size
                        && let Some(old_rev) = state
                            .oldest_healthy_stream(Some(StreamDirection::Reverse))
                            .await
                    {
                        state.spawn_drain_and_remove(
                            old_rev,
                            cfg.rotate_drain,
                            true,
                            shutdown.clone(),
                        );
                    }
                }
            }
        });
    }

    // 2. Seamless background tunnel rotator for Forward streams (proactive N+1 -> drain oldest -> close).
    if !cfg.rotate_interval.is_zero()
        && let Some(target_addr) = remote_addr
        && matches!(cfg.connect_mode, ConnectMode::Forward | ConnectMode::Auto)
    {
        let dialer = dialer.clone();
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
                if state.is_paused() {
                    continue;
                }
                if state.healthy_ids.read().await.len() < cfg.pool_size {
                    continue;
                }
                let Some(oldest) = state
                    .oldest_healthy_stream(Some(StreamDirection::Forward))
                    .await
                else {
                    continue;
                };
                info!(
                    "Scheduled pool rotation: opening replacement for oldest forward stream #{}",
                    oldest.id
                );
                state.set_rotation_grace(cfg.rotate_drain + Duration::from_secs(5));
                let Some(new_stream) = connect_pool_stream(
                    &dialer,
                    target_addr,
                    &cfg,
                    &state,
                    udp_sock.as_ref(),
                    &shutdown,
                )
                .await
                else {
                    warn!("Scheduled pool rotation skipped: unable to open replacement stream");
                    continue;
                };
                let new_id = new_stream.id;

                let drain_target = if state.healthy_ids.read().await.len() <= cfg.pool_size {
                    None
                } else if state
                    .get_stream(oldest.id)
                    .await
                    .is_some_and(|s| s.is_selectable())
                {
                    Some(oldest)
                } else {
                    state
                        .oldest_healthy_stream(Some(StreamDirection::Forward))
                        .await
                };

                if let Some(target) = drain_target {
                    target.draining.store(true, Ordering::Release);
                    state.recompute_healthy_ids().await;
                    let _ = target.send_mux_frame(0, FrameKind::DrainNotice, &[]).await;
                    info!(
                        "Pool rotation: replacement #{new_id} live, draining stream #{} for {:?}",
                        target.id, cfg.rotate_drain
                    );

                    tokio::select! {
                        _ = time::sleep(cfg.rotate_drain) => {}
                        _ = target.cancel.cancelled() => {}
                        _ = shutdown.cancelled() => return,
                    }

                    state.remove_stream(target.id, false).await;
                    state.metrics.inc_rotations();
                }

                info!(
                    "Pool rotation complete: replacement #{new_id}, active={}/{}",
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
                        clients.publish(&state.metrics);
                        drop(clients);
                        if reaped > 0 {
                            debug!("Reaped {reaped} idle client pool sessions (active={active})");
                        }
                    }
                    _ = shutdown.cancelled() => return,
                }
            }
        });
    }

    // 4a. Coordinated bridge TX loop (replaces direct UDP ingress when managed by coordinator).
    if let Some(mut tx_rx) = bridge_tx_rx {
        let mut buf = Vec::with_capacity(HEADROOM + MUX_HEADER_LEN + MAX_PACKET_LEN);
        loop {
            let frame = tokio::select! {
                res = tx_rx.recv() => match res {
                    Some(f) => f,
                    None => {
                        state.shutdown_all().await;
                        return Ok(());
                    }
                },
                _ = shutdown.cancelled() => {
                    state.shutdown_all().await;
                    return Ok(());
                }
            };
            let healthy = state.healthy_ids.read().await.clone();
            if healthy.is_empty() || frame.len() < MUX_HEADER_LEN {
                continue;
            }
            let session_id = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
            let Some(stream_id) = (if session_id == 0 {
                healthy.first().copied()
            } else {
                mux::select_sticky_stream_by_id(session_id, &healthy)
            }) else {
                continue;
            };
            buf.clear();
            buf.resize(HEADROOM, 0);
            buf.extend_from_slice(&frame);
            let mut sent = false;
            if let Some(stream) = state.get_stream(stream_id).await
                && stream.is_selectable()
            {
                sent = fec::send_datagram(&stream.sock, stream.fec.as_deref(), &mut buf)
                    .await
                    .is_some();
                if !sent {
                    state.remove_stream(stream_id, true).await;
                }
            }
            if !sent {
                let alt_healthy = state.healthy_ids.read().await.clone();
                if let Some(alt_id) = mux::select_sticky_stream_by_id(session_id, &alt_healthy)
                    && let Some(alt_stream) = state.get_stream(alt_id).await
                    && alt_stream.is_selectable()
                {
                    buf.clear();
                    buf.resize(HEADROOM, 0);
                    buf.extend_from_slice(&frame);
                    let _ =
                        fec::send_datagram(&alt_stream.sock, alt_stream.fec.as_deref(), &mut buf)
                            .await;
                }
            }
        }
    }

    let Some(udp_sock) = udp_sock else {
        shutdown.cancelled().await;
        state.shutdown_all().await;
        return Ok(());
    };

    // 4. Main client UDP ingress loop: read datagram -> sticky stream -> mux DATA frame.
    let mut buf = [0u8; HEADROOM + MUX_HEADER_LEN + MAX_PACKET_LEN];
    loop {
        let (size, client_addr, local_dst) = tokio::select! {
            res = udp_recv_pktinfo(&udp_sock, &mut buf[HEADROOM + MUX_HEADER_LEN..]) => match res {
                Ok(pkt) => pkt,
                Err(e) => {
                    warn!("Client pool UDP listener recv error: {e}");
                    continue;
                }
            },
            _ = shutdown.cancelled() => {
                info!("Shutting down client pool");
                state.shutdown_all().await;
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
                let res = clients.resolve_or_assign(client_addr, local_dst, &healthy, now_sec);
                clients.publish(&state.metrics);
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
                && alt_stream.is_selectable()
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

const INITIAL_HELLOS: usize = 3;
const HELLO_SPACING: Duration = Duration::from_millis(15);

async fn send_hello(sock: &Socket, fec: Option<&Fec>, pool_id: u64) -> bool {
    let mut hello = mux::encode_pool_hello(HEADROOM, pool_id);
    fec::send_datagram(sock, fec, &mut hello).await.is_some()
}

/// Sends a PING after a POOL_HELLO, which lets a server that missed the first ones move the
/// stream into its pool.
async fn send_ping(stream: &PoolStream, pool_id: u64) -> bool {
    let mut ping = mux::encode_ping(HEADROOM, now_epoch_us());
    send_hello(&stream.sock, stream.fec.as_deref(), pool_id).await
        && fec::send_datagram(&stream.sock, stream.fec.as_deref(), &mut ping)
            .await
            .is_some()
}

async fn connect_pool_stream(
    dialer: &StackDialer,
    remote_addr: SocketAddr,
    cfg: &Arc<ClientPoolConfig>,
    state: &Arc<PoolState>,
    udp_sock: Option<&Arc<UdpSocket>>,
    shutdown: &CancellationToken,
) -> Option<Arc<PoolStream>> {
    let sock = dialer.connect_merging(remote_addr, cfg.merges).await?;
    attach_client_stream(
        sock,
        StreamDirection::Forward,
        cfg,
        state,
        udp_sock,
        shutdown,
    )
    .await
}

async fn attach_client_stream(
    sock: Socket,
    direction: StreamDirection,
    cfg: &Arc<ClientPoolConfig>,
    state: &Arc<PoolState>,
    udp_sock: Option<&Arc<UdpSocket>>,
    shutdown: &CancellationToken,
) -> Option<Arc<PoolStream>> {
    let hs_role = PeerRole::for_tcp_initiator(direction == StreamDirection::Forward);
    if let Some(ref p) = cfg.handshake.build_outgoing(hs_role) {
        if sock.send(p).await.is_none() {
            error!("Failed to send handshake packet on new pool stream");
            return None;
        }
        debug!(
            "Sent {} handshake packet ({} bytes, role={:?}) on new pool stream: {sock}",
            cfg.handshake.mode_name(),
            p.len(),
            hs_role
        );
    }

    let id = state.next_stream_id.fetch_add(1, Ordering::Relaxed);
    let fec = cfg
        .fec
        .map(|c| Arc::new(Fec::new(c, format!("pool#{id} {sock}"))));
    let sock = Arc::new(sock);

    // Nothing is sent again if it is lost, and an older server puts the stream in the wrong pool
    // for good if anything else arrives first. So repeat this before the stream can be used.
    for attempt in 0..INITIAL_HELLOS {
        if attempt > 0 {
            time::sleep(HELLO_SPACING).await;
        }
        if !send_hello(&sock, fec.as_deref(), state.pool_id).await {
            error!("Failed to send POOL_HELLO on new pool stream #{id}");
            return None;
        }
    }

    let stream = Arc::new(PoolStream {
        id,
        direction,
        sock,
        fec: fec.clone(),
        created_at: Instant::now(),
        ready: AtomicBool::new(false),
        ready_notify: Arc::new(Notify::new()),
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
        let udp = udp_sock.cloned();
        let filter_hs = cfg.filter_handshake;
        let drain_dur = cfg.rotate_drain;
        let sd = shutdown.clone();
        let matcher = if filter_hs {
            Some(HandshakeMatcher::new(cfg.handshake.clone(), hs_role))
        } else {
            None
        };
        tokio::spawn(async move {
            pool_client_rx_loop(s, st, udp, filter_hs, matcher, drain_dur, sd).await;
        });
    }

    // Spawn keepalive + RTT ping watchdog for this pool stream (sends immediate warm-up PING).
    {
        let s = stream.clone();
        let st = state.clone();
        let ka_cfg = cfg.keepalive;
        tokio::spawn(async move {
            pool_client_keepalive_loop(s, st, ka_cfg).await;
        });
    }

    // Unified 1st-PONG readiness gate: stream stays excluded from `healthy_ids` until the peer
    // proves end-to-end reachability by replying PONG to the warm-up PING.
    {
        let notified = stream.ready_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !stream.ready.load(Ordering::Acquire) {
            tokio::select! {
                _ = &mut notified => {}
                _ = time::sleep(cfg.pong_ready_timeout) => {}
                _ = stream.cancel.cancelled() => {}
                _ = shutdown.cancelled() => {}
            }
        }
    }
    if stream.ready.load(Ordering::Acquire) && !stream.cancel.is_cancelled() {
        state.trim_notify.notify_one();
        Some(stream)
    } else {
        warn!(
            "Pool stream #{} ({}) failed 1st-PONG readiness gate within {:?}; closing",
            stream.id,
            direction.as_str(),
            cfg.pong_ready_timeout
        );
        state.remove_stream(stream.id, false).await;
        None
    }
}

async fn pool_client_rx_loop(
    stream: Arc<PoolStream>,
    state: Arc<PoolState>,
    udp_sock: Option<Arc<UdpSocket>>,
    mut filter_handshake: bool,
    handshake_matcher: Option<HandshakeMatcher>,
    drain_dur: Duration,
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
            let first_matches = match handshake_matcher.as_ref() {
                Some(matcher) => datagrams
                    .iter()
                    .next()
                    .is_some_and(|pkt| matcher.matches(pkt)),
                None => true,
            };
            filter_handshake = false;
            if first_matches {
                debug!(
                    "Filtered peer handshake packet on pool stream #{}",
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
                    handle_client_mux_frame(
                        raw,
                        &stream,
                        &state,
                        udp_sock.as_ref(),
                        drain_dur,
                        &shutdown,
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
                    handle_client_mux_frame(
                        frame,
                        &stream,
                        &state,
                        udp_sock.as_ref(),
                        drain_dur,
                        &shutdown,
                    )
                    .await;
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

async fn handle_client_mux_frame(
    frame: &[u8],
    stream: &Arc<PoolStream>,
    state: &Arc<PoolState>,
    udp_sock: Option<&Arc<UdpSocket>>,
    drain_dur: Duration,
    shutdown: &CancellationToken,
) {
    let Some(mux_frame) = mux::decode(frame) else {
        trace!("Ignoring malformed mux frame ({} bytes)", frame.len());
        return;
    };
    match mux_frame.kind {
        FrameKind::Data => {
            if let Some(ref bridge_tx) = state.bridge_rx_tx {
                let _ = bridge_tx.try_send(frame.to_vec());
                return;
            }
            let Some(udp_sock) = udp_sock else {
                return;
            };
            let session_id = mux_frame.session_id;
            let target = state
                .clients
                .read()
                .await
                .note_reply(session_id, now_epoch_secs());
            if let Some((addr, local_dst, first)) = target {
                if first {
                    let mut clients = state.clients.write().await;
                    clients.mark_replied(session_id);
                    clients.publish(&state.metrics);
                }
                if let Err(e) =
                    udp_send_pktinfo(udp_sock, mux_frame.payload, addr, Some(local_dst)).await
                {
                    debug!("Unable to send return UDP datagram to {addr}: {e}");
                } else {
                    state.metrics.add_rx_packets(1);
                }
            }
        }
        FrameKind::Pong => {
            if !stream.ready.swap(true, Ordering::AcqRel) {
                state.recompute_healthy_ids().await;
                stream.ready_notify.notify_waiters();
                state.trim_notify.notify_one();
            }
            if let Some(sent_us) = mux::decode_timestamp_us(mux_frame.payload) {
                let rtt_us = now_epoch_us().saturating_sub(sent_us);
                if rtt_us > 0 && rtt_us < 30_000_000 {
                    state.metrics.record_rtt_us(rtt_us);
                }
            }
        }
        FrameKind::DrainNotice => {
            if !stream.draining.swap(true, Ordering::AcqRel) {
                info!(
                    "Pool stream #{} entered drain notice from server; migrating uplink",
                    stream.id
                );
                state.recompute_healthy_ids().await;
                let st = state.clone();
                let s = stream.clone();
                let sd = shutdown.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = time::sleep(drain_dur) => {}
                        _ = s.cancel.cancelled() => {}
                        _ = sd.cancelled() => {}
                    }
                    st.remove_stream(s.id, false).await;
                });
            }
        }
        FrameKind::TransportPing
        | FrameKind::TransportPong
        | FrameKind::TransportConfirm
        | FrameKind::TransportRekeyOffer
        | FrameKind::TransportRekeyAck
        | FrameKind::SealedData => {
            if let Some(ref bridge_tx) = state.bridge_rx_tx {
                let _ = bridge_tx.try_send(frame.to_vec());
            }
        }
        FrameKind::Ping | FrameKind::PoolHello => {}
    }
}

async fn pool_client_keepalive_loop(
    stream: Arc<PoolStream>,
    state: Arc<PoolState>,
    ka_cfg: KeepaliveConfig,
) {
    const RTT_PING_INTERVAL: Duration = Duration::from_secs(20);
    let ping_interval = ka_cfg
        .time
        .map_or(RTT_PING_INTERVAL, |t| t.min(RTT_PING_INTERVAL));
    let mut timer = ka_cfg
        .time
        .map(|t| KeepaliveTimer::new(Instant::now(), t, ka_cfg.interval, ka_cfg.retries));

    // Send an immediate warm-up PING right after connection to populate poolRttMs quickly.
    let _ = send_ping(&stream, state.pool_id).await;
    let mut next_ping_at = Instant::now() + ping_interval;

    loop {
        let now = Instant::now();
        let next_deadline = match timer.as_ref() {
            Some(t) => t.next_deadline().min(next_ping_at),
            None => next_ping_at,
        };
        let sleep_until = next_deadline.max(now);
        tokio::select! {
            _ = time::sleep_until(sleep_until) => {
                let now = Instant::now();
                if let Some(t) = timer.as_mut()
                    && now >= t.next_deadline()
                {
                    if t.probes_exhausted() {
                        warn!("Pool stream #{} keepalive retries exhausted; failing over", stream.id);
                        state.metrics.inc_keepalive_resets();
                        state.remove_stream(stream.id, true).await;
                        return;
                    }
                    let ok = send_ping(&stream, state.pool_id).await;
                    if !ok {
                        warn!("Pool stream #{} failed to send keepalive ping; failing over", stream.id);
                        state.metrics.inc_keepalive_resets();
                        state.remove_stream(stream.id, true).await;
                        return;
                    }
                    t.probe_sent();
                    next_ping_at = now + ping_interval;
                } else if now >= next_ping_at {
                    // Independent periodic RTT ping even under continuous traffic or `--keepalive-time 0`.
                    let ok = send_ping(&stream, state.pool_id).await;
                    if !ok && timer.is_some() {
                        warn!("Pool stream #{} failed to send RTT ping; failing over", stream.id);
                        state.metrics.inc_keepalive_resets();
                        state.remove_stream(stream.id, true).await;
                        return;
                    }
                    next_ping_at = now + ping_interval;
                }
            }
            _ = stream.incoming_notify.notified() => {
                if let Some(t) = timer.as_mut() {
                    t.on_incoming(Instant::now());
                }
            }
            _ = stream.cancel.cancelled() => return,
        }
    }
}

// ============================================================================
// Server-side pool mode (`wytunnel_server --pool-mode`)
// ============================================================================

const SERVER_DRAIN_EXPIRY_SECS: u64 = 30;
const SERVER_MIN_STREAM_IDLE_SECS: u64 = 90;
const SERVER_BIDIR_MIN_STREAM_IDLE_SECS: u64 = 45;

// Locking: `ServerPoolState::topology` first, then the table of one bucket. Never two tables, and
// never the topology while holding a table. All changes need the topology, so each one is atomic.
// These are std locks on purpose: a guard held across an await makes the future `!Send`, so that
// it does not compile, and a task cannot wait for a lock that it already holds across an await.

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum BucketId {
    /// The pool that a client named in its POOL_HELLO.
    Pool(u64),
    /// Of the one stream with this ID, until its POOL_HELLO arrives. Streams without one must not
    /// share a bucket, as they may be of different pools, whose sessions have the same IDs.
    Provisional(u64),
}

type PoolBucketKey = (IpAddr, BucketId);

struct ServerStreamHandle {
    id: u64,
    direction: StreamDirection,
    created_at: Instant,
    peer_ip: IpAddr,
    sock: Arc<Socket>,
    fec: Option<Arc<Fec>>,
    /// The first bucket of the stream, see [`ServerStreamHandle::bucket`].
    bucket_slot: OnceLock<Arc<ClientPoolBucket>>,
    hello_received: AtomicBool,
    hello_notify: Arc<Notify>,
    last_rx_sec: AtomicU64,
    drain_deadline_sec: AtomicU64,
    draining: AtomicBool,
    cancel: CancellationToken,
}

impl ServerStreamHandle {
    fn is_selectable(&self) -> bool {
        !self.draining.load(Ordering::Acquire) && !self.cancel.is_cancelled()
    }

    async fn send_mux_frame(&self, session_id: u32, kind: FrameKind, payload: &[u8]) -> bool {
        let mut buf = mux::encode_with_headroom(HEADROOM, session_id, kind, payload);
        fec::send_datagram(&self.sock, self.fec.as_deref(), &mut buf)
            .await
            .is_some()
    }

    /// The bucket that the stream is in now, without locking.
    fn bucket(&self) -> Option<Arc<ClientPoolBucket>> {
        self.bucket_slot.get().map(ClientPoolBucket::current)
    }
}

struct ServerPeer {
    session_id: u32,
    /// Order of creation, the key in [`Topology::sessions`] and [`Topology::unreplied`].
    seq: u64,
    /// The bucket that the session was opened in, to be read through
    /// [`ClientPoolBucket::current`].
    bucket: Arc<ClientPoolBucket>,
    udp_sock: Arc<UdpSocket>,
    active_stream_id: AtomicU64,
    last_seen_sec: AtomicU64,
    last_reply_sec: AtomicU64,
    cancel: CancellationToken,
}

impl Session for ServerPeer {
    fn last_reply(&self) -> u64 {
        self.last_reply_sec.load(Ordering::Acquire)
    }
}

impl ServerPeer {
    /// How recently the session was used, to choose between two of the same client session.
    fn recency(&self) -> (u64, u64) {
        (self.last_seen_sec.load(Ordering::Relaxed), self.seq)
    }

    /// The stream for a reply, preferably the one with the ID `preferred`.
    fn downlink_stream(&self, preferred: u64) -> Option<Arc<ServerStreamHandle>> {
        let bucket = self.bucket.current();
        bucket
            .downlink_stream(preferred, self.session_id)
            .or_else(|| {
                // The streams may just have moved to another bucket.
                let moved = self.bucket.current();
                if Arc::ptr_eq(&bucket, &moved) {
                    return None;
                }
                moved.downlink_stream(preferred, self.session_id)
            })
    }
}

#[derive(Default)]
struct BucketTable {
    streams: HashMap<u64, Arc<ServerStreamHandle>>,
    /// Sorted IDs of the streams that can be selected.
    healthy: Vec<u64>,
    peers: HashMap<u32, Arc<ServerPeer>>,
}

impl BucketTable {
    fn recompute_healthy(&mut self) {
        self.healthy.clear();
        let selectable = self.streams.values().filter(|s| s.is_selectable());
        self.healthy.extend(selectable.map(|s| s.id));
        self.healthy.sort_unstable();
    }
}

struct ClientPoolBucket {
    key: PoolBucketKey,
    table: std::sync::RwLock<BucketTable>,
    /// The pool that a provisional bucket was moved into.
    merged_into: OnceLock<Arc<ClientPoolBucket>>,
}

impl ClientPoolBucket {
    fn new(key: PoolBucketKey) -> Arc<Self> {
        Arc::new(Self {
            key,
            table: std::sync::RwLock::default(),
            merged_into: OnceLock::new(),
        })
    }

    /// This bucket, or the one that it was moved into, which is never moved itself.
    fn current(self: &Arc<Self>) -> Arc<Self> {
        self.merged_into.get().unwrap_or(self).clone()
    }

    fn table(&self) -> RwLockReadGuard<'_, BucketTable> {
        self.table.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the topology to show that it is locked.
    fn table_mut<'a>(&'a self, _: &Topology) -> RwLockWriteGuard<'a, BucketTable> {
        self.table.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn peer(&self, session_id: u32) -> Option<Arc<ServerPeer>> {
        self.table().peers.get(&session_id).cloned()
    }

    /// The preferred stream, another one if it cannot be selected, or else the preferred one even
    /// while draining, as the client still reads it.
    fn downlink_stream(&self, preferred: u64, session_id: u32) -> Option<Arc<ServerStreamHandle>> {
        let table = self.table();
        let preferred = table.streams.get(&preferred);
        let sticky = || {
            let id = mux::select_sticky_stream_by_id(session_id, &table.healthy)?;
            table.streams.get(&id).filter(|s| s.is_selectable())
        };
        preferred
            .filter(|s| s.is_selectable())
            .or_else(sticky)
            .or_else(|| preferred.filter(|s| !s.cancel.is_cancelled()))
            .cloned()
    }
}

/// Everything that changes when streams or sessions come and go.
#[derive(Default)]
struct Topology {
    closed: bool,
    buckets: HashMap<PoolBucketKey, Arc<ClientPoolBucket>>,
    /// Latest confirmed `pool_id` per peer IP so reverse/auto counts ignore dying buckets from a
    /// previous client restart.
    active_pool_by_peer: HashMap<IpAddr, u64>,
    unassigned: HashMap<u64, Arc<ServerStreamHandle>>,
    /// All sessions, in order of creation.
    sessions: BTreeMap<u64, Arc<ServerPeer>>,
    /// Those without a reply yet.
    unreplied: BTreeMap<u64, Arc<ServerPeer>>,
    next_seq: u64,
    next_idle_scan_sec: u64,
    counters: SessionCounters,
}

impl Topology {
    fn bucket(&mut self, key: PoolBucketKey) -> Arc<ClientPoolBucket> {
        self.buckets
            .entry(key)
            .or_insert_with(|| ClientPoolBucket::new(key))
            .clone()
    }

    /// Closes a session that is not in the table of a bucket anymore.
    fn forget(&mut self, peer: &ServerPeer) {
        self.sessions.remove(&peer.seq);
        self.unreplied.remove(&peer.seq);
        peer.cancel.cancel();
    }

    fn close_session(&mut self, peer: &Arc<ServerPeer>) {
        let bucket = peer.bucket.current();
        {
            let mut table = bucket.table_mut(self);
            if let Entry::Occupied(entry) = table.peers.entry(peer.session_id)
                && Arc::ptr_eq(entry.get(), peer)
            {
                entry.remove();
            }
        }
        self.forget(peer);
    }

    /// The session to close for a new one. `Err` if there is no room, and none can be closed.
    fn make_room(
        &mut self,
        limits: &SessionLimits,
        now_sec: u64,
    ) -> Result<Option<Arc<ServerPeer>>, ()> {
        if self.sessions.len() < limits.max {
            return Ok(None);
        }
        pick_victim(
            limits,
            self.sessions.values(),
            &self.unreplied,
            &mut self.next_idle_scan_sec,
            now_sec,
        )
        .map(Some)
        .ok_or(())
    }
}

struct ServerPoolState {
    topology: std::sync::Mutex<Topology>,
    limits: SessionLimits,
    /// One for each session socket, held until the task that reads it ends.
    session_permits: Arc<Semaphore>,
    metrics: Arc<Metrics>,
    control: Option<Arc<PoolControl>>,
    bridge_rx_tx: Option<mpsc::Sender<Vec<u8>>>,
    replenish_notify: Notify,
}

impl ServerPoolState {
    fn new(
        metrics: Arc<Metrics>,
        limits: SessionLimits,
        control: Option<Arc<PoolControl>>,
        bridge_rx_tx: Option<mpsc::Sender<Vec<u8>>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            topology: std::sync::Mutex::default(),
            limits,
            session_permits: Arc::new(Semaphore::new(limits.max + SESSION_PERMIT_SLACK)),
            metrics,
            control,
            bridge_rx_tx,
            replenish_notify: Notify::new(),
        })
    }

    fn is_paused(&self) -> bool {
        self.control.as_ref().is_some_and(|c| c.is_paused())
    }

    fn pick_coordinated_stream(&self, session_id: u32) -> Option<Arc<ServerStreamHandle>> {
        let topology = self.lock();
        // Prefer an active pool bucket; fall back to any bucket that has healthy streams.
        for (&peer_ip, &pool_id) in &topology.active_pool_by_peer {
            if let Some(bucket) = topology.buckets.get(&(peer_ip, BucketId::Pool(pool_id))) {
                let table = bucket.table();
                let target_id = if session_id == 0 {
                    table.healthy.first().copied()
                } else {
                    mux::select_sticky_stream_by_id(session_id, &table.healthy)
                };
                if let Some(sid) = target_id
                    && let Some(stream) = table.streams.get(&sid)
                    && stream.is_selectable()
                {
                    return Some(stream.clone());
                }
            }
        }
        for bucket in topology.buckets.values() {
            let table = bucket.table();
            let target_id = if session_id == 0 {
                table.healthy.first().copied()
            } else {
                mux::select_sticky_stream_by_id(session_id, &table.healthy)
            };
            if let Some(sid) = target_id
                && let Some(stream) = table.streams.get(&sid)
                && stream.is_selectable()
            {
                return Some(stream.clone());
            }
        }
        None
    }

    fn lock(&self) -> MutexGuard<'_, Topology> {
        self.topology.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// With the topology locked, so that older numbers cannot overwrite newer ones.
    fn publish_streams(&self, topology: &Topology) {
        let (mut healthy, mut draining, mut provisional, mut fwd_healthy, mut rev_healthy) =
            (0, 0, 0, 0, 0);
        for bucket in topology.buckets.values() {
            let table = bucket.table();
            healthy += table.healthy.len();
            for s in table.streams.values() {
                if s.is_selectable() {
                    match s.direction {
                        StreamDirection::Forward => fwd_healthy += 1,
                        StreamDirection::Reverse => rev_healthy += 1,
                    }
                } else if s.draining.load(Ordering::Acquire) && !s.cancel.is_cancelled() {
                    draining += 1;
                }
            }
            if matches!(bucket.key.1, BucketId::Provisional(_)) {
                provisional += table.streams.len();
            }
        }
        if let Some(ref ctrl) = self.control {
            ctrl.set_healthy_streams(healthy);
        } else {
            self.metrics.set_stream_counts(healthy, draining);
        }
        self.metrics.set_stream_directions(fwd_healthy, rev_healthy);
        self.metrics.set_provisional_streams(provisional);
    }

    /// Returns `(total_healthy, forward_healthy, reverse_healthy)` for the active pool bucket of
    /// `peer_ip` (ignoring stale buckets from prior client restarts).
    fn active_bucket_counts(&self, peer_ip: IpAddr) -> (usize, usize, usize) {
        let topology = self.lock();
        let Some(&pool_id) = topology.active_pool_by_peer.get(&peer_ip) else {
            return (0, 0, 0);
        };
        let Some(bucket) = topology.buckets.get(&(peer_ip, BucketId::Pool(pool_id))) else {
            return (0, 0, 0);
        };
        let table = bucket.table();
        let (mut fwd, mut rev) = (0usize, 0usize);
        for s in table.streams.values() {
            if s.is_selectable() {
                match s.direction {
                    StreamDirection::Forward => fwd += 1,
                    StreamDirection::Reverse => rev += 1,
                }
            }
        }
        (fwd + rev, fwd, rev)
    }

    fn oldest_healthy_reverse_stream(&self, peer_ip: IpAddr) -> Option<Arc<ServerStreamHandle>> {
        let topology = self.lock();
        let &pool_id = topology.active_pool_by_peer.get(&peer_ip)?;
        let bucket = topology.buckets.get(&(peer_ip, BucketId::Pool(pool_id)))?;
        let table = bucket.table();
        table
            .streams
            .values()
            .filter(|s| s.is_selectable() && s.direction == StreamDirection::Reverse)
            .min_by_key(|s| s.created_at)
            .cloned()
    }

    fn publish_sessions(&self, topology: &Topology) {
        publish_sessions(
            &self.metrics,
            topology.sessions.len(),
            topology.unreplied.len(),
            topology.counters,
        );
    }

    /// Returns false if the server is shutting down.
    fn register_unassigned(&self, stream: &Arc<ServerStreamHandle>) -> bool {
        let mut topology = self.lock();
        if topology.closed || stream.cancel.is_cancelled() {
            return false;
        }
        topology.unassigned.insert(stream.id, stream.clone());
        true
    }

    /// The bucket of `stream`, which is put in one first if needed. With the pool ID from a
    /// POOL_HELLO, that is the bucket of the pool, which a provisional one is moved into. `None`
    /// if the stream is closed.
    fn bind_stream(
        &self,
        stream: &Arc<ServerStreamHandle>,
        pool_id: Option<u64>,
    ) -> Option<Arc<ClientPoolBucket>> {
        if pool_id.is_none()
            && let Some(bucket) = stream.bucket()
        {
            return Some(bucket);
        }

        // Dropped after the lock, as this can close sockets.
        let mut replaced = Vec::new();
        let mut topology = self.lock();
        if topology.closed || stream.cancel.is_cancelled() {
            return None;
        }
        let bucket = match (stream.bucket(), pool_id) {
            (Some(bucket), None) => return Some(bucket),
            (Some(bucket), Some(pool_id)) => match bucket.key.1 {
                BucketId::Pool(current) => {
                    if current != pool_id {
                        debug!(
                            "Ignoring another pool ID on pool stream #{}: {pool_id:#x}",
                            stream.id
                        );
                    }
                    return Some(bucket);
                }
                BucketId::Provisional(_) => {
                    promote(&mut topology, stream, &bucket, pool_id, &mut replaced)
                }
            },
            (None, pool_id) => {
                topology.unassigned.remove(&stream.id)?;
                let id = pool_id.map_or(BucketId::Provisional(stream.id), BucketId::Pool);
                let bucket = topology.bucket((stream.peer_ip, id));
                {
                    let mut table = bucket.table_mut(&topology);
                    table.streams.insert(stream.id, stream.clone());
                    table.recompute_healthy();
                }
                // Only now, as others read this without the lock.
                let _ = stream.bucket_slot.set(bucket.clone());
                bucket
            }
        };
        if let Some(pid) = pool_id {
            topology.active_pool_by_peer.insert(stream.peer_ip, pid);
            stream.hello_received.store(true, Ordering::Release);
            stream.hello_notify.notify_waiters();
        }
        self.publish_streams(&topology);
        self.publish_sessions(&topology);
        debug!("Pool stream #{} is in {:?}", stream.id, bucket.key);
        Some(bucket)
    }

    fn mark_draining(&self, stream: &Arc<ServerStreamHandle>) {
        stream.draining.store(true, Ordering::Release);
        let _ = stream.drain_deadline_sec.compare_exchange(
            0,
            now_epoch_secs() + SERVER_DRAIN_EXPIRY_SECS,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        self.bind_stream(stream, None);
        let topology = self.lock();
        if let Some(bucket) = stream.bucket() {
            bucket.table_mut(&topology).recompute_healthy();
        }
        self.publish_streams(&topology);
    }

    fn remove_stream(&self, stream: &Arc<ServerStreamHandle>) {
        // Dropped after the lock, as this can close sockets.
        let mut closed = Vec::new();
        let mut topology = self.lock();
        stream.cancel.cancel();
        topology.unassigned.remove(&stream.id);
        if let Some(bucket) = stream.bucket() {
            // No other stream can reach the sessions of a provisional bucket. Those of a pool
            // stay, as it may connect again.
            let provisional = matches!(bucket.key.1, BucketId::Provisional(_));
            {
                let mut table = bucket.table_mut(&topology);
                table.streams.remove(&stream.id);
                table.recompute_healthy();
                if provisional {
                    closed.extend(table.peers.drain().map(|(_, peer)| peer));
                }
            }
            for peer in &closed {
                topology.forget(peer);
            }
            if provisional {
                topology.buckets.remove(&bucket.key);
            }
        }
        self.publish_streams(&topology);
        self.publish_sessions(&topology);
        drop(topology);
        stream.hello_notify.notify_waiters();
        self.replenish_notify.notify_one();
    }

    fn reap_idle(&self, ttl_secs: u64, now_sec: u64) {
        // Declared before the lock, so dropped after it, as this can close sockets.
        let expired: Vec<_>;
        let mut topology = self.lock();
        expired = topology
            .sessions
            .values()
            .filter(|p| now_sec.saturating_sub(p.last_seen_sec.load(Ordering::Relaxed)) > ttl_secs)
            .cloned()
            .collect();
        for peer in &expired {
            topology.close_session(peer);
        }
        topology.buckets.retain(|_, bucket| {
            let table = bucket.table();
            !table.streams.is_empty() || !table.peers.is_empty()
        });
        self.publish_sessions(&topology);
    }

    fn shutdown_all(&self) {
        // Dropped after the lock, as this can close sockets.
        let mut streams = Vec::new();
        let mut peers = Vec::new();
        let mut topology = self.lock();
        topology.closed = true;
        streams.extend(topology.unassigned.drain().map(|(_, s)| s));
        let buckets = std::mem::take(&mut topology.buckets);
        for bucket in buckets.values() {
            let table = std::mem::take(&mut *bucket.table_mut(&topology));
            streams.extend(table.streams.into_values());
            peers.extend(table.peers.into_values());
        }
        for stream in &streams {
            stream.cancel.cancel();
            stream.hello_notify.notify_waiters();
        }
        for peer in &peers {
            topology.forget(peer);
        }
        self.publish_streams(&topology);
        self.publish_sessions(&topology);
    }

    /// Opens a session, or returns the one that was opened in the meantime. `None` if it is
    /// refused, or the stream is closed. The sender can try again with its next datagram.
    ///
    /// Nothing here waits, so a task that is stopped cannot leave half of it behind.
    fn open_session(
        self: &Arc<Self>,
        stream: &Arc<ServerStreamHandle>,
        session_id: u32,
        remote_addr: SocketAddr,
        fwmark: Option<u32>,
        now_sec: u64,
    ) -> Option<Arc<ServerPeer>> {
        // Both checks come before the socket, and neither closes a session, so that nothing is
        // lost if the socket cannot be opened.
        let permit = self.session_permits.clone().try_acquire_owned().ok();
        {
            let mut topology = self.lock();
            if permit.is_none() || topology.make_room(&self.limits, now_sec).is_err() {
                topology.counters.rejected += 1;
                self.publish_sessions(&topology);
                return None;
            }
        }
        let udp_sock = match connect_udp_ephemeral_now(remote_addr, fwmark) {
            Ok(sock) => Arc::new(sock),
            Err(e) => {
                error!("Unable to open a UDP socket for session {session_id}: {e}");
                return None;
            }
        };
        let (peer, inserted) = self.commit_session(stream, session_id, udp_sock, now_sec)?;
        if inserted {
            tokio::spawn(server_peer_return_loop(self.clone(), peer.clone(), permit?));
        }
        Some(peer)
    }

    /// Adds a session to the bucket of `stream`, and returns whether it is new.
    fn commit_session(
        &self,
        stream: &Arc<ServerStreamHandle>,
        session_id: u32,
        udp_sock: Arc<UdpSocket>,
        now_sec: u64,
    ) -> Option<(Arc<ServerPeer>, bool)> {
        // Declared before the lock, so dropped after it, as this can close a socket.
        let victim;
        let mut topology = self.lock();
        if topology.closed {
            return None;
        }
        let bucket = stream.bucket()?;
        {
            let table = bucket.table();
            // A bucket with a stream cannot be removed while the topology is locked.
            if !table
                .streams
                .get(&stream.id)
                .is_some_and(|s| Arc::ptr_eq(s, stream))
            {
                return None;
            }
            if let Some(peer) = table.peers.get(&session_id) {
                peer.last_seen_sec.store(now_sec, Ordering::Relaxed);
                return Some((peer.clone(), false));
            }
        }
        victim = match topology.make_room(&self.limits, now_sec) {
            Ok(victim) => victim,
            Err(()) => {
                topology.counters.rejected += 1;
                self.publish_sessions(&topology);
                return None;
            }
        };
        if let Some(victim) = &victim {
            topology.counters.count_eviction(victim.last_reply() != 0);
            topology.close_session(victim);
        }

        let active = bucket.downlink_stream(stream.id, session_id);
        let seq = topology.next_seq;
        topology.next_seq += 1;
        let peer = Arc::new(ServerPeer {
            session_id,
            seq,
            bucket: bucket.clone(),
            udp_sock,
            active_stream_id: AtomicU64::new(active.map_or(stream.id, |s| s.id)),
            last_seen_sec: AtomicU64::new(now_sec),
            last_reply_sec: AtomicU64::new(0),
            cancel: CancellationToken::new(),
        });
        bucket
            .table_mut(&topology)
            .peers
            .insert(session_id, peer.clone());
        topology.sessions.insert(seq, peer.clone());
        topology.unreplied.insert(seq, peer.clone());
        self.publish_sessions(&topology);
        Some((peer, true))
    }

    fn note_reply(&self, peer: &ServerPeer, now_sec: u64) {
        peer.last_seen_sec.store(now_sec, Ordering::Relaxed);
        let previous = peer.last_reply_sec.load(Ordering::Relaxed);
        if previous != now_sec {
            peer.last_reply_sec.store(now_sec, Ordering::Release);
        }
        if previous == 0 {
            let mut topology = self.lock();
            topology.unreplied.remove(&peer.seq);
            self.publish_sessions(&topology);
        }
    }
}

/// Moves `stream`, the only one of the provisional bucket `from`, and its sessions into its pool.
fn promote(
    topology: &mut Topology,
    stream: &Arc<ServerStreamHandle>,
    from: &Arc<ClientPoolBucket>,
    pool_id: u64,
    replaced: &mut Vec<Arc<ServerPeer>>,
) -> Arc<ClientPoolBucket> {
    let to = topology.bucket((stream.peer_ip, BucketId::Pool(pool_id)));
    let moved = std::mem::take(&mut from.table_mut(topology).peers);
    {
        let mut table = to.table_mut(topology);
        table.streams.insert(stream.id, stream.clone());
        table.recompute_healthy();
        for (session_id, peer) in moved {
            match table.peers.entry(session_id) {
                Entry::Vacant(entry) => {
                    entry.insert(peer);
                }
                // The same session of the same client, so keep the one it used last.
                Entry::Occupied(mut entry) => {
                    replaced.push(if peer.recency() > entry.get().recency() {
                        entry.insert(peer)
                    } else {
                        peer
                    });
                }
            }
        }
    }
    // In this order, replies always find the stream: in `from`, or after this in `to`.
    let _ = from.merged_into.set(to.clone());
    {
        let mut table = from.table_mut(topology);
        table.streams.remove(&stream.id);
        table.recompute_healthy();
    }
    topology.buckets.remove(&from.key);
    for peer in replaced.iter() {
        topology.forget(peer);
    }
    to
}

/// Runs `wytunnel_server` in persistent multi-stream pool multiplexing mode (backward-compatible
/// forward-only entry point).
#[allow(clippy::too_many_arguments)]
pub async fn run_server_pool(
    stack: Stack,
    remote_addr: SocketAddr,
    fec_config: Option<FecConfig>,
    keepalive: KeepaliveConfig,
    handshake: HandshakeSpec,
    filter_handshake: bool,
    fwmark: Option<u32>,
    client_ttl: Duration,
    metrics: Arc<Metrics>,
    shutdown: CancellationToken,
) -> io::Result<()> {
    run_server_pool_with_config(
        stack,
        remote_addr,
        ServerPoolConfig {
            connect_mode: ConnectMode::Forward,
            reverse_remote: None,
            pool_size: 0,
            rotate_interval: Duration::ZERO,
            rotate_drain: Duration::from_secs(5),
            stagger_min: Duration::from_millis(150),
            stagger_max: Duration::from_millis(300),
            client_ttl,
            auto_preferred: StreamDirection::Forward,
            auto_failover_delay: Duration::from_secs(15),
            auto_failback: true,
            auto_failback_probe: Duration::from_secs(120),
            canary_observe: DEFAULT_CANARY_OBSERVE,
            hello_wait_timeout: DEFAULT_SERVER_HELLO_WAIT_TIMEOUT,
            fec: fec_config,
            keepalive,
            handshake,
            filter_handshake,
            fwmark,
            merges: false,
        },
        metrics,
        shutdown,
    )
    .await
}

/// Runs `wytunnel_server` in persistent multi-stream pool multiplexing mode (`forward`, `reverse`,
/// or `auto`).
pub async fn run_server_pool_with_config(
    stack: Stack,
    remote_addr: SocketAddr,
    cfg: ServerPoolConfig,
    metrics: Arc<Metrics>,
    shutdown: CancellationToken,
) -> io::Result<()> {
    run_server_pool_inner(stack, remote_addr, cfg, metrics, None, shutdown).await
}

/// Runs `wytunnel_server` symmetric FakeTCP pool as a coordinated mux-frame leg.
pub async fn run_server_pool_coordinated(
    stack: Stack,
    remote_addr: SocketAddr,
    cfg: ServerPoolConfig,
    metrics: Arc<Metrics>,
    bridge: PoolFrameBridge,
    shutdown: CancellationToken,
) -> io::Result<()> {
    run_server_pool_inner(stack, remote_addr, cfg, metrics, Some(bridge), shutdown).await
}

async fn run_server_pool_inner(
    stack: Stack,
    remote_addr: SocketAddr,
    cfg: ServerPoolConfig,
    metrics: Arc<Metrics>,
    bridge: Option<PoolFrameBridge>,
    shutdown: CancellationToken,
) -> io::Result<()> {
    metrics.set_connect_mode(cfg.connect_mode);
    let (dialer, mut listener) = stack.split();
    let next_stream_id = Arc::new(AtomicU64::new(1));
    let (control, bridge_tx_rx, bridge_rx_tx) = match bridge {
        Some(b) => (Some(b.control), Some(b.tx_rx), Some(b.rx_tx)),
        None => (None, None, None),
    };
    let server_state = ServerPoolState::new(metrics, SERVER_LIMITS, control, bridge_rx_tx);
    let cfg = Arc::new(cfg);

    // Coordinated TX loop: send coordinator mux frames over the active FakeTCP pool bucket.
    if let Some(mut tx_rx) = bridge_tx_rx {
        let ss = server_state.clone();
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let mut buf = Vec::with_capacity(HEADROOM + MUX_HEADER_LEN + MAX_PACKET_LEN);
            loop {
                let frame = tokio::select! {
                    res = tx_rx.recv() => match res {
                        Some(f) => f,
                        None => return,
                    },
                    _ = sd.cancelled() => return,
                };
                if frame.len() < MUX_HEADER_LEN {
                    continue;
                }
                let session_id = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
                let Some(stream) = ss.pick_coordinated_stream(session_id) else {
                    continue;
                };
                buf.clear();
                buf.resize(HEADROOM, 0);
                buf.extend_from_slice(&frame);
                if fec::send_datagram(&stream.sock, stream.fec.as_deref(), &mut buf)
                    .await
                    .is_none()
                {
                    ss.remove_stream(&stream);
                }
            }
        });
    }

    let stream_idle_secs = match cfg.connect_mode {
        ConnectMode::Forward => cfg.keepalive.time.map_or(SERVER_MIN_STREAM_IDLE_SECS, |t| {
            t.as_secs()
                .saturating_mul(3)
                .max(SERVER_MIN_STREAM_IDLE_SECS)
        }),
        ConnectMode::Reverse | ConnectMode::Auto => {
            cfg.keepalive.time.map_or(SERVER_MIN_STREAM_IDLE_SECS, |t| {
                let retries_window = cfg
                    .keepalive
                    .interval
                    .as_secs()
                    .saturating_mul(u64::from(cfg.keepalive.retries));
                t.as_secs()
                    .saturating_add(retries_window)
                    .saturating_add(10)
                    .max(SERVER_BIDIR_MIN_STREAM_IDLE_SECS)
            })
        }
    };

    info!(
        "Starting WyTunnel server in --pool-mode (connect_mode={}, target={}, pool_size={}, client_ttl={:?}, stream_idle_timeout={}s)",
        cfg.connect_mode.as_str(),
        remote_addr,
        cfg.pool_size,
        cfg.client_ttl,
        stream_idle_secs
    );

    // Idle peer + empty bucket reaper.
    {
        let ss = server_state.clone();
        let ttl_secs = cfg.client_ttl.as_secs();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut ticker = time::interval(Duration::from_secs(30));
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        ss.reap_idle(ttl_secs, now_epoch_secs());
                    }
                    _ = shutdown.cancelled() => return,
                }
            }
        });
    }

    // Reverse dialer / maintainer (active in `reverse` and `auto`).
    if let Some(bridge_addr) = cfg.reverse_remote
        && cfg.pool_size > 0
        && matches!(cfg.connect_mode, ConnectMode::Reverse | ConnectMode::Auto)
    {
        let dialer = dialer.clone();
        let ss = server_state.clone();
        let next_id = next_stream_id.clone();
        let cfg = cfg.clone();
        let shutdown = shutdown.clone();
        let is_reserve =
            cfg.connect_mode == ConnectMode::Auto && cfg.auto_preferred == StreamDirection::Forward;
        tokio::spawn(async move {
            let mut backoff = Duration::from_millis(200);
            let mut degraded_since: Option<Instant> = None;
            loop {
                if shutdown.is_cancelled() {
                    return;
                }
                if let Some(ref ctrl) = ss.control
                    && ctrl.is_paused()
                {
                    let wake = ctrl.notified_wake();
                    tokio::pin!(wake);
                    wake.as_mut().enable();
                    if ctrl.is_paused() && !ctrl.take_canary() {
                        tokio::select! {
                            _ = wake => {}
                            _ = shutdown.cancelled() => return,
                        }
                        continue;
                    }
                    if !ctrl.is_paused() {
                        continue;
                    }
                    let _ = open_server_reverse_stream(
                        &dialer,
                        bridge_addr,
                        remote_addr,
                        &next_id,
                        &ss,
                        &cfg,
                        stream_idle_secs,
                        &shutdown,
                    )
                    .await;
                    continue;
                }
                let (active_total, _fwd, _rev) = ss.active_bucket_counts(bridge_addr.ip());
                if active_total < cfg.pool_size {
                    if is_reserve {
                        let since = *degraded_since.get_or_insert_with(Instant::now);
                        let elapsed = since.elapsed();
                        if elapsed < cfg.auto_failover_delay {
                            let wait =
                                (cfg.auto_failover_delay - elapsed).min(Duration::from_millis(250));
                            tokio::select! {
                                _ = time::sleep(wait) => {}
                                _ = shutdown.cancelled() => return,
                            }
                            continue;
                        }
                    }
                    let jitter = random_jitter_duration(cfg.stagger_min, cfg.stagger_max);
                    if !jitter.is_zero() {
                        tokio::select! {
                            _ = time::sleep(jitter) => {}
                            _ = shutdown.cancelled() => return,
                        }
                    }
                    let (recheck_total, _, _) = ss.active_bucket_counts(bridge_addr.ip());
                    if recheck_total >= cfg.pool_size {
                        degraded_since = None;
                        continue;
                    }
                    match open_server_reverse_stream(
                        &dialer,
                        bridge_addr,
                        remote_addr,
                        &next_id,
                        &ss,
                        &cfg,
                        stream_idle_secs,
                        &shutdown,
                    )
                    .await
                    {
                        Some(handle) => {
                            info!(
                                "Established reverse pool stream #{} to {bridge_addr}",
                                handle.id
                            );
                            backoff = Duration::from_millis(200);
                            continue;
                        }
                        None => {
                            warn!(
                                "Failed to open reverse pool stream to {bridge_addr}, retrying in {:?}",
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
                } else {
                    degraded_since = None;
                }

                tokio::select! {
                    _ = ss.replenish_notify.notified() => {}
                    _ = time::sleep(Duration::from_secs(1)) => {}
                    _ = shutdown.cancelled() => return,
                }
            }
        });
    }

    // Reverse rotator (rotates only server-initiated reverse streams).
    if let Some(bridge_addr) = cfg.reverse_remote
        && cfg.pool_size > 0
        && !cfg.rotate_interval.is_zero()
        && matches!(cfg.connect_mode, ConnectMode::Reverse | ConnectMode::Auto)
    {
        let dialer = dialer.clone();
        let ss = server_state.clone();
        let next_id = next_stream_id.clone();
        let cfg = cfg.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            loop {
                let wait = jittered_rotation_interval(cfg.rotate_interval);
                tokio::select! {
                    _ = time::sleep(wait) => {}
                    _ = shutdown.cancelled() => return,
                }
                if ss.is_paused() {
                    continue;
                }
                let (active_total, _, rev_count) = ss.active_bucket_counts(bridge_addr.ip());
                if active_total < cfg.pool_size || rev_count == 0 {
                    continue;
                }
                let Some(oldest) = ss.oldest_healthy_reverse_stream(bridge_addr.ip()) else {
                    continue;
                };
                info!(
                    "Scheduled reverse pool rotation: opening replacement for oldest reverse stream #{}",
                    oldest.id
                );
                let Some(new_stream) = open_server_reverse_stream(
                    &dialer,
                    bridge_addr,
                    remote_addr,
                    &next_id,
                    &ss,
                    &cfg,
                    stream_idle_secs,
                    &shutdown,
                )
                .await
                else {
                    warn!("Scheduled reverse pool rotation skipped: unable to open replacement");
                    continue;
                };

                ss.mark_draining(&oldest);
                let _ = oldest.send_mux_frame(0, FrameKind::DrainNotice, &[]).await;
                info!(
                    "Reverse pool rotation: replacement #{} live, draining stream #{} for {:?}",
                    new_stream.id, oldest.id, cfg.rotate_drain
                );
                tokio::select! {
                    _ = time::sleep(cfg.rotate_drain) => {}
                    _ = oldest.cancel.cancelled() => {}
                    _ = shutdown.cancelled() => return,
                }
                ss.remove_stream(&oldest);
                ss.metrics.inc_rotations();
            }
        });
    }

    // Two-phase canary failback on server (`auto` with `preferred == Reverse` and `auto_failback`).
    if let Some(bridge_addr) = cfg.reverse_remote
        && cfg.pool_size > 0
        && cfg.connect_mode == ConnectMode::Auto
        && cfg.auto_preferred == StreamDirection::Reverse
        && cfg.auto_failback
    {
        let dialer = dialer.clone();
        let ss = server_state.clone();
        let next_id = next_stream_id.clone();
        let cfg = cfg.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut probe_interval = cfg.auto_failback_probe;
            loop {
                tokio::select! {
                    _ = time::sleep(probe_interval) => {}
                    _ = shutdown.cancelled() => return,
                }
                if ss.is_paused() {
                    continue;
                }
                let (_, fwd_count, _) = ss.active_bucket_counts(bridge_addr.ip());
                if fwd_count == 0 {
                    probe_interval = cfg.auto_failback_probe;
                    continue;
                }

                // Phase 1 (Canary): open 1 reverse stream; client arbiter trims 1 forward stream.
                let Some(canary) = open_server_reverse_stream(
                    &dialer,
                    bridge_addr,
                    remote_addr,
                    &next_id,
                    &ss,
                    &cfg,
                    stream_idle_secs,
                    &shutdown,
                )
                .await
                else {
                    probe_interval = next_failback_backoff(probe_interval, cfg.auto_failback_probe);
                    continue;
                };

                let survived = tokio::select! {
                    _ = time::sleep(cfg.canary_observe) => !canary.cancel.is_cancelled() && canary.is_selectable(),
                    _ = canary.cancel.cancelled() => false,
                    _ = shutdown.cancelled() => return,
                };
                if !survived {
                    probe_interval = next_failback_backoff(probe_interval, cfg.auto_failback_probe);
                    warn!(
                        "Reverse auto failback canary stream #{} failed within {:?}; backing off to {:?}",
                        canary.id, cfg.canary_observe, probe_interval
                    );
                    continue;
                }

                // Phase 2 (Bulk): migrate remaining forward streams by opening reverse replacements.
                // Bound iterations by the observed forward stream count so RTT > stagger cannot overshoot.
                probe_interval = cfg.auto_failback_probe;
                let (_, initial_fwd_left, _) = ss.active_bucket_counts(bridge_addr.ip());
                for _ in 0..initial_fwd_left {
                    if shutdown.is_cancelled() {
                        return;
                    }
                    let (_, fwd_left, _) = ss.active_bucket_counts(bridge_addr.ip());
                    if fwd_left == 0 {
                        break;
                    }
                    let jitter = random_jitter_duration(cfg.stagger_min, cfg.stagger_max);
                    if !jitter.is_zero() {
                        tokio::select! {
                            _ = time::sleep(jitter) => {}
                            _ = shutdown.cancelled() => return,
                        }
                    }
                    if open_server_reverse_stream(
                        &dialer,
                        bridge_addr,
                        remote_addr,
                        &next_id,
                        &ss,
                        &cfg,
                        stream_idle_secs,
                        &shutdown,
                    )
                    .await
                    .is_none()
                    {
                        probe_interval =
                            next_failback_backoff(probe_interval, cfg.auto_failback_probe);
                        break;
                    }
                }
            }
        });
    }

    // Forward stream acceptor (active in `forward` and `auto`; in `reverse` just awaits shutdown).
    if cfg.connect_mode == ConnectMode::Reverse {
        shutdown.cancelled().await;
        info!("Shutting down server pool");
        server_state.shutdown_all();
        return Ok(());
    }

    loop {
        let sock = tokio::select! {
            s = listener.accept() => s,
            _ = shutdown.cancelled() => {
                info!("Shutting down server pool");
                server_state.shutdown_all();
                return Ok(());
            }
        };

        let id = next_stream_id.fetch_add(1, Ordering::Relaxed);
        let peer_ip = sock.remote_addr().ip();
        info!("Accepted pool stream #{id}: {sock}");

        let ss = server_state.clone();
        let cfg = cfg.clone();
        let shutdown_child = shutdown.clone();
        tokio::spawn(async move {
            let hs_role = PeerRole::for_tcp_initiator(false);
            if let Some(ref p) = cfg.handshake.build_outgoing(hs_role) {
                if sock.send(p).await.is_none() {
                    error!("Failed to send server handshake packet on pool stream #{id}");
                    return;
                }
                debug!(
                    "Sent {} server handshake packet ({} bytes) on pool stream #{id}",
                    cfg.handshake.mode_name(),
                    p.len()
                );
            }

            let fec = cfg
                .fec
                .map(|c| Arc::new(Fec::new(c, format!("srv-pool#{id} {sock}"))));
            let handle = Arc::new(ServerStreamHandle {
                id,
                direction: StreamDirection::Forward,
                created_at: Instant::now(),
                peer_ip,
                sock: Arc::new(sock),
                fec: fec.clone(),
                bucket_slot: OnceLock::new(),
                hello_received: AtomicBool::new(false),
                hello_notify: Arc::new(Notify::new()),
                last_rx_sec: AtomicU64::new(now_epoch_secs()),
                drain_deadline_sec: AtomicU64::new(0),
                draining: AtomicBool::new(false),
                cancel: CancellationToken::new(),
            });

            if !ss.register_unassigned(&handle) {
                return;
            }

            spawn_server_stream_tasks(
                handle,
                ss,
                remote_addr,
                cfg.fwmark,
                cfg.handshake.clone(),
                cfg.filter_handshake,
                hs_role,
                stream_idle_secs,
                shutdown_child,
            );
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_server_stream_tasks(
    handle: Arc<ServerStreamHandle>,
    ss: Arc<ServerPoolState>,
    remote_addr: SocketAddr,
    fwmark: Option<u32>,
    hs_spec: HandshakeSpec,
    filter_handshake: bool,
    hs_role: PeerRole,
    stream_idle_secs: u64,
    shutdown_child: CancellationToken,
) {
    if let Some(ref fec_arc) = handle.fec {
        let h = handle.clone();
        let f = fec_arc.clone();
        let ss_fec = ss.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = f.run_flusher(&h.sock) => ss_fec.remove_stream(&h),
                _ = h.cancel.cancelled() => {}
            }
        });
    }

    let matcher = if filter_handshake {
        Some(HandshakeMatcher::new(hs_spec, hs_role))
    } else {
        None
    };
    tokio::spawn(async move {
        server_pool_stream_rx(
            handle.clone(),
            ss.clone(),
            remote_addr,
            fwmark,
            filter_handshake,
            matcher,
            stream_idle_secs,
            shutdown_child,
        )
        .await;
        ss.remove_stream(&handle);
    });
}

#[allow(clippy::too_many_arguments)]
async fn open_server_reverse_stream(
    dialer: &StackDialer,
    bridge_addr: SocketAddr,
    remote_addr: SocketAddr,
    next_stream_id: &Arc<AtomicU64>,
    ss: &Arc<ServerPoolState>,
    cfg: &Arc<ServerPoolConfig>,
    stream_idle_secs: u64,
    shutdown: &CancellationToken,
) -> Option<Arc<ServerStreamHandle>> {
    let sock = dialer.connect_merging(bridge_addr, cfg.merges).await?;
    let id = next_stream_id.fetch_add(1, Ordering::Relaxed);
    let peer_ip = sock.remote_addr().ip();

    // Server initiated SYN -> speaks PeerRole::Client (ClientHello / HTTP GET).
    let hs_role = PeerRole::for_tcp_initiator(true);
    if let Some(ref p) = cfg.handshake.build_outgoing(hs_role) {
        if sock.send(p).await.is_none() {
            error!("Failed to send reverse handshake packet on server stream #{id}");
            return None;
        }
        debug!(
            "Sent {} reverse handshake packet ({} bytes, role={:?}) on server stream #{id}",
            cfg.handshake.mode_name(),
            p.len(),
            hs_role
        );
    }

    let fec = cfg
        .fec
        .map(|c| Arc::new(Fec::new(c, format!("srv-rev-pool#{id} {sock}"))));
    let handle = Arc::new(ServerStreamHandle {
        id,
        direction: StreamDirection::Reverse,
        created_at: Instant::now(),
        peer_ip,
        sock: Arc::new(sock),
        fec,
        bucket_slot: OnceLock::new(),
        hello_received: AtomicBool::new(false),
        hello_notify: Arc::new(Notify::new()),
        last_rx_sec: AtomicU64::new(now_epoch_secs()),
        drain_deadline_sec: AtomicU64::new(0),
        draining: AtomicBool::new(false),
        cancel: CancellationToken::new(),
    });

    if !ss.register_unassigned(&handle) {
        return None;
    }

    spawn_server_stream_tasks(
        handle.clone(),
        ss.clone(),
        remote_addr,
        cfg.fwmark,
        cfg.handshake.clone(),
        cfg.filter_handshake,
        hs_role,
        stream_idle_secs,
        shutdown.clone(),
    );

    // Wait for POOL_HELLO(pool_id) from the bridge so the stream binds to the active bucket.
    {
        let notified = handle.hello_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !handle.hello_received.load(Ordering::Acquire) {
            tokio::select! {
                _ = &mut notified => {}
                _ = time::sleep(cfg.hello_wait_timeout) => {}
                _ = handle.cancel.cancelled() => {}
                _ = shutdown.cancelled() => {}
            }
        }
    }

    if handle.hello_received.load(Ordering::Acquire) && !handle.cancel.is_cancelled() {
        Some(handle)
    } else {
        warn!(
            "Reverse pool stream #{id} to {bridge_addr} did not receive POOL_HELLO within {:?}; closing",
            cfg.hello_wait_timeout
        );
        ss.remove_stream(&handle);
        None
    }
}

#[allow(clippy::too_many_arguments)]
async fn server_pool_stream_rx(
    stream: Arc<ServerStreamHandle>,
    server_state: Arc<ServerPoolState>,
    remote_addr: SocketAddr,
    fwmark: Option<u32>,
    mut filter_handshake: bool,
    handshake_matcher: Option<HandshakeMatcher>,
    stream_idle_secs: u64,
    shutdown: CancellationToken,
) {
    let mut recovered = Vec::new();
    let mut prev_fec_recovered = 0u64;
    let mut prev_fec_lost_groups = 0u64;
    let mut watchdog = time::interval(Duration::from_secs(10));
    watchdog.set_missed_tick_behavior(time::MissedTickBehavior::Delay);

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
            _ = watchdog.tick() => {
                let now = now_epoch_secs();
                let drain_deadline = stream.drain_deadline_sec.load(Ordering::Acquire);
                if drain_deadline != 0 && now >= drain_deadline {
                    info!(
                        "Pool stream #{} drain deadline expired after {SERVER_DRAIN_EXPIRY_SECS}s; closing",
                        stream.id
                    );
                    stream.cancel.cancel();
                    return;
                }
                let last_rx = stream.last_rx_sec.load(Ordering::Relaxed);
                if now.saturating_sub(last_rx) >= stream_idle_secs {
                    info!(
                        "Pool stream #{} idle for >= {stream_idle_secs}s; reaping zombie stream",
                        stream.id
                    );
                    stream.cancel.cancel();
                    return;
                }
                continue;
            }
            _ = stream.cancel.cancelled() => return,
            _ = shutdown.cancelled() => return,
        };

        stream
            .last_rx_sec
            .store(now_epoch_secs(), Ordering::Relaxed);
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
                    handle_server_mux_frame(raw, &stream, &server_state, remote_addr, fwmark).await;
                }
            }
            Some(ref fec) => {
                for raw in datagrams.iter().skip(skip_first) {
                    fec::decode(fec, raw, &mut recovered, |d| {
                        decoded_frames.push(d.to_vec())
                    });
                }
                for frame in &decoded_frames {
                    handle_server_mux_frame(frame, &stream, &server_state, remote_addr, fwmark)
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
        FrameKind::PoolHello => {
            if let Some(pool_id) = mux::decode_u64(mux_frame.payload) {
                server_state.bind_stream(stream, Some(pool_id.max(1)));
            }
        }
        FrameKind::Ping => {
            server_state.bind_stream(stream, None);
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
            server_state.mark_draining(stream);
        }
        FrameKind::Pong => {}
        FrameKind::Data => {
            if let Some(ref bridge_tx) = server_state.bridge_rx_tx {
                let _ = server_state.bind_stream(stream, None);
                let _ = bridge_tx.try_send(frame.to_vec());
                return;
            }
            let Some(bucket) = server_state.bind_stream(stream, None) else {
                return;
            };
            let sid = mux_frame.session_id;
            let now_sec = now_epoch_secs();
            let peer = match bucket.peer(sid) {
                Some(peer) => {
                    peer.last_seen_sec.store(now_sec, Ordering::Relaxed);
                    peer
                }
                None => {
                    let opened =
                        server_state.open_session(stream, sid, remote_addr, fwmark, now_sec);
                    let Some(peer) = opened else {
                        return;
                    };
                    peer
                }
            };
            // Only switch return path onto streams that are healthy and non-draining.
            if stream.is_selectable() {
                let current_id = peer.active_stream_id.load(Ordering::Acquire);
                if current_id != stream.id {
                    peer.active_stream_id.store(stream.id, Ordering::Release);
                    debug!(
                        "Server migrated return path for client session {sid} ({:?}): stream #{current_id} -> #{}",
                        bucket.key, stream.id
                    );
                }
            }

            if let Err(e) = peer.udp_sock.send(mux_frame.payload).await {
                debug!("Unable to forward UDP datagram for session {sid}: {e}");
            } else {
                server_state.metrics.add_rx_packets(1);
            }
        }
        FrameKind::TransportPing
        | FrameKind::TransportPong
        | FrameKind::TransportConfirm
        | FrameKind::TransportRekeyOffer
        | FrameKind::TransportRekeyAck
        | FrameKind::SealedData => {
            if let Some(ref bridge_tx) = server_state.bridge_rx_tx {
                let _ = server_state.bind_stream(stream, None);
                let _ = bridge_tx.try_send(frame.to_vec());
            }
        }
    }
}

/// Holds `_permit` until it ends, and with it the place of its socket.
async fn server_peer_return_loop(
    server_state: Arc<ServerPoolState>,
    peer: Arc<ServerPeer>,
    _permit: OwnedSemaphorePermit,
) {
    let session_id = peer.session_id;
    let mut buf = [0u8; HEADROOM + MUX_HEADER_LEN + MAX_PACKET_LEN];
    loop {
        let size = tokio::select! {
            biased;
            _ = peer.cancel.cancelled() => return,
            res = peer.udp_sock.recv(&mut buf[HEADROOM + MUX_HEADER_LEN..]) => match res {
                Ok(n) => n,
                Err(e) => {
                    debug!("UDP recv error for pool session {session_id}: {e}");
                    continue;
                }
            },
        };

        server_state.note_reply(&peer, now_epoch_secs());
        mux::write_header(&mut buf[HEADROOM..], session_id, FrameKind::Data);

        // The second attempt is for a stream that just failed.
        for _ in 0..2 {
            let current_id = peer.active_stream_id.load(Ordering::Acquire);
            let Some(stream) = peer.downlink_stream(current_id) else {
                break;
            };
            if stream.id != current_id {
                // Unless the client chose another one in the meantime.
                let _ = peer.active_stream_id.compare_exchange(
                    current_id,
                    stream.id,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                debug!(
                    "Server downlink failover for session {session_id}: stream #{current_id} -> #{}",
                    stream.id
                );
            }
            let sent = fec::send_datagram(
                &stream.sock,
                stream.fec.as_deref(),
                &mut buf[..HEADROOM + MUX_HEADER_LEN + size],
            )
            .await;
            if sent.is_some() {
                server_state.metrics.add_tx_packets(1);
                break;
            }
            server_state.remove_stream(&stream);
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
        let dst: IpAddr = "203.0.113.10".parse().unwrap();

        let (sid1, s1) = reg.resolve_or_assign(c1, dst, &[1, 2, 3, 4], 100).unwrap();
        let (sid1_again, s1_again) = reg.resolve_or_assign(c1, dst, &[1, 2, 3, 4], 105).unwrap();
        assert_eq!(sid1, sid1_again);
        assert_eq!(s1, s1_again);
        assert_eq!(reg.note_reply(sid1, 105), Some((c1, dst, true)));

        // Remove pinned stream -> 0ms failover to remaining healthy stream while keeping same session_id!
        let remaining: Vec<u64> = [1u64, 2, 3, 4].into_iter().filter(|&x| x != s1).collect();
        let (sid1_fo, s1_fo) = reg.resolve_or_assign(c1, dst, &remaining, 110).unwrap();
        assert_eq!(sid1_fo, sid1);
        assert_ne!(s1_fo, s1);
        assert!(remaining.contains(&s1_fo));

        let (_sid2, _) = reg.resolve_or_assign(c2, dst, &remaining, 250).unwrap();
        assert_eq!(reg.len(), 2);

        // Lock-free read lookup hits the same pinned stream and fails over via AtomicU64 without &mut.
        assert_eq!(reg.lookup_fast(c1, &remaining, 115), Some((sid1, s1_fo)));
        let remaining2: Vec<u64> = remaining.iter().copied().filter(|&x| x != s1_fo).collect();
        let (sid1_fo2, s1_fo2) = reg.lookup_fast(c1, &remaining2, 120).unwrap();
        assert_eq!(sid1_fo2, sid1);
        assert_ne!(s1_fo2, s1_fo);
        assert!(remaining2.contains(&s1_fo2));
        // Reap idle after 180s: c1 (last_seen=120) stays alive at 300 and expires at 301; c2 (last_seen=250) survives.
        assert_eq!(reg.reap_idle(300, 180), 0);
        assert_eq!(reg.reap_idle(301, 180), 1);
        assert_eq!(reg.len(), 1);
        assert_eq!(reg.note_reply(sid1, 301), None);
    }

    use std::net::Ipv4Addr;
    use wytunnel_faketcp::Merge;
    use wytunnel_faketcp::tun::Tun;

    const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const SERVER_ADDR: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(SERVER_IP, 9000));

    fn stacks() -> (Stack, Stack) {
        let (a, b) = Tun::test_pair(false).unwrap();
        let client = Stack::new(vec![a], CLIENT_IP, None, Merge::Never);
        let mut server = Stack::new(vec![b], SERVER_IP, None, Merge::Never);
        server.listen(SERVER_ADDR.port());
        (client, server)
    }

    /// Fails the test instead of hanging it.
    async fn within<F: Future>(what: &str, future: F) -> F::Output {
        match time::timeout(Duration::from_secs(5), future).await {
            Ok(output) => output,
            Err(_) => panic!("timed out: {what}"),
        }
    }

    fn metric(metrics: &Metrics, name: &str) -> usize {
        let json = metrics.to_json();
        let (_, rest) = json.split_once(&format!("\"{name}\":")).expect(name);
        let end = rest.find([',', '}']).unwrap();
        rest[..end].parse().unwrap()
    }

    /// A pool server in front of a UDP socket that stands in for the upstream UDP peer.
    struct TestServer {
        client: Stack,
        peer_sock: UdpSocket,
        metrics: Arc<Metrics>,
        shutdown: CancellationToken,
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.shutdown.cancel();
        }
    }

    impl TestServer {
        async fn start() -> Self {
            let (client, server) = stacks();
            let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let metrics = Metrics::new("server", "pool", false, None, 0);
            let shutdown = CancellationToken::new();
            tokio::spawn(run_server_pool(
                server,
                peer_sock.local_addr().unwrap(),
                None,
                KeepaliveConfig::default(),
                HandshakeSpec::None,
                false,
                None,
                Duration::from_secs(180),
                metrics.clone(),
                shutdown.clone(),
            ));
            Self {
                client,
                peer_sock,
                metrics,
                shutdown,
            }
        }

        async fn connect(&mut self) -> Socket {
            within("connect", self.client.connect(SERVER_ADDR))
                .await
                .expect("connect")
        }

        /// Sends one datagram and returns the address the upstream UDP peer sees it from.
        async fn source_of(&self, stream: &Socket, session_id: u32) -> SocketAddr {
            send_frame(stream, session_id, FrameKind::Data, b"up").await;
            let mut buf = [0u8; 64];
            within("uplink", self.peer_sock.recv_from(&mut buf))
                .await
                .unwrap()
                .1
        }
    }

    async fn send_frame(stream: &Socket, session_id: u32, kind: FrameKind, payload: &[u8]) {
        let frame = mux::encode_with_headroom(0, session_id, kind, payload);
        stream.send(&frame).await.unwrap();
    }

    async fn send_hello(stream: &Socket, pool_id: u64) {
        send_frame(stream, 0, FrameKind::PoolHello, &pool_id.to_be_bytes()).await;
    }

    #[tokio::test]
    async fn late_hello_moves_a_stream_into_its_pool() {
        let mut server = TestServer::start().await;
        let (first, second) = (server.connect().await, server.connect().await);
        send_frame(&first, 0, FrameKind::Ping, &1u64.to_be_bytes()).await;
        send_hello(&first, 0xA).await;
        send_hello(&second, 0xA).await;
        assert_eq!(
            server.source_of(&first, 1).await,
            server.source_of(&second, 1).await,
            "both streams are in one pool, so the session has one socket"
        );
    }

    #[tokio::test]
    async fn streams_without_hello_never_share_sessions() {
        let mut server = TestServer::start().await;
        let first = server.connect().await;
        let source = server.source_of(&first, 1).await;
        let second = server.connect().await;
        assert_ne!(source, server.source_of(&second, 1).await);
        drop(first);
        let third = server.connect().await;
        assert_ne!(source, server.source_of(&third, 1).await);
    }

    #[tokio::test]
    async fn client_repeats_hello_before_anything_else_and_before_every_ping() {
        let (client, mut server) = stacks();
        let udp = crate::utils::new_udp_listener("127.0.0.1:0".parse().unwrap(), false, None);
        let shutdown = CancellationToken::new();
        tokio::spawn(run_client_pool(
            client,
            Arc::new(udp.unwrap()),
            Some(SERVER_ADDR),
            ClientPoolConfig {
                pool_size: 1,
                rotate_interval: Duration::ZERO,
                rotate_drain: Duration::from_secs(1),
                stagger_min: Duration::ZERO,
                stagger_max: Duration::ZERO,
                client_ttl: Duration::from_secs(180),
                fec: None,
                keepalive: KeepaliveConfig {
                    time: Some(Duration::from_millis(100)),
                    ..KeepaliveConfig::default()
                },
                handshake: HandshakeSpec::None,
                filter_handshake: false,
                merges: false,
                connect_mode: ConnectMode::Forward,
                auto_preferred: StreamDirection::Forward,
                auto_failover_delay: Duration::from_secs(15),
                auto_failback: true,
                auto_failback_probe: Duration::from_secs(120),
                canary_observe: DEFAULT_CANARY_OBSERVE,
                pong_ready_timeout: DEFAULT_PONG_READY_TIMEOUT,
            },
            Metrics::new("client", "pool", false, None, 1),
            shutdown.clone(),
        ));

        let stream = within("accept", server.accept()).await;
        let mut kinds = Vec::new();
        while kinds.iter().filter(|&&k| k == FrameKind::Ping).count() < 2 {
            let batch = within("frames", stream.recv_batch()).await.unwrap();
            for raw in batch.iter() {
                if let Some(frame) = mux::decode(raw) {
                    if frame.kind == FrameKind::Ping
                        && let Some(ts) = mux::decode_timestamp_us(frame.payload)
                    {
                        let pong = mux::encode_pong(0, ts);
                        let _ = stream.send(&pong).await;
                    }
                    kinds.push(frame.kind);
                }
            }
        }
        shutdown.cancel();

        let first_ping = kinds.iter().position(|&k| k == FrameKind::Ping).unwrap();
        assert!(first_ping >= 3, "{kinds:?}");
        assert!(
            kinds[..first_ping]
                .iter()
                .all(|&k| k == FrameKind::PoolHello)
        );
        for (i, _) in kinds
            .iter()
            .enumerate()
            .filter(|&(_, &k)| k == FrameKind::Ping)
        {
            assert_eq!(kinds[i - 1], FrameKind::PoolHello, "{kinds:?}");
        }
    }

    #[tokio::test]
    async fn server_limits_sessions() {
        crate::utils::raise_fd_limit();
        let mut server = TestServer::start().await;
        let stream = server.connect().await;
        send_hello(&stream, 0xA).await;
        for session_id in 1..=1200 {
            // Waiting for each one keeps the receive queue from dropping any.
            send_frame(&stream, session_id, FrameKind::Data, b"up").await;
            let mut buf = [0u8; 64];
            let _ = time::timeout(
                Duration::from_millis(500),
                server.peer_sock.recv_from(&mut buf),
            )
            .await;
        }
        let active = metric(&server.metrics, "activeSessions");
        assert!(active >= 1000, "only {active} sessions were opened");
        assert!(active <= 1024, "{active} sessions are open");
    }

    const SMALL: SessionLimits = SessionLimits {
        max: 4,
        unreplied_reserve: 2,
        active_secs: 30,
    };

    /// Server state without its tasks. All streams share one connection, which the stacks and the
    /// other socket keep open.
    struct TestState {
        state: Arc<ServerPoolState>,
        sock: Arc<Socket>,
        peer_sock: UdpSocket,
        _client: Stack,
        _server: Stack,
        _peer: Socket,
    }

    impl TestState {
        async fn new(limits: SessionLimits) -> Self {
            let (client, mut server) = stacks();
            let peer = within("connect", client.connect(SERVER_ADDR))
                .await
                .unwrap();
            peer.send(b"first").await.unwrap();
            Self {
                state: ServerPoolState::new(
                    Metrics::new("server", "pool", false, None, 0),
                    limits,
                    None,
                    None,
                ),
                sock: Arc::new(within("accept", server.accept()).await),
                peer_sock: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
                _client: client,
                _server: server,
                _peer: peer,
            }
        }

        fn unregistered(&self, id: u64) -> Arc<ServerStreamHandle> {
            Arc::new(ServerStreamHandle {
                id,
                direction: StreamDirection::Forward,
                created_at: Instant::now(),
                peer_ip: CLIENT_IP.into(),
                sock: self.sock.clone(),
                fec: None,
                bucket_slot: OnceLock::new(),
                hello_received: AtomicBool::new(false),
                hello_notify: Arc::new(Notify::new()),
                last_rx_sec: AtomicU64::new(1),
                drain_deadline_sec: AtomicU64::new(0),
                draining: AtomicBool::new(false),
                cancel: CancellationToken::new(),
            })
        }

        fn stream(&self, id: u64) -> Arc<ServerStreamHandle> {
            let stream = self.unregistered(id);
            assert!(self.state.register_unassigned(&stream));
            stream
        }

        fn open(
            &self,
            stream: &Arc<ServerStreamHandle>,
            session_id: u32,
            now_sec: u64,
        ) -> Option<Arc<ServerPeer>> {
            self.state.bind_stream(stream, None)?;
            let remote = self.peer_sock.local_addr().unwrap();
            self.state
                .open_session(stream, session_id, remote, None, now_sec)
        }

        /// All places that hold a stream or a session have to agree.
        fn check(&self) {
            let topology = self.state.lock();
            let mut peers = 0;
            for (key, bucket) in &topology.buckets {
                assert_eq!(*key, bucket.key);
                assert!(bucket.merged_into.get().is_none());
                let table = bucket.table();
                for stream in table.streams.values() {
                    assert!(!stream.cancel.is_cancelled());
                    assert!(Arc::ptr_eq(&stream.bucket().unwrap(), bucket));
                }
                for (session_id, peer) in &table.peers {
                    assert_eq!(*session_id, peer.session_id);
                    assert!(!peer.cancel.is_cancelled());
                    assert!(Arc::ptr_eq(&peer.bucket.current(), bucket));
                    assert!(Arc::ptr_eq(&topology.sessions[&peer.seq], peer));
                }
                peers += table.peers.len();
            }
            assert_eq!(peers, topology.sessions.len());
            assert!(topology.sessions.len() <= self.state.limits.max);
            for seq in topology.unreplied.keys() {
                assert!(topology.sessions.contains_key(seq));
            }
        }

        /// The places of closed sessions come back once their tasks end.
        async fn check_permits(&self) {
            let total = self.state.limits.max + SESSION_PERMIT_SLACK;
            within("permits", async {
                loop {
                    let open = self.state.lock().sessions.len();
                    if self.state.session_permits.available_permits() == total - open {
                        return;
                    }
                    time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await;
        }
    }

    #[tokio::test]
    async fn full_server_closes_unreplied_then_idle_but_never_active_sessions() {
        let t = TestState::new(SMALL).await;
        let stream = t.stream(1);
        let peers: Vec<_> = (1..=4)
            .map(|id| t.open(&stream, id, 100).unwrap())
            .collect();
        t.state.note_reply(&peers[0], 100);

        // The oldest without a reply goes first, however many new ones come.
        for id in 5..50 {
            assert!(t.open(&stream, id, 101).is_some());
            t.check();
        }
        assert!(!peers[0].cancel.is_cancelled());
        assert!(peers[1..].iter().all(|p| p.cancel.is_cancelled()));

        // With a recent reply on all of them, a new one is refused.
        let open: Vec<_> = t.state.lock().sessions.values().cloned().collect();
        for peer in &open {
            t.state.note_reply(peer, 110);
        }
        assert!(t.open(&stream, 60, 140).is_none());
        assert!(open.iter().all(|p| !p.cancel.is_cancelled()));

        // Later, the one whose reply is the oldest makes room.
        for peer in &open[1..] {
            t.state.note_reply(peer, 141);
        }
        assert!(t.open(&stream, 61, 142).is_some());
        assert!(open[0].cancel.is_cancelled());
        assert!(open[1..].iter().all(|p| !p.cancel.is_cancelled()));
        t.check();
        t.check_permits().await;
    }

    #[tokio::test]
    async fn quiet_sessions_stay_while_there_is_room() {
        let t = TestState::new(SMALL).await;
        let stream = t.stream(1);
        // As of a user who only sends keepalives, and gets no reply.
        let quiet = t.open(&stream, 1, 100).unwrap();
        for now in (125..=600).step_by(25) {
            t.open(&stream, 1, now).unwrap();
            t.state.reap_idle(180, now);
            assert!(!quiet.cancel.is_cancelled(), "closed at {now}");
        }
        t.state.reap_idle(180, 781);
        assert!(quiet.cancel.is_cancelled());
        t.check();
        // The same session can come back.
        assert!(t.open(&stream, 1, 782).is_some());
    }

    #[tokio::test]
    async fn a_first_reply_in_flight_protects_its_session() {
        let t = TestState::new(SMALL).await;
        let stream = t.stream(1);
        let peers: Vec<_> = (1..=4)
            .map(|id| t.open(&stream, id, 100).unwrap())
            .collect();
        // Received, but `unreplied` is not updated yet.
        peers[0].last_reply_sec.store(100, Ordering::Release);
        assert!(t.open(&stream, 5, 100).is_some());
        assert!(!peers[0].cancel.is_cancelled());
        assert!(peers[1].cancel.is_cancelled());
    }

    #[tokio::test]
    async fn nothing_is_closed_for_a_session_that_cannot_be_added() {
        let t = TestState::new(SMALL).await;
        let stream = t.stream(1);
        let peers: Vec<_> = (1..=4)
            .map(|id| t.open(&stream, id, 100).unwrap())
            .collect();

        // It already exists.
        let again = t.open(&stream, 1, 101).unwrap();
        assert!(Arc::ptr_eq(&again, &peers[0]));
        // Its socket cannot be opened, here as there is no such address to send to.
        let broadcast = "255.255.255.255:9".parse().unwrap();
        assert!(
            t.state
                .open_session(&stream, 5, broadcast, None, 101)
                .is_none()
        );
        // Its stream was removed.
        let removed = t.stream(2);
        t.state.bind_stream(&removed, None).unwrap();
        t.state.remove_stream(&removed);
        assert!(t.open(&removed, 6, 101).is_none());
        let remote = t.peer_sock.local_addr().unwrap();
        assert!(
            t.state
                .open_session(&removed, 6, remote, None, 101)
                .is_none()
        );

        assert!(peers.iter().all(|p| !p.cancel.is_cancelled()));
        t.check();
        t.check_permits().await;
    }

    #[tokio::test]
    async fn promotion_moves_sessions_and_keeps_the_newer_duplicate() {
        let t = TestState::new(SERVER_LIMITS).await;
        let (first, second) = (t.stream(1), t.stream(2));
        t.state.bind_stream(&first, Some(7)).unwrap();
        let old = t.open(&first, 1, 100).unwrap();
        let newer = t.open(&second, 1, 105).unwrap();
        let other = t.open(&second, 2, 105).unwrap();
        assert_eq!(metric(&t.state.metrics, "provisionalStreams"), 1);

        let pool = t.state.bind_stream(&second, Some(7)).unwrap();
        assert!(Arc::ptr_eq(&pool, &first.bucket().unwrap()));
        assert!(old.cancel.is_cancelled());
        assert!(Arc::ptr_eq(&pool.peer(1).unwrap(), &newer));
        assert!(Arc::ptr_eq(&pool.peer(2).unwrap(), &other));
        assert_eq!(metric(&t.state.metrics, "provisionalStreams"), 0);
        assert_eq!(metric(&t.state.metrics, "activeSessions"), 2);
        t.check();

        // Replies of a moved session can use the other stream once its own is gone.
        t.state.remove_stream(&second);
        assert_eq!(other.downlink_stream(2).unwrap().id, 1);
        assert!(!other.cancel.is_cancelled());
        // Neither another HELLO nor another pool ID moves a stream again.
        for pool_id in [7, 8] {
            let bucket = t.state.bind_stream(&first, Some(pool_id)).unwrap();
            assert!(Arc::ptr_eq(&bucket, &pool));
        }
        t.check();
        t.check_permits().await;
    }

    #[tokio::test]
    async fn a_lone_draining_stream_still_carries_replies() {
        let t = TestState::new(SERVER_LIMITS).await;
        let stream = t.stream(1);
        let peer = t.open(&stream, 1, 100).unwrap();
        t.state.mark_draining(&stream);
        assert_eq!(metric(&t.state.metrics, "healthyStreams"), 0);
        assert_eq!(metric(&t.state.metrics, "drainingStreams"), 1);
        assert_eq!(peer.downlink_stream(1).unwrap().id, 1);

        // A HELLO still moves it to its pool, where others are preferred.
        let other = t.stream(2);
        t.state.bind_stream(&other, Some(7)).unwrap();
        t.state.bind_stream(&stream, Some(7)).unwrap();
        assert_eq!(peer.downlink_stream(1).unwrap().id, 2);

        t.state.remove_stream(&other);
        t.state.remove_stream(&stream);
        assert!(peer.downlink_stream(1).is_none());
        assert!(!peer.cancel.is_cancelled(), "the pool may connect again");
        t.check();
    }

    #[tokio::test]
    async fn closed_streams_and_servers_take_nothing_new() {
        let t = TestState::new(SERVER_LIMITS).await;
        let removed = t.stream(1);
        t.state.remove_stream(&removed);
        assert!(t.state.bind_stream(&removed, None).is_none());
        assert!(t.state.bind_stream(&removed, Some(7)).is_none());
        assert!(!t.state.register_unassigned(&removed));

        let (bound, unassigned) = (t.stream(2), t.stream(3));
        let peer = t.open(&bound, 1, 100).unwrap();
        t.state.shutdown_all();
        assert!(peer.cancel.is_cancelled());
        assert!(bound.cancel.is_cancelled() && unassigned.cancel.is_cancelled());
        assert!(!t.state.register_unassigned(&t.unregistered(4)));
        assert!(t.open(&bound, 2, 100).is_none());
        assert_eq!(metric(&t.state.metrics, "activeSessions"), 0);
        t.check();
        t.check_permits().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_changes_neither_hang_nor_leave_anything_behind() {
        let limits = SessionLimits { max: 16, ..SMALL };
        let t = Arc::new(TestState::new(limits).await);
        let mut tasks = Vec::new();
        for worker in 0..8u64 {
            let t = t.clone();
            tasks.push(tokio::spawn(async move {
                for round in 0..150u64 {
                    let stream = t.stream(worker * 1000 + round);
                    let session = (round % 5) as u32 + 1;
                    let opened = t.open(&stream, session, 100 + round);
                    tokio::task::yield_now().await;
                    t.state.bind_stream(&stream, Some(round % 3 + 1));
                    t.open(&stream, session + 5, 100 + round);
                    if let Some(peer) = opened {
                        t.state.note_reply(&peer, 100 + round);
                        peer.downlink_stream(stream.id);
                    }
                    if round % 2 == 0 {
                        t.state.mark_draining(&stream);
                    }
                    tokio::task::yield_now().await;
                    t.state.remove_stream(&stream);
                }
            }));
        }
        for _ in 0..2 {
            let t = t.clone();
            tasks.push(tokio::spawn(async move {
                for round in 0..300 {
                    t.state.reap_idle(5, 100 + round / 2);
                    t.check();
                    tokio::task::yield_now().await;
                }
            }));
        }
        for task in tasks {
            time::timeout(Duration::from_secs(30), task)
                .await
                .expect("a task hangs")
                .unwrap();
        }
        t.state.reap_idle(0, 10_000);
        t.check();
        {
            let topology = t.state.lock();
            assert!(topology.buckets.is_empty() && topology.unassigned.is_empty());
            assert!(topology.sessions.is_empty() && topology.unreplied.is_empty());
        }
        t.check_permits().await;
    }

    fn client(n: u8) -> SocketAddr {
        SocketAddr::new(Ipv4Addr::new(198, 51, 100, n).into(), 40_000)
    }

    fn check_registry(reg: &ClientRegistry) {
        assert_eq!(reg.by_addr.len(), reg.by_id.len());
        assert!(reg.by_addr.len() <= reg.limits.max);
        for (addr, entry) in &reg.by_addr {
            assert_eq!(*addr, entry.addr);
            assert!(Arc::ptr_eq(entry, &reg.by_id[&entry.session_id]));
            let unreplied = reg.unreplied.contains_key(&entry.seq);
            assert_eq!(unreplied, entry.last_reply() == 0);
        }
        assert!(reg.unreplied.len() <= reg.by_addr.len());
    }

    #[test]
    fn full_client_registry_keeps_active_users_and_never_reuses_an_id() {
        let mut reg = ClientRegistry::with_limits(SMALL);
        let dst: IpAddr = "203.0.113.10".parse().unwrap();
        let (active, _) = reg.resolve_or_assign(client(1), dst, &[1], 100).unwrap();
        assert!(reg.note_reply(active, 100).unwrap().2);
        reg.mark_replied(active);
        assert!(!reg.note_reply(active, 100).unwrap().2);

        let (flooded, _) = reg.resolve_or_assign(client(2), dst, &[1], 100).unwrap();
        for n in 3..100 {
            assert!(reg.resolve_or_assign(client(n), dst, &[1], 101).is_some());
            check_registry(&reg);
        }
        assert!(reg.note_reply(active, 101).is_some());
        assert!(reg.note_reply(flooded, 101).is_none());
        reg.mark_replied(flooded);

        // A closed user gets another ID, so that replies to the old one cannot reach anyone.
        let (back, _) = reg.resolve_or_assign(client(2), dst, &[1], 102).unwrap();
        assert_ne!(back, flooded);

        // With a recent reply for all of them, a new one is refused, until one is idle.
        let ids: Vec<u32> = reg.by_id.keys().copied().collect();
        for &id in &ids {
            reg.note_reply(id, 110);
            reg.mark_replied(id);
        }
        check_registry(&reg);
        assert!(reg.resolve_or_assign(client(200), dst, &[1], 140).is_none());
        assert_eq!(reg.counters.rejected, 1);
        assert!(reg.resolve_or_assign(client(200), dst, &[1], 141).is_some());
        assert_eq!(reg.counters.evicted_replied, 1);
        check_registry(&reg);
    }

    #[test]
    fn session_ids_skip_zero_and_those_in_use_when_they_wrap() {
        let mut reg = ClientRegistry::new();
        let dst: IpAddr = "203.0.113.10".parse().unwrap();
        reg.next_session_id = 1;
        reg.resolve_or_assign(client(1), dst, &[1], 100);
        reg.next_session_id = u32::MAX;
        for (n, id) in [(2, u32::MAX), (3, 2)] {
            let (assigned, _) = reg.resolve_or_assign(client(n), dst, &[1], 100).unwrap();
            assert_eq!(assigned, id);
        }
        assert_eq!(reg.note_reply(1, 100).unwrap().0, client(1));
        reg.mark_replied(1);
        check_registry(&reg);
    }

    #[test]
    fn client_registry_is_limited() {
        let mut reg = ClientRegistry::new();
        let dst: IpAddr = "203.0.113.10".parse().unwrap();
        for n in 0..16_385u32 {
            let ip = Ipv4Addr::from(0xC633_0000 + n);
            reg.resolve_or_assign(SocketAddr::new(ip.into(), 40_000), dst, &[1], 100);
        }
        assert!(reg.len() <= 16_384, "{} entries", reg.len());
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

    const CLIENT_LISTEN_PORT: u16 = 14100;
    const CLIENT_REVERSE_ADDR: SocketAddr =
        SocketAddr::V4(std::net::SocketAddrV4::new(CLIENT_IP, CLIENT_LISTEN_PORT));

    #[derive(Default)]
    struct LinkFilter {
        /// Drop SYN packets going client -> server (blocks forward connect).
        drop_fwd_syn: AtomicBool,
        /// Drop data packets going server -> client on forward streams (simulates post-SYN directional drop).
        drop_fwd_server_data: AtomicBool,
        /// Drop all packets going client -> server on forward streams after SYN/ACK.
        drop_fwd_all: AtomicBool,
    }

    fn filterable_stacks() -> (Stack, Stack, Arc<LinkFilter>) {
        let (client_tun, client_end) = Tun::test_pair(false).unwrap();
        let (server_tun, server_end) = Tun::test_pair(false).unwrap();
        let (client_end, server_end) = (Arc::new(client_end), Arc::new(server_end));
        let filter = Arc::new(LinkFilter::default());

        // Client -> Server link
        {
            let from = client_end.clone();
            let to = server_end.clone();
            let f = filter.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = from.recv(&mut buf).await {
                    if n >= 40 {
                        let dport = u16::from_be_bytes([buf[22], buf[23]]);
                        let flags = buf[33];
                        let is_fwd = dport == SERVER_ADDR.port();
                        if is_fwd && f.drop_fwd_all.load(Ordering::Relaxed) {
                            continue;
                        }
                        if is_fwd && (flags & 0x02) != 0 && f.drop_fwd_syn.load(Ordering::Relaxed) {
                            continue;
                        }
                    }
                    let _ = to.send(&buf[..n]).await;
                }
            });
        }
        // Server -> Client link
        {
            let from = server_end;
            let to = client_end;
            let f = filter.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = from.recv(&mut buf).await {
                    if n >= 40 {
                        let sport = u16::from_be_bytes([buf[20], buf[21]]);
                        let payload_len = n.saturating_sub(40);
                        let is_fwd = sport == SERVER_ADDR.port();
                        if is_fwd && f.drop_fwd_all.load(Ordering::Relaxed) {
                            continue;
                        }
                        if is_fwd
                            && payload_len > 0
                            && f.drop_fwd_server_data.load(Ordering::Relaxed)
                        {
                            continue;
                        }
                    }
                    let _ = to.send(&buf[..n]).await;
                }
            });
        }

        let mut client = Stack::new(vec![client_tun], CLIENT_IP, None, Merge::Never);
        let mut server = Stack::new(vec![server_tun], SERVER_IP, None, Merge::Never);
        client.listen(CLIENT_LISTEN_PORT);
        server.listen(SERVER_ADDR.port());
        (client, server, filter)
    }

    async fn wait_until<F: Fn() -> bool>(what: &str, timeout: Duration, pred: F) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if pred() {
                return;
            }
            time::sleep(Duration::from_millis(20)).await;
        }
        panic!("condition not met within {timeout:?}: {what}");
    }

    #[tokio::test]
    async fn client_stream_requires_first_pong_before_healthy() {
        let (client, mut server) = stacks();
        let udp =
            crate::utils::new_udp_listener("127.0.0.1:0".parse().unwrap(), false, None).unwrap();
        let metrics = Metrics::new("client", "pool", false, None, 1);
        let shutdown = CancellationToken::new();

        tokio::spawn(run_client_pool(
            client,
            Arc::new(udp),
            Some(SERVER_ADDR),
            ClientPoolConfig {
                pool_size: 1,
                rotate_interval: Duration::ZERO,
                rotate_drain: Duration::from_millis(100),
                stagger_min: Duration::ZERO,
                stagger_max: Duration::ZERO,
                client_ttl: Duration::from_secs(60),
                fec: None,
                keepalive: KeepaliveConfig::default(),
                handshake: HandshakeSpec::None,
                filter_handshake: false,
                merges: false,
                connect_mode: ConnectMode::Forward,
                auto_preferred: StreamDirection::Forward,
                auto_failover_delay: Duration::from_secs(5),
                auto_failback: false,
                auto_failback_probe: Duration::from_secs(60),
                canary_observe: Duration::from_millis(200),
                pong_ready_timeout: Duration::from_millis(400),
            },
            metrics.clone(),
            shutdown.clone(),
        ));

        let stream = within("accept", server.accept()).await;
        // Wait for PING, do NOT reply PONG yet -> healthyStreams must stay 0.
        let mut ping_ts = None;
        while ping_ts.is_none() {
            let batch = within("ping", stream.recv_batch()).await.unwrap();
            for raw in batch.iter() {
                if let Some(f) = mux::decode(raw)
                    && f.kind == FrameKind::Ping
                {
                    ping_ts = mux::decode_timestamp_us(f.payload);
                }
            }
        }
        assert_eq!(metric(&metrics, "healthyStreams"), 0);
        // Reply PONG -> stream becomes healthy!
        let pong = mux::encode_pong(0, ping_ts.unwrap());
        stream.send(&pong).await.unwrap();
        wait_until("healthyStreams == 1", Duration::from_secs(2), || {
            metric(&metrics, "healthyStreams") == 1
                && metric(&metrics, "forwardHealthyStreams") == 1
        })
        .await;
        shutdown.cancel();
    }

    #[tokio::test]
    async fn client_handles_server_drain_notice() {
        let (client, mut server) = stacks();
        let udp =
            crate::utils::new_udp_listener("127.0.0.1:0".parse().unwrap(), false, None).unwrap();
        let metrics = Metrics::new("client", "pool", false, None, 1);
        let shutdown = CancellationToken::new();

        tokio::spawn(run_client_pool(
            client,
            Arc::new(udp),
            Some(SERVER_ADDR),
            ClientPoolConfig {
                pool_size: 1,
                rotate_interval: Duration::ZERO,
                rotate_drain: Duration::from_millis(120),
                stagger_min: Duration::ZERO,
                stagger_max: Duration::ZERO,
                client_ttl: Duration::from_secs(60),
                fec: None,
                keepalive: KeepaliveConfig::default(),
                handshake: HandshakeSpec::None,
                filter_handshake: false,
                merges: false,
                connect_mode: ConnectMode::Forward,
                auto_preferred: StreamDirection::Forward,
                auto_failover_delay: Duration::from_secs(5),
                auto_failback: false,
                auto_failback_probe: Duration::from_secs(60),
                canary_observe: Duration::from_millis(200),
                pong_ready_timeout: Duration::from_secs(2),
            },
            metrics.clone(),
            shutdown.clone(),
        ));

        let stream = within("accept", server.accept()).await;
        // Reply to first PING so stream becomes healthy.
        loop {
            let batch = within("ping", stream.recv_batch()).await.unwrap();
            if let Some(ts) = batch
                .iter()
                .filter_map(mux::decode)
                .find(|f| f.kind == FrameKind::Ping)
                .and_then(|f| mux::decode_timestamp_us(f.payload))
            {
                let pong = mux::encode_pong(0, ts);
                stream.send(&pong).await.unwrap();
                break;
            }
        }
        wait_until("healthy == 1", Duration::from_secs(2), || {
            metric(&metrics, "healthyStreams") == 1
        })
        .await;

        // Server sends DrainNotice -> client marks stream draining immediately.
        send_frame(&stream, 0, FrameKind::DrainNotice, &[]).await;
        wait_until("draining >= 1", Duration::from_secs(2), || {
            metric(&metrics, "drainingStreams") >= 1
        })
        .await;
        shutdown.cancel();
    }

    #[tokio::test]
    async fn reverse_mode_server_dials_and_exchanges_udp_with_tls_handshake() {
        let (client_stack, server_stack, _filter) = filterable_stacks();
        let client_udp = Arc::new(
            crate::utils::new_udp_listener("127.0.0.1:0".parse().unwrap(), false, None).unwrap(),
        );
        let client_udp_addr = client_udp.local_addr().unwrap();
        let peer_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer_sock_addr = peer_sock.local_addr().unwrap();

        let hs = HandshakeSpec::Tls13 {
            sni: Some("cdn.example.net".to_owned()),
        };
        let c_metrics = Metrics::new("client", "pool", false, None, 2);
        let s_metrics = Metrics::new("server", "pool", false, None, 2);
        let shutdown = CancellationToken::new();

        tokio::spawn(run_client_pool(
            client_stack,
            client_udp,
            None,
            ClientPoolConfig {
                pool_size: 2,
                rotate_interval: Duration::ZERO,
                rotate_drain: Duration::from_millis(100),
                stagger_min: Duration::ZERO,
                stagger_max: Duration::ZERO,
                client_ttl: Duration::from_secs(60),
                fec: None,
                keepalive: KeepaliveConfig::default(),
                handshake: hs.clone(),
                filter_handshake: true,
                merges: false,
                connect_mode: ConnectMode::Reverse,
                auto_preferred: StreamDirection::Reverse,
                auto_failover_delay: Duration::from_secs(5),
                auto_failback: false,
                auto_failback_probe: Duration::from_secs(60),
                canary_observe: Duration::from_millis(200),
                pong_ready_timeout: Duration::from_secs(2),
            },
            c_metrics.clone(),
            shutdown.clone(),
        ));

        tokio::spawn(run_server_pool_with_config(
            server_stack,
            peer_sock_addr,
            ServerPoolConfig {
                connect_mode: ConnectMode::Reverse,
                reverse_remote: Some(CLIENT_REVERSE_ADDR),
                pool_size: 2,
                rotate_interval: Duration::ZERO,
                rotate_drain: Duration::from_millis(100),
                stagger_min: Duration::ZERO,
                stagger_max: Duration::ZERO,
                client_ttl: Duration::from_secs(60),
                auto_preferred: StreamDirection::Reverse,
                auto_failover_delay: Duration::from_secs(5),
                auto_failback: false,
                auto_failback_probe: Duration::from_secs(60),
                canary_observe: Duration::from_millis(200),
                hello_wait_timeout: Duration::from_secs(3),
                fec: None,
                keepalive: KeepaliveConfig::default(),
                handshake: hs,
                filter_handshake: true,
                fwmark: None,
                merges: false,
            },
            s_metrics.clone(),
            shutdown.clone(),
        ));

        wait_until("2 reverse streams ready", Duration::from_secs(4), || {
            metric(&c_metrics, "healthyStreams") == 2
                && metric(&c_metrics, "reverseHealthyStreams") == 2
                && metric(&s_metrics, "reverseHealthyStreams") == 2
        })
        .await;

        // End-to-end UDP round-trip through reverse FakeTCP + TLS 1.3 handshake!
        let user_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        user_udp
            .send_to(b"hello-reverse", client_udp_addr)
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let (n, src) = within("peer recv", peer_sock.recv_from(&mut buf))
            .await
            .unwrap();
        assert_eq!(&buf[..n], b"hello-reverse");
        peer_sock.send_to(b"world-reverse", src).await.unwrap();
        let (n2, _) = within("user recv", user_udp.recv_from(&mut buf))
            .await
            .unwrap();
        assert_eq!(&buf[..n2], b"world-reverse");

        shutdown.cancel();
    }

    #[tokio::test]
    async fn auto_forward_post_syn_blackhole_does_not_evict_reverse() {
        let (client_stack, server_stack, filter) = filterable_stacks();
        // Start with forward SYN blocked so reverse fills the pool.
        filter.drop_fwd_syn.store(true, Ordering::Relaxed);
        // Also blackhole forward server->client data (post-SYN directional drop) even if SYN opens.
        filter.drop_fwd_server_data.store(true, Ordering::Relaxed);

        let client_udp = Arc::new(
            crate::utils::new_udp_listener("127.0.0.1:0".parse().unwrap(), false, None).unwrap(),
        );
        let peer_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let c_metrics = Metrics::new("client", "pool", false, None, 2);
        let s_metrics = Metrics::new("server", "pool", false, None, 2);
        let shutdown = CancellationToken::new();

        tokio::spawn(run_client_pool(
            client_stack,
            client_udp,
            Some(SERVER_ADDR),
            ClientPoolConfig {
                pool_size: 2,
                rotate_interval: Duration::ZERO,
                rotate_drain: Duration::from_millis(80),
                stagger_min: Duration::ZERO,
                stagger_max: Duration::ZERO,
                client_ttl: Duration::from_secs(60),
                fec: None,
                keepalive: KeepaliveConfig::default(),
                handshake: HandshakeSpec::None,
                filter_handshake: false,
                merges: false,
                connect_mode: ConnectMode::Auto,
                auto_preferred: StreamDirection::Forward,
                auto_failover_delay: Duration::from_millis(200),
                auto_failback: true,
                auto_failback_probe: Duration::from_millis(250),
                canary_observe: Duration::from_millis(250),
                pong_ready_timeout: Duration::from_millis(200),
            },
            c_metrics.clone(),
            shutdown.clone(),
        ));

        tokio::spawn(run_server_pool_with_config(
            server_stack,
            peer_sock.local_addr().unwrap(),
            ServerPoolConfig {
                connect_mode: ConnectMode::Auto,
                reverse_remote: Some(CLIENT_REVERSE_ADDR),
                pool_size: 2,
                rotate_interval: Duration::ZERO,
                rotate_drain: Duration::from_millis(80),
                stagger_min: Duration::ZERO,
                stagger_max: Duration::ZERO,
                client_ttl: Duration::from_secs(60),
                auto_preferred: StreamDirection::Forward,
                auto_failover_delay: Duration::from_millis(200),
                auto_failback: true,
                auto_failback_probe: Duration::from_millis(250),
                canary_observe: Duration::from_millis(250),
                hello_wait_timeout: Duration::from_secs(2),
                fec: None,
                keepalive: KeepaliveConfig::default(),
                handshake: HandshakeSpec::None,
                filter_handshake: false,
                fwmark: None,
                merges: false,
            },
            s_metrics.clone(),
            shutdown.clone(),
        ));

        wait_until("reverse fills to 2", Duration::from_secs(4), || {
            metric(&c_metrics, "reverseHealthyStreams") == 2
        })
        .await;

        // Now allow forward SYN/SYN-ACK/ACK, while keeping server->client data blackholed!
        filter.drop_fwd_syn.store(false, Ordering::Relaxed);
        time::sleep(Duration::from_millis(700)).await;

        assert_eq!(
            metric(&c_metrics, "reverseHealthyStreams"),
            2,
            "post-SYN blackholed forward probe must never evict live reverse streams"
        );
        assert_eq!(metric(&c_metrics, "forwardHealthyStreams"), 0);
        shutdown.cancel();
    }

    #[tokio::test]
    async fn auto_failover_and_two_phase_canary_failback() {
        let (client_stack, server_stack, filter) = filterable_stacks();
        filter.drop_fwd_syn.store(true, Ordering::Relaxed);

        let client_udp = Arc::new(
            crate::utils::new_udp_listener("127.0.0.1:0".parse().unwrap(), false, None).unwrap(),
        );
        let peer_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let c_metrics = Metrics::new("client", "pool", false, None, 2);
        let s_metrics = Metrics::new("server", "pool", false, None, 2);
        let shutdown = CancellationToken::new();

        tokio::spawn(run_client_pool(
            client_stack,
            client_udp,
            Some(SERVER_ADDR),
            ClientPoolConfig {
                pool_size: 2,
                rotate_interval: Duration::ZERO,
                rotate_drain: Duration::from_millis(60),
                stagger_min: Duration::ZERO,
                stagger_max: Duration::ZERO,
                client_ttl: Duration::from_secs(60),
                fec: None,
                keepalive: KeepaliveConfig::default(),
                handshake: HandshakeSpec::None,
                filter_handshake: false,
                merges: false,
                connect_mode: ConnectMode::Auto,
                auto_preferred: StreamDirection::Forward,
                auto_failover_delay: Duration::from_millis(200),
                auto_failback: true,
                auto_failback_probe: Duration::from_millis(250),
                canary_observe: Duration::from_millis(200),
                pong_ready_timeout: Duration::from_secs(2),
            },
            c_metrics.clone(),
            shutdown.clone(),
        ));

        tokio::spawn(run_server_pool_with_config(
            server_stack,
            peer_sock.local_addr().unwrap(),
            ServerPoolConfig {
                connect_mode: ConnectMode::Auto,
                reverse_remote: Some(CLIENT_REVERSE_ADDR),
                pool_size: 2,
                rotate_interval: Duration::ZERO,
                rotate_drain: Duration::from_millis(60),
                stagger_min: Duration::ZERO,
                stagger_max: Duration::ZERO,
                client_ttl: Duration::from_secs(60),
                auto_preferred: StreamDirection::Forward,
                auto_failover_delay: Duration::from_millis(200),
                auto_failback: true,
                auto_failback_probe: Duration::from_millis(250),
                canary_observe: Duration::from_millis(200),
                hello_wait_timeout: Duration::from_secs(2),
                fec: None,
                keepalive: KeepaliveConfig::default(),
                handshake: HandshakeSpec::None,
                filter_handshake: false,
                fwmark: None,
                merges: false,
            },
            s_metrics.clone(),
            shutdown.clone(),
        ));

        // 1. Failover to reverse while forward SYN is blocked.
        wait_until("failover to 2 reverse", Duration::from_secs(4), || {
            metric(&c_metrics, "reverseHealthyStreams") == 2
                && metric(&c_metrics, "healthyStreams") == 2
        })
        .await;

        // 2. Unblock forward -> canary + bulk failback returns cleanly to 2 forward, 0 reverse.
        filter.drop_fwd_syn.store(false, Ordering::Relaxed);
        wait_until(
            "canary+bulk failback to 2 forward",
            Duration::from_secs(5),
            || {
                metric(&c_metrics, "forwardHealthyStreams") == 2
                    && metric(&c_metrics, "reverseHealthyStreams") == 0
                    && metric(&c_metrics, "healthyStreams") == 2
                    && metric(&c_metrics, "failbacksTotal") >= 2
            },
        )
        .await;

        shutdown.cancel();
    }

    #[tokio::test]
    async fn auto_failback_canary_death_backs_off_and_preserves_reserve() {
        let base = Duration::from_secs(120);
        assert_eq!(next_failback_backoff(base, base), Duration::from_secs(240));
        assert_eq!(
            next_failback_backoff(Duration::from_secs(240), base),
            Duration::from_secs(480)
        );
        assert_eq!(
            next_failback_backoff(Duration::from_secs(480), base),
            Duration::from_secs(600)
        );
        assert_eq!(
            next_failback_backoff(Duration::from_secs(600), base),
            Duration::from_secs(600)
        );
    }

    #[tokio::test]
    async fn server_active_pool_id_handles_client_restart() {
        let t = TestState::new(SERVER_LIMITS).await;
        let old_s = t.stream(1);
        t.state.bind_stream(&old_s, Some(100)).unwrap();
        assert_eq!(t.state.active_bucket_counts(CLIENT_IP.into()), (1, 1, 0));

        // Client restarts with a new pool_id=200 while old_s is still open/draining.
        let new_s = t.stream(2);
        t.state.bind_stream(&new_s, Some(200)).unwrap();
        // Active bucket counts must reflect only the newest active pool_id (200), not 100+200.
        assert_eq!(t.state.active_bucket_counts(CLIENT_IP.into()), (1, 1, 0));
    }

    #[tokio::test]
    async fn auto_mode_reverse_rotation_does_not_miscount_failback_or_double_drain() {
        let (client_stack, server_stack, filter) = filterable_stacks();
        // Keep forward permanently blocked so auto mode runs exclusively on reverse streams.
        filter.drop_fwd_syn.store(true, Ordering::Relaxed);

        let client_udp = Arc::new(
            crate::utils::new_udp_listener("127.0.0.1:0".parse().unwrap(), false, None).unwrap(),
        );
        let peer_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let c_metrics = Metrics::new("client", "pool", false, None, 2);
        let s_metrics = Metrics::new("server", "pool", false, None, 2);
        let shutdown = CancellationToken::new();

        tokio::spawn(run_client_pool(
            client_stack,
            client_udp,
            Some(SERVER_ADDR),
            ClientPoolConfig {
                pool_size: 2,
                rotate_interval: Duration::ZERO,
                rotate_drain: Duration::from_millis(120),
                stagger_min: Duration::ZERO,
                stagger_max: Duration::ZERO,
                client_ttl: Duration::from_secs(60),
                fec: None,
                keepalive: KeepaliveConfig::default(),
                handshake: HandshakeSpec::None,
                filter_handshake: false,
                merges: false,
                connect_mode: ConnectMode::Auto,
                auto_preferred: StreamDirection::Forward,
                auto_failover_delay: Duration::from_millis(150),
                auto_failback: false,
                auto_failback_probe: Duration::from_secs(60),
                canary_observe: Duration::from_secs(60),
                pong_ready_timeout: Duration::from_secs(2),
            },
            c_metrics.clone(),
            shutdown.clone(),
        ));

        tokio::spawn(run_server_pool_with_config(
            server_stack,
            peer_sock.local_addr().unwrap(),
            ServerPoolConfig {
                connect_mode: ConnectMode::Auto,
                reverse_remote: Some(CLIENT_REVERSE_ADDR),
                pool_size: 2,
                rotate_interval: Duration::from_millis(600),
                rotate_drain: Duration::from_millis(120),
                stagger_min: Duration::ZERO,
                stagger_max: Duration::ZERO,
                client_ttl: Duration::from_secs(60),
                auto_preferred: StreamDirection::Forward,
                auto_failover_delay: Duration::from_millis(150),
                auto_failback: false,
                auto_failback_probe: Duration::from_secs(60),
                canary_observe: Duration::from_secs(60),
                hello_wait_timeout: Duration::from_secs(2),
                fec: None,
                keepalive: KeepaliveConfig::default(),
                handshake: HandshakeSpec::None,
                filter_handshake: false,
                fwmark: None,
                merges: false,
            },
            s_metrics.clone(),
            shutdown.clone(),
        ));

        wait_until("2 reverse streams ready", Duration::from_secs(4), || {
            metric(&c_metrics, "reverseHealthyStreams") == 2
                && metric(&c_metrics, "healthyStreams") == 2
        })
        .await;

        // Wait for at least one server-initiated reverse rotation to complete.
        wait_until(
            "server reverse rotation completed",
            Duration::from_secs(5),
            || metric(&s_metrics, "rotationsTotal") >= 1,
        )
        .await;

        // Give client a moment to process DrainNotice and verify zero false failbacks & full pool.
        time::sleep(Duration::from_millis(250)).await;
        assert_eq!(metric(&c_metrics, "failbacksTotal"), 0);
        assert_eq!(metric(&c_metrics, "healthyStreams"), 2);
        assert_eq!(metric(&c_metrics, "reverseHealthyStreams"), 2);

        shutdown.cancel();
    }
}
