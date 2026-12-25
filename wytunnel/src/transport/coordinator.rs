use crate::fec::{self, Fec, FecConfig, HEADROOM};
use crate::metrics::Metrics;
use crate::mux::{self, FrameKind, TransportControlPayload, TransportRekeyPayload};
use crate::pool::{PoolControl, PoolFrameBridge};
use crate::transport::codec::{
    is_control_packet, open_control_packet, open_data_packet, seal_control_packet, seal_data_packet,
};
use crate::transport::crypto::{DirectionalKeys, PskMaterial, ReplayWindow, SessionKeyMaterial};
use crate::transport::packet_io::{ClientUdpIo, PacketIo, ServerUdpIo};
use crate::transport::raw::{RawRxFilterHandle, RawRxSocket, RawSocketConfig, RawTxSocket};
use crate::transport::udp_obfs::{UdpObfsConfig, UdpObfsTransport};
use crate::transport::{CipherMode, Direction, TransportKind};
use log::{debug, info, trace, warn};
use rand::RngCore;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time;
use tokio_util::sync::CancellationToken;

const MAX_PENDING_CHALLENGES: usize = 4;
const MAX_PENDING_ROAM_CHALLENGES: usize = 8;
const MAX_PENDING_PINGS: usize = 32;
const RAW_FAILBACK_BURST_PROBES: u8 = 3;
const RAW_RX_CHANNEL_CAP: usize = 4096;
const BRIDGE_CHANNEL_CAP: usize = 4096;
const UNI_SYN_REPRIME_INTERVAL: Duration = Duration::from_secs(15);
const REKEY_OFFER_RETRY_INTERVAL: Duration = Duration::from_millis(250);
const REKEY_OFFER_TIMEOUT: Duration = Duration::from_secs(5);
const REKEY_PENDING_RX_TIMEOUT: Duration = Duration::from_secs(10);
const REKEY_DRAIN_MIN: Duration = Duration::from_millis(200);
const REKEY_DRAIN_MAX: Duration = Duration::from_secs(3);

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn now_epoch_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64
}

/// Tracks per-boot 1-RTT challenge confirmation and anti-replay window for inbound peer traffic.
pub struct BootHandshakeState {
    pub local_boot_id: [u8; 8],
    pub rx_dir: Direction,
    pub peer_boot_id: Option<[u8; 8]>,
    pub peer_session_key: Option<SessionKeyMaterial>,
    pub replay: ReplayWindow,
    pending_challenges: Vec<([u8; 8], u64)>,
    pending_roam_challenges: VecDeque<(SocketAddr, u64)>,
}

impl BootHandshakeState {
    pub fn new(rx_dir: Direction, local_boot_id: [u8; 8]) -> Self {
        Self {
            local_boot_id,
            rx_dir,
            peer_boot_id: None,
            peer_session_key: None,
            replay: ReplayWindow::default(),
            pending_challenges: Vec::new(),
            pending_roam_challenges: VecDeque::new(),
        }
    }

    fn issue_challenge(&mut self, boot_id: [u8; 8]) -> u64 {
        if let Some(&(_, existing)) = self.pending_challenges.iter().find(|(b, _)| *b == boot_id) {
            return existing;
        }
        let mut chal = rand::random::<u64>();
        if chal == 0 {
            chal = 1;
        }
        if self.pending_challenges.len() >= MAX_PENDING_CHALLENGES {
            self.pending_challenges.remove(0);
        }
        self.pending_challenges.push((boot_id, chal));
        chal
    }

    /// Issues a one-time liveness challenge bound to a roaming candidate UDP `SocketAddr`.
    pub fn issue_roam_challenge(&mut self, addr: SocketAddr) -> u64 {
        if let Some(&(_, existing)) = self
            .pending_roam_challenges
            .iter()
            .find(|(a, _)| *a == addr)
        {
            return existing;
        }
        let mut chal = rand::random::<u64>();
        if chal == 0 {
            chal = 1;
        }
        if self.pending_roam_challenges.len() >= MAX_PENDING_ROAM_CHALLENGES {
            self.pending_roam_challenges.pop_front();
        }
        self.pending_roam_challenges.push_back((addr, chal));
        chal
    }

    /// Verifies and consumes a one-time roaming challenge bound to `addr`.
    pub fn verify_and_consume_roam_challenge(&mut self, addr: SocketAddr, echoed: u64) -> bool {
        if echoed == 0 {
            return false;
        }
        if let Some(pos) = self
            .pending_roam_challenges
            .iter()
            .position(|&(a, c)| a == addr && c == echoed)
        {
            self.pending_roam_challenges.remove(pos);
            true
        } else {
            false
        }
    }

    fn install_peer(&mut self, psk: &PskMaterial, boot_id: [u8; 8]) {
        self.peer_boot_id = Some(boot_id);
        self.peer_session_key = Some(psk.derive_session_key(self.rx_dir, boot_id));
        self.replay.reset();
        self.pending_challenges.clear();
        self.pending_roam_challenges.clear();
    }

    /// Processes an inbound `TransportPing`.
    /// Returns `(challenge_to_send_in_pong, is_peer_boot_already_accepted, freshly_installed)`.
    /// Never resets `replay` or `peer_boot_id` unless the peer echoes a live challenge.
    pub fn on_peer_ping_detailed(
        &mut self,
        psk: &PskMaterial,
        ctrl: &TransportControlPayload,
    ) -> (u64, bool, bool) {
        if self.peer_boot_id == Some(ctrl.boot_id) {
            return (0, true, false);
        }
        if ctrl.echoed_challenge != 0
            && self
                .pending_challenges
                .iter()
                .any(|&(b, c)| b == ctrl.boot_id && c == ctrl.echoed_challenge)
        {
            self.install_peer(psk, ctrl.boot_id);
            return (0, true, true);
        }
        let chal = self.issue_challenge(ctrl.boot_id);
        (chal, false, false)
    }

    /// Processes an inbound `TransportPing`.
    /// Returns `(challenge_to_send_in_pong, is_peer_boot_already_accepted)`.
    /// Never resets `replay` or `peer_boot_id` unless the peer echoes a live challenge.
    pub fn on_peer_ping(
        &mut self,
        psk: &PskMaterial,
        ctrl: &TransportControlPayload,
    ) -> (u64, bool) {
        let (chal, accepted, _) = self.on_peer_ping_detailed(psk, ctrl);
        (chal, accepted)
    }

    /// Processes an inbound `TransportConfirm`.
    /// Returns `(accepted, freshly_installed)` where `freshly_installed` is true ONLY when
    /// `echoed_challenge` matched a live pending challenge for a new `boot_id`.
    pub fn on_peer_confirm_detailed(
        &mut self,
        psk: &PskMaterial,
        ctrl: &TransportControlPayload,
    ) -> (bool, bool) {
        if self.peer_boot_id == Some(ctrl.boot_id) {
            return (true, false);
        }
        if ctrl.echoed_challenge != 0
            && self
                .pending_challenges
                .iter()
                .any(|&(b, c)| b == ctrl.boot_id && c == ctrl.echoed_challenge)
        {
            self.install_peer(psk, ctrl.boot_id);
            return (true, true);
        }
        (false, false)
    }

    /// Processes an inbound `TransportConfirm`.
    /// Installs `peer_session_key` and resets the replay window only if `echoed_challenge`
    /// matches a fresh challenge issued for `ctrl.boot_id`.
    pub fn on_peer_confirm(&mut self, psk: &PskMaterial, ctrl: &TransportControlPayload) -> bool {
        self.on_peer_confirm_detailed(psk, ctrl).0
    }

    pub fn check_data_seq(&mut self, seq: u64) -> bool {
        self.replay.check_and_accept(seq)
    }
}

/// Bounded ring of outstanding `(probe_id, tx_transport, challenge)` tuples used to verify
/// inbound `TransportPong` responses and reject replayed or forged pongs.
#[derive(Default)]
pub struct PendingPings {
    entries: VecDeque<(u32, TransportKind, u64)>,
}

impl PendingPings {
    pub fn record(&mut self, probe_id: u32, kind: TransportKind, challenge: u64) {
        if challenge == 0 {
            return;
        }
        if self.entries.len() >= MAX_PENDING_PINGS {
            self.entries.pop_front();
        }
        self.entries.push_back((probe_id, kind, challenge));
    }

    pub fn verify_and_consume(
        &mut self,
        probe_id: u32,
        kind: TransportKind,
        echoed_challenge: u64,
    ) -> bool {
        if echoed_challenge == 0 {
            return false;
        }
        if let Some(pos) = self
            .entries
            .iter()
            .position(|&(p, k, c)| p == probe_id && k == kind && c == echoed_challenge)
        {
            self.entries.remove(pos);
            true
        } else {
            false
        }
    }
}

/// Pure failover/failback state machine for independent TX selection and symmetric FakeTCP pause/canary.
pub struct FailoverController {
    pub tx_candidates: Vec<TransportKind>,
    pub active_tx: TransportKind,
    pub symmetric_faketcp: bool,
    pub faketcp_paused: bool,
    pub failovers_total: u64,
    pub failbacks_total: u64,
    fallback_delay: Duration,
    failback: bool,
    probe_interval: Duration,
    started_at: Instant,
    last_confirmed_active: Option<Instant>,
    ever_confirmed: bool,
    probing_candidates: bool,
    last_raw_failback_probe: Option<Instant>,
    raw_failback_burst_remaining: u8,
    last_canary_at: Option<Instant>,
    failback_hits: HashMap<TransportKind, u8>,
}

impl FailoverController {
    pub fn new(
        tx_candidates: Vec<TransportKind>,
        symmetric_faketcp: bool,
        fallback_delay: Duration,
        failback: bool,
        probe_interval: Duration,
    ) -> Self {
        let active_tx = tx_candidates
            .first()
            .copied()
            .unwrap_or(TransportKind::Faketcp);
        let faketcp_paused = symmetric_faketcp && active_tx != TransportKind::Faketcp;
        let now = Instant::now();
        Self {
            tx_candidates,
            active_tx,
            symmetric_faketcp,
            faketcp_paused,
            failovers_total: 0,
            failbacks_total: 0,
            fallback_delay,
            failback,
            probe_interval,
            started_at: now,
            last_confirmed_active: None,
            ever_confirmed: false,
            probing_candidates: false,
            last_raw_failback_probe: None,
            raw_failback_burst_remaining: 0,
            last_canary_at: None,
            failback_hits: HashMap::new(),
        }
    }

    fn candidate_index(&self, kind: TransportKind) -> Option<usize> {
        self.tx_candidates.iter().position(|&k| k == kind)
    }

    pub fn is_active_unhealthy(&self, now: Instant) -> bool {
        let cold_delay = self.fallback_delay.min(Duration::from_secs(5));
        match self.last_confirmed_active {
            None => now.saturating_duration_since(self.started_at) >= cold_delay,
            Some(t) => now.saturating_duration_since(t) >= self.fallback_delay,
        }
    }

    pub fn is_confirmed(&self) -> bool {
        self.ever_confirmed && !self.probing_candidates
    }

    /// Records a confirmed TX probe (`TransportPong` echoing `kind`).
    /// Returns `(switched_to, is_failover, is_failback)`.
    pub fn note_tx_confirmed_event(
        &mut self,
        kind: TransportKind,
        now: Instant,
    ) -> (Option<TransportKind>, bool, bool) {
        let Some(kind_idx) = self.candidate_index(kind) else {
            return (None, false, false);
        };
        let active_idx = self.candidate_index(self.active_tx).unwrap_or(0);

        if kind == self.active_tx {
            self.last_confirmed_active = Some(now);
            self.ever_confirmed = true;
            self.probing_candidates = false;
            return (None, false, false);
        }

        let active_unhealthy = self.is_active_unhealthy(now) || self.probing_candidates;

        if kind_idx > active_idx {
            // Lower-priority fallback candidate responded.
            if active_unhealthy || !self.ever_confirmed {
                self.active_tx = kind;
                self.last_confirmed_active = Some(now);
                self.ever_confirmed = true;
                self.probing_candidates = false;
                self.failovers_total += 1;
                self.failback_hits.clear();
                self.last_raw_failback_probe = Some(now);
                self.raw_failback_burst_remaining = 0;
                if self.symmetric_faketcp {
                    self.faketcp_paused = self.active_tx != TransportKind::Faketcp;
                    if self.faketcp_paused {
                        self.last_canary_at = Some(now);
                    }
                }
                return (Some(kind), true, false);
            }
            return (None, false, false);
        }

        // Higher-priority candidate responded (`kind_idx < active_idx`).
        if !self.failback && !active_unhealthy {
            return (None, false, false);
        }
        let hits = self.failback_hits.entry(kind).or_insert(0);
        *hits = hits.saturating_add(1);
        if *hits >= 2 || active_unhealthy {
            self.active_tx = kind;
            self.last_confirmed_active = Some(now);
            self.ever_confirmed = true;
            self.probing_candidates = false;
            self.failbacks_total += 1;
            self.failback_hits.clear();
            self.last_raw_failback_probe = Some(now);
            self.raw_failback_burst_remaining = 0;
            if self.symmetric_faketcp {
                self.faketcp_paused = self.active_tx != TransportKind::Faketcp;
                if self.faketcp_paused {
                    self.last_canary_at = Some(now);
                }
            }
            return (Some(kind), false, true);
        }
        (None, false, false)
    }

    pub fn note_tx_confirmed(&mut self, kind: TransportKind, now: Instant) {
        let _ = self.note_tx_confirmed_event(kind, now);
    }

    /// Evaluates health timers and returns the set of TX transports to probe now.
    pub fn tick(&mut self, now: Instant) -> Vec<TransportKind> {
        let unhealthy = self.is_active_unhealthy(now);
        if unhealthy {
            self.probing_candidates = true;
            let mut out = Vec::with_capacity(self.tx_candidates.len());
            for &k in &self.tx_candidates {
                if k == TransportKind::Faketcp && self.symmetric_faketcp && self.faketcp_paused {
                    continue;
                }
                out.push(k);
            }
            return out;
        }

        let mut out = vec![self.active_tx];
        let active_idx = self.candidate_index(self.active_tx).unwrap_or(0);
        if self.failback && active_idx > 0 {
            if self.raw_failback_burst_remaining > 0 {
                let mut added_any = false;
                for &k in &self.tx_candidates[..active_idx] {
                    if k == TransportKind::Faketcp && self.symmetric_faketcp {
                        continue;
                    }
                    out.push(k);
                    added_any = true;
                }
                if added_any {
                    self.raw_failback_burst_remaining -= 1;
                } else {
                    self.raw_failback_burst_remaining = 0;
                }
            } else {
                let due = self
                    .last_raw_failback_probe
                    .is_none_or(|t| now.saturating_duration_since(t) >= self.probe_interval);
                if due {
                    let mut added_any = false;
                    for &k in &self.tx_candidates[..active_idx] {
                        if k == TransportKind::Faketcp && self.symmetric_faketcp {
                            continue;
                        }
                        self.failback_hits.remove(&k);
                        out.push(k);
                        added_any = true;
                    }
                    if added_any {
                        self.last_raw_failback_probe = Some(now);
                        self.raw_failback_burst_remaining =
                            RAW_FAILBACK_BURST_PROBES.saturating_sub(1);
                    }
                }
            }
        }
        out
    }

    pub fn has_active_raw_failback_burst(&self) -> bool {
        self.raw_failback_burst_remaining > 0
    }

    /// True when symmetric FakeTCP is paused but a failback or emergency probe is wanted.
    pub fn wants_faketcp_probe(&self, now: Instant) -> bool {
        if !self.symmetric_faketcp || !self.faketcp_paused {
            return false;
        }
        let Some(faketcp_idx) = self.candidate_index(TransportKind::Faketcp) else {
            return false;
        };
        let active_idx = self.candidate_index(self.active_tx).unwrap_or(0);
        self.is_active_unhealthy(now) || (self.failback && faketcp_idx < active_idx)
    }

    /// Returns `true` when symmetric FakeTCP is paused and a canary should be dialed —
    /// immediately (with 5s retry floor) during emergency failover, or once per `probe_interval`
    /// for scheduled failback.
    pub fn should_canary_probe_faketcp(&mut self, now: Instant) -> bool {
        if !self.wants_faketcp_probe(now) {
            return false;
        }
        let active_unhealthy = self.is_active_unhealthy(now);
        let interval = if active_unhealthy {
            self.probe_interval.min(Duration::from_secs(5))
        } else {
            self.probe_interval
        };
        if self
            .last_canary_at
            .is_none_or(|t| now.saturating_duration_since(t) >= interval)
        {
            self.last_canary_at = Some(now);
            return true;
        }
        false
    }
}

/// Configuration for running the multi-transport coordinator on client or server.
#[derive(Clone, Debug)]
pub struct CoordinatorConfig {
    pub tx_candidates: Vec<TransportKind>,
    pub rx_candidates: Vec<TransportKind>,
    pub symmetric_faketcp: bool,
    pub cipher: CipherMode,
    pub psk: PskMaterial,
    pub peer_ip: IpAddr,
    pub bind_ip: Option<IpAddr>,
    pub raw_fwmark: Option<u32>,
    pub uni_tcp_dst_port: u16,
    pub uni_tcp_listen_port: u16,
    pub udp_port: u16,
    pub udp_pool_ports: u8,
    pub fallback_delay: Duration,
    pub fallback_failback: bool,
    pub fallback_probe_interval: Duration,
    pub fec: Option<FecConfig>,
    pub client_ttl: Duration,
    pub udp_fwmark: Option<u32>,
    pub rekey_interval: Option<Duration>,
}

/// Optional symmetric FakeTCP bridge attached to the coordinator when FakeTCP is in both TX & RX.
pub struct SymmetricFaketcpHandle {
    pub control: Arc<PoolControl>,
    pub tx_tx: mpsc::Sender<Vec<u8>>,
    pub rx_rx: mpsc::Receiver<Vec<u8>>,
}

/// Allocates a coordinated `(PoolFrameBridge, SymmetricFaketcpHandle)` pair for symmetric FakeTCP.
pub fn make_symmetric_faketcp_bridge(
    initially_paused: bool,
) -> (PoolFrameBridge, SymmetricFaketcpHandle) {
    let control = PoolControl::new(initially_paused);
    let (tx_tx, tx_rx) = mpsc::channel(BRIDGE_CHANNEL_CAP);
    let (rx_tx, rx_rx) = mpsc::channel(BRIDGE_CHANNEL_CAP);
    (
        PoolFrameBridge {
            control: control.clone(),
            tx_rx,
            rx_tx,
        },
        SymmetricFaketcpHandle {
            control,
            tx_tx,
            rx_rx,
        },
    )
}

struct TxEpochState {
    epoch: u32,
    local_boot_id: [u8; 8],
    dir_keys: DirectionalKeys,
    session: SessionKeyMaterial,
}

struct TxEngine {
    cfg: CoordinatorConfig,
    tx_dir: Direction,
    tx_base_dir_keys: DirectionalKeys,
    tx_state: std::sync::RwLock<TxEpochState>,
    tx_seq: AtomicU64,
    probe_id: AtomicU64,
    raw_tx: HashMap<TransportKind, Arc<RawTxSocket>>,
    udp_tx: Option<Arc<UdpObfsTransport>>,
    faketcp_tx: Option<mpsc::Sender<Vec<u8>>>,
    faketcp_control: Option<Arc<PoolControl>>,
    fec: Option<Arc<Fec>>,
    metrics: Arc<Metrics>,
}

impl TxEngine {
    fn open(
        cfg: &CoordinatorConfig,
        tx_dir: Direction,
        rx_dir: Direction,
        faketcp_tx: Option<mpsc::Sender<Vec<u8>>>,
        faketcp_control: Option<Arc<PoolControl>>,
        metrics: Arc<Metrics>,
    ) -> io::Result<(Arc<Self>, RawSocketConfig)> {
        let mut local_boot_id = [0u8; 8];
        rand::rng().fill_bytes(&mut local_boot_id);
        let tx_dir_keys = cfg.psk.derive_epoch_keys(tx_dir, 0);
        let rx_dir_keys = cfg.psk.derive_epoch_keys(rx_dir, 0);
        let tx_session = cfg.psk.derive_epoch_session_key(tx_dir, local_boot_id, 0);

        let raw_cfg = RawSocketConfig {
            peer_ip: cfg.peer_ip,
            bind_ip: cfg.bind_ip,
            raw_fwmark: cfg.raw_fwmark,
            uni_tcp_dst_port: cfg.uni_tcp_dst_port,
            uni_tcp_listen_port: cfg.uni_tcp_listen_port,
            rx_keys: rx_dir_keys,
        };

        let needs_udp = cfg.tx_candidates.contains(&TransportKind::Udp)
            || cfg.rx_candidates.contains(&TransportKind::Udp);
        let udp_tx = if needs_udp {
            let udp_cfg = match tx_dir {
                Direction::ClientToServer => UdpObfsConfig::for_client_pooled(
                    SocketAddr::new(cfg.peer_ip, cfg.udp_port),
                    cfg.bind_ip,
                    cfg.raw_fwmark.or(cfg.udp_fwmark),
                    cfg.udp_pool_ports.max(1),
                ),
                Direction::ServerToClient => UdpObfsConfig::for_server(
                    cfg.udp_port,
                    cfg.peer_ip,
                    cfg.bind_ip,
                    cfg.raw_fwmark.or(cfg.udp_fwmark),
                ),
            };
            Some(Arc::new(UdpObfsTransport::open(udp_cfg)?))
        } else {
            None
        };

        let mut raw_tx = HashMap::new();
        for &kind in &cfg.tx_candidates {
            if kind == TransportKind::Udp {
                continue;
            }
            if kind == TransportKind::Faketcp && cfg.symmetric_faketcp {
                continue;
            }
            let sock = Arc::new(RawTxSocket::open(kind, &raw_cfg)?);
            if kind == TransportKind::Faketcp {
                let _ = sock.send_uni_syn();
            }
            raw_tx.insert(kind, sock);
        }

        let fec = cfg
            .fec
            .map(|c| Arc::new(Fec::new(c, format!("raw-coord {}", cfg.peer_ip))));

        Ok((
            Arc::new(Self {
                cfg: cfg.clone(),
                tx_dir,
                tx_base_dir_keys: tx_dir_keys.clone(),
                tx_state: std::sync::RwLock::new(TxEpochState {
                    epoch: 0,
                    local_boot_id,
                    dir_keys: tx_dir_keys,
                    session: tx_session,
                }),
                tx_seq: AtomicU64::new(1),
                probe_id: AtomicU64::new(1),
                raw_tx,
                udp_tx,
                faketcp_tx,
                faketcp_control,
                fec,
                metrics,
            }),
            raw_cfg,
        ))
    }

    fn local_boot_id(&self) -> [u8; 8] {
        self.tx_state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .local_boot_id
    }

    fn current_tx_epoch(&self) -> u32 {
        self.tx_state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .epoch
    }

    fn activate_tx_epoch(&self, new_epoch: u32) {
        let dir_keys = self.cfg.psk.derive_epoch_keys(self.tx_dir, new_epoch);
        let mut st = self.tx_state.write().unwrap_or_else(|e| e.into_inner());
        let session =
            self.cfg
                .psk
                .derive_epoch_session_key(self.tx_dir, st.local_boot_id, new_epoch);
        st.epoch = new_epoch;
        st.dir_keys = dir_keys;
        st.session = session;
        self.tx_seq.store(1, Ordering::Release);
    }

    /// Resets TX back to SA epoch 0 with a freshly generated `local_boot_id` and session key so
    /// restarting peers starting at epoch 0 can re-handshake without ChaCha20-Poly1305 nonce reuse.
    fn reset_tx_to_epoch0_fresh_boot(&self) -> [u8; 8] {
        let mut st = self.tx_state.write().unwrap_or_else(|e| e.into_inner());
        let old_boot = st.local_boot_id;
        let mut new_boot = [0u8; 8];
        loop {
            rand::rng().fill_bytes(&mut new_boot);
            if new_boot != old_boot {
                break;
            }
        }
        let session = self
            .cfg
            .psk
            .derive_epoch_session_key(self.tx_dir, new_boot, 0);
        st.epoch = 0;
        st.local_boot_id = new_boot;
        st.dir_keys = self.tx_base_dir_keys.clone();
        st.session = session;
        self.tx_seq.store(1, Ordering::Release);
        new_boot
    }

    fn next_data_seq(&self) -> u64 {
        loop {
            let seq = self.tx_seq.fetch_add(1, Ordering::Relaxed);
            if seq != 0 && (seq as u32) != 0 {
                return seq;
            }
        }
    }

    fn next_probe_id(&self) -> u32 {
        self.probe_id.fetch_add(1, Ordering::Relaxed) as u32
    }

    fn record_tx_send_result(
        &self,
        kind: TransportKind,
        is_control: bool,
        res: io::Result<usize>,
        send_us: u64,
    ) -> bool {
        self.metrics.record_raw_tx_send_us(send_us);
        if self.metrics.tx_hist_enabled() {
            self.metrics.record_tx_send_us(send_us);
        }
        match res {
            Ok(n) if n > 0 => {
                if is_control {
                    self.metrics.record_wire_control_tx(n);
                } else {
                    self.metrics.record_wire_data_tx(n);
                }
                true
            }
            Ok(_) => {
                self.metrics.inc_raw_tx_oversized_drops();
                false
            }
            Err(e) => {
                self.metrics.inc_raw_tx_send_errors();
                if e.raw_os_error() == Some(libc::ENOBUFS) {
                    self.metrics.inc_raw_tx_enobufs();
                } else if e.kind() == io::ErrorKind::WouldBlock {
                    self.metrics.inc_raw_tx_would_block();
                }
                debug!(
                    "TX {:?} {} send error: {e}",
                    kind,
                    if is_control { "control" } else { "data" }
                );
                false
            }
        }
    }

    fn send_raw_payload(&self, kind: TransportKind, payload: &[u8]) -> bool {
        self.send_raw_payload_for_flow(kind, 0, payload)
    }

    fn send_raw_payload_for_flow(&self, kind: TransportKind, flow_id: u32, payload: &[u8]) -> bool {
        if kind == TransportKind::Udp {
            let Some(ref udp) = self.udp_tx else {
                return false;
            };
            if !udp.has_peer() {
                return false;
            }
            let t_prep = self.metrics.tx_hist_enabled().then(Instant::now);
            let sealed = {
                let st = self.tx_state.read().unwrap_or_else(|e| e.into_inner());
                let seq = self.next_data_seq();
                seal_data_packet(
                    kind,
                    self.cfg.cipher,
                    &st.dir_keys,
                    &st.session,
                    seq,
                    payload,
                )
            };
            let Some(sealed) = sealed else {
                self.metrics.inc_raw_tx_oversized_drops();
                return false;
            };
            if let Some(t0) = t_prep {
                self.metrics
                    .record_tx_prep_us(t0.elapsed().as_micros() as u64);
            }
            let t0 = Instant::now();
            let res = udp.try_send_packet_for_flow(flow_id, &sealed);
            return self.record_tx_send_result(kind, false, res, t0.elapsed().as_micros() as u64);
        }

        let Some(sock) = self.raw_tx.get(&kind) else {
            return false;
        };
        let t_prep = self.metrics.tx_hist_enabled().then(Instant::now);
        let sealed = {
            let st = self.tx_state.read().unwrap_or_else(|e| e.into_inner());
            let seq = self.next_data_seq();
            seal_data_packet(
                kind,
                self.cfg.cipher,
                &st.dir_keys,
                &st.session,
                seq,
                payload,
            )
        };
        let Some(sealed) = sealed else {
            self.metrics.inc_raw_tx_oversized_drops();
            return false;
        };
        if let Some(t0) = t_prep {
            self.metrics
                .record_tx_prep_us(t0.elapsed().as_micros() as u64);
        }
        let t0 = Instant::now();
        let res = sock.send_packet(&sealed);
        self.record_tx_send_result(kind, false, res, t0.elapsed().as_micros() as u64)
    }

    fn send_data_mux_frame(&self, active_tx: TransportKind, mux_frame: &[u8]) -> bool {
        if active_tx == TransportKind::Faketcp && self.cfg.symmetric_faketcp {
            let Some(ref tx) = self.faketcp_tx else {
                return false;
            };
            if self.cfg.cipher == CipherMode::ChaCha20Poly1305 {
                let t_prep = self.metrics.tx_hist_enabled().then(Instant::now);
                let sealed = {
                    let st = self.tx_state.read().unwrap_or_else(|e| e.into_inner());
                    let seq = self.next_data_seq();
                    seal_data_packet(
                        TransportKind::Faketcp,
                        self.cfg.cipher,
                        &st.dir_keys,
                        &st.session,
                        seq,
                        mux_frame,
                    )
                };
                let Some(sealed) = sealed else {
                    self.metrics.inc_raw_tx_oversized_drops();
                    return false;
                };
                if let Some(t0) = t_prep {
                    self.metrics
                        .record_tx_prep_us(t0.elapsed().as_micros() as u64);
                }
                let session_id = if mux_frame.len() >= 4 {
                    u32::from_be_bytes([mux_frame[0], mux_frame[1], mux_frame[2], mux_frame[3]])
                } else {
                    0
                };
                let outer =
                    mux::encode_with_headroom(0, session_id, FrameKind::SealedData, &sealed);
                let wire_len = outer.len();
                let t0 = Instant::now();
                let ok = tx.try_send(outer).is_ok();
                if self.metrics.tx_hist_enabled() {
                    self.metrics
                        .record_tx_send_us(t0.elapsed().as_micros() as u64);
                }
                if ok {
                    self.metrics.record_wire_data_tx(wire_len);
                }
                return ok;
            }
            return tx.try_send(mux_frame.to_vec()).is_ok();
        }
        let flow_id = if mux_frame.len() >= 4 {
            u32::from_be_bytes([mux_frame[0], mux_frame[1], mux_frame[2], mux_frame[3]])
        } else {
            0
        };
        if let Some(ref fec) = self.fec {
            let mut buf = vec![0u8; HEADROOM + mux_frame.len()];
            buf[HEADROOM..].copy_from_slice(mux_frame);
            let parity = fec.encode_datagram(&mut buf);
            let ok = self.send_raw_payload_for_flow(active_tx, flow_id, &buf);
            for p in parity {
                if self.send_raw_payload_for_flow(active_tx, flow_id, &p) {
                    self.metrics.record_wire_fec_tx(p.len());
                }
            }
            ok
        } else {
            self.send_raw_payload_for_flow(active_tx, flow_id, mux_frame)
        }
    }

    fn send_control_frame_bytes(
        &self,
        kind: TransportKind,
        frame: &[u8],
        override_udp_target: Option<SocketAddr>,
        use_epoch0: bool,
    ) -> bool {
        let dir_keys = if use_epoch0 {
            self.tx_base_dir_keys.clone()
        } else {
            self.tx_state
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .dir_keys
                .clone()
        };
        if kind == TransportKind::Faketcp && self.cfg.symmetric_faketcp {
            if self
                .faketcp_control
                .as_ref()
                .is_some_and(|c| c.healthy_streams() > 0)
                && let Some(ref tx) = self.faketcp_tx
            {
                let Some(sealed) =
                    seal_control_packet(TransportKind::Faketcp, self.cfg.cipher, &dir_keys, frame)
                else {
                    return false;
                };
                let outer = mux::encode_with_headroom(0, 0, FrameKind::SealedData, &sealed);
                let wire_len = outer.len();
                let ok = tx.try_send(outer).is_ok();
                if ok {
                    self.metrics.record_wire_control_tx(wire_len);
                }
                return ok;
            }
            return false;
        }
        if kind == TransportKind::Udp {
            let Some(ref udp) = self.udp_tx else {
                return false;
            };
            if override_udp_target.is_none() && !udp.has_peer() {
                return false;
            }
            if let Some(sealed) = seal_control_packet(kind, self.cfg.cipher, &dir_keys, frame) {
                let t0 = Instant::now();
                let res = match override_udp_target {
                    Some(target) => udp.try_send_packet_to(&sealed, target),
                    None => udp.try_send_packet(&sealed),
                };
                return self.record_tx_send_result(
                    kind,
                    true,
                    res,
                    t0.elapsed().as_micros() as u64,
                );
            }
            return false;
        }
        let Some(sock) = self.raw_tx.get(&kind) else {
            return false;
        };
        if let Some(sealed) = seal_control_packet(kind, self.cfg.cipher, &dir_keys, frame) {
            let t0 = Instant::now();
            let res = sock.send_packet(&sealed);
            return self.record_tx_send_result(kind, true, res, t0.elapsed().as_micros() as u64);
        }
        false
    }

    fn send_control(
        &self,
        kind: TransportKind,
        frame_kind: FrameKind,
        ctrl: &TransportControlPayload,
    ) -> bool {
        self.send_control_with_options(kind, frame_kind, ctrl, None, false)
    }

    fn send_control_with_options(
        &self,
        kind: TransportKind,
        frame_kind: FrameKind,
        ctrl: &TransportControlPayload,
        override_udp_target: Option<SocketAddr>,
        use_epoch0: bool,
    ) -> bool {
        let frame = mux::encode_transport_control(0, frame_kind, ctrl);
        self.send_control_frame_bytes(kind, &frame, override_udp_target, use_epoch0)
    }

    fn send_rekey(
        &self,
        kind: TransportKind,
        frame_kind: FrameKind,
        payload: &TransportRekeyPayload,
    ) -> bool {
        let frame = mux::encode_transport_rekey(0, frame_kind, payload);
        self.send_control_frame_bytes(kind, &frame, None, false)
    }

    fn send_ping(
        &self,
        kind: TransportKind,
        active_rx: Option<TransportKind>,
    ) -> Option<(u32, u64)> {
        let probe_id = self.next_probe_id();
        let mut challenge = rand::random::<u64>();
        if challenge == 0 {
            challenge = 1;
        }
        let ctrl = TransportControlPayload {
            probe_id,
            tx_transport_id: kind.as_u8(),
            rx_transport_id: active_rx.unwrap_or(self.cfg.rx_candidates[0]).as_u8(),
            boot_id: self.local_boot_id(),
            challenge,
            echoed_challenge: 0,
            timestamp_us: now_epoch_us(),
            inbound_grant: None,
        };
        if self.send_control(kind, FrameKind::TransportPing, &ctrl) {
            Some((probe_id, challenge))
        } else {
            None
        }
    }

    fn reprime_uni_syn(&self) {
        if !self.cfg.symmetric_faketcp
            && let Some(sock) = self.raw_tx.get(&TransportKind::Faketcp)
        {
            let _ = sock.send_uni_syn();
        }
    }
}

type RawRxPacket = (TransportKind, Vec<u8>, Option<SocketAddr>);

fn spawn_raw_rx_tasks(
    cfg: &CoordinatorConfig,
    raw_cfg: &RawSocketConfig,
    udp_transport: Option<Arc<UdpObfsTransport>>,
    metrics: &Arc<Metrics>,
    shutdown: &CancellationToken,
) -> io::Result<(
    mpsc::Receiver<RawRxPacket>,
    HashMap<TransportKind, RawRxFilterHandle>,
)> {
    let (rx_tx, rx_rx) = mpsc::channel(RAW_RX_CHANNEL_CAP);
    let mut filter_handles = HashMap::new();
    for &kind in &cfg.rx_candidates {
        if kind == TransportKind::Faketcp && cfg.symmetric_faketcp {
            continue;
        }
        if kind == TransportKind::Udp {
            let Some(udp) = udp_transport.clone() else {
                continue;
            };
            for sock_idx in 0..udp.socket_count() {
                let udp_i = udp.clone();
                let tx = rx_tx.clone();
                let rx_metrics = metrics.clone();
                let sd = shutdown.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 2048];
                    loop {
                        tokio::select! {
                            res = udp_i.recv_from_index(sock_idx, &mut buf) => match res {
                                Ok((n, src)) if n > 0 => {
                                    match tx.try_send((TransportKind::Udp, buf[..n].to_vec(), Some(src))) {
                                        Ok(()) => {}
                                        Err(mpsc::error::TrySendError::Full(_)) => {
                                            rx_metrics.inc_raw_rx_queue_drops_full();
                                        }
                                        Err(mpsc::error::TrySendError::Closed(_)) => {
                                            rx_metrics.inc_raw_rx_queue_drops_closed();
                                            return;
                                        }
                                    }
                                }
                                Ok(_) => {}
                                Err(e) => {
                                    warn!("UDP obfs RX[{sock_idx}] recv error: {e}");
                                    time::sleep(Duration::from_millis(50)).await;
                                }
                            },
                            _ = sd.cancelled() => return,
                        }
                    }
                });
            }
            continue;
        }
        let mut sock = RawRxSocket::open(kind, raw_cfg)?;
        filter_handles.insert(kind, sock.filter_handle());
        let tx = rx_tx.clone();
        let rx_metrics = metrics.clone();
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let mut batch = Vec::with_capacity(64);
            loop {
                tokio::select! {
                    res = sock.recv_batch(&mut batch) => match res {
                        Ok(_) => {
                            for pkt in batch.drain(..) {
                                match tx.try_send((kind, pkt, None)) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                        rx_metrics.inc_raw_rx_queue_drops_full();
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        rx_metrics.inc_raw_rx_queue_drops_closed();
                                        return;
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            warn!("Raw RX {:?} recv error: {e}", kind);
                            time::sleep(Duration::from_millis(50)).await;
                        }
                    },
                    _ = sd.cancelled() => return,
                }
            }
        });
    }
    Ok((rx_rx, filter_handles))
}

struct RxEpochSlot {
    epoch: u32,
    dir_keys: DirectionalKeys,
    session: SessionKeyMaterial,
    replay: ReplayWindow,
}

struct PendingRxEpoch {
    slot: RxEpochSlot,
    installed_at: Instant,
}

struct DrainingRxEpoch {
    slot: RxEpochSlot,
    drain_until: Instant,
}

struct TxRekeyPending {
    epoch: u32,
    nonce: u64,
    started_at: Instant,
    last_sent_at: Instant,
}

struct CoordRuntime {
    tx: Arc<TxEngine>,
    rx_dir: Direction,
    rx_base_dir_keys: DirectionalKeys,
    rx_active: Option<RxEpochSlot>,
    rx_pending: Option<PendingRxEpoch>,
    rx_previous: Option<DrainingRxEpoch>,
    rx_filters: HashMap<TransportKind, RawRxFilterHandle>,
    rx_recovery_epoch0_open: bool,
    tx_rekey_pending: Option<TxRekeyPending>,
    last_tx_rekey_at: Option<Instant>,
    rx_handshake: BootHandshakeState,
    pending_pings: PendingPings,
    fc: FailoverController,
    active_rx: Option<TransportKind>,
    last_rx_at: Option<Instant>,
    metrics: Arc<Metrics>,
    recovered: Vec<Vec<u8>>,
    prev_fec_recovered: u64,
    prev_fec_lost_groups: u64,
}

impl CoordRuntime {
    fn new(
        tx: Arc<TxEngine>,
        rx_dir: Direction,
        rx_filters: HashMap<TransportKind, RawRxFilterHandle>,
        metrics: Arc<Metrics>,
    ) -> Self {
        let cfg = &tx.cfg;
        let rx_base_dir_keys = cfg.psk.derive_epoch_keys(rx_dir, 0);
        let rx_handshake = BootHandshakeState::new(rx_dir, tx.local_boot_id());
        let fc = FailoverController::new(
            cfg.tx_candidates.clone(),
            cfg.symmetric_faketcp,
            cfg.fallback_delay,
            cfg.fallback_failback,
            cfg.fallback_probe_interval,
        );
        let fb_tx = if cfg.tx_candidates.len() > 1 {
            &cfg.tx_candidates[1..]
        } else {
            &[]
        };
        let fb_rx = if cfg.rx_candidates.len() > 1 {
            &cfg.rx_candidates[1..]
        } else {
            &[]
        };
        metrics.set_wire_transports(
            cfg.tx_candidates[0],
            cfg.rx_candidates[0],
            fb_tx,
            fb_rx,
            cfg.cipher,
        );
        if !cfg.symmetric_faketcp {
            metrics.set_target_streams(1);
        }
        metrics.set_active_wire_transports(Some(fc.active_tx), None);
        Self {
            tx,
            rx_dir,
            rx_base_dir_keys,
            rx_active: None,
            rx_pending: None,
            rx_previous: None,
            rx_filters,
            rx_recovery_epoch0_open: false,
            tx_rekey_pending: None,
            last_tx_rekey_at: None,
            rx_handshake,
            pending_pings: PendingPings::default(),
            fc,
            active_rx: None,
            last_rx_at: None,
            metrics,
            recovered: Vec::new(),
            prev_fec_recovered: 0,
            prev_fec_lost_groups: 0,
        }
    }

    fn update_rx_filters(&self, keys: &[DirectionalKeys]) {
        for (kind, handle) in &self.rx_filters {
            if let Err(e) = handle.set_epochs(keys) {
                warn!(
                    "Failed to update {:?} RX cBPF filter for SA epoch rotation: {e}",
                    kind
                );
            }
        }
    }

    fn reset_rx_epochs_for_peer(&mut self, boot_id: [u8; 8]) {
        let dir_keys = self.rx_base_dir_keys.clone();
        let session = self
            .tx
            .cfg
            .psk
            .derive_epoch_session_key(self.rx_dir, boot_id, 0);
        self.rx_active = Some(RxEpochSlot {
            epoch: 0,
            dir_keys: dir_keys.clone(),
            session,
            replay: ReplayWindow::default(),
        });
        self.rx_pending = None;
        self.rx_previous = None;
        self.rx_recovery_epoch0_open = false;
        self.update_rx_filters(&[dir_keys]);
    }

    /// Resets RX epochs for a freshly authenticated peer boot and, if TX had already rotated
    /// past epoch 0 (or had a rekey offer in flight), atomically rotates our own `local_boot_id`
    /// and resets TX back to epoch 0 with a fresh session key (preventing nonce reuse).
    /// Returns `true` when TX was reset and an immediate epoch-0 `TransportPing` should be sent
    /// (after any UDP peer address update completes).
    fn on_peer_freshly_installed(&mut self, peer_boot_id: [u8; 8], now: Instant) -> bool {
        self.reset_rx_epochs_for_peer(peer_boot_id);
        if let Some(ref udp) = self.tx.udp_tx {
            udp.reset_authenticated_peers();
        }
        if self.tx.current_tx_epoch() > 0 || self.tx_rekey_pending.is_some() {
            let new_boot_id = self.tx.reset_tx_to_epoch0_fresh_boot();
            self.rx_handshake.local_boot_id = new_boot_id;
            self.tx_rekey_pending = None;
            self.last_tx_rekey_at = Some(now);
            info!(
                "Reset TX SA to epoch 0 with fresh local_boot_id={:02x?} after peer restart",
                new_boot_id
            );
            true
        } else {
            false
        }
    }

    fn rekey_drain_duration(&self) -> Duration {
        let rtt = Duration::from_millis(u64::from(self.metrics.pool_rtt_ms()));
        (rtt * 2).clamp(REKEY_DRAIN_MIN, REKEY_DRAIN_MAX)
    }

    fn promote_pending_rx_epoch(&mut self, now: Instant) {
        let Some(pending) = self.rx_pending.take() else {
            return;
        };
        let new_epoch = pending.slot.epoch;
        let drain_dur = self.rekey_drain_duration();
        let old_active = self.rx_active.replace(pending.slot);
        if let Some(old) = old_active {
            self.rx_previous = Some(DrainingRxEpoch {
                slot: old,
                drain_until: now + drain_dur,
            });
        }
        self.rx_recovery_epoch0_open = false;
        info!(
            "Promoted RX SA epoch -> {} (draining previous epoch for {}ms)",
            new_epoch,
            drain_dur.as_millis()
        );
    }

    fn maybe_finish_rx_drain(&mut self, now: Instant) {
        if let Some(ref prev) = self.rx_previous
            && now >= prev.drain_until
        {
            let old_epoch = prev.slot.epoch;
            self.rx_previous = None;
            if let Some(ref active) = self.rx_active {
                let active_keys = active.dir_keys.clone();
                self.update_rx_filters(&[active_keys]);
                info!(
                    "Completed RX SA epoch drain (retired epoch {}, tightened filter to epoch {})",
                    old_epoch, active.epoch
                );
            }
        }
        if let Some(ref pending) = self.rx_pending
            && now.saturating_duration_since(pending.installed_at) >= REKEY_PENDING_RX_TIMEOUT
        {
            let stale_epoch = pending.slot.epoch;
            self.rx_pending = None;
            if let Some(ref active) = self.rx_active {
                let active_keys = active.dir_keys.clone();
                self.update_rx_filters(&[active_keys]);
            }
            warn!(
                "Expired unused pending RX SA epoch {} after {}s; tightened filter",
                stale_epoch,
                REKEY_PENDING_RX_TIMEOUT.as_secs()
            );
        }
        // If peer went silent past fallback timeout while on epoch > 0, widen cBPF to also
        // accept epoch 0 so a rebooted peer can re-complete the 1-RTT boot handshake.
        if self.rx_pending.is_none()
            && self.rx_previous.is_none()
            && !self.rx_recovery_epoch0_open
            && let Some(ref active) = self.rx_active
            && active.epoch > 0
            && self.last_rx_at.is_some_and(|t| {
                now.saturating_duration_since(t)
                    >= self.tx.cfg.fallback_delay.max(Duration::from_secs(10))
            })
        {
            let active_keys = active.dir_keys.clone();
            let base_keys = self.rx_base_dir_keys.clone();
            self.rx_recovery_epoch0_open = true;
            self.update_rx_filters(&[active_keys, base_keys]);
        }
    }

    /// Opens an inbound control packet without mutating `rx_pending` state.
    /// Returns `(plaintext, matched_pending)` so callers promote `rx_pending` ONLY after verifying
    /// that the decoded control frame belongs to the active authenticated peer.
    fn open_rx_control_packet(
        &self,
        rx_kind: TransportKind,
        pkt: &[u8],
    ) -> Option<(Vec<u8>, bool)> {
        let cipher = self.tx.cfg.cipher;
        if let Some(ref active) = self.rx_active
            && let Some(pt) = open_control_packet(rx_kind, cipher, &active.dir_keys, pkt)
        {
            return Some((pt, false));
        }
        if let Some(ref pending) = self.rx_pending
            && let Some(pt) = open_control_packet(rx_kind, cipher, &pending.slot.dir_keys, pkt)
        {
            return Some((pt, true));
        }
        if let Some(ref prev) = self.rx_previous
            && let Some(pt) = open_control_packet(rx_kind, cipher, &prev.slot.dir_keys, pkt)
        {
            return Some((pt, false));
        }
        if self.rx_active.as_ref().is_none_or(|a| a.epoch != 0)
            && let Some(pt) = open_control_packet(rx_kind, cipher, &self.rx_base_dir_keys, pkt)
        {
            return Some((pt, false));
        }
        None
    }

    fn open_rx_data_packet(
        &mut self,
        rx_kind: TransportKind,
        pkt: &[u8],
        now: Instant,
    ) -> Option<Vec<u8>> {
        let cipher = self.tx.cfg.cipher;
        if let Some(ref mut active) = self.rx_active
            && let Some((seq, inner)) =
                open_data_packet(rx_kind, cipher, &active.dir_keys, &active.session, pkt)
        {
            return active.replay.check_and_accept(seq).then_some(inner);
        }
        if let Some(ref mut pending) = self.rx_pending
            && let Some((seq, inner)) = open_data_packet(
                rx_kind,
                cipher,
                &pending.slot.dir_keys,
                &pending.slot.session,
                pkt,
            )
        {
            if !pending.slot.replay.check_and_accept(seq) {
                return None;
            }
            self.promote_pending_rx_epoch(now);
            return Some(inner);
        }
        if let Some(ref mut prev) = self.rx_previous
            && let Some((seq, inner)) = open_data_packet(
                rx_kind,
                cipher,
                &prev.slot.dir_keys,
                &prev.slot.session,
                pkt,
            )
        {
            return prev.slot.replay.check_and_accept(seq).then_some(inner);
        }
        None
    }

    fn handle_rekey_offer(
        &mut self,
        rx_kind: TransportKind,
        offer: &TransportRekeyPayload,
        src_addr: Option<SocketAddr>,
        matched_pending: bool,
        now: Instant,
    ) {
        if rx_kind == TransportKind::Udp
            && let Some(src) = src_addr
            && self
                .tx
                .udp_tx
                .as_ref()
                .is_some_and(|u| !u.is_current_peer(src))
        {
            debug!("Ignoring TransportRekeyOffer from unverified UDP source {src}");
            return;
        }
        let Some(peer_boot_id) = self.rx_handshake.peer_boot_id else {
            return;
        };
        if offer.boot_id != peer_boot_id {
            debug!("Ignoring TransportRekeyOffer with mismatched peer boot_id");
            return;
        }
        if matched_pending {
            self.promote_pending_rx_epoch(now);
        }
        self.maybe_finish_rx_drain(now);
        let Some(ref active) = self.rx_active else {
            return;
        };

        let send_ack = if offer.epoch == active.epoch {
            true
        } else if let Some(ref mut pending) = self.rx_pending {
            if pending.slot.epoch == offer.epoch {
                pending.installed_at = now;
                true
            } else {
                false
            }
        } else if self.rx_previous.is_none()
            && offer.epoch > active.epoch
            && offer.epoch == active.epoch.saturating_add(1)
        {
            let active_keys = active.dir_keys.clone();
            let next_keys = self.tx.cfg.psk.derive_epoch_keys(self.rx_dir, offer.epoch);
            let next_session =
                self.tx
                    .cfg
                    .psk
                    .derive_epoch_session_key(self.rx_dir, peer_boot_id, offer.epoch);
            self.rx_pending = Some(PendingRxEpoch {
                slot: RxEpochSlot {
                    epoch: offer.epoch,
                    dir_keys: next_keys.clone(),
                    session: next_session,
                    replay: ReplayWindow::default(),
                },
                installed_at: now,
            });
            self.rx_recovery_epoch0_open = false;
            // Synchronously widen cBPF filter to accept both current and next epoch BEFORE ACKing.
            self.update_rx_filters(&[active_keys, next_keys]);
            true
        } else {
            debug!(
                "Deferring or ignoring TransportRekeyOffer(epoch={}) while active_epoch={}, draining={}",
                offer.epoch,
                active.epoch,
                self.rx_previous.is_some()
            );
            false
        };

        if send_ack {
            self.active_rx = Some(rx_kind);
            self.last_rx_at = Some(now);
            let ack = TransportRekeyPayload {
                epoch: offer.epoch,
                boot_id: offer.boot_id,
                nonce: offer.nonce,
            };
            let _ = self
                .tx
                .send_rekey(self.fc.active_tx, FrameKind::TransportRekeyAck, &ack);
        }
    }

    fn handle_rekey_ack(
        &mut self,
        rx_kind: TransportKind,
        ack: &TransportRekeyPayload,
        src_addr: Option<SocketAddr>,
        matched_pending: bool,
        now: Instant,
    ) {
        if rx_kind == TransportKind::Udp
            && let Some(src) = src_addr
            && self
                .tx
                .udp_tx
                .as_ref()
                .is_some_and(|u| !u.is_current_peer(src))
        {
            debug!("Ignoring TransportRekeyAck from unverified UDP source {src}");
            return;
        }
        let local_boot_id = self.tx.local_boot_id();
        let matches = self.tx_rekey_pending.as_ref().is_some_and(|p| {
            p.epoch == ack.epoch && p.nonce == ack.nonce && ack.boot_id == local_boot_id
        });
        if !matches {
            debug!(
                "Ignoring unsolicited or mismatched TransportRekeyAck(epoch={})",
                ack.epoch
            );
            return;
        }
        if matched_pending {
            self.promote_pending_rx_epoch(now);
        }
        self.tx_rekey_pending = None;
        self.tx.activate_tx_epoch(ack.epoch);
        self.last_tx_rekey_at = Some(now);
        self.active_rx = Some(rx_kind);
        self.last_rx_at = Some(now);
        self.metrics.inc_rekeys_completed();
        info!(
            "Completed hitless SA epoch rekey: tx_epoch={} (rekeys_completed={})",
            ack.epoch,
            self.metrics.rekeys_completed()
        );
        // Send an immediate ping tagged with the new TX epoch so even an idle tunnel
        // promotes the responder's pending RX slot and starts its drain timer.
        self.send_ping(self.fc.active_tx);
    }

    fn on_rekey_tick(&mut self, now: Instant) {
        self.maybe_finish_rx_drain(now);
        let Some(interval) = self.tx.cfg.rekey_interval else {
            return;
        };
        if !self.fc.is_confirmed() || self.rx_handshake.peer_session_key.is_none() {
            return;
        }
        let anchor = *self.last_tx_rekey_at.get_or_insert(now);

        if let Some(ref mut pending) = self.tx_rekey_pending {
            if now.saturating_duration_since(pending.started_at) >= REKEY_OFFER_TIMEOUT {
                warn!(
                    "Timed out waiting for TransportRekeyAck for epoch {}; will retry later",
                    pending.epoch
                );
                self.tx_rekey_pending = None;
                self.last_tx_rekey_at = Some(now);
                return;
            }
            if now.saturating_duration_since(pending.last_sent_at) >= REKEY_OFFER_RETRY_INTERVAL {
                let offer = TransportRekeyPayload {
                    epoch: pending.epoch,
                    boot_id: self.tx.local_boot_id(),
                    nonce: pending.nonce,
                };
                pending.last_sent_at = now;
                let _ =
                    self.tx
                        .send_rekey(self.fc.active_tx, FrameKind::TransportRekeyOffer, &offer);
            }
            return;
        }

        if now.saturating_duration_since(anchor) >= interval {
            let cur_epoch = self.tx.current_tx_epoch();
            let next_epoch = cur_epoch.saturating_add(1);
            if next_epoch == cur_epoch {
                return;
            }
            let mut nonce = rand::random::<u64>();
            if nonce == 0 {
                nonce = 1;
            }
            let offer = TransportRekeyPayload {
                epoch: next_epoch,
                boot_id: self.tx.local_boot_id(),
                nonce,
            };
            self.tx_rekey_pending = Some(TxRekeyPending {
                epoch: next_epoch,
                nonce,
                started_at: now,
                last_sent_at: now,
            });
            let _ = self
                .tx
                .send_rekey(self.fc.active_tx, FrameKind::TransportRekeyOffer, &offer);
        }
    }

    fn send_ping(&mut self, kind: TransportKind) {
        if let Some((probe_id, challenge)) = self.tx.send_ping(kind, self.active_rx) {
            self.pending_pings.record(probe_id, kind, challenge);
        }
    }

    fn publish_health(&mut self, now: Instant) {
        if self.fc.is_confirmed() && self.rx_handshake.peer_session_key.is_some() {
            self.last_tx_rekey_at.get_or_insert(now);
        }
        self.metrics
            .set_active_wire_transports(Some(self.fc.active_tx), self.active_rx);
        let rx_fresh = self.last_rx_at.is_some_and(|t| {
            now.saturating_duration_since(t)
                < self.tx.cfg.fallback_delay.max(Duration::from_secs(10))
        });
        let healthy =
            if self.fc.active_tx == TransportKind::Faketcp && self.tx.cfg.symmetric_faketcp {
                self.tx
                    .faketcp_control
                    .as_ref()
                    .map_or(0, |c| c.healthy_streams())
            } else if self.fc.is_confirmed()
                && self.rx_handshake.peer_session_key.is_some()
                && self.active_rx.is_some()
                && rx_fresh
            {
                1
            } else {
                0
            };
        self.metrics.set_stream_counts(healthy, 0);
    }

    fn handle_control_frame(
        &mut self,
        rx_kind: TransportKind,
        frame: &[u8],
        src_addr: Option<SocketAddr>,
        matched_pending: bool,
    ) {
        let Some(mux_frame) = mux::decode(frame) else {
            return;
        };
        let now = Instant::now();
        match mux_frame.kind {
            FrameKind::TransportRekeyOffer => {
                if let Some(offer) = mux::decode_transport_rekey(mux_frame.payload) {
                    self.handle_rekey_offer(rx_kind, &offer, src_addr, matched_pending, now);
                }
                self.publish_health(now);
                return;
            }
            FrameKind::TransportRekeyAck => {
                if let Some(ack) = mux::decode_transport_rekey(mux_frame.payload) {
                    self.handle_rekey_ack(rx_kind, &ack, src_addr, matched_pending, now);
                }
                self.publish_health(now);
                return;
            }
            _ => {}
        }
        let Some(ctrl) = mux::decode_transport_control(mux_frame.payload) else {
            return;
        };

        match mux_frame.kind {
            FrameKind::TransportPing => {
                let udp_unverified_src = if rx_kind == TransportKind::Udp {
                    src_addr.filter(|&src| {
                        self.tx
                            .udp_tx
                            .as_ref()
                            .is_some_and(|u| !u.is_current_peer(src))
                    })
                } else {
                    None
                };
                let (mut b_chal, accepted, freshly_installed) = self
                    .rx_handshake
                    .on_peer_ping_detailed(&self.tx.cfg.psk, &ctrl);
                let mut send_post_reset_ping = false;
                if freshly_installed {
                    send_post_reset_ping = self.on_peer_freshly_installed(ctrl.boot_id, now);
                }

                let udp_reply_target = if let Some(roam_src) = udp_unverified_src {
                    if freshly_installed {
                        if let Some(ref udp) = self.tx.udp_tx {
                            let had_peer = udp.has_peer();
                            udp.update_authenticated_peer(roam_src);
                            if (!had_peer || send_post_reset_ping)
                                && self.tx.cfg.tx_candidates.contains(&TransportKind::Udp)
                            {
                                self.send_ping(TransportKind::Udp);
                                send_post_reset_ping = false;
                            }
                        }
                        self.active_rx = Some(rx_kind);
                        self.last_rx_at = Some(now);
                        None
                    } else {
                        // Never overwrite active `udp.peer` (or touch session liveness) on an
                        // unverified/replayed TransportPing. Issue a fresh challenge and reply
                        // directly to `roam_src` until TransportConfirm proves liveness.
                        if b_chal == 0 {
                            b_chal = self.rx_handshake.issue_roam_challenge(roam_src);
                        }
                        Some(roam_src)
                    }
                } else {
                    if freshly_installed
                        && rx_kind == TransportKind::Udp
                        && let Some(src) = src_addr
                        && let Some(ref udp) = self.tx.udp_tx
                    {
                        // Re-add the restarted peer's endpoint after `on_peer_freshly_installed`
                        // cleared the prior boot's ring (handles fixed NAT port reuse).
                        udp.update_authenticated_peer(src);
                    }
                    if accepted {
                        if matched_pending && !freshly_installed {
                            self.promote_pending_rx_epoch(now);
                        }
                        self.active_rx = Some(rx_kind);
                        self.last_rx_at = Some(now);
                    }
                    None
                };
                if send_post_reset_ping {
                    self.send_ping(self.fc.active_tx);
                }

                // When challenging an unknown/restarted peer (`!accepted`), seal the challenge
                // Pong with epoch-0 base wire IDs (without mutating `tx_state` or `udp.peer`)
                // so a freshly booted peer at epoch 0 can receive it and complete 1-RTT confirm.
                let use_epoch0_reply = !accepted;
                let pong = TransportControlPayload {
                    probe_id: ctrl.probe_id,
                    tx_transport_id: ctrl.tx_transport_id,
                    rx_transport_id: rx_kind.as_u8(),
                    boot_id: self.tx.local_boot_id(),
                    challenge: b_chal,
                    echoed_challenge: ctrl.challenge,
                    timestamp_us: ctrl.timestamp_us,
                    inbound_grant: self.metrics.local_outbound_grant(),
                };
                if let Some(target) = udp_reply_target {
                    let _ = self.tx.send_control_with_options(
                        TransportKind::Udp,
                        FrameKind::TransportPong,
                        &pong,
                        Some(target),
                        use_epoch0_reply,
                    );
                } else if self.fc.is_confirmed() {
                    let _ = self.tx.send_control_with_options(
                        self.fc.active_tx,
                        FrameKind::TransportPong,
                        &pong,
                        None,
                        use_epoch0_reply,
                    );
                } else {
                    // Unconfirmed own TX: blast Pong across all candidates so peer gets it.
                    for &k in &self.tx.cfg.tx_candidates {
                        let _ = self.tx.send_control_with_options(
                            k,
                            FrameKind::TransportPong,
                            &pong,
                            None,
                            use_epoch0_reply,
                        );
                    }
                }
            }
            FrameKind::TransportPong => {
                let Some(confirmed_tx) = TransportKind::from_u8(ctrl.tx_transport_id) else {
                    return;
                };
                if !self.pending_pings.verify_and_consume(
                    ctrl.probe_id,
                    confirmed_tx,
                    ctrl.echoed_challenge,
                ) {
                    debug!(
                        "Ignoring unsolicited or replayed TransportPong (probe_id={}, tx={:?})",
                        ctrl.probe_id, confirmed_tx
                    );
                    return;
                }
                if matched_pending {
                    self.promote_pending_rx_epoch(now);
                }
                if rx_kind == TransportKind::Udp
                    && let Some(peer) = src_addr
                    && let Some(ref udp) = self.tx.udp_tx
                {
                    udp.update_authenticated_peer(peer);
                }
                self.active_rx = Some(rx_kind);
                self.last_rx_at = Some(now);
                let (switched, is_failover, is_failback) =
                    self.fc.note_tx_confirmed_event(confirmed_tx, now);
                if is_failover {
                    self.metrics.inc_transport_failovers();
                    info!(
                        "Transport failover -> active_tx={:?} (failovers={})",
                        self.fc.active_tx, self.fc.failovers_total
                    );
                }
                if is_failback {
                    self.metrics.inc_transport_failbacks();
                    info!(
                        "Transport failback -> active_tx={:?} (failbacks={})",
                        self.fc.active_tx, self.fc.failbacks_total
                    );
                }
                if switched.is_some()
                    && let Some(ref pc) = self.tx.faketcp_control
                {
                    pc.set_paused(self.fc.faketcp_paused);
                }
                if ctrl.timestamp_us > 0 {
                    let rtt_us = now_epoch_us().saturating_sub(ctrl.timestamp_us);
                    if rtt_us > 0 && rtt_us < 30_000_000 {
                        self.metrics.record_rtt_us(rtt_us);
                    }
                }
                if let Some(grant) = ctrl.inbound_grant {
                    self.metrics.set_peer_inbound_grant(grant);
                }
                if ctrl.challenge != 0 {
                    let confirm = TransportControlPayload {
                        probe_id: ctrl.probe_id,
                        tx_transport_id: confirmed_tx.as_u8(),
                        rx_transport_id: rx_kind.as_u8(),
                        boot_id: self.tx.local_boot_id(),
                        challenge: 0,
                        echoed_challenge: ctrl.challenge,
                        timestamp_us: ctrl.timestamp_us,
                        inbound_grant: None,
                    };
                    let _ =
                        self.tx
                            .send_control(confirmed_tx, FrameKind::TransportConfirm, &confirm);
                    if self.fc.active_tx != confirmed_tx {
                        let _ = self.tx.send_control(
                            self.fc.active_tx,
                            FrameKind::TransportConfirm,
                            &confirm,
                        );
                    }
                }
            }
            FrameKind::TransportConfirm => {
                let roam_verified = if rx_kind == TransportKind::Udp {
                    src_addr.is_some_and(|src| {
                        self.rx_handshake
                            .verify_and_consume_roam_challenge(src, ctrl.echoed_challenge)
                    })
                } else {
                    false
                };
                let was_installed = self.rx_handshake.peer_boot_id == Some(ctrl.boot_id);
                let (accepted, freshly_installed) = self
                    .rx_handshake
                    .on_peer_confirm_detailed(&self.tx.cfg.psk, &ctrl);
                let mut send_post_reset_ping = false;
                if freshly_installed {
                    send_post_reset_ping = self.on_peer_freshly_installed(ctrl.boot_id, now);
                }
                let udp_unverified_src = if rx_kind == TransportKind::Udp {
                    src_addr.filter(|&src| {
                        self.tx
                            .udp_tx
                            .as_ref()
                            .is_some_and(|u| !u.is_current_peer(src))
                    })
                } else {
                    None
                };
                if let Some(roam_src) = udp_unverified_src {
                    if freshly_installed || roam_verified {
                        if matched_pending && !freshly_installed {
                            self.promote_pending_rx_epoch(now);
                        }
                        let mut trigger_ping = send_post_reset_ping;
                        if let Some(ref udp) = self.tx.udp_tx {
                            let had_peer = udp.has_peer();
                            udp.update_authenticated_peer(roam_src);
                            if !had_peer || freshly_installed {
                                trigger_ping = true;
                            }
                        }
                        self.active_rx = Some(rx_kind);
                        self.last_rx_at = Some(now);
                        if !was_installed && freshly_installed {
                            info!(
                                "Installed peer session key for boot_id={:02x?} via {:?}",
                                ctrl.boot_id, rx_kind
                            );
                        }
                        if trigger_ping && self.tx.cfg.tx_candidates.contains(&TransportKind::Udp) {
                            self.send_ping(TransportKind::Udp);
                        }
                    } else {
                        debug!(
                            "Ignoring replayed or unchallenged UDP TransportConfirm from {roam_src}"
                        );
                        return;
                    }
                } else if accepted || roam_verified {
                    if freshly_installed
                        && rx_kind == TransportKind::Udp
                        && let Some(src) = src_addr
                        && let Some(ref udp) = self.tx.udp_tx
                    {
                        udp.update_authenticated_peer(src);
                    }
                    if matched_pending && !freshly_installed {
                        self.promote_pending_rx_epoch(now);
                    }
                    self.active_rx = Some(rx_kind);
                    self.last_rx_at = Some(now);
                    if !was_installed && freshly_installed {
                        info!(
                            "Installed peer session key for boot_id={:02x?} via {:?}",
                            ctrl.boot_id, rx_kind
                        );
                    }
                    if send_post_reset_ping {
                        self.send_ping(self.fc.active_tx);
                    }
                }
            }
            _ => {}
        }
        self.publish_health(now);
    }

    fn process_raw_packet(
        &mut self,
        rx_kind: TransportKind,
        pkt: &[u8],
        src_addr: Option<SocketAddr>,
        mut on_data: impl FnMut(&[u8]),
    ) {
        let now = Instant::now();
        if is_control_packet(rx_kind, pkt) {
            if let Some((pt, matched_pending)) = self.open_rx_control_packet(rx_kind, pkt) {
                self.metrics.record_wire_control_rx(pkt.len());
                self.handle_control_frame(rx_kind, &pt, src_addr, matched_pending);
            }
            return;
        }
        if self.rx_active.is_none() {
            trace!("Dropping raw data packet before peer 1-RTT boot handshake completes");
            return;
        }
        let Some(inner) = self.open_rx_data_packet(rx_kind, pkt, now) else {
            return;
        };
        if rx_kind == TransportKind::Udp
            && let Some(peer) = src_addr
            && let Some(ref udp) = self.tx.udp_tx
        {
            if self.tx.fec.is_none()
                && let Some(m) = mux::decode(&inner)
            {
                udp.record_authenticated_flow_peer(m.session_id, peer);
            } else {
                udp.update_authenticated_peer(peer);
            }
        }
        self.metrics.record_wire_data_rx(pkt.len());
        self.active_rx = Some(rx_kind);
        self.last_rx_at = Some(now);

        if let Some(ref fec) = self.tx.fec {
            fec::decode(fec, &inner, &mut self.recovered, |frame| {
                on_data(frame);
            });
            let snap = fec.stats_snapshot();
            let d_rec = snap.recovered.saturating_sub(self.prev_fec_recovered);
            let d_lost = snap.lost_groups.saturating_sub(self.prev_fec_lost_groups);
            if d_rec > 0 {
                self.metrics.add_fec_recovered(d_rec);
            }
            if d_lost > 0 {
                self.metrics.add_fec_lost_groups(d_lost);
            }
            self.prev_fec_recovered = snap.recovered;
            self.prev_fec_lost_groups = snap.lost_groups;
        } else {
            on_data(&inner);
        }
    }

    fn process_faketcp_bridge_frame(&mut self, frame: &[u8], mut on_data: impl FnMut(&[u8])) {
        let Some(mux_frame) = mux::decode(frame) else {
            return;
        };
        match mux_frame.kind {
            FrameKind::TransportPing
            | FrameKind::TransportPong
            | FrameKind::TransportConfirm
            | FrameKind::TransportRekeyOffer
            | FrameKind::TransportRekeyAck => {
                trace!(
                    "Rejecting unauthenticated cleartext FakeTCP control frame {:?}",
                    mux_frame.kind
                );
            }
            FrameKind::SealedData => {
                let now = Instant::now();
                if is_control_packet(TransportKind::Faketcp, mux_frame.payload) {
                    if let Some((pt, matched_pending)) =
                        self.open_rx_control_packet(TransportKind::Faketcp, mux_frame.payload)
                    {
                        self.metrics.record_wire_control_rx(frame.len());
                        self.handle_control_frame(
                            TransportKind::Faketcp,
                            &pt,
                            None,
                            matched_pending,
                        );
                    }
                    return;
                }
                if self.rx_active.is_none() {
                    trace!(
                        "Dropping sealed FakeTCP data frame before peer 1-RTT boot handshake completes"
                    );
                    return;
                }
                let Some(inner) =
                    self.open_rx_data_packet(TransportKind::Faketcp, mux_frame.payload, now)
                else {
                    return;
                };
                self.metrics.record_wire_data_rx(frame.len());
                self.active_rx = Some(TransportKind::Faketcp);
                self.last_rx_at = Some(now);
                on_data(&inner);
            }
            FrameKind::Data => {
                if self.tx.cfg.cipher == CipherMode::ChaCha20Poly1305 {
                    trace!(
                        "Rejecting unencrypted FakeTCP Data frame while ChaCha20Poly1305 is active"
                    );
                    return;
                }
                let now = Instant::now();
                self.active_rx = Some(TransportKind::Faketcp);
                self.last_rx_at = Some(now);
                on_data(frame);
            }
            _ => {}
        }
    }

    fn on_tick(&mut self, now: Instant) {
        let probes = self.fc.tick(now);
        for kind in probes {
            self.send_ping(kind);
        }
        let wants_faketcp = self.fc.wants_faketcp_probe(now);
        let trigger_canary = self.fc.should_canary_probe_faketcp(now);
        let mut send_faketcp_ping = false;
        if let Some(ref pc) = self.tx.faketcp_control {
            pc.set_paused(self.fc.faketcp_paused);
            if trigger_canary {
                info!("Triggering symmetric FakeTCP canary probe");
                pc.trigger_canary();
            }
            // If symmetric FakeTCP is paused but a failback/emergency probe is wanted and a
            // canary or peer stream is healthy, send a TransportPing over FakeTCP to converge.
            if wants_faketcp && pc.healthy_streams() > 0 {
                send_faketcp_ping = true;
            }
        }
        if send_faketcp_ping {
            self.send_ping(TransportKind::Faketcp);
        }
        self.publish_health(now);
    }
}

/// Runs the multi-transport coordinator against any decoupled [`PacketIo`] adapter.
/// Preserves the exact wire format (`mux` + `codec` + raw/FakeTCP framing) regardless of
/// whether the local side is UDP relay, in-memory test harness, or a future L3 TUN interface.
#[allow(clippy::too_many_arguments)]
pub async fn run_coordinator<P: PacketIo>(
    role_label: &'static str,
    mut local_io: P,
    tx_dir: Direction,
    rx_dir: Direction,
    cfg: CoordinatorConfig,
    faketcp: Option<SymmetricFaketcpHandle>,
    metrics: Arc<Metrics>,
    shutdown: CancellationToken,
) -> io::Result<()> {
    let (faketcp_tx, faketcp_ctrl, mut faketcp_rx) = match faketcp {
        Some(h) => (Some(h.tx_tx), Some(h.control), Some(h.rx_rx)),
        None => (None, None, None),
    };
    let (tx_engine, raw_cfg) = TxEngine::open(
        &cfg,
        tx_dir,
        rx_dir,
        faketcp_tx,
        faketcp_ctrl,
        metrics.clone(),
    )?;
    let (mut raw_rx, rx_filters) = spawn_raw_rx_tasks(
        &cfg,
        &raw_cfg,
        tx_engine.udp_tx.clone(),
        &metrics,
        &shutdown,
    )?;

    // Spawn FEC flusher if enabled for raw transports.
    let (fec_parity_tx, mut fec_parity_rx) = mpsc::channel::<Vec<u8>>(1024);
    if let Some(ref fec) = tx_engine.fec {
        let fec = fec.clone();
        let fec_metrics = metrics.clone();
        let sd = shutdown.clone();
        tokio::spawn(async move {
            fec.run_flusher_with(sd, move |parity| {
                if fec_parity_tx.try_send(parity).is_err() {
                    fec_metrics.inc_fec_parity_queue_drops();
                }
            })
            .await;
        });
    }

    let mut rt = CoordRuntime::new(tx_engine.clone(), rx_dir, rx_filters, metrics.clone());
    let mut probe_tick = time::interval(Duration::from_millis(250));
    let mut reap_tick = time::interval(Duration::from_secs(30));
    let mut syn_tick = time::interval(UNI_SYN_REPRIME_INTERVAL);
    let mut last_steady_probe = Instant::now() - Duration::from_secs(10);

    info!(
        "Starting WyTunnel {role_label} coordinator: tx={:?}, rx={:?}, cipher={}, peer={}",
        cfg.tx_candidates,
        cfg.rx_candidates,
        cfg.cipher.as_str(),
        cfg.peer_ip
    );

    // Send immediate initial probes on startup.
    rt.on_tick(Instant::now());

    loop {
        tokio::select! {
            res = local_io.recv_outbound() => match res {
                Ok(Some(pkt)) => {
                    metrics.observe_budget_outbound(pkt.payload.len());
                    let frame = mux::encode_with_headroom(0, pkt.session_id, FrameKind::Data, &pkt.payload);
                    let wire_before = metrics.wire_data_tx_bytes_total();
                    if rt.tx.send_data_mux_frame(rt.fc.active_tx, &frame) {
                        let wire_bytes = metrics
                            .wire_data_tx_bytes_total()
                            .saturating_sub(wire_before)
                            as usize;
                        metrics.log_diag_stage(&pkt.payload, "wire_tx", wire_bytes);
                        metrics.add_tx_packets(1);
                        metrics.inc_dp_queue_dispatched();
                    }
                }
                Ok(None) => {
                    info!("Local PacketIo closed; shutting down {role_label} coordinator");
                    local_io.shutdown();
                    return Ok(());
                }
                Err(e) => {
                    warn!("Local PacketIo error in {role_label} coordinator: {e}");
                }
            },
            Some((rx_kind, pkt, src_addr)) = raw_rx.recv() => {
                let t_rx = metrics.tx_hist_enabled().then(Instant::now);
                let wire_rx_len = pkt.len();
                let mut to_deliver: Vec<(u32, Vec<u8>)> = Vec::new();
                rt.process_raw_packet(rx_kind, &pkt, src_addr, |frame| {
                    if let Some(m) = mux::decode(frame)
                        && m.kind == FrameKind::Data
                    {
                        metrics.log_diag_stage(m.payload, "wire_rx", wire_rx_len);
                        to_deliver.push((m.session_id, m.payload.to_vec()));
                    }
                });
                let delivered_any = !to_deliver.is_empty();
                let now_sec = now_epoch_secs();
                for (sid, payload) in to_deliver {
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => {
                            info!("Shutting down {role_label} coordinator during raw inbound delivery");
                            local_io.shutdown();
                            return Ok(());
                        }
                        delivered = local_io.deliver_inbound(sid, payload, now_sec) => {
                            if delivered {
                                metrics.add_rx_packets(1);
                            }
                        }
                    }
                }
                if delivered_any
                    && let Some(t0) = t_rx
                {
                    metrics.record_rx_proc_us(t0.elapsed().as_micros() as u64);
                }
            },
            Some(frame) = async {
                match faketcp_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let t_rx = metrics.tx_hist_enabled().then(Instant::now);
                let wire_rx_len = frame.len();
                let mut to_deliver: Vec<(u32, Vec<u8>)> = Vec::new();
                rt.process_faketcp_bridge_frame(&frame, |inner| {
                    if let Some(m) = mux::decode(inner)
                        && m.kind == FrameKind::Data
                    {
                        metrics.log_diag_stage(m.payload, "wire_rx", wire_rx_len);
                        to_deliver.push((m.session_id, m.payload.to_vec()));
                    }
                });
                let delivered_any = !to_deliver.is_empty();
                let now_sec = now_epoch_secs();
                for (sid, payload) in to_deliver {
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => {
                            info!("Shutting down {role_label} coordinator during FakeTCP inbound delivery");
                            local_io.shutdown();
                            return Ok(());
                        }
                        delivered = local_io.deliver_inbound(sid, payload, now_sec) => {
                            if delivered {
                                metrics.add_rx_packets(1);
                            }
                        }
                    }
                }
                if delivered_any
                    && let Some(t0) = t_rx
                {
                    metrics.record_rx_proc_us(t0.elapsed().as_micros() as u64);
                }
            },
            Some(parity) = fec_parity_rx.recv() => {
                if !(rt.fc.active_tx == TransportKind::Faketcp && rt.tx.cfg.symmetric_faketcp)
                    && rt.tx.send_raw_payload(rt.fc.active_tx, &parity)
                {
                    metrics.record_wire_fec_tx(parity.len());
                }
            },
            _ = probe_tick.tick() => {
                let now = Instant::now();
                rt.on_rekey_tick(now);
                let fast = !rt.fc.is_confirmed()
                    || rt.rx_handshake.peer_session_key.is_none()
                    || rt.fc.has_active_raw_failback_burst()
                    || (rt.fc.wants_faketcp_probe(now)
                        && rt.tx.faketcp_control.as_ref().is_some_and(|c| c.healthy_streams() > 0));
                if fast || now.saturating_duration_since(last_steady_probe) >= Duration::from_secs(2) {
                    last_steady_probe = now;
                    rt.on_tick(now);
                }
            },
            _ = syn_tick.tick() => {
                if rt.fc.active_tx == TransportKind::Faketcp && !rt.tx.cfg.symmetric_faketcp {
                    rt.tx.reprime_uni_syn();
                }
            },
            _ = reap_tick.tick() => {
                local_io.on_reap_tick(now_epoch_secs());
            },
            _ = shutdown.cancelled() => {
                info!("Shutting down {role_label} coordinator");
                metrics.flush_diag();
                local_io.shutdown();
                return Ok(());
            }
        }
    }
}

/// Runs the multi-transport coordinator on the client (bridge) side over UDP relay.
pub async fn run_client_coordinator(
    udp_sock: Arc<UdpSocket>,
    cfg: CoordinatorConfig,
    faketcp: Option<SymmetricFaketcpHandle>,
    metrics: Arc<Metrics>,
    shutdown: CancellationToken,
) -> io::Result<()> {
    let local_io = ClientUdpIo::new(udp_sock, cfg.client_ttl, metrics.clone());
    run_coordinator(
        "client",
        local_io,
        Direction::ClientToServer,
        Direction::ServerToClient,
        cfg,
        faketcp,
        metrics,
        shutdown,
    )
    .await
}

/// Runs the multi-transport coordinator on the server (node) side over UDP relay.
pub async fn run_server_coordinator(
    remote_addr: SocketAddr,
    cfg: CoordinatorConfig,
    faketcp: Option<SymmetricFaketcpHandle>,
    metrics: Arc<Metrics>,
    shutdown: CancellationToken,
) -> io::Result<()> {
    let local_io = ServerUdpIo::new(
        remote_addr,
        cfg.udp_fwmark,
        cfg.client_ttl,
        metrics.clone(),
        shutdown.clone(),
    )?;
    run_coordinator(
        "server",
        local_io,
        Direction::ServerToClient,
        Direction::ClientToServer,
        cfg,
        faketcp,
        metrics,
        shutdown,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::packet_io::{
        MemoryPacketIo, OutboundPacket, raw_peer_budget, recv_backend, try_send_downlink,
    };

    #[test]
    fn backend_limit_is_optional_and_counts_draining_references() {
        assert!(raw_peer_budget(None).unwrap().is_none());
        for bad in ["0", "bad", "-1", ""] {
            assert!(raw_peer_budget(Some(bad)).is_err());
        }
        let budget = raw_peer_budget(Some("1")).unwrap().unwrap();
        let slot = Arc::new(budget.clone().try_acquire_owned().unwrap());
        let reader = slot.clone();
        drop(slot);
        assert!(budget.clone().try_acquire_owned().is_err());
        drop(reader);
        assert!(budget.try_acquire_owned().is_ok());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn backend_recv_survives_local_udp_restart() {
        time::timeout(Duration::from_secs(3), async {
            let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let target = backend.local_addr().unwrap();
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            peer.connect(target).await.unwrap();
            let client = peer.local_addr().unwrap();
            drop(backend);
            // Send while the port is closed so the connected UDP socket latches ECONNREFUSED.
            peer.send(b"gap").await.unwrap();
            let backend = UdpSocket::bind(target).await.unwrap();
            let mut buf = [0u8; 64];
            let metrics = Metrics::new("server", "raw", false, None, 1);
            let receive = recv_backend(&peer, &mut buf, &metrics);
            let respond = async {
                time::sleep(Duration::from_millis(20)).await;
                backend.send_to(b"after", client).await.unwrap();
            };
            let (result, ()) = tokio::join!(receive, respond);
            assert_eq!(&buf[..result.unwrap()], b"after");
            assert_eq!(peer.local_addr().unwrap(), client);
            assert!(metrics.raw_health_counters().1 > 0);
        })
        .await
        .expect("UDP reader did not recover after backend restart");
    }

    #[tokio::test]
    async fn backend_dead_reader_does_not_cancel_new_generation_peer() {
        let shutdown = CancellationToken::new();
        let old_cancel = shutdown.child_token();
        let new_cancel = shutdown.child_token();
        // Old reader fails and cancels only its own generation token.
        old_cancel.cancel();
        assert!(old_cancel.is_cancelled());
        assert!(!new_cancel.is_cancelled());
        assert!(!shutdown.is_cancelled());
        // Parent shutdown still cancels the replacement generation.
        shutdown.cancel();
        assert!(new_cancel.is_cancelled());
    }

    #[test]
    fn symmetric_faketcp_failback_hits_not_cleared_by_raw_probe_timer() {
        let t0 = Instant::now();
        let mut fc = FailoverController::new(
            vec![TransportKind::Faketcp, TransportKind::Esp],
            true,
            Duration::from_secs(4),
            true,
            Duration::from_secs(6),
        );
        fc.note_tx_confirmed(TransportKind::Faketcp, t0);
        // Fail over to Esp after fallback_delay.
        let t_fo = t0 + Duration::from_secs(5);
        let (sw, is_fo, _) = fc.note_tx_confirmed_event(TransportKind::Esp, t_fo);
        assert_eq!(sw, Some(TransportKind::Esp));
        assert!(is_fo);
        // Advance past probe_interval while Esp remains healthy so raw failback timer becomes `due`.
        let t_fb1 = t_fo + Duration::from_secs(7);
        fc.note_tx_confirmed(TransportKind::Esp, t_fb1);
        let _ = fc.tick(t_fb1);
        let (sw1, _, fb1) = fc.note_tx_confirmed_event(TransportKind::Faketcp, t_fb1);
        assert!(sw1.is_none() && !fb1);
        // Subsequent tick must NOT wipe FakeTCP's failback hit count.
        let t_fb2 = t_fb1 + Duration::from_millis(250);
        fc.note_tx_confirmed(TransportKind::Esp, t_fb2);
        let _ = fc.tick(t_fb2);
        let (sw2, _, fb2) = fc.note_tx_confirmed_event(TransportKind::Faketcp, t_fb2);
        assert_eq!(sw2, Some(TransportKind::Faketcp));
        assert!(fb2);
    }

    #[test]
    fn downlink_try_send_separates_full_and_closed_drops() {
        let metrics = Metrics::new("server", "raw", false, None, 1);
        let (tx, rx) = mpsc::channel::<OutboundPacket>(1);
        let mk = |b: u8| OutboundPacket {
            session_id: 1,
            payload: vec![b],
        };
        assert!(try_send_downlink(&tx, mk(1), &metrics));
        assert!(try_send_downlink(&tx, mk(2), &metrics));
        assert_eq!(metrics.raw_health_counters().4, 1);
        assert_eq!(metrics.raw_health_counters().5, 0);
        drop(rx);
        assert!(!try_send_downlink(&tx, mk(3), &metrics));
        assert_eq!(metrics.raw_health_counters().4, 1);
        assert_eq!(metrics.raw_health_counters().5, 1);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn coordinator_round_trip_over_memory_packet_io_and_esp_loopback() {
        let psk = PskMaterial::from_bytes([0x42; 32]);
        let make_cfg = || CoordinatorConfig {
            tx_candidates: vec![TransportKind::Esp],
            rx_candidates: vec![TransportKind::Esp],
            symmetric_faketcp: false,
            cipher: CipherMode::ChaCha20Poly1305,
            psk: psk.clone(),
            peer_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            bind_ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            raw_fwmark: None,
            uni_tcp_dst_port: 0,
            uni_tcp_listen_port: 0,
            udp_port: 4500,
            udp_pool_ports: 1,
            fallback_delay: Duration::from_secs(10),
            fallback_failback: false,
            fallback_probe_interval: Duration::from_secs(60),
            fec: None,
            client_ttl: Duration::from_secs(60),
            udp_fwmark: None,
            rekey_interval: None,
        };
        let probe_raw = RawRxSocket::open(
            TransportKind::Esp,
            &RawSocketConfig {
                peer_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                bind_ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                raw_fwmark: None,
                uni_tcp_dst_port: 0,
                uni_tcp_listen_port: 0,
                rx_keys: psk.for_direction(Direction::ClientToServer).clone(),
            },
        );
        if let Err(e) = probe_raw {
            if e.kind() == io::ErrorKind::PermissionDenied {
                return;
            }
            panic!("unexpected raw socket error: {e}");
        }
        drop(probe_raw);

        let shutdown = CancellationToken::new();
        let (cli_io, mut cli_h) = MemoryPacketIo::pair(16);
        let (srv_io, mut srv_h) = MemoryPacketIo::pair(16);
        let cli_m = Metrics::new("client", "raw", false, None, 1);
        let srv_m = Metrics::new("server", "raw", false, None, 1);

        let srv_task = tokio::spawn(run_coordinator(
            "server",
            srv_io,
            Direction::ServerToClient,
            Direction::ClientToServer,
            make_cfg(),
            None,
            srv_m.clone(),
            shutdown.clone(),
        ));
        let cli_task = tokio::spawn(run_coordinator(
            "client",
            cli_io,
            Direction::ClientToServer,
            Direction::ServerToClient,
            make_cfg(),
            None,
            cli_m.clone(),
            shutdown.clone(),
        ));

        // Wait for 1-RTT boot handshake to complete on both sides.
        time::timeout(Duration::from_secs(5), async {
            while !cli_m.to_json().contains("\"healthyStreams\":1")
                || !srv_m.to_json().contains("\"healthyStreams\":1")
            {
                time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("ESP coordinator handshake timed out");

        cli_h
            .push_outbound(42, b"from-client-mem".to_vec())
            .await
            .unwrap();
        let srv_got = time::timeout(Duration::from_secs(2), srv_h.recv_inbound())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(srv_got.session_id, 42);
        assert_eq!(srv_got.payload, b"from-client-mem");

        srv_h
            .push_outbound(42, b"from-server-mem".to_vec())
            .await
            .unwrap();
        let cli_got = time::timeout(Duration::from_secs(2), cli_h.recv_inbound())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cli_got.session_id, 42);
        assert_eq!(cli_got.payload, b"from-server-mem");

        shutdown.cancel();
        srv_task.await.unwrap().unwrap();
        cli_task.await.unwrap().unwrap();
        assert!(cli_h.shutdown_called());
        assert!(srv_h.shutdown_called());
    }

    #[test]
    fn replayed_prior_boot_ping_cannot_reset_replay_window() {
        let psk = PskMaterial::from_bytes([0xaa; 32]);
        let mut rx = BootHandshakeState::new(Direction::ClientToServer, [0x10; 8]);

        // Initial boot_id = [1; 8] completes 1-RTT challenge.
        let ping1 = TransportControlPayload {
            probe_id: 1,
            tx_transport_id: TransportKind::Esp.as_u8(),
            rx_transport_id: TransportKind::Esp.as_u8(),
            boot_id: [1; 8],
            challenge: 1001,
            echoed_challenge: 0,
            timestamp_us: 10,
            inbound_grant: None,
        };
        let (b_chal1, accepted) = rx.on_peer_ping(&psk, &ping1);
        assert!(!accepted);
        let confirm1 = TransportControlPayload {
            echoed_challenge: b_chal1,
            ..ping1
        };
        assert!(rx.on_peer_confirm(&psk, &confirm1));
        assert!(rx.check_data_seq(1));
        assert!(rx.check_data_seq(50));
        assert!(!rx.check_data_seq(1));

        // Attacker replays an old captured ping from a different boot_id = [9; 8] without echoing challenge.
        let replayed = TransportControlPayload {
            probe_id: 99,
            tx_transport_id: TransportKind::Esp.as_u8(),
            rx_transport_id: TransportKind::Esp.as_u8(),
            boot_id: [9; 8],
            challenge: 9999,
            echoed_challenge: 0,
            timestamp_us: 5,
            inbound_grant: None,
        };
        let (_b_chal2, accepted_replay) = rx.on_peer_ping(&psk, &replayed);
        assert!(!accepted_replay);
        // Replay window and trusted boot_id MUST NOT have been reset!
        assert_eq!(rx.peer_boot_id, Some([1; 8]));
        assert!(!rx.check_data_seq(1));
        assert!(rx.check_data_seq(51));
    }

    #[test]
    fn asymmetric_tx_rx_converges_when_tx_only_passes_esp_and_rx_only_passes_l2tpv3() {
        let t0 = Instant::now();
        let mut client_fc = FailoverController::new(
            vec![
                TransportKind::Faketcp,
                TransportKind::Esp,
                TransportKind::L2tpv3,
            ],
            false,
            Duration::from_secs(10),
            true,
            Duration::from_secs(60),
        );
        let mut server_fc = FailoverController::new(
            vec![
                TransportKind::Faketcp,
                TransportKind::L2tpv3,
                TransportKind::Esp,
            ],
            false,
            Duration::from_secs(10),
            true,
            Duration::from_secs(60),
        );

        // Cold start after min(5s, delay): probe all candidates.
        let t_probe = t0 + Duration::from_secs(6);
        let client_probes = client_fc.tick(t_probe);
        assert!(client_probes.contains(&TransportKind::Esp));
        let server_probes = server_fc.tick(t_probe);
        assert!(server_probes.contains(&TransportKind::L2tpv3));

        // Only Esp succeeds client->server, only L2tpv3 succeeds server->client.
        client_fc.note_tx_confirmed(TransportKind::Esp, t_probe + Duration::from_millis(50));
        server_fc.note_tx_confirmed(TransportKind::L2tpv3, t_probe + Duration::from_millis(50));

        assert_eq!(client_fc.active_tx, TransportKind::Esp);
        assert_eq!(server_fc.active_tx, TransportKind::L2tpv3);
        assert_eq!(client_fc.failovers_total, 1);
        assert_eq!(server_fc.failovers_total, 1);
    }

    #[test]
    fn symmetric_faketcp_failover_pauses_pool_and_canary_probes_on_failback() {
        let t0 = Instant::now();
        let mut fc = FailoverController::new(
            vec![TransportKind::Faketcp, TransportKind::Esp],
            true,
            Duration::from_secs(10),
            true,
            Duration::from_secs(60),
        );
        assert!(!fc.faketcp_paused);
        fc.note_tx_confirmed(TransportKind::Faketcp, t0);
        // Simulate 11s outage on faketcp.
        let t1 = t0 + Duration::from_secs(11);
        let probes = fc.tick(t1);
        assert!(probes.contains(&TransportKind::Esp));
        fc.note_tx_confirmed(TransportKind::Esp, t1 + Duration::from_millis(20));
        assert_eq!(fc.active_tx, TransportKind::Esp);
        assert!(fc.faketcp_paused);
        assert_eq!(fc.failovers_total, 1);

        // Keep Esp healthy while waiting for probe_interval: no canary probe yet.
        fc.note_tx_confirmed(TransportKind::Esp, t1 + Duration::from_secs(25));
        assert!(!fc.should_canary_probe_faketcp(t1 + Duration::from_secs(30)));
        fc.note_tx_confirmed(TransportKind::Esp, t1 + Duration::from_secs(60));
        // At probe_interval: exactly one canary probe allowed.
        assert!(fc.should_canary_probe_faketcp(t1 + Duration::from_secs(65)));
        assert!(!fc.should_canary_probe_faketcp(t1 + Duration::from_secs(66)));

        // Canary succeeds twice -> failback to faketcp and unpause pool.
        let t2 = t1 + Duration::from_secs(66);
        fc.note_tx_confirmed(TransportKind::Faketcp, t2);
        fc.note_tx_confirmed(TransportKind::Faketcp, t2 + Duration::from_millis(100));
        assert_eq!(fc.active_tx, TransportKind::Faketcp);
        assert!(!fc.faketcp_paused);
        assert_eq!(fc.failbacks_total, 1);
    }

    #[test]
    fn replayed_pong_cannot_verify_or_double_count() {
        let mut pending = PendingPings::default();
        pending.record(7, TransportKind::Esp, 0xdead_beef_cafe_0001);
        // Wrong challenge / zero challenge / wrong transport / wrong probe_id all rejected.
        assert!(!pending.verify_and_consume(7, TransportKind::Esp, 0));
        assert!(!pending.verify_and_consume(7, TransportKind::Esp, 0x1234));
        assert!(!pending.verify_and_consume(7, TransportKind::L2tpv3, 0xdead_beef_cafe_0001));
        assert!(!pending.verify_and_consume(8, TransportKind::Esp, 0xdead_beef_cafe_0001));
        // Exact match succeeds once.
        assert!(pending.verify_and_consume(7, TransportKind::Esp, 0xdead_beef_cafe_0001));
        // Replay of the exact same Pong is rejected.
        assert!(!pending.verify_and_consume(7, TransportKind::Esp, 0xdead_beef_cafe_0001));
    }

    #[test]
    fn raw_primary_emergency_failover_to_symmetric_faketcp_does_not_wait_probe_interval() {
        let t0 = Instant::now();
        let mut fc = FailoverController::new(
            vec![TransportKind::Esp, TransportKind::Faketcp],
            true,
            Duration::from_secs(10),
            true,
            Duration::from_secs(120),
        );
        assert!(fc.faketcp_paused);
        fc.note_tx_confirmed(TransportKind::Esp, t0);
        // While Esp is healthy, no canary probe (FakeTCP is lower priority).
        assert!(!fc.should_canary_probe_faketcp(t0 + Duration::from_secs(5)));
        // Once Esp goes unhealthy after fallback_delay (10s), emergency canary fires immediately
        // without waiting the 120s probe_interval!
        let t_fail = t0 + Duration::from_secs(11);
        assert!(fc.should_canary_probe_faketcp(t_fail));
        // Retries use <=5s emergency cap instead of 120s.
        assert!(!fc.should_canary_probe_faketcp(t_fail + Duration::from_secs(2)));
        assert!(fc.should_canary_probe_faketcp(t_fail + Duration::from_secs(6)));
    }

    #[test]
    fn raw_to_raw_failback_clears_stale_hits_and_bursts_three_probes() {
        let t0 = Instant::now();
        let mut fc = FailoverController::new(
            vec![TransportKind::Esp, TransportKind::L2tpv3],
            false,
            Duration::from_secs(10),
            true,
            Duration::from_secs(60),
        );
        // Fail over from Esp to L2tpv3 after cold outage.
        let t_fail = t0 + Duration::from_secs(6);
        let _ = fc.tick(t_fail);
        fc.note_tx_confirmed(TransportKind::L2tpv3, t_fail);
        assert_eq!(fc.active_tx, TransportKind::L2tpv3);

        // Immediately after failover: must NOT probe Esp yet.
        assert_eq!(
            fc.tick(t_fail + Duration::from_secs(1)),
            vec![TransportKind::L2tpv3]
        );

        // At +60s probe_interval: starts a 3-ping failback burst for Esp.
        let t_round1 = t_fail + Duration::from_secs(60);
        fc.note_tx_confirmed(TransportKind::L2tpv3, t_round1);
        assert_eq!(
            fc.tick(t_round1),
            vec![TransportKind::L2tpv3, TransportKind::Esp]
        );
        assert!(fc.has_active_raw_failback_burst());
        assert_eq!(
            fc.tick(t_round1 + Duration::from_millis(250)),
            vec![TransportKind::L2tpv3, TransportKind::Esp]
        );
        assert_eq!(
            fc.tick(t_round1 + Duration::from_millis(500)),
            vec![TransportKind::L2tpv3, TransportKind::Esp]
        );
        assert!(!fc.has_active_raw_failback_burst());
        assert_eq!(
            fc.tick(t_round1 + Duration::from_millis(750)),
            vec![TransportKind::L2tpv3]
        );

        // Only 1 hit arrives during round 1 -> not enough for failback.
        fc.note_tx_confirmed(TransportKind::Esp, t_round1 + Duration::from_millis(300));
        assert_eq!(fc.active_tx, TransportKind::L2tpv3);

        // At round 2 (+120s): stale hit from round 1 MUST be cleared.
        let t_round2 = t_round1 + Duration::from_secs(60);
        fc.note_tx_confirmed(TransportKind::L2tpv3, t_round2);
        assert_eq!(
            fc.tick(t_round2),
            vec![TransportKind::L2tpv3, TransportKind::Esp]
        );
        // A single hit in round 2 must NOT combine with round 1's stale hit.
        fc.note_tx_confirmed(TransportKind::Esp, t_round2 + Duration::from_millis(100));
        assert_eq!(fc.active_tx, TransportKind::L2tpv3);
        // Second hit within round 2 DOES trigger failback.
        fc.note_tx_confirmed(TransportKind::Esp, t_round2 + Duration::from_millis(300));
        assert_eq!(fc.active_tx, TransportKind::Esp);
        assert_eq!(fc.failbacks_total, 1);
    }

    #[tokio::test]
    async fn coordinator_cancels_pending_deliver_inbound_on_shutdown() {
        use std::sync::atomic::AtomicBool;
        use tokio::sync::Notify;

        struct BlockingDeliverIo {
            deliver_entered: Arc<Notify>,
            shutdown_called: Arc<AtomicBool>,
        }

        impl PacketIo for BlockingDeliverIo {
            async fn recv_outbound(
                &mut self,
            ) -> io::Result<Option<crate::transport::packet_io::OutboundPacket>> {
                std::future::pending().await
            }
            async fn deliver_inbound(
                &mut self,
                _session_id: u32,
                _payload: Vec<u8>,
                _now_sec: u64,
            ) -> bool {
                self.deliver_entered.notify_one();
                std::future::pending::<bool>().await
            }
            fn on_reap_tick(&mut self, _now_sec: u64) {}
            fn shutdown(&mut self) {
                self.shutdown_called.store(true, Ordering::SeqCst);
            }
        }

        let (ft_tx, _ft_tx_rx) = mpsc::channel(8);
        let (ft_rx_tx, ft_rx) = mpsc::channel(8);
        let ft_ctrl = crate::pool::PoolControl::new(false);
        let faketcp = SymmetricFaketcpHandle {
            tx_tx: ft_tx,
            rx_rx: ft_rx,
            control: ft_ctrl,
        };
        let cfg = CoordinatorConfig {
            tx_candidates: vec![TransportKind::Faketcp],
            rx_candidates: vec![TransportKind::Faketcp],
            symmetric_faketcp: true,
            cipher: CipherMode::None,
            psk: PskMaterial::from_bytes([0x11; 32]),
            peer_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            bind_ip: None,
            raw_fwmark: None,
            udp_fwmark: None,
            uni_tcp_dst_port: 443,
            uni_tcp_listen_port: 443,
            udp_port: 4500,
            udp_pool_ports: 1,
            fallback_delay: Duration::from_secs(10),
            fallback_failback: false,
            fallback_probe_interval: Duration::from_secs(60),
            fec: None,
            client_ttl: Duration::from_secs(60),
            rekey_interval: None,
        };
        let deliver_entered = Arc::new(Notify::new());
        let shutdown_called = Arc::new(AtomicBool::new(false));
        let local_io = BlockingDeliverIo {
            deliver_entered: deliver_entered.clone(),
            shutdown_called: shutdown_called.clone(),
        };
        let metrics = Metrics::new("test", "l3", false, None, 1);
        let shutdown = CancellationToken::new();
        let sd_clone = shutdown.clone();
        let handle = tokio::spawn(async move {
            run_coordinator(
                "test",
                local_io,
                Direction::ClientToServer,
                Direction::ServerToClient,
                cfg,
                Some(faketcp),
                metrics,
                sd_clone,
            )
            .await
        });

        // Push a valid mux Data frame to force the coordinator into deliver_inbound().await
        let frame = mux::encode_with_headroom(0, 42, FrameKind::Data, b"hello");
        ft_rx_tx.send(frame).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), deliver_entered.notified())
            .await
            .expect("coordinator did not reach deliver_inbound");

        // Cancelling shutdown must abort pending deliver_inbound and invoke local_io.shutdown()
        shutdown.cancel();
        let res = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("coordinator stalled on shutdown during deliver_inbound")
            .expect("coordinator task panicked");
        assert!(res.is_ok());
        assert!(shutdown_called.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn symmetric_faketcp_seals_data_with_zero_plaintext_and_rejects_tamper_and_replay() {
        let psk = PskMaterial::from_bytes([0x5c; 32]);
        let make_cfg = || CoordinatorConfig {
            tx_candidates: vec![TransportKind::Faketcp],
            rx_candidates: vec![TransportKind::Faketcp],
            symmetric_faketcp: true,
            cipher: CipherMode::ChaCha20Poly1305,
            psk: psk.clone(),
            peer_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            bind_ip: None,
            raw_fwmark: None,
            udp_fwmark: None,
            uni_tcp_dst_port: 443,
            uni_tcp_listen_port: 443,
            udp_port: 4500,
            udp_pool_ports: 1,
            fallback_delay: Duration::from_secs(10),
            fallback_failback: false,
            fallback_probe_interval: Duration::from_secs(60),
            fec: None,
            client_ttl: Duration::from_secs(60),
            rekey_interval: None,
        };

        let (cli_bridge, cli_ft) = make_symmetric_faketcp_bridge(false);
        let (srv_bridge, srv_ft) = make_symmetric_faketcp_bridge(false);
        cli_bridge.control.set_healthy_streams(1);
        srv_bridge.control.set_healthy_streams(1);

        let shutdown = CancellationToken::new();
        let (cli_io, mut cli_h) = MemoryPacketIo::pair(16);
        let (srv_io, mut srv_h) = MemoryPacketIo::pair(16);
        let cli_m = Metrics::new("client", "l3", false, None, 1);
        let srv_m = Metrics::new("server", "l3", false, None, 1);

        // Wire tap relaying frames between client and server symmetric FakeTCP bridges,
        // asserting all wire frames are sealed (no cleartext control frames) and capturing
        // outbound data frames for plaintext/tamper/replay assertions.
        let captured_tx = Arc::new(tokio::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let srv_rx_inject = srv_bridge.rx_tx.clone();
        let cli_rx_inject = cli_bridge.rx_tx.clone();
        let tap_frames = captured_tx.clone();
        let mut cli_tx_rx = cli_bridge.tx_rx;
        let mut srv_tx_rx = srv_bridge.tx_rx;
        let cli_rx_tx = cli_bridge.rx_tx;
        let srv_rx_tx = srv_bridge.rx_tx;
        let relay_sd = shutdown.clone();
        let relay_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some(f) = cli_tx_rx.recv() => {
                        if let Some(m) = mux::decode(&f) {
                            assert_eq!(
                                m.kind,
                                FrameKind::SealedData,
                                "symmetric FakeTCP must seal both control and data frames"
                            );
                            if !is_control_packet(TransportKind::Faketcp, m.payload) {
                                tap_frames.lock().await.push(f.clone());
                            }
                        }
                        let _ = srv_rx_tx.send(f).await;
                    }
                    Some(f) = srv_tx_rx.recv() => {
                        if let Some(m) = mux::decode(&f) {
                            assert_eq!(
                                m.kind,
                                FrameKind::SealedData,
                                "symmetric FakeTCP server must seal both control and data frames"
                            );
                        }
                        let _ = cli_rx_tx.send(f).await;
                    }
                    _ = relay_sd.cancelled() => return,
                }
            }
        });

        let srv_task = tokio::spawn(run_coordinator(
            "server-l3",
            srv_io,
            Direction::ServerToClient,
            Direction::ClientToServer,
            make_cfg(),
            Some(srv_ft),
            srv_m.clone(),
            shutdown.clone(),
        ));
        let cli_task = tokio::spawn(run_coordinator(
            "client-l3",
            cli_io,
            Direction::ClientToServer,
            Direction::ServerToClient,
            make_cfg(),
            Some(cli_ft),
            cli_m.clone(),
            shutdown.clone(),
        ));

        // Wait for 1-RTT boot handshake to converge over the symmetric FakeTCP bridge.
        time::timeout(Duration::from_secs(5), async {
            while srv_m.to_json().contains("\"activeRxTransport\":\"none\"")
                || cli_m.to_json().contains("\"activeRxTransport\":\"none\"")
            {
                time::sleep(Duration::from_millis(25)).await;
            }
            // Give TransportConfirm a brief window to install peer_session_key on both sides.
            time::sleep(Duration::from_millis(100)).await;
        })
        .await
        .expect("symmetric FakeTCP boot handshake timed out");

        // Build a distinctive inner IPv4 payload and send it client -> server.
        let secret_marker = b"TOP-SECRET-INNER-IPV4-L3-PAYLOAD-9876543210";
        let mut inner_pkt = vec![
            0x45, 0x00, 0x00, 64, 0, 1, 0x40, 0, 64, 17, 0, 0, 10, 240, 0, 1, 10, 240, 0, 2,
        ];
        inner_pkt.extend_from_slice(secret_marker);

        cli_h.push_outbound(77, inner_pkt.clone()).await.unwrap();
        let delivered = time::timeout(Duration::from_secs(2), srv_h.recv_inbound())
            .await
            .expect("server did not receive sealed FakeTCP packet")
            .expect("server channel open");
        assert_eq!(delivered.session_id, 77);
        assert_eq!(delivered.payload, inner_pkt);

        // Inspect captured wire frame: MUST be FrameKind::SealedData with ZERO plaintext marker bytes.
        let captured = captured_tx.lock().await.clone();
        assert_eq!(captured.len(), 1, "expected 1 wire data frame");
        let wire_frame = &captured[0];
        let wire_mux = mux::decode(wire_frame).expect("valid outer mux frame");
        assert_eq!(wire_mux.kind, FrameKind::SealedData);
        assert_eq!(wire_mux.session_id, 77);
        assert!(
            !wire_frame
                .windows(secret_marker.len())
                .any(|w| w == secret_marker),
            "plaintext inner IP marker leaked onto symmetric FakeTCP wire"
        );
        assert!(
            !wire_frame.windows(8).any(|w| w == &inner_pkt[12..20]),
            "plaintext inner IPv4 addresses leaked onto symmetric FakeTCP wire"
        );

        // 1. Tampered SealedData frame MUST be rejected.
        let mut tampered = wire_frame.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        srv_rx_inject.send(tampered).await.unwrap();

        // 2. Exact replay of the captured SealedData frame MUST be rejected by anti-replay window.
        srv_rx_inject.send(wire_frame.clone()).await.unwrap();

        // 3. Cleartext FrameKind::Data downgrade frame MUST be rejected when ChaCha20Poly1305 is active.
        let downgrade = mux::encode_with_headroom(0, 77, FrameKind::Data, b"cleartext-downgrade");
        srv_rx_inject.send(downgrade).await.unwrap();

        // 4. Forged cleartext control frames (boot_id bounce to reset replay/overwrite session key,
        //    and forged TransportPong trying to inject a 10 pps InboundGrant) MUST be rejected.
        let forged_ping = mux::encode_transport_control(
            0,
            FrameKind::TransportPing,
            &TransportControlPayload {
                probe_id: 999,
                tx_transport_id: TransportKind::Faketcp.as_u8(),
                rx_transport_id: TransportKind::Faketcp.as_u8(),
                boot_id: [0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4],
                challenge: 12345,
                echoed_challenge: 0,
                timestamp_us: now_epoch_us(),
                inbound_grant: None,
            },
        );
        srv_rx_inject.send(forged_ping).await.unwrap();
        let forged_confirm = mux::encode_transport_control(
            0,
            FrameKind::TransportConfirm,
            &TransportControlPayload {
                probe_id: 999,
                tx_transport_id: TransportKind::Faketcp.as_u8(),
                rx_transport_id: TransportKind::Faketcp.as_u8(),
                boot_id: [0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4],
                challenge: 0,
                echoed_challenge: 12345,
                timestamp_us: now_epoch_us(),
                inbound_grant: None,
            },
        );
        srv_rx_inject.send(forged_confirm).await.unwrap();
        // Also attempt replay right after forged control bounce.
        srv_rx_inject.send(wire_frame.clone()).await.unwrap();

        let forged_pong = mux::encode_transport_control(
            0,
            FrameKind::TransportPong,
            &TransportControlPayload {
                probe_id: 1,
                tx_transport_id: TransportKind::Faketcp.as_u8(),
                rx_transport_id: TransportKind::Faketcp.as_u8(),
                boot_id: [0xaa; 8],
                challenge: 0,
                echoed_challenge: 1,
                timestamp_us: now_epoch_us(),
                inbound_grant: Some([0x00, 0x01, 0x00, 0x01]),
            },
        );
        cli_rx_inject.send(forged_pong).await.unwrap();
        time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            cli_m.peer_inbound_grant(),
            None,
            "forged cleartext TransportPong must not inject peer_inbound_grant"
        );

        // Send a fresh follow-up packet and confirm ONLY the fresh packet arrives
        // (proving tamper, replay, downgrade, and forged cleartext control frames were all dropped
        // and peer_session_key was NOT overwritten).
        let followup = b"fresh-authenticated-followup".to_vec();
        cli_h.push_outbound(77, followup.clone()).await.unwrap();
        let next_delivered = time::timeout(Duration::from_secs(2), srv_h.recv_inbound())
            .await
            .expect("server did not receive follow-up packet")
            .expect("server channel open");
        assert_eq!(next_delivered.payload, followup);

        // Verify reverse direction (server -> client) also delivers sealed data cleanly.
        let srv_reply = b"sealed-server-to-client-reply".to_vec();
        srv_h.push_outbound(77, srv_reply.clone()).await.unwrap();
        let cli_delivered = time::timeout(Duration::from_secs(2), cli_h.recv_inbound())
            .await
            .expect("client did not receive sealed server reply")
            .expect("client channel open");
        assert_eq!(cli_delivered.session_id, 77);
        assert_eq!(cli_delivered.payload, srv_reply);

        shutdown.cancel();
        let _ = relay_task.await;
        srv_task.await.unwrap().unwrap();
        cli_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn coordinator_udp_obfs_loopback_roundtrip_and_inbound_grant_piggyback() {
        // Reserve an ephemeral UDP port on localhost, then close probe so server coordinator binds it.
        let probe_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);

        let psk = PskMaterial::from_bytes([0x6b; 32]);
        let make_cfg = || CoordinatorConfig {
            tx_candidates: vec![TransportKind::Udp],
            rx_candidates: vec![TransportKind::Udp],
            symmetric_faketcp: false,
            cipher: CipherMode::ChaCha20Poly1305,
            psk: psk.clone(),
            peer_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            bind_ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            raw_fwmark: None,
            uni_tcp_dst_port: 0,
            uni_tcp_listen_port: 0,
            udp_port,
            udp_pool_ports: 1,
            fallback_delay: Duration::from_secs(10),
            fallback_failback: false,
            fallback_probe_interval: Duration::from_secs(60),
            fec: None,
            client_ttl: Duration::from_secs(60),
            udp_fwmark: None,
            rekey_interval: None,
        };

        let shutdown = CancellationToken::new();
        let (cli_io, mut cli_h) = MemoryPacketIo::pair(16);
        let (srv_io, mut srv_h) = MemoryPacketIo::pair(16);
        let cli_m = Metrics::new("client", "l3", false, None, 1);
        let srv_m = Metrics::new("server", "l3", false, None, 1);
        cli_m.set_tx_hist_enabled(true);
        srv_m.set_tx_hist_enabled(true);
        srv_m.set_local_outbound_grant(Some([0x01, 0x2c, 0x00, 0x40]));
        cli_m.set_local_outbound_grant(Some([0x00, 0xfa, 0x00, 0x20]));

        let srv_task = tokio::spawn(run_coordinator(
            "server-udp",
            srv_io,
            Direction::ServerToClient,
            Direction::ClientToServer,
            make_cfg(),
            None,
            srv_m.clone(),
            shutdown.clone(),
        ));
        time::sleep(Duration::from_millis(30)).await;
        let cli_task = tokio::spawn(run_coordinator(
            "client-udp",
            cli_io,
            Direction::ClientToServer,
            Direction::ServerToClient,
            make_cfg(),
            None,
            cli_m.clone(),
            shutdown.clone(),
        ));

        time::timeout(Duration::from_secs(5), async {
            while !cli_m.to_json().contains("\"healthyStreams\":1")
                || !srv_m.to_json().contains("\"healthyStreams\":1")
            {
                time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("UDP obfs coordinator handshake timed out");

        assert_eq!(cli_m.peer_inbound_grant(), Some([0x01, 0x2c, 0x00, 0x40]));
        assert_eq!(srv_m.peer_inbound_grant(), Some([0x00, 0xfa, 0x00, 0x20]));

        cli_h
            .push_outbound(11, b"client-over-udp-obfs".to_vec())
            .await
            .unwrap();
        let srv_got = time::timeout(Duration::from_secs(2), srv_h.recv_inbound())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(srv_got.session_id, 11);
        assert_eq!(srv_got.payload, b"client-over-udp-obfs");

        srv_h
            .push_outbound(11, b"server-over-udp-obfs".to_vec())
            .await
            .unwrap();
        let cli_got = time::timeout(Duration::from_secs(2), cli_h.recv_inbound())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cli_got.session_id, 11);
        assert_eq!(cli_got.payload, b"server-over-udp-obfs");

        shutdown.cancel();
        srv_task.await.unwrap().unwrap();
        cli_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn udp_obfs_roaming_rejects_replayed_control_packets_and_accepts_fresh_roam() {
        let probe_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);
        let server_addr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), udp_port);

        let psk = PskMaterial::from_bytes([0x7c; 32]);
        let c2s_keys = psk.for_direction(Direction::ClientToServer);
        let s2c_keys = psk.for_direction(Direction::ServerToClient);
        let srv_cfg = CoordinatorConfig {
            tx_candidates: vec![TransportKind::Udp],
            rx_candidates: vec![TransportKind::Udp],
            symmetric_faketcp: false,
            cipher: CipherMode::ChaCha20Poly1305,
            psk: psk.clone(),
            peer_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            bind_ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            raw_fwmark: None,
            uni_tcp_dst_port: 0,
            uni_tcp_listen_port: 0,
            udp_port,
            udp_pool_ports: 1,
            fallback_delay: Duration::from_secs(10),
            fallback_failback: false,
            fallback_probe_interval: Duration::from_secs(60),
            fec: None,
            client_ttl: Duration::from_secs(60),
            udp_fwmark: None,
            rekey_interval: None,
        };

        let shutdown = CancellationToken::new();
        let (srv_io, srv_h) = MemoryPacketIo::pair(16);
        let srv_m = Metrics::new("server", "l3", false, None, 1);
        let srv_task = tokio::spawn(run_coordinator(
            "server-udp-roam",
            srv_io,
            Direction::ServerToClient,
            Direction::ClientToServer,
            srv_cfg,
            None,
            srv_m.clone(),
            shutdown.clone(),
        ));
        time::sleep(Duration::from_millis(40)).await;

        // Establish a real authenticated client session from socket A1 and capture its control packets.
        let sock_a1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let boot_a1 = [0x11u8; 8];
        let ping_a1 = mux::encode_transport_control(
            0,
            FrameKind::TransportPing,
            &TransportControlPayload {
                probe_id: 1,
                tx_transport_id: TransportKind::Udp.as_u8(),
                rx_transport_id: TransportKind::Udp.as_u8(),
                boot_id: boot_a1,
                challenge: 0x1111_2222,
                echoed_challenge: 0,
                timestamp_us: now_epoch_us(),
                inbound_grant: None,
            },
        );
        let sealed_ping_a1 = seal_control_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            c2s_keys,
            &ping_a1,
        )
        .unwrap();
        sock_a1.send_to(&sealed_ping_a1, server_addr).await.unwrap();

        let mut buf = [0u8; 2048];
        let (n, _) = time::timeout(Duration::from_secs(2), sock_a1.recv_from(&mut buf))
            .await
            .expect("A1 did not receive TransportPong")
            .unwrap();
        let pong_pt = open_control_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            s2c_keys,
            &buf[..n],
        )
        .expect("valid sealed TransportPong");
        let pong_ctrl = mux::decode_transport_control(mux::decode(&pong_pt).unwrap().payload)
            .expect("valid TransportPong payload");
        assert_ne!(pong_ctrl.challenge, 0);

        let confirm_a1 = mux::encode_transport_control(
            0,
            FrameKind::TransportConfirm,
            &TransportControlPayload {
                probe_id: pong_ctrl.probe_id,
                tx_transport_id: TransportKind::Udp.as_u8(),
                rx_transport_id: TransportKind::Udp.as_u8(),
                boot_id: boot_a1,
                challenge: 0,
                echoed_challenge: pong_ctrl.challenge,
                timestamp_us: pong_ctrl.timestamp_us,
                inbound_grant: None,
            },
        );
        let sealed_confirm_a1 = seal_control_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            c2s_keys,
            &confirm_a1,
        )
        .unwrap();
        sock_a1
            .send_to(&sealed_confirm_a1, server_addr)
            .await
            .unwrap();

        // Wait for server's TransportPing to A1 and answer with a valid TransportPong (captured for replay).
        let (n_ping, _) = time::timeout(Duration::from_secs(2), sock_a1.recv_from(&mut buf))
            .await
            .expect("A1 did not receive server TransportPing")
            .unwrap();
        let srv_ping_pt = open_control_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            s2c_keys,
            &buf[..n_ping],
        )
        .unwrap();
        let srv_ping_ctrl =
            mux::decode_transport_control(mux::decode(&srv_ping_pt).unwrap().payload).unwrap();
        let pong_to_srv = mux::encode_transport_control(
            0,
            FrameKind::TransportPong,
            &TransportControlPayload {
                probe_id: srv_ping_ctrl.probe_id,
                tx_transport_id: srv_ping_ctrl.tx_transport_id,
                rx_transport_id: TransportKind::Udp.as_u8(),
                boot_id: boot_a1,
                challenge: 0,
                echoed_challenge: srv_ping_ctrl.challenge,
                timestamp_us: srv_ping_ctrl.timestamp_us,
                inbound_grant: None,
            },
        );
        let sealed_pong_a1 = seal_control_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            c2s_keys,
            &pong_to_srv,
        )
        .unwrap();
        sock_a1.send_to(&sealed_pong_a1, server_addr).await.unwrap();
        time::sleep(Duration::from_millis(50)).await;

        // Attacker at A_evil replays all 3 captured valid control packets (Ping, Confirm, Pong).
        let sock_evil = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock_evil
            .send_to(&sealed_ping_a1, server_addr)
            .await
            .unwrap();
        sock_evil
            .send_to(&sealed_confirm_a1, server_addr)
            .await
            .unwrap();
        sock_evil
            .send_to(&sealed_pong_a1, server_addr)
            .await
            .unwrap();
        // Drain the unverified challenge Pong sent to A_evil (which A_evil cannot answer without PSK).
        let _ = time::timeout(Duration::from_millis(200), sock_evil.recv_from(&mut buf)).await;

        // Push server->client data: MUST still arrive at A1, NEVER diverted to A_evil!
        srv_h
            .push_outbound(55, b"still-for-a1".to_vec())
            .await
            .unwrap();
        let mut a1_got_data = false;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Ok(Ok((n_pkt, _))) =
                time::timeout(Duration::from_millis(200), sock_a1.recv_from(&mut buf)).await
                && !is_control_packet(TransportKind::Udp, &buf[..n_pkt])
            {
                a1_got_data = true;
                break;
            }
        }
        assert!(
            a1_got_data,
            "replayed control packets from attacker hijacked server UDP peer away from A1"
        );
        let evil_got_data =
            time::timeout(Duration::from_millis(150), sock_evil.recv_from(&mut buf))
                .await
                .ok()
                .and_then(Result::ok)
                .is_some_and(|(n_pkt, _)| !is_control_packet(TransportKind::Udp, &buf[..n_pkt]));
        assert!(
            !evil_got_data,
            "attacker socket must not receive server data"
        );

        // Now legitimate client roams to A2 (same boot_id) and completes the 1-RTT roam challenge!
        let sock_a2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ping_a2 = mux::encode_transport_control(
            0,
            FrameKind::TransportPing,
            &TransportControlPayload {
                probe_id: 2,
                tx_transport_id: TransportKind::Udp.as_u8(),
                rx_transport_id: TransportKind::Udp.as_u8(),
                boot_id: boot_a1,
                challenge: 0x3333_4444,
                echoed_challenge: 0,
                timestamp_us: now_epoch_us(),
                inbound_grant: None,
            },
        );
        let sealed_ping_a2 = seal_control_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            c2s_keys,
            &ping_a2,
        )
        .unwrap();
        sock_a2.send_to(&sealed_ping_a2, server_addr).await.unwrap();

        let (n_roam_pong, _) = time::timeout(Duration::from_secs(2), sock_a2.recv_from(&mut buf))
            .await
            .expect("A2 did not receive roaming challenge Pong")
            .unwrap();
        let roam_pong_pt = open_control_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            s2c_keys,
            &buf[..n_roam_pong],
        )
        .unwrap();
        let roam_pong_ctrl =
            mux::decode_transport_control(mux::decode(&roam_pong_pt).unwrap().payload).unwrap();
        assert_ne!(
            roam_pong_ctrl.challenge, 0,
            "server must issue non-zero roam challenge for new UDP SocketAddr"
        );

        let roam_confirm = mux::encode_transport_control(
            0,
            FrameKind::TransportConfirm,
            &TransportControlPayload {
                probe_id: roam_pong_ctrl.probe_id,
                tx_transport_id: TransportKind::Udp.as_u8(),
                rx_transport_id: TransportKind::Udp.as_u8(),
                boot_id: boot_a1,
                challenge: 0,
                echoed_challenge: roam_pong_ctrl.challenge,
                timestamp_us: roam_pong_ctrl.timestamp_us,
                inbound_grant: None,
            },
        );
        let sealed_roam_confirm = seal_control_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            c2s_keys,
            &roam_confirm,
        )
        .unwrap();
        sock_a2
            .send_to(&sealed_roam_confirm, server_addr)
            .await
            .unwrap();
        time::sleep(Duration::from_millis(50)).await;

        // Server->client data MUST now flow to A2!
        srv_h
            .push_outbound(55, b"roamed-to-a2".to_vec())
            .await
            .unwrap();
        let mut a2_got_data = false;
        let deadline2 = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline2 {
            if let Ok(Ok((n_pkt, _))) =
                time::timeout(Duration::from_millis(200), sock_a2.recv_from(&mut buf)).await
                && !is_control_packet(TransportKind::Udp, &buf[..n_pkt])
            {
                a2_got_data = true;
                break;
            }
        }
        assert!(
            a2_got_data,
            "server did not migrate UDP peer to verified A2"
        );

        shutdown.cancel();
        srv_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn hitless_sa_epoch_rekey_zero_drops_over_udp_loopback() {
        let probe_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);

        let psk = PskMaterial::from_bytes([0x93; 32]);
        let make_cfg = || CoordinatorConfig {
            tx_candidates: vec![TransportKind::Udp],
            rx_candidates: vec![TransportKind::Udp],
            symmetric_faketcp: false,
            cipher: CipherMode::ChaCha20Poly1305,
            psk: psk.clone(),
            peer_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            bind_ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            raw_fwmark: None,
            uni_tcp_dst_port: 0,
            uni_tcp_listen_port: 0,
            udp_port,
            udp_pool_ports: 1,
            fallback_delay: Duration::from_secs(10),
            fallback_failback: false,
            fallback_probe_interval: Duration::from_secs(60),
            fec: None,
            client_ttl: Duration::from_secs(60),
            udp_fwmark: None,
            rekey_interval: Some(Duration::from_millis(150)),
        };

        let shutdown = CancellationToken::new();
        let (cli_io, mut cli_h) = MemoryPacketIo::pair(256);
        let (srv_io, mut srv_h) = MemoryPacketIo::pair(256);
        let cli_m = Metrics::new("client", "l3", false, None, 1);
        let srv_m = Metrics::new("server", "l3", false, None, 1);

        let srv_task = tokio::spawn(run_coordinator(
            "server-rekey-udp",
            srv_io,
            Direction::ServerToClient,
            Direction::ClientToServer,
            make_cfg(),
            None,
            srv_m.clone(),
            shutdown.clone(),
        ));
        time::sleep(Duration::from_millis(30)).await;
        let cli_task = tokio::spawn(run_coordinator(
            "client-rekey-udp",
            cli_io,
            Direction::ClientToServer,
            Direction::ServerToClient,
            make_cfg(),
            None,
            cli_m.clone(),
            shutdown.clone(),
        ));

        time::timeout(Duration::from_secs(5), async {
            while !cli_m.to_json().contains("\"healthyStreams\":1")
                || !srv_m.to_json().contains("\"healthyStreams\":1")
            {
                time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("UDP rekey handshake timed out");

        // Stream 120 packets per direction across multiple SA epoch rotations (~1.2s total).
        let mut sent_c2s = 0u32;
        let mut sent_s2c = 0u32;
        let mut recv_c2s = Vec::new();
        let mut recv_s2c = Vec::new();
        let start = Instant::now();
        while sent_c2s < 120 || cli_m.rekeys_completed() < 2 || srv_m.rekeys_completed() < 2 {
            assert!(
                start.elapsed() < Duration::from_secs(8),
                "timed out waiting for >=2 rekeys (cli={}, srv={})",
                cli_m.rekeys_completed(),
                srv_m.rekeys_completed()
            );
            if sent_c2s < 160 {
                let id = sent_c2s;
                cli_h
                    .push_outbound(1, format!("c2s-{id}").into_bytes())
                    .await
                    .unwrap();
                sent_c2s += 1;
                srv_h
                    .push_outbound(2, format!("s2c-{id}").into_bytes())
                    .await
                    .unwrap();
                sent_s2c += 1;
            }
            time::sleep(Duration::from_millis(10)).await;
            while let Ok(Some(pkt)) =
                time::timeout(Duration::from_millis(1), srv_h.recv_inbound()).await
            {
                recv_c2s.push(pkt.payload);
            }
            while let Ok(Some(pkt)) =
                time::timeout(Duration::from_millis(1), cli_h.recv_inbound()).await
            {
                recv_s2c.push(pkt.payload);
            }
        }

        // Drain any remaining in-flight packets.
        let drain_deadline = Instant::now() + Duration::from_secs(2);
        while (recv_c2s.len() < sent_c2s as usize || recv_s2c.len() < sent_s2c as usize)
            && Instant::now() < drain_deadline
        {
            if let Ok(Some(pkt)) =
                time::timeout(Duration::from_millis(10), srv_h.recv_inbound()).await
            {
                recv_c2s.push(pkt.payload);
            }
            if let Ok(Some(pkt)) =
                time::timeout(Duration::from_millis(10), cli_h.recv_inbound()).await
            {
                recv_s2c.push(pkt.payload);
            }
        }

        assert_eq!(
            recv_c2s.len(),
            sent_c2s as usize,
            "zero-drop C2S rekey violated"
        );
        assert_eq!(
            recv_s2c.len(),
            sent_s2c as usize,
            "zero-drop S2C rekey violated"
        );
        assert!(cli_m.rekeys_completed() >= 2);
        assert!(srv_m.rekeys_completed() >= 2);
        assert!(cli_m.to_json().contains("\"rekeysCompleted\":"));
        assert!(srv_m.to_json().contains("\"rekeysCompleted\":"));

        shutdown.cancel();
        srv_task.await.unwrap().unwrap();
        cli_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn hitless_sa_epoch_rekey_delivers_reordered_old_epoch_and_rejects_forged_rekey() {
        let psk = PskMaterial::from_bytes([0xa7; 32]);
        let make_cfg = || CoordinatorConfig {
            tx_candidates: vec![TransportKind::Faketcp],
            rx_candidates: vec![TransportKind::Faketcp],
            symmetric_faketcp: true,
            cipher: CipherMode::ChaCha20Poly1305,
            psk: psk.clone(),
            peer_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            bind_ip: None,
            raw_fwmark: None,
            udp_fwmark: None,
            uni_tcp_dst_port: 443,
            uni_tcp_listen_port: 443,
            udp_port: 4500,
            udp_pool_ports: 1,
            fallback_delay: Duration::from_secs(10),
            fallback_failback: false,
            fallback_probe_interval: Duration::from_secs(60),
            fec: None,
            client_ttl: Duration::from_secs(60),
            rekey_interval: Some(Duration::from_millis(150)),
        };

        let (cli_bridge, cli_ft) = make_symmetric_faketcp_bridge(false);
        let (srv_bridge, srv_ft) = make_symmetric_faketcp_bridge(false);
        cli_bridge.control.set_healthy_streams(1);
        srv_bridge.control.set_healthy_streams(1);

        let shutdown = CancellationToken::new();
        let (cli_io, cli_h) = MemoryPacketIo::pair(64);
        let (srv_io, mut srv_h) = MemoryPacketIo::pair(64);
        let cli_m = Metrics::new("client", "l3", false, None, 1);
        let srv_m = Metrics::new("server", "l3", false, None, 1);

        let c2s_tag_e0 = psk.derive_epoch_keys(Direction::ClientToServer, 0).utcp_tag;
        let c2s_tag_e1 = psk.derive_epoch_keys(Direction::ClientToServer, 1).utcp_tag;
        let seen_tags = Arc::new(tokio::sync::Mutex::new(Vec::<u32>::new()));
        let seen_tags_tap = seen_tags.clone();

        let srv_rx_inject = srv_bridge.rx_tx.clone();
        let cli_rx_inject = cli_bridge.rx_tx.clone();
        let mut cli_tx_rx = cli_bridge.tx_rx;
        let mut srv_tx_rx = srv_bridge.tx_rx;
        let cli_rx_tx = cli_bridge.rx_tx;
        let srv_rx_tx = srv_bridge.rx_tx;
        let relay_sd = shutdown.clone();
        // Hold one epoch-0 data frame and deliver it AFTER the first epoch-1 data frame to
        // prove in-flight packets from the prior epoch survive cutover inside the drain window.
        let relay_task = tokio::spawn(async move {
            let mut held_epoch0_data: Option<Vec<u8>> = None;
            let mut released_held = false;
            loop {
                tokio::select! {
                    Some(f) = cli_tx_rx.recv() => {
                        if let Some(m) = mux::decode(&f) {
                            assert_eq!(m.kind, FrameKind::SealedData);
                            if !is_control_packet(TransportKind::Faketcp, m.payload)
                                && m.payload.len() >= 4
                            {
                                let tag = u32::from_be_bytes(m.payload[0..4].try_into().unwrap());
                                seen_tags_tap.lock().await.push(tag);
                                if tag == c2s_tag_e0 && held_epoch0_data.is_none() {
                                    held_epoch0_data = Some(f);
                                    continue;
                                }
                                if tag == c2s_tag_e1 && !released_held {
                                    let _ = srv_rx_tx.send(f).await;
                                    if let Some(delayed) = held_epoch0_data.take() {
                                        let _ = srv_rx_tx.send(delayed).await;
                                    }
                                    released_held = true;
                                    continue;
                                }
                            }
                        }
                        let _ = srv_rx_tx.send(f).await;
                    }
                    Some(f) = srv_tx_rx.recv() => {
                        if let Some(m) = mux::decode(&f) {
                            assert_eq!(m.kind, FrameKind::SealedData);
                        }
                        let _ = cli_rx_tx.send(f).await;
                    }
                    _ = relay_sd.cancelled() => return,
                }
            }
        });

        let srv_task = tokio::spawn(run_coordinator(
            "server-rekey-ft",
            srv_io,
            Direction::ServerToClient,
            Direction::ClientToServer,
            make_cfg(),
            Some(srv_ft),
            srv_m.clone(),
            shutdown.clone(),
        ));
        let cli_task = tokio::spawn(run_coordinator(
            "client-rekey-ft",
            cli_io,
            Direction::ClientToServer,
            Direction::ServerToClient,
            make_cfg(),
            Some(cli_ft),
            cli_m.clone(),
            shutdown.clone(),
        ));

        time::timeout(Duration::from_secs(5), async {
            while srv_m.to_json().contains("\"activeRxTransport\":\"none\"")
                || cli_m.to_json().contains("\"activeRxTransport\":\"none\"")
            {
                time::sleep(Duration::from_millis(20)).await;
            }
            time::sleep(Duration::from_millis(80)).await;
        })
        .await
        .expect("symmetric FakeTCP rekey handshake timed out");

        // Inject forged cleartext TransportRekeyOffer and TransportRekeyAck frames.
        let forged_offer = mux::encode_transport_rekey(
            0,
            FrameKind::TransportRekeyOffer,
            &TransportRekeyPayload {
                epoch: 99,
                boot_id: [0xde; 8],
                nonce: 0x1234,
            },
        );
        let forged_ack = mux::encode_transport_rekey(
            0,
            FrameKind::TransportRekeyAck,
            &TransportRekeyPayload {
                epoch: 99,
                boot_id: [0xde; 8],
                nonce: 0x5678,
            },
        );
        srv_rx_inject.send(forged_offer).await.unwrap();
        cli_rx_inject.send(forged_ack).await.unwrap();
        // Also inject a sealed-with-PSK ACK carrying wrong nonce/epoch; must be ignored.
        let bad_ack_inner = mux::encode_transport_rekey(
            0,
            FrameKind::TransportRekeyAck,
            &TransportRekeyPayload {
                epoch: 77,
                boot_id: [0xee; 8],
                nonce: 0x9999,
            },
        );
        let bad_ack_sealed = seal_control_packet(
            TransportKind::Faketcp,
            CipherMode::ChaCha20Poly1305,
            psk.for_direction(Direction::ServerToClient),
            &bad_ack_inner,
        )
        .unwrap();
        let bad_ack_outer = mux::encode_with_headroom(0, 0, FrameKind::SealedData, &bad_ack_sealed);
        cli_rx_inject.send(bad_ack_outer).await.unwrap();

        // Send a packet on epoch 0 (held by tap until epoch 1 arrives), then stream until epoch 1 rotates.
        let mut sent = 0u32;
        let mut received = Vec::new();
        cli_h
            .push_outbound(5, b"delayed-epoch0-pkt".to_vec())
            .await
            .unwrap();
        sent += 1;

        let deadline = Instant::now() + Duration::from_secs(5);
        while cli_m.rekeys_completed() < 1 || received.len() < sent as usize {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for epoch 1 rotation and delayed epoch-0 delivery (rekeys={}, rx={}/{})",
                cli_m.rekeys_completed(),
                received.len(),
                sent
            );
            if sent < 40 {
                cli_h
                    .push_outbound(5, format!("pkt-{sent}").into_bytes())
                    .await
                    .unwrap();
                sent += 1;
            }
            time::sleep(Duration::from_millis(15)).await;
            while let Ok(Some(pkt)) =
                time::timeout(Duration::from_millis(1), srv_h.recv_inbound()).await
            {
                received.push(pkt.payload);
            }
        }

        assert!(
            received.iter().any(|p| p == b"delayed-epoch0-pkt"),
            "in-flight epoch-0 packet delivered after epoch-1 promotion must not be dropped"
        );
        let tags = seen_tags.lock().await.clone();
        assert!(
            tags.contains(&c2s_tag_e0) && tags.contains(&c2s_tag_e1),
            "wire tags must rotate from epoch 0 ({c2s_tag_e0:#x}) to epoch 1 ({c2s_tag_e1:#x})"
        );
        // Ensure forged epoch 77/99 ACKs did not trigger spurious rekey completions.
        assert!(cli_m.rekeys_completed() < 10);

        shutdown.cancel();
        let _ = relay_task.await;
        srv_task.await.unwrap().unwrap();
        cli_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn peer_restart_after_sa_epoch_rekey_recovers_with_fresh_boot_id_and_zero_deadlock() {
        let probe_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);

        let psk = PskMaterial::from_bytes([0xb4; 32]);
        let make_cfg = || CoordinatorConfig {
            tx_candidates: vec![TransportKind::Udp],
            rx_candidates: vec![TransportKind::Udp],
            symmetric_faketcp: false,
            cipher: CipherMode::ChaCha20Poly1305,
            psk: psk.clone(),
            peer_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            bind_ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            raw_fwmark: None,
            uni_tcp_dst_port: 0,
            uni_tcp_listen_port: 0,
            udp_port,
            udp_pool_ports: 1,
            fallback_delay: Duration::from_secs(10),
            fallback_failback: false,
            fallback_probe_interval: Duration::from_secs(60),
            fec: None,
            client_ttl: Duration::from_secs(60),
            udp_fwmark: None,
            rekey_interval: Some(Duration::from_millis(150)),
        };

        let srv_shutdown = CancellationToken::new();
        let (srv_io, mut srv_h) = MemoryPacketIo::pair(64);
        let srv_m = Metrics::new("server", "l3", false, None, 1);
        let srv_task = tokio::spawn(run_coordinator(
            "server-restart-rekey",
            srv_io,
            Direction::ServerToClient,
            Direction::ClientToServer,
            make_cfg(),
            None,
            srv_m.clone(),
            srv_shutdown.clone(),
        ));
        time::sleep(Duration::from_millis(30)).await;

        // Boot client #1 and let BOTH sides rotate to SA epoch >= 1.
        let cli1_shutdown = CancellationToken::new();
        let (cli1_io, cli1_h) = MemoryPacketIo::pair(64);
        let cli1_m = Metrics::new("client1", "l3", false, None, 1);
        let cli1_task = tokio::spawn(run_coordinator(
            "client1-restart-rekey",
            cli1_io,
            Direction::ClientToServer,
            Direction::ServerToClient,
            make_cfg(),
            None,
            cli1_m.clone(),
            cli1_shutdown.clone(),
        ));

        time::timeout(Duration::from_secs(5), async {
            while cli1_m.rekeys_completed() < 1 || srv_m.rekeys_completed() < 1 {
                time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("initial client #1 and server did not rotate to epoch >= 1");

        cli1_h.push_outbound(1, b"gen1-c2s".to_vec()).await.unwrap();
        let g1 = time::timeout(Duration::from_secs(2), srv_h.recv_inbound())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(g1.payload, b"gen1-c2s");

        // Stop client #1 (simulating peer crash/restart) while server stays alive at tx_epoch >= 1.
        cli1_shutdown.cancel();
        cli1_task.await.unwrap().unwrap();
        drop(cli1_h);
        let srv_rekeys_before_restart = srv_m.rekeys_completed();

        // Start a brand-new client #2 at epoch 0 on a new ephemeral UDP port.
        let cli2_shutdown = CancellationToken::new();
        let (cli2_io, mut cli2_h) = MemoryPacketIo::pair(64);
        let cli2_m = Metrics::new("client2", "l3", false, None, 1);
        let cli2_task = tokio::spawn(run_coordinator(
            "client2-restart-rekey",
            cli2_io,
            Direction::ClientToServer,
            Direction::ServerToClient,
            make_cfg(),
            None,
            cli2_m.clone(),
            cli2_shutdown.clone(),
        ));

        // Client #2 MUST complete 1-RTT boot handshake with surviving server without deadlocking.
        time::timeout(Duration::from_secs(5), async {
            while !cli2_m.to_json().contains("\"healthyStreams\":1") {
                time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("restarted client #2 deadlocked handshaking with server at tx_epoch >= 1");

        // Bidirectional traffic MUST flow immediately across the recovered tunnel.
        cli2_h
            .push_outbound(2, b"gen2-c2s-after-restart".to_vec())
            .await
            .unwrap();
        let g2_srv = time::timeout(Duration::from_secs(2), srv_h.recv_inbound())
            .await
            .expect("server did not receive post-restart client packet")
            .unwrap();
        assert_eq!(g2_srv.payload, b"gen2-c2s-after-restart");

        srv_h
            .push_outbound(2, b"gen2-s2c-after-restart".to_vec())
            .await
            .unwrap();
        let g2_cli = time::timeout(Duration::from_secs(2), cli2_h.recv_inbound())
            .await
            .expect("restarted client #2 did not receive server packet")
            .unwrap();
        assert_eq!(g2_cli.payload, b"gen2-s2c-after-restart");

        // And BOTH sides must cleanly rekey again on the recovered generation!
        time::timeout(Duration::from_secs(5), async {
            while cli2_m.rekeys_completed() < 1
                || srv_m.rekeys_completed() <= srv_rekeys_before_restart
            {
                time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("post-restart tunnel did not complete subsequent SA epoch rekeys");

        cli2_shutdown.cancel();
        srv_shutdown.cancel();
        cli2_task.await.unwrap().unwrap();
        srv_task.await.unwrap().unwrap();
    }

    #[test]
    fn replayed_prior_boot_epoch1_control_packet_does_not_promote_rx_pending() {
        let psk = PskMaterial::from_bytes([0xc5; 32]);
        let cfg = CoordinatorConfig {
            tx_candidates: vec![TransportKind::Faketcp],
            rx_candidates: vec![TransportKind::Faketcp],
            symmetric_faketcp: true,
            cipher: CipherMode::ChaCha20Poly1305,
            psk: psk.clone(),
            peer_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            bind_ip: None,
            raw_fwmark: None,
            uni_tcp_dst_port: 443,
            uni_tcp_listen_port: 443,
            udp_port: 4500,
            udp_pool_ports: 1,
            fallback_delay: Duration::from_secs(10),
            fallback_failback: false,
            fallback_probe_interval: Duration::from_secs(60),
            fec: None,
            client_ttl: Duration::from_secs(60),
            udp_fwmark: None,
            rekey_interval: None,
        };
        let (tx_tx, _tx_rx) = mpsc::channel(16);
        let ctrl = PoolControl::new(false);
        ctrl.set_healthy_streams(1);
        let metrics = Metrics::new("server", "l3", false, None, 1);
        let (tx_engine, _) = TxEngine::open(
            &cfg,
            Direction::ServerToClient,
            Direction::ClientToServer,
            Some(tx_tx),
            Some(ctrl),
            metrics.clone(),
        )
        .unwrap();
        let mut rt = CoordRuntime::new(
            tx_engine,
            Direction::ClientToServer,
            HashMap::new(),
            metrics,
        );

        // Install authenticated peer boot_id = [0x11; 8] at epoch 0 and open rx_pending(epoch = 1).
        let live_boot = [0x11u8; 8];
        rt.rx_handshake.install_peer(&psk, live_boot);
        rt.reset_rx_epochs_for_peer(live_boot);
        let offer = TransportRekeyPayload {
            epoch: 1,
            boot_id: live_boot,
            nonce: 42,
        };
        rt.handle_rekey_offer(TransportKind::Faketcp, &offer, None, false, Instant::now());
        assert_eq!(rt.rx_active.as_ref().unwrap().epoch, 0);
        assert_eq!(rt.rx_pending.as_ref().unwrap().slot.epoch, 1);
        assert!(rt.rx_previous.is_none());

        // Craft a replayed prior-boot TransportPing sealed with epoch-1 wire IDs and stale boot_id.
        let c2s_e1 = psk.derive_epoch_keys(Direction::ClientToServer, 1);
        let stale_ping = mux::encode_transport_control(
            0,
            FrameKind::TransportPing,
            &TransportControlPayload {
                probe_id: 7,
                tx_transport_id: TransportKind::Faketcp.as_u8(),
                rx_transport_id: TransportKind::Faketcp.as_u8(),
                boot_id: [0x99; 8],
                challenge: 111,
                echoed_challenge: 0,
                timestamp_us: now_epoch_us(),
                inbound_grant: None,
            },
        );
        let sealed_stale = seal_control_packet(
            TransportKind::Faketcp,
            CipherMode::ChaCha20Poly1305,
            &c2s_e1,
            &stale_ping,
        )
        .unwrap();
        let outer_stale = mux::encode_with_headroom(0, 0, FrameKind::SealedData, &sealed_stale);
        rt.process_faketcp_bridge_frame(&outer_stale, |_| {});

        // Stale prior-boot control frame MUST NOT promote rx_pending or start drain timer!
        assert_eq!(rt.rx_active.as_ref().unwrap().epoch, 0);
        assert_eq!(rt.rx_pending.as_ref().unwrap().slot.epoch, 1);
        assert!(rt.rx_previous.is_none());

        // Now a genuine epoch-1 TransportPing from live_boot DOES promote rx_pending -> rx_active!
        let live_ping = mux::encode_transport_control(
            0,
            FrameKind::TransportPing,
            &TransportControlPayload {
                probe_id: 8,
                tx_transport_id: TransportKind::Faketcp.as_u8(),
                rx_transport_id: TransportKind::Faketcp.as_u8(),
                boot_id: live_boot,
                challenge: 222,
                echoed_challenge: 0,
                timestamp_us: now_epoch_us(),
                inbound_grant: None,
            },
        );
        let sealed_live = seal_control_packet(
            TransportKind::Faketcp,
            CipherMode::ChaCha20Poly1305,
            &c2s_e1,
            &live_ping,
        )
        .unwrap();
        let outer_live = mux::encode_with_headroom(0, 0, FrameKind::SealedData, &sealed_live);
        rt.process_faketcp_bridge_frame(&outer_live, |_| {});

        assert_eq!(rt.rx_active.as_ref().unwrap().epoch, 1);
        assert!(rt.rx_pending.is_none());
        assert_eq!(rt.rx_previous.as_ref().unwrap().slot.epoch, 0);
    }

    #[tokio::test]
    async fn coordinator_udp_multi_port_pool_stripes_flows_without_reordering() {
        let probe_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);

        let psk = PskMaterial::from_bytes([0xd1; 32]);
        let srv_cfg = CoordinatorConfig {
            tx_candidates: vec![TransportKind::Udp],
            rx_candidates: vec![TransportKind::Udp],
            symmetric_faketcp: false,
            cipher: CipherMode::ChaCha20Poly1305,
            psk: psk.clone(),
            peer_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            bind_ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            raw_fwmark: None,
            uni_tcp_dst_port: 0,
            uni_tcp_listen_port: 0,
            udp_port,
            udp_pool_ports: 1,
            fallback_delay: Duration::from_secs(10),
            fallback_failback: false,
            fallback_probe_interval: Duration::from_secs(60),
            fec: None,
            client_ttl: Duration::from_secs(60),
            udp_fwmark: None,
            rekey_interval: None,
        };
        let mut cli_cfg = srv_cfg.clone();
        cli_cfg.udp_pool_ports = 4;

        let shutdown = CancellationToken::new();
        let (cli_io, mut cli_h) = MemoryPacketIo::pair(64);
        let (srv_io, mut srv_h) = MemoryPacketIo::pair(64);
        let cli_m = Metrics::new("client", "l3", false, None, 1);
        let srv_m = Metrics::new("server", "l3", false, None, 1);

        let srv_task = tokio::spawn(run_coordinator(
            "server-mp-udp",
            srv_io,
            Direction::ServerToClient,
            Direction::ClientToServer,
            srv_cfg,
            None,
            srv_m.clone(),
            shutdown.clone(),
        ));
        time::sleep(Duration::from_millis(30)).await;
        let cli_task = tokio::spawn(run_coordinator(
            "client-mp-udp",
            cli_io,
            Direction::ClientToServer,
            Direction::ServerToClient,
            cli_cfg,
            None,
            cli_m.clone(),
            shutdown.clone(),
        ));

        time::timeout(Duration::from_secs(5), async {
            while !cli_m.to_json().contains("\"healthyStreams\":1")
                || !srv_m.to_json().contains("\"healthyStreams\":1")
            {
                time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("multi-port UDP coordinator handshake timed out");

        // Send 4 distinct flows (sessions 100..=103) client -> server and server -> client.
        for sid in 100..=103u32 {
            for seq in 0..4u32 {
                cli_h
                    .push_outbound(sid, format!("c2s-{sid}-{seq}").into_bytes())
                    .await
                    .unwrap();
            }
        }
        let mut srv_got_by_flow: HashMap<u32, Vec<String>> = HashMap::new();
        for _ in 0..16 {
            let pkt = time::timeout(Duration::from_secs(2), srv_h.recv_inbound())
                .await
                .unwrap()
                .unwrap();
            srv_got_by_flow
                .entry(pkt.session_id)
                .or_default()
                .push(String::from_utf8(pkt.payload).unwrap());
        }
        for sid in 100..=103u32 {
            assert_eq!(
                srv_got_by_flow.get(&sid).unwrap(),
                &vec![
                    format!("c2s-{sid}-0"),
                    format!("c2s-{sid}-1"),
                    format!("c2s-{sid}-2"),
                    format!("c2s-{sid}-3"),
                ],
                "per-flow ordering broken for flow {sid}"
            );
        }

        // Now send replies server -> client on all 4 flows (routed back to matching client sockets!).
        for sid in 100..=103u32 {
            srv_h
                .push_outbound(sid, format!("s2c-reply-{sid}").into_bytes())
                .await
                .unwrap();
        }
        let mut cli_got: HashMap<u32, String> = HashMap::new();
        for _ in 0..4 {
            let pkt = time::timeout(Duration::from_secs(2), cli_h.recv_inbound())
                .await
                .unwrap()
                .unwrap();
            cli_got.insert(pkt.session_id, String::from_utf8(pkt.payload).unwrap());
        }
        for sid in 100..=103u32 {
            assert_eq!(
                cli_got.get(&sid).map(String::as_str),
                Some(format!("s2c-reply-{sid}").as_str())
            );
        }

        shutdown.cancel();
        srv_task.await.unwrap().unwrap();
        cli_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn same_port_udp_peer_restart_via_ping_repopulates_authenticated_peer_ring() {
        let psk = PskMaterial::from_bytes([0xe2; 32]);
        let cfg = CoordinatorConfig {
            tx_candidates: vec![TransportKind::Udp],
            rx_candidates: vec![TransportKind::Udp],
            symmetric_faketcp: false,
            cipher: CipherMode::ChaCha20Poly1305,
            psk: psk.clone(),
            peer_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            bind_ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            raw_fwmark: None,
            uni_tcp_dst_port: 0,
            uni_tcp_listen_port: 0,
            udp_port: 0,
            udp_pool_ports: 1,
            fallback_delay: Duration::from_secs(10),
            fallback_failback: false,
            fallback_probe_interval: Duration::from_secs(60),
            fec: None,
            client_ttl: Duration::from_secs(60),
            udp_fwmark: None,
            rekey_interval: None,
        };
        let metrics = Metrics::new("server", "l3", false, None, 1);
        let (tx_engine, _) = TxEngine::open(
            &cfg,
            Direction::ServerToClient,
            Direction::ClientToServer,
            None,
            None,
            metrics.clone(),
        )
        .unwrap();
        let mut rt = CoordRuntime::new(
            tx_engine,
            Direction::ClientToServer,
            HashMap::new(),
            metrics,
        );
        let fixed_nat_src = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 41234);
        rt.rx_handshake.install_peer(&psk, [0x11; 8]);
        rt.reset_rx_epochs_for_peer([0x11; 8]);
        rt.tx
            .udp_tx
            .as_ref()
            .unwrap()
            .update_authenticated_peer(fixed_nat_src);
        rt.tx.activate_tx_epoch(1);

        // Peer restarts on the EXACT SAME fixed NAT port with new boot_id [0x22; 8]:
        // 1. Initial Ping -> challenge issued.
        let ping1 = mux::encode_transport_control(
            0,
            FrameKind::TransportPing,
            &TransportControlPayload {
                probe_id: 1,
                tx_transport_id: TransportKind::Udp.as_u8(),
                rx_transport_id: TransportKind::Udp.as_u8(),
                boot_id: [0x22; 8],
                challenge: 100,
                echoed_challenge: 0,
                timestamp_us: now_epoch_us(),
                inbound_grant: None,
            },
        );
        rt.handle_control_frame(TransportKind::Udp, &ping1, Some(fixed_nat_src), false);
        let issued_chal = rt
            .rx_handshake
            .pending_challenges
            .iter()
            .find(|(b, _)| *b == [0x22; 8])
            .unwrap()
            .1;

        // 2. Peer echoes challenge in TransportPing from the SAME fixed_nat_src -> freshly_installed!
        let ping2 = mux::encode_transport_control(
            0,
            FrameKind::TransportPing,
            &TransportControlPayload {
                probe_id: 2,
                tx_transport_id: TransportKind::Udp.as_u8(),
                rx_transport_id: TransportKind::Udp.as_u8(),
                boot_id: [0x22; 8],
                challenge: 200,
                echoed_challenge: issued_chal,
                timestamp_us: now_epoch_us(),
                inbound_grant: None,
            },
        );
        rt.handle_control_frame(TransportKind::Udp, &ping2, Some(fixed_nat_src), false);
        assert_eq!(rt.tx.current_tx_epoch(), 0);
        assert!(
            rt.tx.udp_tx.as_ref().unwrap().has_peer(),
            "same-port UDP peer must be re-added after reset_authenticated_peers()"
        );
        assert!(
            rt.tx
                .udp_tx
                .as_ref()
                .unwrap()
                .is_current_peer(fixed_nat_src)
        );
    }
}
