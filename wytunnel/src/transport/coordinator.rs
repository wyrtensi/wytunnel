use crate::fec::{self, Fec, FecConfig, HEADROOM};
use crate::metrics::Metrics;
use crate::mux::{self, FrameKind, TransportControlPayload};
use crate::pool::{PoolControl, PoolFrameBridge};
use crate::transport::codec::{
    is_control_packet, open_control_packet, open_data_packet, seal_control_packet, seal_data_packet,
};
use crate::transport::crypto::{DirectionalKeys, PskMaterial, ReplayWindow, SessionKeyMaterial};
use crate::transport::raw::{RawRxSocket, RawSocketConfig, RawTxSocket};
use crate::transport::{CipherMode, Direction, TransportKind};
use crate::utils::{connect_udp_ephemeral_now, udp_recv_pktinfo, udp_send_pktinfo};
use log::{debug, info, trace, warn};
use rand::RngCore;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time;
use tokio_util::sync::CancellationToken;

const MAX_PENDING_CHALLENGES: usize = 4;
const MAX_PENDING_PINGS: usize = 32;
const RAW_FAILBACK_BURST_PROBES: u8 = 3;
const RAW_RX_CHANNEL_CAP: usize = 4096;
const BRIDGE_CHANNEL_CAP: usize = 4096;
const SERVER_TX_CHANNEL_CAP: usize = 4096;
const UDP_BUF_LEN: usize = 2048;
const UNI_SYN_REPRIME_INTERVAL: Duration = Duration::from_secs(15);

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

    fn install_peer(&mut self, psk: &PskMaterial, boot_id: [u8; 8]) {
        self.peer_boot_id = Some(boot_id);
        self.peer_session_key = Some(psk.derive_session_key(self.rx_dir, boot_id));
        self.replay.reset();
        self.pending_challenges.clear();
    }

    /// Processes an inbound `TransportPing`.
    /// Returns `(challenge_to_send_in_pong, is_peer_boot_already_accepted)`.
    /// Never resets `replay` or `peer_boot_id` unless the peer echoes a live challenge.
    pub fn on_peer_ping(
        &mut self,
        psk: &PskMaterial,
        ctrl: &TransportControlPayload,
    ) -> (u64, bool) {
        if self.peer_boot_id == Some(ctrl.boot_id) {
            return (0, true);
        }
        if ctrl.echoed_challenge != 0
            && self
                .pending_challenges
                .iter()
                .any(|&(b, c)| b == ctrl.boot_id && c == ctrl.echoed_challenge)
        {
            self.install_peer(psk, ctrl.boot_id);
            return (0, true);
        }
        let chal = self.issue_challenge(ctrl.boot_id);
        (chal, false)
    }

    /// Processes an inbound `TransportConfirm`.
    /// Installs `peer_session_key` and resets the replay window only if `echoed_challenge`
    /// matches a fresh challenge issued for `ctrl.boot_id`.
    pub fn on_peer_confirm(&mut self, psk: &PskMaterial, ctrl: &TransportControlPayload) -> bool {
        if self.peer_boot_id == Some(ctrl.boot_id) {
            return true;
        }
        if ctrl.echoed_challenge != 0
            && self
                .pending_challenges
                .iter()
                .any(|&(b, c)| b == ctrl.boot_id && c == ctrl.echoed_challenge)
        {
            self.install_peer(psk, ctrl.boot_id);
            return true;
        }
        false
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
    pub peer_ip: Ipv4Addr,
    pub bind_ip: Option<Ipv4Addr>,
    pub raw_fwmark: Option<u32>,
    pub uni_tcp_dst_port: u16,
    pub uni_tcp_listen_port: u16,
    pub fallback_delay: Duration,
    pub fallback_failback: bool,
    pub fallback_probe_interval: Duration,
    pub fec: Option<FecConfig>,
    pub client_ttl: Duration,
    pub udp_fwmark: Option<u32>,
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

struct TxEngine {
    cfg: CoordinatorConfig,
    tx_dir_keys: DirectionalKeys,
    tx_session: SessionKeyMaterial,
    local_boot_id: [u8; 8],
    tx_seq: AtomicU64,
    probe_id: AtomicU64,
    raw_tx: HashMap<TransportKind, Arc<RawTxSocket>>,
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
        let tx_dir_keys = cfg.psk.for_direction(tx_dir).clone();
        let rx_dir_keys = cfg.psk.for_direction(rx_dir).clone();
        let tx_session = cfg.psk.derive_session_key(tx_dir, local_boot_id);

        let raw_cfg = RawSocketConfig {
            peer_ip: cfg.peer_ip,
            bind_ip: cfg.bind_ip,
            raw_fwmark: cfg.raw_fwmark,
            uni_tcp_dst_port: cfg.uni_tcp_dst_port,
            uni_tcp_listen_port: cfg.uni_tcp_listen_port,
            rx_keys: rx_dir_keys,
        };

        let mut raw_tx = HashMap::new();
        for &kind in &cfg.tx_candidates {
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
                tx_dir_keys,
                tx_session,
                local_boot_id,
                tx_seq: AtomicU64::new(1),
                probe_id: AtomicU64::new(1),
                raw_tx,
                faketcp_tx,
                faketcp_control,
                fec,
                metrics,
            }),
            raw_cfg,
        ))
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

    fn send_raw_payload(&self, kind: TransportKind, payload: &[u8]) -> bool {
        let Some(sock) = self.raw_tx.get(&kind) else {
            return false;
        };
        let seq = self.next_data_seq();
        let Some(sealed) = seal_data_packet(
            kind,
            self.cfg.cipher,
            &self.tx_dir_keys,
            &self.tx_session,
            seq,
            payload,
        ) else {
            self.metrics.inc_raw_tx_oversized_drops();
            return false;
        };
        let t0 = Instant::now();
        let res = sock.send_packet(&sealed);
        self.metrics
            .record_raw_tx_send_us(t0.elapsed().as_micros() as u64);
        match res {
            Ok(n) if n > 0 => true,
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
                debug!("Raw TX {:?} send error: {e}", kind);
                false
            }
        }
    }

    fn send_data_mux_frame(&self, active_tx: TransportKind, mux_frame: &[u8]) -> bool {
        if active_tx == TransportKind::Faketcp && self.cfg.symmetric_faketcp {
            if let Some(ref tx) = self.faketcp_tx {
                return tx.try_send(mux_frame.to_vec()).is_ok();
            }
            return false;
        }
        if let Some(ref fec) = self.fec {
            let mut buf = vec![0u8; HEADROOM + mux_frame.len()];
            buf[HEADROOM..].copy_from_slice(mux_frame);
            let parity = fec.encode_datagram(&mut buf);
            let ok = self.send_raw_payload(active_tx, &buf);
            for p in parity {
                let _ = self.send_raw_payload(active_tx, &p);
            }
            ok
        } else {
            self.send_raw_payload(active_tx, mux_frame)
        }
    }

    fn send_control(
        &self,
        kind: TransportKind,
        frame_kind: FrameKind,
        ctrl: &TransportControlPayload,
    ) -> bool {
        let frame = mux::encode_transport_control(0, frame_kind, ctrl);
        if kind == TransportKind::Faketcp && self.cfg.symmetric_faketcp {
            if self
                .faketcp_control
                .as_ref()
                .is_some_and(|c| c.healthy_streams() > 0)
                && let Some(ref tx) = self.faketcp_tx
            {
                return tx.try_send(frame).is_ok();
            }
            return false;
        }
        let Some(sock) = self.raw_tx.get(&kind) else {
            return false;
        };
        if let Some(sealed) = seal_control_packet(kind, self.cfg.cipher, &self.tx_dir_keys, &frame)
        {
            let t0 = Instant::now();
            let res = sock.send_packet(&sealed);
            self.metrics
                .record_raw_tx_send_us(t0.elapsed().as_micros() as u64);
            match res {
                Ok(n) if n > 0 => return true,
                Ok(_) => {
                    self.metrics.inc_raw_tx_oversized_drops();
                    return false;
                }
                Err(e) => {
                    self.metrics.inc_raw_tx_send_errors();
                    if e.raw_os_error() == Some(libc::ENOBUFS) {
                        self.metrics.inc_raw_tx_enobufs();
                    } else if e.kind() == io::ErrorKind::WouldBlock {
                        self.metrics.inc_raw_tx_would_block();
                    }
                    debug!("Raw TX {:?} control send error: {e}", kind);
                    return false;
                }
            }
        }
        false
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
            boot_id: self.local_boot_id,
            challenge,
            echoed_challenge: 0,
            timestamp_us: now_epoch_us(),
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

fn spawn_raw_rx_tasks(
    cfg: &CoordinatorConfig,
    raw_cfg: &RawSocketConfig,
    metrics: &Arc<Metrics>,
    shutdown: &CancellationToken,
) -> io::Result<mpsc::Receiver<(TransportKind, Vec<u8>)>> {
    let (rx_tx, rx_rx) = mpsc::channel(RAW_RX_CHANNEL_CAP);
    for &kind in &cfg.rx_candidates {
        if kind == TransportKind::Faketcp && cfg.symmetric_faketcp {
            continue;
        }
        let mut sock = RawRxSocket::open(kind, raw_cfg)?;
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
                                match tx.try_send((kind, pkt)) {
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
    Ok(rx_rx)
}

struct CoordRuntime {
    tx: Arc<TxEngine>,
    rx_dir_keys: DirectionalKeys,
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
    fn new(tx: Arc<TxEngine>, rx_dir: Direction, metrics: Arc<Metrics>) -> Self {
        let cfg = &tx.cfg;
        let rx_dir_keys = cfg.psk.for_direction(rx_dir).clone();
        let rx_handshake = BootHandshakeState::new(rx_dir, tx.local_boot_id);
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
            rx_dir_keys,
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

    fn send_ping(&mut self, kind: TransportKind) {
        if let Some((probe_id, challenge)) = self.tx.send_ping(kind, self.active_rx) {
            self.pending_pings.record(probe_id, kind, challenge);
        }
    }

    fn publish_health(&self, now: Instant) {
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

    fn handle_control_frame(&mut self, rx_kind: TransportKind, frame: &[u8]) {
        let Some(mux_frame) = mux::decode(frame) else {
            return;
        };
        let Some(ctrl) = mux::decode_transport_control(mux_frame.payload) else {
            return;
        };
        let now = Instant::now();

        match mux_frame.kind {
            FrameKind::TransportPing => {
                let (b_chal, accepted) = self.rx_handshake.on_peer_ping(&self.tx.cfg.psk, &ctrl);
                if accepted {
                    self.active_rx = Some(rx_kind);
                    self.last_rx_at = Some(now);
                }
                let pong = TransportControlPayload {
                    probe_id: ctrl.probe_id,
                    tx_transport_id: ctrl.tx_transport_id,
                    rx_transport_id: rx_kind.as_u8(),
                    boot_id: self.tx.local_boot_id,
                    challenge: b_chal,
                    echoed_challenge: ctrl.challenge,
                    timestamp_us: ctrl.timestamp_us,
                };
                if self.fc.is_confirmed() {
                    let _ =
                        self.tx
                            .send_control(self.fc.active_tx, FrameKind::TransportPong, &pong);
                } else {
                    // Unconfirmed own TX: blast Pong across all candidates so peer gets it.
                    for &k in &self.tx.cfg.tx_candidates {
                        let _ = self.tx.send_control(k, FrameKind::TransportPong, &pong);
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
                if ctrl.challenge != 0 {
                    let confirm = TransportControlPayload {
                        probe_id: ctrl.probe_id,
                        tx_transport_id: confirmed_tx.as_u8(),
                        rx_transport_id: rx_kind.as_u8(),
                        boot_id: self.tx.local_boot_id,
                        challenge: 0,
                        echoed_challenge: ctrl.challenge,
                        timestamp_us: ctrl.timestamp_us,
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
                let was_installed = self.rx_handshake.peer_boot_id == Some(ctrl.boot_id);
                if self.rx_handshake.on_peer_confirm(&self.tx.cfg.psk, &ctrl) {
                    self.active_rx = Some(rx_kind);
                    self.last_rx_at = Some(now);
                    if !was_installed {
                        info!(
                            "Installed peer session key for boot_id={:02x?} via {:?}",
                            ctrl.boot_id, rx_kind
                        );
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
        mut on_data: impl FnMut(&[u8]),
    ) {
        if is_control_packet(rx_kind, pkt) {
            if let Some(pt) =
                open_control_packet(rx_kind, self.tx.cfg.cipher, &self.rx_dir_keys, pkt)
            {
                self.handle_control_frame(rx_kind, &pt);
            }
            return;
        }
        let Some(ref peer_session) = self.rx_handshake.peer_session_key else {
            trace!("Dropping raw data packet before peer 1-RTT boot handshake completes");
            return;
        };
        let Some((seq, inner)) = open_data_packet(
            rx_kind,
            self.tx.cfg.cipher,
            &self.rx_dir_keys,
            peer_session,
            pkt,
        ) else {
            return;
        };
        if !self.rx_handshake.check_data_seq(seq) {
            return;
        }
        let now = Instant::now();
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
            FrameKind::TransportPing | FrameKind::TransportPong | FrameKind::TransportConfirm => {
                self.handle_control_frame(TransportKind::Faketcp, frame);
            }
            FrameKind::Data => {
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

/// Runs the multi-transport coordinator on the client (bridge) side.
pub async fn run_client_coordinator(
    udp_sock: Arc<UdpSocket>,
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
        Direction::ClientToServer,
        Direction::ServerToClient,
        faketcp_tx,
        faketcp_ctrl,
        metrics.clone(),
    )?;
    let mut raw_rx = spawn_raw_rx_tasks(&cfg, &raw_cfg, &metrics, &shutdown)?;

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

    let mut rt = CoordRuntime::new(
        tx_engine.clone(),
        Direction::ServerToClient,
        metrics.clone(),
    );
    let mut sessions = ClientUdpTable::new();
    let mut udp_buf = [0u8; UDP_BUF_LEN];
    let mut probe_tick = time::interval(Duration::from_millis(250));
    let mut reap_tick = time::interval(Duration::from_secs(30));
    let mut syn_tick = time::interval(UNI_SYN_REPRIME_INTERVAL);
    let mut last_steady_probe = Instant::now() - Duration::from_secs(10);

    info!(
        "Starting WyTunnel client coordinator: tx={:?}, rx={:?}, cipher={}, peer={}",
        cfg.tx_candidates,
        cfg.rx_candidates,
        cfg.cipher.as_str(),
        cfg.peer_ip
    );

    // Send immediate initial probes on startup.
    rt.on_tick(Instant::now());

    loop {
        tokio::select! {
            res = udp_recv_pktinfo(&udp_sock, &mut udp_buf) => match res {
                Ok((size, client_addr, local_dst)) => {
                    let now_sec = now_epoch_secs();
                    let sid = sessions.get_or_insert(client_addr, local_dst, now_sec);
                    metrics.set_active_sessions(sessions.len());
                    let frame = mux::encode_with_headroom(0, sid, FrameKind::Data, &udp_buf[..size]);
                    if rt.tx.send_data_mux_frame(rt.fc.active_tx, &frame) {
                        metrics.add_tx_packets(1);
                    }
                }
                Err(e) => {
                    warn!("Client coordinator UDP recv error: {e}");
                }
            },
            Some((rx_kind, pkt)) = raw_rx.recv() => {
                let mut to_send: Vec<(SocketAddr, IpAddr, Vec<u8>)> = Vec::new();
                let now_sec = now_epoch_secs();
                rt.process_raw_packet(rx_kind, &pkt, |frame| {
                    if let Some(m) = mux::decode(frame)
                        && m.kind == FrameKind::Data
                        && let Some((addr, local_dst)) = sessions.lookup_id(m.session_id, now_sec)
                    {
                        to_send.push((addr, local_dst, m.payload.to_vec()));
                    }
                });
                for (addr, local_dst, payload) in to_send {
                    if udp_send_pktinfo(&udp_sock, &payload, addr, Some(local_dst))
                        .await
                        .is_ok()
                    {
                        metrics.add_rx_packets(1);
                    }
                }
            },
            Some(frame) = async {
                match faketcp_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let mut to_send: Vec<(SocketAddr, IpAddr, Vec<u8>)> = Vec::new();
                let now_sec = now_epoch_secs();
                rt.process_faketcp_bridge_frame(&frame, |inner| {
                    if let Some(m) = mux::decode(inner)
                        && m.kind == FrameKind::Data
                        && let Some((addr, local_dst)) = sessions.lookup_id(m.session_id, now_sec)
                    {
                        to_send.push((addr, local_dst, m.payload.to_vec()));
                    }
                });
                for (addr, local_dst, payload) in to_send {
                    if udp_send_pktinfo(&udp_sock, &payload, addr, Some(local_dst))
                        .await
                        .is_ok()
                    {
                        metrics.add_rx_packets(1);
                    }
                }
            },
            Some(parity) = fec_parity_rx.recv() => {
                if !(rt.fc.active_tx == TransportKind::Faketcp && rt.tx.cfg.symmetric_faketcp) {
                    let _ = rt.tx.send_raw_payload(rt.fc.active_tx, &parity);
                }
            },
            _ = probe_tick.tick() => {
                let now = Instant::now();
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
                let reaped = sessions.reap(now_epoch_secs(), cfg.client_ttl.as_secs());
                if reaped > 0 {
                    metrics.set_active_sessions(sessions.len());
                }
            },
            _ = shutdown.cancelled() => {
                info!("Shutting down client coordinator");
                return Ok(());
            }
        }
    }
}

// Only counts peers. Socket queue memory is budgeted separately by the OS.
fn raw_peer_budget(value: Option<&str>) -> io::Result<Option<Arc<tokio::sync::Semaphore>>> {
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

// A connected UDP socket can report a previous send's asynchronous ICMP error (ECONNREFUSED).
// Retry reads only with short bounded backoff (1 -> 2 -> 4 ms) while the outer select remains
// responsible for cancellation.
async fn recv_backend(sock: &UdpSocket, buf: &mut [u8], metrics: &Metrics) -> io::Result<usize> {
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

fn try_send_downlink(dl_tx: &mpsc::Sender<Vec<u8>>, frame: Vec<u8>, metrics: &Metrics) -> bool {
    match dl_tx.try_send(frame) {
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

/// Runs the multi-transport coordinator on the server (node) side.
pub async fn run_server_coordinator(
    remote_addr: SocketAddr,
    cfg: CoordinatorConfig,
    faketcp: Option<SymmetricFaketcpHandle>,
    metrics: Arc<Metrics>,
    shutdown: CancellationToken,
) -> io::Result<()> {
    let configured = std::env::var_os("WYTUNNEL_RAW_MAX_PEERS");
    let limit = configured.as_ref().map(|s| s.to_string_lossy());
    let budget = raw_peer_budget(limit.as_deref())?;
    let (faketcp_tx, faketcp_ctrl, mut faketcp_rx) = match faketcp {
        Some(h) => (Some(h.tx_tx), Some(h.control), Some(h.rx_rx)),
        None => (None, None, None),
    };
    let (tx_engine, raw_cfg) = TxEngine::open(
        &cfg,
        Direction::ServerToClient,
        Direction::ClientToServer,
        faketcp_tx,
        faketcp_ctrl,
        metrics.clone(),
    )?;
    let mut raw_rx = spawn_raw_rx_tasks(&cfg, &raw_cfg, &metrics, &shutdown)?;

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

    let mut rt = CoordRuntime::new(
        tx_engine.clone(),
        Direction::ClientToServer,
        metrics.clone(),
    );
    let mut peers: HashMap<u32, Arc<ServerRawPeer>> = HashMap::new();
    let (downlink_tx, mut downlink_rx) = mpsc::channel::<Vec<u8>>(SERVER_TX_CHANNEL_CAP);
    let mut probe_tick = time::interval(Duration::from_millis(250));
    let mut reap_tick = time::interval(Duration::from_secs(30));
    let mut syn_tick = time::interval(UNI_SYN_REPRIME_INTERVAL);
    let mut last_steady_probe = Instant::now() - Duration::from_secs(10);
    let mut prev_health = metrics.raw_health_counters();

    info!(
        "Starting WyTunnel server coordinator: tx={:?}, rx={:?}, cipher={}, peer={}, target={}",
        cfg.tx_candidates,
        cfg.rx_candidates,
        cfg.cipher.as_str(),
        cfg.peer_ip,
        remote_addr
    );

    rt.on_tick(Instant::now());

    let dispatch_to_backend = |sid: u32,
                               payload: Vec<u8>,
                               peers: &mut HashMap<u32, Arc<ServerRawPeer>>,
                               now_sec: u64|
     -> Option<(Arc<UdpSocket>, Vec<u8>)> {
        if shutdown.is_cancelled() {
            return None;
        }
        if let Some(peer) = peers.get(&sid).filter(|p| !p.cancel.is_cancelled()) {
            peer.last_seen_sec.store(now_sec, Ordering::Relaxed);
            return Some((peer.sock.clone(), payload));
        }
        // A stopped receiver must not be kept alive by new uplink packets.
        if peers.remove(&sid).is_some() {
            metrics.inc_backend_reader_restarts();
            metrics.set_active_sessions(peers.len());
        }
        let slot = match &budget {
            Some(sem) => match sem.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    metrics.inc_backend_sessions_denied();
                    return None;
                }
            },
            None => None,
        };
        let sock = match connect_udp_ephemeral_now(remote_addr, cfg.udp_fwmark) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                warn!("Server coordinator failed to open UDP socket for session {sid}: {e}");
                return None;
            }
        };
        let cancel = shutdown.child_token();
        let peer = Arc::new(ServerRawPeer {
            _slot: slot,
            sock: sock.clone(),
            last_seen_sec: AtomicU64::new(now_sec),
            cancel: cancel.clone(),
        });
        peers.insert(sid, peer.clone());
        let dl_tx = downlink_tx.clone();
        let peer_sock = sock.clone();
        let reader_metrics = metrics.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; UDP_BUF_LEN];
            loop {
                tokio::select! {
                    res = recv_backend(&peer_sock, &mut buf, &reader_metrics) => match res {
                        Ok(n) => {
                            peer.last_seen_sec.store(now_epoch_secs(), Ordering::Relaxed);
                            let frame = mux::encode_with_headroom(0, sid, FrameKind::Data, &buf[..n]);
                            if !try_send_downlink(&dl_tx, frame, &reader_metrics) {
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
        Some((sock, payload))
    };

    loop {
        tokio::select! {
            Some(frame) = downlink_rx.recv() => {
                if rt.tx.send_data_mux_frame(rt.fc.active_tx, &frame) {
                    metrics.add_tx_packets(1);
                }
            },
            Some((rx_kind, pkt)) = raw_rx.recv() => {
                let mut to_forward: Vec<(u32, Vec<u8>)> = Vec::new();
                rt.process_raw_packet(rx_kind, &pkt, |frame| {
                    if let Some(m) = mux::decode(frame)
                        && m.kind == FrameKind::Data
                    {
                        to_forward.push((m.session_id, m.payload.to_vec()));
                    }
                });
                let now_sec = now_epoch_secs();
                for (sid, payload) in to_forward {
                    if let Some((sock, data)) = dispatch_to_backend(sid, payload, &mut peers, now_sec)
                    {
                        metrics.set_active_sessions(peers.len());
                        if sock.send(&data).await.is_ok() {
                            metrics.add_rx_packets(1);
                        } else {
                            metrics.inc_backend_send_errors();
                        }
                    }
                }
            },
            Some(frame) = async {
                match faketcp_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let mut to_forward: Vec<(u32, Vec<u8>)> = Vec::new();
                rt.process_faketcp_bridge_frame(&frame, |inner| {
                    if let Some(m) = mux::decode(inner)
                        && m.kind == FrameKind::Data
                    {
                        to_forward.push((m.session_id, m.payload.to_vec()));
                    }
                });
                let now_sec = now_epoch_secs();
                for (sid, payload) in to_forward {
                    if let Some((sock, data)) = dispatch_to_backend(sid, payload, &mut peers, now_sec)
                    {
                        metrics.set_active_sessions(peers.len());
                        if sock.send(&data).await.is_ok() {
                            metrics.add_rx_packets(1);
                        } else {
                            metrics.inc_backend_send_errors();
                        }
                    }
                }
            },
            Some(parity) = fec_parity_rx.recv() => {
                if !(rt.fc.active_tx == TransportKind::Faketcp && rt.tx.cfg.symmetric_faketcp) {
                    let _ = rt.tx.send_raw_payload(rt.fc.active_tx, &parity);
                }
            },
            _ = probe_tick.tick() => {
                let now = Instant::now();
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
                let now_sec = now_epoch_secs();
                let ttl = cfg.client_ttl.as_secs();
                let cur_health = metrics.raw_health_counters();
                let d_denied = cur_health.0.saturating_sub(prev_health.0);
                let d_refused = cur_health.1.saturating_sub(prev_health.1);
                let d_restarts = cur_health.2.saturating_sub(prev_health.2);
                let d_send_err = cur_health.3.saturating_sub(prev_health.3);
                let d_dl_full = cur_health.4.saturating_sub(prev_health.4);
                let d_dl_closed = cur_health.5.saturating_sub(prev_health.5);
                let d_raw_tx_err = cur_health.6.saturating_sub(prev_health.6);
                let d_raw_tx_enobufs = cur_health.7.saturating_sub(prev_health.7);
                let d_raw_tx_would_block = cur_health.8.saturating_sub(prev_health.8);
                let d_raw_tx_oversized = cur_health.9.saturating_sub(prev_health.9);
                prev_health = cur_health;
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
                let before = peers.len();
                peers.retain(|_, peer| {
                    let keep = !peer.cancel.is_cancelled()
                        && now_sec.saturating_sub(peer.last_seen_sec.load(Ordering::Relaxed)) < ttl;
                    if !keep {
                        peer.cancel.cancel();
                    }
                    keep
                });
                if peers.len() != before {
                    metrics.set_active_sessions(peers.len());
                }
            },
            _ = shutdown.cancelled() => {
                info!("Shutting down server coordinator");
                for (_, peer) in peers.drain() {
                    peer.cancel.cancel();
                }
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let (tx, rx) = mpsc::channel::<Vec<u8>>(1);
        assert!(try_send_downlink(&tx, vec![1], &metrics));
        assert!(try_send_downlink(&tx, vec![2], &metrics));
        assert_eq!(metrics.raw_health_counters().4, 1);
        assert_eq!(metrics.raw_health_counters().5, 0);
        drop(rx);
        assert!(!try_send_downlink(&tx, vec![3], &metrics));
        assert_eq!(metrics.raw_health_counters().4, 1);
        assert_eq!(metrics.raw_health_counters().5, 1);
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
}
