//! Lightweight local status/metrics endpoint over Unix domain socket or loopback TCP.
//!
//! Designed for read-only polling by local monitoring agents with minimal
//! memory footprint (< 200 KiB RSS, zero external HTTP crate dependencies).

use crate::fec::FecConfig;
use crate::l3::budget::BudgetObserver;
use crate::l3::confidence::DiagEventLogger;
use crate::transport::{CipherMode, TransportKind};
use log::{debug, info, warn};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use wytunnel_faketcp::StackStats;

const MAX_METRICS_CONCURRENT_CONNS: usize = 16;
const METRICS_CONN_TIMEOUT: Duration = Duration::from_secs(2);
const METRICS_MAX_REQ_BYTES: usize = 4096;
const GRANT_VALID_BIT: u64 = 1u64 << 63;

pub const US_HIST_BUCKETS: usize = 16;

/// Lock-free log2 microsecond latency histogram for opt-in TX/RX diagnostics (`WYTUNNEL_TX_HIST=1`).
pub struct UsHist {
    buckets: [AtomicU64; US_HIST_BUCKETS],
    count: AtomicU64,
    sum_us: AtomicU64,
    max_us: AtomicU64,
}

impl Default for UsHist {
    fn default() -> Self {
        Self::new()
    }
}

impl UsHist {
    pub fn new() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            count: AtomicU64::new(0),
            sum_us: AtomicU64::new(0),
            max_us: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn record(&self, us: u64) {
        let idx = if us == 0 {
            0
        } else {
            (64 - us.leading_zeros() as usize).min(US_HIST_BUCKETS - 1)
        };
        self.buckets[idx].fetch_add(1, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_us.fetch_add(us, Ordering::Relaxed);
        self.max_us.fetch_max(us, Ordering::Relaxed);
    }

    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    pub fn to_json(&self) -> String {
        let count = self.count.load(Ordering::Relaxed);
        let sum_us = self.sum_us.load(Ordering::Relaxed);
        let max_us = self.max_us.load(Ordering::Relaxed);
        let b_str = self
            .buckets
            .iter()
            .map(|a| a.load(Ordering::Relaxed).to_string())
            .collect::<Vec<_>>()
            .join(",");
        format!("{{\"count\":{count},\"sumUs\":{sum_us},\"maxUs\":{max_us},\"buckets\":[{b_str}]}}")
    }
}

/// FakeTCP initiation mode for pool transport.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum ConnectMode {
    #[default]
    Forward = 0,
    Reverse = 1,
    Auto = 2,
}

impl ConnectMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Forward => "forward",
            Self::Reverse => "reverse",
            Self::Auto => "auto",
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Reverse,
            2 => Self::Auto,
            _ => Self::Forward,
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "forward" => Some(Self::Forward),
            "reverse" => Some(Self::Reverse),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }
}

/// TCP initiation direction of an individual pool stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamDirection {
    /// Initiated by `wytunnel_client` (bridge -> node).
    Forward,
    /// Initiated by `wytunnel_server` (node -> bridge).
    Reverse,
}

impl StreamDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Forward => "forward",
            Self::Reverse => "reverse",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "forward" => Some(Self::Forward),
            "reverse" => Some(Self::Reverse),
            _ => None,
        }
    }
}

/// Shared atomic runtime metrics updated across direct or pool data paths.
pub struct Metrics {
    started_at: Instant,
    pid: u32,
    boot_id: u64,
    role: &'static str,
    mode: &'static str,
    ebpf_enabled: bool,
    fec_config: Option<(usize, usize)>,
    connect_mode: AtomicU8,
    target_streams: AtomicUsize,
    healthy_streams: AtomicUsize,
    forward_healthy_streams: AtomicUsize,
    reverse_healthy_streams: AtomicUsize,
    draining_streams: AtomicUsize,
    active_sessions: AtomicUsize,
    /// Exponentially smoothed RTT in microseconds (`0` = not yet measured).
    pool_rtt_us: AtomicU64,
    /// Milliseconds elapsed since `started_at` when RTT was last updated (`0` = never sampled,
    /// otherwise `elapsed_ms + 1`).
    last_rtt_sample_ms: AtomicU64,
    rx_packets: AtomicU64,
    tx_packets: AtomicU64,
    fec_recovered: AtomicU64,
    fec_lost_groups: AtomicU64,
    keepalive_resets: AtomicU64,
    failovers_total: AtomicU64,
    failbacks_total: AtomicU64,
    rotations_total: AtomicU64,
    provisional_streams: AtomicUsize,
    unreplied_sessions: AtomicUsize,
    sessions_evicted_unreplied: AtomicU64,
    sessions_evicted_replied: AtomicU64,
    sessions_rejected: AtomicU64,
    tx_transport: AtomicU8,
    rx_transport: AtomicU8,
    active_tx_transport: AtomicU8,
    active_rx_transport: AtomicU8,
    fallback_tx_transports: OnceLock<Vec<TransportKind>>,
    fallback_rx_transports: OnceLock<Vec<TransportKind>>,
    cipher_mode: AtomicU8,
    transport_failovers_total: AtomicU64,
    transport_failbacks_total: AtomicU64,
    rekeys_completed: AtomicU64,
    downlink_queue_drops_full: AtomicU64,
    downlink_queue_drops_closed: AtomicU64,
    raw_rx_queue_drops_full: AtomicU64,
    raw_rx_queue_drops_closed: AtomicU64,
    fec_parity_queue_drops: AtomicU64,
    raw_tx_send_errors: AtomicU64,
    raw_tx_enobufs: AtomicU64,
    raw_tx_would_block: AtomicU64,
    raw_tx_oversized_drops: AtomicU64,
    raw_tx_send_max_us: AtomicU64,
    backend_send_errors: AtomicU64,
    backend_refused_reads: AtomicU64,
    backend_reader_restarts: AtomicU64,
    backend_sessions_denied: AtomicU64,
    l3_invalid_drops: AtomicU64,
    l3_fragment_drops: AtomicU64,
    l3_oversized_drops: AtomicU64,
    l3_policy_drops: AtomicU64,
    l3_policy_version: AtomicU64,
    l3_policy_hwm_version: AtomicU64,
    l3_policy_state_errors: AtomicU64,
    l3_policy_state_ok: AtomicBool,
    l3_tun_write_drops: AtomicU64,
    wire_data_tx_packets: AtomicU64,
    wire_data_tx_bytes: AtomicU64,
    wire_data_rx_packets: AtomicU64,
    wire_data_rx_bytes: AtomicU64,
    wire_control_tx_packets: AtomicU64,
    wire_control_tx_bytes: AtomicU64,
    wire_control_rx_packets: AtomicU64,
    wire_control_rx_bytes: AtomicU64,
    wire_fec_tx_packets: AtomicU64,
    wire_fec_tx_bytes: AtomicU64,
    dp_queue_enqueued: AtomicU64,
    dp_queue_dequeued: AtomicU64,
    dp_queue_policy_rechecked: AtomicU64,
    dp_queue_cancelled: AtomicU64,
    dp_queue_dispatched: AtomicU64,
    dp_queue_drop_capacity: AtomicU64,
    dp_queue_drop_aqm: AtomicU64,
    dp_queue_drop_age: AtomicU64,
    dp_queue_drop_policy: AtomicU64,
    egress_verified_packets: AtomicU64,
    egress_rejected_packets: AtomicU64,
    rust_pacer_packets: AtomicU64,
    rust_pacer_bytes: AtomicU64,
    rust_pacer_delayed: AtomicU64,
    l3_tx_ipv4_udp_packets: AtomicU64,
    l3_tx_ipv4_icmp_packets: AtomicU64,
    l3_tx_ipv4_other_packets: AtomicU64,
    tx_hist_enabled: AtomicBool,
    tx_prep_hist: UsHist,
    tx_send_hist: UsHist,
    rx_proc_hist: UsHist,
    peer_inbound_grant: AtomicU64,
    local_outbound_grant: AtomicU64,
    adaptive_ingress_pps: AtomicU64,
    budget_observer: OnceLock<Arc<BudgetObserver>>,
    diag_logger: OnceLock<Arc<DiagEventLogger>>,
    stack: OnceLock<Arc<StackStats>>,
}

impl Metrics {
    pub fn new(
        role: &'static str,
        mode: &'static str,
        ebpf_enabled: bool,
        fec_config: Option<FecConfig>,
        target_streams: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            started_at: Instant::now(),
            pid: std::process::id(),
            boot_id: rand::random::<u64>(),
            role,
            mode,
            ebpf_enabled,
            fec_config: fec_config.map(|c| (c.data_shards, c.parity_shards)),
            connect_mode: AtomicU8::new(ConnectMode::Forward as u8),
            target_streams: AtomicUsize::new(target_streams),
            healthy_streams: AtomicUsize::new(0),
            forward_healthy_streams: AtomicUsize::new(0),
            reverse_healthy_streams: AtomicUsize::new(0),
            draining_streams: AtomicUsize::new(0),
            active_sessions: AtomicUsize::new(0),
            pool_rtt_us: AtomicU64::new(0),
            last_rtt_sample_ms: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            tx_packets: AtomicU64::new(0),
            fec_recovered: AtomicU64::new(0),
            fec_lost_groups: AtomicU64::new(0),
            keepalive_resets: AtomicU64::new(0),
            failovers_total: AtomicU64::new(0),
            failbacks_total: AtomicU64::new(0),
            rotations_total: AtomicU64::new(0),
            provisional_streams: AtomicUsize::new(0),
            unreplied_sessions: AtomicUsize::new(0),
            sessions_evicted_unreplied: AtomicU64::new(0),
            sessions_evicted_replied: AtomicU64::new(0),
            sessions_rejected: AtomicU64::new(0),
            tx_transport: AtomicU8::new(TransportKind::Faketcp.as_u8()),
            rx_transport: AtomicU8::new(TransportKind::Faketcp.as_u8()),
            active_tx_transport: AtomicU8::new(u8::MAX),
            active_rx_transport: AtomicU8::new(u8::MAX),
            fallback_tx_transports: OnceLock::new(),
            fallback_rx_transports: OnceLock::new(),
            cipher_mode: AtomicU8::new(CipherMode::ChaCha20Poly1305.as_u8()),
            transport_failovers_total: AtomicU64::new(0),
            transport_failbacks_total: AtomicU64::new(0),
            rekeys_completed: AtomicU64::new(0),
            downlink_queue_drops_full: AtomicU64::new(0),
            downlink_queue_drops_closed: AtomicU64::new(0),
            raw_rx_queue_drops_full: AtomicU64::new(0),
            raw_rx_queue_drops_closed: AtomicU64::new(0),
            fec_parity_queue_drops: AtomicU64::new(0),
            raw_tx_send_errors: AtomicU64::new(0),
            raw_tx_enobufs: AtomicU64::new(0),
            raw_tx_would_block: AtomicU64::new(0),
            raw_tx_oversized_drops: AtomicU64::new(0),
            raw_tx_send_max_us: AtomicU64::new(0),
            backend_send_errors: AtomicU64::new(0),
            backend_refused_reads: AtomicU64::new(0),
            backend_reader_restarts: AtomicU64::new(0),
            backend_sessions_denied: AtomicU64::new(0),
            l3_invalid_drops: AtomicU64::new(0),
            l3_fragment_drops: AtomicU64::new(0),
            l3_oversized_drops: AtomicU64::new(0),
            l3_policy_drops: AtomicU64::new(0),
            l3_policy_version: AtomicU64::new(0),
            l3_policy_hwm_version: AtomicU64::new(0),
            l3_policy_state_errors: AtomicU64::new(0),
            l3_policy_state_ok: AtomicBool::new(true),
            l3_tun_write_drops: AtomicU64::new(0),
            wire_data_tx_packets: AtomicU64::new(0),
            wire_data_tx_bytes: AtomicU64::new(0),
            wire_data_rx_packets: AtomicU64::new(0),
            wire_data_rx_bytes: AtomicU64::new(0),
            wire_control_tx_packets: AtomicU64::new(0),
            wire_control_tx_bytes: AtomicU64::new(0),
            wire_control_rx_packets: AtomicU64::new(0),
            wire_control_rx_bytes: AtomicU64::new(0),
            wire_fec_tx_packets: AtomicU64::new(0),
            wire_fec_tx_bytes: AtomicU64::new(0),
            dp_queue_enqueued: AtomicU64::new(0),
            dp_queue_dequeued: AtomicU64::new(0),
            dp_queue_policy_rechecked: AtomicU64::new(0),
            dp_queue_cancelled: AtomicU64::new(0),
            dp_queue_dispatched: AtomicU64::new(0),
            dp_queue_drop_capacity: AtomicU64::new(0),
            dp_queue_drop_aqm: AtomicU64::new(0),
            dp_queue_drop_age: AtomicU64::new(0),
            dp_queue_drop_policy: AtomicU64::new(0),
            egress_verified_packets: AtomicU64::new(0),
            egress_rejected_packets: AtomicU64::new(0),
            rust_pacer_packets: AtomicU64::new(0),
            rust_pacer_bytes: AtomicU64::new(0),
            rust_pacer_delayed: AtomicU64::new(0),
            l3_tx_ipv4_udp_packets: AtomicU64::new(0),
            l3_tx_ipv4_icmp_packets: AtomicU64::new(0),
            l3_tx_ipv4_other_packets: AtomicU64::new(0),
            tx_hist_enabled: AtomicBool::new(
                std::env::var("WYTUNNEL_TX_HIST").as_deref() == Ok("1"),
            ),
            tx_prep_hist: UsHist::new(),
            tx_send_hist: UsHist::new(),
            rx_proc_hist: UsHist::new(),
            peer_inbound_grant: AtomicU64::new(0),
            local_outbound_grant: AtomicU64::new(0),
            adaptive_ingress_pps: AtomicU64::new(0),
            budget_observer: OnceLock::new(),
            diag_logger: OnceLock::new(),
            stack: OnceLock::new(),
        })
    }

    /// Includes what `stack` drops in the status.
    pub fn set_stack_stats(&self, stack: Arc<StackStats>) {
        let _ = self.stack.set(stack);
    }

    /// Streams on a pool server whose pool is not known yet.
    pub fn set_provisional_streams(&self, count: usize) {
        self.provisional_streams.store(count, Ordering::Relaxed);
    }

    /// Pool sessions without a reply yet, and all those closed or refused for lack of room.
    pub fn set_session_pressure(
        &self,
        unreplied: usize,
        evicted_unreplied: u64,
        evicted_replied: u64,
        rejected: u64,
    ) {
        self.unreplied_sessions.store(unreplied, Ordering::Relaxed);
        self.sessions_evicted_unreplied
            .store(evicted_unreplied, Ordering::Relaxed);
        self.sessions_evicted_replied
            .store(evicted_replied, Ordering::Relaxed);
        self.sessions_rejected.store(rejected, Ordering::Relaxed);
    }

    pub fn set_active_sessions(&self, count: usize) {
        self.active_sessions.store(count, Ordering::Relaxed);
    }

    pub fn inc_active_sessions(&self) {
        self.active_sessions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_active_sessions(&self) {
        self.active_sessions.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn set_connect_mode(&self, mode: ConnectMode) {
        self.connect_mode.store(mode as u8, Ordering::Relaxed);
    }

    pub fn set_stream_counts(&self, healthy: usize, draining: usize) {
        self.healthy_streams.store(healthy, Ordering::Relaxed);
        self.draining_streams.store(draining, Ordering::Relaxed);
    }

    pub fn set_stream_directions(&self, forward_healthy: usize, reverse_healthy: usize) {
        self.forward_healthy_streams
            .store(forward_healthy, Ordering::Relaxed);
        self.reverse_healthy_streams
            .store(reverse_healthy, Ordering::Relaxed);
    }

    pub fn inc_failbacks(&self) {
        self.failbacks_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_rtt_us(&self, sample_us: u64) {
        if sample_us == 0 {
            return;
        }
        let prev = self.pool_rtt_us.load(Ordering::Relaxed);
        let next = if prev == 0 {
            sample_us
        } else {
            // 25% EWMA smoothing
            (prev * 3 + sample_us) / 4
        };
        self.pool_rtt_us.store(next, Ordering::Relaxed);
        let elapsed_ms = self.started_at.elapsed().as_millis() as u64;
        self.last_rtt_sample_ms
            .store(elapsed_ms.saturating_add(1), Ordering::Relaxed);
    }

    /// Returns the current exponentially smoothed RTT in milliseconds (`0` if not yet measured).
    pub fn pool_rtt_ms(&self) -> u32 {
        let rtt_us = self.pool_rtt_us.load(Ordering::Relaxed);
        if rtt_us == 0 {
            0
        } else {
            (rtt_us / 1000).clamp(1, u64::from(u32::MAX)) as u32
        }
    }

    pub fn add_rx_packets(&self, n: u64) {
        self.rx_packets.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_tx_packets(&self, n: u64) {
        self.tx_packets.fetch_add(n, Ordering::Relaxed);
    }

    pub fn rx_packets_total(&self) -> u64 {
        self.rx_packets.load(Ordering::Relaxed)
    }

    pub fn raw_rx_queue_drops_full_total(&self) -> u64 {
        self.raw_rx_queue_drops_full.load(Ordering::Relaxed)
    }

    pub fn set_adaptive_ingress_pps(&self, pps: u32) {
        self.adaptive_ingress_pps
            .store(u64::from(pps), Ordering::Relaxed);
    }

    pub fn adaptive_ingress_pps(&self) -> u32 {
        self.adaptive_ingress_pps.load(Ordering::Relaxed) as u32
    }

    pub fn add_fec_recovered(&self, n: u64) {
        self.fec_recovered.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_fec_lost_groups(&self, n: u64) {
        self.fec_lost_groups.fetch_add(n, Ordering::Relaxed);
    }

    pub fn inc_keepalive_resets(&self) {
        self.keepalive_resets.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_failovers(&self) {
        self.failovers_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_target_streams(&self, target: usize) {
        self.target_streams.store(target, Ordering::Relaxed);
    }

    pub fn set_wire_transports(
        &self,
        tx: TransportKind,
        rx: TransportKind,
        fallback_tx: &[TransportKind],
        fallback_rx: &[TransportKind],
        cipher: CipherMode,
    ) {
        self.tx_transport.store(tx.as_u8(), Ordering::Relaxed);
        self.rx_transport.store(rx.as_u8(), Ordering::Relaxed);
        let _ = self.fallback_tx_transports.set(fallback_tx.to_vec());
        let _ = self.fallback_rx_transports.set(fallback_rx.to_vec());
        self.cipher_mode.store(cipher as u8, Ordering::Relaxed);
    }

    pub fn set_active_wire_transports(
        &self,
        active_tx: Option<TransportKind>,
        active_rx: Option<TransportKind>,
    ) {
        self.active_tx_transport.store(
            active_tx.map_or(u8::MAX, TransportKind::as_u8),
            Ordering::Relaxed,
        );
        self.active_rx_transport.store(
            active_rx.map_or(u8::MAX, TransportKind::as_u8),
            Ordering::Relaxed,
        );
    }

    pub fn inc_transport_failovers(&self) {
        self.transport_failovers_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_transport_failbacks(&self) {
        self.transport_failbacks_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_rekeys_completed(&self) {
        self.rekeys_completed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn rekeys_completed(&self) -> u64 {
        self.rekeys_completed.load(Ordering::Relaxed)
    }

    pub fn inc_rotations(&self) {
        self.rotations_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_downlink_queue_drops_full(&self) {
        self.downlink_queue_drops_full
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_downlink_queue_drops_closed(&self) {
        self.downlink_queue_drops_closed
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_raw_rx_queue_drops_full(&self) {
        self.raw_rx_queue_drops_full.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_raw_rx_queue_drops_closed(&self) {
        self.raw_rx_queue_drops_closed
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_fec_parity_queue_drops(&self) {
        self.fec_parity_queue_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_raw_tx_send_errors(&self) {
        self.raw_tx_send_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_raw_tx_enobufs(&self) {
        self.raw_tx_enobufs.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_raw_tx_would_block(&self) {
        self.raw_tx_would_block.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_raw_tx_oversized_drops(&self) {
        self.raw_tx_oversized_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_raw_tx_send_us(&self, us: u64) {
        self.raw_tx_send_max_us.fetch_max(us, Ordering::Relaxed);
    }

    #[inline]
    pub fn tx_hist_enabled(&self) -> bool {
        self.tx_hist_enabled.load(Ordering::Relaxed)
    }

    pub fn set_tx_hist_enabled(&self, enabled: bool) {
        self.tx_hist_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn record_tx_prep_us(&self, us: u64) {
        self.tx_prep_hist.record(us);
    }

    pub fn record_tx_send_us(&self, us: u64) {
        self.tx_send_hist.record(us);
    }

    pub fn record_rx_proc_us(&self, us: u64) {
        self.rx_proc_hist.record(us);
    }

    /// Stores the latest 4-byte inbound budget grant received from the remote peer via `TransportPong`.
    pub fn set_peer_inbound_grant(&self, raw: [u8; 4]) {
        let encoded = GRANT_VALID_BIT | u64::from(u32::from_be_bytes(raw));
        self.peer_inbound_grant.store(encoded, Ordering::Release);
    }

    /// Returns the latest 4-byte inbound budget grant received from the remote peer, if any.
    pub fn peer_inbound_grant(&self) -> Option<[u8; 4]> {
        let val = self.peer_inbound_grant.load(Ordering::Acquire);
        if (val & GRANT_VALID_BIT) == 0 {
            None
        } else {
            Some((val as u32).to_be_bytes())
        }
    }

    /// Sets (or clears with `None`) the 4-byte local outbound grant piggybacked onto `TransportPong`.
    pub fn set_local_outbound_grant(&self, raw: Option<[u8; 4]>) {
        let encoded = match raw {
            Some(bytes) => GRANT_VALID_BIT | u64::from(u32::from_be_bytes(bytes)),
            None => 0,
        };
        self.local_outbound_grant.store(encoded, Ordering::Release);
    }

    /// Returns the 4-byte local outbound grant to piggyback onto `TransportPong`, if configured.
    pub fn local_outbound_grant(&self) -> Option<[u8; 4]> {
        let val = self.local_outbound_grant.load(Ordering::Acquire);
        if (val & GRANT_VALID_BIT) == 0 {
            None
        } else {
            Some((val as u32).to_be_bytes())
        }
    }

    pub fn inc_backend_send_errors(&self) {
        self.backend_send_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_backend_refused_reads(&self) {
        self.backend_refused_reads.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_backend_reader_restarts(&self) {
        self.backend_reader_restarts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_backend_sessions_denied(&self) {
        self.backend_sessions_denied.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_l3_invalid_drops(&self) {
        self.l3_invalid_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_l3_fragment_drops(&self) {
        self.l3_fragment_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_l3_oversized_drops(&self) {
        self.l3_oversized_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_l3_policy_drops(&self) {
        self.l3_policy_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_l3_policy_version(&self, version: u64) {
        self.l3_policy_version.store(version, Ordering::Relaxed);
    }

    pub fn set_l3_policy_hwm_version(&self, version: u64) {
        self.l3_policy_hwm_version.store(version, Ordering::Relaxed);
    }

    pub fn inc_l3_policy_state_errors(&self) {
        self.l3_policy_state_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_l3_policy_state_ok(&self, ok: bool) {
        self.l3_policy_state_ok.store(ok, Ordering::Relaxed);
    }

    pub fn inc_l3_tun_write_drops(&self) {
        self.l3_tun_write_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_wire_data_tx(&self, bytes: usize) {
        self.wire_data_tx_packets.fetch_add(1, Ordering::Relaxed);
        self.wire_data_tx_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_wire_data_rx(&self, bytes: usize) {
        self.wire_data_rx_packets.fetch_add(1, Ordering::Relaxed);
        self.wire_data_rx_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_wire_control_tx(&self, bytes: usize) {
        self.wire_control_tx_packets.fetch_add(1, Ordering::Relaxed);
        self.wire_control_tx_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_wire_control_rx(&self, bytes: usize) {
        self.wire_control_rx_packets.fetch_add(1, Ordering::Relaxed);
        self.wire_control_rx_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_wire_fec_tx(&self, bytes: usize) {
        self.wire_fec_tx_packets.fetch_add(1, Ordering::Relaxed);
        self.wire_fec_tx_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn inc_dp_queue_enqueued(&self) {
        self.dp_queue_enqueued.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dp_queue_dequeued(&self) {
        self.dp_queue_dequeued.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dp_queue_policy_rechecked(&self) {
        self.dp_queue_policy_rechecked
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dp_queue_cancelled(&self) {
        self.dp_queue_cancelled.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dp_queue_dispatched(&self) {
        self.dp_queue_dispatched.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dp_queue_drop_capacity(&self) {
        self.dp_queue_drop_capacity.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dp_queue_drop_aqm(&self) {
        self.dp_queue_drop_aqm.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dp_queue_drop_age(&self) {
        self.dp_queue_drop_age.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dp_queue_drop_policy(&self) {
        self.dp_queue_drop_policy.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_egress_verified(&self) {
        self.egress_verified_packets.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_egress_rejected(&self) {
        self.egress_rejected_packets.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_rust_pacer_dispatch(&self, bytes: usize, was_delayed: bool) {
        self.rust_pacer_packets.fetch_add(1, Ordering::Relaxed);
        self.rust_pacer_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
        if was_delayed {
            self.rust_pacer_delayed.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_l3_tx_ipv4_proto(&self, proto: u8) {
        match proto {
            17 => {
                self.l3_tx_ipv4_udp_packets.fetch_add(1, Ordering::Relaxed);
            }
            1 => {
                self.l3_tx_ipv4_icmp_packets.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.l3_tx_ipv4_other_packets
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn wire_data_tx_bytes_total(&self) -> u64 {
        self.wire_data_tx_bytes.load(Ordering::Relaxed)
    }

    pub fn set_diag_logger(&self, logger: Arc<DiagEventLogger>) {
        let _ = self.diag_logger.set(logger);
    }

    pub fn log_diag_stage(&self, ipv4_pkt: &[u8], stage: &str, wire_bytes: usize) {
        if let Some(logger) = self.diag_logger.get() {
            logger.record_if_tagged(ipv4_pkt, stage, wire_bytes);
        }
    }

    pub fn flush_diag(&self) {
        if let Some(logger) = self.diag_logger.get() {
            logger.flush();
        }
    }

    pub fn set_budget_observer(&self, observer: Arc<BudgetObserver>) {
        let _ = self.budget_observer.set(observer);
    }

    pub fn observe_budget_outbound(&self, payload_bytes: usize) {
        if let Some(obs) = self.budget_observer.get() {
            obs.observe_outbound(payload_bytes);
        }
    }

    pub fn l3_drop_counters(&self) -> (u64, u64, u64, u64, u64) {
        (
            self.l3_invalid_drops.load(Ordering::Relaxed),
            self.l3_fragment_drops.load(Ordering::Relaxed),
            self.l3_oversized_drops.load(Ordering::Relaxed),
            self.l3_policy_drops.load(Ordering::Relaxed),
            self.l3_tun_write_drops.load(Ordering::Relaxed),
        )
    }

    pub fn raw_health_counters(&self) -> (u64, u64, u64, u64, u64, u64, u64, u64, u64, u64) {
        (
            self.backend_sessions_denied.load(Ordering::Relaxed),
            self.backend_refused_reads.load(Ordering::Relaxed),
            self.backend_reader_restarts.load(Ordering::Relaxed),
            self.backend_send_errors.load(Ordering::Relaxed),
            self.downlink_queue_drops_full.load(Ordering::Relaxed),
            self.downlink_queue_drops_closed.load(Ordering::Relaxed),
            self.raw_tx_send_errors.load(Ordering::Relaxed),
            self.raw_tx_enobufs.load(Ordering::Relaxed),
            self.raw_tx_would_block.load(Ordering::Relaxed),
            self.raw_tx_oversized_drops.load(Ordering::Relaxed),
        )
    }

    /// Serializes current telemetry into a compact JSON string.
    pub fn to_json(&self) -> String {
        let uptime_sec = self.started_at.elapsed().as_secs();
        let ebpf_mode = if self.ebpf_enabled {
            "nic"
        } else {
            "userspace_fallback"
        };
        let fec_json = match self.fec_config {
            Some((k, m)) => format!("{{\"k\":{k},\"m\":{m}}}"),
            None => "null".to_string(),
        };
        let rtt_us = self.pool_rtt_us.load(Ordering::Relaxed);
        let rtt_json = if rtt_us == 0 {
            "null".to_string()
        } else {
            format!("{:.2}", rtt_us as f64 / 1000.0)
        };
        let last_rtt_ms = self.last_rtt_sample_ms.load(Ordering::Relaxed);
        let last_rtt_age_json = if last_rtt_ms == 0 {
            "null".to_string()
        } else {
            let now_ms = self.started_at.elapsed().as_millis() as u64;
            now_ms.saturating_sub(last_rtt_ms - 1).to_string()
        };
        let connect_mode = ConnectMode::from_u8(self.connect_mode.load(Ordering::Relaxed)).as_str();
        let target_streams = self.target_streams.load(Ordering::Relaxed);
        let healthy_streams = self.healthy_streams.load(Ordering::Relaxed);
        let forward_healthy_streams = self.forward_healthy_streams.load(Ordering::Relaxed);
        let reverse_healthy_streams = self.reverse_healthy_streams.load(Ordering::Relaxed);
        let active_direction = match (forward_healthy_streams, reverse_healthy_streams) {
            (0, 0) => "none",
            (_, 0) => "forward",
            (0, _) => "reverse",
            _ => "mixed",
        };
        let draining_streams = self.draining_streams.load(Ordering::Relaxed);
        let active_sessions = self.active_sessions.load(Ordering::Relaxed);
        let rx_packets = self.rx_packets.load(Ordering::Relaxed);
        let tx_packets = self.tx_packets.load(Ordering::Relaxed);
        let fec_recovered = self.fec_recovered.load(Ordering::Relaxed);
        let fec_lost_groups = self.fec_lost_groups.load(Ordering::Relaxed);
        let keepalive_resets = self.keepalive_resets.load(Ordering::Relaxed);
        let failovers_total = self.failovers_total.load(Ordering::Relaxed);
        let failbacks_total = self.failbacks_total.load(Ordering::Relaxed);
        let rotations_total = self.rotations_total.load(Ordering::Relaxed);
        let provisional_streams = self.provisional_streams.load(Ordering::Relaxed);
        let unreplied_sessions = self.unreplied_sessions.load(Ordering::Relaxed);
        let sessions_evicted_unreplied = self.sessions_evicted_unreplied.load(Ordering::Relaxed);
        let sessions_evicted_replied = self.sessions_evicted_replied.load(Ordering::Relaxed);
        let sessions_rejected = self.sessions_rejected.load(Ordering::Relaxed);
        let (rx_queue_drops, half_open_drops, rejected_syn) =
            self.stack.get().map_or((0, 0, 0), |s| {
                (
                    s.rx_queue_drops.load(Ordering::Relaxed),
                    s.half_open_drops.load(Ordering::Relaxed),
                    s.rejected_syn.load(Ordering::Relaxed),
                )
            });
        let tx_transport = TransportKind::from_u8(self.tx_transport.load(Ordering::Relaxed))
            .unwrap_or(TransportKind::Faketcp)
            .as_str();
        let rx_transport = TransportKind::from_u8(self.rx_transport.load(Ordering::Relaxed))
            .unwrap_or(TransportKind::Faketcp)
            .as_str();
        let active_tx_raw = self.active_tx_transport.load(Ordering::Relaxed);
        let active_tx_transport = if active_tx_raw == u8::MAX {
            if healthy_streams > 0 {
                tx_transport
            } else {
                "none"
            }
        } else {
            TransportKind::from_u8(active_tx_raw).map_or("none", TransportKind::as_str)
        };
        let active_rx_raw = self.active_rx_transport.load(Ordering::Relaxed);
        let active_rx_transport = if active_rx_raw == u8::MAX {
            if healthy_streams > 0 {
                rx_transport
            } else {
                "none"
            }
        } else {
            TransportKind::from_u8(active_rx_raw).map_or("none", TransportKind::as_str)
        };
        let fmt_list = |opt: Option<&Vec<TransportKind>>| -> String {
            match opt {
                Some(list) if !list.is_empty() => {
                    let joined = list
                        .iter()
                        .map(|t| format!("\"{}\"", t.as_str()))
                        .collect::<Vec<_>>()
                        .join(",");
                    format!("[{joined}]")
                }
                _ => "[]".to_string(),
            }
        };
        let fallback_tx_json = fmt_list(self.fallback_tx_transports.get());
        let fallback_rx_json = fmt_list(self.fallback_rx_transports.get());
        let cipher = CipherMode::from_u8(self.cipher_mode.load(Ordering::Relaxed)).as_str();
        let transport_failovers_total = self.transport_failovers_total.load(Ordering::Relaxed);
        let transport_failbacks_total = self.transport_failbacks_total.load(Ordering::Relaxed);
        let rekeys_completed = self.rekeys_completed.load(Ordering::Relaxed);
        let downlink_queue_drops_full = self.downlink_queue_drops_full.load(Ordering::Relaxed);
        let downlink_queue_drops_closed = self.downlink_queue_drops_closed.load(Ordering::Relaxed);
        let raw_rx_queue_drops_full = self.raw_rx_queue_drops_full.load(Ordering::Relaxed);
        let raw_rx_queue_drops_closed = self.raw_rx_queue_drops_closed.load(Ordering::Relaxed);
        let fec_parity_queue_drops = self.fec_parity_queue_drops.load(Ordering::Relaxed);
        let raw_tx_send_errors = self.raw_tx_send_errors.load(Ordering::Relaxed);
        let raw_tx_enobufs = self.raw_tx_enobufs.load(Ordering::Relaxed);
        let raw_tx_would_block = self.raw_tx_would_block.load(Ordering::Relaxed);
        let raw_tx_oversized_drops = self.raw_tx_oversized_drops.load(Ordering::Relaxed);
        let raw_tx_send_max_us = self.raw_tx_send_max_us.load(Ordering::Relaxed);
        let backend_send_errors = self.backend_send_errors.load(Ordering::Relaxed);
        let backend_refused_reads = self.backend_refused_reads.load(Ordering::Relaxed);
        let backend_reader_restarts = self.backend_reader_restarts.load(Ordering::Relaxed);
        let backend_sessions_denied = self.backend_sessions_denied.load(Ordering::Relaxed);
        let l3_invalid_drops = self.l3_invalid_drops.load(Ordering::Relaxed);
        let l3_fragment_drops = self.l3_fragment_drops.load(Ordering::Relaxed);
        let l3_oversized_drops = self.l3_oversized_drops.load(Ordering::Relaxed);
        let l3_policy_drops = self.l3_policy_drops.load(Ordering::Relaxed);
        let l3_policy_version = self.l3_policy_version.load(Ordering::Relaxed);
        let l3_policy_hwm_version = self.l3_policy_hwm_version.load(Ordering::Relaxed);
        let l3_policy_state_errors = self.l3_policy_state_errors.load(Ordering::Relaxed);
        let l3_policy_state_ok = self.l3_policy_state_ok.load(Ordering::Relaxed);
        let l3_tun_write_drops = self.l3_tun_write_drops.load(Ordering::Relaxed);
        let wire_data_tx_packets = self.wire_data_tx_packets.load(Ordering::Relaxed);
        let wire_data_tx_bytes = self.wire_data_tx_bytes.load(Ordering::Relaxed);
        let wire_data_rx_packets = self.wire_data_rx_packets.load(Ordering::Relaxed);
        let wire_data_rx_bytes = self.wire_data_rx_bytes.load(Ordering::Relaxed);
        let wire_control_tx_packets = self.wire_control_tx_packets.load(Ordering::Relaxed);
        let wire_control_tx_bytes = self.wire_control_tx_bytes.load(Ordering::Relaxed);
        let wire_control_rx_packets = self.wire_control_rx_packets.load(Ordering::Relaxed);
        let wire_control_rx_bytes = self.wire_control_rx_bytes.load(Ordering::Relaxed);
        let wire_fec_tx_packets = self.wire_fec_tx_packets.load(Ordering::Relaxed);
        let wire_fec_tx_bytes = self.wire_fec_tx_bytes.load(Ordering::Relaxed);
        let dp_queue_enqueued = self.dp_queue_enqueued.load(Ordering::Relaxed);
        let dp_queue_dequeued = self.dp_queue_dequeued.load(Ordering::Relaxed);
        let dp_queue_policy_rechecked = self.dp_queue_policy_rechecked.load(Ordering::Relaxed);
        let dp_queue_cancelled = self.dp_queue_cancelled.load(Ordering::Relaxed);
        let dp_queue_dispatched = self.dp_queue_dispatched.load(Ordering::Relaxed);
        let dp_queue_drop_capacity = self.dp_queue_drop_capacity.load(Ordering::Relaxed);
        let dp_queue_drop_aqm = self.dp_queue_drop_aqm.load(Ordering::Relaxed);
        let dp_queue_drop_age = self.dp_queue_drop_age.load(Ordering::Relaxed);
        let dp_queue_drop_policy = self.dp_queue_drop_policy.load(Ordering::Relaxed);
        let egress_verified_packets = self.egress_verified_packets.load(Ordering::Relaxed);
        let egress_rejected_packets = self.egress_rejected_packets.load(Ordering::Relaxed);
        let rust_pacer_packets = self.rust_pacer_packets.load(Ordering::Relaxed);
        let rust_pacer_bytes = self.rust_pacer_bytes.load(Ordering::Relaxed);
        let rust_pacer_delayed = self.rust_pacer_delayed.load(Ordering::Relaxed);
        let l3_tx_ipv4_udp_packets = self.l3_tx_ipv4_udp_packets.load(Ordering::Relaxed);
        let l3_tx_ipv4_icmp_packets = self.l3_tx_ipv4_icmp_packets.load(Ordering::Relaxed);
        let l3_tx_ipv4_other_packets = self.l3_tx_ipv4_other_packets.load(Ordering::Relaxed);
        let (
            diag_events_written,
            diag_events_dropped,
            diag_events_write_errors,
            diag_events_flush_errors,
        ) = self.diag_logger.get().map_or((0, 0, 0, 0), |l| l.counts());
        let pid = self.pid;
        let boot_id = format!("{:016x}", self.boot_id);
        let budget_observer_json = self
            .budget_observer
            .get()
            .map_or_else(|| "null".to_string(), |obs| obs.to_json());
        let tx_hist_json = if self.tx_hist_enabled()
            || self.tx_prep_hist.count() > 0
            || self.tx_send_hist.count() > 0
            || self.rx_proc_hist.count() > 0
        {
            format!(
                "{{\"txPrep\":{},\"txSend\":{},\"rxProc\":{}}}",
                self.tx_prep_hist.to_json(),
                self.tx_send_hist.to_json(),
                self.rx_proc_hist.to_json(),
            )
        } else {
            "null".to_string()
        };
        let fmt_grant = |opt: Option<[u8; 4]>| -> String {
            match opt {
                Some(b) => format!("\"{:02x}{:02x}{:02x}{:02x}\"", b[0], b[1], b[2], b[3]),
                None => "null".to_string(),
            }
        };
        let peer_inbound_grant_json = fmt_grant(self.peer_inbound_grant());
        let local_outbound_grant_json = fmt_grant(self.local_outbound_grant());
        let adaptive_ingress_pps = self.adaptive_ingress_pps();
        let version = env!("CARGO_PKG_VERSION");

        format!(
            concat!(
                "{{\"version\":\"{version}\",\"pid\":{pid},\"bootId\":\"{boot_id}\",\"role\":\"{role}\",\"mode\":\"{mode}\",",
                "\"connectMode\":\"{connect_mode}\",\"activeDirection\":\"{active_direction}\",",
                "\"txTransport\":\"{tx_transport}\",\"rxTransport\":\"{rx_transport}\",",
                "\"activeTxTransport\":\"{active_tx_transport}\",\"activeRxTransport\":\"{active_rx_transport}\",",
                "\"fallbackTxTransports\":{fallback_tx_json},\"fallbackRxTransports\":{fallback_rx_json},",
                "\"cipher\":\"{cipher}\",",
                "\"transportFailoversTotal\":{transport_failovers_total},",
                "\"transportFailbacksTotal\":{transport_failbacks_total},",
                "\"rekeysCompleted\":{rekeys_completed},",
                "\"uptimeSec\":{uptime_sec},\"activeSessions\":{active_sessions},",
                "\"ebpfMode\":\"{ebpf_mode}\",\"fecConfig\":{fec_json},",
                "\"healthyStreams\":{healthy_streams},",
                "\"forwardHealthyStreams\":{forward_healthy_streams},",
                "\"reverseHealthyStreams\":{reverse_healthy_streams},",
                "\"targetStreams\":{target_streams},",
                "\"drainingStreams\":{draining_streams},\"poolRttMs\":{rtt_json},",
                "\"lastRttSampleAgeMs\":{last_rtt_age_json},",
                "\"rxPackets\":{rx_packets},\"txPackets\":{tx_packets},",
                "\"fecRecovered\":{fec_recovered},\"fecLostGroups\":{fec_lost_groups},",
                "\"keepaliveResets\":{keepalive_resets},\"failoversTotal\":{failovers_total},",
                "\"failbacksTotal\":{failbacks_total},",
                "\"rotationsTotal\":{rotations_total},",
                "\"provisionalStreams\":{provisional_streams},",
                "\"unrepliedSessions\":{unreplied_sessions},",
                "\"sessionsEvictedUnreplied\":{sessions_evicted_unreplied},",
                "\"sessionsEvictedReplied\":{sessions_evicted_replied},",
                "\"sessionsRejected\":{sessions_rejected},",
                "\"rxQueueDrops\":{rx_queue_drops},\"halfOpenDrops\":{half_open_drops},",
                "\"rejectedSyn\":{rejected_syn},",
                "\"downlinkQueueDropsFull\":{downlink_queue_drops_full},",
                "\"downlinkQueueDropsClosed\":{downlink_queue_drops_closed},",
                "\"rawRxQueueDropsFull\":{raw_rx_queue_drops_full},",
                "\"rawRxQueueDropsClosed\":{raw_rx_queue_drops_closed},",
                "\"fecParityQueueDrops\":{fec_parity_queue_drops},",
                "\"rawTxSendErrors\":{raw_tx_send_errors},",
                "\"rawTxEnobufs\":{raw_tx_enobufs},",
                "\"rawTxWouldBlock\":{raw_tx_would_block},",
                "\"rawTxOversizedDrops\":{raw_tx_oversized_drops},",
                "\"rawTxSendMaxUs\":{raw_tx_send_max_us},",
                "\"backendSendErrors\":{backend_send_errors},",
                "\"backendRefusedReads\":{backend_refused_reads},",
                "\"backendReaderRestarts\":{backend_reader_restarts},",
                "\"backendSessionsDenied\":{backend_sessions_denied},",
                "\"l3InvalidDrops\":{l3_invalid_drops},",
                "\"l3FragmentDrops\":{l3_fragment_drops},",
                "\"l3OversizedDrops\":{l3_oversized_drops},",
                "\"l3PolicyDrops\":{l3_policy_drops},",
                "\"l3PolicyVersion\":{l3_policy_version},",
                "\"l3PolicyHwmVersion\":{l3_policy_hwm_version},",
                "\"l3PolicyStateErrors\":{l3_policy_state_errors},",
                "\"l3PolicyStateOk\":{l3_policy_state_ok},",
                "\"l3TunWriteDrops\":{l3_tun_write_drops},",
                "\"wireDataTxPackets\":{wire_data_tx_packets},\"wireDataTxBytes\":{wire_data_tx_bytes},",
                "\"wireDataRxPackets\":{wire_data_rx_packets},\"wireDataRxBytes\":{wire_data_rx_bytes},",
                "\"wireControlTxPackets\":{wire_control_tx_packets},\"wireControlTxBytes\":{wire_control_tx_bytes},",
                "\"wireControlRxPackets\":{wire_control_rx_packets},\"wireControlRxBytes\":{wire_control_rx_bytes},",
                "\"wireFecTxPackets\":{wire_fec_tx_packets},\"wireFecTxBytes\":{wire_fec_tx_bytes},",
                "\"dpQueueEnqueued\":{dp_queue_enqueued},\"dpQueueDequeued\":{dp_queue_dequeued},",
                "\"dpQueuePolicyRechecked\":{dp_queue_policy_rechecked},\"dpQueueCancelled\":{dp_queue_cancelled},",
                "\"dpQueueDispatched\":{dp_queue_dispatched},\"dpQueueDropCapacity\":{dp_queue_drop_capacity},\"dpQueueDropAqm\":{dp_queue_drop_aqm},",
                "\"dpQueueDropAge\":{dp_queue_drop_age},\"dpQueueDropPolicy\":{dp_queue_drop_policy},",
                "\"egressVerifiedPackets\":{egress_verified_packets},\"egressRejectedPackets\":{egress_rejected_packets},",
                "\"rustPacerPackets\":{rust_pacer_packets},\"rustPacerBytes\":{rust_pacer_bytes},\"rustPacerDelayed\":{rust_pacer_delayed},",
                "\"l3TxIpv4UdpPackets\":{l3_tx_ipv4_udp_packets},\"l3TxIpv4IcmpPackets\":{l3_tx_ipv4_icmp_packets},\"l3TxIpv4OtherPackets\":{l3_tx_ipv4_other_packets},",
                "\"diagEventsWritten\":{diag_events_written},\"diagEventsDropped\":{diag_events_dropped},\"diagEventsWriteErrors\":{diag_events_write_errors},\"diagEventsFlushErrors\":{diag_events_flush_errors},",
                "\"txHist\":{tx_hist_json},",
                "\"peerInboundGrant\":{peer_inbound_grant_json},\"localOutboundGrant\":{local_outbound_grant_json},\"adaptiveIngressPps\":{adaptive_ingress_pps},",
                "\"budgetObserver\":{budget_observer_json}}}"
            ),
            version = version,
            pid = pid,
            boot_id = boot_id,
            role = self.role,
            mode = self.mode,
            connect_mode = connect_mode,
            active_direction = active_direction,
            tx_transport = tx_transport,
            rx_transport = rx_transport,
            active_tx_transport = active_tx_transport,
            active_rx_transport = active_rx_transport,
            fallback_tx_json = fallback_tx_json,
            fallback_rx_json = fallback_rx_json,
            cipher = cipher,
            transport_failovers_total = transport_failovers_total,
            transport_failbacks_total = transport_failbacks_total,
            rekeys_completed = rekeys_completed,
            uptime_sec = uptime_sec,
            active_sessions = active_sessions,
            ebpf_mode = ebpf_mode,
            fec_json = fec_json,
            healthy_streams = healthy_streams,
            forward_healthy_streams = forward_healthy_streams,
            reverse_healthy_streams = reverse_healthy_streams,
            target_streams = target_streams,
            draining_streams = draining_streams,
            rtt_json = rtt_json,
            last_rtt_age_json = last_rtt_age_json,
            rx_packets = rx_packets,
            tx_packets = tx_packets,
            fec_recovered = fec_recovered,
            fec_lost_groups = fec_lost_groups,
            keepalive_resets = keepalive_resets,
            failovers_total = failovers_total,
            failbacks_total = failbacks_total,
            rotations_total = rotations_total,
            provisional_streams = provisional_streams,
            unreplied_sessions = unreplied_sessions,
            sessions_evicted_unreplied = sessions_evicted_unreplied,
            sessions_evicted_replied = sessions_evicted_replied,
            sessions_rejected = sessions_rejected,
            rx_queue_drops = rx_queue_drops,
            half_open_drops = half_open_drops,
            rejected_syn = rejected_syn,
            downlink_queue_drops_full = downlink_queue_drops_full,
            downlink_queue_drops_closed = downlink_queue_drops_closed,
            raw_rx_queue_drops_full = raw_rx_queue_drops_full,
            raw_rx_queue_drops_closed = raw_rx_queue_drops_closed,
            fec_parity_queue_drops = fec_parity_queue_drops,
            raw_tx_send_errors = raw_tx_send_errors,
            raw_tx_enobufs = raw_tx_enobufs,
            raw_tx_would_block = raw_tx_would_block,
            raw_tx_oversized_drops = raw_tx_oversized_drops,
            raw_tx_send_max_us = raw_tx_send_max_us,
            backend_send_errors = backend_send_errors,
            backend_refused_reads = backend_refused_reads,
            backend_reader_restarts = backend_reader_restarts,
            backend_sessions_denied = backend_sessions_denied,
            l3_invalid_drops = l3_invalid_drops,
            l3_fragment_drops = l3_fragment_drops,
            l3_oversized_drops = l3_oversized_drops,
            l3_policy_drops = l3_policy_drops,
            l3_policy_version = l3_policy_version,
            l3_policy_hwm_version = l3_policy_hwm_version,
            l3_policy_state_errors = l3_policy_state_errors,
            l3_policy_state_ok = l3_policy_state_ok,
            l3_tun_write_drops = l3_tun_write_drops,
            wire_data_tx_packets = wire_data_tx_packets,
            wire_data_tx_bytes = wire_data_tx_bytes,
            wire_data_rx_packets = wire_data_rx_packets,
            wire_data_rx_bytes = wire_data_rx_bytes,
            wire_control_tx_packets = wire_control_tx_packets,
            wire_control_tx_bytes = wire_control_tx_bytes,
            wire_control_rx_packets = wire_control_rx_packets,
            wire_control_rx_bytes = wire_control_rx_bytes,
            wire_fec_tx_packets = wire_fec_tx_packets,
            wire_fec_tx_bytes = wire_fec_tx_bytes,
            dp_queue_enqueued = dp_queue_enqueued,
            dp_queue_dequeued = dp_queue_dequeued,
            dp_queue_policy_rechecked = dp_queue_policy_rechecked,
            dp_queue_cancelled = dp_queue_cancelled,
            dp_queue_dispatched = dp_queue_dispatched,
            dp_queue_drop_capacity = dp_queue_drop_capacity,
            dp_queue_drop_aqm = dp_queue_drop_aqm,
            dp_queue_drop_age = dp_queue_drop_age,
            dp_queue_drop_policy = dp_queue_drop_policy,
            egress_verified_packets = egress_verified_packets,
            egress_rejected_packets = egress_rejected_packets,
            rust_pacer_packets = rust_pacer_packets,
            rust_pacer_bytes = rust_pacer_bytes,
            rust_pacer_delayed = rust_pacer_delayed,
            l3_tx_ipv4_udp_packets = l3_tx_ipv4_udp_packets,
            l3_tx_ipv4_icmp_packets = l3_tx_ipv4_icmp_packets,
            l3_tx_ipv4_other_packets = l3_tx_ipv4_other_packets,
            diag_events_written = diag_events_written,
            diag_events_dropped = diag_events_dropped,
            diag_events_write_errors = diag_events_write_errors,
            diag_events_flush_errors = diag_events_flush_errors,
            tx_hist_json = tx_hist_json,
            peer_inbound_grant_json = peer_inbound_grant_json,
            local_outbound_grant_json = local_outbound_grant_json,
            adaptive_ingress_pps = adaptive_ingress_pps,
            budget_observer_json = budget_observer_json,
        )
    }
}

/// Guard that cleans up a bound Unix domain socket on drop.
pub struct MetricsServerGuard {
    cancel: CancellationToken,
    unix_path: Option<PathBuf>,
}

impl Drop for MetricsServerGuard {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(ref path) = self.unix_path {
            let _ = fs::remove_file(path);
        }
    }
}

/// Starts the local metrics endpoint on either a Unix socket path (if it starts with `/` or `.`)
/// or a TCP socket address (e.g. `127.0.0.1:9104`).
pub async fn start_server(listen: &str, metrics: Arc<Metrics>) -> io::Result<MetricsServerGuard> {
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();
    let conn_semaphore = Arc::new(Semaphore::new(MAX_METRICS_CONCURRENT_CONNS));

    if listen.starts_with('/') || listen.starts_with('.') {
        let path = PathBuf::from(listen);
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.file_type().is_socket() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "refusing to unlink non-socket metrics path {}",
                            path.display()
                        ),
                    ));
                }
                fs::remove_file(&path)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let listener = UnixListener::bind(&path)?;
        if let Err(e) = fs::set_permissions(&path, fs::Permissions::from_mode(0o660)) {
            warn!("Unable to chmod metrics socket {}: {}", path.display(), e);
        }
        info!("Metrics server listening on unix:{}", path.display());
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        match res {
                            Ok((stream, _)) => {
                                let Ok(permit) = conn_semaphore.clone().try_acquire_owned() else {
                                    debug!("Metrics server busy, rejecting unix connection");
                                    continue;
                                };
                                let m = metrics.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = tokio::time::timeout(
                                        METRICS_CONN_TIMEOUT,
                                        handle_http_connection(stream, &m),
                                    )
                                    .await;
                                });
                            }
                            Err(e) => debug!("Metrics unix accept error: {e}"),
                        }
                    }
                    _ = task_cancel.cancelled() => break,
                }
            }
        });
        Ok(MetricsServerGuard {
            cancel,
            unix_path: Some(path),
        })
    } else {
        let addr: SocketAddr = listen.parse().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid --metrics-listen address '{listen}': {e}"),
            )
        })?;
        if !addr.ip().is_loopback() {
            warn!(
                "Metrics server binding to non-loopback address {addr}; metrics are unauthenticated"
            );
        }
        let listener = TcpListener::bind(addr).await?;
        info!("Metrics server listening on http://{addr}");
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        match res {
                            Ok((stream, _)) => {
                                let Ok(permit) = conn_semaphore.clone().try_acquire_owned() else {
                                    debug!("Metrics server busy, rejecting tcp connection");
                                    continue;
                                };
                                let m = metrics.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = tokio::time::timeout(
                                        METRICS_CONN_TIMEOUT,
                                        handle_http_connection(stream, &m),
                                    )
                                    .await;
                                });
                            }
                            Err(e) => debug!("Metrics tcp accept error: {e}"),
                        }
                    }
                    _ = task_cancel.cancelled() => break,
                }
            }
        });
        Ok(MetricsServerGuard {
            cancel,
            unix_path: None,
        })
    }
}

async fn handle_http_connection<S>(mut stream: S, metrics: &Metrics) -> io::Result<()>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut req_buf = [0u8; METRICS_MAX_REQ_BYTES];
    let mut req_len = 0usize;
    loop {
        if req_len >= req_buf.len() {
            break;
        }
        let n = stream.read(&mut req_buf[req_len..]).await?;
        if n == 0 {
            break;
        }
        req_len += n;
        if req_buf[..req_len].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    if req_len == 0 {
        return Ok(());
    }
    let is_head = req_buf[..req_len].starts_with(b"HEAD ");
    let body = metrics.to_json();
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    if !is_head {
        stream.write_all(body.as_bytes()).await?;
    }
    stream.shutdown().await?;
    Ok(())
}

/// Helper to remove stale socket path if needed before binding.
pub fn cleanup_socket_path(path: &Path) {
    let _ = fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixStream;

    #[test]
    fn json_snapshot_formats_cleanly() {
        let m = Metrics::new("client", "pool", false, None, 10);
        m.set_stream_counts(10, 0);
        m.set_active_sessions(4);
        m.record_rtt_us(50_400);
        m.add_rx_packets(100);
        m.add_tx_packets(120);
        m.inc_rotations();
        let json = m.to_json();
        assert!(json.contains("\"role\":\"client\""));
        assert!(json.contains("\"mode\":\"pool\""));
        assert!(json.contains("\"healthyStreams\":10"));
        assert!(json.contains("\"targetStreams\":10"));
        assert!(json.contains("\"activeSessions\":4"));
        assert!(json.contains("\"poolRttMs\":50.40"));
        assert!(json.contains("\"rotationsTotal\":1"));
        assert!(json.contains("\"fecConfig\":null"));
    }

    #[tokio::test]
    async fn unix_socket_serves_http_json() {
        let sock_path =
            std::env::temp_dir().join(format!("wytunnel-metrics-test-{}.sock", std::process::id()));
        let sock_str = sock_path.to_string_lossy().to_string();
        let m = Metrics::new("client", "pool", false, None, 8);
        m.set_stream_counts(8, 0);
        let _guard = start_server(&sock_str, m).await.expect("start metrics");

        let mut client = UnixStream::connect(&sock_path).await.expect("connect uds");
        client
            .write_all(b"GET /status HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains("\"healthyStreams\":8"));
    }

    #[test]
    fn render_json_includes_bidirectional_fields_and_active_direction() {
        let m = Metrics::new("client", "pool", false, None, 10);
        m.set_connect_mode(ConnectMode::Auto);
        let stack_stats = Arc::new(StackStats::default());
        stack_stats.rejected_syn.store(3, Ordering::Relaxed);
        m.set_stack_stats(stack_stats);

        m.set_stream_directions(0, 0);
        let j_none = m.to_json();
        assert!(j_none.contains("\"connectMode\":\"auto\""));
        assert!(j_none.contains("\"activeDirection\":\"none\""));
        assert!(j_none.contains("\"forwardHealthyStreams\":0"));
        assert!(j_none.contains("\"reverseHealthyStreams\":0"));
        assert!(j_none.contains("\"failbacksTotal\":0"));
        assert!(j_none.contains("\"rejectedSyn\":3"));

        m.set_stream_directions(6, 0);
        assert!(m.to_json().contains("\"activeDirection\":\"forward\""));

        m.set_stream_directions(0, 6);
        assert!(m.to_json().contains("\"activeDirection\":\"reverse\""));

        m.set_stream_directions(4, 2);
        m.inc_failbacks();
        let j_mixed = m.to_json();
        assert!(j_mixed.contains("\"activeDirection\":\"mixed\""));
        assert!(j_mixed.contains("\"forwardHealthyStreams\":4"));
        assert!(j_mixed.contains("\"reverseHealthyStreams\":2"));
        assert!(j_mixed.contains("\"failbacksTotal\":1"));
    }

    #[test]
    fn render_json_includes_wire_transport_and_fallback_fields() {
        use crate::transport::{CipherMode, TransportKind};
        let m = Metrics::new("client", "pool", false, None, 1);
        m.set_wire_transports(
            TransportKind::Faketcp,
            TransportKind::Faketcp,
            &[TransportKind::Esp, TransportKind::L2tpv3],
            &[TransportKind::L2tpv3],
            CipherMode::ChaCha20Poly1305,
        );
        m.set_active_wire_transports(Some(TransportKind::Esp), Some(TransportKind::L2tpv3));
        m.inc_transport_failovers();
        m.inc_transport_failbacks();
        let json = m.to_json();
        assert!(json.contains("\"txTransport\":\"faketcp\""));
        assert!(json.contains("\"rxTransport\":\"faketcp\""));
        assert!(json.contains("\"activeTxTransport\":\"esp\""));
        assert!(json.contains("\"activeRxTransport\":\"l2tpv3\""));
        assert!(json.contains("\"fallbackTxTransports\":[\"esp\",\"l2tpv3\"]"));
        assert!(json.contains("\"fallbackRxTransports\":[\"l2tpv3\"]"));
        assert!(json.contains("\"cipher\":\"chacha20poly1305\""));
        assert!(json.contains("\"transportFailoversTotal\":1"));
        assert!(json.contains("\"transportFailbacksTotal\":1"));
    }

    #[test]
    fn render_json_includes_raw_reliability_counters_and_rtt_age() {
        let m = Metrics::new("server", "raw", false, None, 1);
        assert!(m.to_json().contains("\"lastRttSampleAgeMs\":null"));
        m.record_rtt_us(42_500);
        m.inc_downlink_queue_drops_full();
        m.inc_downlink_queue_drops_closed();
        m.inc_raw_rx_queue_drops_full();
        m.inc_raw_rx_queue_drops_closed();
        m.inc_fec_parity_queue_drops();
        m.inc_raw_tx_send_errors();
        m.inc_raw_tx_enobufs();
        m.inc_raw_tx_would_block();
        m.inc_raw_tx_oversized_drops();
        m.record_raw_tx_send_us(123);
        m.record_raw_tx_send_us(45);
        m.inc_backend_send_errors();
        m.inc_backend_refused_reads();
        m.inc_backend_reader_restarts();
        m.inc_backend_sessions_denied();
        let json = m.to_json();
        assert!(!json.contains("\"lastRttSampleAgeMs\":null"));
        assert!(json.contains("\"downlinkQueueDropsFull\":1"));
        assert!(json.contains("\"downlinkQueueDropsClosed\":1"));
        assert!(json.contains("\"rawRxQueueDropsFull\":1"));
        assert!(json.contains("\"rawRxQueueDropsClosed\":1"));
        assert!(json.contains("\"fecParityQueueDrops\":1"));
        assert!(json.contains("\"rawTxSendErrors\":1"));
        assert!(json.contains("\"rawTxEnobufs\":1"));
        assert!(json.contains("\"rawTxWouldBlock\":1"));
        assert!(json.contains("\"rawTxOversizedDrops\":1"));
        assert!(json.contains("\"rawTxSendMaxUs\":123"));
        assert!(json.contains("\"backendSendErrors\":1"));
        assert!(json.contains("\"backendRefusedReads\":1"));
        assert!(json.contains("\"backendReaderRestarts\":1"));
        assert!(json.contains("\"backendSessionsDenied\":1"));
    }

    #[test]
    fn inbound_grant_atomic_slots_and_tx_hist_json() {
        let m = Metrics::new("server", "l3", false, None, 1);
        assert_eq!(m.peer_inbound_grant(), None);
        assert_eq!(m.local_outbound_grant(), None);
        let init_json = m.to_json();
        assert!(init_json.contains("\"peerInboundGrant\":null"));
        assert!(init_json.contains("\"localOutboundGrant\":null"));

        // Zero bytes [0, 0, 0, 0] must be distinguished from None via valid bit.
        m.set_peer_inbound_grant([0, 0, 0, 0]);
        assert_eq!(m.peer_inbound_grant(), Some([0, 0, 0, 0]));
        m.set_peer_inbound_grant([0x01, 0x2c, 0x00, 0x40]);
        assert_eq!(m.peer_inbound_grant(), Some([0x01, 0x2c, 0x00, 0x40]));

        m.set_local_outbound_grant(Some([0xde, 0xad, 0xbe, 0xef]));
        assert_eq!(m.local_outbound_grant(), Some([0xde, 0xad, 0xbe, 0xef]));

        m.set_tx_hist_enabled(true);
        m.record_tx_prep_us(0);
        m.record_tx_prep_us(12);
        m.record_tx_send_us(55);
        m.record_rx_proc_us(8);

        let json = m.to_json();
        assert!(json.contains("\"peerInboundGrant\":\"012c0040\""));
        assert!(json.contains("\"localOutboundGrant\":\"deadbeef\""));
        assert!(json.contains("\"txHist\":{\"txPrep\":{\"count\":2,\"sumUs\":12,\"maxUs\":12"));
        assert!(json.contains("\"txSend\":{\"count\":1,\"sumUs\":55,\"maxUs\":55"));
        assert!(json.contains("\"rxProc\":{\"count\":1,\"sumUs\":8,\"maxUs\":8"));

        m.set_local_outbound_grant(None);
        assert_eq!(m.local_outbound_grant(), None);
        assert!(m.to_json().contains("\"localOutboundGrant\":null"));
    }
}
