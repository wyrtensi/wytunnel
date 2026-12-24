//! Lab 40 measurement confidence, freshness, remote snapshot age bounding,
//! read-only per-user path preview, and opt-in synthetic probe stage logger.
//!
//! Design invariants:
//! - Freshness, reply result, p95 comparability, and personal policy validity are strictly separate.
//! - Age is computed on every read (`at(now_ms)`), even when no new events arrive.
//! - Local unsent errors (`missed_deadline`, `send_err`, `invalid`) yield `UNKNOWN`, not network loss.
//! - Stale/missing observations on a user's pinned path NEVER substitute a fast neighbor path.
//! - Policy TTL and probe freshness TTL are completely independent.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Outcome kind of a finalized synthetic probe attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeKind {
    Ok,
    Late,
    Timeout,
    MissedDeadline,
    SendErr,
    Invalid,
}

impl ProbeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Late => "late",
            Self::Timeout => "timeout",
            Self::MissedDeadline => "missed_deadline",
            Self::SendErr => "send_err",
            Self::Invalid => "invalid",
        }
    }
}

/// Freshness state of a path observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    Unknown,
    Fresh,
    Stale,
}

impl Freshness {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "UNKNOWN",
            Self::Fresh => "FRESH",
            Self::Stale => "STALE",
        }
    }
}

/// Network outcome of the latest finalized observation (independent of freshness).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeResult {
    Unknown,
    Replied,
    Late,
    NoReply,
}

impl ProbeResult {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "UNKNOWN",
            Self::Replied => "REPLIED",
            Self::Late => "LATE",
            Self::NoReply => "NO_REPLY",
        }
    }
}

/// Point-in-time view returned by [`PathMonitor::at`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ProbeView {
    pub freshness: Freshness,
    pub result: ProbeResult,
    pub reason: &'static str,
    pub age_upper_ms: Option<f64>,
}

/// Identity scope binding an observation strictly to `(run_id, boot_id, generation, tunnel)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PathScope {
    pub run_id: String,
    pub boot_id: String,
    pub generation: u64,
    pub tunnel: u16,
}

impl PathScope {
    pub fn new(
        run_id: impl Into<String>,
        boot_id: impl Into<String>,
        generation: u64,
        tunnel: u16,
    ) -> Self {
        Self {
            run_id: run_id.into(),
            boot_id: boot_id.into(),
            generation,
            tunnel,
        }
    }
}

/// Validation errors for monotonic timestamps and time budgets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfidenceError {
    InvalidTimeBudget,
    ImpossibleInterval,
    ClockRegression,
    DeadlineMismatch,
    PrematureTimeout,
    InvalidTimestamp,
    InvalidAgeBound,
    InvalidEchoEvent,
}

/// Single-path freshness monitor operating on one local monotonic clock (milliseconds).
#[derive(Clone, Debug)]
pub struct PathMonitor {
    scope: PathScope,
    ttl_ms: f64,
    deadline_ms: f64,
    seq: Option<u64>,
    start_ms: Option<f64>,
    final_ms: Option<f64>,
    kind: Option<ProbeKind>,
    last_good_tx_ms: Option<f64>,
}

impl PathMonitor {
    pub fn new(scope: PathScope, ttl_ms: f64, deadline_ms: f64) -> Result<Self, ConfidenceError> {
        if !(ttl_ms.is_finite()
            && deadline_ms.is_finite()
            && deadline_ms > 0.0
            && deadline_ms < ttl_ms)
        {
            return Err(ConfidenceError::InvalidTimeBudget);
        }
        Ok(Self {
            scope,
            ttl_ms,
            deadline_ms,
            seq: None,
            start_ms: None,
            final_ms: None,
            kind: None,
            last_good_tx_ms: None,
        })
    }

    pub fn last_good_tx_ms(&self) -> Option<f64> {
        self.last_good_tx_ms
    }

    /// Feeds one finalized attempt in event time.
    /// Returns `Ok(false)` when `scope` differs or `seq` is duplicate/older (old generations
    /// and duplicate/late replays can NEVER revive a path).
    pub fn record(
        &mut self,
        scope: &PathScope,
        seq: u64,
        kind: ProbeKind,
        start_ms: f64,
        final_ms: f64,
    ) -> Result<bool, ConfidenceError> {
        if scope != &self.scope {
            return Ok(false);
        }
        if let Some(prev_seq) = self.seq
            && seq <= prev_seq
        {
            return Ok(false);
        }
        if !(start_ms.is_finite()
            && final_ms.is_finite()
            && start_ms >= 0.0
            && start_ms <= final_ms)
        {
            return Err(ConfidenceError::ImpossibleInterval);
        }
        if let (Some(prev_start), Some(prev_final)) = (self.start_ms, self.final_ms)
            && (start_ms < prev_start || final_ms < prev_final)
        {
            return Err(ConfidenceError::ClockRegression);
        }
        let elapsed = final_ms - start_ms;
        match kind {
            ProbeKind::Ok if elapsed > self.deadline_ms => {
                return Err(ConfidenceError::DeadlineMismatch);
            }
            ProbeKind::Late if elapsed <= self.deadline_ms => {
                return Err(ConfidenceError::DeadlineMismatch);
            }
            ProbeKind::Timeout if elapsed < self.deadline_ms => {
                return Err(ConfidenceError::PrematureTimeout);
            }
            _ => {}
        }
        self.seq = Some(seq);
        self.kind = Some(kind);
        self.start_ms = Some(start_ms);
        self.final_ms = Some(final_ms);
        if kind == ProbeKind::Ok {
            self.last_good_tx_ms = Some(start_ms);
        }
        Ok(true)
    }

    /// Computes freshness and network result at local monotonic `now_ms`.
    /// Always recomputes age from `now_ms - start_ms`, even when no new events arrived.
    pub fn at(&self, now_ms: f64) -> Result<ProbeView, ConfidenceError> {
        if !now_ms.is_finite() || now_ms < 0.0 {
            return Err(ConfidenceError::ClockRegression);
        }
        if let Some(prev_final) = self.final_ms
            && now_ms < prev_final
        {
            return Err(ConfidenceError::ClockRegression);
        }
        let (Some(start), Some(kind)) = (self.start_ms, self.kind) else {
            return Ok(ProbeView {
                freshness: Freshness::Unknown,
                result: ProbeResult::Unknown,
                reason: "NO_SAMPLE",
                age_upper_ms: None,
            });
        };
        let age = now_ms - start;
        match kind {
            ProbeKind::MissedDeadline | ProbeKind::SendErr | ProbeKind::Invalid => Ok(ProbeView {
                freshness: Freshness::Unknown,
                result: ProbeResult::Unknown,
                reason: kind.as_str(),
                age_upper_ms: None,
            }),
            ProbeKind::Ok | ProbeKind::Late | ProbeKind::Timeout => {
                if age >= self.ttl_ms {
                    return Ok(ProbeView {
                        freshness: Freshness::Stale,
                        result: ProbeResult::Unknown,
                        reason: kind.as_str(),
                        age_upper_ms: Some(age),
                    });
                }
                let result = match kind {
                    ProbeKind::Ok => ProbeResult::Replied,
                    ProbeKind::Late => ProbeResult::Late,
                    ProbeKind::Timeout => ProbeResult::NoReply,
                    _ => unreachable!(),
                };
                Ok(ProbeView {
                    freshness: Freshness::Fresh,
                    result,
                    reason: kind.as_str(),
                    age_upper_ms: Some(age),
                })
            }
        }
    }
}

/// Conservative upper bound on observation age using one local monotonic clock.
/// `age_at_receipt_upper_ms = None` means cache without known bound -> returns `Ok(None)` (`UNKNOWN`).
pub fn bound_age_ms(
    now_ms: f64,
    received_ms: f64,
    age_at_receipt_upper_ms: Option<f64>,
) -> Result<Option<f64>, ConfidenceError> {
    if !(now_ms.is_finite()
        && received_ms.is_finite()
        && received_ms >= 0.0
        && received_ms <= now_ms)
    {
        return Err(ConfidenceError::InvalidTimestamp);
    }
    let Some(bound) = age_at_receipt_upper_ms else {
        return Ok(None);
    };
    if !bound.is_finite() || bound < 0.0 {
        return Err(ConfidenceError::InvalidAgeBound);
    }
    Ok(Some((now_ms - received_ms) + bound))
}

/// Conservative upper bound for a remote status snapshot fetched via request-response:
/// if the snapshot was created after `req_sent_ms` and carries `snapshot_age_at_creation_ms`,
/// the upper bound at receipt is `snapshot_age_at_creation_ms + (resp_recv_ms - req_sent_ms) + clock_err_ms`,
/// plus `(now_ms - resp_recv_ms)` elapsed since receipt. If `snapshot_age_at_creation_ms` is `None`
/// (e.g., an unbounded cache), returns `Ok(None)` so callers MUST render `UNKNOWN`.
pub fn remote_snapshot_age_upper_ms(
    req_sent_ms: f64,
    resp_recv_ms: f64,
    snapshot_age_at_creation_ms: Option<f64>,
    clock_err_ms: f64,
    now_ms: f64,
) -> Result<Option<f64>, ConfidenceError> {
    if !(req_sent_ms.is_finite()
        && resp_recv_ms.is_finite()
        && now_ms.is_finite()
        && clock_err_ms.is_finite()
        && req_sent_ms >= 0.0
        && req_sent_ms <= resp_recv_ms
        && resp_recv_ms <= now_ms
        && clock_err_ms >= 0.0)
    {
        return Err(ConfidenceError::InvalidTimestamp);
    }
    let Some(snap_age) = snapshot_age_at_creation_ms else {
        return Ok(None);
    };
    if !snap_age.is_finite() || snap_age < 0.0 {
        return Err(ConfidenceError::InvalidAgeBound);
    }
    let at_receipt = snap_age + (resp_recv_ms - req_sent_ms) + clock_err_ms;
    bound_age_ms(now_ms, resp_recv_ms, Some(at_receipt))
}

/// Exact intersection of positive evidence intervals `[rx, min(horizon, tx + ttl))` across `dirs` tunnels.
/// Returns `bins[k]` = milliseconds where exactly `k` tunnels had fresh positive evidence (`k = 0..=dirs`).
pub fn fresh_coverage_ms(
    events: &[(usize, f64, f64)],
    horizon_ms: f64,
    dirs: usize,
    ttl_ms: f64,
) -> Result<Vec<f64>, ConfidenceError> {
    if !(horizon_ms.is_finite() && ttl_ms.is_finite() && horizon_ms >= 0.0 && ttl_ms > 0.0) {
        return Err(ConfidenceError::InvalidTimeBudget);
    }
    let mut edges: Vec<(f64, usize, i32)> = Vec::with_capacity(events.len() * 2);
    for &(d, tx, rx) in events {
        if !(d < dirs && tx.is_finite() && rx.is_finite() && tx >= 0.0 && tx <= rx) {
            return Err(ConfidenceError::InvalidEchoEvent);
        }
        let stop = horizon_ms.min(tx + ttl_ms);
        if rx < stop {
            edges.push((rx, d, 1));
            edges.push((stop, d, -1));
        }
    }
    edges.sort_by(|a, b| {
        a.0.total_cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    let mut counts = vec![0i32; dirs];
    let mut bins = vec![0.0f64; dirs + 1];
    let mut prev = 0.0f64;
    for (t, d, delta) in edges {
        let active = counts.iter().filter(|&&c| c > 0).count();
        bins[active] += t - prev;
        counts[d] += delta;
        prev = t;
    }
    bins[0] += horizon_ms - prev;
    for b in &mut bins {
        *b = (*b * 1_000_000.0).round() / 1_000_000.0;
    }
    Ok(bins)
}

/// Combined read-only evidence for one logical path.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PathEvidence {
    pub view: ProbeView,
    pub complete: bool,
    pub worst_delta_ms: Option<f64>,
}

/// Read-only panel preview status for one user's selected/pinned path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreviewStatus {
    PolicyUnverifiedOrDenied,
    Unknown,
    Stale,
    Late,
    NoReply,
    Incomplete,
    UnresolvedP95,
    WithinTarget,
    OverTarget,
}

impl PreviewStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolicyUnverifiedOrDenied => "POLICY_UNVERIFIED_OR_DENIED",
            Self::Unknown => "UNKNOWN",
            Self::Stale => "STALE",
            Self::Late => "LATE",
            Self::NoReply => "NO_REPLY",
            Self::Incomplete => "INCOMPLETE",
            Self::UnresolvedP95 => "UNRESOLVED_P95",
            Self::WithinTarget => "WITHIN_TARGET",
            Self::OverTarget => "OVER_TARGET",
        }
    }
}

/// Evaluates read-only preview strictly for `selected`. Never substitutes another path from `evidence`.
pub fn preview_selected_path(
    selected: u16,
    allowed: &HashSet<u16>,
    policy_verified: bool,
    evidence: &HashMap<u16, PathEvidence>,
    target_ms: f64,
) -> PreviewStatus {
    if !policy_verified || !allowed.contains(&selected) {
        return PreviewStatus::PolicyUnverifiedOrDenied;
    }
    let Some(ev) = evidence.get(&selected) else {
        return PreviewStatus::Unknown;
    };
    match ev.view.freshness {
        Freshness::Unknown => return PreviewStatus::Unknown,
        Freshness::Stale => return PreviewStatus::Stale,
        Freshness::Fresh => {}
    }
    match ev.view.result {
        ProbeResult::Late => return PreviewStatus::Late,
        ProbeResult::NoReply => return PreviewStatus::NoReply,
        ProbeResult::Unknown => return PreviewStatus::Incomplete,
        ProbeResult::Replied => {}
    }
    if !ev.complete {
        return PreviewStatus::Incomplete;
    }
    match ev.worst_delta_ms {
        Some(delta) if delta.is_finite() => {
            if delta <= target_ms {
                PreviewStatus::WithinTarget
            } else {
                PreviewStatus::OverTarget
            }
        }
        _ => PreviewStatus::UnresolvedP95,
    }
}

/// Synthetic Lab 40 probe header parsed ONLY when opt-in `--l3-diag-events` is enabled.
/// Layout inside IPv4 UDP payload:
/// `[0..4] = b"W40T"`, `[4..8] = run_hash (BE u32)`, `[8..10] = generation (BE u16)`,
/// `[10..12] = tunnel (BE u16)`, `[12..16] = seq (BE u32)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiagProbeTag {
    pub run_hash: u32,
    pub generation: u16,
    pub tunnel: u16,
    pub seq: u32,
    pub l3_bytes: usize,
    pub udp_payload_bytes: usize,
}

const DIAG_MAGIC: &[u8; 4] = b"W40T";
const DIAG_MAGIC_W41P: &[u8; 4] = b"W41P";
const MAX_DIAG_EVENTS: u64 = 250_000;

/// Extracts a synthetic Lab 40/41/42/46 probe tag from an IPv4 or IPv6 UDP packet. Returns `None`
/// for any normal user traffic or non-matching packet (never logs payload contents).
pub fn parse_diag_probe_tag(ip_pkt: &[u8]) -> Option<DiagProbeTag> {
    if ip_pkt.len() < 20 {
        return None;
    }
    let (hdr_len, udp_len) = match ip_pkt[0] >> 4 {
        4 => {
            let ihl = usize::from(ip_pkt[0] & 0x0f) * 4;
            if ihl < 20 || ip_pkt.len() < ihl + 8 + 16 || ip_pkt[9] != 17 {
                return None;
            }
            let ul = usize::from(u16::from_be_bytes([ip_pkt[ihl + 4], ip_pkt[ihl + 5]]));
            (ihl, ul)
        }
        6 => {
            if ip_pkt.len() < 40 + 8 + 16 || ip_pkt[6] != 17 {
                return None;
            }
            let plen = usize::from(u16::from_be_bytes([ip_pkt[4], ip_pkt[5]]));
            if 40 + plen > ip_pkt.len() {
                return None;
            }
            let ul = usize::from(u16::from_be_bytes([ip_pkt[44], ip_pkt[45]]));
            if ul > plen {
                return None;
            }
            (40, ul)
        }
        _ => return None,
    };
    if udp_len < 8 + 16 || hdr_len + udp_len > ip_pkt.len() {
        return None;
    }
    let payload = &ip_pkt[hdr_len + 8..hdr_len + udp_len];
    if &payload[..4] != DIAG_MAGIC && &payload[..4] != DIAG_MAGIC_W41P {
        return None;
    }
    let run_hash = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let generation = u16::from_be_bytes([payload[8], payload[9]]);
    let tunnel = u16::from_be_bytes([payload[10], payload[11]]);
    let seq = u32::from_be_bytes([payload[12], payload[13], payload[14], payload[15]]);
    Some(DiagProbeTag {
        run_hash,
        generation,
        tunnel,
        seq,
        l3_bytes: ip_pkt.len(),
        udp_payload_bytes: payload.len(),
    })
}

/// Returns local monotonic clock nanoseconds (`CLOCK_MONOTONIC`) for single-host timing traces.
pub fn monotonic_now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    } else {
        0
    }
}

/// Bounded opt-in CSV logger recording per-ID stages (`tun_read`, `pacer_in`, `pacer_out`,
/// `wire_tx`, `wire_rx`) for synthetic Lab 40/41 test probes with overflow and I/O error accounting.
pub struct DiagEventLogger {
    writer: Mutex<BufWriter<File>>,
    written: AtomicU64,
    dropped: AtomicU64,
    write_errors: AtomicU64,
    flush_errors: AtomicU64,
    max_events: u64,
}

impl DiagEventLogger {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        let mut writer = BufWriter::with_capacity(64 * 1024, file);
        writeln!(
            writer,
            "mono_ns,run_hash,generation,tunnel,seq,stage,l3_bytes,udp_payload_bytes,wire_bytes"
        )?;
        writer.flush()?;
        Ok(Self {
            writer: Mutex::new(writer),
            written: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            write_errors: AtomicU64::new(0),
            flush_errors: AtomicU64::new(0),
            max_events: MAX_DIAG_EVENTS,
        })
    }

    pub fn record_if_tagged(&self, ipv4_pkt: &[u8], stage: &str, wire_bytes: usize) {
        let Some(tag) = parse_diag_probe_tag(ipv4_pkt) else {
            return;
        };
        let prev = self.written.load(Ordering::Relaxed);
        if prev >= self.max_events {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mono_ns = monotonic_now_ns();
        let Ok(mut w) = self.writer.lock() else {
            self.write_errors.fetch_add(1, Ordering::Relaxed);
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if writeln!(
            w,
            "{},{:08x},{},{},{},{},{},{},{}",
            mono_ns,
            tag.run_hash,
            tag.generation,
            tag.tunnel,
            tag.seq,
            stage,
            tag.l3_bytes,
            tag.udp_payload_bytes,
            wire_bytes
        )
        .is_ok()
        {
            self.written.fetch_add(1, Ordering::Relaxed);
        } else {
            self.write_errors.fetch_add(1, Ordering::Relaxed);
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn flush(&self) {
        match self.writer.lock() {
            Ok(mut w) => {
                if w.flush().is_err() {
                    self.flush_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(_) => {
                self.flush_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn counts(&self) -> (u64, u64, u64, u64) {
        (
            self.written.load(Ordering::Relaxed),
            self.dropped.load(Ordering::Relaxed),
            self.write_errors.load(Ordering::Relaxed),
            self.flush_errors.load(Ordering::Relaxed),
        )
    }
}

/// Lab 41 dual-horizon read-only indicator (1:1 Rust port of `reference41.py`).
/// All durations are integer microseconds (`u64` / `i64`); remote clocks never enter this interface.
pub const INDICATOR_TTL_US: u64 = 3_000_000;
pub const INDICATOR_DEADLINE_US: u64 = 250_000;

/// Full identity binding for one logical path observation.
/// Changing any field creates a distinct empty indicator state.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IndicatorScope {
    pub run: String,
    pub observer_boot: String,
    pub peer_boot: String,
    pub generation: u64,
    pub path: u16,
    pub binding_revision: u64,
}

/// Finalized observation kind inside [`IndicatorSnapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndicatorKind {
    Replied,
    NoReply,
    Late,
    MissedDeadline,
    SendErr,
    Invalid,
}

impl IndicatorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Replied => "REPLIED",
            Self::NoReply => "NO_REPLY",
            Self::Late => "LATE",
            Self::MissedDeadline => "MISSED_DEADLINE",
            Self::SendErr => "SEND_ERR",
            Self::Invalid => "INVALID",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "REPLIED" => Some(Self::Replied),
            "NO_REPLY" => Some(Self::NoReply),
            "LATE" => Some(Self::Late),
            "MISSED_DEADLINE" => Some(Self::MissedDeadline),
            "SEND_ERR" => Some(Self::SendErr),
            "INVALID" => Some(Self::Invalid),
            _ => None,
        }
    }
}

/// Request-bound observation snapshot produced by a source and validated by a local adapter.
#[derive(Clone, Debug, PartialEq)]
pub struct IndicatorSnapshot {
    pub scope: IndicatorScope,
    pub pub_id: u64,
    pub seq: u64,
    pub kind: IndicatorKind,
    /// Upper bound on age since TX at snapshot creation (`None` = unknown/cached -> clears green).
    pub age_us: Option<u64>,
    /// Signed lower bound: next scheduled TX minus creation time (`None` -> immediate `AWAITING_UPDATE`).
    pub until_next_tx_us: Option<i64>,
    pub delta_ms: Option<f64>,
    pub paired_complete: bool,
    /// Lower bound of remaining quality-window validity at snapshot creation.
    pub quality_left_us: Option<u64>,
    /// Set exclusively by the local adapter after matching request nonce; never trusted from wire.
    pub bound_to_request: bool,
}

/// Decision state emitted by [`DualHorizonIndicator::read`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndicatorState {
    Unknown,
    PolicyUnverifiedOrDenied,
    Stale,
    NoReply,
    Late,
    AwaitingUpdate,
    Incomplete,
    WithinTarget,
    OverTarget,
}

impl IndicatorState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "UNKNOWN",
            Self::PolicyUnverifiedOrDenied => "POLICY_UNVERIFIED_OR_DENIED",
            Self::Stale => "STALE",
            Self::NoReply => "NO_REPLY",
            Self::Late => "LATE",
            Self::AwaitingUpdate => "AWAITING_UPDATE",
            Self::Incomplete => "INCOMPLETE",
            Self::WithinTarget => "WITHIN_TARGET",
            Self::OverTarget => "OVER_TARGET",
        }
    }
}

/// Stateful read-only indicator implementing both early `AWAITING_UPDATE` guard and `3s` `STALE` TTL.
#[derive(Clone, Debug)]
pub struct DualHorizonIndicator {
    scope: IndicatorScope,
    sample: Option<IndicatorSnapshot>,
    pub_id: Option<u64>,
    seq: Option<u64>,
    ttl_at_us: i128,
    guard_at_us: i128,
    quality_at_us: i128,
    last_time_us: u64,
    unusable: bool,
}

impl DualHorizonIndicator {
    pub fn new(scope: IndicatorScope) -> Self {
        Self {
            scope,
            sample: None,
            pub_id: None,
            seq: None,
            ttl_at_us: 0,
            guard_at_us: 0,
            quality_at_us: 0,
            last_time_us: 0,
            unusable: false,
        }
    }

    pub fn scope(&self) -> &IndicatorScope {
        &self.scope
    }

    fn check_clock(&mut self, t_us: u64) -> bool {
        if t_us < self.last_time_us {
            self.unusable = true;
            return false;
        }
        self.last_time_us = t_us;
        !self.unusable
    }

    /// Ingests one finalized, locally request-bound snapshot.
    /// Rejects scope mismatch, non-increasing `pub_id` or `seq`, unbound snapshots, or clock regression.
    pub fn observe(
        &mut self,
        s: IndicatorSnapshot,
        request_us: u64,
        receive_us: u64,
        error_us: u64,
    ) -> bool {
        if !self.check_clock(receive_us) {
            return false;
        }
        if s.scope != self.scope {
            return false;
        }
        if let Some(prev_pub) = self.pub_id
            && s.pub_id <= prev_pub
        {
            return false;
        }
        if let Some(prev_seq) = self.seq
            && s.seq <= prev_seq
        {
            return false;
        }
        if !s.bound_to_request || request_us > receive_us {
            return false;
        }
        self.pub_id = Some(s.pub_id);
        self.seq = Some(s.seq);
        self.sample = None;

        let Some(age_us) = s.age_us else {
            return true; // Unknown/cached age explicitly clears green.
        };
        match s.kind {
            IndicatorKind::Replied | IndicatorKind::NoReply | IndicatorKind::Late => {}
            _ => return true, // Local skip / invalid explicitly clears green.
        }
        if s.kind == IndicatorKind::NoReply && age_us < INDICATOR_DEADLINE_US {
            return true;
        }
        if s.kind == IndicatorKind::Late && age_us <= INDICATOR_DEADLINE_US {
            return true;
        }
        let req = i128::from(request_us);
        let err = i128::from(error_us);
        let ttl_at = req + i128::from(INDICATOR_TTL_US) - i128::from(age_us) - err;
        let guard_at = match s.until_next_tx_us {
            Some(until_next) => {
                let next_due =
                    req + i128::from(until_next) + i128::from(INDICATOR_DEADLINE_US) - err;
                ttl_at.min(next_due)
            }
            None => 0,
        };
        let quality_at = match s.quality_left_us {
            Some(q_left) => req + i128::from(q_left) - err,
            None => 0,
        };
        self.ttl_at_us = ttl_at;
        self.guard_at_us = guard_at;
        self.quality_at_us = quality_at;
        self.sample = Some(s);
        true
    }

    /// Evaluates current state at local monotonic `now_us` using BOTH early guard and 3s TTL.
    pub fn read(
        &mut self,
        now_us: u64,
        active_scope: &IndicatorScope,
        allowed: bool,
        policy_valid_until_us: u64,
    ) -> IndicatorState {
        self.read_with_mode(now_us, active_scope, allowed, policy_valid_until_us, true)
    }

    /// Evaluates current state with configurable `use_early_guard` (for shadow comparison of
    /// `ttl_only` vs `next_due_or_ttl`).
    pub fn read_with_mode(
        &mut self,
        now_us: u64,
        active_scope: &IndicatorScope,
        allowed: bool,
        policy_valid_until_us: u64,
        use_early_guard: bool,
    ) -> IndicatorState {
        if !self.check_clock(now_us) {
            return IndicatorState::Unknown;
        }
        if active_scope != &self.scope || !allowed || now_us >= policy_valid_until_us {
            return IndicatorState::PolicyUnverifiedOrDenied;
        }
        let Some(ref s) = self.sample else {
            return IndicatorState::Unknown;
        };
        let now = i128::from(now_us);
        if now >= self.ttl_at_us {
            return IndicatorState::Stale;
        }
        match s.kind {
            IndicatorKind::NoReply => return IndicatorState::NoReply,
            IndicatorKind::Late => return IndicatorState::Late,
            IndicatorKind::Replied => {}
            _ => return IndicatorState::Unknown,
        }
        if use_early_guard && now >= self.guard_at_us {
            return IndicatorState::AwaitingUpdate;
        }
        if !s.paired_complete || now >= self.quality_at_us {
            return IndicatorState::Incomplete;
        }
        match s.delta_ms {
            Some(d) if d.is_finite() => {
                if d <= 2.0 {
                    IndicatorState::WithinTarget
                } else {
                    IndicatorState::OverTarget
                }
            }
            _ => IndicatorState::Incomplete,
        }
    }
}

impl Drop for DiagEventLogger {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Trusted local scope for Lab 42 (`reference42.py` contract).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ref42Scope {
    pub run: String,
    pub observer: String,
    pub peer: String,
    pub generation: u64,
    pub binding: u64,
    pub path: u16,
}

/// Independent quality measurement with verifiable provenance (`evidence43.py::quality_ok`).
#[derive(Clone, Debug)]
pub struct Ref42Quality {
    pub scope: Ref42Scope,
    pub measurement_id: String,
    /// `true` = real paired idle/load measurement; `false` = synthetic control value (NEVER green!).
    pub is_measured: bool,
    pub rev: u64,
    pub started_us: u64,
    pub finished_us: u64,
    pub until_us: u64,
    pub complete: bool,
    pub delta_ms: Option<f64>,
}

/// Probe outcome kind for `Ref42Indicator`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ref42Kind {
    Ok,
    Timeout,
    Invalid,
}

/// Request-bound probe snapshot emitted by the observer.
#[derive(Clone, Debug)]
pub struct Ref42Snapshot {
    pub scope: Ref42Scope,
    pub req: u64,
    pub pub_id: u64,
    pub seq: u64,
    pub age_us: u64,
    pub until_next_us: Option<i64>,
    pub kind: Ref42Kind,
}

/// Indicator output states (`reference42.py` contract).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ref42State {
    Denied,
    Unknown,
    Stale,
    NoReply,
    AwaitingUpdate,
    Incomplete,
    WithinTarget,
    OverTarget,
}

impl Ref42State {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Denied => "DENIED",
            Self::Unknown => "UNKNOWN",
            Self::Stale => "STALE",
            Self::NoReply => "NO_REPLY",
            Self::AwaitingUpdate => "AWAITING_UPDATE",
            Self::Incomplete => "INCOMPLETE",
            Self::WithinTarget => "WITHIN_TARGET",
            Self::OverTarget => "OVER_TARGET",
        }
    }
}

/// Separated condition components for one path evaluation (`NEXT.md` Section D).
/// Technical availability (`avail_ok`), quality (`quality_ok`), and policy (`policy_ok`) are
/// tracked independently so `OVER_TARGET` never masks technical availability transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ref42Components {
    pub overall: Ref42State,
    pub policy_ok: bool,
    pub avail_ok: bool,
    pub quality_ok: bool,
}

/// Hard cap on simultaneously active (unexpired) tracked quality measurement IDs per path.
/// Active IDs are NEVER evicted while unexpired; exceeding this cap explicitly rejects new quality.
pub const MAX_ACTIVE_SEEN_Q_IDS: usize = 64;

/// Time-bounded indicator matching `reference42.py` in a single local monotonic clock domain.
#[derive(Clone, Debug)]
pub struct Ref42Indicator {
    epoch: i128,
    scope: Option<Ref42Scope>,
    last_us: i128,
    req_high: i128,
    policy_until: u64,
    bound_since: u64,
    pending: std::collections::HashMap<u64, (u64, i128)>,
    sample: Option<Ref42Snapshot>,
    q: Option<Ref42Quality>,
    /// Maps seen `measurement_id -> until_us` so replay is blocked throughout the record's full
    /// validity lifetime while expired entries (`until_us <= t`) are pruned to bound memory.
    seen_q_ids: std::collections::HashMap<String, u64>,
    max_seen_q_ids: usize,
    qrev: i128,
    pub_high: i128,
    seq_high: i128,
    ttl_us: i128,
    guard_us: i128,
}

impl Default for Ref42Indicator {
    fn default() -> Self {
        Self::new()
    }
}

impl Ref42Indicator {
    pub fn new() -> Self {
        Self {
            epoch: -1,
            scope: None,
            last_us: -1,
            req_high: -1,
            policy_until: 0,
            bound_since: 0,
            pending: std::collections::HashMap::new(),
            sample: None,
            q: None,
            seen_q_ids: std::collections::HashMap::new(),
            max_seen_q_ids: MAX_ACTIVE_SEEN_Q_IDS,
            qrev: -1,
            pub_high: -1,
            seq_high: -1,
            ttl_us: 0,
            guard_us: 0,
        }
    }

    fn clock(&mut self, t: u64) -> bool {
        let ti = i128::from(t);
        if ti < self.last_us {
            self.scope = None;
            self.pending.clear();
            return false;
        }
        self.last_us = ti;
        true
    }

    /// Only the trusted local binding source may advance the authority epoch.
    pub fn bind(&mut self, t: u64, epoch: u64, scope: Ref42Scope, policy_until: u64) -> bool {
        if !self.clock(t) || i128::from(epoch) <= self.epoch {
            return false;
        }
        self.scope = Some(scope);
        self.epoch = i128::from(epoch);
        self.policy_until = policy_until;
        self.bound_since = t;
        self.pending.clear();
        self.sample = None;
        self.q = None;
        self.seen_q_ids.clear();
        self.qrev = -1;
        self.pub_high = -1;
        self.seq_high = -1;
        self.ttl_us = 0;
        self.guard_us = 0;
        true
    }

    pub fn quality(&mut self, t: u64, q: Ref42Quality) -> bool {
        self.quality_checked(t, q).is_ok()
    }

    /// Validates quality provenance strictly (`evidence43.py::quality_ok` contract):
    /// - Same trusted `scope`, strictly increasing `rev`, non-empty unseen `measurement_id`
    ///   (re-delivery of an already-seen `measurement_id` is rejected and NEVER extends `until_us`).
    /// - `is_measured == true` required for admission (synthetic entries clear `self.q` -> `INCOMPLETE`).
    /// - `bound_since <= started_us < finished_us <= t < until_us`.
    pub fn quality_checked(&mut self, t: u64, q: Ref42Quality) -> Result<(), &'static str> {
        if !self.clock(t) {
            return Err("clock_rollback");
        }
        let Some(ref sc) = self.scope else {
            return Err("unbound");
        };
        if &q.scope != sc {
            return Err("scope_mismatch");
        }
        if i128::from(q.rev) <= self.qrev {
            return Err("stale_q_rev");
        }
        if !q.measurement_id.is_empty()
            && self
                .seen_q_ids
                .get(&q.measurement_id)
                .is_some_and(|&prev_until| t < prev_until)
        {
            return Err("duplicate_measurement_id");
        }
        // Prune expired IDs (`until_us <= t`) so memory stays bounded while every active record
        // remains protected against replay for its entire validity lifetime!
        self.seen_q_ids.retain(|_, &mut u| u > t);
        self.qrev = i128::from(q.rev);
        let valid = q.complete
            && q.is_measured
            && !q.measurement_id.is_empty()
            && self.bound_since <= q.started_us
            && q.started_us < q.finished_us
            && q.finished_us <= t
            && t < q.until_us
            && q.delta_ms.is_some_and(f64::is_finite);
        if valid {
            if self.seen_q_ids.len() >= self.max_seen_q_ids {
                // Hard memory cap: NEVER evict unexpired replay protection; reject new quality!
                self.q = None;
                return Err("seen_q_ids_capacity_exceeded");
            }
            self.seen_q_ids.insert(q.measurement_id.clone(), q.until_us);
            self.q = Some(q);
            Ok(())
        } else {
            self.q = None;
            Err(if !q.is_measured {
                "synthetic_quality_not_admitted"
            } else {
                "invalid_quality_provenance"
            })
        }
    }

    /// Number of currently tracked unexpired quality measurement IDs (bounded memory check).
    pub fn seen_quality_ids_len(&self) -> usize {
        self.seen_q_ids.len()
    }

    pub fn request(&mut self, t: u64, rid: u64) -> bool {
        if !self.clock(t)
            || self.scope.is_none()
            || i128::from(rid) <= self.req_high
            || t >= self.policy_until
        {
            return false;
        }
        self.req_high = i128::from(rid);
        self.pending.clear();
        self.pending.insert(rid, (t, self.epoch));
        true
    }

    pub fn apply(&mut self, t: u64, expected_req: u64, s: Ref42Snapshot, err_us: u64) -> bool {
        self.apply_checked(t, expected_req, s, err_us).is_ok()
    }

    pub fn apply_checked(
        &mut self,
        t: u64,
        expected_req: u64,
        s: Ref42Snapshot,
        err_us: u64,
    ) -> Result<(), &'static str> {
        if !self.clock(t) {
            return Err("clock_rollback");
        }
        if t >= self.policy_until {
            return Err("policy_expired");
        }
        let Some(ref sc) = self.scope else {
            return Err("unbound");
        };
        if s.req != expected_req {
            return Err("req_mismatch");
        }
        if &s.scope != sc {
            return Err("scope_mismatch");
        }
        let Some(&(start, ep)) = self.pending.get(&expected_req) else {
            return Err("not_pending");
        };
        if start > t {
            return Err("start_after_apply");
        }
        if ep != self.epoch {
            return Err("stale_epoch");
        }
        if i128::from(s.pub_id) <= self.pub_high {
            return Err("stale_pub");
        }
        if i128::from(s.seq) <= self.seq_high {
            return Err("stale_seq");
        }
        if s.kind == Ref42Kind::Timeout && s.age_us < INDICATOR_DEADLINE_US {
            return Err("timeout_too_early");
        }
        self.pending.remove(&expected_req);
        self.pub_high = i128::from(s.pub_id);
        self.seq_high = i128::from(s.seq);
        self.ttl_us = i128::from(start) + i128::from(INDICATOR_TTL_US)
            - i128::from(s.age_us)
            - i128::from(err_us);
        self.guard_us = match s.until_next_us {
            None => 0,
            Some(u) => self.ttl_us.min(
                i128::from(start) + i128::from(u) + i128::from(INDICATOR_DEADLINE_US)
                    - i128::from(err_us),
            ),
        };
        self.sample = Some(s);
        Ok(())
    }

    pub fn read(&mut self, t: u64) -> Ref42State {
        self.read_with_mode(t, true)
    }

    /// Evaluates overall state AND the three independent conditions (`policy_ok`, `avail_ok`,
    /// `quality_ok`) at monotonic timestamp `t`.
    pub fn read_components(&mut self, t: u64, use_early_guard: bool) -> Ref42Components {
        let overall = self.read_with_mode(t, use_early_guard);
        if self.scope.is_none() {
            return Ref42Components {
                overall,
                policy_ok: false,
                avail_ok: false,
                quality_ok: false,
            };
        }
        let now = i128::from(t);
        let policy_ok = t < self.policy_until;
        let avail_ok = self.sample.as_ref().is_some_and(|s| {
            s.kind == Ref42Kind::Ok
                && now < self.ttl_us
                && (!use_early_guard || now < self.guard_us)
        });
        let quality_ok = self.q.as_ref().is_some_and(|q| {
            t < q.until_us
                && q.complete
                && q.is_measured
                && q.delta_ms.is_some_and(|d| d.is_finite() && d <= 2.0)
        });
        Ref42Components {
            overall,
            policy_ok,
            avail_ok,
            quality_ok,
        }
    }

    pub fn read_with_mode(&mut self, t: u64, use_early_guard: bool) -> Ref42State {
        if !self.clock(t) || self.scope.is_none() || t >= self.policy_until {
            return Ref42State::Denied;
        }
        let Some(ref s) = self.sample else {
            return Ref42State::Unknown;
        };
        if s.kind == Ref42Kind::Invalid {
            return Ref42State::Unknown;
        }
        let now = i128::from(t);
        if now >= self.ttl_us {
            return Ref42State::Stale;
        }
        if s.kind == Ref42Kind::Timeout {
            return Ref42State::NoReply;
        }
        if use_early_guard && now >= self.guard_us {
            return Ref42State::AwaitingUpdate;
        }
        let Some(ref q) = self.q else {
            return Ref42State::Incomplete;
        };
        if t >= q.until_us {
            return Ref42State::Incomplete;
        }
        match q.delta_ms {
            Some(d) if d.is_finite() => {
                if d <= 2.0 {
                    Ref42State::WithinTarget
                } else {
                    Ref42State::OverTarget
                }
            }
            _ => Ref42State::Incomplete,
        }
    }

    pub const fn policy_until_us(&self) -> u64 {
        self.policy_until
    }

    pub const fn ttl_at_us(&self) -> i128 {
        self.ttl_us
    }

    pub const fn guard_at_us(&self) -> i128 {
        self.guard_us
    }

    pub fn quality_until_us(&self) -> u64 {
        self.q.as_ref().map_or(0, |q| q.until_us)
    }

    /// Validates whether `req_id` currently matches an active pending request for the active epoch
    /// before admitting an independent quality update from the same snapshot response.
    pub fn has_pending_request(&self, req_id: u64) -> bool {
        self.pending
            .get(&req_id)
            .is_some_and(|&(_, ep)| ep == self.epoch)
    }

    /// Returns the earliest strict future boundary (> `now_us`) across policy, TTL, guard, and quality.
    pub fn next_deadline_us(&self, now_us: u64) -> Option<u64> {
        let mut best: Option<u64> = None;
        let mut consider = |v: i128| {
            if v > i128::from(now_us)
                && let Ok(vu) = u64::try_from(v)
            {
                best = Some(best.map_or(vu, |b| b.min(vu)));
            }
        };
        consider(i128::from(self.policy_until));
        if self.sample.is_some() {
            consider(self.ttl_us);
            consider(self.guard_us);
        }
        if let Some(ref q) = self.q {
            consider(i128::from(q.until_us));
        }
        best
    }
}

/// Integrates stale displayed green over `[start, end)` using the union of truth and shown boundaries.
pub fn overlap_us(
    start: u64,
    end: u64,
    truth: &[(u64, bool)],
    shown: &[(u64, bool)],
) -> Result<u64, &'static str> {
    if end < start {
        return Err("interval");
    }
    let validate = |rows: &[(u64, bool)]| -> Result<(), &'static str> {
        if rows.is_empty() || rows[0].0 > start {
            return Err("incomplete or ambiguous evidence");
        }
        for w in rows.windows(2) {
            if w[0].0 >= w[1].0 {
                return Err("incomplete or ambiguous evidence");
            }
        }
        Ok(())
    };
    validate(truth)?;
    validate(shown)?;

    let mut bounds = Vec::with_capacity(2 + truth.len() + shown.len());
    bounds.push(start);
    bounds.push(end);
    for &(t, _) in truth.iter().chain(shown.iter()) {
        if t > start && t < end {
            bounds.push(t);
        }
    }
    bounds.sort_unstable();
    bounds.dedup();

    let val_at = |rows: &[(u64, bool)], t: u64| -> bool {
        let idx = rows.partition_point(|&(rt, _)| rt <= t);
        rows[idx - 1].1
    };

    let mut acc = 0u64;
    for w in bounds.windows(2) {
        let (a, b) = (w[0], w[1]);
        if val_at(shown, a) && !val_at(truth, a) {
            acc += b - a;
        }
    }
    Ok(acc)
}

/// Counts path substitutions across `(decision_id, expected_path, observed_path)`.
/// Returns `None` if evidence is missing, incomplete, or has duplicate/mismatched IDs.
pub fn substitutions(
    rows: &[(u64, Option<u16>, Option<u16>)],
    expected_ids: &[u64],
) -> Option<usize> {
    if rows.is_empty() {
        return None;
    }
    let mut seen = std::collections::HashSet::with_capacity(rows.len());
    let mut subs = 0usize;
    for &(id, exp, obs) in rows {
        if !seen.insert(id) {
            return None;
        }
        let (Some(p), Some(q)) = (exp, obs) else {
            return None;
        };
        if p != q {
            subs += 1;
        }
    }
    let exp_set: std::collections::HashSet<u64> = expected_ids.iter().copied().collect();
    if seen != exp_set {
        return None;
    }
    Some(subs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(run: &str, boot: &str, generation: u64, tun: u16) -> PathScope {
        PathScope::new(run, boot, generation, tun)
    }

    #[test]
    fn verify_py_boundary_and_stale_without_new_events() {
        let k = scope("run", "boot", 1, 0);
        let mut m = PathMonitor::new(k.clone(), 3000.0, 250.0).unwrap();
        assert_eq!(m.at(0.0).unwrap().freshness, Freshness::Unknown);
        assert!(m.record(&k, 1, ProbeKind::Ok, 100.0, 340.0).unwrap());
        let v_fresh = m.at(3099.0).unwrap();
        assert_eq!(v_fresh.freshness, Freshness::Fresh);
        assert_eq!(v_fresh.result, ProbeResult::Replied);
        assert_eq!(v_fresh.age_upper_ms, Some(2999.0));
        // Publish pause: no new event arrives, yet at 3100ms age hits TTL -> STALE!
        let v_stale = m.at(3100.0).unwrap();
        assert_eq!(v_stale.freshness, Freshness::Stale);
        assert_eq!(v_stale.result, ProbeResult::Unknown);
        assert_eq!(v_stale.age_upper_ms, Some(3000.0));
    }

    #[test]
    fn verify_py_scope_seq_late_duplicate_and_generation_change() {
        let k = scope("run", "boot", 1, 0);
        let mut m = PathMonitor::new(k.clone(), 3000.0, 250.0).unwrap();
        assert!(m.record(&k, 2, ProbeKind::Ok, 0.0, 60.0).unwrap());
        let bad_cases = [
            (k.clone(), 2),                       // late duplicate
            (k.clone(), 1),                       // older seq
            (scope("run", "boot", 1, 3), 3),      // wrong tunnel
            (scope("run", "boot", 0, 0), 4),      // old generation
            (scope("run", "otherboot", 1, 0), 5), // wrong bootId
            (scope("other", "boot", 1, 0), 6),    // wrong run
        ];
        for (bad_k, seq) in bad_cases {
            assert!(
                !m.record(&bad_k, seq, ProbeKind::Ok, 2850.0, 2900.0)
                    .unwrap()
            );
        }
        assert_eq!(m.at(3000.0).unwrap().freshness, Freshness::Stale);
    }

    #[test]
    fn verify_py_timeout_fresh_no_reply_and_supersede() {
        let k = scope("run", "boot", 1, 0);
        let mut m = PathMonitor::new(k.clone(), 3000.0, 250.0).unwrap();
        assert!(m.record(&k, 2, ProbeKind::Timeout, 10.0, 260.0).unwrap());
        assert_eq!(m.at(260.0).unwrap().result, ProbeResult::NoReply);
        assert!(!m.record(&k, 2, ProbeKind::Late, 10.0, 310.0).unwrap());
        assert_eq!(m.at(300.0).unwrap().freshness, Freshness::Fresh);
        assert_eq!(m.last_good_tx_ms(), None);
        assert!(m.record(&k, 3, ProbeKind::Ok, 320.0, 350.0).unwrap());
        assert_eq!(m.at(350.0).unwrap().result, ProbeResult::Replied);
        assert_eq!(m.last_good_tx_ms(), Some(320.0));
    }

    #[test]
    fn verify_py_local_skip_is_unknown_not_network_loss() {
        let k = scope("run", "boot", 1, 0);
        let mut m = PathMonitor::new(k.clone(), 3000.0, 250.0).unwrap();
        for (i, kind) in [
            ProbeKind::MissedDeadline,
            ProbeKind::SendErr,
            ProbeKind::Invalid,
        ]
        .into_iter()
        .enumerate()
        {
            assert!(m.record(&k, i as u64, kind, i as f64, i as f64).unwrap());
            let v = m.at(i as f64).unwrap();
            assert_eq!(v.freshness, Freshness::Unknown);
            assert_eq!(v.result, ProbeResult::Unknown);
            assert_eq!(v.age_upper_ms, None);
        }
    }

    #[test]
    fn verify_py_time_validation_and_remote_snapshot_age_bound() {
        let k = scope("run", "boot", 1, 0);
        let mut m = PathMonitor::new(k.clone(), 3000.0, 250.0).unwrap();
        for (kind, s, f) in [
            (ProbeKind::Timeout, 0.0, 249.0),
            (ProbeKind::Late, 0.0, 250.0),
            (ProbeKind::Ok, 0.0, 251.0),
            (ProbeKind::Ok, 3.0, 2.0),
            (ProbeKind::Ok, 0.0, f64::NAN),
        ] {
            assert!(m.record(&k, 1, kind, s, f).is_err());
        }
        assert!(m.record(&k, 1, ProbeKind::Late, 0.0, 251.0).unwrap());
        assert_eq!(m.at(300.0).unwrap().result, ProbeResult::Late);
        assert!(m.at(249.0).is_err());

        // Cache without known age bound -> None (UNKNOWN).
        assert_eq!(bound_age_ms(400.0, 390.0, None).unwrap(), None);
        assert_eq!(
            bound_age_ms(400.0, 390.0, Some(2999.0)).unwrap(),
            Some(3009.0)
        );

        // Remote snapshot bound: snap_age=2700 + (resp=1045 - req=1000) + err=5 + (now=1100 - resp=1045) = 2805ms.
        assert_eq!(
            remote_snapshot_age_upper_ms(1000.0, 1045.0, Some(2700.0), 5.0, 1100.0).unwrap(),
            Some(2805.0)
        );
        // Remote cache without known creation age -> None (UNKNOWN).
        assert_eq!(
            remote_snapshot_age_upper_ms(1000.0, 1045.0, None, 5.0, 1100.0).unwrap(),
            None
        );
    }

    #[test]
    fn verify_py_no_path_substitution_and_one_of_eight_observer_down() {
        let mut monitors: Vec<PathMonitor> = (0..8u16)
            .map(|d| PathMonitor::new(scope("run", "boot", 1, d), 3000.0, 250.0).unwrap())
            .collect();
        // All 8 start fresh at t=0.
        for (d, m) in monitors.iter_mut().enumerate() {
            m.record(
                &scope("run", "boot", 1, d as u16),
                1,
                ProbeKind::Ok,
                0.0,
                40.0,
            )
            .unwrap();
        }
        // Observer 0 stops while observers 1..7 keep replying at t=2500ms.
        for d in 1..8u16 {
            monitors[d as usize]
                .record(
                    &scope("run", "boot", 1, d),
                    2,
                    ProbeKind::Ok,
                    2500.0,
                    2540.0,
                )
                .unwrap();
        }
        let mut ev = HashMap::new();
        for (d, m) in monitors.iter().enumerate() {
            ev.insert(
                d as u16,
                PathEvidence {
                    view: m.at(3040.0).unwrap(),
                    complete: true,
                    worst_delta_ms: Some(0.6),
                },
            );
        }
        let allowed_all: HashSet<u16> = (0..8u16).collect();
        // User pinned to path 0 MUST see STALE; fast neighbors 1..7 are NEVER substituted!
        assert_eq!(
            preview_selected_path(0, &allowed_all, true, &ev, 2.0),
            PreviewStatus::Stale
        );
        // Users pinned to working paths 1..7 see WITHIN_TARGET.
        for d in 1..8u16 {
            assert_eq!(
                preview_selected_path(d, &allowed_all, true, &ev, 2.0),
                PreviewStatus::WithinTarget
            );
        }
        // Policy denial/unverified overrides fresh telemetry!
        assert_eq!(
            preview_selected_path(1, &HashSet::from([2]), true, &ev, 2.0),
            PreviewStatus::PolicyUnverifiedOrDenied
        );
        assert_eq!(
            preview_selected_path(1, &allowed_all, false, &ev, 2.0),
            PreviewStatus::PolicyUnverifiedOrDenied
        );
        // Over-target, unresolved inf/None, and incomplete never show green.
        let v_fresh = monitors[1].at(2550.0).unwrap();
        for (complete, delta, want) in [
            (true, Some(2.01), PreviewStatus::OverTarget),
            (true, None, PreviewStatus::UnresolvedP95),
            (true, Some(f64::INFINITY), PreviewStatus::UnresolvedP95),
            (false, Some(0.1), PreviewStatus::Incomplete),
        ] {
            let map = HashMap::from([(
                1u16,
                PathEvidence {
                    view: v_fresh,
                    complete,
                    worst_delta_ms: delta,
                },
            )]);
            assert_eq!(
                preview_selected_path(1, &allowed_all, true, &map, 2.0),
                want
            );
        }
    }

    #[test]
    fn verify_py_fresh_coverage_overlap() {
        let bins = fresh_coverage_ms(&[(0, 0.0, 1.0), (0, 2.0, 3.0), (1, 2.0, 4.0)], 10.0, 2, 5.0)
            .unwrap();
        assert_eq!(bins, vec![4.0, 3.0, 3.0]);
    }

    #[test]
    fn diag_probe_tag_parses_only_synthetic_magic_and_ignores_normal_traffic() {
        let mut pkt = vec![0u8; 20 + 8 + 16];
        pkt[0] = 0x45; // IPv4, IHL=20
        pkt[9] = 17; // UDP
        let udp_len = (8 + 16) as u16;
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..32].copy_from_slice(b"W40T");
        pkt[32..36].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        pkt[36..38].copy_from_slice(&2u16.to_be_bytes());
        pkt[38..40].copy_from_slice(&5u16.to_be_bytes());
        pkt[40..44].copy_from_slice(&999u32.to_be_bytes());
        let tag = parse_diag_probe_tag(&pkt).expect("valid W40T tag");
        assert_eq!(tag.run_hash, 0x1234_5678);
        assert_eq!(tag.generation, 2);
        assert_eq!(tag.tunnel, 5);
        assert_eq!(tag.seq, 999);
        assert_eq!(tag.l3_bytes, 44);
        assert_eq!(tag.udp_payload_bytes, 16);

        // Non-matching magic (normal user traffic) must return None.
        pkt[28] = b'X';
        assert!(parse_diag_probe_tag(&pkt).is_none());
    }

    fn base_ind_scope() -> IndicatorScope {
        IndicatorScope {
            run: "a".to_string(),
            observer_boot: "clientA".to_string(),
            peer_boot: "serverA".to_string(),
            generation: 1,
            path: 0,
            binding_revision: 32,
        }
    }

    fn base_ind_snap(scope: IndicatorScope) -> IndicatorSnapshot {
        IndicatorSnapshot {
            scope,
            pub_id: 1,
            seq: 1,
            kind: IndicatorKind::Replied,
            age_us: Some(50_000),
            until_next_tx_us: Some(2_450_000),
            delta_ms: Some(0.4),
            paired_complete: true,
            quality_left_us: Some(4_000_000),
            bound_to_request: true,
        }
    }

    #[test]
    fn lab41_contract_all_14_cases_match_reference41_py() {
        let key = base_ind_scope();
        let s = base_ind_snap(key.clone());

        // 1. test_expiry_on_read
        let mut v = DualHorizonIndicator::new(key.clone());
        assert!(v.observe(s.clone(), 50_000, 100_000, 0));
        assert_eq!(
            v.read(2_749_999, &key, true, 6_000_000),
            IndicatorState::WithinTarget
        );
        assert_eq!(
            v.read(2_750_000, &key, true, 6_000_000),
            IndicatorState::AwaitingUpdate
        );
        assert_eq!(
            v.read(3_000_000, &key, true, 6_000_000),
            IndicatorState::Stale
        );

        // 2. test_lag
        let mut x = DualHorizonIndicator::new(key.clone());
        assert!(x.observe(s.clone(), 50_000, 260_000, 20_000));
        assert_eq!(
            x.read(2_730_000, &key, true, 6_000_000),
            IndicatorState::AwaitingUpdate
        );

        // 3. test_boot (every scope field change rejects & prevents green)
        let mut v_boot = DualHorizonIndicator::new(key.clone());
        assert!(v_boot.observe(s.clone(), 50_000, 100_000, 0));
        let mut variants = Vec::new();
        let mut k1 = key.clone();
        k1.run = "b".to_string();
        variants.push(k1);
        let mut k2 = key.clone();
        k2.generation = 2;
        variants.push(k2);
        let mut k3 = key.clone();
        k3.path = 2;
        variants.push(k3);
        let mut k4 = key.clone();
        k4.observer_boot = "clientB".to_string();
        variants.push(k4);
        let mut k5 = key.clone();
        k5.peer_boot = "serverB".to_string();
        variants.push(k5);
        let mut k6 = key.clone();
        k6.binding_revision = 33;
        variants.push(k6);
        for new_k in variants {
            let mut s2 = s.clone();
            s2.scope = new_k.clone();
            s2.pub_id = 2;
            s2.seq = 2;
            assert!(!v_boot.observe(s2, 100_000, 150_000, 0));
            assert_ne!(
                v_boot.read(150_000, &new_k, true, 6_000_000),
                IndicatorState::WithinTarget
            );
        }

        // 4. test_cache (age_us = None -> UNKNOWN)
        let mut v_cache = DualHorizonIndicator::new(key.clone());
        assert!(v_cache.observe(s.clone(), 50_000, 100_000, 0));
        let mut s_cache = s.clone();
        s_cache.pub_id = 2;
        s_cache.seq = 2;
        s_cache.age_us = None;
        assert!(v_cache.observe(s_cache, 110_000, 160_000, 0));
        assert_eq!(
            v_cache.read(160_000, &key, true, 6_000_000),
            IndicatorState::Unknown
        );

        // 5. test_unbound
        let mut v_unb = DualHorizonIndicator::new(key.clone());
        assert!(v_unb.observe(s.clone(), 50_000, 100_000, 0));
        let mut s_unb = s.clone();
        s_unb.pub_id = 2;
        s_unb.seq = 2;
        s_unb.bound_to_request = false;
        assert!(!v_unb.observe(s_unb, 100_000, 2_500_000, 0));
        assert_eq!(
            v_unb.read(3_000_000, &key, true, 6_000_000),
            IndicatorState::Stale
        );

        // 6. test_reordered
        let mut v_reord = DualHorizonIndicator::new(key.clone());
        assert!(v_reord.observe(s.clone(), 50_000, 100_000, 0));
        let mut s_p = s.clone();
        s_p.pub_id = 2;
        assert!(!v_reord.observe(s_p, 2_500_000, 2_600_000, 0));
        let mut s_q = s.clone();
        s_q.seq = 2;
        assert!(!v_reord.observe(s_q, 2_500_000, 2_600_000, 0));
        assert_eq!(
            v_reord.read(2_750_000, &key, true, 6_000_000),
            IndicatorState::AwaitingUpdate
        );

        // 7. test_timeout
        let mut v_to = DualHorizonIndicator::new(key.clone());
        assert!(v_to.observe(s.clone(), 50_000, 100_000, 0));
        let mut s_to = s.clone();
        s_to.pub_id = 2;
        s_to.seq = 2;
        s_to.kind = IndicatorKind::NoReply;
        s_to.age_us = Some(250_000);
        assert!(v_to.observe(s_to, 2_750_000, 2_770_000, 0));
        let mut s_dup = s.clone();
        s_dup.pub_id = 3;
        s_dup.seq = 2;
        assert!(!v_to.observe(s_dup, 2_770_000, 2_800_000, 0));
        assert_eq!(
            v_to.read(2_800_000, &key, true, 6_000_000),
            IndicatorState::NoReply
        );

        // 8. test_local_skip
        let mut v_skip = DualHorizonIndicator::new(key.clone());
        assert!(v_skip.observe(s.clone(), 50_000, 100_000, 0));
        let mut s_skip = s.clone();
        s_skip.pub_id = 2;
        s_skip.seq = 2;
        s_skip.kind = IndicatorKind::MissedDeadline;
        assert!(v_skip.observe(s_skip, 2_500_000, 2_510_000, 0));
        assert_eq!(
            v_skip.read(2_510_000, &key, true, 6_000_000),
            IndicatorState::Unknown
        );

        // 9. test_policy
        let mut v_pol = DualHorizonIndicator::new(key.clone());
        assert!(v_pol.observe(s.clone(), 50_000, 100_000, 0));
        assert_eq!(
            v_pol.read(100_000, &key, false, 6_000_000),
            IndicatorState::PolicyUnverifiedOrDenied
        );
        assert_eq!(
            v_pol.read(150_000, &key, true, 150_000),
            IndicatorState::PolicyUnverifiedOrDenied
        );

        // 10. test_quality
        let mut v_q = DualHorizonIndicator::new(key.clone());
        assert!(v_q.observe(s.clone(), 50_000, 100_000, 0));
        let cases = [
            {
                let mut t = s.clone();
                t.paired_complete = false;
                t
            },
            {
                let mut t = s.clone();
                t.delta_ms = Some(f64::INFINITY);
                t
            },
            {
                let mut t = s.clone();
                t.delta_ms = None;
                t
            },
            {
                let mut t = s.clone();
                t.quality_left_us = Some(25_000);
                t
            },
        ];
        for (j, mut cs) in cases.into_iter().enumerate() {
            cs.pub_id = 2 + j as u64;
            cs.seq = 2 + j as u64;
            assert!(v_q.observe(cs, 150_000, 200_000, 0));
            assert_eq!(
                v_q.read(200_000, &key, true, 6_000_000),
                IndicatorState::Incomplete
            );
        }

        // 11. test_missing_next
        let mut v_mn = DualHorizonIndicator::new(key.clone());
        assert!(v_mn.observe(s.clone(), 50_000, 100_000, 0));
        let mut s_mn = s.clone();
        s_mn.pub_id = 2;
        s_mn.seq = 2;
        s_mn.until_next_tx_us = None;
        assert!(v_mn.observe(s_mn, 100_000, 125_000, 0));
        assert_eq!(
            v_mn.read(125_000, &key, true, 6_000_000),
            IndicatorState::AwaitingUpdate
        );

        // 12. test_clock_rollback
        let mut v_rb = DualHorizonIndicator::new(key.clone());
        assert!(v_rb.observe(s.clone(), 50_000, 100_000, 0));
        assert_eq!(
            v_rb.read(200_000, &key, true, 6_000_000),
            IndicatorState::WithinTarget
        );
        assert_eq!(
            v_rb.read(120_000, &key, true, 6_000_000),
            IndicatorState::Unknown
        );
        assert_eq!(
            v_rb.read(250_000, &key, true, 6_000_000),
            IndicatorState::Unknown
        );

        // 13. test_bad_quality
        let mut v_bq = DualHorizonIndicator::new(key.clone());
        assert!(v_bq.observe(s.clone(), 50_000, 100_000, 0));
        let mut s_bq = s.clone();
        s_bq.pub_id = 2;
        s_bq.seq = 2;
        s_bq.delta_ms = Some(2.1);
        assert!(v_bq.observe(s_bq, 100_000, 125_000, 0));
        assert_eq!(
            v_bq.read(125_000, &key, true, 6_000_000),
            IndicatorState::OverTarget
        );

        // 14. test_unexpected_deadline
        let mut v_ud = DualHorizonIndicator::new(key.clone());
        assert!(v_ud.observe(s.clone(), 50_000, 100_000, 0));
        let mut s_ud = s.clone();
        s_ud.pub_id = 2;
        s_ud.seq = 2;
        s_ud.kind = IndicatorKind::NoReply;
        s_ud.age_us = Some(5_000);
        assert!(v_ud.observe(s_ud, 100_000, 125_000, 0));
        assert_eq!(
            v_ud.read(125_000, &key, true, 6_000_000),
            IndicatorState::Unknown
        );
    }

    #[test]
    fn lab42_reference42_contract_overlap_substitutions_and_diag_overflow() {
        let sc = Ref42Scope {
            run: "r1".to_string(),
            observer: "obs1".to_string(),
            peer: "peer1".to_string(),
            generation: 1,
            binding: 1,
            path: 0,
        };
        let sc_other = Ref42Scope {
            path: 1,
            ..sc.clone()
        };
        let q_ok = Ref42Quality {
            scope: sc.clone(),
            measurement_id: "m1".to_string(),
            is_measured: true,
            rev: 1,
            started_us: 100,
            finished_us: 150,
            until_us: 5_000_000,
            complete: true,
            delta_ms: Some(0.5),
        };
        let s0 = Ref42Snapshot {
            scope: sc.clone(),
            req: 1,
            pub_id: 1,
            seq: 0, // seq=0 MUST be valid on first probe!
            age_us: 40_000,
            until_next_us: Some(2_460_000),
            kind: Ref42Kind::Ok,
        };

        // 1. Foreign/unbound snapshot cannot reset valid state; seq=0 accepted!
        let mut ind = Ref42Indicator::new();
        assert!(ind.bind(0, 1, sc.clone(), 10_000_000));
        assert!(ind.quality(200, q_ok.clone()));
        assert!(ind.request(10_000, 1));
        assert!(ind.apply(11_000, 1, s0.clone(), 5_000));
        assert_eq!(ind.read(12_000), Ref42State::WithinTarget);
        assert!(ind.request(12_500, 2));
        assert!(!ind.apply(
            13_000,
            2,
            Ref42Snapshot {
                scope: sc_other.clone(),
                req: 2,
                pub_id: 2,
                seq: 1,
                ..s0.clone()
            },
            5_000
        ));
        assert_eq!(ind.read(14_000), Ref42State::WithinTarget);

        // 2. Quality separate: updating quality NEVER extends old probe TTL!
        assert!(ind.quality(
            20_000,
            Ref42Quality {
                measurement_id: "m2".to_string(),
                rev: 2,
                delta_ms: Some(2.5),
                ..q_ok.clone()
            }
        ));
        assert_eq!(ind.read(21_000), Ref42State::OverTarget);
        // Probe still expires at start(10_000) + 3_000_000 - 40_000 - 5_000 = 2_965_000!
        assert_eq!(ind.read(2_965_000), Ref42State::Stale);

        // Lab 43 provenance controls:
        // (a) Re-delivery of same measurement_id ("m2") with extended until_us MUST be rejected!
        let mut ind_p = Ref42Indicator::new();
        assert!(ind_p.bind(1_000, 1, sc.clone(), 20_000_000));
        let q_m1 = Ref42Quality {
            scope: sc.clone(),
            measurement_id: "meas_gen1".to_string(),
            is_measured: true,
            rev: 1,
            started_us: 1_500,
            finished_us: 2_000,
            until_us: 100_000,
            complete: true,
            delta_ms: Some(0.4),
        };
        assert_eq!(ind_p.quality_checked(2_500, q_m1.clone()), Ok(()));
        assert_eq!(ind_p.quality_until_us(), 100_000);
        assert_eq!(
            ind_p.quality_checked(
                3_000,
                Ref42Quality {
                    rev: 2,
                    until_us: 999_999,
                    ..q_m1.clone()
                }
            ),
            Err("duplicate_measurement_id")
        );
        assert_eq!(ind_p.quality_until_us(), 100_000);
        // (b) Synthetic quality (is_measured=false) MUST NOT yield WITHIN_TARGET -> INCOMPLETE!
        assert!(ind_p.request(4_000, 1));
        assert!(ind_p.apply(5_000, 1, s0.clone(), 5_000));
        assert_eq!(ind_p.read(5_500), Ref42State::WithinTarget);
        assert_eq!(
            ind_p.quality_checked(
                6_000,
                Ref42Quality {
                    measurement_id: "synth_1".to_string(),
                    is_measured: false,
                    rev: 3,
                    started_us: 5_000,
                    finished_us: 5_500,
                    until_us: 500_000,
                    complete: true,
                    delta_ms: Some(0.1),
                    scope: sc.clone(),
                }
            ),
            Err("synthetic_quality_not_admitted")
        );
        assert_eq!(ind_p.read(6_500), Ref42State::Incomplete);
        // (c) Old-generation quality replayed after new bind(epoch=2) has started_us < bound_since -> REJECTED!
        let sc_gen2 = Ref42Scope {
            generation: 2,
            ..sc.clone()
        };
        assert!(ind_p.bind(10_000, 2, sc_gen2.clone(), 20_000_000));
        assert_eq!(
            ind_p.quality_checked(
                11_000,
                Ref42Quality {
                    scope: sc_gen2.clone(),
                    measurement_id: "renamed_old_gen1".to_string(),
                    is_measured: true,
                    rev: 1,
                    started_us: 1_500, // < bound_since(10_000)!
                    finished_us: 2_000,
                    until_us: 500_000,
                    complete: true,
                    delta_ms: Some(0.4),
                }
            ),
            Err("invalid_quality_provenance")
        );
        // (d) Cross-task old recv_us vs main-task apply_us control: using apply_us >= last_us preserves trust,
        // while true local clock rollback (t < last_us) revokes trust until a new bind()!
        assert!(ind_p.request(12_000, 2));
        assert_eq!(ind_p.read(12_500), Ref42State::Unknown); // advances last_us to 12_500
        let stale_recv_us = 12_400; // simulated fetch_task recv_us < main-task now_us
        let main_apply_us = 12_550; // sampled on main task!
        assert!(stale_recv_us < 12_500 && main_apply_us >= 12_500);
        assert!(ind_p.apply(
            main_apply_us,
            2,
            Ref42Snapshot {
                scope: sc_gen2.clone(),
                req: 2,
                ..s0.clone()
            },
            5_000
        ));
        assert_eq!(ind_p.read(12_600), Ref42State::Incomplete); // NOT DENIED!
        // Real clock rollback -> DENIED until fresh bind(epoch=3)!
        assert_eq!(ind_p.read(12_599), Ref42State::Denied);
        assert_eq!(ind_p.read(13_000), Ref42State::Denied);
        assert!(ind_p.bind(13_100, 3, sc_gen2, 20_000_000));
        assert_eq!(ind_p.read(13_200), Ref42State::Unknown);

        // 3. Stalled fetch (500ms HTTP) while policy expires at 50ms -> DENIED at exact 50ms!
        let mut ind2 = Ref42Indicator::new();
        assert!(ind2.bind(0, 1, sc.clone(), 50_000));
        assert!(ind2.quality(1_000, q_ok.clone()));
        assert!(ind2.request(10_000, 1));
        assert_eq!(ind2.read(49_999), Ref42State::Unknown);
        assert_eq!(ind2.read(50_000), Ref42State::Denied);
        assert!(!ind2.apply(510_000, 1, s0.clone(), 5_000));
        assert_eq!(ind2.read(510_000), Ref42State::Denied);

        // 4. Policy equality & no resurrection after rebind
        let mut ind3 = Ref42Indicator::new();
        assert!(ind3.bind(0, 1, sc.clone(), 100_000));
        assert!(ind3.request(10_000, 1));
        assert!(ind3.bind(20_000, 2, sc.clone(), 200_000)); // clears pending req=1 & quality!
        assert!(!ind3.apply(25_000, 1, s0.clone(), 5_000));
        assert_eq!(ind3.read(25_000), Ref42State::Unknown);

        // 5. No future plan -> AWAITING_UPDATE, negative timeout (<250ms) rejected, clock regression clears trust
        let mut ind4 = Ref42Indicator::new();
        assert!(ind4.bind(0, 1, sc.clone(), 10_000_000));
        assert!(ind4.quality(200, q_ok.clone()));
        assert!(ind4.request(10_000, 1));
        assert!(!ind4.apply(
            12_000,
            1,
            Ref42Snapshot {
                kind: Ref42Kind::Timeout,
                age_us: 249_999,
                ..s0.clone()
            },
            5_000
        ));
        assert!(ind4.apply(
            13_000,
            1,
            Ref42Snapshot {
                until_next_us: None,
                ..s0.clone()
            },
            5_000
        ));
        assert_eq!(ind4.read(14_000), Ref42State::AwaitingUpdate);
        assert_eq!(ind4.read(13_999), Ref42State::Denied); // clock rollback clears scope!
        assert_eq!(ind4.read(20_000), Ref42State::Denied);

        // 6. overlap_us & substitutions (including positive control catching deliberate d0->d1!)
        let ov = overlap_us(
            0,
            1000,
            &[(0, true), (400, false), (700, true)],
            &[(0, true), (550, false), (700, true)],
        )
        .unwrap();
        assert_eq!(ov, 150);
        assert_eq!(
            substitutions(&[(1, Some(0), Some(0)), (2, Some(0), Some(0))], &[1, 2]),
            Some(0)
        );
        assert_eq!(
            substitutions(&[(1, Some(0), Some(1)), (2, Some(0), Some(0))], &[1, 2]),
            Some(1)
        );
        assert_eq!(substitutions(&[(1, Some(0), None)], &[1]), None);

        // 7. DiagEventLogger overflow & W41P parsing
        let tmp_p = std::env::temp_dir().join(format!("wt_diag_ov_{}.csv", std::process::id()));
        let mut logger = DiagEventLogger::open(&tmp_p).unwrap();
        logger.max_events = 2;
        let mut pkt = vec![0u8; 44];
        pkt[0] = 0x45;
        pkt[9] = 17;
        pkt[24..26].copy_from_slice(&24u16.to_be_bytes());
        pkt[28..32].copy_from_slice(b"W41P");
        logger.record_if_tagged(&pkt, "tun_read", 0);
        logger.record_if_tagged(&pkt, "wire_tx", 80);
        logger.record_if_tagged(&pkt, "wire_rx", 80); // exceeds max_events=2 -> dropped!
        logger.flush();
        assert_eq!(logger.counts(), (2, 1, 0, 0));
        let _ = std::fs::remove_file(&tmp_p);
    }

    #[test]
    fn lab44_a3_quality_origin_scope_bounded_replay_and_separated_components() {
        let sc = Ref42Scope {
            run: "r44".into(),
            observer: "obs0".into(),
            peer: "peer0".into(),
            generation: 1,
            binding: 1,
            path: 0,
        };
        let mut ind = Ref42Indicator::new();
        assert!(ind.bind(1_000, 1, sc.clone(), 50_000_000));

        let mk_q =
            |scope: Ref42Scope, rev: u64, id: &str, measured: bool, until: u64, delta: f64| {
                Ref42Quality {
                    scope,
                    measurement_id: id.into(),
                    is_measured: measured,
                    rev,
                    started_us: 1_100,
                    finished_us: 1_500,
                    until_us: until,
                    complete: true,
                    delta_ms: Some(delta),
                }
            };

        // 1) Identical valid timestamps, differing ONLY by path / generation / observer / peer / binding -> ALL rejected!
        for (label, bad_scope) in [
            (
                "path",
                Ref42Scope {
                    path: 1,
                    ..sc.clone()
                },
            ),
            (
                "gen",
                Ref42Scope {
                    generation: 2,
                    ..sc.clone()
                },
            ),
            (
                "obs",
                Ref42Scope {
                    observer: "obsX".into(),
                    ..sc.clone()
                },
            ),
            (
                "peer",
                Ref42Scope {
                    peer: "peerX".into(),
                    ..sc.clone()
                },
            ),
            (
                "bind",
                Ref42Scope {
                    binding: 9,
                    ..sc.clone()
                },
            ),
        ] {
            assert_eq!(
                ind.quality_checked(2_000, mk_q(bad_scope, 1, "m-bad", true, 5_000_000, 0.5)),
                Err("scope_mismatch"),
                "mismatch on {label} must fail"
            );
        }

        // 2) Synthetic quality -> rejected!
        assert_eq!(
            ind.quality_checked(2_100, mk_q(sc.clone(), 1, "m-syn", false, 5_000_000, 0.5)),
            Err("synthetic_quality_not_admitted")
        );

        // 3) Valid measured quality accepted -> duplicate ID during lifetime REJECTED and NEVER extends until_us!
        assert!(
            ind.quality_checked(2_200, mk_q(sc.clone(), 2, "m-real-1", true, 10_000, 0.4))
                .is_ok()
        );
        assert_eq!(ind.quality_until_us(), 10_000);
        assert_eq!(
            ind.quality_checked(5_000, mk_q(sc.clone(), 3, "m-real-1", true, 99_000, 0.4)),
            Err("duplicate_measurement_id")
        );
        assert_eq!(ind.quality_until_us(), 10_000);

        // 4) Quality expires at t == 10_000 -> INCOMPLETE; fresh paired measurement with new ID recovers!
        assert!(ind.request(6_000, 1));
        assert!(ind.apply(
            6_500,
            1,
            Ref42Snapshot {
                scope: sc.clone(),
                req: 1,
                pub_id: 1,
                seq: 1,
                age_us: 1_000,
                until_next_us: Some(2_400_000),
                kind: Ref42Kind::Ok,
            },
            0
        ));
        assert_eq!(ind.read(9_999), Ref42State::WithinTarget);
        assert_eq!(ind.read(10_000), Ref42State::Incomplete);
        assert!(
            ind.quality_checked(
                10_500,
                Ref42Quality {
                    scope: sc.clone(),
                    measurement_id: "m-real-2".into(),
                    is_measured: true,
                    rev: 4,
                    started_us: 10_100,
                    finished_us: 10_400,
                    until_us: 20_000_000,
                    complete: true,
                    delta_ms: Some(3.5), // OVER_TARGET!
                }
            )
            .is_ok()
        );

        // 5) Separated components: while quality is OVER_TARGET (quality_ok=false),
        //    avail_ok STILL tracks technical availability independently!
        let c1 = ind.read_components(11_000, true);
        assert_eq!(c1.overall, Ref42State::OverTarget);
        assert!(c1.policy_ok);
        assert!(c1.avail_ok);
        assert!(!c1.quality_ok);

        // Probe timeout flips avail_ok=false even while overall is NoReply / quality was OverTarget!
        assert!(ind.request(12_000, 2));
        assert!(ind.apply(
            12_500,
            2,
            Ref42Snapshot {
                scope: sc.clone(),
                req: 2,
                pub_id: 2,
                seq: 2,
                age_us: 260_000,
                until_next_us: Some(2_400_000),
                kind: Ref42Kind::Timeout,
            },
            0
        ));
        let c2 = ind.read_components(13_000, true);
        assert_eq!(c2.overall, Ref42State::NoReply);
        assert!(c2.policy_ok);
        assert!(!c2.avail_ok);
        assert!(!c2.quality_ok);

        // 6) Bounded memory check across 2,000 sequential expiring quality measurements!
        let mut t = 20_000u64;
        for i in 0..2000u64 {
            let q = Ref42Quality {
                scope: sc.clone(),
                measurement_id: format!("m-seq-{i}"),
                is_measured: true,
                rev: 10 + i,
                started_us: t - 200,
                finished_us: t - 50,
                until_us: t + 500,
                complete: true,
                delta_ms: Some(0.5),
            };
            assert!(ind.quality_checked(t, q).is_ok());
            t += 1_000;
        }
        assert!(
            ind.seen_quality_ids_len() <= 2,
            "seen_q_ids must remain bounded, got {}",
            ind.seen_quality_ids_len()
        );
        // Active last ID is STILL blocked from replay before its until_us!
        let last_until = t - 1_000 + 500;
        assert_eq!(
            ind.quality_checked(
                last_until - 10,
                Ref42Quality {
                    scope: sc.clone(),
                    measurement_id: "m-seq-1999".into(),
                    is_measured: true,
                    rev: 9999,
                    started_us: last_until - 200,
                    finished_us: last_until - 50,
                    until_us: last_until + 9_000,
                    complete: true,
                    delta_ms: Some(0.5),
                }
            ),
            Err("duplicate_measurement_id")
        );

        // 7) Old quality record after restart (new bind epoch & generation) -> rejected!
        let sc2 = Ref42Scope {
            generation: 2,
            peer: "peer0_restarted".into(),
            ..sc
        };
        assert!(ind.bind(t + 10_000, 2, sc2, 90_000_000));
        assert_eq!(
            ind.quality_checked(
                t + 11_000,
                Ref42Quality {
                    scope: Ref42Scope {
                        generation: 1,
                        peer: "peer0".into(),
                        run: "r44".into(),
                        observer: "obs0".into(),
                        binding: 1,
                        path: 0,
                    },
                    measurement_id: "m-old-gen".into(),
                    is_measured: true,
                    rev: 1,
                    started_us: t + 10_100,
                    finished_us: t + 10_500,
                    until_us: t + 50_000,
                    complete: true,
                    delta_ms: Some(0.3),
                }
            ),
            Err("scope_mismatch")
        );
    }

    #[test]
    fn lab45_origin() {
        let sc = Ref42Scope {
            run: "r45".into(),
            observer: "obs0".into(),
            peer: "peer0".into(),
            generation: 1,
            binding: 1,
            path: 0,
        };
        let mut ind = Ref42Indicator::new();
        assert!(ind.bind(1_000, 1, sc.clone(), 50_000_000));
        let res = ind.quality_checked(
            2_000,
            Ref42Quality {
                scope: Ref42Scope { path: 1, ..sc },
                measurement_id: "m-wrong-path".into(),
                is_measured: true,
                rev: 1,
                started_us: 1_100,
                finished_us: 1_500,
                until_us: 5_000_000,
                complete: true,
                delta_ms: Some(0.4),
            },
        );
        assert_eq!(
            res,
            Err("scope_mismatch"),
            "LAB45_ASSERT_ORIGIN: mismatched quality origin scope must be rejected"
        );
    }

    #[test]
    fn lab45_repeat() {
        let sc = Ref42Scope {
            run: "r45".into(),
            observer: "obs0".into(),
            peer: "peer0".into(),
            generation: 1,
            binding: 1,
            path: 0,
        };
        let mut ind = Ref42Indicator::new();
        assert!(ind.bind(1_000, 1, sc.clone(), 50_000_000));
        assert!(
            ind.quality_checked(
                2_000,
                Ref42Quality {
                    scope: sc.clone(),
                    measurement_id: "m-dup-1".into(),
                    is_measured: true,
                    rev: 1,
                    started_us: 1_100,
                    finished_us: 1_500,
                    until_us: 10_000,
                    complete: true,
                    delta_ms: Some(0.4),
                }
            )
            .is_ok()
        );
        let res = ind.quality_checked(
            5_000,
            Ref42Quality {
                scope: sc,
                measurement_id: "m-dup-1".into(),
                is_measured: true,
                rev: 2,
                started_us: 1_100,
                finished_us: 1_500,
                until_us: 99_000,
                complete: true,
                delta_ms: Some(0.4),
            },
        );
        assert_eq!(
            res,
            Err("duplicate_measurement_id"),
            "LAB45_ASSERT_REPEAT: duplicate active measurement_id must be rejected"
        );
    }

    #[test]
    fn lab45_seen_q_ids_hard_cap_preserves_replay_protection() {
        let sc = Ref42Scope {
            run: "r45".into(),
            observer: "obs0".into(),
            peer: "peer0".into(),
            generation: 1,
            binding: 1,
            path: 0,
        };
        let mut ind = Ref42Indicator::new();
        assert!(ind.bind(1_000, 1, sc.clone(), 50_000_000));
        // Admit MAX_ACTIVE_SEEN_Q_IDS simultaneous unexpired measurement IDs
        for i in 0..MAX_ACTIVE_SEEN_Q_IDS {
            let res = ind.quality_checked(
                2_000 + i as u64,
                Ref42Quality {
                    scope: sc.clone(),
                    measurement_id: format!("active-{i}"),
                    is_measured: true,
                    rev: 1 + i as u64,
                    started_us: 1_100,
                    finished_us: 1_500,
                    until_us: 10_000_000,
                    complete: true,
                    delta_ms: Some(0.3),
                },
            );
            assert!(res.is_ok(), "active #{i} must be admitted");
        }
        assert_eq!(ind.seen_quality_ids_len(), MAX_ACTIVE_SEEN_Q_IDS);

        // Next brand-new ID while all 64 are still unexpired -> MUST be rejected explicitly!
        let over = ind.quality_checked(
            5_000,
            Ref42Quality {
                scope: sc.clone(),
                measurement_id: "active-overflow".into(),
                is_measured: true,
                rev: 999,
                started_us: 1_100,
                finished_us: 1_500,
                until_us: 10_000_000,
                complete: true,
                delta_ms: Some(0.3),
            },
        );
        assert_eq!(over, Err("seen_q_ids_capacity_exceeded"));
        assert_eq!(ind.seen_quality_ids_len(), MAX_ACTIVE_SEEN_Q_IDS);

        // Existing active ID #0 MUST STILL be protected from replay (zero eviction!)
        let replay0 = ind.quality_checked(
            5_001,
            Ref42Quality {
                scope: sc,
                measurement_id: "active-0".into(),
                is_measured: true,
                rev: 1000,
                started_us: 1_100,
                finished_us: 1_500,
                until_us: 10_000_000,
                complete: true,
                delta_ms: Some(0.3),
            },
        );
        assert_eq!(replay0, Err("duplicate_measurement_id"));
    }
}
