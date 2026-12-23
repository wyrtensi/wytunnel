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
const MAX_DIAG_EVENTS: u64 = 250_000;

/// Extracts a synthetic Lab 40 probe tag from an IPv4 packet. Returns `None` for any normal
/// user traffic or non-matching packet (never logs payload contents).
pub fn parse_diag_probe_tag(ipv4_pkt: &[u8]) -> Option<DiagProbeTag> {
    if ipv4_pkt.len() < 20 || (ipv4_pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(ipv4_pkt[0] & 0x0f) * 4;
    if ihl < 20 || ipv4_pkt.len() < ihl + 8 + 16 {
        return None;
    }
    // Protocol must be UDP (17).
    if ipv4_pkt[9] != 17 {
        return None;
    }
    let udp_len = usize::from(u16::from_be_bytes([ipv4_pkt[ihl + 4], ipv4_pkt[ihl + 5]]));
    if udp_len < 8 + 16 || ihl + udp_len > ipv4_pkt.len() {
        return None;
    }
    let payload = &ipv4_pkt[ihl + 8..ihl + udp_len];
    if &payload[..4] != DIAG_MAGIC {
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
        l3_bytes: ipv4_pkt.len(),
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
/// `wire_tx`, `wire_rx`) for synthetic Lab 40 test probes with overflow accounting.
pub struct DiagEventLogger {
    writer: Mutex<BufWriter<File>>,
    written: AtomicU64,
    dropped: AtomicU64,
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
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn flush(&self) {
        if let Ok(mut w) = self.writer.lock() {
            let _ = w.flush();
        }
    }

    pub fn counts(&self) -> (u64, u64) {
        (
            self.written.load(Ordering::Relaxed),
            self.dropped.load(Ordering::Relaxed),
        )
    }
}

impl Drop for DiagEventLogger {
    fn drop(&mut self) {
        self.flush();
    }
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
}
