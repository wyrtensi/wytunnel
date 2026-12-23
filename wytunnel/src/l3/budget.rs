//! Bridge budget observer, idempotent grant ledger, Lab 36/37 advisory calculations,
//! and PR #5 panel preview contract.
//!
//! Design invariants:
//! - Observation mode NEVER delays packets, NEVER alters routes, and NEVER changes wire format.
//! - Traffic budgets (packets and bytes) are strictly independent of personal routing grants:
//!   budget credit cannot change a pinned exit IP, country, or owner.
//! - No magic threshold (such as 8) or fixed offset (such as 45 ms) is hardcoded into admission
//!   or suppression logic: thresholds are derived from guaranteed service and measured bounds,
//!   returning `InsufficientData` when telemetry is missing or stale.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::time::Instant;

/// Unique identity of a future capacity allocation unit (Lab 36/37 contract).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GrantUnitKey {
    pub node_id: String,
    pub dir_id: u16,
    pub scheduler_gen: u64,
    pub tick_id: u64,
    pub seq_id: u64,
}

/// Dual-dimension capacity allowance (packets AND bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DualBudget {
    pub packets: u64,
    pub bytes: u64,
}

impl DualBudget {
    pub const ZERO: Self = Self {
        packets: 0,
        bytes: 0,
    };

    pub const fn new(packets: u64, bytes: u64) -> Self {
        Self { packets, bytes }
    }

    pub fn can_cover(self, need: Self) -> bool {
        self.packets >= need.packets && self.bytes >= need.bytes
    }

    pub fn saturating_sub(self, used: Self) -> Self {
        Self {
            packets: self.packets.saturating_sub(used.packets),
            bytes: self.bytes.saturating_sub(used.bytes),
        }
    }

    pub fn saturating_add(self, extra: Self) -> Self {
        Self {
            packets: self.packets.saturating_add(extra.packets),
            bytes: self.bytes.saturating_add(extra.bytes),
        }
    }
}

/// Single sealed grant assignment for one future tick.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantAssignment {
    pub key: GrantUnitKey,
    pub allowance: DualBudget,
}

/// Outcome of applying an incoming grant assignment to the sender-side ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantAcceptResult {
    Accepted,
    DuplicateIgnored,
    ExpiredDiscarded,
    StaleGenerationRejected,
}

/// Sender-side idempotent grant ledger enforcing:
/// - No duplicate grant creation on retransmissions;
/// - Late grants (`tick_id < current_tick`) expire immediately;
/// - Generation reset (restart) clears local balance and rejects pre-restart assignments.
#[derive(Debug)]
pub struct SenderGrantLedger {
    scheduler_gen: u64,
    current_tick: u64,
    seen_keys: HashSet<GrantUnitKey>,
    scheduled: HashMap<u64, DualBudget>,
    pub accepted_units: u64,
    pub duplicate_units: u64,
    pub expired_units: u64,
    pub stale_gen_units: u64,
    pub granted_packets: u64,
    pub granted_bytes: u64,
    pub spent_packets: u64,
    pub spent_bytes: u64,
    pub unused_empty_queue_packets: u64,
    pub burned_late_packets: u64,
}

impl SenderGrantLedger {
    pub fn new(scheduler_gen: u64, start_tick: u64) -> Self {
        Self {
            scheduler_gen,
            current_tick: start_tick,
            seen_keys: HashSet::new(),
            scheduled: HashMap::new(),
            accepted_units: 0,
            duplicate_units: 0,
            expired_units: 0,
            stale_gen_units: 0,
            granted_packets: 0,
            granted_bytes: 0,
            spent_packets: 0,
            spent_bytes: 0,
            unused_empty_queue_packets: 0,
            burned_late_packets: 0,
        }
    }

    pub fn scheduler_gen(&self) -> u64 {
        self.scheduler_gen
    }

    pub fn current_tick(&self) -> u64 {
        self.current_tick
    }

    /// Simulates a clean node/process restart: local balance becomes empty and old generations
    /// are strictly rejected.
    pub fn on_restart(&mut self, new_scheduler_gen: u64, new_tick: u64) {
        self.scheduler_gen = new_scheduler_gen;
        self.current_tick = new_tick;
        self.seen_keys.clear();
        self.scheduled.clear();
    }

    pub fn accept_grant(&mut self, grant: GrantAssignment) -> GrantAcceptResult {
        if grant.key.scheduler_gen != self.scheduler_gen {
            self.stale_gen_units += 1;
            return GrantAcceptResult::StaleGenerationRejected;
        }
        if !self.seen_keys.insert(grant.key.clone()) {
            self.duplicate_units += 1;
            return GrantAcceptResult::DuplicateIgnored;
        }
        if grant.key.tick_id < self.current_tick {
            self.expired_units += 1;
            self.burned_late_packets += grant.allowance.packets;
            return GrantAcceptResult::ExpiredDiscarded;
        }
        let slot = self.scheduled.entry(grant.key.tick_id).or_default();
        *slot = slot.saturating_add(grant.allowance);
        self.accepted_units += 1;
        self.granted_packets += grant.allowance.packets;
        self.granted_bytes += grant.allowance.bytes;
        GrantAcceptResult::Accepted
    }

    /// Consumes the allowance scheduled for `tick_id`, accounting for spent vs unused slots
    /// when the queue is empty or smaller than the grant.
    pub fn advance_and_consume(&mut self, tick_id: u64, demanded: DualBudget) -> DualBudget {
        if tick_id > self.current_tick {
            // Burn any unconsumed past ticks.
            let stale: Vec<u64> = self
                .scheduled
                .keys()
                .copied()
                .filter(|&t| t < tick_id)
                .collect();
            for t in stale {
                if let Some(b) = self.scheduled.remove(&t) {
                    self.burned_late_packets += b.packets;
                }
            }
            self.current_tick = tick_id;
        }
        let avail = self.scheduled.remove(&tick_id).unwrap_or(DualBudget::ZERO);
        let used_pkts = avail.packets.min(demanded.packets);
        let used_bytes = avail.bytes.min(demanded.bytes);
        self.spent_packets += used_pkts;
        self.spent_bytes += used_bytes;
        self.unused_empty_queue_packets += avail.packets.saturating_sub(used_pkts);
        // Bound seen_keys history to recent ticks to prevent unbounded growth.
        if self.seen_keys.len() > 8192 {
            let cutoff = self.current_tick.saturating_sub(256);
            self.seen_keys.retain(|k| k.tick_id >= cutoff);
        }
        DualBudget::new(used_pkts, used_bytes)
    }

    pub fn pending_packets(&self) -> u64 {
        self.scheduled.values().map(|b| b.packets).sum()
    }
}

/// Bridge-side coordinator ledger tracking committed obligations across ticks so lost
/// acknowledgments or peer restarts NEVER cause double allocation of already-promised slots.
#[derive(Debug, Default)]
pub struct CoordinatorCommitmentLedger {
    /// Total committed budget per future tick across ALL directions (including restarted peers
    /// whose pre-restart obligations have not yet expired).
    committed_per_tick: HashMap<u64, DualBudget>,
    /// Per-(node, dir) active generation and holdback boundary after restart.
    peer_gen: HashMap<(String, u16), (u64, u64)>,
    pub double_alloc_prevented: u64,
}

impl CoordinatorCommitmentLedger {
    /// Registers a peer restart: bumps generation and records that pre-restart commitments
    /// remain held back until `holdback_until_tick`.
    pub fn on_peer_restart(
        &mut self,
        node_id: &str,
        dir_id: u16,
        new_gen: u64,
        holdback_until_tick: u64,
    ) {
        self.peer_gen.insert(
            (node_id.to_string(), dir_id),
            (new_gen, holdback_until_tick),
        );
    }

    /// Remaining unallocated budget for `tick_id` given `tick_capacity`, subtracting all
    /// previously committed (even unacknowledged or post-restart held-back) obligations.
    pub fn remaining_for_tick(&self, tick_id: u64, tick_capacity: DualBudget) -> DualBudget {
        let used = self
            .committed_per_tick
            .get(&tick_id)
            .copied()
            .unwrap_or(DualBudget::ZERO);
        tick_capacity.saturating_sub(used)
    }

    /// Attempts to commit `allowance` for `tick_id` without exceeding `tick_capacity`.
    /// Never re-issues already-promised slots even if the sender lost the previous reply.
    pub fn try_commit(
        &mut self,
        node_id: &str,
        dir_id: u16,
        tick_id: u64,
        allowance: DualBudget,
        tick_capacity: DualBudget,
    ) -> Option<GrantAssignment> {
        let rem = self.remaining_for_tick(tick_id, tick_capacity);
        if !rem.can_cover(allowance) {
            self.double_alloc_prevented += 1;
            return None;
        }
        let (sched_gen, holdback) = self
            .peer_gen
            .get(&(node_id.to_string(), dir_id))
            .copied()
            .unwrap_or((1, 0));
        if tick_id < holdback {
            self.double_alloc_prevented += 1;
            return None;
        }
        let entry = self.committed_per_tick.entry(tick_id).or_default();
        *entry = entry.saturating_add(allowance);
        let seq = entry.packets;
        Some(GrantAssignment {
            key: GrantUnitKey {
                node_id: node_id.to_string(),
                dir_id,
                scheduler_gen: sched_gen,
                tick_id,
                seq_id: seq,
            },
            allowance,
        })
    }

    pub fn gc_before(&mut self, current_tick: u64) {
        self.committed_per_tick.retain(|&t, _| t >= current_tick);
    }
}

/// Demand suppression check (Lab 36, Section 3.1):
/// Suppresses signaling extra demand ONLY when guaranteed service before `deadline_ms`
/// already covers `queued_packets` (and `queued_bytes`), without hardcoding a constant like 8.
/// Any new arrival or tighter deadline triggers immediate recalculation.
pub fn should_suppress_demand_signal(
    queued: DualBudget,
    local_reserved: DualBudget,
    guaranteed_pps: f64,
    guaranteed_bps: f64,
    deadline_ms: f64,
) -> bool {
    if queued.packets == 0 && queued.bytes == 0 {
        return true;
    }
    if !guaranteed_pps.is_finite()
        || !guaranteed_bps.is_finite()
        || !deadline_ms.is_finite()
        || deadline_ms <= 0.0
        || guaranteed_pps < 0.0
        || guaranteed_bps < 0.0
    {
        return false;
    }
    let window_s = deadline_ms / 1000.0;
    let guaranteed_pkts = local_reserved.packets as f64 + (guaranteed_pps * window_s).floor();
    let guaranteed_bytes = local_reserved.bytes as f64 + (guaranteed_bps * window_s).floor();
    (queued.packets as f64) <= guaranteed_pkts && (queued.bytes as f64) <= guaranteed_bytes
}

/// Result of an advisory Lab 37 / save8r4 calculation.
#[derive(Clone, Debug, PartialEq)]
pub enum AdvisoryDecision<T> {
    Ready(T),
    InsufficientData(&'static str),
    Overloaded(&'static str),
}

/// Independent shared bottleneck constraint (e.g. shared TX host NIC OR shared RX bridge NIC).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ServicePoint {
    /// Measured/confirmed service capacity in packets/ms.
    pub service_pkts_per_ms: f64,
    /// Offered steady rate (background + moved share) in packets/ms.
    pub offered_pkts_per_ms: f64,
    /// Measured residual phase mismatch in ms (must be empirically bounded, never hardcoded 45ms).
    pub residual_mismatch_ms: Option<f64>,
    /// Allowed queue ceiling in packets.
    pub queue_limit_pkts: f64,
    /// Already occupied / carried-over residual queue in packets.
    pub occupied_pkts: f64,
    /// Unspent burst / savings envelope already committed across directions.
    pub burst_envelope_pkts: f64,
    /// Measurement & jitter safety margin in packets.
    pub uncertainty_margin_pkts: f64,
}

impl ServicePoint {
    pub fn available_room(&self) -> AdvisoryDecision<f64> {
        let vals = [
            self.service_pkts_per_ms,
            self.offered_pkts_per_ms,
            self.queue_limit_pkts,
            self.occupied_pkts,
            self.burst_envelope_pkts,
            self.uncertainty_margin_pkts,
        ];
        if !vals.iter().all(|v| v.is_finite() && *v >= 0.0) || self.service_pkts_per_ms <= 0.0 {
            return AdvisoryDecision::InsufficientData("invalid or missing rate/queue telemetry");
        }
        let Some(d) = self.residual_mismatch_ms else {
            return AdvisoryDecision::InsufficientData("missing phase mismatch estimate");
        };
        if !d.is_finite() || d < 0.0 {
            return AdvisoryDecision::InsufficientData("invalid phase mismatch estimate");
        }
        if self.offered_pkts_per_ms > self.service_pkts_per_ms {
            return AdvisoryDecision::Overloaded("offered long-term load exceeds service capacity");
        }
        let room = self.queue_limit_pkts
            - self.occupied_pkts
            - self.burst_envelope_pkts
            - self.uncertainty_margin_pkts;
        if room < 0.0 {
            return AdvisoryDecision::Overloaded("no remaining queue room after reservations");
        }
        AdvisoryDecision::Ready(room)
    }
}

/// Lab 37 continuous analytical peak extra backlog for a linear ramp transition of width `w_ms`.
/// Matches `lab37/admission.py::peak(c, r, f, d, w)`.
pub fn linear_transition_peak(c: f64, r: f64, f: f64, d: f64, w: f64) -> Option<f64> {
    if ![c, r, f, d, w].iter().all(|x| x.is_finite())
        || !(r > 0.0 && r <= c && (0.0..=1.0).contains(&f) && w >= 0.0 && d >= 0.0)
    {
        return None;
    }
    let a = r * f;
    let h = c - r;
    if a == 0.0 || d == 0.0 {
        return Some(0.0);
    }
    if w == 0.0 {
        return Some((a - h).max(0.0) * d);
    }
    let top = a * (d / w).min(1.0);
    if top <= h {
        return Some(0.0);
    }
    Some((top - h) * (d.max(w) - h * w / a))
}

/// Computes the maximum safe fraction `f in [0, 1]` simultaneously respecting all shared points
/// (e.g. shared TX and shared RX). Never allocates the same queue room to both burst savings
/// and share handover.
pub fn multi_point_admission_limit(points: &[ServicePoint], w_ms: f64) -> AdvisoryDecision<f64> {
    if points.is_empty() || !w_ms.is_finite() || w_ms < 0.0 {
        return AdvisoryDecision::InsufficientData("missing service points or invalid ramp width");
    }
    let mut rooms = Vec::with_capacity(points.len());
    for p in points {
        match p.available_room() {
            AdvisoryDecision::Ready(room) => rooms.push(room),
            AdvisoryDecision::InsufficientData(r) => return AdvisoryDecision::InsufficientData(r),
            AdvisoryDecision::Overloaded(r) => return AdvisoryDecision::Overloaded(r),
        }
    }
    let ok = |f: f64| -> bool {
        points.iter().zip(rooms.iter()).all(|(p, &room)| {
            let d = p.residual_mismatch_ms.unwrap_or(0.0);
            linear_transition_peak(p.service_pkts_per_ms, p.offered_pkts_per_ms, f, d, w_ms)
                .is_some_and(|pk| pk <= room)
        })
    };
    if ok(1.0) {
        return AdvisoryDecision::Ready(1.0);
    }
    let (mut lo, mut hi) = (0.0_f64, 1.0_f64);
    for _ in 0..55 {
        let mid = 0.5 * (lo + hi);
        if ok(mid) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    AdvisoryDecision::Ready(lo)
}

/// One scheduled increment `(offset_ms, fraction)` in a Lab 37 step-handover plan.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HandoverStep {
    pub offset_ms: u64,
    pub fraction: f64,
}

/// Complete step-handover plan plus residual queue to carry over into subsequent decisions.
#[derive(Clone, Debug, PartialEq)]
pub struct HandoverPlan {
    pub steps: Vec<HandoverStep>,
    pub peak_extra_pkts: f64,
    pub end_residual_pkts: f64,
    pub active_until_ms: u64,
    pub extra_drain_ms: Option<f64>,
}

/// Computes the Lab 37 step-handover plan (`steps.py`) while respecting already-occupied
/// residual queue `initial_occupied_pkts` and refusing overload or missing mismatch estimates.
pub fn compute_step_handover_plan(
    point: &ServicePoint,
    tick_ms: u64,
) -> AdvisoryDecision<HandoverPlan> {
    if tick_ms == 0 {
        return AdvisoryDecision::InsufficientData("tick_ms must be >= 1");
    }
    let room = match point.available_room() {
        AdvisoryDecision::Ready(r) => r,
        AdvisoryDecision::InsufficientData(msg) => return AdvisoryDecision::InsufficientData(msg),
        AdvisoryDecision::Overloaded(msg) => return AdvisoryDecision::Overloaded(msg),
    };
    let d = point.residual_mismatch_ms.unwrap_or(0.0);
    if d <= 0.0 {
        return AdvisoryDecision::Ready(HandoverPlan {
            steps: vec![HandoverStep {
                offset_ms: 0,
                fraction: 1.0,
            }],
            peak_extra_pkts: 0.0,
            end_residual_pkts: 0.0,
            active_until_ms: 0,
            extra_drain_ms: Some(0.0),
        });
    }
    let c = point.service_pkts_per_ms;
    let r = point.offered_pkts_per_ms;
    let h = c - r;
    let step_ms = ((d / tick_ms as f64).ceil() as u64).max(1) * tick_ms;
    if h == 0.0 && r * d > room + 1e-10 {
        return AdvisoryDecision::Overloaded(
            "zero headroom cannot absorb full mismatch within room",
        );
    }
    let mut q = 0.0_f64;
    let mut peak = 0.0_f64;
    let mut left = 1.0_f64;
    let mut steps = Vec::new();
    while left > 1e-10 {
        let x = left.min(((h + (room - q) / d) / r).max(0.0));
        if x <= 1e-12 || steps.len() >= 10_000 {
            return AdvisoryDecision::Overloaded("insufficient room to complete step handover");
        }
        steps.push(HandoverStep {
            offset_ms: (steps.len() as u64) * step_ms,
            fraction: x,
        });
        left -= x;
        q = (q + (r * x - h) * d).max(0.0);
        peak = peak.max(q);
        if left > 1e-10 {
            q = (q - h * (step_ms as f64 - d)).max(0.0);
        }
    }
    let active_until_ms = steps.last().map_or(0, |s| s.offset_ms + d.ceil() as u64);
    let extra_drain_ms = if h > 0.0 {
        Some(q / h)
    } else if q <= 1e-7 {
        Some(0.0)
    } else {
        None
    };
    AdvisoryDecision::Ready(HandoverPlan {
        steps,
        peak_extra_pkts: peak,
        end_residual_pkts: q,
        active_until_ms,
        extra_drain_ms,
    })
}

/// Independent event-sweep replay matching `lab37/steps.py::replay(moves, c, r, d)`.
pub fn replay_handover_plan(
    steps: &[HandoverStep],
    c: f64,
    r: f64,
    actual_d_ms: f64,
) -> (f64, f64) {
    let mut edges: Vec<(f64, f64)> = Vec::with_capacity(steps.len() * 2);
    for st in steps {
        let t = st.offset_ms as f64;
        edges.push((t, r * st.fraction));
        edges.push((t + actual_d_ms, -r * st.fraction));
    }
    edges.sort_by(|a, b| a.0.total_cmp(&b.0));
    let mut merged: Vec<(f64, f64)> = Vec::new();
    for (t, dx) in edges {
        if let Some(last) = merged.last_mut()
            && (last.0 - t).abs() < 1e-12
        {
            last.1 += dx;
            continue;
        }
        merged.push((t, dx));
    }
    let mut last_t = 0.0_f64;
    let mut q = 0.0_f64;
    let mut load = 0.0_f64;
    let mut high = 0.0_f64;
    for (t, dx) in merged {
        q = (q + (load - (c - r)) * (t - last_t)).max(0.0);
        high = high.max(q);
        load += dx;
        last_t = t;
    }
    (high, q)
}

/// Stateful observer that carries residual queue between successive handover decisions
/// so a subsequent decision never mistakenly starts from `occupied = 0`.
#[derive(Debug, Default)]
pub struct ResidualQueueCarryover {
    residual_pkts: f64,
    last_update_ms: u64,
}

impl ResidualQueueCarryover {
    pub fn residual_at(&self, now_ms: u64, headroom_pkts_per_ms: f64) -> f64 {
        if now_ms <= self.last_update_ms || headroom_pkts_per_ms <= 0.0 {
            return self.residual_pkts;
        }
        let dt = (now_ms - self.last_update_ms) as f64;
        (self.residual_pkts - headroom_pkts_per_ms * dt).max(0.0)
    }

    pub fn record_after_plan(&mut self, completion_ms: u64, end_residual_pkts: f64) {
        self.last_update_ms = completion_ms;
        self.residual_pkts = end_residual_pkts.max(0.0);
    }
}

/// Confidence level for PR #5 panel preview telemetry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeasurementConfidence {
    High,
    Medium,
    Low,
    InsufficientData,
}

impl MeasurementConfidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::InsufficientData => "insufficient_data",
        }
    }
}

/// PR #5 panel preview contract separating user routing intent, applied policy, observed exit,
/// suggested rate, and measurement confidence so rate control can never alter pinned exits.
#[derive(Clone, Debug, PartialEq)]
pub struct PanelPreviewSnapshot {
    pub desired_route: String,
    pub applied_policy_version: u64,
    pub applied_grant_generation: u64,
    pub observed_exit_ip: Option<String>,
    pub suggested_rate_pps: Option<u64>,
    pub suggested_rate_bps: Option<u64>,
    pub measurement_confidence: MeasurementConfidence,
    pub policy_context_verified: bool,
}

impl PanelPreviewSnapshot {
    pub fn to_json(&self) -> String {
        let obs_exit = match &self.observed_exit_ip {
            Some(ip) => format!("\"{ip}\""),
            None => "null".to_string(),
        };
        let pps = self
            .suggested_rate_pps
            .map_or_else(|| "null".to_string(), |v| v.to_string());
        let bps = self
            .suggested_rate_bps
            .map_or_else(|| "null".to_string(), |v| v.to_string());
        format!(
            concat!(
                "{{\"desiredRoute\":\"{}\",\"appliedPolicyVersion\":{},\"appliedGrantGeneration\":{},",
                "\"observedExitIp\":{},\"suggestedRatePps\":{},\"suggestedRateBps\":{},",
                "\"measurementConfidence\":\"{}\",\"policyContextVerified\":{}}}"
            ),
            self.desired_route,
            self.applied_policy_version,
            self.applied_grant_generation,
            obs_exit,
            pps,
            bps,
            self.measurement_confidence.as_str(),
            self.policy_context_verified,
        )
    }
}

/// Per-packet arrival event recorded in observation mode (no payload or address stored).
#[derive(Clone, Copy, Debug)]
struct ObservedArrival {
    elapsed_ms: u64,
    bytes: u16,
}

struct ObserverInner {
    started_at: Instant,
    dir_count: u8,
    budget_pps: u64,
    budget_bps: u64,
    total_packets: u64,
    total_bytes: u64,
    // Ring of recent arrival timestamps (ms since start) and lengths (capped to 4096 entries).
    recent: VecDeque<ObservedArrival>,
    recent_max_len: usize,
    recent_evictions: u64,
    // Simulated save8r4 shadow credit state (observation-only, never delays live traffic).
    shadow_tick: u64,
    shadow_credit_pkts: u64,
    shadow_credit_bytes: u64,
    shadow_credit_earned: u64,
    shadow_credit_spent: u64,
    shadow_suppressed_signals: u64,
    shadow_emitted_signals: u64,
    shadow_insufficient_data_ticks: u64,
    last_window_pkts: u64,
    last_window_bytes: u64,
    last_window_start_ms: u64,
    observed_pps: f64,
    observed_bps: f64,
    policy_context_verified: bool,
}

/// Live zero-delay observation tap attached to `run_coordinator` when `--budget-observe` is set.
pub struct BudgetObserver {
    inner: Mutex<ObserverInner>,
}

impl BudgetObserver {
    pub fn new(
        dir_count: u8,
        budget_pps: u64,
        budget_bps: u64,
        policy_context_verified: bool,
    ) -> Self {
        Self {
            inner: Mutex::new(ObserverInner {
                started_at: Instant::now(),
                dir_count: dir_count.max(1),
                budget_pps,
                budget_bps,
                total_packets: 0,
                total_bytes: 0,
                recent: VecDeque::with_capacity(512),
                recent_max_len: 4096,
                recent_evictions: 0,
                shadow_tick: 0,
                shadow_credit_pkts: 0,
                shadow_credit_bytes: 0,
                shadow_credit_earned: 0,
                shadow_credit_spent: 0,
                shadow_suppressed_signals: 0,
                shadow_emitted_signals: 0,
                shadow_insufficient_data_ticks: 0,
                last_window_pkts: 0,
                last_window_bytes: 0,
                last_window_start_ms: 0,
                observed_pps: 0.0,
                observed_bps: 0.0,
                policy_context_verified,
            }),
        }
    }

    /// Records one outbound packet passing through `run_coordinator` WITHOUT delaying it.
    pub fn observe_outbound(&self, packet_bytes: usize) {
        let mut st = self.inner.lock().expect("budget observer lock");
        let now_ms = st.started_at.elapsed().as_millis() as u64;
        let bytes_u64 = packet_bytes as u64;
        st.total_packets += 1;
        st.total_bytes += bytes_u64;
        if st.recent.len() >= st.recent_max_len {
            st.recent.pop_front();
            st.recent_evictions += 1;
        }
        st.recent.push_back(ObservedArrival {
            elapsed_ms: now_ms,
            bytes: packet_bytes.min(u16::MAX as usize) as u16,
        });

        // Update 100ms sliding rate estimate.
        st.last_window_pkts += 1;
        st.last_window_bytes += bytes_u64;
        let dt_ms = now_ms.saturating_sub(st.last_window_start_ms);
        if dt_ms >= 100 {
            let dt_s = dt_ms as f64 / 1000.0;
            st.observed_pps = st.last_window_pkts as f64 / dt_s;
            st.observed_bps = st.last_window_bytes as f64 / dt_s;
            st.last_window_pkts = 0;
            st.last_window_bytes = 0;
            st.last_window_start_ms = now_ms;
        }

        // Shadow save8r4 observation tick (10ms grid, capped at 8 pkts / 10240 bytes per dir).
        let tick = now_ms / 10;
        let per_dir_floor_pps = (st.budget_pps / 12).max(1) / u64::from(st.dir_count);
        let per_dir_floor_bps = (st.budget_bps / 12).max(1) / u64::from(st.dir_count);
        if st.budget_pps == 0 || st.budget_bps == 0 {
            st.shadow_insufficient_data_ticks += 1;
            return;
        }
        if tick > st.shadow_tick {
            let elapsed_ticks = (tick - st.shadow_tick).min(100);
            // Earn at most 1 packet per 2 ticks (50/s for save8r4 at N=8) up to cap 8.
            let add_pkts = (elapsed_ticks / 2).min(8u64.saturating_sub(st.shadow_credit_pkts));
            st.shadow_credit_pkts += add_pkts;
            st.shadow_credit_bytes = (st.shadow_credit_bytes + add_pkts * 1280).min(8 * 1280);
            st.shadow_credit_earned += add_pkts;
            st.shadow_tick = tick;
        }

        let need = DualBudget::new(1, bytes_u64);
        let local_res = DualBudget::new(st.shadow_credit_pkts, st.shadow_credit_bytes);
        if should_suppress_demand_signal(
            need,
            local_res,
            per_dir_floor_pps as f64,
            per_dir_floor_bps as f64,
            50.0,
        ) {
            st.shadow_suppressed_signals += 1;
            if st.shadow_credit_pkts > 0 {
                st.shadow_credit_pkts -= 1;
                st.shadow_credit_bytes = st.shadow_credit_bytes.saturating_sub(bytes_u64);
                st.shadow_credit_spent += 1;
            }
        } else {
            st.shadow_emitted_signals += 1;
        }
    }

    /// Serializes observation-mode snapshot for `/status` JSON (zero user/payload fields).
    pub fn to_json(&self) -> String {
        let st = self.inner.lock().expect("budget observer lock");
        let per_dir_pps = st.budget_pps / u64::from(st.dir_count);
        let per_dir_bps = st.budget_bps / u64::from(st.dir_count);
        let confidence = if st.budget_pps == 0 || st.total_packets < 10 {
            MeasurementConfidence::InsufficientData
        } else if st.total_packets >= 100 {
            MeasurementConfidence::High
        } else {
            MeasurementConfidence::Medium
        };
        let recent_span_ms = match (st.recent.front(), st.recent.back()) {
            (Some(a), Some(b)) => b.elapsed_ms.saturating_sub(a.elapsed_ms),
            _ => 0,
        };
        let recent_avg_bytes = if st.recent.is_empty() {
            0
        } else {
            let sum: u64 = st.recent.iter().map(|r| u64::from(r.bytes)).sum();
            sum / st.recent.len() as u64
        };
        let recent_len = st.recent.len();
        let recent_cap = st.recent.capacity();
        let recent_alloc_bytes = recent_cap * std::mem::size_of::<ObservedArrival>();
        format!(
            concat!(
                "{{\"mode\":\"observation\",\"dirCount\":{},\"budgetPps\":{},\"budgetBps\":{},",
                "\"perDirSharePps\":{},\"perDirShareBps\":{},",
                "\"observedPackets\":{},\"observedBytes\":{},",
                "\"observedPps\":{:.1},\"observedBps\":{:.1},",
                "\"recentWindowSpanMs\":{},\"recentAvgBytes\":{},",
                "\"recentLen\":{},\"recentCapacity\":{},\"recentMaxLen\":{},",
                "\"recentEvictions\":{},\"recentAllocBytes\":{},",
                "\"shadowSave8r4CreditPkts\":{},\"shadowSave8r4CreditBytes\":{},",
                "\"shadowCreditEarned\":{},\"shadowCreditSpent\":{},",
                "\"shadowSuppressedSignals\":{},\"shadowEmittedSignals\":{},",
                "\"shadowInsufficientDataTicks\":{},",
                "\"measurementConfidence\":\"{}\",\"policyContextVerified\":{}}}"
            ),
            st.dir_count,
            st.budget_pps,
            st.budget_bps,
            per_dir_pps,
            per_dir_bps,
            st.total_packets,
            st.total_bytes,
            st.observed_pps,
            st.observed_bps,
            recent_span_ms,
            recent_avg_bytes,
            recent_len,
            recent_cap,
            st.recent_max_len,
            st.recent_evictions,
            recent_alloc_bytes,
            st.shadow_credit_pkts,
            st.shadow_credit_bytes,
            st.shadow_credit_earned,
            st.shadow_credit_spent,
            st.shadow_suppressed_signals,
            st.shadow_emitted_signals,
            st.shadow_insufficient_data_ticks,
            confidence.as_str(),
            st.policy_context_verified,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_handles_loss_duplicates_reordering_and_restart_together() {
        let mut coord = CoordinatorCommitmentLedger::default();
        let mut sender = SenderGrantLedger::new(1, 10);
        let cap = DualBudget::new(50, 64_000);

        // Coordinator commits tick 12 (20 pkts) and tick 11 (20 pkts) — arrives reordered!
        let g12 = coord
            .try_commit("nl-1", 0, 12, DualBudget::new(20, 25_600), cap)
            .expect("commit tick 12");
        let g11 = coord
            .try_commit("nl-1", 0, 11, DualBudget::new(20, 25_600), cap)
            .expect("commit tick 11");
        // Lost grant on tick 11 (another 30 pkts committed by coordinator, never reaches sender).
        let _lost = coord
            .try_commit("nl-1", 0, 11, DualBudget::new(30, 38_400), cap)
            .expect("commit second slice tick 11");
        // Coordinator MUST refuse to re-allocate already-promised slots on tick 11!
        assert!(
            coord
                .try_commit("nl-1", 0, 11, DualBudget::new(1, 1280), cap)
                .is_none()
        );
        assert_eq!(coord.double_alloc_prevented, 1);

        // Sender receives g12 first, then g11 (reordered), then duplicate g11.
        assert_eq!(
            sender.accept_grant(g12.clone()),
            GrantAcceptResult::Accepted
        );
        assert_eq!(
            sender.accept_grant(g11.clone()),
            GrantAcceptResult::Accepted
        );
        assert_eq!(
            sender.accept_grant(g11.clone()),
            GrantAcceptResult::DuplicateIgnored
        );
        assert_eq!(sender.granted_packets, 40);

        // Advance to tick 11: consume 15 of 20 -> 5 unused in empty queue.
        let used11 = sender.advance_and_consume(11, DualBudget::new(15, 19_200));
        assert_eq!(used11, DualBudget::new(15, 19_200));
        assert_eq!(sender.unused_empty_queue_packets, 5);

        // Late grant for tick 10 arrives at tick 11 -> discarded/burned.
        let late = GrantAssignment {
            key: GrantUnitKey {
                node_id: "nl-1".into(),
                dir_id: 0,
                scheduler_gen: 1,
                tick_id: 10,
                seq_id: 99,
            },
            allowance: DualBudget::new(7, 8960),
        };
        assert_eq!(
            sender.accept_grant(late),
            GrantAcceptResult::ExpiredDiscarded
        );
        assert_eq!(sender.burned_late_packets, 7);

        // Peer restarts at tick 12 -> local balance cleared, old gen rejected, coordinator holds back
        // pre-restart obligations until tick 15.
        sender.on_restart(2, 12);
        coord.on_peer_restart("nl-1", 0, 2, 15);
        assert_eq!(sender.pending_packets(), 0);
        assert_eq!(
            sender.accept_grant(g12),
            GrantAcceptResult::StaleGenerationRejected
        );
        // Coordinator refuses new commitments to nl-1/0 before holdback boundary (tick 15).
        assert!(
            coord
                .try_commit("nl-1", 0, 14, DualBudget::new(5, 6400), cap)
                .is_none()
        );
        let g15 = coord
            .try_commit("nl-1", 0, 15, DualBudget::new(5, 6400), cap)
            .expect("post-holdback commit");
        assert_eq!(g15.key.scheduler_gen, 2);
        assert_eq!(sender.accept_grant(g15), GrantAcceptResult::Accepted);
    }

    #[test]
    fn demand_suppression_is_dynamic_and_respects_bytes_and_deadlines() {
        // Guaranteed 100 pps = 5 pkts in 50ms + 3 reserved = 8 pkts; 8 pkts suppressed, 9 NOT.
        assert!(should_suppress_demand_signal(
            DualBudget::new(8, 8 * 1200),
            DualBudget::new(3, 3 * 1200),
            100.0,
            100.0 * 1200.0,
            50.0,
        ));
        assert!(!should_suppress_demand_signal(
            DualBudget::new(9, 9 * 1200),
            DualBudget::new(3, 3 * 1200),
            100.0,
            100.0 * 1200.0,
            50.0,
        ));
        // Tighter deadline (20ms) immediately unsuppresses the same 8 packets.
        assert!(!should_suppress_demand_signal(
            DualBudget::new(8, 8 * 1200),
            DualBudget::new(3, 3 * 1200),
            100.0,
            100.0 * 1200.0,
            20.0,
        ));
        // Packet count fits, but byte budget does not -> must NOT suppress!
        assert!(!should_suppress_demand_signal(
            DualBudget::new(4, 5600),
            DualBudget::new(4, 2000),
            0.0,
            0.0,
            50.0,
        ));
    }

    #[test]
    fn lab37_admission_and_step_plan_match_reference_python_values() {
        // Reference case from lab37/README.md and verify.py:
        // C = 4.942, R = 4.6949, d = 15, limit = 96, burst = 64, margin = 12 => room = 20.
        let p = ServicePoint {
            service_pkts_per_ms: 4.942,
            offered_pkts_per_ms: 4.6949,
            residual_mismatch_ms: Some(15.0),
            queue_limit_pkts: 96.0,
            occupied_pkts: 0.0,
            burst_envelope_pkts: 64.0,
            uncertainty_margin_pkts: 12.0,
        };
        let AdvisoryDecision::Ready(plan) = compute_step_handover_plan(&p, 10) else {
            panic!("expected feasible plan");
        };
        assert_eq!(plan.steps.last().unwrap().offset_ms, 200);
        assert!((plan.steps[0].fraction - 0.3366).abs() < 0.001);
        let half_t = plan
            .steps
            .iter()
            .scan(0.0, |acc, s| {
                *acc += s.fraction;
                Some((s.offset_ms, *acc))
            })
            .find(|(_, cum)| *cum >= 0.5)
            .unwrap()
            .0;
        assert_eq!(half_t, 60);
        assert!((plan.end_residual_pkts - 17.30).abs() < 0.05);
        // Counterexample: double delay (30ms instead of 15ms) -> ~85.97 pkts!
        let (hi_double, _) = replay_handover_plan(&plan.steps, 4.942, 4.6949, 30.0);
        assert!(hi_double > 85.97 && hi_double < 85.98, "got {hi_double}");

        // Residual queue carry-over into next decision: must wait until active_until_ms (215ms)
        // so the last pulse [200, 215] does not overlap, and carry over end_residual_pkts (17.30).
        assert_eq!(plan.active_until_ms, 215);
        let mut carry = ResidualQueueCarryover::default();
        carry.record_after_plan(plan.active_until_ms, plan.end_residual_pkts);
        let rem_after_5ms = carry.residual_at(220, 4.942 - 4.6949);
        assert!(rem_after_5ms > 16.0 && rem_after_5ms < 16.2);

        // Missing mismatch -> InsufficientData; overload -> Overloaded.
        let mut missing = p;
        missing.residual_mismatch_ms = None;
        assert!(matches!(
            compute_step_handover_plan(&missing, 10),
            AdvisoryDecision::InsufficientData(_)
        ));
        let mut overloaded = p;
        overloaded.offered_pkts_per_ms = 5.1;
        assert!(matches!(
            multi_point_admission_limit(&[overloaded], 100.0),
            AdvisoryDecision::Overloaded(_)
        ));

        // Multi-point constraint: worst of d=15 and d=60 dominates (matches admission.py::verify).
        let p15 = ServicePoint {
            offered_pkts_per_ms: 4.942,
            residual_mismatch_ms: Some(15.0),
            ..p
        };
        let p60 = ServicePoint {
            offered_pkts_per_ms: 4.942,
            residual_mismatch_ms: Some(60.0),
            ..p
        };
        let AdvisoryDecision::Ready(f_both) = multi_point_admission_limit(&[p15, p60], 0.0) else {
            panic!("expected ready");
        };
        assert!((f_both - 20.0 / (4.942 * 60.0)).abs() < 1e-8);
    }

    #[test]
    fn observer_records_packets_and_panel_preview_separates_rate_from_policy() {
        let obs = BudgetObserver::new(8, 4942, 4942 * 1280, true);
        for _ in 0..12 {
            obs.observe_outbound(1200);
        }
        let j = obs.to_json();
        assert!(j.contains("\"mode\":\"observation\""));
        assert!(j.contains("\"observedPackets\":12"));
        assert!(j.contains("\"policyContextVerified\":true"));

        let preview = PanelPreviewSnapshot {
            desired_route: "country:NL".into(),
            applied_policy_version: 17,
            applied_grant_generation: 3,
            observed_exit_ip: Some("203.0.113.11".into()),
            suggested_rate_pps: Some(4942),
            suggested_rate_bps: Some(4942 * 1280),
            measurement_confidence: MeasurementConfidence::High,
            policy_context_verified: true,
        };
        let pj = preview.to_json();
        assert!(pj.contains("\"desiredRoute\":\"country:NL\""));
        assert!(pj.contains("\"observedExitIp\":\"203.0.113.11\""));
        assert!(pj.contains("\"measurementConfidence\":\"high\""));
    }
}
