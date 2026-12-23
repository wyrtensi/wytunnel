//! Experimental Lab 38 active scheduler engine and dual packet+byte TX pacer in Rust.
//!
//! Strictly separated from personal routing policy enforcement:
//! - Routing grants are checked independently before any packet enters or leaves the queue.
//! - Tracks per-direction `(run_id, generation, seq, snapshot_tick, promised_pkts, promised_bytes)`
//!   so remaining useful work is bounded by
//!   `L = max(0, Q_snapshot - (assigned_now - assigned_at_snapshot))`
//!   deducting past and already-scheduled slots exactly once.
//! - Supports `equal`, `quiet`, `cap_quiet`, `cap`, `event`, `protect`, and `all160` modes,
//!   including prior-window adaptive reserve estimation (never tuning on the evaluation window).
//! - Provides a lightweight real-time `DualTokenPacer` (packets/s AND bytes/s) for live Rust
//!   dataplane verification strictly separated from any Python traffic generator.

use crate::l3::budget::DualBudget;
use std::collections::HashMap;
use std::time::Duration;
use tokio::time::Instant;

/// Error returned when a packet cannot ever satisfy a configured byte burst cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacerError {
    UnreachableByteBurst { pkt_bytes: usize, burst_bytes: u64 },
}

/// Experimental Lab 38 coordination mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lab38Mode {
    Equal,
    Spread,
    Quiet,
    CapQuiet,
    Cap,
    Event,
    Protect,
    All160,
}

impl Lab38Mode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Equal => "equal",
            Self::Spread => "spread",
            Self::Quiet => "quiet",
            Self::CapQuiet => "cap_quiet",
            Self::Cap => "cap",
            Self::Event => "event",
            Self::Protect => "protect",
            Self::All160 => "all160",
        }
    }
}

/// Queue snapshot report sent from a direction sender to the bridge coordinator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueSnapshotReport {
    pub run_id: u64,
    pub dir_id: u16,
    pub generation: u64,
    pub seq: u64,
    pub snapshot_tick: u64,
    pub depth: DualBudget,
}

/// Sealed grant emitted by the coordinator for one future execution tick.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledSlotGrant {
    pub run_id: u64,
    pub dir_id: u16,
    pub generation: u64,
    pub grant_seq: u64,
    pub target_tick: u64,
    pub allowance: DualBudget,
}

/// Per-direction state held by the Lab 38 bridge coordinator.
#[derive(Clone, Debug)]
struct DirCoordState {
    run_id: u64,
    generation: u64,
    delay_ticks: u64,
    last_report: Option<QueueSnapshotReport>,
    /// Monotonic prefix count of ALL assigned budget (guaranteed floor + flex) indexed by tick.
    /// Kept as a bounded ring of recent ticks so `assigned_at(snapshot_tick)` is O(1).
    assigned_prefix: HashMap<u64, DualBudget>,
    total_assigned: DualBudget,
    /// Monotonic grant sequence for idempotent sender deduplication.
    next_grant_seq: u64,
    /// Optional out-of-sample prior-window demand estimate (packets/sec) for adaptive `protect`.
    prior_window_demand_pps: Option<u64>,
    /// Holdback tick after restart/cancellation during which pre-restart obligations expire.
    holdback_until_tick: u64,
}

impl DirCoordState {
    fn new(run_id: u64, generation: u64, delay_ticks: u64) -> Self {
        let mut assigned_prefix = HashMap::new();
        assigned_prefix.insert(0, DualBudget::ZERO);
        Self {
            run_id,
            generation,
            delay_ticks,
            last_report: None,
            assigned_prefix,
            total_assigned: DualBudget::ZERO,
            next_grant_seq: 0,
            prior_window_demand_pps: None,
            holdback_until_tick: 0,
        }
    }

    fn assigned_at(&self, tick: u64) -> DualBudget {
        if let Some(&v) = self.assigned_prefix.get(&tick) {
            return v;
        }
        // Fallback to closest known earlier tick if older than retention window.
        self.assigned_prefix
            .iter()
            .filter(|&(&t, _)| t <= tick)
            .max_by_key(|&(&t, _)| t)
            .map_or(DualBudget::ZERO, |(_, &v)| v)
    }

    fn record_assigned(&mut self, tick: u64, delta: DualBudget) {
        self.total_assigned = self.total_assigned.saturating_add(delta);
        self.assigned_prefix.insert(tick, self.total_assigned);
        if self.assigned_prefix.len() > 512 {
            let cutoff = tick.saturating_sub(256);
            self.assigned_prefix.retain(|&t, _| t >= cutoff);
        }
    }
}

/// Outcome of submitting a queue snapshot report to [`Lab38Coordinator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportAcceptStatus {
    Accepted,
    DuplicateOrOutOfOrderIgnored,
    WrongRunOrGenerationRejected,
    StaleSnapshotRejected,
}

/// Bridge-side Lab 38 coordinator implementing bounded remaining-work capping (`cap_quiet`, `cap`,
/// `event`, `protect`, `all160`) with dual packet+byte budgets and strict causality/idempotency.
#[derive(Debug)]
pub struct Lab38Coordinator {
    mode: Lab38Mode,
    run_id: u64,
    n_dirs: u16,
    base_floor_pps: u64,
    protect_extra_pps: u64,
    max_report_age_extra_ticks: u64,
    rr_cursor: usize,
    dirs: Vec<DirCoordState>,
    pub accepted_reports: u64,
    pub duplicate_reports_ignored: u64,
    pub stale_reports_rejected: u64,
    pub grants_issued: u64,
    pub cancelled_generations: u64,
}

impl Lab38Coordinator {
    pub fn new(
        mode: Lab38Mode,
        run_id: u64,
        dir_delays_ticks: &[u64],
        base_floor_pps: u64,
    ) -> Self {
        let dirs = dir_delays_ticks
            .iter()
            .map(|&d| DirCoordState::new(run_id, 1, d.max(1)))
            .collect::<Vec<_>>();
        Self {
            mode,
            run_id,
            n_dirs: dirs.len() as u16,
            base_floor_pps,
            protect_extra_pps: 60, // 100 + 60 = 160 for slow dirs in default protect, overridable from prior window
            max_report_age_extra_ticks: 5,
            rr_cursor: 0,
            dirs,
            accepted_reports: 0,
            duplicate_reports_ignored: 0,
            stale_reports_rejected: 0,
            grants_issued: 0,
            cancelled_generations: 0,
        }
    }

    /// Sets out-of-sample prior-window demand estimate for `dir_id` (evaluated on the NEXT window,
    /// never tuned on the same window being scored).
    pub fn set_prior_window_demand_pps(&mut self, dir_id: u16, demand_pps: Option<u64>) {
        if let Some(d) = self.dirs.get_mut(usize::from(dir_id)) {
            d.prior_window_demand_pps = demand_pps;
        }
    }

    /// Handles sender cancellation, policy revocation, owner change, or process restart:
    /// bumps generation, invalidates any prior queue snapshot, and holds back new flex grants
    /// until `holdback_until_tick` so unacknowledged pre-restart obligations cannot double-allocate.
    pub fn invalidate_direction(
        &mut self,
        dir_id: u16,
        new_generation: u64,
        holdback_until_tick: u64,
    ) {
        if let Some(d) = self.dirs.get_mut(usize::from(dir_id)) {
            if new_generation > d.generation {
                d.generation = new_generation;
            } else {
                d.generation += 1;
            }
            d.last_report = None;
            d.holdback_until_tick = holdback_until_tick;
            self.cancelled_generations += 1;
        }
    }

    /// Accepts a queue snapshot report idempotently:
    /// - Rejects mismatched `run_id` or older `generation`.
    /// - Ignores duplicates and out-of-order older `seq`.
    /// - Rejects snapshots older than `delay_ticks + max_report_age_extra_ticks`.
    pub fn on_report(
        &mut self,
        report: QueueSnapshotReport,
        current_tick: u64,
    ) -> ReportAcceptStatus {
        let Some(dir) = self.dirs.get_mut(usize::from(report.dir_id)) else {
            return ReportAcceptStatus::WrongRunOrGenerationRejected;
        };
        if report.run_id != self.run_id || report.generation != dir.generation {
            self.stale_reports_rejected += 1;
            return ReportAcceptStatus::WrongRunOrGenerationRejected;
        }
        if let Some(ref prev) = dir.last_report
            && report.seq <= prev.seq
        {
            self.duplicate_reports_ignored += 1;
            return ReportAcceptStatus::DuplicateOrOutOfOrderIgnored;
        }
        let max_age = dir.delay_ticks + self.max_report_age_extra_ticks;
        if current_tick.saturating_sub(report.snapshot_tick) >= max_age {
            self.stale_reports_rejected += 1;
            return ReportAcceptStatus::StaleSnapshotRejected;
        }
        dir.last_report = Some(report);
        self.accepted_reports += 1;
        ReportAcceptStatus::Accepted
    }

    /// Computes remaining useful work `L = max(0, Q_snapshot - (assigned_now - assigned_at_snapshot))`
    /// in BOTH packets and bytes for `dir_id` at `current_tick`.
    pub fn remaining_useful_work(&self, dir_id: u16, current_tick: u64) -> DualBudget {
        let Some(dir) = self.dirs.get(usize::from(dir_id)) else {
            return DualBudget::ZERO;
        };
        if current_tick < dir.holdback_until_tick {
            return DualBudget::ZERO;
        }
        let Some(ref rep) = dir.last_report else {
            return DualBudget::ZERO;
        };
        if rep.generation != dir.generation || rep.run_id != dir.run_id {
            return DualBudget::ZERO;
        }
        let age = current_tick.saturating_sub(rep.snapshot_tick);
        let max_age = dir.delay_ticks + self.max_report_age_extra_ticks;
        if age >= max_age {
            return DualBudget::ZERO;
        }
        let assigned_since = dir
            .total_assigned
            .saturating_sub(dir.assigned_at(rep.snapshot_tick));
        rep.depth.saturating_sub(assigned_since)
    }

    /// Computes guaranteed per-tick reserve for `dir_id` (deducted from the shared total budget).
    fn guaranteed_slots_for_tick(&self, dir_id: u16, tick: u64, avg_pkt_bytes: u64) -> DualBudget {
        let Some(dir) = self.dirs.get(usize::from(dir_id)) else {
            return DualBudget::ZERO;
        };
        let pps = match self.mode {
            Lab38Mode::Equal => 0,
            Lab38Mode::All160 => self.base_floor_pps + self.protect_extra_pps,
            Lab38Mode::Protect if dir.delay_ticks > 8 => {
                // Use prior-window demand estimate when available; fall back conservatively to
                // base_floor_pps under uncertainty instead of blindly over-reserving.
                match dir.prior_window_demand_pps {
                    Some(est) => self
                        .base_floor_pps
                        .max(est.min(self.base_floor_pps + self.protect_extra_pps)),
                    None => self.base_floor_pps,
                }
            }
            _ => self.base_floor_pps,
        };
        if pps == 0 {
            return DualBudget::ZERO;
        }
        // 10ms tick (100 Hz) deterministic Bresenham-style integer allocation.
        let v = tick + u64::from(dir_id);
        let pkts = ((v + 1) * pps / 100).saturating_sub(v * pps / 100);
        DualBudget::new(pkts, pkts.saturating_mul(avg_pkt_bytes))
    }

    /// Runs one 10ms coordination tick and emits sealed [`ScheduledSlotGrant`]s strictly within
    /// `tick_capacity` (both packets and bytes).
    pub fn schedule_tick(
        &mut self,
        current_tick: u64,
        tick_capacity: DualBudget,
        avg_pkt_bytes: u64,
    ) -> Vec<ScheduledSlotGrant> {
        let n = usize::from(self.n_dirs);
        if n == 0 {
            return Vec::new();
        }
        let mut remaining_cap = tick_capacity;
        let mut grants = Vec::new();

        if self.mode == Lab38Mode::Equal {
            let base_p = tick_capacity.packets / n as u64;
            let rem_p = (tick_capacity.packets % n as u64) as usize;
            for step in 0..n {
                let i = (self.rr_cursor + step) % n;
                let pkts = base_p + u64::from(step < rem_p);
                if pkts == 0 {
                    continue;
                }
                let allow = DualBudget::new(pkts, (pkts * avg_pkt_bytes).min(remaining_cap.bytes));
                remaining_cap = remaining_cap.saturating_sub(allow);
                let dir = &mut self.dirs[i];
                dir.record_assigned(current_tick, allow);
                dir.next_grant_seq += 1;
                self.grants_issued += 1;
                grants.push(ScheduledSlotGrant {
                    run_id: self.run_id,
                    dir_id: i as u16,
                    generation: dir.generation,
                    grant_seq: dir.next_grant_seq,
                    target_tick: current_tick + dir.delay_ticks,
                    allowance: allow,
                });
            }
            self.rr_cursor = (self.rr_cursor + 1) % n;
            return grants;
        }

        // 1) Deduct guaranteed floor slots from the shared budget first.
        let mut per_dir_grant = vec![DualBudget::ZERO; n];
        for (i, slot) in per_dir_grant.iter_mut().enumerate() {
            let g = self.guaranteed_slots_for_tick(i as u16, current_tick, avg_pkt_bytes);
            let actual = DualBudget::new(
                g.packets.min(remaining_cap.packets),
                g.bytes.min(remaining_cap.bytes),
            );
            remaining_cap = remaining_cap.saturating_sub(actual);
            *slot = actual;
            self.dirs[i].record_assigned(current_tick, actual);
        }

        // 2) Compute remaining useful flex demand L_i for each direction.
        let mut rem_need = vec![DualBudget::ZERO; n];
        for (i, need) in rem_need.iter_mut().enumerate() {
            let l = self.remaining_useful_work(i as u16, current_tick);
            *need = match self.mode {
                Lab38Mode::Spread | Lab38Mode::Quiet => {
                    if self.dirs[i].last_report.is_some()
                        && current_tick >= self.dirs[i].holdback_until_tick
                    {
                        DualBudget::new(u64::MAX / 4, u64::MAX / 4)
                    } else {
                        DualBudget::ZERO
                    }
                }
                _ => l,
            };
        }

        // 3) Distribute flexible capacity round-robin strictly bounded by `rem_need` (no wasted over-grants).
        while remaining_cap.packets > 0 && remaining_cap.bytes >= avg_pkt_bytes {
            let mut allocated_any = false;
            for _ in 0..n {
                let i = self.rr_cursor;
                self.rr_cursor = (self.rr_cursor + 1) % n;
                if rem_need[i].packets > 0 && rem_need[i].bytes > 0 {
                    let b = avg_pkt_bytes
                        .min(rem_need[i].bytes)
                        .min(remaining_cap.bytes);
                    let add = DualBudget::new(1, b);
                    per_dir_grant[i] = per_dir_grant[i].saturating_add(add);
                    rem_need[i] = rem_need[i].saturating_sub(add);
                    remaining_cap = remaining_cap.saturating_sub(add);
                    self.dirs[i].record_assigned(current_tick, add);
                    allocated_any = true;
                    break;
                }
            }
            if !allocated_any {
                break;
            }
        }

        for (i, allow) in per_dir_grant.into_iter().enumerate() {
            if allow.packets == 0 {
                continue;
            }
            let dir = &mut self.dirs[i];
            dir.next_grant_seq += 1;
            self.grants_issued += 1;
            grants.push(ScheduledSlotGrant {
                run_id: self.run_id,
                dir_id: i as u16,
                generation: dir.generation,
                grant_seq: dir.next_grant_seq,
                target_tick: current_tick + dir.delay_ticks,
                allowance: allow,
            });
        }
        grants
    }
}

/// Live Rust dataplane dual token-bucket pacer enforcing BOTH packets/s AND bytes/s limits.
/// Used for opt-in active Rust pacing verification (`--l3-tx-pace-pps` / `--l3-tx-pace-bps`),
/// strictly separated from Python traffic generators.
#[derive(Debug)]
pub struct DualTokenPacer {
    rate_pps: f64,
    rate_bps: f64,
    burst_pkts: f64,
    burst_bytes: f64,
    tokens_pkts: f64,
    tokens_bytes: f64,
    last_refill: Instant,
}

impl DualTokenPacer {
    pub fn new(rate_pps: u64, rate_bps: u64, burst_pkts: u64) -> Self {
        Self::new_with_burst_bytes(rate_pps, rate_bps, burst_pkts, 0)
    }

    pub fn new_with_burst_bytes(
        rate_pps: u64,
        rate_bps: u64,
        burst_pkts: u64,
        burst_bytes: u64,
    ) -> Self {
        let bp = burst_pkts.max(1) as f64;
        let bb = if burst_bytes > 0 {
            burst_bytes as f64
        } else {
            (burst_pkts.max(1) * 1500) as f64
        };
        Self {
            rate_pps: rate_pps as f64,
            rate_bps: rate_bps as f64,
            burst_pkts: bp,
            burst_bytes: bb,
            tokens_pkts: bp,
            tokens_bytes: bb,
            last_refill: Instant::now(),
        }
    }

    pub fn burst_pkts(&self) -> f64 {
        self.burst_pkts
    }

    pub fn burst_bytes(&self) -> f64 {
        self.burst_bytes
    }

    pub fn rate_pps(&self) -> f64 {
        self.rate_pps
    }

    pub fn rate_bps(&self) -> f64 {
        self.rate_bps
    }

    fn refill(&mut self, now: Instant) {
        let dt = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if dt > 0.0 {
            if self.rate_pps > 0.0 {
                self.tokens_pkts = (self.tokens_pkts + self.rate_pps * dt).min(self.burst_pkts);
            }
            if self.rate_bps > 0.0 {
                self.tokens_bytes = (self.tokens_bytes + self.rate_bps * dt).min(self.burst_bytes);
            }
            self.last_refill = now;
        }
    }

    /// Checks whether `pkt_bytes` can be dispatched at `now` WITHOUT debiting tokens yet.
    /// Returns `Err(PacerError::UnreachableByteBurst)` if `rate_bps > 0` and `pkt_bytes > burst_bytes`
    /// so callers never enter an infinite wait loop.
    pub fn peek_wait(
        &mut self,
        pkt_bytes: usize,
        now: Instant,
    ) -> Result<Option<Duration>, PacerError> {
        if self.rate_bps > 0.0 && (pkt_bytes as f64) > self.burst_bytes {
            return Err(PacerError::UnreachableByteBurst {
                pkt_bytes,
                burst_bytes: self.burst_bytes as u64,
            });
        }
        self.refill(now);
        let b = pkt_bytes as f64;
        let need_p = if self.rate_pps > 0.0 && self.tokens_pkts < 1.0 {
            (1.0 - self.tokens_pkts) / self.rate_pps
        } else {
            0.0
        };
        let need_b = if self.rate_bps > 0.0 && self.tokens_bytes < b {
            (b - self.tokens_bytes) / self.rate_bps
        } else {
            0.0
        };
        let wait_s = need_p.max(need_b);
        if wait_s > 0.0 {
            Ok(Some(Duration::from_secs_f64(wait_s)))
        } else {
            Ok(None)
        }
    }

    /// Debits packet and byte tokens exactly once after authorization succeeds.
    pub fn debit_now(&mut self, pkt_bytes: usize, now: Instant) -> Result<(), PacerError> {
        if self.rate_bps > 0.0 && (pkt_bytes as f64) > self.burst_bytes {
            return Err(PacerError::UnreachableByteBurst {
                pkt_bytes,
                burst_bytes: self.burst_bytes as u64,
            });
        }
        self.refill(now);
        if self.rate_pps > 0.0 {
            self.tokens_pkts = (self.tokens_pkts - 1.0).max(0.0);
        }
        if self.rate_bps > 0.0 {
            self.tokens_bytes = (self.tokens_bytes - pkt_bytes as f64).max(0.0);
        }
        Ok(())
    }

    /// Returns `None` if the packet can be dispatched immediately (and debits tokens),
    /// or `Some(wait_duration)` indicating how long the caller must wait before re-checking.
    pub fn check_and_debit(&mut self, pkt_bytes: usize, now: Instant) -> Option<Duration> {
        match self.peek_wait(pkt_bytes, now) {
            Ok(Some(wait)) => Some(wait),
            Ok(None) => {
                let _ = self.debit_now(pkt_bytes, now);
                None
            }
            Err(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_quiet_deducts_assigned_exactly_once_and_never_over_grants() {
        let mut coord = Lab38Coordinator::new(Lab38Mode::CapQuiet, 42, &[5, 5, 5, 5], 100);
        // Dir 0 reports Q=8 packets (9600 bytes) at tick 10.
        let st = coord.on_report(
            QueueSnapshotReport {
                run_id: 42,
                dir_id: 0,
                generation: 1,
                seq: 1,
                snapshot_tick: 10,
                depth: DualBudget::new(8, 8 * 1200),
            },
            15,
        );
        assert_eq!(st, ReportAcceptStatus::Accepted);

        // Tick 15 has capacity 50 pkts, but dir 0 must receive AT MOST 8 total (1 floor + 7 flex)!
        let g15 = coord.schedule_tick(15, DualBudget::new(50, 50 * 1200), 1200);
        let d0_15 = g15
            .iter()
            .find(|g| g.dir_id == 0)
            .unwrap()
            .allowance
            .packets;
        assert_eq!(d0_15, 8);

        // Next tick (16) with no new arrival: remaining useful work L MUST be 0 (no wasted flex!).
        assert_eq!(coord.remaining_useful_work(0, 16), DualBudget::ZERO);
        let g16 = coord.schedule_tick(16, DualBudget::new(50, 50 * 1200), 1200);
        let d0_16 = g16
            .iter()
            .find(|g| g.dir_id == 0)
            .map_or(0, |g| g.allowance.packets);
        // Only the 1 guaranteed floor slot, ZERO wasted flex!
        assert_eq!(d0_16, 1);
    }

    #[test]
    fn coordinator_handles_all_seven_faults_from_next_md() {
        // Tests: duplicates, gaps, reordering, lost report, lost grant, delay, restart/cancellation.
        let mut coord = Lab38Coordinator::new(Lab38Mode::Event, 99, &[5, 11], 100);

        // 1. Gap in seq (seq=5 arrives first; seq=1..4 were lost reports) -> accepted cleanly.
        assert_eq!(
            coord.on_report(
                QueueSnapshotReport {
                    run_id: 99,
                    dir_id: 0,
                    generation: 1,
                    seq: 5,
                    snapshot_tick: 10,
                    depth: DualBudget::new(20, 24_000),
                },
                15,
            ),
            ReportAcceptStatus::Accepted
        );
        // 2. Duplicate seq=5 and 3. Reordered older seq=3 -> ignored without raising limit.
        assert_eq!(
            coord.on_report(
                QueueSnapshotReport {
                    run_id: 99,
                    dir_id: 0,
                    generation: 1,
                    seq: 5,
                    snapshot_tick: 10,
                    depth: DualBudget::new(999, 999_000),
                },
                15,
            ),
            ReportAcceptStatus::DuplicateOrOutOfOrderIgnored
        );
        assert_eq!(
            coord.on_report(
                QueueSnapshotReport {
                    run_id: 99,
                    dir_id: 0,
                    generation: 1,
                    seq: 3,
                    snapshot_tick: 10,
                    depth: DualBudget::new(999, 999_000),
                },
                15,
            ),
            ReportAcceptStatus::DuplicateOrOutOfOrderIgnored
        );
        assert_eq!(coord.remaining_useful_work(0, 15).packets, 20);

        // 4. Lost grant: tick 15 commits 12 pkts to dir 0; even if sender never received it,
        //    remaining work drops to 8 (promised slots are NEVER double-allocated).
        let _lost = coord.schedule_tick(15, DualBudget::new(13, 13 * 1200), 1200);
        assert!(coord.remaining_useful_work(0, 16).packets <= 8);

        // 5. Delayed stale snapshot (age >= delay + 5 = 10) -> rejected.
        assert_eq!(
            coord.on_report(
                QueueSnapshotReport {
                    run_id: 99,
                    dir_id: 0,
                    generation: 1,
                    seq: 6,
                    snapshot_tick: 10,
                    depth: DualBudget::new(50, 60_000),
                },
                20,
            ),
            ReportAcceptStatus::StaleSnapshotRejected
        );

        // 6. Cancellation / restart bumps generation to 2 with holdback until tick 26.
        coord.invalidate_direction(0, 2, 26);
        // Old generation report is rejected; remaining work is 0 during holdback!
        assert_eq!(
            coord.on_report(
                QueueSnapshotReport {
                    run_id: 99,
                    dir_id: 0,
                    generation: 1,
                    seq: 7,
                    snapshot_tick: 21,
                    depth: DualBudget::new(50, 60_000),
                },
                22,
            ),
            ReportAcceptStatus::WrongRunOrGenerationRejected
        );
        assert_eq!(
            coord.on_report(
                QueueSnapshotReport {
                    run_id: 99,
                    dir_id: 0,
                    generation: 2,
                    seq: 1,
                    snapshot_tick: 22,
                    depth: DualBudget::new(10, 12_000),
                },
                23,
            ),
            ReportAcceptStatus::Accepted
        );
        // Still held back at tick 25 -> 0 remaining work; active at tick 26 -> 10!
        assert_eq!(coord.remaining_useful_work(0, 25).packets, 0);
        assert_eq!(coord.remaining_useful_work(0, 26).packets, 10);
    }

    #[test]
    fn protect_uses_prior_window_estimate_and_falls_back_when_uncertain() {
        let mut coord = Lab38Coordinator::new(Lab38Mode::Protect, 7, &[5, 11], 100);
        // Without prior-window data (uncertain), slow dir 1 stays at safe base floor (100 pps = 10 pkts / 10 ticks).
        let mut sum_uncertain = 0;
        for t in 0..10 {
            sum_uncertain += coord.guaranteed_slots_for_tick(1, t, 1200).packets;
        }
        assert_eq!(sum_uncertain, 10);

        // With prior-window estimate of 160 pps, slow dir 1 gets 16 pkts / 10 ticks while fast dir 0 keeps 10.
        coord.set_prior_window_demand_pps(1, Some(160));
        let mut sum_slow = 0;
        let mut sum_fast = 0;
        for t in 0..10 {
            sum_fast += coord.guaranteed_slots_for_tick(0, t, 1200).packets;
            sum_slow += coord.guaranteed_slots_for_tick(1, t, 1200).packets;
        }
        assert_eq!(sum_fast, 10);
        assert_eq!(sum_slow, 16);
    }

    #[test]
    fn dual_token_pacer_enforces_both_packet_and_byte_limits() {
        let t0 = Instant::now();
        let mut pacer = DualTokenPacer::new(1000, 100_000, 1); // 1000 pps, 100 KB/s (tight byte limit!)
        // First 1200B packet fits in burst (1500B).
        assert!(pacer.check_and_debit(1200, t0).is_none());
        // Immediate second 1200B packet must wait ~9ms due to byte limit (not just 1ms packet limit!).
        let wait = pacer.check_and_debit(1200, t0).expect("must wait");
        assert!(wait >= Duration::from_millis(8), "wait was {wait:?}");
    }

    #[test]
    fn dual_token_pacer_rejects_unreachable_byte_burst_without_infinite_wait() {
        let t0 = Instant::now();
        for bb in [1u64, 1279u64] {
            let mut pacer = DualTokenPacer::new_with_burst_bytes(5000, 600_000, 8, bb);
            assert_eq!(
                pacer.peek_wait(1280, t0),
                Err(PacerError::UnreachableByteBurst {
                    pkt_bytes: 1280,
                    burst_bytes: bb,
                })
            );
        }
        for bb in [0u64, 1280u64, 9600u64] {
            let mut pacer = DualTokenPacer::new_with_burst_bytes(5000, 600_000, 8, bb);
            assert_eq!(pacer.peek_wait(1280, t0), Ok(None));
        }
    }
}
