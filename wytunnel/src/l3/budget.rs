//! Bridge budget observer and dual-dimension (packets + bytes) budget primitives.
//!
//! Design invariants:
//! - Observation mode NEVER delays packets, NEVER alters routes, and NEVER changes wire format.
//! - Traffic budgets (packets and bytes) are strictly independent of personal routing grants:
//!   budget credit cannot change a pinned exit IP, country, or owner.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Instant;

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

/// Confidence level for observation telemetry.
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
                last_window_pkts: 0,
                last_window_bytes: 0,
                last_window_start_ms: 0,
                observed_pps: 0.0,
                observed_bps: 0.0,
                policy_context_verified,
            }),
        }
    }

    /// Returns `(used, cap)` occupancy of the bounded observation ring buffer.
    pub fn occupancy(&self) -> (usize, usize) {
        let st = self.inner.lock().expect("budget observer lock");
        (st.recent.len(), st.recent_max_len)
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
            confidence.as_str(),
            st.policy_context_verified,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_budget_arithmetic_and_cover() {
        let a = DualBudget::new(10, 12_000);
        let b = DualBudget::new(4, 4_800);
        assert!(a.can_cover(b));
        assert!(!b.can_cover(a));
        assert_eq!(a.saturating_sub(b), DualBudget::new(6, 7_200));
        assert_eq!(b.saturating_sub(a), DualBudget::ZERO);
        assert_eq!(a.saturating_add(b), DualBudget::new(14, 16_800));
    }

    #[test]
    fn observer_records_packets_and_bounds_ring_occupancy() {
        let obs = BudgetObserver::new(8, 4942, 4942 * 1280, true);
        assert_eq!(obs.occupancy(), (0, 4096));
        for _ in 0..12 {
            obs.observe_outbound(1200);
        }
        assert_eq!(obs.occupancy(), (12, 4096));
        let j = obs.to_json();
        assert!(j.contains("\"mode\":\"observation\""));
        assert!(j.contains("\"observedPackets\":12"));
        assert!(j.contains("\"policyContextVerified\":true"));

        for _ in 0..4200 {
            obs.observe_outbound(600);
        }
        assert_eq!(obs.occupancy(), (4096, 4096));
        assert!(obs.to_json().contains("\"recentEvictions\":116"));
    }
}
