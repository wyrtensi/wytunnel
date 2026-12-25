//! Dual packet+byte TX pacer for the L3 Rust dataplane.
//!
//! Strictly separated from personal routing policy enforcement:
//! - Routing grants are checked independently before any packet enters or leaves the queue.
//! - Enforces BOTH packets/s AND bytes/s token-bucket limits (`--l3-tx-pace-pps` /
//!   `--l3-tx-pace-bps`), with optional runtime dynamic PPS ceiling clamping.

use std::time::Duration;
use tokio::time::Instant;

/// Error returned when a packet cannot ever satisfy a configured byte burst cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacerError {
    UnreachableByteBurst { pkt_bytes: usize, burst_bytes: u64 },
}

/// Live Rust dataplane dual token-bucket pacer enforcing BOTH packets/s AND bytes/s limits.
#[derive(Debug)]
pub struct DualTokenPacer {
    configured_rate_pps: f64,
    dynamic_ceiling_pps: u64,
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
        let cfg_pps = rate_pps as f64;
        Self {
            configured_rate_pps: cfg_pps,
            dynamic_ceiling_pps: 0,
            rate_pps: cfg_pps,
            rate_bps: rate_bps as f64,
            burst_pkts: bp,
            burst_bytes: bb,
            tokens_pkts: bp,
            tokens_bytes: bb,
            last_refill: Instant::now(),
        }
    }

    /// Sets or clears a runtime dynamic PPS ceiling.
    ///
    /// - `pps == 0`: removes the dynamic ceiling (restores `configured_rate_pps`).
    /// - `pps > 0`: clamps effective PPS rate to `min(configured_pps_or_inf, pps)`.
    pub fn set_dynamic_ceiling_pps(&mut self, pps: u64) {
        let prev_effective = self.rate_pps;
        self.dynamic_ceiling_pps = pps;
        self.rate_pps = if pps == 0 {
            self.configured_rate_pps
        } else if self.configured_rate_pps > 0.0 {
            self.configured_rate_pps.min(pps as f64)
        } else {
            pps as f64
        };
        // When transitioning PPS pacing from disabled to enabled (or back to disabled),
        // reset packet tokens to the configured burst so stale 0-token state never lingers.
        if (prev_effective == 0.0 && self.rate_pps > 0.0) || self.rate_pps == 0.0 {
            self.tokens_pkts = self.burst_pkts;
        }
    }

    pub fn dynamic_ceiling_pps(&self) -> u64 {
        self.dynamic_ceiling_pps
    }

    pub fn configured_rate_pps(&self) -> f64 {
        self.configured_rate_pps
    }

    pub fn burst_pkts(&self) -> f64 {
        self.burst_pkts
    }

    /// Updates the packet burst ceiling (clamping currently accrued tokens if reduced).
    pub fn set_burst_pkts(&mut self, burst_pkts: u64) {
        let bp = burst_pkts.max(1) as f64;
        self.burst_pkts = bp;
        if self.tokens_pkts > bp {
            self.tokens_pkts = bp;
        }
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

    #[test]
    fn set_dynamic_ceiling_pps_clamps_restores_and_supports_unlimited_base() {
        let t0 = Instant::now();
        let mut pacer = DualTokenPacer::new(1000, 0, 1);
        assert_eq!(pacer.rate_pps(), 1000.0);

        // Ceiling above configured rate does NOT exceed configured rate.
        pacer.set_dynamic_ceiling_pps(5000);
        assert_eq!(pacer.rate_pps(), 1000.0);
        assert_eq!(pacer.dynamic_ceiling_pps(), 5000);

        // Ceiling below configured rate clamps effective rate to 100 pps (10ms spacing).
        pacer.set_dynamic_ceiling_pps(100);
        assert_eq!(pacer.rate_pps(), 100.0);
        assert!(pacer.check_and_debit(200, t0).is_none());
        let wait_clamped = pacer.check_and_debit(200, t0).expect("must wait at 100pps");
        assert!(
            wait_clamped >= Duration::from_millis(9) && wait_clamped <= Duration::from_millis(11),
            "expected ~10ms wait at 100pps, got {wait_clamped:?}"
        );

        // Clearing ceiling (0) restores configured 1000 pps (1ms spacing).
        pacer.set_dynamic_ceiling_pps(0);
        assert_eq!(pacer.rate_pps(), 1000.0);
        let wait_restored = pacer
            .peek_wait(200, t0)
            .unwrap()
            .expect("still 0 tokens at t0");
        assert!(
            wait_restored <= Duration::from_millis(2),
            "expected ~1ms wait at restored 1000pps, got {wait_restored:?}"
        );

        // Base pacer with configured_pps == 0 (inf): setting dynamic ceiling activates PPS pacing.
        let mut inf_pacer = DualTokenPacer::new(0, 0, 1);
        assert_eq!(inf_pacer.rate_pps(), 0.0);
        assert!(inf_pacer.check_and_debit(200, t0).is_none());
        assert!(inf_pacer.check_and_debit(200, t0).is_none());

        inf_pacer.set_dynamic_ceiling_pps(200); // 5ms spacing
        assert_eq!(inf_pacer.rate_pps(), 200.0);
        assert!(inf_pacer.check_and_debit(200, t0).is_none());
        let wait_inf = inf_pacer
            .check_and_debit(200, t0)
            .expect("must pace under dynamic ceiling");
        assert!(
            wait_inf >= Duration::from_millis(4) && wait_inf <= Duration::from_millis(6),
            "expected ~5ms wait at 200pps, got {wait_inf:?}"
        );

        // Removing ceiling restores unlimited (0).
        inf_pacer.set_dynamic_ceiling_pps(0);
        assert_eq!(inf_pacer.rate_pps(), 0.0);
        assert!(inf_pacer.check_and_debit(200, t0).is_none());
    }
}
