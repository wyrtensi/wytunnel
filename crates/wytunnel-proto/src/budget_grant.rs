//! Compact inbound rate/window budget grant wire codec and risk-bounded grant calculation.

/// Wire length in bytes of an encoded [`InboundGrant`].
pub const INBOUND_GRANT_WIRE_LEN: usize = 4;

/// Maximum representable rate in packets per second on the 4-byte wire format (`u16::MAX * 10`).
pub const MAX_GRANT_RATE_PPS: u32 = (u16::MAX as u32) * 10;

/// Compact per-sender inbound rate and burst-window grant carried on the wire.
///
/// Wire encoding (4 bytes big-endian):
/// - bytes `[0..2]`: `rate_div10: u16` (`(rate_pps / 10).min(u16::MAX as u32) as u16`)
/// - bytes `[2..4]`: `window_pkts: u16`
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InboundGrant {
    pub rate_pps: u32,
    pub window_pkts: u16,
}

impl InboundGrant {
    /// Encodes the grant into a 4-byte big-endian wire representation.
    pub const fn to_be_bytes(&self) -> [u8; 4] {
        let scaled = self.rate_pps / 10;
        let clamped = if scaled > u16::MAX as u32 {
            u16::MAX
        } else {
            scaled as u16
        };
        let r = clamped.to_be_bytes();
        let w = self.window_pkts.to_be_bytes();
        [r[0], r[1], w[0], w[1]]
    }

    /// Decodes a grant from its 4-byte big-endian wire representation.
    pub const fn from_be_bytes(bytes: [u8; 4]) -> Self {
        let rate_div10 = u16::from_be_bytes([bytes[0], bytes[1]]);
        let window_pkts = u16::from_be_bytes([bytes[2], bytes[3]]);
        Self {
            rate_pps: (rate_div10 as u32) * 10,
            window_pkts,
        }
    }
}

/// Computes a per-sender risk-bounded [`InboundGrant`] from aggregate capacity and feedback RTT.
///
/// Formula:
/// - `r_total = min(max_pps, min_safe_pps + floor(target_queue_headroom_pkts * 1000 / max(feedback_rtt_ms, 1)))`
/// - `per_sender_pps`: `r_total / max(active_senders, 1)` rounded down to a 10-pps step and
///   clamped to `u16::MAX * 10` so it encodes losslessly in the 4-byte wire format without
///   exceeding the risk-bounded total rate.
/// - `window_pkts = clamp(floor(per_sender_pps * max(feedback_rtt_ms, 1) / 1000) + floor(target_queue_headroom_pkts / max(active_senders, 1)), 1, u16::MAX)`
pub fn compute_risk_bounded_grant(
    max_pps: u32,
    min_safe_pps: u32,
    target_queue_headroom_pkts: u32,
    feedback_rtt_ms: u32,
    active_senders: u16,
) -> InboundGrant {
    let rtt_ms = u64::from(feedback_rtt_ms.max(1));
    let senders = u64::from(active_senders.max(1));

    let headroom_rate = u64::from(target_queue_headroom_pkts).saturating_mul(1000) / rtt_ms;
    let r_total = u64::from(max_pps).min(u64::from(min_safe_pps).saturating_add(headroom_rate));

    let raw_per_sender = r_total / senders;
    let per_sender_pps = ((raw_per_sender / 10) * 10).min(u64::from(MAX_GRANT_RATE_PPS));

    let bdp_pkts = per_sender_pps.saturating_mul(rtt_ms) / 1000;
    let headroom_per_sender = u64::from(target_queue_headroom_pkts) / senders;
    let window_pkts = bdp_pkts
        .saturating_add(headroom_per_sender)
        .clamp(1, u64::from(u16::MAX)) as u16;

    InboundGrant {
        rate_pps: per_sender_pps as u32,
        window_pkts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_roundtrip_and_clamping() {
        let g = InboundGrant {
            rate_pps: 5_500,
            window_pkts: 310,
        };
        let wire = g.to_be_bytes();
        assert_eq!(wire, [0x02, 0x26, 0x01, 0x36]);
        assert_eq!(InboundGrant::from_be_bytes(wire), g);

        // Non-multiple of 10 truncates to 10-pps wire step.
        let unaligned = InboundGrant {
            rate_pps: 1_239,
            window_pkts: 42,
        };
        assert_eq!(
            InboundGrant::from_be_bytes(unaligned.to_be_bytes()),
            InboundGrant {
                rate_pps: 1_230,
                window_pkts: 42,
            }
        );

        // Overflowing rate clamps cleanly to MAX_GRANT_RATE_PPS (655_350).
        let huge = InboundGrant {
            rate_pps: u32::MAX,
            window_pkts: u16::MAX,
        };
        assert_eq!(
            InboundGrant::from_be_bytes(huge.to_be_bytes()),
            InboundGrant {
                rate_pps: MAX_GRANT_RATE_PPS,
                window_pkts: u16::MAX,
            }
        );

        // Zero values roundtrip cleanly.
        let zero = InboundGrant {
            rate_pps: 0,
            window_pkts: 0,
        };
        assert_eq!(InboundGrant::from_be_bytes(zero.to_be_bytes()), zero);
    }

    #[test]
    fn lab32_risk_bounded_example() {
        // B = 5500, C_min = 4500, M = 68, T = 44ms -> 4500 + 68*1000/44 = 6045, clamped to 5500.
        let single = compute_risk_bounded_grant(5_500, 4_500, 68, 44, 1);
        assert_eq!(single.rate_pps, 5_500);
        // window = floor(5500 * 44 / 1000) + 68 = 242 + 68 = 310
        assert_eq!(single.window_pkts, 310);
        assert_eq!(InboundGrant::from_be_bytes(single.to_be_bytes()), single);

        // 8 active senders sharing the same Lab 32 budget:
        // per_sender = floor(5500 / 8 / 10) * 10 = 680 pps (8 * 680 = 5440 <= 5500)
        // window = floor(680 * 44 / 1000) + floor(68 / 8) = 29 + 8 = 37
        let multi = compute_risk_bounded_grant(5_500, 4_500, 68, 44, 8);
        assert_eq!(multi.rate_pps, 680);
        assert_eq!(multi.window_pkts, 37);
        assert_eq!(InboundGrant::from_be_bytes(multi.to_be_bytes()), multi);
        assert!(multi.rate_pps * 8 <= 5_500);

        // When headroom limits below max_pps: M = 20, T = 44ms -> 4500 + 454 = 4954 -> 4950 pps.
        let headroom_limited = compute_risk_bounded_grant(5_500, 4_500, 20, 44, 1);
        assert_eq!(headroom_limited.rate_pps, 4_950);
        // window = floor(4950 * 44 / 1000) + 20 = 217 + 20 = 237
        assert_eq!(headroom_limited.window_pkts, 237);
    }

    #[test]
    fn edge_cases_zero_senders_zero_rtt_and_clamping() {
        // Zero senders treated as 1; zero RTT treated as 1 ms.
        let g = compute_risk_bounded_grant(5_500, 4_500, 68, 0, 0);
        assert_eq!(g.rate_pps, 5_500);
        // bdp = 5500 * 1 / 1000 = 5, headroom = 68 -> 73
        assert_eq!(g.window_pkts, 73);

        // Zero budget still clamps window_pkts to at least 1.
        let z = compute_risk_bounded_grant(0, 0, 0, 0, 0);
        assert_eq!(z.rate_pps, 0);
        assert_eq!(z.window_pkts, 1);

        // Extreme values never overflow and clamp cleanly to wire bounds.
        let hi = compute_risk_bounded_grant(u32::MAX, u32::MAX, u32::MAX, 10_000, 1);
        assert_eq!(hi.rate_pps, MAX_GRANT_RATE_PPS);
        assert_eq!(hi.window_pkts, u16::MAX);
        assert_eq!(InboundGrant::from_be_bytes(hi.to_be_bytes()), hi);
    }
}
