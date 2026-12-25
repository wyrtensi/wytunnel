//! Four-axis path health summary (`availability`, `quality`, `freshness`, `policy_auth`)
//! with a compact versioned binary wire codec.

use std::fmt;

/// Current binary wire format version for [`PathStatusSummary`].
pub const HEALTH_WIRE_VERSION: u8 = 1;

/// Exact wire length in bytes of an encoded [`PathStatusSummary`].
pub const HEALTH_WIRE_LEN: usize = 5;

/// Network reachability / probe reply axis.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AvailabilityStatus {
    Unknown = 0,
    Replied = 1,
    Late = 2,
    NoReply = 3,
}

impl AvailabilityStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "UNKNOWN",
            Self::Replied => "REPLIED",
            Self::Late => "LATE",
            Self::NoReply => "NO_REPLY",
        }
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Unknown),
            1 => Some(Self::Replied),
            2 => Some(Self::Late),
            3 => Some(Self::NoReply),
            _ => None,
        }
    }
}

/// Paired latency/loss quality axis.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QualityStatus {
    Unknown = 0,
    WithinTarget = 1,
    OverTarget = 2,
    Incomplete = 3,
}

impl QualityStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "UNKNOWN",
            Self::WithinTarget => "WITHIN_TARGET",
            Self::OverTarget => "OVER_TARGET",
            Self::Incomplete => "INCOMPLETE",
        }
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Unknown),
            1 => Some(Self::WithinTarget),
            2 => Some(Self::OverTarget),
            3 => Some(Self::Incomplete),
            _ => None,
        }
    }
}

/// Observation recency / TTL freshness axis.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FreshnessStatus {
    Unknown = 0,
    Fresh = 1,
    AwaitingUpdate = 2,
    Stale = 3,
}

impl FreshnessStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "UNKNOWN",
            Self::Fresh => "FRESH",
            Self::AwaitingUpdate => "AWAITING_UPDATE",
            Self::Stale => "STALE",
        }
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Unknown),
            1 => Some(Self::Fresh),
            2 => Some(Self::AwaitingUpdate),
            3 => Some(Self::Stale),
            _ => None,
        }
    }
}

/// Personal routing policy authorization axis.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PolicyAuthStatus {
    Unknown = 0,
    Allowed = 1,
    Denied = 2,
    Expired = 3,
}

impl PolicyAuthStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "UNKNOWN",
            Self::Allowed => "ALLOWED",
            Self::Denied => "DENIED",
            Self::Expired => "EXPIRED",
        }
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Unknown),
            1 => Some(Self::Allowed),
            2 => Some(Self::Denied),
            3 => Some(Self::Expired),
            _ => None,
        }
    }
}

/// Errors returned when decoding a [`PathStatusSummary`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthCodecError {
    Truncated,
    TrailingBytes(usize),
    UnsupportedVersion(u8),
    InvalidAvailability(u8),
    InvalidQuality(u8),
    InvalidFreshness(u8),
    InvalidPolicyAuth(u8),
}

impl fmt::Display for HealthCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "path status summary buffer is truncated"),
            Self::TrailingBytes(n) => write!(f, "path status summary has {n} trailing bytes"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported path status version {v}"),
            Self::InvalidAvailability(v) => write!(f, "invalid availability status byte {v}"),
            Self::InvalidQuality(v) => write!(f, "invalid quality status byte {v}"),
            Self::InvalidFreshness(v) => write!(f, "invalid freshness status byte {v}"),
            Self::InvalidPolicyAuth(v) => write!(f, "invalid policy_auth status byte {v}"),
        }
    }
}

impl std::error::Error for HealthCodecError {}

/// Strictly separated 4-axis health summary for a single logical path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathStatusSummary {
    pub availability: AvailabilityStatus,
    pub quality: QualityStatus,
    pub freshness: FreshnessStatus,
    pub policy_auth: PolicyAuthStatus,
}

impl PathStatusSummary {
    /// Returns `true` only when all four independent axes are in their positive state.
    pub const fn is_healthy(&self) -> bool {
        matches!(
            (
                self.availability,
                self.quality,
                self.freshness,
                self.policy_auth
            ),
            (
                AvailabilityStatus::Replied,
                QualityStatus::WithinTarget,
                FreshnessStatus::Fresh,
                PolicyAuthStatus::Allowed
            )
        )
    }

    /// Encodes the summary into its 5-byte versioned binary wire representation.
    pub const fn encode(&self) -> [u8; HEALTH_WIRE_LEN] {
        [
            HEALTH_WIRE_VERSION,
            self.availability as u8,
            self.quality as u8,
            self.freshness as u8,
            self.policy_auth as u8,
        ]
    }

    /// Decodes a [`PathStatusSummary`] with strict length, version, and enum bounds validation.
    pub fn decode(buf: &[u8]) -> Result<Self, HealthCodecError> {
        if buf.len() < HEALTH_WIRE_LEN {
            return Err(HealthCodecError::Truncated);
        }
        if buf.len() > HEALTH_WIRE_LEN {
            return Err(HealthCodecError::TrailingBytes(buf.len() - HEALTH_WIRE_LEN));
        }
        if buf[0] != HEALTH_WIRE_VERSION {
            return Err(HealthCodecError::UnsupportedVersion(buf[0]));
        }
        let availability = AvailabilityStatus::from_u8(buf[1])
            .ok_or(HealthCodecError::InvalidAvailability(buf[1]))?;
        let quality =
            QualityStatus::from_u8(buf[2]).ok_or(HealthCodecError::InvalidQuality(buf[2]))?;
        let freshness =
            FreshnessStatus::from_u8(buf[3]).ok_or(HealthCodecError::InvalidFreshness(buf[3]))?;
        let policy_auth =
            PolicyAuthStatus::from_u8(buf[4]).ok_or(HealthCodecError::InvalidPolicyAuth(buf[4]))?;

        Ok(Self {
            availability,
            quality,
            freshness,
            policy_auth,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_4axis_roundtrip_and_healthy_predicate() {
        let avails = [
            AvailabilityStatus::Unknown,
            AvailabilityStatus::Replied,
            AvailabilityStatus::Late,
            AvailabilityStatus::NoReply,
        ];
        let quals = [
            QualityStatus::Unknown,
            QualityStatus::WithinTarget,
            QualityStatus::OverTarget,
            QualityStatus::Incomplete,
        ];
        let freshs = [
            FreshnessStatus::Unknown,
            FreshnessStatus::Fresh,
            FreshnessStatus::AwaitingUpdate,
            FreshnessStatus::Stale,
        ];
        let auths = [
            PolicyAuthStatus::Unknown,
            PolicyAuthStatus::Allowed,
            PolicyAuthStatus::Denied,
            PolicyAuthStatus::Expired,
        ];

        let mut healthy_count = 0usize;
        for &availability in &avails {
            for &quality in &quals {
                for &freshness in &freshs {
                    for &policy_auth in &auths {
                        let summary = PathStatusSummary {
                            availability,
                            quality,
                            freshness,
                            policy_auth,
                        };
                        let wire = summary.encode();
                        let decoded = PathStatusSummary::decode(&wire).unwrap();
                        assert_eq!(decoded, summary);
                        if summary.is_healthy() {
                            healthy_count += 1;
                            assert_eq!(availability, AvailabilityStatus::Replied);
                            assert_eq!(quality, QualityStatus::WithinTarget);
                            assert_eq!(freshness, FreshnessStatus::Fresh);
                            assert_eq!(policy_auth, PolicyAuthStatus::Allowed);
                        }
                    }
                }
            }
        }
        assert_eq!(healthy_count, 1);
    }

    #[test]
    fn decode_rejects_malformed_inputs() {
        for n in 0..HEALTH_WIRE_LEN {
            assert_eq!(
                PathStatusSummary::decode(&vec![1u8; n]),
                Err(HealthCodecError::Truncated)
            );
        }
        assert_eq!(
            PathStatusSummary::decode(&[1, 1, 1, 1, 1, 0]),
            Err(HealthCodecError::TrailingBytes(1))
        );
        assert_eq!(
            PathStatusSummary::decode(&[2, 1, 1, 1, 1]),
            Err(HealthCodecError::UnsupportedVersion(2))
        );
        assert_eq!(
            PathStatusSummary::decode(&[1, 4, 1, 1, 1]),
            Err(HealthCodecError::InvalidAvailability(4))
        );
        assert_eq!(
            PathStatusSummary::decode(&[1, 1, 9, 1, 1]),
            Err(HealthCodecError::InvalidQuality(9))
        );
        assert_eq!(
            PathStatusSummary::decode(&[1, 1, 1, 7, 1]),
            Err(HealthCodecError::InvalidFreshness(7))
        );
        assert_eq!(
            PathStatusSummary::decode(&[1, 1, 1, 1, 255]),
            Err(HealthCodecError::InvalidPolicyAuth(255))
        );
    }
}
