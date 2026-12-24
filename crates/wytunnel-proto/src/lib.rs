//! Pure-Rust cross-platform protocol primitives and binary codecs for WyTunnel.
//!
//! This crate intentionally has zero OS-specific dependencies so it compiles cleanly on
//! Linux, Windows, macOS, Android, and iOS.

pub mod budget_grant;
pub mod flow;
pub mod health;
pub mod lease;

pub use budget_grant::{InboundGrant, compute_risk_bounded_grant};
pub use flow::inner_l3_flow_hash;
pub use health::{
    AvailabilityStatus, FreshnessStatus, HealthCodecError, PathStatusSummary, PolicyAuthStatus,
    QualityStatus,
};
pub use lease::{ClientLease, LeaseCodecError};
