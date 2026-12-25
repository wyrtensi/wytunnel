//! Pure-Rust cross-platform protocol primitives and binary codecs for WyTunnel.
//!
//! This crate intentionally has zero OS-specific dependencies so it compiles cleanly on
//! Linux, Windows, macOS, Android, and iOS.

pub mod budget_grant;
pub mod flow;
pub mod health;
pub mod lease;
pub mod pkt_engine;

pub use budget_grant::{InboundGrant, compute_risk_bounded_grant};
pub use flow::inner_l3_flow_hash;
pub use health::{
    AvailabilityStatus, FreshnessStatus, HealthCodecError, PathStatusSummary, PolicyAuthStatus,
    QualityStatus,
};
pub use lease::{ClientLease, LeaseCodecError};
pub use pkt_engine::{
    DnsVerdict, clamp_tcp_mss_in_place, icmpv6_checksum, inspect_dns_egress, internet_checksum,
    rfc1624_update_u16, synthesize_icmpv4_frag_needed, synthesize_icmpv6_admin_prohibited,
    synthesize_icmpv6_ptb,
};
