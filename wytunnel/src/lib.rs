use std::time::Duration;

pub mod direct;
pub mod fec;
pub mod forward;
pub mod handshake;
pub mod keepalive;
pub mod l3;
pub mod metrics;
pub mod mux;
pub mod netlink_raw;
pub mod offload;
pub mod pool;
pub mod session;
pub mod transport;
pub mod udp;
pub mod utils;

pub const UDP_TTL: Duration = Duration::from_secs(180);
