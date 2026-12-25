//! L3 IP-packet tunnel mode.
//!
//! Enforces mandatory safety invariants before opening the dedicated L3 TUN interface:
//! - Authenticated encryption (`cipher=chacha20poly1305`) and a PSK are mandatory (`cipher=none` forbidden).
//! - FEC remains disabled until independently verified on the L3 path.
//! - Multi-transport modes (FakeTCP, ESP, L2TPv3, and `--fallback-*`) are allowed.

pub mod budget;
pub mod confidence;
pub mod policy;
pub mod policy_gate;
pub mod scheduler;
pub mod shm_budget;
pub mod tun;
pub mod validate;

use crate::l3::policy_gate::{
    ExpectedRouteAction, LivePolicyConfig, PolicyAuditConfig, PolicyQueueLimits,
    validate_policy_path,
};
use crate::l3::validate::{
    DEFAULT_L3_MTU, Ipv4Cidr, Ipv6Cidr, L3CidrPolicy, L3CidrPolicy6, MAX_L3_MTU, MIN_L3_MTU,
};
use crate::transport::{CipherMode, TransportConfig};
use clap::{Arg, ArgAction, ArgMatches, value_parser};
use log::warn;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

/// Observation-mode configuration for the Lab 36/37 bridge budget observer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetObserveConfig {
    pub dir_count: u8,
    pub budget_pps: u64,
    pub budget_bps: u64,
}

/// Opt-in active Rust dataplane dual (packets + bytes) TX pacer configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RustPacerConfig {
    pub rate_pps: u64,
    pub rate_bps: u64,
    pub burst_pkts: u64,
    pub burst_bytes: u64,
}

/// Mode for advertising `InboundGrant` ingress PPS ceilings to peers via `TransportPong`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngressBudgetMode {
    Disabled,
    Fixed(u32),
    Auto,
}

/// AIMD adaptive ingress PPS estimator (`R_max = min(B, C_min + M/T)`) driven by live RX
/// delivery rate, drop deltas, and RTT/queuing spikes.
#[derive(Clone, Debug)]
pub struct AdaptiveIngressEstimator {
    current_pps: u32,
    min_pps: u32,
    max_pps: u32,
    min_rtt_ms: u32,
    last_window: std::time::Instant,
    last_rx_pkts: u64,
    last_drops: u64,
    last_pkt_at: Option<std::time::Instant>,
    max_gap_us: u64,
}

impl AdaptiveIngressEstimator {
    pub const DEFAULT_INITIAL_PPS: u32 = 4000;
    pub const MIN_PPS: u32 = 200;
    pub const MAX_PPS: u32 = 65_000;
    pub const WINDOW: std::time::Duration = std::time::Duration::from_millis(250);

    pub fn new(now: std::time::Instant) -> Self {
        Self {
            current_pps: Self::DEFAULT_INITIAL_PPS,
            min_pps: Self::MIN_PPS,
            max_pps: Self::MAX_PPS,
            min_rtt_ms: 0,
            last_window: now,
            last_rx_pkts: 0,
            last_drops: 0,
            last_pkt_at: None,
            max_gap_us: 0,
        }
    }

    pub fn current_pps(&self) -> u32 {
        self.current_pps
    }

    /// Observes an inbound packet arrival to track inter-arrival jitter spikes.
    pub fn observe_arrival(&mut self, now: std::time::Instant) {
        if let Some(prev) = self.last_pkt_at {
            let gap_us = now.saturating_duration_since(prev).as_micros() as u64;
            if gap_us > self.max_gap_us {
                self.max_gap_us = gap_us;
            }
        }
        self.last_pkt_at = Some(now);
    }

    /// Evaluates one AIMD control step if at least [`Self::WINDOW`] has elapsed since the last
    /// evaluation. Returns `Some((adaptive_pps, grant))` whenever a new grant should be published.
    pub fn maybe_step(
        &mut self,
        now: std::time::Instant,
        rx_packets_total: u64,
        drops_total: u64,
        rtt_ms: u32,
    ) -> Option<(u32, wytunnel_proto::InboundGrant)> {
        let elapsed = now.saturating_duration_since(self.last_window);
        if elapsed < Self::WINDOW {
            return None;
        }
        let elapsed_ms = (elapsed.as_millis() as u64).max(1);
        let delta_rx = rx_packets_total.saturating_sub(self.last_rx_pkts);
        let delta_drops = drops_total.saturating_sub(self.last_drops);
        self.last_window = now;
        self.last_rx_pkts = rx_packets_total;
        self.last_drops = drops_total;
        let _window_max_gap_us = self.max_gap_us;
        self.max_gap_us = 0;

        if rtt_ms > 0 && (self.min_rtt_ms == 0 || rtt_ms < self.min_rtt_ms) {
            self.min_rtt_ms = rtt_ms;
        }
        let rtt_spike = self.min_rtt_ms > 0
            && rtt_ms
                > self
                    .min_rtt_ms
                    .saturating_add((self.min_rtt_ms / 2).max(15));
        let observed_pps = ((delta_rx.saturating_mul(1000)) / elapsed_ms) as u32;

        if delta_drops > 0 || rtt_spike {
            // Multiplicative decrease (30% backoff on drop or queueing-RTT spike).
            let reduced = ((u64::from(self.current_pps) * 7) / 10) as u32;
            self.current_pps = reduced.clamp(self.min_pps, self.max_pps);
        } else if observed_pps >= self.current_pps / 4 {
            // Additive increase on clean active window.
            let step = (self.current_pps / 10).clamp(50, 500);
            self.current_pps = self
                .current_pps
                .saturating_add(step)
                .clamp(self.min_pps, self.max_pps);
        }

        let grant = compute_l3_ingress_grant(self.current_pps, rtt_ms, 1);
        Some((self.current_pps, grant))
    }
}

/// Validated L3 pilot configuration.
#[derive(Clone, Debug)]
pub struct L3Config {
    pub tun_name: String,
    pub local_ip: Ipv4Addr,
    pub peer_ip: Ipv4Addr,
    pub local_ip6: Option<Ipv6Addr>,
    pub peer_ip6: Option<Ipv6Addr>,
    pub mtu: usize,
    pub cidr_policy: L3CidrPolicy,
    pub cidr_policy6: L3CidrPolicy6,
    pub live_policy: Option<LivePolicyConfig>,
    pub budget_observe: Option<BudgetObserveConfig>,
    pub rust_pacer: Option<RustPacerConfig>,
    pub shared_budget_path: Option<PathBuf>,
    pub diag_events_path: Option<PathBuf>,
    pub ingress_budget_pps: IngressBudgetMode,
    pub persist_tun: bool,
    pub allowed_dns_v4: Vec<Ipv4Addr>,
    pub allowed_dns_v6: Vec<Ipv6Addr>,
}

/// Computes a risk-bounded [`wytunnel_proto::InboundGrant`] for an advertised ingress PPS budget.
///
/// Uses 80% of `budget_pps` as `min_safe_pps` and a bounded 68-packet queue headroom target,
/// falling back to a 20 ms feedback RTT estimate until the coordinator measures live RTT.
pub fn compute_l3_ingress_grant(
    budget_pps: u32,
    measured_rtt_ms: u32,
    active_senders: u16,
) -> wytunnel_proto::InboundGrant {
    let max_pps = budget_pps.max(10);
    let min_safe_pps = ((u64::from(max_pps) * 4) / 5) as u32;
    let headroom_pkts = 68u32.min(max_pps);
    let feedback_rtt_ms = if measured_rtt_ms == 0 {
        20
    } else {
        measured_rtt_ms
    };
    wytunnel_proto::compute_risk_bounded_grant(
        max_pps,
        min_safe_pps,
        headroom_pkts,
        feedback_rtt_ms,
        active_senders.max(1),
    )
}

/// CLI arguments for L3 TUN mode (shared by `wytunnel_client` and `wytunnel_server`).
pub fn args() -> [Arg; 38] {
    [
        Arg::new("l3_tun")
            .long("l3-tun")
            .required(false)
            .value_name("NAME")
            .help("Enable dedicated L3 IP-packet TUN mode with this interface name (disables UDP relay)"),
        Arg::new("l3_local")
            .long("l3-local")
            .required(false)
            .value_name("IPV4")
            .help("Local IPv4 address assigned to the dedicated L3 TUN interface"),
        Arg::new("l3_peer")
            .long("l3-peer")
            .required(false)
            .value_name("IPV4")
            .help("Peer point-to-point IPv4 address assigned to the dedicated L3 TUN interface"),
        Arg::new("l3_local6")
            .long("l3-local6")
            .required(false)
            .value_name("IPV6")
            .help("Optional local IPv6 /128 address assigned to the dedicated L3 TUN interface"),
        Arg::new("l3_peer6")
            .long("l3-peer6")
            .required(false)
            .value_name("IPV6")
            .help("Optional peer point-to-point IPv6 /128 address assigned to the dedicated L3 TUN interface"),
        Arg::new("l3_allow_cidr6")
            .long("l3-allow-cidr6")
            .required(false)
            .action(ArgAction::Append)
            .value_name("CIDR6")
            .help("Restrict inner IPv6 L3 traffic to exact allowed IPv6 CIDR(s) (defaults to DenyAll)"),
        Arg::new("l3_allow_all6")
            .long("l3-allow-all6")
            .required(false)
            .action(ArgAction::SetTrue)
            .help("Explicitly allow all valid inner IPv6 packets on the L3 TUN"),
        Arg::new("l3_policy_public_ip6")
            .long("l3-policy-public-ip6")
            .required(false)
            .value_name("IPV6")
            .help("Expected factual exit public IPv6 /128 checked by verify_egress_release_v6 on the exit node"),
        Arg::new("l3_mtu")
            .long("l3-mtu")
            .required(false)
            .value_name("BYTES")
            .default_value("1280")
            .value_parser(value_parser!(u16).range(MIN_L3_MTU as i64..=MAX_L3_MTU as i64))
            .help("MTU for the dedicated L3 TUN interface (576..=1442, default 1280)"),
        Arg::new("l3_allow_cidr")
            .long("l3-allow-cidr")
            .required(false)
            .action(ArgAction::Append)
            .value_name("CIDR")
            .help("Restrict L3 tunnel traffic to allowed IPv4 CIDR(s) (repeatable; e.g. 10.240.0.0/24)"),
        Arg::new("l3_allow_all")
            .long("l3-allow-all")
            .required(false)
            .action(ArgAction::SetTrue)
            .help("Explicitly allow all valid IPv4 packets on the L3 TUN (without --l3-allow-cidr or --l3-allow-all, L3 fails closed and drops all traffic)"),
        Arg::new("l3_policy_file")
            .long("l3-policy-file")
            .required(false)
            .value_name("PATH")
            .help("Enable live dataplane personal policy enforcement (GrantQueueGate / verify_egress_release) from policy snapshot"),
        Arg::new("l3_policy_state_dir")
            .long("l3-policy-state-dir")
            .required(false)
            .value_name("DIR")
            .help("Persistent directory storing locked policy HWM state (.hwm, .hwm.init, .hwm.lock)"),
        Arg::new("l3_policy_init_state")
            .long("l3-policy-init-state")
            .required(false)
            .action(ArgAction::SetTrue)
            .help("Explicitly authorize clean first-time initialization of the policy HWM state directory"),
        Arg::new("l3_policy_exit")
            .long("l3-policy-exit")
            .required(false)
            .value_name("EXIT_ID")
            .help("Exit ID handled by this L3 tunnel when --l3-policy-file is set"),
        Arg::new("l3_policy_public_ip")
            .long("l3-policy-public-ip")
            .required(false)
            .value_name("IPV4")
            .help("Expected factual exit public IPv4 checked by verify_egress_release on the exit node"),
        Arg::new("l3_policy_action")
            .long("l3-policy-action")
            .required(false)
            .value_name("ACTION")
            .default_value("forward_l3")
            .help("Expected routing action enforced by this gate (forward_l3 or local_bridge)"),
        Arg::new("l3_audit_run")
            .long("l3-audit-run")
            .required(false)
            .value_name("RUN_ID")
            .help("Run ID for opt-in append-only JSONL policy decision/write audit logs"),
        Arg::new("l3_audit_path_id")
            .long("l3-audit-path-id")
            .required(false)
            .value_name("N")
            .default_value("0")
            .value_parser(value_parser!(u16).range(0..=7))
            .help("Logical path ID (0..7) tagged on opt-in JSONL policy audit logs"),
        Arg::new("l3_audit_decisions")
            .long("l3-audit-decisions")
            .required(false)
            .value_name("PATH")
            .help("Opt-in append-only JSONL file for per-ID policy decisions"),
        Arg::new("l3_audit_decisions_source")
            .long("l3-audit-decisions-source")
            .required(false)
            .value_name("SOURCE")
            .default_value("l3-policy-gate")
            .help("Source identifier written to the decisions JSONL open record"),
        Arg::new("l3_audit_writes")
            .long("l3-audit-writes")
            .required(false)
            .value_name("PATH")
            .help("Opt-in append-only JSONL file for post-decision successful TUN writes"),
        Arg::new("l3_audit_writes_source")
            .long("l3-audit-writes-source")
            .required(false)
            .value_name("SOURCE")
            .default_value("l3-tun-writer")
            .help("Source identifier written to the writes JSONL open record"),
        Arg::new("l3_queue_max_pkts")
            .long("l3-queue-max-pkts")
            .required(false)
            .value_name("N")
            .default_value("256")
            .value_parser(value_parser!(usize))
            .help("Bounded policy TX queue packet limit"),
        Arg::new("l3_queue_max_bytes")
            .long("l3-queue-max-bytes")
            .required(false)
            .value_name("BYTES")
            .default_value("524288")
            .value_parser(value_parser!(usize))
            .help("Bounded policy TX queue byte limit"),
        Arg::new("l3_queue_max_wait_ms")
            .long("l3-queue-max-wait-ms")
            .required(false)
            .value_name("MS")
            .default_value("250")
            .value_parser(value_parser!(u64))
            .help("Bounded policy TX queue max packet wait time in milliseconds"),
        Arg::new("budget_observe")
            .long("budget-observe")
            .required(false)
            .action(ArgAction::SetTrue)
            .help("Enable zero-delay Lab 36/37 budget observation telemetry on /status"),
        Arg::new("budget_observe_dirs")
            .long("budget-observe-dirs")
            .required(false)
            .value_name("N")
            .default_value("8")
            .value_parser(value_parser!(u8).range(1..=64))
            .help("Number of directions modeled by the budget observer (default 8)"),
        Arg::new("budget_observe_pps")
            .long("budget-observe-pps")
            .required(false)
            .value_name("PPS")
            .default_value("4942")
            .value_parser(value_parser!(u64))
            .help("Reference aggregate data budget in pps for observation-mode shadow metrics"),
        Arg::new("l3_tx_pace_pps")
            .long("l3-tx-pace-pps")
            .required(false)
            .value_name("PPS")
            .default_value("0")
            .value_parser(value_parser!(u64))
            .help("Experimental active Rust dataplane TX pacer limit in packets/s (0 = disabled)"),
        Arg::new("l3_tx_pace_bps")
            .long("l3-tx-pace-bps")
            .required(false)
            .value_name("BPS")
            .default_value("0")
            .value_parser(value_parser!(u64))
            .help("Experimental active Rust dataplane TX pacer limit in bytes/s (0 = disabled)"),
        Arg::new("l3_tx_burst_pkts")
            .long("l3-tx-burst-pkts")
            .required(false)
            .value_name("N")
            .default_value("8")
            .value_parser(value_parser!(u64))
            .help("Experimental active Rust dataplane TX pacer burst allowance in packets"),
        Arg::new("l3_tx_burst_bytes")
            .long("l3-tx-burst-bytes")
            .required(false)
            .value_name("BYTES")
            .default_value("0")
            .value_parser(value_parser!(u64))
            .help("Experimental active Rust dataplane TX pacer burst allowance in bytes (0 = burst_pkts * 1500)"),
        Arg::new("l3_shared_budget")
            .long("l3-shared-budget")
            .required(false)
            .value_name("PATH")
            .help("Path to cross-process mmap shared egress budget pool file"),
        Arg::new("l3_diag_events")
            .long("l3-diag-events")
            .required(false)
            .value_name("PATH")
            .help("Opt-in bounded CSV stage logger for synthetic W40T test probes only (off by default)"),
        Arg::new("l3_ingress_budget_pps")
            .long("l3-ingress-budget-pps")
            .required(false)
            .value_name("PPS|auto")
            .default_value("0")
            .help("Optional ingress PPS budget advertised to peers via TransportPong InboundGrant (0 = disabled, numeric PPS, or 'auto' for AIMD; also reads WYTUNNEL_INGRESS_BUDGET_PPS)"),
        Arg::new("l3_persist_tun")
            .long("l3-persist-tun")
            .required(false)
            .action(ArgAction::SetTrue)
            .help("Mark the dedicated L3 TUN persistent via TUNSETPERSIST (IFF_PERSIST) so routes and nftables bindings survive restarts"),
        Arg::new("l3_policy_allow_dns")
            .long("l3-policy-allow-dns")
            .required(false)
            .action(ArgAction::Append)
            .value_name("IP")
            .help("Repeatable IPv4/IPv6 resolver allowlist enforced by LivePolicyTxGate for DNS (53) and DoT/DoQ (853)"),
    ]
}

impl L3Config {
    /// Validates CLI flags and enforces all PR 3 L3 pilot safety guards.
    pub fn from_matches(
        matches: &ArgMatches,
        transport_cfg: &TransportConfig,
        fec_enabled: bool,
    ) -> io::Result<Option<Self>> {
        let Some(tun_name) = matches.get_one::<String>("l3_tun") else {
            return Ok(None);
        };
        if tun_name.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--l3-tun requires a non-empty interface name",
            ));
        }
        validate_l3_transport_guards(transport_cfg, fec_enabled)?;

        let local_ip: Ipv4Addr = matches
            .get_one::<String>("l3_local")
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--l3-tun requires --l3-local <IPV4>",
                )
            })?
            .parse()
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid --l3-local IPv4 address",
                )
            })?;

        let peer_ip: Ipv4Addr = matches
            .get_one::<String>("l3_peer")
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--l3-tun requires --l3-peer <IPV4>",
                )
            })?
            .parse()
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid --l3-peer IPv4 address",
                )
            })?;

        let local_ip6: Option<Ipv6Addr> = matches
            .get_one::<String>("l3_local6")
            .map(|s| {
                s.parse::<Ipv6Addr>().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid --l3-local6 IPv6 address",
                    )
                })
            })
            .transpose()?;
        let peer_ip6: Option<Ipv6Addr> = matches
            .get_one::<String>("l3_peer6")
            .map(|s| {
                s.parse::<Ipv6Addr>().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid --l3-peer6 IPv6 address",
                    )
                })
            })
            .transpose()?;
        if local_ip6.is_some() != peer_ip6.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--l3-local6 and --l3-peer6 must either both be set or both be omitted",
            ));
        }

        let allow_all6 = matches.get_flag("l3_allow_all6");
        let mut allow_cidrs6 = Vec::new();
        if let Some(vals) = matches.get_many::<String>("l3_allow_cidr6") {
            for raw in vals {
                for item in raw.split(',').filter(|s| !s.trim().is_empty()) {
                    allow_cidrs6.push(Ipv6Cidr::parse(item)?);
                }
            }
        }
        if allow_all6 && !allow_cidrs6.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--l3-allow-all6 cannot be combined with --l3-allow-cidr6",
            ));
        }
        let cidr_policy6 = if allow_all6 {
            L3CidrPolicy6::AllowAll
        } else if !allow_cidrs6.is_empty() {
            L3CidrPolicy6::AllowList(allow_cidrs6)
        } else {
            L3CidrPolicy6::DenyAll
        };

        let mtu = matches
            .get_one::<u16>("l3_mtu")
            .map(|&v| usize::from(v))
            .unwrap_or(DEFAULT_L3_MTU);
        if !(MIN_L3_MTU..=MAX_L3_MTU).contains(&mtu) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("--l3-mtu must be between {MIN_L3_MTU} and {MAX_L3_MTU}"),
            ));
        }

        let allow_all = matches.get_flag("l3_allow_all");
        let mut allow_cidrs = Vec::new();
        if let Some(vals) = matches.get_many::<String>("l3_allow_cidr") {
            for raw in vals {
                for item in raw.split(',').filter(|s| !s.trim().is_empty()) {
                    allow_cidrs.push(Ipv4Cidr::parse(item)?);
                }
            }
        }
        if allow_all && !allow_cidrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--l3-allow-all cannot be combined with --l3-allow-cidr",
            ));
        }
        let cidr_policy = if allow_all {
            L3CidrPolicy::AllowAll
        } else if !allow_cidrs.is_empty() {
            L3CidrPolicy::AllowList(allow_cidrs)
        } else {
            warn!(
                "L3 TUN '{}' started with no --l3-allow-cidr and no --l3-allow-all; failing closed (DenyAll)",
                tun_name
            );
            L3CidrPolicy::DenyAll
        };

        let live_policy = if let Some(raw_path) = matches.get_one::<String>("l3_policy_file") {
            let path = PathBuf::from(raw_path);
            validate_policy_path(&path)?;
            let exit_id = matches
                .get_one::<String>("l3_policy_exit")
                .cloned()
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--l3-policy-file requires --l3-policy-exit <EXIT_ID>",
                    )
                })?;
            let expected_public_ip = match matches.get_one::<String>("l3_policy_public_ip") {
                Some(raw) => Some(raw.parse::<Ipv4Addr>().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid --l3-policy-public-ip IPv4 address",
                    )
                })?),
                None => None,
            };
            let expected_public_ip6 = match matches.get_one::<String>("l3_policy_public_ip6") {
                Some(raw) => Some(raw.parse::<Ipv6Addr>().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid --l3-policy-public-ip6 IPv6 address",
                    )
                })?),
                None => None,
            };
            let limits = PolicyQueueLimits {
                max_packets: *matches
                    .get_one::<usize>("l3_queue_max_pkts")
                    .unwrap_or(&256),
                max_bytes: *matches
                    .get_one::<usize>("l3_queue_max_bytes")
                    .unwrap_or(&(512 * 1024)),
                max_wait_ms: *matches
                    .get_one::<u64>("l3_queue_max_wait_ms")
                    .unwrap_or(&250),
            };
            let expected_action = ExpectedRouteAction::parse_str(
                matches
                    .get_one::<String>("l3_policy_action")
                    .map(String::as_str)
                    .unwrap_or("forward_l3"),
            )?;
            let decisions_path = matches
                .get_one::<String>("l3_audit_decisions")
                .map(PathBuf::from);
            let writes_path = matches
                .get_one::<String>("l3_audit_writes")
                .map(PathBuf::from);
            let audit = if decisions_path.is_some() || writes_path.is_some() {
                let run_id = matches
                    .get_one::<String>("l3_audit_run")
                    .cloned()
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "--l3-audit-decisions / --l3-audit-writes require --l3-audit-run <RUN_ID>",
                        )
                    })?;
                Some(PolicyAuditConfig {
                    run_id,
                    path_id: *matches.get_one::<u16>("l3_audit_path_id").unwrap_or(&0),
                    decisions_path,
                    decisions_source: matches
                        .get_one::<String>("l3_audit_decisions_source")
                        .cloned()
                        .unwrap_or_else(|| "l3-policy-gate".to_string()),
                    writes_path,
                    writes_source: matches
                        .get_one::<String>("l3_audit_writes_source")
                        .cloned()
                        .unwrap_or_else(|| "l3-tun-writer".to_string()),
                })
            } else {
                None
            };
            Some(LivePolicyConfig {
                policy_path: path,
                state_dir: matches
                    .get_one::<String>("l3_policy_state_dir")
                    .map(PathBuf::from),
                init_state: matches.get_flag("l3_policy_init_state"),
                exit_id,
                expected_action,
                expected_public_ip,
                expected_public_ip6,
                queue_limits: limits,
                audit,
            })
        } else {
            None
        };

        let budget_observe = if matches.get_flag("budget_observe") {
            let dir_count = *matches.get_one::<u8>("budget_observe_dirs").unwrap_or(&8);
            let budget_pps = *matches
                .get_one::<u64>("budget_observe_pps")
                .unwrap_or(&4942);
            let budget_bps = budget_pps.checked_mul(mtu as u64).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("--budget-observe-pps ({budget_pps}) * --l3-mtu ({mtu}) overflows u64"),
                )
            })?;
            Some(BudgetObserveConfig {
                dir_count,
                budget_pps,
                budget_bps,
            })
        } else {
            None
        };

        let pace_pps = *matches.get_one::<u64>("l3_tx_pace_pps").unwrap_or(&0);
        let pace_bps = *matches.get_one::<u64>("l3_tx_pace_bps").unwrap_or(&0);
        let burst_pkts = *matches.get_one::<u64>("l3_tx_burst_pkts").unwrap_or(&8);
        let burst_bytes = *matches.get_one::<u64>("l3_tx_burst_bytes").unwrap_or(&0);
        let rust_pacer = if pace_pps > 0 || pace_bps > 0 {
            let eff_burst_pkts = burst_pkts.max(1);
            let eff_burst_bytes = if pace_bps > 0 {
                if burst_bytes == 0 {
                    eff_burst_pkts.checked_mul(1500).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("--l3-tx-burst-pkts ({eff_burst_pkts}) * 1500 overflows u64"),
                        )
                    })?
                } else if burst_bytes < mtu as u64 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "--l3-tx-burst-bytes ({burst_bytes}) must be 0 or >= --l3-mtu ({mtu}) when --l3-tx-pace-bps > 0"
                        ),
                    ));
                } else {
                    burst_bytes
                }
            } else {
                burst_bytes
            };
            Some(RustPacerConfig {
                rate_pps: pace_pps,
                rate_bps: pace_bps,
                burst_pkts: eff_burst_pkts,
                burst_bytes: eff_burst_bytes,
            })
        } else {
            None
        };
        let shared_budget_path = matches
            .get_one::<String>("l3_shared_budget")
            .map(PathBuf::from);
        if let Some(ref p) = shared_budget_path
            && p.as_os_str().is_empty()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--l3-shared-budget requires a non-empty path",
            ));
        }
        let diag_events_path = matches
            .get_one::<String>("l3_diag_events")
            .map(PathBuf::from);
        let parse_ingress_mode = |raw: &str, label: &str| -> io::Result<IngressBudgetMode> {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed == "0" {
                return Ok(IngressBudgetMode::Disabled);
            }
            if trimmed.eq_ignore_ascii_case("auto") {
                return Ok(IngressBudgetMode::Auto);
            }
            let parsed = trimmed.parse::<u32>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid {label} value: '{raw}' (expected 0, integer PPS, or 'auto')"),
                )
            })?;
            Ok(if parsed == 0 {
                IngressBudgetMode::Disabled
            } else {
                IngressBudgetMode::Fixed(parsed)
            })
        };
        let cli_ingress_raw = matches
            .get_one::<String>("l3_ingress_budget_pps")
            .map(String::as_str)
            .unwrap_or("0");
        let cli_mode = parse_ingress_mode(cli_ingress_raw, "--l3-ingress-budget-pps")?;
        let ingress_budget_pps = if cli_mode != IngressBudgetMode::Disabled {
            cli_mode
        } else {
            match std::env::var("WYTUNNEL_INGRESS_BUDGET_PPS") {
                Ok(raw) => parse_ingress_mode(&raw, "WYTUNNEL_INGRESS_BUDGET_PPS")?,
                Err(_) => IngressBudgetMode::Disabled,
            }
        };

        let persist_tun = matches.get_flag("l3_persist_tun");
        let mut allowed_dns_v4 = Vec::new();
        let mut allowed_dns_v6 = Vec::new();
        if let Some(vals) = matches.get_many::<String>("l3_policy_allow_dns") {
            for raw in vals {
                match raw.trim().parse::<std::net::IpAddr>() {
                    Ok(std::net::IpAddr::V4(v4)) => allowed_dns_v4.push(v4),
                    Ok(std::net::IpAddr::V6(v6)) => allowed_dns_v6.push(v6),
                    Err(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("invalid --l3-policy-allow-dns IP address: '{raw}'"),
                        ));
                    }
                }
            }
        }

        Ok(Some(Self {
            tun_name: tun_name.clone(),
            local_ip,
            peer_ip,
            local_ip6,
            peer_ip6,
            mtu,
            cidr_policy,
            cidr_policy6,
            live_policy,
            budget_observe,
            rust_pacer,
            shared_budget_path,
            diag_events_path,
            ingress_budget_pps,
            persist_tun,
            allowed_dns_v4,
            allowed_dns_v6,
        }))
    }
}

/// Enforces mandatory L3 safety guards:
/// - `cipher=chacha20poly1305` required (`cipher=none` forbidden).
/// - `psk` must be configured.
/// - `fec` must be disabled.
/// - Multi-transport modes (FakeTCP, ESP, L2TPv3, non-raw transports, and `--fallback-*`) are allowed.
pub fn validate_l3_transport_guards(
    transport_cfg: &TransportConfig,
    fec_enabled: bool,
) -> io::Result<()> {
    if transport_cfg.cipher != CipherMode::ChaCha20Poly1305 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "L3 mode forbids --cipher none; authenticated encryption (chacha20poly1305) is required",
        ));
    }
    if fec_enabled {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "L3 mode requires FEC (--fec) to be disabled",
        ));
    }
    if transport_cfg.psk.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "L3 mode requires --psk or --psk-file",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::TransportKind;
    use crate::transport::crypto::PskMaterial;
    use std::time::Duration;

    fn valid_esp_cfg() -> TransportConfig {
        TransportConfig {
            tx_primary: TransportKind::Esp,
            rx_primary: TransportKind::Esp,
            fallback_tx: vec![],
            fallback_rx: vec![],
            fallback_delay: Duration::from_secs(10),
            fallback_failback: true,
            fallback_probe_interval: Duration::from_secs(60),
            cipher: CipherMode::ChaCha20Poly1305,
            psk: Some(PskMaterial::from_bytes([0x55; 32])),
            peer_ip: Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)),
            bind_ip: None,
            raw_fwmark: None,
            uni_tcp_port: None,
            udp_port: 4500,
            udp_pool_ports: 1,
            rekey_interval: Some(Duration::from_secs(3600)),
        }
    }

    #[test]
    fn guards_accept_encrypted_raw_faketcp_and_fallback_without_fec() {
        assert!(validate_l3_transport_guards(&valid_esp_cfg(), false).is_ok());

        let mut with_fb = valid_esp_cfg();
        with_fb.fallback_tx = vec![TransportKind::L2tpv3, TransportKind::Faketcp];
        with_fb.fallback_rx = vec![TransportKind::Faketcp];
        assert!(validate_l3_transport_guards(&with_fb, false).is_ok());

        let mut faketcp = valid_esp_cfg();
        faketcp.tx_primary = TransportKind::Faketcp;
        faketcp.rx_primary = TransportKind::Faketcp;
        assert!(validate_l3_transport_guards(&faketcp, false).is_ok());
    }

    #[test]
    fn guards_reject_cipher_none_missing_psk_and_fec() {
        let mut no_cipher = valid_esp_cfg();
        no_cipher.cipher = CipherMode::None;
        assert!(validate_l3_transport_guards(&no_cipher, false).is_err());

        let mut no_psk = valid_esp_cfg();
        no_psk.psk = None;
        assert!(validate_l3_transport_guards(&no_psk, false).is_err());

        assert!(validate_l3_transport_guards(&valid_esp_cfg(), true).is_err());
    }

    #[test]
    fn cli_shared_budget_path_parses_optional_and_rejects_empty() {
        let make_cmd = || clap::Command::new("test").args(args());
        let esp = valid_esp_cfg();
        let m_none = make_cmd()
            .try_get_matches_from([
                "test",
                "--l3-tun",
                "wl3t",
                "--l3-local",
                "10.240.0.1",
                "--l3-peer",
                "10.240.0.2",
                "--l3-allow-all",
            ])
            .unwrap();
        let cfg_none = L3Config::from_matches(&m_none, &esp, false)
            .unwrap()
            .unwrap();
        assert_eq!(cfg_none.shared_budget_path, None);

        let m_set = make_cmd()
            .try_get_matches_from([
                "test",
                "--l3-tun",
                "wl3t",
                "--l3-local",
                "10.240.0.1",
                "--l3-peer",
                "10.240.0.2",
                "--l3-allow-all",
                "--l3-shared-budget",
                "/run/wytunnel/egress.shm",
            ])
            .unwrap();
        let cfg_set = L3Config::from_matches(&m_set, &esp, false)
            .unwrap()
            .unwrap();
        assert_eq!(
            cfg_set.shared_budget_path,
            Some(PathBuf::from("/run/wytunnel/egress.shm"))
        );

        let m_empty = make_cmd()
            .try_get_matches_from([
                "test",
                "--l3-tun",
                "wl3t",
                "--l3-local",
                "10.240.0.1",
                "--l3-peer",
                "10.240.0.2",
                "--l3-allow-all",
                "--l3-shared-budget",
                "",
            ])
            .unwrap();
        assert!(L3Config::from_matches(&m_empty, &esp, false).is_err());
    }

    #[test]
    fn cli_cidr_policy_parses_three_states_and_rejects_ambiguous() {
        let make_cmd = || clap::Command::new("test").args(args());
        let esp = valid_esp_cfg();

        // Missing policy -> DenyAll (fail-closed)
        let m_none = make_cmd()
            .try_get_matches_from([
                "test",
                "--l3-tun",
                "wl3t",
                "--l3-local",
                "10.240.0.1",
                "--l3-peer",
                "10.240.0.2",
            ])
            .unwrap();
        let cfg_none = L3Config::from_matches(&m_none, &esp, false)
            .unwrap()
            .unwrap();
        assert_eq!(cfg_none.cidr_policy, L3CidrPolicy::DenyAll);

        // Explicit --l3-allow-all -> AllowAll
        let m_all = make_cmd()
            .try_get_matches_from([
                "test",
                "--l3-tun",
                "wl3t",
                "--l3-local",
                "10.240.0.1",
                "--l3-peer",
                "10.240.0.2",
                "--l3-allow-all",
            ])
            .unwrap();
        let cfg_all = L3Config::from_matches(&m_all, &esp, false)
            .unwrap()
            .unwrap();
        assert_eq!(cfg_all.cidr_policy, L3CidrPolicy::AllowAll);

        // Explicit --l3-allow-cidr -> AllowList
        let m_list = make_cmd()
            .try_get_matches_from([
                "test",
                "--l3-tun",
                "wl3t",
                "--l3-local",
                "10.240.0.1",
                "--l3-peer",
                "10.240.0.2",
                "--l3-allow-cidr",
                "10.240.0.0/24",
            ])
            .unwrap();
        let cfg_list = L3Config::from_matches(&m_list, &esp, false)
            .unwrap()
            .unwrap();
        assert_eq!(
            cfg_list.cidr_policy,
            L3CidrPolicy::AllowList(vec![Ipv4Cidr::parse("10.240.0.0/24").unwrap()])
        );

        // Ambiguous (--l3-allow-all + --l3-allow-cidr) -> rejected
        let m_both = make_cmd()
            .try_get_matches_from([
                "test",
                "--l3-tun",
                "wl3t",
                "--l3-local",
                "10.240.0.1",
                "--l3-peer",
                "10.240.0.2",
                "--l3-allow-all",
                "--l3-allow-cidr",
                "10.240.0.0/24",
            ])
            .unwrap();
        assert!(L3Config::from_matches(&m_both, &esp, false).is_err());
    }

    #[test]
    fn cli_pacer_burst_bytes_and_overflow_validation() {
        let make_cmd = || clap::Command::new("test").args(args());
        let esp = valid_esp_cfg();
        let base = [
            "test",
            "--l3-tun",
            "wl3t",
            "--l3-local",
            "10.240.0.1",
            "--l3-peer",
            "10.240.0.2",
            "--l3-mtu",
            "1280",
            "--l3-allow-all",
            "--l3-tx-pace-pps",
            "5000",
            "--l3-tx-pace-bps",
            "600000",
            "--l3-tx-burst-pkts",
            "8",
        ];

        // 0 -> default calculation (8 * 1500 = 12000)
        let m0 = make_cmd()
            .try_get_matches_from(base.iter().copied().chain(["--l3-tx-burst-bytes", "0"]))
            .unwrap();
        let c0 = L3Config::from_matches(&m0, &esp, false).unwrap().unwrap();
        assert_eq!(c0.rust_pacer.unwrap().burst_bytes, 12_000);

        // 1 and 1279 (< MTU 1280) -> rejected explicitly
        for bad in ["1", "1279"] {
            let m = make_cmd()
                .try_get_matches_from(base.iter().copied().chain(["--l3-tx-burst-bytes", bad]))
                .unwrap();
            assert!(
                L3Config::from_matches(&m, &esp, false).is_err(),
                "burst_bytes={bad} must fail for mtu=1280"
            );
        }

        // 1280 and 9600 (>= MTU 1280) -> accepted
        for (good, expect) in [("1280", 1280u64), ("9600", 9600u64)] {
            let m = make_cmd()
                .try_get_matches_from(base.iter().copied().chain(["--l3-tx-burst-bytes", good]))
                .unwrap();
            let c = L3Config::from_matches(&m, &esp, false).unwrap().unwrap();
            assert_eq!(c.rust_pacer.unwrap().burst_bytes, expect);
        }

        // Arithmetic overflow in burst_pkts * 1500 and budget_pps * mtu -> rejected explicitly
        let huge = u64::MAX.to_string();
        let m_ov1 = make_cmd()
            .try_get_matches_from([
                "test",
                "--l3-tun",
                "wl3t",
                "--l3-local",
                "10.240.0.1",
                "--l3-peer",
                "10.240.0.2",
                "--l3-allow-all",
                "--l3-tx-pace-bps",
                "600000",
                "--l3-tx-burst-pkts",
                &huge,
            ])
            .unwrap();
        assert!(L3Config::from_matches(&m_ov1, &esp, false).is_err());

        let m_ov2 = make_cmd()
            .try_get_matches_from([
                "test",
                "--l3-tun",
                "wl3t",
                "--l3-local",
                "10.240.0.1",
                "--l3-peer",
                "10.240.0.2",
                "--l3-allow-all",
                "--budget-observe",
                "--budget-observe-pps",
                &huge,
            ])
            .unwrap();
        assert!(L3Config::from_matches(&m_ov2, &esp, false).is_err());
    }

    #[test]
    fn cli_ingress_budget_pps_default_and_grant_computation() {
        let make_cmd = || clap::Command::new("test").args(args());
        let esp = valid_esp_cfg();

        let m_default = make_cmd()
            .try_get_matches_from([
                "test",
                "--l3-tun",
                "wl3t",
                "--l3-local",
                "10.240.0.1",
                "--l3-peer",
                "10.240.0.2",
                "--l3-allow-all",
            ])
            .unwrap();
        let c_default = L3Config::from_matches(&m_default, &esp, false)
            .unwrap()
            .unwrap();
        assert_eq!(c_default.ingress_budget_pps, IngressBudgetMode::Disabled);

        let m_set = make_cmd()
            .try_get_matches_from([
                "test",
                "--l3-tun",
                "wl3t",
                "--l3-local",
                "10.240.0.1",
                "--l3-peer",
                "10.240.0.2",
                "--l3-allow-all",
                "--l3-ingress-budget-pps",
                "2000",
            ])
            .unwrap();
        let c_set = L3Config::from_matches(&m_set, &esp, false)
            .unwrap()
            .unwrap();
        assert_eq!(c_set.ingress_budget_pps, IngressBudgetMode::Fixed(2000));

        let m_auto = make_cmd()
            .try_get_matches_from([
                "test",
                "--l3-tun",
                "wl3t",
                "--l3-local",
                "10.240.0.1",
                "--l3-peer",
                "10.240.0.2",
                "--l3-allow-all",
                "--l3-ingress-budget-pps",
                "auto",
            ])
            .unwrap();
        let c_auto = L3Config::from_matches(&m_auto, &esp, false)
            .unwrap()
            .unwrap();
        assert_eq!(c_auto.ingress_budget_pps, IngressBudgetMode::Auto);

        // Adaptive AIMD estimator probes upward on clean active windows and backs off on drops/RTT spikes.
        let t0 = std::time::Instant::now();
        let mut est = AdaptiveIngressEstimator::new(t0);
        let init_pps = est.current_pps();
        // Clean active window (observed 2000 pps >= init/4, 0 drops, stable 20ms RTT) -> additive increase
        let (up_pps, grant_up) = est
            .maybe_step(t0 + Duration::from_millis(300), 600, 0, 20)
            .expect("window elapsed");
        assert!(up_pps > init_pps, "clean active window must probe upward");
        assert!(grant_up.rate_pps > 0);
        // Congestion window (drop delta > 0) -> multiplicative backoff
        let (down_pps, _) = est
            .maybe_step(t0 + Duration::from_millis(600), 1200, 3, 20)
            .expect("window elapsed");
        assert!(
            down_pps < up_pps,
            "drop spike must trigger multiplicative backoff"
        );
        // RTT spike (> 1.5x min_rtt) -> multiplicative backoff
        let (down2_pps, _) = est
            .maybe_step(t0 + Duration::from_millis(900), 1800, 3, 80)
            .expect("window elapsed");
        assert!(down2_pps < down_pps, "RTT spike must trigger backoff");

        let grant = compute_l3_ingress_grant(2000, 0, 1);
        assert_eq!(grant.rate_pps, 2000);
        assert_eq!(
            wytunnel_proto::InboundGrant::from_be_bytes(grant.to_be_bytes()),
            grant
        );

        let grant_hi_rtt = compute_l3_ingress_grant(5000, 200, 1);
        assert!(grant_hi_rtt.rate_pps < 5000 && grant_hi_rtt.rate_pps >= 4000);
        assert!(!c_default.persist_tun);

        let m_persist = make_cmd()
            .try_get_matches_from([
                "test",
                "--l3-tun",
                "wl3t",
                "--l3-local",
                "10.240.0.1",
                "--l3-peer",
                "10.240.0.2",
                "--l3-allow-all",
                "--l3-persist-tun",
            ])
            .unwrap();
        let c_persist = L3Config::from_matches(&m_persist, &esp, false)
            .unwrap()
            .unwrap();
        assert!(c_persist.persist_tun);
    }
}
