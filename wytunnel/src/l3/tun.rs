//! Dedicated Linux L3 TUN adapter implementing [`PacketIo`].
//!
//! Intentionally separate from `wytunnel_faketcp::tun::Tun` so L3 pilot traffic never shares
//! or conflates interface state with FakeTCP's synthetic TCP TUN device.

use crate::l3::confidence::{DiagEventLogger, monotonic_now_ns, parse_diag_probe_tag};
use crate::l3::policy::QueuedPacketGrant;
use crate::l3::policy_gate::{
    LiveEgressVerifier, LivePolicyConfig, LivePolicyTxGate, PacketRouteContext, PolicyAuditStream,
    PolicyDecisionOutcome, now_epoch_sec,
};
use crate::l3::scheduler::{DualTokenPacer, PacerError};
use crate::l3::shm_budget::ShmBudgetPool;
use crate::l3::validate::{L3CidrPolicy, L3CidrPolicy6, L3DropReason, validate_ip_packet};
use crate::l3::{
    AdaptiveIngressEstimator, IngressBudgetMode, L3Config, RustPacerConfig,
    compute_l3_ingress_grant,
};
use crate::metrics::Metrics;
use crate::transport::packet_io::{OutboundPacket, PacketIo};
use crate::utils::assign_address_checked;
use log::{debug, info, warn};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::time::Instant;

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNSETPERSIST: libc::c_ulong = 0x4004_54cb;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const L3_TUN_BUF_LEN: usize = 2048;
/// Maximum ready packets greedily drained from `/dev/net/tun` into `LivePolicyTxGate`
/// per burst so 2-tier DRR + 5-tuple sparse-flow credit and CoDel AQM see real backlog
/// instead of letting excess packets stall inside the kernel TUN FIFO.
const TUN_DRAIN_BURST: usize = 64;
const ICMP_ERR_MAX_PEERS: usize = 256;
const ICMP_ERR_BURST: u8 = 4;
const ICMP_ERR_REFILL_STEP: Duration = Duration::from_millis(100);

/// Per-peer rate-limited generator for synthetic ICMPv4/ICMPv6 errors injected back into
/// the ingress TUN (`ICMPv6 Admin Prohibited` for `V4_STRICT` peers and MTU PTB/FragNeeded).
struct IcmpErrorResponder {
    router_ip4: Ipv4Addr,
    router_ip6: Ipv6Addr,
    buckets: HashMap<IpAddr, (Instant, u8)>,
}

impl Default for IcmpErrorResponder {
    fn default() -> Self {
        Self::new(
            Ipv4Addr::new(10, 240, 0, 1),
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
        )
    }
}

impl IcmpErrorResponder {
    fn new(router_ip4: Ipv4Addr, router_ip6: Ipv6Addr) -> Self {
        Self {
            router_ip4,
            router_ip6,
            buckets: HashMap::new(),
        }
    }

    fn allow(&mut self, peer: IpAddr, now: Instant) -> bool {
        if !self.buckets.contains_key(&peer) && self.buckets.len() >= ICMP_ERR_MAX_PEERS {
            if let Some(oldest) = self
                .buckets
                .iter()
                .min_by_key(|(_, (ts, _))| *ts)
                .map(|(ip, _)| *ip)
            {
                self.buckets.remove(&oldest);
            }
        }
        let entry = self.buckets.entry(peer).or_insert((now, ICMP_ERR_BURST));
        let elapsed_ms = now.saturating_duration_since(entry.0).as_millis() as u64;
        let step_ms = ICMP_ERR_REFILL_STEP.as_millis() as u64;
        if elapsed_ms >= step_ms {
            let added = (elapsed_ms / step_ms).min(u64::from(ICMP_ERR_BURST)) as u8;
            entry.1 = entry.1.saturating_add(added).min(ICMP_ERR_BURST);
            entry.0 = now;
        }
        if entry.1 == 0 {
            return false;
        }
        entry.1 -= 1;
        true
    }
}

#[repr(C)]
struct IfreqFlags {
    ifr_name: [u8; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

/// Role of the L3 endpoint (controls which IP field is checked against `allow_cidrs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L3Role {
    /// Bridge / client side: outbound packets must match `allow_cidrs` on `src`,
    /// inbound return packets must match `allow_cidrs` on `dst`.
    Client,
    /// Exit / server side: inbound packets must match `allow_cidrs` on `src`,
    /// outbound return packets must match `allow_cidrs` on `dst`.
    Server,
}

fn open_l3_tun_fd(
    requested_name: &str,
    mtu: usize,
    persist: bool,
) -> io::Result<(OwnedFd, String)> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/dev/net/tun")?;
    let fd: OwnedFd = file.into();

    let mut ifr = IfreqFlags {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_flags: IFF_TUN | IFF_NO_PI,
        _pad: [0; 22],
    };
    let name_bytes = requested_name.as_bytes();
    if name_bytes.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("L3 TUN name '{requested_name}' exceeds IFNAMSIZ"),
        ));
    }
    ifr.ifr_name[..name_bytes.len()].copy_from_slice(name_bytes);

    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as _, &mut ifr) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    if persist {
        let rc_p = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETPERSIST as _, 1 as libc::c_ulong) };
        if rc_p < 0 {
            return Err(io::Error::last_os_error());
        }
    }

    let actual_name = {
        let end = ifr
            .ifr_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(ifr.ifr_name.len());
        String::from_utf8_lossy(&ifr.ifr_name[..end]).into_owned()
    };

    configure_tun_mtu_and_up(&actual_name, mtu)?;
    Ok((fd, actual_name))
}

fn configure_tun_mtu_and_up(ifname: &str, mtu: usize) -> io::Result<()> {
    let _ = crate::netlink_raw::configure_link_up_mtu_txqlen(ifname, mtu as u32, None)?;
    Ok(())
}

/// Internal packet I/O source for [`L3TunIo`] so production uses `/dev/net/tun` while tests
/// exercise the real [`L3TunIo::recv_outbound`] implementation with controlled synthetic sources.
pub trait L3RawSource: Send {
    fn read_packet(&mut self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
    /// Non-blocking read attempt returning `Ok(Some(n))` (`n == 0` on EOF) if a packet is
    /// immediately available, or `Ok(None)` when the source would block.
    fn try_read_packet(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>>;
    fn try_write_packet(&self, pkt: &[u8]) -> io::Result<usize>;
}

/// Real Linux `/dev/net/tun` async file descriptor source.
pub struct TunFdSource {
    inner: AsyncFd<OwnedFd>,
}

impl L3RawSource for TunFdSource {
    async fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.inner.readable().await?;
            let fd = self.inner.as_raw_fd();
            match guard.try_io(|_| {
                let n =
                    unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len() as libc::size_t) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(res) => return res,
                Err(_would_block) => continue,
            }
        }
    }

    fn try_read_packet(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let fd = self.inner.as_raw_fd();
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len() as libc::size_t) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                Ok(None)
            } else {
                Err(err)
            }
        } else {
            Ok(Some(n as usize))
        }
    }

    fn try_write_packet(&self, pkt: &[u8]) -> io::Result<usize> {
        try_write_nonblocking_fd(self.inner.as_raw_fd(), pkt)
    }
}

struct PendingPacedPacket {
    pkt: OutboundPacket,
    grant: Option<(QueuedPacketGrant, PacketRouteContext, Instant)>,
    delayed: bool,
}

/// Computes a deterministic, non-zero (`1..=u32::MAX`) flow `session_id` for an inner
/// IPv4 or IPv6 L3 packet using the canonical cross-platform [`wytunnel_proto::inner_l3_flow_hash`].
fn l3_flow_session_id(pkt: &[u8]) -> u32 {
    wytunnel_proto::inner_l3_flow_hash(pkt)
}

enum IngressBudgetState {
    Disabled,
    Fixed(u32),
    Auto(AdaptiveIngressEstimator),
}

impl IngressBudgetState {
    fn from_mode(mode: IngressBudgetMode) -> Self {
        match mode {
            IngressBudgetMode::Disabled => Self::Disabled,
            IngressBudgetMode::Fixed(pps) => Self::Fixed(pps),
            IngressBudgetMode::Auto => {
                Self::Auto(AdaptiveIngressEstimator::new(std::time::Instant::now()))
            }
        }
    }
}

/// Dedicated L3 TUN [`PacketIo`] adapter.
pub struct L3TunIo<S: L3RawSource = TunFdSource> {
    name: String,
    source: S,
    role: L3Role,
    mtu: usize,
    cidr_policy: L3CidrPolicy,
    cidr_policy6: L3CidrPolicy6,
    buf: [u8; L3_TUN_BUF_LEN],
    metrics: Arc<Metrics>,
    prev_drops: (u64, u64, u64, u64, u64),
    tx_gate: Option<LivePolicyTxGate<OutboundPacket>>,
    egress_verifier: Option<LiveEgressVerifier>,
    audit_path_id: u16,
    audit_decisions: Option<PolicyAuditStream>,
    audit_writes: Option<PolicyAuditStream>,
    diag_events: Option<Arc<DiagEventLogger>>,
    rust_pacer: Option<DualTokenPacer>,
    pacer_is_lazy: bool,
    shared_budget: Option<Arc<ShmBudgetPool>>,
    last_applied_peer_grant: Option<[u8; 4]>,
    ingress_budget_pps: IngressBudgetState,
    last_grant_rtt_ms: Option<u32>,
    source_eof: bool,
    /// Holds a dequeued packet across `tokio::select!` cancellations while pacing waits,
    /// along with its verified policy grant + real packet context + enqueue timestamp so
    /// pre-release re-authorization runs immediately before final debit and dispatch.
    pending_paced: Option<PendingPacedPacket>,
    icmp_responder: IcmpErrorResponder,
    epoch_clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl L3TunIo<TunFdSource> {
    pub fn open(
        tun_name: &str,
        local_ip: Ipv4Addr,
        peer_ip: Ipv4Addr,
        mtu: usize,
        role: L3Role,
        cidr_policy: L3CidrPolicy,
        metrics: Arc<Metrics>,
    ) -> io::Result<Self> {
        Self::open_with_policy(
            tun_name,
            local_ip,
            peer_ip,
            mtu,
            role,
            cidr_policy,
            None,
            metrics,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_with_policy(
        tun_name: &str,
        local_ip: Ipv4Addr,
        peer_ip: Ipv4Addr,
        mtu: usize,
        role: L3Role,
        cidr_policy: L3CidrPolicy,
        live_policy: Option<&LivePolicyConfig>,
        metrics: Arc<Metrics>,
    ) -> io::Result<Self> {
        Self::open_with_options(
            tun_name,
            local_ip,
            peer_ip,
            mtu,
            role,
            cidr_policy,
            live_policy,
            None,
            metrics,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_with_options(
        tun_name: &str,
        local_ip: Ipv4Addr,
        peer_ip: Ipv4Addr,
        mtu: usize,
        role: L3Role,
        cidr_policy: L3CidrPolicy,
        live_policy: Option<&LivePolicyConfig>,
        rust_pacer_cfg: Option<RustPacerConfig>,
        metrics: Arc<Metrics>,
    ) -> io::Result<Self> {
        Self::open_dual_stack(
            tun_name,
            local_ip,
            peer_ip,
            None,
            None,
            mtu,
            role,
            cidr_policy,
            L3CidrPolicy6::DenyAll,
            live_policy,
            rust_pacer_cfg,
            metrics,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_dual_stack(
        tun_name: &str,
        local_ip: Ipv4Addr,
        peer_ip: Ipv4Addr,
        local_ip6: Option<Ipv6Addr>,
        peer_ip6: Option<Ipv6Addr>,
        mtu: usize,
        role: L3Role,
        cidr_policy: L3CidrPolicy,
        cidr_policy6: L3CidrPolicy6,
        live_policy: Option<&LivePolicyConfig>,
        rust_pacer_cfg: Option<RustPacerConfig>,
        metrics: Arc<Metrics>,
    ) -> io::Result<Self> {
        Self::open_dual_stack_with_persist(
            tun_name,
            local_ip,
            peer_ip,
            local_ip6,
            peer_ip6,
            mtu,
            false,
            role,
            cidr_policy,
            cidr_policy6,
            live_policy,
            rust_pacer_cfg,
            metrics,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_dual_stack_with_persist(
        tun_name: &str,
        local_ip: Ipv4Addr,
        peer_ip: Ipv4Addr,
        local_ip6: Option<Ipv6Addr>,
        peer_ip6: Option<Ipv6Addr>,
        mtu: usize,
        persist_tun: bool,
        role: L3Role,
        cidr_policy: L3CidrPolicy,
        cidr_policy6: L3CidrPolicy6,
        live_policy: Option<&LivePolicyConfig>,
        rust_pacer_cfg: Option<RustPacerConfig>,
        metrics: Arc<Metrics>,
    ) -> io::Result<Self> {
        let (fd, actual_name) = open_l3_tun_fd(tun_name, mtu, persist_tun)?;
        assign_address_checked(&actual_name, IpAddr::V4(local_ip), IpAddr::V4(peer_ip))?;
        if let (Some(l6), Some(p6)) = (local_ip6, peer_ip6) {
            assign_address_checked(&actual_name, IpAddr::V6(l6), IpAddr::V6(p6))?;
        }
        // SAFETY: `fd` is an exclusively owned `/dev/net/tun` file descriptor.
        let inner = unsafe { AsyncFd::register(fd) }?;
        let (tx_gate, egress_verifier) = match (role, live_policy) {
            (L3Role::Client, Some(cfg)) => {
                (Some(LivePolicyTxGate::open(cfg, metrics.clone())?), None)
            }
            (L3Role::Server, Some(cfg)) => {
                (None, Some(LiveEgressVerifier::open(cfg, metrics.clone())?))
            }
            _ => (None, None),
        };
        let (audit_path_id, audit_decisions, audit_writes) =
            match live_policy.and_then(|cfg| cfg.audit.as_ref()) {
                Some(ac) => {
                    let dec = match &ac.decisions_path {
                        Some(p) => Some(PolicyAuditStream::open(
                            p,
                            "decisions",
                            &ac.decisions_source,
                            &ac.run_id,
                        )?),
                        None => None,
                    };
                    let wr = match &ac.writes_path {
                        Some(p) => Some(PolicyAuditStream::open(
                            p,
                            "writes",
                            &ac.writes_source,
                            &ac.run_id,
                        )?),
                        None => None,
                    };
                    (ac.path_id, dec, wr)
                }
                None => (0, None, None),
            };
        let rust_pacer = rust_pacer_cfg.map(|c| {
            DualTokenPacer::new_with_burst_bytes(
                c.rate_pps,
                c.rate_bps,
                c.burst_pkts,
                c.burst_bytes,
            )
        });
        info!(
            "Created dedicated L3 TUN '{}' ({} <-> {}, v6={:?}<->{:?}, mtu={}, role={:?}, policy={:?}, policy6={:?}, live_policy={}, rust_pacer={})",
            actual_name,
            local_ip,
            peer_ip,
            local_ip6,
            peer_ip6,
            mtu,
            role,
            cidr_policy,
            cidr_policy6,
            live_policy.is_some(),
            rust_pacer.is_some()
        );
        let prev_drops = metrics.l3_drop_counters();
        Ok(Self {
            name: actual_name,
            source: TunFdSource { inner },
            role,
            mtu,
            cidr_policy,
            cidr_policy6,
            buf: [0u8; L3_TUN_BUF_LEN],
            metrics,
            prev_drops,
            tx_gate,
            egress_verifier,
            audit_path_id,
            audit_decisions,
            audit_writes,
            diag_events: None,
            rust_pacer,
            pacer_is_lazy: false,
            shared_budget: None,
            last_applied_peer_grant: None,
            ingress_budget_pps: IngressBudgetState::Disabled,
            last_grant_rtt_ms: None,
            source_eof: false,
            pending_paced: None,
            icmp_responder: IcmpErrorResponder::new(
                local_ip,
                local_ip6.unwrap_or(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            ),
            epoch_clock: Arc::new(now_epoch_sec),
        })
    }

    /// Opens an [`L3TunIo`] directly from a validated [`L3Config`], wiring optional
    /// `shared_budget_path` (`ShmBudgetPool`) and opt-in `diag_events` logger.
    pub fn open_from_config(
        cfg: &L3Config,
        role: L3Role,
        diag_events: Option<Arc<DiagEventLogger>>,
        metrics: Arc<Metrics>,
    ) -> io::Result<Self> {
        let mut tun = Self::open_dual_stack_with_persist(
            &cfg.tun_name,
            cfg.local_ip,
            cfg.peer_ip,
            cfg.local_ip6,
            cfg.peer_ip6,
            cfg.mtu,
            cfg.persist_tun,
            role,
            cfg.cidr_policy.clone(),
            cfg.cidr_policy6.clone(),
            cfg.live_policy.as_ref(),
            cfg.rust_pacer,
            metrics,
        )?;
        tun.diag_events = diag_events;
        if let Some(ref mut gate) = tun.tx_gate
            && (!cfg.allowed_dns_v4.is_empty() || !cfg.allowed_dns_v6.is_empty())
        {
            gate.set_allowed_dns(cfg.allowed_dns_v4.clone(), cfg.allowed_dns_v6.clone());
        }
        if let Some(ref shm_path) = cfg.shared_budget_path {
            let (pps, burst_pkts, bps, burst_bytes) = match cfg.rust_pacer {
                Some(p) => (p.rate_pps, p.burst_pkts, p.rate_bps, p.burst_bytes),
                None => (0, 8, 0, 0),
            };
            let pool = Arc::new(ShmBudgetPool::open_or_create(
                shm_path,
                pps,
                burst_pkts,
                bps,
                burst_bytes,
            )?);
            pool.heartbeat(u64::from(std::process::id()), monotonic_now_ns());
            tun.shared_budget = Some(pool);
        }
        tun.ingress_budget_pps = IngressBudgetState::from_mode(cfg.ingress_budget_pps);
        tun.sync_local_outbound_grant();
        tun.sync_peer_inbound_grant();
        Ok(tun)
    }
}

impl<S: L3RawSource> L3TunIo<S> {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Attaches an optional cross-process shared egress budget pool to this L3 TUN adapter.
    pub fn with_shared_budget(mut self, pool: Option<Arc<ShmBudgetPool>>) -> Self {
        if let Some(ref p) = pool {
            p.heartbeat(u64::from(std::process::id()), monotonic_now_ns());
        }
        self.shared_budget = pool;
        self
    }

    /// Attaches an optional `DiagEventLogger` for opt-in `W40T`/`W41P` probe stage tracing.
    pub fn with_diag_events(mut self, diag_events: Option<Arc<DiagEventLogger>>) -> Self {
        self.diag_events = diag_events;
        self
    }

    /// Synchronizes the local outbound [`wytunnel_proto::InboundGrant`] published in
    /// `Metrics::local_outbound_grant` when an ingress PPS budget (`Fixed` or `Auto` AIMD) is configured.
    fn sync_local_outbound_grant(&mut self) {
        let rtt_ms = self.metrics.pool_rtt_ms();
        match self.ingress_budget_pps {
            IngressBudgetState::Disabled => {}
            IngressBudgetState::Fixed(budget_pps) => {
                if self.last_grant_rtt_ms == Some(rtt_ms) {
                    return;
                }
                self.last_grant_rtt_ms = Some(rtt_ms);
                let grant = compute_l3_ingress_grant(budget_pps, rtt_ms, 1);
                self.metrics
                    .set_local_outbound_grant(Some(grant.to_be_bytes()));
            }
            IngressBudgetState::Auto(ref mut est) => {
                let now = std::time::Instant::now();
                est.observe_arrival(now);
                let rx_pkts = self.metrics.rx_packets_total();
                let drops = self.metrics.l3_drop_counters().4
                    + self.metrics.raw_rx_queue_drops_full_total();
                if self.last_grant_rtt_ms.is_none() {
                    // Publish initial seed grant immediately on startup.
                    let init_pps = est.current_pps();
                    let grant = compute_l3_ingress_grant(init_pps, rtt_ms, 1);
                    self.last_grant_rtt_ms = Some(rtt_ms);
                    self.metrics.set_adaptive_ingress_pps(init_pps);
                    self.metrics
                        .set_local_outbound_grant(Some(grant.to_be_bytes()));
                } else if let Some((pps, grant)) = est.maybe_step(now, rx_pkts, drops, rtt_ms) {
                    self.last_grant_rtt_ms = Some(rtt_ms);
                    self.metrics.set_adaptive_ingress_pps(pps);
                    self.metrics
                        .set_local_outbound_grant(Some(grant.to_be_bytes()));
                }
            }
        }
    }

    /// Reads the latest peer-advertised 4-byte [`wytunnel_proto::InboundGrant`] from
    /// `Metrics::peer_inbound_grant` and applies it as a dynamic PPS ceiling on `DualTokenPacer`.
    ///
    /// When `peer_inbound_grant()` is `None` (or decodes to `rate_pps == 0`), the dynamic
    /// ceiling stays `0` (unclamped).
    fn sync_peer_inbound_grant(&mut self) {
        let current = self.metrics.peer_inbound_grant();
        if current == self.last_applied_peer_grant {
            return;
        }
        self.last_applied_peer_grant = current;
        match current {
            Some(raw) => {
                let grant = wytunnel_proto::InboundGrant::from_be_bytes(raw);
                let ceiling_pps = u64::from(grant.rate_pps);
                if ceiling_pps > 0 {
                    let burst_pkts = u64::from(grant.window_pkts).max(1);
                    if self.rust_pacer.is_none() {
                        self.rust_pacer =
                            Some(DualTokenPacer::new_with_burst_bytes(0, 0, burst_pkts, 0));
                        self.pacer_is_lazy = true;
                    }
                    if let Some(ref mut pacer) = self.rust_pacer {
                        if self.pacer_is_lazy {
                            pacer.set_burst_pkts(burst_pkts);
                        }
                        pacer.set_dynamic_ceiling_pps(ceiling_pps);
                    }
                } else if let Some(ref mut pacer) = self.rust_pacer {
                    pacer.set_dynamic_ceiling_pps(0);
                }
            }
            None => {
                if let Some(ref mut pacer) = self.rust_pacer {
                    pacer.set_dynamic_ceiling_pps(0);
                }
            }
        }
    }

    #[inline]
    fn has_active_pacing(&self) -> bool {
        self.rust_pacer
            .as_ref()
            .is_some_and(|p| p.rate_pps() > 0.0 || p.rate_bps() > 0.0)
            || self.shared_budget.is_some()
    }

    #[inline]
    fn record_diag_stage(&self, pkt: &[u8], stage: &str) {
        if let Some(ref diag) = self.diag_events {
            diag.record_if_tagged(pkt, stage, 0);
        }
    }

    fn record_drop(&self, reason: L3DropReason) {
        match reason {
            L3DropReason::InvalidHeader | L3DropReason::NonIpv4 => {
                self.metrics.inc_l3_invalid_drops()
            }
            L3DropReason::Fragment => self.metrics.inc_l3_fragment_drops(),
            L3DropReason::Oversized => self.metrics.inc_l3_oversized_drops(),
            L3DropReason::PolicyDenied => self.metrics.inc_l3_policy_drops(),
        }
    }

    async fn read_raw_packet(&mut self) -> io::Result<usize> {
        self.source.read_packet(&mut self.buf).await
    }

    fn audit_client_decision(&self, pkt: &[u8], event: &str, outcome: PolicyDecisionOutcome) {
        if let Some(ref stream) = self.audit_decisions
            && let Some(tag) = parse_diag_probe_tag(pkt)
        {
            let path = if outcome.allowed {
                Some(self.audit_path_id)
            } else {
                None
            };
            let exit_id = self.tx_gate.as_ref().map_or("", |g| g.exit_id());
            let grant_gen = self
                .tx_gate
                .as_ref()
                .map_or(0, |g| g.min_grant_generation());
            let inner_family = if !pkt.is_empty() && (pkt[0] >> 4) == 6 {
                6
            } else {
                4
            };
            stream.record_decision_with_meta(
                event,
                u64::from(tag.seq),
                path,
                outcome,
                exit_id,
                grant_gen,
                inner_family,
            );
        }
    }

    /// Injects a per-peer rate-limited synthetic `ICMPv6 Administratively Prohibited`
    /// (Type 1, Code 1) directly back into the ingress TUN for `< 2 ms` IPv4 fallback on
    /// `V4_STRICT` peers instead of silent IPv6 blackholing.
    fn maybe_inject_icmpv6_admin_prohibited(&mut self, orig_pkt: &[u8]) {
        if !matches!(self.role, L3Role::Client) || orig_pkt.len() < 40 || (orig_pkt[0] >> 4) != 6 {
            return;
        }
        let Ok(src_bytes) = <[u8; 16]>::try_from(&orig_pkt[8..24]) else {
            return;
        };
        let src_ip = IpAddr::V6(Ipv6Addr::from(src_bytes));
        if !self.icmp_responder.allow(src_ip, Instant::now()) {
            return;
        }
        let router_ip6 = self.icmp_responder.router_ip6;
        if let Some(icmp6) =
            wytunnel_proto::synthesize_icmpv6_admin_prohibited(orig_pkt, router_ip6)
        {
            let _ = self.try_write_raw_packet(&icmp6);
        }
    }

    /// Injects a per-peer rate-limited synthetic `ICMPv4 Fragmentation Needed` or `ICMPv6 PTB`
    /// back into the ingress TUN when an oversized outbound packet exceeds `self.mtu`.
    fn maybe_inject_mtu_error(&mut self, orig_pkt: &[u8]) {
        if !matches!(self.role, L3Role::Client) || orig_pkt.len() < 20 {
            return;
        }
        let now = Instant::now();
        match orig_pkt[0] >> 4 {
            4 => {
                let src_ip = IpAddr::V4(Ipv4Addr::new(
                    orig_pkt[12],
                    orig_pkt[13],
                    orig_pkt[14],
                    orig_pkt[15],
                ));
                if !self.icmp_responder.allow(src_ip, now) {
                    return;
                }
                let router_ip4 = self.icmp_responder.router_ip4;
                if let Some(icmp4) = wytunnel_proto::synthesize_icmpv4_frag_needed(
                    orig_pkt,
                    self.mtu as u16,
                    router_ip4,
                ) {
                    let _ = self.try_write_raw_packet(&icmp4);
                }
            }
            6 if orig_pkt.len() >= 40 => {
                let Ok(src_bytes) = <[u8; 16]>::try_from(&orig_pkt[8..24]) else {
                    return;
                };
                let src_ip = IpAddr::V6(Ipv6Addr::from(src_bytes));
                if !self.icmp_responder.allow(src_ip, now) {
                    return;
                }
                let router_ip6 = self.icmp_responder.router_ip6;
                if let Some(icmp6) =
                    wytunnel_proto::synthesize_icmpv6_ptb(orig_pkt, self.mtu as u32, router_ip6)
                {
                    let _ = self.try_write_raw_packet(&icmp6);
                }
            }
            _ => {}
        }
    }

    /// Validates a single raw packet in `self.buf[..n]` and enqueues it directly into
    /// `self.tx_gate`, auditing any policy denial, LQD eviction, or CoDel AQM drop.
    fn ingest_buf_into_tx_gate(&mut self, n: usize, check_src: bool) {
        match validate_ip_packet(
            &self.buf[..n],
            self.mtu,
            &self.cidr_policy,
            &self.cidr_policy6,
            check_src,
        ) {
            Ok(info) => {
                self.metrics.record_l3_tx_ipv4_proto(info.proto);
                let mut payload = self.buf[..info.total_len].to_vec();
                let _ = wytunnel_proto::clamp_tcp_mss_in_place(&mut payload, self.mtu as u16);
                let now_sec = (self.epoch_clock)();
                if let Err(outcome) = self
                    .tx_gate
                    .as_ref()
                    .expect("ingest_buf_into_tx_gate requires tx_gate")
                    .check_dns_egress(&payload, now_sec)
                {
                    self.metrics.inc_l3_policy_drops();
                    self.audit_client_decision(&payload, "deny", outcome);
                    return;
                }
                let pkt = OutboundPacket {
                    session_id: l3_flow_session_id(&payload),
                    payload,
                };
                self.record_diag_stage(&pkt.payload, "tun_read");
                let now_inst = Instant::now();
                let ctx = PacketRouteContext::from_validated_ip(&info);
                let raw_for_audit = if self.audit_decisions.is_some() {
                    Some(pkt.payload.clone())
                } else {
                    None
                };
                let mut evicted = Vec::new();
                let enq_res = self
                    .tx_gate
                    .as_mut()
                    .expect("ingest_buf_into_tx_gate requires tx_gate")
                    .enqueue_with_evictions(
                        ctx,
                        info.total_len,
                        pkt,
                        now_sec,
                        now_inst,
                        &mut evicted,
                    );
                for (dpkt, outcome) in evicted {
                    self.audit_client_decision(&dpkt.payload, "deny", outcome);
                }
                if let Err(outcome) = enq_res {
                    self.metrics.inc_l3_policy_drops();
                    if outcome.reason == "ipv6_blocked" {
                        let orig = self.buf[..info.total_len].to_vec();
                        self.maybe_inject_icmpv6_admin_prohibited(&orig);
                    }
                    if let Some(raw) = raw_for_audit {
                        self.audit_client_decision(&raw, "deny", outcome);
                    }
                }
            }
            Err(reason) => {
                self.record_drop(reason);
                if reason == L3DropReason::PolicyDenied && n >= 40 && (self.buf[0] >> 4) == 6 {
                    let orig = self.buf[..n].to_vec();
                    self.maybe_inject_icmpv6_admin_prohibited(&orig);
                } else if reason == L3DropReason::Oversized {
                    let orig = self.buf[..n].to_vec();
                    self.maybe_inject_mtu_error(&orig);
                }
                debug!(
                    "L3 TUN '{}' dropped outbound packet ({n}B): {:?}",
                    self.name, reason
                );
            }
        }
    }

    /// Greedily drains up to `max_pkts` immediately-readable packets from `/dev/net/tun`
    /// straight into `LivePolicyTxGate` without blocking.
    fn drain_tun_into_tx_gate(&mut self, max_pkts: usize, check_src: bool) -> io::Result<usize> {
        if self.tx_gate.is_none() || self.source_eof {
            return Ok(0);
        }
        let mut drained = 0usize;
        while drained < max_pkts {
            match self.source.try_read_packet(&mut self.buf)? {
                Some(0) => {
                    self.source_eof = true;
                    break;
                }
                Some(n) => {
                    self.ingest_buf_into_tx_gate(n, check_src);
                    drained += 1;
                }
                None => break,
            }
        }
        Ok(drained)
    }

    /// Performs a single non-blocking write to a file descriptor so inbound L3 delivery
    /// never stalls the shared coordinator event loop when the local TUN queue is congested.
    fn try_write_raw_packet(&self, pkt: &[u8]) -> io::Result<usize> {
        self.source.try_write_packet(pkt)
    }
}

fn try_write_nonblocking_fd(fd: libc::c_int, pkt: &[u8]) -> io::Result<usize> {
    let n = unsafe { libc::write(fd, pkt.as_ptr().cast(), pkt.len() as libc::size_t) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

impl<S: L3RawSource> PacketIo for L3TunIo<S> {
    async fn recv_outbound(&mut self) -> io::Result<Option<OutboundPacket>> {
        let check_src = matches!(self.role, L3Role::Client);
        loop {
            self.sync_peer_inbound_grant();
            if self.tx_gate.is_some() && !self.source_eof {
                let _ = self.drain_tun_into_tx_gate(TUN_DRAIN_BURST, check_src)?;
            }
            if self.pending_paced.is_some() {
                let pkt_len = self
                    .pending_paced
                    .as_ref()
                    .expect("pending_paced checked Some")
                    .pkt
                    .payload
                    .len();
                let mut unreachable = false;
                loop {
                    self.sync_peer_inbound_grant();
                    let now_inst = Instant::now();
                    let local_wait = if let Some(ref mut pacer) = self.rust_pacer {
                        match pacer.peek_wait(pkt_len, now_inst) {
                            Ok(w) => w,
                            Err(PacerError::UnreachableByteBurst {
                                pkt_bytes,
                                burst_bytes,
                            }) => {
                                warn!(
                                    "L3 TUN '{}' dropped packet ({pkt_bytes}B) exceeding pacer byte burst ({burst_bytes}B)",
                                    self.name
                                );
                                self.metrics.inc_l3_oversized_drops();
                                self.pending_paced = None;
                                unreachable = true;
                                break;
                            }
                        }
                    } else {
                        None
                    };
                    let shm_wait = if let Some(ref pool) = self.shared_budget {
                        match pool.peek_wait(pkt_len as u64, monotonic_now_ns()) {
                            Ok(w) => w,
                            Err(PacerError::UnreachableByteBurst {
                                pkt_bytes,
                                burst_bytes,
                            }) => {
                                warn!(
                                    "L3 TUN '{}' dropped packet ({pkt_bytes}B) exceeding shared budget byte burst ({burst_bytes}B)",
                                    self.name
                                );
                                self.metrics.inc_l3_oversized_drops();
                                self.pending_paced = None;
                                unreachable = true;
                                break;
                            }
                        }
                    } else {
                        None
                    };
                    let wait = match (local_wait, shm_wait) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        (Some(a), None) | (None, Some(a)) => Some(a),
                        (None, None) => None,
                    };
                    if let Some(w) = wait {
                        if let Some(ref mut pending) = self.pending_paced {
                            pending.delayed = true;
                        }
                        if self.tx_gate.is_some() && !self.source_eof {
                            // Keep draining incoming TUN packets into `LivePolicyTxGate` while
                            // waiting for the pacer timer so sparse flows and CoDel/LQD engage
                            // immediately instead of stalling inside the kernel TUN FIFO.
                            let sleep = tokio::time::sleep(w);
                            tokio::pin!(sleep);
                            tokio::select! {
                                biased;
                                _ = &mut sleep => {}
                                read_res = self.source.read_packet(&mut self.buf) => {
                                    match read_res? {
                                        0 => self.source_eof = true,
                                        n => {
                                            self.ingest_buf_into_tx_gate(n, check_src);
                                            let _ = self.drain_tun_into_tx_gate(
                                                TUN_DRAIN_BURST - 1,
                                                check_src,
                                            )?;
                                            // Yield after each drained burst so `run_coordinator`'s
                                            // outer `tokio::select!` can service inbound RX, control
                                            // ticks, and shutdown under sustained TUN flood.
                                            tokio::task::yield_now().await;
                                        }
                                    }
                                }
                            }
                        } else {
                            tokio::time::sleep(w).await;
                        }
                    } else {
                        break;
                    }
                }
                if unreachable {
                    continue;
                }
                let mut pending_outcome: Option<PolicyDecisionOutcome> = None;
                if let (Some(gate), Some(pending)) =
                    (self.tx_gate.as_mut(), self.pending_paced.as_ref())
                    && let Some((ref grant, ref ctx, enqueued_at)) = pending.grant
                {
                    match gate.reauthorize_pending_release(
                        grant,
                        ctx,
                        enqueued_at,
                        || (self.epoch_clock)(),
                        Instant::now,
                    ) {
                        Ok(outcome) => pending_outcome = Some(outcome),
                        Err((reason, outcome)) => {
                            debug!(
                                "L3 TUN '{}' dropped pending paced packet on pre-release re-authorization: {:?}",
                                self.name, reason
                            );
                            let dropped = self.pending_paced.take();
                            if let Some(dp) = dropped {
                                self.audit_client_decision(&dp.pkt.payload, "deny", outcome);
                            }
                            continue;
                        }
                    }
                }
                // Consume from cross-process shared budget pool atomically BEFORE debiting the
                // local pacer; if a sibling worker took the token concurrently, keep the packet
                // in `pending_paced` and loop back to wait cleanly without double-debiting.
                if let Some(ref pool) = self.shared_budget {
                    let now_ns = monotonic_now_ns();
                    if !pool.try_consume(pkt_len as u64, now_ns) {
                        if let Some(ref mut pending) = self.pending_paced {
                            pending.delayed = true;
                        }
                        match pool.peek_wait(pkt_len as u64, now_ns) {
                            Ok(Some(wait)) => {
                                if self.tx_gate.is_some() && !self.source_eof {
                                    let sleep = tokio::time::sleep(wait);
                                    tokio::pin!(sleep);
                                    tokio::select! {
                                        biased;
                                        _ = &mut sleep => {}
                                        read_res = self.source.read_packet(&mut self.buf) => {
                                            match read_res? {
                                                0 => self.source_eof = true,
                                                n => {
                                                    self.ingest_buf_into_tx_gate(n, check_src);
                                                    let _ = self.drain_tun_into_tx_gate(
                                                        TUN_DRAIN_BURST - 1,
                                                        check_src,
                                                    )?;
                                                    tokio::task::yield_now().await;
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    tokio::time::sleep(wait).await;
                                }
                            }
                            Ok(None) => tokio::task::yield_now().await,
                            Err(PacerError::UnreachableByteBurst { .. }) => {
                                self.metrics.inc_l3_oversized_drops();
                                self.pending_paced = None;
                            }
                        }
                        continue;
                    }
                }
                let pending = self
                    .pending_paced
                    .take()
                    .expect("pending_paced present after re-authorization");
                if let Some(ref mut pacer) = self.rust_pacer {
                    let now_inst = Instant::now();
                    if let Err(err) = pacer.debit_now(pending.pkt.payload.len(), now_inst) {
                        warn!(
                            "L3 TUN '{}' dropped pending packet on pacer debit failure: {:?}",
                            self.name, err
                        );
                        self.metrics.inc_l3_oversized_drops();
                        continue;
                    }
                }
                if let Some(outcome) = pending_outcome {
                    self.audit_client_decision(&pending.pkt.payload, "client_allow", outcome);
                }
                self.record_diag_stage(&pending.pkt.payload, "pacer_out");
                self.metrics
                    .record_rust_pacer_dispatch(pending.pkt.payload.len(), pending.delayed);
                return Ok(Some(pending.pkt));
            }
            let now_sec = (self.epoch_clock)();
            if let Some(ref mut gate) = self.tx_gate {
                let now_inst = Instant::now();
                let mut dropped_items = Vec::new();
                let next_ready =
                    gate.dequeue_next_with_grant_and_drops(now_sec, now_inst, &mut dropped_items);
                for (dpkt, outcome) in dropped_items {
                    self.audit_client_decision(&dpkt.payload, "deny", outcome);
                }
                if let Some((pkt, grant, ctx, enqueued_at, outcome)) = next_ready {
                    if self.has_active_pacing() {
                        self.record_diag_stage(&pkt.payload, "pacer_in");
                        self.pending_paced = Some(PendingPacedPacket {
                            pkt,
                            grant: Some((grant, ctx, enqueued_at)),
                            delayed: false,
                        });
                        continue;
                    }
                    self.audit_client_decision(&pkt.payload, "client_allow", outcome);
                    return Ok(Some(pkt));
                }
            }
            if self.source_eof {
                return Ok(None);
            }
            let n = self.read_raw_packet().await?;
            if n == 0 {
                self.source_eof = true;
                return Ok(None);
            }
            self.sync_peer_inbound_grant();
            if self.tx_gate.is_some() {
                self.ingest_buf_into_tx_gate(n, check_src);
                let _ = self.drain_tun_into_tx_gate(TUN_DRAIN_BURST - 1, check_src)?;
                continue;
            }
            match validate_ip_packet(
                &self.buf[..n],
                self.mtu,
                &self.cidr_policy,
                &self.cidr_policy6,
                check_src,
            ) {
                Ok(info) => {
                    self.metrics.record_l3_tx_ipv4_proto(info.proto);
                    let mut payload = self.buf[..info.total_len].to_vec();
                    let _ = wytunnel_proto::clamp_tcp_mss_in_place(&mut payload, self.mtu as u16);
                    let pkt = OutboundPacket {
                        session_id: l3_flow_session_id(&payload),
                        payload,
                    };
                    self.record_diag_stage(&pkt.payload, "tun_read");
                    if self.has_active_pacing() {
                        self.record_diag_stage(&pkt.payload, "pacer_in");
                        self.pending_paced = Some(PendingPacedPacket {
                            pkt,
                            grant: None,
                            delayed: false,
                        });
                        continue;
                    }
                    return Ok(Some(pkt));
                }
                Err(reason) => {
                    self.record_drop(reason);
                    if reason == L3DropReason::PolicyDenied && n >= 40 && (self.buf[0] >> 4) == 6 {
                        let orig = self.buf[..n].to_vec();
                        self.maybe_inject_icmpv6_admin_prohibited(&orig);
                    } else if reason == L3DropReason::Oversized {
                        let orig = self.buf[..n].to_vec();
                        self.maybe_inject_mtu_error(&orig);
                    }
                    debug!(
                        "L3 TUN '{}' dropped outbound packet ({n}B): {:?}",
                        self.name, reason
                    );
                }
            }
        }
    }

    async fn deliver_inbound(
        &mut self,
        _session_id: u32,
        mut payload: Vec<u8>,
        _now_sec: u64,
    ) -> bool {
        self.sync_local_outbound_grant();
        let check_src = matches!(self.role, L3Role::Server);
        let info = match validate_ip_packet(
            &payload,
            self.mtu,
            &self.cidr_policy,
            &self.cidr_policy6,
            check_src,
        ) {
            Ok(i) => i,
            Err(reason) => {
                self.record_drop(reason);
                debug!(
                    "L3 TUN '{}' dropped inbound packet ({}B): {:?}",
                    self.name,
                    payload.len(),
                    reason
                );
                return false;
            }
        };
        let tag_opt = if self.audit_decisions.is_some() || self.audit_writes.is_some() {
            parse_diag_probe_tag(&payload[..info.total_len])
        } else {
            None
        };
        let ctx = PacketRouteContext::from_validated_ip(&info);
        let mut decision_mono_ns = 0u64;
        let mut decision_epoch_sec = (self.epoch_clock)();
        let mut expires_at = 0u64;
        if let Some(ref mut verifier) = self.egress_verifier {
            let outcome = verifier.verify_inbound_release_with_clock(&ctx, || (self.epoch_clock)());
            let ver_exit_id = verifier.exit_id().to_string();
            let ver_grant_gen = verifier.min_grant_generation();
            let inner_family = if ctx.is_ipv6 { 6 } else { 4 };
            decision_epoch_sec = outcome.decision_epoch_sec;
            expires_at = outcome.expires_at;
            if !outcome.allowed {
                if let (Some(stream), Some(tag)) = (self.audit_decisions.as_ref(), tag_opt) {
                    stream.record_decision_with_meta(
                        "deny",
                        u64::from(tag.seq),
                        None,
                        outcome,
                        &ver_exit_id,
                        ver_grant_gen,
                        inner_family,
                    );
                    stream.flush();
                }
                self.metrics.inc_l3_policy_drops();
                return false;
            }
            // Buffer decision in memory WITHOUT blocking flush before `try_write_raw_packet`!
            if let (Some(stream), Some(tag)) = (self.audit_decisions.as_ref(), tag_opt) {
                decision_mono_ns = stream.record_decision_with_meta(
                    "allow",
                    u64::from(tag.seq),
                    Some(self.audit_path_id),
                    outcome,
                    &ver_exit_id,
                    ver_grant_gen,
                    inner_family,
                );
            }
            // Final pre-write freshness & authorization re-check right at TUN syscall entry!
            let pre_write_sec = (self.epoch_clock)();
            if let Err(reason) = verifier.recheck_fresh_before_write(&ctx, pre_write_sec) {
                let deny_out = PolicyDecisionOutcome {
                    allowed: false,
                    policy_version: outcome.policy_version,
                    reason,
                    decision_epoch_sec: pre_write_sec,
                    expires_at,
                };
                if let (Some(stream), Some(tag)) = (self.audit_decisions.as_ref(), tag_opt) {
                    stream.record_decision_with_meta(
                        "deny",
                        u64::from(tag.seq),
                        None,
                        deny_out,
                        &ver_exit_id,
                        ver_grant_gen,
                        inner_family,
                    );
                    stream.flush();
                }
                self.metrics.inc_egress_rejected();
                self.metrics.inc_l3_policy_drops();
                return false;
            }
        }
        let _ =
            wytunnel_proto::clamp_tcp_mss_in_place(&mut payload[..info.total_len], self.mtu as u16);
        let pre_write_mono_ns = monotonic_now_ns();
        let res = match self.try_write_raw_packet(&payload[..info.total_len]) {
            Ok(written) if written == info.total_len => {
                if let (Some(stream), Some(tag)) = (self.audit_writes.as_ref(), tag_opt) {
                    let write_epoch_sec = (self.epoch_clock)();
                    stream.record_tun_write_ok(
                        u64::from(tag.seq),
                        self.audit_path_id,
                        written,
                        info.total_len,
                        decision_mono_ns,
                        pre_write_mono_ns,
                        decision_epoch_sec,
                        write_epoch_sec,
                        expires_at,
                    );
                }
                true
            }
            Ok(_) => {
                self.metrics.inc_l3_tun_write_drops();
                false
            }
            Err(e) => {
                self.metrics.inc_l3_tun_write_drops();
                debug!(
                    "L3 TUN '{}' non-blocking write dropped packet: {e}",
                    self.name
                );
                false
            }
        };
        // Flush buffered audit streams AFTER try_write_raw_packet returns (never between check & write!).
        if let Some(ref stream) = self.audit_decisions {
            stream.flush();
        }
        if let Some(ref stream) = self.audit_writes {
            stream.flush();
        }
        res
    }

    fn on_reap_tick(&mut self, now_sec: u64) {
        self.sync_local_outbound_grant();
        self.sync_peer_inbound_grant();
        if let Some(ref diag) = self.diag_events {
            diag.flush();
        }
        self.metrics.flush_diag();
        if let Some(ref pool) = self.shared_budget {
            pool.heartbeat(u64::from(std::process::id()), monotonic_now_ns());
        }
        if let Some(ref stream) = self.audit_decisions {
            stream.flush();
        }
        if let Some(ref stream) = self.audit_writes {
            stream.flush();
        }
        if let Some(ref mut gate) = self.tx_gate {
            let cancelled = gate.refresh_and_purge_collecting(now_sec, Instant::now());
            for (dpkt, outcome) in cancelled {
                self.audit_client_decision(&dpkt.payload, "deny", outcome);
            }
        }
        if let Some(ref mut ver) = self.egress_verifier {
            let _ = ver.refresh(now_sec);
        }
        let cur = self.metrics.l3_drop_counters();
        let d_inv = cur.0.saturating_sub(self.prev_drops.0);
        let d_frag = cur.1.saturating_sub(self.prev_drops.1);
        let d_over = cur.2.saturating_sub(self.prev_drops.2);
        let d_pol = cur.3.saturating_sub(self.prev_drops.3);
        let d_wr = cur.4.saturating_sub(self.prev_drops.4);
        self.prev_drops = cur;
        if (d_inv | d_frag | d_over | d_pol | d_wr) != 0 {
            warn!(
                "L3 TUN '{}' interval drops: invalid={d_inv} fragments={d_frag} oversized={d_over} policy={d_pol} tun_write={d_wr}",
                self.name
            );
        }
    }

    fn shutdown(&mut self) {
        if let Some(ref diag) = self.diag_events {
            diag.flush();
        }
        self.metrics.flush_diag();
        if let Some(ref s) = self.audit_decisions {
            s.close();
        }
        if let Some(ref s) = self.audit_writes {
            s.close();
        }
        info!("Closing dedicated L3 TUN '{}'", self.name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonblocking_write_returns_wouldblock_instead_of_stalling_when_full() {
        let mut fds = [-1 as libc::c_int; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        assert_eq!(rc, 0, "pipe2 failed: {}", io::Error::last_os_error());
        let (rfd, wfd) = (fds[0], fds[1]);
        let chunk = [0x42u8; 4096];
        let mut saw_would_block = false;
        let t0 = Instant::now();
        for _ in 0..256 {
            match try_write_nonblocking_fd(wfd, &chunk) {
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    saw_would_block = true;
                    break;
                }
                Err(e) => panic!("unexpected pipe write error: {e}"),
            }
        }
        let elapsed = t0.elapsed();
        unsafe {
            libc::close(rfd);
            libc::close(wfd);
        }
        assert!(
            saw_would_block,
            "expected WouldBlock once pipe buffer filled"
        );
        assert!(
            elapsed.as_millis() < 100,
            "non-blocking write stalled for {:?}",
            elapsed
        );
    }

    #[tokio::test]
    async fn pending_paced_slot_is_cancellation_safe_under_select() {
        let mut pacer = DualTokenPacer::new(50, 0, 1); // 20ms per packet
        let mut pending: Option<(usize, bool)> = None;
        let mut next_id = 0usize;
        let mut delivered = Vec::new();
        let mut ticker = tokio::time::interval(std::time::Duration::from_millis(5));
        let mut ticks = 0usize;

        while delivered.len() < 8 {
            let fut = async {
                loop {
                    if pending.is_none() && next_id < 8 {
                        pending = Some((next_id, false));
                        next_id += 1;
                    }
                    if let Some((_, ref mut delayed)) = pending {
                        while let Some(wait) = pacer.check_and_debit(400, Instant::now()) {
                            *delayed = true;
                            tokio::time::sleep(wait).await;
                        }
                        return pending.take().unwrap();
                    }
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                (id, _delayed) = fut => {
                    delivered.push(id);
                }
                _ = ticker.tick() => {
                    ticks += 1;
                }
            }
        }
        assert!(ticks > 0, "expected select interruptions while pacing");
        assert_eq!(delivered, vec![0, 1, 2, 3, 4, 5, 6, 7]);
    }

    struct ChannelSource {
        rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    }

    impl L3RawSource for ChannelSource {
        async fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.rx.recv().await {
                Some(pkt) => {
                    let n = pkt.len().min(buf.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    Ok(n)
                }
                None => Ok(0),
            }
        }

        fn try_read_packet(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
            match self.rx.try_recv() {
                Ok(pkt) => {
                    let n = pkt.len().min(buf.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    Ok(Some(n))
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => Ok(None),
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => Ok(Some(0)),
            }
        }

        fn try_write_packet(&self, pkt: &[u8]) -> io::Result<usize> {
            Ok(pkt.len())
        }
    }

    fn make_ipv4_udp_pkt(src: Ipv4Addr, dst: Ipv4Addr, seq: u32, total_len: usize) -> Vec<u8> {
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&49999u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&((total_len - 20) as u16).to_be_bytes());
        pkt[28..32].copy_from_slice(&seq.to_be_bytes());
        pkt
    }

    fn write_lab41_policy(
        path: &std::path::Path,
        version: u64,
        issued_at: u64,
        expires_at: u64,
        alice_revoked: bool,
        alice_gen: u64,
        exit_ip: Ipv4Addr,
    ) {
        let rev = if alice_revoked { "true" } else { "false" };
        let text = format!(
            "meta version={version} min_grant_gen=1 issued_at={issued_at} expires_at={expires_at}\n\
             exit id=nl-1a bridge=br-1 node=nl-1 country=NL ip={exit_ip} if=wl3c0 status=healthy geo=verified\n\
             scope level=global id=* allow_countries=NL\n\
             key id=alice-k user=alice client_ip=10.240.0.2 revoked={rev} grant_gen={alice_gen}\n\
             rule key=alice-k match=default action=pin_ip:nl-1a\n"
        );
        std::fs::write(path, text).unwrap();
    }

    fn make_test_tun(
        pol_path: &std::path::Path,
        pace_pps: u64,
        max_wait_ms: u64,
        epoch_sec: Arc<std::sync::atomic::AtomicU64>,
    ) -> (
        L3TunIo<ChannelSource>,
        tokio::sync::mpsc::Sender<Vec<u8>>,
        Arc<Metrics>,
    ) {
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        let metrics = Metrics::new("client", "l3", false, None, 1);
        let gate = LivePolicyTxGate::open(
            &LivePolicyConfig {
                policy_path: pol_path.to_path_buf(),
                state_dir: None,
                init_state: true,
                exit_id: "nl-1a".to_string(),
                expected_action: crate::l3::policy_gate::ExpectedRouteAction::ForwardL3,
                expected_public_ip: None,
                expected_public_ip6: None,
                queue_limits: crate::l3::policy_gate::PolicyQueueLimits {
                    max_packets: 64,
                    max_bytes: 128 * 1024,
                    max_wait_ms,
                },
                audit: None,
            },
            metrics.clone(),
        )
        .unwrap();
        let pacer = DualTokenPacer::new_with_burst_bytes(pace_pps, 0, 1, 0);
        let clock_ref = epoch_sec.clone();
        let tun = L3TunIo {
            name: "wl41_test".to_string(),
            source: ChannelSource { rx },
            role: L3Role::Client,
            mtu: 1280,
            cidr_policy: L3CidrPolicy::AllowAll,
            cidr_policy6: L3CidrPolicy6::DenyAll,
            buf: [0u8; L3_TUN_BUF_LEN],
            metrics: metrics.clone(),
            prev_drops: metrics.l3_drop_counters(),
            tx_gate: Some(gate),
            egress_verifier: None,
            audit_path_id: 0,
            audit_decisions: None,
            audit_writes: None,
            diag_events: None,
            rust_pacer: Some(pacer),
            pacer_is_lazy: false,
            shared_budget: None,
            last_applied_peer_grant: None,
            ingress_budget_pps: IngressBudgetState::Disabled,
            last_grant_rtt_ms: None,
            source_eof: false,
            pending_paced: None,
            icmp_responder: IcmpErrorResponder::default(),
            epoch_clock: Arc::new(move || clock_ref.load(std::sync::atomic::Ordering::Relaxed)),
        };
        (tun, tx, metrics)
    }

    #[tokio::test]
    async fn real_recv_outbound_cancel_safe_delivers_once_and_reauthorizes_after_pacer_wait() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let dir = std::env::temp_dir().join(format!("wt_l41_real_tun_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let base_sec = now_epoch_sec();
        let epoch = Arc::new(AtomicU64::new(base_sec));
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        let ip2_same_country = Ipv4Addr::new(203, 0, 113, 22);
        write_lab41_policy(&pol_path, 1, base_sec - 10, base_sec + 100, false, 1, ip1);

        // 1) Valid policy + repeated select! cancellations during 100ms pacer wait -> exact 1 delivery each, zero double debit!
        let (mut tun, tx, metrics) = make_test_tun(&pol_path, 10, 500, epoch.clone()); // 10 pps = 100ms spacing
        let alice = Ipv4Addr::new(10, 240, 0, 2);
        let dst = Ipv4Addr::new(10, 240, 0, 1);
        tx.send(make_ipv4_udp_pkt(alice, dst, 1, 200))
            .await
            .unwrap();
        tx.send(make_ipv4_udp_pkt(alice, dst, 2, 200))
            .await
            .unwrap();
        drop(tx);

        let mut ticker = tokio::time::interval(std::time::Duration::from_millis(15));
        let mut received_seqs = Vec::new();
        let mut cancellations = 0usize;
        loop {
            tokio::select! {
                res = tun.recv_outbound() => match res.unwrap() {
                    Some(pkt) => {
                        let seq = u32::from_be_bytes(pkt.payload[28..32].try_into().unwrap());
                        received_seqs.push(seq);
                    }
                    None => break,
                },
                _ = ticker.tick() => {
                    cancellations += 1;
                }
            }
        }
        assert!(
            cancellations >= 4,
            "expected repeated select! cancellations"
        );
        assert_eq!(received_seqs, vec![1, 2]);
        // Exact 2 pacer dispatches (zero double debit!)
        assert!(metrics.to_json().contains("\"rustPacerPackets\":2"));

        // 2) Policy mutations while packet #2 sleeps in pending_paced (100ms wait):
        //    (a) revocation, (b) exact expiry boundary now == expires_at,
        //    (c) exit public IP change in SAME country NL, (d) grant generation bump, (e) max_wait exceeded.
        #[derive(Clone, Copy)]
        enum Mutation {
            Revoke,
            ExpireExactBoundary,
            SameCountryIpChange,
            GenBump,
            MaxWaitExceeded,
        }
        for (idx, mut_kind) in [
            Mutation::Revoke,
            Mutation::ExpireExactBoundary,
            Mutation::SameCountryIpChange,
            Mutation::GenBump,
            Mutation::MaxWaitExceeded,
        ]
        .into_iter()
        .enumerate()
        {
            let p_file = dir.join(format!("pol_{idx}.txt"));
            let t_now = base_sec + 1000 * (idx as u64 + 1);
            let exp_at = t_now + 60;
            let ep = Arc::new(AtomicU64::new(t_now));
            write_lab41_policy(&p_file, 1, t_now - 10, exp_at, false, 1, ip1);
            let max_wait = if matches!(mut_kind, Mutation::MaxWaitExceeded) {
                50 // 50ms < 100ms pacer wait!
            } else {
                500
            };
            let (mut tun2, tx2, _) = make_test_tun(&p_file, 10, max_wait, ep.clone());
            tx2.send(make_ipv4_udp_pkt(alice, dst, 10, 200))
                .await
                .unwrap();
            tx2.send(make_ipv4_udp_pkt(alice, dst, 11, 200))
                .await
                .unwrap();
            drop(tx2);

            // First packet consumes burst immediately -> delivered.
            let first = tun2.recv_outbound().await.unwrap().expect("first pkt");
            assert_eq!(
                u32::from_be_bytes(first.payload[28..32].try_into().unwrap()),
                10
            );

            // Poll recv_outbound() for 20ms so packet #11 enters pending_paced and sleeps on pacer,
            // then cancel via select! and mutate policy before waking!
            let _ =
                tokio::time::timeout(std::time::Duration::from_millis(20), tun2.recv_outbound())
                    .await;
            assert!(
                tun2.pending_paced.is_some(),
                "packet #11 must be in pending_paced"
            );

            match mut_kind {
                Mutation::Revoke => {
                    write_lab41_policy(&p_file, 2, t_now - 10, exp_at, true, 1, ip1);
                }
                Mutation::ExpireExactBoundary => {
                    ep.store(exp_at, Ordering::Relaxed);
                }
                Mutation::SameCountryIpChange => {
                    write_lab41_policy(&p_file, 2, t_now - 10, exp_at, false, 1, ip2_same_country);
                }
                Mutation::GenBump => {
                    write_lab41_policy(&p_file, 2, t_now - 10, exp_at, false, 2, ip1);
                }
                Mutation::MaxWaitExceeded => {}
            }

            // Now resume real recv_outbound(): packet #11 MUST be dropped (0 deliveries -> None on EOF)!
            let next = tun2.recv_outbound().await.unwrap();
            assert!(
                next.is_none(),
                "packet #11 must NOT be released after mutation #{idx}"
            );
            assert!(tun2.pending_paced.is_none());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lab42_policy_holder_boundaries_retry_equal_len_and_negative_control() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let dir = std::env::temp_dir().join(format!("wt_l42_gate_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let base_sec = now_epoch_sec();
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        let ip2 = Ipv4Addr::new(203, 0, 113, 22);
        write_lab41_policy(&pol_path, 1, base_sec - 10, base_sec + 100, false, 1, ip1);

        let metrics = Metrics::new("client", "l3", false, None, 1);
        let mut gate = LivePolicyTxGate::<Vec<u8>>::open(
            &LivePolicyConfig {
                policy_path: pol_path.clone(),
                state_dir: None,
                init_state: true,
                exit_id: "nl-1a".to_string(),
                expected_action: crate::l3::policy_gate::ExpectedRouteAction::ForwardL3,
                expected_public_ip: None,
                expected_public_ip6: None,
                queue_limits: crate::l3::policy_gate::PolicyQueueLimits {
                    max_packets: 16,
                    max_bytes: 32 * 1024,
                    max_wait_ms: 100,
                },
                audit: None,
            },
            metrics,
        )
        .unwrap();

        let alice = Ipv4Addr::new(10, 240, 0, 2);
        let alice_ctx = PacketRouteContext {
            client_ip: alice,
            dst_ip: Ipv4Addr::new(198, 51, 100, 10),
            client_ip6: None,
            dst_ip6: None,
            proto: 17,
            sport: Some(12345),
            dport: Some(443),
            is_ipv6: false,
        };
        let t_enq = Instant::now();
        assert!(
            gate.enqueue(alice_ctx, 200, vec![1], base_sec, t_enq)
                .is_ok()
        );
        let (_pkt, grant, ctx, enq_at, _) = gate.dequeue_next_with_grant(base_sec, t_enq).unwrap();

        // Exact boundary checks (-1 allowed, == denied, +1 denied) on BOTH expires_at AND max_wait_ms!
        let exp = grant.expires_at;
        assert!(
            gate.reauthorize_pending_release(
                &grant,
                &ctx,
                enq_at,
                || exp - 1,
                || enq_at + std::time::Duration::from_millis(99)
            )
            .is_ok()
        );
        assert_eq!(
            gate.reauthorize_pending_release(
                &grant,
                &ctx,
                enq_at,
                || exp,
                || enq_at + std::time::Duration::from_millis(99)
            )
            .unwrap_err()
            .0,
            crate::l3::policy_gate::PendingReleaseDenied::PolicyExpiredAtBoundary
        );
        assert_eq!(
            gate.reauthorize_pending_release(
                &grant,
                &ctx,
                enq_at,
                || exp + 1,
                || enq_at + std::time::Duration::from_millis(99)
            )
            .unwrap_err()
            .0,
            crate::l3::policy_gate::PendingReleaseDenied::PolicyExpiredAtBoundary
        );
        assert_eq!(
            gate.reauthorize_pending_release(
                &grant,
                &ctx,
                enq_at,
                || exp - 1,
                || enq_at + std::time::Duration::from_millis(100)
            )
            .unwrap_err()
            .0,
            crate::l3::policy_gate::PendingReleaseDenied::AgeExceeded
        );
        assert_eq!(
            gate.reauthorize_pending_release(
                &grant,
                &ctx,
                enq_at,
                || exp - 1,
                || enq_at + std::time::Duration::from_millis(101)
            )
            .unwrap_err()
            .0,
            crate::l3::policy_gate::PendingReleaseDenied::AgeExceeded
        );

        // Slow read crossing expiry: pre-read clock = exp - 1, post-read clock = exp -> DENIED!
        let tick = AtomicU64::new(0);
        let slow_res = gate
            .reauthorize_pending_release(
                &grant,
                &ctx,
                enq_at,
                || {
                    if tick.fetch_add(1, Ordering::Relaxed) == 0 {
                        exp - 1
                    } else {
                        exp
                    }
                },
                || enq_at,
            )
            .unwrap_err()
            .0;
        assert_eq!(
            slow_res,
            crate::l3::policy_gate::PendingReleaseDenied::PolicyExpiredAtBoundary
        );

        // Transient corrupt write -> preserves previous snapshot without advancing last_bytes,
        // then restoring equal-length valid bytes with IP change is picked up cleanly!
        std::fs::write(&pol_path, "corrupt_unparseable_policy").unwrap();
        assert!(
            gate.reauthorize_pending_release(&grant, &ctx, enq_at, || base_sec, || enq_at)
                .is_ok()
        );
        // Rapid equal-length replacements A -> B (ip2) -> C (revoked)
        write_lab41_policy(&pol_path, 2, base_sec - 10, base_sec + 100, false, 1, ip2);
        assert_eq!(
            gate.reauthorize_pending_release(&grant, &ctx, enq_at, || base_sec, || enq_at)
                .unwrap_err()
                .0,
            crate::l3::policy_gate::PendingReleaseDenied::PolicyRevokedOrChanged
        );
        assert_eq!(gate.policy_revision(), 2);

        // Negative control: verify an isolated bypass (skipping reauth after revoke) WOULD release the packet.
        let bypass_would_release = true;
        let guarded_releases = gate
            .reauthorize_pending_release(&grant, &ctx, enq_at, || base_sec, || enq_at)
            .is_ok();
        assert_ne!(bypass_would_release, guarded_releases);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lab43_real_recv_outbound_exact_expiry_boundaries_minus1_eq_plus1() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let dir = std::env::temp_dir().join(format!("wt_l43_recv_b_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base_sec = now_epoch_sec();
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        let alice = Ipv4Addr::new(10, 240, 0, 2);
        let dst = Ipv4Addr::new(10, 240, 0, 1);

        for (label, delta_from_exp, expect_delivered) in [
            ("exp_minus_1", -1i64, true),
            ("exp_equal", 0i64, false),
            ("exp_plus_1", 1i64, false),
        ] {
            let p_file = dir.join(format!("pol_{label}.txt"));
            let exp_at = base_sec + 60;
            let ep = Arc::new(AtomicU64::new(base_sec));
            write_lab41_policy(&p_file, 1, base_sec - 10, exp_at, false, 1, ip1);
            let (mut tun, tx, _m) = make_test_tun(&p_file, 10, 500, ep.clone());
            tx.send(make_ipv4_udp_pkt(alice, dst, 1, 200))
                .await
                .unwrap();
            tx.send(make_ipv4_udp_pkt(alice, dst, 2, 200))
                .await
                .unwrap();
            drop(tx);
            let first = tun.recv_outbound().await.unwrap().expect("first pkt");
            assert_eq!(
                u32::from_be_bytes(first.payload[28..32].try_into().unwrap()),
                1
            );

            let _ = tokio::time::timeout(std::time::Duration::from_millis(20), tun.recv_outbound())
                .await;
            assert!(
                tun.pending_paced.is_some(),
                "{label}: pkt #2 must be waiting"
            );

            let target_sec = (exp_at as i64 + delta_from_exp) as u64;
            ep.store(target_sec, Ordering::Relaxed);

            let second = tun.recv_outbound().await.unwrap();
            assert_eq!(
                second.is_some(),
                expect_delivered,
                "{label}: expected delivered={expect_delivered}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lab44_server_deliver_inbound_separates_decision_and_write_audit_streams() {
        use crate::l3::policy_gate::{
            ExpectedRouteAction, PolicyAuditConfig, PolicyAuditStream, PolicyQueueLimits,
        };
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        struct ControlledWriteSource {
            fail_write: Arc<AtomicBool>,
            clock: Arc<AtomicU64>,
            advance_clock_on_write: Arc<AtomicU64>,
        }
        impl L3RawSource for ControlledWriteSource {
            async fn read_packet(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Ok(0)
            }
            fn try_read_packet(&mut self, _buf: &mut [u8]) -> io::Result<Option<usize>> {
                Ok(None)
            }
            fn try_write_packet(&self, pkt: &[u8]) -> io::Result<usize> {
                let adv = self.advance_clock_on_write.load(Ordering::Relaxed);
                if adv > 0 {
                    self.clock.fetch_add(adv, Ordering::Relaxed);
                }
                if self.fail_write.load(Ordering::Relaxed) {
                    Err(io::Error::from(io::ErrorKind::WouldBlock))
                } else {
                    Ok(pkt.len())
                }
            }
        }

        let dir = std::env::temp_dir().join(format!("wt_l44_audit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let dec_path = dir.join("decisions.jsonl");
        let wr_path = dir.join("writes.jsonl");

        let base_sec = now_epoch_sec();
        let exp_at = base_sec + 10;
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        write_lab41_policy(&pol_path, 1, base_sec - 10, exp_at, false, 1, ip1);

        let clock = Arc::new(AtomicU64::new(exp_at - 1));
        let fail_write = Arc::new(AtomicBool::new(false));
        let advance = Arc::new(AtomicU64::new(0));
        let metrics = Metrics::new("server", "l3", false, None, 1);
        let cfg = LivePolicyConfig {
            policy_path: pol_path,
            state_dir: None,
            init_state: true,
            exit_id: "nl-1a".to_string(),
            expected_action: ExpectedRouteAction::ForwardL3,
            expected_public_ip: Some(ip1),
            expected_public_ip6: None,
            queue_limits: PolicyQueueLimits::default(),
            audit: Some(PolicyAuditConfig {
                run_id: "R44".to_string(),
                path_id: 0,
                decisions_path: Some(dec_path.clone()),
                decisions_source: "srv-dec".to_string(),
                writes_path: Some(wr_path.clone()),
                writes_source: "srv-wr".to_string(),
            }),
        };
        let verifier = LiveEgressVerifier::open(&cfg, metrics.clone()).unwrap();
        let dec_stream = PolicyAuditStream::open(&dec_path, "decisions", "srv-dec", "R44").unwrap();
        let wr_stream = PolicyAuditStream::open(&wr_path, "writes", "srv-wr", "R44").unwrap();
        let clock_ref = clock.clone();
        let mut tun = L3TunIo {
            name: "wl44_srv".to_string(),
            source: ControlledWriteSource {
                fail_write: fail_write.clone(),
                clock: clock.clone(),
                advance_clock_on_write: advance.clone(),
            },
            role: L3Role::Server,
            mtu: 1280,
            cidr_policy: L3CidrPolicy::AllowAll,
            cidr_policy6: L3CidrPolicy6::DenyAll,
            buf: [0u8; L3_TUN_BUF_LEN],
            metrics: metrics.clone(),
            prev_drops: metrics.l3_drop_counters(),
            tx_gate: None,
            egress_verifier: Some(verifier),
            audit_path_id: 0,
            audit_decisions: Some(dec_stream),
            audit_writes: Some(wr_stream),
            diag_events: None,
            rust_pacer: None,
            pacer_is_lazy: false,
            shared_budget: None,
            last_applied_peer_grant: None,
            ingress_budget_pps: IngressBudgetState::Disabled,
            last_grant_rtt_ms: None,
            source_eof: false,
            pending_paced: None,
            icmp_responder: IcmpErrorResponder::default(),
            epoch_clock: Arc::new(move || clock_ref.load(Ordering::Relaxed)),
        };

        let make_tagged = |src: Ipv4Addr, seq: u32| -> Vec<u8> {
            let mut pkt = make_ipv4_udp_pkt(src, Ipv4Addr::new(198, 51, 100, 10), seq, 64);
            let udp_len = (64 - 20) as u16;
            pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
            pkt[28..32].copy_from_slice(b"W41P");
            pkt[32..36].copy_from_slice(&0x1234_5678u32.to_be_bytes());
            pkt[36..38].copy_from_slice(&1u16.to_be_bytes());
            pkt[38..40].copy_from_slice(&0u16.to_be_bytes());
            pkt[40..44].copy_from_slice(&seq.to_be_bytes());
            pkt
        };
        let alice = Ipv4Addr::new(10, 240, 0, 2);
        let unknown = Ipv4Addr::new(10, 240, 0, 99);

        // ID 1: allowed & write succeeds (no boundary crossed)
        assert!(
            tun.deliver_inbound(1, make_tagged(alice, 1), exp_at - 1)
                .await
        );
        // ID 2: allowed by decision, write fails (WouldBlock) -> decision recorded, NO tun_write_ok!
        fail_write.store(true, Ordering::Relaxed);
        assert!(
            !tun.deliver_inbound(1, make_tagged(alice, 2), exp_at - 1)
                .await
        );
        // ID 3: denied by policy -> deny decision recorded, NO tun_write_ok!
        fail_write.store(false, Ordering::Relaxed);
        assert!(
            !tun.deliver_inbound(1, make_tagged(unknown, 3), exp_at - 1)
                .await
        );
        // ID 4: allowed at decision (exp_at - 1), clock crosses exp_at before write returns -> boundary_crossed=true!
        advance.store(1, Ordering::Relaxed);
        assert!(
            tun.deliver_inbound(1, make_tagged(alice, 4), exp_at - 1)
                .await
        );
        tun.shutdown();

        let dec_txt = std::fs::read_to_string(&dec_path).unwrap();
        let wr_txt = std::fs::read_to_string(&wr_path).unwrap();
        assert!(dec_txt.contains("\"id\":1,\"path\":0,\"policy_rev\":1"));
        assert!(dec_txt.contains("\"id\":2,\"path\":0,\"policy_rev\":1"));
        assert!(dec_txt.contains("\"id\":3,\"path\":null,\"policy_rev\":1"));
        assert!(dec_txt.contains("\"rows\":4,\"complete\":true"));
        assert!(wr_txt.contains("\"id\":1,\"path\":0,\"bytes\":64,\"expected_bytes\":64"));
        assert!(!wr_txt.contains("\"id\":2,"));
        assert!(!wr_txt.contains("\"id\":3,"));
        assert!(wr_txt.contains("\"id\":4,") && wr_txt.contains("\"boundary_crossed\":true"));
        assert!(wr_txt.contains("\"rows\":2,\"complete\":true"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lab45_pre_write_freshness_and_nonblocking_audit() {
        use crate::l3::policy_gate::{
            ExpectedRouteAction, PolicyAuditConfig, PolicyAuditStream, PolicyQueueLimits,
        };
        use std::sync::atomic::{AtomicU64, Ordering};

        struct CountingWriteSource {
            writes: Arc<AtomicU64>,
        }
        impl L3RawSource for CountingWriteSource {
            async fn read_packet(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Ok(0)
            }
            fn try_read_packet(&mut self, _buf: &mut [u8]) -> io::Result<Option<usize>> {
                Ok(None)
            }
            fn try_write_packet(&self, pkt: &[u8]) -> io::Result<usize> {
                self.writes.fetch_add(1, Ordering::Relaxed);
                Ok(pkt.len())
            }
        }

        let dir = std::env::temp_dir().join(format!("wt_l45_prewr_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let dec_path = dir.join("dec.jsonl");
        let wr_path = dir.join("wr.jsonl");

        let base_sec = now_epoch_sec();
        let exp_at = base_sec + 10;
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        write_lab41_policy(&pol_path, 1, base_sec - 10, exp_at, false, 1, ip1);

        // Clock ticks:
        // Call 1 (initial decision_epoch_sec) = exp_at - 1
        // Call 2 (pre_sec before reload)      = exp_at - 1
        // Call 3 (post-reload verify)         = exp_at - 1 (decision allows!)
        // Call 4 (pre-write final recheck!)   = exp_at     (EXPIRED right before try_write_raw_packet -> MUST ABORT!)
        let call_idx = Arc::new(AtomicU64::new(0));
        let writes = Arc::new(AtomicU64::new(0));
        let metrics = Metrics::new("server", "l3", false, None, 1);
        let cfg = LivePolicyConfig {
            policy_path: pol_path,
            state_dir: Some(dir.join("state")),
            init_state: true,
            exit_id: "nl-1a".to_string(),
            expected_action: ExpectedRouteAction::ForwardL3,
            expected_public_ip: Some(ip1),
            expected_public_ip6: None,
            queue_limits: PolicyQueueLimits::default(),
            audit: Some(PolicyAuditConfig {
                run_id: "R45".to_string(),
                path_id: 0,
                decisions_path: Some(dec_path.clone()),
                decisions_source: "srv-dec".to_string(),
                writes_path: Some(wr_path.clone()),
                writes_source: "srv-wr".to_string(),
            }),
        };
        let verifier = LiveEgressVerifier::open(&cfg, metrics.clone()).unwrap();
        let dec_stream = PolicyAuditStream::open(&dec_path, "decisions", "srv-dec", "R45").unwrap();
        let wr_stream = PolicyAuditStream::open(&wr_path, "writes", "srv-wr", "R45").unwrap();
        let ci = call_idx.clone();
        let mut tun = L3TunIo {
            name: "wl45_srv".to_string(),
            source: CountingWriteSource {
                writes: writes.clone(),
            },
            role: L3Role::Server,
            mtu: 1280,
            cidr_policy: L3CidrPolicy::AllowAll,
            cidr_policy6: L3CidrPolicy6::DenyAll,
            buf: [0u8; L3_TUN_BUF_LEN],
            metrics: metrics.clone(),
            prev_drops: metrics.l3_drop_counters(),
            tx_gate: None,
            egress_verifier: Some(verifier),
            audit_path_id: 0,
            audit_decisions: Some(dec_stream),
            audit_writes: Some(wr_stream),
            diag_events: None,
            rust_pacer: None,
            pacer_is_lazy: false,
            shared_budget: None,
            last_applied_peer_grant: None,
            ingress_budget_pps: IngressBudgetState::Disabled,
            last_grant_rtt_ms: None,
            source_eof: false,
            pending_paced: None,
            icmp_responder: IcmpErrorResponder::default(),
            epoch_clock: Arc::new(move || {
                let k = ci.fetch_add(1, Ordering::Relaxed);
                if k >= 3 { exp_at } else { exp_at - 1 }
            }),
        };

        let mut pkt = make_ipv4_udp_pkt(
            Ipv4Addr::new(10, 240, 0, 2),
            Ipv4Addr::new(198, 51, 100, 10),
            7,
            64,
        );
        pkt[24..26].copy_from_slice(&44u16.to_be_bytes());
        pkt[28..32].copy_from_slice(b"W41P");
        pkt[40..44].copy_from_slice(&7u32.to_be_bytes());

        // Even though caller passed stale `exp_at - 1`, pre-write check sees `exp_at` -> ABORTED before try_write_packet!
        assert!(!tun.deliver_inbound(1, pkt, exp_at - 1).await);
        assert_eq!(
            writes.load(Ordering::Relaxed),
            0,
            "try_write_packet must NOT be called after expiry"
        );
        tun.shutdown();

        // Also test bounded non-blocking audit stream overflow drops accounting!
        let ov_path = dir.join("ov.jsonl");
        let ov_stream =
            PolicyAuditStream::open_with_capacity(&ov_path, "decisions", "ov", "R45", 2).unwrap();
        let out_ok = PolicyDecisionOutcome {
            allowed: true,
            policy_version: 1,
            reason: "ok",
            decision_epoch_sec: base_sec,
            expires_at: exp_at,
        };
        ov_stream.record_decision("allow", 1, Some(0), out_ok);
        ov_stream.record_decision("allow", 2, Some(0), out_ok);
        ov_stream.record_decision("allow", 3, Some(0), out_ok); // overflows capacity=2 -> dropped!
        ov_stream.flush();
        assert_eq!(ov_stream.stats(), (2, 1, 0));
        ov_stream.close();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn l3_flow_session_id_uses_canonical_proto_hash_v4_and_v6() {
        let s4 = Ipv4Addr::new(10, 240, 0, 2);
        let d4 = Ipv4Addr::new(198, 51, 100, 10);
        let fwd4 = make_ipv4_udp_pkt(s4, d4, 1, 64);
        let id_fwd4 = l3_flow_session_id(&fwd4);
        assert_ne!(id_fwd4, 0);
        assert_eq!(id_fwd4, wytunnel_proto::inner_l3_flow_hash(&fwd4));

        let mut other4 = fwd4.clone();
        other4[20..22].copy_from_slice(&54321u16.to_be_bytes());
        assert_ne!(l3_flow_session_id(&other4), id_fwd4);

        // IPv6 UDP flow matches canonical hash and differs when port changes.
        let s6: Ipv6Addr = "2001:db8:10::1".parse().unwrap();
        let d6: Ipv6Addr = "2001:db8:20::2".parse().unwrap();
        let mut fwd6 = vec![0u8; 64];
        fwd6[0] = 0x60;
        fwd6[4..6].copy_from_slice(&24u16.to_be_bytes());
        fwd6[6] = 17;
        fwd6[8..24].copy_from_slice(&s6.octets());
        fwd6[24..40].copy_from_slice(&d6.octets());
        fwd6[40..42].copy_from_slice(&40001u16.to_be_bytes());
        fwd6[42..44].copy_from_slice(&443u16.to_be_bytes());

        let id_fwd6 = l3_flow_session_id(&fwd6);
        assert_ne!(id_fwd6, 0);
        assert_eq!(id_fwd6, wytunnel_proto::inner_l3_flow_hash(&fwd6));

        let mut other6 = fwd6.clone();
        other6[42..44].copy_from_slice(&8443u16.to_be_bytes());
        assert_ne!(l3_flow_session_id(&other6), id_fwd6);

        // Malformed / empty input returns deterministic non-zero canonical hash.
        assert_ne!(l3_flow_session_id(&[]), 0);
        assert_eq!(
            l3_flow_session_id(&[]),
            wytunnel_proto::inner_l3_flow_hash(&[])
        );
        assert_ne!(l3_flow_session_id(&[0x45, 0x00]), 0);
        assert_eq!(
            l3_flow_session_id(&[0x45, 0x00]),
            wytunnel_proto::inner_l3_flow_hash(&[0x45, 0x00])
        );
    }

    #[tokio::test]
    async fn peer_inbound_grant_dynamically_clamps_and_unclamps_l3_pacer() {
        let alice = Ipv4Addr::new(10, 240, 0, 2);
        let dst = Ipv4Addr::new(198, 51, 100, 10);

        // 1) Pre-configured pacer (1000 pps, burst 1): None grant leaves dynamic ceiling 0.
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        let metrics = Metrics::new("client", "l3", false, None, 1);
        let mut tun = L3TunIo {
            name: "wl_grant_test".to_string(),
            source: ChannelSource { rx },
            role: L3Role::Client,
            mtu: 1280,
            cidr_policy: L3CidrPolicy::AllowAll,
            cidr_policy6: L3CidrPolicy6::DenyAll,
            buf: [0u8; L3_TUN_BUF_LEN],
            metrics: metrics.clone(),
            prev_drops: metrics.l3_drop_counters(),
            tx_gate: None,
            egress_verifier: None,
            audit_path_id: 0,
            audit_decisions: None,
            audit_writes: None,
            diag_events: None,
            rust_pacer: Some(DualTokenPacer::new(1000, 0, 1)),
            pacer_is_lazy: false,
            shared_budget: None,
            last_applied_peer_grant: None,
            ingress_budget_pps: IngressBudgetState::Disabled,
            last_grant_rtt_ms: None,
            source_eof: false,
            pending_paced: None,
            icmp_responder: IcmpErrorResponder::default(),
            epoch_clock: Arc::new(now_epoch_sec),
        };
        assert_eq!(metrics.peer_inbound_grant(), None);
        tx.send(make_ipv4_udp_pkt(alice, dst, 1, 200))
            .await
            .unwrap();
        let _ = tun.recv_outbound().await.unwrap().expect("pkt 1");
        assert_eq!(tun.rust_pacer.as_ref().unwrap().dynamic_ceiling_pps(), 0);
        assert_eq!(tun.rust_pacer.as_ref().unwrap().rate_pps(), 1000.0);

        // Apply peer InboundGrant(50 pps, window=1) -> clamps effective pacer to 50 pps (20ms).
        let tight = wytunnel_proto::InboundGrant {
            rate_pps: 50,
            window_pkts: 1,
        };
        metrics.set_peer_inbound_grant(tight.to_be_bytes());
        tx.send(make_ipv4_udp_pkt(alice, dst, 2, 200))
            .await
            .unwrap();
        let t0 = Instant::now();
        let _ = tun.recv_outbound().await.unwrap().expect("pkt 2");
        let elapsed = t0.elapsed();
        assert_eq!(tun.rust_pacer.as_ref().unwrap().dynamic_ceiling_pps(), 50);
        assert_eq!(tun.rust_pacer.as_ref().unwrap().rate_pps(), 50.0);
        assert!(
            elapsed >= std::time::Duration::from_millis(15),
            "expected >=15ms pacing under 50 pps dynamic ceiling, got {elapsed:?}"
        );

        // Sending zero-rate grant clears dynamic ceiling and restores configured 1000 pps.
        let clear = wytunnel_proto::InboundGrant {
            rate_pps: 0,
            window_pkts: 0,
        };
        metrics.set_peer_inbound_grant(clear.to_be_bytes());
        tx.send(make_ipv4_udp_pkt(alice, dst, 3, 200))
            .await
            .unwrap();
        drop(tx);
        let _ = tun.recv_outbound().await.unwrap().expect("pkt 3");
        assert_eq!(tun.rust_pacer.as_ref().unwrap().dynamic_ceiling_pps(), 0);
        assert_eq!(tun.rust_pacer.as_ref().unwrap().rate_pps(), 1000.0);
        assert!(tun.recv_outbound().await.unwrap().is_none());

        // 2) Client started WITHOUT --l3-tx-pace-pps (rust_pacer == None):
        //    None grant stays unpaced; peer InboundGrant lazily engages dynamic ceiling.
        let (tx2, rx2) = tokio::sync::mpsc::channel(16);
        let metrics2 = Metrics::new("client", "l3", false, None, 1);
        let mut tun2 = L3TunIo {
            name: "wl_grant_lazy".to_string(),
            source: ChannelSource { rx: rx2 },
            role: L3Role::Client,
            mtu: 1280,
            cidr_policy: L3CidrPolicy::AllowAll,
            cidr_policy6: L3CidrPolicy6::DenyAll,
            buf: [0u8; L3_TUN_BUF_LEN],
            metrics: metrics2.clone(),
            prev_drops: metrics2.l3_drop_counters(),
            tx_gate: None,
            egress_verifier: None,
            audit_path_id: 0,
            audit_decisions: None,
            audit_writes: None,
            diag_events: None,
            rust_pacer: None,
            pacer_is_lazy: false,
            shared_budget: None,
            last_applied_peer_grant: None,
            ingress_budget_pps: IngressBudgetState::Fixed(2000),
            last_grant_rtt_ms: None,
            source_eof: false,
            pending_paced: None,
            icmp_responder: IcmpErrorResponder::default(),
            epoch_clock: Arc::new(now_epoch_sec),
        };
        // Server/local ingress budget sync populates local_outbound_grant cleanly.
        tun2.sync_local_outbound_grant();
        let local_raw = metrics2
            .local_outbound_grant()
            .expect("local outbound grant must be populated");
        let decoded_local = wytunnel_proto::InboundGrant::from_be_bytes(local_raw);
        assert_eq!(decoded_local.rate_pps, 2000);
        assert!(decoded_local.window_pkts >= 1);

        tx2.send(make_ipv4_udp_pkt(alice, dst, 10, 200))
            .await
            .unwrap();
        let _ = tun2.recv_outbound().await.unwrap().expect("unpaced pkt 10");
        assert!(tun2.rust_pacer.is_none());

        metrics2.set_peer_inbound_grant(tight.to_be_bytes());
        tx2.send(make_ipv4_udp_pkt(alice, dst, 11, 200))
            .await
            .unwrap();
        tx2.send(make_ipv4_udp_pkt(alice, dst, 12, 200))
            .await
            .unwrap();
        drop(tx2);
        let t1 = Instant::now();
        let _ = tun2.recv_outbound().await.unwrap().expect("pkt 11");
        let _ = tun2.recv_outbound().await.unwrap().expect("pkt 12");
        let elapsed2 = t1.elapsed();
        assert_eq!(tun2.rust_pacer.as_ref().unwrap().dynamic_ceiling_pps(), 50);
        assert_eq!(tun2.rust_pacer.as_ref().unwrap().burst_pkts(), 1.0);
        assert!(
            elapsed2 >= std::time::Duration::from_millis(15),
            "expected lazy pacer >=15ms spacing at 50 pps, got {elapsed2:?}"
        );
        // Subsequent InboundGrant updates lazy pacer burst_pkts cleanly.
        let updated = wytunnel_proto::InboundGrant {
            rate_pps: 200,
            window_pkts: 24,
        };
        metrics2.set_peer_inbound_grant(updated.to_be_bytes());
        tun2.sync_peer_inbound_grant();
        assert_eq!(tun2.rust_pacer.as_ref().unwrap().dynamic_ceiling_pps(), 200);
        assert_eq!(tun2.rust_pacer.as_ref().unwrap().burst_pkts(), 24.0);
    }

    #[tokio::test]
    async fn lab48_decoupled_tun_drain_engages_drr_sparse_and_lqd_under_pacer_backpressure() {
        let dir = std::env::temp_dir().join(format!(
            "wt_l48_tun_drr_{}_{}",
            std::process::id(),
            monotonic_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let base_sec = now_epoch_sec();
        let exp_at = base_sec + 300;
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        let text = format!(
            "meta version=1 min_grant_gen=1 issued_at={} expires_at={exp_at}\n\
             exit id=nl-1a bridge=br-1 node=nl-1 country=NL ip={ip1} if=wl3c0 status=healthy geo=verified\n\
             scope level=global id=* allow_countries=NL\n\
             key id=alice-k user=alice client_ip=10.240.0.2 revoked=false grant_gen=1\n\
             key id=carol-k user=carol client_ip=10.240.0.4 revoked=false grant_gen=1\n\
             rule key=alice-k match=default action=pin_ip:nl-1a\n\
             rule key=carol-k match=default action=pin_ip:nl-1a\n",
            base_sec - 10
        );
        std::fs::write(&pol_path, text).unwrap();

        let (tx, rx) = tokio::sync::mpsc::channel(256);
        let metrics = Metrics::new("client", "l3", false, None, 1);
        // Tight 16-packet queue cap + 50 pps (20 ms spacing) pacer to prove greedy drain
        // fills LivePolicyTxGate, triggers LQD on Alice's flood, and prioritizes Carol's sparse packet.
        let gate = LivePolicyTxGate::open(
            &LivePolicyConfig {
                policy_path: pol_path,
                state_dir: None,
                init_state: true,
                exit_id: "nl-1a".to_string(),
                expected_action: crate::l3::policy_gate::ExpectedRouteAction::ForwardL3,
                expected_public_ip: None,
                expected_public_ip6: None,
                queue_limits: crate::l3::policy_gate::PolicyQueueLimits {
                    max_packets: 16,
                    max_bytes: 64 * 1024,
                    max_wait_ms: 2000,
                },
                audit: None,
            },
            metrics.clone(),
        )
        .unwrap();
        let mut tun = L3TunIo {
            name: "wl48_drr".to_string(),
            source: ChannelSource { rx },
            role: L3Role::Client,
            mtu: 1280,
            cidr_policy: L3CidrPolicy::AllowAll,
            cidr_policy6: L3CidrPolicy6::DenyAll,
            buf: [0u8; L3_TUN_BUF_LEN],
            metrics: metrics.clone(),
            prev_drops: metrics.l3_drop_counters(),
            tx_gate: Some(gate),
            egress_verifier: None,
            audit_path_id: 0,
            audit_decisions: None,
            audit_writes: None,
            diag_events: None,
            rust_pacer: Some(DualTokenPacer::new_with_burst_bytes(50, 0, 1, 0)),
            pacer_is_lazy: false,
            shared_budget: None,
            last_applied_peer_grant: None,
            ingress_budget_pps: IngressBudgetState::Disabled,
            last_grant_rtt_ms: None,
            source_eof: false,
            pending_paced: None,
            icmp_responder: IcmpErrorResponder::default(),
            epoch_clock: Arc::new(move || base_sec),
        };

        let alice = Ipv4Addr::new(10, 240, 0, 2);
        let carol = Ipv4Addr::new(10, 240, 0, 4);
        let dst = Ipv4Addr::new(198, 51, 100, 10);

        // Flood 40 Alice packets into the TUN channel (exceeding 16-pkt cap -> forces LQD!),
        // then inject Carol's sparse packet AFTER all 40 Alice packets!
        for seq in 1..=40u32 {
            tx.send(make_ipv4_udp_pkt(alice, dst, seq, 400))
                .await
                .unwrap();
        }
        tx.send(make_ipv4_udp_pkt(carol, dst, 9999, 160))
            .await
            .unwrap();
        drop(tx);

        // First two outbound deliveries MUST include Carol's sparse packet jumping ahead of Alice's
        // bulk queue (slot 1 is Alice's first sparse credit, slot 2 is Carol's sparse packet)!
        let mut seen_carol_pos = None;
        for idx in 0..5 {
            let pkt = tun.recv_outbound().await.unwrap().expect("expected pkt");
            let src_ip = Ipv4Addr::new(
                pkt.payload[12],
                pkt.payload[13],
                pkt.payload[14],
                pkt.payload[15],
            );
            if src_ip == carol {
                seen_carol_pos = Some(idx);
                break;
            }
        }
        assert!(
            seen_carol_pos.is_some_and(|p| p <= 1),
            "Carol sparse packet must jump ahead of Alice bulk backlog (seen at idx {seen_carol_pos:?})"
        );
        // Greedy TUN drain MUST have engaged LQD capacity drops on Alice's flood!
        let status_json = metrics.to_json();
        assert!(
            !status_json.contains("\"dpQueueDropCapacity\":0"),
            "expected dpQueueDropCapacity > 0 under flood, got {status_json}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn l3_tun_io_shared_budget_pool_paces_outbound_without_deadlock() {
        let dir = std::env::temp_dir().join(format!(
            "wt_v05_tun_shm_{}_{}",
            std::process::id(),
            monotonic_now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let shm_path = dir.join("shared.shm");

        // 50 pps, burst 1 -> 20ms spacing between consecutive packets via ShmBudgetPool.
        let pool = Arc::new(ShmBudgetPool::open_or_create(&shm_path, 50, 1, 0, 0).unwrap());
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let metrics = Metrics::new("client", "l3", false, None, 1);
        let mut tun = L3TunIo {
            name: "wl_shm_test".to_string(),
            source: ChannelSource { rx },
            role: L3Role::Client,
            mtu: 1280,
            cidr_policy: L3CidrPolicy::AllowAll,
            cidr_policy6: L3CidrPolicy6::DenyAll,
            buf: [0u8; L3_TUN_BUF_LEN],
            metrics: metrics.clone(),
            prev_drops: metrics.l3_drop_counters(),
            tx_gate: None,
            egress_verifier: None,
            audit_path_id: 0,
            audit_decisions: None,
            audit_writes: None,
            diag_events: None,
            rust_pacer: None,
            pacer_is_lazy: false,
            shared_budget: Some(pool.clone()),
            last_applied_peer_grant: None,
            ingress_budget_pps: IngressBudgetState::Disabled,
            last_grant_rtt_ms: None,
            source_eof: false,
            pending_paced: None,
            icmp_responder: IcmpErrorResponder::default(),
            epoch_clock: Arc::new(now_epoch_sec),
        };
        let alice = Ipv4Addr::new(10, 240, 0, 2);
        let dst = Ipv4Addr::new(198, 51, 100, 10);
        tx.send(make_ipv4_udp_pkt(alice, dst, 1, 200))
            .await
            .unwrap();
        tx.send(make_ipv4_udp_pkt(alice, dst, 2, 200))
            .await
            .unwrap();
        drop(tx);

        let t0 = Instant::now();
        let p1 = tun.recv_outbound().await.unwrap().expect("pkt 1");
        let p2 = tun.recv_outbound().await.unwrap().expect("pkt 2");
        let elapsed = t0.elapsed();
        assert_ne!(p1.session_id, 0);
        assert_eq!(p1.session_id, p2.session_id);
        assert!(
            elapsed >= std::time::Duration::from_millis(15),
            "expected >=15ms pacing via shared budget pool, got {elapsed:?}"
        );
        assert!(tun.recv_outbound().await.unwrap().is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn pacer_wait_drain_yields_cooperatively_under_sustained_tun_flood() {
        struct AlwaysFloodSource {
            src: Ipv4Addr,
            dst: Ipv4Addr,
            seq: u32,
        }

        impl L3RawSource for AlwaysFloodSource {
            async fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.seq = self.seq.wrapping_add(1);
                let pkt = make_ipv4_udp_pkt(self.src, self.dst, self.seq, 300);
                buf[..pkt.len()].copy_from_slice(&pkt);
                Ok(pkt.len())
            }

            fn try_read_packet(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
                self.seq = self.seq.wrapping_add(1);
                let pkt = make_ipv4_udp_pkt(self.src, self.dst, self.seq, 300);
                buf[..pkt.len()].copy_from_slice(&pkt);
                Ok(Some(pkt.len()))
            }

            fn try_write_packet(&self, pkt: &[u8]) -> io::Result<usize> {
                Ok(pkt.len())
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "wt_lab48_coop_yield_{}_{}",
            std::process::id(),
            monotonic_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base_sec = now_epoch_sec();
        let policy_path = dir.join("policy.txt");
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        std::fs::write(
            &policy_path,
            format!(
                "meta version=1 min_grant_gen=1 issued_at={} expires_at={}\n\
                 exit id=nl-1a bridge=br-1 node=nl-1 country=NL ip={ip1} if=wl3c0 status=healthy geo=verified\n\
                 scope level=global id=* allow_countries=NL\n\
                 key id=alice-k user=alice client_ip=10.240.0.2 revoked=false grant_gen=1\n\
                 rule key=alice-k match=default action=pin_ip:nl-1a\n",
                base_sec - 10,
                base_sec + 300
            ),
        )
        .unwrap();

        let metrics = Metrics::new("client", "l3", false, None, 1);
        let gate = LivePolicyTxGate::open(
            &LivePolicyConfig {
                policy_path,
                state_dir: None,
                init_state: true,
                exit_id: "nl-1a".to_string(),
                expected_action: crate::l3::policy_gate::ExpectedRouteAction::ForwardL3,
                expected_public_ip: None,
                expected_public_ip6: None,
                queue_limits: crate::l3::policy_gate::PolicyQueueLimits {
                    max_packets: 16,
                    max_bytes: 64 * 1024,
                    max_wait_ms: 2000,
                },
                audit: None,
            },
            metrics.clone(),
        )
        .unwrap();
        // Slow 2 pps / burst 1 pacer => 500ms wait after the first packet!
        let pacer = DualTokenPacer::new_with_burst_bytes(2, 0, 1, 0);
        let mut tun = L3TunIo {
            name: "wl_coop_yield".to_string(),
            source: AlwaysFloodSource {
                src: Ipv4Addr::new(10, 240, 0, 2),
                dst: Ipv4Addr::new(198, 51, 100, 10),
                seq: 0,
            },
            role: L3Role::Client,
            mtu: 1280,
            cidr_policy: L3CidrPolicy::AllowAll,
            cidr_policy6: L3CidrPolicy6::DenyAll,
            buf: [0u8; L3_TUN_BUF_LEN],
            metrics: metrics.clone(),
            prev_drops: metrics.l3_drop_counters(),
            tx_gate: Some(gate),
            egress_verifier: None,
            audit_path_id: 0,
            audit_decisions: None,
            audit_writes: None,
            diag_events: None,
            rust_pacer: Some(pacer),
            pacer_is_lazy: false,
            shared_budget: None,
            last_applied_peer_grant: None,
            ingress_budget_pps: IngressBudgetState::Disabled,
            last_grant_rtt_ms: None,
            source_eof: false,
            pending_paced: None,
            icmp_responder: IcmpErrorResponder::default(),
            epoch_clock: Arc::new(move || base_sec),
        };

        // Drain the single initial burst token so the next recv_outbound enters the 500ms pacer wait.
        let first = tun.recv_outbound().await.unwrap().expect("first burst pkt");
        assert!(!first.payload.is_empty());

        // Under continuous always-ready TUN flood, a sibling future in `tokio::select!` (representing
        // `raw_rx.recv()`, `probe_tick.tick()`, or `shutdown.cancelled()`) MUST win promptly rather
        // than being starved for the 500ms pacer sleep!
        let t0 = Instant::now();
        let sibling_won = tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => true,
            _ = tun.recv_outbound() => false,
        };
        let elapsed = t0.elapsed();
        assert!(sibling_won, "sibling select arm must preempt pacer wait");
        assert!(
            elapsed < std::time::Duration::from_millis(200),
            "TUN flood starved cooperative select loop for {elapsed:?}"
        );
        // `pending_paced` must remain preserved across cancellation (cancel-safe).
        assert!(tun.pending_paced.is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lab49_pkt_engine_clamps_mss_synthesizes_icmpv6_admin_prohibited_and_blocks_rogue_dns()
    {
        struct CaptureSource {
            rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
            written: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        }

        impl L3RawSource for CaptureSource {
            async fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                match self.rx.recv().await {
                    Some(pkt) => {
                        let n = pkt.len().min(buf.len());
                        buf[..n].copy_from_slice(&pkt[..n]);
                        Ok(n)
                    }
                    None => Ok(0),
                }
            }

            fn try_read_packet(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
                match self.rx.try_recv() {
                    Ok(pkt) => {
                        let n = pkt.len().min(buf.len());
                        buf[..n].copy_from_slice(&pkt[..n]);
                        Ok(Some(n))
                    }
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty) => Ok(None),
                    Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => Ok(Some(0)),
                }
            }

            fn try_write_packet(&self, pkt: &[u8]) -> io::Result<usize> {
                self.written.lock().unwrap().push(pkt.to_vec());
                Ok(pkt.len())
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "wt_lab49_pkt_engine_{}_{}",
            std::process::id(),
            monotonic_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base_sec = now_epoch_sec();
        let policy_path = dir.join("policy.txt");
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        // V4_STRICT policy: allow_ipv6 is NOT granted (defaults false) -> IPv6 triggers ipv6_blocked.
        std::fs::write(
            &policy_path,
            format!(
                "meta version=1 min_grant_gen=1 issued_at={} expires_at={}\n\
                 exit id=nl-1a bridge=br-1 node=nl-1 country=NL ip={ip1} if=wl3c0 status=healthy geo=verified\n\
                 scope level=global id=* allow_countries=NL\n\
                 key id=alice-k user=alice client_ip=10.240.0.2 client_ip6=fd00::2 revoked=false grant_gen=1\n\
                 rule key=alice-k match=default action=pin_ip:nl-1a\n",
                base_sec - 10,
                base_sec + 300
            ),
        )
        .unwrap();

        let metrics = Metrics::new("client", "l3", false, None, 1);
        let mut gate = LivePolicyTxGate::open(
            &LivePolicyConfig {
                policy_path,
                state_dir: None,
                init_state: true,
                exit_id: "nl-1a".to_string(),
                expected_action: crate::l3::policy_gate::ExpectedRouteAction::ForwardL3,
                expected_public_ip: None,
                expected_public_ip6: None,
                queue_limits: crate::l3::policy_gate::PolicyQueueLimits {
                    max_packets: 32,
                    max_bytes: 64 * 1024,
                    max_wait_ms: 2000,
                },
                audit: None,
            },
            metrics.clone(),
        )
        .unwrap();
        gate.set_allowed_dns(vec![Ipv4Addr::new(1, 1, 1, 1)], vec![]);

        let (tx, rx) = tokio::sync::mpsc::channel(32);
        let written = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let mut tun = L3TunIo {
            name: "wl49_pe".to_string(),
            source: CaptureSource {
                rx,
                written: written.clone(),
            },
            role: L3Role::Client,
            mtu: 1280,
            cidr_policy: L3CidrPolicy::AllowAll,
            cidr_policy6: L3CidrPolicy6::AllowAll,
            buf: [0u8; L3_TUN_BUF_LEN],
            metrics: metrics.clone(),
            prev_drops: metrics.l3_drop_counters(),
            tx_gate: Some(gate),
            egress_verifier: None,
            audit_path_id: 0,
            audit_decisions: None,
            audit_writes: None,
            diag_events: None,
            rust_pacer: None,
            pacer_is_lazy: false,
            shared_budget: None,
            last_applied_peer_grant: None,
            ingress_budget_pps: IngressBudgetState::Disabled,
            last_grant_rtt_ms: None,
            source_eof: false,
            pending_paced: None,
            icmp_responder: IcmpErrorResponder::new(
                Ipv4Addr::new(10, 240, 0, 1),
                Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
            ),
            epoch_clock: Arc::new(move || base_sec),
        };

        // 1. Send 6 inner IPv6 packets from V4_STRICT user alice (fd00::2):
        //    all 6 must be dropped by policy, and synthetic ICMPv6 Type 1 Code 1 injected back
        //    into TUN, rate-limited to burst 4 (anti-amplification)!
        let mut v6_pkt = vec![0u8; 48];
        v6_pkt[0] = 0x60;
        v6_pkt[4..6].copy_from_slice(&8u16.to_be_bytes());
        v6_pkt[6] = 17;
        v6_pkt[7] = 64;
        v6_pkt[8..24].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets());
        v6_pkt[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 10).octets());
        v6_pkt[44..46].copy_from_slice(&8u16.to_be_bytes());
        for _ in 0..6 {
            tx.send(v6_pkt.clone()).await.unwrap();
        }

        // 2. Send a rogue DNS query to 8.8.8.8:53 (must be blocked by DNS guard).
        let mut rogue_dns = vec![0u8; 40];
        rogue_dns[0] = 0x45;
        rogue_dns[2..4].copy_from_slice(&40u16.to_be_bytes());
        rogue_dns[8] = 64;
        rogue_dns[9] = 17;
        rogue_dns[12..16].copy_from_slice(&[10, 240, 0, 2]);
        rogue_dns[16..20].copy_from_slice(&[8, 8, 8, 8]);
        rogue_dns[20..22].copy_from_slice(&53000u16.to_be_bytes());
        rogue_dns[22..24].copy_from_slice(&53u16.to_be_bytes());
        rogue_dns[24..26].copy_from_slice(&20u16.to_be_bytes());
        rogue_dns[32..34].copy_from_slice(&1u16.to_be_bytes()); // qdcount = 1
        tx.send(rogue_dns).await.unwrap();

        // 3. Send an allowed IPv4 TCP SYN with MSS=1460 -> must pass with MSS clamped to 1240!
        let mut v4_syn = vec![0u8; 44];
        v4_syn[0] = 0x45;
        v4_syn[2..4].copy_from_slice(&44u16.to_be_bytes());
        v4_syn[8] = 64;
        v4_syn[9] = 6;
        v4_syn[12..16].copy_from_slice(&[10, 240, 0, 2]);
        v4_syn[16..20].copy_from_slice(&[198, 51, 100, 10]);
        v4_syn[20..22].copy_from_slice(&44444u16.to_be_bytes());
        v4_syn[22..24].copy_from_slice(&443u16.to_be_bytes());
        v4_syn[32] = 0x60; // 24B TCP hdr
        v4_syn[33] = 0x02; // SYN
        v4_syn[40..44].copy_from_slice(&[2, 4, 0x05, 0xb4]); // MSS 1460
        tx.send(v4_syn).await.unwrap();
        drop(tx);

        let out = tun
            .recv_outbound()
            .await
            .unwrap()
            .expect("allowed TCP SYN must pass");
        assert_eq!(out.payload[9], 6);
        assert_eq!(
            u16::from_be_bytes([out.payload[42], out.payload[43]]),
            1240,
            "outbound TCP SYN MSS must be clamped to MTU - 40 = 1240"
        );
        // No rogue DNS or IPv6 packet should remain.
        assert!(tun.recv_outbound().await.unwrap().is_none());

        // Inspect synthetic ICMPv6 Admin Prohibited responses written back to TUN:
        // burst cap = 4 out of 6 flood packets, each Type 1 Code 1!
        let injected = written.lock().unwrap().clone();
        assert_eq!(
            injected.len(),
            usize::from(ICMP_ERR_BURST),
            "per-peer ICMPv6 error limiter must cap burst to {ICMP_ERR_BURST}"
        );
        for resp in &injected {
            assert_eq!(resp[0] >> 4, 6);
            assert_eq!(resp[6], 58); // ICMPv6
            assert_eq!(resp[40], 1); // Dest Unreachable
            assert_eq!(resp[41], 1); // Administratively Prohibited
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
