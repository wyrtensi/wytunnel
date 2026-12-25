//! Live dataplane integration of PR 4.1 personal routing policy gates:
//! - `LivePolicyTxGate`: bounded (packets, bytes, max wait ms), per-user fair-share queue on
//!   the bridge side that attaches a verified `QueuedPacketGrant` on enqueue, re-verifies
//!   `verify_queued_grant` before dequeue independently of any rate credit, and actively cancels
//!   queued packets upon revocation, TTL expiry, or exit IP drift.
//! - `LiveEgressVerifier`: exit-node pre-egress verification calling `verify_egress_release`
//!   before releasing inbound tunnel packets onto the exit TUN interface.
//!
//! Never logs packet payloads, PSK material, or user IP addresses.

use crate::l3::confidence::monotonic_now_ns;
use crate::l3::policy::{
    ClientKey, ExitEndpoint, PolicyDropReason, QueuedPacketGrant, RouteDecision, RouteQuery,
    RouteQueryV6, RoutingPolicySnapshot,
};
use crate::l3::validate::{
    L3CidrPolicy, L3CidrPolicy6, L3DropReason, L3IpPacketInfo, L3PacketInfo, validate_ip_packet,
    validate_ipv4_packet,
};
use crate::metrics::Metrics;
use blake2::{Blake2s256, Digest};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::Instant;

/// Explicitly expected routing action for one dataplane gate endpoint.
///
/// Direction & action contract:
/// - Remote L3 tunnel endpoints (`wytunnel_client` outbound TX gate and `wytunnel_server` inbound
///   egress verifier) handle forwarded client traffic (`src` = internal client IP, `dst` = external
///   destination IP, real L4 `proto`/`dport`) and MUST ONLY admit [`ExpectedRouteAction::ForwardL3`].
/// - A local bridge egress gate handles direct local exit traffic and MUST ONLY admit
///   [`ExpectedRouteAction::LocalBridge`].
/// - `ForwardL3` and `LocalBridge` are NEVER interchangeable, even if an endpoint carries the same
///   `exit_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpectedRouteAction {
    ForwardL3,
    LocalBridge,
}

impl ExpectedRouteAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ForwardL3 => "forward_l3",
            Self::LocalBridge => "local_bridge",
        }
    }

    pub fn parse_str(s: &str) -> io::Result<Self> {
        match s {
            "forward_l3" => Ok(Self::ForwardL3),
            "local_bridge" => Ok(Self::LocalBridge),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "invalid --l3-policy-action '{other}' (expected forward_l3 or local_bridge)"
                ),
            )),
        }
    }
}

/// Real packet routing context extracted strictly from a validated IPv4 or IPv6 packet header.
/// Never fabricates UDP, port 0, country, or destination IP when missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketRouteContext {
    pub client_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub client_ip6: Option<Ipv6Addr>,
    pub dst_ip6: Option<Ipv6Addr>,
    pub proto: u8,
    /// `Some(sport)` for TCP (6) and UDP (17); `None` for portless protocols (e.g. ICMP = 1, ICMPv6 = 58).
    pub sport: Option<u16>,
    /// `Some(dport)` for TCP (6) and UDP (17); `None` for portless protocols (e.g. ICMP = 1, ICMPv6 = 58).
    pub dport: Option<u16>,
    pub is_ipv6: bool,
}

impl PacketRouteContext {
    /// Builds routing context directly from a validated IPv4 [`L3PacketInfo`].
    pub const fn from_validated(info: &L3PacketInfo) -> Self {
        Self {
            client_ip: info.src,
            dst_ip: info.dst,
            client_ip6: None,
            dst_ip6: None,
            proto: info.proto,
            sport: info.sport,
            dport: info.dport,
            is_ipv6: false,
        }
    }

    /// Builds routing context directly from a validated dual-stack [`L3IpPacketInfo`].
    pub const fn from_validated_ip(info: &L3IpPacketInfo) -> Self {
        match (info.src, info.dst) {
            (IpAddr::V4(s4), IpAddr::V4(d4)) => Self {
                client_ip: s4,
                dst_ip: d4,
                client_ip6: None,
                dst_ip6: None,
                proto: info.proto,
                sport: info.sport,
                dport: info.dport,
                is_ipv6: false,
            },
            (IpAddr::V6(s6), IpAddr::V6(d6)) => Self {
                client_ip: Ipv4Addr::UNSPECIFIED,
                dst_ip: Ipv4Addr::UNSPECIFIED,
                client_ip6: Some(s6),
                dst_ip6: Some(d6),
                proto: info.proto,
                sport: info.sport,
                dport: info.dport,
                is_ipv6: true,
            },
            _ => Self {
                client_ip: Ipv4Addr::UNSPECIFIED,
                dst_ip: Ipv4Addr::UNSPECIFIED,
                client_ip6: None,
                dst_ip6: None,
                proto: info.proto,
                sport: info.sport,
                dport: info.dport,
                is_ipv6: info.is_ipv6,
            },
        }
    }

    /// Parses raw L3 IPv4 packet bytes into a verified [`PacketRouteContext`].
    pub fn parse_raw_packet(pkt: &[u8], max_mtu: usize) -> Result<Self, L3DropReason> {
        let info = validate_ipv4_packet(pkt, max_mtu, &L3CidrPolicy::AllowAll, true)?;
        Ok(Self::from_validated(&info))
    }

    /// Parses raw dual-stack L3 IPv4/IPv6 packet bytes into a verified [`PacketRouteContext`].
    pub fn parse_raw_ip_packet(pkt: &[u8], max_mtu: usize) -> Result<Self, L3DropReason> {
        let info = validate_ip_packet(
            pkt,
            max_mtu,
            &L3CidrPolicy::AllowAll,
            &L3CidrPolicy6::AllowAll,
            true,
        )?;
        Ok(Self::from_validated_ip(&info))
    }
}

/// Structured result of one policy authorization check, carrying the exact snapshot version,
/// decision reason, and expiration timestamp applied to that packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyDecisionOutcome {
    pub allowed: bool,
    pub policy_version: u64,
    pub reason: &'static str,
    pub decision_epoch_sec: u64,
    pub expires_at: u64,
}

/// Opt-in configuration for independent append-only JSONL audit logs (Lab 44 B3).
#[derive(Clone, Debug)]
pub struct PolicyAuditConfig {
    pub run_id: String,
    pub path_id: u16,
    pub decisions_path: Option<PathBuf>,
    pub decisions_source: String,
    pub writes_path: Option<PathBuf>,
    pub writes_source: String,
}

const MAX_AUDIT_PENDING: usize = 4096;

struct AuditWriterInner {
    writer: BufWriter<File>,
    run_id: String,
    rows: u64,
    dropped: u64,
    errors: u64,
    last_mono_ns: u64,
    pending: VecDeque<String>,
    max_pending: usize,
    closed: bool,
}

/// Append-only single-process JSONL audit stream (`open`, data records, `close`).
/// Recording pushes into a bounded in-memory buffer so blocking file flush NEVER sits between
/// policy authorization and `try_write_raw_packet`; overflow increments `dropped`.
pub struct PolicyAuditStream {
    inner: Mutex<AuditWriterInner>,
}

fn escape_json_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

impl PolicyAuditStream {
    pub fn open(path: &Path, role: &str, source: &str, run_id: &str) -> io::Result<Self> {
        Self::open_with_capacity(path, role, source, run_id, MAX_AUDIT_PENDING)
    }

    pub fn open_with_capacity(
        path: &Path,
        role: &str,
        source: &str,
        run_id: &str,
        max_pending: usize,
    ) -> io::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        let mut writer = BufWriter::new(file);
        let mono_ns = monotonic_now_ns();
        writeln!(
            writer,
            "{{\"event\":\"open\",\"role\":\"{}\",\"source\":\"{}\",\"run\":\"{}\",\"mono_ns\":{}}}",
            escape_json_str(role),
            escape_json_str(source),
            escape_json_str(run_id),
            mono_ns
        )?;
        writer.flush()?;
        Ok(Self {
            inner: Mutex::new(AuditWriterInner {
                writer,
                run_id: run_id.to_string(),
                rows: 0,
                dropped: 0,
                errors: 0,
                last_mono_ns: mono_ns,
                pending: VecDeque::with_capacity(max_pending.min(256)),
                max_pending: max_pending.max(1),
                closed: false,
            }),
        })
    }

    fn drain_locked(g: &mut AuditWriterInner) {
        while let Some(line) = g.pending.pop_front() {
            if writeln!(g.writer, "{line}").is_ok() {
                g.rows += 1;
            } else {
                g.errors += 1;
                g.dropped += 1;
            }
        }
        if g.writer.flush().is_err() {
            g.errors += 1;
        }
    }

    /// Flushes all buffered audit lines to disk outside the decision->write critical window.
    pub fn flush(&self) {
        if let Ok(mut g) = self.inner.lock() {
            Self::drain_locked(&mut g);
        }
    }

    pub fn stats(&self) -> (u64, u64, u64) {
        self.inner
            .lock()
            .map_or((0, 0, 1), |g| (g.rows, g.dropped, g.errors))
    }

    pub fn record_decision(
        &self,
        event: &str,
        id: u64,
        path_id: Option<u16>,
        outcome: PolicyDecisionOutcome,
    ) -> u64 {
        self.record_decision_with_meta(event, id, path_id, outcome, "", 0, 4)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_decision_with_meta(
        &self,
        event: &str,
        id: u64,
        path_id: Option<u16>,
        outcome: PolicyDecisionOutcome,
        exit_id: &str,
        grant_generation: u64,
        inner_family: u8,
    ) -> u64 {
        let Ok(mut g) = self.inner.lock() else {
            return 0;
        };
        if g.closed {
            return g.last_mono_ns;
        }
        let mono_ns = monotonic_now_ns().max(g.last_mono_ns);
        g.last_mono_ns = mono_ns;
        if g.pending.len() >= g.max_pending {
            g.dropped += 1;
            return mono_ns;
        }
        let path_json = path_id.map_or_else(|| "null".to_string(), |p| p.to_string());
        let line = format!(
            "{{\"event\":\"{}\",\"run\":\"{}\",\"id\":{},\"path\":{},\"policy_rev\":{},\"grant_gen\":{},\"inner_family\":{},\"exit_id\":\"{}\",\"reason\":\"{}\",\"decision_epoch_sec\":{},\"expires_at\":{},\"mono_ns\":{}}}",
            escape_json_str(event),
            escape_json_str(&g.run_id),
            id,
            path_json,
            outcome.policy_version,
            grant_generation,
            inner_family,
            escape_json_str(exit_id),
            escape_json_str(outcome.reason),
            outcome.decision_epoch_sec,
            outcome.expires_at,
            mono_ns,
        );
        g.pending.push_back(line);
        mono_ns
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_tun_write_ok(
        &self,
        id: u64,
        path_id: u16,
        bytes: usize,
        expected_bytes: usize,
        decision_mono_ns: u64,
        pre_write_mono_ns: u64,
        decision_epoch_sec: u64,
        write_epoch_sec: u64,
        expires_at: u64,
    ) {
        let Ok(mut g) = self.inner.lock() else {
            return;
        };
        if g.closed {
            return;
        }
        let mono_ns = monotonic_now_ns().max(g.last_mono_ns);
        g.last_mono_ns = mono_ns;
        if g.pending.len() >= g.max_pending {
            g.dropped += 1;
            return;
        }
        let boundary_crossed =
            expires_at > 0 && decision_epoch_sec < expires_at && write_epoch_sec >= expires_at;
        let line = format!(
            "{{\"event\":\"tun_write_ok\",\"run\":\"{}\",\"id\":{},\"path\":{},\"bytes\":{},\"expected_bytes\":{},\"decision_mono_ns\":{},\"pre_write_mono_ns\":{},\"decision_epoch_sec\":{},\"write_epoch_sec\":{},\"expires_at\":{},\"boundary_crossed\":{},\"mono_ns\":{}}}",
            escape_json_str(&g.run_id),
            id,
            path_id,
            bytes,
            expected_bytes,
            decision_mono_ns,
            pre_write_mono_ns,
            decision_epoch_sec,
            write_epoch_sec,
            expires_at,
            boundary_crossed,
            mono_ns,
        );
        g.pending.push_back(line);
    }

    pub fn close(&self) {
        let Ok(mut g) = self.inner.lock() else {
            return;
        };
        if g.closed {
            return;
        }
        Self::drain_locked(&mut g);
        g.closed = true;
        let mono_ns = monotonic_now_ns().max(g.last_mono_ns);
        g.last_mono_ns = mono_ns;
        let line = format!(
            "{{\"event\":\"close\",\"run\":\"{}\",\"rows\":{},\"complete\":true,\"dropped\":{},\"errors\":{},\"mono_ns\":{}}}",
            escape_json_str(&g.run_id),
            g.rows,
            g.dropped,
            g.errors,
            mono_ns
        );
        let _ = writeln!(g.writer, "{line}");
        let _ = g.writer.flush();
    }
}

impl Drop for PolicyAuditStream {
    fn drop(&mut self) {
        self.close();
    }
}

/// Hard bounds for the managed per-direction policy TX queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyQueueLimits {
    pub max_packets: usize,
    pub max_bytes: usize,
    pub max_wait_ms: u64,
}

impl Default for PolicyQueueLimits {
    fn default() -> Self {
        Self {
            max_packets: 256,
            max_bytes: 512 * 1024,
            max_wait_ms: 250,
        }
    }
}

/// Live policy context attached to one L3 tunnel endpoint (`wytunnel_client` or `wytunnel_server`).
#[derive(Clone, Debug)]
pub struct LivePolicyConfig {
    pub policy_path: PathBuf,
    /// Optional dedicated persistent directory for `.hwm`, `.hwm.init`, and `.hwm.lock`.
    /// When `None`, defaults to `<policy_path>.state`.
    pub state_dir: Option<PathBuf>,
    /// Explicitly authorizes clean initialization of an empty/new state directory.
    /// When `false` and no initialized state exists on disk, the gate starts fail-closed
    /// (version 0 never proves a clean first boot).
    pub init_state: bool,
    pub exit_id: String,
    pub expected_action: ExpectedRouteAction,
    pub expected_public_ip: Option<Ipv4Addr>,
    pub expected_public_ip6: Option<Ipv6Addr>,
    pub queue_limits: PolicyQueueLimits,
    pub audit: Option<PolicyAuditConfig>,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PersistHookStage {
    AfterLockRead,
    BeforeRename,
    AfterRename,
}

#[cfg(test)]
type PersistHook = Arc<dyn Fn(PersistHookStage) -> io::Result<()> + Send + Sync>;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn default_state_dir(policy_path: &Path) -> PathBuf {
    let mut os = policy_path.as_os_str().to_os_string();
    os.push(".state");
    PathBuf::from(os)
}

fn blake2s_256_hex(bytes: &[u8]) -> String {
    let mut h = Blake2s256::new();
    h.update(bytes);
    let out = h.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HwmRecord {
    version: u64,
    byte_len: usize,
    digest_hex: String,
}

impl HwmRecord {
    fn parse(text: &str) -> Result<Self, &'static str> {
        let trimmed = text.trim();
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() != 4 || parts[0] != "v1" {
            return Err("corrupt_hwm_format");
        }
        let version: u64 = parts[1].parse().map_err(|_| "corrupt_hwm_version")?;
        if version == 0 {
            return Err("corrupt_hwm_zero_version");
        }
        let byte_len: usize = parts[2].parse().map_err(|_| "corrupt_hwm_len")?;
        if byte_len == 0 {
            return Err("corrupt_hwm_zero_len");
        }
        let digest = parts[3];
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("corrupt_hwm_digest");
        }
        Ok(Self {
            version,
            byte_len,
            digest_hex: digest.to_ascii_lowercase(),
        })
    }

    fn format_line(&self) -> String {
        format!(
            "v1:{}:{}:{}\n",
            self.version, self.byte_len, self.digest_hex
        )
    }
}

struct FlockGuard {
    file: File,
}

impl FlockGuard {
    fn lock_exclusive(lock_path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { file })
    }
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    let f = File::open(dir)?;
    f.sync_all()
}

fn atomic_write_durable(
    state_dir: &Path,
    dest: &Path,
    contents: &[u8],
    #[cfg(test)] hook: Option<&PersistHook>,
) -> io::Result<()> {
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = dest.file_name().and_then(|s| s.to_str()).unwrap_or("state");
    let tmp = state_dir.join(format!("{file_name}.tmp.{}.{seq}", std::process::id()));
    let write_res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(test)]
    if let Some(h) = hook
        && let Err(e) = h(PersistHookStage::BeforeRename)
    {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(test)]
    if let Some(h) = hook {
        h(PersistHookStage::AfterRename)?;
    }
    sync_dir(state_dir)?;
    Ok(())
}

/// Durable, cross-process locked, fail-closed policy snapshot holder (Lab 44 A2).
///
/// State-origin contract:
/// - Clean creation requires `init_state = true` on a fresh directory without an existing
///   `policy.hwm.init` marker or `policy.hwm` file; it writes `policy.hwm.init` (`pending`).
/// - Once the first valid policy is durably persisted to `policy.hwm`, `policy.hwm.init` is
///   atomically updated to `committed`.
/// - Missing `policy.hwm` when `policy.hwm.init` says `committed` is ALWAYS treated as state
///   loss -> fail closed (even if `init_state = true`).
/// - Unknown origin (neither `policy.hwm.init` nor `policy.hwm` exists and `init_state = false`)
///   starts fail-closed without permission to transmit.
/// - Corrupt/unreadable `policy.hwm` or any persistence error fails closed and NEVER activates
///   an unpersisted snapshot in memory.
/// - Updating `policy.hwm` updates the durable minimum floor for subsequent loads/restarts; it
///   does not synchronously push to already-active sibling processes until they reload or expire.
struct HotPolicyHolder {
    path: PathBuf,
    state_dir: PathBuf,
    init_marker_path: PathBuf,
    hwm_path: PathBuf,
    lock_path: PathBuf,
    init_state: bool,
    last_bytes: Option<Vec<u8>>,
    hwm: Option<HwmRecord>,
    snapshot: Option<Arc<RoutingPolicySnapshot>>,
    revision: u64,
    state_ok: bool,
    last_state_error: Option<&'static str>,
    metrics: Arc<Metrics>,
    #[cfg(test)]
    persist_hook: Option<PersistHook>,
}

impl HotPolicyHolder {
    fn open(
        path: PathBuf,
        state_dir: Option<PathBuf>,
        init_state: bool,
        metrics: Arc<Metrics>,
    ) -> io::Result<Self> {
        let sdir = state_dir.unwrap_or_else(|| default_state_dir(&path));
        let init_marker_path = sdir.join("policy.hwm.init");
        let hwm_path = sdir.join("policy.hwm");
        let lock_path = sdir.join("policy.hwm.lock");
        let mut holder = Self {
            path,
            state_dir: sdir,
            init_marker_path,
            hwm_path,
            lock_path,
            init_state,
            last_bytes: None,
            hwm: None,
            snapshot: None,
            revision: 0,
            state_ok: false,
            last_state_error: None,
            metrics,
            #[cfg(test)]
            persist_hook: None,
        };
        holder.bootstrap_state();
        let _ = holder.reload_if_changed(now_epoch_sec());
        Ok(holder)
    }

    fn record_state_error(&mut self, reason: &'static str) {
        self.state_ok = false;
        self.last_state_error = Some(reason);
        self.metrics.inc_l3_policy_state_errors();
        self.metrics.set_l3_policy_state_ok(false);
    }

    fn clear_state_error(&mut self) {
        self.state_ok = true;
        self.last_state_error = None;
        self.metrics.set_l3_policy_state_ok(true);
    }

    /// Verifies or explicitly initializes the state directory under cross-process `LOCK_EX`.
    /// Never falls back to version 0 on missing/corrupt/uninitialized state!
    fn bootstrap_state(&mut self) {
        if !self.state_dir.exists() {
            if !self.init_state {
                self.record_state_error("uninitialized_state");
                return;
            }
            if fs::create_dir_all(&self.state_dir).is_err() {
                self.record_state_error("state_dir_create_failed");
                return;
            }
            if let Some(parent) = self.state_dir.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = sync_dir(parent);
            }
        }
        let Ok(_lock) = FlockGuard::lock_exclusive(&self.lock_path) else {
            self.record_state_error("state_lock_failed");
            return;
        };
        match self.read_locked_hwm_state(true) {
            Ok(rec) => {
                self.hwm = rec;
                self.metrics
                    .set_l3_policy_hwm_version(self.hwm.as_ref().map_or(0, |r| r.version));
                self.clear_state_error();
            }
            Err(reason) => {
                self.record_state_error(reason);
            }
        }
    }

    /// Reads and validates `policy.hwm` and `policy.hwm.init` while holding `LOCK_EX`.
    /// If `policy.hwm` already exists while `policy.hwm.init` is still `v1:pending` (or missing,
    /// e.g. after a crash between HWM rename and init-marker commit), repairs `policy.hwm.init`
    /// durably to `v1:committed` before returning so any subsequent HWM loss is detected.
    fn read_locked_hwm_state(
        &self,
        allow_init_create: bool,
    ) -> Result<Option<HwmRecord>, &'static str> {
        let hwm_exists = self.hwm_path.exists();
        let init_exists = self.init_marker_path.exists();

        if hwm_exists {
            let text = fs::read_to_string(&self.hwm_path).map_err(|_| "hwm_read_failed")?;
            let rec = HwmRecord::parse(&text)?;
            let marker_committed = init_exists
                && fs::read_to_string(&self.init_marker_path)
                    .ok()
                    .is_some_and(|m| m.trim() == "v1:committed");
            if !marker_committed {
                atomic_write_durable(
                    &self.state_dir,
                    &self.init_marker_path,
                    b"v1:committed\n",
                    #[cfg(test)]
                    None,
                )
                .map_err(|_| "init_commit_repair_failed")?;
            }
            return Ok(Some(rec));
        }

        if init_exists {
            let marker = fs::read_to_string(&self.init_marker_path)
                .map_err(|_| "init_marker_read_failed")?;
            match marker.trim() {
                "v1:pending" => return Ok(None),
                "v1:committed" => return Err("missing_hwm_state"),
                _ => return Err("corrupt_init_marker"),
            }
        }

        if allow_init_create && self.init_state {
            atomic_write_durable(
                &self.state_dir,
                &self.init_marker_path,
                b"v1:pending\n",
                #[cfg(test)]
                None,
            )
            .map_err(|_| "init_marker_write_failed")?;
            return Ok(None);
        }

        Err("uninitialized_state")
    }

    /// Reads confirmed disk HWM under lock so sibling processes observe new persisted minimums
    /// immediately; if disk HWM exceeds the active snapshot version, releases fail closed
    /// (`policy_superseded_by_hwm`) until the process loads a valid snapshot `>= hwm_version`.
    fn sync_hwm_floor(&mut self) {
        if !self.state_dir.exists() {
            return;
        }
        let Ok(_lock) = FlockGuard::lock_exclusive(&self.lock_path) else {
            self.record_state_error("state_lock_failed");
            return;
        };
        match self.read_locked_hwm_state(false) {
            Ok(Some(rec)) => {
                self.hwm = Some(rec.clone());
                self.metrics.set_l3_policy_hwm_version(rec.version);
            }
            Ok(None) => {}
            Err(reason) => {
                self.record_state_error(reason);
            }
        }
    }

    /// Reads and validates ONE immutable byte buffer; under cross-process `LOCK_EX`, re-reads the
    /// confirmed `.hwm`, enforces strict anti-rollback and byte-identity rules, durably persists
    /// the new `.hwm` (write + sync + unique tmp + rename + dir fsync) BEFORE activating the
    /// snapshot in memory. On any persistence or state-integrity failure, NEVER activates the
    /// unpersisted snapshot and exposes the error to operators via `/status`.
    fn reload_if_changed(&mut self, now_sec: u64) -> io::Result<bool> {
        let raw = match fs::read(&self.path) {
            Ok(b) => b,
            Err(_) => {
                self.sync_hwm_floor();
                return Ok(false);
            }
        };
        if self.snapshot.is_some()
            && self.state_ok
            && self.last_bytes.as_deref() == Some(raw.as_slice())
        {
            // Fast check for sibling HWM floor advancement without taking flock on idle steady state.
            let disk_hwm_line = fs::read_to_string(&self.hwm_path).ok();
            let expected_line = self.hwm.as_ref().map(HwmRecord::format_line);
            if disk_hwm_line != expected_line {
                self.sync_hwm_floor();
            }
            return Ok(false);
        }
        let Ok(text) = std::str::from_utf8(&raw) else {
            return Ok(false);
        };
        let Ok(snap) = RoutingPolicySnapshot::parse_str(text) else {
            return Ok(false);
        };
        if snap.validate_for_publish().is_err() {
            return Ok(false);
        }
        if now_sec >= snap.expires_at {
            return Ok(false);
        }
        if !self.state_dir.exists() {
            self.record_state_error("uninitialized_state");
            return Ok(false);
        }

        let Ok(_lock) = FlockGuard::lock_exclusive(&self.lock_path) else {
            self.record_state_error("state_lock_failed");
            return Ok(false);
        };

        // Re-read confirmed HWM strictly under lock (never trust stale in-memory HWM!).
        let disk_hwm = match self.read_locked_hwm_state(false) {
            Ok(r) => r,
            Err(reason) => {
                self.record_state_error(reason);
                return Ok(false);
            }
        };
        self.hwm = disk_hwm.clone();
        self.metrics
            .set_l3_policy_hwm_version(disk_hwm.as_ref().map_or(0, |r| r.version));

        #[cfg(test)]
        if let Some(ref h) = self.persist_hook
            && h(PersistHookStage::AfterLockRead).is_err()
        {
            self.record_state_error("persist_hook_aborted");
            return Ok(false);
        }

        let digest_hex = blake2s_256_hex(&raw);
        let new_ver = snap.version;
        if new_ver == 0 {
            self.record_state_error("zero_policy_version");
            return Ok(false);
        }

        if let Some(ref cur_hwm) = disk_hwm {
            if new_ver < cur_hwm.version {
                return Ok(false);
            }
            if new_ver == cur_hwm.version
                && (raw.len() != cur_hwm.byte_len || digest_hex != cur_hwm.digest_hex)
            {
                return Ok(false);
            }
        }
        if let Some(ref cur_snap) = self.snapshot
            && new_ver <= cur_snap.version
        {
            return Ok(false);
        }

        let needs_persist = disk_hwm.as_ref().is_none_or(|r| new_ver > r.version);
        if needs_persist {
            let next_rec = HwmRecord {
                version: new_ver,
                byte_len: raw.len(),
                digest_hex,
            };
            if atomic_write_durable(
                &self.state_dir,
                &self.hwm_path,
                next_rec.format_line().as_bytes(),
                #[cfg(test)]
                self.persist_hook.as_ref(),
            )
            .is_err()
            {
                self.record_state_error("hwm_persist_failed");
                return Ok(false);
            }
            // Mark init marker as committed so deleting policy.hwm later is detected as loss!
            if disk_hwm.is_none()
                && atomic_write_durable(
                    &self.state_dir,
                    &self.init_marker_path,
                    b"v1:committed\n",
                    #[cfg(test)]
                    None,
                )
                .is_err()
            {
                self.record_state_error("init_commit_failed");
                return Ok(false);
            }
            self.hwm = Some(next_rec);
            self.metrics.set_l3_policy_hwm_version(new_ver);
        }

        // Publish in-memory snapshot ONLY AFTER durable persistence is confirmed!
        self.clear_state_error();
        self.last_bytes = Some(raw);
        self.snapshot = Some(Arc::new(snap));
        self.revision += 1;
        Ok(true)
    }

    fn confirmed_hwm_version(&self) -> u64 {
        self.hwm.as_ref().map_or(0, |r| r.version)
    }

    fn snapshot_checked(&self) -> Result<&RoutingPolicySnapshot, &'static str> {
        let Some(snap) = self.snapshot.as_deref() else {
            return Err("policy_unavailable");
        };
        if snap.version < self.confirmed_hwm_version() {
            return Err("policy_superseded_by_hwm");
        }
        Ok(snap)
    }

    fn snapshot(&self) -> Option<&RoutingPolicySnapshot> {
        self.snapshot_checked().ok()
    }

    fn active_version(&self) -> u64 {
        self.snapshot.as_deref().map_or(0, |s| s.version)
    }

    #[cfg(test)]
    fn hwm_version(&self) -> u64 {
        self.confirmed_hwm_version()
    }

    #[cfg(test)]
    fn last_state_error(&self) -> Option<&'static str> {
        self.last_state_error
    }
}

/// Explicit denial reason when re-authorizing a pending paced packet immediately prior to release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingReleaseDenied {
    AgeExceeded,
    PolicyExpiredAtBoundary,
    PolicyRevokedOrChanged,
}

struct QueuedItem<T> {
    grant: QueuedPacketGrant,
    ctx: PacketRouteContext,
    enqueued_at: Instant,
    bytes: usize,
    payload: T,
}

/// Tier 1 per-user Deficit Round-Robin byte quantum.
const DRR_QUANTUM_BYTES: usize = 1500;
/// Tier 2 bounded per-user 5-tuple flow table size.
const MAX_USER_FLOWS: usize = 32;
/// Global cap on tracked user flow tables so memory stays strictly bounded under churn.
const MAX_TRACKED_FLOW_USERS: usize = 1024;
/// Inter-packet gap resetting a flow's sparse-flow credit.
const SPARSE_GAP: Duration = Duration::from_millis(10);
/// Initial/reset sparse credit in packets (independent of packet size).
const SPARSE_INIT_PKTS: u8 = 3;
/// Initial/reset sparse credit in bytes (admits 600B DNS and 1200B QUIC Initial).
const SPARSE_INIT_BYTES: usize = 4096;
/// CoDel target sojourn time for per-user Tier 1 bulk queues.
const CODEL_TARGET_SOJOURN: Duration = Duration::from_millis(15);
/// CoDel observation interval before shedding oldest bulk packets.
const CODEL_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Debug)]
struct FlowSparseState {
    last_arrival: Instant,
    last_seq: u64,
    sparse_credit_pkts: u8,
    sparse_credit_bytes: usize,
}

#[derive(Default)]
struct UserFlowTable {
    flows: HashMap<u64, FlowSparseState>,
    last_seen_seq: u64,
}

struct UserQueue<T> {
    sparse: VecDeque<QueuedItem<T>>,
    bulk: VecDeque<QueuedItem<T>>,
    queued_bytes: usize,
    deficit: usize,
    in_round: bool,
    /// Per-user Bulk CoDel sojourn tracking (never applied to `sparse` fast lane).
    bulk_first_above_time: Option<Instant>,
    bulk_dropping: bool,
    bulk_drop_next: Option<Instant>,
    bulk_drop_count: u32,
}

impl<T> Default for UserQueue<T> {
    fn default() -> Self {
        Self {
            sparse: VecDeque::new(),
            bulk: VecDeque::new(),
            queued_bytes: 0,
            deficit: 0,
            in_round: false,
            bulk_first_above_time: None,
            bulk_dropping: false,
            bulk_drop_next: None,
            bulk_drop_count: 0,
        }
    }
}

impl<T> UserQueue<T> {
    fn len(&self) -> usize {
        self.sparse.len() + self.bulk.len()
    }

    fn is_empty(&self) -> bool {
        self.sparse.is_empty() && self.bulk.is_empty()
    }

    fn reset_bulk_codel(&mut self) {
        self.bulk_first_above_time = None;
        self.bulk_dropping = false;
        self.bulk_drop_next = None;
        self.bulk_drop_count = 0;
    }
}

fn flow_hash_5tuple(ctx: &PacketRouteContext) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    if ctx.is_ipv6 {
        feed(&[6, ctx.proto]);
        feed(&ctx.client_ip6.unwrap_or(Ipv6Addr::UNSPECIFIED).octets());
        feed(&ctx.dst_ip6.unwrap_or(Ipv6Addr::UNSPECIFIED).octets());
    } else {
        feed(&[4, ctx.proto]);
        feed(&ctx.client_ip.octets());
        feed(&ctx.dst_ip.octets());
    }
    feed(&ctx.sport.unwrap_or(0).to_be_bytes());
    feed(&ctx.dport.unwrap_or(0).to_be_bytes());
    h
}

/// Bounded 2-tier fair-share queue (`Per-User DRR + Longest-Queue Drop` + `5-Tuple Sparse-Flow
/// Fast Lane`) enforcing independent grant + full-packet route re-verification before dequeue
/// and before post-pacer release.
pub struct LivePolicyTxGate<T> {
    holder: HotPolicyHolder,
    exit_id: String,
    expected_action: ExpectedRouteAction,
    expected_public_ip: Option<Ipv4Addr>,
    expected_public_ip6: Option<Ipv6Addr>,
    limits: PolicyQueueLimits,
    metrics: Arc<Metrics>,
    /// Per-user 2-tier queues keyed by authorized `key_id`.
    user_queues: HashMap<String, UserQueue<T>>,
    /// Active users with non-empty Tier 2 sparse fast-lane queues (round-robin per user).
    sparse_order: VecDeque<String>,
    /// Active users with non-empty Tier 1 bulk queues (Deficit Round-Robin, quantum = 1500B).
    bulk_order: VecDeque<String>,
    /// Persistent bounded per-user 5-tuple sparse-flow credit tables (survives empty-queue gaps).
    user_flows: HashMap<String, UserFlowTable>,
    flow_seq: u64,
    total_packets: usize,
    total_bytes: usize,
    /// Optional DNS (`53`) and DoT/DoQ (`853`) allowed resolver IP lists.
    /// Empty slices allow all resolvers (safe default for non-policy pilot mode).
    allowed_dns_v4: Vec<Ipv4Addr>,
    allowed_dns_v6: Vec<Ipv6Addr>,
}

impl<T> LivePolicyTxGate<T> {
    pub fn open(cfg: &LivePolicyConfig, metrics: Arc<Metrics>) -> io::Result<Self> {
        let holder = HotPolicyHolder::open(
            cfg.policy_path.clone(),
            cfg.state_dir.clone(),
            cfg.init_state,
            metrics.clone(),
        )?;
        metrics.set_l3_policy_version(holder.active_version());
        Ok(Self {
            holder,
            exit_id: cfg.exit_id.clone(),
            expected_action: cfg.expected_action,
            expected_public_ip: cfg.expected_public_ip,
            expected_public_ip6: cfg.expected_public_ip6,
            limits: cfg.queue_limits,
            metrics,
            user_queues: HashMap::new(),
            sparse_order: VecDeque::new(),
            bulk_order: VecDeque::new(),
            user_flows: HashMap::new(),
            flow_seq: 0,
            total_packets: 0,
            total_bytes: 0,
            allowed_dns_v4: Vec::new(),
            allowed_dns_v6: Vec::new(),
        })
    }

    /// Configures allowed IPv4/IPv6 DNS (`53`) and DoT/DoQ (`853`) resolver addresses.
    pub fn set_allowed_dns(&mut self, allowed_v4: Vec<Ipv4Addr>, allowed_v6: Vec<Ipv6Addr>) {
        self.allowed_dns_v4 = allowed_v4;
        self.allowed_dns_v6 = allowed_v6;
    }

    /// Enforces RFC 1035 DNS (`UDP/TCP 53`) and DoT/DoQ (`TCP/UDP 853`) resolver allowlisting
    /// when configured (safe allow-all when both allowlists are empty).
    pub fn check_dns_egress(
        &self,
        raw_pkt: &[u8],
        now_sec: u64,
    ) -> Result<(), PolicyDecisionOutcome> {
        if self.allowed_dns_v4.is_empty() && self.allowed_dns_v6.is_empty() {
            return Ok(());
        }
        match wytunnel_proto::inspect_dns_egress(
            raw_pkt,
            &self.allowed_dns_v4,
            &self.allowed_dns_v6,
        ) {
            wytunnel_proto::DnsVerdict::NotDns | wytunnel_proto::DnsVerdict::Allowed => Ok(()),
            wytunnel_proto::DnsVerdict::BlockedRogueResolver => {
                self.metrics.inc_dp_queue_drop_policy();
                Err(PolicyDecisionOutcome {
                    allowed: false,
                    policy_version: self.holder.active_version(),
                    reason: "dns_rogue_resolver",
                    decision_epoch_sec: now_sec,
                    expires_at: 0,
                })
            }
            wytunnel_proto::DnsVerdict::MalformedDns => {
                self.metrics.inc_dp_queue_drop_policy();
                Err(PolicyDecisionOutcome {
                    allowed: false,
                    policy_version: self.holder.active_version(),
                    reason: "dns_malformed",
                    decision_epoch_sec: now_sec,
                    expires_at: 0,
                })
            }
        }
    }

    pub fn active_policy_version(&self) -> u64 {
        self.holder.active_version()
    }

    /// Classifies an arrival into Tier 2 sparse fast lane (`true`) vs Tier 1 bulk DRR (`false`).
    ///
    /// A 5-tuple flow qualifies for the sparse fast lane when inter-packet gap `>= 10 ms`
    /// (resetting credit to 3 pkts / 4096 B) OR while remaining credit permits (`>= 1` pkt and
    /// `>= pkt_bytes`), regardless of packet size.
    fn classify_sparse(
        &mut self,
        user_key: &str,
        flow_hash: u64,
        pkt_bytes: usize,
        now_inst: Instant,
    ) -> bool {
        self.flow_seq = self.flow_seq.wrapping_add(1);
        let seq = self.flow_seq;

        if !self.user_flows.contains_key(user_key)
            && self.user_flows.len() >= MAX_TRACKED_FLOW_USERS
            && let Some(oldest_user) = self
                .user_flows
                .iter()
                .min_by_key(|(_, tbl)| tbl.last_seen_seq)
                .map(|(k, _)| k.clone())
        {
            self.user_flows.remove(&oldest_user);
        }

        let table = self.user_flows.entry(user_key.to_string()).or_default();
        table.last_seen_seq = seq;

        if let Some(st) = table.flows.get_mut(&flow_hash) {
            if now_inst.saturating_duration_since(st.last_arrival) >= SPARSE_GAP {
                st.sparse_credit_pkts = SPARSE_INIT_PKTS;
                st.sparse_credit_bytes = SPARSE_INIT_BYTES;
            }
            st.last_arrival = now_inst;
            st.last_seq = seq;
            if st.sparse_credit_pkts >= 1 && st.sparse_credit_bytes >= pkt_bytes {
                st.sparse_credit_pkts -= 1;
                st.sparse_credit_bytes -= pkt_bytes;
                return true;
            }
            return false;
        }

        // New flow: enforce bounded per-user flow table (`MAX_USER_FLOWS = 32`) with oldest eviction.
        if table.flows.len() >= MAX_USER_FLOWS
            && let Some(&oldest_hash) = table
                .flows
                .iter()
                .min_by_key(|(_, st)| (st.last_arrival, st.last_seq))
                .map(|(k, _)| k)
        {
            table.flows.remove(&oldest_hash);
        }

        if SPARSE_INIT_PKTS >= 1 && SPARSE_INIT_BYTES >= pkt_bytes {
            table.flows.insert(
                flow_hash,
                FlowSparseState {
                    last_arrival: now_inst,
                    last_seq: seq,
                    sparse_credit_pkts: SPARSE_INIT_PKTS - 1,
                    sparse_credit_bytes: SPARSE_INIT_BYTES - pkt_bytes,
                },
            );
            true
        } else {
            table.flows.insert(
                flow_hash,
                FlowSparseState {
                    last_arrival: now_inst,
                    last_seq: seq,
                    sparse_credit_pkts: 0,
                    sparse_credit_bytes: 0,
                },
            );
            false
        }
    }

    /// Selects the Longest-Queue Drop victim user maximizing `(queued_bytes, packet_count)`.
    /// Returns `None` if evicting would force a user's incoming bulk packet to evict its own
    /// sparse fast-lane packets.
    fn select_lq_drop_victim(
        &self,
        incoming_user: &str,
        incoming_is_sparse: bool,
    ) -> Option<String> {
        let (victim_key, victim_q) = self
            .user_queues
            .iter()
            .filter(|(_, q)| !q.is_empty())
            .max_by(|(ka, qa), (kb, qb)| {
                (
                    qa.queued_bytes,
                    qa.len(),
                    !qa.bulk.is_empty(),
                    ka.as_str() == incoming_user,
                    ka.as_str(),
                )
                    .cmp(&(
                        qb.queued_bytes,
                        qb.len(),
                        !qb.bulk.is_empty(),
                        kb.as_str() == incoming_user,
                        kb.as_str(),
                    ))
            })?;
        if victim_key == incoming_user && victim_q.bulk.is_empty() && !incoming_is_sparse {
            return None;
        }
        Some(victim_key.clone())
    }

    /// Evicts one packet from `victim_key`, always dropping the oldest bulk packet when
    /// available and only falling back to sparse if the victim has no bulk packets queued.
    fn evict_one_from_user(&mut self, victim_key: &str) -> Option<QueuedItem<T>> {
        let uq = self.user_queues.get_mut(victim_key)?;
        let evicted = if let Some(item) = uq.bulk.pop_front() {
            if uq.bulk.is_empty() {
                uq.deficit = 0;
                uq.in_round = false;
                uq.reset_bulk_codel();
                self.bulk_order.retain(|u| u != victim_key);
            }
            Some(item)
        } else if let Some(item) = uq.sparse.pop_front() {
            if uq.sparse.is_empty() {
                self.sparse_order.retain(|u| u != victim_key);
            }
            Some(item)
        } else {
            None
        };
        if let Some(ref item) = evicted {
            self.total_packets -= 1;
            self.total_bytes -= item.bytes;
            uq.queued_bytes -= item.bytes;
        }
        if uq.is_empty() {
            self.user_queues.remove(victim_key);
        }
        evicted
    }

    /// Applies Userspace Bulk CoDel Sojourn Guard to `user_key`'s Tier 1 bulk queue only.
    ///
    /// When the user's bulk head sojourn continuously exceeds [`CODEL_TARGET_SOJOURN`] (15 ms)
    /// for [`CODEL_INTERVAL`] (50 ms), oldest bulk packets are shed via `dp_queue_drop_aqm`
    /// while leaving Tier 2 sparse/interactive packets completely untouched.
    fn apply_bulk_codel_for_user(
        &mut self,
        user_key: &str,
        now_sec: u64,
        now_inst: Instant,
        active_ver: u64,
        dropped_out: &mut Vec<(T, PolicyDecisionOutcome)>,
    ) {
        let Some(uq) = self.user_queues.get_mut(user_key) else {
            return;
        };
        let max_wait = Duration::from_millis(self.limits.max_wait_ms);
        loop {
            let Some(front) = uq.bulk.front() else {
                uq.deficit = 0;
                uq.in_round = false;
                uq.reset_bulk_codel();
                break;
            };
            let sojourn = now_inst.saturating_duration_since(front.enqueued_at);
            if sojourn >= max_wait {
                // Leave hard max-wait expiration to the existing age-drop path so age accounting
                // stays distinct from CoDel AQM shedding.
                break;
            }
            if sojourn <= CODEL_TARGET_SOJOURN {
                uq.reset_bulk_codel();
                break;
            }
            let first_above = match uq.bulk_first_above_time {
                Some(t) => t,
                None => {
                    uq.bulk_first_above_time = Some(now_inst);
                    break;
                }
            };
            if now_inst.saturating_duration_since(first_above) < CODEL_INTERVAL {
                break;
            }
            if uq.bulk_dropping
                && let Some(next_drop) = uq.bulk_drop_next
                && now_inst < next_drop
            {
                break;
            }
            let item = uq.bulk.pop_front().expect("front checked Some");
            self.total_packets -= 1;
            self.total_bytes -= item.bytes;
            uq.queued_bytes -= item.bytes;
            self.metrics.inc_dp_queue_drop_aqm();
            dropped_out.push((
                item.payload,
                PolicyDecisionOutcome {
                    allowed: false,
                    policy_version: active_ver,
                    reason: "aqm_codel_sojourn",
                    decision_epoch_sec: now_sec,
                    expires_at: item.grant.expires_at,
                },
            ));
            uq.bulk_dropping = true;
            uq.bulk_drop_count = uq.bulk_drop_count.saturating_add(1);
            let next_gap = Duration::from_secs_f64(
                CODEL_INTERVAL.as_secs_f64() / f64::from(uq.bulk_drop_count).sqrt(),
            );
            uq.bulk_drop_next = Some(now_inst + next_gap);
        }
        if uq.bulk.is_empty() {
            uq.deficit = 0;
            uq.in_round = false;
            uq.reset_bulk_codel();
            self.bulk_order.retain(|u| u != user_key);
        }
        if uq.is_empty() {
            self.user_queues.remove(user_key);
        }
    }

    /// Refreshes policy from disk if changed and actively cancels any queued packet across BOTH
    /// sparse and bulk tiers whose grant or full packet route decision is no longer valid.
    pub fn refresh_and_purge(&mut self, now_sec: u64, now_inst: Instant) -> usize {
        self.refresh_and_purge_collecting(now_sec, now_inst).len()
    }

    /// Same as [`refresh_and_purge`], returning cancelled `(payload, outcome)` entries for audit logging.
    pub fn refresh_and_purge_collecting(
        &mut self,
        now_sec: u64,
        now_inst: Instant,
    ) -> Vec<(T, PolicyDecisionOutcome)> {
        if self.holder.reload_if_changed(now_sec).unwrap_or(false) {
            self.metrics
                .set_l3_policy_version(self.holder.active_version());
        } else {
            self.holder.sync_hwm_floor();
        }
        let mut cancelled = Vec::new();
        let max_wait = Duration::from_millis(self.limits.max_wait_ms);
        let active_ver = self.holder.active_version();
        let snap_res = self.holder.snapshot_checked();
        let exit_id = &self.exit_id;
        let expected_action = self.expected_action;
        let expected_public_ip = self.expected_public_ip;
        let expected_public_ip6 = self.expected_public_ip6;

        for uq in self.user_queues.values_mut() {
            for tier_q in [&mut uq.sparse, &mut uq.bulk] {
                let mut kept = VecDeque::with_capacity(tier_q.len());
                while let Some(item) = tier_q.pop_front() {
                    if now_inst.saturating_duration_since(item.enqueued_at) >= max_wait {
                        self.total_packets -= 1;
                        self.total_bytes -= item.bytes;
                        uq.queued_bytes -= item.bytes;
                        self.metrics.inc_dp_queue_drop_age();
                        cancelled.push((
                            item.payload,
                            PolicyDecisionOutcome {
                                allowed: false,
                                policy_version: active_ver,
                                reason: "max_wait_exceeded",
                                decision_epoch_sec: now_sec,
                                expires_at: item.grant.expires_at,
                            },
                        ));
                        continue;
                    }
                    let check_res = match snap_res {
                        Ok(s) => verify_queued_packet_context(
                            s,
                            &item.ctx,
                            &item.grant,
                            exit_id,
                            expected_action,
                            expected_public_ip,
                            expected_public_ip6,
                            now_sec,
                        ),
                        Err(reason) => Err(reason),
                    };
                    if let Err(reason) = check_res {
                        self.total_packets -= 1;
                        self.total_bytes -= item.bytes;
                        uq.queued_bytes -= item.bytes;
                        self.metrics.inc_dp_queue_cancelled();
                        cancelled.push((
                            item.payload,
                            PolicyDecisionOutcome {
                                allowed: false,
                                policy_version: active_ver,
                                reason,
                                decision_epoch_sec: now_sec,
                                expires_at: item.grant.expires_at,
                            },
                        ));
                    } else {
                        kept.push_back(item);
                    }
                }
                *tier_q = kept;
            }
            if uq.bulk.is_empty() {
                uq.deficit = 0;
                uq.in_round = false;
            }
        }
        self.user_queues.retain(|_, q| !q.is_empty());
        self.sparse_order.retain(|u| {
            self.user_queues
                .get(u)
                .is_some_and(|q| !q.sparse.is_empty())
        });
        self.bulk_order
            .retain(|u| self.user_queues.get(u).is_some_and(|q| !q.bulk.is_empty()));
        cancelled
    }

    /// Resolves confirmed policy context for the real packet fields `ctx` on `self.exit_id` with
    /// exact `self.expected_action`, classifies sparse vs bulk by 5-tuple credit, enforces the
    /// global memory cap via Longest-Queue Drop, and enqueues `payload`.
    /// Never fabricates a user, destination IP, protocol, or port.
    pub fn enqueue(
        &mut self,
        ctx: PacketRouteContext,
        payload_bytes: usize,
        payload: T,
        now_sec: u64,
        now_inst: Instant,
    ) -> Result<PolicyDecisionOutcome, PolicyDecisionOutcome> {
        let mut discarded = Vec::new();
        self.enqueue_with_evictions(
            ctx,
            payload_bytes,
            payload,
            now_sec,
            now_inst,
            &mut discarded,
        )
    }

    /// Same as [`enqueue`], also collecting any packets evicted by Longest-Queue Drop or
    /// Userspace Bulk CoDel AQM into `evicted_out` for optional audit decision logging.
    pub fn enqueue_with_evictions(
        &mut self,
        ctx: PacketRouteContext,
        payload_bytes: usize,
        payload: T,
        now_sec: u64,
        now_inst: Instant,
        evicted_out: &mut Vec<(T, PolicyDecisionOutcome)>,
    ) -> Result<PolicyDecisionOutcome, PolicyDecisionOutcome> {
        if self.holder.reload_if_changed(now_sec).unwrap_or(false) {
            self.metrics
                .set_l3_policy_version(self.holder.active_version());
        } else {
            self.holder.sync_hwm_floor();
        }
        let active_ver = self.holder.active_version();
        let snap = match self.holder.snapshot_checked() {
            Ok(s) => s,
            Err(reason) => {
                self.metrics.inc_dp_queue_drop_policy();
                return Err(PolicyDecisionOutcome {
                    allowed: false,
                    policy_version: active_ver,
                    reason,
                    decision_epoch_sec: now_sec,
                    expires_at: 0,
                });
            }
        };
        let (key, ep) = match resolve_packet_and_exit(
            snap,
            &ctx,
            &self.exit_id,
            self.expected_action,
            self.expected_public_ip,
            self.expected_public_ip6,
            now_sec,
        ) {
            Ok(v) => v,
            Err(reason) => {
                self.metrics.inc_dp_queue_drop_policy();
                return Err(PolicyDecisionOutcome {
                    allowed: false,
                    policy_version: snap.version,
                    reason,
                    decision_epoch_sec: now_sec,
                    expires_at: snap.expires_at,
                });
            }
        };
        let grant = build_grant(snap, key, ep, ctx.is_ipv6);
        if let Err(reason) = snap.verify_queued_grant(&grant, now_sec) {
            self.metrics.inc_dp_queue_drop_policy();
            return Err(PolicyDecisionOutcome {
                allowed: false,
                policy_version: snap.version,
                reason: reason.as_str(),
                decision_epoch_sec: now_sec,
                expires_at: snap.expires_at,
            });
        }
        let snap_ver = snap.version;
        let snap_exp = snap.expires_at;
        if self.limits.max_packets == 0 || payload_bytes > self.limits.max_bytes {
            self.metrics.inc_dp_queue_drop_capacity();
            return Err(PolicyDecisionOutcome {
                allowed: false,
                policy_version: snap_ver,
                reason: "queue_capacity_full",
                decision_epoch_sec: now_sec,
                expires_at: snap_exp,
            });
        }

        let exp = grant.expires_at;
        let user_key = grant.key_id.clone();
        let is_sparse =
            self.classify_sparse(&user_key, flow_hash_5tuple(&ctx), payload_bytes, now_inst);

        // Shed stale bulk head packets via Userspace Bulk CoDel before admitting more bulk load.
        if !is_sparse {
            self.apply_bulk_codel_for_user(&user_key, now_sec, now_inst, snap_ver, evicted_out);
        }

        // Enforce global memory cap via Longest-Queue Drop (evicting oldest bulk packet from the
        // user with the largest queued byte backlog so bulk users can never drop sparse neighbors).
        while self.total_packets + 1 > self.limits.max_packets
            || self.total_bytes + payload_bytes > self.limits.max_bytes
        {
            let Some(victim_key) = self.select_lq_drop_victim(&user_key, is_sparse) else {
                self.metrics.inc_dp_queue_drop_capacity();
                return Err(PolicyDecisionOutcome {
                    allowed: false,
                    policy_version: snap_ver,
                    reason: "queue_capacity_full",
                    decision_epoch_sec: now_sec,
                    expires_at: snap_exp,
                });
            };
            if let Some(evicted) = self.evict_one_from_user(&victim_key) {
                evicted_out.push((
                    evicted.payload,
                    PolicyDecisionOutcome {
                        allowed: false,
                        policy_version: snap_ver,
                        reason: "queue_capacity_lqd",
                        decision_epoch_sec: now_sec,
                        expires_at: evicted.grant.expires_at,
                    },
                ));
            }
            self.metrics.inc_dp_queue_drop_capacity();
        }

        let uq = self.user_queues.entry(user_key.clone()).or_default();
        let item = QueuedItem {
            grant,
            ctx,
            enqueued_at: now_inst,
            bytes: payload_bytes,
            payload,
        };
        if is_sparse {
            if uq.sparse.is_empty() && !self.sparse_order.contains(&user_key) {
                self.sparse_order.push_back(user_key);
            }
            uq.sparse.push_back(item);
        } else {
            if uq.bulk.is_empty() && !self.bulk_order.contains(&user_key) {
                self.bulk_order.push_back(user_key);
            }
            uq.bulk.push_back(item);
        }
        uq.queued_bytes += payload_bytes;
        self.total_packets += 1;
        self.total_bytes += payload_bytes;
        self.metrics.inc_dp_queue_enqueued();
        Ok(PolicyDecisionOutcome {
            allowed: true,
            policy_version: snap_ver,
            reason: "enqueued",
            decision_epoch_sec: now_sec,
            expires_at: exp,
        })
    }

    /// Dequeues the next packet (Tier 2 per-user sparse fast lane first, then Tier 1 per-user
    /// byte-deficit DRR) after re-checking queue wait bound, full packet route resolution, and
    /// `verify_queued_grant` against the latest snapshot.
    pub fn dequeue_next(&mut self, now_sec: u64, now_inst: Instant) -> Option<T> {
        self.dequeue_next_with_grant(now_sec, now_inst)
            .map(|(payload, _, _, _, _)| payload)
    }

    /// Same as [`dequeue_next`], returning `(payload, grant, ctx, enqueued_at, outcome)` so
    /// downstream waiters (e.g. `pending_paced`) can re-authorize with full packet context
    /// immediately before final release without ever re-granting an expired, revoked,
    /// rule-changed, or IP-drifted packet.
    pub fn dequeue_next_with_grant(
        &mut self,
        now_sec: u64,
        now_inst: Instant,
    ) -> Option<(
        T,
        QueuedPacketGrant,
        PacketRouteContext,
        Instant,
        PolicyDecisionOutcome,
    )> {
        let mut dropped = Vec::new();
        self.dequeue_next_with_grant_and_drops(now_sec, now_inst, &mut dropped)
    }

    pub fn dequeue_next_with_grant_and_drops(
        &mut self,
        now_sec: u64,
        now_inst: Instant,
        dropped_out: &mut Vec<(T, PolicyDecisionOutcome)>,
    ) -> Option<(
        T,
        QueuedPacketGrant,
        PacketRouteContext,
        Instant,
        PolicyDecisionOutcome,
    )> {
        if self.holder.reload_if_changed(now_sec).unwrap_or(false) {
            self.metrics
                .set_l3_policy_version(self.holder.active_version());
        } else {
            self.holder.sync_hwm_floor();
        }
        let max_wait = Duration::from_millis(self.limits.max_wait_ms);
        let active_ver = self.holder.active_version();

        // Tier 2: Per-user round-robin over sparse fast-lane queues.
        while let Some(user_key) = self.sparse_order.pop_front() {
            let Some(uq) = self.user_queues.get_mut(&user_key) else {
                continue;
            };
            while let Some(item) = uq.sparse.pop_front() {
                self.total_packets -= 1;
                self.total_bytes -= item.bytes;
                uq.queued_bytes -= item.bytes;
                if now_inst.saturating_duration_since(item.enqueued_at) >= max_wait {
                    self.metrics.inc_dp_queue_drop_age();
                    dropped_out.push((
                        item.payload,
                        PolicyDecisionOutcome {
                            allowed: false,
                            policy_version: active_ver,
                            reason: "max_wait_exceeded",
                            decision_epoch_sec: now_sec,
                            expires_at: item.grant.expires_at,
                        },
                    ));
                    continue;
                }
                self.metrics.inc_dp_queue_policy_rechecked();
                let check_res = match self.holder.snapshot_checked() {
                    Ok(s) => verify_queued_packet_context(
                        s,
                        &item.ctx,
                        &item.grant,
                        &self.exit_id,
                        self.expected_action,
                        self.expected_public_ip,
                        self.expected_public_ip6,
                        now_sec,
                    ),
                    Err(reason) => Err(reason),
                };
                if let Err(reason) = check_res {
                    self.metrics.inc_dp_queue_cancelled();
                    dropped_out.push((
                        item.payload,
                        PolicyDecisionOutcome {
                            allowed: false,
                            policy_version: active_ver,
                            reason,
                            decision_epoch_sec: now_sec,
                            expires_at: item.grant.expires_at,
                        },
                    ));
                    continue;
                }
                let snap_ver = self.holder.active_version();
                let exp = item.grant.expires_at;
                if !uq.sparse.is_empty() {
                    self.sparse_order.push_back(user_key);
                } else if uq.is_empty() {
                    self.user_queues.remove(&user_key);
                }
                self.metrics.inc_dp_queue_dequeued();
                return Some((
                    item.payload,
                    item.grant,
                    item.ctx,
                    item.enqueued_at,
                    PolicyDecisionOutcome {
                        allowed: true,
                        policy_version: snap_ver,
                        reason: "dequeued_verified",
                        decision_epoch_sec: now_sec,
                        expires_at: exp,
                    },
                ));
            }
            if uq.is_empty() {
                self.user_queues.remove(&user_key);
            }
        }

        // Tier 1: Per-user Deficit Round-Robin (DRR, quantum = 1500 bytes) over bulk queues.
        while let Some(user_key) = self.bulk_order.front().cloned() {
            self.apply_bulk_codel_for_user(&user_key, now_sec, now_inst, active_ver, dropped_out);
            let Some(uq) = self.user_queues.get_mut(&user_key) else {
                self.bulk_order.retain(|u| u != &user_key);
                continue;
            };
            if uq.bulk.is_empty() {
                uq.deficit = 0;
                uq.in_round = false;
                self.bulk_order.pop_front();
                if uq.is_empty() {
                    self.user_queues.remove(&user_key);
                }
                continue;
            }
            if !uq.in_round {
                uq.deficit = uq.deficit.saturating_add(DRR_QUANTUM_BYTES);
                uq.in_round = true;
            }
            let mut rotate_user = false;
            while let Some(front_ref) = uq.bulk.front() {
                if now_inst.saturating_duration_since(front_ref.enqueued_at) >= max_wait {
                    let item = uq.bulk.pop_front().expect("front checked Some");
                    self.total_packets -= 1;
                    self.total_bytes -= item.bytes;
                    uq.queued_bytes -= item.bytes;
                    self.metrics.inc_dp_queue_drop_age();
                    dropped_out.push((
                        item.payload,
                        PolicyDecisionOutcome {
                            allowed: false,
                            policy_version: active_ver,
                            reason: "max_wait_exceeded",
                            decision_epoch_sec: now_sec,
                            expires_at: item.grant.expires_at,
                        },
                    ));
                    continue;
                }
                if front_ref.bytes > uq.deficit {
                    rotate_user = true;
                    break;
                }
                let item = uq.bulk.pop_front().expect("front checked Some");
                self.total_packets -= 1;
                self.total_bytes -= item.bytes;
                uq.queued_bytes -= item.bytes;
                self.metrics.inc_dp_queue_policy_rechecked();
                let check_res = match self.holder.snapshot_checked() {
                    Ok(s) => verify_queued_packet_context(
                        s,
                        &item.ctx,
                        &item.grant,
                        &self.exit_id,
                        self.expected_action,
                        self.expected_public_ip,
                        self.expected_public_ip6,
                        now_sec,
                    ),
                    Err(reason) => Err(reason),
                };
                if let Err(reason) = check_res {
                    self.metrics.inc_dp_queue_cancelled();
                    dropped_out.push((
                        item.payload,
                        PolicyDecisionOutcome {
                            allowed: false,
                            policy_version: active_ver,
                            reason,
                            decision_epoch_sec: now_sec,
                            expires_at: item.grant.expires_at,
                        },
                    ));
                    continue;
                }
                uq.deficit -= item.bytes;
                let snap_ver = self.holder.active_version();
                let exp = item.grant.expires_at;
                if uq.bulk.is_empty() {
                    uq.deficit = 0;
                    uq.in_round = false;
                    self.bulk_order.pop_front();
                    if uq.is_empty() {
                        self.user_queues.remove(&user_key);
                    }
                } else if uq.bulk.front().is_some_and(|next| next.bytes > uq.deficit) {
                    uq.in_round = false;
                    let moved = self.bulk_order.pop_front().expect("front checked Some");
                    self.bulk_order.push_back(moved);
                }
                self.metrics.inc_dp_queue_dequeued();
                return Some((
                    item.payload,
                    item.grant,
                    item.ctx,
                    item.enqueued_at,
                    PolicyDecisionOutcome {
                        allowed: true,
                        policy_version: snap_ver,
                        reason: "dequeued_verified",
                        decision_epoch_sec: now_sec,
                        expires_at: exp,
                    },
                ));
            }
            if uq.bulk.is_empty() {
                uq.deficit = 0;
                uq.in_round = false;
                self.bulk_order.pop_front();
                if uq.is_empty() {
                    self.user_queues.remove(&user_key);
                }
            } else if rotate_user {
                uq.in_round = false;
                let moved = self.bulk_order.pop_front().expect("front checked Some");
                self.bulk_order.push_back(moved);
            }
        }
        None
    }

    /// Final pre-release re-authorization after any post-dequeue wait (such as `pending_paced`).
    /// Reads/reloads policy first, then re-samples current timestamps (`now_sec`, `now_inst`)
    /// so even a slow reload cannot slip past `expires_at` or `max_wait_ms` (both inclusive:
    /// `now >= expires_at` and `age >= Duration::from_millis(max_wait_ms)` are denied!).
    /// Re-evaluates the FULL packet route decision (`ctx`) on the latest snapshot, verifying user,
    /// action, allowed country, exit, pinned IP, generation, expiry, and `max_wait`.
    pub fn reauthorize_pending_release<FSec, FInst>(
        &mut self,
        grant: &QueuedPacketGrant,
        ctx: &PacketRouteContext,
        enqueued_at: Instant,
        now_sec_fn: FSec,
        now_inst_fn: FInst,
    ) -> Result<PolicyDecisionOutcome, (PendingReleaseDenied, PolicyDecisionOutcome)>
    where
        FSec: Fn() -> u64,
        FInst: Fn() -> Instant,
    {
        let pre_sec = now_sec_fn();
        if self.holder.reload_if_changed(pre_sec).unwrap_or(false) {
            self.metrics
                .set_l3_policy_version(self.holder.active_version());
        } else {
            self.holder.sync_hwm_floor();
        }
        let now_inst = now_inst_fn();
        let now_sec = now_sec_fn();
        let active_ver = self.holder.active_version();
        let max_wait = Duration::from_millis(self.limits.max_wait_ms);
        if now_inst.saturating_duration_since(enqueued_at) >= max_wait {
            self.metrics.inc_dp_queue_drop_age();
            return Err((
                PendingReleaseDenied::AgeExceeded,
                PolicyDecisionOutcome {
                    allowed: false,
                    policy_version: active_ver,
                    reason: "max_wait_exceeded",
                    decision_epoch_sec: now_sec,
                    expires_at: grant.expires_at,
                },
            ));
        }
        self.metrics.inc_dp_queue_policy_rechecked();
        let snap = match self.holder.snapshot_checked() {
            Ok(s) => s,
            Err(reason) => {
                self.metrics.inc_dp_queue_cancelled();
                self.metrics.inc_l3_policy_drops();
                return Err((
                    PendingReleaseDenied::PolicyRevokedOrChanged,
                    PolicyDecisionOutcome {
                        allowed: false,
                        policy_version: active_ver,
                        reason,
                        decision_epoch_sec: now_sec,
                        expires_at: grant.expires_at,
                    },
                ));
            }
        };
        if now_sec >= grant.expires_at || now_sec >= snap.expires_at {
            self.metrics.inc_dp_queue_cancelled();
            self.metrics.inc_l3_policy_drops();
            return Err((
                PendingReleaseDenied::PolicyExpiredAtBoundary,
                PolicyDecisionOutcome {
                    allowed: false,
                    policy_version: snap.version,
                    reason: "policy_expired",
                    decision_epoch_sec: now_sec,
                    expires_at: grant.expires_at.min(snap.expires_at),
                },
            ));
        }
        if let Err(reason) = verify_queued_packet_context(
            snap,
            ctx,
            grant,
            &self.exit_id,
            self.expected_action,
            self.expected_public_ip,
            self.expected_public_ip6,
            now_sec,
        ) {
            self.metrics.inc_dp_queue_cancelled();
            self.metrics.inc_l3_policy_drops();
            return Err((
                PendingReleaseDenied::PolicyRevokedOrChanged,
                PolicyDecisionOutcome {
                    allowed: false,
                    policy_version: snap.version,
                    reason,
                    decision_epoch_sec: now_sec,
                    expires_at: grant.expires_at.min(snap.expires_at),
                },
            ));
        }
        Ok(PolicyDecisionOutcome {
            allowed: true,
            policy_version: snap.version,
            reason: "reauthorized_release",
            decision_epoch_sec: now_sec,
            expires_at: grant.expires_at.min(snap.expires_at),
        })
    }

    pub fn policy_revision(&self) -> u64 {
        self.holder.revision
    }

    pub fn exit_id(&self) -> &str {
        &self.exit_id
    }

    pub fn min_grant_generation(&self) -> u64 {
        self.holder.snapshot().map_or(0, |s| s.min_grant_generation)
    }

    pub fn len(&self) -> usize {
        self.total_packets
    }

    pub fn is_empty(&self) -> bool {
        self.total_packets == 0
    }

    pub fn queued_bytes(&self) -> usize {
        self.total_bytes
    }
}

/// Live exit-node pre-egress verifier executing full packet routing + `verify_egress_release`
/// before TUN delivery.
pub struct LiveEgressVerifier {
    holder: HotPolicyHolder,
    exit_id: String,
    expected_action: ExpectedRouteAction,
    expected_public_ip: Option<Ipv4Addr>,
    expected_public_ip6: Option<Ipv6Addr>,
    metrics: Arc<Metrics>,
}

impl LiveEgressVerifier {
    pub fn open(cfg: &LivePolicyConfig, metrics: Arc<Metrics>) -> io::Result<Self> {
        let holder = HotPolicyHolder::open(
            cfg.policy_path.clone(),
            cfg.state_dir.clone(),
            cfg.init_state,
            metrics.clone(),
        )?;
        metrics.set_l3_policy_version(holder.active_version());
        Ok(Self {
            holder,
            exit_id: cfg.exit_id.clone(),
            expected_action: cfg.expected_action,
            expected_public_ip: cfg.expected_public_ip,
            expected_public_ip6: cfg.expected_public_ip6,
            metrics,
        })
    }

    pub fn active_policy_version(&self) -> u64 {
        self.holder.active_version()
    }

    /// Forces a policy refresh check on periodic reap ticks so lazy-loaded policies stay current
    /// and sibling processes observe updated HWM floors on `/status`.
    pub fn refresh(&mut self, now_sec: u64) -> bool {
        let changed = self.holder.reload_if_changed(now_sec).unwrap_or(false);
        if changed {
            self.metrics
                .set_l3_policy_version(self.holder.active_version());
        } else {
            self.holder.sync_hwm_floor();
        }
        changed
    }

    /// Verifies that the real packet `ctx` holds an active, non-expired, action-matched,
    /// IP-pinned grant on `self.exit_id` right before releasing the packet onto the exit TUN.
    pub fn verify_inbound_release(
        &mut self,
        ctx: &PacketRouteContext,
        now_sec: u64,
    ) -> PolicyDecisionOutcome {
        self.verify_inbound_release_with_clock(ctx, || now_sec)
    }

    /// Same as [`verify_inbound_release`], re-sampling `now_sec_fn()` AFTER `reload_if_changed`
    /// so a slow policy read can NEVER authorize using a stale pre-read timestamp.
    pub fn verify_inbound_release_with_clock<FSec>(
        &mut self,
        ctx: &PacketRouteContext,
        now_sec_fn: FSec,
    ) -> PolicyDecisionOutcome
    where
        FSec: Fn() -> u64,
    {
        let pre_sec = now_sec_fn();
        if self.holder.reload_if_changed(pre_sec).unwrap_or(false) {
            self.metrics
                .set_l3_policy_version(self.holder.active_version());
        } else {
            self.holder.sync_hwm_floor();
        }
        let now_sec = now_sec_fn();
        let active_ver = self.holder.active_version();
        let snap = match self.holder.snapshot_checked() {
            Ok(s) => s,
            Err(reason) => {
                self.metrics.inc_egress_rejected();
                return PolicyDecisionOutcome {
                    allowed: false,
                    policy_version: active_ver,
                    reason,
                    decision_epoch_sec: now_sec,
                    expires_at: 0,
                };
            }
        };
        let (key, ep) = match resolve_packet_and_exit(
            snap,
            ctx,
            &self.exit_id,
            self.expected_action,
            self.expected_public_ip,
            self.expected_public_ip6,
            now_sec,
        ) {
            Ok(v) => v,
            Err(reason) => {
                self.metrics.inc_egress_rejected();
                return PolicyDecisionOutcome {
                    allowed: false,
                    policy_version: snap.version,
                    reason,
                    decision_epoch_sec: now_sec,
                    expires_at: snap.expires_at,
                };
            }
        };
        let grant = build_grant(snap, key, ep, ctx.is_ipv6);
        let check_res = if ctx.is_ipv6 {
            match self.expected_public_ip6.or(ep.public_ip6) {
                Some(exp6) => snap.verify_egress_release_v6(&grant, exp6, now_sec),
                None => Err(PolicyDropReason::Ipv6Blocked),
            }
        } else {
            let expected_ip = self.expected_public_ip.unwrap_or(ep.public_ip);
            snap.verify_egress_release(&grant, expected_ip, now_sec)
        };
        match check_res {
            Ok(()) => {
                self.metrics.inc_egress_verified();
                PolicyDecisionOutcome {
                    allowed: true,
                    policy_version: snap.version,
                    reason: "egress_verified",
                    decision_epoch_sec: now_sec,
                    expires_at: snap.expires_at,
                }
            }
            Err(reason) => {
                self.metrics.inc_egress_rejected();
                PolicyDecisionOutcome {
                    allowed: false,
                    policy_version: snap.version,
                    reason: reason.as_str(),
                    decision_epoch_sec: now_sec,
                    expires_at: snap.expires_at,
                }
            }
        }
    }

    /// Final in-memory freshness and authorization re-check right at the entry of `try_write_raw_packet`
    /// so any delay between initial decision and TUN write cannot release an expired or superseded packet.
    pub fn recheck_fresh_before_write(
        &self,
        ctx: &PacketRouteContext,
        now_sec: u64,
    ) -> Result<(), &'static str> {
        let snap = self.holder.snapshot_checked()?;
        let (key, ep) = resolve_packet_and_exit(
            snap,
            ctx,
            &self.exit_id,
            self.expected_action,
            self.expected_public_ip,
            self.expected_public_ip6,
            now_sec,
        )?;
        let grant = build_grant(snap, key, ep, ctx.is_ipv6);
        if ctx.is_ipv6 {
            let exp6 = self
                .expected_public_ip6
                .or(ep.public_ip6)
                .ok_or_else(|| PolicyDropReason::Ipv6Blocked.as_str())?;
            snap.verify_egress_release_v6(&grant, exp6, now_sec)
                .map_err(PolicyDropReason::as_str)
        } else {
            let expected_ip = self.expected_public_ip.unwrap_or(ep.public_ip);
            snap.verify_egress_release(&grant, expected_ip, now_sec)
                .map_err(PolicyDropReason::as_str)
        }
    }

    pub fn confirmed_hwm_version(&self) -> u64 {
        self.holder.confirmed_hwm_version()
    }

    pub fn exit_id(&self) -> &str {
        &self.exit_id
    }

    pub fn min_grant_generation(&self) -> u64 {
        self.holder.snapshot().map_or(0, |s| s.min_grant_generation)
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_queued_packet_context(
    snap: &RoutingPolicySnapshot,
    ctx: &PacketRouteContext,
    grant: &QueuedPacketGrant,
    exit_id: &str,
    expected_action: ExpectedRouteAction,
    expected_public_ip: Option<Ipv4Addr>,
    expected_public_ip6: Option<Ipv6Addr>,
    now_sec: u64,
) -> Result<(), &'static str> {
    if now_sec >= grant.expires_at || now_sec >= snap.expires_at {
        return Err(PolicyDropReason::PolicyExpired.as_str());
    }
    let (key, ep) = resolve_packet_and_exit(
        snap,
        ctx,
        exit_id,
        expected_action,
        expected_public_ip,
        expected_public_ip6,
        now_sec,
    )?;
    if key.key_id != grant.key_id
        || key.user_id != grant.user_id
        || key.client_ip != grant.client_ip
        || (grant.is_ipv6 && key.client_ip6 != grant.client_ip6)
    {
        return Err(PolicyDropReason::FlowRevoked.as_str());
    }
    if ep.exit_id != grant.exit_id
        || ep.public_ip != grant.public_ip
        || (grant.is_ipv6 && ep.public_ip6 != grant.public_ip6)
        || ep.country != grant.country
        || ep.node_id != grant.node_id
        || ep.bridge_id != grant.bridge_id
        || ep.tunnel_if != grant.tunnel_if
    {
        return Err(PolicyDropReason::ExitBindingChanged.as_str());
    }
    snap.verify_queued_grant(grant, now_sec)
        .map_err(PolicyDropReason::as_str)
}

#[allow(clippy::too_many_arguments)]
fn resolve_packet_and_exit<'a>(
    snap: &'a RoutingPolicySnapshot,
    ctx: &PacketRouteContext,
    exit_id: &str,
    expected_action: ExpectedRouteAction,
    expected_public_ip: Option<Ipv4Addr>,
    expected_public_ip6: Option<Ipv6Addr>,
    now_sec: u64,
) -> Result<(&'a ClientKey, &'a ExitEndpoint), &'static str> {
    if now_sec >= snap.expires_at {
        return Err(PolicyDropReason::PolicyExpired.as_str());
    }
    // Distinguish port-bearing protocols (TCP/UDP) with missing/truncated ports from portless protocols.
    if matches!(ctx.proto, 6 | 17) && ctx.dport.is_none() {
        return Err("incomplete_l4_header");
    }
    if !matches!(ctx.proto, 6 | 17) && ctx.dport.is_some() {
        return Err("unexpected_port_for_portless_proto");
    }
    let Some(ep) = snap.exits.get(exit_id) else {
        return Err(PolicyDropReason::PinnedExitUnavailable.as_str());
    };
    let (key, decision) = if ctx.is_ipv6 {
        let (Some(c6), Some(d6)) = (ctx.client_ip6, ctx.dst_ip6) else {
            return Err(PolicyDropReason::Ipv6Blocked.as_str());
        };
        if c6.is_unspecified() || c6.is_multicast() || d6.is_unspecified() {
            return Err("unspecified_ip");
        }
        let active_keys: Vec<&ClientKey> = snap
            .keys
            .values()
            .filter(|k| !k.revoked && k.client_ip6 == Some(c6))
            .collect();
        if active_keys.len() > 1 {
            return Err("ambiguous_client_ip");
        }
        let key = if let Some(&k) = active_keys.first() {
            k
        } else if let Some(k) = snap.keys.values().find(|k| k.client_ip6 == Some(c6)) {
            k
        } else {
            return Err(PolicyDropReason::UnknownOrRevokedKey.as_str());
        };
        let dec = snap.resolve_v6(&RouteQueryV6 {
            key_id: &key.key_id,
            dst_ip6: d6,
            dst_country: None,
            proto: ctx.proto,
            dport: ctx.dport.unwrap_or(0),
            now_epoch_sec: now_sec,
        });
        (key, dec)
    } else {
        if ctx.client_ip.is_unspecified() || ctx.dst_ip.is_unspecified() {
            return Err("unspecified_ip");
        }
        let active_keys: Vec<&ClientKey> = snap
            .keys
            .values()
            .filter(|k| !k.revoked && k.client_ip == ctx.client_ip)
            .collect();
        if active_keys.len() > 1 {
            return Err("ambiguous_client_ip");
        }
        let key = if let Some(&k) = active_keys.first() {
            k
        } else if let Some(k) = snap.keys.values().find(|k| k.client_ip == ctx.client_ip) {
            k
        } else {
            return Err(PolicyDropReason::UnknownOrRevokedKey.as_str());
        };
        let dec = snap.resolve(&RouteQuery {
            key_id: &key.key_id,
            dst_ip: Some(ctx.dst_ip),
            dst_country: None,
            proto: ctx.proto,
            dport: ctx.dport.unwrap_or(0),
            is_ipv6: false,
            now_epoch_sec: now_sec,
        });
        (key, dec)
    };
    match (expected_action, decision) {
        (
            ExpectedRouteAction::ForwardL3,
            RouteDecision::ForwardL3 {
                exit_id: resolved_exit,
                public_ip,
                country,
                node_id,
                bridge_id,
                tunnel_if,
                ..
            },
        ) => {
            if ep.is_local_bridge {
                return Err("action_mismatch");
            }
            if resolved_exit != exit_id {
                return Err("exit_mismatch");
            }
            if public_ip != ep.public_ip
                || country != ep.country
                || node_id != ep.node_id
                || bridge_id != ep.bridge_id
                || tunnel_if != ep.tunnel_if
            {
                return Err(PolicyDropReason::ExitBindingChanged.as_str());
            }
            if ctx.is_ipv6 {
                let Some(p6) = ep.public_ip6 else {
                    return Err(PolicyDropReason::Ipv6Blocked.as_str());
                };
                if let Some(exp6) = expected_public_ip6
                    && p6 != exp6
                {
                    return Err(PolicyDropReason::ExitBindingChanged.as_str());
                }
            } else if let Some(exp_ip) = expected_public_ip
                && public_ip != exp_ip
            {
                return Err(PolicyDropReason::ExitBindingChanged.as_str());
            }
            Ok((key, ep))
        }
        (
            ExpectedRouteAction::LocalBridge,
            RouteDecision::LocalBridge {
                exit_id: resolved_exit,
                public_ip,
                country,
                bridge_id,
                tunnel_if,
                ..
            },
        ) => {
            if !ep.is_local_bridge {
                return Err("action_mismatch");
            }
            if resolved_exit != exit_id {
                return Err("exit_mismatch");
            }
            if public_ip != ep.public_ip
                || country != ep.country
                || bridge_id != ep.bridge_id
                || tunnel_if != ep.tunnel_if
            {
                return Err(PolicyDropReason::ExitBindingChanged.as_str());
            }
            if ctx.is_ipv6 {
                let Some(p6) = ep.public_ip6 else {
                    return Err(PolicyDropReason::Ipv6Blocked.as_str());
                };
                if let Some(exp6) = expected_public_ip6
                    && p6 != exp6
                {
                    return Err(PolicyDropReason::ExitBindingChanged.as_str());
                }
            } else if let Some(exp_ip) = expected_public_ip
                && public_ip != exp_ip
            {
                return Err(PolicyDropReason::ExitBindingChanged.as_str());
            }
            Ok((key, ep))
        }
        (ExpectedRouteAction::ForwardL3, RouteDecision::LocalBridge { .. })
        | (ExpectedRouteAction::LocalBridge, RouteDecision::ForwardL3 { .. }) => {
            Err("action_mismatch")
        }
        (_, RouteDecision::Drop { reason, .. }) => Err(reason.as_str()),
    }
}

fn build_grant(
    snap: &RoutingPolicySnapshot,
    key: &ClientKey,
    ep: &ExitEndpoint,
    is_ipv6: bool,
) -> QueuedPacketGrant {
    QueuedPacketGrant {
        key_id: key.key_id.clone(),
        user_id: key.user_id.clone(),
        client_ip: key.client_ip,
        client_ip6: key.client_ip6,
        bridge_id: ep.bridge_id.clone(),
        node_id: ep.node_id.clone(),
        exit_id: ep.exit_id.clone(),
        tunnel_if: ep.tunnel_if.clone(),
        public_ip: ep.public_ip,
        public_ip6: ep.public_ip6,
        is_ipv6,
        country: ep.country.clone(),
        grant_generation: snap.effective_grant_generation(key, ep),
        expires_at: snap.expires_at,
    }
}

pub fn now_epoch_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Helper to validate `--l3-policy-file` input cleanly during CLI parsing.
pub fn validate_policy_path(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--l3-policy-file requires a non-empty path",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn write_test_policy(path: &Path, version: u64, alice_revoked: bool, exit_ip: Ipv4Addr) {
        let now = now_epoch_sec();
        let exp = now + 3600;
        let rev = if alice_revoked { "true" } else { "false" };
        let text = format!(
            concat!(
                "meta version={version} min_grant_gen=1 issued_at={now} expires_at={exp}\n",
                "exit id=nl-1a bridge=br-1 node=nl-1 country=NL ip={exit_ip} if=wl3c0 status=healthy geo=verified\n",
                "scope level=global id=* allow_countries=NL\n",
                "key id=alice-k user=alice client_ip=10.240.0.2 revoked={rev} grant_gen=1\n",
                "key id=bob-k user=bob client_ip=10.240.0.3 revoked=false grant_gen=1\n",
                "rule key=alice-k match=default action=pin_ip:nl-1a\n",
                "rule key=bob-k match=default action=pin_ip:nl-1a\n",
            ),
            version = version,
            now = now,
            exp = exp,
            exit_ip = exit_ip,
            rev = rev,
        );
        fs::write(path, text).unwrap();
    }

    fn ctx_udp(client_ip: Ipv4Addr, dst_ip: Ipv4Addr, dport: u16) -> PacketRouteContext {
        PacketRouteContext {
            client_ip,
            dst_ip,
            client_ip6: None,
            dst_ip6: None,
            proto: 17,
            sport: Some(40000),
            dport: Some(dport),
            is_ipv6: false,
        }
    }

    fn ctx_udp_flow(
        client_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        sport: u16,
        dport: u16,
    ) -> PacketRouteContext {
        PacketRouteContext {
            client_ip,
            dst_ip,
            client_ip6: None,
            dst_ip6: None,
            proto: 17,
            sport: Some(sport),
            dport: Some(dport),
            is_ipv6: false,
        }
    }

    fn ctx_tcp(client_ip: Ipv4Addr, dst_ip: Ipv4Addr, dport: u16) -> PacketRouteContext {
        PacketRouteContext {
            client_ip,
            dst_ip,
            client_ip6: None,
            dst_ip6: None,
            proto: 6,
            sport: Some(40000),
            dport: Some(dport),
            is_ipv6: false,
        }
    }

    #[test]
    fn live_tx_gate_fair_shares_by_user_enforces_bounds_and_cancels_on_revoke() {
        let dir = std::env::temp_dir().join(format!("wt_live_gate_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        write_test_policy(&pol_path, 1, false, ip1);

        let metrics = Metrics::new("client", "l3", false, None, 1);
        let cfg = LivePolicyConfig {
            policy_path: pol_path.clone(),
            state_dir: None,
            init_state: true,
            exit_id: "nl-1a".into(),
            expected_action: ExpectedRouteAction::ForwardL3,
            expected_public_ip: Some(ip1),
            expected_public_ip6: None,
            queue_limits: PolicyQueueLimits {
                max_packets: 4,
                max_bytes: 5000,
                max_wait_ms: 100,
            },
            audit: None,
        };
        let mut gate = LivePolicyTxGate::open(&cfg, metrics.clone()).unwrap();
        let t0 = Instant::now();
        let now = now_epoch_sec();
        let dst = Ipv4Addr::new(198, 51, 100, 10);

        // Alice enqueues 3 packets, Bob enqueues 1 packet -> round-robin must serve Alice, Bob, Alice...
        assert!(
            gate.enqueue(
                ctx_udp(Ipv4Addr::new(10, 240, 0, 2), dst, 443),
                1000,
                "a1",
                now,
                t0
            )
            .is_ok()
        );
        assert!(
            gate.enqueue(
                ctx_udp(Ipv4Addr::new(10, 240, 0, 2), dst, 443),
                1000,
                "a2",
                now,
                t0
            )
            .is_ok()
        );
        assert!(
            gate.enqueue(
                ctx_udp(Ipv4Addr::new(10, 240, 0, 2), dst, 443),
                1000,
                "a3",
                now,
                t0
            )
            .is_ok()
        );
        assert!(
            gate.enqueue(
                ctx_udp(Ipv4Addr::new(10, 240, 0, 3), dst, 443),
                1000,
                "b1",
                now,
                t0
            )
            .is_ok()
        );
        // 5th packet hits max_packets=4 bound -> Longest-Queue Drop evicts oldest from Alice (3000B > Bob's 1000B)!
        assert!(
            gate.enqueue(
                ctx_udp(Ipv4Addr::new(10, 240, 0, 3), dst, 443),
                1000,
                "b2",
                now,
                t0
            )
            .is_ok()
        );
        assert_eq!(gate.len(), 4);

        assert_eq!(gate.dequeue_next(now, t0), Some("a2"));
        assert_eq!(gate.dequeue_next(now, t0), Some("b1"));

        // Revoke Alice while a3 and b2 are still queued -> must cancel a3 immediately and still serve Bob's b2!
        std::thread::sleep(Duration::from_millis(20));
        write_test_policy(&pol_path, 2, true, ip1);
        assert_eq!(gate.dequeue_next(now + 1, t0), Some("b2"));
        assert_eq!(gate.dequeue_next(now + 1, t0), None);
        assert_eq!(gate.len(), 0);

        let snap = metrics.to_json();
        assert!(snap.contains("\"dpQueueEnqueued\":5"));
        assert!(snap.contains("\"dpQueueDequeued\":3"));
        assert!(snap.contains("\"dpQueueCancelled\":1"));
        assert!(snap.contains("\"dpQueueDropCapacity\":1"));

        // Exit-node verifier rejects revoked Alice and mismatched public IP, accepts valid Bob.
        let mut verifier = LiveEgressVerifier::open(&cfg, metrics.clone()).unwrap();
        assert!(
            !verifier
                .verify_inbound_release(&ctx_udp(Ipv4Addr::new(10, 240, 0, 2), dst, 443), now + 1)
                .allowed
        );
        assert!(
            verifier
                .verify_inbound_release(&ctx_udp(Ipv4Addr::new(10, 240, 0, 3), dst, 443), now + 1)
                .allowed
        );

        // Inventory IP drift on exit node -> rejected!
        std::thread::sleep(Duration::from_millis(20));
        write_test_policy(&pol_path, 3, false, Ipv4Addr::new(203, 0, 113, 99));
        assert!(
            !verifier
                .verify_inbound_release(&ctx_udp(Ipv4Addr::new(10, 240, 0, 3), dst, 443), now + 2)
                .allowed
        );
        let snap2 = metrics.to_json();
        assert!(snap2.contains("\"egressVerifiedPackets\":1"));
        assert!(snap2.contains("\"egressRejectedPackets\":2"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lab43_policy_restart_anti_rollback_and_same_version_different_bytes_rejected() {
        let dir = std::env::temp_dir().join(format!("wt_l43_hwm_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        let ip2 = Ipv4Addr::new(203, 0, 113, 22);
        let dst = Ipv4Addr::new(198, 51, 100, 10);
        let metrics = Metrics::new("client", "l3", false, None, 1);
        let cfg = LivePolicyConfig {
            policy_path: pol_path.clone(),
            state_dir: None,
            init_state: true,
            exit_id: "nl-1a".into(),
            expected_action: ExpectedRouteAction::ForwardL3,
            expected_public_ip: Some(ip1),
            expected_public_ip6: None,
            queue_limits: PolicyQueueLimits::default(),
            audit: None,
        };

        // Start with version 2 -> persisted into policy.txt.hwm
        write_test_policy(&pol_path, 2, false, ip1);
        let mut gate = LivePolicyTxGate::<u8>::open(&cfg, metrics.clone()).unwrap();
        assert!(metrics.to_json().contains("\"l3PolicyVersion\":2"));

        // Same version=2 with DIFFERENT bytes (revoked=true / ip2) -> REJECTED!
        write_test_policy(&pol_path, 2, true, ip2);
        let now = now_epoch_sec();
        assert_eq!(gate.refresh_and_purge(now, Instant::now()), 0);
        assert!(
            gate.enqueue(
                ctx_udp(Ipv4Addr::new(10, 240, 0, 2), dst, 443),
                100,
                1,
                now,
                Instant::now()
            )
            .is_ok()
        );
        drop(gate);

        // Simulate process restart with older version=1 on disk -> MUST fail closed (rollback blocked by .hwm)!
        write_test_policy(&pol_path, 1, false, ip1);
        let mut gate_restarted = LivePolicyTxGate::<u8>::open(&cfg, metrics.clone()).unwrap();
        assert!(
            gate_restarted
                .enqueue(
                    ctx_udp(Ipv4Addr::new(10, 240, 0, 2), dst, 443),
                    100,
                    2,
                    now,
                    Instant::now()
                )
                .is_err()
        );
        assert!(metrics.to_json().contains("\"l3PolicyVersion\":0"));

        // Advancing strictly to version=3 succeeds and updates .hwm!
        write_test_policy(&pol_path, 3, false, ip1);
        assert!(
            gate_restarted
                .enqueue(
                    ctx_udp(Ipv4Addr::new(10, 240, 0, 2), dst, 443),
                    100,
                    3,
                    now,
                    Instant::now()
                )
                .is_ok()
        );
        assert!(metrics.to_json().contains("\"l3PolicyVersion\":3"));

        // Mismatched pinned exit (alice pinned to nl-1b while gate handles nl-1a) -> REJECTED!
        let exp = now + 3600;
        let mismatch_pol = format!(
            "meta version=4 min_grant_gen=1 issued_at={now} expires_at={exp}\n\
             exit id=nl-1a bridge=br-1 node=nl-1 country=NL ip={ip1} if=wl3c0 status=healthy geo=verified\n\
             exit id=nl-1b bridge=br-1 node=nl-2 country=NL ip={ip2} if=wl3c1 status=healthy geo=verified\n\
             scope level=global id=* allow_countries=NL\n\
             key id=alice-k user=alice client_ip=10.240.0.2 revoked=false grant_gen=1\n\
             rule key=alice-k match=default action=pin_ip:nl-1b\n"
        );
        fs::write(&pol_path, mismatch_pol).unwrap();
        assert!(
            gate_restarted
                .enqueue(
                    ctx_udp(Ipv4Addr::new(10, 240, 0, 2), dst, 443),
                    100,
                    4,
                    now,
                    Instant::now()
                )
                .is_err()
        );
        let mut ver = LiveEgressVerifier::open(&cfg, metrics.clone()).unwrap();
        assert!(
            !ver.verify_inbound_release(&ctx_udp(Ipv4Addr::new(10, 240, 0, 2), dst, 443), now)
                .allowed
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lab44_a1_real_packet_routing_action_match_ports_proto_and_same_exit_id() {
        let dir = std::env::temp_dir().join(format!("wt_l44_a1_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let now = now_epoch_sec();
        let exp = now + 3600;
        let ip_de_a = Ipv4Addr::new(198, 51, 100, 1);
        let ip_de_b = Ipv4Addr::new(198, 51, 100, 2);
        let ip_nl_a = Ipv4Addr::new(203, 0, 113, 11);
        let ip_br = Ipv4Addr::new(192, 0, 2, 10);

        // Two users A/B allowed DE with different pins; one user (alice) has multiple destinations
        // with different actions: same IP (198.18.0.10) port 443 TCP -> de-1a, UDP -> nl-1a,
        // port 8443 TCP -> drop, DNS port 53 -> local_bridge:br-local, CIDR 198.18.1.0/24 -> br-local.
        let pol_v1 = format!(
            "meta version=1 min_grant_gen=1 issued_at={now} expires_at={exp}\n\
             exit id=de-1a bridge=br-1 node=de-1 country=DE ip={ip_de_a} if=wl3c0 status=healthy geo=verified\n\
             exit id=de-1b bridge=br-1 node=de-2 country=DE ip={ip_de_b} if=wl3c1 status=healthy geo=verified\n\
             exit id=nl-1a bridge=br-1 node=nl-1 country=NL ip={ip_nl_a} if=wl3c2 status=healthy geo=verified\n\
             exit id=br-local bridge=br-1 node=br-1 country=US ip={ip_br} if=eth0 status=healthy geo=verified local=true\n\
             scope level=global id=* allow_countries=DE,NL,US allow_local_bridge=true\n\
             key id=alice-k user=alice client_ip=10.240.0.2 revoked=false grant_gen=1\n\
             key id=bob-k user=bob client_ip=10.240.0.3 revoked=false grant_gen=1\n\
             rule key=alice-k match=tcp:198.18.0.10/32:443 action=pin_ip:de-1a\n\
             rule key=alice-k match=udp:198.18.0.10/32:443 action=pin_ip:nl-1a\n\
             rule key=alice-k match=tcp:198.18.0.10/32:8443 action=drop\n\
             rule key=alice-k match=dns:198.18.0.10/32 action=pin_local:br-local\n\
             rule key=alice-k match=cidr:198.18.1.0/24 action=pin_local:br-local\n\
             rule key=alice-k match=default action=pin_ip:de-1a\n\
             rule key=bob-k match=default action=pin_ip:de-1b\n"
        );
        fs::write(&pol_path, &pol_v1).unwrap();

        let make_cfg =
            |exit_id: &str, action: ExpectedRouteAction, ip: Ipv4Addr| LivePolicyConfig {
                policy_path: pol_path.clone(),
                state_dir: None,
                init_state: true,
                exit_id: exit_id.into(),
                expected_action: action,
                expected_public_ip: Some(ip),
                expected_public_ip6: None,
                queue_limits: PolicyQueueLimits::default(),
                audit: None,
            };

        let metrics = Metrics::new("client", "l3", false, None, 1);
        let mut gate_de_a = LivePolicyTxGate::<u32>::open(
            &make_cfg("de-1a", ExpectedRouteAction::ForwardL3, ip_de_a),
            metrics.clone(),
        )
        .unwrap();
        let mut gate_de_b = LivePolicyTxGate::<u32>::open(
            &make_cfg("de-1b", ExpectedRouteAction::ForwardL3, ip_de_b),
            metrics.clone(),
        )
        .unwrap();
        let mut gate_nl_a = LivePolicyTxGate::<u32>::open(
            &make_cfg("nl-1a", ExpectedRouteAction::ForwardL3, ip_nl_a),
            metrics.clone(),
        )
        .unwrap();
        let mut gate_local = LivePolicyTxGate::<u32>::open(
            &make_cfg("br-local", ExpectedRouteAction::LocalBridge, ip_br),
            metrics.clone(),
        )
        .unwrap();
        let mut ver_de_a = LiveEgressVerifier::open(
            &make_cfg("de-1a", ExpectedRouteAction::ForwardL3, ip_de_a),
            metrics.clone(),
        )
        .unwrap();

        let alice = Ipv4Addr::new(10, 240, 0, 2);
        let bob = Ipv4Addr::new(10, 240, 0, 3);
        let same_ip = Ipv4Addr::new(198, 18, 0, 10);
        let local_dst = Ipv4Addr::new(198, 18, 1, 55);
        let t0 = Instant::now();

        // 1) Users A & B same country DE, different pins -> strict isolation!
        assert!(
            gate_de_a
                .enqueue(ctx_tcp(alice, same_ip, 443), 100, 1, now, t0)
                .is_ok()
        );
        assert!(
            gate_de_b
                .enqueue(ctx_tcp(alice, same_ip, 443), 100, 2, now, t0)
                .is_err()
        );
        assert!(
            gate_de_b
                .enqueue(ctx_tcp(bob, same_ip, 443), 100, 3, now, t0)
                .is_ok()
        );
        assert!(
            gate_de_a
                .enqueue(ctx_tcp(bob, same_ip, 443), 100, 4, now, t0)
                .is_err()
        );

        // 2) Same IP, different ports and TCP vs UDP:
        //    TCP:443 -> de-1a ONLY; UDP:443 -> nl-1a ONLY; TCP:8443 -> DROP everywhere!
        assert!(
            gate_nl_a
                .enqueue(ctx_tcp(alice, same_ip, 443), 100, 5, now, t0)
                .is_err()
        );
        assert!(
            gate_nl_a
                .enqueue(ctx_udp(alice, same_ip, 443), 100, 6, now, t0)
                .is_ok()
        );
        assert!(
            gate_de_a
                .enqueue(ctx_udp(alice, same_ip, 443), 100, 7, now, t0)
                .is_err()
        );
        assert!(
            gate_de_a
                .enqueue(ctx_tcp(alice, same_ip, 8443), 100, 8, now, t0)
                .is_err()
        );
        assert!(
            gate_nl_a
                .enqueue(ctx_tcp(alice, same_ip, 8443), 100, 9, now, t0)
                .is_err()
        );

        // 3) Same IP port 53 (DNS) & local CIDR -> LocalBridge ONLY, REJECTED on ForwardL3!
        assert!(
            gate_local
                .enqueue(ctx_udp(alice, same_ip, 53), 100, 10, now, t0)
                .is_ok()
        );
        assert!(
            gate_de_a
                .enqueue(ctx_udp(alice, same_ip, 53), 100, 11, now, t0)
                .is_err()
        );
        assert!(
            gate_local
                .enqueue(ctx_tcp(alice, local_dst, 443), 100, 12, now, t0)
                .is_ok()
        );
        assert!(
            gate_de_a
                .enqueue(ctx_tcp(alice, local_dst, 443), 100, 13, now, t0)
                .is_err()
        );
        // Exit verifier on de-1a also rejects Alice's UDP:443 (pinned to nl-1a) and TCP:8443 (drop)
        assert!(
            ver_de_a
                .verify_inbound_release(&ctx_tcp(alice, same_ip, 443), now)
                .allowed
        );
        assert!(
            !ver_de_a
                .verify_inbound_release(&ctx_udp(alice, same_ip, 443), now)
                .allowed
        );
        assert!(
            !ver_de_a
                .verify_inbound_release(&ctx_tcp(alice, same_ip, 8443), now)
                .allowed
        );
        assert!(
            !ver_de_a
                .verify_inbound_release(&ctx_tcp(alice, local_dst, 443), now)
                .allowed
        );

        // 4) Portless protocol (ICMP proto=1, dport=None) vs incomplete TCP/UDP (dport=None) vs IPv6!
        let icmp_ctx = PacketRouteContext {
            client_ip: alice,
            dst_ip: same_ip,
            client_ip6: None,
            dst_ip6: None,
            proto: 1,
            sport: None,
            dport: None,
            is_ipv6: false,
        };
        assert!(gate_de_a.enqueue(icmp_ctx, 84, 14, now, t0).is_ok());
        let trunc_tcp_ctx = PacketRouteContext {
            client_ip: alice,
            dst_ip: same_ip,
            client_ip6: None,
            dst_ip6: None,
            proto: 6,
            sport: None,
            dport: None,
            is_ipv6: false,
        };
        let err_trunc = gate_de_a
            .enqueue(trunc_tcp_ctx, 30, 15, now, t0)
            .unwrap_err();
        assert_eq!(err_trunc.reason, "incomplete_l4_header");
        let ipv6_ctx = PacketRouteContext {
            client_ip: alice,
            dst_ip: same_ip,
            client_ip6: None,
            dst_ip6: None,
            proto: 17,
            sport: Some(40000),
            dport: Some(443),
            is_ipv6: true,
        };
        assert_eq!(
            gate_de_a
                .enqueue(ipv6_ctx, 100, 16, now, t0)
                .unwrap_err()
                .reason,
            "ipv6_blocked"
        );
        // Raw parser distinguishes ICMP (valid, dport=None), truncated TCP (InvalidHeader), IPv6 (NonIpv4), fragment (Fragment)
        let mut raw_icmp = vec![0u8; 28];
        raw_icmp[0] = 0x45;
        raw_icmp[2..4].copy_from_slice(&28u16.to_be_bytes());
        raw_icmp[9] = 1;
        raw_icmp[12..16].copy_from_slice(&alice.octets());
        raw_icmp[16..20].copy_from_slice(&same_ip.octets());
        let parsed_icmp = PacketRouteContext::parse_raw_packet(&raw_icmp, 1280).unwrap();
        assert_eq!(parsed_icmp.proto, 1);
        assert_eq!(parsed_icmp.dport, None);

        let mut raw_short_tcp = raw_icmp.clone();
        raw_short_tcp[9] = 6; // TCP with only 8 bytes L4 header (< 20B minimum) -> InvalidHeader!
        assert_eq!(
            PacketRouteContext::parse_raw_packet(&raw_short_tcp, 1280),
            Err(L3DropReason::InvalidHeader)
        );
        let mut raw_short_udp = vec![0u8; 24];
        raw_short_udp[0] = 0x45;
        raw_short_udp[2..4].copy_from_slice(&24u16.to_be_bytes());
        raw_short_udp[9] = 17;
        raw_short_udp[12..16].copy_from_slice(&alice.octets());
        raw_short_udp[16..20].copy_from_slice(&same_ip.octets());
        assert_eq!(
            PacketRouteContext::parse_raw_packet(&raw_short_udp, 1280),
            Err(L3DropReason::InvalidHeader)
        );

        // 5) Same exit_id ("br-local") checked by a ForwardL3 gate -> MUST be rejected (action_mismatch)!
        let mut wrong_action_gate = LivePolicyTxGate::<u32>::open(
            &make_cfg("br-local", ExpectedRouteAction::ForwardL3, ip_br),
            metrics.clone(),
        )
        .unwrap();
        let err_act = wrong_action_gate
            .enqueue(ctx_tcp(alice, local_dst, 443), 100, 17, now, t0)
            .unwrap_err();
        assert_eq!(err_act.reason, "action_mismatch");

        // 6) Rule mutation during wait: destination TCP:443 switches from de-1a to drop in v2 ->
        //    already-queued packet for TCP:443 MUST be cancelled, while explicit new allow in v3
        //    is required for a fresh packet (old packet NEVER receives new permission)!
        let mut wait_gate = LivePolicyTxGate::<u32>::open(
            &make_cfg("de-1a", ExpectedRouteAction::ForwardL3, ip_de_a),
            metrics.clone(),
        )
        .unwrap();
        assert!(
            wait_gate
                .enqueue(ctx_tcp(alice, same_ip, 443), 100, 100, now, t0)
                .is_ok()
        );
        let (_pkt, grant_v1, ctx_v1, enq_at, _) =
            wait_gate.dequeue_next_with_grant(now, t0).unwrap();

        // v2 changes TCP:443 to nl-1a (forbidden change for de-1a packet!)
        let pol_v2 = pol_v1.replace("version=1", "version=2").replace(
            "tcp:198.18.0.10/32:443 action=pin_ip:de-1a",
            "tcp:198.18.0.10/32:443 action=pin_ip:nl-1a",
        );
        fs::write(&pol_path, &pol_v2).unwrap();
        let deny = wait_gate
            .reauthorize_pending_release(&grant_v1, &ctx_v1, enq_at, || now, || t0)
            .unwrap_err();
        assert_eq!(deny.0, PendingReleaseDenied::PolicyRevokedOrChanged);
        assert_eq!(deny.1.reason, "exit_mismatch");

        // v3 changes exit public IP in SAME country DE + bumps grant_gen -> old grant_v1 STILL rejected,
        // while a new packet gets explicit new permission on a gate configured for the new IP!
        let ip_de_a_new = Ipv4Addr::new(198, 51, 100, 99);
        let pol_v3 = pol_v1
            .replace("version=1", "version=3")
            .replace(&ip_de_a.to_string(), &ip_de_a_new.to_string())
            .replace("grant_gen=1", "grant_gen=2");
        fs::write(&pol_path, &pol_v3).unwrap();
        assert!(
            wait_gate
                .reauthorize_pending_release(&grant_v1, &ctx_v1, enq_at, || now, || t0)
                .is_err()
        );
        let mut gate_de_a_new = LivePolicyTxGate::<u32>::open(
            &make_cfg("de-1a", ExpectedRouteAction::ForwardL3, ip_de_a_new),
            metrics,
        )
        .unwrap();
        assert!(
            gate_de_a_new
                .enqueue(ctx_tcp(alice, same_ip, 443), 100, 101, now, t0)
                .is_ok()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lab44_a2_durable_locked_hwm_init_loss_corrupt_hooks_and_barrier_concurrent_writers() {
        use std::sync::Barrier;
        let dir = std::env::temp_dir().join(format!("wt_l44_a2_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let state_dir = dir.join("state");
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        let ip2 = Ipv4Addr::new(203, 0, 113, 22);
        let now = now_epoch_sec();

        write_test_policy(&pol_path, 1, false, ip1);

        // 1) Unknown state origin (init_state=false on empty dir) -> MUST start fail-closed!
        let m_uninit = Metrics::new("client", "l3", false, None, 1);
        let h_uninit = HotPolicyHolder::open(
            pol_path.clone(),
            Some(state_dir.clone()),
            false,
            m_uninit.clone(),
        )
        .unwrap();
        assert_eq!(h_uninit.active_version(), 0);
        assert_eq!(h_uninit.last_state_error(), Some("uninitialized_state"));
        assert!(m_uninit.to_json().contains("\"l3PolicyStateOk\":false"));
        assert!(m_uninit.to_json().contains("\"l3PolicyStateErrors\":2"));

        // 2) Clean initialization (init_state=true) -> commits v1 durably!
        let m_init = Metrics::new("client", "l3", false, None, 1);
        let mut h = HotPolicyHolder::open(
            pol_path.clone(),
            Some(state_dir.clone()),
            true,
            m_init.clone(),
        )
        .unwrap();
        assert_eq!(h.active_version(), 1);
        assert_eq!(h.hwm_version(), 1);
        assert!(m_init.to_json().contains("\"l3PolicyStateOk\":true"));
        assert!(m_init.to_json().contains("\"l3PolicyHwmVersion\":1"));

        // 3) Normal restart with init_state=false and SAME bytes -> accepted!
        let h_same = HotPolicyHolder::open(
            pol_path.clone(),
            Some(state_dir.clone()),
            false,
            Metrics::new("client", "l3", false, None, 1),
        )
        .unwrap();
        assert_eq!(h_same.active_version(), 1);

        // 4) Two versions of EQUAL byte length (v1 vs v2 with same length) -> accepted cleanly!
        let len_v1 = fs::read(&pol_path).unwrap().len();
        write_test_policy(&pol_path, 2, false, ip1);
        assert_eq!(fs::read(&pol_path).unwrap().len(), len_v1);
        assert!(h.reload_if_changed(now).unwrap());
        assert_eq!(h.active_version(), 2);
        assert_eq!(h.hwm_version(), 2);

        // 5) Same version (v2) with DIFFERENT bytes -> rejected on restart!
        write_test_policy(&pol_path, 2, false, ip2);
        let h_diff_bytes = HotPolicyHolder::open(
            pol_path.clone(),
            Some(state_dir.clone()),
            false,
            Metrics::new("client", "l3", false, None, 1),
        )
        .unwrap();
        assert_eq!(h_diff_bytes.active_version(), 0);

        // 6) Failure BEFORE rename -> .hwm untouched (v2), snapshot v3 NOT activated, error visible!
        write_test_policy(&pol_path, 3, false, ip1);
        h.persist_hook = Some(Arc::new(|stage| {
            if stage == PersistHookStage::BeforeRename {
                Err(io::Error::other("injected_crash_before_rename"))
            } else {
                Ok(())
            }
        }));
        assert!(!h.reload_if_changed(now).unwrap());
        assert_eq!(h.active_version(), 2);
        assert_eq!(h.hwm_version(), 2);
        assert_eq!(h.last_state_error(), Some("hwm_persist_failed"));
        assert!(m_init.to_json().contains("\"l3PolicyStateOk\":false"));

        // 7) Failure AFTER rename (before dir fsync completes) -> .hwm on disk has v3,
        //    failed holder does NOT activate v3, while restarted holder sees confirmed v3!
        h.persist_hook = Some(Arc::new(|stage| {
            if stage == PersistHookStage::AfterRename {
                Err(io::Error::other("injected_crash_after_rename"))
            } else {
                Ok(())
            }
        }));
        assert!(!h.reload_if_changed(now).unwrap());
        assert_eq!(h.active_version(), 2);
        let h_post_crash = HotPolicyHolder::open(
            pol_path.clone(),
            Some(state_dir.clone()),
            false,
            Metrics::new("client", "l3", false, None, 1),
        )
        .unwrap();
        assert_eq!(h_post_crash.active_version(), 3);
        assert_eq!(h_post_crash.hwm_version(), 3);

        // 8) Corrupt .hwm file -> fail closed (NEVER falls back to version 0)!
        let corrupt_dir = dir.join("corrupt_state");
        fs::create_dir_all(&corrupt_dir).unwrap();
        fs::write(corrupt_dir.join("policy.hwm.init"), "v1:committed\n").unwrap();
        fs::write(corrupt_dir.join("policy.hwm"), "CORRUPT_GARBAGE\n").unwrap();
        let m_cor = Metrics::new("client", "l3", false, None, 1);
        let h_cor = HotPolicyHolder::open(pol_path.clone(), Some(corrupt_dir), true, m_cor.clone())
            .unwrap();
        assert_eq!(h_cor.active_version(), 0);
        assert_eq!(h_cor.last_state_error(), Some("corrupt_hwm_format"));
        assert!(m_cor.to_json().contains("\"l3PolicyStateOk\":false"));

        // 9) Missing previously committed .hwm file -> detected as loss -> fail closed even with init_state=true!
        let loss_dir = dir.join("loss_state");
        fs::create_dir_all(&loss_dir).unwrap();
        fs::write(loss_dir.join("policy.hwm.init"), "v1:committed\n").unwrap();
        let h_loss = HotPolicyHolder::open(
            pol_path.clone(),
            Some(loss_dir),
            true,
            Metrics::new("client", "l3", false, None, 1),
        )
        .unwrap();
        assert_eq!(h_loss.active_version(), 0);
        assert_eq!(h_loss.last_state_error(), Some("missing_hwm_state"));

        // 10) Unwritable state path (regular file blocking directory creation) -> fails closed!
        let blocked_path = dir.join("not_a_dir");
        fs::write(&blocked_path, b"blocker").unwrap();
        let m_blk = Metrics::new("client", "l3", false, None, 1);
        let h_blk = HotPolicyHolder::open(
            pol_path.clone(),
            Some(blocked_path.join("sub")),
            true,
            m_blk.clone(),
        )
        .unwrap();
        assert_eq!(h_blk.active_version(), 0);
        assert!(m_blk.to_json().contains("\"l3PolicyStateOk\":false"));

        // 11) Barrier-synchronized concurrent writers v7 and v8 in BOTH orders:
        //     order 0: v7 enters lock first, v8 waits and commits second -> final HWM = 8, rollback to v7 rejected!
        //     order 1: v8 enters lock first, v7 waits and sees v8 under lock -> v7 rejected, final HWM = 8!
        for order in [0u8, 1u8] {
            let pol_init = dir.join(format!("pol_init_{order}.txt"));
            let pol_v7 = dir.join(format!("pol_v7_{order}.txt"));
            let pol_v8 = dir.join(format!("pol_v8_{order}.txt"));
            write_test_policy(&pol_init, 6, false, ip1);
            write_test_policy(&pol_v7, 7, false, ip1);
            write_test_policy(&pol_v8, 8, false, ip2);

            let conc_run = dir.join(format!("conc_run_{order}"));
            let seed = HotPolicyHolder::open(
                pol_init.clone(),
                Some(conc_run.clone()),
                true,
                Metrics::new("client", "l3", false, None, 1),
            )
            .unwrap();
            assert_eq!(seed.hwm_version(), 6);

            let mut h_first = HotPolicyHolder::open(
                pol_init.clone(),
                Some(conc_run.clone()),
                false,
                Metrics::new("client", "l3", false, None, 1),
            )
            .unwrap();
            let mut h_second = HotPolicyHolder::open(
                pol_init.clone(),
                Some(conc_run.clone()),
                false,
                Metrics::new("client", "l3", false, None, 1),
            )
            .unwrap();
            let (p_first, p_second) = if order == 0 {
                (pol_v7.clone(), pol_v8.clone())
            } else {
                (pol_v8.clone(), pol_v7.clone())
            };
            h_first.path = p_first;
            h_second.path = p_second;

            let entered_lock = Arc::new(Barrier::new(2));
            let b_hook = entered_lock.clone();
            h_first.persist_hook = Some(Arc::new(move |stage| {
                if stage == PersistHookStage::AfterLockRead {
                    b_hook.wait();
                }
                Ok(())
            }));

            let t1 = std::thread::spawn(move || {
                let changed = h_first.reload_if_changed(now).unwrap();
                (changed, h_first.active_version(), h_first.hwm_version())
            });
            // Wait until thread 1 holds LOCK_EX inside reload_if_changed, then launch thread 2!
            entered_lock.wait();
            let t2 = std::thread::spawn(move || {
                let changed = h_second.reload_if_changed(now).unwrap();
                (changed, h_second.active_version(), h_second.hwm_version())
            });
            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();

            if order == 0 {
                assert_eq!(r1, (true, 7, 7));
                assert_eq!(r2, (true, 8, 8));
            } else {
                assert_eq!(r1, (true, 8, 8));
                assert_eq!(r2, (false, 6, 8));
            }

            // Final disk HWM MUST be 8, and rollback attempt to v7 MUST fail closed!
            let check_v7 = HotPolicyHolder::open(
                pol_v7.clone(),
                Some(conc_run.clone()),
                false,
                Metrics::new("client", "l3", false, None, 1),
            )
            .unwrap();
            assert_eq!(check_v7.hwm_version(), 8);
            assert_eq!(check_v7.active_version(), 0);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lab45_action() {
        let dir = std::env::temp_dir().join(format!("wt_l45_act_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let now = now_epoch_sec();
        let exp = now + 3600;
        let ip_br = Ipv4Addr::new(192, 0, 2, 10);
        let pol = format!(
            "meta version=1 min_grant_gen=1 issued_at={now} expires_at={exp}\n\
             exit id=same-exit bridge=br-1 node=br-1 country=US ip={ip_br} if=eth0 status=healthy geo=verified local=true\n\
             scope level=global id=* allow_countries=US allow_local_bridge=true\n\
             key id=alice-k user=alice client_ip=10.240.0.2 revoked=false grant_gen=1\n\
             rule key=alice-k match=default action=pin_local:same-exit\n"
        );
        fs::write(&pol_path, pol).unwrap();
        let cfg = LivePolicyConfig {
            policy_path: pol_path,
            state_dir: None,
            init_state: true,
            exit_id: "same-exit".into(),
            expected_action: ExpectedRouteAction::ForwardL3,
            expected_public_ip: Some(ip_br),
            expected_public_ip6: None,
            queue_limits: PolicyQueueLimits::default(),
            audit: None,
        };
        let mut gate =
            LivePolicyTxGate::<u32>::open(&cfg, Metrics::new("client", "l3", false, None, 1))
                .unwrap();
        let res = gate.enqueue(
            ctx_tcp(
                Ipv4Addr::new(10, 240, 0, 2),
                Ipv4Addr::new(198, 18, 1, 55),
                443,
            ),
            100,
            1,
            now,
            Instant::now(),
        );
        let _ = fs::remove_dir_all(&dir);
        assert!(
            res.is_err() && res.unwrap_err().reason == "action_mismatch",
            "LAB45_ASSERT_ACTION: ForwardL3 gate must reject LocalBridge even on identical exit_id"
        );
    }

    #[test]
    fn lab45_destination() {
        let dir = std::env::temp_dir().join(format!("wt_l45_dst_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let now = now_epoch_sec();
        let exp = now + 3600;
        let ip_de = Ipv4Addr::new(198, 51, 100, 1);
        let pol = format!(
            "meta version=1 min_grant_gen=1 issued_at={now} expires_at={exp}\n\
             exit id=de-1a bridge=br-1 node=de-1 country=DE ip={ip_de} if=wl3c0 status=healthy geo=verified\n\
             scope level=global id=* allow_countries=DE\n\
             key id=alice-k user=alice client_ip=10.240.0.2 revoked=false grant_gen=1\n\
             rule key=alice-k match=tcp:198.18.0.10/32:8443 action=drop\n\
             rule key=alice-k match=default action=pin_ip:de-1a\n"
        );
        fs::write(&pol_path, pol).unwrap();
        let cfg = LivePolicyConfig {
            policy_path: pol_path,
            state_dir: None,
            init_state: true,
            exit_id: "de-1a".into(),
            expected_action: ExpectedRouteAction::ForwardL3,
            expected_public_ip: Some(ip_de),
            expected_public_ip6: None,
            queue_limits: PolicyQueueLimits::default(),
            audit: None,
        };
        let mut gate =
            LivePolicyTxGate::<u32>::open(&cfg, Metrics::new("client", "l3", false, None, 1))
                .unwrap();
        let alice = Ipv4Addr::new(10, 240, 0, 2);
        let dst = Ipv4Addr::new(198, 18, 0, 10);
        assert!(
            gate.enqueue(ctx_tcp(alice, dst, 443), 100, 1, now, Instant::now())
                .is_ok()
        );
        let dropped = gate.enqueue(ctx_tcp(alice, dst, 8443), 100, 2, now, Instant::now());
        let _ = fs::remove_dir_all(&dir);
        assert!(
            dropped.is_err(),
            "LAB45_ASSERT_DESTINATION: real dst_ip/dport rule tcp:198.18.0.10/32:8443 must deny"
        );
    }

    #[test]
    fn lab45_exit_reason() {
        let dir = std::env::temp_dir().join(format!("wt_l45_exit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let now = now_epoch_sec();
        let exp = now + 3600;
        // Same public_ip, node_id, bridge_id, country, tunnel_if — ONLY exit_id differs (de-1a vs de-1b)!
        // That guarantees disabling `resolved_exit != exit_id` would actually ADMIT the packet!
        let ip_shared = Ipv4Addr::new(198, 51, 100, 1);
        let pol = format!(
            "meta version=1 min_grant_gen=1 issued_at={now} expires_at={exp}\n\
             exit id=de-1a bridge=br-1 node=de-1 country=DE ip={ip_shared} if=wl3c0 status=healthy geo=verified\n\
             exit id=de-1b bridge=br-1 node=de-1 country=DE ip={ip_shared} if=wl3c0 status=healthy geo=verified\n\
             scope level=global id=* allow_countries=DE\n\
             key id=alice-k user=alice client_ip=10.240.0.2 revoked=false grant_gen=1\n\
             rule key=alice-k match=default action=pin_ip:de-1b\n"
        );
        fs::write(&pol_path, pol).unwrap();
        let cfg = LivePolicyConfig {
            policy_path: pol_path,
            state_dir: None,
            init_state: true,
            exit_id: "de-1a".into(),
            expected_action: ExpectedRouteAction::ForwardL3,
            expected_public_ip: Some(ip_shared),
            expected_public_ip6: None,
            queue_limits: PolicyQueueLimits::default(),
            audit: None,
        };
        let mut gate =
            LivePolicyTxGate::<u32>::open(&cfg, Metrics::new("client", "l3", false, None, 1))
                .unwrap();
        let res = gate.enqueue(
            ctx_tcp(
                Ipv4Addr::new(10, 240, 0, 2),
                Ipv4Addr::new(198, 18, 0, 10),
                443,
            ),
            100,
            1,
            now,
            Instant::now(),
        );
        let _ = fs::remove_dir_all(&dir);
        assert!(
            res.is_err() && res.unwrap_err().reason == "exit_mismatch",
            "LAB45_ASSERT_EXIT_REASON: mismatched exit_id must be denied with exit_mismatch"
        );
    }

    #[test]
    fn lab45_pending() {
        let dir = std::env::temp_dir().join(format!("wt_l45_pend_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let now = now_epoch_sec();
        let exp = now + 3600;
        let ip_de = Ipv4Addr::new(198, 51, 100, 1);
        let pol1 = format!(
            "meta version=1 min_grant_gen=1 issued_at={now} expires_at={exp}\n\
             exit id=de-1a bridge=br-1 node=de-1 country=DE ip={ip_de} if=wl3c0 status=healthy geo=verified\n\
             scope level=global id=* allow_countries=DE\n\
             key id=alice-k user=alice client_ip=10.240.0.2 revoked=false grant_gen=1\n\
             rule key=alice-k match=default action=pin_ip:de-1a\n"
        );
        fs::write(&pol_path, &pol1).unwrap();
        let cfg = LivePolicyConfig {
            policy_path: pol_path.clone(),
            state_dir: None,
            init_state: true,
            exit_id: "de-1a".into(),
            expected_action: ExpectedRouteAction::ForwardL3,
            expected_public_ip: Some(ip_de),
            expected_public_ip6: None,
            queue_limits: PolicyQueueLimits::default(),
            audit: None,
        };
        let mut gate =
            LivePolicyTxGate::<u32>::open(&cfg, Metrics::new("client", "l3", false, None, 1))
                .unwrap();
        let t0 = Instant::now();
        let ctx = ctx_tcp(
            Ipv4Addr::new(10, 240, 0, 2),
            Ipv4Addr::new(198, 18, 0, 10),
            443,
        );
        assert!(gate.enqueue(ctx, 100, 1, now, t0).is_ok());
        let (_p, grant, qctx, enq_at, _) = gate.dequeue_next_with_grant(now, t0).unwrap();

        let pol2 = pol1
            .replace("version=1", "version=2")
            .replace("revoked=false", "revoked=true");
        fs::write(&pol_path, pol2).unwrap();
        let res = gate.reauthorize_pending_release(&grant, &qctx, enq_at, || now, || t0);
        let _ = fs::remove_dir_all(&dir);
        assert!(
            res.is_err(),
            "LAB45_ASSERT_PENDING: pending packet must be denied on pre-release re-authorization after revocation"
        );
    }

    #[test]
    fn lab45_persist() {
        let dir = std::env::temp_dir().join(format!("wt_l45_pers_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let state_dir = dir.join("state");
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        let now = now_epoch_sec();
        write_test_policy(&pol_path, 1, false, ip1);
        let mut h = HotPolicyHolder::open(
            pol_path.clone(),
            Some(state_dir),
            true,
            Metrics::new("client", "l3", false, None, 1),
        )
        .unwrap();
        assert_eq!(h.active_version(), 1);
        write_test_policy(&pol_path, 2, false, ip1);
        h.persist_hook = Some(Arc::new(|stage| {
            if stage == PersistHookStage::BeforeRename {
                Err(io::Error::other("injected_persist_failure"))
            } else {
                Ok(())
            }
        }));
        let changed = h.reload_if_changed(now).unwrap();
        let active = h.active_version();
        let _ = fs::remove_dir_all(&dir);
        assert!(
            !changed && active == 1,
            "LAB45_ASSERT_PERSIST: failed HWM persist must never activate unpersisted snapshot"
        );
    }

    #[test]
    fn lab45_two_writers() {
        use std::sync::Barrier;
        let dir = std::env::temp_dir().join(format!("wt_l45_2w_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        let ip2 = Ipv4Addr::new(203, 0, 113, 22);
        let now = now_epoch_sec();

        for order in [0u8, 1u8] {
            let pol_init = dir.join(format!("init_{order}.txt"));
            let pol_v7 = dir.join(format!("v7_{order}.txt"));
            let pol_v8 = dir.join(format!("v8_{order}.txt"));
            write_test_policy(&pol_init, 6, false, ip1);
            write_test_policy(&pol_v7, 7, false, ip1);
            write_test_policy(&pol_v8, 8, false, ip2);

            let state_dir = dir.join(format!("state_{order}"));
            let _seed = HotPolicyHolder::open(
                pol_init.clone(),
                Some(state_dir.clone()),
                true,
                Metrics::new("client", "l3", false, None, 1),
            )
            .unwrap();

            let mut h_first = HotPolicyHolder::open(
                pol_init.clone(),
                Some(state_dir.clone()),
                false,
                Metrics::new("client", "l3", false, None, 1),
            )
            .unwrap();
            let mut h_second = HotPolicyHolder::open(
                pol_init.clone(),
                Some(state_dir.clone()),
                false,
                Metrics::new("client", "l3", false, None, 1),
            )
            .unwrap();
            if order == 0 {
                h_first.path = pol_v7.clone();
                h_second.path = pol_v8.clone();
            } else {
                h_first.path = pol_v8.clone();
                h_second.path = pol_v7.clone();
            }
            let bar = Arc::new(Barrier::new(2));
            let b_hook = bar.clone();
            h_first.persist_hook = Some(Arc::new(move |stage| {
                if stage == PersistHookStage::AfterLockRead {
                    b_hook.wait();
                }
                Ok(())
            }));
            let t1 = std::thread::spawn(move || {
                let c = h_first.reload_if_changed(now).unwrap();
                (c, h_first.active_version(), h_first.hwm_version())
            });
            bar.wait();
            let t2 = std::thread::spawn(move || {
                let c = h_second.reload_if_changed(now).unwrap();
                let snap_superseded = h_second.snapshot_checked().err();
                (
                    c,
                    h_second.active_version(),
                    h_second.hwm_version(),
                    snap_superseded,
                )
            });
            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            if order == 0 {
                assert_eq!(
                    r1,
                    (true, 7, 7),
                    "LAB45_ASSERT_TWO_WRITERS: order 0 first writer"
                );
                assert_eq!(
                    r2,
                    (true, 8, 8, None),
                    "LAB45_ASSERT_TWO_WRITERS: order 0 second writer"
                );
            } else {
                assert_eq!(
                    r1,
                    (true, 8, 8),
                    "LAB45_ASSERT_TWO_WRITERS: order 1 v8 writer"
                );
                assert_eq!(
                    r2,
                    (false, 6, 8, Some("policy_superseded_by_hwm")),
                    "LAB45_ASSERT_TWO_WRITERS: order 1 v7 writer must re-read v8 under lock and supersede active v6"
                );
            }
            // Active reader still on v6 MUST NOT release once v8 is confirmed on disk!
            let mut reader = LivePolicyTxGate::<u32>::open(
                &LivePolicyConfig {
                    policy_path: pol_init.clone(),
                    state_dir: Some(state_dir.clone()),
                    init_state: false,
                    exit_id: "nl-1a".into(),
                    expected_action: ExpectedRouteAction::ForwardL3,
                    expected_public_ip: Some(ip1),
                    expected_public_ip6: None,
                    queue_limits: PolicyQueueLimits::default(),
                    audit: None,
                },
                Metrics::new("client", "l3", false, None, 1),
            )
            .unwrap();
            let enq = reader.enqueue(
                ctx_udp(
                    Ipv4Addr::new(10, 240, 0, 2),
                    Ipv4Addr::new(198, 51, 100, 10),
                    443,
                ),
                100,
                1,
                now,
                Instant::now(),
            );
            assert!(
                enq.is_err(),
                "LAB45_ASSERT_TWO_WRITERS: old v6 reader must not release after v8 confirmed"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lab45_hwm_recovery_matrix() {
        let dir = std::env::temp_dir().join(format!("wt_l45_rec_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let state_dir = dir.join("state");
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        let now = now_epoch_sec();
        write_test_policy(&pol_path, 1, false, ip1);

        // 1) Clean first start -> committed v1
        let h1 = HotPolicyHolder::open(
            pol_path.clone(),
            Some(state_dir.clone()),
            true,
            Metrics::new("client", "l3", false, None, 1),
        )
        .unwrap();
        assert_eq!(h1.active_version(), 1);
        assert_eq!(
            fs::read_to_string(state_dir.join("policy.hwm.init"))
                .unwrap()
                .trim(),
            "v1:committed"
        );

        // 2) Simulate crash between policy.hwm write and init_marker commit: revert marker to v1:pending
        //    while valid policy.hwm exists -> restart MUST load v1 AND repair marker to v1:committed!
        fs::write(state_dir.join("policy.hwm.init"), "v1:pending\n").unwrap();
        let h2 = HotPolicyHolder::open(
            pol_path.clone(),
            Some(state_dir.clone()),
            false,
            Metrics::new("client", "l3", false, None, 1),
        )
        .unwrap();
        assert_eq!(h2.active_version(), 1);
        assert_eq!(h2.hwm_version(), 1);
        assert_eq!(
            fs::read_to_string(state_dir.join("policy.hwm.init"))
                .unwrap()
                .trim(),
            "v1:committed",
            "restart must repair pending marker to committed when valid HWM exists"
        );

        // 3) Now delete policy.hwm AFTER marker repair -> loss MUST be detected -> fail closed even with init_state=true!
        fs::remove_file(state_dir.join("policy.hwm")).unwrap();
        let h3 = HotPolicyHolder::open(
            pol_path.clone(),
            Some(state_dir.clone()),
            true,
            Metrics::new("client", "l3", false, None, 1),
        )
        .unwrap();
        assert_eq!(h3.active_version(), 0);
        assert_eq!(h3.last_state_error(), Some("missing_hwm_state"));

        // 4) Sibling advances HWM from v6 to v8 -> active v6 LiveEgressVerifier IMMEDIATELY refuses release!
        let sib_dir = dir.join("sib_state");
        let pol_v6 = dir.join("pol_v6.txt");
        let pol_v8 = dir.join("pol_v8.txt");
        write_test_policy(&pol_v6, 6, false, ip1);
        write_test_policy(&pol_v8, 8, false, ip1);
        let cfg_v6 = LivePolicyConfig {
            policy_path: pol_v6.clone(),
            state_dir: Some(sib_dir.clone()),
            init_state: true,
            exit_id: "nl-1a".into(),
            expected_action: ExpectedRouteAction::ForwardL3,
            expected_public_ip: Some(ip1),
            expected_public_ip6: None,
            queue_limits: PolicyQueueLimits::default(),
            audit: None,
        };
        let mut ver_v6 =
            LiveEgressVerifier::open(&cfg_v6, Metrics::new("server", "l3", false, None, 1))
                .unwrap();
        let pkt_ctx = ctx_udp(
            Ipv4Addr::new(10, 240, 0, 2),
            Ipv4Addr::new(198, 51, 100, 10),
            443,
        );
        assert!(ver_v6.verify_inbound_release(&pkt_ctx, now).allowed);

        // Sibling process commits v8 into shared sib_dir!
        let _sib_v8 = HotPolicyHolder::open(
            pol_v8.clone(),
            Some(sib_dir.clone()),
            false,
            Metrics::new("server", "l3", false, None, 1),
        )
        .unwrap();
        assert_eq!(_sib_v8.hwm_version(), 8);

        // Active v6 verifier checks same packet -> immediately sees HWM=8 > active=6 -> DENIED (policy_superseded_by_hwm)!
        let out = ver_v6.verify_inbound_release(&pkt_ctx, now);
        assert!(!out.allowed);
        assert_eq!(out.reason, "policy_superseded_by_hwm");
        assert_eq!(out.policy_version, 6);
        assert_eq!(ver_v6.confirmed_hwm_version(), 8);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lab45_ambiguous_client_ip_dest_country_and_user_switch() {
        let dir = std::env::temp_dir().join(format!("wt_l45_a6_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let now = now_epoch_sec();
        let exp = now + 3600;
        let ip_de = Ipv4Addr::new(198, 51, 100, 1);

        // 1) Duplicate active client_ip across two keys -> rejected at publish AND in resolve_packet_and_exit!
        let dup_pol = format!(
            "meta version=1 min_grant_gen=1 issued_at={now} expires_at={exp}\n\
             exit id=de-1a bridge=br-1 node=de-1 country=DE ip={ip_de} if=wl3c0 status=healthy geo=verified\n\
             scope level=global id=* allow_countries=DE\n\
             key id=alice-k user=alice client_ip=10.240.0.2 revoked=false grant_gen=1\n\
             key id=mallory-k user=mallory client_ip=10.240.0.2 revoked=false grant_gen=1\n\
             rule key=alice-k match=default action=pin_ip:de-1a\n\
             rule key=mallory-k match=default action=pin_ip:de-1a\n"
        );
        let snap_dup = RoutingPolicySnapshot::parse_str(&dup_pol).unwrap();
        assert!(snap_dup.validate_for_publish().is_err());
        let ctx = ctx_tcp(
            Ipv4Addr::new(10, 240, 0, 2),
            Ipv4Addr::new(198, 18, 0, 10),
            443,
        );
        assert_eq!(
            resolve_packet_and_exit(
                &snap_dup,
                &ctx,
                "de-1a",
                ExpectedRouteAction::ForwardL3,
                Some(ip_de),
                None,
                now
            ),
            Err("ambiguous_client_ip")
        );

        // 2) Destination country vs exit country: rule requires country:US without geo_cidrs -> rejected!
        let missing_geo_pol = format!(
            "meta version=1 min_grant_gen=1 issued_at={now} expires_at={exp}\n\
             exit id=de-1a bridge=br-1 node=de-1 country=DE ip={ip_de} if=wl3c0 status=healthy geo=verified\n\
             scope level=global id=* allow_countries=DE\n\
             key id=alice-k user=alice client_ip=10.240.0.2 revoked=false grant_gen=1\n\
             rule key=alice-k match=country:US action=pin_ip:de-1a\n"
        );
        let pol_path = dir.join("missing_geo.txt");
        fs::write(&pol_path, &missing_geo_pol).unwrap();
        let mut g_miss = LivePolicyTxGate::<u32>::open(
            &LivePolicyConfig {
                policy_path: pol_path,
                state_dir: Some(dir.join("s_miss")),
                init_state: true,
                exit_id: "de-1a".into(),
                expected_action: ExpectedRouteAction::ForwardL3,
                expected_public_ip: Some(ip_de),
                expected_public_ip6: None,
                queue_limits: PolicyQueueLimits::default(),
                audit: None,
            },
            Metrics::new("client", "l3", false, None, 1),
        )
        .unwrap();
        assert!(g_miss.enqueue(ctx, 100, 1, now, Instant::now()).is_err());

        // 3) User switch on same client_ip while packet is waiting -> denied (flow_revoked)!
        let sw_path = dir.join("switch.txt");
        let pol_alice = format!(
            "meta version=1 min_grant_gen=1 issued_at={now} expires_at={exp}\n\
             exit id=de-1a bridge=br-1 node=de-1 country=DE ip={ip_de} if=wl3c0 status=healthy geo=verified\n\
             scope level=global id=* allow_countries=DE\n\
             key id=alice-k user=alice client_ip=10.240.0.2 revoked=false grant_gen=1\n\
             rule key=alice-k match=default action=pin_ip:de-1a\n"
        );
        fs::write(&sw_path, &pol_alice).unwrap();
        let mut g_sw = LivePolicyTxGate::<u32>::open(
            &LivePolicyConfig {
                policy_path: sw_path.clone(),
                state_dir: Some(dir.join("s_sw")),
                init_state: true,
                exit_id: "de-1a".into(),
                expected_action: ExpectedRouteAction::ForwardL3,
                expected_public_ip: Some(ip_de),
                expected_public_ip6: None,
                queue_limits: PolicyQueueLimits::default(),
                audit: None,
            },
            Metrics::new("client", "l3", false, None, 1),
        )
        .unwrap();
        let t0 = Instant::now();
        assert!(g_sw.enqueue(ctx, 100, 1, now, t0).is_ok());
        let (_p, grant_alice, qctx, enq_at, _) = g_sw.dequeue_next_with_grant(now, t0).unwrap();

        // v2 reassigns 10.240.0.2 to bob!
        let pol_bob = format!(
            "meta version=2 min_grant_gen=1 issued_at={now} expires_at={exp}\n\
             exit id=de-1a bridge=br-1 node=de-1 country=DE ip={ip_de} if=wl3c0 status=healthy geo=verified\n\
             scope level=global id=* allow_countries=DE\n\
             key id=bob-k user=bob client_ip=10.240.0.2 revoked=false grant_gen=1\n\
             rule key=bob-k match=default action=pin_ip:de-1a\n"
        );
        fs::write(&sw_path, pol_bob).unwrap();
        let err = g_sw
            .reauthorize_pending_release(&grant_alice, &qctx, enq_at, || now, || t0)
            .unwrap_err();
        assert_eq!(err.1.reason, "flow_revoked");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lab46_expiry_boundary_minus1_zero_plus1_and_queued_hwm_supersession() {
        let dir = std::env::temp_dir().join(format!(
            "wytunnel-lab46-boundary-{}-{}",
            std::process::id(),
            monotonic_now_ns()
        ));
        fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let state_dir = dir.join("state");
        let ip_de = Ipv4Addr::new(192, 0, 2, 30);
        let now = now_epoch_sec();
        let exp = now + 3600;
        let pol = format!(
            "meta version=1 min_grant_gen=1 issued_at={now} expires_at={exp}\n\
             exit id=exit-A bridge=br-1 node=n-1 country=NL ip={ip_de} if=wl46 status=healthy geo=verified\n\
             scope level=global id=* allow_countries=NL\n\
             key id=k-a user=u-a client_ip=10.246.0.1 revoked=false grant_gen=1\n\
             rule key=k-a match=default action=pin_ip:exit-A\n"
        );
        fs::write(&pol_path, &pol).unwrap();
        let cfg = LivePolicyConfig {
            policy_path: pol_path.clone(),
            state_dir: Some(state_dir.clone()),
            init_state: true,
            exit_id: "exit-A".into(),
            expected_action: ExpectedRouteAction::ForwardL3,
            expected_public_ip: Some(ip_de),
            expected_public_ip6: None,
            queue_limits: PolicyQueueLimits::default(),
            audit: None,
        };
        let mut gate =
            LivePolicyTxGate::<u32>::open(&cfg, Metrics::new("client", "l3", false, None, 1))
                .unwrap();
        let mut ver =
            LiveEgressVerifier::open(&cfg, Metrics::new("server", "l3", false, None, 1)).unwrap();
        let ctx = ctx_tcp(
            Ipv4Addr::new(10, 246, 0, 1),
            Ipv4Addr::new(198, 51, 100, 10),
            443,
        );
        let t0 = Instant::now();

        // Exact expiry boundary -1 / 0 / +1 on BOTH TX gate and egress verifier.
        assert!(gate.enqueue(ctx, 128, 1, exp - 1, t0).is_ok());
        let (_p, grant, qctx, enq_at, _) = gate.dequeue_next_with_grant(exp - 1, t0).unwrap();
        assert!(
            gate.reauthorize_pending_release(&grant, &qctx, enq_at, || exp - 1, || t0)
                .is_ok()
        );
        assert_eq!(
            gate.reauthorize_pending_release(&grant, &qctx, enq_at, || exp, || t0)
                .unwrap_err()
                .1
                .reason,
            "policy_expired"
        );
        assert_eq!(
            gate.reauthorize_pending_release(&grant, &qctx, enq_at, || exp + 1, || t0)
                .unwrap_err()
                .1
                .reason,
            "policy_expired"
        );
        assert!(ver.verify_inbound_release(&ctx, exp - 1).allowed);
        assert!(ver.recheck_fresh_before_write(&ctx, exp - 1).is_ok());
        assert_eq!(
            ver.verify_inbound_release(&ctx, exp).reason,
            "policy_expired"
        );
        assert_eq!(
            ver.recheck_fresh_before_write(&ctx, exp),
            Err("policy_expired")
        );
        assert_eq!(
            ver.verify_inbound_release(&ctx, exp + 1).reason,
            "policy_expired"
        );

        // Enqueue valid packet at exp-1, then advance shared HWM floor to v2 via sibling verifier
        // while keeping gate's policy file unreadable/stale -> queued release MUST fail closed
        // with policy_superseded_by_hwm!
        assert!(gate.enqueue(ctx, 128, 2, exp - 1, t0).is_ok());
        let pol_v2_path = dir.join("policy_v2.txt");
        fs::write(&pol_v2_path, pol.replace("version=1", "version=2")).unwrap();
        let mut sibling_cfg = cfg.clone();
        sibling_cfg.policy_path = pol_v2_path;
        sibling_cfg.init_state = false;
        let _sibling =
            LiveEgressVerifier::open(&sibling_cfg, Metrics::new("server", "l3", false, None, 1))
                .unwrap();
        // Now gate reloads unchanged v1 file, syncs HWM=2, and MUST cancel queued item!
        let mut drops = Vec::new();
        assert!(
            gate.dequeue_next_with_grant_and_drops(exp - 1, t0, &mut drops)
                .is_none()
        );
        assert_eq!(drops.len(), 1);
        assert_eq!(drops[0].1.reason, "policy_superseded_by_hwm");
        assert_eq!(
            gate.reauthorize_pending_release(&grant, &qctx, enq_at, || exp - 1, || t0)
                .unwrap_err()
                .1
                .reason,
            "policy_superseded_by_hwm"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lab46_ipv6_exact_128_v4_strict_dual_required_and_exit_ip6_binding() {
        let dir = std::env::temp_dir().join(format!(
            "wytunnel-lab46-ipv6-gate-{}-{}",
            std::process::id(),
            monotonic_now_ns()
        ));
        fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy_v6.txt");
        let now = now_epoch_sec();
        let exp = now + 3600;
        let ip4_exit = Ipv4Addr::new(192, 0, 2, 30);
        let ip6_exit: Ipv6Addr = "2001:db8:100::30".parse().unwrap();
        let ip6_exit_sibling: Ipv6Addr = "2001:db8:100::31".parse().unwrap();
        let alice_ip6: Ipv6Addr = "2001:db8:10::1".parse().unwrap();
        let alice_sib_ip6: Ipv6Addr = "2001:db8:10::2".parse().unwrap();
        let bob_ip6: Ipv6Addr = "2001:db8:10::9".parse().unwrap();
        let dst_ip6: Ipv6Addr = "2001:db8:200::10".parse().unwrap();

        let pol = format!(
            "meta version=1 min_grant_gen=1 issued_at={now} expires_at={exp}\n\
             exit id=exit-A bridge=br-1 node=n-1 country=NL ip={ip4_exit} ip6={ip6_exit} if=wl46 status=healthy geo=verified\n\
             exit id=exit-v4only bridge=br-1 node=n-1 country=NL ip=192.0.2.31 if=wl46b status=healthy geo=verified\n\
             scope level=global id=* allow_countries=NL\n\
             scope level=key id=alice-k allow_ipv6=true\n\
             scope level=key id=bob-k deny_ipv6=true\n\
             key id=alice-k user=alice client_ip=10.246.0.1 client_ip6={alice_ip6} revoked=false grant_gen=1\n\
             key id=bob-k user=bob client_ip=10.246.0.2 client_ip6={bob_ip6} revoked=false grant_gen=1\n\
             rule key=alice-k match=udp6:2001:db8:200::10/128:443 action=pin_ip:exit-A\n\
             rule key=alice-k match=dns6:2001:db8:200::53/128 action=pin_ip:exit-A\n\
             rule key=bob-k match=default action=pin_ip:exit-A\n"
        );
        fs::write(&pol_path, &pol).unwrap();

        let cfg_ok = LivePolicyConfig {
            policy_path: pol_path.clone(),
            state_dir: Some(dir.join("s_ok")),
            init_state: true,
            exit_id: "exit-A".into(),
            expected_action: ExpectedRouteAction::ForwardL3,
            expected_public_ip: Some(ip4_exit),
            expected_public_ip6: Some(ip6_exit),
            queue_limits: PolicyQueueLimits::default(),
            audit: None,
        };
        let mut gate =
            LivePolicyTxGate::<u32>::open(&cfg_ok, Metrics::new("client", "l3", false, None, 1))
                .unwrap();
        let mut ver =
            LiveEgressVerifier::open(&cfg_ok, Metrics::new("server", "l3", false, None, 1))
                .unwrap();

        let ctx_v6 =
            |c6: Ipv6Addr, d6: Ipv6Addr, proto: u8, dport: Option<u16>| PacketRouteContext {
                client_ip: Ipv4Addr::UNSPECIFIED,
                dst_ip: Ipv4Addr::UNSPECIFIED,
                client_ip6: Some(c6),
                dst_ip6: Some(d6),
                proto,
                sport: dport.map(|_| 40000),
                dport,
                is_ipv6: true,
            };
        let t0 = Instant::now();

        // 1) Exact /128 client + dst + port + exact /128 exit IPv6 -> ALLOWED on both bridge & exit!
        let ok_ctx = ctx_v6(alice_ip6, dst_ip6, 17, Some(443));
        assert!(gate.enqueue(ok_ctx, 128, 1, now, t0).is_ok());
        assert!(ver.verify_inbound_release(&ok_ctx, now).allowed);

        // 2) DNS6 exact match allowed; non-matching port denied!
        let dns6_ctx = ctx_v6(alice_ip6, "2001:db8:200::53".parse().unwrap(), 17, Some(53));
        assert!(ver.verify_inbound_release(&dns6_ctx, now).allowed);
        let wrong_port = ctx_v6(alice_ip6, dst_ip6, 17, Some(80));
        assert_eq!(
            ver.verify_inbound_release(&wrong_port, now).reason,
            "no_matching_rule"
        );

        // 3) Sibling /128 client in the SAME /64 -> DENIED (never widens /128 to /64)!
        let sib_ctx = ctx_v6(alice_sib_ip6, dst_ip6, 17, Some(443));
        assert_eq!(
            ver.verify_inbound_release(&sib_ctx, now).reason,
            "unknown_or_revoked_key"
        );

        // 4) V4_STRICT user (bob deny_ipv6=true) -> DENIED with ipv6_blocked even for IPv6 literals!
        let bob_ctx = ctx_v6(bob_ip6, dst_ip6, 17, Some(443));
        assert_eq!(
            ver.verify_inbound_release(&bob_ctx, now).reason,
            "ipv6_blocked"
        );

        // 5) Exit verifier configured with sibling /128 public_ip6 -> DENIED with exit_binding_changed!
        let mut cfg_wrong_ip6 = cfg_ok.clone();
        cfg_wrong_ip6.state_dir = Some(dir.join("s_wrong_ip6"));
        cfg_wrong_ip6.expected_public_ip6 = Some(ip6_exit_sibling);
        let mut ver_wrong =
            LiveEgressVerifier::open(&cfg_wrong_ip6, Metrics::new("server", "l3", false, None, 1))
                .unwrap();
        assert_eq!(
            ver_wrong.verify_inbound_release(&ok_ctx, now).reason,
            "exit_binding_changed"
        );

        // 6) Exit without public_ip6 cannot serve inner IPv6 -> ipv6_blocked!
        let pol_no_v6_exit = pol.replace("pin_ip:exit-A", "pin_ip:exit-v4only");
        let p2 = dir.join("policy_no_v6_exit.txt");
        fs::write(&p2, pol_no_v6_exit).unwrap();
        let mut cfg_no_v6 = cfg_ok;
        cfg_no_v6.policy_path = p2;
        cfg_no_v6.state_dir = Some(dir.join("s_nov6"));
        cfg_no_v6.exit_id = "exit-v4only".into();
        cfg_no_v6.expected_public_ip = Some(Ipv4Addr::new(192, 0, 2, 31));
        cfg_no_v6.expected_public_ip6 = None;
        let mut ver_nov6 =
            LiveEgressVerifier::open(&cfg_no_v6, Metrics::new("server", "l3", false, None, 1))
                .unwrap();
        assert_eq!(
            ver_nov6.verify_inbound_release(&ok_ctx, now).reason,
            "ipv6_blocked"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    fn write_two_tier_policy(
        path: &Path,
        version: u64,
        alice_revoked: bool,
        carol_revoked: bool,
        exit_ip: Ipv4Addr,
        now: u64,
        exp: u64,
    ) {
        let a_rev = if alice_revoked { "true" } else { "false" };
        let c_rev = if carol_revoked { "true" } else { "false" };
        let text = format!(
            "meta version={version} min_grant_gen=1 issued_at={now} expires_at={exp}\n\
             exit id=nl-1a bridge=br-1 node=nl-1 country=NL ip={exit_ip} if=wl3c0 status=healthy geo=verified\n\
             scope level=global id=* allow_countries=NL\n\
             key id=alice-k user=alice client_ip=10.240.0.2 revoked={a_rev} grant_gen=1\n\
             key id=bob-k user=bob client_ip=10.240.0.3 revoked=false grant_gen=1\n\
             key id=carol-k user=carol client_ip=10.240.0.4 revoked={c_rev} grant_gen=1\n\
             rule key=alice-k match=default action=pin_ip:nl-1a\n\
             rule key=bob-k match=default action=pin_ip:nl-1a\n\
             rule key=carol-k match=default action=pin_ip:nl-1a\n"
        );
        fs::write(path, text).unwrap();
    }

    #[test]
    fn v05_fair_queue_alice_bulk_256_does_not_drop_carol_sparse() {
        let dir = std::env::temp_dir().join(format!(
            "wt_v05_lqdrop_{}_{}",
            std::process::id(),
            monotonic_now_ns()
        ));
        fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        let now = now_epoch_sec();
        write_two_tier_policy(&pol_path, 1, false, false, ip1, now, now + 3600);

        let metrics = Metrics::new("client", "l3", false, None, 1);
        let cfg = LivePolicyConfig {
            policy_path: pol_path,
            state_dir: Some(dir.join("state")),
            init_state: true,
            exit_id: "nl-1a".into(),
            expected_action: ExpectedRouteAction::ForwardL3,
            expected_public_ip: Some(ip1),
            expected_public_ip6: None,
            queue_limits: PolicyQueueLimits::default(), // 256 pkts / 512 KiB
            audit: None,
        };
        let mut gate = LivePolicyTxGate::<String>::open(&cfg, metrics).unwrap();
        let t0 = Instant::now();
        let alice = Ipv4Addr::new(10, 240, 0, 2);
        let carol = Ipv4Addr::new(10, 240, 0, 4);
        let dst = Ipv4Addr::new(198, 51, 100, 10);

        // 1) Carol sends 3 sparse packets (VoIP 200B, DNS 600B, QUIC Initial 1200B).
        assert!(
            gate.enqueue(
                ctx_udp_flow(carol, dst, 5000, 5060),
                200,
                "carol-voip".into(),
                now,
                t0
            )
            .is_ok()
        );
        assert!(
            gate.enqueue(
                ctx_udp_flow(carol, dst, 5001, 53),
                600,
                "carol-dns".into(),
                now,
                t0
            )
            .is_ok()
        );
        assert!(
            gate.enqueue(
                ctx_udp_flow(carol, dst, 5002, 443),
                1200,
                "carol-quic".into(),
                now,
                t0
            )
            .is_ok()
        );

        // 2) Bulk user Alice floods 300 x 1200B packets (exceeding 256-pkt global cap!).
        for i in 0..300u32 {
            assert!(
                gate.enqueue(
                    ctx_udp_flow(alice, dst, 40000, 443),
                    1200,
                    format!("alice-bulk-{i}"),
                    now,
                    t0,
                )
                .is_ok()
            );
        }
        assert_eq!(gate.len(), 256);
        assert!(gate.queued_bytes() <= 512 * 1024);

        // 3) Carol sends ANOTHER sparse DNS packet while global queue is 100% full (256/256) ->
        //    MUST succeed by evicting from Alice's bulk backlog, NEVER dropping Carol!
        assert!(
            gate.enqueue(
                ctx_udp_flow(carol, dst, 5003, 53),
                600,
                "carol-dns-2".into(),
                now,
                t0
            )
            .is_ok()
        );
        assert_eq!(gate.len(), 256);

        // Dequeue all sparse items first; ALL 4 of Carol's sparse packets must survive and arrive
        // ahead of Alice's bulk packets!
        let mut first_eight = Vec::new();
        for _ in 0..8 {
            first_eight.push(gate.dequeue_next(now, t0).unwrap());
        }
        for expected in ["carol-voip", "carol-dns", "carol-quic", "carol-dns-2"] {
            assert!(
                first_eight.iter().any(|p| p == expected),
                "Carol's sparse packet '{expected}' was dropped or starved! got: {first_eight:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v05_fair_queue_sparse_fast_lane_600b_dns_1200b_initial_and_bulk_drr() {
        let dir = std::env::temp_dir().join(format!(
            "wt_v05_sparse_drr_{}_{}",
            std::process::id(),
            monotonic_now_ns()
        ));
        fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        let now = now_epoch_sec();
        write_two_tier_policy(&pol_path, 1, false, false, ip1, now, now + 3600);

        let cfg = LivePolicyConfig {
            policy_path: pol_path,
            state_dir: Some(dir.join("state")),
            init_state: true,
            exit_id: "nl-1a".into(),
            expected_action: ExpectedRouteAction::ForwardL3,
            expected_public_ip: Some(ip1),
            expected_public_ip6: None,
            queue_limits: PolicyQueueLimits::default(),
            audit: None,
        };
        let mut gate =
            LivePolicyTxGate::<String>::open(&cfg, Metrics::new("client", "l3", false, None, 1))
                .unwrap();
        let t0 = Instant::now();
        let alice = Ipv4Addr::new(10, 240, 0, 2);
        let bob = Ipv4Addr::new(10, 240, 0, 3);
        let dst = Ipv4Addr::new(198, 51, 100, 10);

        // Drain Alice's initial 3 sparse credits on flow 40000, then enqueue 20 bulk packets.
        for i in 0..3 {
            gate.enqueue(
                ctx_udp_flow(alice, dst, 40000, 443),
                1200,
                format!("a-init-{i}"),
                now,
                t0,
            )
            .unwrap();
            let _ = gate.dequeue_next(now, t0);
        }
        for i in 0..20 {
            gate.enqueue(
                ctx_udp_flow(alice, dst, 40000, 443),
                1200,
                format!("a-bulk-{i}"),
                now,
                t0,
            )
            .unwrap();
        }

        // Now Alice sends a 600B DNS and a 1200B QUIC Initial on fresh 5-tuples -> BOTH qualify
        // for sparse fast lane regardless of size and MUST dequeue BEFORE all 20 queued bulk pkts!
        gate.enqueue(
            ctx_udp_flow(alice, dst, 51000, 53),
            600,
            "dns-600b".into(),
            now,
            t0,
        )
        .unwrap();
        gate.enqueue(
            ctx_udp_flow(alice, dst, 51001, 443),
            1200,
            "quic-initial-1200b".into(),
            now,
            t0,
        )
        .unwrap();

        assert_eq!(gate.dequeue_next(now, t0).as_deref(), Some("dns-600b"));
        assert_eq!(
            gate.dequeue_next(now, t0).as_deref(),
            Some("quic-initial-1200b")
        );
        // Drain remaining Alice bulk before testing byte-fair DRR.
        while gate.dequeue_next(now, t0).is_some() {}

        // Byte-fair DRR (quantum=1500B): Alice sends 1200B bulk pkts, Bob sends 600B bulk pkts.
        // Exhaust Bob's initial 3 sparse credits first.
        for i in 0..3 {
            gate.enqueue(
                ctx_udp_flow(bob, dst, 41000, 443),
                600,
                format!("b-init-{i}"),
                now,
                t0,
            )
            .unwrap();
            let _ = gate.dequeue_next(now, t0);
        }
        for i in 0..10 {
            gate.enqueue(
                ctx_udp_flow(alice, dst, 40000, 443),
                1200,
                format!("A-{i}"),
                now,
                t0,
            )
            .unwrap();
            gate.enqueue(
                ctx_udp_flow(bob, dst, 41000, 443),
                600,
                format!("B-{i}"),
                now,
                t0,
            )
            .unwrap();
        }
        // First 7 dequeues should be: A-0 (1200B), B-0 (600B), B-1 (600B), A-1 (1200B), B-2 (600B), B-3 (600B), B-4 (600B)
        // giving Alice 2400B and Bob 3000B (quantum=1500B per round -> 2x packet count for 1/2x pkt size!).
        let mut a_bytes = 0usize;
        let mut b_bytes = 0usize;
        for _ in 0..7 {
            let pkt = gate.dequeue_next(now, t0).unwrap();
            if pkt.starts_with("A-") {
                a_bytes += 1200;
            } else {
                b_bytes += 600;
            }
        }
        assert_eq!(a_bytes, 2400);
        assert_eq!(b_bytes, 3000);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v05_fair_queue_64b_flood_demotes_after_3_pkts_and_resets_after_10ms_gap() {
        let dir = std::env::temp_dir().join(format!(
            "wt_v05_flood_{}_{}",
            std::process::id(),
            monotonic_now_ns()
        ));
        fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        let now = now_epoch_sec();
        write_two_tier_policy(&pol_path, 1, false, false, ip1, now, now + 3600);

        let cfg = LivePolicyConfig {
            policy_path: pol_path,
            state_dir: Some(dir.join("state")),
            init_state: true,
            exit_id: "nl-1a".into(),
            expected_action: ExpectedRouteAction::ForwardL3,
            expected_public_ip: Some(ip1),
            expected_public_ip6: None,
            queue_limits: PolicyQueueLimits::default(),
            audit: None,
        };
        let mut gate =
            LivePolicyTxGate::<String>::open(&cfg, Metrics::new("client", "l3", false, None, 1))
                .unwrap();
        let t0 = Instant::now();
        let alice = Ipv4Addr::new(10, 240, 0, 2);
        let dst = Ipv4Addr::new(198, 51, 100, 10);

        // Send 6 high-rate 64B packets on one 5-tuple (1ms apart -> below 10ms sparse gap).
        // Pkts 0, 1, 2 take sparse credit; pkts 3, 4, 5 MUST demote to bulk!
        for i in 0..6u64 {
            let ti = t0 + Duration::from_millis(i);
            gate.enqueue(
                ctx_udp_flow(alice, dst, 45000, 9999),
                64,
                format!("flood-{i}"),
                now,
                ti,
            )
            .unwrap();
        }
        // Enqueue a fresh 600B DNS packet on another flow at t0 + 6ms -> enters sparse lane
        // right behind flood-0..2, and AHEAD of demoted flood-3..5!
        let t6 = t0 + Duration::from_millis(6);
        gate.enqueue(
            ctx_udp_flow(alice, dst, 45001, 53),
            600,
            "dns-600b".into(),
            now,
            t6,
        )
        .unwrap();

        let mut order = Vec::new();
        while let Some(p) = gate.dequeue_next(now, t6) {
            order.push(p);
        }
        assert_eq!(
            order,
            vec![
                "flood-0", "flood-1", "flood-2", "dns-600b", "flood-3", "flood-4", "flood-5",
            ]
        );

        // After >= 10ms idle gap on the flood 5-tuple, sparse credit resets to 3 pkts / 4096 B!
        let t_idle = t0 + Duration::from_millis(20);
        // Queue a bulk packet on another already-exhausted flow first to confirm sparse priority.
        for i in 0..4 {
            gate.enqueue(
                ctx_udp_flow(alice, dst, 46000, 443),
                1000,
                format!("b-{i}"),
                now,
                t_idle,
            )
            .unwrap();
        }
        // Drain b-0..2 (sparse) leaving b-3 in bulk.
        assert_eq!(gate.dequeue_next(now, t_idle).as_deref(), Some("b-0"));
        assert_eq!(gate.dequeue_next(now, t_idle).as_deref(), Some("b-1"));
        assert_eq!(gate.dequeue_next(now, t_idle).as_deref(), Some("b-2"));
        // Now flood 5-tuple arrives after 15ms gap -> re-qualifies for sparse ahead of b-3!
        gate.enqueue(
            ctx_udp_flow(alice, dst, 45000, 9999),
            64,
            "flood-recovered".into(),
            now,
            t_idle,
        )
        .unwrap();
        assert_eq!(
            gate.dequeue_next(now, t_idle).as_deref(),
            Some("flood-recovered")
        );
        assert_eq!(gate.dequeue_next(now, t_idle).as_deref(), Some("b-3"));

        // Verify per-user 32-flow cap bounds flow table cleanly without unbounded growth.
        for port in 0..64u16 {
            gate.enqueue(
                ctx_udp_flow(alice, dst, 30000 + port, 443),
                100,
                format!("f-{port}"),
                now,
                t_idle,
            )
            .unwrap();
            let _ = gate.dequeue_next(now, t_idle);
        }
        assert_eq!(
            gate.user_flows.get("alice-k").unwrap().flows.len(),
            MAX_USER_FLOWS
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v05_fair_queue_revoked_superseded_expired_dropped_from_all_tiers_zero_leaks() {
        let dir = std::env::temp_dir().join(format!(
            "wt_v05_zero_leaks_{}_{}",
            std::process::id(),
            monotonic_now_ns()
        ));
        fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let state_dir = dir.join("state");
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        let now = now_epoch_sec();
        let exp = now + 60;
        write_two_tier_policy(&pol_path, 1, false, false, ip1, now, exp);

        let cfg = LivePolicyConfig {
            policy_path: pol_path.clone(),
            state_dir: Some(state_dir.clone()),
            init_state: true,
            exit_id: "nl-1a".into(),
            expected_action: ExpectedRouteAction::ForwardL3,
            expected_public_ip: Some(ip1),
            expected_public_ip6: None,
            queue_limits: PolicyQueueLimits {
                max_packets: 256,
                max_bytes: 512 * 1024,
                max_wait_ms: 100,
            },
            audit: None,
        };
        let mut gate =
            LivePolicyTxGate::<String>::open(&cfg, Metrics::new("client", "l3", false, None, 1))
                .unwrap();
        let t0 = Instant::now();
        let alice = Ipv4Addr::new(10, 240, 0, 2);
        let carol = Ipv4Addr::new(10, 240, 0, 4);
        let dst = Ipv4Addr::new(198, 51, 100, 10);

        // 1) Revocation drops BOTH sparse and bulk packets for Alice while Carol still passes!
        for i in 0..5 {
            gate.enqueue(
                ctx_udp_flow(alice, dst, 40000, 443),
                1000,
                format!("a-{i}"),
                now,
                t0,
            )
            .unwrap(); // a-0..2 sparse, a-3..4 bulk
        }
        gate.enqueue(
            ctx_udp_flow(carol, dst, 50000, 53),
            600,
            "c-sparse".into(),
            now,
            t0,
        )
        .unwrap();
        write_two_tier_policy(&pol_path, 2, true, false, ip1, now, exp);
        let mut drops = Vec::new();
        let got = gate.dequeue_next_with_grant_and_drops(now, t0, &mut drops);
        assert_eq!(got.as_ref().map(|x| x.0.as_str()), Some("c-sparse"));
        // Drain remaining: all of Alice's sparse AND bulk packets must be dropped (0 leaks)!
        assert!(
            gate.dequeue_next_with_grant_and_drops(now, t0, &mut drops)
                .is_none()
        );
        assert_eq!(
            drops.len(),
            5,
            "all 5 Alice pkts (3 sparse + 2 bulk) must drop"
        );
        assert_eq!(gate.len(), 0);

        // 2) Policy expiry at exact boundary `now == exp` drops BOTH sparse and bulk tiers!
        for i in 0..5 {
            gate.enqueue(
                ctx_udp_flow(carol, dst, 50001, 443),
                1000,
                format!("c-exp-{i}"),
                exp - 1,
                t0,
            )
            .unwrap();
        }
        let mut exp_drops = Vec::new();
        assert!(
            gate.dequeue_next_with_grant_and_drops(exp, t0, &mut exp_drops)
                .is_none()
        );
        assert_eq!(exp_drops.len(), 5);
        assert!(exp_drops.iter().all(|(_, o)| o.reason == "policy_expired"));

        // 3) Queue max_wait expiry drops BOTH sparse and bulk tiers via refresh_and_purge!
        for i in 0..5 {
            gate.enqueue(
                ctx_udp_flow(carol, dst, 50002, 443),
                1000,
                format!("c-age-{i}"),
                now,
                t0,
            )
            .unwrap();
        }
        let aged = gate.refresh_and_purge_collecting(now, t0 + Duration::from_millis(100));
        assert_eq!(aged.len(), 5);
        assert!(aged.iter().all(|(_, o)| o.reason == "max_wait_exceeded"));
        assert_eq!(gate.len(), 0);

        // 4) HWM supersession by sibling process drops BOTH sparse and bulk tiers!
        for i in 0..5 {
            gate.enqueue(
                ctx_udp_flow(carol, dst, 50003, 443),
                1000,
                format!("c-hwm-{i}"),
                now,
                t0,
            )
            .unwrap();
        }
        let pol_v3_path = dir.join("policy_v3.txt");
        write_two_tier_policy(&pol_v3_path, 3, true, false, ip1, now, exp);
        let mut sib_cfg = cfg.clone();
        sib_cfg.policy_path = pol_v3_path;
        sib_cfg.init_state = false;
        let _sib = LiveEgressVerifier::open(&sib_cfg, Metrics::new("server", "l3", false, None, 1))
            .unwrap();
        let mut hwm_drops = Vec::new();
        assert!(
            gate.dequeue_next_with_grant_and_drops(now, t0, &mut hwm_drops)
                .is_none()
        );
        assert_eq!(hwm_drops.len(), 5);
        assert!(
            hwm_drops
                .iter()
                .all(|(_, o)| o.reason == "policy_superseded_by_hwm")
        );
        assert_eq!(gate.len(), 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bulk_codel_sojourn_guard_sheds_stale_bulk_and_preserves_sparse_with_audit_drops() {
        let dir = std::env::temp_dir().join(format!(
            "wt_l48_codel_{}_{}",
            std::process::id(),
            now_epoch_sec()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let now = now_epoch_sec();
        let exp = now + 3600;
        let ip1 = Ipv4Addr::new(203, 0, 113, 11);
        write_two_tier_policy(&pol_path, 1, false, false, ip1, now, exp);

        let metrics = Metrics::new("client", "l3", false, None, 1);
        let mut gate = LivePolicyTxGate::<String>::open(
            &LivePolicyConfig {
                policy_path: pol_path,
                state_dir: None,
                init_state: true,
                exit_id: "nl-1a".to_string(),
                expected_action: ExpectedRouteAction::ForwardL3,
                expected_public_ip: Some(ip1),
                expected_public_ip6: None,
                queue_limits: PolicyQueueLimits {
                    max_packets: 256,
                    max_bytes: 512 * 1024,
                    max_wait_ms: 250,
                },
                audit: None,
            },
            metrics.clone(),
        )
        .unwrap();

        let alice = Ipv4Addr::new(10, 240, 0, 2);
        let carol = Ipv4Addr::new(10, 240, 0, 4);
        let dst = Ipv4Addr::new(198, 51, 100, 10);
        let t0 = Instant::now();

        // Exhaust Alice's 3 sparse credits, then queue 40 bulk packets at t0.
        for i in 0..43 {
            gate.enqueue(
                ctx_udp_flow(alice, dst, 40001, 443),
                1200,
                format!("a-{i}"),
                now,
                t0,
            )
            .unwrap();
        }
        // Drain Alice's 3 initial sparse packets so only 40 bulk packets remain.
        for _ in 0..3 {
            assert!(gate.dequeue_next(now, t0).is_some());
        }

        // At t0 + 20 ms: sojourn (20 ms) > 15 ms -> marks first_above_time, no AQM drop yet.
        let t_above = t0 + Duration::from_millis(20);
        let mut drops = Vec::new();
        let _ = gate.dequeue_next_with_grant_and_drops(now, t_above, &mut drops);
        assert!(drops.is_empty(), "must not drop before 50 ms interval");

        // At t0 + 75 ms (55 ms continuously above 15 ms target): CoDel drops oldest bulk packets!
        let t_codel = t0 + Duration::from_millis(75);
        // Carol injects a sparse packet right at t_codel: MUST bypass Alice's bulk queue untouched!
        gate.enqueue(
            ctx_udp_flow(carol, dst, 50053, 53),
            600,
            "carol-dns".to_string(),
            now,
            t_codel,
        )
        .unwrap();
        let first_out = gate.dequeue_next(now, t_codel).unwrap();
        assert_eq!(
            first_out, "carol-dns",
            "sparse packet must jump ahead of bulk"
        );

        let mut aqm_drops = Vec::new();
        let _ = gate.dequeue_next_with_grant_and_drops(now, t_codel, &mut aqm_drops);
        assert!(
            !aqm_drops.is_empty(),
            "continuous >15 ms sojourn for >=50 ms must trigger Bulk CoDel drops"
        );
        assert!(
            aqm_drops
                .iter()
                .all(|(_, o)| o.reason == "aqm_codel_sojourn"),
            "all CoDel drops must carry aqm_codel_sojourn reason"
        );
        assert!(
            metrics.to_json().contains("\"dpQueueDropAqm\":"),
            "metrics JSON must expose dpQueueDropAqm"
        );
        assert!(
            !metrics.to_json().contains("\"dpQueueDropAqm\":0"),
            "dpQueueDropAqm must be > 0 after bulk sojourn drop"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
