//! Live dataplane integration of PR 4.1 personal routing policy gates:
//! - `LivePolicyTxGate`: bounded (packets, bytes, max wait ms), per-user fair-share queue on
//!   the bridge side that attaches a verified `QueuedPacketGrant` on enqueue, re-verifies
//!   `verify_queued_grant` before dequeue independently of any rate credit, and actively cancels
//!   queued packets upon revocation, TTL expiry, or exit IP drift.
//! - `LiveEgressVerifier`: exit-node pre-egress verification calling `verify_egress_release`
//!   before releasing inbound tunnel packets onto the exit TUN interface.
//!
//! Never logs packet payloads, PSK material, or user IP addresses.

use crate::l3::policy::{
    ClientKey, ExitEndpoint, QueuedPacketGrant, RouteDecision, RouteQuery, RoutingPolicySnapshot,
};
use crate::metrics::Metrics;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::Instant;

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
    pub exit_id: String,
    pub expected_public_ip: Option<Ipv4Addr>,
    pub queue_limits: PolicyQueueLimits,
}

struct HotPolicyHolder {
    path: PathBuf,
    hwm_path: PathBuf,
    last_bytes: Option<Vec<u8>>,
    hwm_version: u64,
    hwm_digest: u64,
    snapshot: Option<Arc<RoutingPolicySnapshot>>,
    revision: u64,
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

impl HotPolicyHolder {
    fn open(path: PathBuf) -> io::Result<Self> {
        let mut hwm_os = path.as_os_str().to_os_string();
        hwm_os.push(".hwm");
        let hwm_path = PathBuf::from(hwm_os);
        let (hwm_version, hwm_digest) = fs::read_to_string(&hwm_path)
            .ok()
            .and_then(|s| {
                let (v, d) = s.trim().split_once(':')?;
                Some((v.parse::<u64>().ok()?, u64::from_str_radix(d, 16).ok()?))
            })
            .unwrap_or((0, 0));
        let mut holder = Self {
            path,
            hwm_path,
            last_bytes: None,
            hwm_version,
            hwm_digest,
            snapshot: None,
            revision: 0,
        };
        holder.reload_if_changed(now_epoch_sec())?;
        Ok(holder)
    }

    fn persist_hwm(&self) {
        let mut tmp_os = self.hwm_path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp = PathBuf::from(tmp_os);
        let payload = format!("{}:{:016x}\n", self.hwm_version, self.hwm_digest);
        if fs::write(&tmp, payload).is_ok() {
            let _ = fs::rename(&tmp, &self.hwm_path);
        }
    }

    /// Reads and validates ONE immutable byte buffer; updates `last_bytes` and publishes a new
    /// immutable `Arc<RoutingPolicySnapshot>` ONLY on valid non-expired parse, preserving the
    /// previous valid snapshot until its absolute `expires_at` on transient read/parse failure.
    ///
    /// Anti-rollback & equivocation contract (persisted across restarts in `<path>.hwm`):
    /// - `snap.version < hwm_version` is ALWAYS rejected (in-process AND across restarts).
    /// - `snap.version == hwm_version` with DIFFERENT bytes (`digest != hwm_digest`) is ALWAYS
    ///   rejected (updates must strictly advance `version`).
    /// - `snap.version == hwm_version` with IDENTICAL bytes (`digest == hwm_digest`) is accepted
    ///   on cold restart when `self.snapshot.is_none()`, and is a no-op on warm reload.
    fn reload_if_changed(&mut self, now_sec: u64) -> io::Result<bool> {
        let raw = match fs::read(&self.path) {
            Ok(b) => b,
            Err(_) => return Ok(false),
        };
        if self.last_bytes.as_deref() == Some(raw.as_slice()) {
            return Ok(false);
        }
        let Ok(text) = std::str::from_utf8(&raw) else {
            return Ok(false);
        };
        let Ok(snap) = RoutingPolicySnapshot::parse_str(text) else {
            return Ok(false);
        };
        if now_sec >= snap.expires_at {
            return Ok(false);
        }
        let digest = fnv1a_64(&raw);
        if snap.version < self.hwm_version {
            return Ok(false);
        }
        if snap.version == self.hwm_version && self.hwm_version > 0 && digest != self.hwm_digest {
            return Ok(false);
        }
        if let Some(ref cur) = self.snapshot
            && snap.version <= cur.version
        {
            return Ok(false);
        }
        let new_ver = snap.version;
        self.last_bytes = Some(raw);
        self.snapshot = Some(Arc::new(snap));
        self.revision += 1;
        if new_ver > self.hwm_version {
            self.hwm_version = new_ver;
            self.hwm_digest = digest;
            self.persist_hwm();
        }
        Ok(true)
    }

    fn snapshot(&self) -> Option<&RoutingPolicySnapshot> {
        self.snapshot.as_deref()
    }

    fn active_version(&self) -> u64 {
        self.snapshot.as_deref().map_or(0, |s| s.version)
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
    enqueued_at: Instant,
    bytes: usize,
    payload: T,
}

/// Bounded, per-user fair-share queue enforcing independent grant re-verification before dequeue.
pub struct LivePolicyTxGate<T> {
    holder: HotPolicyHolder,
    exit_id: String,
    limits: PolicyQueueLimits,
    metrics: Arc<Metrics>,
    /// Per-user queues so socket count cannot starve other users sharing the same direction.
    user_queues: HashMap<String, VecDeque<QueuedItem<T>>>,
    user_order: VecDeque<String>,
    total_packets: usize,
    total_bytes: usize,
}

impl<T> LivePolicyTxGate<T> {
    pub fn open(cfg: &LivePolicyConfig, metrics: Arc<Metrics>) -> io::Result<Self> {
        let holder = HotPolicyHolder::open(cfg.policy_path.clone())?;
        metrics.set_l3_policy_version(holder.active_version());
        Ok(Self {
            holder,
            exit_id: cfg.exit_id.clone(),
            limits: cfg.queue_limits,
            metrics,
            user_queues: HashMap::new(),
            user_order: VecDeque::new(),
            total_packets: 0,
            total_bytes: 0,
        })
    }

    /// Refreshes policy from disk if changed and actively cancels any queued packet whose grant
    /// is no longer valid under the updated snapshot.
    pub fn refresh_and_purge(&mut self, now_sec: u64, now_inst: Instant) -> usize {
        if self.holder.reload_if_changed(now_sec).unwrap_or(false) {
            self.metrics
                .set_l3_policy_version(self.holder.active_version());
        }
        let mut cancelled = 0usize;
        let max_wait = Duration::from_millis(self.limits.max_wait_ms);
        let snap = self.holder.snapshot();
        for q in self.user_queues.values_mut() {
            let mut kept = VecDeque::with_capacity(q.len());
            while let Some(item) = q.pop_front() {
                if now_inst.saturating_duration_since(item.enqueued_at) >= max_wait {
                    self.total_packets -= 1;
                    self.total_bytes -= item.bytes;
                    self.metrics.inc_dp_queue_drop_age();
                    cancelled += 1;
                    continue;
                }
                let ok = snap.is_some_and(|s| {
                    now_sec < item.grant.expires_at
                        && now_sec < s.expires_at
                        && resolve_client_and_exit(s, item.grant.client_ip, &self.exit_id, now_sec)
                            .is_some()
                        && s.verify_queued_grant(&item.grant, now_sec).is_ok()
                });
                if ok {
                    kept.push_back(item);
                } else {
                    self.total_packets -= 1;
                    self.total_bytes -= item.bytes;
                    self.metrics.inc_dp_queue_cancelled();
                    cancelled += 1;
                }
            }
            *q = kept;
        }
        self.user_queues.retain(|_, q| !q.is_empty());
        self.user_order.retain(|u| self.user_queues.contains_key(u));
        cancelled
    }

    /// Resolves confirmed policy context for `client_ip` on `self.exit_id` and enqueues `payload`
    /// if policy permits and bounds allow. Never fabricates a user from `session_id`.
    pub fn enqueue(
        &mut self,
        client_ip: Ipv4Addr,
        payload_bytes: usize,
        payload: T,
        now_sec: u64,
        now_inst: Instant,
    ) -> bool {
        if self.holder.reload_if_changed(now_sec).unwrap_or(false) {
            self.metrics
                .set_l3_policy_version(self.holder.active_version());
        }
        let Some(snap) = self.holder.snapshot() else {
            self.metrics.inc_dp_queue_drop_policy();
            return false;
        };
        let Some((key, ep)) = resolve_client_and_exit(snap, client_ip, &self.exit_id, now_sec)
        else {
            self.metrics.inc_dp_queue_drop_policy();
            return false;
        };
        let grant = build_grant(snap, key, ep);
        if snap.verify_queued_grant(&grant, now_sec).is_err() {
            self.metrics.inc_dp_queue_drop_policy();
            return false;
        }
        if self.total_packets + 1 > self.limits.max_packets
            || self.total_bytes + payload_bytes > self.limits.max_bytes
        {
            self.metrics.inc_dp_queue_drop_capacity();
            return false;
        }
        let user_id = grant.user_id.clone();
        let entry = self.user_queues.entry(user_id.clone()).or_default();
        if entry.is_empty() && !self.user_order.contains(&user_id) {
            self.user_order.push_back(user_id);
        }
        entry.push_back(QueuedItem {
            grant,
            enqueued_at: now_inst,
            bytes: payload_bytes,
            payload,
        });
        self.total_packets += 1;
        self.total_bytes += payload_bytes;
        self.metrics.inc_dp_queue_enqueued();
        true
    }

    /// Dequeues the next fair-share per-user packet after re-checking both queue wait bound
    /// and `verify_queued_grant` against the latest policy snapshot.
    pub fn dequeue_next(&mut self, now_sec: u64, now_inst: Instant) -> Option<T> {
        self.dequeue_next_with_grant(now_sec, now_inst)
            .map(|(payload, _, _)| payload)
    }

    /// Same as [`dequeue_next`], also returning the verified [`QueuedPacketGrant`] and enqueue
    /// timestamp so downstream waiters (e.g. `pending_paced`) can re-authorize immediately before
    /// final release without ever re-granting an expired, revoked, or IP-drifted packet.
    pub fn dequeue_next_with_grant(
        &mut self,
        now_sec: u64,
        now_inst: Instant,
    ) -> Option<(T, QueuedPacketGrant, Instant)> {
        if self.holder.reload_if_changed(now_sec).unwrap_or(false) {
            self.metrics
                .set_l3_policy_version(self.holder.active_version());
        }
        let max_wait = Duration::from_millis(self.limits.max_wait_ms);
        while let Some(user_id) = self.user_order.pop_front() {
            let Some(q) = self.user_queues.get_mut(&user_id) else {
                continue;
            };
            while let Some(item) = q.pop_front() {
                self.total_packets -= 1;
                self.total_bytes -= item.bytes;
                if now_inst.saturating_duration_since(item.enqueued_at) >= max_wait {
                    self.metrics.inc_dp_queue_drop_age();
                    continue;
                }
                self.metrics.inc_dp_queue_policy_rechecked();
                let valid = self.holder.snapshot().is_some_and(|s| {
                    now_sec < item.grant.expires_at
                        && now_sec < s.expires_at
                        && resolve_client_and_exit(s, item.grant.client_ip, &self.exit_id, now_sec)
                            .is_some()
                        && s.verify_queued_grant(&item.grant, now_sec).is_ok()
                });
                if !valid {
                    self.metrics.inc_dp_queue_cancelled();
                    continue;
                }
                if !q.is_empty() {
                    self.user_order.push_back(user_id);
                } else {
                    self.user_queues.remove(&user_id);
                }
                self.metrics.inc_dp_queue_dequeued();
                return Some((item.payload, item.grant, item.enqueued_at));
            }
            self.user_queues.remove(&user_id);
        }
        None
    }

    /// Final pre-release re-authorization after any post-dequeue wait (such as `pending_paced`).
    /// Reads/reloads policy first, then re-samples current timestamps (`now_sec`, `now_inst`)
    /// so even a slow reload cannot slip past `expires_at` or `max_wait_ms` (both inclusive:
    /// `now >= expires_at` and `age >= Duration::from_millis(max_wait_ms)` are denied!).
    pub fn reauthorize_pending_release<FSec, FInst>(
        &mut self,
        grant: &QueuedPacketGrant,
        enqueued_at: Instant,
        now_sec_fn: FSec,
        now_inst_fn: FInst,
    ) -> Result<(), PendingReleaseDenied>
    where
        FSec: Fn() -> u64,
        FInst: Fn() -> Instant,
    {
        let pre_sec = now_sec_fn();
        if self.holder.reload_if_changed(pre_sec).unwrap_or(false) {
            self.metrics
                .set_l3_policy_version(self.holder.active_version());
        }
        let now_inst = now_inst_fn();
        let now_sec = now_sec_fn();
        let max_wait = Duration::from_millis(self.limits.max_wait_ms);
        if now_inst.saturating_duration_since(enqueued_at) >= max_wait {
            self.metrics.inc_dp_queue_drop_age();
            return Err(PendingReleaseDenied::AgeExceeded);
        }
        self.metrics.inc_dp_queue_policy_rechecked();
        let Some(snap) = self.holder.snapshot() else {
            self.metrics.inc_dp_queue_cancelled();
            self.metrics.inc_l3_policy_drops();
            return Err(PendingReleaseDenied::PolicyRevokedOrChanged);
        };
        if now_sec >= grant.expires_at || now_sec >= snap.expires_at {
            self.metrics.inc_dp_queue_cancelled();
            self.metrics.inc_l3_policy_drops();
            return Err(PendingReleaseDenied::PolicyExpiredAtBoundary);
        }
        if resolve_client_and_exit(snap, grant.client_ip, &self.exit_id, now_sec).is_none()
            || snap.verify_queued_grant(grant, now_sec).is_err()
        {
            self.metrics.inc_dp_queue_cancelled();
            self.metrics.inc_l3_policy_drops();
            return Err(PendingReleaseDenied::PolicyRevokedOrChanged);
        }
        Ok(())
    }

    pub fn policy_revision(&self) -> u64 {
        self.holder.revision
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

/// Live exit-node pre-egress verifier executing `verify_egress_release` before TUN delivery.
pub struct LiveEgressVerifier {
    holder: HotPolicyHolder,
    exit_id: String,
    expected_public_ip: Option<Ipv4Addr>,
    metrics: Arc<Metrics>,
}

impl LiveEgressVerifier {
    pub fn open(cfg: &LivePolicyConfig, metrics: Arc<Metrics>) -> io::Result<Self> {
        let holder = HotPolicyHolder::open(cfg.policy_path.clone())?;
        metrics.set_l3_policy_version(holder.active_version());
        Ok(Self {
            holder,
            exit_id: cfg.exit_id.clone(),
            expected_public_ip: cfg.expected_public_ip,
            metrics,
        })
    }

    /// Verifies that `client_ip` holds an active, non-expired, IP-pinned grant on `self.exit_id`
    /// right before releasing the packet onto the exit TUN interface.
    pub fn verify_inbound_release(&mut self, client_ip: Ipv4Addr, now_sec: u64) -> bool {
        if self.holder.reload_if_changed(now_sec).unwrap_or(false) {
            self.metrics
                .set_l3_policy_version(self.holder.active_version());
        }
        let Some(snap) = self.holder.snapshot() else {
            self.metrics.inc_egress_rejected();
            return false;
        };
        let Some((key, ep)) = resolve_client_and_exit(snap, client_ip, &self.exit_id, now_sec)
        else {
            self.metrics.inc_egress_rejected();
            return false;
        };
        let expected_ip = self.expected_public_ip.unwrap_or(ep.public_ip);
        let grant = build_grant(snap, key, ep);
        match snap.verify_egress_release(&grant, expected_ip, now_sec) {
            Ok(()) => {
                self.metrics.inc_egress_verified();
                true
            }
            Err(_) => {
                self.metrics.inc_egress_rejected();
                false
            }
        }
    }
}

fn resolve_client_and_exit<'a>(
    snap: &'a RoutingPolicySnapshot,
    client_ip: Ipv4Addr,
    exit_id: &str,
    now_sec: u64,
) -> Option<(&'a ClientKey, &'a ExitEndpoint)> {
    if now_sec >= snap.expires_at {
        return None;
    }
    let ep = snap.exits.get(exit_id)?;
    let key = snap.keys.values().find(|k| k.client_ip == client_ip)?;
    let decision = snap.resolve(&RouteQuery {
        key_id: &key.key_id,
        dst_ip: None,
        dst_country: None,
        proto: 17,
        dport: 0,
        is_ipv6: false,
        now_epoch_sec: now_sec,
    });
    match decision {
        RouteDecision::ForwardL3 {
            exit_id: ref resolved_exit,
            ..
        }
        | RouteDecision::LocalBridge {
            exit_id: ref resolved_exit,
            ..
        } if resolved_exit == exit_id => Some((key, ep)),
        _ => None,
    }
}

fn build_grant(
    snap: &RoutingPolicySnapshot,
    key: &ClientKey,
    ep: &ExitEndpoint,
) -> QueuedPacketGrant {
    QueuedPacketGrant {
        key_id: key.key_id.clone(),
        user_id: key.user_id.clone(),
        client_ip: key.client_ip,
        bridge_id: ep.bridge_id.clone(),
        node_id: ep.node_id.clone(),
        exit_id: ep.exit_id.clone(),
        tunnel_if: ep.tunnel_if.clone(),
        public_ip: ep.public_ip,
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
            exit_id: "nl-1a".into(),
            expected_public_ip: Some(ip1),
            queue_limits: PolicyQueueLimits {
                max_packets: 4,
                max_bytes: 5000,
                max_wait_ms: 100,
            },
        };
        let mut gate = LivePolicyTxGate::open(&cfg, metrics.clone()).unwrap();
        let t0 = Instant::now();
        let now = now_epoch_sec();

        // Alice enqueues 3 packets, Bob enqueues 1 packet -> round-robin must serve Alice, Bob, Alice...
        assert!(gate.enqueue(Ipv4Addr::new(10, 240, 0, 2), 1000, "a1", now, t0));
        assert!(gate.enqueue(Ipv4Addr::new(10, 240, 0, 2), 1000, "a2", now, t0));
        assert!(gate.enqueue(Ipv4Addr::new(10, 240, 0, 2), 1000, "a3", now, t0));
        assert!(gate.enqueue(Ipv4Addr::new(10, 240, 0, 3), 1000, "b1", now, t0));
        // 5th packet hits max_packets=4 bound!
        assert!(!gate.enqueue(Ipv4Addr::new(10, 240, 0, 3), 1000, "b2", now, t0));

        assert_eq!(gate.dequeue_next(now, t0), Some("a1"));
        assert_eq!(gate.dequeue_next(now, t0), Some("b1"));

        // Revoke Alice while a2, a3 are still queued -> must cancel a2 and a3 immediately!
        std::thread::sleep(Duration::from_millis(20));
        write_test_policy(&pol_path, 2, true, ip1);
        assert_eq!(gate.dequeue_next(now + 1, t0), None);
        assert_eq!(gate.len(), 0);

        let snap = metrics.to_json();
        assert!(snap.contains("\"dpQueueEnqueued\":4"));
        assert!(snap.contains("\"dpQueueDequeued\":2"));
        assert!(snap.contains("\"dpQueueCancelled\":2"));
        assert!(snap.contains("\"dpQueueDropCapacity\":1"));

        // Exit-node verifier rejects revoked Alice and mismatched public IP, accepts valid Bob.
        let mut verifier = LiveEgressVerifier::open(&cfg, metrics.clone()).unwrap();
        assert!(!verifier.verify_inbound_release(Ipv4Addr::new(10, 240, 0, 2), now + 1));
        assert!(verifier.verify_inbound_release(Ipv4Addr::new(10, 240, 0, 3), now + 1));

        // Inventory IP drift on exit node -> rejected!
        std::thread::sleep(Duration::from_millis(20));
        write_test_policy(&pol_path, 3, false, Ipv4Addr::new(203, 0, 113, 99));
        assert!(!verifier.verify_inbound_release(Ipv4Addr::new(10, 240, 0, 3), now + 2));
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
        let metrics = Metrics::new("client", "l3", false, None, 1);
        let cfg = LivePolicyConfig {
            policy_path: pol_path.clone(),
            exit_id: "nl-1a".into(),
            expected_public_ip: Some(ip1),
            queue_limits: PolicyQueueLimits::default(),
        };

        // Start with version 2 -> persisted into policy.txt.hwm
        write_test_policy(&pol_path, 2, false, ip1);
        let mut gate = LivePolicyTxGate::<u8>::open(&cfg, metrics.clone()).unwrap();
        assert!(metrics.to_json().contains("\"l3PolicyVersion\":2"));

        // Same version=2 with DIFFERENT bytes (revoked=true / ip2) -> REJECTED!
        write_test_policy(&pol_path, 2, true, ip2);
        let now = now_epoch_sec();
        assert_eq!(gate.refresh_and_purge(now, Instant::now()), 0);
        assert!(gate.enqueue(Ipv4Addr::new(10, 240, 0, 2), 100, 1, now, Instant::now()));
        drop(gate);

        // Simulate process restart with older version=1 on disk -> MUST fail closed (rollback blocked by .hwm)!
        write_test_policy(&pol_path, 1, false, ip1);
        let mut gate_restarted = LivePolicyTxGate::<u8>::open(&cfg, metrics.clone()).unwrap();
        assert!(!gate_restarted.enqueue(Ipv4Addr::new(10, 240, 0, 2), 100, 2, now, Instant::now()));
        assert!(metrics.to_json().contains("\"l3PolicyVersion\":0"));

        // Advancing strictly to version=3 succeeds and updates .hwm!
        write_test_policy(&pol_path, 3, false, ip1);
        assert!(gate_restarted.enqueue(Ipv4Addr::new(10, 240, 0, 2), 100, 3, now, Instant::now()));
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
        assert!(!gate_restarted.enqueue(Ipv4Addr::new(10, 240, 0, 2), 100, 4, now, Instant::now()));
        let mut ver = LiveEgressVerifier::open(&cfg, metrics.clone()).unwrap();
        assert!(!ver.verify_inbound_release(Ipv4Addr::new(10, 240, 0, 2), now));

        let _ = fs::remove_dir_all(&dir);
    }
}
