//! Personal L3 routing policy engine, country-grouped exit inventory, grant-generation lifecycle,
//! and anti-rollback offline policy cache.
//!
//! Enforces strict PR 4 / PR 4.1 routing invariants:
//! - Hierarchical permissions (`global` -> `group` -> `user` -> `key`): effective allow set is the
//!   intersection of all applicable allow lists minus the union of all deny rules.
//! - Deny ALWAYS overrides allow, regardless of hierarchy level.
//! - Hard scope constraints (`ScopePolicy`) are strictly separated from overridable routing
//!   preferences (`PersonalRule`). Conflicting non-Drop rules at equal specificity fail closed
//!   deterministically (`AmbiguousRuleConflict`), never depending on insertion order.
//! - Missing policy, empty intersection, expired TTL, unknown/conflicting/expired geo, unsupported
//!   country matcher, or revoked key all fail closed to `RouteDecision::Drop`.
//! - Separation of `policy_version` (config/preference updates affecting new flows) and
//!   `grant_generation` (permission revocations invalidating existing flows and queued packets).
//! - Factual flow bindings store `(key_id, user_id, client_ip, bridge_id, node_id, exit_id,
//!   tunnel_if, public_ip, country, grant_generation, expires_at)`: if an exit's public IP changes
//!   in inventory under the same `exit_id`, active flows NEVER silently switch IP; they terminate
//!   with `ExitBindingChanged`.
//! - Two independent enforcement checks: pre-dequeue check before leaving the last managed queue
//!   (`verify_queued_grant` / `GrantQueueGate`) and pre-egress verification on the exit node
//!   (`verify_egress_release`).
//! - Anti-rollback offline cache rejects stale delayed snapshots from a returning control plane;
//!   rollbacks must be published under a strictly newer `version`.

use crate::l3::validate::{Ipv4Cidr, Ipv6Cidr};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

/// Operational health of an exit endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitStatus {
    Healthy,
    Degraded,
    Down,
}

/// Geolocation trust state for an exit endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeoStatus {
    Verified,
    Unknown,
    Conflict,
    Expired,
}

/// A single egress endpoint (either a remote node exit over an L3 TUN or the local bridge exit).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitEndpoint {
    pub exit_id: String,
    pub node_id: String,
    pub bridge_id: String,
    pub tunnel_if: String,
    pub public_ip: Ipv4Addr,
    /// Optional exact `/128` public IPv6 egress address bound to this exit.
    pub public_ip6: Option<Ipv6Addr>,
    /// ISO 3166-1 alpha-2 uppercase country code or `"UNKNOWN"`.
    pub country: String,
    pub geo_source: String,
    pub geo_status: GeoStatus,
    pub status: ExitStatus,
    pub is_local_bridge: bool,
    /// Monotonically increasing permission generation for this exit binding (default 1).
    pub grant_generation: u64,
}

impl ExitEndpoint {
    /// Strict eligibility check for pinned/policy-bound routing.
    /// Disputed, unknown, expired, degraded, or down exits are never eligible.
    pub fn is_eligible_for_strict_routing(&self) -> bool {
        self.status == ExitStatus::Healthy
            && self.geo_status == GeoStatus::Verified
            && !self.country.eq_ignore_ascii_case("UNKNOWN")
    }
}

/// Permission scope level in the hierarchy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyScopeLevel {
    Global,
    Group,
    User,
    Key,
}

/// Hard allow/deny constraints attached to a scope (`global`, `group`, `user`, or `key`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopePolicy {
    pub allow_countries: Option<BTreeSet<String>>,
    pub deny_countries: BTreeSet<String>,
    pub allow_nodes: Option<BTreeSet<String>>,
    pub deny_nodes: BTreeSet<String>,
    pub allow_exits: Option<BTreeSet<String>>,
    pub deny_exits: BTreeSet<String>,
    pub allow_local_bridge: Option<bool>,
    pub deny_local_bridge: bool,
    pub allow_ipv6: Option<bool>,
    pub deny_ipv6: bool,
    pub allow_country_failover: Option<bool>,
    pub deny_country_failover: bool,
}

/// Effective computed hard permission set after intersecting all applicable allow lists
/// and subtracting all deny rules (deny always wins).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectivePermissions {
    pub allow_countries: Option<BTreeSet<String>>,
    pub deny_countries: BTreeSet<String>,
    pub allow_nodes: Option<BTreeSet<String>>,
    pub deny_nodes: BTreeSet<String>,
    pub allow_exits: Option<BTreeSet<String>>,
    pub deny_exits: BTreeSet<String>,
    pub local_bridge_allowed: bool,
    pub ipv6_allowed: bool,
    pub country_failover_allowed: bool,
}

impl EffectivePermissions {
    pub fn compute<'a>(scopes: impl IntoIterator<Item = &'a ScopePolicy>) -> Self {
        let mut allow_countries: Option<BTreeSet<String>> = None;
        let mut deny_countries = BTreeSet::new();
        let mut allow_nodes: Option<BTreeSet<String>> = None;
        let mut deny_nodes = BTreeSet::new();
        let mut allow_exits: Option<BTreeSet<String>> = None;
        let mut deny_exits = BTreeSet::new();

        let mut local_allow: Option<bool> = None;
        let mut local_deny = false;
        let mut ipv6_allow: Option<bool> = None;
        let mut ipv6_deny = false;
        let mut failover_allow: Option<bool> = None;
        let mut failover_deny = false;

        let intersect = |acc: &mut Option<BTreeSet<String>>, next: &BTreeSet<String>| match acc {
            None => *acc = Some(next.clone()),
            Some(existing) => {
                existing.retain(|item| next.contains(item));
            }
        };

        for s in scopes {
            if let Some(ref ac) = s.allow_countries {
                intersect(&mut allow_countries, ac);
            }
            deny_countries.extend(s.deny_countries.iter().cloned());

            if let Some(ref an) = s.allow_nodes {
                intersect(&mut allow_nodes, an);
            }
            deny_nodes.extend(s.deny_nodes.iter().cloned());

            if let Some(ref ae) = s.allow_exits {
                intersect(&mut allow_exits, ae);
            }
            deny_exits.extend(s.deny_exits.iter().cloned());

            if let Some(v) = s.allow_local_bridge {
                local_allow = Some(local_allow.map_or(v, |prev| prev && v));
            }
            if s.deny_local_bridge {
                local_deny = true;
            }

            if let Some(v) = s.allow_ipv6 {
                ipv6_allow = Some(ipv6_allow.map_or(v, |prev| prev && v));
            }
            if s.deny_ipv6 {
                ipv6_deny = true;
            }

            if let Some(v) = s.allow_country_failover {
                failover_allow = Some(failover_allow.map_or(v, |prev| prev && v));
            }
            if s.deny_country_failover {
                failover_deny = true;
            }
        }

        if let Some(ref mut ac) = allow_countries {
            ac.retain(|c| !deny_countries.contains(c));
        }
        if let Some(ref mut an) = allow_nodes {
            an.retain(|n| !deny_nodes.contains(n));
        }
        if let Some(ref mut ae) = allow_exits {
            ae.retain(|e| !deny_exits.contains(e));
        }

        Self {
            allow_countries,
            deny_countries,
            allow_nodes,
            deny_nodes,
            allow_exits,
            deny_exits,
            local_bridge_allowed: !local_deny && local_allow.unwrap_or(true),
            ipv6_allowed: !ipv6_deny && ipv6_allow.unwrap_or(false),
            country_failover_allowed: !failover_deny && failover_allow.unwrap_or(false),
        }
    }

    pub fn permits_exit(&self, ep: &ExitEndpoint) -> bool {
        if ep.is_local_bridge && !self.local_bridge_allowed {
            return false;
        }
        if self.deny_exits.contains(&ep.exit_id)
            || self.deny_nodes.contains(&ep.node_id)
            || self.deny_countries.contains(&ep.country)
        {
            return false;
        }
        if let Some(ref ae) = self.allow_exits
            && !ae.contains(&ep.exit_id)
        {
            return false;
        }
        if let Some(ref an) = self.allow_nodes
            && !an.contains(&ep.node_id)
        {
            return false;
        }
        if let Some(ref ac) = self.allow_countries
            && !ac.contains(&ep.country)
        {
            return false;
        }
        true
    }
}

/// Registered device/key (1:1 with an official AmneziaVPN WireGuard/AWG peer `/32`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientKey {
    pub key_id: String,
    pub user_id: String,
    pub groups: Vec<String>,
    pub client_ip: Ipv4Addr,
    /// Optional exact `/128` internal IPv6 address bound to this device/key (never widened to `/64`).
    pub client_ip6: Option<Ipv6Addr>,
    pub revoked: bool,
    /// Monotonically increasing permission generation for this key (default 1).
    /// Bumping `grant_generation` revokes all existing flows and queued packets from prior generations.
    pub grant_generation: u64,
}

/// Destination matcher for a personal routing rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DestMatcher {
    /// Exact protocol + destination port + IPv4 CIDR matcher (e.g. `tcp:198.51.100.10/32:443`).
    CidrProtoPort {
        cidr: Ipv4Cidr,
        proto: u8,
        dport: u16,
    },
    /// Exact protocol + destination port + IPv6 CIDR matcher (e.g. `tcp6:2001:db8:200::10/128:443`).
    CidrProtoPort6 {
        cidr: Ipv6Cidr,
        proto: u8,
        dport: u16,
    },
    /// Explicit DNS traffic matcher (port 53), optionally scoped to a specific resolver CIDR.
    Dns(Option<Ipv4Cidr>),
    /// Explicit IPv6 DNS traffic matcher (port 53), optionally scoped to a specific IPv6 resolver CIDR.
    Dns6(Option<Ipv6Cidr>),
    /// IPv4 CIDR prefix (longest-prefix match wins).
    Cidr(Ipv4Cidr),
    /// IPv6 CIDR prefix (longest-prefix match wins; exact `/128` wins over broader prefixes).
    Cidr6(Ipv6Cidr),
    /// Destination country ISO alpha-2 code (matched via supplied geo metadata or `geo_cidrs`).
    DestCountry(String),
    /// Destination whose geo country is `UNKNOWN` (not present in any known `geo_cidrs` prefix).
    UnknownGeo,
    /// Catch-all default rule for the key/user.
    Default,
}

/// Pinning / routing action for a matched destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteAction {
    /// Explicit DROP (always overrides allow rules of equal or lower specificity).
    Drop,
    /// Pin the entire chain `bridge_id -> node_id -> exit_id`.
    PinFullPath {
        bridge_id: String,
        node_id: String,
        exit_id: String,
    },
    /// Pin a specific exit ID (and its verified public IP).
    PinExitIp { exit_id: String },
    /// Pin a specific exit node (any eligible permitted exit IP on that node).
    PinNode { node_id: String },
    /// Pin a single country (any eligible permitted node/IP in that country; no cross-country switch).
    PinCountry { country: String },
    /// Ordered country list; cross-country failover requires BOTH `allow_auto_switch` and policy permission.
    PinCountryList {
        countries: Vec<String>,
        allow_auto_switch: bool,
    },
    /// Local bridge egress (e.g. direct RU exit on the bridge), never fails over to a remote node.
    PinLocalBridge { exit_id: String },
}

/// A personal routing preference/rule scoped to a specific key, a user, or global default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonalRule {
    pub key_id: Option<String>,
    pub user_id: Option<String>,
    pub matcher: DestMatcher,
    pub action: RouteAction,
}

/// Complete versioned routing policy snapshot published by the control plane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutingPolicySnapshot {
    /// Settings/preference version. Changing route preferences increments `version` only.
    pub version: u64,
    /// Global minimum accepted grant generation (default 1). Bumping invalidates all older grants.
    pub min_grant_generation: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub exits: BTreeMap<String, ExitEndpoint>,
    /// Destination-country CIDR prefixes (strictly separate from exit IP countries).
    pub geo_cidrs: BTreeMap<String, Vec<Ipv4Cidr>>,
    /// Destination-country IPv6 CIDR prefixes (strictly separate from exit IP countries).
    pub geo_cidrs6: BTreeMap<String, Vec<Ipv6Cidr>>,
    pub global_scope: ScopePolicy,
    pub group_scopes: BTreeMap<String, ScopePolicy>,
    pub user_scopes: BTreeMap<String, ScopePolicy>,
    pub key_scopes: BTreeMap<String, ScopePolicy>,
    pub keys: BTreeMap<String, ClientKey>,
    pub rules: Vec<PersonalRule>,
}

/// Structured drop reason when no permitted route exists or a grant is invalidated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyDropReason {
    PolicyExpired,
    PolicyUnavailable,
    PolicyCorrupt,
    PolicyRollbackRejected,
    PolicyCacheWriteFailed,
    UnknownOrRevokedKey,
    Ipv6Blocked,
    ExplicitDeny,
    NoMatchingRule,
    NoAllowedRoute,
    PinnedExitUnavailable,
    InvalidExitGeo,
    FlowRevoked,
    ExitBindingChanged,
    UnsupportedRule,
    AmbiguousRuleConflict,
}

impl PolicyDropReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolicyExpired => "policy_expired",
            Self::PolicyUnavailable => "policy_unavailable",
            Self::PolicyCorrupt => "policy_corrupt",
            Self::PolicyRollbackRejected => "policy_rollback_rejected",
            Self::PolicyCacheWriteFailed => "policy_cache_write_failed",
            Self::UnknownOrRevokedKey => "unknown_or_revoked_key",
            Self::Ipv6Blocked => "ipv6_blocked",
            Self::ExplicitDeny => "explicit_deny",
            Self::NoMatchingRule => "no_matching_rule",
            Self::NoAllowedRoute => "no_allowed_route",
            Self::PinnedExitUnavailable => "pinned_exit_unavailable",
            Self::InvalidExitGeo => "invalid_exit_geo",
            Self::FlowRevoked => "flow_revoked",
            Self::ExitBindingChanged => "exit_binding_changed",
            Self::UnsupportedRule => "unsupported_rule",
            Self::AmbiguousRuleConflict => "ambiguous_rule_conflict",
        }
    }
}

/// Resolved route decision for a packet or flow preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteDecision {
    ForwardL3 {
        exit_id: String,
        node_id: String,
        bridge_id: String,
        tunnel_if: String,
        public_ip: Ipv4Addr,
        country: String,
        policy_version: u64,
        grant_generation: u64,
    },
    LocalBridge {
        exit_id: String,
        bridge_id: String,
        tunnel_if: String,
        public_ip: Ipv4Addr,
        country: String,
        policy_version: u64,
        grant_generation: u64,
    },
    Drop {
        reason: PolicyDropReason,
        policy_version: u64,
    },
}

/// Flow 5-tuple key for sticky exit binding across policy preference updates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub client_ip: Ipv4Addr,
    pub proto: u8,
    pub dst_ip: Ipv4Addr,
    pub sport: u16,
    pub dport: u16,
}

/// Query parameters for evaluating a personal route.
#[derive(Clone, Debug)]
pub struct RouteQuery<'a> {
    pub key_id: &'a str,
    pub dst_ip: Option<Ipv4Addr>,
    pub dst_country: Option<&'a str>,
    pub proto: u8,
    pub dport: u16,
    pub is_ipv6: bool,
    pub now_epoch_sec: u64,
}

/// Query parameters for evaluating a personal route for an inner IPv6 packet.
#[derive(Clone, Debug)]
pub struct RouteQueryV6<'a> {
    pub key_id: &'a str,
    pub dst_ip6: Ipv6Addr,
    pub dst_country: Option<&'a str>,
    pub proto: u8,
    pub dport: u16,
    pub now_epoch_sec: u64,
}

/// Factual active flow binding pinning device/key, internal IP, full path, public exit IP,
/// permission generation, and expiration time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowBinding {
    pub key_id: String,
    pub user_id: String,
    pub client_ip: Ipv4Addr,
    pub flow: FlowKey,
    pub bridge_id: String,
    pub node_id: String,
    pub exit_id: String,
    pub tunnel_if: String,
    pub public_ip: Ipv4Addr,
    pub country: String,
    pub policy_version: u64,
    pub grant_generation: u64,
    pub expires_at: u64,
}

/// Authorization token attached to a packet waiting inside a managed TX scheduler queue
/// or verified on the exit node before releasing traffic to the external network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedPacketGrant {
    pub key_id: String,
    pub user_id: String,
    pub client_ip: Ipv4Addr,
    pub client_ip6: Option<Ipv6Addr>,
    pub bridge_id: String,
    pub node_id: String,
    pub exit_id: String,
    pub tunnel_if: String,
    pub public_ip: Ipv4Addr,
    pub public_ip6: Option<Ipv6Addr>,
    pub is_ipv6: bool,
    pub country: String,
    pub grant_generation: u64,
    pub expires_at: u64,
}

impl From<&FlowBinding> for QueuedPacketGrant {
    fn from(b: &FlowBinding) -> Self {
        Self {
            key_id: b.key_id.clone(),
            user_id: b.user_id.clone(),
            client_ip: b.client_ip,
            client_ip6: None,
            bridge_id: b.bridge_id.clone(),
            node_id: b.node_id.clone(),
            exit_id: b.exit_id.clone(),
            tunnel_if: b.tunnel_if.clone(),
            public_ip: b.public_ip,
            public_ip6: None,
            is_ipv6: false,
            country: b.country.clone(),
            grant_generation: b.grant_generation,
            expires_at: b.expires_at,
        }
    }
}

/// Managed scheduler queue that re-verifies every queued packet's grant right before dequeue,
/// dropping revoked, expired, or IP-drifted packets without affecting other valid users.
#[derive(Debug)]
pub struct GrantQueueGate<T> {
    queue: VecDeque<(QueuedPacketGrant, T)>,
    dropped_on_dequeue: u64,
}

impl<T> Default for GrantQueueGate<T> {
    fn default() -> Self {
        Self {
            queue: VecDeque::new(),
            dropped_on_dequeue: 0,
        }
    }
}

impl<T> GrantQueueGate<T> {
    pub fn enqueue(&mut self, grant: QueuedPacketGrant, item: T) {
        self.queue.push_back((grant, item));
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn dropped_on_dequeue(&self) -> u64 {
        self.dropped_on_dequeue
    }

    /// Dequeues the next packet whose grant is STILL valid under `snapshot` at `now_epoch_sec`.
    /// Any revoked, expired, or IP-changed entries ahead of it are dropped immediately.
    pub fn dequeue_valid(
        &mut self,
        snapshot: &RoutingPolicySnapshot,
        now_epoch_sec: u64,
    ) -> Option<(QueuedPacketGrant, T)> {
        while let Some((grant, item)) = self.queue.pop_front() {
            if snapshot.verify_queued_grant(&grant, now_epoch_sec).is_ok() {
                return Some((grant, item));
            }
            self.dropped_on_dequeue += 1;
        }
        None
    }

    /// Actively purges all currently queued packets whose grants are no longer valid.
    pub fn purge_invalid(&mut self, snapshot: &RoutingPolicySnapshot, now_epoch_sec: u64) -> usize {
        let before = self.queue.len();
        self.queue
            .retain(|(grant, _)| snapshot.verify_queued_grant(grant, now_epoch_sec).is_ok());
        let removed = before - self.queue.len();
        self.dropped_on_dequeue += removed as u64;
        removed
    }
}

/// Stateful flow binding table ensuring active flows preserve their factual exit IP across
/// preference updates (`policy_version` bump), while revocations (`grant_generation` bump),
/// inventory IP changes (`ExitBindingChanged`), internal IP owner changes, explicit denies,
/// or TTL expiration terminate existing flows immediately.
#[derive(Default, Debug)]
pub struct FlowBindingTable {
    bindings: HashMap<FlowKey, FlowBinding>,
}

impl FlowBindingTable {
    pub fn get(&self, flow: &FlowKey) -> Option<&FlowBinding> {
        self.bindings.get(flow)
    }

    pub fn active_count(&self) -> usize {
        self.bindings.len()
    }

    pub fn resolve_sticky(
        &mut self,
        snapshot: &RoutingPolicySnapshot,
        flow: FlowKey,
        query: &RouteQuery<'_>,
    ) -> RouteDecision {
        if let Some(binding) = self.bindings.get(&flow).cloned() {
            let grant = QueuedPacketGrant::from(&binding);
            if let Err(reason) = snapshot.verify_queued_grant(&grant, query.now_epoch_sec) {
                self.bindings.remove(&flow);
                return RouteDecision::Drop {
                    reason,
                    policy_version: snapshot.version,
                };
            }
            if query.key_id != binding.key_id {
                self.bindings.remove(&flow);
                return RouteDecision::Drop {
                    reason: PolicyDropReason::FlowRevoked,
                    policy_version: snapshot.version,
                };
            }
            if query.is_ipv6 {
                let perms = snapshot.effective_permissions(&snapshot.keys[&binding.key_id]);
                if !perms.ipv6_allowed {
                    self.bindings.remove(&flow);
                    return RouteDecision::Drop {
                        reason: PolicyDropReason::Ipv6Blocked,
                        policy_version: snapshot.version,
                    };
                }
            }
            // An explicit destination-level DROP rule terminates existing flows immediately.
            if snapshot.matches_explicit_drop(query) {
                self.bindings.remove(&flow);
                return RouteDecision::Drop {
                    reason: PolicyDropReason::ExplicitDeny,
                    policy_version: snapshot.version,
                };
            }

            let ep = &snapshot.exits[&binding.exit_id];
            // Refresh expiration from the newly validated snapshot while keeping original
            // factual exit binding and grant generation intact.
            if let Some(slot) = self.bindings.get_mut(&flow) {
                slot.policy_version = snapshot.version;
                slot.expires_at = snapshot.expires_at;
            }
            return endpoint_to_decision(ep, snapshot.version, binding.grant_generation);
        }

        let decision = snapshot.resolve(query);
        if let Some(key) = snapshot.keys.get(query.key_id) {
            match &decision {
                RouteDecision::ForwardL3 {
                    exit_id,
                    node_id,
                    bridge_id,
                    tunnel_if,
                    public_ip,
                    country,
                    policy_version,
                    grant_generation,
                } => {
                    self.bindings.insert(
                        flow,
                        FlowBinding {
                            key_id: key.key_id.clone(),
                            user_id: key.user_id.clone(),
                            client_ip: key.client_ip,
                            flow,
                            bridge_id: bridge_id.clone(),
                            node_id: node_id.clone(),
                            exit_id: exit_id.clone(),
                            tunnel_if: tunnel_if.clone(),
                            public_ip: *public_ip,
                            country: country.clone(),
                            policy_version: *policy_version,
                            grant_generation: *grant_generation,
                            expires_at: snapshot.expires_at,
                        },
                    );
                }
                RouteDecision::LocalBridge {
                    exit_id,
                    bridge_id,
                    tunnel_if,
                    public_ip,
                    country,
                    policy_version,
                    grant_generation,
                } => {
                    let node_id = snapshot
                        .exits
                        .get(exit_id)
                        .map(|e| e.node_id.clone())
                        .unwrap_or_else(|| bridge_id.clone());
                    self.bindings.insert(
                        flow,
                        FlowBinding {
                            key_id: key.key_id.clone(),
                            user_id: key.user_id.clone(),
                            client_ip: key.client_ip,
                            flow,
                            bridge_id: bridge_id.clone(),
                            node_id,
                            exit_id: exit_id.clone(),
                            tunnel_if: tunnel_if.clone(),
                            public_ip: *public_ip,
                            country: country.clone(),
                            policy_version: *policy_version,
                            grant_generation: *grant_generation,
                            expires_at: snapshot.expires_at,
                        },
                    );
                }
                RouteDecision::Drop { .. } => {}
            }
        }
        decision
    }
}

fn endpoint_to_decision(ep: &ExitEndpoint, version: u64, grant_generation: u64) -> RouteDecision {
    if ep.is_local_bridge {
        RouteDecision::LocalBridge {
            exit_id: ep.exit_id.clone(),
            bridge_id: ep.bridge_id.clone(),
            tunnel_if: ep.tunnel_if.clone(),
            public_ip: ep.public_ip,
            country: ep.country.clone(),
            policy_version: version,
            grant_generation,
        }
    } else {
        RouteDecision::ForwardL3 {
            exit_id: ep.exit_id.clone(),
            node_id: ep.node_id.clone(),
            bridge_id: ep.bridge_id.clone(),
            tunnel_if: ep.tunnel_if.clone(),
            public_ip: ep.public_ip,
            country: ep.country.clone(),
            policy_version: version,
            grant_generation,
        }
    }
}

impl RoutingPolicySnapshot {
    /// Computes the effective grant generation for a `(key, exit)` pair.
    pub fn effective_grant_generation(&self, key: &ClientKey, ep: &ExitEndpoint) -> u64 {
        self.min_grant_generation
            .max(key.grant_generation)
            .max(ep.grant_generation)
    }

    /// Resolves destination country from explicit query metadata or loaded `geo_cidrs`
    /// (longest-prefix match across all destination-country CIDR prefixes).
    pub fn resolve_dst_country<'a>(&'a self, query: &'a RouteQuery<'a>) -> Option<&'a str> {
        if let Some(cc) = query.dst_country {
            return Some(cc);
        }
        let ip = query.dst_ip?;
        let mut best: Option<(u8, &'a str)> = None;
        for (cc, cidrs) in &self.geo_cidrs {
            for c in cidrs {
                if c.contains(ip) && best.is_none_or(|(best_len, _)| c.prefix_len() > best_len) {
                    best = Some((c.prefix_len(), cc.as_str()));
                }
            }
        }
        best.map(|(_, cc)| cc)
    }

    /// Resolves destination country for an IPv6 destination from explicit metadata or `geo_cidrs6`.
    pub fn resolve_dst_country_v6<'a>(&'a self, query: &'a RouteQueryV6<'a>) -> Option<&'a str> {
        if let Some(cc) = query.dst_country {
            return Some(cc);
        }
        let mut best: Option<(u8, &'a str)> = None;
        for (cc, cidrs) in &self.geo_cidrs6 {
            for c in cidrs {
                if c.contains(query.dst_ip6)
                    && best.is_none_or(|(best_len, _)| c.prefix_len() > best_len)
                {
                    best = Some((c.prefix_len(), cc.as_str()));
                }
            }
        }
        best.map(|(_, cc)| cc)
    }

    /// Validates a snapshot before publishing or applying to kernel routing/nftables.
    /// Rejects unsupported destination-country rules, duplicate active internal client IPs,
    /// invalid TTL windows, and ambiguous equal-specificity non-Drop conflicts.
    pub fn validate_for_publish(&self) -> Result<(), (PolicyDropReason, String)> {
        if self.expires_at < self.issued_at {
            return Err((
                PolicyDropReason::PolicyCorrupt,
                format!(
                    "expires_at ({}) < issued_at ({})",
                    self.expires_at, self.issued_at
                ),
            ));
        }

        // Enforce unique client_ip and client_ip6 (/128) ownership across active keys.
        let mut ip_owners: HashMap<Ipv4Addr, &str> = HashMap::new();
        let mut ip6_owners: HashMap<Ipv6Addr, &str> = HashMap::new();
        for key in self.keys.values() {
            if key.revoked {
                continue;
            }
            if let Some(prev) = ip_owners.insert(key.client_ip, key.key_id.as_str()) {
                return Err((
                    PolicyDropReason::PolicyCorrupt,
                    format!(
                        "duplicate active client_ip {} owned by '{}' and '{}'",
                        key.client_ip, prev, key.key_id
                    ),
                ));
            }
            if let Some(c6) = key.client_ip6
                && let Some(prev) = ip6_owners.insert(c6, key.key_id.as_str())
            {
                return Err((
                    PolicyDropReason::PolicyCorrupt,
                    format!(
                        "duplicate active client_ip6 {} owned by '{}' and '{}'",
                        c6, prev, key.key_id
                    ),
                ));
            }
        }

        // Every DestCountry(cc) rule MUST have destination-country CIDR prefixes loaded in geo_cidrs or geo_cidrs6.
        for rule in &self.rules {
            if let DestMatcher::DestCountry(ref cc) = rule.matcher
                && self.geo_cidrs.get(cc).is_none_or(|v| v.is_empty())
                && self.geo_cidrs6.get(cc).is_none_or(|v| v.is_empty())
            {
                return Err((
                    PolicyDropReason::UnsupportedRule,
                    format!(
                        "destination country rule 'country:{cc}' has no geo_cidr prefixes in snapshot"
                    ),
                ));
            }
        }

        // Detect ambiguous conflicting non-Drop rules with identical scope and matcher.
        for (idx, a) in self.rules.iter().enumerate() {
            if matches!(a.action, RouteAction::Drop) {
                continue;
            }
            for b in &self.rules[idx + 1..] {
                if matches!(b.action, RouteAction::Drop) {
                    continue;
                }
                if a.key_id == b.key_id
                    && a.user_id == b.user_id
                    && a.matcher == b.matcher
                    && a.action != b.action
                {
                    return Err((
                        PolicyDropReason::AmbiguousRuleConflict,
                        format!(
                            "conflicting non-Drop rules at equal specificity for matcher {:?}: {:?} vs {:?}",
                            a.matcher, a.action, b.action
                        ),
                    ));
                }
            }
        }

        Ok(())
    }

    /// Independent Check #1 (before dequeueing from the last managed queue):
    /// Verifies that a queued packet's grant has not expired, its key/owner/generation have not
    /// been revoked or reassigned, and its factual exit IP/path have not drifted in inventory.
    pub fn verify_queued_grant(
        &self,
        grant: &QueuedPacketGrant,
        now_epoch_sec: u64,
    ) -> Result<(), PolicyDropReason> {
        if now_epoch_sec > grant.expires_at || now_epoch_sec > self.expires_at {
            return Err(PolicyDropReason::PolicyExpired);
        }
        if self.min_grant_generation > grant.grant_generation {
            return Err(PolicyDropReason::FlowRevoked);
        }
        let Some(key) = self.keys.get(&grant.key_id) else {
            return Err(PolicyDropReason::UnknownOrRevokedKey);
        };
        if key.revoked
            || key.user_id != grant.user_id
            || key.client_ip != grant.client_ip
            || (grant.is_ipv6 && key.client_ip6 != grant.client_ip6)
            || key.grant_generation > grant.grant_generation
        {
            return Err(PolicyDropReason::FlowRevoked);
        }
        let Some(ep) = self.exits.get(&grant.exit_id) else {
            return Err(PolicyDropReason::PinnedExitUnavailable);
        };
        if ep.public_ip != grant.public_ip
            || (grant.is_ipv6 && (ep.public_ip6.is_none() || ep.public_ip6 != grant.public_ip6))
            || ep.node_id != grant.node_id
            || ep.bridge_id != grant.bridge_id
            || ep.country != grant.country
            || ep.tunnel_if != grant.tunnel_if
        {
            return Err(PolicyDropReason::ExitBindingChanged);
        }
        if ep.grant_generation > grant.grant_generation {
            return Err(PolicyDropReason::FlowRevoked);
        }
        if !ep.is_eligible_for_strict_routing() {
            return Err(PolicyDropReason::PinnedExitUnavailable);
        }
        let perms = self.effective_permissions(key);
        if grant.is_ipv6 && !perms.ipv6_allowed {
            return Err(PolicyDropReason::Ipv6Blocked);
        }
        if !perms.permits_exit(ep) {
            return Err(PolicyDropReason::FlowRevoked);
        }
        Ok(())
    }

    /// Independent Check #2 (on exit node right before releasing packet to external network):
    /// Verifies the queued grant AND asserts that the node's actual SNAT/egress IP matches
    /// the pinned `grant.public_ip` exactly.
    pub fn verify_egress_release(
        &self,
        grant: &QueuedPacketGrant,
        actual_egress_ip: Ipv4Addr,
        now_epoch_sec: u64,
    ) -> Result<(), PolicyDropReason> {
        self.verify_queued_grant(grant, now_epoch_sec)?;
        if actual_egress_ip != grant.public_ip {
            return Err(PolicyDropReason::ExitBindingChanged);
        }
        Ok(())
    }

    /// Independent Check #2 for inner IPv6 packets: verifies exact `/128` public IPv6 exit match.
    pub fn verify_egress_release_v6(
        &self,
        grant: &QueuedPacketGrant,
        actual_egress_ip6: Ipv6Addr,
        now_epoch_sec: u64,
    ) -> Result<(), PolicyDropReason> {
        if !grant.is_ipv6 {
            return Err(PolicyDropReason::Ipv6Blocked);
        }
        self.verify_queued_grant(grant, now_epoch_sec)?;
        if grant.public_ip6 != Some(actual_egress_ip6) {
            return Err(PolicyDropReason::ExitBindingChanged);
        }
        Ok(())
    }

    /// Groups all exits in the inventory as `country -> node_id -> Vec<&ExitEndpoint>`.
    pub fn grouped_by_country(&self) -> BTreeMap<String, BTreeMap<String, Vec<&ExitEndpoint>>> {
        let mut grouped: BTreeMap<String, BTreeMap<String, Vec<&ExitEndpoint>>> = BTreeMap::new();
        for ep in self.exits.values() {
            grouped
                .entry(ep.country.clone())
                .or_default()
                .entry(ep.node_id.clone())
                .or_default()
                .push(ep);
        }
        grouped
    }

    /// Computes effective hard permissions for `key` by intersecting global, group, user, and key
    /// allow lists and subtracting all deny rules.
    pub fn effective_permissions(&self, key: &ClientKey) -> EffectivePermissions {
        let mut scopes: Vec<&ScopePolicy> = vec![&self.global_scope];
        for g in &key.groups {
            if let Some(gs) = self.group_scopes.get(g) {
                scopes.push(gs);
            }
        }
        if let Some(us) = self.user_scopes.get(&key.user_id) {
            scopes.push(us);
        }
        if let Some(ks) = self.key_scopes.get(&key.key_id) {
            scopes.push(ks);
        }
        EffectivePermissions::compute(scopes)
    }

    fn collect_matching_rules<'a>(
        &'a self,
        key: &ClientKey,
        query: &'a RouteQuery<'a>,
    ) -> Vec<((u16, u8, u8), &'a PersonalRule)> {
        let is_dns = query.dport == 53 && matches!(query.proto, 6 | 17);
        let eff_dst_country = self.resolve_dst_country(query);
        let mut matched: Vec<((u16, u8, u8), &PersonalRule)> = Vec::new();
        for rule in &self.rules {
            let scope_pri = match (&rule.key_id, &rule.user_id) {
                (Some(k), _) if k == &key.key_id => 2u8,
                (None, Some(u)) if u == &key.user_id => 1u8,
                (None, None) => 0u8,
                _ => continue,
            };

            let spec: Option<u16> = match &rule.matcher {
                DestMatcher::CidrProtoPort { cidr, proto, dport } => {
                    if query.proto == *proto
                        && query.dport == *dport
                        && query.dst_ip.is_some_and(|ip| cidr.contains(ip))
                    {
                        Some(600 + u16::from(cidr.prefix_len()))
                    } else {
                        None
                    }
                }
                DestMatcher::Dns(opt_cidr) => {
                    if !is_dns {
                        None
                    } else {
                        match (opt_cidr, query.dst_ip) {
                            (Some(c), Some(ip)) if c.contains(ip) => {
                                Some(500 + u16::from(c.prefix_len()))
                            }
                            (Some(_), _) => None,
                            (None, _) => Some(450),
                        }
                    }
                }
                DestMatcher::Cidr(c) => match query.dst_ip {
                    Some(ip) if c.contains(ip) => Some(300 + u16::from(c.prefix_len())),
                    _ => None,
                },
                DestMatcher::CidrProtoPort6 { .. }
                | DestMatcher::Dns6(_)
                | DestMatcher::Cidr6(_) => None,
                DestMatcher::DestCountry(cc) => match eff_dst_country {
                    Some(qcc) if qcc.eq_ignore_ascii_case(cc) => Some(200),
                    _ => None,
                },
                DestMatcher::UnknownGeo => match eff_dst_country {
                    None => Some(150),
                    Some(c) if c.eq_ignore_ascii_case("UNKNOWN") => Some(150),
                    _ => None,
                },
                DestMatcher::Default => Some(100),
            };

            if let Some(s) = spec {
                let is_deny = u8::from(matches!(rule.action, RouteAction::Drop));
                matched.push(((s, is_deny, scope_pri), rule));
            }
        }
        matched
    }

    /// Returns `true` if the highest-specificity matching rule for `query` is an explicit `Drop`.
    pub fn matches_explicit_drop(&self, query: &RouteQuery<'_>) -> bool {
        let Some(key) = self.keys.get(query.key_id) else {
            return true;
        };
        let mut matched = self.collect_matching_rules(key, query);
        if matched.is_empty() {
            return false;
        }
        matched.sort_by_key(|a| std::cmp::Reverse(a.0));
        let top_spec = matched[0].0.0;
        matched
            .iter()
            .any(|((s, _, _), r)| *s == top_spec && matches!(r.action, RouteAction::Drop))
    }

    /// Evaluates the personal route for `query`. Fail-closed on every error/missing/outage/conflict case.
    pub fn resolve(&self, query: &RouteQuery<'_>) -> RouteDecision {
        let drop_with = |reason: PolicyDropReason| RouteDecision::Drop {
            reason,
            policy_version: self.version,
        };

        if query.now_epoch_sec > self.expires_at {
            return drop_with(PolicyDropReason::PolicyExpired);
        }
        let Some(key) = self.keys.get(query.key_id) else {
            return drop_with(PolicyDropReason::UnknownOrRevokedKey);
        };
        if key.revoked {
            return drop_with(PolicyDropReason::UnknownOrRevokedKey);
        }

        let perms = self.effective_permissions(key);
        if query.is_ipv6 && !perms.ipv6_allowed {
            return drop_with(PolicyDropReason::Ipv6Blocked);
        }

        let mut matched = self.collect_matching_rules(key, query);
        if matched.is_empty() {
            return drop_with(PolicyDropReason::NoMatchingRule);
        }

        matched.sort_by_key(|a| std::cmp::Reverse(a.0));
        let top_spec = matched[0].0.0;
        if matched
            .iter()
            .any(|((s, _, _), r)| *s == top_spec && matches!(r.action, RouteAction::Drop))
        {
            return drop_with(PolicyDropReason::ExplicitDeny);
        }

        let top_scope_pri = matched
            .iter()
            .filter(|((s, _, _), _)| *s == top_spec)
            .map(|((_, _, sp), _)| *sp)
            .max()
            .unwrap();
        let winners: Vec<&PersonalRule> = matched
            .iter()
            .filter(|((s, _, sp), _)| *s == top_spec && *sp == top_scope_pri)
            .map(|(_, r)| *r)
            .collect();

        // Equal specificity + equal scope with conflicting non-Drop actions MUST NOT depend on
        // rule order; fail closed deterministically.
        let first_action = &winners[0].action;
        if winners.iter().any(|r| &r.action != first_action) {
            return drop_with(PolicyDropReason::AmbiguousRuleConflict);
        }

        self.apply_action(key, first_action, &perms, query.is_ipv6)
    }

    fn collect_matching_rules_v6<'a>(
        &'a self,
        key: &ClientKey,
        query: &'a RouteQueryV6<'a>,
    ) -> Vec<((u16, u8, u8), &'a PersonalRule)> {
        let is_dns = query.dport == 53 && matches!(query.proto, 6 | 17);
        let eff_dst_country = self.resolve_dst_country_v6(query);
        let mut matched: Vec<((u16, u8, u8), &PersonalRule)> = Vec::new();
        for rule in &self.rules {
            let scope_pri = match (&rule.key_id, &rule.user_id) {
                (Some(k), _) if k == &key.key_id => 2u8,
                (None, Some(u)) if u == &key.user_id => 1u8,
                (None, None) => 0u8,
                _ => continue,
            };

            let spec: Option<u16> = match &rule.matcher {
                DestMatcher::CidrProtoPort6 { cidr, proto, dport } => {
                    if query.proto == *proto
                        && query.dport == *dport
                        && cidr.contains(query.dst_ip6)
                    {
                        Some(700 + u16::from(cidr.prefix_len()))
                    } else {
                        None
                    }
                }
                DestMatcher::Dns6(opt_cidr) => {
                    if !is_dns {
                        None
                    } else {
                        match opt_cidr {
                            Some(c) if c.contains(query.dst_ip6) => {
                                Some(500 + u16::from(c.prefix_len()))
                            }
                            Some(_) => None,
                            None => Some(450),
                        }
                    }
                }
                DestMatcher::Cidr6(c) => {
                    if c.contains(query.dst_ip6) {
                        Some(300 + u16::from(c.prefix_len()))
                    } else {
                        None
                    }
                }
                DestMatcher::CidrProtoPort { .. } | DestMatcher::Dns(_) | DestMatcher::Cidr(_) => {
                    None
                }
                DestMatcher::DestCountry(cc) => match eff_dst_country {
                    Some(qcc) if qcc.eq_ignore_ascii_case(cc) => Some(200),
                    _ => None,
                },
                DestMatcher::UnknownGeo => match eff_dst_country {
                    None => Some(150),
                    Some(c) if c.eq_ignore_ascii_case("UNKNOWN") => Some(150),
                    _ => None,
                },
                DestMatcher::Default => Some(100),
            };

            if let Some(s) = spec {
                let is_deny = u8::from(matches!(rule.action, RouteAction::Drop));
                matched.push(((s, is_deny, scope_pri), rule));
            }
        }
        matched
    }

    /// Evaluates the personal route for an inner IPv6 packet. Fail-closed unless `allow_ipv6=true`,
    /// an exact `/128` client key exists, and the chosen exit has a verified `public_ip6`.
    pub fn resolve_v6(&self, query: &RouteQueryV6<'_>) -> RouteDecision {
        let drop_with = |reason: PolicyDropReason| RouteDecision::Drop {
            reason,
            policy_version: self.version,
        };
        if query.now_epoch_sec > self.expires_at {
            return drop_with(PolicyDropReason::PolicyExpired);
        }
        let Some(key) = self.keys.get(query.key_id) else {
            return drop_with(PolicyDropReason::UnknownOrRevokedKey);
        };
        if key.revoked || key.client_ip6.is_none() {
            return drop_with(PolicyDropReason::UnknownOrRevokedKey);
        }
        let perms = self.effective_permissions(key);
        if !perms.ipv6_allowed {
            return drop_with(PolicyDropReason::Ipv6Blocked);
        }
        let mut matched = self.collect_matching_rules_v6(key, query);
        if matched.is_empty() {
            return drop_with(PolicyDropReason::NoMatchingRule);
        }
        matched.sort_by_key(|a| std::cmp::Reverse(a.0));
        let top_spec = matched[0].0.0;
        if matched
            .iter()
            .any(|((s, _, _), r)| *s == top_spec && matches!(r.action, RouteAction::Drop))
        {
            return drop_with(PolicyDropReason::ExplicitDeny);
        }
        let top_scope_pri = matched
            .iter()
            .filter(|((s, _, _), _)| *s == top_spec)
            .map(|((_, _, sp), _)| *sp)
            .max()
            .unwrap();
        let winners: Vec<&PersonalRule> = matched
            .iter()
            .filter(|((s, _, sp), _)| *s == top_spec && *sp == top_scope_pri)
            .map(|(_, r)| *r)
            .collect();
        let first_action = &winners[0].action;
        if winners.iter().any(|r| &r.action != first_action) {
            return drop_with(PolicyDropReason::AmbiguousRuleConflict);
        }
        self.apply_action(key, first_action, &perms, true)
    }

    fn apply_action(
        &self,
        key: &ClientKey,
        action: &RouteAction,
        perms: &EffectivePermissions,
        require_ipv6_exit: bool,
    ) -> RouteDecision {
        let drop_with = |reason: PolicyDropReason| RouteDecision::Drop {
            reason,
            policy_version: self.version,
        };
        let decide = |ep: &ExitEndpoint| {
            if require_ipv6_exit && ep.public_ip6.is_none() {
                return drop_with(PolicyDropReason::Ipv6Blocked);
            }
            endpoint_to_decision(ep, self.version, self.effective_grant_generation(key, ep))
        };

        match action {
            RouteAction::Drop => drop_with(PolicyDropReason::ExplicitDeny),
            RouteAction::PinFullPath {
                bridge_id,
                node_id,
                exit_id,
            } => {
                let Some(ep) = self.exits.get(exit_id) else {
                    return drop_with(PolicyDropReason::PinnedExitUnavailable);
                };
                if ep.bridge_id != *bridge_id || ep.node_id != *node_id || ep.is_local_bridge {
                    return drop_with(PolicyDropReason::PinnedExitUnavailable);
                }
                if !perms.permits_exit(ep) {
                    return drop_with(PolicyDropReason::ExplicitDeny);
                }
                if ep.geo_status != GeoStatus::Verified {
                    return drop_with(PolicyDropReason::InvalidExitGeo);
                }
                if ep.status != ExitStatus::Healthy {
                    return drop_with(PolicyDropReason::PinnedExitUnavailable);
                }
                decide(ep)
            }
            RouteAction::PinExitIp { exit_id } => {
                let Some(ep) = self.exits.get(exit_id) else {
                    return drop_with(PolicyDropReason::PinnedExitUnavailable);
                };
                if ep.is_local_bridge {
                    return drop_with(PolicyDropReason::PinnedExitUnavailable);
                }
                if !perms.permits_exit(ep) {
                    return drop_with(PolicyDropReason::ExplicitDeny);
                }
                if ep.geo_status != GeoStatus::Verified {
                    return drop_with(PolicyDropReason::InvalidExitGeo);
                }
                if ep.status != ExitStatus::Healthy {
                    return drop_with(PolicyDropReason::PinnedExitUnavailable);
                }
                decide(ep)
            }
            RouteAction::PinNode { node_id } => {
                let candidates: Vec<&ExitEndpoint> = self
                    .exits
                    .values()
                    .filter(|ep| !ep.is_local_bridge && ep.node_id == *node_id)
                    .collect();
                if candidates.is_empty() {
                    return drop_with(PolicyDropReason::PinnedExitUnavailable);
                }
                let permitted: Vec<&ExitEndpoint> = candidates
                    .into_iter()
                    .filter(|ep| perms.permits_exit(ep))
                    .collect();
                if permitted.is_empty() {
                    return drop_with(PolicyDropReason::ExplicitDeny);
                }
                match permitted
                    .into_iter()
                    .find(|ep| ep.is_eligible_for_strict_routing())
                {
                    Some(ep) => decide(ep),
                    None => drop_with(PolicyDropReason::PinnedExitUnavailable),
                }
            }
            RouteAction::PinCountry { country } => {
                let cc = country.to_ascii_uppercase();
                let candidates: Vec<&ExitEndpoint> = self
                    .exits
                    .values()
                    .filter(|ep| !ep.is_local_bridge && ep.country == cc)
                    .collect();
                let permitted: Vec<&ExitEndpoint> = candidates
                    .into_iter()
                    .filter(|ep| perms.permits_exit(ep))
                    .collect();
                if permitted.is_empty() {
                    return drop_with(PolicyDropReason::NoAllowedRoute);
                }
                match permitted
                    .into_iter()
                    .find(|ep| ep.is_eligible_for_strict_routing())
                {
                    Some(ep) => decide(ep),
                    None => drop_with(PolicyDropReason::PinnedExitUnavailable),
                }
            }
            RouteAction::PinCountryList {
                countries,
                allow_auto_switch,
            } => {
                if countries.is_empty() {
                    return drop_with(PolicyDropReason::NoAllowedRoute);
                }
                let can_failover = *allow_auto_switch && perms.country_failover_allowed;
                let limit = if can_failover { countries.len() } else { 1 };
                let mut saw_permitted = false;
                for country in countries.iter().take(limit) {
                    let cc = country.to_ascii_uppercase();
                    let permitted: Vec<&ExitEndpoint> = self
                        .exits
                        .values()
                        .filter(|ep| {
                            !ep.is_local_bridge && ep.country == cc && perms.permits_exit(ep)
                        })
                        .collect();
                    if !permitted.is_empty() {
                        saw_permitted = true;
                        if let Some(ep) = permitted
                            .into_iter()
                            .find(|ep| ep.is_eligible_for_strict_routing())
                        {
                            return decide(ep);
                        }
                    }
                }
                if saw_permitted {
                    drop_with(PolicyDropReason::PinnedExitUnavailable)
                } else {
                    drop_with(PolicyDropReason::NoAllowedRoute)
                }
            }
            RouteAction::PinLocalBridge { exit_id } => {
                let Some(ep) = self.exits.get(exit_id) else {
                    return drop_with(PolicyDropReason::PinnedExitUnavailable);
                };
                if !ep.is_local_bridge {
                    return drop_with(PolicyDropReason::PinnedExitUnavailable);
                }
                if !perms.permits_exit(ep) {
                    return drop_with(PolicyDropReason::ExplicitDeny);
                }
                if ep.status != ExitStatus::Healthy {
                    return drop_with(PolicyDropReason::PinnedExitUnavailable);
                }
                decide(ep)
            }
        }
    }

    /// Parses a deterministic, zero-dependency policy snapshot text file.
    /// Any malformed line aborts parsing so a corrupt policy is never partially applied.
    pub fn parse_str(input: &str) -> io::Result<Self> {
        let mut version: Option<u64> = None;
        let mut min_grant_generation: u64 = 1;
        let mut issued_at: Option<u64> = None;
        let mut expires_at: Option<u64> = None;
        let mut exits = BTreeMap::new();
        let mut geo_cidrs: BTreeMap<String, Vec<Ipv4Cidr>> = BTreeMap::new();
        let mut geo_cidrs6: BTreeMap<String, Vec<Ipv6Cidr>> = BTreeMap::new();
        let mut global_scope = ScopePolicy::default();
        let mut group_scopes: BTreeMap<String, ScopePolicy> = BTreeMap::new();
        let mut user_scopes: BTreeMap<String, ScopePolicy> = BTreeMap::new();
        let mut key_scopes: BTreeMap<String, ScopePolicy> = BTreeMap::new();
        let mut keys = BTreeMap::new();
        let mut rules = Vec::new();

        for (line_no, raw_line) in input.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            let err = |msg: &str| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("policy line {}: {msg}", line_no + 1),
                )
            };
            let m = parse_kv(&parts[1..], line_no + 1)?;

            match parts[0] {
                "meta" => {
                    version = Some(
                        m.get("version")
                            .ok_or_else(|| err("meta missing version"))?
                            .parse()
                            .map_err(|_| err("invalid version"))?,
                    );
                    if let Some(mg) = m.get("min_grant_gen") {
                        min_grant_generation =
                            mg.parse().map_err(|_| err("invalid min_grant_gen"))?;
                        if min_grant_generation == 0 {
                            return Err(err("min_grant_gen must be >= 1"));
                        }
                    }
                    issued_at = Some(
                        m.get("issued_at")
                            .ok_or_else(|| err("meta missing issued_at"))?
                            .parse()
                            .map_err(|_| err("invalid issued_at"))?,
                    );
                    expires_at = Some(
                        m.get("expires_at")
                            .ok_or_else(|| err("meta missing expires_at"))?
                            .parse()
                            .map_err(|_| err("invalid expires_at"))?,
                    );
                }
                "geo_cidr" => {
                    let cc = m
                        .get("country")
                        .ok_or_else(|| err("geo_cidr missing country"))?
                        .to_ascii_uppercase();
                    let cidr_str = *m.get("cidr").ok_or_else(|| err("geo_cidr missing cidr"))?;
                    let cidr = Ipv4Cidr::parse(cidr_str)?;
                    let entry = geo_cidrs.entry(cc).or_default();
                    if !entry.contains(&cidr) {
                        entry.push(cidr);
                    }
                }
                "geo_cidr6" => {
                    let cc = m
                        .get("country")
                        .ok_or_else(|| err("geo_cidr6 missing country"))?
                        .to_ascii_uppercase();
                    let cidr_str = *m.get("cidr").ok_or_else(|| err("geo_cidr6 missing cidr"))?;
                    let cidr = Ipv6Cidr::parse(cidr_str)?;
                    let entry = geo_cidrs6.entry(cc).or_default();
                    if !entry.contains(&cidr) {
                        entry.push(cidr);
                    }
                }
                "exit" => {
                    let id = m
                        .get("id")
                        .ok_or_else(|| err("exit missing id"))?
                        .to_string();
                    let node_id = m
                        .get("node")
                        .ok_or_else(|| err("exit missing node"))?
                        .to_string();
                    let bridge_id = m
                        .get("bridge")
                        .ok_or_else(|| err("exit missing bridge"))?
                        .to_string();
                    let tunnel_if = m
                        .get("if")
                        .ok_or_else(|| err("exit missing if"))?
                        .to_string();
                    let public_ip: Ipv4Addr = m
                        .get("ip")
                        .ok_or_else(|| err("exit missing ip"))?
                        .parse()
                        .map_err(|_| err("invalid exit ip"))?;
                    let public_ip6: Option<Ipv6Addr> = match m.get("ip6") {
                        Some(v) => Some(v.parse().map_err(|_| err("invalid exit ip6"))?),
                        None => None,
                    };
                    let country = m
                        .get("country")
                        .ok_or_else(|| err("exit missing country"))?
                        .to_ascii_uppercase();
                    let geo_source = m.get("geo_source").copied().unwrap_or("panel").to_string();
                    let geo_status = match m.get("geo").copied().unwrap_or("verified") {
                        "verified" => GeoStatus::Verified,
                        "unknown" => GeoStatus::Unknown,
                        "conflict" => GeoStatus::Conflict,
                        "expired" => GeoStatus::Expired,
                        other => return Err(err(&format!("invalid geo status '{other}'"))),
                    };
                    let status = match m.get("status").copied().unwrap_or("healthy") {
                        "healthy" => ExitStatus::Healthy,
                        "degraded" => ExitStatus::Degraded,
                        "down" => ExitStatus::Down,
                        other => return Err(err(&format!("invalid exit status '{other}'"))),
                    };
                    let is_local_bridge = m.get("local").copied() == Some("true");
                    let grant_generation: u64 = match m.get("grant_gen") {
                        Some(v) => {
                            let parsed: u64 =
                                v.parse().map_err(|_| err("invalid exit grant_gen"))?;
                            if parsed == 0 {
                                return Err(err("exit grant_gen must be >= 1"));
                            }
                            parsed
                        }
                        None => 1,
                    };
                    exits.insert(
                        id.clone(),
                        ExitEndpoint {
                            exit_id: id,
                            node_id,
                            bridge_id,
                            tunnel_if,
                            public_ip,
                            public_ip6,
                            country,
                            geo_source,
                            geo_status,
                            status,
                            is_local_bridge,
                            grant_generation,
                        },
                    );
                }
                "scope" => {
                    let level = *m.get("level").ok_or_else(|| err("scope missing level"))?;
                    let id = *m.get("id").ok_or_else(|| err("scope missing id"))?;
                    let target = match level {
                        "global" => &mut global_scope,
                        "group" => group_scopes.entry(id.to_string()).or_default(),
                        "user" => user_scopes.entry(id.to_string()).or_default(),
                        "key" => key_scopes.entry(id.to_string()).or_default(),
                        other => return Err(err(&format!("invalid scope level '{other}'"))),
                    };
                    let parse_set = |val: &str, upper: bool| -> BTreeSet<String> {
                        val.split(',')
                            .filter(|s| !s.is_empty())
                            .map(|s| {
                                if upper {
                                    s.to_ascii_uppercase()
                                } else {
                                    s.to_string()
                                }
                            })
                            .collect()
                    };
                    if let Some(v) = m.get("allow_countries") {
                        target.allow_countries = Some(parse_set(v, true));
                    }
                    if let Some(v) = m.get("deny_countries") {
                        target.deny_countries.extend(parse_set(v, true));
                    }
                    if let Some(v) = m.get("allow_nodes") {
                        target.allow_nodes = Some(parse_set(v, false));
                    }
                    if let Some(v) = m.get("deny_nodes") {
                        target.deny_nodes.extend(parse_set(v, false));
                    }
                    if let Some(v) = m.get("allow_exits") {
                        target.allow_exits = Some(parse_set(v, false));
                    }
                    if let Some(v) = m.get("deny_exits") {
                        target.deny_exits.extend(parse_set(v, false));
                    }
                    if let Some(&v) = m.get("allow_local_bridge") {
                        target.allow_local_bridge = Some(v == "true");
                    }
                    if m.get("deny_local_bridge").copied() == Some("true") {
                        target.deny_local_bridge = true;
                    }
                    if let Some(&v) = m.get("allow_ipv6") {
                        target.allow_ipv6 = Some(v == "true");
                    }
                    if m.get("deny_ipv6").copied() == Some("true") {
                        target.deny_ipv6 = true;
                    }
                    if let Some(&v) = m.get("allow_country_failover") {
                        target.allow_country_failover = Some(v == "true");
                    }
                    if m.get("deny_country_failover").copied() == Some("true") {
                        target.deny_country_failover = true;
                    }
                }
                "key" => {
                    let key_id = m
                        .get("id")
                        .ok_or_else(|| err("key missing id"))?
                        .to_string();
                    let user_id = m
                        .get("user")
                        .ok_or_else(|| err("key missing user"))?
                        .to_string();
                    let groups = m
                        .get("groups")
                        .map(|g| {
                            g.split(',')
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let client_ip: Ipv4Addr = m
                        .get("client_ip")
                        .ok_or_else(|| err("key missing client_ip"))?
                        .parse()
                        .map_err(|_| err("invalid client_ip"))?;
                    let client_ip6: Option<Ipv6Addr> = match m.get("client_ip6") {
                        Some(v) => Some(v.parse().map_err(|_| err("invalid client_ip6"))?),
                        None => None,
                    };
                    let revoked = m.get("revoked").copied() == Some("true");
                    let grant_generation: u64 = match m.get("grant_gen") {
                        Some(v) => {
                            let parsed: u64 =
                                v.parse().map_err(|_| err("invalid key grant_gen"))?;
                            if parsed == 0 {
                                return Err(err("key grant_gen must be >= 1"));
                            }
                            parsed
                        }
                        None => 1,
                    };
                    keys.insert(
                        key_id.clone(),
                        ClientKey {
                            key_id,
                            user_id,
                            groups,
                            client_ip,
                            client_ip6,
                            revoked,
                            grant_generation,
                        },
                    );
                }
                "rule" => {
                    let key_id = m.get("key").map(|s| s.to_string());
                    let user_id = m.get("user").map(|s| s.to_string());
                    let match_str = *m.get("match").ok_or_else(|| err("rule missing match"))?;
                    let matcher = if match_str == "default" {
                        DestMatcher::Default
                    } else if match_str == "unknown_geo" {
                        DestMatcher::UnknownGeo
                    } else if match_str == "dns" {
                        DestMatcher::Dns(None)
                    } else if let Some(cidr_s) = match_str.strip_prefix("dns:") {
                        DestMatcher::Dns(Some(Ipv4Cidr::parse(cidr_s)?))
                    } else if match_str == "dns6" {
                        DestMatcher::Dns6(None)
                    } else if let Some(cidr_s) = match_str.strip_prefix("dns6:") {
                        DestMatcher::Dns6(Some(Ipv6Cidr::parse(cidr_s)?))
                    } else if let Some(rest) = match_str.strip_prefix("tcp6:") {
                        let (cidr_s, port_s) = rest
                            .rsplit_once(':')
                            .ok_or_else(|| err("tcp6 matcher requires tcp6:<cidr6>:<dport>"))?;
                        let dport: u16 = port_s.parse().map_err(|_| err("invalid tcp6 dport"))?;
                        if dport == 0 {
                            return Err(err("tcp6 dport must be >= 1"));
                        }
                        DestMatcher::CidrProtoPort6 {
                            cidr: Ipv6Cidr::parse(cidr_s)?,
                            proto: 6,
                            dport,
                        }
                    } else if let Some(rest) = match_str.strip_prefix("udp6:") {
                        let (cidr_s, port_s) = rest
                            .rsplit_once(':')
                            .ok_or_else(|| err("udp6 matcher requires udp6:<cidr6>:<dport>"))?;
                        let dport: u16 = port_s.parse().map_err(|_| err("invalid udp6 dport"))?;
                        if dport == 0 {
                            return Err(err("udp6 dport must be >= 1"));
                        }
                        DestMatcher::CidrProtoPort6 {
                            cidr: Ipv6Cidr::parse(cidr_s)?,
                            proto: 17,
                            dport,
                        }
                    } else if let Some(cidr_s) = match_str.strip_prefix("cidr6:") {
                        DestMatcher::Cidr6(Ipv6Cidr::parse(cidr_s)?)
                    } else if let Some(rest) = match_str.strip_prefix("tcp:") {
                        let (cidr_s, port_s) = rest
                            .rsplit_once(':')
                            .ok_or_else(|| err("tcp matcher requires tcp:<cidr>:<dport>"))?;
                        let dport: u16 = port_s.parse().map_err(|_| err("invalid tcp dport"))?;
                        if dport == 0 {
                            return Err(err("tcp dport must be >= 1"));
                        }
                        DestMatcher::CidrProtoPort {
                            cidr: Ipv4Cidr::parse(cidr_s)?,
                            proto: 6,
                            dport,
                        }
                    } else if let Some(rest) = match_str.strip_prefix("udp:") {
                        let (cidr_s, port_s) = rest
                            .rsplit_once(':')
                            .ok_or_else(|| err("udp matcher requires udp:<cidr>:<dport>"))?;
                        let dport: u16 = port_s.parse().map_err(|_| err("invalid udp dport"))?;
                        if dport == 0 {
                            return Err(err("udp dport must be >= 1"));
                        }
                        DestMatcher::CidrProtoPort {
                            cidr: Ipv4Cidr::parse(cidr_s)?,
                            proto: 17,
                            dport,
                        }
                    } else if let Some(cidr_s) = match_str.strip_prefix("cidr:") {
                        DestMatcher::Cidr(Ipv4Cidr::parse(cidr_s)?)
                    } else if let Some(cc) = match_str.strip_prefix("country:") {
                        DestMatcher::DestCountry(cc.to_ascii_uppercase())
                    } else {
                        return Err(err(&format!("invalid matcher '{match_str}'")));
                    };

                    let act_str = *m.get("action").ok_or_else(|| err("rule missing action"))?;
                    let action = if act_str == "drop" {
                        RouteAction::Drop
                    } else if let Some(eid) = act_str.strip_prefix("pin_ip:") {
                        RouteAction::PinExitIp {
                            exit_id: eid.to_string(),
                        }
                    } else if let Some(nid) = act_str.strip_prefix("pin_node:") {
                        RouteAction::PinNode {
                            node_id: nid.to_string(),
                        }
                    } else if let Some(cc) = act_str.strip_prefix("pin_country:") {
                        RouteAction::PinCountry {
                            country: cc.to_ascii_uppercase(),
                        }
                    } else if let Some(rest) = act_str.strip_prefix("pin_countries:") {
                        let countries: Vec<String> = rest
                            .split(',')
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_ascii_uppercase())
                            .collect();
                        let allow_auto_switch = m.get("auto_switch").copied() == Some("true");
                        RouteAction::PinCountryList {
                            countries,
                            allow_auto_switch,
                        }
                    } else if let Some(rest) = act_str.strip_prefix("pin_path:") {
                        let segs: Vec<&str> = rest.split('/').collect();
                        if segs.len() != 3 {
                            return Err(err("pin_path requires bridge/node/exit"));
                        }
                        RouteAction::PinFullPath {
                            bridge_id: segs[0].to_string(),
                            node_id: segs[1].to_string(),
                            exit_id: segs[2].to_string(),
                        }
                    } else if let Some(eid) = act_str.strip_prefix("pin_local:") {
                        RouteAction::PinLocalBridge {
                            exit_id: eid.to_string(),
                        }
                    } else {
                        return Err(err(&format!("invalid action '{act_str}'")));
                    };

                    rules.push(PersonalRule {
                        key_id,
                        user_id,
                        matcher,
                        action,
                    });
                }
                other => return Err(err(&format!("unknown directive '{other}'"))),
            }
        }

        Ok(Self {
            version: version.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "policy missing meta version")
            })?,
            min_grant_generation,
            issued_at: issued_at.unwrap_or(0),
            expires_at: expires_at.unwrap_or(0),
            exits,
            geo_cidrs,
            geo_cidrs6,
            global_scope,
            group_scopes,
            user_scopes,
            key_scopes,
            keys,
            rules,
        })
    }
}

fn parse_kv<'a>(tokens: &[&'a str], line_no: usize) -> io::Result<BTreeMap<&'a str, &'a str>> {
    let mut m = BTreeMap::new();
    for &tok in tokens {
        let Some((k, v)) = tok.split_once('=') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("policy line {line_no}: expected key=value, got '{tok}'"),
            ));
        };
        m.insert(k, v);
    }
    Ok(m)
}

/// Persistent anti-rollback watermark stored alongside the offline policy cache.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct CacheWatermark {
    max_version: u64,
    max_min_grant_gen: u64,
}

fn watermark_path(cache_path: &Path) -> PathBuf {
    let mut s = cache_path.as_os_str().to_os_string();
    s.push(".state");
    PathBuf::from(s)
}

fn read_watermark(cache_path: &Path) -> CacheWatermark {
    let p = watermark_path(cache_path);
    let Ok(text) = fs::read_to_string(p) else {
        return CacheWatermark::default();
    };
    let mut wm = CacheWatermark::default();
    for line in text.lines() {
        if let Some((k, v)) = line.trim().split_once('=') {
            match k {
                "max_version" => {
                    if let Ok(n) = v.parse() {
                        wm.max_version = n;
                    }
                }
                "max_min_grant_gen" => {
                    if let Ok(n) = v.parse() {
                        wm.max_min_grant_gen = n;
                    }
                }
                _ => {}
            }
        }
    }
    wm
}

fn write_atomic(path: &Path, content: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    fs::write(&tmp, content)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Detailed source/fallback classification returned by [`load_policy_checked`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyLoadSource {
    Primary,
    CacheFallbackPanelUnavailable,
    CacheFallbackCorruptPrimary,
    CacheFallbackRollbackRejected,
}

impl PolicyLoadSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::CacheFallbackPanelUnavailable => "cache_panel_unavailable",
            Self::CacheFallbackCorruptPrimary => "cache_corrupt_primary",
            Self::CacheFallbackRollbackRejected => "cache_rollback_rejected",
        }
    }
}

/// Detailed result of loading, validating, anti-rollback checking, and caching a policy snapshot.
#[derive(Clone, Debug)]
pub struct PolicyLoadReport {
    pub snapshot: RoutingPolicySnapshot,
    pub source: PolicyLoadSource,
    pub primary_warning: Option<String>,
    pub cache_write_error: Option<String>,
}

/// Detailed failure classification when no valid policy can be applied (always fail-closed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyLoadFailure {
    pub reason: PolicyDropReason,
    pub detail: String,
}

/// Loads, validates, anti-rollback checks, and atomically caches a policy snapshot.
/// Distinguishes panel unavailability, corrupt primary file, stale rollback version, cache write
/// error, validation error, and natural TTL expiry. Expired or revoked grants are NEVER
/// resurrected after a restart or delayed panel message.
pub fn load_policy_checked(
    primary_path: Option<&Path>,
    cache_path: Option<&Path>,
    now_epoch_sec: u64,
) -> Result<PolicyLoadReport, PolicyLoadFailure> {
    let wm = cache_path.map(read_watermark).unwrap_or_default();
    let mut primary_warning: Option<String> = None;
    let mut fallback_source = PolicyLoadSource::CacheFallbackPanelUnavailable;

    if let Some(primary) = primary_path {
        match fs::read_to_string(primary) {
            Ok(text) => match RoutingPolicySnapshot::parse_str(&text) {
                Ok(snap) => {
                    if let Err((reason, msg)) = snap.validate_for_publish() {
                        primary_warning = Some(format!("primary validation failed: {msg}"));
                        fallback_source = PolicyLoadSource::CacheFallbackCorruptPrimary;
                        if cache_path.is_none() {
                            return Err(PolicyLoadFailure {
                                reason,
                                detail: msg,
                            });
                        }
                    } else if snap.version < wm.max_version
                        || snap.min_grant_generation < wm.max_min_grant_gen
                    {
                        let msg = format!(
                            "rejected stale snapshot version={} (min_grant_gen={}) < watermark version={} (min_grant_gen={})",
                            snap.version,
                            snap.min_grant_generation,
                            wm.max_version,
                            wm.max_min_grant_gen
                        );
                        primary_warning = Some(msg.clone());
                        fallback_source = PolicyLoadSource::CacheFallbackRollbackRejected;
                        if cache_path.is_none() {
                            return Err(PolicyLoadFailure {
                                reason: PolicyDropReason::PolicyRollbackRejected,
                                detail: msg,
                            });
                        }
                    } else if now_epoch_sec > snap.expires_at {
                        return Err(PolicyLoadFailure {
                            reason: PolicyDropReason::PolicyExpired,
                            detail: format!(
                                "primary policy version {} expired at {} (now={})",
                                snap.version, snap.expires_at, now_epoch_sec
                            ),
                        });
                    } else {
                        let mut cache_write_error = None;
                        if let Some(cache) = cache_path {
                            let new_wm = CacheWatermark {
                                max_version: wm.max_version.max(snap.version),
                                max_min_grant_gen: wm
                                    .max_min_grant_gen
                                    .max(snap.min_grant_generation),
                            };
                            let wm_text = format!(
                                "max_version={}\nmax_min_grant_gen={}\n",
                                new_wm.max_version, new_wm.max_min_grant_gen
                            );
                            if let Err(e) = write_atomic(cache, &text) {
                                cache_write_error = Some(format!("cache write failed: {e}"));
                            } else if let Err(e) = write_atomic(&watermark_path(cache), &wm_text) {
                                cache_write_error = Some(format!("watermark write failed: {e}"));
                            }
                        }
                        return Ok(PolicyLoadReport {
                            snapshot: snap,
                            source: PolicyLoadSource::Primary,
                            primary_warning: None,
                            cache_write_error,
                        });
                    }
                }
                Err(e) => {
                    primary_warning = Some(format!("corrupt primary policy: {e}"));
                    fallback_source = PolicyLoadSource::CacheFallbackCorruptPrimary;
                    if cache_path.is_none() {
                        return Err(PolicyLoadFailure {
                            reason: PolicyDropReason::PolicyCorrupt,
                            detail: e.to_string(),
                        });
                    }
                }
            },
            Err(e) => {
                primary_warning = Some(format!("panel primary unavailable: {e}"));
                fallback_source = PolicyLoadSource::CacheFallbackPanelUnavailable;
            }
        }
    }

    if let Some(cache) = cache_path
        && let Ok(text) = fs::read_to_string(cache)
    {
        match RoutingPolicySnapshot::parse_str(&text) {
            Ok(snap) => {
                if let Err((reason, msg)) = snap.validate_for_publish() {
                    return Err(PolicyLoadFailure {
                        reason,
                        detail: format!("cached policy invalid: {msg}"),
                    });
                }
                if snap.version < wm.max_version || snap.min_grant_generation < wm.max_min_grant_gen
                {
                    return Err(PolicyLoadFailure {
                        reason: PolicyDropReason::PolicyRollbackRejected,
                        detail: format!(
                            "cached policy version={} behind watermark version={}",
                            snap.version, wm.max_version
                        ),
                    });
                }
                if now_epoch_sec <= snap.expires_at {
                    return Ok(PolicyLoadReport {
                        snapshot: snap,
                        source: fallback_source,
                        primary_warning,
                        cache_write_error: None,
                    });
                }
                return Err(PolicyLoadFailure {
                    reason: PolicyDropReason::PolicyExpired,
                    detail: format!(
                        "cached policy version {} expired at {} (now={})",
                        snap.version, snap.expires_at, now_epoch_sec
                    ),
                });
            }
            Err(e) => {
                return Err(PolicyLoadFailure {
                    reason: PolicyDropReason::PolicyCorrupt,
                    detail: format!("corrupt cached policy: {e}"),
                });
            }
        }
    }

    if fallback_source == PolicyLoadSource::CacheFallbackRollbackRejected {
        return Err(PolicyLoadFailure {
            reason: PolicyDropReason::PolicyRollbackRejected,
            detail: primary_warning.unwrap_or_else(|| "rollback rejected".to_string()),
        });
    }
    if fallback_source == PolicyLoadSource::CacheFallbackCorruptPrimary {
        return Err(PolicyLoadFailure {
            reason: PolicyDropReason::PolicyCorrupt,
            detail: primary_warning.unwrap_or_else(|| "corrupt primary".to_string()),
        });
    }

    Err(PolicyLoadFailure {
        reason: PolicyDropReason::PolicyUnavailable,
        detail: primary_warning.unwrap_or_else(|| "no policy primary or cache".to_string()),
    })
}

/// Backward-compatible policy loader wrapper returning `(snapshot, source_label)`.
pub fn load_policy_with_cache(
    primary_path: Option<&Path>,
    cache_path: Option<&Path>,
    now_epoch_sec: u64,
) -> Result<(RoutingPolicySnapshot, &'static str), PolicyDropReason> {
    load_policy_checked(primary_path, cache_path, now_epoch_sec)
        .map(|rep| {
            let label = match rep.source {
                PolicyLoadSource::Primary => "primary",
                _ => "cache",
            };
            (rep.snapshot, label)
        })
        .map_err(|f| f.reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_POLICY: &str = r#"
meta version=7 min_grant_gen=1 issued_at=1000 expires_at=2000
geo_cidr country=RU cidr=198.18.30.0/24
geo_cidr country=US cidr=198.18.10.0/24
geo_cidr country=US cidr=198.18.20.0/24
geo_cidr country=DE cidr=198.18.40.0/24
exit id=nl-1a node=nl-1 bridge=msk-1 if=wl3_nl1a ip=203.0.113.11 country=NL geo=verified status=healthy
exit id=nl-1b node=nl-1 bridge=msk-1 if=wl3_nl1b ip=203.0.113.12 country=NL geo=verified status=healthy
exit id=de-1a node=de-1 bridge=msk-1 if=wl3_de1a ip=198.51.100.21 country=DE geo=verified status=healthy
exit id=unk-1 node=unk-n bridge=msk-1 if=wl3_unk ip=198.51.100.99 country=UNKNOWN geo=unknown status=healthy
exit id=ru-local node=msk-1 bridge=msk-1 if=wan0 ip=192.0.2.10 country=RU geo=verified status=healthy local=true

scope level=global id=* deny_ipv6=true allow_country_failover=false
scope level=group id=vip allow_countries=NL,DE,RU
scope level=user id=alice deny_countries=DE

key id=alice-phone user=alice groups=vip client_ip=10.250.1.2 grant_gen=1
key id=bob-laptop user=bob groups=vip client_ip=10.250.1.3 grant_gen=1
key id=charlie-revoked user=charlie groups=vip client_ip=10.250.1.4 revoked=true

rule key=alice-phone match=cidr:198.18.10.0/24 action=pin_ip:nl-1a
rule key=alice-phone match=cidr:198.18.20.0/24 action=pin_ip:nl-1b
rule key=alice-phone match=country:RU action=pin_local:ru-local
rule key=alice-phone match=cidr:198.18.40.0/24 action=pin_ip:de-1a
rule key=alice-phone match=dns:198.18.53.53/32 action=pin_ip:nl-1a
rule key=alice-phone match=dns action=drop
rule key=alice-phone match=unknown_geo action=drop
rule key=alice-phone match=default action=pin_country:NL

rule key=bob-laptop match=cidr:198.18.10.0/24 action=pin_ip:de-1a
rule key=bob-laptop match=dns:198.18.53.53/32 action=pin_ip:de-1a
rule key=bob-laptop match=dns action=drop
rule key=bob-laptop match=default action=pin_countries:DE,NL auto_switch=true
"#;

    #[test]
    fn groups_exits_by_country_and_node() {
        let snap = RoutingPolicySnapshot::parse_str(SAMPLE_POLICY).unwrap();
        snap.validate_for_publish().unwrap();
        let grouped = snap.grouped_by_country();
        assert_eq!(grouped["NL"]["nl-1"].len(), 2);
        assert_eq!(grouped["DE"]["de-1"].len(), 1);
        assert_eq!(grouped["RU"]["msk-1"].len(), 1);
        assert_eq!(grouped["UNKNOWN"]["unk-n"].len(), 1);
    }

    #[test]
    fn deny_overrides_allow_and_pins_never_failover_silently() {
        let mut snap = RoutingPolicySnapshot::parse_str(SAMPLE_POLICY).unwrap();

        let d_a = snap.resolve(&RouteQuery {
            key_id: "alice-phone",
            dst_ip: Some(Ipv4Addr::new(198, 18, 10, 10)),
            dst_country: None,
            proto: 6,
            dport: 443,
            is_ipv6: false,
            now_epoch_sec: 1500,
        });
        assert!(matches!(
            d_a,
            RouteDecision::ForwardL3 { public_ip, .. } if public_ip == Ipv4Addr::new(203, 0, 113, 11)
        ));

        let d_b = snap.resolve(&RouteQuery {
            key_id: "alice-phone",
            dst_ip: Some(Ipv4Addr::new(198, 18, 20, 20)),
            dst_country: None,
            proto: 6,
            dport: 443,
            is_ipv6: false,
            now_epoch_sec: 1500,
        });
        assert!(matches!(
            d_b,
            RouteDecision::ForwardL3 { public_ip, .. } if public_ip == Ipv4Addr::new(203, 0, 113, 12)
        ));

        // Destination country RU resolved directly from geo_cidrs (no dst_country hint needed).
        let d_ru = snap.resolve(&RouteQuery {
            key_id: "alice-phone",
            dst_ip: Some(Ipv4Addr::new(198, 18, 30, 30)),
            dst_country: None,
            proto: 6,
            dport: 443,
            is_ipv6: false,
            now_epoch_sec: 1500,
        });
        assert!(matches!(
            d_ru,
            RouteDecision::LocalBridge { public_ip, .. } if public_ip == Ipv4Addr::new(192, 0, 2, 10)
        ));

        // Unknown geo destination hits unknown_geo -> DROP
        let d_unk = snap.resolve(&RouteQuery {
            key_id: "alice-phone",
            dst_ip: Some(Ipv4Addr::new(198, 18, 99, 99)),
            dst_country: None,
            proto: 6,
            dport: 443,
            is_ipv6: false,
            now_epoch_sec: 1500,
        });
        assert_eq!(
            d_unk,
            RouteDecision::Drop {
                reason: PolicyDropReason::ExplicitDeny,
                policy_version: 7
            }
        );

        // Deny overrides allow: alice has user-level deny_countries=DE despite group allow_countries=NL,DE,RU.
        let d_de = snap.resolve(&RouteQuery {
            key_id: "alice-phone",
            dst_ip: Some(Ipv4Addr::new(198, 18, 40, 40)),
            dst_country: Some("DE"),
            proto: 6,
            dport: 443,
            is_ipv6: false,
            now_epoch_sec: 1500,
        });
        assert_eq!(
            d_de,
            RouteDecision::Drop {
                reason: PolicyDropReason::ExplicitDeny,
                policy_version: 7
            }
        );

        // Bob on site A gets DE (198.51.100.21).
        let d_bob = snap.resolve(&RouteQuery {
            key_id: "bob-laptop",
            dst_ip: Some(Ipv4Addr::new(198, 18, 10, 10)),
            dst_country: Some("US"),
            proto: 6,
            dport: 443,
            is_ipv6: false,
            now_epoch_sec: 1500,
        });
        assert!(matches!(
            d_bob,
            RouteDecision::ForwardL3 { public_ip, .. } if public_ip == Ipv4Addr::new(198, 51, 100, 21)
        ));

        // Pinned exit outage: mark nl-1a DOWN -> Alice site A MUST DROP (never switch to nl-1b or ru-local!).
        snap.exits.get_mut("nl-1a").unwrap().status = ExitStatus::Down;
        let d_down = snap.resolve(&RouteQuery {
            key_id: "alice-phone",
            dst_ip: Some(Ipv4Addr::new(198, 18, 10, 10)),
            dst_country: Some("US"),
            proto: 6,
            dport: 443,
            is_ipv6: false,
            now_epoch_sec: 1500,
        });
        assert_eq!(
            d_down,
            RouteDecision::Drop {
                reason: PolicyDropReason::PinnedExitUnavailable,
                policy_version: 7
            }
        );

        // Country list failover disabled globally -> Bob default (DE,NL) MUST DROP when DE is down.
        snap.exits.get_mut("de-1a").unwrap().status = ExitStatus::Down;
        let d_bob_no_failover = snap.resolve(&RouteQuery {
            key_id: "bob-laptop",
            dst_ip: Some(Ipv4Addr::new(198, 18, 99, 1)),
            dst_country: Some("US"),
            proto: 6,
            dport: 443,
            is_ipv6: false,
            now_epoch_sec: 1500,
        });
        assert_eq!(
            d_bob_no_failover,
            RouteDecision::Drop {
                reason: PolicyDropReason::PinnedExitUnavailable,
                policy_version: 7
            }
        );
    }

    #[test]
    fn enforces_ipv6_block_dns_rules_revocation_and_anti_rollback_cache() {
        let snap = RoutingPolicySnapshot::parse_str(SAMPLE_POLICY).unwrap();

        assert_eq!(
            snap.resolve(&RouteQuery {
                key_id: "alice-phone",
                dst_ip: None,
                dst_country: None,
                proto: 6,
                dport: 443,
                is_ipv6: true,
                now_epoch_sec: 1500,
            }),
            RouteDecision::Drop {
                reason: PolicyDropReason::Ipv6Blocked,
                policy_version: 7
            }
        );

        assert!(matches!(
            snap.resolve(&RouteQuery {
                key_id: "alice-phone",
                dst_ip: Some(Ipv4Addr::new(198, 18, 53, 53)),
                dst_country: None,
                proto: 17,
                dport: 53,
                is_ipv6: false,
                now_epoch_sec: 1500,
            }),
            RouteDecision::ForwardL3 { exit_id, .. } if exit_id == "nl-1a"
        ));
        assert_eq!(
            snap.resolve(&RouteQuery {
                key_id: "alice-phone",
                dst_ip: Some(Ipv4Addr::new(8, 8, 8, 8)),
                dst_country: None,
                proto: 17,
                dport: 53,
                is_ipv6: false,
                now_epoch_sec: 1500,
            }),
            RouteDecision::Drop {
                reason: PolicyDropReason::ExplicitDeny,
                policy_version: 7
            }
        );

        assert_eq!(
            snap.resolve(&RouteQuery {
                key_id: "charlie-revoked",
                dst_ip: Some(Ipv4Addr::new(198, 18, 10, 10)),
                dst_country: None,
                proto: 6,
                dport: 443,
                is_ipv6: false,
                now_epoch_sec: 1500,
            }),
            RouteDecision::Drop {
                reason: PolicyDropReason::UnknownOrRevokedKey,
                policy_version: 7
            }
        );

        let dir =
            std::env::temp_dir().join(format!("wt_policy_test_{}_{}", std::process::id(), 17u32));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let primary = dir.join("panel.policy");
        let cache = dir.join("cached.policy");
        fs::write(&primary, SAMPLE_POLICY).unwrap();

        let rep = load_policy_checked(Some(&primary), Some(&cache), 1500).unwrap();
        assert_eq!(rep.source, PolicyLoadSource::Primary);
        assert_eq!(rep.snapshot.version, 7);

        // Panel outage -> cached policy remains active while valid.
        fs::remove_file(&primary).unwrap();
        let rep_cached = load_policy_checked(Some(&primary), Some(&cache), 1999).unwrap();
        assert_eq!(
            rep_cached.source,
            PolicyLoadSource::CacheFallbackPanelUnavailable
        );
        assert_eq!(rep_cached.snapshot.version, 7);

        // Panel returns with delayed older version=6 -> anti-rollback rejects it and keeps v7!
        let older = SAMPLE_POLICY.replace("version=7", "version=6");
        fs::write(&primary, older).unwrap();
        let rep_rb = load_policy_checked(Some(&primary), Some(&cache), 1999).unwrap();
        assert_eq!(
            rep_rb.source,
            PolicyLoadSource::CacheFallbackRollbackRejected
        );
        assert_eq!(rep_rb.snapshot.version, 7);

        // Corrupt primary file -> classified as corrupt primary, falls back to valid v7 cache.
        fs::write(&primary, "invalid garbage line").unwrap();
        let rep_corrupt = load_policy_checked(Some(&primary), Some(&cache), 1999).unwrap();
        assert_eq!(
            rep_corrupt.source,
            PolicyLoadSource::CacheFallbackCorruptPrimary
        );
        assert_eq!(rep_corrupt.snapshot.version, 7);

        // Expired TTL -> fail closed even with cache present (never resurrects after restart).
        fs::remove_file(&primary).unwrap();
        let err_exp = load_policy_checked(Some(&primary), Some(&cache), 2001).unwrap_err();
        assert_eq!(err_exp.reason, PolicyDropReason::PolicyExpired);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn factual_binding_rejects_inventory_ip_swap_owner_change_and_revoked_queue() {
        let mut snap = RoutingPolicySnapshot::parse_str(SAMPLE_POLICY).unwrap();
        let mut table = FlowBindingTable::default();
        let flow = FlowKey {
            client_ip: Ipv4Addr::new(10, 250, 1, 2),
            proto: 6,
            dst_ip: Ipv4Addr::new(198, 18, 10, 10),
            sport: 50000,
            dport: 443,
        };
        let q = RouteQuery {
            key_id: "alice-phone",
            dst_ip: Some(flow.dst_ip),
            dst_country: Some("US"),
            proto: 6,
            dport: 443,
            is_ipv6: false,
            now_epoch_sec: 1500,
        };

        let first = table.resolve_sticky(&snap, flow, &q);
        assert!(matches!(
            first,
            RouteDecision::ForwardL3 {
                ref exit_id,
                public_ip,
                grant_generation: 1,
                ..
            } if exit_id == "nl-1a" && public_ip == Ipv4Addr::new(203, 0, 113, 11)
        ));

        // 1) Preference change A -> B (policy_version 7 -> 8, same grant_generation):
        //    existing flow stays pinned to factual nl-1a (203.0.113.11), NEW flow goes to nl-1b!
        snap.version = 8;
        snap.rules[0].action = RouteAction::PinExitIp {
            exit_id: "nl-1b".to_string(),
        };
        let existing_after_pref = table.resolve_sticky(&snap, flow, &q);
        assert!(matches!(
            existing_after_pref,
            RouteDecision::ForwardL3 {
                ref exit_id,
                public_ip,
                policy_version: 8,
                grant_generation: 1,
                ..
            } if exit_id == "nl-1a" && public_ip == Ipv4Addr::new(203, 0, 113, 11)
        ));
        let new_flow = FlowKey {
            sport: 50001,
            ..flow
        };
        let new_after_pref = table.resolve_sticky(&snap, new_flow, &q);
        assert!(matches!(
            new_after_pref,
            RouteDecision::ForwardL3 {
                ref exit_id,
                public_ip,
                ..
            } if exit_id == "nl-1b" && public_ip == Ipv4Addr::new(203, 0, 113, 12)
        ));

        // 2) Queue gate with two users (alice on nl-1a, bob on de-1a):
        //    revoking alice's grant_generation drops ONLY alice's queued packets; bob continues!
        let alice_grant = QueuedPacketGrant::from(table.get(&flow).unwrap());
        let bob_flow = FlowKey {
            client_ip: Ipv4Addr::new(10, 250, 1, 3),
            proto: 6,
            dst_ip: Ipv4Addr::new(198, 18, 10, 10),
            sport: 51000,
            dport: 443,
        };
        let bob_q = RouteQuery {
            key_id: "bob-laptop",
            dst_ip: Some(bob_flow.dst_ip),
            dst_country: Some("US"),
            proto: 6,
            dport: 443,
            is_ipv6: false,
            now_epoch_sec: 1500,
        };
        let _ = table.resolve_sticky(&snap, bob_flow, &bob_q);
        let bob_grant = QueuedPacketGrant::from(table.get(&bob_flow).unwrap());

        let mut gate = GrantQueueGate::default();
        gate.enqueue(alice_grant.clone(), "alice-pkt-1");
        gate.enqueue(bob_grant.clone(), "bob-pkt-1");
        gate.enqueue(alice_grant.clone(), "alice-pkt-2");

        // Bump alice's grant_generation (revocation of gen 1) -> queued alice packets drop!
        snap.keys.get_mut("alice-phone").unwrap().grant_generation = 2;
        let next = gate.dequeue_valid(&snap, 1501).unwrap();
        assert_eq!(next.1, "bob-pkt-1");
        assert!(gate.dequeue_valid(&snap, 1501).is_none());
        assert_eq!(gate.dropped_on_dequeue(), 2);

        // Node egress verification rejects mismatched actual SNAT IP even for valid grant.
        assert_eq!(
            snap.verify_egress_release(&bob_grant, Ipv4Addr::new(198, 51, 100, 99), 1501),
            Err(PolicyDropReason::ExitBindingChanged)
        );
        assert!(
            snap.verify_egress_release(&bob_grant, Ipv4Addr::new(198, 51, 100, 21), 1501)
                .is_ok()
        );

        // 3) Inventory IP change under same exit_id ("de-1a" IP mutated): active bob flow MUST DROP!
        snap.exits.get_mut("de-1a").unwrap().public_ip = Ipv4Addr::new(198, 51, 100, 77);
        let bob_after_ip_swap = table.resolve_sticky(&snap, bob_flow, &bob_q);
        assert_eq!(
            bob_after_ip_swap,
            RouteDecision::Drop {
                reason: PolicyDropReason::ExitBindingChanged,
                policy_version: 8
            }
        );
    }

    #[test]
    fn rejects_unsupported_country_rules_and_ambiguous_equal_specificity_conflicts() {
        let missing_geo = r#"
meta version=1 issued_at=100 expires_at=200
exit id=nl-1a node=nl-1 bridge=msk-1 if=wl3_nl1a ip=203.0.113.11 country=NL geo=verified status=healthy
key id=k1 user=u1 client_ip=10.250.1.2
rule key=k1 match=country:FR action=pin_ip:nl-1a
"#;
        let snap = RoutingPolicySnapshot::parse_str(missing_geo).unwrap();
        assert_eq!(
            snap.validate_for_publish().unwrap_err().0,
            PolicyDropReason::UnsupportedRule
        );

        let ambiguous = r#"
meta version=1 issued_at=100 expires_at=200
exit id=nl-1a node=nl-1 bridge=msk-1 if=wl3_nl1a ip=203.0.113.11 country=NL geo=verified status=healthy
exit id=nl-1b node=nl-1 bridge=msk-1 if=wl3_nl1b ip=203.0.113.12 country=NL geo=verified status=healthy
key id=k1 user=u1 client_ip=10.250.1.2
rule key=k1 match=default action=pin_ip:nl-1a
rule key=k1 match=default action=pin_ip:nl-1b
"#;
        let snap2 = RoutingPolicySnapshot::parse_str(ambiguous).unwrap();
        assert_eq!(
            snap2.validate_for_publish().unwrap_err().0,
            PolicyDropReason::AmbiguousRuleConflict
        );
        let dec = snap2.resolve(&RouteQuery {
            key_id: "k1",
            dst_ip: Some(Ipv4Addr::new(198, 18, 1, 1)),
            dst_country: None,
            proto: 6,
            dport: 443,
            is_ipv6: false,
            now_epoch_sec: 150,
        });
        assert_eq!(
            dec,
            RouteDecision::Drop {
                reason: PolicyDropReason::AmbiguousRuleConflict,
                policy_version: 1
            }
        );
    }
}
