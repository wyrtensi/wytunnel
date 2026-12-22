//! Personal L3 routing policy engine, country-grouped exit inventory, and offline policy cache.
//!
//! Enforces strict PR 4 routing invariants:
//! - Hierarchical permissions (`global` -> `group` -> `user` -> `key`): effective allow set is the
//!   intersection of all applicable allow lists minus the union of all deny rules.
//! - Deny ALWAYS overrides allow, regardless of hierarchy level.
//! - Missing policy, empty intersection, expired TTL, unknown/conflicting/expired geo, or revoked
//!   key all fail closed to `RouteDecision::Drop`.
//! - Pinned exits (`FullPath`, `ExitIp`, `Node`, `Country`, `CountryList`, `LocalBridge`) NEVER
//!   silently switch to another IP, country, or local bridge WAN on outage; they fail closed to
//!   `Drop(PinnedExitUnavailable)`.
//! - IPv6 is blocked (`Drop(Ipv6Blocked)`) unless explicitly enabled and not denied.
//! - DNS (port 53) follows explicit DNS rules and cannot silently leak to the bridge WAN.

use crate::l3::validate::Ipv4Cidr;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;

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
    /// ISO 3166-1 alpha-2 uppercase country code or `"UNKNOWN"`.
    pub country: String,
    pub geo_source: String,
    pub geo_status: GeoStatus,
    pub status: ExitStatus,
    pub is_local_bridge: bool,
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

/// Allow/deny constraints attached to a scope (`global`, `group`, `user`, or `key`).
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

/// Effective computed permission set after intersecting all applicable allow lists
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

        // Subtract denies from allow sets so empty intersections become immediately visible.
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
            // IPv6 is fail-closed by default in the IPv4 pilot.
            ipv6_allowed: !ipv6_deny && ipv6_allow.unwrap_or(false),
            // Automatic cross-country failover is OFF by default.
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
    pub revoked: bool,
}

/// Destination matcher for a personal routing rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DestMatcher {
    /// Explicit DNS traffic matcher (port 53), optionally scoped to a specific resolver CIDR.
    Dns(Option<Ipv4Cidr>),
    /// IPv4 CIDR prefix (longest-prefix match wins).
    Cidr(Ipv4Cidr),
    /// Destination country ISO alpha-2 code (matched via supplied geo metadata).
    DestCountry(String),
    /// Destination whose geo country is `UNKNOWN`.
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

/// A personal routing rule scoped to either a specific key or a user.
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
    pub version: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub exits: BTreeMap<String, ExitEndpoint>,
    pub global_scope: ScopePolicy,
    pub group_scopes: BTreeMap<String, ScopePolicy>,
    pub user_scopes: BTreeMap<String, ScopePolicy>,
    pub key_scopes: BTreeMap<String, ScopePolicy>,
    pub keys: BTreeMap<String, ClientKey>,
    pub rules: Vec<PersonalRule>,
}

/// Structured drop reason when no permitted route exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyDropReason {
    PolicyExpired,
    PolicyUnavailable,
    UnknownOrRevokedKey,
    Ipv6Blocked,
    ExplicitDeny,
    NoMatchingRule,
    NoAllowedRoute,
    PinnedExitUnavailable,
    InvalidExitGeo,
    FlowRevoked,
}

impl PolicyDropReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolicyExpired => "policy_expired",
            Self::PolicyUnavailable => "policy_unavailable",
            Self::UnknownOrRevokedKey => "unknown_or_revoked_key",
            Self::Ipv6Blocked => "ipv6_blocked",
            Self::ExplicitDeny => "explicit_deny",
            Self::NoMatchingRule => "no_matching_rule",
            Self::NoAllowedRoute => "no_allowed_route",
            Self::PinnedExitUnavailable => "pinned_exit_unavailable",
            Self::InvalidExitGeo => "invalid_exit_geo",
            Self::FlowRevoked => "flow_revoked",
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
    },
    LocalBridge {
        exit_id: String,
        bridge_id: String,
        tunnel_if: String,
        public_ip: Ipv4Addr,
        country: String,
        policy_version: u64,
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

/// Stateful flow binding table ensuring active flows never silently switch exit IP,
/// while revoked keys or newly forbidden exits terminate existing flows immediately.
#[derive(Default, Debug)]
pub struct FlowBindingTable {
    bindings: HashMap<FlowKey, (String, u64)>, // flow -> (exit_id, policy_version)
}

impl FlowBindingTable {
    pub fn resolve_sticky(
        &mut self,
        snapshot: &RoutingPolicySnapshot,
        flow: FlowKey,
        query: &RouteQuery<'_>,
    ) -> RouteDecision {
        if let Some((pinned_exit_id, _ver)) = self.bindings.get(&flow).cloned() {
            // Re-validate active flow against current snapshot: key must remain active,
            // policy must not be expired, and the previously bound exit must still be permitted
            // and healthy. If revoked or denied -> terminate immediately.
            if query.now_epoch_sec > snapshot.expires_at {
                self.bindings.remove(&flow);
                return RouteDecision::Drop {
                    reason: PolicyDropReason::PolicyExpired,
                    policy_version: snapshot.version,
                };
            }
            let Some(key) = snapshot.keys.get(query.key_id) else {
                self.bindings.remove(&flow);
                return RouteDecision::Drop {
                    reason: PolicyDropReason::UnknownOrRevokedKey,
                    policy_version: snapshot.version,
                };
            };
            if key.revoked {
                self.bindings.remove(&flow);
                return RouteDecision::Drop {
                    reason: PolicyDropReason::FlowRevoked,
                    policy_version: snapshot.version,
                };
            }
            let perms = snapshot.effective_permissions(key);
            if let Some(ep) = snapshot.exits.get(&pinned_exit_id)
                && ep.is_eligible_for_strict_routing()
                && perms.permits_exit(ep)
            {
                return endpoint_to_decision(ep, snapshot.version);
            }
            self.bindings.remove(&flow);
            return RouteDecision::Drop {
                reason: PolicyDropReason::FlowRevoked,
                policy_version: snapshot.version,
            };
        }

        let decision = snapshot.resolve(query);
        match &decision {
            RouteDecision::ForwardL3 { exit_id, .. }
            | RouteDecision::LocalBridge { exit_id, .. } => {
                self.bindings
                    .insert(flow, (exit_id.clone(), snapshot.version));
            }
            RouteDecision::Drop { .. } => {}
        }
        decision
    }
}

fn endpoint_to_decision(ep: &ExitEndpoint, version: u64) -> RouteDecision {
    if ep.is_local_bridge {
        RouteDecision::LocalBridge {
            exit_id: ep.exit_id.clone(),
            bridge_id: ep.bridge_id.clone(),
            tunnel_if: ep.tunnel_if.clone(),
            public_ip: ep.public_ip,
            country: ep.country.clone(),
            policy_version: version,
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
        }
    }
}

impl RoutingPolicySnapshot {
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

    /// Computes effective permissions for `key` by intersecting global, group, user, and key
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

    /// Evaluates the personal route for `query`. Fail-closed on every error/missing/outage case.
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

        let is_dns = query.dport == 53 && matches!(query.proto, 6 | 17);

        // Collect all rules matching this key/user and destination.
        // Priority rank: (matcher_specificity, is_key_level, is_deny)
        // Within equal matcher specificity, explicit Drop ALWAYS beats any allow/pin rule.
        let mut matched: Vec<((u16, u8, u8), &PersonalRule)> = Vec::new();
        for rule in &self.rules {
            let scope_pri = match (&rule.key_id, &rule.user_id) {
                (Some(k), _) if k == &key.key_id => 2u8,
                (None, Some(u)) if u == &key.user_id => 1u8,
                (None, None) => 0u8,
                _ => continue,
            };

            let spec: Option<u16> = match &rule.matcher {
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
                DestMatcher::DestCountry(cc) => match query.dst_country {
                    Some(qcc) if qcc.eq_ignore_ascii_case(cc) => Some(200),
                    _ => None,
                },
                DestMatcher::UnknownGeo => match query.dst_country {
                    None => Some(150),
                    Some(c) if c.eq_ignore_ascii_case("UNKNOWN") => Some(150),
                    _ => None,
                },
                DestMatcher::Default => Some(100),
            };

            if let Some(s) = spec {
                let is_deny = u8::from(matches!(rule.action, RouteAction::Drop));
                // Check explicit deny rules first at the same or higher specificity:
                // Key-level deny and user-level deny both override allow at the same matcher rank.
                matched.push(((s, is_deny, scope_pri), rule));
            }
        }

        if matched.is_empty() {
            return drop_with(PolicyDropReason::NoMatchingRule);
        }

        // First check if ANY matching rule of equal or higher matcher specificity is an explicit Drop.
        // In particular, any exact CIDR/DNS deny overrides a less-specific allow, AND any deny at
        // the same specificity overrides allow regardless of user vs key level.
        matched.sort_by_key(|a| std::cmp::Reverse(a.0));
        let top_spec = matched[0].0.0;
        if matched
            .iter()
            .any(|((s, _, _), r)| *s == top_spec && matches!(r.action, RouteAction::Drop))
        {
            return drop_with(PolicyDropReason::ExplicitDeny);
        }

        // Now pick highest (spec, scope_pri) rule.
        let chosen = matched
            .iter()
            .filter(|((s, _, _), _)| *s == top_spec)
            .max_by_key(|((_, _, sp), _)| *sp)
            .map(|(_, r)| *r)
            .unwrap();

        self.apply_action(&chosen.action, &perms)
    }

    fn apply_action(&self, action: &RouteAction, perms: &EffectivePermissions) -> RouteDecision {
        let drop_with = |reason: PolicyDropReason| RouteDecision::Drop {
            reason,
            policy_version: self.version,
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
                endpoint_to_decision(ep, self.version)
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
                endpoint_to_decision(ep, self.version)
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
                    Some(ep) => endpoint_to_decision(ep, self.version),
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
                    Some(ep) => endpoint_to_decision(ep, self.version),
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
                            return endpoint_to_decision(ep, self.version);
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
                endpoint_to_decision(ep, self.version)
            }
        }
    }

    /// Parses a deterministic, zero-dependency policy snapshot text file.
    /// Any malformed line aborts parsing so a corrupt policy is never partially applied.
    pub fn parse_str(input: &str) -> io::Result<Self> {
        let mut version: Option<u64> = None;
        let mut issued_at: Option<u64> = None;
        let mut expires_at: Option<u64> = None;
        let mut exits = BTreeMap::new();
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
                    exits.insert(
                        id.clone(),
                        ExitEndpoint {
                            exit_id: id,
                            node_id,
                            bridge_id,
                            tunnel_if,
                            public_ip,
                            country,
                            geo_source,
                            geo_status,
                            status,
                            is_local_bridge,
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
                    let revoked = m.get("revoked").copied() == Some("true");
                    keys.insert(
                        key_id.clone(),
                        ClientKey {
                            key_id,
                            user_id,
                            groups,
                            client_ip,
                            revoked,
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
            issued_at: issued_at.unwrap_or(0),
            expires_at: expires_at.unwrap_or(0),
            exits,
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

/// Loads policy snapshot from `primary_path` (control plane) with automatic atomic caching to
/// `cache_path` and fail-closed fallback to the last valid cached policy when the panel is
/// unreachable. Expired or corrupt policies always fail closed (`PolicyExpired`/`PolicyUnavailable`).
pub fn load_policy_with_cache(
    primary_path: Option<&Path>,
    cache_path: Option<&Path>,
    now_epoch_sec: u64,
) -> Result<(RoutingPolicySnapshot, &'static str), PolicyDropReason> {
    if let Some(primary) = primary_path
        && let Ok(text) = fs::read_to_string(primary)
        && let Ok(snap) = RoutingPolicySnapshot::parse_str(&text)
    {
        if now_epoch_sec <= snap.expires_at {
            if let Some(cache) = cache_path {
                if let Some(parent) = cache.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let tmp = cache.with_extension("tmp");
                if fs::write(&tmp, &text).is_ok() {
                    let _ = fs::rename(&tmp, cache);
                }
            }
            return Ok((snap, "primary"));
        }
        return Err(PolicyDropReason::PolicyExpired);
    }

    if let Some(cache) = cache_path
        && let Ok(text) = fs::read_to_string(cache)
        && let Ok(snap) = RoutingPolicySnapshot::parse_str(&text)
    {
        if now_epoch_sec <= snap.expires_at {
            return Ok((snap, "cache"));
        }
        return Err(PolicyDropReason::PolicyExpired);
    }

    Err(PolicyDropReason::PolicyUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_POLICY: &str = r#"
meta version=7 issued_at=1000 expires_at=2000
exit id=nl-1a node=nl-1 bridge=msk-1 if=wl3_nl1a ip=203.0.113.11 country=NL geo=verified status=healthy
exit id=nl-1b node=nl-1 bridge=msk-1 if=wl3_nl1b ip=203.0.113.12 country=NL geo=verified status=healthy
exit id=de-1a node=de-1 bridge=msk-1 if=wl3_de1a ip=198.51.100.21 country=DE geo=verified status=healthy
exit id=unk-1 node=unk-n bridge=msk-1 if=wl3_unk ip=198.51.100.99 country=UNKNOWN geo=unknown status=healthy
exit id=ru-local node=msk-1 bridge=msk-1 if=wan0 ip=192.0.2.10 country=RU geo=verified status=healthy local=true

scope level=global id=* deny_ipv6=true allow_country_failover=false
scope level=group id=vip allow_countries=NL,DE,RU
scope level=user id=alice deny_countries=DE

key id=alice-phone user=alice groups=vip client_ip=10.250.1.2
key id=bob-laptop user=bob groups=vip client_ip=10.250.1.3
key id=charlie-revoked user=charlie groups=vip client_ip=10.250.1.4 revoked=true

rule key=alice-phone match=cidr:198.18.10.0/24 action=pin_ip:nl-1a
rule key=alice-phone match=cidr:198.18.20.0/24 action=pin_ip:nl-1b
rule key=alice-phone match=cidr:198.18.30.0/24 action=pin_local:ru-local
rule key=alice-phone match=cidr:198.18.40.0/24 action=pin_ip:de-1a
rule key=alice-phone match=dns:198.18.53.53/32 action=pin_ip:nl-1a
rule key=alice-phone match=dns action=drop
rule key=alice-phone match=default action=pin_country:NL

rule key=bob-laptop match=cidr:198.18.10.0/24 action=pin_ip:de-1a
rule key=bob-laptop match=dns:198.18.53.53/32 action=pin_ip:de-1a
rule key=bob-laptop match=dns action=drop
rule key=bob-laptop match=default action=pin_countries:DE,NL auto_switch=true
"#;

    #[test]
    fn groups_exits_by_country_and_node() {
        let snap = RoutingPolicySnapshot::parse_str(SAMPLE_POLICY).unwrap();
        let grouped = snap.grouped_by_country();
        assert_eq!(grouped["NL"]["nl-1"].len(), 2);
        assert_eq!(grouped["DE"]["de-1"].len(), 1);
        assert_eq!(grouped["RU"]["msk-1"].len(), 1);
        assert_eq!(grouped["UNKNOWN"]["unk-n"].len(), 1);
    }

    #[test]
    fn deny_overrides_allow_and_pins_never_failover_silently() {
        let mut snap = RoutingPolicySnapshot::parse_str(SAMPLE_POLICY).unwrap();

        // Alice: site A -> nl-1a (203.0.113.11), site B -> nl-1b (203.0.113.12), RU -> local (192.0.2.10)
        let d_a = snap.resolve(&RouteQuery {
            key_id: "alice-phone",
            dst_ip: Some(Ipv4Addr::new(198, 18, 10, 10)),
            dst_country: Some("US"),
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
            dst_country: Some("US"),
            proto: 6,
            dport: 443,
            is_ipv6: false,
            now_epoch_sec: 1500,
        });
        assert!(matches!(
            d_b,
            RouteDecision::ForwardL3 { public_ip, .. } if public_ip == Ipv4Addr::new(203, 0, 113, 12)
        ));

        let d_ru = snap.resolve(&RouteQuery {
            key_id: "alice-phone",
            dst_ip: Some(Ipv4Addr::new(198, 18, 30, 30)),
            dst_country: Some("RU"),
            proto: 6,
            dport: 443,
            is_ipv6: false,
            now_epoch_sec: 1500,
        });
        assert!(matches!(
            d_ru,
            RouteDecision::LocalBridge { public_ip, .. } if public_ip == Ipv4Addr::new(192, 0, 2, 10)
        ));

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

        // Bob on the exact same site A gets DE (198.51.100.21).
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
    fn enforces_ipv6_block_dns_rules_revocation_and_offline_cache_ttl() {
        let snap = RoutingPolicySnapshot::parse_str(SAMPLE_POLICY).unwrap();

        // IPv6 blocked by default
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

        // Controlled DNS goes via pinned exit; unauthorized DNS drops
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

        // Revoked key drops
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

        // Offline policy cache preservation while panel unavailable, fail-closed after TTL
        let dir = std::env::temp_dir().join(format!("wt_policy_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let primary = dir.join("panel.policy");
        let cache = dir.join("cached.policy");
        fs::write(&primary, SAMPLE_POLICY).unwrap();

        let (loaded, src) = load_policy_with_cache(Some(&primary), Some(&cache), 1500).unwrap();
        assert_eq!(src, "primary");
        assert_eq!(loaded.version, 7);

        // Simulate panel outage: remove primary file -> cached policy remains active while valid
        fs::remove_file(&primary).unwrap();
        let (cached, src2) = load_policy_with_cache(Some(&primary), Some(&cache), 1999).unwrap();
        assert_eq!(src2, "cache");
        assert_eq!(cached.version, 7);

        // Expired TTL -> fail closed
        assert_eq!(
            load_policy_with_cache(Some(&primary), Some(&cache), 2001),
            Err(PolicyDropReason::PolicyExpired)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sticky_flow_preserves_exit_and_terminates_on_revocation() {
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
            RouteDecision::ForwardL3 { exit_id, .. } if exit_id == "nl-1a"
        ));

        // Change rule preference for future flows to nl-1b: existing flow stays pinned to nl-1a
        snap.rules[0].action = RouteAction::PinExitIp {
            exit_id: "nl-1b".to_string(),
        };
        let second = table.resolve_sticky(&snap, flow, &q);
        assert!(matches!(
            second,
            RouteDecision::ForwardL3 { exit_id, .. } if exit_id == "nl-1a"
        ));

        // Revoke key -> existing flow terminates immediately
        snap.keys.get_mut("alice-phone").unwrap().revoked = true;
        let third = table.resolve_sticky(&snap, flow, &q);
        assert_eq!(
            third,
            RouteDecision::Drop {
                reason: PolicyDropReason::FlowRevoked,
                policy_version: 7
            }
        );
    }
}
