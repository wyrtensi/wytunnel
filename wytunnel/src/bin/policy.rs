//! Personal L3 routing policy CLI (`wytunnel_policy`).
//!
//! Validates and caches routing policy snapshots (with anti-rollback watermarks), previews
//! per-key/per-destination IPv4 and IPv6 route decisions in JSON, groups exits by country/node,
//! and renders atomic, crash-safe, autonomously-expiring Dual-Stack Linux `nftables` +
//! `ip`/`ip -6` rule/route plans for both the bridge (`render-bridge`) and exit nodes
//! (`render-node`).

use clap::{Arg, ArgAction, Command};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv6Addr};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use wytunnel::l3::policy::{
    ClientKey, DestMatcher, ExitEndpoint, RouteDecision, RouteQuery, RouteQueryV6,
    RoutingPolicySnapshot, load_policy_checked,
};
use wytunnel::l3::validate::{Ipv4Cidr, Ipv6Cidr};

const TABLE_ID_BASE: u32 = 1000;
const TABLE_ID_SPAN: u32 = 900; // Reserved routing table IDs 1000..1899 (low 16 bits of fwmark).
const RULE_PREF_LOOKUP_BASE: u32 = 2000; // Reserved ip/ip6 rule prefs 2000..2899 (lookup)
const RULE_PREF_BLACKHOLE_BASE: u32 = 3000; // Reserved ip/ip6 rule prefs 3000..3899 (blackhole)
const DROP_MARK: u32 = 999;

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn fnv1a_32(parts: &[&[u8]]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for chunk in parts {
        for &b in *chunk {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Deterministic factual exit table ID in `1000..1899` derived from `(exit_id, public_ip,
/// public_ip6, node_id, bridge_id, tunnel_if, country)`.
///
/// Key invariants:
/// - Unchanged exit IP/path across policy preference updates yields the EXACT SAME table ID so
///   sticky established flows continue uninterrupted.
/// - Mutating `public_ip` or `public_ip6` (or node/bridge/tunnel) under the same `exit_id` yields
///   a DIFFERENT table ID, so old `ct mark` entries immediately fail `@active_grants`/`@active_grants6`.
fn assign_factual_exit_tables(exits: &BTreeMap<String, ExitEndpoint>) -> BTreeMap<String, u32> {
    let mut used = BTreeSet::new();
    let mut out = BTreeMap::new();
    for (eid, ep) in exits {
        let ip_bytes = ep.public_ip.octets();
        let (has_ip6, ip6_bytes) = match ep.public_ip6 {
            Some(v6) => ([1u8], v6.octets()),
            None => ([0u8], [0u8; 16]),
        };
        let h = fnv1a_32(&[
            eid.as_bytes(),
            &ip_bytes,
            &has_ip6,
            &ip6_bytes,
            ep.node_id.as_bytes(),
            ep.bridge_id.as_bytes(),
            ep.tunnel_if.as_bytes(),
            ep.country.as_bytes(),
        ]);
        let mut slot = h % TABLE_ID_SPAN;
        while used.contains(&(TABLE_ID_BASE + slot)) {
            slot = (slot + 1) % TABLE_ID_SPAN;
        }
        let tid = TABLE_ID_BASE + slot;
        used.insert(tid);
        out.insert(eid.clone(), tid);
    }
    out
}

/// Deterministic non-zero 16-bit owner/grant tag placed in the upper 16 bits of `fwmark`/`ct mark`.
/// Changing `key_id`, `user_id`, `client_ip`, `client_ip6`, or `grant_generation` changes the tag
/// immediately, invalidating all prior kernel conntrack grants without external tools.
fn key_grant_tag(key: &ClientKey, eff_grant_gen: u64) -> u16 {
    let gen_bytes = eff_grant_gen.to_be_bytes();
    let (has_ip6, ip6_bytes) = match key.client_ip6 {
        Some(v6) => ([1u8], v6.octets()),
        None => ([0u8], [0u8; 16]),
    };
    let h = fnv1a_32(&[
        key.key_id.as_bytes(),
        key.user_id.as_bytes(),
        &key.client_ip.octets(),
        &has_ip6,
        &ip6_bytes,
        &gen_bytes,
    ]);
    let tag = ((h ^ (h >> 16)) & 0xffff) as u16;
    if tag == 0 { 1 } else { tag }
}

fn full_flow_mark(key: &ClientKey, eff_grant_gen: u64, table_id: u32) -> u32 {
    (u32::from(key_grant_tag(key, eff_grant_gen)) << 16) | (table_id & 0xffff)
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Parses `--ingress-if` supporting a single interface (`ing_br`), comma-separated list
/// (`wg0,wg1`), or `+` prefix patterns (`wg+` -> nftables `wg*`).
fn parse_ingress_ifs(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let normalized = if let Some(prefix) = trimmed.strip_suffix('+') {
            format!("{prefix}*")
        } else {
            trimmed.to_string()
        };
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    if out.is_empty() {
        out.push(raw.trim().to_string());
    }
    out
}

/// Builds valid nftables `iifname`/`oifname` match expressions for 1 or more interface patterns.
/// Exact lists collapse into an anonymous set `{ "a", "b" }`; wildcard patterns (`*`) emit
/// individual expressions because nftables does not permit wildcards inside interface sets.
fn nft_ifname_exprs(dir_kw: &str, ifs: &[String]) -> Vec<String> {
    if ifs.len() == 1 {
        return vec![format!("{dir_kw} \"{}\"", ifs[0])];
    }
    let mut exact = Vec::new();
    let mut wild = Vec::new();
    for name in ifs {
        if name.contains('*') {
            wild.push(name.as_str());
        } else {
            exact.push(name.as_str());
        }
    }
    let mut exprs = Vec::new();
    if exact.len() == 1 {
        exprs.push(format!("{dir_kw} \"{}\"", exact[0]));
    } else if exact.len() > 1 {
        let joined = exact
            .iter()
            .map(|s| format!("\"{s}\""))
            .collect::<Vec<_>>()
            .join(", ");
        exprs.push(format!("{dir_kw} {{ {joined} }}"));
    }
    for pat in wild {
        exprs.push(format!("{dir_kw} \"{pat}\""));
    }
    exprs
}

fn main() {
    let matches = Command::new("wytunnel_policy")
        .about("WyTunnel L3 personal routing policy evaluator, validator, cache loader, and atomic dual-stack renderer")
        .subcommand_required(true)
        .subcommand(
            Command::new("validate")
                .about("Parse and validate a policy snapshot without applying it")
                .arg(Arg::new("policy").long("policy").required(true).value_name("PATH")),
        )
        .subcommand(
            Command::new("inventory")
                .about("Load policy (with optional anti-rollback cache) and print country -> node -> exit inventory JSON")
                .arg(Arg::new("policy").long("policy").required(false).value_name("PATH"))
                .arg(Arg::new("cache").long("cache").required(false).value_name("PATH"))
                .arg(Arg::new("now").long("now").required(false).value_name("EPOCH")),
        )
        .subcommand(
            Command::new("resolve")
                .about("Evaluate personal route decision for a key and IPv4 or IPv6 destination")
                .arg(Arg::new("policy").long("policy").required(false).value_name("PATH"))
                .arg(Arg::new("cache").long("cache").required(false).value_name("PATH"))
                .arg(Arg::new("now").long("now").required(false).value_name("EPOCH"))
                .arg(Arg::new("key").long("key").required(true).value_name("KEY_ID"))
                .arg(Arg::new("dst").long("dst").required(false).value_name("IP"))
                .arg(Arg::new("dst6").long("dst6").required(false).value_name("IPV6"))
                .arg(Arg::new("dst_country").long("dst-country").required(false).value_name("CC"))
                .arg(Arg::new("proto").long("proto").default_value("tcp").value_name("tcp|udp"))
                .arg(Arg::new("dport").long("dport").default_value("443").value_name("PORT"))
                .arg(Arg::new("ipv6").long("ipv6").action(ArgAction::SetTrue)),
        )
        .subcommand(
            Command::new("render-bridge")
                .about("Emit atomic, crash-safe, autonomously-expiring dual-stack nftables + ip/ip6 rule/route script for a bridge")
                .arg(Arg::new("policy").long("policy").required(false).value_name("PATH"))
                .arg(Arg::new("cache").long("cache").required(false).value_name("PATH"))
                .arg(Arg::new("now").long("now").required(false).value_name("EPOCH"))
                .arg(Arg::new("ingress_if").long("ingress-if").required(true).value_name("IFACES"))
                .arg(Arg::new("local_gw").long("local-gw").required(true).value_name("IPV4"))
                .arg(Arg::new("local_gw6").long("local-gw6").required(false).value_name("IPV6")),
        )
        .subcommand(
            Command::new("render-node")
                .about("Emit atomic, autonomously-expiring dual-stack nftables + return-route script for an exit node")
                .arg(Arg::new("policy").long("policy").required(false).value_name("PATH"))
                .arg(Arg::new("cache").long("cache").required(false).value_name("PATH"))
                .arg(Arg::new("now").long("now").required(false).value_name("EPOCH"))
                .arg(Arg::new("node_id").long("node-id").required(true).value_name("NODE_ID"))
                .arg(Arg::new("wan_if").long("wan-if").required(true).value_name("IFACE")),
        )
        .get_matches();

    match matches.subcommand() {
        Some(("validate", sub)) => {
            let path = PathBuf::from(sub.get_one::<String>("policy").unwrap());
            let text = match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) => {
                    println!(
                        "{{\"valid\":false,\"reason\":\"policy_unavailable\",\"detail\":\"{}\"}}",
                        json_escape(&e.to_string())
                    );
                    std::process::exit(2);
                }
            };
            match RoutingPolicySnapshot::parse_str(&text) {
                Ok(snap) => match snap.validate_for_publish() {
                    Ok(()) => {
                        println!(
                            "{{\"valid\":true,\"version\":{},\"minGrantGeneration\":{},\"exits\":{},\"keys\":{},\"rules\":{},\"geoCountries\":{},\"geoCountries6\":{}}}",
                            snap.version,
                            snap.min_grant_generation,
                            snap.exits.len(),
                            snap.keys.len(),
                            snap.rules.len(),
                            snap.geo_cidrs.len(),
                            snap.geo_cidrs6.len()
                        );
                    }
                    Err((reason, detail)) => {
                        println!(
                            "{{\"valid\":false,\"reason\":\"{}\",\"detail\":\"{}\"}}",
                            reason.as_str(),
                            json_escape(&detail)
                        );
                        std::process::exit(2);
                    }
                },
                Err(e) => {
                    println!(
                        "{{\"valid\":false,\"reason\":\"policy_corrupt\",\"detail\":\"{}\"}}",
                        json_escape(&e.to_string())
                    );
                    std::process::exit(2);
                }
            }
        }
        Some(("inventory", sub)) => {
            let primary = sub.get_one::<String>("policy").map(PathBuf::from);
            let cache = sub.get_one::<String>("cache").map(PathBuf::from);
            let now = sub
                .get_one::<String>("now")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or_else(now_epoch_secs);
            match load_policy_checked(primary.as_deref(), cache.as_deref(), now) {
                Ok(rep) => {
                    let snap = &rep.snapshot;
                    let grouped = snap.grouped_by_country();
                    let mut countries_json = Vec::new();
                    for (cc, nodes) in grouped {
                        let mut nodes_json = Vec::new();
                        for (nid, eps) in nodes {
                            let eps_json: Vec<String> = eps
                                .iter()
                                .map(|ep| {
                                    let ip6_json = match ep.public_ip6 {
                                        Some(v6) => format!("\"{v6}\""),
                                        None => "null".to_string(),
                                    };
                                    format!(
                                        "{{\"exitId\":\"{}\",\"ip\":\"{}\",\"ip6\":{ip6_json},\"if\":\"{}\",\"status\":\"{:?}\",\"geo\":\"{:?}\",\"local\":{},\"grantGen\":{}}}",
                                        ep.exit_id,
                                        ep.public_ip,
                                        ep.tunnel_if,
                                        ep.status,
                                        ep.geo_status,
                                        ep.is_local_bridge,
                                        ep.grant_generation
                                    )
                                })
                                .collect();
                            nodes_json.push(format!("\"{nid}\":[{}]", eps_json.join(",")));
                        }
                        countries_json.push(format!("\"{cc}\":{{{}}}", nodes_json.join(",")));
                    }
                    println!(
                        "{{\"source\":\"{}\",\"version\":{},\"minGrantGeneration\":{},\"expiresAt\":{},\"countries\":{{{}}}}}",
                        rep.source.as_str(),
                        snap.version,
                        snap.min_grant_generation,
                        snap.expires_at,
                        countries_json.join(",")
                    );
                }
                Err(fail) => {
                    println!(
                        "{{\"decision\":\"DROP\",\"reason\":\"{}\",\"detail\":\"{}\"}}",
                        fail.reason.as_str(),
                        json_escape(&fail.detail)
                    );
                    std::process::exit(2);
                }
            }
        }
        Some(("resolve", sub)) => {
            let primary = sub.get_one::<String>("policy").map(PathBuf::from);
            let cache = sub.get_one::<String>("cache").map(PathBuf::from);
            let now = sub
                .get_one::<String>("now")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or_else(now_epoch_secs);
            let key_id = sub.get_one::<String>("key").unwrap();
            let dst_parsed = sub
                .get_one::<String>("dst")
                .map(|s| s.parse::<IpAddr>().expect("invalid --dst IP address"));
            let dst6_explicit = sub
                .get_one::<String>("dst6")
                .map(|s| s.parse::<Ipv6Addr>().expect("invalid --dst6 IPv6 address"));
            let dst_country = sub.get_one::<String>("dst_country").map(String::as_str);
            let proto = match sub.get_one::<String>("proto").map(String::as_str) {
                Some("udp") => 17u8,
                _ => 6u8,
            };
            let dport: u16 = sub
                .get_one::<String>("dport")
                .unwrap()
                .parse()
                .expect("invalid --dport");
            let is_ipv6_flag = sub.get_flag("ipv6");

            let rep = match load_policy_checked(primary.as_deref(), cache.as_deref(), now) {
                Ok(ok) => ok,
                Err(fail) => {
                    println!(
                        "{{\"decision\":\"DROP\",\"reason\":\"{}\",\"detail\":\"{}\"}}",
                        fail.reason.as_str(),
                        json_escape(&fail.detail)
                    );
                    std::process::exit(2);
                }
            };
            let source = rep.source.as_str();
            let dst6_resolved = dst6_explicit.or(match dst_parsed {
                Some(IpAddr::V6(v6)) => Some(v6),
                _ => None,
            });
            let dec = if let Some(dst_ip6) = dst6_resolved {
                rep.snapshot.resolve_v6(&RouteQueryV6 {
                    key_id,
                    dst_ip6,
                    dst_country,
                    proto,
                    dport,
                    now_epoch_sec: now,
                })
            } else {
                let dst_ip = match dst_parsed {
                    Some(IpAddr::V4(v4)) => Some(v4),
                    _ => None,
                };
                rep.snapshot.resolve(&RouteQuery {
                    key_id,
                    dst_ip,
                    dst_country,
                    proto,
                    dport,
                    is_ipv6: is_ipv6_flag,
                    now_epoch_sec: now,
                })
            };
            match dec {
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
                    let ip6_json = rep
                        .snapshot
                        .exits
                        .get(&exit_id)
                        .and_then(|e| e.public_ip6)
                        .map_or_else(|| "null".to_string(), |v6| format!("\"{v6}\""));
                    println!(
                        "{{\"source\":\"{source}\",\"decision\":\"FORWARD_L3\",\"exitId\":\"{exit_id}\",\"nodeId\":\"{node_id}\",\"bridgeId\":\"{bridge_id}\",\"tunnelIf\":\"{tunnel_if}\",\"publicIp\":\"{public_ip}\",\"publicIp6\":{ip6_json},\"country\":\"{country}\",\"policyVersion\":{policy_version},\"grantGeneration\":{grant_generation}}}"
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
                    let ip6_json = rep
                        .snapshot
                        .exits
                        .get(&exit_id)
                        .and_then(|e| e.public_ip6)
                        .map_or_else(|| "null".to_string(), |v6| format!("\"{v6}\""));
                    println!(
                        "{{\"source\":\"{source}\",\"decision\":\"LOCAL_BRIDGE\",\"exitId\":\"{exit_id}\",\"bridgeId\":\"{bridge_id}\",\"tunnelIf\":\"{tunnel_if}\",\"publicIp\":\"{public_ip}\",\"publicIp6\":{ip6_json},\"country\":\"{country}\",\"policyVersion\":{policy_version},\"grantGeneration\":{grant_generation}}}"
                    );
                }
                RouteDecision::Drop {
                    reason,
                    policy_version,
                } => println!(
                    "{{\"source\":\"{source}\",\"decision\":\"DROP\",\"reason\":\"{}\",\"policyVersion\":{policy_version}}}",
                    reason.as_str()
                ),
            }
        }
        Some(("render-bridge", sub)) => {
            let primary = sub.get_one::<String>("policy").map(PathBuf::from);
            let cache = sub.get_one::<String>("cache").map(PathBuf::from);
            let now = sub
                .get_one::<String>("now")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or_else(now_epoch_secs);
            let ingress_if = sub.get_one::<String>("ingress_if").unwrap();
            let local_gw = sub.get_one::<String>("local_gw").unwrap();
            let local_gw6 = sub.get_one::<String>("local_gw6").map(String::as_str);
            let script = render_bridge_script_to_string(
                primary.as_deref(),
                cache.as_deref(),
                now,
                ingress_if,
                local_gw,
                local_gw6,
            );
            print!("{script}");
        }
        Some(("render-node", sub)) => {
            let primary = sub.get_one::<String>("policy").map(PathBuf::from);
            let cache = sub.get_one::<String>("cache").map(PathBuf::from);
            let now = sub
                .get_one::<String>("now")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or_else(now_epoch_secs);
            let node_id = sub.get_one::<String>("node_id").unwrap();
            let wan_if = sub.get_one::<String>("wan_if").unwrap();
            let script = render_node_script_to_string(
                primary.as_deref(),
                cache.as_deref(),
                now,
                node_id,
                wan_if,
            );
            print!("{script}");
        }
        _ => unreachable!(),
    }
}

fn render_bridge_script_to_string(
    primary: Option<&std::path::Path>,
    cache: Option<&std::path::Path>,
    now: u64,
    ingress_if_raw: &str,
    local_gw: &str,
    local_gw6: Option<&str>,
) -> String {
    let mut out = String::new();
    let ingress_ifs = parse_ingress_ifs(ingress_if_raw);
    let iif_exprs = nft_ifname_exprs("iifname", &ingress_ifs);
    let oif_exprs = nft_ifname_exprs("oifname", &ingress_ifs);

    let _ = writeln!(out, "#!/usr/bin/env bash");
    let _ = writeln!(out, "set -euo pipefail");
    let _ = writeln!(out, "NFT_TMP=\"$(mktemp)\"");
    let _ = writeln!(out, "trap 'rm -f \"${{NFT_TMP}}\"' EXIT");

    let rep = match load_policy_checked(primary, cache, now) {
        Ok(r) => r,
        Err(fail) => {
            let _ = writeln!(
                out,
                "# Policy fail-closed ({}): {}",
                fail.reason.as_str(),
                fail.detail
            );
            let _ = writeln!(out, "cat > \"${{NFT_TMP}}\" <<'NFT_EOF'");
            let _ = writeln!(out, "add table inet wt_policy");
            let _ = writeln!(out, "delete table inet wt_policy");
            let _ = writeln!(out, "table inet wt_policy {{");
            let _ = writeln!(
                out,
                "    chain prerouting {{ type filter hook prerouting priority -150; policy accept; }}"
            );
            let _ = writeln!(out, "    chain forward {{");
            let _ = writeln!(
                out,
                "        type filter hook forward priority 0; policy drop;"
            );
            for iif in &iif_exprs {
                let _ = writeln!(out, "        {iif} drop");
            }
            let _ = writeln!(out, "    }}");
            let _ = writeln!(
                out,
                "    chain postrouting {{ type nat hook postrouting priority 100; policy accept; }}"
            );
            let _ = writeln!(out, "}}");
            let _ = writeln!(out, "NFT_EOF");
            let _ = writeln!(out, "nft -c -f \"${{NFT_TMP}}\"");
            let _ = writeln!(out, "nft -f \"${{NFT_TMP}}\"");
            return out;
        }
    };

    let snap = &rep.snapshot;
    let remaining_ttl = snap.expires_at.saturating_sub(now);
    if remaining_ttl == 0 {
        let _ = writeln!(out, "# Remaining TTL is 0s -> atomic fail-closed drop");
        let _ = writeln!(out, "cat > \"${{NFT_TMP}}\" <<'NFT_EOF'");
        let _ = writeln!(out, "add table inet wt_policy");
        let _ = writeln!(out, "delete table inet wt_policy");
        let _ = writeln!(out, "table inet wt_policy {{");
        let _ = writeln!(out, "    chain forward {{");
        let _ = writeln!(
            out,
            "        type filter hook forward priority 0; policy drop;"
        );
        for iif in &iif_exprs {
            let _ = writeln!(out, "        {iif} drop");
        }
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out, "NFT_EOF");
        let _ = writeln!(out, "nft -c -f \"${{NFT_TMP}}\"");
        let _ = writeln!(out, "nft -f \"${{NFT_TMP}}\"");
        return out;
    }

    let _ = writeln!(
        out,
        "# WyTunnel atomic dual-stack bridge policy v{} (source={}, min_grant_gen={}, ttl={}s)",
        snap.version,
        rep.source.as_str(),
        snap.min_grant_generation,
        remaining_ttl
    );

    let exit_tables = assign_factual_exit_tables(&snap.exits);

    // Stage 1: Prepare new version's IPv4 + IPv6 routing tables & reserved ip/ip6 rules BEFORE touching nftables.
    let _ = writeln!(
        out,
        "# Stage 1: prepare dual-stack routing tables and reserved ip/ip6 rules (prefs 2000..3899)"
    );
    let mut keep_prefs: BTreeSet<u32> = BTreeSet::new();
    for (eid, ep) in &snap.exits {
        let tid = exit_tables[eid];
        let offset = tid - TABLE_ID_BASE;
        let lookup_pref = RULE_PREF_LOOKUP_BASE + offset;
        let bh_pref = RULE_PREF_BLACKHOLE_BASE + offset;
        keep_prefs.insert(lookup_pref);
        keep_prefs.insert(bh_pref);

        // IPv4 route + rule + blackhole guard
        if ep.is_local_bridge {
            let _ = writeln!(
                out,
                "ip route replace default via {local_gw} dev {} table {tid}",
                ep.tunnel_if
            );
        } else {
            let _ = writeln!(
                out,
                "ip route replace default dev {} table {tid} 2>/dev/null || ip route replace blackhole default table {tid}",
                ep.tunnel_if
            );
        }
        let _ = writeln!(
            out,
            "ip rule show pref {lookup_pref} | grep -q 'lookup {tid}' || {{ ip rule del pref {lookup_pref} 2>/dev/null || true; ip rule add pref {lookup_pref} fwmark 0x{tid:x}/0xffff lookup {tid}; }}"
        );
        let _ = writeln!(
            out,
            "ip rule show pref {bh_pref} | grep -q 'blackhole' || {{ ip rule del pref {bh_pref} 2>/dev/null || true; ip rule add pref {bh_pref} fwmark 0x{tid:x}/0xffff blackhole; }}"
        );

        // IPv6 route + rule + fail-closed blackhole guard
        if ep.public_ip6.is_some() {
            if ep.is_local_bridge {
                if let Some(gw6) = local_gw6 {
                    let _ = writeln!(
                        out,
                        "ip -6 route replace default via {gw6} dev {} table {tid} 2>/dev/null || ip -6 route replace blackhole default table {tid}",
                        ep.tunnel_if
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "ip -6 route replace default dev {} table {tid} 2>/dev/null || ip -6 route replace blackhole default table {tid}",
                        ep.tunnel_if
                    );
                }
            } else {
                let _ = writeln!(
                    out,
                    "ip -6 route replace default dev {} table {tid} 2>/dev/null || ip -6 route replace blackhole default table {tid}",
                    ep.tunnel_if
                );
            }
        } else {
            let _ = writeln!(
                out,
                "ip -6 route replace blackhole default table {tid} 2>/dev/null || true"
            );
        }
        let _ = writeln!(
            out,
            "ip -6 rule show pref {lookup_pref} | grep -q 'lookup {tid}' || {{ ip -6 rule del pref {lookup_pref} 2>/dev/null || true; ip -6 rule add pref {lookup_pref} fwmark 0x{tid:x}/0xffff lookup {tid}; }}"
        );
        let _ = writeln!(
            out,
            "ip -6 rule show pref {bh_pref} | grep -q 'blackhole' || {{ ip -6 rule del pref {bh_pref} 2>/dev/null || true; ip -6 rule add pref {bh_pref} fwmark 0x{tid:x}/0xffff blackhole; }}"
        );
    }

    // Build complete atomic Dual-Stack nftables ruleset.
    let mut nft = Vec::<String>::new();
    nft.push("add table inet wt_policy".to_string());
    nft.push("delete table inet wt_policy".to_string());
    nft.push("table inet wt_policy {".to_string());

    // Destination-country IPv4 CIDR interval sets.
    let mut all_known_cidrs: Vec<Ipv4Cidr> = Vec::new();
    for (cc, cidrs) in &snap.geo_cidrs {
        if cidrs.is_empty() {
            continue;
        }
        let elems: Vec<String> = cidrs.iter().map(|c| c.to_string()).collect();
        nft.push(format!("    set geo_cc_{cc} {{"));
        nft.push("        type ipv4_addr".to_string());
        nft.push("        flags interval".to_string());
        nft.push("        auto-merge".to_string());
        nft.push(format!("        elements = {{ {} }}", elems.join(", ")));
        nft.push("    }".to_string());
        for c in cidrs {
            if !all_known_cidrs.contains(c) {
                all_known_cidrs.push(*c);
            }
        }
    }
    if !all_known_cidrs.is_empty() {
        let elems: Vec<String> = all_known_cidrs.iter().map(|c| c.to_string()).collect();
        nft.push("    set geo_known {".to_string());
        nft.push("        type ipv4_addr".to_string());
        nft.push("        flags interval".to_string());
        nft.push("        auto-merge".to_string());
        nft.push(format!("        elements = {{ {} }}", elems.join(", ")));
        nft.push("    }".to_string());
    }

    // Destination-country IPv6 CIDR interval sets.
    let mut all_known_cidrs6: Vec<Ipv6Cidr> = Vec::new();
    for (cc, cidrs) in &snap.geo_cidrs6 {
        if cidrs.is_empty() {
            continue;
        }
        let elems: Vec<String> = cidrs.iter().map(|c| c.to_string()).collect();
        nft.push(format!("    set geo6_cc_{cc} {{"));
        nft.push("        type ipv6_addr".to_string());
        nft.push("        flags interval".to_string());
        nft.push("        auto-merge".to_string());
        nft.push(format!("        elements = {{ {} }}", elems.join(", ")));
        nft.push("    }".to_string());
        for c in cidrs {
            if !all_known_cidrs6.contains(c) {
                all_known_cidrs6.push(*c);
            }
        }
    }
    if !all_known_cidrs6.is_empty() {
        let elems: Vec<String> = all_known_cidrs6.iter().map(|c| c.to_string()).collect();
        nft.push("    set geo6_known {".to_string());
        nft.push("        type ipv6_addr".to_string());
        nft.push("        flags interval".to_string());
        nft.push("        auto-merge".to_string());
        nft.push(format!("        elements = {{ {} }}", elems.join(", ")));
        nft.push("    }".to_string());
    }

    // Autonomous kernel-expiring grant sets: IPv4 `/32` (`@active_grants`) & exact IPv6 `/128` (`@active_grants6`).
    let mut grant_elems: Vec<String> = Vec::new();
    let mut grant_elems6: Vec<String> = Vec::new();
    for key in snap.keys.values() {
        if key.revoked {
            continue;
        }
        let perms = snap.effective_permissions(key);
        for (eid, ep) in &snap.exits {
            if !ep.is_eligible_for_strict_routing() || !perms.permits_exit(ep) {
                continue;
            }
            let tid = exit_tables[eid];
            let eff_gen = snap.effective_grant_generation(key, ep);
            let mark = full_flow_mark(key, eff_gen, tid);
            grant_elems.push(format!(
                "{} . 0x{mark:08x} timeout __WT_REM_TTL__s",
                key.client_ip
            ));
            if perms.ipv6_allowed
                && let (Some(c6), Some(_)) = (key.client_ip6, ep.public_ip6)
            {
                grant_elems6.push(format!("{c6} . 0x{mark:08x} timeout __WT_REM_TTL__s"));
            }
        }
    }

    nft.push("    set active_grants {".to_string());
    nft.push("        type ipv4_addr . mark".to_string());
    nft.push("        flags timeout".to_string());
    if !grant_elems.is_empty() {
        nft.push(format!(
            "        elements = {{ {} }}",
            grant_elems.join(", ")
        ));
    }
    nft.push("    }".to_string());

    nft.push("    set active_grants6 {".to_string());
    nft.push("        type ipv6_addr . mark".to_string());
    nft.push("        flags timeout".to_string());
    if !grant_elems6.is_empty() {
        nft.push(format!(
            "        elements = {{ {} }}",
            grant_elems6.join(", ")
        ));
    }
    nft.push("    }".to_string());

    // Prerouting chain:
    nft.push("    chain prerouting {".to_string());
    nft.push("        type filter hook prerouting priority -150; policy accept;".to_string());
    for iif in &iif_exprs {
        nft.push(format!(
            "        {iif} ct state established,related meta mark set ct mark"
        ));
    }

    let mut check_dest_deny_rules: Vec<String> = Vec::new();
    let mut ipv6_allowed_clients: Vec<Ipv6Addr> = Vec::new();

    for (kid, key) in &snap.keys {
        if key.revoked {
            check_dest_deny_rules.push(format!("        ip saddr {} drop", key.client_ip));
            if let Some(c6) = key.client_ip6 {
                check_dest_deny_rules.push(format!("        ip6 saddr {c6} drop"));
            }
            continue;
        }
        let perms = snap.effective_permissions(key);
        if perms.ipv6_allowed
            && let Some(c6) = key.client_ip6
        {
            ipv6_allowed_clients.push(c6);
        }

        let mut proto_port_matchers: Vec<(Ipv4Cidr, u8, u16)> = Vec::new();
        let mut cidr_matchers: Vec<Ipv4Cidr> = Vec::new();
        let mut dns_cidrs: Vec<Ipv4Cidr> = Vec::new();
        let mut proto_port_matchers6: Vec<(Ipv6Cidr, u8, u16)> = Vec::new();
        let mut cidr_matchers6: Vec<Ipv6Cidr> = Vec::new();
        let mut dns_cidrs6: Vec<Ipv6Cidr> = Vec::new();
        let mut country_matchers: BTreeSet<String> = BTreeSet::new();
        let mut has_unknown_geo = false;

        for r in &snap.rules {
            let applies = match (&r.key_id, &r.user_id) {
                (Some(k), _) => k == kid,
                (None, Some(u)) => u == &key.user_id,
                (None, None) => true,
            };
            if !applies {
                continue;
            }
            match &r.matcher {
                DestMatcher::CidrProtoPort { cidr, proto, dport }
                    if !proto_port_matchers.contains(&(*cidr, *proto, *dport)) =>
                {
                    proto_port_matchers.push((*cidr, *proto, *dport));
                }
                DestMatcher::Cidr(c) if !cidr_matchers.contains(c) => cidr_matchers.push(*c),
                DestMatcher::Dns(Some(c)) if !dns_cidrs.contains(c) => dns_cidrs.push(*c),
                DestMatcher::CidrProtoPort6 { cidr, proto, dport }
                    if !proto_port_matchers6.contains(&(*cidr, *proto, *dport)) =>
                {
                    proto_port_matchers6.push((*cidr, *proto, *dport));
                }
                DestMatcher::Cidr6(c) if !cidr_matchers6.contains(c) => cidr_matchers6.push(*c),
                DestMatcher::Dns6(Some(c)) if !dns_cidrs6.contains(c) => dns_cidrs6.push(*c),
                DestMatcher::DestCountry(cc) => {
                    country_matchers.insert(cc.clone());
                }
                DestMatcher::UnknownGeo => {
                    has_unknown_geo = true;
                }
                _ => {}
            }
        }
        proto_port_matchers.sort_by_key(|(c, p, d)| (std::cmp::Reverse(c.prefix_len()), *p, *d));
        cidr_matchers.sort_by_key(|c| std::cmp::Reverse(c.prefix_len()));
        dns_cidrs.sort_by_key(|c| std::cmp::Reverse(c.prefix_len()));
        proto_port_matchers6.sort_by_key(|(c, p, d)| (std::cmp::Reverse(c.prefix_len()), *p, *d));
        cidr_matchers6.sort_by_key(|c| std::cmp::Reverse(c.prefix_len()));
        dns_cidrs6.sort_by_key(|c| std::cmp::Reverse(c.prefix_len()));

        // --- IPv4 rules ---
        for &(c, proto, dport) in &proto_port_matchers {
            let dec = snap.resolve(&RouteQuery {
                key_id: kid,
                dst_ip: Some(c.network_addr()),
                dst_country: None,
                proto,
                dport,
                is_ipv6: false,
                now_epoch_sec: now,
            });
            let proto_kw = if proto == 6 { "tcp" } else { "udp" };
            emit_bridge_rule_v4(
                &mut nft,
                &mut check_dest_deny_rules,
                &iif_exprs,
                key,
                Some(format!("ip daddr {c} {proto_kw} dport {dport}")),
                &dec,
                &exit_tables,
            );
        }

        // DNS/DoT (53 and 853) CIDR rules
        for dc in &dns_cidrs {
            let dec = snap.resolve(&RouteQuery {
                key_id: kid,
                dst_ip: Some(dc.network_addr()),
                dst_country: None,
                proto: 17,
                dport: 53,
                is_ipv6: false,
                now_epoch_sec: now,
            });
            emit_bridge_rule_v4(
                &mut nft,
                &mut check_dest_deny_rules,
                &iif_exprs,
                key,
                Some(format!(
                    "ip daddr {dc} meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }}"
                )),
                &dec,
                &exit_tables,
            );
        }

        // Catch-all IPv4 DNS/DoT (53 and 853) rule -> drops rogue resolvers if policy drops DNS!
        let dns_def = snap.resolve(&RouteQuery {
            key_id: kid,
            dst_ip: None,
            dst_country: None,
            proto: 17,
            dport: 53,
            is_ipv6: false,
            now_epoch_sec: now,
        });
        emit_bridge_rule_v4(
            &mut nft,
            &mut check_dest_deny_rules,
            &iif_exprs,
            key,
            Some("meta l4proto { tcp, udp } th dport { 53, 853 }".to_string()),
            &dns_def,
            &exit_tables,
        );

        for c in &cidr_matchers {
            let dec = snap.resolve(&RouteQuery {
                key_id: kid,
                dst_ip: Some(c.network_addr()),
                dst_country: None,
                proto: 6,
                dport: 443,
                is_ipv6: false,
                now_epoch_sec: now,
            });
            emit_bridge_rule_v4(
                &mut nft,
                &mut check_dest_deny_rules,
                &iif_exprs,
                key,
                Some(format!("ip daddr {c}")),
                &dec,
                &exit_tables,
            );
        }

        for cc in &country_matchers {
            if !snap.geo_cidrs.contains_key(cc) {
                continue;
            }
            let dec = snap.resolve(&RouteQuery {
                key_id: kid,
                dst_ip: None,
                dst_country: Some(cc.as_str()),
                proto: 6,
                dport: 443,
                is_ipv6: false,
                now_epoch_sec: now,
            });
            emit_bridge_rule_v4(
                &mut nft,
                &mut check_dest_deny_rules,
                &iif_exprs,
                key,
                Some(format!("ip daddr @geo_cc_{cc}")),
                &dec,
                &exit_tables,
            );
        }

        if has_unknown_geo && !all_known_cidrs.is_empty() {
            let dec = snap.resolve(&RouteQuery {
                key_id: kid,
                dst_ip: None,
                dst_country: None,
                proto: 6,
                dport: 443,
                is_ipv6: false,
                now_epoch_sec: now,
            });
            emit_bridge_rule_v4(
                &mut nft,
                &mut check_dest_deny_rules,
                &iif_exprs,
                key,
                Some("ip daddr != @geo_known".to_string()),
                &dec,
                &exit_tables,
            );
        }

        let def_dec = snap.resolve(&RouteQuery {
            key_id: kid,
            dst_ip: None,
            dst_country: Some("__DEFAULT__"),
            proto: 6,
            dport: 443,
            is_ipv6: false,
            now_epoch_sec: now,
        });
        emit_bridge_rule_v4(
            &mut nft,
            &mut check_dest_deny_rules,
            &iif_exprs,
            key,
            None,
            &def_dec,
            &exit_tables,
        );

        // --- IPv6 rules (exact /128 client_ip6) ---
        if perms.ipv6_allowed
            && let Some(client_ip6) = key.client_ip6
        {
            for &(c6, proto, dport) in &proto_port_matchers6 {
                let dec = snap.resolve_v6(&RouteQueryV6 {
                    key_id: kid,
                    dst_ip6: c6.network_addr(),
                    dst_country: None,
                    proto,
                    dport,
                    now_epoch_sec: now,
                });
                let proto_kw = if proto == 6 { "tcp" } else { "udp" };
                emit_bridge_rule_v6(
                    &mut nft,
                    &mut check_dest_deny_rules,
                    &iif_exprs,
                    key,
                    client_ip6,
                    Some(format!("ip6 daddr {c6} {proto_kw} dport {dport}")),
                    &dec,
                    &exit_tables,
                );
            }

            // IPv6 DNS/DoT (53 and 853) CIDR rules
            for dc6 in &dns_cidrs6 {
                let dec = snap.resolve_v6(&RouteQueryV6 {
                    key_id: kid,
                    dst_ip6: dc6.network_addr(),
                    dst_country: None,
                    proto: 17,
                    dport: 53,
                    now_epoch_sec: now,
                });
                emit_bridge_rule_v6(
                    &mut nft,
                    &mut check_dest_deny_rules,
                    &iif_exprs,
                    key,
                    client_ip6,
                    Some(format!(
                        "ip6 daddr {dc6} meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }}"
                    )),
                    &dec,
                    &exit_tables,
                );
            }

            // Catch-all IPv6 DNS/DoT (53 and 853) using RFC 6666 discard-only sentinel (100::/64).
            let dns6_def = snap.resolve_v6(&RouteQueryV6 {
                key_id: kid,
                dst_ip6: Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0x53),
                dst_country: Some("__DEFAULT__"),
                proto: 17,
                dport: 53,
                now_epoch_sec: now,
            });
            emit_bridge_rule_v6(
                &mut nft,
                &mut check_dest_deny_rules,
                &iif_exprs,
                key,
                client_ip6,
                Some("meta l4proto { tcp, udp } th dport { 53, 853 }".to_string()),
                &dns6_def,
                &exit_tables,
            );

            for c6 in &cidr_matchers6 {
                let dec = snap.resolve_v6(&RouteQueryV6 {
                    key_id: kid,
                    dst_ip6: c6.network_addr(),
                    dst_country: None,
                    proto: 6,
                    dport: 443,
                    now_epoch_sec: now,
                });
                emit_bridge_rule_v6(
                    &mut nft,
                    &mut check_dest_deny_rules,
                    &iif_exprs,
                    key,
                    client_ip6,
                    Some(format!("ip6 daddr {c6}")),
                    &dec,
                    &exit_tables,
                );
            }

            for cc in &country_matchers {
                if !snap.geo_cidrs6.contains_key(cc) {
                    continue;
                }
                let dec = snap.resolve_v6(&RouteQueryV6 {
                    key_id: kid,
                    dst_ip6: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
                    dst_country: Some(cc.as_str()),
                    proto: 6,
                    dport: 443,
                    now_epoch_sec: now,
                });
                emit_bridge_rule_v6(
                    &mut nft,
                    &mut check_dest_deny_rules,
                    &iif_exprs,
                    key,
                    client_ip6,
                    Some(format!("ip6 daddr @geo6_cc_{cc}")),
                    &dec,
                    &exit_tables,
                );
            }

            if has_unknown_geo && !all_known_cidrs6.is_empty() {
                let dec = snap.resolve_v6(&RouteQueryV6 {
                    key_id: kid,
                    dst_ip6: Ipv6Addr::new(0x2001, 0x0db8, 0xfffe, 0, 0, 0, 0, 1),
                    dst_country: None,
                    proto: 6,
                    dport: 443,
                    now_epoch_sec: now,
                });
                emit_bridge_rule_v6(
                    &mut nft,
                    &mut check_dest_deny_rules,
                    &iif_exprs,
                    key,
                    client_ip6,
                    Some("ip6 daddr != @geo6_known".to_string()),
                    &dec,
                    &exit_tables,
                );
            }

            let def_dec6 = snap.resolve_v6(&RouteQueryV6 {
                key_id: kid,
                dst_ip6: Ipv6Addr::new(0x2001, 0x0db8, 0xfffd, 0, 0, 0, 0, 1),
                dst_country: Some("__DEFAULT__"),
                proto: 6,
                dport: 443,
                now_epoch_sec: now,
            });
            emit_bridge_rule_v6(
                &mut nft,
                &mut check_dest_deny_rules,
                &iif_exprs,
                key,
                client_ip6,
                None,
                &def_dec6,
                &exit_tables,
            );
        }
    }
    nft.push("    }".to_string());

    // Specificity-ordered destination deny checker (IPv4 + IPv6).
    nft.push("    chain check_dest_deny {".to_string());
    for line in check_dest_deny_rules {
        nft.push(line);
    }
    nft.push("    }".to_string());

    // Forward chain (strict fail-closed, TCP MSS clamp, grant-scoped ICMP/ICMPv6 PTB, autonomous TTL + dual-stack grants).
    nft.push("    chain forward {".to_string());
    nft.push("        type filter hook forward priority 0; policy drop;".to_string());
    nft.push("        tcp flags syn tcp option maxseg size set rt mtu".to_string());
    if ipv6_allowed_clients.is_empty() {
        for iif in &iif_exprs {
            nft.push(format!("        {iif} meta nfproto ipv6 drop"));
        }
    }
    for iif in &iif_exprs {
        nft.push(format!("        {iif} meta mark {DROP_MARK} drop"));
        nft.push(format!("        {iif} jump check_dest_deny"));
        // Grant-scoped related ICMP/ICMPv6 PMTUD errors from client side (fail-closed on expiry/revocation).
        nft.push(format!(
            "        {iif} ct state related icmp type destination-unreachable ip saddr . ct mark @active_grants accept"
        ));
        nft.push(format!(
            "        {iif} ct state related icmpv6 type {{ packet-too-big, destination-unreachable, time-exceeded }} ip6 saddr . ct mark @active_grants6 accept"
        ));
    }
    // Outbound client -> pinned exit: MUST be in @active_grants / @active_grants6 AND exit via exact tunnel_if.
    for (eid, ep) in &snap.exits {
        let tid = exit_tables[eid];
        for iif in &iif_exprs {
            nft.push(format!(
                "        {iif} meta mark and 0x0000ffff == 0x{tid:04x} ip saddr . meta mark @active_grants oifname \"{}\" accept",
                ep.tunnel_if
            ));
            if ep.public_ip6.is_some() {
                nft.push(format!(
                    "        {iif} meta mark and 0x0000ffff == 0x{tid:04x} ip6 saddr . meta mark @active_grants6 oifname \"{}\" accept",
                    ep.tunnel_if
                ));
            }
        }
    }
    // Return traffic -> client (including grant-scoped related ICMP/ICMPv6 PTB): MUST belong to an active grant!
    for oif in &oif_exprs {
        nft.push(format!(
            "        {oif} ct state related icmp type destination-unreachable ip daddr . ct mark @active_grants accept"
        ));
        nft.push(format!(
            "        {oif} ct state related icmpv6 type {{ packet-too-big, destination-unreachable, time-exceeded }} ip6 daddr . ct mark @active_grants6 accept"
        ));
        nft.push(format!(
            "        {oif} ct state established,related ip daddr . ct mark @active_grants accept"
        ));
        nft.push(format!(
            "        {oif} ct state established,related ip6 daddr . ct mark @active_grants6 accept"
        ));
    }
    nft.push("    }".to_string());

    // Postrouting NAT for local bridge exits (IPv4 + IPv6).
    nft.push("    chain postrouting {".to_string());
    nft.push("        type nat hook postrouting priority 100; policy accept;".to_string());
    for (eid, ep) in &snap.exits {
        if ep.is_local_bridge {
            let tid = exit_tables[eid];
            nft.push(format!(
                "        meta mark and 0x0000ffff == 0x{tid:04x} oifname \"{}\" snat ip to {}",
                ep.tunnel_if, ep.public_ip
            ));
            if let Some(ip6) = ep.public_ip6 {
                nft.push(format!(
                    "        meta mark and 0x0000ffff == 0x{tid:04x} oifname \"{}\" snat ip6 to {ip6}",
                    ep.tunnel_if
                ));
            }
        }
    }
    nft.push("    }".to_string());
    nft.push("}".to_string());

    let _ = writeln!(
        out,
        "# Stage 2: validate complete nftables transaction before touching kernel"
    );
    let _ = writeln!(
        out,
        "# Stage 2: recompute remaining TTL against absolute expires_at at apply time"
    );
    let _ = writeln!(out, "EXPIRES_AT={}", snap.expires_at);
    let _ = writeln!(out, "NOW_APPLY=\"${{WT_POLICY_APPLY_NOW:-$(date +%s)}}\"");
    let _ = writeln!(out, "REM_TTL=$(( EXPIRES_AT - NOW_APPLY ))");
    let _ = writeln!(out, "if (( REM_TTL <= 0 )); then");
    let _ = writeln!(out, "  cat > \"${{NFT_TMP}}\" <<'NFT_EXPIRED_EOF'");
    let _ = writeln!(out, "add table inet wt_policy");
    let _ = writeln!(out, "delete table inet wt_policy");
    let _ = writeln!(out, "table inet wt_policy {{");
    let _ = writeln!(out, "    chain forward {{");
    let _ = writeln!(
        out,
        "        type filter hook forward priority 0; policy drop;"
    );
    for iif in &iif_exprs {
        let _ = writeln!(out, "        {iif} drop");
    }
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out, "NFT_EXPIRED_EOF");
    let _ = writeln!(out, "  nft -c -f \"${{NFT_TMP}}\"");
    let _ = writeln!(out, "  nft -f \"${{NFT_TMP}}\"");
    let _ = writeln!(out, "  exit 0");
    let _ = writeln!(out, "fi");
    let _ = writeln!(out, "cat > \"${{NFT_TMP}}\" <<'NFT_EOF'");
    for line in &nft {
        let _ = writeln!(out, "{line}");
    }
    let _ = writeln!(out, "NFT_EOF");
    let _ = writeln!(
        out,
        "sed -i \"s/__WT_REM_TTL__/${{REM_TTL}}/g\" \"${{NFT_TMP}}\""
    );
    let _ = writeln!(out, "nft -c -f \"${{NFT_TMP}}\"");

    let _ = writeln!(out, "# Stage 3: atomic nftables swap");
    let _ = writeln!(out, "nft -f \"${{NFT_TMP}}\"");

    // Stage 4: Clean up ONLY obsolete ip/ip6 rules inside our reserved pref range 2000..3899.
    let _ = writeln!(
        out,
        "# Stage 4: remove obsolete reserved ip/ip6 rules not referenced by current snapshot"
    );
    let keep_list: Vec<String> = keep_prefs.iter().map(|p| p.to_string()).collect();
    let _ = writeln!(out, "KEEP_PREFS=\" {} \"", keep_list.join(" "));
    let _ = writeln!(
        out,
        "for pref in $(ip rule show | awk -F: '$1 >= 2000 && $1 <= 3899 {{print $1}}'); do"
    );
    let _ = writeln!(
        out,
        "  if [[ \"${{KEEP_PREFS}}\" != *\" ${{pref}} \"* ]]; then"
    );
    let _ = writeln!(
        out,
        "    ip rule del pref \"${{pref}}\" 2>/dev/null || true"
    );
    let _ = writeln!(out, "  fi");
    let _ = writeln!(out, "done");
    let _ = writeln!(
        out,
        "for pref in $(ip -6 rule show | awk -F: '$1 >= 2000 && $1 <= 3899 {{print $1}}'); do"
    );
    let _ = writeln!(
        out,
        "  if [[ \"${{KEEP_PREFS}}\" != *\" ${{pref}} \"* ]]; then"
    );
    let _ = writeln!(
        out,
        "    ip -6 rule del pref \"${{pref}}\" 2>/dev/null || true"
    );
    let _ = writeln!(out, "  fi");
    let _ = writeln!(out, "done");
    out
}

fn emit_bridge_rule_v4(
    nft: &mut Vec<String>,
    check_dest_deny_rules: &mut Vec<String>,
    iif_exprs: &[String],
    key: &ClientKey,
    extra_match: Option<String>,
    dec: &RouteDecision,
    exit_tables: &BTreeMap<String, u32>,
) {
    let m = extra_match.map(|s| format!(" {s}")).unwrap_or_default();
    match dec {
        RouteDecision::ForwardL3 {
            exit_id,
            grant_generation,
            ..
        }
        | RouteDecision::LocalBridge {
            exit_id,
            grant_generation,
            ..
        } => {
            if let Some(&tid) = exit_tables.get(exit_id) {
                let mark = full_flow_mark(key, *grant_generation, tid);
                for iif in iif_exprs {
                    nft.push(format!(
                        "        {iif} ct state new ip saddr {}{m} meta mark == 0 meta mark set 0x{mark:08x} ct mark set meta mark",
                        key.client_ip
                    ));
                }
                if !m.is_empty() {
                    check_dest_deny_rules
                        .push(format!("        ip saddr {}{m} return", key.client_ip));
                }
            }
        }
        RouteDecision::Drop { reason, .. } => {
            for iif in iif_exprs {
                nft.push(format!(
                    "        {iif} ct state new ip saddr {}{m} meta mark == 0 meta mark set {DROP_MARK} ct mark set {DROP_MARK} comment \"drop:{}\"",
                    key.client_ip,
                    reason.as_str()
                ));
            }
            if !m.is_empty() {
                check_dest_deny_rules.push(format!(
                    "        ip saddr {}{m} drop comment \"enforce_drop:{}\"",
                    key.client_ip,
                    reason.as_str()
                ));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_bridge_rule_v6(
    nft: &mut Vec<String>,
    check_dest_deny_rules: &mut Vec<String>,
    iif_exprs: &[String],
    key: &ClientKey,
    client_ip6: Ipv6Addr,
    extra_match: Option<String>,
    dec: &RouteDecision,
    exit_tables: &BTreeMap<String, u32>,
) {
    let m = extra_match.map(|s| format!(" {s}")).unwrap_or_default();
    match dec {
        RouteDecision::ForwardL3 {
            exit_id,
            grant_generation,
            ..
        }
        | RouteDecision::LocalBridge {
            exit_id,
            grant_generation,
            ..
        } => {
            if let Some(&tid) = exit_tables.get(exit_id) {
                let mark = full_flow_mark(key, *grant_generation, tid);
                for iif in iif_exprs {
                    nft.push(format!(
                        "        {iif} ct state new ip6 saddr {client_ip6}{m} meta mark == 0 meta mark set 0x{mark:08x} ct mark set meta mark"
                    ));
                }
                if !m.is_empty() {
                    check_dest_deny_rules.push(format!("        ip6 saddr {client_ip6}{m} return"));
                }
            }
        }
        RouteDecision::Drop { reason, .. } => {
            for iif in iif_exprs {
                nft.push(format!(
                    "        {iif} ct state new ip6 saddr {client_ip6}{m} meta mark == 0 meta mark set {DROP_MARK} ct mark set {DROP_MARK} comment \"drop:{}\"",
                    reason.as_str()
                ));
            }
            if !m.is_empty() {
                check_dest_deny_rules.push(format!(
                    "        ip6 saddr {client_ip6}{m} drop comment \"enforce_drop:{}\"",
                    reason.as_str()
                ));
            }
        }
    }
}

fn render_node_script_to_string(
    primary: Option<&std::path::Path>,
    cache: Option<&std::path::Path>,
    now: u64,
    node_id: &str,
    wan_if: &str,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "#!/usr/bin/env bash");
    let _ = writeln!(out, "set -euo pipefail");
    let _ = writeln!(out, "NFT_TMP=\"$(mktemp)\"");
    let _ = writeln!(out, "trap 'rm -f \"${{NFT_TMP}}\"' EXIT");

    let rep = match load_policy_checked(primary, cache, now) {
        Ok(r) => r,
        Err(fail) => {
            let _ = writeln!(
                out,
                "# Node fail-closed ({}): {}",
                fail.reason.as_str(),
                fail.detail
            );
            let _ = writeln!(out, "cat > \"${{NFT_TMP}}\" <<'NFT_EOF'");
            let _ = writeln!(out, "add table inet wt_node");
            let _ = writeln!(out, "delete table inet wt_node");
            let _ = writeln!(out, "table inet wt_node {{");
            let _ = writeln!(
                out,
                "    chain forward {{ type filter hook forward priority 0; policy drop; }}"
            );
            let _ = writeln!(out, "}}");
            let _ = writeln!(out, "NFT_EOF");
            let _ = writeln!(out, "nft -c -f \"${{NFT_TMP}}\"");
            let _ = writeln!(out, "nft -f \"${{NFT_TMP}}\"");
            return out;
        }
    };

    let snap = &rep.snapshot;
    let remaining_ttl = snap.expires_at.saturating_sub(now);
    let node_exits: Vec<(&String, &ExitEndpoint)> = snap
        .exits
        .iter()
        .filter(|(_, ep)| !ep.is_local_bridge && ep.node_id == node_id)
        .collect();

    if remaining_ttl == 0 || node_exits.is_empty() {
        let _ = writeln!(
            out,
            "# No active grants or remaining TTL=0 for node {node_id} -> fail-closed drop"
        );
        let _ = writeln!(out, "cat > \"${{NFT_TMP}}\" <<'NFT_EOF'");
        let _ = writeln!(out, "add table inet wt_node");
        let _ = writeln!(out, "delete table inet wt_node");
        let _ = writeln!(out, "table inet wt_node {{");
        let _ = writeln!(
            out,
            "    chain forward {{ type filter hook forward priority 0; policy drop; }}"
        );
        let _ = writeln!(out, "}}");
        let _ = writeln!(out, "NFT_EOF");
        let _ = writeln!(out, "nft -c -f \"${{NFT_TMP}}\"");
        let _ = writeln!(out, "nft -f \"${{NFT_TMP}}\"");
        return out;
    }

    let exit_tables = assign_factual_exit_tables(&snap.exits);
    let mut keep_prefs: BTreeSet<u32> = BTreeSet::new();

    // Stage 1: Prepare per-TUN IPv4 (/32) and IPv6 (/128) return routes for permitted clients.
    for (eid, ep) in &node_exits {
        let tid = exit_tables[*eid];
        let offset = tid - TABLE_ID_BASE;
        let pref = RULE_PREF_LOOKUP_BASE + offset;
        keep_prefs.insert(pref);
        let _ = writeln!(
            out,
            "sysctl -q -w net.ipv4.conf.{}.rp_filter=0 2>/dev/null || true",
            ep.tunnel_if
        );
        for key in snap.keys.values() {
            if key.revoked {
                continue;
            }
            let perms = snap.effective_permissions(key);
            if ep.is_eligible_for_strict_routing() && perms.permits_exit(ep) {
                let _ = writeln!(
                    out,
                    "ip route replace {}/32 dev {} table {tid} 2>/dev/null || true",
                    key.client_ip, ep.tunnel_if
                );
                if perms.ipv6_allowed
                    && let (Some(c6), Some(_)) = (key.client_ip6, ep.public_ip6)
                {
                    let _ = writeln!(
                        out,
                        "ip -6 route replace {c6}/128 dev {} table {tid} 2>/dev/null || true",
                        ep.tunnel_if
                    );
                }
            }
        }
        let _ = writeln!(
            out,
            "ip rule show pref {pref} | grep -q 'lookup {tid}' || {{ ip rule del pref {pref} 2>/dev/null || true; ip rule add pref {pref} fwmark 0x{tid:x}/0xffff lookup {tid}; }}"
        );
        let _ = writeln!(
            out,
            "ip -6 rule show pref {pref} | grep -q 'lookup {tid}' || {{ ip -6 rule del pref {pref} 2>/dev/null || true; ip -6 rule add pref {pref} fwmark 0x{tid:x}/0xffff lookup {tid}; }}"
        );
    }

    // Build atomic Dual-Stack exit-node nftables `table inet wt_node`.
    let mut grant_elems: Vec<String> = Vec::new();
    let mut grant_elems6: Vec<String> = Vec::new();
    for (_, ep) in &node_exits {
        if !ep.is_eligible_for_strict_routing() {
            continue;
        }
        for key in snap.keys.values() {
            if key.revoked {
                continue;
            }
            let perms = snap.effective_permissions(key);
            if perms.permits_exit(ep) {
                grant_elems.push(format!(
                    "\"{}\" . {} timeout __WT_REM_TTL__s",
                    ep.tunnel_if, key.client_ip
                ));
                if perms.ipv6_allowed
                    && let (Some(c6), Some(_)) = (key.client_ip6, ep.public_ip6)
                {
                    grant_elems6.push(format!(
                        "\"{}\" . {c6} timeout __WT_REM_TTL__s",
                        ep.tunnel_if
                    ));
                }
            }
        }
    }

    let _ = writeln!(
        out,
        "# Recompute remaining TTL against absolute expires_at at apply time"
    );
    let _ = writeln!(out, "EXPIRES_AT={}", snap.expires_at);
    let _ = writeln!(out, "NOW_APPLY=\"${{WT_POLICY_APPLY_NOW:-$(date +%s)}}\"");
    let _ = writeln!(out, "REM_TTL=$(( EXPIRES_AT - NOW_APPLY ))");
    let _ = writeln!(out, "if (( REM_TTL <= 0 )); then");
    let _ = writeln!(out, "  cat > \"${{NFT_TMP}}\" <<'NFT_EXPIRED_EOF'");
    let _ = writeln!(out, "add table inet wt_node");
    let _ = writeln!(out, "delete table inet wt_node");
    let _ = writeln!(out, "table inet wt_node {{");
    let _ = writeln!(
        out,
        "    chain forward {{ type filter hook forward priority 0; policy drop; }}"
    );
    let _ = writeln!(out, "}}");
    let _ = writeln!(out, "NFT_EXPIRED_EOF");
    let _ = writeln!(out, "  nft -c -f \"${{NFT_TMP}}\"");
    let _ = writeln!(out, "  nft -f \"${{NFT_TMP}}\"");
    let _ = writeln!(out, "  exit 0");
    let _ = writeln!(out, "fi");
    let _ = writeln!(out, "cat > \"${{NFT_TMP}}\" <<'NFT_EOF'");
    let _ = writeln!(out, "add table ip wt_node");
    let _ = writeln!(out, "delete table ip wt_node");
    let _ = writeln!(out, "add table inet wt_node");
    let _ = writeln!(out, "delete table inet wt_node");
    let _ = writeln!(out, "table inet wt_node {{");
    let _ = writeln!(out, "    set node_active_grants {{");
    let _ = writeln!(out, "        type ifname . ipv4_addr");
    let _ = writeln!(out, "        flags timeout");
    if !grant_elems.is_empty() {
        let _ = writeln!(out, "        elements = {{ {} }}", grant_elems.join(", "));
    }
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    set node_active_grants6 {{");
    let _ = writeln!(out, "        type ifname . ipv6_addr");
    let _ = writeln!(out, "        flags timeout");
    if !grant_elems6.is_empty() {
        let _ = writeln!(out, "        elements = {{ {} }}", grant_elems6.join(", "));
    }
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    chain prerouting {{");
    let _ = writeln!(
        out,
        "        type filter hook prerouting priority -150; policy accept;"
    );
    for (eid, ep) in &node_exits {
        let tid = exit_tables[*eid];
        let _ = writeln!(
            out,
            "        iifname \"{}\" ct mark set 0x{tid:04x}",
            ep.tunnel_if
        );
    }
    let _ = writeln!(out, "        iifname \"{wan_if}\" meta mark set ct mark");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    chain forward {{");
    let _ = writeln!(
        out,
        "        type filter hook forward priority 0; policy drop;"
    );
    let _ = writeln!(
        out,
        "        tcp flags syn tcp option maxseg size set rt mtu"
    );
    let _ = writeln!(
        out,
        "        iifname . ip saddr @node_active_grants ct state related icmp type destination-unreachable oifname \"{wan_if}\" accept"
    );
    let _ = writeln!(
        out,
        "        oifname . ip daddr @node_active_grants ct state related icmp type destination-unreachable accept"
    );
    let _ = writeln!(
        out,
        "        iifname . ip6 saddr @node_active_grants6 ct state related icmpv6 type {{ packet-too-big, destination-unreachable, time-exceeded }} oifname \"{wan_if}\" accept"
    );
    let _ = writeln!(
        out,
        "        oifname . ip6 daddr @node_active_grants6 ct state related icmpv6 type {{ packet-too-big, destination-unreachable, time-exceeded }} accept"
    );
    let _ = writeln!(
        out,
        "        iifname . ip saddr @node_active_grants oifname \"{wan_if}\" accept"
    );
    let _ = writeln!(
        out,
        "        oifname . ip daddr @node_active_grants ct state established,related accept"
    );
    let _ = writeln!(
        out,
        "        iifname . ip6 saddr @node_active_grants6 oifname \"{wan_if}\" accept"
    );
    let _ = writeln!(
        out,
        "        oifname . ip6 daddr @node_active_grants6 ct state established,related accept"
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    chain postrouting {{");
    let _ = writeln!(
        out,
        "        type nat hook postrouting priority 100; policy accept;"
    );
    for (_, ep) in &node_exits {
        if ep.is_eligible_for_strict_routing() {
            let _ = writeln!(
                out,
                "        iifname \"{}\" oifname \"{wan_if}\" snat ip to {}",
                ep.tunnel_if, ep.public_ip
            );
            if let Some(ip6) = ep.public_ip6 {
                let _ = writeln!(
                    out,
                    "        iifname \"{}\" oifname \"{wan_if}\" snat ip6 to {ip6}",
                    ep.tunnel_if
                );
            }
        }
    }
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out, "NFT_EOF");
    let _ = writeln!(
        out,
        "sed -i \"s/__WT_REM_TTL__/${{REM_TTL}}/g\" \"${{NFT_TMP}}\""
    );
    let _ = writeln!(out, "nft -c -f \"${{NFT_TMP}}\"");
    let _ = writeln!(out, "nft -f \"${{NFT_TMP}}\"");

    let keep_list: Vec<String> = keep_prefs.iter().map(|p| p.to_string()).collect();
    let _ = writeln!(out, "KEEP_PREFS=\" {} \"", keep_list.join(" "));
    let _ = writeln!(
        out,
        "for pref in $(ip rule show | awk -F: '$1 >= 2000 && $1 <= 3899 {{print $1}}'); do"
    );
    let _ = writeln!(
        out,
        "  if [[ \"${{KEEP_PREFS}}\" != *\" ${{pref}} \"* ]]; then"
    );
    let _ = writeln!(
        out,
        "    ip rule del pref \"${{pref}}\" 2>/dev/null || true"
    );
    let _ = writeln!(out, "  fi");
    let _ = writeln!(out, "done");
    let _ = writeln!(
        out,
        "for pref in $(ip -6 rule show | awk -F: '$1 >= 2000 && $1 <= 3899 {{print $1}}'); do"
    );
    let _ = writeln!(
        out,
        "  if [[ \"${{KEEP_PREFS}}\" != *\" ${{pref}} \"* ]]; then"
    );
    let _ = writeln!(
        out,
        "    ip -6 rule del pref \"${{pref}}\" 2>/dev/null || true"
    );
    let _ = writeln!(out, "  fi");
    let _ = writeln!(out, "done");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_stack_bridge_and_node_rendering_emits_grants6_mss_ptb_dns_and_multi_if() {
        let dir = std::env::temp_dir().join(format!("wt_policy_ds_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pol_path = dir.join("policy.txt");
        let now = 1_700_000_000u64;
        let exp = now + 3600;
        std::fs::write(
            &pol_path,
            format!(
                "meta version=7 min_grant_gen=1 issued_at={now} expires_at={exp}\n\
                 geo_cidr country=NL cidr=198.18.10.0/24\n\
                 geo_cidr6 country=NL cidr=2001:db8:10::/48\n\
                 exit id=nl-1a node=nl-1 bridge=br-1 if=wl3_nl1a ip=203.0.113.11 ip6=2001:db8:113::11 country=NL geo=verified status=healthy\n\
                 scope level=global id=* allow_countries=NL allow_ipv6=true\n\
                 key id=alice-k user=alice client_ip=10.250.1.2 client_ip6=fd00:250::2 grant_gen=1\n\
                 rule key=alice-k match=dns:198.18.53.53/32 action=pin_ip:nl-1a\n\
                 rule key=alice-k match=dns action=drop\n\
                 rule key=alice-k match=dns6:2001:db8:53::53/128 action=pin_ip:nl-1a\n\
                 rule key=alice-k match=dns6 action=drop\n\
                 rule key=alice-k match=default action=pin_ip:nl-1a\n"
            ),
        )
        .unwrap();

        let bridge = render_bridge_script_to_string(
            Some(&pol_path),
            None,
            now,
            "wg0,wg1,tun+",
            "192.0.2.1",
            Some("2001:db8:99::1"),
        );
        assert!(bridge.contains("set active_grants6 {"));
        assert!(bridge.contains("fd00:250::2 . 0x"));
        assert!(bridge.contains("ip -6 rule add pref"));
        assert!(bridge.contains("ip -6 route replace default dev wl3_nl1a"));
        assert!(bridge.contains("blackhole"));
        assert!(bridge.contains("tcp flags syn tcp option maxseg size set rt mtu"));
        assert!(bridge.contains(
            "ct state related icmp type destination-unreachable ip saddr . ct mark @active_grants accept"
        ));
        assert!(bridge.contains(
            "ct state related icmpv6 type { packet-too-big, destination-unreachable, time-exceeded } ip6 saddr . ct mark @active_grants6 accept"
        ));
        assert!(
            !bridge.contains("        ct state related icmp type destination-unreachable accept\n"),
            "related ICMP must be grant-scoped (never unconditional)"
        );
        assert!(bridge.contains("meta l4proto { tcp, udp } th dport { 53, 853 }"));
        assert!(bridge.contains("iifname { \"wg0\", \"wg1\" }"));
        assert!(bridge.contains("iifname \"tun*\""));

        let node = render_node_script_to_string(Some(&pol_path), None, now, "nl-1", "wan_nl");
        assert!(node.contains("delete table ip wt_node"));
        assert!(node.contains("table inet wt_node {"));
        assert!(node.contains("set node_active_grants6 {"));
        assert!(node.contains("ip -6 route replace fd00:250::2/128 dev wl3_nl1a"));
        assert!(node.contains("snat ip to 203.0.113.11"));
        assert!(node.contains("snat ip6 to 2001:db8:113::11"));
        assert!(node.contains("tcp flags syn tcp option maxseg size set rt mtu"));
        assert!(node.contains("@node_active_grants ct state related icmp"));
        assert!(node.contains("@node_active_grants6 ct state related icmpv6"));

        // Verify public_ip6 & client_ip6 changes mutate table_id and grant tag!
        let snap1 =
            RoutingPolicySnapshot::parse_str(&std::fs::read_to_string(&pol_path).unwrap()).unwrap();
        let mut snap2 = snap1.clone();
        snap2.exits.get_mut("nl-1a").unwrap().public_ip6 =
            Some(Ipv6Addr::new(0x2001, 0x0db8, 0x113, 0, 0, 0, 0, 0x99));
        let t1 = assign_factual_exit_tables(&snap1.exits)["nl-1a"];
        let t2 = assign_factual_exit_tables(&snap2.exits)["nl-1a"];
        assert_ne!(t1, t2, "public_ip6 mutation must change factual table ID");

        let mut k2 = snap1.keys["alice-k"].clone();
        k2.client_ip6 = Some(Ipv6Addr::new(0xfd00, 0x250, 0, 0, 0, 0, 0, 0x99));
        assert_ne!(
            key_grant_tag(&snap1.keys["alice-k"], 1),
            key_grant_tag(&k2, 1),
            "client_ip6 mutation must change key grant tag"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
