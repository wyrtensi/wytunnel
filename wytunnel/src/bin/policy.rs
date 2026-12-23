//! Personal L3 routing policy CLI (`wytunnel_policy`).
//!
//! Validates and caches routing policy snapshots (with anti-rollback watermarks), previews
//! per-key/per-destination route decisions in JSON, groups exits by country/node, and renders
//! atomic, crash-safe, autonomously-expiring Linux `nftables` + `ip rule`/`ip route` plans for
//! both the bridge (`render-bridge`) and exit nodes (`render-node`).

use clap::{Arg, ArgAction, Command};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use wytunnel::l3::policy::{
    ClientKey, DestMatcher, ExitEndpoint, RouteDecision, RouteQuery, RoutingPolicySnapshot,
    load_policy_checked,
};
use wytunnel::l3::validate::Ipv4Cidr;

const TABLE_ID_BASE: u32 = 1000;
const TABLE_ID_SPAN: u32 = 900; // Reserved routing table IDs 1000..1899 (low 16 bits of fwmark).
const RULE_PREF_LOOKUP_BASE: u32 = 2000; // Reserved ip rule prefs 2000..2899 (lookup)
const RULE_PREF_BLACKHOLE_BASE: u32 = 3000; // Reserved ip rule prefs 3000..3899 (blackhole)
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

/// Deterministic factual exit table ID in `1000..1899` derived from `(exit_id, public_ip, node_id,
/// bridge_id, tunnel_if, country)`.
///
/// Key invariants:
/// - Unchanged exit IP/path across policy preference updates yields the EXACT SAME table ID so
///   sticky established flows continue uninterrupted.
/// - Mutating `public_ip` (or node/bridge/tunnel) under the same `exit_id` yields a DIFFERENT
///   table ID, so old `ct mark` entries immediately fail `@active_grants` and DROP.
fn assign_factual_exit_tables(exits: &BTreeMap<String, ExitEndpoint>) -> BTreeMap<String, u32> {
    let mut used = BTreeSet::new();
    let mut out = BTreeMap::new();
    for (eid, ep) in exits {
        let ip_bytes = ep.public_ip.octets();
        let h = fnv1a_32(&[
            eid.as_bytes(),
            &ip_bytes,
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
/// Changing `key_id` (internal IP reassignment), `user_id`, or `grant_generation` changes the
/// tag immediately, invalidating all prior kernel conntrack grants without external tools.
fn key_grant_tag(key: &ClientKey, eff_grant_gen: u64) -> u16 {
    let gen_bytes = eff_grant_gen.to_be_bytes();
    let h = fnv1a_32(&[
        key.key_id.as_bytes(),
        key.user_id.as_bytes(),
        &key.client_ip.octets(),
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

fn main() {
    let matches = Command::new("wytunnel_policy")
        .about("WyTunnel L3 personal routing policy evaluator, validator, cache loader, and atomic renderer")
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
                .about("Evaluate personal route decision for a key and destination")
                .arg(Arg::new("policy").long("policy").required(false).value_name("PATH"))
                .arg(Arg::new("cache").long("cache").required(false).value_name("PATH"))
                .arg(Arg::new("now").long("now").required(false).value_name("EPOCH"))
                .arg(Arg::new("key").long("key").required(true).value_name("KEY_ID"))
                .arg(Arg::new("dst").long("dst").required(false).value_name("IPV4"))
                .arg(Arg::new("dst_country").long("dst-country").required(false).value_name("CC"))
                .arg(Arg::new("proto").long("proto").default_value("tcp").value_name("tcp|udp"))
                .arg(Arg::new("dport").long("dport").default_value("443").value_name("PORT"))
                .arg(Arg::new("ipv6").long("ipv6").action(ArgAction::SetTrue)),
        )
        .subcommand(
            Command::new("render-bridge")
                .about("Emit atomic, crash-safe, autonomously-expiring nftables + ip rule/route script for a bridge")
                .arg(Arg::new("policy").long("policy").required(false).value_name("PATH"))
                .arg(Arg::new("cache").long("cache").required(false).value_name("PATH"))
                .arg(Arg::new("now").long("now").required(false).value_name("EPOCH"))
                .arg(Arg::new("awg_if").long("awg-if").required(true).value_name("IFACE"))
                .arg(Arg::new("local_gw").long("local-gw").required(true).value_name("IPV4")),
        )
        .subcommand(
            Command::new("render-node")
                .about("Emit atomic, autonomously-expiring nftables + return-route script for an exit node")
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
                            "{{\"valid\":true,\"version\":{},\"minGrantGeneration\":{},\"exits\":{},\"keys\":{},\"rules\":{},\"geoCountries\":{}}}",
                            snap.version,
                            snap.min_grant_generation,
                            snap.exits.len(),
                            snap.keys.len(),
                            snap.rules.len(),
                            snap.geo_cidrs.len()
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
                                    format!(
                                        "{{\"exitId\":\"{}\",\"ip\":\"{}\",\"if\":\"{}\",\"status\":\"{:?}\",\"geo\":\"{:?}\",\"local\":{},\"grantGen\":{}}}",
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
            let dst_ip = sub
                .get_one::<String>("dst")
                .map(|s| s.parse::<Ipv4Addr>().expect("invalid --dst IPv4"));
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
            let is_ipv6 = sub.get_flag("ipv6");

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
            let dec = rep.snapshot.resolve(&RouteQuery {
                key_id,
                dst_ip,
                dst_country,
                proto,
                dport,
                is_ipv6,
                now_epoch_sec: now,
            });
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
                } => println!(
                    "{{\"source\":\"{source}\",\"decision\":\"FORWARD_L3\",\"exitId\":\"{exit_id}\",\"nodeId\":\"{node_id}\",\"bridgeId\":\"{bridge_id}\",\"tunnelIf\":\"{tunnel_if}\",\"publicIp\":\"{public_ip}\",\"country\":\"{country}\",\"policyVersion\":{policy_version},\"grantGeneration\":{grant_generation}}}"
                ),
                RouteDecision::LocalBridge {
                    exit_id,
                    bridge_id,
                    tunnel_if,
                    public_ip,
                    country,
                    policy_version,
                    grant_generation,
                } => println!(
                    "{{\"source\":\"{source}\",\"decision\":\"LOCAL_BRIDGE\",\"exitId\":\"{exit_id}\",\"bridgeId\":\"{bridge_id}\",\"tunnelIf\":\"{tunnel_if}\",\"publicIp\":\"{public_ip}\",\"country\":\"{country}\",\"policyVersion\":{policy_version},\"grantGeneration\":{grant_generation}}}"
                ),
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
            let awg_if = sub.get_one::<String>("awg_if").unwrap();
            let local_gw = sub.get_one::<String>("local_gw").unwrap();
            render_bridge_script(primary.as_deref(), cache.as_deref(), now, awg_if, local_gw);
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
            render_node_script(primary.as_deref(), cache.as_deref(), now, node_id, wan_if);
        }
        _ => unreachable!(),
    }
}

fn render_bridge_script(
    primary: Option<&std::path::Path>,
    cache: Option<&std::path::Path>,
    now: u64,
    awg_if: &str,
    local_gw: &str,
) {
    println!("#!/usr/bin/env bash");
    println!("set -euo pipefail");
    println!("NFT_TMP=\"$(mktemp)\"");
    println!("trap 'rm -f \"${{NFT_TMP}}\"' EXIT");

    let rep = match load_policy_checked(primary, cache, now) {
        Ok(r) => r,
        Err(fail) => {
            // Atomic fail-closed swap: flush wt_policy into drop-all forward table in one transaction.
            println!(
                "# Policy fail-closed ({}): {}",
                fail.reason.as_str(),
                fail.detail
            );
            println!("cat > \"${{NFT_TMP}}\" <<'NFT_EOF'");
            println!("add table inet wt_policy");
            println!("delete table inet wt_policy");
            println!("table inet wt_policy {{");
            println!(
                "    chain prerouting {{ type filter hook prerouting priority -150; policy accept; }}"
            );
            println!("    chain forward {{");
            println!("        type filter hook forward priority 0; policy drop;");
            println!("        iifname \"{awg_if}\" drop");
            println!("    }}");
            println!(
                "    chain postrouting {{ type nat hook postrouting priority 100; policy accept; }}"
            );
            println!("}}");
            println!("NFT_EOF");
            println!("nft -c -f \"${{NFT_TMP}}\"");
            println!("nft -f \"${{NFT_TMP}}\"");
            return;
        }
    };

    let snap = &rep.snapshot;
    let remaining_ttl = snap.expires_at.saturating_sub(now);
    if remaining_ttl == 0 {
        println!("# Remaining TTL is 0s -> atomic fail-closed drop");
        println!("cat > \"${{NFT_TMP}}\" <<'NFT_EOF'");
        println!("add table inet wt_policy");
        println!("delete table inet wt_policy");
        println!("table inet wt_policy {{");
        println!(
            "    chain forward {{ type filter hook forward priority 0; policy drop; iifname \"{awg_if}\" drop; }}"
        );
        println!("}}");
        println!("NFT_EOF");
        println!("nft -c -f \"${{NFT_TMP}}\"");
        println!("nft -f \"${{NFT_TMP}}\"");
        return;
    }

    println!(
        "# WyTunnel atomic bridge policy v{} (source={}, min_grant_gen={}, ttl={}s)",
        snap.version,
        rep.source.as_str(),
        snap.min_grant_generation,
        remaining_ttl
    );

    let exit_tables = assign_factual_exit_tables(&snap.exits);

    // Stage 1: Prepare new version's routing tables & reserved ip rules BEFORE touching nftables.
    // Existing active tables/rules stay untouched until after the atomic nft commit.
    println!("# Stage 1: prepare routing tables and reserved ip rules (prefs 2000..3899)");
    let mut keep_prefs: BTreeSet<u32> = BTreeSet::new();
    for (eid, ep) in &snap.exits {
        let tid = exit_tables[eid];
        let offset = tid - TABLE_ID_BASE;
        let lookup_pref = RULE_PREF_LOOKUP_BASE + offset;
        let bh_pref = RULE_PREF_BLACKHOLE_BASE + offset;
        keep_prefs.insert(lookup_pref);
        keep_prefs.insert(bh_pref);

        if ep.is_local_bridge {
            println!(
                "ip route replace default via {local_gw} dev {} table {tid}",
                ep.tunnel_if
            );
        } else {
            println!(
                "ip route replace default dev {} table {tid} 2>/dev/null || ip route replace blackhole default table {tid}",
                ep.tunnel_if
            );
        }
        // Idempotent rule install: only add if exact pref is absent, never deleting active rules first.
        println!(
            "ip rule show pref {lookup_pref} | grep -q 'lookup {tid}' || {{ ip rule del pref {lookup_pref} 2>/dev/null || true; ip rule add pref {lookup_pref} fwmark 0x{tid:x}/0xffff lookup {tid}; }}"
        );
        println!(
            "ip rule show pref {bh_pref} | grep -q 'blackhole' || {{ ip rule del pref {bh_pref} 2>/dev/null || true; ip rule add pref {bh_pref} fwmark 0x{tid:x}/0xffff blackhole; }}"
        );
    }
    println!("if [[ \"${{WT_POLICY_STOP_AFTER:-}}\" == \"prepare\" ]]; then exit 0; fi");

    // Build complete atomic nftables ruleset.
    let mut nft = Vec::<String>::new();
    nft.push("add table inet wt_policy".to_string());
    nft.push("delete table inet wt_policy".to_string());
    nft.push("table inet wt_policy {".to_string());

    // Destination-country CIDR interval sets (strictly separate from exit IP countries).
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

    // Autonomous kernel-expiring grant set: (client_ip . full_32bit_mark) with fixed timeout.
    // Packet matches do NOT refresh timeout; when TTL expires, kernel autonomously drops both
    // new AND established flows even if the panel and policy agent are dead.
    let mut grant_elems: Vec<String> = Vec::new();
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

    // Prerouting chain:
    // - Established/related flows restore their original `ct mark` (keeping factual exit IP across
    //   preference updates while still subject to @active_grants in forward!).
    // - New flows evaluate deterministic ordered personal routing rules and persist `ct mark`.
    nft.push("    chain prerouting {".to_string());
    nft.push("        type filter hook prerouting priority -150; policy accept;".to_string());
    nft.push(format!(
        "        iifname \"{awg_if}\" ct state established,related meta mark set ct mark"
    ));

    let mut check_dest_deny_rules: Vec<String> = Vec::new();
    let mut ipv6_allowed_clients: Vec<Ipv4Addr> = Vec::new();

    for (kid, key) in &snap.keys {
        if key.revoked {
            check_dest_deny_rules.push(format!("        ip saddr {} drop", key.client_ip));
            continue;
        }
        let perms = snap.effective_permissions(key);
        if perms.ipv6_allowed {
            ipv6_allowed_clients.push(key.client_ip);
        }

        let mut proto_port_matchers: Vec<(Ipv4Cidr, u8, u16)> = Vec::new();
        let mut cidr_matchers: Vec<Ipv4Cidr> = Vec::new();
        let mut dns_cidrs: Vec<Ipv4Cidr> = Vec::new();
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

        // 0) Exact protocol + port + CIDR rules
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
            emit_bridge_rule(
                &mut nft,
                &mut check_dest_deny_rules,
                awg_if,
                key,
                Some(format!("ip daddr {c} {proto_kw} dport {dport}")),
                &dec,
                &exit_tables,
            );
        }

        // 1) DNS CIDR rules (port 53)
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
            emit_bridge_rule(
                &mut nft,
                &mut check_dest_deny_rules,
                awg_if,
                key,
                Some(format!("ip daddr {dc} th dport 53")),
                &dec,
                &exit_tables,
            );
        }

        // 2) Catch-all DNS rule (port 53)
        let dns_def = snap.resolve(&RouteQuery {
            key_id: kid,
            dst_ip: None,
            dst_country: None,
            proto: 17,
            dport: 53,
            is_ipv6: false,
            now_epoch_sec: now,
        });
        emit_bridge_rule(
            &mut nft,
            &mut check_dest_deny_rules,
            awg_if,
            key,
            Some("th dport 53".to_string()),
            &dns_def,
            &exit_tables,
        );

        // 3) Per-CIDR rules (longest prefix first)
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
            emit_bridge_rule(
                &mut nft,
                &mut check_dest_deny_rules,
                awg_if,
                key,
                Some(format!("ip daddr {c}")),
                &dec,
                &exit_tables,
            );
        }

        // 4) Real destination-country rules via geo_cc_<CC> interval sets
        for cc in &country_matchers {
            let dec = snap.resolve(&RouteQuery {
                key_id: kid,
                dst_ip: None,
                dst_country: Some(cc.as_str()),
                proto: 6,
                dport: 443,
                is_ipv6: false,
                now_epoch_sec: now,
            });
            emit_bridge_rule(
                &mut nft,
                &mut check_dest_deny_rules,
                awg_if,
                key,
                Some(format!("ip daddr @geo_cc_{cc}")),
                &dec,
                &exit_tables,
            );
        }

        // 5) Explicit unknown_geo matcher (addresses outside @geo_known)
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
            emit_bridge_rule(
                &mut nft,
                &mut check_dest_deny_rules,
                awg_if,
                key,
                Some("ip daddr != @geo_known".to_string()),
                &dec,
                &exit_tables,
            );
        }

        // 6) Catch-all default rule (uses synthetic non-country sentinel so it NEVER collides with
        //    real country rules like US or RU).
        let def_dec = snap.resolve(&RouteQuery {
            key_id: kid,
            dst_ip: None,
            dst_country: Some("__DEFAULT__"),
            proto: 6,
            dport: 443,
            is_ipv6: false,
            now_epoch_sec: now,
        });
        emit_bridge_rule(
            &mut nft,
            &mut check_dest_deny_rules,
            awg_if,
            key,
            None,
            &def_dec,
            &exit_tables,
        );
    }
    nft.push("    }".to_string());

    // Specificity-ordered destination deny checker (preserves more-specific allows via `return`,
    // while immediately terminating established flows to newly denied destinations).
    nft.push("    chain check_dest_deny {".to_string());
    for line in check_dest_deny_rules {
        nft.push(line);
    }
    nft.push("    }".to_string());

    // Forward chain (strict fail-closed, autonomous TTL + grant enforcement on BOTH new and established!)
    nft.push("    chain forward {".to_string());
    nft.push("        type filter hook forward priority 0; policy drop;".to_string());
    if ipv6_allowed_clients.is_empty() {
        nft.push(format!(
            "        iifname \"{awg_if}\" meta nfproto ipv6 drop"
        ));
    }
    nft.push(format!(
        "        iifname \"{awg_if}\" meta mark {DROP_MARK} drop"
    ));
    nft.push(format!("        iifname \"{awg_if}\" jump check_dest_deny"));
    // Outbound client -> pinned exit: MUST be in @active_grants AND exit via exact tunnel_if.
    for (eid, ep) in &snap.exits {
        let tid = exit_tables[eid];
        nft.push(format!(
            "        iifname \"{awg_if}\" meta mark and 0x0000ffff == 0x{tid:04x} ip saddr . meta mark @active_grants oifname \"{}\" accept",
            ep.tunnel_if
        ));
    }
    // Return traffic -> client: MUST belong to an active, non-expired, non-revoked grant!
    nft.push(format!(
        "        oifname \"{awg_if}\" ct state established,related ip daddr . ct mark @active_grants accept"
    ));
    nft.push("    }".to_string());

    // Postrouting NAT for local bridge exits only.
    nft.push("    chain postrouting {".to_string());
    nft.push("        type nat hook postrouting priority 100; policy accept;".to_string());
    for (eid, ep) in &snap.exits {
        if ep.is_local_bridge {
            let tid = exit_tables[eid];
            nft.push(format!(
                "        meta mark and 0x0000ffff == 0x{tid:04x} oifname \"{}\" snat ip to {}",
                ep.tunnel_if, ep.public_ip
            ));
        }
    }
    nft.push("    }".to_string());
    nft.push("}".to_string());

    println!("# Stage 2: validate complete nftables transaction before touching kernel");
    println!("# Stage 2: recompute remaining TTL against absolute expires_at at apply time");
    println!("EXPIRES_AT={}", snap.expires_at);
    println!("NOW_APPLY=\"${{WT_POLICY_APPLY_NOW:-$(date +%s)}}\"");
    println!("REM_TTL=$(( EXPIRES_AT - NOW_APPLY ))");
    println!("if (( REM_TTL <= 0 )); then");
    println!("  cat > \"${{NFT_TMP}}\" <<'NFT_EXPIRED_EOF'");
    println!("add table inet wt_policy");
    println!("delete table inet wt_policy");
    println!("table inet wt_policy {{");
    println!(
        "    chain forward {{ type filter hook forward priority 0; policy drop; iifname \"{awg_if}\" drop; }}"
    );
    println!("}}");
    println!("NFT_EXPIRED_EOF");
    println!("  nft -c -f \"${{NFT_TMP}}\"");
    println!("  nft -f \"${{NFT_TMP}}\"");
    println!("  exit 0");
    println!("fi");
    println!("cat > \"${{NFT_TMP}}\" <<'NFT_EOF'");
    for line in &nft {
        println!("{line}");
    }
    println!("NFT_EOF");
    println!("sed -i \"s/__WT_REM_TTL__/${{REM_TTL}}/g\" \"${{NFT_TMP}}\"");
    println!("nft -c -f \"${{NFT_TMP}}\"");
    println!("if [[ \"${{WT_POLICY_STOP_AFTER:-}}\" == \"validate\" ]]; then exit 0; fi");

    println!("# Stage 3: atomic nftables swap");
    println!("nft -f \"${{NFT_TMP}}\"");
    println!("if [[ \"${{WT_POLICY_STOP_AFTER:-}}\" == \"commit\" ]]; then exit 0; fi");

    // Stage 4: Clean up ONLY obsolete ip rules inside our reserved pref range 2000..3899.
    println!("# Stage 4: remove obsolete reserved ip rules not referenced by current snapshot");
    let keep_list: Vec<String> = keep_prefs.iter().map(|p| p.to_string()).collect();
    println!("KEEP_PREFS=\" {} \"", keep_list.join(" "));
    println!("for pref in $(ip rule show | awk -F: '$1 >= 2000 && $1 <= 3899 {{print $1}}'); do");
    println!("  if [[ \"${{KEEP_PREFS}}\" != *\" ${{pref}} \"* ]]; then");
    println!("    ip rule del pref \"${{pref}}\" 2>/dev/null || true");
    println!("  fi");
    println!("done");
}

fn emit_bridge_rule(
    nft: &mut Vec<String>,
    check_dest_deny_rules: &mut Vec<String>,
    awg_if: &str,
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
                nft.push(format!(
                    "        iifname \"{awg_if}\" ct state new ip saddr {}{m} meta mark == 0 meta mark set 0x{mark:08x} ct mark set meta mark",
                    key.client_ip
                ));
                if !m.is_empty() {
                    check_dest_deny_rules
                        .push(format!("        ip saddr {}{m} return", key.client_ip));
                }
            }
        }
        RouteDecision::Drop { reason, .. } => {
            nft.push(format!(
                "        iifname \"{awg_if}\" ct state new ip saddr {}{m} meta mark == 0 meta mark set {DROP_MARK} ct mark set {DROP_MARK} comment \"drop:{}\"",
                key.client_ip,
                reason.as_str()
            ));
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

fn render_node_script(
    primary: Option<&std::path::Path>,
    cache: Option<&std::path::Path>,
    now: u64,
    node_id: &str,
    wan_if: &str,
) {
    println!("#!/usr/bin/env bash");
    println!("set -euo pipefail");
    println!("NFT_TMP=\"$(mktemp)\"");
    println!("trap 'rm -f \"${{NFT_TMP}}\"' EXIT");

    let rep = match load_policy_checked(primary, cache, now) {
        Ok(r) => r,
        Err(fail) => {
            println!(
                "# Node fail-closed ({}): {}",
                fail.reason.as_str(),
                fail.detail
            );
            println!("cat > \"${{NFT_TMP}}\" <<'NFT_EOF'");
            println!("add table ip wt_node");
            println!("delete table ip wt_node");
            println!("table ip wt_node {{");
            println!("    chain forward {{ type filter hook forward priority 0; policy drop; }}");
            println!("}}");
            println!("NFT_EOF");
            println!("nft -c -f \"${{NFT_TMP}}\"");
            println!("nft -f \"${{NFT_TMP}}\"");
            return;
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
        println!("# No active grants or remaining TTL=0 for node {node_id} -> fail-closed drop");
        println!("cat > \"${{NFT_TMP}}\" <<'NFT_EOF'");
        println!("add table ip wt_node");
        println!("delete table ip wt_node");
        println!("table ip wt_node {{");
        println!("    chain forward {{ type filter hook forward priority 0; policy drop; }}");
        println!("}}");
        println!("NFT_EOF");
        println!("nft -c -f \"${{NFT_TMP}}\"");
        println!("nft -f \"${{NFT_TMP}}\"");
        return;
    }

    let exit_tables = assign_factual_exit_tables(&snap.exits);
    let mut keep_prefs: BTreeSet<u32> = BTreeSet::new();

    // Stage 1: Prepare per-TUN return routes for all client IPs permitted on each TUN.
    for (eid, ep) in &node_exits {
        let tid = exit_tables[*eid];
        let offset = tid - TABLE_ID_BASE;
        let pref = RULE_PREF_LOOKUP_BASE + offset;
        keep_prefs.insert(pref);
        println!(
            "sysctl -q -w net.ipv4.conf.{}.rp_filter=0 2>/dev/null || true",
            ep.tunnel_if
        );
        for key in snap.keys.values() {
            if key.revoked {
                continue;
            }
            let perms = snap.effective_permissions(key);
            if ep.is_eligible_for_strict_routing() && perms.permits_exit(ep) {
                println!(
                    "ip route replace {}/32 dev {} table {tid} 2>/dev/null || true",
                    key.client_ip, ep.tunnel_if
                );
            }
        }
        println!(
            "ip rule show pref {pref} | grep -q 'lookup {tid}' || {{ ip rule del pref {pref} 2>/dev/null || true; ip rule add pref {pref} fwmark 0x{tid:x}/0xffff lookup {tid}; }}"
        );
    }

    // Build atomic exit-node nftables table enforcing independent pre-egress grant check + exact SNAT IP.
    let mut grant_elems: Vec<String> = Vec::new();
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
            }
        }
    }

    println!("# Recompute remaining TTL against absolute expires_at at apply time");
    println!("EXPIRES_AT={}", snap.expires_at);
    println!("NOW_APPLY=\"${{WT_POLICY_APPLY_NOW:-$(date +%s)}}\"");
    println!("REM_TTL=$(( EXPIRES_AT - NOW_APPLY ))");
    println!("if (( REM_TTL <= 0 )); then");
    println!("  cat > \"${{NFT_TMP}}\" <<'NFT_EXPIRED_EOF'");
    println!("add table ip wt_node");
    println!("delete table ip wt_node");
    println!("table ip wt_node {{");
    println!("    chain forward {{ type filter hook forward priority 0; policy drop; }}");
    println!("}}");
    println!("NFT_EXPIRED_EOF");
    println!("  nft -c -f \"${{NFT_TMP}}\"");
    println!("  nft -f \"${{NFT_TMP}}\"");
    println!("  exit 0");
    println!("fi");
    println!("cat > \"${{NFT_TMP}}\" <<'NFT_EOF'");
    println!("add table ip wt_node");
    println!("delete table ip wt_node");
    println!("table ip wt_node {{");
    println!("    set node_active_grants {{");
    println!("        type ifname . ipv4_addr");
    println!("        flags timeout");
    if !grant_elems.is_empty() {
        println!("        elements = {{ {} }}", grant_elems.join(", "));
    }
    println!("    }}");
    println!("    chain prerouting {{");
    println!("        type filter hook prerouting priority -150; policy accept;");
    for (eid, ep) in &node_exits {
        let tid = exit_tables[*eid];
        println!(
            "        iifname \"{}\" ct mark set 0x{tid:04x}",
            ep.tunnel_if
        );
    }
    println!("        iifname \"{wan_if}\" meta mark set ct mark");
    println!("    }}");
    println!("    chain forward {{");
    println!("        type filter hook forward priority 0; policy drop;");
    println!("        iifname . ip saddr @node_active_grants oifname \"{wan_if}\" accept");
    println!("        oifname . ip daddr @node_active_grants ct state established,related accept");
    println!("    }}");
    println!("    chain postrouting {{");
    println!("        type nat hook postrouting priority 100; policy accept;");
    for (_, ep) in &node_exits {
        if ep.is_eligible_for_strict_routing() {
            println!(
                "        iifname \"{}\" oifname \"{wan_if}\" snat to {}",
                ep.tunnel_if, ep.public_ip
            );
        }
    }
    println!("    }}");
    println!("}}");
    println!("NFT_EOF");
    println!("sed -i \"s/__WT_REM_TTL__/${{REM_TTL}}/g\" \"${{NFT_TMP}}\"");
    println!("nft -c -f \"${{NFT_TMP}}\"");
    println!("nft -f \"${{NFT_TMP}}\"");

    let keep_list: Vec<String> = keep_prefs.iter().map(|p| p.to_string()).collect();
    println!("KEEP_PREFS=\" {} \"", keep_list.join(" "));
    println!("for pref in $(ip rule show | awk -F: '$1 >= 2000 && $1 <= 3899 {{print $1}}'); do");
    println!("  if [[ \"${{KEEP_PREFS}}\" != *\" ${{pref}} \"* ]]; then");
    println!("    ip rule del pref \"${{pref}}\" 2>/dev/null || true");
    println!("  fi");
    println!("done");
}
