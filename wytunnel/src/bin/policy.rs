//! Personal L3 routing policy CLI (`wytunnel_policy`).
//!
//! Validates and caches routing policy snapshots, previews per-key/per-destination route
//! decisions in JSON, groups exits by country/node, and renders fail-closed Linux policy-routing
//! plans (`ip rule` / `ip route` / `nftables`) for an isolated bridge stand.

use clap::{Arg, ArgAction, Command};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use wytunnel::l3::policy::{DestMatcher, RouteDecision, RouteQuery, load_policy_with_cache};
use wytunnel::l3::validate::Ipv4Cidr;

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn main() {
    let matches = Command::new("wytunnel_policy")
        .about("WyTunnel L3 personal routing policy evaluator, cache loader, and bridge renderer")
        .subcommand_required(true)
        .subcommand(
            Command::new("inventory")
                .about("Load policy (with optional offline cache) and print country -> node -> exit inventory JSON")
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
                .about("Emit fail-closed Linux nftables + ip rule/route script for a bridge namespace")
                .arg(Arg::new("policy").long("policy").required(false).value_name("PATH"))
                .arg(Arg::new("cache").long("cache").required(false).value_name("PATH"))
                .arg(Arg::new("now").long("now").required(false).value_name("EPOCH"))
                .arg(Arg::new("awg_if").long("awg-if").required(true).value_name("IFACE"))
                .arg(Arg::new("local_gw").long("local-gw").required(true).value_name("IPV4")),
        )
        .get_matches();

    match matches.subcommand() {
        Some(("inventory", sub)) => {
            let primary = sub.get_one::<String>("policy").map(PathBuf::from);
            let cache = sub.get_one::<String>("cache").map(PathBuf::from);
            let now = sub
                .get_one::<String>("now")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or_else(now_epoch_secs);
            match load_policy_with_cache(primary.as_deref(), cache.as_deref(), now) {
                Ok((snap, source)) => {
                    let grouped = snap.grouped_by_country();
                    let mut countries_json = Vec::new();
                    for (cc, nodes) in grouped {
                        let mut nodes_json = Vec::new();
                        for (nid, eps) in nodes {
                            let eps_json: Vec<String> = eps
                                .iter()
                                .map(|ep| {
                                    format!(
                                        "{{\"exitId\":\"{}\",\"ip\":\"{}\",\"if\":\"{}\",\"status\":\"{:?}\",\"geo\":\"{:?}\",\"local\":{}}}",
                                        ep.exit_id, ep.public_ip, ep.tunnel_if, ep.status, ep.geo_status, ep.is_local_bridge
                                    )
                                })
                                .collect();
                            nodes_json.push(format!("\"{nid}\":[{}]", eps_json.join(",")));
                        }
                        countries_json.push(format!("\"{cc}\":{{{}}}", nodes_json.join(",")));
                    }
                    println!(
                        "{{\"source\":\"{source}\",\"version\":{},\"expiresAt\":{},\"countries\":{{{}}}}}",
                        snap.version,
                        snap.expires_at,
                        countries_json.join(",")
                    );
                }
                Err(reason) => {
                    println!(
                        "{{\"decision\":\"DROP\",\"reason\":\"{}\"}}",
                        reason.as_str()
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

            let (snap, source) =
                match load_policy_with_cache(primary.as_deref(), cache.as_deref(), now) {
                    Ok(ok) => ok,
                    Err(reason) => {
                        println!(
                            "{{\"decision\":\"DROP\",\"reason\":\"{}\"}}",
                            reason.as_str()
                        );
                        std::process::exit(2);
                    }
                };
            let dec = snap.resolve(&RouteQuery {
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
                } => println!(
                    "{{\"source\":\"{source}\",\"decision\":\"FORWARD_L3\",\"exitId\":\"{exit_id}\",\"nodeId\":\"{node_id}\",\"bridgeId\":\"{bridge_id}\",\"tunnelIf\":\"{tunnel_if}\",\"publicIp\":\"{public_ip}\",\"country\":\"{country}\",\"policyVersion\":{policy_version}}}"
                ),
                RouteDecision::LocalBridge {
                    exit_id,
                    bridge_id,
                    tunnel_if,
                    public_ip,
                    country,
                    policy_version,
                } => println!(
                    "{{\"source\":\"{source}\",\"decision\":\"LOCAL_BRIDGE\",\"exitId\":\"{exit_id}\",\"bridgeId\":\"{bridge_id}\",\"tunnelIf\":\"{tunnel_if}\",\"publicIp\":\"{public_ip}\",\"country\":\"{country}\",\"policyVersion\":{policy_version}}}"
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

            println!("#!/usr/bin/env bash");
            println!("set -euo pipefail");
            // Always clean old policy rules & apply fail-closed IPv4 + IPv6 base first.
            println!("for p in $(seq 200 299); do ip rule del pref $p 2>/dev/null || true; done");
            println!("nft delete table inet wt_policy 2>/dev/null || true");
            println!("nft add table inet wt_policy");
            println!(
                "nft 'add chain inet wt_policy forward {{ type filter hook forward priority 0; policy drop; }}'"
            );
            // Block all IPv6 forwarding from client interface by default (no IPv6 leak).
            println!(
                "nft 'add rule inet wt_policy forward meta nfproto ipv6 iifname \"{awg_if}\" drop'"
            );
            println!("nft 'add rule inet wt_policy forward ct state established,related accept'");
            println!("nft 'add rule inet wt_policy forward meta mark 999 drop'");
            println!(
                "nft 'add chain inet wt_policy prerouting {{ type filter hook prerouting priority -150; policy accept; }}'"
            );
            println!(
                "nft 'add chain inet wt_policy postrouting {{ type nat hook postrouting priority 100; policy accept; }}'"
            );

            let Ok((snap, _source)) =
                load_policy_with_cache(primary.as_deref(), cache.as_deref(), now)
            else {
                // Fail-closed: leave forward policy = drop!
                println!(
                    "# Policy unavailable or expired -> FAIL CLOSED (DROP all forwarded client traffic)"
                );
                return;
            };

            // Assign deterministic fwmark/table IDs (101..) to each healthy exit.
            let mut exit_marks: std::collections::BTreeMap<String, u32> =
                std::collections::BTreeMap::new();
            let mut next_mark = 101u32;
            for (eid, ep) in &snap.exits {
                let mark = next_mark;
                next_mark += 1;
                exit_marks.insert(eid.clone(), mark);
                println!("ip route flush table {mark} 2>/dev/null || true");
                if ep.is_local_bridge {
                    println!(
                        "ip route replace default via {local_gw} dev {} table {mark}",
                        ep.tunnel_if
                    );
                    println!(
                        "nft 'add rule inet wt_policy postrouting meta mark {mark} oifname \"{}\" snat ip to {}'",
                        ep.tunnel_if, ep.public_ip
                    );
                } else {
                    // Route into dedicated L3 TUN; if the TUN disappears, table becomes empty -> blackhole fallback!
                    println!(
                        "ip route replace default dev {} table {mark} 2>/dev/null || ip route replace blackhole default table {mark}",
                        ep.tunnel_if
                    );
                }
                println!("ip rule add pref {} fwmark {mark} lookup {mark}", 99 + mark);
                // Critical invariant: if lookup in pinned table fails (e.g. TUN down), NEVER fall back to main WAN!
                println!("ip rule add pref {} fwmark {mark} blackhole", 149 + mark);
            }

            // Render per-key rules sorted from most specific (DNS CIDR, IPv4 CIDR) to default.
            for (kid, key) in &snap.keys {
                if key.revoked {
                    println!(
                        "nft 'add rule inet wt_policy forward iifname \"{awg_if}\" ip saddr {} drop'",
                        key.client_ip
                    );
                    continue;
                }
                let perms = snap.effective_permissions(key);
                if perms.ipv6_allowed {
                    println!("# key {kid} explicitly allowed ipv6");
                }

                // Collect unique CIDR matchers and DNS matchers referenced by rules for this key/user.
                let mut cidr_matchers: Vec<Ipv4Cidr> = Vec::new();
                let mut dns_cidrs: Vec<Ipv4Cidr> = Vec::new();
                for r in &snap.rules {
                    let applies = match (&r.key_id, &r.user_id) {
                        (Some(k), _) => k == kid,
                        (None, Some(u)) => u == &key.user_id,
                        (None, None) => true,
                    };
                    if !applies {
                        continue;
                    }
                    match r.matcher {
                        DestMatcher::Cidr(c) => {
                            if !cidr_matchers.contains(&c) {
                                cidr_matchers.push(c);
                            }
                        }
                        DestMatcher::Dns(Some(c)) => {
                            if !dns_cidrs.contains(&c) {
                                dns_cidrs.push(c);
                            }
                        }
                        _ => {}
                    }
                }
                // Longest prefix first!
                cidr_matchers.sort_by_key(|c| std::cmp::Reverse(c.prefix_len()));
                dns_cidrs.sort_by_key(|c| std::cmp::Reverse(c.prefix_len()));

                // 1) DNS-specific CIDR rules (port 53 UDP/TCP)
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
                    emit_nft_rule(
                        awg_if,
                        key.client_ip,
                        Some(format!("ip daddr {dc} th dport 53")),
                        &dec,
                        &exit_marks,
                    );
                }
                // 2) Catch-all DNS rule (blocks unauthorized DNS if policy drops it)
                let dns_def = snap.resolve(&RouteQuery {
                    key_id: kid,
                    dst_ip: Some(Ipv4Addr::new(8, 8, 8, 8)),
                    dst_country: None,
                    proto: 17,
                    dport: 53,
                    is_ipv6: false,
                    now_epoch_sec: now,
                });
                emit_nft_rule(
                    awg_if,
                    key.client_ip,
                    Some("th dport 53".to_string()),
                    &dns_def,
                    &exit_marks,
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
                    emit_nft_rule(
                        awg_if,
                        key.client_ip,
                        Some(format!("ip daddr {c}")),
                        &dec,
                        &exit_marks,
                    );
                }

                // 4) Default rule for this key
                let def_dec = snap.resolve(&RouteQuery {
                    key_id: kid,
                    dst_ip: Some(Ipv4Addr::new(198, 18, 250, 1)),
                    dst_country: Some("US"),
                    proto: 6,
                    dport: 443,
                    is_ipv6: false,
                    now_epoch_sec: now,
                });
                emit_nft_rule(awg_if, key.client_ip, None, &def_dec, &exit_marks);
            }
        }
        _ => unreachable!(),
    }
}

fn emit_nft_rule(
    awg_if: &str,
    client_ip: Ipv4Addr,
    extra_match: Option<String>,
    dec: &RouteDecision,
    exit_marks: &std::collections::BTreeMap<String, u32>,
) {
    let m = extra_match.map(|s| format!(" {s}")).unwrap_or_default();
    match dec {
        RouteDecision::ForwardL3 {
            exit_id, tunnel_if, ..
        }
        | RouteDecision::LocalBridge {
            exit_id, tunnel_if, ..
        } => {
            if let Some(&mark) = exit_marks.get(exit_id) {
                println!(
                    "nft 'add rule inet wt_policy prerouting iifname \"{awg_if}\" ip saddr {client_ip}{m} meta mark == 0 meta mark set {mark}'"
                );
                println!(
                    "nft 'add rule inet wt_policy forward iifname \"{awg_if}\" ip saddr {client_ip}{m} meta mark {mark} oifname \"{tunnel_if}\" accept'"
                );
            }
        }
        RouteDecision::Drop { reason, .. } => {
            // Mark with 999 so later broader rules cannot match; forward chain drops meta mark 999.
            println!(
                "nft 'add rule inet wt_policy prerouting iifname \"{awg_if}\" ip saddr {client_ip}{m} meta mark == 0 meta mark set 999 comment \"drop:{}\"'",
                reason.as_str()
            );
        }
    }
}
