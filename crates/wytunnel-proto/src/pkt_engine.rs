//! Zero-dependency pure-Rust IPv4/IPv6 packet engine for L3 dataplane hygiene:
//! - RFC 1624 incremental-checksum TCP `SYN`/`SYN-ACK` `MSS` clamping (`IPv4` + `IPv6`),
//! - Synthetic `ICMPv4 Fragmentation Needed` (Type 3 Code 4), `ICMPv6 Packet Too Big` (Type 2 Code 0),
//!   and `ICMPv6 Administratively Prohibited` (Type 1 Code 1) generators,
//! - Minimal RFC 1035 DNS (`UDP/TCP 53`) and DoT/DoQ (`TCP/UDP 853`) egress policy guard.

use std::net::{Ipv4Addr, Ipv6Addr};

const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ICMPV6: u8 = 58;
const IPV6_EXT_HOP_BY_HOP: u8 = 0;
const IPV6_EXT_ROUTING: u8 = 43;
const IPV6_EXT_FRAGMENT: u8 = 44;
const IPV6_EXT_DEST_OPTS: u8 = 60;

const MAX_IPV6_EXT_HOPS: usize = 8;
const IPV4_MIN_HDR: usize = 20;
const IPV6_HDR_LEN: usize = 40;
const TCP_MIN_HDR: usize = 20;
const UDP_HDR_LEN: usize = 8;
const DNS_MIN_HDR: usize = 12;

/// Outcome of inspecting an outbound L3 packet against the DNS/DoT resolver policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsVerdict {
    /// Packet is not DNS (`53`) or DoT/DoQ (`853`) traffic.
    NotDns,
    /// Packet is DNS/DoT/DoQ permitted by the configured allowlist (or allowlist is empty).
    Allowed,
    /// Packet targets DNS (`53`) or DoT/DoQ (`853`) on a resolver not in the allowlist.
    BlockedRogueResolver,
    /// Packet targets an allowed UDP/53 resolver but carries a truncated or invalid RFC 1035 header.
    MalformedDns,
}

fn fold_ones_complement(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn sum_bytes_be(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    sum
}

/// Computes standard RFC 1071 16-bit one's-complement Internet checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    fold_ones_complement(sum_bytes_be(0, data))
}

/// Computes ICMPv6 checksum including the RFC 8200 IPv6 pseudo-header.
pub fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, icmp_payload: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum = sum_bytes_be(sum, &src.octets());
    sum = sum_bytes_be(sum, &dst.octets());
    let len_be = (icmp_payload.len() as u32).to_be_bytes();
    sum = sum_bytes_be(sum, &len_be);
    sum += u32::from(PROTO_ICMPV6);
    sum = sum_bytes_be(sum, icmp_payload);
    fold_ones_complement(sum)
}

/// RFC 1624 Eq. 3 incremental checksum update for replacing a single 16-bit big-endian word
/// `old_val` with `new_val` at an even byte offset inside the checksummed region.
#[inline]
pub fn rfc1624_update_u16(old_csum: u16, old_val: u16, new_val: u16) -> u16 {
    let sum = u32::from(!old_csum) + u32::from(!old_val) + u32::from(new_val);
    let folded = (sum & 0xffff) + (sum >> 16);
    let folded = (folded & 0xffff) + (folded >> 16);
    !(folded as u16)
}

/// Walks standard IPv6 extension headers returning `(final_next_hdr, l4_offset, is_non_first_frag)`.
fn walk_ipv6_headers(pkt: &[u8]) -> Option<(u8, usize, bool)> {
    if pkt.len() < IPV6_HDR_LEN || (pkt[0] >> 4) != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let total_end = IPV6_HDR_LEN.checked_add(payload_len)?;
    if total_end > pkt.len() {
        return None;
    }
    let mut next_hdr = pkt[6];
    let mut off = IPV6_HDR_LEN;
    let mut non_first_frag = false;

    for _ in 0..MAX_IPV6_EXT_HOPS {
        match next_hdr {
            IPV6_EXT_HOP_BY_HOP | IPV6_EXT_ROUTING | IPV6_EXT_DEST_OPTS => {
                if off + 2 > total_end {
                    return None;
                }
                let ext_len = (usize::from(pkt[off + 1]) + 1) * 8;
                if off + ext_len > total_end {
                    return None;
                }
                next_hdr = pkt[off];
                off += ext_len;
            }
            IPV6_EXT_FRAGMENT => {
                if off + 8 > total_end {
                    return None;
                }
                let frag_field = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
                if (frag_field & 0xfff8) != 0 {
                    non_first_frag = true;
                }
                next_hdr = pkt[off];
                off += 8;
            }
            _ => break,
        }
    }
    Some((next_hdr, off, non_first_frag))
}

/// Clamps the TCP `MSS` option in-place on IPv4 or IPv6 `SYN` / `SYN-ACK` packets so TCP
/// segments fit cleanly inside `l3_mtu`, updating the TCP checksum incrementally per RFC 1624.
///
/// Returns `true` if the packet's MSS option was reduced, or `false` if untouched (non-TCP,
/// non-SYN, fragmented, truncated, malformed options, or MSS already `<=` target).
pub fn clamp_tcp_mss_in_place(pkt: &mut [u8], l3_mtu: u16) -> bool {
    if pkt.len() < IPV4_MIN_HDR {
        return false;
    }
    let version = pkt[0] >> 4;
    let (tcp_off, pkt_end, max_mss) = match version {
        4 => {
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            if ihl < IPV4_MIN_HDR || pkt.len() < ihl + TCP_MIN_HDR {
                return false;
            }
            let tot_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            if tot_len < ihl + TCP_MIN_HDR || tot_len > pkt.len() {
                return false;
            }
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if (frag & 0x1fff) != 0 {
                return false;
            }
            if pkt[9] != PROTO_TCP {
                return false;
            }
            let max_mss = l3_mtu.saturating_sub(40);
            if max_mss == 0 {
                return false;
            }
            (ihl, tot_len, max_mss)
        }
        6 => {
            let Some((next_hdr, off, non_first_frag)) = walk_ipv6_headers(pkt) else {
                return false;
            };
            if non_first_frag || next_hdr != PROTO_TCP {
                return false;
            }
            let end = IPV6_HDR_LEN + usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            if off + TCP_MIN_HDR > end {
                return false;
            }
            let max_mss = l3_mtu.saturating_sub(60);
            if max_mss == 0 {
                return false;
            }
            (off, end, max_mss)
        }
        _ => return false,
    };

    let tcp = &mut pkt[tcp_off..pkt_end];
    // Only clamp SYN or SYN-ACK packets (TCP flags bit 1 = SYN).
    if (tcp[13] & 0x02) == 0 {
        return false;
    }
    let data_off = usize::from(tcp[12] >> 4) * 4;
    if data_off < TCP_MIN_HDR || data_off > tcp.len() {
        return false;
    }

    let mut pos = TCP_MIN_HDR;
    while pos < data_off {
        let kind = tcp[pos];
        match kind {
            0 => break, // EOL
            1 => {
                pos += 1; // NOP
            }
            _ => {
                if pos + 1 >= data_off {
                    return false;
                }
                let opt_len = usize::from(tcp[pos + 1]);
                if opt_len < 2 || pos + opt_len > data_off {
                    return false;
                }
                if kind == 2 && opt_len == 4 {
                    let val_pos = pos + 2;
                    let old_mss = u16::from_be_bytes([tcp[val_pos], tcp[val_pos + 1]]);
                    if old_mss <= max_mss {
                        return false;
                    }
                    tcp[val_pos..val_pos + 2].copy_from_slice(&max_mss.to_be_bytes());
                    let old_csum = u16::from_be_bytes([tcp[16], tcp[17]]);
                    let new_csum = if val_pos % 2 == 0 {
                        rfc1624_update_u16(old_csum, old_mss, max_mss)
                    } else {
                        // Odd byte offset inside TCP header: bytes straddle two 16-bit words.
                        rfc1624_update_u16(old_csum, old_mss.swap_bytes(), max_mss.swap_bytes())
                    };
                    tcp[16..18].copy_from_slice(&new_csum.to_be_bytes());
                    return true;
                }
                pos += opt_len;
            }
        }
    }
    false
}

/// Synthesizes an RFC 792 / RFC 1191 `ICMPv4 Fragmentation Needed` (Type 3, Code 4) packet
/// advertising `mtu` from `router_ip` back to `orig`'s IPv4 source address.
///
/// Returns `None` for non-IPv4, truncated, fragmented (offset > 0), multicast/broadcast/unspecified
/// source/destination, or ICMP error packets (RFC 1812 §4.3.2.7 anti-loop guard).
pub fn synthesize_icmpv4_frag_needed(
    orig: &[u8],
    mtu: u16,
    router_ip: Ipv4Addr,
) -> Option<Vec<u8>> {
    if orig.len() < IPV4_MIN_HDR || (orig[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(orig[0] & 0x0f) * 4;
    if ihl < IPV4_MIN_HDR || orig.len() < ihl {
        return None;
    }
    let frag = u16::from_be_bytes([orig[6], orig[7]]);
    if (frag & 0x1fff) != 0 {
        return None;
    }
    let orig_src = Ipv4Addr::new(orig[12], orig[13], orig[14], orig[15]);
    let orig_dst = Ipv4Addr::new(orig[16], orig[17], orig[18], orig[19]);
    if orig_src.is_unspecified()
        || orig_src.is_multicast()
        || orig_src.is_broadcast()
        || orig_dst.is_multicast()
        || orig_dst.is_broadcast()
    {
        return None;
    }
    // Never send ICMP errors in response to ICMP error messages.
    if orig[9] == PROTO_ICMP && orig.len() > ihl && matches!(orig[ihl], 3 | 4 | 5 | 11 | 12) {
        return None;
    }

    // Quote up to 548B (576B IPv4 min reassembly - 20B IPv4 hdr - 8B ICMP hdr).
    let quoted_len = orig.len().min(548);
    let total_len = IPV4_MIN_HDR + 8 + quoted_len;
    let mut pkt = vec![0u8; total_len];

    // Outer IPv4 header
    pkt[0] = 0x45;
    pkt[1] = 0xc0; // CS6 / internetwork control
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6] = 0x40; // DF
    pkt[8] = 64; // TTL
    pkt[9] = PROTO_ICMP;
    pkt[12..16].copy_from_slice(&router_ip.octets());
    pkt[16..20].copy_from_slice(&orig_src.octets());
    let ip_csum = internet_checksum(&pkt[..IPV4_MIN_HDR]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // ICMP Type 3 (Destination Unreachable), Code 4 (Fragmentation Needed & DF set)
    pkt[20] = 3;
    pkt[21] = 4;
    pkt[26..28].copy_from_slice(&mtu.to_be_bytes());
    pkt[28..28 + quoted_len].copy_from_slice(&orig[..quoted_len]);
    let icmp_csum = internet_checksum(&pkt[20..]);
    pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());

    Some(pkt)
}

fn synthesize_icmpv6_error(
    orig: &[u8],
    icmp_type: u8,
    icmp_code: u8,
    word4: u32,
    router_ip6: Ipv6Addr,
    allow_multicast_dst: bool,
) -> Option<Vec<u8>> {
    if orig.len() < IPV6_HDR_LEN || (orig[0] >> 4) != 6 {
        return None;
    }
    let orig_src = Ipv6Addr::from(<[u8; 16]>::try_from(&orig[8..24]).ok()?);
    let orig_dst = Ipv6Addr::from(<[u8; 16]>::try_from(&orig[24..40]).ok()?);
    if orig_src.is_unspecified() || orig_src.is_multicast() {
        return None;
    }
    if !allow_multicast_dst && orig_dst.is_multicast() {
        return None;
    }
    // RFC 4443 §2.4(e.1): never send an ICMPv6 error in response to an ICMPv6 error (type < 128).
    if let Some((next_hdr, l4_off, _)) = walk_ipv6_headers(orig)
        && next_hdr == PROTO_ICMPV6
        && l4_off < orig.len()
        && orig[l4_off] < 128
    {
        return None;
    }

    // RFC 4443: total packet must not exceed IPv6 minimum MTU (1280B -> max 1232B quoted).
    let quoted_len = orig.len().min(1280 - IPV6_HDR_LEN - 8);
    let icmp_len = 8 + quoted_len;
    let mut pkt = vec![0u8; IPV6_HDR_LEN + icmp_len];

    // Outer IPv6 header
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    pkt[6] = PROTO_ICMPV6;
    pkt[7] = 64; // Hop Limit
    pkt[8..24].copy_from_slice(&router_ip6.octets());
    pkt[24..40].copy_from_slice(&orig_src.octets());

    // ICMPv6 header + quoted payload
    pkt[40] = icmp_type;
    pkt[41] = icmp_code;
    pkt[44..48].copy_from_slice(&word4.to_be_bytes());
    pkt[48..48 + quoted_len].copy_from_slice(&orig[..quoted_len]);

    let csum = icmpv6_checksum(router_ip6, orig_src, &pkt[40..]);
    pkt[42..44].copy_from_slice(&csum.to_be_bytes());
    Some(pkt)
}

/// Synthesizes an RFC 4443 `ICMPv6 Packet Too Big` (Type 2, Code 0) message advertising `mtu`
/// from `router_ip6` back to `orig`'s IPv6 source address.
pub fn synthesize_icmpv6_ptb(orig: &[u8], mtu: u32, router_ip6: Ipv6Addr) -> Option<Vec<u8>> {
    synthesize_icmpv6_error(orig, 2, 0, mtu, router_ip6, true)
}

/// Synthesizes an RFC 4443 `ICMPv6 Destination Unreachable: Administratively Prohibited`
/// (Type 1, Code 1) message from `router_ip6` back to `orig`'s IPv6 source address so `V4_STRICT`
/// clients fall back to IPv4 immediately instead of waiting on Happy Eyeballs timeouts.
pub fn synthesize_icmpv6_admin_prohibited(orig: &[u8], router_ip6: Ipv6Addr) -> Option<Vec<u8>> {
    synthesize_icmpv6_error(orig, 1, 1, 0, router_ip6, false)
}

/// Inspects an outbound IPv4 or IPv6 packet for DNS (`UDP/TCP 53`) and DoT/DoQ (`TCP/UDP 853`)
/// policy compliance against allowed resolver IP lists.
///
/// When both `allowed_v4` and `allowed_v6` are empty (e.g. non-policy pilot mode without explicit
/// resolver pinning), DNS/DoT packets return [`DnsVerdict::Allowed`].
pub fn inspect_dns_egress(
    pkt: &[u8],
    allowed_v4: &[Ipv4Addr],
    allowed_v6: &[Ipv6Addr],
) -> DnsVerdict {
    if pkt.len() < IPV4_MIN_HDR {
        return DnsVerdict::NotDns;
    }
    let allow_all_resolvers = allowed_v4.is_empty() && allowed_v6.is_empty();
    let version = pkt[0] >> 4;
    let (proto, l4_off, pkt_end, resolver_allowed) = match version {
        4 => {
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            if ihl < IPV4_MIN_HDR || pkt.len() < ihl {
                return DnsVerdict::NotDns;
            }
            let tot_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            if tot_len < ihl || tot_len > pkt.len() {
                return DnsVerdict::NotDns;
            }
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if (frag & 0x1fff) != 0 {
                return DnsVerdict::NotDns;
            }
            let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            let allowed = allow_all_resolvers || allowed_v4.contains(&dst);
            (pkt[9], ihl, tot_len, allowed)
        }
        6 => {
            let Some((next_hdr, off, non_first_frag)) = walk_ipv6_headers(pkt) else {
                return DnsVerdict::NotDns;
            };
            if non_first_frag {
                return DnsVerdict::NotDns;
            }
            let end = IPV6_HDR_LEN + usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            let Ok(dst_bytes) = <[u8; 16]>::try_from(&pkt[24..40]) else {
                return DnsVerdict::NotDns;
            };
            let dst = Ipv6Addr::from(dst_bytes);
            let allowed = allow_all_resolvers || allowed_v6.contains(&dst);
            (next_hdr, off, end, allowed)
        }
        _ => return DnsVerdict::NotDns,
    };

    match proto {
        PROTO_UDP => {
            if l4_off + UDP_HDR_LEN > pkt_end {
                return DnsVerdict::NotDns;
            }
            let dst_port = u16::from_be_bytes([pkt[l4_off + 2], pkt[l4_off + 3]]);
            if dst_port != 53 && dst_port != 853 {
                return DnsVerdict::NotDns;
            }
            if !resolver_allowed {
                return DnsVerdict::BlockedRogueResolver;
            }
            if dst_port == 53 {
                let udp_len = usize::from(u16::from_be_bytes([pkt[l4_off + 4], pkt[l4_off + 5]]));
                let payload_start = l4_off + UDP_HDR_LEN;
                if udp_len < UDP_HDR_LEN + DNS_MIN_HDR
                    || payload_start + DNS_MIN_HDR > pkt_end
                    || l4_off + udp_len > pkt_end
                {
                    return DnsVerdict::MalformedDns;
                }
                let dns = &pkt[payload_start..l4_off + udp_len];
                let flags = u16::from_be_bytes([dns[2], dns[3]]);
                let is_query = (flags & 0x8000) == 0;
                let qdcount = u16::from_be_bytes([dns[4], dns[5]]);
                if is_query && qdcount == 0 {
                    return DnsVerdict::MalformedDns;
                }
            }
            DnsVerdict::Allowed
        }
        PROTO_TCP => {
            if l4_off + TCP_MIN_HDR > pkt_end {
                return DnsVerdict::NotDns;
            }
            let dst_port = u16::from_be_bytes([pkt[l4_off + 2], pkt[l4_off + 3]]);
            if dst_port != 53 && dst_port != 853 {
                return DnsVerdict::NotDns;
            }
            if !resolver_allowed {
                return DnsVerdict::BlockedRogueResolver;
            }
            DnsVerdict::Allowed
        }
        _ => DnsVerdict::NotDns,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_checksum_ipv4(pkt: &[u8]) -> u16 {
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        let tcp = &pkt[ihl..];
        let mut sum = 0u32;
        sum = sum_bytes_be(sum, &pkt[12..20]); // src + dst
        sum += u32::from(PROTO_TCP);
        sum += tcp.len() as u32;
        sum = sum_bytes_be(sum, tcp);
        fold_ones_complement(sum)
    }

    fn tcp_checksum_ipv6(pkt: &[u8], tcp_off: usize) -> u16 {
        let tcp = &pkt[tcp_off..];
        let mut sum = 0u32;
        sum = sum_bytes_be(sum, &pkt[8..40]); // src + dst
        sum = sum_bytes_be(sum, &(tcp.len() as u32).to_be_bytes());
        sum += u32::from(PROTO_TCP);
        sum = sum_bytes_be(sum, tcp);
        fold_ones_complement(sum)
    }

    fn build_ipv4_tcp_syn(flags: u8, tcp_opts: &[u8]) -> Vec<u8> {
        let tcp_len = 20 + tcp_opts.len();
        assert_eq!(tcp_len % 4, 0);
        let tot_len = 20 + tcp_len;
        let mut pkt = vec![0u8; tot_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(tot_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = PROTO_TCP;
        pkt[12..16].copy_from_slice(&[10, 240, 0, 2]);
        pkt[16..20].copy_from_slice(&[198, 51, 100, 10]);
        let ip_csum = internet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        // TCP header
        pkt[20..22].copy_from_slice(&45678u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&0x1122_3344u32.to_be_bytes());
        pkt[32] = ((tcp_len / 4) as u8) << 4;
        pkt[33] = flags;
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        pkt[40..40 + tcp_opts.len()].copy_from_slice(tcp_opts);
        let csum = tcp_checksum_ipv4(&pkt);
        pkt[36..38].copy_from_slice(&csum.to_be_bytes());
        pkt
    }

    fn build_ipv6_tcp_syn(flags: u8, tcp_opts: &[u8]) -> Vec<u8> {
        let tcp_len = 20 + tcp_opts.len();
        assert_eq!(tcp_len % 4, 0);
        let mut pkt = vec![0u8; 40 + tcp_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
        pkt[6] = PROTO_TCP;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets());
        pkt[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 10).octets());

        pkt[40..42].copy_from_slice(&51234u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&443u16.to_be_bytes());
        pkt[44..48].copy_from_slice(&0xaabb_ccdd_u32.to_be_bytes());
        pkt[52] = ((tcp_len / 4) as u8) << 4;
        pkt[53] = flags;
        pkt[54..56].copy_from_slice(&65535u16.to_be_bytes());
        pkt[60..60 + tcp_opts.len()].copy_from_slice(tcp_opts);
        let csum = tcp_checksum_ipv6(&pkt, 40);
        pkt[56..58].copy_from_slice(&csum.to_be_bytes());
        pkt
    }

    #[test]
    fn tcp_mss_clamp_ipv4_and_ipv6_preserves_exact_checksum_at_even_and_odd_offsets() {
        // IPv4 SYN with MSS=1460 at even offset (offset 20).
        let mut v4_syn = build_ipv4_tcp_syn(0x02, &[2, 4, 0x05, 0xb4]);
        assert!(clamp_tcp_mss_in_place(&mut v4_syn, 1280));
        assert_eq!(u16::from_be_bytes([v4_syn[42], v4_syn[43]]), 1240);
        assert_eq!(
            tcp_checksum_ipv4(&v4_syn),
            0,
            "RFC 1624 IPv4 checksum valid"
        );
        // Second call is idempotent (MSS already == 1240).
        assert!(!clamp_tcp_mss_in_place(&mut v4_syn, 1280));

        // IPv4 SYN-ACK with leading NOP shifting MSS value to ODD byte offset (offset 23)!
        let mut v4_synack_odd = build_ipv4_tcp_syn(0x12, &[1, 2, 4, 0x05, 0xb4, 1, 1, 0]);
        assert!(clamp_tcp_mss_in_place(&mut v4_synack_odd, 1280));
        assert_eq!(
            u16::from_be_bytes([v4_synack_odd[43], v4_synack_odd[44]]),
            1240
        );
        assert_eq!(
            tcp_checksum_ipv4(&v4_synack_odd),
            0,
            "RFC 1624 odd-aligned MSS update must produce exact zero checksum"
        );

        // IPv6 SYN-ACK with MSS=1440 -> clamped to 1220 for MTU 1280.
        let mut v6_synack = build_ipv6_tcp_syn(0x12, &[1, 2, 4, 0x05, 0xa0, 1, 1, 0]);
        assert!(clamp_tcp_mss_in_place(&mut v6_synack, 1280));
        assert_eq!(u16::from_be_bytes([v6_synack[63], v6_synack[64]]), 1220);
        assert_eq!(
            tcp_checksum_ipv6(&v6_synack, 40),
            0,
            "RFC 1624 IPv6 odd-aligned checksum valid"
        );

        // Non-SYN ACK packet must NOT be modified.
        let mut ack = build_ipv4_tcp_syn(0x10, &[2, 4, 0x05, 0xb4]);
        assert!(!clamp_tcp_mss_in_place(&mut ack, 1280));
        assert_eq!(u16::from_be_bytes([ack[42], ack[43]]), 1460);

        // Truncated packet returns false safely without panicking.
        let mut short = vec![0x45, 0x00, 0x00, 0x20];
        assert!(!clamp_tcp_mss_in_place(&mut short, 1280));
    }

    #[test]
    fn synthetic_icmpv4_frag_needed_and_icmpv6_ptb_and_admin_prohibited_are_rfc_valid() {
        let orig_v4 = build_ipv4_tcp_syn(0x02, &[2, 4, 0x05, 0xb4]);
        let router_v4 = Ipv4Addr::new(10, 240, 0, 1);
        let icmp4 = synthesize_icmpv4_frag_needed(&orig_v4, 1280, router_v4).unwrap();
        assert_eq!(icmp4[0], 0x45);
        assert_eq!(icmp4[9], PROTO_ICMP);
        assert_eq!(&icmp4[12..16], &router_v4.octets());
        assert_eq!(&icmp4[16..20], &[10, 240, 0, 2]);
        assert_eq!(internet_checksum(&icmp4[..20]), 0);
        assert_eq!(icmp4[20], 3); // Dest Unreachable
        assert_eq!(icmp4[21], 4); // Frag Needed
        assert_eq!(u16::from_be_bytes([icmp4[26], icmp4[27]]), 1280);
        assert_eq!(internet_checksum(&icmp4[20..]), 0);
        assert_eq!(&icmp4[28..], &orig_v4[..]);
        // Must NOT generate ICMP error in response to an ICMP error.
        assert!(synthesize_icmpv4_frag_needed(&icmp4, 1280, router_v4).is_none());

        let orig_v6 = build_ipv6_tcp_syn(0x02, &[2, 4, 0x05, 0xa0]);
        let router_v6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        let client_v6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);

        let ptb = synthesize_icmpv6_ptb(&orig_v6, 1280, router_v6).unwrap();
        assert_eq!(ptb[0] >> 4, 6);
        assert_eq!(ptb[6], PROTO_ICMPV6);
        assert_eq!(&ptb[8..24], &router_v6.octets());
        assert_eq!(&ptb[24..40], &client_v6.octets());
        assert_eq!(ptb[40], 2); // PTB
        assert_eq!(ptb[41], 0);
        assert_eq!(u32::from_be_bytes(ptb[44..48].try_into().unwrap()), 1280);
        assert_eq!(icmpv6_checksum(router_v6, client_v6, &ptb[40..]), 0);

        let admin = synthesize_icmpv6_admin_prohibited(&orig_v6, router_v6).unwrap();
        assert_eq!(admin[40], 1); // Dest Unreachable
        assert_eq!(admin[41], 1); // Administratively Prohibited
        assert_eq!(u32::from_be_bytes(admin[44..48].try_into().unwrap()), 0);
        assert_eq!(icmpv6_checksum(router_v6, client_v6, &admin[40..]), 0);
        // Must NOT generate ICMPv6 error in response to an ICMPv6 error.
        assert!(synthesize_icmpv6_admin_prohibited(&admin, router_v6).is_none());
        assert!(synthesize_icmpv6_ptb(&ptb, 1280, router_v6).is_none());
    }

    fn build_ipv4_udp_dns(dst_ip: Ipv4Addr, dst_port: u16, dns_payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + dns_payload.len();
        let tot_len = 20 + udp_len;
        let mut pkt = vec![0u8; tot_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(tot_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = PROTO_UDP;
        pkt[12..16].copy_from_slice(&[10, 240, 0, 2]);
        pkt[16..20].copy_from_slice(&dst_ip.octets());
        pkt[20..22].copy_from_slice(&53000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt[28..].copy_from_slice(dns_payload);
        pkt
    }

    #[test]
    fn dns_egress_guard_blocks_rogue_53_and_853_and_allows_pinned_resolvers() {
        let valid_dns_query = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        let allowed_v4 = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)];
        let allowed_v6 = [Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)];

        // Allowed UDP 53 resolver -> Allowed
        let ok_dns = build_ipv4_udp_dns(Ipv4Addr::new(1, 1, 1, 1), 53, &valid_dns_query);
        assert_eq!(
            inspect_dns_egress(&ok_dns, &allowed_v4, &allowed_v6),
            DnsVerdict::Allowed
        );

        // Rogue UDP 53 resolver -> BlockedRogueResolver
        let rogue_dns = build_ipv4_udp_dns(Ipv4Addr::new(8, 8, 8, 8), 53, &valid_dns_query);
        assert_eq!(
            inspect_dns_egress(&rogue_dns, &allowed_v4, &allowed_v6),
            DnsVerdict::BlockedRogueResolver
        );

        // Empty allowlist (non-policy pilot mode) -> Allowed
        assert_eq!(
            inspect_dns_egress(&rogue_dns, &[], &[]),
            DnsVerdict::Allowed
        );

        // Truncated UDP 53 payload to allowed resolver -> MalformedDns
        let short_dns = build_ipv4_udp_dns(Ipv4Addr::new(1, 1, 1, 1), 53, &[0x12, 0x34]);
        assert_eq!(
            inspect_dns_egress(&short_dns, &allowed_v4, &allowed_v6),
            DnsVerdict::MalformedDns
        );

        // Rogue TCP 853 (DoT) on IPv6 -> BlockedRogueResolver
        let mut rogue_dot6 = build_ipv6_tcp_syn(0x02, &[]);
        rogue_dot6[42..44].copy_from_slice(&853u16.to_be_bytes());
        assert_eq!(
            inspect_dns_egress(&rogue_dot6, &allowed_v4, &allowed_v6),
            DnsVerdict::BlockedRogueResolver
        );

        // Allowed TCP 853 (DoT) on IPv6 -> Allowed
        rogue_dot6[24..40].copy_from_slice(&allowed_v6[0].octets());
        assert_eq!(
            inspect_dns_egress(&rogue_dot6, &allowed_v4, &allowed_v6),
            DnsVerdict::Allowed
        );

        // Non-DNS HTTPS 443 traffic -> NotDns
        let https = build_ipv4_tcp_syn(0x02, &[]);
        assert_eq!(
            inspect_dns_egress(&https, &allowed_v4, &allowed_v6),
            DnsVerdict::NotDns
        );
    }
}
