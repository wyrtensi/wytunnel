//! Deterministic inner L3 flow hashing for IPv4 and IPv6 packets.

const FNV1A_32_OFFSET_BASIS: u32 = 0x811c_9dc5;
const FNV1A_32_PRIME: u32 = 0x0100_0193;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_SCTP: u8 = 132;

#[inline]
const fn fnv1a_update_byte(mut h: u32, b: u8) -> u32 {
    h ^= b as u32;
    h.wrapping_mul(FNV1A_32_PRIME)
}

#[inline]
fn fnv1a_update_slice(mut h: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        h = fnv1a_update_byte(h, b);
    }
    h
}

#[inline]
const fn nonzero_hash(h: u32) -> u32 {
    if h == 0 { 1 } else { h }
}

#[inline]
const fn has_l4_ports(proto: u8) -> bool {
    matches!(proto, IPPROTO_TCP | IPPROTO_UDP | IPPROTO_SCTP)
}

/// Computes a deterministic non-zero (`1..=u32::MAX`) FNV-1a 5-tuple flow hash over an inner
/// IPv4 or IPv6 packet.
///
/// - IPv4 (`version == 4`, `len >= 20`, valid `ihl`): hashes `(4, src, dst, proto)` and appends
///   L4 `(sport, dport)` when `proto` is TCP/UDP/SCTP, `ihl + 4 <= len`, and the packet is not
///   fragmented (`MF == 0 && frag_offset == 0`, so all fragments of a datagram share the same
///   3-tuple hash).
/// - IPv6 (`version == 6`, `len >= 40`): hashes `(6, src, dst, next_hdr)` and appends L4
///   `(sport, dport)` when `next_hdr` is TCP/UDP/SCTP and `40 + 4 <= len`.
/// - Truncated, empty, or unrecognized packets fall back to hashing the raw bytes so callers
///   always receive a deterministic value in `1..=u32::MAX`.
pub fn inner_l3_flow_hash(pkt: &[u8]) -> u32 {
    if pkt.is_empty() {
        return nonzero_hash(FNV1A_32_OFFSET_BASIS);
    }

    let mut h = FNV1A_32_OFFSET_BASIS;
    match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => {
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            if ihl < 20 || ihl > pkt.len() {
                h = fnv1a_update_slice(h, pkt);
                return nonzero_hash(h);
            }
            let proto = pkt[9];
            let frag_field = u16::from_be_bytes([pkt[6], pkt[7]]);
            // Mask out DF (0x4000) and reserved bit (0x8000); non-zero means MF=1 or offset!=0.
            let is_fragment = (frag_field & 0x3fff) != 0;

            h = fnv1a_update_byte(h, 4);
            h = fnv1a_update_slice(h, &pkt[12..16]); // src IPv4
            h = fnv1a_update_slice(h, &pkt[16..20]); // dst IPv4
            h = fnv1a_update_byte(h, proto);

            if !is_fragment && has_l4_ports(proto) && ihl + 4 <= pkt.len() {
                h = fnv1a_update_slice(h, &pkt[ihl..ihl + 4]); // sport + dport
            }
            nonzero_hash(h)
        }
        6 if pkt.len() >= 40 => {
            let next_hdr = pkt[6];
            h = fnv1a_update_byte(h, 6);
            h = fnv1a_update_slice(h, &pkt[8..24]); // src IPv6
            h = fnv1a_update_slice(h, &pkt[24..40]); // dst IPv6
            h = fnv1a_update_byte(h, next_hdr);

            if has_l4_ports(next_hdr) && 40 + 4 <= pkt.len() {
                h = fnv1a_update_slice(h, &pkt[40..44]); // sport + dport
            }
            nonzero_hash(h)
        }
        _ => {
            h = fnv1a_update_slice(h, pkt);
            nonzero_hash(h)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ipv4_pkt(
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        frag_field: u16,
        ihl_words: u8,
        sport: u16,
        dport: u16,
    ) -> Vec<u8> {
        let ihl = usize::from(ihl_words) * 4;
        let mut pkt = vec![0u8; ihl + 8];
        pkt[0] = (4 << 4) | (ihl_words & 0x0f);
        pkt[6..8].copy_from_slice(&frag_field.to_be_bytes());
        pkt[9] = proto;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        pkt[ihl..ihl + 2].copy_from_slice(&sport.to_be_bytes());
        pkt[ihl + 2..ihl + 4].copy_from_slice(&dport.to_be_bytes());
        pkt
    }

    fn make_ipv6_pkt(
        src: [u8; 16],
        dst: [u8; 16],
        next_hdr: u8,
        sport: u16,
        dport: u16,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 40 + 8];
        pkt[0] = 6 << 4;
        pkt[6] = next_hdr;
        pkt[8..24].copy_from_slice(&src);
        pkt[24..40].copy_from_slice(&dst);
        pkt[40..42].copy_from_slice(&sport.to_be_bytes());
        pkt[42..44].copy_from_slice(&dport.to_be_bytes());
        pkt
    }

    #[test]
    fn ipv4_tcp_and_udp_5tuple_determinism_and_port_sensitivity() {
        let p1 = make_ipv4_pkt(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            IPPROTO_TCP,
            0x4000,
            5,
            50000,
            443,
        );
        let p1_dup = make_ipv4_pkt(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            IPPROTO_TCP,
            0x0000,
            5,
            50000,
            443,
        );
        let p_diff_dport = make_ipv4_pkt(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            IPPROTO_TCP,
            0x4000,
            5,
            50000,
            444,
        );
        let p_diff_sport = make_ipv4_pkt(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            IPPROTO_TCP,
            0x4000,
            5,
            50001,
            443,
        );
        let p_udp = make_ipv4_pkt(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            IPPROTO_UDP,
            0x4000,
            5,
            50000,
            443,
        );

        let h1 = inner_l3_flow_hash(&p1);
        assert_ne!(h1, 0);
        // DF flag must not change the 5-tuple hash.
        assert_eq!(h1, inner_l3_flow_hash(&p1_dup));
        assert_ne!(h1, inner_l3_flow_hash(&p_diff_dport));
        assert_ne!(h1, inner_l3_flow_hash(&p_diff_sport));
        assert_ne!(h1, inner_l3_flow_hash(&p_udp));
        assert_ne!(inner_l3_flow_hash(&p_udp), 0);
    }

    #[test]
    fn ipv4_options_ihl_reads_ports_at_correct_offset() {
        let p_a = make_ipv4_pkt([10, 1, 2, 3], [10, 4, 5, 6], IPPROTO_UDP, 0, 6, 1234, 5678);
        let p_b = make_ipv4_pkt([10, 1, 2, 3], [10, 4, 5, 6], IPPROTO_UDP, 0, 6, 1234, 5679);
        assert_ne!(inner_l3_flow_hash(&p_a), inner_l3_flow_hash(&p_b));
        // Standard IHL=5 with identical 5-tuple must hash identically to IHL=6 with IP options.
        let p_std = make_ipv4_pkt([10, 1, 2, 3], [10, 4, 5, 6], IPPROTO_UDP, 0, 5, 1234, 5678);
        assert_eq!(inner_l3_flow_hash(&p_a), inner_l3_flow_hash(&p_std));
    }

    #[test]
    fn ipv4_fragmented_falls_back_to_3tuple() {
        // First fragment (MF=1, offset=0) and second fragment (MF=0, offset=185) with different
        // bytes at offset 20..24 must produce the exact same 3-tuple hash.
        let frag0 = make_ipv4_pkt(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            IPPROTO_UDP,
            0x2000,
            5,
            1111,
            2222,
        );
        let frag1 = make_ipv4_pkt(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            IPPROTO_UDP,
            0x00b9,
            5,
            9999,
            8888,
        );
        let unfrag = make_ipv4_pkt(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            IPPROTO_UDP,
            0x0000,
            5,
            1111,
            2222,
        );

        let h0 = inner_l3_flow_hash(&frag0);
        let h1 = inner_l3_flow_hash(&frag1);
        assert_ne!(h0, 0);
        assert_eq!(h0, h1);
        assert_ne!(h0, inner_l3_flow_hash(&unfrag));
    }

    #[test]
    fn ipv6_tcp_udp_sctp_and_non_port_next_hdr() {
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

        let tcp1 = make_ipv6_pkt(src, dst, IPPROTO_TCP, 40000, 443);
        let tcp2 = make_ipv6_pkt(src, dst, IPPROTO_TCP, 40000, 8443);
        let udp1 = make_ipv6_pkt(src, dst, IPPROTO_UDP, 40000, 443);
        let sctp1 = make_ipv6_pkt(src, dst, IPPROTO_SCTP, 40000, 443);
        let sctp2 = make_ipv6_pkt(src, dst, IPPROTO_SCTP, 40001, 443);

        assert_eq!(inner_l3_flow_hash(&tcp1), inner_l3_flow_hash(&tcp1));
        assert_ne!(inner_l3_flow_hash(&tcp1), inner_l3_flow_hash(&tcp2));
        assert_ne!(inner_l3_flow_hash(&tcp1), inner_l3_flow_hash(&udp1));
        assert_ne!(inner_l3_flow_hash(&sctp1), inner_l3_flow_hash(&sctp2));

        // ICMPv6 (58): ignores bytes 40..44 so differing echo IDs/seq still hash to 3-tuple.
        let icmp1 = make_ipv6_pkt(src, dst, 58, 0x8000, 0x0001);
        let icmp2 = make_ipv6_pkt(src, dst, 58, 0x8000, 0x9999);
        assert_eq!(inner_l3_flow_hash(&icmp1), inner_l3_flow_hash(&icmp2));
    }

    #[test]
    fn truncated_invalid_and_zero_mapping_always_nonzero() {
        assert_eq!(nonzero_hash(0), 1);
        assert_eq!(nonzero_hash(42), 42);

        for pkt in [
            &[][..],
            &[0x45][..],
            &[0x45; 19][..],
            &[0x42; 24][..], // invalid IHL < 20
            &[0x4f; 24][..], // IHL (60) > len (24)
            &[0x60; 39][..], // truncated IPv6
            &[0x70; 48][..], // unknown IP version 7
        ] {
            let h = inner_l3_flow_hash(pkt);
            assert!(h >= 1, "hash must be strictly non-zero for {pkt:?}");
            assert_eq!(h, inner_l3_flow_hash(pkt));
        }

        // Valid IPv4 header with only 2 bytes after IHL (missing dport) -> 3-tuple, non-zero.
        let mut short_l4 = vec![0u8; 22];
        short_l4[0] = 0x45;
        short_l4[9] = IPPROTO_TCP;
        short_l4[12..16].copy_from_slice(&[10, 0, 0, 1]);
        short_l4[16..20].copy_from_slice(&[10, 0, 0, 2]);
        assert!(inner_l3_flow_hash(&short_l4) >= 1);
    }
}
