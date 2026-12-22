//! Strict IPv4 L3 packet validation, CIDR allowlist enforcement, and symmetric flow hashing.

use std::fmt;
use std::io;
use std::net::Ipv4Addr;

pub const DEFAULT_L3_MTU: usize = 1280;
pub const MIN_L3_MTU: usize = 576;
pub const MAX_L3_MTU: usize = 1442;

/// Parsed IPv4 CIDR prefix (`network/prefix_len`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Cidr {
    network: u32,
    mask: u32,
    prefix_len: u8,
}

impl Ipv4Cidr {
    pub fn new(ip: Ipv4Addr, prefix_len: u8) -> io::Result<Self> {
        if prefix_len > 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid IPv4 prefix length /{prefix_len}"),
            ));
        }
        let mask = if prefix_len == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix_len)
        };
        let network = u32::from(ip) & mask;
        Ok(Self {
            network,
            mask,
            prefix_len,
        })
    }

    pub fn parse(s: &str) -> io::Result<Self> {
        let trimmed = s.trim();
        let (ip_str, prefix_len) = match trimmed.split_once('/') {
            Some((ip, p)) => {
                let len = p.parse::<u8>().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid CIDR prefix in '{trimmed}'"),
                    )
                })?;
                (ip, len)
            }
            None => (trimmed, 32),
        };
        let ip: Ipv4Addr = ip_str.parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid IPv4 address in CIDR '{trimmed}'"),
            )
        })?;
        Self::new(ip, prefix_len)
    }

    pub const fn contains(self, ip: Ipv4Addr) -> bool {
        (u32::from_be_bytes(ip.octets()) & self.mask) == self.network
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.network), self.prefix_len)
    }
}

/// Reason an L3 packet was dropped by the validator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L3DropReason {
    InvalidHeader,
    NonIpv4,
    Fragment,
    Oversized,
    PolicyDenied,
}

/// Validated IPv4 packet summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L3PacketInfo {
    pub total_len: usize,
    pub proto: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub session_id: u32,
}

/// Derives a deterministic, non-zero, direction-symmetric `session_id` from an IPv4 flow.
/// Never returns `0` and distributes distinct flows uniformly instead of using a constant ID.
pub fn derive_flow_session_id(
    proto: u8,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
) -> u32 {
    let s_ip = u32::from(src);
    let d_ip = u32::from(dst);
    let ((lo_ip, lo_port), (hi_ip, hi_port)) = if (s_ip, sport) <= (d_ip, dport) {
        ((s_ip, sport), (d_ip, dport))
    } else {
        ((d_ip, dport), (s_ip, sport))
    };

    // FNV-1a 32-bit over normalized flow key.
    let mut hash: u32 = 0x811c_9dc5;
    let feed = |h: &mut u32, bytes: &[u8]| {
        for &b in bytes {
            *h ^= u32::from(b);
            *h = h.wrapping_mul(0x0100_0193);
        }
    };
    feed(&mut hash, &[proto]);
    feed(&mut hash, &lo_ip.to_be_bytes());
    feed(&mut hash, &lo_port.to_be_bytes());
    feed(&mut hash, &hi_ip.to_be_bytes());
    feed(&mut hash, &hi_port.to_be_bytes());
    if hash == 0 { 1 } else { hash }
}

/// Validates a raw IP packet for the L3 pilot:
/// - IPv4 only (`version == 4`), valid `ihl` and `total_len <= max_mtu`.
/// - Drops all IPv4 fragments (`MF` bit or non-zero fragment offset).
/// - When `allow_cidrs` is non-empty, requires `src` (if `check_src`) or `dst` (if `!check_src`)
///   to match at least one allowed CIDR.
pub fn validate_ipv4_packet(
    pkt: &[u8],
    max_mtu: usize,
    allow_cidrs: &[Ipv4Cidr],
    check_src: bool,
) -> Result<L3PacketInfo, L3DropReason> {
    if pkt.len() < 20 {
        return Err(L3DropReason::InvalidHeader);
    }
    let version = pkt[0] >> 4;
    if version != 4 {
        return Err(L3DropReason::NonIpv4);
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return Err(L3DropReason::InvalidHeader);
    }
    let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if total_len < ihl || total_len > pkt.len() {
        return Err(L3DropReason::InvalidHeader);
    }
    if total_len > max_mtu {
        return Err(L3DropReason::Oversized);
    }
    let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    // Drop MF (0x2000) or non-zero fragment offset (0x1FFF).
    if (flags_frag & 0x3fff) != 0 {
        return Err(L3DropReason::Fragment);
    }
    let proto = pkt[9];
    let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    if src.is_unspecified() || dst.is_unspecified() {
        return Err(L3DropReason::PolicyDenied);
    }
    if !allow_cidrs.is_empty() {
        let checked = if check_src { src } else { dst };
        if !allow_cidrs.iter().any(|c| c.contains(checked)) {
            return Err(L3DropReason::PolicyDenied);
        }
    }
    let (sport, dport) = if matches!(proto, 6 | 17) && total_len >= ihl + 4 {
        (
            u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]),
            u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]),
        )
    } else {
        (0, 0)
    };
    let session_id = derive_flow_session_id(proto, src, dst, sport, dport);
    Ok(L3PacketInfo {
        total_len,
        proto,
        src,
        dst,
        session_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn make_ipv4_udp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        payload_len: usize,
    ) -> Vec<u8> {
        let total = 20 + 8 + payload_len;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF, no fragment
        pkt[8] = 64;
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt
    }

    #[test]
    fn accepts_valid_ipv4_and_enforces_mtu_and_fragments() {
        let allowed = vec![Ipv4Cidr::parse("10.240.0.0/24").unwrap()];
        let ok_pkt = make_ipv4_udp(
            Ipv4Addr::new(10, 240, 0, 2),
            Ipv4Addr::new(192, 0, 2, 11),
            51001,
            443,
            1252, // total = 1280
        );
        let info = validate_ipv4_packet(&ok_pkt, DEFAULT_L3_MTU, &allowed, true).unwrap();
        assert_eq!(info.total_len, 1280);
        assert_ne!(info.session_id, 0);

        // Oversized (> 1280) rejected.
        let big = make_ipv4_udp(
            Ipv4Addr::new(10, 240, 0, 2),
            Ipv4Addr::new(192, 0, 2, 11),
            51001,
            443,
            1253,
        );
        assert_eq!(
            validate_ipv4_packet(&big, DEFAULT_L3_MTU, &allowed, true),
            Err(L3DropReason::Oversized)
        );

        // Fragment (MF bit set) rejected.
        let mut frag = ok_pkt.clone();
        frag[6] = 0x20;
        assert_eq!(
            validate_ipv4_packet(&frag, DEFAULT_L3_MTU, &allowed, true),
            Err(L3DropReason::Fragment)
        );

        // Non-zero fragment offset rejected.
        let mut frag2 = ok_pkt.clone();
        frag2[6] = 0x00;
        frag2[7] = 0x10;
        assert_eq!(
            validate_ipv4_packet(&frag2, DEFAULT_L3_MTU, &allowed, true),
            Err(L3DropReason::Fragment)
        );

        // IPv6 rejected.
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        assert_eq!(
            validate_ipv4_packet(&v6, DEFAULT_L3_MTU, &allowed, true),
            Err(L3DropReason::NonIpv4)
        );
    }

    #[test]
    fn enforces_cidr_allowlist_for_src_and_dst() {
        let allowed = vec![Ipv4Cidr::parse("10.240.0.0/24").unwrap()];
        let pkt = make_ipv4_udp(
            Ipv4Addr::new(10, 241, 0, 2),
            Ipv4Addr::new(10, 240, 0, 2),
            443,
            51001,
            16,
        );
        // Src check rejects 10.241.0.2
        assert_eq!(
            validate_ipv4_packet(&pkt, DEFAULT_L3_MTU, &allowed, true),
            Err(L3DropReason::PolicyDenied)
        );
        // Dst check accepts 10.240.0.2
        assert!(validate_ipv4_packet(&pkt, DEFAULT_L3_MTU, &allowed, false).is_ok());
    }

    #[test]
    fn flow_session_id_is_symmetric_nonzero_and_distributed() {
        let a = Ipv4Addr::new(10, 240, 0, 2);
        let b = Ipv4Addr::new(192, 0, 2, 11);
        let fwd = derive_flow_session_id(6, a, b, 51001, 443);
        let rev = derive_flow_session_id(6, b, a, 443, 51001);
        assert_eq!(fwd, rev);
        assert_ne!(fwd, 0);

        let mut distinct = HashSet::new();
        for port in 40000u16..41000u16 {
            let id = derive_flow_session_id(6, a, b, port, 443);
            assert_ne!(id, 0);
            distinct.insert(id);
        }
        assert!(distinct.len() > 990);
    }
}
