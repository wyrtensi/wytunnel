//! Strict IPv4/IPv6 L3 packet validation, CIDR allowlist enforcement, and symmetric flow hashing.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    pub const fn network_addr(self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.network)
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.network), self.prefix_len)
    }
}

/// Parsed IPv6 CIDR prefix (`network/prefix_len`). Defaults to exact `/128` when prefix is omitted;
/// never widens a `/128` binding to `/64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6Cidr {
    network: u128,
    mask: u128,
    prefix_len: u8,
}

impl Ipv6Cidr {
    pub fn new(ip: Ipv6Addr, prefix_len: u8) -> io::Result<Self> {
        if prefix_len > 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid IPv6 prefix length /{prefix_len}"),
            ));
        }
        let mask = if prefix_len == 0 {
            0u128
        } else {
            !0u128 << (128 - prefix_len)
        };
        let network = u128::from(ip) & mask;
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
                        format!("invalid IPv6 CIDR prefix in '{trimmed}'"),
                    )
                })?;
                (ip, len)
            }
            None => (trimmed, 128),
        };
        let ip_clean = ip_str
            .strip_prefix('[')
            .and_then(|v| v.strip_suffix(']'))
            .unwrap_or(ip_str);
        let ip: Ipv6Addr = ip_clean.parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid IPv6 address in CIDR '{trimmed}'"),
            )
        })?;
        Self::new(ip, prefix_len)
    }

    pub const fn contains(self, ip: Ipv6Addr) -> bool {
        (u128::from_be_bytes(ip.octets()) & self.mask) == self.network
    }

    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    pub const fn network_addr(self) -> Ipv6Addr {
        Ipv6Addr::from_bits(self.network)
    }
}

impl fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv6Addr::from(self.network), self.prefix_len)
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

/// Validated dual-stack IPv4/IPv6 packet summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L3IpPacketInfo {
    pub total_len: usize,
    pub proto: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub is_ipv6: bool,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    pub session_id: u32,
}

/// Derives a deterministic, non-zero, direction-symmetric `session_id` from an IPv6 flow.
pub fn derive_flow_session_id_v6(
    proto: u8,
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
) -> u32 {
    let s_ip = u128::from(src);
    let d_ip = u128::from(dst);
    let ((lo_ip, lo_port), (hi_ip, hi_port)) = if (s_ip, sport) <= (d_ip, dport) {
        ((s_ip, sport), (d_ip, dport))
    } else {
        ((d_ip, dport), (s_ip, sport))
    };
    let mut hash: u32 = 0x811c_9dc5;
    let feed = |h: &mut u32, bytes: &[u8]| {
        for &b in bytes {
            *h ^= u32::from(b);
            *h = h.wrapping_mul(0x0100_0193);
        }
    };
    feed(&mut hash, &[6, proto]);
    feed(&mut hash, &lo_ip.to_be_bytes());
    feed(&mut hash, &lo_port.to_be_bytes());
    feed(&mut hash, &hi_ip.to_be_bytes());
    feed(&mut hash, &hi_port.to_be_bytes());
    if hash == 0 { 1 } else { hash }
}

/// Explicit 3-state IPv6 CIDR policy for L3 packet filtering (fail-closed `DenyAll` by default).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum L3CidrPolicy6 {
    DenyAll,
    AllowAll,
    AllowList(Vec<Ipv6Cidr>),
}

impl L3CidrPolicy6 {
    pub fn from_allow_list(cidrs: Vec<Ipv6Cidr>) -> Self {
        if cidrs.is_empty() {
            Self::DenyAll
        } else {
            Self::AllowList(cidrs)
        }
    }

    pub fn is_allowed(&self, ip: Ipv6Addr) -> bool {
        match self {
            Self::DenyAll => false,
            Self::AllowAll => true,
            Self::AllowList(cidrs) => !cidrs.is_empty() && cidrs.iter().any(|c| c.contains(ip)),
        }
    }
}

/// Validates a raw IPv4 or IPv6 packet for dual-stack L3 transport (fail-closed by default):
/// - IPv4 (`version == 4`): delegates to [`validate_ipv4_packet`].
/// - IPv6 (`version == 6`): requires 40-byte fixed header, exact `40 + payload_len <= pkt.len()`
///   and `<= max_mtu` (enforcing MTU 1280 boundary), rejects fragment header (`next_header == 44`)
///   as [`L3DropReason::Fragment`], rejects all extension or unsupported headers as
///   [`L3DropReason::InvalidHeader`], allows only TCP (6, >=20B), UDP (17, >=8B), and ICMPv6
///   (58, >=8B including Packet Too Big), rejects unspecified/multicast sources, and enforces
///   [`L3CidrPolicy6`].
pub fn validate_ip_packet(
    pkt: &[u8],
    max_mtu: usize,
    policy_v4: &L3CidrPolicy,
    policy_v6: &L3CidrPolicy6,
    check_src: bool,
) -> Result<L3IpPacketInfo, L3DropReason> {
    if pkt.is_empty() {
        return Err(L3DropReason::InvalidHeader);
    }
    match pkt[0] >> 4 {
        4 => {
            let info = validate_ipv4_packet(pkt, max_mtu, policy_v4, check_src)?;
            Ok(L3IpPacketInfo {
                total_len: info.total_len,
                proto: info.proto,
                src: IpAddr::V4(info.src),
                dst: IpAddr::V4(info.dst),
                is_ipv6: false,
                sport: info.sport,
                dport: info.dport,
                session_id: info.session_id,
            })
        }
        6 => {
            if pkt.len() < 40 {
                return Err(L3DropReason::InvalidHeader);
            }
            let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            let total_len = 40usize.saturating_add(payload_len);
            if total_len > pkt.len() {
                return Err(L3DropReason::InvalidHeader);
            }
            if total_len > max_mtu {
                return Err(L3DropReason::Oversized);
            }
            let next_header = pkt[6];
            let mut src_b = [0u8; 16];
            let mut dst_b = [0u8; 16];
            src_b.copy_from_slice(&pkt[8..24]);
            dst_b.copy_from_slice(&pkt[24..40]);
            let src = Ipv6Addr::from(src_b);
            let dst = Ipv6Addr::from(dst_b);
            if src.is_unspecified() || src.is_multicast() || dst.is_unspecified() {
                return Err(L3DropReason::PolicyDenied);
            }
            if next_header == 44 {
                return Err(L3DropReason::Fragment);
            }
            let (sport, dport) = match next_header {
                6 => {
                    if total_len < 40 + 20 {
                        return Err(L3DropReason::InvalidHeader);
                    }
                    (
                        Some(u16::from_be_bytes([pkt[40], pkt[41]])),
                        Some(u16::from_be_bytes([pkt[42], pkt[43]])),
                    )
                }
                17 => {
                    if total_len < 40 + 8 {
                        return Err(L3DropReason::InvalidHeader);
                    }
                    (
                        Some(u16::from_be_bytes([pkt[40], pkt[41]])),
                        Some(u16::from_be_bytes([pkt[42], pkt[43]])),
                    )
                }
                58 => {
                    // ICMPv6 (e.g. Packet Too Big type 2, Echo Request/Reply 128/129).
                    if total_len < 40 + 8 {
                        return Err(L3DropReason::InvalidHeader);
                    }
                    (None, None)
                }
                _ => {
                    // Fail closed on all IPv6 extension headers (0, 43, 60, 50, 51, etc.)
                    // and unknown protocols so ambiguous headers never match wide rules.
                    return Err(L3DropReason::InvalidHeader);
                }
            };
            let checked = if check_src { src } else { dst };
            if !policy_v6.is_allowed(checked) {
                return Err(L3DropReason::PolicyDenied);
            }
            let session_id = derive_flow_session_id_v6(
                next_header,
                src,
                dst,
                sport.unwrap_or(0),
                dport.unwrap_or(0),
            );
            Ok(L3IpPacketInfo {
                total_len,
                proto: next_header,
                src: IpAddr::V6(src),
                dst: IpAddr::V6(dst),
                is_ipv6: true,
                sport,
                dport,
                session_id,
            })
        }
        _ => Err(L3DropReason::InvalidHeader),
    }
}

/// Validated IPv4 packet summary.
/// `sport` and `dport` are `Some(...)` for TCP (proto 6, >=20B L4 header) and UDP (proto 17,
/// >=8B L4 header), and `None` for portless IPv4 protocols (e.g. ICMP proto 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L3PacketInfo {
    pub total_len: usize,
    pub proto: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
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

/// Explicit 3-state CIDR policy for L3 packet filtering (fail-closed by default).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum L3CidrPolicy {
    /// Policy is missing, empty, or failed to load: deny all traffic (DROP).
    DenyAll,
    /// Explicitly allow all otherwise-valid IPv4 packets (must be opted into explicitly).
    AllowAll,
    /// Allow only packets matching at least one CIDR in the non-empty list.
    AllowList(Vec<Ipv4Cidr>),
}

impl L3CidrPolicy {
    /// Converts a list of CIDRs into a fail-closed policy (`empty -> DenyAll`).
    pub fn from_allow_list(cidrs: Vec<Ipv4Cidr>) -> Self {
        if cidrs.is_empty() {
            Self::DenyAll
        } else {
            Self::AllowList(cidrs)
        }
    }

    pub fn is_allowed(&self, ip: Ipv4Addr) -> bool {
        match self {
            Self::DenyAll => false,
            Self::AllowAll => true,
            Self::AllowList(cidrs) => !cidrs.is_empty() && cidrs.iter().any(|c| c.contains(ip)),
        }
    }
}

/// Validates a raw IP packet for the L3 pilot:
/// - IPv4 only (`version == 4`), valid `ihl` and `total_len <= max_mtu`.
/// - Drops all IPv4 fragments (`MF` bit or non-zero fragment offset).
/// - Enforces explicit 3-state [`L3CidrPolicy`] on `src` (if `check_src`) or `dst` (if `!check_src`):
///   `DenyAll` (missing/empty policy) drops everything, `AllowList` requires a CIDR match,
///   and `AllowAll` permits all valid IPv4 addresses.
pub fn validate_ipv4_packet(
    pkt: &[u8],
    max_mtu: usize,
    policy: &L3CidrPolicy,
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
    let checked = if check_src { src } else { dst };
    if !policy.is_allowed(checked) {
        return Err(L3DropReason::PolicyDenied);
    }
    let (sport, dport) = match proto {
        6 => {
            if total_len < ihl + 20 {
                return Err(L3DropReason::InvalidHeader);
            }
            (
                Some(u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]])),
                Some(u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]])),
            )
        }
        17 => {
            if total_len < ihl + 8 {
                return Err(L3DropReason::InvalidHeader);
            }
            (
                Some(u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]])),
                Some(u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]])),
            )
        }
        _ => (None, None),
    };
    let session_id =
        derive_flow_session_id(proto, src, dst, sport.unwrap_or(0), dport.unwrap_or(0));
    Ok(L3PacketInfo {
        total_len,
        proto,
        src,
        dst,
        sport,
        dport,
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
        let allowed = L3CidrPolicy::AllowList(vec![Ipv4Cidr::parse("10.240.0.0/24").unwrap()]);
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
    fn enforces_three_state_cidr_policy_fail_closed() {
        let allowed = L3CidrPolicy::AllowList(vec![Ipv4Cidr::parse("10.240.0.0/24").unwrap()]);
        let pkt = make_ipv4_udp(
            Ipv4Addr::new(10, 241, 0, 2),
            Ipv4Addr::new(10, 240, 0, 2),
            443,
            51001,
            16,
        );
        // AllowList: src check rejects 10.241.0.2, dst check accepts 10.240.0.2.
        assert_eq!(
            validate_ipv4_packet(&pkt, DEFAULT_L3_MTU, &allowed, true),
            Err(L3DropReason::PolicyDenied)
        );
        assert!(validate_ipv4_packet(&pkt, DEFAULT_L3_MTU, &allowed, false).is_ok());

        // DenyAll (missing/unloaded policy) and empty AllowList MUST fail closed.
        assert_eq!(
            validate_ipv4_packet(&pkt, DEFAULT_L3_MTU, &L3CidrPolicy::DenyAll, true),
            Err(L3DropReason::PolicyDenied)
        );
        assert_eq!(
            validate_ipv4_packet(
                &pkt,
                DEFAULT_L3_MTU,
                &L3CidrPolicy::AllowList(vec![]),
                false
            ),
            Err(L3DropReason::PolicyDenied)
        );
        assert_eq!(L3CidrPolicy::from_allow_list(vec![]), L3CidrPolicy::DenyAll);

        // Explicit AllowAll permits any valid non-unspecified IPv4 address.
        assert!(validate_ipv4_packet(&pkt, DEFAULT_L3_MTU, &L3CidrPolicy::AllowAll, true).is_ok());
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

    fn make_ipv6_pkt(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        next_header: u8,
        sport: u16,
        dport: u16,
        l4_payload_len: usize,
    ) -> Vec<u8> {
        let l4_hdr = match next_header {
            6 => 20,
            17 | 58 => 8,
            _ => 8,
        };
        let payload_len = l4_hdr + l4_payload_len;
        let mut pkt = vec![0u8; 40 + payload_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
        pkt[6] = next_header;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        if matches!(next_header, 6 | 17) {
            pkt[40..42].copy_from_slice(&sport.to_be_bytes());
            pkt[42..44].copy_from_slice(&dport.to_be_bytes());
        } else if next_header == 58 {
            pkt[40] = 2; // ICMPv6 Packet Too Big
        }
        pkt
    }

    #[test]
    fn validates_ipv6_exact_128_mtu_1280_icmpv6_ptb_and_rejects_fragments_and_ext_headers() {
        let src: Ipv6Addr = "2001:db8:10::1".parse().unwrap();
        let sibling: Ipv6Addr = "2001:db8:10::2".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8:200::10".parse().unwrap();
        let p4 = L3CidrPolicy::DenyAll;
        let p6_exact = L3CidrPolicy6::AllowList(vec![Ipv6Cidr::parse("2001:db8:10::1").unwrap()]);
        assert_eq!(Ipv6Cidr::parse("2001:db8:10::1").unwrap().prefix_len(), 128);

        // Exact 1280-byte IPv6 UDP (40 + 8 + 1232) succeeds.
        let ok_1280 = make_ipv6_pkt(src, dst, 17, 51000, 443, 1232);
        assert_eq!(ok_1280.len(), 1280);
        let info = validate_ip_packet(&ok_1280, DEFAULT_L3_MTU, &p4, &p6_exact, true).unwrap();
        assert!(info.is_ipv6);
        assert_eq!(info.total_len, 1280);
        assert_eq!(info.dport, Some(443));

        // 1281 bytes fails Oversized.
        let over_1281 = make_ipv6_pkt(src, dst, 17, 51000, 443, 1233);
        assert_eq!(
            validate_ip_packet(&over_1281, DEFAULT_L3_MTU, &p4, &p6_exact, true),
            Err(L3DropReason::Oversized)
        );

        // Sibling /128 in the same /64 MUST be denied (never widened to /64).
        let sib_pkt = make_ipv6_pkt(sibling, dst, 17, 51000, 443, 16);
        assert_eq!(
            validate_ip_packet(&sib_pkt, DEFAULT_L3_MTU, &p4, &p6_exact, true),
            Err(L3DropReason::PolicyDenied)
        );

        // DenyAll (default when IPv6 disabled) blocks IPv6 fail-closed.
        assert_eq!(
            validate_ip_packet(&ok_1280, DEFAULT_L3_MTU, &p4, &L3CidrPolicy6::DenyAll, true),
            Err(L3DropReason::PolicyDenied)
        );

        // ICMPv6 Packet Too Big (next_header=58) allowed with dport=None.
        let ptb = make_ipv6_pkt(src, dst, 58, 0, 0, 16);
        let ptb_info = validate_ip_packet(&ptb, DEFAULT_L3_MTU, &p4, &p6_exact, true).unwrap();
        assert_eq!(ptb_info.proto, 58);
        assert_eq!(ptb_info.dport, None);

        // Fragment header (next_header=44) -> Fragment; Hop-by-Hop (0) / Routing (43) / DestOpts (60) -> InvalidHeader.
        let frag = make_ipv6_pkt(src, dst, 44, 0, 0, 16);
        assert_eq!(
            validate_ip_packet(&frag, DEFAULT_L3_MTU, &p4, &p6_exact, true),
            Err(L3DropReason::Fragment)
        );
        for ext in [0u8, 43, 60, 51] {
            let ext_pkt = make_ipv6_pkt(src, dst, ext, 0, 0, 16);
            assert_eq!(
                validate_ip_packet(&ext_pkt, DEFAULT_L3_MTU, &p4, &p6_exact, true),
                Err(L3DropReason::InvalidHeader)
            );
        }
    }
}
