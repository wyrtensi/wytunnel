use crate::transport::TransportKind;
use crate::transport::codec::{IPV4_HDR_LEN, OUTER_MTU_MAX, TCP_HDR_LEN};
use crate::transport::crypto::DirectionalKeys;
use log::warn;
use rand::Rng;
use socket2::{Domain, Protocol, SockAddr, SockFilter, Socket, Type};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use tokio::io::unix::AsyncFd;

pub const IPPROTO_ESP: i32 = 50;
pub const IPPROTO_L2TP: i32 = 115;
pub const IPV6_HDR_LEN: usize = 40;
const RX_BATCH: usize = 64;
const RX_SLOT_LEN: usize = 2048;
const RAW_RCVBUF_BYTES: usize = 4 * 1024 * 1024;
const RAW_SNDBUF_BYTES: usize = 2 * 1024 * 1024;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_PSH_ACK: u8 = 0x18;

#[derive(Clone, Debug)]
pub struct RawSocketConfig {
    pub peer_ip: IpAddr,
    pub bind_ip: Option<IpAddr>,
    pub raw_fwmark: Option<u32>,
    /// Destination TCP port for outbound `uni_faketcp`.
    pub uni_tcp_dst_port: u16,
    /// Local TCP port for inbound `uni_faketcp`.
    pub uni_tcp_listen_port: u16,
    /// Expected inbound directional identifiers (for BPF filter).
    pub rx_keys: DirectionalKeys,
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, rem) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&last) = rem.first() {
        sum += u32::from(last) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn tcp_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, tcp_segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in src.octets().as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    for chunk in dst.octets().as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    sum += u32::from(libc::IPPROTO_TCP as u16);
    sum += tcp_segment.len() as u32;
    let (chunks, rem) = tcp_segment.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&last) = rem.first() {
        sum += u32::from(last) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a complete IPv4 + TCP packet for unidirectional stateless FakeTCP.
/// Returns `None` if the total outer IPv4 packet would exceed `OUTER_MTU_MAX` (1500 bytes).
#[allow(clippy::too_many_arguments)]
pub fn build_uni_faketcp_ipv4_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let total_len = IPV4_HDR_LEN + TCP_HDR_LEN + payload.len();
    if total_len > OUTER_MTU_MAX {
        return None;
    }
    let mut pkt = vec![0u8; total_len];

    // IPv4 header
    pkt[0] = 0x45; // v4, IHL=5
    pkt[1] = 0;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    let ip_id = (seq as u16) ^ 0x5a3c;
    pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    pkt[8] = 64; // TTL
    pkt[9] = libc::IPPROTO_TCP as u8;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = internet_checksum(&pkt[..IPV4_HDR_LEN]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // TCP header
    let tcp = &mut pkt[IPV4_HDR_LEN..];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = (TCP_HDR_LEN as u8 / 4) << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&0xffffu16.to_be_bytes());
    tcp[TCP_HDR_LEN..].copy_from_slice(payload);
    let tcp_csum = tcp_checksum_v4(src_ip, dst_ip, tcp);
    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());

    Some(pkt)
}

/// Parses an inbound IPv4+TCP raw packet, validating source IP and destination port,
/// and returns the TCP payload slice.
pub fn parse_uni_faketcp_ipv4_packet(
    raw_ipv4_packet: &[u8],
    expected_src: Ipv4Addr,
    expected_dst_port: u16,
) -> Option<&[u8]> {
    if raw_ipv4_packet.len() < IPV4_HDR_LEN {
        return None;
    }
    if (raw_ipv4_packet[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(raw_ipv4_packet[0] & 0x0f) * 4;
    if ihl < IPV4_HDR_LEN || raw_ipv4_packet.len() < ihl + TCP_HDR_LEN {
        return None;
    }
    if raw_ipv4_packet[9] != libc::IPPROTO_TCP as u8 {
        return None;
    }
    let src = Ipv4Addr::new(
        raw_ipv4_packet[12],
        raw_ipv4_packet[13],
        raw_ipv4_packet[14],
        raw_ipv4_packet[15],
    );
    if src != expected_src {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([raw_ipv4_packet[2], raw_ipv4_packet[3]]));
    let end = total_len.min(raw_ipv4_packet.len());
    if end < ihl + TCP_HDR_LEN {
        return None;
    }
    let tcp = &raw_ipv4_packet[ihl..end];
    let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
    if dport != expected_dst_port {
        return None;
    }
    let data_off = usize::from(tcp[12] >> 4) * 4;
    if data_off < TCP_HDR_LEN || tcp.len() < data_off {
        return None;
    }
    Some(&tcp[data_off..])
}

/// Strips the variable-length IPv4 header from a packet delivered by `AF_INET SOCK_RAW`.
fn strip_ipv4_header(raw: &[u8], expected_src: Ipv4Addr) -> Option<&[u8]> {
    if raw.len() < IPV4_HDR_LEN || (raw[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(raw[0] & 0x0f) * 4;
    if ihl < IPV4_HDR_LEN || raw.len() < ihl {
        return None;
    }
    let src = Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
    if src != expected_src {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
    let end = total_len.min(raw.len());
    if end < ihl {
        return None;
    }
    Some(&raw[ihl..end])
}

/// Builds a classic BPF filter for `AF_INET SOCK_RAW` (starts at IPv4 header offset 0).
pub fn build_rx_bpf_filter(
    kind: TransportKind,
    peer_ip: Ipv4Addr,
    listen_port: u16,
    rx_keys: &DirectionalKeys,
) -> Vec<SockFilter> {
    let op = |code: u32, jt: u8, jf: u8, k: u32| SockFilter::new(code as u16, jt, jf, k);
    let peer_bits = u32::from(peer_ip);
    let mut checks: Vec<(u32, u32, u32)> = Vec::new();
    // Each check is (load_opcode, offset_or_k, expected_value) after X = IHL.
    match kind {
        TransportKind::Esp => {
            checks.push((
                libc::BPF_LD | libc::BPF_W | libc::BPF_IND,
                0,
                rx_keys.esp_spi,
            ));
        }
        TransportKind::L2tpv3 => {
            checks.push((
                libc::BPF_LD | libc::BPF_W | libc::BPF_IND,
                0,
                rx_keys.l2tp_sid,
            ));
            checks.push((
                libc::BPF_LD | libc::BPF_W | libc::BPF_IND,
                4,
                (rx_keys.l2tp_cookie >> 32) as u32,
            ));
            checks.push((
                libc::BPF_LD | libc::BPF_W | libc::BPF_IND,
                8,
                rx_keys.l2tp_cookie as u32,
            ));
        }
        TransportKind::Faketcp => {
            checks.push((
                libc::BPF_LD | libc::BPF_H | libc::BPF_IND,
                2,
                u32::from(listen_port),
            ));
        }
        TransportKind::Udp => {
            return vec![op(libc::BPF_RET | libc::BPF_K, 0, 0, 0)];
        }
    }

    // Total instructions: 2 (src_ip check) + 1 (load IHL into X) + 2*checks.len() + 2 (accept/drop)
    let mut filter = Vec::with_capacity(5 + 2 * checks.len());
    let drop_from_src = (1 + 2 * checks.len() + 1) as u8;
    // Load IPv4 source address at offset 12.
    filter.push(op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 12));
    filter.push(op(
        libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
        0,
        drop_from_src,
        peer_bits,
    ));
    // Load IPv4 header length (bytes) into index register X.
    filter.push(op(libc::BPF_LDX | libc::BPF_B | libc::BPF_MSH, 0, 0, 0));

    for (i, &(load_op, off, expected)) in checks.iter().enumerate() {
        filter.push(op(load_op, 0, 0, off));
        let to_drop = (2 * (checks.len() - 1 - i) + 1) as u8;
        filter.push(op(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            0,
            to_drop,
            expected,
        ));
    }
    filter.push(op(libc::BPF_RET | libc::BPF_K, 0, 0, u32::MAX));
    filter.push(op(libc::BPF_RET | libc::BPF_K, 0, 0, 0));
    filter
}

/// Builds a classic BPF filter for `AF_INET SOCK_RAW` accepting 1 or 2 SA epochs
/// (Make-Before-Break dual-ID overlap window).
pub fn build_rx_bpf_filter_epochs(
    kind: TransportKind,
    peer_ip: Ipv4Addr,
    listen_port: u16,
    keys: &[DirectionalKeys],
) -> Vec<SockFilter> {
    let op = |code: u32, jt: u8, jf: u8, k: u32| SockFilter::new(code as u16, jt, jf, k);
    match keys {
        [] => vec![op(libc::BPF_RET | libc::BPF_K, 0, 0, 0)],
        [single] => build_rx_bpf_filter(kind, peer_ip, listen_port, single),
        [k0, k1, ..] => {
            let peer_bits = u32::from(peer_ip);
            match kind {
                TransportKind::Esp => vec![
                    // 0: A = ipv4.src
                    op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 12),
                    // 1: if A != peer_ip -> 7 (DROP)
                    op(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 5, peer_bits),
                    // 2: X = IHL * 4
                    op(libc::BPF_LDX | libc::BPF_B | libc::BPF_MSH, 0, 0, 0),
                    // 3: A = esp.spi at [X + 0]
                    op(libc::BPF_LD | libc::BPF_W | libc::BPF_IND, 0, 0, 0),
                    // 4: if A == k0.esp_spi -> 6 (ACCEPT)
                    op(
                        libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                        1,
                        0,
                        k0.esp_spi,
                    ),
                    // 5: if A == k1.esp_spi -> 6 (ACCEPT), else 7 (DROP)
                    op(
                        libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                        0,
                        1,
                        k1.esp_spi,
                    ),
                    // 6: ACCEPT
                    op(libc::BPF_RET | libc::BPF_K, 0, 0, u32::MAX),
                    // 7: DROP
                    op(libc::BPF_RET | libc::BPF_K, 0, 0, 0),
                ],
                TransportKind::L2tpv3 => vec![
                    // 0: A = ipv4.src
                    op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 12),
                    // 1: if A != peer_ip -> 16 (DROP)
                    op(
                        libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                        0,
                        14,
                        peer_bits,
                    ),
                    // 2: X = IHL * 4
                    op(libc::BPF_LDX | libc::BPF_B | libc::BPF_MSH, 0, 0, 0),
                    // 3..8: match k0 (sid, cookie_hi, cookie_lo) -> 15 (ACCEPT) else 9 (try k1)
                    op(libc::BPF_LD | libc::BPF_W | libc::BPF_IND, 0, 0, 0),
                    op(
                        libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                        0,
                        4,
                        k0.l2tp_sid,
                    ),
                    op(libc::BPF_LD | libc::BPF_W | libc::BPF_IND, 0, 0, 4),
                    op(
                        libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                        0,
                        2,
                        (k0.l2tp_cookie >> 32) as u32,
                    ),
                    op(libc::BPF_LD | libc::BPF_W | libc::BPF_IND, 0, 0, 8),
                    op(
                        libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                        6,
                        0,
                        k0.l2tp_cookie as u32,
                    ),
                    // 9..14: match k1 (sid, cookie_hi, cookie_lo) -> 15 (ACCEPT) else 16 (DROP)
                    op(libc::BPF_LD | libc::BPF_W | libc::BPF_IND, 0, 0, 0),
                    op(
                        libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                        0,
                        5,
                        k1.l2tp_sid,
                    ),
                    op(libc::BPF_LD | libc::BPF_W | libc::BPF_IND, 0, 0, 4),
                    op(
                        libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                        0,
                        3,
                        (k1.l2tp_cookie >> 32) as u32,
                    ),
                    op(libc::BPF_LD | libc::BPF_W | libc::BPF_IND, 0, 0, 8),
                    op(
                        libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                        0,
                        1,
                        k1.l2tp_cookie as u32,
                    ),
                    // 15: ACCEPT
                    op(libc::BPF_RET | libc::BPF_K, 0, 0, u32::MAX),
                    // 16: DROP
                    op(libc::BPF_RET | libc::BPF_K, 0, 0, 0),
                ],
                TransportKind::Faketcp => build_rx_bpf_filter(kind, peer_ip, listen_port, k0),
                TransportKind::Udp => vec![op(libc::BPF_RET | libc::BPF_K, 0, 0, 0)],
            }
        }
    }
}

/// Builds a classic BPF filter for `AF_INET6 SOCK_RAW` accepting 1 or 2 SA epochs.
pub fn build_rx_bpf_filter_v6_epochs(
    kind: TransportKind,
    keys: &[DirectionalKeys],
) -> Vec<SockFilter> {
    let op = |code: u32, jt: u8, jf: u8, k: u32| SockFilter::new(code as u16, jt, jf, k);
    match keys {
        [] => vec![op(libc::BPF_RET | libc::BPF_K, 0, 0, 0)],
        [single] => build_rx_bpf_filter_v6(kind, single),
        [k0, k1, ..] => match kind {
            TransportKind::Esp => vec![
                // 0: A = esp.spi at offset 0
                op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 0),
                // 1: if A == k0.esp_spi -> 3 (ACCEPT)
                op(
                    libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                    1,
                    0,
                    k0.esp_spi,
                ),
                // 2: if A == k1.esp_spi -> 3 (ACCEPT), else 4 (DROP)
                op(
                    libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                    0,
                    1,
                    k1.esp_spi,
                ),
                // 3: ACCEPT
                op(libc::BPF_RET | libc::BPF_K, 0, 0, u32::MAX),
                // 4: DROP
                op(libc::BPF_RET | libc::BPF_K, 0, 0, 0),
            ],
            TransportKind::L2tpv3 => vec![
                // 0..5: match k0 -> 12 (ACCEPT) else 6 (try k1)
                op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 0),
                op(
                    libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                    0,
                    4,
                    k0.l2tp_sid,
                ),
                op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 4),
                op(
                    libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                    0,
                    2,
                    (k0.l2tp_cookie >> 32) as u32,
                ),
                op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 8),
                op(
                    libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                    6,
                    0,
                    k0.l2tp_cookie as u32,
                ),
                // 6..11: match k1 -> 12 (ACCEPT) else 13 (DROP)
                op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 0),
                op(
                    libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                    0,
                    5,
                    k1.l2tp_sid,
                ),
                op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 4),
                op(
                    libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                    0,
                    3,
                    (k1.l2tp_cookie >> 32) as u32,
                ),
                op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 8),
                op(
                    libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                    0,
                    1,
                    k1.l2tp_cookie as u32,
                ),
                // 12: ACCEPT
                op(libc::BPF_RET | libc::BPF_K, 0, 0, u32::MAX),
                // 13: DROP
                op(libc::BPF_RET | libc::BPF_K, 0, 0, 0),
            ],
            TransportKind::Faketcp | TransportKind::Udp => {
                vec![op(libc::BPF_RET | libc::BPF_K, 0, 0, 0)]
            }
        },
    }
}

/// Builds a classic BPF filter for `AF_INET6 SOCK_RAW` where Linux delivers the transport
/// payload starting at offset 0 (outer IPv6 header already stripped by `rawv6_rcv`).
/// Peer IPv6 source matching is additionally enforced via `sockaddr_in6` `msg_name` in `recv_batch`.
pub fn build_rx_bpf_filter_v6(kind: TransportKind, rx_keys: &DirectionalKeys) -> Vec<SockFilter> {
    let op = |code: u32, jt: u8, jf: u8, k: u32| SockFilter::new(code as u16, jt, jf, k);
    let mut checks: Vec<(u32, u32)> = Vec::new();
    match kind {
        TransportKind::Esp => {
            checks.push((0, rx_keys.esp_spi));
        }
        TransportKind::L2tpv3 => {
            checks.push((0, rx_keys.l2tp_sid));
            checks.push((4, (rx_keys.l2tp_cookie >> 32) as u32));
            checks.push((8, rx_keys.l2tp_cookie as u32));
        }
        TransportKind::Faketcp | TransportKind::Udp => {
            return vec![op(libc::BPF_RET | libc::BPF_K, 0, 0, 0)];
        }
    }
    let mut filter = Vec::with_capacity(2 * checks.len() + 2);
    for (i, &(off, expected)) in checks.iter().enumerate() {
        filter.push(op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, off));
        let to_drop = (2 * (checks.len() - 1 - i) + 1) as u8;
        filter.push(op(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            0,
            to_drop,
            expected,
        ));
    }
    filter.push(op(libc::BPF_RET | libc::BPF_K, 0, 0, u32::MAX));
    filter.push(op(libc::BPF_RET | libc::BPF_K, 0, 0, 0));
    filter
}

/// Detects the kernel-selected local source IPv4 used to reach `peer_ip`,
/// honoring `raw_fwmark` (`SO_MARK`) when configured so policy routing selects the matching source IP.
pub fn detect_local_ipv4(peer_ip: Ipv4Addr, raw_fwmark: Option<u32>) -> io::Result<Ipv4Addr> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_cloexec(true)?;
    if let Some(mark) = raw_fwmark {
        sock.set_mark(mark)?;
    }
    sock.bind(&SockAddr::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))?;
    sock.connect(&SockAddr::from(SocketAddrV4::new(peer_ip, 80)))?;
    match sock.local_addr()?.as_socket() {
        Some(std::net::SocketAddr::V4(v4)) => Ok(*v4.ip()),
        _ => Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "expected IPv4 local address",
        )),
    }
}

/// Builds a 1-instruction drop-all classic BPF filter for TX-only `AF_INET SOCK_RAW` sockets.
/// Without this filter, the Linux kernel clones every inbound packet of the bound IP protocol
/// into the unread TX socket receive queue, wasting socket memory and CPU.
pub fn build_drop_all_bpf_filter() -> [SockFilter; 1] {
    [SockFilter::new(
        (libc::BPF_RET | libc::BPF_K) as u16,
        0,
        0,
        0,
    )]
}

fn raise_raw_rcvbuf(sock: &Socket) {
    #[cfg(target_os = "linux")]
    {
        let size = RAW_RCVBUF_BYTES as libc::c_int;
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUFFORCE,
                (&size as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            return;
        }
    }
    let _ = sock.set_recv_buffer_size(RAW_RCVBUF_BYTES);
}

fn raise_raw_sndbuf(sock: &Socket) {
    #[cfg(target_os = "linux")]
    {
        let size = RAW_SNDBUF_BYTES as libc::c_int;
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUFFORCE,
                (&size as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            return;
        }
    }
    let _ = sock.set_send_buffer_size(RAW_SNDBUF_BYTES);
}

pub struct RawTxSocket {
    kind: TransportKind,
    sock: Socket,
    peer_ip: IpAddr,
    peer_sockaddr: SockAddr,
    src_ip_v4: Ipv4Addr,
    uni_src_port: u16,
    uni_dst_port: u16,
    uni_tcp_seq: AtomicU32,
    uni_tcp_ack: u32,
    oversized_drops: AtomicU64,
}

impl RawTxSocket {
    pub fn open(kind: TransportKind, cfg: &RawSocketConfig) -> io::Result<Self> {
        if matches!(kind, TransportKind::Udp) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "udp transport uses UdpObfsTransport, not raw sockets",
            ));
        }
        if cfg.peer_ip.is_ipv6() && matches!(kind, TransportKind::Faketcp) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "uni_faketcp raw carrier supports IPv4 only; use esp or l2tpv3 for outer IPv6",
            ));
        }
        if let Some(b) = cfg.bind_ip
            && b.is_ipv4() != cfg.peer_ip.is_ipv4()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "raw socket bind_ip and peer_ip must use the same IP family",
            ));
        }
        let domain = match cfg.peer_ip {
            IpAddr::V4(_) => Domain::IPV4,
            IpAddr::V6(_) => Domain::IPV6,
        };
        let proto = match kind {
            TransportKind::Esp => Protocol::from(IPPROTO_ESP),
            TransportKind::L2tpv3 => Protocol::from(IPPROTO_L2TP),
            TransportKind::Faketcp => Protocol::from(libc::IPPROTO_RAW),
            TransportKind::Udp => unreachable!(),
        };
        let sock = Socket::new(domain, Type::RAW, Some(proto))?;
        sock.set_cloexec(true)?;
        sock.set_nonblocking(true)?;
        if let Err(e) = sock.attach_filter(&build_drop_all_bpf_filter()) {
            warn!(
                "Failed to attach drop-all BPF filter on raw TX {:?} socket: {e}",
                kind
            );
        }
        raise_raw_sndbuf(&sock);
        if let Some(mark) = cfg.raw_fwmark {
            sock.set_mark(mark)?;
        }
        let src_ip_v4 = match cfg.peer_ip {
            IpAddr::V4(peer_v4) => match cfg.bind_ip {
                Some(IpAddr::V4(ip)) => ip,
                _ => match detect_local_ipv4(peer_v4, cfg.raw_fwmark) {
                    Ok(ip) if !ip.is_unspecified() => ip,
                    Ok(_) | Err(_) if matches!(kind, TransportKind::Faketcp) => {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "unable to detect local IPv4 source address for uni_faketcp (set --bind-ip)",
                        ));
                    }
                    Ok(_) | Err(_) => Ipv4Addr::UNSPECIFIED,
                },
            },
            IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
        };
        if matches!(kind, TransportKind::Faketcp) {
            let one: libc::c_int = 1;
            let rc = unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_HDRINCL,
                    (&one as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
        } else if let Some(bind_ip) = cfg.bind_ip {
            let bind_sa = match bind_ip {
                IpAddr::V4(v4) => SockAddr::from(SocketAddrV4::new(v4, 0)),
                IpAddr::V6(v6) => SockAddr::from(SocketAddrV6::new(v6, 0, 0, 0)),
            };
            sock.bind(&bind_sa)?;
        }
        let mut rng = rand::rng();
        let uni_src_port = rng.random_range(40000..=60000);
        let uni_seq: u32 = rng.random();
        let uni_ack: u32 = rng.random();
        let peer_sockaddr = match cfg.peer_ip {
            IpAddr::V4(v4) => SockAddr::from(SocketAddrV4::new(v4, 0)),
            IpAddr::V6(v6) => SockAddr::from(SocketAddrV6::new(v6, 0, 0, 0)),
        };
        Ok(Self {
            kind,
            sock,
            peer_ip: cfg.peer_ip,
            peer_sockaddr,
            src_ip_v4,
            uni_src_port,
            uni_dst_port: cfg.uni_tcp_dst_port,
            uni_tcp_seq: AtomicU32::new(uni_seq),
            uni_tcp_ack: uni_ack,
            oversized_drops: AtomicU64::new(0),
        })
    }

    /// Emits a single stateless SYN frame for `uni_faketcp` path priming.
    pub fn send_uni_syn(&self) -> io::Result<usize> {
        if !matches!(self.kind, TransportKind::Faketcp) {
            return Ok(0);
        }
        let IpAddr::V4(peer_v4) = self.peer_ip else {
            return Ok(0);
        };
        let seq = self.uni_tcp_seq.fetch_add(1, Ordering::Relaxed);
        let Some(pkt) = build_uni_faketcp_ipv4_packet(
            self.src_ip_v4,
            peer_v4,
            self.uni_src_port,
            self.uni_dst_port,
            seq,
            0,
            TCP_FLAG_SYN,
            &[],
        ) else {
            return Ok(0);
        };
        self.sock.send_to(&pkt, &self.peer_sockaddr)
    }

    pub fn send_packet(&self, payload: &[u8]) -> io::Result<usize> {
        match self.kind {
            TransportKind::Esp | TransportKind::L2tpv3 => {
                let outer_hdr_len = match self.peer_ip {
                    IpAddr::V4(_) => IPV4_HDR_LEN,
                    IpAddr::V6(_) => IPV6_HDR_LEN,
                };
                if outer_hdr_len + payload.len() > OUTER_MTU_MAX {
                    let count = self.oversized_drops.fetch_add(1, Ordering::Relaxed) + 1;
                    warn!(
                        "Dropping oversized {:?} packet ({} bytes > {} MTU, drops={})",
                        self.kind,
                        outer_hdr_len + payload.len(),
                        OUTER_MTU_MAX,
                        count
                    );
                    return Ok(0);
                }
                self.sock.send_to(payload, &self.peer_sockaddr)
            }
            TransportKind::Faketcp => {
                let IpAddr::V4(peer_v4) = self.peer_ip else {
                    return Ok(0);
                };
                let seq = self
                    .uni_tcp_seq
                    .fetch_add(payload.len().max(1) as u32, Ordering::Relaxed);
                let Some(pkt) = build_uni_faketcp_ipv4_packet(
                    self.src_ip_v4,
                    peer_v4,
                    self.uni_src_port,
                    self.uni_dst_port,
                    seq,
                    self.uni_tcp_ack,
                    TCP_FLAG_PSH_ACK,
                    payload,
                ) else {
                    let count = self.oversized_drops.fetch_add(1, Ordering::Relaxed) + 1;
                    warn!(
                        "Dropping oversized uni_faketcp packet ({} bytes payload, drops={})",
                        payload.len(),
                        count
                    );
                    return Ok(0);
                };
                self.sock.send_to(&pkt, &self.peer_sockaddr)
            }
            TransportKind::Udp => Ok(0),
        }
    }

    pub fn oversized_drops(&self) -> u64 {
        self.oversized_drops.load(Ordering::Relaxed)
    }
}

/// Thread-safe handle allowing the coordinator to synchronously hot-swap the classic BPF
/// receive filter on an active [`RawRxSocket`] during Make-Before-Break SA epoch rekeying.
#[derive(Clone)]
pub struct RawRxFilterHandle {
    kind: TransportKind,
    sock: Arc<Socket>,
    peer_ip: IpAddr,
    uni_listen_port: u16,
}

impl RawRxFilterHandle {
    /// Atomically replaces the kernel cBPF filter (`SO_ATTACH_FILTER`) to accept the provided
    /// 1 or 2 epoch [`DirectionalKeys`] sets with zero dropped packets during transition.
    pub fn set_epochs(&self, keys: &[DirectionalKeys]) -> io::Result<()> {
        let filter = match self.peer_ip {
            IpAddr::V4(v4) => build_rx_bpf_filter_epochs(self.kind, v4, self.uni_listen_port, keys),
            IpAddr::V6(_) => build_rx_bpf_filter_v6_epochs(self.kind, keys),
        };
        self.sock.attach_filter(&filter)
    }
}

pub struct RawRxSocket {
    kind: TransportKind,
    inner: AsyncFd<Arc<Socket>>,
    peer_ip: IpAddr,
    uni_listen_port: u16,
    bufs: Vec<u8>,
}

impl RawRxSocket {
    pub fn open(kind: TransportKind, cfg: &RawSocketConfig) -> io::Result<Self> {
        if matches!(kind, TransportKind::Udp) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "udp transport uses UdpObfsTransport, not raw sockets",
            ));
        }
        if cfg.peer_ip.is_ipv6() && matches!(kind, TransportKind::Faketcp) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "uni_faketcp raw carrier supports IPv4 only; use esp or l2tpv3 for outer IPv6",
            ));
        }
        let domain = match cfg.peer_ip {
            IpAddr::V4(_) => Domain::IPV4,
            IpAddr::V6(_) => Domain::IPV6,
        };
        let proto = match kind {
            TransportKind::Esp => Protocol::from(IPPROTO_ESP),
            TransportKind::L2tpv3 => Protocol::from(IPPROTO_L2TP),
            TransportKind::Faketcp => Protocol::TCP,
            TransportKind::Udp => unreachable!(),
        };
        let sock = Socket::new(domain, Type::RAW, Some(proto))?;
        sock.set_cloexec(true)?;
        sock.set_nonblocking(true)?;
        raise_raw_rcvbuf(&sock);
        let filter = match cfg.peer_ip {
            IpAddr::V4(v4) => build_rx_bpf_filter(kind, v4, cfg.uni_tcp_listen_port, &cfg.rx_keys),
            IpAddr::V6(_) => build_rx_bpf_filter_v6(kind, &cfg.rx_keys),
        };
        sock.attach_filter(&filter)?;
        let sock = Arc::new(sock);
        // SAFETY: `sock` owns its file descriptor for the lifetime of `AsyncFd` and any filter handles.
        let inner = unsafe { AsyncFd::register(sock) }?;
        Ok(Self {
            kind,
            inner,
            peer_ip: cfg.peer_ip,
            uni_listen_port: cfg.uni_tcp_listen_port,
            bufs: vec![0u8; RX_BATCH * RX_SLOT_LEN],
        })
    }

    pub fn filter_handle(&self) -> RawRxFilterHandle {
        RawRxFilterHandle {
            kind: self.kind,
            sock: self.inner.get_ref().clone(),
            peer_ip: self.peer_ip,
            uni_listen_port: self.uni_listen_port,
        }
    }

    /// Receives up to `RX_BATCH` raw packets via `recvmmsg`, strips IPv4 (and TCP for `uni_faketcp`)
    /// or verifies `sockaddr_in6` peer address for `AF_INET6 SOCK_RAW`, and pushes transport payloads into `out`.
    pub async fn recv_batch(&mut self, out: &mut Vec<Vec<u8>>) -> io::Result<usize> {
        out.clear();
        loop {
            let mut guard = self.inner.readable().await?;
            let fd = self.inner.as_raw_fd();
            let res = guard.try_io(|_| {
                let mut iov: [libc::iovec; RX_BATCH] = unsafe { std::mem::zeroed() };
                let mut msgs: [libc::mmsghdr; RX_BATCH] = unsafe { std::mem::zeroed() };
                let mut addrs6: [libc::sockaddr_in6; RX_BATCH] = unsafe { std::mem::zeroed() };
                let is_v6 = self.peer_ip.is_ipv6();
                for (idx, ((slot, iov), msg)) in self
                    .bufs
                    .as_chunks_mut::<RX_SLOT_LEN>()
                    .0
                    .iter_mut()
                    .zip(iov.iter_mut())
                    .zip(msgs.iter_mut())
                    .enumerate()
                {
                    iov.iov_base = slot.as_mut_ptr().cast();
                    iov.iov_len = RX_SLOT_LEN;
                    msg.msg_hdr.msg_iov = iov;
                    msg.msg_hdr.msg_iovlen = 1;
                    if is_v6 {
                        msg.msg_hdr.msg_name = (&mut addrs6[idx] as *mut libc::sockaddr_in6).cast();
                        msg.msg_hdr.msg_namelen =
                            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
                    }
                }
                let n = unsafe {
                    libc::recvmmsg(
                        fd,
                        msgs.as_mut_ptr(),
                        RX_BATCH as _,
                        libc::MSG_DONTWAIT as _,
                        std::ptr::null_mut(),
                    )
                };
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                let count = n as usize;
                for (i, msg) in msgs[..count].iter().enumerate() {
                    let len = (msg.msg_len as usize).min(RX_SLOT_LEN);
                    let raw = &self.bufs[i * RX_SLOT_LEN..i * RX_SLOT_LEN + len];
                    let extracted = match self.peer_ip {
                        IpAddr::V4(peer_v4) => match self.kind {
                            TransportKind::Esp | TransportKind::L2tpv3 => {
                                strip_ipv4_header(raw, peer_v4)
                            }
                            TransportKind::Faketcp => {
                                parse_uni_faketcp_ipv4_packet(raw, peer_v4, self.uni_listen_port)
                            }
                            TransportKind::Udp => None,
                        },
                        IpAddr::V6(peer_v6) => {
                            let sa = &addrs6[i];
                            let src = Ipv6Addr::from(sa.sin6_addr.s6_addr);
                            if sa.sin6_family == libc::AF_INET6 as libc::sa_family_t
                                && src == peer_v6
                                && !raw.is_empty()
                            {
                                Some(raw)
                            } else {
                                None
                            }
                        }
                    };
                    if let Some(payload) = extracted {
                        out.push(payload.to_vec());
                    }
                }
                Ok(out.len())
            });
            match res {
                Ok(r) => return r,
                Err(_would_block) => continue,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::Direction;
    use crate::transport::crypto::PskMaterial;
    use std::time::Duration;

    #[test]
    fn uni_faketcp_packet_roundtrip_and_checksums() {
        let src = Ipv4Addr::new(198, 51, 100, 1);
        let dst = Ipv4Addr::new(198, 51, 100, 2);
        let payload = b"uni-tcp-payload-1234";
        let pkt = build_uni_faketcp_ipv4_packet(src, dst, 41234, 14104, 1000, 1, 0x18, payload)
            .expect("build packet");
        assert_eq!(pkt.len(), IPV4_HDR_LEN + TCP_HDR_LEN + payload.len());
        assert_eq!(pkt[0], 0x45); // IPv4, IHL=5
        assert_eq!(pkt[6] & 0x40, 0x40); // DF set
        assert_eq!(pkt[9], 6); // TCP
        assert_eq!(internet_checksum(&pkt[..IPV4_HDR_LEN]), 0);
        assert_eq!(tcp_checksum_v4(src, dst, &pkt[IPV4_HDR_LEN..]), 0);
        let extracted = parse_uni_faketcp_ipv4_packet(&pkt, src, 14104).expect("parse uni-faketcp");
        assert_eq!(extracted, payload);
        assert!(parse_uni_faketcp_ipv4_packet(&pkt, dst, 14104).is_none());
        assert!(parse_uni_faketcp_ipv4_packet(&pkt, src, 9999).is_none());

        // Odd-length payload checksum + trailing-padding clamp check.
        let odd_payload = b"odd-len-payload-7";
        let mut odd_pkt =
            build_uni_faketcp_ipv4_packet(src, dst, 41234, 14104, 1001, 2, 0x18, odd_payload)
                .expect("build odd packet");
        assert_eq!(tcp_checksum_v4(src, dst, &odd_pkt[IPV4_HDR_LEN..]), 0);
        odd_pkt.extend_from_slice(&[0u8; 6]);
        let extracted_odd =
            parse_uni_faketcp_ipv4_packet(&odd_pkt, src, 14104).expect("parse padded odd packet");
        assert_eq!(extracted_odd, odd_payload);
    }

    #[test]
    fn oversized_packet_exceeding_1500_is_rejected_without_panic() {
        let src = Ipv4Addr::new(198, 51, 100, 1);
        let dst = Ipv4Addr::new(198, 51, 100, 2);
        let huge = vec![0xaa; OUTER_MTU_MAX];
        assert!(build_uni_faketcp_ipv4_packet(src, dst, 41234, 14104, 1, 1, 0x18, &huge).is_none());
    }

    #[test]
    fn bpf_filter_esp_l2tpv3_utcp_has_valid_bounds_and_return_ops() {
        let psk = PskMaterial::from_bytes([0x21; 32]);
        let keys = psk.for_direction(Direction::ClientToServer);
        let peer = Ipv4Addr::new(203, 0, 113, 9);
        for kind in [
            TransportKind::Esp,
            TransportKind::L2tpv3,
            TransportKind::Faketcp,
        ] {
            let filter = build_rx_bpf_filter(kind, peer, 14104, keys);
            assert!(filter.len() >= 6, "filter too short for {kind:?}");
        }
    }

    #[tokio::test]
    async fn raw_socket_loopback_roundtrip_esp_l2tpv3_and_uni_tcp() {
        let psk = PskMaterial::from_bytes([0x77; 32]);
        let dir = psk.for_direction(Direction::ClientToServer).clone();
        let cfg = RawSocketConfig {
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            bind_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            raw_fwmark: None,
            uni_tcp_dst_port: 45123,
            uni_tcp_listen_port: 45123,
            rx_keys: dir.clone(),
        };

        for kind in [
            TransportKind::Esp,
            TransportKind::L2tpv3,
            TransportKind::Faketcp,
        ] {
            let rx = match RawRxSocket::open(kind, &cfg) {
                Ok(s) => s,
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return,
                Err(e) => panic!("open rx {kind:?}: {e}"),
            };
            let tx = RawTxSocket::open(kind, &cfg).expect("open tx");
            let flags = unsafe { libc::fcntl(tx.sock.as_raw_fd(), libc::F_GETFL) };
            assert!(
                flags >= 0 && (flags & libc::O_NONBLOCK) != 0,
                "RawTxSocket for {kind:?} must be O_NONBLOCK"
            );

            // Oversized payload must drop cleanly and increment counter.
            let huge = vec![0x11; OUTER_MTU_MAX];
            assert_eq!(tx.send_packet(&huge).expect("oversized send"), 0);
            assert_eq!(tx.oversized_drops(), 1);

            let mut wire = Vec::new();
            match kind {
                TransportKind::Esp => {
                    wire.extend_from_slice(&dir.esp_spi.to_be_bytes());
                    wire.extend_from_slice(&1u32.to_be_bytes());
                }
                TransportKind::L2tpv3 => {
                    wire.extend_from_slice(&dir.l2tp_sid.to_be_bytes());
                    wire.extend_from_slice(&dir.l2tp_cookie.to_be_bytes());
                    wire.extend_from_slice(&1u32.to_be_bytes());
                }
                TransportKind::Faketcp | TransportKind::Udp => {
                    wire.extend_from_slice(&dir.utcp_tag.to_be_bytes());
                    wire.extend_from_slice(&1u32.to_be_bytes());
                }
            }
            wire.extend_from_slice(b"loopback-ok");

            let mut rx = rx;
            tx.send_packet(&wire).expect("send packet");
            let mut batch = Vec::new();
            let got = tokio::time::timeout(Duration::from_secs(1), rx.recv_batch(&mut batch))
                .await
                .expect("recv timeout")
                .expect("recv ok");
            assert!(got >= 1);
            assert!(batch.iter().any(|p| p == &wire));

            // Verify the drop-all BPF filter on `tx` prevented the kernel from queueing
            // the loopback packet into `tx`'s unread receive buffer.
            let mut tx_probe_buf = [0u8; 64];
            let tx_rx = unsafe {
                libc::recv(
                    tx.sock.as_raw_fd(),
                    tx_probe_buf.as_mut_ptr().cast(),
                    tx_probe_buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            assert_eq!(
                tx_rx, -1,
                "TX-only {kind:?} socket unexpectedly received inbound packet"
            );
            assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
        }
    }

    #[test]
    fn drop_all_bpf_filter_rejects_all_packets() {
        let filter = build_drop_all_bpf_filter();
        assert_eq!(filter.len(), 1);
        assert_eq!(
            std::mem::size_of::<SockFilter>(),
            std::mem::size_of::<libc::sock_filter>()
        );
        // SAFETY: `socket2::SockFilter` is a `#[repr(transparent)]` wrapper around `libc::sock_filter`.
        let raw: libc::sock_filter = unsafe { std::mem::transmute_copy(&filter[0]) };
        assert_eq!(raw.code, (libc::BPF_RET | libc::BPF_K) as u16);
        assert_eq!(raw.jt, 0);
        assert_eq!(raw.jf, 0);
        assert_eq!(raw.k, 0);
    }

    #[tokio::test]
    async fn raw_socket_ipv6_loopback_roundtrip_esp_and_l2tpv3() {
        let psk = PskMaterial::from_bytes([0x88; 32]);
        let dir = psk.for_direction(Direction::ClientToServer).clone();
        let cfg = RawSocketConfig {
            peer_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
            bind_ip: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            raw_fwmark: None,
            uni_tcp_dst_port: 0,
            uni_tcp_listen_port: 0,
            rx_keys: dir.clone(),
        };

        // uni_faketcp MUST fail closed over IPv6 outer carrier.
        assert!(RawTxSocket::open(TransportKind::Faketcp, &cfg).is_err());
        assert!(RawRxSocket::open(TransportKind::Faketcp, &cfg).is_err());

        for kind in [TransportKind::Esp, TransportKind::L2tpv3] {
            let rx = match RawRxSocket::open(kind, &cfg) {
                Ok(s) => s,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::PermissionDenied
                            | io::ErrorKind::AddrNotAvailable
                            | io::ErrorKind::Unsupported
                    ) =>
                {
                    return;
                }
                Err(e) => panic!("open v6 rx {kind:?}: {e}"),
            };
            let tx = match RawTxSocket::open(kind, &cfg) {
                Ok(s) => s,
                Err(e) if e.kind() == io::ErrorKind::AddrNotAvailable => return,
                Err(e) => panic!("open v6 tx {kind:?}: {e}"),
            };

            // Oversized outer IPv6 packet (40 + 1461 = 1501 > 1500) must drop cleanly.
            let over_v6 = vec![0x22; OUTER_MTU_MAX - IPV6_HDR_LEN + 1];
            assert_eq!(tx.send_packet(&over_v6).expect("oversized v6 send"), 0);
            assert_eq!(tx.oversized_drops(), 1);

            let mut wire = Vec::new();
            match kind {
                TransportKind::Esp => {
                    wire.extend_from_slice(&dir.esp_spi.to_be_bytes());
                    wire.extend_from_slice(&1u32.to_be_bytes());
                }
                TransportKind::L2tpv3 => {
                    wire.extend_from_slice(&dir.l2tp_sid.to_be_bytes());
                    wire.extend_from_slice(&dir.l2tp_cookie.to_be_bytes());
                    wire.extend_from_slice(&1u32.to_be_bytes());
                }
                TransportKind::Faketcp | TransportKind::Udp => unreachable!(),
            }
            wire.extend_from_slice(b"loopback-v6-ok");

            let mut rx = rx;
            tx.send_packet(&wire).expect("send v6 packet");
            let mut batch = Vec::new();
            let got = tokio::time::timeout(Duration::from_secs(1), rx.recv_batch(&mut batch))
                .await
                .expect("recv v6 timeout")
                .expect("recv v6 ok");
            assert!(got >= 1);
            assert!(batch.iter().any(|p| p == &wire));
        }
    }

    /// Minimal classic BPF virtual machine verifying exact jump offsets and match semantics
    /// of our generated single-ID and dual-ID cBPF programs.
    fn eval_cbpf(filter: &[SockFilter], pkt: &[u8]) -> u32 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        let mut pc: usize = 0;
        while pc < filter.len() {
            // SAFETY: `SockFilter` is `#[repr(transparent)]` over `libc::sock_filter`.
            let ins: libc::sock_filter = unsafe { std::mem::transmute_copy(&filter[pc]) };
            pc += 1;
            let code = u32::from(ins.code);
            if code == (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) {
                let off = ins.k as usize;
                if off + 4 > pkt.len() {
                    return 0;
                }
                a = u32::from_be_bytes(pkt[off..off + 4].try_into().unwrap());
            } else if code == (libc::BPF_LD | libc::BPF_W | libc::BPF_IND) {
                let off = (x as usize) + (ins.k as usize);
                if off + 4 > pkt.len() {
                    return 0;
                }
                a = u32::from_be_bytes(pkt[off..off + 4].try_into().unwrap());
            } else if code == (libc::BPF_LD | libc::BPF_H | libc::BPF_IND) {
                let off = (x as usize) + (ins.k as usize);
                if off + 2 > pkt.len() {
                    return 0;
                }
                a = u32::from(u16::from_be_bytes(pkt[off..off + 2].try_into().unwrap()));
            } else if code == (libc::BPF_LDX | libc::BPF_B | libc::BPF_MSH) {
                let off = ins.k as usize;
                if off >= pkt.len() {
                    return 0;
                }
                x = u32::from(pkt[off] & 0x0f) * 4;
            } else if code == (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) {
                pc += if a == ins.k {
                    usize::from(ins.jt)
                } else {
                    usize::from(ins.jf)
                };
            } else if code == (libc::BPF_RET | libc::BPF_K) {
                return ins.k;
            } else {
                panic!("unexpected cBPF opcode 0x{code:x}");
            }
        }
        panic!("cBPF program fell off end without RET");
    }

    #[test]
    fn dual_id_cbpf_vm_accepts_overlap_and_tightens_after_drain() {
        let psk = PskMaterial::from_bytes([0x33; 32]);
        let k0 = psk.derive_epoch_keys(Direction::ClientToServer, 0);
        let k1 = psk.derive_epoch_keys(Direction::ClientToServer, 1);
        let k2 = psk.derive_epoch_keys(Direction::ClientToServer, 2);
        let peer = Ipv4Addr::new(198, 51, 100, 9);
        let wrong_peer = Ipv4Addr::new(198, 51, 100, 10);

        let wrap_v4 = |src: Ipv4Addr, payload: &[u8]| {
            let mut pkt = vec![0u8; 20 + payload.len()];
            pkt[0] = 0x45;
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[20..].copy_from_slice(payload);
            pkt
        };
        let esp_hdr = |k: &DirectionalKeys| {
            let mut b = Vec::new();
            b.extend_from_slice(&k.esp_spi.to_be_bytes());
            b.extend_from_slice(&1u32.to_be_bytes());
            b
        };
        let l2tp_hdr = |k: &DirectionalKeys| {
            let mut b = Vec::new();
            b.extend_from_slice(&k.l2tp_sid.to_be_bytes());
            b.extend_from_slice(&k.l2tp_cookie.to_be_bytes());
            b.extend_from_slice(&1u32.to_be_bytes());
            b
        };

        // IPv4 ESP dual-ID [k0, k1] -> accepts k0 & k1, drops k2 and wrong peer IP.
        let esp_dual_v4 =
            build_rx_bpf_filter_epochs(TransportKind::Esp, peer, 0, &[k0.clone(), k1.clone()]);
        assert_eq!(
            eval_cbpf(&esp_dual_v4, &wrap_v4(peer, &esp_hdr(&k0))),
            u32::MAX
        );
        assert_eq!(
            eval_cbpf(&esp_dual_v4, &wrap_v4(peer, &esp_hdr(&k1))),
            u32::MAX
        );
        assert_eq!(eval_cbpf(&esp_dual_v4, &wrap_v4(peer, &esp_hdr(&k2))), 0);
        assert_eq!(
            eval_cbpf(&esp_dual_v4, &wrap_v4(wrong_peer, &esp_hdr(&k0))),
            0
        );

        // Tightened IPv4 ESP [k1] -> accepts k1 only, rejects k0.
        let esp_tight_v4 =
            build_rx_bpf_filter_epochs(TransportKind::Esp, peer, 0, std::slice::from_ref(&k1));
        assert_eq!(eval_cbpf(&esp_tight_v4, &wrap_v4(peer, &esp_hdr(&k0))), 0);
        assert_eq!(
            eval_cbpf(&esp_tight_v4, &wrap_v4(peer, &esp_hdr(&k1))),
            u32::MAX
        );

        // IPv4 L2TPv3 dual-ID [k0, k1] -> accepts k0 & k1, drops k2 and corrupted cookie.
        let l2tp_dual_v4 =
            build_rx_bpf_filter_epochs(TransportKind::L2tpv3, peer, 0, &[k0.clone(), k1.clone()]);
        assert_eq!(
            eval_cbpf(&l2tp_dual_v4, &wrap_v4(peer, &l2tp_hdr(&k0))),
            u32::MAX
        );
        assert_eq!(
            eval_cbpf(&l2tp_dual_v4, &wrap_v4(peer, &l2tp_hdr(&k1))),
            u32::MAX
        );
        assert_eq!(eval_cbpf(&l2tp_dual_v4, &wrap_v4(peer, &l2tp_hdr(&k2))), 0);
        let mut bad_cookie = l2tp_hdr(&k0);
        bad_cookie[11] ^= 0x01;
        assert_eq!(eval_cbpf(&l2tp_dual_v4, &wrap_v4(peer, &bad_cookie)), 0);

        // IPv6 ESP & L2TPv3 dual-ID [k0, k1] and tightened [k1].
        let esp_dual_v6 =
            build_rx_bpf_filter_v6_epochs(TransportKind::Esp, &[k0.clone(), k1.clone()]);
        assert_eq!(eval_cbpf(&esp_dual_v6, &esp_hdr(&k0)), u32::MAX);
        assert_eq!(eval_cbpf(&esp_dual_v6, &esp_hdr(&k1)), u32::MAX);
        assert_eq!(eval_cbpf(&esp_dual_v6, &esp_hdr(&k2)), 0);

        let l2tp_dual_v6 =
            build_rx_bpf_filter_v6_epochs(TransportKind::L2tpv3, &[k0.clone(), k1.clone()]);
        assert_eq!(eval_cbpf(&l2tp_dual_v6, &l2tp_hdr(&k0)), u32::MAX);
        assert_eq!(eval_cbpf(&l2tp_dual_v6, &l2tp_hdr(&k1)), u32::MAX);
        assert_eq!(eval_cbpf(&l2tp_dual_v6, &l2tp_hdr(&k2)), 0);

        let l2tp_tight_v6 =
            build_rx_bpf_filter_v6_epochs(TransportKind::L2tpv3, std::slice::from_ref(&k1));
        assert_eq!(eval_cbpf(&l2tp_tight_v6, &l2tp_hdr(&k0)), 0);
        assert_eq!(eval_cbpf(&l2tp_tight_v6, &l2tp_hdr(&k1)), u32::MAX);
    }
}
