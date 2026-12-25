use base64::{
    alphabet,
    engine::{
        DecodePaddingMode, Engine as _, GeneralPurposeConfig, general_purpose::GeneralPurpose,
    },
};
use log::{debug, info};
use neli::{
    consts::{
        nl::NlmF,
        rtnl::{Ifa, IfaF, RtAddrFamily, RtScope, Rtm},
        socket::NlFamily,
    },
    nl::{NlPayload, NlmsghdrBuilder},
    rtnl::{IfaddrmsgBuilder, RtattrBuilder},
    socket::synchronous::NlSocketHandle,
    types::RtBuffer,
    utils::Groups,
};
use nix::sys::socket::{
    CmsgIterator, ControlMessage, ControlMessageOwned, MsgFlags, SockaddrLike, SockaddrStorage,
    cmsg_space, sendmsg,
};
use std::io::{self, IoSlice};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::unix::io::AsRawFd;
use tokio::io::Interest;
use tokio::net::UdpSocket;

// Lenient Base64 engines (from sagan/phantun): accept standard or URL-safe alphabet,
// with or without trailing padding.
const LENIENT_STANDARD: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);
const LENIENT_URL_SAFE: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Decode base64 data in standard or URL-safe alphabet, with or without padding.
pub fn decode_base64_lenient(data: &str) -> Result<Vec<u8>, base64::DecodeError> {
    LENIENT_STANDARD
        .decode(data.trim())
        .or_else(|_| LENIENT_URL_SAFE.decode(data.trim()))
}

/// A UDP socket bound to `local_addr` with `SO_REUSEPORT` (optional) and `IP_PKTINFO` enabled.
pub fn new_udp_reuseport(local_addr: SocketAddr) -> io::Result<UdpSocket> {
    new_udp_listener(local_addr, true, None)
}

/// A UDP listening socket with `IP_PKTINFO`/`IPV6_RECVPKTINFO` enabled and optional `SO_MARK`.
pub fn new_udp_listener(
    local_addr: SocketAddr,
    reuseport: bool,
    fwmark: Option<u32>,
) -> io::Result<UdpSocket> {
    let udp_sock = new_udp(local_addr, reuseport, fwmark)?;

    if local_addr.is_ipv4() {
        nix::sys::socket::setsockopt(&udp_sock, nix::sys::socket::sockopt::Ipv4PacketInfo, &true)?;
    } else {
        // Keep IPv6 listener strictly v6-only so dual-stack IPv4-mapped packets do not trigger
        // missing IPV6_PKTINFO control messages.
        udp_sock.set_only_v6(true)?;
        nix::sys::socket::setsockopt(
            &udp_sock,
            nix::sys::socket::sockopt::Ipv6RecvPacketInfo,
            &true,
        )?;
    }

    udp_sock.bind(&socket2::SockAddr::from(local_addr))?;
    let udp_sock: std::net::UdpSocket = udp_sock.into();
    udp_sock.try_into()
}

/// The UDP socket of a connection, bound to `local_addr` and connected to `remote_addr`.
pub async fn connect_udp(
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    reuseport: bool,
) -> io::Result<UdpSocket> {
    connect_udp_marked(local_addr, remote_addr, reuseport, None).await
}

/// Like [`connect_udp`], optionally setting Linux `SO_MARK` (`--fwmark`).
pub async fn connect_udp_marked(
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    reuseport: bool,
    fwmark: Option<u32>,
) -> io::Result<UdpSocket> {
    connect_udp_now(local_addr, remote_addr, reuseport, fwmark)
}

/// Connecting a UDP socket never waits. Has to be called from a Tokio runtime.
fn connect_udp_now(
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    reuseport: bool,
    fwmark: Option<u32>,
) -> io::Result<UdpSocket> {
    let udp_sock = new_udp(local_addr, reuseport, fwmark)?;
    // Until it is connected, the socket gets datagrams from anyone, which would then be taken for
    // those of `remote_addr`. The filter stays, as the kernel may have chosen this socket for one
    // before it was connected, and only add it afterwards.
    if !remote_addr.ip().to_canonical().is_unspecified() {
        udp_sock.attach_filter(&source_filter(remote_addr))?;
    }
    udp_sock.bind(&local_addr.into())?;
    udp_sock.connect(&remote_addr.into())?;
    UdpSocket::from_std(udp_sock.into())
}

/// A filter for a UDP socket that only lets datagrams from `source` through. It sees them from
/// their UDP header on. Connecting to an unspecified address means the local host, so this does
/// not suit those.
fn source_filter(source: SocketAddr) -> Vec<socket2::SockFilter> {
    const IPV4_SOURCE: u32 = 12;
    const IPV6_SOURCE: u32 = 8;
    let network_header = libc::SKF_NET_OFF as u32;
    let op = |code: u32, jf: u8, k: u32| socket2::SockFilter::new(code as u16, 0, jf, k);

    // What to load, and what it has to be
    let mut checks = vec![(
        libc::BPF_LD | libc::BPF_H | libc::BPF_ABS,
        0,
        u32::from(source.port()),
    )];
    let load_word = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
    // Packets of IPv4-mapped addresses have an IPv4 header
    match source.ip().to_canonical() {
        IpAddr::V4(ip) => checks.push((
            load_word,
            network_header.wrapping_add(IPV4_SOURCE),
            ip.to_bits(),
        )),
        IpAddr::V6(ip) => {
            for i in 0..4 {
                checks.push((
                    load_word,
                    network_header.wrapping_add(IPV6_SOURCE + 4 * i),
                    (ip.to_bits() >> (96 - 32 * i)) as u32,
                ));
            }
        }
    }

    let mut filter = Vec::new();
    for (i, &(load, offset, value)) in checks.iter().enumerate() {
        filter.push(op(load, 0, offset));
        // If it differs, skip the other checks, of two operations each, and the first return
        let to_drop = 2 * (checks.len() - 1 - i) + 1;
        filter.push(op(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            to_drop as u8,
            value,
        ));
    }
    filter.push(op(libc::BPF_RET | libc::BPF_K, 0, u32::MAX));
    filter.push(op(libc::BPF_RET | libc::BPF_K, 0, 0));
    filter
}

/// Plain (non-`SO_REUSEPORT`) ephemeral UDP socket connected to `remote_addr`.
/// Avoids 4-tuple port collisions when many clients connect through one server
/// (from mYmNeo/phantun commit 2000986).
pub async fn connect_udp_ephemeral(
    remote_addr: SocketAddr,
    fwmark: Option<u32>,
) -> io::Result<(UdpSocket, SocketAddr)> {
    let local_addr: SocketAddr = if remote_addr.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let sock = connect_udp_marked(local_addr, remote_addr, false, fwmark).await?;
    let udp_local = sock.local_addr()?;
    Ok((sock, udp_local))
}

/// Like [`connect_udp_ephemeral`], but not async. Has to be called from a Tokio runtime.
pub fn connect_udp_ephemeral_now(
    remote_addr: SocketAddr,
    fwmark: Option<u32>,
) -> io::Result<UdpSocket> {
    let local_addr: SocketAddr = if remote_addr.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    connect_udp_now(local_addr, remote_addr, false, fwmark)
}

fn new_udp(
    local_addr: SocketAddr,
    reuseport: bool,
    fwmark: Option<u32>,
) -> io::Result<socket2::Socket> {
    let udp_sock = socket2::Socket::new(
        if local_addr.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        },
        socket2::Type::DGRAM,
        None,
    )?;
    if reuseport {
        udp_sock.set_reuse_port(true)?;
    }
    if let Some(mark) = fwmark {
        udp_sock.set_mark(mark)?;
    }
    raise_recv_buffer(&udp_sock);
    udp_sock.set_cloexec(true)?;
    udp_sock.set_nonblocking(true)?;
    Ok(udp_sock)
}

/// The lowest memory limit of the cgroups (v2) that this process is in, if there is one, such as
/// `MemoryMax=` of its systemd service.
pub fn cgroup_memory_limit() -> Option<u64> {
    let groups = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let path = groups.lines().find_map(|line| line.strip_prefix("0::"))?;
    let root = std::path::Path::new("/sys/fs/cgroup");
    root.join(path.trim_start_matches('/'))
        .ancestors()
        .take_while(|dir| dir.starts_with(root))
        .filter_map(|dir| std::fs::read_to_string(dir.join("memory.max")).ok())
        .filter_map(|limit| limit.trim().parse().ok())
        .min()
}

/// Raises the limit of open file descriptors to the hard limit.
pub fn raise_fd_limit() {
    use nix::sys::resource::{Resource, getrlimit, setrlimit};

    match getrlimit(Resource::RLIMIT_NOFILE) {
        Ok((soft, hard)) if soft < hard => match setrlimit(Resource::RLIMIT_NOFILE, hard, hard) {
            Ok(()) => debug!("Raised the limit of open files from {soft} to {hard}"),
            Err(e) => debug!("Unable to raise the limit of open files from {soft}: {e}"),
        },
        Ok(_) => {}
        Err(e) => debug!("Unable to get the limit of open files: {e}"),
    }
}

/// 4 MiB receive buffer to absorb inner UDP tunnel burst traffic without dropping datagrams.
const UDP_RECV_BUFFER: usize = 4 * 1024 * 1024;

fn raise_recv_buffer(sock: &socket2::Socket) {
    use nix::sys::socket::{setsockopt, sockopt};
    use std::sync::Once;
    static LIMITED: Once = Once::new();

    let raised = || {
        sock.recv_buffer_size()
            .is_ok_and(|size| size >= 2 * UDP_RECV_BUFFER)
    };
    if raised() {
        return;
    }
    if setsockopt(sock, sockopt::RcvBufForce, &UDP_RECV_BUFFER).is_err() {
        let _ = setsockopt(sock, sockopt::RcvBuf, &UDP_RECV_BUFFER);
    }
    if !raised() {
        LIMITED.call_once(|| {
            info!(
                "The receive buffer of the UDP sockets is limited to {} KiB, which may lose \
                 datagrams under load: give WyTunnel CAP_NET_ADMIN, or set net.core.rmem_max to \
                 {} or more",
                sock.recv_buffer_size().unwrap_or(0) / 2 / 1024,
                UDP_RECV_BUFFER
            )
        });
    }
}

/// Receives a UDP datagram along with its source address and local destination IP (`IP_PKTINFO`).
pub async fn udp_recv_pktinfo(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, IpAddr)> {
    sock.async_io(Interest::READABLE, || {
        const CONTROL_MESSAGE_BUFFER_SIZE: usize = max_usize(
            cmsg_space::<nix::libc::in_pktinfo>(),
            cmsg_space::<nix::libc::in6_pktinfo>(),
        );
        let mut control_message_buffer = [0u8; CONTROL_MESSAGE_BUFFER_SIZE];
        let iov = &mut [std::io::IoSliceMut::new(buf)];
        let res = nix::sys::socket::recvmsg::<SockaddrStorage>(
            sock.as_raw_fd(),
            iov,
            Some(&mut control_message_buffer),
            MsgFlags::empty(),
        )?;

        let src_addr = res.address.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "missing source address in UDP recvmsg",
            )
        })?;
        let src_addr: SocketAddr = {
            if let Some(inaddr) = src_addr.as_sockaddr_in() {
                SocketAddrV4::new(inaddr.ip(), inaddr.port()).into()
            } else if let Some(in6addr) = src_addr.as_sockaddr_in6() {
                SocketAddrV6::new(
                    in6addr.ip(),
                    in6addr.port(),
                    in6addr.flowinfo(),
                    in6addr.scope_id(),
                )
                .into()
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected source address family {:?}", src_addr.family()),
                ));
            }
        };

        let dst_addr = dst_addr_from_cmsgs(res.cmsgs()?).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "missing IP_PKTINFO/IPV6_PKTINFO control message",
            )
        })?;

        Ok((res.bytes, src_addr, dst_addr))
    })
    .await
}

/// Sends a UDP datagram to `peer`, pinning the outgoing source IP via `IP_PKTINFO`/`IPV6_PKTINFO`
/// when `local_src` is a concrete matching-family address (needed on multi-homed listeners bound
/// to `0.0.0.0` or `[::]`).
pub async fn udp_send_pktinfo(
    sock: &UdpSocket,
    buf: &[u8],
    peer: SocketAddr,
    local_src: Option<IpAddr>,
) -> io::Result<usize> {
    let Some(src_ip) = local_src.filter(|ip| !ip.is_unspecified()) else {
        return sock.send_to(buf, peer).await;
    };

    match (peer, src_ip) {
        (SocketAddr::V4(v4_peer), IpAddr::V4(src_v4)) => {
            let in_addr = nix::libc::in_addr {
                s_addr: u32::from_ne_bytes(src_v4.octets()),
            };
            let pktinfo = nix::libc::in_pktinfo {
                ipi_ifindex: 0,
                ipi_spec_dst: in_addr,
                ipi_addr: in_addr,
            };
            let dest = SockaddrStorage::from(v4_peer);
            sock.async_io(Interest::WRITABLE, || {
                sendmsg(
                    sock.as_raw_fd(),
                    &[IoSlice::new(buf)],
                    &[ControlMessage::Ipv4PacketInfo(&pktinfo)],
                    MsgFlags::empty(),
                    Some(&dest),
                )
                .map_err(io::Error::from)
            })
            .await
        }
        (SocketAddr::V6(v6_peer), IpAddr::V6(src_v6)) => {
            let pktinfo = nix::libc::in6_pktinfo {
                ipi6_addr: nix::libc::in6_addr {
                    s6_addr: src_v6.octets(),
                },
                ipi6_ifindex: 0,
            };
            let dest = SockaddrStorage::from(v6_peer);
            sock.async_io(Interest::WRITABLE, || {
                sendmsg(
                    sock.as_raw_fd(),
                    &[IoSlice::new(buf)],
                    &[ControlMessage::Ipv6PacketInfo(&pktinfo)],
                    MsgFlags::empty(),
                    Some(&dest),
                )
                .map_err(io::Error::from)
            })
            .await
        }
        _ => sock.send_to(buf, peer).await,
    }
}

fn dst_addr_from_cmsgs(cmsgs: CmsgIterator) -> Option<IpAddr> {
    for cmsg in cmsgs {
        if let ControlMessageOwned::Ipv4PacketInfo(pktinfo) = cmsg {
            return Some(Ipv4Addr::from(pktinfo.ipi_addr.s_addr.to_ne_bytes()).into());
        }
        if let ControlMessageOwned::Ipv6PacketInfo(pktinfo) = cmsg {
            return Some(Ipv6Addr::from(pktinfo.ipi6_addr.s6_addr).into());
        }
    }

    None
}

/// Verifies via `SIOCGIFADDR` and `SIOCGIFDSTADDR` that IPv4 point-to-point addresses
/// `expected_local` and `expected_peer` are actually present on `device_name`.
pub fn verify_ipv4_ptp_address(
    device_name: &str,
    expected_local: Ipv4Addr,
    expected_peer: Ipv4Addr,
) -> io::Result<()> {
    #[repr(C)]
    struct IfreqSockaddr {
        ifr_name: [u8; libc::IFNAMSIZ],
        ifr_addr: libc::sockaddr_in,
    }

    let name_bytes = device_name.as_bytes();
    if name_bytes.is_empty() || name_bytes.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid interface name '{device_name}'"),
        ));
    }

    let ctrl_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if ctrl_fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let query_ip = |req_code: libc::Ioctl| -> io::Result<Ipv4Addr> {
        let mut ifr: IfreqSockaddr = unsafe { std::mem::zeroed() };
        ifr.ifr_name[..name_bytes.len()].copy_from_slice(name_bytes);
        let rc = unsafe { libc::ioctl(ctrl_fd, req_code, &mut ifr) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Ipv4Addr::from(ifr.ifr_addr.sin_addr.s_addr.to_ne_bytes()))
    };

    let local_res = query_ip(libc::SIOCGIFADDR);
    let peer_res = query_ip(libc::SIOCGIFDSTADDR);
    unsafe { libc::close(ctrl_fd) };

    let actual_local = local_res?;
    if actual_local != expected_local {
        return Err(io::Error::other(format!(
            "interface '{device_name}' local IPv4 mismatch: expected {expected_local}, got {actual_local}"
        )));
    }
    let actual_peer = peer_res?;
    if actual_peer != expected_peer {
        return Err(io::Error::other(format!(
            "interface '{device_name}' peer IPv4 mismatch: expected {expected_peer}, got {actual_peer}"
        )));
    }
    Ok(())
}

/// Assigns point-to-point addresses `local` and `peer` to TUN interface `device_name`,
/// verifies the kernel Netlink ACK, and confirms the assigned IPv4 state on the interface.
pub fn assign_address_checked(device_name: &str, local: IpAddr, peer: IpAddr) -> io::Result<()> {
    let index = nix::net::if_::if_nametoindex(device_name).map_err(|e| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("if_nametoindex('{device_name}') failed: {e}"),
        )
    })?;
    let (family, prefix_len, local_bytes, peer_bytes) = match (local, peer) {
        (IpAddr::V4(l), IpAddr::V4(p)) => (
            RtAddrFamily::Inet,
            32,
            l.octets().to_vec(),
            p.octets().to_vec(),
        ),
        (IpAddr::V6(l), IpAddr::V6(p)) => (
            RtAddrFamily::Inet6,
            128,
            l.octets().to_vec(),
            p.octets().to_vec(),
        ),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{local} and {peer} are of different address families"),
            ));
        }
    };

    let rtnl = NlSocketHandle::connect(NlFamily::Route, None, Groups::empty())
        .map_err(|e| io::Error::other(format!("netlink connect failed: {e}")))?;
    let mut rtattrs = RtBuffer::new();
    rtattrs.push(
        RtattrBuilder::default()
            .rta_type(Ifa::Local)
            .rta_payload(local_bytes)
            .build()
            .map_err(|e| io::Error::other(format!("rtattr Local build failed: {e}")))?,
    );
    rtattrs.push(
        RtattrBuilder::default()
            .rta_type(Ifa::Address)
            .rta_payload(peer_bytes)
            .build()
            .map_err(|e| io::Error::other(format!("rtattr Address build failed: {e}")))?,
    );

    let ifaddrmsg = IfaddrmsgBuilder::default()
        .ifa_family(family)
        .ifa_prefixlen(prefix_len)
        .ifa_flags(IfaF::empty())
        .ifa_scope(RtScope::Universe)
        .ifa_index(index)
        .rtattrs(rtattrs)
        .build()
        .map_err(|e| io::Error::other(format!("ifaddrmsg build failed: {e}")))?;
    let nl_header = NlmsghdrBuilder::default()
        .nl_type(Rtm::Newaddr)
        .nl_flags(NlmF::REQUEST | NlmF::ACK)
        .nl_payload(NlPayload::Payload(ifaddrmsg))
        .build()
        .map_err(|e| io::Error::other(format!("nlmsghdr build failed: {e}")))?;
    rtnl.send(&nl_header)
        .map_err(|e| io::Error::other(format!("netlink RTM_NEWADDR send failed: {e}")))?;

    // Read kernel NLMSG_ERROR ACK (16B nlmsghdr + 4B signed errno).
    let tv = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            rtnl.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    let mut ack_buf = [0u8; 256];
    let n = unsafe {
        libc::recv(
            rtnl.as_raw_fd(),
            ack_buf.as_mut_ptr().cast(),
            ack_buf.len(),
            0,
        )
    };
    if n < 20 {
        return Err(io::Error::other(format!(
            "incomplete netlink ACK for RTM_NEWADDR on '{device_name}' (read {n} bytes, err={})",
            io::Error::last_os_error()
        )));
    }
    let nlmsg_type = u16::from_ne_bytes([ack_buf[4], ack_buf[5]]);
    let nl_errno = i32::from_ne_bytes([ack_buf[16], ack_buf[17], ack_buf[18], ack_buf[19]]);
    if nlmsg_type != libc::NLMSG_ERROR as u16 {
        return Err(io::Error::other(format!(
            "unexpected netlink response type {nlmsg_type} for RTM_NEWADDR on '{device_name}'"
        )));
    }
    if nl_errno != 0 && nl_errno != -libc::EEXIST {
        return Err(io::Error::from_raw_os_error(-nl_errno));
    }

    if let (IpAddr::V4(l4), IpAddr::V4(p4)) = (local, peer) {
        verify_ipv4_ptp_address(device_name, l4, p4)?;
    } else if let (IpAddr::V6(l6), IpAddr::V6(_p6)) = (local, peer) {
        verify_ipv6_address_present(device_name, l6)?;
    }
    Ok(())
}

/// Verifies via `/proc/net/if_inet6` that `expected_local` IPv6 address is assigned to `device_name`.
pub fn verify_ipv6_address_present(device_name: &str, expected_local: Ipv6Addr) -> io::Result<()> {
    let want_hex: String = expected_local
        .octets()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let content = std::fs::read_to_string("/proc/net/if_inet6")?;
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 6 && cols[5] == device_name && cols[0].eq_ignore_ascii_case(&want_hex) {
            return Ok(());
        }
    }
    Err(io::Error::other(format!(
        "interface '{device_name}' missing expected IPv6 address {expected_local} in /proc/net/if_inet6"
    )))
}

/// Assigns point-to-point addresses `local` and `peer` to TUN interface `device_name`.
pub fn assign_address(device_name: &str, local: IpAddr, peer: IpAddr) {
    assign_address_checked(device_name, local, peer).unwrap();
}

const fn max_usize(a: usize, b: usize) -> usize {
    if a > b { a } else { b }
}

/// Completes when the process receives `SIGINT` or `SIGTERM`.
pub async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("unable to listen for SIGTERM");
    tokio::select! {
        _ = term.recv() => {},
        _ = tokio::signal::ctrl_c() => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Datagrams sent before the socket is connected only arrive from the right source.
    #[tokio::test]
    async fn source_filter_checks_address_and_port() {
        for (local, peer, others) in [
            ("127.0.0.1:0", "127.0.0.2:0", ["127.0.0.2:0", "127.0.0.3:0"]),
            ("[::1]:0", "[::1]:0", ["[::1]:0", "[::1]:0"]),
        ] {
            let bind = |addr: &str| std::net::UdpSocket::bind(addr);
            let Ok(peer) = bind(peer) else {
                continue; // no IPv6 here
            };
            let peer_addr = peer.local_addr().unwrap();
            let local: SocketAddr = local.parse().unwrap();
            let sock = new_udp(local, false, None).unwrap();
            sock.attach_filter(&source_filter(peer_addr)).unwrap();
            sock.bind(&local.into()).unwrap();
            let sock: std::net::UdpSocket = sock.into();
            let to = sock.local_addr().unwrap();

            for other in others {
                bind(other).unwrap().send_to(b"other", to).unwrap();
            }
            // The same port on another address
            if let Ok(same_port) = bind(&format!("127.0.0.4:{}", peer_addr.port()))
                && to.is_ipv4()
            {
                same_port.send_to(b"other", to).unwrap();
            }
            peer.send_to(&[7; 1400], to).unwrap();
            let mut buf = [0; 2000];
            assert_eq!(sock.recv_from(&mut buf).unwrap(), (1400, peer_addr));
            assert_eq!(buf[..1400], [7; 1400]);
            assert!(sock.recv_from(&mut buf).is_err());
        }
    }

    /// An IPv6 socket gets the IPv4 packets of such a peer.
    #[tokio::test]
    async fn connected_sockets_get_datagrams_of_ipv4_mapped_peers() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = peer.local_addr().unwrap().port();
        let mapped = SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), port);
        let local = "[::ffff:127.0.0.1]:0".parse().unwrap();
        let Ok(sock) = connect_udp_marked(local, mapped, true, None).await else {
            return; // no IPv6 here
        };
        let to = SocketAddr::new(
            Ipv4Addr::LOCALHOST.into(),
            sock.local_addr().unwrap().port(),
        );
        peer.send_to(b"peer", to).await.unwrap();
        let mut buf = [0; 16];
        let n = tokio::time::timeout(std::time::Duration::from_secs(1), sock.recv(&mut buf))
            .await
            .expect("the datagram was dropped")
            .unwrap();
        assert_eq!(&buf[..n], b"peer");
    }

    #[tokio::test]
    async fn connected_sockets_only_get_datagrams_of_their_peer() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Keeps sending to the address until after it is bound and connected.
        let listener = new_udp_listener("127.0.0.1:0".parse().unwrap(), true, None).unwrap();
        let local = listener.local_addr().unwrap();
        drop(listener);
        let stop = tokio_util::sync::CancellationToken::new();
        let flood = std::thread::spawn({
            let stop = stop.clone();
            let other = other.into_std().unwrap();
            move || {
                while !stop.is_cancelled() {
                    let _ = other.send_to(b"other", local);
                }
            }
        });

        let mut buf = [0u8; 16];
        for _ in 0..2000 {
            let sock = connect_udp_marked(local, peer.local_addr().unwrap(), true, None)
                .await
                .unwrap();
            // Not `try_recv`, which can fail before Tokio has even looked at the socket.
            let sock = sock.into_std().unwrap();
            assert!(sock.recv(&mut buf).is_err(), "got a foreign datagram");
        }
        stop.cancel();
        flood.join().unwrap();

        let sock = connect_udp_marked(local, peer.local_addr().unwrap(), true, None)
            .await
            .unwrap();
        peer.send_to(b"peer", local).await.unwrap();
        let received =
            tokio::time::timeout(std::time::Duration::from_secs(1), sock.recv(&mut buf)).await;
        assert_eq!(&buf[..received.unwrap().unwrap()], b"peer");
    }

    #[test]
    fn test_decode_base64_lenient() {
        assert_eq!(
            decode_base64_lenient("aGVsbG8gd29ybGQ=").unwrap(),
            b"hello world"
        );
        assert_eq!(
            decode_base64_lenient("aGVsbG8gd29ybGQ").unwrap(),
            b"hello world"
        );
        assert_eq!(decode_base64_lenient("-___").unwrap(), [0xfb, 0xff, 0xff]);
        assert_eq!(decode_base64_lenient("+w==").unwrap(), [0xfb]);
        assert_eq!(decode_base64_lenient("-w==").unwrap(), [0xfb]);
        assert!(decode_base64_lenient("!!!invalid").is_err());
    }
}
