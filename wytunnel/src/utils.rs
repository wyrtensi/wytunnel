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
    let udp_sock = new_udp(local_addr, reuseport, fwmark)?;
    udp_sock.bind(&socket2::SockAddr::from(local_addr))?;
    let udp_sock: std::net::UdpSocket = udp_sock.into();
    let udp_sock: UdpSocket = udp_sock.try_into()?;
    udp_sock.connect(remote_addr).await?;
    Ok(udp_sock)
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

/// 4 MiB receive buffer to absorb WireGuard/AWG burst traffic without dropping datagrams.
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

/// Assigns point-to-point addresses `local` and `peer` to TUN interface `device_name`.
pub fn assign_address(device_name: &str, local: IpAddr, peer: IpAddr) {
    let index = nix::net::if_::if_nametoindex(device_name).unwrap();
    let (family, prefix_len, local, peer) = match (local, peer) {
        (IpAddr::V4(local), IpAddr::V4(peer)) => (
            RtAddrFamily::Inet,
            32,
            local.octets().to_vec(),
            peer.octets().to_vec(),
        ),
        (IpAddr::V6(local), IpAddr::V6(peer)) => (
            RtAddrFamily::Inet6,
            128,
            local.octets().to_vec(),
            peer.octets().to_vec(),
        ),
        _ => panic!("{local} and {peer} are of different families"),
    };

    let rtnl = NlSocketHandle::connect(NlFamily::Route, None, Groups::empty()).unwrap();
    let mut rtattrs = RtBuffer::new();
    rtattrs.push(
        RtattrBuilder::default()
            .rta_type(Ifa::Local)
            .rta_payload(local)
            .build()
            .unwrap(),
    );
    rtattrs.push(
        RtattrBuilder::default()
            .rta_type(Ifa::Address)
            .rta_payload(peer)
            .build()
            .unwrap(),
    );

    let ifaddrmsg = IfaddrmsgBuilder::default()
        .ifa_family(family)
        .ifa_prefixlen(prefix_len)
        .ifa_flags(IfaF::empty())
        .ifa_scope(RtScope::Universe)
        .ifa_index(index)
        .rtattrs(rtattrs)
        .build()
        .unwrap();
    let nl_header = NlmsghdrBuilder::default()
        .nl_type(Rtm::Newaddr)
        .nl_flags(NlmF::REQUEST)
        .nl_payload(NlPayload::Payload(ifaddrmsg))
        .build()
        .unwrap();
    rtnl.send(&nl_header).unwrap();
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
