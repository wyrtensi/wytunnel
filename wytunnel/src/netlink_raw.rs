//! Zero-dependency Linux `NETLINK_ROUTE` (`AF_NETLINK`) configuration and read-back engine.
//!
//! Replaces heavy external netlink crates with direct, bounds-checked rtnetlink message
//! encoding, explicit `NLM_F_REQUEST | NLM_F_ACK` `NLMSG_ERROR` errno verification,
//! `RTM_SETLINK` (`IFF_UP`, `IFLA_MTU`, `IFLA_TXQLEN`), `RTM_NEWADDR` (with `IFA_F_NODAD`
//! on IPv6 `/128`), and post-apply `RTM_GETLINK` / `RTM_GETADDR` read-back verification.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};

const NLMSG_HDRLEN: usize = 16;
const IFINFOMSG_LEN: usize = 16;
const IFADDRMSG_LEN: usize = 8;
const RTA_HDRLEN: usize = 4;

const RTM_NEWLINK: u16 = libc::RTM_NEWLINK;
const RTM_GETLINK: u16 = libc::RTM_GETLINK;
const RTM_SETLINK: u16 = libc::RTM_SETLINK;
const RTM_NEWADDR: u16 = libc::RTM_NEWADDR;
const RTM_GETADDR: u16 = libc::RTM_GETADDR;

const NLMSG_ERROR: u16 = libc::NLMSG_ERROR as u16;
const NLMSG_DONE: u16 = libc::NLMSG_DONE as u16;

const NLM_F_REQUEST: u16 = libc::NLM_F_REQUEST as u16;
const NLM_F_ACK: u16 = libc::NLM_F_ACK as u16;
const NLM_F_DUMP: u16 = (libc::NLM_F_ROOT | libc::NLM_F_MATCH) as u16;
const NLM_F_REPLACE: u16 = libc::NLM_F_REPLACE as u16;
const NLM_F_CREATE: u16 = libc::NLM_F_CREATE as u16;

const IFLA_MTU: u16 = libc::IFLA_MTU;
const IFLA_TXQLEN: u16 = libc::IFLA_TXQLEN;

const IFA_ADDRESS: u16 = libc::IFA_ADDRESS;
const IFA_LOCAL: u16 = libc::IFA_LOCAL;
const IFA_FLAGS: u16 = libc::IFA_FLAGS;
const IFA_F_NODAD: u32 = libc::IFA_F_NODAD;

const RT_SCOPE_UNIVERSE: u8 = 0;

static NEXT_NL_SEQ: AtomicU32 = AtomicU32::new(1);

fn next_seq() -> u32 {
    let seq = NEXT_NL_SEQ.fetch_add(1, Ordering::Relaxed);
    if seq == 0 {
        NEXT_NL_SEQ.fetch_add(1, Ordering::Relaxed)
    } else {
        seq
    }
}

#[inline]
const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

fn push_nlmsghdr(buf: &mut Vec<u8>, nlmsg_type: u16, nlmsg_flags: u16, seq: u32) {
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len placeholder
    buf.extend_from_slice(&nlmsg_type.to_ne_bytes());
    buf.extend_from_slice(&nlmsg_flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid = 0 (kernel)
}

fn finalize_nlmsg_len(buf: &mut [u8]) {
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
}

fn push_rta(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let rta_len = (RTA_HDRLEN + payload.len()) as u16;
    buf.extend_from_slice(&rta_len.to_ne_bytes());
    buf.extend_from_slice(&rta_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = align4(payload.len()) - payload.len();
    buf.resize(buf.len() + pad, 0);
}

fn push_ifinfomsg(buf: &mut Vec<u8>, ifindex: u32, flags: u32, change: u32) {
    buf.push(libc::AF_UNSPEC as u8); // ifi_family
    buf.push(0); // __ifi_pad
    buf.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
    buf.extend_from_slice(&(ifindex as i32).to_ne_bytes()); // ifi_index
    buf.extend_from_slice(&flags.to_ne_bytes()); // ifi_flags
    buf.extend_from_slice(&change.to_ne_bytes()); // ifi_change
}

fn push_ifaddrmsg(buf: &mut Vec<u8>, family: u8, prefixlen: u8, flags: u8, scope: u8, index: u32) {
    buf.push(family);
    buf.push(prefixlen);
    buf.push(flags);
    buf.push(scope);
    buf.extend_from_slice(&index.to_ne_bytes());
}

/// Builds an `RTM_SETLINK` message configuring `IFF_UP`, `IFLA_MTU`, and optional `IFLA_TXQLEN`.
pub fn build_rtm_setlink_msg(
    seq: u32,
    ifindex: u32,
    mtu: Option<u32>,
    txqlen: Option<u32>,
    set_up: bool,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    push_nlmsghdr(&mut buf, RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    let (flags, change) = if set_up {
        (libc::IFF_UP as u32, libc::IFF_UP as u32)
    } else {
        (0, 0)
    };
    push_ifinfomsg(&mut buf, ifindex, flags, change);
    if let Some(m) = mtu {
        push_rta(&mut buf, IFLA_MTU, &m.to_ne_bytes());
    }
    if let Some(q) = txqlen {
        push_rta(&mut buf, IFLA_TXQLEN, &q.to_ne_bytes());
    }
    finalize_nlmsg_len(&mut buf);
    buf
}

/// Builds an `RTM_GETLINK` message querying link state (`flags`, `mtu`, `txqlen`) for `ifindex`.
pub fn build_rtm_getlink_msg(seq: u32, ifindex: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(NLMSG_HDRLEN + IFINFOMSG_LEN);
    push_nlmsghdr(&mut buf, RTM_GETLINK, NLM_F_REQUEST, seq);
    push_ifinfomsg(&mut buf, ifindex, 0, 0);
    finalize_nlmsg_len(&mut buf);
    buf
}

/// Builds an `RTM_NEWADDR` message assigning point-to-point `local` and `peer` addresses.
/// For IPv6 `/128`, sets `IFA_F_NODAD` (both in `ifa_flags` and 32-bit `IFA_FLAGS` attribute)
/// so addresses become immediately usable without Duplicate Address Detection delay.
pub fn build_rtm_newaddr_msg(
    seq: u32,
    ifindex: u32,
    local: IpAddr,
    peer: IpAddr,
) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(96);
    push_nlmsghdr(
        &mut buf,
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    match (local, peer) {
        (IpAddr::V4(l4), IpAddr::V4(p4)) => {
            push_ifaddrmsg(
                &mut buf,
                libc::AF_INET as u8,
                32,
                0,
                RT_SCOPE_UNIVERSE,
                ifindex,
            );
            push_rta(&mut buf, IFA_LOCAL, &l4.octets());
            push_rta(&mut buf, IFA_ADDRESS, &p4.octets());
        }
        (IpAddr::V6(l6), IpAddr::V6(p6)) => {
            push_ifaddrmsg(
                &mut buf,
                libc::AF_INET6 as u8,
                128,
                IFA_F_NODAD as u8,
                RT_SCOPE_UNIVERSE,
                ifindex,
            );
            push_rta(&mut buf, IFA_LOCAL, &l6.octets());
            push_rta(&mut buf, IFA_ADDRESS, &p6.octets());
            push_rta(&mut buf, IFA_FLAGS, &IFA_F_NODAD.to_ne_bytes());
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{local} and {peer} are of different address families"),
            ));
        }
    }
    finalize_nlmsg_len(&mut buf);
    Ok(buf)
}

/// Builds an `RTM_GETADDR` dump request for address family (`AF_INET` or `AF_INET6`).
pub fn build_rtm_getaddr_dump_msg(seq: u32, family: u8) -> Vec<u8> {
    let mut buf = Vec::with_capacity(NLMSG_HDRLEN + IFADDRMSG_LEN);
    push_nlmsghdr(&mut buf, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq);
    push_ifaddrmsg(&mut buf, family, 0, 0, 0, 0);
    finalize_nlmsg_len(&mut buf);
    buf
}

/// Link properties parsed from an `RTM_NEWLINK` kernel response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkInfo {
    pub ifindex: u32,
    pub flags: u32,
    pub mtu: Option<u32>,
    pub txqlen: Option<u32>,
}

/// Address entry parsed from an `RTM_NEWADDR` kernel dump response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddrEntry {
    pub ifindex: u32,
    pub family: u8,
    pub prefixlen: u8,
    pub local: Option<IpAddr>,
    pub address: Option<IpAddr>,
}

/// Parses an `NLMSG_ERROR` ACK payload from a netlink buffer for `expected_seq`.
/// Returns `Ok(Some(()))` if matched and accepted (`errno == 0` or `-EEXIST` when `allow_eexist`),
/// `Ok(None)` if no matching `NLMSG_ERROR` appeared in `buf`, or `Err` on kernel error errno.
pub fn parse_nlmsg_ack(
    buf: &[u8],
    expected_seq: u32,
    allow_eexist: bool,
) -> io::Result<Option<()>> {
    let mut off = 0usize;
    while off + NLMSG_HDRLEN <= buf.len() {
        let nlmsg_len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        let nlmsg_type = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
        let nlmsg_seq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
        if nlmsg_len < NLMSG_HDRLEN || off + nlmsg_len > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("truncated netlink message (len={nlmsg_len})"),
            ));
        }
        if nlmsg_seq == expected_seq && nlmsg_type == NLMSG_ERROR {
            if nlmsg_len < NLMSG_HDRLEN + 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated NLMSG_ERROR payload",
                ));
            }
            let nl_errno = i32::from_ne_bytes(
                buf[off + NLMSG_HDRLEN..off + NLMSG_HDRLEN + 4]
                    .try_into()
                    .unwrap(),
            );
            if nl_errno == 0 || (allow_eexist && nl_errno == -libc::EEXIST) {
                return Ok(Some(()));
            }
            return Err(io::Error::from_raw_os_error(-nl_errno));
        }
        off += align4(nlmsg_len);
    }
    Ok(None)
}

/// Parses `RTM_NEWLINK` attributes from a netlink response buffer matching `expected_seq`.
pub fn parse_rtm_newlink_response(buf: &[u8], expected_seq: u32) -> io::Result<Option<LinkInfo>> {
    let mut off = 0usize;
    while off + NLMSG_HDRLEN <= buf.len() {
        let nlmsg_len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        let nlmsg_type = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
        let nlmsg_seq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
        if nlmsg_len < NLMSG_HDRLEN || off + nlmsg_len > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated RTM_NEWLINK frame",
            ));
        }
        if nlmsg_seq == expected_seq {
            if nlmsg_type == NLMSG_ERROR && nlmsg_len >= NLMSG_HDRLEN + 4 {
                let nl_errno = i32::from_ne_bytes(
                    buf[off + NLMSG_HDRLEN..off + NLMSG_HDRLEN + 4]
                        .try_into()
                        .unwrap(),
                );
                if nl_errno != 0 {
                    return Err(io::Error::from_raw_os_error(-nl_errno));
                }
            } else if nlmsg_type == RTM_NEWLINK && nlmsg_len >= NLMSG_HDRLEN + IFINFOMSG_LEN {
                let body = &buf[off + NLMSG_HDRLEN..off + nlmsg_len];
                let ifindex = i32::from_ne_bytes(body[4..8].try_into().unwrap()) as u32;
                let flags = u32::from_ne_bytes(body[8..12].try_into().unwrap());
                let mut mtu = None;
                let mut txqlen = None;
                let mut aoff = IFINFOMSG_LEN;
                while aoff + RTA_HDRLEN <= body.len() {
                    let rta_len =
                        u16::from_ne_bytes(body[aoff..aoff + 2].try_into().unwrap()) as usize;
                    let rta_type =
                        u16::from_ne_bytes(body[aoff + 2..aoff + 4].try_into().unwrap()) & 0x3fff;
                    if rta_len < RTA_HDRLEN || aoff + rta_len > body.len() {
                        break;
                    }
                    let val = &body[aoff + RTA_HDRLEN..aoff + rta_len];
                    if rta_type == IFLA_MTU && val.len() >= 4 {
                        mtu = Some(u32::from_ne_bytes(val[0..4].try_into().unwrap()));
                    } else if rta_type == IFLA_TXQLEN && val.len() >= 4 {
                        txqlen = Some(u32::from_ne_bytes(val[0..4].try_into().unwrap()));
                    }
                    aoff += align4(rta_len);
                }
                return Ok(Some(LinkInfo {
                    ifindex,
                    flags,
                    mtu,
                    txqlen,
                }));
            }
        }
        off += align4(nlmsg_len);
    }
    Ok(None)
}

/// Parses `RTM_NEWADDR` entries from one netlink dump datagram matching `expected_seq` and `filter_ifindex`.
/// Returns `(entries, is_done)` where `is_done` is `true` once `NLMSG_DONE` is seen.
pub fn parse_rtm_newaddr_dump(
    buf: &[u8],
    expected_seq: u32,
    filter_ifindex: u32,
) -> io::Result<(Vec<AddrEntry>, bool)> {
    let mut out = Vec::new();
    let mut done = false;
    let mut off = 0usize;
    while off + NLMSG_HDRLEN <= buf.len() {
        let nlmsg_len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        let nlmsg_type = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
        let nlmsg_seq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
        if nlmsg_len < NLMSG_HDRLEN || off + nlmsg_len > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated RTM_NEWADDR dump frame",
            ));
        }
        if nlmsg_seq == expected_seq {
            if nlmsg_type == NLMSG_DONE {
                done = true;
                break;
            }
            if nlmsg_type == NLMSG_ERROR && nlmsg_len >= NLMSG_HDRLEN + 4 {
                let nl_errno = i32::from_ne_bytes(
                    buf[off + NLMSG_HDRLEN..off + NLMSG_HDRLEN + 4]
                        .try_into()
                        .unwrap(),
                );
                if nl_errno != 0 {
                    return Err(io::Error::from_raw_os_error(-nl_errno));
                }
                done = true;
                break;
            }
            if nlmsg_type == RTM_NEWADDR && nlmsg_len >= NLMSG_HDRLEN + IFADDRMSG_LEN {
                let body = &buf[off + NLMSG_HDRLEN..off + nlmsg_len];
                let family = body[0];
                let prefixlen = body[1];
                let ifindex = u32::from_ne_bytes(body[4..8].try_into().unwrap());
                if ifindex == filter_ifindex {
                    let mut local = None;
                    let mut address = None;
                    let mut aoff = IFADDRMSG_LEN;
                    while aoff + RTA_HDRLEN <= body.len() {
                        let rta_len =
                            u16::from_ne_bytes(body[aoff..aoff + 2].try_into().unwrap()) as usize;
                        let rta_type =
                            u16::from_ne_bytes(body[aoff + 2..aoff + 4].try_into().unwrap())
                                & 0x3fff;
                        if rta_len < RTA_HDRLEN || aoff + rta_len > body.len() {
                            break;
                        }
                        let val = &body[aoff + RTA_HDRLEN..aoff + rta_len];
                        let parsed_ip = match (family as i32, val.len()) {
                            (libc::AF_INET, 4) => {
                                Some(IpAddr::V4(Ipv4Addr::new(val[0], val[1], val[2], val[3])))
                            }
                            (libc::AF_INET6, 16) => {
                                let octets: [u8; 16] = val.try_into().unwrap();
                                Some(IpAddr::V6(Ipv6Addr::from(octets)))
                            }
                            _ => None,
                        };
                        if let Some(ip) = parsed_ip {
                            if rta_type == IFA_LOCAL {
                                local = Some(ip);
                            } else if rta_type == IFA_ADDRESS {
                                address = Some(ip);
                            }
                        }
                        aoff += align4(rta_len);
                    }
                    out.push(AddrEntry {
                        ifindex,
                        family,
                        prefixlen,
                        local,
                        address,
                    });
                }
            }
        }
        off += align4(nlmsg_len);
    }
    Ok((out, done))
}

/// Direct `AF_NETLINK` `NETLINK_ROUTE` socket wrapper with automatic close and 2 s receive timeout.
pub struct RawNetlinkSocket {
    fd: OwnedFd,
}

impl RawNetlinkSocket {
    pub fn open() -> io::Result<Self> {
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw_fd` is a freshly created exclusively owned socket descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&sa as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let tv = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        Ok(Self { fd })
    }

    fn send_all(&self, msg: &[u8]) -> io::Result<()> {
        let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let n = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                msg.as_ptr().cast(),
                msg.len(),
                0,
                (&dst as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n as usize != msg.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short netlink sendto",
            ));
        }
        Ok(())
    }

    fn recv_chunk(&self, buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    pub fn send_and_verify_ack(&self, msg: &[u8], seq: u32, allow_eexist: bool) -> io::Result<()> {
        self.send_all(msg)?;
        let mut buf = [0u8; 4096];
        for _ in 0..8 {
            let n = self.recv_chunk(&mut buf)?;
            if n == 0 {
                break;
            }
            if parse_nlmsg_ack(&buf[..n], seq, allow_eexist)?.is_some() {
                return Ok(());
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "missing kernel NLMSG_ERROR ACK",
        ))
    }

    pub fn get_link(&self, ifindex: u32) -> io::Result<LinkInfo> {
        let seq = next_seq();
        let req = build_rtm_getlink_msg(seq, ifindex);
        self.send_all(&req)?;
        let mut buf = [0u8; 8192];
        for _ in 0..8 {
            let n = self.recv_chunk(&mut buf)?;
            if n == 0 {
                break;
            }
            if let Some(info) = parse_rtm_newlink_response(&buf[..n], seq)? {
                return Ok(info);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("RTM_GETLINK returned no record for ifindex {ifindex}"),
        ))
    }

    pub fn get_addrs(&self, ifindex: u32, family: u8) -> io::Result<Vec<AddrEntry>> {
        let seq = next_seq();
        let req = build_rtm_getaddr_dump_msg(seq, family);
        self.send_all(&req)?;
        let mut buf = [0u8; 16384];
        let mut all = Vec::new();
        for _ in 0..64 {
            let n = self.recv_chunk(&mut buf)?;
            if n == 0 {
                break;
            }
            let (mut entries, done) = parse_rtm_newaddr_dump(&buf[..n], seq, ifindex)?;
            all.append(&mut entries);
            if done {
                return Ok(all);
            }
        }
        Ok(all)
    }
}

/// Configures `ifname` (`IFF_UP`, `IFLA_MTU`, and optional `IFLA_TXQLEN`) via direct `AF_NETLINK`
/// `RTM_SETLINK`, checks the kernel `NLMSG_ERROR` ACK, and verifies the live state via `RTM_GETLINK`.
pub fn configure_link_up_mtu_txqlen(
    ifname: &str,
    mtu: u32,
    txqlen: Option<u32>,
) -> io::Result<LinkInfo> {
    let ifindex = nix::net::if_::if_nametoindex(ifname).map_err(|e| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("if_nametoindex('{ifname}') failed: {e}"),
        )
    })?;
    let nl = RawNetlinkSocket::open()?;
    let seq = next_seq();
    let msg = build_rtm_setlink_msg(seq, ifindex, Some(mtu), txqlen, true);
    nl.send_and_verify_ack(&msg, seq, false)?;

    let info = nl.get_link(ifindex)?;
    if (info.flags & (libc::IFF_UP as u32)) == 0 {
        return Err(io::Error::other(format!(
            "interface '{ifname}' failed post-apply RTM_GETLINK check: IFF_UP not set (flags=0x{:x})",
            info.flags
        )));
    }
    if info.mtu != Some(mtu) {
        return Err(io::Error::other(format!(
            "interface '{ifname}' failed post-apply RTM_GETLINK MTU check: expected {mtu}, got {:?}",
            info.mtu
        )));
    }
    if let Some(want_q) = txqlen
        && info.txqlen != Some(want_q)
    {
        return Err(io::Error::other(format!(
            "interface '{ifname}' failed post-apply RTM_GETLINK txqlen check: expected {want_q}, got {:?}",
            info.txqlen
        )));
    }
    Ok(info)
}

/// Assigns point-to-point addresses `local` and `peer` to `ifname` via direct `AF_NETLINK`
/// `RTM_NEWADDR` (setting `IFA_F_NODAD` on IPv6 `/128`), checks `NLMSG_ERROR` ACK (`0` or `-EEXIST`),
/// and verifies presence via post-apply `RTM_GETADDR` read-back.
pub fn assign_ptp_address_verified(ifname: &str, local: IpAddr, peer: IpAddr) -> io::Result<()> {
    let ifindex = nix::net::if_::if_nametoindex(ifname).map_err(|e| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("if_nametoindex('{ifname}') failed: {e}"),
        )
    })?;
    let nl = RawNetlinkSocket::open()?;
    let seq = next_seq();
    let msg = build_rtm_newaddr_msg(seq, ifindex, local, peer)?;
    nl.send_and_verify_ack(&msg, seq, true)?;

    let family = match local {
        IpAddr::V4(_) => libc::AF_INET as u8,
        IpAddr::V6(_) => libc::AF_INET6 as u8,
    };
    let addrs = nl.get_addrs(ifindex, family)?;
    let found = addrs.iter().any(|entry| match (local, peer) {
        (IpAddr::V4(_), IpAddr::V4(_)) => entry.local == Some(local) && entry.address == Some(peer),
        (IpAddr::V6(_), IpAddr::V6(_)) => {
            entry.local == Some(local) || entry.address == Some(local)
        }
        _ => false,
    });
    if !found {
        return Err(io::Error::other(format!(
            "interface '{ifname}' failed post-apply RTM_GETADDR check for {local} <-> {peer} (seen={addrs:?})"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_builders_encode_aligned_headers_and_ipv6_nodad() {
        let set_msg = build_rtm_setlink_msg(42, 7, Some(1280), Some(1000), true);
        assert_eq!(set_msg.len() % 4, 0);
        assert_eq!(
            u32::from_ne_bytes(set_msg[0..4].try_into().unwrap()) as usize,
            set_msg.len()
        );
        assert_eq!(
            u16::from_ne_bytes(set_msg[4..6].try_into().unwrap()),
            RTM_SETLINK
        );
        assert_eq!(
            u16::from_ne_bytes(set_msg[6..8].try_into().unwrap()),
            NLM_F_REQUEST | NLM_F_ACK
        );
        assert_eq!(u32::from_ne_bytes(set_msg[8..12].try_into().unwrap()), 42);
        // Round-trip attributes through RTM_NEWLINK parser by flipping nlmsg_type.
        let mut as_newlink = set_msg.clone();
        as_newlink[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes());
        let parsed = parse_rtm_newlink_response(&as_newlink, 42)
            .unwrap()
            .expect("parsed link");
        assert_eq!(parsed.ifindex, 7);
        assert_eq!(parsed.flags, libc::IFF_UP as u32);
        assert_eq!(parsed.mtu, Some(1280));
        assert_eq!(parsed.txqlen, Some(1000));

        // IPv6 /128 RTM_NEWADDR carries IFA_F_NODAD in both ifa_flags and 32-bit IFA_FLAGS attr.
        let l6: IpAddr = "fd00:240::1".parse().unwrap();
        let p6: IpAddr = "fd00:240::2".parse().unwrap();
        let v6_msg = build_rtm_newaddr_msg(99, 11, l6, p6).unwrap();
        assert_eq!(v6_msg.len() % 4, 0);
        assert_eq!(v6_msg[NLMSG_HDRLEN], libc::AF_INET6 as u8);
        assert_eq!(v6_msg[NLMSG_HDRLEN + 1], 128);
        assert_eq!(v6_msg[NLMSG_HDRLEN + 2], IFA_F_NODAD as u8);

        // Parse back via RTM_NEWADDR dump parser.
        let (entries, done) = parse_rtm_newaddr_dump(&v6_msg, 99, 11).unwrap();
        assert!(!done);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].local, Some(l6));
        assert_eq!(entries[0].address, Some(p6));

        // Cross-family mismatch is rejected cleanly.
        assert!(build_rtm_newaddr_msg(1, 1, IpAddr::V4(Ipv4Addr::LOCALHOST), p6).is_err());
    }

    #[test]
    fn nlmsg_error_ack_parser_handles_ok_eexist_and_errors() {
        let make_ack = |seq: u32, errno: i32| {
            let mut b = Vec::new();
            push_nlmsghdr(&mut b, NLMSG_ERROR, 0, seq);
            b.extend_from_slice(&errno.to_ne_bytes());
            finalize_nlmsg_len(&mut b);
            b
        };
        assert_eq!(
            parse_nlmsg_ack(&make_ack(5, 0), 5, false).unwrap(),
            Some(())
        );
        assert_eq!(
            parse_nlmsg_ack(&make_ack(5, -libc::EEXIST), 5, true).unwrap(),
            Some(())
        );
        assert!(parse_nlmsg_ack(&make_ack(5, -libc::EEXIST), 5, false).is_err());
        let err = parse_nlmsg_ack(&make_ack(5, -libc::EPERM), 5, true).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EPERM));
        assert_eq!(parse_nlmsg_ack(&make_ack(6, 0), 5, false).unwrap(), None);
    }

    #[test]
    fn live_rtm_getlink_and_getaddr_readback_on_loopback() {
        let lo_idx = nix::net::if_::if_nametoindex("lo").expect("lo interface must exist");
        let nl = RawNetlinkSocket::open().expect("open AF_NETLINK socket");
        let info = nl.get_link(lo_idx).expect("RTM_GETLINK on lo");
        assert_eq!(info.ifindex, lo_idx);
        assert_ne!(info.flags & (libc::IFF_UP as u32), 0, "lo must be IFF_UP");
        assert!(info.mtu.is_some_and(|m| m >= 1280));

        let addrs = nl
            .get_addrs(lo_idx, libc::AF_INET as u8)
            .expect("RTM_GETADDR IPv4 dump on lo");
        assert!(
            addrs
                .iter()
                .any(|a| a.local == Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
                    || a.address == Some(IpAddr::V4(Ipv4Addr::LOCALHOST))),
            "expected 127.0.0.1 on lo, got {addrs:?}"
        );
    }
}
