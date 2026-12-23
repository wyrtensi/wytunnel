//! Dedicated Linux L3 TUN adapter implementing [`PacketIo`].
//!
//! Intentionally separate from `wytunnel_faketcp::tun::Tun` so L3 pilot traffic never shares
//! or conflates interface state with FakeTCP's synthetic TCP TUN device.

use crate::l3::RustPacerConfig;
use crate::l3::policy_gate::{
    LiveEgressVerifier, LivePolicyConfig, LivePolicyTxGate, now_epoch_sec,
};
use crate::l3::scheduler::DualTokenPacer;
use crate::l3::validate::{L3CidrPolicy, L3DropReason, validate_ipv4_packet};
use crate::metrics::Metrics;
use crate::transport::packet_io::{OutboundPacket, PacketIo};
use crate::utils::assign_address_checked;
use log::{debug, info, warn};
use std::ffi::CString;
use std::fs::OpenOptions;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::unix::AsyncFd;

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const L3_TUN_BUF_LEN: usize = 2048;

#[repr(C)]
struct IfreqFlags {
    ifr_name: [u8; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

#[repr(C)]
struct IfreqMtu {
    ifr_name: [u8; libc::IFNAMSIZ],
    ifr_mtu: libc::c_int,
    _pad: [u8; 20],
}

/// Role of the L3 endpoint (controls which IP field is checked against `allow_cidrs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L3Role {
    /// Bridge / client side: outbound packets must match `allow_cidrs` on `src`,
    /// inbound return packets must match `allow_cidrs` on `dst`.
    Client,
    /// Exit / server side: inbound packets must match `allow_cidrs` on `src`,
    /// outbound return packets must match `allow_cidrs` on `dst`.
    Server,
}

fn open_l3_tun_fd(requested_name: &str, mtu: usize) -> io::Result<(OwnedFd, String)> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/dev/net/tun")?;
    let fd: OwnedFd = file.into();

    let mut ifr = IfreqFlags {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_flags: IFF_TUN | IFF_NO_PI,
        _pad: [0; 22],
    };
    let name_bytes = requested_name.as_bytes();
    if name_bytes.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("L3 TUN name '{requested_name}' exceeds IFNAMSIZ"),
        ));
    }
    ifr.ifr_name[..name_bytes.len()].copy_from_slice(name_bytes);

    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as _, &mut ifr) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let actual_name = {
        let end = ifr
            .ifr_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(ifr.ifr_name.len());
        String::from_utf8_lossy(&ifr.ifr_name[..end]).into_owned()
    };

    configure_tun_mtu_and_up(&actual_name, mtu)?;
    Ok((fd, actual_name))
}

fn configure_tun_mtu_and_up(ifname: &str, mtu: usize) -> io::Result<()> {
    let ctrl_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if ctrl_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let c_name = CString::new(ifname)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TUN interface name"))?;
    let mut name_buf = [0u8; libc::IFNAMSIZ];
    let c_bytes = c_name.as_bytes();
    let copy_len = c_bytes.len().min(libc::IFNAMSIZ - 1);
    name_buf[..copy_len].copy_from_slice(&c_bytes[..copy_len]);

    let mut ifr_mtu = IfreqMtu {
        ifr_name: name_buf,
        ifr_mtu: mtu as libc::c_int,
        _pad: [0; 20],
    };
    let rc_mtu = unsafe { libc::ioctl(ctrl_fd, libc::SIOCSIFMTU as _, &mut ifr_mtu) };
    if rc_mtu < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(ctrl_fd) };
        return Err(err);
    }

    let mut ifr_flags = IfreqFlags {
        ifr_name: name_buf,
        ifr_flags: 0,
        _pad: [0; 22],
    };
    let rc_get = unsafe { libc::ioctl(ctrl_fd, libc::SIOCGIFFLAGS as _, &mut ifr_flags) };
    if rc_get < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(ctrl_fd) };
        return Err(err);
    }
    ifr_flags.ifr_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    let rc_set = unsafe { libc::ioctl(ctrl_fd, libc::SIOCSIFFLAGS as _, &mut ifr_flags) };
    let err = if rc_set < 0 {
        Some(io::Error::last_os_error())
    } else {
        None
    };
    unsafe { libc::close(ctrl_fd) };
    if let Some(e) = err {
        return Err(e);
    }
    Ok(())
}

/// Dedicated L3 TUN [`PacketIo`] adapter.
pub struct L3TunIo {
    name: String,
    inner: AsyncFd<OwnedFd>,
    role: L3Role,
    mtu: usize,
    cidr_policy: L3CidrPolicy,
    buf: [u8; L3_TUN_BUF_LEN],
    metrics: Arc<Metrics>,
    prev_drops: (u64, u64, u64, u64, u64),
    tx_gate: Option<LivePolicyTxGate<OutboundPacket>>,
    egress_verifier: Option<LiveEgressVerifier>,
    rust_pacer: Option<DualTokenPacer>,
    /// Holds a dequeued packet across `tokio::select!` cancellations while `rust_pacer` sleeps,
    /// guaranteeing `recv_outbound` is cancellation-safe and never drops a packet read from TUN.
    pending_paced: Option<(OutboundPacket, bool)>,
}

impl L3TunIo {
    pub fn open(
        tun_name: &str,
        local_ip: Ipv4Addr,
        peer_ip: Ipv4Addr,
        mtu: usize,
        role: L3Role,
        cidr_policy: L3CidrPolicy,
        metrics: Arc<Metrics>,
    ) -> io::Result<Self> {
        Self::open_with_policy(
            tun_name,
            local_ip,
            peer_ip,
            mtu,
            role,
            cidr_policy,
            None,
            metrics,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_with_policy(
        tun_name: &str,
        local_ip: Ipv4Addr,
        peer_ip: Ipv4Addr,
        mtu: usize,
        role: L3Role,
        cidr_policy: L3CidrPolicy,
        live_policy: Option<&LivePolicyConfig>,
        metrics: Arc<Metrics>,
    ) -> io::Result<Self> {
        Self::open_with_options(
            tun_name,
            local_ip,
            peer_ip,
            mtu,
            role,
            cidr_policy,
            live_policy,
            None,
            metrics,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_with_options(
        tun_name: &str,
        local_ip: Ipv4Addr,
        peer_ip: Ipv4Addr,
        mtu: usize,
        role: L3Role,
        cidr_policy: L3CidrPolicy,
        live_policy: Option<&LivePolicyConfig>,
        rust_pacer_cfg: Option<RustPacerConfig>,
        metrics: Arc<Metrics>,
    ) -> io::Result<Self> {
        let (fd, actual_name) = open_l3_tun_fd(tun_name, mtu)?;
        assign_address_checked(&actual_name, IpAddr::V4(local_ip), IpAddr::V4(peer_ip))?;
        // SAFETY: `fd` is an exclusively owned `/dev/net/tun` file descriptor.
        let inner = unsafe { AsyncFd::register(fd) }?;
        let (tx_gate, egress_verifier) = match (role, live_policy) {
            (L3Role::Client, Some(cfg)) => {
                (Some(LivePolicyTxGate::open(cfg, metrics.clone())?), None)
            }
            (L3Role::Server, Some(cfg)) => {
                (None, Some(LiveEgressVerifier::open(cfg, metrics.clone())?))
            }
            _ => (None, None),
        };
        let rust_pacer = rust_pacer_cfg.map(|c| {
            DualTokenPacer::new_with_burst_bytes(
                c.rate_pps,
                c.rate_bps,
                c.burst_pkts,
                c.burst_bytes,
            )
        });
        info!(
            "Created dedicated L3 TUN '{}' ({} <-> {}, mtu={}, role={:?}, policy={:?}, live_policy={}, rust_pacer={})",
            actual_name,
            local_ip,
            peer_ip,
            mtu,
            role,
            cidr_policy,
            live_policy.is_some(),
            rust_pacer.is_some()
        );
        let prev_drops = metrics.l3_drop_counters();
        Ok(Self {
            name: actual_name,
            inner,
            role,
            mtu,
            cidr_policy,
            buf: [0u8; L3_TUN_BUF_LEN],
            metrics,
            prev_drops,
            tx_gate,
            egress_verifier,
            rust_pacer,
            pending_paced: None,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    fn record_drop(&self, reason: L3DropReason) {
        match reason {
            L3DropReason::InvalidHeader | L3DropReason::NonIpv4 => {
                self.metrics.inc_l3_invalid_drops()
            }
            L3DropReason::Fragment => self.metrics.inc_l3_fragment_drops(),
            L3DropReason::Oversized => self.metrics.inc_l3_oversized_drops(),
            L3DropReason::PolicyDenied => self.metrics.inc_l3_policy_drops(),
        }
    }

    async fn read_raw_packet(&mut self) -> io::Result<usize> {
        loop {
            let mut guard = self.inner.readable().await?;
            let fd = self.inner.as_raw_fd();
            match guard.try_io(|_| {
                let n = unsafe {
                    libc::read(
                        fd,
                        self.buf.as_mut_ptr().cast(),
                        self.buf.len() as libc::size_t,
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(res) => return res,
                Err(_would_block) => continue,
            }
        }
    }

    /// Performs a single non-blocking write to a file descriptor so inbound L3 delivery
    /// never stalls the shared coordinator event loop when the local TUN queue is congested.
    fn try_write_raw_packet(&self, pkt: &[u8]) -> io::Result<usize> {
        try_write_nonblocking_fd(self.inner.as_raw_fd(), pkt)
    }
}

fn try_write_nonblocking_fd(fd: libc::c_int, pkt: &[u8]) -> io::Result<usize> {
    let n = unsafe { libc::write(fd, pkt.as_ptr().cast(), pkt.len() as libc::size_t) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

impl PacketIo for L3TunIo {
    async fn recv_outbound(&mut self) -> io::Result<Option<OutboundPacket>> {
        let check_src = matches!(self.role, L3Role::Client);
        loop {
            if let Some(ref mut pacer) = self.rust_pacer
                && self.pending_paced.is_some()
            {
                let pkt_len = self
                    .pending_paced
                    .as_ref()
                    .expect("pending_paced checked Some")
                    .0
                    .payload
                    .len();
                while let Some(wait) = pacer.check_and_debit(pkt_len, Instant::now()) {
                    if let Some((_, ref mut delayed)) = self.pending_paced {
                        *delayed = true;
                    }
                    tokio::time::sleep(wait).await;
                }
                let (ready_pkt, delayed) = self
                    .pending_paced
                    .take()
                    .expect("pending_paced present after pace loop");
                self.metrics
                    .log_diag_stage(&ready_pkt.payload, "pacer_out", 0);
                self.metrics
                    .record_rust_pacer_dispatch(ready_pkt.payload.len(), delayed);
                return Ok(Some(ready_pkt));
            }
            if let Some(ref mut gate) = self.tx_gate
                && let Some(pkt) = gate.dequeue_next(now_epoch_sec(), Instant::now())
            {
                if self.rust_pacer.is_some() {
                    self.metrics.log_diag_stage(&pkt.payload, "pacer_in", 0);
                    self.pending_paced = Some((pkt, false));
                    continue;
                }
                return Ok(Some(pkt));
            }
            let n = self.read_raw_packet().await?;
            if n == 0 {
                return Ok(None);
            }
            match validate_ipv4_packet(&self.buf[..n], self.mtu, &self.cidr_policy, check_src) {
                Ok(info) => {
                    self.metrics.record_l3_tx_ipv4_proto(info.proto);
                    let pkt = OutboundPacket {
                        session_id: info.session_id,
                        payload: self.buf[..info.total_len].to_vec(),
                    };
                    self.metrics.log_diag_stage(&pkt.payload, "tun_read", 0);
                    let ready_pkt = if let Some(ref mut gate) = self.tx_gate {
                        let now_sec = now_epoch_sec();
                        let now_inst = Instant::now();
                        if !gate.enqueue(info.src, info.total_len, pkt, now_sec, now_inst) {
                            self.metrics.inc_l3_policy_drops();
                            continue;
                        }
                        match gate.dequeue_next(now_sec, now_inst) {
                            Some(ready) => ready,
                            None => continue,
                        }
                    } else {
                        pkt
                    };
                    if self.rust_pacer.is_some() {
                        self.metrics
                            .log_diag_stage(&ready_pkt.payload, "pacer_in", 0);
                        self.pending_paced = Some((ready_pkt, false));
                        continue;
                    }
                    return Ok(Some(ready_pkt));
                }
                Err(reason) => {
                    self.record_drop(reason);
                    debug!(
                        "L3 TUN '{}' dropped outbound packet ({n}B): {:?}",
                        self.name, reason
                    );
                }
            }
        }
    }

    async fn deliver_inbound(&mut self, _session_id: u32, payload: Vec<u8>, now_sec: u64) -> bool {
        let check_src = matches!(self.role, L3Role::Server);
        let info = match validate_ipv4_packet(&payload, self.mtu, &self.cidr_policy, check_src) {
            Ok(i) => i,
            Err(reason) => {
                self.record_drop(reason);
                debug!(
                    "L3 TUN '{}' dropped inbound packet ({}B): {:?}",
                    self.name,
                    payload.len(),
                    reason
                );
                return false;
            }
        };
        if let Some(ref mut verifier) = self.egress_verifier
            && !verifier.verify_inbound_release(info.src, now_sec)
        {
            self.metrics.inc_l3_policy_drops();
            return false;
        }
        match self.try_write_raw_packet(&payload[..info.total_len]) {
            Ok(written) if written == info.total_len => true,
            Ok(_) => {
                self.metrics.inc_l3_tun_write_drops();
                false
            }
            Err(e) => {
                self.metrics.inc_l3_tun_write_drops();
                debug!(
                    "L3 TUN '{}' non-blocking write dropped packet: {e}",
                    self.name
                );
                false
            }
        }
    }

    fn on_reap_tick(&mut self, now_sec: u64) {
        self.metrics.flush_diag();
        if let Some(ref mut gate) = self.tx_gate {
            let _ = gate.refresh_and_purge(now_sec, Instant::now());
        }
        let cur = self.metrics.l3_drop_counters();
        let d_inv = cur.0.saturating_sub(self.prev_drops.0);
        let d_frag = cur.1.saturating_sub(self.prev_drops.1);
        let d_over = cur.2.saturating_sub(self.prev_drops.2);
        let d_pol = cur.3.saturating_sub(self.prev_drops.3);
        let d_wr = cur.4.saturating_sub(self.prev_drops.4);
        self.prev_drops = cur;
        if (d_inv | d_frag | d_over | d_pol | d_wr) != 0 {
            warn!(
                "L3 TUN '{}' interval drops: invalid={d_inv} fragments={d_frag} oversized={d_over} policy={d_pol} tun_write={d_wr}",
                self.name
            );
        }
    }

    fn shutdown(&mut self) {
        self.metrics.flush_diag();
        info!("Closing dedicated L3 TUN '{}'", self.name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn nonblocking_write_returns_wouldblock_instead_of_stalling_when_full() {
        let mut fds = [-1 as libc::c_int; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        assert_eq!(rc, 0, "pipe2 failed: {}", io::Error::last_os_error());
        let (rfd, wfd) = (fds[0], fds[1]);
        let chunk = [0x42u8; 4096];
        let mut saw_would_block = false;
        let t0 = Instant::now();
        for _ in 0..256 {
            match try_write_nonblocking_fd(wfd, &chunk) {
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    saw_would_block = true;
                    break;
                }
                Err(e) => panic!("unexpected pipe write error: {e}"),
            }
        }
        let elapsed = t0.elapsed();
        unsafe {
            libc::close(rfd);
            libc::close(wfd);
        }
        assert!(
            saw_would_block,
            "expected WouldBlock once pipe buffer filled"
        );
        assert!(
            elapsed.as_millis() < 100,
            "non-blocking write stalled for {:?}",
            elapsed
        );
    }

    #[tokio::test]
    async fn pending_paced_slot_is_cancellation_safe_under_select() {
        let mut pacer = DualTokenPacer::new(50, 0, 1); // 20ms per packet
        let mut pending: Option<(usize, bool)> = None;
        let mut next_id = 0usize;
        let mut delivered = Vec::new();
        let mut ticker = tokio::time::interval(std::time::Duration::from_millis(5));
        let mut ticks = 0usize;

        while delivered.len() < 8 {
            let fut = async {
                loop {
                    if pending.is_none() && next_id < 8 {
                        pending = Some((next_id, false));
                        next_id += 1;
                    }
                    if let Some((_, ref mut delayed)) = pending {
                        while let Some(wait) = pacer.check_and_debit(400, Instant::now()) {
                            *delayed = true;
                            tokio::time::sleep(wait).await;
                        }
                        return pending.take().unwrap();
                    }
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                (id, _delayed) = fut => {
                    delivered.push(id);
                }
                _ = ticker.tick() => {
                    ticks += 1;
                }
            }
        }
        assert!(ticks > 0, "expected select interruptions while pacing");
        assert_eq!(delivered, vec![0, 1, 2, 3, 4, 5, 6, 7]);
    }
}
