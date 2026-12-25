//! Sovereign unprivileged native L3 overlay edge client (`wytunnel_edge`).
//!
//! Pure-Rust, zero external crate additions, zero `SOCK_RAW`, zero `nftables` required:
//! - Single-encapsulation L3 TUN dataplane (`default MTU 1380`, range `1280..=1420`)
//! - Strict RFC 7359 userspace egress hygiene:
//!   - Exact IPv4 `/32` (and IPv6 `/128` under `dual_required`) source verification,
//!   - On `v4_strict`, drops 100% of outbound IPv6 and immediately synthesizes rate-limited
//!     `ICMPv6 Administratively Prohibited` (Type 1, Code 1) back into the TUN for `< 2 ms`
//!     Happy Eyeballs IPv4 fallback,
//!   - RFC 1624 incremental-checksum TCP `SYN`/`SYN-ACK` `MSS` clamping on TX and RX,
//!   - RFC 1035 DNS (`53`) and DoT/DoQ (`853`) egress allowlist enforcement,
//! - AEAD `ChaCha20-Poly1305` sealed frames (`seal_data_packet` / `open_data_packet`),
//!   1-RTT `BootHandshakeState` replay protection, piggybacked `InboundGrant` parsing,
//!   and hitless SA `epoch` rotation interoperating with `wytunnel_server --l3-tun`,
//! - `ClientLease` binary codec validation/persistence and Unix domain socket `/status` API.

use clap::{Arg, Command, value_parser};
use log::{debug, info, warn};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::time;
use wytunnel::mux::{
    self, FrameKind, TransportControlPayload, TransportRekeyPayload, decode_transport_control,
    decode_transport_rekey, encode_transport_control, encode_transport_rekey,
};
use wytunnel::transport::codec::{
    is_control_packet, open_control_packet, open_data_packet, seal_control_packet, seal_data_packet,
};
use wytunnel::transport::coordinator::BootHandshakeState;
use wytunnel::transport::crypto::{DirectionalKeys, PskMaterial, ReplayWindow, SessionKeyMaterial};
use wytunnel::transport::udp_obfs::{UdpObfsConfig, UdpObfsTransport};
use wytunnel::transport::{CipherMode, Direction, TransportKind};
use wytunnel_proto::{
    ClientLease, DnsVerdict, InboundGrant, clamp_tcp_mss_in_place, inner_l3_flow_hash,
    inspect_dns_egress, synthesize_icmpv6_admin_prohibited,
};

const DEFAULT_EDGE_TUN: &str = "wtedge0";
const DEFAULT_EDGE_MTU: u16 = 1380;
const MIN_EDGE_MTU: u16 = 1280;
const MAX_EDGE_MTU: u16 = 1420;
const TUN_BUF_LEN: usize = 2048;
const WIRE_BUF_LEN: usize = 2048;
const PING_INTERVAL: Duration = Duration::from_secs(2);
const REKEY_DRAIN_WINDOW: Duration = Duration::from_secs(3);

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;

const ICMP_ERR_MAX_PEERS: usize = 256;
const ICMP_ERR_BURST: u8 = 4;
const ICMP_ERR_REFILL_STEP: Duration = Duration::from_millis(100);

#[repr(C)]
struct IfreqFlags {
    ifr_name: [u8; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

/// Edge IPv6 / dual-stack enforcement profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeProfile {
    DualRequired,
    V4Strict,
}

impl EdgeProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DualRequired => "dual_required",
            Self::V4Strict => "v4_strict",
        }
    }

    pub fn parse_str(s: &str) -> io::Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "dual_required" => Ok(Self::DualRequired),
            "v4_strict" => Ok(Self::V4Strict),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid --profile '{other}' (expected dual_required|v4_strict)"),
            )),
        }
    }
}

/// Userspace RFC 7359 edge dataplane policy (enforced without `nftables`).
#[derive(Clone, Debug)]
pub struct EdgePolicy {
    pub profile: EdgeProfile,
    pub mtu: u16,
    pub client_ip: Ipv4Addr,
    pub client_ip6: Option<Ipv6Addr>,
    pub allow_dns_v4: Vec<Ipv4Addr>,
    pub allow_dns_v6: Vec<Ipv6Addr>,
    pub router_ip6: Ipv6Addr,
}

/// Atomic telemetry counters served via Unix socket `/status`.
#[derive(Debug, Default)]
pub struct EdgeCounters {
    pub active_epoch: AtomicU32,
    pub tx_packets: AtomicU64,
    pub rx_packets: AtomicU64,
    pub drops_spoof_src: AtomicU64,
    pub drops_v6_strict: AtomicU64,
    pub drops_dns: AtomicU64,
    pub icmpv6_admin_sent: AtomicU64,
    pub mss_clamped: AtomicU64,
    pub rekeys_completed: AtomicU64,
    pub replay_drops: AtomicU64,
    pub aead_drops: AtomicU64,
    pub peer_grant_pps: AtomicU64,
}

/// Bounded per-peer token bucket limiting synthetic ICMPv6 error feedback.
struct Icmpv6RateLimiter {
    buckets: HashMap<Ipv6Addr, (Instant, u8)>,
}

impl Icmpv6RateLimiter {
    fn new() -> Self {
        Self {
            buckets: HashMap::new(),
        }
    }

    fn allow(&mut self, peer: Ipv6Addr, now: Instant) -> bool {
        if !self.buckets.contains_key(&peer)
            && self.buckets.len() >= ICMP_ERR_MAX_PEERS
            && let Some(oldest) = self
                .buckets
                .iter()
                .min_by_key(|(_, (ts, _))| *ts)
                .map(|(ip, _)| *ip)
        {
            self.buckets.remove(&oldest);
        }
        let entry = self.buckets.entry(peer).or_insert((now, ICMP_ERR_BURST));
        let elapsed_ms = now.saturating_duration_since(entry.0).as_millis() as u64;
        let step_ms = ICMP_ERR_REFILL_STEP.as_millis() as u64;
        if elapsed_ms >= step_ms {
            let added = (elapsed_ms / step_ms).min(u64::from(ICMP_ERR_BURST)) as u8;
            entry.1 = entry.1.saturating_add(added).min(ICMP_ERR_BURST);
            entry.0 = now;
        }
        if entry.1 == 0 {
            return false;
        }
        entry.1 -= 1;
        true
    }
}

/// Result of processing one outbound L3 IP packet read from the edge TUN.
#[derive(Debug, PartialEq, Eq)]
pub enum OutboundAction {
    /// Sealed AEAD wire packet ready to send, tagged with deterministic flow hash.
    SendWire { flow_id: u32, frame: Vec<u8> },
    /// Synthetic local ICMPv6 error to inject immediately back into the edge TUN.
    InjectLocalIcmp(Vec<u8>),
    /// Packet dropped due to RFC 7359 hygiene, DNS allowlist, or unestablished crypto state.
    Drop,
}

/// Result of processing one inbound wire packet received from the remote tunnel server.
#[derive(Debug, PartialEq, Eq)]
pub enum InboundAction {
    /// Authenticated, MSS-clamped inner L3 packet ready to inject into the edge TUN.
    DeliverToTun(Vec<u8>),
    /// Control reply (e.g., `TransportConfirm` or `TransportRekeyAck`) to transmit immediately.
    SendControlReply(Vec<u8>),
    /// Handled silently or dropped (invalid MAC, replay, spoofed dst, etc.).
    None,
}

struct RxEpochSlot {
    dir_keys: DirectionalKeys,
    session: SessionKeyMaterial,
    replay: ReplayWindow,
    expires_at: Option<Instant>,
}

/// Pure-Rust stateful edge dataplane combining RFC 7359 hygiene with AEAD transport crypto.
pub struct EdgeDataplane {
    policy: EdgePolicy,
    psk: PskMaterial,
    transport: TransportKind,
    local_boot_id: [u8; 8],
    active_epoch: u32,
    tx_dir_keys: DirectionalKeys,
    tx_session: SessionKeyMaterial,
    tx_seq: u64,
    probe_seq: u32,
    handshake: BootHandshakeState,
    rx_cur: Option<RxEpochSlot>,
    rx_prev: Option<RxEpochSlot>,
    icmp_limiter: Icmpv6RateLimiter,
    counters: Arc<EdgeCounters>,
}

impl EdgeDataplane {
    pub fn new(
        policy: EdgePolicy,
        psk: PskMaterial,
        transport: TransportKind,
        local_boot_id: [u8; 8],
        counters: Arc<EdgeCounters>,
    ) -> Self {
        let tx_dir_keys = psk.derive_epoch_keys(Direction::ClientToServer, 0);
        let tx_session = psk.derive_epoch_session_key(Direction::ClientToServer, local_boot_id, 0);
        counters.active_epoch.store(0, Ordering::Relaxed);
        Self {
            policy,
            psk,
            transport,
            local_boot_id,
            active_epoch: 0,
            tx_dir_keys,
            tx_session,
            tx_seq: 1,
            probe_seq: 1,
            handshake: BootHandshakeState::new(Direction::ServerToClient, local_boot_id),
            rx_cur: None,
            rx_prev: None,
            icmp_limiter: Icmpv6RateLimiter::new(),
            counters,
        }
    }

    #[cfg(test)]
    pub fn active_epoch(&self) -> u32 {
        self.active_epoch
    }

    #[cfg(test)]
    pub fn peer_boot_id(&self) -> Option<[u8; 8]> {
        self.handshake.peer_boot_id
    }

    /// Installs peer boot identity and initializes epoch-0 RX slot (used after handshake
    /// confirmation or in deterministic loopback tests).
    pub fn install_peer_boot(&mut self, peer_boot_id: [u8; 8]) {
        if self.handshake.peer_boot_id == Some(peer_boot_id) && self.rx_cur.is_some() {
            return;
        }
        self.handshake.peer_boot_id = Some(peer_boot_id);
        let sess = self
            .psk
            .derive_epoch_session_key(Direction::ServerToClient, peer_boot_id, 0);
        self.handshake.peer_session_key = Some(sess.clone());
        self.handshake.replay.reset();
        self.active_epoch = 0;
        self.tx_dir_keys = self.psk.derive_epoch_keys(Direction::ClientToServer, 0);
        self.tx_session =
            self.psk
                .derive_epoch_session_key(Direction::ClientToServer, self.local_boot_id, 0);
        self.tx_seq = 1;
        self.rx_cur = Some(RxEpochSlot {
            dir_keys: self.psk.derive_epoch_keys(Direction::ServerToClient, 0),
            session: sess,
            replay: ReplayWindow::new(),
            expires_at: None,
        });
        self.rx_prev = None;
        self.counters.active_epoch.store(0, Ordering::Relaxed);
    }

    /// Rotates TX and RX crypto material hitlessly to `new_epoch`, keeping the prior RX epoch
    /// alive for `REKEY_DRAIN_WINDOW` so in-flight reordered packets decrypt with zero drops.
    pub fn rotate_to_epoch(&mut self, new_epoch: u32, now: Instant) -> bool {
        if new_epoch <= self.active_epoch {
            return false;
        }
        let Some(peer_boot) = self.handshake.peer_boot_id else {
            return false;
        };
        let mut old_rx = self.rx_cur.take();
        if let Some(ref mut prev) = old_rx {
            prev.expires_at = Some(now + REKEY_DRAIN_WINDOW);
        }
        self.rx_prev = old_rx;
        self.rx_cur = Some(RxEpochSlot {
            dir_keys: self
                .psk
                .derive_epoch_keys(Direction::ServerToClient, new_epoch),
            session: self.psk.derive_epoch_session_key(
                Direction::ServerToClient,
                peer_boot,
                new_epoch,
            ),
            replay: ReplayWindow::new(),
            expires_at: None,
        });
        self.active_epoch = new_epoch;
        self.tx_dir_keys = self
            .psk
            .derive_epoch_keys(Direction::ClientToServer, new_epoch);
        self.tx_session = self.psk.derive_epoch_session_key(
            Direction::ClientToServer,
            self.local_boot_id,
            new_epoch,
        );
        self.tx_seq = 1;
        self.counters
            .active_epoch
            .store(new_epoch, Ordering::Relaxed);
        self.counters
            .rekeys_completed
            .fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Builds a sealed `TransportPing` control packet for 1-RTT boot handshake / keepalive.
    pub fn build_transport_ping(&mut self) -> Option<Vec<u8>> {
        let probe_id = self.probe_seq;
        self.probe_seq = self.probe_seq.wrapping_add(1).max(1);
        let payload = TransportControlPayload {
            probe_id,
            tx_transport_id: self.transport.as_u8(),
            rx_transport_id: self.transport.as_u8(),
            boot_id: self.local_boot_id,
            challenge: 0,
            echoed_challenge: 0,
            timestamp_us: now_epoch_us(),
            inbound_grant: None,
        };
        let mux_frame = encode_transport_control(0, FrameKind::TransportPing, &payload);
        let base_c2s = self.psk.for_direction(Direction::ClientToServer);
        seal_control_packet(
            self.transport,
            CipherMode::ChaCha20Poly1305,
            base_c2s,
            &mux_frame,
        )
    }

    fn next_tx_seq(&mut self) -> u64 {
        let mut seq = self.tx_seq;
        if (seq as u32) == 0 {
            seq = seq.wrapping_add(1);
        }
        self.tx_seq = seq.wrapping_add(1);
        if (self.tx_seq as u32) == 0 {
            self.tx_seq = self.tx_seq.wrapping_add(1);
        }
        seq
    }

    /// Processes an outbound inner L3 IP packet read from the edge TUN interface.
    pub fn process_outbound_tun_packet(
        &mut self,
        mut pkt: Vec<u8>,
        now: Instant,
    ) -> OutboundAction {
        if pkt.len() < 20 {
            return OutboundAction::Drop;
        }
        match pkt[0] >> 4 {
            4 => {
                let ihl = usize::from(pkt[0] & 0x0f) * 4;
                let tot_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
                if ihl < 20 || tot_len < ihl || tot_len > pkt.len() {
                    return OutboundAction::Drop;
                }
                pkt.truncate(tot_len);
                let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
                if src_ip != self.policy.client_ip {
                    self.counters
                        .drops_spoof_src
                        .fetch_add(1, Ordering::Relaxed);
                    return OutboundAction::Drop;
                }
            }
            6 => {
                if pkt.len() < 40 {
                    return OutboundAction::Drop;
                }
                let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
                let tot_len = 40usize.saturating_add(payload_len);
                if tot_len > pkt.len() {
                    return OutboundAction::Drop;
                }
                pkt.truncate(tot_len);
                let Ok(src_bytes) = <[u8; 16]>::try_from(&pkt[8..24]) else {
                    return OutboundAction::Drop;
                };
                let src_ip6 = Ipv6Addr::from(src_bytes);
                if self.policy.profile == EdgeProfile::V4Strict {
                    self.counters
                        .drops_v6_strict
                        .fetch_add(1, Ordering::Relaxed);
                    if self.icmp_limiter.allow(src_ip6, now)
                        && let Some(icmp) =
                            synthesize_icmpv6_admin_prohibited(&pkt, self.policy.router_ip6)
                    {
                        self.counters
                            .icmpv6_admin_sent
                            .fetch_add(1, Ordering::Relaxed);
                        return OutboundAction::InjectLocalIcmp(icmp);
                    }
                    return OutboundAction::Drop;
                }
                if self.policy.client_ip6 != Some(src_ip6) {
                    self.counters
                        .drops_spoof_src
                        .fetch_add(1, Ordering::Relaxed);
                    return OutboundAction::Drop;
                }
            }
            _ => return OutboundAction::Drop,
        }

        // RFC 1035 DNS (53) and DoT/DoQ (853) egress allowlist enforcement.
        match inspect_dns_egress(&pkt, &self.policy.allow_dns_v4, &self.policy.allow_dns_v6) {
            DnsVerdict::BlockedRogueResolver | DnsVerdict::MalformedDns => {
                self.counters.drops_dns.fetch_add(1, Ordering::Relaxed);
                return OutboundAction::Drop;
            }
            DnsVerdict::NotDns | DnsVerdict::Allowed => {}
        }

        // RFC 1624 incremental-checksum TCP SYN/SYN-ACK MSS clamping.
        if clamp_tcp_mss_in_place(&mut pkt, self.policy.mtu) {
            self.counters.mss_clamped.fetch_add(1, Ordering::Relaxed);
        }

        let flow_id = inner_l3_flow_hash(&pkt);
        let mux_frame = mux::encode_with_headroom(0, flow_id, FrameKind::Data, &pkt);
        let seq = self.next_tx_seq();
        let Some(sealed) = seal_data_packet(
            self.transport,
            CipherMode::ChaCha20Poly1305,
            &self.tx_dir_keys,
            &self.tx_session,
            seq,
            &mux_frame,
        ) else {
            return OutboundAction::Drop;
        };
        self.counters.tx_packets.fetch_add(1, Ordering::Relaxed);
        OutboundAction::SendWire {
            flow_id,
            frame: sealed,
        }
    }

    /// Processes an inbound AEAD-sealed wire packet (control or data) from the remote server.
    pub fn process_inbound_wire_packet(&mut self, wire: &[u8], now: Instant) -> InboundAction {
        if is_control_packet(self.transport, wire) {
            return self.process_inbound_control(wire, now);
        }

        // Expire drained previous epoch once its drain window elapses.
        if let Some(ref prev) = self.rx_prev
            && prev.expires_at.is_some_and(|exp| now >= exp)
        {
            self.rx_prev = None;
        }

        let opened = if let Some(ref mut cur) = self.rx_cur {
            if let Some((seq, pt)) = open_data_packet(
                self.transport,
                CipherMode::ChaCha20Poly1305,
                &cur.dir_keys,
                &cur.session,
                wire,
            ) {
                if !cur.replay.check_and_accept(seq) {
                    self.counters.replay_drops.fetch_add(1, Ordering::Relaxed);
                    return InboundAction::None;
                }
                Some(pt)
            } else if let Some(ref mut prev) = self.rx_prev {
                if let Some((seq, pt)) = open_data_packet(
                    self.transport,
                    CipherMode::ChaCha20Poly1305,
                    &prev.dir_keys,
                    &prev.session,
                    wire,
                ) {
                    if !prev.replay.check_and_accept(seq) {
                        self.counters.replay_drops.fetch_add(1, Ordering::Relaxed);
                        return InboundAction::None;
                    }
                    Some(pt)
                } else {
                    self.counters.aead_drops.fetch_add(1, Ordering::Relaxed);
                    None
                }
            } else {
                self.counters.aead_drops.fetch_add(1, Ordering::Relaxed);
                None
            }
        } else {
            self.counters.aead_drops.fetch_add(1, Ordering::Relaxed);
            None
        };

        let Some(plaintext) = opened else {
            return InboundAction::None;
        };
        let Some(frame) = mux::decode(&plaintext) else {
            return InboundAction::None;
        };
        if frame.kind != FrameKind::Data || frame.payload.len() < 20 {
            return InboundAction::None;
        }

        let mut inner = frame.payload.to_vec();
        match inner[0] >> 4 {
            4 => {
                let dst_ip = Ipv4Addr::new(inner[16], inner[17], inner[18], inner[19]);
                if dst_ip != self.policy.client_ip {
                    self.counters
                        .drops_spoof_src
                        .fetch_add(1, Ordering::Relaxed);
                    return InboundAction::None;
                }
            }
            6 => {
                if inner.len() < 40 || self.policy.profile == EdgeProfile::V4Strict {
                    self.counters
                        .drops_v6_strict
                        .fetch_add(1, Ordering::Relaxed);
                    return InboundAction::None;
                }
                let Ok(dst_bytes) = <[u8; 16]>::try_from(&inner[24..40]) else {
                    return InboundAction::None;
                };
                if self.policy.client_ip6 != Some(Ipv6Addr::from(dst_bytes)) {
                    self.counters
                        .drops_spoof_src
                        .fetch_add(1, Ordering::Relaxed);
                    return InboundAction::None;
                }
            }
            _ => return InboundAction::None,
        }

        if clamp_tcp_mss_in_place(&mut inner, self.policy.mtu) {
            self.counters.mss_clamped.fetch_add(1, Ordering::Relaxed);
        }
        self.counters.rx_packets.fetch_add(1, Ordering::Relaxed);
        InboundAction::DeliverToTun(inner)
    }

    fn process_inbound_control(&mut self, wire: &[u8], now: Instant) -> InboundAction {
        let base_s2c = self.psk.for_direction(Direction::ServerToClient);
        let Some(pt) =
            open_control_packet(self.transport, CipherMode::ChaCha20Poly1305, base_s2c, wire)
        else {
            self.counters.aead_drops.fetch_add(1, Ordering::Relaxed);
            return InboundAction::None;
        };
        let Some(frame) = mux::decode(&pt) else {
            return InboundAction::None;
        };
        match frame.kind {
            FrameKind::TransportPong => {
                let Some(ctrl) = decode_transport_control(frame.payload) else {
                    return InboundAction::None;
                };
                if let Some(raw_grant) = ctrl.inbound_grant {
                    let grant = InboundGrant::from_be_bytes(raw_grant);
                    self.counters
                        .peer_grant_pps
                        .store(u64::from(grant.rate_pps), Ordering::Relaxed);
                }
                if self.handshake.peer_boot_id != Some(ctrl.boot_id) {
                    self.install_peer_boot(ctrl.boot_id);
                }
                if ctrl.challenge != 0 {
                    let confirm = TransportControlPayload {
                        probe_id: ctrl.probe_id,
                        tx_transport_id: self.transport.as_u8(),
                        rx_transport_id: self.transport.as_u8(),
                        boot_id: self.local_boot_id,
                        challenge: 0,
                        echoed_challenge: ctrl.challenge,
                        timestamp_us: now_epoch_us(),
                        inbound_grant: None,
                    };
                    let mux_c = encode_transport_control(0, FrameKind::TransportConfirm, &confirm);
                    let base_c2s = self.psk.for_direction(Direction::ClientToServer);
                    if let Some(sealed) = seal_control_packet(
                        self.transport,
                        CipherMode::ChaCha20Poly1305,
                        base_c2s,
                        &mux_c,
                    ) {
                        return InboundAction::SendControlReply(sealed);
                    }
                }
                InboundAction::None
            }
            FrameKind::TransportPing => {
                let Some(ctrl) = decode_transport_control(frame.payload) else {
                    return InboundAction::None;
                };
                let (chal, accepted, freshly) =
                    self.handshake.on_peer_ping_detailed(&self.psk, &ctrl);
                if freshly {
                    self.install_peer_boot(ctrl.boot_id);
                }
                let pong = TransportControlPayload {
                    probe_id: ctrl.probe_id,
                    tx_transport_id: self.transport.as_u8(),
                    rx_transport_id: self.transport.as_u8(),
                    boot_id: self.local_boot_id,
                    challenge: if accepted { 0 } else { chal },
                    echoed_challenge: ctrl.challenge,
                    timestamp_us: ctrl.timestamp_us,
                    inbound_grant: None,
                };
                let mux_p = encode_transport_control(0, FrameKind::TransportPong, &pong);
                let base_c2s = self.psk.for_direction(Direction::ClientToServer);
                if let Some(sealed) = seal_control_packet(
                    self.transport,
                    CipherMode::ChaCha20Poly1305,
                    base_c2s,
                    &mux_p,
                ) {
                    return InboundAction::SendControlReply(sealed);
                }
                InboundAction::None
            }
            FrameKind::TransportRekeyOffer => {
                let Some(offer) = decode_transport_rekey(frame.payload) else {
                    return InboundAction::None;
                };
                if self.handshake.peer_boot_id != Some(offer.boot_id) {
                    return InboundAction::None;
                }
                if offer.epoch > self.active_epoch {
                    self.rotate_to_epoch(offer.epoch, now);
                }
                let ack = TransportRekeyPayload {
                    epoch: self.active_epoch,
                    boot_id: self.local_boot_id,
                    nonce: offer.nonce,
                };
                let mux_a = encode_transport_rekey(0, FrameKind::TransportRekeyAck, &ack);
                let base_c2s = self.psk.for_direction(Direction::ClientToServer);
                if let Some(sealed) = seal_control_packet(
                    self.transport,
                    CipherMode::ChaCha20Poly1305,
                    base_c2s,
                    &mux_a,
                ) {
                    return InboundAction::SendControlReply(sealed);
                }
                InboundAction::None
            }
            _ => InboundAction::None,
        }
    }
}

/// Validates [`ClientLease`] policy version, expiration, MTU bounds, and non-unspecified IPv4.
pub fn validate_client_lease(lease: &ClientLease, now_unix: u64) -> io::Result<()> {
    if lease.ipv4.is_unspecified() || lease.ipv4.is_multicast() || lease.ipv4.is_broadcast() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid lease ipv4: {}", lease.ipv4),
        ));
    }
    if !(MIN_EDGE_MTU..=MAX_EDGE_MTU).contains(&lease.mtu) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "lease MTU {} out of supported bounds ({MIN_EDGE_MTU}..={MAX_EDGE_MTU})",
                lease.mtu
            ),
        ));
    }
    if lease.policy_version == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "lease policy_version must be >= 1",
        ));
    }
    if lease.expires_at_unix <= now_unix {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "lease expired (expires_at_unix={} <= now={now_unix})",
                lease.expires_at_unix
            ),
        ));
    }
    Ok(())
}

/// Persists a validated [`ClientLease`] either as raw binary (`ClientLease::encode()`) or JSON
/// (when the file extension is `.json`), using atomic temp-file rename.
pub fn write_lease_file(path: &Path, lease: &ClientLease) -> io::Result<()> {
    let encoded = lease.encode().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to encode ClientLease: {e}"),
        )
    })?;
    let bytes = if path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
    {
        let ip6 = lease
            .ipv6
            .map_or_else(|| "null".to_string(), |v6| format!("\"{v6}\""));
        let dns4: Vec<String> = lease.dns_v4.iter().map(|ip| format!("\"{ip}\"")).collect();
        let dns6: Vec<String> = lease.dns_v6.iter().map(|ip| format!("\"{ip}\"")).collect();
        let hex: String = encoded.iter().map(|b| format!("{b:02x}")).collect();
        format!(
            "{{\"ipv4\":\"{}\",\"ipv6\":{ip6},\"dnsV4\":[{}],\"dnsV6\":[{}],\"mtu\":{},\"policyVersion\":{},\"expiresAtUnix\":{},\"exitId\":\"{}\",\"binaryHex\":\"{hex}\"}}\n",
            lease.ipv4,
            dns4.join(","),
            dns6.join(","),
            lease.mtu,
            lease.policy_version,
            lease.expires_at_unix,
            lease.exit_id.replace('\\', "\\\\").replace('"', "\\\"")
        )
        .into_bytes()
    } else {
        encoded
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_file_name(format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("lease"),
        std::process::id()
    ));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

/// Reads and validates a binary [`ClientLease`] from disk.
pub fn read_binary_lease_file(path: &Path, now_unix: u64) -> io::Result<ClientLease> {
    let raw = std::fs::read(path)?;
    let lease = ClientLease::decode(&raw).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid binary ClientLease: {e}"),
        )
    })?;
    validate_client_lease(&lease, now_unix)?;
    Ok(lease)
}

fn parse_allow_dns_csv(csv: &str) -> io::Result<(Vec<Ipv4Addr>, Vec<Ipv6Addr>)> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for item in csv.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        match trimmed.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => v4.push(ip),
            Ok(IpAddr::V6(ip)) => v6.push(ip),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid IP in --allow-dns: '{trimmed}'"),
                ));
            }
        }
    }
    Ok((v4, v6))
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn now_epoch_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64
}

fn open_edge_tun_fd(requested_name: &str) -> io::Result<(OwnedFd, String)> {
    let raw_bytes = requested_name.as_bytes();
    if raw_bytes.is_empty() || raw_bytes.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid --tun name '{}' (1..{} bytes)",
                requested_name,
                libc::IFNAMSIZ - 1
            ),
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/net/tun")?;
    let mut ifr = IfreqFlags {
        ifr_name: [0u8; libc::IFNAMSIZ],
        ifr_flags: IFF_TUN | IFF_NO_PI,
        _pad: [0u8; 22],
    };
    ifr.ifr_name[..raw_bytes.len()].copy_from_slice(raw_bytes);
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, &mut ifr) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let nul = ifr
        .ifr_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(ifr.ifr_name.len());
    let actual_name = String::from_utf8_lossy(&ifr.ifr_name[..nul]).into_owned();
    Ok((OwnedFd::from(file), actual_name))
}

fn render_status_json(
    transport: TransportKind,
    policy: &EdgePolicy,
    counters: &EdgeCounters,
) -> String {
    let ip6 = policy
        .client_ip6
        .map_or_else(|| "null".to_string(), |v6| format!("\"{v6}\""));
    format!(
        "{{\"version\":\"{}\",\"mode\":\"edge\",\"transport\":\"{}\",\"mtu\":{},\"profile\":\"{}\",\"clientIp\":\"{}\",\"clientIp6\":{ip6},\"activeEpoch\":{},\"txPackets\":{},\"rxPackets\":{},\"dropsSpoofSrc\":{},\"dropsV6Strict\":{},\"dropsDns\":{},\"icmpv6AdminSent\":{},\"mssClamped\":{},\"rekeysCompleted\":{},\"replayDrops\":{},\"aeadDrops\":{},\"peerGrantPps\":{},\"rawSocketFds\":0}}",
        env!("CARGO_PKG_VERSION"),
        transport.as_str(),
        policy.mtu,
        policy.profile.as_str(),
        policy.client_ip,
        counters.active_epoch.load(Ordering::Relaxed),
        counters.tx_packets.load(Ordering::Relaxed),
        counters.rx_packets.load(Ordering::Relaxed),
        counters.drops_spoof_src.load(Ordering::Relaxed),
        counters.drops_v6_strict.load(Ordering::Relaxed),
        counters.drops_dns.load(Ordering::Relaxed),
        counters.icmpv6_admin_sent.load(Ordering::Relaxed),
        counters.mss_clamped.load(Ordering::Relaxed),
        counters.rekeys_completed.load(Ordering::Relaxed),
        counters.replay_drops.load(Ordering::Relaxed),
        counters.aead_drops.load(Ordering::Relaxed),
        counters.peer_grant_pps.load(Ordering::Relaxed),
    )
}

async fn handle_status_client(
    mut stream: UnixStream,
    transport: TransportKind,
    policy: EdgePolicy,
    counters: Arc<EdgeCounters>,
) {
    let mut buf = [0u8; 1024];
    let _ = time::timeout(Duration::from_secs(1), stream.read(&mut buf)).await;
    let body = render_status_json(transport, &policy, &counters);
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn spawn_status_server(
    sock_path: PathBuf,
    transport: TransportKind,
    policy: EdgePolicy,
    counters: Arc<EdgeCounters>,
) -> io::Result<tokio::task::JoinHandle<()>> {
    if sock_path.exists() {
        let _ = std::fs::remove_file(&sock_path);
    }
    if let Some(parent) = sock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(&sock_path)?;
    Ok(tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let pol = policy.clone();
                    let ctr = counters.clone();
                    tokio::spawn(handle_status_client(stream, transport, pol, ctr));
                }
                Err(e) => {
                    warn!("Edge status socket accept error: {e}");
                    time::sleep(Duration::from_millis(25)).await;
                }
            }
        }
    }))
}

async fn write_tun_nonblocking(tun: &AsyncFd<OwnedFd>, pkt: &[u8]) {
    if let Ok(mut guard) = tun.writable().await {
        let mut slice = pkt;
        let _ = guard.try_io(|inner| {
            let fd = inner.get_ref().as_raw_fd();
            let rc = unsafe { libc::write(fd, slice.as_ptr().cast::<libc::c_void>(), slice.len()) };
            if rc < 0 {
                Err(io::Error::last_os_error())
            } else {
                slice = &slice[rc as usize..];
                Ok(rc as usize)
            }
        });
    }
}

async fn read_tun_packet(tun: &AsyncFd<OwnedFd>, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let mut guard = tun.readable().await?;
        match guard.try_io(|inner| {
            let fd = inner.get_ref().as_raw_fd();
            let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
            if rc < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(rc as usize)
            }
        }) {
            Ok(result) => return result,
            Err(_would_block) => continue,
        }
    }
}

async fn run_udp_edge_loop(
    tun: AsyncFd<OwnedFd>,
    udp: Arc<UdpObfsTransport>,
    mut dp: EdgeDataplane,
) -> io::Result<()> {
    let (rx_tx, mut rx_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
    for idx in 0..udp.socket_count() {
        let sock = udp.clone();
        let tx = rx_tx.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; WIRE_BUF_LEN];
            loop {
                match sock.recv_from_index(idx, &mut buf).await {
                    Ok((n, _peer)) if n > 0 => {
                        if tx.try_send(buf[..n].to_vec()).is_err() {
                            debug!("Edge UDP RX channel saturated; dropping datagram");
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        warn!("Edge UDP RX socket {idx} error: {e}");
                        time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        });
    }
    drop(rx_tx);

    // Trigger immediate 1-RTT boot handshake.
    if let Some(ping) = dp.build_transport_ping() {
        let _ = udp.send_packet(&ping).await;
    }

    let mut ping_tick = time::interval(PING_INTERVAL);
    ping_tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let mut tun_buf = [0u8; TUN_BUF_LEN];

    loop {
        tokio::select! {
            res = read_tun_packet(&tun, &mut tun_buf) => {
                let n = res?;
                if n == 0 {
                    continue;
                }
                match dp.process_outbound_tun_packet(tun_buf[..n].to_vec(), Instant::now()) {
                    OutboundAction::SendWire { flow_id, frame } => {
                        let _ = udp.try_send_packet_for_flow(flow_id, &frame);
                    }
                    OutboundAction::InjectLocalIcmp(icmp) => {
                        write_tun_nonblocking(&tun, &icmp).await;
                    }
                    OutboundAction::Drop => {}
                }
            }
            maybe_wire = rx_rx.recv() => {
                let Some(wire) = maybe_wire else {
                    break;
                };
                match dp.process_inbound_wire_packet(&wire, Instant::now()) {
                    InboundAction::DeliverToTun(pkt) => {
                        write_tun_nonblocking(&tun, &pkt).await;
                    }
                    InboundAction::SendControlReply(reply) => {
                        let _ = udp.try_send_packet(&reply);
                    }
                    InboundAction::None => {}
                }
            }
            _ = ping_tick.tick() => {
                if let Some(ping) = dp.build_transport_ping() {
                    let _ = udp.try_send_packet(&ping);
                }
            }
        }
    }
    Ok(())
}

async fn write_len_prefixed(stream: &mut TcpStream, frame: &[u8]) -> io::Result<()> {
    let len = u16::try_from(frame.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame exceeds u16 length prefix",
        )
    })?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(frame).await
}

async fn read_len_prefixed(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    let len = usize::from(u16::from_be_bytes(hdr));
    if len == 0 || len > WIRE_BUF_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid framed faketcp length: {len}"),
        ));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn run_unprivileged_faketcp_edge_loop(
    tun: AsyncFd<OwnedFd>,
    remote: SocketAddr,
    mut dp: EdgeDataplane,
) -> io::Result<()> {
    let mut stream = TcpStream::connect(remote).await?;
    let _ = stream.set_nodelay(true);
    if let Some(ping) = dp.build_transport_ping() {
        write_len_prefixed(&mut stream, &ping).await?;
    }

    let mut ping_tick = time::interval(PING_INTERVAL);
    ping_tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let mut tun_buf = [0u8; TUN_BUF_LEN];

    loop {
        tokio::select! {
            res = read_tun_packet(&tun, &mut tun_buf) => {
                let n = res?;
                if n == 0 {
                    continue;
                }
                match dp.process_outbound_tun_packet(tun_buf[..n].to_vec(), Instant::now()) {
                    OutboundAction::SendWire { frame, .. } => {
                        write_len_prefixed(&mut stream, &frame).await?;
                    }
                    OutboundAction::InjectLocalIcmp(icmp) => {
                        write_tun_nonblocking(&tun, &icmp).await;
                    }
                    OutboundAction::Drop => {}
                }
            }
            wire_res = read_len_prefixed(&mut stream) => {
                let wire = wire_res?;
                match dp.process_inbound_wire_packet(&wire, Instant::now()) {
                    InboundAction::DeliverToTun(pkt) => {
                        write_tun_nonblocking(&tun, &pkt).await;
                    }
                    InboundAction::SendControlReply(reply) => {
                        write_len_prefixed(&mut stream, &reply).await?;
                    }
                    InboundAction::None => {}
                }
            }
            _ = ping_tick.tick() => {
                if let Some(ping) = dp.build_transport_ping() {
                    write_len_prefixed(&mut stream, &ping).await?;
                }
            }
        }
    }
}

#[tokio::main]
async fn main() -> io::Result<()> {
    pretty_env_logger::init();
    let matches = Command::new("wytunnel_edge")
        .about("WyTunnel unprivileged single-hop L3 overlay edge client with userspace RFC 7359 engine")
        .arg(
            Arg::new("transport")
                .long("transport")
                .required(false)
                .value_parser(["udp", "faketcp"])
                .default_value("udp")
                .help("Unprivileged edge transport mode (udp|faketcp; zero SOCK_RAW)"),
        )
        .arg(
            Arg::new("udp_pool_ports")
                .long("udp-pool-ports")
                .required(false)
                .value_parser(value_parser!(u8).range(1..=16))
                .default_value("1")
                .help("Number of client ephemeral UDP ports for flow striping (1..=16)"),
        )
        .arg(
            Arg::new("remote")
                .long("remote")
                .required(true)
                .value_name("ADDR:PORT")
                .help("Remote WyTunnel server socket address"),
        )
        .arg(
            Arg::new("bind_ip")
                .long("bind-ip")
                .required(false)
                .value_name("IP")
                .help("Optional local bind IP for outbound UDP sockets"),
        )
        .arg(
            Arg::new("psk")
                .long("psk")
                .required(false)
                .value_name("HEX_OR_BASE64")
                .conflicts_with("psk_file")
                .help("32-byte pre-shared key (64 hex chars or base64)"),
        )
        .arg(
            Arg::new("psk_file")
                .long("psk-file")
                .required(false)
                .value_name("PATH")
                .conflicts_with("psk")
                .help("Path to 0600 file containing the 32-byte pre-shared key"),
        )
        .arg(
            Arg::new("tun")
                .long("tun")
                .required(false)
                .default_value(DEFAULT_EDGE_TUN)
                .value_name("NAME")
                .help("Edge TUN interface name (default: wtedge0)"),
        )
        .arg(
            Arg::new("mtu")
                .long("mtu")
                .required(false)
                .value_parser(value_parser!(u16).range(1280..=1420))
                .default_value("1380")
                .help("Single-encapsulation inner L3 MTU (default: 1380, range: 1280..=1420)"),
        )
        .arg(
            Arg::new("profile")
                .long("profile")
                .required(false)
                .value_parser(["dual_required", "v4_strict"])
                .default_value("dual_required")
                .help("IPv6 hygiene profile (dual_required|v4_strict)"),
        )
        .arg(
            Arg::new("client_ip")
                .long("client-ip")
                .required(false)
                .value_name("IPV4")
                .help("Assigned client inner IPv4 /32 address"),
        )
        .arg(
            Arg::new("client_ip6")
                .long("client-ip6")
                .required(false)
                .value_name("IPV6")
                .help("Assigned client inner IPv6 /128 address (for dual_required)"),
        )
        .arg(
            Arg::new("allow_dns")
                .long("allow-dns")
                .required(false)
                .value_name("CSV")
                .help("Optional comma-separated IPv4/IPv6 DNS/DoT resolver allowlist"),
        )
        .arg(
            Arg::new("status_sock")
                .long("status-sock")
                .required(false)
                .value_name("PATH")
                .help("Optional Unix domain socket path for HTTP/JSON /status telemetry"),
        )
        .arg(
            Arg::new("lease_file")
                .long("lease-file")
                .required(false)
                .value_name("PATH")
                .help("Optional path to persist validated ClientLease (.json or binary)"),
        )
        .arg(
            Arg::new("exit_id")
                .long("exit-id")
                .required(false)
                .default_value("edge-primary")
                .value_name("ID")
                .help("Logical exit identifier recorded in ClientLease"),
        )
        .arg(
            Arg::new("policy_version")
                .long("policy-version")
                .required(false)
                .value_parser(value_parser!(u64).range(1..))
                .default_value("1")
                .help("Policy version recorded in ClientLease"),
        )
        .arg(
            Arg::new("lease_ttl_secs")
                .long("lease-ttl-secs")
                .required(false)
                .value_parser(value_parser!(u64).range(60..=604_800))
                .default_value("3600")
                .help("ClientLease TTL in seconds"),
        )
        .get_matches();

    let transport = match matches
        .get_one::<String>("transport")
        .map(String::as_str)
        .unwrap_or("udp")
    {
        "faketcp" => TransportKind::Faketcp,
        _ => TransportKind::Udp,
    };
    let udp_pool_ports = *matches.get_one::<u8>("udp_pool_ports").unwrap_or(&1);
    let remote: SocketAddr = matches
        .get_one::<String>("remote")
        .expect("required")
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid --remote ADDR:PORT"))?;
    let bind_ip = match matches.get_one::<String>("bind_ip") {
        Some(s) => Some(s.parse::<IpAddr>().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid --bind-ip address")
        })?),
        None => None,
    };
    let psk = if let Some(raw) = matches.get_one::<String>("psk") {
        PskMaterial::parse_str(raw)?
    } else if let Some(path) = matches.get_one::<String>("psk_file") {
        PskMaterial::from_file(Path::new(path))?
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "either --psk or --psk-file is required",
        ));
    };

    let tun_name = matches
        .get_one::<String>("tun")
        .map(String::as_str)
        .unwrap_or(DEFAULT_EDGE_TUN);
    let mtu = *matches.get_one::<u16>("mtu").unwrap_or(&DEFAULT_EDGE_MTU);
    let profile = EdgeProfile::parse_str(
        matches
            .get_one::<String>("profile")
            .map(String::as_str)
            .unwrap_or("dual_required"),
    )?;
    let now_unix = now_epoch_secs();
    let lease_file_arg = matches.get_one::<String>("lease_file").map(PathBuf::from);
    let (lease, client_ip, allow_dns_v4, allow_dns_v6, mtu) =
        if let Some(client_ip_str) = matches.get_one::<String>("client_ip") {
            let client_ip: Ipv4Addr = client_ip_str
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid --client-ip"))?;
            let client_ip6 = match matches.get_one::<String>("client_ip6") {
                Some(s) => Some(s.parse::<Ipv6Addr>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid --client-ip6")
                })?),
                None => None,
            };
            let (allow_dns_v4, allow_dns_v6) = match matches.get_one::<String>("allow_dns") {
                Some(csv) => parse_allow_dns_csv(csv)?,
                None => (Vec::new(), Vec::new()),
            };
            let lease = ClientLease {
                ipv4: client_ip,
                ipv6: if profile == EdgeProfile::V4Strict {
                    None
                } else {
                    client_ip6
                },
                dns_v4: allow_dns_v4.clone(),
                dns_v6: allow_dns_v6.clone(),
                mtu,
                policy_version: *matches.get_one::<u64>("policy_version").unwrap_or(&1),
                expires_at_unix: now_unix
                    .saturating_add(*matches.get_one::<u64>("lease_ttl_secs").unwrap_or(&3600)),
                exit_id: matches
                    .get_one::<String>("exit_id")
                    .cloned()
                    .unwrap_or_else(|| "edge-primary".to_string()),
            };
            validate_client_lease(&lease, now_unix)?;
            if let Some(ref lp) = lease_file_arg {
                write_lease_file(lp, &lease)?;
            }
            (lease, client_ip, allow_dns_v4, allow_dns_v6, mtu)
        } else if let Some(ref lp) = lease_file_arg {
            let mut loaded = read_binary_lease_file(lp, now_unix)?;
            if profile == EdgeProfile::V4Strict {
                loaded.ipv6 = None;
            }
            let ip = loaded.ipv4;
            let d4 = loaded.dns_v4.clone();
            let d6 = loaded.dns_v6.clone();
            let lm = loaded.mtu;
            (loaded, ip, d4, d6, lm)
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "either --client-ip <IPV4> or an existing binary --lease-file <PATH> is required",
            ));
        };

    let policy = EdgePolicy {
        profile,
        mtu,
        client_ip,
        client_ip6: lease.ipv6,
        allow_dns_v4,
        allow_dns_v6,
        router_ip6: Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
    };
    let counters = Arc::new(EdgeCounters::default());

    if let Some(sock_path) = matches.get_one::<String>("status_sock") {
        drop(spawn_status_server(
            PathBuf::from(sock_path),
            transport,
            policy.clone(),
            counters.clone(),
        )?);
    }

    let (tun_fd, actual_tun) = open_edge_tun_fd(tun_name)?;
    // SAFETY: `tun_fd` is an exclusively owned, non-blocking `/dev/net/tun` file descriptor.
    let async_tun = unsafe { AsyncFd::register(tun_fd) }?;
    let local_boot_id = rand::random::<[u8; 8]>();
    let dp = EdgeDataplane::new(policy.clone(), psk, transport, local_boot_id, counters);

    info!(
        "WyTunnel edge ready: tun={actual_tun} transport={} remote={remote} mtu={mtu} profile={} client_ip={client_ip} raw_sockets=0",
        transport.as_str(),
        profile.as_str(),
    );

    match transport {
        TransportKind::Udp => {
            let udp = Arc::new(UdpObfsTransport::open(UdpObfsConfig::for_client_pooled(
                remote,
                bind_ip,
                None,
                udp_pool_ports,
            ))?);
            run_udp_edge_loop(async_tun, udp, dp).await
        }
        TransportKind::Faketcp => run_unprivileged_faketcp_edge_loop(async_tun, remote, dp).await,
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wytunnel_proto::internet_checksum;

    fn test_psk() -> PskMaterial {
        PskMaterial::from_bytes([0x5a; 32])
    }

    fn make_ipv4_udp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let tot_len = 20 + udp_len;
        let mut pkt = vec![0u8; usize::from(tot_len)];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&tot_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let csum = internet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        pkt
    }

    fn make_ipv6_udp(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let mut pkt = vec![0u8; 40 + usize::from(udp_len)];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
        pkt[6] = 17;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..42].copy_from_slice(&sport.to_be_bytes());
        pkt[42..44].copy_from_slice(&dport.to_be_bytes());
        pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());
        pkt[48..].copy_from_slice(payload);
        pkt
    }

    fn make_ipv4_tcp_syn(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        mss: u16,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 44]; // 20B IPv4 + 24B TCP (with 4B MSS option)
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&44u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_csum = internet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[32] = 6 << 4; // 24-byte TCP header
        pkt[33] = 0x02; // SYN
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        pkt[40] = 2; // Kind: MSS
        pkt[41] = 4; // Len: 4
        pkt[42..44].copy_from_slice(&mss.to_be_bytes());

        let tcp_csum = ipv4_tcp_checksum(src, dst, &pkt[20..]);
        pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
        pkt
    }

    fn ipv4_tcp_checksum(src: Ipv4Addr, dst: Ipv4Addr, tcp: &[u8]) -> u16 {
        let mut pseudo = Vec::with_capacity(12 + tcp.len());
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(tcp);
        internet_checksum(&pseudo)
    }

    fn make_ipv6_tcp_syn(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        sport: u16,
        dport: u16,
        mss: u16,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 64]; // 40B IPv6 + 24B TCP
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&24u16.to_be_bytes());
        pkt[6] = 6;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());

        pkt[40..42].copy_from_slice(&sport.to_be_bytes());
        pkt[42..44].copy_from_slice(&dport.to_be_bytes());
        pkt[52] = 6 << 4;
        pkt[53] = 0x02;
        pkt[54..56].copy_from_slice(&65535u16.to_be_bytes());
        pkt[60] = 2;
        pkt[61] = 4;
        pkt[62..64].copy_from_slice(&mss.to_be_bytes());
        pkt
    }

    fn make_dns_query_payload() -> Vec<u8> {
        let mut q = vec![0u8; 16];
        q[0..2].copy_from_slice(&0x1234u16.to_be_bytes()); // ID
        q[2..4].copy_from_slice(&0x0100u16.to_be_bytes()); // standard query
        q[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        q
    }

    #[test]
    fn drops_spoofed_ipv4_and_ipv6_sources_and_allows_exact_client_ips() {
        let client_v4 = Ipv4Addr::new(10, 240, 1, 10);
        let client_v6: Ipv6Addr = "fd00:1234::10".parse().unwrap();
        let ctr = Arc::new(EdgeCounters::default());
        let mut dp = EdgeDataplane::new(
            EdgePolicy {
                profile: EdgeProfile::DualRequired,
                mtu: 1380,
                client_ip: client_v4,
                client_ip6: Some(client_v6),
                allow_dns_v4: vec![],
                allow_dns_v6: vec![],
                router_ip6: "fd00::1".parse().unwrap(),
            },
            test_psk(),
            TransportKind::Udp,
            [1u8; 8],
            ctr.clone(),
        );
        let now = Instant::now();

        // Adjacent/spoofed IPv4 source -> dropped!
        let spoof_v4 = make_ipv4_udp(
            Ipv4Addr::new(10, 240, 1, 11),
            Ipv4Addr::new(1, 1, 1, 1),
            1234,
            443,
            b"hi",
        );
        assert_eq!(
            dp.process_outbound_tun_packet(spoof_v4, now),
            OutboundAction::Drop
        );

        // Adjacent/spoofed IPv6 source -> dropped!
        let spoof_v6 = make_ipv6_udp(
            "fd00:1234::11".parse().unwrap(),
            "2606:4700::1".parse().unwrap(),
            1234,
            443,
            b"hi",
        );
        assert_eq!(
            dp.process_outbound_tun_packet(spoof_v6, now),
            OutboundAction::Drop
        );
        assert_eq!(ctr.drops_spoof_src.load(Ordering::Relaxed), 2);

        // Exact client /32 and /128 -> sealed and forwarded!
        let ok_v4 = make_ipv4_udp(client_v4, Ipv4Addr::new(1, 1, 1, 1), 1234, 443, b"ok4");
        assert!(matches!(
            dp.process_outbound_tun_packet(ok_v4, now),
            OutboundAction::SendWire { .. }
        ));
        let ok_v6 = make_ipv6_udp(
            client_v6,
            "2606:4700::1".parse().unwrap(),
            1234,
            443,
            b"ok6",
        );
        assert!(matches!(
            dp.process_outbound_tun_packet(ok_v6, now),
            OutboundAction::SendWire { .. }
        ));
        assert_eq!(ctr.tx_packets.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn v4_strict_blocks_all_ipv6_and_synthesizes_rate_limited_icmpv6_admin_prohibited() {
        let client_v4 = Ipv4Addr::new(10, 240, 1, 10);
        let src_v6: Ipv6Addr = "fd00:1234::10".parse().unwrap();
        let ctr = Arc::new(EdgeCounters::default());
        let mut dp = EdgeDataplane::new(
            EdgePolicy {
                profile: EdgeProfile::V4Strict,
                mtu: 1380,
                client_ip: client_v4,
                client_ip6: None,
                allow_dns_v4: vec![],
                allow_dns_v6: vec![],
                router_ip6: "fd00::1".parse().unwrap(),
            },
            test_psk(),
            TransportKind::Udp,
            [2u8; 8],
            ctr.clone(),
        );
        let now = Instant::now();
        let v6_pkt = make_ipv6_udp(src_v6, "2606:4700::1".parse().unwrap(), 5000, 443, b"leak");

        // Burst of 4 -> immediate ICMPv6 Type 1 Code 1 (Admin Prohibited) back to src_v6!
        for _ in 0..ICMP_ERR_BURST {
            match dp.process_outbound_tun_packet(v6_pkt.clone(), now) {
                OutboundAction::InjectLocalIcmp(icmp) => {
                    assert_eq!(icmp[0] >> 4, 6);
                    assert_eq!(icmp[6], 58); // ICMPv6
                    assert_eq!(icmp[40], 1); // Destination Unreachable
                    assert_eq!(icmp[41], 1); // Administratively Prohibited
                    assert_eq!(&icmp[24..40], &src_v6.octets());
                }
                other => panic!("expected InjectLocalIcmp, got {other:?}"),
            }
        }
        // 5th packet at same instant is rate-limited to silent Drop (never leaked to wire!).
        assert_eq!(
            dp.process_outbound_tun_packet(v6_pkt, now),
            OutboundAction::Drop
        );
        assert_eq!(ctr.drops_v6_strict.load(Ordering::Relaxed), 5);
        assert_eq!(ctr.icmpv6_admin_sent.load(Ordering::Relaxed), 4);
        assert_eq!(ctr.tx_packets.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn blocks_rogue_dns_53_and_dot_853_and_allows_configured_resolvers() {
        let client_v4 = Ipv4Addr::new(10, 240, 1, 10);
        let allowed_dns = Ipv4Addr::new(1, 1, 1, 1);
        let rogue_dns = Ipv4Addr::new(8, 8, 8, 8);
        let ctr = Arc::new(EdgeCounters::default());
        let mut dp = EdgeDataplane::new(
            EdgePolicy {
                profile: EdgeProfile::DualRequired,
                mtu: 1380,
                client_ip: client_v4,
                client_ip6: None,
                allow_dns_v4: vec![allowed_dns],
                allow_dns_v6: vec![],
                router_ip6: "fd00::1".parse().unwrap(),
            },
            test_psk(),
            TransportKind::Udp,
            [3u8; 8],
            ctr.clone(),
        );
        let now = Instant::now();
        let dns_q = make_dns_query_payload();

        // Rogue UDP/53 -> blocked!
        let bad_53 = make_ipv4_udp(client_v4, rogue_dns, 54321, 53, &dns_q);
        assert_eq!(
            dp.process_outbound_tun_packet(bad_53, now),
            OutboundAction::Drop
        );

        // Rogue TCP/853 (DoT) -> blocked!
        let bad_dot = make_ipv4_tcp_syn(client_v4, rogue_dns, 54322, 853, 1460);
        assert_eq!(
            dp.process_outbound_tun_packet(bad_dot, now),
            OutboundAction::Drop
        );
        assert_eq!(ctr.drops_dns.load(Ordering::Relaxed), 2);

        // Allowed UDP/53 -> forwarded!
        let ok_53 = make_ipv4_udp(client_v4, allowed_dns, 54321, 53, &dns_q);
        assert!(matches!(
            dp.process_outbound_tun_packet(ok_53, now),
            OutboundAction::SendWire { .. }
        ));
        // Allowed TCP/853 -> forwarded!
        let ok_dot = make_ipv4_tcp_syn(client_v4, allowed_dns, 54323, 853, 1460);
        assert!(matches!(
            dp.process_outbound_tun_packet(ok_dot, now),
            OutboundAction::SendWire { .. }
        ));
        assert_eq!(ctr.tx_packets.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn clamps_tcp_syn_and_syn_ack_mss_in_place_at_mtu_1380() {
        let client_v4 = Ipv4Addr::new(10, 240, 1, 10);
        let client_v6: Ipv6Addr = "fd00:1234::10".parse().unwrap();
        let psk = test_psk();
        let client_boot = [4u8; 8];
        let ctr = Arc::new(EdgeCounters::default());
        let mut dp = EdgeDataplane::new(
            EdgePolicy {
                profile: EdgeProfile::DualRequired,
                mtu: 1380,
                client_ip: client_v4,
                client_ip6: Some(client_v6),
                allow_dns_v4: vec![],
                allow_dns_v6: vec![],
                router_ip6: "fd00::1".parse().unwrap(),
            },
            psk.clone(),
            TransportKind::Udp,
            client_boot,
            ctr.clone(),
        );
        let now = Instant::now();

        // IPv4 SYN with MSS 1460 -> clamped to 1380 - 40 = 1340 with valid RFC 1624 TCP checksum.
        let syn4 = make_ipv4_tcp_syn(client_v4, Ipv4Addr::new(93, 184, 216, 34), 40000, 443, 1460);
        let OutboundAction::SendWire { frame: wire4, .. } =
            dp.process_outbound_tun_packet(syn4, now)
        else {
            panic!("expected SendWire for IPv4 SYN");
        };
        let srv_dir = psk.derive_epoch_keys(Direction::ClientToServer, 0);
        let srv_sess = psk.derive_epoch_session_key(Direction::ClientToServer, client_boot, 0);
        let (_, plain4) = open_data_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            &srv_dir,
            &srv_sess,
            &wire4,
        )
        .unwrap();
        let decoded4 = mux::decode(&plain4).unwrap();
        assert_eq!(
            u16::from_be_bytes([decoded4.payload[42], decoded4.payload[43]]),
            1340
        );
        assert_eq!(
            ipv4_tcp_checksum(
                client_v4,
                Ipv4Addr::new(93, 184, 216, 34),
                &decoded4.payload[20..]
            ),
            0,
            "RFC 1624 clamped IPv4 TCP checksum must verify to 0"
        );

        // IPv6 SYN with MSS 1440 -> clamped to 1380 - 60 = 1320.
        let syn6 = make_ipv6_tcp_syn(client_v6, "2606:4700::1".parse().unwrap(), 40001, 443, 1440);
        let OutboundAction::SendWire { frame: wire6, .. } =
            dp.process_outbound_tun_packet(syn6, now)
        else {
            panic!("expected SendWire for IPv6 SYN");
        };
        let (_, plain6) = open_data_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            &srv_dir,
            &srv_sess,
            &wire6,
        )
        .unwrap();
        let decoded6 = mux::decode(&plain6).unwrap();
        assert_eq!(
            u16::from_be_bytes([decoded6.payload[62], decoded6.payload[63]]),
            1320
        );
        assert_eq!(ctr.mss_clamped.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn client_lease_encode_decode_and_validation_enforces_mtu_and_expiry() {
        let dir = std::env::temp_dir().join(format!("wt_edge_lease_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let now = now_epoch_secs();
        let lease = ClientLease {
            ipv4: Ipv4Addr::new(10, 240, 2, 7),
            ipv6: Some("fd00:51::7".parse().unwrap()),
            dns_v4: vec![Ipv4Addr::new(1, 1, 1, 1)],
            dns_v6: vec!["2606:4700:4700::1111".parse().unwrap()],
            mtu: 1380,
            policy_version: 5,
            expires_at_unix: now + 3600,
            exit_id: "exit-edge-1".to_string(),
        };
        validate_client_lease(&lease, now).unwrap();

        let bin_path = dir.join("client.lease");
        write_lease_file(&bin_path, &lease).unwrap();
        let loaded = read_binary_lease_file(&bin_path, now).unwrap();
        assert_eq!(loaded, lease);

        let json_path = dir.join("client.json");
        write_lease_file(&json_path, &lease).unwrap();
        let json_text = std::fs::read_to_string(&json_path).unwrap();
        assert!(json_text.contains("\"mtu\":1380"));
        assert!(json_text.contains("\"exitId\":\"exit-edge-1\""));

        // Invalid MTU (> 1420) rejected.
        let mut bad_mtu = lease.clone();
        bad_mtu.mtu = 1500;
        assert!(validate_client_lease(&bad_mtu, now).is_err());

        // Expired lease rejected.
        let mut expired = lease;
        expired.expires_at_unix = now.saturating_sub(1);
        assert!(validate_client_lease(&expired, now).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn aead_loopback_between_edge_dataplane_and_server_crypto_with_replay_and_rekey() {
        let client_v4 = Ipv4Addr::new(10, 240, 3, 20);
        let psk = test_psk();
        let client_boot = [0x11u8; 8];
        let server_boot = [0x22u8; 8];
        let ctr = Arc::new(EdgeCounters::default());
        let mut dp = EdgeDataplane::new(
            EdgePolicy {
                profile: EdgeProfile::DualRequired,
                mtu: 1380,
                client_ip: client_v4,
                client_ip6: None,
                allow_dns_v4: vec![],
                allow_dns_v6: vec![],
                router_ip6: "fd00::1".parse().unwrap(),
            },
            psk.clone(),
            TransportKind::Udp,
            client_boot,
            ctr.clone(),
        );
        let now = Instant::now();

        // 1. Server responds to client's TransportPing with TransportPong (carrying challenge + InboundGrant).
        let ping_wire = dp.build_transport_ping().unwrap();
        let ping_plain = open_control_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            psk.for_direction(Direction::ClientToServer),
            &ping_wire,
        )
        .unwrap();
        let ping_mux = mux::decode(&ping_plain).unwrap();
        assert_eq!(ping_mux.kind, FrameKind::TransportPing);

        let grant = InboundGrant {
            rate_pps: 4200,
            window_pkts: 64,
        };
        let pong = TransportControlPayload {
            probe_id: 1,
            tx_transport_id: TransportKind::Udp.as_u8(),
            rx_transport_id: TransportKind::Udp.as_u8(),
            boot_id: server_boot,
            challenge: 0xdead_beef_cafe_0001,
            echoed_challenge: 0,
            timestamp_us: now_epoch_us(),
            inbound_grant: Some(grant.to_be_bytes()),
        };
        let pong_wire = seal_control_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            psk.for_direction(Direction::ServerToClient),
            &encode_transport_control(0, FrameKind::TransportPong, &pong),
        )
        .unwrap();
        match dp.process_inbound_wire_packet(&pong_wire, now) {
            InboundAction::SendControlReply(confirm_wire) => {
                let c_plain = open_control_packet(
                    TransportKind::Udp,
                    CipherMode::ChaCha20Poly1305,
                    psk.for_direction(Direction::ClientToServer),
                    &confirm_wire,
                )
                .unwrap();
                let c_mux = mux::decode(&c_plain).unwrap();
                assert_eq!(c_mux.kind, FrameKind::TransportConfirm);
                let c_ctrl = decode_transport_control(c_mux.payload).unwrap();
                assert_eq!(c_ctrl.echoed_challenge, 0xdead_beef_cafe_0001);
            }
            other => panic!("expected TransportConfirm reply, got {other:?}"),
        }
        assert_eq!(dp.peer_boot_id(), Some(server_boot));
        assert_eq!(ctr.peer_grant_pps.load(Ordering::Relaxed), 4200);

        // 2. Server sends epoch-0 sealed return packet -> edge delivers to TUN, rejects exact replay & tamper!
        let ret_pkt = make_ipv4_udp(Ipv4Addr::new(1, 1, 1, 1), client_v4, 443, 55555, b"pong");
        let ret_mux = mux::encode_with_headroom(0, 77, FrameKind::Data, &ret_pkt);
        let s2c_k0 = psk.derive_epoch_keys(Direction::ServerToClient, 0);
        let s2c_s0 = psk.derive_epoch_session_key(Direction::ServerToClient, server_boot, 0);
        let wire_e0_seq1 = seal_data_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            &s2c_k0,
            &s2c_s0,
            1,
            &ret_mux,
        )
        .unwrap();
        assert_eq!(
            dp.process_inbound_wire_packet(&wire_e0_seq1, now),
            InboundAction::DeliverToTun(ret_pkt.clone())
        );
        // Exact replay rejected!
        assert_eq!(
            dp.process_inbound_wire_packet(&wire_e0_seq1, now),
            InboundAction::None
        );
        assert_eq!(ctr.replay_drops.load(Ordering::Relaxed), 1);

        // Tampered ciphertext rejected!
        let mut tampered = wire_e0_seq1.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert_eq!(
            dp.process_inbound_wire_packet(&tampered, now),
            InboundAction::None
        );
        assert_eq!(ctr.aead_drops.load(Ordering::Relaxed), 1);

        // 3. Hitless SA epoch rekey (epoch 0 -> epoch 1): edge acknowledges, accepts both new epoch-1
        //    AND still-in-flight old epoch-0 packet during drain window!
        let offer = TransportRekeyPayload {
            epoch: 1,
            boot_id: server_boot,
            nonce: 99,
        };
        let offer_wire = seal_control_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            psk.for_direction(Direction::ServerToClient),
            &encode_transport_rekey(0, FrameKind::TransportRekeyOffer, &offer),
        )
        .unwrap();
        assert!(matches!(
            dp.process_inbound_wire_packet(&offer_wire, now),
            InboundAction::SendControlReply(_)
        ));
        assert_eq!(dp.active_epoch(), 1);
        assert_eq!(ctr.rekeys_completed.load(Ordering::Relaxed), 1);

        // In-flight epoch-0 seq=2 still decrypts cleanly during drain window!
        let wire_e0_seq2 = seal_data_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            &s2c_k0,
            &s2c_s0,
            2,
            &ret_mux,
        )
        .unwrap();
        assert_eq!(
            dp.process_inbound_wire_packet(&wire_e0_seq2, now),
            InboundAction::DeliverToTun(ret_pkt.clone())
        );

        // New epoch-1 seq=1 decrypts cleanly!
        let s2c_k1 = psk.derive_epoch_keys(Direction::ServerToClient, 1);
        let s2c_s1 = psk.derive_epoch_session_key(Direction::ServerToClient, server_boot, 1);
        let wire_e1_seq1 = seal_data_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            &s2c_k1,
            &s2c_s1,
            1,
            &ret_mux,
        )
        .unwrap();
        assert_eq!(
            dp.process_inbound_wire_packet(&wire_e1_seq1, now),
            InboundAction::DeliverToTun(ret_pkt)
        );
        assert_eq!(ctr.rx_packets.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn unix_status_socket_reports_edge_counters_and_zero_raw_socket_fds() {
        let dir = std::env::temp_dir().join(format!("wt_edge_status_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("edge.sock");

        let pol = EdgePolicy {
            profile: EdgeProfile::V4Strict,
            mtu: 1380,
            client_ip: Ipv4Addr::new(10, 240, 4, 5),
            client_ip6: None,
            allow_dns_v4: vec![],
            allow_dns_v6: vec![],
            router_ip6: "fd00::1".parse().unwrap(),
        };
        let ctr = Arc::new(EdgeCounters::default());
        ctr.tx_packets.store(12, Ordering::Relaxed);
        ctr.drops_v6_strict.store(3, Ordering::Relaxed);
        ctr.icmpv6_admin_sent.store(3, Ordering::Relaxed);

        let srv = spawn_status_server(sock.clone(), TransportKind::Udp, pol, ctr).unwrap();
        let mut cli = UnixStream::connect(&sock).await.unwrap();
        cli.write_all(b"GET /status HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        cli.read_to_string(&mut resp).await.unwrap();
        srv.abort();

        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.contains("\"mtu\":1380"), "{resp}");
        assert!(resp.contains("\"profile\":\"v4_strict\""), "{resp}");
        assert!(resp.contains("\"txPackets\":12"), "{resp}");
        assert!(resp.contains("\"dropsV6Strict\":3"), "{resp}");
        assert!(resp.contains("\"icmpv6AdminSent\":3"), "{resp}");
        assert!(resp.contains("\"rawSocketFds\":0"), "{resp}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
