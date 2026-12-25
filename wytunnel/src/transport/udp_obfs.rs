//! Unprivileged encrypted UDP transport (`TransportKind::Udp` / `"udp-obfs"`).
//!
//! Runs over standard `tokio::net::UdpSocket` (no `CAP_NET_RAW`, no FakeTCP TUN),
//! supports IPv4 and IPv6 bind/connect with best-effort socket buffer and `SO_MARK`
//! tuning, and supports authenticated server-side peer roaming (the learned peer
//! `SocketAddr` is only updated by callers after AEAD/MAC packet authentication).

use crate::transport::codec::{IPV4_HDR_LEN, IPV6_HDR_LEN, OUTER_MTU_MAX, UDP_HDR_LEN};
use log::{debug, warn};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use tokio::net::UdpSocket;

const UDP_RCVBUF_BYTES: usize = 4 * 1024 * 1024;
const UDP_SNDBUF_BYTES: usize = 2 * 1024 * 1024;
/// Maximum distinct client source endpoints tracked concurrently for an active authenticated peer.
pub const MAX_UDP_POOL_PORTS: usize = 16;
const MAX_TRACKED_FLOW_ENDPOINTS: usize = 4096;

/// Configuration for opening an unprivileged [`UdpObfsTransport`] socket (or multi-port client pool).
#[derive(Clone, Debug)]
pub struct UdpObfsConfig {
    /// Local address to bind (`0.0.0.0:0` / `[::]:0` on client, or `bind_ip:udp_port` on server).
    pub bind_addr: SocketAddr,
    /// Fixed remote peer address on client (`Some`), or optional initial peer on server (`None` for NAT roaming).
    pub initial_peer: Option<SocketAddr>,
    /// When `bind_addr` is IPv6 unspecified (`[::]`), attempt `IPV6_V6ONLY = false` for dual-stack RX/TX.
    pub dual_stack: bool,
    /// Optional Linux `SO_MARK` applied best-effort (never fails when lacking privileges).
    pub fwmark: Option<u32>,
    /// Enables server-side authenticated peer roaming via [`UdpObfsTransport::update_authenticated_peer`].
    pub allow_peer_roaming: bool,
    /// Number of client ephemeral UDP sockets to bind (`1..=16`, default `1`; ignored on server).
    pub pool_ports: u8,
}

impl UdpObfsConfig {
    /// Client-side config targeting `peer_addr`, binding `1` ephemeral local port of matching family.
    pub fn for_client(peer_addr: SocketAddr, bind_ip: Option<IpAddr>, fwmark: Option<u32>) -> Self {
        Self::for_client_pooled(peer_addr, bind_ip, fwmark, 1)
    }

    /// Client-side config targeting `peer_addr`, binding `pool_ports` (`1..=16`) ephemeral local
    /// UDP sockets for per-flow deterministic port striping.
    pub fn for_client_pooled(
        peer_addr: SocketAddr,
        bind_ip: Option<IpAddr>,
        fwmark: Option<u32>,
        pool_ports: u8,
    ) -> Self {
        let local_ip = match (bind_ip, peer_addr) {
            (Some(ip), _) => ip,
            (None, SocketAddr::V4(_)) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            (None, SocketAddr::V6(_)) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        Self {
            bind_addr: SocketAddr::new(local_ip, 0),
            initial_peer: Some(peer_addr),
            dual_stack: false,
            fwmark,
            allow_peer_roaming: false,
            pool_ports: pool_ports.clamp(1, MAX_UDP_POOL_PORTS as u8),
        }
    }

    /// Server-side config listening on `udp_port` with authenticated peer roaming enabled.
    pub fn for_server(
        udp_port: u16,
        peer_ip: IpAddr,
        bind_ip: Option<IpAddr>,
        fwmark: Option<u32>,
    ) -> Self {
        match bind_ip {
            Some(ip) => Self {
                bind_addr: SocketAddr::new(ip, udp_port),
                initial_peer: None,
                dual_stack: false,
                fwmark,
                allow_peer_roaming: true,
                pool_ports: 1,
            },
            None if peer_ip.is_ipv4() && !peer_ip.is_unspecified() => Self {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), udp_port),
                initial_peer: None,
                dual_stack: false,
                fwmark,
                allow_peer_roaming: true,
                pool_ports: 1,
            },
            None => Self {
                bind_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), udp_port),
                initial_peer: None,
                dual_stack: true,
                fwmark,
                allow_peer_roaming: true,
                pool_ports: 1,
            },
        }
    }
}

/// Bounded ring of up to [`MAX_UDP_POOL_PORTS`] authenticated client source endpoints plus
/// per-flow reply affinity so multi-port clients stay reordering-free and NAT-warm.
#[derive(Default)]
struct PeerEndpointRing {
    endpoints: VecDeque<SocketAddr>,
    flow_map: HashMap<u32, SocketAddr>,
}

impl PeerEndpointRing {
    fn new(initial: Option<SocketAddr>) -> Self {
        let mut ring = Self::default();
        if let Some(addr) = initial {
            ring.record(addr);
        }
        ring
    }

    fn latest(&self) -> Option<SocketAddr> {
        self.endpoints.back().copied()
    }

    fn contains(&self, addr: SocketAddr) -> bool {
        self.endpoints.contains(&addr)
    }

    fn record(&mut self, addr: SocketAddr) -> bool {
        if let Some(pos) = self.endpoints.iter().position(|&a| a == addr) {
            if pos + 1 != self.endpoints.len() {
                self.endpoints.remove(pos);
                self.endpoints.push_back(addr);
            }
            return false;
        }
        if self.endpoints.len() >= MAX_UDP_POOL_PORTS {
            if let Some(evicted) = self.endpoints.pop_front() {
                self.flow_map.retain(|_, v| *v != evicted);
            }
        }
        self.endpoints.push_back(addr);
        true
    }

    fn record_flow(&mut self, flow_id: u32, addr: SocketAddr) {
        self.record(addr);
        if flow_id != 0 {
            if !self.flow_map.contains_key(&flow_id)
                && self.flow_map.len() >= MAX_TRACKED_FLOW_ENDPOINTS
            {
                // Bounded eviction on saturation without unbounded heap growth.
                self.flow_map.clear();
            }
            self.flow_map.insert(flow_id, addr);
        }
    }

    fn select_for_flow(&self, flow_id: u32) -> Option<SocketAddr> {
        if flow_id != 0
            && let Some(&mapped) = self.flow_map.get(&flow_id)
            && self.endpoints.contains(&mapped)
        {
            return Some(mapped);
        }
        self.latest()
    }

    fn clear(&mut self) {
        self.endpoints.clear();
        self.flow_map.clear();
    }
}

/// Async unprivileged UDP transport with best-effort socket tuning, multi-port client striping,
/// and bounded authenticated server-side peer-endpoint tracking.
pub struct UdpObfsTransport {
    socks: Vec<Arc<UdpSocket>>,
    is_ipv6_socket: bool,
    connected: bool,
    allow_peer_roaming: bool,
    peers: RwLock<PeerEndpointRing>,
    oversized_drops: AtomicU64,
}

impl UdpObfsTransport {
    /// Opens a UDP transport socket (or client multi-port socket pool) according to `cfg`.
    ///
    /// If `cfg.dual_stack` is requested on `[::]` and IPv6 is unavailable on the host,
    /// falls back cleanly to `0.0.0.0:<port>`.
    pub fn open(cfg: UdpObfsConfig) -> io::Result<Self> {
        match Self::open_exact(&cfg) {
            Ok(t) => Ok(t),
            Err(e)
                if cfg.dual_stack
                    && cfg.bind_addr.is_ipv6()
                    && cfg.bind_addr.ip().is_unspecified() =>
            {
                debug!(
                    "Dual-stack IPv6 UDP bind on {} failed ({e}); falling back to IPv4",
                    cfg.bind_addr
                );
                let mut fallback = cfg;
                fallback.bind_addr =
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), fallback.bind_addr.port());
                fallback.dual_stack = false;
                Self::open_exact(&fallback)
            }
            Err(e) => Err(e),
        }
    }

    fn open_one_socket(
        cfg: &UdpObfsConfig,
        is_ipv6_socket: bool,
        connect_peer: Option<SocketAddr>,
    ) -> io::Result<Arc<UdpSocket>> {
        let domain = if is_ipv6_socket {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_cloexec(true)?;
        sock.set_nonblocking(true)?;

        if is_ipv6_socket
            && cfg.dual_stack
            && let Err(e) = sock.set_only_v6(false)
        {
            debug!("Best-effort IPV6_V6ONLY=false on UDP obfs socket failed: {e}");
        }

        // Best-effort socket buffer tuning; never fail on unprivileged containers or tight sysctls.
        if let Err(e) = sock.set_recv_buffer_size(UDP_RCVBUF_BYTES) {
            debug!("Best-effort SO_RCVBUF on UDP obfs socket failed: {e}");
        }
        if let Err(e) = sock.set_send_buffer_size(UDP_SNDBUF_BYTES) {
            debug!("Best-effort SO_SNDBUF on UDP obfs socket failed: {e}");
        }

        // Best-effort SO_MARK on Linux; never fail when lacking CAP_NET_ADMIN / CAP_NET_RAW.
        #[cfg(target_os = "linux")]
        if let Some(mark) = cfg.fwmark
            && let Err(e) = sock.set_mark(mark)
        {
            warn!("Best-effort SO_MARK={mark} on UDP obfs socket ignored: {e}");
        }

        sock.bind(&SockAddr::from(cfg.bind_addr))?;

        if let Some(peer) = connect_peer {
            sock.connect(&SockAddr::from(peer))?;
        }

        let std_sock: std::net::UdpSocket = sock.into();
        Ok(Arc::new(UdpSocket::from_std(std_sock)?))
    }

    fn open_exact(cfg: &UdpObfsConfig) -> io::Result<Self> {
        let is_ipv6_socket = cfg.bind_addr.is_ipv6();
        let initial_peer = cfg
            .initial_peer
            .map(|p| normalize_addr_for_socket(p, is_ipv6_socket));
        let connect_peer = if !cfg.allow_peer_roaming {
            initial_peer
        } else {
            None
        };
        let connected = connect_peer.is_some();
        let count = if cfg.allow_peer_roaming || cfg.bind_addr.port() != 0 {
            1usize
        } else {
            usize::from(cfg.pool_ports.clamp(1, MAX_UDP_POOL_PORTS as u8))
        };

        let mut socks = Vec::with_capacity(count);
        for _ in 0..count {
            socks.push(Self::open_one_socket(cfg, is_ipv6_socket, connect_peer)?);
        }

        Ok(Self {
            socks,
            is_ipv6_socket,
            connected,
            allow_peer_roaming: cfg.allow_peer_roaming,
            peers: RwLock::new(PeerEndpointRing::new(initial_peer)),
            oversized_drops: AtomicU64::new(0),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socks[0].local_addr()
    }

    pub fn local_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.socks.iter().map(|s| s.local_addr()).collect()
    }

    pub fn socket_count(&self) -> usize {
        self.socks.len()
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .latest()
    }

    pub fn authenticated_peer_count(&self) -> usize {
        self.peers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .endpoints
            .len()
    }

    pub fn has_peer(&self) -> bool {
        self.peer_addr().is_some()
    }

    pub fn is_current_peer(&self, peer: SocketAddr) -> bool {
        let normalized = normalize_addr_for_socket(peer, self.is_ipv6_socket);
        self.peers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(normalized)
    }

    /// Clears all learned peer endpoints (called on a freshly authenticated peer restart so
    /// stale endpoints from a prior `boot_id` cannot linger in the ring).
    pub fn reset_authenticated_peers(&self) {
        if !self.allow_peer_roaming {
            return;
        }
        self.peers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Updates the learned remote peer endpoint ring on a roaming server transport.
    ///
    /// Callers MUST invoke this ONLY after authenticating AND verifying freshness of the inbound
    /// packet (`open_data_packet` + anti-replay, verified `TransportPong`/`TransportConfirm`
    /// challenge response, or cold-start `TransportPing` when `!has_peer()`).
    pub fn update_authenticated_peer(&self, peer: SocketAddr) {
        if !self.allow_peer_roaming {
            return;
        }
        let normalized = normalize_addr_for_socket(peer, self.is_ipv6_socket);
        let mut guard = self.peers.write().unwrap_or_else(|e| e.into_inner());
        if guard.record(normalized) {
            debug!(
                "UDP obfs learned authenticated peer endpoint: {normalized} (ring={})",
                guard.endpoints.len()
            );
        }
    }

    /// Records both the authenticated peer endpoint and its per-flow reply affinity for `flow_id`.
    pub fn record_authenticated_flow_peer(&self, flow_id: u32, peer: SocketAddr) {
        if !self.allow_peer_roaming {
            return;
        }
        let normalized = normalize_addr_for_socket(peer, self.is_ipv6_socket);
        let mut guard = self.peers.write().unwrap_or_else(|e| e.into_inner());
        guard.record_flow(flow_id, normalized);
    }

    fn exceeds_outer_mtu(&self, peer: SocketAddr, payload_len: usize) -> bool {
        let outer_ip_hdr = match peer {
            SocketAddr::V4(_) => IPV4_HDR_LEN,
            SocketAddr::V6(v6) if v6.ip().to_ipv4_mapped().is_some() => IPV4_HDR_LEN,
            SocketAddr::V6(_) => IPV6_HDR_LEN,
        };
        outer_ip_hdr + UDP_HDR_LEN + payload_len > OUTER_MTU_MAX
    }

    /// Non-blocking packet send deterministically striped by `flow_id % pool_ports` on clients
    /// (keeping per-flow ordering intact) and routed to the matching authenticated endpoint on servers.
    pub fn try_send_packet_for_flow(&self, flow_id: u32, payload: &[u8]) -> io::Result<usize> {
        let peer = {
            let guard = self.peers.read().unwrap_or_else(|e| e.into_inner());
            guard.select_for_flow(flow_id)
        };
        let Some(peer) = peer else {
            return Ok(0);
        };
        if self.exceeds_outer_mtu(peer, payload.len()) {
            let count = self.oversized_drops.fetch_add(1, Ordering::Relaxed) + 1;
            warn!(
                "Dropping oversized UDP obfs packet ({} bytes payload, drops={})",
                payload.len(),
                count
            );
            return Ok(0);
        }
        let sock_idx = if self.socks.len() == 1 {
            0
        } else {
            (flow_id as usize) % self.socks.len()
        };
        if self.connected {
            self.socks[sock_idx].try_send(payload)
        } else {
            self.socks[sock_idx].try_send_to(payload, peer)
        }
    }

    /// Non-blocking packet send suitable for the coordinator hot TX path (defaults to socket 0 / latest peer).
    pub fn try_send_packet(&self, payload: &[u8]) -> io::Result<usize> {
        self.try_send_packet_for_flow(0, payload)
    }

    /// Non-blocking packet send to an explicit target `SocketAddr` without modifying the
    /// active learned `peer`. Used to reply with a fresh `TransportPong` challenge to a
    /// roaming candidate address before committing [`Self::update_authenticated_peer`].
    pub fn try_send_packet_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        let normalized = normalize_addr_for_socket(target, self.is_ipv6_socket);
        if self.exceeds_outer_mtu(normalized, payload.len()) {
            let count = self.oversized_drops.fetch_add(1, Ordering::Relaxed) + 1;
            warn!(
                "Dropping oversized UDP obfs packet ({} bytes payload, drops={})",
                payload.len(),
                count
            );
            return Ok(0);
        }
        if self.connected {
            self.socks[0].try_send(payload)
        } else {
            self.socks[0].try_send_to(payload, normalized)
        }
    }

    /// Async packet send deterministically striped by `flow_id % pool_ports` awaiting writability.
    pub async fn send_packet_for_flow(&self, flow_id: u32, payload: &[u8]) -> io::Result<usize> {
        let peer = {
            let guard = self.peers.read().unwrap_or_else(|e| e.into_inner());
            guard.select_for_flow(flow_id)
        };
        let Some(peer) = peer else {
            return Ok(0);
        };
        if self.exceeds_outer_mtu(peer, payload.len()) {
            let count = self.oversized_drops.fetch_add(1, Ordering::Relaxed) + 1;
            warn!(
                "Dropping oversized UDP obfs packet ({} bytes payload, drops={})",
                payload.len(),
                count
            );
            return Ok(0);
        }
        let sock_idx = if self.socks.len() == 1 {
            0
        } else {
            (flow_id as usize) % self.socks.len()
        };
        if self.connected {
            self.socks[sock_idx].send(payload).await
        } else {
            self.socks[sock_idx].send_to(payload, peer).await
        }
    }

    /// Async packet send awaiting socket writability.
    pub async fn send_packet(&self, payload: &[u8]) -> io::Result<usize> {
        self.send_packet_for_flow(0, payload).await
    }

    /// Receives one datagram from socket `idx` along with its source `SocketAddr`.
    pub async fn recv_from_index(
        &self,
        idx: usize,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr)> {
        let sock = &self.socks[idx];
        if self.connected {
            let peer = self
                .peer_addr()
                .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
            loop {
                match sock.recv(buf).await {
                    Ok(n) => return Ok((n, peer)),
                    Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => continue,
                    Err(e) => return Err(e),
                }
            }
        } else {
            sock.recv_from(buf).await
        }
    }

    /// Receives one datagram from primary socket 0 along with its source `SocketAddr`.
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.recv_from_index(0, buf).await
    }

    pub fn oversized_drops(&self) -> u64 {
        self.oversized_drops.load(Ordering::Relaxed)
    }
}

fn normalize_addr_for_socket(addr: SocketAddr, is_ipv6_socket: bool) -> SocketAddr {
    match (is_ipv6_socket, addr) {
        (true, SocketAddr::V4(v4)) => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        (false, SocketAddr::V6(v6)) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(IpAddr::V4(v4), v6.port())
            } else {
                addr
            }
        }
        _ => addr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::codec::{
        open_control_packet, open_data_packet, seal_control_packet, seal_data_packet,
    };
    use crate::transport::crypto::PskMaterial;
    use crate::transport::{CipherMode, Direction, TransportKind};
    use std::time::Duration;
    use tokio::time;

    #[tokio::test]
    async fn udp_obfs_ipv4_loopback_and_unauthenticated_roaming_rejection() {
        let psk = PskMaterial::from_bytes([0x44; 32]);
        let c2s = psk.for_direction(Direction::ClientToServer);
        let s2c = psk.for_direction(Direction::ServerToClient);
        let sess_c2s = psk.derive_session_key(Direction::ClientToServer, [0x11; 8]);
        let sess_s2c = psk.derive_session_key(Direction::ServerToClient, [0x22; 8]);

        let server = UdpObfsTransport::open(UdpObfsConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            initial_peer: None,
            dual_stack: false,
            fwmark: Some(0x1234), // best-effort: must not fail when unprivileged
            allow_peer_roaming: true,
            pool_ports: 1,
        })
        .expect("open server udp obfs");
        let server_addr = server.local_addr().unwrap();
        assert_eq!(server.peer_addr(), None);

        let client1 = UdpObfsTransport::open(UdpObfsConfig::for_client(
            server_addr,
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            Some(0x1234),
        ))
        .expect("open client1 udp obfs");
        let client1_addr = client1.local_addr().unwrap();

        let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // 1. Unauthenticated garbage before any peer is learned must NOT set peer_addr.
        attacker
            .send_to(b"unauth-garbage-1", server_addr)
            .await
            .unwrap();
        let mut buf = [0u8; 2048];
        let (n, src) = time::timeout(Duration::from_secs(1), server.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src, attacker.local_addr().unwrap());
        assert!(
            open_control_packet(
                TransportKind::Udp,
                CipherMode::ChaCha20Poly1305,
                c2s,
                &buf[..n]
            )
            .is_none()
        );
        assert!(
            open_data_packet(
                TransportKind::Udp,
                CipherMode::ChaCha20Poly1305,
                c2s,
                &sess_c2s,
                &buf[..n]
            )
            .is_none()
        );
        assert_eq!(server.peer_addr(), None);

        // 2. Authenticated control packet from client1 learns client1_addr.
        let ctrl_pkt = seal_control_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            c2s,
            b"ping-body",
        )
        .unwrap();
        client1.send_packet(&ctrl_pkt).await.unwrap();
        let (n, src) = time::timeout(Duration::from_secs(1), server.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let opened_ctrl = open_control_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            c2s,
            &buf[..n],
        )
        .expect("authentic control packet");
        assert_eq!(opened_ctrl, b"ping-body");
        server.update_authenticated_peer(src);
        assert_eq!(server.peer_addr(), Some(client1_addr));

        // 3. Attacker sends garbage AND a 1-bit-tampered copy of client1's packet:
        //    must fail authentication and MUST NOT hijack learned peer_addr.
        let mut tampered = ctrl_pkt.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        attacker.send_to(&tampered, server_addr).await.unwrap();
        let (n, src) = time::timeout(Duration::from_secs(1), server.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src, attacker.local_addr().unwrap());
        if open_control_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            c2s,
            &buf[..n],
        )
        .is_some()
        {
            server.update_authenticated_peer(src);
        }
        assert_eq!(
            server.peer_addr(),
            Some(client1_addr),
            "unauthenticated/tampered packet hijacked learned peer address"
        );

        // 4. Server sends authenticated data reply -> reaches client1.
        let reply = seal_data_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            s2c,
            &sess_s2c,
            1,
            b"hello-client1",
        )
        .unwrap();
        server.send_packet(&reply).await.unwrap();
        let (n, _) = time::timeout(Duration::from_secs(1), client1.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (seq, pt) = open_data_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            s2c,
            &sess_s2c,
            &buf[..n],
        )
        .unwrap();
        assert_eq!(seq, 1);
        assert_eq!(pt, b"hello-client1");

        // 5. Client roams to client2 (new ephemeral port) and sends authenticated data -> server updates peer.
        let client2 = UdpObfsTransport::open(UdpObfsConfig::for_client(
            server_addr,
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            None,
        ))
        .unwrap();
        let client2_addr = client2.local_addr().unwrap();
        assert_ne!(client1_addr, client2_addr);
        let roamed_pkt = seal_data_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            c2s,
            &sess_c2s,
            2,
            b"roamed-from-client2",
        )
        .unwrap();
        client2.send_packet(&roamed_pkt).await.unwrap();
        let (n, src) = time::timeout(Duration::from_secs(1), server.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (seq, pt) = open_data_packet(
            TransportKind::Udp,
            CipherMode::ChaCha20Poly1305,
            c2s,
            &sess_c2s,
            &buf[..n],
        )
        .unwrap();
        assert_eq!(seq, 2);
        assert_eq!(pt, b"roamed-from-client2");
        server.update_authenticated_peer(src);
        assert_eq!(server.peer_addr(), Some(client2_addr));

        // 6. Oversized payload drops cleanly and increments oversized_drops.
        let huge = vec![0xaa; OUTER_MTU_MAX];
        assert_eq!(client2.try_send_packet(&huge).unwrap(), 0);
        assert_eq!(client2.oversized_drops(), 1);
    }

    #[tokio::test]
    async fn udp_obfs_ipv6_loopback_roundtrip() {
        let server = match UdpObfsTransport::open(UdpObfsConfig {
            bind_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
            initial_peer: None,
            dual_stack: false,
            fwmark: None,
            allow_peer_roaming: true,
            pool_ports: 1,
        }) {
            Ok(s) => s,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
                ) =>
            {
                return;
            }
            Err(e) => panic!("open ipv6 server udp obfs: {e}"),
        };
        let server_addr = server.local_addr().unwrap();
        let client = UdpObfsTransport::open(UdpObfsConfig::for_client(
            server_addr,
            Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            None,
        ))
        .expect("open ipv6 client udp obfs");

        client.send_packet(b"v6-hello").await.unwrap();
        let mut buf = [0u8; 256];
        let (n, src) = time::timeout(Duration::from_secs(1), server.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"v6-hello");
        server.update_authenticated_peer(src);

        server.send_packet(b"v6-reply").await.unwrap();
        let (n, _) = time::timeout(Duration::from_secs(1), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"v6-reply");
    }

    #[tokio::test]
    async fn udp_obfs_multi_port_striping_and_bounded_16_peer_ring() {
        let server = UdpObfsTransport::open(UdpObfsConfig::for_server(
            0,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            None,
        ))
        .unwrap();
        let server_addr = server.local_addr().unwrap();

        let client = UdpObfsTransport::open(UdpObfsConfig::for_client_pooled(
            server_addr,
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            None,
            4,
        ))
        .unwrap();
        assert_eq!(client.socket_count(), 4);
        let client_addrs = client.local_addrs().unwrap();
        assert_eq!(client_addrs.len(), 4);

        // Stripe 4 distinct flows across the 4 client sockets deterministically by flow_id % 4.
        let mut buf = [0u8; 256];
        for flow_id in 0..4u32 {
            let msg = format!("flow-{flow_id}");
            client
                .send_packet_for_flow(flow_id + 4, msg.as_bytes())
                .await
                .unwrap();
            let (n, src) = time::timeout(Duration::from_secs(1), server.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], msg.as_bytes());
            assert_eq!(src, client_addrs[flow_id as usize]);
            server.record_authenticated_flow_peer(flow_id + 4, src);
        }
        assert_eq!(server.authenticated_peer_count(), 4);

        // Server replies for each flow must return to the EXACT matching client socket!
        for flow_id in 0..4u32 {
            let reply = format!("reply-{flow_id}");
            server
                .send_packet_for_flow(flow_id + 4, reply.as_bytes())
                .await
                .unwrap();
            let (n, _) = time::timeout(
                Duration::from_secs(1),
                client.recv_from_index(flow_id as usize, &mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&buf[..n], reply.as_bytes());
        }

        // Bounded ring caps at 16 endpoints and evicts oldest cleanly.
        for port in 30000..30025u16 {
            server
                .update_authenticated_peer(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        }
        assert_eq!(server.authenticated_peer_count(), MAX_UDP_POOL_PORTS);
        server.reset_authenticated_peers();
        assert_eq!(server.authenticated_peer_count(), 0);
    }
}
