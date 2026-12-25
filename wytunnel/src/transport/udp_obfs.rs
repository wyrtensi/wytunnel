//! Unprivileged encrypted UDP transport (`TransportKind::Udp` / `"udp-obfs"`).
//!
//! Runs over standard `tokio::net::UdpSocket` (no `CAP_NET_RAW`, no FakeTCP TUN),
//! supports IPv4 and IPv6 bind/connect with best-effort socket buffer and `SO_MARK`
//! tuning, and supports authenticated server-side peer roaming (the learned peer
//! `SocketAddr` is only updated by callers after AEAD/MAC packet authentication).

use crate::transport::codec::{IPV4_HDR_LEN, IPV6_HDR_LEN, OUTER_MTU_MAX, UDP_HDR_LEN};
use log::{debug, warn};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::net::UdpSocket;

const UDP_RCVBUF_BYTES: usize = 4 * 1024 * 1024;
const UDP_SNDBUF_BYTES: usize = 2 * 1024 * 1024;

/// Configuration for opening an unprivileged [`UdpObfsTransport`] socket.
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
}

impl UdpObfsConfig {
    /// Client-side config targeting `peer_addr`, binding an ephemeral local port of matching family.
    pub fn for_client(peer_addr: SocketAddr, bind_ip: Option<IpAddr>, fwmark: Option<u32>) -> Self {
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
            },
            None if peer_ip.is_ipv4() && !peer_ip.is_unspecified() => Self {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), udp_port),
                initial_peer: None,
                dual_stack: false,
                fwmark,
                allow_peer_roaming: true,
            },
            None => Self {
                bind_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), udp_port),
                initial_peer: None,
                dual_stack: true,
                fwmark,
                allow_peer_roaming: true,
            },
        }
    }
}

/// Async unprivileged UDP transport with best-effort socket tuning and authenticated peer roaming.
pub struct UdpObfsTransport {
    sock: UdpSocket,
    is_ipv6_socket: bool,
    connected: bool,
    allow_peer_roaming: bool,
    peer: RwLock<Option<SocketAddr>>,
    oversized_drops: AtomicU64,
}

impl UdpObfsTransport {
    /// Opens a UDP transport socket according to `cfg`.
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

    fn open_exact(cfg: &UdpObfsConfig) -> io::Result<Self> {
        let is_ipv6_socket = cfg.bind_addr.is_ipv6();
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

        let mut connected = false;
        let initial_peer = cfg
            .initial_peer
            .map(|p| normalize_addr_for_socket(p, is_ipv6_socket));
        if !cfg.allow_peer_roaming
            && let Some(peer) = initial_peer
        {
            sock.connect(&SockAddr::from(peer))?;
            connected = true;
        }

        let std_sock: std::net::UdpSocket = sock.into();
        let tokio_sock = UdpSocket::from_std(std_sock)?;
        Ok(Self {
            sock: tokio_sock,
            is_ipv6_socket,
            connected,
            allow_peer_roaming: cfg.allow_peer_roaming,
            peer: RwLock::new(initial_peer),
            oversized_drops: AtomicU64::new(0),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        *self.peer.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn has_peer(&self) -> bool {
        self.peer_addr().is_some()
    }

    pub fn is_current_peer(&self, peer: SocketAddr) -> bool {
        let normalized = normalize_addr_for_socket(peer, self.is_ipv6_socket);
        self.peer_addr() == Some(normalized)
    }

    /// Updates the learned remote peer address on a roaming server transport.
    ///
    /// Callers MUST invoke this ONLY after authenticating AND verifying freshness of the inbound
    /// packet (`open_data_packet` + anti-replay, verified `TransportPong`/`TransportConfirm`
    /// challenge response, or cold-start `TransportPing` when `!has_peer()`).
    pub fn update_authenticated_peer(&self, peer: SocketAddr) {
        if !self.allow_peer_roaming {
            return;
        }
        let normalized = normalize_addr_for_socket(peer, self.is_ipv6_socket);
        let mut guard = self.peer.write().unwrap_or_else(|e| e.into_inner());
        if *guard != Some(normalized) {
            debug!("UDP obfs learned authenticated peer: {normalized}");
            *guard = Some(normalized);
        }
    }

    fn exceeds_outer_mtu(&self, peer: SocketAddr, payload_len: usize) -> bool {
        let outer_ip_hdr = match peer {
            SocketAddr::V4(_) => IPV4_HDR_LEN,
            SocketAddr::V6(v6) if v6.ip().to_ipv4_mapped().is_some() => IPV4_HDR_LEN,
            SocketAddr::V6(_) => IPV6_HDR_LEN,
        };
        outer_ip_hdr + UDP_HDR_LEN + payload_len > OUTER_MTU_MAX
    }

    /// Non-blocking packet send suitable for the coordinator hot TX path.
    /// Returns `Ok(0)` when the packet exceeds `OUTER_MTU_MAX` (incrementing `oversized_drops`)
    /// or when no peer address has been learned yet.
    pub fn try_send_packet(&self, payload: &[u8]) -> io::Result<usize> {
        let Some(peer) = self.peer_addr() else {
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
        if self.connected {
            self.sock.try_send(payload)
        } else {
            self.sock.try_send_to(payload, peer)
        }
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
            self.sock.try_send(payload)
        } else {
            self.sock.try_send_to(payload, normalized)
        }
    }

    /// Async packet send awaiting socket writability.
    pub async fn send_packet(&self, payload: &[u8]) -> io::Result<usize> {
        let Some(peer) = self.peer_addr() else {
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
        if self.connected {
            self.sock.send(payload).await
        } else {
            self.sock.send_to(payload, peer).await
        }
    }

    /// Receives one datagram along with its source `SocketAddr`.
    /// On connected client sockets, retries across transient ICMP `ConnectionRefused`.
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        if self.connected {
            let peer = self
                .peer_addr()
                .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
            loop {
                match self.sock.recv(buf).await {
                    Ok(n) => return Ok((n, peer)),
                    Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => continue,
                    Err(e) => return Err(e),
                }
            }
        } else {
            self.sock.recv_from(buf).await
        }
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
}
