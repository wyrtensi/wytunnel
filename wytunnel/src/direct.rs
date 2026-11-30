//! Direct mode of the client: every UDP client gets its own fake TCP connection, whose packets
//! eBPF may convert.

use crate::fec::{self, Fec, FecConfig, HEADROOM};
use crate::forward::{self, ForwardOptions, InitialHandshakeStatus, forward};
use crate::handshake::{HandshakeConfig, PeerRole};
use crate::keepalive::KeepaliveConfig;
use crate::metrics::Metrics;
use crate::offload::{self, Offload};
use crate::session::Connections;
use crate::utils::{connect_udp_marked, udp_recv_pktinfo};
use log::{debug, error, info, warn};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::net::UdpSocket;
use wytunnel_faketcp::packet::MAX_PACKET_LEN;
use wytunnel_faketcp::{Socket, Stack};

/// The most UDP clients that can wait for their connection at once.
const MAX_PENDING: usize = 64;
/// The most datagrams kept for each of them, besides the first one.
const MAX_PENDING_DATAGRAMS: usize = 4;

pub struct DirectClient {
    pub stack: Stack,
    pub udp_sock: UdpSocket,
    /// The port that `udp_sock` listens on.
    pub local_port: u16,
    pub remote_addr: SocketAddr,
    pub tun_peer_ip: IpAddr,
    pub offload: Option<Arc<Offload>>,
    pub handshake: HandshakeConfig,
    pub fec: Option<FecConfig>,
    pub gro: bool,
    pub gso: bool,
    pub keepalive: KeepaliveConfig,
    pub fwmark: Option<u32>,
    pub metrics: Arc<Metrics>,
}

type Pending = HashMap<SocketAddr, VecDeque<Vec<u8>>>;

struct State {
    client: DirectClient,
    connections: Connections<(Arc<Socket>, Option<Arc<Fec>>)>,
    /// The UDP clients whose connection is not ready, with the datagrams to send once it is.
    pending: Mutex<Pending>,
}

impl State {
    fn pending(&self) -> MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The place of a UDP client in [`State::pending`], which it loses when this is dropped.
struct PendingClient {
    state: Arc<State>,
    addr: SocketAddr,
    done: bool,
}

impl PendingClient {
    fn new(state: &Arc<State>, addr: SocketAddr) -> Option<Self> {
        let mut pending = state.pending();
        if pending.len() >= MAX_PENDING {
            return None;
        }
        pending.insert(addr, VecDeque::new());
        Some(Self {
            state: state.clone(),
            addr,
            done: false,
        })
    }

    fn next(&self) -> Option<Vec<u8>> {
        self.state.pending().get_mut(&self.addr)?.pop_front()
    }

    /// Like [`PendingClient::next`], but with no datagram left, the client is not pending
    /// anymore. Both happen at once, so that none is sent before an earlier one.
    fn next_or_finish(&mut self) -> Option<Vec<u8>> {
        if self.done {
            return None;
        }
        let mut pending = self.state.pending();
        let next = pending.get_mut(&self.addr).and_then(VecDeque::pop_front);
        if next.is_none() {
            pending.remove(&self.addr);
            self.done = true;
        }
        next
    }
}

impl Drop for PendingClient {
    fn drop(&mut self) {
        // Once done, the client may already be pending again for another connection.
        if !self.done {
            self.state.pending().remove(&self.addr);
        }
    }
}

impl DirectClient {
    /// Serves UDP clients, without an end.
    pub async fn run(self) {
        self.into_state().run().await;
    }

    fn into_state(self) -> Arc<State> {
        Arc::new(State {
            client: self,
            connections: Connections::new(),
            pending: Mutex::default(),
        })
    }
}

impl State {
    async fn run(self: Arc<Self>) {
        let mut buf = [0u8; HEADROOM + MAX_PACKET_LEN];
        loop {
            let (size, addr, local_ip) =
                match udp_recv_pktinfo(&self.client.udp_sock, &mut buf[HEADROOM..]).await {
                    Ok(datagram) => datagram,
                    Err(e) => {
                        warn!("UDP listener recv error: {e}");
                        continue;
                    }
                };
            let datagram = &mut buf[..HEADROOM + size];

            // Before the connections, as a client leaves this only after it is in those.
            if let Some(queue) = self.pending().get_mut(&addr) {
                if queue.len() < MAX_PENDING_DATAGRAMS {
                    queue.push_back(datagram.to_vec());
                }
                continue;
            }

            if let Some(session) = self.connections.get(&addr).await {
                let (sock, fec) = session.payload();
                if fec::send_datagram(sock, fec.as_deref(), datagram)
                    .await
                    .is_none()
                {
                    self.connections.finish(&session).await;
                } else {
                    self.client.metrics.add_tx_packets(1);
                }
                continue;
            }

            let Some(pending) = PendingClient::new(&self, addr) else {
                debug!("Dropping a datagram from {addr}: {MAX_PENDING} clients are connecting");
                continue;
            };
            info!("New UDP client from {addr}");
            // Not here, as this can take seconds, and would hold up all other new clients.
            tokio::spawn(
                self.clone()
                    .serve(pending, datagram.to_vec(), addr, local_ip),
            );
        }
    }

    /// Connects for the UDP client `addr`, whose first datagram to `local_ip` is `first`, and
    /// forwards between the two until either ends.
    async fn serve(
        self: Arc<Self>,
        mut pending: PendingClient,
        mut first: Vec<u8>,
        addr: SocketAddr,
        local_ip: IpAddr,
    ) {
        let client = &self.client;
        let offload = client.offload.as_ref();
        let bind_addr = match (addr, local_ip) {
            (SocketAddr::V4(_), IpAddr::V4(ip)) => {
                SocketAddr::V4(SocketAddrV4::new(ip, client.local_port))
            }
            (SocketAddr::V6(addr), IpAddr::V6(ip)) => SocketAddr::V6(SocketAddrV6::new(
                ip,
                client.local_port,
                addr.flowinfo(),
                addr.scope_id(),
            )),
            _ => {
                warn!("Unexpected addresses of different families: {addr} and {local_ip}");
                return;
            }
        };

        let merges = client.gro
            && !offload::may_convert(offload, addr, client.tun_peer_ip, client.remote_addr.ip());
        let connected = client
            .stack
            .connect_merging(client.remote_addr, merges)
            .await;
        let Some(mut sock) = connected else {
            error!("Unable to connect to remote {}", client.remote_addr);
            return;
        };

        // Strict handshake ordering (sagan × oexi):
        // 1) 3-way random-ISN FakeTCP handshake (completed above)
        // 2) Optional handshake packet in userspace BEFORE eBPF offload and FEC
        if let Some(ref p) = client.handshake.spec.build_outgoing(PeerRole::Client) {
            if sock.send(p).await.is_none() {
                error!("Failed to send handshake packet to remote, closing connection");
                return;
            }
            debug!(
                "Sent {} handshake packet ({} bytes) to: {}",
                client.handshake.spec.mode_name(),
                p.len(),
                sock
            );
        }

        let fec = client.fec.map(|c| Arc::new(Fec::new(c, sock.to_string())));
        if !self.send(&sock, fec.as_deref(), &mut first).await {
            return;
        }

        let udp_sock = match connect_udp_marked(bind_addr, addr, true, client.fwmark).await {
            Ok(sock) => Arc::new(sock),
            Err(e) => {
                error!("Unable to connect UDP socket to {addr}: {e}, closing connection");
                return;
            }
        };
        // Those that arrive from now on mostly go to `udp_sock`, so these come first. The peer
        // may also wait for them before it answers below.
        while let Some(mut datagram) = pending.next() {
            if !self.send(&sock, fec.as_deref(), &mut datagram).await {
                return;
            }
        }

        let handshake_matcher = client.handshake.matcher(PeerRole::Client);
        let mut filter_handshake = client.handshake.filter_handshake;
        let mut allow_offload = offload.is_some();
        if offload.is_some() && filter_handshake {
            match forward::consume_initial_handshake(
                &sock,
                &udp_sock,
                fec.as_deref(),
                handshake_matcher.as_ref(),
                Duration::from_secs(2),
            )
            .await
            {
                InitialHandshakeStatus::Consumed | InitialHandshakeStatus::PassThrough => {
                    filter_handshake = false;
                }
                InitialHandshakeStatus::TimedOut => {
                    debug!(
                        "Timed out waiting for peer handshake on {sock}; keeping userspace path so filter_handshake stays active"
                    );
                    allow_offload = false;
                }
                InitialHandshakeStatus::Closed => {
                    debug!("Peer closed before handshake completion: {sock}");
                    return;
                }
            }
        }

        // 3) Register flow in eBPF offload map (inherits post-handshake seq/ack)
        let offloaded = if allow_offload {
            offload::register(offload, &mut sock, bind_addr, addr)
        } else {
            None
        };
        let sock = Arc::new(sock);
        offload::start_connection(offloaded.as_ref(), &sock, fec.as_ref(), &udp_sock);

        let session = self
            .connections
            .register(addr, (sock.clone(), fec.clone()))
            .await;
        while let Some(mut datagram) = pending.next_or_finish() {
            if !self.send(&sock, fec.as_deref(), &mut datagram).await {
                break;
            }
        }
        drop(pending);

        let opts = ForwardOptions {
            gso: client.gso,
            keepalive: client.keepalive,
            filter_handshake,
            handshake_matcher,
            metrics: Some(client.metrics.clone()),
        };
        forward(sock, udp_sock, addr, fec, offloaded, opts).await;
        self.connections.finish(&session).await;
        debug!("Removed fake TCP session from connections table");
    }

    async fn send(&self, sock: &Socket, fec: Option<&Fec>, datagram: &mut [u8]) -> bool {
        let sent = fec::send_datagram(sock, fec, datagram).await.is_some();
        if sent {
            self.client.metrics.add_tx_packets(1);
        }
        sent
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::HandshakeSpec;
    use crate::utils::new_udp_listener;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::time::{sleep, timeout};
    use wytunnel_faketcp::Merge;
    use wytunnel_faketcp::tun::Tun;

    const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    /// A client, its address, and a server that gets its packets for which `pass` is true.
    /// `pass` is told the TCP source port.
    fn start(
        port: u16,
        pass: impl Fn(u16) -> bool + Send + 'static,
    ) -> (Arc<State>, SocketAddr, Stack) {
        let (client_tun, client_end) = Tun::test_pair(false).unwrap();
        let (server_tun, server_end) = Tun::test_pair(false).unwrap();
        let (client_end, server_end) = (Arc::new(client_end), Arc::new(server_end));
        let (from, to) = (client_end.clone(), server_end.clone());
        tokio::spawn(async move {
            let mut buf = [0; 4096];
            while let Ok(n) = from.recv(&mut buf).await {
                if pass(u16::from_be_bytes([buf[20], buf[21]])) {
                    let _ = to.send(&buf[..n]).await;
                }
            }
        });
        tokio::spawn(async move {
            let mut buf = [0; 4096];
            while let Ok(n) = server_end.recv(&mut buf).await {
                let _ = client_end.send(&buf[..n]).await;
            }
        });
        let mut server = Stack::new(vec![server_tun], SERVER_IP, None, Merge::Never);
        server.listen(9000);

        let udp_sock = new_udp_listener("127.0.0.1:0".parse().unwrap(), true, None).unwrap();
        let addr = udp_sock.local_addr().unwrap();
        let state = DirectClient {
            stack: Stack::new(vec![client_tun], CLIENT_IP, None, Merge::Never),
            udp_sock,
            local_port: addr.port(),
            remote_addr: SocketAddr::new(SERVER_IP.into(), port),
            tun_peer_ip: CLIENT_IP.into(),
            offload: None,
            handshake: HandshakeConfig {
                spec: HandshakeSpec::None,
                filter_handshake: false,
            },
            fec: None,
            gro: false,
            gso: false,
            keepalive: KeepaliveConfig::default(),
            fwmark: None,
            metrics: Metrics::new("client", "direct", false, None, 0),
        }
        .into_state();
        tokio::spawn(state.clone().run());
        (state, addr, server)
    }

    async fn user(client: SocketAddr) -> UdpSocket {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(client).await.unwrap();
        sock
    }

    async fn until(what: &str, condition: impl Fn() -> bool) {
        for _ in 0..300 {
            if condition() {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out: {what}");
    }

    async fn accept(server: &mut Stack) -> Socket {
        timeout(Duration::from_millis(900), server.accept())
            .await
            .expect("no connection arrived in time")
    }

    async fn next(sock: &Socket) -> Vec<u8> {
        let received = timeout(Duration::from_secs(2), sock.recv_batch()).await;
        received.unwrap().unwrap().payload().to_vec()
    }

    #[tokio::test]
    async fn a_connection_that_stalls_does_not_hold_up_others() {
        // All packets of the connection that comes first are lost.
        let stalled = Mutex::new(None);
        let (state, addr, mut server) = start(9000, move |port| {
            *stalled.lock().unwrap().get_or_insert(port) != port
        });
        let first = user(addr).await;
        first.send(b"first").await.unwrap();
        until("the first client is pending", || {
            !state.pending().is_empty()
        })
        .await;
        sleep(Duration::from_millis(50)).await;

        let second = user(addr).await;
        second.send(b"second").await.unwrap();
        let sock = accept(&mut server).await;
        assert_eq!(next(&sock).await, b"second");

        // Both ways, and only for that client.
        sock.send(b"reply").await.unwrap();
        let mut buf = [0; 16];
        let n = timeout(Duration::from_secs(2), second.recv(&mut buf)).await;
        assert_eq!(&buf[..n.unwrap().unwrap()], b"reply");
        assert_eq!(state.pending().len(), 1);
    }

    #[tokio::test]
    async fn queued_datagrams_are_limited_and_sent_in_order_over_one_connection() {
        let open = Arc::new(AtomicBool::new(false));
        let gate = open.clone();
        let (state, addr, mut server) = start(9000, move |_| gate.load(Ordering::Acquire));
        let user = user(addr).await;
        for n in 0..10u8 {
            user.send(&[n]).await.unwrap();
        }
        let source = user.local_addr().unwrap();
        until("the queue is full", || {
            let pending = state.pending();
            pending.get(&source).map(VecDeque::len) == Some(MAX_PENDING_DATAGRAMS)
        })
        .await;
        sleep(Duration::from_millis(100)).await;
        // Its SYN is sent again after a second.
        open.store(true, Ordering::Release);
        let sock = timeout(Duration::from_secs(3), server.accept())
            .await
            .unwrap();
        for n in 0..=MAX_PENDING_DATAGRAMS as u8 {
            assert_eq!(next(&sock).await, [n]);
        }
        until("the client is not pending", || state.pending().is_empty()).await;
        user.send(b"later").await.unwrap();
        assert_eq!(next(&sock).await, b"later");
        let another = timeout(Duration::from_millis(200), server.accept()).await;
        assert!(another.is_err(), "one client must have one connection");
    }

    #[tokio::test]
    async fn pending_clients_are_limited() {
        let (state, addr, _server) = start(9000, |_| false);
        let mut users = Vec::new();
        for _ in 0..MAX_PENDING + 10 {
            let user = user(addr).await;
            user.send(b"hello").await.unwrap();
            users.push(user);
        }
        until("clients are pending", || {
            state.pending().len() == MAX_PENDING
        })
        .await;
        sleep(Duration::from_millis(100)).await;
        assert_eq!(state.pending().len(), MAX_PENDING);
    }

    #[tokio::test]
    async fn a_failed_connection_frees_its_place_for_another_try() {
        // Nothing listens on this port, so every SYN is answered with an RST.
        let packets = Arc::new(AtomicUsize::new(0));
        let seen = packets.clone();
        let (state, addr, _server) = start(9001, move |_| {
            seen.fetch_add(1, Ordering::AcqRel);
            true
        });
        let user = user(addr).await;
        for _ in 0..3 {
            let before = packets.load(Ordering::Acquire);
            user.send(b"hello").await.unwrap();
            until("another try", || packets.load(Ordering::Acquire) > before).await;
            until("the client is not pending", || state.pending().is_empty()).await;
        }
        assert!(state.connections.is_empty().await);
    }

    #[tokio::test]
    async fn finishing_does_not_remove_a_later_place_of_the_same_client() {
        let (state, _, _server) = start(9000, |_| true);
        let addr = "192.0.2.1:1000".parse().unwrap();
        let mut first = PendingClient::new(&state, addr).unwrap();
        assert!(first.next_or_finish().is_none());
        let second = PendingClient::new(&state, addr).unwrap();
        assert!(first.next_or_finish().is_none());
        drop(first);
        assert_eq!(state.pending().len(), 1);
        drop(second);
        assert!(state.pending().is_empty());
    }
}
