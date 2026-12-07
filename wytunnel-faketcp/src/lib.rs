//! A minimum, userspace TCP based datagram stack
//!
//! # Overview
//!
//! `fake-tcp` is a reusable library that implements a minimum TCP stack in
//! user space using the Tun interface. It allows programs to send datagrams
//! as if they are part of a TCP connection. `fake-tcp` has been tested to
//! be able to pass through a variety of NAT and stateful firewalls while
//! fully preserves certain desirable behavior such as out of order delivery
//! and no congestion/flow controls.
//!
//! # Core Concepts
//!
//! The core of the `fake-tcp` crate compose of two structures. [`Stack`] and
//! [`Socket`].
//!
//! ## [`Stack`]
//!
//! [`Stack`] represents a virtual TCP stack that operates at
//! Layer 3. It is responsible for:
//!
//! * TCP active and passive open and handshake
//! * `RST` handling
//! * Interact with the Tun interface at Layer 3
//! * Distribute incoming datagrams to corresponding [`Socket`]
//!
//! ## [`Socket`]
//!
//! [`Socket`] represents a TCP connection. It registers the identifying
//! tuple `(src_ip, src_port, dest_ip, dest_port)` inside the [`Stack`] so
//! so that incoming packets can be distributed to the right [`Socket`] with
//! using a channel. It is also what the client should use for
//! sending/receiving datagrams.
//!
//! # Examples
//!
//! Please see [`client.rs`](https://github.com/dndx/phantun/blob/main/phantun/src/bin/client.rs)
//! and [`server.rs`](https://github.com/dndx/phantun/blob/main/phantun/src/bin/server.rs) files
//! from the `phantun` crate for how to use this library in client/server mode, respectively.

#![cfg_attr(feature = "benchmark", feature(test))]

pub mod packet;
pub mod tun;

use bytes::{Bytes, BytesMut};
use log::{error, info, trace, warn};
use packet::*;
use pnet::packet::{Packet, tcp};
use rand::prelude::*;
use std::collections::{BTreeMap, HashMap, HashSet, hash_map::Entry};
use std::fmt;
use std::io::IoSlice;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering},
};
use tokio::sync::{Notify, broadcast, mpsc};
use tokio::time;
use tun::*;

/// How long the handshake waits for an answer before sending its SYN or SYN + ACK again
const TIMEOUT: time::Duration = time::Duration::from_secs(1);
/// How many times the handshake sends its SYN or SYN + ACK before giving up
const RETRIES: usize = 6;
const MPMC_BUFFER_LEN: usize = 512;
/// The most bytes waiting in the queue of one connection. [`MPMC_BUFFER_LEN`] packets merged by
/// GRO would be 32 MiB.
const MAX_QUEUED_BYTES_PER_SOCKET: usize = 2 * 1024 * 1024;
/// The most bytes waiting in the queues of all connections of a [`Stack`]
const MAX_QUEUED_BYTES: usize = 8 * 1024 * 1024;
const MPSC_BUFFER_LEN: usize = 128;
/// Size of the buffers that the reader tasks read packets into, one after the other, so that a
/// buffer only has to be allocated every few packets. The packets keep their buffer alive until
/// they are all dropped.
const READ_BUF_LEN: usize = 256 * 1024;
// Also in phantun/src/bpf/offload.bpf.c
const MAX_UNACKED_LEN: u32 = 128 * 1024 * 1024; // 128MB
/// The most segments written at once for the kernel to split
const MAX_SEGMENTS: usize = 64;
/// The most payload written at once for the kernel to split, which the length fields of the IP
/// headers limit
const MAX_SEGMENTS_LEN: usize = u16::MAX as usize - MAX_HEADER_LEN;
/// How far the acknowledgement number of data packets may lag behind when the other end merges
/// packets, see [`FLAG_MERGE`]. Stateful firewalls, such as conntrack, accept 66000 bytes at the
/// least. Also in phantun/src/bpf/offload.bpf.c.
const ACK_HOLD: u32 = 32 * 1024;
/// The window of the SYN or SYN + ACK of an end that takes packets merged by GRO, which the other
/// end sees as [`FLAG_MERGE`]. Any other window, such as [`WINDOW`] from older versions, means
/// that it does not. It is the usual window of a SYN from Linux.
pub const MERGE_WINDOW: u16 = 64240;
/// Window advertised solely by FakeTCP keepalive probes so peers can still respond after tail
/// packet loss/reordering, while remaining valid scaled receive window bytes (~1 GiB).
pub const KEEPALIVE_WINDOW: u16 = 0xfffe;
/// The most incomplete connections. The oldest one makes room for a new one, as refusing those
/// would let a few SYNs that nobody answers keep out everyone.
const MAX_HALF_OPEN: usize = 256;
/// The most tasks of incomplete connections, including those that made room and are about to end
const MAX_HALF_OPEN_TASKS: usize = 2 * MAX_HALF_OPEN;
const KEEPALIVE_REPLY_COOLDOWN: time::Duration = time::Duration::from_millis(200);

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
struct AddrTuple {
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
}

impl AddrTuple {
    fn new(local_addr: SocketAddr, remote_addr: SocketAddr) -> AddrTuple {
        AddrTuple {
            local_addr,
            remote_addr,
        }
    }
}

/// What a [`Stack`] had to drop
#[derive(Default)]
pub struct StackStats {
    /// Packets that did not fit in the queue of their connection
    pub rx_queue_drops: AtomicU64,
    /// Incomplete connections closed or refused because there were too many
    pub half_open_drops: AtomicU64,
    /// Incoming SYN packets silently dropped because the peer IP was not in `allowed_peers`
    pub rejected_syn: AtomicU64,
}

/// The bytes waiting in the queue of a connection, and in those of its whole [`Stack`]
struct QueueBytes {
    queued: AtomicUsize,
    total: Arc<AtomicUsize>,
}

impl QueueBytes {
    /// Counts `bytes` until the charge is dropped. `None` if they do not fit, but an empty queue
    /// always takes a packet, so that those of other connections cannot block this one.
    fn charge(self: &Arc<Self>, bytes: usize) -> Option<Charge> {
        let queued = self.queued.fetch_add(bytes, Ordering::Relaxed);
        let total = self.total.fetch_add(bytes, Ordering::Relaxed);
        let charge = Charge {
            queue: self.clone(),
            bytes,
        };
        let fits =
            queued + bytes <= MAX_QUEUED_BYTES_PER_SOCKET && total + bytes <= MAX_QUEUED_BYTES;
        (queued == 0 || fits).then_some(charge)
    }
}

struct Charge {
    queue: Arc<QueueBytes>,
    bytes: usize,
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.queue.queued.fetch_sub(self.bytes, Ordering::Relaxed);
        self.queue.total.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

/// The sending side of the queue of a connection
#[derive(Clone)]
struct Incoming {
    tx: flume::Sender<Received>,
    bytes: Arc<QueueBytes>,
}

enum PushError {
    Full,
    Disconnected,
}

impl Incoming {
    /// Queues `packet`. Only those with a payload count towards the limits in bytes, so that a
    /// backlog of data does not keep out an RST or a keepalive.
    fn push(
        &self,
        packet: &Bytes,
        segment_len: Option<usize>,
        has_payload: bool,
    ) -> Result<(), PushError> {
        // Before the limits: a new connection may already use the same addresses.
        if self.tx.is_disconnected() {
            return Err(PushError::Disconnected);
        }
        let charge = if has_payload {
            Some(self.bytes.charge(packet.len()).ok_or(PushError::Full)?)
        } else {
            None
        };
        let received = Received {
            packet: packet.clone(),
            segment_len,
            _charge: charge,
        };
        self.tx.try_send(received).map_err(|e| match e {
            flume::TrySendError::Full(_) => PushError::Full,
            flume::TrySendError::Disconnected(_) => PushError::Disconnected,
        })
    }
}

struct Shared {
    tuples: RwLock<HashMap<AddrTuple, Incoming>>,
    queued_bytes: Arc<AtomicUsize>,
    stats: Arc<StackStats>,
    listening: RwLock<HashSet<u16>>,
    allowed_peers: RwLock<Option<HashSet<IpAddr>>>,
    tun: Vec<Arc<Tun>>,
    ready: mpsc::Sender<Socket>,
    tuples_purge: broadcast::Sender<AddrTuple>,
    half_open: Arc<Mutex<HalfOpen>>,
    merge: Merge,
    legacy_seq: bool,
}

#[derive(Default)]
struct HalfOpen {
    next_id: u64,
    /// The incomplete connections, oldest first, with what tells them to make room
    connections: BTreeMap<u64, Arc<Notify>>,
    tasks: usize,
}

impl HalfOpen {
    /// Makes room for another incomplete connection, if needed. `None` if too many of those told
    /// to make room are still there.
    fn admit(this: &Arc<Mutex<HalfOpen>>, stats: &StackStats) -> Option<HalfOpenGuard> {
        let mut half_open = this.lock().unwrap();
        if half_open.connections.len() >= MAX_HALF_OPEN {
            stats.half_open_drops.fetch_add(1, Ordering::Relaxed);
            if half_open.tasks >= MAX_HALF_OPEN_TASKS {
                return None;
            }
            if let Some((_, evicted)) = half_open.connections.pop_first() {
                evicted.notify_one();
            }
        }
        let id = half_open.next_id;
        half_open.next_id += 1;
        half_open.tasks += 1;
        let evicted = Arc::new(Notify::new());
        half_open.connections.insert(id, evicted.clone());
        Some(HalfOpenGuard {
            half_open: this.clone(),
            id,
            evicted,
        })
    }
}

/// The place of an incomplete connection, until it is dropped
struct HalfOpenGuard {
    half_open: Arc<Mutex<HalfOpen>>,
    id: u64,
    evicted: Arc<Notify>,
}

impl Drop for HalfOpenGuard {
    fn drop(&mut self) {
        let mut half_open = self.half_open.lock().unwrap();
        half_open.connections.remove(&self.id);
        half_open.tasks -= 1;
    }
}

/// When an end tells the other end that it takes packets merged by GRO, see [`MERGE_WINDOW`]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Merge {
    Never,
    Always,
    /// Only if the other end said so first, which only a server sees, in the SYN. With it, the
    /// other end can write several packets at once, see [`Socket::send_many`], and this end can
    /// read them merged. This suits an end that converts its packets with eBPF, which it cannot do
    /// for merged ones, so that an end without eBPF can do with less work.
    WithPeer,
}

/// A packet read from the Tun interface for a connection
struct Received {
    packet: Bytes,
    /// The length of the payload of each segment, but the last, if the kernel merged several
    segment_len: Option<usize>,
    /// Ends when the packet leaves the queue and is dropped
    _charge: Option<Charge>,
}

/// Datagrams received at once, one after the other, see [`Socket::recv_batch`]
pub struct Datagrams {
    payload: Bytes,
    len: usize,
}

impl Datagrams {
    /// The datagrams, one after the other
    pub fn payload(&self) -> &Bytes {
        &self.payload
    }

    /// The length of each datagram, but the last, which may be shorter
    pub fn segment_len(&self) -> usize {
        self.len
    }

    /// The datagrams
    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.payload.chunks(self.len.max(1))
    }

    /// Takes the first datagram
    fn split_first(&mut self) -> Bytes {
        self.payload.split_to(self.len.min(self.payload.len()))
    }
}

pub struct Stack {
    shared: Arc<Shared>,
    local_ip: Ipv4Addr,
    local_ip6: Option<Ipv6Addr>,
    ready: mpsc::Receiver<Socket>,
}

/// Cloneable outbound half of a [`Stack`] returned by [`Stack::split`].
#[derive(Clone)]
pub struct StackDialer {
    shared: Arc<Shared>,
    local_ip: Ipv4Addr,
    local_ip6: Option<Ipv6Addr>,
}

/// Inbound listener half of a [`Stack`] returned by [`Stack::split`].
pub struct StackListener {
    shared: Arc<Shared>,
    ready: mpsc::Receiver<Socket>,
}

pub enum State {
    Idle,
    SynSent,
    SynReceived,
    Established,
}

/// The sequence and acknowledgement numbers of a connection
#[repr(C)]
#[derive(Default)]
pub struct Numbers {
    pub seq: AtomicU32,
    pub ack: AtomicU32,
    /// The acknowledgement number most recently sent
    pub last_ack: AtomicU32,
    /// `FLAG_*`
    pub flags: AtomicU32,
    /// The IP ID of the next data packet over IPv4, of which the lower 16 bits are used. It goes
    /// up by one for each, as the receiving kernel only merges packets with GRO when their IDs go
    /// up one by one, or stay the same, and only passes merged packets with the same IDs to a Tun
    /// interface after splitting them again.
    pub ip_id: AtomicU32,
}

/// Set in [`Numbers::flags`] once the other end is known to have completed the handshake, after
/// which data packets carry PSH. PSH stops the receiving kernel from merging the packets with GRO,
/// which would keep them from the eBPF data path of Phantun. Until then, data packets only carry
/// ACK, as older versions also take the first one as the end of the handshake if its ACK was lost.
/// Never set with [`FLAG_MERGE`].
pub const FLAG_PSH: u32 = 1;

/// Set in [`Numbers::flags`] if the other end takes packets merged by GRO, as it said with
/// [`MERGE_WINDOW`] during the handshake. Data packets then never carry PSH, their
/// acknowledgement number only moves on every [`ACK_HOLD`] bytes, as GRO only merges packets
/// with the same one, and several of the same length may be written at once for the kernel to
/// split.
pub const FLAG_MERGE: u32 = 2;

/// Memory holding the [`Numbers`] of a connection that is shared with something else sending and
/// receiving on its behalf, such as an eBPF program. See [`Socket::share_numbers`].
pub trait SharedNumbers: Send + Sync {
    fn numbers(&self) -> &Numbers;
}

enum NumbersStorage {
    Owned(Numbers),
    Shared(Arc<dyn SharedNumbers>),
}

impl NumbersStorage {
    fn get(&self) -> &Numbers {
        match self {
            NumbersStorage::Owned(n) => n,
            NumbersStorage::Shared(s) => s.numbers(),
        }
    }
}

pub struct Socket {
    shared: Arc<Shared>,
    tun: Arc<Tun>,
    /// Whether this end said it takes packets merged by GRO
    merges: bool,
    incoming: flume::Receiver<Received>,
    /// Optional out-of-band first data packet that closed an incomplete 3-way handshake, preserved
    /// ahead of `incoming` to guarantee FIFO delivery.
    first_packet: Mutex<Option<Received>>,
    /// Datagrams received but not returned yet by [`Socket::recv`]
    leftover: Mutex<Option<Datagrams>>,
    last_keepalive_reply: Mutex<Option<time::Instant>>,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    numbers: NumbersStorage,
    state: State,
}

/// A socket that represents a unique TCP connection between a server and client.
///
/// The `Socket` object itself satisfies `Sync` and `Send`, which means it can
/// be safely called within an async future.
///
/// To close a TCP connection that is no longer needed, simply drop this object
/// out of scope.
impl Socket {
    fn new(
        shared: Arc<Shared>,
        tun: Arc<Tun>,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        ack: Option<u32>,
        merges: bool,
        peer_merges: bool,
    ) -> (Socket, Incoming) {
        let (incoming_tx, incoming_rx) = flume::bounded(MPMC_BUFFER_LEN);
        let incoming = Incoming {
            tx: incoming_tx,
            bytes: Arc::new(QueueBytes {
                queued: AtomicUsize::new(0),
                total: shared.queued_bytes.clone(),
            }),
        };
        let initial_seq = if shared.legacy_seq {
            0
        } else {
            rand::random::<u32>()
        };

        (
            Socket {
                shared,
                tun,
                merges,
                incoming: incoming_rx,
                first_packet: Mutex::new(None),
                leftover: Mutex::new(None),
                last_keepalive_reply: Mutex::new(None),
                local_addr,
                remote_addr,
                numbers: NumbersStorage::Owned(Numbers {
                    seq: AtomicU32::new(initial_seq),
                    ack: AtomicU32::new(ack.unwrap_or(0)),
                    last_ack: AtomicU32::new(ack.unwrap_or(0)),
                    flags: AtomicU32::new(if peer_merges { FLAG_MERGE } else { 0 }),
                    ip_id: AtomicU32::new(rand::random::<u16>().into()),
                }),
                state: State::Idle,
            },
            incoming,
        )
    }

    fn numbers(&self) -> &Numbers {
        self.numbers.get()
    }

    fn build_tcp_packet(&self, flags: u8, payload: Option<&[u8]>) -> Bytes {
        self.build_tcp_packet_with_seq(self.numbers().seq.load(Ordering::Relaxed), flags, payload)
    }

    fn build_tcp_packet_with_seq(&self, seq: u32, flags: u8, payload: Option<&[u8]>) -> Bytes {
        self.build_tcp_packet_with_seq_window(seq, flags, WINDOW, payload)
    }

    fn build_tcp_packet_with_seq_window(
        &self,
        seq: u32,
        flags: u8,
        window: u16,
        payload: Option<&[u8]>,
    ) -> Bytes {
        let numbers = self.numbers();
        let ack = numbers.ack.load(Ordering::Relaxed);
        numbers.last_ack.store(ack, Ordering::Relaxed);

        build_tcp_packet_with_window(
            self.local_addr,
            self.remote_addr,
            seq,
            ack,
            flags,
            window,
            payload,
        )
    }

    /// The SYN or SYN + ACK of this end
    fn build_handshake_packet(&self, flags: u8) -> Bytes {
        let numbers = self.numbers();
        let ack = numbers.ack.load(Ordering::Relaxed);
        numbers.last_ack.store(ack, Ordering::Relaxed);
        let window = if self.merges { MERGE_WINDOW } else { WINDOW };

        build_tcp_packet_with_window(
            self.local_addr,
            self.remote_addr,
            numbers.seq.load(Ordering::Relaxed),
            ack,
            flags,
            window,
            None,
        )
    }

    /// Whether this end told the other end that it takes packets merged by GRO, see
    /// [`MERGE_WINDOW`]. Those that are merged and those that are not then have to take the same
    /// path to stay in order.
    pub fn merges(&self) -> bool {
        self.merges
    }

    /// Whether the other end takes packets merged by GRO, see [`FLAG_MERGE`]
    pub fn peer_merges(&self) -> bool {
        self.numbers().flags.load(Ordering::Relaxed) & FLAG_MERGE != 0
    }

    /// The local address of the connection, as seen on the Tun interface
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The address of the other end
    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }

    /// Moves the sequence and acknowledgement numbers into `shared`, so that whatever else uses
    /// them can send and receive data on this connection as well. `shared` is kept until the
    /// socket is dropped.
    pub fn share_numbers(&mut self, shared: Arc<dyn SharedNumbers>) {
        let (old, new) = (self.numbers(), shared.numbers());
        for (o, n) in [
            (&old.seq, &new.seq),
            (&old.ack, &new.ack),
            (&old.last_ack, &new.last_ack),
            (&old.flags, &new.flags),
            (&old.ip_id, &new.ip_id),
        ] {
            n.store(o.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        self.numbers = NumbersStorage::Shared(shared);
    }

    /// Sends a datagram to the other end.
    ///
    /// This method takes `&self`, and it can be called safely by multiple threads
    /// at the same time.
    ///
    /// A return of `None` means the Tun socket returned an error
    /// and this socket must be closed.
    pub async fn send(&self, payload: &[u8]) -> Option<()> {
        self.send_many(&[payload]).await
    }

    /// Sends `datagrams` to the other end, in order, like [`Socket::send`]. If the other end takes
    /// packets merged by GRO, see [`FLAG_MERGE`], and the Tun interface has virtio-net headers,
    /// datagrams of the same length are written at once, for the kernel to split into packets.
    pub async fn send_many(&self, datagrams: &[&[u8]]) -> Option<()> {
        match self.state {
            State::Established => {
                let batch = self.tun.vnet_hdr() && self.peer_merges();
                let mut rest = datagrams;
                while !rest.is_empty() {
                    let (run, tail) = rest.split_at(if batch { segments(rest) } else { 1 });
                    rest = tail;
                    self.send_segments(run).await?;
                }
                Some(())
            }
            _ => unreachable!(),
        }
    }

    /// Writes one packet with `datagrams` as its payload, which the kernel splits into one packet
    /// per datagram if there are several
    async fn send_segments(&self, datagrams: &[&[u8]]) -> Option<()> {
        let payload_len = datagrams.iter().map(|d| d.len()).sum();
        let (seq, flags) = self.take_seq(payload_len);
        let headers = Headers {
            local_addr: self.local_addr,
            remote_addr: self.remote_addr,
            ip_id: self
                .numbers()
                .ip_id
                .fetch_add(datagrams.len() as u32, Ordering::Relaxed) as u16,
            seq,
            ack: self.data_ack(),
            flags,
            window: WINDOW,
        };
        let header_len = header_len(self.local_addr, flags);

        let mut buf = [0u8; VNET_HDR_LEN + MAX_HEADER_LEN];
        let header = if self.tun.vnet_hdr() {
            // the kernel computes the checksum, and splits the packet if needed
            let (ip_header_len, gso_type) = match self.local_addr {
                SocketAddr::V4(_) => (IPV4_HEADER_LEN, VIRTIO_NET_HDR_GSO_TCPV4),
                SocketAddr::V6(_) => (IPV6_HEADER_LEN, VIRTIO_NET_HDR_GSO_TCPV6),
            };
            let segments = datagrams.len() > 1;
            VnetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: if segments {
                    gso_type
                } else {
                    VIRTIO_NET_HDR_GSO_NONE
                },
                hdr_len: header_len as u16,
                gso_size: if segments {
                    datagrams[0].len() as u16
                } else {
                    0
                },
                csum_start: ip_header_len as u16,
                csum_offset: 16,
            }
            .write(&mut buf);
            let header = &mut buf[..VNET_HDR_LEN + header_len];
            write_headers(&mut header[VNET_HDR_LEN..], headers, payload_len, None);
            header
        } else {
            let header = &mut buf[..header_len];
            write_headers(header, headers, payload_len, Some(datagrams));
            header
        };

        let mut iov = [IoSlice::new(&[]); 1 + MAX_SEGMENTS];
        iov[0] = IoSlice::new(header);
        for (iov, datagram) in iov[1..].iter_mut().zip(datagrams) {
            *iov = IoSlice::new(datagram);
        }
        self.tun
            .send_vectored(&iov[..1 + datagrams.len()])
            .await
            .ok()
            .and(Some(()))
    }

    /// Takes the sequence number for a data packet with `len` bytes of payload, and returns it with
    /// the flags of the packet
    fn take_seq(&self, len: usize) -> (u32, u8) {
        // Take the sequence number atomically, as other threads or an eBPF program may send at the
        // same time
        let seq = self.numbers().seq.fetch_add(len as u32, Ordering::Relaxed);
        let flags = if self.numbers().flags.load(Ordering::Relaxed) & FLAG_PSH != 0 {
            tcp::TcpFlags::PSH | tcp::TcpFlags::ACK
        } else {
            tcp::TcpFlags::ACK
        };
        (seq, flags)
    }

    /// The acknowledgement number for a data packet, which lags behind if the other end merges
    /// packets, see [`FLAG_MERGE`]
    fn data_ack(&self) -> u32 {
        let numbers = self.numbers();
        let ack = numbers.ack.load(Ordering::Relaxed);
        if numbers.flags.load(Ordering::Relaxed) & FLAG_MERGE != 0 {
            let last_ack = numbers.last_ack.load(Ordering::Relaxed);
            // also when it went back, as reordered packets do
            if (ack.wrapping_sub(last_ack) as i32) < ACK_HOLD as i32 {
                return last_ack;
            }
        }
        numbers.last_ack.store(ack, Ordering::Relaxed);
        ack
    }

    /// Sends a TCP keep-alive probe (zero-length ACK at `seq - 1`) to the other end.
    ///
    /// A return of `None` means the Tun socket returned an error and this socket must be closed.
    pub async fn send_keepalive(&self) -> Option<()> {
        match self.state {
            State::Established => {
                let numbers = self.numbers();
                let seq = numbers.seq.load(Ordering::Relaxed).wrapping_sub(1);
                let buf = self.build_tcp_packet_with_seq_window(
                    seq,
                    tcp::TcpFlags::ACK,
                    KEEPALIVE_WINDOW,
                    None,
                );
                self.tun.send(&buf).await.ok().and(Some(()))
            }
            _ => unreachable!(),
        }
    }

    /// Attempt to receive a datagram from the other end.
    ///
    /// This method takes `&self`, and it can be called safely by multiple threads
    /// at the same time.
    ///
    /// A return of `None` means the TCP connection is broken
    /// and this socket must be closed.
    pub async fn recv(&self, buf: &mut [u8]) -> Option<usize> {
        let leftover = self.leftover.lock().unwrap().take();
        let mut datagrams = match leftover {
            Some(datagrams) => datagrams,
            None => self.recv_batch().await?,
        };
        let datagram = datagrams.split_first();
        if !datagrams.payload.is_empty() {
            *self.leftover.lock().unwrap() = Some(datagrams);
        }
        let copy_len = datagram.len().min(buf.len());
        if copy_len < datagram.len() {
            warn!(
                "Truncating oversized datagram from {}B to {}B buffer in Socket::recv",
                datagram.len(),
                buf.len()
            );
        }
        buf[..copy_len].copy_from_slice(&datagram[..copy_len]);
        Some(copy_len)
    }

    /// Like [`Socket::recv`], but returns all datagrams that were received at once, which are
    /// several if the kernel merged their packets, without copying them. Do not mix with
    /// [`Socket::recv`], which keeps those it has not returned yet.
    pub async fn recv_batch(&self) -> Option<Datagrams> {
        match self.state {
            State::Established => {
                let first = self.first_packet.lock().unwrap().take();
                let received = match first {
                    Some(pkt) => pkt,
                    None => self.incoming.recv_async().await.ok()?,
                };
                let (_v4_packet, tcp_packet) = parse_ip_packet(&received.packet)?;

                if (tcp_packet.get_flags() & tcp::TcpFlags::RST) != 0 {
                    info!("Connection {} reset by peer", self);
                    return None;
                }

                // The server sends its SYN + ACK again until it gets the ACK of the handshake,
                // or a data packet in its place, which may not come for a while
                if (tcp_packet.get_flags() & tcp::TcpFlags::SYN) != 0 {
                    let buf = self.build_tcp_packet(tcp::TcpFlags::ACK, None);
                    if let Err(e) = self.tun.try_send(&buf) {
                        info!("Connection {} unable to send ACK again: {}", self, e);
                    }
                    return Some(Datagrams {
                        payload: Bytes::new(),
                        len: 0,
                    });
                }

                let payload = tcp_packet.payload();

                let numbers = self.numbers();
                let need_ack = if payload.is_empty() {
                    let current_head = numbers.ack.load(Ordering::Relaxed);
                    if tcp_packet.get_sequence() == current_head.wrapping_sub(1) {
                        trace!("{} keepalive packet received", self);
                        true
                    } else if tcp_packet.get_window() == KEEPALIVE_WINDOW {
                        let mut last_reply = self.last_keepalive_reply.lock().unwrap();
                        let now = time::Instant::now();
                        let allow = last_reply.is_none_or(|prev| {
                            now.duration_since(prev) >= KEEPALIVE_REPLY_COOLDOWN
                        });
                        if allow {
                            *last_reply = Some(now);
                            trace!(
                                "{} keepalive probe recognized via window after tail loss",
                                self
                            );
                        }
                        allow
                    } else {
                        false
                    }
                } else {
                    let new_ack = tcp_packet.get_sequence().wrapping_add(payload.len() as u32);
                    let old_ack = numbers.ack.load(Ordering::Relaxed);
                    if (new_ack.wrapping_sub(old_ack) as i32) > 0 {
                        numbers.ack.store(new_ack, Ordering::Relaxed);
                    }
                    let last_ack = numbers.last_ack.load(Ordering::Relaxed);
                    // only sent once the handshake is complete on the other end, and never to an end
                    // that merges packets
                    if numbers.flags.load(Ordering::Relaxed) & (FLAG_PSH | FLAG_MERGE) == 0 {
                        numbers.flags.fetch_or(FLAG_PSH, Ordering::Relaxed);
                    }
                    (new_ack.wrapping_sub(last_ack) as i32) > MAX_UNACKED_LEN as i32
                };

                if need_ack {
                    let buf = self.build_tcp_packet(tcp::TcpFlags::ACK, None);
                    if let Err(e) = self.tun.try_send(&buf) {
                        info!("Connection {} unable to send ACK back: {}", self, e)
                    }
                }

                Some(Datagrams {
                    len: received.segment_len.unwrap_or(payload.len()),
                    payload: received.packet.slice_ref(payload),
                })
            }
            _ => unreachable!(),
        }
    }

    async fn accept(mut self, half_open_guard: HalfOpenGuard) {
        // The SYN + ACK is sent again when the client repeats its SYN, as it did not get the SYN +
        // ACK then, or when nothing arrives in time
        for _ in 0..RETRIES {
            let buf = self.build_handshake_packet(tcp::TcpFlags::SYN | tcp::TcpFlags::ACK);
            // ACK set by constructor
            if let Err(e) = self.tun.send(&buf).await {
                warn!("Unable to send SYN + ACK to {}: {}", self.remote_addr, e);
                return;
            }
            self.state = State::SynReceived;
            info!("Sent SYN + ACK to client");

            let deadline = time::Instant::now() + TIMEOUT;
            loop {
                // An ACK that already arrived completes the connection before it can be closed
                let received = tokio::select! {
                    biased;
                    received = time::timeout_at(deadline, self.incoming.recv_async()) => received,
                    _ = half_open_guard.evicted.notified() => {
                        info!("Closing the incomplete connection from {} for another", self.remote_addr);
                        return;
                    }
                };
                let Ok(received) = received else {
                    info!("Waiting for client ACK timed out");
                    break;
                };
                let Ok(received) = received else {
                    return;
                };
                let Some((_v4_packet, tcp_packet)) = parse_ip_packet(&received.packet) else {
                    continue;
                };
                let flags = tcp_packet.get_flags();

                if (flags & tcp::TcpFlags::RST) != 0 {
                    return;
                }

                if flags == tcp::TcpFlags::SYN
                    && tcp_packet.get_sequence().wrapping_add(1)
                        == self.numbers().ack.load(Ordering::Relaxed)
                {
                    info!("Client sent its SYN again");
                    break;
                }

                // a lost ACK may be replaced by the first data packet, which carries PSH
                if flags & !tcp::TcpFlags::PSH == tcp::TcpFlags::ACK
                    && tcp_packet.get_acknowledgement()
                        == self.numbers().seq.load(Ordering::Relaxed).wrapping_add(1)
                {
                    // found our ACK
                    self.numbers().seq.fetch_add(1, Ordering::Relaxed);
                    if !self.peer_merges() {
                        self.numbers().flags.fetch_or(FLAG_PSH, Ordering::Relaxed);
                    }
                    self.state = State::Established;

                    // The window of the SYN + ACK cannot be scaled, so stateful firewalls such as
                    // conntrack only let 64 KB through from the client, and no longer NAT what
                    // follows, until they see another packet from here with the scaled window.
                    // Send one now, as otherwise the next one may only be the ACK after
                    // MAX_UNACKED_LEN if traffic only goes one way.
                    let ack = self.build_tcp_packet(tcp::TcpFlags::ACK, None);
                    if let Err(e) = self.tun.send(&ack).await {
                        warn!("Unable to send ACK to {}: {}", self.remote_addr, e);
                    }

                    // Preserve the first data packet ahead of `incoming` so subsequent packets
                    // never overtake it.
                    if !tcp_packet.payload().is_empty() {
                        *self.first_packet.lock().unwrap() = Some(received);
                    }

                    drop(half_open_guard);
                    info!("Connection from {:?} established", self.remote_addr);
                    let ready = self.shared.ready.clone();
                    if let Err(e) = ready.send(self).await {
                        error!("Unable to send accepted socket to ready queue: {}", e);
                    }
                    return;
                }

                // anything else, such as a late packet of an earlier connection, is ignored
            }
        }
    }

    async fn connect(&mut self) -> Option<()> {
        for _ in 0..RETRIES {
            let buf = self.build_handshake_packet(tcp::TcpFlags::SYN);
            if let Err(e) = self.tun.send(&buf).await {
                warn!("Unable to send SYN to {}: {}", self.remote_addr, e);
                return None;
            }
            self.state = State::SynSent;
            info!("Sent SYN to server");

            let deadline = time::Instant::now() + TIMEOUT;
            loop {
                let Ok(received) = time::timeout_at(deadline, self.incoming.recv_async()).await
                else {
                    info!("Waiting for SYN + ACK timed out");
                    break;
                };
                let received = received.ok()?;
                let Some((_v4_packet, tcp_packet)) = parse_ip_packet(&received.packet) else {
                    continue;
                };

                if (tcp_packet.get_flags() & tcp::TcpFlags::RST) != 0 {
                    return None;
                }

                if tcp_packet.get_flags() == tcp::TcpFlags::SYN | tcp::TcpFlags::ACK
                    && tcp_packet.get_acknowledgement()
                        == self.numbers().seq.load(Ordering::Relaxed).wrapping_add(1)
                {
                    // found our SYN + ACK
                    self.numbers().seq.fetch_add(1, Ordering::Relaxed);
                    self.numbers()
                        .ack
                        .store(tcp_packet.get_sequence().wrapping_add(1), Ordering::Relaxed);
                    if tcp_packet.get_window() == MERGE_WINDOW {
                        self.numbers().flags.fetch_or(FLAG_MERGE, Ordering::Relaxed);
                    }

                    // send ACK to finish handshake
                    let buf = self.build_tcp_packet(tcp::TcpFlags::ACK, None);
                    if let Err(e) = self.tun.send(&buf).await {
                        warn!(
                            "Unable to send handshake ACK to {}: {}",
                            self.remote_addr, e
                        );
                        return None;
                    }

                    self.state = State::Established;

                    info!("Connection to {:?} established", self.remote_addr);
                    return Some(());
                }

                // anything else is ignored
            }
        }

        None
    }
}

/// How many of `datagrams` from the start can be written at once for the kernel to split: those of
/// the length of the first, and a shorter one at the end
fn segments(datagrams: &[&[u8]]) -> usize {
    let len = datagrams[0].len();
    let mut total = len;
    let mut count = 1;
    if len == 0 {
        return count;
    }
    while let Some(next) = datagrams.get(count).map(|d| d.len()) {
        if next > len || next == 0 || count == MAX_SEGMENTS || total + next > MAX_SEGMENTS_LEN {
            break;
        }
        total += next;
        count += 1;
        if next < len {
            break;
        }
    }
    count
}

impl Drop for Socket {
    /// Drop the socket and close the TCP connection
    fn drop(&mut self) {
        let tuple = AddrTuple::new(self.local_addr, self.remote_addr);
        // dissociates ourself from the dispatch map
        assert!(self.shared.tuples.write().unwrap().remove(&tuple).is_some());
        // The caches of the reader tasks may keep the queue itself alive for longer
        drop(self.incoming.drain());
        // purge cache, which fails if no reader task is left, e.g. when shutting down
        let _ = self.shared.tuples_purge.send(tuple);

        let buf = build_tcp_packet(
            self.local_addr,
            self.remote_addr,
            self.numbers().seq.load(Ordering::Relaxed),
            0,
            tcp::TcpFlags::RST,
            None,
        );
        if let Err(e) = self.tun.try_send(&buf) {
            warn!("Unable to send RST to remote end: {}", e);
        }

        info!("Fake TCP connection to {} closed", self);
    }
}

impl fmt::Display for Socket {
    /// User-friendly string representation of the socket
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "(Fake TCP connection from {} to {})",
            self.local_addr, self.remote_addr
        )
    }
}

/// A userspace TCP state machine
impl Stack {
    /// Create a new stack, `tun` is an array of [`Tun`].
    /// When more than one [`Tun`] object is passed in, same amount
    /// of reader will be spawned later. This allows user to utilize the performance
    /// benefit of Multiqueue Tun support on machines with SMP.
    ///
    /// `merge` says when the other ends are told that this end takes packets merged by GRO, see
    /// [`MERGE_WINDOW`], which is only worth it if the Tun interface passes them on as they are,
    /// see [`Tun::gro`].
    pub fn new(
        tun: Vec<Tun>,
        local_ip: Ipv4Addr,
        local_ip6: Option<Ipv6Addr>,
        merge: Merge,
    ) -> Stack {
        Self::new_with_options(tun, local_ip, local_ip6, merge, false)
    }

    /// Create a new stack with explicit legacy-sequence compatibility option.
    /// When `legacy_seq` is `false` (default), every connection uses a randomized initial TCP
    /// sequence number (ISN) and accepts any peer SYN sequence number.
    pub fn new_with_options(
        tun: Vec<Tun>,
        local_ip: Ipv4Addr,
        local_ip6: Option<Ipv6Addr>,
        merge: Merge,
        legacy_seq: bool,
    ) -> Stack {
        let tun: Vec<Arc<Tun>> = tun.into_iter().map(Arc::new).collect();
        let (ready_tx, ready_rx) = mpsc::channel(MPSC_BUFFER_LEN);
        let (tuples_purge_tx, _tuples_purge_rx) = broadcast::channel(16);
        let shared = Arc::new(Shared {
            tuples: RwLock::new(HashMap::new()),
            tun: tun.clone(),
            listening: RwLock::new(HashSet::new()),
            allowed_peers: RwLock::new(None),
            ready: ready_tx,
            tuples_purge: tuples_purge_tx.clone(),
            half_open: Arc::default(),
            queued_bytes: Arc::new(AtomicUsize::new(0)),
            stats: Arc::new(StackStats::default()),
            merge,
            legacy_seq,
        });

        for t in tun {
            tokio::spawn(Stack::reader_task(
                t,
                shared.clone(),
                tuples_purge_tx.subscribe(),
            ));
        }

        Stack {
            shared,
            local_ip,
            local_ip6,
            ready: ready_rx,
        }
    }

    /// What this stack had to drop, which keeps counting
    pub fn stats(&self) -> Arc<StackStats> {
        self.shared.stats.clone()
    }

    /// Restricts incoming SYN packets on listening ports to the given peer IPs.
    /// `None` allows SYN from any IP address.
    pub fn set_allowed_peers(&self, peers: Option<HashSet<IpAddr>>) {
        *self.shared.allowed_peers.write().unwrap() = peers;
    }

    /// Splits this stack into a cloneable outbound [`StackDialer`] and an inbound [`StackListener`]
    /// sharing the same underlying TUN reader tasks and state.
    pub fn split(self) -> (StackDialer, StackListener) {
        (
            StackDialer {
                shared: self.shared.clone(),
                local_ip: self.local_ip,
                local_ip6: self.local_ip6,
            },
            StackListener {
                shared: self.shared,
                ready: self.ready,
            },
        )
    }

    /// Listens for incoming connections on the given `port`.
    pub fn listen(&mut self, port: u16) {
        assert!(self.shared.listening.write().unwrap().insert(port));
    }

    /// Accepts an incoming connection.
    pub async fn accept(&mut self) -> Socket {
        self.ready.recv().await.unwrap()
    }

    /// Connects to the remote end. `None` returned means
    /// the connection attempt failed.
    pub async fn connect(&self, addr: SocketAddr) -> Option<Socket> {
        self.connect_merging(addr, self.shared.merge == Merge::Always)
            .await
    }

    /// Like [`Stack::connect`], but `merges` says whether the other end is told that this end
    /// takes packets merged by GRO, rather than the `merge` of [`Stack::new`]
    pub async fn connect_merging(&self, addr: SocketAddr, merges: bool) -> Option<Socket> {
        connect_merging_shared(&self.shared, self.local_ip, self.local_ip6, addr, merges).await
    }

    async fn reader_task(
        tun: Arc<Tun>,
        shared: Arc<Shared>,
        mut tuples_purge: broadcast::Receiver<AddrTuple>,
    ) {
        let mut tuples: HashMap<AddrTuple, Incoming> = HashMap::new();
        let mut read_buf = BytesMut::new();
        let vnet_hdr_len = if tun.vnet_hdr() { VNET_HDR_LEN } else { 0 };
        // packets merged by GRO are up to the largest IP packet; non-GRO must still hold mux + FEC + headers
        let max_len = vnet_hdr_len
            + if tun.gro() {
                u16::MAX as usize
            } else {
                (MAX_PACKET_LEN + MAX_HEADER_LEN + 64).max(2048)
            };

        loop {
            if read_buf.len() < max_len {
                read_buf = BytesMut::zeroed(READ_BUF_LEN);
            }

            tokio::select! {
                size = tun.recv(&mut read_buf[..max_len]) => {
                    let size = match size {
                        Ok(s) => s,
                        Err(e) => {
                            warn!("TUN recv error: {e}");
                            tokio::time::sleep(time::Duration::from_millis(10)).await;
                            continue;
                        }
                    };
                    let mut buf = read_buf.split_to(size);
                    if size < vnet_hdr_len {
                        continue;
                    }
                    let segment_len = (vnet_hdr_len > 0)
                        .then(|| VnetHdr::read(&buf.split_to(vnet_hdr_len)).tcp_segment_len())
                        .flatten();
                    let buf = buf.freeze();

                    match parse_ip_packet(&buf) {
                        Some((ip_packet, tcp_packet)) => {
                            let local_addr =
                                SocketAddr::new(ip_packet.get_destination(), tcp_packet.get_destination());
                            let remote_addr = SocketAddr::new(ip_packet.get_source(), tcp_packet.get_source());

                            let tuple = AddrTuple::new(local_addr, remote_addr);
                            let has_payload = !tcp_packet.payload().is_empty();
                            if let Some(c) = tuples.get(&tuple) {
                                match c.push(&buf, segment_len, has_payload) {
                                    Ok(()) => continue,
                                    Err(PushError::Full) => {
                                        shared.stats.rx_queue_drops.fetch_add(1, Ordering::Relaxed);
                                        trace!("Queue full for {:?}, dropping incoming packet", tuple);
                                        continue;
                                    }
                                    Err(PushError::Disconnected) => {
                                        // The connection is closed but its purge has not been seen yet, and a
                                        // new connection may already use the same tuple, so fall through to
                                        // the slow path below
                                        trace!("Cache hit, but receiver already closed, removing cached tuple");
                                        tuples.remove(&tuple);
                                    }
                                }
                            }

                            trace!("Cache miss, checking the shared tuples table for connection");
                            let sender = {
                                let tuples = shared.tuples.read().unwrap();
                                tuples.get(&tuple).cloned()
                            };

                            if let Some(c) = sender {
                                trace!("Storing connection information into local tuples");
                                tuples.insert(tuple, c.clone());
                                if let Err(PushError::Full) = c.push(&buf, segment_len, has_payload) {
                                    shared.stats.rx_queue_drops.fetch_add(1, Ordering::Relaxed);
                                    trace!("Queue full while dispatching, dropping packet");
                                }
                                continue;
                            }

                            if tcp_packet.get_flags() == tcp::TcpFlags::SYN
                                && shared
                                    .listening
                                    .read()
                                    .unwrap()
                                    .contains(&tcp_packet.get_destination())
                            {
                                let peer_allowed = {
                                    let allowed = shared.allowed_peers.read().unwrap();
                                    allowed
                                        .as_ref()
                                        .is_none_or(|peers| peers.contains(&remote_addr.ip()))
                                };
                                if !peer_allowed {
                                    shared.stats.rejected_syn.fetch_add(1, Ordering::Relaxed);
                                    trace!(
                                        "Silently dropping SYN from unlisted peer {}",
                                        remote_addr
                                    );
                                    continue;
                                }

                                // SYN seen on listening socket
                                let valid_syn = if shared.legacy_seq {
                                    tcp_packet.get_sequence() == 0
                                } else {
                                    true
                                };
                                if valid_syn {
                                    let peer_merges = tcp_packet.get_window() == MERGE_WINDOW;
                                    let mut shared_tuples = shared.tuples.write().unwrap();
                                    match shared_tuples.entry(tuple.clone()) {
                                        Entry::Occupied(_) => {
                                            trace!("Duplicate SYN for {:?}, ignoring", tuple);
                                        }
                                        Entry::Vacant(entry) => {
                                            if let Some(guard) = HalfOpen::admit(&shared.half_open, &shared.stats) {
                                                let (sock, incoming) = Socket::new(
                                                    shared.clone(),
                                                    tun.clone(),
                                                    local_addr,
                                                    remote_addr,
                                                    Some(tcp_packet.get_sequence().wrapping_add(1)),
                                                    match shared.merge {
                                                        Merge::Never => false,
                                                        Merge::Always => true,
                                                        Merge::WithPeer => peer_merges,
                                                    },
                                                    peer_merges,
                                                );
                                                entry.insert(incoming);
                                                tokio::spawn(sock.accept(guard));
                                            } else {
                                                trace!("Too many incomplete connections, dropping SYN from {}", remote_addr);
                                            }
                                        }
                                    }
                                } else {
                                    trace!("Bad TCP SYN packet from {}, sending RST", remote_addr);
                                    let buf = build_tcp_packet(
                                        local_addr,
                                        remote_addr,
                                        0,
                                        tcp_packet.get_sequence().wrapping_add(tcp_packet.payload().len() as u32 + 1), // +1 because of SYN flag set
                                        tcp::TcpFlags::RST | tcp::TcpFlags::ACK,
                                        None,
                                    );
                                    if let Err(e) = shared.tun[0].try_send(&buf) {
                                        warn!("Unable to send RST to {}: {}", remote_addr, e);
                                    }
                                }
                            } else if (tcp_packet.get_flags() & tcp::TcpFlags::RST) == 0 {
                                info!("Unknown TCP packet from {}, sending RST", remote_addr);
                                let buf = build_tcp_packet(
                                    local_addr,
                                    remote_addr,
                                    tcp_packet.get_acknowledgement(),
                                    tcp_packet.get_sequence().wrapping_add(tcp_packet.payload().len() as u32),
                                    tcp::TcpFlags::RST | tcp::TcpFlags::ACK,
                                    None,
                                );
                                if let Err(e) = shared.tun[0].try_send(&buf) {
                                    warn!("Unable to send RST to {}: {}", remote_addr, e);
                                }
                            }
                        }
                        None => {
                            continue;
                        }
                    }
                },
                tuple = tuples_purge.recv() => {
                    match tuple {
                        Ok(tuple) => {
                            tuples.remove(&tuple);
                            trace!("Removed cached tuple: {:?}", tuple);
                        }
                        // The channel only holds so many purges, and this task does not read it while
                        // a connection's queue is full. The cache only mirrors `shared.tuples`, so it
                        // can simply be rebuilt.
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            info!("Missed {} cached tuple purges, clearing the cache", skipped);
                            tuples.clear();
                        }
                        // `shared` holds a sender, so the channel is never closed
                        Err(broadcast::error::RecvError::Closed) => unreachable!(),
                    }
                }
            }
        }
    }
}

const EPHEMERAL_START: u16 = 32768;
const EPHEMERAL_END: u16 = 60999;
const EPHEMERAL_LEN: u16 = EPHEMERAL_END - EPHEMERAL_START + 1;

fn pick_ephemeral_port<F>(base: u16, listening: &HashSet<u16>, mut is_in_use: F) -> Option<u16>
where
    F: FnMut(u16) -> bool,
{
    for offset in 0..EPHEMERAL_LEN {
        let local_port = EPHEMERAL_START + (base + offset) % EPHEMERAL_LEN;
        if listening.contains(&local_port) || is_in_use(local_port) {
            continue;
        }
        return Some(local_port);
    }
    None
}

async fn connect_merging_shared(
    shared: &Arc<Shared>,
    local_ip: Ipv4Addr,
    local_ip6: Option<Ipv6Addr>,
    addr: SocketAddr,
    merges: bool,
) -> Option<Socket> {
    let mut rng = SmallRng::from_os_rng();
    let base = rng.random_range(0..EPHEMERAL_LEN);
    let ip = if addr.is_ipv4() {
        IpAddr::V4(local_ip)
    } else {
        IpAddr::V6(local_ip6.expect("IPv6 local address undefined"))
    };

    let sock_opt = {
        let listening = shared.listening.read().unwrap();
        let mut tuples = shared.tuples.write().unwrap();
        pick_ephemeral_port(base, &listening, |port| {
            let tuple = AddrTuple::new(SocketAddr::new(ip, port), addr);
            tuples.contains_key(&tuple)
        })
        .map(|local_port| {
            let local_addr = SocketAddr::new(ip, local_port);
            let tuple = AddrTuple::new(local_addr, addr);
            let (sock, incoming) = Socket::new(
                shared.clone(),
                shared.tun.choose(&mut rng).unwrap().clone(),
                local_addr,
                addr,
                None,
                // the server has not said anything yet
                merges,
                false,
            );
            assert!(tuples.insert(tuple, incoming).is_none());
            sock
        })
    };

    match sock_opt {
        Some(mut sock) => sock.connect().await.map(|_| sock),
        None => {
            error!(
                "Fake TCP connection to {} failed, emphemeral port number exhausted",
                addr
            );
            None
        }
    }
}

impl StackDialer {
    /// What this stack had to drop, which keeps counting
    pub fn stats(&self) -> Arc<StackStats> {
        self.shared.stats.clone()
    }

    /// Restricts incoming SYN packets on listening ports to the given peer IPs.
    pub fn set_allowed_peers(&self, peers: Option<HashSet<IpAddr>>) {
        *self.shared.allowed_peers.write().unwrap() = peers;
    }

    /// Connects to the remote end. `None` returned means the connection attempt failed.
    pub async fn connect(&self, addr: SocketAddr) -> Option<Socket> {
        self.connect_merging(addr, self.shared.merge == Merge::Always)
            .await
    }

    /// Like [`StackDialer::connect`], with an explicit GRO merge advertisement flag.
    pub async fn connect_merging(&self, addr: SocketAddr, merges: bool) -> Option<Socket> {
        connect_merging_shared(&self.shared, self.local_ip, self.local_ip6, addr, merges).await
    }
}

impl StackListener {
    /// What this stack had to drop, which keeps counting
    pub fn stats(&self) -> Arc<StackStats> {
        self.shared.stats.clone()
    }

    /// Restricts incoming SYN packets on listening ports to the given peer IPs.
    pub fn set_allowed_peers(&self, peers: Option<HashSet<IpAddr>>) {
        *self.shared.allowed_peers.write().unwrap() = peers;
    }

    /// Listens for incoming connections on the given `port`.
    pub fn listen(&mut self, port: u16) {
        assert!(self.shared.listening.write().unwrap().insert(port));
    }

    /// Accepts an incoming connection.
    pub async fn accept(&mut self) -> Socket {
        self.ready.recv().await.unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runs(lens: &[usize]) -> Vec<usize> {
        let bufs: Vec<Vec<u8>> = lens.iter().map(|&len| vec![0; len]).collect();
        let datagrams: Vec<&[u8]> = bufs.iter().map(Vec::as_slice).collect();
        let mut rest = &datagrams[..];
        let mut runs = Vec::new();
        while !rest.is_empty() {
            let n = segments(rest);
            runs.push(n);
            rest = &rest[n..];
        }
        runs
    }

    const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    /// A connected client and server socket, and the stacks that keep them going
    async fn connected(offload: bool) -> (Stack, Stack, Socket, Socket) {
        let merge = if offload { Merge::Always } else { Merge::Never };
        let (a, b) = Tun::test_pair(offload).unwrap();
        let client = Stack::new(vec![a], CLIENT_IP, None, merge);
        let mut server = Stack::new(vec![b], SERVER_IP, None, merge);
        server.listen(9000);
        let addr = SocketAddr::new(SERVER_IP.into(), 9000);
        let c = client.connect(addr).await.expect("connect");
        c.send(b"first").await.unwrap();
        let s = time::timeout(time::Duration::from_secs(5), server.accept())
            .await
            .expect("accept");
        (client, server, c, s)
    }

    const SPOOFED_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 99);

    /// A client and a server stack, and the end of the link at the server to write packets to.
    /// What the server sends to [`SPOOFED_IP`] is lost, as with the answers to spoofed packets.
    fn spoofable() -> (Stack, Stack, Arc<Tun>) {
        let (client_tun, client_end) = Tun::test_pair(false).unwrap();
        let (server_tun, server_end) = Tun::test_pair(false).unwrap();
        let (client_end, server_end) = (Arc::new(client_end), Arc::new(server_end));
        for (from, to) in [(&client_end, &server_end), (&server_end, &client_end)] {
            let (from, to) = (from.clone(), to.clone());
            tokio::spawn(async move {
                let mut buf = [0; 4096];
                while let Ok(n) = from.recv(&mut buf).await {
                    if buf[16..20] != SPOOFED_IP.octets() {
                        let _ = to.send(&buf[..n]).await;
                    }
                }
            });
        }
        let client = Stack::new(vec![client_tun], CLIENT_IP, None, Merge::Never);
        let mut server = Stack::new(vec![server_tun], SERVER_IP, None, Merge::Never);
        server.listen(9000);
        (client, server, server_end)
    }

    async fn spoof_syn(link: &Tun, port: u16) {
        let from = SocketAddr::new(SPOOFED_IP.into(), port);
        let to = SocketAddr::new(SERVER_IP.into(), 9000);
        let syn = build_tcp_packet(from, to, 1, 0, tcp::TcpFlags::SYN, None);
        link.send(&syn).await.unwrap();
    }

    #[test]
    fn half_open_connections_and_their_tasks_are_limited() {
        let half_open = Arc::default();
        let stats = StackStats::default();
        let admit = || HalfOpen::admit(&half_open, &stats);
        let mut guards: Vec<_> = (0..MAX_HALF_OPEN_TASKS).map(|_| admit().unwrap()).collect();
        assert_eq!(half_open.lock().unwrap().connections.len(), MAX_HALF_OPEN);
        // Those that made room have not ended yet.
        assert!(admit().is_none());
        assert_eq!(half_open.lock().unwrap().connections.len(), MAX_HALF_OPEN);
        drop(guards.remove(0));
        guards.push(admit().unwrap());
        assert_eq!(half_open.lock().unwrap().connections.len(), MAX_HALF_OPEN);
        drop(guards);
        let half_open = half_open.lock().unwrap();
        assert!(half_open.connections.is_empty());
        assert_eq!(half_open.tasks, 0);
    }

    #[tokio::test]
    async fn unanswered_connections_do_not_keep_others_out() {
        let (client, mut server, link) = spoofable();
        for port in 0..3 * MAX_HALF_OPEN as u16 {
            spoof_syn(&link, 10_000 + port).await;
            tokio::task::yield_now().await;
        }
        time::sleep(time::Duration::from_millis(100)).await;
        let addr = SocketAddr::new(SERVER_IP.into(), 9000);
        let c = time::timeout(time::Duration::from_millis(900), client.connect(addr))
            .await
            .expect("the first SYN has to be enough")
            .unwrap();
        c.send(b"hello").await.unwrap();
        let s = time::timeout(time::Duration::from_secs(1), server.accept())
            .await
            .unwrap();

        // Once connected, it is not affected by more of them.
        for port in 0..2 * MAX_HALF_OPEN as u16 {
            spoof_syn(&link, 30_000 + port).await;
            tokio::task::yield_now().await;
        }
        let batch = time::timeout(time::Duration::from_secs(1), s.recv_batch())
            .await
            .unwrap();
        assert_eq!(&batch.unwrap().payload()[..], b"hello");
        s.send(b"back").await.unwrap();
        let batch = time::timeout(time::Duration::from_secs(1), c.recv_batch())
            .await
            .unwrap();
        assert!(batch.is_some());
    }

    #[tokio::test]
    async fn receive_queue_is_limited_in_bytes() {
        let (_client, _server, c, s) = connected(true).await;
        let datagram = [7u8; 1400];
        let batch = [&datagram[..]; 45];
        for _ in 0..200 {
            c.send_many(&batch).await.unwrap();
        }
        time::sleep(time::Duration::from_millis(300)).await;

        let mut queued = 0;
        while let Ok(Some(d)) =
            time::timeout(time::Duration::from_millis(200), s.recv_batch()).await
        {
            queued += d.payload().len();
        }
        assert!(queued > 1024 * 1024, "only {queued} bytes were queued");
        assert!(queued <= 2 * 1024 * 1024, "{queued} bytes were queued");
    }

    fn queue(total: &Arc<AtomicUsize>) -> Arc<QueueBytes> {
        Arc::new(QueueBytes {
            queued: AtomicUsize::new(0),
            total: total.clone(),
        })
    }

    #[test]
    fn charges_end_when_dropped_or_refused() {
        let total = Arc::new(AtomicUsize::new(0));
        let q = queue(&total);
        let full = q.charge(MAX_QUEUED_BYTES_PER_SOCKET).unwrap();
        assert!(q.charge(1).is_none());
        assert_eq!(
            total.load(Ordering::Relaxed),
            MAX_QUEUED_BYTES_PER_SOCKET,
            "a refused charge must not stay"
        );
        drop(full);
        assert_eq!(q.queued.load(Ordering::Relaxed), 0);
        assert_eq!(total.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn an_empty_queue_takes_a_packet_although_the_stack_is_full() {
        let total = Arc::new(AtomicUsize::new(MAX_QUEUED_BYTES));
        let q = queue(&total);
        let first = q.charge(1500);
        assert!(first.is_some());
        assert!(q.charge(1500).is_none());
    }

    #[test]
    fn a_full_queue_still_takes_packets_without_payload_and_reports_disconnects() {
        let total = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = flume::bounded(MPMC_BUFFER_LEN);
        let incoming = Incoming {
            tx,
            bytes: queue(&total),
        };
        let data = Bytes::from(vec![0; MAX_QUEUED_BYTES_PER_SOCKET]);
        let rst = Bytes::from_static(&[0; 40]);
        assert!(incoming.push(&data, None, true).is_ok());
        assert!(matches!(
            incoming.push(&data, None, true),
            Err(PushError::Full)
        ));
        assert!(incoming.push(&rst, None, false).is_ok());
        drop(rx);
        assert!(matches!(
            incoming.push(&data, None, true),
            Err(PushError::Disconnected)
        ));
    }

    #[tokio::test]
    async fn closing_a_socket_releases_its_queue() {
        let (_client, server, c, s) = connected(true).await;
        let datagram = [7u8; 1400];
        for _ in 0..20 {
            c.send_many(&[&datagram[..]; 45]).await.unwrap();
        }
        time::sleep(time::Duration::from_millis(200)).await;
        assert!(server.shared.queued_bytes.load(Ordering::Relaxed) > 0);
        drop(s);
        time::sleep(time::Duration::from_millis(200)).await;
        assert_eq!(server.shared.queued_bytes.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn segments_of_the_same_length() {
        // a shorter one ends a run, a longer one starts another
        assert_eq!(runs(&[100, 100, 100, 50, 100, 200, 200]), [4, 1, 2]);
        // empty ones go on their own
        assert_eq!(runs(&[100, 0, 0, 100]), [1, 1, 1, 1]);
        // up to MAX_SEGMENTS, and up to MAX_SEGMENTS_LEN bytes
        assert_eq!(runs(&[10; MAX_SEGMENTS + 1]), [MAX_SEGMENTS, 1]);
        let n = MAX_SEGMENTS_LEN / 1400;
        assert_eq!(runs(&vec![1400; n + 1]), [n, 1]);
    }

    #[test]
    fn datagrams_of_a_merged_packet() {
        let mut datagrams = Datagrams {
            payload: Bytes::from_static(b"aaabbbcc"),
            len: 3,
        };
        let all: Vec<&[u8]> = datagrams.iter().collect();
        assert_eq!(all, [&b"aaa"[..], b"bbb", b"cc"]);
        assert_eq!(datagrams.split_first(), &b"aaa"[..]);
        assert_eq!(datagrams.split_first(), &b"bbb"[..]);
        assert_eq!(datagrams.split_first(), &b"cc"[..]);
        assert!(datagrams.payload.is_empty());

        let empty = Datagrams {
            payload: Bytes::new(),
            len: 0,
        };
        assert_eq!(empty.iter().count(), 0);
    }

    #[test]
    fn stack_dialer_is_clone_send_sync() {
        fn assert_dialer<T: Clone + Send + Sync>() {}
        assert_dialer::<StackDialer>();
    }

    #[tokio::test]
    async fn stack_split_allows_simultaneous_bidirectional_connect_and_accept() {
        let (a_tun, b_tun) = Tun::test_pair(false).unwrap();
        let stack_a = Stack::new(vec![a_tun], CLIENT_IP, None, Merge::Never);
        let stack_b = Stack::new(vec![b_tun], SERVER_IP, None, Merge::Never);

        let (a_dialer, mut a_listener) = stack_a.split();
        let (b_dialer, mut b_listener) = stack_b.split();

        a_listener.listen(14100);
        b_listener.listen(14101);

        let a_to_b_addr = SocketAddr::new(SERVER_IP.into(), 14101);
        let b_to_a_addr = SocketAddr::new(CLIENT_IP.into(), 14100);

        let (fwd_c, rev_c) = tokio::join!(
            a_dialer.connect(a_to_b_addr),
            b_dialer.connect(b_to_a_addr),
        );
        let fwd_c = fwd_c.expect("forward connect");
        let rev_c = rev_c.expect("reverse connect");

        fwd_c.send(b"fwd-ping").await.unwrap();
        rev_c.send(b"rev-ping").await.unwrap();

        let (fwd_s, rev_s) = tokio::join!(
            time::timeout(time::Duration::from_secs(3), b_listener.accept()),
            time::timeout(time::Duration::from_secs(3), a_listener.accept()),
        );
        let fwd_s = fwd_s.expect("b accept forward");
        let rev_s = rev_s.expect("a accept reverse");

        let b1 = time::timeout(time::Duration::from_secs(2), fwd_s.recv_batch())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&b1.payload()[..], b"fwd-ping");

        let b2 = time::timeout(time::Duration::from_secs(2), rev_s.recv_batch())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&b2.payload()[..], b"rev-ping");
    }

    #[tokio::test]
    async fn allowed_peers_drops_unlisted_syn_and_increments_rejected_syn() {
        let (client, mut server, link) = spoofable();
        server.set_allowed_peers(Some([IpAddr::V4(CLIENT_IP)].into_iter().collect()));

        for port in 0..5u16 {
            spoof_syn(&link, 20_000 + port).await;
        }
        time::sleep(time::Duration::from_millis(120)).await;

        assert_eq!(
            server.stats().rejected_syn.load(Ordering::Relaxed),
            5,
            "every unlisted SYN must be silently dropped and counted"
        );
        assert_eq!(
            server.shared.half_open.lock().unwrap().connections.len(),
            0,
            "unlisted SYN must not allocate half-open slots"
        );

        let addr = SocketAddr::new(SERVER_IP.into(), 9000);
        let c = time::timeout(time::Duration::from_secs(2), client.connect(addr))
            .await
            .expect("allowed client connect timeout")
            .expect("allowed client connect");
        c.send(b"ok").await.unwrap();
        let s = time::timeout(time::Duration::from_secs(2), server.accept())
            .await
            .expect("allowed client accept");
        let batch = time::timeout(time::Duration::from_secs(2), s.recv_batch())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&batch.payload()[..], b"ok");
    }

    #[test]
    fn ephemeral_port_selection_skips_listening_ports() {
        let mut listening = HashSet::new();
        for p in 32768u16..=60999u16 {
            if p != 45000 {
                listening.insert(p);
            }
        }
        let chosen = pick_ephemeral_port(0, &listening, |_| false);
        assert_eq!(chosen, Some(45000));

        listening.insert(45000);
        assert_eq!(pick_ephemeral_port(0, &listening, |_| false), None);
    }
}
