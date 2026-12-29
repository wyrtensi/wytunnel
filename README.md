# WyTunnel

**WyTunnel** (`wyrtensi/wytunnel`) is a high-performance, low-memory UDP tunnel written in Rust supporting **FakeTCP**, raw **IPsec ESP (`IP proto 50`)**, and **L2TPv3 over IP (`IP proto 115`)** with **independent TX/RX transport selection** and **optional automatic failover/failback**. It is designed for bridging UDP protocols (WireGuard, QUIC, custom UDP encapsulations) across links where raw UDP or TCP is throttled, filtered, or asymmetrically blocked.

## Features

- **Unified FakeTCP Engine (`oexi` + `sagan` + `b1gbr0` + `mYmNeo`):**
  - **eBPF `clsact` NIC offload + GSO/GRO batching** (with automatic userspace fallback) and `4 MiB` UDP receive buffers (`oexi/phantun`).
  - **SIMD Reed-Solomon FEC** (`--fec K:M`, `x86_64` + `aarch64`) for lossy links, zero extra latency when packets arrive intact (`oexi/phantun`).
  - **Handshake & Sequence Customization:** randomized TCP Initial Sequence Numbers (ISN) by default (`--legacy-seq` opt-out), customizable post-FakeTCP handshake packets (`--handshake-mode none|tls13|http-ws|custom` with optional `--handshake-sni` / `--handshake-path`, plus legacy `--handshake-packet` / `--handshake-packet-data` and `--filter-handshake`), and `--fwmark` policy-routing support (`sagan/phantun`).
  - **eBPF-aware Keepalive & Session Lifecycle:** generation-tracked sessions and incoming-packet-anchored keepalive probes that read BPF `last_rx_ns` / `rx` counters so active offloaded connections are never closed as idle (`b1gbr0/phantun` coordinated with `oexi` BPF maps).
  - **Multi-Client Server Safety:** ephemeral per-client UDP sockets without `SO_REUSEPORT` (`mYmNeo/phantun`), preventing 4-tuple collisions under concurrent client load.
- **Optional Persistent Multi-Stream Pool (`--pool-size N` / `--pool-mode`):**
  - Keeps `N` persistent pre-warmed FakeTCP streams open 24/7 (`0` disables pooling and runs classic per-client direct mode; e.g. `10` streams per peer for always-warm bridges).
  - **Staggered Startup (`--pool-stagger-min-ms` / `--pool-stagger-max-ms`):** opens pool streams with `150–300 ms` random jitter (avoiding SYN-flood bursts), each with its own random TCP ISN and optional handshake packet.
  - **6-Byte Binary Client Multiplexing (`mux.rs`):** prepends a compact 6-byte header (`client_session_id` + `flags` + `version`) instead of text/base64 framing. Uses **deterministic sticky hashing** (`(client_ip, client_port) -> healthy stream`), never per-packet round-robin, avoiding packet reordering inside inner tunnels.
  - **Zero-Delay Failover & Seamless Scheduled Rotation:** if any stream drops or misses keepalives, affected clients immediately re-pin onto remaining healthy streams (`0 ms` pause) while a replacement reconnects asynchronously. `--pool-rotate-interval` (default `2700s`) proactively opens a fresh `(N+1)`th stream, migrates new traffic away, drains in-flight return packets for `--pool-rotate-drain` seconds, and closes the oldest stream cleanly so no single flow runs forever.
  - **Bidirectional Initiation & Self-Healing Auto Mode (`--connect-mode forward|reverse|auto`):** supports classic client-initiated (`forward`), server-initiated (`reverse`, for firewalled or egress-filtered clients), and bidirectional self-healing (`auto`) pools. In `auto` mode both endpoints run active and passive FakeTCP stacks simultaneously (`Stack::split()`), enforce an optional `--allow-peer <IP>` SYN allowlist, refill via the reserve direction after `--auto-failover-delay` seconds if the preferred direction fails, and probe recovery back to `--auto-preferred` via a two-phase 30-second canary failback with exponential anti-flapping backoff (`--auto-failback-probe`, opt-out via `--no-auto-failback`). Custom handshake packets automatically follow the TCP SYN initiator on each stream.
  - **Per-Stream FEC:** Reed-Solomon FEC operates cleanly per FakeTCP pool stream because sticky hashing keeps each client's packets ordered within one stream.
- **Raw L3 Wire Transports (`esp`, `l2tpv3`), Independent TX/RX Selection & Optional Failover (`v0.4.0`):**
  - **IPsec ESP (`IP proto 50`, RFC 4303/7634)** and **L2TPv3 over IP (`IP proto 115`, RFC 3931)** directly over Linux `AF_INET SOCK_RAW` with kernel classic-BPF receive filters (`recvmmsg` batching) and zero TUN overhead when running pure raw routes.
  - **Independent TX/RX Transports (`--tx-transport`, `--rx-transport`):** freely mix `faketcp`, `esp`, and `l2tpv3` across opposite directions (for example `--tx-transport faketcp --rx-transport esp` uses stateless unidirectional FakeTCP over raw sockets so asymmetric links with one-way TCP blocks stay up without needing `SYN-ACK`).
  - **Optional Per-Direction Fallback & Failback (`--fallback-transport`, `--fallback-tx`, `--fallback-rx`, `--fallback-delay`, `--fallback-probe-interval`, `--no-fallback-failback`):** automatically switches to healthy fallback transports during blackouts and probes higher-priority transports for recovery (pausing symmetric FakeTCP dialing during raw failover and running single canary probes on failback).
  - **Unified Pre-Shared Key Protection (`--psk` / `--psk-file`, `--cipher chacha20poly1305|none`):** derives separate directional identifiers (`SPI`, `SessionID`/`Cookie`, `Tag`), per-boot session keys via 1-RTT challenge confirmation (restart-safe anti-replay without replay-reset spoofing), and supports both RFC 7634 ChaCha20-Poly1305 AEAD (default) and lightweight BLAKE2s-64 authentication (`--cipher none`).
  - **Policy-Routing Isolation (`--bind-ip`, `--raw-fwmark`):** supports multi-IP hosts by binding raw TX sockets and applying a dedicated `SO_MARK` independently from inner UDP `--fwmark`.
  - **Raw TX Reliability & Automatic Backend Recovery:** attaches a drop-all classic-BPF filter to raw TX sockets so unread packets never pile up, sizes TX buffers cleanly, and automatically restarts the local UDP backend reader on `ECONNREFUSED` when a backend service restarts.
- **Lightweight Local JSON Status Endpoint (`--metrics-listen`):**
  - Zero-dependency HTTP JSON endpoint over a Unix domain socket (`/run/wytunnel/*.sock`) or loopback TCP (`127.0.0.1:<port>`).

## Usage

### 1. Persistent Multi-Stream Pool Mode (Always-Warm Multi-Client Tunnel)

**Server:**
```bash
wytunnel_server \
  --local 14104 \
  --remote 127.0.0.1:51820 \
  --tun wts-0 --tun-local 10.251.0.1 --tun-peer 10.251.0.2 --ipv4-only \
  --pool-mode \
  --keepalive-time 25 --keepalive-interval 5 --keepalive-retries 3 \
  --metrics-listen /run/wytunnel/server-0.sock
```

**Client:**
```bash
wytunnel_client \
  --local 0.0.0.0:41004 \
  --remote <SERVER_IP>:14104 \
  --tun wtc-0 --tun-local 10.250.0.1 --tun-peer 10.250.0.2 --ipv4-only \
  --pool-size 10 --pool-rotate-interval 2700 --pool-rotate-drain 5 \
  --pool-stagger-min-ms 150 --pool-stagger-max-ms 300 \
  --keepalive-time 25 --keepalive-interval 5 --keepalive-retries 3 \
  --metrics-listen /run/wytunnel/client-0.sock
```

### 2. Bidirectional / Reverse Pool Mode (`--connect-mode reverse|auto`)

When the client host cannot initiate outbound TCP connections to the server (or when either direction may be filtered intermittently), run the pool in `reverse` or `auto` mode. Both sides require `--pool-size >= 1` (`--pool-mode` on the server).

**Server (`auto`, preferring forward with automatic reverse failover):**
```bash
wytunnel_server \
  --local 14104 \
  --remote 127.0.0.1:51820 \
  --tun wts-0 --tun-local 10.251.0.1 --tun-peer 10.251.0.2 --ipv4-only \
  --pool-mode --pool-size 10 --pool-rotate-interval 2700 --pool-rotate-drain 5 \
  --connect-mode auto --reverse-remote <CLIENT_IP>:14104 --allow-peer <CLIENT_IP> \
  --auto-preferred forward --auto-failover-delay 15 --auto-failback-probe 120 \
  --keepalive-time 25 --keepalive-interval 5 --keepalive-retries 3 \
  --metrics-listen /run/wytunnel/server-0.sock
```

**Client (`auto`, accepting reverse FakeTCP on `:14104` from `<SERVER_IP>` only):**
```bash
wytunnel_client \
  --local 0.0.0.0:41004 \
  --remote <SERVER_IP>:14104 \
  --tun wtc-0 --tun-local 10.250.0.1 --tun-peer 10.250.0.2 --ipv4-only \
  --connect-mode auto --listen-port 14104 --allow-peer <SERVER_IP> \
  --auto-preferred forward --auto-failover-delay 15 --auto-failback-probe 120 \
  --pool-size 10 --pool-rotate-interval 2700 --pool-rotate-drain 5 \
  --keepalive-time 25 --keepalive-interval 5 --keepalive-retries 3 \
  --metrics-listen /run/wytunnel/client-0.sock
```

For pure `reverse` mode, pass `--connect-mode reverse` on both sides; `--remote` may be omitted on `wytunnel_client` and `--local` may be omitted on `wytunnel_server`. Add `--no-auto-failback` to stay on the reserve direction until it fails rather than running periodic canary probes.

### 3. Raw ESP / L2TPv3, Asymmetric TX/RX, and Optional Failover (`v0.4.0`)

Generate a 32-byte pre-shared key (`openssl rand -hex 32 > /etc/wytunnel/route.psk && chmod 600 /etc/wytunnel/route.psk`) and configure both peers with mirrored TX/RX directions:

**Pure ESP (`IP proto 50`, no TUN device created):**
```bash
# Server
wytunnel_server \
  --remote 127.0.0.1:51820 --peer-ip <CLIENT_IP> \
  --transport esp --cipher chacha20poly1305 --psk-file /etc/wytunnel/route.psk \
  --metrics-listen /run/wytunnel/server-esp.sock

# Client
wytunnel_client \
  --local 0.0.0.0:41004 --peer-ip <SERVER_IP> \
  --transport esp --cipher chacha20poly1305 --psk-file /etc/wytunnel/route.psk \
  --metrics-listen /run/wytunnel/client-esp.sock
```

**Pure L2TPv3 over IP (`IP proto 115`, no TUN device created):**
```bash
# Server
wytunnel_server \
  --remote 127.0.0.1:51820 --peer-ip <CLIENT_IP> \
  --transport l2tpv3 --cipher chacha20poly1305 --psk-file /etc/wytunnel/route.psk \
  --metrics-listen /run/wytunnel/server-l2tpv3.sock

# Client
wytunnel_client \
  --local 0.0.0.0:41004 --peer-ip <SERVER_IP> \
  --transport l2tpv3 --cipher chacha20poly1305 --psk-file /etc/wytunnel/route.psk \
  --metrics-listen /run/wytunnel/client-l2tpv3.sock
```

**Symmetric FakeTCP primary with raw ESP/L2TPv3 fallback (requires pool mode):**
```bash
# Client
wytunnel_client \
  --local 0.0.0.0:41004 --remote <SERVER_IP>:14104 --peer-ip <SERVER_IP> \
  --tun wtc-0 --tun-local 10.250.0.1 --tun-peer 10.250.0.2 --ipv4-only \
  --pool-size 10 \
  --transport faketcp --fallback-transport esp,l2tpv3 \
  --fallback-delay 10 --fallback-probe-interval 60 \
  --psk-file /etc/wytunnel/route.psk

# Server
wytunnel_server \
  --local 14104 --remote 127.0.0.1:51820 --peer-ip <CLIENT_IP> \
  --tun wts-0 --tun-local 10.251.0.1 --tun-peer 10.251.0.2 --ipv4-only \
  --pool-mode \
  --transport faketcp --fallback-transport esp,l2tpv3 \
  --fallback-delay 10 --fallback-probe-interval 60 \
  --psk-file /etc/wytunnel/route.psk
```

**Asymmetric (`uni_faketcp` client->server, `esp` server->client) with L2TPv3 fallback:**
```bash
# Client
wytunnel_client \
  --local 0.0.0.0:41004 --peer-ip <SERVER_IP> --uni-tcp-port 14104 \
  --tx-transport faketcp --rx-transport esp \
  --fallback-tx esp,l2tpv3 --fallback-rx l2tpv3 \
  --fallback-delay 10 --fallback-probe-interval 60 \
  --psk-file /etc/wytunnel/route.psk

# Server (mirrored TX/RX)
wytunnel_server \
  --remote 127.0.0.1:51820 --peer-ip <CLIENT_IP> --uni-tcp-port 14104 \
  --tx-transport esp --rx-transport faketcp \
  --fallback-tx l2tpv3 --fallback-rx esp,l2tpv3 \
  --fallback-delay 10 --fallback-probe-interval 60 \
  --psk-file /etc/wytunnel/route.psk
```

Pass `--cipher none` when inner traffic (e.g. WireGuard) is already encrypted and you want minimal CPU overhead while keeping BLAKE2s-64 packet authentication and a sliding 64-packet anti-replay window with 1-RTT per-boot challenge confirmation. Use `--bind-ip <IPV4>` and `--raw-fwmark <MARK>` (decimal or `0x`-hex) on multi-homed or policy-routed hosts.

#### Wire Transport Flags Reference (`v0.4.0`)

| Flag | Default | Description |
| --- | --- | --- |
| `--transport <faketcp\|esp\|l2tpv3>` | `faketcp` | Shorthand setting both TX and RX primary wire transport |
| `--tx-transport <MODE>` / `--rx-transport <MODE>` | `faketcp` | Independent primary outbound (TX) and inbound (RX) wire transport |
| `--fallback-transport <LIST>` | *(none)* | Comma-separated fallback transports for both TX and RX |
| `--fallback-tx <LIST>` / `--fallback-rx <LIST>` | *(none)* | Independent per-direction fallback transport priority lists |
| `--fallback-delay <3..300>` | `10` | Seconds without TX confirmation before probing fallbacks |
| `--fallback-probe-interval <5..3600>` | `60` | Interval in seconds between failback probes |
| `--fallback-failback` / `--no-fallback-failback` | enabled | Toggle automatic return to higher-priority transports |
| `--psk <HEX_OR_B64>` / `--psk-file <PATH>` | *(required for raw/asym/fallback)* | 32-byte pre-shared key (64 hex chars or base64; `0600` file recommended) |
| `--cipher <chacha20poly1305\|none>` | `chacha20poly1305` | Wire AEAD (`chacha20poly1305`) or BLAKE2s-64 auth-only (`none`) |
| `--peer-ip <IPV4>` | from `--remote` / `--allow-peer` | Explicit peer IPv4 for raw and unidirectional sockets |
| `--bind-ip <IPV4>` | auto | Explicit local source IPv4 for outbound raw sockets |
| `--raw-fwmark <DEC\|0xHEX>` | *(none)* | Linux `SO_MARK` applied to outer raw sockets for policy routing |
| `--uni-tcp-port <1..65535>` | remote/local port | TCP port used when `faketcp` is configured on only TX or only RX |

#### Host Firewall Rules for Raw & Unidirectional Modes

- **`esp` (`IP proto 50`)**: allow inbound `-p 50 -s <PEER_IP>/32 -j ACCEPT` on `INPUT`, and drop kernel `OUTPUT -d <PEER_IP>/32 -p icmp --icmp-type protocol-unreachable -j DROP`.
- **`l2tpv3` (`IP proto 115`)**: allow inbound `-p 115 -s <PEER_IP>/32 -j ACCEPT` on `INPUT`, and drop kernel `OUTPUT -d <PEER_IP>/32 -p icmp --icmp-type protocol-unreachable -j DROP`.
- **Unidirectional `faketcp` RX (`uni_faketcp`)**: allow inbound `-p tcp --dport <PORT> -s <PEER_IP>/32 -j ACCEPT` on `INPUT` and suppress kernel TCP RSTs with `OUTPUT -d <PEER_IP>/32 -p tcp --sport <PORT> --tcp-flags RST RST -j DROP` (no TUN DNAT rule needed).

### 4. Classic Direct Mode (Per-Client FakeTCP + eBPF `clsact` Offload)

Omit `--pool-size` (or pass `--pool-size 0`) on `wytunnel_client` and omit `--pool-mode` on `wytunnel_server` to run classic per-client FakeTCP connections with full in-kernel eBPF `clsact` NIC offload.

### Firewall (`--no-nftables`)

Pass `--no-nftables` if your host manages `ufw`, Docker, or custom `nftables`/`iptables` rules externally, and install explicit MASQUERADE (client WAN) and scoped DNAT/FORWARD (server FakeTCP port from trusted client IPs only) rules around the `--tun` interface.

### Local Metrics JSON (`--metrics-listen`)

`GET /` or `GET /status` returns a single compact JSON document:

```json
{
  "version": "0.4.0",
  "role": "client",
  "mode": "pool",
  "connectMode": "auto",
  "activeDirection": "forward",
  "txTransport": "faketcp",
  "rxTransport": "faketcp",
  "activeTxTransport": "faketcp",
  "activeRxTransport": "faketcp",
  "fallbackTxTransports": ["esp"],
  "fallbackRxTransports": ["esp"],
  "cipher": "chacha20poly1305",
  "transportFailoversTotal": 0,
  "transportFailbacksTotal": 0,
  "uptimeSec": 3600,
  "activeSessions": 12,
  "ebpfMode": "userspace_fallback",
  "fecConfig": null,
  "healthyStreams": 10,
  "forwardHealthyStreams": 10,
  "reverseHealthyStreams": 0,
  "targetStreams": 10,
  "drainingStreams": 0,
  "poolRttMs": 48.20,
  "lastRttSampleAgeMs": 120,
  "rxPackets": 125000,
  "txPackets": 124500,
  "fecRecovered": 0,
  "fecLostGroups": 0,
  "keepaliveResets": 0,
  "failoversTotal": 0,
  "failbacksTotal": 0,
  "rotationsTotal": 1,
  "provisionalStreams": 0,
  "unrepliedSessions": 1,
  "sessionsEvictedUnreplied": 0,
  "sessionsEvictedReplied": 0,
  "sessionsRejected": 0,
  "rxQueueDrops": 0,
  "halfOpenDrops": 0,
  "rejectedSyn": 0,
  "downlinkQueueDropsFull": 0,
  "downlinkQueueDropsClosed": 0,
  "rawRxQueueDropsFull": 0,
  "rawRxQueueDropsClosed": 0,
  "fecParityQueueDrops": 0,
  "rawTxSendErrors": 0,
  "rawTxEnobufs": 0,
  "rawTxWouldBlock": 0,
  "rawTxOversizedDrops": 0,
  "rawTxSendMaxUs": 0,
  "backendSendErrors": 0,
  "backendRefusedReads": 0,
  "backendReaderRestarts": 0,
  "backendSessionsDenied": 0
}
```

In pool mode, the server keeps up to 1024 sessions and the client up to 16384. Once full, a new
session replaces one without a reply, or one whose last reply was more than 30 seconds ago. If
there is none, it is refused. `unrepliedSessions`, `sessionsEvicted*` and `sessionsRejected` show
this. `provisionalStreams` counts server streams whose `POOL_HELLO` has not arrived yet.
`connectMode`, `activeDirection` (`forward`, `reverse`, `mixed`, `none`), `forwardHealthyStreams`,
`reverseHealthyStreams`, `failbacksTotal` and `rejectedSyn` track bidirectional pool state and
`--allow-peer` SYN filtering.
`rxQueueDrops` counts packets beyond the receive queue limits (512 packets or 2 MiB for each
stream, 8 MiB in total), and `halfOpenDrops` counts SYNs beyond the limit of incomplete
connections, where the oldest one makes room for a new one.
`lastRttSampleAgeMs` tracks freshness of the last RTT sample. The `downlinkQueueDrops*`,
`rawRxQueueDrops*`, `fecParityQueueDrops`, `rawTxSendErrors`, `rawTxEnobufs`, `rawTxWouldBlock`,
`rawTxOversizedDrops`, `rawTxSendMaxUs`, and `backend*` counters expose internal queue drops,
separate raw TX `ENOBUFS` vs `EAGAIN`/`WouldBlock` errors, oversized frame drops, max `send`
latency in microseconds, and local UDP backend restarts on `ECONNREFUSED`.

With FEC in direct mode, the eBPF ring buffer takes up to 32 MiB, but at most a sixth of the
memory limit of the service (cgroup v2), such as 8 MiB with `MemoryMax=48M`.

## Roadmap: Raw Transport Rotation & Multi-SA Pools

Unlike FakeTCP (which uses TCP ports and stateful streams that benefit from a persistent multi-stream pool to avoid HoL blocking and per-flow throttling), raw `esp` (`IP proto 50`) and `l2tpv3` (`IP proto 115`) have no transport ports and no TCP HoL blocking. Instead, network state tables and middleboxes identify raw flows by their wire headers:

- **ESP**: 32-bit `SPI` + 32-bit `Seq` (IPsec Child SA)
- **L2TPv3**: 32-bit `Session ID` + 64-bit `Cookie`

Planned extensions for raw modes:

1. **Seamless Make-Before-Break SA Rotation (Rekeying):** periodically (e.g. every 30–45 minutes, mirroring IPsec IKEv2 Child SA rekeying) derive a fresh `SPI` or `(SessionID, Cookie)` + session key via the 1-RTT control channel, temporarily accept both old and new identifiers in the kernel BPF receive filter during a short drain window (e.g. 5 seconds), and retire the old identifier cleanly. This prevents per-SPI/per-SessionID byte or lifetime limits without dropping packets.
2. **Optional Multi-SA Pool (`N` active SPIs / SessionIDs):** maintain `N` active raw identifiers simultaneously with deterministic sticky client hashing (same pattern as FakeTCP pooling) and expanded BPF filter matching for environments where shapers enforce per-SPI/per-SessionID bandwidth caps rather than per-IP-pair limits.

*(Note: rotating wire identifiers keeps the outer IP pair and IP protocol number unchanged; changing the outer protocol profile over time uses transport switching between `esp`, `l2tpv3`, and `faketcp`, or rotating endpoints on multi-IP hosts.)*

## Building

```bash
# Userspace build (no clang / eBPF toolchain required)
cargo build --release --no-default-features

# Full build with embedded eBPF clsact offload (Linux with clang + llvm)
cargo build --release
```

## Releases

Release tarballs (`wytunnel-linux-amd64-musl.tar.gz`, `wytunnel-linux-arm64-musl.tar.gz`) and `SHA256SUMS` are built automatically by `.github/workflows/release.yml` whenever a `v*` tag is pushed:

```bash
./scripts/release.sh v0.4.0 --push
```

## Credits & License

Dual-licensed under `MIT OR Apache-2.0`. See [`CREDITS.md`](./CREDITS.md) for full upstream attribution to Datong Sun (`dndx/phantun`) and community fork authors (`oexi`, `sagan`, `b1gbr0`, `mYmNeo`).
