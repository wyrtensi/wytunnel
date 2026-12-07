# WyTunnel

**WyTunnel** (`wyrtensi/wytunnel`) is a high-performance, low-memory FakeTCP UDP tunnel written in Rust, designed for bridging UDP protocols (WireGuard, QUIC, custom UDP encapsulations) across links where raw UDP is throttled or dropped and classic single-TCP-stream tunnels suffer from Head-of-Line (HoL) blocking.

## Features

- **Unified FakeTCP Engine (`oexi` + `sagan` + `b1gbr0` + `mYmNeo`):**
  - **eBPF `clsact` NIC offload + GSO/GRO batching** (with automatic userspace fallback) and `4 MiB` UDP receive buffers (`oexi/phantun`).
  - **SIMD Reed-Solomon FEC** (`--fec K:M`, `x86_64` + `aarch64`) for lossy links, zero extra latency when packets arrive intact (`oexi/phantun`).
  - **DPI Hardening:** randomized TCP Initial Sequence Numbers (ISN) by default (`--legacy-seq` opt-out), customizable post-FakeTCP handshake mimicry (`--handshake-mode none|tls13|http-ws|custom` with optional `--handshake-sni` / `--handshake-path`, plus legacy `--handshake-packet` / `--handshake-packet-data` and `--filter-handshake`), and `--fwmark` policy-routing support (`sagan/phantun`).
  - **eBPF-aware Keepalive & Session Lifecycle:** generation-tracked sessions and incoming-packet-anchored keepalive probes that read BPF `last_rx_ns` / `rx` counters so active offloaded connections are never closed as idle (`b1gbr0/phantun` coordinated with `oexi` BPF maps).
  - **Multi-Client Server Safety:** ephemeral per-client UDP sockets without `SO_REUSEPORT` (`mYmNeo/phantun`), preventing 4-tuple collisions under concurrent client load.
- **Optional Persistent Multi-Stream Pool (`--pool-size N` / `--pool-mode`):**
  - Keeps `N` persistent pre-warmed FakeTCP streams open 24/7 (`0` disables pooling and runs classic per-client direct mode; e.g. `10` streams per peer for always-warm bridges).
  - **Staggered Startup (`--pool-stagger-min-ms` / `--pool-stagger-max-ms`):** opens pool streams with `150–300 ms` random jitter (avoiding SYN-flood bursts), each with its own random TCP ISN and optional handshake packet.
  - **6-Byte Binary Client Multiplexing (`mux.rs`):** prepends a compact 6-byte header (`client_session_id` + `flags` + `version`) instead of text/base64 framing. Uses **deterministic sticky hashing** (`(client_ip, client_port) -> healthy stream`), never per-packet round-robin, avoiding packet reordering inside inner tunnels.
  - **Zero-Delay Failover & Seamless Scheduled Rotation:** if any stream drops or misses keepalives, affected clients immediately re-pin onto remaining healthy streams (`0 ms` pause) while a replacement reconnects asynchronously. `--pool-rotate-interval` (default `2700s`) proactively opens a fresh `(N+1)`th stream, migrates new traffic away, drains in-flight return packets for `--pool-rotate-drain` seconds, and closes the oldest stream cleanly so no single flow runs forever.
  - **Bidirectional Initiation & Self-Healing Auto Mode (`--connect-mode forward|reverse|auto`):** supports classic client-initiated (`forward`), server-initiated (`reverse`, for firewalled or egress-filtered clients), and bidirectional self-healing (`auto`) pools. In `auto` mode both endpoints run active and passive FakeTCP stacks simultaneously (`Stack::split()`), enforce an optional `--allow-peer <IP>` SYN allowlist, refill via the reserve direction after `--auto-failover-delay` seconds if the preferred direction fails, and probe recovery back to `--auto-preferred` via a two-phase 30-second canary failback with exponential anti-flapping backoff (`--auto-failback-probe`, opt-out via `--no-auto-failback`). DPI handshake mimicry automatically follows the TCP SYN initiator on each stream.
  - **Per-Stream FEC:** Reed-Solomon FEC operates cleanly per FakeTCP pool stream because sticky hashing keeps each client's packets ordered within one stream.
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

### 3. Classic Direct Mode (Per-Client FakeTCP + eBPF `clsact` Offload)

Omit `--pool-size` (or pass `--pool-size 0`) on `wytunnel_client` and omit `--pool-mode` on `wytunnel_server` to run classic per-client FakeTCP connections with full in-kernel eBPF `clsact` NIC offload.

### Firewall (`--no-nftables`)

Pass `--no-nftables` if your host manages `ufw`, Docker, or custom `nftables`/`iptables` rules externally, and install explicit MASQUERADE (client WAN) and scoped DNAT/FORWARD (server FakeTCP port from trusted client IPs only) rules around the `--tun` interface.

### Local Metrics JSON (`--metrics-listen`)

`GET /` or `GET /status` returns a single compact JSON document:

```json
{
  "version": "0.3.0",
  "role": "client",
  "mode": "pool",
  "connectMode": "auto",
  "activeDirection": "forward",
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
  "rejectedSyn": 0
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

With FEC in direct mode, the eBPF ring buffer takes up to 32 MiB, but at most a sixth of the
memory limit of the service (cgroup v2), such as 8 MiB with `MemoryMax=48M`.

## Building

```bash
# Userspace build (no clang / eBPF toolchain required)
cargo build --release --no-default-features

# Full build with embedded eBPF clsact offload (Linux with clang + llvm)
cargo build --release
```

## Releases

Release tarballs (`wytunnel-linux-amd64-musl.tar.gz`, `wytunnel-linux-arm64-musl.tar.gz`) and `SHA256SUMS` are built by `ci-templates/workflows/release.yml` whenever a `v*` tag is pushed.

1. Activate workflows once (GitHub requires the `workflow` OAuth scope to push `.github/workflows/`):
   ```bash
   gh auth refresh -s workflow
   mkdir -p .github/workflows && cp ci-templates/workflows/*.yml .github/workflows/
   git add .github/workflows && git commit -m "ci: enable CI and release workflows" && git push origin main
   ```
2. Cut and push a release tag:
   ```bash
   ./scripts/release.sh v0.3.0 --push
   ```

## Credits & License

Dual-licensed under `MIT OR Apache-2.0`. See [`CREDITS.md`](./CREDITS.md) for full upstream attribution to Datong Sun (`dndx/phantun`) and community fork authors (`oexi`, `sagan`, `b1gbr0`, `mYmNeo`).
