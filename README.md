# WyTunnel

**WyTunnel** (`wyrtensi/wytunnel`) is a high-performance, low-memory FakeTCP UDP tunnel in Rust designed for bridging UDP VPN protocols (such as AmneziaWG 3.1 / WireGuard) across links where raw UDP is throttled or filtered and single-TCP-stream tunnels suffer from Head-of-Line (HoL) blocking.

## Features

- **eBPF `clsact` NIC offload + GSO/GRO batching** (with automatic userspace fallback) and `4 MiB` UDP receive buffers.
- **SIMD Reed-Solomon FEC** (`--fec K:M`, `x86_64` + `aarch64`) for lossy links.
- **DPI Hardening:** randomized TCP initial sequence numbers (ISN) by default, optional `--handshake-packet` / `--handshake-packet-data` (Base64) + `--filter-handshake`, and `--fwmark`.
- **eBPF-aware Keepalive & Session Recovery:** incoming-packet-anchored keepalive probes that read BPF `last_rx_ns` / `rx` counters so active offloaded flows are never torn down as idle, plus generation-tracked sessions.
- **Optional Persistent Multi-Stream Tunnel Pool (`--pool-size N` / `--pool-mode`):**
  - Pre-warmed pool of `N` persistent FakeTCP streams (e.g. `10` per node) with staggered startup jitter (`150–300 ms`).
  - Minimal 6-byte binary client-multiplexing header (`+6 B` vs `+33%` JSON+base64 in FRP) with deterministic sticky client hashing (no per-packet reordering).
  - Instant `0 ms` stream failover and **seamless scheduled background rotation** (`--pool-rotate-interval`, `--pool-rotate-drain`) so tunnels never live forever and users experience zero interruption.
- **Lightweight Local JSON Status Endpoint (`--metrics-listen`):** Unix domain socket or loopback HTTP JSON status (`healthyStreams`, `targetStreams`, `poolRttMs`, `activeSessions`, `ebpfMode`, `fecRecovered`, `failoversTotal`, `rotationsTotal`, etc.).

## Usage

### Persistent Pool Mode (Recommended for Bridged VPN Nodes — 10 Tunnels)

**Node (Server):**
```bash
wytunnel_server \
  --local 14104 \
  --remote 127.0.0.1:51890 \
  --tun pts-4 --tun-local 10.251.4.1 --tun-peer 10.251.4.2 --ipv4-only \
  --pool-mode \
  --metrics-listen /run/amnezia-wytunnel/server-route.sock
```

**Bridge (Client):**
```bash
wytunnel_client \
  --local 0.0.0.0:41004 \
  --remote <NODE_IP>:14104 \
  --tun ptc-4 --tun-local 10.250.4.1 --tun-peer 10.250.4.2 --ipv4-only \
  --pool-size 10 --pool-rotate-interval 2700 --pool-rotate-drain 5 \
  --keepalive-time 25 --keepalive-interval 5 --keepalive-retries 3 \
  --metrics-listen /run/amnezia-wytunnel/client-route.sock
```

### Classic Direct Mode (Per-Client FakeTCP + eBPF NIC Offload)

Omit `--pool-size` (or set `--pool-size 0`) on the client and omit `--pool-mode` on the server.

## Credits & License

Dual-licensed under `MIT OR Apache-2.0`. See [`CREDITS.md`](./CREDITS.md) for full upstream attribution to Datong Sun (`dndx/phantun`) and community fork authors (`oexi`, `sagan`, `b1gbr0`, `mYmNeo`).
