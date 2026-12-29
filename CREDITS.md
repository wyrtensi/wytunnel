# Credits & Upstream Attribution

**WyTunnel** (`wyrtensi/wytunnel`) is a standalone FakeTCP UDP tunnel maintained by **wyrtensi**, dual-licensed under `MIT OR Apache-2.0` (matching the original upstream licensing).

WyTunnel builds directly upon the pioneering open-source work of the `phantun` author and community contributors:

- **Datong Sun (`dndx`) — [`dndx/phantun`](https://github.com/dndx/phantun)**
  - Original author of `phantun` and `fake-tcp`, the userspace TUN-based FakeTCP datagram stack and UDP tunneling architecture.
- **`oexi` — [`oexi/phantun`](https://github.com/oexi/phantun)**
  - eBPF `clsact` in-kernel NIC offload (`offload.bpf.c`, `offload/`), SIMD Reed-Solomon FEC (`fec.rs`), GSO/GRO batching (`udp.rs`, `tun.rs`), `4 MiB` UDP receive buffers, post-handshake conntrack window `ACK` fix, `PSH` handling, and handshake loss resilience.
- **Jacques De SAGAN (`sagan`) — [`sagan/phantun`](https://github.com/sagan/phantun)**
  - Randomized initial TCP sequence numbers (ISN), `--handshake-packet-data` (lenient Base64 decoder) & `--filter-handshake` custom handshake packets, and `--fwmark` support.
- **`b1gbr0` — [`b1gbr0/phantun`](https://github.com/b1gbr0/phantun)** (+ Andrea Daoud for initial TCP keepalive support)
  - Generation-tracked session lifecycle (`session.rs`), incoming-packet-anchored TCP keepalive scheduler (`keepalive.rs`), clean I/O error teardown, and structured termination logging.
- **`mYmNeo` (`thomassong`) — [`mYmNeo/phantun`](https://github.com/mYmNeo/phantun)**
  - Plain ephemeral UDP bind on server (removing `SO_REUSEPORT` to prevent 4-tuple collisions across many concurrent clients).

### Original WyTunnel Additions (`wyrtensi`)
- Integration of all four upstream improvements into a single cohesive codebase (`wytunnel_client` / `wytunnel_server`), including eBPF-aware keepalive liveness (`last_rx_ns` in BPF `struct state`).
- Optional **persistent multi-stream FakeTCP pool** (`--pool-size N`, `--pool-mode`) with 6-byte binary client multiplexing, deterministic sticky client hashing, staggered startup jitter, 0 ms stream failover, and seamless scheduled tunnel rotation (`--pool-rotate-interval`, `--pool-rotate-drain`) so individual FakeTCP flows are rotated cleanly with zero user interruption.
- Lightweight local JSON status/metrics endpoint (`--metrics-listen` over Unix domain socket or loopback TCP) for control-plane observability.
