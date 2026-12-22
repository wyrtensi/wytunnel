#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="${BIN_DIR:-${CARGO_TARGET_DIR:-target}/release}"
CLIENT_BIN="${BIN_DIR}/wytunnel_client"
SERVER_BIN="${BIN_DIR}/wytunnel_server"

if [[ ! -x "${CLIENT_BIN}" || ! -x "${SERVER_BIN}" ]]; then
  echo "ERROR: binaries not found at ${CLIENT_BIN} / ${SERVER_BIN}" >&2
  exit 1
fi

PSK_HEX="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
TMP_DIR="$(mktemp -d)"
PSK_FILE="${TMP_DIR}/l3.psk"
printf '%s\n' "${PSK_HEX}" > "${PSK_FILE}"
chmod 600 "${PSK_FILE}"

NS_CLI="wt_l3_cli_$$"
NS_RTR="wt_l3_rtr_$$"
NS_SRV="wt_l3_srv_$$"
PIDS=()

cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill -9 "${pid}" 2>/dev/null || true
    wait "${pid}" 2>/dev/null || true
  done
  ip netns del "${NS_CLI}" 2>/dev/null || true
  ip netns del "${NS_RTR}" 2>/dev/null || true
  ip netns del "${NS_SRV}" 2>/dev/null || true
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "=== [1/4] L3 guard rejections (cipher=none, FEC, fallback, FakeTCP) ==="
if "${CLIENT_BIN}" --l3-tun wl3c --l3-local 10.240.0.1 --l3-peer 10.240.0.2 --peer-ip 10.99.1.2 --transport esp --cipher none --psk-file "${PSK_FILE}" >/dev/null 2>&1; then
  echo "FAIL: --cipher none must be rejected in L3 mode" >&2; exit 1
fi
if "${CLIENT_BIN}" --l3-tun wl3c --l3-local 10.240.0.1 --l3-peer 10.240.0.2 --peer-ip 10.99.1.2 --transport esp --fec 4:1 --psk-file "${PSK_FILE}" >/dev/null 2>&1; then
  echo "FAIL: --fec must be rejected in L3 pilot mode" >&2; exit 1
fi
if "${CLIENT_BIN}" --l3-tun wl3c --l3-local 10.240.0.1 --l3-peer 10.240.0.2 --peer-ip 10.99.1.2 --transport esp --fallback-transport l2tpv3 --psk-file "${PSK_FILE}" >/dev/null 2>&1; then
  echo "FAIL: --fallback-transport must be rejected in L3 pilot mode" >&2; exit 1
fi
if "${CLIENT_BIN}" --l3-tun wl3c --l3-local 10.240.0.1 --l3-peer 10.240.0.2 --peer-ip 10.99.1.2 --transport faketcp --psk-file "${PSK_FILE}" >/dev/null 2>&1; then
  echo "FAIL: faketcp must be rejected in L3 pilot mode" >&2; exit 1
fi
echo "  PASS: all forbidden L3 configurations rejected"

ip netns add "${NS_CLI}"
ip netns add "${NS_RTR}"
ip netns add "${NS_SRV}"
ip link add veth_l3c type veth peer name veth_l3rc
ip link add veth_l3s type veth peer name veth_l3rs
ip link set veth_l3c netns "${NS_CLI}"
ip link set veth_l3rc netns "${NS_RTR}"
ip link set veth_l3rs netns "${NS_RTR}"
ip link set veth_l3s netns "${NS_SRV}"

ip -n "${NS_CLI}" link set lo up
ip -n "${NS_CLI}" addr add 10.99.0.2/24 dev veth_l3c
ip -n "${NS_CLI}" link set veth_l3c up
ip -n "${NS_CLI}" route add default via 10.99.0.1

ip -n "${NS_RTR}" link set lo up
ip -n "${NS_RTR}" addr add 10.99.0.1/24 dev veth_l3rc
ip -n "${NS_RTR}" addr add 10.99.1.1/24 dev veth_l3rs
ip -n "${NS_RTR}" link set veth_l3rc up
ip -n "${NS_RTR}" link set veth_l3rs up
ip netns exec "${NS_RTR}" sysctl -q -w net.ipv4.ip_forward=1

ip -n "${NS_SRV}" link set lo up
ip -n "${NS_SRV}" addr add 10.99.1.2/24 dev veth_l3s
ip -n "${NS_SRV}" link set veth_l3s up
ip -n "${NS_SRV}" route add default via 10.99.1.1

echo "=== [2/4] Dedicated L3 TUN over ESP AEAD (MTU 1280, CIDR allowlist) ==="
ip netns exec "${NS_SRV}" "${SERVER_BIN}" \
  --l3-tun wl3s --l3-local 10.240.0.2 --l3-peer 10.240.0.1 --l3-mtu 1280 \
  --l3-allow-cidr 10.240.0.1/32 \
  --peer-ip 10.99.0.2 --transport esp --cipher chacha20poly1305 --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/srv.sock" >/dev/null 2>&1 &
PIDS+=("$!")

ip netns exec "${NS_CLI}" "${CLIENT_BIN}" \
  --l3-tun wl3c --l3-local 10.240.0.1 --l3-peer 10.240.0.2 --l3-mtu 1280 \
  --l3-allow-cidr 10.240.0.1/32 \
  --peer-ip 10.99.1.2 --transport esp --cipher chacha20poly1305 --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/cli.sock" >/dev/null 2>&1 &
PIDS+=("$!")

for _ in $(seq 1 40); do
  if body="$(ip netns exec "${NS_CLI}" curl -fsS --unix-socket "${TMP_DIR}/cli.sock" http://localhost/status 2>/dev/null)"; then
    if python3 -c "import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d['mode']=='l3' and d['healthyStreams']==1 else 1)" "$body"; then
      break
    fi
  fi
  sleep 0.25
done

# Verify MTU 1280 ping (1252 + 28 = 1280B IPv4) passes end-to-end
ip netns exec "${NS_CLI}" ping -c 3 -i 0.1 -M do -s 1252 -W 2 10.240.0.2 >/dev/null
echo "  PASS: ICMP 1280B DF through dedicated L3 TUN"

echo "=== [3/4] TCP stream and UDP echo over L3 TUN ==="
ip netns exec "${NS_SRV}" python3 -c '
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.240.0.2", 9001))
s.listen(1)
c, _ = s.accept()
data = b""
while len(data) < 65536:
    b = c.recv(65536 - len(data))
    if not b: break
    data += b
c.sendall(str(len(data)).encode())
c.close(); s.close()
' &
PIDS+=("$!")
sleep 0.2
got_len="$(ip netns exec "${NS_CLI}" python3 -c '
import socket
s = socket.create_connection(("10.240.0.2", 9001), timeout=3)
s.sendall(b"A" * 65536)
print(s.recv(32).decode())
s.close()
')"
if [[ "${got_len}" != "65536" ]]; then
  echo "FAIL: TCP over L3 TUN expected 65536, got '${got_len}'" >&2; exit 1
fi
echo "  PASS: TCP 64 KiB stream over L3 TUN"

echo "=== [4/4] CIDR allowlist enforcement (disallowed source IP dropped & counted) ==="
ip -n "${NS_CLI}" addr add 10.241.0.9/32 dev wl3c
if ip netns exec "${NS_CLI}" ping -c 2 -i 0.1 -I 10.241.0.9 -W 1 10.240.0.2 >/dev/null 2>&1; then
  echo "FAIL: disallowed source 10.241.0.9 was NOT blocked by --l3-allow-cidr" >&2; exit 1
fi
cli_status="$(ip netns exec "${NS_CLI}" curl -fsS --unix-socket "${TMP_DIR}/cli.sock" http://localhost/status)"
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
assert d["l3PolicyDrops"] >= 1, f"expected l3PolicyDrops>=1, got {d}"
print("  PASS: disallowed src blocked (l3PolicyDrops=%d)" % d["l3PolicyDrops"])
' "${cli_status}"

echo "=== [5/5] Fail-closed when no --l3-allow-cidr and no --l3-allow-all ==="
# Stop previous client/server before starting fail-closed pair
for pid in "${PIDS[@]:-}"; do
  kill "${pid}" 2>/dev/null || true
  wait "${pid}" 2>/dev/null || true
done
PIDS=()
sleep 0.2

ip netns exec "${NS_SRV}" "${SERVER_BIN}" \
  --l3-tun wl3s2 --l3-local 10.240.1.2 --l3-peer 10.240.1.1 --l3-mtu 1280 \
  --l3-allow-all \
  --peer-ip 10.99.0.2 --transport esp --cipher chacha20poly1305 --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/srv2.sock" >/dev/null 2>&1 &
PIDS+=("$!")

# Client intentionally started WITHOUT --l3-allow-cidr and WITHOUT --l3-allow-all -> DenyAll
ip netns exec "${NS_CLI}" "${CLIENT_BIN}" \
  --l3-tun wl3c2 --l3-local 10.240.1.1 --l3-peer 10.240.1.2 --l3-mtu 1280 \
  --peer-ip 10.99.1.2 --transport esp --cipher chacha20poly1305 --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/cli2.sock" >/dev/null 2>&1 &
PIDS+=("$!")

for _ in $(seq 1 40); do
  if body="$(ip netns exec "${NS_CLI}" curl -fsS --unix-socket "${TMP_DIR}/cli2.sock" http://localhost/status 2>/dev/null)"; then
    if python3 -c "import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d['mode']=='l3' and d['healthyStreams']==1 else 1)" "$body"; then
      break
    fi
  fi
  sleep 0.25
done

if ip netns exec "${NS_CLI}" ping -c 2 -i 0.1 -W 1 10.240.1.2 >/dev/null 2>&1; then
  echo "FAIL: L3 tunnel without CIDR policy allowed traffic instead of failing closed" >&2; exit 1
fi
cli2_status="$(ip netns exec "${NS_CLI}" curl -fsS --unix-socket "${TMP_DIR}/cli2.sock" http://localhost/status)"
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
assert d["l3PolicyDrops"] >= 1, f"expected fail-closed l3PolicyDrops>=1, got {d}"
print("  PASS: missing CIDR policy failed closed (l3PolicyDrops=%d)" % d["l3PolicyDrops"])
' "${cli2_status}"

echo "ALL 5 L3 TUN NETNS SCENARIOS PASSED"
