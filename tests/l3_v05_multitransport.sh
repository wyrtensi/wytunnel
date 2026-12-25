#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="${BIN_DIR:-${CARGO_TARGET_DIR:-target}/release}"
CLIENT_BIN="${BIN_DIR}/wytunnel_client"
SERVER_BIN="${BIN_DIR}/wytunnel_server"

if [[ ! -x "${CLIENT_BIN}" || ! -x "${SERVER_BIN}" ]]; then
  echo "ERROR: binaries not found at ${CLIENT_BIN} / ${SERVER_BIN}" >&2
  exit 1
fi

for cmd in ip iptables python3 curl ping; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "ERROR: required tool '${cmd}' is missing" >&2
    exit 1
  fi
done

PSK_HEX="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
TMP_DIR="$(mktemp -d)"
PSK_FILE="${TMP_DIR}/v05.psk"
printf '%s\n' "${PSK_HEX}" > "${PSK_FILE}"
chmod 600 "${PSK_FILE}"

NS_CLI="wt_v05_cli_$$"
NS_RTR="wt_v05_rtr_$$"
NS_SRV="wt_v05_srv_$$"
PIDS=()

stop_procs() {
  for pid in "${PIDS[@]:-}"; do
    kill -9 "${pid}" 2>/dev/null || true
    wait "${pid}" 2>/dev/null || true
  done
  PIDS=()
}

cleanup() {
  stop_procs
  ip netns del "${NS_CLI}" 2>/dev/null || true
  ip netns del "${NS_RTR}" 2>/dev/null || true
  ip netns del "${NS_SRV}" 2>/dev/null || true
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

fetch_status() {
  local ns="$1"
  local sock="$2"
  ip netns exec "${ns}" curl -fsS --unix-socket "${sock}" http://localhost/status
}

wait_json_field() {
  local ns="$1"
  local sock="$2"
  local expr="$3"
  local timeout_s="${4:-15}"
  local deadline=$(( $(date +%s) + timeout_s ))
  while (( $(date +%s) <= deadline )); do
    local body
    if body="$(fetch_status "${ns}" "${sock}" 2>/dev/null)"; then
      if python3 - "$body" "$expr" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
sys.exit(0 if eval(sys.argv[2], {"d": d}) else 1)
PY
      then
        return 0
      fi
    fi
    sleep 0.25
  done
  echo "Timed out waiting for condition: ${expr}" >&2
  fetch_status "${ns}" "${sock}" >&2 || true
  return 1
}

setup_netns() {
  ip netns add "${NS_CLI}"
  ip netns add "${NS_RTR}"
  ip netns add "${NS_SRV}"

  ip link add veth_v05c type veth peer name veth_v05rc
  ip link add veth_v05s type veth peer name veth_v05rs
  ip link set veth_v05c netns "${NS_CLI}"
  ip link set veth_v05rc netns "${NS_RTR}"
  ip link set veth_v05rs netns "${NS_RTR}"
  ip link set veth_v05s netns "${NS_SRV}"

  ip -n "${NS_CLI}" link set lo up
  ip -n "${NS_CLI}" addr add 10.99.0.2/24 dev veth_v05c
  ip -n "${NS_CLI}" link set veth_v05c up
  ip -n "${NS_CLI}" route add default via 10.99.0.1
  ip netns exec "${NS_CLI}" sysctl -q -w net.ipv4.ip_forward=1
  ip netns exec "${NS_CLI}" sysctl -q -w net.ipv6.conf.all.disable_ipv6=0

  ip -n "${NS_RTR}" link set lo up
  ip -n "${NS_RTR}" addr add 10.99.0.1/24 dev veth_v05rc
  ip -n "${NS_RTR}" addr add 10.99.1.1/24 dev veth_v05rs
  ip -n "${NS_RTR}" link set veth_v05rc up
  ip -n "${NS_RTR}" link set veth_v05rs up
  ip netns exec "${NS_RTR}" sysctl -q -w net.ipv4.ip_forward=1

  ip -n "${NS_SRV}" link set lo up
  ip -n "${NS_SRV}" addr add 10.99.1.2/24 dev veth_v05s
  ip -n "${NS_SRV}" link set veth_v05s up
  ip -n "${NS_SRV}" route add default via 10.99.1.1
  ip netns exec "${NS_SRV}" sysctl -q -w net.ipv4.ip_forward=1
  ip netns exec "${NS_SRV}" sysctl -q -w net.ipv6.conf.all.disable_ipv6=0

  # FakeTCP NAT rules (only exercised in Scenario 2)
  ip netns exec "${NS_CLI}" iptables -t nat -A POSTROUTING -s 192.168.200.0/24 -o veth_v05c -j MASQUERADE
  ip netns exec "${NS_SRV}" iptables -t nat -A PREROUTING -i veth_v05s -p tcp --dport 14567 -j DNAT --to-destination 192.168.201.2:14567
}

setup_netns

echo "=== [1/3] L3 dual-stack IPv4+IPv6 over ESP (AEAD) ==="
rm -f "${TMP_DIR}"/*.sock
ip netns exec "${NS_SRV}" "${SERVER_BIN}" \
  --l3-tun wl3s --l3-local 10.240.0.2 --l3-peer 10.240.0.1 \
  --l3-local6 fd00:240::2 --l3-peer6 fd00:240::1 --l3-mtu 1280 \
  --l3-allow-cidr 10.240.0.1/32 --l3-allow-cidr6 fd00:240::1/128 \
  --peer-ip 10.99.0.2 --transport esp --cipher chacha20poly1305 --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/srv_esp.sock" >/dev/null 2>&1 &
PIDS+=("$!")

ip netns exec "${NS_CLI}" "${CLIENT_BIN}" \
  --l3-tun wl3c --l3-local 10.240.0.1 --l3-peer 10.240.0.2 \
  --l3-local6 fd00:240::1 --l3-peer6 fd00:240::2 --l3-mtu 1280 \
  --l3-allow-cidr 10.240.0.1/32 --l3-allow-cidr6 fd00:240::1/128 \
  --peer-ip 10.99.1.2 --transport esp --cipher chacha20poly1305 --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/cli_esp.sock" >/dev/null 2>&1 &
PIDS+=("$!")

wait_json_field "${NS_CLI}" "${TMP_DIR}/cli_esp.sock" \
  'd["mode"]=="l3" and d["activeTxTransport"]=="esp" and d["activeRxTransport"]=="esp" and d["healthyStreams"]==1' 15

ip netns exec "${NS_CLI}" ping -c 3 -i 0.1 -M do -s 1252 -W 2 10.240.0.2 >/dev/null
ip netns exec "${NS_CLI}" ping -6 -c 3 -i 0.1 -W 2 fd00:240::2 >/dev/null

# IPv6 TCP 32 KiB transfer over ESP L3 tunnel
ip netns exec "${NS_SRV}" python3 -c '
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("fd00:240::2", 9006))
s.listen(1)
c, _ = s.accept()
data = b""
while len(data) < 32768:
    b = c.recv(32768 - len(data))
    if not b:
        break
    data += b
c.sendall(str(len(data)).encode())
c.close()
s.close()
' &
PIDS+=("$!")
sleep 0.2
got_v6_len="$(ip netns exec "${NS_CLI}" python3 -c '
import socket
s = socket.create_connection(("fd00:240::2", 9006), timeout=3)
s.sendall(b"6" * 32768)
print(s.recv(32).decode())
s.close()
')"
if [[ "${got_v6_len}" != "32768" ]]; then
  echo "FAIL: IPv6 TCP over ESP L3 expected 32768, got '${got_v6_len}'" >&2
  exit 1
fi
echo "  PASS: L3 IPv4+IPv6 over ESP AEAD (1280B DF ping, ICMPv6, 32 KiB IPv6 TCP)"

echo "=== [2/3] L3 dual-stack IPv4+IPv6 over symmetric FakeTCP with AEAD verification ==="
stop_procs
rm -f "${TMP_DIR}"/*.sock
sleep 0.2

# Negative check: colliding --tun and --l3-tun must be rejected.
if "${CLIENT_BIN}" --tun wl3c --l3-tun wl3c --l3-local 10.240.0.1 --l3-peer 10.240.0.2 \
  --remote 10.99.1.2:14567 --transport faketcp --psk-file "${PSK_FILE}" >/dev/null 2>&1; then
  echo "FAIL: colliding --tun and --l3-tun names must be rejected" >&2
  exit 1
fi

ip netns exec "${NS_SRV}" "${SERVER_BIN}" \
  --local 14567 --peer-ip 10.99.0.2 \
  --tun wts0 --tun-local 192.168.201.1 --tun-peer 192.168.201.2 --ipv4-only \
  --pool-mode --pool-size 2 \
  --l3-tun wl3s --l3-local 10.240.0.2 --l3-peer 10.240.0.1 \
  --l3-local6 fd00:240::2 --l3-peer6 fd00:240::1 --l3-mtu 1280 \
  --l3-allow-cidr 10.240.0.1/32 --l3-allow-cidr6 fd00:240::1/128 \
  --transport faketcp --cipher chacha20poly1305 --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/srv_ftcp.sock" >/dev/null 2>&1 &
PIDS+=("$!")

ip netns exec "${NS_CLI}" "${CLIENT_BIN}" \
  --remote 10.99.1.2:14567 --peer-ip 10.99.1.2 \
  --tun wtc0 --tun-local 192.168.200.1 --tun-peer 192.168.200.2 --ipv4-only \
  --pool-size 2 \
  --l3-tun wl3c --l3-local 10.240.0.1 --l3-peer 10.240.0.2 \
  --l3-local6 fd00:240::1 --l3-peer6 fd00:240::2 --l3-mtu 1280 \
  --l3-allow-cidr 10.240.0.1/32 --l3-allow-cidr6 fd00:240::1/128 \
  --transport faketcp --cipher chacha20poly1305 --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/cli_ftcp.sock" >/dev/null 2>&1 &
PIDS+=("$!")

wait_json_field "${NS_CLI}" "${TMP_DIR}/cli_ftcp.sock" \
  'd["mode"]=="l3" and d["activeTxTransport"]=="faketcp" and d["activeRxTransport"]=="faketcp" and d["healthyStreams"]>=1' 15
wait_json_field "${NS_SRV}" "${TMP_DIR}/srv_ftcp.sock" \
  'd["mode"]=="l3" and d["activeTxTransport"]=="faketcp" and d["activeRxTransport"]=="faketcp" and d["healthyStreams"]>=1' 15

ip netns exec "${NS_CLI}" ping -c 3 -i 0.1 -W 2 10.240.0.2 >/dev/null
ip netns exec "${NS_CLI}" ping -6 -c 3 -i 0.1 -W 2 fd00:240::2 >/dev/null

# Capture wire packets on router while sending a distinct plaintext sentinel inside L3 FakeTCP.
SENTINEL="WYTUNNEL_V05_FAKETCP_AEAD_SENTINEL_9876543210"
CAP_RES="${TMP_DIR}/ftcp_capture.txt"

ip netns exec "${NS_SRV}" python3 - "${SENTINEL}" <<'PY' &
import socket, sys
sentinel = sys.argv[1].encode()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5.0)
s.bind(("10.240.0.2", 9007))
data, addr = s.recvfrom(2048)
assert sentinel in data, f"unexpected payload {data!r}"
s.sendto(b"ACK:" + sentinel, addr)
s.close()
PY
ECHO_PID="$!"
PIDS+=("${ECHO_PID}")

ip netns exec "${NS_RTR}" python3 - "${SENTINEL}" "${CAP_RES}" <<'PY' &
import socket, sys, time
sentinel = sys.argv[1].encode()
out_path = sys.argv[2]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
s.bind(("veth_v05rc", 0))
s.settimeout(0.2)
deadline = time.monotonic() + 2.5
seen_pkts = 0
leaked = 0
while time.monotonic() < deadline:
    try:
        frame = s.recv(65535)
    except socket.timeout:
        continue
    seen_pkts += 1
    if sentinel in frame:
        leaked += 1
s.close()
with open(out_path, "w") as f:
    f.write(f"{seen_pkts} {leaked}\n")
PY
CAP_PID="$!"
PIDS+=("${CAP_PID}")

sleep 0.3
got_ack="$(ip netns exec "${NS_CLI}" python3 - "${SENTINEL}" <<'PY'
import socket, sys
sentinel = sys.argv[1].encode()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3.0)
for _ in range(5):
    s.sendto(sentinel, ("10.240.0.2", 9007))
    try:
        data, _ = s.recvfrom(2048)
        print(data.decode())
        sys.exit(0)
    except socket.timeout:
        pass
sys.exit(1)
PY
)"
if [[ "${got_ack}" != "ACK:${SENTINEL}" ]]; then
  echo "FAIL: FakeTCP L3 sentinel echo mismatch: '${got_ack}'" >&2
  exit 1
fi
wait "${CAP_PID}"
read -r seen_pkts leaked < "${CAP_RES}"
if (( seen_pkts < 2 )); then
  echo "FAIL: router capture saw too few wire packets (${seen_pkts})" >&2
  exit 1
fi
if (( leaked != 0 )); then
  echo "FAIL: plaintext sentinel leaked ${leaked} times on FakeTCP wire!" >&2
  exit 1
fi
echo "  PASS: L3 IPv4+IPv6 over symmetric FakeTCP AEAD (captured=${seen_pkts} pkts, plaintext_leaks=0)"

echo "=== [3/3] L3 dual-stack IPv4+IPv6 over unprivileged UDP (zero SOCK_RAW + InboundGrant) ==="
stop_procs
rm -f "${TMP_DIR}"/*.sock
sleep 0.2

# Server omits --peer-ip to exercise authenticated UDP peer roaming and advertises --l3-ingress-budget-pps 2000.
ip netns exec "${NS_SRV}" "${SERVER_BIN}" \
  --l3-tun wl3s --l3-local 10.240.0.2 --l3-peer 10.240.0.1 \
  --l3-local6 fd00:240::2 --l3-peer6 fd00:240::1 --l3-mtu 1280 \
  --l3-allow-cidr 10.240.0.1/32 --l3-allow-cidr6 fd00:240::1/128 \
  --l3-ingress-budget-pps 2000 \
  --transport udp --udp-port 14500 --cipher chacha20poly1305 --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/srv_udp.sock" >/dev/null 2>&1 &
SRV_UDP_PID="$!"
PIDS+=("${SRV_UDP_PID}")

ip netns exec "${NS_CLI}" "${CLIENT_BIN}" \
  --l3-tun wl3c --l3-local 10.240.0.1 --l3-peer 10.240.0.2 \
  --l3-local6 fd00:240::1 --l3-peer6 fd00:240::2 --l3-mtu 1280 \
  --l3-allow-cidr 10.240.0.1/32 --l3-allow-cidr6 fd00:240::1/128 \
  --peer-ip 10.99.1.2 --transport udp --udp-port 14500 --cipher chacha20poly1305 --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/cli_udp.sock" >/dev/null 2>&1 &
CLI_UDP_PID="$!"
PIDS+=("${CLI_UDP_PID}")

wait_json_field "${NS_CLI}" "${TMP_DIR}/cli_udp.sock" \
  'd["mode"]=="l3" and d["activeTxTransport"]=="udp" and d["activeRxTransport"]=="udp" and d["healthyStreams"]==1 and d["peerInboundGrant"] is not None' 15

ip netns exec "${NS_CLI}" ping -c 3 -i 0.1 -M do -s 1252 -W 2 10.240.0.2 >/dev/null
ip netns exec "${NS_CLI}" ping -6 -c 3 -i 0.1 -W 2 fd00:240::2 >/dev/null

# Wait for piggybacked InboundGrant to converge after server RTT-adjusted grant refresh (2s probe tick).
grant_ok=0
for _ in $(seq 1 24); do
  srv_udp_status="$(fetch_status "${NS_SRV}" "${TMP_DIR}/srv_udp.sock")"
  cli_udp_status="$(fetch_status "${NS_CLI}" "${TMP_DIR}/cli_udp.sock")"
  if python3 - "${srv_udp_status}" "${cli_udp_status}" <<'PY'
import json, sys
srv = json.loads(sys.argv[1])
cli = json.loads(sys.argv[2])
if srv["localOutboundGrant"] is None or cli["peerInboundGrant"] != srv["localOutboundGrant"]:
    sys.exit(1)
raw = bytes.fromhex(cli["peerInboundGrant"])
rate_pps = int.from_bytes(raw[0:2], "big") * 10
win_pkts = int.from_bytes(raw[2:4], "big")
assert rate_pps == 2000, f"expected 2000 pps grant, got {rate_pps}"
assert win_pkts >= 1, f"expected window_pkts >= 1, got {win_pkts}"
print(f"  PASS: InboundGrant piggybacked cleanly ({cli['peerInboundGrant']} -> {rate_pps} pps, window={win_pkts})")
PY
  then
    grant_ok=1
    break
  fi
  sleep 0.25
done
if (( grant_ok == 0 )); then
  echo "FAIL: client peerInboundGrant did not converge to server localOutboundGrant" >&2
  fetch_status "${NS_SRV}" "${TMP_DIR}/srv_udp.sock" >&2 || true
  fetch_status "${NS_CLI}" "${TMP_DIR}/cli_udp.sock" >&2 || true
  exit 1
fi

# Verify ZERO SOCK_RAW / AF_PACKET fds held by client and server in UDP transport mode.
for pair in "${NS_CLI}:${CLI_UDP_PID}:client" "${NS_SRV}:${SRV_UDP_PID}:server"; do
  IFS=':' read -r ns pid label <<< "${pair}"
  ip netns exec "${ns}" python3 - "${pid}" "${label}" <<'PY'
import os, sys
pid = sys.argv[1]
label = sys.argv[2]

def read_inodes(proc_net_path, col_idx):
    inodes = set()
    if not os.path.exists(proc_net_path):
        return inodes
    with open(proc_net_path) as f:
        lines = f.readlines()[1:]
    for line in lines:
        parts = line.split()
        if len(parts) > col_idx and parts[col_idx].isdigit():
            inodes.add(parts[col_idx])
    return inodes

raw_inodes = read_inodes(f"/proc/{pid}/net/raw", 9) | read_inodes(f"/proc/{pid}/net/raw6", 9)
pkt_inodes = read_inodes(f"/proc/{pid}/net/packet", 8)
fd_dir = f"/proc/{pid}/fd"
held_raw = []
for fd in os.listdir(fd_dir):
    try:
        target = os.readlink(os.path.join(fd_dir, fd))
    except OSError:
        continue
    if target.startswith("socket:[") and target.endswith("]"):
        ino = target[8:-1]
        if ino in raw_inodes or ino in pkt_inodes:
            held_raw.append((fd, ino))
assert not held_raw, f"{label} (pid {pid}) unexpectedly holds raw/packet sockets: {held_raw}"
print(f"  PASS: {label} (pid {pid}) holds 0 SOCK_RAW / AF_PACKET fds")
PY
done

# Ensure no FakeTCP TUN was created in pure UDP L3 mode.
if grep -qE '^[0-9]+: (tun[0-9]|wtc|wts)' < <(ip -n "${NS_CLI}" -o link show); then
  echo "FAIL: UDP L3 mode unexpectedly created a FakeTCP TUN device" >&2
  exit 1
fi
echo "ALL 3 V0.5 L3 MULTITRANSPORT NETNS SCENARIOS PASSED"
