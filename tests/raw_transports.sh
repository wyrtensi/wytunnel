#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="${BIN_DIR:-${CARGO_TARGET_DIR:-target}/release}"
CLIENT_BIN="${BIN_DIR}/wytunnel_client"
SERVER_BIN="${BIN_DIR}/wytunnel_server"

if [[ ! -x "${CLIENT_BIN}" || ! -x "${SERVER_BIN}" ]]; then
  echo "ERROR: binaries not found at ${CLIENT_BIN} / ${SERVER_BIN}" >&2
  exit 1
fi

for cmd in ip iptables python3 curl; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "ERROR: required tool '${cmd}' is missing" >&2
    exit 1
  fi
done

PSK_HEX="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
TMP_DIR="$(mktemp -d)"
PSK_FILE="${TMP_DIR}/test.psk"
printf '%s\n' "${PSK_HEX}" > "${PSK_FILE}"
chmod 600 "${PSK_FILE}"

NS_CLI="wt_cli_$$"
NS_RTR="wt_rtr_$$"
NS_SRV="wt_srv_$$"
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

setup_netns() {
  ip netns add "${NS_CLI}"
  ip netns add "${NS_RTR}"
  ip netns add "${NS_SRV}"

  ip link add veth_c type veth peer name veth_rc
  ip link add veth_s type veth peer name veth_rs
  ip link set veth_c netns "${NS_CLI}"
  ip link set veth_rc netns "${NS_RTR}"
  ip link set veth_rs netns "${NS_RTR}"
  ip link set veth_s netns "${NS_SRV}"

  ip -n "${NS_CLI}" link set lo up
  ip -n "${NS_CLI}" addr add 10.99.0.2/24 dev veth_c
  ip -n "${NS_CLI}" link set veth_c up
  ip -n "${NS_CLI}" route add default via 10.99.0.1

  ip -n "${NS_RTR}" link set lo up
  ip -n "${NS_RTR}" addr add 10.99.0.1/24 dev veth_rc
  ip -n "${NS_RTR}" addr add 10.99.1.1/24 dev veth_rs
  ip -n "${NS_RTR}" link set veth_rc up
  ip -n "${NS_RTR}" link set veth_rs up
  ip netns exec "${NS_RTR}" sysctl -q -w net.ipv4.ip_forward=1

  ip -n "${NS_SRV}" link set lo up
  ip -n "${NS_SRV}" addr add 10.99.1.2/24 dev veth_s
  ip -n "${NS_SRV}" link set veth_s up
  ip -n "${NS_SRV}" route add default via 10.99.1.1

  # FakeTCP NAT rules (only hit when TUN is used in scenario 5)
  ip netns exec "${NS_CLI}" sysctl -q -w net.ipv4.ip_forward=1
  ip netns exec "${NS_SRV}" sysctl -q -w net.ipv4.ip_forward=1
  ip netns exec "${NS_CLI}" iptables -t nat -A POSTROUTING -s 192.168.200.0/24 -o veth_c -j MASQUERADE
  ip netns exec "${NS_SRV}" iptables -t nat -A PREROUTING -i veth_s -p tcp --dport 14567 -j DNAT --to-destination 192.168.201.2:14567
}

start_udp_echo() {
  ip netns exec "${NS_SRV}" python3 -u -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 51820))
while True:
    data, addr = s.recvfrom(4096)
    s.sendto(b"ECHO:" + data, addr)
' &
  PIDS+=("$!")
}

udp_echo_check() {
  local msg="$1"
  local attempts="${2:-25}"
  ip netns exec "${NS_CLI}" python3 - "$msg" "$attempts" <<'PY'
import socket, sys, time
msg = sys.argv[1].encode()
attempts = int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.4)
expected = b"ECHO:" + msg
for _ in range(attempts):
    s.sendto(msg, ("127.0.0.1", 41004))
    try:
        data, _ = s.recvfrom(4096)
        if data == expected:
            sys.exit(0)
    except socket.timeout:
        pass
    time.sleep(0.2)
print(f"UDP echo failed for {msg!r}", file=sys.stderr)
sys.exit(1)
PY
}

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
    sleep 0.3
  done
  echo "Timed out waiting for condition: ${expr}" >&2
  fetch_status "${ns}" "${sock}" >&2 || true
  return 1
}

reset_rtr_fw() {
  ip netns exec "${NS_RTR}" iptables -F FORWARD
}

setup_netns
echo "=== [1/6] ESP/ESP (AEAD chacha20poly1305 + cipher=none) without TUN ==="
for cipher in chacha20poly1305 none; do
  stop_procs
  reset_rtr_fw
  rm -f "${TMP_DIR}"/*.sock
  start_udp_echo
  ip netns exec "${NS_SRV}" "${SERVER_BIN}" \
    --remote 127.0.0.1:51820 --peer-ip 10.99.0.2 \
    --transport esp --cipher "${cipher}" --psk-file "${PSK_FILE}" \
    --metrics-listen "${TMP_DIR}/srv.sock" >/dev/null 2>&1 &
  PIDS+=("$!")
  ip netns exec "${NS_CLI}" "${CLIENT_BIN}" \
    --local 127.0.0.1:41004 --peer-ip 10.99.1.2 \
    --transport esp --cipher "${cipher}" --psk-file "${PSK_FILE}" \
    --metrics-listen "${TMP_DIR}/cli.sock" >/dev/null 2>&1 &
  PIDS+=("$!")

  wait_json_field "${NS_CLI}" "${TMP_DIR}/cli.sock" 'd["activeTxTransport"]=="esp" and d["activeRxTransport"]=="esp" and d["healthyStreams"]==1 and d["targetStreams"]==1' 10
  udp_echo_check "esp-${cipher}-hello"
  if grep -qE '^[0-9]+: (tun[0-9]|wtc|wts)' < <(ip -n "${NS_CLI}" -o link show); then
    echo "FAIL: pure ESP unexpectedly created a TUN device" >&2
    exit 1
  fi
  echo "  PASS: esp/esp (${cipher})"
done

echo "=== [2/6] L2TPv3/L2TPv3 (AEAD) ==="
stop_procs
reset_rtr_fw
rm -f "${TMP_DIR}"/*.sock
start_udp_echo
ip netns exec "${NS_SRV}" "${SERVER_BIN}" \
  --remote 127.0.0.1:51820 --peer-ip 10.99.0.2 \
  --transport l2tpv3 --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/srv.sock" >/dev/null 2>&1 &
PIDS+=("$!")
ip netns exec "${NS_CLI}" "${CLIENT_BIN}" \
  --local 127.0.0.1:41004 --peer-ip 10.99.1.2 \
  --transport l2tpv3 --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/cli.sock" >/dev/null 2>&1 &
PIDS+=("$!")
wait_json_field "${NS_CLI}" "${TMP_DIR}/cli.sock" 'd["activeTxTransport"]=="l2tpv3" and d["activeRxTransport"]=="l2tpv3" and d["healthyStreams"]==1' 10
udp_echo_check "l2tpv3-hello"
echo "  PASS: l2tpv3/l2tpv3"

echo "=== [3/6] Asymmetric ESP -> / L2TPv3 <- (opposite protocols blocked by router) ==="
stop_procs
reset_rtr_fw
ip netns exec "${NS_RTR}" iptables -A FORWARD -s 10.99.1.2 -p 50 -j DROP
ip netns exec "${NS_RTR}" iptables -A FORWARD -s 10.99.0.2 -p 115 -j DROP
rm -f "${TMP_DIR}"/*.sock
start_udp_echo
ip netns exec "${NS_SRV}" "${SERVER_BIN}" \
  --remote 127.0.0.1:51820 --peer-ip 10.99.0.2 \
  --tx-transport l2tpv3 --rx-transport esp --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/srv.sock" >/dev/null 2>&1 &
PIDS+=("$!")
ip netns exec "${NS_CLI}" "${CLIENT_BIN}" \
  --local 127.0.0.1:41004 --peer-ip 10.99.1.2 \
  --tx-transport esp --rx-transport l2tpv3 --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/cli.sock" >/dev/null 2>&1 &
PIDS+=("$!")
wait_json_field "${NS_CLI}" "${TMP_DIR}/cli.sock" 'd["activeTxTransport"]=="esp" and d["activeRxTransport"]=="l2tpv3" and d["healthyStreams"]==1' 10
udp_echo_check "asym-esp-l2tpv3"
echo "  PASS: asymmetric esp/l2tpv3"

echo "=== [4/6] Asymmetric uni_faketcp -> / ESP <- (reverse TCP dropped by iptables) ==="
stop_procs
reset_rtr_fw
ip netns exec "${NS_RTR}" iptables -A FORWARD -s 10.99.1.2 -p tcp -j DROP
rm -f "${TMP_DIR}"/*.sock
start_udp_echo
ip netns exec "${NS_SRV}" "${SERVER_BIN}" \
  --remote 127.0.0.1:51820 --peer-ip 10.99.0.2 \
  --tx-transport esp --rx-transport faketcp --uni-tcp-port 14567 --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/srv.sock" >/dev/null 2>&1 &
PIDS+=("$!")
ip netns exec "${NS_CLI}" "${CLIENT_BIN}" \
  --local 127.0.0.1:41004 --peer-ip 10.99.1.2 \
  --tx-transport faketcp --rx-transport esp --uni-tcp-port 14567 --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/cli.sock" >/dev/null 2>&1 &
PIDS+=("$!")
wait_json_field "${NS_CLI}" "${TMP_DIR}/cli.sock" 'd["activeTxTransport"]=="faketcp" and d["activeRxTransport"]=="esp" and d["healthyStreams"]==1' 10
udp_echo_check "asym-uni-faketcp-esp"
echo "  PASS: asymmetric uni_faketcp/esp with reverse TCP dropped"

echo "=== [5/6] Symmetric FakeTCP primary + ESP fallback (failover & failback) ==="
stop_procs
reset_rtr_fw
rm -f "${TMP_DIR}"/*.sock
start_udp_echo
ip netns exec "${NS_SRV}" "${SERVER_BIN}" \
  --local 14567 --remote 127.0.0.1:51820 --peer-ip 10.99.0.2 \
  --tun wts0 --tun-local 192.168.201.1 --tun-peer 192.168.201.2 --ipv4-only \
  --pool-mode --pool-size 2 --keepalive-time 2 --keepalive-interval 1 --keepalive-retries 2 \
  --transport faketcp --fallback-transport esp --fallback-delay 4 --fallback-probe-interval 6 \
  --psk-file "${PSK_FILE}" --metrics-listen "${TMP_DIR}/srv.sock" >/dev/null 2>&1 &
PIDS+=("$!")
ip netns exec "${NS_CLI}" "${CLIENT_BIN}" \
  --local 127.0.0.1:41004 --remote 10.99.1.2:14567 --peer-ip 10.99.1.2 \
  --tun wtc0 --tun-local 192.168.200.1 --tun-peer 192.168.200.2 --ipv4-only \
  --pool-size 2 --keepalive-time 2 --keepalive-interval 1 --keepalive-retries 2 \
  --transport faketcp --fallback-transport esp --fallback-delay 4 --fallback-probe-interval 6 \
  --psk-file "${PSK_FILE}" --metrics-listen "${TMP_DIR}/cli.sock" >/dev/null 2>&1 &
PIDS+=("$!")

wait_json_field "${NS_CLI}" "${TMP_DIR}/cli.sock" 'd["activeTxTransport"]=="faketcp" and d["healthyStreams"]>=1' 15
udp_echo_check "failover-phase-a-faketcp"

# Drop all TCP on router -> must fail over to ESP.
ip netns exec "${NS_RTR}" iptables -A FORWARD -p tcp -j DROP
wait_json_field "${NS_CLI}" "${TMP_DIR}/cli.sock" 'd["activeTxTransport"]=="esp" and d["transportFailoversTotal"]>=1' 20
udp_echo_check "failover-phase-b-esp"

# Restore TCP on router -> canary must fail back to FakeTCP.
reset_rtr_fw
wait_json_field "${NS_CLI}" "${TMP_DIR}/cli.sock" 'd["activeTxTransport"]=="faketcp" and d["transportFailbacksTotal"]>=1' 25
udp_echo_check "failover-phase-c-failback"
echo "  PASS: failover faketcp -> esp and failback esp -> faketcp"

echo "=== [6/6] Client kill & restart mid-session (1-RTT boot_id recovery) ==="
stop_procs
reset_rtr_fw
rm -f "${TMP_DIR}"/*.sock
start_udp_echo
ip netns exec "${NS_SRV}" "${SERVER_BIN}" \
  --remote 127.0.0.1:51820 --peer-ip 10.99.0.2 \
  --transport esp --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/srv.sock" >/dev/null 2>&1 &
PIDS+=("$!")

ip netns exec "${NS_CLI}" "${CLIENT_BIN}" \
  --local 127.0.0.1:41004 --peer-ip 10.99.1.2 \
  --transport esp --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/cli1.sock" >/dev/null 2>&1 &
CLI_PID1="$!"
PIDS+=("${CLI_PID1}")
wait_json_field "${NS_CLI}" "${TMP_DIR}/cli1.sock" 'd["healthyStreams"]==1' 10
udp_echo_check "before-restart"

# Hard-kill client and launch fresh process with new boot_id against same server.
kill -9 "${CLI_PID1}" 2>/dev/null || true
wait "${CLI_PID1}" 2>/dev/null || true
rm -f "${TMP_DIR}/cli2.sock"
ip netns exec "${NS_CLI}" "${CLIENT_BIN}" \
  --local 127.0.0.1:41004 --peer-ip 10.99.1.2 \
  --transport esp --psk-file "${PSK_FILE}" \
  --metrics-listen "${TMP_DIR}/cli2.sock" >/dev/null 2>&1 &
PIDS+=("$!")
wait_json_field "${NS_CLI}" "${TMP_DIR}/cli2.sock" 'd["healthyStreams"]==1' 10
udp_echo_check "after-restart"
echo "  PASS: client restart 1-RTT boot_id recovery"

echo "ALL 6 NETNS SCENARIOS PASSED"
