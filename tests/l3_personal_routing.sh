#!/usr/bin/env bash
# End-to-end isolated Linux netns test for PR 4 (personal routing policies) and Lab 31:
#   ns_client (official AmneziaVPN/AWG client simulation: alice=10.250.1.2, bob=10.250.1.3, unknown=10.250.1.99 + IPv6)
#       | awg0
#   ns_bridge (policy router rendered by wytunnel_policy + 3 real L3 ESP AEAD WyTunnel clients + local RU WAN)
#       +--- wl3_nl1a (ESP) ---> ns_node_nl (SNAT -> 203.0.113.11) ---+
#       +--- wl3_nl1b (ESP) ---> ns_node_nl (SNAT -> 203.0.113.12) ---+---> ns_inet (whoami HTTP sites, IPv6 site,
#       +--- wl3_de1a (ESP) ---> ns_node_de (SNAT -> 198.51.100.21) --+              controlled DNS & rogue DNS)
#       +--- wan_ru   (local) ----------------------------------------+ (SNAT -> 192.0.2.10)
set -euo pipefail

BIN_DIR="${BIN_DIR:-${CARGO_TARGET_DIR:-target}/release}"
CLIENT_BIN="${BIN_DIR}/wytunnel_client"
SERVER_BIN="${BIN_DIR}/wytunnel_server"
POLICY_BIN="${BIN_DIR}/wytunnel_policy"

for b in "${CLIENT_BIN}" "${SERVER_BIN}" "${POLICY_BIN}"; do
  if [[ ! -x "${b}" ]]; then
    echo "ERROR: binary not found or not executable: ${b}" >&2
    exit 1
  fi
done

TMP_DIR="$(mktemp -d)"
PSK_NL1A="${TMP_DIR}/nl1a.psk"
PSK_NL1B="${TMP_DIR}/nl1b.psk"
PSK_DE1A="${TMP_DIR}/de1a.psk"
printf '1111111111111111111111111111111111111111111111111111111111111111\n' > "${PSK_NL1A}"
printf '2222222222222222222222222222222222222222222222222222222222222222\n' > "${PSK_NL1B}"
printf '3333333333333333333333333333333333333333333333333333333333333333\n' > "${PSK_DE1A}"
chmod 600 "${PSK_NL1A}" "${PSK_NL1B}" "${PSK_DE1A}"

NS_CLI="wt_p4_cli_$$"
NS_BR="wt_p4_br_$$"
NS_NL="wt_p4_nl_$$"
NS_DE="wt_p4_de_$$"
NS_INET="wt_p4_inet_$$"
PIDS=()
PID_NL1A_CLI=""

cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill -9 "${pid}" 2>/dev/null || true
    wait "${pid}" 2>/dev/null || true
  done
  for ns in "${NS_CLI}" "${NS_BR}" "${NS_NL}" "${NS_DE}" "${NS_INET}"; do
    ip netns del "${ns}" 2>/dev/null || true
  done
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

for ns in "${NS_CLI}" "${NS_BR}" "${NS_NL}" "${NS_DE}" "${NS_INET}"; do
  ip netns add "${ns}"
  ip -n "${ns}" link set lo up
done

# 1) Client <-> Bridge (AWG interface simulation: awg0)
ip link add awg0 type veth peer name awg_br
ip link set awg0 netns "${NS_CLI}"
ip link set awg_br netns "${NS_BR}"
ip -n "${NS_CLI}" addr add 10.250.1.2/24 dev awg0
ip -n "${NS_CLI}" addr add 10.250.1.3/24 dev awg0
ip -n "${NS_CLI}" addr add 10.250.1.99/24 dev awg0
ip -n "${NS_CLI}" -6 addr add fd00:250::2/64 dev awg0 nodad
ip -n "${NS_CLI}" link set awg0 up
ip -n "${NS_CLI}" route add default via 10.250.1.1 dev awg0
ip -n "${NS_CLI}" -6 route add default via fd00:250::1 dev awg0

ip -n "${NS_BR}" addr add 10.250.1.1/24 dev awg_br
ip -n "${NS_BR}" -6 addr add fd00:250::1/64 dev awg_br nodad
ip -n "${NS_BR}" link set awg_br up

# 2) Bridge <-> Node NL (underlay 10.90.1.0/30), Bridge <-> Node DE (underlay 10.90.2.0/30)
ip link add u_br_nl type veth peer name u_nl_br
ip link set u_br_nl netns "${NS_BR}"
ip link set u_nl_br netns "${NS_NL}"
ip -n "${NS_BR}" addr add 10.90.1.1/30 dev u_br_nl
ip -n "${NS_BR}" link set u_br_nl up
ip -n "${NS_NL}" addr add 10.90.1.2/30 dev u_nl_br
ip -n "${NS_NL}" link set u_nl_br up

ip link add u_br_de type veth peer name u_de_br
ip link set u_br_de netns "${NS_BR}"
ip link set u_de_br netns "${NS_DE}"
ip -n "${NS_BR}" addr add 10.90.2.1/30 dev u_br_de
ip -n "${NS_BR}" link set u_br_de up
ip -n "${NS_DE}" addr add 10.90.2.2/30 dev u_de_br
ip -n "${NS_DE}" link set u_de_br up

# 3) Egress links to ns_inet: Bridge local RU (192.0.2.10), Node NL (203.0.113.11 + .12), Node DE (198.51.100.21)
ip link add wan_ru type veth peer name inet_ru
ip link set wan_ru netns "${NS_BR}"
ip link set inet_ru netns "${NS_INET}"
ip -n "${NS_BR}" addr add 192.0.2.10/24 dev wan_ru
ip -n "${NS_BR}" -6 addr add 2001:db8:99::10/64 dev wan_ru nodad
ip -n "${NS_BR}" link set wan_ru up
ip -n "${NS_BR}" route add default via 192.0.2.1 dev wan_ru
ip -n "${NS_BR}" -6 route add default via 2001:db8:99::1 dev wan_ru
ip -n "${NS_INET}" addr add 192.0.2.1/24 dev inet_ru
ip -n "${NS_INET}" -6 addr add 2001:db8:99::1/64 dev inet_ru nodad
ip -n "${NS_INET}" link set inet_ru up

ip link add wan_nl type veth peer name inet_nl
ip link set wan_nl netns "${NS_NL}"
ip link set inet_nl netns "${NS_INET}"
ip -n "${NS_NL}" addr add 203.0.113.11/24 dev wan_nl
ip -n "${NS_NL}" addr add 203.0.113.12/24 dev wan_nl
ip -n "${NS_NL}" link set wan_nl up
ip -n "${NS_NL}" route add default via 203.0.113.1 dev wan_nl
ip -n "${NS_INET}" addr add 203.0.113.1/24 dev inet_nl
ip -n "${NS_INET}" link set inet_nl up

ip link add wan_de type veth peer name inet_de
ip link set wan_de netns "${NS_DE}"
ip link set inet_de netns "${NS_INET}"
ip -n "${NS_DE}" addr add 198.51.100.21/24 dev wan_de
ip -n "${NS_DE}" link set wan_de up
ip -n "${NS_DE}" route add default via 198.51.100.1 dev wan_de
ip -n "${NS_INET}" addr add 198.51.100.1/24 dev inet_de
ip -n "${NS_INET}" link set inet_de up

# Test site IPs and DNS IPs on ns_inet loopback
for ip4 in 198.18.10.10/32 198.18.20.20/32 198.18.30.30/32 198.18.40.40/32 198.18.53.53/32 198.18.53.99/32; do
  ip -n "${NS_INET}" addr add "${ip4}" dev lo
done
ip -n "${NS_INET}" -6 addr add 2001:db8:10::10/128 dev lo nodad

# Enable forwarding + disable strict rp_filter for multi-table L3 TUN routing
for ns in "${NS_BR}" "${NS_NL}" "${NS_DE}"; do
  ip netns exec "${ns}" sysctl -q -w net.ipv4.ip_forward=1
  ip netns exec "${ns}" sysctl -q -w net.ipv6.conf.all.forwarding=1
  ip netns exec "${ns}" sysctl -q -w net.ipv4.conf.all.rp_filter=0
  ip netns exec "${ns}" sysctl -q -w net.ipv4.conf.default.rp_filter=0
done

# Start test HTTP whoami servers (IPv4 + IPv6) and controlled/rogue UDP DNS echo servers in ns_inet
ip netns exec "${NS_INET}" python3 -c '
import http.server, socket, threading

class Whoami(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"{self.client_address[0]}\n".encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

class WhoamiV6(http.server.HTTPServer):
    address_family = socket.AF_INET6
    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()

for ip in ("198.18.10.10", "198.18.20.20", "198.18.30.30", "198.18.40.40"):
    s = http.server.HTTPServer((ip, 8080), Whoami)
    threading.Thread(target=s.serve_forever, daemon=True).start()

s6 = WhoamiV6(("2001:db8:10::10", 8080), Whoami)
threading.Thread(target=s6.serve_forever, daemon=True).start()

def dns_loop(ip):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((ip, 53))
    while True:
        data, addr = u.recvfrom(512)
        u.sendto(f"DNS_SEEN_IP={addr[0]}".encode(), addr)

for ip in ("198.18.53.53", "198.18.53.99"):
    threading.Thread(target=dns_loop, args=(ip,), daemon=True).start()

threading.Event().wait()
' &
PIDS+=("$!")

# Start 3 dedicated L3 ESP AEAD WyTunnel pairs: wl3_nl1a, wl3_nl1b, wl3_de1a
start_l3_pair() {
  local name="$1" ns_srv="$2" srv_underlay="$3" br_underlay="$4" psk="$5" sub="$6"
  ip netns exec "${ns_srv}" "${SERVER_BIN}" \
    --l3-tun "${name}" --l3-local "10.242.${sub}.2" --l3-peer "10.242.${sub}.1" --l3-mtu 1280 \
    --l3-allow-cidr 10.250.1.0/24 \
    --peer-ip "${br_underlay}" --transport esp --cipher chacha20poly1305 --psk-file "${psk}" \
    --metrics-listen "${TMP_DIR}/srv_${name}.sock" >/dev/null 2>&1 &
  PIDS+=("$!")

  ip netns exec "${NS_BR}" "${CLIENT_BIN}" \
    --l3-tun "${name}" --l3-local "10.242.${sub}.1" --l3-peer "10.242.${sub}.2" --l3-mtu 1280 \
    --l3-allow-cidr 10.250.1.0/24 \
    --peer-ip "${srv_underlay}" --transport esp --cipher chacha20poly1305 --psk-file "${psk}" \
    --metrics-listen "${TMP_DIR}/cli_${name}.sock" >/dev/null 2>&1 &
  local cpid="$!"
  PIDS+=("${cpid}")
  if [[ "${name}" == "wl3_nl1a" ]]; then
    PID_NL1A_CLI="${cpid}"
  fi

  for _ in $(seq 1 40); do
    if body="$(ip netns exec "${NS_BR}" curl -fsS --unix-socket "${TMP_DIR}/cli_${name}.sock" http://localhost/status 2>/dev/null)"; then
      if python3 -c "import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d['healthyStreams']==1 else 1)" "$body"; then
        return 0
      fi
    fi
    sleep 0.15
  done
  echo "FAIL: L3 tunnel ${name} did not become healthy" >&2
  exit 1
}

echo "=== [1/8] Bringing up 3 real L3 ESP AEAD tunnels (NL-1a, NL-1b, DE-1a) ==="
start_l3_pair wl3_nl1a "${NS_NL}" 10.90.1.2 10.90.1.1 "${PSK_NL1A}" 1
start_l3_pair wl3_nl1b "${NS_NL}" 10.90.1.2 10.90.1.1 "${PSK_NL1B}" 2
start_l3_pair wl3_de1a "${NS_DE}" 10.90.2.2 10.90.2.1 "${PSK_DE1A}" 3

# Configure per-TUN SNAT and return routes on exit nodes (strictly bound to input L3 TUN, no host-IP fallback!)
ip netns exec "${NS_NL}" bash -c '
  sysctl -q -w net.ipv4.conf.wl3_nl1a.rp_filter=0
  sysctl -q -w net.ipv4.conf.wl3_nl1b.rp_filter=0
  nft add table ip wt_node
  nft "add chain ip wt_node forward { type filter hook forward priority 0; policy drop; }"
  nft "add rule ip wt_node forward ct state established,related accept"
  nft "add rule ip wt_node forward iifname \"wl3_nl1a\" ip saddr 10.250.1.0/24 oifname \"wan_nl\" accept"
  nft "add rule ip wt_node forward iifname \"wl3_nl1b\" ip saddr 10.250.1.0/24 oifname \"wan_nl\" accept"
  nft "add chain ip wt_node prerouting { type filter hook prerouting priority -150; policy accept; }"
  nft "add rule ip wt_node prerouting iifname \"wl3_nl1a\" ct mark set 11"
  nft "add rule ip wt_node prerouting iifname \"wl3_nl1b\" ct mark set 12"
  nft "add rule ip wt_node prerouting iifname \"wan_nl\" meta mark set ct mark"
  nft "add chain ip wt_node postrouting { type nat hook postrouting priority 100; policy accept; }"
  nft "add rule ip wt_node postrouting iifname \"wl3_nl1a\" oifname \"wan_nl\" snat to 203.0.113.11"
  nft "add rule ip wt_node postrouting iifname \"wl3_nl1b\" oifname \"wan_nl\" snat to 203.0.113.12"
  ip route replace 10.250.1.0/24 dev wl3_nl1a table 11
  ip route replace 10.250.1.0/24 dev wl3_nl1b table 12
  ip rule add pref 100 fwmark 11 lookup 11
  ip rule add pref 101 fwmark 12 lookup 12
'

ip netns exec "${NS_DE}" bash -c '
  sysctl -q -w net.ipv4.conf.wl3_de1a.rp_filter=0
  nft add table ip wt_node
  nft "add chain ip wt_node forward { type filter hook forward priority 0; policy drop; }"
  nft "add rule ip wt_node forward ct state established,related accept"
  nft "add rule ip wt_node forward iifname \"wl3_de1a\" ip saddr 10.250.1.0/24 oifname \"wan_de\" accept"
  nft "add chain ip wt_node postrouting { type nat hook postrouting priority 100; policy accept; }"
  nft "add rule ip wt_node postrouting iifname \"wl3_de1a\" oifname \"wan_de\" snat to 198.51.100.21"
  ip route replace 10.250.1.0/24 dev wl3_de1a
'

# Write policy snapshot and apply via wytunnel_policy (with local cache for panel outage test)
NOW_SEC="$(date +%s)"
EXP_SEC="$((NOW_SEC + 3600))"
POLICY_FILE="${TMP_DIR}/panel.policy"
CACHE_FILE="${TMP_DIR}/cached.policy"

cat > "${POLICY_FILE}" <<EOF
meta version=10 issued_at=${NOW_SEC} expires_at=${EXP_SEC}
exit id=nl-1a node=nl-1 bridge=msk-1 if=wl3_nl1a ip=203.0.113.11 country=NL geo=verified status=healthy
exit id=nl-1b node=nl-1 bridge=msk-1 if=wl3_nl1b ip=203.0.113.12 country=NL geo=verified status=healthy
exit id=de-1a node=de-1 bridge=msk-1 if=wl3_de1a ip=198.51.100.21 country=DE geo=verified status=healthy
exit id=ru-local node=msk-1 bridge=msk-1 if=wan_ru ip=192.0.2.10 country=RU geo=verified status=healthy local=true

scope level=global id=* deny_ipv6=true allow_country_failover=false
scope level=group id=vip allow_countries=NL,DE,RU
scope level=user id=alice deny_countries=DE

key id=alice-phone user=alice groups=vip client_ip=10.250.1.2
key id=bob-laptop user=bob groups=vip client_ip=10.250.1.3

rule key=alice-phone match=cidr:198.18.10.0/24 action=pin_ip:nl-1a
rule key=alice-phone match=cidr:198.18.20.0/24 action=pin_ip:nl-1b
rule key=alice-phone match=cidr:198.18.30.0/24 action=pin_local:ru-local
rule key=alice-phone match=cidr:198.18.40.0/24 action=pin_ip:de-1a
rule key=alice-phone match=dns:198.18.53.53/32 action=pin_ip:nl-1a
rule key=alice-phone match=dns action=drop
rule key=alice-phone match=default action=pin_country:NL

rule key=bob-laptop match=cidr:198.18.10.0/24 action=pin_ip:de-1a
rule key=bob-laptop match=dns:198.18.53.53/32 action=pin_ip:de-1a
rule key=bob-laptop match=dns action=drop
rule key=bob-laptop match=default action=pin_country:DE
EOF

# Verify country-grouped inventory + populate offline cache
inv_json="$("${POLICY_BIN}" inventory --policy "${POLICY_FILE}" --cache "${CACHE_FILE}" --now "${NOW_SEC}")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert set(d["countries"].keys())=={"DE","NL","RU"} and len(d["countries"]["NL"]["nl-1"])==2, d' "${inv_json}"

"${POLICY_BIN}" render-bridge --policy "${POLICY_FILE}" --cache "${CACHE_FILE}" --now "${NOW_SEC}" \
  --awg-if awg_br --local-gw 192.0.2.1 > "${TMP_DIR}/apply_bridge.sh"
ip netns exec "${NS_BR}" bash "${TMP_DIR}/apply_bridge.sh"

fetch_ip() {
  local src="$1" url="$2"
  ip netns exec "${NS_CLI}" curl -fsS --max-time 2 --interface "${src}" "${url}" | tr -d '\r\n'
}

dns_probe() {
  local src="$1" dst="$2"
  ip netns exec "${NS_CLI}" python3 -c "
import socket, sys
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.bind((sys.argv[1], 0)); u.settimeout(1.5)
u.sendto(b'q', (sys.argv[2], 53))
print(u.recv(128).decode())
" "${src}" "${dst}"
}

echo "=== [2/8] Per-user / per-key multi-exit IP verification on test sites ==="
a_site_a="$(fetch_ip 10.250.1.2 http://198.18.10.10:8080/)"
a_site_b="$(fetch_ip 10.250.1.2 http://198.18.20.20:8080/)"
a_site_ru="$(fetch_ip 10.250.1.2 http://198.18.30.30:8080/)"
b_site_a="$(fetch_ip 10.250.1.3 http://198.18.10.10:8080/)"
[[ "${a_site_a}" == "203.0.113.11" ]] || { echo "FAIL: alice site A expected 203.0.113.11, got ${a_site_a}" >&2; exit 1; }
[[ "${a_site_b}" == "203.0.113.12" ]] || { echo "FAIL: alice site B expected 203.0.113.12, got ${a_site_b}" >&2; exit 1; }
[[ "${a_site_ru}" == "192.0.2.10" ]] || { echo "FAIL: alice site RU expected 192.0.2.10, got ${a_site_ru}" >&2; exit 1; }
[[ "${b_site_a}" == "198.51.100.21" ]] || { echo "FAIL: bob site A expected 198.51.100.21, got ${b_site_a}" >&2; exit 1; }
echo "  PASS: alice->(NL-1a=203.0.113.11, NL-1b=203.0.113.12, RU=192.0.2.10), bob->(DE-1a=198.51.100.21)"

echo "=== [3/8] Deny overrides allow & unknown key -> DROP ==="
if ip netns exec "${NS_CLI}" curl -fsS --max-time 1.5 --interface 10.250.1.2 http://198.18.40.40:8080/ >/dev/null 2>&1; then
  echo "FAIL: alice reached DE-pinned site despite user deny_countries=DE!" >&2; exit 1
fi
if ip netns exec "${NS_CLI}" curl -fsS --max-time 1.5 --interface 10.250.1.99 http://198.18.10.10:8080/ >/dev/null 2>&1; then
  echo "FAIL: unknown key 10.250.1.99 was not dropped!" >&2; exit 1
fi
echo "  PASS: deny_countries=DE blocked (DROP) and unknown key 10.250.1.99 dropped"

echo "=== [4/8] DNS egress pinning & unauthorized DNS blocking ==="
a_dns="$(dns_probe 10.250.1.2 198.18.53.53)"
b_dns="$(dns_probe 10.250.1.3 198.18.53.53)"
[[ "${a_dns}" == "DNS_SEEN_IP=203.0.113.11" ]] || { echo "FAIL: alice DNS saw ${a_dns}" >&2; exit 1; }
[[ "${b_dns}" == "DNS_SEEN_IP=198.51.100.21" ]] || { echo "FAIL: bob DNS saw ${b_dns}" >&2; exit 1; }
if dns_probe 10.250.1.2 198.18.53.99 >/dev/null 2>&1; then
  echo "FAIL: unauthorized DNS 198.18.53.99 leaked instead of DROP!" >&2; exit 1
fi
echo "  PASS: DNS routed via pinned exits (alice=203.0.113.11, bob=198.51.100.21) & rogue DNS dropped"

echo "=== [5/8] IPv6 leak prevention (strict DROP) ==="
if ip netns exec "${NS_CLI}" curl -6 -fsS --max-time 1.5 "http://[2001:db8:10::10]:8080/" >/dev/null 2>&1; then
  echo "FAIL: IPv6 traffic leaked to test site!" >&2; exit 1
fi
echo "  PASS: IPv6 client request strictly blocked (0 leaks)"

echo "=== [6/8] Pinned exit outage -> strict DROP (zero silent IP switch, other exits intact) ==="
kill "${PID_NL1A_CLI}" 2>/dev/null || true
wait "${PID_NL1A_CLI}" 2>/dev/null || true
sleep 0.2
if ip netns exec "${NS_CLI}" curl -fsS --max-time 1.5 --interface 10.250.1.2 http://198.18.10.10:8080/ >/dev/null 2>&1; then
  echo "FAIL: alice site A fell back to another IP/WAN when pinned nl-1a went down!" >&2; exit 1
fi
# Meanwhile alice site B (203.0.113.12) and bob site A (198.51.100.21) MUST stay up!
[[ "$(fetch_ip 10.250.1.2 http://198.18.20.20:8080/)" == "203.0.113.12" ]] || { echo "FAIL: alice site B broke during nl-1a outage" >&2; exit 1; }
[[ "$(fetch_ip 10.250.1.3 http://198.18.10.10:8080/)" == "198.51.100.21" ]] || { echo "FAIL: bob site A broke during nl-1a outage" >&2; exit 1; }
echo "  PASS: nl-1a outage -> alice site A strictly DROP (0 silent IP switch); nl-1b & de-1a intact"

echo "=== [7/8] Panel unavailability preserves active cached policy; expired TTL fails closed ==="
rm -f "${POLICY_FILE}"
"${POLICY_BIN}" render-bridge --policy "${POLICY_FILE}" --cache "${CACHE_FILE}" --now "${NOW_SEC}" \
  --awg-if awg_br --local-gw 192.0.2.1 > "${TMP_DIR}/apply_cached.sh"
ip netns exec "${NS_BR}" bash "${TMP_DIR}/apply_cached.sh"
[[ "$(fetch_ip 10.250.1.2 http://198.18.20.20:8080/)" == "203.0.113.12" ]] || { echo "FAIL: cached policy failed during panel outage" >&2; exit 1; }
[[ "$(fetch_ip 10.250.1.3 http://198.18.10.10:8080/)" == "198.51.100.21" ]] || { echo "FAIL: cached policy broke bob during panel outage" >&2; exit 1; }
echo "  PASS: active policy preserved from cache while panel file unavailable"

echo "=== [8/8] Expired policy TTL -> fail-closed DROP for all clients ==="
"${POLICY_BIN}" render-bridge --policy "${POLICY_FILE}" --cache "${CACHE_FILE}" --now "$((EXP_SEC + 10))" \
  --awg-if awg_br --local-gw 192.0.2.1 > "${TMP_DIR}/apply_expired.sh"
ip netns exec "${NS_BR}" bash "${TMP_DIR}/apply_expired.sh"
if ip netns exec "${NS_CLI}" curl -fsS --max-time 1.5 --interface 10.250.1.2 http://198.18.20.20:8080/ >/dev/null 2>&1; then
  echo "FAIL: expired policy still forwarded alice!" >&2; exit 1
fi
if ip netns exec "${NS_CLI}" curl -fsS --max-time 1.5 --interface 10.250.1.3 http://198.18.10.10:8080/ >/dev/null 2>&1; then
  echo "FAIL: expired policy still forwarded bob!" >&2; exit 1
fi
echo "  PASS: expired policy failed closed (DROP for all clients)"

echo "ALL 8 PERSONAL L3 ROUTING SCENARIOS PASSED"
