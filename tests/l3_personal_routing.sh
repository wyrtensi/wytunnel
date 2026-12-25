#!/usr/bin/env bash
# End-to-end isolated Linux netns test for PR 4 / PR 4.1 (personal routing policy lifecycle):
#   ns_client (tunnel peer simulation: alice=10.250.1.2, bob=10.250.1.3, unknown=10.250.1.99 + IPv6)
#       | ingress0
#   ns_bridge (atomic policy router rendered by wytunnel_policy + 3 real L3 ESP AEAD WyTunnel clients + local WAN)
#       +--- wl3_nl1a (ESP) ---> ns_node_nl (render-node SNAT -> 203.0.113.11) ---+
#       +--- wl3_nl1b (ESP) ---> ns_node_nl (render-node SNAT -> 203.0.113.12) ---+---> ns_inet (whoami HTTP/TCP-stream,
#       +--- wl3_de1a (ESP) ---> ns_node_de (render-node SNAT -> 198.51.100.21) --+              IPv6, controlled/rogue DNS)
#       +--- wan_local (local) ---------------------------------------------------+ (SNAT -> 192.0.2.10)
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

# 1) Client <-> Bridge (ingress interface simulation: ingress0)
ip link add ingress0 type veth peer name ing_br
ip link set ingress0 netns "${NS_CLI}"
ip link set ing_br netns "${NS_BR}"
ip -n "${NS_CLI}" addr add 10.250.1.2/24 dev ingress0
ip -n "${NS_CLI}" addr add 10.250.1.3/24 dev ingress0
ip -n "${NS_CLI}" addr add 10.250.1.99/24 dev ingress0
ip -n "${NS_CLI}" -6 addr add fd00:250::2/64 dev ingress0 nodad
ip -n "${NS_CLI}" link set ingress0 up
ip -n "${NS_CLI}" route add default via 10.250.1.1 dev ingress0
ip -n "${NS_CLI}" -6 route add default via fd00:250::1 dev ingress0

ip -n "${NS_BR}" addr add 10.250.1.1/24 dev ing_br
ip -n "${NS_BR}" -6 addr add fd00:250::1/64 dev ing_br nodad
ip -n "${NS_BR}" link set ing_br up

# 2) Bridge <-> Node NL (10.90.1.0/30), Bridge <-> Node DE (10.90.2.0/30)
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

# 3) Egress links to ns_inet
ip link add wan_local type veth peer name inet_local
ip link set wan_local netns "${NS_BR}"
ip link set inet_local netns "${NS_INET}"
ip -n "${NS_BR}" addr add 192.0.2.10/24 dev wan_local
ip -n "${NS_BR}" -6 addr add 2001:db8:99::10/64 dev wan_local nodad
ip -n "${NS_BR}" link set wan_local up
ip -n "${NS_BR}" route add default via 192.0.2.1 dev wan_local
ip -n "${NS_BR}" -6 route add default via 2001:db8:99::1 dev wan_local
ip -n "${NS_INET}" addr add 192.0.2.1/24 dev inet_local
ip -n "${NS_INET}" -6 addr add 2001:db8:99::1/64 dev inet_local nodad
ip -n "${NS_INET}" link set inet_local up

ip link add wan_nl type veth peer name inet_nl
ip link set wan_nl netns "${NS_NL}"
ip link set inet_nl netns "${NS_INET}"
ip -n "${NS_NL}" addr add 203.0.113.11/24 dev wan_nl
ip -n "${NS_NL}" addr add 203.0.113.12/24 dev wan_nl
ip -n "${NS_NL}" addr add 203.0.113.19/24 dev wan_nl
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

# Test site IPs (known countries + unknown_geo 198.18.99.99) and DNS IPs on ns_inet loopback
for ip4 in 198.18.10.10/32 198.18.20.20/32 198.18.30.30/32 198.18.40.40/32 198.18.99.99/32 198.18.53.53/32 198.18.53.99/32; do
  ip -n "${NS_INET}" addr add "${ip4}" dev lo
done
ip -n "${NS_INET}" -6 addr add 2001:db8:10::10/128 dev lo nodad

for ns in "${NS_BR}" "${NS_NL}" "${NS_DE}"; do
  ip netns exec "${ns}" sysctl -q -w net.ipv4.ip_forward=1
  ip netns exec "${ns}" sysctl -q -w net.ipv6.conf.all.forwarding=1
  ip netns exec "${ns}" sysctl -q -w net.ipv4.conf.all.rp_filter=0
  ip netns exec "${ns}" sysctl -q -w net.ipv4.conf.default.rp_filter=0
done

# Start test HTTP whoami servers (IPv4 + IPv6), stateful TCP line-echo whoami (port 8081),
# and controlled/rogue UDP DNS echo servers in ns_inet.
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

for ip in ("198.18.10.10", "198.18.20.20", "198.18.30.30", "198.18.40.40", "198.18.99.99"):
    s = http.server.HTTPServer((ip, 8080), Whoami)
    threading.Thread(target=s.serve_forever, daemon=True).start()

s6 = WhoamiV6(("2001:db8:10::10", 8080), Whoami)
threading.Thread(target=s6.serve_forever, daemon=True).start()

def tcp_echo_loop(ip):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((ip, 8081))
    srv.listen(64)
    while True:
        conn, addr = srv.accept()
        def handle(c=conn, a=addr):
            try:
                while True:
                    data = c.recv(256)
                    if not data: break
                    txt = data.decode("utf-8", "ignore").strip()
                    c.sendall(f"{a[0]}:{txt}\n".encode())
            except Exception:
                pass
            finally:
                c.close()
        threading.Thread(target=handle, daemon=True).start()

for ip in ("198.18.10.10", "198.18.20.20"):
    threading.Thread(target=tcp_echo_loop, args=(ip,), daemon=True).start()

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

echo "=== [1/12] Bringing up 3 real L3 ESP AEAD tunnels (NL-1a, NL-1b, DE-1a) ==="
start_l3_pair wl3_nl1a "${NS_NL}" 10.90.1.2 10.90.1.1 "${PSK_NL1A}" 1
start_l3_pair wl3_nl1b "${NS_NL}" 10.90.1.2 10.90.1.1 "${PSK_NL1B}" 2
start_l3_pair wl3_de1a "${NS_DE}" 10.90.2.2 10.90.2.1 "${PSK_DE1A}" 3

NOW_SEC="$(date +%s)"
EXP_SEC="$((NOW_SEC + 3600))"
POLICY_FILE="${TMP_DIR}/panel.policy"
CACHE_FILE="${TMP_DIR}/cached.policy"

write_policy() {
  local ver="$1" exp="$2" alice_site_a="$3" nl1a_ip="$4" alice_key_id="${5:-alice-phone}" alice_gen="${6:-1}"
  cat > "${POLICY_FILE}" <<EOF
meta version=${ver} min_grant_gen=1 issued_at=${NOW_SEC} expires_at=${exp}
geo_cidr country=US cidr=198.18.10.0/24
geo_cidr country=US cidr=198.18.20.0/24
geo_cidr country=GB cidr=198.18.30.0/24
geo_cidr country=DE cidr=198.18.40.0/24

exit id=nl-1a node=nl-1 bridge=br-1 if=wl3_nl1a ip=${nl1a_ip} country=NL geo=verified status=healthy
exit id=nl-1b node=nl-1 bridge=br-1 if=wl3_nl1b ip=203.0.113.12 country=NL geo=verified status=healthy
exit id=de-1a node=de-1 bridge=br-1 if=wl3_de1a ip=198.51.100.21 country=DE geo=verified status=healthy
exit id=local-1 node=br-1 bridge=br-1 if=wan_local ip=192.0.2.10 country=GB geo=verified status=healthy local=true

scope level=global id=* deny_ipv6=true allow_country_failover=false
scope level=group id=vip allow_countries=NL,DE,GB
scope level=user id=alice deny_countries=DE

key id=${alice_key_id} user=alice groups=vip client_ip=10.250.1.2 grant_gen=${alice_gen}
key id=bob-laptop user=bob groups=vip client_ip=10.250.1.3 grant_gen=1

rule key=${alice_key_id} match=cidr:198.18.10.0/24 action=pin_ip:${alice_site_a}
rule key=${alice_key_id} match=cidr:198.18.20.0/24 action=pin_ip:nl-1b
rule key=${alice_key_id} match=country:GB action=pin_local:local-1
rule key=${alice_key_id} match=cidr:198.18.40.0/24 action=pin_ip:de-1a
rule key=${alice_key_id} match=dns:198.18.53.53/32 action=pin_ip:nl-1a
rule key=${alice_key_id} match=dns action=drop
rule key=${alice_key_id} match=unknown_geo action=drop
rule key=${alice_key_id} match=default action=pin_country:NL

rule key=bob-laptop match=cidr:198.18.10.0/24 action=pin_ip:de-1a
rule key=bob-laptop match=dns:198.18.53.53/32 action=pin_ip:de-1a
rule key=bob-laptop match=dns action=drop
rule key=bob-laptop match=default action=pin_country:DE
EOF
}

apply_all() {
  local now_arg="${1:-$NOW_SEC}"
  "${POLICY_BIN}" render-bridge --policy "${POLICY_FILE}" --cache "${CACHE_FILE}" --now "${now_arg}" \
    --ingress-if ing_br --local-gw 192.0.2.1 > "${TMP_DIR}/apply_bridge.sh"
  "${POLICY_BIN}" render-node --policy "${POLICY_FILE}" --cache "${CACHE_FILE}" --now "${now_arg}" \
    --node-id nl-1 --wan-if wan_nl > "${TMP_DIR}/apply_nl.sh"
  "${POLICY_BIN}" render-node --policy "${POLICY_FILE}" --cache "${CACHE_FILE}" --now "${now_arg}" \
    --node-id de-1 --wan-if wan_de > "${TMP_DIR}/apply_de.sh"
  ip netns exec "${NS_BR}" bash "${TMP_DIR}/apply_bridge.sh"
  ip netns exec "${NS_NL}" bash "${TMP_DIR}/apply_nl.sh"
  ip netns exec "${NS_DE}" bash "${TMP_DIR}/apply_de.sh"
}

write_policy 10 "${EXP_SEC}" nl-1a 203.0.113.11
"${POLICY_BIN}" validate --policy "${POLICY_FILE}" >/dev/null
inv_json="$("${POLICY_BIN}" inventory --policy "${POLICY_FILE}" --cache "${CACHE_FILE}" --now "${NOW_SEC}")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert set(d["countries"].keys())=={"DE","GB","NL"} and len(d["countries"]["NL"]["nl-1"])==2, d' "${inv_json}"
apply_all "${NOW_SEC}"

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

echo "=== [2/12] Per-user multi-exit + real destination-country (GB) & unknown_geo ==="
[[ "$(fetch_ip 10.250.1.2 http://198.18.10.10:8080/)" == "203.0.113.11" ]] || { echo "FAIL: alice site A"; exit 1; }
[[ "$(fetch_ip 10.250.1.2 http://198.18.20.20:8080/)" == "203.0.113.12" ]] || { echo "FAIL: alice site B"; exit 1; }
[[ "$(fetch_ip 10.250.1.2 http://198.18.30.30:8080/)" == "192.0.2.10" ]] || { echo "FAIL: alice country:GB"; exit 1; }
[[ "$(fetch_ip 10.250.1.3 http://198.18.10.10:8080/)" == "198.51.100.21" ]] || { echo "FAIL: bob site A"; exit 1; }
if ip netns exec "${NS_CLI}" curl -fsS --max-time 1.2 --interface 10.250.1.2 http://198.18.99.99:8080/ >/dev/null 2>&1; then
  echo "FAIL: unknown_geo destination 198.18.99.99 was not dropped!" >&2; exit 1
fi
echo "  PASS: multi-exit + destination country:GB + unknown_geo DROP verified"

echo "=== [3/12] Deny overrides allow, unknown key DROP, and unsupported-rule validation ==="
if ip netns exec "${NS_CLI}" curl -fsS --max-time 1.2 --interface 10.250.1.2 http://198.18.40.40:8080/ >/dev/null 2>&1; then
  echo "FAIL: alice reached DE-pinned site despite deny_countries=DE!" >&2; exit 1
fi
if ip netns exec "${NS_CLI}" curl -fsS --max-time 1.2 --interface 10.250.1.99 http://198.18.10.10:8080/ >/dev/null 2>&1; then
  echo "FAIL: unknown key 10.250.1.99 was not dropped!" >&2; exit 1
fi
cat > "${TMP_DIR}/bad_country.policy" <<EOF
meta version=1 issued_at=${NOW_SEC} expires_at=${EXP_SEC}
exit id=nl-1a node=nl-1 bridge=br-1 if=wl3_nl1a ip=203.0.113.11 country=NL geo=verified status=healthy
key id=k1 user=u1 client_ip=10.250.1.2
rule key=k1 match=country:JP action=pin_ip:nl-1a
EOF
if "${POLICY_BIN}" validate --policy "${TMP_DIR}/bad_country.policy" >/dev/null 2>&1; then
  echo "FAIL: unsupported country:JP rule without geo_cidr was not rejected!" >&2; exit 1
fi
echo "  PASS: deny>allow, unknown key DROP, unsupported destination-country rejected"

echo "=== [4/12] DNS egress pinning & unauthorized DNS blocking ==="
[[ "$(dns_probe 10.250.1.2 198.18.53.53)" == "DNS_SEEN_IP=203.0.113.11" ]] || { echo "FAIL: alice DNS"; exit 1; }
[[ "$(dns_probe 10.250.1.3 198.18.53.53)" == "DNS_SEEN_IP=198.51.100.21" ]] || { echo "FAIL: bob DNS"; exit 1; }
if dns_probe 10.250.1.2 198.18.53.99 >/dev/null 2>&1; then
  echo "FAIL: unauthorized DNS leaked!" >&2; exit 1
fi
echo "  PASS: controlled DNS pinned & rogue DNS dropped"

echo "=== [5/12] IPv6 leak prevention (strict DROP) ==="
if ip netns exec "${NS_CLI}" curl -6 -fsS --max-time 1.2 "http://[2001:db8:10::10]:8080/" >/dev/null 2>&1; then
  echo "FAIL: IPv6 traffic leaked!" >&2; exit 1
fi
echo "  PASS: IPv6 strictly blocked"

echo "=== [6/12] Preference A->B (v10->v11): existing TCP stays on A, new TCP goes to B ==="
ip netns exec "${NS_CLI}" python3 -c '
import socket, subprocess, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("10.250.1.2", 0)); s.settimeout(2.0); s.connect(("198.18.10.10", 8081))
s.sendall(b"before\n"); r1 = s.recv(128).decode().strip()
assert r1 == "203.0.113.11:before", f"before={r1}"
print("BEFORE_OK", r1, flush=True)
sys.stdin.readline()
s.sendall(b"after\n"); r2 = s.recv(128).decode().strip()
assert r2 == "203.0.113.11:after", f"after={r2}"
print("AFTER_OK", r2, flush=True)
s.close()
' < <(
  sleep 0.4
  write_policy 11 "${EXP_SEC}" nl-1b 203.0.113.11
  apply_all "${NOW_SEC}"
  echo go
)
[[ "$(fetch_ip 10.250.1.2 http://198.18.10.10:8080/)" == "203.0.113.12" ]] || { echo "FAIL: new flow did not move to nl-1b"; exit 1; }
echo "  PASS: existing TCP remained on 203.0.113.11 while new flow switched to 203.0.113.12"

echo "=== [7/12] Inventory IP swap on nl-1a (203.0.113.11 -> 203.0.113.19) kills active flow ==="
write_policy 12 "${EXP_SEC}" nl-1a 203.0.113.11
apply_all "${NOW_SEC}"
ip netns exec "${NS_CLI}" python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("10.250.1.2", 0)); s.settimeout(1.5); s.connect(("198.18.10.10", 8081))
s.sendall(b"p1\n"); r1 = s.recv(128).decode().strip()
assert r1 == "203.0.113.11:p1", f"r1={r1}"
sys.stdin.readline()
try:
    s.sendall(b"p2\n")
    r2 = s.recv(128)
    if r2:
        raise AssertionError(f"active flow survived inventory IP swap: {r2!r}")
except (socket.timeout, OSError):
    pass
print("IP_SWAP_KILLED_OLD_FLOW_OK")
' < <(
  sleep 0.4
  write_policy 13 "${EXP_SEC}" nl-1a 203.0.113.19
  apply_all "${NOW_SEC}"
  echo go
)
# Restore nl-1a back to 203.0.113.11 as v14
write_policy 14 "${EXP_SEC}" nl-1a 203.0.113.11
apply_all "${NOW_SEC}"
echo "  PASS: active flow terminated on inventory IP change (zero silent IP switch)"

echo "=== [8/12] Rendered bridge script hygiene & atomic commit (v14 -> v15) ==="
write_policy 15 "${EXP_SEC}" nl-1b 203.0.113.11
"${POLICY_BIN}" render-bridge --policy "${POLICY_FILE}" --cache "${CACHE_FILE}" --now "${NOW_SEC}" \
  --ingress-if ing_br --local-gw 192.0.2.1 > "${TMP_DIR}/apply_v15.sh"
if grep -q 'WT_POLICY_STOP_AFTER' "${TMP_DIR}/apply_v15.sh"; then
  echo "FAIL: rendered production bridge script must not contain WT_POLICY_STOP_AFTER hooks" >&2; exit 1
fi
[[ "$(fetch_ip 10.250.1.2 http://198.18.10.10:8080/)" == "203.0.113.11" ]] || { echo "FAIL: render alone mutated active v14"; exit 1; }
ip netns exec "${NS_BR}" bash "${TMP_DIR}/apply_v15.sh"
[[ "$(fetch_ip 10.250.1.2 http://198.18.10.10:8080/)" == "203.0.113.12" ]] || { echo "FAIL: full commit did not apply v15"; exit 1; }
echo "  PASS: clean rendered bridge script (no crash hooks) switched atomically to v15"

echo "=== [9/12] Internal IP owner change (alice-phone -> dave-phone on 10.250.1.2) kills old flow ==="
write_policy 16 "${EXP_SEC}" nl-1a 203.0.113.11 alice-phone 1
apply_all "${NOW_SEC}"
ip netns exec "${NS_CLI}" python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("10.250.1.2", 0)); s.settimeout(1.5); s.connect(("198.18.10.10", 8081))
s.sendall(b"alice\n"); assert s.recv(128).decode().strip() == "203.0.113.11:alice"
sys.stdin.readline()
try:
    s.sendall(b"hijack\n")
    r2 = s.recv(128)
    if r2:
        raise AssertionError(f"new key inherited old TCP flow: {r2!r}")
except (socket.timeout, OSError):
    pass
print("OWNER_CHANGE_KILLED_OLD_FLOW_OK")
' < <(
  sleep 0.4
  write_policy 17 "${EXP_SEC}" nl-1a 203.0.113.11 dave-phone 1
  apply_all "${NOW_SEC}"
  echo go
)
echo "  PASS: reassigned internal IP did not inherit previous key active flow"

echo "=== [10/12] Anti-rollback cache rejects delayed older version from returning panel ==="
# Write stale v10 (older than watermark v17) -> cache loader MUST reject rollback and keep v17!
write_policy 10 "${EXP_SEC}" nl-1a 203.0.113.11 alice-phone 1
rb_json="$("${POLICY_BIN}" inventory --policy "${POLICY_FILE}" --cache "${CACHE_FILE}" --now "${NOW_SEC}")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["source"]=="cache_rollback_rejected" and d["version"]==17, d' "${rb_json}"
# Panel unavailable -> keeps cached v17
rm -f "${POLICY_FILE}"
off_json="$("${POLICY_BIN}" inventory --policy "${POLICY_FILE}" --cache "${CACHE_FILE}" --now "${NOW_SEC}")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["source"]=="cache_panel_unavailable" and d["version"]==17, d' "${off_json}"
echo "  PASS: anti-rollback rejected delayed v10 and panel outage preserved cached v17"

echo "=== [11/12] Pinned exit outage -> strict DROP (zero silent IP switch) ==="
kill "${PID_NL1A_CLI}" 2>/dev/null || true
wait "${PID_NL1A_CLI}" 2>/dev/null || true
sleep 0.2
if ip netns exec "${NS_CLI}" curl -fsS --max-time 1.2 --interface 10.250.1.2 http://198.18.10.10:8080/ >/dev/null 2>&1; then
  echo "FAIL: site A fell back to another IP/WAN when pinned nl-1a went down!" >&2; exit 1
fi
[[ "$(fetch_ip 10.250.1.2 http://198.18.20.20:8080/)" == "203.0.113.12" ]] || { echo "FAIL: nl-1b broke"; exit 1; }
[[ "$(fetch_ip 10.250.1.3 http://198.18.10.10:8080/)" == "198.51.100.21" ]] || { echo "FAIL: de-1a broke"; exit 1; }
echo "  PASS: pinned outage strictly DROP while unaffected exits stay healthy"

echo "=== [12/12] Autonomous kernel TTL expiry (NO agent, NO re-render) kills active + new flows ==="
SHORT_NOW="$(date +%s)"
SHORT_EXP="$((SHORT_NOW + 3))"
write_policy 18 "${SHORT_EXP}" nl-1b 203.0.113.11 dave-phone 1
apply_all "${SHORT_NOW}"
# Remove policy & cache files completely so NO agent could possibly re-render!
rm -f "${POLICY_FILE}" "${CACHE_FILE}"
ip netns exec "${NS_CLI}" python3 -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("10.250.1.2", 0)); s.settimeout(1.5); s.connect(("198.18.20.20", 8081))
s.sendall(b"alive\n"); r1 = s.recv(128).decode().strip()
assert r1 == "203.0.113.12:alive", f"before expiry={r1}"
time.sleep(4.2)
try:
    s.sendall(b"after_ttl\n")
    r2 = s.recv(128)
    if r2:
        raise AssertionError(f"established flow survived autonomous kernel TTL expiry: {r2!r}")
except (socket.timeout, OSError):
    pass
print("AUTONOMOUS_TTL_EXPIRED_ESTABLISHED_OK")
'
if ip netns exec "${NS_CLI}" curl -fsS --max-time 1.2 --interface 10.250.1.2 http://198.18.20.20:8080/ >/dev/null 2>&1; then
  echo "FAIL: new flow succeeded after autonomous kernel TTL expiry!" >&2; exit 1
fi
if ip netns exec "${NS_CLI}" curl -fsS --max-time 1.2 --interface 10.250.1.3 http://198.18.10.10:8080/ >/dev/null 2>&1; then
  echo "FAIL: bob new flow succeeded after autonomous kernel TTL expiry!" >&2; exit 1
fi
echo "  PASS: autonomous kernel nftables timeout dropped both established and new flows without re-render"

echo "=== [13/13] Dual-Stack render-bridge/render-node, DNS6 (53/853), MSS clamping, and resolve --dst6 ==="
DS_NOW="$(date +%s)"
DS_EXP="$((DS_NOW + 600))"
DS_POLICY="${TMP_DIR}/dual_stack.policy"
cat > "${DS_POLICY}" <<EOF
meta version=20 min_grant_gen=1 issued_at=${DS_NOW} expires_at=${DS_EXP}
geo_cidr country=NL cidr=198.18.10.0/24
geo_cidr6 country=NL cidr=2001:db8:10::/48
exit id=nl-1a node=nl-1 bridge=br-1 if=wl3_nl1a ip=203.0.113.11 ip6=2001:db8:113::11 country=NL geo=verified status=healthy
scope level=global id=* allow_countries=NL allow_ipv6=true
key id=alice-ds user=alice client_ip=10.250.1.2 client_ip6=fd00:250::2 grant_gen=1
rule key=alice-ds match=dns:198.18.53.53/32 action=pin_ip:nl-1a
rule key=alice-ds match=dns action=drop
rule key=alice-ds match=dns6:2001:db8:53::53/128 action=pin_ip:nl-1a
rule key=alice-ds match=dns6 action=drop
rule key=alice-ds match=default action=pin_ip:nl-1a
EOF
"${POLICY_BIN}" validate --policy "${DS_POLICY}" >/dev/null
ds_res="$("${POLICY_BIN}" resolve --policy "${DS_POLICY}" --now "${DS_NOW}" --key alice-ds --dst6 2001:db8:10::10)"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["decision"]=="FORWARD_L3" and d["publicIp6"]=="2001:db8:113::11", d' "${ds_res}"
"${POLICY_BIN}" render-bridge --policy "${DS_POLICY}" --now "${DS_NOW}" \
  --ingress-if "ing_br,tun+" --local-gw 192.0.2.1 --local-gw6 2001:db8:99::1 > "${TMP_DIR}/ds_bridge.sh"
"${POLICY_BIN}" render-node --policy "${DS_POLICY}" --now "${DS_NOW}" \
  --node-id nl-1 --wan-if wan_nl > "${TMP_DIR}/ds_node.sh"
bash -n "${TMP_DIR}/ds_bridge.sh"
bash -n "${TMP_DIR}/ds_node.sh"
grep -q 'set active_grants6 {' "${TMP_DIR}/ds_bridge.sh"
grep -q 'ip -6 rule add pref' "${TMP_DIR}/ds_bridge.sh"
grep -q 'tcp flags syn tcp option maxseg size set rt mtu' "${TMP_DIR}/ds_bridge.sh"
grep -q 'packet-too-big' "${TMP_DIR}/ds_bridge.sh"
grep -q 'meta l4proto { tcp, udp } th dport { 53, 853 }' "${TMP_DIR}/ds_bridge.sh"
grep -q 'iifname "tun\*"' "${TMP_DIR}/ds_bridge.sh"
grep -q 'table inet wt_node {' "${TMP_DIR}/ds_node.sh"
grep -q 'snat ip6 to 2001:db8:113::11' "${TMP_DIR}/ds_node.sh"
grep -q 'ip -6 route replace fd00:250::2/128 dev wl3_nl1a' "${TMP_DIR}/ds_node.sh"
# Validate rendered nftables transactions directly against the kernel with nft -c -f!
awk '/^cat > "\$\{NFT_TMP\}" <<'\''NFT_EOF'\''$/{flag=1;next}/^NFT_EOF$/{flag=0}flag' "${TMP_DIR}/ds_bridge.sh" \
  | sed 's/__WT_REM_TTL__/600/g' > "${TMP_DIR}/ds_bridge.nft"
awk '/^cat > "\$\{NFT_TMP\}" <<'\''NFT_EOF'\''$/{flag=1;next}/^NFT_EOF$/{flag=0}flag' "${TMP_DIR}/ds_node.sh" \
  | sed 's/__WT_REM_TTL__/600/g' > "${TMP_DIR}/ds_node.nft"
ip netns exec "${NS_BR}" nft -c -f "${TMP_DIR}/ds_bridge.nft"
ip netns exec "${NS_NL}" nft -c -f "${TMP_DIR}/ds_node.nft"
echo "  PASS: Dual-Stack render-bridge/render-node, DNS6 (53/853), MSS clamping, nft -c, and resolve --dst6 verified"

echo "ALL 13 PERSONAL L3 ROUTING LIFECYCLE SCENARIOS PASSED"
