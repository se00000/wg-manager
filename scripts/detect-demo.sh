#!/usr/bin/env bash
# 피어 즉시 반영과 이상행동 탐지를 실제 WireGuard 터널에서 재현합니다.
#
#   go build -o wg-manager ./cmd/wg-manager && go build -o wg-manager-api ./cmd/api
#   sudo ./scripts/detect-demo.sh .
#
# 네트워크와 /etc/wireguard를 격리하므로 기존 VPN 설정은 건드리지 않습니다.
# 필요: Linux, wireguard-tools, curl
set -euo pipefail
umask 077
if [ -z "${DEMO_ISOLATED:-}" ]; then
  mkdir -p /etc/wireguard
  DEMO_ISOLATED=1 exec unshare --net --mount --pid --fork --mount-proc bash "$0" "$@"
fi

BIN=$(cd "${1:-.}" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/etc" "$WORK/state"
mount --bind "$WORK/etc" /etc/wireguard
if ! command -v iptables >/dev/null; then
  echo "iptables가 없어 NAT 규칙은 건너뜁니다 (이 데모는 NAT를 쓰지 않음)"
  mkdir "$WORK/bin"; printf "#!/bin/sh\n" >"$WORK/bin/iptables"; chmod +x "$WORK/bin/iptables"
  export PATH="$WORK/bin:$PATH"
fi
export WG_STATE_DIR="$WORK/state" WG_API_KEY=demo WG_EXTERNAL_NIC=v1
export WG_DETECT_INTERVAL=1s WG_DETECT_TRAFFIC_MB=5
FAILED=0
check() { # 설명, 명령...
  local label=$1; shift
  if "$@" >/dev/null 2>&1; then echo "✅ $label"; else echo "❌ $label"; FAILED=1; fi
}
not() { ! "$@"; }
api() { curl -sf -H "X-API-Key: $WG_API_KEY" "$@"; }
alerted() { for _ in 1 2 3 4 5 6; do api localhost:8080/api/alerts | grep -q "\"$1\"" && return; sleep 0.5; done; return 1; }

ip link set lo up
# 같은 개인키를 가진 기기 두 대 (서로 다른 IP)
wg genkey >"$WORK/client.key"
CLIENT=$(wg pubkey <"$WORK/client.key")
for i in 1 2; do
  unshare --net sleep infinity & NS[i]=$!
  sleep 0.2
  ip link add v$i type veth peer name eth0 netns "${NS[i]}"
  ip addr add 192.168.7$i.1/24 dev v$i; ip link set v$i up
  nsenter -t "${NS[i]}" -n sh -c "ip addr add 192.168.7$i.2/24 dev eth0; ip link set eth0 up; ip link add wgc type wireguard; wg set wgc private-key $WORK/client.key; ip addr add 10.0.0.2/24 dev wgc; ip link set wgc up"
done

"$BIN/wg-manager" up >"$WORK/up.log"
ip link show wg0 >/dev/null 2>&1 || { cat "$WORK/up.log"; exit 1; }
SERVER=$(wg show wg0 public-key)
connect() { # 기기 번호: 세션을 새로 맺고 ping
  nsenter -t "${NS[$1]}" -n sh -c "wg set wgc peer $SERVER remove; wg set wgc peer $SERVER endpoint 192.168.7$1.1:51820 allowed-ips 10.0.0.0/24; ping -c2 -i0.2 -W1 10.0.0.1"
}
start_api() {
  "$BIN/wg-manager-api" >>"$WORK/api.log" 2>&1 & API=$!
  for _ in $(seq 20); do api localhost:8080/api/alerts >/dev/null && return; sleep 0.1; done
  cat "$WORK/api.log"; exit 1
}
start_api

echo "== 피어 즉시 반영"
check "등록 전 접속 불가" not connect 1
"$BIN/wg-manager" add-peer alice "$CLIENT" >/dev/null
check "등록 직후 접속됨" connect 1
api -X DELETE localhost:8080/api/peers/alice >/dev/null
check "삭제 직후 접속 불가" not connect 1
check "설정 파일에서도 삭제됨" not grep -q "$CLIENT" /etc/wireguard/wg0.conf
api -X POST -d "{\"name\":\"alice\",\"public_key\":\"$CLIENT\"}" localhost:8080/api/peers >/dev/null

echo "== 이상행동 탐지"
check "정상 접속" connect 1
sleep 2
check "정상 접속에는 알림 없음" test "$(api localhost:8080/api/alerts)" = "[]"

nsenter -t "${NS[1]}" -n ping -q -f -s 1300 -c 4000 10.0.0.1 >/dev/null
check "트래픽 급증 탐지" alerted traffic-spike

for i in 2 1 2 1; do connect $i >/dev/null || true; sleep 1.2; done
check "키 유출 의심 탐지" alerted endpoint-flap

kill "$API"; wait "$API" 2>/dev/null || true
OLD=$(date -u -d '10 days ago' +%Y-%m-%dT%H:%M:%SZ)
sed -i -E "s/(\"$(printf %s "$CLIENT" | sed 's/[+\/]/\\&/g')\": )\"[0-9TZ:-]+\"/\1\"$OLD\"/" "$WG_STATE_DIR/detect.json"
start_api
check "휴면 피어 접속 탐지" alerted dormant-peer

SERVER_KEY=$(wg show wg0 private-key)
check "기록과 로그에 서버 개인키 없음" not grep -qF "$SERVER_KEY" "$WG_STATE_DIR/detect.json" "$WORK/api.log"

echo "== wg-manager alerts"
"$BIN/wg-manager" alerts
kill "$API"
check "인터페이스 내리기" "$BIN/wg-manager" down
exit "$FAILED"
