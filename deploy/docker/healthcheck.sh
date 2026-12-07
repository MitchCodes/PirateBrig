#!/usr/bin/env bash
# Bounded, credential-free checks. Never print response bodies or headers.
set -u
now_ms() { local t="${EPOCHREALTIME/./}"; echo "$((10#$t / 1000))"; }
fail() { printf 'piratebrig-healthcheck: phase=%s reason=%s elapsed_ms=%s\n' "$1" "$2" "$(($(now_ms) - started))" >&2; exit 1; }
started=$(now_ms)
portal_check() {
  local host="$1" portal="$2" reply='' status
  { exec 3<> "/dev/tcp/127.0.0.1/$portal"; } 2>/dev/null || fail portal connect_failed
  printf 'GET /api/auth/state HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$host" >&3 || fail portal write_failed
  # Bound acquisition; a server that never closes is stopped by the worker deadline.
  IFS= read -r -N 65537 reply <&3 || true
  exec 3>&-
  ((${#reply} <= 65536)) || fail portal response_too_large
  [[ "$reply" == *$'\r\n\r\n'* ]] || fail portal incomplete_http_response
  status="${reply%%$'\r\n'*}"
  [[ "$status" =~ ^HTTP/1\.[01]\ ([0-9]{3})(\ |$) ]] || fail portal invalid_http_status
  [[ "${BASH_REMATCH[1]}" == 200 ]] || fail portal "http_${BASH_REMATCH[1]}"
  reply="${reply#*$'\r\n\r\n'}"
  [[ "$reply" =~ \"brokerReachable\"[[:space:]]*:[[:space:]]*true ]] && return 0
  [[ "$reply" =~ \"brokerReachable\"[[:space:]]*:[[:space:]]*false ]] && fail broker unreachable
  fail portal unexpected_auth_state
}
gateway_check() {
  { exec 4<> "/dev/tcp/127.0.0.1/$1"; } 2>/dev/null || fail gateway connect_failed
  exec 4>&-
}
case "${1:-}" in
  --portal) portal_check "$2" "$3"; exit $?;;
  --gateway) gateway_check "$2"; exit $?;;
esac
host="$(cat /run/piratebrig-conf/health-host 2>/dev/null)" || fail config missing_host
mapfile -t ports < /run/piratebrig-conf/health-ports 2>/dev/null || fail config missing_ports
portal="${ports[0]:-}"; gateway="${ports[1]:-}"
[[ "$host" =~ ^(localhost|127\.0\.0\.1):[0-9]{1,5}$ ]] || fail config invalid_host
for port in "$portal" "$gateway"; do
  [[ "$port" =~ ^[0-9]{1,5}$ ]] && ((10#$port <= 65535)) || fail config invalid_port
done
((10#$portal > 0)) || fail config invalid_port
# Includes connect, write and read; combined budget stays below the five-second probe limit.
timeout --kill-after=0.1 4 bash "$0" --portal "$host" "$portal"
rc=$?
[[ "$rc" != 124 && "$rc" != 137 ]] || fail portal deadline_exceeded
[[ "$rc" == 0 ]] || exit "$rc"
if [[ "$gateway" != 0 ]]; then
  timeout --kill-after=0.1 0.5 bash "$0" --gateway "$gateway"
  rc=$?
  [[ "$rc" != 124 && "$rc" != 137 ]] || fail gateway deadline_exceeded
  [[ "$rc" == 0 ]] || exit "$rc"
fi
elapsed=$(($(now_ms) - started))
if ((elapsed >= 1000)); then
  printf 'piratebrig-healthcheck: phase=complete result=healthy_slow elapsed_ms=%s\n' "$elapsed" >&2
fi
exit 0
