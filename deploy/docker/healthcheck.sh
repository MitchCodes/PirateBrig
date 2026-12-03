#!/usr/bin/env bash
# Healthy when the portal answers and can reach the broker, and (if on) the gateway accepts connections. Reads only the
# files the start script wrote. Never sends a credential.
set -u
host="$(cat /run/piratebrig-conf/health-host 2> /dev/null)" || exit 1
mapfile -t ports < /run/piratebrig-conf/health-ports || exit 1
portal="${ports[0]}"; gateway="${ports[1]}"

exec 3<> "/dev/tcp/127.0.0.1/$portal" || exit 1
printf 'GET /api/auth/state HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$host" >&3
reply="$(timeout 4 cat <&3)" || true
exec 3>&-
[[ "$reply" == *'"brokerReachable":true'* ]] || exit 1

if [ "$gateway" != 0 ]; then
  exec 4<> "/dev/tcp/127.0.0.1/$gateway" || exit 1
  exec 4>&-
fi
exit 0
