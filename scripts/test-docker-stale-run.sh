#!/usr/bin/env bash
# Checks that the container starts again when /run survives a hard stop with the broker's unix sockets still in it.
#
# docker-compose.yml mounts /run as a tmpfs, which is empty at every start, so the normal configuration never meets stale
# sockets. They do remain when /run outlives the container (a named volume or a `docker run` without --tmpfs), and the
# start script must then remove them without being able to override file permissions. This script builds exactly that
# situation from the real docker-compose.yml, and uses nothing but disposable volumes and a separate project name. It
# touches no other container or volume.
#
#   scripts/test-docker-stale-run.sh <image> fixed       the image must survive every restart (exit 0 if it does)
#   scripts/test-docker-stale-run.sh <image> reproduce   the image must FAIL the first restart (exit 0 if it does): use it
#                                                        on an image from before the fix to show the check is real
#
# Needs Docker with the compose plugin and curl. Ports 15174 and 18443 on 127.0.0.1 must be free. Nothing is ever pushed or published.
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows must not rewrite /run and /r paths

image="${1:?usage: $0 <image> fixed|reproduce}"
mode="${2:?usage: $0 <image> fixed|reproduce}"
[ "$mode" = fixed ] || [ "$mode" = reproduce ] || { echo "mode must be fixed or reproduce" >&2; exit 2; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
project=pbstale
container=pbstale
portal_port=15174
gateway_port=18443

native() { if command -v cygpath > /dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }

# The real compose file with only the tmpfs for /run taken out. Everything else (read-only root, dropped capabilities,
# no-new-privileges, the programs' accounts) is the file's own. Compose merges lists, so an override cannot remove that line.
grep -v '^      - /run$' "$here/docker-compose.yml" > "$work/base.yml"
if [ "$(wc -l < "$work/base.yml")" -ge "$(wc -l < "$here/docker-compose.yml")" ]; then
  echo "could not remove the /run tmpfs from docker-compose.yml: update this script" >&2; rm -rf "$work"; exit 2
fi
cat > "$work/override.yml" <<'EOF'
# Test only: /run is a named volume, so it survives a stop. No automatic restart, so each step is controlled.
services:
  piratebrig:
    container_name: pbstale
    restart: "no"
    volumes:
      - pb-run:/run
volumes:
  pb-run:
EOF

export COMPOSE_PROJECT_NAME="$project" PIRATEBRIG_IMAGE="$image" \
  PIRATEBRIG_PORTAL_PORT="$portal_port" PIRATEBRIG_GATEWAY_PORT="$gateway_port" PIRATEBRIG_GATEWAY_BIND=127.0.0.1
compose() { docker compose -f "$(native "$work/base.yml")" -f "$(native "$work/override.yml")" --project-directory "$(native "$work")" "$@"; }

cleanup() { compose down -v --remove-orphans > /dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

failures=0
ok() { echo "  ok: $*"; }
bad() { echo "  FAIL: $*"; failures=$((failures + 1)); }
check() { local what="$1"; shift; if "$@" > /dev/null 2>&1; then ok "$what"; else bad "$what"; fi; }

state() { docker inspect -f "$1" "$container" 2> /dev/null; }
wait_healthy() { # up to 3 minutes
  local i s
  for i in $(seq 1 90); do
    s="$(state '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' || echo gone)"
    [ "$s" = "running healthy" ] && return 0
    [ "${s%% *}" = running ] || return 1
    sleep 2
  done
  return 1
}
sockets() { docker exec "$container" ls /run/piratebrig 2> /dev/null; }
has_sockets() { local l; l="$(sockets)"; [[ "$l" == *piratebrig-admin.sock* && "$l" == *piratebrig-gateway.sock* ]]; }
stale_sockets() { # a stopped container's /run volume still holds the broker's sockets
  docker run --rm --user 0 --entrypoint ls -v "${project}_pb-run:/r:ro" "$image" /r/piratebrig 2> /dev/null | grep -q 'piratebrig-admin.sock'
}
portal_ok() { [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 "http://127.0.0.1:$portal_port/")" = 200 ]; }
gateway_ok() { [ "$(curl -sk -o /dev/null -w '%{http_code}' --max-time 8 "https://127.0.0.1:$gateway_port/mcp")" = 401 ]; }
serving() { # label
  check "$1: container is healthy" wait_healthy
  check "$1: broker sockets are in /run/piratebrig" has_sockets
  check "$1: portal answers 200" portal_ok
  check "$1: gateway answers 401 without a token" gateway_ok
}

echo "image: $image   mode: $mode"
echo "== clean first start, empty runtime volume"
compose up -d --no-build > /dev/null
serving "first start"

for n in 1 2 3; do
  echo "== hard kill and restart, round $n"
  docker kill --signal KILL "$container" > /dev/null
  check "stopped container's /run volume still holds stale sockets" stale_sockets
  docker start "$container" > /dev/null
  if [ "$mode" = reproduce ]; then
    # The start script must stop with a permission error before it starts anything.
    for _ in $(seq 1 30); do [ "$(state '{{.State.Status}}')" = running ] || break; sleep 1; done
    if [ "$(state '{{.State.Status}}')" != running ] && docker logs "$container" 2>&1 | tail -20 | grep -q 'Permission denied'; then
      ok "restart failed as the bug predicts (exit code $(state '{{.State.ExitCode}}')): $(docker logs "$container" 2>&1 | grep 'Permission denied' | tail -1)"
    else
      bad "the restart did not fail with a permission error: the bug is not reproduced by this image"
    fi
    break
  fi
  serving "after kill $n"
  done

if [ "$mode" = fixed ]; then
  echo "== graceful stop and restart"
  docker stop "$container" > /dev/null
  docker start "$container" > /dev/null
  serving "after graceful stop"

  echo "== a stale entry that cannot be removed stops startup with a message"
  docker kill --signal KILL "$container" > /dev/null
  # A directory named like a socket cannot be removed by rm -f, even by the broker's own account.
  docker run --rm --user 10001 --entrypoint mkdir -v "${project}_pb-run:/r" "$image" -p /r/piratebrig/blocked.sock/inner > /dev/null
  started_before="$(docker logs "$container" 2>&1 | grep -c 'broker starting' || true)"
  docker start "$container" > /dev/null
  for _ in $(seq 1 30); do [ "$(state '{{.State.Status}}')" = running ] || break; sleep 1; done
  check "container did not stay up" test "$(state '{{.State.Status}}')" != running
  check "exit code is not zero" test "$(state '{{.State.ExitCode}}')" != 0
  check "the log names the problem" bash -c "docker logs $container 2>&1 | tail -20 | grep -q 'cannot remove stale sockets'"
  check "no program was started after the failure" test "$(docker logs "$container" 2>&1 | grep -c 'broker starting' || true)" = "$started_before"
  docker run --rm --user 10001 --entrypoint rm -v "${project}_pb-run:/r" "$image" -rf /r/piratebrig/blocked.sock > /dev/null
  docker start "$container" > /dev/null
  serving "after the blocking entry is removed"
fi

echo
if [ "$failures" -eq 0 ]; then echo "PASS ($mode)"; else echo "$failures check(s) failed ($mode)"; fi
[ "$failures" -eq 0 ]
