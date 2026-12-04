#!/usr/bin/env bash
# Starts PirateBrig inside the container (ADR 038). Runs as root, and only to:
#   1. check the volumes and give them the owner and mode the broker requires;
#   2. write portal.json and gateway.json from a few settings (PIRATEBRIG_*). No program reads the environment: this
#      script turns the settings into the JSON file each program reads beside itself;
#   3. make a self-signed certificate for the gateway if none was supplied;
#   4. start the broker, the portal and the gateway, each under its own account, with no new privileges.
# It never sets, asks for or logs the administrator password or a token. If any program stops, it stops the others and
# exits, so the container's restart policy brings everything back together.
set -euo pipefail

log() { echo "piratebrig: $*"; }
die() { echo "piratebrig: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "start this container as root (do not pass --user): the programs inside drop to their own accounts"

BROKER=10001; PORTAL=10002; GATEWAY=10003; AGENT=10004
BROKER_G=10001; PORTAL_G=10002; GATEWAY_G=10003; AGENT_G=10004

# ---- settings, checked before any of them is written into a file
port_in() { [[ "$1" =~ ^[0-9]{1,5}$ ]] && [ "$1" -ge "$2" ] && [ "$1" -le 65535 ]; }
portal_port="${PIRATEBRIG_PORTAL_PORT:-5174}"
public_port="${PIRATEBRIG_PORTAL_PUBLIC_PORT:-$portal_port}"
gateway_port="${PIRATEBRIG_GATEWAY_PORT:-8443}"
gateway="${PIRATEBRIG_GATEWAY:-on}"
hosts="${PIRATEBRIG_ALLOWED_HOSTS:-localhost,127.0.0.1}"
port_in "$portal_port" 1024 || die "PIRATEBRIG_PORTAL_PORT must be a port from 1024 to 65535"
port_in "$public_port" 1 || die "PIRATEBRIG_PORTAL_PUBLIC_PORT must be a port from 1 to 65535"
port_in "$gateway_port" 1024 || die "PIRATEBRIG_GATEWAY_PORT must be a port from 1024 to 65535"
[ "$gateway" = "on" ] || [ "$gateway" = "off" ] || die "PIRATEBRIG_GATEWAY must be on or off"

# Names or addresses clients type to reach the gateway. The gateway answers only to these (no port: it compares the host name).
hosts_json=""; san=""
IFS=',' read -r -a host_list <<< "$hosts"
for h in "${host_list[@]}"; do
  h="${h// /}"
  [ -n "$h" ] || continue
  if [[ "$h" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then san+="IP:$h,"
  elif [[ "$h" =~ ^\[[0-9A-Fa-f:]+\]$ ]]; then san+="IP:${h:1:${#h}-2},"
  elif [[ "$h" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]; then san+="DNS:$h,"
  else die "PIRATEBRIG_ALLOWED_HOSTS has an entry that is not a host name or an address: '$h'"; fi
  hosts_json+="\"$h\", "
done
[ -n "$hosts_json" ] || die "PIRATEBRIG_ALLOWED_HOSTS must name at least one host"
hosts_json="[${hosts_json%, }]"; san="${san%,}"

# ---- volumes. A bind mount from Windows, or a network share, cannot hold these owners and modes: say so instead of failing later.
prepare() { # path owner:group mode
  chown "$2" "$1" && chmod "$3" "$1" \
    || die "cannot set the owner and mode of $1. Use a Docker named volume: a bind mount from the host or a network share may not be able to hold the permissions the broker requires."
}
# /var/lib/piratebrig itself is part of the image (read-only at run time) and was made right there; only the volumes below are prepared.
prepare /var/lib/piratebrig/data "$BROKER:$BROKER_G" 0700
prepare /var/lib/piratebrig/keys "$BROKER:$BROKER_G" 0700
chown -R "$BROKER:$BROKER_G" /var/lib/piratebrig/data /var/lib/piratebrig/keys
[ ! -e /var/lib/piratebrig/keys/credential.key ] || chmod 0600 /var/lib/piratebrig/keys/credential.key
# The portal writes agent token files here; the adapter's account reads them through the group. Files made here inherit the group.
prepare /var/lib/piratebrig-agents "$PORTAL:$AGENT_G" 2750
find /var/lib/piratebrig-agents -type f -exec chown "$PORTAL:$AGENT_G" {} + -exec chmod 0640 {} +
prepare /etc/piratebrig-gateway "root:$GATEWAY_G" 0750

# Sockets and generated settings live in memory-backed or throw-away space and are rebuilt at every start.
install -d -o "$BROKER" -g "$BROKER_G" -m 0755 /run/piratebrig
# A hard stop (docker kill, the out-of-memory killer) leaves the broker's sockets behind, and they stay if /run outlives the
# container. The directory belongs to the broker and root has no CAP_DAC_OVERRIDE here, so root cannot delete from it: remove
# them as the broker's own account, with the same restrictions the programs get. The glob expands in that account's shell.
# A failure stops the start with a message; it is never ignored.
setpriv --reuid "$BROKER" --regid "$BROKER_G" --clear-groups --no-new-privs --bounding-set=-all \
  sh -c 'rm -f -- /run/piratebrig/*.sock' \
  || die "cannot remove stale sockets in /run/piratebrig (see the rm message above). The folder must be writable by uid $BROKER; /run is a tmpfs in docker-compose.yml. If you mounted something else there, remove the entry named above, or use the tmpfs."
install -d -o root -g root -m 0755 /run/piratebrig-conf

# ---- generated settings
printf '{ "root": "/opt/piratebrig", "mode": "container", "listen": "0.0.0.0", "port": %s, "publicPort": %s }\n' "$portal_port" "$public_port" > /run/piratebrig-conf/portal.json
printf '127.0.0.1:%s\n' "$public_port" > /run/piratebrig-conf/health-host
printf '%s\n%s\n' "$portal_port" "$([ "$gateway" = on ] && echo "$gateway_port" || echo 0)" > /run/piratebrig-conf/health-ports
chmod 0644 /run/piratebrig-conf/*

cert=/etc/piratebrig-gateway/cert.pem; key=/etc/piratebrig-gateway/key.pem; marker=/etc/piratebrig-gateway/generated-by-piratebrig
if [ "$gateway" = on ]; then
  fingerprint="$(printf '%s' "$san" | sha256sum | cut -d' ' -f1)"
  need=no
  if [ ! -s "$cert" ] || [ ! -s "$key" ]; then need=yes
  elif [ -f "$marker" ]; then
    # A certificate this script made is renewed when the host list changes or it is within 30 days of expiring. One you supplied is never touched.
    [ "$(cat "$marker")" = "$fingerprint" ] || need=yes
    openssl x509 -checkend 2592000 -noout -in "$cert" > /dev/null || need=yes
  fi
  if [ "$need" = yes ]; then
    log "making a self-signed certificate for the gateway (hosts: $hosts). It is for trying things out: supply your own in the certificate volume for real use."
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 -subj "/CN=piratebrig" \
      -addext "subjectAltName=$san" -keyout "$key" -out "$cert" 2> /dev/null || die "could not make the gateway certificate"
    printf '%s\n' "$fingerprint" > "$marker"
  fi
  chown "root:$GATEWAY_G" "$cert" "$key" 2> /dev/null || true
  chmod 0640 "$cert" "$key" 2> /dev/null || true
  setpriv --reuid "$GATEWAY" --regid "$GATEWAY_G" --clear-groups test -r "$cert" -a -r "$key" \
    || die "the gateway's account cannot read $cert and $key. Make them readable by group $GATEWAY_G (gid $GATEWAY_G), or set PIRATEBRIG_GATEWAY=off."
  cat > /run/piratebrig-conf/gateway.json <<EOF
{
  "endpoint": "/run/piratebrig/piratebrig-gateway.sock",
  "expectedBrokerIdentity": "uid:$BROKER",
  "address": "0.0.0.0",
  "allowWildcardBind": true,
  "port": $gateway_port,
  "certificatePath": "$cert",
  "certificateKeyPath": "$key",
  "allowedHosts": $hosts_json
}
EOF
  chmod 0644 /run/piratebrig-conf/gateway.json
fi

# ---- start
declare -A names=()
pids=()
launch() { # name uid gid command...
  local name="$1" uid="$2" gid="$3"; shift 3
  (
    umask 027
    [ "$name" != broker ] || umask 077
    # A clean environment, no new privileges, and an empty capability bounding set. The programs read no environment variable.
    exec setpriv --reuid "$uid" --regid "$gid" --clear-groups --no-new-privs --bounding-set=-all \
      env -i HOME=/tmp PATH=/usr/bin:/bin DOTNET_EnableDiagnostics=0 DOTNET_NOLOGO=1 "$@"
  ) &
  pids+=("$!"); names[$!]="$name"
}

stopping=no
stop_all() {
  stopping=yes
  log "stopping"
  for p in "${pids[@]}"; do kill -TERM "$p" 2> /dev/null || true; done
}
trap stop_all TERM INT

launch broker "$BROKER" "$BROKER_G" /opt/piratebrig/broker/piratebrig-broker
log "broker starting"
for _ in $(seq 1 120); do
  [ -S /run/piratebrig/piratebrig-admin.sock ] && break
  kill -0 "${pids[0]}" 2> /dev/null || die "the broker stopped while starting. See the lines above for the reason."
  sleep 0.5
done
[ -S /run/piratebrig/piratebrig-admin.sock ] || die "the broker did not open its sockets within a minute"

launch portal "$PORTAL" "$PORTAL_G" /opt/piratebrig/portal/piratebrig-portal --no-browser
[ "$gateway" = off ] || launch gateway "$GATEWAY" "$GATEWAY_G" /opt/piratebrig/gateway/piratebrig-gateway
log "running. Portal: container port $portal_port, published port $public_port. Gateway: $([ "$gateway" = on ] && echo "port $gateway_port" || echo off)."

set +e
finished=""
wait -n -p finished
code=$?
set -e
if [ "$stopping" = no ]; then
  log "${names[${finished:-0}]:-a program} exited with status $code; stopping the others"
  stop_all
  code=1
else
  code=0
fi
# Give the others up to 20 seconds to finish cleanly, then end them.
for _ in $(seq 1 40); do
  alive=no
  for p in "${pids[@]}"; do kill -0 "$p" 2> /dev/null && alive=yes; done
  [ "$alive" = yes ] || break
  sleep 0.5
done
for p in "${pids[@]}"; do kill -KILL "$p" 2> /dev/null || true; done
wait 2> /dev/null || true
exit "$code"
