#!/bin/bash
# Disposable SSH fixture for provider tests. Runs an unprivileged sshd from an extracted (not installed) package
# under /tmp, with freshly generated throwaway keys and the repository's helpers as forced commands.
# Nothing is installed, no system service is created, and stop.sh removes everything.
#
# usage: start.sh <repo-root-as-wsl-path> <output-json-path>
set -euo pipefail

REPO="$1"
OUT="$2"
DIR=/tmp/piratebrig-ssh-fixture
PORT=22022

if [ -f "$DIR/sshd.pid" ] && kill -0 "$(cat "$DIR/sshd.pid")" 2>/dev/null; then
  kill "$(cat "$DIR/sshd.pid")" || true
  sleep 0.3
fi
rm -rf "$DIR"
mkdir -p "$DIR/pkg" "$DIR/root"
chmod 700 "$DIR"
cd "$DIR/pkg"

if command -v sshd >/dev/null 2>&1; then
  SSHD="$(command -v sshd)"
else
  # Download the distribution's own package and unpack it locally. No root, no dpkg database change.
  apt-get download openssh-server libwrap0 >/dev/null 2>&1 || { echo "cannot download openssh-server" >&2; exit 10; }
  for deb in *.deb; do dpkg -x "$deb" "$DIR/root"; done
  export LD_LIBRARY_PATH="$DIR/root/usr/lib/x86_64-linux-gnu:$DIR/root/lib/x86_64-linux-gnu"
  SSHD="$DIR/root/usr/sbin/sshd"
fi
[ -x "$SSHD" ] || { echo "no sshd binary" >&2; exit 11; }

cd "$DIR"
ssh-keygen -q -t ed25519 -N '' -C fixture-host -f "$DIR/host_key"
ssh-keygen -q -t ed25519 -N '' -C fixture-observe -f "$DIR/observe_key"
ssh-keygen -q -t ed25519 -N '' -C fixture-operate -f "$DIR/operate_key"
ssh-keygen -q -t ed25519 -N '' -C fixture-exec -f "$DIR/exec_key"
ssh-keygen -q -t ed25519 -N '' -C fixture-unrestricted -f "$DIR/stray_key"
# A key that gets a plain login shell as the (unprivileged) current user, for testing command rules against a real sshd.
ssh-keygen -q -t ed25519 -N '' -C fixture-shell -f "$DIR/shell_key"

cp "$REPO/target/piratebrig-observe" "$DIR/piratebrig-observe"
cp "$REPO/target/piratebrig-operate" "$DIR/piratebrig-operate"
cp "$REPO/target/piratebrig-exec" "$DIR/piratebrig-exec"
chmod 755 "$DIR/piratebrig-observe" "$DIR/piratebrig-operate" "$DIR/piratebrig-exec"

RESTRICT='no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty,no-user-rc'
{
  echo "command=\"/usr/bin/python3 -I $DIR/piratebrig-observe\",$RESTRICT $(cat "$DIR/observe_key.pub")"
  echo "command=\"/usr/bin/python3 -I $DIR/piratebrig-operate\",$RESTRICT $(cat "$DIR/operate_key.pub")"
  echo "command=\"$DIR/piratebrig-exec\",$RESTRICT $(cat "$DIR/exec_key.pub")"
  echo "$RESTRICT $(cat "$DIR/shell_key.pub")"
} > "$DIR/authorized_keys"
chmod 600 "$DIR/authorized_keys"

cat > "$DIR/sshd_config" <<EOF
Port $PORT
ListenAddress 0.0.0.0
HostKey $DIR/host_key
PidFile $DIR/sshd.pid
AuthorizedKeysFile $DIR/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM no
StrictModes no
AllowTcpForwarding no
AllowAgentForwarding no
X11Forwarding no
PermitTunnel no
PrintMotd no
LogLevel ERROR
EOF

# Detach every standard stream so the caller's pipes close when this script exits.
"$SSHD" -f "$DIR/sshd_config" -E "$DIR/sshd.log" </dev/null >/dev/null 2>&1
for i in $(seq 1 30); do [ -f "$DIR/sshd.pid" ] && break; sleep 0.1; done
[ -f "$DIR/sshd.pid" ] || { echo "sshd did not start" >&2; cat "$DIR/sshd.log" >&2 || true; exit 12; }

FP="$(ssh-keygen -lf "$DIR/host_key.pub" -E sha256 | awk '{print $2}')"
IP="$(hostname -I | awk '{print $1}')"
python3 - "$OUT" "$IP" "$PORT" "$FP" "$(id -un)" "$DIR" <<'PY'
import json, sys
out, ip, port, fp, user, d = sys.argv[1:7]
read = lambda p: open(p, "r", encoding="ascii").read()
json.dump({"address": ip, "port": int(port), "hostKeyFingerprint": fp, "username": user,
           "observeKey": read(d + "/observe_key"), "operateKey": read(d + "/operate_key"), "strayKey": read(d + "/stray_key"), "shellKey": read(d + "/shell_key"),
           "execKey": read(d + "/exec_key"), "execHelper": d + "/piratebrig-exec"},
          open(out, "w", encoding="ascii"))
PY
echo started
