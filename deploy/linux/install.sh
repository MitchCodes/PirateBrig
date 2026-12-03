#!/usr/bin/env bash
# Installs the PirateBrig broker on a Linux server as a separated installation: the broker, the portal and the
# optional HTTPS gateway each run under their own account, and AI clients have no account that can read the
# broker's files.
#
# Review this script before running it. It must be run as root, by you, on the server. It:
#   - creates system accounts: piratebrig-broker, piratebrig-portal, piratebrig-agent, and piratebrig-gateway with --with-gateway
#   - copies the programs to /opt/piratebrig (owned by root, not writable by those accounts)
#   - writes the configuration files next to the programs
#   - installs systemd units and an sshd rule that limits piratebrig-agent to running the adapter
# It does not start anything unless you pass --start, opens no firewall port, and installs nothing on managed hosts.
#
#   sudo ./install.sh --source <published folder> --admin-user <your login> [--agent-key <public key file>]
#                     [--with-gateway --gateway-address <ip> --gateway-host <name> --cert <pem> --cert-key <pem>] [--start]
set -euo pipefail

source_dir=""; admin_user=""; agent_key=""; start="no"
with_gateway="no"; gateway_address=""; gateway_host=""; cert=""; cert_key=""; gateway_port="8443"
while [ $# -gt 0 ]; do
  case "$1" in
    --source) source_dir="$2"; shift 2 ;;
    --admin-user) admin_user="$2"; shift 2 ;;
    --agent-key) agent_key="$2"; shift 2 ;;
    --with-gateway) with_gateway="yes"; shift ;;
    --gateway-address) gateway_address="$2"; shift 2 ;;
    --gateway-host) gateway_host="$2"; shift 2 ;;
    --gateway-port) gateway_port="$2"; shift 2 ;;
    --cert) cert="$2"; shift 2 ;;
    --cert-key) cert_key="$2"; shift 2 ;;
    --start) start="yes"; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

fail() { echo "install.sh: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || fail "run this as root (sudo)"
[ -n "$source_dir" ] && [ -x "$source_dir/broker/piratebrig-broker" -o -f "$source_dir/broker/piratebrig-broker" ] || fail "--source must be the folder produced by scripts/publish.ps1 -Runtime linux-x64"
[ -n "$admin_user" ] || fail "--admin-user is required: the login that will administer the broker with piratebrig-admin"
id "$admin_user" >/dev/null 2>&1 || fail "the account '$admin_user' does not exist"
[ "$(id -u "$admin_user")" -ne 0 ] || fail "use an ordinary login as --admin-user, not root"
command -v systemctl >/dev/null || fail "systemd is required"
if [ "$with_gateway" = "yes" ]; then
  [ -n "$gateway_address" ] && [ -n "$gateway_host" ] && [ -f "$cert" ] && [ -f "$cert_key" ] || fail "--with-gateway needs --gateway-address, --gateway-host, --cert and --cert-key"
fi
[ -z "$agent_key" ] || [ -f "$agent_key" ] || fail "--agent-key file not found"

# ---- accounts. System accounts with no password and no login shell, except the agent, which logs in over SSH
#      with a key and can run only the adapter (see the sshd rule below).
make_account() { id "$1" >/dev/null 2>&1 || useradd --system --user-group --home-dir /nonexistent --no-create-home --shell "$2" "$1"; }
make_account piratebrig-broker /usr/sbin/nologin
make_account piratebrig-portal /usr/sbin/nologin
[ "$with_gateway" = "yes" ] && make_account piratebrig-gateway /usr/sbin/nologin
id piratebrig-agent >/dev/null 2>&1 || useradd --system --user-group --create-home --home-dir /var/lib/piratebrig-agent --shell /bin/sh piratebrig-agent
passwd -l piratebrig-agent >/dev/null

broker_uid="$(id -u piratebrig-broker)"; portal_uid="$(id -u piratebrig-portal)"; agent_uid="$(id -u piratebrig-agent)"; admin_uid="$(id -u "$admin_user")"
gateway_uid=""; [ "$with_gateway" = "yes" ] && gateway_uid="$(id -u piratebrig-gateway)"

# ---- programs: owned by root, readable and runnable by everyone, writable by nobody else.
install -d -o root -g root -m 0755 /opt/piratebrig
for part in broker mcp cli portal gateway; do
  [ -d "$source_dir/$part" ] || continue
  rm -rf "/opt/piratebrig/$part.new"
  cp -r "$source_dir/$part" "/opt/piratebrig/$part.new"
  chown -R root:root "/opt/piratebrig/$part.new"
  chmod -R u=rwX,go=rX "/opt/piratebrig/$part.new"
  rm -rf "/opt/piratebrig/$part"; mv "/opt/piratebrig/$part.new" "/opt/piratebrig/$part"
done
chmod 0755 /opt/piratebrig/broker/piratebrig-broker /opt/piratebrig/mcp/piratebrig-mcp /opt/piratebrig/cli/piratebrig-admin /opt/piratebrig/portal/piratebrig-portal
[ -f /opt/piratebrig/gateway/piratebrig-gateway ] && chmod 0755 /opt/piratebrig/gateway/piratebrig-gateway

# ---- state: the store and the credential key, private to the broker account and in separate folders so a copy
#      of the store does not carry the key.
install -d -o piratebrig-broker -g piratebrig-broker -m 0700 /var/lib/piratebrig /var/lib/piratebrig/data /var/lib/piratebrig/keys

# ---- configuration. No secrets in any of these files.
gateway_ids="[]"; [ -n "$gateway_uid" ] && gateway_ids="[\"uid:$gateway_uid\"]"
if [ ! -f /opt/piratebrig/broker/broker.json ]; then
cat > /opt/piratebrig/broker/broker.json <<EOF
{
  "Broker": {
    "DataDirectory": "/var/lib/piratebrig/data",
    "SocketDirectory": "/run/piratebrig",
    "KeyFile": "/var/lib/piratebrig/keys/credential.key",
    "AgentPipeName": "piratebrig-agent",
    "AdminPipeName": "piratebrig-admin",
    "GatewayPipeName": "piratebrig-gateway",
    "AgentIdentities": ["uid:$agent_uid"],
    "AdminIdentities": ["uid:$portal_uid", "uid:$admin_uid"],
    "GatewayIdentities": $gateway_ids,
    "SingleAccountMode": false,
    "EnableFixtureProvider": false
  }
}
EOF
else
  echo "keeping the existing /opt/piratebrig/broker/broker.json"
fi
chown root:piratebrig-broker /opt/piratebrig/broker/broker.json; chmod 0640 /opt/piratebrig/broker/broker.json

# Clients check that the socket they reach belongs to the broker account before sending anything.
printf '{ "socketPath": "/run/piratebrig/piratebrig-agent.sock", "expectedBrokerIdentity": "uid:%s" }\n' "$broker_uid" > /opt/piratebrig/mcp/adapter.json
printf '{ "socketPath": "/run/piratebrig/piratebrig-admin.sock", "expectedBrokerIdentity": "uid:%s" }\n' "$broker_uid" > /opt/piratebrig/cli/admin.json
printf '{ "root": "/opt/piratebrig", "mode": "server" }\n' > /opt/piratebrig/portal/portal.json
chmod 0644 /opt/piratebrig/mcp/adapter.json /opt/piratebrig/cli/admin.json /opt/piratebrig/portal/portal.json

if [ "$with_gateway" = "yes" ]; then
  install -d -o root -g piratebrig-gateway -m 0750 /etc/piratebrig-gateway
  install -o root -g piratebrig-gateway -m 0640 "$cert" /etc/piratebrig-gateway/cert.pem
  install -o root -g piratebrig-gateway -m 0640 "$cert_key" /etc/piratebrig-gateway/key.pem
cat > /opt/piratebrig/gateway/gateway.json <<EOF
{
  "endpoint": "/run/piratebrig/piratebrig-gateway.sock",
  "expectedBrokerIdentity": "uid:$broker_uid",
  "address": "$gateway_address",
  "port": $gateway_port,
  "certificatePath": "/etc/piratebrig-gateway/cert.pem",
  "certificateKeyPath": "/etc/piratebrig-gateway/key.pem",
  "allowedHosts": ["$gateway_host"]
}
EOF
  chmod 0644 /opt/piratebrig/gateway/gateway.json
fi

# ---- services
here="$(cd "$(dirname "$0")" && pwd)"
install -o root -g root -m 0644 "$here/piratebrig-broker.service" "$here/piratebrig-portal.service" /etc/systemd/system/
[ "$with_gateway" = "yes" ] && install -o root -g root -m 0644 "$here/piratebrig-gateway.service" /etc/systemd/system/
systemctl daemon-reload

# ---- the agent account: key login only, and only to run the adapter. No shell, no forwarding, no terminal.
install -d -o piratebrig-agent -g piratebrig-agent -m 0700 /var/lib/piratebrig-agent/.ssh
if [ -n "$agent_key" ]; then
  install -o piratebrig-agent -g piratebrig-agent -m 0600 "$agent_key" /var/lib/piratebrig-agent/.ssh/authorized_keys
fi
if [ -d /etc/ssh/sshd_config.d ]; then
cat > /etc/ssh/sshd_config.d/60-piratebrig-agent.conf <<'EOF'
Match User piratebrig-agent
    ForceCommand /opt/piratebrig/mcp/piratebrig-mcp --agent piratebrig-agent
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PermitTTY no
    AllowTcpForwarding no
    AllowAgentForwarding no
    AllowStreamLocalForwarding no
    X11Forwarding no
    PermitTunnel no
    PermitUserRC no
EOF
  chmod 0644 /etc/ssh/sshd_config.d/60-piratebrig-agent.conf
  if sshd -t; then echo "sshd rule written. Reload sshd to apply it: systemctl reload ssh (or sshd)"; else fail "sshd rejected its configuration; fix it before reloading sshd"; fi
else
  echo "WARNING: /etc/ssh/sshd_config.d does not exist. Add the Match block from this script to sshd_config by hand before giving piratebrig-agent a key."
fi

ldconfig -p 2>/dev/null | grep -q libicu || echo "NOTE: the portal needs the ICU library (package libicu on most distributions)."

if [ "$start" = "yes" ]; then
  systemctl enable --now piratebrig-broker piratebrig-portal
  [ "$with_gateway" = "yes" ] && systemctl enable --now piratebrig-gateway
fi

cat <<EOF

Installed. Next steps, all yours:
  1. Start the services, if you did not pass --start:   systemctl enable --now piratebrig-broker piratebrig-portal
  2. Set the administrator password as $admin_user:      /opt/piratebrig/cli/piratebrig-admin password init
  3. Open the portal from your PC:                       ssh -L 5174:127.0.0.1:5174 $admin_user@<this-server>   then http://127.0.0.1:5174/
  4. In the portal (AI clients) enroll an agent named piratebrig-agent. It shows a token once; save it for the SSH account:
         install -d -o root -g piratebrig-agent -m 0750 /opt/piratebrig/mcp/agents
         install -o root -g piratebrig-agent -m 0640 /dev/stdin /opt/piratebrig/mcp/agents/piratebrig-agent.token   (paste the token, end with Ctrl-D)
     Then give that agent permissions on a connection. The SSH account is uid:$agent_uid on this server.
  5. On your PC, register the AI client:                 claude mcp add piratebrig -- ssh piratebrig-agent@<this-server>
EOF
