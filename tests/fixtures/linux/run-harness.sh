#!/usr/bin/env bash
# Runs the published Linux harness from a private copy under /tmp. Used by LinuxBrokerTests through WSL.
# Nothing is installed and no network is contacted; the work directory is removed afterwards.
#
#   run-harness.sh <published-dir> checks
#   run-harness.sh <published-dir> accounts     (also needs: sudo-free root, i.e. it is started a second time as root by the test)
set -u
src="$1"; mode="$2"
work="/tmp/piratebrig-harness-$$"
bin="$work/bin/piratebrig-linux-harness"
cleanup() { rm -rf "$work"; }
trap cleanup EXIT
mkdir -p "$work" && cp -r "$src" "$work/bin" && chmod 755 "$work" "$work/bin" && chmod +x "$bin" || { echo "SETUP failed"; exit 3; }

case "$mode" in
  checks)
    "$bin" checks "$work/checks"
    ;;
  serve-and-wait)
    # Start a broker as this account, tell the caller where it is, and keep it up until the caller removes the marker.
    mkdir -p "$work/x" && chmod 755 "$work/x"
    "$bin" serve "$work/x" > "$work/serve.log" 2>&1 &
    for _ in $(seq 1 100); do grep -q READY "$work/serve.log" 2>/dev/null && break; sleep 0.1; done
    grep -q READY "$work/serve.log" || { echo "SERVE failed"; cat "$work/serve.log"; exit 4; }
    echo "BIN $bin"
    echo "SOCKETS $work/x/run"
    agent_token="$(grep '^AGENT_TOKEN ' "$work/serve.log" | cut -d' ' -f2)"
    echo "SAME $("$bin" connect "$work/x/run/agent.sock" - "$agent_token")"
    echo "UNENROLLED $("$bin" connect "$work/x/run/agent.sock" - none)"
    marker="$3"; touch "$marker"
    for _ in $(seq 1 300); do [ -e "$marker" ] || break; sleep 0.1; done
    touch "$work/x/stop"; sleep 0.5
    ;;
  clients)
    # The real adapter and gateway programs, as published for Linux, against a broker run by the harness.
    #   $3 = published adapter folder, $4 = published gateway folder
    mkdir -p "$work/x" && chmod 755 "$work/x"
    "$bin" serve "$work/x" > "$work/serve.log" 2>&1 &
    for _ in $(seq 1 100); do grep -q READY "$work/serve.log" 2>/dev/null && break; sleep 0.1; done
    grep -q READY "$work/serve.log" || { echo "SERVE failed"; cat "$work/serve.log"; exit 4; }
    token="$(grep '^TOKEN ' "$work/serve.log" | cut -d' ' -f2)"
    init='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}'
    list='{"jsonrpc":"2.0","id":2,"method":"tools/list"}'

    # stdio adapter, as an SSH forced command would start it
    cp -r "$3" "$work/mcp" && chmod +x "$work/mcp/piratebrig-mcp"
    printf '{ "socketPath": "%s" }\n' "$work/x/run/agent.sock" > "$work/mcp/adapter.json"
    # Enrolment: the agent's token sits beside the adapter, which is started with the agent's name only.
    mkdir -p "$work/mcp/agents" && printf '%s' "$token" > "$work/mcp/agents/client-http.token" && chmod 600 "$work/mcp/agents/client-http.token"
    out="$( ( printf '%s\n%s\n%s\n' "$init" '{"jsonrpc":"2.0","method":"notifications/initialized"}' "$list"; sleep 3 ) | timeout 30 "$work/mcp/piratebrig-mcp" --agent client-http 2>"$work/mcp.err" )"
    nomatch="$( ( printf '%s\n' "$init"; sleep 1 ) | timeout 10 "$work/mcp/piratebrig-mcp" --agent no-such-agent 2>&1 >/dev/null | grep -c 'no token for agent' )"
    echo "ADAPTER_NO_TOKEN $nomatch"
    echo "ADAPTER_SERVER $(printf '%s' "$out" | grep -c 'piratebrig')"
    echo "ADAPTER_TOOLS $(printf '%s' "$out" | grep -c 'inventory_list')"

    # HTTPS gateway on loopback with a throwaway certificate
    if command -v openssl >/dev/null && command -v curl >/dev/null; then
      cp -r "$4" "$work/gateway" && chmod +x "$work/gateway/piratebrig-gateway"
      openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/key.pem" -out "$work/cert.pem" -days 1 -subj /CN=localhost >/dev/null 2>&1
      port=$(( 20000 + ($$ % 20000) ))
      printf '{ "endpoint": "%s", "address": "127.0.0.1", "port": %s, "certificatePath": "%s", "certificateKeyPath": "%s" }\n' \
        "$work/x/run/piratebrig-gateway.sock" "$port" "$work/cert.pem" "$work/key.pem" > "$work/gateway/gateway.json"
      "$work/gateway/piratebrig-gateway" > "$work/gateway.log" 2>&1 &
      gateway_pid=$!
      url="https://127.0.0.1:$port/mcp"
      for _ in $(seq 1 100); do curl -sk -o /dev/null "$url" 2>/dev/null && break; sleep 0.1; done
      post() { curl -sk -X POST "$url" -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' "$@"; }
      echo "GATEWAY_PLAIN_HTTP $(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$port/mcp" -d "$init" 2>/dev/null)"
      echo "GATEWAY_NO_TOKEN $(post -o /dev/null -w '%{http_code}' -d "$init")"
      echo "GATEWAY_BAD_TOKEN $(post -o /dev/null -w '%{http_code}' -H "authorization: Bearer pbt_000000000000_$(printf 'A%.0s' $(seq 1 43))" -d "$init")"
      echo "GATEWAY_INITIALIZE $(post -o /dev/null -w '%{http_code}' -H "authorization: Bearer $token" -d "$init")"
      echo "GATEWAY_TOOLS $(post -H "authorization: Bearer $token" -d "$list" | grep -c 'inventory_list')"
      kill "$gateway_pid" 2>/dev/null
    else
      echo "GATEWAY_SKIPPED openssl or curl is not installed"
    fi
    touch "$work/x/stop"; sleep 0.5
    ;;
  *) echo "unknown mode"; exit 2 ;;
esac
