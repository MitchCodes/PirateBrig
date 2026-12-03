# Deployment and administration

All configurations are proposed. This phase has not installed services, registered MCP servers or opened ports.

## Options

| Option | Isolation and exposure | Client/network fit | Effort, maintenance, availability | Decision |
|---|---|---|---|---|
| Local Windows interactive process | Same-user secrets vulnerable to agent shell; loopback is not identity | Local MCP possible; LAN accessible while awake | Low setup, poor separation and session lifetime | Fixture development only |
| Windows service plus stdio adapter | Separate nonadmin service identity, pipe ACL, no network listener | Local Codex-host route; desktop build verified in phase 0 | Moderate installer/ACL/profile work; unavailable while PC sleeps | Recommended initial production shape |
| All-in-one MCP subprocess | Simple deployment but shares client identity and lifecycle | Direct stdio fit | Low effort; loses isolation and durable job lifetime | Reject for real credentialed writes; synthetic tests only |
| Docker (one container: broker, portal, gateway) | Five accounts with fixed uids inside one container, separated by user ids and file permissions, not by container boundaries; anyone with Docker daemon access or the volumes can read the key and store. Portal is plain HTTP, published on the host's loopback only | `docker exec -i -u 10004 ... piratebrig-mcp` for a local client, or the HTTPS gateway for remote ones | Low to moderate; named volumes, a backup of the data and key volumes together | Built and run on synthetic data (ADR 038, DOCKER.md); not a replacement for a separated server install where a stronger boundary matters. Never mount the host Docker socket |
| Dedicated Linux management host | Separate machine/account, narrow egress, systemd hardening and private credentials | Local adapter reaches private authenticated service over LAN/VPN | Moderate setup, better always-on availability/portability | Preferred long-term if desktop sleeps or stronger isolation desired |
| Privately hosted remote broker | Network/credential boundary depends on host and private routing | Remote client needs authenticated reachable MCP endpoint | Highest operational burden; cloud host has no inherent LAN access | Only for a demonstrated need |
| Outbound Secure MCP Tunnel to private service | No inbound public listener; adds relay and identity boundary | Documented option for supported OpenAI products; account-specific gates | Extra runtime credential, permissions, availability dependency | Optional, not MVP requirement; see RESEARCH |

The local adapter remains useful when the broker moves to Linux: replace authenticated IPC with a private TLS service using per-client credentials; do not expose the admin API on the same agent route. Use a supported OAuth identity provider for remote MCP rather than writing an authorization server from scratch. A VPN restricts network reachability but does not replace application authorization. A remote MCP plugin does not automatically provide private LAN routing.

## Proposed Windows installation

1. Human installs a signed/versioned release into an administrator-owned directory. Do not run installed broker code from this agent-writable repository.
2. Create a dedicated nonadmin service identity with service logon rights, no interactive logon, and access only to its data/credential directories and required network destinations. Resolve service-profile/DPAPI lifecycle in the initial spike.
3. Create distinct local agent/admin pipe endpoints with explicit ACLs. Map the normal desktop account to an observer principal. Map a separate human administrator identity to the admin endpoint. Neither may edit service binaries except through the human-controlled installer path.
4. Provision credential/trust material interactively outside agent chat and traces. Register targets disabled, validate endpoint identity, assign observer permissions, then enable explicitly.
5. Register only the thin adapter in the chosen local MCP client; verify that it receives no infrastructure secrets in command line, environment or config. Native Windows versus WSL is a real boundary: named pipes are not assumed to work directly from WSL; use native adapter/client hosting or design and test a separate authenticated bridge.
6. Run fixture acceptance and a separately authorized read-only pilot. Review returned data before enabling sensitive log queries. Real pilot authorization is separate from architecture approval.
7. Configure state/credential recovery, minimal health checks and log retention. Test reboot recovery and revocation.

Proposed host configuration contains only local state paths, concurrency/timeout caps, enabled provider list and credential-backend type. Secrets, target endpoints and policy authority are broker-owned. Strongly typed options validate on startup; invalid security config prevents readiness. Safe nonsecurity settings may reload; policy/trust/credential changes increment generations and invalidate affected plans. No arbitrary plugin-directory configuration.

## Administrative surface

CLI first, no dashboard or desktop GUI in MVP. Commands are conceptual requirements, not implemented commands:

| Command family | Behavior / authority |
|---|---|
| inventory add/edit/import/export | Validate, show diff, revision-check and audit; admin identity |
| credential register/rotate/revoke/validate | Secure interactive secret input; only opaque references/status returned |
| trust register/rotate | Human-verified host key or private CA/name policy |
| principal/policy assign/revoke | Explicit action/target scopes, default deny; no MCP equivalent |
| plan list/show/approve/reject | Display canonical diff, risk, affected services and rollback; independent human authority |
| operation inspect/reconcile | Show journal and uncertain effects; recovery choices audited |
| audit export | Sanitized filtered export with provenance |
| diagnostics | Non-secret status and configuration errors; no raw credential/HTTP dumps |

Use hidden interactive input or an OS-protected entry mechanism, never CLI secret arguments, shell history or agent-provided text. A later local web dashboard must have authenticated sessions, CSRF/origin protection, no permissive CORS and an approval identity beyond the agent's control. Loopback binding alone is insufficient; computer-use under the same desktop identity could operate the approval UI. Remote independent approval is safer if unrestricted local agent access is retained.

## Upgrade, rollback and recovery

Drain worker, refuse new writes, back up consistent state, verify release signature/checksum and migration compatibility, install into a new version directory, restart and run readiness checks. Keep previous binary and pre-migration backup until validation. Do not downgrade binary against an incompatible schema. Failed upgrade leaves service nonready and writes disabled rather than silently using old secrets/policies.

Recovery order: restore protected host identity/key material, restore broker state, verify ACLs/trust, invalidate approvals, rotate potentially exposed credentials, reconcile operations, validate read-only behavior, then explicitly re-enable agent permissions. Disaster recovery secrets must not be stored only in the system they unlock. Document out-of-band infrastructure access before any network/reboot operations.

Optional packaging and transport evidence: [OpenAI MCP](https://learn.chatgpt.com/docs/extend/mcp), [plugin packaging](https://developers.openai.com/plugins/build/plugins), [Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels). These support possible connection paths; the installation/security choices here are recommendations.

## Server installation (ADR 027, 028)

Implemented in code and tested on this PC and in a local WSL instance. **The install scripts have not been run on a real server.** Read them before you run them; they are short.

What you get: the broker, the portal and (optionally) the HTTPS gateway each run under their own account. The AI agents stay on your PC and have no account on the server that can open the broker's store or its credential key.

### 1. Publish for the server

On the development PC, to a folder outside the repository:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/publish.ps1 -Root C:\out\linux -Runtime linux-x64
```

Use `-Runtime win-x64` for a Windows server. The result is self-contained (no .NET needed on the server) and includes the `deploy` folder. Copy the whole folder to the server.

### 2. Install

Linux, as root:

```
sudo ./deploy/linux/install.sh --source . --admin-user <your login> --agent-key <your AI client's public key file>
```

Windows, in an elevated PowerShell:

```powershell
.\deploy\windows\Install-PirateBrigServer.ps1 -Source . -AdminUser SERVER\you
```

| | Linux | Windows |
|---|---|---|
| Accounts | System accounts `piratebrig-broker`, `piratebrig-portal`, `piratebrig-gateway`, and `piratebrig-agent` for SSH | Per-service virtual accounts; optional local user `piratebrig-agent` |
| Programs | `/opt/piratebrig`, owned by root | `Program Files\PirateBrig`, writable by administrators |
| Store and key | `/var/lib/piratebrig/data` and `/var/lib/piratebrig/keys`, mode 0700, broker only | `ProgramData\PirateBrig`, broker service account only; credentials under DPAPI for that account |
| Local channels | Unix sockets in `/run/piratebrig`; caller identified by user id | Named pipes; caller identified by SID |
| Services | systemd units with `NoNewPrivileges`, `ProtectSystem=strict`, no capabilities | Windows services |

Neither script starts anything unless asked (`--start`, `-Start`), opens a firewall port, or touches a managed host.

### 3. First login

Set the administrator password on the server as your admin login (`piratebrig-admin password init`), then open the portal from your PC through SSH, because the portal answers on the server's loopback address only:

```
ssh -L 5174:127.0.0.1:5174 <your login>@<server>
```

and browse to `http://127.0.0.1:5174/`. While that tunnel is open, a program on your PC can reach the portal's login page, which is one more reason the password matters.

### 4. Connect an AI client

**SSH (preferred).** In the portal, add an AI identity for the server's `piratebrig-agent` account and give it access. On your PC:

```
claude mcp add piratebrig -- ssh piratebrig-agent@<server>
```

The server lets that account run the adapter and nothing else: no shell, no forwarding, no terminal. Keep the key in an SSH agent so no secret sits in the client's configuration.

**HTTPS with a token.** Install with `--with-gateway` (Linux) or `-WithGateway` (Windows), giving the address to listen on, the host name clients use, and a TLS certificate and key. Create a token on the portal's AI clients page; it is shown once. The gateway refuses plain HTTP and requests for any other host name.

### Not verified

- The install scripts on any real server, and the systemd hardening against the .NET runtime on a real distribution. `systemd-analyze verify` accepts the unit files; that checks syntax, not behaviour.
- A second real account on Windows. The Windows separation rests on the pipe ACL and SID checks, which are tested for one identity and a restricted token only.
- **SSH on a Windows server.** The agent pipe refuses network logons, and a Windows OpenSSH key login may count as one. The installer sets `AgentPipeAllowsNetworkLogon` when you ask for the SSH agent account; whether that is needed, and sufficient, is untested. On Windows, prefer the gateway until this is checked.
- Claude Code and Codex with a certificate from a private authority.
- Serving the portal directly on the network is not implemented. Use the SSH port-forward.
