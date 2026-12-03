# Credential management

Status: proposed architecture, subject to owner review. Research date: 2026-11-25.

## Recommended default

Run the management broker as a dedicated, non-administrative Windows service identity. The local MCP stdio adapter runs as the agent's ordinary user and sends typed operation requests over an ACL-restricted named pipe. Store secret blobs encrypted with Windows DPAPI `CurrentUser` under the broker identity, in a broker-owned directory outside the repository. Keep only opaque credential references and non-secret lifecycle metadata in SQLite. Validate service-profile loading, unattended restart and recovery behavior in the foundation phase before adopting the store.

DPAPI is Windows-specific and ties protection to the selected user or machine scope. `CurrentUser` is preferable here; `LocalMachine` is not an adequate substitute for per-identity isolation. [Microsoft ProtectedData documentation](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.protecteddata)

The service account must lack interactive logon and local administrative membership, have only required filesystem/network rights, and own neither user-editable executables nor user-editable provider configuration. The agent identity must not be able to modify broker binaries, service configuration, policy, credential files or approval records. Installing and updating the broker is an administrator action outside MCP.

**Boundary limitation:** encryption at rest does not protect secrets from code running as the broker, host administrators, kernel compromise or unrestricted agent access with equivalent privileges. An SSH agent prevents routine key export but can still be abused to authenticate if the attacker can access its socket. Moving credentials to another process without changing identity and permissions is not isolation. If the agent has host administration privileges, use a separate management machine/VM and a human approval device that it cannot control.

## Options comparison

Complexity and suitability assessments below are architectural judgments. Cost is a category, not a purchase quote; consult the linked plans before selecting a paid service.

| Option | Protection and limitations | Portability / deployment | Cost / complexity | Suitability |
|---|---|---|---|---|
| Windows Credential Manager | Credentials belong to the current token's logon session; access is not isolated from other code with that identity. Network logons may have no credential set. | Windows; service logon behavior must be proven | Included; low to medium interop/profile complexity | Viable alternative for small tokens/passwords. Avoid assuming desktop vault visibility from a service account. [CredRead](https://learn.microsoft.com/en-us/windows/win32/api/wincred/nf-wincred-credreadw) |
| DPAPI | User-bound encrypted blobs; caller still sees plaintext in broker memory | Windows; profile and disaster recovery planning needed | Included; low infrastructure, medium lifecycle engineering | Recommended initial backend for controlled-size secret blobs and key material. |
| SSH agent | Signing service for SSH keys; socket access grants authentication power, not an application authorization policy | Common SSH platforms; Windows implementation details differ | Included with OpenSSH; medium unattended lifecycle | Optional SSH-only backend later. No agent forwarding by default; dedicated keys, expiry and destination restrictions where supported. [OpenSSH manual](https://man.openbsd.org/ssh-agent) |
| Bitwarden Secrets Manager | Machine accounts and project permissions; bootstrap access token still needs secure storage | Hosted or supported self-host deployment; cross-platform integration | Free plan documented for 2 users, 3 projects and 3 machine accounts; paid plans expand capabilities | Good if already used; an external availability dependency. Recheck limits and self-host entitlement. [Plans](https://bitwarden.com/help/secrets-manager-plans/) |
| Infisical | Human/machine identities and access policy; bootstrap identity must be protected | Hosted or licensed self-host deployment | Free/purchased tiers; operational effort rises with self-hosting | Useful for wider environment management; unnecessary for initial single broker. Features such as rotation/access controls vary by plan. [Identities](https://infisical.com/docs/documentation/platform/identities/overview), [pricing](https://infisical.com/pricing) |
| HashiCorp Vault | Policy-bound tokens, AppRole and advanced secret lifecycle; bootstrap, unseal/recovery and administration are additional responsibilities | Cross-platform service dependency | Self-managed infrastructure and operator time; commercial offerings/licensing require review | Adopt if already operated reliably or dynamic credentials become necessary. [AppRole](https://developer.hashicorp.com/vault/docs/auth/approle) |
| OS keyrings | Session-bound secret service rather than an application policy engine | Linux Secret Service and platform-specific stores; headless unlock differs | Usually OS included; medium platform integration | Desktop portability option; do not assume an unattended Linux service has an unlocked desktop keyring. [Secret Service specification](https://specifications.freedesktop.org/secret-service/latest/) |
| Encrypted local store with application master key | Security depends on where master key lives; colocating it with ciphertext defeats useful separation | Portable data format but requires bootstrap protection on each OS | No service fee; high risk of custom crypto and recovery errors | Do not build custom cryptography. Use an established provider and OS-backed key protection if needed. |

## Internal contracts

`ICredentialProvider` is an internal broker interface, never an MCP tool. Its conceptual operations are resolve a reference for a purpose into a short-lived disposable credential lease, inspect non-secret status, validate availability and revoke cached leases. Credential administration is a separate interface reachable only through the administrator channel. Infrastructure providers receive a purpose-scoped authentication context, not unrestricted access to all credential references.

`CredentialReference`: opaque ID, backend kind, resource bindings, protocol/purpose, version, status, created/rotated/expiry timestamps, and non-secret fingerprint where useful. A resource may bind separate read and write references. Reference selection is server-side after authorization; the model cannot choose an arbitrary secret reference, credential backend, username override or token audience.

`CredentialLease`: credential kind, bound endpoint/principal/purpose, expiry, internal authentication material and disposal semantics. No JSON serializer, debugger display, `ToString`, logging destructuring or exception path may expose its material. Prefer byte buffers where SDKs permit and clear owned buffers on disposal; managed strings and third-party SDK copies mean perfect memory erasure cannot be guaranteed. Do not persist access tokens outside the credential provider.

## Lifecycle and administrative channel

1. **Create reference:** human administrator selects registered target, protocol, purpose and minimally privileged infrastructure account; broker allocates opaque ID. Agent gets only a summary of configured capability.
2. **Enter credential:** separate administrator utility uses hidden interactive entry or a protected file picker. Never accept secrets as command-line arguments, shell environment variables, chat messages, clipboard automation or MCP parameters. Disable transcript capture for the entry flow. Send directly to broker through a distinct administrator-only authenticated pipe.
3. **Validate:** establish only the explicitly selected connection with pinned SSH key or valid TLS chain/name. Perform a harmless capability probe; return status and sanitized failure code, never headers or raw exceptions.
4. **Activate:** atomically bind the validated version to the intended resource/purpose. Keep previous version only for an explicit, short overlap interval when the upstream system supports it.
5. **Rotate:** provision replacement through the service's native administration channel, register new version, validate, switch binding atomically, close cached sessions, revoke old upstream credential, audit metadata. Avoid automatic upstream account creation in MVP.
6. **Expire/revoke:** deny new leases immediately, cancel safe queued work, close reusable sessions and revoke upstream credentials where supported. An already accepted remote action cannot always be undone; reconcile and audit its outcome.
7. **Delete:** tombstone reference for audit integrity, remove encrypted material according to retention policy; references in history must remain non-resolvable.

Administrator access must be an identity unavailable to the agent process. A CLI running as the same unrestricted agent user is not a credible human-only approval boundary. For MVP, use a separate administrator account with interactive authentication; for a stronger threat model, use a separate device and phishing-resistant authentication. Approval records must be written only through that authority. UAC or an `approved=true` field alone is not proof of human consent.

## Authentication flow

```mermaid
sequenceDiagram
    participant Agent as Agent / MCP adapter
    participant Broker as Isolated broker
    participant Policy as Policy evaluator
    participant Store as Credential provider
    participant Target as Registered infrastructure
    Agent->>Broker: Typed operation over authenticated local pipe
    Broker->>Broker: Derive caller identity; resolve registered endpoint
    Broker->>Policy: Evaluate principal, action, resource and approval
    Policy-->>Broker: Permit or deny
    alt permitted
        Broker->>Store: Resolve bound reference for approved purpose
        Store-->>Broker: Internal short-lived credential lease
        Broker->>Target: Verify host identity; authenticate; execute
        Target-->>Broker: Untrusted result
        Broker->>Broker: Project allowlisted fields; redact; bound output
        Broker-->>Agent: Sanitized structured result
    else denied
        Broker-->>Agent: Sanitized denial
    end
```

## Leakage prevention and residual risk

Prevent exposure structurally: omit Docker environment values, command arguments, authentication headers, raw configuration, private-key fields and cookies. Treat logs as sensitive; only approved log sources and bounded queries may be returned. Redact known credential values and common token formats before any output sink, including exceptions, trace attributes and audit arguments. Use output allowlists first and pattern redaction as a secondary safeguard. Suppress uncertain high-risk content rather than returning raw fallback text.

No sanitizer can prove that arbitrary compromised-server output contains no unknown, encoded or transformed secrets. Acceptance is therefore a tested containment contract, not a mathematical guarantee: known canary secrets and supported transformations never appear in tool responses, stderr, diagnostics, SQLite audit, telemetry or exports; sensitive fields are absent by schema; unsupported raw endpoints are unreachable; all relevant failure paths are tested. Document residual log-data risk to the operator.

## Backup and recovery

Back up inventory/audit separately from encrypted credential blobs. A copied DPAPI file alone is not a portable recovery mechanism. Prove restoration of service identity/profile and encrypted data on a disposable Windows system, or select deliberate re-entry/reissuance of credentials after disaster. Prefer reissuing credentials over building exportable master-key machinery for MVP. Store any separately approved recovery material offline, encrypted and inaccessible to the agent. Never include credential material in Git, ordinary inventory exports or project documentation.

## Acceptance gates

- Ordinary agent identity cannot read/decrypt the store, mutate policy/binaries or access administrator pipe.
- Broker identity can restart unattended and resolve credentials without human secrets in service arguments or environment.
- Missing profile, expired/revoked reference and unavailable external vault fail closed with sanitized errors.
- Unknown SSH host keys and invalid TLS certificates fail before credential use; rotation requires human-verified trust update.
- Read credential cannot silently fall back to write/admin credential; credential use remains bound to approved endpoint and purpose.
- Rotation invalidates sessions and old leases; recovery procedure is tested; no live infrastructure is used by automated tests.
- Human approval channel remains unavailable to agent OS authority; if this cannot be established, writes remain disabled.
