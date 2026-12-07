# Security design

Status: proposed controls. The broker, installed binaries, policies, protected storage and human approval authority form the trusted computing base. Agent requests, infrastructure output and plugin instructions are untrusted.

## Policy model

Authenticate first, authorize second, resolve credentials last. Policy is an allowlist over `(principal, action, resource, child resource, constraints)` with explicit deny precedence. No matched allow means deny. Resource selectors use stable IDs or administrator-controlled tags, never mutable agent-supplied labels. Effective grant is the intersection of principal rights, target rights, provider support and operation constraints.

Roles are convenience bundles: observer, operator and administrator. Administrative privilege is not available on the MCP channel. Scope observations too: a host grant does not inherently permit every process command line, container environment variable or log. Child resource membership is verified server-side. Hidden inventory entries cannot be enumerated through different error messages. Rate-limit repeated denials.

| Risk | Default behavior | Examples / caveats |
|---|---|---|
| L1 observation | Automatic only with explicit read permission | Health/list/status; log access requires a separate sensitive-read grant |
| L2 controlled modification | Persisted plan and independent human approval by default | Selected restarts, backup creation, DHCP reservation changes; policy can later allow tightly bounded preauthorized actions |
| L3 dangerous | Absent/disabled; no generic escape hatch | Delete volumes/backups/VMs, disable firewall, expose ports, change authentication or unrestricted privileged commands |

Credential retrieval is not an L3 tool awaiting a future enable flag: it is prohibited on the AI interface. Risk can escalate by target/dependencies; a router reboot is not a routine L2 merely because a generic server reboot would be. Stopping the only DNS/management service requires higher scrutiny and is outside initial writes.

## Approval integrity

The broker generates the canonical plan, computes its digest and stores the approval. The human authenticates on a separate admin-only channel under an identity unavailable to the agent. A local CLI under the same unrestricted account is not sufficient. No `approved=true`, chat confirmation text, model decision, prompt, client annotation or knowledge of a plan ID grants authority.

**Approving from chat (ADR 031, 049).** Chat is an approval channel only for people on a channel's approver list, from its configured channel, with a single-use button bound to the stored request. The default cap is reads and writes. The owner may raise it per channel to destructive or unbounded requests; the button then appears only when the message shows the stored arguments in full, escaped so that what is read is what runs, with nothing the redactor knows in it. A Discord channel may also offer "always allow exactly this" and "allow anything on this connection for 1, 4 or 24 hours" (never for a connection set to Review, never a pattern rule). The exact request is sent to the chat service, and a compromised approver account can approve whatever the cap covers.

Approval binds the exact plan revision/digest, requester, targets, allowed steps and compensation, policy/inventory versions, approval identity, nonce, issue/expiry times and maintenance window. Default proposed validity: 10 minutes and one execution. Operator can reject/revoke before consumption. Consuming approval is atomic with operation acceptance. Reuse returns the existing operation only for the same authorized principal and idempotency request; otherwise replay fails. An edited plan needs a new approval.

Approval must be valid at admission and first dispatch. The accepted operation persists a startBy bounded by approval/plan expiry, latest safe window start and a 60-second maximum queue delay; missed start cancels it without restoring approval. Each subsequent step still checks policy, revocation and maintenance-window rules. Long operations declare maximum duration and whether safe completion can cross the window. Default: do not begin a step likely to overrun; a safe in-progress step is not killed blindly. Clock rollback or uncertain time prevents new approvals/writes until corrected. DATA_MODELS specifies the durable deadline fields and restart rules.

For later preauthorization, use narrow server-side policies with target/action/count/time limits and explicit user acceptance. Never treat broad "maintenance authorized" text as standing permission. Native client approval prompts are useful additional UX, not the security mechanism.

## Input, network and execution controls

- Strict DTO/JSON schemas: reject unknown fields, bound length/depth/count, enum-check actions, canonicalize IDs, validate ranges, and reject control characters. Idempotency keys have a bounded syntax and are scoped to principal+tool.
- Resolve endpoints from inventory; no agent-supplied URLs, ports, CIDRs, credentials or shell commands. Discovery is an admin-created bounded target set, rate and time window, not a scanner tool.
- Restrict HTTP methods and routes per provider; disable redirects by default. If required, revalidate every redirect destination and never forward auth across origins.
- Validate DNS resolution against registered addresses/subnets; check all IPv4/IPv6 results and the actual connection destination. Reject link-local/cloud metadata/loopback unless an explicitly registered local endpoint needs it. Prevent DNS rebind and proxy/environment bypasses. Pin identity using TLS/SSH, not IP alone.
- Validate TLS chains and names, with explicit private CA provisioning where needed. SSH host pins are entered/verified out of band; unknown/mismatched keys fail closed. Rotation requires admin change and audit.
- Paths are admin-registered canonical roots/IDs; enforce filesystem containment after normalization and reject symlink/reparse escapes. Do not return raw configuration or `.env` files.
- Structured APIs first. When a fixed helper is necessary, validate arguments and use argument arrays or a well-defined data channel. Never build shell strings from untrusted text; Windows PowerShell uses fixed scripts and constrained endpoints.

## Output and credential containment

Use allowlisted output DTOs, not serialized SDK/HTTP response objects. Docker inspect projects approved fields only; omit environment, labels unless allowlisted, registry auth, mounts with sensitive paths and raw command arguments. Process listings omit command lines by default. Logs are disabled until source-specific filtering and a sensitive-read grant are configured.

Pipeline: bound acquisition -> parse expected schema -> allowlist fields -> remove known sensitive fields -> redact known managed secret variants and common token/private-key/header patterns -> enforce output byte limits -> serialize. Include structured truncation/redaction indicators without revealing matched values. Sanitize exception text, stderr, HTTP tracing, database parameters and SDK diagnostics through the same containment policy. Never retain raw responses for debugging. Suppress/disable body/header logging and crash dumps with secrets by default.

Known-secret redaction cannot detect every secret or adversarial encoding in untrusted output. Minimize collection; treat free-form log export as residual risk. Exact canary tests define a release gate, not a proof against all unknown values. Logs, inventory and topology may still be personal/sensitive data sent to a hosted model. Add per-field/source release policy and strict no-free-text mode.

## Administrative password (ADR 025)

Implemented. Every administrative method needs a session obtained with the administrator password. The broker checks this in one place before dispatching, so the portal, `piratebrig-admin` and a raw client on the admin pipe are held to the same rule. Without a session only `admin.auth.state`, `admin.auth.initialize` (while no password exists) and `admin.auth.login` answer. The agent channel has none of these methods and rejects a request that carries a session.

- Storage: PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte random salt, constant-time comparison. Only the salt and the hash are stored. The password and session tokens are never written to the audit log, the diagnostic log, an export or the database.
- Sessions: 32 random bytes, in broker memory only. 15 minutes idle, 8 hours absolute, at most 8. A password change or a broker restart ends all of them.
- Guessing: after 5 consecutive failures a delay starts at 1 second and doubles to at most 5 minutes. During the delay nothing is checked, so a correct guess is not confirmed early. Every attempt is audited. There is no permanent lockout.
- Entry: the CLI reads the password from a hidden console prompt once per command and refuses piped or redirected input. The portal sends it over loopback and keeps the broker's token server-side; the browser holds an `HttpOnly`, `SameSite=Strict` cookie. State-changing requests also need the `X-PirateBrig-Request` header.

**Limits.** While the broker, the agent and the administrator share one Windows account, the password protects the administrative interfaces and nothing else. A program running as that account can read the database and the startup file, decrypt stored credentials, replace program files and read the broker's memory. The store is not encrypted with the password, by the owner's decision, so that the broker starts unattended.

**Tamper seal.** Because prevention is not possible in that arrangement, direct edits are made visible. At login the broker derives a second key from the password, never stored, and keeps an HMAC over six groups: identities, access rules, host key pins, hosts with addresses and credential bindings, settings (log policy, maintenance windows, broker settings) and the SHA-256 of the startup file. The seal is compared before every administrative call and rewritten after it. A difference means something changed outside the administrative channel; it is reported on login, in `status` and in the portal, and stays reported until the administrator explicitly accepts the current state. This is evidence, not prevention: it does not say what the old value was, and it does not cover program files, the audit table or credential blobs. Someone who replaces the password hash cannot forge the seal, and the real password stops working, which is the signal. Recovery is to stop the broker and restore the data folder from a backup.

## Two ways to run it (ADR 026, 027)

**Local, single-account.** Broker, portal, administrator and AI agents share one account on one PC. The password protects the three administrative interfaces. The owner may approve plans for real hosts. Nothing here keeps a program running as that account from reading the store, decrypting credentials, editing files or driving a logged-in browser; the tamper seal reports direct edits afterwards. Treat this as convenience with a lock on the front door, not as isolation.

**Separated, on a server.** The broker, the portal and the gateway each run under their own account. AI clients have no account that can open the store or the key. An identity that is also an agent identity can never approve a plan. This is the arrangement the rest of this document assumes when it says "isolated".

| | Local | Separated |
|---|---|---|
| Agent can read the store and credentials | Yes, as the same account | No |
| Agent can edit the store directly | Yes; detected by the seal | No |
| What stops an agent approving its own plan | The password | The password, and the broker refuses agent identities |
| Channel identity | One account for everything | Pipe ACL and SID on Windows; kernel-reported user id on Linux |

## Linux (ADR 027)

Implemented, and tested with the real code in a local WSL instance. Local channels are Unix domain sockets. The caller is the user id the kernel recorded for the connection; a connection from an unlisted user is closed before anything is read from it. The broker refuses to start if its socket directory is writable by group or others, if its data directory is open to group or others, or if its credential key file is readable by anyone else. A second broker cannot take over sockets that still answer. Clients check the user id of the process they reached before sending anything.

Credentials are sealed with AES-256-GCM under a 32-byte key in a file only the broker account can read, outside the data directory. A changed blob, or a blob sealed under another key, fails to open. This does not protect against root, against code running as the broker, or against a backup that holds both the key and the store.

## Remote AI clients (ADR 027, 028)

Over SSH, the client logs in as an account the server confines to the adapter. Identity is that account's user id, as for a local client. Over HTTPS, the client presents a bearer token to the gateway. Tokens are 256-bit random values, stored as SHA-256 digests, verified by the broker on every call, optionally expiring, and revocable with immediate effect; unknown, wrong, expired and revoked tokens are indistinguishable to the caller, and guessing is slowed per token. The gateway holds no credentials and makes no authorization decision. Tokens are part of the tamper seal.

A token is a secret a client stores. Anyone who copies it is that client until it is revoked, and it sits in the AI client's configuration where the agent can read it. Prefer SSH with a key held in an agent.

## Typed host operations over SSH (ADR 043 to 047)

- **No command strings.** For the typed classes the broker builds the argv from validated fields; an agent never supplies a shell string. Containers, namespaces, unit names and paths use closed character sets.
- **Review is stronger than allow-all.** A class set to Review always waits for a person, once only; no grant, remembered rule, pattern or time window overrides it. Typed operations are never remembered.
- **Allow everything** removes the class settings and the lists, and nothing else: the blocked-command patterns, the never-touch paths, the read and write floors and the helper's limits stay, and raw shell still needs its grant flag. It is the most dangerous switch on an SSH connection and the portal says so.
- **The helper decides on the host.** The broker's path check is lexical; the helper opens each component without following links and acts on the held descriptor. A bind mount inside an allowed folder is not detected.
- **Host confinement is the host's job.** The generated instructions make a dedicated account whose key is `restrict`ed in a root-owned file and forced to the helper by an sshd `Match User` block, with only the sudoers lines the enabled classes need. The sudoers lines use `*` for the one name, so the host side is wider than the broker's rules.
- **The generated key** is made in the broker (ECDSA P-256) and goes only into the sealed secret; it is never returned, logged or audited. The agent-assisted setup text is for the owner's own agent, tells it never to ask for or enter the PirateBrig password and never to approve anything, and is a plan the owner reads first. An agent working on this repository still never installs a helper or runs `deploy/`.
- **Unknown outcomes.** A typed change whose result is not known returns `outcome_unknown` and is never retried.
- **Without the helper (ADR 048).** A section allowed through the login shell is weaker than the helper path, by design and by the owner's choice: the account is not confined (anyone with the sign-in can run anything it can), start-up files run first, and a file action is check-then-act (no descriptor held open), so a local user who can swap a folder between the check and the action can redirect one action. What stays: agents send no shell text (constant frame and per-verb scripts, agent values only as positional parameters, exact quoting), a clean `env -i` environment and a timeout, the frame nonce and markers (noise before the answer is dropped; a missing or forged frame is a rejected response, or `outcome_unknown` for a change, never retried), links refused by comparing the real path, the same floors, entries and never-touch list (checked on the spelled and the real path), hard-link refusal in entry mode, no recursive delete, the 6 KiB content limit, and `sudo -n` only for the sudoers lines the owner installs. The password is never given to `sudo` and the generated setup text never asks for or types it. Allow everything does not reach a section that was not allowed through the shell.
- **Not verified:** a real Linux host, real Docker behind sudo, a real cluster and RBAC, a real AI agent following the text, a real host's shell start-up files, non-POSIX login shells, non-GNU tools, real password authentication.

## Docker (ADR 038)

One container runs the broker, the portal and the gateway under five fixed uids (broker 10001, portal 10002, gateway 10003, agent 10004, admin 10005), with `SingleAccountMode` off, so the broker's identity rules hold inside it: root and the broker's own uid are refused as agents, and an agent uid is refused on the admin socket. The separation rests on user ids and file permissions, not on separate containers. A kernel flaw, a root process in the container, Docker daemon access or read access to the volumes crosses it, and a copy of the data volume together with the key volume holds every stored credential.

**Portal container mode** is the one place the portal's guards were relaxed. It listens on a non-loopback address inside the container and accepts private or link-local peers, because Docker's bridge and Docker Desktop's proxy present as such. The boundary is therefore the host-side publish: compose binds the port to the host's `127.0.0.1` only. The portal is plain HTTP, so publishing it on another address would send the password and session cookie unencrypted; there is no TLS mode, and the setting that relaxes the check is refused in any other mode. Host, Origin, JSON-only, the request header, the password session and the list of unauthenticated routes are unchanged.

The image holds no password, token, certificate or connection. The start script runs as root only to prepare volumes and start each program with no new privileges and an empty capability set; it never sets or sees the administrator password. A self-signed gateway certificate is made for trying things out and is replaced only if the script made it. See DOCKER.md for what was run and what was not.

## Connections in the portal

Fetching a host key (`admin.connection.probe_host_key`) connects to one address literal the administrator typed, reads the presented key and disconnects before any login. It pins nothing. The portal will not continue until the administrator states they compared it with the fingerprint shown on the host itself, and the pin records whether it was typed or fetched and confirmed. This is not trust-on-first-use: nothing is accepted without a person's explicit comparison. Testing a connection uses the pinned key and the bound credential only. Removing a connection needs it switched off with no plan or operation open, and takes its access rules and pin with it.

## Audit and observability

Audit every authorized/denied tool request and each management step. Fields: event sequence, UTC timestamp, operation/correlation IDs, authenticated principal, tool/action, authorized target IDs, sanitized arguments or argument digest, policy version/decision, approval reference, step attempt, duration, outcome, stable error code, verification and rollback result. Do not include credential material or raw infrastructure bodies. Avoid existence leaks in user-visible denial records.

Store append-only logical audit records in broker-owned SQLite and emit bounded structured operational JSON logs through Microsoft.Extensions.Logging. Separate diagnostic verbosity from audit retention. Proposed defaults: 90 days searchable audit, 30 days diagnostic logs, daily file rotation and 100 MiB per-file cap; make retention configurable to available storage. Audit exports are permission-filtered, sanitized and atomic. Retention purges use a privileged scheduled policy, not an AI deletion tool.

SQLite/ACLs are not tamper-proof against the broker or host admin. Optional hash chaining detects some edits only if periodic signed/checksummed anchors are stored independently. Later off-host append-only archival improves evidence; do not describe a local hash chain alone as tamper resistance against full compromise.

Require a durable intent/audit record before writes; DB/disk/audit failures refuse new writes. If failure occurs after a remote side effect, mark reconciliation required using the last durable intent and alert the human; never report success without verification. Reads may fail closed when mandated audit cannot be recorded; default to refusal for consistency. Monitor free space and warn before capacity loss.

Expose minimal local liveness (process running) and authenticated readiness (database/store/provider configuration usable). Metrics: request/denial counts, latency, queue depth, lock waits, stale health, provider failures, operation/rollback outcomes and redaction counts. Use low-cardinality labels, no secrets or user payloads. OpenTelemetry is optional local export; no default cloud telemetry destination.

## Build and operational hardening

Pin package versions, restore from approved feeds, review licenses, generate SBOM/dependency scan in CI, and review changes to auth/serialization/network code. Protect installed executables and service configuration from agent writes; running a service directly from the agent-writable source tree defeats isolation. Service identity is non-admin and has only required outbound reachability and data directory rights. Restrict backup access; encryption at rest does not replace ACLs.

Emergency procedure: human disables agent principal and pending approvals, prevents new worker steps, revokes downstream credentials if compromised, preserves audit, rotates trust material and reconciles running operations. No kill switch promises to undo already dispatched infrastructure actions.

Protocol-specific background: [MCP security guidance](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices) and [authorization profile](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization). Controls above are application design recommendations, not automatic SDK guarantees.
