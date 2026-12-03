# Infrastructure providers

Status: proposed architecture; research checked 2026-11-25. No infrastructure was contacted. All products below are candidates, not an assertion of ownership. **Verified** identifies documentation findings; **recommended** identifies design choices. Installed versions, editions, licenses and effective permissions remain unknown.

## Provider contract and compatibility policy

**Recommended:** providers translate typed domain operations into management protocols. They never authorize requests themselves in place of the central policy engine, accept arbitrary URLs from agents, or return raw upstream objects. Each provider declares its identifier, supported product/API ranges, capability names, required credential types, privilege requirements, operation risk floor, timeout profile, output projection and reconciliation strategy. Capability discovery probes only a registered endpoint and combines advertised support with tested version support and effective permissions. An advertised feature is not permission to use it.

Maintain a compatibility manifest per release: product, edition, firmware/version range, protocol/API version, tested fixture version, credential type, granted roles, supported operations and known exclusions. Unknown versions default to unsupported writes; safe reads can be explicitly enabled after contract testing. Distinguish `unsupported`, `permission_denied`, `unreachable`, `authentication_failed`, `trust_failure`, `rate_limited`, `partial`, and `outcome_unknown`.

Provider registration is compiled into the application initially. A module is an internal software boundary, not permission to dynamically load arbitrary assemblies. Shared HTTP plumbing provides timeouts, TLS validation, credential injection, response limits and redaction, but endpoint contracts remain product-specific.

## Linux and SSH

**Verified:** OpenSSH supports forced commands and key restrictions, including disabling PTY and forwarding. A forced command alone does not prohibit forwarding. SSH.NET is a maintained-source .NET SSH client candidate; compatibility with the selected runtime and algorithms needs a pinned-version test. [OpenSSH authorized keys](https://man.openbsd.org/sshd), [sshd configuration](https://man.openbsd.org/sshd_config.5), [SSH.NET](https://github.com/sshnet/SSH.NET).

| Concern | Proposed integration |
|---|---|
| Interface and SDK | SSH.NET for authenticated SSH channels; small, installed, administrator-owned command wrapper for structured metrics/service operations. Avoid terminal sessions. |
| Authentication | Dedicated key per trust scope, private key resolved inside broker; optional certificates later. Pin host keys through an out-of-band enrollment ceremony. No agent forwarding. |
| Permission granularity | Unprivileged OS identity for metrics; fixed sudo rules or forced-command helper for named service actions. No unrestricted sudo, shell, writable wrapper or writable command search path. |
| Reads | CPU/memory/disk/network/uptime, selected systemd service state, bounded journal entries and approved process summaries. Omit process command lines by default because they may contain secrets. |
| Writes | Start/stop/restart allowlisted services; approved reboot only after dependency and recovery checks. Package upgrades deferred to product-specific workflows. |
| Compatibility | Begin with one declared Linux family and systemd version range. BusyBox, BSD and non-systemd platforms require separate probes/parsers; do not infer capabilities from an OS label. |
| Risks/limitations | Shell interpretation, locale-dependent output, privileged logs and unavailable helpers. SSH exec is still a command string: use fixed command names with bounded validated arguments or structured stdin to an immutable wrapper. No interpolation of user-supplied shell fragments. |

The wrapper is a future implementation task and must receive the same security review as the server. Keep numeric units explicit, set locale deliberately and parse bounded machine-readable output. A missing command produces unsupported capability, not an automatic package install. An SSH timeout after a service action requires state reconciliation, not a blind retry.

## Windows, PowerShell and WinRM

**Verified:** WinRM carries PowerShell remoting; JEA constrains commands and can execute privileged actions through delegated identities. PowerShell remoting over SSH is cross-platform but currently does not support JEA or remote endpoint configuration. [WinRM security](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security?view=powershell-7.6), [JEA overview](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/overview?view=powershell-7.6), [SSH remoting](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/ssh-remoting-in-powershell?view=powershell-7.6).

**Recommended:** use a Windows-hosted worker with PowerShell SDK or a fixed PowerShell adapter connecting to a named JEA endpoint. Prefer Kerberos in a domain; otherwise design verified HTTPS WinRM authentication for the actual workgroup setup. Never disable certificate validation, use wildcard TrustedHosts as a shortcut, or forward reusable credentials through CredSSP by default. Validate PowerShell SDK hosting and WSMan behavior on the selected worker OS before committing to cross-platform support.

Reads cover approved CIM health metrics, service state, bounded Event Log projections and update availability. Writes initially cover named service restarts; reboot/update workflows come later. JEA role capabilities restrict cmdlets, parameters and permitted values, backed by target ACLs. Do not expose `Invoke-Expression`, arbitrary script blocks, arbitrary paths or unrestricted external executables. Transcript storage also needs sanitization and access control. Windows Server and PowerShell versions must be recorded; a generic SSH login is not a substitute for JEA isolation. No independent maintained .NET WinRM package is selected at planning time; the Microsoft PowerShell hosting route gets a compatibility spike first.

## Docker Engine

**Verified:** Docker supports protecting remote access with SSH or mutual TLS. Engine APIs are versioned; API compatibility negotiation is best effort. Access to a conventional rootful daemon is a highly privileged boundary. Docker.DotNet is a .NET API client candidate, not a guarantee of support for the newest Engine API. [Daemon protection](https://docs.docker.com/engine/security/protect-access/), [Engine security](https://docs.docker.com/engine/security/), [API version matrix](https://docs.docker.com/reference/api/engine/), [Docker.DotNet](https://github.com/dotnet/Docker.DotNet).

**Recommended:** for initial remote Linux monitoring, use narrowly implemented Docker operations through the restricted SSH wrapper. A thin Engine API client or Docker.DotNet may replace this after transport/version validation. Do not grant the agent access to a Docker socket. Do not expose unauthenticated TCP port 2375. If mutual TLS is used, its private key stays in the broker; TLS authentication alone does not make the credential read-only. Rootless Docker is a useful deployment option where compatible, not a universal requirement.

Read projections: immutable container ID, selected name/state/health fields, image digest, bounded logs and sampled stats. Exclude environment variables, labels unless allowlisted, bind paths where sensitive, complete inspect output, Docker credentials and configuration blobs. Controlled writes: start/stop/restart explicitly registered containers; use immutable IDs and verify labels/ownership again before execution. Container recreation/image updates are deployment plans, not an arbitrary `containers/create` passthrough. Never implement generic container exec, privileged container creation, host filesystem mounts or volume deletion in the MVP.

The broker remains powerful if its underlying Docker identity can administer the whole host. For stronger target-side restriction, the installed wrapper must own the socket access and only expose reviewed operations. Confirm a client/server API overlap and test log multiplexing, stream limits, cancellation and inspect schema projection. Image tag movement is not proof that an image is safe or compatible; report digest changes separately from security update recommendations.

## Docker Compose

**Verified:** Compose is exposed through the Docker CLI, supports a dry-run option and renders resolved configuration through `compose config`. These features are not a transactional rollback system. [Compose CLI](https://docs.docker.com/reference/cli/docker/compose/).

**Recommended:** manage only administrator-registered projects, canonical root directories and reviewed Compose files. Invoke a pinned Compose v2 CLI through a fixed wrapper with explicit argv, working directory, environment and project identity. No arbitrary file upload, path, CLI flag or compose text accepted from MCP. Docker.DotNet does not replace Compose orchestration.

Reads: list registered projects, service status, bounded logs, sanitized validation diagnostics and digest-based update candidates. Writes: restart a registered service, apply an approved deployment plan and execute a separately validated rollback plan. Plan captures file revision/hash, normalized non-secret deployment model hash, exact image digests, volumes, dependencies, expected downtime, backup evidence and verification conditions. Hash the full protected source internally without publishing secrets; never return expanded `compose config` because interpolation can reveal credentials.

A dry run supplements validation; it does not prove successful deployment. Immutable old image digests and protected old configuration are needed for application rollback. Database/schema changes may prevent rollback; backup restore is a separate risky workflow requiring approval. Forbid `down --volumes`, unreviewed builds, arbitrary bind mounts and orphan removal by default. Acquire locks over the deployment and affected resources, then revalidate file and runtime drift. Select one ownership path per stack: direct Compose or Portainer, not both concurrently.

## Portainer

**Verified:** Portainer exposes its own REST API and can proxy the underlying Docker/Kubernetes API. Access tokens carry their user's permissions; access is restricted by that user's available environments. API documentation is edition/version specific. [API access](https://docs.portainer.io/api/access), [API reference](https://docs.portainer.io/api/docs).

**Recommended:** use typed `HttpClient` contracts for a narrow endpoint set, with a dedicated non-administrator user/token. Determine whether the installed CE/BE edition provides the required permission model; do not assume BE RBAC exists in CE. Reads cover permitted environments, containers and stack summaries; writes cover approved lifecycle and stack operations. Keep token headers and stack environment material private. Proxy endpoints must be allowlisted just as strictly as direct Engine endpoints. Treat Portainer as the owner of its stacks; reconcile after background jobs and account for cache/stale views. A permission denial must never trigger fallback to an administrator Docker credential.

## pfSense

**Verified:** an official API exists for **pfSense Plus through Netgate Nexus**. Current documentation places the Nexus controller in 25.07+, while the FAQ describes MIM enablement for 25.11+; confirm the actual controller/instance versions and entitlements. This is not evidence of identical API support on pfSense CE. Nexus authenticates through the controller's pfSense User Manager and provides capability/role groups. The published API describes session/JWT authentication. A separate `pfrest` project provides a third-party package with its own compatibility constraints. [Nexus](https://docs.netgate.com/pfsense/en/latest/nexus/index.html), [FAQ](https://www.netgate.com/support/frequently-asked-questions-nexus), [authorization](https://docs.netgate.com/pfsense/en/latest/nexus/auth.html), [API schema](https://netgate.github.io/pfsense-api/), [pfrest package installation](https://github.com/pfrest/pfsense-pkg-restapi/blob/master/docs/INSTALL_AND_CONFIG.md).

**Recommended:** separate provider kinds `pfsense-nexus` and, only after explicit selection, `pfsense-pfrest`. Generate or handwrite a small typed HTTP client against the exact installed schema. Keep login/session/refresh material in the broker. Use narrow Nexus read groups instead of built-in admins; test endpoint-specific authorization, since category-level roles may exceed a single operation.

Begin with interface/gateway/firewall status and DHCP leases/reservations where the installed API documents them. DHCP reservation create/update requires an approved diff, IP/subnet/MAC validation, uniqueness checks, serialized configuration application and an independent connectivity check. ISC DHCP versus Kea and release differences require specific fixtures. Firewall/NAT/public exposure, authentication edits and unrestricted console operations remain disabled. API availability is not assurance that a particular DHCP endpoint exists. Do not scrape the GUI or edit `config.xml` as an automatic fallback. Keep an out-of-band recovery path before any router write; a bad change can sever access to both the target and the broker.

## Proxmox VE

**Verified:** Proxmox provides REST APIs with per-method permission documentation. Privilege-separated API tokens have explicit ACLs and effective permissions bounded by their backing user. [Official user management source](https://github.com/proxmox/pve-docs/blob/master/pveum.adoc), [API viewer](https://pve.proxmox.com/pve-docs/api-viewer/).

**Recommended:** a narrow typed HTTP client, dedicated non-root user, expiring privilege-separated token and minimum path ACLs. Reads cover node/VM/container inventory, status, storage summaries and task history. Later approved writes may start/stop/reboot a selected guest or trigger backup jobs. VM destruction, disk deletion, cluster configuration, host shell and permission changes remain disabled. Record cluster identity plus node/VM IDs, API version and effective privileges; a VM ID alone is insufficient across clusters. Persist upstream task identifiers, poll bounded status, and reconcile migration or node loss. Test permissions against the installed version rather than assigning a broad administrator role. No third-party C# SDK is required for the limited initial surface.

## TrueNAS

**Verified:** TrueNAS 25.04+ uses versioned JSON-RPC 2.0 over WebSockets. REST was deprecated in 25.04 and documentation says it is removed in 27. Legacy CORE WebSocket documentation describes a different protocol. The official Python client supports middleware calls; its current repository documents SCRAM/channel binding for 26+. [Current API](https://www.truenas.com/docs/scale/api/), [official client](https://github.com/truenas/api_client), [CORE API](https://www.truenas.com/docs/core/13.0/api/core_websocket_api.html).

**Recommended:** version-aware WebSocket adapter using .NET client primitives and narrowly typed requests; do not make the Python client a production dependency unless .NET interoperability testing shows it necessary. Enroll an account-linked key for a dedicated service account with minimum available roles. Use WSS and validated certificates; insecure authentication can cause key revocation on newer versions. Authentication mechanisms must follow the exact supported server API; do not assume one key handshake works across releases.

Reads: storage health, pool/dataset summaries, alerts and selected snapshot/replication job state. Later writes: approved snapshot or replication job execution. Pool destruction, dataset deletion, share/ACL changes and backup deletion stay disabled. Persist job IDs and reconcile completion. A snapshot on the same pool is not an independent backup. Record CORE versus modern TrueNAS, product release, selected API version, roles and test fixtures; unsupported versions receive no writes.

## JetKVM

**Verified:** JetKVM documents local operation, optional local passwords, model-dependent HTTPS support and an MQTT/Home Assistant integration exposing status and optional remote controls. MQTT control can include power actions when extensions are installed. The upstream source contains internal JSON-RPC code, but a stable general-purpose .NET API/SDK contract was not verified. [Security](https://jetkvm.com/docs/advanced-usage/security), [MQTT integration](https://jetkvm.com/docs/networking/home-assistant), [upstream source](https://github.com/jetkvm/kvm).

**Recommended:** defer direct device control. Prefer read-only status through an existing Home Assistant adapter or explicitly configured MQTT topic ACLs. If direct MQTT is selected, assess a maintained .NET MQTT client separately; require TLS with certificate validation and subscribe-only credentials for reads. Firmware/model and extension availability govern capabilities. Do not follow documentation suggestions to skip certificate verification. Devices limited to HTTP need an independently secured transport boundary or remain unsupported for authenticated management.

Keyboard injection, virtual media, long power presses and reset can bypass operating-system controls or damage running workloads; classify them as Level 3 and leave them disabled. Never expose a remote-console screenshot or framebuffer without privacy review: it can display credentials. A short power press is not necessarily a clean shutdown; semantics depend on target configuration. This integration is not part of MVP and requires a firmware-specific contract test before any write support.

## Home Assistant

**Verified:** Home Assistant provides authenticated REST and WebSocket APIs, including entity state retrieval, service calls and event subscriptions. The project maintains a JavaScript WebSocket client. [REST API](https://contributors.home-assistant.io/core/internals/rest-api/), [WebSocket protocol](https://github.com/home-assistant/developers.home-assistant/blob/master/docs/api/websocket.md?plain=1).

**Recommended:** use .NET HTTP/WebSocket clients with a dedicated user's token, resolved inside the broker. Do not assume a long-lived token provides arbitrary fine-grained scopes. Enforce entity and service allowlists in the broker and verify the installed server's permission behavior. Read only registered infrastructure entities and bounded state attributes. Service calls must map to reviewed operation templates; no generic `call_service` passthrough. Home automation can affect locks, alarms, heating and power: physical-world effects elevate risk even if the API call is simple. Arbitrary event firing and templates stay disabled. Verify state after a call; accepted service invocation is not proof that a physical device reached the desired state. Reconnect subscriptions with bounded backoff and mark state stale during gaps.

## Generic HTTP and REST

**Recommended:** use this as internal reusable plumbing, not a public arbitrary HTTP MCP tool. Administrators register endpoint templates, approved methods, paths, request/response schemas, credential references and semantic risk classifications. Each template has a resource identity and permission; HTTP GET alone is not evidence of read-only behavior. Use `HttpClient` with trusted TLS, bounded streaming, explicit content types and no automatic cross-origin credentials. Validate resolved IPs against the registered network policy on every connection, including redirects and IPv4/IPv6; disable redirects unless specifically needed and revalidate each hop. Block metadata/link-local and unregistered destinations. No URL credentials, agent-selected auth headers, arbitrary cookies, DNS-only allowlisting or private-network scanning.

Authentication may be bearer token, API key, basic over verified TLS, mutual TLS or OAuth according to the target; unsupported flows remain disabled. Version contracts and least privilege are target-specific. Product APIs should graduate from templates into typed adapters when they need stateful workflows or complex authorization. Response fields are allowlisted; HTML/error bodies remain untrusted and are not instructions.

## Backup services

**Verified:** restic offers structured scripting output and integrity checking; structural checks differ from reading all backed-up data. Proxmox Backup Server exposes permissions and API tokens, with backup ownership affecting access. [restic scripting](https://github.com/restic/restic/blob/master/doc/075_scripting.rst), [restic check](https://github.com/restic/restic/blob/master/doc/man/restic-check.1), [PBS permissions](https://pbs.proxmox.com/docs/user-management.html?highlight=token).

**Recommended:** choose the first backup adapter only after actual backup products are known. Candidate implementations are a fixed restic CLI wrapper or typed PBS HTTP client. For other vendors, perform equivalent official API research before adding support; no generic claim covers Veeam, Borg, Kopia, Duplicati or proprietary NAS jobs.

Reads: repository/job summaries, last success/failure, retention observations, snapshot IDs and known verification evidence. Controlled actions: run a registered backup job or resource-bounded verification. Verification may acquire locks, write metadata and impose heavy I/O, so launching a verification job is Level 2 even when viewing its result is Level 1. Record whether evidence covers metadata, sampled data, full data or an isolated restore test. A successful backup command does not establish recoverability.

Use separate backup writer and recovery/deletion identities where the product supports them. Repository encryption passwords/keys never leave the broker/target service. Protect paths and object-store credentials; forbid agent-selected backup destinations. Retention prune, forget, delete and production restore remain disabled by default. Test restore workflows only against isolated disposable targets; a production restore needs a distinct reviewed plan, not automatic rollback. Record repository ID, product/version, job ownership, credential scope, lock behavior and vendor task IDs.

## Onboarding and acceptance gates

For each enabled provider, implementation must deliver: versioned capability manifest; endpoint/host trust enrollment; exact minimum target permissions; typed operations and redacted DTOs; timeout and cancellation behavior; bounded pagination/logging; approved mutation preconditions and postconditions; reconciliation for lost acknowledgements; synthetic contract fixtures; disposable integration tests; and an operational runbook for credential rotation, target upgrade and emergency revocation.

The first supported real product/version is a user decision. Until it is supplied, Linux/systemd plus Docker is a proposed MVP target rather than a tested compatibility promise. No network scan, credential enrollment, account provisioning, package installation or live management action is authorized by this document.
