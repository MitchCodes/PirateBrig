# Proposed architecture

Status: recommendation, not approved. Build a modular monolith inside an isolated broker, with two thin client executables. Security requires a process/identity boundary; maintainability does not require a service per integration.

## Components and dependencies

```mermaid
flowchart LR
  AI[Local Codex or desktop agent] -->|stdio MCP| A[MCP adapter: agent identity]
  A -->|agent named pipe: OS peer identity| B[Management broker: service identity]
  H[Human: separate admin identity] --> C[Administrative CLI]
  C -->|admin named pipe| B
  B --> P[Authorization and operation planner]
  P --> W[Durable worker and verification]
  W --> I[Compiled infrastructure providers]
  I -->|resolve internally| V[Protected credential store]
  I -->|SSH or validated TLS| T[Registered infrastructure]
  B --> D[(SQLite: inventory, plans, audit)]
  B --> O[Sanitized logs and metrics]
  T -->|untrusted output| I
```

The agent pipe accepts bounded typed requests. It exposes no admin methods. Windows peer identity comes from the OS token on the pipe, not request fields; restrict to local clients and explicit SIDs, reject remote pipe clients. Authenticate the server endpoint as well (service-owned pipe/ACL and installation identity checks). Resolve the concrete named-pipe API/impersonation behavior in the phase-1 security spike. Do not confuse a process name or PID with a trusted identity.

A standard user process sharing the agent's SID can exercise that principal's permissions. This is an accepted scope limitation, not client-specific isolation. Distinct clients requiring independent revocation need separate OS identities or stronger per-client authenticators. Do not store broader credentials in the adapter to simulate isolation.

Proposed solution after approval:

```text
src/
  Homelab.Core/          domain models, policy, planning and provider contracts
  Homelab.Broker/        host, IPC, worker, persistence, secrets, compiled providers
  Homelab.Mcp/           stdio transport and DTO mapping only
  Homelab.Cli/           administrative IPC client; no direct database access
tests/
  Homelab.UnitTests/
  Homelab.IntegrationTests/
  Homelab.SecurityTests/
docs/
config/                 synthetic examples only
plugin/                 later optional packaging
```

Four production projects initially. Core has no MCP, UI, SSH or persistence dependency. Broker references Core; adapter/CLI use shared Core contracts but no provider implementations. Provider folders in Broker become separate assemblies only when dependency size, release ownership or platform compatibility justifies it. Compile and register known providers through DI; do not load arbitrary assemblies at runtime. Security/configuration/persistence begin as explicit modules, not seven tiny projects.

Minimal interfaces: credential provider; inventory/operation repository; authorization evaluator; capability provider; operation executor/verifier; clock. Use explicit domain services for SSH/Docker instead of one universal `Execute(string, object)` interface. Avoid mediator frameworks, generic repositories, event buses and workflow engines until a demonstrated need appears.

## Request path and authorization

```mermaid
sequenceDiagram
  participant A as Agent
  participant M as MCP adapter
  participant B as Broker
  participant P as Policy engine
  participant I as Provider
  A->>M: Tool with registered target ID
  M->>B: Typed request over agent pipe
  B->>B: Authenticate OS caller and validate schema
  B->>P: Principal, action, target, child, current policy
  P-->>B: Deny or scoped grant with limits
  alt Denied
    B->>B: Record sanitized denial
    B-->>M: Stable error, no target existence leak
  else Allowed read
    B->>B: Resolve endpoint and capability; audit start
    B->>I: Typed permitted observation
    I-->>B: Untrusted provider result
    B->>B: Project safe fields, redact, cap, audit outcome
    B-->>M: Typed result with timestamps
  end
  M-->>A: Structured tool response
```

For future HTTP MCP, authenticate OAuth requests in a gateway module and map verified issuer+subject+client/scope to broker principals. The service credential used for infrastructure remains independent. No caller may choose a credential reference or impersonate an approver. Do not enable HTTP on the admin pipe's authority.

## Maintenance planning and execution

Plans are persisted immutable revisions with operation IDs; changing anything material produces a new revision and invalidates approvals. Agent provides desired action plus typed parameters. The broker expands dependencies, locks, checks, backup prerequisites and permitted rollback steps deterministically. Free-text agent explanations are commentary, never executable instructions.

```mermaid
sequenceDiagram
  participant A as Agent
  participant B as Broker
  participant H as Human approval channel
  participant D as Durable store
  participant W as Worker
  participant T as Infrastructure
  A->>B: Request operation plan
  B->>T: Authorized bounded observations
  B->>D: Persist exact plan, state fingerprint and digest
  B-->>A: Plan ID, diff, risks, expiry, approval required
  H->>B: Read canonical plan through admin channel
  H->>B: Approve digest under independent identity
  B->>D: Persist one-use approval
  A->>B: Execute plan ID and idempotency key
  B->>B: Reauthorize, acquire ordered locks, check window and drift
  B->>D: Atomically consume approval and enqueue operation
  B-->>A: Accepted operation ID
  W->>D: Persist step intent before side effect
  W->>T: Execute exact allowed step
  W->>T: Verify resulting state and health
  alt Failure with approved safe rollback
    W->>T: Revalidate and perform bounded compensation
    W->>T: Verify rollback result
  end
  W->>D: Persist final outcome and release locks
  A->>B: Poll operation ID
  B-->>A: Progress, verification, unresolved issues
```

Approval digest covers schema/handler version, principal, target immutable identity, child IDs, arguments, dependency set, exact image digest if any, expected state, risk, backup policy, lock domains, verification, rollback limits, window and expiry. Human sees this canonical representation, not an agent-authored summary alone. Service credentials are excluded from the digest; their binding generation is included. Rotation/revocation can invalidate the plan.

Revalidation happens under locks. Recheck target identity, capability version, inventory/policy/credential generations and material live-state fingerprint. Unrelated metric changes must not invalidate a plan; changed image, deployment configuration, ownership, dependency or privilege must. All external writers cannot be locked by this broker: use provider optimistic concurrency/ETags when available and recheck immediately before side effects. Otherwise document the remaining race and narrow allowed operations.

No claim of exactly-once execution across network/database boundaries. Record intent before sending and result afterward. Crash between them produces an ambiguous step. Reconcile with provider task IDs and observed state; if the effect cannot be determined safely, stop in `needs_attention`. A restart is not safe to repeat merely because the request used the same idempotency key.

State progression: `planned -> awaiting_approval -> approved -> queued -> running -> verifying -> succeeded`; alternate outcomes include `rejected`, `expired`, `drifted`, `failed`, `rolling_back`, `rolled_back`, `rollback_failed`, `cancelled`, `needs_attention`. Database transitions use optimistic concurrency and atomic preconditions. Approval consumption and queue insertion are one transaction. Audit and operation state changes share the transaction where feasible; infrastructure effects never occur inside a long database transaction.

Client disconnection cancels observations but not accepted maintenance. Accepted-but-not-started operations still expire: first dispatch must meet persisted startBy (at most 60 seconds after admission and no later than approval/plan/window constraints). Broker shutdown stops accepting work, drains safe steps, persists state and relinquishes leases only when safe. Restart reconciles unfinished steps before resuming and cancels queued work that missed startBy; it never extends approval or execution deadlines. Never let an expired lease alone authorize a second worker while the first could still act: use a single broker instance initially; provider fencing/task identity where available later. Emergency revocation prevents new steps; a necessary safe completion/compensation is predefined policy, otherwise require human recovery.

## Provider boundaries

Provider advertises observed supported actions with versions and evidence timestamps. Effective capabilities are the intersection of compiled support, installed target version, inventory allowlist and caller policy. Registration does not automatically grant access; successful authentication does not imply authorization.

SSH uses pinned host keys and a constrained dedicated account. Prefer fixed remote helper commands or tightly allowlisted read commands; fixed script templates must pass data separately and never concatenate caller values into shell text. Any helper deployed to a real host requires a separate reviewed installation plan. Docker Engine access is highly privileged even for apparently read-only clients; isolate provider credentials and restrict daemon operations. Compose uses registered deployment paths and fixed arguments; never accept arbitrary YAML or `.env` from the agent as approved deployment content.

## Context and documentation

| Information | Authority | Exposure |
|---|---|---|
| Registered hosts/endpoints, dependencies, permissions | SQLite inventory with revisions | Permission-filtered tools, optional `homelab://inventory` resource |
| Health and discovered capabilities | Timestamped observations | Tools and `homelab://health/{id}`; mark stale/unknown |
| Runbooks, backup and maintenance policies | Human-reviewed versioned documents/records | Bounded context tool and optional resource URIs |
| Incidents and known issues | Durable sanitized incident records | Filtered context queries with provenance |
| Chat project guidance | Exported summary with version/date | Manually attached project documentation; never an authorization source |

Keep desired configuration separate from observed state. Discovery proposes inventory changes; only admin approval accepts endpoints, identities or trust pins. Successful operations update observations and emit documentation-refresh candidates. Human review is required before observation text becomes a runbook or policy. Expired facts remain visible as stale rather than silently presented as current. AI summaries cannot rewrite authoritative policy.

## Reliability defaults

Use named HttpClients with connection pools and explicit DNS/endpoint validation; bounded SSH sessions keyed by target+credential generation and closed on rotation. Separate connect, command and operation deadlines. Propagate cancellation for reads; use durable worker tokens for writes. Retry transient read failures at most twice with exponential backoff/jitter, respecting Retry-After. Do not retry authentication, policy or validation failures. Circuit breakers operate per endpoint; probe only with permitted reads.

Serialize mutations by affected resource set in stable lock order, including shared Compose project/network/storage parents. Bounded queues and per-host/global limits prevent one device monopolizing the service. Partial observations return per-section errors and observedAt; do not convert unknown to healthy. Long jobs return operation IDs immediately, expose incremental sanitized progress and use provider job handles. Polling works even if MCP progress notifications do not.
