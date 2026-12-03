# Implementation plan and backlog

Status: approved 2026-11-25 and partly implemented. **Current state per phase and backlog item is in [STATUS](STATUS.md)**; the text below is the original plan and its acceptance criteria, several of which are not yet met. Architecture approval was required before application initialization, dependencies or production code. This roadmap does not authorize access to actual infrastructure. Every phase ends with reviewable evidence and can ship independently with unsupported capabilities absent.

## Milestones and sizing

M0 = reviewed plan; M1 = isolated fixture-only foundation; M2 = read-only MVP; M3 = controlled maintenance; M4+ = selected expansions. Suggested initial investment: phases 0–2 only. Complexity estimates assume one experienced .NET engineer, limited provider scope and timely decisions, not a delivery promise. Rough effort ranges include tests/documentation but exclude procurement, waiting, major API surprises and production rollout.

| Phase | Complexity / indicative focused effort | Dependency |
|---|---|---|
| 0 Research and compatibility gates | Medium, 3–5 days after review | Architecture decisions and actual client details |
| 1 Isolated foundation | High, 8–12 days | Approved P0 choices |
| 2 Read-only Linux/Docker MVP | Medium–high, 6–10 days | Identity/store/policy/audit gates |
| 3 Controlled maintenance | High, 8–12 days | Proven independent approval authority |
| 4 Compose and one backup provider | High, 10–20 days | Durable worker, selected deployment/backup products |
| 5 One network provider | High, 5–10 days | Actual product/edition/API and recovery access |
| 6 Additional providers | Medium–high, 4–10 days each | User-selected inventory priorities |
| 7 Scheduled observations/automation | Medium, 5–10 days | Reliable prior operations and accepted policies |

Read-only MVP therefore roughly 17–27 focused engineering days after review under these assumptions. Re-estimate after the compatibility/identity spikes; do not interpret this as guaranteed calendar duration.

## Phase 0 — research and architectural acceptance

**Objectives/deliverables:** accept or amend ADRs; record actual client/build/execution surface and account capabilities; choose first Linux/Docker fixture versions, management host and credential backend. Produce a tested compatibility/dependency manifest after approval.

**Tasks:** inspect repository instructions; pin .NET 10 SDK and stable C# MCP SDK after checking support; synthetic stdio discovery/tool call; resources/prompts as separate optional checks; choose native Windows host boundary; validate service identity/DPAPI feasibility and separate approval identity model; select Docker restricted-wrapper versus reviewed direct API approach. Record exact versions/licenses and risk exceptions.

**Security/tests:** no real targets/secrets; synthetic accounts only; negative trust tests and no-secret stdout. Verify client prompts are not required for server policy correctness.

**Acceptance / definition of done:** one documented local client path works against fixtures; unsupported account features clearly excluded; owner accepts architecture/MVP, data release and host trust boundary. **Risks:** rollout differences, protocol/SDK mismatch, Windows account/profile limitations. A failed gate changes the architecture before business features are built.

## Phase 1 — foundation

**Objectives/deliverables:** four-project solution; typed DTOs; inventory/config validation; SQLite migrations; policy evaluator; credential abstraction/DPAPI backend; isolated broker/adapter/admin CLI; append-only audit and basic diagnostics.

**Tasks:** create solution only after approval; implement authenticated agent/admin IPC with ACLs and identity binding; protect installation/state paths; implement principals and explicit deny; admin inventory/trust/credential onboarding using fixtures; sanitized error mapping; bounded input/output; health/readiness; database backup/restore; DI/options/clock; initial CI.

**Dependencies:** phase-0 transport/identity/store decisions. **Security:** agent cannot edit/decrypt broker assets; credentials never in adapter config/env; no mutation handlers. **Tests:** real Windows identity/DPAPI tests, temporary SQLite transactions/migrations, schema/policy tests, canary sinks, forged identity/pipe client tests.

**Acceptance / done:** ordinary agent account can query allowed synthetic inventory and nothing else; admin actions require separate identity; restart/recovery preserves inventory and credentials; invalid config/DB failure fails closed; installation runbook and security tests pass. **Risks:** service profile recovery, same-user boundary confusion and writable service code.

## Phase 2 — read-only Linux and Docker MVP

**Objectives/deliverables:** 12 MVP tools in catalog: inventory_list, resource_get, health_get, connectivity_check, metrics_get, logs_get, workloads_list, workload_get, services_list, service_get, audit_list, context_get. Only supported Linux/container sources enabled; logs require source policy. Optional context resources share the same access checks.

**Tasks:** implement bounded SSH collectors and target wrapper contract, host pinning, registered systemd service reads, Docker DTO projections, credential purpose mapping, pooling/cancellation/cache/rate limits, pagination, source-specific log sanitation, timestamps/partial errors, inventory documentation export. Document wrapper installation separately; no auto-install tool.

**Dependencies:** phase 1 and selected fixture versions. **Security:** no arbitrary shell or daemon passthrough; no raw inspect/config/environment output; no automatic discovery. **Tests:** disposable SSH/Docker fixtures, malformed streams, wrong trust keys, destination allowlists, cursor/cache cross-scope denial, performance limits and redaction corpus.

**Acceptance / done:** supported fixture health/status/log flows work through actual selected MCP client; no secrets in tested sinks; denied targets inaccessible through all paths; no writes available; pilot guide ready. An optional real read-only pilot needs separate authorization. **Risks:** Docker privilege breadth, distro parsing and sensitive logs. This is the MVP release gate.

## Phase 3 — controlled maintenance

**Objectives/deliverables:** persisted plans, exact independent approval, durable worker/step journal, operation history, locks, drift checks, postcondition verification and safe recovery. Enable only selected container/service start/stop/restart actions.

**Tasks:** canonical plan hashing; approval CLI display and independent identity; single-use expiry/nonce; atomic accept; idempotency conflict handling; action-specific pre/postconditions; lock shared dependencies; worker reconciliation; maintenance windows; emergency revoke; status polling. Stop/restart blast radius must be explicit. No reboot in this milestone.

**Dependencies:** phase 2 plus a human authority inaccessible to the agent. **Security:** all L2 writes require approval by default, no `approved` input, no credential/admin tools, no target-name substitution after approval. **Tests:** forged/replayed/concurrent approvals, changed policy/state, crash at every step boundary, response loss, verification failure and disconnect recovery.

**Acceptance / done:** fixture restart executes once per accepted plan, survives client loss, refuses drift/replay, records independently verified result, and reports ambiguous delivery as needs_attention. Human can revoke access and reconcile. **Risks:** false confidence in exactly-once semantics and same-desktop approvals. If independent authority cannot be established, remain read-only.

## Phase 4 — Compose, updates and backups

**Objectives/deliverables:** registered immutable Compose revisions, digest-based update candidates, safe validation, explicit update/rollback plans, one chosen backup provider, backup metadata and bounded jobs.

**Tasks:** select direct Compose versus Portainer ownership per stack; stage reviewed files outside agent-writable roots; track image digests/config hashes/dependencies/storage; require fresh backup evidence; reject unsafe build/mount/privilege changes; verify rollout health; retain prior application revision; implement checksum and isolated restore-test workflows with quotas; update reports.

**Dependencies:** phase 3, actual backup product and application migration requirements. **Security:** registry/repository egress allowlists; no expanded secret config; no volume/backup deletion; data/schema rollback never inferred from image rollback. **Tests:** partial deployment, changed tag, stateful migration incompatibility, missing/stale backup, locked repository, restore verification and rollback failure.

**Acceptance / done:** disposable stateless app update/rollback demonstrated; stateful app with incompatible migration is blocked or requires explicit recovery plan; backup status distinguishes creation/checksum/restore proof; restore isolated from production. **Risks:** data migrations, mutable tags, backup capacity/lock conflicts and false restore assurances.

## Phase 5 — network infrastructure

**Objectives/deliverables:** one version/edition-specific network adapter, status/DHCP reads and approved reservation changes. pfSense Plus Nexus is a candidate, not assumed available on CE or every Plus install.

**Tasks:** verify API/edition permissions; map status and DHCP schemas; stage candidate diffs; check subnet/IP/MAC uniqueness, critical address exclusion, configuration revision and dependencies; add out-of-band recovery runbook; verify changes without disrupting management access.

**Dependencies:** phase 3 and confirmed device/API; choose phase 4 ordering according to needs. **Security:** no firewall disable/public exposure/auth modification; separate read/write credentials where supported. **Tests:** mocked API contracts plus disposable supported appliance environment where licensing allows; no CI against the real router; drift and lockout scenarios.

**Acceptance / done:** version manifest and permission tests pass; only exact approved reservation fields can change; connectivity recovery is demonstrated on a test setup. **Risks:** edition/API gaps, license constraints and cutting off the management path.

## Phase 6 — selected additional providers

**Objectives/deliverables:** incremental Windows/JEA, Proxmox, TrueNAS, Home Assistant, Portainer or JetKVM adapters only for owned/needed services; process and OS-update observations; approved reboots only when recoverable.

**Tasks:** choose one provider at a time; document API/auth/ACL/version support; implement typed DTOs; define permission/risk floors; task reconciliation; child identities; target-specific verification. Use the provider document as the research baseline and recheck installed versions.

**Dependencies:** tested generic security path plus explicit priorities. **Security:** KVM keyboard/media/reset, storage destruction and VM deletion remain unavailable; Home Assistant physical actions require additional safety review. **Tests:** versioned API fixtures and isolated vendor test systems; auth failures and unsupported version behavior.

**Acceptance / done per provider:** read operations first, version compatibility manifest and negative authorization tests; writes only with separately reviewed plan/verify/recover contracts. **Risks:** product-specific permissions, powerful API keys, SDK gaps and physical-world side effects.

## Phase 7 — advanced automation

**Objectives/deliverables:** scheduled health snapshots, incident detection, dependency impact reports, reviewable documentation refresh, optional notifications. Monitoring does not depend on an AI being awake.

**Tasks:** persistent schedule/clock behavior, rate budgets, deduplication, alerts routing, user-reviewed policy windows, optional remote transport/tunnel and independent approval UI if needed. Documentation changes have provenance and human acceptance.

**Dependencies:** stable prior phases, accepted retention and notification destinations. **Security:** schedules cannot manufacture approvals, extend expiry or bypass risk. Default scheduled work is read-only. **Tests:** missed schedules, daylight-saving transitions, host sleep/restart, notification failures and revocation. **Acceptance / done:** restart-safe bounded observations with actionable deduplicated reports; no unauthorized unattended writes. **Risks:** alert fatigue, runaway jobs and hidden standing authority.

## Prioritized implementation backlog

| ID | Priority / phase | Concrete work item | Depends on | Evidence |
|---|---|---|---|---|
| B01 | P0 / 0 | Record account/client/protocol compatibility | Architecture review | Fixture transcript and version manifest |
| B02 | P0 / 0–1 | Prove agent/broker/admin identity separation | B01 | ACL/peer/DPAPI negative tests |
| B03 | P0 / 1 | Create Core DTOs/schema and strict errors | B01 | Schema snapshots/fuzz checks |
| B04 | P0 / 1 | Inventory/SQLite migrations and export | B03 | Revision/import/restore tests |
| B05 | P0 / 1 | Deny-by-default policy and principal lifecycle | B02–B04 | Permission matrix |
| B06 | P0 / 1 | Credential provider and secure admin entry | B02, B05 | Canary and identity tests |
| B07 | P0 / 1 | Audit/output projection/redaction | B03–B06 | All-sink containment tests |
| B08 | P0 / 1 | MCP adapter and fixture contract | B03, B05, B07 | Real client smoke test |
| B09 | P0 / 2 | Restricted SSH/health/service collector | B06–B08 | Trust/injection/provider tests |
| B10 | P0 / 2 | Docker projected observations/log policy | B09 | Stream/redaction/version tests |
| B11 | P1 / 2 | Context export, cache, pagination and budgets | B04, B08–B10 | Cross-scope/load tests |
| B12 | P0 / 3 | Canonical plan/approval channel | B02, B05, B07 | Tamper/replay/expiry tests |
| B13 | P0 / 3 | Journal/locks/worker/idempotency | B12 | Crash matrix |
| B14 | P0 / 3 | Restart actions and verification | B09–B10, B13 | Fixture E2E and reconciliation |
| B15 | P1 / 4 | Immutable Compose update/rollback | B14 | Drift/migration/rollback tests |
| B16 | P1 / 4 | One backup adapter and restore evidence | B13 | Isolated restore drill |
| B17 | P2 / 5 | One network API adapter | B14, actual device choice | Contract and recovery evidence |
| B18 | P2 / 6 | Next actual provider | Provider selection | Version/security manifest |
| B19 | P2 / 7 | Scheduler/reporting/notifications | B11, stable worker | Sleep/DST/restart tests |
| B20 | P3 / later | Private plugin/tunnel/dashboard | Demonstrated need | Client/auth/privacy acceptance |

## Handoff protocol

Next coding session reads AGENTS, DECISIONS, SECURITY and the active phase. Confirm architecture approval exists; choose one backlog item; preserve earlier work; update requirements/tests/docs with the change. Record commands/tests actually run and limitations. Never claim a fixture pass proves production compatibility. Do not expand provider scope merely because a library supports more APIs.
