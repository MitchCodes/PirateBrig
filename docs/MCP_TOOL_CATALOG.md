# MCP tool catalog

Status: **proposed design requiring architecture approval**. These are application contracts, not claims that a particular ChatGPT client supports every MCP feature. No tool is implemented by this planning package.

## Scope and consolidation

Expose 24 bounded tools rather than one tool per metric or mutation. Phase 2 MVP includes the 12 entries marked MVP; later entries remain absent from discovery until implemented and enabled. Capability availability and authorization are separate. Filter discovery by caller scope, but enforce authorization again on every invocation.

All mutations use persisted plan/approval/execution. No direct restart, generic HTTP request, arbitrary shell, credential retrieval, credential registration, inventory edit, policy edit or approval-granting MCP tools exist. Administrative changes use the trusted human utility. Level 3 operations remain unavailable by default; credential retrieval is never an agent capability.

Read tools can expose sensitive data or consume resources despite Level 1 classification. Criticality, cost and sensitivity add policy requirements. Backup verification that runs jobs or downloads backup data is a planned operation, not a cheap read.

## Normative contract conventions

This notation is a schema design to translate into SDK JSON Schema and test during implementation. `?` means optional, `[]` array, and `A|B` a closed enum or discriminated union. Objects reject unknown properties. Fields are required unless marked optional. Default string limit is 256 characters, identifiers 128, descriptions 2,048. Numbers must be finite. Dates are RFC 3339 UTC. Examples use illustrative registered IDs.

- IDs (`ResourceId`, `WorkloadId`, `ServiceId`, `BackupId`, `RepositoryId`, `PlanId`, `OperationId`, `ContextId`) are opaque broker-issued identifiers. Resolve ownership and parents server-side. Names/IDs never become command text, paths or addresses.
- `PageInput = {limit?:integer[1..100]=25,cursor?:string(max 2048)}`. Cursors are authenticated, expire after 15 minutes and bind principal, effective scope, filters and snapshot. Invalid/stale cursor returns `invalid_cursor`.
- `TimeRange = {since:timestamp,until?:timestamp}`; until must not precede since. Server time is authoritative.
- Filters use explicitly listed fields. No caller regex, SQL, provider query language, URL, path, script or command.
- `Result<T> = {schemaVersion:"1",requestId:string,observedAt:timestamp,data:T,warnings:Warning[],truncated:boolean,nextCursor?:string}`. `Warning = {code:string,message:string}`; messages use safe templates or sanitized bounded text. Continuation appears only for paged data.
- `Error = {code:ErrorCode,message:string,retryable:boolean,requestId:string,operationId?:OperationId}`. Never emit exception objects, HTTP responses or stderr. Expected execution failures use MCP tool errors; malformed protocol requests use protocol errors. Test actual SDK/client rendering.
- Common errors: `invalid_argument`, `unauthorized`, `not_found`, `capability_unavailable`, `unsupported_version`, `credential_unavailable`, `credential_expired`, `trust_failure`, `timeout`, `rate_limited`, `target_unavailable`, `response_rejected`, `internal_error`. Mask inaccessible object IDs as absent when caller lacks enumeration permission. Retryability never authorizes mutation retries.
- Output is an allowlisted DTO sanitized before serialization. Exclude raw Docker inspect, Compose environments, process arguments, service environment, authentication headers, full firewall configuration and credential references. Overall result budget 64 KiB; summaries target 8 KiB. Truncation is explicit.
- Every read requires its named permission on target and each returned child. Filter authorization before pagination. Reads are repeatable but observations may change. Connectivity/update requests create traffic and audit events.
- Level 1 default: no per-call approval after authorization. Audit each request. Default remote deadline 15 seconds, update lookup 30 seconds; health cache up to 30 seconds. Cache keys bind target/version/scope. Report observation age.
- Upstream content is untrusted. Redaction cannot prove arbitrary text contains no unknown secret. Strict mode omits free text without a demonstrated safe source-specific extractor.

### Shared output records

| Record | Fields |
|---|---|
| ResourceSummary | `id,name,kind:linux\|windows\|docker-host\|network\|hypervisor\|storage\|application,tags:string[],criticality:low\|normal\|high\|critical,status:registered\|disabled` |
| Health | `status:healthy\|degraded\|unhealthy\|unknown,checks:{name,status,summary,observedAt}[],ageSeconds:number` |
| Metric | `name:closed metric enum,value:number\|null,unit:string,sampledAt:timestamp,status:ok\|unsupported\|unavailable` |
| WorkloadSummary | `id,resourceId,kind:container\|compose-project,name,state,health?:Health,imageDigest?:string` |
| ServiceSummary | `id,resourceId,name,state:running\|stopped\|starting\|stopping\|failed\|unknown,startMode?:automatic\|manual\|disabled` |
| BackupSummary | `id,resourceId,repositoryId,createdAt,status:successful\|failed\|partial\|running\|unknown,sizeBytes?:integer,verificationStatus:verified\|failed\|not_checked\|unknown` |
| PlanSummary | `id,revision:integer,digest:string,action,targetIds:string[],risk:2\|3,state,expiresAt,impact:string[],backupRequirements:string[],rollbackSummary:string,approvalStatus:pending\|approved\|denied\|expired\|not_required,validationStatus:valid\|invalid\|stale` |
| OperationSummary | `id,planId,state:queued\|running\|verifying\|succeeded\|failed\|rolling_back\|rolled_back\|rollback_failed\|needs_attention\|cancelled,createdAt,updatedAt,stepCount:integer,completedSteps:integer,verificationStatus,rollbackStatus` |

In these schema tables, the pipe characters inside code spans denote unions, not additional fields. State/verification/rollback vocabularies are defined in DATA_MODELS.md and must be closed in implementation schemas. Unannotated scalar fields are bounded strings unless the field name/record contract specifies timestamp, ID, number or boolean. `Health.checks[].status` uses the Health status enum; workload state is `created|running|paused|restarting|stopped|failed|removing|unknown`. `Health` also includes `cached:boolean`. `PlanSummary.state` uses the plan enum from DATA_MODELS; completed operations have separate state. All arrays are bounded by the page/step limit or a maximum of 100 unless a stricter field limit is stated; result byte caps always apply. A plan that cannot fit its complete reviewable steps within the response limit must be rejected as too large, not silently truncated for approval.

## Inventory and diagnostics

### 1. inventory_list — MVP

Purpose: discover registered resources in caller scope, never scan a subnet.

- Input: `{kind?:ResourceSummary.kind,tags?:string[](max 10),capability?:string,limit?,cursor?}`; tags match all.
- Output: `Result<{resources:ResourceSummary[],inventoryRevision:integer}>`; no endpoints/credential bindings.
- Permission/types/risk/approval: `inventory.read`; all registered types; L1; normal read rule.
- Validation/failures: closed kind/capability names, bounded tags, valid cursor; unknown filter is invalid. Disabled integrations do not prevent inventory reads.
- Idempotency: repeatable snapshot of an inventory revision.
- Example: `inventory_list({"kind":"linux","limit":25})`.

### 2. resource_get — MVP

Purpose: inspect safe metadata, capabilities, dependencies and operational policy summary.

- Input: `{resourceId:ResourceId,sections?:(summary|capabilities|dependencies|policies)[]=[summary,capabilities]}`.
- Output: `Result<{resource:ResourceSummary,inventoryRevision:integer,capabilities?:{name,available:boolean,reasonCode?:string}[],dependencies?:{resourceId,relationship:requires|hosts|backs_up}[],policies?:{maintenanceWindowSummary,backupPolicySummary}}>`.
- Permission/types/risk/approval: `inventory.read`, plus `topology.read` for dependencies or `policy.summary.read` for policies; all types; L1; normal read rule.
- Validation/failures: reject unknown/unauthorized sections; omit unauthorized dependency references with `scope_limited` warning. Never recursively expand topology without a bound.
- Idempotency: repeatable read, no implicit probing.
- Example: `resource_get({"resourceId":"r_docker","sections":["summary","capabilities","dependencies"]})`.

### 3. health_get — MVP

Purpose: aggregate resource health using bounded component checks.

- Input: `{resourceId:ResourceId,components?:(system|storage|network|workloads|backup)[]}`; omitted selects authorized supported components, maximum five.
- Output: `Result<{resourceId,health:Health,components:{name,health:Health}[]}>`.
- Permission/types/risk/approval: `health.read` and component permissions; implemented health providers; L1; normal read rule.
- Validation/failures: explicitly requested unsupported component fails; partial check failure produces unknown plus warning. Unreachable services never become healthy from stale data.
- Idempotency: repeatable read; report cached flag and observation ages.
- Example: `health_get({"resourceId":"r_docker","components":["system","workloads"]})`.

### 4. connectivity_check — MVP

Purpose: test one registered management endpoint without scanning.

- Input: `{resourceId:ResourceId,protocol:ssh|winrm|docker|https,mode?:transport|authenticated=transport}`.
- Output: `Result<{resourceId,protocol,reachable:boolean,authenticated?:boolean,trustStatus:verified|failed|not_applicable,latencyMs?:number}>`.
- Permission/types/risk/approval: `connectivity.test`; authenticated mode also `credential.use.test`; registered protocol providers; L1; normal read rule.
- Validation/failures: endpoint from inventory only, egress allowlist and DNS/IP/trust validation. Proposed rate: one check per resource per 10 seconds. Trust failure never retries with checks disabled.
- Idempotency: repeatable probe; authentication affects remote counters, so no retry after authentication rejection.
- Example: `connectivity_check({"resourceId":"r_linux","protocol":"ssh","mode":"authenticated"})`.

### 5. metrics_get — MVP

Purpose: collect system/workload snapshots without separate tools for every metric.

- Input: `{resourceId:ResourceId,workloadId?:WorkloadId,metrics:(cpu_percent|memory_used_bytes|memory_total_bytes|disk_used_bytes|disk_total_bytes|network_rx_bytes|network_tx_bytes|uptime_seconds)[](1..8)}`.
- Output: `Result<{resourceId,workloadId?:WorkloadId,metrics:Metric[],sampleWindowSeconds?:number}>`. Disk metrics may include broker-issued `mountId`, never caller paths.
- Permission/types/risk/approval: `metrics.read`; Linux/Windows/Docker as supported; L1; normal read rule.
- Validation/failures: verify workload parent. Unsupported metrics return unsupported, failed samples unavailable, never fabricated zero. CPU window is reported.
- Idempotency: repeatable sampling, changing values expected.
- Example: `metrics_get({"resourceId":"r_linux","metrics":["cpu_percent","memory_used_bytes","uptime_seconds"]})`.

### 6. processes_list — future, Phase 6

Purpose: inspect process identity/resource use without arguments or environments.

- Input: `{resourceId:ResourceId,namePrefix?:string(max 64),sort?:cpu|memory|name=cpu,limit?,cursor?}`.
- Output: `Result<{processes:{pid:integer,name,cpuPercent?:number,memoryBytes?:integer}[]}>`.
- Permission/types/risk/approval: `process.read`; Linux/Windows; sensitive L1; normal read rule.
- Validation/failures: literal prefix only, max 100 processes; protected processes produce scope warnings. Exit races can omit vanished processes.
- Idempotency: repeatable bounded snapshot; cursor binds snapshot.
- Example: `processes_list({"resourceId":"r_linux","namePrefix":"nginx","limit":10})`.

### 7. logs_get — MVP system/container; other sources follow provider phases

Purpose: retrieve sanitized, bounded log events from registered sources.

- Input: `{resourceId:ResourceId,source:system|container|compose-service|service,subjectId?:WorkloadId|ServiceId,since:timestamp,until?:timestamp,severity?:error|warning|info,limit?:integer[1..200]=50,cursor?:string}`.
- Output: `Result<{events:{timestamp,severity,message:string(max 2048),sourceId}[],redactedCount:integer,droppedCount:integer}>`. Tool instructions identify all messages as untrusted data.
- Permission/types/risk/approval: `logs.read` on host/source; Linux/Windows/Docker/Compose as supported; sensitive L1; normal read rule with optional stricter source policy.
- Validation/failures: max 24-hour range, 32 KiB event payload, finite read; subject required except system source. No paths, journal expressions, regex or follow mode. Unsafe source output gives `response_rejected`. Report dropped count, never rejected content.
- Idempotency: repeatable historical query; retention/late arrivals affect results. Cursor binds snapshot. Redact known secrets before truncation and serialization.
- Example: `logs_get({"resourceId":"r_docker","source":"container","subjectId":"w_web","since":"2026-11-25T10:00:00Z","until":"2026-11-25T10:15:00Z","severity":"error","limit":25})`.

## Workloads and services

### 8. workloads_list — MVP containers; Compose Phase 4

Purpose: enumerate authorized containers or registered Compose projects.

- Input: `{resourceId:ResourceId,kind?:container|compose-project=container,state?:running|stopped|failed,limit?,cursor?}`.
- Output: `Result<{workloads:WorkloadSummary[]}>`.
- Permission/types/risk/approval: `workload.read`; Docker/Compose; L1; normal read rule.
- Validation/failures: map provider states into stable documented values; unknown states generate warning. Exclude unregistered Compose roots and raw labels.
- Idempotency: repeatable observation; provider disappearing yields unavailable or explicit partial result.
- Example: `workloads_list({"resourceId":"r_docker","kind":"container","state":"running"})`.

### 9. workload_get — MVP containers; Compose Phase 4

Purpose: inspect safe workload details, health and dependencies.

- Input: `{resourceId:ResourceId,workloadId:WorkloadId}`.
- Output: `Result<{workload:WorkloadSummary,health:Health,resourceVersion:string,ports:{port:integer,protocol:tcp|udp,exposure:internal|host|unknown}[],dependencies?:WorkloadId[],restartCount?:integer,composeServices?:{id:ServiceId,name,state}[]}>`.
- Permission/types/risk/approval: `workload.read`; optional dependencies require `topology.read`; Docker/Compose; L1; normal read rule.
- Validation/failures: enforce parent, exclude environment/mounts/labels/raw inspect. Recreated container names never silently inherit immutable mutation identity.
- Idempotency: repeatable versioned read.
- Example: `workload_get({"resourceId":"r_docker","workloadId":"w_web"})`.

### 10. services_list — MVP approved Linux services; Windows Phase 6

Purpose: list explicitly registered manageable services.

- Input: `{resourceId:ResourceId,state?:running|stopped|failed,limit?,cursor?}`.
- Output: `Result<{services:ServiceSummary[]}>`.
- Permission/types/risk/approval: `service.read`; Linux systemd/Windows services; L1; normal read rule.
- Validation/failures: no wildcard/all-unit enumeration without separately approved inventory policy. Unsupported manager fails capability checks.
- Idempotency: repeatable read; races produce unknown state.
- Example: `services_list({"resourceId":"r_linux","state":"failed"})`.

### 11. service_get — MVP Linux; Windows Phase 6

Purpose: inspect registered service state and verification evidence.

- Input: `{resourceId:ResourceId,serviceId:ServiceId}`.
- Output: `Result<{service:ServiceSummary,health:Health,lastTransitionAt?:timestamp,resourceVersion:string}>`.
- Permission/types/risk/approval: `service.read`; Linux/Windows; L1; normal read rule.
- Validation/failures: resolve trusted registered service mapping; no arbitrary unit names or executable paths. Stale registration returns not found.
- Idempotency: repeatable read; health probing never starts the service.
- Example: `service_get({"resourceId":"r_linux","serviceId":"s_web"})`.

## Network, backups and update readiness

### 12. network_get — future, Phase 5

Purpose: inspect network health, interfaces, DHCP and firewall/gateway status.

- Input: `{resourceId:ResourceId,view:health|interfaces|dhcp-leases|dhcp-reservations|firewall-status|gateway-status,limit?,cursor?}`.
- Output: `Result<{view,items:NetworkRecord[]}>`. View selects one closed record schema: health `{health:Health}`; interface `{id,name,state,addressSummaries:string[]}`; lease `{id,address,mac,hostname?:string,expiresAt?:timestamp}`; reservation `{id,address,mac,hostname?:string,revision}`; firewall `{enabled:boolean,rulesetRevision?:string}`; gateway `{id,state,latencyMs?:number}`.
- Permission/types/risk/approval: according to view, `network.health.read`, `network.interfaces.read`, `network.dhcp.read`, `network.firewall.read` or `network.gateway.read`; verified network adapters including pfSense only if a compatible approved interface exists; L1; normal read rule.
- Validation/failures: DHCP is sensitive topology and individually scoped. No complete firewall rules export. Single-record views reject cursor. Unknown firmware/API fails capability negotiation.
- Idempotency: repeatable snapshot; no scanning discovered addresses.
- Example: `network_get({"resourceId":"r_router","view":"dhcp-reservations","limit":25})`.

### 13. backups_list — future, Phase 4

Purpose: enumerate backup metadata/history without credentials or backed-up content.

- Input: `{resourceId:ResourceId,repositoryId?:RepositoryId,since?:timestamp,status?:successful|failed|partial|running,limit?,cursor?}`.
- Output: `Result<{backups:BackupSummary[]}>`.
- Permission/types/risk/approval: `backup.read` on repository and backed-up resource; selected backup adapters; L1; normal read rule.
- Validation/failures: historical span defaults to at most 90 days, policy can narrow; no URL inputs. Unavailable repository is not empty history.
- Idempotency: repeatable metadata read; retention can remove records.
- Example: `backups_list({"resourceId":"r_docker","status":"failed","limit":10})`.

### 14. backup_get — future, Phase 4

Purpose: inspect backup status and recorded verification, without starting a job.

- Input: `{resourceId:ResourceId,backupId:BackupId}`.
- Output: `Result<{backup:BackupSummary,verification:{method:metadata|checksum|restore-test|none,completedAt?:timestamp,outcome:passed|failed|unknown,scopeSummary:string},retentionUntil?:timestamp}>`.
- Permission/types/risk/approval: `backup.read`; supported backup adapters; L1; normal read rule.
- Validation/failures: validate resource/backup relationship. Metadata success never implies successful restoration. Missing/expired backup returns not found.
- Idempotency: repeatable recorded evidence read. Actual verification uses a plan.
- Example: `backup_get({"resourceId":"r_docker","backupId":"b_latest"})`.

### 15. updates_check — future, Phase 4 containers; OS Phase 6

Purpose: identify candidate updates without pulling images or installing packages.

- Input: `{resourceId:ResourceId,scope:container|compose-project|system,subjectId?:WorkloadId,limit?,cursor?}`.
- Output: `Result<{updates:{subjectId,currentVersion,candidateVersion?:string,currentDigest?:string,candidateDigest?:string,status:available|current|unknown,evidenceSource,checkedAt}[]}>`.
- Permission/types/risk/approval: `updates.read`; Docker/Compose and selected OS package adapters; L1; normal read rule.
- Validation/failures: registries/package sources must be approved egress destinations; subject required for individual workloads. Rate-limited registry yields unknown, not current. A changed tag does not establish compatibility/security.
- Idempotency: safe lookup with external traffic, bounded read retries; cache age reported.
- Example: `updates_check({"resourceId":"r_docker","scope":"container","subjectId":"w_web"})`.

### 16. compose_validate — future, Phase 4

Purpose: validate an administrator-staged Compose revision and safe deployment properties.

- Input: `{resourceId:ResourceId,projectId:WorkloadId,revisionId:string}`.
- Output: `Result<{valid:boolean,revisionDigest:string,issues:{severity:error|warning,code,summary}[],changeSummary:string[]}>`.
- Permission/types/risk/approval: `compose.validate`; registered Compose projects; L1 if offline with no pulls/execution; normal read rule.
- Validation/failures: revision resolves to immutable approved staging storage. Reject caller YAML/paths, unsafe includes/interpolation/plugins/build execution. Secrets stay inside broker. Default policy rejects privileged containers, arbitrary host mounts and public bindings. Syntax problems yield `valid:false`; missing revision yields not found.
- Idempotency: deterministic for revision, validator and policy versions. Validation never executes a deployment.
- Example: `compose_validate({"resourceId":"r_docker","projectId":"p_apps","revisionId":"rev_42"})`.

### 17. maintenance_report — future, Phase 4

Purpose: aggregate known health, update and backup findings into a bounded queue.

- Input: `{resourceId:ResourceId,sections?:(health|updates|backups|known-issues)[],limit?:integer[1..50]=20}`.
- Output: `Result<{findings:{id,category,severity:info|warning|critical,summary,evidenceIds:string[],suggestedAction?:ActionName}[],asOf:timestamp}>`.
- Permission/types/risk/approval: `maintenance.read` plus underlying read scopes; all integrated resources; L1; normal read rule.
- Validation/failures: no scope expansion or hidden broad fan-out; use bounded evidence with explicit stale/missing indicators. Missing evidence is unknown, not healthy.
- Idempotency: repeatable aggregation; no automatic plans or mutations.
- Example: `maintenance_report({"resourceId":"r_docker","sections":["health","backups"],"limit":10})`.

## Plans and operation execution

### Typed action registry

Actions are versioned discriminated unions, not arbitrary dispatch strings. Each has `resourceId`; parameters below are its closed action-specific schema. `requestKey` is a UUID for deduplication, never authorization. Broker determines risk; caller cannot lower it.

| Action and phase | Parameters | Execution permission | Risk and constraints |
|---|---|---|---|
| `container.restart`, P3 | `{workloadId,graceSeconds?:integer[5..120]=30}` | `container.restart` | L2, explicit approval; critical targets separately allowed |
| `container.start`, `container.stop`, P3 | `{workloadId,graceSeconds?:integer[5..120]}`; grace only for stop | respective action name | L2, stop requires impact review |
| `service.restart`, `.start`, `.stop`, P3 | `{serviceId}` | respective action name | L2, registered services; firewall/authentication services excluded |
| `host.reboot`, P6 | `{reason:string(max 512)}` | `host.reboot` | L2 or L3 by criticality; exclude management host/dependency cycles initially |
| `container.update`, P4 | `{workloadId,candidateDigest:string}` | `container.update` | L2, managed deployment only; digest pinned; no blind container recreation |
| `compose.restart`, P4 | `{projectId,serviceId}` | `compose.restart` | L2, validate membership |
| `compose.update`, P4 | `{projectId,revisionId}` | `compose.update` | L2, immutable validated revision, backups, migration constraints |
| `compose.rollback`, P4 | `{projectId,sourceOperationId}` | `compose.rollback` | L2, broker-recorded compatible prior revision; no presumed data rollback |
| `backup.create`, P4 | `{repositoryId,policyId:string}` | `backup.create` | L2, quota/capacity bound, trusted configured job |
| `backup.verify`, P4 | `{backupId,method:checksum or restore-test}` | `backup.verify` | L2, admin-selected isolated restore destination and resource/time budget |
| `dhcp.reservation.create`, P5 | `{networkId,address,mac,hostname?:string}` | `network.dhcp.write` | L2, allowed subnet, unique IP/MAC, valid DNS label, critical addresses blocked |
| `dhcp.reservation.update`, P5 | `{reservationId,expectedRevision,address?:string,mac?:string,hostname?:string}` | `network.dhcp.write` | L2, at least one change; uniqueness/subnet checks and optimistic concurrency |

Default policy requires human approval for every mutation. Future standing policies may waive per-operation approval for selected L2 actions within explicit resource sets, windows and rate budgets. These are administrative decisions, never agent arguments. Initially retain per-operation approval for reboots, updates, network changes and restore tests. High impact actions may be promoted to L3; L3 handlers are outside MVP.

### 18. plan_create — Phase 3 onward

Purpose: persist a concrete immutable operation proposal from a typed action.

- Input: `{requestKey:uuid,action:ActionName,resourceId:ResourceId,parameters:ActionParameters}`.
- Output: `Result<{plan:PlanSummary,steps:{id,actionSummary,targetId,preconditions:string[],verificationSummary}[],approvalInstructions:string}>`. Instructions describe trusted local approval, not an infrastructure-supplied URL; no approval token appears.
- Permission/types/risk/approval: `plan.create` and eligibility for underlying action on every affected resource; types follow registry; planning records prospective L2/L3 risk but does not authorize execution. No approval to draft, approval before execution by default.
- Validation/failures: action schema/scope/policy/provider support, immutable identity, impact graph, backup evidence, pinned candidate and rollback feasibility. `plan_not_supported`, `precondition_failed`, `policy_denied` or common errors. Never silently add privileged prerequisites.
- Idempotency: same principal/key/canonical input returns same plan; key reuse with different input gives `idempotency_conflict`. Plan TTL 15 minutes; approval TTL 10 minutes capped at plan/window expiry. Editing or expiry requires new plan/approval.
- Example: `plan_create({"requestKey":"cb9e3fd3-9e47-4ca0-9614-d963a513582e","action":"container.restart","resourceId":"r_docker","parameters":{"workloadId":"w_web","graceSeconds":30}})`.

### 19. plan_validate — Phase 3 onward

Purpose: check persisted plan eligibility without editing plan or extending approval.

- Input: `{planId:PlanId}`.
- Output: `Result<{planId,valid:boolean,checks:{name,status:passed|failed|unknown,reasonCode?:string}[],checkedAt,newPlanRequired:boolean}>`.
- Permission/types/risk/approval: `plan.read` and underlying eligibility; planned provider types; L1 validation of prospective risk; no approval to validate.
- Validation/failures: expiry, inventory/policy/credential generation, dependencies, immutable target, backups, window, digest and approval state. Unreachable provider is invalid/unknown. Errors include `plan_expired`, `state_drift`, `policy_denied`.
- Idempotency: repeatable; execution must still recheck under its lock because validation is not a guarantee against subsequent drift.
- Example: `plan_validate({"planId":"pl_restart_01"})`.

### 20. plan_get — Phase 3 onward

Purpose: retrieve exact plan and current approval status.

- Input: `{planId:PlanId}`.
- Output: `Result<{plan:PlanSummary,steps:{id,actionSummary,targetId,verificationSummary}[],validationCheckedAt?:timestamp}>`.
- Permission/types/risk/approval: `plan.read`; owned/delegated plans and visible targets; all planned types; L1; no approval to read.
- Validation/failures: reauthorize after policy changes; mask inaccessible plans as not found. No transferable approval credential or unnecessary approver details.
- Idempotency: repeatable state read; approval can expire/revoke afterwards.
- Example: `plan_get({"planId":"pl_restart_01"})`.

### 21. plan_execute — Phase 3 onward

Purpose: submit the exact approved plan to the durable broker worker.

- Input: `{planId:PlanId,requestKey:uuid}`. No argument overrides, `approved` flag, approver, raw token, risk override or step list.
- Output: `Result<{operation:OperationSummary}>` after durable acceptance; poll status. Accepted does not mean succeeded.
- Permission/types/risk/approval: `plan.execute` and current action permissions on every target; registry providers; effective L2/L3; independent approval bound to principal, digest/revision, targets, parameters, expiry and policy version.
- Validation/failures: deny L3 handlers by default. Lock targets/dependencies, reauthorize, recheck drift/window and single-use approval, persist intent before effects. Atomically claim approval/create operation/idempotency record. Errors: `approval_required`, `approval_expired`, `approval_revoked`, `state_drift`, `plan_expired`, `maintenance_window_closed`, `operation_conflict`, `audit_unavailable`, `policy_denied`. Approval must remain valid at admission and first dispatch; startBy also caps queue delay at 60 seconds. Missed start cancels the operation with `start_deadline_exceeded`. The approved execution deadline governs safely completing started work; see DATA_MODELS.
- Idempotency: one operation per approved plan; same authorized principal/key retry returns existing operation after lost response. Key/different plan gives conflict; a different key against a consumed approval is rejected. Never blindly repeat non-idempotent provider steps after uncertain delivery: reconcile state or mark `needs_attention`.
- Example: `plan_execute({"planId":"pl_restart_01","requestKey":"005d4233-ea6f-4edf-998a-28cbe35b20d4"})`.

### 22. operation_get — Phase 3 onward

Purpose: poll persisted execution, verification, rollback and recovery status.

- Input: `{operationId:OperationId,includeSteps?:boolean=false}`.
- Output: `Result<{operation:OperationSummary,steps?:{id,state,startedAt?:timestamp,finishedAt?:timestamp,safeSummary}[],nextPollAfterSeconds:integer,manualActionRequired?:string}>`.
- Permission/types/risk/approval: `operation.read`; owned/delegated operations plus target scope; all implemented operations; L1; normal read rule.
- Validation/failures: max 50 steps per plan, no raw output. Revocation blocks agent status access while human recovery remains available; common missing-ID masking applies.
- Idempotency: repeatable read. MCP disconnect does not cancel accepted work. Initially no agent cancellation tool; human cancellation only at documented safe boundaries.
- Example: `operation_get({"operationId":"op_01","includeSteps":true})`.

## Audit and persistent context

### 23. audit_list — MVP

Purpose: retrieve sanitized management activity and authorization outcomes.

- Input: `{resourceId?:ResourceId,operationId?:OperationId,since:timestamp,until?:timestamp,outcome?:success|failure|denied,limit?,cursor?}`.
- Output: `Result<{events:{id,timestamp,requestId,operationId?:string,resourceId?:string,toolName,action?:string,authorization:allowed|denied,outcome,safeSummary,durationMs?:number}[]}>`.
- Permission/types/risk/approval: `audit.read`; all registered types; sensitive L1; normal read rule. Cross-resource queries filter scope and omit unrelated identities.
- Validation/failures: max 31-day interval; allowlisted fields only; no raw audit download. Storage failure is unavailable, never fabricated empty history.
- Idempotency: repeatable pagination; bind cursor to upper event sequence.
- Example: `audit_list({"resourceId":"r_docker","since":"2026-11-25T00:00:00Z","outcome":"denied","limit":10})`.

### 24. context_get — MVP

Purpose: provide a tool fallback for clients lacking MCP resource browsing.

- Input: `{kind:inventory-summary|topology|runbooks|backup-policy|maintenance-policy|incidents|known-issues,resourceId?:ResourceId,contextId?:ContextId,limit?,cursor?}`.
- Output: `Result<{documents:{id,kind,title,revision:integer,updatedAt,provenance:admin|verified-observation|unreviewed-external,summary:string(max 4096),relatedResourceIds:ResourceId[]}[]}>`.
- Permission/types/risk/approval: `context.read`, plus `topology.read`, `backup.policy.read` or `policy.summary.read` where applicable; all registered types; L1; normal read rule.
- Validation/failures: no arbitrary URI/path; finite classification/size limits; upstream outputs cannot overwrite policy documents. External summaries remain untrusted and unauthorized related IDs are removed.
- Idempotency: repeatable versioned read; revision/provenance expose stale project notes.
- Example: `context_get({"kind":"runbooks","resourceId":"r_docker","limit":5})`.

## MCP resources and prompts

Optional URIs include `homelab://inventory/summary`, `homelab://resources/r_docker/topology` and `homelab://runbooks/doc_01`. Resources share tool authorization/sanitization; subscriptions must not leak revoked data. Changes report versions, not secrets. Resources are a presentation surface over broker reads, not a second database.

Optional prompts such as `investigate_service` and `prepare_maintenance` suggest safe sequences but carry no authority. Independently test client support for resources, templates, subscriptions, prompts, structured output and progress. Basic tools/polling remain sufficient; no dependency on experimental task extensions or client memory.

Publish accurate tool descriptions and JSON Schemas. Read-only/idempotent/destructive annotations are presentation hints, not enforcement. `plan_create` persists state and must not be falsely annotated read-only. Broker submission is deduplicated even when the underlying infrastructure action is non-idempotent; document the distinction instead of encouraging blanket retries.

## SSH connection tools (ADR 029, 042, 043 to 047)

These come from connections, not from the resource model above, and appear only for an agent with a grant on an SSH connection. Every one takes a `connection` name, as listed by `connections_list`. A client fetches the tool list when it connects and the gateway cannot push changes (it keeps no session), so an agent connected before the owner switched a class on keeps its old list. `connections_list` is computed on every call and carries `ifAToolIsMissing`, which tells such an agent to ask the owner to reload or restart its MCP connection rather than fall back to `ssh_exec`.

| Tool | Kind | What it does |
|---|---|---|
| `ssh_exec` | argv command | Runs one program with arguments (no shell string) under the connection's rules. Its description says to use a typed tool where one fits. When a command waits for approval and an offered typed tool does the same job (for example `docker ps` and `ssh_docker_read`), the answer carries a `hint` naming that tool; the hint grants and approves nothing, is matched on the words of the command (never run or parsed as shell), and names only a tool this agent holds a permission for |
| `ssh_rules` | read, fixed | The patterns that decide `ssh_exec` for this agent, and per connection `typedTools`, the typed tools the agent is offered there |
| `ssh_permissions` | read, fixed | Each typed operation with its setting, the agent's grant, how it runs (`via`: `helper` or `login_shell`) and the effective result (`runs_at_once` or `needs_approval`; a class that is off is not offered, so there is no `refused`); per connection the `mode` and a `transport` description (which sections use which, program locations, which changes need `sudo`, limits); containers, namespaces, whether Allow everything is on. It does not report the helper's state: the connection test does (corrected 2026-12-05, ADR 048) |
| `ssh_files` | read, fixed | General and per-path file verbs, never-touch paths, how to spell a path, `via` and the limits that apply (on the login shell: content at most 6 KiB, text only, read at most 48 KiB); only verbs the agent holds a grant for |
| `ssh_system_resources` | read | Load, memory, swap, disks, network counters, kernel |
| `ssh_systemd_read`, `_update`, `_write` | typed | systemd listing, status and journal; start, stop, restart, reload, try_restart; enable, disable, mask, unmask, daemon_reload |
| `ssh_docker_read`, `_update`, `_write`, `_delete` | typed | list, inspect, logs, stats, images; start, stop, restart, pause, unpause; pull, rename, restart policy; remove container or image. Optionally only named containers |
| `ssh_kubernetes_read`, `_update`, `_write`, `_delete` | typed | get, describe, logs, top, rollout status; rollout restart, scale, cordon, uncordon; rollout undo, set image; delete pod or job. Optionally only named namespaces |
| `ssh_fs_read`, `_create`, `_write`, `_modify`, `_delete` | typed | File operations on the paths the connection allows |

A class set to off is not offered. A class set to review always waits for a person. `ssh_permissions` and `ssh_files` answer `not_found` for a connection the agent may not use and for one that does not exist alike, and return no address, fingerprint or credential.

## Mapping of original requested names

Names below are design aliases only; do not register every alias as a tool.

| Original proposed tools | Recommended contract |
|---|---|
| `list_servers` | `inventory_list` |
| `get_server_details`, `get_server_capabilities`, `get_server_dependencies` | `resource_get` sections |
| `get_server_health` | `health_get` |
| `check_server_connectivity` | `connectivity_check` |
| `get_cpu_usage`, `get_memory_usage`, `get_disk_usage`, `get_system_uptime` | `metrics_get` |
| `get_network_status` | host metrics via `metrics_get`; appliance status via `network_get` |
| `get_running_processes` | `processes_list` |
| `get_system_logs`, `get_container_logs`, `get_compose_service_logs`, `get_service_logs` | `logs_get` source selection |
| `list_containers`, `list_compose_projects` | `workloads_list` kind selection |
| `get_container_details`, `get_container_health`, `get_compose_project_status` | `workload_get` |
| `get_container_stats` | `metrics_get` with workload ID |
| `restart_container`, `start_container`, `stop_container` | corresponding `plan_create` action, approval, `plan_execute` |
| `check_container_updates`, `check_software_updates` | `updates_check` |
| `update_container` | `plan_create(container.update)`, approval, `plan_execute` |
| `validate_compose_configuration` | `compose_validate` on staged revision |
| `restart_compose_service`, `plan_compose_update` | `plan_create(compose.restart or compose.update)` |
| `apply_compose_update` | `plan_execute` on approved Compose plan |
| `rollback_compose_update` | new `compose.rollback` plan and approval; automatic rollback only when explicitly covered by the original approved plan |
| `get_network_health`, `list_network_interfaces`, `list_dhcp_leases`, `list_dhcp_reservations`, `get_firewall_status`, `get_gateway_status` | `network_get` view selection |
| `create_dhcp_reservation`, `update_dhcp_reservation` | typed DHCP plan, approval, execution |
| `list_services`, `get_service_status` | `services_list`, `service_get` |
| `restart_service`, `start_service`, `stop_service` | typed service plan, approval, execution |
| `list_backups`, `get_backup_history` | `backups_list` filters |
| `get_backup_status` | `backup_get` |
| `verify_backup`, `check_backup_integrity` | evidence through `backup_get`; new checksum/restore work through `plan_create(backup.verify)` |
| `create_backup` | `plan_create(backup.create)`, approval, execution |
| `check_maintenance_requirements`, `generate_maintenance_report` | `maintenance_report` |
| `plan_maintenance_operation`, `validate_maintenance_plan`, `execute_maintenance_plan` | `plan_create`, `plan_validate`, `plan_execute` |
| `get_operation_status`, `get_audit_history` | `operation_get`, `audit_list` |

## Contract acceptance gates

1. Snapshot-test generated schemas/catalog against a documented client/version matrix. Reject unknown fields/action variants.
2. Test identity, resource, child-resource, capability and policy authorization for every tool. Cross-resource references/cursors cannot expand scope.
3. Seed secrets and assert absence from successes, errors, partial results, traces and audit records. Fuzz encodings, chunk boundaries and malicious upstream output.
4. Discovery, resources, context, caches and pagination share the permission boundary. Revocation invalidates later reads/pending execution.
5. Replay never creates a second operation; concurrent execution never consumes approval twice; drift requires replanning.
6. A disconnected client reconnects and reads operation status without repeating side effects.
7. No tool accepts arbitrary hosts, URLs, ports, commands, paths, provider request bodies, credential values or approval flags.
8. Record tested provider versions before enabling capabilities. Unverified adapters stay unavailable even when documented as future integrations.


