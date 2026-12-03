# Data models and persistence

Status: design contracts, not generated code or migrations. Use broker-owned SQLite as the authority; JSON is a versioned import/export format, not a second live database. Secret values remain in the credential provider; SQLite holds opaque references and lifecycle metadata only.

## Inventory entities

| Entity | Required fields / constraints |
|---|---|
| Resource | Immutable opaque ID, displayName, kind, description, environment, criticality, enabled, revision, createdAt/updatedAt; optional OS, location, tags and allowlisted metadata |
| Endpoint | ID, resourceId, protocol enum, hostname, approved addresses/CIDRs, port, TLS/SSH trustProfileId, providerId, expected identity; credentials never embedded in URL |
| CredentialBinding | Resource/endpoint, purpose enum (observe/operate/backup), opaque credentialRef, generation, status, expiry; multiple bindings allowed, deterministic action-to-binding mapping |
| TrustProfile | Expected SSH fingerprints or CA/certificate identity policy, verification provenance and dates; trust changes admin-only |
| CapabilityObservation | Resource, capability/action, provider/version, observedAt, expiresAt, supported/unsupported/unknown, bounded evidence; cannot grant permissions |
| Dependency | From/to IDs, type (requires/hosts/network/storage/backup), impact criticality, provenance, reviewedAt; validate missing IDs and forbidden cycles for execution ordering |
| MaintenanceWindow | Resource/policy IDs, timezone ID, weekday/time ranges, exclusions, maxDuration; no implicit always-open window |
| BackupPolicy | Resource, provider/repository ID, required freshness, retention owner, verification level, restore runbook reference; no repository keys/passwords |
| Policy | Version, principal selector, action enum, target/child selectors, allow/deny, limits, required approval, allowed window, enabled; explicit deny wins |
| Principal | Immutable ID, authenticated binding (OS SID or later issuer+subject), status, policy refs, revocation generation; never caller-defined identity |

Use ISO-8601 UTC times, invariant numeric formats and explicit units. IDs are opaque and validated, not arbitrary hostnames. Endpoint names and tags may be sensitive despite not being secrets. Resource export profiles can omit addresses/credential refs for sharing with a project.

Illustrative non-secret import (not deployed configuration):

```json
{
  "schemaVersion": 1,
  "resources": [{
    "id": "lab-linux-01",
    "displayName": "Example Linux host",
    "kind": "linux",
    "enabled": false,
    "criticality": "normal",
    "environment": "lab",
    "tags": ["docker"],
    "endpoints": [{
      "id": "lab-linux-01-ssh",
      "protocol": "ssh",
      "hostname": "host.example.invalid",
      "approvedAddresses": ["192.0.2.10"],
      "port": 22,
      "trustProfileId": "example-host-pin",
      "providerId": "ssh"
    }],
    "credentialBindings": [{"purpose": "observe", "credentialRef": "cred-example", "generation": 1}],
    "requestedCapabilities": ["system.health", "docker.observe"]
  }]
}
```

Documentation IP and invalid domain prevent this example from being treated as actual inventory. Import rejects unresolved trust profiles/credentials before enablement. Requested capabilities are desired support, not observed proof or policy grants.

## Operation entities

| Entity | Fields / invariants |
|---|---|
| Plan | ID, revision, schemaVersion, requesterPrincipalId, action, target/child IDs, canonical typed arguments, handlerVersion, expected-state fingerprint, inventory/policy/binding generations, dependency/lock set, risk, steps, backup prerequisites, verification, compensation, window, expiry, startBy, maxDurationSeconds, digest, status |
| PlanStep | Stable step ID/order, provider action enum, target, typed input, timeout, expected pre/postconditions, safe retry classification, optional provider task ID |
| Approval | ID, planId+revision+digest, approver identity, requester binding, issuedAt/expiresAt, nonce, status, consumedByOperationId; unique consumption |
| IdempotencyRecord | Principal ID, tool name, request key, canonical request digest, result kind/ID, createdAt, retainUntil; unique `(principal, tool, requestKey)`; atomically committed with created Plan/Operation |
| Operation | ID, plan reference, principal, idempotency record reference, state, acceptedAt, startBy, startedAt, deadlineAt, completedAt, current step, reconciliation status, last error code; unique consumed approval/plan revision |
| StepAttempt | Operation/step/attempt, intentAt, dispatchedAt if known, provider job handle, observed result, verification, compensation outcome; never erase prior attempts |
| ResourceLock | Lock domain, operationId, owner instance, acquiredAt, heartbeat; single active broker in MVP |
| AuditEvent | Sequence/ID, time, identity, action, target, sanitized args/digest, authorization/approval, outcome/duration, verification/rollback; optional previous-hash for anchored integrity |
| Observation | Resource, typed sample, observedAt, collectedAt, expiresAt, status, provider version, provenance and partial-error list |
| ContextRecord | Kind (runbook/incident/knownIssue/policy summary), reviewed text, owner, revision, provenance, review time, visibility policy, links |

Canonical JSON serialization must be deterministic (field order, Unicode/number handling defined), reject duplicate properties, and never accept a client-supplied digest as proof. Use a standard cryptographic hash over the canonical broker-produced plan. Approval records live in protected storage; a hash by itself is not a signature or authorization.

Canonical closed vocabularies: resource criticality `low|normal|high|critical`; plan state `planned|awaiting_approval|approved|rejected|expired|drifted|consumed`; operation state `queued|running|verifying|succeeded|failed|rolling_back|rolled_back|rollback_failed|cancelled|needs_attention`; verification `not_started|running|passed|failed|unknown`; rollback `not_required|not_started|running|succeeded|failed|unsafe`. Steps use `pending|intent_recorded|dispatched|verifying|succeeded|failed|compensating|compensated|needs_attention|skipped`. Tool projections preserve these meanings. Provider-native error codes/states are internal and mapped to the catalog's stable outward vocabulary.

Plan TTL defaults to 15 minutes from creation. Approval TTL is 10 minutes from issue, capped at plan expiry and the permitted window end. Cursor TTL is independently 15 minutes. None of these expirations is extended by polling or validation.

## Transactions and recovery

Inventory edit uses expected revision and a transaction; save a revision diff and audit event together. Plan publication is immutable; approval references exactly one revision. Plan creation atomically inserts its idempotency record with the plan and audit. Execution acceptance atomically validates current approval state, reserves the `(principal, tool, requestKey)`, consumes approval, creates queued operation and records audit. A repeated key with the same request returns the original result after current read authorization; a changed request returns conflict. Retain records for at least 90 days and never purge records for nonterminal work. An expired plan/consumed approval is never re-executed when a deduplication record ages out; a fresh change requires a fresh approved plan.

Plan `startBy` defaults to its expiry and is shown in the canonical approval. At acceptance, operation `startBy` is the earliest of plan startBy, approval expiry, maintenance-window latest safe start, and acceptedAt plus 60 seconds (initial maximum queue delay). The worker reauthorizes and checks this deadline immediately before first dispatch, including after restart. Missed start means terminal `cancelled` with reason `start_deadline_exceeded`; consumed approval remains consumed and a new plan/approval is needed. Set deadlineAt on first start to startedAt plus approved maxDurationSeconds, bounded by the window unless the exact plan explicitly permits safe completion beyond it. Recovery cannot extend either deadline; reconcile already-dispatched work even when expired and do not blindly kill a remote action.

External actions are outside database transactions. Durable intent precedes dispatch. Startup inspects all nonterminal operations; queue records may resume, dispatched steps must reconcile first. Never infer success from lack of an error record. Retain provider task IDs and immutable target IDs for reconciliation. If the DB is unavailable, new writes are refused.

SQLite foreign keys enabled, migrations versioned and transactional where supported, WAL on a local filesystem, bounded busy timeout and one application writer. Do not place the live database on an SMB/NFS share. Use the database backup API or a quiesced consistent snapshot; copying a live file while ignoring WAL is not the backup strategy. Keep schema migrations backward-compatible for a release where feasible; irreversible migration requires preflight backup and an explicit restore path.

## Administration and lifecycle

Create/update through the admin CLI; validate schema, cross-references, destination policy, supported kinds and duplicate identities before committing. Import produces a sanitized diff and explicit add/change/remove set; it cannot silently overwrite policy, trust pins or secret references. Deleting an inventory record should normally disable/archive it and preserve operation/audit references.

Export supports full admin backup metadata and restricted agent context profiles. Version exports with schemaVersion, revision and generatedAt; human-reviewed non-secret exports may be committed to private Git. Actual credential files/database/logs are excluded from Git. Restore uses a validation-only mode, verifies schema/trust/key recovery and keeps writes disabled until an admin re-enables principals. Approvals from a backup are invalidated; queued/running operations require reconciliation.

Daily proposed state backup, monthly synthetic restore drill, encrypted off-host copy and separately secured credential recovery material. Exact RPO/RTO depend on chosen host/storage; provisional targets are 24-hour state RPO and 4-hour recovery for a personal deployment, to be accepted by the user.
