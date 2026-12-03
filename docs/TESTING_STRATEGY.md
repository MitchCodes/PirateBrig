# Testing strategy

Status: future implementation plan. No application tests have been run because no application exists. Planning verification consists of document coverage, internal consistency and link checks.

## Test isolation

Automated tests MUST NOT target real homelab infrastructure. Unit tests use fake providers/clocks. Integration jobs use temporary SQLite and disposable SSH/HTTP/Docker fixtures with synthetic data. Network access is limited to fixture addresses; production credential providers/references are rejected by test configuration. Never inherit the developer's Docker context, SSH agent, home directory, kubeconfig, cloud credentials or production environment variables.

Testcontainers may require a powerful Docker daemon. Run it on an isolated development/CI host, never the production homelab daemon. Pin image digests; provision test-only credentials in memory/ephemeral storage and destroy fixture environments afterward. Windows service identity/ACL/DPAPI tests require a disposable Windows VM or isolated test machine, not mocked claims of isolation.

## Coverage matrix

| Suite | Cases | Pass condition |
|---|---|---|
| Domain unit | Policy deny precedence, risk escalation, inventory validation, dependency ordering, maintenance windows, plan hashing | Deterministic fake-clock cases cover each allowed/denied branch |
| Persistence | FK/revision conflicts, migrations, atomic approval consumption, journal transitions, backup restore | Reopen DB preserves invariants; crash causes no partial approval/queue transaction |
| MCP compatibility | Discovery, tool schema, structured result/error rendering, pagination, limits, reconnect, cancellation | Recorded client/SDK/protocol matrix passes; unsupported features disabled |
| Credential provider | Wrong identity/profile, missing/expired/revoked credential, rotation/session invalidation, recovery | Agent cannot decrypt/read; broker restart works; errors sanitized |
| Authorization | Every tool x principal x target x child x action; guessed IDs/cursors/cache keys | No policy bypass via alternate tool, resource, context or cache |
| Approvals | Forgery, changed plan, wrong principal, expiry, revocation, replay and simultaneous apply | Zero unauthorized operations; at most one accepted execution per approval |
| Input validation | Unknown JSON fields, duplicate keys, deep arrays, large strings, enum abuse, invalid dates | Rejected before any provider side effect and within resource budgets |
| Command/path safety | Shell metacharacters, option injection, Unicode, traversal, symlink/reparse races | No command/path outside registered action/roots; fixture proof |
| Network security | Wrong TLS cert/name, unknown SSH key, redirect, DNS rebind, IPv6, metadata IP, proxy bypass | No credential sent to untrusted/unauthorized endpoint |
| Redaction | Known canary variants, split chunks, headers, PEM, auth cookies, error paths, raw inspect/env | No canary in any released/persisted diagnostic sink; prohibited fields absent |
| Provider contracts | Supported version/edition fixtures, permission failure, missing fields, malformed response, remote job ID | Accurate supported/unknown/error states; no fabricated success |
| Reliability | Timeouts, disconnect before/after dispatch, retry budgets, partial observations, queue pressure | Bounded resources; no blind mutation retry; status remains recoverable |
| Concurrency | Same target, shared dependency, conflicting plan, external drift, worker restart | Correct locking/version checks; no overlapping incompatible writes |
| Recovery | Kill broker at each step boundary; reboot host; DB/disk failure; verification/rollback failure | Reconcile or needs_attention; no double dispatch on uncertain effect |
| End-to-end | Synthetic list/health/log flow; plan/human approve/execute/verify/reconnect | Full audit chain, expected effect once, status visible after reconnect |
| Deployment | Clean install, upgrade, incompatible migration, uninstall, service ACL/config tamper | Secrets preserved appropriately, rollback documented, no writable broker code |

## Secret containment acceptance protocol

Generate distinct test markers for password, token, private-key body, cookie and header. Inject them into successful provider responses, malformed responses, nested objects, stderr, exceptions, redirects, SDK diagnostics, audit argument candidates, background jobs and retries. Include supported encoded/escaped variants and split tokens across read chunks. Inspect MCP stdout/structured responses, adapter stderr, broker logs, trace/metric exports, audit tables, context exports and error responses.

Pass only if markers and forbidden fields are absent, redaction/drop metadata is correct, and safe useful fields remain available. Tests must not print discovered marker-bearing failures to ordinary CI logs: report sink/field/test ID. No snapshot of raw secrets in the repository. Strict-output mode must never return free-form messages from unapproved sources. Fuzzing expands confidence but does not establish absence of all unknown secrets.

## Maintenance failure matrix

| Failure point | Required durable state and recovery |
|---|---|
| Before approval | No effects; plan can expire |
| During approval acceptance transaction | Entire operation queued once or nothing consumed |
| After step intent, before known dispatch | Reconcile; do not assume send did not occur |
| Remote action succeeds, response lost | Query task/state; never repeat restart automatically |
| Verification fails | Execute only preapproved compatible compensation or stop for human |
| Compensation fails | `rollback_failed` plus safe recovery instructions; never report restored |
| Client disconnects | Worker continues accepted plan within constraints; poll later |
| Broker restarts | Reconcile unfinished journal before accepting conflicting work |
| Queued operation misses startBy, including host downtime | Cancel without side effects; consumed approval is not reusable; new plan/approval required |
| Credential revoked midway | Stop new steps; settle already sent action safely and audit |
| Window closes / clock uncertain | No new unsafe step; follow predeclared safe-completion policy |
| Audit storage full after effect | Retain prior intent; readiness fails; require reconciliation |

## Release gates

Each phase adds tests alongside behavior; do not defer authorization/redaction tests to the end. Security-critical paths require all relevant negative tests and review, not a line-coverage percentage alone. Require clean build, unit/integration/security suites, dependency vulnerability review, schema/contract changes reviewed and migration/recovery checks for state changes. A suspected credential leak blocks release until reproduced/fixed and all affected sinks retested.

Measure stated performance targets with fixture inventory of 25 servers/250 child resources, bounded malicious output and one unavailable host. Demonstrate a bad host cannot starve others and memory/queue size stabilize. Run target-platform tests before claiming Windows/Linux support.

Manual pilot is a separate explicitly authorized activity after automated gates: one registered disposable or noncritical real host, observer credentials first, review returned data, then an independently approved single restart. Do not ship CI tests with production endpoint lists. No network/firewall/storage destruction is needed to prove the MVP.
