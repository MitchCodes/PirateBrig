# Requirements and acceptance traceability

All MUST statements below are proposed product requirements. They become implementation scope only upon approval. Examples of infrastructure in the brief are illustrative, not discovered assets.

## Functional requirements

| ID | Requirement | First phase | Acceptance / owning document |
|---|---|---|---|
| F01 | Register, validate, query, version, import/export and back up inventory | 1 | Invalid references rejected transactionally; export contains no secrets; DATA_MODELS |
| F02 | Discover capabilities on explicitly registered endpoints | 2 | No packets to unregistered addresses; evidence has time/version; PROVIDERS |
| F03 | Observe Linux CPU, memory, disks, uptime, network and selected services | 2 | Typed bounded values, units and partial failures; TOOL_CATALOG |
| F04 | Observe Docker containers, health, stats and sanitized logs | 2 | Environment/mount secrets omitted; unknown versions fail closed for unsupported features |
| F05 | Plan and apply controlled restarts with verification | 3 | Unapproved, expired or changed plan cannot run; ARCHITECTURE |
| F06 | Persist operations and recover after client/service loss | 3 | No blind duplicate writes on crash/retry; DATA_MODELS |
| F07 | Plan Compose updates by immutable image digest | 4 | Drift, backup, health and rollback gates demonstrated |
| F08 | Integrate one actual backup provider with history and validation | 4 | Distinguish job success, integrity and tested restore |
| F09 | Read network status and manage approved DHCP reservations | 5 | Exact edition/version/API verified; out-of-band recovery documented |
| F10 | Add Windows/virtualization/storage/KVM/HA providers as needed | 6 | Per-provider capability and permission contract tests |
| F11 | Maintain resource-backed context with a tool fallback | 2 | Version/time/provenance and permission filtering on every response |
| F12 | Local human administrative utility | 1/3 | Secret entry separate from agent; later approvals use separate identity |
| F13 | Scheduled bounded observations and reports | 7 | No AI required for monitoring; no implied standing write authorization |

## Security and reliability requirements

| ID | Requirement | Acceptance |
|---|---|---|
| S01 | Credential material only resolved inside broker/provider boundary | Canary secret tests pass across success, errors, traces, logs and exports |
| S02 | Deny by default, explicit deny wins; filter inventory as well as operations | Exhaustive permission matrix, no cross-target object access |
| S03 | Authenticate broker callers independently of tool arguments | Forged client/project/user/approved fields cannot change authority |
| S04 | Significant writes require exact, expiring human approval | Approval tamper/replay/concurrency tests fail closed |
| S05 | No credential-read, arbitrary shell, URL fetch or destructive default tools | Catalog/schema review and negative contract tests |
| S06 | TLS verification and SSH host verification mandatory | Wrong CA/name/key produces refusal, no auto-trust fallback |
| S07 | Validate arguments, targets, paths, response sizes and outbound destinations | Injection, traversal, SSRF, redirects, DNS and decompression tests |
| S08 | Durable sanitized audit before external writes | Storage unavailable prevents new writes; recovery records outcomes |
| S09 | Agent cannot modify installed broker binaries/config, policies, secret store or approval channel | OS identity/ACL integration tests under actual service accounts |
| S10 | Emergency revoke affects pending and future work | Denial immediately on next authorization check; in-flight handling explicit |
| R01 | Bounded request duration, concurrency, output and retries | Fault/load tests; no unbounded queue or memory growth |
| R02 | No automatic retry of ambiguous writes | Lost response yields reconciliation/unknown, not a duplicate restart |
| R03 | Conflicting operations serialized and drift detected | Parallel plan/apply tests and external-change injection |
| R04 | Durable worker independent of AI session | Client disconnect does not abandon accepted operation; restart recovers journal |
| R05 | Backups and restore protect database and secrets separately | Synthetic full recovery exercise from independently stored material |

## Proposed initial limits and service goals

These are acceptance targets, not measured claims. Size for up to 25 registered servers and 250 child resources. List page default 25, maximum 100; log events default 50, maximum 200 and 32 KiB after UTF-8 encoding; general result maximum 64 KiB. Reject/trim oversized individual fields before serialization. Provider response processing must be bounded before redaction too. These limits match the tool catalog; a resource-specific policy may narrow them.

Local cached inventory p95 under 250 ms and cached health under 500 ms on the agreed test host. Fresh observation deadline 15 seconds, connection deadline 5 seconds; slower provider operations use an operation ID. At most 8 simultaneous outbound reads globally, 2 per host, 1 write per affected lock domain; queue capped at 100. Set health cache TTL initially 30 seconds and label stale data. Revisit after measured phase-2 load tests.

Use UTC timestamps in persistence and explicit timezone IDs in schedules; render human maintenance windows in America/New_York unless configured otherwise. Daylight-saving gaps/ambiguities must resolve conservatively, not authorize extra time. No high availability or enterprise SLA in MVP.

## Coverage of the original brief

Sections 1–2: OVERVIEW, RESEARCH, RESEARCH_TECHNOLOGY, PROVIDERS. Section 3: SECURITY, THREAT_MODEL, CREDENTIAL_MANAGEMENT. Sections 4–5: ARCHITECTURE, DATA_MODELS. Sections 6–7: TOOL_CATALOG, ARCHITECTURE context section. Sections 8–10: ARCHITECTURE execution/reliability and SECURITY audit. Sections 11–12: DEPLOYMENT. Section 13: TESTING_STRATEGY. Sections 14–17: IMPLEMENTATION_PLAN, DECISIONS and root AGENTS. Every implementation ticket must link applicable requirement IDs and tests.
