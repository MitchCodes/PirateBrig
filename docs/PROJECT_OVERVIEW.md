# Homelab Management MCP — planning package

Status: architecture approved 2026-11-25 (see DECISIONS). An implementation exists and is tested on synthetic fixtures only; see [STATUS](STATUS.md) for exactly what is built, what is unproven and what is waiting on the owner. Research date: 2026-11-25 (America/New_York). Nothing is installed as a service and no real infrastructure has been contacted.

## Recommendation

Build a small .NET modular management service with a separate local MCP adapter. Start with Codex/local desktop execution, a Windows service running under a dedicated non-administrator identity, Windows protected credential storage under that identity, and a broker-owned SQLite database. The adapter holds no infrastructure credentials. Use authenticated, access-controlled local IPC; do not open a management listener to the internet.

Deliver a read-only Linux/Docker MVP first. Add controlled restarts only after a separate human approval channel, durable operation journal, and recovery tests work. Keep updates, Compose rollout, backups and network changes in later phases. Do not implement arbitrary remote command tools or credential retrieval tools.

This recommendation assumes Windows is the preferred initial management host, inferred from the workspace, not from discovered infrastructure. A dedicated Linux management host is a viable alternative if always-on operation or stronger separation is needed.

## Read this package

| Document | Purpose |
|---|---|
| [RESEARCH](RESEARCH.md) | Verified client/protocol facts, compatibility gaps, sources and validation gates |
| [RESEARCH_TECHNOLOGY](RESEARCH_TECHNOLOGY.md) | .NET and dependency comparisons |
| [REQUIREMENTS](REQUIREMENTS.md) | Scope, measurable requirements and traceability |
| [ARCHITECTURE](ARCHITECTURE.md) | Components, trust boundaries, sequences and operational behavior |
| [SECURITY](SECURITY.md) | Enforced policy, approvals, validation, audit and redaction |
| [THREAT_MODEL](THREAT_MODEL.md) | Threats, mitigations, tests and residual risks |
| [CREDENTIAL_MANAGEMENT](CREDENTIAL_MANAGEMENT.md) | Secret store selection, isolation and lifecycle |
| [MCP_TOOL_CATALOG](MCP_TOOL_CATALOG.md) | Tool contracts, permissions and examples |
| [INFRASTRUCTURE_PROVIDERS](INFRASTRUCTURE_PROVIDERS.md) | Potential integrations and version constraints |
| [DATA_MODELS](DATA_MODELS.md) | Inventory, policies, operations and persistence |
| [DEPLOYMENT](DEPLOYMENT.md) | Deployment alternatives, installation and administration |
| [TESTING_STRATEGY](TESTING_STRATEGY.md) | Security, protocol, provider and recovery acceptance tests |
| [IMPLEMENTATION_PLAN](IMPLEMENTATION_PLAN.md) | Phases, prioritized backlog and completion gates |
| [DECISIONS](DECISIONS.md) | ADRs, approval record and consolidated questions |
| [COMPATIBILITY](COMPATIBILITY.md) | Pinned versions and client compatibility results (B01) |
| [GETTING_STARTED](GETTING_STARTED.md) | Guided development setup with the local setup site |
| [STATUS](STATUS.md) | What is implemented, test results, gaps and owner-gated work |
| [TARGET_HELPER](TARGET_HELPER.md) | Target-side helper contract, review and manual installation |
| [Root agent guidance](../AGENTS.md) | Guardrails for the next implementation session |

## Evidence labels

- **Verified:** supported by a cited official source read during this research. This is documentation verification, not a successful test against your account or homelab.
- **Recommendation:** proposed engineering choice; not an existing feature or approved decision.
- **Assumption:** working premise requiring user confirmation.
- **Unverified:** source or actual-version behavior is insufficiently established; block the dependent feature until tested.
- **Approval required:** architecture or scope decision listed in DECISIONS. Approval of the plan will not authorize live infrastructure changes.

## MVP and boundaries

MVP = phases 0–2: authenticated local client, registered inventory, deny-by-default access, isolated credential resolution, bounded Linux health and Docker observations, sanitized logs where explicitly enabled, audit history and health checks. Baseline scope: one management instance, one human owner, one agent principal, one explicitly registered Linux/Docker test host. Exact owned infrastructure remains unknown.

Phase 3 is a separate controlled-maintenance milestone. Later capabilities include provider-specific backups, Compose updates, network administration, VM/storage providers and scheduled observations. No automatic broad network discovery, unrestricted shell, public listener, dynamic executable plugin loading, Kubernetes, distributed database, or autonomous destructive maintenance in the MVP.

## Important limits

Local execution does not mean local inference: information returned to a hosted AI may leave the homelab. Logs are optional and sensitive. The application can keep managed credentials out of its designed output paths, but cannot mathematically guarantee detection of every unknown secret embedded in arbitrary logs. Strict deployments should disable free-form logs.

The architecture does not protect against an administrator compromising the broker host. A human approval CLI under the same unrestricted identity as the agent is also not a security boundary. Phase 3 requires a distinct approver identity unavailable to the agent, or an independent device/authenticator with a verified approval interaction.

The current official docs describe local MCP and private tunnel options, but do not establish that the user's exact Plus account, Work mode, and existing Homelab Maintenance project share identical capabilities. Phase 0 retains an explicit compatibility gate and uses local Codex as the practical baseline; see RESEARCH.
