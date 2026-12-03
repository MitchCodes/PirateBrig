# Technology research

Research date: 2026-11-25. This document distinguishes documented capabilities from recommendations. Package compatibility must be locked and tested during approved implementation; a project README is not evidence of compatibility with an arbitrary installed appliance version.

## Runtime and libraries

| Area | Verified evidence | Recommendation and qualification |
|---|---|---|
| Runtime | Microsoft's current support table lists .NET 10 as LTS, ending 2028-11-14; .NET 8 and 9 ended 2026-11-10. .NET 11 is STS. [Support policy](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core), [lifecycle](https://learn.microsoft.com/en-us/lifecycle/products/microsoft-net-and-net-core) | Target `net10.0`; install the current servicing release at implementation time. Pin SDK feature band with approved roll-forward policy. Do not start on .NET 8 merely because older tutorials use it. |
| MCP | The official SDK is maintained with Microsoft and offers core, hosting and ASP.NET Core packages. [Repository](https://github.com/modelcontextprotocol/csharp-sdk), [releases](https://github.com/modelcontextprotocol/csharp-sdk/releases) | Use `ModelContextProtocol` for stdio adapter; add `ModelContextProtocol.AspNetCore` only for an approved HTTP deployment. Pin a stable release after a client compatibility spike. Avoid hand-written JSON-RPC. |
| Hosting | Generic Host provides dependency injection, configuration, logging and hosted services. [Worker services](https://learn.microsoft.com/en-us/dotnet/core/extensions/workers) | Built-in DI, options validated at startup, `BackgroundService` for a durable operation worker. No custom service locator or dependency injection framework. |
| SSH | SSH.NET supports SSH/SFTP and key authentication. [Maintainer repository](https://github.com/sshnet/SSH.NET) | Preferred managed library for typed collectors; explicitly reject unknown/mismatched host keys. Test cancellation, algorithms and key formats. Never assume an agent integration or secure host-key default without checking pinned-version behavior. |
| Docker | Docker.DotNet is a C# Engine API client. [Maintainer repository](https://github.com/dotnet/Docker.DotNet) | Candidate, not a mandatory dependency. Test API negotiation against actual supported Engine versions. A small typed `HttpClient` client for the required endpoint subset is an alternative if SDK compatibility/maintenance is insufficient. Neither supplies Compose orchestration guarantees. |
| Persistence | Microsoft.Data.Sqlite is a standalone ADO.NET provider. [Documentation](https://learn.microsoft.com/en-us/dotnet/standard/data/sqlite/) | SQLite with parameterized SQL and explicit migrations for inventory, plans, approvals, operation journal and audit. Avoid EF Core initially unless mappings become demonstrably costly. No distributed database or message broker. |
| Diagnostics | Serilog supports structured properties and configurable sinks. [Project](https://serilog.net/) | Use `ILogger` abstraction with Serilog JSON rolling files in broker; stdio adapter logs to stderr only. Allowlist event fields; never destructure credential/provider response objects. Audit records remain separate from debug logs. |
| Telemetry | OpenTelemetry .NET supports standard telemetry instrumentation. [Documentation](https://opentelemetry.io/docs/languages/dotnet/) | Built-in Activity/Meter instrumentation; optional OTLP exporter later. Do not require a collector for MVP or export infrastructure identifiers/secrets by default. |
| Resilience | Microsoft.Extensions.Http.Resilience builds on Polly. [Documentation](https://learn.microsoft.com/en-us/dotnet/core/resilience/http-resilience) | Use one reviewed resilience pipeline per provider; explicitly disable mutation retries. Retry bounded reads with jitter, deadlines and circuit breakers. Do not apply default retry behavior blindly to all HTTP verbs. |
| Testing | xUnit v3 supports modern .NET; Testcontainers supports disposable integration dependencies. [xUnit](https://xunit.net/docs/getting-started/v3/getting-started), [Testcontainers](https://dotnet.testcontainers.org/) | Stable xUnit v3 package, fake clock, in-memory fake providers, real temporary SQLite, disposable SSH/HTTP test services. Pin container digests. Windows identity/DPAPI tests need a separate Windows test job. |

## Security framework choices

**Recommendation:** implement domain authorization using explicit policy objects evaluated inside the broker for every operation. ASP.NET Core authentication/authorization can establish HTTP caller identity later, but does not replace target/resource/action checks. Local named-pipe ACLs and peer identity checks establish an OS principal; caller-supplied JSON identity is never authoritative. Use supported platform crypto primitives and operating-system credential protection. Do not invent encryption, OAuth or token-signing schemes.

Remote MCP authentication should follow the MCP authorization version negotiated with the supported client; this is a separate integration decision from .NET package selection. If remote access is introduced, use a maintained identity provider and standard ASP.NET Core authentication handlers, validate issuer/audience/lifetime, and never forward the client's bearer token to infrastructure.

## Alternatives and dependency budget

| Choice | Benefit | Cost | Decision |
|---|---|---|---|
| EF Core instead of direct SQLite | Typed mapping and migration tooling | Extra abstraction and change tracking | Defer; direct SQLite is sufficient for a single broker. |
| Native OpenSSH subprocess instead of SSH.NET | Uses mature OS client and agent integration | Process lifetime, stream parsing and argument safety | Fallback only for demonstrated algorithm/agent gaps; fixed commands, no shell interpolation. |
| Docker CLI instead of Engine client | Familiar administrative behavior | Output/version/process handling; broad authority | Reserve pinned CLI invocation for Compose where needed; never let model supply CLI fragments. |
| Serilog vs built-in JSON console | Rolling file support and structured sink ecosystem | Extra dependencies | Serilog for broker files; built-in JSON is viable with external rotation. |
| Vault vs OS protection | Central policy and dynamic secrets | Operational dependency and recovery burden | OS-protected broker store initially; see credential document. |
| Runtime-loaded provider plugins | Independent deployment | Arbitrary code/supply-chain boundary | Compile-time modules registered through DI; no user-supplied plugin DLLs in MVP. |

## Implementation compatibility spike (before production implementation)

After architecture approval, lock package versions and record: package/repository/release date/license/supported target frameworks/advisories/transitive dependencies; run restore audit and a protocol smoke test. Confirm stdio startup, protocol negotiation, cancellation, bounded structured tool results and client discovery on the actual Windows client. Test SSH.NET host-key rejection and Docker version negotiation using disposable systems. Do not treat successful compilation as successful security validation.

Unknowns: actual client version, infrastructure versions, available service identities, SSH algorithms and Docker access restrictions. Exact NuGet patch choices intentionally remain implementation-time decisions; no dependencies were installed during research.
