# Compatibility and dependency manifest (B01)

Status: **B01 partly complete.** The pinned toolchain is tested, and the Codex CLI passes against both the phase-0 spike and the real adapter and broker. The Claude Code check is waiting on an owner step (see "Open items"). Recorded 2026-11-25. Everything here used synthetic data on the development PC; no infrastructure, credentials or network targets were involved. A fixture pass is not proof of production compatibility.

## Environment recorded

| Item | Value |
|---|---|
| Host OS | Windows 10 Pro 10.0.19045, 64-bit, native (not WSL) |
| Agent session identity | Ordinary desktop account, not elevated. The account is a member of `BUILTIN\Administrators` (UAC-filtered, "deny only" in this token) |
| .NET SDK | 10.0.402, pinned in `global.json` with `rollForward: latestPatch` |
| Local MCP clients present | Claude Code 2.1.312; codex-cli 0.160.0 |
| Docker Desktop, WSL, OpenSSH client | Present; not used by B01 |

## Dependencies pinned for the spike

| Package | Version | License | Notes |
|---|---|---|---|
| ModelContextProtocol | 2.4.0 | Apache-2.0 | Latest stable on nuget.org on the record date. Targets net10.0. Repository commit `4cbf42ef` per nuspec |
| ModelContextProtocol.Core | 2.4.0 | Apache-2.0 | Transitive; used directly by the harness as the client |
| Microsoft.Extensions.Hosting | 10.0.14 | MIT | Held on the 10.0 line. `dotnet add package` without a version selected 11.0.0, which is outside the .NET 10 LTS decision |
| Transitive set | 30 packages | 30 MIT, 2 Apache-2.0 in total | Includes Microsoft.Extensions.AI.Abstractions 10.11.0, pulled in by the SDK |

Checks run: `dotnet list package --vulnerable --include-transitive` reported no vulnerable packages for either spike project; `--deprecated` reported none for the server. Lock files (`packages.lock.json`) are generated. Not done: SBOM, reproducible clean restore, signature/provenance review, release-date and advisory history review. Those belong to the phase-1 CI item.

## Protocol support

SDK 2.4.0 documents support for revisions `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25` and `2026-07-28`. The SDK client prefers `2026-07-28` by default. That revision replaces the `initialize` handshake with `server/discover` and per-request metadata, so a client pinned to an older revision takes a different startup path.

| Requested by client | Negotiated | Result |
|---|---|---|
| default | 2026-07-28 | All checks pass |
| 2025-11-25 | 2025-11-25 | All checks pass |
| 2025-06-18 | 2025-06-18 | All checks pass |
| Raw JSON-RPC lines, `initialize` at 2025-06-18 | 2025-06-18 | All checks pass |

## Fixture results

Server: a throwaway fixture with five synthetic tools, and a driver for it. Both were used for the phase-0 check and have since been removed from the repository; they were never the seed of the product. The results below are a record of that run.

| Check | Result |
|---|---|
| Startup, discovery, tool call over stdio | Pass at all three revisions |
| Structured result with output schema | Pass |
| Cursor pagination | Pass |
| Out-of-range and malformed arguments rejected before work | Pass (validation written in the tool) |
| Wrong JSON type for an argument | Rejected as a tool error with a generic message |
| Unknown tool name | Protocol error |
| Expected failure raised as `McpException` | Tool error; the exception message is passed to the client |
| Unhandled exception containing a canary string | Canary absent from the client response; client sees a generic message |
| Server-enforced 64 KiB output cap | Pass |
| Client cancellation | Client returns in about 0.7 s; server observes the cancellation; session stays usable |
| stdout contains only JSON-RPC frames | Pass (3 lines, all frames) |
| Malformed input line | Server keeps running and answers the next request |
| Logs on stderr only; clean exit when stdin closes | Pass, exit code 0 |

## Real-client results

| Client | Registration | Result |
|---|---|---|
| codex-cli 0.160.0, `codex exec --json -s read-only`, ChatGPT login, native Windows | Project scope, a `.codex/config.toml` entry | **Pass.** Discovered all five tools. Six calls made in order: two paged `fixture_inventory_list` calls returned text plus `structured_content`, and the second page used the cursor from the first; `limit=1000` and both `fixture_fail` modes were reported as failed tool calls with the expected text; the canary from the unhandled exception did not reach the client; `fixture_stats` succeeded. A server path relative to the repository root resolved correctly |
| Claude Code 2.1.312 | Project scope, a `.mcp.json` entry | **Not run.** `claude mcp get` shows the server as "Pending approval". The owner approves project servers; the agent does not |

Not recorded for Codex: the negotiated protocol revision (the client does not surface it and server stderr was not captured), cancellation, timeout, reconnect, resources and prompts. Codex made every MCP call without a per-call approval prompt in this mode, which matches the design rule that client approvals are not an authorization control.

### Real adapter and broker

On 2026-11-25 the published `homelab-broker`, `homelab-mcp` and `homelab-admin` were run from a scratch folder in development mode (synthetic provider only), seeded entirely through the admin CLI over the admin pipe, and driven by `codex exec --json -s read-only` (codex-cli 0.160.0) with the adapter registered on the command line.

| Call | Result |
|---|---|
| `inventory_list`, `health_get`, `metrics_get`, `workloads_list` | Succeeded with structured content |
| `resource_get` with an extra `approved=true` | `invalid_argument`, rejected by the broker |
| `resource_get` for an unregistered id | `not_found` |
| `logs_get` | Absent from discovery, because the principal has no log grant |

This run also found a defect that the test suite had missed: a settings file saved with a UTF-8 byte-order mark crashed the CLI. It is fixed and covered by `LocalSettingsTests`.

## Production dependencies

Pinned in `Directory.Packages.props`. `dotnet list package --vulnerable --include-transitive` reported no known vulnerabilities on the record date, and again on 2026-12-03 over the whole solution after the database and MongoDB drivers were added. No SBOM, signature or provenance review has been done.

| Package | Version | License | Used by |
|---|---|---|---|
| ModelContextProtocol | 2.4.0 | Apache-2.0 | Adapter |
| Microsoft.Extensions.Hosting, .WindowsServices | 10.0.15 | MIT | Broker, adapter |
| Microsoft.Data.Sqlite | 10.0.15 | MIT | Broker |
| System.Security.Cryptography.ProtectedData | 10.0.15 | MIT | Broker (DPAPI) |
| SSH.NET | 2026.0.1 | MIT | Broker (SSH provider) |
| MailKit 4.18.2 (with MimeKit 4.18.2 and BouncyCastle.Cryptography 2.7.0, both pulled in by it) | | MIT (all three, read from their package metadata 2026-12-03) | Broker (SMTP connection). `dotnet list package --vulnerable --include-transitive` reported nothing on 2026-12-03. Chosen over the 5.0.0 major release |
| Npgsql | 10.0.4 | PostgreSQL License (read from its package metadata 2026-12-03) | Broker (PostgreSQL connection) |
| MySqlConnector | 2.6.2 | MIT (package metadata, 2026-12-03) | Broker (MySQL and MariaDB connection) |
| Microsoft.Data.SqlClient | 7.1.2 | MIT (package metadata, 2026-12-03) | Broker (SQL Server connection) |
| MongoDB.Driver 3.14.1 (with MongoDB.Bson 3.14.1, DnsClient, Snappier, ZstdSharp.Port and SharpCompress, pulled in by it) | | Apache-2.0 (driver and BSON), Apache-2.0 (DnsClient), BSD-3-Clause (Snappier), MIT (ZstdSharp.Port, SharpCompress); package metadata, 2026-12-03 | Broker (MongoDB connection) |
| Aspire.Hosting.AppHost 17.0.0 (development host only; 67 transitive packages, none shipped in any published program) | | MIT. Transitive licenses read from package metadata 2026-12-03: MIT or Apache-2.0 or BSD-3-Clause for all but Fractions 7.3.0, whose package carries a BSD-style license file | `src/PirateBrig.AppHost`. Includes gRPC, OpenTelemetry, KubernetesClient and ModelContextProtocol 1.4.1 (a different version from the adapter's). `dotnet build` with warnings as errors and NuGet audit on reported no vulnerabilities. The Aspire CLI (aspire.cli.win-x64 17.0.0) and the orchestration binaries are fetched into the NuGet cache on first run |
| YamlDotNet | 18.1.0 | MIT | Broker (Compose validation) |
| xunit.v3 4.0.3, xunit.runner.visualstudio 4.0.1, Microsoft.NET.Test.Sdk 18.12.0 | | Apache-2.0 / MIT | Tests only |

Setup site front end (`src/PirateBrig.Portal/ui`, pinned exactly in `package.json` with a lockfile): react and react-dom 19.3.1 (MIT), built with vite 8.3.8 and @vitejs/plugin-react 6.3.0 (MIT) and typescript 7.0.2 (Apache-2.0); tested with vitest 5.1.2, jsdom 31.0.1 and @testing-library/react 16.3.3 (MIT). Only react and react-dom ship in the built site. The server side uses ASP.NET Core from the .NET 10 shared framework and adds no package. No `npm audit` review has been recorded.

Behaviour observed with these versions that the code depends on:

- **SSH.NET 2026.0.1** does not signal end-of-input to the remote command when the input stream is disposed straight after starting the command, and its output stream read does not observe a cancellation token. The executor therefore sends one JSON line and drops the connection on cancellation.
- **Generated SSH keys** are ECDSA P-256 in PEM (`ECDsa.ExportECPrivateKeyPem`); SSH.NET 2026.0.1 reads them and derives the public key. Hosts need OpenSSH that accepts `ecdsa-sha2-nistp256`, the `restrict` option and `Match User` in an included drop-in. Checked against the OpenSSH of Ubuntu 22.04 on WSL only. The helper (2.1.0) needs Python 3 on the host (`/usr/bin/python3`); the typed Docker and Kubernetes operations need `sudo`, `docker` and `kubectl` at the paths in the connection's program settings (not tested against real daemons or clusters).
- **The login shell path (ADR 048)** needs a POSIX login shell on the account, or since ADR 050 csh or tcsh (`/bin/sh` is what the frame runs, but the SSH server starts the account's own shell first; a csh-family shell is handed a line that starts `/bin/sh`), GNU-style `timeout`, `env`, `getent`, `realpath`, `find`, `dd`, `base64`, `stat`, `mktemp`, `ln`, `mv`, `rm`, `rmdir`, `chmod`, `sha256sum`, `head` and `df` at the usual paths for the sections that are allowed (the connection test lists what is missing). Checked under `dash` and `bash` of Ubuntu 22.04 on WSL only; busybox, other login shells (csh and tcsh included) and BSD tools were not tried. The typed sections drive Linux programs, so on pfSense or FreeBSD only `exec` is expected to be useful.
- **xunit.v3 4.x on .NET SDK 10** needs the Microsoft.Testing.Platform opt-in in `global.json`.
- **System.Text.Json in .NET 10** provides `AllowDuplicateProperties = false`, `UnmappedMemberHandling.Disallow` and `RespectRequiredConstructorParameters`, which the strict input options rely on.
## Findings that change implementation

1. **The SDK does not reject undeclared arguments.** A call carrying an extra `approved: true` field was accepted silently, and generated input schemas do not set `additionalProperties: false`. The adapter and broker must enforce closed schemas themselves (S03, S07, catalog gate 7). SDK binding is not a validation layer.
2. **`McpException` messages reach the client verbatim.** Only fixed, safe templates may be put in them. Never wrap provider or target text.
3. **Default SDK logging writes raw exception text to stderr.** The canary from the unhandled exception appeared in the server log. Adapter stderr is a sink and needs the same containment as other sinks (S01, T09).
4. **Range limits are not enforced from the schema.** Bounds were enforced by code in each tool.
5. **`dotnet add package` can drift to .NET 11 packages.** Pin versions explicitly; central package management is worth adopting in phase 1.
6. **The agent's account is in the Administrators group.** A session under this account could elevate if a UAC prompt were accepted. This is the "agent identity may have administrative capabilities" entry in the DECISIONS uncertainty register, now confirmed. B02 must resolve it before real credentials: a standard-user account for agent work, or a separate broker host.
7. **Windows 10 19045 is the current host.** Confirm its security-update status before it holds real credentials, or use the Linux management host option.

## Open items before B01 closes

| Item | Owner | State |
|---|---|---|
| Real-client check in Claude Code | Owner approves the project server, then agent runs the calls | The fixture was registered at project scope. `claude mcp get` showed "Pending approval". Approval is the owner's action. Not repeated since the fixture was removed |
| Real-client check in the Codex host | Agent | Done for the CLI in non-interactive mode (see above). The Codex desktop app surface was not tested |
| Intended client (first consolidated question in DECISIONS) | Owner | Answered 2026-11-25: support both Claude Code and Codex |
| Negotiated revision, resources, prompts, client timeout and reconnect behavior per client | Agent | Not tested; tools and polling remain the baseline |
| Re-verify the external links cited in RESEARCH | Agent | Not done |

## How to reproduce

The phase-0 fixture and driver are no longer in the repository, so this run cannot be repeated from a checkout. The checks that matter now run in the test suites (`scripts/test.ps1`) and, for the Linux paths, in the Linux harness job (`.github/workflows/ci.yml`). The recipes under `docs/examples/` say which client settings have been run against a real client (Codex CLI only) and which follow documentation.
