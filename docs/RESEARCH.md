# Research and client compatibility

Research date: 2026-11-25. Sources below were browsed during planning. Public documentation is evidence of documented behavior, not proof of user entitlement or runtime interoperability. No account configuration, installed client version, homelab inventory, or credential settings were inspected.

## Client integration findings

| Surface | Verified documentation | Recommendation / remaining verification |
|---|---|---|
| Local desktop / Codex CLI | Codex-host MCP supports stdio and Streamable HTTP, with HTTP bearer/OAuth authentication. Desktop, CLI and IDE share host configuration; trusted repository `.codex/config.toml` can scope configuration [O1]. | Primary integration. Test actual desktop build and Windows execution environment after plan approval. |
| ChatGPT Work / plugins | Plugins can bundle skills and MCP services. Desktop-only packaging and hosted tools have different availability [O2]. | Provide an optional private plugin after basic direct registration works. Do not make a plugin necessary for the core service. |
| ChatGPT web custom MCP | Help documentation specifies Business/Enterprise/Edu access for custom server connections and describes HTTPS or Tunnel setup [O3]. | Do not promise this route on Plus; broader plugin availability does not establish custom server entitlement. |
| Private remote connection | Secure MCP Tunnel uses an outbound client; Platform tunnel permissions and ChatGPT connection permissions are separate [O4]. | Viable optional path without inbound public exposure. Verify account access, identity forwarding, endpoint auth, cost and supported transport/version before enabling. |
| Cloud agents | Cloud runs in another execution environment; local connectivity is not automatically inherited [O5]. | No assumed RFC1918/LAN access. Use local execution or an explicitly approved tunnel/private executor. |
| ChatGPT projects | Projects organize conversations, instructions and files [O6]. | No verified security guarantee that a custom MCP credential is usable only inside a named ChatGPT project. Enforce a dedicated broker principal and resource policy. |
| Plus | Codex is included, with variable plan limits [O5]. Usage guidance announces a shared allowance starting December, with possible early rollout [O7]. | Do not hardcode message allowances. Use the account's Usage page. Monitoring and in-flight recovery must run without an active AI subscription session. |

**Conclusion:** the local Codex-host route is documented and fits the no-public-listener preference. End-to-end use in this particular desktop Work chat and Homelab Maintenance project is unverified. Repository MCP configuration scope is not ChatGPT project authorization. Do not accept a caller-supplied project name as authenticated identity.

## Installation and distribution design

Begin with an installed, versioned adapter executable registered directly in local MCP configuration. Keep executable paths absolute and ACL-protected; no downloaded-on-launch package command. After compatibility tests pass, package instructions, non-secret connection metadata and workflows in a private plugin. The official packaging guide describes plugin bundles and distribution; public distribution is unnecessary for this personal service [O8]. Do not create a manifest against guessed fields: validate it against the guide and installed client when packaging.

Use a private repository marketplace or supported local installation workflow when available. Test upgrade/removal, catalog refresh, authentication failure and a clean install. Never distribute infrastructure credentials, server-specific inventory or approvals in the plugin. Public plugin submission has separate hosting/review requirements and is outside scope [O9].

## Protocol and client contract

The current `latest` transport page resolved to MCP **2026-07-28** during this research. It documents stdio and Streamable HTTP [M1]. Do not confuse that revision with the revision supported by a selected C# SDK and client. Phase 0 must record the tested intersection, pin dependencies and use the SDK's protocol negotiation/metadata behavior. Do not hand-roll protocol framing from an older sample.

Tools have schemas and discovery metadata; annotations help clients present operations but do not enforce policy [M2]. Provide read-only/destructive/idempotency hints accurately, stable tool names and bounded structured results. Server-side permission checks run on every call regardless of catalog filtering or client approval settings.

Resources expose URI-addressed context [M3]; prompts provide reusable templates [M4]. Neither guarantees the selected host exposes them to the model. Put essential inventory/context access behind tools as a fallback. Resources and prompts are optional enhancements verified per client. Do not require subscriptions, elicitation, sampling, async task extensions or progress notifications for correctness. Persistent application operation IDs and polling are the baseline.

For future HTTP, follow the MCP authorization profile and current supported OAuth ecosystem [M5]. Validate issuer, audience, lifetime and scopes; authenticate each request. Infrastructure tokens are never forwarded from an MCP client. MCP session identifiers are not authorization. Security guidance addresses token passthrough and confused-deputy risks [M6]. The local named-pipe broker protocol is internal IPC, not a custom external MCP transport.

## Compatibility experiment — after architecture approval

Use only a fixture server and synthetic data initially; this planning session does not run it.

1. Record desktop/CLI build, Windows native versus WSL host, account plan, chat surface and execution environment.
2. Establish exact SDK/protocol support and exercise initialization/discovery/call/error handling. Test a stdio process with no secret environment variables; verify stderr cannot contaminate stdout protocol frames.
3. Verify schemas, output limits, pagination, cancellation, client timeout and reconnect. Record resource/prompt support separately; lack of it must not block tools.
4. Check direct local registration in the desired desktop Work/Codex surface. Verify whether repository scoping is available and whether tools appear in unrelated contexts; retain broker authorization in either case.
5. If plugin delivery is desired, install a synthetic private plugin, restart/new chat as required, validate discovery, updates and removal.
6. Only if cloud access is wanted, check tunnel availability and account associations, test a synthetic server, authenticate the end requester, and verify disallowed identities fail. Test request replay, tunnel outage and agent disconnection.
7. Record a compatibility matrix with product/build/transport/protocol/account/date/result/evidence. Fail the gate if isolation or identity is ambiguous. Choose local CLI fallback without weakening authentication.

## Sources

- **O1:** [OpenAI MCP guide](https://learn.chatgpt.com/docs/extend/mcp), current desktop/CLI host capabilities and configuration.
- **O2:** [OpenAI Plugins guide](https://learn.chatgpt.com/docs/plugins), surfaces and components.
- **O3:** [Connecting custom MCP servers](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt), availability and setup.
- **O4:** [Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels), outbound path and organization/workspace permissions.
- **O5:** [Using Codex with a ChatGPT plan](https://help.openai.com/en/articles/11369540-using-codex-with-your-chatgpt-plan), plan access and local/cloud distinction.
- **O6:** [Projects in ChatGPT](https://help.openai.com/en/articles/10169521-projects-in-chatgpt), project context.
- **O7:** [Understanding usage limits](https://help.openai.com/en/articles/20001625-understanding-chatgpt-and-codex-usage-limits), transition announcement; not a fixed allowance promise.
- **O8:** [Package your plugin](https://developers.openai.com/plugins/build/plugins).
- **O9:** [Build an MCP server](https://developers.openai.com/plugins/build/mcp-server).
- **M1:** [MCP transports](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports).
- **M2:** [MCP tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools).
- **M3:** [MCP resources](https://modelcontextprotocol.io/specification/2026-07-28/server/resources).
- **M4:** [MCP prompts](https://modelcontextprotocol.io/specification/2026-07-28/server/prompts).
- **M5:** [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).
- **M6:** [MCP security practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices).

See [technology research](RESEARCH_TECHNOLOGY.md), [credential research](CREDENTIAL_MANAGEMENT.md) and [provider research](INFRASTRUCTURE_PROVIDERS.md) for their primary sources. Recheck evolving documentation at phase start; retain tested version evidence instead of claiming perpetual compatibility.
