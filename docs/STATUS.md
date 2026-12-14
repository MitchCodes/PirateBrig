# Implementation status

Recorded 2026-11-25. This is the factual state of the code in this repository. Everything was built and tested on the development PC with synthetic data, a scripted transport, and one disposable local fixture (an unprivileged sshd on a WSL Ubuntu 22.04 instance). **Nothing has been installed as a service, no real homelab host has been contacted, and no real credential has been enrolled.**

A passing fixture test is evidence about the code path it exercises. It is not evidence of compatibility with any real device.

## PirateBrig: connections, grants, agents and approvals

Added under ADR 029 to 032 between 2026-12-02 and 2026-12-03. The product was renamed from the homelab broker to PirateBrig and generalised: an administrator creates **connections**, grants **enrolled agents** operations on them (optionally for a limited time), and agents use them only through MCP. Everything below was built and tested on this PC with synthetic data, local files, a scratch SQLite database and the disposable WSL sshd. **No real account, server, mailbox or cluster has been contacted.**

### Built and tested

| Piece | State |
|---|---|
| Connection store | Config and secret sealed per connection; only id, type, name and enabled state in clear; revision bumps cancel approvals made for an older version; added to the tamper seal |
| Grants | Agent × connection × operation, mode allow, ask or deny, allow-all, raw shell, optional expiry, revoke. Order: deny grant, connection block rules (nothing overrides them), allow, ask, nothing. Tested at the expiry boundary and for a deny beating allow-all |
| Agent enrollment | Every agent presents its own token on every channel, local included; tools are generated per agent from its active grants; an ungranted tool and an unknown tool look the same. Token digest only is stored |
| Approvals in the portal | Exact arguments sealed with a digest, 30-minute life, single use, bound to the connection revision; approve once, remember, allow a pattern with chosen words open (SSH commands: each open word is one plain name or number, the program is fixed and cannot be open, the number of words cannot grow), or for N hours; remember and patterns are refused for an operation that can run other programs |
| SSH connection | Argv only, rendered as an exactly-quoted POSIX string and matched by anchored allow and deny regexes on the non-backtracking engine with a 100 ms limit; raw shell only under an explicit grant; escape-hatch programs need an acknowledgement. Verified against the real WSL sshd, including a bypass corpus |
| Directory connection | Plain relative names only; links, the broker's own folders and `*.token` files refused; deny patterns hide names; bounded reads and writes. 12 tests, including a real junction |
| SQLite connection | Verdicts come from SQLite's own authorizer (tables touched, through views and triggers; kinds of action). One statement per call; PRAGMA, ATTACH, VACUUM, transactions and file functions never run; row and time limits. 10 tests |
| Approvals in Slack and Discord | Outbound-only bots (Slack Socket Mode, Discord gateway). A request is announced in one channel; a button press is honoured only from the configured channel, by a listed user id, with matching request id, nonce and digest prefix, on a request that is still pending and no riskier than "write". Approve once or deny only. Refusals reply privately and are audited. Agent-supplied text is shown as plain text (Slack) or in code fences with mentions disabled (Discord). Tokens sealed, never returned, and refused if a connection already holds them. 16 integration tests and 2 front-end tests, against **local fake services only** |
| Git connection | One local repository: status, log, diff, fetch, fast-forward pull, commit, branch, switch, push, and force-push only if the connection allows it. The agent names branches, configured remotes and relative paths, never a URL, flag or command line. Environment cleared, private home, and hooks, fsmonitor, pager, signing, credential helper and non-file/https transports overridden off. Denied branches are never written. The Directory connection now refuses any `.git` path. 13 tests against real repositories, with planted hooks and hostile environment variables checked against positive controls |
| SMTP connection | Plain-text mail from one fixed address through one server (MailKit). The agent chooses recipients, subject and body, never the sender, headers, attachments or server. Allow and deny recipient rules, a recipient cap, and an hourly rate limit that cannot be approved away. STARTTLS is required, not preferred, and the server certificate is validated with no switch to turn that off; unencrypted is accepted only for a server on this machine. Sending is high risk, so it is decided in the portal, never from chat. 9 tests against a local fake SMTP server, including a self-signed certificate and SMTP command smuggling through the body |
| GitHub connection | Repositories, files, issues and pull requests under one token. Repository allow and deny rules; protected branches (default main and master) are never written to or merged into; files are written only to a named branch; merging pins the head commit that was checked. Results are short typed projections marked untrusted. A shared API client validates TLS, follows no redirects, bounds responses and maps statuses to closed codes. 9 tests against a local fake API |
| Slack connection (for agents) | List channels, read recent messages, post, react, with one bot token. Channel allow and deny rules (denied channels are hidden from listings); posts cannot contain Slack's broadcast markup and ask Slack to parse no mentions or links; messages read are cleaned and marked untrusted. Slack and Discord share one 10-test file, which also covers token separation and configuration, against local fake services |
| Discord connection (for agents) | List a server's channels, read recent messages, send, with one bot token. Channel allow and deny rules; every send disables mention parsing; messages read are cleaned and marked untrusted. Tested in the same file as Slack |
| Approval-bot token separation | An approval channel's bot or app token cannot be a connection's secret (or inside one), and a connection secret cannot be an approval token, checked in both orders and on update |
| Identifier validation fix | A .NET regular expression ending in `$` also matches before a final line break, so identifiers and names with a trailing newline were accepted. Every .NET validator in the broker and core now ends in `\z`; unit tests pin it |
| GitHub additions | Workflows (list, start, cancel, re-run; starting and re-running run repository code, so they are high risk), workflow runs, releases (list only), and editing a repository's description, homepage and topics. Not visibility, name, default branch, deletion or protection rules. Against the same local fake API |
| Slack and Discord additions | Direct messages (send and read a conversation, under allow and deny rules for people) and small text files (Slack: list, read, upload; Discord: read an attachment, send a file). Against local fake services only |
| Pinecone connection | List indexes, query, fetch, upsert, delete, and deleting a whole namespace as its own highest-risk operation. Rules name an index or index/namespace; the data host must be a Pinecone host over https. Local fake API only |
| Gmail and Google Drive connections | OAuth through the administrator's own Google Cloud client (PKCE, single-use state, loopback redirect only; the refresh token stays in the broker). Permissions are a ceiling and decide which Google scopes are requested. Labels, folders and recipients are ruled; Drive sharing is to named people only. 12 tests against a **local fake Google**; no real account was used |
| Docker connection | Containers by name, images by rule, `run` that never sets privileged, host network or added capabilities and mounts only listed folders, `exec` as argv ruled like SSH, TLS with a stored CA to a remote engine. Against a fake engine (the real-daemon fixture tests were skipped, see below) |
| Kubernetes connection | Namespaces and kinds ruled, Secrets unreachable, `apply` refuses anything that widens a pod's reach, scale cap, images ruled, exec as argv. Against a fake API server |
| PostgreSQL, MySQL/MariaDB and SQL Server connections | Layered: strict text, tables by name, the engine's plan checked before running, read-only transaction where there is one, parameters, limits. Against fake drivers and the checks themselves, not a live server |
| MongoDB connection | Collections ruled (including those a pipeline reaches), listed pipeline stages only, no server-side JavaScript, operator-only updates, time and document limits. Against a fake driver |
| SSH strict mode | `target/piratebrig-exec` runs argv with no shell as a forced command; closed errors for a missing helper, timeout, truncated or malformed answer. 13 tests against the WSL sshd with a forced-command key. Not installed on any real host |
| Migration of a pre-rename install | `piratebrig-broker migrate-from-homelab`: offline copy that seals credentials again, translates the startup file, reports principals without tokens, never overwrites or touches the old folder, cleans up on failure. Tested on a synthetic schema-5 store with real DPAPI on Windows and a key file under WSL. Not run on a real old install |
| Aspire development host | `src/PirateBrig.AppHost` (ADR 037) starts the published portal, and the broker and gateway when configured, under the Aspire dashboard; `scripts/dev.ps1` runs it. Run once by hand here: the portal started, answered and showed Healthy, and `aspire stop` stopped everything; from an empty folder it ran the publish script as a dashboard step and then started the portal; a folder inside the checkout is refused with exit code 4. 18 unit tests cover its folder logic. The broker and gateway resources, the https profile and the VS Code configuration were not run |
| Demo store | Synthetic key-value connection used to try the permission model |
| Linux host (managed) | The earlier homelab tools, unchanged, as a separate list in the portal |
| Portal | Connections gallery and a setup form for every type (fields, secret parts, a preview of the configuration it sends; an edit keeps the stored secret and any setting the form has no field for), Google sign-in card and callback page, SSH standard and strict mode, Permissions tab (including one-click 1, 2, 8 and 24-hour allow-all), rule tester, agent requests, agent enrollment, phone layout. Walked by hand in a browser on a scratch copy with a throwaway password: first run, enroll an agent, create a demo connection, 2-hour allow-all, phone width. The walk found and fixed three defects |

### Not built, or not verified

- **Nothing in the connector list has run against the real service.** GitHub, Slack, Discord, Pinecone, Gmail, Drive, Docker, Kubernetes, PostgreSQL, MySQL/MariaDB, SQL Server and MongoDB were tested against fakes that I wrote from each service's documentation as I understand it, and against the connector's own checks. A misreading would not show in those tests. The first real use of each is a trial. Gmail and Drive need a Google Cloud OAuth client that only the owner can create; Slack and Discord need an app or bot; the databases need servers.
- **Slack and Discord approvals have never run against the real services**, for the same reason. 2026-12-07 (ADR 049): the per-channel cap can be raised to destructive or unbounded, with the exact request in the message, and a Discord channel can offer the lasting buttons (remember, 1/4/24 hours); tested against the local fake Discord only, so the button layout (two lines, grey and green styles) has not been seen in a real Discord client. Not done: Discord session resume (a press during a reconnect shows "interaction failed" in Discord and can be pressed again); updating a chat message when the request is decided in the portal (the buttons stay, and a late press is told it is already decided).
- **Docker against a real daemon:** the four fixture tests that use one reported as skipped on 2026-12-03 because Docker was not available inside WSL on this PC. The Docker connection itself was tested against a fake engine.
- **SSH strict mode on a real host.** The helper was exercised through the WSL sshd with a forced-command key. It needs a real shell for the forced-command account and has not been installed anywhere else.
- **Migration against a real old installation.** Only a synthetic store of the old schema.
- **The new portal forms were tested with scripted API responses** (42 tests) and a typecheck and build; I did not click through them in a browser against a running broker, because that needs the administrator password.
- Not built, by design: GitHub release creation and settings that change who can see or push to a repository; Slack and Discord threads and reading across channels; Docker networks, volumes, builds and swarm; Kubernetes custom resources, RBAC, nodes, port forwarding and attach; MongoDB change streams and search.

### Limits worth knowing

- **GitHub, Slack and Discord connections were only tested against local fake services that I wrote from the public API documentation as I understand it.** A misreading would not show in the tests. A fine-grained GitHub token limited to the repositories and permissions intended is stronger than anything enforced here; the connector is a second layer. Not built for GitHub: creating releases and changing repository settings beyond description, homepage and topics. For Slack and Discord: threads and reading across channels.
- **A merge into a protected branch is refused only after the pull request is read**, because its base branch is not known until then; the request that asks for approval cannot tell. Nothing is merged either way.
- **Text read from Slack, Discord and GitHub is marked untrusted but it is still given to the agent.** Marking is a signal to the agent, not a filter; a prompt-injection attempt in a message reaches the model as text. The defence is that the agent's actions are limited by grants and rules, not that the text is clean.

- **SQL Server has no read-only transaction**, so only the plan check stands in for it, and it cannot pin a CA certificate (the system's trust store is used). The MySQL plan names no schema, so MySQL table rules match bare names. PostgreSQL partitions and triggers are not seen by the plan check. Any database's own account permissions are the strongest layer and should be used. MongoDB arguments nested deeper than 12 levels are refused, and operators that evaluate expressions (`$expr`, aggregation operators) cannot be enumerated; the role and the time limit bound them.
- **Kubernetes and Docker confine by rule, not by the platform.** A Docker engine reached over its socket is root on that machine; the rules narrow what the connector asks it to do, and a stored TLS client certificate for a restricted proxy is stronger. A Kubernetes service account with only the needed rights is stronger than the rules.
- **A Google project left in "Testing"** issues refresh tokens that expire after seven days, so Gmail and Drive would need signing in again.
- **Git has no way to authenticate to a remote.** No credential is passed to git, so only local-file remotes and remotes that need none work. Remotes using a token or an SSH key are not supported; use the GitHub connection for anything that needs a token. The connector also trusts the repository's own `.git/config` as much as the folder holds: hooks, fsmonitor and the like are overridden, but it cannot enumerate every option a hostile repository config might set.
- **SMTP was only tested against a local fake server.** Real providers (Gmail, Microsoft 365 and others) may need app passwords, OAuth or a specific port and mode, and none was tried. The hourly rate limit is counted in memory and starts again after a restart. If a send fails after the server has accepted the message data, the result is "unavailable" because delivery cannot be known, and nothing retries.

- On this PC, broker and agent run as one Windows account. A hostile program running as that account can read an agent's token file, and can read and decrypt the store. Enrollment separates agents and stops unenrolled clients; it does not stop a malicious same-account process. A separated server installation (ADR 027) is the only protection, and its install scripts have never been run.
- A regular-expression allow list for shell commands is only as strong as the programs it allows. Some programs run other programs (`sh`, `env`, `find`, `awk`, `git`, editors, interpreters); the portal flags and requires acknowledgement, and a pattern cannot make them safe.
- The Directory connector checks for links and then uses the path. Another program that swaps a folder for a link in that gap could defeat it, and a hard link made elsewhere is not noticed. A root that holds nothing sensitive is the real protection.
- The SQLite connector limits which tables a statement touches, not how expensive it is beyond a row and time limit, and not what a permitted write does to a table on the allow list.
- Agent-side tool arguments are capped at 64 KB per string, so file writes through the Directory connector are limited to 60,000 characters per call.

## Summary by phase

| Phase | State | What exists | What does not |
|---|---|---|---|
| 0 Compatibility | Mostly done | Pinned toolchain and dependencies; stdio spike; Codex CLI verified against both the spike and the real adapter | Claude Code check (server is pending the owner's approval); resources, prompts, timeout and reconnect behaviour per client |
| 1 Foundation | Code complete, isolation unproven | Core contracts, strict validation, policy, SQLite with migrations, append-only audit, DPAPI credential store, ACL-restricted pipes with OS peer identity, admin CLI, MCP adapter | Installation as a Windows service under a dedicated account; tests under genuinely separate accounts; installer and upgrade path |
| 2 Read-only Linux/Docker | Code complete; tested on local fixtures | Twelve read tools; SSH provider with pinned host keys; target-side helpers; tested over real SSH against the WSL fixture, including container listing, stats and logs against the local Docker daemon (Engine 20.10.14) with one throwaway container | Any real homelab host; other Engine versions; load figures with real provider latency |
| 3 Controlled maintenance | Code complete on synthetic targets | Canonical plans, single-use approvals, atomic acceptance with locks, intent-before-dispatch journal, verification, reconcile-never-resend recovery, windows, clock guard, emergency stop, crash matrix | A real write on any host; the operate helper with a real allowlist and sudo rule; an approver identity that is actually separate from the agent |
| 4 Compose and backups | Broker side only | Offline Compose validator, staged immutable revisions, update and rollback plans, backup evidence levels and gates, update records, maintenance report | Any real Compose executor; any real backup adapter; `compose.restart` and `container.update` |
| 5 Network | Broker side only | Typed network views, DHCP reservation planning with subnet, uniqueness and protected-address rules and optimistic concurrency | Any adapter for a real appliance. The product, edition and API are not confirmed |
| 6 Additional providers | Linux process observation only | `processes_list` for the Linux helper: names, CPU and memory, never command lines; tested on the synthetic provider and over real SSH | Every product adapter (Windows/JEA, Proxmox, TrueNAS, Home Assistant, Portainer, JetKVM), OS update observation and reboots. Each needs the owner to say what is owned and at what version |
| 7 Automation | Core done | Read-only scheduled observations, deduplicated findings, catch-up after downtime | Notifications; reviewed documentation refresh; remote transport; approval UI |

## Backlog items

| ID | Item | State | Evidence |
|---|---|---|---|
| B01 | Client and protocol compatibility | Partly done | COMPATIBILITY.md. Codex CLI passes; Claude Code not run |
| B02 | Agent, broker and admin identity separation | **Not proven** | Pipe ACL contents asserted; a restricted token lacking the user's SID is refused by the OS, with a positive control. No test under two real accounts. See "Owner-gated work" |
| B03 | Core DTOs, schemas, strict errors | Done | Unit tests: closed schemas, strict JSON, validation corpus |
| B04 | Inventory, migrations, export | Done | Import, dry run, revision conflict, restore from online backup, newer-schema refusal |
| B05 | Deny-by-default policy and principals | Done | Evaluator unit tests; hidden-resource and child-deny tests across every tool |
| B06 | Credential provider and admin entry | Done for the current identity | Real DPAPI round trip across restart; revoke, expire, rotate, damage; hidden prompt entry. Cross-identity denial is untested |
| B07 | Audit, projection, redaction | Done | Canary markers in credentials and hostile target output; every response, audit row, log line, export and stored file scanned |
| B08 | MCP adapter and client contract | Done for SDK client and Codex | Adapter driven over stdio by the SDK client; Codex CLI against the real adapter and broker |
| B09 | Restricted SSH collector | Done on fixture | Real SSH.NET transport and real helpers against the WSL sshd: pin mismatch, unauthorized key, closed port, DNS redirect, forced-command confinement, output bound |
| B10 | Docker observations and log policy | Done on local fixture | Projection tested in Python, through the scripted transport, and against a real daemon: only the granted container is returned, no command line, environment, label or mount appears, and a credential-shaped log line is redacted |
| B11 | Context, cache, pagination, budgets | Done on the synthetic provider | Cursor binding, health cache, output caps, one-slow-host isolation, bounded queue and connections, measured p95 at 25 hosts and 250 children |
| B12 | Canonical plan and approval | Done on synthetic targets | Digest, tamper, expiry, wrong requester, replay, concurrent submission |
| B13 | Journal, locks, worker, idempotency | Done on synthetic targets | Kill at each step boundary, missed start deadline, lock conflict |
| B14 | Restart actions and verification | Done on synthetic targets; provider proven on a real container | Lost response, unknown outcome, delivered-but-unverified, drift under lock. Real restart, stop and start of a throwaway container through the operate helper, verified by a newer start time; target-side allowlist refusal |
| B15 | Compose update and rollback | Broker side only | Validator rules; gates for invalid revisions, irreversible migrations, missing or unverified backups; partial rollout |
| B16 | Backup adapter and restore evidence | Broker side only | Evidence levels kept distinct; restore test needs an isolated destination. No real restore has been performed |
| B17 | Network adapter | Broker side only | Reservation rules and concurrency on a synthetic appliance |
| B18 | Next provider | Process observation only | `processes_list` on Linux. Product adapters need the owner's inventory |
| B19 | Scheduler and reporting | Core done | Due logic, single catch-up run, dedup, resolution, unreachable handling. No notifications |
| B20 | Plugin, tunnel, dashboard | Not started | No demonstrated need |

## Typed Linux host operations on the SSH connection

Added under ADR 043 to 047 on 2026-12-04 (version 0.5), in eight phases, each committed and tested on its own. Built and tested on synthetic fixtures only: a recording runner for the argv the broker builds, and an unprivileged sshd under `/tmp` on WSL Ubuntu for the helper and the sshd `Match` block.

### Built and tested

| Piece | State |
|---|---|
| Verdict `Review` | Always asks, even under an allow-all grant, once only; typed operations are never remembered and cannot become a pattern or a time window |
| Typed operations | System resources; systemd read/update/write; Docker read/update/write/delete; Kubernetes read/update/write/delete; file read/create/write/modify/delete. Closed `action` enums, argv built by the broker, class off means the tool is not offered. Golden argv tests with hostile values |
| Scope | Docker container names, Kubernetes namespaces (cluster-wide blocked when limited; Secrets and ConfigMaps never reachable), protected systemd units |
| Allow everything | Needs the risk acknowledgement; keeps the blocked-command patterns, never-touch paths, floors and the helper's limits |
| Helper 2.1.0 | `hello`, `exec` with a profile, `sys.resources`, `fs.*`; version 1 unchanged; embedded in the broker with its SHA-256; the connection test reports `helperReviewed` and `typedOperations` |
| File safety | `FsPolicy` (lexical) and the helper (real path, no link following, held descriptors); shared path vectors read by the broker, helper and portal tests; escape and race cases on the WSL fixture |
| Generated key | ECDSA P-256 in the broker, sealed, never returned; public half and fingerprint shown; rotation bumps the revision |
| Host setup | `admin.ssh.setup` and the portal's Host setup tab: instructions for the owner's own AI agent, sudoers lines (checked with `visudo -cf`), an sshd `Match User` block (checked with sshd's own parser on the fixture, including that other accounts are unaffected), Kubernetes RBAC text |
| Agent tools | `ssh_permissions` and `ssh_files`, read-only, `not_found` for a connection the agent may not use |
| Portal | Typed settings cards with Off / Allow / Review, container and namespace lists, a files editor with per-path verbs and a never-touch list, the Allow everything card with a typed confirmation, the Host setup tab. Walked in the built-in browser at desktop and phone widths against a mock API |

### Not verified

- **A real Linux host.** No real sshd account, `sudo`, `Match User` drop-in or sudoers file was installed anywhere but the WSL fixture, and the broker never connected to real infrastructure.
- **Real Docker behind sudo, and a real cluster with the generated RBAC.** The argv were checked as text and against fakes, not run.
- **A real AI agent following the generated instructions.** The text was reviewed and tested for hostile values; no agent has followed it.
- **The portal against a running broker in a browser.** The pages were driven in the built-in browser against a mock API, not against the real broker.
- **Races on a busy host, bind mounts inside an allowed folder and `openat2`** (not used).
- **CI.** The runners have no WSL, so the WSL tests skip there; that has not been run yet.

## Typed operations without the helper (login shell)

Added under ADR 048 on 2026-12-05 (version 0.6), in eight phases, each committed and tested on its own. Built and tested on synthetic fixtures only: a recording runner for the commands the broker sends, real `dash` and `bash` in WSL Ubuntu for the frame and the file scripts on a synthetic tree under `/tmp`, and the portal against a mock API.

### Built and tested

| Piece | State |
|---|---|
| Setting | `viaShell` (closed set, fixed order, omitted when empty); strict + `viaShell` refused; a standard section that is on but not listed refused; Allow everything now needs key sign-in under the helper (a 0.5 hole) |
| Frame | Constant `sh -c` frame with a 128-bit nonce, noise before the answer dropped, missing, repeated, misordered or wrong-nonce markers rejected, `outcome_unknown` for a change that cannot be read back, never retried; `env -i`, `timeout -k`, account home from a cached `getent` |
| Sections | system resources (no CPU percent), systemd, Docker and Kubernetes through the argv the helper path already builds, with `sudo -n` only where root is needed |
| Files | All five verbs through constant per-verb scripts; real-path link refusal, hard-link refusal in entry mode, SHA-256 guard for replace_text, atomic create and replace, no recursive delete; content at most 6 KiB, reads at most 48 KiB; the scripts run in WSL against a synthetic tree |
| Agent text | `ssh_permissions` (`mode`, `transport`, per-operation `via`, program locations) and `ssh_files` (`via`, limits), server instructions, operation descriptions |
| Test | `quoting`, `framing`, `shellNoise`, `shellTools.missing`, `typedOperations` for a connection with `viaShell` |
| Setup | `admin.ssh.setup` for a login-shell connection (`transport`), text that never handles the account's password and adds no forced command |
| Portal | Choice between the reviewed helper and the login shell; "Allow through password" (or "Allow through the login shell") per section behind a confirmation, a typed one for Files; "Use key sign-in" and the "Use Strict mode" callout removed; folding sections that start open when set; Host setup for both transports; "Switch to a PirateBrig-made key"; a new host opens on Host setup. Walked in the built-in browser at desktop and phone widths against a mock API |

### Corrections to 0.5

The 0.5 documents (ADR 047, the tool catalog and CONNECTIONS) said `ssh_permissions` returned a `refused` result, the program locations and the helper state. The 0.5 code returned none of these. They are corrected, and the program locations and the transport are now returned.

### Not verified

- **A real host.** No real `~/.bashrc` or `~/.zshenv`, non-POSIX login shell (fish, csh), busybox or non-GNU tool set, real `sudo -n`, or real password authentication (the WSL fixture uses the same exec channel with a key).
- **Large outputs through SSH.NET with the frame**, and the check-then-act window on a busy host.
- **The riskiest part:** all five file verbs through a shell, on an unconfined account. It was built to the owner's decision and tested on a synthetic tree; it has the weaknesses ADR 048 lists, which the reviewed helper does not.
- **CI.** The runners have no WSL, so the WSL tests skip there.

## csh and tcsh login shells (pfSense, FreeBSD)

Added under ADR 050 on 2026-12-07 (version 0.8) after the owner's pfSense router failed the connection test: its accounts get `tcsh`, and the broker quotes for a POSIX shell.

- **Built and tested:** the broker asks the host which family the login shell is (one fixed line, kept ten minutes per endpoint, asked again by every Test). A POSIX shell is sent the same bytes as before. A csh-family shell is sent `exec /bin/sh -c 'eval "$(printf "...")"'` with the command spelled in letters, digits and octal escapes, for `exec`, the typed-operation frame and the Test. Any other shell is refused before a command is sent. The Test reports `shell`, and the portal shows it as "Login shell". Tested with a recording runner (what is sent, what is refused, the cache) and with real `dash` and `bash` in WSL (the probe; hostile words, exit status and the frame through the csh line as a POSIX shell reads it).
- **Not verified:** a real `tcsh` or `csh`. WSL on this PC has neither, so the two tests that run the line through one are skipped; they run on a machine where `tcsh` or `csh` is installed in WSL Ubuntu. No pfSense or FreeBSD host was contacted by the broker. The typed sections (systemd, Docker, Kubernetes, files, system resources) use Linux programs and are not expected to work there; `exec` with allow and deny rules is.

## Test results

Last run 2026-12-07 (`scripts/test.ps1`), Debug build, Windows 10 Pro 19045, .NET SDK 10.0.402, after csh and tcsh login shells (ADR 050). WSL was available; the Docker engine was down on this PC, so the 4 Docker tests were skipped, and WSL has no `tcsh` or `csh`, so the 2 tests that run a real one were skipped.

| Suite | Tests | Result |
|---|---|---|
| PirateBrig.UnitTests | 261 | all passed |
| PirateBrig.IntegrationTests | 935 | 929 passed, 6 skipped (4 Docker engine unavailable, 2 no tcsh or csh in WSL), none failed |
| PirateBrig.SecurityTests | 121 | all passed |
| Portal front end (vitest) | 143 | all passed |

**Typed-tool pointers (2026-12-06).** On the production site an agent (Hermes) found `ssh_docker_read`, read its details and still sent `docker ps` through `ssh_exec`, which waited for review; the broker had offered the tool, so this was the agent's choice, not a broker fault. The `ssh_exec` and `ssh_rules` descriptions and `howRulesWork` now say to use a typed tool where one fits, `ssh_rules` lists `typedTools` per connection, and an `ssh_exec` answer of `approval_required` carries a `hint` naming the matching tool the agent is offered. This lowers the odds of the same choice; it cannot force it, and it has not been tried against Hermes or any real client. **Why Hermes did not use the typed tools (2026-12-06, found on the Hermes host at the owner's request).** The gateway (0.6.1) returned all 21 tools to Hermes's own token, and `hermes mcp test lan_mcp` listed them. The long-running Hermes gateway process had registered `lan_mcp` once, on 2026-12-05 with six tools, and never again, so its agent only had those six. Restarting the Hermes user service (`hermes-gateway.service`) made it register all 21. Nothing was wrong in PirateBrig or in Hermes's config (no tool filter); Hermes caches the list for the life of its gateway process, and the PirateBrig gateway keeps no session, so it cannot push a change. `connections_list` now carries `ifAToolIsMissing` so an agent can recognise this. A second, separate process also held the old list: the Hermes desktop app's own backend (`hermes serve --isolated`, started over SSH on 2026-12-05 14:19), which serves every desktop chat, kept its six-tool registration after the gateway restart, and `tool_describe` there reported the exact tool names as not available. It was stopped (SIGTERM) so the desktop app starts a fresh one when it reconnects. Hermes also hides MCP tools behind a keyword search (`tool_search`), and its search dropped `ssh_kubernetes_read` for a query containing "deployments" because the description never said it; the Kubernetes, Docker and systemd read descriptions now name what they list (deployments, pods, running containers and services, like `kubectl get`, `docker ps`). Not verified: that Hermes now calls `ssh_docker_read` or `ssh_kubernetes_read` for the original question.

The earlier 2026-12-05 run (0.6, after typed operations without the helper) had 892 integration tests (888 passed, 4 skipped); its first run had one failure (a cache of home folders shared across tests), fixed by keeping the cache per connector.

The 2026-12-04 run (0.5) had 261 unit, 796 integration (4 skipped), 121 security and 130 front-end tests. The 2026-12-03 run, with WSL and Docker available, had 261 unit, 566 integration (none skipped), 121 security and 96 front-end tests, all passing.

On GitHub's hosted Windows runners there is no WSL distribution, so the WSL-dependent integration tests report as skipped there (50 skipped in the 2026-12-06 run). That run also showed `SshSudoersVisudoTests` failing instead of skipping: the runner has a `wsl.exe` that answers with an error rather than throwing, and the test only skipped on an exception. It now asks WSL first and skips; the Windows CI job had failed on every push since the 0.5 systemd and Docker tests for that reason. The fix was run here (with WSL, both pass); the runner itself has not yet run it.

The integration suite needs WSL with an `Ubuntu` distribution for 19 of its tests (three of them publish the Linux build and run it under `/tmp` there, and one of those uses a second account, root, to show that another user is refused), four of which also need a running local Docker daemon with an `alpine` image already present (no image is pulled). Without it those tests report themselves as skipped with the reason; they do not pass silently.

## Connecting a client, Docker and the public repository

Added under ADR 038 on 2026-12-03, in three parts.

**Connect an AI client (portal).** A guided page (**AI clients**, then **Connect an AI client**) writes the settings for Claude Code, Codex CLI, Claude Desktop and Cursor / VS Code for each way in: the local adapter, `docker exec`, or the HTTPS gateway. The recipes are pure functions in `ui/src/clientSnippets.ts`, covered by unit tests (no token in any snippet, an unsafe agent name refused, each client and method) and a page test, and the page was looked at in the built-in browser. **Only the Codex CLI recipe has been run against a real client** (earlier, with the repository's own configuration). The Claude Code, Claude Desktop, Cursor and VS Code recipes follow each client's documentation and are marked "not tested" on the page.

**One container (Dockerfile, docker-compose.yml, deploy/docker/, DOCKER.md).** Built and run on this PC with Docker Desktop (Engine 20.10.14), synthetic data only, linux/amd64 only. Checked by hand: the broker, portal and gateway run as uids 10001, 10002 and 10003 with no root program; the volumes get the owners and modes the broker requires; the container turns healthy; the portal answers on the published loopback port and the gateway answers 401 without a token over TLS; uid 10004 starts the adapter and the broker accepts it as an agent, root is refused as an agent, and the agent uid is refused on the admin socket; the admin wrapper runs as 10005 and is accepted as an administrator; a stop takes about 2 seconds and exits 0; the credential key is unchanged across a restart; bad settings are rejected before anything starts; custom ports and hosts, the gateway turned off and a remapped public port all work. The image was rebuilt on 2026-12-03 on the current `aspnet:10.0-noble` base (.NET 10.0.15), and a Trivy scan of it found no fixable critical vulnerability (the first image, built on 10.0.11, had two, which is what the scan is for). **Not verified:** the first-run password and an approval walkthrough inside the container (the owner's step), Docker on another host or on macOS, arm64, user-namespace remapping, and any real workload.

**Stale sockets after a hard stop (fixed 2026-12-03).** The start script deleted the broker's old sockets as root, but the socket folder belongs to the broker and the container deliberately has no `CAP_DAC_OVERRIDE`, so a start where `/run` had survived a `docker kill` stopped with "Permission denied". The compose file's tmpfs `/run` is empty at every start, so only setups where `/run` outlives the container were affected. The script now removes them as the broker's own account with `setpriv` and the same restrictions as the programs, and stops with a message if that fails. `scripts/test-docker-stale-run.sh` uses the real compose file with `/run` as a disposable named volume and no automatic restart. On the unpatched image it reproduced the failure on the first restart. On the patched image it passed: a clean first start, three `docker kill --signal KILL` and `docker start` rounds (each healthy, sockets present, portal 200, gateway 401), a graceful stop and start, and a stale entry the broker cannot remove (the start stops with a message and starts nothing, then recovers once it is removed). The normal tmpfs configuration also starts healthy. Run on this PC only; the script is not in CI. This does not explain the earlier failure that caused the restart.

**Automatic releases (ADR 039, written 2026-12-03).** `VERSION` holds MAJOR.MINOR; `docker.yml` gives every push to `main` the next patch number from the tags (`scripts/next-version.sh`), builds and scans the image, publishes it when Docker Hub is configured, then creates the tag and GitHub release in a separate job that is the only one with write permission. Nothing is committed back to `main`. **Checked locally:** `scripts/test-next-version.sh` (12 cases on throw-away repositories), actionlint on the workflows, a full solution build, the version appearing in the built assemblies (`0.1.0` from `VERSION`, `0.1.7` when overridden), the Dockerfile's version-stamp shell logic on its own, and all suites afterwards (unit 261, security 121, UI 96, integration 566 with 30 skipped because Docker and WSL were not responding while the disk was full; the last full run with them was 0 skipped). **Not verified:** an image build with a version (the disk filled and Docker stopped responding), any run on GitHub (the version job, the tag and release creation, the `--notes` with `--generate-notes` combination), and the Docker Hub tags. The first run after this lands should be watched.

**Portal container mode (ADR 038).** `mode: "container"` with `listen` and `publicPort`; refused in any other mode. `PortalContainerModeTests` (integration) and the container cases in the portal's front-end tests cover the refusals (public peer, wrong Host or Origin, the server-mode routes staying 404, the token file mode) and a remapped public port.

**Repository and CI.** MIT licence, README, security policy and contribution files; spikes, the repository's own `.mcp.json` and `.codex/config.toml` and a tracked `.pyc` removed (client configuration examples are under `docs/examples/`). Workflows: `ci.yml` (Windows build and all test suites, Linux harness, front end, Docker image smoke test, gitleaks), `docker.yml` (build, Trivy, publish only when the repository variables and secret are set), `codeql.yml`, Dependabot. All four validated with actionlint; the Docker smoke checks and the Trivy and gitleaks commands were run locally in the same form. **No workflow has run on GitHub, nothing has been pushed to Docker Hub, and CodeQL has not run.** Hosted Windows runners have no WSL, so the 19 WSL-dependent integration tests skip in CI, and the Linux harness job covers the Linux identity and permission checks instead. gitleaks on the old history found only synthetic test credentials (now allowed by `.gitleaks.toml`); the history is replaced by a single commit before publishing.

## Local mode, server deployment and the Connections portal

Added under ADR 026, 027 and 028 on 2026-11-25.

**Local mode (ADR 026).** "Development mode" is now single-account mode. In it the owner can approve a plan for any provider; the restriction to synthetic targets is gone by the owner's decision. In a separated installation an agent identity still can never approve. Tested both ways with the SSH provider on a scripted transport. No real host has been changed.

**Linux (ADR 027).** The broker, adapter, CLI, portal and gateway build for `linux-x64`. Unix sockets with kernel-reported user ids replace pipes and SIDs; an AES-GCM key file replaces DPAPI. Tested with the real code in WSL: 13 checks covering a tool call over the socket, the password on the admin socket, a client refusing a socket owned by another account, a second broker refused, sealed credentials and tamper detection, restart, and refusal to start with a writable socket directory, an open data directory or a readable key file. A second account (root) was refused on both channels.

**Remote clients (ADR 027, 028).** Over SSH: the real Linux adapter was run as a forced command would run it and listed tools over the socket. Over HTTPS: bearer tokens verified by the broker on a gateway-only endpoint, and a gateway built on the official SDK's HTTP transport. The real Linux gateway was run in WSL with a throwaway certificate: plain HTTP refused, 401 without a token and with a wrong one, 200 and a tool list with a valid one. An SDK client was driven through the gateway on Windows.

**Portal.** Rebuilt around Connections: a guided new-connection flow (details, authentication, host identity, access, review, verify), a page per connection (check, edit, host key, access, log sources with their state, activity, remove), credentials with where they are used, access by connection, AI clients (local registration, SSH commands, tokens shown once), approvals with reconcile and emergency stop, scheduled checks, audit with filters, settings. New broker methods behind it: fetch a host key for confirmation, test a connection before enabling it, read log source state, remove a connection. Walked by hand on a published copy with the demo provider: first run, password, demo connection, check, identity, operator access, a maintenance window, then a plan created over the agent pipe, approved in the portal, executed, verified "passed", and a second use of the approval refused. Checked in dark, light and phone-width layouts.

Not done or not verified:

- **The install scripts have never been run.** `deploy/linux/install.sh` passes `bash -n`, the three unit files pass `systemd-analyze verify`, and `deploy/windows/Install-PirateBrigServer.ps1` parses. That is syntax, not behaviour. No server exists to run them on, and running them creates accounts and services, which is the owner's to do.
- **systemd hardening against the .NET runtime is untested.** The units use a system-call filter that returns an error for a refused call instead of killing the process, to lower the risk, and deliberately omit `MemoryDenyWriteExecute`.
- **SSH to a Windows server is untested.** The agent pipe refuses network logons and a Windows OpenSSH key login may count as one. `AgentPipeAllowsNetworkLogon` exists for this; whether it is needed or sufficient is unknown. This PC has no SSH server, and installing one needs elevation.
- **A real second account on Windows** is still untested (item 2 under "Owner-gated work").
- **No real host was contacted.** Host-key fetching was tested against the disposable WSL sshd only; the new-connection flow was walked only as far as the details step for an SSH host, and completely for the demo type.
- **Registering a client from the portal was not clicked**, to avoid changing the owner's Codex or Claude configuration.
- **Claude Code and Codex were not run against the gateway**, and their behaviour with a private certificate authority is unknown. The command shown for Claude Code follows its documented `--transport http` and `--header` options and was not executed.
- **The portal is not served over the network.** On a server it is reached through an SSH port-forward.
- **Compose staging, backup records and update records** are still CLI-only.
- **Connection status in the list is from a check you run**, not continuous monitoring. Scheduled checks and their findings are on their own page.
- **Removing a connection deletes its findings and Compose and backup records** along with it. Audit records are kept.

## Administrative password and configuration portal

Added under ADR 025. The broker's administrative channel needs a password session, and the portal is logged-in. The page list below is as it stood then; the section above describes the portal as it is now.

What exists:

- **Broker**: password set once, login, logout, change; in-memory sessions with idle and absolute limits; a growing delay after wrong passwords; the tamper seal; broker settings stored in the database (`admin.settings.get` and `set`) and applied at the next start.
- **CLI**: every command asks for the password at a hidden prompt, runs and logs out. New commands: `password init`, `password change`, `settings get`, `settings set`, `seal accept`.
- **Portal**: first-run setup without a login until `broker.json` exists; then set-password and login pages, a session cookie, a logout button, and a blocking panel when the tamper seal reports a change. New or extended pages: edit a host, replace a host key pin, log sources, add an identity or a single rule, maintenance windows, schedules and findings, broker settings, the startup file, and password change.

Verified by tests: no administrative method works without a session, with a made-up one, after logout, after the idle limit or after the absolute limit, with the method list taken from the dispatcher itself (14 new security tests). No portal route except login and first-run answers without a session, with the route list taken from the route table (19 server tests, 15 front-end tests). The password and tokens were searched for in the audit rows, exports, logs and every file in the data folder.

Verified by hand on a published copy in a scratch folder, with a throwaway password and the synthetic provider only: first-run setup, set password, login; 13 portal routes, the raw admin pipe and the CLI all refused without the password; a direct edit of `broker.json` produced the tamper panel naming the startup file; after a password change the old password and the old session were refused.

Not done, and what the password does not do:

- **The files are not private.** Broker, agent and administrator still share one Windows account. A program running as that account can read `state.db` and `broker.json`, decrypt stored credentials, edit those files or replace the password hash. The seal reports such edits afterwards. Only a separate broker account prevents them (item 1 under "Owner-gated work").
- **First password.** Until one is set, any program running as the account could set it first.
- **No password recovery.** Losing it means restoring the data folder from a backup or starting a new store.
- **Registering a client from the portal was not clicked during verification**, to avoid changing the owner's Codex or Claude configuration; a test records the command instead.
- **The 600,000-iteration login cost was not measured**; tests use a low count for speed. Login in the hand check took well under a second.
- The front end is built by `scripts/publish.ps1`, not by MSBuild.

## Owner-gated work

These are not things the agent should do, or can do, on its own. Until they are done the system must be treated as a development build.

1. **Separate identities (B02).** This is what makes the broker's files private from an agent. The code and install scripts for a separated server installation now exist (ADR 027) and have not been run: creating the accounts and services is the owner's action and needs elevation. The broker refuses a configuration where one identity is both agent and administrator unless `SingleAccountMode` is set. In that mode, by the owner's decision (ADR 026), plans for real hosts can be approved, and the administrator password is the only barrier.
2. **Identity tests on a disposable Windows machine.** The DPAPI and ACL claims are tested for one identity. Proving that a second account cannot read the store or open the admin pipe needs a second account on an isolated machine.
3. **Client approval in Claude Code.** The project-scoped fixture server shows as pending approval. Approving it is the owner's action.
4. **Host choice.** This PC runs Windows 10 19045. Confirm it still receives security updates before it holds real credentials, or use the Linux management host option in DEPLOYMENT.md.
5. **Target helper installation.** `target/piratebrig-observe` and `target/piratebrig-operate` need human review and installation on each managed host. See TARGET_HELPER.md. The broker never installs them.
6. **First real host.** Choosing a non-critical Linux host, verifying its SSH host key out of band, and enrolling an observe credential through `piratebrig-admin` is a separately authorized pilot.
7. **Product decisions for phases 4 to 6.** Answered by the owner on 2026-11-25: no backup product yet, skip the network adapter, and none of the listed Phase 6 products. Those adapters are therefore deferred by decision, not pending work. They reopen when the owner names a product and version.
8. **Real writes through the full approval path.** A real throwaway container has been restarted, stopped and started through the operate helper over SSH, with a temporary root-owned allowlist, and each effect verified by re-observation; a container not named in the allowlist was refused on the target. That test calls the provider directly. The complete path (plan, approval, worker) has run against synthetic targets and, up to approval, against the SSH provider on a scripted transport. Since ADR 026 the broker would accept such an approval for a real host in single-account mode; doing so is a separately authorized step that has not been taken. A real service restart, which also needs a sudo rule, has not been performed.
9. **Data release policy.** Free-form logs are off for every source by default. Enabling a source is an administrative decision per resource.

## Known gaps and limits in the code

- **No installer, service registration, or signed release.** `piratebrig-broker` can run as a Windows service in principle (`AddWindowsService` is wired) but this has not been exercised. Running it from this writable checkout is not a secure installation.
- **Logging is the built-in JSON console logger**, not Serilog with rolling files as ADR 013 proposed. File rotation and retention of diagnostic logs are not implemented. See DECISIONS.
- **No OpenTelemetry metrics.** The request, denial, latency and queue metrics listed in SECURITY.md are not exported. Queue depth and open operations appear in `piratebrig-admin status`.
- **Audit hash chaining and off-host archival are not implemented.** The audit table refuses updates and deletes through triggers; that is not protection against the broker identity or a host administrator.
- **MCP resources and prompts are not implemented.** Tools and polling are the only surface, which the plan defines as the baseline.
- **`host.reboot`, `compose.restart` and `container.update` are not implemented.** They are absent from discovery or rejected.
- **Maintenance windows cannot cross midnight.** Register two windows instead.
- **Schedules are fixed intervals in UTC**, so there is no time-zone or daylight-saving behaviour in the scheduler to test. Maintenance windows do handle daylight saving and are tested.
- **Performance is measured only on the synthetic provider.** At 25 hosts and 250 child resources, over the real pipe and SQLite store on this PC, p95 was about 3 ms for a cached inventory page and for cached health when run alone, and about 17 to 18 ms with the rest of the suite running in parallel (targets: 250 ms and 500 ms). `workloads_list` at 100 items was 21 ms alone and 92 ms under load. Real provider latency is not included and will dominate.
- **Connections are bounded with backpressure.** The agent pipe offers 15 concurrent connections and the admin pipe 3. Further clients wait in their own connect timeout; the adapter reports that as a retryable `target_unavailable`.
- **The restricted-token ACL test is weaker than a second account.** It shows the OS refuses a token that lacks the listed SID. It does not exercise a different user profile, logon session or DPAPI key.
- **SSH connections are not pooled.** Each call opens and closes a connection. That is simple and safe, and slower than the pooled design in ARCHITECTURE.md.
- **A grant scoped to one child works for child-level tools only.** It lists and reads that workload or service and gives no host metrics, system logs or other children.
- **Redaction is a tested containment contract, not a proof.** It removes registered secrets, common encodings of them, and common credential shapes. An unknown secret in free-form text can still pass.


## Portal redesign — 2026-12-14

The full portal uses a shared dark/light/system visual system and responsive grouped navigation. Connections have search/filter controls, categorized setup, staged SSH configuration with preserved host-key and access confirmations, clearer test evidence, and connection activity. Keyboard dialogs/tabs, field errors, navigation guards, and retry states were improved. No backend authorization or production deployment changed. Production frontend build passed; 152 frontend tests passed. An isolated browser audit rendered 184 synthetic states at six widths without page overflow or runtime exceptions. See [PORTAL_REDESIGN.md](PORTAL_REDESIGN.md) for exact scope, commands, screenshots, skill adaptations, and limitations. Commit-only delivery; no push.
