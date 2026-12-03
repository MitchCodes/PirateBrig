# Connection types

One page per connection type: what an agent can do with it, what the portal asks for, what is stored as the secret, and what is not covered. All types are set up with a form in the portal (Connections, then **New connection**). The form builds a configuration document; the broker validates it and names any bad field. The document is shown under "The configuration this sends", and it never contains the secret.

How a call is judged is the same for every type (ADR 029, 030): a grant for the agent, then the connection's own rules. Deny and blocked rules win over everything, including a time-limited "allow all". A call that matches an allow rule runs; a call that matches nothing waits for approval; a call that matches a block rule is refused. The Permissions tab and the rule tester show the verdict without running anything.

Every type was built and tested **on this PC with fake servers, local files or a disposable fixture. None was run against a real account, server, cluster or mailbox.** The target's own permissions (a read-only database user, a fine-grained token, a service account) are stronger than any rule here, and each form says to use them as well.

| Type | Operations | Secret |
|---|---|---|
| SSH | exec | private key or password |
| Directory | list, read, create, overwrite, rename, delete | none |
| SQLite | query, execute, schema | none |
| Git | status, log, diff, fetch, pull, commit, branch, switch, push, push_force | none |
| SMTP | send | password (optional) |
| GitHub | repo_get, contents_read, contents_write, issues_list, issue_create, issue_comment, pr_list, pr_create, pr_merge, workflows_list, runs_list, workflow_dispatch, run_cancel, run_rerun, releases_list, repo_update | token |
| Slack | channels_list, history, post, react, dm_send, dm_history, files_list, file_read, file_upload | bot token (`xoxb-`) |
| Discord | channels_list, messages, send, dm_send, dm_messages, attachment_read, file_send | bot token |
| Pinecone | indexes_list, query, fetch, upsert, delete, delete_all | API key |
| Gmail | labels_list, search, read, draft_create, send, labels_modify, trash, delete_permanently | OAuth client id and secret (JSON), then a refresh token the broker adds |
| Google Drive | files_list, file_get, file_read, folder_create, file_create, file_update, file_trash, file_share | the same |
| Docker | containers_list, container_inspect, container_logs, container_start, container_stop, container_restart, image_pull, container_run, container_exec, container_remove | CA, client certificate and key as JSON (only for TLS to a `tcp://` engine) |
| Kubernetes | namespaces_list, list, get, logs, apply, delete, scale, rollout_restart, exec | JSON `{token, ca?}` |
| PostgreSQL, MySQL/MariaDB, SQL Server | tables, query, execute, schema | JSON `{password, ca?}` |
| MongoDB | collections_list, find, aggregate, insert, update, delete | JSON `{password, ca?}` |
| Demo store | read, write | none |
| Linux host (managed) | the earlier homelab tools; a separate list in the portal | its own credential |

Tool names an agent sees are `<type>_<operation>`, shown only for operations it holds a grant for. Results are cut at 64 KB.

## Secrets in the portal

The secret field is a password-style box, sent once with the form and cleared from the page whether or not the broker accepts it. Where the secret has parts (Kubernetes, the databases, Docker TLS, Google) the form has one box per part and builds the JSON. On an existing connection, leaving the secret empty keeps the stored one. A connection's secret is sealed by the broker (DPAPI on Windows, the key file on Linux) and never returned to the portal or an agent. See SECURITY.md for what that does and does not protect on a single-account PC.

## SSH

Two modes. **Standard**: the agent sends a list of words, the broker quotes each word and hands the result to the account's login shell; allow and deny patterns must match the whole quoted command. A login shell such as bash still reads `~/.bashrc`, so a command allowed to write there can widen itself. **Strict**: the reviewed helper `target/piratebrig-exec` on the host, bound to the key as a forced command, runs the words directly with no shell. Install it by hand first (TARGET_HELPER.md). A host without it refuses every command; the connection test says so. Strict mode has no raw shell grant. Programs that run other programs (`sh`, `env`, `find`, `awk`, `git`, `sudo`, editors, interpreters) make any allow rule that matches them unsafe; the broker names them and the form asks you to confirm. The host key is pinned; a fetched key must be compared with the host's own before it is accepted.

## Directory, SQLite, Git

- **Directory:** one folder. Names are relative; links, the broker's own folders, `*.token` files and any `.git` path are refused; blocked paths are hidden. Reads and writes are bounded (a write is limited to 60,000 characters per call). A path checked and then used can be swapped for a link in the gap; keep nothing sensitive in the root.
- **SQLite:** an existing file, never created. Which tables a statement touches is decided by SQLite's own authorizer, through views and triggers. One statement per call; PRAGMA, ATTACH, VACUUM, transactions and file functions never run. It limits which tables, not how expensive a statement is beyond the row and time limits.
- **Git:** one local repository, fixed operations; the agent names branches, configured remotes and relative paths, never a URL, flag or command line. Environment cleared, hooks and similar overridden. No credential is passed, so only remotes that need none work. Blocked branches are never written; force-push is a separate operation and the connection must allow it.

## SMTP, Gmail, Google Drive

- **SMTP:** plain-text mail from one fixed address. The agent chooses recipients, subject and body, not the sender, headers, attachments or server. STARTTLS is required and the certificate is validated; unencrypted only to this machine. An hourly limit cannot be approved away and is counted in memory, so it restarts with the broker. Sending is high risk and is decided in the portal, never in chat.
- **Gmail and Drive** sign in through **your own** Google Cloud OAuth client (ADR 034). In Google Cloud create an OAuth client of type *Web application*, enable the Gmail or Drive API, and add the redirect address the connection page shows (`http://127.0.0.1:<portal port>/oauth/callback`). Save the client id and secret in the form, create the connection, then press **Sign in with Google** on its page. The portal returns from Google to its own callback page, which finishes the sign-in once; the token stays in the broker. The permissions you tick are a ceiling: Google is asked only for the scopes they need, and an operation outside the list is refused even if a grant allows it. The full Gmail scope is requested only if permanent delete is ticked, and Drive write and share need Google's full Drive scope because a narrower one cannot change existing files. Gmail labels, Drive folders and recipients are ruled; Drive sharing is to named people only. Mail and file text is bounded and marked untrusted. A Google project left in "Testing" issues refresh tokens that expire after seven days; publish it or expect to sign in again.

## GitHub, Slack, Discord, Pinecone

- **GitHub:** repositories are `owner/name`; allowed ones run, others ask, blocked ones are refused. Protected branches (default `main` and `master`) are never written to or merged into. Files are written to a named branch. A merge pins the head commit that was checked. **Workflows** can be listed, started, cancelled and re-run; starting and re-running run repository code, so they are high risk. `repo_update` edits description, homepage and topics only, not settings that change who can see or push to the repository. Releases can be listed, not created. A merge into a protected branch is refused only after the pull request is read, because the base is not known before.
- **Slack and Discord (for agents):** channels by id; denied channels are hidden from listings. Posts cannot ping anyone (Slack's `<!` markup is refused and mention parsing is off; Discord's `allowed_mentions` is empty). Direct messages follow person rules like channels: a person on the allow list is messaged (or the conversation read) at once, anyone else asks, a blocked person is refused. Files are small text files, listed, read and uploaded under the channel rules. Messages read are bounded, cleaned and marked untrusted. The broker refuses to store the same bot token here and as an approval channel's token, in either order.
- **Pinecone:** rules name an index (`docs`) or one namespace (`docs/team-a`; the default namespace is `__default__`). Deleting a whole namespace is a separate operation at the highest risk. The index's data host must be a Pinecone host over https. Metadata read back is cleaned and marked untrusted.

## Docker and Kubernetes

- **Docker:** a unix socket, a Windows named pipe or TCP. TCP to another machine needs TLS with a CA you store; plain TCP only to this machine. Containers are confined by name patterns and images by rule. `container_run` never sets privileged mode, host networking, host PID or IPC or added capabilities, always sets no-new-privileges and a memory limit, bind-mounts only under folders you list (read-only unless listed as writable), and publishes ports on loopback unless you allow public ones. `container_exec` is argv, ruled like SSH. Logs and inspect output are bounded and never include environment variables. Not covered: networks, volumes, builds, swarm.
- **Kubernetes:** the API server with one bearer token; give it its own service account. Namespaces and kinds are ruled; **Secrets cannot be reached at all**. `get` returns a short summary and never environment values. `apply` refuses privileged mode, host networking, host PID or IPC, host paths and ports, secret or projected volumes, secret references in the environment, added capabilities and any service account but the default; those are refused, not asked about. Scale is capped. `exec` is argv, ruled like SSH. Not covered: custom resources, RBAC, nodes, port forwarding, attach.

## SQL databases and MongoDB

Parsing is not a security boundary, so these are layered (ADR 033).

- **PostgreSQL, MySQL/MariaDB, SQL Server:** the text is read strictly (one statement, no executable comments or backslashes, it must begin as the operation says, no system schemas, no file, sleep or remote-server functions); tables are ruled by name; the engine's own plan is requested and the tables it reads or writes are checked, which catches a view over a denied table; a query runs in a read-only transaction where the engine has one; values travel as parameters; rows and time are limited. Limits to know: SQL Server has no read-only transaction, so only the plan check stands in for it; a pinned CA certificate is not supported for SQL Server; MySQL's plan output names no schema, so MySQL table rules match bare names; PostgreSQL partitions and triggers are not seen by the plan check; a column with a blocked table's name also blocks the statement, on purpose. A database account with only the rights you mean is the strongest layer.
- **MongoDB:** every collection a call reaches, including through `$lookup`, `$unionWith` and `$graphLookup`, is ruled; only listed pipeline stages run (no `$out`, `$merge`, `$currentOp`, `$collStats`, change streams or search); `$where`, `$function` and `$accumulator` are refused; updates are operator-only and touch one document unless asked; calls have a time limit and a document limit. Arguments nested deeper than 12 levels are refused. Operators that evaluate expressions (`$expr` and the aggregation operators) cannot be enumerated here; the database role and the time limit bound them.

## Linux hosts (managed)

The earlier homelab host tools. See GETTING_STARTED.md and TARGET_HELPER.md.
