# Getting started

This is the quick way to run the broker on your own PC, next to your AI agents, and manage it from a local web portal. To put the broker on a separate server instead, see "Server installation" in DEPLOYMENT.md.

Prerequisites: Windows, .NET SDK 10.0.402, Node.js 22 or later (to build the portal once).

## 1. Publish

From the repository root. The install folder must be outside the repository.

```powershell
powershell -ExecutionPolicy Bypass -File scripts/publish.ps1 -Root C:\PirateBrig
```

This builds the portal and publishes the programs into `C:\PirateBrig`. It starts nothing.

## 2. Start the portal

```powershell
C:\PirateBrig\portal\piratebrig-portal.exe
```

It answers on `http://127.0.0.1:5174/` only and opens your browser. Closing the window also stops a broker the portal started.

## 3. First run

1. **Set up and start.** Writes the configuration with your account in it and starts the broker. Leave "Include a demo connection type" ticked if you want to try things without a real host.
2. **Set the administrator password.** 12 characters or more. Do it straight away: until a password exists, any program running as you could set one first. There is no reset.

You are then logged in. The Overview page lists what is left: add a connection, create an AI identity, give it access, connect your AI client.

## 4. Enroll an agent, add a connection, give permissions

PirateBrig is a gateway: an agent can use a connection only after you enroll it and grant it something.

1. **Enroll the agent.** AI clients, then "Enroll an agent", and give it a name such as `claude-code`. Its token is written to a file beside the adapter and never shown. The page then shows the command that registers your AI client as that agent.
2. **Add a connection.** Connections, then **New connection**, and pick a type. Each type has its own form: SSH (standard or strict mode, with allow and deny command rules), Directory, SQLite, Git, Email (SMTP), GitHub, Slack, Discord, Pinecone, Gmail, Google Drive, Docker, Kubernetes, PostgreSQL, MySQL/MariaDB, SQL Server and MongoDB, plus a Demo store for trying things and Linux host (managed, below). What each one can do, what it asks for and where it stops are in CONNECTIONS.md. Secret boxes are sent once and cleared; "The configuration this sends" shows the document the form builds, without the secret. A new connection is created switched off; use **Test**, then **Switch on**. For Gmail and Drive, create the connection with your Google client id and secret, then press **Sign in with Google** on its page (CONNECTIONS.md says how to set up the client and which redirect address to register). Nothing here has been run against a real account yet, so treat the first use of each type as a trial; use the target's own narrow permissions as well as these rules.
3. **Give permissions.** Open the connection's **Permissions** tab. Pick the agent, the operation (or all), and Allow, Ask me first or Refuse, with an optional number of hours. For a temporary open door use "Allow all for 2 hours" (or 1, 8, 24). Blocked rules, such as a denied command, folder or table, are still refused during an allow-all. The agent sees only the tools it has been granted.
4. **Approve requests.** When an agent asks for something outside its rules, it waits. The request appears under **Approvals**; read the exact arguments and approve once, approve and remember, approve for a number of hours, or refuse. For an SSH command whose arguments change (a service name, a number of lines) you can also allow a pattern: pick which words may change, for example `journalctl -u <any name> -n <any number>`. Only those words can differ, and each is one plain word; nothing can be added after the last word.
5. **Optional: approve from Slack or Discord.** Approvals, then **Slack and Discord**. Create a Slack app (Socket Mode and Interactivity on, `chat:write`, invited to the channel) or a Discord bot, paste its token or tokens, name the channel, and list the people who may approve by their IDs. Press **Test** before switching it on. By default a person can approve once or refuse reads and writes in chat; everything else stays in the portal. On the same page you can raise what chat may decide (destructive changes, or everything including `ssh_exec`; the message then shows the whole request, which is sent to Discord or Slack, and a request too long to show stays in the portal) and, for Discord, switch on the lasting buttons: always allow exactly this, and allow anything on the connection for 1, 4 or 24 hours. A connection set to Review only ever offers approve once, and a pattern rule always needs the portal. This has not been run against a real Slack or Discord yet, so treat the first use as a trial.

What the rules protect and what they do not is in STATUS.md ("Limits worth knowing"). On your own PC the agent runs as your account, so a hostile program could read its token file; a separate server installation avoids that.

### Linux hosts (managed)

The sections below describe the earlier homelab host tools, now the "Linux host (managed)" type under **Linux hosts** in the sidebar.

Linux hosts, then **New connection**.

- **Demo host** adds a synthetic host that never touches the network. One click.
- **Linux host** or **Docker host** walks you through six steps:

| Step | What you give |
|---|---|
| Details | A name, the host's IP address and SSH port, what the broker may look at, and the systemd services to watch |
| Authentication | A stored credential, or a new SSH key or password. A new secret goes to the broker when you continue and is cleared from the page |
| Host identity | The host's SSH key fingerprint. "Fetch the key" reads it over the network; you then have to confirm you compared it with what the host itself prints, because a fetched key proves nothing by itself |
| Access | Which AI identities may use the connection, as observer (read only) or operator (may ask for changes), and whether they may read logs |
| Review | A summary, and the broker's own preview of what it will add |
| Verify | The broker connects, compares the host key and tries the credential. You switch the connection on when the check passes |

**SSH host.** On an SSH connection choose how PirateBrig reaches the host: the reviewed helper (recommended: Strict mode, key sign-in, a one-time setup) or the login shell (no helper, works with a password or a key, less secure). Then under "What the broker may look at and change" choose Off, Allow or Review for system resources, systemd, Docker, Kubernetes and files; with the login shell each section is first allowed with its own "Allow through password" button, after a warning. Choose "make a key pair" for the key. The connection's **Host setup** tab shows the public key and a block of instructions to hand to your own AI agent, which sets the host up after showing you its plan. Run **Test** afterwards: it reports whether the helper on the host is the reviewed one (or, for the login shell, whether quoting and the answer frame work and the programs are there) and whether typed operations are ready. Details are in CONNECTIONS.md.

A host reached through the helper needs the small reviewed helper installed first (TARGET_HELPER.md); one reached through the login shell needs an account and, for what you allowed, a few sudo lines, which the Host setup tab writes. A new connection is created switched off.

Each connection has its own page: check it, switch it on or off, edit it, replace its host key pin, change who has access, turn log sources on or off, see its recent activity, or remove it.

## 5. Connect your AI client

AI clients, then **Connect an AI client**. The page walks through four steps: enrol an agent, choose the client and how it reaches PirateBrig (a local program, SSH, `docker exec`, or the HTTPS gateway), copy the settings it generates, and give the agent a permission on a connection. It covers Claude Code, Codex CLI, Claude Desktop, Cursor and VS Code, and a generic recipe for others. Only Codex CLI has been run against this project; the other recipes follow each client's published documentation and say so on the page.

The short version, for a program on this PC (replace the path with the one the page shows):

```powershell
claude mcp add piratebrig -- "C:\PirateBrig\mcp\piratebrig-mcp.exe" --agent claude-code
codex mcp add piratebrig -- "C:\PirateBrig\mcp\piratebrig-mcp.exe" --agent claude-code
```

A new agent sees no tools: tools appear only for operations it has been granted. In the client, ask it to call `connections_list` to check that the path works. An agent that may run commands on an SSH connection also has `ssh_rules`, which lists the commands that run at once and those that are always refused. An operation set to Ask answers `approval_required`; the agent then calls `approval_wait` while you decide under **Approvals**. A token is never part of a generated snippet. For the gateway it comes from an environment variable, a prompt, or the placeholder you replace.

## 6. Approving changes

The AI cannot change anything by itself. When you ask it to restart something, it writes a plan. The plan appears under **Approvals**, with a count in the sidebar. A notice also appears when a new one arrives. Open it, read the exact document, and approve. The approval works once and covers exactly what you read.

Before any change can be planned you need a maintenance window (on the same page) and an AI identity with operator access on that connection. **Emergency stop**, top right, withdraws waiting approvals and blocks new ones until you resume.

If the broker sends a change and cannot confirm what happened, it stops instead of sending it again. The operation shows "needs attention"; look at the host and use **Settle** to record what you found.

## Development with .NET Aspire

For working on PirateBrig itself, `src/PirateBrig.AppHost` starts the published programs under the Aspire dashboard (state, health, console output, start and stop). It is a development convenience, not an installation: it does not set anything up, and the portal is still where you set the administrator password, create connections and enrol agents. Prerequisites are the same as above; nothing else is installed.

```powershell
powershell -ExecutionPolicy Bypass -File scripts/dev.ps1 -Publish
```

`-Publish` runs `scripts/publish.ps1` into `%LOCALAPPDATA%PirateBrigdev` first (it needs Node.js 22 or later); leave it off on later runs to use what is already there. You can also just run the AppHost from Visual Studio (F5, project PirateBrig.AppHost) or with `dotnet run`: when nothing is published yet it runs the same publish script itself, as a step called "publish" in the dashboard, and starts the portal when that finishes. Publishing only builds and copies; it starts nothing. If the publish fails, the portal stays unstarted and the step's output is in the dashboard. Set `PirateBrig:Publish` to `false` to stop instead. To pick up code changes later, stop the AppHost and run `scripts/dev.ps1 -Publish`. `-Root <folder>` picks another folder, which must be outside the repository. The dashboard opens, with a link to the portal at `http://127.0.0.1:5174/` (the port comes from the portal's `portal.json`). From the portal, **Set up and start** works as in step 3 and starts the broker.

What shows in the dashboard: the portal, always; the broker and the HTTPS gateway only after they are published and configured (a `broker.json` or `gateway.json` beside the program), and then waiting for a click rather than starting by themselves. Do not start the broker from the dashboard and from the portal at once: the second one is refused. The AppHost passes the programs no settings, because they read one JSON file beside themselves and ignore the environment on purpose.

Settings for the AppHost alone, in `src/PirateBrig.AppHost/appsettings.json`, user secrets or an environment variable of the form `PirateBrig__Root`: `PirateBrig:Root` (the folder) and `PirateBrig:OpenBrowser` (let the portal open its own tab; default off). If the folder is inside the repository, or nothing is published and automatic publishing is off, it prints why and exits with code 4. In VS Code the launch configuration "PirateBrig AppHost (Aspire, development)" runs the same program. Ctrl+C in the window that runs it stops the AppHost and the programs it started.

Tested here: from an empty folder the AppHost ran the publish step (exit code 0) and then started the portal; with a folder already published it started the portal directly; the portal answered on its port and showed as Healthy, with the broker and gateway absent because they were not configured; `aspire stop` (the Aspire CLI that `dotnet run` fetched into the NuGet cache; it is not on PATH) stopped everything; both refusals above. Not tested: the broker and gateway resources, the HTTPS launch profile, and the VS Code configuration.

## What local mode means

The portal shows a "Local mode" badge. Your AI agents run under the same Windows account as the broker.

The administrator password protects the three ways of administering the broker: this portal, `piratebrig-admin`, and the broker's administrative channel itself. An agent that does not know the password cannot add a connection, change access, register a credential, or approve a plan through any of them.

It does not make the broker's files private. A program running as you, an AI agent included, could still:

- read `data\state.db` and `broker\broker.json`;
- decrypt the stored credentials, because Windows protects them per account, not per program;
- edit those files, or replace the stored password hash;
- use a browser you are logged in with.

Direct edits are detected, not prevented: the broker keeps a seal over identities, access rules, host key pins, connections, settings and the startup file, and the portal shows a blocking warning naming what changed. If your password stops working and you did not change it, stop the broker and restore the `data` folder from a backup.

In this mode you can approve changes to real hosts. That was a deliberate choice (ADR 026), and it means the password is the only thing between an agent running as you and such a change. Read each plan before you approve it. If that is not enough separation for a host you care about, put the broker on a server.

## The command line

Everything the portal does is also available from `piratebrig-admin`. Each command asks for the password at a hidden prompt; it is never read from an argument, an environment variable or piped input.

```powershell
C:\PirateBrig\cli\piratebrig-admin.exe status
```

```powershell
C:\PirateBrig\cli\piratebrig-admin.exe password change
```

## Moving an installation made before the rename

If you ran the earlier "homelab" version, its data folder cannot be opened as it is. The rename changed what stored credentials are sealed to, so the new broker could not read a single old credential. `piratebrig-broker migrate-from-homelab` makes a new data folder from the old one and seals every credential again. It is offline and only reads the old folder.

1. Stop the old broker (and its portal and gateway).
2. Run it as the account that ran the old broker. That account's DPAPI (Windows) or key file (Linux) is what opens the old credentials.

   ```powershell
   C:\PirateBrig\broker\piratebrig-broker.exe migrate-from-homelab --from C:\ProgramData\HomelabBroker --to C:\ProgramData\PirateBrigBroker --old-startup C:\Homelab\broker\broker.json --new-startup C:\PirateBrig\broker\broker.json
   ```

   On Linux also pass `--old-key-file` (the old key file) and `--new-key-file` (where the new one is created, outside the data folder).
3. It prints what it did. Read the notes, then run `piratebrig-admin seal accept` after reviewing: the startup file and paths changed, so the configuration seal reports "modified".

What carries over: the administrator password, resources, endpoints, trust profiles, credentials (sealed again), policy rules, principals, client tokens (the old `hlb_` tokens still verify), settings, audit history and plans. What does not: the old resources do not become connections; they stay on the Linux hosts page. No agent holds any grant on a connection, so add grants in the portal. AI clients registered as `homelab-management` must be registered again as `piratebrig`. The new data folder must be empty and different from the old one; the command refuses anything else, and if it fails it removes what it created. Keep the old folder until the new installation works.

It was tested against a synthetic old store (schema version 5), on Windows with the real DPAPI and on WSL Ubuntu with a key file. It has not been run against a real old installation.
