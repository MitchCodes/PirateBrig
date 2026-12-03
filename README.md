# PirateBrig

A permissioned gateway that lets AI agents use your servers, mail, files, databases and accounts **only through an MCP server**, and only as far as you allow. You add connections in a web portal, enrol each agent with its own token, give it fine-grained permissions (allow, ask first, deny, optionally for a limited time), and approve the risky calls yourself, in the portal, Slack or Discord. Saved connection details are encrypted, and every call is checked and logged by a broker that the agent cannot talk its way past.

> **Status: early, and tested only on synthetic data.** Every connector was built and tested with fake servers, local files or disposable fixtures. None has been run against a real account, server, cluster or mailbox, and the Docker image has not run a real workload. Treat this as software to review, not to trust. [docs/STATUS.md](docs/STATUS.md) lists exactly what was run and what was not.

## What it does

- **Connections:** SSH, Directory, SQLite, Git, SMTP, GitHub, Slack, Discord, Pinecone, Gmail, Google Drive, Docker, Kubernetes, PostgreSQL, MySQL/MariaDB, SQL Server and MongoDB. See [docs/CONNECTIONS.md](docs/CONNECTIONS.md).
- **Agents:** each agent is enrolled and presents its own token. Nothing can connect without one.
- **Grants:** per agent, per connection, per operation. Deny rules always win, including over a time-limited "allow all".
- **Approvals:** an operation set to ask returns `approval_required`; the agent waits while you decide. Nothing an agent sends can approve anything.
- **MCP surface:** standard MCP over stdio, SSH or HTTPS. Tested with Codex CLI; recipes for Claude Code, Claude Desktop, Cursor and VS Code are in the portal and in [docs/examples](docs/examples).

## Run it

**Docker** (one container, see [docs/DOCKER.md](docs/DOCKER.md)):

```sh
docker compose up -d --build
docker exec -it piratebrig piratebrig-admin password init
# then open http://127.0.0.1:5174/
```

**Windows, from source** (needs the .NET SDK pinned in `global.json`, and Node 22):

```powershell
powershell -ExecutionPolicy Bypass -File scripts/publish.ps1 -Root C:\PirateBrig
C:\PirateBrig\portal\piratebrig-portal.exe
```

**A Linux server**, with separate accounts and systemd: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). First steps for every route: [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md).

## Security

Read [SECURITY.md](SECURITY.md) to report a problem, and [docs/SECURITY.md](docs/SECURITY.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for what the design does and does not protect. Two things to know before you start: on a PC where the agent runs as your own account, the administrator password is the main barrier (a separated server or container install is stronger), and a target's own permissions (a read-only database user, a fine-grained token) are always stronger than any rule here.

## Build and test

```powershell
dotnet build PirateBrig.slnx -c Debug
powershell -ExecutionPolicy Bypass -File scripts/test.ps1
```

The test suites target Windows. Some integration tests use WSL with an Ubuntu distribution and are skipped without it. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Documentation

[docs/PROJECT_OVERVIEW.md](docs/PROJECT_OVERVIEW.md) · [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/DECISIONS.md](docs/DECISIONS.md) · [docs/MCP_TOOL_CATALOG.md](docs/MCP_TOOL_CATALOG.md) · [docs/TESTING_STRATEGY.md](docs/TESTING_STRATEGY.md)

## License

[MIT](LICENSE).
