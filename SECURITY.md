# Security policy

PirateBrig sits between AI agents and real systems, so security reports matter most here.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's private reporting: the repository's **Security** tab, then **Report a vulnerability**. Include what you found, how to reproduce it, and what an attacker gains. If private reporting is not available, open an issue that says only that you have a security report and ask for a private channel; do not put details in it.

You can expect an acknowledgement within a week. This is a small project without a security team, so a fix may take longer; I will say so rather than go quiet.

## What is in scope

- A way for an agent, or for anything an agent sends or reads, to approve something, reach a credential, or get past a grant, deny rule, approval or policy check.
- A way to reach the portal's administrative functions without the administrator password, or from another origin or host.
- A way to read a stored secret, a token or the administrator password from a result, a log, the audit trail or the store.
- Weaknesses in the Docker image or compose file that widen what is described in [docs/DOCKER.md](docs/DOCKER.md).
- A connector accepting a call its rules say it must refuse.

## What is already documented, and is not a vulnerability by itself

These are stated limits of the design (see [docs/SECURITY.md](docs/SECURITY.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and ADR 026, 028 and 038):

- On one PC where the agent runs as the same account as the broker, the administrator password is the main barrier, and the tamper seal reports edits rather than preventing them.
- Anyone with access to the Docker daemon, or root on the host, can read the broker's key and store.
- A bearer token for the HTTPS gateway is a copyable secret.
- A regex rule over shell commands is only as safe as the programs it allows (the editor says so).
- Nothing here has been tested against real accounts or servers.

## Supported versions

Only the latest release and the `main` branch receive fixes.

## For people running it

Keep the portal on loopback (or a Docker host's loopback), put the gateway behind a certificate your clients trust, give each agent its own token, use the target's own least-privilege accounts, and read what each connection type says it does not cover.
