# Running PirateBrig in Docker

One image, one container. The container runs the broker, the portal and the HTTPS gateway, each under its own account, and holds the adapter and admin tool for `docker exec`. Read ADR 038 in DECISIONS.md for why it is built this way and what it costs. This page says how to use it.

**Status, plainly.** The image and compose file were built and run on one PC with Docker Desktop, on synthetic data only. Nothing has run a real workload, and Docker on another host, arm64 and user-namespace remapping are untested. See "What is verified" at the end.

## Start it

You need Docker with the compose plugin. From a checkout:

```powershell
docker compose up -d --build
```

Or from a published image (set `PIRATEBRIG_IMAGE` in `.env`, see below, then `docker compose up -d`). Every push to `main` is published as `X.Y.Z`, `X.Y`, `latest` and `sha-<commit>` (see CONTRIBUTING.md); pin an exact `X.Y.Z` for anything you rely on, because `latest` moves with every push. Then set the administrator password. This is you, at a terminal; nobody and nothing else can do it, and it is never an argument or an environment variable:

```powershell
docker exec -it piratebrig piratebrig-admin password init
```

Open the portal at `http://127.0.0.1:5174/` and log in. Add a connection, enrol an agent (**AI clients**, then **Connect an AI client**), and give the agent permissions, as in GETTING_STARTED.md. The portal's **Connect an AI client** page writes the exact settings for your client, including the `docker exec` form.

## What runs, and as whom

| Account (uid) | Program | Notes |
|---|---|---|
| `pb-broker` (10001) | broker | owns the store and the credential key; listens on unix sockets only |
| `pb-portal` (10002) | portal | an administrator identity; plain HTTP behind the administrator password |
| `pb-gateway` (10003) | gateway | HTTPS with a bearer token; the only network-facing program |
| `pb-agent` (10004) | adapter | started by `docker exec -i -u 10004`; the broker accepts it as an agent identity |
| `pb-admin` (10005) | admin tool | started by `docker exec -it piratebrig piratebrig-admin ...`; an administrator identity |

The broker tells callers apart by the uid the kernel reports on its socket, so these ids are fixed and written in `broker.json` inside the image. No program runs as root. A small start script runs as root first, only to prepare the volumes and to start each program under its account with no new privileges and an empty capability set. If one program stops, it stops the others and exits, and `restart: unless-stopped` brings the container back.

## Volumes

| Volume | Holds | Notes |
|---|---|---|
| `pb-data` | the store: connections, grants, agents, audit | mode 0700, owned by the broker |
| `pb-keys` | the credential key | separate from the store, so a copy of the store does not carry the key |
| `pb-certs` | the gateway certificate and key | a self-signed pair is made here on first run |
| `pb-agents` | agent token files | written by the portal (mode 0640, group `pb-agent` through the folder's setgid bit), read by the adapter's account |

Use named volumes. The broker refuses a data folder that anyone but its account can open, so the owner and mode of the volume matter. A named volume gets them right. A bind mount from the host (a Windows folder, a network share) may or may not be able to hold them: a Windows folder worked once under Docker Desktop in testing, but that is not something to rely on, and the start script stops with a message if it cannot set them. Sockets and generated settings live in memory (`tmpfs`, mounted at `/run` and `/tmp` by the compose file; the root filesystem is read-only) and are rebuilt at each start.

**Back up** `pb-data` and `pb-keys` together, and keep the backup as private as the key: someone with both can read every stored credential.

## Settings

Put these in a `.env` file beside `docker-compose.yml`. None is read by a PirateBrig program: the start script reads them and writes `portal.json` and `gateway.json`, and rejects a bad value before anything starts.

| Variable | Default | Meaning |
|---|---|---|
| `PIRATEBRIG_IMAGE` | `piratebrig:local` | the image to run, for example `<namespace>/<image>:<tag>` |
| `PIRATEBRIG_PORTAL_PORT` | `5174` | the portal's port, inside and on the host (the same number) |
| `PIRATEBRIG_PORTAL_PUBLIC_PORT` | the portal port | only if you publish the portal on a different host port than it listens on (for example `docker run -p 127.0.0.1:8080:5174`); then set it to the host port. Compose uses the same number on both sides and does not need it |
| `PIRATEBRIG_GATEWAY` | `on` | `off` stops the gateway and its certificate |
| `PIRATEBRIG_GATEWAY_PORT` | `8443` | the gateway's port, inside and on the host |
| `PIRATEBRIG_GATEWAY_BIND` | `127.0.0.1` | the host address the gateway port is published on; `0.0.0.0` makes it reachable from your network |
| `PIRATEBRIG_ALLOWED_HOSTS` | `localhost,127.0.0.1` | the names or addresses clients type to reach the gateway, comma separated, no port; the gateway answers to nothing else |

## Reaching the portal

The portal is plain HTTP behind a password. Compose publishes it on the Docker host's `127.0.0.1` only, with the same port number inside and out, so the portal's Host, Origin and Google redirect checks pass unchanged. **Do not publish it on another address.** The password and the session cookie would cross your network unencrypted. From another machine, tunnel:

```powershell
ssh -L 5174:127.0.0.1:5174 you@docker-host
```

There is no TLS or reverse-proxy mode for the portal. The portal has to be reached at `127.0.0.1` or `localhost` with that port, and the Google sign-in redirect is `http://127.0.0.1:<port>/oauth/callback`.

## Letting an AI client in

Pick the route on the **Connect an AI client** page.

- **`docker exec`.** The client starts `docker exec -i -u 10004 piratebrig /opt/piratebrig/mcp/piratebrig-mcp --agent <name>`. Use `-i` and never `-t`: the program talks over standard input and output. The client needs access to the Docker daemon on that machine, which is full control of that machine and of this container (below).
- **HTTPS gateway.** The client connects to `https://<host>:8443/mcp` with the agent's token as a bearer token. Put the name clients use in `PIRATEBRIG_ALLOWED_HOSTS`, and for anything beyond trying it out, put a certificate your clients trust in `pb-certs` (`cert.pem` and `key.pem`, readable by group 10003); a self-signed one is made only if none is there, and is replaced only if this script made it. Publishing the gateway beyond this machine (`PIRATEBRIG_GATEWAY_BIND`) is your decision: tokens are bearer secrets.

To enrol an agent, use the portal. The portal saves the token for the adapter in `pb-agents` and does not show it again.

## What this does and does not protect

- **Docker access is full access.** Anyone who can run `docker exec` as root, or read the volumes, can read the broker's key and store. The Docker daemon on the host is outside this design. Do not mount the host's Docker socket into the container, and do not run it `privileged`.
- **Inside the container**, the separation between broker, portal and gateway rests on user ids and file permissions, not on separate containers. A kernel flaw or a root process in the container can cross them. If that matters, use the separate-account server install (DEPLOYMENT.md).
- **The root start script** keeps a few capabilities while it runs (change owners and modes, send signals, switch accounts: `CHOWN`, `FOWNER`, `FSETID`, `DAC_READ_SEARCH`, `KILL`, `SETUID`, `SETGID`, `SETPCAP`). The programs it starts keep none, and `docker exec` as root has the same few. Root cannot read the broker's files by permission alone, but it can change who owns them, so treat root in this container as able to reach everything.
- **The Docker connector** is for engines you reach over TCP with TLS; the host socket is not mounted, so a unix socket path does not exist here.
- The Directory and Git connectors see only paths inside the container. Mount a folder you want an agent to reach, and give it to the connector.
- The same rules as everywhere else hold: the broker enforces every grant, approvals come only from the portal or an allowlisted chat user, and an agent cannot approve.

## Updating and stopping

```powershell
docker compose pull; docker compose up -d      # a published image
docker compose up -d --build                   # a local build
docker compose down                            # keeps the volumes
```

`docker compose down -v` deletes the volumes, and with them the store and the key. A new image keeps the same uids, so existing volumes keep working. If the broker's startup file changes between versions, the portal shows the tamper notice and you review it as usual.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| the container restarts at once | read `docker compose logs piratebrig`; the start script names a bad setting or a volume it cannot give the right permissions |
| the portal says 400 or 403 | you are not at `http://127.0.0.1:<port>/` or `localhost`, or you reached it through something that changes the Host header |
| the page loads but the broker is "not reachable" | the broker stopped or is still starting; the health check shows `docker ps` as healthy once it answers |
| a client cannot connect over HTTPS | the name is not in `PIRATEBRIG_ALLOWED_HOSTS`, or the client does not trust the self-signed certificate |
| the container stops at start with "cannot remove stale sockets" | `/run` is not the compose file's tmpfs and holds an entry in `/run/piratebrig` that the broker's account cannot delete; remove the entry named in the line above, or use the tmpfs |
| `docker exec ... piratebrig-mcp` exits with code 4 | the agent was not enrolled, or the name differs |

## What is verified

See STATUS.md for the exact checks run and their results.

### Health-check diagnostics

Failed checks print a fixed phase, reason and elapsed milliseconds, never response bodies or credentials. Reasons distinguish portal connection failures, the four-second portal deadline, non-200 HTTP status, unexpected auth-state responses, an unreachable broker and gateway connection failures. Gateway TCP checks have a separate half-second deadline; the total remains below the five-second probe limit. Healthy checks taking at least one second report `healthy_slow`. This improves diagnosis; it does not fix intermittent broker responsiveness. Run `python3 scripts/test-healthcheck.py` for disposable loopback fixtures.
