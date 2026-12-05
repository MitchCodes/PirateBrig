# syntax=docker/dockerfile:1
#
# PirateBrig in one container (ADR 038, docs/DOCKER.md): the broker, the portal and the HTTPS gateway, each under its
# own account, plus the adapter and the admin tool for `docker exec`.
#
#   docker build -t piratebrig:local .
#   docker compose up -d
#
# The image has no password, no token, no certificate and no connection in it. All of that is created at first run, in volumes.

ARG NODE_IMAGE=node:22-bookworm-slim
# global.json pins this SDK; rollForward only allows a newer patch of the same feature band.
ARG DOTNET_SDK_IMAGE=mcr.microsoft.com/dotnet/sdk:10.0.402
# The programs share one .NET and ASP.NET runtime, which this image provides along with ICU (the broker and portal use IANA
# time zones), OpenSSL and CA certificates. Rebuilding on a newer base picks up runtime security fixes.
ARG RUNTIME_IMAGE=mcr.microsoft.com/dotnet/aspnet:10.0-noble

# ---- the web front end
FROM ${NODE_IMAGE} AS ui
WORKDIR /src/src/PirateBrig.Portal/ui
COPY src/PirateBrig.Portal/ui/package.json src/PirateBrig.Portal/ui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY src/PirateBrig.Portal/ui/ ./
# Writes ../wwwroot
RUN npm run build

# ---- the programs, published framework-dependent (they share the runtime in the final image)
FROM ${DOTNET_SDK_IMAGE} AS build
WORKDIR /src
COPY global.json Directory.Build.props Directory.Packages.props VERSION ./
COPY src/ src/
COPY target/piratebrig-exec target/piratebrig-exec
COPY --from=ui /src/src/PirateBrig.Portal/wwwroot src/PirateBrig.Portal/wwwroot
# The release workflow passes the full X.Y.Z; a local build leaves it empty and gets MAJOR.MINOR.0 from the VERSION file.
# Not named VERSION: an ARG is an environment variable inside RUN, and MSBuild reads the environment, so VERSION=sha-... became
# the project's Version and restore failed without saying why.
ARG PB_VERSION=
# Locked restore: the committed packages.lock.json files decide the versions, so the image is built from what was reviewed.
RUN set -eux; \
    stamp=""; case "$PB_VERSION" in [0-9]*.[0-9]*.[0-9]*) stamp="-p:Version=$PB_VERSION";; esac; \
    for part in Broker:broker Mcp:mcp Cli:cli Portal:portal Gateway:gateway; do \
      project="${part%%:*}"; folder="${part##*:}"; \
      dotnet publish "src/PirateBrig.${project}/PirateBrig.${project}.csproj" -c Release -r linux-x64 --no-self-contained \
        -p:RestoreLockedMode=true $stamp -nologo -v q -o "/out/${folder}"; \
    done

# ---- the image
FROM ${RUNTIME_IMAGE} AS runtime
ARG PB_VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="PirateBrig" \
      org.opencontainers.image.description="A permissioned gateway that lets AI agents use connections only through an MCP server, with human approval" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${PB_VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

# git: the Git connector runs it with a fixed argument list. openssl: the first-run self-signed gateway certificate. tini: PID 1.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git openssl tini \
 && rm -rf /var/lib/apt/lists/*

# One account per role, with fixed ids: the broker tells callers apart by the uid the kernel reports on its socket, and
# broker.json names these ids. Nobody has a password or a shell.
RUN set -eux; \
    for entry in pb-broker:10001 pb-portal:10002 pb-gateway:10003 pb-agent:10004 pb-admin:10005; do \
      name="${entry%%:*}"; id="${entry##*:}"; \
      groupadd --system --gid "$id" "$name"; \
      useradd --system --uid "$id" --gid "$id" --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$name"; \
    done

# Programs: owned by root, writable by nobody else.
COPY --from=build /out/ /opt/piratebrig/
RUN chown -R root:root /opt/piratebrig && chmod -R u=rwX,go=rX /opt/piratebrig

# Configuration. broker.json, adapter.json and admin.json are fixed, so the broker's tamper seal sees the same bytes every start.
# portal.json and gateway.json depend on settings and are written at start into /run/piratebrig-conf by the start script.
COPY deploy/docker/config/broker.json /opt/piratebrig/broker/broker.json
COPY deploy/docker/config/adapter.json /opt/piratebrig/mcp/adapter.json
COPY deploy/docker/config/admin.json /opt/piratebrig/cli/admin.json
RUN chown root:pb-broker /opt/piratebrig/broker/broker.json && chmod 0640 /opt/piratebrig/broker/broker.json \
 && chmod 0644 /opt/piratebrig/mcp/adapter.json /opt/piratebrig/cli/admin.json \
 && ln -s /run/piratebrig-conf/portal.json /opt/piratebrig/portal/portal.json \
 && ln -s /run/piratebrig-conf/gateway.json /opt/piratebrig/gateway/gateway.json \
 && ln -s /var/lib/piratebrig-agents /opt/piratebrig/mcp/agents

# State. The store and the credential key are in separate volumes so a copy of the store does not carry the key. The broker
# refuses a data folder that anyone but its account can open, and a new named volume copies the owner and mode from here.
RUN install -d -o pb-broker -g pb-broker -m 0700 /var/lib/piratebrig /var/lib/piratebrig/data /var/lib/piratebrig/keys \
 && install -d -o pb-portal -g pb-agent -m 2750 /var/lib/piratebrig-agents \
 && install -d -o root -g pb-gateway -m 0750 /etc/piratebrig-gateway

COPY deploy/docker/entrypoint.sh /usr/local/bin/piratebrig-entrypoint
COPY deploy/docker/healthcheck.sh /usr/local/bin/piratebrig-healthcheck
COPY deploy/docker/piratebrig-admin.sh /usr/local/bin/piratebrig-admin
RUN chmod 0755 /usr/local/bin/piratebrig-entrypoint /usr/local/bin/piratebrig-healthcheck /usr/local/bin/piratebrig-admin

ENV DOTNET_EnableDiagnostics=0 \
    DOTNET_NOLOGO=1
VOLUME ["/var/lib/piratebrig/data", "/var/lib/piratebrig/keys", "/etc/piratebrig-gateway", "/var/lib/piratebrig-agents"]
EXPOSE 5174 8443
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 CMD ["/usr/local/bin/piratebrig-healthcheck"]
# Starts as root only to prepare the volumes and to start each program under its own account; none of them runs as root.
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/piratebrig-entrypoint"]
