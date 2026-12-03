#!/bin/sh
# `docker exec -it piratebrig piratebrig-admin ...` runs the admin tool as its own account (uid 10005), which the broker
# lists as an administrator identity. It never takes the password from an argument or the environment: it prompts.
bin=/opt/piratebrig/cli/piratebrig-admin
if [ "$(id -u)" = 0 ]; then
  exec setpriv --reuid 10005 --regid 10005 --clear-groups --no-new-privs --bounding-set=-all \
    env -i HOME=/tmp PATH=/usr/bin:/bin DOTNET_EnableDiagnostics=0 DOTNET_NOLOGO=1 TERM="${TERM:-dumb}" "$bin" "$@"
fi
exec "$bin" "$@"
