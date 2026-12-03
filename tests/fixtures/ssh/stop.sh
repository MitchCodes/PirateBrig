#!/bin/bash
# Stops the disposable SSH fixture and removes every file it created.
DIR=/tmp/piratebrig-ssh-fixture
if [ -f "$DIR/sshd.pid" ]; then
  kill "$(cat "$DIR/sshd.pid")" 2>/dev/null || true
fi
rm -rf "$DIR"
echo stopped
