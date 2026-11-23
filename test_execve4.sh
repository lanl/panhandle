#!/bin/bash
set -uo pipefail

WORKDIR=$(mktemp -d /tmp/panhandle-test.XXXXXX)
echo "WORKDIR=$WORKDIR"

BIN="/home/dmcgee/Desktop/panhandle/panhandle/target/debug/panhandle"

# Test execve blocking - use "sleep" as the comm since that's the actual executable
target="$WORKDIR/pnhandle_vrfy"
control="$WORKDIR/pnhandle_ctrl"
ln -sf /bin/sleep "$target"
ln -sf /bin/sleep "$control"

log="$WORKDIR/syscalls.log"
sudo "$BIN" --syscalls execve --comm-deny sleep --debug >"$log" 2>&1 &
ph_pid=$!
sleep 2

echo "Testing blocked command..."
"$target" 0.1 >/dev/null 2>&1
blocked_rc=$?
echo "blocked_rc=$blocked_rc"

echo "Testing control command..."
"$control" 0.1 >/dev/null 2>&1
allowed_rc=$?
echo "allowed_rc=$allowed_rc"

kill "$ph_pid" 2>/dev/null
wait "$ph_pid" 2>/dev/null

echo "=== Results ==="
echo "blocked_rc=$blocked_rc (expected non-zero)"
echo "allowed_rc=$allowed_rc (expected 0)"

echo "=== Log ==="
cat "$log"
echo "=== End Log ==="

# Don't remove WORKDIR so we can inspect
# rm -rf "$WORKDIR"