#!/bin/bash
set -uo pipefail

WORKDIR=$(mktemp -d /tmp/panhandle-test.XXXXXX)
echo "WORKDIR=$WORKDIR"

BIN="/home/dmcgee/Desktop/panhandle/panhandle/target/debug/panhandle"

# Test execve blocking
target="$WORKDIR/pnhandle_vrfy"
control="$WORKDIR/pnhandle_ctrl"
ln -sf /bin/sleep "$target"
ln -sf /bin/sleep "$control"

echo "target=$target"
echo "control=$control"
echo "target basename=$(basename "$target")"
echo "control basename=$(basename "$control")"

log="$WORKDIR/syscalls.log"
sudo "$BIN" --syscalls execve --comm-deny "$(basename "$target")" --debug >"$log" 2>&1 &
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

echo "=== Log ==="
cat "$log"
echo "=== End Log ==="

rm -rf "$WORKDIR"