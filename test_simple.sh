#!/bin/bash
set -uo pipefail

WORKDIR=$(mktemp -d /tmp/panhandle-test.XXXXXX)
echo "WORKDIR=$WORKDIR"

BIN="/home/dmcgee/Desktop/panhandle/panhandle/target/debug/panhandle"

# Create symlink
target="$WORKDIR/pnhandle_vrfy"
ln -sf /bin/sleep "$target"

echo "Testing comm: $(basename "$target")"
echo "Target: $target"

# Run panhandle with blocking
log="$WORKDIR/syscalls.log"
sudo "$BIN" --syscalls execve --comm-deny "$(basename "$target")" --debug >"$log" 2>&1 &
ph_pid=$!
sleep 2

echo "PID: $ph_pid"

# Test the blocked command
echo "Running blocked command..."
"$target" 0.1 >/dev/null 2>&1
blocked_rc=$?
echo "blocked_rc=$blocked_rc"

# Check the log
echo "=== Log ==="
cat "$log"
echo "=== End Log ==="

kill "$ph_pid" 2>/dev/null
wait "$ph_pid" 2>/dev/null

# Don't remove WORKDIR
# rm -rf "$WORKDIR"