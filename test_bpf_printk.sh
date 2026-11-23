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

# Clear dmesg
sudo dmesg -C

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

# Give time for bpf_printk to appear
sleep 1

# Check dmesg for bpf_printk output
echo "=== dmesg (bpf_printk) ==="
sudo dmesg -T | grep -i "comm_is_blocked\|get_list_mode\|block_execve" | head -20

kill "$ph_pid" 2>/dev/null
wait "$ph_pid" 2>/dev/null

echo "=== Log ==="
cat "$log"
echo "=== End Log ==="