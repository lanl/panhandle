#!/bin/bash
set -uo pipefail

WORKDIR=$(mktemp -d /tmp/panhandle-test.XXXXXX)
echo "WORKDIR=$WORKDIR"

BIN="/home/dmcgee/Desktop/panhandle/panhandle/target/debug/panhandle"

# Create symlinks like the test does
target="$WORKDIR/pnhandle_vrfy"
control="$WORKDIR/pnhandle_ctrl"
ln -sf /bin/sleep "$target"
ln -sf /bin/sleep "$control"

echo "target: $target"
echo "control: $control"
echo "comm: $(basename "$target")"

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

# Test the control command
echo "Running control command..."
"$control" 0.1 >/dev/null 2>&1
allowed_rc=$?
echo "allowed_rc=$allowed_rc"

# Give time for bpf_printk to appear
sleep 1

# Check dmesg for bpf_printk output
echo "=== dmesg (bpf_printk) ==="
sudo dmesg -T | grep -i "should_block_execve" | head -30

kill "$ph_pid" 2>/dev/null
wait "$ph_pid" 2>/dev/null

echo "=== Log ==="
cat "$log"
echo "=== End Log ==="