#!/bin/bash
set -uo pipefail

WORKDIR=$(mktemp -d /tmp/panhandle-verify.XXXXXX)
echo "WORKDIR=$WORKDIR"

BIN="/home/dmcgee/Desktop/panhandle/panhandle/target/debug/panhandle"

# Test 1: syscalls_block_execve
echo "=== Test 1: syscalls execve --comm-deny ==="
target="$WORKDIR/pnhandle_vrfy"
control="$WORKDIR/pnhandle_ctrl"
ln -sf /bin/sleep "$target"
ln -sf /bin/sleep "$control"

log="$WORKDIR/syscalls.log"
sudo "$BIN" --syscalls execve --comm-deny "$(basename "$target")" --debug >"$log" 2>&1 &
ph_pid=$!
sleep 1.5

blocked_rc=0; "$target" 0.1 >/dev/null 2>&1 || blocked_rc=$?
allowed_rc=0; "$control" 0.1 >/dev/null 2>&1 || allowed_rc=$?

kill "$ph_pid" 2>/dev/null
wait "$ph_pid" 2>/dev/null

echo "blocked_rc=$blocked_rc (expected non-zero), allowed_rc=$allowed_rc (expected 0)"
cat "$log"
echo "=== End log ==="

# Test 2: syscalls_block_open_path
echo ""
echo "=== Test 2: syscalls openat --block-paths ==="
target2="$WORKDIR/pnhandle_cat"
secret="$WORKDIR/secret.txt"
other="$WORKDIR/other.txt"
ln -sf /bin/cat "$target2"
echo secret >"$secret"
echo other >"$other"
chmod 644 "$secret" "$other"

log2="$WORKDIR/open_block.log"
sudo "$BIN" --syscalls openat --comm-deny "$(basename "$target2")" --block-paths "$secret" --debug >"$log2" 2>&1 &
ph_pid2=$!
sleep 1.5

blocked_rc2=0; "$target2" "$secret" >/dev/null 2>&1 || blocked_rc2=$?
other_rc2=0; "$target2" "$other" >/dev/null 2>&1 || other_rc2=$?
control_rc2=0; /bin/cat "$secret" >/dev/null 2>&1 || control_rc2=$?

kill "$ph_pid2" 2>/dev/null
wait "$ph_pid2" 2>/dev/null

echo "blocked_rc=$blocked_rc2 (expected non-zero), other_rc=$other_rc2 (expected 0), control_rc=$control_rc2 (expected 0)"
cat "$log2"
echo "=== End log ==="

# Test 3: syscalls_open_variants_load
echo ""
echo "=== Test 3: syscalls open,openat,creat loads once ==="
log3="$WORKDIR/open_load.log"
timeout 3 sudo "$BIN" --syscalls open,openat,creat --comm-deny nonexistent_cmm --debug >"$log3" 2>&1
rc3=$?
echo "exit code: $rc3"
cat "$log3"
echo "=== End log ==="

rm -rf "$WORKDIR"