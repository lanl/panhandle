//! Tests for panhandle-common library

use std::mem::{offset_of, size_of};

use panhandle_common::*;

#[test]
fn test_constants() {
    assert_eq!(ARG_SIZE, 400);
    assert_eq!(ARG_COUNT, 20);
    assert_eq!(UID_COUNT, 10);
    assert_eq!(ENV_SIZE, 120);
    assert_eq!(ENV_COUNT, 20);
    assert_eq!(EXECUTABLE_COUNT, 20);
    assert_eq!(MINUID, 0);
    assert_eq!(MAXUID, 999);
    assert_eq!(LEN_MAX_PATH, 1024);
    assert_eq!(FILENAME_OFFSET, 16);
    assert_eq!(NO_LIST, 0);
    assert_eq!(DENY_LIST, 1);
    assert_eq!(ALLOW_LIST, 2);
}

#[test]
fn test_netstats_new_zeroed() {
    let s = NetStats::new();
    assert_eq!(s.tcp_established, 0);
    assert_eq!(s.bytes_sent, 0);
}

#[test]
fn test_netstats_has_activity() {
    let mut s = NetStats::new();
    assert!(!s.has_activity());
    s.tcp_established = 1;
    assert!(s.has_activity());
}

// The tests below guard the kernel<->userspace ABI: eBPF writes these structs
// directly into ring buffer slots (or, for NetStats, they're derived from
// SocketStatsEvent deltas folded together on the userspace side), and userspace
// reinterprets the raw bytes via an unaligned pointer read (read_ring_item in
// helpers.rs). A field added, removed, resized, or reordered on either side without
// rebuilding both halves together would silently misread every event rather than
// failing loudly - these pin the expected layout so such a change breaks a test
// instead of production.

#[test]
fn test_execve_event_layout() {
    let expected_size = size_of::<u64>() // timestamp
        + (ARG_SIZE * ARG_COUNT) // argv
        + (ENV_SIZE * ENV_COUNT) // envp
        + size_of::<u32>() * 4 // pid, gid, uid, tgid
        + 16 // command
        + LEN_MAX_PATH; // filename
    assert_eq!(size_of::<ExecveEvent>(), expected_size);
}

#[test]
fn test_readline_layout() {
    let expected_size = size_of::<u64>() // timestamp
        + size_of::<u32>() * 4 // uid, gid, pid, tgid
        + 16 // command
        + ARG_SIZE; // entry
    assert_eq!(size_of::<Readline>(), expected_size);
}

#[test]
fn test_socket_stats_event_layout() {
    // Not a plain field-size sum: udp_sockets_set (u8) sits between i32 deltas and
    // u64 deltas, so #[repr(C)] inserts 7 bytes of padding after it to satisfy the
    // u64 fields' 8-byte alignment. If this ever fails after a genuine field change,
    // recompute by hand (or print size_of/align_of) rather than just updating the
    // number to match, since silently accepting a new padding layout defeats the
    // point of this guard.
    assert_eq!(size_of::<SocketStatsEvent>(), 64);
    assert_eq!(offset_of!(SocketStatsEvent, _pad), 25);
    assert_eq!(offset_of!(SocketStatsEvent, bytes_sent_delta), 32);
}

#[test]
fn test_net_wait_event_layout() {
    // explicit padding: no implicit (uninitialized) bytes before elapsed_ns
    assert_eq!(size_of::<NetWaitEvent>(), 16);
    assert_eq!(offset_of!(NetWaitEvent, elapsed_ns), 8);
    assert_eq!(NetWaitEvent::new(1, 2)._pad, 0);
}

#[test]
fn test_c_str() {
    assert_eq!(c_str(b"abc\0stale"), "abc");
    assert_eq!(c_str(b"no-nul"), "no-nul");
    assert_eq!(c_str(b"\0"), "");
    // stops at the first invalid byte instead of blanking the whole field
    assert_eq!(c_str(b"ok\xffbad\0"), "ok");
    // a multi-byte char cut off at the buffer end
    assert_eq!(c_str("ab\u{e9}".as_bytes()[..3].as_ref()), "ab");
}

#[test]
fn test_netstats_layout() {
    let expected_size = size_of::<u32>() * 6 // tcp_established/syn_recv/close_wait/time_wait/fin_wait, udp_sockets
        + size_of::<u64>() * 4; // bytes_sent, bytes_recv, packets_sent, packets_recv
    assert_eq!(size_of::<NetStats>(), expected_size);
}

#[test]
fn test_filename_offset_matches_sys_enter_execve_layout() {
    // main.rs's execve probe used to re-read the filename pointer at this raw offset;
    // it now reuses SysEnterExecve::command directly (the same pointer) instead, but
    // FILENAME_OFFSET is still part of the public API and documents that relationship.
    // If SysEnterExecve's fields are ever reordered/resized, this constant would
    // silently point at the wrong field.
    assert_eq!(
        offset_of!(SysEnterExecve, command),
        FILENAME_OFFSET,
        "FILENAME_OFFSET must match SysEnterExecve::command's actual offset"
    );
}

#[test]
fn test_sys_enter_execveat_layout() {
    // matches /sys/kernel/tracing/events/syscalls/sys_enter_execveat/format
    assert_eq!(offset_of!(SysEnterExecveat, fd), 16);
    assert_eq!(offset_of!(SysEnterExecveat, filename), 24);
    assert_eq!(offset_of!(SysEnterExecveat, argv), 32);
    assert_eq!(offset_of!(SysEnterExecveat, envp), 40);
    assert_eq!(offset_of!(SysEnterExecveat, flags), 48);
    // execve's own filename is at the same offset
    assert_eq!(offset_of!(SysEnterExecve, command), 16);
}

#[test]
fn test_drop_counter_constants() {
    // indexes into the per-CPU ring_drops array: distinct, dense from 0, and one name each
    let indexes = [
        DROP_EXECVE,
        DROP_SOCKET,
        DROP_NET_WAIT,
        DROP_READLINE,
        DROP_ZLENTRY,
    ];
    assert_eq!(indexes, [0, 1, 2, 3, 4]);
    assert_eq!(DROP_COUNTERS as usize, indexes.len());
    assert_eq!(DROP_NAMES.len(), DROP_COUNTERS as usize);
    assert_eq!(DROP_NAMES[DROP_EXECVE as usize], "execve");
    assert_eq!(DROP_NAMES[DROP_SOCKET as usize], "socket");
    assert_eq!(DROP_NAMES[DROP_NET_WAIT as usize], "network wait");
    assert_eq!(DROP_NAMES[DROP_READLINE as usize], "bash readline");
    assert_eq!(DROP_NAMES[DROP_ZLENTRY as usize], "zsh zle");
}

#[test]
fn test_comm_keys_are_16_bytes_with_at_most_15_name_bytes() {
    // a COMMS key is the kernel's TASK_COMM_LEN (16) buffer: up to 15 name bytes and
    // always at least one trailing NUL
    const TASK_COMM_LEN: usize = 16;
    assert_eq!(MAX_COMM_LENGTH, TASK_COMM_LEN - 1);
    assert_eq!(Readline::new_for_test().command.len(), TASK_COMM_LEN);
    assert_eq!(ExecveEvent::new_for_test().command.len(), TASK_COMM_LEN);

    let mut key = [0u8; TASK_COMM_LEN];
    let name = "a".repeat(MAX_COMM_LENGTH);
    key[..name.len()].copy_from_slice(name.as_bytes());
    assert_eq!(key[MAX_COMM_LENGTH], 0);
    assert_eq!(c_str(&key), name);
}

#[test]
fn test_blocking_limits() {
    assert_eq!(MAX_PATH_LENGTH, 255);
    assert_eq!(MAX_BLOCKED_PATHS, 64);
    assert_eq!(MAX_BLOCKED_COMMS, 64);
}

fn comm(name: &str) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[..name.len()].copy_from_slice(name.as_bytes());
    buf
}

/// The execve program's --shells filter: exact names only, not prefixes.
#[test]
fn test_is_shell_comm() {
    for shell in ["sh", "bash", "zsh", "tcsh", "csh"] {
        assert!(is_shell_comm(&comm(shell)), "{shell}");
    }
    for other in ["shutdown", "bashrc", "shred", "zshell", "ksh", "", "s"] {
        assert!(!is_shell_comm(&comm(other)), "{other}");
    }
}

#[test]
fn test_is_exact_comm() {
    assert!(is_exact_comm(&comm("sh"), b"sh"));
    assert!(!is_exact_comm(&comm("shutdown"), b"sh"));
    assert!(!is_exact_comm(&comm("s"), b"sh"));
    // a full 15-byte comm still has its NUL at index 15
    assert!(is_exact_comm(&comm("abcdefghijklmno"), b"abcdefghijklmno"));
    // a name as long as the buffer can never match: there's no room for the NUL
    assert!(!is_exact_comm(&[b'a'; 16], &[b'a'; 16]));
}
