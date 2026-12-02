#![allow(static_mut_refs)]

use aya_ebpf::{
    EbpfContext,
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_boot_ns,
        bpf_probe_read_user_str_bytes,
    },
    macros::{map, uprobe, uretprobe},
    maps::{HashMap, LruHashMap, RingBuf},
    programs::{ProbeContext, RetProbeContext},
};
use aya_log_ebpf::{debug, warn};
use panhandle_common::{DROP_READLINE, DROP_ZLENTRY, Readline, UID_COUNT, UID_OPT_INCLUDE_ENABLED};

use crate::{check_uid_in_uidarray, count_drop, exclude_uid, get_bool};
/// Shared implementation for capturing shell command-line entries via libreadline's
/// (bash) or zle's (zsh) teardown hooks. Both shells need their own top-level
/// `#[uretprobe]` function (each is attached to a different target binary/symbol), but
/// they funnel through the same event-population logic below.

// 256 KiB: Readline entries are ~440 bytes each
#[map(name = "readline_events")]
static READLINE_EVENTS: RingBuf = RingBuf::with_byte_size(1 << 18, 0);
#[map(name = "readline_uid_options")]
static READLINE_UID_OPTIONS: HashMap<u32, u32> = HashMap::<u32, u32>::with_max_entries(4, 0);
#[map(name = "readline_uid_include_list")]
static READLINE_UID_INCLUDE_LIST: HashMap<u32, [u32; UID_COUNT]> =
    HashMap::<u32, [u32; UID_COUNT]>::with_max_entries(1, 0);

#[map(name = "zlentry_events")]
static ZLENTRY_EVENTS: RingBuf = RingBuf::with_byte_size(1 << 18, 0);
#[map(name = "zlentry_uid_options")]
static ZLENTRY_UID_OPTIONS: HashMap<u32, u32> = HashMap::<u32, u32>::with_max_entries(4, 0);
#[map(name = "zlentry_uid_include_list")]
static ZLENTRY_UID_INCLUDE_LIST: HashMap<u32, [u32; UID_COUNT]> =
    HashMap::<u32, [u32; UID_COUNT]>::with_max_entries(1, 0);

#[uretprobe]
pub fn readline(ctx: RetProbeContext) -> u32 {
    match try_shell_entry(
        &ctx,
        "readline",
        &READLINE_EVENTS,
        &READLINE_UID_OPTIONS,
        &READLINE_UID_INCLUDE_LIST,
        DROP_READLINE,
    ) {
        Ok(ret) => ret,
        Err(ret) => ret as u32,
    }
}

// zsh's zleentry(cmd, ...) is a dispatcher: ZLE_CMD_READ (1, from zsh.h's enum
// starting at ZLE_CMD_GET_LINE = 0) returns the line just entered, but other commands
// return strings too - ZLE_CMD_GET_LINE returns the current edit buffer, e.g. while
// completing. Only a ZLE_CMD_READ return is a command line. A uretprobe can't see the
// arguments, so zlentry_cmd notes each call's command on entry. Calls nest (a widget
// running during READ can call zleentry again), so each thread keeps a stack, one bit
// per nesting level, set when that level is a READ.
const ZLE_CMD_READ: i32 = 1;
const ZLE_MAX_DEPTH: u32 = 64;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ZleCalls {
    /// bit N set: the call at nesting depth N is ZLE_CMD_READ
    pub reads: u64,
    pub depth: u32,
    pub _pad: u32,
}

/// Per-thread zleentry call stacks. An entry is removed when its outermost call
/// returns; LRU only so that shells killed mid-call don't leak entries.
#[map(name = "zlentry_calls")]
static ZLENTRY_CALLS: LruHashMap<u32, ZleCalls> = LruHashMap::with_max_entries(4096, 0);

#[uprobe]
pub fn zlentry_cmd(ctx: ProbeContext) -> u32 {
    let cmd: i32 = ctx.arg(0).unwrap_or(-1);
    let tid = bpf_get_current_pid_tgid() as u32;
    let mut calls = match unsafe { ZLENTRY_CALLS.get(&tid) } {
        Some(calls) => *calls,
        None => ZleCalls {
            reads: 0,
            depth: 0,
            _pad: 0,
        },
    };
    // deeper than any real nesting: returns were missed, so start over
    if calls.depth >= ZLE_MAX_DEPTH {
        calls.reads = 0;
        calls.depth = 0;
    }
    let bit = 1u64 << (calls.depth & (ZLE_MAX_DEPTH - 1));
    if cmd == ZLE_CMD_READ {
        calls.reads |= bit;
    } else {
        calls.reads &= !bit;
    }
    calls.depth += 1;
    let _ = ZLENTRY_CALLS.insert(&tid, &calls, 0);
    0
}

/// Pop this thread's innermost zleentry call: 1 if it was ZLE_CMD_READ (or its entry
/// wasn't seen, e.g. the shell was already at a prompt when panhandle started), 0 if
/// it was another command.
#[inline(always)]
fn zle_call_was_read() -> u8 {
    let tid = bpf_get_current_pid_tgid() as u32;
    let Some(calls) = (unsafe { ZLENTRY_CALLS.get(&tid) }) else {
        return 1;
    };
    let mut calls = *calls;
    if calls.depth == 0 || calls.depth > ZLE_MAX_DEPTH {
        let _ = ZLENTRY_CALLS.remove(&tid);
        return 1;
    }
    calls.depth -= 1;
    let read = (calls.reads >> (calls.depth & (ZLE_MAX_DEPTH - 1))) & 1;
    if calls.depth == 0 {
        let _ = ZLENTRY_CALLS.remove(&tid);
    } else {
        let _ = ZLENTRY_CALLS.insert(&tid, &calls, 0);
    }
    read as u8
}

#[uretprobe]
pub fn zlentry(ctx: RetProbeContext) -> u32 {
    if zle_call_was_read() == 0 {
        return 0;
    }
    match try_shell_entry(
        &ctx,
        "zlentry",
        &ZLENTRY_EVENTS,
        &ZLENTRY_UID_OPTIONS,
        &ZLENTRY_UID_INCLUDE_LIST,
        DROP_ZLENTRY,
    ) {
        Ok(ret) => ret,
        Err(ret) => ret as u32,
    }
}

#[inline(always)]
fn try_shell_entry(
    ctx: &RetProbeContext,
    name: &str,
    events: &RingBuf,
    uid_options: &HashMap<u32, u32>,
    uid_include_list: &HashMap<u32, [u32; UID_COUNT]>,
    drop_index: u32,
) -> Result<u32, i64> {
    // get the pointer to this event; NULL at end of input (Ctrl-D), which isn't a command
    let ret_ptr: *const u8 = ctx.ret();
    if ret_ptr.is_null() {
        return Ok(0);
    }
    let initial_uid: u32 = bpf_get_current_uid_gid() as u32;

    // skip event if the uid is not in the range of UIDs
    if exclude_uid(initial_uid, uid_options) {
        debug!(
            ctx,
            "{}: skipping, uid {} excluded by range filter", name, initial_uid
        );
        return Ok(0);
    }

    // skip if not in the include uids list
    // the uid_options map has an entry for if the uid_include_list is defined / desired in userland to reduce overhead
    if get_bool(UID_OPT_INCLUDE_ENABLED, uid_options)
        && !check_uid_in_uidarray(&initial_uid, uid_include_list)
    {
        debug!(
            ctx,
            "{}: skipping, uid {} not in include list", name, initial_uid
        );
        return Ok(0);
    }

    // SAFETY: reserve space directly in the ring buffer and populate it in place; this avoids
    // the extra copy through a scratch map that a perf array output required
    let mut entry = match events.reserve::<Readline>(0) {
        Some(entry) => entry,
        None => {
            count_drop(drop_index);
            warn!(
                ctx,
                "{}: ring buffer full, dropping event for uid {}", name, initial_uid
            );
            return Ok(0);
        }
    };
    let event: &mut Readline = unsafe {
        let ptr: *mut Readline = entry.as_mut_ptr();
        // SAFETY: Readline only holds ints and byte arrays, and all 0s is a valid byte-pattern
        // for each of those.
        *ptr = core::mem::zeroed();
        &mut *ptr
    };

    // add in the data from the ebpf methods related to this event
    // SAFETY: this is a core BPF method implemented in Aya, the error condition is handled by an empty bytestring
    unsafe { bpf_probe_read_user_str_bytes(ret_ptr, &mut event.entry).unwrap_or(b"") };

    // get the command
    event.command = ctx.command().unwrap_or_default();

    // SAFETY: this is a core BPF method implemented in Aya
    event.timestamp = unsafe { bpf_ktime_get_boot_ns() };
    event.uid = initial_uid;
    event.gid = (bpf_get_current_uid_gid() >> 32) as u32;
    let pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid as u32;
    event.tgid = (pid_tgid >> 32) as u32;

    // output the event to the userspace program
    entry.submit(0);

    Ok(0)
}
