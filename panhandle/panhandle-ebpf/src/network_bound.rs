use aya_ebpf::{
    helpers::{bpf_get_current_pid_tgid, bpf_ktime_get_ns},
    macros::{fentry, fexit, map},
    maps::{LruHashMap, RingBuf},
    programs::{FEntryContext, FExitContext},
};
use aya_log_ebpf::warn;
use panhandle_common::{DROP_NET_WAIT, NetWaitEvent};

use crate::count_drop;

/// Receive start timestamps, one per thread currently in
/// tcp_recvmsg/udp_recvmsg/udpv6_recvmsg. fexit runs for every return, including a
/// thread interrupted by a signal mid-receive, so
/// an entry is normally removed on the way out. LRU only as a backstop for entries that
/// are never removed (a fentry whose fexit didn't attach, or a map update that failed),
/// and for more simultaneous waiters than the map holds: eviction drops the *oldest*
/// start time, i.e. the longest in-progress wait, so the map must stay well above the
/// number of threads blocked at once. 16384 entries here; userspace raises it to 256
/// per possible CPU on bigger nodes (ebpf_loader.rs). About 64 bytes per entry.
#[map]
static START_TS: LruHashMap<u32, u64> = LruHashMap::with_max_entries(16384, 0);

/// Completed-wait events, streamed to userspace rather than accumulated in a
/// kernel-side map - see `NetWaitEvent`'s doc comment for why (the same cross-CPU
/// lost-update race `socket.rs` was redesigned around). 1 MiB, independent of CPU
/// count: about 43k pending events (24 bytes each with the ring header) before the
/// userspace consumer has to catch up; a full ring drops the event with a warning.
#[map(name = "net_wait_events")]
static NET_WAIT_EVENTS: RingBuf = RingBuf::with_byte_size(1 << 20, 0);

// START_TS is keyed by the thread id (pid_tgid's low 32 bits: the *thread* that entered
// tcp_recvmsg/udp_recvmsg/udpv6_recvmsg - each fentry/fexit pair always fires on that
// same thread), so two threads of the same process reading concurrently never clobber
// each other's start timestamp; it's shared between the TCP and UDP probes below for
// the same reason - a single OS thread can only be blocked in one synchronous recvmsg
// call at a time, so entries from the protocols can never collide on the same key.
//
// fentry/fexit (BTF trampolines) replace what used to be a kprobe/kretprobe pair:
// same timing logic, but attaching directly to the function instead of trapping on
// a breakpoint, which matters here - these run on every TCP/UDP receive.
fn record_recv_start(thread_id: u32) {
    unsafe {
        let ts = bpf_ktime_get_ns();
        START_TS.insert(&thread_id, &ts, 0).ok();
    }
}

// tgid (the process id as /proc and every other consumer in this codebase understands
// "pid") is what gets reported here, not thread_id - monitor_process_bounds.rs's
// procfs-driven lookup can only key by pid, and keying by thread id instead would
// silently lose every stat for a multi-threaded process whose network I/O doesn't
// happen to run on the thread-group leader. TCP and UDP wait time both report under
// the same pid, since "Network_Wait" is meant to be protocol-agnostic time spent
// waiting on any socket read; userspace folds both into one accumulator per process.
// tcp_recvmsg, udp_recvmsg and udpv6_recvmsg have 6 parameters before 5.19, 5 from
// then (`nonblock` was dropped) and 4 on kernels from 2026 (`addr_len` was dropped),
// and an fexit program finds the return value in the context slot after the arguments.
// Reading it there instead of through bpf_get_func_ret keeps --bound working before
// 5.17. Each exit program comes in one variant per parameter count, since the verifier
// only accepts a constant context offset; userspace attaches the one matching the
// running kernel's BTF, or the `_any` variant (which records every wait, failed or not)
// if it can't tell. RET_SLOT 0 means "don't read it".
#[inline(always)]
fn record_recv_elapsed<const RET_SLOT: usize>(ctx: &FExitContext) {
    let pid_tgid = bpf_get_current_pid_tgid();
    let (thread_id, tgid) = (pid_tgid as u32, (pid_tgid >> 32) as u32);
    // a receive that failed straight away (EAGAIN on a non-blocking socket polled in a
    // loop) didn't wait for anything; only the start entry needs clearing
    let received = if RET_SLOT == 0 {
        0
    } else {
        ctx.arg::<i64>(RET_SLOT) as i32
    };
    unsafe {
        if received < 0 {
            START_TS.remove(&thread_id).ok();
            return;
        }
        if let Some(&start) = START_TS.get(&thread_id) {
            let elapsed = bpf_ktime_get_ns() - start;
            match NET_WAIT_EVENTS.reserve::<NetWaitEvent>(0) {
                Some(mut entry) => {
                    let ptr: *mut NetWaitEvent = entry.as_mut_ptr();
                    *ptr = NetWaitEvent::new(tgid, elapsed);
                    entry.submit(0);
                }
                None => {
                    count_drop(DROP_NET_WAIT);
                    warn!(
                        ctx,
                        "net_wait_events ring buffer full, dropping network wait for pid {}", tgid
                    )
                }
            }
            START_TS.remove(&thread_id).ok();
        }
    }
}

#[fentry(function = "tcp_recvmsg")]
pub fn tcp_recvmsg_entry(_ctx: FEntryContext) -> u32 {
    record_recv_start(bpf_get_current_pid_tgid() as u32);
    0
}

macro_rules! recv_exit {
    ($name:ident, $func:literal, $slot:literal) => {
        #[fexit(function = $func)]
        pub fn $name(ctx: FExitContext) -> u32 {
            record_recv_elapsed::<$slot>(&ctx);
            0
        }
    };
}

recv_exit!(tcp_recvmsg_exit_4, "tcp_recvmsg", 4);
recv_exit!(tcp_recvmsg_exit_5, "tcp_recvmsg", 5);
recv_exit!(tcp_recvmsg_exit_6, "tcp_recvmsg", 6);
recv_exit!(tcp_recvmsg_exit_any, "tcp_recvmsg", 0);

#[fentry(function = "udp_recvmsg")]
pub fn udp_recvmsg_entry(_ctx: FEntryContext) -> u32 {
    record_recv_start(bpf_get_current_pid_tgid() as u32);
    0
}

recv_exit!(udp_recvmsg_exit_4, "udp_recvmsg", 4);
recv_exit!(udp_recvmsg_exit_5, "udp_recvmsg", 5);
recv_exit!(udp_recvmsg_exit_6, "udp_recvmsg", 6);
recv_exit!(udp_recvmsg_exit_any, "udp_recvmsg", 0);

// IPv6 UDP has its own receive function rather than going through udp_recvmsg, so
// IPv6 socket waits would otherwise be missing. Optional in userspace: kernels built
// without IPv6 (or where it's an unloaded module) don't have it.
#[fentry(function = "udpv6_recvmsg")]
pub fn udpv6_recvmsg_entry(_ctx: FEntryContext) -> u32 {
    record_recv_start(bpf_get_current_pid_tgid() as u32);
    0
}

recv_exit!(udpv6_recvmsg_exit_4, "udpv6_recvmsg", 4);
recv_exit!(udpv6_recvmsg_exit_5, "udpv6_recvmsg", 5);
recv_exit!(udpv6_recvmsg_exit_6, "udpv6_recvmsg", 6);
recv_exit!(udpv6_recvmsg_exit_any, "udpv6_recvmsg", 0);
