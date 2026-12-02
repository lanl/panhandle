// Per-process socket stats: TCP connection states, open UDP sockets and bytes moved.
//
// Every probe streams small SocketStatsEvent deltas over a ring buffer; userspace owns
// the per-pid totals (a shared per-pid map updated with get -> mutate -> insert loses
// updates across CPUs, and was never emptied).
//
// State counts belong to the process that owns the socket, not whichever task the
// kernel happened to be running when the state changed: most TCP transitions (a
// handshake completing, the peer closing) happen in softirq on an arbitrary CPU.
// SOCK_INFO remembers, per socket, its owner and which counter it currently adds one
// to, so each change moves exactly one count for that owner, and a socket only ever
// takes away what it added. The owner is the process that last created, connected,
// listened on, accepted, read or wrote the socket (a connection waiting to be accepted
// is the listener's owner's), so a socket shared across fork() is counted once, for
// whichever process is using it. Sockets that existed before panhandle started are
// picked up on their first read or write.
//
// Return values are read from the fexit context slot after the arguments rather than
// with bpf_get_func_ret (5.17+); userspace attaches the variant matching the running
// kernel's parameter count (see ebpf_loader.rs's socket_programs).
use aya_ebpf::{
    helpers::{bpf_get_current_pid_tgid, bpf_probe_read_kernel},
    macros::{btf_tracepoint, fentry, fexit, map},
    maps::{LruHashMap, RingBuf},
    programs::{BtfTracePointContext, FEntryContext, FExitContext},
};
use panhandle_common::{DROP_SOCKET, SocketStatsEvent};

use crate::count_drop;

// Delta events for per-pid socket stats; folded into an accumulator on the userspace side.
#[map(name = "socket_events")]
static SOCKET_EVENTS: RingBuf = RingBuf::with_byte_size(1 << 18, 0);

/// What SOCK_INFO knows about one socket.
#[repr(C)]
#[derive(Clone, Copy)]
struct SockInfo {
    /// process the socket's state counts are charged to
    tgid: u32,
    /// KIND_*
    kind: u8,
    /// COUNT_*: the counter this socket currently adds one to for `tgid`
    counted: u8,
    _pad: [u8; 2],
}

/// Socket (`struct sock *`, `struct inet_timewait_sock *` or `struct request_sock *`)
/// -> SockInfo. Entries are removed when a TCP socket closes, a UDP socket is
/// destroyed, a timewait socket is freed or a handshake finishes. LRU as a backstop for any that aren't (a connect that failed before sending a
/// SYN); an entry evicted while its socket is still open loses that socket's count when
/// it closes. 65536 entries here; userspace raises it to 512 per possible CPU on bigger
/// nodes (ebpf_loader.rs).
#[map]
static SOCK_INFO: LruHashMap<u64, SockInfo> = LruHashMap::with_max_entries(65536, 0);

/// Byte offsets of `skc_state` and `skc_family` within `struct sock_common` (the first
/// member of `struct sock`), injected from kernel BTF like blocker.rs's offsets.
#[unsafe(no_mangle)]
static SKC_STATE_OFFSET: u32 = 0;
#[unsafe(no_mangle)]
static SKC_FAMILY_OFFSET: u32 = 0;
/// Byte offset of `tw_substate` within `struct inet_timewait_sock`, injected the same way.
#[unsafe(no_mangle)]
static TW_SUBSTATE_OFFSET: u32 = 0;
/// 1 when udpv6_sendmsg is probed too: it hands IPv4 destinations on IPv6 sockets to
/// udp_sendmsg, which then skips IPv6 sockets so they're counted once.
#[unsafe(no_mangle)]
static UDP_SKIP_INET6: u8 = 0;

const KIND_TCP: u8 = 1;
const KIND_UDP: u8 = 2;
const KIND_TIMEWAIT: u8 = 3;
const KIND_REQUEST: u8 = 4;

const COUNT_NONE: u8 = 0;
const COUNT_ESTABLISHED: u8 = 1;
const COUNT_CLOSE_WAIT: u8 = 2;
const COUNT_FIN_WAIT: u8 = 3;
const COUNT_TIME_WAIT: u8 = 4;
const COUNT_UDP: u8 = 5;
const COUNT_SYN_RECV: u8 = 6;

// TCP states, as in the kernel's include/net/tcp_states.h
const TCP_ESTABLISHED: i32 = 1;
const TCP_FIN_WAIT1: i32 = 4;
const TCP_FIN_WAIT2: i32 = 5;
const TCP_TIME_WAIT: i32 = 6;
const TCP_CLOSE: i32 = 7;
const TCP_CLOSE_WAIT: i32 = 8;

const AF_INET6: u16 = 10;
const MSG_PEEK: i64 = 2;

impl SockInfo {
    const fn new(tgid: u32, kind: u8, counted: u8) -> Self {
        Self {
            tgid,
            kind,
            counted,
            _pad: [0; 2],
        }
    }
}

#[inline(always)]
fn current_tgid() -> u32 {
    (bpf_get_current_pid_tgid() >> 32) as u32
}

/// The counter a full TCP socket in `state` adds to. SYN_RECV isn't one of them: a
/// connection waiting for the handshake's last ACK is a request socket, counted against
/// the listener (see sock_reqsk_hash_add), and a full socket only passes through
/// SYN_RECV on its way to ESTABLISHED. TIME_WAIT is a separate timewait socket.
#[inline(always)]
fn tcp_counted(state: i32) -> u8 {
    match state {
        TCP_ESTABLISHED => COUNT_ESTABLISHED,
        TCP_CLOSE_WAIT => COUNT_CLOSE_WAIT,
        TCP_FIN_WAIT1 | TCP_FIN_WAIT2 => COUNT_FIN_WAIT,
        _ => COUNT_NONE,
    }
}

#[inline(always)]
fn add_count(event: &mut SocketStatsEvent, counted: u8, delta: i32) {
    match counted {
        COUNT_ESTABLISHED => event.tcp_established_delta += delta,
        COUNT_CLOSE_WAIT => event.tcp_close_wait_delta += delta,
        COUNT_FIN_WAIT => event.tcp_fin_wait_delta += delta,
        COUNT_TIME_WAIT => event.tcp_time_wait_delta += delta,
        COUNT_UDP => event.udp_sockets_delta += delta,
        COUNT_SYN_RECV => event.tcp_syn_recv_delta += delta,
        _ => {}
    }
}

// Reserve a ring buffer slot, write `event` into it, and submit; a full ring counts a
// drop, which userspace reports.
#[inline(always)]
fn submit(event: SocketStatsEvent) {
    match SOCKET_EVENTS.reserve::<SocketStatsEvent>(0) {
        Some(mut entry) => {
            // SAFETY: freshly reserved, appropriately sized slot; write the whole event in one shot.
            unsafe {
                let ptr: *mut SocketStatsEvent = entry.as_mut_ptr();
                *ptr = event;
            }
            entry.submit(0);
        }
        None => count_drop(DROP_SOCKET),
    }
}

#[inline(always)]
fn emit_count(tgid: u32, counted: u8, delta: i32) {
    if counted == COUNT_NONE {
        return;
    }
    let mut event = SocketStatsEvent::new(tgid);
    add_count(&mut event, counted, delta);
    submit(event);
}

#[inline(always)]
fn read_sk_u8(sk: u64, offset: u32) -> Option<u8> {
    unsafe { bpf_probe_read_kernel((sk as *const u8).add(offset as usize)) }.ok()
}

#[inline(always)]
fn sk_state(sk: u64) -> i32 {
    let offset = unsafe { core::ptr::read_volatile(&SKC_STATE_OFFSET) };
    read_sk_u8(sk, offset).map_or(TCP_CLOSE, i32::from)
}

#[inline(always)]
fn sk_family(sk: u64) -> u16 {
    let offset = unsafe { core::ptr::read_volatile(&SKC_FAMILY_OFFSET) } as usize;
    unsafe { bpf_probe_read_kernel((sk as *const u8).add(offset) as *const u16) }.unwrap_or(0)
}

/// Forget `sk`, taking back the count it added.
#[inline(always)]
fn release(sk: u64) {
    if let Some(old) = unsafe { SOCK_INFO.get(&sk) } {
        let old = *old;
        SOCK_INFO.remove(&sk).ok();
        emit_count(old.tgid, old.counted, -1);
    }
}

/// Start tracking a new socket. Any entry already at that address belonged to a socket
/// whose end was missed, so its count is taken back first.
#[inline(always)]
fn claim(sk: u64, info: SockInfo) {
    release(sk);
    if SOCK_INFO.insert(&sk, &info, 0).is_ok() {
        emit_count(info.tgid, info.counted, 1);
    }
}

/// `tgid` is using `sk` (connecting, listening, accepting, reading or writing it), so
/// it becomes the owner, taking the socket's count along. A socket seen for the first
/// time starts being tracked, counted in its current state.
#[inline(always)]
fn own(sk: u64, tgid: u32, kind: u8) {
    if let Some(info) = SOCK_INFO.get_ptr_mut(&sk) {
        // SAFETY: a live map value
        let (owner, owner_kind, counted) = unsafe { ((*info).tgid, (*info).kind, (*info).counted) };
        if owner_kind == kind {
            if owner != tgid {
                unsafe { (*info).tgid = tgid };
                emit_count(owner, counted, -1);
                emit_count(tgid, counted, 1);
            }
            return;
        }
    }
    let counted = if kind == KIND_UDP {
        COUNT_UDP
    } else {
        tcp_counted(sk_state(sk))
    };
    claim(sk, SockInfo::new(tgid, kind, counted));
}

#[inline(always)]
fn owner_of(sk: u64) -> Option<u32> {
    unsafe { SOCK_INFO.get(&sk) }.map(|info| info.tgid)
}

#[inline(always)]
fn emit_bytes(tgid: u32, sent: i32, received: i32) {
    let mut event = SocketStatsEvent::new(tgid);
    if sent > 0 {
        event.bytes_sent_delta = sent as u64;
        event.packets_sent_delta = 1;
    }
    if received > 0 {
        event.bytes_recv_delta = received as u64;
        event.packets_recv_delta = 1;
    }
    submit(event);
}

/// A read or write by the current process that moved `sent`/`received` bytes (a
/// function's `int` return value; only its low 32 bits are defined in the context).
#[inline(always)]
fn process_io(sk: u64, kind: u8, sent: i32, received: i32) {
    if sent <= 0 && received <= 0 {
        return;
    }
    let tgid = current_tgid();
    own(sk, tgid, kind);
    emit_bytes(tgid, sent, received);
}

// --- ownership: connect, listen, accept ---

#[fentry(function = "tcp_v4_connect")]
pub fn sock_tcp_v4_connect(ctx: FEntryContext) -> u32 {
    own(ctx.arg::<u64>(0), current_tgid(), KIND_TCP);
    0
}

#[fentry(function = "tcp_v6_connect")]
pub fn sock_tcp_v6_connect(ctx: FEntryContext) -> u32 {
    own(ctx.arg::<u64>(0), current_tgid(), KIND_TCP);
    0
}

// A listener counts nothing itself; it's tracked so its connections have an owner.
#[fentry(function = "inet_csk_listen_start")]
pub fn sock_listen_start(ctx: FEntryContext) -> u32 {
    own(ctx.arg::<u64>(0), current_tgid(), KIND_TCP);
    0
}

// inet_csk_clone_lock(listener, req, priority) creates the socket of a connection
// whose handshake has just completed, returning it. It belongs to the listener's owner
// until a process accepts it.
#[fexit(function = "inet_csk_clone_lock")]
pub fn sock_clone_lock(ctx: FExitContext) -> u32 {
    let child: u64 = ctx.arg(3);
    if child == 0 {
        return 0;
    }
    release(ctx.arg::<u64>(1));
    if let Some(owner) = owner_of(ctx.arg::<u64>(0)) {
        claim(child, SockInfo::new(owner, KIND_TCP, COUNT_NONE));
    }
    0
}

// inet_csk_accept returns the accepted socket, which then belongs to the process that
// accepted it. 4 parameters (sk, flags, err, kern) before 6.10, 2 (sk, arg) from then
// on (and in some distro kernels before).
macro_rules! accept_exit {
    ($name:ident, $slot:literal) => {
        #[fexit(function = "inet_csk_accept")]
        pub fn $name(ctx: FExitContext) -> u32 {
            let child: u64 = ctx.arg($slot);
            if child != 0 {
                own(child, current_tgid(), KIND_TCP);
            }
            0
        }
    };
}

accept_exit!(sock_accept_2, 2);
accept_exit!(sock_accept_4, 4);

// A connection in the middle of its handshake (SYN received, SYN-ACK sent) is a request
// socket, hashed by inet_csk_reqsk_queue_hash_add(listener, req, timeout) and charged
// to the listener's owner as SYN_RECV. It's done once inet_csk_clone_lock turns it into
// a full socket, or when it's unhashed: inet_csk_reqsk_queue_drop(listener, req), or
// from 6.0 the static __inet_csk_reqsk_queue_drop(listener, req, from_timer) used by
// timer expiry (attached when the kernel has it). Releasing is idempotent, so whichever
// of these runs first takes the count back.
#[fentry(function = "inet_csk_reqsk_queue_hash_add")]
pub fn sock_reqsk_hash_add(ctx: FEntryContext) -> u32 {
    if let Some(owner) = owner_of(ctx.arg::<u64>(0)) {
        claim(
            ctx.arg::<u64>(1),
            SockInfo::new(owner, KIND_REQUEST, COUNT_SYN_RECV),
        );
    }
    0
}

#[fentry(function = "inet_csk_reqsk_queue_drop")]
pub fn sock_reqsk_drop(ctx: FEntryContext) -> u32 {
    release(ctx.arg::<u64>(1));
    0
}

#[fentry(function = "__inet_csk_reqsk_queue_drop")]
pub fn sock_reqsk_drop_inner(ctx: FEntryContext) -> u32 {
    release(ctx.arg::<u64>(1));
    0
}

// --- TCP state ---

// inet_sock_set_state(sk, oldstate, newstate) fires for every state change of every
// inet socket, in whatever context made it; only the TCP sockets in SOCK_INFO count.
#[btf_tracepoint(function = "inet_sock_set_state")]
pub fn inet_sock_set_state(ctx: BtfTracePointContext) -> u32 {
    let sk: u64 = ctx.arg(0);
    let newstate: i32 = ctx.arg(2);
    let Some(info) = SOCK_INFO.get_ptr_mut(&sk) else {
        return 0;
    };
    // SAFETY: a live map value; read and updated here before anything else touches it
    let (tgid, kind, old) = unsafe { ((*info).tgid, (*info).kind, (*info).counted) };
    if kind != KIND_TCP {
        return 0;
    }
    if newstate == TCP_CLOSE {
        release(sk);
        return 0;
    }
    let counted = tcp_counted(newstate);
    if counted != old {
        unsafe { (*info).counted = counted };
        let mut event = SocketStatsEvent::new(tgid);
        add_count(&mut event, old, -1);
        add_count(&mut event, counted, 1);
        submit(event);
    }
    0
}

// A closing connection becomes a timewait socket: inet_twsk_alloc(sk, death_row,
// substate) returns it, in TIME_WAIT or (an orphaned FIN_WAIT2 socket) FIN_WAIT2, and
// inet_twsk_free(tw) frees it.
#[fexit(function = "inet_twsk_alloc")]
pub fn sock_twsk_alloc(ctx: FExitContext) -> u32 {
    let tw: u64 = ctx.arg(3);
    if tw == 0 {
        return 0;
    }
    let counted = match ctx.arg::<u64>(2) as i32 {
        TCP_TIME_WAIT => COUNT_TIME_WAIT,
        TCP_FIN_WAIT2 => COUNT_FIN_WAIT,
        _ => COUNT_NONE,
    };
    if let Some(owner) = owner_of(ctx.arg::<u64>(0)) {
        claim(tw, SockInfo::new(owner, KIND_TIMEWAIT, counted));
    }
    0
}

// tcp_timewait_state_process(tw, skb, th, ...) handles a packet for a timewait socket;
// the peer's FIN moves a FIN_WAIT2 one to TIME_WAIT.
#[fexit(function = "tcp_timewait_state_process")]
pub fn sock_twsk_process(ctx: FExitContext) -> u32 {
    let tw: u64 = ctx.arg(0);
    let Some(info) = SOCK_INFO.get_ptr_mut(&tw) else {
        return 0;
    };
    // SAFETY: a live map value
    let (tgid, counted) = unsafe { ((*info).tgid, (*info).counted) };
    if counted != COUNT_FIN_WAIT {
        return 0;
    }
    let offset = unsafe { core::ptr::read_volatile(&TW_SUBSTATE_OFFSET) };
    if read_sk_u8(tw, offset).map(i32::from) == Some(TCP_TIME_WAIT) {
        unsafe { (*info).counted = COUNT_TIME_WAIT };
        let mut event = SocketStatsEvent::new(tgid);
        add_count(&mut event, COUNT_FIN_WAIT, -1);
        add_count(&mut event, COUNT_TIME_WAIT, 1);
        submit(event);
    }
    0
}

#[fentry(function = "inet_twsk_free")]
pub fn sock_twsk_free(ctx: FEntryContext) -> u32 {
    release(ctx.arg::<u64>(0));
    0
}

// --- UDP sockets ---

// udp_init_sock is the .init of every IPv4 UDP socket (and of IPv6 ones before 6.0);
// udpv6_init_sock of IPv6 ones from 6.0. Both run in socket(), in the creating process.
#[fentry(function = "udp_init_sock")]
pub fn sock_udp_init(ctx: FEntryContext) -> u32 {
    let sk: u64 = ctx.arg(0);
    claim(sk, SockInfo::new(current_tgid(), KIND_UDP, COUNT_UDP));
    0
}

#[fentry(function = "udpv6_init_sock")]
pub fn sock_udpv6_init(ctx: FEntryContext) -> u32 {
    let sk: u64 = ctx.arg(0);
    claim(sk, SockInfo::new(current_tgid(), KIND_UDP, COUNT_UDP));
    0
}

#[fentry(function = "udp_destroy_sock")]
pub fn sock_udp_destroy(ctx: FEntryContext) -> u32 {
    release(ctx.arg::<u64>(0));
    0
}

#[fentry(function = "udpv6_destroy_sock")]
pub fn sock_udpv6_destroy(ctx: FEntryContext) -> u32 {
    release(ctx.arg::<u64>(0));
    0
}

// --- bytes ---

// tcp_sendmsg(sk, msg, size) -> bytes queued, or -errno
#[fexit(function = "tcp_sendmsg")]
pub fn sock_tcp_sendmsg(ctx: FExitContext) -> u32 {
    process_io(ctx.arg(0), KIND_TCP, ctx.arg::<i64>(3) as i32, 0);
    0
}

// tcp_sendpage(sk, page, offset, size, flags) -> bytes queued, or -errno: sendfile() and
// splice() into a TCP socket, before 6.5 (from then on they go through tcp_sendmsg)
#[fexit(function = "tcp_sendpage")]
pub fn sock_tcp_sendpage(ctx: FExitContext) -> u32 {
    process_io(ctx.arg(0), KIND_TCP, ctx.arg::<i64>(5) as i32, 0);
    0
}

// udp_sendmsg(sk, msg, len) / udpv6_sendmsg(sk, msg, len) -> bytes sent, or -errno
#[fexit(function = "udp_sendmsg")]
pub fn sock_udp_sendmsg(ctx: FExitContext) -> u32 {
    let sk: u64 = ctx.arg(0);
    if unsafe { core::ptr::read_volatile(&UDP_SKIP_INET6) } != 0 && sk_family(sk) == AF_INET6 {
        return 0;
    }
    process_io(sk, KIND_UDP, ctx.arg::<i64>(3) as i32, 0);
    0
}

#[fexit(function = "udpv6_sendmsg")]
pub fn sock_udpv6_sendmsg(ctx: FExitContext) -> u32 {
    process_io(ctx.arg(0), KIND_UDP, ctx.arg::<i64>(3) as i32, 0);
    0
}

// tcp_recvmsg/udp_recvmsg/udpv6_recvmsg(sk, msg, len, [nonblock,] flags, [addr_len]) ->
// bytes copied, or -errno. `nonblock` was dropped in 5.19 and `addr_len` in 2026 (also
// in some stable kernels), so there's one program per parameter count, with flags at
// slot 4, 3 or 3 and the return value after the arguments. A MSG_PEEK read leaves the data to be read again, so it
// isn't counted.
macro_rules! recv_exit {
    ($name:ident, $func:literal, $kind:expr, $flags_slot:literal, $ret_slot:literal) => {
        #[fexit(function = $func)]
        pub fn $name(ctx: FExitContext) -> u32 {
            if ctx.arg::<i64>($flags_slot) & MSG_PEEK == 0 {
                process_io(ctx.arg(0), $kind, 0, ctx.arg::<i64>($ret_slot) as i32);
            }
            0
        }
    };
}

recv_exit!(sock_tcp_recvmsg_4, "tcp_recvmsg", KIND_TCP, 3, 4);
recv_exit!(sock_tcp_recvmsg_5, "tcp_recvmsg", KIND_TCP, 3, 5);
recv_exit!(sock_tcp_recvmsg_6, "tcp_recvmsg", KIND_TCP, 4, 6);
recv_exit!(sock_udp_recvmsg_4, "udp_recvmsg", KIND_UDP, 3, 4);
recv_exit!(sock_udp_recvmsg_5, "udp_recvmsg", KIND_UDP, 3, 5);
recv_exit!(sock_udp_recvmsg_6, "udp_recvmsg", KIND_UDP, 4, 6);
recv_exit!(sock_udpv6_recvmsg_4, "udpv6_recvmsg", KIND_UDP, 3, 4);
recv_exit!(sock_udpv6_recvmsg_5, "udpv6_recvmsg", KIND_UDP, 3, 5);
recv_exit!(sock_udpv6_recvmsg_6, "udpv6_recvmsg", KIND_UDP, 4, 6);

// tcp_read_sock(sk, desc, recv_actor) -> bytes consumed: splice() out of a TCP socket,
// and in-kernel readers (kTLS, sockmap) that may run in softirq or a worker, so the
// bytes go to the socket's owner when it's known.
#[fexit(function = "tcp_read_sock")]
pub fn sock_tcp_read_sock(ctx: FExitContext) -> u32 {
    let copied = ctx.arg::<i64>(3) as i32;
    if copied > 0 {
        let tgid = owner_of(ctx.arg::<u64>(0)).unwrap_or_else(current_tgid);
        emit_bytes(tgid, 0, copied);
    }
    0
}
