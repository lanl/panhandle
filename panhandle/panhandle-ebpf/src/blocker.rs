#![allow(unexpected_cfgs)]
use aya_ebpf::{
    cty::c_long,
    helpers::{
        bpf_d_path, bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_task,
        bpf_probe_read_kernel, bpf_probe_read_kernel_str_bytes,
    },
    macros::{lsm, lsm_cgroup, map},
    maps::{HashMap, PerCpuArray},
    programs::LsmContext,
};
use panhandle_common::{ALLOW_LIST, DENY_LIST, MAX_BLOCKED_COMMS, NO_LIST};

const PATH_SIZE: usize = 256;

/// Byte offset of `f_path` within `struct file` on the running kernel, written by
/// userspace at load time from kernel BTF (see panhandle's btf_offsets.rs). Rust eBPF
/// code has no CO-RE field relocations, and `struct file`'s layout differs between
/// kernels (f_path moved around 6.12), so a compiled-in offset only works on some of
/// them. This lives in frozen .rodata, so the verifier sees it as a constant and still
/// accepts the resulting pointer as a `struct path *` for bpf_d_path.
#[unsafe(no_mangle)]
static FILE_F_PATH_OFFSET: u32 = 0;

/// Byte offsets of `filename` and `interp` within `struct linux_binprm`, injected from
/// kernel BTF the same way as FILE_F_PATH_OFFSET.
#[unsafe(no_mangle)]
static BPRM_FILENAME_OFFSET: u32 = 0;
#[unsafe(no_mangle)]
static BPRM_INTERP_OFFSET: u32 = 0;
/// `struct linux_binprm`'s `file`: the file actually being executed, which for an exec
/// through a descriptor (`/dev/fd/N`, fexecve, memfd) is the only place its real name is.
#[unsafe(no_mangle)]
static BPRM_FILE_OFFSET: u32 = 0;
/// `struct path`'s `dentry`, `struct dentry`'s `d_name` and `struct qstr`'s `name`: the
/// pointer chain from a file's path to its last path component.
#[unsafe(no_mangle)]
static PATH_DENTRY_OFFSET: u32 = 0;
#[unsafe(no_mangle)]
static DENTRY_D_NAME_OFFSET: u32 = 0;
#[unsafe(no_mangle)]
static QSTR_NAME_OFFSET: u32 = 0;
/// `struct file`'s `f_mode`, to tell the kernel's own open of a program being exec'd
/// (FMODE_EXEC) apart from an ordinary open.
#[unsafe(no_mangle)]
static FILE_F_MODE_OFFSET: u32 = 0;
/// `struct task_struct`'s `flags`, `group_leader` and `comm`.
#[unsafe(no_mangle)]
static TASK_FLAGS_OFFSET: u32 = 0;
#[unsafe(no_mangle)]
static TASK_GROUP_LEADER_OFFSET: u32 = 0;
#[unsafe(no_mangle)]
static TASK_COMM_OFFSET: u32 = 0;

/// panhandle's own process id, never blocked: an allow list that doesn't name panhandle
/// would otherwise stop it from opening its own log files.
#[unsafe(no_mangle)]
static PANHANDLE_TGID: u32 = 0;

/// NO_LIST, DENY_LIST or ALLOW_LIST, fixed at load time rather than looked up in COMMS
/// on every event.
#[unsafe(no_mangle)]
static LIST_MODE: u8 = NO_LIST;

// include/linux/sched.h and include/linux/fs.h; both have been stable for many years
const PF_KTHREAD: u32 = 0x0020_0000;
const FMODE_EXEC: u32 = 0x20;

const EXEC_PATH_SIZE: usize = 512;
const COMM_SIZE: usize = 16;

// -EPERM: what we return to actually block the operation
const EPERM: i32 = -1;

/// -EPERM, kept in .rodata and read at runtime by `mac_verdict` (never overridden).
#[unsafe(no_mangle)]
static LSM_DENY: i32 = EPERM;

/// System-wide (BPF_LSM_MAC) verdict: -EPERM to deny, 0 to allow. Written as a plain
/// `if deny { -1 } else { 0 }`, LLVM folds it into a negation of the bool (BPF_NEG).
/// Older verifiers - seen on a RHEL 9 5.14 kernel - lose track of a register's value
/// through BPF_NEG and then reject the program, since an LSM return value must be
/// provably within [-4095, 0]. A volatile read of LSM_DENY can't be folded, and the
/// verifier reads frozen .rodata as a constant (the same mechanism as
/// FILE_F_PATH_OFFSET), so every path returns a known constant without touching the
/// stack.
#[inline(always)]
fn mac_verdict(deny: bool) -> i32 {
    if deny {
        unsafe { core::ptr::read_volatile(&LSM_DENY) }
    } else {
        0
    }
}

#[repr(C)]
pub struct PathBuf {
    pub buf: [u8; PATH_SIZE],
}

// Scratch buffer for building the path
#[map(name = "path_scratch")]
static PATH_SCRATCH: PerCpuArray<PathBuf> = PerCpuArray::with_max_entries(1, 0);

#[repr(C)]
pub struct ExecPathBuf {
    pub buf: [u8; EXEC_PATH_SIZE],
    pub start: u32,
    pub len: u32,
}

// Scratch buffer for reading the path of the program being exec'd
#[map(name = "exec_path_scratch")]
static EXEC_PATH_SCRATCH: PerCpuArray<ExecPathBuf> = PerCpuArray::with_max_entries(1, 0);

// Process names ("comm") on the allow or deny list
// Key = 16-byte comm, Value = 1 (deny list) or 2 (allow list)
#[map(name = "COMMS")]
static COMMS: HashMap<[u8; 16], u8> = HashMap::with_max_entries(MAX_BLOCKED_COMMS as u32, 0);

// List of filepaths to block the execution of syscalls on
// Key = 256 byte filepath, Value = 1 (or 0 for placeholder stating it was not provided)
// Up to two entries per --block-paths value: as given, and its resolved path
#[map(name = "BLOCKED_PATHS")]
static BLOCKED_PATHS: HashMap<[u8; 256], u8> =
    HashMap::with_max_entries(2 * panhandle_common::MAX_BLOCKED_PATHS as u32, 0);

// System-wide (BPF_LSM_MAC) LSM programs return 0 to allow or a negative errno (-EPERM
// here) to deny. Cgroup-scoped (BPF_LSM_CGROUP) programs use the cgroup-BPF convention
// instead: 1 allows and 0 denies (the kernel turns 0 into -EPERM), and the verifier
// rejects any other value. Note this is the reverse of the system-wide 0 = allow.
// should_block_open/should_block_execve return the shared deny decision as a plain bool;
// each #[lsm]/#[lsm_cgroup] wrapper translates it into its attach type's convention.
#[lsm(hook = "file_open")]
pub fn block_open(ctx: LsmContext) -> i32 {
    mac_verdict(should_block_open(ctx))
}

// Cgroup-scoped equivalent of block_open above, for --cgroup: identical logic (and the
// same COMMS/BLOCKED_PATHS maps), but a separate program because the eBPF-side
// attachment mechanism (BPF_LSM_CGROUP vs BPF_LSM_MAC) requires its own macro/section,
// even though the two only ever differ in how userspace attaches them and in their
// return-value convention (see above).
#[lsm_cgroup(hook = "file_open")]
pub fn block_open_cgroup(ctx: LsmContext) -> i32 {
    if should_block_open(ctx) { 0 } else { 1 }
}

// Blocking a comm here can be narrowed to specific paths via BLOCKED_PATHS: if that
// list has real entries, a blocked comm is only denied for opens matching one of
// those paths (see the is_path_map_empty/path_is_blocked check below) - e.g. "block
// vim from opening /etc/shadow" rather than "block vim from opening anything". With
// no path list configured (just the placeholder), a blocked comm is denied for every
// open. This is deliberately different from block_execve below, which has no such
// narrowing: a blocked comm can never execute at all, full stop - blocking specific
// paths doesn't apply to "should this binary be allowed to run".
fn should_block_open(ctx: LsmContext) -> bool {
    if task_is_exempt() {
        return false;
    }
    let f: *const u8 = ctx.arg(0);
    // the kernel's own open of a program being exec'd (and a script's interpreter); that
    // is execve's decision, so blocking open doesn't also stop a process starting anything
    let f_mode_offset = unsafe { core::ptr::read_volatile(&FILE_F_MODE_OFFSET) } as usize;
    if let Ok(mode) = unsafe { bpf_probe_read_kernel(f.add(f_mode_offset) as *const u32) }
        && mode & FMODE_EXEC != 0
    {
        return false;
    }

    // Check if this comm should be blocked based on allow/deny lists
    if !comm_is_blocked() {
        return false;
    }

    let Some(ptr) = PATH_SCRATCH.get_ptr_mut(0) else {
        return true; // couldn't get scratch space, deny by default
    };
    let scratch = unsafe { &mut *ptr };
    // Copying a variable-length path into a separate stack key is rejected by the
    // verifier as an unbounded variable-offset stack write, so the scratch buffer itself
    // is made into the zero-padded key format userspace uses for BLOCKED_PATHS.
    scratch.buf = [0u8; PATH_SIZE];

    // read_volatile so the compiler can't fold in the placeholder 0 at build time
    let f_path_offset = unsafe { core::ptr::read_volatile(&FILE_F_PATH_OFFSET) } as usize;
    let path_ptr = unsafe { f.add(f_path_offset) } as *mut core::ffi::c_void;

    #[cfg(bpf_target_arch = "aarch64")]
    let buf_ptr = scratch.buf.as_mut_ptr() as *mut u8;

    #[cfg(not(bpf_target_arch = "aarch64"))]
    let buf_ptr = scratch.buf.as_mut_ptr() as *mut i8;

    let ret: c_long = unsafe { bpf_d_path(path_ptr as *mut _, buf_ptr, PATH_SIZE as u32) };

    if ret > 0 {
        // bpf_d_path builds the path at the *end* of the buffer and then memmoves it to
        // the front, so the bytes after the NUL still hold a stale copy of the path's
        // tail. Clear them, or the 256-byte key never matches the zero-padded entries.
        let len = ret as usize;
        // an indexed loop with a constant bound, which the verifier can follow; an
        // iterator skipping `len` elements gives it a variable starting offset
        #[allow(clippy::needless_range_loop)]
        for i in 0..PATH_SIZE {
            if i >= len {
                scratch.buf[i] = 0;
            }
        }
        // If path map has real entries (not just placeholder) and this path isn't blocked, allow it
        if !is_path_map_empty() && !path_is_blocked(&scratch.buf) {
            return false; // comm is blocked but the path isn't, allow it
        }
    }

    // if we couldn't get the path, or path checking indicates block, deny by default
    true
}

// Hook for strictly blocking execve: unlike should_block_open above, a blocked comm is
// always denied here with no path-based narrowing.
//
// bprm_check_security runs before the kernel renames the task, so the current comm is
// still the caller's. The name the new program will run under (its comm) is the
// basename of bprm->filename, and for scripts the hook runs again with bprm->interp set
// to the interpreter - so all of these are checked:
// - deny list: blocked if the caller, the new program, or its interpreter is listed
//   (`--comm-deny cat` stops cat from running and from starting anything else)
// - allow list: blocked unless the new program itself, and for a script its interpreter,
//   is listed; who starts it doesn't matter, otherwise every child of an allowed shell
//   would also need listing
#[lsm(hook = "bprm_check_security")]
pub fn block_execve(ctx: LsmContext) -> i32 {
    mac_verdict(should_block_execve(ctx))
}

// Cgroup-scoped equivalent of block_execve above, for --cgroup. See block_open_cgroup.
#[lsm_cgroup(hook = "bprm_check_security")]
pub fn block_execve_cgroup(ctx: LsmContext) -> i32 {
    if should_block_execve(ctx) { 0 } else { 1 }
}

fn should_block_execve(ctx: LsmContext) -> bool {
    if task_is_exempt() {
        return false;
    }
    let bprm: *const u8 = ctx.arg(0);
    let filename_offset = unsafe { core::ptr::read_volatile(&BPRM_FILENAME_OFFSET) } as usize;
    let interp_offset = unsafe { core::ptr::read_volatile(&BPRM_INTERP_OFFSET) } as usize;
    let Some(filename) = read_kernel_ptr(bprm, filename_offset) else {
        return true;
    };
    let Some(interp) = read_kernel_ptr(bprm, interp_offset) else {
        return true;
    };
    // a name that couldn't be read, or a path too long to find its basename, fails
    // closed in both modes rather than letting an unchecked program run
    let Some(new_comm) = exec_comm(filename) else {
        return true;
    };
    // interp is the program itself unless this is a script's interpreter
    let interp_comm = if interp == filename {
        new_comm
    } else {
        match exec_comm(interp) {
            Some(comm) => comm,
            None => return true,
        }
    };

    if list_mode() == ALLOW_LIST {
        // a script is only allowed if its interpreter is too, so allowing job.py
        // doesn't let it run under an interpreter that isn't itself allowed
        return comm_list_value(&new_comm) != ALLOW_LIST
            || comm_list_value(&interp_comm) != ALLOW_LIST;
    }

    if comm_is_blocked()
        || comm_list_value(&new_comm) == DENY_LIST
        || comm_list_value(&interp_comm) == DENY_LIST
    {
        return true;
    }
    // the real file's own name too: exec'ing through a descriptor (/dev/fd/3, fexecve,
    // a memfd) or a symlink with another name doesn't change which binary runs
    match exec_file_name(bprm) {
        Some(name) => comm_list_value(&name) == DENY_LIST,
        None => true,
    }
}

#[inline(always)]
fn read_kernel_ptr(base: *const u8, offset: usize) -> Option<*const u8> {
    unsafe { bpf_probe_read_kernel(base.add(offset) as *const *const u8) }.ok()
}

// Kernel threads (never started by a user) and panhandle itself are never blocked.
fn task_is_exempt() -> bool {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if tgid == unsafe { core::ptr::read_volatile(&PANHANDLE_TGID) } {
        return true;
    }
    let task = unsafe { bpf_get_current_task() } as *const u8;
    let flags_offset = unsafe { core::ptr::read_volatile(&TASK_FLAGS_OFFSET) } as usize;
    match unsafe { bpf_probe_read_kernel(task.add(flags_offset) as *const u32) } {
        Ok(flags) => flags & PF_KTHREAD != 0,
        Err(_) => false,
    }
}

// The name of the process the current thread belongs to: its thread-group leader's
// comm. A thread's own comm can differ - io_uring workers are "iou-wrk-N" and programs
// name their threads - and would then miss its process's allow/deny entry.
fn current_comm() -> Option<[u8; COMM_SIZE]> {
    let task = unsafe { bpf_get_current_task() } as *const u8;
    let leader_offset = unsafe { core::ptr::read_volatile(&TASK_GROUP_LEADER_OFFSET) } as usize;
    let comm_offset = unsafe { core::ptr::read_volatile(&TASK_COMM_OFFSET) } as usize;
    let leader = read_kernel_ptr(task, leader_offset)?;
    unsafe { bpf_probe_read_kernel(leader.add(comm_offset) as *const [u8; COMM_SIZE]) }.ok()
}

// The last path component of bprm->file, in the same truncated comm key format.
fn exec_file_name(bprm: *const u8) -> Option<[u8; COMM_SIZE]> {
    let file = read_kernel_ptr(bprm, unsafe { core::ptr::read_volatile(&BPRM_FILE_OFFSET) }
        as usize)?;
    let f_path_offset = unsafe { core::ptr::read_volatile(&FILE_F_PATH_OFFSET) } as usize;
    let dentry_offset = unsafe { core::ptr::read_volatile(&PATH_DENTRY_OFFSET) } as usize;
    let d_name_offset = unsafe { core::ptr::read_volatile(&DENTRY_D_NAME_OFFSET) } as usize;
    let name_offset = unsafe { core::ptr::read_volatile(&QSTR_NAME_OFFSET) } as usize;
    let dentry = read_kernel_ptr(unsafe { file.add(f_path_offset) }, dentry_offset)?;
    let name = read_kernel_ptr(unsafe { dentry.add(d_name_offset) }, name_offset)?;
    // a 16-byte destination truncates to 15 bytes plus the NUL, like the kernel's comm
    let mut comm = [0u8; COMM_SIZE];
    unsafe { bpf_probe_read_kernel_str_bytes(name, &mut comm) }.ok()?;
    Some(comm)
}

// The comm a task gets from exec'ing the path `name_ptr` (one of struct linux_binprm's
// `const char *` fields): the kernel sets it to the path's basename, truncated to 15
// bytes and NUL-padded - the same key format userspace uses for COMMS. None if it
// couldn't be read, or filled the buffer (its basename may be past the end).
fn exec_comm(name_ptr: *const u8) -> Option<[u8; COMM_SIZE]> {
    let scratch = unsafe { &mut *EXEC_PATH_SCRATCH.get_ptr_mut(0)? };
    let read_len = unsafe { bpf_probe_read_kernel_str_bytes(name_ptr, &mut scratch.buf) }
        .ok()?
        .len();
    // `start` and `len` live in the map value rather than in registers, so the verifier
    // sees them as unknown scalars. Otherwise it tracks every possible '/' position, and
    // every point where the loop can stop, as a separate state - and checks the rest of
    // the program once for each, far past its 1M-instruction limit.
    unsafe {
        core::ptr::write_volatile(&mut scratch.len, read_len as u32);
        core::ptr::write_volatile(&mut scratch.start, 0);
    }
    for i in 0..EXEC_PATH_SIZE {
        if i >= unsafe { core::ptr::read_volatile(&scratch.len) } as usize {
            break;
        }
        if scratch.buf[i] == b'/' {
            unsafe { core::ptr::write_volatile(&mut scratch.start, (i + 1) as u32) };
        }
    }
    let len = unsafe { core::ptr::read_volatile(&scratch.len) } as usize;
    // a path that filled the buffer may have been cut short, so its basename may not be
    // what was read
    if len >= EXEC_PATH_SIZE - 1 {
        return None;
    }
    let start = unsafe { core::ptr::read_volatile(&scratch.start) } as usize;

    let mut comm = [0u8; COMM_SIZE];
    for (i, byte) in comm.iter_mut().take(COMM_SIZE - 1).enumerate() {
        let idx = start + i;
        if idx >= len {
            break;
        }
        // the mask keeps the index provably in bounds for the verifier
        *byte = scratch.buf[idx & (EXEC_PATH_SIZE - 1)];
    }
    Some(comm)
}

// The list a comm is on (DENY_LIST/ALLOW_LIST), or NO_LIST if it isn't in COMMS. A
// plain u8 rather than Option<u8>: the verifier rejects the Option form, whose None
// path leaves the payload register unset.
#[inline(always)]
fn comm_list_value(comm: &[u8; COMM_SIZE]) -> u8 {
    match unsafe { COMMS.get(comm) } {
        Some(&value) => value,
        None => NO_LIST,
    }
}

// Whether the current process (by its thread-group leader's comm) is blocked: on a deny
// list if it's listed, on an allow list unless it's listed.
fn comm_is_blocked() -> bool {
    let mode = list_mode();
    if mode == NO_LIST {
        return false;
    }
    let Some(comm) = current_comm().or_else(|| bpf_get_current_comm().ok()) else {
        // fail closed for an allow list, open for a deny list
        return mode == ALLOW_LIST;
    };
    let value = comm_list_value(&comm);
    if mode == ALLOW_LIST {
        value != ALLOW_LIST
    } else {
        value == DENY_LIST
    }
}

#[inline(always)]
fn list_mode() -> u8 {
    // read_volatile so the compiler can't fold in the placeholder at build time
    unsafe { core::ptr::read_volatile(&LIST_MODE) }
}

// Returns true if the provided file path is in the forbidden file list
// `path` is a NUL-terminated, zero-padded path buffer - the same layout userspace uses
// for BLOCKED_PATHS keys. Linux paths are arbitrary bytes, so this compares raw bytes.
fn path_is_blocked(path: &[u8; PATH_SIZE]) -> bool {
    unsafe { BLOCKED_PATHS.get(path).is_some() }
}

// Returns true if the path map only contains the placeholder (meaning it's effectively empty)
// The placeholder is an all-zeros key with value 0
fn is_path_map_empty() -> bool {
    let placeholder: [u8; 256] = [0u8; 256];
    match unsafe { BLOCKED_PATHS.get(&placeholder) } {
        Some(val) => *val == 0, // If placeholder exists with value 0, map is "empty"
        None => false,          // Placeholder doesn't exist, so map has real entries
    }
}
