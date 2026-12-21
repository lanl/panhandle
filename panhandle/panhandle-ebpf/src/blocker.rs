#![allow(unexpected_cfgs)]
use aya_ebpf::{
    bindings::bpf_pidns_info,
    cty::c_long,
    helpers::{
        bpf_d_path, bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_task,
        bpf_get_ns_current_pid_tgid, bpf_probe_read_kernel, bpf_probe_read_kernel_str_bytes,
    },
    macros::{lsm, lsm_cgroup, map},
    maps::{HashMap, PerCpuArray},
    programs::LsmContext,
};
use panhandle_common::{
    ALLOW_LIST, BASENAME_KEY_SIZE, DENY_LIST, MAX_BLOCKED_COMMS, MAX_BLOCKED_PATHS, NO_LIST,
};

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
/// `struct file`'s `f_flags`, to tell the kernel's own open of a program being exec'd
/// apart from an ordinary open: do_open_execat sets `__FMODE_EXEC` there (not in
/// `f_mode`), and open(2) can't, since its flags are masked to the O_* bits.
#[unsafe(no_mangle)]
static FILE_F_FLAGS_OFFSET: u32 = 0;
/// `struct task_struct`'s `flags`, `group_leader`, `comm` and `mm`, and `struct
/// mm_struct`'s `exe_file`.
#[unsafe(no_mangle)]
static TASK_FLAGS_OFFSET: u32 = 0;
#[unsafe(no_mangle)]
static TASK_GROUP_LEADER_OFFSET: u32 = 0;
#[unsafe(no_mangle)]
static TASK_COMM_OFFSET: u32 = 0;
#[unsafe(no_mangle)]
static TASK_MM_OFFSET: u32 = 0;
#[unsafe(no_mangle)]
static MM_EXE_FILE_OFFSET: u32 = 0;

/// panhandle's own process id in its own PID namespace (the device and inode of
/// /proc/self/ns/pid), never blocked: an allow list that doesn't name panhandle would
/// otherwise stop it from opening its own log files. Compared in that namespace, so it
/// also holds when panhandle runs in a container. In the initial PID namespace (the
/// usual case) userspace leaves the namespace at 0, and the global tgid is compared
/// without the namespace helper.
#[unsafe(no_mangle)]
static PANHANDLE_TGID: u32 = 0;
#[unsafe(no_mangle)]
static PANHANDLE_PIDNS_DEV: u64 = 0;
#[unsafe(no_mangle)]
static PANHANDLE_PIDNS_INO: u64 = 0;

/// NO_LIST, DENY_LIST or ALLOW_LIST, fixed at load time rather than looked up in COMMS
/// on every event.
#[unsafe(no_mangle)]
static LIST_MODE: u8 = NO_LIST;

/// 1 if --block-paths narrows open blocking to the paths in BLOCKED_PATHS, 0 if a
/// blocked process is denied every open.
#[unsafe(no_mangle)]
static HAS_BLOCK_PATHS: u8 = 0;

// include/linux/sched.h and include/linux/fs.h; stable for many years. __FMODE_EXEC is
// the f_flags form of FMODE_EXEC: the kernel's internal exec-open marker (not the
// f_mode field, and not a flag open(2) callers can set).
const PF_KTHREAD: u32 = 0x0020_0000;
const __FMODE_EXEC: u32 = 0x20;

const EXEC_PATH_SIZE: usize = 512;
// a path is read EXEC_PATH_SIZE - 1 bytes at a time; enough chunks for PATH_MAX (4096)
const EXEC_PATH_CHUNKS: usize = 9;
const COMM_SIZE: usize = 16;

// -EPERM: what we return to actually block the operation
const EPERM: i32 = -1;
// what bpf_d_path returns for a path that doesn't fit the buffer
const ENAMETOOLONG: c_long = 36;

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

// Scratch buffer for building the path: too big for the 512-byte BPF stack alongside
// the rest. Shared per CPU, so on a fully preemptible kernel another open on this CPU
// can overwrite it mid-check (see EXEC_PATH_SCRATCH).
#[map(name = "path_scratch")]
static PATH_SCRATCH: PerCpuArray<PathBuf> = PerCpuArray::with_max_entries(1, 0);

#[repr(C)]
pub struct ExecPathBuf {
    pub buf: [u8; EXEC_PATH_SIZE],
    pub start: u32,
    pub len: u32,
    pub base: u32,
}

// Scratch buffer for reading the path of the program being exec'd: too big for the
// 512-byte BPF stack. Programs here run with migration disabled but, on a fully
// preemptible (preempt=full or PREEMPT_RT) kernel, not with preemption disabled, so
// another exec on the same CPU can reuse the buffer mid-read; userspace warns about
// that (blocking.rs).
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
    HashMap::with_max_entries(2 * MAX_BLOCKED_PATHS as u32, 0);

// The last component of each BLOCKED_PATHS entry (as given and resolved), cut to
// BASENAME_KEY_SIZE - 1 bytes and NUL-padded. Checked against the opened file's own
// name before building its full path, which most opens then skip. Cutting the name
// only lets more opens through to the full check, never fewer.
#[map(name = "BLOCKED_BASENAMES")]
static BLOCKED_BASENAMES: HashMap<[u8; BASENAME_KEY_SIZE], u8> =
    HashMap::with_max_entries(2 * MAX_BLOCKED_PATHS as u32, 0);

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

// Blocking a comm here can be narrowed to specific paths via BLOCKED_PATHS: with
// --block-paths (HAS_BLOCK_PATHS), a blocked process is only denied opens of those
// paths - e.g. "block vim from opening /etc/shadow" rather than "block vim from opening
// anything". Without it, a blocked process is denied every open. This is deliberately
// different from block_execve below, which has no such narrowing: a blocked comm can
// never execute at all - blocking specific paths doesn't apply to "should this binary be
// allowed to run".
//
// Checked cheapest-first, since this runs for every open on the machine: the list mode
// is a load-time constant (with no list the verifier drops the rest of the program), and
// in deny mode almost no process is listed.
fn should_block_open(ctx: LsmContext) -> bool {
    let mode = list_mode();
    if mode == NO_LIST {
        return false;
    }
    if !open_process_is_blocked(mode) || task_is_exempt() {
        return false;
    }
    let f: *const u8 = ctx.arg(0);
    // the kernel's own open of a program being exec'd (and a script's interpreter); that
    // is execve's decision, so blocking open doesn't also stop a process starting anything
    let f_flags_offset = unsafe { core::ptr::read_volatile(&FILE_F_FLAGS_OFFSET) } as usize;
    if let Ok(flags) = unsafe { bpf_probe_read_kernel(f.add(f_flags_offset) as *const u32) }
        && flags & __FMODE_EXEC != 0
    {
        return false;
    }
    if unsafe { core::ptr::read_volatile(&HAS_BLOCK_PATHS) } == 0 {
        return true;
    }
    // no --block-paths entry has this file's name: not one of them, without building
    // the path. A name that can't be read goes on to the full check.
    if open_basename_listed(f) == 0 {
        return false;
    }

    let Some(ptr) = PATH_SCRATCH.get_ptr_mut(0) else {
        return true; // couldn't get scratch space, deny by default
    };
    let scratch = unsafe { &mut *ptr };
    // Copying a variable-length path into a separate stack key is rejected by the
    // verifier as an unbounded variable-offset stack write, so the scratch buffer itself
    // is made into the zero-padded key format userspace uses for BLOCKED_PATHS.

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
        // tail (and earlier opens' paths). Clear them, or the 256-byte key never matches
        // the zero-padded entries.
        let len = ret as usize;
        // an indexed loop with a constant bound, which the verifier can follow; an
        // iterator skipping `len` elements gives it a variable starting offset
        #[allow(clippy::needless_range_loop)]
        for i in 0..PATH_SIZE {
            if i >= len {
                scratch.buf[i] = 0;
            }
        }
        return path_is_blocked(&scratch.buf);
    }

    // longer than PATH_SIZE, so not any --block-paths entry (each is at most 255 bytes);
    // any other failure to get the path denies
    ret != -ENAMETOOLONG
}

// 1 if the opened file's name (its dentry's, cut to BASENAME_KEY_SIZE - 1 bytes) is in
// BLOCKED_BASENAMES or couldn't be read, 0 if it isn't listed.
#[inline(always)]
fn open_basename_listed(f: *const u8) -> u8 {
    let f_path_offset = unsafe { core::ptr::read_volatile(&FILE_F_PATH_OFFSET) } as usize;
    let dentry_offset = unsafe { core::ptr::read_volatile(&PATH_DENTRY_OFFSET) } as usize;
    let d_name_offset = unsafe { core::ptr::read_volatile(&DENTRY_D_NAME_OFFSET) } as usize;
    let name_offset = unsafe { core::ptr::read_volatile(&QSTR_NAME_OFFSET) } as usize;
    let Some(dentry) = read_kernel_ptr(unsafe { f.add(f_path_offset) }, dentry_offset) else {
        return 1;
    };
    let Some(name) = read_kernel_ptr(unsafe { dentry.add(d_name_offset) }, name_offset) else {
        return 1;
    };
    let mut key = [0u8; BASENAME_KEY_SIZE];
    if unsafe { bpf_probe_read_kernel_str_bytes(name, &mut key) }.is_err() {
        return 1;
    }
    match unsafe { BLOCKED_BASENAMES.get(&key) } {
        Some(_) => 1,
        None => 0,
    }
}

// Whether open blocking applies to the current process. Deny mode matches its comm or
// the name of the binary it's running (mm->exe_file), so a symlink with another name
// (`ln -s /usr/bin/vim v`) doesn't get around `--comm-deny vim`.
fn open_process_is_blocked(mode: u8) -> bool {
    if comm_is_blocked() {
        return true;
    }
    if mode != DENY_LIST {
        return false;
    }
    match current_exe_name() {
        Some(name) => comm_list_value(&name) == DENY_LIST,
        None => false,
    }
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
    let mode = list_mode();
    if mode == NO_LIST || task_is_exempt() {
        return false;
    }
    let bprm: *const u8 = ctx.arg(0);
    if mode == DENY_LIST {
        // the caller and the real file's own name first: they need no path parsing, so a
        // listed program is denied even when its path can't be read. Exec'ing through a
        // descriptor (/dev/fd/3, fexecve, a memfd) or a symlink with another name
        // doesn't change which binary runs. The caller is matched on its comm or the
        // binary it runs, so a listed interpreter can't rename itself and then exec.
        if open_process_is_blocked(mode) {
            return true;
        }
        if let Some(name) = exec_file_name(bprm)
            && comm_list_value(&name) == DENY_LIST
        {
            return true;
        }
    }
    let filename_offset = unsafe { core::ptr::read_volatile(&BPRM_FILENAME_OFFSET) } as usize;
    let interp_offset = unsafe { core::ptr::read_volatile(&BPRM_INTERP_OFFSET) } as usize;
    let Some(filename) = read_kernel_ptr(bprm, filename_offset) else {
        return true;
    };
    let Some(interp) = read_kernel_ptr(bprm, interp_offset) else {
        return true;
    };
    // a name that couldn't be read fails closed in both modes rather than letting an
    // unchecked program run
    let Some(mut new_comm) = exec_comm(filename) else {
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

    if mode == ALLOW_LIST {
        // a program run through a descriptor is named "N" by /dev/fd/N; judge it by the
        // file it actually is
        if is_dev_fd_path(filename) {
            if interp != filename {
                // a script's interpreter pass: bprm->file is now the interpreter, but the
                // first pass (which always runs first) already judged the script by its
                // file, so only the interpreter is left to check
                return comm_list_value(&interp_comm) != ALLOW_LIST;
            }
            match exec_file_name(bprm) {
                Some(name) => new_comm = name,
                None => return true,
            }
        }
        // a script is only allowed if its interpreter is too, so allowing job.py
        // doesn't let it run under an interpreter that isn't itself allowed
        if comm_list_value(&new_comm) != ALLOW_LIST {
            return true;
        }
        return interp != filename && comm_list_value(&interp_comm) != ALLOW_LIST;
    }

    comm_list_value(&new_comm) == DENY_LIST
        || (interp != filename && comm_list_value(&interp_comm) == DENY_LIST)
}

#[inline(always)]
fn read_kernel_ptr(base: *const u8, offset: usize) -> Option<*const u8> {
    unsafe { bpf_probe_read_kernel(base.add(offset) as *const *const u8) }.ok()
}

fn is_dev_fd_path(name_ptr: *const u8) -> bool {
    matches!(
        unsafe { bpf_probe_read_kernel(name_ptr as *const [u8; 8]) },
        Ok(prefix) if &prefix == b"/dev/fd/"
    )
}

// Kernel threads (never started by a user), tasks with no user address space and
// panhandle itself are never blocked. From 5.19 the kernel's usermode helpers
// (modprobe, the core_pattern pipe, request-key) start without PF_KTHREAD, but they
// still have no mm when they exec; every user process has one until it exits.
fn task_is_exempt() -> bool {
    let tgid = unsafe { core::ptr::read_volatile(&PANHANDLE_TGID) };
    let ns_dev = unsafe { core::ptr::read_volatile(&PANHANDLE_PIDNS_DEV) };
    let ns_ino = unsafe { core::ptr::read_volatile(&PANHANDLE_PIDNS_INO) };
    let current_tgid = if ns_ino == 0 {
        // panhandle's namespace couldn't be identified: the global pid, correct outside
        // containers
        (bpf_get_current_pid_tgid() >> 32) as u32
    } else {
        let mut ns_ids = bpf_pidns_info { pid: 0, tgid: 0 };
        let size = core::mem::size_of::<bpf_pidns_info>() as u32;
        // fails unless the current task is in panhandle's PID namespace, so isn't it
        if unsafe { bpf_get_ns_current_pid_tgid(ns_dev, ns_ino, &mut ns_ids, size) } == 0 {
            ns_ids.tgid
        } else {
            0
        }
    };
    if current_tgid == tgid {
        return true;
    }
    let task = unsafe { bpf_get_current_task() } as *const u8;
    let flags_offset = unsafe { core::ptr::read_volatile(&TASK_FLAGS_OFFSET) } as usize;
    if let Ok(flags) = unsafe { bpf_probe_read_kernel(task.add(flags_offset) as *const u32) }
        && flags & PF_KTHREAD != 0
    {
        return true;
    }
    let mm_offset = unsafe { core::ptr::read_volatile(&TASK_MM_OFFSET) } as usize;
    matches!(read_kernel_ptr(task, mm_offset), Some(mm) if mm.is_null())
}

// The name of the process the current thread belongs to: its thread-group leader's
// comm. A thread's own comm can differ - io_uring workers are "iou-wrk-N" and programs
// name their threads - and would then miss its process's allow/deny entry.
fn current_comm() -> Option<[u8; COMM_SIZE]> {
    let task = unsafe { bpf_get_current_task() } as *const u8;
    let leader_offset = unsafe { core::ptr::read_volatile(&TASK_GROUP_LEADER_OFFSET) } as usize;
    let comm_offset = unsafe { core::ptr::read_volatile(&TASK_COMM_OFFSET) } as usize;
    let leader = read_kernel_ptr(task, leader_offset)?;
    // read as a string, into a zeroed buffer: the kernel only keeps comm NUL-terminated,
    // and renaming a task (exec, prctl) can leave the old name's tail after the NUL
    // ("cat\0dle_cat"), which would never match the zero-padded COMMS keys
    let mut comm = [0u8; COMM_SIZE];
    unsafe { bpf_probe_read_kernel_str_bytes(leader.add(comm_offset), &mut comm) }.ok()?;
    Some(comm)
}

// The file name of the binary the current process is running (current->mm->exe_file).
fn current_exe_name() -> Option<[u8; COMM_SIZE]> {
    let task = unsafe { bpf_get_current_task() } as *const u8;
    let mm = read_kernel_ptr(task, unsafe { core::ptr::read_volatile(&TASK_MM_OFFSET) }
        as usize)?;
    if mm.is_null() {
        return None;
    }
    let file = read_kernel_ptr(mm, unsafe { core::ptr::read_volatile(&MM_EXE_FILE_OFFSET) }
        as usize)?;
    file_name(file)
}

// The last path component of bprm->file, in the same truncated comm key format.
fn exec_file_name(bprm: *const u8) -> Option<[u8; COMM_SIZE]> {
    let file = read_kernel_ptr(bprm, unsafe { core::ptr::read_volatile(&BPRM_FILE_OFFSET) }
        as usize)?;
    file_name(file)
}

// The last path component of a `struct file *`, in the truncated comm key format.
fn file_name(file: *const u8) -> Option<[u8; COMM_SIZE]> {
    if file.is_null() {
        return None;
    }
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
// bytes and NUL-padded - the same key format userspace uses for COMMS. The path is read
// EXEC_PATH_SIZE - 1 bytes at a time to find its last '/', up to PATH_MAX; None if it
// couldn't be read.
fn exec_comm(name_ptr: *const u8) -> Option<[u8; COMM_SIZE]> {
    let scratch = unsafe { &mut *EXEC_PATH_SCRATCH.get_ptr_mut(0)? };
    // `base`, `start` and `len` live in the map value rather than in registers, so the
    // verifier sees them as unknown scalars. Otherwise it tracks every possible '/'
    // position, and every point where the loop can stop, as a separate state - and
    // checks the rest of the program once for each, far past its 1M-instruction limit.
    unsafe {
        core::ptr::write_volatile(&mut scratch.base, 0);
        core::ptr::write_volatile(&mut scratch.start, 0);
    }
    let mut complete = false;
    for _ in 0..EXEC_PATH_CHUNKS {
        let base = unsafe { core::ptr::read_volatile(&scratch.base) } as usize;
        let read_len =
            unsafe { bpf_probe_read_kernel_str_bytes(name_ptr.add(base), &mut scratch.buf) }
                .ok()?
                .len();
        unsafe { core::ptr::write_volatile(&mut scratch.len, read_len as u32) };
        for i in 0..EXEC_PATH_SIZE {
            if i >= unsafe { core::ptr::read_volatile(&scratch.len) } as usize {
                break;
            }
            if scratch.buf[i] == b'/' {
                let at = unsafe { core::ptr::read_volatile(&scratch.base) } as usize + i + 1;
                unsafe { core::ptr::write_volatile(&mut scratch.start, at as u32) };
            }
        }
        // fewer bytes than the buffer holds: the NUL was in this chunk
        if (unsafe { core::ptr::read_volatile(&scratch.len) } as usize) < EXEC_PATH_SIZE - 1 {
            complete = true;
            break;
        }
        unsafe { core::ptr::write_volatile(&mut scratch.base, (base + EXEC_PATH_SIZE - 1) as u32) };
    }
    if !complete {
        return None;
    }
    let start = unsafe { core::ptr::read_volatile(&scratch.start) } as usize;
    // a 16-byte destination truncates to 15 bytes plus the NUL, like the kernel's comm
    let mut comm = [0u8; COMM_SIZE];
    unsafe { bpf_probe_read_kernel_str_bytes(name_ptr.add(start), &mut comm) }.ok()?;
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
