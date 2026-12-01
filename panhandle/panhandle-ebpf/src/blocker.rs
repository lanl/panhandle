#![allow(unexpected_cfgs)]
use aya_ebpf::{
    cty::c_long,
    helpers::{
        bpf_d_path, bpf_get_current_comm, bpf_probe_read_kernel, bpf_probe_read_kernel_str_bytes,
    },
    macros::{lsm, lsm_cgroup, map},
    maps::{HashMap, PerCpuArray},
    programs::LsmContext,
};
use panhandle_common::{ALLOW_LIST, DENY_LIST, LIST_MODE, NO_LIST};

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
}

// Scratch buffer for reading the path of the program being exec'd
#[map(name = "exec_path_scratch")]
static EXEC_PATH_SCRATCH: PerCpuArray<ExecPathBuf> = PerCpuArray::with_max_entries(1, 0);

// Process names ("comm") with list type indicator
// Key = 16-byte comm, Values = 1 (deny list), 2 (allow list), 255 (mode indicator)
#[map(name = "COMMS")]
static COMMS: HashMap<[u8; 16], u8> = HashMap::with_max_entries(64, 0);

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
    // Check if this comm should be blocked based on allow/deny lists
    if !comm_is_blocked() {
        return false;
    }

    let f: *const u8 = ctx.arg(0);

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
    let bprm: *const u8 = ctx.arg(0);
    let filename_offset = unsafe { core::ptr::read_volatile(&BPRM_FILENAME_OFFSET) } as usize;
    let interp_offset = unsafe { core::ptr::read_volatile(&BPRM_INTERP_OFFSET) } as usize;

    let new_comm = exec_comm(bprm, filename_offset);

    if get_list_mode() == ALLOW_LIST {
        // couldn't read the new program's name: fail closed, like a missing allow entry
        let Some(comm) = new_comm else {
            return true;
        };
        if comm_list_value(&comm) != ALLOW_LIST {
            return true;
        }
        // a script is only allowed if its interpreter is too, so allowing job.py
        // doesn't let it run under an interpreter that isn't itself allowed. For
        // non-scripts interp is the program itself, already checked above.
        return match exec_comm(bprm, interp_offset) {
            Some(interp) => comm_list_value(&interp) != ALLOW_LIST,
            None => true,
        };
    }

    if comm_is_blocked() {
        return true;
    }
    if let Some(comm) = new_comm
        && comm_list_value(&comm) == DENY_LIST
    {
        return true;
    }
    if let Some(comm) = exec_comm(bprm, interp_offset)
        && comm_list_value(&comm) == DENY_LIST
    {
        return true;
    }
    false
}

// The comm a task gets from exec'ing the path at `bprm + offset` (a `const char *`
// field of struct linux_binprm): the kernel sets it to the path's basename, truncated
// to 15 bytes and NUL-padded - the same key format userspace uses for COMMS.
fn exec_comm(bprm: *const u8, offset: usize) -> Option<[u8; COMM_SIZE]> {
    let name_ptr: *const u8 =
        unsafe { bpf_probe_read_kernel(bprm.add(offset) as *const *const u8) }.ok()?;
    let scratch = unsafe { &mut *EXEC_PATH_SCRATCH.get_ptr_mut(0)? };
    let len = unsafe { bpf_probe_read_kernel_str_bytes(name_ptr, &mut scratch.buf) }
        .ok()?
        .len();

    // `start` lives in the map value rather than a register: the verifier then sees it
    // as an unknown scalar instead of tracking every possible '/' position as a separate
    // state, which exceeds its 1M-instruction limit.
    unsafe { core::ptr::write_volatile(&mut scratch.start, 0) };
    for i in 0..EXEC_PATH_SIZE {
        if i >= len {
            break;
        }
        if scratch.buf[i] == b'/' {
            unsafe { core::ptr::write_volatile(&mut scratch.start, (i + 1) as u32) };
        }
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

// Returns true if the current task's comm should be blocked.
// Logic:
// - If DENY_LIST mode: block if comm IS in the map
// - If ALLOW_LIST mode: block if comm is NOT in the map
fn comm_is_blocked() -> bool {
    match bpf_get_current_comm() {
        Ok(comm) => {
            match unsafe { COMMS.get(&comm) } {
                Some(&value) => {
                    // Found the comm in the map
                    if value == DENY_LIST {
                        // Deny list mode: block because it's in the deny list
                        true
                    } else if value == ALLOW_LIST {
                        // Allow list mode: don't block because it's in the allow list
                        false
                    } else {
                        // No list specified, default to not blocking
                        false
                    }
                }
                None => {
                    // Comm not in map, so we do not have a key to go off and must use the LIST_MODE indicator in the hashmap
                    let list_mode = get_list_mode();

                    if list_mode == ALLOW_LIST {
                        // Allow list mode: block because comm is NOT in the allow list
                        true
                    } else {
                        // Deny list mode: don't block because comm is NOT in the deny list
                        false
                    }
                }
            }
        }
        Err(_) => false,
    }
}

// Determine the list mode by checking the mode indicator key
// Returns DENY_LIST or ALLOW_LIST
fn get_list_mode() -> u8 {
    // Use a mode indicator key that userspace sets to indicate the mode
    let mode_key: [u8; 16] = [LIST_MODE; 16];

    match unsafe { COMMS.get(&mode_key) } {
        Some(&value) => value,
        None => DENY_LIST, // Default to deny list mode if mode key not found
    }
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
