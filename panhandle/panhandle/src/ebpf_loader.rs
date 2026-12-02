use crate::btf_offsets::{KERNEL_BTF_PATH, ParsedBtf};
use crate::config::PanhandleConfig;
use crate::error::{PanhandleError, Result};
use aya::{
    Btf, EbpfLoader, Endianness,
    maps::RingBuf,
    programs::{
        BtfTracePoint, FEntry, FExit, RawTracePoint, TracePoint, UProbe, uprobe::UProbeScope,
    },
};
use aya_log::EbpfLogger;
use panhandle_common::{
    UID_OPT_EXCLUDE_MAX, UID_OPT_EXCLUDE_MIN, UID_OPT_INCLUDE_ENABLED, UID_OPT_SHELLS,
};
use tokio::io::{Interest, unix::AsyncFd};

/// What the requested features need from the kernel's BTF (several MB to read and
/// parse); nothing is read unless something needs it.
#[derive(Clone, Copy, Debug, Default)]
pub struct BtfNeeds {
    /// BTF-based programs will be attached: --socket, --bound, --syscalls
    pub programs: bool,
    /// --bound reads tcp_recvmsg's/udp_recvmsg's return value at their parameter count
    pub recvmsg_nargs: bool,
    /// open/openat/creat blocking (the file_open LSM program) will be attached
    pub file_f_path_offset: bool,
    /// execve blocking (the bprm_check_security LSM program) will be attached
    pub bprm_offsets: bool,
}

impl BtfNeeds {
    /// Any LSM blocking program will be loaded
    fn blocking(&self) -> bool {
        self.file_f_path_offset || self.bprm_offsets
    }
}

/// Every (struct, member) whose offset the blocking programs read, with the load-time
/// global it's injected as. Both LSM programs share these helpers (the file name chain,
/// the task's comm and exe_file), so all are looked up for either.
pub const BLOCKING_OFFSETS: [(&str, &str); 13] = [
    ("file", "f_path"),
    ("file", "f_flags"),
    ("linux_binprm", "filename"),
    ("linux_binprm", "interp"),
    ("linux_binprm", "file"),
    ("path", "dentry"),
    ("dentry", "d_name"),
    ("qstr", "name"),
    ("task_struct", "flags"),
    ("task_struct", "group_leader"),
    ("task_struct", "comm"),
    ("task_struct", "mm"),
    ("mm_struct", "exe_file"),
];
/// The load-time global each BLOCKING_OFFSETS entry is injected as, in the same order.
pub const BLOCKING_OFFSET_GLOBALS: [&str; 13] = [
    "FILE_F_PATH_OFFSET",
    "FILE_F_FLAGS_OFFSET",
    "BPRM_FILENAME_OFFSET",
    "BPRM_INTERP_OFFSET",
    "BPRM_FILE_OFFSET",
    "PATH_DENTRY_OFFSET",
    "DENTRY_D_NAME_OFFSET",
    "QSTR_NAME_OFFSET",
    "TASK_FLAGS_OFFSET",
    "TASK_GROUP_LEADER_OFFSET",
    "TASK_COMM_OFFSET",
    "TASK_MM_OFFSET",
    "MM_EXE_FILE_OFFSET",
];

/// Load-time settings for the blocking programs, frozen into their .rodata.
#[derive(Clone, Copy, Debug, Default)]
pub struct BlockingGlobals {
    /// NO_LIST, DENY_LIST or ALLOW_LIST
    pub list_mode: u8,
    /// --block-paths was given, narrowing open blocking to those paths
    pub has_block_paths: bool,
}

/// Loaded eBPF programs and maps
pub struct LoadedEbpf {
    pub ebpf: aya::Ebpf,
    pub btf: Option<Btf>,
    /// --bound's fexit programs for tcp_recvmsg and udp_recvmsg matching this kernel
    pub recvmsg_exits: Option<(&'static str, &'static str)>,
}

/// The fexit program variant for `func` (tcp_recvmsg/udp_recvmsg) with `nargs`
/// parameters: the return value follows the arguments in the context. Falls back, with
/// a warning, to the `_any` variant, which can't skip failed receives.
pub fn recvmsg_exit_variant(func: &str, nargs: std::result::Result<u32, String>) -> &'static str {
    match (func, nargs) {
        ("tcp_recvmsg", Ok(5)) => "tcp_recvmsg_exit_5",
        ("tcp_recvmsg", Ok(6)) => "tcp_recvmsg_exit_6",
        ("udp_recvmsg", Ok(5)) => "udp_recvmsg_exit_5",
        ("udp_recvmsg", Ok(6)) => "udp_recvmsg_exit_6",
        (func, result) => {
            let why = match result {
                Ok(n) => format!("{func} has {n} parameters, expected 5 or 6"),
                Err(e) => e,
            };
            log::warn!("--bound: {why}; failed {func} calls will be counted as waits");
            if func == "udp_recvmsg" {
                "udp_recvmsg_exit_any"
            } else {
                "tcp_recvmsg_exit_any"
            }
        }
    }
}

/// The inode of the initial PID namespace (the kernel's PROC_PID_INIT_INO), the same on
/// every kernel.
pub const INIT_PID_NS_INO: u64 = 0xEFFF_FFFC;

/// panhandle's own PID namespace as the (device, inode) of /proc/self/ns/pid, or (0, 0)
/// if it can't be read, which makes the eBPF side compare global pids instead.
fn own_pid_namespace() -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    match std::fs::metadata("/proc/self/ns/pid") {
        Ok(meta) => blocking_pid_namespace(meta.dev(), meta.ino()),
        Err(_) => (0, 0),
    }
}

/// The PID namespace the blocking programs compare panhandle's tgid in. (0, 0) in the
/// initial namespace: global pids are then panhandle's own, and the eBPF side compares
/// them directly instead of calling bpf_get_ns_current_pid_tgid on every open and exec.
pub fn blocking_pid_namespace(dev: u64, ino: u64) -> (u64, u64) {
    if ino == INIT_PID_NS_INO {
        (0, 0)
    } else {
        (dev, ino)
    }
}

/// START_TS size for --bound: one entry per thread blocked in a receive, at least the
/// compiled-in 16384 and 256 per possible CPU on bigger nodes.
pub fn start_ts_entries(nr_cpus: u32) -> u32 {
    nr_cpus.saturating_mul(256).max(16384)
}

/// Load the eBPF program and populate the UID-filtering maps of the execve,
/// readline, and zlentry programs from `uid_config`. These are runtime-configurable
/// maps rather than load-time GlobalData so they can still be adjusted after load.
///
/// Kernel BTF is only read if `btf_needs` asks for it, and then read and parsed once:
/// the same bytes give the parsed `Btf` returned for attaching BTF-based programs, the
/// recvmsg parameter counts for --bound, and, for blocking, the struct member offsets in
/// BLOCKING_OFFSETS - injected as load-time globals (left at 0 otherwise; the blocking
/// programs are then never loaded, so they're never used). `blocking` and panhandle's
/// own process id (always exempt from blocking) are injected the same way.
pub fn load_ebpf(
    debug: bool,
    uid_config: &PanhandleConfig,
    btf_needs: BtfNeeds,
    blocking: BlockingGlobals,
) -> Result<LoadedEbpf> {
    let ebpf_bytes = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/panhandle"));

    let btf_bytes = if btf_needs.programs || btf_needs.blocking() || btf_needs.recvmsg_nargs {
        Some(
            std::fs::read(KERNEL_BTF_PATH)
                .map_err(|e| format!("could not read kernel BTF at {KERNEL_BTF_PATH}: {e}")),
        )
    } else {
        None
    };
    // ParsedBtf borrows the bytes, so the lookups happen in this scope
    let (blocking_offsets, recvmsg_exits) = {
        let parsed_btf = match &btf_bytes {
            Some(Ok(bytes)) => ParsedBtf::parse(bytes),
            Some(Err(e)) => Err(e.clone()),
            None => Err("kernel BTF not read".to_string()),
        };
        let mut offsets = [0u32; BLOCKING_OFFSETS.len()];
        if btf_needs.blocking() {
            for (slot, (strukt, member)) in offsets.iter_mut().zip(BLOCKING_OFFSETS) {
                *slot = parsed_btf
                    .as_ref()
                    .map_err(Clone::clone)
                    .and_then(|btf| btf.member_offset(strukt, member))
                    .map_err(|e| {
                        log::error!(
                            "--syscalls needs kernel BTF to locate struct {strukt}'s {member}: {e}"
                        );
                        PanhandleError::BtfUnavailable(e)
                    })?;
            }
        }
        let recvmsg_exits = if btf_needs.recvmsg_nargs {
            let exit = |func: &str| {
                let n = match &parsed_btf {
                    Ok(btf) => btf.param_count(func),
                    Err(e) => Err(e.clone()),
                };
                recvmsg_exit_variant(func, n)
            };
            Some((exit("tcp_recvmsg"), exit("udp_recvmsg")))
        } else {
            None
        };
        (offsets, recvmsg_exits)
    };
    let btf = match (&btf_bytes, btf_needs.programs) {
        (Some(Ok(bytes)), true) => match Btf::parse(bytes, Endianness::default()) {
            Ok(btf) => Some(btf),
            Err(e) => {
                log::warn!("failed to parse kernel BTF ({KERNEL_BTF_PATH}): {e}");
                None
            }
        },
        _ => None,
    };
    drop(btf_bytes);

    let panhandle_tgid = std::process::id();
    let (pidns_dev, pidns_ino) = own_pid_namespace();
    let list_mode = blocking.list_mode;
    let has_block_paths = blocking.has_block_paths as u8;
    // aya-log's level filter: without --debug nothing reads the log ring, so don't fill it
    let log_level: u8 = if debug { 0xff } else { 0 };
    let mut ebpf = {
        let mut loader = EbpfLoader::new();
        for (global, offset) in BLOCKING_OFFSET_GLOBALS.iter().zip(&blocking_offsets) {
            loader.override_global(global, offset, true);
        }
        loader.override_global("PANHANDLE_TGID", &panhandle_tgid, true);
        loader.override_global("PANHANDLE_PIDNS_DEV", &pidns_dev, true);
        loader.override_global("PANHANDLE_PIDNS_INO", &pidns_ino, true);
        loader.override_global("LIST_MODE", &list_mode, true);
        loader.override_global("HAS_BLOCK_PATHS", &has_block_paths, true);
        loader.override_global(aya_log::LEVEL, &log_level, false);
        // aya only parses target BTF itself for objects with CO-RE relocations; hand it
        // ours so that never means a second parse
        if let Some(btf) = &btf {
            loader.btf(btf);
        }
        match aya::util::nr_cpus() {
            Ok(n) => {
                loader.map_max_entries("START_TS", start_ts_entries(n.get()));
            }
            Err((what, e)) => log::warn!("{what}: {e}; START_TS keeps 16384 entries"),
        }
        // The verifier log level is left at aya's default (on failure, aya retries with
        // the log to report it). A higher level would also log every successful load,
        // and the LSM programs' logs can outgrow aya's buffer and fail the load with
        // --debug only.
        loader.load(ebpf_bytes).map_err(PanhandleError::EbpfLoad)?
    };

    // Populate the execve, readline, and zlentry programs' UID filtering maps
    for (options_map, include_list_map) in [
        ("uid_options", "uid_include_list"),
        ("readline_uid_options", "readline_uid_include_list"),
        ("zlentry_uid_options", "zlentry_uid_include_list"),
    ] {
        set_uid_options(&mut ebpf, options_map, include_list_map, uid_config)?;
    }

    // Initialize eBPF logger if debug enabled
    if debug {
        match EbpfLogger::init(&mut ebpf) {
            Ok(logger) => {
                let mut async_logger =
                    unsafe { AsyncFd::register_with_interest(logger, Interest::READABLE) }
                        .map_err(|e| PanhandleError::AsyncFd(e.to_string()))?;
                tokio::spawn(async move {
                    loop {
                        let mut guard = match async_logger.ready_mut(Interest::READABLE).await {
                            Ok(guard) => guard,
                            Err(e) => {
                                log::warn!("eBPF logger stopped: {e}");
                                break;
                            }
                        };
                        guard.get_inner_mut().flush();
                        guard.clear_ready();
                    }
                });
            }
            Err(e) => eprintln!("failed to initialize eBPF logger: {e}"),
        }
    }

    Ok(LoadedEbpf {
        ebpf,
        btf,
        recvmsg_exits,
    })
}

/// Populate a `uid_options`/`uid_include_list`-shaped pair of maps.
fn set_uid_options(
    ebpf: &mut aya::Ebpf,
    options_map: &str,
    include_list_map: &str,
    uid_config: &PanhandleConfig,
) -> Result<()> {
    let mut options: aya::maps::HashMap<_, u32, u32> = get_hash_map_mut(ebpf, options_map)?;
    for (key, value) in [
        (UID_OPT_SHELLS, uid_config.shells),
        (UID_OPT_EXCLUDE_MIN, uid_config.exclude_min_uid),
        (UID_OPT_EXCLUDE_MAX, uid_config.exclude_max_uid),
        (UID_OPT_INCLUDE_ENABLED, uid_config.include_enabled),
    ] {
        options
            .insert(&key, &value, 0)
            .map_err(PanhandleError::EbpfMap)?;
    }

    let mut include_list: aya::maps::HashMap<_, u32, [u32; panhandle_common::UID_COUNT]> =
        get_hash_map_mut(ebpf, include_list_map)?;
    include_list
        .insert(&0, &uid_config.include_uids, 0)
        .map_err(PanhandleError::EbpfMap)?;

    Ok(())
}

/// Log which program failed (to every configured log output, not just stderr) before
/// wrapping the error - the bare `EbpfAttach(...)` error doesn't name the program.
fn attach_failed(program_name: &str, e: aya::programs::ProgramError) -> PanhandleError {
    log::error!(
        "failed to load/attach eBPF program '{}': {}",
        program_name,
        e
    );
    PanhandleError::EbpfAttach(e)
}

/// Attach a (non-raw) tracepoint. Prefer this over `attach_raw_tracepoint` for syscall
/// tracepoints: the kernel only exposes raw tracepoints named `sys_enter`/`sys_exit`
/// (shared by every syscall, with no per-syscall raw tracepoint such as
/// `sys_enter_execve`), so `bpf_raw_tracepoint_open` always fails with ENOENT for a
/// per-syscall name.
pub fn attach_tracepoint(
    ebpf: &mut aya::Ebpf,
    program_name: &str,
    category: &str,
    tracepoint_name: &str,
) -> Result<()> {
    let program: &mut TracePoint = ebpf
        .program_mut(program_name)
        .ok_or_else(|| PanhandleError::MissingProgram(program_name.to_string()))?
        .try_into()
        .map_err(|e| attach_failed(program_name, e))?;

    program.load().map_err(|e| attach_failed(program_name, e))?;
    program
        .attach(category, tracepoint_name)
        .map_err(|e| attach_failed(program_name, e))?;

    Ok(())
}

/// Attach a raw tracepoint
pub fn attach_raw_tracepoint(
    ebpf: &mut aya::Ebpf,
    program_name: &str,
    tracepoint_name: &str,
) -> Result<()> {
    let program: &mut RawTracePoint = ebpf
        .program_mut(program_name)
        .ok_or_else(|| PanhandleError::MissingProgram(program_name.to_string()))?
        .try_into()
        .map_err(|e| attach_failed(program_name, e))?;

    program.load().map_err(|e| attach_failed(program_name, e))?;
    program
        .attach(tracepoint_name)
        .map_err(|e| attach_failed(program_name, e))?;

    Ok(())
}

/// Attach a BTF tracepoint
pub fn attach_btf_tracepoint(
    ebpf: &mut aya::Ebpf,
    program_name: &str,
    tracepoint_name: &str,
    btf: &Btf,
) -> Result<()> {
    let program: &mut BtfTracePoint = ebpf
        .program_mut(program_name)
        .ok_or_else(|| PanhandleError::MissingProgram(program_name.to_string()))?
        .try_into()
        .map_err(|e| attach_failed(program_name, e))?;

    program
        .load(tracepoint_name, btf)
        .map_err(|e| attach_failed(program_name, e))?;
    program
        .attach()
        .map_err(|e| attach_failed(program_name, e))?;

    Ok(())
}

/// Attach an fentry program (BTF trampoline fired on entry to `function_name`).
/// Prefer this over `attach_kprobe` for hot kernel functions: fentry/fexit attach via a
/// BTF trampoline instead of a breakpoint trap, at near-zero overhead per call (Linux 5.5+,
/// already implied by this crate's RingBuf-based event maps requiring 5.8+).
pub fn attach_fentry(
    ebpf: &mut aya::Ebpf,
    program_name: &str,
    function_name: &str,
    btf: &Btf,
) -> Result<()> {
    let program: &mut FEntry = ebpf
        .program_mut(program_name)
        .ok_or_else(|| PanhandleError::MissingProgram(program_name.to_string()))?
        .try_into()
        .map_err(|e| attach_failed(program_name, e))?;

    program
        .load(function_name, btf)
        .map_err(|e| attach_failed(program_name, e))?;
    program
        .attach()
        .map_err(|e| attach_failed(program_name, e))?;

    Ok(())
}

/// Attach an fexit program (BTF trampoline fired on return from `function_name`).
/// See `attach_fentry` for why this is preferred over `attach_kprobe`/kretprobe.
pub fn attach_fexit(
    ebpf: &mut aya::Ebpf,
    program_name: &str,
    function_name: &str,
    btf: &Btf,
) -> Result<()> {
    let program: &mut FExit = ebpf
        .program_mut(program_name)
        .ok_or_else(|| PanhandleError::MissingProgram(program_name.to_string()))?
        .try_into()
        .map_err(|e| attach_failed(program_name, e))?;

    program
        .load(function_name, btf)
        .map_err(|e| attach_failed(program_name, e))?;
    program
        .attach()
        .map_err(|e| attach_failed(program_name, e))?;

    Ok(())
}

/// Attach a uprobe
pub fn attach_uprobe(
    ebpf: &mut aya::Ebpf,
    program_name: &str,
    attach_point: &str,
    binary_path: &str,
) -> Result<()> {
    let program: &mut UProbe = ebpf
        .program_mut(program_name)
        .ok_or_else(|| PanhandleError::MissingProgram(program_name.to_string()))?
        .try_into()
        .map_err(|e| attach_failed(program_name, e))?;

    program.load().map_err(|e| attach_failed(program_name, e))?;
    program
        .attach([attach_point], binary_path, UProbeScope::AllProcesses)
        .map_err(|e| attach_failed(program_name, e))?;

    Ok(())
}

/// Attach a kprobe/kretprobe. `function_name` is the kernel function being traced, which
/// isn't always the same as `program_name` (e.g. both a kprobe and a kretprobe on
/// `tcp_recvmsg` need distinct program names but attach to the same function).
pub fn attach_kprobe(ebpf: &mut aya::Ebpf, program_name: &str, function_name: &str) -> Result<()> {
    use aya::programs::KProbe;

    let program: &mut KProbe = ebpf
        .program_mut(program_name)
        .ok_or_else(|| PanhandleError::MissingProgram(program_name.to_string()))?
        .try_into()
        .map_err(|e| attach_failed(program_name, e))?;

    program.load().map_err(|e| attach_failed(program_name, e))?;
    program
        .attach(function_name, 0)
        .map_err(|e| attach_failed(program_name, e))?;

    Ok(())
}

/// Attach an LSM hook
pub fn attach_lsm_hook(
    ebpf: &mut aya::Ebpf,
    hook_name: &str,
    program_name: &str,
    btf: &Btf,
) -> Result<()> {
    use aya::programs::Lsm;

    let program: &mut Lsm = ebpf
        .program_mut(program_name)
        .ok_or_else(|| PanhandleError::MissingProgram(program_name.to_string()))?
        .try_into()
        .map_err(|e| attach_failed(program_name, e))?;

    program
        .load(hook_name, btf)
        .map_err(|e| attach_failed(program_name, e))?;
    program
        .attach()
        .map_err(|e| attach_failed(program_name, e))?;

    Ok(())
}

/// Attach an LSM hook scoped to a single cgroup v2 directory instead of system-wide
/// (requires a kernel with LsmCgroup support, 6.0+). `cgroup_path` must be a cgroup v2
/// directory such as `/sys/fs/cgroup/myjob.slice`.
pub fn attach_lsm_cgroup_hook(
    ebpf: &mut aya::Ebpf,
    hook_name: &str,
    program_name: &str,
    btf: &Btf,
    cgroup_path: &std::path::Path,
) -> Result<()> {
    use aya::programs::LsmCgroup;

    let cgroup_file = std::fs::File::open(cgroup_path).map_err(|e| {
        PanhandleError::Config(format!(
            "Could not open cgroup path '{}': {}",
            cgroup_path.display(),
            e
        ))
    })?;

    let program: &mut LsmCgroup = ebpf
        .program_mut(program_name)
        .ok_or_else(|| PanhandleError::MissingProgram(program_name.to_string()))?
        .try_into()
        .map_err(|e| attach_failed(program_name, e))?;

    // BPF_LSM_CGROUP is Linux 6.0+ (some distributions backport it); a kernel without it
    // fails here, so say what --cgroup needs rather than only the raw error
    let cgroup_hint = |e| {
        log::error!(
            "--cgroup scopes blocking with BPF_LSM_CGROUP programs, which need Linux 6.0+ \
             (or a kernel with them backported); drop --cgroup to block system-wide"
        );
        attach_failed(program_name, e)
    };
    program.load(hook_name, btf).map_err(cgroup_hint)?;
    program.attach(cgroup_file).map_err(cgroup_hint)?;

    Ok(())
}

/// Create an AsyncFd for a ring buffer map
pub fn create_ring_buffer_async_fd(
    ebpf: &mut aya::Ebpf,
    map_name: &str,
) -> Result<AsyncFd<RingBuf<aya::maps::MapData>>> {
    let ring_buf = RingBuf::try_from(
        ebpf.take_map(map_name)
            .ok_or_else(|| PanhandleError::MissingMap(map_name.to_string()))?,
    )
    .map_err(PanhandleError::EbpfMap)?;

    unsafe { AsyncFd::register_with_interest(ring_buf, Interest::READABLE) }
        .map_err(|e| PanhandleError::AsyncFd(e.to_string()))
}

/// Take a per-CPU array map (e.g. `ring_drops`) out of the eBPF object, to move into a
/// task. Like `get_hash_map`, only once every program using it is loaded.
pub fn take_per_cpu_array<V: aya::Pod>(
    ebpf: &mut aya::Ebpf,
    map_name: &str,
) -> Result<aya::maps::PerCpuArray<aya::maps::MapData, V>> {
    let map = ebpf
        .take_map(map_name)
        .ok_or_else(|| PanhandleError::MissingMap(map_name.to_string()))?;
    aya::maps::PerCpuArray::try_from(map).map_err(PanhandleError::EbpfMap)
}

/// Get a HashMap from the eBPF maps, taking ownership of it. Only safe to use once no
/// program still needs to be loaded/attached: `take_map` removes the map from the
/// `Ebpf` object's tracked maps, so a program loaded afterward can no longer resolve a
/// relocation against it ("fd N is not pointing to valid bpf_map" at load time). Needed
/// (over `get_hash_map_mut`) when the caller must move the map into a `'static` context,
/// e.g. a spawned task that outlives the function populating it.
pub fn get_hash_map<K, V>(
    ebpf: &mut aya::Ebpf,
    map_name: &str,
) -> Result<aya::maps::HashMap<aya::maps::MapData, K, V>>
where
    K: aya::Pod + Send + Sync + 'static,
    V: aya::Pod + Send + Sync + 'static,
{
    let map = ebpf
        .take_map(map_name)
        .ok_or_else(|| PanhandleError::MissingMap(map_name.to_string()))?;

    aya::maps::HashMap::try_from(map).map_err(PanhandleError::EbpfMap)
}

/// Get a HashMap from the eBPF maps without removing it from the loaded object. Use this
/// (instead of `get_hash_map`) to populate a map's initial contents at load time, before
/// any program that relocates against it by name has been loaded/attached.
pub fn get_hash_map_mut<'a, K, V>(
    ebpf: &'a mut aya::Ebpf,
    map_name: &str,
) -> Result<aya::maps::HashMap<&'a mut aya::maps::MapData, K, V>>
where
    K: aya::Pod + Send + Sync + 'static,
    V: aya::Pod + Send + Sync + 'static,
{
    let map = ebpf
        .map_mut(map_name)
        .ok_or_else(|| PanhandleError::MissingMap(map_name.to_string()))?;

    aya::maps::HashMap::try_from(map).map_err(PanhandleError::EbpfMap)
}
