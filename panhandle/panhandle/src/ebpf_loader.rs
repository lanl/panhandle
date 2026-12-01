use crate::btf_offsets::{KERNEL_BTF_PATH, func_param_count, struct_member_offset};
use crate::config::PanhandleConfig;
use crate::error::{PanhandleError, Result};
use aya::{
    Btf, EbpfLoader, Endianness, VerifierLogLevel,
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
    /// open/openat/creat blocking needs struct file's f_path offset
    pub file_f_path_offset: bool,
    /// execve blocking needs struct linux_binprm's filename/interp/file offsets and the
    /// path -> dentry -> name chain to a file's name
    pub bprm_offsets: bool,
}

impl BtfNeeds {
    /// Any LSM blocking program will be loaded; these all read task_struct fields
    fn blocking(&self) -> bool {
        self.file_f_path_offset || self.bprm_offsets
    }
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

/// Load the eBPF program and populate the UID-filtering maps of the execve,
/// readline, and zlentry programs from `uid_config`. These are runtime-configurable
/// maps rather than load-time GlobalData so they can still be adjusted after load.
///
/// Kernel BTF is only read if `btf_needs` asks for it, and then only once: the same
/// bytes give the parsed `Btf` returned for attaching BTF-based programs and, for
/// open/openat/creat blocking, `struct file`'s `f_path` offset - injected as the
/// `FILE_F_PATH_OFFSET` load-time global (left at 0 otherwise; the open-blocking
/// programs are then never loaded, so it's never used). The other blocking offsets are
/// injected the same way, along with `list_mode` (NO_LIST/DENY_LIST/ALLOW_LIST) and
/// panhandle's own process id, which blocking always exempts.
pub fn load_ebpf(
    debug: bool,
    uid_config: &PanhandleConfig,
    btf_needs: BtfNeeds,
    list_mode: u8,
) -> Result<LoadedEbpf> {
    let ebpf_bytes = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/panhandle"));

    let btf_bytes = if btf_needs.programs || btf_needs.file_f_path_offset || btf_needs.bprm_offsets
    {
        std::fs::read(KERNEL_BTF_PATH).ok()
    } else {
        None
    };
    let kernel_offset = |needed: bool, strukt: &str, member: &str, feature: &str| {
        if !needed {
            return Ok(0);
        }
        btf_bytes
            .as_deref()
            .ok_or_else(|| format!("could not read kernel BTF at {KERNEL_BTF_PATH}"))
            .and_then(|bytes| struct_member_offset(bytes, strukt, member))
            .map_err(|e| {
                log::error!("{feature} needs kernel BTF to locate struct {strukt}'s {member}: {e}");
                PanhandleError::BtfUnavailable(e)
            })
    };
    let open_blocking = "--syscalls open/openat/creat";
    let file_f_path_offset = kernel_offset(
        btf_needs.file_f_path_offset,
        "file",
        "f_path",
        open_blocking,
    )?;
    let bprm_filename_offset = kernel_offset(
        btf_needs.bprm_offsets,
        "linux_binprm",
        "filename",
        "--syscalls execve",
    )?;
    let bprm_interp_offset = kernel_offset(
        btf_needs.bprm_offsets,
        "linux_binprm",
        "interp",
        "--syscalls execve",
    )?;
    let bprm_file_offset = kernel_offset(
        btf_needs.bprm_offsets,
        "linux_binprm",
        "file",
        "--syscalls execve",
    )?;
    // execve blocking reads the exec'd file's name through its f_path too
    let file_f_path_offset = if btf_needs.bprm_offsets && !btf_needs.file_f_path_offset {
        kernel_offset(true, "file", "f_path", "--syscalls execve")?
    } else {
        file_f_path_offset
    };
    let mut name_offsets = [0u32; 3];
    for (slot, (strukt, member)) in
        name_offsets
            .iter_mut()
            .zip([("path", "dentry"), ("dentry", "d_name"), ("qstr", "name")])
    {
        *slot = kernel_offset(btf_needs.bprm_offsets, strukt, member, "--syscalls execve")?;
    }
    let file_f_mode_offset = kernel_offset(
        btf_needs.file_f_path_offset,
        "file",
        "f_mode",
        open_blocking,
    )?;
    let blocking = "--syscalls";
    let mut task_offsets = [0u32; 3];
    for (slot, member) in task_offsets
        .iter_mut()
        .zip(["flags", "group_leader", "comm"])
    {
        *slot = kernel_offset(btf_needs.blocking(), "task_struct", member, blocking)?;
    }
    let recvmsg_exits = if btf_needs.recvmsg_nargs {
        let exit = |func: &str| {
            let n = btf_bytes
                .as_deref()
                .ok_or_else(|| format!("could not read kernel BTF at {KERNEL_BTF_PATH}"))
                .and_then(|bytes| func_param_count(bytes, func));
            recvmsg_exit_variant(func, n)
        };
        Some((exit("tcp_recvmsg"), exit("udp_recvmsg")))
    } else {
        None
    };
    let btf = if btf_needs.programs {
        btf_bytes
            .as_deref()
            .and_then(|bytes| Btf::parse(bytes, Endianness::default()).ok())
    } else {
        None
    };
    drop(btf_bytes);

    let panhandle_tgid = std::process::id();
    let mut ebpf = {
        let mut loader = EbpfLoader::new();
        loader.override_global("FILE_F_PATH_OFFSET", &file_f_path_offset, true);
        loader.override_global("BPRM_FILENAME_OFFSET", &bprm_filename_offset, true);
        loader.override_global("BPRM_INTERP_OFFSET", &bprm_interp_offset, true);
        loader.override_global("BPRM_FILE_OFFSET", &bprm_file_offset, true);
        loader.override_global("PATH_DENTRY_OFFSET", &name_offsets[0], true);
        loader.override_global("DENTRY_D_NAME_OFFSET", &name_offsets[1], true);
        loader.override_global("QSTR_NAME_OFFSET", &name_offsets[2], true);
        loader.override_global("FILE_F_MODE_OFFSET", &file_f_mode_offset, true);
        loader.override_global("TASK_FLAGS_OFFSET", &task_offsets[0], true);
        loader.override_global("TASK_GROUP_LEADER_OFFSET", &task_offsets[1], true);
        loader.override_global("TASK_COMM_OFFSET", &task_offsets[2], true);
        loader.override_global("PANHANDLE_TGID", &panhandle_tgid, true);
        loader.override_global("LIST_MODE", &list_mode, true);
        // aya only parses target BTF itself for objects with CO-RE relocations; hand it
        // ours so that never means a second parse
        if let Some(btf) = &btf {
            loader.btf(btf);
        }
        // Enable verifier logs in debug mode
        if debug {
            loader.verifier_log_level(VerifierLogLevel::DEBUG);
        }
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
                        let Ok(mut guard) = async_logger.ready_mut(Interest::READABLE).await else {
                            continue;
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

    program
        .load(hook_name, btf)
        .map_err(|e| attach_failed(program_name, e))?;
    program
        .attach(cgroup_file)
        .map_err(|e| attach_failed(program_name, e))?;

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
