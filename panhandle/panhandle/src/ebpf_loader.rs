use crate::btf_offsets::{KERNEL_BTF_PATH, ParsedBtf};
use crate::config::PanhandleConfig;
use crate::error::{PanhandleError, Result};
use aya::{
    Btf, EbpfLoader, Endianness,
    maps::RingBuf,
    programs::{
        BtfTracePoint, FEntry, FExit, RawTracePoint, TracePoint, UProbe, fentry::FEntryLinkId,
        uprobe::UProbeScope,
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
    /// --socket: its probe variants follow the kernel's parameter counts, and it reads
    /// the struct members in SOCKET_OFFSETS
    pub socket: bool,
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

/// The struct members --socket reads, with the load-time global each is injected as.
pub const SOCKET_OFFSETS: [(&str, &str, &str); 3] = [
    ("sock_common", "skc_state", "SKC_STATE_OFFSET"),
    ("sock_common", "skc_family", "SKC_FAMILY_OFFSET"),
    ("inet_timewait_sock", "tw_substate", "TW_SUBSTATE_OFFSET"),
];

/// How a --socket program attaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeKind {
    BtfTracePoint,
    FEntry,
    FExit,
}

/// One --socket program to attach to `function` (a kernel function, or the BTF
/// tracepoint's name).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketProbe {
    pub program: &'static str,
    pub function: &'static str,
    pub kind: ProbeKind,
    /// a function some kernels don't have (or have only in a module, e.g. IPv6): failing
    /// to attach it only loses what it counts, with a warning
    pub optional: bool,
}

/// The --socket programs for a kernel, given each function's parameter count from its
/// BTF (`Err` if it's not in it), and whether udpv6_sendmsg is among them (then
/// udp_sendmsg skips IPv6 sockets, which udpv6_sendmsg counts; see socket.rs).
///
/// Every function --socket probes is here, so a kernel missing one is visible: the
/// functions present on every kernel since 5.8 are required, the others optional and
/// left out if absent. Exit programs reading a return value come in one variant per
/// parameter count; with an unexpected count that probe is left out with a warning.
pub fn socket_probes(
    param_count: impl Fn(&str) -> std::result::Result<u32, String>,
) -> (Vec<SocketProbe>, bool) {
    use ProbeKind::*;
    let probe = |program, function, kind, optional| SocketProbe {
        program,
        function,
        kind,
        optional,
    };
    let mut probes = vec![
        probe(
            "inet_sock_set_state",
            "inet_sock_set_state",
            BtfTracePoint,
            false,
        ),
        probe("sock_tcp_v4_connect", "tcp_v4_connect", FEntry, false),
        probe("sock_listen_start", "inet_csk_listen_start", FEntry, false),
        probe("sock_clone_lock", "inet_csk_clone_lock", FExit, false),
        probe(
            "sock_reqsk_hash_add",
            "inet_csk_reqsk_queue_hash_add",
            FEntry,
            false,
        ),
        probe(
            "sock_reqsk_drop",
            "inet_csk_reqsk_queue_drop",
            FEntry,
            false,
        ),
        probe("sock_twsk_alloc", "inet_twsk_alloc", FExit, false),
        probe(
            "sock_twsk_process",
            "tcp_timewait_state_process",
            FExit,
            false,
        ),
        probe("sock_twsk_free", "inet_twsk_free", FEntry, false),
        probe("sock_udp_init", "udp_init_sock", FEntry, false),
        probe("sock_udp_destroy", "udp_destroy_sock", FEntry, false),
        probe("sock_tcp_sendmsg", "tcp_sendmsg", FExit, false),
        probe("sock_udp_sendmsg", "udp_sendmsg", FExit, false),
        probe("sock_tcp_read_sock", "tcp_read_sock", FExit, false),
    ];
    // optional: IPv6 (built in on most distros, a module on some), timer-expired
    // handshakes from 6.0, IPv6 UDP's own init from 6.0, sendpage before 6.5
    for (program, function) in [
        ("sock_tcp_v6_connect", "tcp_v6_connect"),
        ("sock_reqsk_drop_inner", "__inet_csk_reqsk_queue_drop"),
        ("sock_udpv6_init", "udpv6_init_sock"),
        ("sock_udpv6_destroy", "udpv6_destroy_sock"),
    ] {
        if param_count(function).is_ok() {
            probes.push(probe(program, function, FEntry, true));
        }
    }
    if param_count("tcp_sendpage").is_ok() {
        probes.push(probe("sock_tcp_sendpage", "tcp_sendpage", FExit, true));
    }
    let udpv6_sendmsg = param_count("udpv6_sendmsg").is_ok();
    if udpv6_sendmsg {
        probes.push(probe("sock_udpv6_sendmsg", "udpv6_sendmsg", FExit, true));
    }

    // (function, optional, program for each parameter count)
    type Variants = (&'static str, bool, &'static [(u32, &'static str)]);
    let variants: [Variants; 4] = [
        (
            "inet_csk_accept",
            false,
            &[(2, "sock_accept_2"), (4, "sock_accept_4")],
        ),
        (
            "tcp_recvmsg",
            false,
            &[
                (4, "sock_tcp_recvmsg_4"),
                (5, "sock_tcp_recvmsg_5"),
                (6, "sock_tcp_recvmsg_6"),
            ],
        ),
        (
            "udp_recvmsg",
            false,
            &[
                (4, "sock_udp_recvmsg_4"),
                (5, "sock_udp_recvmsg_5"),
                (6, "sock_udp_recvmsg_6"),
            ],
        ),
        (
            "udpv6_recvmsg",
            true,
            &[
                (4, "sock_udpv6_recvmsg_4"),
                (5, "sock_udpv6_recvmsg_5"),
                (6, "sock_udpv6_recvmsg_6"),
            ],
        ),
    ];
    for (function, optional, by_count) in variants {
        match param_count(function) {
            Ok(n) => match by_count.iter().find(|(count, _)| *count == n) {
                Some((_, program)) => probes.push(probe(program, function, FExit, optional)),
                None => log::warn!(
                    "--socket: {function} has {n} parameters, which this build doesn't \
                     support; not probing it"
                ),
            },
            Err(e) if !optional => log::warn!("--socket: not probing {function}: {e}"),
            Err(_) => {}
        }
    }
    (probes, udpv6_sendmsg)
}

/// SOCK_INFO size for --socket: one entry per open TCP/UDP socket, timewait socket and
/// pending handshake, at least the compiled-in 65536 and 512 per possible CPU on bigger
/// nodes.
pub fn sock_info_entries(nr_cpus: u32) -> u32 {
    nr_cpus.saturating_mul(512).max(65536)
}

/// Load-time settings for the blocking programs, frozen into their .rodata.
#[derive(Clone, Copy, Debug, Default)]
pub struct BlockingGlobals {
    /// NO_LIST, DENY_LIST or ALLOW_LIST
    pub list_mode: u8,
    /// --block-paths was given, narrowing open blocking to those paths
    pub has_block_paths: bool,
}

/// --bound's fexit programs matching this kernel. IPv6 UDP has its own receive
/// function, absent from vmlinux BTF when the kernel has no IPv6 support or builds it
/// as a module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecvmsgExits {
    pub tcp: &'static str,
    pub udp: &'static str,
    pub udpv6: Option<&'static str>,
}

/// Loaded eBPF programs and maps
pub struct LoadedEbpf {
    pub ebpf: aya::Ebpf,
    pub btf: Option<Btf>,
    /// --bound's fexit programs for tcp_recvmsg, udp_recvmsg and, when available,
    /// udpv6_recvmsg
    pub recvmsg_exits: Option<RecvmsgExits>,
    /// --socket's programs for this kernel (empty without --socket)
    pub socket_probes: Vec<SocketProbe>,
}

/// The fexit program variant for `func` (tcp_recvmsg/udp_recvmsg/udpv6_recvmsg) with
/// `nargs` parameters: the return value follows the arguments in the context. Falls
/// back, with a warning, to the `_any` variant, which can't skip failed receives.
pub fn recvmsg_exit_variant(func: &str, nargs: std::result::Result<u32, String>) -> &'static str {
    match (func, nargs) {
        ("tcp_recvmsg", Ok(4)) => "tcp_recvmsg_exit_4",
        ("tcp_recvmsg", Ok(5)) => "tcp_recvmsg_exit_5",
        ("tcp_recvmsg", Ok(6)) => "tcp_recvmsg_exit_6",
        ("udp_recvmsg", Ok(4)) => "udp_recvmsg_exit_4",
        ("udp_recvmsg", Ok(5)) => "udp_recvmsg_exit_5",
        ("udp_recvmsg", Ok(6)) => "udp_recvmsg_exit_6",
        ("udpv6_recvmsg", Ok(4)) => "udpv6_recvmsg_exit_4",
        ("udpv6_recvmsg", Ok(5)) => "udpv6_recvmsg_exit_5",
        ("udpv6_recvmsg", Ok(6)) => "udpv6_recvmsg_exit_6",
        (func, result) => {
            let why = match result {
                Ok(n) => format!("{func} has {n} parameters, expected 4, 5 or 6"),
                Err(e) => e,
            };
            log::warn!("--bound: {why}; failed {func} calls will be counted as waits");
            match func {
                "udp_recvmsg" => "udp_recvmsg_exit_any",
                "udpv6_recvmsg" => "udpv6_recvmsg_exit_any",
                _ => "tcp_recvmsg_exit_any",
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

/// Whether this process may create BPF maps, which loading the eBPF object needs: root
/// (or CAP_BPF) on a kernel that allows it. A container can deny it even to root, so
/// the tests that load the object check this rather than the uid.
pub fn bpf_maps_permitted() -> bool {
    // union bpf_attr for BPF_MAP_CREATE: map_type, key_size, value_size, max_entries,
    // map_flags; a one-entry array map
    const BPF_MAP_CREATE: libc::c_long = 0;
    const BPF_MAP_TYPE_ARRAY: u32 = 2;
    let attr: [u32; 5] = [BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0];
    // SAFETY: attr is a valid, fully initialized prefix of union bpf_attr, and the
    // size passed is its size; the kernel zero-extends the rest
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_CREATE,
            attr.as_ptr(),
            std::mem::size_of_val(&attr),
        )
    };
    if fd < 0 {
        return false;
    }
    // SAFETY: fd is the map just created, owned here
    unsafe { libc::close(fd as libc::c_int) };
    true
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

    let btf_bytes = if btf_needs.programs
        || btf_needs.blocking()
        || btf_needs.recvmsg_nargs
        || btf_needs.socket
    {
        Some(
            std::fs::read(KERNEL_BTF_PATH)
                .map_err(|e| format!("could not read kernel BTF at {KERNEL_BTF_PATH}: {e}")),
        )
    } else {
        None
    };
    // ParsedBtf borrows the bytes, so the lookups happen in this scope
    let (blocking_offsets, recvmsg_exits, socket_offsets, socket_probes, udp_skip_inet6) = {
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
            // udpv6_recvmsg is optional: no IPv6 in the kernel, or IPv6 built as a
            // module (its function is in module BTF, not vmlinux BTF), means no probe.
            // If BTF itself couldn't be parsed, or the function has an unreadable
            // prototype, keep the `_any` fallback rather than silently dropping IPv6
            // waits; --bound needs BTF anyway.
            let udpv6 = match &parsed_btf {
                Ok(btf) => match btf.function_param_count("udpv6_recvmsg") {
                    Ok(Some(n)) => Some(recvmsg_exit_variant("udpv6_recvmsg", Ok(n))),
                    Ok(None) => None,
                    Err(e) => Some(recvmsg_exit_variant("udpv6_recvmsg", Err(e))),
                },
                Err(e) => Some(recvmsg_exit_variant("udpv6_recvmsg", Err(e.clone()))),
            };
            Some(RecvmsgExits {
                tcp: exit("tcp_recvmsg"),
                udp: exit("udp_recvmsg"),
                udpv6,
            })
        } else {
            None
        };
        let mut socket_offsets = [0u32; SOCKET_OFFSETS.len()];
        let (socket_probes, udp_skip_inet6) = if btf_needs.socket {
            let btf = parsed_btf.as_ref().map_err(|e| {
                log::error!("--socket needs kernel BTF: {e}");
                PanhandleError::BtfUnavailable(e.clone())
            })?;
            for (slot, (strukt, member, _)) in socket_offsets.iter_mut().zip(SOCKET_OFFSETS) {
                *slot = btf.member_offset(strukt, member).map_err(|e| {
                    log::error!(
                        "--socket needs kernel BTF to locate struct {strukt}'s {member}: {e}"
                    );
                    PanhandleError::BtfUnavailable(e)
                })?;
            }
            socket_probes(|func| btf.param_count(func))
        } else {
            (Vec::new(), false)
        };
        (
            offsets,
            recvmsg_exits,
            socket_offsets,
            socket_probes,
            udp_skip_inet6 as u8,
        )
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
        for ((_, _, global), offset) in SOCKET_OFFSETS.iter().zip(&socket_offsets) {
            loader.override_global(global, offset, true);
        }
        loader.override_global("UDP_SKIP_INET6", &udp_skip_inet6, true);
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
                loader.map_max_entries("SOCK_INFO", sock_info_entries(n.get()));
            }
            Err((what, e)) => {
                log::warn!("{what}: {e}; START_TS and SOCK_INFO keep their compiled-in sizes")
            }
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
        socket_probes,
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
fn attach_fentry_link(
    ebpf: &mut aya::Ebpf,
    program_name: &str,
    function_name: &str,
    btf: &Btf,
) -> Result<FEntryLinkId> {
    let program: &mut FEntry = ebpf
        .program_mut(program_name)
        .ok_or_else(|| PanhandleError::MissingProgram(program_name.to_string()))?
        .try_into()
        .map_err(|e| attach_failed(program_name, e))?;

    program
        .load(function_name, btf)
        .map_err(|e| attach_failed(program_name, e))?;
    program.attach().map_err(|e| attach_failed(program_name, e))
}

pub fn attach_fentry(
    ebpf: &mut aya::Ebpf,
    program_name: &str,
    function_name: &str,
    btf: &Btf,
) -> Result<()> {
    attach_fentry_link(ebpf, program_name, function_name, btf).map(|_| ())
}

fn detach_fentry(ebpf: &mut aya::Ebpf, program_name: &str, link: FEntryLinkId) -> Result<()> {
    let program: &mut FEntry = ebpf
        .program_mut(program_name)
        .ok_or_else(|| PanhandleError::MissingProgram(program_name.to_string()))?
        .try_into()
        .map_err(|e| attach_failed(program_name, e))?;
    program
        .detach(link)
        .map_err(|e| attach_failed(program_name, e))
}

/// Attach an fentry/fexit pair for an optional probe. If the fexit cannot be loaded or
/// attached, roll the fentry back: leaving it attached would keep recording start
/// timestamps that nothing consumes for the rest of the run.
pub fn attach_optional_fentry_fexit(
    ebpf: &mut aya::Ebpf,
    entry_program: &str,
    exit_program: &str,
    function_name: &str,
    btf: &Btf,
) -> Result<()> {
    let link = attach_fentry_link(ebpf, entry_program, function_name, btf)?;
    if let Err(e) = attach_fexit(ebpf, exit_program, function_name, btf) {
        if let Err(rollback) = detach_fentry(ebpf, entry_program, link) {
            log::warn!(
                "could not detach optional fentry '{entry_program}' after its fexit failed: \
                 {rollback}"
            );
        }
        return Err(e);
    }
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

/// Attach --socket's programs (from `socket_probes`). An optional one that fails only
/// logs a warning.
///
/// Each fentry/fexit attach waits out an RCU grace period in the kernel (about 0.1 s),
/// so the programs are attached from one thread each rather than one after another.
pub fn attach_socket_probes(ebpf: &mut aya::Ebpf, probes: &[SocketProbe], btf: &Btf) -> Result<()> {
    let mut programs: Vec<(&SocketProbe, &mut aya::programs::Program)> = Vec::new();
    let mut by_name: std::collections::HashMap<&str, &mut aya::programs::Program> =
        ebpf.programs_mut().collect();
    for probe in probes {
        let program = by_name
            .remove(probe.program)
            .ok_or_else(|| PanhandleError::MissingProgram(probe.program.to_string()))?;
        programs.push((probe, program));
    }
    let results: Vec<(&SocketProbe, Result<()>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = programs
            .into_iter()
            .map(|(probe, program)| {
                (
                    probe,
                    scope.spawn(move || attach_socket_probe(program, probe, btf)),
                )
            })
            .collect();
        handles
            .into_iter()
            .map(|(probe, handle)| {
                let result = handle.join().unwrap_or_else(|_| {
                    Err(PanhandleError::Config(format!(
                        "attaching '{}' panicked",
                        probe.program
                    )))
                });
                (probe, result)
            })
            .collect()
    });
    for (probe, attached) in results {
        match attached {
            Ok(()) => log::debug!(
                "attached eBPF {:?} '{}' -> {}",
                probe.kind,
                probe.program,
                probe.function
            ),
            Err(e) if probe.optional => log::warn!(
                "--socket: could not attach '{}' to {} ({e}); its counts are missing",
                probe.program,
                probe.function
            ),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn attach_socket_probe(
    program: &mut aya::programs::Program,
    probe: &SocketProbe,
    btf: &Btf,
) -> Result<()> {
    let name = probe.program;
    match probe.kind {
        ProbeKind::BtfTracePoint => {
            let program: &mut BtfTracePoint =
                program.try_into().map_err(|e| attach_failed(name, e))?;
            program
                .load(probe.function, btf)
                .map_err(|e| attach_failed(name, e))?;
            program.attach().map_err(|e| attach_failed(name, e))?;
        }
        ProbeKind::FEntry => {
            let program: &mut FEntry = program.try_into().map_err(|e| attach_failed(name, e))?;
            program
                .load(probe.function, btf)
                .map_err(|e| attach_failed(name, e))?;
            program.attach().map_err(|e| attach_failed(name, e))?;
        }
        ProbeKind::FExit => {
            let program: &mut FExit = program.try_into().map_err(|e| attach_failed(name, e))?;
            program
                .load(probe.function, btf)
                .map_err(|e| attach_failed(name, e))?;
            program.attach().map_err(|e| attach_failed(name, e))?;
        }
    }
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
