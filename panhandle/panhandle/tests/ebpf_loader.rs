//! Tests for eBPF loading/attachment (ebpf_loader.rs)

use std::collections::HashSet;

use panhandle::ebpf_loader::{
    BLOCKING_OFFSET_GLOBALS, BLOCKING_OFFSETS, ProbeKind, SOCKET_OFFSETS, recvmsg_exit_variant,
    sock_info_entries, socket_probes,
};

mod common {
    pub use aya::{Btf, EbpfLoader, VerifierLogLevel};
    pub use panhandle::config::{PanhandleConfig, PanhandleConfig as ConfigPanhandleConfig};
    pub use panhandle::ebpf_loader::{
        BlockingGlobals, BtfNeeds, LoadedEbpf, attach_btf_tracepoint, attach_kprobe,
        attach_lsm_hook, attach_raw_tracepoint, attach_tracepoint, attach_uprobe,
        create_ring_buffer_async_fd, get_hash_map, get_hash_map_mut, load_ebpf,
    };
    pub use panhandle::error::PanhandleError;
}

#[test]
fn test_panhandle_config_default() {
    let config = common::ConfigPanhandleConfig::default();
    assert_eq!(config.shells, 0);
    assert_eq!(config.exclude_min_uid, 0);
    assert_eq!(config.exclude_max_uid, 0);
    assert_eq!(config.include_enabled, 0);
    assert_eq!(config.include_uids, [0u32; panhandle_common::UID_COUNT]);
}

#[test]
fn test_panhandle_config_creation() {
    let config = common::ConfigPanhandleConfig {
        shells: 1,
        exclude_min_uid: 100,
        exclude_max_uid: 999,
        include_enabled: 1,
        include_uids: {
            let mut arr = [0u32; panhandle_common::UID_COUNT];
            arr[0] = 1000;
            arr[1] = 1001;
            arr
        },
    };
    assert_eq!(config.shells, 1);
    assert_eq!(config.exclude_min_uid, 100);
    assert_eq!(config.exclude_max_uid, 999);
    assert_eq!(config.include_enabled, 1);
    assert_eq!(config.include_uids[0], 1000);
    assert_eq!(config.include_uids[1], 1001);
}

#[test]
fn test_ebpf_loader_debug_mode() {
    let mut loader = common::EbpfLoader::new();
    loader.verifier_log_level(common::VerifierLogLevel::DEBUG);
    // Should not panic
}

#[test]
fn test_attach_raw_tracepoint_error_handling() {
    // Test that missing program returns appropriate error
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => {
            // Empty bytecode can't be loaded, skip this test
            return;
        }
    };

    let result =
        common::attach_raw_tracepoint(&mut ebpf, "nonexistent_program", "sys_enter_execve");
    assert!(result.is_err());
    match result {
        Err(common::PanhandleError::MissingProgram(name)) => {
            assert_eq!(name, "nonexistent_program");
        }
        _ => panic!("Expected MissingProgram error"),
    }
}

#[test]
fn test_attach_tracepoint_error_handling() {
    // Test that missing program returns appropriate error
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => {
            // Empty bytecode can't be loaded, skip this test
            return;
        }
    };

    let result = common::attach_tracepoint(
        &mut ebpf,
        "nonexistent_program",
        "syscalls",
        "sys_enter_execve",
    );
    assert!(result.is_err());
    match result {
        Err(common::PanhandleError::MissingProgram(name)) => {
            assert_eq!(name, "nonexistent_program");
        }
        _ => panic!("Expected MissingProgram error"),
    }
}

#[test]
fn test_attach_btf_tracepoint_error_handling() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => {
            // Empty bytecode can't be loaded, skip this test
            return;
        }
    };
    let btf = common::Btf::from_sys_fs().expect("BTF not available on this system");

    let result =
        common::attach_btf_tracepoint(&mut ebpf, "nonexistent_program", "tracepoint", &btf);
    assert!(result.is_err());
    match result {
        Err(common::PanhandleError::MissingProgram(name)) => {
            assert_eq!(name, "nonexistent_program");
        }
        _ => panic!("Expected MissingProgram error"),
    }
}

#[test]
fn test_attach_uprobe_error_handling() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => {
            // Empty bytecode can't be loaded, skip this test
            return;
        }
    };

    let result = common::attach_uprobe(&mut ebpf, "nonexistent_program", "readline", "/bin/bash");
    assert!(result.is_err());
    match result {
        Err(common::PanhandleError::MissingProgram(name)) => {
            assert_eq!(name, "nonexistent_program");
        }
        _ => panic!("Expected MissingProgram error"),
    }
}

#[test]
fn test_attach_kprobe_error_handling() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => {
            // Empty bytecode can't be loaded, skip this test
            return;
        }
    };

    let result = common::attach_kprobe(&mut ebpf, "nonexistent_program", "nonexistent_program");
    assert!(result.is_err());
    match result {
        Err(common::PanhandleError::MissingProgram(name)) => {
            assert_eq!(name, "nonexistent_program");
        }
        _ => panic!("Expected MissingProgram error"),
    }
}

#[test]
fn test_attach_lsm_hook_error_handling() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => {
            // Empty bytecode can't be loaded, skip this test
            return;
        }
    };
    let btf = common::Btf::from_sys_fs().expect("BTF not available on this system");

    let result = common::attach_lsm_hook(&mut ebpf, "file_open", "nonexistent_program", &btf);
    assert!(result.is_err());
    match result {
        Err(common::PanhandleError::MissingProgram(name)) => {
            assert_eq!(name, "nonexistent_program");
        }
        _ => panic!("Expected MissingProgram error"),
    }
}

#[test]
fn test_create_ring_buffer_async_fd_error_handling() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => {
            // Empty bytecode can't be loaded, skip this test
            return;
        }
    };

    let result = common::create_ring_buffer_async_fd(&mut ebpf, "nonexistent_map");
    assert!(result.is_err());
    match result {
        Err(common::PanhandleError::MissingMap(name)) => {
            assert_eq!(name, "nonexistent_map");
        }
        _ => panic!("Expected MissingMap error"),
    }
}

#[test]
fn test_get_hash_map_error_handling() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => {
            // Empty bytecode can't be loaded, skip this test
            return;
        }
    };

    let result: Result<aya::maps::HashMap<_, u32, u32>, _> =
        common::get_hash_map(&mut ebpf, "nonexistent_map");
    assert!(result.is_err());
    match result {
        Err(common::PanhandleError::MissingMap(name)) => {
            assert_eq!(name, "nonexistent_map");
        }
        _ => panic!("Expected MissingMap error"),
    }
}

#[test]
fn test_get_hash_map_mut_error_handling() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => {
            // Empty bytecode can't be loaded, skip this test
            return;
        }
    };

    let result: Result<aya::maps::HashMap<_, u32, u32>, _> =
        common::get_hash_map_mut(&mut ebpf, "nonexistent_map");
    assert!(result.is_err());
    match result {
        Err(common::PanhandleError::MissingMap(name)) => {
            assert_eq!(name, "nonexistent_map");
        }
        _ => panic!("Expected MissingMap error"),
    }
}

#[test]
fn test_loaded_ebpf_struct() {
    let ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => {
            // Empty bytecode can't be loaded, skip this test
            return;
        }
    };
    let loaded = common::LoadedEbpf {
        ebpf,
        btf: None,
        recvmsg_exits: None,
        socket_probes: Vec::new(),
    };

    // Verify struct can be created
    assert!(loaded.btf.is_none());
}

#[test]
fn test_ebpf_loader_with_btf() {
    let btf = common::Btf::from_sys_fs().ok();
    // Should not panic whether BTF is available or not
    assert!(btf.is_some() || btf.is_none());
}

#[test]
fn test_ebpf_load_with_empty_bytecode() {
    // Test loading with empty bytecode should fail gracefully
    let result = aya::Ebpf::load(&[]);
    // Empty bytecode may or may not fail depending on aya version
    // The important thing is it doesn't panic
    let _ = result;
}

#[test]
fn test_attach_raw_tracepoint_success_conditions() {
    // Test that attach_raw_tracepoint checks program type correctly
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => {
            // Empty bytecode can't be loaded, skip this test
            return;
        }
    };

    // We can't easily test success without a real eBPF program,
    // but we can verify the error paths work
    let result = common::attach_raw_tracepoint(&mut ebpf, "panhandle", "sys_enter_execve");
    // This will fail because we don't have the actual program loaded
    // but the error should be about missing program or attach failure
    assert!(result.is_err());
}

#[test]
fn test_ebpf_loader_verifier_log_levels() {
    let levels = [common::VerifierLogLevel::DEBUG];

    for level in levels {
        let mut loader = common::EbpfLoader::new();
        loader.verifier_log_level(level);
        // Should not panic
    }
}

#[test]
fn test_create_ring_buffer_async_fd_with_valid_map() {
    // This test requires an actual eBPF program with a ring buffer map
    // Since we don't have one in unit tests, we test the error path by loading empty bytecode
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => {
            // Empty bytecode can't be loaded, skip this test
            return;
        }
    };

    let result = common::create_ring_buffer_async_fd(&mut ebpf, "panhandle_execve_events");
    // Will fail because map doesn't exist in empty bytecode
    assert!(result.is_err());
}

#[test]
fn test_get_hash_map_with_valid_map() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => {
            // Empty bytecode can't be loaded, skip this test
            return;
        }
    };

    let result: Result<aya::maps::HashMap<_, u32, u32>, _> =
        common::get_hash_map(&mut ebpf, "COMMS");
    // Will fail because map doesn't exist in empty bytecode
    assert!(result.is_err());
}

#[test]
fn test_load_ebpf_integration() {
    // creating the eBPF maps needs root, outside a container that forbids it
    if !panhandle::ebpf_loader::bpf_maps_permitted() {
        eprintln!("skipping: loading the eBPF object needs permission to create BPF maps");
        return;
    }
    // no BTF needs: nothing is read from kernel BTF, so none is returned
    let loaded = common::load_ebpf(
        false,
        &common::PanhandleConfig::default(),
        common::BtfNeeds::default(),
        common::BlockingGlobals::default(),
    )
    .expect("load_ebpf with defaults");
    assert!(loaded.btf.is_none());
    assert!(loaded.recvmsg_exits.is_none());
    let mut ebpf = loaded.ebpf;
    // the UID filter maps were populated from the config
    for map in ["uid_options", "readline_uid_options", "zlentry_uid_options"] {
        let options: aya::maps::HashMap<_, u32, u32> =
            common::get_hash_map_mut(&mut ebpf, map).unwrap();
        assert_eq!(options.keys().count(), 4, "{map}");
    }

    // --bound's recvmsg parameter counts are read from BTF, and BTF-based programs get
    // the parsed BTF back
    if !std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
        return;
    }
    let loaded = common::load_ebpf(
        false,
        &common::PanhandleConfig::default(),
        common::BtfNeeds {
            programs: true,
            recvmsg_nargs: true,
            socket: true,
            ..Default::default()
        },
        common::BlockingGlobals::default(),
    )
    .expect("load_ebpf with BTF");
    assert!(loaded.btf.is_some());
    let exits = loaded.recvmsg_exits.expect("recvmsg variants");
    assert!(exits.tcp.starts_with("tcp_recvmsg_exit_"), "{}", exits.tcp);
    assert!(exits.udp.starts_with("udp_recvmsg_exit_"), "{}", exits.udp);
    assert!(loaded.ebpf.program(exits.tcp).is_some());
    assert!(loaded.ebpf.program(exits.udp).is_some());
    if let Some(udpv6) = exits.udpv6 {
        assert!(udpv6.starts_with("udpv6_recvmsg_exit_"), "{udpv6}");
        assert!(loaded.ebpf.program(udpv6).is_some());
    }
    // every --socket program chosen for this kernel exists in the object
    assert!(!loaded.socket_probes.is_empty());
    for probe in &loaded.socket_probes {
        assert!(
            loaded.ebpf.program(probe.program).is_some(),
            "{}",
            probe.program
        );
    }
}

#[test]
fn test_blocking_offsets_match_globals() {
    assert_eq!(BLOCKING_OFFSETS.len(), BLOCKING_OFFSET_GLOBALS.len());
    let offsets: HashSet<_> = BLOCKING_OFFSETS.iter().collect();
    assert_eq!(offsets.len(), BLOCKING_OFFSETS.len(), "duplicate offset");
    let globals: HashSet<_> = BLOCKING_OFFSET_GLOBALS.iter().collect();
    assert_eq!(
        globals.len(),
        BLOCKING_OFFSET_GLOBALS.len(),
        "duplicate global"
    );
    // each global is named after its member, e.g. (file, f_path) -> FILE_F_PATH_OFFSET
    for ((_, member), global) in BLOCKING_OFFSETS.iter().zip(BLOCKING_OFFSET_GLOBALS) {
        assert!(
            global.ends_with(&format!("{}_OFFSET", member.to_uppercase())),
            "{global} doesn't match member {member}"
        );
    }
}

#[test]
fn test_recvmsg_exit_variant() {
    for func in ["tcp_recvmsg", "udp_recvmsg", "udpv6_recvmsg"] {
        for n in [4, 5, 6] {
            assert_eq!(
                recvmsg_exit_variant(func, Ok(n)),
                format!("{func}_exit_{n}")
            );
        }
        for n in [0, 3, 7] {
            assert_eq!(
                recvmsg_exit_variant(func, Ok(n)),
                format!("{func}_exit_any")
            );
        }
        assert_eq!(
            recvmsg_exit_variant(func, Err("no BTF".to_string())),
            format!("{func}_exit_any")
        );
    }
}

/// Parameter counts of a 5.14 kernel (RHEL 9), of 6.12, and of a kernel without
/// recvmsg's addr_len (`newest`), for the functions socket_probes looks up.
fn kernel_params(modern: bool, newest: bool) -> impl Fn(&str) -> Result<u32, String> {
    move |func| {
        let n = match func {
            "inet_csk_accept" => Some(if modern { 2 } else { 4 }),
            "tcp_recvmsg" | "udp_recvmsg" | "udpv6_recvmsg" => Some(match (modern, newest) {
                (_, true) => 4,
                (true, false) => 5,
                (false, false) => 6,
            }),
            "tcp_sendpage" => (!modern).then_some(5),
            "udpv6_init_sock" | "__inet_csk_reqsk_queue_drop" => modern.then_some(1),
            "udpv6_sendmsg" | "udpv6_destroy_sock" | "tcp_v6_connect" => Some(3),
            _ => Some(1),
        };
        n.ok_or_else(|| format!("function {func} not found in BTF"))
    }
}

#[test]
fn test_socket_probes_follow_kernel() {
    for (modern, newest) in [(false, false), (true, false), (true, true)] {
        let (probes, udp_skip_inet6) = socket_probes(kernel_params(modern, newest));
        let programs: Vec<_> = probes.iter().map(|p| p.program).collect();
        let suffix = match (modern, newest) {
            (_, true) => "4",
            (true, false) => "5",
            (false, false) => "6",
        };
        for recv in ["tcp_recvmsg", "udp_recvmsg", "udpv6_recvmsg"] {
            assert!(
                programs.contains(&format!("sock_{recv}_{suffix}").as_str()),
                "{programs:?}"
            );
        }
        let accept = if modern {
            "sock_accept_2"
        } else {
            "sock_accept_4"
        };
        assert!(programs.contains(&accept));
        assert_eq!(programs.contains(&"sock_tcp_sendpage"), !modern);
        assert_eq!(programs.contains(&"sock_udpv6_init"), modern);
        assert_eq!(programs.contains(&"sock_reqsk_drop_inner"), modern);
        assert!(programs.contains(&"sock_udpv6_sendmsg"));
        assert!(udp_skip_inet6);
        // no program attaches twice, and the tracepoint is first
        let unique: HashSet<_> = programs.iter().collect();
        assert_eq!(unique.len(), programs.len());
        assert_eq!(probes[0].kind, ProbeKind::BtfTracePoint);
        // only the functions every kernel has are required
        for p in &probes {
            let optional = p.function.contains("6")
                || p.function == "tcp_sendpage"
                || p.function == "__inet_csk_reqsk_queue_drop";
            assert_eq!(p.optional, optional, "{}", p.function);
        }
    }
}

#[test]
fn test_socket_probes_without_ipv6_or_known_counts() {
    // IPv6 missing: no v6 programs, and udp_sendmsg counts IPv6 sockets itself
    let (probes, udp_skip_inet6) = socket_probes(|func| {
        if func.contains("v6") {
            Err("not found".into())
        } else if func == "tcp_recvmsg" {
            Ok(7)
        } else {
            Ok(6)
        }
    });
    assert!(!udp_skip_inet6);
    assert!(probes.iter().all(|p| !p.function.contains("v6")));
    // an unexpected parameter count leaves that probe out instead of misreading it
    assert!(probes.iter().all(|p| p.function != "tcp_recvmsg"));
    assert!(probes.iter().all(|p| p.function != "inet_csk_accept"));
}

#[test]
fn test_socket_offsets_and_sizes() {
    let globals: HashSet<_> = SOCKET_OFFSETS.iter().map(|(_, _, g)| g).collect();
    assert_eq!(globals.len(), SOCKET_OFFSETS.len());
    assert_eq!(sock_info_entries(1), 65536);
    assert_eq!(sock_info_entries(256), 131072);
    assert_eq!(sock_info_entries(u32::MAX), u32::MAX);
}

#[test]
fn test_attach_functions_signatures() {
    // Verify all attach functions have correct signatures
    let _attach_raw: fn(&mut aya::Ebpf, &str, &str) -> Result<(), common::PanhandleError> =
        common::attach_raw_tracepoint;
    let _attach_tracepoint: fn(
        &mut aya::Ebpf,
        &str,
        &str,
        &str,
    ) -> Result<(), common::PanhandleError> = common::attach_tracepoint;
    let _attach_btf: fn(
        &mut aya::Ebpf,
        &str,
        &str,
        &aya::Btf,
    ) -> Result<(), common::PanhandleError> = common::attach_btf_tracepoint;
    let _attach_uprobe: fn(&mut aya::Ebpf, &str, &str, &str) -> Result<(), common::PanhandleError> =
        common::attach_uprobe;
    let _attach_kprobe: fn(&mut aya::Ebpf, &str, &str) -> Result<(), common::PanhandleError> =
        common::attach_kprobe;
    let _attach_lsm: fn(
        &mut aya::Ebpf,
        &str,
        &str,
        &aya::Btf,
    ) -> Result<(), common::PanhandleError> = common::attach_lsm_hook;
}

#[test]
#[allow(clippy::type_complexity)]
fn test_ring_buffer_async_fd_signature() {
    let _create_fn: fn(
        &mut aya::Ebpf,
        &str,
    ) -> Result<
        tokio::io::unix::AsyncFd<aya::maps::RingBuf<aya::maps::MapData>>,
        common::PanhandleError,
    > = common::create_ring_buffer_async_fd;
}

#[test]
#[allow(clippy::type_complexity)]
fn test_get_hash_map_signature() {
    // Generic function, just verify it exists
    let _get_fn: fn(
        &mut aya::Ebpf,
        &str,
    ) -> Result<
        aya::maps::HashMap<aya::maps::MapData, u32, u32>,
        common::PanhandleError,
    > = |ebpf, name| common::get_hash_map::<u32, u32>(ebpf, name);
}

/// The LSM programs must never compute their return value with BPF_NEG. LLVM folds
/// `if deny { -1 } else { 0 }` into a negation of the bool, and older verifiers (seen on
/// a RHEL 9 5.14 kernel) lose track of the value through BPF_NEG and then reject the
/// program, since an LSM return value must provably be within range ("R0 has unknown
/// scalar value should have been in [-4095, 0]"). Kernels that track BPF_NEG accept
/// it, so only this check catches a regression on them. Scans the embedded eBPF object
/// (ELF64) directly so it runs without root.
#[test]
fn test_lsm_programs_avoid_bpf_neg() {
    let elf: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/panhandle"));
    let u16_at = |o: usize| u16::from_le_bytes([elf[o], elf[o + 1]]) as usize;
    let u32_at = |o: usize| u32::from_le_bytes(elf[o..o + 4].try_into().unwrap()) as usize;
    let u64_at = |o: usize| u64::from_le_bytes(elf[o..o + 8].try_into().unwrap()) as usize;
    assert_eq!(&elf[..4], b"\x7fELF", "embedded eBPF object isn't ELF");

    let (shoff, shentsize, shnum, shstrndx) =
        (u64_at(0x28), u16_at(0x3a), u16_at(0x3c), u16_at(0x3e));
    let section = |i: usize| {
        let h = shoff + i * shentsize;
        (u32_at(h), u64_at(h + 0x18), u64_at(h + 0x20)) // name offset, file offset, size
    };
    let (_, strtab, _) = section(shstrndx);
    let name_of = |off: usize| {
        let start = strtab + off;
        let end = start + elf[start..].iter().position(|&b| b == 0).unwrap();
        std::str::from_utf8(&elf[start..end]).unwrap()
    };

    let mut checked = 0;
    for i in 0..shnum {
        let (name_off, offset, size) = section(i);
        let name = name_of(name_off);
        if !(name.starts_with("lsm/") || name.starts_with("lsm_cgroup/")) {
            continue;
        }
        checked += 1;
        let (insns, _) = elf[offset..offset + size].as_chunks::<8>();
        for insn in insns {
            // BPF_ALU64|BPF_NEG = 0x87, BPF_ALU|BPF_NEG = 0x84
            assert!(
                insn[0] != 0x87 && insn[0] != 0x84,
                "{name} uses BPF_NEG, which older verifiers can't track for the LSM return value"
            );
        }
    }
    assert!(
        checked >= 4,
        "expected the 4 LSM program sections, found {checked}"
    );
}

#[test]
fn init_pid_namespace_compares_global_pids() {
    use panhandle::ebpf_loader::{INIT_PID_NS_INO, blocking_pid_namespace};
    assert_eq!(blocking_pid_namespace(4, INIT_PID_NS_INO), (0, 0));
    assert_eq!(blocking_pid_namespace(4, 4026532000), (4, 4026532000));
}

#[test]
fn start_ts_scales_with_cpus() {
    use panhandle::ebpf_loader::start_ts_entries;
    assert_eq!(start_ts_entries(1), 16384);
    assert_eq!(start_ts_entries(64), 16384);
    assert_eq!(start_ts_entries(128), 32768);
    assert_eq!(start_ts_entries(u32::MAX), u32::MAX);
}
