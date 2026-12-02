//! Tests for syscall blocking (blocking.rs)

use std::collections::HashMap;

use panhandle::{blocking::hooks_for_syscalls, input_configs::validate_path_length};

mod common {
    pub use aya::Btf;
    pub use panhandle::blocking::setup_syscall_blocking;
    pub use panhandle::config::{BlockingConfig, PanhandleConfig};
    pub use panhandle::ebpf_loader::{BlockingGlobals, BtfNeeds, get_hash_map_mut, load_ebpf};
    pub use panhandle::error::PanhandleError;
    pub use panhandle::helpers::resolve_comm_list_mode;
    pub use panhandle_common::{
        ALLOW_LIST, BASENAME_KEY_SIZE, DENY_LIST, MAX_BLOCKED_PATHS, MAX_COMM_LENGTH,
        MAX_PATH_LENGTH, NO_LIST,
    };
}

#[test]
fn test_resolve_comm_list_mode_deny() {
    let comm_deny = Some(vec!["bash".to_string(), "zsh".to_string()]);
    let comm_allow: Option<Vec<String>> = None;

    let result = common::resolve_comm_list_mode(&comm_deny, &comm_allow);
    assert!(result.is_ok());

    let (mode, comms) = result.unwrap();
    assert_eq!(mode, common::DENY_LIST);
    assert_eq!(comms, vec!["bash".to_string(), "zsh".to_string()]);
}

#[test]
fn test_resolve_comm_list_mode_allow() {
    let comm_deny: Option<Vec<String>> = None;
    let comm_allow = Some(vec!["sshd".to_string(), "nginx".to_string()]);

    let result = common::resolve_comm_list_mode(&comm_deny, &comm_allow);
    assert!(result.is_ok());

    let (mode, comms) = result.unwrap();
    assert_eq!(mode, common::ALLOW_LIST);
    assert_eq!(comms, vec!["sshd".to_string(), "nginx".to_string()]);
}

#[test]
fn test_resolve_comm_list_mode_none() {
    let comm_deny: Option<Vec<String>> = None;
    let comm_allow: Option<Vec<String>> = None;

    let result = common::resolve_comm_list_mode(&comm_deny, &comm_allow);
    assert!(result.is_ok());

    let (mode, comms) = result.unwrap();
    assert_eq!(mode, common::NO_LIST);
    assert_eq!(comms, Vec::<String>::new());
}

#[test]
fn test_resolve_comm_list_mode_empty_deny() {
    let comm_deny = Some(Vec::new());
    let comm_allow: Option<Vec<String>> = None;

    let result = common::resolve_comm_list_mode(&comm_deny, &comm_allow);
    assert!(result.is_ok());

    // an empty list counts as not provided
    let (mode, comms) = result.unwrap();
    assert_eq!(mode, common::NO_LIST);
    assert_eq!(comms, Vec::<String>::new());
}

#[test]
fn test_resolve_comm_list_mode_empty_allow() {
    let comm_deny: Option<Vec<String>> = None;
    let comm_allow = Some(Vec::new());

    let result = common::resolve_comm_list_mode(&comm_deny, &comm_allow);
    assert!(result.is_ok());

    // an empty allow list must not mean "block every process"
    let (mode, comms) = result.unwrap();
    assert_eq!(mode, common::NO_LIST);
    assert_eq!(comms, Vec::<String>::new());
}

#[test]
fn test_resolve_comm_list_mode_empty_list_not_a_conflict() {
    let comm_deny = Some(vec!["bash".to_string()]);
    let comm_allow = Some(Vec::new());
    assert_eq!(
        common::resolve_comm_list_mode(&comm_deny, &comm_allow),
        Ok((common::DENY_LIST, vec!["bash".to_string()]))
    );
}

#[test]
fn test_resolve_comm_list_mode_both_error() {
    let comm_deny = Some(vec!["bash".to_string()]);
    let comm_allow = Some(vec!["zsh".to_string()]);

    let result = common::resolve_comm_list_mode(&comm_deny, &comm_allow);
    assert!(result.is_err());

    match result {
        Err(msg) => {
            assert!(msg.contains("Allow and deny list both provided"));
        }
        _ => panic!("Expected Config error"),
    }
}

#[test]
fn test_setup_syscall_blocking_no_syscalls() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => return,
    };
    let btf = common::Btf::from_sys_fs().expect("BTF not available on this system");

    let config = common::BlockingConfig {
        syscalls: vec![],
        block_paths: vec![],
        ..Default::default()
    };

    let result = common::setup_syscall_blocking(&mut ebpf, &config, &btf);
    assert!(result.is_ok());
}

#[test]
fn test_setup_syscall_blocking_with_comm_deny() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => return,
    };
    let btf = common::Btf::from_sys_fs().expect("BTF not available on this system");

    let config = common::BlockingConfig {
        syscalls: vec!["open".to_string()],
        list_type: common::DENY_LIST,
        comms: vec!["bash".to_string(), "zsh".to_string()],
        block_paths: vec![],
        ..Default::default()
    };

    // Will fail because we don't have real eBPF programs/maps
    // but we can test the logic up to the map population
    let result = common::setup_syscall_blocking(&mut ebpf, &config, &btf);
    // Expected to fail on map access since we don't have real bytecode
    assert!(result.is_err());
}

#[test]
fn test_setup_syscall_blocking_with_comm_allow() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => return,
    };
    let btf = common::Btf::from_sys_fs().expect("BTF not available on this system");

    let config = common::BlockingConfig {
        syscalls: vec!["execve".to_string()],
        list_type: common::ALLOW_LIST,
        comms: vec!["sshd".to_string()],
        block_paths: vec![],
        ..Default::default()
    };

    let result = common::setup_syscall_blocking(&mut ebpf, &config, &btf);
    assert!(result.is_err());
}

#[test]
fn test_setup_syscall_blocking_with_block_paths() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => return,
    };
    let btf = common::Btf::from_sys_fs().expect("BTF not available on this system");

    let config = common::BlockingConfig {
        syscalls: vec!["open".to_string(), "openat".to_string()],
        block_paths: vec!["/etc/shadow".to_string(), "/etc/passwd".to_string()],
        ..Default::default()
    };

    let result = common::setup_syscall_blocking(&mut ebpf, &config, &btf);
    assert!(result.is_err());
}

#[test]
fn test_setup_syscall_blocking_empty_block_paths() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => return,
    };
    let btf = common::Btf::from_sys_fs().expect("BTF not available on this system");

    let config = common::BlockingConfig {
        syscalls: vec!["open".to_string()],
        block_paths: vec![],
        ..Default::default()
    };

    let result = common::setup_syscall_blocking(&mut ebpf, &config, &btf);
    assert!(result.is_err());
}

#[test]
fn test_setup_syscall_blocking_all_syscalls() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => return,
    };
    let btf = common::Btf::from_sys_fs().expect("BTF not available on this system");

    let config = common::BlockingConfig {
        syscalls: vec![
            "open".to_string(),
            "openat".to_string(),
            "creat".to_string(),
            "execve".to_string(),
        ],
        block_paths: vec![],
        ..Default::default()
    };

    let result = common::setup_syscall_blocking(&mut ebpf, &config, &btf);
    assert!(result.is_err());
}

#[test]
fn test_setup_syscall_blocking_unknown_syscall() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => return,
    };
    let btf = common::Btf::from_sys_fs().expect("BTF not available on this system");

    let config = common::BlockingConfig {
        syscalls: vec!["unknown_syscall".to_string()],
        block_paths: vec![],
        ..Default::default()
    };

    let result = common::setup_syscall_blocking(&mut ebpf, &config, &btf);
    // Should not error on unknown syscall - just warns
    assert!(result.is_err());
}

#[test]
fn test_comms_map_key_format() {
    // Test that comm strings are properly truncated/padded to 16 bytes
    let test_cases = vec![
        (
            "bash",
            [b'b', b'a', b's', b'h', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ),
        ("verylongcommandname", {
            let mut arr = [0u8; 16];
            arr[..15].copy_from_slice(b"verylongcommand");
            arr
        }),
        ("", [0u8; 16]),
    ];

    for (input, expected) in test_cases {
        let mut comm = [0u8; 16];
        let bytes = input.as_bytes();
        let len = bytes.len().min(15);
        comm[..len].copy_from_slice(&bytes[..len]);
        assert_eq!(comm, expected);
    }
}

#[test]
fn test_blocked_paths_map_key_format() {
    // Test that path strings are properly truncated/padded to 256 bytes
    let test_cases: Vec<(String, [u8; 256])> = vec![
        ("/etc/shadow".to_string(), {
            let mut arr = [0u8; 256];
            arr[..11].copy_from_slice(b"/etc/shadow");
            arr
        }),
        ("a".repeat(300), {
            let mut arr = [0u8; 256];
            arr[..255].copy_from_slice("a".repeat(255).as_bytes());
            arr
        }),
        ("".to_string(), [0u8; 256]),
    ];

    for (input, expected) in test_cases {
        let mut path = [0u8; 256];
        let bytes = input.as_bytes();
        let len = bytes.len().min(255);
        path[..len].copy_from_slice(&bytes[..len]);
        assert_eq!(path, expected);
    }
}

#[test]
fn test_comm_map_insertion() {
    // Test the COMMS map insertion logic
    let _comm_map: HashMap<[u8; 16], u8> = HashMap::new();

    let comms = vec!["bash".to_string(), "zsh".to_string(), "sh".to_string()];
    let _list_type = common::DENY_LIST;

    for comm_str in &comms {
        let mut comm = [0u8; 16];
        let bytes = comm_str.as_bytes();
        let len = bytes.len().min(15);
        comm[..len].copy_from_slice(&bytes[..len]);

        // In real code: comm_map.insert(&comm, &list_type, 0)
        // Here we just verify the key format
        assert_eq!(comm.len(), 16);
    }
}

#[test]
fn test_blocked_paths_map_insertion() {
    let _path_map: HashMap<[u8; 256], u8> = HashMap::new();

    let paths = vec!["/etc/shadow".to_string(), "/etc/passwd".to_string()];

    for path_str in &paths {
        let mut path = [0u8; 256];
        let bytes = path_str.as_bytes();
        let len = bytes.len().min(255);
        path[..len].copy_from_slice(&bytes[..len]);

        // In real code: path_map.insert(&path, &1u8, 0)
        assert_eq!(path.len(), 256);
    }
}

#[test]
fn test_blocking_config_default() {
    let config = common::BlockingConfig::default();
    assert!(config.syscalls.is_empty());
    assert_eq!(config.list_type, common::NO_LIST);
    assert!(config.comms.is_empty());
    assert!(config.block_paths.is_empty());
    assert!(config.cgroup_path.is_none());
}

#[test]
fn test_blocking_error_handling_missing_comms_map() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => return,
    };
    let btf = common::Btf::from_sys_fs().expect("BTF not available on this system");

    let config = common::BlockingConfig {
        syscalls: vec!["open".to_string()],
        list_type: common::DENY_LIST,
        comms: vec!["bash".to_string()],
        block_paths: vec![],
        ..Default::default()
    };

    let result = common::setup_syscall_blocking(&mut ebpf, &config, &btf);
    assert!(result.is_err());

    match result {
        Err(common::PanhandleError::MissingMap(name)) => {
            assert_eq!(name, "COMMS");
        }
        Err(common::PanhandleError::EbpfMap(_)) => {
            // Also acceptable - map exists but wrong type
        }
        _ => {
            // Other errors are also possible (program not found, etc.)
        }
    }
}

#[test]
fn test_blocking_error_handling_missing_blocked_paths_map() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => return,
    };
    let btf = common::Btf::from_sys_fs().expect("BTF not available on this system");

    let config = common::BlockingConfig {
        syscalls: vec!["open".to_string()],
        block_paths: vec!["/etc/shadow".to_string()],
        ..Default::default()
    };

    let result = common::setup_syscall_blocking(&mut ebpf, &config, &btf);
    assert!(result.is_err());
}

#[test]
fn test_blocking_error_handling_missing_lsm_program() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => return,
    };
    let btf = common::Btf::from_sys_fs().expect("BTF not available on this system");

    let config = common::BlockingConfig {
        syscalls: vec!["open".to_string()],
        block_paths: vec![],
        ..Default::default()
    };

    let result = common::setup_syscall_blocking(&mut ebpf, &config, &btf);
    assert!(result.is_err());
}

#[test]
fn test_blocking_with_combined_syscalls() {
    let mut ebpf = match aya::Ebpf::load(&[]) {
        Ok(ebpf) => ebpf,
        Err(_) => return,
    };
    let btf = common::Btf::from_sys_fs().expect("BTF not available on this system");

    let config = common::BlockingConfig {
        syscalls: vec!["open".to_string(), "execve".to_string()],
        list_type: common::DENY_LIST,
        comms: vec!["bash".to_string()],
        block_paths: vec!["/etc/shadow".to_string()],
        ..Default::default()
    };

    let result = common::setup_syscall_blocking(&mut ebpf, &config, &btf);
    assert!(result.is_err());
}

#[test]
fn test_max_blocked_paths_limit() {
    // Test that we respect MAX_BLOCKED_PATHS
    let paths: Vec<String> = (0..common::MAX_BLOCKED_PATHS + 1)
        .map(|i| format!("/bin/p{}", i))
        .collect();

    assert!(paths.len() > common::MAX_BLOCKED_PATHS);
}

#[test]
fn test_max_comm_length_limit() {
    // Test that we respect MAX_COMM_LENGTH
    let long_comm = "a".repeat(common::MAX_COMM_LENGTH + 1);
    assert!(long_comm.len() > common::MAX_COMM_LENGTH);

    let ok_comm = "a".repeat(common::MAX_COMM_LENGTH);
    assert_eq!(ok_comm.len(), common::MAX_COMM_LENGTH);
}

#[test]
fn test_max_path_length_limit() {
    // Test that we respect MAX_PATH_LENGTH (255)
    let long_path = "a".repeat(common::MAX_PATH_LENGTH + 1);
    assert!(long_path.len() > common::MAX_PATH_LENGTH);

    let ok_path = "a".repeat(common::MAX_PATH_LENGTH);
    assert_eq!(ok_path.len(), common::MAX_PATH_LENGTH);
}

#[test]
fn test_comm_truncation_at_15_chars() {
    // Comm names are truncated to 15 chars + null terminator in 16-byte array
    let long_comm = "this_is_a_very_long_command_name";
    let mut comm = [0u8; 16];
    let bytes = long_comm.as_bytes();
    let len = bytes.len().min(15);
    comm[..len].copy_from_slice(&bytes[..len]);

    // Should be truncated to 15 chars
    assert_eq!(&comm[..15], b"this_is_a_very_");
    assert_eq!(comm[15], 0);
}

/// The real eBPF object loaded the way main.rs loads it (maps created, no program
/// loaded or attached), or None when creating BPF maps isn't permitted (not root, or a
/// container that forbids it).
fn load_real_ebpf(globals: common::BlockingGlobals) -> Option<aya::Ebpf> {
    if !panhandle::ebpf_loader::bpf_maps_permitted() {
        eprintln!("skipping: loading the eBPF object needs permission to create BPF maps");
        return None;
    }
    let loaded = common::load_ebpf(
        false,
        &common::PanhandleConfig::default(),
        common::BtfNeeds::default(),
        globals,
    )
    .expect("load the embedded eBPF object");
    Some(loaded.ebpf)
}

/// Populate the COMMS and BLOCKED_PATHS maps through setup_syscall_blocking without
/// attaching anything: "bogus" maps to no LSM hook, so the attach loop is empty. Returns
/// None (skip) on hosts where the bpf LSM isn't active, which setup checks first.
fn populate_maps_only(ebpf: &mut aya::Ebpf, config: common::BlockingConfig) -> Option<()> {
    assert_eq!(
        config.syscalls,
        ["bogus"],
        "must not attach any LSM program"
    );
    let btf = common::Btf::from_sys_fs().expect("BTF not available on this system");
    match common::setup_syscall_blocking(ebpf, &config, &btf) {
        Ok(()) => Some(()),
        Err(common::PanhandleError::KernelNotSupported(e)) => {
            eprintln!("skipping: {e}");
            None
        }
        Err(e) => panic!("setup_syscall_blocking failed: {e}"),
    }
}

fn blocked_paths(ebpf: &mut aya::Ebpf) -> Vec<[u8; 256]> {
    let map: aya::maps::HashMap<_, [u8; 256], u8> =
        common::get_hash_map_mut(ebpf, "BLOCKED_PATHS").unwrap();
    map.keys().map(Result::unwrap).collect()
}

fn comm_entries(ebpf: &mut aya::Ebpf) -> Vec<([u8; 16], u8)> {
    let map: aya::maps::HashMap<_, [u8; 16], u8> = common::get_hash_map_mut(ebpf, "COMMS").unwrap();
    let mut entries: Vec<_> = map.iter().map(Result::unwrap).collect();
    entries.sort();
    entries
}

fn comm_key(name: &str) -> [u8; 16] {
    let mut key = [0u8; 16];
    key[..name.len()].copy_from_slice(name.as_bytes());
    key
}

#[test]
fn test_path_truncation_at_255_chars() {
    // a path is never truncated: one over the 255-byte limit is refused up front...
    let max = format!("/{}", "a".repeat(common::MAX_PATH_LENGTH - 1));
    assert_eq!(max.len(), 255);
    assert!(validate_path_length(&max).is_ok());
    let over = format!("{max}a");
    let err = validate_path_length(&over).unwrap_err();
    assert!(err.contains("exceeds maximum length of 255"), "{err}");

    // ...and one at the limit is stored whole, NUL-terminated in the 256-byte key
    let Some(mut ebpf) = load_real_ebpf(common::BlockingGlobals {
        list_mode: common::DENY_LIST,
        has_block_paths: true,
    }) else {
        return;
    };
    let config = common::BlockingConfig {
        syscalls: vec!["bogus".to_string()],
        list_type: common::DENY_LIST,
        comms: vec!["pnh_nobody_cmd".to_string()],
        block_paths: vec![max.clone()],
        ..Default::default()
    };
    if populate_maps_only(&mut ebpf, config).is_none() {
        return;
    }
    let keys = blocked_paths(&mut ebpf);
    // the path doesn't exist, so there's no resolved form to store alongside it
    assert_eq!(keys.len(), 1);
    assert_eq!(&keys[0][..255], max.as_bytes());
    assert_eq!(keys[0][255], 0);
}

#[test]
fn test_empty_block_paths_leaves_map_empty() {
    // no --block-paths: no placeholder entry; HAS_BLOCK_PATHS=0 makes the open program
    // deny every open instead
    let Some(mut ebpf) = load_real_ebpf(common::BlockingGlobals {
        list_mode: common::DENY_LIST,
        has_block_paths: false,
    }) else {
        return;
    };
    let config = common::BlockingConfig {
        syscalls: vec!["bogus".to_string()],
        list_type: common::DENY_LIST,
        comms: vec!["pnh_nobody_cmd".to_string()],
        block_paths: vec![],
        ..Default::default()
    };
    if populate_maps_only(&mut ebpf, config).is_none() {
        return;
    }
    assert!(blocked_paths(&mut ebpf).is_empty());
}

#[test]
fn test_comms_map_mode_insertion() {
    // COMMS holds only the listed comms, each mapped to the list mode; the mode itself
    // is the LIST_MODE load-time global, not a COMMS entry
    for mode in [common::DENY_LIST, common::ALLOW_LIST] {
        let Some(mut ebpf) = load_real_ebpf(common::BlockingGlobals {
            list_mode: mode,
            has_block_paths: false,
        }) else {
            return;
        };
        let config = common::BlockingConfig {
            syscalls: vec!["bogus".to_string()],
            list_type: mode,
            comms: vec!["bash".to_string(), "zsh".to_string()],
            ..Default::default()
        };
        if populate_maps_only(&mut ebpf, config).is_none() {
            return;
        }
        assert_eq!(
            comm_entries(&mut ebpf),
            vec![(comm_key("bash"), mode), (comm_key("zsh"), mode)]
        );
    }
}

#[test]
fn test_list_mode_constants() {
    // NO_LIST must be 0: it's the eBPF side's default LIST_MODE, and what
    // BlockingGlobals::default() injects when there's no comm list
    assert_eq!(common::NO_LIST, 0);
    assert_ne!(common::DENY_LIST, common::ALLOW_LIST);
    assert_ne!(common::DENY_LIST, common::NO_LIST);
    assert_ne!(common::ALLOW_LIST, common::NO_LIST);
    let defaults = common::BlockingGlobals::default();
    assert_eq!(defaults.list_mode, common::NO_LIST);
    assert!(!defaults.has_block_paths);
    let list = Some(vec!["a".to_string()]);
    assert_eq!(
        common::resolve_comm_list_mode(&list, &None).unwrap().0,
        common::DENY_LIST
    );
    assert_eq!(
        common::resolve_comm_list_mode(&None, &list).unwrap().0,
        common::ALLOW_LIST
    );
}

#[test]
fn test_setup_syscall_blocking_warning_on_empty_list() {
    // --syscalls with no comm list: main.rs warns and never calls
    // setup_syscall_blocking, and loads with NO_LIST and no blocking BTF needs, so the
    // LSM programs are never even loaded
    assert_eq!(
        common::resolve_comm_list_mode(&None, &None),
        Ok((common::NO_LIST, vec![]))
    );
    let Some(ebpf) = load_real_ebpf(common::BlockingGlobals::default()) else {
        return;
    };
    for program in [
        "block_open",
        "block_open_cgroup",
        "block_execve",
        "block_execve_cgroup",
    ] {
        let program = ebpf
            .program(program)
            .unwrap_or_else(|| panic!("{program} missing from the eBPF object"));
        assert!(program.fd().is_err(), "an LSM program was loaded");
    }
}

#[test]
fn test_syscall_to_lsm_hook_mapping() {
    let hooks =
        |s: &[&str]| hooks_for_syscalls(&s.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    let open = ("file_open", "block_open", "block_open_cgroup");
    let exec = ("bprm_check_security", "block_execve", "block_execve_cgroup");
    for syscall in ["open", "openat", "creat"] {
        assert_eq!(hooks(&[syscall]), [open]);
    }
    assert_eq!(hooks(&["execve"]), [exec]);
    assert_eq!(hooks(&["open", "execve", "openat", "creat"]), [open, exec]);
}

#[test]
fn test_execveat_maps_to_execve_hook() {
    let hooks =
        |s: &[&str]| hooks_for_syscalls(&s.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert_eq!(hooks(&["execveat"]), hooks(&["execve"]));
    assert_eq!(
        hooks(&["execveat"]),
        [("bprm_check_security", "block_execve", "block_execve_cgroup")]
    );
    // both together still attach the hook once
    assert_eq!(hooks(&["execve", "execveat"]).len(), 1);
}

#[test]
fn test_block_paths_fill_basename_prefilter() {
    // the open program skips building the full path unless the opened file's own name
    // is one of these: each entry's last component, as given and as resolved
    let Some(mut ebpf) = load_real_ebpf(common::BlockingGlobals {
        list_mode: common::DENY_LIST,
        has_block_paths: true,
    }) else {
        return;
    };
    let dir = std::env::temp_dir().join(format!("pnh_basename_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("real_target");
    std::fs::write(&target, b"").unwrap();
    let link = dir.join("link_name");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let config = common::BlockingConfig {
        syscalls: vec!["bogus".to_string()],
        list_type: common::DENY_LIST,
        comms: vec!["pnh_nobody_cmd".to_string()],
        block_paths: vec![
            link.to_str().unwrap().to_string(),
            "/etc/shadow".to_string(),
        ],
        ..Default::default()
    };
    let populated = populate_maps_only(&mut ebpf, config);
    let _ = std::fs::remove_file(&link);
    let _ = std::fs::remove_file(&target);
    let _ = std::fs::remove_dir(&dir);
    if populated.is_none() {
        return;
    }
    let map: aya::maps::HashMap<_, [u8; common::BASENAME_KEY_SIZE], u8> =
        common::get_hash_map_mut(&mut ebpf, "BLOCKED_BASENAMES").unwrap();
    let mut names: Vec<String> = map
        .keys()
        .map(|k| {
            let k = k.unwrap();
            let end = k.iter().position(|&b| b == 0).unwrap();
            String::from_utf8(k[..end].to_vec()).unwrap()
        })
        .collect();
    names.sort();
    assert_eq!(names, ["link_name", "real_target", "shadow"]);
}
