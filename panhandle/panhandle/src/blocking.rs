use crate::config::BlockingConfig;
use crate::ebpf_loader::{attach_lsm_cgroup_hook, attach_lsm_hook, get_hash_map_mut};
use crate::error::{PanhandleError, Result};
use aya::{Btf, maps::HashMap};
use panhandle_common::{BASENAME_KEY_SIZE, MAX_PATH_LENGTH};

const LSM_LIST_PATH: &str = "/sys/kernel/security/lsm";

/// Error unless the "bpf" LSM is in the kernel's active LSM list. A BPF_PROG_TYPE_LSM
/// program loads and attaches successfully via BPF_RAW_TRACEPOINT_OPEN even without it
/// (that only requires CONFIG_BPF_LSM=y), but the kernel then never invokes the hook,
/// so blocking would silently do nothing (system-wide and --cgroup-scoped alike).
fn check_bpf_lsm_active(lsm_list: std::io::Result<String>) -> Result<()> {
    match lsm_list {
        Ok(contents) if lsm_list_contains_bpf(&contents) => Ok(()),
        Ok(contents) => Err(PanhandleError::KernelNotSupported(format!(
            "--syscalls needs the \"bpf\" LSM, which is not in this kernel's active LSM list \
             ({LSM_LIST_PATH}: {}), so nothing would actually be blocked. Add \"bpf\" to the \
             kernel's lsm= boot parameter (or the distro's CONFIG_LSM default) and reboot.",
            contents.trim()
        ))),
        Err(e) => Err(PanhandleError::KernelNotSupported(format!(
            "--syscalls needs the \"bpf\" LSM, but the active LSM list could not be read \
             from {LSM_LIST_PATH} ({e}; is securityfs mounted?), so it can't be confirmed \
             that blocking would be enforced"
        ))),
    }
}

/// A path component for `resolve_block_target`: `.` is skipped, `..` pops the resolved
/// path so far, and a normal component is resolved (including a symlink at that point).
enum PathComponent {
    ParentDir,
    Normal(std::ffi::OsString),
}

/// Split `path` into the components `resolve_block_target` walks, returning whether it
/// was absolute.
fn path_components(path: &std::path::Path) -> (bool, std::collections::VecDeque<PathComponent>) {
    use std::path::Component;
    let mut absolute = false;
    let mut components = std::collections::VecDeque::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => absolute = true,
            Component::CurDir => {}
            Component::ParentDir => components.push_back(PathComponent::ParentDir),
            Component::Normal(name) => {
                components.push_back(PathComponent::Normal(name.to_os_string()))
            }
        }
    }
    (absolute, components)
}

/// Resolve a --block-paths entry even when its final target doesn't exist yet, the way
/// the kernel will resolve a later open of that path. Unlike canonicalize(), this
/// succeeds for missing files: it walks each component, resolves symlinks (including
/// dangling ones and symlinks in the middle of the path), and applies `..` to the path
/// resolved so far. That matters because the open LSM hook matches the absolute path
/// the kernel reports, not the spelling the administrator gave.
fn resolve_block_target(path: &std::path::Path) -> Result<std::path::PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| {
                PanhandleError::PathValidation(format!(
                    "--block-paths entry {}: could not determine the current directory: {e}",
                    path.display()
                ))
            })?
            .join(path)
    };
    let (_, mut components) = path_components(&absolute);
    let mut resolved = std::path::PathBuf::from("/");
    let mut symlinks = 0;

    while let Some(component) = components.pop_front() {
        let name = match component {
            PathComponent::ParentDir => {
                resolved.pop();
                continue;
            }
            PathComponent::Normal(name) => name,
        };
        let candidate = resolved.join(&name);
        let is_symlink = match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => meta.file_type().is_symlink(),
            // A missing path (or a missing parent) is not a symlink; the rest of
            // the path is still normalized so a file created later is matched.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            // Any other metadata failure means we cannot know whether this component
            // is a symlink. Recording the unresolved spelling would silently leave the
            // configured target unblocked, so fail startup instead.
            Err(e) => {
                return Err(PanhandleError::PathValidation(format!(
                    "--block-paths entry {}: could not inspect {}: {e}",
                    path.display(),
                    candidate.display()
                )));
            }
        };
        if !is_symlink {
            resolved = candidate;
            continue;
        }

        symlinks += 1;
        if symlinks > 40 {
            return Err(PanhandleError::PathValidation(format!(
                "--block-paths entry {}: too many levels of symbolic links",
                path.display()
            )));
        }
        let target = std::fs::read_link(&candidate).map_err(|e| {
            PanhandleError::PathValidation(format!(
                "--block-paths entry {}: could not read symbolic link {}: {e}",
                path.display(),
                candidate.display()
            ))
        })?;
        let (target_absolute, target_components) = path_components(&target);
        if target_absolute {
            resolved = std::path::PathBuf::from("/");
        }
        // `resolved` is the link's parent for a relative target; the link itself is
        // replaced by its target, followed by the components that came after it.
        let remaining: Vec<_> = components.drain(..).collect();
        let mut next = target_components;
        next.extend(remaining);
        components = next;
    }
    Ok(resolved)
}

/// The resolved form of a --block-paths entry to store alongside it, if it differs. The
/// kernel reports an opened file by its resolved path, so a path given through a symlink
/// (e.g. /bin -> /usr/bin), relative to the cwd, or containing `..` would never match
/// as written. Missing files still resolve, so files created after startup are blocked.
fn resolved_block_path(path: &str) -> Result<Option<String>> {
    let resolved = resolve_block_target(std::path::Path::new(path))?;
    let Some(resolved) = resolved.to_str().map(str::to_owned) else {
        return Err(PanhandleError::PathValidation(format!(
            "--block-paths entry {path} resolves to a path that is not valid UTF-8"
        )));
    };
    if resolved.len() > MAX_PATH_LENGTH {
        return Err(PanhandleError::PathValidation(format!(
            "--block-paths entry {path} resolves to {resolved}, longer than the {MAX_PATH_LENGTH}-byte limit"
        )));
    }
    Ok(Some(resolved).filter(|r| r != path))
}

/// The BLOCKED_BASENAMES key for a --block-paths entry: its last component, cut to
/// BASENAME_KEY_SIZE - 1 bytes and NUL-padded the way the open program reads the opened
/// file's name. None for a path with no name (e.g. "/"), which no opened file has.
pub fn basename_key(path: &str) -> Option<[u8; BASENAME_KEY_SIZE]> {
    let name = path.trim_end_matches('/').rsplit('/').next()?;
    if name.is_empty() {
        return None;
    }
    let mut key = [0u8; BASENAME_KEY_SIZE];
    let len = name.len().min(BASENAME_KEY_SIZE - 1);
    key[..len].copy_from_slice(&name.as_bytes()[..len]);
    Some(key)
}

/// How preemptible the running kernel is, as far as the blocking programs care.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preemption {
    /// none or voluntary: a BPF program runs to completion on its CPU
    NotFull,
    /// preempt=full or CONFIG_PREEMPT: a BPF program can be preempted
    Full,
    /// PREEMPT_RT
    Rt,
    /// PREEMPT_DYNAMIC with the mode not readable (debugfs not mounted, no preempt=)
    Unknown,
}

/// The kernel's preemption model from the contents of /sys/kernel/debug/sched/preempt
/// (e.g. "none voluntary (full)", if readable), /proc/cmdline and the kernel version
/// string (uname -v, e.g. "#1 SMP PREEMPT_DYNAMIC ...").
pub fn preemption_model(debugfs: Option<&str>, cmdline: &str, version: &str) -> Preemption {
    let flags: Vec<&str> = version.split_whitespace().collect();
    if flags.contains(&"PREEMPT_RT") {
        return Preemption::Rt;
    }
    let mode_of = |mode: &str| match mode {
        "full" => Some(Preemption::Full),
        "none" | "voluntary" => Some(Preemption::NotFull),
        // lazy (6.13+) preempts like full for BPF programs' purposes
        "lazy" => Some(Preemption::Full),
        _ => None,
    };
    let dynamic = flags.contains(&"PREEMPT_DYNAMIC");
    if dynamic {
        let selected = debugfs.and_then(|d| {
            d.split_whitespace()
                .find_map(|m| m.strip_prefix('(')?.strip_suffix(')'))
        });
        if let Some(mode) = selected.and_then(mode_of) {
            return mode;
        }
        let boot = cmdline
            .split_whitespace()
            .filter_map(|arg| arg.strip_prefix("preempt="))
            .next_back();
        if let Some(mode) = boot.and_then(mode_of) {
            return mode;
        }
        return Preemption::Unknown;
    }
    if flags.contains(&"PREEMPT") {
        Preemption::Full
    } else {
        Preemption::NotFull
    }
}

/// Warn when the blocking programs can be preempted: they share per-CPU scratch
/// buffers, so another program on the same CPU can overwrite one mid-check, which can
/// make a check judge the wrong name (it fails open or closed for that one call).
fn warn_if_preemptible() {
    let debugfs = std::fs::read_to_string("/sys/kernel/debug/sched/preempt").ok();
    let cmdline = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let version = std::fs::read_to_string("/proc/sys/kernel/version").unwrap_or_default();
    match preemption_model(debugfs.as_deref(), &cmdline, &version) {
        Preemption::NotFull => {}
        Preemption::Full | Preemption::Rt => log::warn!(
            "this kernel is fully preemptible (preempt=full or PREEMPT_RT): the blocking \
             programs' per-CPU scratch buffers can be overwritten by another exec on the \
             same CPU, so a check can rarely judge the wrong program name"
        ),
        Preemption::Unknown => log::info!(
            "kernel preemption mode unknown (PREEMPT_DYNAMIC, debugfs not readable, no \
             preempt= on the command line); under preempt=full the blocking programs' \
             per-CPU scratch buffers can rarely be overwritten mid-check"
        ),
    }
}

fn lsm_list_contains_bpf(contents: &str) -> bool {
    contents.trim().split(',').any(|lsm| lsm == "bpf")
}

/// Setup syscall blocking (LSM hooks)
pub fn setup_syscall_blocking(
    ebpf: &mut aya::Ebpf,
    config: &BlockingConfig,
    btf: &Btf,
) -> Result<()> {
    if config.syscalls.is_empty() {
        return Ok(());
    }

    check_bpf_lsm_active(std::fs::read_to_string(LSM_LIST_PATH))?;
    warn_if_preemptible();

    let list_type = config.list_type;

    // Populate COMMS map
    let mut comm_map: HashMap<_, [u8; 16], u8> = get_hash_map_mut(ebpf, "COMMS")?;

    for comm_str in &config.comms {
        let mut comm = [0u8; 16];
        let bytes = comm_str.as_bytes();
        let len = bytes.len().min(15);
        comm[..len].copy_from_slice(&bytes[..len]);
        comm_map
            .insert(&comm, &list_type, 0)
            .map_err(PanhandleError::EbpfMap)?;
    }

    // the list mode itself was injected at load time (ebpf_loader::load_ebpf)

    // Populate BLOCKED_PATHS map
    let mut path_map: HashMap<_, [u8; 256], u8> = get_hash_map_mut(ebpf, "BLOCKED_PATHS")?;

    // with no --block-paths the map stays empty: HAS_BLOCK_PATHS (injected at load time)
    // tells the open program to deny every open instead of looking paths up
    let mut basenames = Vec::new();
    for path_str in &config.block_paths {
        let resolved = resolved_block_path(path_str)?;
        for candidate in std::iter::once(path_str.as_str()).chain(resolved.as_deref()) {
            let mut path = [0u8; 256];
            let bytes = candidate.as_bytes();
            path[..bytes.len()].copy_from_slice(bytes);
            path_map
                .insert(&path, &1u8, 0)
                .map_err(PanhandleError::EbpfMap)?;
            basenames.extend(basename_key(candidate));
        }
    }

    // the open program's prefilter: an opened file whose own name isn't one of these
    // can't be any entry above, so its full path is never built
    let mut basename_map: HashMap<_, [u8; BASENAME_KEY_SIZE], u8> =
        get_hash_map_mut(ebpf, "BLOCKED_BASENAMES")?;
    for key in basenames {
        basename_map
            .insert(&key, &1u8, 0)
            .map_err(PanhandleError::EbpfMap)?;
    }

    // Attach LSM hooks based on syscalls - scoped to config.cgroup_path via the
    // *_cgroup program variants if given (--cgroup), system-wide otherwise.
    for (hook_name, program_name, cgroup_program_name) in hooks_for_syscalls(&config.syscalls) {
        match &config.cgroup_path {
            Some(cgroup_path) => {
                attach_lsm_cgroup_hook(ebpf, hook_name, cgroup_program_name, btf, cgroup_path)?;
                eprintln!(
                    "attached eBPF LSM cgroup hook '{}' -> {} (scoped to {})",
                    cgroup_program_name,
                    hook_name,
                    cgroup_path.display()
                );
            }
            None => {
                attach_lsm_hook(ebpf, hook_name, program_name, btf)?;
            }
        }
    }

    Ok(())
}

/// Map requested syscalls to the (hook, program, cgroup program) triples to attach,
/// once each: open/openat/creat all share the file_open hook, and aya refuses to load
/// the same program twice, so listing more than one of them must not attach twice.
pub fn hooks_for_syscalls(syscalls: &[String]) -> Vec<(&'static str, &'static str, &'static str)> {
    let mut hooks = Vec::new();
    for syscall in syscalls {
        let hook = match syscall.as_str() {
            "open" | "openat" | "creat" => ("file_open", "block_open", "block_open_cgroup"),
            "execve" | "execveat" => ("bprm_check_security", "block_execve", "block_execve_cgroup"),
            _ => {
                eprintln!("Warning: Unknown syscall for blocking: {}", syscall);
                continue;
            }
        };
        if !hooks.contains(&hook) {
            hooks.push(hook);
        }
    }
    hooks
}

#[cfg(test)]
mod tests {
    use panhandle_common::{BASENAME_KEY_SIZE, MAX_PATH_LENGTH};

    use super::{
        basename_key, check_bpf_lsm_active, hooks_for_syscalls, lsm_list_contains_bpf,
        preemption_model, resolved_block_path,
    };

    #[test]
    fn open_variants_attach_file_open_once() {
        let syscalls = ["open", "creat", "openat", "execve", "execve"].map(String::from);
        let hooks = hooks_for_syscalls(&syscalls);
        assert_eq!(
            hooks,
            vec![
                ("file_open", "block_open", "block_open_cgroup"),
                ("bprm_check_security", "block_execve", "block_execve_cgroup"),
            ]
        );
    }

    #[test]
    fn unknown_syscalls_are_skipped() {
        let syscalls = ["bogus", "execve"].map(String::from);
        assert_eq!(hooks_for_syscalls(&syscalls).len(), 1);
    }

    #[test]
    fn detects_bpf_present() {
        assert!(lsm_list_contains_bpf("lockdown,capability,bpf,yama\n"));
        assert!(lsm_list_contains_bpf("bpf"));
    }

    #[test]
    fn detects_bpf_absent() {
        assert!(!lsm_list_contains_bpf(
            "lockdown,capability,landlock,yama,apparmor,ima,evm\n"
        ));
        assert!(!lsm_list_contains_bpf(""));
    }

    #[test]
    fn does_not_match_substring() {
        assert!(!lsm_list_contains_bpf("ebpf,bpfilter"));
    }

    #[test]
    fn bpf_lsm_missing_or_unreadable_is_an_error() {
        assert!(check_bpf_lsm_active(Ok("lockdown,capability,bpf\n".into())).is_ok());
        let absent = check_bpf_lsm_active(Ok("lockdown,capability,selinux\n".into()))
            .unwrap_err()
            .to_string();
        assert!(
            absent.contains("not in this kernel's active LSM list"),
            "{absent}"
        );
        assert!(absent.contains("selinux"), "{absent}");
        let unreadable = check_bpf_lsm_active(Err(std::io::Error::from(
            std::io::ErrorKind::PermissionDenied,
        )))
        .unwrap_err()
        .to_string();
        assert!(unreadable.contains("could not be read"), "{unreadable}");
    }

    #[test]
    fn resolved_block_paths() {
        assert_eq!(resolved_block_path("/nonexistent/pnh/x").unwrap(), None);
        let dir = std::env::temp_dir().join(format!("pnh_resolve_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("target");
        std::fs::write(&file, b"").unwrap();
        let canonical = std::fs::canonicalize(&file).unwrap();
        let canonical = canonical.to_str().unwrap();
        // already canonical: nothing extra to store
        assert_eq!(resolved_block_path(canonical).unwrap(), None);
        let link = dir.join("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(
            resolved_block_path(link.to_str().unwrap())
                .unwrap()
                .as_deref(),
            Some(canonical)
        );

        // a short path through a symlink into a directory whose real path is too long
        let mut deep = dir.clone();
        while deep.as_os_str().len() <= MAX_PATH_LENGTH {
            deep.push("d".repeat(50));
        }
        std::fs::create_dir_all(&deep).unwrap();
        let short = dir.join("short");
        let _ = std::fs::remove_file(&short);
        std::os::unix::fs::symlink(&deep, &short).unwrap();
        let err = resolved_block_path(short.to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("byte limit"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn resolves_missing_paths_relative_to_the_startup_directory() {
        let cwd = std::env::current_dir().unwrap();
        let dir = tempfile::tempdir_in(&cwd).unwrap();
        let relative = std::path::Path::new("./")
            .join(dir.path().strip_prefix(&cwd).unwrap())
            .join("created-later.txt");
        let expected = dir.path().join("created-later.txt");
        assert_eq!(
            resolved_block_path(relative.to_str().unwrap())
                .unwrap()
                .as_deref(),
            Some(expected.to_str().unwrap()),
            "relative paths must match the absolute path the kernel reports"
        );
    }

    #[test]
    fn resolves_missing_paths_with_parent_components() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("not-created/../target.txt");
        let expected = dir.path().join("target.txt");
        assert_eq!(
            resolved_block_path(path.to_str().unwrap())
                .unwrap()
                .as_deref(),
            Some(expected.to_str().unwrap())
        );

        // A relative symlink target is resolved from the link's directory.
        let link = dir.path().join("dangling");
        std::os::unix::fs::symlink("also-missing/../final.txt", &link).unwrap();
        let expected = dir.path().join("final.txt");
        assert_eq!(
            resolved_block_path(link.to_str().unwrap())
                .unwrap()
                .as_deref(),
            Some(expected.to_str().unwrap())
        );
    }

    #[test]
    fn resolves_missing_targets_through_directory_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = dir.path().join("link-dir");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let expected = real.join("created-later.txt");
        assert_eq!(
            resolved_block_path(link.join("created-later.txt").to_str().unwrap())
                .unwrap()
                .as_deref(),
            Some(expected.to_str().unwrap())
        );
    }

    #[test]
    fn symlink_loops_are_rejected_when_resolving_block_paths() {
        let dir = tempfile::tempdir().unwrap();
        let loop_a = dir.path().join("loop-a");
        let loop_b = dir.path().join("loop-b");
        std::os::unix::fs::symlink("loop-b", &loop_a).unwrap();
        std::os::unix::fs::symlink("loop-a", &loop_b).unwrap();
        let path = loop_a.join("created-later.txt");
        let err = resolved_block_path(path.to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("too many levels of symbolic links"), "{err}");
    }

    #[test]
    fn non_enoent_metadata_errors_fail_block_path_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("regular-file");
        std::fs::write(&file, b"").unwrap();
        // ENOTDIR: a regular file cannot be an intermediate path component. Unlike a
        // missing path, this is a real metadata error and must not be treated as
        // "not a symlink" (which would silently record an unusable path).
        let path = file.join("created-later.txt");
        let err = resolved_block_path(path.to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("could not inspect"), "{err}");
        assert!(err.contains("regular-file"), "{err}");
    }

    #[test]
    fn execveat_shares_the_execve_hook() {
        let execve = hooks_for_syscalls(&["execve".to_string()]);
        assert_eq!(hooks_for_syscalls(&["execveat".to_string()]), execve);
        assert_eq!(
            hooks_for_syscalls(&["execve".to_string(), "execveat".to_string()]),
            execve
        );
    }

    /// A file whose canonical path is exactly `len` bytes, and a short symlink to it.
    fn file_with_canonical_len(dir: &std::path::Path, len: usize) -> (String, String) {
        let base = std::fs::canonicalize(dir).unwrap();
        let mut target = base.clone();
        // NAME_MAX is 255: build the length out of directories of at most 150 bytes,
        // leaving the file name at least 49
        let room = |t: &std::path::Path| len - t.as_os_str().len() - 1;
        while room(&target) > 200 {
            target.push("d".repeat((room(&target) - 50).min(150)));
            std::fs::create_dir_all(&target).unwrap();
        }
        let room = room(&target);
        target.push("f".repeat(room));
        std::fs::write(&target, b"").unwrap();
        let target = target.into_os_string().into_string().unwrap();
        assert_eq!(target.len(), len);
        let link = base.join(format!("link{len}"));
        std::os::unix::fs::symlink(&target, &link).unwrap();
        (target, link.into_os_string().into_string().unwrap())
    }

    #[test]
    fn resolved_block_path_length_limit() {
        let dir = tempfile::tempdir().unwrap();
        let (target, link) = file_with_canonical_len(dir.path(), MAX_PATH_LENGTH);
        assert_eq!(resolved_block_path(&link).unwrap(), Some(target));

        let dir = tempfile::tempdir().unwrap();
        let (_, link) = file_with_canonical_len(dir.path(), MAX_PATH_LENGTH + 1);
        let err = resolved_block_path(&link).unwrap_err().to_string();
        assert!(err.contains("255-byte limit"), "{err}");
    }

    #[test]
    fn resolved_block_path_rejects_non_utf8_target() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join(std::ffi::OsStr::from_bytes(b"bad\xffname"));
        std::fs::write(&target, b"").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = resolved_block_path(link.to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("not valid UTF-8"), "{err}");
    }

    /// The comm list is limited (validate_args_or_exit, via validate_count) to the size
    /// of the COMMS map: 64 entries are accepted, 65 refused.
    #[test]
    fn comm_list_limit_matches_comms_map() {
        use panhandle_common::MAX_BLOCKED_COMMS;
        let label = "comm-allow/comm-deny entries";
        assert_eq!(MAX_BLOCKED_COMMS, 64);
        assert!(crate::helpers::validate_count(64, MAX_BLOCKED_COMMS, label).is_ok());
        let err = crate::helpers::validate_count(65, MAX_BLOCKED_COMMS, label).unwrap_err();
        assert!(err.contains("exceeds the maximum of 64"), "{err}");
    }

    /// The COMMS map in the embedded eBPF object holds exactly MAX_BLOCKED_COMMS keys.
    /// Creating the maps needs root; skipped when it isn't permitted.
    #[test]
    fn comms_map_holds_64_entries() {
        use panhandle_common::MAX_BLOCKED_COMMS;
        if !crate::ebpf_loader::bpf_maps_permitted() {
            eprintln!(
                "skipping: creating eBPF maps isn't permitted (needs root, outside a restricted container)"
            );
            return;
        }
        let bytes = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/panhandle"));
        let mut ebpf = aya::Ebpf::load(bytes).expect("load embedded eBPF object");
        let mut comms: aya::maps::HashMap<_, [u8; 16], u8> =
            crate::ebpf_loader::get_hash_map_mut(&mut ebpf, "COMMS").unwrap();
        for i in 0..MAX_BLOCKED_COMMS {
            let mut key = [0u8; 16];
            let name = format!("pnh_comm_{i}");
            key[..name.len()].copy_from_slice(name.as_bytes());
            comms.insert(&key, &panhandle_common::DENY_LIST, 0).unwrap();
        }
        let mut key = [0u8; 16];
        key[..9].copy_from_slice(b"pnh_extra");
        assert!(
            comms.insert(&key, &panhandle_common::DENY_LIST, 0).is_err(),
            "COMMS accepted more than {MAX_BLOCKED_COMMS} entries"
        );
    }

    #[test]
    fn basename_keys() {
        let key = |p| basename_key(p).map(|k| String::from_utf8(k.to_vec()).unwrap());
        let padded = |n: &str| format!("{n}{}", "\0".repeat(BASENAME_KEY_SIZE - n.len()));
        assert_eq!(key("/etc/shadow"), Some(padded("shadow")));
        assert_eq!(key("shadow"), Some(padded("shadow")));
        assert_eq!(key("/usr/bin/"), Some(padded("bin")));
        assert_eq!(key("/"), None);
        assert_eq!(key(""), None);
        let long = "x".repeat(100);
        assert_eq!(
            key(&format!("/tmp/{long}")),
            Some(format!("{}\0", "x".repeat(BASENAME_KEY_SIZE - 1)))
        );
    }

    #[test]
    fn preemption_models() {
        use super::Preemption::*;
        let dynamic = "#1 SMP PREEMPT_DYNAMIC Thu Oct 2 2025";
        assert_eq!(preemption_model(None, "", "#1 SMP Thu Oct 2"), NotFull);
        assert_eq!(preemption_model(None, "", "#1 SMP PREEMPT Thu Oct 2"), Full);
        assert_eq!(
            preemption_model(None, "", "#1 SMP PREEMPT_RT Thu Oct 2"),
            Rt
        );
        assert_eq!(preemption_model(None, "ro quiet", dynamic), Unknown);
        assert_eq!(preemption_model(None, "ro preempt=full", dynamic), Full);
        assert_eq!(preemption_model(None, "preempt=none", dynamic), NotFull);
        assert_eq!(
            preemption_model(Some("none (voluntary) full\n"), "preempt=full", dynamic),
            NotFull,
            "the running mode wins over the boot parameter"
        );
        assert_eq!(
            preemption_model(Some("none voluntary (full)\n"), "", dynamic),
            Full
        );
        assert_eq!(
            preemption_model(Some("none voluntary full (lazy)"), "", dynamic),
            Full
        );
        // preempt= means nothing without PREEMPT_DYNAMIC
        assert_eq!(preemption_model(None, "preempt=full", "#1 SMP"), NotFull);
    }
}
