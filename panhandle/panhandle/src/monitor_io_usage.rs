use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use reqwest::Client;
use serde_json::json;

use crate::helpers::*;

/* Monitor both IO statistics and inode counts for all processes
Output messages contain:
- Read_Count: Total number of read system calls since process start (syscr)
- Write_Count: Total number of write system calls since process start (syscw)
- Read_Bytes: Total bytes read from storage (cumulative since process start)
- Write_Bytes: Total bytes written to storage (cumulative since process start)
- Open_FDs: Current number of open file descriptors
- Unique_Inodes: Current number of unique inodes being accessed. Usually the same as Open_FDS, but Multiple FDs can sometimes point to one inode.
 */

// Fully-owned per-PID data gathered during the blocking scan phase, so the reporting
// loop afterward only needs to do async formatting/output work.
struct IoEntry {
    pid: u32,
    comm: String,
    ppid: Option<u32>,
    parent_comm: Option<String>,
    uid: Option<u32>,
    username: Option<String>,
    state: Option<char>,
    read_count: u64,
    write_count: u64,
    read_bytes: u64,
    write_bytes: u64,
    open_fds: usize,
    unique_inodes: usize,
}

/// Plain-text rendering of an IO stats entry. `verbose` includes parent/owner/state
/// fields; the compact form keeps just PID/comm plus the IO counters.
pub fn format_io_prose(
    verbose: bool,
    pid: u32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
    uid: Option<u32>,
    username: Option<&str>,
    state: Option<char>,
    read_count: u64,
    write_count: u64,
    read_mb: u64,
    write_mb: u64,
    open_fds: usize,
    unique_inodes: usize,
) -> String {
    if verbose {
        let ppid_val = ppid.unwrap_or(0);
        let parent_comm_val = parent_comm.unwrap_or("unknown");
        let (uid_val, username_val) = format_owner(uid, username);
        let state_prose = format_state_prose(state);
        format!(
            "Type: io, PID: {}, Comm: {}, Parent PID: {}, Parent Comm: {}, User ID: {}, User: {}, State: {}, Read Count: {}, Write Count: {}, Read: {} MB, Write: {} MB, Open FDs: {}, Unique Inodes: {}",
            pid,
            comm,
            ppid_val,
            parent_comm_val,
            uid_val,
            username_val,
            state_prose,
            read_count,
            write_count,
            read_mb,
            write_mb,
            open_fds,
            unique_inodes
        )
    } else {
        format!(
            "Type: io, PID: {}, Comm: {}, Read Count: {}, Write Count: {}, Read: {} MB, Write: {} MB, Open FDs: {}, Unique Inodes: {}",
            pid, comm, read_count, write_count, read_mb, write_mb, open_fds, unique_inodes
        )
    }
}

/// JSON rendering of an IO stats entry, mirroring `format_io_prose`. `verbose` includes
/// parent/owner/state fields; the compact form keeps just PID/comm plus the IO counters.
/// Built via the `json!` macro, so every string field is escaped by serde_json and the
/// document is always valid JSON.
pub fn format_io_json(
    verbose: bool,
    pid: u32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
    uid: Option<u32>,
    username: Option<&str>,
    state: Option<char>,
    read_count: u64,
    write_count: u64,
    read_mb: u64,
    write_mb: u64,
    open_fds: usize,
    unique_inodes: usize,
) -> String {
    if verbose {
        let ppid_val = ppid.unwrap_or(0);
        let parent_comm_val = parent_comm.unwrap_or("unknown");
        let (uid_val, username_val) = format_owner(uid, username);
        let state_val = format_state(state);
        json!({
            "Type": "io",
            "PID": pid,
            "Comm": comm,
            "PPID": ppid_val,
            "Parent_Comm": parent_comm_val,
            "UID": uid_val,
            "Username": username_val,
            "State": state_val,
            "Read_Count": read_count,
            "Write_Count": write_count,
            "Read_MB": read_mb,
            "Write_MB": write_mb,
            "Open_FDs": open_fds,
            "Unique_Inodes": unique_inodes,
        })
        .to_string()
    } else {
        json!({
            "Type": "io",
            "PID": pid,
            "Comm": comm,
            "Read_Count": read_count,
            "Write_Count": write_count,
            "Read_MB": read_mb,
            "Write_MB": write_mb,
            "Open_FDs": open_fds,
            "Unique_Inodes": unique_inodes,
        })
        .to_string()
    }
}

/// The `ino:` field of a /proc/<pid>/fdinfo/<fd> file: the inode of the file the fd
/// refers to (not of the /proc symlink itself).
pub fn parse_fdinfo_ino(fdinfo: &str) -> Option<u64> {
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("ino:"))
        .and_then(|v| v.trim().parse().ok())
}

/// Open fd count and distinct target inodes for `pid`, from /proc/<pid>/fdinfo. Only
/// procfs is read: following the fd links (fs::metadata) would stat the target, which
/// can hang on a stuck NFS/Lustre mount.
fn count_fds_and_inodes(pid: i32) -> (usize, usize) {
    let mut unique_inodes = HashSet::new();
    let mut fd_count = 0;
    if let Ok(dir_entries) = std::fs::read_dir(format!("/proc/{}/fdinfo", pid)) {
        for entry in dir_entries.flatten() {
            fd_count += 1;
            if let Ok(info) = std::fs::read_to_string(entry.path())
                && let Some(ino) = parse_fdinfo_ino(&info)
            {
                unique_inodes.insert(ino);
            }
        }
    }
    (fd_count, unique_inodes.len())
}

pub async fn monitor_io_usage(
    json_output: &bool,
    http: &bool,
    syslog: &bool,
    debug: &bool,
    verbose: &bool,
    hostname: &Arc<String>,
    syslog_address: &Arc<String>,
    global_url: &Arc<String>,
    client: &Client,
    pid_list: &Option<Vec<u32>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (needs_plain, needs_json) = output_needs(*http, *syslog, *json_output, *debug);
    let scan_start = std::time::Instant::now();

    // Gather all procfs data up front (off the async executor) so the reporting loop
    // below only does formatting/output work.
    let entries: Vec<IoEntry> = tokio::task::block_in_place(|| {
        let mut entries = Vec::new();
        // Cache of uid -> username, scoped to this single poll, so N processes owned by
        // the same user cost one username lookup instead of N when --verbose is set --
        // this can hit network-backed NSS (LDAP).
        let mut username_cache: HashMap<u32, String> = HashMap::new();
        // Cache of ppid -> parent comm, scoped to this single poll, so N processes
        // sharing the same parent (common: many children of one shell/container-init)
        // cost one /proc/<ppid>/stat read instead of N when --verbose is set.
        let mut parent_comm_cache: HashMap<u32, String> = HashMap::new();
        let pid_set: Option<HashSet<u32>> = pid_list.as_ref().map(|p| p.iter().copied().collect());

        let all_processes = match procfs::process::all_processes() {
            Ok(procs) => procs,
            Err(e) => {
                if *debug {
                    eprintln!("Error reading processes: {}", e);
                }
                return entries;
            }
        };

        for proc_result in all_processes {
            let proc = match proc_result {
                Ok(p) => p,
                Err(_) => continue,
            };

            let pid = proc.pid();

            if let Some(pids) = &pid_set
                && !pids.contains(&(pid as u32))
            {
                continue;
            }

            let stat = match proc.stat() {
                Ok(s) => s,
                Err(_) => continue,
            };

            let io = match proc.io() {
                Ok(io_stats) => io_stats,
                Err(_) => continue,
            };

            let (fd_count, unique_inodes) = count_fds_and_inodes(pid);

            if io.read_bytes == 0
                && io.write_bytes == 0
                && io.syscr == 0
                && io.syscw == 0
                && unique_inodes == 0
            {
                continue;
            }

            // Retrieve parent process info only if verbose flag is set
            let (ppid, parent_comm) = if *verbose {
                let ppid = stat.ppid as u32;
                let parent_comm = if ppid > 0 {
                    cached_parent_comm(&mut parent_comm_cache, ppid)
                } else {
                    "unknown".to_string()
                };
                (Some(ppid), Some(parent_comm))
            } else {
                (None, None)
            };

            // Retrieve owner info only if verbose flag is set
            let (uid, username, state) = if *verbose {
                let (uid, username) = match get_process_uid(pid as u32) {
                    Some(uid) => {
                        let username = username_cache
                            .entry(uid)
                            .or_insert_with(|| resolve_username(uid))
                            .clone();
                        (Some(uid), Some(username))
                    }
                    None => (None, Some("unknown".to_string())),
                };
                (uid, username, Some(stat.state))
            } else {
                (None, None, None)
            };

            entries.push(IoEntry {
                pid: pid as u32,
                comm: stat.comm,
                ppid,
                parent_comm,
                uid,
                username,
                state,
                read_count: io.syscr,
                write_count: io.syscw,
                read_bytes: io.read_bytes,
                write_bytes: io.write_bytes,
                open_fds: fd_count,
                unique_inodes,
            });
        }

        entries
    });

    if *debug {
        let summary = format!("scanned {} processes", entries.len());
        debug_scan_summary("io", pid_list, entries.len(), &summary, scan_start);
    }

    for entry in entries {
        report_io_and_inode_stats(
            entry.pid,
            &entry.comm,
            entry.ppid,
            entry.parent_comm.as_deref(),
            entry.uid,
            entry.username.as_deref(),
            entry.state,
            entry.read_count,
            entry.write_count,
            entry.read_bytes,
            entry.write_bytes,
            entry.open_fds,
            entry.unique_inodes,
            json_output,
            http,
            syslog,
            debug,
            verbose,
            needs_plain,
            needs_json,
            hostname,
            syslog_address,
            global_url,
            client,
        )
        .await;
    }

    Ok(())
}

/// Format and output IO stats for a single process
async fn report_io_and_inode_stats(
    pid: u32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
    uid: Option<u32>,
    username: Option<&str>,
    state: Option<char>,
    read_count: u64,
    write_count: u64,
    read_bytes: u64,
    write_bytes: u64,
    open_fds: usize,
    unique_inodes: usize,
    json_output: &bool,
    http: &bool,
    syslog: &bool,
    debug_mode: &bool,
    verbose: &bool,
    needs_plain: bool,
    needs_json: bool,
    hostname: &Arc<String>,
    syslog_address: &Arc<String>,
    http_url: &Arc<String>,
    client: &Client,
) {
    let read_mb = read_bytes / (1024 * 1024);
    let write_mb = write_bytes / (1024 * 1024);

    let (plain_string, json_string) = if *verbose {
        let plain = if needs_plain {
            format_io_prose(
                true,
                pid,
                comm,
                ppid,
                parent_comm,
                uid,
                username,
                state,
                read_count,
                write_count,
                read_mb,
                write_mb,
                open_fds,
                unique_inodes,
            )
        } else {
            String::new()
        };

        let json_string = if needs_json {
            format_io_json(
                true,
                pid,
                comm,
                ppid,
                parent_comm,
                uid,
                username,
                state,
                read_count,
                write_count,
                read_mb,
                write_mb,
                open_fds,
                unique_inodes,
            )
        } else {
            String::new()
        };

        (plain, json_string)
    } else {
        let plain = if needs_plain {
            format_io_prose(
                false,
                pid,
                comm,
                ppid,
                parent_comm,
                uid,
                username,
                state,
                read_count,
                write_count,
                read_mb,
                write_mb,
                open_fds,
                unique_inodes,
            )
        } else {
            String::new()
        };

        let json_string = if needs_json {
            format_io_json(
                false,
                pid,
                comm,
                ppid,
                parent_comm,
                uid,
                username,
                state,
                read_count,
                write_count,
                read_mb,
                write_mb,
                open_fds,
                unique_inodes,
            )
        } else {
            String::new()
        };

        (plain, json_string)
    };

    output_message(
        http,
        syslog,
        hostname,
        syslog_address,
        http_url,
        json_output,
        &plain_string,
        &json_string,
        client,
        debug_mode,
    )
    .await;
}
