use std::{
    collections::{HashMap, HashSet},
    fmt,
    sync::Arc,
};

use reqwest::Client;
use serde_json::json;

use crate::helpers::*;
use crate::procfs_helpers::{
    ProcKey, enforce_cap, for_each_target_process, next_poll_seq, stat_is_kernel_thread,
    tracking_cap,
};

/* Monitor both IO statistics and inode counts for all processes
Output messages contain:
- Read_Count: Total number of read system calls since process start (syscr)
- Write_Count: Total number of write system calls since process start (syscw)
- Read_Bytes: Total bytes read from storage (cumulative since process start)
- Write_Bytes: Total bytes written to storage (cumulative since process start)
- Open_FDs: Current number of open file descriptors
- Unique_Inodes: Current number of unique inodes being accessed. Usually the same as Open_FDS, but Multiple FDs can sometimes point to one inode.

Processes with no I/O and no open fds (and kernel threads) aren't reported.
Unique_Inodes comes from the fdinfo `ino:` line (kernel 5.14+; n/a, or omitted from
JSON, before that). It's counted over at most MAX_FDINFO_READS fds, so for a process
with more it's a lower bound, and it's only recounted when the process's I/O counters
or fd count changed since the previous poll.
 */

/// Most /proc/<pid>/fdinfo files read per process per poll.
pub const MAX_FDINFO_READS: usize = 4096;

/// Distinct inodes behind a process's open fds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UniqueInodes {
    /// No fdinfo file had an `ino:` line (kernels before 5.14).
    Unavailable,
    Exact(usize),
    /// Only the first `MAX_FDINFO_READS` fds were read.
    AtLeast(usize),
}

impl From<usize> for UniqueInodes {
    fn from(count: usize) -> Self {
        UniqueInodes::Exact(count)
    }
}

impl fmt::Display for UniqueInodes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UniqueInodes::Unavailable => write!(f, "n/a"),
            UniqueInodes::Exact(n) => write!(f, "{}", n),
            UniqueInodes::AtLeast(n) => write!(f, "{}+", n),
        }
    }
}

/// A process's I/O counters (syscr, syscw, read_bytes, write_bytes) and fd count at its
/// previous poll, with the inode count computed then.
#[derive(Clone, Copy, Debug)]
struct IoBaseline {
    counters: [u64; 4],
    fd_count: usize,
    inodes: UniqueInodes,
    last_seen: u64,
}

/// Long-lived state of the io monitor, owned by its task: the previous poll's
/// `IoBaseline` per process. Pruned to the live processes after every successful scan
/// and capped at `tracking_cap()`.
#[derive(Default)]
pub struct IoMonitorState {
    prev: HashMap<ProcKey, IoBaseline>,
}

impl IoMonitorState {
    /// The unique inode count for `key`: the previous poll's if its counters and fd
    /// count are unchanged, otherwise a fresh count from `count`.
    pub fn inodes(
        &mut self,
        key: ProcKey,
        counters: [u64; 4],
        fd_count: usize,
        seq: u64,
        count: impl FnOnce() -> UniqueInodes,
    ) -> UniqueInodes {
        let inodes = match self.prev.get(&key) {
            Some(prev) if prev.counters == counters && prev.fd_count == fd_count => prev.inodes,
            _ => count(),
        };
        self.prev.insert(
            key,
            IoBaseline {
                counters,
                fd_count,
                inodes,
                last_seen: seq,
            },
        );
        inodes
    }

    /// End-of-poll maintenance; `live` is `None` when the scan failed (nothing pruned).
    pub fn finish_scan(&mut self, live: Option<&HashSet<ProcKey>>, cap: usize) {
        if let Some(live) = live {
            self.prev.retain(|key, _| live.contains(key));
        }
        enforce_cap(&mut self.prev, cap, |_, b| b.last_seen);
    }

    pub fn len(&self) -> usize {
        self.prev.len()
    }

    pub fn is_empty(&self) -> bool {
        self.prev.is_empty()
    }
}

/// Whether a process is reported at all: it has done I/O or has open fds.
pub fn io_entry_is_reported(counters: [u64; 4], fd_count: usize) -> bool {
    fd_count > 0 || counters.iter().any(|&c| c != 0)
}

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
    unique_inodes: UniqueInodes,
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
    unique_inodes: UniqueInodes,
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
/// document is always valid JSON. Unique_Inodes is omitted when unavailable, and
/// Unique_Inodes_Lower_Bound is true when only some fds were read.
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
    unique_inodes: UniqueInodes,
) -> String {
    let mut value = if verbose {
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
        })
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
        })
    };
    let object = value.as_object_mut().expect("json! object");
    match unique_inodes {
        UniqueInodes::Unavailable => {}
        UniqueInodes::Exact(n) => {
            object.insert("Unique_Inodes".into(), n.into());
        }
        UniqueInodes::AtLeast(n) => {
            object.insert("Unique_Inodes".into(), n.into());
            object.insert("Unique_Inodes_Lower_Bound".into(), true.into());
        }
    }
    value.to_string()
}

/// The `ino:` field of a /proc/<pid>/fdinfo/<fd> file: the inode of the file the fd
/// refers to (not of the /proc symlink itself).
pub fn parse_fdinfo_ino(fdinfo: &str) -> Option<u64> {
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("ino:"))
        .and_then(|v| v.trim().parse().ok())
}

/// Number of open fds of `pid` (entries in /proc/<pid>/fdinfo); 0 if unreadable.
pub fn count_fds(pid: i32) -> usize {
    std::fs::read_dir(format!("/proc/{}/fdinfo", pid))
        .map(|entries| entries.count())
        .unwrap_or(0)
}

/// Distinct target inodes of `pid`'s open fds, from /proc/<pid>/fdinfo. Only procfs is
/// read: following the fd links (fs::metadata) would stat the target, which can hang on
/// a stuck NFS/Lustre mount. At most `max_reads` fdinfo files are read.
pub fn count_unique_inodes(pid: i32, max_reads: usize) -> UniqueInodes {
    let Ok(dir_entries) = std::fs::read_dir(format!("/proc/{}/fdinfo", pid)) else {
        return UniqueInodes::Unavailable;
    };
    let mut unique_inodes = HashSet::new();
    let mut reads = 0;
    let mut truncated = false;
    let mut saw_ino = false;
    for entry in dir_entries.flatten() {
        if reads == max_reads {
            truncated = true;
            break;
        }
        reads += 1;
        if let Ok(info) = std::fs::read_to_string(entry.path())
            && let Some(ino) = parse_fdinfo_ino(&info)
        {
            saw_ino = true;
            unique_inodes.insert(ino);
        }
    }
    unique_inodes_result(reads, saw_ino, truncated, unique_inodes.len())
}

/// `count_unique_inodes`'s result from what it read: no `ino:` line in any of `reads`
/// fdinfo files means the kernel doesn't provide it.
pub fn unique_inodes_result(
    reads: usize,
    saw_ino: bool,
    truncated: bool,
    unique: usize,
) -> UniqueInodes {
    if reads > 0 && !saw_ino {
        UniqueInodes::Unavailable
    } else if truncated {
        UniqueInodes::AtLeast(unique)
    } else {
        UniqueInodes::Exact(unique)
    }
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
    state: &mut IoMonitorState,
) -> Result<(), Box<dyn std::error::Error>> {
    let (needs_plain, needs_json) = output_needs(*http, *syslog, *json_output, *debug);
    let scan_start = std::time::Instant::now();
    let seq = next_poll_seq();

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

        let mut live: HashSet<ProcKey> = HashSet::new();
        let listed = for_each_target_process(pid_list.as_deref(), |_, proc| {
            let (Ok(stat), Ok(io)) = (proc.stat(), proc.io()) else {
                return;
            };
            drop(proc);
            if pid_list.is_none() && stat_is_kernel_thread(&stat) {
                return;
            }
            let key = ProcKey::from_stat(&stat);
            let counters = [io.syscr, io.syscw, io.read_bytes, io.write_bytes];
            let fd_count = count_fds(stat.pid);
            if !io_entry_is_reported(counters, fd_count) {
                return;
            }
            live.insert(key);
            let unique_inodes = state.inodes(key, counters, fd_count, seq, || {
                count_unique_inodes(stat.pid, MAX_FDINFO_READS)
            });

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
                let (uid, username) = match get_process_uid(key.pid) {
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
                pid: key.pid,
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
        });
        if let Err(e) = &listed
            && *debug
        {
            eprintln!("Error reading processes: {}", e);
        }
        // Processes skipped this poll (or unreadable) just lose their cached count.
        state.finish_scan(listed.ok().map(|_| &live), tracking_cap());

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
    unique_inodes: UniqueInodes,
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
