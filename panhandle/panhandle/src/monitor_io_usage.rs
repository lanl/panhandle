use std::{
    collections::{HashMap, HashSet},
    fmt,
    io::Read,
    os::fd::AsRawFd,
    sync::Arc,
    time::Duration,
};

use procfs::process::Process;
use tokio::task::JoinHandle;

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
- Unique_Inodes: Current number of unique files being accessed (inode identity, not
  just inode number). Usually the same as Open_FDS, but multiple FDs can point to one
  file.

Processes with no I/O and no open fds (and kernel threads) aren't reported.
Unique_Inodes comes from the fdinfo `ino:` line (kernel 5.14+; n/a, or omitted from
JSON, before that). Inode numbers are only unique within a filesystem, so the key also
includes the `mnt_id:` line; two filesystems can reuse the same inode number without
being conflated. (Two bind mounts of the same file have different mount IDs and are
therefore counted separately.) It's counted over at most MAX_FDINFO_READS fds, so for
a process with more it's a lower bound, and it's only recounted when the process's fd
count changed since the previous poll, or every INODE_RECOUNT_POLLS polls otherwise.

All of a process's files are read through its procfs handle, so a pid reused mid-scan
can't mix in another process's fds. The scan runs on the blocking pool under a
watchdog (io_scan_watchdog): one that overruns is left to finish on its own, a warning
is logged, and io polls are skipped until it does, so scans never overlap.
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

/// Polls a process's cached inode count is reused for, at most, while its fd count
/// stays the same.
pub const INODE_RECOUNT_POLLS: u32 = 10;

/// A process's fd count at its previous poll, with the inode count computed then and
/// how many polls ago that was.
#[derive(Clone, Copy, Debug)]
struct IoBaseline {
    fd_count: usize,
    inodes: UniqueInodes,
    polls_since_count: u32,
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
    /// The unique inode count for `key`: the previous count if the fd count is
    /// unchanged and it was taken fewer than `INODE_RECOUNT_POLLS` polls ago, otherwise
    /// a fresh count from `count`.
    pub fn inodes(
        &mut self,
        key: ProcKey,
        fd_count: usize,
        seq: u64,
        count: impl FnOnce() -> UniqueInodes,
    ) -> UniqueInodes {
        let (inodes, polls_since_count) = match self.prev.get(&key) {
            Some(prev)
                if prev.fd_count == fd_count
                    && prev.polls_since_count + 1 < INODE_RECOUNT_POLLS =>
            {
                (prev.inodes, prev.polls_since_count + 1)
            }
            _ => (count(), 0),
        };
        self.prev.insert(
            key,
            IoBaseline {
                fd_count,
                inodes,
                polls_since_count,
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
pub struct IoEntry {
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

/// The `mnt_id:` field of a /proc/<pid>/fdinfo/<fd> file: the mount the fd's file was
/// reached through. Inode numbers are only unique per filesystem, so `(mnt_id, ino)`
/// distinguishes files with the same inode number on different filesystems.
pub fn parse_fdinfo_mnt_id(fdinfo: &str) -> Option<u64> {
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .and_then(|v| v.trim().parse().ok())
}

/// Identity used for Unique_Inodes: the fd's mount and inode. `mnt_id` is None on a
/// kernel whose fdinfo lacks it, in which case the old inode-only behavior remains.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FdinfoInode {
    pub mnt_id: Option<u64>,
    pub ino: u64,
}

impl FdinfoInode {
    pub fn from_fdinfo(fdinfo: &str) -> Option<Self> {
        Some(Self {
            mnt_id: parse_fdinfo_mnt_id(fdinfo),
            ino: parse_fdinfo_ino(fdinfo)?,
        })
    }
}

/// Number of open fds of `pid`; 0 if unreadable.
pub fn count_fds(pid: i32) -> usize {
    Process::new(pid)
        .and_then(|proc| proc.fd_count())
        .unwrap_or(0)
}

/// Distinct target inodes of `pid`'s open fds; see `count_process_unique_inodes`.
pub fn count_unique_inodes(pid: i32, max_reads: usize) -> UniqueInodes {
    match Process::new(pid) {
        Ok(proc) => count_process_unique_inodes(&proc, max_reads),
        Err(_) => UniqueInodes::Unavailable,
    }
}

/// Distinct target files of `proc`'s open fds, from its fdinfo directory. Only procfs
/// is read: following the fd links (fs::metadata) would stat the target, which can
/// hang on a stuck NFS/Lustre mount. Everything is read relative to the process's
/// procfs handle, never by /proc/<pid> path, so a reused pid can't be counted instead.
/// At most `max_reads` fdinfo files are read. Identities include the mount ID because
/// inode numbers alone collide across filesystems.
pub fn count_process_unique_inodes(proc: &Process, max_reads: usize) -> UniqueInodes {
    let Ok(dir) = proc.open_relative("fdinfo") else {
        return UniqueInodes::Unavailable;
    };
    // list the directory through the fd just opened (it stays this process's)
    let Ok(dir_entries) = std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())) else {
        return UniqueInodes::Unavailable;
    };
    let mut unique_inodes = HashSet::new();
    let mut reads = 0;
    let mut truncated = false;
    let mut saw_ino = false;
    let mut info = String::new();
    for entry in dir_entries.flatten() {
        if reads == max_reads {
            truncated = true;
            break;
        }
        reads += 1;
        let name = entry.file_name();
        info.clear();
        if proc
            .open_relative(std::path::Path::new("fdinfo").join(&name))
            .ok()
            .and_then(|mut file| file.read_to_string(&mut info).ok())
            .is_some()
            && let Some(inode) = FdinfoInode::from_fdinfo(&info)
        {
            saw_ino = true;
            unique_inodes.insert(inode);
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

/// Shortest time an io scan may run before it's treated as stalled.
pub const IO_SCAN_WATCHDOG_MIN: Duration = Duration::from_secs(30);

/// How long an io scan may run, for a poll period of `poll`, before it's treated as
/// stalled: one poll period, but at least `IO_SCAN_WATCHDOG_MIN`.
pub fn io_scan_watchdog(poll: Duration) -> Duration {
    poll.max(IO_SCAN_WATCHDOG_MIN)
}

type IoScan = JoinHandle<(IoMonitorState, Vec<IoEntry>)>;

/// The io monitor's state between polls: the inode cache, or while a scan has stalled,
/// that scan (which holds the cache until it finishes).
pub struct IoMonitor {
    state: Option<IoMonitorState>,
    stalled: Option<IoScan>,
    watchdog: Duration,
}

impl IoMonitor {
    /// A monitor polling every `poll`.
    pub fn new(poll: Duration) -> Self {
        Self::with_watchdog(io_scan_watchdog(poll))
    }

    /// A monitor whose scans are treated as stalled after `watchdog`.
    pub fn with_watchdog(watchdog: Duration) -> Self {
        IoMonitor {
            state: Some(IoMonitorState::default()),
            stalled: None,
            watchdog,
        }
    }

    /// The inode cache, unless a stalled scan holds it.
    pub fn state(&self) -> Option<&IoMonitorState> {
        self.state.as_ref()
    }

    /// Whether a scan overran the watchdog and hasn't finished yet.
    pub fn is_stalled(&self) -> bool {
        self.stalled.is_some()
    }
}

/// Scan the target processes' I/O counters and fds (blocking procfs work).
fn scan_io(
    pid_list: Option<&[u32]>,
    verbose: bool,
    debug: bool,
    seq: u64,
    state: &mut IoMonitorState,
) -> Vec<IoEntry> {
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
    let listed = for_each_target_process(pid_list, |_, proc| {
        let (Ok(stat), Ok(io)) = (proc.stat(), proc.io()) else {
            return;
        };
        if pid_list.is_none() && stat_is_kernel_thread(&stat) {
            return;
        }
        let key = ProcKey::from_stat(&stat);
        let counters = [io.syscr, io.syscw, io.read_bytes, io.write_bytes];
        let fd_count = proc.fd_count().unwrap_or(0);
        if !io_entry_is_reported(counters, fd_count) {
            return;
        }
        live.insert(key);
        let unique_inodes = state.inodes(key, fd_count, seq, || {
            count_process_unique_inodes(&proc, MAX_FDINFO_READS)
        });
        drop(proc);

        // Retrieve parent process info only if verbose flag is set
        let (ppid, parent_comm) = if verbose {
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
        let (uid, username, proc_state) = if verbose {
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
            state: proc_state,
            read_count: io.syscr,
            write_count: io.syscw,
            read_bytes: io.read_bytes,
            write_bytes: io.write_bytes,
            open_fds: fd_count,
            unique_inodes,
        });
    });
    if let Err(e) = &listed
        && debug
    {
        eprintln!("Error reading processes: {}", e);
    }
    // Processes skipped this poll (or unreadable) just lose their cached count.
    state.finish_scan(listed.ok().map(|_| &live), tracking_cap());

    entries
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
    pid_list: &Option<Vec<u32>>,
    monitor: &mut IoMonitor,
) -> Result<(), Box<dyn std::error::Error>> {
    // a stalled scan still running: skip this poll rather than start another one
    if let Some(stalled) = monitor.stalled.take() {
        if !stalled.is_finished() {
            monitor.stalled = Some(stalled);
            log::debug!("io scan still stalled, skipping this poll");
            return Ok(());
        }
        // its results are out of date; keep only the cache
        monitor.state = Some(match stalled.await {
            Ok((state, _)) => state,
            Err(_) => IoMonitorState::default(),
        });
        log::info!("stalled io scan finished, io polls resume");
    }

    let (needs_plain, needs_json) = output_needs(*http, *syslog, *json_output, *debug);
    let scan_start = std::time::Instant::now();
    let seq = next_poll_seq();

    // Gather all procfs data off the async executor so the reporting loop below only
    // does formatting/output work.
    let mut state = monitor.state.take().unwrap_or_default();
    let scan_pids = pid_list.clone();
    let (scan_verbose, scan_debug) = (*verbose, *debug);
    let mut scan: IoScan = tokio::task::spawn_blocking(move || {
        let entries = scan_io(
            scan_pids.as_deref(),
            scan_verbose,
            scan_debug,
            seq,
            &mut state,
        );
        (state, entries)
    });
    let entries = match tokio::time::timeout(monitor.watchdog, &mut scan).await {
        Ok(Ok((state, entries))) => {
            monitor.state = Some(state);
            entries
        }
        Ok(Err(e)) => {
            monitor.state = Some(IoMonitorState::default());
            return Err(format!("io scan failed: {e}").into());
        }
        Err(_) => {
            log::warn!(
                "io scan stalled: still running after {:?} (a hung /proc read?); io polls are skipped until it finishes",
                monitor.watchdog
            );
            monitor.stalled = Some(scan);
            return Ok(());
        }
    };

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

    output_report(
        http,
        syslog,
        hostname,
        syslog_address,
        http_url,
        json_output,
        &plain_string,
        &json_string,
        debug_mode,
    )
    .await;
}
