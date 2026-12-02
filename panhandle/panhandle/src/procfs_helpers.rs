use std::{
    collections::{HashMap, HashSet},
    hash::Hash,
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use procfs::process::{Process, Stat};

use crate::helpers::{
    cached_parent_comm, debug_scan_summary, format_owner, format_state, format_state_prose,
    get_process_uid, json_quoted, output_needs, output_report, resolve_username,
};

/// Identity of a process that survives PID reuse: the kernel never hands out the same
/// (pid, starttime) pair twice during one boot, while a bare pid gets recycled. Per-process
/// history keyed by this can't be inherited by an unrelated process that reuses the pid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProcKey {
    pub pid: u32,
    /// Field 22 of /proc/<pid>/stat, in clock ticks since boot.
    pub starttime: u64,
}

impl ProcKey {
    pub fn new(pid: u32, starttime: u64) -> Self {
        ProcKey { pid, starttime }
    }

    pub fn from_stat(stat: &Stat) -> Self {
        ProcKey::new(stat.pid as u32, stat.starttime)
    }
}

static POLL_SEQ: AtomicU64 = AtomicU64::new(1);

/// Monotonic, process-wide sequence number. Each monitor poll takes a new value and
/// stamps the entries it sees with it, so "oldest-seen" eviction is well-defined.
pub fn next_poll_seq() -> u64 {
    POLL_SEQ.fetch_add(1, Ordering::Relaxed)
}

/// The sequence number the next `next_poll_seq` call will return (one past the most
/// recently issued one), without advancing it. Used to stamp entries created between
/// polls (e.g. by ring-buffer consumers): they rank as newer than everything the last
/// poll saw.
pub fn current_poll_seq() -> u64 {
    POLL_SEQ.load(Ordering::Relaxed)
}

/// Cap used when /proc/sys/kernel/pid_max can't be read.
pub const DEFAULT_TRACKING_CAP: usize = 65_536;
/// Upper limit on the cap, so a huge pid_max (4M on many modern distros) can't let a
/// pruning bug grow a map to millions of entries.
pub const MAX_TRACKING_CAP: usize = 1 << 20;

/// Hard cap on any per-process tracking map: 2x pid_max (there can never be more live
/// processes than pids, so this only kicks in if pruning failed to keep up), clamped to
/// [DEFAULT_TRACKING_CAP, MAX_TRACKING_CAP].
pub fn tracking_cap_for(pid_max: Option<usize>) -> usize {
    match pid_max {
        Some(max) => max
            .saturating_mul(2)
            .clamp(DEFAULT_TRACKING_CAP, MAX_TRACKING_CAP),
        None => DEFAULT_TRACKING_CAP,
    }
}

/// `tracking_cap_for` this host's pid_max, read once.
pub fn tracking_cap() -> usize {
    static CAP: OnceLock<usize> = OnceLock::new();
    *CAP.get_or_init(|| {
        let pid_max = std::fs::read_to_string("/proc/sys/kernel/pid_max")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok());
        tracking_cap_for(pid_max)
    })
}

/// Safety net for per-process maps: if `map` holds more than `cap` entries, evict the
/// least-recently-seen ones (lowest `last_seen`) down to 90% of `cap`, so a sustained
/// overflow costs one O(n log n) pass per 10% of churn rather than one per insert.
/// Returns how many entries were evicted.
pub fn enforce_cap<K, V>(
    map: &mut HashMap<K, V>,
    cap: usize,
    last_seen: impl Fn(&K, &V) -> u64,
) -> usize
where
    K: Clone + Eq + Hash,
{
    if map.len() <= cap {
        return 0;
    }
    let target = cap - cap / 10;
    let mut by_age: Vec<(u64, K)> = map
        .iter()
        .map(|(k, v)| (last_seen(k, v), k.clone()))
        .collect();
    by_age.sort_unstable_by_key(|(seen, _)| *seen);
    let evict = map.len() - target;
    for (_, key) in by_age.into_iter().take(evict) {
        map.remove(&key);
    }
    evict
}

/// PF_KTHREAD in the flags field of /proc/<pid>/stat.
pub const PF_KTHREAD: u32 = 0x0020_0000;

/// Kernel threads (kthreadd, pid 2, and everything it spawns) have no user activity to
/// report; the per-process monitors skip them unless they're listed in --pid-list.
pub fn is_kernel_thread(pid: i32, ppid: i32, flags: u32) -> bool {
    flags & PF_KTHREAD != 0 || pid == 2 || ppid == 2
}

pub fn stat_is_kernel_thread(stat: &Stat) -> bool {
    is_kernel_thread(stat.pid, stat.ppid, stat.flags)
}

/// Visit every process in /proc, one at a time. Each `Process` holds an open
/// /proc/<pid> directory fd, so they're opened and dropped one by one rather than
/// collected first (tens of thousands of processes would exhaust the fd limit).
///
/// Returns every pid readdir listed, including ones that couldn't be opened, so a
/// failed open doesn't look like an exited process; an error means /proc couldn't be
/// listed completely and nothing should be pruned.
pub fn for_each_process(mut visit: impl FnMut(u32, Process)) -> std::io::Result<HashSet<u32>> {
    let mut listed = HashSet::new();
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
            .filter(|&pid| pid > 0)
        else {
            continue;
        };
        listed.insert(pid as u32);
        if let Ok(proc) = Process::new(pid) {
            visit(pid as u32, proc);
        }
    }
    Ok(listed)
}

/// Whether /proc/<pid> exists, i.e. the process (or thread group) is still around,
/// even if its files couldn't be read.
pub fn pid_dir_exists(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

/// `for_each_process`, or with a --pid-list only the listed pids (opened directly
/// instead of scanning all of /proc). With a filter, the returned set is the filter.
pub fn for_each_target_process(
    pid_filter: Option<&[u32]>,
    mut visit: impl FnMut(u32, Process),
) -> std::io::Result<HashSet<u32>> {
    match pid_filter {
        Some(pids) => {
            for &pid in pids {
                if let Ok(pid_i32) = i32::try_from(pid)
                    && let Ok(proc) = Process::new(pid_i32)
                {
                    visit(pid, proc);
                }
            }
            Ok(pids.iter().copied().collect())
        }
        None => for_each_process(visit),
    }
}

/// Raise the soft RLIMIT_NOFILE to the hard limit (capped at fs.nr_open): the /proc
/// scans and output connections need more than the usual 1024 on a busy node. Returns
/// the (old, new) soft limit.
pub fn raise_nofile_limit() -> std::io::Result<(libc::rlim_t, libc::rlim_t)> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: lim is a valid, writable rlimit
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let old = lim.rlim_cur;
    let nr_open = std::fs::read_to_string("/proc/sys/fs/nr_open")
        .ok()
        .and_then(|s| s.trim().parse::<libc::rlim_t>().ok())
        .unwrap_or(lim.rlim_max);
    let target = lim.rlim_max.min(nr_open);
    if target <= old {
        return Ok((old, old));
    }
    lim.rlim_cur = target;
    // SAFETY: lim is a valid rlimit with rlim_cur <= rlim_max
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((old, target))
}

/// Seconds since boot as clock ticks, the unit of /proc/<pid>/stat's starttime.
pub fn uptime_ticks() -> Option<u64> {
    use procfs::Current;
    let uptime = procfs::Uptime::current().ok()?;
    Some((uptime.uptime * procfs::ticks_per_second() as f64) as u64)
}

/// Lock a module-level monitor state slot, recovering from poisoning (a panic in one
/// poll shouldn't disable the monitor for the rest of the daemon's life). Callers lock
/// it only inside `block_in_place`, never across an `.await`.
pub fn lock_state<S>(slot: &Mutex<S>) -> std::sync::MutexGuard<'_, S> {
    slot.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Majflt/cmajflt seen at a process's previous poll.
#[derive(Clone, Copy, Debug)]
pub struct FaultBaseline {
    pub majflt: u64,
    pub cmajflt: u64,
    pub last_seen: u64,
}

/// Long-lived state for the major-fault monitor.
///
/// `prev` holds one entry per tracked (pid, starttime). Bound: entries for processes that
/// weren't seen are pruned after every successful /proc scan (not after a failed one),
/// and `enforce_cap(tracking_cap())` evicts the least-recently-seen entries as a safety net.
#[derive(Default)]
pub struct FaultMonitorState {
    pub prev: HashMap<ProcKey, FaultBaseline>,
    /// Uptime (clock ticks) at the start of the previous and current poll. A process
    /// first seen this poll whose starttime is at or after `prev_poll_ticks` started
    /// during the interval, so its lifetime counts are its interval counts; any other
    /// first sighting (including everything on the first poll) only records a baseline.
    pub prev_poll_ticks: Option<u64>,
    pub poll_ticks: Option<u64>,
}

/// Faults since the previous observation. With no previous observation the baseline is
/// process start, so the cumulative counters are the delta. Counters that went
/// backwards (shouldn't happen) give 0 instead of underflowing.
pub fn fault_deltas(prev: Option<(u64, u64)>, majflt: u64, cmajflt: u64) -> (u64, u64) {
    match prev {
        Some((pm, pc)) => (majflt.saturating_sub(pm), cmajflt.saturating_sub(pc)),
        None => (majflt, cmajflt),
    }
}

impl FaultMonitorState {
    /// Mark the start of a poll at `now_ticks` (uptime in clock ticks).
    pub fn begin_poll(&mut self, now_ticks: Option<u64>) {
        self.prev_poll_ticks = self.poll_ticks;
        self.poll_ticks = now_ticks;
    }

    /// Record this poll's counters for `key` and return the per-interval deltas. A
    /// process seen for the first time gives (0, 0) unless it started since the
    /// previous poll (see `prev_poll_ticks`).
    pub fn observe(&mut self, key: ProcKey, majflt: u64, cmajflt: u64, seq: u64) -> (u64, u64) {
        let prev = match self.prev.get(&key) {
            Some(b) => Some((b.majflt, b.cmajflt)),
            None if self
                .prev_poll_ticks
                .is_some_and(|since| key.starttime >= since) =>
            {
                None
            }
            None => Some((majflt, cmajflt)),
        };
        self.prev.insert(
            key,
            FaultBaseline {
                majflt,
                cmajflt,
                last_seen: seq,
            },
        );
        fault_deltas(prev, majflt, cmajflt)
    }

    /// Drop baselines for processes not in `live`. Call only after a successful scan.
    pub fn prune(&mut self, live: &HashSet<ProcKey>) {
        self.prev.retain(|key, _| live.contains(key));
    }

    pub fn enforce_cap(&mut self, cap: usize) -> usize {
        enforce_cap(&mut self.prev, cap, |_, b| b.last_seen)
    }

    /// End-of-poll maintenance. `live` is `None` when the /proc scan failed, in which
    /// case nothing is pruned (only the cap is enforced).
    pub fn finish_scan(&mut self, live: Option<&HashSet<ProcKey>>, cap: usize) {
        if let Some(live) = live {
            self.prune(live);
        }
        self.enforce_cap(cap);
    }
}

static FAULT_STATE: Mutex<Option<FaultMonitorState>> = Mutex::new(None);

// Fully-owned per-PID data gathered during the blocking scan phase, so the reporting
// loop afterward only needs to do async formatting/output work.
struct MajorFaultEntry {
    pid: i32,
    comm: String,
    ppid: Option<u32>,
    parent_comm: Option<String>,
    uid: Option<u32>,
    username: Option<String>,
    state: Option<char>,
    majflt: u64,
    cmajflt: u64,
}

/*
    Method to check if processes or their children have memory faults greater than a certain threshold.
    Takes the desired threshold (integer, u64) and the desired output formatting (json, boolean) as input parameters.
*/
pub async fn get_major_faults(
    maj_fault_threshold: u64,
    use_json: &bool,
    http: &bool,
    syslog: &bool,
    verbose: &bool,
    hostname: &Arc<String>,
    global_url: &Arc<String>,
    syslog_address: &Arc<String>,
    debug: &bool,
    pid_filter: &Option<Vec<u32>>,
) {
    let (needs_plain, needs_json) = output_needs(*http, *syslog, *use_json, *debug);
    let scan_start = std::time::Instant::now();

    // Gather all procfs data up front (off the async executor) so the reporting loop
    // below only does formatting/output work.
    let entries: Vec<MajorFaultEntry> = tokio::task::block_in_place(|| {
        let mut entries = Vec::new();
        // Cache of uid -> username, scoped to this single poll, so N processes owned by
        // the same user (the common case) cost one username lookup instead of N when
        // --verbose is set -- this can hit network-backed NSS (LDAP). Dropped at the end
        // of the poll, so bounded by the number of distinct uids on the host.
        let mut username_cache: HashMap<u32, String> = HashMap::new();
        // Cache of ppid -> parent comm, scoped to this single poll, so N processes
        // sharing the same parent (common: many children of one shell/container-init)
        // cost one /proc/<ppid>/stat read instead of N when --verbose is set. Dropped at
        // the end of the poll.
        let mut parent_comm_cache: HashMap<u32, String> = HashMap::new();
        // (stat, majflt delta, cmajflt delta) of processes over the threshold
        let mut over: Vec<(Stat, u64, u64)> = Vec::new();
        {
            let mut guard = lock_state(&FAULT_STATE);
            let fault_state = guard.get_or_insert_with(FaultMonitorState::default);
            let seq = next_poll_seq();
            fault_state.begin_poll(uptime_ticks());

            let mut live: HashSet<ProcKey> = HashSet::new();
            let mut read_pids: HashSet<u32> = HashSet::new();
            let listed = for_each_target_process(pid_filter.as_deref(), |pid, proc| {
                let Ok(stat) = proc.stat() else {
                    return;
                };
                drop(proc);
                if pid_filter.is_none() && stat_is_kernel_thread(&stat) {
                    return;
                }
                // Threshold applies to faults since the previous poll, not to the
                // cumulative counters, which never decrease and so would re-alert every
                // poll forever once crossed.
                let key = ProcKey::from_stat(&stat);
                live.insert(key);
                read_pids.insert(pid);
                let (majflt_delta, cmajflt_delta) =
                    fault_state.observe(key, stat.majflt, stat.cmajflt, seq);
                if majflt_delta > maj_fault_threshold || cmajflt_delta > maj_fault_threshold {
                    over.push((stat, majflt_delta, cmajflt_delta));
                }
            });
            // A failed /proc listing leaves the baselines untouched, and so does a pid
            // that was listed but couldn't be read this poll. With a --pid-list the
            // "listed" set is the filter itself, so a listed pid whose process is gone
            // (no /proc/<pid>) loses its baseline instead of keeping it forever.
            let scanned_live = listed.ok().map(|listed| {
                live.extend(
                    fault_state
                        .prev
                        .keys()
                        .filter(|k| {
                            listed.contains(&k.pid)
                                && !read_pids.contains(&k.pid)
                                && (pid_filter.is_none() || pid_dir_exists(k.pid))
                        })
                        .copied(),
                );
                live
            });
            fault_state.finish_scan(scanned_live.as_ref(), tracking_cap());
        }

        // Owner lookups (possibly network-backed NSS) run after FAULT_STATE is released.
        for (stat, majflt, cmajflt) in over {
            // Retrieve parent process info only if verbose flag is set
            let (ppid, parent_comm) = if *verbose {
                let parent_pid = stat.ppid as u32;
                let parent_name = cached_parent_comm(&mut parent_comm_cache, parent_pid);
                (Some(parent_pid), Some(parent_name))
            } else {
                (None, None)
            };

            // Retrieve owner info only if verbose flag is set
            let (uid, username, state) = if *verbose {
                let (uid, username) = match get_process_uid(stat.pid as u32) {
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

            entries.push(MajorFaultEntry {
                pid: stat.pid,
                comm: stat.comm,
                ppid,
                parent_comm,
                uid,
                username,
                state,
                majflt,
                cmajflt,
            });
        }

        entries
    });

    if *debug {
        let summary = format!("{} processes over threshold, scanned", entries.len());
        debug_scan_summary(
            "memory-faults",
            pid_filter,
            entries.len(),
            &summary,
            scan_start,
        );
    }

    for entry in entries {
        let plain_string = if needs_plain {
            format_faults_prose(
                *verbose,
                entry.pid,
                &entry.comm,
                entry.ppid,
                entry.parent_comm.as_deref(),
                entry.uid,
                entry.username.as_deref(),
                entry.state,
                entry.majflt,
                entry.cmajflt,
            )
        } else {
            String::new()
        };
        let json_string = if needs_json {
            format_faults_json(
                *verbose,
                entry.pid,
                &entry.comm,
                entry.ppid,
                entry.parent_comm.as_deref(),
                entry.uid,
                entry.username.as_deref(),
                entry.state,
                entry.majflt,
                entry.cmajflt,
            )
        } else {
            String::new()
        };

        output_report(
            http,
            syslog,
            hostname,
            syslog_address,
            global_url,
            use_json,
            &plain_string,
            &json_string,
            debug,
        )
        .await;
    }
}

// Fully-owned per-PID data gathered during the blocking scan phase, so the reporting
// loop afterward only needs to do async formatting/output work.
struct MemoryUsageEntry {
    pid: i32,
    comm: String,
    ppid: Option<u32>,
    parent_comm: Option<String>,
    uid: Option<u32>,
    username: Option<String>,
    state: Option<char>,
    rss_mb: u64,
    rss_pages: u64,
    vm_hwm_mb: u64,
    vsize_mb: u64,
    shared_mb: u64,
    data_mb: u64,
}

/// Plain-text rendering of a major-faults entry. `verbose` includes parent/owner/state
/// fields; the compact form keeps just PID/comm plus the fault counts.
pub fn format_faults_prose(
    verbose: bool,
    pid: i32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
    uid: Option<u32>,
    username: Option<&str>,
    state: Option<char>,
    majflt: u64,
    cmajflt: u64,
) -> String {
    if verbose {
        let ppid_val = ppid.unwrap_or(0);
        let parent_comm_val = parent_comm.unwrap_or("unknown");
        let (uid_val, username_val) = format_owner(uid, username);
        let state_prose = format_state_prose(state);
        format!(
            "Type: fault, PID: {}, Comm: {}, Parent PID: {}, Parent Comm: {}, User ID: {}, User: {}, State: {}, Major Faults: {}, Child Major Faults: {}",
            pid,
            comm,
            ppid_val,
            parent_comm_val,
            uid_val,
            username_val,
            state_prose,
            majflt,
            cmajflt
        )
    } else {
        format!(
            "Type: fault, PID: {}, Comm: {}, Major Faults: {}, Child Major Faults: {}",
            pid, comm, majflt, cmajflt
        )
    }
}

/// JSON rendering of a major-faults entry, mirroring `format_faults_prose`. `verbose`
/// includes parent/owner/state fields; the compact form keeps just PID/comm plus the
/// fault counts. All string fields are escaped via `json_quoted` so the document is
/// always valid JSON even if a comm or username contains quotes or control characters.
pub fn format_faults_json(
    verbose: bool,
    pid: i32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
    uid: Option<u32>,
    username: Option<&str>,
    state: Option<char>,
    majflt: u64,
    cmajflt: u64,
) -> String {
    if verbose {
        let ppid_val = ppid.unwrap_or(0);
        let parent_comm_val = parent_comm.unwrap_or("unknown");
        let (uid_val, username_val) = format_owner(uid, username);
        let state_val = format_state(state);
        format!(
            "{{\"Type\": \"fault\", \"PID\": {}, \"Comm\": {}, \"PPID\": {}, \"Parent_Comm\": {}, \"UID\": {}, \"Username\": {}, \"State\": {}, \"Maj_Faults\": {}, \"Child_Maj_Faults\": {}}}",
            pid,
            json_quoted(comm),
            ppid_val,
            json_quoted(parent_comm_val),
            json_quoted(&uid_val),
            json_quoted(&username_val),
            json_quoted(&state_val),
            majflt,
            cmajflt
        )
    } else {
        format!(
            "{{\"Type\": \"fault\", \"PID\": {}, \"Comm\": {}, \"Maj_Faults\": {}, \"Child_Maj_Faults\": {}}}",
            pid,
            json_quoted(comm),
            majflt,
            cmajflt
        )
    }
}

/// Plain-text rendering of a memory-usage entry. `verbose` includes parent/owner/state
/// fields; the compact form keeps just PID/comm plus the memory sizes.
pub fn format_mem_prose(
    verbose: bool,
    pid: i32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
    uid: Option<u32>,
    username: Option<&str>,
    state: Option<char>,
    rss_mb: u64,
    rss_pages: u64,
    vm_hwm_mb: u64,
    vsize_mb: u64,
    shared_mb: u64,
    data_mb: u64,
) -> String {
    if verbose {
        let ppid_val = ppid.unwrap_or(0);
        let parent_comm_val = parent_comm.unwrap_or("unknown");
        let (uid_val, username_val) = format_owner(uid, username);
        let state_prose = format_state_prose(state);
        format!(
            "Type: mem, PID: {}, Comm: {}, Parent PID: {}, Parent Comm: {}, User ID: {}, User: {}, State: {}, RSS: {} MB ({} pages), Peak RSS: {} MB, Virtual Size: {} MB, Shared: {} MB, Data + Stack: {} MB",
            pid,
            comm,
            ppid_val,
            parent_comm_val,
            uid_val,
            username_val,
            state_prose,
            rss_mb,
            rss_pages,
            vm_hwm_mb,
            vsize_mb,
            shared_mb,
            data_mb
        )
    } else {
        format!(
            "Type: mem, PID: {}, Comm: {}, RSS: {} MB ({} pages), Peak RSS: {} MB, Virtual Size: {} MB, Shared: {} MB, Data + Stack: {} MB",
            pid, comm, rss_mb, rss_pages, vm_hwm_mb, vsize_mb, shared_mb, data_mb
        )
    }
}

/// JSON rendering of a memory-usage entry, mirroring `format_mem_prose`. `verbose`
/// includes parent/owner/state fields; the compact form keeps just PID/comm plus the
/// memory sizes. All string fields are escaped via `json_quoted` so the document is
/// always valid JSON even if a comm or username contains quotes or control characters.
pub fn format_mem_json(
    verbose: bool,
    pid: i32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
    uid: Option<u32>,
    username: Option<&str>,
    state: Option<char>,
    rss_mb: u64,
    rss_pages: u64,
    vm_hwm_mb: u64,
    vsize_mb: u64,
    shared_mb: u64,
    data_mb: u64,
) -> String {
    if verbose {
        let ppid_val = ppid.unwrap_or(0);
        let parent_comm_val = parent_comm.unwrap_or("unknown");
        let (uid_val, username_val) = format_owner(uid, username);
        let state_val = format_state(state);
        format!(
            "{{\"Type\": \"mem\", \"PID\": {}, \"Comm\": {}, \"PPID\": {}, \"Parent_Comm\": {}, \"UID\": {}, \"Username\": {}, \"State\": {}, \"RSS_MB\": {}, \"RSS_Pages\": {}, \"Peak_RSS_MB\": {}, \"VSize_MB\": {}, \"Shared_MB\": {}, \"Data_Stack_Size_MB\": {}}}",
            pid,
            json_quoted(comm),
            ppid_val,
            json_quoted(parent_comm_val),
            json_quoted(&uid_val),
            json_quoted(&username_val),
            json_quoted(&state_val),
            rss_mb,
            rss_pages,
            vm_hwm_mb,
            vsize_mb,
            shared_mb,
            data_mb
        )
    } else {
        format!(
            "{{\"Type\": \"mem\", \"PID\": {}, \"Comm\": {}, \"RSS_MB\": {}, \"RSS_Pages\": {}, \"Peak_RSS_MB\": {}, \"VSize_MB\": {}, \"Shared_MB\": {}, \"Data_Stack_Size_MB\": {}}}",
            pid,
            json_quoted(comm),
            rss_mb,
            rss_pages,
            vm_hwm_mb,
            vsize_mb,
            shared_mb,
            data_mb
        )
    }
}

/*
    Method to get memory usage information for all processes.

    Outputs:
    - PID
    - Comm: Command name
    - PPID (if verbose)
    - Parent_Comm (if verbose)
    - RSS (MB): Resident Set Size in megabytes
    - RSS (pages): Resident Set Size in the kernel's native pages (4 KiB on x86_64, may be 16/64 KiB on arm64)
    - Peak RSS (MB): maximum physical RAM the process has used since it started
    - VSize (MB): total virtual address space
    - Shared (MB): Shared memory pages
    - Data+Stack (MB): Data + stack size: size of process heap and stack regions (excludes code/text segment)
    Takes the desired output formatting (json, boolean) and pid filter as input parameters.
*/
pub async fn get_all_memory_usage(
    use_json: &bool,
    http: &bool,
    syslog: &bool,
    verbose: &bool,
    hostname: &Arc<String>,
    global_url: &Arc<String>,
    syslog_address: &Arc<String>,
    debug: &bool,
    pid_filter: &Option<Vec<u32>>,
) {
    let (needs_plain, needs_json) = output_needs(*http, *syslog, *use_json, *debug);
    let scan_start = std::time::Instant::now();

    // Gather all procfs data up front (off the async executor) so the reporting loop
    // below only does formatting/output work.
    let entries: Vec<MemoryUsageEntry> = tokio::task::block_in_place(|| {
        let mut entries = Vec::new();
        // Cache of uid -> username, scoped to this single poll, so N processes owned by
        // the same user cost one username lookup instead of N when --verbose is set --
        // this can hit network-backed NSS (LDAP).
        let mut username_cache: HashMap<u32, String> = HashMap::new();
        // Cache of ppid -> parent comm, scoped to this single poll, so N processes
        // sharing the same parent (common: many children of one shell/container-init)
        // cost one /proc/<ppid>/stat read instead of N when --verbose is set.
        let mut parent_comm_cache: HashMap<u32, String> = HashMap::new();
        // statm reports shared/data in page counts, not bytes -- unlike vm_rss/vm_hwm
        // (already KB, from /proc/<pid>/status) and stat.vsize (already bytes), so this
        // is the one conversion that actually depends on the system's page size. Query
        // it once per poll cycle rather than hardcoding 4 (KB per page), which is wrong
        // on architectures using 16K/64K pages (e.g. some aarch64 configurations).
        let page_size_kb = procfs::page_size() / 1024;

        let _ = for_each_target_process(pid_filter.as_deref(), |_, proc_res| {
            let (Ok(stat), Ok(statm)) = (proc_res.stat(), proc_res.statm()) else {
                return;
            };
            if pid_filter.is_none() && stat_is_kernel_thread(&stat) {
                return;
            }
            let status = proc_res.status().ok();
            drop(proc_res);

            let vm_hwm = status.as_ref().and_then(|s| s.vmhwm);
            let vm_rss = status.as_ref().and_then(|s| s.vmrss);

            let rss_mb = vm_rss.unwrap_or(0) / 1024;
            let vsize_mb = stat.vsize / (1024 * 1024);
            let vm_hwm_mb = vm_hwm.unwrap_or(0) / 1024;
            let shared_mb = (statm.shared * page_size_kb) / 1024;
            let data_mb = (statm.data * page_size_kb) / 1024;
            let rss_pages = stat.rss;

            // Retrieve parent process info only if verbose flag is set
            let (ppid, parent_comm) = if *verbose {
                let parent_pid = stat.ppid as u32;
                let parent_name = cached_parent_comm(&mut parent_comm_cache, parent_pid);
                (Some(parent_pid), Some(parent_name))
            } else {
                (None, None)
            };

            // Owner info only if verbose flag is set. The real UID is already
            // available for free here since `status` was fetched above for
            // vm_hwm/vm_rss regardless of verbosity -- only the username
            // resolution (which can hit network-backed NSS) is gated.
            let (uid, username, state) = if *verbose {
                let uid = status.as_ref().map(|s| s.ruid);
                let username = uid.map(|uid| {
                    username_cache
                        .entry(uid)
                        .or_insert_with(|| resolve_username(uid))
                        .clone()
                });
                (uid, username, Some(stat.state))
            } else {
                (None, None, None)
            };

            entries.push(MemoryUsageEntry {
                pid: stat.pid,
                comm: stat.comm,
                ppid,
                parent_comm,
                uid,
                username,
                state,
                rss_mb,
                rss_pages,
                vm_hwm_mb,
                vsize_mb,
                shared_mb,
                data_mb,
            });
        });

        entries
    });

    if *debug {
        let summary = format!("scanned {} processes", entries.len());
        debug_scan_summary("memory", pid_filter, entries.len(), &summary, scan_start);
    }

    for entry in entries {
        let plain_string = if needs_plain {
            format_mem_prose(
                *verbose,
                entry.pid,
                &entry.comm,
                entry.ppid,
                entry.parent_comm.as_deref(),
                entry.uid,
                entry.username.as_deref(),
                entry.state,
                entry.rss_mb,
                entry.rss_pages,
                entry.vm_hwm_mb,
                entry.vsize_mb,
                entry.shared_mb,
                entry.data_mb,
            )
        } else {
            String::new()
        };
        let json_string = if needs_json {
            format_mem_json(
                *verbose,
                entry.pid,
                &entry.comm,
                entry.ppid,
                entry.parent_comm.as_deref(),
                entry.uid,
                entry.username.as_deref(),
                entry.state,
                entry.rss_mb,
                entry.rss_pages,
                entry.vm_hwm_mb,
                entry.vsize_mb,
                entry.shared_mb,
                entry.data_mb,
            )
        } else {
            String::new()
        };

        output_report(
            http,
            syslog,
            hostname,
            syslog_address,
            global_url,
            use_json,
            &plain_string,
            &json_string,
            debug,
        )
        .await;
    }
}
