use std::{
    collections::{HashMap, HashSet},
    hash::Hash,
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use procfs::process::{Stat, all_processes};
use reqwest::Client;

use crate::helpers::{
    cached_parent_comm, debug_scan_summary, format_owner, format_state, format_state_prose,
    get_process_uid, json_quoted, output_message, output_needs, resolve_username,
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

/// The most recently issued sequence number, without advancing it. Used to stamp
/// entries created between polls (e.g. by ring-buffer consumers).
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
    /// Record this poll's counters for `key` and return the per-interval deltas.
    pub fn observe(&mut self, key: ProcKey, majflt: u64, cmajflt: u64, seq: u64) -> (u64, u64) {
        let prev = self.prev.get(&key).map(|b| (b.majflt, b.cmajflt));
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
    client: &Client,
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
        let pid_set: Option<HashSet<u32>> =
            pid_filter.as_ref().map(|p| p.iter().copied().collect());

        let mut guard = lock_state(&FAULT_STATE);
        let fault_state = guard.get_or_insert_with(FaultMonitorState::default);
        let seq = next_poll_seq();

        // A failed /proc listing leaves the baselines untouched: pruning against an
        // empty live set would wipe them and re-alert on every process's cumulative
        // count next poll.
        let mut scanned_live: Option<HashSet<ProcKey>> = None;
        if let Ok(procs) = all_processes() {
            let mut live: HashSet<ProcKey> = HashSet::new();
            for proc_res in procs.flatten() {
                let Ok(stat) = proc_res.stat() else {
                    continue;
                };
                if let Some(pids) = &pid_set
                    && !pids.contains(&(stat.pid as u32))
                {
                    continue;
                }

                // Threshold applies to faults since the previous poll, not to the
                // cumulative counters, which never decrease and so would re-alert every
                // poll forever once crossed.
                let key = ProcKey::from_stat(&stat);
                live.insert(key);
                let (majflt_delta, cmajflt_delta) =
                    fault_state.observe(key, stat.majflt, stat.cmajflt, seq);
                if majflt_delta <= maj_fault_threshold && cmajflt_delta <= maj_fault_threshold {
                    continue;
                }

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
                    majflt: stat.majflt,
                    cmajflt: stat.cmajflt,
                });
            }
            scanned_live = Some(live);
        }
        fault_state.finish_scan(scanned_live.as_ref(), tracking_cap());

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

        output_message(
            http,
            syslog,
            hostname,
            syslog_address,
            global_url,
            use_json,
            &plain_string,
            &json_string,
            client,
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
    - RSS (pages): Resident Set Size but in 4KB pages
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
    client: &Client,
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
        let pid_set: Option<HashSet<u32>> =
            pid_filter.as_ref().map(|p| p.iter().copied().collect());

        if let Ok(procs) = all_processes() {
            for proc_res in procs.flatten() {
                if let Ok(stat) = proc_res.stat()
                    && let Ok(statm) = proc_res.statm()
                {
                    if let Some(pids) = &pid_set
                        && !pids.contains(&(stat.pid as u32))
                    {
                        continue;
                    }

                    let status = proc_res.status().ok();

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
                }
            }
        }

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

        output_message(
            http,
            syslog,
            hostname,
            syslog_address,
            global_url,
            use_json,
            &plain_string,
            &json_string,
            client,
            debug,
        )
        .await;
    }
}
