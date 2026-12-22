use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use aya::maps::{MapData, RingBuf};
use linux_taskstats::{self, TaskStats, taskstats};
use panhandle_common::NetWaitEvent;
use tokio::io::unix::AsyncFd;

use crate::helpers::*;
use panhandle::procfs_helpers::{
    ProcKey, current_poll_seq, enforce_cap, for_each_target_process, lock_state, next_poll_seq,
    stat_is_kernel_thread, tracking_cap,
};

/// Per-pid network-wait stats accumulated from `NetWaitEvent` deltas read off the
/// `net_wait_events` ring buffer (see `consume_net_wait_ebpf_map` below) - mirrors
/// `monitor_network_usage.rs`'s `SharedNetStats`/`NetStats` pattern, and for the same
/// reason: a kernel-side map updated via get -> mutate -> insert from eBPF isn't
/// atomic across CPUs, so accumulation is done here in userspace instead.
///
/// Bound: one entry per pid with network waits. After every successful /proc scan,
/// entries for pids that no longer exist are pruned (`prune_net_wait`), and the map is
/// capped at `tracking_cap()` entries, least-recently-seen evicted first, both at poll
/// time and on insert from the consumer.
#[derive(Clone, Copy, Default)]
pub struct NetWaitStat {
    pub count: u64,
    pub total_ns: u64,
    /// starttime (field 22 of /proc/<pid>/stat) of the process these totals belong to,
    /// pinned the first time a poll sees the pid. A different starttime later means the
    /// pid was reused, and the totals are reset rather than inherited.
    pub starttime: Option<u64>,
    /// Poll sequence number at which this entry was last seen/updated, for cap eviction.
    pub last_seen: u64,
    /// `count` and `total_ns` when a poll last read this entry. If the pid turns out to
    /// be reused, everything after this snapshot belongs to the new process.
    pub seen_count: u64,
    pub seen_total_ns: u64,
}

impl NetWaitStat {
    /// The pid now belongs to the process started at `starttime`: keep only the waits
    /// recorded since the last poll read the entry (the old process's totals up to
    /// then are subtracted), pinned to the new process.
    pub fn rebase_for_reuse(&mut self, starttime: u64) {
        self.count = self.count.saturating_sub(self.seen_count);
        self.total_ns = self.total_ns.saturating_sub(self.seen_total_ns);
        self.seen_count = 0;
        self.seen_total_ns = 0;
        self.starttime = Some(starttime);
    }
}

pub type SharedNetWaitMap = Arc<Mutex<HashMap<u32, NetWaitStat>>>;

/// Fold a batch of `NetWaitEvent` deltas into the accumulated stats for their pids,
/// taking the lock once. Each event represents exactly one completed wait, so count
/// always increments by one.
pub fn apply_net_wait_events(net_wait: &SharedNetWaitMap, events: &[NetWaitEvent]) {
    if events.is_empty() {
        return;
    }
    let mut map = lock_state(net_wait);
    let seq = current_poll_seq();
    for event in events {
        let entry = map.entry(event.pid).or_default();
        entry.count = entry.count.saturating_add(1);
        entry.total_ns = entry.total_ns.saturating_add(event.elapsed_ns);
        entry.last_seen = seq;
    }
    let cap = tracking_cap();
    if map.len() > cap {
        enforce_cap(&mut map, cap, |_, s| s.last_seen);
    }
}

/// Look up the net-wait totals for a live process, pinning the entry to `key`'s
/// starttime on first sight. If the pid has since been reused, the old process's
/// totals (as of the last poll) are subtracted, so the new process keeps the waits it
/// already had (see `NetWaitStat::rebase_for_reuse`).
pub fn net_wait_for(
    map: &mut HashMap<u32, NetWaitStat>,
    key: ProcKey,
    seq: u64,
) -> (u64, u64) {
    match map.get_mut(&key.pid) {
        Some(stat) => {
            if stat.starttime.is_some_and(|st| st != key.starttime) {
                stat.rebase_for_reuse(key.starttime);
            }
            stat.starttime = Some(key.starttime);
            stat.last_seen = seq;
            stat.seen_count = stat.count;
            stat.seen_total_ns = stat.total_ns;
            (stat.count, stat.total_ns / 1_000_000)
        }
        None => (0, 0),
    }
}

/// What one /proc scan saw, for pruning the net-wait map.
#[derive(Default)]
pub struct BoundsScan {
    /// Every pid the scan listed, including ones whose stat couldn't be read.
    pub listed: HashSet<u32>,
    /// pid -> starttime of every process whose stat was read.
    pub starttimes: HashMap<u32, u64>,
}

/// Drop net-wait totals for processes that exited, and rebase those whose pid was
/// reused (dropping them if nothing is left for the new process). Only pids in
/// `existed` (the map's keys when the scan started) are candidates: a process born
/// mid-scan can have waits recorded after readdir went past its pid, and those must
/// survive until the next scan sees it. Only call after a successful scan.
pub fn prune_net_wait(
    map: &mut HashMap<u32, NetWaitStat>,
    scan: &BoundsScan,
    existed: &HashSet<u32>,
) {
    map.retain(|pid, stat| {
        if !existed.contains(pid) {
            return true;
        }
        match scan.starttimes.get(pid) {
            Some(&starttime) => {
                if stat.starttime.is_some_and(|st| st != starttime) {
                    stat.rebase_for_reuse(starttime);
                    return stat.count > 0;
                }
                true
            }
            None => scan.listed.contains(pid),
        }
    });
}

/// End-of-poll maintenance for the net-wait map. `scan` is `None` when the scan
/// failed, in which case nothing is pruned (only the cap is enforced).
pub fn finish_bounds_scan(
    map: &mut HashMap<u32, NetWaitStat>,
    scan: Option<&BoundsScan>,
    existed: &HashSet<u32>,
    cap: usize,
) {
    if let Some(scan) = scan {
        prune_net_wait(map, scan, existed);
    }
    enforce_cap(map, cap, |_, s| s.last_seen);
}

/// Which delay fields a bound report can fill in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundFields {
    /// taskstats with delay accounting: everything.
    All,
    /// kernel.task_delayacct=0: blkio/swapin/page waits are always 0, so they're shown
    /// as n/a (omitted from JSON). CPU waits and context switches are still reported.
    NoDelayacct,
    /// taskstats unusable on this kernel: only the eBPF network waits.
    NetworkOnly,
}

/// Whether delay accounting is on, from /proc/sys/kernel/task_delayacct. Kernels
/// without the sysctl (before 5.14) always have it on unless booted with nodelayacct.
pub fn read_task_delayacct() -> bool {
    parse_task_delayacct(std::fs::read_to_string("/proc/sys/kernel/task_delayacct").ok())
}

pub fn parse_task_delayacct(contents: Option<String>) -> bool {
    contents.is_none_or(|s| s.trim() != "0")
}

/// Polls after taskstats was found not to work before it's tried again, unless the
/// failure was a panic (a struct layout mismatch with the kernel, which won't change).
pub const TASKSTATS_REPROBE_POLLS: u32 = 10;

/// Long-lived state of the bound monitor, owned by its task.
pub struct BoundMonitorState {
    pub delayacct: bool,
    pub taskstats_disabled: bool,
    /// Set once a poll has made at least one taskstats query.
    pub taskstats_checked: bool,
    /// Set when a query panicked or the struct layout doesn't match: taskstats is never
    /// tried again.
    pub taskstats_permanently_disabled: bool,
    /// While taskstats is disabled (not permanently), polls left until it's retried.
    pub polls_until_reprobe: u32,
}

impl BoundMonitorState {
    /// Reads the delay accounting sysctl, warning once if it's off.
    pub fn new() -> Self {
        let delayacct = read_task_delayacct();
        if !delayacct {
            log::warn!(
                "--bound: delay accounting is off, so block I/O, swap-in and page reclaim waits \
                 are reported as n/a; set kernel.task_delayacct=1 or boot with delayacct to enable them"
            );
        }
        BoundMonitorState {
            delayacct,
            taskstats_disabled: false,
            taskstats_checked: false,
            taskstats_permanently_disabled: false,
            polls_until_reprobe: 0,
        }
    }

    pub fn fields(&self) -> BoundFields {
        if self.taskstats_disabled {
            BoundFields::NetworkOnly
        } else if self.delayacct {
            BoundFields::All
        } else {
            BoundFields::NoDelayacct
        }
    }

    /// Called at the start of each poll: once `TASKSTATS_REPROBE_POLLS` polls have
    /// passed since taskstats was disabled after failing (not after a panic), it is
    /// tried again, and that poll's outcome decides again.
    pub fn begin_poll(&mut self) {
        if !self.taskstats_disabled || self.taskstats_permanently_disabled {
            return;
        }
        if self.polls_until_reprobe > 1 {
            self.polls_until_reprobe -= 1;
            return;
        }
        self.polls_until_reprobe = 0;
        self.taskstats_disabled = false;
        self.taskstats_checked = false;
    }

    /// Record a probing poll's taskstats outcome: if every query failed (`attempts > 0`,
    /// `successes == 0`), report network waits only and try again after
    /// `TASKSTATS_REPROBE_POLLS` polls. Once a probe has succeeded, later polls don't
    /// change anything.
    pub fn finish_taskstats_check(&mut self, attempts: usize, successes: usize) {
        if self.taskstats_checked || attempts == 0 {
            return;
        }
        self.taskstats_checked = true;
        if successes == 0 {
            if !self.taskstats_disabled {
                log::warn!(
                    "--bound: taskstats queries failed, reporting network waits only; retrying in {} polls",
                    TASKSTATS_REPROBE_POLLS
                );
            }
            self.taskstats_disabled = true;
            self.polls_until_reprobe = TASKSTATS_REPROBE_POLLS;
        }
    }

    /// Stop using taskstats for good: a query panicked, or the kernel's struct layout
    /// isn't the one panhandle was built with.
    pub fn disable_taskstats(&mut self, reason: &str) {
        if !self.taskstats_permanently_disabled {
            log::warn!("--bound: {reason}, reporting network waits only");
        }
        self.taskstats_disabled = true;
        self.taskstats_checked = true;
        self.taskstats_permanently_disabled = true;
    }
}

impl Default for BoundMonitorState {
    fn default() -> Self {
        Self::new()
    }
}

/// The one `struct taskstats` version whose fields aren't where every other version has
/// them: v15 inserted each delay's max/min right after its total, and v16 moved them to
/// the end of the struct.
const TASKSTATS_INLINE_MAX_MIN_VERSION: u16 = 15;

/// Whether this binary was built with the v15 layout. linux-taskstats generates its
/// struct from the build host's <linux/taskstats.h>, so this depends on where it was built.
const BUILT_WITH_INLINE_MAX_MIN: bool = std::mem::offset_of!(taskstats, blkio_count)
    != std::mem::offset_of!(taskstats, cpu_delay_total) + std::mem::size_of::<u64>();

/// Whether a reply of kernel taskstats version `version` can be read with a struct that
/// does (`built_inline`) or doesn't have the v15 layout. The other versions only append
/// fields, so they agree on every field panhandle reads.
pub fn taskstats_layout_matches(version: u16, built_inline: bool) -> bool {
    (version == TASKSTATS_INLINE_MAX_MIN_VERSION) == built_inline
}

/// Outcome of one taskstats query.
pub enum TaskstatsQuery {
    Ok(Box<TaskStats>),
    Failed,
    /// The kernel's taskstats version (given) lays the struct out differently from the one
    /// panhandle was built with, so its fields would be misread. Same for every pid.
    LayoutMismatch(u16),
    /// The query panicked. linux-taskstats copies a fixed-size struct out of the reply,
    /// which panics if the running kernel's struct is shorter than the one it was built
    /// against; that happens for every pid, so the caller gives up on taskstats.
    Panicked,
}

pub fn guarded_taskstats_query(
    query: impl FnOnce() -> Result<TaskStats, linux_taskstats::Error>,
) -> TaskstatsQuery {
    match catch_unwind_quietly(query) {
        Ok(Ok(stats)) => {
            // the first field, at the same place in every version
            let version = stats.inner().version;
            if taskstats_layout_matches(version, BUILT_WITH_INLINE_MAX_MIN) {
                TaskstatsQuery::Ok(Box::new(stats))
            } else {
                TaskstatsQuery::LayoutMismatch(version)
            }
        }
        Ok(Err(_)) => TaskstatsQuery::Failed,
        Err(_) => TaskstatsQuery::Panicked,
    }
}

/// Fully-owned per-process data gathered in the blocking scan phase.
struct BoundEntry {
    pid: u32,
    comm: String,
    ppid: Option<u32>,
    parent_comm: Option<String>,
    cpu_wait_count: u64,
    cpu_wait_time_ms: u64,
    voluntary_switches: u64,
    nonvoluntary_switches: u64,
    blkio_wait_count: u64,
    blkio_wait_time_ms: u64,
    swapin_wait_count: u64,
    swapin_wait_time_ms: u64,
    page_wait_count: u64,
    page_wait_time_ms: u64,
    network_wait_count: u64,
    network_wait_time_ms: u64,
}

/// Drain `NetWaitEvent` deltas off the `net_wait_events` ring buffer and fold each one
/// into `net_wait`, which `monitor_process_bounds` below reads (and prunes dead pids
/// from) on its own polling schedule - mirrors `consume_socket_stats_ebpf_map` in
/// helpers.rs.
pub async fn consume_net_wait_ebpf_map(
    mut async_fd: AsyncFd<RingBuf<MapData>>,
    net_wait: SharedNetWaitMap,
) {
    let mut consecutive_errors = 0u32;
    loop {
        let mut guard = match async_fd.readable_mut().await {
            Ok(guard) => guard,
            Err(e) => {
                if readable_error_backoff("network wait", &e, &mut consecutive_errors).await {
                    continue;
                }
                return;
            }
        };
        consecutive_errors = 0;

        let ring_buf = guard.get_inner_mut();
        let (events, batch_full) = drain_ring_batch::<NetWaitEvent>(|| {
            ring_buf.next().map(|item| {
                let len = item.len();
                let event = (len >= core::mem::size_of::<NetWaitEvent>()).then(|| {
                    // SAFETY: this is implemented by a shared struct and zero'd on the ebpf side for consistency
                    unsafe { read_ring_item::<NetWaitEvent>(&item) }
                });
                (len, event)
            })
        });
        if !batch_full {
            guard.clear_ready();
        }

        apply_net_wait_events(&net_wait, &events);
    }
}

/// The counters of a bound entry, as (prose label, JSON key, value) with `None` for a
/// field that `fields` says isn't available.
fn bound_counters(
    fields: BoundFields,
    values: [u64; 12],
) -> impl Iterator<Item = (&'static str, &'static str, Option<u64>)> {
    const NAMES: [(&str, &str); 12] = [
        ("CPU Wait Count", "CPU_Wait_Count"),
        ("CPU Wait Time MS", "CPU_Wait_Time_MS"),
        ("Voluntary Ctx Switches", "Voluntary_Ctx_Switches"),
        ("Nonvoluntary Ctx Switches", "Nonvoluntary_Ctx_Switches"),
        ("BlkIO Wait Count", "BlkIO_Wait_Count"),
        ("BlkIO Wait Time MS", "BlkIO_Wait_Time_MS"),
        ("Swapin Wait Count", "Swapin_Wait_Count"),
        ("Swapin Wait Time MS", "Swapin_Wait_Time_MS"),
        ("Page Wait Count", "Page_Wait_Count"),
        ("Page Wait Time MS", "Page_Wait_Time_MS"),
        ("Network Wait Count", "Network_Wait_Count"),
        ("Network Wait Time MS", "Network_Wait_Time_MS"),
    ];
    NAMES
        .into_iter()
        .zip(values)
        .enumerate()
        .map(move |(i, ((label, key), value))| {
            let available = match fields {
                BoundFields::All => true,
                // indices 4..10 are the blkio/swapin/page delays
                BoundFields::NoDelayacct => !(4..10).contains(&i),
                BoundFields::NetworkOnly => i >= 10,
            };
            (label, key, available.then_some(value))
        })
}

/// Plain-text rendering of a per-process delay/taskstats entry; fields unavailable on
/// this host (see `BoundFields`) are shown as n/a. `values` are the counters in output
/// order (CPU wait count/ms, voluntary/nonvoluntary switches, blkio, swapin, page and
/// network wait count/ms).
pub fn format_bound_prose(
    fields: BoundFields,
    verbose: bool,
    pid: u32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
    values: [u64; 12],
) -> String {
    let mut out = format!("Type: bound, PID: {}, Comm: {}", pid, comm);
    if verbose {
        out.push_str(&format!(
            ", Parent PID: {}, Parent Comm: {}",
            ppid.unwrap_or(0),
            parent_comm.unwrap_or("unknown")
        ));
    }
    for (label, _, value) in bound_counters(fields, values) {
        match value {
            Some(v) => out.push_str(&format!(", {}: {}", label, v)),
            None => out.push_str(&format!(", {}: n/a", label)),
        }
    }
    out
}

/// JSON rendering of a per-process delay/taskstats entry, mirroring
/// `format_bound_prose`; unavailable fields are omitted.
pub fn format_bound_json(
    fields: BoundFields,
    verbose: bool,
    pid: u32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
    values: [u64; 12],
) -> String {
    let mut out = format!(
        "{{\"Type\": \"bound\", \"PID\": {}, \"Comm\": {}",
        pid,
        json_quoted(comm)
    );
    if verbose {
        out.push_str(&format!(
            ", \"PPID\": {}, \"Parent_Comm\": {}",
            ppid.unwrap_or(0),
            json_quoted(parent_comm.unwrap_or("unknown"))
        ));
    }
    for (_, key, value) in bound_counters(fields, values) {
        if let Some(v) = value {
            out.push_str(&format!(", \"{}\": {}", key, v));
        }
    }
    out.push('}');
    out
}

pub async fn monitor_process_bounds(
    use_json: &bool,
    http: &bool,
    syslog: &bool,
    verbose: &bool,
    hostname: &Arc<String>,
    global_url: &Arc<String>,
    syslog_address: &Arc<String>,
    debug: &bool,
    net_wait: &SharedNetWaitMap,
    pid_filter: &Option<Vec<u32>>,
    state: &mut BoundMonitorState,
) {
    let (needs_plain, needs_json) = output_needs(*http, *syslog, *use_json, *debug);
    let scan_start = std::time::Instant::now();
    let seq = next_poll_seq();
    state.begin_poll();

    // All /proc and taskstats netlink I/O happens here, off the async executor; the
    // reporting loop below only formats and outputs.
    let (entries, scanned): (Vec<BoundEntry>, usize) = tokio::task::block_in_place(|| {
        let mut entries = Vec::new();
        // ppid -> parent comm, scoped to this poll (dropped when it ends).
        let mut parent_comm_cache: HashMap<u32, String> = HashMap::new();

        // Open once per polling cycle rather than once per process: Client::open() does
        // a full netlink round-trip to resolve the taskstats generic-netlink family id.
        // If the netlink client fails (and taskstats is still in use), nothing is
        // reported and nothing is pruned.
        let bound_client = if state.taskstats_disabled {
            None
        } else {
            match linux_taskstats::Client::open() {
                Ok(client) => Some(client),
                Err(_) => {
                    finish_bounds_scan(
                        &mut lock_state(net_wait),
                        None,
                        &HashSet::new(),
                        tracking_cap(),
                    );
                    return (entries, 0);
                }
            }
        };

        // Only entries present before the scan may be pruned (see prune_net_wait).
        let existed: HashSet<u32> = lock_state(net_wait).keys().copied().collect();
        let mut scan = BoundsScan::default();
        let (mut attempts, mut successes) = (0usize, 0usize);
        let listed = for_each_target_process(pid_filter.as_deref(), |_, proc_res| {
            let Ok(stat) = proc_res.stat() else {
                return;
            };
            drop(proc_res);
            let key = ProcKey::from_stat(&stat);
            scan.starttimes.insert(key.pid, key.starttime);
            if pid_filter.is_none() && stat_is_kernel_thread(&stat) {
                return;
            }

            // tgid_stats aggregates over every thread in the process; pid_stats would
            // only cover the thread-group leader.
            let task_stats = match &bound_client {
                Some(client) if !state.taskstats_disabled => {
                    attempts += 1;
                    match guarded_taskstats_query(|| client.tgid_stats(key.pid)) {
                        TaskstatsQuery::Ok(stats) => {
                            successes += 1;
                            Some(stats)
                        }
                        // this pid only (it may have exited): still report its
                        // network waits, if it has any
                        TaskstatsQuery::Failed => None,
                        TaskstatsQuery::LayoutMismatch(version) => {
                            state.disable_taskstats(&format!(
                                "this kernel's taskstats version {version} has a different \
                                 struct layout from the kernel headers panhandle was built with"
                            ));
                            None
                        }
                        TaskstatsQuery::Panicked => {
                            state.disable_taskstats("taskstats queries fail on this kernel");
                            None
                        }
                    }
                }
                _ => None,
            };

            // network bound indicators, accumulated in userspace from NetWaitEvent
            // deltas streamed off the net_wait_events ring buffer (see
            // consume_net_wait_ebpf_map). Cumulative over the process's life, same as
            // the taskstats counters.
            let (network_wait_count, network_wait_time_ms) =
                net_wait_for(&mut lock_state(net_wait), key, seq);
            // without taskstats there's nothing to say about a process with no waits
            if task_stats.is_none() && network_wait_count == 0 {
                return;
            }

            let (ppid, parent_comm) = if *verbose {
                let parent_pid = stat.ppid as u32;
                (
                    Some(parent_pid),
                    Some(cached_parent_comm(&mut parent_comm_cache, parent_pid)),
                )
            } else {
                (None, None)
            };

            let ms = |d: std::time::Duration| d.as_millis() as u64;
            let mut entry = BoundEntry {
                pid: key.pid,
                comm: stat.comm,
                ppid,
                parent_comm,
                cpu_wait_count: 0,
                cpu_wait_time_ms: 0,
                voluntary_switches: 0,
                nonvoluntary_switches: 0,
                blkio_wait_count: 0,
                blkio_wait_time_ms: 0,
                swapin_wait_count: 0,
                swapin_wait_time_ms: 0,
                page_wait_count: 0,
                page_wait_time_ms: 0,
                network_wait_count,
                network_wait_time_ms,
            };
            if let Some(stats) = task_stats {
                let delays = stats.delays;
                // CPU bound indicators
                entry.cpu_wait_count = delays.cpu.count;
                entry.cpu_wait_time_ms = ms(delays.cpu.delay_total);
                entry.voluntary_switches = stats.ctx_switches.voluntary;
                entry.nonvoluntary_switches = stats.ctx_switches.non_voluntary;
                // synchronous block I/O bound indicators
                entry.blkio_wait_count = delays.blkio.count;
                entry.blkio_wait_time_ms = ms(delays.blkio.delay_total);
                // swap-in delays
                entry.swapin_wait_count = delays.swapin.count;
                entry.swapin_wait_time_ms = ms(delays.swapin.delay_total);
                // memory bound indicators
                entry.page_wait_count = delays.freepages.count;
                entry.page_wait_time_ms = ms(delays.freepages.delay_total);
            }
            entries.push(entry);
        });
        state.finish_taskstats_check(attempts, successes);

        // Successful scan: prune totals for exited (or reused) pids, then enforce the
        // hard cap as a safety net. A failed /proc listing prunes nothing.
        let scanned = scan.starttimes.len();
        let scan = listed.ok().map(|listed| {
            scan.listed = listed;
            scan
        });
        finish_bounds_scan(
            &mut lock_state(net_wait),
            scan.as_ref(),
            &existed,
            tracking_cap(),
        );

        (entries, scanned)
    });

    if *debug {
        let summary = format!("scanned {} processes", scanned);
        debug_scan_summary("bound", pid_filter, entries.len(), &summary, scan_start);
    }

    let fields = state.fields();
    for e in entries {
        let values = [
            e.cpu_wait_count,
            e.cpu_wait_time_ms,
            e.voluntary_switches,
            e.nonvoluntary_switches,
            e.blkio_wait_count,
            e.blkio_wait_time_ms,
            e.swapin_wait_count,
            e.swapin_wait_time_ms,
            e.page_wait_count,
            e.page_wait_time_ms,
            e.network_wait_count,
            e.network_wait_time_ms,
        ];
        let plain_string = if needs_plain {
            format_bound_prose(
                fields,
                *verbose,
                e.pid,
                &e.comm,
                e.ppid,
                e.parent_comm.as_deref(),
                values,
            )
        } else {
            String::new()
        };

        let json_string = if needs_json {
            format_bound_json(
                fields,
                *verbose,
                e.pid,
                &e.comm,
                e.ppid,
                e.parent_comm.as_deref(),
                values,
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
