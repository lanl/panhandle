use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use aya::maps::{MapData, RingBuf};
use linux_taskstats::{self};
use panhandle_common::NetWaitEvent;
use procfs::process::all_processes;
use reqwest::Client as reqwest_Client;
use tokio::io::unix::AsyncFd;

use crate::helpers::*;
use panhandle::procfs_helpers::{
    ProcKey, current_poll_seq, enforce_cap, lock_state, next_poll_seq, tracking_cap,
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
}

pub type SharedNetWaitMap = Arc<Mutex<HashMap<u32, NetWaitStat>>>;

/// Fold one `NetWaitEvent` delta into the accumulated stats for its pid. Each event
/// represents exactly one completed wait, so count always increments by one.
pub fn apply_net_wait_event(net_wait: &SharedNetWaitMap, event: &NetWaitEvent) {
    let mut map = lock_state(net_wait);
    let seq = current_poll_seq();
    let entry = map.entry(event.pid).or_default();
    entry.count = entry.count.saturating_add(1);
    entry.total_ns = entry.total_ns.saturating_add(event.elapsed_ns);
    entry.last_seen = seq;
    let cap = tracking_cap();
    if map.len() > cap {
        enforce_cap(&mut map, cap, |_, s| s.last_seen);
    }
}

/// Look up the net-wait totals for a live process, pinning the entry to `key`'s
/// starttime on first sight and resetting it if the pid has since been reused.
pub fn net_wait_for(
    map: &mut HashMap<u32, NetWaitStat>,
    key: ProcKey,
    seq: u64,
) -> (u64, u64) {
    match map.get_mut(&key.pid) {
        Some(stat) => {
            if stat.starttime.is_some_and(|st| st != key.starttime) {
                *stat = NetWaitStat::default();
            }
            stat.starttime = Some(key.starttime);
            stat.last_seen = seq;
            (stat.count, stat.total_ns / 1_000_000)
        }
        None => (0, 0),
    }
}

/// Drop net-wait totals for processes not in `live` (pid present with the same
/// starttime, or not yet pinned to one). Only call after a successful scan.
pub fn prune_net_wait(map: &mut HashMap<u32, NetWaitStat>, live: &HashMap<u32, u64>) {
    map.retain(|pid, stat| match live.get(pid) {
        Some(&starttime) => stat.starttime.is_none_or(|st| st == starttime),
        None => false,
    });
}

/// End-of-poll maintenance for the net-wait map. `live` is `None` when the scan
/// failed, in which case nothing is pruned (only the cap is enforced).
pub fn finish_bounds_scan(
    map: &mut HashMap<u32, NetWaitStat>,
    live: Option<&HashMap<u32, u64>>,
    cap: usize,
) {
    if let Some(live) = live {
        prune_net_wait(map, live);
    }
    enforce_cap(map, cap, |_, s| s.last_seen);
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
    loop {
        let Ok(mut guard) = async_fd.readable_mut().await else {
            continue;
        };

        let mut events: Vec<NetWaitEvent> = Vec::new();
        let ring_buf = guard.get_inner_mut();
        while let Some(item) = ring_buf.next() {
            if item.len() >= core::mem::size_of::<NetWaitEvent>() {
                // SAFETY: this is implemented by a shared struct and zero'd on the ebpf side for consistency
                events.push(unsafe { read_ring_item::<NetWaitEvent>(&item) });
            }
        }
        guard.clear_ready();

        for event in &events {
            apply_net_wait_event(&net_wait, event);
        }
    }
}

/// Plain-text rendering of a per-process delay/taskstats entry.
pub fn format_bound_prose(
    verbose: bool,
    pid: u32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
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
) -> String {
    if verbose {
        let ppid_val = ppid.unwrap_or(0);
        let parent_comm_val = parent_comm.unwrap_or("unknown");
        format!(
            "Type: bound, PID: {}, Comm: {}, Parent PID: {}, Parent Comm: {}, \
            CPU Wait Count: {}, CPU Wait Time MS: {}, Voluntary Ctx Switches: {}, Nonvoluntary Ctx Switches: {}, \
            BlkIO Wait Count: {}, BlkIO Wait Time MS: {}, \
            Swapin Wait Count: {}, Swapin Wait Time MS: {}, \
            Page Wait Count: {}, Page Wait Time MS: {}, \
            Network Wait Count: {}, Network Wait Time MS: {}",
            pid,
            comm,
            ppid_val,
            parent_comm_val,
            cpu_wait_count,
            cpu_wait_time_ms,
            voluntary_switches,
            nonvoluntary_switches,
            blkio_wait_count,
            blkio_wait_time_ms,
            swapin_wait_count,
            swapin_wait_time_ms,
            page_wait_count,
            page_wait_time_ms,
            network_wait_count,
            network_wait_time_ms
        )
    } else {
        format!(
            "Type: bound, PID: {}, Comm: {}, \
            CPU Wait Count: {}, CPU Wait Time MS: {}, Voluntary Ctx Switches: {}, Nonvoluntary Ctx Switches: {}, \
            BlkIO Wait Count: {}, BlkIO Wait Time MS: {}, \
            Swapin Wait Count: {}, Swapin Wait Time MS: {}, \
            Page Wait Count: {}, Page Wait Time MS: {}, \
            Network Wait Count: {}, Network Wait Time MS: {}",
            pid,
            comm,
            cpu_wait_count,
            cpu_wait_time_ms,
            voluntary_switches,
            nonvoluntary_switches,
            blkio_wait_count,
            blkio_wait_time_ms,
            swapin_wait_count,
            swapin_wait_time_ms,
            page_wait_count,
            page_wait_time_ms,
            network_wait_count,
            network_wait_time_ms
        )
    }
}

/// JSON rendering of a per-process delay/taskstats entry, mirroring `format_bound_prose`.
pub fn format_bound_json(
    verbose: bool,
    pid: u32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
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
) -> String {
    if verbose {
        let ppid_val = ppid.unwrap_or(0);
        let parent_comm_val = parent_comm.unwrap_or("unknown");
        format!(
            "{{\"Type\": \"bound\", \"PID\": {}, \"Comm\": {}, \"PPID\": {}, \"Parent_Comm\": {}, \
            \"CPU_Wait_Count\": {}, \"CPU_Wait_Time_MS\": {}, \"Voluntary_Ctx_Switches\": {}, \"Nonvoluntary_Ctx_Switches\": {}, \
            \"BlkIO_Wait_Count\": {}, \"BlkIO_Wait_Time_MS\": {}, \
            \"Swapin_Wait_Count\": {}, \"Swapin_Wait_Time_MS\": {}, \
            \"Page_Wait_Count\": {}, \"Page_Wait_Time_MS\": {}, \
            \"Network_Wait_Count\": {}, \"Network_Wait_Time_MS\": {}}}",
            pid,
            json_quoted(comm),
            ppid_val,
            json_quoted(parent_comm_val),
            cpu_wait_count,
            cpu_wait_time_ms,
            voluntary_switches,
            nonvoluntary_switches,
            blkio_wait_count,
            blkio_wait_time_ms,
            swapin_wait_count,
            swapin_wait_time_ms,
            page_wait_count,
            page_wait_time_ms,
            network_wait_count,
            network_wait_time_ms
        )
    } else {
        format!(
            "{{\"Type\": \"bound\", \"PID\": {}, \"Comm\": {}, \
            \"CPU_Wait_Count\": {}, \"CPU_Wait_Time_MS\": {}, \"Voluntary_Ctx_Switches\": {}, \"Nonvoluntary_Ctx_Switches\": {}, \
            \"BlkIO_Wait_Count\": {}, \"BlkIO_Wait_Time_MS\": {}, \
            \"Swapin_Wait_Count\": {}, \"Swapin_Wait_Time_MS\": {}, \
            \"Page_Wait_Count\": {}, \"Page_Wait_Time_MS\": {}, \
            \"Network_Wait_Count\": {}, \"Network_Wait_Time_MS\": {}}}",
            pid,
            json_quoted(comm),
            cpu_wait_count,
            cpu_wait_time_ms,
            voluntary_switches,
            nonvoluntary_switches,
            blkio_wait_count,
            blkio_wait_time_ms,
            swapin_wait_count,
            swapin_wait_time_ms,
            page_wait_count,
            page_wait_time_ms,
            network_wait_count,
            network_wait_time_ms
        )
    }
}

pub async fn monitor_process_bounds(
    use_json: &bool,
    http: &bool,
    syslog: &bool,
    verbose: &bool,
    hostname: &Arc<String>,
    global_url: &Arc<String>,
    syslog_address: &Arc<String>,
    client: &reqwest_Client,
    debug: &bool,
    net_wait: &SharedNetWaitMap,
    pid_filter: &Option<Vec<u32>>,
) {
    let (needs_plain, needs_json) = output_needs(*http, *syslog, *use_json, *debug);
    let scan_start = std::time::Instant::now();
    let seq = next_poll_seq();

    // All /proc and taskstats netlink I/O happens here, off the async executor; the
    // reporting loop below only formats and outputs.
    let (entries, scanned): (Vec<BoundEntry>, usize) = tokio::task::block_in_place(|| {
        let mut entries = Vec::new();
        let pid_set: Option<HashSet<u32>> =
            pid_filter.as_ref().map(|p| p.iter().copied().collect());
        // ppid -> parent comm, scoped to this poll (dropped when it ends).
        let mut parent_comm_cache: HashMap<u32, String> = HashMap::new();

        // Open once per polling cycle rather than once per process: Client::open() does
        // a full netlink round-trip to resolve the taskstats generic-netlink family id.
        // If either the /proc listing or the netlink client fails, nothing is reported
        // and - crucially - nothing is pruned: an empty live set would otherwise wipe
        // every accumulated net-wait total.
        let (Ok(procs), Ok(bound_client)) = (all_processes(), linux_taskstats::Client::open())
        else {
            finish_bounds_scan(&mut lock_state(net_wait), None, tracking_cap());
            return (entries, 0);
        };

        // pid -> starttime of every process seen this cycle, for pruning.
        let mut live: HashMap<u32, u64> = HashMap::new();
        for proc_res in procs.flatten() {
            let Ok(stat) = proc_res.stat() else {
                continue;
            };
            let key = ProcKey::from_stat(&stat);
            live.insert(key.pid, key.starttime);
            // apply the --pid-list filter before the per-process taskstats netlink query
            if pid_set.as_ref().is_some_and(|pids| !pids.contains(&key.pid)) {
                continue;
            }
            // tgid_stats aggregates over every thread in the process; pid_stats would
            // only cover the thread-group leader.
            let Ok(bound_stats) = bound_client.tgid_stats(key.pid) else {
                continue;
            };

            let (ppid, parent_comm) = if *verbose {
                let parent_pid = stat.ppid as u32;
                (
                    Some(parent_pid),
                    Some(cached_parent_comm(&mut parent_comm_cache, parent_pid)),
                )
            } else {
                (None, None)
            };

            let delays = bound_stats.delays;
            let ctx_switches = bound_stats.ctx_switches;

            // network bound indicators, accumulated in userspace from NetWaitEvent
            // deltas streamed off the net_wait_events ring buffer (see
            // consume_net_wait_ebpf_map). Cumulative over the process's life, same as
            // the taskstats counters.
            let (network_wait_count, network_wait_time_ms) =
                net_wait_for(&mut lock_state(net_wait), key, seq);

            entries.push(BoundEntry {
                pid: key.pid,
                comm: stat.comm,
                ppid,
                parent_comm,
                // CPU bound indicators
                cpu_wait_count: delays.cpu.count,
                cpu_wait_time_ms: delays.cpu.delay_total.as_millis() as u64,
                voluntary_switches: ctx_switches.voluntary,
                nonvoluntary_switches: ctx_switches.non_voluntary,
                // synchronous block I/O bound indicators
                blkio_wait_count: delays.blkio.count,
                blkio_wait_time_ms: delays.blkio.delay_total.as_millis() as u64,
                // swap-in delays
                swapin_wait_count: delays.swapin.count,
                swapin_wait_time_ms: delays.swapin.delay_total.as_millis() as u64,
                // memory bound indicators
                page_wait_count: delays.freepages.count,
                page_wait_time_ms: delays.freepages.delay_total.as_millis() as u64,
                network_wait_count,
                network_wait_time_ms,
            });
        }

        // Successful scan: prune totals for exited (or reused) pids, then enforce the
        // hard cap as a safety net.
        finish_bounds_scan(&mut lock_state(net_wait), Some(&live), tracking_cap());

        (entries, live.len())
    });

    if *debug {
        let summary = format!("scanned {} processes", scanned);
        debug_scan_summary("bound", pid_filter, entries.len(), &summary, scan_start);
    }

    for e in entries {
        let plain_string = if needs_plain {
            format_bound_prose(
                *verbose,
                e.pid,
                &e.comm,
                e.ppid,
                e.parent_comm.as_deref(),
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
            )
        } else {
            String::new()
        };

        let json_string = if needs_json {
            format_bound_json(
                *verbose,
                e.pid,
                &e.comm,
                e.ppid,
                e.parent_comm.as_deref(),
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
