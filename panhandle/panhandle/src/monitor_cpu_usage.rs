use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Instant;

use procfs::{
    CurrentSI,
    process::{Process, Stat, all_processes},
};
use reqwest::Client;
extern crate simplelog;
use std::sync::Arc;

use crate::helpers::*;
use crate::procfs_helpers::{
    current_poll_seq, enforce_cap, lock_state, next_poll_seq, tracking_cap,
};

/// Per-process CPU tracking state, one per live process (see `evict_stale_pids` and
/// `enforce_cpu_cap` for the bound). The map is keyed by pid, but `starttime` makes the
/// effective identity (pid, starttime): a reused pid is detected by a starttime change
/// and its history is reset instead of inherited.
#[derive(Default)]
pub struct PidStats {
    pub total_time: u64,      // Total cumulative CPU time (ns)
    pub sample_count: u64,    // Number of CPU% samples folded into avg/max
    pub max_cpu_percent: f64, // Maximum CPU percentage observed over this process's life
    pub avg_cpu_percent: f64, // Incremental mean of CPU percentage over this process's life
    /// Field 22 of /proc/<pid>/stat when this entry was last updated.
    pub starttime: Option<u64>,
    /// When the baseline in `last_pid_times` was taken, for measuring real elapsed time.
    pub last_sample_at: Option<Instant>,
    /// `next_poll_seq` value of the last poll that saw this process (for cap eviction).
    pub last_seen: u64,
}

/// Drop tracking state for any PID no longer in `live_pids`, so `last_pid_times` and
/// `pid_stats` don't grow unbounded on a long-running host as PIDs come and go, and a
/// reused PID doesn't inherit a departed process's stale stats. Only call this after a
/// successful scan: an empty `live_pids` from a failed /proc read would wipe every
/// baseline.
pub fn evict_stale_pids(
    last_pid_times: &mut HashMap<u32, u64>,
    pid_stats: &mut HashMap<u32, PidStats>,
    live_pids: &HashSet<u32>,
) {
    last_pid_times.retain(|pid, _| live_pids.contains(pid));
    pid_stats.retain(|pid, _| live_pids.contains(pid));
}

/// End-of-scan maintenance: prune entries not in `live_pids` (`None` = the scan failed,
/// so nothing is pruned), then enforce `cap`.
pub fn finish_cpu_scan(
    last_pid_times: &mut HashMap<u32, u64>,
    pid_stats: &mut HashMap<u32, PidStats>,
    live_pids: Option<&HashSet<u32>>,
    cap: usize,
) {
    if let Some(live) = live_pids {
        evict_stale_pids(last_pid_times, pid_stats, live);
    }
    enforce_cpu_cap(last_pid_times, pid_stats, cap);
}

/// Safety net on top of `evict_stale_pids`: keep `pid_stats` at or below `cap` entries,
/// evicting least-recently-seen first, and drop `last_pid_times` baselines that no
/// longer have a `pid_stats` entry. Returns how many `pid_stats` entries were evicted.
pub fn enforce_cpu_cap(
    last_pid_times: &mut HashMap<u32, u64>,
    pid_stats: &mut HashMap<u32, PidStats>,
    cap: usize,
) -> usize {
    let evicted = enforce_cap(pid_stats, cap, |_, s| s.last_seen);
    if last_pid_times.len() > pid_stats.len() || evicted > 0 {
        last_pid_times.retain(|pid, _| pid_stats.contains_key(pid));
    }
    evicted
}

/// Convert clock ticks to nanoseconds without overflowing: `ticks * 1e9` exceeds u64
/// after ~1.8e10 ticks, which the system-wide /proc/stat total reaches within days on
/// a many-core host. Saturates at u64::MAX; a zero tick rate yields 0.
pub fn ticks_to_ns(ticks: u64, ticks_per_second: u64) -> u64 {
    if ticks_per_second == 0 {
        return 0;
    }
    let ns = ticks as u128 * 1_000_000_000u128 / ticks_per_second as u128;
    u64::try_from(ns).unwrap_or(u64::MAX)
}

/// Nanoseconds between two samples, falling back to `fallback_ns` (the configured poll
/// interval) when there's no previous sample time or no measurable time passed.
pub fn elapsed_ns_since(previous: Option<Instant>, now: Instant, fallback_ns: u64) -> u64 {
    previous
        .map(|t| u64::try_from(now.saturating_duration_since(t).as_nanos()).unwrap_or(u64::MAX))
        .filter(|&ns| ns > 0)
        .unwrap_or(fallback_ns)
}

/// Fold one CPU-time observation for a process into its tracking state.
///
/// `baseline` is the CPU time (ns) at the previous sample, if any. Returns the CPU-time
/// delta and the CPU% for this interval, or `None` for the percentage when there's no
/// baseline (first sight of the process, or a reused pid) -- such a sample isn't folded
/// into avg/max, since it isn't a measurement of anything.
pub fn update_pid_cpu(
    stats: &mut PidStats,
    baseline: Option<u64>,
    cpu_time: u64,
    starttime: u64,
    now: Instant,
    fallback_interval_ns: u64,
    seq: u64,
) -> (u64, Option<f64>) {
    let mut baseline = baseline;
    if stats.starttime.is_some_and(|st| st != starttime) {
        // pid reuse: the history belongs to a different, now-dead process
        *stats = PidStats::default();
        baseline = None;
    }

    let result = match baseline {
        Some(last) => {
            let delta = cpu_time.saturating_sub(last);
            let elapsed = elapsed_ns_since(stats.last_sample_at, now, fallback_interval_ns);
            let percent = calc_cpu_percent(delta, elapsed);
            stats.sample_count += 1;
            stats.avg_cpu_percent += (percent - stats.avg_cpu_percent) / stats.sample_count as f64;
            stats.max_cpu_percent = stats.max_cpu_percent.max(percent);
            (delta, Some(percent))
        }
        None => (0, None),
    };

    stats.total_time = cpu_time;
    stats.starttime = Some(starttime);
    stats.last_sample_at = Some(now);
    stats.last_seen = seq;
    result
}

/// Time of the previous system-wide sample, paired with the caller-owned
/// `last_total_busy`. A single value; overwritten each poll.
static LAST_SYSTEM_SAMPLE_AT: Mutex<Option<Instant>> = Mutex::new(None);

/// Per-PID CPU%, 100% = fully using one core, 200% = fully using two cores, etc.
pub fn calc_cpu_percent(delta_ns: u64, interval_ns: u64) -> f64 {
    if interval_ns > 0 {
        (delta_ns as f64 / interval_ns as f64) * 100.0
    } else {
        0.0
    }
}

/// System-wide CPU%, normalized to 0-100% (100% = every core fully busy), matching the
/// convention used by tools like top/htop's summary line rather than the per-PID scale.
pub fn calc_system_cpu_percent(busy_delta_ns: u64, interval_ns: u64, num_cpus: usize) -> f64 {
    if interval_ns > 0 && num_cpus > 0 {
        (busy_delta_ns as f64 / (interval_ns as f64 * num_cpus as f64) * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    }
}

// Fully-owned per-PID data gathered during the blocking scan phase, so the reporting
// loop afterward only needs to do async formatting/output work.
pub struct CpuEntry {
    pub pid: u32,
    pub comm: String,
    pub found: bool,
    pub ppid: Option<u32>,
    pub parent_comm: Option<String>,
    pub uid: Option<u32>,
    pub username: Option<String>,
    pub state: Option<char>,
    pub cpu_time: u64,
    pub delta: u64,
    /// False on the first sample of a process (no baseline yet): its CPU% is reported
    /// as 0 but isn't a measurement, and isn't folded into avg/max.
    pub has_baseline: bool,
    pub cpu_percent: f64,
    pub avg_cpu_percent: f64,
    pub max_cpu_percent: f64,
}

/// Plain-text rendering of a found CPU entry. `verbose` includes parent/owner/state and
/// timing fields; the compact form keeps just PID/comm plus the CPU percentages.
pub fn format_cpu_prose(
    verbose: bool,
    pid: u32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
    uid: Option<u32>,
    username: Option<&str>,
    state: Option<char>,
    cpu_time_ms: f64,
    delta_ms: f64,
    cpu_percent: f64,
    avg_cpu_percent: f64,
    max_cpu_percent: f64,
) -> String {
    if verbose {
        let ppid_val = ppid.unwrap_or(0);
        let parent_comm_val = parent_comm.unwrap_or("unknown");
        let (uid_val, username_val) = format_owner(uid, username);
        let state_prose = format_state_prose(state);
        format!(
            "Type: cpu, PID: {}, Comm: {}, Parent PID: {}, Parent Comm: {}, User ID: {}, User: {}, State: {}, Total Time: {:.2} ms, Delta Time: {:.2} ms, CPU: {:.2}%, Avg CPU: {:.2}%, Max CPU: {:.2}%",
            pid,
            comm,
            ppid_val,
            parent_comm_val,
            uid_val,
            username_val,
            state_prose,
            cpu_time_ms,
            delta_ms,
            cpu_percent,
            avg_cpu_percent,
            max_cpu_percent
        )
    } else {
        format!(
            "Type: cpu, PID: {}, Comm: {}, CPU: {:.2}%, Avg CPU: {:.2}%, Max CPU: {:.2}%",
            pid, comm, cpu_percent, avg_cpu_percent, max_cpu_percent
        )
    }
}

/// Plain-text rendering of a process that disappeared between the scan and report phases.
pub fn format_cpu_not_found_prose(
    verbose: bool,
    pid: u32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
    uid: Option<u32>,
    username: Option<&str>,
) -> String {
    if verbose {
        let ppid_val = ppid.unwrap_or(0);
        let parent_comm_val = parent_comm.unwrap_or("unknown");
        let (uid_val, username_val) = format_owner(uid, username);
        format!(
            "Type: cpu, PID: {}, Comm: {}, Parent PID: {}, Parent Comm: {}, User ID: {}, User: {}, Status: not_found",
            pid, comm, ppid_val, parent_comm_val, uid_val, username_val
        )
    } else {
        format!("Type: cpu, PID: {}, Comm: {}, Status: not_found", pid, comm)
    }
}

/// JSON rendering of a found CPU entry, mirroring `format_cpu_prose`. `verbose` includes
/// parent/owner/state and timing fields; the compact form keeps just PID/comm plus the
/// CPU percentages. All string fields are escaped via `json_quoted` so the document is
/// always valid JSON even if a comm or username contains quotes or control characters.
pub fn format_cpu_json(
    verbose: bool,
    pid: u32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
    uid: Option<u32>,
    username: Option<&str>,
    state: Option<char>,
    cpu_time_ms: f64,
    delta_ms: f64,
    cpu_percent: f64,
    avg_cpu_percent: f64,
    max_cpu_percent: f64,
) -> String {
    if verbose {
        let ppid_val = ppid.unwrap_or(0);
        let parent_comm_val = parent_comm.unwrap_or("unknown");
        let (uid_val, username_val) = format_owner(uid, username);
        let state_val = format_state(state);
        format!(
            "{{\"Type\": \"cpu\", \"PID\": {}, \"Comm\": {}, \"PPID\": {}, \"Parent_Comm\": {}, \"UID\": {}, \"Username\": {}, \"State\": {}, \"Total_Time_ms\": {:.2}, \"Delta_Time_ms\": {:.2}, \"CPU%\": {:.2}, \"Avg_CPU%\": {:.2}, \"Max_CPU%\": {:.2}}}",
            pid,
            json_quoted(comm),
            ppid_val,
            json_quoted(parent_comm_val),
            json_quoted(&uid_val),
            json_quoted(&username_val),
            json_quoted(&state_val),
            cpu_time_ms,
            delta_ms,
            cpu_percent,
            avg_cpu_percent,
            max_cpu_percent
        )
    } else {
        format!(
            "{{\"Type\": \"cpu\", \"PID\": {}, \"Comm\": {}, \"CPU%\": {:.2}, \"Avg_CPU%\": {:.2}, \"Max_CPU%\": {:.2}}}",
            pid,
            json_quoted(comm),
            cpu_percent,
            avg_cpu_percent,
            max_cpu_percent
        )
    }
}

/// JSON rendering of a process that disappeared between the scan and report phases,
/// mirroring `format_cpu_not_found_prose`. All string fields are escaped via
/// `json_quoted` so the document is always valid JSON.
pub fn format_cpu_not_found_json(
    verbose: bool,
    pid: u32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
    uid: Option<u32>,
    username: Option<&str>,
) -> String {
    if verbose {
        let ppid_val = ppid.unwrap_or(0);
        let parent_comm_val = parent_comm.unwrap_or("unknown");
        let (uid_val, username_val) = format_owner(uid, username);
        format!(
            "{{\"Type\": \"cpu\", \"PID\": {}, \"Comm\": {}, \"PPID\": {}, \"Parent_Comm\": {}, \"UID\": {}, \"Username\": {}, \"Status\": \"not_found\"}}",
            pid,
            json_quoted(comm),
            ppid_val,
            json_quoted(parent_comm_val),
            json_quoted(&uid_val),
            json_quoted(&username_val)
        )
    } else {
        format!(
            "{{\"Type\": \"cpu\", \"PID\": {}, \"Comm\": {}, \"Status\": \"not_found\"}}",
            pid,
            json_quoted(comm)
        )
    }
}

/// Plain-text rendering of the system-wide CPU% summary line, mirroring
/// `format_system_cpu_json`.
pub fn format_system_cpu_prose(
    system_cpu_percent: f64,
    num_cpus: usize,
    busy_delta_ms: f64,
) -> String {
    format!(
        "Type: cpu, CPU: {:.2}%, CPUs: {}, Busy Delta: {:.2} ms",
        system_cpu_percent, num_cpus, busy_delta_ms
    )
}

/// JSON rendering of the system-wide CPU% summary line. All values are numeric, so no
/// string escaping is needed.
pub fn format_system_cpu_json(
    system_cpu_percent: f64,
    num_cpus: usize,
    busy_delta_ms: f64,
) -> String {
    format!(
        "{{\"Type\": \"cpu\", \"CPU%\": {:.2}, \"Num_CPUs\": {}, \"Busy_Delta_ms\": {:.2}}}",
        system_cpu_percent, num_cpus, busy_delta_ms
    )
}

// cpu monitoring helper function
pub async fn monitor_cpu_usage(
    pid_filter: &Option<Vec<u32>>,
    json_output: &bool,
    http: &bool,
    syslog: &bool,
    verbose: &bool,
    hostname: &Arc<String>,
    syslog_address: &Arc<String>,
    global_url: &Arc<String>,
    client: &Client,
    debug: &bool,
    last_total_busy: &mut Option<u64>,
    last_pid_times: &mut HashMap<u32, u64>,
    pid_stats: &mut HashMap<u32, PidStats>,
    sample_count: &mut u64,
    poll_interval: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    *sample_count += 1;

    let (needs_plain, needs_json) = output_needs(*http, *syslog, *json_output, *debug);

    // Configured poll interval in ns. Only a fallback: CPU% divides by the measured
    // time between samples, since scans and output can stretch a poll well past it.
    let interval_ns = (poll_interval as u64).saturating_mul(1_000_000_000);
    let scan_start = std::time::Instant::now();
    next_poll_seq();

    // Gather all procfs lookups up front (off the async executor) so the reporting loop
    // below only does formatting/output work.
    let (entries, total_busy, num_cpus, system_sampled_at): (Vec<CpuEntry>, u64, usize, Instant) =
        tokio::task::block_in_place(|| {
            let ticks_per_second = procfs::ticks_per_second();

            // System-wide busy time, from /proc/stat's aggregate "cpu" line summed across
            // all cores; .cpu_time.len() gives the core count for free.
            let (total_busy, num_cpus) = match procfs::KernelStats::current() {
                Ok(stats) => {
                    let idle_ticks = stats.total.idle + stats.total.iowait.unwrap_or(0);
                    let total_ticks = stats.total.user
                        + stats.total.nice
                        + stats.total.system
                        + idle_ticks
                        + stats.total.irq.unwrap_or(0)
                        + stats.total.softirq.unwrap_or(0)
                        + stats.total.steal.unwrap_or(0);
                    let busy_ticks = total_ticks.saturating_sub(idle_ticks);
                    let busy_ns = ticks_to_ns(busy_ticks, ticks_per_second);
                    (busy_ns, stats.cpu_time.len())
                }
                Err(_) => (0, 0),
            };
            let system_sampled_at = Instant::now();

            // Cache of ppid -> parent comm, scoped to this single poll (dropped when it
            // ends), so N children of the same parent (common: many children of one
            // shell/container-init) cost one /proc/<ppid>/stat read instead of N when
            // --verbose is set.
            let mut parent_comm_cache: HashMap<u32, String> = HashMap::new();
            let resolve_parent =
                |pid: u32, cache: &mut HashMap<u32, String>| -> (Option<u32>, Option<String>) {
                    if let Ok(parent_pid) = get_parent_pid(pid) {
                        let parent_name = cached_parent_comm(cache, parent_pid);
                        (Some(parent_pid), Some(parent_name))
                    } else {
                        (Some(0), Some("unknown".to_string()))
                    }
                };
            // Same, for a process whose stat is already in hand (no re-read of
            // /proc/<pid>/stat just to get ppid).
            let parent_from_stat =
                |stat: &Stat, cache: &mut HashMap<u32, String>| -> (Option<u32>, Option<String>) {
                    let parent_pid = stat.ppid as u32;
                    (
                        Some(parent_pid),
                        Some(cached_parent_comm(cache, parent_pid)),
                    )
                };

            // Cache of uid -> username, scoped to this single poll (dropped when it ends),
            // so N processes owned by the same user (the common case) cost one username
            // lookup instead of N when --verbose is set -- this can hit network-backed
            // NSS (LDAP).
            let mut username_cache: HashMap<u32, String> = HashMap::new();
            let resolve_owner =
                |pid: u32, cache: &mut HashMap<u32, String>| -> (Option<u32>, Option<String>) {
                    match get_process_uid(pid) {
                        Some(uid) => {
                            let username = cache
                                .entry(uid)
                                .or_insert_with(|| resolve_username(uid))
                                .clone();
                            (Some(uid), Some(username))
                        }
                        None => (None, Some("unknown".to_string())),
                    }
                };

            let mut entries = Vec::new();

            if let Some(filter) = pid_filter {
                // Prune tracking state for PIDs no longer in the filter, so these maps
                // don't grow unbounded and a reused PID doesn't inherit stale stats.
                let live_pids: HashSet<u32> = filter.iter().copied().collect();
                finish_cpu_scan(last_pid_times, pid_stats, Some(&live_pids), tracking_cap());

                for &pid in filter {
                    if let Ok(proc) = Process::new(pid as i32)
                        && let Ok(stat) = proc.stat()
                    {
                        let (ppid, parent_comm) = if *verbose {
                            parent_from_stat(&stat, &mut parent_comm_cache)
                        } else {
                            (None, None)
                        };
                        let (uid, username) = if *verbose {
                            resolve_owner(pid, &mut username_cache)
                        } else {
                            (None, None)
                        };
                        let state = if *verbose { Some(stat.state) } else { None };
                        let mut entry = build_found_entry(
                            pid,
                            stat,
                            ppid,
                            parent_comm,
                            ticks_per_second,
                            interval_ns,
                            last_pid_times,
                            pid_stats,
                        );
                        entry.uid = uid;
                        entry.username = username;
                        entry.state = state;
                        entries.push(entry);
                    } else {
                        // Gone (or unreadable): drop its baseline so a later process
                        // reusing this pid starts fresh.
                        last_pid_times.remove(&pid);
                        pid_stats.remove(&pid);
                        let (ppid, parent_comm) = if *verbose {
                            resolve_parent(pid, &mut parent_comm_cache)
                        } else {
                            (None, None)
                        };
                        let (uid, username) = if *verbose {
                            resolve_owner(pid, &mut username_cache)
                        } else {
                            (None, None)
                        };
                        entries.push(CpuEntry {
                            pid,
                            comm: "unknown".to_string(),
                            found: false,
                            ppid,
                            parent_comm,
                            uid,
                            username,
                            state: None,
                            cpu_time: 0,
                            delta: 0,
                            has_baseline: false,
                            cpu_percent: 0.0,
                            avg_cpu_percent: 0.0,
                            max_cpu_percent: 0.0,
                        });
                    }
                }
            } else {
                // Use the Process handles all_processes() already opened instead of
                // discarding them to bare PIDs and reopening via Process::new() below.
                // Only prune after a successful listing: a failed /proc read would
                // otherwise look like "every process exited" and wipe all baselines.
                let procs: Option<Vec<Process>> =
                    all_processes().ok().map(|procs| procs.flatten().collect());
                let live_pids: Option<HashSet<u32>> = procs
                    .as_ref()
                    .map(|procs| procs.iter().map(|p| p.pid() as u32).collect());
                finish_cpu_scan(
                    last_pid_times,
                    pid_stats,
                    live_pids.as_ref(),
                    tracking_cap(),
                );
                let procs = procs.unwrap_or_default();

                for proc in procs {
                    let pid = proc.pid() as u32;
                    // Without a --pid-list filter, a PID that vanished between being
                    // listed and being read here is silently skipped rather than
                    // reported not_found, matching the filtered path's intent (only
                    // explicitly-requested PIDs get a not_found report).
                    if let Ok(stat) = proc.stat() {
                        let (ppid, parent_comm) = if *verbose {
                            parent_from_stat(&stat, &mut parent_comm_cache)
                        } else {
                            (None, None)
                        };
                        let (uid, username) = if *verbose {
                            resolve_owner(pid, &mut username_cache)
                        } else {
                            (None, None)
                        };
                        let state = if *verbose { Some(stat.state) } else { None };
                        let mut entry = build_found_entry(
                            pid,
                            stat,
                            ppid,
                            parent_comm,
                            ticks_per_second,
                            interval_ns,
                            last_pid_times,
                            pid_stats,
                        );
                        entry.uid = uid;
                        entry.username = username;
                        entry.state = state;
                        entries.push(entry);
                    }
                }
            }

            (entries, total_busy, num_cpus, system_sampled_at)
        });

    if *debug {
        let found = entries.iter().filter(|e| e.found).count();
        let summary = format!("scanned {} processes", entries.len());
        debug_scan_summary("cpu", pid_filter, found, &summary, scan_start);
    }

    for entry in entries {
        if entry.found {
            // Build messages conditionally based on verbose flag
            let plain_string = if needs_plain {
                format_cpu_prose(
                    *verbose,
                    entry.pid,
                    &entry.comm,
                    entry.ppid,
                    entry.parent_comm.as_deref(),
                    entry.uid,
                    entry.username.as_deref(),
                    entry.state,
                    entry.cpu_time as f64 / 1_000_000.0,
                    entry.delta as f64 / 1_000_000.0,
                    entry.cpu_percent,
                    entry.avg_cpu_percent,
                    entry.max_cpu_percent,
                )
            } else {
                String::new()
            };

            let json_string = if needs_json {
                format_cpu_json(
                    *verbose,
                    entry.pid,
                    &entry.comm,
                    entry.ppid,
                    entry.parent_comm.as_deref(),
                    entry.uid,
                    entry.username.as_deref(),
                    entry.state,
                    entry.cpu_time as f64 / 1_000_000.0,
                    entry.delta as f64 / 1_000_000.0,
                    entry.cpu_percent,
                    entry.avg_cpu_percent,
                    entry.max_cpu_percent,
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
                json_output,
                &plain_string,
                &json_string,
                client,
                debug,
            )
            .await;
        } else {
            let plain_string = if needs_plain {
                format_cpu_not_found_prose(
                    *verbose,
                    entry.pid,
                    &entry.comm,
                    entry.ppid,
                    entry.parent_comm.as_deref(),
                    entry.uid,
                    entry.username.as_deref(),
                )
            } else {
                String::new()
            };
            let json_string = if needs_json {
                format_cpu_not_found_json(
                    *verbose,
                    entry.pid,
                    &entry.comm,
                    entry.ppid,
                    entry.parent_comm.as_deref(),
                    entry.uid,
                    entry.username.as_deref(),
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
                json_output,
                &plain_string,
                &json_string,
                client,
                debug,
            )
            .await;
        }
    }

    // System-wide CPU%: busy time accumulated across all cores since the last poll,
    // normalized to 0-100% (100% = every core fully busy), matching the convention
    // used by tools like top/htop's summary line rather than this file's per-PID
    // "100% = one core" scale. last_total_busy is only updated here, inside the
    // success guard, so a failed KernelStats read (num_cpus == 0) never poisons the
    // baseline with a fabricated "observed as zero" value.
    // CPU% is over the measured time since the previous system sample (the first
    // sample has no baseline, so calc_delta gives 0 busy time).
    if num_cpus > 0 {
        let busy_delta = calc_delta(total_busy, *last_total_busy);
        *last_total_busy = Some(total_busy);
        let previous_at = lock_state(&LAST_SYSTEM_SAMPLE_AT).replace(system_sampled_at);
        let elapsed_ns = elapsed_ns_since(previous_at, system_sampled_at, interval_ns);
        let system_cpu_percent = calc_system_cpu_percent(busy_delta, elapsed_ns, num_cpus);

        let plain_string = if needs_plain {
            format_system_cpu_prose(
                system_cpu_percent,
                num_cpus,
                busy_delta as f64 / 1_000_000.0,
            )
        } else {
            String::new()
        };
        let json_string = if needs_json {
            format_system_cpu_json(
                system_cpu_percent,
                num_cpus,
                busy_delta as f64 / 1_000_000.0,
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
            json_output,
            &plain_string,
            &json_string,
            client,
            debug,
        )
        .await;
    }

    Ok(())
}

/// Build a CpuEntry for a successfully-read PID, updating the per-PID delta/average/max
/// tracking state as a side effect. Shared by both the --pid-list-filtered and
/// all-processes gather paths so the accounting logic isn't duplicated between them.
///
/// CPU% is computed over the measured time since this process's previous sample;
/// `interval_ns` is only used when that's unknown. A process seen for the first time
/// (or a reused pid, detected by a changed starttime) has no baseline: the entry has
/// `has_baseline == false`, 0% and doesn't affect avg/max.
pub fn build_found_entry(
    pid: u32,
    stat: Stat,
    ppid: Option<u32>,
    parent_comm: Option<String>,
    ticks_per_second: u64,
    interval_ns: u64,
    last_pid_times: &mut HashMap<u32, u64>,
    pid_stats: &mut HashMap<u32, PidStats>,
) -> CpuEntry {
    let cpu_time = ticks_to_ns(stat.utime.saturating_add(stat.stime), ticks_per_second);
    let stats = pid_stats.entry(pid).or_default();
    let (delta, cpu_percent) = update_pid_cpu(
        stats,
        last_pid_times.get(&pid).copied(),
        cpu_time,
        stat.starttime,
        Instant::now(),
        interval_ns,
        current_poll_seq(),
    );
    let avg_cpu_percent = stats.avg_cpu_percent;
    let max_cpu_percent = stats.max_cpu_percent;

    last_pid_times.insert(pid, cpu_time);

    CpuEntry {
        pid,
        comm: stat.comm,
        found: true,
        ppid,
        parent_comm,
        // set by the caller, which has access to *verbose without threading it through
        // this already-8-argument helper
        uid: None,
        username: None,
        state: None,
        cpu_time,
        delta,
        has_baseline: cpu_percent.is_some(),
        cpu_percent: cpu_percent.unwrap_or(0.0),
        avg_cpu_percent,
        max_cpu_percent,
    }
}
