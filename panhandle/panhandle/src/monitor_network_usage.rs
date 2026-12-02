use std::{
    collections::{HashMap, HashSet},
    convert::TryInto,
    net::IpAddr,
    sync::{Arc, Mutex},
};

use network_interface::{NetworkInterface, NetworkInterfaceConfig};
use panhandle_common::{NetStats, SocketStatsEvent};
use procfs::{
    ProcError,
    process::{FDTarget, Process},
};
use reqwest::Client;
use serde_json::json;

use crate::helpers::*;
use crate::procfs_helpers::{
    ProcKey, current_poll_seq, enforce_cap, lock_state, next_poll_seq, tracking_cap,
};

/// Per-pid socket stats accumulated from `SocketStatsEvent` deltas read off the
/// `socket_events` ring buffer (see `consume_socket_stats_ebpf_map` in helpers.rs).
/// Shared between that consumer task and the reporting loop in this module.
///
/// Bound: every poll checks each entry's pid and removes it once the process is gone
/// (or the pid was reused, see `NetIdentity`); additionally the map is capped at
/// `tracking_cap()` entries, least-recently-seen evicted first.
pub type SharedNetStats = Arc<Mutex<HashMap<u32, NetStats>>>;

/// Identity and recency of a `SharedNetStats` entry, kept alongside it (NetStats is a
/// shared kernel/userspace struct, so it can't carry these itself).
#[derive(Clone, Copy, Debug, Default)]
pub struct NetIdentity {
    /// starttime of the process the stats belong to, pinned the first time a poll sees
    /// the pid alive. A different starttime later means pid reuse: the stats are reset.
    pub starttime: Option<u64>,
    /// Poll sequence number this entry was last seen at, for cap eviction.
    pub last_seen: u64,
}

/// pid -> identity for entries in `SharedNetStats`. Bound: pruned in lockstep with
/// `SharedNetStats` every poll (entries whose pid has no stats are dropped) and capped
/// at `tracking_cap()`.
static NET_IDENTITY: Mutex<Option<HashMap<u32, NetIdentity>>> = Mutex::new(None);

fn enforce_net_cap(
    map: &mut HashMap<u32, NetStats>,
    identity: &mut HashMap<u32, NetIdentity>,
    cap: usize,
) -> usize {
    let now = current_poll_seq();
    let evicted = enforce_cap(map, cap, |pid, _| {
        // never-polled entries count as just seen, so a burst of new pids can't
        // evict them before their first report
        identity.get(pid).map_or(now, |i| i.last_seen)
    });
    identity.retain(|pid, _| map.contains_key(pid));
    evicted
}

/// Cap `net_stats` at `cap` entries, evicting least-recently-seen first. Exposed for
/// testing; the monitor applies it with `tracking_cap()`.
pub fn enforce_net_stats_cap(net_stats: &SharedNetStats, cap: usize) -> usize {
    let mut map = lock_state(net_stats);
    let mut identity = lock_state(&NET_IDENTITY);
    enforce_net_cap(&mut map, identity.get_or_insert_with(HashMap::new), cap)
}

/// Fold one delta event into the accumulated stats for its pid.
pub fn apply_socket_stats_event(net_stats: &SharedNetStats, event: &SocketStatsEvent) {
    let mut map = lock_state(net_stats);
    if !map.contains_key(&event.pid) && map.len() >= tracking_cap() {
        // lock order: net_stats, then NET_IDENTITY (same as the poll)
        let mut identity = lock_state(&NET_IDENTITY);
        enforce_net_cap(
            &mut map,
            identity.get_or_insert_with(HashMap::new),
            tracking_cap().saturating_sub(1),
        );
    }
    let entry = map.entry(event.pid).or_default();
    entry.tcp_established = entry
        .tcp_established
        .saturating_add_signed(event.tcp_established_delta);
    entry.tcp_syn_recv = entry
        .tcp_syn_recv
        .saturating_add_signed(event.tcp_syn_recv_delta);
    entry.tcp_close_wait = entry
        .tcp_close_wait
        .saturating_add_signed(event.tcp_close_wait_delta);
    entry.tcp_time_wait = entry
        .tcp_time_wait
        .saturating_add_signed(event.tcp_time_wait_delta);
    entry.tcp_fin_wait = entry
        .tcp_fin_wait
        .saturating_add_signed(event.tcp_fin_wait_delta);
    if event.udp_sockets_set != 0 {
        entry.udp_sockets = entry.udp_sockets.max(1);
    }
    entry.bytes_sent = entry.bytes_sent.saturating_add(event.bytes_sent_delta);
    entry.bytes_recv = entry.bytes_recv.saturating_add(event.bytes_recv_delta);
    entry.packets_sent = entry.packets_sent.saturating_add(event.packets_sent_delta);
    entry.packets_recv = entry.packets_recv.saturating_add(event.packets_recv_delta);
}

/// Copy every entry for a poll. The UDP flag is per interval: it's taken out of the map
/// here, under the same lock, so a UDP event arriving during the poll counts for the
/// next one instead of being lost.
pub fn snapshot_net_stats(net_stats: &SharedNetStats) -> Vec<(u32, NetStats)> {
    let mut map = lock_state(net_stats);
    map.iter_mut()
        .map(|(&pid, stats)| {
            let snapshot = *stats;
            stats.udp_sockets = 0;
            (pid, snapshot)
        })
        .collect()
}

/// Remove `snapshot`'s totals from `stats` after a pid reuse: the snapshot belonged to
/// the pid's previous holder, and anything added since the snapshot to the new one.
pub fn subtract_net_snapshot(stats: &mut NetStats, snapshot: &NetStats) {
    stats.tcp_established = stats
        .tcp_established
        .saturating_sub(snapshot.tcp_established);
    stats.tcp_syn_recv = stats.tcp_syn_recv.saturating_sub(snapshot.tcp_syn_recv);
    stats.tcp_close_wait = stats.tcp_close_wait.saturating_sub(snapshot.tcp_close_wait);
    stats.tcp_time_wait = stats.tcp_time_wait.saturating_sub(snapshot.tcp_time_wait);
    stats.tcp_fin_wait = stats.tcp_fin_wait.saturating_sub(snapshot.tcp_fin_wait);
    stats.bytes_sent = stats.bytes_sent.saturating_sub(snapshot.bytes_sent);
    stats.bytes_recv = stats.bytes_recv.saturating_sub(snapshot.bytes_recv);
    stats.packets_sent = stats.packets_sent.saturating_sub(snapshot.packets_sent);
    stats.packets_recv = stats.packets_recv.saturating_sub(snapshot.packets_recv);
}

// Fully-owned per-PID data gathered during the blocking scan phase, so the reporting
// loop afterward only needs to do async formatting/output work.
struct NetworkEntry {
    pid: u32,
    comm: String,
    ppid: Option<u32>,
    parent_comm: Option<String>,
    uid: Option<u32>,
    username: Option<String>,
    state: Option<char>,
    nic: String,
    ip: String,
    mac: String,
    stats: NetStats,
}

/// Plain-text rendering of a socket stats entry. `verbose` includes parent/owner/state
/// fields; the compact form keeps just PID/comm plus the socket counters.
pub fn format_socket_prose(
    verbose: bool,
    pid: u32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
    uid: Option<u32>,
    username: Option<&str>,
    state: Option<char>,
    nic: &str,
    ip: &str,
    mac: &str,
    stats: &NetStats,
    bytes_sent_mb: u64,
    bytes_recv_mb: u64,
) -> String {
    if verbose {
        let ppid_val = ppid.unwrap_or(0);
        let parent_comm_val = parent_comm.unwrap_or("unknown");
        let (uid_val, username_val) = format_owner(uid, username);
        let state_prose = format_state_prose(state);
        format!(
            "Type: sock, PID: {}, Comm: {}, Parent PID: {}, Parent Comm: {}, User ID: {}, User: {}, State: {}, NIC: {}, IP: {}, MAC: {}, Established: {}, Syn Recv: {}, Close Wait: {}, Fin Wait: {}, Time Wait: {}, UDP: {}, Sent: {} MB, Received: {} MB, Packets Sent: {}, Packets Received: {}",
            pid,
            comm,
            ppid_val,
            parent_comm_val,
            uid_val,
            username_val,
            state_prose,
            nic,
            ip,
            mac,
            stats.tcp_established,
            stats.tcp_syn_recv,
            stats.tcp_close_wait,
            stats.tcp_fin_wait,
            stats.tcp_time_wait,
            stats.udp_sockets,
            bytes_sent_mb,
            bytes_recv_mb,
            stats.packets_sent,
            stats.packets_recv
        )
    } else {
        format!(
            "Type: sock, PID: {}, Comm: {}, NIC: {}, IP: {}, MAC: {}, Established: {}, Syn Recv: {}, Close Wait: {}, Fin Wait: {}, Time Wait: {}, UDP: {}, Sent: {} MB, Received: {} MB, Packets Sent: {}, Packets Received: {}",
            pid,
            comm,
            nic,
            ip,
            mac,
            stats.tcp_established,
            stats.tcp_syn_recv,
            stats.tcp_close_wait,
            stats.tcp_fin_wait,
            stats.tcp_time_wait,
            stats.udp_sockets,
            bytes_sent_mb,
            bytes_recv_mb,
            stats.packets_sent,
            stats.packets_recv
        )
    }
}

/// JSON rendering of a socket stats entry, mirroring `format_socket_prose`. `verbose`
/// includes parent/owner/state fields; the compact form keeps just PID/comm plus the
/// socket counters. Built via the `json!` macro, so every string field is escaped by
/// serde_json and the document is always valid JSON.
pub fn format_socket_json(
    verbose: bool,
    pid: u32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
    uid: Option<u32>,
    username: Option<&str>,
    state: Option<char>,
    nic: &str,
    ip: &str,
    mac: &str,
    stats: &NetStats,
    bytes_sent_mb: u64,
    bytes_recv_mb: u64,
) -> String {
    if verbose {
        let ppid_val = ppid.unwrap_or(0);
        let parent_comm_val = parent_comm.unwrap_or("unknown");
        let (uid_val, username_val) = format_owner(uid, username);
        let state_val = format_state(state);
        json!({
            "Type": "sock",
            "PID": pid,
            "Comm": comm,
            "PPID": ppid_val,
            "Parent_Comm": parent_comm_val,
            "UID": uid_val,
            "Username": username_val,
            "State": state_val,
            "NIC": nic,
            "IP": ip,
            "MAC": mac,
            "ESTAB": stats.tcp_established,
            "SYN_RECV": stats.tcp_syn_recv,
            "CLOSE_WAIT": stats.tcp_close_wait,
            "FIN_WAIT": stats.tcp_fin_wait,
            "TIME_WAIT": stats.tcp_time_wait,
            "UDP": stats.udp_sockets,
            "MB_Sent": bytes_sent_mb,
            "MB_Recv": bytes_recv_mb,
            "Packets_Sent": stats.packets_sent,
            "Packets_Recv": stats.packets_recv,
        })
        .to_string()
    } else {
        json!({
            "Type": "sock",
            "PID": pid,
            "Comm": comm,
            "NIC": nic,
            "IP": ip,
            "MAC": mac,
            "ESTAB": stats.tcp_established,
            "SYN_RECV": stats.tcp_syn_recv,
            "CLOSE_WAIT": stats.tcp_close_wait,
            "FIN_WAIT": stats.tcp_fin_wait,
            "TIME_WAIT": stats.tcp_time_wait,
            "UDP": stats.udp_sockets,
            "MB_Sent": bytes_sent_mb,
            "MB_Recv": bytes_recv_mb,
            "Packets_Sent": stats.packets_sent,
            "Packets_Recv": stats.packets_recv,
        })
        .to_string()
    }
}

/// Remove entries for PIDs whose process no longer exists from the shared accumulator.
/// Without this, a pid that ever sent/received data would stay in `net_stats` forever,
/// growing it unboundedly on a long-running host - extracted so this eviction step is
/// independently testable without needing real procfs state to decide which pids are
/// "dead" (that determination is the caller's job; this just does the removal).
pub fn prune_dead_pids(net_stats: &SharedNetStats, dead_pids: Vec<u32>) {
    if dead_pids.is_empty() {
        return;
    }
    let mut map = lock_state(net_stats);
    let mut identity = lock_state(&NET_IDENTITY);
    let identity = identity.get_or_insert_with(HashMap::new);
    for pid in dead_pids {
        map.remove(&pid);
        identity.remove(&pid);
    }
}

/// Outcome of checking one `SharedNetStats` entry against its live process.
#[derive(Debug, PartialEq, Eq)]
pub enum NetIdentityCheck {
    /// Same process as before (or first sight): keep the accumulated stats.
    Same,
    /// The pid now belongs to a different process: the accumulated stats are stale.
    Reused,
}

/// Pin `pid`'s entry to `key.starttime`, reporting whether the pid was reused since the
/// stats were first attributed to it.
pub fn check_net_identity(
    identity: &mut HashMap<u32, NetIdentity>,
    key: ProcKey,
    seq: u64,
) -> NetIdentityCheck {
    let entry = identity.entry(key.pid).or_default();
    let result = match entry.starttime {
        Some(st) if st != key.starttime => NetIdentityCheck::Reused,
        _ => NetIdentityCheck::Same,
    };
    entry.starttime = Some(key.starttime);
    entry.last_seen = seq;
    result
}

/// Readlink target of /proc/<pid>/ns/net, e.g. "net:[4026531840]", parsed to the
/// namespace inode.
pub fn parse_netns_link(link: &str) -> Option<u64> {
    link.strip_prefix("net:[")?.strip_suffix(']')?.parse().ok()
}

fn netns_inode(pid: u32) -> Option<u64> {
    let link = std::fs::read_link(format!("/proc/{}/ns/net", pid)).ok()?;
    parse_netns_link(link.to_str()?)
}

/// socket inode -> local address, from one read of a namespace's
/// /proc/<pid>/net/{tcp,tcp6,udp,udp6}. TCP entries take precedence over UDP ones.
pub type SocketTable = HashMap<u64, IpAddr>;

fn read_socket_table(proc: &Process) -> SocketTable {
    let mut table = SocketTable::new();
    let udp = proc
        .udp()
        .unwrap_or_default()
        .into_iter()
        .chain(proc.udp6().unwrap_or_default())
        .map(|e| (e.inode, e.local_address.ip()));
    table.extend(udp);
    let tcp = proc
        .tcp()
        .unwrap_or_default()
        .into_iter()
        .chain(proc.tcp6().unwrap_or_default())
        .map(|e| (e.inode, e.local_address.ip()));
    table.extend(tcp);
    table
}

/// Socket tables for the network namespaces seen during one poll, keyed by namespace
/// inode. Built fresh each poll and dropped at its end (no carry-over), so it's bounded
/// by the number of namespaces with active pids and can't go stale.
#[derive(Default)]
pub struct NetnsTables {
    tables: HashMap<u64, SocketTable>,
}

impl NetnsTables {
    pub fn len(&self) -> usize {
        self.tables.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tables.is_empty()
    }

    /// Insert a pre-built table (for tests).
    pub fn insert(&mut self, netns: u64, table: SocketTable) {
        self.tables.insert(netns, table);
    }

    /// The table for `netns`, reading it via `proc` on first use this poll.
    fn get_or_read(&mut self, netns: u64, proc: &Process) -> &SocketTable {
        self.tables
            .entry(netns)
            .or_insert_with(|| read_socket_table(proc))
    }
}

/// Interface name and address reported for a process whose sockets are bound to the
/// wildcard address (0.0.0.0 / ::), i.e. listening on every interface.
pub const ANY_INTERFACE: (&str, &str) = ("any", "*");

/// First non-loopback local address among `owned_inodes` that belongs to a known
/// interface; failing that, `ANY_INTERFACE` if one of them is bound to the wildcard
/// address.
pub fn match_owned_sockets(
    owned_inodes: &[u64],
    table: &SocketTable,
    interfaces: &[NetworkInterface],
) -> Option<(String, String)> {
    // an IPv4-mapped IPv6 address (::ffff:a.b.c.d, a v4 peer on a dual-stack socket)
    // is matched as the IPv4 address it stands for
    let addrs: Vec<IpAddr> = owned_inodes
        .iter()
        .filter_map(|inode| table.get(inode))
        .map(|ip| ip.to_canonical())
        .collect();
    addrs
        .iter()
        .filter(|ip| !ip.is_loopback())
        .find_map(|ip| ip_to_interface(*ip, interfaces))
        .or_else(|| {
            addrs
                .iter()
                .any(|ip| ip.is_unspecified())
                .then(|| (ANY_INTERFACE.0.to_string(), ANY_INTERFACE.1.to_string()))
        })
}

/// Network monitoring main function
pub async fn monitor_network_usage(
    net_stats: &SharedNetStats,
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

    // Gather all procfs/netlink data up front (off the async executor) so the reporting
    // loop below only does formatting/output work, keeping blocking I/O off the shared
    // tokio worker threads for as short a window as possible.
    let entries: Vec<NetworkEntry> = tokio::task::block_in_place(|| {
        // Snapshot the accumulated stats without holding the lock during the procfs
        // scan below - the ring-buffer consumer task keeps folding new deltas into
        // this map concurrently, and we don't want to block it (or hold a lock across
        // blocking syscalls) for the whole scan.
        let snapshot = snapshot_net_stats(net_stats);
        let seq = next_poll_seq();
        let pid_set: Option<HashSet<u32>> = pid_list.as_ref().map(|p| p.iter().copied().collect());
        // Per-namespace socket tables, rebuilt each poll (see NetnsTables).
        let mut netns_tables = NetnsTables::default();
        // pids whose stats predate a pid reuse, reset below.
        let mut reused_pids: Vec<(u32, NetStats)> = Vec::new();

        // Fetch the interface list once per poll cycle instead of once (or twice) per PID.
        let interfaces = NetworkInterface::show().unwrap_or_default();
        let mut entries = Vec::new();
        // PIDs whose process no longer exists, pruned from the accumulator below once
        // the scan is done. Without this, a pid that ever sent/received data would stay
        // in the map forever, growing it unboundedly on a long-running host.
        let mut dead_pids = Vec::new();
        // Cache of uid -> username, scoped to this single poll (dropped when it ends),
        // so N processes owned by the same user cost one username lookup instead of N
        // when --verbose is set -- this can hit network-backed NSS (LDAP).
        let mut username_cache: HashMap<u32, String> = HashMap::new();
        // Cache of ppid -> parent comm, scoped to this single poll (dropped when it
        // ends), so N processes sharing the same parent cost one /proc/<ppid>/stat read
        // instead of N when --verbose is set.
        let mut parent_comm_cache: HashMap<u32, String> = HashMap::new();

        for (pid, stats) in snapshot {
            // Liveness first, so idle entries for exited pids are pruned too. Only a
            // definite "no such process" counts as dead; other errors (e.g. a transient
            // read failure) leave the entry alone.
            let proc = match i32::try_from(pid).map(Process::new) {
                Ok(Ok(proc)) => proc,
                Ok(Err(ProcError::NotFound(_))) | Err(_) => {
                    dead_pids.push(pid);
                    continue;
                }
                Ok(Err(_)) => continue,
            };
            let stat = match proc.stat() {
                Ok(stat) => stat,
                Err(ProcError::NotFound(_)) => {
                    dead_pids.push(pid);
                    continue;
                }
                Err(_) => continue,
            };

            let key = ProcKey::new(pid, stat.starttime);
            let reused = {
                let mut identity = lock_state(&NET_IDENTITY);
                check_net_identity(identity.get_or_insert_with(HashMap::new), key, seq)
            };
            if reused == NetIdentityCheck::Reused {
                // The stats belong to a previous holder of this pid.
                reused_pids.push((pid, stats));
                continue;
            }

            if !stats.has_activity() {
                continue;
            }

            // apply PID filter if provided
            if let Some(pids) = &pid_set
                && !pids.contains(&pid)
            {
                continue;
            }

            // Only get parent info if verbose flag is set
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

            // Only get owner info if verbose flag is set
            let (uid, username, state) = if *verbose {
                let (uid, username) = match get_process_uid(pid) {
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

            let (nic, ip, mac) =
                network_info_with_tables(&proc, pid, &interfaces, &mut netns_tables);

            entries.push(NetworkEntry {
                pid,
                comm: stat.comm,
                ppid,
                parent_comm,
                uid,
                username,
                state,
                nic,
                ip,
                mac,
                stats,
            });
        }

        prune_dead_pids(net_stats, dead_pids);
        {
            let mut map = lock_state(net_stats);
            let mut identity = lock_state(&NET_IDENTITY);
            let identity = identity.get_or_insert_with(HashMap::new);
            for (pid, old) in reused_pids {
                // drop the previous holder's totals but keep deltas that arrived since
                // the snapshot, and the new pinned identity
                if let Some(stats) = map.get_mut(&pid) {
                    subtract_net_snapshot(stats, &old);
                }
            }
            // identities whose stats are gone (pruned/evicted) are dropped too
            identity.retain(|pid, _| map.contains_key(pid));
            enforce_net_cap(&mut map, identity, tracking_cap());
        }

        entries
    });

    if *debug {
        let summary = format!("scanned {} active entries", entries.len());
        debug_scan_summary("network", pid_list, entries.len(), &summary, scan_start);
    }

    for entry in entries {
        // send all info to print function
        report_network_stats(
            entry.pid,
            &entry.comm,
            entry.ppid,
            entry.parent_comm.as_deref(),
            entry.uid,
            entry.username.as_deref(),
            entry.state,
            &entry.nic,
            &entry.ip,
            &entry.mac,
            &entry.stats,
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

// Format and output network statistics for a single process
async fn report_network_stats(
    pid: u32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
    uid: Option<u32>,
    username: Option<&str>,
    state: Option<char>,
    nic: &str,
    ip: &str,
    mac: &str,
    stats: &NetStats,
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
    let bytes_sent_mb = stats.bytes_sent / (1024 * 1024);
    let bytes_recv_mb = stats.bytes_recv / (1024 * 1024);

    // Build messages conditionally based on verbose flag
    let (plain_string, json_string) = if *verbose {
        // Verbose mode: include parent and owner info
        let plain = if needs_plain {
            format_socket_prose(
                true,
                pid,
                comm,
                ppid,
                parent_comm,
                uid,
                username,
                state,
                nic,
                ip,
                mac,
                stats,
                bytes_sent_mb,
                bytes_recv_mb,
            )
        } else {
            String::new()
        };

        let json_string = if needs_json {
            format_socket_json(
                true,
                pid,
                comm,
                ppid,
                parent_comm,
                uid,
                username,
                state,
                nic,
                ip,
                mac,
                stats,
                bytes_sent_mb,
                bytes_recv_mb,
            )
        } else {
            String::new()
        };

        (plain, json_string)
    } else {
        // Non-verbose mode: exclude parent info
        let plain = if needs_plain {
            format_socket_prose(
                false,
                pid,
                comm,
                ppid,
                parent_comm,
                uid,
                username,
                state,
                nic,
                ip,
                mac,
                stats,
                bytes_sent_mb,
                bytes_recv_mb,
            )
        } else {
            String::new()
        };

        let json_string = if needs_json {
            format_socket_json(
                false,
                pid,
                comm,
                ppid,
                parent_comm,
                uid,
                username,
                state,
                nic,
                ip,
                mac,
                stats,
                bytes_sent_mb,
                bytes_recv_mb,
            )
        } else {
            String::new()
        };

        (plain, json_string)
    };

    // Output via configured channels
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

// Get network info for a PID (interface, ip, mac)
pub fn get_network_info(pid: u32, interfaces: &[NetworkInterface]) -> (String, String, String) {
    let connection = get_active_connection_info(pid, interfaces);
    network_info_from_connection(connection, interfaces)
}

/// `get_network_info` for an already-open process, sharing socket tables across all
/// pids of the same network namespace within one poll.
fn network_info_with_tables(
    proc: &Process,
    pid: u32,
    interfaces: &[NetworkInterface],
    tables: &mut NetnsTables,
) -> (String, String, String) {
    let connection = connection_info_with_tables(proc, pid, interfaces, Some(tables));
    network_info_from_connection(connection, interfaces)
}

fn network_info_from_connection(
    connection: Option<(String, String)>,
    interfaces: &[NetworkInterface],
) -> (String, String, String) {
    match connection {
        Some((iface_name, ip)) if (iface_name.as_str(), ip.as_str()) == ANY_INTERFACE => {
            (iface_name, ip, "*".into())
        }
        Some((iface_name, ip)) => match interfaces.iter().find(|i| i.name == iface_name) {
            Some(iface) => {
                let mac = iface
                    .mac_addr
                    .clone()
                    .unwrap_or_else(|| "00:00:00:00:00:00".to_string());
                (iface_name, ip, mac)
            }
            None => unknown_network_info(),
        },
        // No socket with a known local address: don't guess an interface.
        None => unknown_network_info(),
    }
}

fn unknown_network_info() -> (String, String, String) {
    (
        "unknown".into(),
        "0.0.0.0".into(),
        "00:00:00:00:00:00".into(),
    )
}

// Get interface name and IP from process connections.
//
// /proc/<pid>/net/{tcp,tcp6,udp,udp6} reflect the whole network namespace, not
// sockets this specific pid owns - for the common case of processes sharing the
// default netns, every pid would see the exact same table. Cross-reference against
// this pid's own open file descriptors (/proc/<pid>/fd) to find which socket inodes
// actually belong to it, then only match those against the (shared) net tables.
pub(crate) fn get_active_connection_info(
    pid: u32,
    interfaces: &[NetworkInterface],
) -> Option<(String, String)> {
    let proc = Process::new(pid.try_into().ok()?).ok()?;
    connection_info_with_tables(&proc, pid, interfaces, None)
}

fn connection_info_with_tables(
    proc: &Process,
    pid: u32,
    interfaces: &[NetworkInterface],
    tables: Option<&mut NetnsTables>,
) -> Option<(String, String)> {
    let owned_inodes: Vec<u64> = proc
        .fd()
        .ok()?
        .take(crate::monitor_io_usage::MAX_FDINFO_READS)
        .filter_map(|fd| fd.ok())
        .filter_map(|fd| match fd.target {
            FDTarget::Socket(inode) => Some(inode),
            _ => None,
        })
        .collect();

    if owned_inodes.is_empty() {
        return None;
    }

    // The tables are per network namespace, so read them once per namespace per poll;
    // fall back to reading them for just this pid if its namespace can't be resolved.
    match (tables, netns_inode(pid)) {
        (Some(tables), Some(netns)) => {
            match_owned_sockets(&owned_inodes, tables.get_or_read(netns, proc), interfaces)
        }
        _ => match_owned_sockets(&owned_inodes, &read_socket_table(proc), interfaces),
    }
}

// Match an IP address (from either address family) to the interface that owns it.
pub fn ip_to_interface(ip: IpAddr, interfaces: &[NetworkInterface]) -> Option<(String, String)> {
    for iface in interfaces {
        for addr in &iface.addr {
            if addr.ip() == ip {
                return Some((iface.name.clone(), ip.to_string()));
            }
        }
    }
    None
}
