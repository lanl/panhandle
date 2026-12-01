use std::{
    collections::{HashMap, HashSet},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
};

use machine_info::{GraphicsProcessUtilization, GraphicsUsage, Machine};
use procfs::process::Process;
use reqwest::Client;

use crate::helpers::*;

/*
Monitors gpu usage per pid and globally per gpu
Two output messages:
Per process messages contain:
- PID
- Comm (process name)
- PPID (if verbose)
- Parent_Comm (if verbose)
- GPU ID (NVML device index)
- "VRAM" percentage: NVML's per-process memory *utilisation*, i.e. the share of time
  the memory controller was busy (bandwidth), NOT the share of VRAM occupied
- Encoder/Decoder usage

Per GPU messages contain:
- GPU ID
- GPU utilization percentage
- "VRAM" percentage: device memory utilisation (bandwidth), NOT occupancy
- VRAM used, in MB (this one is real occupancy)
- Encoder/Decoder usage
- Temperature

The "VRAM"/"VRAM_Percent" names are kept for output compatibility. Occupancy as a
percentage would need the device's total memory, which machine-info only exposes through
its heavyweight (and equally panicky) system_info().
*/

/// `machine.graphics_status()`, with its panics contained. machine-info unwrap()s every
/// NVML call, so an idle GPU (process utilisation NotFound) or one without NVENC
/// (encoder utilisation NotSupported) panics inside it; uncaught, that would kill the
/// monitor task for good. A panicking poll is logged and skipped instead.
/// Note: the process-wide panic hook still runs (and logs) before the unwind is caught.
pub fn sample_graphics(machine: &Machine) -> Option<Vec<GraphicsUsage>> {
    match catch_unwind(AssertUnwindSafe(|| machine.graphics_status())) {
        Ok(gpus) => Some(gpus),
        Err(panic) => {
            let why = panic
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| panic.downcast_ref::<&str>().copied())
                .unwrap_or("unknown panic");
            log::warn!("GPU sampling failed, skipping this poll: {}", why);
            None
        }
    }
}

/// Collapse NVML's per-process samples to one record per pid: process_utilization_stats
/// returns one sample per pid per sampling period still in its buffer, so a pid can
/// appear several times. Each field keeps its maximum across the pid's samples. Order
/// follows each pid's first appearance. The dedupe set lives only for this call.
pub fn dedupe_gpu_processes(
    processes: Vec<GraphicsProcessUtilization>,
) -> Vec<GraphicsProcessUtilization> {
    let mut index: HashMap<u32, usize> = HashMap::new();
    let mut out: Vec<GraphicsProcessUtilization> = Vec::new();
    for p in processes {
        match index.get(&p.pid) {
            Some(&i) => {
                let existing = &mut out[i];
                existing.gpu = existing.gpu.max(p.gpu);
                existing.memory = existing.memory.max(p.memory);
                existing.encoder = existing.encoder.max(p.encoder);
                existing.decoder = existing.decoder.max(p.decoder);
            }
            None => {
                index.insert(p.pid, out.len());
                out.push(p);
            }
        }
    }
    out
}

// Fully-owned per-process GPU data gathered during the blocking scan phase.
struct GpuProcessEntry {
    pid: u32,
    comm: String,
    ppid: Option<u32>,
    parent_comm: Option<String>,
    uid: Option<u32>,
    username: Option<String>,
    gpu_id: u32,
    vram_percent: u32,
    encoder_percent: u32,
    decoder_percent: u32,
}

// Fully-owned per-GPU data gathered during the blocking scan phase.
struct GpuEntry {
    id: String,
    gpu_percent: u32,
    vram_percent: u32,
    vram_mb: u64,
    encoder_percent: u32,
    decoder_percent: u32,
    temperature: u32,
    processes: Vec<GpuProcessEntry>,
}

/// Plain-text rendering of a per-process GPU entry. `verbose` includes parent/owner
/// fields; the compact form keeps just PID/comm plus the GPU percentages.
pub fn format_gpu_prose(
    verbose: bool,
    pid: u32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
    uid: Option<u32>,
    username: Option<&str>,
    gpu_id: u32,
    vram_percent: u32,
    encoder_percent: u32,
    decoder_percent: u32,
) -> String {
    if verbose {
        let ppid_val = ppid.unwrap_or(0);
        let parent_comm_val = parent_comm.unwrap_or("unknown");
        let (uid_val, username_val) = format_owner(uid, username);
        format!(
            "Type: gpu, PID: {}, Comm: {}, Parent PID: {}, Parent Comm: {}, User ID: {}, User: {}, GPU: {}, VRAM: {}%, Encoder: {}%, Decoder: {}%",
            pid,
            comm,
            ppid_val,
            parent_comm_val,
            uid_val,
            username_val,
            gpu_id,
            vram_percent,
            encoder_percent,
            decoder_percent
        )
    } else {
        format!(
            "Type: gpu, PID: {}, Comm: {}, GPU: {}, VRAM: {}%, Encoder: {}%, Decoder: {}%",
            pid, comm, gpu_id, vram_percent, encoder_percent, decoder_percent
        )
    }
}

/// Plain-text rendering of a per-GPU summary line, including the temperature in °C.
pub fn format_gpu_summary_prose(
    gpu_id: &str,
    gpu_percent: u32,
    vram_percent: u32,
    vram_mb: u64,
    encoder_percent: u32,
    decoder_percent: u32,
    temperature: u32,
) -> String {
    format!(
        "Type: gpu, GPU: {}, Utilization: {}%, VRAM: {}%, VRAM Used: {} MB, Encoder: {}%, Decoder: {}%, Temperature: {}°C",
        gpu_id, gpu_percent, vram_percent, vram_mb, encoder_percent, decoder_percent, temperature
    )
}

/// JSON rendering of a per-process GPU entry, mirroring `format_gpu_prose`. `verbose`
/// includes parent/owner fields; the compact form keeps just PID/comm plus the GPU
/// percentages. All string fields are escaped via `json_quoted` so the document is
/// always valid JSON even if a comm or username contains quotes or control characters.
pub fn format_gpu_process_json(
    verbose: bool,
    pid: u32,
    comm: &str,
    ppid: Option<u32>,
    parent_comm: Option<&str>,
    uid: Option<u32>,
    username: Option<&str>,
    gpu_id: u32,
    vram_percent: u32,
    encoder_percent: u32,
    decoder_percent: u32,
) -> String {
    if verbose {
        let ppid_val = ppid.unwrap_or(0);
        let parent_comm_val = parent_comm.unwrap_or("unknown");
        let (uid_val, username_val) = format_owner(uid, username);
        format!(
            "{{\"Type\": \"gpu\", \"PID\": {}, \"Comm\": {}, \"PPID\": {}, \"Parent_Comm\": {}, \"UID\": {}, \"Username\": {}, \"GPU_ID\": {}, \"VRAM_Percent\": {}, \"Encoder_Percent\": {}, \"Decoder_Percent\": {}}}",
            pid,
            json_quoted(comm),
            ppid_val,
            json_quoted(parent_comm_val),
            json_quoted(&uid_val),
            json_quoted(&username_val),
            gpu_id,
            vram_percent,
            encoder_percent,
            decoder_percent
        )
    } else {
        format!(
            "{{\"Type\": \"gpu\", \"PID\": {}, \"Comm\": {}, \"GPU_ID\": {}, \"VRAM_Percent\": {}, \"Encoder_Percent\": {}, \"Decoder_Percent\": {}}}",
            pid,
            json_quoted(comm),
            gpu_id,
            vram_percent,
            encoder_percent,
            decoder_percent
        )
    }
}

/// JSON rendering of a per-GPU summary line, mirroring `format_gpu_summary_prose`.
/// The GPU_ID is an NVML UUID string (e.g. "GPU-6e6f..." or "00000000:01:00.0"), so it
/// must be quoted and escaped via `json_quoted` -- the previous unquoted interpolation
/// produced invalid JSON whenever the id was a UUID rather than a bare number.
pub fn format_gpu_summary_json(
    gpu_id: &str,
    gpu_percent: u32,
    vram_percent: u32,
    vram_mb: u64,
    encoder_percent: u32,
    decoder_percent: u32,
    temperature: u32,
) -> String {
    format!(
        "{{\"Type\": \"gpu\", \"GPU_ID\": {}, \"GPU_Percent\": {}, \"VRAM_Percent\": {}, \"VRAM_MB\": {}, \"Encoder_Percent\": {}, \"Decoder_Percent\": {}, \"Temperature_C\": {}}}",
        json_quoted(gpu_id),
        gpu_percent,
        vram_percent,
        vram_mb,
        encoder_percent,
        decoder_percent,
        temperature
    )
}

pub async fn monitor_gpu_usage(
    machine: &Machine,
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

    // Gather the NVML query and procfs lookups up front (off the async executor) so the
    // reporting loop below only does formatting/output work.
    let gpus: Vec<GpuEntry> = tokio::task::block_in_place(|| {
        let mut gpus = Vec::new();
        let pid_set: Option<HashSet<u32>> = pid_list.as_ref().map(|p| p.iter().copied().collect());
        let Some(statuses) = sample_graphics(machine) else {
            return gpus;
        };
        // Cache of uid -> username, scoped to this single poll, so N processes owned by
        // the same user cost one username lookup instead of N when --verbose is set --
        // this can hit network-backed NSS (LDAP).
        let mut username_cache: HashMap<u32, String> = HashMap::new();
        // Cache of ppid -> parent comm, scoped to this single poll, so N processes
        // sharing the same parent (common: many children of one shell/container-init)
        // cost one /proc/<ppid>/stat read instead of N when --verbose is set.
        let mut parent_comm_cache: HashMap<u32, String> = HashMap::new();

        // graphics_status() enumerates devices in NVML index order.
        for (gpu_index, gpu) in statuses.into_iter().enumerate() {
            let mut processes = Vec::new();

            for process in dedupe_gpu_processes(gpu.processes) {
                if let Some(pids) = &pid_set
                    && !pids.contains(&process.pid)
                {
                    continue;
                }

                // One /proc/<pid>/stat read gives both comm and ppid.
                let stat = if process.pid > 0 {
                    Process::new(process.pid as i32).and_then(|p| p.stat()).ok()
                } else {
                    None
                };
                let comm = stat
                    .as_ref()
                    .map(|s| s.comm.clone())
                    .unwrap_or_else(|| "unknown".to_string());

                // Retrieve parent process info only if verbose flag is set
                let (ppid, parent_comm) = if *verbose {
                    match &stat {
                        Some(stat) => {
                            let parent_pid = stat.ppid as u32;
                            let parent_name =
                                cached_parent_comm(&mut parent_comm_cache, parent_pid);
                            (Some(parent_pid), Some(parent_name))
                        }
                        None => (Some(0), Some("unknown".to_string())),
                    }
                } else {
                    (None, None)
                };

                // Retrieve owner info only if verbose flag is set
                let (uid, username) = if *verbose && process.pid > 0 {
                    match get_process_uid(process.pid) {
                        Some(uid) => {
                            let username = username_cache
                                .entry(uid)
                                .or_insert_with(|| resolve_username(uid))
                                .clone();
                            (Some(uid), Some(username))
                        }
                        None => (None, Some("unknown".to_string())),
                    }
                } else {
                    (None, None)
                };

                processes.push(GpuProcessEntry {
                    pid: process.pid,
                    comm,
                    ppid,
                    parent_comm,
                    uid,
                    username,
                    // machine-info's `gpu` field is the process's SM utilisation, not a
                    // device id
                    gpu_id: gpu_index as u32,
                    vram_percent: process.memory,
                    encoder_percent: process.encoder,
                    decoder_percent: process.decoder,
                });
            }

            gpus.push(GpuEntry {
                id: gpu.id,
                gpu_percent: gpu.gpu,
                vram_percent: gpu.memory_usage,
                vram_mb: gpu.memory_used / (1024 * 1024),
                encoder_percent: gpu.encoder,
                decoder_percent: gpu.decoder,
                temperature: gpu.temperature,
                processes,
            });
        }

        gpus
    });

    if *debug {
        let matched: usize = gpus.iter().map(|g| g.processes.len()).sum();
        debug_scan_summary("gpu", pid_list, matched, "scanned", scan_start);
    }

    for gpu in gpus {
        for process in gpu.processes {
            let (plain_string, json_string) = if *verbose {
                let plain = if needs_plain {
                    format_gpu_prose(
                        true,
                        process.pid,
                        &process.comm,
                        process.ppid,
                        process.parent_comm.as_deref(),
                        process.uid,
                        process.username.as_deref(),
                        process.gpu_id,
                        process.vram_percent,
                        process.encoder_percent,
                        process.decoder_percent,
                    )
                } else {
                    String::new()
                };

                let json = if needs_json {
                    format_gpu_process_json(
                        true,
                        process.pid,
                        &process.comm,
                        process.ppid,
                        process.parent_comm.as_deref(),
                        process.uid,
                        process.username.as_deref(),
                        process.gpu_id,
                        process.vram_percent,
                        process.encoder_percent,
                        process.decoder_percent,
                    )
                } else {
                    String::new()
                };

                (plain, json)
            } else {
                let plain = if needs_plain {
                    format_gpu_prose(
                        false,
                        process.pid,
                        &process.comm,
                        process.ppid,
                        process.parent_comm.as_deref(),
                        process.uid,
                        process.username.as_deref(),
                        process.gpu_id,
                        process.vram_percent,
                        process.encoder_percent,
                        process.decoder_percent,
                    )
                } else {
                    String::new()
                };

                let json = if needs_json {
                    format_gpu_process_json(
                        false,
                        process.pid,
                        &process.comm,
                        process.ppid,
                        process.parent_comm.as_deref(),
                        process.uid,
                        process.username.as_deref(),
                        process.gpu_id,
                        process.vram_percent,
                        process.encoder_percent,
                        process.decoder_percent,
                    )
                } else {
                    String::new()
                };

                (plain, json)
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

        // construct the global (per gpu) messages
        let plain_string = if needs_plain {
            format_gpu_summary_prose(
                &gpu.id,
                gpu.gpu_percent,
                gpu.vram_percent,
                gpu.vram_mb,
                gpu.encoder_percent,
                gpu.decoder_percent,
                gpu.temperature,
            )
        } else {
            String::new()
        };
        let json_string = if needs_json {
            format_gpu_summary_json(
                &gpu.id,
                gpu.gpu_percent,
                gpu.vram_percent,
                gpu.vram_mb,
                gpu.encoder_percent,
                gpu.decoder_percent,
                gpu.temperature,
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
