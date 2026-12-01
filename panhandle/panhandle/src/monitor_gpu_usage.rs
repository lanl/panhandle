use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use nvml_wrapper::{
    Nvml,
    enum_wrappers::device::TemperatureSensor,
    error::NvmlError,
    struct_wrappers::device::{MemoryInfo, ProcessUtilizationSample, Utilization},
    structs::device::UtilizationInfo,
};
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
- GPU ID (NVML device index) and GPU UUID (matches the summary line's GPU_ID)
- "VRAM" percentage: NVML's per-process memory *utilisation*, i.e. the share of time
  the memory controller was busy (bandwidth), NOT the share of VRAM occupied
- Encoder/Decoder usage

Per GPU messages contain:
- GPU ID (NVML UUID)
- GPU utilization percentage
- "VRAM" percentage: device memory utilisation (bandwidth), NOT occupancy
- VRAM used, in MB (this one is real occupancy)
- Encoder/Decoder usage
- Temperature

The "VRAM"/"VRAM_Percent" names are kept for output compatibility.

Each NVML query is made separately and a failed one only zeroes its own field: GPUs
without NVENC/NVDEC (A100/H100) give NotSupported for encoder/decoder utilisation, and
an idle GPU gives NotFound for per-process utilisation (no processes).
*/

/// The NVML library handle, loaded once when the GPU monitor starts. Without a driver
/// (no libnvidia-ml.so, or no GPU) it warns once and the monitor reports nothing.
pub struct GpuMonitor {
    nvml: Option<Nvml>,
}

impl GpuMonitor {
    pub fn new() -> Self {
        let nvml = match Nvml::init() {
            Ok(nvml) => {
                log::info!("NVIDIA driver loaded for GPU monitoring");
                Some(nvml)
            }
            Err(e) => {
                log::warn!("GPU monitoring unavailable, NVML couldn't be loaded: {}", e);
                None
            }
        };
        GpuMonitor { nvml }
    }
}

impl Default for GpuMonitor {
    fn default() -> Self {
        Self::new()
    }
}

/// One process's utilisation on one GPU, in percent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuProcessSample {
    pub pid: u32,
    pub sm: u32,
    pub memory: u32,
    pub encoder: u32,
    pub decoder: u32,
}

impl From<&ProcessUtilizationSample> for GpuProcessSample {
    fn from(p: &ProcessUtilizationSample) -> Self {
        GpuProcessSample {
            pid: p.pid,
            sm: p.sm_util,
            memory: p.mem_util,
            encoder: p.enc_util,
            decoder: p.dec_util,
        }
    }
}

/// The raw result of every NVML query made for one device in one poll.
pub struct GpuReading {
    pub uuid: Result<String, NvmlError>,
    pub utilization: Result<Utilization, NvmlError>,
    pub memory: Result<MemoryInfo, NvmlError>,
    pub encoder: Result<UtilizationInfo, NvmlError>,
    pub decoder: Result<UtilizationInfo, NvmlError>,
    pub temperature: Result<u32, NvmlError>,
    pub processes: Result<Vec<ProcessUtilizationSample>, NvmlError>,
}

impl GpuReading {
    fn query(device: &nvml_wrapper::Device) -> Self {
        GpuReading {
            uuid: device.uuid(),
            utilization: device.utilization_rates(),
            memory: device.memory_info(),
            encoder: device.encoder_utilization(),
            decoder: device.decoder_utilization(),
            temperature: device.temperature(TemperatureSensor::Gpu),
            processes: device.process_utilization_stats(None),
        }
    }
}

/// One device's report after mapping failed queries to 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpuSample {
    pub index: u32,
    pub uuid: String,
    pub gpu_percent: u32,
    pub vram_percent: u32,
    pub vram_mb: u64,
    pub encoder_percent: u32,
    pub decoder_percent: u32,
    pub temperature: u32,
    pub processes: Vec<GpuProcessSample>,
}

/// A query's value, or `default` if it failed. NotSupported (the device lacks the
/// feature) and NotFound (nothing to report, e.g. no processes) are expected and quiet;
/// anything else is logged at debug level.
fn nvml_field<T>(index: u32, what: &str, result: Result<T, NvmlError>, default: T) -> T {
    match result {
        Ok(value) => value,
        Err(NvmlError::NotSupported | NvmlError::NotFound) => default,
        Err(e) => {
            log::debug!("GPU {}: couldn't read {}: {}", index, what, e);
            default
        }
    }
}

/// Map one device's NVML results to its report. Never fails: a field whose query failed
/// is 0 (or no processes), and a missing UUID falls back to the device index.
pub fn map_gpu_reading(index: u32, reading: GpuReading) -> GpuSample {
    let utilization = nvml_field(
        index,
        "utilization",
        reading.utilization.map(|u| (u.gpu, u.memory)),
        (0, 0),
    );
    let processes = nvml_field(index, "process utilization", reading.processes, Vec::new());
    GpuSample {
        index,
        uuid: nvml_field(index, "UUID", reading.uuid, index.to_string()),
        gpu_percent: utilization.0,
        vram_percent: utilization.1,
        vram_mb: nvml_field(index, "memory info", reading.memory.map(|m| m.used), 0)
            / (1024 * 1024),
        encoder_percent: nvml_field(
            index,
            "encoder utilization",
            reading.encoder.map(|e| e.utilization),
            0,
        ),
        decoder_percent: nvml_field(
            index,
            "decoder utilization",
            reading.decoder.map(|d| d.utilization),
            0,
        ),
        temperature: nvml_field(index, "temperature", reading.temperature, 0),
        processes: dedupe_gpu_processes(processes.iter().map(GpuProcessSample::from).collect()),
    }
}

/// Every device's report, in NVML index order. Empty without NVML; a device that can't
/// be opened is skipped.
fn sample_gpus(monitor: &GpuMonitor) -> Vec<GpuSample> {
    let Some(nvml) = &monitor.nvml else {
        return Vec::new();
    };
    let count = match nvml.device_count() {
        Ok(count) => count,
        Err(e) => {
            log::debug!("couldn't count GPUs: {}", e);
            return Vec::new();
        }
    };
    (0..count)
        .filter_map(|index| match nvml.device_by_index(index) {
            Ok(device) => Some(map_gpu_reading(index, GpuReading::query(&device))),
            Err(e) => {
                log::debug!("couldn't open GPU {}: {}", index, e);
                None
            }
        })
        .collect()
}

/// Collapse NVML's per-process samples to one record per pid: process_utilization_stats
/// returns one sample per pid per sampling period still in its buffer, so a pid can
/// appear several times. Each field keeps its maximum across the pid's samples. Order
/// follows each pid's first appearance. The dedupe set lives only for this call.
pub fn dedupe_gpu_processes(processes: Vec<GpuProcessSample>) -> Vec<GpuProcessSample> {
    let mut index: HashMap<u32, usize> = HashMap::new();
    let mut out: Vec<GpuProcessSample> = Vec::new();
    for p in processes {
        match index.get(&p.pid) {
            Some(&i) => {
                let existing = &mut out[i];
                existing.sm = existing.sm.max(p.sm);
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
    vram_percent: u32,
    encoder_percent: u32,
    decoder_percent: u32,
}

// Fully-owned per-GPU data gathered during the blocking scan phase.
struct GpuEntry {
    sample: GpuSample,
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
    gpu_uuid: &str,
    vram_percent: u32,
    encoder_percent: u32,
    decoder_percent: u32,
) -> String {
    if verbose {
        let ppid_val = ppid.unwrap_or(0);
        let parent_comm_val = parent_comm.unwrap_or("unknown");
        let (uid_val, username_val) = format_owner(uid, username);
        format!(
            "Type: gpu, PID: {}, Comm: {}, Parent PID: {}, Parent Comm: {}, User ID: {}, User: {}, GPU: {}, GPU UUID: {}, VRAM: {}%, Encoder: {}%, Decoder: {}%",
            pid,
            comm,
            ppid_val,
            parent_comm_val,
            uid_val,
            username_val,
            gpu_id,
            gpu_uuid,
            vram_percent,
            encoder_percent,
            decoder_percent
        )
    } else {
        format!(
            "Type: gpu, PID: {}, Comm: {}, GPU: {}, GPU UUID: {}, VRAM: {}%, Encoder: {}%, Decoder: {}%",
            pid, comm, gpu_id, gpu_uuid, vram_percent, encoder_percent, decoder_percent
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
    gpu_uuid: &str,
    vram_percent: u32,
    encoder_percent: u32,
    decoder_percent: u32,
) -> String {
    if verbose {
        let ppid_val = ppid.unwrap_or(0);
        let parent_comm_val = parent_comm.unwrap_or("unknown");
        let (uid_val, username_val) = format_owner(uid, username);
        format!(
            "{{\"Type\": \"gpu\", \"PID\": {}, \"Comm\": {}, \"PPID\": {}, \"Parent_Comm\": {}, \"UID\": {}, \"Username\": {}, \"GPU_ID\": {}, \"GPU_UUID\": {}, \"VRAM_Percent\": {}, \"Encoder_Percent\": {}, \"Decoder_Percent\": {}}}",
            pid,
            json_quoted(comm),
            ppid_val,
            json_quoted(parent_comm_val),
            json_quoted(&uid_val),
            json_quoted(&username_val),
            gpu_id,
            json_quoted(gpu_uuid),
            vram_percent,
            encoder_percent,
            decoder_percent
        )
    } else {
        format!(
            "{{\"Type\": \"gpu\", \"PID\": {}, \"Comm\": {}, \"GPU_ID\": {}, \"GPU_UUID\": {}, \"VRAM_Percent\": {}, \"Encoder_Percent\": {}, \"Decoder_Percent\": {}}}",
            pid,
            json_quoted(comm),
            gpu_id,
            json_quoted(gpu_uuid),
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
    monitor: &GpuMonitor,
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
        let pid_set: Option<HashSet<u32>> = pid_list.as_ref().map(|p| p.iter().copied().collect());
        // Cache of uid -> username, scoped to this single poll, so N processes owned by
        // the same user cost one username lookup instead of N when --verbose is set --
        // this can hit network-backed NSS (LDAP).
        let mut username_cache: HashMap<u32, String> = HashMap::new();
        // Cache of ppid -> parent comm, scoped to this single poll, so N processes
        // sharing the same parent (common: many children of one shell/container-init)
        // cost one /proc/<ppid>/stat read instead of N when --verbose is set.
        let mut parent_comm_cache: HashMap<u32, String> = HashMap::new();

        let mut gpus = Vec::new();
        for sample in sample_gpus(monitor) {
            let mut processes = Vec::new();

            for process in &sample.processes {
                if let Some(pids) = &pid_set
                    && !pids.contains(&process.pid)
                {
                    continue;
                }

                // One /proc/<pid>/stat read gives both comm and ppid.
                let stat = i32::try_from(process.pid)
                    .ok()
                    .filter(|&pid| pid > 0)
                    .and_then(|pid| Process::new(pid).and_then(|p| p.stat()).ok());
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
                    vram_percent: process.memory,
                    encoder_percent: process.encoder,
                    decoder_percent: process.decoder,
                });
            }

            gpus.push(GpuEntry { sample, processes });
        }

        gpus
    });

    if *debug {
        let matched: usize = gpus.iter().map(|g| g.processes.len()).sum();
        debug_scan_summary("gpu", pid_list, matched, "scanned", scan_start);
    }

    for gpu in gpus {
        let sample = &gpu.sample;
        for process in gpu.processes {
            let plain_string = if needs_plain {
                format_gpu_prose(
                    *verbose,
                    process.pid,
                    &process.comm,
                    process.ppid,
                    process.parent_comm.as_deref(),
                    process.uid,
                    process.username.as_deref(),
                    sample.index,
                    &sample.uuid,
                    process.vram_percent,
                    process.encoder_percent,
                    process.decoder_percent,
                )
            } else {
                String::new()
            };
            let json_string = if needs_json {
                format_gpu_process_json(
                    *verbose,
                    process.pid,
                    &process.comm,
                    process.ppid,
                    process.parent_comm.as_deref(),
                    process.uid,
                    process.username.as_deref(),
                    sample.index,
                    &sample.uuid,
                    process.vram_percent,
                    process.encoder_percent,
                    process.decoder_percent,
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

        // construct the global (per gpu) messages
        let plain_string = if needs_plain {
            format_gpu_summary_prose(
                &sample.uuid,
                sample.gpu_percent,
                sample.vram_percent,
                sample.vram_mb,
                sample.encoder_percent,
                sample.decoder_percent,
                sample.temperature,
            )
        } else {
            String::new()
        };
        let json_string = if needs_json {
            format_gpu_summary_json(
                &sample.uuid,
                sample.gpu_percent,
                sample.vram_percent,
                sample.vram_mb,
                sample.encoder_percent,
                sample.decoder_percent,
                sample.temperature,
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
