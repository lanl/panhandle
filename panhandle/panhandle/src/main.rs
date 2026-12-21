use std::{
    fs::canonicalize,
    io::LineWriter,
    panic,
    path::PathBuf,
    process,
    sync::{Arc, Mutex},
};

use clap::Parser;
use log::{LevelFilter, debug, error, info, warn};
use panhandle::{
    blocking,
    config::{BlockingConfig, PanhandleConfig},
    ebpf_loader, helpers, input_configs, monitor_cpu_usage, monitor_gpu_usage, monitor_io_usage,
    monitor_network_usage, procfs_helpers,
};
use simplelog::{
    ColorChoice, CombinedLogger, ConfigBuilder, TermLogger, TerminalMode, WriteLogger,
};
use tokio::{
    signal::unix::{SignalKind, signal},
    task::JoinHandle,
    time::{Duration, Interval, MissedTickBehavior, interval_at},
};
use uzers::get_current_uid;

// monitor_process_bounds and unit_tests have no library-crate equivalent (the former
// is bin-only, the latter is this binary's own test module), so they stay as local
// modules; everything else above comes from the panhandle library crate instead of a
// second, separately-compiled local copy of the same file.
#[rustfmt::skip]
mod monitor_process_bounds;
mod unit_tests;
// Use explicit imports to avoid conflicts with panhandle_common
use helpers::{
    OUTPUT_QUEUE_CAPACITY, OutputSinks, build_http_client, consume_execve_ebpf_map,
    consume_shell_ebpf_map, consume_socket_stats_ebpf_map, effective_include_uid,
    get_canonical_executable_list, monitor_ring_drops, open_log_file, redact_url_credentials,
    resolve_comm_list_mode, set_global_output_queue, spawn_output_worker, syslog_startup_warning,
    validate_count, validate_syslog, validate_url,
};
use input_configs::*;
use monitor_cpu_usage::*;
use monitor_gpu_usage::*;
use monitor_io_usage::*;
use monitor_network_usage::*;
use monitor_process_bounds::*;
use panhandle_common::*;

/// Longest the output queue is flushed to HTTP/syslog at shutdown.
const OUTPUT_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

/// Total time shutdown may take (monitors stopping, then the output flush), below the
/// service's TimeoutStopSec=15.
const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(8);

/// Whether an IPv6 UDP socket can be created, i.e. the kernel has IPv6 UDP support
/// (built in or already loaded as a module). Used to distinguish "no IPv6" from
/// "IPv6 is available but its receive function is absent from vmlinux BTF" (modular
/// IPv6), where --bound cannot attach its IPv6 probes.
fn ipv6_udp_available() -> bool {
    std::net::UdpSocket::bind((std::net::Ipv6Addr::UNSPECIFIED, 0)).is_ok()
}

/// Monitor poll schedule: one poll every `seconds` measured start-to-start, so a slow
/// scan or output doesn't stretch the period. A poll that overruns pushes the
/// schedule back rather than firing a burst of catch-up polls. The first tick is
/// immediate.
fn poll_ticker(seconds: u32) -> Interval {
    staggered_poll_ticker(seconds, 0, 1)
}

/// Number of periodic monitors whose start times `staggered_poll_ticker` spreads out.
const MONITOR_SLOTS: u32 = 7;

/// How long monitor `slot` of `slots` waits before its first poll, so the monitors'
/// /proc scans are spread over the poll period instead of all running at once.
pub(crate) fn poll_start_offset(seconds: u32, slot: u32, slots: u32) -> Duration {
    Duration::from_secs(seconds.into()) * slot / slots.max(1)
}

/// `poll_ticker` whose first tick comes `poll_start_offset(seconds, slot, slots)` from
/// now.
fn staggered_poll_ticker(seconds: u32, slot: u32, slots: u32) -> Interval {
    let start = tokio::time::Instant::now() + poll_start_offset(seconds, slot, slots);
    let mut ticker = interval_at(start, Duration::from_secs(seconds.into()));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticker
}

/// Resolves when the first of `tasks` finishes, with its index and result. Pending
/// forever when `tasks` is empty.
pub(crate) async fn first_finished(
    tasks: &mut [(&'static str, JoinHandle<()>)],
) -> (usize, Result<(), tokio::task::JoinError>) {
    std::future::poll_fn(|cx| {
        for (index, (_, handle)) in tasks.iter_mut().enumerate() {
            if let std::task::Poll::Ready(result) = std::pin::Pin::new(handle).poll(cx) {
                return std::task::Poll::Ready((index, result));
            }
        }
        std::task::Poll::Pending
    })
    .await
}

/// Whether panhandle exits when one of its monitors or event consumers stops. Not
/// while LSM blocking is attached: the programs are detached when panhandle exits, so
/// losing one observer would also lift every --syscalls block. Then the stop is logged
/// and panhandle keeps enforcing.
pub(crate) fn exit_when_monitor_stops(blocking_active: bool) -> bool {
    !blocking_active
}

/// A copy of `args` safe to print: credentials in the --http URL are masked.
pub(crate) fn redact_args_for_display(args: &RawArgs) -> RawArgs {
    let mut shown = args.clone();
    if let Some(OutputCommand::Output {
        http: Some(ref mut url),
        ..
    }) = shown.output
    {
        *url = redact_url_credentials(url);
    }
    shown
}

/// Validate every user-controlled numeric/list argument up front, before the
/// root-privilege check and eBPF load later in `main`. Doing this early means
/// startup fails fast on bad input (a typo'd config, an oversized list) without
/// first requiring root or a working eBPF-capable kernel - and it's what makes
/// these failure modes reachable by a plain subprocess integration test rather
/// than only by a root-gated one. The actual (re-)validation deeper in `main`,
/// right before each value is used to populate an eBPF map, is left in place;
/// this function's checks are strictly redundant with it for a process that
/// gets this far, but cheap and worth keeping as defense in depth.
fn validate_args_or_exit(args: &RawArgs) {
    // clap's value_parser (range(1..)) only rejects 0 when --poll comes from the CLI;
    // a config-file poll: 0 has no serde-level equivalent and would otherwise reach
    // Duration::from_secs(0), spinning every enabled monitor loop with no delay.
    if let Some(poll) = args.poll
        && poll == 0
    {
        eprintln!("--poll must be at least 1 (got 0)");
        process::exit(1);
    }

    // Compare the effective range (defaults applied) rather than only the fields that
    // were actually set, so e.g. --exclude-min-uid 1000 with --exclude-max-uid left at
    // its default of 999 is still caught, not just the both-explicitly-set case. An
    // inverted range would otherwise silently exclude nothing instead of what the user
    // presumably meant to exclude.
    let effective_min_uid = args.exclude_min_uid.unwrap_or(MINUID);
    let effective_max_uid = args.exclude_max_uid.unwrap_or(MAXUID);
    if effective_min_uid > effective_max_uid {
        eprintln!(
            "--exclude-min-uid ({}) must not be greater than --exclude-max-uid ({})",
            effective_min_uid, effective_max_uid
        );
        process::exit(1);
    }

    // list entries can't be empty: `--executables a,,b` or `comm_deny: [""]` is almost
    // certainly a typo, and an empty --block-paths/--comm-* entry would be an all-zero
    // key in the eBPF maps, matching nothing
    let list_options: [(&str, &Option<Vec<String>>); 6] = [
        ("--executables", &args.executables),
        ("--include-uid", &args.include_uid),
        ("--syscalls", &args.syscalls),
        ("--block-paths", &args.block_paths),
        ("--comm-allow", &args.comm_allow),
        ("--comm-deny", &args.comm_deny),
    ];
    for (option, entries) in list_options {
        if let Some(entries) = entries
            && let Err(e) = validate_no_empty_entries(option, entries)
        {
            eprintln!("{}", e);
            process::exit(1);
        }
    }

    let unused_blocking_options = blocking_options_without_syscalls(args);
    if !unused_blocking_options.is_empty() {
        eprintln!(
            "warning: {} only take effect together with --syscalls and will be ignored",
            unused_blocking_options.join(", ")
        );
    }

    if let Some(ref executables) = args.executables
        && let Err(e) = validate_executable_paths(executables)
    {
        eprintln!("{}", e);
        process::exit(1);
    }

    // the limit applies to the paths the user listed; their canonical forms (e.g.
    // /usr/bin/ls for /bin/ls) are added on top and don't count against it
    if let Some(ref executables) = args.executables
        && let Err(e) = validate_count(
            executables.len(),
            EXECUTABLE_COUNT,
            "--executables paths (canonical forms are added automatically and not counted)",
        )
    {
        eprintln!("{}", e);
        process::exit(1);
    }

    if let Some(ref include_uid) = args.include_uid {
        for uid_string in include_uid {
            if uid_string.parse::<u32>().is_err() {
                eprintln!(
                    "Invalid --include-uid value '{}': must be a non-negative integer",
                    uid_string
                );
                process::exit(1);
            }
        }
        if let Err(e) = validate_count(include_uid.len(), UID_COUNT, "UIDs") {
            eprintln!("{}", e);
            process::exit(1);
        }
    }

    if let Some(ref syscalls) = args.syscalls {
        if let Err(e) = validate_syscalls(syscalls) {
            eprintln!("{}", e);
            process::exit(1);
        }
        let (_, comms) = match resolve_comm_list_mode(&args.comm_deny, &args.comm_allow) {
            Ok(resolved) => resolved,
            Err(e) => {
                eprintln!("{}", e);
                process::exit(1);
            }
        };
        if let Err(e) = validate_count(
            comms.len(),
            MAX_BLOCKED_COMMS,
            "comm-allow/comm-deny entries",
        ) {
            eprintln!("{}", e);
            process::exit(1);
        }
        for comm in &comms {
            if let Err(e) = validate_comm_length(comm) {
                eprintln!("{}", e);
                process::exit(1);
            }
        }
        if let Some(ref paths) = args.block_paths {
            if let Err(e) = validate_count(paths.len(), MAX_BLOCKED_PATHS, "block-paths entries") {
                eprintln!("{}", e);
                process::exit(1);
            }
            for path in paths {
                if let Err(e) = validate_path_length(path) {
                    eprintln!("{}", e);
                    process::exit(1);
                }
            }
        }
        if let Err(e) = validate_system_wide_allow(args) {
            eprintln!("{}", e);
            process::exit(1);
        }
    }
}

/// How long the runtime may take to stop once `run` has returned: blocking-pool
/// threads stuck in a DNS, NSS or syslog call are abandoned after this instead of
/// holding the process past systemd's stop timeout.
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

/// Stop signals, installed first thing so a stop during startup (e.g. while the eBPF
/// programs load) is acted on once startup finishes instead of killing the process.
pub(crate) struct StopSignals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
    hangup: tokio::signal::unix::Signal,
}

impl StopSignals {
    fn install() -> std::io::Result<Self> {
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
            hangup: signal(SignalKind::hangup())?,
        })
    }
}

fn main() {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("Error: couldn't start the async runtime: {e}");
            process::exit(1);
        }
    };
    let result = runtime.block_on(async {
        let signals = StopSignals::install()?;
        run(signals).await
    });
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
    let code = match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("Error: {e:?}");
            1
        }
    };
    log::logger().flush();
    process::exit(code);
}

async fn run(signals: StopSignals) -> Result<(), Box<dyn std::error::Error>> {
    let StopSignals {
        interrupt: mut sigint,
        terminate: mut sigterm,
        hangup: mut sighup,
    } = signals;
    // load_args function in input_config.rs
    let mut cli_args = RawArgs::parse();

    let mut args = if let Some(config) = cli_args.config.take() {
        let config_args = match load_config_args(config).await {
            Ok(returned_args) => returned_args,
            Err(e) => {
                eprintln!("{}", e);
                process::exit(1);
            }
        };
        merge_args(cli_args, config_args).await
    } else {
        cli_args // if no config provided, just move forward using given cli args
    };

    trim_list_entries(&mut args);
    let emptied = normalize_empty_lists(&mut args);
    if !emptied.is_empty() {
        eprintln!(
            "warning: empty lists are ignored (treated as not set): {}",
            emptied.join(", ")
        );
    }

    if args.verbose {
        println!(
            "Starting Panhandle, using the arguments: \n{:#?}",
            redact_args_for_display(&args)
        );
    }

    validate_args_or_exit(&args);

    // replace the standard backtrace message with a one-line logged error if not debug,
    // so a panicking monitor task still shows up in the configured log outputs; printed
    // to stderr instead while no logger is set up yet (or ever, with --quiet)
    if !args.debug {
        panic::set_hook(Box::new(|info| {
            if helpers::panic_is_caught() {
                // recovered by catch_unwind_quietly; the caller handles it
                debug!("recovered from an internal panic: {}", info);
            } else if log::max_level() == LevelFilter::Off {
                eprintln!("panhandle internal error: {}", info);
            } else {
                error!("internal error, a monitor stopped: {}", info);
            }
        }));
    }

    // check for if running as root, exit if not
    let current_uid = get_current_uid();
    if current_uid != 0 {
        println!("Panhandle must run as root, exiting with error");
        process::exit(1);
    }

    // Determine the log filter level based on the debug arg:
    let log_filter_level = if args.debug {
        LevelFilter::Debug
    } else {
        LevelFilter::Info
    };

    // declare output-related variables before using them in output parsing
    let global_url: Arc<String>;
    let syslog_address: Arc<String>;
    let http_bool: bool;
    let syslog_bool: bool;

    // one config for the terminal and the file, in UTC like the events' ts_utc: a local
    // offset would be fixed at startup and go stale at the next DST change
    let log_config = ConfigBuilder::new()
        .set_target_level(LevelFilter::Error)
        .set_location_level(LevelFilter::Error)
        .set_time_offset(::time::UtcOffset::UTC)
        .build();
    let term_logger = TermLogger::new(
        log_filter_level,
        log_config.clone(),
        TerminalMode::Mixed,
        ColorChoice::Auto,
    );
    let mut startup_warnings: Vec<String> = Vec::new();

    // check output args: --syslog, --http, and --file
    match args.output {
        Some(OutputCommand::Output { file, http, syslog }) => {
            // parse the http subcommand
            http_bool = http.is_some();
            global_url = if http_bool {
                let url = http.clone().unwrap();
                match validate_url(url.as_str()).await {
                    Ok(_) => Arc::new(url),
                    Err(e) => {
                        eprintln!("{}", e);
                        process::exit(1)
                    }
                }
            } else {
                Arc::new("".to_string())
            };
            // parse the syslog subcommand
            syslog_bool = syslog.is_some();
            syslog_address = if let Some(inner) = syslog {
                // inner is Option<String>
                match inner {
                    Some(addr) => Arc::new(addr), // --syslog unix or --syslog /dev/log
                    None => Arc::new(String::from("/dev/log")), // plain --syslog <nothing>, give it /dev/log as a placeholder
                }
            } else {
                Arc::new("".to_string()) // syslog flag not provided
            };

            // validate syslog address (syntax only; an unreachable server is a warning)
            if syslog_bool {
                match validate_syslog(syslog_address.as_str()).await {
                    Ok(_) => (),
                    Err(e) => {
                        eprintln!("{}", e);
                        process::exit(1);
                    }
                }
                if let Some(warning) = syslog_startup_warning(syslog_address.as_str()).await {
                    startup_warnings.push(warning);
                }
            }

            // Set up logging, either to a file or terminal based on args:
            if let Some(path) = file {
                let (file, old_mode) = open_log_file(&path)
                    .map_err(|e| format!("Failed to open log file {}: {}", path.display(), e))?;
                if let Some(old_mode) = old_mode {
                    startup_warnings.push(format!(
                        "log file {} was mode {:04o}, restricted to 0600",
                        path.display(),
                        old_mode
                    ));
                }
                if args.debug {
                    println!("log file: {}", path.display());
                }

                // one write per log line instead of one per formatted fragment
                let logger = WriteLogger::new(log_filter_level, log_config, LineWriter::new(file));
                // combined logger has to include the write logger in this case as well as a possible terminal logger
                if !args.quiet {
                    CombinedLogger::init(vec![logger, term_logger]).unwrap();
                } else {
                    CombinedLogger::init(vec![logger]).unwrap();
                }
            } else {
                // use the terminal logger if the file option is not specified
                // and if the quiet option is also not specified
                if !args.quiet {
                    CombinedLogger::init(vec![term_logger]).unwrap();
                }
            }
        }
        // no output provided, so default all output-related vars
        None => {
            global_url = Arc::new("".to_string());
            syslog_address = Arc::new("".to_string());
            http_bool = false;
            syslog_bool = false;
            if !args.quiet {
                CombinedLogger::init(vec![term_logger]).unwrap();
            }
        }
    }
    for warning in &startup_warnings {
        warn!("{}", warning);
    }

    match procfs_helpers::raise_nofile_limit() {
        Ok((old, new)) if new > old => {
            debug!("raised the open file limit from {old} to {new}");
        }
        Ok(_) => {}
        Err(e) => {
            debug!("couldn't raise the open file limit: {e}");
        }
    }

    // grab hostname and convert to Arc string
    let hostname = match hostname::get() {
        Ok(os_str) => match os_str.into_string() {
            Ok(name) => Arc::new(name),
            Err(_) => Arc::new("UNKNOWN_HOST".to_string()),
        },
        Err(_) => Arc::new("UNKNOWN_HOST".to_string()),
    };

    // set up executable vars
    // (the --executables count limit was already checked by validate_args_or_exit)
    let mut canonical_executable_vec = Vec::new();
    if let Some(executables) = args.executables {
        canonical_executable_vec.append(&mut get_canonical_executable_list(&executables));
    };

    // set up include uids
    let include_uid = effective_include_uid(args.include_uid);
    let include_uid_bool = include_uid.is_some();
    let only_these_uids_vec: Vec<u32> = match include_uid {
        Some(inc) => {
            let mut uids = Vec::with_capacity(inc.len());
            for uid_string in &inc {
                match uid_string.parse::<u32>() {
                    Ok(uid) => uids.push(uid),
                    Err(_) => {
                        info!(
                            "Invalid --include-uid value '{}': must be a non-negative integer",
                            uid_string
                        );
                        process::exit(1);
                    }
                }
            }
            uids
        }
        None => Vec::new(),
    };

    if let Err(e) = validate_count(only_these_uids_vec.len(), UID_COUNT, "UIDs") {
        info!("{}", e);
        process::exit(1);
    }

    // Unused slots must not match any real uid: the eBPF side checks every slot, so
    // padding with 0 made every include list silently include root. u32::MAX is
    // (uid_t)-1, which the kernel reserves as an invalid uid.
    let mut uid_include_array: [u32; UID_COUNT] = [u32::MAX; UID_COUNT];
    if include_uid_bool {
        for (i, value) in only_these_uids_vec.iter().enumerate() {
            uid_include_array[i] = *value;
        }
        debug!("array of specific uids to watch: {:?}", uid_include_array);
    }

    // the execve program and the readline/zlentry programs each get their own UID
    // filter maps (populated below by ebpf_loader::load_ebpf), but today they're
    // always configured identically from the same CLI/config-file flags
    let panhandle_uid_config = PanhandleConfig {
        shells: args.shells as u32,
        exclude_min_uid: args.exclude_min_uid.unwrap_or(MINUID),
        exclude_max_uid: args.exclude_max_uid.unwrap_or(MAXUID),
        include_enabled: include_uid_bool as u32,
        include_uids: uid_include_array,
    };

    // load the built ebpf program and populate the uid_options/uid_include_list maps
    // for the execve, readline, and zlentry programs
    // this looks like a failure until the ebpf build runs
    // blocking reads kernel struct members at offsets found in BTF; only look them up
    // (and only fail on a missing BTF) when blocking will actually be attached - with
    // no comm list there's nothing to block, so the LSM programs aren't attached at all
    // already validated by validate_args_or_exit
    let list_mode = match &args.syscalls {
        Some(_) => resolve_comm_list_mode(&args.comm_deny, &args.comm_allow)
            .map(|(mode, _)| mode)
            .unwrap_or(NO_LIST),
        None => NO_LIST,
    };
    let blocks = |names: &[&str]| {
        list_mode != NO_LIST
            && args
                .syscalls
                .as_ref()
                .is_some_and(|syscalls| syscalls.iter().any(|s| names.contains(&s.as_str())))
    };
    let btf_needs = ebpf_loader::BtfNeeds {
        programs: args.socket || args.bound || list_mode != NO_LIST,
        recvmsg_nargs: args.bound,
        socket: args.socket,
        file_f_path_offset: blocks(&["open", "openat", "creat"]),
        bprm_offsets: blocks(&["execve", "execveat"]),
    };
    let blocking_globals = ebpf_loader::BlockingGlobals {
        list_mode,
        has_block_paths: args.block_paths.as_ref().is_some_and(|p| !p.is_empty()),
    };
    let loaded_ebpf = ebpf_loader::load_ebpf(
        args.debug,
        &panhandle_uid_config,
        btf_needs,
        blocking_globals,
    )?;
    let mut ebpf = loaded_ebpf.ebpf;
    let shared_btf = loaded_ebpf.btf;
    let recvmsg_exits = loaded_ebpf.recvmsg_exits;
    let socket_probes = loaded_ebpf.socket_probes;

    // polling frequency variable for performance monitoring tasks
    let mut polling_freq_seconds: u32 = 30; // default interval is 30 seconds; if changed, be sure to reflect the change in input_config.rs
    if let Some(poll) = args.poll {
        polling_freq_seconds = poll;
    }

    // One-line summary of what's about to start, so a user staring at a wall of
    // startup debug noise (eBPF relocation, verifier output, etc.) can tell at a
    // glance what's actually active without reconstructing it from the args dump.
    {
        let mut enabled: Vec<String> = Vec::new();
        if args.cpu {
            enabled.push("cpu".to_string());
        }
        if args.gpu {
            enabled.push("gpu".to_string());
        }
        if args.io {
            enabled.push("io".to_string());
        }
        if args.memory {
            enabled.push("memory".to_string());
        }
        if let Some(threshold) = args.memory_faults {
            enabled.push(format!("memory-faults(threshold={})", threshold));
        }
        if args.socket {
            enabled.push("socket".to_string());
        }
        if args.bound {
            enabled.push("bound".to_string());
        }
        if args.bash {
            enabled.push("bash".to_string());
        }
        if args.zsh {
            enabled.push("zsh".to_string());
        }
        if let Some(syscalls) = &args.syscalls {
            enabled.push(format!("syscalls({})", syscalls.join(",")));
        }
        if should_run_default_execve_monitor(
            args.syscall_execve,
            args.bash,
            args.zsh,
            args.memory_faults.is_some(),
            args.socket,
            args.memory,
            args.cpu,
            args.gpu,
            args.io,
            args.bound,
            args.syscalls.is_some(),
        ) {
            enabled.push("execve".to_string());
        }

        let pid_filter_desc = args
            .pid_list
            .as_ref()
            .map(|pids| format!(", pid_filter={:?}", pids))
            .unwrap_or_default();
        debug!(
            "enabled: [{}]{}, poll={}s",
            enabled.join(", "),
            pid_filter_desc,
            polling_freq_seconds
        );
    }

    // eBPF event consumers only format events and log them locally; remote delivery
    // (HTTP/syslog, which can block for seconds) happens on this bounded queue's own
    // worker task so a slow endpoint can't make the kernel ring buffers overflow
    // one HTTP client (no redirects, bounded connect) for the output worker, and for
    // the inline sends output_message makes when no worker runs. HTTP initialization is
    // only required when HTTP is actually enabled; local and syslog-only runs don't
    // depend on it.
    let report_client = if http_bool {
        Some(build_http_client().map_err(|e| format!("couldn't build the HTTP client: {e}"))?)
    } else {
        None
    };
    let output_sinks = OutputSinks {
        client: report_client.clone(),
        http: http_bool,
        url: global_url.clone(),
        syslog: syslog_bool,
        syslog_address: syslog_address.clone(),
        hostname: hostname.clone(),
        json: args.json,
        debug: args.debug,
    };
    let (output_queue, mut output_worker) = if output_sinks.any_remote() {
        let (queue, worker) =
            spawn_output_worker(output_sinks, OUTPUT_QUEUE_CAPACITY, OUTPUT_FLUSH_TIMEOUT);
        // the periodic monitors' reports go through the same queue (their own lane)
        set_global_output_queue(queue.clone());
        (Some(queue), Some(worker))
    } else {
        (None, None)
    };
    // every eBPF consumer task, watched below so one that stops is never silent
    let mut consumer_handles: Vec<(&'static str, JoinHandle<()>)> = Vec::new();

    // move to if statements for the main program args
    // goal is to try to allow a combination of all of the args
    // this introduces some code duplication
    // CPU monitoring
    let mut cpu_handle: Option<JoinHandle<()>> = None;
    if args.cpu {
        let json_output = args.json;
        let debug_mode = args.debug;
        let verbose_mode = args.verbose;

        // Clone necessary variables for the async task
        let url = global_url.clone();
        let host = hostname.clone();
        let syslog = syslog_address.clone();
        let pid_filter = args.pid_list.clone();

        // Spawn CPU monitoring task
        cpu_handle = Some(tokio::spawn(async move {
            use std::collections::HashMap as StdHashMap;

            let mut last_total_busy: Option<u64> = None;
            let mut last_pid_times: StdHashMap<u32, u64> = StdHashMap::new();
            let mut pid_stats: StdHashMap<u32, PidStats> = StdHashMap::new();
            let mut last_system_sample_at = None;

            let mut ticker = staggered_poll_ticker(polling_freq_seconds, 1, MONITOR_SLOTS);
            loop {
                ticker.tick().await;
                if let Err(e) = monitor_cpu_usage(
                    &pid_filter,
                    &json_output,
                    &http_bool,
                    &syslog_bool,
                    &verbose_mode,
                    &host,
                    &syslog,
                    &url,
                    &debug_mode,
                    &mut last_total_busy,
                    &mut last_pid_times,
                    &mut pid_stats,
                    &mut last_system_sample_at,
                    polling_freq_seconds,
                )
                .await
                {
                    error!("CPU monitoring error: {}", e);
                }
            }
        }));
    }

    // GPU monitoring
    let mut gpu_handle: Option<JoinHandle<()>> = None;
    if args.gpu {
        let json_output = args.json;
        let debug_mode = args.debug;
        let verbose_mode = args.verbose;
        let url = global_url.clone();
        let host = hostname.clone();
        let syslog = syslog_address.clone();
        let pid_filter = args.pid_list.clone();
        let mut gpu_monitor = GpuMonitor::new();
        gpu_handle = Some(tokio::spawn(async move {
            let mut ticker = staggered_poll_ticker(polling_freq_seconds, 2, MONITOR_SLOTS);
            loop {
                ticker.tick().await;
                if let Err(e) = monitor_gpu_usage(
                    &mut gpu_monitor,
                    &json_output,
                    &http_bool,
                    &syslog_bool,
                    &debug_mode,
                    &verbose_mode,
                    &host,
                    &syslog,
                    &url,
                    &pid_filter,
                )
                .await
                {
                    error!("GPU monitoring error {}", e);
                }
            }
        }));
    }

    // Network monitoring
    let mut socket_handle: Option<JoinHandle<()>> = None;
    if args.socket {
        let btf = shared_btf
            .as_ref()
            .ok_or("BTF not available on this system - socket monitoring requires it")?;

        // the probe set matching this kernel (see ebpf_loader::socket_probes)
        ebpf_loader::attach_socket_probes(&mut ebpf, &socket_probes, btf)?;
        debug!("attached eBPF BTF tracepoint 'inet_sock_set_state'");

        // Socket probes stream per-event deltas over a ring buffer rather than
        // maintaining shared aggregate state on the kernel side (see socket.rs for
        // why); this userspace-owned map accumulates them, and monitor_network_usage
        // both reads and prunes it.
        let net_stats: SharedNetStats =
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));

        let socket_async_fd = ebpf_loader::create_ring_buffer_async_fd(&mut ebpf, "socket_events")?;
        let net_stats_consumer = net_stats.clone();
        consumer_handles.push((
            "socket stats consumer",
            tokio::task::spawn(consume_socket_stats_ebpf_map(
                socket_async_fd,
                net_stats_consumer,
            )),
        ));

        let json_output = args.json;
        let debug_mode = args.debug;
        let verbose_mode = args.verbose;

        // Clone necessary variables for the async task
        let url = global_url.clone();
        let host = hostname.clone();
        let syslog = syslog_address.clone();
        let client = report_client.clone();
        let pid_filter = args.pid_list.clone();

        // Spawn network monitoring task
        socket_handle = Some(tokio::spawn(async move {
            let mut ticker = poll_ticker(polling_freq_seconds);
            loop {
                ticker.tick().await;
                if let Err(e) = monitor_network_usage(
                    &net_stats,
                    &json_output,
                    &http_bool,
                    &syslog_bool,
                    &debug_mode,
                    &verbose_mode,
                    &host,
                    &syslog,
                    &url,
                    client.as_ref(),
                    &pid_filter,
                )
                .await
                {
                    error!("Network monitoring error: {}", e);
                }
            }
        }));
    }

    // using procfs for IO monitoring
    let mut io_handle: Option<JoinHandle<()>> = None;

    if args.io {
        let json_output = args.json;
        let debug_mode = args.debug;
        let verbose_mode = args.verbose;
        let url = global_url.clone();
        let host = hostname.clone();
        let syslog = syslog_address.clone();
        let pid_filter = args.pid_list.clone();

        io_handle = Some(tokio::spawn(async move {
            let mut ticker = staggered_poll_ticker(polling_freq_seconds, 3, MONITOR_SLOTS);
            let mut io_monitor = IoMonitor::new(Duration::from_secs(polling_freq_seconds.into()));
            loop {
                ticker.tick().await;
                if let Err(e) = monitor_io_usage(
                    &json_output,
                    &http_bool,
                    &syslog_bool,
                    &debug_mode,
                    &verbose_mode,
                    &host,
                    &syslog,
                    &url,
                    &pid_filter,
                    &mut io_monitor,
                )
                .await
                {
                    error!("IO monitoring error: {}", e);
                }
            }
        }));
    }

    // set up the memory fault monitoring
    let mut memory_fault_handle: Option<JoinHandle<()>> = None;

    if let Some(threshold_fault_count) = args.memory_faults {
        let url = global_url.clone();
        let host = hostname.clone();
        let syslog = syslog_address.clone();
        let verbose_mode = args.verbose;
        let pid_filter = args.pid_list.clone();

        memory_fault_handle = Some(tokio::task::spawn(async move {
            let mut ticker = staggered_poll_ticker(polling_freq_seconds, 4, MONITOR_SLOTS);
            loop {
                ticker.tick().await;
                procfs_helpers::get_major_faults(
                    threshold_fault_count,
                    &args.json,
                    &http_bool,
                    &syslog_bool,
                    &verbose_mode,
                    &host,
                    &url,
                    &syslog,
                    &args.debug,
                    &pid_filter,
                )
                .await;
            }
        }));
    }

    // set up the memory usage monitoring
    let mut memory_usage_handle: Option<JoinHandle<()>> = None;
    if args.memory {
        let url = global_url.clone();
        let host = hostname.clone();
        let syslog = syslog_address.clone();
        let verbose_mode = args.verbose;
        let pid_filter = args.pid_list.clone();
        memory_usage_handle = Some(tokio::task::spawn(async move {
            let mut ticker = staggered_poll_ticker(polling_freq_seconds, 5, MONITOR_SLOTS);
            loop {
                ticker.tick().await;
                procfs_helpers::get_all_memory_usage(
                    &args.json,
                    &http_bool,
                    &syslog_bool,
                    &verbose_mode,
                    &host,
                    &url,
                    &syslog,
                    &args.debug,
                    &pid_filter,
                )
                .await;
            }
        }));
    }

    // set up process bound monitoring
    let mut bound_handle: Option<JoinHandle<()>> = None;
    if args.bound {
        let btf = shared_btf
            .as_ref()
            .ok_or("BTF not available on this system - process-bound monitoring requires it")?;

        ebpf_loader::attach_fentry(&mut ebpf, "tcp_recvmsg_entry", "tcp_recvmsg", btf)?;
        debug!("attached eBPF fentry 'tcp_recvmsg_entry' -> tcp_recvmsg");

        // Attach fexit on return from tcp_recvmsg to compute elapsed wait time and
        // send it to the net_wait_events ring buffer. Each variant reads the return
        // value at this kernel's parameter count.
        let exits = recvmsg_exits.unwrap_or(ebpf_loader::RecvmsgExits {
            tcp: "tcp_recvmsg_exit_any",
            udp: "udp_recvmsg_exit_any",
            udpv6: Some("udpv6_recvmsg_exit_any"),
        });
        ebpf_loader::attach_fexit(&mut ebpf, exits.tcp, "tcp_recvmsg", btf)?;
        debug!("attached eBPF fexit '{}' -> tcp_recvmsg", exits.tcp);

        // Same timing pair for UDP, counted in the same per-process network wait -
        // "Network_Wait" is meant to cover time spent waiting on any socket read.
        ebpf_loader::attach_fentry(&mut ebpf, "udp_recvmsg_entry", "udp_recvmsg", btf)?;
        debug!("attached eBPF fentry 'udp_recvmsg_entry' -> udp_recvmsg");

        ebpf_loader::attach_fexit(&mut ebpf, exits.udp, "udp_recvmsg", btf)?;
        debug!("attached eBPF fexit '{}' -> udp_recvmsg", exits.udp);

        // IPv6 UDP has its own receive function; kernels without IPv6 support don't
        // have it at all. If it exists but can't be attached, only IPv6 waits are
        // lost, so don't fail all of --bound.
        match exits.udpv6 {
            Some(udpv6_exit) => {
                let attached = ebpf_loader::attach_optional_fentry_fexit(
                    &mut ebpf,
                    "udpv6_recvmsg_entry",
                    udpv6_exit,
                    "udpv6_recvmsg",
                    btf,
                );
                match attached {
                    Ok(()) => {
                        debug!("attached eBPF fentry 'udpv6_recvmsg_entry' -> udpv6_recvmsg");
                        debug!("attached eBPF fexit '{udpv6_exit}' -> udpv6_recvmsg");
                    }
                    Err(e) => warn!(
                        "--bound: could not attach IPv6 UDP receive probes; \
                         IPv6 UDP waits will not be counted: {e}"
                    ),
                }
            }
            None => {
                if ipv6_udp_available() {
                    warn!(
                        "--bound: IPv6 UDP is available but udpv6_recvmsg is not in this \
                         kernel's vmlinux BTF (IPv6 may be built as a module); IPv6 UDP waits \
                         will not be counted"
                    );
                } else {
                    debug!("--bound: IPv6 UDP is unavailable; no IPv6 UDP probes attached");
                }
            }
        }

        // Network-wait probes stream per-event deltas over a ring buffer rather than
        // maintaining shared aggregate state on the kernel side (see network_bound.rs
        // for why); this userspace-owned map accumulates them, and
        // monitor_process_bounds both reads and prunes it.
        let net_wait: SharedNetWaitMap = Arc::new(Mutex::new(std::collections::HashMap::new()));

        let net_wait_async_fd =
            ebpf_loader::create_ring_buffer_async_fd(&mut ebpf, "net_wait_events")?;
        let net_wait_consumer = net_wait.clone();
        consumer_handles.push((
            "network wait consumer",
            tokio::task::spawn(consume_net_wait_ebpf_map(
                net_wait_async_fd,
                net_wait_consumer,
            )),
        ));

        let url = global_url.clone();
        let host = hostname.clone();
        let syslog = syslog_address.clone();
        let verbose_mode = args.verbose;
        let net_wait_for_task = net_wait;
        let mut bound_state = BoundMonitorState::new();

        bound_handle = Some(tokio::task::spawn(async move {
            let mut ticker = staggered_poll_ticker(polling_freq_seconds, 6, MONITOR_SLOTS);
            loop {
                ticker.tick().await;
                monitor_process_bounds(
                    &args.json,
                    &http_bool,
                    &syslog_bool,
                    &verbose_mode,
                    &host,
                    &url,
                    &syslog,
                    &args.debug,
                    &net_wait_for_task,
                    &args.pid_list,
                    &mut bound_state,
                )
                .await;
            }
        }))
    }

    // process syscall blocking (syscall names, list sizes and lengths were already
    // validated on the merged CLI + config args by validate_args_or_exit)
    let mut blocking_active = false;
    if let Some(syscalls) = &args.syscalls {
        let (list_type, comms) = match resolve_comm_list_mode(&args.comm_deny, &args.comm_allow) {
            Ok(resolved) => resolved,
            Err(e) => {
                info!("{}", e);
                process::exit(1);
            }
        };
        if list_type == NO_LIST {
            warn!(
                "Syscall blocking enabled but no deny/allow comm list specified. No processes will be blocked."
            );
        } else {
            let blocking_config = BlockingConfig {
                syscalls: syscalls.clone(),
                list_type,
                comms,
                block_paths: args.block_paths.clone().unwrap_or_default(),
                cgroup_path: args.cgroup.clone(),
            };

            if blocking_config.block_paths.is_empty() && args.verbose {
                println!(
                    "Process blocking was turned on but no filepath list was provided. Defaulting to blocking all paths."
                );
            }

            let btf = shared_btf
                .as_ref()
                .ok_or("BTF not available on this system - syscall blocking requires it")?;
            blocking::setup_syscall_blocking(&mut ebpf, &blocking_config, btf)?;
            blocking_active = true;
        }
    }

    if args.bash {
        // canonicalize the path and then convert to string
        let file: PathBuf = canonicalize("/bin/bash").unwrap_or_default();
        if !file.exists() {
            error!("Could not find /bin/bash");
            process::exit(1);
        }
        debug!("found executable: {:?}", file);
        let file_string = file.into_os_string().into_string().unwrap_or_else(|os| {
            error!("Path to bash is not valid UTF-8: {:?}", os);
            process::exit(1);
        });
        debug!(
            "converted PathBuf path to this file string: '{}'",
            file_string
        );

        // readline stuff; the uid_options/uid_include_list maps for this program were
        // already populated by ebpf_loader::load_ebpf above
        ebpf_loader::attach_uprobe(
            &mut ebpf,
            "readline",
            "readline_internal_teardown",
            &file_string,
        )?;
        debug!("attached eBPF uprobe 'readline' to '{}'", file_string);

        // Process events from the ring buffer
        let async_fd = ebpf_loader::create_ring_buffer_async_fd(&mut ebpf, "readline_events")?;

        let ref_hostname = hostname.clone();

        // now spawn the async stuff
        consumer_handles.push((
            "bash consumer",
            tokio::task::spawn(consume_shell_ebpf_map(
                async_fd,
                ref_hostname,
                args.json,
                output_queue.clone(),
            )),
        ));
    }
    if args.zsh {
        // canonicalize the path and then convert to string
        let file: PathBuf = canonicalize("/bin/zsh").unwrap_or_default();
        if !file.exists() {
            error!("Could not find /bin/zsh");
            process::exit(1);
        }
        debug!("found executable: {:?}", file);
        let file_string = file.into_os_string().into_string().unwrap_or_else(|os| {
            error!("Path to zsh is not valid UTF-8: {:?}", os);
            process::exit(1);
        });
        debug!(
            "converted PathBuf path to this file string: '{}'",
            file_string
        );

        // zlentry stuff; the uid_options/uid_include_list maps for this program were
        // already populated by ebpf_loader::load_ebpf above
        // zlentry_cmd notes which zle command each zleentry call is, so the zlentry
        // return probe only reports lines read at the prompt
        ebpf_loader::attach_uprobe(&mut ebpf, "zlentry_cmd", "zleentry", &file_string)?;
        ebpf_loader::attach_uprobe(&mut ebpf, "zlentry", "zleentry", &file_string)?;
        debug!(
            "attached eBPF uprobes 'zlentry_cmd' and 'zlentry' to '{}'",
            file_string
        );

        // Process events from the ring buffer
        let async_fd = ebpf_loader::create_ring_buffer_async_fd(&mut ebpf, "zlentry_events")?;

        let ref_hostname = hostname.clone();

        // now spawn the async stuff
        consumer_handles.push((
            "zsh consumer",
            tokio::task::spawn(consume_shell_ebpf_map(
                async_fd,
                ref_hostname,
                args.json,
                output_queue.clone(),
            )),
        ));
    }
    if should_run_default_execve_monitor(
        args.syscall_execve,
        args.bash,
        args.zsh,
        args.memory_faults.is_some(),
        args.socket,
        args.memory,
        args.cpu,
        args.gpu,
        args.io,
        args.bound,
        args.syscalls.is_some(),
    ) {
        // this is the main program functionality
        // the default option if the other shells are not selected
        // load the ebpf program; the uid_options/uid_include_list maps for this
        // program were already populated by ebpf_loader::load_ebpf above
        ebpf_loader::attach_tracepoint(&mut ebpf, "panhandle", "syscalls", "sys_enter_execve")?;
        debug!("attached eBPF tracepoint 'syscalls:sys_enter_execve'");
        // execveat (and glibc's fexecve) starts programs too, sharing the same ring buffer
        ebpf_loader::attach_tracepoint(
            &mut ebpf,
            "panhandle_execveat",
            "syscalls",
            "sys_enter_execveat",
        )?;
        debug!("attached eBPF tracepoint 'syscalls:sys_enter_execveat'");

        // Process events from the ring buffer
        let async_fd =
            ebpf_loader::create_ring_buffer_async_fd(&mut ebpf, "panhandle_execve_events")?;

        let ref_executable_vec: Vec<String> = canonical_executable_vec.clone();
        let ref_hostname = hostname.clone();

        // now spawn the async stuff
        consumer_handles.push((
            "execve consumer",
            tokio::task::spawn(consume_execve_ebpf_map(
                async_fd,
                ref_executable_vec,
                ref_hostname,
                args.json,
                output_queue.clone(),
            )),
        ));
    }
    // report events the kernel had to drop because a ring buffer was full; the map is
    // taken only now, after every program that counts into it is loaded
    let ring_drops = ebpf_loader::take_per_cpu_array(&mut ebpf, "ring_drops")?;
    consumer_handles.push((
        "ring drop monitor",
        tokio::task::spawn(monitor_ring_drops(
            ring_drops,
            hostname.clone(),
            args.json,
            output_queue.clone(),
        )),
    ));
    // every BTF-based program is attached by now; free the parsed kernel BTF instead of
    // holding it for the daemon's lifetime
    drop(shared_btf);

    debug!("monitoring for events in ebpf-land...");
    // Wait for ctrl-c, SIGTERM (systemctl stop) or SIGHUP (treated the same: there is
    // nothing to reload), or for any monitor/consumer task or the output worker to stop
    // on its own, which only happens on a panic or an unrecoverable error.
    let mut monitors: Vec<(&'static str, JoinHandle<()>)> = [
        ("memory fault monitor", memory_fault_handle),
        ("memory usage monitor", memory_usage_handle),
        ("socket monitor", socket_handle),
        ("io monitor", io_handle),
        ("cpu monitor", cpu_handle),
        ("gpu monitor", gpu_handle),
        ("bound monitor", bound_handle),
    ]
    .into_iter()
    .filter_map(|(name, handle)| handle.map(|h| (name, h)))
    .chain(consumer_handles)
    .collect();

    let mut finished = false;
    let mut worker_failed = false;
    loop {
        let output_worker_stopped = async {
            match output_worker.as_mut() {
                Some(worker) => (&mut worker.join).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = sigint.recv() => {
                debug!("received ctrl-c, cleanly exiting program as requested");
            }
            _ = sigterm.recv() => {
                debug!("received SIGTERM, cleanly exiting program as requested");
            }
            _ = sighup.recv() => {
                debug!("received SIGHUP, cleanly exiting program");
            }
            (index, result) = first_finished(&mut monitors) => {
                // a finished JoinHandle must not be polled or awaited again
                let (name, _) = monitors.remove(index);
                let exit = exit_when_monitor_stops(blocking_active);
                let what = if exit {
                    "exiting"
                } else {
                    "still enforcing --syscalls blocking"
                };
                match result {
                    Ok(()) => {
                        error!("the {} stopped unexpectedly, {}", name, what);
                    }
                    Err(e) => {
                        error!("the {} failed ({}), {}", name, e, what);
                    }
                }
                if !exit {
                    continue;
                }
                finished = true;
            }
            result = output_worker_stopped => {
                match result {
                    Ok(()) => {
                        error!("the output worker stopped unexpectedly, exiting");
                    }
                    Err(e) => {
                        error!("the output worker failed ({}), exiting", e);
                    }
                }
                worker_failed = true;
            }
        }
        break;
    }
    if worker_failed {
        output_worker = None;
    }

    // Abort the monitors, then wait for each to actually stop before returning: one
    // that's mid-scan inside block_in_place can't be interrupted, and if main returned
    // first it would reach its next timer tick on a runtime that's shutting down, which
    // panics. Monitors and the output flush share one SHUTDOWN_DEADLINE so a stuck scan
    // or a slow destination can't hang shutdown past systemd's stop timeout.
    let shutdown_deadline = tokio::time::Instant::now() + SHUTDOWN_DEADLINE;
    for (_, monitor) in &monitors {
        monitor.abort();
    }
    let monitors_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    for (_, monitor) in monitors {
        let _ = tokio::time::timeout_at(monitors_deadline, monitor).await;
    }
    // the monitors and consumers are stopped; send what's left in the output queue
    // (bounded by OUTPUT_FLUSH_TIMEOUT and what's left of the shutdown deadline). The
    // queue stays open (the global OUTPUT_QUEUE keeps a sender), so the worker is told
    // to stop rather than waiting for every sender to go away.
    drop(output_queue);
    if let Some(worker) = output_worker {
        worker.request_shutdown_by(shutdown_deadline - Duration::from_millis(250));
        let _ = tokio::time::timeout_at(shutdown_deadline, worker.join).await;
    }
    if finished || worker_failed {
        process::exit(1);
    }
    Ok(())
}
