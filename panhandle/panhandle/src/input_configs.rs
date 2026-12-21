use std::{fs, path::Path};

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};

use panhandle_common::{MAX_COMM_LENGTH, MAX_PATH_LENGTH};

/// Panhandle provides the ability to monitor execve syscalls to identify specific interesting user behavior,
/// as well as the ability to monitor specific shells (bash and zsh) on a linux host.
/// Several optional filters enable an administrator to selectively apply criterion to examine
/// desired user behavior. These include UID filtering as well as filtering for the use of specific executables.
/// Specified events are logged for further reporting and/or analysis. Logging options include file, http, syslog,
/// or terminal output for selected events.
///
/// Note: on/off options (e.g. --json, --quiet, --cpu) are combined with the config file's
/// values: an option enabled in the config file cannot be turned off from the command line.
#[derive(Parser, Debug, Clone, Deserialize, PartialEq, Default)]
#[command(
    version,
    about,
    author("Skip McGee"),
    propagate_version = true,
    subcommand_required = false,
    subcommand_negates_reqs = false
)]
pub struct RawArgs {
    /// Monitor events from the bash shell using the readline function.
    #[arg(short, long, global = true)]
    #[serde(default)]
    pub bash: bool,

    /// Debug logging: eBPF load/attach details, config-merge provenance and per-poll scan summaries. The periodic monitor reports (cpu, gpu, io, memory, socket, faults, bound) are logged locally in JSON form; execve and shell events follow --json.
    #[arg(short, long, global = true)]
    #[serde(default)]
    pub debug: bool,

    /// Pass arguments from a config file in YAML or JSON. Nothing is read without this option; the packaged service uses /opt/panhandle/panhandle.yaml. Options with a value given on the command line replace those in the config file; on/off options are enabled if either one enables them.
    #[arg(short, long, global = true)]
    pub config: Option<String>,

    /// Exclude a range of uids from monitoring, specify the MINIMUM uid of the range. Defaults to 0.
    /// Checked before --include-uid, so a uid inside this range is still excluded even if it's
    /// also listed in --include-uid.
    #[arg(long, value_parser(clap::value_parser!(u32)), global = true)]
    pub exclude_min_uid: Option<u32>,

    /// Exclude a range of uids from monitoring, specify the MAXIMUM uid of the range. Defaults to 999,
    /// so root and sudo commands (uid 0) aren't monitored by default. Checked before --include-uid, so a uid inside this range is still excluded even if it's
    /// also listed in --include-uid.
    #[arg(long, value_parser(clap::value_parser!(u32)), global = true)]
    pub exclude_max_uid: Option<u32>,

    /// Specify a comma separated list of absolute executable paths to exclusively monitor (a relative path is an error). Maximum limit is 20.
    /// Applies to execve events only; --bash/--zsh shell lines are always reported.
    #[arg(
        short,
        long,
        value_parser,
        num_args = 1,
        value_delimiter = ',',
        global = true
    )]
    pub executables: Option<Vec<String>>,

    /// Report network and socket information, such as open TCP connections, states, and traffic. Specify information polling interval with --poll.
    /// Requires kernel 5.8+ and kernel BTF. TCP states and open UDP sockets are counted for the
    /// process that owns each socket.
    #[arg(long, global = true)]
    #[serde(default)]
    pub socket: bool,

    /// Report the processes with more major faults than the specified threshold during a polling interval. Faults from before a process was first seen (e.g. before panhandle started) are only a baseline. Kernel threads are skipped unless listed in --pid-list. Specify information polling interval with --poll.
    #[arg(short, long, value_parser(clap::value_parser!(u64)), global = true)]
    pub memory_faults: Option<u64>,

    /// Subcommand to specify the type of output desired, see the --syslog, --http, or --file options.
    #[command(subcommand)]
    pub output: Option<OutputCommand>,

    /// Only include events from the specified uid(s), can be a comma separated list. Maximum limit is 10.
    /// Does not override --exclude-min-uid/--exclude-max-uid: a uid in the excluded range is
    /// still excluded even if it's listed here.
    #[arg(long, value_parser, num_args = 1, value_delimiter = ',', global = true)]
    pub include_uid: Option<Vec<String>>,

    /// Output events as valid json strings separated by newlines.
    #[arg(short, long, global = true)]
    #[serde(default)]
    pub json: bool,

    /// Omit logging stdout to the terminal.
    #[arg(short, long, global = true)]
    #[serde(default)]
    pub quiet: bool,

    /// Monitor events from the execve syscall. This is the program default if no other arguments are selected.
    #[arg(short, long, global = true)]
    #[serde(default)]
    pub syscall_execve: bool,

    /// Output execve syscall events only from the shells: sh, bash, csh, tcsh, & zsh. This does not affect the output of the bash or zsh options.
    #[arg(long, global = true)]
    #[serde(default)]
    pub shells: bool,

    /// Verbose output: adds parent process (PPID/Parent_Comm), owner (UID/Username), and
    /// process state to the periodic cpu/gpu/io/memory/socket/fault reports.
    #[arg(short, long, global = true)]
    #[serde(default)]
    pub verbose: bool,

    /// Monitor events from the zsh shell using the zlentry function.
    #[arg(short, long, global = true)]
    #[serde(default)]
    pub zsh: bool,

    /// Receive a report of CPU usage over time. Nothing is reported on the first poll, and a new process is reported from its second sample on. Kernel threads are skipped unless listed in --pid-list. Filter by pid using --pid-list. Specify information polling interval with --poll.
    #[arg(long, global = true)]
    #[serde(default)]
    pub cpu: bool,

    /// Receive a report of NVIDIA GPU usage over time, via NVML (the NVIDIA driver). Without a driver a warning is logged and nothing is reported. Fields a GPU doesn't support (e.g. encoder/decoder on A100/H100) are 0. Filter by pid using --pid-list. Specify information polling interval with --poll.
    #[arg(long, global = true)]
    #[serde(default)]
    pub gpu: bool,

    /// Receive a report of per-PID memory usage over time, such as RSS and stack usage. Filter by pid using --pid-list. Specify information polling interval with --poll.
    #[arg(long, global = true)]
    #[serde(default)]
    pub memory: bool,

    /// Receive a report of per-PID I/O usage over time, such as disk reads/writes, open fds and unique inodes. Processes with no I/O and no open fds, and kernel threads, are skipped. Unique inodes need kernel 5.14+ (n/a otherwise) and are counted over at most 4096 fds per process; past that the count is a lower bound. Inode identity includes the fdinfo mount ID, since inode numbers are only unique per filesystem. Filter by pid using --pid-list. Specify information polling interval with --poll.
    #[arg(long, global = true)]
    #[serde(default)]
    pub io: bool,

    /// Receive a report of what processes are bound by through per process delay counts and delay times. Includes memory, cpu, io, and network. Requires kernel BTF; network wait times need fentry/fexit (5.5+). Network waits cover TCP and UDP receives, including IPv6 UDP when the kernel provides udpv6_recvmsg. Block I/O, swap-in and page waits need delay accounting (kernel.task_delayacct=1 or the delayacct boot option) and are n/a without it. If taskstats doesn't work on the kernel, only network waits are reported.
    #[arg(long, global = true)]
    #[serde(default)]
    pub bound: bool,

    /// Specify a list of PIDs to track when using the following metric collection options: CPU, GPU, memory, memory_faults, socket, io, bound. Leaving empty defaults to showing global (all PIDs) usage.
    #[arg(long, value_parser, num_args = 1, value_delimiter = ',', global = true)]
    #[serde(default)]
    pub pid_list: Option<Vec<u32>>,

    /// Polling interval in seconds that specifies the frequency of information returned by the following options: metric collection options: CPU, GPU, memory, memory_faults, socket, io, bound. Leaving empty defaults to 30 seconds.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..), global = true)]
    pub poll: Option<u32>,

    /// Specify a comma separated list of syscalls to be blocked. Provide comm_allow or comm_deny to control which processes are blocked when executing these syscalls.
    /// Supported values: open, openat, creat, execve, execveat (open, openat and creat share one hook, so any of them blocks all opens; execve and execveat likewise share one, so either blocks both). Requires kernel BTF; open blocking needs 5.10+ (bpf_d_path).
    /// Requires "bpf" in the kernel's active LSM list (/sys/kernel/security/lsm); without it
    /// panhandle refuses to start, since the kernel would never invoke the blocking programs.
    /// panhandle itself and kernel threads are never blocked. Matching is by process name, so it
    /// is a guard rail rather than a security boundary (see the man page for its limits).
    #[arg(long, value_parser, num_args = 1, value_delimiter = ',', global = true)]
    #[serde(default)]
    pub syscalls: Option<Vec<String>>,

    /// Specify a comma separated list of file paths to be blocked when blocking processes using --syscalls.
    /// Provide comm_allow or comm_deny to control which processes are blocked. Paths are matched
    /// on the file actually opened. Existing symlinks are resolved and relative paths, "." and
    /// ".." are normalized at startup, even when the final file does not exist yet, so a file
    /// created later at that resolved path is blocked too. Maximum 64 paths, 255 bytes each after
    /// resolution.
    #[arg(long, value_parser = validate_path_length, num_args = 1, value_delimiter = ',', global = true)]
    #[serde(default)]
    pub block_paths: Option<Vec<String>>,

    /// Specify a comma separated list of process names (comm) that will be allowed to execute the syscalls specified in --syscalls.
    /// For execve, the name matched is the program being started (its file name, truncated to 15
    /// characters), not the process starting it; a script also needs its interpreter listed.
    /// Without --cgroup this applies machine-wide and needs --allow-system-wide.
    /// Given on the command line, it replaces a comm_deny list from the config file.
    /// Maximum 64 process names, 15 bytes each.
    #[arg(long, value_parser = validate_comm_length, num_args = 1, value_delimiter = ',', global = true)]
    #[serde(default)]
    pub comm_allow: Option<Vec<String>>,

    /// Specify a comma separated list of process names (comm) that will be denied from executing the syscalls specified in --syscalls.
    /// For execve, a listed name is blocked both from being started (matched on the program's file
    /// name, or a script's interpreter) and from starting other programs, including through a
    /// file descriptor (/dev/fd/N, fexecve). Given on the command line, it replaces a
    /// comm_allow list from the config file. Maximum 64 process names, 15 bytes each.
    #[arg(long, value_parser = validate_comm_length, num_args = 1, value_delimiter = ',', global = true)]
    #[serde(default)]
    pub comm_deny: Option<Vec<String>>,

    /// Scope --syscalls blocking to a single cgroup v2 directory (e.g.
    /// /sys/fs/cgroup/myjob.slice) instead of blocking system-wide. Requires a kernel with
    /// LsmCgroup support (6.0+), kernel BTF and, like --syscalls generally, "bpf" in the
    /// kernel's active LSM list (panhandle refuses to start without it).
    #[arg(long, value_name = "PATH", global = true)]
    pub cgroup: Option<std::path::PathBuf>,

    /// Confirm that --comm-allow without --cgroup should apply to the whole machine. An
    /// allow list blocks every program not on it, including system services and login
    /// shells, so panhandle refuses to start one system-wide unless this is given.
    #[arg(long, global = true)]
    #[serde(default)]
    pub allow_system_wide: bool,
}

// output parent command with syslog, http, and file subcommands
// example usage: output --syslog --file test.log -h myserver
#[derive(Debug, Subcommand, Clone, Deserialize, Serialize, PartialEq)]
pub enum OutputCommand {
    /// Output options: --file, --http, --syslog.
    #[command(name = "output")]
    Output {
        /// Specify the absolute path to the desired log file.
        #[arg(long, value_name = "FILE")]
        file: Option<std::path::PathBuf>,

        /// Output events to the specified HTTP endpoint.
        #[arg(long)]
        http: Option<String>,

        /// Output events to syslog. Can be done locally or remotely.
        #[arg(long, num_args(0..=1),
        long_help = r"Output events to syslog. Local or remote options are supported.
        Local example: --syslog /dev/log or --syslog unix or --syslog
        Remote TCP example: --syslog syslog.example.com:514/tcp
        Remote UDP example: --syslog syslog.example.com:514/udp",
        )]
        syslog: Option<Option<String>>,
    },
}

/// Accept config-file UIDs as numbers or strings; both are normalized to strings and
/// validated the same way as `--include-uid` (so e.g. `-5` gets the usual "must be a
/// non-negative integer" error rather than a serde type error).
fn deserialize_uid_list<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Uid {
        Number(i64),
        Text(String),
    }
    let list: Option<Vec<Uid>> = Option::deserialize(deserializer)?;
    Ok(list.map(|uids| {
        uids.into_iter()
            .map(|uid| match uid {
                Uid::Number(n) => n.to_string(),
                Uid::Text(s) => s,
            })
            .collect()
    }))
}

#[derive(Debug, Deserialize, Default, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ConfigArgs {
    #[serde(default)]
    pub verbose: bool,

    #[serde(default)]
    pub json: bool,

    #[serde(default)]
    pub debug: bool,

    pub exclude_min_uid: Option<u32>,
    pub exclude_max_uid: Option<u32>,
    pub executables: Option<Vec<String>>,

    #[serde(default)]
    pub bash: bool,

    pub memory_faults: Option<u64>,

    #[serde(default)]
    pub zsh: bool,

    #[serde(default)]
    pub quiet: bool,

    #[serde(default)]
    pub syscall_execve: bool,

    #[serde(default)]
    pub shells: bool,

    #[serde(default)]
    pub socket: bool,

    #[serde(default)]
    pub cpu: bool,

    #[serde(default)]
    pub gpu: bool,

    #[serde(default)]
    pub memory: bool,

    #[serde(default)]
    pub io: bool,

    #[serde(default)]
    pub bound: bool,

    // list-based output format to promote hyphen key:value pair syntax in config files
    pub output: Option<Vec<OutputConfig>>,

    // UIDs may be written as numbers (`[1000]`) or strings (`["1000"]`) in a config file
    #[serde(default, deserialize_with = "deserialize_uid_list")]
    pub include_uid: Option<Vec<String>>,

    pub pid_list: Option<Vec<u32>>,

    pub poll: Option<u32>,

    pub syscalls: Option<Vec<String>>,

    pub block_paths: Option<Vec<String>>,

    pub comm_allow: Option<Vec<String>>,

    pub comm_deny: Option<Vec<String>>,

    pub cgroup: Option<std::path::PathBuf>,

    #[serde(default)]
    pub allow_system_wide: bool,
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(untagged, deny_unknown_fields)]
pub enum OutputConfig {
    File {
        file: std::path::PathBuf,
    },
    Http {
        http: String,
    },
    Syslog {
        // `syslog:` with no value (YAML null / JSON null) or an empty string means the
        // local default (/dev/log), the same as a bare `--syslog` on the command line
        #[serde(deserialize_with = "deserialize_syslog_address")]
        syslog: Option<Option<String>>,
    },
}

/// Deserialize a config-file `syslog` value so that null and "" both mean "local syslog"
/// (`Some(None)`), rather than serde's default of null -> `None`, which silently
/// disabled syslog output. A key that is present is always `Some`.
pub fn deserialize_syslog_address<'de, D>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value: Option<String> = Option::deserialize(deserializer)?;
    Ok(Some(value.filter(|addr| !addr.trim().is_empty())))
}

// into function to convert structure of config args to structure of cli args, as main is expecting
impl From<ConfigArgs> for RawArgs {
    fn from(cfg: ConfigArgs) -> Self {
        // Convert output vector into CLI OutputCommand
        let output = cfg.output.map(|vec| {
            let mut file: Option<std::path::PathBuf> = None;
            let mut http: Option<String> = None;
            let mut syslog: Option<Option<String>> = None;

            for o in vec {
                match o {
                    OutputConfig::File { file: f } => file = Some(f),
                    OutputConfig::Http { http: h } => http = Some(h),
                    OutputConfig::Syslog { syslog: s } => syslog = s,
                }
            }

            OutputCommand::Output { file, http, syslog }
        });

        RawArgs {
            // Copy all simple fields
            verbose: cfg.verbose,
            debug: cfg.debug,
            json: cfg.json,
            shells: cfg.shells,
            socket: cfg.socket,
            syscall_execve: cfg.syscall_execve,
            bash: cfg.bash,
            memory_faults: cfg.memory_faults,
            zsh: cfg.zsh,
            quiet: cfg.quiet,
            exclude_min_uid: cfg.exclude_min_uid,
            exclude_max_uid: cfg.exclude_max_uid,
            executables: cfg.executables,
            include_uid: cfg.include_uid,
            cpu: cfg.cpu,
            gpu: cfg.gpu,
            memory: cfg.memory,
            io: cfg.io,
            bound: cfg.bound,
            pid_list: cfg.pid_list,
            poll: cfg.poll,
            syscalls: cfg.syscalls,
            block_paths: cfg.block_paths,
            comm_allow: cfg.comm_allow,
            comm_deny: cfg.comm_deny,
            cgroup: cfg.cgroup,
            allow_system_wide: cfg.allow_system_wide,
            // output subcommand
            output,
            config: None,
        }
    }
}

/// Whether the default execve-syscall monitor should run: either explicitly requested via
/// --syscall-execve, or implicitly as the fallback when no other monitoring flag was given
/// at all. Takes individual fields rather than `&RawArgs` so the check can be evaluated at
/// its natural call site, after other code in `main()` has partially moved fields out of
/// `args` (e.g. `args.output`, `args.executables`), without forcing an early hoist.
pub fn should_run_default_execve_monitor(
    syscall_execve: bool,
    bash: bool,
    zsh: bool,
    memory_faults_set: bool,
    socket: bool,
    memory: bool,
    cpu: bool,
    gpu: bool,
    io: bool,
    bound: bool,
    syscalls_set: bool,
) -> bool {
    syscall_execve
        || (!bash
            && !zsh
            && !memory_faults_set
            && !socket
            && !memory
            && !cpu
            && !gpu
            && !io
            && !bound
            && !syscalls_set)
}

/// For each Option-typed field `merge_args` overrides, report which side (CLI or
/// config file) actually supplied the effective value - CLI always wins when both
/// provide one, matching `merge_args`'s own `if cli_args.X.is_some() { ... }` checks.
/// Fields neither side set are omitted entirely. Bool fields are excluded: they're
/// always OR'd together, so "which side won" isn't a meaningful question for them
/// the way it is for a value that's either present or absent.
pub fn merge_provenance(cli_args: &RawArgs, config_args: &ConfigArgs) -> Vec<String> {
    let source = |cli_has: bool, config_has: bool| -> Option<&'static str> {
        match (cli_has, config_has) {
            (true, _) => Some("cli"),
            (false, true) => Some("config"),
            (false, false) => None,
        }
    };
    let fields: [(&str, Option<&'static str>); 12] = [
        (
            "exclude_min_uid",
            source(
                cli_args.exclude_min_uid.is_some(),
                config_args.exclude_min_uid.is_some(),
            ),
        ),
        (
            "exclude_max_uid",
            source(
                cli_args.exclude_max_uid.is_some(),
                config_args.exclude_max_uid.is_some(),
            ),
        ),
        (
            "executables",
            source(
                cli_args.executables.is_some(),
                config_args.executables.is_some(),
            ),
        ),
        (
            "include_uid",
            source(
                cli_args.include_uid.is_some(),
                config_args.include_uid.is_some(),
            ),
        ),
        (
            "memory_faults",
            source(
                cli_args.memory_faults.is_some(),
                config_args.memory_faults.is_some(),
            ),
        ),
        (
            "poll",
            source(cli_args.poll.is_some(), config_args.poll.is_some()),
        ),
        (
            "pid_list",
            source(cli_args.pid_list.is_some(), config_args.pid_list.is_some()),
        ),
        (
            "syscalls",
            source(cli_args.syscalls.is_some(), config_args.syscalls.is_some()),
        ),
        (
            "block_paths",
            source(
                cli_args.block_paths.is_some(),
                config_args.block_paths.is_some(),
            ),
        ),
        (
            "comm_allow",
            source(
                cli_args.comm_allow.is_some(),
                config_args.comm_allow.is_some(),
            ),
        ),
        (
            "comm_deny",
            source(
                cli_args.comm_deny.is_some(),
                config_args.comm_deny.is_some(),
            ),
        ),
        (
            "cgroup",
            source(cli_args.cgroup.is_some(), config_args.cgroup.is_some()),
        ),
    ];
    fields
        .into_iter()
        .filter_map(|(name, src)| src.map(|s| format!("{}={}", name, s)))
        .collect()
}

// function to load all args given. Merges config and cli args with cli args overwriting those given in the config file.
pub async fn merge_args(cli_args: RawArgs, config_args: ConfigArgs) -> RawArgs {
    let mut final_args = config_args.clone();

    // Override bool fields with CLI args if present
    final_args.debug = cli_args.debug || config_args.debug;
    final_args.verbose = cli_args.verbose || config_args.verbose;
    final_args.bash = cli_args.bash || config_args.bash;
    final_args.zsh = cli_args.zsh || config_args.zsh;
    final_args.json = cli_args.json || config_args.json;
    final_args.quiet = cli_args.quiet || config_args.quiet;
    final_args.shells = cli_args.shells || config_args.shells;
    final_args.socket = cli_args.socket || config_args.socket;
    final_args.syscall_execve = cli_args.syscall_execve || config_args.syscall_execve;
    final_args.cpu = cli_args.cpu || config_args.cpu;
    final_args.gpu = cli_args.gpu || config_args.gpu;
    final_args.memory = cli_args.memory || config_args.memory;
    final_args.io = cli_args.io || config_args.io;
    final_args.bound = cli_args.bound || config_args.bound;
    final_args.allow_system_wide = cli_args.allow_system_wide || config_args.allow_system_wide;

    // Override non-bools with CLI args if present
    if cli_args.exclude_min_uid.is_some() {
        final_args.exclude_min_uid = cli_args.exclude_min_uid;
    }
    if cli_args.exclude_max_uid.is_some() {
        final_args.exclude_max_uid = cli_args.exclude_max_uid;
    }
    if cli_args.executables.is_some() {
        final_args.executables = cli_args.executables.clone();
    }
    if cli_args.include_uid.is_some() {
        final_args.include_uid = cli_args.include_uid.clone();
    }
    if cli_args.memory_faults.is_some() {
        final_args.memory_faults = cli_args.memory_faults;
    }
    if cli_args.poll.is_some() {
        final_args.poll = cli_args.poll;
    }
    if cli_args.pid_list.is_some() {
        final_args.pid_list = cli_args.pid_list.clone();
    }
    if cli_args.syscalls.is_some() {
        final_args.syscalls = cli_args.syscalls.clone();
    }
    if cli_args.block_paths.is_some() {
        final_args.block_paths = cli_args.block_paths.clone();
    }
    // only one comm list mode can be active: a list given on the command line replaces
    // the config file's list of either kind, instead of conflicting with the other one
    if cli_args.comm_allow.is_some() || cli_args.comm_deny.is_some() {
        final_args.comm_allow = cli_args.comm_allow.clone();
        final_args.comm_deny = cli_args.comm_deny.clone();
    }
    if cli_args.cgroup.is_some() {
        final_args.cgroup = cli_args.cgroup.clone();
    }

    // Under --debug, show which side (CLI or config file) each overridable value
    // actually came from, so "why is --poll not taking effect" doesn't require
    // reading merge_args's source - the CLI always wins when both provide a value.
    if final_args.debug {
        let provenance = merge_provenance(&cli_args, &config_args);
        if !provenance.is_empty() {
            eprintln!("config merge: {}", provenance.join(", "));
        }
    }

    // Merge CLI output into config output, or create it if missing.
    //
    // Both sides are collapsed into a single file/http/syslog triple first, then any CLI
    // value that was actually provided overrides the config's. Doing it this way means a
    // CLI output type the config file never declared still takes effect: the previous
    // implementation only rewrote entries that already existed in the config's list, so
    // e.g. `--config <cfg> output --http <url>` against a config declaring only `file`
    // silently discarded the `--http` endpoint.
    if let Some(OutputCommand::Output {
        file: cli_file,
        http: cli_http,
        syslog: cli_syslog,
    }) = &cli_args.output
    {
        let mut file: Option<std::path::PathBuf> = None;
        let mut http: Option<String> = None;
        let mut syslog: Option<Option<String>> = None;

        // start from whatever the config file declared
        for output in final_args.output.take().unwrap_or_default() {
            match output {
                OutputConfig::File { file: f } => file = Some(f),
                OutputConfig::Http { http: h } => http = Some(h),
                OutputConfig::Syslog { syslog: s } => syslog = s,
            }
        }

        // then let the CLI override it, per the documented precedence
        if cli_file.is_some() {
            file = cli_file.clone();
        }
        if cli_http.is_some() {
            http = cli_http.clone();
        }
        if cli_syslog.is_some() {
            syslog = cli_syslog.clone();
        }

        let mut outputs = Vec::new();
        if let Some(f) = file {
            outputs.push(OutputConfig::File { file: f });
        }
        if let Some(h) = http {
            outputs.push(OutputConfig::Http { http: h });
        }
        if syslog.is_some() {
            outputs.push(OutputConfig::Syslog { syslog });
        }

        if !outputs.is_empty() {
            final_args.output = Some(outputs);
        }
    }

    // .into() is implemented so that type RawArgs is returned
    final_args.into()
}

// load any arguments given in config file into ConfigArgs struct
pub async fn load_config_args(config_path: String) -> Result<ConfigArgs, String> {
    // Load config file if provided
    let path = config_path;
    let path_ref = Path::new(&path);
    if !path_ref.exists() {
        return Err(format!("Config file not found: {}", path));
    }

    let contents = fs::read_to_string(path_ref)
        .map_err(|e| format!("Failed to read config file {}: {}", path, e))?;

    // store deserialized config args
    let config: ConfigArgs = match path_ref.extension().and_then(|e| e.to_str()) {
        Some("json") => serde_json::from_str(&contents)
            .map_err(|e| format!("Invalid JSON config {}: {}", path, e)),
        Some("yaml") | Some("yml") => yaml_serde::from_str(&contents)
            .map_err(|e| format!("Invalid YAML config {}: {}", path, e)),
        other => Err(format!("Unsupported config type {:?}", other)),
    }?;
    validate_config_outputs(&config).map_err(|e| format!("Invalid config {}: {}", path, e))?;
    Ok(config)
}

/// Reject a config file `output` list naming the same kind of output twice (two
/// `file:` or two `http:` entries): only one of each is supported, and silently using
/// the last one would drop the other without notice.
pub fn validate_config_outputs(config: &ConfigArgs) -> Result<(), String> {
    let mut seen: Vec<&'static str> = Vec::new();
    for output in config.output.iter().flatten() {
        let kind = match output {
            OutputConfig::File { .. } => "file",
            OutputConfig::Http { .. } => "http",
            OutputConfig::Syslog { .. } => "syslog",
        };
        if seen.contains(&kind) {
            return Err(format!(
                "output lists more than one '{kind}' entry; only one of each is supported"
            ));
        }
        seen.push(kind);
    }
    Ok(())
}

// Clap validation functions for comm and path lengths for process blocking feature.
// Also reused directly on config-file-sourced values, which don't go through clap.
pub fn validate_path_length(s: &str) -> Result<String, String> {
    let s = s.trim();
    if s.is_empty() {
        Err("Path must not be empty".to_string())
    } else if s.len() > MAX_PATH_LENGTH {
        Err(format!(
            "Path exceeds maximum length of {} bytes (got {} bytes): {}",
            MAX_PATH_LENGTH,
            s.len(),
            s
        ))
    } else {
        Ok(s.to_string())
    }
}

pub fn validate_comm_length(s: &str) -> Result<String, String> {
    let s = s.trim();
    if s.is_empty() {
        Err("Process name (comm) must not be empty".to_string())
    } else if s.len() > MAX_COMM_LENGTH {
        Err(format!(
            "Process name (comm) exceeds maximum length of {} bytes (got {} bytes): {}",
            MAX_COMM_LENGTH,
            s.len(),
            s
        ))
    } else {
        Ok(s.to_string())
    }
}

/// Syscalls `--syscalls` can block. Anything else is rejected at startup: silently
/// ignoring a typo (e.g. `exec`) would leave the operator believing it's blocked.
pub const SUPPORTED_BLOCK_SYSCALLS: [&str; 5] = ["open", "openat", "creat", "execve", "execveat"];

pub fn validate_syscalls(syscalls: &[String]) -> Result<(), String> {
    match syscalls
        .iter()
        .find(|s| !SUPPORTED_BLOCK_SYSCALLS.contains(&s.as_str()))
    {
        Some(bad) => Err(format!(
            "Unsupported --syscalls value '{}': supported values are {}",
            bad,
            SUPPORTED_BLOCK_SYSCALLS.join(", ")
        )),
        None => Ok(()),
    }
}

/// Error if any entry of a list-valued option is empty (e.g. `--executables a,,b` or
/// `executables: [""]`). An empty --block-paths/--comm-* entry would also be an all-zero
/// key in the eBPF maps, matching nothing.
pub fn validate_no_empty_entries(option: &str, entries: &[String]) -> Result<(), String> {
    if entries.iter().any(|entry| entry.trim().is_empty()) {
        Err(format!("{} must not contain empty entries", option))
    } else {
        Ok(())
    }
}

/// Error unless every `--executables` entry is an absolute path: events carry the
/// absolute path of the program started, so a relative entry would never match.
pub fn validate_executable_paths(entries: &[String]) -> Result<(), String> {
    match entries.iter().find(|entry| !entry.starts_with('/')) {
        Some(bad) => Err(format!(
            "--executables entries must be absolute paths (starting with /), got '{}'",
            bad
        )),
        None => Ok(()),
    }
}

/// Trim surrounding whitespace from every list entry, so `--include-uid "1000, 1001"`
/// or `executables: ["/bin/ls ", " /bin/cat"]` mean what they look like.
pub fn trim_list_entries(args: &mut RawArgs) {
    for list in [
        &mut args.executables,
        &mut args.include_uid,
        &mut args.syscalls,
        &mut args.block_paths,
        &mut args.comm_allow,
        &mut args.comm_deny,
    ]
    .into_iter()
    .flatten()
    {
        for entry in list.iter_mut() {
            let trimmed = entry.trim();
            if trimmed.len() != entry.len() {
                *entry = trimmed.to_string();
            }
        }
    }
}

/// Refuse a system-wide allow list unless confirmed with --allow-system-wide: every
/// program not on it, system services included, could no longer be started (execve) or
/// open files (open/openat/creat). A --cgroup naming the cgroup hierarchy's root (e.g.
/// /sys/fs/cgroup) is system-wide too.
pub fn validate_system_wide_allow(args: &RawArgs) -> Result<(), String> {
    let allow_list = args
        .comm_allow
        .as_ref()
        .is_some_and(|list| !list.is_empty());
    let system_wide = args.cgroup.as_deref().is_none_or(is_cgroup_hierarchy_root);
    if args.syscalls.is_some() && allow_list && system_wide && !args.allow_system_wide {
        Err(
            "--comm-allow without --cgroup (or with the root cgroup) blocks every program \
             not on the list across the whole machine, including system services and login \
             shells. Scope it with --cgroup <PATH> below the root, or pass \
             --allow-system-wide to confirm."
                .to_string(),
        )
    } else {
        Ok(())
    }
}

/// Whether `path` is the root of a mounted cgroup hierarchy: a mount point, so on a
/// different filesystem from its parent directory.
pub fn is_cgroup_hierarchy_root(path: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(path) = std::fs::canonicalize(path) else {
        return false;
    };
    let (Some(parent), Ok(meta)) = (path.parent(), std::fs::metadata(&path)) else {
        return path.parent().is_none();
    };
    std::fs::metadata(parent).is_ok_and(|parent_meta| parent_meta.dev() != meta.dev())
}

/// Treat empty lists (e.g. `syscalls: []` in a config file) as not set, so they don't
/// switch features on (`syscalls: []` would need BTF and disable the default execve
/// monitor) or filter everything out (`pid_list: []` would report nothing). An empty
/// *list* differs from a list with an empty *entry*, which is still rejected. Returns the
/// names of the options that were cleared. (`include_uid` is handled, with its own
/// warning, by `helpers::effective_include_uid`.)
pub fn normalize_empty_lists(args: &mut RawArgs) -> Vec<&'static str> {
    fn clear<T>(name: &'static str, list: &mut Option<Vec<T>>, cleared: &mut Vec<&'static str>) {
        if list.as_ref().is_some_and(|l| l.is_empty()) {
            *list = None;
            cleared.push(name);
        }
    }
    let mut cleared = Vec::new();
    clear("syscalls", &mut args.syscalls, &mut cleared);
    clear("pid_list", &mut args.pid_list, &mut cleared);
    clear("executables", &mut args.executables, &mut cleared);
    clear("comm_allow", &mut args.comm_allow, &mut cleared);
    clear("comm_deny", &mut args.comm_deny, &mut cleared);
    clear("block_paths", &mut args.block_paths, &mut cleared);
    cleared
}

/// Options that only take effect together with --syscalls and were given without it.
pub fn blocking_options_without_syscalls(args: &RawArgs) -> Vec<&'static str> {
    if args.syscalls.is_some() {
        return Vec::new();
    }
    let mut unused = Vec::new();
    if args.cgroup.is_some() {
        unused.push("--cgroup");
    }
    if args.comm_allow.is_some() {
        unused.push("--comm-allow");
    }
    if args.comm_deny.is_some() {
        unused.push("--comm-deny");
    }
    if args.block_paths.is_some() {
        unused.push("--block-paths");
    }
    if args.allow_system_wide {
        unused.push("--allow-system-wide");
    }
    unused
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{RawArgs, is_cgroup_hierarchy_root, validate_system_wide_allow};

    #[test]
    fn cgroup_hierarchy_root_detection() {
        let cgroup_root = Path::new("/sys/fs/cgroup");
        if cgroup_root.exists() {
            assert!(is_cgroup_hierarchy_root(cgroup_root));
            // trailing slash and dot components resolve to the same mount point
            assert!(is_cgroup_hierarchy_root(Path::new("/sys/fs/cgroup/.")));
        }
        let dir = tempfile::tempdir().unwrap();
        assert!(!is_cgroup_hierarchy_root(dir.path()));
        assert!(!is_cgroup_hierarchy_root(&dir.path().join("missing")));
        assert!(!is_cgroup_hierarchy_root(Path::new(
            "/nonexistent/panhandle/cgroup"
        )));
    }

    fn allow_args() -> RawArgs {
        RawArgs {
            syscalls: Some(vec!["execve".to_string()]),
            comm_allow: Some(vec!["bash".to_string()]),
            ..Default::default()
        }
    }

    #[test]
    fn system_wide_allow_matrix() {
        // allow list with no --cgroup: system-wide, refused
        let err = validate_system_wide_allow(&allow_args()).unwrap_err();
        assert!(err.contains("--allow-system-wide"), "{err}");

        // --cgroup naming the hierarchy root is system-wide too
        if is_cgroup_hierarchy_root(Path::new("/sys/fs/cgroup")) {
            let root = RawArgs {
                cgroup: Some(PathBuf::from("/sys/fs/cgroup")),
                ..allow_args()
            };
            assert!(validate_system_wide_allow(&root).is_err());
            let confirmed_root = RawArgs {
                allow_system_wide: true,
                ..root
            };
            assert!(validate_system_wide_allow(&confirmed_root).is_ok());
        }

        // a cgroup below the root (any directory that isn't a mount point) is scoped
        let dir = tempfile::tempdir().unwrap();
        let scoped = RawArgs {
            cgroup: Some(dir.path().to_path_buf()),
            ..allow_args()
        };
        assert!(validate_system_wide_allow(&scoped).is_ok());

        let confirmed = RawArgs {
            allow_system_wide: true,
            ..allow_args()
        };
        assert!(validate_system_wide_allow(&confirmed).is_ok());

        let deny = RawArgs {
            comm_allow: None,
            comm_deny: Some(vec!["bash".to_string()]),
            ..allow_args()
        };
        assert!(validate_system_wide_allow(&deny).is_ok());

        let no_syscalls = RawArgs {
            syscalls: None,
            ..allow_args()
        };
        assert!(validate_system_wide_allow(&no_syscalls).is_ok());

        // an empty allow list blocks nothing
        let empty_allow = RawArgs {
            comm_allow: Some(vec![]),
            ..allow_args()
        };
        assert!(validate_system_wide_allow(&empty_allow).is_ok());
    }
}
