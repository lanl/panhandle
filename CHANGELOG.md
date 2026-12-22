# CHANGELOG

## v1.0.26

- `--bound` checks that the kernel's `struct taskstats` layout is the one panhandle
  was built with. taskstats version 15 has fields in different places from every
  other version, so a mismatch would report wrong values; now only network waits
  are reported, with a warning.
- `scripts/verify-functionality` accepts the 4-parameter `tcp_recvmsg` probe, and
  still load-checks the blocking programs when the `bpf` LSM isn't active.
- Changed: `--syscalls execve` now also matches the program being started.
  `--comm-deny cat` stops `cat` from running at all (and scripts whose
  interpreter is listed), not just `cat` launching other programs.
  `--comm-allow` only lets listed programs be started, whoever starts them,
  and a script only if its interpreter is listed too.
- Fixed: `--block-paths` never blocked anything. `bpf_d_path` leaves a stale
  copy of the path's tail after the NUL terminator, so the 256-byte lookup
  key never matched the zero-padded `BLOCKED_PATHS` entries. The bytes past
  the path are now cleared before the lookup.
- `--block-paths` resolves symlinks at startup (e.g. `/bin/su` also blocks
  `/usr/bin/su`), since the kernel reports the resolved path of the file opened.
- `--block-paths` now also resolves entries whose target does not exist yet:
  relative paths are based at panhandle's startup directory, `.`/`..` are
  normalized, and existing symlinks (including dangling ones) are followed.
  Files created later at that resolved path are blocked; a missing final
  component no longer prevents the rest of the path from being normalized.
  A component that exists but cannot be inspected (for example, a permission
  error) is a startup error rather than silently leaving the target unblocked.
- Docs: the man page explains how process names (comm) are matched,
  including symlinked interpreters and directly-run scripts; `--help`
  summarises it.
- Fixed: `--socket` counts were wrong in several ways, and it needed kernel
  5.17+ (it now runs on 5.8+, e.g. RHEL 9's 5.14):
  - TCP state changes made in softirq (a handshake completing, the peer
    closing) were charged to whichever process happened to be running. Each
    socket's state now counts for the process that owns it, SYN_RECV for the
    listener's process and TIME_WAIT for the process that closed the
    connection.
  - Received TCP bytes could be counted twice per read.
  - IPv6 UDP traffic was missed, and `sendfile()`/`splice()` over TCP before
    6.5 was not counted.
  - `UDP` is now the number of open UDP sockets (IPv4 and IPv6), not a flag
    for a UDP send during the poll.
- Fixed: on kernels where `tcp_recvmsg`/`udp_recvmsg` no longer take
  `addr_len` (4 parameters, e.g. the GitHub runners' kernel), `--socket`
  dropped received bytes and `--bound` counted failed receives as waits.
  Both now have a 4-parameter variant.
- CI: the GitHub and GitLab lint jobs install clippy for nightly (the eBPF
  crate's lint failed without it), as does `scripts/rust_install.sh` for
  `scripts/lint`. Tests that load the eBPF object skip when creating BPF maps
  isn't permitted (CI's container runs as root but can't), instead of only when
  not root.
- CI now fails when the committed SBOM differs from `cargo sbom` output for
  the locked dependencies (`scripts/check-sbom`, normalizing the timestamp,
  namespace and array order). The opt-in self-hosted live-kernel job is no
  longer `continue-on-error`, so an enabled job can't report success after
  `scripts/verify-functionality` fails.
- Clippy is clean with `-D warnings`: `too_many_arguments` is allowed in the
  workspace `Cargo.toml` rather than on each command line. CI, `scripts/lint`
  and the pre-commit hook also lint the eBPF crate for its BPF target.
- `scripts/verify-functionality` checks every side of execve blocking (the
  caller, the program started, a script's interpreter, and names over 15
  characters) and waits for panhandle to be ready instead of sleeping a fixed
  time. New checks run `--comm-allow` and `--comm-deny` against a scratch
  cgroup to verify `--cgroup` enforcement, and `--block-paths` is checked
  through a symlink and a relative path. Further checks cover open blocking
  not stopping exec, panhandle never blocking itself, exec paths over 511
  bytes, renamed threads, symlinks and hard links to a denied program, the
  255-byte `--block-paths` limit, Ctrl-D in bash, failed receives under
  `--bound`, and per-interval `--memory-faults` with a helper that takes real
  major faults. The default execve event check now waits for startup instead
  of racing a fixed 500 ms sleep; the option matrix executable is found from
  Cargo's JSON build messages; and live checks cover `--block-paths` entries
  created after startup, cgroup-scoped open-path enforcement, and IPv6 UDP
  network waits.
- The option matrix always stops panhandle, even when a case fails or panics,
  instead of leaving it running as root.
- A unit test checks that the `linux_binprm` offsets read from kernel BTF are
  plausible.
- Dependencies updated to the latest releases (tokio 1.54, clap 4.6.10,
  reqwest 0.13.5, ...), and bpf-linker to 0.13.0.
- Blocking (`--syscalls`):
  - Fixed: 64 `--comm-allow`/`--comm-deny` names (the documented maximum)
    failed at startup, because the list mode used a 65th map entry. The mode
    is now a load-time setting.
  - Fixed: a program started through a file descriptor (`/dev/fd/N`,
    `fexecve`, a memfd) got around `--comm-deny`. The name of the file
    actually run is now checked too.
  - Execve paths are read up to PATH_MAX (they used to fail closed past 511
    bytes); a path that still can't be read fails closed in both modes. In
    deny mode the caller and the file's own name are checked first, so a
    listed program is denied even then.
  - Fixed: open blocking with `--comm-deny` never matched. The process name
    was compared with the stale bytes the kernel leaves after a renamed
    task's NUL terminator; it's now read as a string.
  - Open blocking in deny mode also matches the name of the binary a process
    runs, so a symlink with another name doesn't get around it.
  - `--cgroup` pointing at the cgroup root counts as system-wide for
    `--comm-allow`. `execveat` is accepted in `--syscalls` as `execve`.
  - With no `--comm-allow`/`--comm-deny` list, the LSM programs aren't
    attached at all.
  - Processes are matched on their main thread's name, so io_uring workers
    and renamed threads match their process's entry.
  - The kernel's own open of a program being started no longer counts as an
    open, so open blocking doesn't also stop a process starting programs.
  - panhandle itself and kernel threads are never blocked.
  - Usermode helpers started by the kernel (modprobe, core_pattern pipes),
    which have no user memory, are never blocked either.
  - In deny mode a process starting a program is matched on its comm or
    the binary it runs, the same as for opens.
  - With `--comm-allow`, a script started through `/dev/fd/N` is judged by
    the script file and its interpreter.
  - Open blocking with `--block-paths` checks the file's name first and
    only builds the full path when the name is listed.
  - panhandle no longer calls the PID namespace helper on every open and
    exec when it runs in the initial PID namespace.
  - A warning is logged at startup on fully preemptible kernels, where the
    blocking programs' scratch buffers can rarely be overwritten mid-check.
  - While blocking is active, a monitor that stops is logged and panhandle
    keeps running, since exiting would lift the blocks.
  - `--debug` no longer raises the verifier log level, which could make
    loading the blocking programs fail.
  - panhandle refuses to start when the "bpf" LSM is inactive (it used to
    warn and run with blocking disabled), with a separate message when the
    LSM list can't be read.
  - `--comm-allow` without `--cgroup` now needs the new
    `--allow-system-wide` flag.
  - A `--block-paths` entry whose resolved path is over 255 bytes is
    rejected instead of being silently cut.
  - The man page documents what name-based matching can't catch, the
    accepted `--syscalls` values, the config file format and exit status.
- Packaging: `files/config.yaml` lists every option (commented out) and no
  longer sends to a LANL-only syslog server by default, which stopped the
  service starting elsewhere. The service sends stdout to the journal
  (events were written twice to the log file) and allows 15 seconds to
  stop, so queued events are flushed.
  - Fixed: upgrading the RPM or deb stopped and disabled the service. The
    uninstall scriptlets now only do that on removal; upgrades run
    `systemctl daemon-reload` and restart a running service.
  - Fixed: log rotation restarted panhandle, pausing monitoring and any
    blocking. It now uses `copytruncate`, rotates daily or past 200 MB
    (`maxsize`), and the logrotate file is a config file in the RPM.
  - The service restarts after any exit (`Restart=always`, 5 s apart, up to
    10 times in 5 minutes), creates `/var/log/panhandle` itself
    (`LogsDirectory=`, mode 0700), only wants the network rather than
    requiring it, and adds sandboxing (`ProtectSystem=full`, `/home`
    read-only, and more; see the unit file). Output files can't be under
    `/usr`, `/boot`, `/etc` or `/home`.
  - Release builds use thin LTO, one codegen unit and strip the binary. RPM
    release numbers carry the distro (e.g. `1.el9`), and GitHub CI also
    builds el8 and SLES 15.7 packages.
  - CI builds with the committed `Cargo.lock` (`--locked`) instead of
    running `cargo update`. One SBOM is kept, in the repository root, and
    packaged mode 644.
  - `scripts/release` no longer wipes the version from the man page and
    commits `Cargo.lock`. `scripts/update` checks the bpf-linker download's
    SHA-256 and no longer runs `npm audit fix --force`. `scripts/lint` fails
    on yamllint errors and shellchecks every script. The SLES build scripts
    package the binary they just built.
  - The man page explains that uids 0-999 (so root and `sudo` commands)
    aren't monitored by default, and that `--config` is the only way a
    config file is read.
- Monitoring:
  - The default execve monitor also captures `execveat` (and `fexecve`).
  - The execve ring buffer grew from 1 MiB to 8 MiB. Every ring buffer now
    counts events dropped because it was full, and panhandle reports new
    drops at most every 10 seconds.
  - Execve events report the thread id as pid and the process id as tgid.
  - `--zsh` only reports lines read at the prompt, not the edit buffer zsh
    fetches while completing.
  - The `--bound` receive-timestamp map holds 256 entries per CPU on nodes
    with more than 64 CPUs.
  - The ring-drop counters are updated atomically.
  - A failed kernel BTF parse is logged instead of ignored, and the `--debug`
    eBPF logger stops with a warning instead of spinning on an error.
  - The man page notes that failed execs (e.g. `PATH` lookups) are reported.
  - The eBPF shell-name filter's tests now run with `cargo test`.
  - Failed UDP sends, failed receives and empty (Ctrl-D) shell lines no
    longer produce events. `--bound` reads the receive's return value from
    its context slot (found from BTF), so it still runs on kernels before
    5.17.
  - Socket and network-wait events have explicit, zeroed padding.
  - `--bound` also counts IPv6 UDP receive waits when `udpv6_recvmsg` is in
    vmlinux BTF (including 4-, 5- and 6-argument kernel variants). It is
    optional, so kernels without IPv6 UDP support do not fail `--bound`; if
    IPv6 is built as a module, a warning explains that IPv6 UDP waits cannot
    be counted from vmlinux BTF.
  - All four ring-buffer consumers drain bounded batches, so a continuously
    readable ring cannot keep a consumer from processing what it drained.
- Output:
  - Text output stops at the first NUL in each field, and invalid UTF-8 no
    longer blanks a field.
  - HTTP and syslog sends go through a background queue of 1024 events, so
    a slow destination can't make the kernel drop events. Events dropped
    when the queue is full are counted and reported, and the queue is
    flushed for up to 5 seconds on shutdown.
  - Syslog keeps one connection open and reconnects with backoff. UDP
    messages are cut at 1800 bytes.
  - HTTP treats any non-2xx response as a failure, and retries connection
    and request errors, timeouts, 5xx, 408 (request timeout) and 429 (too
    many requests) twice. HTTP client construction fails rather than
    falling back to a client with a different redirect policy. Local and
    syslog-only runs don't construct an HTTP client.
  - Usernames are cached (4096 entries, 5-minute expiry).
  - SIGTERM (`systemctl stop`) shuts down cleanly. panhandle exits with an
    error if any monitor or consumer task stops unexpectedly.
  - New log files are created with mode 0600 and never through a symlink.
    An existing log file readable by group or others is changed to 0600,
    and the service sets `UMask=0077`. The log file is written a line at a
    time.
  - `--verbose` masks credentials in HTTP URLs.
  - Periodic monitor reports also go through the background queue, so a
    slow destination no longer delays them.
  - The dropped-event report can no longer be held back by a busy queue.
  - After 3 failed HTTP events in a row the endpoint is skipped for 1 second
    (doubling up to 1 minute), and skipped events count as dropped. HTTP
    errors are rate limited and never include the URL.
  - Credentials and query-string values are masked in every displayed URL.
    Only `http://` and `https://` URLs are accepted.
  - TCP syslog connects and writes time out after 3 seconds, and connecting
    no longer blocks other senders.
  - Text output escapes control characters in event fields, so a field
    can't start a forged log line.
  - `--executables` no longer applies to `--bash`/`--zsh` shell lines, which
    were always filtered out.
  - Socket-stats receive errors back off like the other consumers.
  - Username lookups no longer panic on a single-threaded runtime.
  - The panic message is printed to stderr when no logger is set up.
  - panhandle exits with an error if the output worker stops, and a send to
    a stopped worker is logged once.
  - Terminal and file log timestamps both use UTC.
  - Shutdown (stopping the monitors, then flushing the queue) takes at most
    8 seconds. SIGHUP shuts down cleanly like SIGTERM.
- Config:
  - Fixed: an unreadable config file was parsed as if its error message
    were its contents.
  - `syslog:` with no value means the local syslog.
  - An unresolvable or unreachable remote syslog server is a startup
    warning instead of an error.
  - An empty `include_uid` counts as unset, and so do empty `syscalls`,
    `pid_list`, `executables`, `comm_allow`, `comm_deny` and `block_paths`
    lists (with a warning).
  - Empty list entries are rejected.
  - Blocking options given without `--syscalls` produce a warning.
  - The 20-path `--executables` limit no longer counts the paths panhandle
    adds for symlinks.
- Resource monitors:
  - Fixed: CPU time could overflow on long-running processes.
  - CPU % uses the measured time between samples. A process's first sample
    no longer counts towards its average or maximum.
  - Fixed: GPU `gpu_id` reported utilisation instead of the device index.
    A failing GPU query no longer crashes panhandle, and each process is
    reported once per poll.
  - Major faults are reported per poll instead of as a lifetime total.
  - `--io` counts unique files by inode.
  - `--io` identifies files by fdinfo mount ID and inode number, so equal
    inode numbers on different filesystems are not conflated (two bind
    mounts of one file count separately).
  - A reused PID no longer inherits the previous process's history.
  - Socket tables are read once per network namespace.
  - Every per-process table is pruned after each successful scan and
    capped, so memory stays bounded however long panhandle runs.
  - Monitors poll on a fixed schedule: a slow scan no longer stretches the
    interval.
  - Kernel threads are skipped unless listed in `--pid-list`, and
    `--pid-list` reads only the listed processes.
  - /proc is scanned one process at a time, and panhandle raises its open
    file limit at startup (the service sets `LimitNOFILE=65536`).
  - `--cpu` reports nothing on the first poll, or for a process until its
    second sample.
  - `--memory-faults` treats faults from before panhandle started as a
    baseline, so they no longer trigger reports on the first poll.
  - `--gpu` uses NVML directly. Per-process lines add `GPU_UUID`. GPUs
    without an encoder/decoder (A100/H100) or with no running processes
    are still reported. Without an NVIDIA driver it logs one warning.
  - `--bound` shows block I/O, swap-in and page waits as `n/a` (omitted
    from JSON) when `kernel.task_delayacct` is 0. If taskstats doesn't
    work on the kernel, it reports network waits only.
  - Fixed: `--bound` could drop network waits of processes started
    mid-scan, and spun on ring buffer read errors.
  - `--io` skips processes with no I/O and no open files. It shows
    `Unique Inodes: n/a` (omitted from JSON) on kernels before 5.14, and
    reads at most 4096 fds per process; past that the count is a lower
    bound (`4096+`, `Unique_Inodes_Lower_Bound`).
  - `--socket`: socket counts are no longer lost when a PID is reused. Sockets bound to every interface
    report `any`/`*` instead of guessing the first one.
- Monitor reports have their own output queue, so a burst of reports can't
  crowd out events. Queued events are sent first, and dropped events and
  reports are counted separately.
- Failed HTTP and syslog sends count as dropped. HTTP redirects are no longer
  followed, connects time out after 2 seconds, and response bodies are capped
  at 64 KiB. Only a permanent 4xx reply counts as the endpoint being up; 408
  and 429 exhaust their retries and count as failed deliveries.
- Local and UDP syslog writes time out instead of blocking. UDP picks a
  local address in the server's address family.
- Log text that looks like colour markup (`<red>`) is written unchanged.
  Unicode control characters and bidi overrides are escaped as `\u{NNNN}`.
- `--file` refuses a FIFO or device instead of hanging on it.
- Shutdown no longer waits for stuck procfs or NVML reads. Signal handlers
  are installed before anything else starts.
- Config: a command-line comm list replaces either list from the config
  file. Spaces around list entries are ignored. `--executables` must be
  absolute paths, and an `output` list may name each kind only once.
- Monitors start at staggered offsets in the poll period rather than all at
  once.
- `--gpu` adds SM utilization (`SM_Percent`), averages each process over the
  interval, and adds `GPU_Index` and `GPU_UUID` to the summary. An unknown
  temperature is left out instead of showing 0. NVML is reinitialized after
  a lost GPU or driver reload.
- `--cpu` leaves steal time out of system load.
- `--io` scans in the background with a watchdog: if a scan stalls (a hung
  network filesystem), "io scan stalled" is logged and polls are skipped
  until it finishes. Inodes are recounted when the fd count changes or every
  10 polls. Fds are read through the process's procfs handle.
- `--bound` retries taskstats every 10 polls after it fails. Network waits
  of a process whose taskstats query fails are still reported, and a reused
  PID keeps the new process's waits.
- `--socket`: sockets on IPv4-mapped IPv6 addresses match their
  IPv4 interface, and the fd walk is capped at 4096 fds per process.

## v1.0.25

- Fixed: `--syscalls open/openat/creat` was rejected by the verifier on RHEL 9
  (5.14) kernels ("R0 has unknown scalar value should have been in
  [-4095, 0]"): the compiler turned the deny verdict into a negation that
  older verifiers can't track. A test now fails if any LSM program uses it.
- Fixed: `--include-uid` never excluded root - the unused slots of the
  10-entry include list were padded with UID 0.
- Fixed: list options (`--pid-list`, `--executables`, `--include-uid`,
  `--syscalls`, `--block-paths`, `--comm-allow`, `--comm-deny`) swallowed a
  following `output` subcommand. Each now takes one comma-separated value per
  use; repeat the flag to add more.
- Unknown `--syscalls` values are rejected at startup instead of blocking
  nothing; an empty `comm_allow`/`comm_deny` list in a config file counts as
  no list.
- Config files accept `include_uid` as numbers or strings.
- `--bound` honors `--pid-list`.
- `scripts/verify-functionality` runs a new option matrix
  (`tests/functional_integration.rs`): every CLI and config-file option,
  alone, pairwise, and with each output channel, plus every rejected input.
- Fixed: `--syscalls open/openat/creat` failed to load on newer kernels
  (roughly 6.12+, including RHEL 10). `block_open` reached `f_path` at an
  offset compiled in from a bundled `vmlinux.rs`, but `struct file`'s layout
  differs between kernels. The offset is now read from the running kernel's
  BTF at startup and injected as a load-time global; `vmlinux.rs` is gone.
- Fixed: listing more than one of `open`/`openat`/`creat` exited at
  startup - they share one program, which was loaded once per name.
- Attach failures now name the failing eBPF program in the log.
- `--socket` documented as needing kernel 5.17+ (`bpf_get_func_ret`).
- Dropped RHEL 8 (4.18 kernel) builds.
- Added `--cgroup <PATH>`: scopes `--syscalls` blocking to a single cgroup v2
  directory (e.g. `/sys/fs/cgroup/myjob.slice`) instead of system-wide. Uses aya's
  `LsmCgroup` program type (separate `block_open_cgroup`/`block_execve_cgroup`
  eBPF programs alongside the existing system-wide `block_open`/`block_execve` -
  the kernel's BPF_LSM_CGROUP and BPF_LSM_MAC attach types need their own
  `#[lsm_cgroup]`/`#[lsm]` sections even though the blocking logic is identical).
  Requires a kernel with LsmCgroup support (6.0+) and, like `--syscalls` generally,
  "bpf" in the kernel's active LSM list to actually enforce anything (same
  startup warning as plain `--syscalls` applies). Works through `--config` (YAML
  and JSON) with the usual CLI-overrides-config precedence.
- `--bound`/`--socket`'s kprobes replaced with fentry/fexit (aya 0.16
  exposes `FEntry`/`FExit` program types): `tcp_recvmsg`/`udp_recvmsg` (wait
  timing), `tcp_sendmsg`/`tcp_cleanup_rbuf`/`udp_sendmsg`/`udp_recvmsg` (byte
  counting). fentry/fexit attach via a BTF trampoline instead of a kprobe's
  breakpoint trap, at near-zero overhead per call - worth it here since these
  all run on every socket read/write.
- Implemented Aya 0.16 improvements:
  - Added test module in
    `panhandle-ebpf/src/main.rs` with `#[test]` functions for eBPF program
    logic.
  - Added `VERIFIER_LOG_LEVEL = DEBUG` in debug mode for
    easier eBPF verifier debugging.
  - UID filtering for the execve/readline/zlentry programs stays on the
    original runtime-configurable `uid_options`/`uid_include_list` maps
    rather than load-time-only `GlobalData`, so those filters can still be
    changed without reloading the eBPF program.
- `--bound` opened a fresh netlink socket per process, per
  poll cycle. `linux_taskstats::Client::open()` does a full generic-netlink
  round trip to resolve the taskstats family id; it's now opened once per
  cycle and reused across every process instead.
- parent-process-name lookups weren't cached under
  `--verbose` for `memory`/`memory-faults`/`io`/`network`/`gpu` (many
  processes commonly share one parent - a shell, container init, etc.) -
  `cpu` already cached this; the same per-poll cache is now applied
  consistently.
- JSON now built with `serde_json::json!` instead of
  hand-templated `format!`, and uid/pid/gid/tgid serialize as JSON numbers
  instead of quoted strings, matching every other event type in this
  codebase.

## v1.0.24

- Added process bound reporting. Receive a report of what processes are bound by
through per process delay counts and delay times. Includes memory, cpu, io,
and network.

## v1.0.23

- fixed a startup crash when a `block_paths` or `include_uid` entry supplied
  via the config file (rather than the CLI) exceeded the length/format limits
  that were previously only enforced for CLI-sourced values
- fixed a startup crash when the canonicalized path to `/bin/bash` or
  `/bin/zsh` wasn't valid UTF-8
- fixed config-file `comm_allow`/`comm_deny` entries over the length limit
  being silently truncated instead of rejected, unlike the equivalent
  CLI-sourced values
- fixed a `--block-paths` bypass in the file-open blocker where a path
  exactly filling the internal scratch buffer could be misread as an empty
  path and allowed through
- fixed shell-name matching for execve filtering (`sh`, `bash`, `zsh`,
  `tcsh`, `csh`) to require an exact comm match, so processes like
  `shutdown` or `shred` no longer false-positive as shells
- replaced the per-PID socket usage stats map, which was not atomic across
  CPUs (concurrent updates for the same PID on different cores could lose an
  update) and never evicted a PID once it had sent or received any data
  (letting the map fill permanently on a long-running host), with a stateless
  ring-buffer-based design accumulated in userspace
- fixed execve event logging embedding raw NUL bytes into JSON output and log
  lines
- fixed per-process network connection/interface attribution reporting the
  same (arbitrary) connection for every process sharing a network namespace
  instead of that process's own; added IPv6 support to this same lookup,
  which previously only handled IPv4
- fixed `--memory`'s shared/data MB figures assuming a 4KB page size, which
  undercounts on architectures using larger pages
- fixed syslog output performing blocking socket I/O directly on the async
  runtime, which could stall event processing for the whole host if the
  remote syslog target was slow or unreachable
- raised the HTTP log output timeout from an unrealistic 200ms to 3 seconds,
  reducing silent event loss to ordinary network latency
- fixed the RPM uninstall script never actually running (it wasn't wired up);
  it's now correctly invoked before removal so the service is stopped rather
  than left running with its files gone
- added baseline systemd hardening (`NoNewPrivileges`, `ProtectHome`,
  `PrivateTmp`) to the packaged service unit and fixed a service startup
  ordering race with `network-online.target`
- fixed the man page documenting the version flag as `--Version` instead of
  the actual `--version`

## v1.0.22

- adding integration tests

## v1.0.21

- fixed the --bash option for newer cpus

## v1.0.20

- fixed a bug where `--executables` silently discarded every event queued
  behind the first non-matching one in a ring buffer batch, so matching
  events were dropped without any indication; each non-matching event is now
  skipped individually
- added test coverage for the `--executables` filter, including the
  batch-skipping regression

## v1.0.19

- added ci for arm and sles to the GitHub ci

## v1.0.18

- fixed a bug where the first CPU% sample after starting --cpu could spike
  (or clamp to 100%) because there was no prior sample yet to compare against
- fixed a bug where the system-wide CPU% baseline could be poisoned by a
  transient /proc/stat read failure, causing an inflated delta on the next
  successful sample
- fixed the --cpu per-PID tracking to drop stale PIDs from its internal maps
  each poll, closing a memory-growth leak
- fixed a bug where providing both --comm-deny and --comm-allow silently
  used the deny list instead of erroring as intended
- removed a redundant procfs read per PID in --cpu by reusing the
  already-open process handle instead of looking up the process a second time
- fixed a bug where the documented --block-paths/--comm-allow/--comm-deny
  maximums (64 entries) were never actually enforced for the documented
  comma-separated usage, since clap's per-flag argument limit doesn't apply
  to values split out of a single delimited argument; these are now checked
  explicitly at startup like the existing --executables/--include-uid limits
- added test coverage for CLI argument parsing (including the process-blocking
  list options and their length/count limits), the default-monitor fallback
  logic, config-file/CLI argument merging, network interface resolution, and
  CPU accounting
- --verbose now also reports each process's owner (UID and resolved username)
  and current state (running/sleeping/etc) alongside the existing
  PPID/Parent_Comm, across the --cpu, --gpu, --io, --socket, --memory, and
  --memory-faults reports; username resolution is cached per poll to avoid
  repeat NSS/LDAP lookups for processes sharing a UID
- added test coverage for the new owner/state resolution
  (get_process_uid, resolve_username) and formatting (format_owner,
  format_state) helpers
- --debug now logs each eBPF program's load/attach outcome by name (uprobes,
  kprobes, tracepoints, and LSM hooks) instead of leaving success silent and
  failure to surface only as a generic top-level error; attach failures are
  always logged, not just under --debug
- standardized json outputs to use json numbers instead of strings
- extracted json generators to standardize with tests instead of using debug
  formatting which can be error prone

## v1.0.17

- updated to aya v0.14, switching execve/readline/zlentry event delivery from
  per-CPU perf arrays to ring buffers
- reduced allocations and blocking I/O in the periodic cpu/network/gpu/io/
  memory/fault monitors, and cached the network interface list instead of
  re-querying it per PID
- switched --cpu from an always-on sched_switch eBPF probe to procfs
  polling, fixing PID-reuse and map-exhaustion bugs in the old
  implementation; added a system-wide CPU% summary alongside the existing
  per-PID reporting

## v1.0.16

- added process blocking. Control how blocking is done using the comm-deny,
  comm-allow, syscalls, and block-paths options.

## v1.0.15

- reduced resource allocation to reduce memory footprint.

## v1.0.14

- added io usage monitoring, displaying disk reads/writes and inode creation.
  Can be filtered by PIDs using --pid-list. The poll interval can be
  adjusted using --poll.

## v1.0.13

- added gpu usage monitoring, displaying metrics like VRAM utilization. Can be
  filtered by PIDs using --pid-list. The poll interval can be adjusted using
  --poll.

## v1.0.12

- added network usage monitoring, displaying connection counts and socket
  states. Can be filtered by PIDs using --pid-list. The poll interval can be
  adjusted using --poll.

## v1.0.11

- added memory usage monitoring, displaying RSS per PID. Can be filtered by
  PIDs using --pid-list. The poll interval can be adjusted using --poll.

## v1.0.10

- added cpu usage monitoring, displaying utilization. Can be filtered by PIDs
  using --pid-list. The poll interval can be adjusted using --poll.

## v1.0.9

- added monitoring for sockets and memory paging

## v1.0.8

- changed how the output subcommand is read in from the provided config file
  to support current Ansible YAML syntax

## v1.0.7

- bugfix for the quiet option

## v1.0.6

- added a `--quiet` option to not output to the terminal logger

## v1.0.5

- added a config file option and updated associated files (manpage, systemd
  service)

## v1.0.4

- added an output subcommand for consolidating outputs
- fixed the file output always creating a new file
- added hostname to the message field
- updated README

## v1.0.3

- added a syslog output
