use aya::maps::{MapData, RingBuf};
use log::{debug, error, info, warn};
use procfs::process::Process;
use reqwest::{Client, Error, header::CONTENT_TYPE};
use std::{
    borrow::Cow,
    collections::HashMap,
    fs::{File, canonicalize},
    future::Future,
    io::BufWriter,
    net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket},
    os::unix::net::{UnixDatagram, UnixStream},
    path::Path,
    sync::{
        Arc, LazyLock, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Instant,
};
use syslog::{Error as SyslogError, Facility, Formatter3164, Logger, LoggerBackend};
use time::{OffsetDateTime, format_description::BorrowedFormatItem};
use tokio::{
    io::unix::AsyncFd,
    net::lookup_host,
    sync::{Notify, mpsc},
    task::JoinHandle,
    time::{Duration, sleep},
};
use url::Url;
use uzers::get_user_by_uid;

/// Reconstruct an owned, `#[repr(C)]`/`Copy` event struct from a ring buffer item. Ring buffer
/// reservations are always contiguous (unlike perf array samples), so no head/tail
/// reconstruction is needed here.
///
/// # Safety
///
/// `T` must be exactly the plain-old-data struct written by the corresponding
/// `RingBuf::submit` call on the eBPF side, with `bytes.len() >= size_of::<T>()`.
pub unsafe fn read_ring_item<T: Copy>(bytes: &[u8]) -> T {
    unsafe { core::ptr::read_unaligned(bytes.as_ptr() as *const T) }
}

/// Most items one ring-buffer drain may consume before the consumer processes them.
/// A producer can keep a ring readable indefinitely, so drains need a bound of their
/// own rather than accumulating events until the ring happens to be empty.
pub const RING_BATCH_MAX_EVENTS: usize = 256;

/// Most bytes one ring-buffer drain may copy. An execve event is about 11 KiB, so this
/// keeps a burst of large events to a few hundred KiB per consumer while still
/// amortizing the trip through the async runtime.
pub const RING_BATCH_MAX_BYTES: usize = 1024 * 1024;

/// Drain one bounded batch from a ring buffer. `next_item` returns the item's raw
/// length (counted against the byte limit even when it isn't a valid event) and the
/// decoded event, if any.
///
/// Returns the events and whether a batch limit was reached. On `true`, the caller
/// must leave the `AsyncFd` readiness set and drain again immediately; on `false` the
/// ring was empty, so readiness can be cleared and the consumer can wait.
pub fn drain_ring_batch<T: Copy>(
    mut next_item: impl FnMut() -> Option<(usize, Option<T>)>,
) -> (Vec<T>, bool) {
    let mut events = Vec::new();
    let mut items = 0usize;
    let mut bytes = 0usize;
    loop {
        if items >= RING_BATCH_MAX_EVENTS {
            return (events, true);
        }
        if items > 0 && bytes.saturating_add(core::mem::size_of::<T>()) > RING_BATCH_MAX_BYTES {
            return (events, true);
        }
        match next_item() {
            Some((item_len, event)) => {
                items += 1;
                bytes = bytes.saturating_add(item_len);
                if let Some(event) = event {
                    events.push(event);
                }
            }
            None => return (events, false),
        }
    }
}

// this is the local import section
use crate::monitor_network_usage::{SharedNetStats, apply_socket_stats_event};
use panhandle_common::*;

/// Whether an event should be reported, given the `--executables` filter. An empty filter
/// means "monitor everything", so every event matches.
///
/// Callers must skip a non-matching event individually (`continue`), never abandon the
/// rest of the batch (`break`): a single readable drain of the ring buffer yields many
/// unrelated events, so one non-match says nothing about the events queued behind it.
pub fn event_matches_executable_filter(filter: &[String], candidate: &str) -> bool {
    filter.is_empty() || filter.iter().any(|s| s == candidate)
}

/// How long a consumer waits before polling a ring buffer again after `readable_mut()`
/// fails, so a persistent error can't spin a worker thread at 100% CPU.
pub const READABLE_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// Consecutive `readable_mut()` failures (about 5s at `READABLE_ERROR_BACKOFF`) after
/// which a consumer gives up. Its task then ends, and main treats that as fatal instead
/// of letting monitoring stop without anyone noticing.
pub const MAX_CONSECUTIVE_READABLE_ERRORS: u32 = 50;

/// Shared handling for a failed `readable_mut()` in the ring buffer consumers: log it,
/// back off, and return `false` once the consumer should stop.
pub async fn readable_error_backoff(
    name: &str,
    err: &std::io::Error,
    consecutive: &mut u32,
) -> bool {
    *consecutive = consecutive.saturating_add(1);
    if *consecutive == 1 {
        error!("{} ring buffer poll failed: {}", name, err);
    }
    if *consecutive >= MAX_CONSECUTIVE_READABLE_ERRORS {
        error!(
            "{} ring buffer poll failed {} times in a row ({}), stopping this consumer",
            name, consecutive, err
        );
        return false;
    }
    sleep(READABLE_ERROR_BACKOFF).await;
    true
}

/// Decode a fixed-size, NUL-padded C string buffer from an eBPF event. The buffer is
/// cut at the first NUL *before* decoding: whatever follows it is stale scratch data,
/// and an invalid byte there (or a multi-byte char cut off at the end of the buffer)
/// must not blank out the whole field. Invalid UTF-8 in the string itself becomes U+FFFD.
pub fn decode_c_string(buf: &[u8]) -> Cow<'_, str> {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end])
}

/// Decode each slot of an argv/envp-style array with `decode_c_string`, trimmed, with
/// empty (unused) slots skipped. Bounded by the array's fixed slot count.
pub fn decode_c_string_slots<const N: usize>(slots: &[[u8; N]]) -> Vec<String> {
    slots
        .iter()
        .map(|slot| decode_c_string(slot).trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// `[year]-[month]-[day]_[hour]:[minute]:[second]` event timestamp format, parsed once.
static EVENT_TIMESTAMP_FORMAT: LazyLock<Vec<BorrowedFormatItem<'static>>> = LazyLock::new(|| {
    time::format_description::parse_borrowed::<1>("[year]-[month]-[day]_[hour]:[minute]:[second]")
        .expect("static timestamp format description is valid")
});

/// Format an event timestamp as `YYYY-MM-DD_HH:MM:SS`.
pub fn format_event_timestamp(ts: OffsetDateTime) -> String {
    ts.format(&EVENT_TIMESTAMP_FORMAT).unwrap_or_default()
}

/// Whether `c` is escaped by `escape_control_chars`: C0/C1 control characters (U+0000-
/// U+001F, U+007F-U+009F) and the Unicode bidirectional embedding/override/isolate
/// controls (U+202A-U+202E, U+2066-U+2069), which can make a log line display in a
/// different order than it was written.
pub fn needs_escape(c: char) -> bool {
    c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// `value` with control characters escaped (see `needs_escape`), so a field taken from
/// user input (argv, a shell line) can't start a forged line in the plain-text log
/// file or a TCP syslog stream, or reorder how it displays. `\n`, `\r` and `\t` become
/// `\\n`, `\\r`, `\\t`, other ASCII controls `\\xNN`, and the rest `\\u{XXXX}`.
/// Backslashes are left alone, so the escaping is for display only.
pub fn escape_control_chars(value: &str) -> Cow<'_, str> {
    if !value.chars().any(needs_escape) {
        return Cow::Borrowed(value);
    }
    let mut out = String::with_capacity(value.len() + 8);
    for c in value.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if needs_escape(c) => out.push_str(&format!("\\u{{{:04x}}}", c as u32)),
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

/// Plain-text rendering of a shell (bash/zsh) readline event.
pub fn format_shell_event_plain(
    hostname: &str,
    moniker: &str,
    data: &Readline,
    ts_utc: &str,
) -> String {
    format!(
        "application: panhandle, hostname: {}, moniker: {}, entry: {}, command: {}, uid: {}, pid: {}, gid: {}, tgid: {}, ts_utc: '{}'",
        hostname,
        escape_control_chars(moniker),
        escape_control_chars(decode_c_string(&data.entry).trim()),
        escape_control_chars(decode_c_string(&data.command).trim()),
        data.uid,
        data.pid,
        data.gid,
        data.tgid,
        ts_utc
    )
}

/// Plain-text rendering of an execve event.
pub fn format_execve_event_plain(
    hostname: &str,
    moniker: &str,
    data: &ExecveEvent,
    ts_utc: &str,
) -> String {
    use std::fmt::Write;
    let mut out = format!(
        "application: panhandle, hostname: {}, moniker: {}, filename: {}, command: {}, uid: {}, pid: {}, gid: {}, tgid: {}, args: [",
        hostname,
        escape_control_chars(moniker),
        escape_control_chars(decode_c_string(&data.filename).trim()),
        escape_control_chars(decode_c_string(&data.command).trim()),
        data.uid,
        data.pid,
        data.gid,
        data.tgid,
    );
    for arg in decode_c_string_slots(&data.argv) {
        let _ = write!(out, "{},", escape_control_chars(&arg));
    }
    out.push_str("], envs: [");
    for env in decode_c_string_slots(&data.envp) {
        let _ = write!(out, "{},", escape_control_chars(&env));
    }
    let _ = write!(out, "], ts_utc: '{}'", ts_utc);
    out
}

/// Render one shell event. The `--executables` filter (absolute program paths) doesn't
/// apply to shell lines: they carry only the shell's 16-byte process name.
pub fn render_shell_event(data: &Readline, hostname: &str, json: bool, ts_utc: &str) -> String {
    let command = decode_c_string(&data.command);
    let command = command.trim();
    let user = resolve_username(data.uid);
    if json {
        format_shell_event_json(
            hostname,
            &user,
            decode_c_string(&data.entry).trim(),
            command,
            data.uid,
            data.pid,
            data.gid,
            data.tgid,
            ts_utc,
        )
    } else {
        format_shell_event_plain(hostname, &user, data, ts_utc)
    }
}

/// Render one execve event (`None` when the `--executables` filter excludes it).
pub fn render_execve_event(
    data: &ExecveEvent,
    executable_filter: &[String],
    hostname: &str,
    json: bool,
    ts_utc: &str,
) -> Option<String> {
    let filename = decode_c_string(&data.filename);
    let filename = filename.trim();
    if !event_matches_executable_filter(executable_filter, filename) {
        debug!(
            "skipping event with path: '{}' not in the list to monitor: '{:?}'",
            escape_control_chars(filename),
            executable_filter
        );
        return None;
    }
    let user = resolve_username(data.uid);
    Some(if json {
        let args = decode_c_string_slots(&data.argv);
        let envs = decode_c_string_slots(&data.envp);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let envs: Vec<&str> = envs.iter().map(String::as_str).collect();
        format_execve_event_json(
            hostname,
            &user,
            filename,
            decode_c_string(&data.command).trim(),
            data.uid,
            data.pid,
            data.gid,
            data.tgid,
            &args,
            &envs,
            ts_utc,
        )
    } else {
        format_execve_event_plain(hostname, &user, data, ts_utc)
    })
}

/// Log an event to the local outputs (terminal/file) right away, and hand it to the
/// remote output queue (HTTP/syslog) if one is configured. The local log is written
/// inline so the file audit trail stays complete even if the remote queue has to drop.
fn emit_event(message: String, queue: Option<&OutputQueue>) {
    info!("{}", message);
    if let Some(queue) = queue {
        queue.push(message);
    }
}

/// this is a method to handle the display of the shell (bash, zsh) ebpf events
pub async fn consume_shell_ebpf_map(
    mut async_fd: AsyncFd<RingBuf<MapData>>,
    hostname: Arc<String>,
    json: bool,
    queue: Option<OutputQueue>,
) {
    let mut consecutive_errors = 0u32;
    loop {
        let mut guard = match async_fd.readable_mut().await {
            Ok(guard) => guard,
            Err(e) => {
                if readable_error_backoff("shell", &e, &mut consecutive_errors).await {
                    continue;
                }
                return;
            }
        };
        consecutive_errors = 0;

        // drain a bounded batch into owned copies before doing any other work, since
        // the ring buffer only hands out borrowed slices while the guard is held
        let ring_buf = guard.get_inner_mut();
        let (events, batch_full) = drain_ring_batch::<Readline>(|| {
            ring_buf.next().map(|item| {
                let len = item.len();
                let event = (len >= core::mem::size_of::<Readline>()).then(|| {
                    // SAFETY: this is implemented by a shared struct and zero'd on the eBPF side for consistency
                    unsafe { read_ring_item::<Readline>(&item) }
                });
                (len, event)
            })
        });
        if !batch_full {
            guard.clear_ready();
        }

        let ts_utc = format_event_timestamp(OffsetDateTime::now_utc());
        for data in &events {
            emit_event(
                render_shell_event(data, &hostname, json, &ts_utc),
                queue.as_ref(),
            );
        }
    }
}

/// this is a method to handle the display of the execve ebpf events
pub async fn consume_execve_ebpf_map(
    mut async_fd: AsyncFd<RingBuf<MapData>>,
    executable_vec: Vec<String>,
    hostname: Arc<String>,
    json: bool,
    queue: Option<OutputQueue>,
) {
    let mut consecutive_errors = 0u32;
    loop {
        let mut guard = match async_fd.readable_mut().await {
            Ok(guard) => guard,
            Err(e) => {
                if readable_error_backoff("execve", &e, &mut consecutive_errors).await {
                    continue;
                }
                return;
            }
        };
        consecutive_errors = 0;

        // drain a bounded batch into owned copies before doing any other work, since
        // the ring buffer only hands out borrowed slices while the guard is held
        let ring_buf = guard.get_inner_mut();
        let (events, batch_full) = drain_ring_batch::<ExecveEvent>(|| {
            ring_buf.next().map(|item| {
                let len = item.len();
                let event = (len >= core::mem::size_of::<ExecveEvent>()).then(|| {
                    // SAFETY: this is implemented by a shared struct and zero'd on the eBPF side for consistency
                    unsafe { read_ring_item::<ExecveEvent>(&item) }
                });
                (len, event)
            })
        });
        if !batch_full {
            guard.clear_ready();
        }

        let ts_utc = format_event_timestamp(OffsetDateTime::now_utc());
        for data in &events {
            // a non-matching event is skipped individually, the rest of the drained
            // batch is unrelated to it
            if let Some(message) =
                render_execve_event(data, &executable_vec, &hostname, json, &ts_utc)
            {
                emit_event(message, queue.as_ref());
            }
        }
    }
}

/// Capacity of each remote output lane (events and periodic reports), in messages. A
/// typical execve message is a few KiB, but JSON escaping can make one up to about 64
/// KiB (20 args x 400 B + 20 envs x 120 B, each byte escaped to six), so each lane is
/// also capped in bytes (`OUTPUT_QUEUE_MAX_BYTES`, `REPORT_QUEUE_MAX_BYTES`).
pub const OUTPUT_QUEUE_CAPACITY: usize = 1024;

/// Most event bytes held in the remote output queue at once; an event that would go
/// over it is dropped (and counted) like one arriving at a full queue.
pub const OUTPUT_QUEUE_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Most periodic-report bytes held in the remote output queue at once. Reports are
/// small (well under 1 KiB), so this only matters for a pathological burst. Together
/// with `OUTPUT_QUEUE_MAX_BYTES` it bounds the memory the queue can hold.
pub const REPORT_QUEUE_MAX_BYTES: usize = 4 * 1024 * 1024;

/// How long a monitor waits for room in the report lane before dropping a report.
/// After one such timeout, reports are queued without waiting for the same period, so
/// a destination slower than the monitors stretches a poll by at most this much
/// instead of once per report.
pub const REPORT_SEND_TIMEOUT: Duration = Duration::from_secs(1);

/// How often the output worker reports (and resets) the dropped-message count.
pub const DROPPED_REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// Consecutive failed HTTP sends after which the endpoint is treated as down: further
/// messages are dropped (and counted) without trying until the circuit's retry time.
pub const HTTP_CIRCUIT_FAILURE_THRESHOLD: u32 = 3;
/// First and maximum wait before trying a down HTTP endpoint again. The wait doubles
/// after each failed retry and resets after a successful send.
pub const HTTP_CIRCUIT_BACKOFF_MIN: Duration = Duration::from_secs(1);
pub const HTTP_CIRCUIT_BACKOFF_MAX: Duration = Duration::from_secs(60);

/// The output queue `output_message` sends remote (HTTP/syslog) messages through, set
/// by main when it spawns the output worker. Unset (tests), messages are sent inline.
static OUTPUT_QUEUE: OnceLock<OutputQueue> = OnceLock::new();

/// Make `queue` the one `output_message` uses. Only the first call has an effect.
pub fn set_global_output_queue(queue: OutputQueue) {
    let _ = OUTPUT_QUEUE.set(queue);
}

thread_local! {
    static CATCHING_PANIC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// `std::panic::catch_unwind` that marks the panic as expected for the panic hook
/// (see `panic_is_caught`), so a recovered panic isn't logged as a stopped monitor.
pub fn catch_unwind_quietly<R>(f: impl FnOnce() -> R) -> std::thread::Result<R> {
    let was = CATCHING_PANIC.with(|flag| flag.replace(true));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    CATCHING_PANIC.with(|flag| flag.set(was));
    result
}

/// Whether a panic on this thread happens inside `catch_unwind_quietly`, which
/// recovers from it. For the panic hook.
pub fn panic_is_caught() -> bool {
    CATCHING_PANIC.with(|flag| flag.get())
}

/// Run `f`, which may block (an NSS lookup, a syslog write), without stalling other
/// tasks: inside a multi-thread tokio runtime it runs under `block_in_place`, anywhere
/// else (a current-thread runtime, no runtime) it is called directly.
pub fn run_blocking<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

/// Whether HTTP sends should be attempted, given recent failures: after
/// `HTTP_CIRCUIT_FAILURE_THRESHOLD` failures in a row the circuit opens and sends are
/// skipped until `retry_at`; one send is then tried, and a failure doubles the wait.
#[derive(Debug, Clone)]
pub struct HttpCircuit {
    consecutive_failures: u32,
    backoff: Duration,
    retry_at: Option<tokio::time::Instant>,
}

impl Default for HttpCircuit {
    fn default() -> Self {
        Self {
            consecutive_failures: 0,
            backoff: HTTP_CIRCUIT_BACKOFF_MIN,
            retry_at: None,
        }
    }
}

impl HttpCircuit {
    /// Whether a send may be attempted at `now`.
    pub fn allows(&self, now: tokio::time::Instant) -> bool {
        self.retry_at.is_none_or(|retry_at| now >= retry_at)
    }

    /// Record the outcome of an attempted send.
    pub fn record(&mut self, success: bool, now: tokio::time::Instant) {
        if success {
            *self = Self::default();
            return;
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= HTTP_CIRCUIT_FAILURE_THRESHOLD {
            self.retry_at = Some(now + self.backoff);
            self.backoff = (self.backoff * 2).min(HTTP_CIRCUIT_BACKOFF_MAX);
        }
    }

    /// When the next send will be attempted, while the circuit is open.
    pub fn retry_at(&self) -> Option<tokio::time::Instant> {
        self.retry_at
    }
}

/// Where the output worker delivers messages. Implemented by `RemoteDelivery` for the
/// real HTTP/syslog destinations; tests can substitute their own.
pub trait OutputDelivery: Send + 'static {
    /// Send one message. Returns `false` when it wasn't delivered (a destination is
    /// known to be down, or the send failed) so the worker counts it as dropped.
    fn deliver(&mut self, message: &str) -> impl Future<Output = bool> + Send;
}

/// `OutputSinks` plus the HTTP circuit breaker state the worker keeps between sends.
pub struct RemoteDelivery {
    sinks: OutputSinks,
    http_circuit: HttpCircuit,
}

impl RemoteDelivery {
    pub fn new(sinks: OutputSinks) -> Self {
        Self {
            sinks,
            http_circuit: HttpCircuit::default(),
        }
    }
}

/// Whether a failed HTTP send still shows the endpoint is up: an actual permanent
/// 4xx status response does (it answered, but refused this message). The transient
/// 408/429 statuses are retried by `send_http_post`, so after it gives up they must
/// count as failures for the circuit breaker rather than as a healthy endpoint.
/// Connection, timeout, builder, body and other non-status errors, redirects (not
/// followed, so nothing was delivered) and 5xx responses also count as failures.
pub fn http_error_shows_endpoint_up(err: &HttpSendError) -> bool {
    matches!(
        err,
        HttpSendError::Status(status)
            if status.is_client_error()
                && *status != reqwest::StatusCode::REQUEST_TIMEOUT
                && *status != reqwest::StatusCode::TOO_MANY_REQUESTS
    )
}

impl OutputDelivery for RemoteDelivery {
    async fn deliver(&mut self, message: &str) -> bool {
        let sinks = &self.sinks;
        let mut delivered = true;
        if sinks.http {
            if let Some(client) = &sinks.client {
                let now = tokio::time::Instant::now();
                if self.http_circuit.allows(now) {
                    let result =
                        send_http_post(client, &sinks.url, message, &sinks.json, &sinks.debug)
                            .await;
                    let now = tokio::time::Instant::now();
                    match result {
                        Ok(()) => self.http_circuit.record(true, now),
                        Err(e) => {
                            delivered = false;
                            self.http_circuit
                                .record(http_error_shows_endpoint_up(&e), now);
                            HTTP_ERROR_LOG.log(&e);
                            if let Some(retry_at) = self.http_circuit.retry_at() {
                                debug!(
                                    "HTTP endpoint down, not sending for {:?}",
                                    retry_at.saturating_duration_since(now)
                                );
                            }
                        }
                    }
                } else {
                    delivered = false;
                }
            } else {
                // OutputSinks is built with a client whenever HTTP is enabled. Keep a
                // missing one from being mistaken for a successful delivery.
                error!("HTTP output is enabled but no HTTP client was configured");
                delivered = false;
            }
        }
        if sinks.syslog
            && let Err(e) = send_syslog(
                &sinks.hostname,
                message,
                &sinks.syslog_address,
                &sinks.json,
                &sinks.debug,
            )
            .await
        {
            delivered = false;
            log_syslog_error(&e);
        }
        delivered
    }
}

/// Remote output destinations (HTTP and/or syslog) for the output worker.
#[derive(Clone)]
pub struct OutputSinks {
    /// The HTTP client, present when HTTP is enabled (and only then): constructing it
    /// can fail, and a local/syslog-only run must not depend on HTTP initialization.
    pub client: Option<Client>,
    pub http: bool,
    pub url: Arc<String>,
    pub syslog: bool,
    pub syslog_address: Arc<String>,
    pub hostname: Arc<String>,
    pub json: bool,
    pub debug: bool,
}

impl OutputSinks {
    /// Whether any remote destination is configured (otherwise no queue is needed).
    pub fn any_remote(&self) -> bool {
        self.http || self.syslog
    }
}

/// Adds one to a counter, saturating at `u64::MAX` instead of wrapping.
pub fn saturating_increment(counter: &AtomicU64) {
    let mut current = counter.load(Ordering::Relaxed);
    while let Err(actual) = counter.compare_exchange_weak(
        current,
        current.saturating_add(1),
        Ordering::Relaxed,
        Ordering::Relaxed,
    ) {
        current = actual;
    }
}

/// One bounded lane of the output queue, with its own byte cap and drop counter.
#[derive(Clone)]
struct OutputLane {
    tx: mpsc::Sender<String>,
    dropped: Arc<AtomicU64>,
    queued_bytes: Arc<AtomicUsize>,
    max_bytes: usize,
}

impl OutputLane {
    /// Reserve `len` bytes of the lane's byte cap; false (and counted) when full.
    fn reserve_bytes(&self, len: usize) -> bool {
        if self.queued_bytes.fetch_add(len, Ordering::Relaxed) + len > self.max_bytes {
            self.queued_bytes.fetch_sub(len, Ordering::Relaxed);
            saturating_increment(&self.dropped);
            return false;
        }
        true
    }

    fn unsent(&self, len: usize) {
        self.queued_bytes.fetch_sub(len, Ordering::Relaxed);
        saturating_increment(&self.dropped);
    }

    fn queued(&self) -> usize {
        self.tx.max_capacity() - self.tx.capacity()
    }
}

/// Producer side of the bounded remote output queue. Cheap to clone; every clone feeds
/// the same single worker. It has two lanes: eBPF events (`push`), which never wait,
/// and periodic monitor reports (`push_report`), which wait briefly for room. The
/// worker always sends queued events first, so a flood of reports can't delay or push
/// out events. Within a lane, messages keep their order.
#[derive(Clone)]
pub struct OutputQueue {
    events: OutputLane,
    reports: OutputLane,
    closed_reported: Arc<AtomicBool>,
    /// Until when `push_report` doesn't wait for room, after a report timed out.
    report_wait_paused_until: Arc<Mutex<Option<tokio::time::Instant>>>,
}

impl OutputQueue {
    fn report_closed(&self) {
        if !self.closed_reported.swap(true, Ordering::Relaxed) {
            error!("the output worker has stopped, events are no longer sent to HTTP/syslog");
        }
    }

    /// Queue an event without waiting. When the event lane is full (or the worker is
    /// gone) the event is dropped and counted instead of stalling the caller, which
    /// would let the eBPF ring buffer overflow. Returns whether the event was queued.
    pub fn push(&self, message: String) -> bool {
        let len = message.len();
        if !self.events.reserve_bytes(len) {
            return false;
        }
        match self.events.tx.try_send(message) {
            Ok(()) => true,
            Err(e) => {
                self.events.unsent(len);
                if matches!(e, mpsc::error::TrySendError::Closed(_)) {
                    self.report_closed();
                }
                false
            }
        }
    }

    /// Queue a periodic monitor report, waiting up to `REPORT_SEND_TIMEOUT` for room
    /// (backpressure on the monitor) before dropping and counting it. Returns whether
    /// the report was queued.
    pub async fn push_report(&self, message: String) -> bool {
        let len = message.len();
        if !self.reports.reserve_bytes(len) {
            return false;
        }
        let now = tokio::time::Instant::now();
        let wait = {
            let paused = self
                .report_wait_paused_until
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            paused.is_none_or(|until| now >= until)
        };
        let result = if wait {
            match self
                .reports
                .tx
                .send_timeout(message, REPORT_SEND_TIMEOUT)
                .await
            {
                Ok(()) => Ok(()),
                Err(mpsc::error::SendTimeoutError::Timeout(_)) => {
                    *self
                        .report_wait_paused_until
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                        Some(tokio::time::Instant::now() + REPORT_SEND_TIMEOUT);
                    Err(false)
                }
                Err(mpsc::error::SendTimeoutError::Closed(_)) => Err(true),
            }
        } else {
            self.reports
                .tx
                .try_send(message)
                .map_err(|e| matches!(e, mpsc::error::TrySendError::Closed(_)))
        };
        match result {
            Ok(()) => true,
            Err(closed) => {
                self.reports.unsent(len);
                if closed {
                    self.report_closed();
                }
                false
            }
        }
    }

    /// Messages (events and reports) dropped since the worker last reported.
    pub fn dropped(&self) -> u64 {
        self.dropped_events().saturating_add(self.dropped_reports())
    }

    /// Events dropped since the worker last reported.
    pub fn dropped_events(&self) -> u64 {
        self.events.dropped.load(Ordering::Relaxed)
    }

    /// Periodic reports dropped since the worker last reported.
    pub fn dropped_reports(&self) -> u64 {
        self.reports.dropped.load(Ordering::Relaxed)
    }

    /// Messages (events and reports) currently waiting in the queue.
    pub fn queued(&self) -> usize {
        self.events.queued() + self.reports.queued()
    }

    /// Events currently waiting in the queue.
    pub fn queued_events(&self) -> usize {
        self.events.queued()
    }

    /// Periodic reports currently waiting in the queue.
    pub fn queued_reports(&self) -> usize {
        self.reports.queued()
    }
}

/// Handle to the output worker task spawned by `spawn_output_worker`.
pub struct OutputWorker {
    pub join: JoinHandle<()>,
    shutdown: Arc<Notify>,
    flush_deadline: Arc<Mutex<Option<tokio::time::Instant>>>,
}

impl OutputWorker {
    /// Ask the worker to stop accepting new messages, send what is already queued
    /// (bounded by the flush timeout given to `spawn_output_worker`), then exit.
    pub fn request_shutdown(&self) {
        self.shutdown.notify_one();
    }

    /// Like `request_shutdown`, but also stop flushing at `deadline` if that comes
    /// before the flush timeout runs out.
    pub fn request_shutdown_by(&self, deadline: tokio::time::Instant) {
        *self
            .flush_deadline
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(deadline);
        self.shutdown.notify_one();
    }
}

/// The warning reported when messages were dropped, in the configured format, with
/// events and periodic reports counted separately.
pub fn dropped_messages_report(
    hostname: &str,
    json: bool,
    events: u64,
    reports: u64,
    ts_utc: &str,
) -> String {
    if json {
        serde_json::json!({
            "application": "panhandle",
            "hostname": hostname,
            "warning": "output queue full or destination down, events dropped",
            "dropped": events.saturating_add(reports),
            "dropped_events": events,
            "dropped_reports": reports,
            "ts_utc": ts_utc,
        })
        .to_string()
    } else {
        format!(
            "application: panhandle, hostname: {}, warning: output queue full or destination down, {} events dropped, {} reports dropped, ts_utc: '{}'",
            hostname, events, reports, ts_utc
        )
    }
}

async fn report_dropped<D: OutputDelivery>(
    delivery: &mut D,
    hostname: &str,
    json: bool,
    events: &AtomicU64,
    reports: &AtomicU64,
) {
    let events = events.swap(0, Ordering::Relaxed);
    let reports = reports.swap(0, Ordering::Relaxed);
    if events == 0 && reports == 0 {
        return;
    }
    let report = dropped_messages_report(
        hostname,
        json,
        events,
        reports,
        &format_event_timestamp(OffsetDateTime::now_utc()),
    );
    warn!("{}", report);
    // a report that can't be sent isn't counted itself, or a down endpoint would get
    // a fresh "1 dropped" report every interval
    delivery.deliver(&report).await;
}

/// New kernel ring-buffer drops since the last call, by ring name. `totals` are the
/// `ring_drops` counters summed across CPUs; the kernel never resets them, so `previous`
/// keeps the last totals seen (a fixed array: no growth however long panhandle runs).
pub fn ring_drop_deltas(
    previous: &mut [u64; DROP_COUNTERS as usize],
    totals: [u64; DROP_COUNTERS as usize],
) -> Vec<(&'static str, u64)> {
    let mut deltas = Vec::new();
    for (i, total) in totals.into_iter().enumerate() {
        let delta = total.wrapping_sub(previous[i]);
        previous[i] = total;
        if delta > 0 {
            deltas.push((DROP_NAMES[i], delta));
        }
    }
    deltas
}

/// The report for events the kernel dropped because a ring buffer was full: userspace
/// fell behind, so the activity in question was never seen.
pub fn ring_drops_report(
    hostname: &str,
    json: bool,
    deltas: &[(&str, u64)],
    ts_utc: &str,
) -> String {
    if json {
        let dropped: serde_json::Map<String, serde_json::Value> = deltas
            .iter()
            .map(|(name, count)| (name.to_string(), (*count).into()))
            .collect();
        serde_json::json!({
            "application": "panhandle",
            "hostname": hostname,
            "warning": "kernel ring buffer full, events dropped",
            "ring_dropped": dropped,
            "ts_utc": ts_utc,
        })
        .to_string()
    } else {
        let counts: Vec<String> = deltas
            .iter()
            .map(|(name, count)| format!("{name}: {count}"))
            .collect();
        format!(
            "application: panhandle, hostname: {}, warning: kernel ring buffer full, events dropped ({}), ts_utc: '{}'",
            hostname,
            counts.join(", "),
            ts_utc
        )
    }
}

/// Every `DROPPED_REPORT_INTERVAL`, report any new kernel ring-buffer drops: logged
/// locally, and queued for HTTP/syslog when those are configured.
pub async fn monitor_ring_drops(
    drops: aya::maps::PerCpuArray<MapData, u64>,
    hostname: Arc<String>,
    json: bool,
    output_queue: Option<OutputQueue>,
) {
    let mut previous = [0u64; DROP_COUNTERS as usize];
    let mut tick = tokio::time::interval(DROPPED_REPORT_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let mut totals = [0u64; DROP_COUNTERS as usize];
        for (i, total) in totals.iter_mut().enumerate() {
            match drops.get(&(i as u32), 0) {
                Ok(per_cpu) => *total = per_cpu.iter().fold(0u64, |a, b| a.wrapping_add(*b)),
                Err(e) => {
                    debug!("could not read ring_drops[{}]: {}", i, e);
                    // keep the last total so a failed read isn't reported as new drops later
                    *total = previous[i];
                }
            }
        }
        let deltas = ring_drop_deltas(&mut previous, totals);
        if deltas.is_empty() {
            continue;
        }
        let report = ring_drops_report(
            &hostname,
            json,
            &deltas,
            &format_event_timestamp(OffsetDateTime::now_utc()),
        );
        warn!("{}", report);
        if let Some(queue) = &output_queue {
            queue.push(report);
        }
    }
}

/// Spawn the task that sends queued messages to the remote destinations one at a time:
/// queued events first, then periodic reports, each lane in order. Every
/// `DROPPED_REPORT_INTERVAL` it reports how many events and reports were dropped
/// because the queue was full or a destination was down (if any) and resets the
/// counts. On shutdown it closes the queue and sends whatever was already queued
/// (events first), for at most `flush_timeout`.
pub fn spawn_output_worker(
    sinks: OutputSinks,
    capacity: usize,
    flush_timeout: Duration,
) -> (OutputQueue, OutputWorker) {
    let hostname = sinks.hostname.clone();
    let json = sinks.json;
    spawn_output_worker_with(
        RemoteDelivery::new(sinks),
        hostname,
        json,
        capacity,
        flush_timeout,
    )
}

/// `spawn_output_worker` with any `OutputDelivery`; `hostname` and `json` are used for
/// the dropped-message reports. `capacity` applies to each lane.
pub fn spawn_output_worker_with<D: OutputDelivery>(
    mut delivery: D,
    hostname: Arc<String>,
    json: bool,
    capacity: usize,
    flush_timeout: Duration,
) -> (OutputQueue, OutputWorker) {
    let (events_tx, mut events_rx) = mpsc::channel::<String>(capacity.max(1));
    let (reports_tx, mut reports_rx) = mpsc::channel::<String>(capacity.max(1));
    let events = OutputLane {
        tx: events_tx,
        dropped: Arc::new(AtomicU64::new(0)),
        queued_bytes: Arc::new(AtomicUsize::new(0)),
        max_bytes: OUTPUT_QUEUE_MAX_BYTES,
    };
    let reports = OutputLane {
        tx: reports_tx,
        dropped: Arc::new(AtomicU64::new(0)),
        queued_bytes: Arc::new(AtomicUsize::new(0)),
        max_bytes: REPORT_QUEUE_MAX_BYTES,
    };
    let shutdown = Arc::new(Notify::new());
    let flush_deadline = Arc::new(Mutex::new(None));
    let queue = OutputQueue {
        events: events.clone(),
        reports: reports.clone(),
        closed_reported: Arc::new(AtomicBool::new(false)),
        report_wait_paused_until: Arc::new(Mutex::new(None)),
    };
    let worker_shutdown = shutdown.clone();
    let worker_flush_deadline = flush_deadline.clone();
    let join = tokio::spawn(async move {
        let send = async |delivery: &mut D, lane: &OutputLane, message: String| {
            lane.queued_bytes
                .fetch_sub(message.len(), Ordering::Relaxed);
            if !delivery.deliver(&message).await {
                saturating_increment(&lane.dropped);
            }
        };
        let mut report_tick = tokio::time::interval(DROPPED_REPORT_INTERVAL);
        report_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut reports_open = true;
        loop {
            // the report tick comes before the queue: it's only ready when due, so it
            // can't starve the queue, but a queue that never empties can't starve it.
            // Events come before periodic reports, so reports can't delay them.
            tokio::select! {
                biased;
                _ = worker_shutdown.notified() => break,
                _ = report_tick.tick() => {
                    report_dropped(&mut delivery, &hostname, json, &events.dropped, &reports.dropped).await;
                }
                message = events_rx.recv() => match message {
                    Some(message) => send(&mut delivery, &events, message).await,
                    None => break,
                },
                message = reports_rx.recv(), if reports_open => match message {
                    Some(message) => send(&mut delivery, &reports, message).await,
                    None => reports_open = false,
                },
            }
        }
        events_rx.close();
        reports_rx.close();
        let mut deadline = tokio::time::Instant::now() + flush_timeout;
        if let Some(requested) = *worker_flush_deadline
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
        {
            deadline = deadline.min(requested);
        }
        let flush = async {
            while let Some(message) = events_rx.recv().await {
                send(&mut delivery, &events, message).await;
            }
            while let Some(message) = reports_rx.recv().await {
                send(&mut delivery, &reports, message).await;
            }
            report_dropped(
                &mut delivery,
                &hostname,
                json,
                &events.dropped,
                &reports.dropped,
            )
            .await;
        };
        if tokio::time::timeout_at(deadline, flush).await.is_err() {
            warn!(
                "output queue not fully flushed at shutdown, {} events and {} reports not sent",
                events_rx.len(),
                reports_rx.len()
            );
        }
    });
    (
        queue,
        OutputWorker {
            join,
            shutdown,
            flush_deadline,
        },
    )
}

/// Drain `SocketStatsEvent` deltas off the socket_events ring buffer and fold each one
/// into `net_stats`, which `monitor_network_usage` reads (and prunes dead pids from)
/// on its own polling schedule. Kept deliberately simple relative to the execve/shell
/// consumers above: these events aren't filtered, formatted, or output here - they're
/// pure accumulation, so the whole rest of the reporting pipeline stays unchanged.
pub async fn consume_socket_stats_ebpf_map(
    mut async_fd: AsyncFd<RingBuf<MapData>>,
    net_stats: SharedNetStats,
) {
    let mut consecutive_errors = 0u32;
    loop {
        let mut guard = match async_fd.readable_mut().await {
            Ok(guard) => guard,
            Err(e) => {
                if readable_error_backoff("socket", &e, &mut consecutive_errors).await {
                    continue;
                }
                return;
            }
        };
        consecutive_errors = 0;

        // drain a bounded batch into owned copies before doing any other work, since
        // the ring buffer only hands out borrowed slices while the guard is held
        let ring_buf = guard.get_inner_mut();
        let (events, batch_full) = drain_ring_batch::<SocketStatsEvent>(|| {
            ring_buf.next().map(|item| {
                let len = item.len();
                let event = (len >= core::mem::size_of::<SocketStatsEvent>()).then(|| {
                    // SAFETY: this is implemented by a shared struct and zero'd on the ebpf side for consistency
                    unsafe { read_ring_item::<SocketStatsEvent>(&item) }
                });
                (len, event)
            })
        });
        if !batch_full {
            guard.clear_ready();
        }

        for event in &events {
            apply_socket_stats_event(&net_stats, event);
        }
    }
}

/// JSON rendering of a shell (bash/zsh) readline event. Built via `serde_json::json!`
/// rather than hand-templated `format!`, so every field - including any future one -
/// gets correct escaping/typing for free instead of relying on each call site to
/// remember e.g. `json_quoted`. uid/pid/gid/tgid serialize as JSON numbers (not
/// quoted strings - quoting them was inconsistent with every other event type in this
/// codebase, e.g. `format_cpu_json`, and forces consumers to parse them as strings).
pub fn format_shell_event_json(
    hostname: &str,
    moniker: &str,
    entry: &str,
    command: &str,
    uid: u32,
    pid: u32,
    gid: u32,
    tgid: u32,
    ts_utc: &str,
) -> String {
    serde_json::json!({
        "application": "panhandle",
        "hostname": hostname,
        "moniker": moniker,
        "entry": entry,
        "command": command,
        "uid": uid,
        "pid": pid,
        "gid": gid,
        "tgid": tgid,
        "ts_utc": ts_utc,
    })
    .to_string()
}

/// JSON rendering of an execve event, built via `serde_json::json!` for the same
/// reasons as `format_shell_event_json` above. Args and envs serialize as proper JSON
/// arrays (the previous `{:?}` debug formatting produced Rust-style escapes like
/// `\u{1b}` that are not valid JSON).
pub fn format_execve_event_json(
    hostname: &str,
    moniker: &str,
    filename: &str,
    command: &str,
    uid: u32,
    pid: u32,
    gid: u32,
    tgid: u32,
    args: &[&str],
    envs: &[&str],
    ts_utc: &str,
) -> String {
    serde_json::json!({
        "application": "panhandle",
        "hostname": hostname,
        "moniker": moniker,
        "filename": filename,
        "command": command,
        "uid": uid,
        "pid": pid,
        "gid": gid,
        "tgid": tgid,
        "args": args,
        "envs": envs,
        "ts_utc": ts_utc,
    })
    .to_string()
}

/// Largest syslog message body sent over UDP. A datagram above roughly 2 KiB may be
/// truncated or dropped by relays (RFC 3164 recommends 1024 bytes, most servers accept
/// 2048), so longer messages are cut to this size, plus the RFC 3164 header, and end
/// with `SYSLOG_TRUNCATION_MARKER`. Use TCP for full-length execve events.
pub const SYSLOG_UDP_MAX_MESSAGE: usize = 1800;

/// Appended to a syslog message cut to `SYSLOG_UDP_MAX_MESSAGE`.
pub const SYSLOG_TRUNCATION_MARKER: &str = "...[truncated]";

/// First and maximum wait before reconnecting after a syslog connect/write failure.
/// The wait doubles after each failed reconnect and resets after a successful send.
pub const SYSLOG_RECONNECT_BACKOFF_MIN: Duration = Duration::from_secs(1);
pub const SYSLOG_RECONNECT_BACKOFF_MAX: Duration = Duration::from_secs(60);

/// Cut `message` to at most `max` bytes (on a char boundary, marker included) and append
/// `SYSLOG_TRUNCATION_MARKER`. Shorter messages are returned unchanged.
pub fn truncate_with_marker(message: &str, max: usize) -> Cow<'_, str> {
    if message.len() <= max {
        return Cow::Borrowed(message);
    }
    let mut cut = max.saturating_sub(SYSLOG_TRUNCATION_MARKER.len());
    while !message.is_char_boundary(cut) {
        cut -= 1;
    }
    Cow::Owned(format!("{}{}", &message[..cut], SYSLOG_TRUNCATION_MARKER))
}

/// The syslog transport selected by an address (`host:port/tcp`, `host:port/udp`, or
/// anything else for the local socket), and the `host:port` part for remote ones.
pub fn syslog_transport(address: &str) -> (SyslogTransport, &str) {
    if let Some(host_and_port) = address.strip_suffix("/tcp") {
        (SyslogTransport::Tcp, host_and_port)
    } else if let Some(host_and_port) = address.strip_suffix("/udp") {
        (SyslogTransport::Udp, host_and_port)
    } else {
        (SyslogTransport::Unix, address)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyslogTransport {
    Tcp,
    Udp,
    Unix,
}

/// Build the exact syslog message body for `message`: NULs removed from plain text,
/// cut to `SYSLOG_UDP_MAX_MESSAGE` on UDP, and newline-terminated on TCP for framing.
/// JSON messages are passed through as-is (they're produced by serde_json already).
pub fn prepare_syslog_message(message: &str, transport: SyslogTransport, json: bool) -> String {
    let message: Cow<'_, str> = if json || !message.contains('\0') {
        Cow::Borrowed(message)
    } else {
        Cow::Owned(message.replace('\0', ""))
    };
    let mut out = match transport {
        SyslogTransport::Udp => truncate_with_marker(&message, SYSLOG_UDP_MAX_MESSAGE).into_owned(),
        _ => message.into_owned(),
    };
    if transport == SyslogTransport::Tcp {
        out.push('\n');
    }
    out
}

type SyslogLogger = Logger<LoggerBackend, Formatter3164>;

/// A long-lived syslog connection, reused across messages.
struct SyslogConnection {
    address: String,
    hostname: String,
    logger: Option<SyslogLogger>,
    backoff: Duration,
    retry_at: Option<Instant>,
}

/// Most distinct (address, hostname) connections kept open. Production only ever uses
/// one; when more are used (tests), the oldest one is closed.
const SYSLOG_MAX_CONNECTIONS: usize = 4;

static SYSLOG_CONNECTIONS: Mutex<Vec<SyslogConnection>> = Mutex::new(Vec::new());

/// How long connecting to, or writing one message to, a TCP syslog server may take.
pub const SYSLOG_TCP_TIMEOUT: Duration = Duration::from_secs(3);

/// Connect to a TCP syslog server, trying each resolved address for at most
/// `SYSLOG_TCP_TIMEOUT`, with writes also limited to `SYSLOG_TCP_TIMEOUT` so a server
/// that stops reading can't block the sender forever.
fn connect_syslog_tcp(host_and_port: &str) -> std::io::Result<TcpStream> {
    let mut last_err = None;
    for addr in host_and_port.to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, SYSLOG_TCP_TIMEOUT) {
            Ok(stream) => {
                stream.set_write_timeout(Some(SYSLOG_TCP_TIMEOUT))?;
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| no_address(host_and_port)))
}

fn no_address(host_and_port: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("{host_and_port} did not resolve to any address"),
    )
}

/// The wildcard local address to bind a UDP socket sending to `server` from: the
/// same address family as `server`.
pub fn udp_bind_address(server: &SocketAddr) -> SocketAddr {
    match server {
        SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
        SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    }
}

/// A UDP socket for a remote syslog server: the resolved addresses are tried in order
/// until a socket can be bound in that address's family (so an IPv6 server gets an
/// IPv6 socket), with writes limited to `SYSLOG_TCP_TIMEOUT`.
fn connect_syslog_udp(host_and_port: &str) -> std::io::Result<(UdpSocket, SocketAddr)> {
    let mut last_err = None;
    for addr in host_and_port.to_socket_addrs()? {
        let socket = UdpSocket::bind(udp_bind_address(&addr)).and_then(|socket| {
            socket.set_write_timeout(Some(SYSLOG_TCP_TIMEOUT))?;
            Ok(socket)
        });
        match socket {
            Ok(socket) => return Ok((socket, addr)),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| no_address(host_and_port)))
}

/// Local syslog socket paths, in the order they're tried (as in the syslog crate).
const SYSLOG_UNIX_PATHS: [&str; 3] = ["/dev/log", "/var/run/syslog", "/var/run/log"];

/// Connect to the local syslog socket at `path`: a datagram socket, or a stream socket
/// if the daemon listens on one (EPROTOTYPE), with writes limited to
/// `SYSLOG_TCP_TIMEOUT` so a stalled daemon can't block the sender forever.
pub fn connect_syslog_unix_at(path: &Path) -> std::io::Result<LoggerBackend> {
    let socket = UnixDatagram::unbound()?;
    match socket.connect(path) {
        Ok(()) => {
            socket.set_write_timeout(Some(SYSLOG_TCP_TIMEOUT))?;
            Ok(LoggerBackend::Unix(socket))
        }
        Err(e) if e.raw_os_error() == Some(libc::EPROTOTYPE) => {
            let stream = UnixStream::connect(path)?;
            stream.set_write_timeout(Some(SYSLOG_TCP_TIMEOUT))?;
            Ok(LoggerBackend::UnixStream(BufWriter::new(stream)))
        }
        Err(e) => Err(e),
    }
}

/// The first local syslog socket that exists, connected as `connect_syslog_unix_at`.
fn connect_syslog_unix() -> std::io::Result<LoggerBackend> {
    for path in SYSLOG_UNIX_PATHS {
        match connect_syslog_unix_at(Path::new(path)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            result => return result,
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "no local syslog socket found (/dev/log, /var/run/syslog, /var/run/log)",
    ))
}

fn connect_syslog(hostname: &str, address: &str) -> Result<SyslogLogger, SyslogError> {
    let formatter = Formatter3164 {
        facility: Facility::LOG_USER,
        hostname: Some(hostname.to_string()),
        process: "panhandle".into(),
        pid: std::process::id(),
    };
    let backend = match syslog_transport(address) {
        (SyslogTransport::Tcp, host_and_port) => connect_syslog_tcp(host_and_port)
            .map(|stream| LoggerBackend::Tcp(BufWriter::new(stream))),
        (SyslogTransport::Udp, host_and_port) => {
            connect_syslog_udp(host_and_port).map(|(socket, addr)| LoggerBackend::Udp(socket, addr))
        }
        (SyslogTransport::Unix, _) => connect_syslog_unix(),
    };
    backend
        .map(|backend| Logger { formatter, backend })
        .map_err(|e| SyslogError::Initialization(Box::new(e)))
}

/// Rate limiter for a repeated error message: logs at most once every
/// `ERROR_LOG_INTERVAL_MS`, with a count of the failures skipped in between, so an
/// unreachable server can't flood the local log. Timed on the monotonic clock, so a
/// wall-clock step can't silence it or make it log every failure.
pub struct ErrorLogLimiter {
    label: &'static str,
    /// Milliseconds since `ERROR_LOG_EPOCH` when last logged; `NEVER_LOGGED` if never.
    last_logged_ms: AtomicU64,
    suppressed: AtomicU64,
}

const ERROR_LOG_INTERVAL_MS: u64 = 10_000;
const NEVER_LOGGED: u64 = u64::MAX;
static ERROR_LOG_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

impl ErrorLogLimiter {
    pub const fn new(label: &'static str) -> Self {
        Self {
            label,
            last_logged_ms: AtomicU64::new(NEVER_LOGGED),
            suppressed: AtomicU64::new(0),
        }
    }

    /// Log `err` now, or count it if one was logged less than 10 seconds ago. Returns
    /// whether it was logged.
    pub fn log(&self, err: &dyn std::fmt::Display) -> bool {
        let now_ms = ERROR_LOG_EPOCH.elapsed().as_millis() as u64;
        let last = self.last_logged_ms.load(Ordering::Relaxed);
        if (last == NEVER_LOGGED || now_ms.saturating_sub(last) >= ERROR_LOG_INTERVAL_MS)
            && self
                .last_logged_ms
                .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            let suppressed = self.suppressed.swap(0, Ordering::Relaxed);
            if suppressed > 0 {
                error!(
                    "{} Failed: {} ({} more failures not shown)",
                    self.label, err, suppressed
                );
            } else {
                error!("{} Failed: {}", self.label, err);
            }
            true
        } else {
            saturating_increment(&self.suppressed);
            false
        }
    }
}

static SYSLOG_ERROR_LOG: ErrorLogLimiter = ErrorLogLimiter::new("SYSLOG SEND");

/// HTTP send failures, rate limited like syslog ones; see `log_http_error`.
pub static HTTP_ERROR_LOG: HttpErrorLog = HttpErrorLog(ErrorLogLimiter::new("HTTP POST"));

pub struct HttpErrorLog(ErrorLogLimiter);

impl HttpErrorLog {
    /// Log an HTTP failure (rate limited) without the request URL, whose credentials
    /// or query-string tokens would otherwise end up in the log.
    pub fn log(&self, err: &HttpSendError) -> bool {
        self.0.log(err)
    }
}

/// `err` as text with its URL removed (reqwest appends " for url (<full url>)").
pub fn http_error_for_display(err: &Error) -> String {
    let mut text = err.to_string();
    if let Some(url) = err.url() {
        text = text.replace(&format!(" for url ({})", url), "");
        text = text.replace(url.as_str(), &redact_url_credentials(url.as_str()));
    }
    text
}

/// Log a syslog send failure, at most once every 10 seconds (with a count of the
/// failures skipped in between).
pub fn log_syslog_error(err: &SyslogError) {
    SYSLOG_ERROR_LOG.log(err);
}

/// send to specified syslog address, over one long-lived connection.
pub async fn send_syslog(
    hostname: &str,
    message: &str,
    syslog_address: &str,
    json: &bool,
    debug: &bool,
) -> Result<(), SyslogError> {
    // The syslog writes are synchronous (bounded by SYSLOG_TCP_TIMEOUT on TCP);
    // run_blocking moves other tasks off this worker thread meanwhile.
    run_blocking(|| send_syslog_blocking(hostname, message, syslog_address, *json, *debug))
}

fn send_syslog_blocking(
    hostname: &str,
    message: &str,
    syslog_address: &str,
    json: bool,
    debug: bool,
) -> Result<(), SyslogError> {
    let (transport, _) = syslog_transport(syslog_address);
    let payload = prepare_syslog_message(message, transport, json);

    let lock = || {
        SYSLOG_CONNECTIONS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    };
    let find = |connections: &mut Vec<SyslogConnection>| -> usize {
        match connections
            .iter()
            .position(|c| c.address == syslog_address && c.hostname == hostname)
        {
            Some(index) => index,
            None => {
                if connections.len() >= SYSLOG_MAX_CONNECTIONS {
                    connections.remove(0);
                }
                connections.push(SyslogConnection {
                    address: syslog_address.to_string(),
                    hostname: hostname.to_string(),
                    logger: None,
                    backoff: SYSLOG_RECONNECT_BACKOFF_MIN,
                    retry_at: None,
                });
                connections.len() - 1
            }
        }
    };

    // The logger is taken out of the shared list for the (blocking) write and connect,
    // so the lock is never held across network I/O.
    let (logger, retry_at) = {
        let mut connections = lock();
        let index = find(&mut connections);
        let conn = &mut connections[index];
        (conn.logger.take(), conn.retry_at)
    };

    // An existing connection gets one write attempt; if that fails (e.g. the server
    // restarted) it's dropped and one fresh connection is tried right away.
    if let Some(mut logger) = logger {
        match logger.info(payload.as_str()) {
            Ok(()) => {
                let mut connections = lock();
                let index = find(&mut connections);
                connections[index].logger = Some(logger);
                if debug {
                    info!("[DEBUG] message sent to syslog");
                }
                return Ok(());
            }
            Err(e) => {
                debug!("syslog write failed, reconnecting: {}", e);
            }
        }
    } else if let Some(retry_at) = retry_at {
        // Reconnecting is rate limited by an exponential backoff, so a down server
        // costs one connect attempt per backoff period instead of one per message.
        let now = Instant::now();
        if now < retry_at {
            return Err(SyslogError::Io(std::io::Error::other(format!(
                "syslog server {} unavailable, next reconnect attempt in {:?}",
                syslog_address,
                retry_at - now
            ))));
        }
    }

    let result = connect_syslog(hostname, syslog_address)
        .and_then(|mut logger| logger.info(payload.as_str()).map(|()| logger));
    let mut connections = lock();
    let index = find(&mut connections);
    let conn = &mut connections[index];
    match result {
        Ok(logger) => {
            conn.logger = Some(logger);
            conn.backoff = SYSLOG_RECONNECT_BACKOFF_MIN;
            conn.retry_at = None;
            if debug {
                info!("[DEBUG] message sent to syslog");
            }
            Ok(())
        }
        Err(e) => {
            conn.retry_at = Some(Instant::now() + conn.backoff);
            conn.backoff = (conn.backoff * 2).min(SYSLOG_RECONNECT_BACKOFF_MAX);
            Err(e)
        }
    }
}

/// Extra attempts `send_http_post` makes after a connection error, timeout, or 5xx.
pub const HTTP_MAX_RETRIES: u32 = 2;
/// Wait before the first HTTP retry; doubled before each following one.
pub const HTTP_RETRY_BACKOFF: Duration = Duration::from_millis(200);
/// Per-attempt HTTP request timeout.
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(3);
/// How long connecting to the HTTP endpoint may take, within `HTTP_TIMEOUT`.
pub const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Most response body bytes read (and discarded) per request. Reading the body lets
/// the connection be reused; a longer body is left unread and the connection closed.
pub const HTTP_MAX_RESPONSE_BODY: usize = 64 * 1024;

/// Build a client from `builder` with `--http`'s fixed policy: redirects are not
/// followed (a 3xx is reported as an error, so events never go to a host other than
/// the configured one) and connecting is bounded by `HTTP_CONNECT_TIMEOUT`.
///
/// Factored out so tests can inject a builder failure: a failure must never fall back
/// to `Client::new()`, whose default redirect policy would be less restrictive.
pub fn http_client_from_builder(builder: reqwest::ClientBuilder) -> Result<Client, Error> {
    builder
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .build()
}

/// The HTTP client used for `--http`.
pub fn build_http_client() -> Result<Client, Error> {
    http_client_from_builder(Client::builder())
}

/// Why an HTTP send failed: the endpoint answered with a non-2xx status (3xx
/// included, since redirects aren't followed), or the request itself failed.
#[derive(Debug)]
pub enum HttpSendError {
    Status(reqwest::StatusCode),
    Request(Error),
}

impl HttpSendError {
    /// The HTTP status the endpoint answered with, if it answered.
    pub fn status(&self) -> Option<reqwest::StatusCode> {
        match self {
            Self::Status(status) => Some(*status),
            Self::Request(e) => e.status(),
        }
    }

    pub fn is_connect(&self) -> bool {
        matches!(self, Self::Request(e) if e.is_connect())
    }

    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Request(e) if e.is_timeout())
    }
}

impl std::fmt::Display for HttpSendError {
    /// Never includes the request URL (see `http_error_for_display`).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Status(status) if status.is_redirection() => {
                write!(f, "HTTP status {status} (redirects are not followed)")
            }
            Self::Status(status) => write!(f, "HTTP status {status}"),
            Self::Request(e) => f.write_str(&http_error_for_display(e)),
        }
    }
}

impl std::error::Error for HttpSendError {}

/// Whether a failed HTTP attempt is worth retrying: connection failures, timeouts,
/// server-side (5xx) errors, and the two transient client statuses 408 (request
/// timeout) and 429 (too many requests). Other client errors (4xx), redirects and
/// invalid requests are not.
pub fn http_error_is_retryable(err: &HttpSendError) -> bool {
    match err.status() {
        Some(status) => {
            status.is_server_error()
                || status == reqwest::StatusCode::REQUEST_TIMEOUT
                || status == reqwest::StatusCode::TOO_MANY_REQUESTS
        }
        None => match err {
            HttpSendError::Request(e) => e.is_connect() || e.is_timeout() || e.is_request(),
            HttpSendError::Status(_) => false,
        },
    }
}

/// Read and discard up to `HTTP_MAX_RESPONSE_BODY` bytes of a response body so the
/// connection can go back to the pool. A failure here doesn't fail the send: the
/// endpoint already accepted the message.
async fn drain_response_body(mut response: reqwest::Response) {
    let mut read = 0usize;
    while read < HTTP_MAX_RESPONSE_BODY {
        match response.chunk().await {
            Ok(Some(chunk)) => read += chunk.len(),
            Ok(None) => return,
            Err(e) => {
                debug!(
                    "couldn't read the HTTP response body: {}",
                    http_error_for_display(&e)
                );
                return;
            }
        }
    }
}

/// send a http post to a specified http url. Any non-2xx response is an error (3xx
/// included: redirects aren't followed); connection errors, timeouts, and 5xx
/// responses are retried up to `HTTP_MAX_RETRIES` times with a doubling backoff.
pub async fn send_http_post(
    client: &Client,
    url: &str,
    message: &str,
    json: &bool,
    debug: &bool,
) -> Result<(), HttpSendError> {
    let content_type = if *json {
        "application/json"
    } else {
        "text/plain"
    };
    let mut backoff = HTTP_RETRY_BACKOFF;
    let mut attempt = 0;
    loop {
        let result = match client
            .post(url)
            .timeout(HTTP_TIMEOUT)
            .header(CONTENT_TYPE, content_type)
            .body(message.to_string())
            .send()
            .await
        {
            Ok(response) => {
                let status = response.status();
                if *debug {
                    info!("Completed http request with response code: {}", status);
                }
                drain_response_body(response).await;
                if status.is_success() {
                    Ok(())
                } else {
                    Err(HttpSendError::Status(status))
                }
            }
            Err(e) => Err(HttpSendError::Request(e)),
        };
        match result {
            Ok(()) => return Ok(()),
            Err(e) if attempt < HTTP_MAX_RETRIES && http_error_is_retryable(&e) => {
                debug!("HTTP POST attempt {} failed, retrying: {}", attempt + 1, e);
                attempt += 1;
                sleep(backoff).await;
                backoff *= 2;
            }
            Err(e) => return Err(e),
        }
    }
}

/// return a modified vec of the args provided plus the canonical paths if those exist
pub fn get_canonical_executable_list(arg_vec: &Vec<String>) -> Vec<String> {
    let mut return_vec: Vec<String> = Vec::new();
    // canonicalize the paths so /bin includes /usr/bin etc
    for path in arg_vec {
        // first do what the user asked for
        return_vec.push(path.clone());
        // then try to add a canonical path if it exists
        let pathbuf = canonicalize(path.as_str()).unwrap_or_default();
        // we can only monitor files or symlinks
        if pathbuf.is_file() || pathbuf.is_symlink() {
            let pathstring = pathbuf.display().to_string();
            debug!("canonicalized {} to {:#?}", path.as_str(), pathstring);
            if !return_vec.contains(&pathstring) {
                return_vec.push(pathstring);
            }
        }
    }
    debug!("canonicalized list of paths is {:?}", return_vec);
    return_vec
}

/// Check the syntax of a `--syslog` value: `unix`, `/dev/log`, empty (local), or
/// `<host>:<port>/tcp` or `/udp`. Whether a remote host resolves or accepts connections
/// isn't checked here (see `syslog_startup_warning`): a server that is down at startup
/// is retried in the background.
pub async fn validate_syslog(addr: &str) -> Result<&str, String> {
    if addr == "unix" || addr == "/dev/log" || addr.is_empty() {
        return Ok(addr);
    }
    let host_and_port = match syslog_transport(addr) {
        (SyslogTransport::Tcp | SyslogTransport::Udp, host_and_port) => host_and_port,
        (SyslogTransport::Unix, _) => {
            return Err(format!(
                "\nSYSLOG: Invalid syslog argument '{}' provided. \
                \nUSAGE:\n  Local syslog message output: --syslog /dev/log or --syslog unix or --syslog \
                \n  Remote syslog message output: --syslog <hostname>:<port>/tcp or /udp",
                addr
            ));
        }
    };
    let valid = host_and_port.rsplit_once(':').is_some_and(|(host, port)| {
        !host.is_empty() && !host.contains(char::is_whitespace) && port.parse::<u16>().is_ok()
    });
    if valid {
        Ok(addr)
    } else {
        Err(format!(
            "\nSYSLOG: Invalid remote address '{}' provided. \
            \nBe sure to enter in the format: --syslog <hostname>:<port>/tcp or /udp",
            host_and_port
        ))
    }
}

/// A warning for a remote syslog server that doesn't resolve, or (TCP) doesn't accept a
/// connection within 3 seconds, at startup. panhandle still starts; sends are retried
/// with backoff.
pub async fn syslog_startup_warning(addr: &str) -> Option<String> {
    let (transport, host_and_port) = syslog_transport(addr);
    if transport == SyslogTransport::Unix {
        return None;
    }
    let addrs: Vec<std::net::SocketAddr> = match lookup_host(host_and_port).await {
        Ok(addrs) => addrs.collect(),
        Err(e) => {
            return Some(format!(
                "SYSLOG: remote host {host_and_port} does not resolve ({e}); \
                 events are sent once it does"
            ));
        }
    };
    if transport == SyslogTransport::Tcp {
        let mut reachable = false;
        for addr in addrs {
            if tokio::time::timeout(SYSLOG_TCP_TIMEOUT, tokio::net::TcpStream::connect(addr))
                .await
                .is_ok_and(|result| result.is_ok())
            {
                reachable = true;
                break;
            }
        }
        if !reachable {
            return Some(format!(
                "SYSLOG: TCP server {host_and_port} is not reachable; \
                 events are sent once it is"
            ));
        }
    }
    None
}

/// Determine which comm allow/deny list mode is active from the CLI args, and which comm
/// list to populate the eBPF map with. Returns an error if both --comm-deny and
/// --comm-allow were provided, since only one list mode can be active at a time.
///
/// An empty list (e.g. `comm_allow: []` in a config file) counts as not provided: an
/// empty *allow* list would otherwise block every process on the host.
pub fn resolve_comm_list_mode(
    comm_deny: &Option<Vec<String>>,
    comm_allow: &Option<Vec<String>>,
) -> Result<(u8, Vec<String>), String> {
    let comm_deny = comm_deny.as_ref().filter(|list| !list.is_empty());
    let comm_allow = comm_allow.as_ref().filter(|list| !list.is_empty());
    match (comm_deny, comm_allow) {
        (Some(_), Some(_)) => {
            Err("Allow and deny list both provided, exiting with error.".to_string())
        }
        (Some(deny), None) => Ok((DENY_LIST, deny.clone())),
        (None, Some(allow)) => Ok((ALLOW_LIST, allow.clone())),
        (None, None) => Ok((NO_LIST, Vec::new())),
    }
}

/// Error if more than `max` of something (identified by `label` in the message, e.g.
/// "executables" or "UIDs") were requested to monitor.
pub fn validate_count(len: usize, max: usize, label: &str) -> Result<(), String> {
    if len > max {
        Err(format!(
            "The number of {} requested to monitor exceeds the maximum of {}",
            label, max
        ))
    } else {
        Ok(())
    }
}

/// `url` with any `user:password@` credentials replaced by `***@`, and every query
/// value replaced by `***` (query strings often carry tokens or API keys), for
/// printing. Strings that don't parse as a URL are still masked up to the last `@` of
/// their authority, and after each `=` of their query.
pub fn redact_url_credentials(url: &str) -> String {
    if let Ok(mut parsed) = Url::parse(url) {
        let has_credentials = !parsed.username().is_empty() || parsed.password().is_some();
        if parsed.query().is_some() {
            let keys: Vec<String> = parsed.query_pairs().map(|(k, _)| k.into_owned()).collect();
            let mut pairs = parsed.query_pairs_mut();
            pairs.clear();
            for key in keys {
                pairs.append_pair(&key, "***");
            }
            drop(pairs);
        }
        if !has_credentials {
            return parsed.to_string();
        }
        if parsed.set_username("").is_ok() && parsed.set_password(None).is_ok() {
            let clean = parsed.to_string();
            if let Some(scheme_end) = clean.find("://") {
                return format!(
                    "{}***@{}",
                    &clean[..scheme_end + 3],
                    &clean[scheme_end + 3..]
                );
            }
        }
    }
    let (scheme, rest) = match url.find("://") {
        Some(i) => url.split_at(i + 3),
        None => ("", url),
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let masked = match rest[..authority_end].rfind('@') {
        Some(at) => format!("{}***{}", scheme, &rest[at..]),
        None => url.to_string(),
    };
    redact_query_values(&masked)
}

/// `text` with the value of every `key=value` pair after its first `?` (up to `&` or
/// `#`) replaced by `***`.
fn redact_query_values(text: &str) -> String {
    let Some(query_start) = text.find('?') else {
        return text.to_string();
    };
    let (head, query) = text.split_at(query_start + 1);
    let (query, fragment) = match query.find('#') {
        Some(i) => query.split_at(i),
        None => (query, ""),
    };
    let pairs: Vec<String> = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((key, _)) => format!("{key}=***"),
            None => pair.to_string(),
        })
        .collect();
    format!("{}{}{}", head, pairs.join("&"), fragment)
}

/// The `--include-uid` list to apply: an empty list counts as not given (with a warning),
/// because enabling the include filter with no UIDs would silently monitor nothing.
pub fn effective_include_uid(include_uid: Option<Vec<String>>) -> Option<Vec<String>> {
    match include_uid {
        Some(uids) if uids.is_empty() => {
            warn!("--include-uid / include_uid is empty, ignoring it (all UIDs are monitored)");
            None
        }
        other => other,
    }
}

/// Check an `--http` URL: it must be an absolute `http://` or `https://` URL with a
/// host. Error messages show it with credentials and query values masked.
pub async fn validate_url(url: &str) -> Result<&str, String> {
    match Url::parse(url) {
        Ok(parsed)
            if matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some() =>
        {
            Ok(url)
        }
        Ok(parsed) if !matches!(parsed.scheme(), "http" | "https") => Err(format!(
            "\nInvalid URL '{}' provided: only http:// and https:// are supported",
            redact_url_credentials(url)
        )),
        _ => Err(format!(
            "\nInvalid URL '{}' provided",
            redact_url_credentials(url)
        )),
    }
}

/// Whether the plain-text and/or JSON form of a message is actually needed, given the
/// configured output channels. Mirrors `output_message`'s own selection logic below:
/// `plain_string` is used for non-JSON output; `json_string` is used when `--json` is
/// requested or `--debug` is set (debug always logs the JSON form). Because `--json`
/// is a global flag, every active channel -- http/syslog transport and the terminal
/// alike -- uses the same form, so the JSON form is needed whenever it is requested.
/// The only wrinkle is a non-JSON transport combined with `--debug`, which still sends
/// the plain form over the wire while the terminal logs the JSON form. Computing this
/// once per report call lets callers skip building whichever string won't be used.
pub fn output_needs(http: bool, syslog: bool, json_output: bool, debug: bool) -> (bool, bool) {
    let needs_plain = !json_output && (!debug || http || syslog);
    let needs_json = json_output || debug;
    (needs_plain, needs_json)
}

/// JSON-escape a string field (including its surrounding quotes) so it can be interpolated
/// into a hand-built JSON object template without breaking the document when the value
/// contains quotes, backslashes, or control characters. Serializing a `&str` cannot fail,
/// so the expect is unreachable in practice.
pub fn json_quoted(value: &str) -> String {
    serde_json::to_string(value).expect("serializing a &str cannot fail")
}

/// Render a process owner for --verbose output. The UID renders as "unknown" rather than
/// a numeric fallback like 0 when it couldn't be resolved -- 0 is root's real UID, so
/// defaulting to it would misattribute an unresolved process's ownership to root.
pub fn format_owner(uid: Option<u32>, username: Option<&str>) -> (String, String) {
    let uid_str = uid
        .map(|u| u.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let username_str = username.unwrap_or("unknown").to_string();
    (uid_str, username_str)
}

/// Render a process state char for --verbose output, an empty string when unavailable
/// (e.g. the --gpu monitor, which has no Stat read to source a state from).
pub fn format_state(state: Option<char>) -> String {
    state.map(|s| s.to_string()).unwrap_or_default()
}

/// Human-readable name for a /proc process state char, for the --verbose plain-text
/// output. The JSON form keeps the raw state char via `format_state`.
pub fn format_state_prose(state: Option<char>) -> String {
    let word = match state {
        Some('R') => "running",
        Some('S') => "sleeping",
        Some('D') => "disk sleep",
        Some('Z') => "zombie",
        Some('T') => "stopped",
        Some('t') => "tracing stop",
        Some('X') => "dead",
        Some('I') => "idle",
        Some('P') => "parked",
        _ => "unknown",
    };
    word.to_string()
}

/// Delta since the last observed value. Returns 0 when there's no prior observation yet,
/// rather than treating "never observed" the same as "observed as 0" (which would compute
/// a delta spanning the process/system's entire lifetime and report it as if it all
/// happened within a single poll interval -- a misleading spike on the very first sample
/// after monitoring starts).
pub fn calc_delta(current: u64, last: Option<u64>) -> u64 {
    match last {
        Some(last) => current.saturating_sub(last),
        None => 0,
    }
}

/// Open (or create, mode 0600) the `--file` log for appending, refusing to follow a
/// symlink and refusing anything but a regular file (a FIFO or device would block or
/// misbehave; it's opened non-blocking so a FIFO can't hang startup). An existing file
/// owned by another user is chowned to us, and one readable or writable by group or
/// others is restricted to 0600, since it holds every user's commands; the returned
/// flag says whether the mode was changed (with the old mode), so it can be logged once
/// logging is up.
pub fn open_log_file(path: &Path) -> std::io::Result<(File, Option<u32>)> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let file = File::options()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            // a FIFO with no reader: O_NONBLOCK makes the open fail instead of hanging
            if e.raw_os_error() == Some(libc::ENXIO) {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "not a regular file (a FIFO or device)",
                )
            } else {
                e
            }
        })?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    // back to blocking writes for the logger
    // SAFETY: fcntl on a file descriptor we own, with no pointer arguments
    unsafe {
        use std::os::fd::AsRawFd;
        let fd = file.as_raw_fd();
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    let euid = uzers::get_effective_uid();
    if metadata.uid() != euid {
        std::os::unix::fs::fchown(&file, Some(euid), None)?;
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        return Ok((file, Some(mode)));
    }
    Ok((file, None))
}

/// The client `output_report` uses for inline sends when no output worker is running
/// (tests); main's output worker has its own. Construction uses the same no-redirect
/// policy as main; failure is fatal here rather than silently installing an insecure
/// default-policy client. It is only resolved when HTTP output is enabled, so local
/// and syslog-only reports don't depend on HTTP initialization.
static FALLBACK_HTTP_CLIENT: LazyLock<Client> =
    LazyLock::new(|| build_http_client().expect("failed to build the HTTP client"));

/// The HTTP client for a report sent inline, or `None` when it won't be used: HTTP is
/// disabled, or the output worker's queue will handle delivery. The fallback is a
/// closure so a queue-backed report never initializes (or panics constructing) the
/// unused client.
pub fn inline_http_client(
    http: bool,
    queue_present: bool,
    fallback: impl FnOnce() -> &'static Client,
) -> Option<&'static Client> {
    if http && !queue_present {
        Some(fallback())
    } else {
        None
    }
}

/// Log a monitor report locally and send it to HTTP/syslog. With the output worker
/// running (`set_global_output_queue`), remote delivery goes through its report lane
/// (waiting at most `REPORT_SEND_TIMEOUT` for room), so a slow or unreachable
/// destination delays the monitor by at most that much; otherwise (tests) it is sent
/// inline.
#[allow(clippy::ptr_arg)] // signature kept for the monitor call sites
pub async fn output_report(
    http: &bool,
    syslog: &bool,
    hostname: &Arc<String>,
    syslog_address: &Arc<String>,
    global_url: &Arc<String>,
    use_json: &bool,
    plain_string: &String,
    json_string: &String,
    debug: &bool,
) {
    let client = inline_http_client(*http, OUTPUT_QUEUE.get().is_some(), || {
        &*FALLBACK_HTTP_CLIENT
    });
    output_message(
        http,
        syslog,
        hostname,
        syslog_address,
        global_url,
        use_json,
        plain_string,
        json_string,
        client,
        debug,
    )
    .await;
}

/// `output_report` with the client used for inline sends (when no output worker is
/// running) given by the caller.
#[allow(clippy::ptr_arg)] // signature kept for the monitor call sites
pub async fn output_message(
    http: &bool,
    syslog: &bool,
    hostname: &Arc<String>,
    syslog_address: &Arc<String>,
    global_url: &Arc<String>,
    use_json: &bool,
    plain_string: &String,
    json_string: &String,
    client: Option<&Client>,
    debug: &bool,
) {
    let remote_message: Cow<'_, str> = if *use_json {
        Cow::Borrowed(json_string.as_str())
    } else {
        // process names and similar fields can contain control characters; keep each
        // report on one line in the log file and the syslog stream
        escape_control_chars(plain_string)
    };
    // json_string is always populated when either flag is set (see output_needs's
    // needs_json = json_output || debug), unlike plain_string, which output_needs
    // intentionally skips computing for debug-only/no-other-channel callers. Log it
    // as-is rather than mangling it with a backslash-wrapped Debug-formatted re-escape
    // of the already-valid JSON.
    let local: &str = if *debug || *use_json {
        json_string
    } else {
        &remote_message
    };
    // the file/terminal write can block (a full disk, a slow terminal); keep it off
    // the async worker threads
    run_blocking(|| info!("{}", local));
    if *http || *syslog {
        if let Some(queue) = OUTPUT_QUEUE.get() {
            queue.push_report(remote_message.into_owned()).await;
        } else {
            let remote_message: &str = &remote_message;
            if *http {
                match client {
                    Some(client) => {
                        if let Err(e) =
                            send_http_post(client, global_url, remote_message, use_json, debug)
                                .await
                        {
                            HTTP_ERROR_LOG.log(&e);
                        }
                    }
                    None => error!("HTTP output is enabled but no HTTP client was configured"),
                }
            }
            if *syslog
                && let Err(e) =
                    send_syslog(hostname, remote_message, syslog_address, use_json, debug).await
            {
                log_syslog_error(&e);
            }
        }
    }
}

/// Parent process name for `--verbose` output, looked up once per parent per poll:
/// many processes commonly share one parent (a shell, a container init), so `cache`
/// (scoped to a single poll) turns N `/proc/<ppid>/stat` reads into one.
pub fn cached_parent_comm(cache: &mut std::collections::HashMap<u32, String>, ppid: u32) -> String {
    cache
        .entry(ppid)
        .or_insert_with(|| get_process_name(ppid).unwrap_or_else(|| "unknown".to_string()))
        .clone()
}

/// `--debug` summary of one monitor's poll: with `--pid-list`, how many of the
/// requested PIDs were reported; otherwise `unfiltered_summary` (e.g. "scanned 12
/// processes"). Either way followed by how long the scan took.
pub fn debug_scan_summary(
    label: &str,
    pid_filter: &Option<Vec<u32>>,
    reported: usize,
    unfiltered_summary: &str,
    scan_start: std::time::Instant,
) {
    let elapsed_ms = scan_start.elapsed().as_millis();
    match pid_filter {
        Some(pids) => eprintln!(
            "{label}: {reported} of {} requested --pid-list PIDs reported this cycle, scanned in {elapsed_ms}ms",
            pids.len()
        ),
        None => eprintln!("{label}: {unfiltered_summary} in {elapsed_ms}ms"),
    }
}

/// Get process name from PID
pub fn get_process_name(pid: u32) -> Option<String> {
    Process::new(pid as i32)
        .ok()
        .and_then(|proc| proc.stat().ok())
        .map(|stat| stat.comm)
}

/// Get the parent PID for a given PID
pub fn get_parent_pid(pid: u32) -> Result<u32, Box<dyn std::error::Error>> {
    let proc = Process::new(pid as i32)?;
    let stat = proc.stat()?;
    Ok(stat.ppid as u32)
}

/// Get the real UID that owns a process, from `/proc/<pid>/status`.
pub fn get_process_uid(pid: u32) -> Option<u32> {
    Some(Process::new(pid as i32).ok()?.status().ok()?.ruid)
}

/// Upper bound on cached UID -> username entries (resolved and unknown UIDs alike).
pub const USERNAME_CACHE_MAX_ENTRIES: usize = 4096;
/// How long a resolved username is trusted, so renamed or removed users are picked up.
pub const USERNAME_CACHE_TTL: Duration = Duration::from_secs(300);
/// How long an unknown UID stays cached, shorter so newly created users show up soon.
pub const USERNAME_CACHE_NEGATIVE_TTL: Duration = Duration::from_secs(30);
/// Minimum time between full sweeps of expired entries.
pub const USERNAME_CACHE_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
struct UsernameCacheEntry {
    /// `None` caches a failed lookup (an unknown UID).
    name: Option<String>,
    inserted_at: Instant,
    expires_at: Instant,
}

/// UID -> username cache with a hard size limit and TTL expiry. Every function takes
/// the current time as an argument, so tests can move the clock forward without
/// sleeping.
///
/// - Positive entries expire after `ttl`, negative (unknown UID) ones after
///   `negative_ttl`. Both count toward `max_entries`.
/// - Expired entries are removed by `sweep`, which `insert` runs at most once every
///   `sweep_interval` (and always when the cache is full), so UIDs looked up only once
///   don't pile up.
/// - When the cache is still full after a sweep, the oldest entry is evicted.
#[derive(Debug)]
pub struct UsernameCache {
    entries: HashMap<u32, UsernameCacheEntry>,
    max_entries: usize,
    ttl: Duration,
    negative_ttl: Duration,
    sweep_interval: Duration,
    last_sweep: Option<Instant>,
}

impl UsernameCache {
    pub fn new(
        max_entries: usize,
        ttl: Duration,
        negative_ttl: Duration,
        sweep_interval: Duration,
    ) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(1),
            ttl,
            negative_ttl,
            sweep_interval,
            last_sweep: None,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The cached lookup result for `uid`, if there is one and it hasn't expired:
    /// `Some(Some(name))` for a known user, `Some(None)` for a cached unknown UID.
    pub fn get(&self, uid: u32, now: Instant) -> Option<Option<String>> {
        self.entries
            .get(&uid)
            .filter(|entry| now < entry.expires_at)
            .map(|entry| entry.name.clone())
    }

    /// Remove every expired entry.
    pub fn sweep(&mut self, now: Instant) {
        self.entries.retain(|_, entry| now < entry.expires_at);
        self.last_sweep = Some(now);
    }

    /// Cache a lookup result (`None` for an unknown UID).
    pub fn insert(&mut self, uid: u32, name: Option<String>, now: Instant) {
        let sweep_due = self
            .last_sweep
            .is_none_or(|last| now.saturating_duration_since(last) >= self.sweep_interval);
        let full = !self.entries.contains_key(&uid) && self.entries.len() >= self.max_entries;
        if sweep_due || full {
            self.sweep(now);
        }
        if !self.entries.contains_key(&uid) && self.entries.len() >= self.max_entries {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.inserted_at)
                .map(|(uid, _)| *uid);
            if let Some(oldest) = oldest {
                self.entries.remove(&oldest);
            }
        }
        let ttl = if name.is_some() {
            self.ttl
        } else {
            self.negative_ttl
        };
        self.entries.insert(
            uid,
            UsernameCacheEntry {
                name,
                inserted_at: now,
                expires_at: now + ttl,
            },
        );
    }

    /// The username for `uid`: from the cache when fresh, otherwise from `lookup`
    /// (whose result is cached). Unknown UIDs come back as "unknown".
    pub fn resolve(
        &mut self,
        uid: u32,
        now: Instant,
        lookup: impl FnOnce(u32) -> Option<String>,
    ) -> String {
        let name = match self.get(uid, now) {
            Some(cached) => cached,
            None => {
                let looked_up = lookup(uid);
                self.insert(uid, looked_up.clone(), now);
                looked_up
            }
        };
        name.unwrap_or_else(|| "unknown".to_string())
    }
}

static USERNAME_CACHE: LazyLock<Mutex<UsernameCache>> = LazyLock::new(|| {
    Mutex::new(UsernameCache::new(
        USERNAME_CACHE_MAX_ENTRIES,
        USERNAME_CACHE_TTL,
        USERNAME_CACHE_NEGATIVE_TTL,
        USERNAME_CACHE_SWEEP_INTERVAL,
    ))
});

fn lookup_username(uid: u32) -> Option<String> {
    get_user_by_uid(uid).map(|u| u.name().to_string_lossy().into_owned())
}

/// Resolve a UID to its username, falling back to "unknown" rather than failing outright
/// when the UID doesn't map to a known user (e.g. an NSS/LDAP lookup failure) -- the UID
/// itself is still meaningful even when the name isn't available. Results (including
/// unknown UIDs) are cached process-wide in a bounded TTL cache (see `UsernameCache`),
/// since this can hit network-backed NSS and is called for every event.
pub fn resolve_username(uid: u32) -> String {
    let now = Instant::now();
    let cached = USERNAME_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(uid, now);
    if let Some(name) = cached {
        return name.unwrap_or_else(|| "unknown".to_string());
    }
    // look up without holding the lock, so one slow NSS query doesn't stall every
    // other consumer's (cached) lookups, and off the async worker thread, since NSS
    // may block on LDAP/sssd
    let looked_up = run_blocking(|| lookup_username(uid));
    USERNAME_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(uid, looked_up.clone(), Instant::now());
    looked_up.unwrap_or_else(|| "unknown".to_string())
}
