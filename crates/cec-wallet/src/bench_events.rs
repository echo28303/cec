//! Opt-in private observations for the standalone benchmark. Disabled callers do
//! not read a clock or allocate event rows. No event affects wallet verification.
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::{Mutex, OnceLock},
};

static SINK: OnceLock<Option<Mutex<Sink>>> = OnceLock::new();
struct Sink {
    file: File,
    sample: u64,
    role: &'static str,
    rows: Vec<Value>,
    failed: bool,
    seen_notes: BTreeSet<cec_core::Id>,
}
const MAX_ROWS: usize = 1_000_000;

/// CLOCK_MONOTONIC nanoseconds, directly comparable to Python monotonic_ns on
/// this host. This clock excludes suspend time; wall-clock adjustments do not act.
pub fn monotonic_ns() -> Option<u64> {
    let mut value = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes a valid, correctly aligned timespec.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut value) } != 0 {
        return None;
    }
    u64::try_from(value.tv_sec)
        .ok()?
        .checked_mul(1_000_000_000)?
        .checked_add(u64::try_from(value.tv_nsec).ok()?)
}

fn private_file(path: &Path) -> std::io::Result<File> {
    if !path.is_absolute() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = file.metadata()?;
    // SAFETY: geteuid has no preconditions.
    if !metadata.is_file()
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
    {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}
fn context(sample: &str, role: &str) -> Option<(u64, &'static str)> {
    if sample.len() != 3 || !sample.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let sample = sample.parse().ok()?;
    if !(1..=100).contains(&sample) {
        return None;
    }
    Some((
        sample,
        match role {
            "sender" => "sender",
            "receiver" => "receiver",
            _ => return None,
        },
    ))
}

/// Initialize once at executable entry. Any partial or invalid opt-in is an error.
/// Environment values and destination paths are never copied to diagnostics.
pub fn initialize_from_env() -> Result<(), &'static str> {
    let path = std::env::var_os("CEC_BENCH_EVENTS");
    let sample = std::env::var("CEC_BENCH_SAMPLE").ok();
    let role = std::env::var("CEC_BENCH_ROLE").ok();
    if path.is_none() && sample.is_none() && role.is_none() {
        let _ = SINK.set(None);
        return Ok(());
    }
    let (sample, role) = context(
        sample.as_deref().unwrap_or(""),
        role.as_deref().unwrap_or(""),
    )
    .ok_or("BENCH_EVENT_CONFIGURATION_ERROR")?;
    let file = private_file(Path::new(&path.ok_or("BENCH_EVENT_CONFIGURATION_ERROR")?))
        .map_err(|_| "BENCH_EVENT_IO_ERROR")?;
    SINK.set(Some(Mutex::new(Sink {
        file,
        sample,
        role,
        rows: Vec::new(),
        failed: false,
        seen_notes: BTreeSet::new(),
    })))
    .map_err(|_| "BENCH_EVENT_CONFIGURATION_ERROR")
}
pub fn enabled() -> bool {
    matches!(SINK.get(), Some(Some(_)))
}

fn record(stage: &'static str, phase: &'static str, timestamp: Option<u64>, extra: Value) {
    let Some(Some(sink)) = SINK.get() else {
        return;
    };
    let Ok(mut sink) = sink.lock() else {
        return;
    };
    append(&mut sink, stage, phase, timestamp, extra);
}
fn append(
    sink: &mut Sink,
    stage: &'static str,
    phase: &'static str,
    timestamp: Option<u64>,
    extra: Value,
) {
    let Some(ts_ns) = timestamp else {
        sink.failed = true;
        return;
    };
    if sink.rows.len() >= MAX_ROWS {
        sink.failed = true;
        return;
    }
    let mut row = json!({"schema":"cec-bench-event-v1","clock":"CLOCK_MONOTONIC",
        "ts_ns":ts_ns,"pid":std::process::id(),"sample":sink.sample,"role":sink.role,
        "stage":stage,"phase":phase});
    if let Some(fields) = extra.as_object() {
        row.as_object_mut()
            .expect("event object")
            .extend(fields.clone());
    }
    sink.rows.push(row);
}
/// Internal callsites supply compile-time fixed stage names, never caller input.
pub(crate) fn start(stage: &'static str) -> Option<u64> {
    if !enabled() {
        return None;
    }
    let at = monotonic_ns();
    record(stage, "start", at, json!({}));
    at
}
pub(crate) fn end(stage: &'static str, started: Option<u64>) {
    if !enabled() {
        return;
    }
    let at = monotonic_ns();
    let duration = started.zip(at).and_then(|(a, b)| b.checked_sub(a));
    record(stage, "end", at, json!({"duration_ns":duration}));
}
// The key stays only in process memory. No private note identifier is emitted.
// A duplicate is another match for a note already discovered in this command.
pub(crate) fn seen_note(key: cec_core::Id) -> bool {
    let Some(Some(sink)) = SINK.get() else {
        return false;
    };
    let Ok(mut sink) = sink.lock() else {
        return false;
    };
    !sink.seen_notes.insert(key)
}
pub(crate) fn trial(started: u64, ended: u64, matched: bool, duplicate: bool) {
    record(
        "note_trial_decrypt",
        "end",
        Some(ended),
        json!({"duration_ns":ended.checked_sub(started),
        "attempts":1,"matches":u8::from(matched),"duplicates":u8::from(duplicate)}),
    );
}
pub(crate) fn history_retry_configuration(deadline_ns: u64, benchmark: bool) {
    if enabled() {
        record(
            "history_read_retry_configuration",
            "point",
            monotonic_ns(),
            json!({
                "deadline_ns":deadline_ns,"retry_limit":8,"backoff_ns":100_000_000,
                "history_budget_ns":if benchmark { Some(20_000_000_000u64) } else { None }
            }),
        );
    }
}
pub(crate) fn history_busy(started: u64, finished: u64, retry_started: Option<u64>, attempt: u64) {
    record(
        "history_read_busy",
        "end",
        Some(finished),
        json!({"attempt":attempt,"attempts":1,
        "duration_ns":finished.checked_sub(started),"retry_started":retry_started.is_some()}),
    );
    if let Some(retry_started) = retry_started {
        record(
            "history_read_backoff",
            "end",
            Some(retry_started),
            json!({"attempt":attempt,
            "duration_ns":retry_started.checked_sub(finished),"retries":1}),
        );
    }
}

pub(crate) fn prepared(
    tx: &cec_core::Id,
    transaction_bytes: usize,
    input_count: usize,
    real_output_count: usize,
    change_created: bool,
) {
    if enabled() {
        record(
            "transaction_prepared",
            "point",
            monotonic_ns(),
            json!({"tx_id_hex":hex::encode(tx),
        "transaction_bytes":transaction_bytes,"proof_bytes":cec_crypto::PROOF_BYTES,"input_count":input_count,"real_output_count":real_output_count,
        "action_count":2,"change_created":change_created}),
        );
    }
}
pub(crate) fn resource_usage() {
    if !enabled() {
        return;
    }
    // SAFETY: initialized rusage storage is passed to the documented libc API.
    let mut own: libc::rusage = unsafe { std::mem::zeroed() };
    let mut children: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut own) } != 0
        || unsafe { libc::getrusage(libc::RUSAGE_CHILDREN, &mut children) } != 0
    {
        record("process_resource_usage", "point", None, json!({}));
        return;
    }
    fn ns(v: libc::timeval) -> Option<u64> {
        u64::try_from(v.tv_sec)
            .ok()?
            .checked_mul(1_000_000_000)?
            .checked_add(u64::try_from(v.tv_usec).ok()?.checked_mul(1000)?)
    }
    let io = std::fs::read_to_string("/proc/self/io").ok().map(|text| {
        text.lines()
            .filter_map(|line| {
                let (key, value) = line.split_once(':')?;
                let value = value.trim().parse::<u64>().ok()?;
                Some((key.to_owned(), json!(value)))
            })
            .collect::<serde_json::Map<String, Value>>()
    });
    record(
        "process_resource_usage",
        "point",
        monotonic_ns(),
        json!({
            "user_cpu_ns":ns(own.ru_utime),"system_cpu_ns":ns(own.ru_stime),
            "waited_children_user_cpu_ns":ns(children.ru_utime),"waited_children_system_cpu_ns":ns(children.ru_stime),
            "max_rss_bytes":u64::try_from(own.ru_maxrss).ok().and_then(|v|v.checked_mul(1024)),
            "waited_children_max_rss_bytes":u64::try_from(children.ru_maxrss).ok().and_then(|v|v.checked_mul(1024)),
            "io":io,"minor_faults":own.ru_minflt,"major_faults":own.ru_majflt,
            "voluntary_context_switches":own.ru_nvcsw,"involuntary_context_switches":own.ru_nivcsw
        }),
    );
}
pub(crate) fn finish(succeeded: bool) {
    if enabled() {
        record(
            "command_finished",
            "point",
            monotonic_ns(),
            json!({"succeeded":succeeded}),
        );
    }
}
pub(crate) fn observed(stage: &'static str, at: u64) {
    record(stage, "point", Some(at), json!({}));
}

/// Explicit flush on preparation makes private tx correlation available before
/// submit admission returns. Exit flush retains reached events on command errors.
pub fn flush() -> Result<(), &'static str> {
    let Some(Some(sink)) = SINK.get() else {
        return Ok(());
    };
    let mut sink = sink.lock().map_err(|_| "BENCH_EVENT_IO_ERROR")?;
    let failed = sink.failed;
    let mut output = Vec::new();
    for row in &sink.rows {
        serde_json::to_writer(&mut output, row).map_err(|_| "BENCH_EVENT_IO_ERROR")?;
        output.push(b'\n');
    }
    sink.file
        .write_all(&output)
        .map_err(|_| "BENCH_EVENT_IO_ERROR")?;
    sink.rows.clear();
    if failed {
        Err("BENCH_EVENT_IO_ERROR")
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_context_never_accepts_private_input() {
        assert_eq!(context("001", "sender"), Some((1, "sender")));
        assert_eq!(context("100", "receiver"), Some((100, "receiver")));
        for sample in ["000", "101", "1", "001\n", "secret"] {
            assert!(context(sample, "sender").is_none());
        }
        assert!(context("001", "private-address").is_none());
    }
    #[test]
    fn clock_is_integer_monotonic_and_disabled_rows_are_absent() {
        let a = monotonic_ns().unwrap();
        let b = monotonic_ns().unwrap();
        assert!(b >= a);
        // Test binaries never initialize the executable-only environment sink.
        assert!(!enabled());
        assert_eq!(start("command_started"), None);
        assert!(flush().is_ok());
    }
    #[test]
    fn correlation_failure_and_missing_stages_are_preserved_without_private_fields() {
        let path = std::env::temp_dir().join(format!(
            "cec-bench-correlation-{}-{}",
            std::process::id(),
            monotonic_ns().unwrap()
        ));
        let mut sink = Sink {
            file: private_file(&path).unwrap(),
            sample: 12,
            role: "receiver",
            rows: Vec::new(),
            failed: false,
            seen_notes: BTreeSet::new(),
        };
        append(
            &mut sink,
            "receipt_decode_verify",
            "start",
            Some(123),
            json!({}),
        );
        append(
            &mut sink,
            "command_finished",
            "point",
            Some(456),
            json!({"succeeded":false}),
        );
        assert_eq!(sink.rows.len(), 2);
        assert_eq!(sink.rows[0]["sample"], 12);
        assert_eq!(sink.rows[0]["role"], "receiver");
        assert_eq!(sink.rows[1]["succeeded"], false);
        assert!(!sink.rows.iter().any(|row| row["phase"] == "end"));
        let serialized = serde_json::to_string(&sink.rows).unwrap();
        for field in ["address", "seed", "witness", "balance", "tx_id_hex"] {
            assert!(!serialized.contains(field));
        }
        append(&mut sink, "note_trial_decrypt", "end", None, json!({}));
        assert!(sink.failed);
        assert_eq!(sink.rows.len(), 2);
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn private_sink_rejects_symlinks_and_weak_permissions() {
        let dir = std::env::temp_dir().join(format!(
            "cec-bench-events-{}-{}",
            std::process::id(),
            monotonic_ns().unwrap()
        ));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("events.jsonl");
        private_file(&file).unwrap();
        assert_eq!(std::fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        let link = dir.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(private_file(&link).is_err());
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(private_file(&file).is_err());
        std::fs::remove_file(link).unwrap();
        std::fs::remove_file(file).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
