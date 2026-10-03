//! Non-native calibration of the actual opt-in counter/span implementations.
//! No payment, wallet, engine, signing identity or native initializer is created.
//! Candidate-retention updates and journal/reducer costs are outside this workload;
//! callback snapshots include the current production retention fields.
#[path = "../../cec-abci/src/callback_metrics.rs"]
mod callback_metrics;
#[path = "../../cec-abci/src/candidate_cache.rs"]
mod candidate_cache;
#[path = "../../cec-store/src/performance.rs"]
mod writer_metrics;

use callback_metrics as callbacks;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

const ACTIONS: usize = 1000;
const ROLES: usize = 4;
const ITERATIONS_PER_ACTION: usize = 100;
const SNAPSHOTS: usize = 1000;
const DEADLINE: Duration = Duration::from_secs(300);
const OUTPUT_MAX: usize = 1024 * 1024;
type Result<T> = std::result::Result<T, &'static str>;

fn cpu_ns() -> Result<u64> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: getrusage initializes this writable process-local structure.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return Err("CPU_COUNTER_UNAVAILABLE");
    }
    // SAFETY: the preceding successful call initialized the complete structure.
    let usage = unsafe { usage.assume_init() };
    let value = |time: libc::timeval| -> Result<u64> {
        u64::try_from(time.tv_sec)
            .ok()
            .and_then(|seconds| seconds.checked_mul(1_000_000_000))
            .and_then(|seconds| {
                seconds.checked_add(u64::try_from(time.tv_usec).ok()?.checked_mul(1000)?)
            })
            .ok_or("CPU_COUNTER_RANGE")
    };
    value(usage.ru_utime)?
        .checked_add(value(usage.ru_stime)?)
        .ok_or("CPU_COUNTER_RANGE")
}
fn duration_ns(start: Instant) -> Result<u64> {
    u64::try_from(start.elapsed().as_nanos()).map_err(|_| "CLOCK_RANGE")
}
fn bracket(work: impl FnOnce() -> Result<Value>) -> Result<Value> {
    let cpu = cpu_ns()?;
    let started = Instant::now();
    let value = work()?;
    Ok(
        json!({"elapsed_ns":duration_ns(started)?,"cpu_ns":cpu_ns()?.checked_sub(cpu).ok_or("CPU_COUNTER_RANGE")?,"observation":value}),
    )
}
fn run(output: &Path) -> Result<()> {
    let started = Instant::now();
    let enabled = match std::env::var("CEC_P1_METRICS").as_deref() {
        Ok("0") => false,
        Ok("1") => true,
        _ => return Err("EXPLICIT_METRICS_MODE_REQUIRED"),
    };
    let parent = output.parent().ok_or("PRIVATE_OUTPUT_PATH")?;
    let metadata = fs::symlink_metadata(parent).map_err(|_| "PRIVATE_OUTPUT_PATH")?;
    // SAFETY: geteuid reads process identity and has no memory side effects.
    let uid = unsafe { libc::geteuid() };
    if !output.is_absolute()
        || parent.canonicalize().map_err(|_| "PRIVATE_OUTPUT_PATH")? != parent
        || !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != uid
        || metadata.mode() & 0o077 != 0
    {
        return Err("PRIVATE_OUTPUT_PATH");
    }
    let mut writer = None;
    let startup = bracket(|| {
        let snapshot = callbacks::snapshot();
        writer = Some(Arc::new(writer_metrics::PerformanceMetrics::from_env()));
        if snapshot["enabled"] != enabled {
            return Err("FRESH_PROCESS_REQUIRED");
        }
        Ok(
            json!({"callback_enabled":snapshot["enabled"],"writer_enabled":writer.as_ref().unwrap().as_json()["enabled"]}),
        )
    })?;
    let writer = writer.ok_or("WRITER_STARTUP")?;
    let callbacks_work = bracket(|| {
        thread::scope(|scope| -> Result<Value> {
            let handles = (0..ROLES)
                .map(|role| {
                    scope.spawn(move || -> Result<()> {
                        for action in 0..ACTIONS {
                            for iteration in 0..ITERATIONS_PER_ACTION {
                                std::hint::black_box((role, action, iteration));
                                let span = callbacks::Span::new(0);
                                callbacks::candidate(iteration % 2 == 0);
                                callbacks::state_recheck();
                                drop(span);
                            }
                        }
                        Ok(())
                    })
                })
                .collect::<Vec<_>>();
            for handle in handles {
                handle.join().map_err(|_| "CALIBRATION_THREAD_PANIC")??;
            }
            Ok(callbacks::snapshot())
        })
    })?;
    let writer_work = bracket(|| {
        thread::scope(|scope| -> Result<Value> {
            let handles = (0..ROLES)
                .map(|role| {
                    let writer = Arc::clone(&writer);
                    scope.spawn(move || -> Result<()> {
                        for action in 0..ACTIONS {
                            for iteration in 0..ITERATIONS_PER_ACTION {
                                std::hint::black_box((role, action, iteration));
                                writer.increment(writer_metrics::Counter::SnapshotCalls);
                                drop(writer.span(writer_metrics::Timing::LockWait));
                            }
                        }
                        Ok(())
                    })
                })
                .collect::<Vec<_>>();
            for handle in handles {
                handle.join().map_err(|_| "CALIBRATION_THREAD_PANIC")??;
            }
            Ok(writer.as_json())
        })
    })?;
    let snapshots = bracket(|| {
        let mut bytes = 0usize;
        for _ in 0..SNAPSHOTS {
            let raw = serde_json::to_vec(
                &json!({"abci":callbacks::snapshot(),"writer":writer.as_json()}),
            )
            .map_err(|_| "SNAPSHOT_ENCODING")?;
            if raw.len() > OUTPUT_MAX {
                return Err("SNAPSHOT_BOUND");
            }
            bytes = bytes.checked_add(raw.len()).ok_or("SNAPSHOT_BOUND")?;
            std::hint::black_box(&raw);
        }
        Ok(json!({"count":SNAPSHOTS,"serialized_bytes":bytes,"writes":0}))
    })?;
    let loops = ROLES * ACTIONS * ITERATIONS_PER_ACTION;
    let callback_snapshot = &callbacks_work["observation"];
    let writer_snapshot = &writer_work["observation"];
    if callback_snapshot["calls"]["check_tx_new"]["count"] != if enabled { loops } else { 0 }
        || callback_snapshot["state_rechecks"] != if enabled { loops } else { 0 }
        || callback_snapshot["candidate_hits"] != if enabled { loops / 2 } else { 0 }
        || callback_snapshot["candidate_misses"] != if enabled { loops / 2 } else { 0 }
        || writer_snapshot["counters"]["snapshot_calls"] != if enabled { loops } else { 0 }
        || writer_snapshot["timings"]["writer_lock_wait"]["calls"]
            != if enabled { loops } else { 0 }
        || started.elapsed() > DEADLINE
    {
        return Err("CALIBRATION_COUNTER_OR_DEADLINE");
    }
    let hash = |raw: &[u8]| hex::encode(Sha256::digest(raw));
    let result = json!({
        "schema":"cec-nsr-instrumentation-component-v1","status":"PASS",
        "scope":"synthetic counter/span and snapshot component calibration; no native or whole-pipeline claim",
        "enabled":enabled,"native_initializers":0,"actions":ACTIONS,"roles":ROLES,
        "iterations_per_action":ITERATIONS_PER_ACTION,"deadline_seconds":300,
        "callbacks_operations":loops*3,"writer_operations":loops*2,
        "snapshot_count":SNAPSHOTS,"incremental_acceptance_ns_per_operation":20000,
        "sources":{"callbacks":hash(include_bytes!("../../cec-abci/src/callback_metrics.rs")),
            "candidate_cache":hash(include_bytes!("../../cec-abci/src/candidate_cache.rs")),
            "writer":hash(include_bytes!("../../cec-store/src/performance.rs")),
            "calibration":hash(include_bytes!("nsr_instrumentation_calibration.rs"))},
        "startup":startup,"callbacks":callbacks_work,"writer":writer_work,
        "snapshots":snapshots,"elapsed_ns":duration_ns(started)?,
    });
    let raw = serde_json::to_vec(&result).map_err(|_| "OUTPUT_ENCODING")?;
    if raw.len() > OUTPUT_MAX {
        return Err("OUTPUT_BOUND");
    }
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(output)
        .map_err(|_| "OUTPUT_CREATE")?;
    file.write_all(&raw).map_err(|_| "OUTPUT_WRITE")?;
    file.sync_all().map_err(|_| "OUTPUT_SYNC")?;
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| "OUTPUT_SYNC")?;
    Ok(())
}
fn main() -> std::process::ExitCode {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    let result = if arguments.len() == 1 {
        run(Path::new(&arguments[0]))
    } else {
        Err("CALIBRATION_ARGUMENTS")
    };
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(code) => {
            eprintln!("NSR_COMPONENT_CALIBRATION_{code}");
            std::process::ExitCode::FAILURE
        }
    }
}
