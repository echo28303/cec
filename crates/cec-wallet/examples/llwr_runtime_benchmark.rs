//! Candidate B1 healthy-cell driver. Uses the actual daemon, owner-local durable
//! RuntimeClient requests and bounded IPC. No wallet/proof/submission authority
//! is implemented here. Monetary work belongs exclusively to RuntimeBackend.
//! Input is the exact prepare_cell reference-plan.json (v4), plus its exact
//! concurrent-plan.json (v5) for M3/M4; no alternative payment plan is accepted. IPC sockets need a separate short owner-only directory (Unix path bound).
//! Native qualification binds this driver and the integrated runtime separately.
#![recursion_limit = "256"]

#[path = "llwr_pilot/lifecycle.rs"]
mod lifecycle;
#[path = "llwr_fixture_support/m4_age.rs"]
mod m4_age;
#[path = "llwr_fixture_support/trust_inputs.rs"]
mod trust_inputs;
use cec_wallet::{
    runtime_client::{RetainedCommand, RuntimeClient},
    runtime_daemon::{
        ReleasedDeliveryScope, RuntimeEnvironment, RuntimeError, RuntimeHandle, RuntimeOpenOptions,
        SelectedOriginalReleaseScope,
        admission::{Stage, Trace},
    },
    runtime_ipc::{
        self, CommandProgress, ResponseStatus, RuntimeRequest, RuntimeResponse, TypedRuntimeCommand,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    process::ExitCode,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

const MAX_PLAN: usize = 2 * 1024 * 1024;
const RELEASE_PROFILE: &str = "CEC-LLWR-M4-ISSUER12-CAPACITY64-V1";
const RELEASE_SCHEMA: &str = "cec-llwr-runtime-bulk-plan-v1";
const RELEASE_PLAN_SCHEMA: &str = include_str!("llwr_runtime_bulk_plan-v1.schema.json");
const RELEASE_PROFILE14: &str = "CEC-LLWR-M4-ISSUER14-CAPACITY64-V2";
const RELEASE_SCHEMA14: &str = "cec-llwr-runtime-bulk-plan-v2";
const RELEASE_PLAN_SCHEMA14: &str = include_str!("llwr_runtime_bulk_plan-v2.schema.json");
const RELEASE_PROFILE_V3: &str = "CEC-LLWR-M4-ISSUER13-CAPACITY64-V3";
const RELEASE_SCHEMA_V3: &str = "cec-llwr-runtime-bulk-plan-v3";
const RELEASE_PLAN_SCHEMA_V3: &str = include_str!("llwr_runtime_bulk_plan-v3.schema.json");
const OBSERVATION_POLICY: &str = "completion-observation-v1";
const RELEASE_OBSERVATION_SCHEMA: &str = "cec-llwr-runtime-bulk-plan-v4";
const RELEASE_PLAN_SCHEMA_V4: &str = include_str!("llwr_runtime_bulk_plan-v4.schema.json");
const RETAINED_M4_SCHEMA: &str = "cec-llwr-retained-m4-input-v1";
const SLICE_C_PHASE: &str = "complete_prior1_release_remaining99";
const ACTION1_PHASE: &str = "observe_prior_action1";
const ACTION1_TRACE_SCHEMA: &str = "cec-llwr-runtime-m4-action1-observation-trace-v1";
const ACTION1_DELIVERY_PHASE: &str = "deliver_prior_action1";
const ACTION1_DELIVERY_TRACE_SCHEMA: &str = "cec-llwr-runtime-m4-action1-delivery-trace-v1";
const RETAINED_M4_INPUT_SCHEMA: &str = include_str!("llwr_retained_m4_input-v1.schema.json");
fn observation(plan: &Plan) -> bool {
    plan.timing_policy.as_deref() == Some(OBSERVATION_POLICY)
}
fn release_v3(plan: &Plan) -> bool {
    plan.schema == "cec-wallet-end-to-end-plan-v5"
        || observation(plan)
            && plan
                .actions
                .iter()
                .any(|a| a.sample == Sample::Measured && a.deadline_seconds == 600)
}
fn release_seconds(plan: &Plan) -> u64 {
    if release_v3(plan) {
        600
    } else {
        ACTION_SECONDS
    }
}
fn release_spec(profile: &str) -> Option<(&'static str, usize, usize)> {
    match profile {
        RELEASE_PROFILE => Some((RELEASE_SCHEMA, 12, 28)),
        RELEASE_PROFILE14 => Some((RELEASE_SCHEMA14, 14, 32)),
        RELEASE_PROFILE_V3 => Some((RELEASE_SCHEMA_V3, 13, 30)),
        _ => None,
    }
}
fn release_resource_scope(profile: Option<&str>) -> String {
    let sender_network = profile
        .and_then(release_spec)
        .map(|spec| spec.1 * 2)
        .unwrap_or(24);
    format!(
        "{sender_network}_sender_network+2_recipient+2_reserve; native_coexecution72_separate; idle_OS_threads_unbounded_by_this_lane"
    )
}
const MAX_CONFIG: usize = 64 * 1024;
const ACTION_SECONDS: u64 = 300;
const PREPARATION_SECONDS: u64 = 7200;
const DRAIN_SECONDS: u64 = 600;
#[derive(Clone, Copy, Debug)]
struct Failure(&'static str);
type Result<T> = std::result::Result<T, Failure>;
fn checked<T, E>(result: std::result::Result<T, E>, code: &'static str) -> Result<T> {
    result.map_err(|_| Failure(code))
}
fn checked_m5_inspection<T>(
    result: std::result::Result<T, RuntimeError>,
    code: &'static str,
    observing: bool,
    deadline: Instant,
) -> Result<T> {
    result.map_err(|error| {
        Failure(
            if observing && error == RuntimeError::Deadline && Instant::now() >= deadline {
                "EXECUTION_SAFETY_LIMIT_UNKNOWN"
            } else {
                code
            },
        )
    })
}
fn need(value: bool, code: &'static str) -> Result<()> {
    if value { Ok(()) } else { Err(Failure(code)) }
}
fn ns(origin: Instant) -> u64 {
    origin.elapsed().as_nanos().try_into().unwrap_or(u64::MAX)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProcessCpu {
    user_ns: u64,
    system_ns: u64,
}
fn timeval_ns(value: libc::timeval) -> std::result::Result<u64, &'static str> {
    let seconds = u64::try_from(value.tv_sec).map_err(|_| "negative_process_cpu_counter")?;
    let micros = u64::try_from(value.tv_usec).map_err(|_| "negative_process_cpu_counter")?;
    if micros >= 1_000_000 {
        return Err("invalid_process_cpu_microseconds");
    }
    seconds
        .checked_mul(1_000_000_000)
        .and_then(|v| v.checked_add(micros * 1_000))
        .ok_or("process_cpu_counter_overflow")
}
fn process_cpu() -> std::result::Result<ProcessCpu, &'static str> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // RUSAGE_SELF sums all threads in this driver process. Child/native-node
    // process CPU is excluded; no elapsed-times-worker estimate substitutes it.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return Err("getrusage_self_unavailable");
    }
    let usage = unsafe { usage.assume_init() };
    Ok(ProcessCpu {
        user_ns: timeval_ns(usage.ru_utime)?,
        system_ns: timeval_ns(usage.ru_stime)?,
    })
}
fn process_cpu_delta(
    before: ProcessCpu,
    after: ProcessCpu,
) -> std::result::Result<(ProcessCpu, u64), &'static str> {
    let delta = ProcessCpu {
        user_ns: after
            .user_ns
            .checked_sub(before.user_ns)
            .ok_or("process_cpu_counter_regressed")?,
        system_ns: after
            .system_ns
            .checked_sub(before.system_ns)
            .ok_or("process_cpu_counter_regressed")?,
    };
    let total = delta
        .user_ns
        .checked_add(delta.system_ns)
        .ok_or("process_cpu_delta_overflow")?;
    Ok((delta, total))
}
struct PreparationMeasurement {
    origin: Instant,
    started: Instant,
    before: std::result::Result<ProcessCpu, &'static str>,
}
impl PreparationMeasurement {
    fn begin(origin: Instant) -> Self {
        Self {
            origin,
            started: Instant::now(),
            before: process_cpu(),
        }
    }
    fn finish(&self) -> Value {
        let after = process_cpu();
        let finished = Instant::now();
        let offset = |at: Instant| {
            at.checked_duration_since(self.origin)
                .and_then(|v| u64::try_from(v.as_nanos()).ok())
        };
        let elapsed = finished
            .checked_duration_since(self.started)
            .and_then(|v| u64::try_from(v.as_nanos()).ok());
        let measured = self
            .before
            .and_then(|before| after.and_then(|after| process_cpu_delta(before, after)));
        let (user, system, total, reason) = match measured {
            Ok((delta, total)) => (
                Some(delta.user_ns),
                Some(delta.system_ns),
                Some(total),
                None,
            ),
            Err(reason) => (None, None, None, Some(reason)),
        };
        json!({"scope":"whole_M4_preparation_inclusive_driver_process_all_threads_before_offer",
            "start_boundary":"before_shared_pool_environment_and_preparation_workers",
            "finish_boundary":"after_preparation_results_and_worker_join_before_population_check_and_offer",
            "clock":"single_driver_Instant_origin_checked_u64_nanoseconds",
            "started_ns":offset(self.started),"finished_ns":offset(finished),"elapsed_ns":elapsed,
            "elapsed_ns_reason":elapsed.is_none().then_some("monotonic_duration_unavailable_or_u64_overflow"),
            "offset_ns_reason":(offset(self.started).is_none() || offset(finished).is_none()).then_some("monotonic_offset_unavailable_or_u64_overflow"),
            "cpu_api":"getrusage(RUSAGE_SELF)","cpu_units":"nanoseconds_converted_from_timeval_microseconds",
            "cpu_user_ns":user,"cpu_system_ns":system,"cpu_ns":total,"cpu_ns_reason":reason,
            "native_node_cpu_included":false,"helper_child_cpu_ns":null,
            "helper_child_cpu_ns_reason":"RUSAGE_SELF_excludes_child_processes_no_phase_scoped_child_accounting"})
    }
}
fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn private(path: &Path, directory: bool) -> Result<()> {
    let m = checked(fs::symlink_metadata(path), "PRIVATE_PATH_IO")?;
    need(
        !m.file_type().is_symlink()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o077 == 0
            && if directory { m.is_dir() } else { m.is_file() },
        "PRIVATE_PATH_REQUIRED",
    )
}
fn inside(root: &Path, path: &Path) -> Result<()> {
    need(
        path.is_absolute()
            && path.starts_with(root)
            && path != root
            && path
                .components()
                .all(|p| matches!(p, Component::RootDir | Component::Normal(_))),
        "PATH_OUTSIDE_RUN",
    )?;
    let mut current = root.to_path_buf();
    for component in checked(path.strip_prefix(root), "PATH_OUTSIDE_RUN")?.components() {
        current.push(component);
        let m = checked(fs::symlink_metadata(&current), "PATH_IO")?;
        need(!m.file_type().is_symlink(), "SYMLINK_REJECTED")?;
    }
    Ok(())
}
fn prospective_directory_inside(root: &Path, path: &Path) -> Result<()> {
    need(
        path.is_absolute()
            && path.starts_with(root)
            && path != root
            && path
                .components()
                .all(|p| matches!(p, Component::RootDir | Component::Normal(_))),
        "PATH_OUTSIDE_RUN",
    )?;
    let mut current = root.to_path_buf();
    for component in checked(path.strip_prefix(root), "PATH_OUTSIDE_RUN")?.components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                need(!metadata.file_type().is_symlink(), "SYMLINK_REJECTED")?;
                need(
                    metadata.is_dir()
                        && metadata.uid() == unsafe { libc::geteuid() }
                        && metadata.mode() & 0o077 == 0,
                    "RETAINED_OUTPUT_ANCESTOR",
                )?;
            }
            // Validation precedes controller directory creation. All existing
            // ancestors are checked; an absent suffix is never created here.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(Failure("PATH_IO")),
        }
    }
    Ok(())
}
fn read(path: &Path, bound: usize) -> Result<Vec<u8>> {
    private(path, false)?;
    let file = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path),
        "FILE_IO",
    )?;
    need(
        checked(file.metadata(), "FILE_IO")?.len() <= bound as u64,
        "FILE_BOUND",
    )?;
    let mut bytes = Vec::new();
    checked(
        file.take(bound as u64 + 1).read_to_end(&mut bytes),
        "FILE_IO",
    )?;
    need(bytes.len() <= bound, "FILE_BOUND")?;
    Ok(bytes)
}
fn file_hash(path: &Path) -> Result<String> {
    let mut file = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path),
        "HASH_IO",
    )?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let n = checked(file.read(&mut buffer), "HASH_IO")?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
    }
    Ok(hex::encode(digest.finalize()))
}
fn make_dir(path: &Path) -> Result<()> {
    checked(
        fs::DirBuilder::new().mode(0o700).create(path),
        "DIRECTORY_EXISTS_OR_IO",
    )
}
fn write_new(path: &Path, value: &Value) -> Result<()> {
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path),
        "EVIDENCE_IO",
    )?;
    checked(serde_json::to_writer(&mut file, value), "EVIDENCE_ENCODING")?;
    checked(file.write_all(b"\n"), "EVIDENCE_IO")?;
    checked(file.sync_all(), "EVIDENCE_IO")?;
    checked(
        File::open(path.parent().ok_or(Failure("EVIDENCE_IO"))?).and_then(|f| f.sync_all()),
        "EVIDENCE_IO",
    )
}
#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Sample {
    Warmup,
    Measured,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    sample: Sample,
    sender_config: PathBuf,
    recipient_config: PathBuf,
    request_file: PathBuf,
    deadline_seconds: u64,
    depends_on: Option<usize>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    #[serde(default)]
    timing_policy: Option<String>,
    run_directory: PathBuf,
    run_id: String,
    run_manifest_sha256: String,
    output_directory: PathBuf,
    poll_interval_ms: u64,
    max_polls_per_action: u32,
    artifact_timeout_ms: u64,
    max_exact_retries: u8,
    #[serde(default)]
    drain_seconds: Option<u64>,
    #[serde(default)]
    serial_completion_seconds: Option<u64>,
    #[serde(default)]
    initializer_proof_threads: Option<usize>,
    actions: Vec<Action>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConcurrentPlan {
    schema: String,
    #[serde(default)]
    timing_policy: Option<String>,
    #[serde(default)]
    measurement_profile: Option<String>,
    reference_plan_file: PathBuf,
    kind: String,
    measured_actions: usize,
    arrival_interval_ms: u64,
    offered_interval_ms: u64,
    drain_seconds: u64,
    artifact_poll_interval_ms: u64,
    history_poll_interval_ms: u64,
    observer_roles: usize,
    retry_rounds: u8,
    action_deadline_seconds: u64,
    preparation_deadline_seconds: u64,
    preparation_workers: usize,
    #[serde(default)]
    preparation_resources: Option<PreparationResources>,
    issuer_workers: usize,
    #[serde(default)]
    release_profile: Option<String>,
    #[serde(default)]
    capacity_gate_trace_file: Option<PathBuf>,
    #[serde(default)]
    capacity_reference_plan_file: Option<PathBuf>,
    #[serde(default)]
    capacity_concurrent_plan_file: Option<PathBuf>,
}
// This adapter accepts one owner-selected stage only. The original plans remain
// immutable; controller/finalizer closure objects are checked by their owners.
const RETAINED_STAGE_PAYMENTS: usize = 100;
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InputPin {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HistoricalPreparationClock {
    epoch: String,
    held_barrier_ns: u64,
    age_phase_started_ns: u64,
    binding: InputPin,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedBounds {
    reopen_seconds: u64,
    age_seconds: u64,
    release_seconds: u64,
    join_seconds: u64,
    driver_max_seconds: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeldAssociation {
    action_index: usize,
    slot_index: usize,
    client_state_directory: PathBuf,
    client_context: InputPin,
    retained_prepare_request: InputPin,
    original_action_request: InputPin,
    sender_config: InputPin,
    recipient_config: InputPin,
    closed_anchor_file: InputPin,
    closed_anchor: m4_age::ClosedAnchor,
    command_sha256: String,
    prepare_request_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OriginalCell {
    cell: String,
    reference_plan: InputPin,
    concurrent_plan: Option<InputPin>,
    trace: InputPin,
    observations: InputPin,
    summary: InputPin,
    producer: InputPin,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedM4Input {
    #[serde(default, deserialize_with = "observation_phase")]
    execution_phase: Option<ObservationPhase>,
    #[serde(default)]
    delivery_binding: Option<DeliveryBinding>,
    #[serde(default)]
    completed_action1: Option<CompletedAction1>,
    #[serde(default)]
    remaining_bindings: Vec<RemainingBinding>,
    #[serde(default)]
    prior_continuations: Vec<PriorContinuation>,
    schema: String,
    timing_policy: String,
    attempt_id: String,
    attempt_kind: String,
    prior_attempt_id: String,
    network_attempt_id: String,
    run_directory: PathBuf,
    run_id: String,
    manifest: InputPin,
    reference_plan: InputPin,
    concurrent_plan: InputPin,
    original_trace: InputPin,
    original_events: InputPin,
    original_scenario: InputPin,
    original_result: InputPin,
    original_finalizer_result: InputPin,
    original_root_cleanup: InputPin,
    original_root_exit: InputPin,
    original_runner_cleanup: InputPin,
    original_signed_input_closure: InputPin,
    terminal_ledger: InputPin,
    original_capacity_gate: InputPin,
    historical_runtime: InputPin,
    new_auxiliary_role: InputPin,
    source_applicability: InputPin,
    original_cells: Vec<OriginalCell>,
    original_socket_root: PathBuf,
    new_output_directory: PathBuf,
    historical_preparation_clock: HistoricalPreparationClock,
    bounds: RetainedBounds,
    stage_payment_count: usize,
    selected_action_indices: Vec<usize>,
    entries: Vec<HeldAssociation>,
}
#[derive(Deserialize, PartialEq, Eq)]
enum ObservationPhase {
    #[serde(rename = "observe_prior_action1")]
    PriorAction1,
    #[serde(rename = "deliver_prior_action1")]
    DeliverPriorAction1,
    #[serde(rename = "complete_prior1_release_remaining99")]
    CompletePrior1ReleaseRemaining99,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CompletedAction1 {
    checkpoint: InputPin,
    independent_result: InputPin,
    payment_adjudication: InputPin,
    signed_capture: InputPin,
    final_command: InputPin,
    final_recipient_inventory: InputPin,
    final_sender_inventory: InputPin,
    trace: InputPin,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RemainingBinding {
    action_index: usize,
    original_transaction_id_hex: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PriorContinuation {
    ledger: InputPin,
    root: InputPin,
    controller: Option<InputPin>,
    trace: Option<InputPin>,
    independent_result: Option<InputPin>,
}
fn slice_c(input: Option<&RetainedM4Input>) -> bool {
    input.is_some_and(|i| {
        i.execution_phase == Some(ObservationPhase::CompletePrior1ReleaseRemaining99)
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeliveryBinding {
    prior_checkpoint: InputPin,
    prior_final_command: InputPin,
    prior_signed_capture: InputPin,
}
fn observation_phase<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<ObservationPhase>, D::Error> {
    ObservationPhase::deserialize(deserializer).map(Some)
}
fn slice_c_prior_offer_count(rows: &[Value]) -> usize {
    rows.iter()
        .filter(|row| {
            row["index"]
                .as_u64()
                .is_some_and(|i| (2..=100).contains(&i))
                && row["prior_offer"].is_object()
        })
        .count()
}
fn action1_only(input: Option<&RetainedM4Input>) -> bool {
    input.is_some_and(|i| {
        matches!(
            i.execution_phase,
            Some(ObservationPhase::PriorAction1 | ObservationPhase::DeliverPriorAction1)
        )
    })
}
fn action1_delivery(input: Option<&RetainedM4Input>) -> bool {
    input.is_some_and(|i| i.execution_phase == Some(ObservationPhase::DeliverPriorAction1))
}
fn retained_stage_shape(input: &RetainedM4Input) -> bool {
    input.schema == RETAINED_M4_SCHEMA
        && (if slice_c(Some(input)) {
            input.completed_action1.is_some()
                && input.remaining_bindings.len() == 99
                && input.remaining_bindings.iter().enumerate().all(|(n, b)| {
                    b.action_index == n + 2
                        && (b.original_transaction_id_hex.len() == 64
                            && b.original_transaction_id_hex
                                .bytes()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
                })
                && input.prior_continuations.len() <= 17
        } else {
            input.completed_action1.is_none()
                && input.remaining_bindings.is_empty()
                && input.prior_continuations.is_empty()
        })
        && (input.delivery_binding.is_some() == action1_delivery(Some(input)))
        && input.timing_policy == OBSERVATION_POLICY
        && input.attempt_kind == "retained_continuation"
        && !input.attempt_id.is_empty()
        && !input.prior_attempt_id.is_empty()
        && input.attempt_id != input.prior_attempt_id
        && input.stage_payment_count == RETAINED_STAGE_PAYMENTS
        && input.selected_action_indices == (1..=RETAINED_STAGE_PAYMENTS).collect::<Vec<_>>()
        && input.entries.len() == RETAINED_STAGE_PAYMENTS
        && input
            .entries
            .iter()
            .enumerate()
            .all(|(n, e)| e.action_index == n + 1)
        && input.historical_preparation_clock.epoch == "OLD_M4_DRIVER_OFFSET_EPOCH"
        && input.historical_preparation_clock.held_barrier_ns > 0
        && input.historical_preparation_clock.held_barrier_ns
            <= input.historical_preparation_clock.age_phase_started_ns
        && input.bounds.reopen_seconds > 0
        && input.bounds.reopen_seconds <= input.bounds.driver_max_seconds
        && input.bounds.age_seconds == if action1_only(Some(input)) { 1 } else { 120 }
        && input.bounds.release_seconds >= if action1_only(Some(input)) { 1 } else { 625 }
        && input.bounds.release_seconds <= input.bounds.driver_max_seconds
        && input.bounds.join_seconds > 0
        && input.bounds.join_seconds <= 120
        && input.bounds.driver_max_seconds <= 55_534
        && (!action1_only(Some(input)) || input.bounds.driver_max_seconds <= 3600)
        && input
            .bounds
            .reopen_seconds
            .checked_add(input.bounds.age_seconds)
            .and_then(|n| n.checked_add(input.bounds.release_seconds))
            .and_then(|n| n.checked_add(input.bounds.join_seconds))
            == Some(input.bounds.driver_max_seconds)
}
fn pin_bytes(pin: &InputPin, run: &Path, bound: usize) -> Result<Vec<u8>> {
    let _ = run;
    need(
        pin.path.is_absolute()
            && checked(pin.path.canonicalize(), "RETAINED_PIN_CANONICAL")? == pin.path,
        "RETAINED_PIN_CANONICAL",
    )?;
    need(
        pin.sha256.len() == 64
            && pin
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "RETAINED_PIN_HASH",
    )?;
    let mut file = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&pin.path),
        "RETAINED_PIN_IO",
    )?;
    let metadata = checked(file.metadata(), "RETAINED_PIN_IO")?;
    need(
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o022 == 0
            && metadata.len() <= bound as u64,
        "RETAINED_PIN_BOUND",
    )?;
    let mut raw = Vec::new();
    checked(
        Read::by_ref(&mut file)
            .take(bound as u64 + 1)
            .read_to_end(&mut raw),
        "RETAINED_PIN_IO",
    )?;
    need(
        raw.len() <= bound && raw.len() as u64 == metadata.len(),
        "RETAINED_PIN_BOUND",
    )?;
    need(hash(&raw) == pin.sha256, "RETAINED_PIN_CHANGED")?;
    Ok(raw)
}
fn pin_verified(pin: &InputPin, bound: u64) -> Result<()> {
    need(
        pin.path.is_absolute()
            && checked(pin.path.canonicalize(), "RETAINED_PIN_CANONICAL")? == pin.path,
        "RETAINED_PIN_CANONICAL",
    )?;
    let metadata = checked(fs::symlink_metadata(&pin.path), "RETAINED_PIN_IO")?;
    need(
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o022 == 0
            && metadata.len() <= bound,
        "RETAINED_PIN_BOUND",
    )?;
    need(
        pin.sha256.len() == 64
            && pin
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && file_hash(&pin.path)? == pin.sha256,
        "RETAINED_PIN_CHANGED",
    )
}
// File-only validation: never construct RuntimeClient here. Its open() can
// create context.json when absent; only live charged execution uses that API.
fn original_held_transaction(row: &Value, index: usize) -> Option<&str> {
    let tx = row["tx_id_hex"].as_str()?;
    (row["index"] == index
        && row["sample"] == "measured"
        && row["constructed"] == true
        && row["offered"] == false
        && row["dispatched"] == false
        && row["status"] == "NOT_DISPATCHED"
        && ["authenticated_final", "checkpointed", "spendable"]
            .iter()
            .all(|key| row[*key] == false)
        && tx.len() == 64
        && tx
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(tx)
}
fn preserve_original_held_transaction(row: &mut Value, tx: &str) {
    row["tx_id_hex"] = json!(tx);
    row["original_retained_tx_id_hex"] = json!(tx);
    row["constructed"] = json!(true);
    row["construction_origin"] = json!("ORIGINAL_RETAINED_PROOF");
    row["new_proof_constructed"] = json!(false);
}
fn retained_prior_document(pin: &Value, bound: usize) -> Result<Value> {
    let pin: InputPin = checked(serde_json::from_value(pin.clone()), "RETAINED_PRIOR_PIN")?;
    pin_verified(&pin, bound as u64)?;
    checked(
        serde_json::from_slice(&read(&pin.path, bound)?),
        "RETAINED_PRIOR_ENCODING",
    )
}
// The sole supported already-offered shape is the demonstrated first Release
// ACK failure followed by the age-event frame failure. This is not a recovery API.
fn retained_prior_rows_match(rows: &[Value], original: &BTreeMap<usize, String>) -> bool {
    rows.len() == RETAINED_STAGE_PAYMENTS
        && rows.iter().enumerate().all(|(offset, row)| {
            let index = offset + 1;
            row["index"] == index
                && row["sample"] == "measured"
                && row["tx_id_hex"].as_str() == original.get(&index).map(String::as_str)
                && row["original_retained_tx_id_hex"] == row["tx_id_hex"]
                && row["constructed"] == true
                && row["new_proof_constructed"] == false
                && row["construction_origin"] == "ORIGINAL_RETAINED_PROOF"
                && ["authenticated_final", "checkpointed", "spendable"]
                    .iter()
                    .all(|key| row[*key] == false)
                && if index == 1 {
                    row["status"] == "UNKNOWN"
                        && row["offered"] == true
                        && row["started_ns"].as_u64().is_some()
                        && row["deadline_ns"]
                            .as_u64()
                            .zip(row["started_ns"].as_u64())
                            .is_some_and(|(end, start)| end > start)
                        && row["offsets_ns"]["request_retained"].as_u64().is_some()
                } else {
                    row["status"] == "NOT_DISPATCHED"
                        && row["offered"] == false
                        && (row["dispatched"].is_null() || row["dispatched"] == false)
                        && row["started_ns"].is_null()
                        && row["offsets_ns"]["request_retained"].is_null()
                        && row["offsets_ns"]["actual_dispatch_observed"].is_null()
                }
        })
}
fn retained_prior_stage(
    input: &RetainedM4Input,
    originals: &BTreeMap<usize, String>,
) -> Result<Value> {
    let ledger = retained_prior_document(&json!(input.terminal_ledger), 64 * MAX_PLAN)?;
    let row = ledger["attempts"].as_array().and_then(|rows| {
        rows.iter()
            .rev()
            .find(|row| row["network_attempt_id"] == input.network_attempt_id)
    });
    let Some(row) = row else {
        return Ok(Value::Null);
    };
    if row["attempt_id"] == input.network_attempt_id || row["controller_native_started"] != true {
        // Original R11 and a pre-runtime failed continuation have no new offers.
        need(
            row["driver_trace"].is_null()
                && ledger["attempts"].as_array().is_none_or(|rows| {
                    !rows.iter().any(|prior| {
                        prior["network_attempt_id"] == input.network_attempt_id
                            && prior["controller_native_started"] == true
                            && prior["driver_trace"].is_object()
                    })
                }),
            "RETAINED_PRIOR_UNSUPPORTED_NATIVE_STATE",
        )?;
        return Ok(Value::Null);
    }
    need(
        row["kind"] == "retained_continuation"
            && row["attempt_id"]
                .as_str()
                .is_some_and(|id| id != input.attempt_id)
            && row["end"].as_str().is_some()
            && row["retained_stage_payment_count"] == 100
            && row["selected_stage_population"] == 100
            && row["driver_failure_code"] == "RETAINED_TRANSACTION_CHANGED"
            && row["failure_code"] == "COMPLETE_BOUNDED_FINAL_EVENT_JOURNAL"
            && row["full_m4_status"] == "INCOMPLETE"
            && row["state_identity"]["run_directory"] == json!(input.run_directory)
            && row["state_identity"]["run_id"] == input.run_id
            && row["state_identity"]["manifest_sha256"] == input.manifest.sha256,
        "RETAINED_PRIOR_UNSUPPORTED_NATIVE_STATE",
    )?;
    let trace_pin: InputPin = checked(
        serde_json::from_value(row["driver_trace"].clone()),
        "RETAINED_PRIOR_PIN",
    )?;
    inside(&input.run_directory.join("evidence"), &trace_pin.path)?;
    need(
        trace_pin.path != input.original_trace.path,
        "RETAINED_PRIOR_TRACE_SCOPE",
    )?;
    let trace = retained_prior_document(&row["driver_trace"], 32 * MAX_PLAN)?;
    let rows = trace["observations"]
        .as_array()
        .ok_or(Failure("RETAINED_PRIOR_ROWS"))?;
    let binding = &trace["binding"];
    need(
        trace["schema"] == "cec-llwr-runtime-healthy-trace-v1"
            && trace["cell"] == "M4"
            && trace["arm"] == "B1"
            && trace["status"] == "FAIL"
            && trace["run_error"] == "RETAINED_TRANSACTION_CHANGED"
            && binding["retained_mode"] == true
            && binding["retained_stage_payments"] == 100
            && binding["selected_action_indices"] == json!(input.selected_action_indices)
            && binding["manifest_sha256"] == input.manifest.sha256
            && binding["reference_plan_sha256"] == input.reference_plan.sha256
            && binding["concurrent_plan_sha256"] == input.concurrent_plan.sha256
            && binding["original_trace"] == json!(input.original_trace)
            && binding["original_events"] == json!(input.original_events)
            && binding["clock"] == "shared-process-monotonic-offsets"
            && retained_prior_rows_match(rows, originals),
        "RETAINED_PRIOR_ROWS",
    )?;
    need(
        retained_prior_document(&row["selected_stage_population_evidence"], 32 * MAX_PLAN)?
            == trace["observations"],
        "RETAINED_PRIOR_PROJECTION",
    )?;
    let controller = retained_prior_document(&row["controller_accounting"], 32 * MAX_PLAN)?;
    let finalizer =
        retained_prior_document(&row["independent_finalizer_accounting"], 32 * MAX_PLAN)?;
    let root = retained_prior_document(&row["outer_root_exit_confirmation"], MAX_PLAN)?;
    let runner = retained_prior_document(&row["terminal_runner"], MAX_PLAN)?;
    need(
        controller["attempt_id"] == row["attempt_id"]
            && controller["manifest_sha256"] == input.manifest.sha256
            && controller["failure_code"] == "COMPLETE_BOUNDED_FINAL_EVENT_JOURNAL"
            && controller["native_started"] == true
            && controller["cleanup"] == "STOPPED_REAPED"
            && finalizer["status"] == "FAIL"
            && finalizer["failure_code"] == "NATIVE_RETAINED_CELL_BINDING"
            && root["schema"] == "cec-llwr-healthy-root-exit-v1"
            && root["exit_code"] == 1
            && root["exit_status"] == "OBSERVED"
            && root["resources_closed"] == true
            && root["root_deadline_expired"] == false
            && root["within_envelope"] == true
            && root["cleanup"]["remaining_owned"] == 0
            && root["cleanup"]["census_complete"] == true
            && root["cleanup"]["errors"] == json!([])
            && runner["schema"] == "cec-llwr-native-watchdog-receipt-v2"
            && runner["status"] == "FAIL"
            && runner["owned_remaining"] == 0
            && runner["census_complete"] == true
            && runner["phases"]
                .as_object()
                .is_some_and(|phases| phases.len() == 2)
            && ["workload", "finalization"].iter().all(|phase| {
                let p = &runner["phases"][*phase];
                p["resources_closed"] == true
                    && p["cleanup"]["remaining_owned"] == 0
                    && p["cleanup"]["census_complete"] == true
                    && p["cleanup"]["errors"] == json!([])
            }),
        "RETAINED_PRIOR_CLOSED_RECEIPTS",
    )?;
    let diagnostic = retained_prior_document(&row["diagnosis"], MAX_PLAN)?;
    let ack = &diagnostic["first_release"];
    need(
        diagnostic["status"] == "PASS_READ_ONLY_CAUSAL_DIAGNOSIS"
            && diagnostic["evidence_pins"]["trace"] == row["driver_trace"]
            && diagnostic["evidence_pins"]["original_trace"] == json!(input.original_trace)
            && ack["matched_journal_count"] == 1
            && ack["request_type"] == "release"
            && ack["response_schema"] == runtime_ipc::SCHEMA
            && ack["response_status"] == "observed"
            && ack["response_progress"] == "released"
            && ack["response_error_none"] == true
            && ack["response_transaction_id_null"] == true
            && [
                "command_matches_original_and_event",
                "request_sha_matches_event",
                "receipt_request_sha_matches_event",
                "local_request_association_equal",
                "response_command_equal",
                "journal_before_after_bytes_equal",
            ]
            .iter()
            .all(|key| ack[*key] == true),
        "RETAINED_PRIOR_ACK_RECORD",
    )?;
    let old_input_pin = &diagnostic["evidence_pins"]["typed_input"];
    let old_input = retained_prior_document(old_input_pin, 16 * MAX_PLAN)?;
    need(
        old_input["attempt_id"] == row["attempt_id"]
            && old_input["network_attempt_id"] == input.network_attempt_id
            && old_input["manifest"] == json!(input.manifest)
            && old_input["original_trace"] == json!(input.original_trace)
            && old_input["original_events"] == json!(input.original_events)
            && old_input["selected_action_indices"] == json!(input.selected_action_indices)
            && old_input["entries"].as_array().is_some_and(|entries| {
                entries.len() == input.entries.len()
                    && entries.iter().zip(&input.entries).all(|(old, new)| {
                        old["action_index"] == new.action_index
                            && old["command_sha256"] == new.command_sha256
                            && old["prepare_request_sha256"] == new.prepare_request_sha256
                            && old["retained_prepare_request"]
                                == json!(new.retained_prepare_request)
                            && old["client_context"] == json!(new.client_context)
                            && old["closed_anchor_file"] == json!(new.closed_anchor_file)
                    })
            })
            && binding["retained_input_sha256"] == old_input_pin["sha256"],
        "RETAINED_PRIOR_INPUT",
    )?;
    let events_pin = &diagnostic["evidence_pins"]["events"];
    let events_pin_typed: InputPin = checked(
        serde_json::from_value(events_pin.clone()),
        "RETAINED_PRIOR_PIN",
    )?;
    need(
        events_pin_typed.path
            == trace_pin
                .path
                .parent()
                .ok_or(Failure("RETAINED_PRIOR_EVENT_SCOPE"))?
                .join("events.jsonl"),
        "RETAINED_PRIOR_EVENT_SCOPE",
    )?;
    let bytes = read(&events_pin_typed.path, 64 * MAX_PLAN)?;
    need(
        hash(&bytes) == events_pin_typed.sha256 && bytes.ends_with(b"\n"),
        "RETAINED_PRIOR_EVENT_PIN",
    )?;
    need(
        bytes
            .split_inclusive(|b| *b == b'\n')
            .filter(|line| line.len() > MAX_EVENT_LINE)
            .count()
            <= 1,
        "RETAINED_PRIOR_EVENT_BOUND",
    )?;
    let events = bytes
        .split_inclusive(|b| *b == b'\n')
        .map(|line| {
            // Pinned legacy age event is complete but exceeds the new event cap.
            need(line.len() <= 1024 * 1024, "RETAINED_PRIOR_EVENT_BOUND")?;
            let event: Value = checked(
                serde_json::from_slice(line),
                "RETAINED_PRIOR_EVENT_ENCODING",
            )?;
            need(
                event["schema"] == "cec-llwr-runtime-event-v1"
                    && (line.len() <= MAX_EVENT_LINE
                        || event["stage"] == "m4_public_age_verified"
                            && event["detail"]["anchor_population"] == 100
                            && event["detail"]["status"] == "PASS_NATIVE_ANCESTRY_AGE_ONLY"),
                "RETAINED_PRIOR_EVENT_BOUND",
            )?;
            Ok(event)
        })
        .collect::<Result<Vec<_>>>()?;
    need(
        events.len() <= 200000
            && events
                .iter()
                .filter(|e| e["stage"] == "user_action")
                .all(|e| e["index"] == 1)
            && events
                .iter()
                .filter(|e| e["stage"] == "request_retained")
                .all(|e| e["index"] == 1),
        "RETAINED_PRIOR_OFFER_EVENTS",
    )?;
    let offered = events
        .iter()
        .filter(|e| e["index"] == 1 && e["stage"] == "user_action")
        .collect::<Vec<_>>();
    let released = events
        .iter()
        .filter(|e| e["index"] == 1 && e["stage"] == "request_retained")
        .collect::<Vec<_>>();
    need(
        offered.len() == 1
            && offered[0]["offset_ns"] == rows[0]["started_ns"]
            && released.len() == 1
            && released[0]["detail"]["command_sha256"] == input.entries[0].command_sha256
            && released[0]["offset_ns"] == rows[0]["offsets_ns"]["request_retained"]
            && released[0]["detail"]["request_sha256"]
                .as_str()
                .is_some_and(|s| s.len() == 64),
        "RETAINED_PRIOR_OFFER_EVENTS",
    )?;
    Ok(
        json!({"schema":"cec-llwr-retained-prior-offer-v1","attempt_id":row["attempt_id"],
        "trace":row["driver_trace"],"events":events_pin,"typed_input":old_input_pin,"ack_evidence":row["diagnosis"],
        "original_clock":binding["clock"],"resumed_indices":[1],"newly_offered_indices":(2..=100).collect::<Vec<_>>(),
        "prior_offers":[{"index":1,"trace":row["driver_trace"],"clock":binding["clock"],
            "started_ns":rows[0]["started_ns"],"deadline_ns":rows[0]["deadline_ns"],
            "command_sha256":released[0]["detail"]["command_sha256"],"request_sha256":released[0]["detail"]["request_sha256"]}]}),
    )
}
fn validate_retained(
    input: &RetainedM4Input,
    plan: &Plan,
    plan_path: &Path,
    concurrent_path: &Path,
    socket_root: &Path,
) -> Result<(BTreeMap<usize, Preparation>, BTreeMap<usize, String>, Value)> {
    let _ = RETAINED_M4_INPUT_SCHEMA;
    need(retained_stage_shape(input), "RETAINED_STAGE100_REQUIRED")?;
    need(
        observation(plan)
            && plan.actions.len() == 1001
            && input.run_directory == plan.run_directory
            && input.run_id == plan.run_id
            && input.manifest.path == plan.run_directory.join("manifest.json")
            && input.manifest.sha256 == plan.run_manifest_sha256
            && input.reference_plan.path == plan_path
            && input.concurrent_plan.path == concurrent_path
            && input.original_socket_root == socket_root
            && input.original_trace.path == plan.output_directory.join("trace.json")
            && input.original_events.path == plan.output_directory.join("events.jsonl")
            && input.historical_preparation_clock.binding.path == input.original_trace.path
            && input.historical_preparation_clock.binding.sha256 == input.original_trace.sha256,
        "RETAINED_ORIGINAL_BINDING",
    )?;
    let run = &plan.run_directory;
    private(run, true)?;
    need(
        checked(run.canonicalize(), "RETAINED_RUN_CANONICAL")? == *run,
        "RETAINED_RUN_CANONICAL",
    )?;
    need(
        input.new_output_directory.starts_with(run.join("evidence"))
            && input.new_output_directory != plan.output_directory
            && !input
                .new_output_directory
                .starts_with(&plan.output_directory)
            && !plan
                .output_directory
                .starts_with(&input.new_output_directory)
            && !input.new_output_directory.exists(),
        "RETAINED_NEW_OUTPUT_REQUIRED",
    )?;
    prospective_directory_inside(run, &input.new_output_directory)?;
    for pin in [
        &input.manifest,
        &input.reference_plan,
        &input.concurrent_plan,
        &input.original_scenario,
        &input.original_result,
        &input.original_finalizer_result,
        &input.original_root_cleanup,
        &input.original_root_exit,
        &input.original_runner_cleanup,
        &input.original_signed_input_closure,
        &input.terminal_ledger,
        &input.original_capacity_gate,
        &input.historical_runtime,
        &input.new_auxiliary_role,
        &input.source_applicability,
    ] {
        pin_verified(pin, 1024 * 1024 * 1024)?;
    }
    need(
        input.original_cells.len() == 9,
        "RETAINED_ORIGINAL_CELL_ROSTER",
    )?;
    let mut cell_names = BTreeSet::new();
    for cell in &input.original_cells {
        need(
            cell_names.insert(cell.cell.clone()),
            "RETAINED_ORIGINAL_CELL_DUPLICATE",
        )?;
        for pin in [
            &cell.reference_plan,
            &cell.trace,
            &cell.observations,
            &cell.summary,
        ] {
            pin_bytes(pin, run, 64 * MAX_PLAN)?;
        }
        pin_verified(&cell.producer, 1024 * 1024 * 1024)?;
        if let Some(pin) = &cell.concurrent_plan {
            pin_bytes(pin, run, MAX_PLAN)?;
        }
    }
    let trace: Value = checked(
        serde_json::from_slice(&pin_bytes(&input.original_trace, run, 32 * MAX_PLAN)?),
        "RETAINED_TRACE_ENCODING",
    )?;
    let rows = trace["observations"]
        .as_array()
        .ok_or(Failure("RETAINED_ORIGINAL_ROWS"))?;
    need(
        trace["schema"] == "cec-llwr-runtime-healthy-trace-v1"
            && trace["arm"] == "B1"
            && trace["cell"] == "M4"
            && trace["status"] == "FAIL"
            && trace["run_error"] == "M4_AGE_PUBLIC_PAGE"
            && rows.len() == 1001
            && trace["binding"]["reference_plan_sha256"] == input.reference_plan.sha256
            && trace["binding"]["concurrent_plan_sha256"] == input.concurrent_plan.sha256
            && trace["binding"]["manifest_sha256"] == input.manifest.sha256
            && rows
                .iter()
                .enumerate()
                .skip(1)
                .all(|(i, r)| original_held_transaction(r, i).is_some()),
        "RETAINED_ORIGINAL_NO_OFFERS",
    )?;
    let original_transactions = rows
        .iter()
        .enumerate()
        .skip(1)
        .map(|(index, row)| {
            (
                index,
                original_held_transaction(row, index).unwrap().to_owned(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    need(
        original_transactions
            .values()
            .collect::<BTreeSet<_>>()
            .len()
            == 1000,
        "RETAINED_ORIGINAL_TRANSACTION_DUPLICATE",
    )?;
    let selected_transactions: BTreeMap<usize, String> = original_transactions
        .into_iter()
        .filter(|(index, _)| *index <= RETAINED_STAGE_PAYMENTS)
        .collect();
    let event_bytes = pin_bytes(&input.original_events, run, 64 * MAX_PLAN)?;
    let events = event_bytes
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| {
            checked(
                serde_json::from_slice::<Value>(l),
                "RETAINED_EVENTS_ENCODING",
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let clock = &input.historical_preparation_clock;
    need(
        events
            .iter()
            .filter(|e| {
                e["stage"] == "all_genuine_proofs_held_before_offer"
                    && e["detail"]["count"] == 1000
                    && e["offset_ns"] == clock.held_barrier_ns
            })
            .count()
            == 1
            && events
                .iter()
                .filter(|e| {
                    e["stage"] == "m4_public_age_started"
                        && e["detail"]["age_phase_started_ns"] == clock.age_phase_started_ns
                })
                .count()
                == 1
            && !events.iter().any(|e| {
                e["index"].as_u64().is_some_and(|n| (1..=1000).contains(&n))
                    && matches!(
                        e["stage"].as_str(),
                        Some(
                            "user_action"
                                | "request_retained"
                                | "released"
                                | "actual_dispatch_observed"
                        )
                    )
            }),
        "RETAINED_ORIGINAL_EVENT_BARRIER",
    )?;
    let configs = plan
        .actions
        .iter()
        .flat_map(|a| [a.sender_config.clone(), a.recipient_config.clone()])
        .collect::<BTreeSet<_>>();
    let roster = configs
        .into_iter()
        .enumerate()
        .map(|(i, p)| (p, i))
        .collect::<BTreeMap<_, _>>();
    let mut preparations = BTreeMap::new();
    let (mut slots, mut commands, mut requests) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for entry in &input.entries {
        let index = entry.action_index;
        let action = &plan.actions[index];
        let state = plan
            .output_directory
            .join("clients")
            .join(entry.slot_index.to_string());
        need(
            roster.get(&action.sender_config) == Some(&entry.slot_index)
                && entry.sender_config.path == action.sender_config
                && entry.recipient_config.path == action.recipient_config
                && entry.original_action_request.path == action.request_file
                && entry.client_state_directory == state
                && entry.client_context.path == state.join("context.json")
                && entry.retained_prepare_request.path.parent() == Some(state.as_path())
                && entry.closed_anchor_file.path
                    == plan
                        .output_directory
                        .join("preparation-anchors")
                        .join(format!("{index:04}.json"))
                && slots.insert(entry.slot_index)
                && commands.insert(entry.command_sha256.clone())
                && requests.insert(entry.retained_prepare_request.path.clone()),
            "RETAINED_ASSOCIATION",
        )?;
        for pin in [
            &entry.sender_config,
            &entry.recipient_config,
            &entry.original_action_request,
        ] {
            pin_bytes(pin, run, MAX_CONFIG)?;
        }
        let context: Value = checked(
            serde_json::from_slice(&pin_bytes(&entry.client_context, run, 4096)?),
            "RETAINED_CONTEXT_ENCODING",
        )?;
        use std::os::unix::ffi::OsStrExt;
        let socket = socket_root.join(format!("w{}.sock", entry.slot_index));
        need(
            context["schema"] == "cec-wallet-runtime-client-context-v1"
                && context["socket_path_sha256_hex"] == hash(socket.as_os_str().as_bytes())
                && context["owner_uid"] == unsafe { libc::geteuid() },
            "RETAINED_CONTEXT_BINDING",
        )?;
        for pin in [
            &entry.client_context,
            &entry.retained_prepare_request,
            &entry.original_action_request,
            &entry.sender_config,
            &entry.recipient_config,
            &entry.closed_anchor_file,
        ] {
            inside(run, &pin.path)?;
            private(&pin.path, false)?;
        }
        let anchor_file: Value = checked(
            serde_json::from_slice(&pin_bytes(&entry.closed_anchor_file, run, MAX_CONFIG)?),
            "RETAINED_ANCHOR_ENCODING",
        )?;
        need(
            anchor_file["schema"] == "cec-llwr-preparation-closed-anchor-v1"
                && anchor_file["snapshot_scope"] == "PRE_STOP"
                && anchor_file["successful_stop"] == true
                && anchor_file["index"] == index
                && anchor_file["slot"] == entry.slot_index,
            "RETAINED_ANCHOR_FILE",
        )?;
        let anchor: m4_age::ClosedAnchor = checked(
            serde_json::from_value(anchor_file["anchor"].clone()),
            "RETAINED_ANCHOR_ENCODING",
        )?;
        need(
            anchor_file["snapshot_ns"] == anchor.snapshot_ns
                && anchor_file["stop_ns"] == anchor.stop_ns,
            "RETAINED_ANCHOR_FILE",
        )?;
        need(
            checked(serde_json::to_value(&anchor), "RETAINED_ANCHOR_ENCODING")?
                == checked(
                    serde_json::to_value(&entry.closed_anchor),
                    "RETAINED_ANCHOR_ENCODING",
                )?
                && anchor.index == index
                && anchor.slot_index == entry.slot_index
                && anchor.config_path == action.sender_config
                && anchor.config_sha256 == entry.sender_config.sha256
                && anchor.snapshot_ns > 0
                && anchor.stop_ns > anchor.snapshot_ns
                && anchor.stop_ns <= clock.held_barrier_ns,
            "RETAINED_ANCHOR_BINDING",
        )?;
        let record: Value = checked(
            serde_json::from_slice(&pin_bytes(
                &entry.retained_prepare_request,
                run,
                MAX_CONFIG,
            )?),
            "RETAINED_PREPARE_ENCODING",
        )?;
        let encoded = checked(
            serde_json::to_vec(&record["request"]),
            "RETAINED_PREPARE_ENCODING",
        )?;
        let request = checked(
            runtime_ipc::decode_request(&encoded),
            "RETAINED_PREPARE_TYPE",
        )?;
        let id = request
            .command
            .command_id()
            .ok_or(Failure("RETAINED_PREPARE_COMMAND"))?
            .to_owned();
        let parsed = parse_request(action)?;
        let expected = RuntimeRequest {
            schema: runtime_ipc::SCHEMA.into(),
            command: TypedRuntimeCommand::Prepare {
                command_id: id.clone(),
                address: parsed.address.clone(),
                amount: 100,
            },
        };
        let expected_hash = hash(&checked(
            serde_json::to_vec(&expected),
            "RETAINED_PREPARE_ENCODING",
        )?);
        let local = record["local_request_id"]
            .as_str()
            .ok_or(Failure("RETAINED_PREPARE_LOCAL_ID"))?
            .to_owned();
        need(
            parsed.amount == 100
                && entry.command_sha256 == hash(id.as_bytes())
                && expected_hash == entry.prepare_request_sha256
                && record["request_sha256_hex"] == expected_hash
                && record["socket_path_sha256_hex"] == context["socket_path_sha256_hex"]
                && entry.retained_prepare_request.path
                    == state.join(format!("{local}.request.json"))
                && hash(&checked(
                    serde_json::to_vec(&request),
                    "RETAINED_PREPARE_ENCODING",
                )?) == expected_hash
                && events
                    .iter()
                    .filter(|e| {
                        e["index"] == index
                            && e["stage"] == "prepare_request_retained"
                            && e["detail"]["command_sha256"] == entry.command_sha256
                            && e["detail"]["request_sha256"] == entry.prepare_request_sha256
                    })
                    .count()
                    == 1,
            "RETAINED_PREPARE_BINDING",
        )?;
        preparations.insert(
            index,
            Preparation {
                local_request_id: local,
                command_id: id,
                request_sha256: Some(entry.prepare_request_sha256.clone()),
                closed_anchor: Some(anchor),
            },
        );
    }
    let prior_stage = if slice_c(Some(input)) {
        validate_completed_action1(input, &selected_transactions)?;
        Value::Null
    } else {
        retained_prior_stage(input, &selected_transactions)?
    };
    Ok((preparations, selected_transactions, prior_stage))
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PreparationResources {
    schema: String,
    requested_cpu_threads: usize,
    effective_cpu_count: usize,
    cpu_budget: usize,
    reserved_cpu_threads: usize,
    native_helper_cpu_threads: usize,
    preparation_workers: usize,
    shared_proof_threads: usize,
    representative_subset: usize,
}
// Pre-offer preparation concurrency never enlarges the historical drain batch.
const RECIPIENT_QUERY_BATCH: usize = 4;

fn preparation_resource_shape(value: &ConcurrentPlan, cell: &str) -> bool {
    let Some(resources) = &value.preparation_resources else {
        return value.preparation_workers == 4;
    };
    let budget = resources.cpu_budget;
    matches!(cell, "M4" | "M4_CAPACITY")
        && value.preparation_deadline_seconds == (if cell == "M4" { 14400 } else { 1800 })
        && resources.schema == "cec-llwr-m4-preparation-resources-v1"
        && (4..=32).contains(&resources.requested_cpu_threads)
        && budget
            == resources
                .requested_cpu_threads
                .min(resources.effective_cpu_count)
        && (5..=32).contains(&budget)
        && resources.reserved_cpu_threads == 2
        && resources.native_helper_cpu_threads == 2
        && resources.preparation_workers == (budget - 2) / 3
        && value.preparation_workers == resources.preparation_workers
        && resources.shared_proof_threads == resources.preparation_workers
        && resources.representative_subset == 8.max(2 * resources.preparation_workers)
}
fn release_plan_shape(value: &ConcurrentPlan, cell: &str) -> bool {
    let _ = (
        RELEASE_PLAN_SCHEMA,
        RELEASE_PLAN_SCHEMA14,
        RELEASE_PLAN_SCHEMA_V3,
        RELEASE_PLAN_SCHEMA_V4,
    );
    let paths = [
        &value.capacity_gate_trace_file,
        &value.capacity_reference_plan_file,
        &value.capacity_concurrent_plan_file,
    ];
    if value.release_profile.is_none() {
        return cell != "M4_CAPACITY"
            && value.schema
                == if value.timing_policy.as_deref() == Some(OBSERVATION_POLICY) {
                    "cec-concurrent-load-plan-v6"
                } else {
                    "cec-concurrent-load-plan-v5"
                }
            && value.issuer_workers == 2
            && paths.iter().all(|p| p.is_none());
    }
    let Some((schema, workers, lane)) = value.release_profile.as_deref().and_then(release_spec)
    else {
        return false;
    };
    (value.schema == schema && value.timing_policy.is_none()
        || value.schema == RELEASE_OBSERVATION_SCHEMA
            && value.timing_policy.as_deref() == Some(OBSERVATION_POLICY)
            && value.release_profile.as_deref() == Some(RELEASE_PROFILE_V3))
        && value.issuer_workers == workers
        && matches!(cell, "M4" | "M4_CAPACITY")
        && value
            .preparation_resources
            .as_ref()
            .is_some_and(|resources| resources.effective_cpu_count >= lane)
        && value.preparation_deadline_seconds == (if cell == "M4" { 14400 } else { 1800 })
        && if cell == "M4" {
            paths.iter().all(|p| p.is_some())
        } else {
            paths.iter().all(|p| p.is_none())
        }
}

fn concurrent_shape(
    value: &ConcurrentPlan,
    reference: &Path,
    plan: &Plan,
    cell: &str,
) -> Result<()> {
    let count = match cell {
        "READINESS" => 10,
        "M4_CAPACITY" => 64,
        "M3" => 100,
        _ => 1000,
    };
    need(
        matches!(cell, "READINESS" | "M3" | "M4" | "M4_CAPACITY")
            && release_plan_shape(value, cell)
            && value.timing_policy == plan.timing_policy
            && value.reference_plan_file == reference
            && value.kind
                == if !matches!(cell, "M4" | "M4_CAPACITY") {
                    "real_wallet"
                } else {
                    "consensus_only"
                }
            && value.measured_actions == count
            && (value.measurement_profile.is_none()
                || cell == "M3"
                    && value.measurement_profile.as_deref()
                        == Some("LLWR-HEALTHY-M1M5-COMPLETION"))
            && (value.arrival_interval_ms == 250
                || cell == "M3"
                    && !observation(plan)
                    && value.measurement_profile.as_deref()
                        == Some("LLWR-HEALTHY-M1M5-COMPLETION")
                    && (250..=30000).contains(&value.arrival_interval_ms))
            && value.offered_interval_ms == count as u64 * value.arrival_interval_ms
            && value.drain_seconds == plan.drain_seconds.unwrap_or(0)
            && value.artifact_poll_interval_ms == plan.poll_interval_ms
            && value.history_poll_interval_ms == plan.poll_interval_ms
            && value.observer_roles == 2
            && value.retry_rounds == plan.max_exact_retries
            && value.action_deadline_seconds == release_seconds(plan)
            && (release_v3(plan) == (value.release_profile.as_deref() == Some(RELEASE_PROFILE_V3)))
            && (value.preparation_deadline_seconds == PREPARATION_SECONDS
                || cell == "M4" && value.preparation_deadline_seconds == 14400
                || cell == "M4_CAPACITY" && value.preparation_deadline_seconds == 1800)
            && preparation_resource_shape(value, cell),
        "CONCURRENT_REFERENCE_CHANGED",
    )
}
// A capacity claim uses actual completed retained-session cycles, including
// wallet reopen, authenticated final observation and shutdown. It is occupancy,
// not CPU time, and does not establish the 1,000-action measured outcome.
fn capacity_timely(row: &Value) -> bool {
    row["status"] == "PASS"
        && row["timely"] == true
        && row["observed_in_late_census"] != true
        && ["checkpointed", "spendable"]
            .iter()
            .all(|key| row[*key] == true)
        && row["finished_ns"]
            .as_u64()
            .zip(row["deadline_ns"].as_u64())
            .is_some_and(|(finish, deadline)| finish <= deadline)
}
fn release_feasibility(cycle: u64, completion: u64) -> Value {
    if cycle > 600_000_000_000 || completion > 600_000_000_000 {
        return Value::Null;
    }
    let mut workers = [0u64; 13];
    let mut maximum_response = 0;
    let mut last_completion = 0;
    for index in 0..1000u64 {
        let offered = index * 250_000_000;
        let worker = (0..13).min_by_key(|i| (workers[*i], *i)).unwrap();
        workers[worker] = offered.max(workers[worker]) + cycle + 6_090_738_361;
        let complete = workers[worker] + completion * 2;
        maximum_response = maximum_response.max(complete - offered);
        last_completion = last_completion.max(complete);
    }
    json!({"population":1000,"issuer_workers":13,"arrival_interval_ns":250000000,
        "maximum_control_issuer_cycle_ns":cycle,"maximum_control_offer_to_owned_ns":completion,
        "aged_suffix_surcharge_ns":6090738361u64,"recipient_margin_multiplier":2,
        "maximum_projected_response_ns":maximum_response,"last_projected_completion_ns":last_completion,
        "action_bound_ns":600000000000u64,"cutoff_bound_ns":850000000000u64,
        "fits":maximum_response<=600000000000 && last_completion<=850000000000,
        "scope":"empirical_maxima_envelope; not_1000_acceptance_or_service_time_bound"})
}
fn capacity_gate(trace: &Value) -> Value {
    let observation = &trace["release_capacity_observation"];
    let rows = trace["observations"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let controls = if rows.len() == 65 { &rows[1..] } else { &[] };
    let origin = observation["offer_started_ns"].as_u64();
    let end = origin.and_then(|n| n.checked_add(16_000_000_000));
    let held = observation["held_count"] == 64
        && observation["held_at_ns"]
            .as_u64()
            .zip(origin)
            .is_some_and(|(held, origin)| held <= origin)
        && observation["offer_count"] == 64
        && observation["arrival_interval_ms"] == 250
        && observation["offered_interval_ms"] == 16000;
    let mut queues = Vec::new();
    let mut cycles = Vec::new();
    let mut admitted = controls.len() == 64 && origin.is_some() && end.is_some();
    for row in controls {
        let times = row["started_ns"]
            .as_u64()
            .zip(row["offsets_ns"]["bounded_worker_admitted"].as_u64())
            .zip(row["offsets_ns"]["issuer_cycle_complete"].as_u64());
        match times {
            Some(((offered, start), finish)) if offered <= start && start <= finish => {
                queues.push(start - offered);
                cycles.push(finish - start);
                admitted &= origin.zip(end).is_some_and(|(origin, end)| {
                    origin <= offered && offered < end && origin <= start && start < end
                });
            }
            _ => admitted = false,
        }
    }
    let queue_max = (queues.len() == 64)
        .then(|| queues.iter().copied().max())
        .flatten();
    let cycle_total = if cycles.len() == 64 {
        cycles
            .iter()
            .try_fold(0u64, |total, cycle| total.checked_add(*cycle))
    } else {
        None
    };
    let complete = rows.len() == 65
        && rows.iter().enumerate().all(|(index, row)| {
            row["index"].as_u64() == Some(index as u64)
                && row["sample"] == if index == 0 { "warmup" } else { "measured" }
                && capacity_timely(row)
                && ["dispatched", "admitted", "authenticated_final"]
                    .iter()
                    .all(|key| row[*key] == true)
        });
    if trace["binding"]["release_profile"] == RELEASE_PROFILE_V3 {
        let offered_in_window = controls.len() == 64
            && origin.zip(end).is_some_and(|(origin, end)| {
                controls.iter().all(|row| {
                    row["started_ns"]
                        .as_u64()
                        .is_some_and(|at| origin <= at && at < end)
                })
            });
        let full_cycles = cycles.len() == 64
            && controls.iter().all(|row| {
                row["offsets_ns"]["issuer_cycle_complete"]
                    .as_u64()
                    .zip(row["deadline_ns"].as_u64())
                    .is_some_and(|(finish, deadline)| finish <= deadline)
            });
        let completions = controls
            .iter()
            .filter_map(|row| {
                row["finished_ns"]
                    .as_u64()
                    .zip(row["started_ns"].as_u64())
                    .and_then(|(end, start)| end.checked_sub(start))
            })
            .collect::<Vec<_>>();
        let forecast = if cycles.len() == 64 && completions.len() == 64 {
            release_feasibility(
                *cycles.iter().max().unwrap(),
                *completions.iter().max().unwrap(),
            )
        } else {
            Value::Null
        };
        let passed =
            held && offered_in_window && complete && full_cycles && forecast["fits"] == true;
        return json!({"schema":"cec-llwr-m4-release-capacity-gate-v3","status":if passed {"PASS"}else{"FAIL"},
            "planned_controls":64,"completed_controls":controls.iter().filter(|row|capacity_timely(row)).count(),
            "maximum_queue_wait_ns":queue_max,"issuer_cycle_count":cycles.len(),"issuer_cycle_total_ns":cycle_total,
            "mean_issuer_cycle_ns":cycle_total.map(|n|n/64),"all_held_before_offer":held,
            "all_admitted_in_offer_window":admitted,"timely_complete":complete,
            "all_offered_in_offer_window":offered_in_window,"all_issuer_cycles_within_action":full_cycles,
            "feasibility":forecast,"scope":"64_finite_full_lifecycle_controls; queue_and_mean_are_observations; not_1000_acceptance"});
    }
    let passed = held
        && admitted
        && complete
        && queue_max.is_some_and(|n| n <= 250_000_000)
        && cycle_total.is_some_and(|n| n <= 64 * 2_500_000_000);
    json!({"schema":"cec-llwr-m4-release-capacity-gate-v1","status":if passed {"PASS"} else {"FAIL"},
        "planned_controls":64,"completed_controls":controls.iter().filter(|row|capacity_timely(row)).count(),
        "maximum_queue_wait_ns":queue_max,"issuer_cycle_count":cycles.len(),"issuer_cycle_total_ns":cycle_total,
        "mean_issuer_cycle_ns":cycle_total.map(|n|n/64),"all_held_before_offer":held,
        "all_admitted_in_offer_window":admitted,"timely_complete":complete,
        "queue_bound_ns":250_000_000,"mean_cycle_bound_ns":2_500_000_000u64,
        "scope":"64_finite_prepared_controls; occupancy_not_CPU; not_1000_acceptance"})
}
fn publish_release_observation(trace: &mut Value, cell: &str, observation: &Value) {
    if matches!(cell, "M4" | "M4_CAPACITY") {
        trace["release_capacity_observation"] = observation.clone();
    }
}
fn verify_capacity_prerequisite(value: &ConcurrentPlan, main: &Plan) -> Result<()> {
    let adapter = file_hash(&checked(std::env::current_exe(), "EXECUTABLE_PATH")?)?;
    verify_capacity_prerequisite_adapter(value, main, &adapter)
}
fn verify_capacity_prerequisite_adapter(
    value: &ConcurrentPlan,
    main: &Plan,
    adapter: &str,
) -> Result<()> {
    let trace_path = value
        .capacity_gate_trace_file
        .as_ref()
        .ok_or(Failure("M4_CAPACITY_TRACE_REQUIRED"))?;
    let reference_path = value
        .capacity_reference_plan_file
        .as_ref()
        .ok_or(Failure("M4_CAPACITY_REFERENCE_REQUIRED"))?;
    let concurrent_path = value
        .capacity_concurrent_plan_file
        .as_ref()
        .ok_or(Failure("M4_CAPACITY_PLAN_REQUIRED"))?;
    let episode = main
        .output_directory
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .ok_or(Failure("M4_CAPACITY_EPISODE_PATH"))?;
    let controls = episode.join("M4_CAPACITY/plans");
    need(
        *reference_path == controls.join("reference-plan.json")
            && *concurrent_path == controls.join("concurrent-plan.json")
            && *trace_path == controls.join("trace/trace.json"),
        "M4_CAPACITY_EXACT_CONTROL_PATHS",
    )?;
    for path in [trace_path, reference_path, concurrent_path] {
        inside(&main.run_directory, path)?;
    }
    let reference_raw = read(reference_path, MAX_PLAN)?;
    let concurrent_raw = read(concurrent_path, MAX_PLAN)?;
    let control: Plan = checked(
        serde_json::from_slice(&reference_raw),
        "M4_CAPACITY_REFERENCE_ENCODING",
    )?;
    let release: ConcurrentPlan = checked(
        serde_json::from_slice(&concurrent_raw),
        "M4_CAPACITY_PLAN_ENCODING",
    )?;
    shape(&control, "M4_CAPACITY")?;
    concurrent_shape(&release, reference_path, &control, "M4_CAPACITY")?;
    need(
        release.release_profile == value.release_profile
            && release.schema == value.schema
            && release.issuer_workers == value.issuer_workers
            && control.output_directory == controls.join("trace")
            && control.run_directory == main.run_directory
            && control.run_id == main.run_id
            && control.run_manifest_sha256 == main.run_manifest_sha256
            && control.initializer_proof_threads == main.initializer_proof_threads
            && control.actions.iter().all(|control_action| {
                main.actions.iter().all(|main_action| {
                    control_action.sender_config != main_action.sender_config
                        && control_action.recipient_config != main_action.recipient_config
                        && control_action.sender_config != main_action.recipient_config
                        && control_action.recipient_config != main_action.sender_config
                })
            }),
        "M4_CAPACITY_FRESH_CONTROL_BINDING",
    )?;
    let trace: Value = checked(
        serde_json::from_slice(&read(trace_path, 128 * 1024 * 1024)?),
        "M4_CAPACITY_TRACE_ENCODING",
    )?;
    need(
        trace["schema"] == "cec-llwr-runtime-healthy-trace-v1"
            && trace["arm"] == "B1"
            && trace["cell"] == "M4_CAPACITY"
            && (trace["status"] == "PASS" || observation(main) && trace["status"] == "FAIL")
            && trace["binding"]["timing_policy"].as_str() == main.timing_policy.as_deref()
            && trace["binding"]["cell"] == "M4_CAPACITY"
            && trace["binding"]["release_profile"].as_str() == value.release_profile.as_deref()
            && trace["binding"]["reference_plan_sha256"] == hash(&reference_raw)
            && trace["binding"]["concurrent_plan_sha256"] == hash(&concurrent_raw)
            && trace["binding"]["manifest_sha256"] == main.run_manifest_sha256
            && trace["binding"]["adapter_sha256"] == adapter
            && trace["binding"]["action_seconds"] == release_seconds(&control)
            && trace["binding"]["drain_seconds"] == DRAIN_SECONDS
            && trace["binding"]["active_sender_limit"] == value.issuer_workers
            && trace["binding"]["arrival_interval_ms"] == 250
            && trace["binding"]["offered_interval_ms"] == 16000,
        "M4_CAPACITY_TRACE_BINDING",
    )?;
    let gate = capacity_gate(&trace);
    need(
        trace["release_capacity_gate"] == gate
            && if observation(main) {
                safe_control_continuation(&trace)
            } else {
                gate["status"] == "PASS"
            },
        "M4_CAPACITY_GATE_REQUIRED_BEFORE_PREPARATION",
    )
}
fn safe_control_continuation(trace: &Value) -> bool {
    if trace["binding"]["timing_policy"] != OBSERVATION_POLICY {
        return false;
    }
    if trace["genuine_failure_seen"] != false {
        return false;
    }
    let Some(end) = trace["execution_safety_end_ns"].as_u64() else {
        return false;
    };
    let Some(rows) = trace["observations"].as_array() else {
        return false;
    };
    if rows.len() != 65
        || rows.iter().enumerate().any(|(i, r)| {
            r["index"].as_u64() != Some(i as u64)
                || r["sample"] != if i == 0 { "warmup" } else { "measured" }
        })
    {
        return false;
    }
    let held = &trace["release_capacity_observation"];
    if held["held_count"] != 64
        || !held["held_at_ns"].as_u64().is_some_and(|n| {
            n > 0
                && n <= end
                && trace["finished_ns"]
                    .as_u64()
                    .is_some_and(|finish| n <= finish)
                && held["offer_started_ns"]
                    .as_u64()
                    .is_none_or(|offer| n <= offer)
        })
        || rows[1..].iter().any(|r| r["constructed"] != true)
    {
        return false;
    }
    let clean = |row: &Value| {
        row["first_genuine_error_code"].is_null()
            && row["observed_error_codes"].as_array().is_some_and(|codes| {
                codes
                    .iter()
                    .all(|code| code.as_str().is_some_and(safety_error))
            })
            && (row["error_code"].is_null() || row["error_code"].as_str().is_some_and(safety_error))
    };
    if trace["execution_status"] == "COMPLETE" {
        return trace["completion_status"] == "COMPLETE"
            && trace["run_error"].is_null()
            && rows.iter().all(|r| clean(r) && completed_row(r, end));
    }
    trace["execution_status"] == "SAFETY_LIMIT"
        && trace["completion_status"] == "INCOMPLETE"
        && trace["finished_ns"].as_u64().is_some_and(|n| n >= end)
        && (trace["run_error"].is_null() || trace["run_error"].as_str().is_some_and(safety_error))
        && rows.iter().all(|r| {
            clean(r)
                && (completed_row(r, end)
                    || matches!(r["status"].as_str(), Some("UNKNOWN" | "NOT_DISPATCHED"))
                        && r["error_code"].as_str().is_some_and(safety_error))
        })
}

#[derive(Clone, Copy)]
struct PollBudget {
    interval: Duration,
    max: u32,
}
impl PollBudget {
    fn from_plan(plan: &Plan) -> Self {
        Self {
            interval: Duration::from_millis(plan.poll_interval_ms),
            max: plan.max_polls_per_action,
        }
    }
}
// Own every thread through every fallible path. Cancellation stops queued work;
// actual in-flight proof cleanup still requires the declared outer watchdog.
struct Threads {
    cancel: Arc<AtomicBool>,
    workers: Vec<thread::JoinHandle<Result<()>>>,
}
impl Threads {
    fn new() -> Self {
        Self {
            cancel: Arc::new(AtomicBool::new(false)),
            workers: Vec::new(),
        }
    }
    fn spawn<F>(&mut self, worker: F)
    where
        F: FnOnce() -> Result<()> + Send + 'static,
    {
        let cancel = self.cancel.clone();
        self.workers.push(thread::spawn(move || {
            let result = worker();
            if result.is_err() {
                cancel.store(true, Ordering::Release);
            }
            result
        }));
    }
    fn join(&mut self) -> Result<()> {
        let mut error = None;
        while let Some(worker) = self.workers.pop() {
            match worker.join() {
                Ok(Ok(())) => (),
                Ok(Err(e)) => {
                    self.cancel.store(true, Ordering::Release);
                    error.get_or_insert(e);
                }
                Err(_) => {
                    self.cancel.store(true, Ordering::Release);
                    error.get_or_insert(Failure("OWNED_THREAD_PANIC"));
                }
            }
        }
        error.map_or(Ok(()), Err)
    }
}
impl Drop for Threads {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        let _ = self.join();
    }
}
fn poll_count(log: &Log, index: usize, kind: &str) -> Result<()> {
    let mut guard = checked(log.lock(), "JOURNAL_LOCK")?;
    let count = guard.rows[index]["query_counts"][kind]
        .as_u64()
        .unwrap_or(0);
    guard.rows[index]["query_counts"][kind] = json!(count.saturating_add(1));
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateRequest {
    address: String,
    amount: u64,
}
impl Drop for PrivateRequest {
    fn drop(&mut self) {
        self.address.zeroize();
        self.amount.zeroize();
    }
}
#[derive(Clone)]
struct Slot {
    index: usize,
    config: PathBuf,
    socket: PathBuf,
    client_state: PathBuf,
}
#[derive(Clone)]
struct Preparation {
    local_request_id: String,
    command_id: String,
    request_sha256: Option<String>,
    closed_anchor: Option<m4_age::ClosedAnchor>,
}

struct Evidence {
    directory: PathBuf,
    journal: File,
    rows: Vec<Value>,
    failed: bool,
    report_sequence: u64,
    report_refs: Vec<Value>,
    origin: Instant,
    poll: PollBudget,
    resumes: BTreeMap<usize, String>,
    capacity_observation: Value,
    execution_end: Option<Instant>,
    safety_deadline: Option<Instant>,
}
fn operational_end(log: &Log, target: Instant) -> Result<Instant> {
    Ok(checked(log.lock(), "JOURNAL_LOCK")?
        .execution_end
        .unwrap_or(target))
}
fn is_observation(log: &Log) -> Result<bool> {
    Ok(checked(log.lock(), "JOURNAL_LOCK")?.execution_end.is_some())
}
fn finite_attempts(deadline: Instant, interval: Duration) -> u32 {
    let left = deadline
        .saturating_duration_since(Instant::now())
        .as_nanos();
    u32::try_from(left / interval.as_nanos().max(1) + 1).unwrap_or(u32::MAX)
}
fn next_offer_time(
    planned: Instant,
    last: Option<Instant>,
    interval: Duration,
    observing: bool,
) -> Instant {
    if observing {
        last.map_or(planned, |at| planned.max(at + interval))
    } else {
        planned
    }
}
fn row_late(log: &Log, index: usize) -> Result<bool> {
    let guard = checked(log.lock(), "JOURNAL_LOCK")?;
    Ok(guard.rows[index]["deadline_ns"]
        .as_u64()
        .is_some_and(|end| ns(guard.origin) >= end))
}
fn offer_wait_end(due: Instant, safety_end: Instant, observing: bool) -> Instant {
    if observing { due.min(safety_end) } else { due }
}
fn completed_row(row: &Value, execution_deadline_ns: u64) -> bool {
    row["first_genuine_error_code"].is_null()
        && matches!(row["status"].as_str(), Some("PASS" | "LATE"))
        && ["authenticated_final", "checkpointed", "spendable"]
            .iter()
            .all(|k| row[*k] == true)
        && (row["completed_before_c"] == true
            && row["completion_evidence"].is_object()
            && row["index"] == 1
            && row["started_ns"].is_null()
            && row["deadline_ns"].is_null()
            && row["finished_ns"].is_null()
            || row["finished_ns"]
                .as_u64()
                .is_some_and(|n| n <= execution_deadline_ns))
}
fn safety_error(code: &str) -> bool {
    matches!(
        code,
        "EXECUTION_SAFETY_LIMIT_UNKNOWN"
            | "QUEUE_EXECUTION_SAFETY_LIMIT"
            | "EXECUTION_SAFETY_LIMIT_NOT_DISPATCHED"
    )
}
fn before_operation(log: &Log, deadline: Instant, legacy: &'static str) -> Result<()> {
    need(
        Instant::now() < deadline,
        if is_observation(log)? {
            "EXECUTION_SAFETY_LIMIT_UNKNOWN"
        } else {
            legacy
        },
    )
}
// A complete frame, including its newline, must fit the existing consumer cap.
const MAX_EVENT_LINE: usize = 256 * 1024;
fn public_age_event_detail(directory: &Path, detail: &Value) -> Result<Value> {
    need(
        detail["status"] == "PASS_NATIVE_ANCESTRY_AGE_ONLY"
            && matches!(detail["anchor_population"].as_u64(), Some(99 | 100 | 1000)),
        "M4_AGE_EVENT_BINDING",
    )?;
    // Store the complete driver receipt, including the verified helper receipt's
    // anchors/input pins and every driver clock augmentation. The full value also
    // remains in the trace; neither it nor the helper's age-evidence is truncated.
    let path = directory.join("m4-public-age-driver-receipt.json");
    let encoded = checked(serde_json::to_vec(detail), "M4_AGE_EVENT_ENCODING")?;
    need(encoded.len() < 32 * MAX_PLAN, "M4_AGE_EVENT_RECEIPT_BOUND")?;
    write_new(&path, detail)?;
    let stored = read(&path, 32 * MAX_PLAN)?;
    need(
        checked(
            serde_json::from_slice::<Value>(&stored),
            "M4_AGE_EVENT_ENCODING",
        )? == *detail,
        "M4_AGE_EVENT_RECEIPT_CHANGED",
    )?;
    let mut compact = json!({
        "schema":"cec-llwr-m4-age-journal-reference-v1",
        "full_driver_receipt":{"path":checked(fs::canonicalize(&path),"M4_AGE_EVENT_PATH")?,
            "sha256":hash(&stored)},
        "full_driver_receipt_bytes":stored.len(),
        "full_receipt_preserved_in_trace":true
    });
    for field in [
        "status",
        "anchor_population",
        "authenticated_height",
        "all_held_barrier_ns",
        "age_phase_started_ns",
        "preparation_clock_epoch",
        "new_driver_age_call_started_ns",
        "new_driver_live_held_barrier_ns",
        "new_driver_original_recheck_completed_ns",
        "new_driver_held_count",
        "new_driver_previously_released_count",
        "final_tip_observation_driver_bounds_ns",
        "age_receipt_returned_ns",
    ] {
        if let Some(value) = detail.get(field) {
            compact[field] = value.clone();
        }
    }
    Ok(compact)
}
impl Evidence {
    fn emit(&mut self, index: usize, stage: &str, detail: Value) -> Result<()> {
        let at = detail
            .get("invocation_ns")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| ns(self.origin));
        if index == usize::MAX
            && matches!(stage, "m4_public_age_verified" | "m4_public_age_refused")
        {
            self.capacity_observation["public_age"] = detail.clone();
        }
        if index == usize::MAX && stage == "all_original_proofs_rechecked_before_new_offers" {
            self.capacity_observation["original_proofs_rechecked"] = detail["count"].clone();
            self.capacity_observation["original_proofs_rechecked_at_ns"] = json!(at);
            self.capacity_observation["held_count"] = detail["held_count"].clone();
            self.capacity_observation["previously_released_count"] =
                detail["previously_released_count"].clone();
        } else if index == usize::MAX && stage == "all_genuine_proofs_held_before_offer" {
            self.capacity_observation["held_count"] = detail["count"].clone();
            self.capacity_observation["held_at_ns"] = json!(at);
        } else if index == usize::MAX && stage == "fixed_offer_window_started" {
            self.capacity_observation["offer_count"] = detail["count"].clone();
            self.capacity_observation["offer_started_ns"] = json!(at);
            self.capacity_observation["arrival_interval_ms"] =
                detail["arrival_interval_ms"].clone();
            self.capacity_observation["offered_interval_ms"] =
                detail["offered_interval_ms"].clone();
        }
        let journal_detail = if index == usize::MAX && stage == "m4_public_age_verified" {
            public_age_event_detail(&self.directory, &detail)?
        } else {
            detail.clone()
        };
        let event = json!({"schema":"cec-llwr-runtime-event-v1","index":index,
            "stage":stage,"offset_ns":at,"detail":journal_detail});
        let encoded = checked(serde_json::to_vec(&event), "JOURNAL_ENCODING")?;
        need(encoded.len() < MAX_EVENT_LINE, "JOURNAL_EVENT_LINE_BOUND")?;
        checked(self.journal.write_all(&encoded), "JOURNAL_IO")?;
        checked(self.journal.write_all(b"\n"), "JOURNAL_IO")?;
        checked(self.journal.sync_all(), "JOURNAL_IO")?;
        if let Some(row) = self.rows.get_mut(index) {
            if row["offsets_ns"][stage].is_null() {
                row["offsets_ns"][stage] = json!(at);
            }
            match stage {
                "prior_offer_observation_started" => {
                    row["resumed_observation_started_ns"] = json!(at);
                }
                "user_action" => {
                    row["started_ns"] = json!(at);
                    row["deadline_ns"] = json!(at.saturating_add(ACTION_SECONDS * 1_000_000_000));
                    row["offered"] = json!(true);
                    row["status"] = json!("PENDING");
                }
                "effective_action_deadline" => row["deadline_ns"] = detail["deadline_ns"].clone(),
                "locally_admitted" => row["local_admitted"] = json!(true),
                "actual_dispatch_observed" => {
                    row["dispatched"] = json!(true);
                    if row["offset_intervals_ns"]["first_dispatch"].is_null() {
                        row["offset_intervals_ns"]["first_dispatch"] =
                            detail["driver_offset_interval_ns"].clone();
                    }
                }
                "validator_admission_observed" => {
                    row["admitted"] = json!(true);
                    if row["offset_intervals_ns"]["admission"].is_null() {
                        row["offset_intervals_ns"]["admission"] =
                            detail["driver_offset_interval_ns"].clone();
                    }
                }
                "constructed_durable_observed" => {
                    row["constructed"] = json!(true);
                    if row["offset_intervals_ns"]["constructed_durable"].is_null() {
                        row["offset_intervals_ns"]["constructed_durable"] =
                            detail["driver_offset_interval_ns"].clone();
                    }
                }
                "proof_held" => row["constructed"] = json!(true),
                "retained_held_preflight" => {
                    row["constructed"] = json!(true);
                    row["construction_origin"] = json!("ORIGINAL_RETAINED_PROOF");
                    row["new_proof_constructed"] = json!(false);
                }
                "released" => row["constructed"] = json!(true),
                "authenticated_final_durable_observed" => {
                    row["constructed"] = json!(true);
                    row["authenticated_final"] = json!(true);
                    if row["offset_intervals_ns"]["authenticated_final"].is_null() {
                        row["offset_intervals_ns"]["authenticated_final"] =
                            detail["driver_offset_interval_ns"].clone();
                    }
                }
                "authenticated_final" => {
                    row["constructed"] = json!(true);
                    row["authenticated_final"] = json!(true);
                }
                "verified_checkpoint" | "late_verified_checkpoint" => {
                    row["checkpointed"] = json!(true)
                }
                "owned_recipient_witness" | "late_owned_recipient_witness" => {
                    if stage == "late_owned_recipient_witness" {
                        row["observed_in_late_census"] = json!(true);
                    }
                    row["spendable"] = json!(true);
                    row["finished_ns"] = json!(at);
                    if !row["prior_offer"].is_null() {
                        row["resumed_observation_finished_ns"] = json!(at);
                        row["resumed_observation_duration_ns"] =
                            row["resumed_observation_started_ns"]
                                .as_u64()
                                .map(|start| at.saturating_sub(start))
                                .map_or(Value::Null, |duration| json!(duration));
                    }
                }
                "failure" => {
                    if self.execution_end.is_some() {
                        let genuine = !detail.as_str().is_some_and(safety_error);
                        if genuine && row["first_genuine_error_code"].is_null() {
                            row["first_genuine_error_code"] = detail.clone();
                        }
                        if let Some(codes) = row["observed_error_codes"].as_array_mut() {
                            codes.push(detail.clone());
                        } else {
                            row["observed_error_codes"] = json!([detail.clone()]);
                        }
                        row["error_code"] = if row["first_genuine_error_code"].is_null() {
                            detail.clone()
                        } else {
                            row["first_genuine_error_code"].clone()
                        };
                    } else {
                        row["error_code"] = detail.clone();
                    }
                    row["status"] =
                        json!(if detail.as_str().is_some_and(|v| v.ends_with("UNKNOWN")) {
                            "UNKNOWN"
                        } else {
                            "FAIL"
                        });
                    self.failed = true;
                }
                "preparation_no_offer" => {
                    row["dispatched"] = json!(false);
                    row["offered"] = json!(false);
                    if detail == "EXECUTION_SAFETY_LIMIT_NOT_DISPATCHED" {
                        row["error_code"] = detail.clone();
                    }
                    row["preparation_outcome"] = detail;
                    if row["status"] == "NOT_RUN" {
                        row["status"] = json!("NOT_DISPATCHED");
                    }
                    self.failed = true;
                }
                "not_dispatched" => {
                    row["status"] = json!("NOT_DISPATCHED");
                    row["error_code"] = detail;
                    self.failed = true;
                }
                _ => {}
            }
        }
        Ok(())
    }
    fn response(
        &mut self,
        index: usize,
        response: &RuntimeResponse,
        delivery: Option<&TypedRuntimeCommand>,
    ) -> Result<()> {
        need(
            retained_response_role_matches(&self.rows[index], response, delivery),
            "RETAINED_TRANSACTION_CHANGED",
        )?;
        self.emit(
            index,
            "ipc_observed",
            json!({"status":response.status,"error_code":response.error_code,
            "progress":response.command_progress,
            "transaction_id_hex":response.transaction_id_hex}),
        )?;
        if let Some(tx) = &response.transaction_id_hex {
            self.rows[index]["tx_id_hex"] = json!(tx);
        }
        if matches!(response.status, ResponseStatus::Accepted) {
            self.emit(index, "locally_admitted", Value::Null)?;
        }
        if self.rows[index]["original_retained_tx_id_hex"]
            .as_str()
            .is_some()
            && matches!(delivery, Some(TypedRuntimeCommand::Release { .. }))
            && matches!(
                response.command_progress,
                Some(
                    CommandProgress::Released
                        | CommandProgress::AuthenticatedFinal
                        | CommandProgress::CheckpointIncluded
                        | CommandProgress::Spendable
                )
            )
        {
            // Nonquery ACK is delivery evidence only. Financial flags require
            // a subsequent CommandStatus reply with the exact original tx ID.
            return self.emit(
                index,
                "release_ack_observed",
                json!({"progress":response.command_progress}),
            );
        }
        match response.command_progress {
            Some(CommandProgress::ProvedHeld) => self.emit(index, "proof_held", Value::Null)?,
            Some(CommandProgress::Released) => self.emit(index, "released", Value::Null)?,
            Some(CommandProgress::AuthenticatedFinal) => {
                self.emit(index, "authenticated_final", Value::Null)?
            }
            Some(CommandProgress::CheckpointIncluded | CommandProgress::Spendable) => {
                self.emit(index, "verified_checkpoint", Value::Null)?
            }
            _ => {}
        }
        Ok(())
    }
    fn report(
        &mut self,
        slot: &Slot,
        index: usize,
        start_bounds: [u64; 2],
        report: Option<Value>,
    ) -> Result<()> {
        let Some(report) = report else {
            return self.emit(
                index,
                "report_unavailable",
                json!("actual_backend_snapshot_missing"),
            );
        };
        let sequence = self.report_sequence;
        self.report_sequence += 1;
        let name = format!("reports/{}-{sequence}.json", slot.index);
        write_new(
            &self.directory.join(&name),
            &json!({"schema":"cec-llwr-runtime-report-observation-v1",
            "slot":slot.index,"index":index,"observed_ns":ns(self.origin),
            "daemon_clock_origin_bounds_ns":start_bounds,"actual":report}),
        )?;
        self.report_refs
            .push(json!({"slot":slot.index,"index":index,"file":name}));
        Ok(())
    }
}
type Log = Arc<Mutex<Evidence>>;
fn event(log: &Log, index: usize, stage: &str, detail: Value) -> Result<()> {
    checked(log.lock(), "JOURNAL_LOCK")?.emit(index, stage, detail)
}
fn user_action(log: &Log, index: usize, started: Instant, mut detail: Value) -> Result<()> {
    let origin = checked(log.lock(), "JOURNAL_LOCK")?.origin;
    if !detail.is_object() {
        detail = json!({});
    }
    detail["invocation_ns"] =
        json!(u64::try_from(started.duration_since(origin).as_nanos()).unwrap_or(u64::MAX));
    event(log, index, "user_action", detail)
}
fn response(log: &Log, index: usize, value: &RuntimeResponse) -> Result<()> {
    checked(log.lock(), "JOURNAL_LOCK")?.response(index, value, None)
}
fn delivery_response(
    log: &Log,
    index: usize,
    value: &RuntimeResponse,
    exact: &TypedRuntimeCommand,
) -> Result<()> {
    checked(log.lock(), "JOURNAL_LOCK")?.response(index, value, Some(exact))
}
fn validate_query_response(
    log: &Log,
    index: usize,
    command: &str,
    value: &RuntimeResponse,
) -> Result<()> {
    let evidence = checked(log.lock(), "JOURNAL_LOCK")?;
    need(
        retained_query_command_matches(&evidence.rows[index], value, command),
        "RETAINED_COMMAND_CHANGED",
    )?;
    need(
        retained_response_transaction_matches(&evidence.rows[index], value),
        "RETAINED_TRANSACTION_CHANGED",
    )
}
fn query_response(log: &Log, index: usize, command: &str, value: &RuntimeResponse) -> Result<()> {
    validate_query_response(log, index, command, value)?;
    checked(log.lock(), "JOURNAL_LOCK")?.response(index, value, None)
}
fn admit(
    environment: &RuntimeEnvironment,
    slot: &Slot,
    index: usize,
    log: &Log,
    deadline: Instant,
    options: RuntimeOpenOptions,
    observed: bool,
) -> Result<(RuntimeHandle, [u64; 2])> {
    let called = Instant::now();
    let origin = checked(log.lock(), "JOURNAL_LOCK")?.origin;
    let origin_acquired = Instant::now();
    let before = called
        .duration_since(origin)
        .as_nanos()
        .try_into()
        .unwrap_or(u64::MAX);
    let trace = observed.then(|| Trace::new(origin));
    let initial = trace
        .as_ref()
        .map(|trace| trace.begin_at(Stage::InitialJournal, called));
    if let Some(trace) = &trace {
        trace
            .begin_at(Stage::JournalWait, called)
            .finish_at(origin_acquired, None);
    }
    let wait = trace.as_ref().map(|trace| trace.begin(Stage::JournalWait));
    let acquired = checked(log.lock(), "JOURNAL_LOCK");
    if let Some(span) = wait {
        span.finish(acquired.as_ref().err().map(|_| RuntimeError::Admission));
    }
    let mut journal = acquired?;
    let emit = trace
        .as_ref()
        .map(|trace| trace.begin(Stage::JournalSerializationDurability));
    let emitted = journal.emit(index, "runtime_open_started", json!({"slot":slot.index}));
    if let Some(span) = emit {
        span.finish(emitted.as_ref().err().map(|_| RuntimeError::Admission));
    }
    drop(journal);
    if let Some(span) = initial {
        span.finish(emitted.as_ref().err().map(|_| RuntimeError::Admission));
    }
    emitted?;
    let admitted = environment.start_until_observed(
        &slot.config,
        &slot.socket,
        options,
        deadline,
        trace.as_ref(),
    );
    let bounds = [before, ns(origin)];
    // This projection contains finite enums/booleans/nanoseconds only. Publishing
    // it happens after the admission bounds; no logger lock covers startup.
    if let Some(trace) = &trace {
        event(
            log,
            index,
            "runtime_admission_timing",
            checked(
                serde_json::to_value(trace.snapshot()),
                "ADMISSION_TIMING_ENCODING",
            )?,
        )?;
    }
    match admitted {
        Ok(handle) => Ok((handle, bounds)),
        Err(error) => {
            event(
                log,
                index,
                "runtime_admission_failure",
                json!({"outcome":"RUNTIME_ADMISSION_UNKNOWN","error_class":error}),
            )?;
            Err(Failure(
                if error == RuntimeError::Deadline
                    && Instant::now() >= deadline
                    && is_observation(log)?
                {
                    "EXECUTION_SAFETY_LIMIT_UNKNOWN"
                } else {
                    "RUNTIME_ADMISSION_UNKNOWN"
                },
            ))
        }
    }
}
struct Session {
    slot: Slot,
    handle: Option<RuntimeHandle>,
    bounds: [u64; 2],
    log: Log,
    index: usize,
}
impl Session {
    fn open(
        environment: &RuntimeEnvironment,
        slot: &Slot,
        index: usize,
        log: &Log,
        deadline: Instant,
    ) -> Result<Self> {
        let (handle, bounds) = admit(
            environment,
            slot,
            index,
            log,
            deadline,
            RuntimeOpenOptions {
                migrate_legacy: true,
                offline_height: None,
            },
            std::env::var_os("CEC_LLWR_ADMISSION_TIMING").is_some_and(|value| value == "1"),
        )?;
        let out = Self {
            slot: slot.clone(),
            handle: Some(handle),
            bounds,
            log: log.clone(),
            index,
        };
        let client = out.client()?;
        before_operation(log, deadline, "RUNTIME_ADMISSION_UNKNOWN")?;
        let sync = checked(client.sync(), "SYNC_REQUEST")?;
        let reply = checked(client.deliver_once(&sync), "SYNC_DELIVERY_UNKNOWN")?;
        event(
            log,
            index,
            "sync_requested",
            json!({"slot":slot.index,"status":reply.status}),
        )?;
        out.snapshot()?;
        event(
            log,
            index,
            "runtime_open_complete",
            json!({"slot":slot.index,"inclusive_ns":bounds[1]-bounds[0]}),
        )?;
        Ok(out)
    }
    fn client(&self) -> Result<RuntimeClient> {
        checked(
            RuntimeClient::open(&self.slot.socket, &self.slot.client_state),
            "CLIENT_CONTEXT",
        )
    }
    fn snapshot(&self) -> Result<()> {
        let report = self
            .handle
            .as_ref()
            .ok_or(Failure("RUNTIME_CLOSED"))?
            .report_snapshot();
        checked(self.log.lock(), "JOURNAL_LOCK")?.report(
            &self.slot,
            self.index,
            self.bounds,
            report,
        )
    }
    fn snapshot_action(
        &self,
        index: usize,
        command: &str,
        after_backend_ns: Option<u64>,
    ) -> Result<()> {
        let report = self
            .handle
            .as_ref()
            .ok_or(Failure("RUNTIME_CLOSED"))?
            .report_snapshot();
        let boundary = match (&report, after_backend_ns) {
            (None, _) => Err(Failure("BACKEND_REPORT_UNAVAILABLE")),
            (_, None) => Err(Failure("INITIAL_BACKEND_BOUNDARY_UNAVAILABLE")),
            (Some(report), Some(cutoff)) => {
                correlated_stages(report, command).map(|(intent, stages)| (intent, stages, cutoff))
            }
        };
        match boundary {
            Err(reason) => event(
                &self.log,
                index,
                "backend_stage_boundary_unknown",
                json!(reason.0),
            )?,
            Ok((intent, stages, cutoff)) => {
                for stage in stages {
                    if stage["id_hex"].as_str() != Some(intent) {
                        continue;
                    }
                    let Some(at) = stage["offset_ns"].as_u64() else {
                        continue;
                    };
                    if at <= cutoff {
                        continue;
                    }
                    let Some(phase) = stage["phase"].as_str() else {
                        continue;
                    };
                    let name = match phase {
                        "outbox_durable" => Some("constructed_durable_observed"),
                        "network_submit_invoked" => Some("actual_dispatch_observed"),
                        "validator_reported_admission" => Some("validator_admission_observed"),
                        "authenticated_final_durable" => {
                            Some("authenticated_final_durable_observed")
                        }
                        _ => None,
                    };
                    if let Some(name) = name {
                        event(
                            &self.log,
                            index,
                            name,
                            json!({"backend_phase":phase,"backend_offset_ns":at,
                            "command_sha256":hash(command.as_bytes()),"actor_intent_sha256":hash(intent.as_bytes()),
                            "driver_offset_interval_ns":[self.bounds[0].saturating_add(at),self.bounds[1].saturating_add(at)],
                            "clock_uncertainty":"exact backend clock origin was not exported"}),
                        )?;
                    }
                }
            }
        }
        checked(self.log.lock(), "JOURNAL_LOCK")?.report(&self.slot, index, self.bounds, report)
    }
    fn stop(mut self) -> Result<()> {
        self.snapshot()?;
        let stats = checked(
            self.handle
                .take()
                .ok_or(Failure("RUNTIME_CLOSED"))?
                .shutdown(),
            "RUNTIME_SHUTDOWN_UNKNOWN",
        )?;
        event(
            &self.log,
            self.index,
            "runtime_stopped",
            json!({"slot":self.slot.index,"actor":stats}),
        )
    }
    fn stop_with_terminal_snapshot(mut self) -> Result<()> {
        let (stats, report) = checked(
            self.handle
                .take()
                .ok_or(Failure("RUNTIME_CLOSED"))?
                .shutdown_with_snapshot(),
            "RUNTIME_SHUTDOWN_UNKNOWN",
        )?;
        need(report.is_some(), "DELIVERY_TERMINAL_REPORT_REQUIRED")?;
        {
            let mut state = checked(self.log.lock(), "JOURNAL_LOCK")?;
            state.report(&self.slot, self.index, self.bounds, report)?;
            state
                .report_refs
                .last_mut()
                .ok_or(Failure("DELIVERY_TERMINAL_REPORT_REQUIRED"))?["post_shutdown"] =
                json!(true);
        }
        event(
            &self.log,
            self.index,
            "runtime_stopped",
            json!({"slot":self.slot.index,"actor":stats,
            "backend_post_shutdown":true}),
        )
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        if self.handle.is_some() {
            let _ = self.snapshot();
            let _ = event(
                &self.log,
                self.index,
                "implicit_shutdown_unknown",
                json!(
                    "actor cancellation retains original intent/outbox/locks; native worker cleanup may block"
                ),
            );
            // The owned actual RuntimeHandle/RuntimeActor destructor joins its
            // workers and retains durable obligations. No state/lock reset here.
        }
    }
}
fn correlated_stages<'a>(report: &'a Value, command: &str) -> Result<(&'a str, &'a Vec<Value>)> {
    let stages = report["stages"]
        .as_array()
        .ok_or(Failure("BACKEND_STAGES_UNAVAILABLE"))?;
    let mut intended = None;
    for stage in stages {
        if stage["local_command_id_hex"].as_str() != Some(command) {
            continue;
        }
        let id = stage["id_hex"]
            .as_str()
            .ok_or(Failure("ACTOR_INTENT_CORRELATION_MALFORMED"))?;
        need(
            id.len() == 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "ACTOR_INTENT_CORRELATION_MALFORMED",
        )?;
        if let Some(old) = intended {
            need(old == id, "ACTOR_INTENT_CORRELATION_AMBIGUOUS")?;
        }
        intended = Some(id);
    }
    Ok((
        intended.ok_or(Failure("ACTOR_INTENT_CORRELATION_UNAVAILABLE"))?,
        stages,
    ))
}
fn retry_delivery(
    client: &RuntimeClient,
    retained: &RetainedCommand,
    exact: TypedRuntimeCommand,
    retries: u8,
    log: &Log,
    index: usize,
    deadline: Instant,
) -> Result<RuntimeResponse> {
    before_operation(log, deadline, "DELIVERY_DEADLINE_UNKNOWN")?;
    let mut budget = checked(log.lock(), "JOURNAL_LOCK")?.poll;
    if is_observation(log)? {
        budget.max = finite_attempts(deadline, budget.interval);
    }
    let mut reply = checked(client.deliver_once(retained), "IPC_DELIVERY_UNKNOWN")?;
    delivery_response(log, index, &reply, &exact)?;
    for attempt in 0..retries {
        if !matches!(
            reply.status,
            ResponseStatus::Deferred | ResponseStatus::Unknown
        ) {
            break;
        }
        // New delivery journal, IDENTICAL request/command ID. No replacement
        // payment/proof/reservation is authorized by the transport retry.
        let left = deadline
            .checked_duration_since(Instant::now())
            .ok_or(Failure(if is_observation(log)? {
                "EXECUTION_SAFETY_LIMIT_UNKNOWN"
            } else {
                "DELIVERY_DEADLINE_UNKNOWN"
            }))?;
        thread::sleep(left.min(budget.interval));
        before_operation(log, deadline, "DELIVERY_DEADLINE_UNKNOWN")?;
        let same = checked(client.retain(exact.clone()), "EXACT_RETRY_JOURNAL")?;
        need(
            same.request_sha256_hex() == retained.request_sha256_hex(),
            "EXACT_RETRY_CHANGED",
        )?;
        event(
            log,
            index,
            "exact_request_retry",
            json!({"attempt":attempt+1}),
        )?;
        reply = checked(client.deliver_once(&same), "IPC_DELIVERY_UNKNOWN")?;
        delivery_response(log, index, &reply, &exact)?;
    }
    need(
        !matches!(reply.status, ResponseStatus::Refused),
        "RUNTIME_REFUSED",
    )?;
    Ok(reply)
}
fn progress(
    client: &RuntimeClient,
    id: &str,
    deadline: Instant,
    held: bool,
    log: &Log,
    index: usize,
) -> Result<String> {
    let mut budget = checked(log.lock(), "JOURNAL_LOCK")?.poll;
    if is_observation(log)? {
        budget.max = finite_attempts(deadline, budget.interval);
    } else if held || checked(log.lock(), "JOURNAL_LOCK")?.rows[index]["sample"] == "warmup" {
        budget.max = budget.max.min(300);
    }
    let mut attempts = 0;
    let mut last = String::new();
    let mut tx = None;
    while Instant::now() < deadline && attempts < budget.max {
        attempts += 1;
        poll_count(
            log,
            index,
            if held {
                "preparation_status"
            } else {
                "action_status"
            },
        )?;
        match client.command_status(id) {
            Ok(reply) => {
                // Association validation applies to EVERY reply, including a
                // response whose emitted status/progress/tx signature repeats.
                validate_query_response(log, index, id, &reply)?;
                if checked(log.lock(), "JOURNAL_LOCK")?.rows[index]["remaining_original_scope"]
                    == true
                {
                    checked(log.lock(), "JOURNAL_LOCK")?.rows[index]["exact_sender_command_status"] =
                        checked(serde_json::to_value(&reply), "C_COMMAND_STATUS_CODEC")?;
                }
                let signature = hash(&checked(
                    serde_json::to_vec(&json!({"status":reply.status,
                    "progress":reply.command_progress,"tx":reply.transaction_id_hex})),
                    "IPC_ENCODING",
                )?);
                if signature != last {
                    query_response(log, index, id, &reply)?;
                    last = signature;
                }
                if let Some(id) = reply.transaction_id_hex {
                    tx = Some(id);
                }
                need(
                    !matches!(reply.status, ResponseStatus::Refused),
                    "RUNTIME_REFUSED",
                )?;
                if Instant::now() >= deadline {
                    return Err(Failure(if is_observation(log)? {
                        "EXECUTION_SAFETY_LIMIT_UNKNOWN"
                    } else if held {
                        "PREPARATION_DEADLINE_UNKNOWN"
                    } else {
                        "ACTION_DEADLINE_UNKNOWN"
                    }));
                }
                if held && matches!(reply.command_progress, Some(CommandProgress::ProvedHeld)) {
                    return tx.ok_or(Failure("HELD_TX_ID_MISSING"));
                }
                let selected = checked(log.lock(), "JOURNAL_LOCK")?.rows[index]["remaining_original_scope"]
                    == true;
                if !held
                    && (matches!(
                        reply.command_progress,
                        Some(CommandProgress::CheckpointIncluded | CommandProgress::Spendable)
                    ) || !selected
                        && matches!(
                            reply.command_progress,
                            Some(CommandProgress::AuthenticatedFinal)
                        ))
                {
                    return tx.ok_or(Failure("FINAL_TX_ID_MISSING"));
                }
            }
            Err(_) => event(
                log,
                index,
                "query_unknown",
                json!("query_original_id_no_replacement"),
            )?,
        }
        if let Some(left) = deadline.checked_duration_since(Instant::now()) {
            thread::sleep(left.min(budget.interval));
        }
    }
    Err(Failure(if is_observation(log)? {
        "EXECUTION_SAFETY_LIMIT_UNKNOWN"
    } else if held {
        "PREPARATION_DEADLINE_UNKNOWN"
    } else {
        "ACTION_DEADLINE_UNKNOWN"
    }))
}
fn recipient_query(
    session: &Session,
    tx: &str,
    log: &Log,
    index: usize,
    late: bool,
    cutoff: Instant,
) -> Result<bool> {
    if Instant::now() >= cutoff {
        return Ok(false);
    }
    if late {
        let mut guard = checked(log.lock(), "JOURNAL_LOCK")?;
        if guard.rows[index]["timed_status_before_drain"].is_null() {
            guard.rows[index]["timed_status_before_drain"] = guard.rows[index]["status"].clone();
        }
    }
    poll_count(
        log,
        index,
        if late {
            "late_recipient"
        } else {
            "timely_recipient"
        },
    )?;
    let payload = match session.client()?.received_spendability(tx) {
        Ok(payload) => payload,
        Err(error) => {
            let code = error.to_string();
            let mut guard = checked(log.lock(), "JOURNAL_LOCK")?;
            let counts = &mut guard.rows[index]["recipient_query_error_counts"];
            let total = counts[&code].as_u64().unwrap_or(0);
            counts[&code] = json!(total.saturating_add(1));
            // Persist first occurrence of each fixed error class. Repeated
            // deferrals are counted, without flooding the fixed offer scheduler.
            if total == 0 {
                guard.emit(index, "recipient_query_error", json!(code))?;
            }
            return Ok(false);
        }
    };
    observe_recipient_payload(&payload, log, index, late, cutoff)
}
fn observe_recipient_payload(
    payload: &cec_wallet::runtime_ipc::ReceivedSpendabilityPayload,
    log: &Log,
    index: usize,
    late: bool,
    cutoff: Instant,
) -> Result<bool> {
    if Instant::now() >= cutoff {
        event(
            log,
            index,
            "post_cutoff_recipient_data",
            json!({"included":payload.included,
            "owned_output_count":payload.owned_output_count,"witness_verified_output_count":payload.witness_verified_output_count,
            "verified_height":payload.verified_height,"private_scan_height":payload.private_scan_height,
            "completion_class":"UNKNOWN_after_cutoff_no_in_window_success"}),
        )?;
        return Ok(false);
    }
    let late = late || is_observation(log)? && row_late(log, index)?;
    if late {
        let mut guard = checked(log.lock(), "JOURNAL_LOCK")?;
        if guard.rows[index]["timed_status_before_drain"].is_null() {
            guard.rows[index]["timed_status_before_drain"] = guard.rows[index]["status"].clone();
        }
    }
    if payload.included {
        event(
            log,
            index,
            if late {
                "late_verified_checkpoint"
            } else {
                "verified_checkpoint"
            },
            json!({"height":payload.verified_height}),
        )?;
    }
    if payload.included
        && payload.owned_output_count > 0
        && payload.witness_verified_output_count == payload.owned_output_count
        && payload.private_scan_height == payload.verified_height
    {
        event(
            log,
            index,
            if late {
                "late_owned_recipient_witness"
            } else {
                "owned_recipient_witness"
            },
            json!({"owned_outputs":payload.owned_output_count,
            "witness_verified_outputs":payload.witness_verified_output_count,"height":payload.verified_height}),
        )?;
        return Ok(true);
    }
    Ok(false)
}
fn await_recipient(
    session: &Session,
    tx: &str,
    deadline: Instant,
    log: &Log,
    index: usize,
) -> Result<()> {
    let mut budget = checked(log.lock(), "JOURNAL_LOCK")?.poll;
    if is_observation(log)? {
        budget.max = finite_attempts(deadline, budget.interval);
    }
    let mut attempts = 0;
    while Instant::now() < deadline && attempts < budget.max {
        attempts += 1;
        if recipient_query(
            session,
            tx,
            log,
            index,
            is_observation(log)? && row_late(log, index)?,
            deadline,
        )? {
            session.snapshot()?;
            return Ok(());
        }
        if let Some(left) = deadline.checked_duration_since(Instant::now()) {
            thread::sleep(left.min(budget.interval));
        }
    }
    Err(Failure(if is_observation(log)? {
        "EXECUTION_SAFETY_LIMIT_UNKNOWN"
    } else {
        "RECIPIENT_WITNESS_DEADLINE_UNKNOWN"
    }))
}
fn parse_request(action: &Action) -> Result<PrivateRequest> {
    checked(
        serde_json::from_slice(&Zeroizing::new(read(&action.request_file, 4096)?)),
        "REQUEST_ENCODING",
    )
}
fn prepare(
    environment: &RuntimeEnvironment,
    slot: &Slot,
    action: &Action,
    index: usize,
    log: &Log,
    retries: u8,
    deadline: Instant,
    capture_age: bool,
) -> Result<Preparation> {
    let session = Session::open(environment, slot, index, log, deadline)?;
    let client = session.client()?;
    let request = parse_request(action)?;
    before_operation(log, deadline, "PREPARATION_DEADLINE_UNKNOWN")?;
    let retained = checked(
        client.prepare_send(request.address.clone(), request.amount),
        "PREPARE_REQUEST",
    )?;
    let id = retained
        .command_id()
        .ok_or(Failure("COMMAND_ID_MISSING"))?
        .to_owned();
    event(
        log,
        index,
        "prepare_request_retained",
        json!({"command_sha256":hash(id.as_bytes()),
        "request_sha256":retained.request_sha256_hex()}),
    )?;
    retry_delivery(
        &client,
        &retained,
        TypedRuntimeCommand::Prepare {
            command_id: id.clone(),
            address: request.address.clone(),
            amount: request.amount,
        },
        retries,
        log,
        index,
        deadline,
    )?;
    progress(&client, &id, deadline, true, log, index)?;
    // The snapshot precedes stop; successful shutdown only binds subsequent
    // monotone same-wallet work. Never label this a post-stop public view.
    let snapshot_ns = ns(checked(log.lock(), "JOURNAL_LOCK")?.origin);
    let report = capture_age
        .then(|| {
            session
                .handle
                .as_ref()
                .and_then(|handle| handle.report_snapshot())
        })
        .flatten();
    session.stop()?;
    let stop_ns = ns(checked(log.lock(), "JOURNAL_LOCK")?.origin);
    let closed_anchor = report.as_ref().and_then(|report| {
        let anchor = &report["selected_native_anchor"];
        Some(m4_age::ClosedAnchor {
            index,
            slot_index: slot.index,
            config_path: slot.config.clone(),
            config_sha256: file_hash(&slot.config).ok()?,
            snapshot_ns,
            stop_ns,
            height: anchor["height"].as_u64()?,
            block_hash_hex: anchor["block_hash_hex"].as_str()?.to_owned(),
            genesis_hash_hex: anchor["genesis_hash_hex"].as_str()?.to_owned(),
            public_record_hash_hex: anchor["public_record_hash_hex"].as_str()?.to_owned(),
        })
    });
    if capture_age {
        let directory = checked(log.lock(), "JOURNAL_LOCK")?
            .directory
            .join("preparation-anchors");
        write_new(
            &directory.join(format!("{index:04}.json")),
            &json!({"schema":"cec-llwr-preparation-closed-anchor-v1", "snapshot_scope":"PRE_STOP", "successful_stop":true, "index":index,"slot":slot.index, "snapshot_ns":snapshot_ns,"stop_ns":stop_ns,"anchor":closed_anchor.as_ref().map(|a|serde_json::to_value(a).ok()).flatten()}),
        )?;
    }
    Ok(Preparation {
        local_request_id: retained.local_request_id().into(),
        command_id: id,
        request_sha256: Some(retained.request_sha256_hex().into()),
        closed_anchor,
    })
}
fn verify_held_age(
    plan: &Plan,
    slots: &BTreeMap<PathBuf, Slot>,
    prepared: &BTreeMap<usize, Preparation>,
    log: &Log,
    preparation_deadline: Instant,
    retained: Option<&RetainedM4Input>,
    output_directory: &Path,
) -> Result<Value> {
    let origin = checked(log.lock(), "JOURNAL_LOCK")?.origin;
    let resumed =
        slice_c(retained) || !checked(log.lock(), "JOURNAL_LOCK")?.rows[1]["prior_offer"].is_null();
    let barrier = checked(log.lock(), "JOURNAL_LOCK")?.capacity_observation[if resumed {
        "original_proofs_rechecked_at_ns"
    } else {
        "held_at_ns"
    }]
    .as_u64()
    .ok_or(Failure("M4_AGE_ALL_HELD_BARRIER"))?;
    let phase_started = ns(origin);
    let (historical_barrier, historical_age_start) = retained
        .map(|r| {
            (
                r.historical_preparation_clock.held_barrier_ns,
                r.historical_preparation_clock.age_phase_started_ns,
            )
        })
        .unwrap_or((barrier, phase_started));
    let deadline = (Instant::now() + Duration::from_secs(120)).min(preparation_deadline);
    let age_counts = checked(log.lock(), "JOURNAL_LOCK")?
        .capacity_observation
        .clone();
    event(
        log,
        usize::MAX,
        "m4_public_age_started",
        json!({"original_recheck_completed_ns":barrier,"age_phase_started_ns":phase_started,
            "held_count":if slice_c(retained) {age_counts["held_count"].clone()} else {json!(prepared.len()-usize::from(resumed))},
            "previously_released_count":if slice_c(retained) {age_counts["previously_released_count"].clone()} else {json!(usize::from(resumed))},
            "completed_before_c_count":usize::from(slice_c(retained)),"selected_original_proofs":prepared.len()-usize::from(slice_c(retained)),"new_offered_count":0,"maximum_phase_seconds":120,
            "scope":"extra_preparation_observation; native_header_age_only"}),
    )?;
    let anchors = ((if slice_c(retained) { 2 } else { 1 })
        ..=retained.map_or(1000, |r| r.stage_payment_count))
        .map(|index| {
            let anchor = prepared
                .get(&index)
                .and_then(|p| p.closed_anchor.clone())
                .ok_or(Failure("M4_AGE_CLOSED_ANCHOR_MISSING"))?;
            let slot = &slots[&plan.actions[index].sender_config];
            need(
                anchor.index == index
                    && anchor.slot_index == slot.index
                    && anchor.config_path == slot.config
                    && anchor.stop_ns <= historical_barrier,
                "M4_AGE_CLOSED_ANCHOR_BINDING",
            )?;
            Ok(anchor)
        })
        .collect::<Result<Vec<_>>>()?;
    let manifest_raw = read(&plan.run_directory.join("manifest.json"), MAX_PLAN)?;
    need(
        hash(&manifest_raw) == plan.run_manifest_sha256,
        "M4_AGE_MANIFEST_CHANGED",
    )?;
    let manifest: Value = checked(
        serde_json::from_slice(&manifest_raw),
        "M4_AGE_MANIFEST_ENCODING",
    )?;
    let generated_raw = read(&plan.run_directory.join("generated-public.json"), MAX_PLAN)?;
    need(
        manifest["immutable_files_sha256"]["generated-public.json"] == hash(&generated_raw),
        "M4_AGE_APPLICATION_CONTEXT_PIN",
    )?;
    let generated: Value = checked(
        serde_json::from_slice(&generated_raw),
        "M4_AGE_APPLICATION_CONTEXT_ENCODING",
    )?;
    let config: Value = checked(
        serde_json::from_slice(&read(&plan.actions[1].sender_config, 65536)?),
        "M4_AGE_CONFIG_ENCODING",
    )?;
    let text = |value: &Value| {
        value
            .as_str()
            .map(str::to_owned)
            .ok_or(Failure("M4_AGE_PUBLIC_CONFIGURATION"))
    };
    let api = text(&config["api_address"])?;
    need(
        manifest["validators"][0]["api_address"] == api,
        "M4_AGE_API_RUN_BINDING",
    )?;
    let mut input = m4_age::Inputs {
        run_directory: plan.run_directory.clone(),
        run_id: plan.run_id.clone(),
        manifest_sha256: plan.run_manifest_sha256.clone(),
        helper: plan
            .run_directory
            .join(text(&manifest["binaries"]["helper"]["file"])?),
        helper_sha256: text(&manifest["binaries"]["helper"]["sha256"])?,
        engine_genesis: plan.run_directory.join("engine-genesis.json"),
        engine_genesis_sha256: text(&manifest["engine_genesis_sha256"])?,
        chain_id: text(&generated["chain_id"])?,
        api_address: checked(api.parse(), "M4_AGE_API_ADDRESS")?,
        output_directory: output_directory.join("public-age"),
        application_genesis_hash_hex: text(&generated["genesis_hash_hex"])?,
        all_held_barrier_ns: historical_barrier,
        age_phase_started_ns: historical_age_start,
        timing_policy: plan.timing_policy.clone(),
    };
    let output_root = input.output_directory.clone();
    make_dir(&output_root)?;
    for attempt in 1..=3 {
        input.output_directory = output_root.join(format!("attempt-{attempt:02}"));
        let attempt_started_ns = ns(origin);
        let verified = if retained.is_some() {
            m4_age::verify_selected(
                &input,
                &anchors,
                deadline,
                if slice_c(retained) {
                    99
                } else {
                    RETAINED_STAGE_PAYMENTS
                },
            )
        } else {
            m4_age::verify(&input, &anchors, deadline)
        };
        match verified {
            Ok(mut receipt) => {
                let observed_elapsed = receipt["final_tip_observation"]["started_elapsed_ns"]
                    .as_str()
                    .and_then(|v| v.parse::<u64>().ok())
                    .ok_or(Failure("M4_AGE_FINAL_OBSERVATION_CLOCK"))?;
                receipt["final_tip_observation_driver_bounds_ns"] = json!([
                    attempt_started_ns
                        .checked_add(observed_elapsed)
                        .ok_or(Failure("M4_AGE_FINAL_OBSERVATION_CLOCK"))?,
                    ns(origin)
                ]);
                receipt["attempt_count"] = json!(attempt);
                if retained.is_some() {
                    receipt["preparation_clock_epoch"] = json!("OLD_M4_DRIVER_OFFSET_EPOCH");
                    receipt["new_driver_age_call_started_ns"] = json!(phase_started);
                    if resumed {
                        receipt["new_driver_original_recheck_completed_ns"] = json!(barrier);
                        receipt["new_driver_held_count"] = checked(log.lock(), "JOURNAL_LOCK")?
                            .capacity_observation["held_count"]
                            .clone();
                        receipt["new_driver_previously_released_count"] = checked(
                            log.lock(),
                            "JOURNAL_LOCK",
                        )?
                        .capacity_observation["previously_released_count"]
                            .clone();
                    } else {
                        receipt["new_driver_live_held_barrier_ns"] = json!(barrier);
                    }
                }
                receipt["total_preparation_observation_ns"] =
                    json!(ns(origin).saturating_sub(phase_started));
                return Ok(receipt);
            }
            Err(error) => {
                event(
                    log,
                    usize::MAX,
                    "m4_public_age_attempt_refused",
                    json!({"attempt":attempt,"failure_code":error,"original_deadline_unchanged":true}),
                )?;
                if error != "M4_AGE_TIP_ADVANCED"
                    || attempt == 3
                    || deadline
                        .checked_duration_since(Instant::now())
                        .is_none_or(|left| left <= Duration::from_secs(15))
                {
                    return Err(Failure(error));
                }
            }
        }
    }
    Err(Failure("M4_AGE_ATTEMPT_BOUND"))
}
// Observation readiness is checked in the small control population as well as
// the main population. This presence check is not native ancestry authentication.
fn require_preparation_closed_anchors(
    prepared: &BTreeMap<usize, Preparation>,
    count: usize,
    log: &Log,
) -> Result<()> {
    if (1..=count).any(|index| {
        prepared
            .get(&index)
            .and_then(|p| p.closed_anchor.as_ref())
            .is_none()
    }) {
        let error = Failure("M4_AGE_CLOSED_ANCHOR_MISSING");
        record_age_refusal(log, count, error)?;
        return Err(error);
    }
    Ok(())
}
fn record_age_refusal(log: &Log, count: usize, error: Failure) -> Result<()> {
    event(
        log,
        usize::MAX,
        "m4_public_age_refused",
        json!({"status":"REFUSED","held_count":count,"offered_count":0,"failure_code":error.0,"preparation":"COMPLETE_HELD_NOT_OFFERED"}),
    )?;
    for index in 1..=count {
        event(
            log,
            index,
            "preparation_no_offer",
            json!("PUBLIC_AGE_REFUSED_COMPLETE_HELD_NO_OFFER"),
        )?;
    }
    Ok(())
}
fn exact_held_response(response: &RuntimeResponse, command_id: &str) -> bool {
    response.command_id.as_deref() == Some(command_id)
        && matches!(response.command_progress, Some(CommandProgress::ProvedHeld))
        && matches!(
            response.status,
            ResponseStatus::Accepted | ResponseStatus::Observed
        )
        && response.error_code.is_none()
}
fn retained_response_transaction_matches(row: &Value, response: &RuntimeResponse) -> bool {
    let Some(expected) = row["original_retained_tx_id_hex"].as_str() else {
        return true;
    };
    match response.transaction_id_hex.as_deref() {
        Some(actual) => actual == expected,
        None => !matches!(
            response.command_progress,
            Some(
                CommandProgress::ProvedHeld
                    | CommandProgress::Released
                    | CommandProgress::AuthenticatedFinal
                    | CommandProgress::CheckpointIncluded
                    | CommandProgress::Spendable
            )
        ),
    }
}
// Runtime IPC exposes the public transaction ID only to CommandStatus queries.
// Retained release acknowledgments must bind their typed request/command instead.
fn retained_response_role_matches(
    row: &Value,
    response: &RuntimeResponse,
    delivery: Option<&TypedRuntimeCommand>,
) -> bool {
    if row["original_retained_tx_id_hex"].as_str().is_some() {
        if let Some(TypedRuntimeCommand::Release { command_id }) = delivery {
            if response.transaction_id_hex.is_some()
                || row["original_retained_command_sha256"]
                    .as_str()
                    .is_some_and(|expected| hash(command_id.as_bytes()) != expected)
                || response
                    .command_id
                    .as_deref()
                    .is_some_and(|seen| seen != command_id.as_str())
            {
                return false;
            }
            // Scan-active Release returns deferred() with neither command nor
            // progress. An unavailable transport may likewise return Unknown.
            // These are retryable gaps, never positive payment observations.
            if matches!(
                response.status,
                ResponseStatus::Deferred | ResponseStatus::Unknown
            ) && response.command_progress.is_none()
            {
                return true;
            }
            if response.command_id.as_deref() == Some(command_id.as_str())
                && matches!(response.status, ResponseStatus::Observed)
                && matches!(
                    response.command_progress,
                    Some(
                        CommandProgress::Released
                            | CommandProgress::AuthenticatedFinal
                            | CommandProgress::CheckpointIncluded
                            | CommandProgress::Spendable
                    )
                )
                && response.error_code.is_none()
            {
                return true;
            }
        }
    }
    retained_response_transaction_matches(row, response)
}
fn retained_query_command_matches(row: &Value, response: &RuntimeResponse, command: &str) -> bool {
    if row["original_retained_tx_id_hex"].as_str().is_none() {
        return true;
    }
    match response.command_id.as_deref() {
        Some(seen) => seen == command,
        None => {
            matches!(
                response.status,
                ResponseStatus::Deferred | ResponseStatus::Unknown
            ) && response.command_progress.is_none()
                && response.transaction_id_hex.is_none()
        }
    }
}
fn exact_retained_held_response(response: &RuntimeResponse, command_id: &str, tx: &str) -> bool {
    exact_held_response(response, command_id) && response.transaction_id_hex.as_deref() == Some(tx)
}
fn retained_no_progress_gap(response: &RuntimeResponse, command: &str) -> bool {
    matches!(
        response.status,
        ResponseStatus::Deferred | ResponseStatus::Unknown
    ) && response.command_progress.is_none()
        && response.transaction_id_hex.is_none()
        && response
            .command_id
            .as_deref()
            .is_none_or(|seen| seen == command)
}
fn exact_retained_recheck_response(
    response: &RuntimeResponse,
    command: &str,
    tx: &str,
    resumed: bool,
) -> bool {
    response.command_id.as_deref() == Some(command)
        && response.transaction_id_hex.as_deref() == Some(tx)
        && response.error_code.is_none()
        && matches!(
            response.status,
            ResponseStatus::Accepted | ResponseStatus::Observed
        )
        && if resumed {
            matches!(
                response.command_progress,
                Some(
                    CommandProgress::Released
                        | CommandProgress::AuthenticatedFinal
                        | CommandProgress::CheckpointIncluded
                        | CommandProgress::Spendable
                )
            )
        } else {
            matches!(response.command_progress, Some(CommandProgress::ProvedHeld))
        }
}
fn query_retained_original(
    client: &RuntimeClient,
    original: &RetainedCommand,
    command: &str,
    tx: &str,
    resumed: bool,
    log: &Log,
    index: usize,
    deadline: Instant,
) -> Result<RuntimeResponse> {
    let interval = checked(log.lock(), "JOURNAL_LOCK")?.poll.interval;
    let ceiling = finite_attempts(deadline, interval);
    for _ in 0..ceiling {
        before_operation(log, deadline, "RETAINED_REOPEN_DEADLINE")?;
        poll_count(log, index, "preparation_status")?;
        let reply = checked(
            client.query_original(original),
            "RETAINED_HELD_QUERY_UNKNOWN",
        )?;
        need(
            reply
                .command_id
                .as_deref()
                .is_none_or(|seen| seen == command),
            "RETAINED_COMMAND_CHANGED",
        )?;
        need(
            reply
                .transaction_id_hex
                .as_deref()
                .is_none_or(|seen| seen == tx),
            "RETAINED_TRANSACTION_CHANGED",
        )?;
        if retained_no_progress_gap(&reply, command) {
            if let Some(left) = deadline.checked_duration_since(Instant::now()) {
                thread::sleep(left.min(interval));
            }
            continue;
        }
        need(
            reply.transaction_id_hex.as_deref() == Some(tx),
            "RETAINED_TRANSACTION_CHANGED",
        )?;
        let selected =
            checked(log.lock(), "JOURNAL_LOCK")?.rows[index]["remaining_original_scope"] == true;
        need(
            exact_retained_recheck_response(&reply, command, tx, resumed)
                || selected
                    && (exact_retained_recheck_response(&reply, command, tx, false)
                        || exact_retained_recheck_response(&reply, command, tx, true)),
            if resumed {
                "RETAINED_PRIOR_NOT_RELEASED"
            } else {
                "RETAINED_NOT_HELD"
            },
        )?;
        return Ok(reply);
    }
    Err(Failure("RETAINED_RECHECK_UNKNOWN"))
}
fn issue(
    session: &Session,
    action: &Action,
    index: usize,
    prepared: Option<&Preparation>,
    log: &Log,
    retries: u8,
    deadline: Instant,
) -> Result<String> {
    let before_backend = session
        .handle
        .as_ref()
        .and_then(|h| h.report_snapshot())
        .and_then(|report| report["elapsed_ns"].as_u64());
    let client = session.client()?;
    before_operation(log, deadline, "ACTION_DEADLINE_UNKNOWN")?;
    let (retained, exact, id) = if let Some(prepared) = prepared {
        let old = checked(
            client.load(&prepared.local_request_id),
            "ORIGINAL_PREPARE_REQUEST",
        )?;
        need(
            old.command_id() == Some(prepared.command_id.as_str())
                && prepared
                    .request_sha256
                    .as_ref()
                    .is_none_or(|h| old.request_sha256_hex() == h),
            "ORIGINAL_COMMAND_CHANGED",
        )?;
        let selected =
            checked(log.lock(), "JOURNAL_LOCK")?.rows[index]["remaining_original_scope"] == true;
        if selected {
            let prior = checked(log.lock(), "JOURNAL_LOCK")?.rows[index]["prior_offer"].clone();
            if prior.is_object() {
                event(
                    log,
                    index,
                    "prior_offer_observation_started",
                    json!({"prior_offer":prior,"no_new_prepare":true,"original_clock_preserved":true}),
                )?;
            }
            let expected =
                checked(log.lock(), "JOURNAL_LOCK")?.rows[index]["original_retained_tx_id_hex"]
                    .as_str()
                    .ok_or(Failure("C_TX"))?
                    .to_owned();
            let reply = query_retained_original(
                &client,
                &old,
                &prepared.command_id,
                &expected,
                true,
                log,
                index,
                deadline,
            )?;
            if !matches!(reply.command_progress, Some(CommandProgress::ProvedHeld)) {
                checked(log.lock(), "JOURNAL_LOCK")?
                    .resumes
                    .insert(index, prepared.command_id.clone());
                event(
                    log,
                    index,
                    "original_released_resume",
                    json!({"no_new_release":true}),
                )?;
                let result = progress(&client, &prepared.command_id, deadline, false, log, index);
                session.snapshot_action(index, &prepared.command_id, before_backend)?;
                return result;
            }
        }
        let prior = checked(log.lock(), "JOURNAL_LOCK")?.rows[index]["prior_offer"].clone();
        if !prior.is_null() && !selected {
            // The immutable failed attempt already offered/released this intent.
            // Query its persisted progress; never retain/deliver another Release.
            let tx =
                checked(log.lock(), "JOURNAL_LOCK")?.rows[index]["original_retained_tx_id_hex"]
                    .as_str()
                    .ok_or(Failure("RETAINED_ORIGINAL_TRANSACTION"))?
                    .to_owned();
            query_retained_original(
                &client,
                &old,
                &prepared.command_id,
                &tx,
                true,
                log,
                index,
                deadline,
            )?;
            checked(log.lock(), "JOURNAL_LOCK")?
                .resumes
                .insert(index, prepared.command_id.clone());
            event(
                log,
                index,
                "prior_offer_observation_started",
                json!({"prior_offer":prior,
                "no_new_prepare_or_release":true}),
            )?;
            let result = progress(&client, &prepared.command_id, deadline, false, log, index);
            session.snapshot_action(index, &prepared.command_id, before_backend)?;
            return result;
        }
        // Reopening must report the persisted genuine held outbox. We may not
        // manufacture a new proof when the saved preparation disappears.
        let expected =
            checked(log.lock(), "JOURNAL_LOCK")?.rows[index]["original_retained_tx_id_hex"]
                .as_str()
                .map(str::to_owned);
        let original = if let Some(tx) = expected {
            query_retained_original(
                &client,
                &old,
                &prepared.command_id,
                &tx,
                false,
                log,
                index,
                deadline,
            )?
        } else {
            checked(client.query_original(&old), "ORIGINAL_HELD_QUERY_UNKNOWN")?
        };
        need(
            exact_held_response(&original, &prepared.command_id),
            "ORIGINAL_NOT_HELD",
        )?;
        need(
            retained_response_transaction_matches(
                &checked(log.lock(), "JOURNAL_LOCK")?.rows[index],
                &original,
            ),
            "RETAINED_TRANSACTION_CHANGED",
        )?;
        event(
            log,
            index,
            "original_held_reopened",
            json!({"command_sha256":hash(prepared.command_id.as_bytes())}),
        )?;
        before_operation(log, deadline, "ACTION_DEADLINE_UNKNOWN")?;
        let release = checked(
            client.release_prepared(&prepared.command_id),
            "RELEASE_REQUEST",
        )?;
        (
            release,
            TypedRuntimeCommand::Release {
                command_id: prepared.command_id.clone(),
            },
            prepared.command_id.clone(),
        )
    } else {
        let request = parse_request(action)?;
        before_operation(log, deadline, "ACTION_DEADLINE_UNKNOWN")?;
        let send = checked(
            client.retain_send(request.address.clone(), request.amount),
            "SEND_REQUEST",
        )?;
        let id = send
            .command_id()
            .ok_or(Failure("COMMAND_ID_MISSING"))?
            .to_owned();
        let exact = TypedRuntimeCommand::Send {
            command_id: id.clone(),
            address: request.address.clone(),
            amount: request.amount,
        };
        (send, exact, id)
    };
    event(
        log,
        index,
        "request_retained",
        json!({"command_sha256":hash(id.as_bytes()),
        "request_sha256":retained.request_sha256_hex()}),
    )?;
    checked(log.lock(), "JOURNAL_LOCK")?
        .resumes
        .insert(index, id.clone());
    let result = retry_delivery(&client, &retained, exact, retries, log, index, deadline)
        .and_then(|_| progress(&client, &id, deadline, false, log, index));
    session.snapshot_action(index, &id, before_backend)?;
    result
}
fn mark_finished(log: &Log, index: usize) -> Result<()> {
    let mut log = checked(log.lock(), "JOURNAL_LOCK")?;
    let row = &mut log.rows[index];
    let timely = row["observed_in_late_census"] != true
        && row["deadline_ns"]
            .as_u64()
            .zip(row["finished_ns"].as_u64())
            .is_some_and(|(deadline, end)| end <= deadline);
    row["timely"] = json!(timely);
    row["status"] = json!(if timely { "PASS" } else { "LATE" });
    if !timely {
        log.failed = true;
    }
    Ok(())
}
fn serial(
    environment: &RuntimeEnvironment,
    slots: &BTreeMap<PathBuf, Slot>,
    plan: &Plan,
    cell: &str,
    log: &Log,
) -> Result<()> {
    let observing = observation(plan);
    let mut retained = BTreeMap::new();
    let mut chain_outputs: BTreeMap<usize, (String, String)> = BTreeMap::new();
    if cell == "M5" {
        make_dir(&plan.output_directory.join("m5-independent"))?;
    }
    if cell == "M2" {
        let admission_deadline = operational_end(
            log,
            Instant::now() + Duration::from_secs(PREPARATION_SECONDS),
        )?;
        for slot in slots.values() {
            retained.insert(
                slot.index,
                Session::open(environment, slot, usize::MAX, log, admission_deadline)?,
            );
        }
    }
    let serial_origin = Instant::now();
    let serial_cutoff = serial_origin
        + Duration::from_secs(
            plan.serial_completion_seconds
                .unwrap_or(plan.actions.iter().map(|a| a.deadline_seconds).sum()),
        );
    for (index, action) in plan.actions.iter().enumerate() {
        if Instant::now() >= operational_end(log, serial_cutoff)? {
            event(
                log,
                index,
                "not_dispatched",
                json!(if observing {
                    "EXECUTION_SAFETY_LIMIT_NOT_DISPATCHED"
                } else {
                    "SERIAL_COMPLETION_WINDOW_EXHAUSTED"
                }),
            )?;
            continue;
        }
        if let Some(parent) = action.depends_on {
            let rows = checked(log.lock(), "JOURNAL_LOCK")?;
            if rows.rows[parent]["spendable"] != true
                || !(rows.rows[parent]["status"] == "PASS"
                    || observing && rows.rows[parent]["status"] == "LATE")
            {
                drop(rows);
                event(
                    log,
                    index,
                    "not_dispatched",
                    json!("DEPENDENCY_NOT_SPENDABLE"),
                )?;
                continue;
            }
        }
        let started = Instant::now();
        let already_started = {
            let guard = checked(log.lock(), "JOURNAL_LOCK")?;
            guard.rows[index]["started_ns"].as_u64()
        };
        let started = if cell == "M1" {
            if let Some(at) = already_started {
                checked(log.lock(), "JOURNAL_LOCK")?.origin + Duration::from_nanos(at)
            } else {
                started
            }
        } else {
            started
        };
        let target_deadline =
            (started + Duration::from_secs(action.deadline_seconds)).min(serial_cutoff);
        let deadline = operational_end(log, target_deadline)?;
        if already_started.is_none() {
            user_action(log, index, started, Value::Null)?;
        }
        let origin = checked(log.lock(), "JOURNAL_LOCK")?.origin;
        event(
            log,
            index,
            "effective_action_deadline",
            json!({"deadline_ns":
            u64::try_from(target_deadline.duration_since(origin).as_nanos()).unwrap_or(u64::MAX)}),
        )?;
        let sender = &slots[&action.sender_config];
        let recipient = &slots[&action.recipient_config];
        let result = (|| -> Result<()> {
            if cell == "M2" {
                let tx = issue(
                    &retained[&sender.index],
                    action,
                    index,
                    None,
                    log,
                    plan.max_exact_retries,
                    deadline,
                )?;
                await_recipient(&retained[&recipient.index], &tx, deadline, log, index)?;
            } else {
                let sender_session = Session::open(environment, sender, index, log, deadline)?;
                let recipient_session =
                    Session::open(environment, recipient, index, log, deadline)?;
                let tx = issue(
                    &sender_session,
                    action,
                    index,
                    None,
                    log,
                    plan.max_exact_retries,
                    deadline,
                )?;
                await_recipient(&recipient_session, &tx, deadline, log, index)?;
                sender_session.stop()?;
                recipient_session.stop()?;
                if cell == "M5" {
                    let command = checked(log.lock(), "JOURNAL_LOCK")?
                        .resumes
                        .get(&index)
                        .cloned()
                        .ok_or(Failure("M5_COMMAND_MISSING"))?;
                    let local = checked(hex::decode(&command), "M5_COMMAND_ID")?;
                    let inspection = checked_m5_inspection(
                        environment.inspect_command(
                            &sender.config,
                            checked(local.try_into(), "M5_COMMAND_ID")?,
                            deadline,
                        ),
                        "M5_COMMAND_INSPECTION",
                        observing,
                        deadline,
                    )?;
                    let inventory = checked_m5_inspection(
                        environment.inspect_inventory(&recipient.config, deadline),
                        "M5_RECIPIENT_INSPECTION",
                        observing,
                        deadline,
                    )?;
                    let directory = plan.output_directory.join("m5-independent");
                    write_new(
                        &directory.join(format!("{index}-command.json")),
                        &checked(serde_json::to_value(&inspection), "M5_INSPECTION_ENCODING")?,
                    )?;
                    write_new(
                        &directory.join(format!("{index}-recipient.json")),
                        &checked(serde_json::to_value(&inventory), "M5_INVENTORY_ENCODING")?,
                    )?;
                    let request = parse_request(action)?;
                    need(
                        inspection.transaction_id_hex.as_deref() == Some(tx.as_str())
                            && inspection.owned_input_count == 1
                            && inspection.authenticated_spent_count == 1
                            && inspection.input_spenders_hex == [Some(tx.clone())]
                            && inspection.payment_amount_atomic == Some(request.amount)
                            && inspection.change_amount_atomic == Some(0)
                            && inspection.fee_atomic == Some(1)
                            && inspection.owned_input_value_atomic
                                == (request.amount + 1).to_string(),
                        "M5_AUTHENTICATED_VALUE_CONSERVATION",
                    )?;
                    if let Some(parent) = action.depends_on {
                        let (parent_tx, parent_nf) = chain_outputs
                            .get(&parent)
                            .ok_or(Failure("M5_PARENT_INSPECTION_MISSING"))?;
                        need(
                            inspection.input_origins_hex == [parent_tx.clone()]
                                && inspection.input_nullifiers_hex == [parent_nf.clone()],
                            "M5_ACTUAL_PREDECESSOR_CONSUMPTION",
                        )?;
                    }
                    let received = inventory
                        .notes
                        .iter()
                        .filter(|note| note.origin_hex == tx && note.value_atomic > 0)
                        .collect::<Vec<_>>();
                    need(received.len() == 1, "M5_UNIQUE_RECEIVED_OUTPUT")?;
                    let note = received[0];
                    need(
                        note.value_atomic == request.amount
                            && note.witness_verified
                            && note.spent_by_hex.is_none()
                            && !note.reserved
                            && !note.sealed,
                        "M5_DURABLE_RECEIVED_SPENDABILITY",
                    )?;
                    chain_outputs.insert(index, (tx, note.nullifier_hex.clone()));
                    before_operation(log, deadline, "M5_INDEPENDENT_VERIFICATION_DEADLINE")?;
                    event(
                        log,
                        index,
                        "successor_consumption_verified",
                        json!({
                        "dependent_edge":action.depends_on.is_some(),
                        "independent_recipient_spendability":true,
                        "verified_height":inventory.verified_height}),
                    )?;
                }
            }
            mark_finished(log, index)
        })();
        if let Err(error) = result {
            event(log, index, "failure", json!(error.0))?;
            if observing && !safety_error(error.0) {
                return Err(error);
            }
        }
    }
    // Late-only census begins after normal serial actions, using original command
    // IDs. No retries, Release, payment, or successor is created during drain.
    {
        let mut guard = checked(log.lock(), "JOURNAL_LOCK")?;
        for row in &mut guard.rows {
            row["timed_status_before_drain"] = row["status"].clone();
        }
    }
    let drain_started = Instant::now();
    let drain_end = operational_end(
        log,
        drain_started + Duration::from_secs(plan.drain_seconds.ok_or(Failure("DRAIN_BUDGET"))?),
    )?;
    event(
        log,
        usize::MAX,
        "serial_actions_ended_late_drain_started",
        json!({
        "serial_completion_seconds":plan.serial_completion_seconds,"drain_seconds":plan.drain_seconds}),
    )?;
    let budget = PollBudget::from_plan(plan);
    let late_limit = if observing {
        finite_attempts(drain_end, budget.interval)
    } else {
        (plan.drain_seconds.unwrap_or(0) * 1000 / plan.poll_interval_ms) as u32
    };
    let mut pending = {
        let guard = checked(log.lock(), "JOURNAL_LOCK")?;
        guard
            .resumes
            .iter()
            .filter(|(index, _)| guard.rows[**index]["spendable"] != true)
            .map(|(index, command)| (*index, command.clone(), drain_started, 0u32))
            .collect::<VecDeque<_>>()
    };
    while !pending.is_empty() && Instant::now() < drain_end {
        let (index, command, due, attempts) = pending.pop_front().ok_or(Failure("DRAIN_QUEUE"))?;
        if Instant::now() < due {
            pending.push_back((index, command, due, attempts));
            let next = pending
                .iter()
                .map(|v| v.2)
                .min()
                .unwrap_or(drain_end)
                .min(drain_end);
            thread::sleep(next.saturating_duration_since(Instant::now()));
            continue;
        }
        if attempts >= late_limit {
            continue;
        }
        let action = &plan.actions[index];
        let sender = &slots[&action.sender_config];
        let recipient = &slots[&action.recipient_config];
        let attempt_started = Instant::now();
        let observed = (|| -> Result<bool> {
            if cell == "M2" {
                late_original_query(
                    &retained[&sender.index],
                    &retained[&recipient.index],
                    &command,
                    index,
                    log,
                    drain_end,
                )
            } else {
                let s = Session::open(environment, sender, index, log, drain_end)?;
                let r = Session::open(environment, recipient, index, log, drain_end)?;
                let result = late_original_query(&s, &r, &command, index, log, drain_end);
                s.stop()?;
                r.stop()?;
                result
            }
        })();
        match observed {
            Ok(true) => mark_finished(log, index)?,
            Ok(false) => pending.push_back((
                index,
                command,
                attempt_started + budget.interval,
                attempts + 1,
            )),
            Err(error) => {
                event(log, index, "late_census_error", json!(error.0))?;
                pending.push_back((
                    index,
                    command,
                    attempt_started + budget.interval,
                    attempts + 1,
                ));
            }
        }
    }
    event(
        log,
        usize::MAX,
        "serial_late_drain_ended_before_cleanup",
        json!({"unresolved_original_commands":pending.len()}),
    )?;
    for (_, session) in retained {
        session.stop()?;
    }
    Ok(())
}
fn late_original_query(
    sender: &Session,
    recipient: &Session,
    command: &str,
    index: usize,
    log: &Log,
    cutoff: Instant,
) -> Result<bool> {
    if Instant::now() >= cutoff {
        return Ok(false);
    }
    poll_count(log, index, "late_status")?;
    if let Ok(reply) = sender.client()?.command_status(command) {
        need(
            retained_query_command_matches(
                &checked(log.lock(), "JOURNAL_LOCK")?.rows[index],
                &reply,
                command,
            ),
            "RETAINED_COMMAND_CHANGED",
        )?;
        need(
            retained_response_transaction_matches(
                &checked(log.lock(), "JOURNAL_LOCK")?.rows[index],
                &reply,
            ),
            "RETAINED_TRANSACTION_CHANGED",
        )?;
        if Instant::now() >= cutoff {
            event(
                log,
                index,
                "post_cutoff_original_status",
                json!({"status":reply.status,
                "progress":reply.command_progress,"transaction_id_hex":reply.transaction_id_hex,
                "completion_class":"UNKNOWN_after_cutoff_no_in_window_success"}),
            )?;
            return Ok(false);
        }
        response(log, index, &reply)?;
    }
    if Instant::now() >= cutoff {
        return Ok(false);
    }
    let tx = checked(log.lock(), "JOURNAL_LOCK")?.rows[index]["tx_id_hex"]
        .as_str()
        .map(str::to_owned);
    match tx {
        Some(tx) => recipient_query(recipient, &tx, log, index, true, cutoff),
        None => Ok(false),
    }
}
#[derive(Clone)]
struct Job {
    index: usize,
    action: Action,
    slot: Slot,
    prepared: Option<Preparation>,
    offered: Instant,
    deadline: Instant,
    target_deadline: Instant,
}
fn admit_queued_job(job: &Job, observing: bool, log: &Log) -> Result<bool> {
    if Instant::now() >= job.deadline {
        event(
            log,
            job.index,
            "not_dispatched",
            json!(if observing {
                "QUEUE_EXECUTION_SAFETY_LIMIT"
            } else {
                "QUEUE_ACTION_DEADLINE"
            }),
        )?;
        return Ok(false);
    }
    event(
        log,
        job.index,
        "bounded_worker_admitted",
        json!({"queue_wait_ns":job.offered.elapsed().as_nanos().to_string()}),
    )?;
    Ok(true)
}
struct Ready {
    index: usize,
    tx: String,
    deadline: Instant,
    next_due: Instant,
    timely_attempts: u32,
    late_attempts: u32,
}
impl Ready {
    fn new(index: usize, tx: String, deadline: Instant) -> Self {
        Self {
            index,
            tx,
            deadline,
            next_due: Instant::now(),
            timely_attempts: 0,
            late_attempts: 0,
        }
    }
    fn due(&self, now: Instant, budget: PollBudget, late_limit: u32) -> bool {
        now >= self.next_due
            && if now < self.deadline {
                self.timely_attempts < budget.max
            } else {
                self.late_attempts < late_limit
            }
    }
    fn attempted(&mut self, now: Instant, budget: PollBudget) {
        if now < self.deadline {
            self.timely_attempts += 1;
        } else {
            self.late_attempts += 1;
        }
        // Measured from actual initiation. Slow/erroring IPC never causes catch-up bursts.
        self.next_due = now + budget.interval;
        if now < self.deadline && self.timely_attempts >= budget.max {
            self.next_due = self.deadline;
        }
    }
}
fn next_job<T>(receive: &Mutex<mpsc::Receiver<T>>, cancel: &AtomicBool) -> Option<T> {
    while !cancel.load(Ordering::Acquire) {
        match receive
            .lock()
            .ok()?
            .recv_timeout(Duration::from_millis(100))
        {
            Ok(value) => return Some(value),
            Err(mpsc::RecvTimeoutError::Disconnected) => return None,
            Err(mpsc::RecvTimeoutError::Timeout) => (),
        }
    }
    None
}
/// Conservative pre-offer capacity gate; does not move any action deadline.
fn preparation_capacity(elapsed: Duration, subset: usize, count: usize, budget: Duration) -> bool {
    if subset == 0 || subset > count || elapsed.is_zero() {
        return false;
    }
    elapsed
        .as_nanos()
        .checked_mul(count as u128)
        .and_then(|v| v.checked_mul(3))
        .and_then(|v| v.checked_div(2 * subset as u128))
        .and_then(|v| v.checked_add(Duration::from_secs(120).as_nanos()))
        .is_some_and(|required| required <= budget.as_nanos())
}
// Point samples, not process peaks or physical-I/O attribution. Filesystem
// availability can include other work; treating all depletion as ours is conservative.
fn preparation_resources(path: &Path) -> Value {
    let available_memory = fs::read_to_string("/proc/meminfo").ok().and_then(|text| {
        text.lines().find_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.first() == Some(&"MemAvailable:") && fields.get(2) == Some(&"kB") {
                fields.get(1)?.parse::<u64>().ok()?.checked_mul(1024)
            } else {
                None
            }
        })
    });
    let available_disk = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .ok()
        .and_then(|path| {
            let mut value = std::mem::MaybeUninit::<libc::statvfs>::uninit();
            if unsafe { libc::statvfs(path.as_ptr(), value.as_mut_ptr()) } != 0 {
                return None;
            }
            let value = unsafe { value.assume_init() };
            (value.f_bavail as u64).checked_mul(value.f_frsize as u64)
        });
    json!({"mem_available_bytes":available_memory,"filesystem_available_bytes":available_disk,
        "scope":"point_samples_not_memory_peak_or_scoped_physical_io",
        "missing_reason":"null_means_operating_system_sample_unavailable"})
}
fn preparation_resource_capacity(
    before: &Value,
    after: &Value,
    subset: usize,
    count: usize,
) -> bool {
    let (Some(memory), Some(disk_before), Some(disk_after)) = (
        after["mem_available_bytes"].as_u64(),
        before["filesystem_available_bytes"].as_u64(),
        after["filesystem_available_bytes"].as_u64(),
    ) else {
        return false;
    };
    if subset == 0 || subset > count || memory < 16 * 1024_u64.pow(3) {
        return false;
    }
    let depletion = disk_before.saturating_sub(disk_after) as u128;
    let projected = depletion * (count - subset) as u128 * 3 / (2 * subset as u128);
    projected + 1024_u128.pow(3) <= disk_after as u128
}
fn early_m4_page_probe(plan: &Plan, cell: &str, log: &Log, deadline: Instant) -> Result<()> {
    if cell != "M4" || !release_v3(plan) {
        return Ok(());
    }
    let config: Value = checked(
        serde_json::from_slice(&read(&plan.actions[1].sender_config, MAX_CONFIG)?),
        "M4_AGE_CONFIG_ENCODING",
    )?;
    let api = config["api_address"]
        .as_str()
        .ok_or(Failure("M4_AGE_API_ADDRESS"))?;
    let address = checked(api.parse(), "M4_AGE_API_ADDRESS")?;
    before_operation(log, deadline, "M4_AGE_PROBE_DEADLINE")?;
    checked(
        m4_age::probe_public_page(address, deadline),
        "M4_AGE_PUBLIC_PAGE",
    )?;
    event(
        log,
        usize::MAX,
        "m4_public_page_shape_probe",
        json!({"scope":"SHAPE_ONLY_NOT_AUTHENTICATION","height":1,"before_warmup_preparation_or_retained_reopen":true}),
    )
}
fn dispatch_observation_phase<T>(
    observation_only: bool,
    observe: impl FnOnce() -> Result<T>,
    offers: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if observation_only {
        observe()
    } else {
        offers()
    }
}
fn action1_complete(row: &Value) -> bool {
    let Ok(reply) =
        serde_json::from_value::<RuntimeResponse>(row["exact_sender_command_status"].clone())
    else {
        return false;
    };
    row["authenticated_final"] == true
        && row["checkpointed"] == true
        && row["spendable"] == true
        && row["offered"] == false
        && row["started_ns"].is_null()
        && row["deadline_ns"].is_null()
        && reply.status == ResponseStatus::Observed
        && reply.error_code.is_none()
        && reply
            .command_id
            .as_deref()
            .is_some_and(|id| row["original_retained_command_sha256"] == hash(id.as_bytes()))
        && reply
            .transaction_id_hex
            .as_deref()
            .is_some_and(|tx| row["original_retained_tx_id_hex"] == tx)
        && matches!(
            reply.command_progress,
            Some(CommandProgress::CheckpointIncluded | CommandProgress::Spendable)
        )
}
fn observe_action1(
    environment: &RuntimeEnvironment,
    slots: &BTreeMap<PathBuf, Slot>,
    plan: &Plan,
    input: &RetainedM4Input,
    prepared: &BTreeMap<usize, Preparation>,
    log: &Log,
    authenticated_height: Option<u64>,
) -> Result<()> {
    need(action1_only(Some(input)), "OBSERVATION_PHASE_REQUIRED")?;
    let prior = checked(log.lock(), "JOURNAL_LOCK")?.rows[1]["prior_offer"].clone();
    need(!prior.is_null(), "OBSERVATION_PRIOR_OFFER_REQUIRED")?;
    let original = prepared
        .get(&1)
        .ok_or(Failure("OBSERVATION_ORIGINAL_REQUIRED"))?;
    let local: [u8; 16] = checked(
        checked(hex::decode(&original.command_id), "OBSERVATION_COMMAND_ID")?.try_into(),
        "OBSERVATION_COMMAND_ID",
    )?;
    let tx_text = checked(log.lock(), "JOURNAL_LOCK")?.rows[1]["original_retained_tx_id_hex"]
        .as_str()
        .ok_or(Failure("OBSERVATION_ORIGINAL_TRANSACTION"))?
        .to_owned();
    let tx: [u8; 32] = checked(
        checked(hex::decode(&tx_text), "OBSERVATION_TRANSACTION_ID")?.try_into(),
        "OBSERVATION_TRANSACTION_ID",
    )?;
    let directory = checked(log.lock(), "JOURNAL_LOCK")?.directory.clone();
    let origin = checked(log.lock(), "JOURNAL_LOCK")?.origin;
    let reopen_end = operational_end(
        log,
        origin + Duration::from_secs(input.bounds.reopen_seconds),
    )?;
    let episode_end = operational_end(
        log,
        origin + Duration::from_secs(input.bounds.driver_max_seconds),
    )?;
    let observe_end = episode_end
        .checked_sub(Duration::from_secs(input.bounds.join_seconds))
        .ok_or(Failure("OBSERVATION_DEADLINE"))?;
    checked(log.lock(), "JOURNAL_LOCK")?.safety_deadline = Some(observe_end);
    let sender_slot = &slots[&plan.actions[1].sender_config];
    let recipient_slot = &slots[&plan.actions[1].recipient_config];
    let delivering = action1_delivery(Some(input));
    let delivery_inspection = if delivering {
        let inspection = checked(
            environment.inspect_released_delivery(&sender_slot.config, local, reopen_end),
            "DELIVERY_ORIGINAL_STATE_INSPECTION",
        )?;
        write_new(
            &directory.join("baseline-delivery.json"),
            &checked(
                serde_json::to_value(&inspection),
                "DELIVERY_INSPECTION_ENCODING",
            )?,
        )?;
        Some(inspection)
    } else {
        None
    };
    let baseline = lifecycle::inspect(
        environment,
        sender_slot,
        &original.command_id,
        &directory.join("baseline-command.json"),
        reopen_end,
    )?;
    need(
        baseline.transaction_id_hex.as_deref() == Some(tx_text.as_str())
            && baseline.kind == "prepare"
            && baseline.outbox_sha256.is_some(),
        "OBSERVATION_BASELINE_ASSOCIATION",
    )?;
    lifecycle::inventory(
        environment,
        recipient_slot,
        &directory.join("baseline-recipient-inventory.json"),
        reopen_end,
    )?;
    let sender_environment = if let Some(inspection) = &delivery_inspection {
        let binding = input
            .delivery_binding
            .as_ref()
            .ok_or(Failure("DELIVERY_BINDING_REQUIRED"))?;
        let prior_command: Value = checked(
            serde_json::from_slice(&pin_bytes(
                &binding.prior_final_command,
                &input.run_directory,
                MAX_PLAN,
            )?),
            "DELIVERY_ORIGINAL_ENCODING",
        )?;
        let current = checked(
            serde_json::to_value(&baseline),
            "DELIVERY_INSPECTION_ENCODING",
        )?;
        for field in [
            "command_id",
            "kind",
            "payload_sha256",
            "outbox_sha256",
            "transaction_id_hex",
            "input_origins_hex",
            "input_nullifiers_hex",
            "owned_input_value_atomic",
            "payment_amount_atomic",
            "change_amount_atomic",
            "fee_atomic",
            "internal_counter_digest",
            "external_counter_digest",
        ] {
            need(
                prior_command[field] == current[field],
                "DELIVERY_ORIGINAL_BYTES_CHANGED",
            )?;
        }
        need(
            inspection.command_id == original.command_id
                && inspection.transaction_id_hex == tx_text
                && baseline.outbox_sha256.as_deref() == Some(inspection.outbox_sha256.as_str())
                && inspection.released,
            "DELIVERY_ORIGINAL_RELEASE_REQUIRED",
        )?;
        let id = |text: &str| -> Result<[u8; 32]> {
            checked(
                checked(hex::decode(text), "DELIVERY_ID_ENCODING")?.try_into(),
                "DELIVERY_ID_ENCODING",
            )
        };
        checked(
            environment
                .clone()
                .with_released_delivery(ReleasedDeliveryScope {
                    network_id: id(&inspection.network_id_hex)?,
                    profile_id: id(&inspection.profile_id_hex)?,
                    wallet_id: id(&inspection.wallet_id_hex)?,
                    local_command: local,
                    transaction_id: tx,
                    outbox_sha256: id(&inspection.outbox_sha256)?,
                    required_verified_height: authenticated_height
                        .ok_or(Failure("DELIVERY_CURRENT_HEIGHT_REQUIRED"))?,
                }),
            "DELIVERY_SCOPE_REFUSED",
        )?
    } else {
        environment.clone().with_observation_only(Some(local), tx)
    };
    let recipient_environment = environment.clone().with_observation_only(None, tx);
    let sender = Session::open(&sender_environment, sender_slot, 1, log, reopen_end)?;
    let recipient = Session::open(&recipient_environment, recipient_slot, 1, log, reopen_end)?;
    let observe_end =
        observe_end.min(Instant::now() + Duration::from_secs(input.bounds.release_seconds));
    checked(log.lock(), "JOURNAL_LOCK")?.safety_deadline = Some(observe_end);
    let result = (|| -> Result<()> {
        let client = sender.client()?;
        let old = checked(
            client.load(&original.local_request_id),
            "OBSERVATION_RETAINED_REQUEST",
        )?;
        need(
            old.command_id() == Some(original.command_id.as_str())
                && original.request_sha256.as_deref() == Some(old.request_sha256_hex()),
            "OBSERVATION_ORIGINAL_CHANGED",
        )?;
        checked(log.lock(), "JOURNAL_LOCK")?
            .resumes
            .insert(1, original.command_id.clone());
        event(
            log,
            1,
            "prior_offer_observation_started",
            json!({"prior_offer":prior,"execution_phase":if delivering { ACTION1_DELIVERY_PHASE } else { ACTION1_PHASE },"new_financial_commands":0}),
        )?;
        if delivering {
            checked(log.lock(), "JOURNAL_LOCK")?.rows[1]["resume_started_ns"] = json!(ns(origin));
        }
        let interval = checked(log.lock(), "JOURNAL_LOCK")?.poll.interval;
        while Instant::now() < observe_end {
            let mut sender_final = false;
            poll_count(log, 1, "action_status")?;
            match client.command_status(&original.command_id) {
                Ok(reply) => {
                    query_response(log, 1, &original.command_id, &reply)?;
                    need(
                        reply.status != ResponseStatus::Refused,
                        "OBSERVATION_QUERY_REFUSED",
                    )?;
                    checked(log.lock(), "JOURNAL_LOCK")?.rows[1]["exact_sender_command_status"] =
                        checked(serde_json::to_value(&reply), "OBSERVATION_STATUS_ENCODING")?;
                    sender_final = reply.status == ResponseStatus::Observed
                        && reply.error_code.is_none()
                        && reply.command_id.as_deref() == Some(original.command_id.as_str())
                        && reply.transaction_id_hex.as_deref() == Some(tx_text.as_str())
                        && matches!(
                            reply.command_progress,
                            Some(CommandProgress::CheckpointIncluded | CommandProgress::Spendable)
                        );
                }
                Err(_) => {
                    checked(log.lock(), "JOURNAL_LOCK")?.rows[1]["exact_sender_command_status"] =
                        Value::Null;
                    event(
                        log,
                        1,
                        "query_unknown",
                        json!("exact_prior_command_no_replacement"),
                    )?;
                }
            }
            recipient_query(&recipient, &tx_text, log, 1, false, observe_end)?;
            sender.snapshot()?;
            recipient.snapshot()?;
            if delivering {
                if let Some(report) = sender.handle.as_ref().and_then(|h| h.report_snapshot()) {
                    if let Some(reason) = report["released_delivery_stop_reason"].as_str() {
                        if reason != "NODE_ALREADY_CHECKPOINTED" {
                            event(log, 1, "delivery_blocked", json!(reason))?;
                            checked(log.lock(), "JOURNAL_LOCK")?.rows[1]["delivery_blocker"] =
                                json!(reason);
                            break;
                        }
                    }
                }
            }
            let row = checked(log.lock(), "JOURNAL_LOCK")?.rows[1].clone();
            if sender_final && row["checkpointed"] == true && row["spendable"] == true {
                // A genuine verified checkpoint also authenticates finality.
                event(log, 1, "authenticated_final", Value::Null)?;
                break;
            }
            if let Some(left) = observe_end.checked_duration_since(Instant::now()) {
                thread::sleep(left.min(interval));
            }
        }
        Ok(())
    })();
    let sender_stop = if delivering {
        sender.stop_with_terminal_snapshot()
    } else {
        sender.stop()
    };
    let recipient_stop = if delivering {
        recipient.stop_with_terminal_snapshot()
    } else {
        recipient.stop()
    };
    sender_stop?;
    recipient_stop?;
    if delivering {
        let inspection = checked(
            environment.inspect_released_delivery(&sender_slot.config, local, episode_end),
            "DELIVERY_FINAL_STATE_INSPECTION",
        )?;
        write_new(
            &directory.join("final-delivery.json"),
            &checked(
                serde_json::to_value(&inspection),
                "DELIVERY_INSPECTION_ENCODING",
            )?,
        )?;
    }
    let final_command = lifecycle::inspect(
        environment,
        sender_slot,
        &original.command_id,
        &directory.join("final-command.json"),
        episode_end,
    )?;
    need(
        lifecycle::same_command(&baseline, &final_command),
        "OBSERVATION_ORIGINAL_AUTHORIZATION_CHANGED",
    )?;
    lifecycle::inventory(
        environment,
        recipient_slot,
        &directory.join("final-recipient-inventory.json"),
        episode_end,
    )?;
    lifecycle::inventory(
        environment,
        sender_slot,
        &directory.join("final-sender-inventory.json"),
        episode_end,
    )?;
    result
}
fn slice_c_sender_environment(
    environment: &RuntimeEnvironment,
    slot: &Slot,
    prepared: &Preparation,
    log: &Log,
    index: usize,
    deadline: Instant,
    baseline: bool,
) -> Result<RuntimeEnvironment> {
    let directory = checked(log.lock(), "JOURNAL_LOCK")?
        .directory
        .join("actions")
        .join(format!("{index:04}"));
    if baseline {
        make_dir(&directory)?;
    }
    let inspection = checked(
        environment.inspect_released_delivery(
            &slot.config,
            checked(
                checked(hex::decode(&prepared.command_id), "C_COMMAND")?.try_into(),
                "C_COMMAND",
            )?,
            deadline,
        ),
        "C_ORIGINAL_INSPECTION",
    )?;
    let path = directory.join(if baseline {
        "baseline-command.json"
    } else {
        "prerelease-command.json"
    });
    let command = lifecycle::inspect(environment, slot, &prepared.command_id, &path, deadline)?;
    let expected = checked(log.lock(), "JOURNAL_LOCK")?.rows[index]["original_retained_tx_id_hex"]
        .as_str()
        .ok_or(Failure("C_TX"))?
        .to_owned();
    need(
        command.coherent
            && command.kind == "prepare"
            && command.transaction_id_hex.as_deref() == Some(expected.as_str())
            && inspection.transaction_id_hex == expected
            && command.outbox_sha256.as_deref() == Some(inspection.outbox_sha256.as_str())
            && command.payment_amount_atomic == Some(100)
            && command.fee_atomic == Some(1),
        "C_ORIGINAL_CHANGED",
    )?;
    let id = |s: &str| -> Result<[u8; 32]> {
        checked(checked(hex::decode(s), "C_ID")?.try_into(), "C_ID")
    };
    write_new(
        &directory.join(if baseline {
            "baseline-delivery.json"
        } else {
            "prerelease-delivery.json"
        }),
        &checked(serde_json::to_value(&inspection), "C_CODEC")?,
    )?;
    let scope = SelectedOriginalReleaseScope {
        delivery: ReleasedDeliveryScope {
            network_id: id(&inspection.network_id_hex)?,
            profile_id: id(&inspection.profile_id_hex)?,
            wallet_id: id(&inspection.wallet_id_hex)?,
            local_command: checked(
                checked(hex::decode(&prepared.command_id), "C_COMMAND")?.try_into(),
                "C_COMMAND",
            )?,
            transaction_id: id(&expected)?,
            outbox_sha256: id(&inspection.outbox_sha256)?,
            required_verified_height:
                checked(log.lock(), "JOURNAL_LOCK")?.rows[index]["required_verified_height"]
                    .as_u64()
                    .ok_or(Failure("C_HEIGHT"))?,
        },
        prepare_request_sha256: id(prepared
            .request_sha256
            .as_deref()
            .ok_or(Failure("C_REQUEST"))?)?,
    };
    checked(
        environment.clone().with_selected_original_release(scope),
        "C_SCOPE",
    )
}
fn validate_completed_action1(
    input: &RetainedM4Input,
    originals: &BTreeMap<usize, String>,
) -> Result<()> {
    let c = input
        .completed_action1
        .as_ref()
        .ok_or(Failure("C_COMPLETED1_REQUIRED"))?;
    for pin in [
        &c.checkpoint,
        &c.independent_result,
        &c.payment_adjudication,
        &c.signed_capture,
        &c.final_command,
        &c.final_recipient_inventory,
        &c.final_sender_inventory,
        &c.trace,
    ] {
        pin_bytes(pin, &input.run_directory, 64 * MAX_PLAN)?;
    }
    let command: Value = checked(
        serde_json::from_slice(&pin_bytes(
            &c.final_command,
            &input.run_directory,
            MAX_PLAN,
        )?),
        "C_COMPLETED1_CODEC",
    )?;
    let trace: Value = checked(
        serde_json::from_slice(&pin_bytes(&c.trace, &input.run_directory, 32 * MAX_PLAN)?),
        "C_COMPLETED1_CODEC",
    )?;
    let capture: Value = checked(
        serde_json::from_slice(&pin_bytes(
            &c.signed_capture,
            &input.run_directory,
            MAX_PLAN,
        )?),
        "C_COMPLETED1_CODEC",
    )?;
    need(
        command["kind"] == "prepare"
            && command["coherent"] == true
            && command["transaction_id_hex"] == originals[&1]
            && command["authenticated_spent_count"] == 1
            && command["reservation_owned_count"] == 0
            && command["payment_amount_atomic"] == 100
            && command["fee_atomic"] == 1
            && trace["execution_phase"] == ACTION1_DELIVERY_PHASE
            && trace["completion_status"] == "COMPLETE"
            && trace["observations"]
                .as_array()
                .is_some_and(|rows| rows.len() == 1 && action1_complete(&rows[0]))
            && capture["status"] == "PASS"
            && capture["height"].as_u64().is_some_and(|h| h >= 656)
            && capture["validators"] == 9,
        "C_COMPLETED1_NOT_ESTABLISHED",
    )?;
    need(
        input
            .remaining_bindings
            .iter()
            .all(|b| originals.get(&b.action_index) == Some(&b.original_transaction_id_hex)),
        "C_REMAINDER_CHANGED",
    )?;
    for prior in &input.prior_continuations {
        for pin in [&prior.ledger, &prior.root]
            .into_iter()
            .chain(prior.controller.iter())
            .chain(prior.trace.iter())
            .chain(prior.independent_result.iter())
        {
            pin_bytes(pin, &input.run_directory, 64 * MAX_PLAN)?;
        }
        let root: Value = checked(
            serde_json::from_slice(&pin_bytes(&prior.root, &input.run_directory, MAX_PLAN)?),
            "C_PRIOR_CODEC",
        )?;
        need(
            root["resources_closed"] == true
                && root["cleanup"]["remaining_owned"] == 0
                && root["cleanup"]["census_complete"] == true,
            "C_PRIOR_NOT_CLOSED",
        )?;
        if let Some(pin) = &prior.trace {
            let trace: Value = checked(
                serde_json::from_slice(&pin_bytes(pin, &input.run_directory, 32 * MAX_PLAN)?),
                "C_PRIOR_CODEC",
            )?;
            need(
                trace["binding"]["execution_phase"] == SLICE_C_PHASE
                    && trace["binding"]["manifest_sha256"] == input.manifest.sha256
                    && trace["binding"]["selected_action_indices"]
                        == json!(input.selected_action_indices)
                    && trace["observations"].as_array().is_some_and(|rows| {
                        rows.len() == 100
                            && rows.iter().enumerate().all(|(n, r)| {
                                r["index"] == n + 1
                                    && r["original_retained_tx_id_hex"] == originals[&(n + 1)]
                            })
                    }),
                "C_PRIOR_CHANGED",
            )?;
        }
    }
    Ok(())
}
fn bulk(
    environment: &RuntimeEnvironment,
    slots: &BTreeMap<PathBuf, Slot>,
    plan: &Plan,
    concurrent: &ConcurrentPlan,
    cell: &str,
    log: &Log,
    retained: Option<&RetainedM4Input>,
    retained_preparations: &BTreeMap<usize, Preparation>,
) -> Result<()> {
    let observing = observation(plan);
    let completing_remaining = slice_c(retained);
    let phase_started = if retained.is_some() {
        checked(log.lock(), "JOURNAL_LOCK")?.origin
    } else {
        Instant::now()
    };
    let preparation_seconds = retained.map_or(concurrent.preparation_deadline_seconds, |r| {
        r.bounds.reopen_seconds
    });
    let preparation_phase_end =
        (phase_started + Duration::from_secs(preparation_seconds)).min(operational_end(
            log,
            phase_started + Duration::from_secs(preparation_seconds),
        )?);
    if observing {
        checked(log.lock(), "JOURNAL_LOCK")?.safety_deadline = Some(preparation_phase_end);
    }
    let budget = PollBudget::from_plan(plan);
    early_m4_page_probe(plan, cell, log, preparation_phase_end)?;
    if retained.is_none() {
        let warm = &plan.actions[0];
        let warm_start = Instant::now();
        user_action(log, 0, warm_start, Value::Null)?;
        let deadline = if observing {
            preparation_phase_end
        } else {
            warm_start + Duration::from_secs(warm.deadline_seconds)
        };
        let warmed = (|| -> Result<()> {
            let s = Session::open(environment, &slots[&warm.sender_config], 0, log, deadline)?;
            let r = Session::open(
                environment,
                &slots[&warm.recipient_config],
                0,
                log,
                deadline,
            )?;
            let tx = issue(&s, warm, 0, None, log, plan.max_exact_retries, deadline)?;
            await_recipient(&r, &tx, deadline, log, 0)?;
            mark_finished(log, 0)?;
            s.stop()?;
            r.stop()?;
            Ok(())
        })();
        if let Err(error) = warmed {
            event(log, 0, "failure", json!(error.0))?;
            return Err(error);
        }
    }
    let count = retained.map_or(concurrent.measured_actions, |r| r.stage_payment_count);
    let mut prepared = retained_preparations.clone();
    let mut held_preparation_deadline = None;
    if let Some(input) = retained {
        let (send, receive) = mpsc::sync_channel::<usize>(count);
        let receive = Arc::new(Mutex::new(receive));
        let (results, result_rx) = mpsc::sync_channel::<usize>(count);
        let mut workers = Threads::new();
        let associations = input
            .entries
            .iter()
            .map(|e| {
                Ok((
                    e.action_index,
                    (
                        e.client_context.clone(),
                        e.retained_prepare_request.clone(),
                        e.prepare_request_sha256.clone(),
                        checked(log.lock(), "JOURNAL_LOCK")?.rows[e.action_index]["original_retained_tx_id_hex"].as_str().ok_or(Failure("RETAINED_ORIGINAL_TRANSACTION"))?.to_owned(),
                    ),
                ))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        for _ in 0..concurrent.issuer_workers {
            let (receive, results, environment, slots, prepared, log, cancel) = (
                receive.clone(),
                results.clone(),
                environment.clone(),
                slots.clone(),
                prepared.clone(),
                log.clone(),
                workers.cancel.clone(),
            );
            let associations = associations.clone();
            workers.spawn(move || {
                while let Some(index)=next_job(&receive,&cancel) {
                    before_operation(&log,preparation_phase_end,"RETAINED_REOPEN_DEADLINE")?;
                    let slot=slots.values().find(|s| prepared[&index].closed_anchor.as_ref().is_some_and(|a|a.slot_index==s.index)).ok_or(Failure("RETAINED_SLOT"))?;
                    private(&slot.client_state.join("context.json"),false)?;
                    pin_bytes(&associations[&index].0,Path::new("/"),4096)?;
                    pin_bytes(&associations[&index].1,Path::new("/"),MAX_CONFIG)?;
                    let scoped = if completing_remaining { slice_c_sender_environment(&environment,slot,&prepared[&index],&log,index,preparation_phase_end,true)? } else { environment.clone() };
                    let session=Session::open(&scoped,slot,index,&log,preparation_phase_end)?;
                    let outcome=(|| -> Result<()> {
                        let client=session.client()?;
                        let command=checked(client.load_retained_file(&slot.client_state.join(format!("{}.request.json",prepared[&index].local_request_id))),"RETAINED_PREPARE_LOAD")?;
                        need(command.command_id()==Some(prepared[&index].command_id.as_str()) && command.request_sha256_hex()==associations[&index].2,"RETAINED_PREPARE_CHANGED")?;
                        before_operation(&log,preparation_phase_end,"RETAINED_REOPEN_DEADLINE")?;
                        let resumed = completing_remaining || !checked(log.lock(), "JOURNAL_LOCK")?.rows[index]["prior_offer"].is_null();
                        let reply=query_retained_original(&client,&command,&prepared[&index].command_id,
                            &associations[&index].3,resumed,&log,index,preparation_phase_end)?;
                        checked(log.lock(),"JOURNAL_LOCK")?.rows[index]["original_state_at_preflight"] = checked(serde_json::to_value(reply.command_progress),"C_PREFLIGHT_CODEC")?;
                        event(&log,index,if resumed {"retained_prior_release_preflight"} else {"retained_held_preflight"},
                            json!({"command_sha256":hash(prepared[&index].command_id.as_bytes()),"request_sha256":command.request_sha256_hex(),
                                "transaction_id_hex":reply.transaction_id_hex,"current_progress":reply.command_progress,"no_new_proof":true}))
                    })();
                    let stopped=if completing_remaining { session.stop_with_terminal_snapshot() } else { session.stop() };
                    outcome?; stopped?;
                    checked(results.send(index),"RETAINED_RECHECK_RESULTS")?;
                }
                Ok(())
            });
        }
        drop(results);
        for index in (if completing_remaining { 2 } else { 1 })..=count {
            checked(send.send(index), "RETAINED_RECHECK_QUEUE")?;
        }
        drop(send);
        let mut rechecked = BTreeSet::new();
        while Instant::now() < preparation_phase_end
            && rechecked.len() < count - usize::from(completing_remaining)
        {
            match result_rx.recv_timeout(Duration::from_millis(100)) {
                Ok(index) => {
                    need(rechecked.insert(index), "RETAINED_RECHECK_DUPLICATE")?;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => (),
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        workers.cancel.store(true, Ordering::Release);
        workers.join()?;
        need(
            rechecked.len() == count - usize::from(completing_remaining),
            "RETAINED_ALL_SELECTED_NOT_HELD",
        )?;
        let resumed = completing_remaining
            || !checked(log.lock(), "JOURNAL_LOCK")?.rows[1]["prior_offer"].is_null();
        let selected_held = if completing_remaining {
            checked(log.lock(), "JOURNAL_LOCK")?
                .rows
                .iter()
                .take(101)
                .skip(2)
                .filter(|row| row["original_state_at_preflight"] == "proved_held")
                .count()
        } else {
            if resumed { 99 } else { 100 }
        };
        event(
            log,
            usize::MAX,
            if resumed {
                "all_original_proofs_rechecked_before_new_offers"
            } else {
                "all_genuine_proofs_held_before_offer"
            },
            json!({"count":count,"held_count":selected_held,"previously_released_count":count-selected_held-usize::from(completing_remaining),"completed_before_c_count":usize::from(completing_remaining),
                "scope":"NEW_DRIVER_SELECTED_ORIGINAL_IDENTITIES_RECHECKED","historical_population":1000,"new_proof_jobs":0}),
        )?;
        held_preparation_deadline = Some(
            (preparation_phase_end + Duration::from_secs(input.bounds.age_seconds))
                .min(operational_end(log, preparation_phase_end)?),
        );
    } else if matches!(cell, "M4" | "M4_CAPACITY") {
        let proof_threads = concurrent
            .preparation_resources
            .as_ref()
            .map(|v| v.shared_proof_threads)
            .unwrap_or(4);
        let preparation_measurement =
            PreparationMeasurement::begin(checked(log.lock(), "JOURNAL_LOCK")?.origin);
        let shared_pool = Arc::new(checked(
            rayon::ThreadPoolBuilder::new()
                .num_threads(proof_threads)
                .build(),
            "SHARED_PREPARATION_POOL",
        )?);
        need(
            shared_pool.current_num_threads() == proof_threads,
            "SHARED_PREPARATION_POOL_READBACK",
        )?;
        let preparation_environment = checked(
            environment.clone().with_shared_proof_pool(shared_pool),
            "SHARED_PREPARATION_ENVIRONMENT",
        )?;
        event(
            log,
            usize::MAX,
            "m4_shared_proof_pool_selected",
            json!({
            "pool_width":proof_threads,"active_preparers":concurrent.preparation_workers,
            "preparation_resources":concurrent.preparation_resources,
            "scope":"M4_before_offer_only","config_proof_threads_unchanged":2}),
        )?;
        if release_v3(plan) {
            make_dir(&plan.output_directory.join("preparation-anchors"))?;
        }
        let initial_resources = preparation_resources(&plan.run_directory);
        let preparation_started = Instant::now();
        let preparation_deadline = if observing {
            preparation_phase_end
        } else {
            preparation_started + Duration::from_secs(concurrent.preparation_deadline_seconds)
        };
        held_preparation_deadline = Some(preparation_deadline);
        let (send, receive) = mpsc::sync_channel::<usize>(count);
        let receive = Arc::new(Mutex::new(receive));
        let (results, result_rx) = mpsc::sync_channel(count);
        let actions = Arc::new(plan.actions.clone());
        let slots = Arc::new(slots.clone());
        let mut threads = Threads::new();
        for _ in 0..concurrent.preparation_workers {
            let (receive, results, actions, slots, environment, log, cancel) = (
                receive.clone(),
                results.clone(),
                actions.clone(),
                slots.clone(),
                preparation_environment.clone(),
                log.clone(),
                threads.cancel.clone(),
            );
            let retries = concurrent.retry_rounds;
            let capture_age = release_v3(plan);
            threads.spawn(move || {
                while let Some(index) = next_job(&receive, &cancel) {
                    let deadline = if observing {
                        preparation_deadline
                    } else {
                        (Instant::now() + Duration::from_secs(ACTION_SECONDS))
                            .min(preparation_deadline)
                    };
                    let result = if Instant::now() < preparation_deadline {
                        prepare(
                            &environment,
                            &slots[&actions[index].sender_config],
                            &actions[index],
                            index,
                            &log,
                            retries,
                            deadline,
                            capture_age,
                        )
                    } else {
                        Err(Failure(if observing {
                            "EXECUTION_SAFETY_LIMIT_UNKNOWN"
                        } else {
                            "PREPARATION_WINDOW_EXHAUSTED"
                        }))
                    };
                    if results.send((index, result)).is_err() {
                        break;
                    }
                }
                Ok(())
            });
        }
        drop(results);
        // The amended healthy profile validates a representative batch through
        // the same real preparation path before committing the remaining work.
        // All subset authorizations remain part of the declared corpus. New
        // resource plans exercise at least two waves of selected preparers;
        // field-absent historical healthy plans retain their eight-slot gate.
        let subset = if concurrent.preparation_deadline_seconds == 14400 {
            concurrent
                .preparation_resources
                .as_ref()
                .map(|v| v.representative_subset)
                .unwrap_or(8)
        } else {
            count
        };
        for index in 1..=subset {
            checked(send.send(index), "PREPARATION_QUEUE")?;
        }
        let mut pending_sender = if subset < count {
            Some(send)
        } else {
            drop(send);
            None
        };
        let mut completed = 0;
        let mut preparation_genuine_failure = false;
        loop {
            let Some(left) = preparation_deadline.checked_duration_since(Instant::now()) else {
                event(
                    log,
                    usize::MAX,
                    "m4_preparation_result_deadline",
                    json!({"completed":completed,"planned":count}),
                )?;
                break;
            };
            let (index, result) = match result_rx.recv_timeout(left) {
                Ok(value) => value,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    event(
                        log,
                        usize::MAX,
                        "m4_preparation_result_deadline",
                        json!({"completed":completed,"planned":count}),
                    )?;
                    break;
                }
            };
            completed += 1;
            match result {
                Ok(value) => {
                    prepared.insert(index, value);
                }
                Err(error) => {
                    event(log, index, "failure", json!(error.0))?;
                    if observing && !safety_error(error.0) {
                        preparation_genuine_failure = true;
                        threads.cancel.store(true, Ordering::Release);
                    }
                }
            }
            if completed == subset {
                if let Some(send) = pending_sender.take() {
                    let elapsed = preparation_started.elapsed();
                    let capacity = preparation_capacity(
                        elapsed,
                        subset,
                        count,
                        Duration::from_secs(concurrent.preparation_deadline_seconds),
                    );
                    let subset_resources = preparation_resources(&plan.run_directory);
                    let resource_capacity = preparation_resource_capacity(
                        &initial_resources,
                        &subset_resources,
                        subset,
                        count,
                    );
                    let admitted =
                        prepared.len() == subset && (observing || capacity) && resource_capacity;
                    preparation_genuine_failure |= observing && !resource_capacity;
                    event(
                        log,
                        usize::MAX,
                        "m4_representative_subset_capacity",
                        json!({
                            "planned_subset":subset,"prepared_subset":prepared.len(),
                        "initial_resources":initial_resources,"subset_resources":subset_resources,
                        "resource_capacity":resource_capacity,"memory_available_reserve_bytes":16 * 1024_u64.pow(3),
                        "filesystem_reserve_bytes":1024_u64.pow(3),
                            "elapsed_ns":elapsed.as_nanos().to_string(),
                            "preparation_budget_seconds":concurrent.preparation_deadline_seconds,
                            "projection_margin_numerator":3,"projection_margin_denominator":2,
                            "preparation_reserve_seconds":120,"continue_full_corpus":admitted,
                            "subset_included_in_full_corpus":true,
                            "timing_policy":plan.timing_policy,"time_forecast_fits":capacity,
                            "reason":"time_projection_advisory_only_under_completion_observation; actual_resource_guard_retained"
                        }),
                    )?;
                    if admitted {
                        for next in subset + 1..=count {
                            checked(send.send(next), "PREPARATION_QUEUE")?;
                        }
                    }
                    // Closing the queue also stops all workers when the subset
                    // fails. No offer window can follow an incomplete population.
                    drop(send);
                }
            }
        }
        drop(pending_sender);
        threads.cancel.store(true, Ordering::Release);
        let preparation_joined = threads.join();
        let preparation_measurement = preparation_measurement.finish();
        if prepared.len() != count {
            event(
                log,
                usize::MAX,
                "m4_preparation_finished_incomplete",
                json!({"planned":count,"prepared":prepared.len(),"measurement":preparation_measurement}),
            )?;
            for index in 1..=count {
                event(
                    log,
                    index,
                    "preparation_no_offer",
                    json!(if observing
                        && !preparation_genuine_failure
                        && Instant::now() >= preparation_deadline
                    {
                        "EXECUTION_SAFETY_LIMIT_NOT_DISPATCHED"
                    } else if prepared.contains_key(&index) {
                        "PREPARATION_POPULATION_INCOMPLETE_HELD_NO_RELEASE"
                    } else {
                        "PREPARATION_FAILED_OR_NOT_REACHED_NO_OFFER"
                    }),
                )?;
            }
            preparation_joined?;
            return Err(Failure(
                if observing
                    && !preparation_genuine_failure
                    && Instant::now() >= preparation_deadline
                {
                    "EXECUTION_SAFETY_LIMIT_UNKNOWN"
                } else {
                    "GENUINE_HELD_POPULATION_INCOMPLETE"
                },
            ));
        }
        preparation_joined?;
        event(
            log,
            usize::MAX,
            "all_genuine_proofs_held_before_offer",
            json!({"count":count,"active_sender_limit":concurrent.preparation_workers,
                "measurement":preparation_measurement}),
        )?;
        if release_v3(plan) {
            require_preparation_closed_anchors(&prepared, count, log)?;
        }
    }
    let recipient_slot = &slots[&plan.actions[1].recipient_config];
    let recipient_environment = if completing_remaining {
        let txs = retained
            .unwrap()
            .remaining_bindings
            .iter()
            .map(|b| {
                checked(
                    checked(hex::decode(&b.original_transaction_id_hex), "C_TX")?.try_into(),
                    "C_TX",
                )
            })
            .collect::<Result<Vec<[u8; 32]>>>()?;
        lifecycle::inventory(
            environment,
            recipient_slot,
            &checked(log.lock(), "JOURNAL_LOCK")?
                .directory
                .join("baseline-recipient-inventory.json"),
            preparation_phase_end,
        )?;
        checked(
            environment.clone().with_selected_recipient_observation(txs),
            "C_RECIPIENT_SCOPE",
        )?
    } else {
        environment.clone()
    };
    let recipient = Session::open(
        &recipient_environment,
        recipient_slot,
        usize::MAX,
        log,
        if observing {
            preparation_phase_end
        } else if release_v3(plan) && cell == "M4" {
            (Instant::now() + Duration::from_secs(concurrent.action_deadline_seconds))
                .min(held_preparation_deadline.ok_or(Failure("M4_AGE_PREPARATION_DEADLINE"))?)
        } else {
            Instant::now() + Duration::from_secs(concurrent.action_deadline_seconds)
        },
    )?;
    // This is the ordinary recipient admission already required before offers.
    // No additional recipient Sync or wallet reopening is used for age evidence.
    if release_v3(plan) && cell == "M4" {
        let age_recorded = (|| -> Result<()> {
            let output_directory = checked(log.lock(), "JOURNAL_LOCK")?.directory.clone();
            match verify_held_age(
                plan,
                slots,
                &prepared,
                log,
                held_preparation_deadline.ok_or(Failure("M4_AGE_PREPARATION_DEADLINE"))?,
                retained,
                &output_directory,
            ) {
                Ok(mut receipt) => {
                    receipt["age_receipt_returned_ns"] =
                        json!(ns(checked(log.lock(), "JOURNAL_LOCK")?.origin));
                    event(log, usize::MAX, "m4_public_age_verified", receipt)?;
                }
                Err(error) => {
                    record_age_refusal(log, count, error)?;
                    return Err(error);
                }
            }
            Ok(())
        })();
        if let Err(error) = age_recorded {
            if completing_remaining {
                recipient.stop_with_terminal_snapshot()?;
            } else {
                recipient.stop()?;
            }
            return Err(error);
        }
    }
    let (send, receive) = mpsc::sync_channel::<Job>(count);
    let receive = Arc::new(Mutex::new(receive));
    let (ready, ready_rx) = mpsc::sync_channel::<Ready>(count);
    let mut threads = Threads::new();
    for _ in 0..concurrent.issuer_workers {
        let (receive, ready, environment, log, cancel) = (
            receive.clone(),
            ready.clone(),
            environment.clone(),
            log.clone(),
            threads.cancel.clone(),
        );
        let retries = concurrent.retry_rounds;
        threads.spawn(move || {
            while let Some(job) = next_job(&receive, &cancel) {
                if observing && cancel.load(Ordering::Acquire) {
                    break;
                }
                if !admit_queued_job(&job, observing, &log)? {
                    continue;
                }
                let result = (|| -> Result<()> {
                    let scoped = if completing_remaining {
                        slice_c_sender_environment(
                            &environment,
                            &job.slot,
                            job.prepared.as_ref().ok_or(Failure("C_PREPARED"))?,
                            &log,
                            job.index,
                            job.deadline,
                            false,
                        )?
                    } else {
                        environment.clone()
                    };
                    let sender = Session::open(&scoped, &job.slot, job.index, &log, job.deadline)?;
                    let issued = issue(
                        &sender,
                        &job.action,
                        job.index,
                        job.prepared.as_ref(),
                        &log,
                        retries,
                        job.deadline,
                    );
                    // Even a deadline/error can have an actually observed transaction ID.
                    // It is only a late observation target, never permission for a new request.
                    let tx = match &issued {
                        Ok(tx) => Some(tx.clone()),
                        Err(_) => checked(log.lock(), "JOURNAL_LOCK")?.rows[job.index]["tx_id_hex"]
                            .as_str()
                            .map(str::to_owned),
                    };
                    if let Some(tx) = tx {
                        checked(
                            ready.send(Ready::new(job.index, tx, job.target_deadline)),
                            "RECIPIENT_QUEUE",
                        )?;
                    }
                    let stopped = if completing_remaining {
                        sender.stop_with_terminal_snapshot()
                    } else {
                        sender.stop()
                    };
                    stopped?;
                    if completing_remaining {
                        let directory = checked(log.lock(), "JOURNAL_LOCK")?
                            .directory
                            .join("actions")
                            .join(format!("{:04}", job.index));
                        let inspection = checked(
                            environment.inspect_released_delivery(
                                &job.slot.config,
                                checked(
                                    checked(
                                        hex::decode(
                                            &job.prepared
                                                .as_ref()
                                                .ok_or(Failure("C_PREPARED"))?
                                                .command_id,
                                        ),
                                        "C_COMMAND",
                                    )?
                                    .try_into(),
                                    "C_COMMAND",
                                )?,
                                job.deadline,
                            ),
                            "C_FINAL_INSPECTION",
                        )?;
                        write_new(
                            &directory.join("final-delivery.json"),
                            &checked(serde_json::to_value(&inspection), "C_FINAL_CODEC")?,
                        )?;
                        let final_command = lifecycle::inspect(
                            &environment,
                            &job.slot,
                            &job.prepared
                                .as_ref()
                                .ok_or(Failure("C_PREPARED"))?
                                .command_id,
                            &directory.join("final-command.json"),
                            job.deadline,
                        )?;
                        let baseline: Value = checked(
                            serde_json::from_slice(&read(
                                &directory.join("baseline-command.json"),
                                MAX_PLAN,
                            )?),
                            "C_BASELINE_CODEC",
                        )?;
                        let final_value =
                            checked(serde_json::to_value(&final_command), "C_FINAL_CODEC")?;
                        for field in [
                            "network_id_hex",
                            "profile_id_hex",
                            "wallet_id_hex",
                            "command_id",
                            "kind",
                            "payload_sha256",
                            "outbox_sha256",
                            "transaction_id_hex",
                            "input_origins_hex",
                            "input_nullifiers_hex",
                            "owned_input_value_atomic",
                            "payment_amount_atomic",
                            "change_amount_atomic",
                            "fee_atomic",
                            "internal_counter_digest",
                            "external_counter_digest",
                        ] {
                            need(
                                baseline[field] == final_value[field],
                                "C_ORIGINAL_AUTHORITY_CHANGED",
                            )?;
                        }
                        lifecycle::inventory(
                            &environment,
                            &job.slot,
                            &directory.join("final-sender-inventory.json"),
                            job.deadline,
                        )?;
                    }
                    issued?;
                    event(&log, job.index, "issuer_cycle_complete", Value::Null)
                })();
                if let Err(error) = result {
                    event(&log, job.index, "failure", json!(error.0))?;
                    if observing && !safety_error(error.0) {
                        return Err(error);
                    }
                }
            }
            Ok(())
        });
    }
    drop(ready);
    let interval = Duration::from_millis(concurrent.arrival_interval_ms);
    let resumed = completing_remaining
        || !checked(log.lock(), "JOURNAL_LOCK")?.rows[1]["prior_offer"].is_null();
    let prior_c_offered_count = if completing_remaining {
        slice_c_prior_offer_count(&checked(log.lock(), "JOURNAL_LOCK")?.rows)
    } else {
        0
    };
    let new_offer_count = count - usize::from(resumed) - prior_c_offered_count;
    let offered_duration = Duration::from_millis(if retained.is_some() {
        new_offer_count as u64 * concurrent.arrival_interval_ms
    } else {
        concurrent.offered_interval_ms
    });
    let offer_origin = Instant::now();
    let offer_end = offer_origin + offered_duration;
    let target_drain_end = offer_end + Duration::from_secs(concurrent.drain_seconds);
    let drain_end = if observing {
        let original = operational_end(log, target_drain_end)?;
        let original = retained.map_or(original, |r| {
            original
                .checked_sub(Duration::from_secs(r.bounds.join_seconds))
                .unwrap_or(phase_started)
        });
        if matches!(cell, "M4" | "M4_CAPACITY") {
            original.min(if let Some(r) = retained {
                phase_started
                    + Duration::from_secs(
                        r.bounds.reopen_seconds + r.bounds.age_seconds + r.bounds.release_seconds,
                    )
            } else {
                offer_origin + Duration::from_secs(if cell == "M4" { 7200 } else { 1800 })
            })
        } else {
            original
        }
    } else {
        target_drain_end
    };
    if observing {
        checked(log.lock(), "JOURNAL_LOCK")?.safety_deadline = Some(drain_end);
    }
    let age_to_offer = if release_v3(plan) && cell == "M4" {
        let guard = checked(log.lock(), "JOURNAL_LOCK")?;
        let earliest =
            guard.capacity_observation["public_age"]["final_tip_observation_driver_bounds_ns"][0]
                .as_u64()
                .ok_or(Failure("M4_AGE_FINAL_OBSERVATION_CLOCK"))?;
        Some(
            u64::try_from(offer_origin.duration_since(guard.origin).as_nanos())
                .map_err(|_| Failure("M4_AGE_FINAL_OBSERVATION_CLOCK"))?
                .saturating_sub(earliest),
        )
    } else {
        None
    };
    let mut offer_detail = json!({"count":new_offer_count,"selected_original_count":count,
        "previously_offered_observed_count":if completing_remaining {prior_c_offered_count} else {usize::from(resumed)},
        "completed_before_c_count":usize::from(completing_remaining),
        "arrival_interval_ms":concurrent.arrival_interval_ms,"offered_interval_ms":offered_duration.as_millis(),
        "drain_seconds":concurrent.drain_seconds});
    if let Some(gap) = age_to_offer {
        offer_detail["final_tip_observation_to_offer_origin_upper_bound_ns"] = json!(gap);
        offer_detail["age_scope"] = json!(if completing_remaining {
            "completed1 carried; remaining99 authenticated before release; prior C offers retain original clocks; head may advance"
        } else if resumed {
            "bounded observation before99 new offers; prior1 already offered; head may advance"
        } else {
            "bounded preoffer observation; head may advance after observation"
        });
    }
    event(log, usize::MAX, "fixed_offer_window_started", offer_detail)?;
    let (offers_log, actions, offer_slots, cancel) = (
        log.clone(),
        plan.actions.clone(),
        slots.clone(),
        threads.cancel.clone(),
    );
    threads.spawn(move || -> Result<()> {
        let mut last_offer = None;
        let mut c_offer_ordinal=0;
        for index in 1..=count {
            if cancel.load(Ordering::Acquire) {
                return Ok(());
            }
            if completing_remaining && index == 1 { continue; }
            if completing_remaining && checked(offers_log.lock(),"JOURNAL_LOCK")?.rows[index]["prior_offer"].is_object() {
                let job=Job { index, action:actions[index].clone(), slot:offer_slots[&actions[index].sender_config].clone(),prepared:prepared.remove(&index),offered:Instant::now(),deadline:drain_end,target_deadline:offer_origin };
                checked(send.send(job),"C_PRIOR_QUEUE")?;
                continue;
            }
            if resumed && index == 1 {
                let job = Job { index, action: actions[index].clone(),
                    slot: offer_slots[&actions[index].sender_config].clone(),
                    prepared: prepared.remove(&index), offered: Instant::now(),
                    deadline: drain_end, target_deadline: offer_origin };
                checked(send.send(job), "PRIOR_OBSERVATION_QUEUE")?;
                continue;
            }
            let ordinal = if completing_remaining { let n=c_offer_ordinal;c_offer_ordinal+=1;n } else {index - 1 - usize::from(resumed)};
            let planned = offer_origin + interval * ordinal as u32;
            let due = next_offer_time(planned, last_offer, interval, observing);
            if let Some(left) = offer_wait_end(due,drain_end,observing).checked_duration_since(Instant::now()) {
                thread::sleep(left);
            }
            if cancel.load(Ordering::Acquire) {
                return Ok(());
            }
            if Instant::now() >= if observing { drain_end } else { offer_end } {
                event(
                    &offers_log,
                    index,
                    "not_dispatched",
                    json!(if observing { "EXECUTION_SAFETY_LIMIT_NOT_DISPATCHED" } else { "FIXED_OFFER_WINDOW_MISSED" }),
                )?;
                continue;
            }
            let offered = Instant::now();
            last_offer = Some(offered);
            user_action(
                &offers_log,
                index,
                offered,
                json!({"scheduled_offset_ms":interval.as_millis()*ordinal as u128,
                    "offer_lateness_ns":offered.duration_since(planned).as_nanos().to_string(),
                    "offered_after_target_window":offered>=offer_end,
                    "offered_after_target_drain":offered>=target_drain_end}),
            )?;
            let deadline = (offered + Duration::from_secs(actions[index].deadline_seconds)).min(target_drain_end);
            if observing || actions[index].deadline_seconds == 600 {
                let origin = checked(offers_log.lock(), "JOURNAL_LOCK")?.origin;
                event(&offers_log,index,"effective_action_deadline",json!({"deadline_ns":u64::try_from(deadline.duration_since(origin).as_nanos()).unwrap_or(u64::MAX)}))?;
            }
            let job = Job {
                index,
                action: actions[index].clone(),
                slot: offer_slots[&actions[index].sender_config].clone(),
                prepared: prepared.remove(&index),
                offered,
                deadline: if observing { drain_end } else { deadline },
                target_deadline: deadline,
            };
            if send.try_send(job).is_err() {
                event(
                    &offers_log,
                    index,
                    "not_dispatched",
                    json!("BOUNDED_QUEUE_REFUSED"),
                )?;
            }
        }
        let producer_end = offer_wait_end(offer_end,drain_end,observing);
        if let Some(left) = producer_end.checked_duration_since(Instant::now()) {
            thread::sleep(left);
        }
        event(
            &offers_log,
            usize::MAX,
            "fixed_offer_window_ended",
            Value::Null,
        )?;
        drop(send);
        Ok(())
    });
    let late_limit = if observing {
        finite_attempts(drain_end, budget.interval)
    } else {
        (concurrent.drain_seconds * 1000 / concurrent.history_poll_interval_ms) as u32
    };
    let mut pending = VecDeque::new();
    let mut ready_closed = false;
    let mut last_report = Instant::now();
    let mut target_drain_recorded = false;
    while Instant::now() < drain_end {
        if observing && threads.cancel.load(Ordering::Acquire) {
            break;
        }
        if observing && !target_drain_recorded && Instant::now() >= target_drain_end {
            let mut guard = checked(log.lock(), "JOURNAL_LOCK")?;
            for row in &mut guard.rows {
                if row["timed_status_before_drain"].is_null() {
                    row["timed_status_before_drain"] = row["status"].clone();
                }
                row["target_status_at_drain_cutoff"] = row["status"].clone();
            }
            let target_ns = target_drain_end
                .duration_since(guard.origin)
                .as_nanos()
                .to_string();
            guard.emit(
                usize::MAX,
                "fixed_drain_target_ended_observation_continues",
                json!({"target_cutoff_ns":target_ns}),
            )?;
            target_drain_recorded = true;
        }
        loop {
            match ready_rx.try_recv() {
                Ok(value) => pending.push_back(value),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    ready_closed = true;
                    break;
                }
            }
        }
        // Fair bounded round-robin. Each transaction has an independent next-due
        // time and finite attempts, including every error; never a 20ms poll loop.
        let mut queried = 0;
        for _ in 0..pending.len() {
            let mut item = pending.pop_front().ok_or(Failure("RECIPIENT_QUEUE"))?;
            let now = Instant::now();
            if now >= drain_end {
                pending.push_back(item);
                break;
            }
            if queried < RECIPIENT_QUERY_BATCH && item.due(now, budget, late_limit) {
                let late = now >= item.deadline;
                item.attempted(now, budget);
                queried += 1;
                let cutoff = if !observing && release_v3(plan) && !late {
                    item.deadline.min(drain_end)
                } else {
                    drain_end
                };
                if recipient_query(&recipient, &item.tx, log, item.index, late, cutoff)? {
                    mark_finished(log, item.index)?;
                    continue;
                }
            }
            pending.push_back(item);
        }
        if last_report.elapsed() >= Duration::from_secs(10) {
            recipient.snapshot()?;
            last_report = Instant::now();
        }
        if ready_closed && pending.is_empty() && Instant::now() >= offer_end {
            break;
        }
        let now = Instant::now();
        let next = pending
            .iter()
            .filter(|i| {
                i.timely_attempts < budget.max || now >= i.deadline && i.late_attempts < late_limit
            })
            .map(|i| i.next_due)
            .min()
            .unwrap_or(now + budget.interval)
            .min(drain_end);
        let wait = next.saturating_duration_since(now).min(budget.interval);
        if !ready_closed {
            match ready_rx.recv_timeout(wait) {
                Ok(value) => pending.push_back(value),
                Err(mpsc::RecvTimeoutError::Disconnected) => ready_closed = true,
                Err(mpsc::RecvTimeoutError::Timeout) => (),
            }
        } else if !wait.is_zero() {
            thread::sleep(wait);
        }
    }
    // No query, new admission, or new observation window starts after cutoff.
    let cutoff_ns = ns(checked(log.lock(), "JOURNAL_LOCK")?.origin);
    event(
        log,
        usize::MAX,
        "fixed_drain_ended_before_cleanup",
        json!({"cutoff_ns":cutoff_ns}),
    )?;
    threads.cancel.store(true, Ordering::Release);
    let joined = threads.join();
    while let Ok(item) = ready_rx.try_recv() {
        event(
            log,
            item.index,
            "post_cutoff_receipt_unobserved",
            json!("NO_NEW_OBSERVATION_WINDOW"),
        )?;
        pending.push_back(item);
    }
    for item in pending {
        event(
            log,
            item.index,
            "failure",
            json!(if observing && joined.is_err() {
                "GENUINE_FAILURE_INTERRUPTED_OBSERVATION_UNKNOWN"
            } else if observing {
                "EXECUTION_SAFETY_LIMIT_UNKNOWN"
            } else {
                "DRAIN_RECIPIENT_WITNESS_UNKNOWN"
            }),
        )?;
    }
    let stopped = if completing_remaining {
        recipient.stop_with_terminal_snapshot()
    } else {
        recipient.stop()
    };
    stopped?;
    if completing_remaining {
        let end = operational_end(
            log,
            phase_started + Duration::from_secs(retained.unwrap().bounds.driver_max_seconds),
        )?;
        lifecycle::inventory(
            environment,
            recipient_slot,
            &checked(log.lock(), "JOURNAL_LOCK")?
                .directory
                .join("final-recipient-inventory.json"),
            end,
        )?;
    }
    joined?;
    Ok(())
}

fn initializer_settings_match(resources: &Value, selected: Option<usize>) -> bool {
    let width = selected.unwrap_or(8);
    (1..=32).contains(&width)
        && *resources
            == json!({
        "checkpoint_interval_ms":15000,"proof_workers":2,"initializer_proof_threads":width,
        "verification_workers":4,"node_proof_threads":1,"collector_workers":2,"max_pending":1024,
        "max_per_peer":32,"request_timeout_ms":30000,"engine_workers":1,
        "native_block_max_bytes":33554432,"aggregate_worker_budget":128})
}
fn shape(plan: &Plan, cell: &str) -> Result<()> {
    need(
        (plan.timing_policy.is_none() && plan.schema != "cec-wallet-end-to-end-plan-v6")
            || observation(plan) && plan.schema == "cec-wallet-end-to-end-plan-v6",
        "TIMING_POLICY_SCHEMA_REQUIRED",
    )?;
    if observation(plan) {
        need(
            matches!(
                cell,
                "M1" | "M2" | "M3" | "M4" | "M4_CAPACITY" | "M5" | "READINESS"
            ),
            "OBSERVATION_HEALTHY_CELL_REQUIRED",
        )?;
        let target = if matches!(cell, "M4" | "M4_CAPACITY") {
            600
        } else {
            300
        };
        need(
            plan.max_polls_per_action == target as u32
                && plan.actions.iter().all(|a| {
                    a.deadline_seconds
                        == if a.sample == Sample::Measured {
                            target
                        } else {
                            300
                        }
                }),
            "OBSERVATION_CELL_TARGET_CHANGED",
        )?;
    }
    need(
        plan.initializer_proof_threads
            .is_none_or(|width| (1..=32).contains(&width)),
        "INITIALIZER_PLAN_WIDTH",
    )?;
    need(
        (plan.schema == "cec-wallet-end-to-end-plan-v4"
            || plan.schema == "cec-wallet-end-to-end-plan-v5"
                && matches!(cell, "M4" | "M4_CAPACITY")
            || observation(plan))
            && plan.run_id.len() == 32
            && plan.run_manifest_sha256.len() == 64,
        "REFERENCE_PLAN_IDENTITY",
    )?;
    need(
        plan.poll_interval_ms == 1000
            && plan.max_polls_per_action == release_seconds(plan) as u32
            && plan.artifact_timeout_ms == 2000
            && plan.max_exact_retries == 2
            && plan.drain_seconds == Some(DRAIN_SECONDS),
        "REFERENCE_BUDGET_CHANGED",
    )?;
    need(
        plan.actions.iter().all(|a| {
            a.deadline_seconds
                == if a.sample == Sample::Measured {
                    release_seconds(plan)
                } else {
                    ACTION_SECONDS
                }
        }),
        "ACTION_BUDGET_CHANGED",
    )?;
    need(
        !release_v3(plan) || matches!(cell, "M4" | "M4_CAPACITY"),
        "V3_RELEASE_CELL_REQUIRED",
    )?;
    let measured = plan
        .actions
        .iter()
        .filter(|a| a.sample == Sample::Measured)
        .count();
    match cell {
        "PILOT" => {
            need(
                measured == 2
                    && plan.actions.len() == 2
                    && plan.serial_completion_seconds == Some(2 * ACTION_SECONDS)
                    && plan.actions[0].depends_on.is_none()
                    && plan.actions[1].depends_on == Some(0)
                    && plan.actions[1].sender_config == plan.actions[0].recipient_config,
                "PILOT_OWNED_SUCCESSOR_EDGE",
            )?;
        }
        "M1" => need(plan.actions.len() == 1 && measured == 1, "M1_POPULATION")?,
        "M2" => {
            need(plan.actions.len() == 6 && measured == 3, "M2_POPULATION")?;
            need(
                plan.serial_completion_seconds.is_none(),
                "M2_SERIAL_BUDGET_CHANGED",
            )?;
            for i in 0..3 {
                need(
                    plan.actions[i].sample == Sample::Warmup
                        && plan.actions[i + 3].sample == Sample::Measured
                        && plan.actions[i].sender_config == plan.actions[i + 3].sender_config
                        && plan.actions[i].recipient_config == plan.actions[i + 3].recipient_config,
                    "M2_RETAINED_PAIRS",
                )?;
            }
        }
        "READINESS" | "M3" | "M4" | "M4_CAPACITY" => {
            let count = match cell {
                "READINESS" => 10,
                "M4_CAPACITY" => 64,
                "M3" => 100,
                _ => 1000,
            };
            need(
                measured == count
                    && plan.actions.len() == count + 1
                    && plan.actions[0].sample == Sample::Warmup,
                "BULK_POPULATION",
            )?;
            let senders = plan
                .actions
                .iter()
                .map(|a| &a.sender_config)
                .collect::<BTreeSet<_>>();
            need(senders.len() == count + 1, "BULK_SENDER_REUSED")?;
            need(
                plan.actions[1..].iter().all(|a| {
                    a.recipient_config == plan.actions[1].recipient_config
                        && a.depends_on.is_none()
                        && a.sample == Sample::Measured
                }),
                "BULK_SHARED_RECIPIENT",
            )?;
        }
        "M5" => {
            need(
                measured == 16
                    && plan.actions.len() == 16
                    && plan.serial_completion_seconds == Some(16 * ACTION_SECONDS),
                "M5_POPULATION",
            )?;
            for index in 0..16 {
                let row = &plan.actions[index];
                need(
                    row.depends_on
                        == if index % 8 == 0 {
                            None
                        } else {
                            Some(index - 1)
                        },
                    "M5_CHAIN_EDGES",
                )?;
                if index % 8 != 0 {
                    need(
                        row.sender_config == plan.actions[index - 1].recipient_config,
                        "M5_OWNED_SUCCESSOR_EDGE",
                    )?;
                }
            }
        }
        _ => return Err(Failure("CELL_REQUIRED")),
    }
    if cell != "M5" && cell != "PILOT" {
        need(
            plan.actions.iter().all(|a| a.depends_on.is_none()),
            "UNEXPECTED_DEPENDENCY",
        )?;
    }
    Ok(())
}
fn validate_config(path: &Path, plan: &Plan, manifest: &Value) -> Result<(PathBuf, PathBuf)> {
    inside(&plan.run_directory, path)?;
    let raw = read(path, MAX_CONFIG)?;
    let relative = checked(path.strip_prefix(&plan.run_directory), "CONFIG_PATH")?
        .to_str()
        .ok_or(Failure("CONFIG_PATH"))?;
    need(
        manifest["immutable_files_sha256"][relative].as_str() == Some(hash(&raw).as_str()),
        "CONFIG_NOT_PINNED",
    )?;
    let config: Value = checked(serde_json::from_slice(&raw), "CONFIG_ENCODING")?;
    need(
        config["proof_threads"].as_u64().unwrap_or(2) == 2,
        "PROOF_THREADS_CHANGED",
    )?;
    let api: std::net::SocketAddr = checked(
        config["api_address"]
            .as_str()
            .ok_or(Failure("CONFIG_API"))?
            .parse(),
        "CONFIG_API",
    )?;
    need(api.ip().is_loopback(), "LOOPBACK_REQUIRED")?;
    let wallet = PathBuf::from(
        config["wallet_dir"]
            .as_str()
            .ok_or(Failure("CONFIG_WALLET"))?,
    );
    let keyring = PathBuf::from(
        config["keyring_dir"]
            .as_str()
            .ok_or(Failure("CONFIG_KEYRING"))?,
    );
    for directory in [&wallet, &keyring] {
        inside(&plan.run_directory, directory)?;
        private(directory, true)?;
    }
    for name in [
        "engine_genesis_file",
        "native_observer",
        "crypto_profile",
        "crypto_lock",
        "verification_key",
        "cargo_lock",
    ] {
        let input = PathBuf::from(config[name].as_str().ok_or(Failure("CONFIG_TRUST_INPUT"))?);
        inside(&plan.run_directory, &input)?;
        checked(
            trust_inputs::verify(
                manifest,
                &plan.run_directory,
                name,
                &input,
                &file_hash(&input)?,
            ),
            "TRUST_INPUT_CHANGED",
        )?;
    }
    Ok((wallet, keyring))
}
fn translate_execution_end(value: u64) -> Result<(Instant, Value)> {
    let started = Instant::now();
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    need(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } == 0,
        "EXECUTION_CLOCK_UNAVAILABLE",
    )?;
    let sampled = checked(u64::try_from(now.tv_sec), "EXECUTION_CLOCK_RANGE")?
        .checked_mul(1_000_000_000)
        .and_then(|s| s.checked_add(u64::try_from(now.tv_nsec).ok()?))
        .ok_or(Failure("EXECUTION_CLOCK_RANGE"))?;
    let remaining = value
        .checked_sub(sampled)
        .ok_or(Failure("EXECUTION_SAFETY_LIMIT_UNKNOWN"))?;
    need(
        remaining > 0 && remaining <= 55_534_000_000_000,
        "EXECUTION_CLOCK_BOUND",
    )?;
    // Start was sampled before CLOCK_MONOTONIC: this conservative translation
    // cannot extend the supplied absolute end by time spent sampling it.
    let end = started + Duration::from_nanos(remaining);
    Ok((
        end,
        json!({"clock":"Linux_CLOCK_MONOTONIC","absolute_end_ns":value,
        "sampled_monotonic_ns":sampled,"remaining_at_sample_ns":remaining,
        "translation_sampling_ns":started.elapsed().as_nanos().to_string(),
        "translation":"single_conservative_Instant_translation_no_rearm"}),
    ))
}
fn export_stage_rows(rows: &[Value], retained: bool) -> Vec<Value> {
    if retained {
        rows.iter()
            .skip(1)
            .take(RETAINED_STAGE_PAYMENTS)
            .cloned()
            .collect()
    } else {
        rows.to_vec()
    }
}
fn run() -> Result<bool> {
    let driver_started = Instant::now();
    let mut args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let validate_only = args.first().is_some_and(|a| a == "--validate-plan");
    if validate_only {
        args.remove(0);
    }
    if args.first().is_some_and(|a| a == "--pilot-plan") {
        need(!validate_only, "VALIDATE_PLAN_HEALTHY_ONLY")?;
        return lifecycle::run(&args);
    }
    let extract =
        |args: &mut Vec<std::ffi::OsString>, flag: &str| -> Result<Option<std::ffi::OsString>> {
            let positions = args
                .iter()
                .enumerate()
                .filter(|(_, a)| *a == flag)
                .map(|(i, _)| i)
                .collect::<Vec<_>>();
            need(positions.len() <= 1, "RETAINED_ARGUMENT_DUPLICATE")?;
            if let Some(&i) = positions.first() {
                need(i + 1 < args.len(), "RETAINED_ARGUMENT_VALUE")?;
                let value = args.remove(i + 1);
                args.remove(i);
                Ok(Some(value))
            } else {
                Ok(None)
            }
        };
    let retained_path = extract(&mut args, "--retained-m4-input")?.map(PathBuf::from);
    let retained_sha = extract(&mut args, "--retained-m4-input-sha256")?;
    let delivery_height = extract(&mut args, "--delivery-authenticated-height")?
        .map(|v| {
            checked(
                v.to_str()
                    .ok_or(Failure("DELIVERY_HEIGHT_ENCODING"))?
                    .parse::<u64>(),
                "DELIVERY_HEIGHT_ENCODING",
            )
        })
        .transpose()?;
    need(
        retained_path.is_some() == retained_sha.is_some(),
        "RETAINED_FLAGS_REQUIRED_TOGETHER",
    )?;
    // Offline validation can additionally bind the exact selected manifest;
    // this mode never opens RuntimeEnvironment, wallets, native APIs or actors.
    let initializer_manifest =
        if validate_only && args.len() >= 2 && args[args.len() - 2] == "--initializer-manifest" {
            let path = PathBuf::from(args.pop().ok_or(Failure("INITIALIZER_MANIFEST_PATH"))?);
            args.pop();
            Some(path)
        } else {
            None
        };
    let supplied_end =
        if args.len() >= 2 && args[args.len() - 2] == "--execution-deadline-monotonic-ns" {
            let value = args.pop().ok_or(Failure("EXECUTION_DEADLINE_REQUIRED"))?;
            args.pop();
            Some(checked(
                value
                    .to_str()
                    .ok_or(Failure("EXECUTION_DEADLINE_ENCODING"))?
                    .parse::<u64>(),
                "EXECUTION_DEADLINE_ENCODING",
            )?)
        } else {
            None
        };
    need(
        (args.len() == 6 || args.len() == 8)
            && args[0] == "--cell"
            && args[2] == "--plan"
            && args[4] == "--socket-root"
            && (args.len() == 6 || args[6] == "--concurrent-plan"),
        "ARGUMENTS_REQUIRED",
    )?;
    let cell = args[1].to_str().ok_or(Failure("CELL_REQUIRED"))?.to_owned();
    let plan_path = PathBuf::from(&args[3]);
    let socket_root = PathBuf::from(&args[5]);
    if !validate_only {
        private(&socket_root, true)?;
        need(
            socket_root.is_absolute()
                && checked(socket_root.canonicalize(), "SOCKET_ROOT")? == socket_root
                && socket_root.as_os_str().as_encoded_bytes().len() < 80,
            "SHORT_SOCKET_ROOT_REQUIRED",
        )?;
    }
    let raw = read(&plan_path, MAX_PLAN)?;
    let plan: Plan = checked(serde_json::from_slice(&raw), "PLAN_ENCODING")?;
    shape(&plan, &cell)?;
    need(
        if observation(&plan) {
            validate_only || supplied_end.is_some()
        } else {
            supplied_end.is_none()
        },
        "EXECUTION_POLICY_DEADLINE_REQUIRED",
    )?;
    let (execution_end, execution_clock) = if !validate_only {
        if let Some(value) = supplied_end {
            let (end, record) = translate_execution_end(value)?;
            (Some(end), record)
        } else {
            (None, Value::Null)
        }
    } else {
        (None, Value::Null)
    };
    if let Some(width) = plan
        .initializer_proof_threads
        .filter(|_| retained_path.is_none())
    {
        need(
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(0)
                >= width,
            "INITIALIZER_PLAN_CPU_BUDGET_UNAVAILABLE",
        )?;
    }
    if !validate_only {
        private(&plan.run_directory, true)?;
        inside(&plan.run_directory, &plan_path)?;
    }
    let concurrent_raw = if matches!(cell.as_str(), "READINESS" | "M3" | "M4" | "M4_CAPACITY") {
        need(args.len() == 8, "CONCURRENT_PLAN_REQUIRED")?;
        let path = PathBuf::from(&args[7]);
        if !validate_only {
            inside(&plan.run_directory, &path)?;
        }
        Some(read(&path, MAX_PLAN)?)
    } else {
        need(args.len() == 6, "UNEXPECTED_CONCURRENT_PLAN")?;
        None
    };
    let concurrent: Option<ConcurrentPlan> = concurrent_raw
        .as_ref()
        .map(|bytes| checked(serde_json::from_slice(bytes), "CONCURRENT_PLAN_ENCODING"))
        .transpose()?;
    if let Some(value) = &concurrent {
        concurrent_shape(value, &plan_path, &plan, &cell)?;
        if value.release_profile.is_some() {
            need(
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(0)
                    >= release_spec(value.release_profile.as_deref().unwrap())
                        .unwrap()
                        .2,
                "M4_RELEASE_CPU_BUDGET_UNAVAILABLE",
            )?;
            if cell == "M4" && !validate_only && retained_path.is_none() {
                verify_capacity_prerequisite(value, &plan)?;
            }
        }
        if let Some(resources) = value
            .preparation_resources
            .as_ref()
            .filter(|_| retained_path.is_none())
        {
            need(
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(0)
                    >= resources.cpu_budget,
                "PREPARATION_CPU_BUDGET_UNAVAILABLE",
            )?;
        }
    }
    let retained_raw = retained_path
        .as_ref()
        .map(|path| read(path, 16 * MAX_PLAN))
        .transpose()?;
    let retained: Option<RetainedM4Input> = retained_raw
        .as_ref()
        .map(|raw| checked(serde_json::from_slice(raw), "RETAINED_INPUT_ENCODING"))
        .transpose()?;
    let (retained_preparations, retained_transactions, retained_prior) =
        if let Some(input) = &retained {
            need(
                cell == "M4"
                    && observation(&plan)
                    && concurrent.as_ref().is_some_and(|c| {
                        c.measured_actions == 1000 && c.arrival_interval_ms == 250
                    }),
                "RETAINED_M4_ONLY",
            )?;
            need(
                retained_sha.as_ref().and_then(|s| s.to_str())
                    == retained_raw.as_ref().map(|r| hash(r)).as_deref(),
                "RETAINED_INPUT_HASH",
            )?;
            let preparations = validate_retained(
                input,
                &plan,
                &plan_path,
                &PathBuf::from(&args[7]),
                &socket_root,
            )?;
            let control = input
                .original_cells
                .iter()
                .find(|c| c.cell == "M4_CAPACITY")
                .ok_or(Failure("RETAINED_CAPACITY_PRODUCER"))?;
            verify_capacity_prerequisite_adapter(
                concurrent
                    .as_ref()
                    .ok_or(Failure("CONCURRENT_PLAN_REQUIRED"))?,
                &plan,
                &control.producer.sha256,
            )?;
            preparations
        } else {
            (BTreeMap::new(), BTreeMap::new(), Value::Null)
        };
    let completing_remaining = slice_c(retained.as_ref());
    let observation_only = action1_only(retained.as_ref());
    let delivering = action1_delivery(retained.as_ref());
    need(
        if delivering || completing_remaining {
            validate_only && delivery_height.is_none()
                || delivery_height
                    .is_some_and(|h| h >= if completing_remaining { 656 } else { 605 })
        } else {
            delivery_height.is_none()
        },
        "DELIVERY_CURRENT_HEIGHT_REQUIRED",
    )?;
    let action1_phase = if delivering {
        ACTION1_DELIVERY_PHASE
    } else {
        ACTION1_PHASE
    };
    let action1_schema = if delivering {
        ACTION1_DELIVERY_TRACE_SCHEMA
    } else {
        ACTION1_TRACE_SCHEMA
    };
    if let Some(binding) = retained.as_ref().and_then(|r| r.delivery_binding.as_ref()) {
        for pin in [
            &binding.prior_checkpoint,
            &binding.prior_final_command,
            &binding.prior_signed_capture,
        ] {
            pin_verified(pin, (16 * MAX_PLAN) as u64)?;
        }
        let capture: Value = checked(
            serde_json::from_slice(&read(&binding.prior_signed_capture.path, 16 * MAX_PLAN)?),
            "DELIVERY_BASELINE_ENCODING",
        )?;
        need(
            capture["height"] == 605 && capture["validators"] == 9 && capture["status"] == "PASS",
            "DELIVERY_H605_BINDING",
        )?;
    }
    if observation_only {
        need(
            !retained_prior.is_null()
                && retained_prior["prior_offers"]
                    .as_array()
                    .is_some_and(|v| v.len() == 1 && v[0]["index"] == 1),
            "OBSERVATION_PRIOR_OFFER_REQUIRED",
        )?;
    }
    let evidence_directory = retained
        .as_ref()
        .map_or(plan.output_directory.clone(), |r| {
            r.new_output_directory.clone()
        });
    let execution_end = execution_end.map(|end| {
        retained.as_ref().map_or(end, |r| {
            end.min(driver_started + Duration::from_secs(r.bounds.driver_max_seconds))
        })
    });
    if validate_only {
        if let Some(path) = initializer_manifest {
            let raw = read(&path, MAX_PLAN)?;
            let manifest: Value = checked(
                serde_json::from_slice(&raw),
                "INITIALIZER_MANIFEST_ENCODING",
            )?;
            need(
                hash(&raw) == plan.run_manifest_sha256
                    && manifest["schema"] == "cec-lab-manifest-v0"
                    && manifest["run_id"] == plan.run_id
                    && manifest["mode"] == "cec"
                    && initializer_settings_match(
                        &manifest["resources"],
                        plan.initializer_proof_threads,
                    ),
                "RUN_N9_SETTINGS",
            )?;
        }
        println!(
            "LLWR_RUNTIME_PLAN_INITIALIZER_THREADS={}",
            plan.initializer_proof_threads.unwrap_or(8)
        );
        return Ok(true);
    }

    need(
        checked(plan.run_directory.canonicalize(), "RUN_PATH")? == plan.run_directory,
        "RUN_PATH",
    )?;
    let manifest_path = plan.run_directory.join("manifest.json");
    let manifest_raw = read(&manifest_path, 2 * 1024 * 1024)?;
    need(
        hash(&manifest_raw) == plan.run_manifest_sha256,
        "MANIFEST_CHANGED",
    )?;
    let manifest: Value = checked(serde_json::from_slice(&manifest_raw), "MANIFEST_ENCODING")?;
    need(
        manifest["schema"] == "cec-lab-manifest-v0"
            && manifest["run_id"] == plan.run_id
            && manifest["validators"]
                .as_array()
                .is_some_and(|rows| rows.len() == 9),
        "RUN_N9_BINDING",
    )?;
    need(
        manifest["mode"] == "cec"
            && initializer_settings_match(&manifest["resources"], plan.initializer_proof_threads),
        "RUN_N9_SETTINGS",
    )?;
    let output_parent = evidence_directory.parent().ok_or(Failure("OUTPUT_PATH"))?;
    inside(&plan.run_directory, output_parent)?;
    private(output_parent, true)?;
    need(
        evidence_directory.starts_with(plan.run_directory.join("evidence")),
        "RUN_LOCAL_EVIDENCE_REQUIRED",
    )?;
    // No second experiment may open or alter these retained wallet/keyring pairs.
    let benchmark_lock = checked(
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(plan.run_directory.join("wallet-benchmark.lock")),
        "BENCHMARK_LOCK",
    )?;
    private(&plan.run_directory.join("wallet-benchmark.lock"), false)?;
    checked(benchmark_lock.try_lock(), "BENCHMARK_ALREADY_RUNNING")?;
    let mut configs = BTreeSet::new();
    for (index, action) in plan.actions.iter().enumerate() {
        for path in [&action.sender_config, &action.recipient_config] {
            configs.insert(path.clone());
        }
        inside(&plan.run_directory, &action.request_file)?;
        let request = parse_request(action)?;
        let expected = if cell == "PILOT" {
            100 - index as u64
        } else if cell == "M5" {
            100 - (index % 8) as u64
        } else {
            100
        };
        need(
            request.amount == expected,
            "CANONICAL_ACTION_AMOUNT_CHANGED",
        )?;
    }
    let mut wallets = BTreeSet::new();
    let mut keyrings = BTreeSet::new();
    for path in &configs {
        let (wallet, keyring) = validate_config(path, &plan, &manifest)?;
        need(
            wallets.insert(wallet) && keyrings.insert(keyring),
            "ALIASED_PRIVATE_WALLETS",
        )?;
    }
    if cell == "M2" {
        need(configs.len() == 6, "M2_SIX_DISTINCT_WALLETS")?;
    }
    make_dir(&evidence_directory)?;
    if retained.is_none() {
        make_dir(&evidence_directory.join("clients"))?;
    }
    make_dir(&evidence_directory.join("reports"))?;
    let mut slots = BTreeMap::new();
    for (index, config) in configs.into_iter().enumerate() {
        let state = plan
            .output_directory
            .join("clients")
            .join(index.to_string());
        if retained.is_none() {
            make_dir(&state)?;
        } else {
            private(&state, true)?;
            // Even recipient context must exist before RuntimeClient::open.
            private(&state.join("context.json"), false)?;
        }
        let socket = socket_root.join(format!("w{index}.sock"));
        need(
            !socket.exists()
                && !{
                    let mut control = socket.as_os_str().to_os_string();
                    control.push(".control");
                    PathBuf::from(control).exists()
                },
            "SOCKET_ALREADY_EXISTS",
        )?;
        slots.insert(
            config.clone(),
            Slot {
                index,
                config,
                socket,
                client_state: state,
            },
        );
    }
    let journal = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(evidence_directory.join("events.jsonl")),
        "JOURNAL_IO",
    )?;
    let mut rows:Vec<Value>=plan.actions.iter().enumerate().map(|(index,action)|json!({"index":index,"sample":action.sample,
        "status":"NOT_RUN","error_code":null,"started_ns":null,"deadline_ns":null,"finished_ns":null,"timely":null,"observed_in_late_census":false,"timed_status_before_drain":null,
        "constructed":false,"offered":false,"dispatched":null,"admitted":null,"local_admitted":false,
        "authenticated_final":false,"checkpointed":false,"spendable":false,"tx_id_hex":null,
        "offsets_ns":{},"offset_intervals_ns":{},"syncs":[],"preparation":null,"recipient_query_error_counts":{},"query_counts":{},
        "missing_observations":{"dispatch":"only actual backend submit invocation can establish dispatch",
        "admission":"local Accepted is not validator admission; inspect actual backend admission stage",
        "native_cec":"reported separately by actual completed native turn counters"}})).collect();
    if observation(&plan) {
        for row in &mut rows {
            row["first_genuine_error_code"] = Value::Null;
            row["observed_error_codes"] = json!([]);
        }
    }
    for (index, tx) in &retained_transactions {
        preserve_original_held_transaction(&mut rows[*index], tx);
        rows[*index]["original_retained_command_sha256"] = json!(
            retained
                .as_ref()
                .ok_or(Failure("RETAINED_ORIGINAL_COMMAND"))?
                .entries[*index - 1]
                .command_sha256
        );
    }
    if completing_remaining {
        let c = retained
            .as_ref()
            .and_then(|r| r.completed_action1.as_ref())
            .ok_or(Failure("C_COMPLETED1_REQUIRED"))?;
        rows[1]["status"] = json!("LATE");
        rows[1]["completed_before_c"] = json!(true);
        rows[1]["completion_evidence"] = json!(c.independent_result);
        for field in ["authenticated_final", "checkpointed", "spendable"] {
            rows[1][field] = json!(true);
        }
        rows[1]["prior_offer"] = Value::Null;
        for row in rows.iter_mut().take(101).skip(2) {
            row["remaining_original_scope"] = json!(true);
            row["required_verified_height"] = json!(delivery_height);
        }
        for prior in &retained.as_ref().unwrap().prior_continuations {
            if let Some(pin) = &prior.trace {
                let trace: Value = checked(
                    serde_json::from_slice(&pin_bytes(pin, &plan.run_directory, 32 * MAX_PLAN)?),
                    "C_PRIOR_CODEC",
                )?;
                for old in trace["observations"]
                    .as_array()
                    .ok_or(Failure("C_PRIOR_ROWS"))?
                {
                    let index = old["index"].as_u64().ok_or(Failure("C_PRIOR_INDEX"))? as usize;
                    if (2..=100).contains(&index) && old["offered"] == true {
                        let mut offer = old.clone();
                        offer["trace"] = json!(pin);
                        offer["clock"] = trace["binding"]["clock"].clone();
                        rows[index]["prior_offer"] = offer;
                    } else if (2..=100).contains(&index) && old["prior_offer"].is_object() {
                        rows[index]["prior_offer"] = old["prior_offer"].clone();
                    }
                }
            }
        }
    }
    if !retained_prior.is_null() {
        rows[1]["prior_offer"] = retained_prior["prior_offers"][0].clone();
        rows[1]["offered"] = json!(false);
        rows[1]["status"] = json!("UNKNOWN");
        rows[1]["dispatched"] = Value::Null;
        rows[1]["started_ns"] = Value::Null;
        rows[1]["deadline_ns"] = Value::Null;
    }
    let origin = Instant::now();
    let log = Arc::new(Mutex::new(Evidence {
        directory: evidence_directory.clone(),
        journal,
        rows,
        failed: false,
        report_sequence: 0,
        report_refs: vec![],
        origin,
        poll: PollBudget::from_plan(&plan),
        resumes: BTreeMap::new(),
        capacity_observation: json!({}),
        execution_end,
        safety_deadline: execution_end,
    }));
    let mut metadata = json!({"schema":"cec-llwr-runtime-benchmark-binding-v1","arm":"B1","cell":cell,
        "timing_policy":plan.timing_policy,"execution_clock":execution_clock,
        "execution_deadline_monotonic_ns":supplied_end,
        "execution_deadline_ns":execution_end.map(|end|end.saturating_duration_since(origin).as_nanos().min(u64::MAX as u128) as u64),
        "reference_plan_sha256":hash(&raw),"concurrent_plan_sha256":concurrent_raw.as_ref().map(|v|hash(v)),
        "concurrent_reference_path_equal":concurrent.as_ref().map(|v|v.reference_plan_file == plan_path),
        "manifest_sha256":plan.run_manifest_sha256,
        "initializer_proof_threads":plan.initializer_proof_threads.unwrap_or(8),
        "adapter_sha256":file_hash(&checked(std::env::current_exe(),"EXECUTABLE_PATH")?)?,
        "clock":"shared-process-monotonic-offsets","runtime_retained":cell=="M2",
        "active_sender_limit":concurrent.as_ref().map(|v|v.issuer_workers).unwrap_or(1),
        "active_actor_limit":if cell=="M2"{6}else{concurrent.as_ref().map(|v|v.issuer_workers+1).unwrap_or(2)},
        "m4_preparation_workers":concurrent.as_ref().map(|v|v.preparation_workers),
        "actual_sender_proof_jobs_bound":concurrent.as_ref().map(|v|v.issuer_workers).unwrap_or(1),
        "sender_submission_pool_threads_bound":if cell=="M2"{6}else{concurrent.as_ref().map(|v|v.issuer_workers*2).unwrap_or(2)},
        "recipient_submission_pool_threads_allocated_bound":if cell=="M2"{6}else{2},
        "m4_preparation_shared_rayon_pool_width":if matches!(cell.as_str(),"M4"|"M4_CAPACITY"){concurrent.as_ref().map(|v|v.preparation_resources.as_ref().map(|r|r.shared_proof_threads).unwrap_or(4))}else{None},
        "m4_preparation_resources":if matches!(cell.as_str(),"M4"|"M4_CAPACITY"){concurrent.as_ref().and_then(|v|v.preparation_resources.as_ref())}else{None},
        "m4_preparation_sender_submission_pool_threads_allocated_bound":if matches!(cell.as_str(),"M4"|"M4_CAPACITY"){concurrent.as_ref().map(|v|v.preparation_workers*2)}else{None},
        "m4_preparation_proof_jobs_bound":if matches!(cell.as_str(),"M4"|"M4_CAPACITY"){concurrent.as_ref().map(|v|v.preparation_workers)}else{None},
        "recipient_proof_jobs":0,"recipient_observation_workers_separate":true,
        "shared_genesis_crypto":true,"global_rayon_env":std::env::var("RAYON_NUM_THREADS").ok(),
        "client_transport_file_io":null,"client_transport_file_io_reason":"RuntimeClient_public_API_has_no_logical_IO_counters",
        "per_admitted_wallet_proof_threads":2,"measured_denominator":plan.actions.iter().filter(|a|a.sample==Sample::Measured).count(),
        "arrival_interval_ms":concurrent.as_ref().map(|v|v.arrival_interval_ms),
        "measurement_profile":concurrent.as_ref().and_then(|v|v.measurement_profile.as_deref()),
        "release_profile":concurrent.as_ref().and_then(|v|v.release_profile.as_deref()),
        "release_lane_cpu_opportunities":concurrent.as_ref().and_then(|v|v.release_profile.as_deref()).and_then(release_spec).map(|spec|spec.2),
        "release_resource_scope":release_resource_scope(concurrent.as_ref().and_then(|v|v.release_profile.as_deref())),
        "offered_interval_ms":concurrent.as_ref().map(|v|v.offered_interval_ms),
        "status_poll_interval_ms":plan.poll_interval_ms,"recipient_poll_interval_ms":plan.poll_interval_ms,
        "max_polls_per_action_per_role":if observation(&plan){None}else{Some(plan.max_polls_per_action)},
        "target_max_polls_per_action_per_role":if observation(&plan){Some(plan.max_polls_per_action)}else{None},
        "operational_poll_attempt_ceiling_per_loop":execution_end.map(|end|finite_attempts(end,Duration::from_millis(plan.poll_interval_ms))),
        "operational_poll_bound_scope":if observation(&plan){Some("per_loop;actual_per_role_counts_in_rows.query_counts;errors_count;no_rearm")}else{None},
        "reference_artifact_timeout_ms":plan.artifact_timeout_ms,
        "transport_architecture_difference":"RuntimeClient uses actual IPC framed-response bound1800ms plus framing/actor admission waits; reference2000ms HTTP artifact timeout is not applied to IPC",
        "late_census_never_promotes_timely_status":true,
        "late_census_polls_per_original_per_role_max":if observation(&plan){None}else{Some(plan.drain_seconds.unwrap_or(0)*1000/plan.poll_interval_ms)},
        "target_late_census_polls_per_original_per_role_max":if observation(&plan){Some(plan.drain_seconds.unwrap_or(0)*1000/plan.poll_interval_ms)}else{None},
        "baseline_observer_roles":concurrent.as_ref().map(|v|v.observer_roles),
        "observation_architecture_difference":"daemon owns automatic authenticated observation per admitted wallet; driver owns one shared recipient DATA query role; baseline observer_roles are not a claim of matched daemon worker topology",
        "serial_completion_seconds":plan.serial_completion_seconds,
        "action_seconds":release_seconds(&plan),"drain_seconds":plan.drain_seconds,"m4_preparation_seconds":concurrent.as_ref().map(|v|v.preparation_deadline_seconds),
        "unknown_physical_io":"actual application logical IO only; physical device IO unavailable",
        "report_clock":"backend origin lies within recorded runtime start bounds; never invent exact cross-clock offsets",
        "cleanup":"fixed offer/drain deadlines; native proof shutdown may wait for uncancellable native work; owned-process supervisor required",
        "shared_crypto_counters":"per-actor intervals overlap; do not sum shared crypto checks",
        "recovery":"healthy ordinary arm; no automatic recovery policy is enabled by this driver"});
    if let Some(input) = &retained {
        metadata["retained_mode"] = json!(true);
        metadata["retained_stage_payments"] = json!(100);
        metadata["selected_action_indices"] = json!(input.selected_action_indices);
        metadata["out_of_stage"] = json!(900);
        metadata["out_of_stage_status"] = json!("NOT_RUN_IN_CONTINUATION_NOT_COUNTED_PASS");
        metadata["warmup_status"] = json!("NOT_RUN_IN_CONTINUATION");
        metadata["original_trace"] = json!(input.original_trace);
        metadata["original_events"] = json!(input.original_events);
        metadata["historical_preparation_clock"] = json!(input.historical_preparation_clock);
        metadata["retained_input_sha256"] = json!(retained_raw.as_ref().map(|r| hash(r)));
        metadata["measured_denominator"] = json!(100);
        metadata["prior_stage"] = retained_prior.clone();
        metadata["new_offer_population"] = json!(if retained_prior.is_null() { 100 } else { 99 });
        metadata["prior_offer_observation_population"] =
            json!(if retained_prior.is_null() { 0 } else { 1 });
        metadata["offered_interval_ms"] = json!(if retained_prior.is_null() {
            25000
        } else {
            24750
        });
        metadata["stage_scope"] =
            json!("OWNER_SELECTED_STAGE100_DIAGNOSTIC_ORIGINAL_FULL1000_PLAN_IMMUTABLE");
        metadata["m4_preparation_workers"] = json!(0);
        metadata["m4_preparation_resources"] = Value::Null;
        metadata["m4_preparation_sender_submission_pool_threads_allocated_bound"] = json!(0);
        metadata["retained_preflight_workers"] =
            json!(concurrent.as_ref().map(|c| c.issuer_workers));
        metadata["initializer_scope"] =
            json!("HISTORICAL_DECLARATION_NO_INITIALIZATION_IN_CONTINUATION");
        metadata["actual_sender_proof_jobs_bound"] = json!(0);
        metadata["m4_preparation_shared_rayon_pool_width"] = Value::Null;
        metadata["m4_preparation_proof_jobs_bound"] = json!(0);
    }
    if completing_remaining {
        let input = retained.as_ref().unwrap();
        metadata["execution_phase"] = json!(SLICE_C_PHASE);
        metadata["delivery_authenticated_height"] = json!(delivery_height);
        metadata["completed_before_c_count"] = json!(1);
        metadata["completed_action1"] = json!(input.completed_action1);
        metadata["prior_continuations"] = json!(input.prior_continuations);
        metadata["eligible_action_indices"] = json!((2..=100).collect::<Vec<_>>());
        metadata["new_offer_population"] = json!(99);
        metadata["prior_offer_observation_population"] = json!(0);
        let prior_count = slice_c_prior_offer_count(&checked(log.lock(), "JOURNAL_LOCK")?.rows);
        metadata["prior_c_offered_count"] = json!(prior_count);
        metadata["current_planned_offer_count"] = json!(99 - prior_count);
        metadata["offered_interval_ms"] = json!((99 - prior_count) * 250);
        metadata["stage_scope"] = json!("M4_COMPLETED1_REMAINING99_V1");
        make_dir(&evidence_directory.join("actions"))?;
    }
    if observation_only {
        metadata["execution_phase"] = json!(action1_phase);
        metadata["measured_denominator"] = json!(1);
        metadata["observed_action_indices"] = json!([1]);
        metadata["new_offer_population"] = json!(0);
        metadata["prior_offer_observation_population"] = json!(1);
        metadata["offered_interval_ms"] = Value::Null;
        metadata["stage_scope"] = json!(if delivering {
            "M4_ACTION1_ORIGINAL_DELIVERY_V1"
        } else {
            "M4_ACTION1_OBSERVATION_ONLY_V1"
        });
        metadata["delivery_authenticated_height"] = json!(delivery_height);
        metadata["active_sender_limit"] = json!(1);
        metadata["active_actor_limit"] = json!(2);
        metadata["sender_submission_pool_threads_bound"] = json!(if delivering { 1 } else { 0 });
        metadata["retained_preflight_workers"] = json!(1);
        metadata["observation_actor_slots"] = json!([
            slots[&plan.actions[1].sender_config].index,
            slots[&plan.actions[1].recipient_config].index
        ]);
        metadata["observation_actor_config_sha256"] = json!([
            retained.as_ref().unwrap().entries[0].sender_config.sha256,
            retained.as_ref().unwrap().entries[0]
                .recipient_config
                .sha256
        ]);
    }
    write_new(&evidence_directory.join("binding.json"), &metadata)?;
    write_new(
        &evidence_directory.join("initial-trace.json"),
        &json!({"schema":if observation_only { action1_schema } else { "cec-llwr-runtime-healthy-trace-v1" },
        "binding":metadata,"observations":if observation_only { vec![checked(log.lock(),"JOURNAL_LOCK")?.rows[1].clone()] } else { export_stage_rows(&checked(log.lock(),"JOURNAL_LOCK")?.rows,retained.is_some()) }}),
    )?;
    event(&log, usize::MAX, "shared_bootstrap_started", Value::Null)?;
    if cell == "M1" {
        user_action(&log, 0, Instant::now(), Value::Null)?;
    }
    let result = (|| -> Result<()> {
        let setup_deadline = if cell == "M1" {
            let guard = checked(log.lock(), "JOURNAL_LOCK")?;
            origin
                + Duration::from_nanos(
                    guard.rows[0]["deadline_ns"]
                        .as_u64()
                        .ok_or(Failure("COLD_DEADLINE"))?,
                )
        } else {
            Instant::now() + Duration::from_secs(PREPARATION_SECONDS)
        };
        let setup_deadline = operational_end(&log, setup_deadline)?;
        let setup_deadline = retained.as_ref().map_or(setup_deadline, |r| {
            setup_deadline.min(origin + Duration::from_secs(r.bounds.reopen_seconds))
        });
        let environment = RuntimeEnvironment::load_until(
            &plan.actions[if completing_remaining {
                2
            } else if retained.is_some() {
                1
            } else {
                0
            }]
            .sender_config,
            setup_deadline,
        )
        .map_err(|error| {
            Failure(
                if observation(&plan)
                    && error == RuntimeError::Deadline
                    && Instant::now() >= setup_deadline
                {
                    "EXECUTION_SAFETY_LIMIT_UNKNOWN"
                } else {
                    "SHARED_BOOTSTRAP"
                },
            )
        })?;
        event(&log, usize::MAX, "shared_bootstrap_complete", Value::Null)?;
        dispatch_observation_phase(
            observation_only,
            || {
                observe_action1(
                    &environment,
                    &slots,
                    &plan,
                    retained
                        .as_ref()
                        .ok_or(Failure("OBSERVATION_INPUT_REQUIRED"))?,
                    &retained_preparations,
                    &log,
                    delivery_height,
                )
            },
            || {
                if matches!(cell.as_str(), "READINESS" | "M3" | "M4" | "M4_CAPACITY") {
                    bulk(
                        &environment,
                        &slots,
                        &plan,
                        concurrent
                            .as_ref()
                            .ok_or(Failure("CONCURRENT_PLAN_REQUIRED"))?,
                        &cell,
                        &log,
                        retained.as_ref(),
                        &retained_preparations,
                    )
                } else {
                    serial(&environment, &slots, &plan, &cell, &log)
                }
            },
        )
    })();
    if let Err(error) = result {
        event(&log, usize::MAX, "cell_failure", json!(error.0))?;
    }
    let mut state = checked(log.lock(), "JOURNAL_LOCK")?;
    if observation_only {
        let row = state.rows[1].clone();
        need(
            row["offered"] == false && row["started_ns"].is_null() && row["deadline_ns"].is_null(),
            "OBSERVATION_NEW_OFFER_FORBIDDEN",
        )?;
        let complete = result.is_ok() && action1_complete(&row);
        let mut row = row;
        row["status"] = json!(if complete {
            "OBSERVED_COMPLETE"
        } else {
            "UNKNOWN"
        });
        row["timely"] = Value::Null;
        let value = json!({"schema":action1_schema,"arm":"B1","cell":"M4", "execution_phase":action1_phase,
            "binding":metadata,"status":if complete { "OBSERVED_COMPLETE" } else if result.is_err() { "FAILED" } else { "INCOMPLETE" },
            "completion_status":if complete { "COMPLETE" } else { "INCOMPLETE" },
            "execution_status":if result.is_ok() { if delivering { "DELIVERY_FINISHED" } else { "OBSERVATION_FINISHED" } } else { "FAILED" },
            "run_error":result.err().map(|e|e.0),"observations":[row],"actual_backend_report_files":state.report_refs,
            "measured_denominator":1,"new_offers":0,"new_financial_commands":0,"new_latency_samples":0,
            "selected100_status":"INCOMPLETE","actions2_to100":if delivering { "NOT_RUN_IN_SLICE_B2" } else { "NOT_RUN_IN_SLICE_B" },"finished_ns":ns(origin)});
        checked(state.journal.sync_all(), "JOURNAL_IO")?;
        write_new(&evidence_directory.join("trace.json"), &value)?;
        return Ok(complete);
    }
    if retained.is_some() {
        state.rows = export_stage_rows(&state.rows, true);
    }
    let safety_end = state.safety_deadline.unwrap_or(state.origin);
    let safety_end_ns = safety_end
        .saturating_duration_since(state.origin)
        .as_nanos()
        .min(u64::MAX as u128) as u64;
    let safety_elapsed = observation(&plan) && Instant::now() >= safety_end;
    let global_fatal = observation(&plan)
        && (result.as_ref().err().is_some_and(|e| !safety_error(e.0))
            || state
                .rows
                .iter()
                .any(|r| !r["first_genuine_error_code"].is_null()));
    let mut unresolved = 0;
    let mut timely = 0;
    let mut late = 0;
    let mut refused = 0;
    let mut not_dispatched = 0;
    for row in &mut state.rows {
        match row["status"].as_str() {
            Some("PASS") => timely += 1,
            Some("LATE") => late += 1,
            Some("FAIL") => refused += 1,
            Some("NOT_DISPATCHED") => not_dispatched += 1,
            _ => {
                if global_fatal
                    && (row["status"] == "NOT_RUN"
                        || row["status"] == "PENDING"
                            && row["offsets_ns"]["bounded_worker_admitted"].is_null())
                {
                    row["status"] = json!("NOT_DISPATCHED");
                    row["error_code"] = json!("GENUINE_FAILURE_CANCELLED_NOT_DISPATCHED");
                    not_dispatched += 1;
                } else if safety_elapsed && row["status"] == "NOT_RUN" {
                    row["status"] = json!("NOT_DISPATCHED");
                    row["error_code"] = json!("EXECUTION_SAFETY_LIMIT_NOT_DISPATCHED");
                    not_dispatched += 1;
                } else {
                    row["status"] = json!("UNKNOWN");
                    if safety_elapsed && row["error_code"].is_null() {
                        row["error_code"] = json!("EXECUTION_SAFETY_LIMIT_UNKNOWN");
                    }
                    unresolved += 1;
                }
            }
        }
    }
    let measured_pass = state
        .rows
        .iter()
        .filter(|row| row["sample"] == "measured" && row["status"] == "PASS")
        .count();
    let denominator = retained.as_ref().map_or_else(
        || {
            plan.actions
                .iter()
                .filter(|a| a.sample == Sample::Measured)
                .count()
        },
        |r| r.stage_payment_count,
    );
    let mut pass =
        result.is_ok() && !state.failed && unresolved == 0 && measured_pass == denominator;
    let completed = state
        .rows
        .iter()
        .filter(|r| completed_row(r, safety_end_ns))
        .count();
    let known_error = state.rows.iter().any(|r| {
        !r["first_genuine_error_code"].is_null()
            || r["error_code"].as_str().is_some_and(|e| !safety_error(e))
    });
    let complete =
        observation(&plan) && result.is_ok() && !known_error && completed == state.rows.len();
    let execution_status = if complete {
        "COMPLETE"
    } else if safety_elapsed
        && !known_error
        && result.as_ref().err().is_none_or(|e| safety_error(e.0))
    {
        "SAFETY_LIMIT"
    } else {
        "FAILED"
    };
    let mut final_value = json!({"schema":"cec-llwr-runtime-healthy-trace-v1","arm":"B1","cell":cell,
        "binding":metadata,"status":if pass{"PASS"}else{"FAIL"},"run_error":result.err().map(|e|e.0),
        "observations":state.rows,"actual_backend_report_files":state.report_refs,
        "counts_including_warmups":{"timely":timely,"late":late,"failed_or_refused":refused,
            "not_dispatched":not_dispatched,"unknown":unresolved},
        "measured_denominator":denominator,"measured_timely_spendable":measured_pass,
        "finished_ns":ns(origin),"stage_metrics_unavailable_are_null":true});
    publish_release_observation(&mut final_value, &cell, &state.capacity_observation);
    if cell == "M4_CAPACITY" {
        final_value["release_capacity_gate"] = capacity_gate(&final_value);
        pass &= final_value["release_capacity_gate"]["status"] == "PASS";
        final_value["status"] = json!(if pass { "PASS" } else { "FAIL" });
    }
    if observation(&plan) {
        final_value["target_status"] = final_value["status"].clone();
        final_value["completion_status"] = json!(if complete { "COMPLETE" } else { "INCOMPLETE" });
        final_value["execution_status"] = json!(execution_status);
        final_value["execution_safety_end_ns"] = json!(safety_end_ns);
        final_value["genuine_failure_seen"] = json!(known_error || global_fatal);
        final_value["completed_actions_including_warmups"] = json!(completed);
        pass = complete;
    }
    checked(state.journal.sync_all(), "JOURNAL_IO")?;
    write_new(&evidence_directory.join("trace.json"), &final_value)?;
    Ok(pass)
}
fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {
        eprintln!("LLWR_RUNTIME_BENCHMARK_PANIC_REDACTED")
    }));
    match run() {
        Ok(true) => {
            if std::env::args_os()
                .nth(1)
                .is_some_and(|a| a == "--validate-plan")
            {
                println!("LLWR_RUNTIME_HEALTHY_PLAN_VALIDATED_NO_EXECUTION");
            } else {
                println!("LLWR_RUNTIME_HEALTHY_TRACE_WRITTEN");
            }
            ExitCode::SUCCESS
        }
        Ok(false) => {
            eprintln!("LLWR_RUNTIME_HEALTHY_CELL_FAILED");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("{}", error.0);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod plan_tests {
    use super::*;
    #[test]
    #[ignore = "explicit public signed offline config and dedicated fresh component state; zero native launches"]
    fn signed_offline_admission_branches_and_four_workers() {
        fn must<T, E>(v: std::result::Result<T, E>, code: &'static str) -> T {
            v.unwrap_or_else(|_| panic!("{code}"))
        }
        fn measured_admit(
            environment: &RuntimeEnvironment,
            slot: &Slot,
            log: &Log,
            root: &Path,
            label: &str,
            options: RuntimeOpenOptions,
        ) -> RuntimeHandle {
            let called = Instant::now();
            let result = admit(
                environment,
                slot,
                slot.index,
                log,
                called + Duration::from_secs(300),
                options,
                true,
            );
            let returned = called.elapsed().as_nanos();
            let (runtime, bounds) = must(result, "COMPONENT_MEASURED_ADMISSION");
            let complete = bounds[1] - bounds[0];
            must(
                write_new(
                    &root.join(format!("{label}-complete.json")),
                    &json!({
                        "complete_admission_ns":complete,
                        "caller_including_observation_projection_ns":returned,
                        "projection_and_caller_overhead_ns":returned.saturating_sub(u128::from(complete)),
                        "cpu_ns":null,
                        "cpu_ns_reason":"wall_only_no_concurrent_process_cpu_attribution"
                    }),
                ),
                "COMPONENT_TIMING_WRITE",
            );
            runtime
        }
        fn measured_stop(runtime: RuntimeHandle, root: &Path, label: &str) {
            let started = Instant::now();
            must(runtime.shutdown(), "COMPONENT_STOP");
            must(
                write_new(
                    &root.join(format!("{label}-cleanup.json")),
                    &json!({"clean_shutdown_ns":started.elapsed().as_nanos()}),
                ),
                "COMPONENT_TIMING_WRITE",
            );
        }
        let template_path = PathBuf::from(
            std::env::var_os("CEC_LLWR_ADMISSION_CONFIG600").expect("COMPONENT_CONFIG_REQUIRED"),
        );
        let template: Value = must(
            serde_json::from_slice(&must(
                read(&template_path, MAX_CONFIG),
                "COMPONENT_CONFIG_READ",
            )),
            "COMPONENT_CONFIG_CODEC",
        );
        let root = template_path.parent().expect("COMPONENT_PARENT");
        let height: u64 = std::env::var("CEC_LLWR_ADMISSION_HEIGHT")
            .expect("COMPONENT_HEIGHT_REQUIRED")
            .parse()
            .expect("COMPONENT_HEIGHT_CODEC");
        assert!(height > 0 && height <= 8192, "COMPONENT_HEIGHT_BOUND");
        let sockets = PathBuf::from(
            std::env::var_os("CEC_LLWR_ADMISSION_SOCKET_ROOT").expect("COMPONENT_SOCKETS_REQUIRED"),
        );
        must(private(root, true), "COMPONENT_OWNER_ROOT");
        must(private(&sockets, true), "COMPONENT_OWNER_SOCKETS");
        let genesis_path = PathBuf::from(
            template["engine_genesis_file"]
                .as_str()
                .expect("COMPONENT_GENESIS"),
        );
        assert!(
            must(file_hash(&genesis_path), "COMPONENT_GENESIS_PIN")
                == template["expected_engine_sha256"],
            "COMPONENT_GENESIS_PIN"
        );
        let genesis: Value = must(
            serde_json::from_slice(&must(
                fs::read(&genesis_path),
                "COMPONENT_PUBLIC_GENESIS_READ",
            )),
            "COMPONENT_PUBLIC_GENESIS_CODEC",
        );
        let descriptor = must(
            cec_ledger::NetworkDescriptor::parse(&must(
                hex::decode(
                    genesis["app_state"]["network_descriptor_hex"]
                        .as_str()
                        .expect("COMPONENT_DESCRIPTOR"),
                ),
                "COMPONENT_DESCRIPTOR_CODEC",
            )),
            "COMPONENT_DESCRIPTOR_VALIDATION",
        );
        let mut slots = Vec::new();
        for index in 0..5 {
            let directory = root.join(format!("wallet-{index}"));
            must(
                fs::DirBuilder::new().mode(0o700).create(&directory),
                "COMPONENT_FRESH_DIRECTORY",
            );
            let mut config = template.clone();
            config["wallet_dir"] = json!(directory.join("wallet"));
            config["keyring_dir"] = json!(directory.join("keyring"));
            config["public_pages_v2"] = json!(directory.join("public"));
            config["history_cache"] = json!(root.join(format!("history-{index}")));
            drop(must(
                cec_wallet::Wallet::create(
                    &directory.join("wallet"),
                    &directory.join("keyring"),
                    descriptor.network_id(),
                    descriptor.profile_id(),
                ),
                "COMPONENT_FRESH_WALLET",
            ));
            let config_path = directory.join("config.json");
            must(write_new(&config_path, &config), "COMPONENT_CONFIG_WRITE");
            let client = sockets.join(format!("client-{index}"));
            must(
                fs::DirBuilder::new().mode(0o700).create(&client),
                "COMPONENT_FRESH_CLIENT",
            );
            slots.push(Slot {
                index,
                config: config_path,
                socket: sockets.join(format!("s{index}")),
                client_state: client,
            });
        }
        let origin = Instant::now();
        let bootstrap = Trace::new(origin);
        let environment = must(
            RuntimeEnvironment::load_until_observed(
                &slots[0].config,
                Instant::now() + Duration::from_secs(300),
                Some(&bootstrap),
            ),
            "COMPONENT_BOOTSTRAP",
        );
        must(
            write_new(
                &root.join("bootstrap-timing.json"),
                &json!(bootstrap.snapshot()),
            ),
            "COMPONENT_TIMING_WRITE",
        );
        let journal = must(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(root.join("admission-journal.jsonl")),
            "COMPONENT_JOURNAL_CREATE",
        );
        let log = Arc::new(Mutex::new(Evidence {
            directory: root.to_path_buf(),
            journal,
            rows: vec![],
            failed: false,
            report_sequence: 0,
            report_refs: vec![],
            origin,
            poll: PollBudget {
                interval: Duration::from_millis(20),
                max: 10,
            },
            resumes: BTreeMap::new(),
            capacity_observation: json!({}),
            execution_end: None,
            safety_deadline: None,
        }));
        let legacy = RuntimeOpenOptions {
            migrate_legacy: true,
            offline_height: Some(height),
        };
        let runtime = measured_admit(&environment, &slots[0], &log, root, "serial-legacy", legacy);
        let client = must(
            RuntimeClient::open(&slots[0].socket, &slots[0].client_state),
            "COMPONENT_CLIENT",
        );
        let next = Trace::new(origin);
        let details = must(
            next.measure(
                Stage::NextOperation,
                || client.status_details(),
                |_| RuntimeError::Admission,
            ),
            "COMPONENT_NEXT_OPERATION",
        );
        assert_eq!(details.verified_height, height);
        must(
            write_new(
                &root.join("next-operation-timing.json"),
                &json!(next.snapshot()),
            ),
            "COMPONENT_TIMING_WRITE",
        );
        // Real occupied-writer refusal preserves its fixed underlying class.
        assert!(
            admit(
                &environment,
                &slots[0],
                0,
                &log,
                Instant::now() + Duration::from_secs(300),
                RuntimeOpenOptions::default(),
                true
            )
            .is_err()
        );
        measured_stop(runtime, root, "serial-legacy");
        let runtime = measured_admit(
            &environment,
            &slots[0],
            &log,
            root,
            "joint-reopen",
            RuntimeOpenOptions::default(),
        );
        measured_stop(runtime, root, "joint-reopen");
        assert!(
            admit(
                &environment,
                &slots[0],
                0,
                &log,
                Instant::now(),
                RuntimeOpenOptions::default(),
                true
            )
            .is_err()
        );
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let started = Instant::now();
        let threads: Vec<_> = slots
            .into_iter()
            .skip(1)
            .map(|slot| {
                let environment = environment.clone();
                let log = log.clone();
                let barrier = barrier.clone();
                let root = root.to_path_buf();
                thread::spawn(move || {
                    barrier.wait();
                    let label = format!("concurrent-{}", slot.index);
                    let runtime = measured_admit(&environment, &slot, &log, &root, &label, legacy);
                    measured_stop(runtime, &root, &label);
                })
            })
            .collect();
        for thread in threads {
            must(thread.join(), "COMPONENT_WORKER_JOIN");
        }
        must(
            write_new(
                &root.join("four-worker-calendar.json"),
                &json!({"workers":4,"elapsed_ns":started.elapsed().as_nanos(),"cpu_ns":null,"cpu_ns_reason":"no_per_stage_thread_cpu_attribution"}),
            ),
            "COMPONENT_TIMING_WRITE",
        );
    }
    #[test]
    fn preparation_cpu_unavailable_has_nulls_and_explicit_child_scope() {
        let now = Instant::now();
        let sample = PreparationMeasurement {
            origin: now,
            started: now,
            before: Err("getrusage_self_unavailable"),
        }
        .finish();
        for name in [
            "cpu_user_ns",
            "cpu_system_ns",
            "cpu_ns",
            "helper_child_cpu_ns",
        ] {
            assert!(sample[name].is_null());
        }
        assert_eq!(sample["cpu_ns_reason"], "getrusage_self_unavailable");
        assert_eq!(sample["native_node_cpu_included"], false);
        assert!(sample["helper_child_cpu_ns_reason"].as_str().is_some());
        assert!(sample["started_ns"].as_u64() <= sample["finished_ns"].as_u64());
        assert!(sample["elapsed_ns"].as_u64().is_some());
    }
    #[test]
    fn preparation_cpu_delta_is_finite_monotone_and_never_estimated_from_elapsed() {
        let before = ProcessCpu {
            user_ns: 10,
            system_ns: 20,
        };
        assert_eq!(
            process_cpu_delta(
                before,
                ProcessCpu {
                    user_ns: 40,
                    system_ns: 70
                }
            ),
            Ok((
                ProcessCpu {
                    user_ns: 30,
                    system_ns: 50
                },
                80
            ))
        );
        assert_eq!(
            process_cpu_delta(before, before),
            Ok((
                ProcessCpu {
                    user_ns: 0,
                    system_ns: 0
                },
                0
            ))
        );
        assert!(
            process_cpu_delta(
                before,
                ProcessCpu {
                    user_ns: 9,
                    system_ns: 70
                }
            )
            .is_err()
        );
        assert!(
            process_cpu_delta(
                before,
                ProcessCpu {
                    user_ns: 40,
                    system_ns: 19
                }
            )
            .is_err()
        );
        assert!(
            process_cpu_delta(
                ProcessCpu {
                    user_ns: 0,
                    system_ns: 0
                },
                ProcessCpu {
                    user_ns: u64::MAX,
                    system_ns: 1
                }
            )
            .is_err()
        );
    }
    #[test]
    fn preparation_cpu_timeval_checks_sign_microseconds_and_overflow() {
        assert_eq!(
            timeval_ns(libc::timeval {
                tv_sec: 2,
                tv_usec: 123
            }),
            Ok(2_000_123_000)
        );
        assert!(
            timeval_ns(libc::timeval {
                tv_sec: -1,
                tv_usec: 0
            })
            .is_err()
        );
        assert!(
            timeval_ns(libc::timeval {
                tv_sec: 0,
                tv_usec: -1
            })
            .is_err()
        );
        assert!(
            timeval_ns(libc::timeval {
                tv_sec: 0,
                tv_usec: 1_000_000
            })
            .is_err()
        );
        assert!(
            timeval_ns(libc::timeval {
                tv_sec: libc::time_t::MAX,
                tv_usec: 0
            })
            .is_err()
        );
    }
    fn action(index: usize, sample: Sample) -> Action {
        Action {
            sample,
            sender_config: PathBuf::from(format!("/run/s{index}.json")),
            recipient_config: PathBuf::from("/run/recipient.json"),
            request_file: PathBuf::from(format!("/run/r{index}.json")),
            deadline_seconds: 300,
            depends_on: None,
        }
    }
    fn plan(actions: Vec<Action>) -> Plan {
        Plan {
            timing_policy: None,
            schema: "cec-wallet-end-to-end-plan-v4".into(),
            run_directory: PathBuf::from("/run"),
            run_id: "a".repeat(32),
            run_manifest_sha256: "b".repeat(64),
            output_directory: PathBuf::from("/run/evidence/trace"),
            poll_interval_ms: 1000,
            max_polls_per_action: 300,
            artifact_timeout_ms: 2000,
            max_exact_retries: 2,
            drain_seconds: Some(600),
            serial_completion_seconds: None,
            initializer_proof_threads: None,
            actions,
        }
    }
    fn retained_input_shape_fixture() -> Value {
        let pin = json!({"path":"/public-synthetic/binding.json","sha256":"ab".repeat(32)});
        let mut value = json!({"schema":RETAINED_M4_SCHEMA,"timing_policy":OBSERVATION_POLICY,
            "attempt_id":"new-stage100","attempt_kind":"retained_continuation","prior_attempt_id":"closed-original",
            "network_attempt_id":"public-synthetic-network","run_directory":"/public-synthetic","run_id":"a".repeat(32),
            "original_socket_root":"/public-synthetic-sockets","new_output_directory":"/public-synthetic/evidence/new",
            "original_cells":[],"historical_preparation_clock":{"epoch":"OLD_M4_DRIVER_OFFSET_EPOCH","held_barrier_ns":20,"age_phase_started_ns":21,"binding":pin},
            "bounds":{"reopen_seconds":1200,"age_seconds":120,"release_seconds":7200,"join_seconds":120,"driver_max_seconds":8640},
            "stage_payment_count":100,"selected_action_indices":(1..=100).collect::<Vec<_>>(),"entries":[]});
        for key in [
            "manifest",
            "reference_plan",
            "concurrent_plan",
            "original_trace",
            "original_events",
            "original_scenario",
            "original_result",
            "original_finalizer_result",
            "original_root_cleanup",
            "original_root_exit",
            "original_runner_cleanup",
            "original_signed_input_closure",
            "terminal_ledger",
            "original_capacity_gate",
            "historical_runtime",
            "new_auxiliary_role",
            "source_applicability",
        ] {
            value[key] = pin.clone();
        }
        value["entries"]=json!((1..=100).map(|index|json!({"action_index":index,"slot_index":index,"client_state_directory":format!("/public-synthetic/clients/{index}"),
            "client_context":pin,"retained_prepare_request":pin,"original_action_request":pin,"sender_config":pin,"recipient_config":pin,"closed_anchor_file":pin,
            "command_sha256":"cd".repeat(32),"prepare_request_sha256":"ef".repeat(32),
            "closed_anchor":{"index":index,"slot_index":index,"config_path":format!("/public-synthetic/config-{index}"),"config_sha256":"ab".repeat(32),
                "snapshot_ns":10,"stop_ns":11,"height":1,"block_hash_hex":"12".repeat(32),"genesis_hash_hex":"34".repeat(32),"public_record_hash_hex":"56".repeat(32)}})).collect::<Vec<_>>());
        value
    }
    fn retained_fixture_shape(value: Value) -> bool {
        serde_json::from_value::<RetainedM4Input>(value).is_ok_and(|v| retained_stage_shape(&v))
    }
    #[test]
    fn slice_c_is_exact_completed1_and_remaining99_without_action1_router() {
        let mut value = retained_input_shape_fixture();
        let pin = value["manifest"].clone();
        value["execution_phase"] = json!(SLICE_C_PHASE);
        value["completed_action1"] = json!({"checkpoint":pin,"independent_result":pin,"payment_adjudication":pin,"signed_capture":pin,"final_command":pin,"final_recipient_inventory":pin,"final_sender_inventory":pin,"trace":pin});
        value["remaining_bindings"]=json!((2..=100).map(|index|json!({"action_index":index,"original_transaction_id_hex":format!("{index:064x}")})).collect::<Vec<_>>());
        value["prior_continuations"] = json!([]);
        let input: RetainedM4Input = serde_json::from_value(value.clone()).unwrap();
        assert!(
            retained_stage_shape(&input) && slice_c(Some(&input)) && !action1_only(Some(&input))
        );
        for index in [0, 1, 101, 1000] {
            let mut wrong = value.clone();
            wrong["remaining_bindings"][0]["action_index"] = json!(index);
            assert!(!retained_fixture_shape(wrong));
        }
        let mut wrong = value.clone();
        wrong["remaining_bindings"].as_array_mut().unwrap().pop();
        assert!(!retained_fixture_shape(wrong));
        value["execution_phase"] = json!(ACTION1_PHASE);
        assert!(!retained_fixture_shape(value));
    }
    #[test]
    fn slice_c_offer_window_counts_only_remaining_first_offers() {
        let mut rows = (0..=1000)
            .map(|index| json!({"index":index,"prior_offer":null}))
            .collect::<Vec<_>>();
        assert_eq!((99 - slice_c_prior_offer_count(&rows)) * 250, 24750);
        rows[1]["prior_offer"] = json!({"clock":"B2"});
        rows[1000]["prior_offer"] = json!({"clock":"foreign"});
        assert_eq!(slice_c_prior_offer_count(&rows), 0);
        rows[17]["prior_offer"] = json!({"clock":"C1","started_ns":42});
        assert_eq!(slice_c_prior_offer_count(&rows), 1);
        assert_eq!((99 - slice_c_prior_offer_count(&rows)) * 250, 24500);
        assert_eq!(rows[17]["prior_offer"]["started_ns"], 42);
    }
    #[test]
    fn slice_c_carried_completion_has_no_new_clock_or_timely_sample() {
        let mut row = json!({"index":1,"status":"LATE","first_genuine_error_code":null,
            "authenticated_final":true,"checkpointed":true,"spendable":true,
            "completed_before_c":true,"completion_evidence":{"path":"/p","sha256":"aa"},
            "started_ns":null,"deadline_ns":null,"finished_ns":null});
        assert!(completed_row(&row, 10));
        for field in ["authenticated_final", "checkpointed", "spendable"] {
            let mut wrong = row.clone();
            wrong[field] = json!(false);
            assert!(!completed_row(&wrong, 10));
        }
        row["index"] = json!(2);
        assert!(!completed_row(&row, 10));
    }
    #[test]
    fn retained_stage100_is_exact_and_never_automatically1000() {
        let value = retained_input_shape_fixture();
        assert!(retained_fixture_shape(value.clone()));
        for count in [0, 99, 101, 1000] {
            let mut wrong = value.clone();
            wrong["stage_payment_count"] = json!(count);
            assert!(!retained_fixture_shape(wrong));
        }
        for index in [0, 50, 1000] {
            let mut wrong = value.clone();
            wrong["selected_action_indices"][0] = json!(index);
            assert!(!retained_fixture_shape(wrong));
        }
        let mut missing = value.clone();
        missing["entries"].as_array_mut().unwrap().pop();
        assert!(!retained_fixture_shape(missing));
        let mut duplicate = value;
        duplicate["entries"][1]["action_index"] = json!(1);
        assert!(!retained_fixture_shape(duplicate));
    }
    #[test]
    fn action1_actual_dispatch_router_never_enters_offer_producer_even_after_failure() {
        let entered = std::cell::Cell::new(false);
        for result in [Ok(()), Err(Failure("OBSERVATION_PENDING_FIXTURE"))] {
            let routed = dispatch_observation_phase(
                true,
                || result,
                || {
                    entered.set(true);
                    Ok(())
                },
            );
            assert_eq!(routed.is_ok(), result.is_ok());
            assert!(!entered.get());
        }
        assert!(dispatch_observation_phase(false, || panic!("wrong phase"), || Ok(())).is_ok());
    }
    #[test]
    fn action1_completion_requires_exact_final_query_and_preserves_prior_offer_clock() {
        let command = "47".repeat(16);
        let tx = "57".repeat(32);
        let mut reply = RuntimeResponse::new(ResponseStatus::Observed);
        reply.command_id = Some(command.clone());
        reply.transaction_id_hex = Some(tx.clone());
        reply.command_progress = Some(CommandProgress::CheckpointIncluded);
        let mut row = json!({"authenticated_final":true,"checkpointed":true,"spendable":true,"offered":false,"started_ns":null,"deadline_ns":null,
            "original_retained_command_sha256":hash(command.as_bytes()),"original_retained_tx_id_hex":tx,"exact_sender_command_status":serde_json::to_value(&reply).unwrap()});
        assert!(action1_complete(&row));
        for progress in [
            CommandProgress::Unknown,
            CommandProgress::ProvedHeld,
            CommandProgress::Released,
        ] {
            reply.command_progress = Some(progress);
            row["exact_sender_command_status"] = serde_json::to_value(&reply).unwrap();
            assert!(!action1_complete(&row));
        }
        reply.command_progress = Some(CommandProgress::CheckpointIncluded);
        for wrong in ["command_id", "transaction_id_hex"] {
            row["exact_sender_command_status"] = serde_json::to_value(&reply).unwrap();
            row["exact_sender_command_status"][wrong] = json!("99".repeat(32));
            assert!(!action1_complete(&row));
        }
        row["exact_sender_command_status"] = serde_json::to_value(&reply).unwrap();
        row["started_ns"] = json!(1);
        assert!(!action1_complete(&row));
        row["started_ns"] = Value::Null;
        row["exact_sender_command_status"] = Value::Null;
        assert!(!action1_complete(&row));
    }
    #[test]
    fn action1_phase_is_explicit_strict_and_retains_frozen100_population() {
        let legacy = retained_input_shape_fixture();
        assert!(retained_fixture_shape(legacy.clone()));
        for invalid in [
            Value::Null,
            json!(false),
            json!(true),
            json!("observe_prior_action2"),
            json!("selected100"),
        ] {
            let mut value = legacy.clone();
            value["execution_phase"] = invalid;
            assert!(serde_json::from_value::<RetainedM4Input>(value).is_err());
        }
        let mut value = legacy;
        value["execution_phase"] = json!(ACTION1_PHASE);
        value["bounds"] = json!({"reopen_seconds":180,"age_seconds":1,"release_seconds":599,"join_seconds":120,"driver_max_seconds":900});
        let input: RetainedM4Input = serde_json::from_value(value.clone()).unwrap();
        assert!(action1_only(Some(&input)) && retained_stage_shape(&input));
        assert_eq!(input.entries.len(), 100);
        assert_eq!(input.selected_action_indices, (1..=100).collect::<Vec<_>>());
        value["stage_payment_count"] = json!(1);
        assert!(!retained_fixture_shape(value));
    }
    #[test]
    fn action1_phase_preserves_absolute_bounds_and_refuses_full_stage_budget() {
        let mut value = retained_input_shape_fixture();
        value["execution_phase"] = json!(ACTION1_PHASE);
        assert!(!retained_fixture_shape(value.clone()));
        value["bounds"] = json!({"reopen_seconds":180,"age_seconds":1,"release_seconds":599,"join_seconds":120,"driver_max_seconds":900});
        assert!(retained_fixture_shape(value.clone()));
        value["bounds"]["driver_max_seconds"] = json!(901);
        assert!(!retained_fixture_shape(value.clone()));
        value["bounds"]["driver_max_seconds"] = json!(900);
        value["bounds"]["age_seconds"] = json!(120);
        assert!(!retained_fixture_shape(value));
    }
    #[test]
    fn action1_delivery_requires_separate_original_payload_binding() {
        let mut value = retained_input_shape_fixture();
        value["execution_phase"] = json!(ACTION1_DELIVERY_PHASE);
        value["bounds"] = json!({"reopen_seconds":180,"age_seconds":1,"release_seconds":599,"join_seconds":120,"driver_max_seconds":900});
        assert!(!retained_fixture_shape(value.clone()));
        let pin = value["manifest"].clone();
        value["delivery_binding"] =
            json!({"prior_checkpoint":pin,"prior_final_command":pin,"prior_signed_capture":pin});
        let input: RetainedM4Input = serde_json::from_value(value.clone()).unwrap();
        assert!(action1_delivery(Some(&input)) && retained_stage_shape(&input));
        assert_eq!(input.entries.len(), 100);
        assert_eq!(input.selected_action_indices, (1..=100).collect::<Vec<_>>());
        value["execution_phase"] = json!(ACTION1_PHASE);
        assert!(!retained_fixture_shape(value));
    }
    #[test]
    fn retained_stage_clock_and_absolute_bounds_do_not_rearm() {
        let value = retained_input_shape_fixture();
        for field in ["held_barrier_ns", "age_phase_started_ns"] {
            let mut wrong = value.clone();
            wrong["historical_preparation_clock"][field] = json!(0);
            assert!(!retained_fixture_shape(wrong));
        }
        let mut mixed = value.clone();
        mixed["historical_preparation_clock"]["epoch"] = json!("NEW_DRIVER_OFFSET_EPOCH");
        assert!(!retained_fixture_shape(mixed));
        let mut inverted = value.clone();
        inverted["historical_preparation_clock"]["held_barrier_ns"] = json!(22);
        assert!(!retained_fixture_shape(inverted));
        let mut renewed = value.clone();
        renewed["bounds"]["driver_max_seconds"] = json!(8641);
        assert!(!retained_fixture_shape(renewed));
        let mut overflowing = value;
        overflowing["bounds"]["reopen_seconds"] = json!(u64::MAX);
        assert!(!retained_fixture_shape(overflowing));
    }
    #[test]
    fn retained_input_rejects_unknown_nested_and_duplicate_struct_fields() {
        let value = retained_input_shape_fixture();
        for place in ["top", "entry", "clock", "pin", "bounds"] {
            let mut wrong = value.clone();
            match place {
                "top" => wrong["unexpected"] = json!(true),
                "entry" => wrong["entries"][0]["unexpected"] = json!(true),
                "clock" => wrong["historical_preparation_clock"]["unexpected"] = json!(true),
                "pin" => wrong["manifest"]["unexpected"] = json!(true),
                _ => wrong["bounds"]["unexpected"] = json!(true),
            }
            assert!(serde_json::from_value::<RetainedM4Input>(wrong).is_err());
        }
        let raw = serde_json::to_string(&value).unwrap();
        let duplicate = raw.replacen("{", "{\"stage_payment_count\":100,", 1);
        assert!(serde_json::from_str::<RetainedM4Input>(&duplicate).is_err());
    }
    #[test]
    fn retained_recheck_refuses_nonheld_unknown_released_and_foreign_commands() {
        let mut reply = RuntimeResponse::new(ResponseStatus::Observed);
        reply.command_id = Some("synthetic-intent".into());
        reply.command_progress = Some(CommandProgress::ProvedHeld);
        assert!(exact_held_response(&reply, "synthetic-intent"));
        assert!(!exact_held_response(&reply, "foreign-intent"));
        for progress in [
            None,
            Some(CommandProgress::Unknown),
            Some(CommandProgress::Queued),
            Some(CommandProgress::IntentReserved),
            Some(CommandProgress::Released),
            Some(CommandProgress::AuthenticatedFinal),
            Some(CommandProgress::CheckpointIncluded),
            Some(CommandProgress::Spendable),
        ] {
            reply.command_progress = progress;
            assert!(!exact_held_response(&reply, "synthetic-intent"));
        }
        reply.command_progress = Some(CommandProgress::ProvedHeld);
        for status in [
            ResponseStatus::Unknown,
            ResponseStatus::Refused,
            ResponseStatus::Deferred,
        ] {
            reply.status = status;
            assert!(!exact_held_response(&reply, "synthetic-intent"));
        }
    }
    #[test]
    fn retained_prospective_output_checks_existing_ancestors_without_creating_state() {
        let root = std::env::temp_dir().join(format!(
            "cec-retained-output-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        make_dir(&root).unwrap();
        let evidence = root.join("evidence");
        make_dir(&evidence).unwrap();
        let output = evidence.join("new-controller/M4/plans/trace");
        assert_eq!(
            inside(&root, output.parent().unwrap()).unwrap_err().0,
            "PATH_IO"
        );
        prospective_directory_inside(&root, &output).unwrap();
        assert!(!evidence.join("new-controller").exists());
        let escape = root.join("evidence/../escape");
        let outside = root.parent().unwrap().join("foreign-output");
        for invalid in [
            root.as_path(),
            escape.as_path(),
            outside.as_path(),
            Path::new("relative"),
        ] {
            assert_eq!(
                prospective_directory_inside(&root, invalid).unwrap_err().0,
                "PATH_OUTSIDE_RUN"
            );
        }
        fs::write(evidence.join("file"), b"public fixture").unwrap();
        assert_eq!(
            prospective_directory_inside(&root, &evidence.join("file/child"))
                .unwrap_err()
                .0,
            "RETAINED_OUTPUT_ANCESTOR"
        );
        for (name, target) in [
            ("alias", evidence.clone()),
            ("dangling", root.join("missing")),
        ] {
            let link = evidence.join(name);
            std::os::unix::fs::symlink(target, &link).unwrap();
            for path in [link.clone(), link.join("child")] {
                assert_eq!(
                    prospective_directory_inside(&root, &path).unwrap_err().0,
                    "SYMLINK_REJECTED"
                );
            }
        }
        assert!(!evidence.join("new-controller").exists());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn retained_original_ids_require_canonical_held_rows_without_financial_success() {
        let row = json!({"index":1,"sample":"measured","constructed":true,"offered":false,
            "dispatched":false,"status":"NOT_DISPATCHED","tx_id_hex":"ab".repeat(32),
            "authenticated_final":false,"checkpointed":false,"spendable":false});
        assert_eq!(
            original_held_transaction(&row, 1),
            Some("ab".repeat(32).as_str())
        );
        assert!(original_held_transaction(&row, 2).is_none());
        for key in [
            "offered",
            "dispatched",
            "authenticated_final",
            "checkpointed",
            "spendable",
        ] {
            let mut wrong = row.clone();
            wrong[key] = json!(true);
            assert!(original_held_transaction(&wrong, 1).is_none());
        }
        for tx in [
            Value::Null,
            json!("AB".repeat(32)),
            json!("ab".repeat(31)),
            json!("gg".repeat(32)),
        ] {
            let mut wrong = row.clone();
            wrong["tx_id_hex"] = tx;
            assert!(original_held_transaction(&wrong, 1).is_none());
        }
        let mut wrong = row.clone();
        wrong["status"] = json!("PASS");
        assert!(original_held_transaction(&wrong, 1).is_none());
        wrong = row;
        wrong["constructed"] = json!(false);
        assert!(original_held_transaction(&wrong, 1).is_none());
    }
    #[test]
    fn retained_live_ids_bind_preflight_prerelease_and_all_later_progress() {
        let tx = "ab".repeat(32);
        let mut row = json!({});
        preserve_original_held_transaction(&mut row, &tx);
        let mut reply = RuntimeResponse::new(ResponseStatus::Observed);
        reply.command_id = Some("synthetic-intent".into());
        reply.command_progress = Some(CommandProgress::ProvedHeld);
        reply.transaction_id_hex = Some(tx.clone());
        assert!(exact_retained_held_response(
            &reply,
            "synthetic-intent",
            &tx
        ));
        assert!(!exact_retained_held_response(&reply, "foreign-intent", &tx));
        for progress in [
            CommandProgress::ProvedHeld,
            CommandProgress::Released,
            CommandProgress::AuthenticatedFinal,
            CommandProgress::CheckpointIncluded,
            CommandProgress::Spendable,
        ] {
            reply.command_progress = Some(progress);
            assert!(retained_response_transaction_matches(&row, &reply));
            reply.transaction_id_hex = Some("cd".repeat(32));
            assert!(!retained_response_transaction_matches(&row, &reply));
            reply.transaction_id_hex = None;
            assert!(!retained_response_transaction_matches(&row, &reply));
            reply.transaction_id_hex = Some(tx.clone());
        }
        reply.command_progress = Some(CommandProgress::ProvedHeld);
        reply.transaction_id_hex = Some("cd".repeat(32));
        assert!(!exact_retained_held_response(
            &reply,
            "synthetic-intent",
            &tx
        ));
        let log = observation_log(2, Duration::from_secs(10));
        preserve_original_held_transaction(&mut log.lock().unwrap().rows[1], &tx);
        assert_eq!(
            response(&log, 1, &reply).unwrap_err().0,
            "RETAINED_TRANSACTION_CHANGED"
        );
        let (saved, directory) = {
            let s = log.lock().unwrap();
            (s.rows[1].clone(), s.directory.clone())
        };
        assert_eq!(saved["tx_id_hex"], tx);
        assert_eq!(saved["original_retained_tx_id_hex"], saved["tx_id_hex"]);
        assert!(saved["offsets_ns"]["ipc_observed"].is_null());
        reply.transaction_id_hex = None;
        assert!(!exact_retained_held_response(
            &reply,
            "synthetic-intent",
            &tx
        ));
        reply.command_progress = Some(CommandProgress::Unknown);
        assert!(retained_response_transaction_matches(&saved, &reply));
        drop(log);
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn retained_release_ack_is_bound_to_delivery_role_and_preserves_original_transaction() {
        let id = "ab".repeat(16);
        let tx = "cd".repeat(32);
        let log = observation_log(2, Duration::from_secs(10));
        preserve_original_held_transaction(&mut log.lock().unwrap().rows[1], &tx);
        let exact = TypedRuntimeCommand::Release {
            command_id: id.clone(),
        };
        let mut reply = RuntimeResponse::new(ResponseStatus::Observed);
        reply.command_id = Some(id.clone());
        reply.command_progress = Some(CommandProgress::Released);
        let row = log.lock().unwrap().rows[1].clone();
        assert!(!retained_response_role_matches(&row, &reply, None));
        assert!(retained_response_role_matches(&row, &reply, Some(&exact)));
        let wrong_role = TypedRuntimeCommand::CommandStatus {
            command_id: id.clone(),
        };
        assert!(!retained_response_role_matches(
            &row,
            &reply,
            Some(&wrong_role)
        ));
        reply.command_id = Some("ef".repeat(16));
        assert!(!retained_response_role_matches(&row, &reply, Some(&exact)));
        assert!(!retained_query_command_matches(&row, &reply, &id));
        reply.command_id = Some(id.clone());
        reply.transaction_id_hex = Some("ef".repeat(32));
        assert!(!retained_response_role_matches(&row, &reply, Some(&exact)));
        assert!(!retained_response_role_matches(&row, &reply, None));
        reply.transaction_id_hex = Some(tx.clone());
        assert!(!retained_response_role_matches(&row, &reply, Some(&exact)));
        assert!(retained_response_role_matches(&row, &reply, None));
        reply.transaction_id_hex = None;
        delivery_response(&log, 1, &reply, &exact).unwrap();
        assert_eq!(log.lock().unwrap().rows[1]["tx_id_hex"], tx);
        assert_eq!(
            query_response(&log, 1, &id, &reply).unwrap_err().0,
            "RETAINED_TRANSACTION_CHANGED"
        );
        reply.transaction_id_hex = Some(tx);
        reply.command_id = Some("ef".repeat(16));
        assert_eq!(
            query_response(&log, 1, &id, &reply).unwrap_err().0,
            "RETAINED_COMMAND_CHANGED"
        );
        let directory = log.lock().unwrap().directory.clone();
        drop(log);
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn retained_deferred_gaps_and_repeated_query_signatures_preserve_strict_identity() {
        let id = "ab".repeat(16);
        let tx = "cd".repeat(32);
        let log = observation_log(2, Duration::from_secs(10));
        preserve_original_held_transaction(&mut log.lock().unwrap().rows[1], &tx);
        let exact = TypedRuntimeCommand::Release {
            command_id: id.clone(),
        };
        let row = log.lock().unwrap().rows[1].clone();
        for status in [ResponseStatus::Deferred, ResponseStatus::Unknown] {
            // Exact response shape used by backend scan-active deferred().
            let mut gap = RuntimeResponse::new(status);
            assert!(retained_response_role_matches(&row, &gap, Some(&exact)));
            assert!(retained_query_command_matches(&row, &gap, &id));
            delivery_response(&log, 1, &gap, &exact).unwrap();
            validate_query_response(&log, 1, &id, &gap).unwrap();
            gap.command_id = Some("ef".repeat(16));
            assert!(!retained_response_role_matches(&row, &gap, Some(&exact)));
            assert_eq!(
                validate_query_response(&log, 1, &id, &gap).unwrap_err().0,
                "RETAINED_COMMAND_CHANGED"
            );
            gap.command_id = Some(id.clone());
            gap.transaction_id_hex = Some("ef".repeat(32));
            assert!(!retained_response_role_matches(&row, &gap, Some(&exact)));
            assert_eq!(
                validate_query_response(&log, 1, &id, &gap).unwrap_err().0,
                "RETAINED_TRANSACTION_CHANGED"
            );
        }
        let mut first = RuntimeResponse::new(ResponseStatus::Observed);
        first.command_id = Some(id.clone());
        first.command_progress = Some(CommandProgress::Released);
        first.transaction_id_hex = Some(tx);
        let signature = |reply: &RuntimeResponse| {
            hash(
                &serde_json::to_vec(
                    &json!({"status":reply.status,"progress":reply.command_progress,
                "tx":reply.transaction_id_hex}),
                )
                .unwrap(),
            )
        };
        validate_query_response(&log, 1, &id, &first).unwrap();
        let mut repeated = first.clone();
        repeated.command_id = Some("ef".repeat(16));
        assert_eq!(signature(&first), signature(&repeated));
        // The exact validation invoked before de-duplication still refuses it.
        assert_eq!(
            validate_query_response(&log, 1, &id, &repeated)
                .unwrap_err()
                .0,
            "RETAINED_COMMAND_CHANGED"
        );
        repeated.command_id = Some(id.clone());
        repeated.transaction_id_hex = None;
        assert_eq!(
            validate_query_response(&log, 1, &id, &repeated)
                .unwrap_err()
                .0,
            "RETAINED_TRANSACTION_CHANGED"
        );
        repeated.command_id = None;
        assert!(!retained_response_role_matches(
            &row,
            &repeated,
            Some(&exact)
        ));
        let directory = log.lock().unwrap().directory.clone();
        drop(log);
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn retained_advanced_release_ack_never_supplies_financial_completion() {
        let id = "ab".repeat(16);
        let tx = "cd".repeat(32);
        for stage in [
            CommandProgress::Released,
            CommandProgress::AuthenticatedFinal,
            CommandProgress::CheckpointIncluded,
            CommandProgress::Spendable,
        ] {
            let log = observation_log(2, Duration::from_secs(10));
            {
                let mut s = log.lock().unwrap();
                preserve_original_held_transaction(&mut s.rows[1], &tx);
                s.rows[1]["original_retained_command_sha256"] = json!(hash(id.as_bytes()));
            }
            let exact = TypedRuntimeCommand::Release {
                command_id: id.clone(),
            };
            for status in [ResponseStatus::Deferred, ResponseStatus::Unknown] {
                delivery_response(&log, 1, &RuntimeResponse::new(status), &exact).unwrap();
            }
            let mut ack = RuntimeResponse::new(ResponseStatus::Observed);
            ack.command_id = Some(id.clone());
            ack.command_progress = Some(stage);
            delivery_response(&log, 1, &ack, &exact).unwrap();
            {
                let s = log.lock().unwrap();
                assert_eq!(s.rows[1]["tx_id_hex"], tx);
                assert_eq!(s.rows[1]["authenticated_final"], false);
                assert_eq!(s.rows[1]["checkpointed"], false);
                assert_eq!(s.rows[1]["spendable"], false);
                assert!(s.rows[1]["offsets_ns"]["authenticated_final"].is_null());
            }
            assert_eq!(
                query_response(&log, 1, &id, &ack).unwrap_err().0,
                "RETAINED_TRANSACTION_CHANGED"
            );
            let foreign = TypedRuntimeCommand::Release {
                command_id: "ef".repeat(16),
            };
            ack.command_id = Some("ef".repeat(16));
            assert!(delivery_response(&log, 1, &ack, &foreign).is_err());
            ack.command_id = Some(id.clone());
            ack.transaction_id_hex = Some(tx.clone());
            assert!(delivery_response(&log, 1, &ack, &exact).is_err());
            query_response(&log, 1, &id, &ack).unwrap();
            let directory = log.lock().unwrap().directory.clone();
            drop(log);
            fs::remove_dir_all(directory).unwrap();
        }
    }
    #[test]
    fn retained_recheck_sequences_are_query_only_and_progress_ids_remain_exact() {
        let id = "ab".repeat(16);
        let tx = "cd".repeat(32);
        for resumed in [false, true] {
            let mut gap = RuntimeResponse::new(ResponseStatus::Deferred);
            assert!(retained_no_progress_gap(&gap, &id));
            gap.status = ResponseStatus::Unknown;
            assert!(retained_no_progress_gap(&gap, &id));
            gap.command_id = Some("ef".repeat(16));
            assert!(!retained_no_progress_gap(&gap, &id));
            let mut status = RuntimeResponse::new(ResponseStatus::Observed);
            status.command_id = Some(id.clone());
            status.transaction_id_hex = Some(tx.clone());
            status.command_progress = Some(if resumed {
                CommandProgress::Released
            } else {
                CommandProgress::ProvedHeld
            });
            let sequence = [
                RuntimeResponse::new(ResponseStatus::Deferred),
                status.clone(),
            ];
            let meaningful = sequence
                .iter()
                .find(|r| !retained_no_progress_gap(r, &id))
                .unwrap();
            assert!(exact_retained_recheck_response(
                meaningful, &id, &tx, resumed
            ));
            assert!(!exact_retained_recheck_response(
                meaningful, &id, &tx, !resumed
            ));
            status.transaction_id_hex = None;
            assert!(!exact_retained_recheck_response(&status, &id, &tx, resumed));
            assert!(!retained_no_progress_gap(&status, &id));
            status.transaction_id_hex = Some("ef".repeat(32));
            assert!(!exact_retained_recheck_response(&status, &id, &tx, resumed));
        }
    }
    #[test]
    fn prior_offer_shape_has_exactly_one_original_pending_offer_and99_unoffered() {
        let originals = (1..=100)
            .map(|i| (i, format!("{i:064x}")))
            .collect::<BTreeMap<_, _>>();
        let rows = (1..=100).map(|i|json!({"index":i,"sample":"measured","tx_id_hex":originals[&i],
            "original_retained_tx_id_hex":originals[&i],"constructed":true,"new_proof_constructed":false,
            "construction_origin":"ORIGINAL_RETAINED_PROOF","authenticated_final":false,"checkpointed":false,"spendable":false,
            "status":if i==1{"UNKNOWN"}else{"NOT_DISPATCHED"},"offered":i==1,"dispatched":if i==1{Value::Null}else{json!(false)},
            "started_ns":if i==1{json!(10)}else{Value::Null},"deadline_ns":if i==1{json!(610)}else{Value::Null},
            "offsets_ns":{"request_retained":if i==1{json!(20)}else{Value::Null}}})).collect::<Vec<_>>();
        assert!(retained_prior_rows_match(&rows, &originals));
        for (index, key, value) in [
            (1, "offered", json!(true)),
            (0, "spendable", json!(true)),
            (0, "tx_id_hex", json!("ef".repeat(32))),
            (0, "started_ns", Value::Null),
        ] {
            let mut wrong = rows.clone();
            wrong[index][key] = value;
            assert!(!retained_prior_rows_match(&wrong, &originals));
        }
    }
    #[test]
    fn prior_offer_observation_cannot_create_fresh_offer_clock_or_timely_completion() {
        let log = observation_log(2, Duration::from_secs(10));
        {
            let mut s = log.lock().unwrap();
            s.rows[1]["prior_offer"] = json!({"index":1,"trace":{"path":"/synthetic/prior","sha256":"ab".repeat(32)},
              "clock":"shared-process-monotonic-offsets","started_ns":10,"deadline_ns":610});
            s.rows[1]["started_ns"] = Value::Null;
            s.rows[1]["deadline_ns"] = Value::Null;
            s.rows[1]["offered"] = json!(false);
        }
        event(&log, 1, "prior_offer_observation_started", Value::Null).unwrap();
        event(&log, 1, "late_owned_recipient_witness", Value::Null).unwrap();
        mark_finished(&log, 1).unwrap();
        let s = log.lock().unwrap();
        let row = &s.rows[1];
        assert_eq!(row["status"], "LATE");
        assert_eq!(row["timely"], false);
        assert_eq!(row["offered"], false);
        assert!(row["started_ns"].is_null() && row["deadline_ns"].is_null());
        assert!(
            row["offsets_ns"]["user_action"].is_null()
                && row["offsets_ns"]["request_retained"].is_null()
        );
        assert_eq!(
            row["resumed_observation_duration_ns"].as_u64(),
            row["resumed_observation_finished_ns"]
                .as_u64()
                .zip(row["resumed_observation_started_ns"].as_u64())
                .map(|(end, start)| end - start)
        );
        let directory = s.directory.clone();
        drop(s);
        drop(log);
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn retained_stage_exports_only_original_indices1_to100() {
        let rows=(0..=1000).map(|i|json!({"index":i,"sample":if i==0{"warmup"}else{"measured"},"status":"NOT_RUN"})).collect::<Vec<_>>();
        let stage = export_stage_rows(&rows, true);
        assert_eq!(stage.len(), 100);
        assert_eq!(stage.first().unwrap()["index"], 1);
        assert_eq!(stage.last().unwrap()["index"], 100);
        assert!(
            stage
                .iter()
                .all(|r| r["sample"] == "measured" && r["status"] == "NOT_RUN")
        );
        assert_eq!(export_stage_rows(&rows, false), rows);
    }
    #[test]
    fn initializer_manifest_selection_is_exact_and_omitted_plans_stay_eight() {
        let mut resources = json!({"checkpoint_interval_ms":15000,"proof_workers":2,"initializer_proof_threads":8,
            "verification_workers":4,"node_proof_threads":1,"collector_workers":2,"max_pending":1024,
            "max_per_peer":32,"request_timeout_ms":30000,"engine_workers":1,
            "native_block_max_bytes":33554432,"aggregate_worker_budget":128});
        assert!(initializer_settings_match(&resources, None));
        assert!(!initializer_settings_match(&resources, Some(32)));
        resources["initializer_proof_threads"] = json!(32);
        assert!(initializer_settings_match(&resources, Some(32)));
        assert!(!initializer_settings_match(&resources, None));
        assert!(!initializer_settings_match(&resources, Some(31)));
        resources["verification_workers"] = json!(5);
        assert!(!initializer_settings_match(&resources, Some(32)));
        for width in [0, 33] {
            assert!(!initializer_settings_match(&resources, Some(width)));
        }
    }
    #[test]
    fn initializer_reference_shape_rejects_invalid_width_without_changing_actions() {
        let mut reference = plan(vec![action(0, Sample::Measured)]);
        for width in [1, 8, 32] {
            reference.initializer_proof_threads = Some(width);
            assert!(shape(&reference, "M1").is_ok());
        }
        for width in [0, 33] {
            reference.initializer_proof_threads = Some(width);
            assert!(shape(&reference, "M1").is_err());
        }
    }
    fn observation_log(count: usize, duration: Duration) -> Log {
        let directory = std::env::temp_dir().join(format!(
            "cec-observation-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        make_dir(&directory).unwrap();
        let origin = Instant::now();
        Arc::new(Mutex::new(Evidence {
            journal:OpenOptions::new().write(true).create_new(true).mode(0o600).open(directory.join("events.jsonl")).unwrap(),
            directory, rows:(0..count).map(|index|json!({"index":index,"status":"NOT_RUN","error_code":null,"offsets_ns":{},"offset_intervals_ns":{},"query_counts":{},"authenticated_final":false,"checkpointed":false,"spendable":false,"observed_in_late_census":false})).collect(),
            failed:false,report_sequence:0,report_refs:vec![],origin,poll:PollBudget{interval:Duration::from_secs(1),max:600},resumes:BTreeMap::new(),capacity_observation:json!({}),execution_end:Some(origin+duration),safety_deadline:Some(origin+duration),
        }))
    }
    #[test]
    fn retained_preflight_then_age_refusal_preserves100_original_held_proofs_no_offers() {
        let log = observation_log(1001, Duration::from_secs(10));
        for index in 1..=100 {
            let tx = format!("{index:064x}");
            preserve_original_held_transaction(&mut log.lock().unwrap().rows[index], &tx);
            event(
                &log,
                index,
                "retained_held_preflight",
                json!({"command_sha256":"ab".repeat(32),"request_sha256":"cd".repeat(32),"transaction_id_hex":tx}),
            )
            .unwrap();
        }
        record_age_refusal(&log, 100, Failure("M4_AGE_PUBLIC_PAGE")).unwrap();
        let (rows, directory) = {
            let state = log.lock().unwrap();
            (
                export_stage_rows(&state.rows, true),
                state.directory.clone(),
            )
        };
        assert_eq!(rows.len(), 100);
        assert!(rows.iter().all(|row| row["constructed"] == true
            && row["construction_origin"] == "ORIGINAL_RETAINED_PROOF"
            && row["new_proof_constructed"] == false
            && row["offered"] == false
            && row["dispatched"] == false
            && row["status"] == "NOT_DISPATCHED"
            && row["tx_id_hex"] == format!("{:064x}", row["index"].as_u64().unwrap())
            && row["original_retained_tx_id_hex"] == row["tx_id_hex"]
            && row["authenticated_final"] == false
            && row["checkpointed"] == false
            && row["spendable"] == false
            && row["offsets_ns"]["proof_held"].is_null()
            && row["offset_intervals_ns"]["constructed_durable"].is_null()));
        drop(log);
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn observation_policy_requires_versioned_matching_plans_and_original_m3_schedule() {
        let mut reference = plan(
            (0..101)
                .map(|i| {
                    action(
                        i,
                        if i == 0 {
                            Sample::Warmup
                        } else {
                            Sample::Measured
                        },
                    )
                })
                .collect(),
        );
        let mut bulk = concurrent("M3");
        reference.schema = "cec-wallet-end-to-end-plan-v6".into();
        assert!(shape(&reference, "M3").is_err());
        reference.timing_policy = Some(OBSERVATION_POLICY.into());
        assert!(shape(&reference, "M3").is_ok());
        assert!(
            concurrent_shape(&bulk, Path::new("/run/reference.json"), &reference, "M3").is_err()
        );
        bulk.schema = "cec-concurrent-load-plan-v6".into();
        bulk.timing_policy = reference.timing_policy.clone();
        assert!(
            concurrent_shape(&bulk, Path::new("/run/reference.json"), &reference, "M3").is_ok()
        );
        bulk.measurement_profile = Some("LLWR-HEALTHY-M1M5-COMPLETION".into());
        bulk.arrival_interval_ms = 1000;
        bulk.offered_interval_ms = 100000;
        assert!(
            concurrent_shape(&bulk, Path::new("/run/reference.json"), &reference, "M3").is_err()
        );
        reference.schema = "cec-wallet-end-to-end-plan-v4".into();
        assert!(shape(&reference, "M3").is_err());
        let schema: Value = serde_json::from_str(RELEASE_PLAN_SCHEMA_V4).unwrap();
        assert_eq!(schema["properties"]["issuer_workers"]["const"], 13);
        assert_eq!(
            schema["properties"]["timing_policy"]["const"],
            OBSERVATION_POLICY
        );
    }
    #[test]
    fn observation_cell_targets_are_explicit_not_inferred_from_v6_schema() {
        for (cell, count, target) in [
            ("READINESS", 10, 300),
            ("M3", 100, 300),
            ("M4_CAPACITY", 64, 600),
            ("M4", 1000, 600),
        ] {
            let mut reference = plan(
                (0..=count)
                    .map(|i| {
                        let mut a = action(
                            i,
                            if i == 0 {
                                Sample::Warmup
                            } else {
                                Sample::Measured
                            },
                        );
                        if i > 0 {
                            a.deadline_seconds = target;
                        }
                        a
                    })
                    .collect(),
            );
            reference.schema = "cec-wallet-end-to-end-plan-v6".into();
            reference.timing_policy = Some(OBSERVATION_POLICY.into());
            reference.max_polls_per_action = target as u32;
            assert!(shape(&reference, cell).is_ok());
            reference.actions[1].deadline_seconds = if target == 600 { 300 } else { 600 };
            assert_eq!(
                shape(&reference, cell).unwrap_err().0,
                "OBSERVATION_CELL_TARGET_CHANGED"
            );
            reference.actions[1].deadline_seconds = target;
            reference.actions[0].deadline_seconds = 600;
            assert!(shape(&reference, cell).is_err());
        }
        let mut cold = plan(vec![action(0, Sample::Measured)]);
        cold.schema = "cec-wallet-end-to-end-plan-v6".into();
        cold.timing_policy = Some(OBSERVATION_POLICY.into());
        assert!(shape(&cold, "M1").is_ok());
        cold.actions[0].deadline_seconds = 600;
        cold.max_polls_per_action = 600;
        assert!(shape(&cold, "M1").is_err());
    }
    #[test]
    fn observation_linux_monotonic_translation_is_actual_and_never_rearmed() {
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        assert_eq!(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) },
            0
        );
        let absolute = now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64 + 50_000_000;
        let (end, record) = translate_execution_end(absolute).unwrap();
        assert_eq!(record["clock"], "Linux_CLOCK_MONOTONIC");
        assert_eq!(record["absolute_end_ns"], absolute);
        assert!(end > Instant::now());
        assert!(end.saturating_duration_since(Instant::now()) <= Duration::from_millis(50));
        thread::sleep(Duration::from_millis(60));
        assert!(Instant::now() >= end);
        assert!(translate_execution_end(absolute).is_err());
    }
    #[test]
    fn observation_real_thirteen_worker_queue_admits_all1000_late_once_without_offer_burst() {
        // Real owned channel/thread/event path; no wallet, proof or native claim.
        let log = observation_log(1001, Duration::from_secs(30));
        let (origin, end) = {
            let g = log.lock().unwrap();
            (g.origin, g.execution_end.unwrap())
        };
        let target = origin;
        let (send, recv) = mpsc::sync_channel::<Job>(1000);
        let recv = Arc::new(Mutex::new(recv));
        let seen = Arc::new(Mutex::new(BTreeSet::new()));
        let mut owned = Threads::new();
        for _ in 0..13 {
            let (rx, l, s, c) = (
                recv.clone(),
                log.clone(),
                seen.clone(),
                owned.cancel.clone(),
            );
            owned.spawn(move || {
                while let Some(job) = next_job(&rx, &c) {
                    assert!(Instant::now() >= job.target_deadline);
                    assert!(admit_queued_job(&job, true, &l)?);
                    assert!(s.lock().unwrap().insert(job.index));
                }
                Ok(())
            });
        }
        let interval = Duration::from_micros(50);
        let mut last = None;
        for index in 1..=1000 {
            let planned = origin + interval * (index - 1) as u32;
            let due = next_offer_time(planned, last, interval, true);
            if let Some(left) = due.checked_duration_since(Instant::now()) {
                thread::sleep(left);
            }
            let offered = Instant::now();
            if let Some(previous) = last {
                assert!(offered.duration_since(previous) >= interval);
            }
            last = Some(offered);
            user_action(&log, index, offered, json!({"queue_component_only":true})).unwrap();
            send.send(Job {
                index,
                action: action(index, Sample::Measured),
                slot: Slot {
                    index,
                    config: PathBuf::from("/synthetic-unused"),
                    socket: PathBuf::new(),
                    client_state: PathBuf::new(),
                },
                prepared: None,
                offered,
                deadline: end,
                target_deadline: target,
            })
            .unwrap();
        }
        drop(send);
        owned.join().unwrap();
        assert_eq!(seen.lock().unwrap().len(), 1000);
        assert!(!owned.cancel.load(Ordering::Acquire));
        let g = log.lock().unwrap();
        for row in &g.rows[1..] {
            assert!(
                row["offsets_ns"]["bounded_worker_admitted"]
                    .as_u64()
                    .is_some()
            );
        }
        let expired = Job {
            index: 0,
            action: action(0, Sample::Measured),
            slot: Slot {
                index: 0,
                config: PathBuf::new(),
                socket: PathBuf::new(),
                client_state: PathBuf::new(),
            },
            prepared: None,
            offered: origin,
            deadline: origin,
            target_deadline: origin,
        };
        drop(g);
        assert!(!admit_queued_job(&expired, true, &log).unwrap());
        assert_eq!(
            log.lock().unwrap().rows[0]["error_code"],
            "QUEUE_EXECUTION_SAFETY_LIMIT"
        );
    }
    #[test]
    fn observation_owned_payload_after_target_is_late_and_false_or_post_safety_never_completes() {
        let log = observation_log(1, Duration::from_secs(10));
        let end = log.lock().unwrap().execution_end.unwrap();
        user_action(&log, 0, Instant::now(), Value::Null).unwrap();
        log.lock().unwrap().rows[0]["deadline_ns"] = json!(0);
        let mut payload = cec_wallet::runtime_ipc::ReceivedSpendabilityPayload {
            included: true,
            owned_output_count: 1,
            witness_verified_output_count: 0,
            verified_height: 7,
            private_scan_height: 7,
        };
        assert!(!observe_recipient_payload(&payload, &log, 0, true, end).unwrap());
        assert!(!completed_row(&log.lock().unwrap().rows[0], u64::MAX));
        payload.witness_verified_output_count = 1;
        assert!(!observe_recipient_payload(&payload, &log, 0, true, Instant::now()).unwrap());
        event(&log, 0, "authenticated_final", Value::Null).unwrap();
        assert!(observe_recipient_payload(&payload, &log, 0, true, end).unwrap());
        mark_finished(&log, 0).unwrap();
        assert_eq!(log.lock().unwrap().rows[0]["status"], "LATE");
        assert!(completed_row(&log.lock().unwrap().rows[0], 10_000_000_000));
        let mut row = log.lock().unwrap().rows[0].clone();
        row["authenticated_final"] = json!(false);
        assert!(!completed_row(&row, 10_000_000_000));
    }
    #[test]
    fn observation_control_continuation_requires_complete_or_causal_typed_safety_only() {
        let mut trace = capacity_fixture();
        trace["binding"] = json!({"timing_policy":OBSERVATION_POLICY});
        trace["genuine_failure_seen"] = json!(false);
        trace["finished_ns"] = json!(100_000_000_000u64);
        for row in trace["observations"].as_array_mut().unwrap() {
            row["constructed"] = json!(true);
            row["observed_error_codes"] = json!([]);
            row["first_genuine_error_code"] = Value::Null;
        }
        trace["execution_safety_end_ns"] = json!(800_000_000_000u64);
        trace["completion_status"] = json!("COMPLETE");
        trace["execution_status"] = json!("COMPLETE");
        assert!(safe_control_continuation(&trace));
        trace["release_capacity_observation"]["held_count"] = json!(63);
        assert!(!safe_control_continuation(&trace));
        trace["release_capacity_observation"]["held_count"] = json!(64);
        trace["observations"][2]["constructed"] = json!(false);
        assert!(!safe_control_continuation(&trace));
        trace["observations"][2]["constructed"] = json!(true);
        trace["observations"][2]["status"] = json!("LATE");
        trace["status"] = json!("FAIL");
        assert!(safe_control_continuation(&trace));
        trace["observations"][2]["error_code"] = json!("RUNTIME_ADMISSION_UNKNOWN");
        assert!(!safe_control_continuation(&trace));
        trace["observations"][2]["error_code"] = json!("EXECUTION_SAFETY_LIMIT_UNKNOWN");
        trace["observations"][2]["status"] = json!("UNKNOWN");
        trace["completion_status"] = json!("INCOMPLETE");
        trace["execution_status"] = json!("SAFETY_LIMIT");
        trace["run_error"] = json!("EXECUTION_SAFETY_LIMIT_UNKNOWN");
        trace["finished_ns"] = json!(799_000_000_000u64);
        assert!(!safe_control_continuation(&trace));
        trace["finished_ns"] = json!(800_000_000_000u64);
        assert!(safe_control_continuation(&trace));
        trace["observations"][3]["status"] = json!("UNKNOWN");
        assert!(!safe_control_continuation(&trace));
    }
    #[test]
    fn observation_genuine_failure_is_sticky_across_safety_cleanup_and_late_witness() {
        let log = observation_log(1, Duration::from_secs(10));
        user_action(&log, 0, Instant::now(), Value::Null).unwrap();
        event(&log, 0, "failure", json!("RUNTIME_REFUSED")).unwrap();
        event(&log, 0, "failure", json!("EXECUTION_SAFETY_LIMIT_UNKNOWN")).unwrap();
        let mut row = log.lock().unwrap().rows[0].clone();
        assert_eq!(row["error_code"], "RUNTIME_REFUSED");
        assert_eq!(row["first_genuine_error_code"], "RUNTIME_REFUSED");
        assert_eq!(
            row["observed_error_codes"],
            json!(["RUNTIME_REFUSED", "EXECUTION_SAFETY_LIMIT_UNKNOWN"])
        );
        row["status"] = json!("LATE");
        row["authenticated_final"] = json!(true);
        row["checkpointed"] = json!(true);
        row["spendable"] = json!(true);
        row["finished_ns"] = json!(1);
        assert!(!completed_row(&row, u64::MAX));
    }
    #[test]
    fn observation_m5_inspection_deadline_requires_elapsed_operational_end() {
        let now = Instant::now();
        let expired = now - Duration::from_millis(1);
        let future = now + Duration::from_secs(60);
        for code in ["M5_COMMAND_INSPECTION", "M5_RECIPIENT_INSPECTION"] {
            assert_eq!(
                checked_m5_inspection::<()>(Err(RuntimeError::Deadline), code, true, expired)
                    .unwrap_err()
                    .0,
                "EXECUTION_SAFETY_LIMIT_UNKNOWN"
            );
            assert_eq!(
                checked_m5_inspection::<()>(Err(RuntimeError::Deadline), code, true, future)
                    .unwrap_err()
                    .0,
                code
            );
            for deadline in [expired, future] {
                assert_eq!(
                    checked_m5_inspection::<()>(Err(RuntimeError::Deadline), code, false, deadline)
                        .unwrap_err()
                        .0,
                    code
                );
            }
            assert!(checked_m5_inspection(Ok(()), code, true, expired).is_ok());
        }
    }
    #[test]
    fn observation_m5_genuine_inspection_fault_after_deadline_remains_fatal() {
        let expired = Instant::now() - Duration::from_millis(1);
        for code in ["M5_COMMAND_INSPECTION", "M5_RECIPIENT_INSPECTION"] {
            for error in [
                RuntimeError::Configuration,
                RuntimeError::Bootstrap,
                RuntimeError::PrivateState,
                RuntimeError::History,
                RuntimeError::Busy,
                RuntimeError::Admission,
                RuntimeError::Stop,
            ] {
                let mapped =
                    checked_m5_inspection::<()>(Err(error), code, true, expired).unwrap_err();
                assert_eq!(mapped.0, code);
                assert!(!safety_error(mapped.0));
            }
        }
    }
    #[test]
    fn observation_m5_post_inspection_expiry_stays_incomplete_and_strict_unchanged() {
        let log = observation_log(1, Duration::from_secs(60));
        let expired = Instant::now() - Duration::from_millis(1);
        let future = Instant::now() + Duration::from_secs(60);
        let code = "M5_INDEPENDENT_VERIFICATION_DEADLINE";
        assert!(before_operation(&log, future, code).is_ok());
        let error = before_operation(&log, expired, code).unwrap_err();
        assert_eq!(error.0, "EXECUTION_SAFETY_LIMIT_UNKNOWN");
        event(&log, 0, "failure", json!(error.0)).unwrap();
        assert!(!completed_row(&log.lock().unwrap().rows[0], u64::MAX));
        log.lock().unwrap().execution_end = None;
        assert_eq!(before_operation(&log, expired, code).unwrap_err().0, code);
        assert!(before_operation(&log, future, code).is_ok());
    }
    #[test]
    fn full_age99_and100_and1000_receipts_remain_pinned_with_bounded_event_lines() {
        for (population, oversized) in [(99, false), (99, true), (100, true), (1000, true)] {
            let log = observation_log(1, Duration::from_secs(10));
            // Component-only small99 plus oversized99/100/1000 public receipts.
            let receipt = json!({"status":"PASS_NATIVE_ANCESTRY_AGE_ONLY",
                "anchor_population":population,"authenticated_height":2048,
                "anchors":(0..population).map(|i| json!({"index":i,"fixture":"a".repeat(if oversized {2048} else {8})})).collect::<Vec<_>>(),
                "input_pins":(0..if oversized {4096} else {0}).map(|i| (format!("fixture-{i}"),json!("ab".repeat(32)))).collect::<BTreeMap<_,_>>()});
            assert_eq!(
                serde_json::to_vec(&receipt).unwrap().len() > MAX_EVENT_LINE,
                oversized
            );
            event(&log, usize::MAX, "m4_public_age_verified", receipt.clone()).unwrap();
            let state = log.lock().unwrap();
            assert_eq!(state.capacity_observation["public_age"], receipt);
            let directory = state.directory.clone();
            drop(state);
            let sidecar = directory.join("m4-public-age-driver-receipt.json");
            let full = read(&sidecar, 32 * MAX_PLAN).unwrap();
            assert_eq!(serde_json::from_slice::<Value>(&full).unwrap(), receipt);
            // Read the actual emitted event, not a separately generated projection.
            let bytes = fs::read(directory.join("events.jsonl")).unwrap();
            let line = bytes.split_inclusive(|b| *b == b'\n').last().unwrap();
            assert!(line.ends_with(b"\n") && line.len() <= MAX_EVENT_LINE);
            let value: Value = serde_json::from_slice(line).unwrap();
            assert_eq!(
                value["detail"]["full_driver_receipt"]["sha256"],
                hash(&full)
            );
            assert_eq!(value["detail"]["anchor_population"], population);
            assert!(value["detail"]["anchors"].is_null());
            assert!(value["detail"]["input_pins"].is_null());
            // create_new forbids substitution/reuse of a prior evidence sidecar.
            assert!(public_age_event_detail(&directory, &receipt).is_err());
            drop(log);
            fs::remove_dir_all(directory).unwrap();
        }
    }
    #[test]
    #[ignore = "requires a pinned captured age99 receipt and private replay output; no wallets/native"]
    fn captured_remaining99_age_receipt_is_serialized_by_actual_journal() {
        let input = PathBuf::from(std::env::var("CEC_LLWR_CAPTURED_AGE_RECEIPT").unwrap());
        let expected = std::env::var("CEC_LLWR_CAPTURED_AGE_RECEIPT_SHA256").unwrap();
        let output =
            PathBuf::from(std::env::var("CEC_LLWR_CAPTURED_AGE_REPLAY_DIRECTORY").unwrap());
        assert!(input.is_absolute() && output.is_absolute());
        assert!(!output.exists());
        let raw = read(&input, 32 * MAX_PLAN).unwrap();
        assert_eq!(hash(&raw), expected);
        let receipt: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(receipt["status"], "PASS_NATIVE_ANCESTRY_AGE_ONLY");
        assert_eq!(receipt["anchor_population"], 99);
        let anchors = receipt["anchors"].as_array().unwrap();
        assert_eq!(anchors.len(), 99);
        assert!(anchors.iter().enumerate().all(|(n, a)| a["index"] == n + 2));
        assert!(raw.len() > MAX_EVENT_LINE);
        private(output.parent().unwrap(), true).unwrap();
        make_dir(&output).unwrap();
        let log = observation_log(1, Duration::from_secs(10));
        let original_directory = {
            let mut state = log.lock().unwrap();
            let original_directory = state.directory.clone();
            state.directory = output.clone();
            state.journal = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(output.join("events.jsonl"))
                .unwrap();
            original_directory
        };
        fs::remove_dir_all(original_directory).unwrap();
        event(&log, usize::MAX, "m4_public_age_verified", receipt.clone()).unwrap();
        let state = log.lock().unwrap();
        assert_eq!(state.capacity_observation["public_age"], receipt);
        write_new(
            &output.join("trace.json"),
            &json!({
                "release_capacity_observation": state.capacity_observation.clone()
            }),
        )
        .unwrap();
        drop(state);
        let full = read(
            &output.join("m4-public-age-driver-receipt.json"),
            32 * MAX_PLAN,
        )
        .unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&full).unwrap(), receipt);
        let journal = fs::read(output.join("events.jsonl")).unwrap();
        assert!(journal.ends_with(b"\n") && journal.len() <= MAX_EVENT_LINE);
        let event: Value = serde_json::from_slice(&journal).unwrap();
        assert_eq!(event["stage"], "m4_public_age_verified");
        assert_eq!(event["detail"]["anchor_population"], 99);
        assert_eq!(
            event["detail"]["full_driver_receipt"]["sha256"],
            hash(&full)
        );
        assert!(event["detail"]["anchors"].is_null());
        assert!(event["detail"]["input_pins"].is_null());
        // Retain actual producer files for the separate maintained Python consumer.
    }
    #[test]
    fn oversized_other_journal_events_are_refused_before_partial_frame_write() {
        let log = observation_log(1, Duration::from_secs(10));
        let directory = log.lock().unwrap().directory.clone();
        let path = directory.join("events.jsonl");
        let before = fs::read(&path).unwrap();
        assert_eq!(
            event(
                &log,
                usize::MAX,
                "fixture_oversized",
                json!({"fixture":"a".repeat(MAX_EVENT_LINE)})
            )
            .unwrap_err()
            .0,
            "JOURNAL_EVENT_LINE_BOUND"
        );
        assert_eq!(fs::read(&path).unwrap(), before);
        drop(log);
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn observation_main_trace_assembly_publishes_actual_event_age_without_control_gate() {
        let log = observation_log(1, Duration::from_secs(10));
        let receipt = json!({"status":"PASS_NATIVE_ANCESTRY_AGE_ONLY","authenticated_height":921,"anchor_population":1000,"structural_publication_component_only":true});
        event(&log, usize::MAX, "m4_public_age_verified", receipt.clone()).unwrap();
        let observation = log.lock().unwrap().capacity_observation.clone();
        let mut trace = json!({"cell":"M4"});
        publish_release_observation(&mut trace, "M4", &observation);
        assert_eq!(trace["release_capacity_observation"]["public_age"], receipt);
        assert!(trace["release_capacity_gate"].is_null());
        let mut online = json!({"cell":"M3"});
        publish_release_observation(&mut online, "M3", &observation);
        assert!(online["release_capacity_observation"].is_null());
    }
    #[test]
    fn observation_real_producer_wait_clips_short_safety_end_and_owned_join() {
        let origin = Instant::now();
        let target = origin + Duration::from_secs(2);
        let end = origin + Duration::from_millis(30);
        assert_eq!(offer_wait_end(target, end, false), target);
        let mut owned = Threads::new();
        owned.spawn(move || {
            let waited = offer_wait_end(target, end, true);
            if let Some(left) = waited.checked_duration_since(Instant::now()) {
                thread::sleep(left);
            }
            Ok(())
        });
        owned.join().unwrap();
        assert!(origin.elapsed() < Duration::from_millis(500));
        assert!(Instant::now() >= end);
    }
    #[test]
    fn tiny_pipeline_requires_the_actual_recipient_successor() {
        let mut first = action(0, Sample::Measured);
        first.recipient_config = PathBuf::from("/run/pilot-middle.json");
        let second = Action {
            sender_config: first.recipient_config.clone(),
            depends_on: Some(0),
            ..action(1, Sample::Measured)
        };
        let mut value = plan(vec![first, second]);
        value.serial_completion_seconds = Some(600);
        assert!(shape(&value, "PILOT").is_ok());
        assert!(shape(&value, "M1").is_err());
        value.actions[1].sender_config = PathBuf::from("/run/unrelated-wallet.json");
        assert!(shape(&value, "PILOT").is_err());
        value.actions[1].sender_config = value.actions[0].recipient_config.clone();
        value.actions[1].depends_on = None;
        assert!(shape(&value, "PILOT").is_err());
    }
    #[test]
    fn correct_bulk_population_stays_exact_and_reused_sender_refuses() {
        let mut actions = vec![action(0, Sample::Warmup)];
        actions.extend((1..=100).map(|i| action(i, Sample::Measured)));
        let mut value = plan(actions);
        assert!(shape(&value, "M3").is_ok());
        value.actions[2].sender_config = value.actions[1].sender_config.clone();
        assert!(shape(&value, "M3").is_err());
        assert!(shape(&value, "M4").is_err());
    }
    #[test]
    fn readiness_is_ten_online_payments_and_separate_warmup() {
        let mut actions = vec![action(0, Sample::Warmup)];
        actions.extend((1..=10).map(|i| action(i, Sample::Measured)));
        let mut value = plan(actions);
        assert!(shape(&value, "READINESS").is_ok());
        assert!(shape(&value, "M3").is_err());
        assert!(
            concurrent_shape(
                &concurrent("READINESS"),
                Path::new("/run/reference.json"),
                &value,
                "READINESS"
            )
            .is_ok()
        );
        value.actions.pop();
        assert!(shape(&value, "READINESS").is_err());
    }
    #[test]
    fn amended_preparation_budget_cannot_change_offer_or_drain() {
        let value = plan(vec![]);
        let reference = Path::new("/run/reference.json");
        let mut row = concurrent("M4");
        row.preparation_deadline_seconds = 14400;
        assert!(concurrent_shape(&row, reference, &value, "M4").is_ok());
        row.offered_interval_ms += 1;
        assert!(concurrent_shape(&row, reference, &value, "M4").is_err());
        row.offered_interval_ms -= 1;
        row.drain_seconds += 1;
        assert!(concurrent_shape(&row, reference, &value, "M4").is_err());
        let mut row = concurrent("M3");
        row.preparation_deadline_seconds = 14400;
        assert!(concurrent_shape(&row, reference, &value, "M3").is_err());
    }
    #[test]
    fn source_specific_pacing_requires_profile_and_never_changes_m4() {
        let value = plan(vec![]);
        let reference = Path::new("/run/reference.json");
        let mut row = concurrent("M3");
        row.arrival_interval_ms = 12000;
        row.offered_interval_ms = 1200000;
        assert!(concurrent_shape(&row, reference, &value, "M3").is_err());
        row.measurement_profile = Some("LLWR-HEALTHY-M1M5-COMPLETION".into());
        assert!(concurrent_shape(&row, reference, &value, "M3").is_ok());
        row.arrival_interval_ms = 30001;
        row.offered_interval_ms = row.arrival_interval_ms * 100;
        assert!(concurrent_shape(&row, reference, &value, "M3").is_err());
        let mut row = concurrent("M4");
        row.measurement_profile = Some("LLWR-HEALTHY-M1M5-COMPLETION".into());
        assert!(concurrent_shape(&row, reference, &value, "M4").is_err());
    }
    #[test]
    fn healthy_m4_thread_budget_binds_workers_pool_subset_and_original_windows() {
        assert_eq!(RECIPIENT_QUERY_BATCH, 4);
        let value = plan(vec![]);
        let reference = Path::new("/run/reference.json");
        for budget in [5_usize, 8, 16, 32] {
            let workers = (budget - 2) / 3;
            let mut row = concurrent("M4");
            row.preparation_deadline_seconds = 14400;
            row.preparation_workers = workers;
            row.preparation_resources = Some(PreparationResources {
                schema: "cec-llwr-m4-preparation-resources-v1".into(),
                requested_cpu_threads: 32,
                effective_cpu_count: budget,
                cpu_budget: budget,
                reserved_cpu_threads: 2,
                native_helper_cpu_threads: 2,
                preparation_workers: workers,
                shared_proof_threads: workers,
                representative_subset: 8.max(2 * workers),
            });
            assert!(concurrent_shape(&row, reference, &value, "M4").is_ok());
            row.preparation_resources
                .as_mut()
                .unwrap()
                .shared_proof_threads += 1;
            assert!(concurrent_shape(&row, reference, &value, "M4").is_err());
            row.preparation_resources
                .as_mut()
                .unwrap()
                .shared_proof_threads -= 1;
            row.preparation_resources
                .as_mut()
                .unwrap()
                .representative_subset += 1;
            assert!(concurrent_shape(&row, reference, &value, "M4").is_err());
            row.preparation_resources
                .as_mut()
                .unwrap()
                .representative_subset -= 1;
            row.offered_interval_ms += 1;
            assert!(concurrent_shape(&row, reference, &value, "M4").is_err());
            assert!(!preparation_resource_shape(&row, "M3"));
        }
        assert!(preparation_resource_shape(&concurrent("M4"), "M4"));
        let mut legacy = concurrent("M4");
        legacy.preparation_workers = 15;
        assert!(!preparation_resource_shape(&legacy, "M4"));
    }
    #[test]
    fn subset_resource_gate_fails_closed_and_preserves_headroom() {
        let before = json!({"filesystem_available_bytes":100 * 1024_u64.pow(3)});
        let mut after = json!({"filesystem_available_bytes":99 * 1024_u64.pow(3),"mem_available_bytes":24 * 1024_u64.pow(3)});
        assert!(!preparation_resource_capacity(&before, &after, 8, 1000));
        after["filesystem_available_bytes"] = json!(100 * 1024_u64.pow(3));
        assert!(preparation_resource_capacity(&before, &after, 8, 1000));
        after["mem_available_bytes"] = json!(15 * 1024_u64.pow(3));
        assert!(!preparation_resource_capacity(&before, &after, 8, 1000));
        assert!(!preparation_resource_capacity(
            &before,
            &Value::Null,
            8,
            1000
        ));
    }
    #[test]
    fn preparation_subset_requires_capacity_with_reserve() {
        let budget = Duration::from_secs(14400);
        assert!(preparation_capacity(
            Duration::from_secs(60),
            8,
            1000,
            budget
        ));
        assert!(!preparation_capacity(
            Duration::from_secs(90),
            8,
            1000,
            budget
        ));
        assert!(!preparation_capacity(Duration::ZERO, 8, 1000, budget));
        assert!(!preparation_capacity(
            Duration::from_secs(1),
            0,
            1000,
            budget
        ));
        assert!(!preparation_capacity(
            Duration::from_secs(1),
            1001,
            1000,
            budget
        ));
    }
    #[test]
    fn measured_chain_requires_previous_actual_recipient_as_sender() {
        let actions = (0..16)
            .map(|i| Action {
                sender_config: PathBuf::from(format!("/run/c{}w{}.json", i / 8, i % 8)),
                recipient_config: PathBuf::from(format!("/run/c{}w{}.json", i / 8, i % 8 + 1)),
                depends_on: if i % 8 == 0 { None } else { Some(i - 1) },
                ..action(i, Sample::Measured)
            })
            .collect();
        let mut value = plan(actions);
        value.serial_completion_seconds = Some(4800);
        assert!(shape(&value, "M5").is_ok());
        value.actions[7].sender_config = PathBuf::from("/run/unrelated-wallet.json");
        assert!(shape(&value, "M5").is_err());
    }
    #[test]
    fn warm_reference_keeps_three_identical_pairs_and_fixed_budgets() {
        let mut actions = (0..3)
            .map(|i| action(i, Sample::Warmup))
            .collect::<Vec<_>>();
        actions.extend((0..3).map(|i| action(i, Sample::Measured)));
        let mut value = plan(actions);
        assert!(shape(&value, "M2").is_ok());
        value.actions[3].recipient_config = PathBuf::from("/run/replacement-recipient.json");
        assert!(shape(&value, "M2").is_err());
        value.actions[3].recipient_config = value.actions[0].recipient_config.clone();
        value.drain_seconds = Some(601);
        assert!(shape(&value, "M2").is_err());
    }
    fn concurrent(cell: &str) -> ConcurrentPlan {
        let count = match cell {
            "READINESS" => 10,
            "M3" => 100,
            _ => 1000,
        };
        ConcurrentPlan {
            timing_policy: None,
            schema: "cec-concurrent-load-plan-v5".into(),
            measurement_profile: None,
            reference_plan_file: PathBuf::from("/run/reference.json"),
            kind: if cell != "M4" {
                "real_wallet"
            } else {
                "consensus_only"
            }
            .into(),
            measured_actions: count,
            arrival_interval_ms: 250,
            offered_interval_ms: count as u64 * 250,
            drain_seconds: 600,
            artifact_poll_interval_ms: 1000,
            history_poll_interval_ms: 1000,
            observer_roles: 2,
            retry_rounds: 2,
            action_deadline_seconds: 300,
            preparation_deadline_seconds: 7200,
            preparation_workers: 4,
            preparation_resources: None,
            issuer_workers: 2,
            release_profile: None,
            capacity_gate_trace_file: None,
            capacity_reference_plan_file: None,
            capacity_concurrent_plan_file: None,
        }
    }
    fn release_concurrent(cell: &str) -> ConcurrentPlan {
        let mut row = concurrent(cell);
        row.schema = RELEASE_SCHEMA.into();
        row.release_profile = Some(RELEASE_PROFILE.into());
        row.issuer_workers = 12;
        row.measured_actions = if cell == "M4_CAPACITY" { 64 } else { 1000 };
        row.kind = "consensus_only".into();
        row.offered_interval_ms = row.measured_actions as u64 * 250;
        row.preparation_deadline_seconds = if cell == "M4_CAPACITY" { 1800 } else { 14400 };
        row.preparation_workers = 10;
        row.preparation_resources = Some(PreparationResources {
            schema: "cec-llwr-m4-preparation-resources-v1".into(),
            requested_cpu_threads: 32,
            effective_cpu_count: 32,
            cpu_budget: 32,
            reserved_cpu_threads: 2,
            native_helper_cpu_threads: 2,
            preparation_workers: 10,
            shared_proof_threads: 10,
            representative_subset: 20,
        });
        if cell == "M4" {
            row.capacity_gate_trace_file = Some(PathBuf::from("/run/control/trace.json"));
            row.capacity_reference_plan_file = Some(PathBuf::from("/run/control/reference.json"));
            row.capacity_concurrent_plan_file = Some(PathBuf::from("/run/control/concurrent.json"));
        }
        row
    }
    #[test]
    fn v3_reference_and_bulk_clocks_keep_warmup300_and_require_exact_profile30() {
        let mut reference = plan(
            (0..1001)
                .map(|index| {
                    let mut a = action(
                        index,
                        if index == 0 {
                            Sample::Warmup
                        } else {
                            Sample::Measured
                        },
                    );
                    if index > 0 {
                        a.deadline_seconds = 600;
                    }
                    a
                })
                .collect(),
        );
        reference.schema = "cec-wallet-end-to-end-plan-v5".into();
        reference.max_polls_per_action = 600;
        assert!(shape(&reference, "M4").is_ok());
        reference.actions[0].deadline_seconds = 600;
        assert_eq!(
            shape(&reference, "M4").unwrap_err().0,
            "ACTION_BUDGET_CHANGED"
        );
        reference.actions[0].deadline_seconds = 300;
        let mut bulk = release_concurrent("M4");
        bulk.schema = RELEASE_SCHEMA_V3.into();
        bulk.release_profile = Some(RELEASE_PROFILE_V3.into());
        bulk.issuer_workers = 13;
        bulk.action_deadline_seconds = 600;
        bulk.preparation_workers = 9;
        let resources = bulk.preparation_resources.as_mut().unwrap();
        resources.requested_cpu_threads = 30;
        resources.effective_cpu_count = 30;
        resources.cpu_budget = 30;
        resources.preparation_workers = 9;
        resources.shared_proof_threads = 9;
        resources.representative_subset = 18;
        assert!(
            concurrent_shape(&bulk, Path::new("/run/reference.json"), &reference, "M4").is_ok()
        );
        bulk.preparation_resources
            .as_mut()
            .unwrap()
            .effective_cpu_count = 29;
        bulk.preparation_resources.as_mut().unwrap().cpu_budget = 29;
        assert!(
            concurrent_shape(&bulk, Path::new("/run/reference.json"), &reference, "M4").is_err()
        );
        bulk.preparation_resources
            .as_mut()
            .unwrap()
            .effective_cpu_count = 30;
        bulk.preparation_resources.as_mut().unwrap().cpu_budget = 30;
        bulk.release_profile = Some(RELEASE_PROFILE14.into());
        bulk.schema = RELEASE_SCHEMA14.into();
        assert!(
            concurrent_shape(&bulk, Path::new("/run/reference.json"), &reference, "M4").is_err()
        );
        assert!(shape(&reference, "M3").is_err());
    }
    #[test]
    fn v3_forecast_is_integer_full_population_and_rejects_invalid_extremes() {
        let old = release_feasibility(5_207_485_749, 19_029_609_931);
        assert_eq!(old["fits"], false);
        assert_eq!(old["maximum_projected_response_ns"], 661_022_476_332u64);
        assert_eq!(old["last_projected_completion_ns"], 910_772_476_332u64);
        let changed = release_feasibility(4_822_375_072, 19_029_609_931);
        assert_eq!(changed["fits"], false);
        assert_eq!(
            release_feasibility(1_000_000_000, 19_029_609_931)["fits"],
            true
        );
        assert_eq!(changed["last_projected_completion_ns"], 881_118_954_203u64);
        assert_eq!(release_feasibility(u64::MAX, 1), Value::Null);
        assert_eq!(release_feasibility(1, u64::MAX), Value::Null);
        assert_eq!(
            release_feasibility(600_000_000_000, 600_000_000_000)["fits"],
            false
        );
    }
    #[test]
    fn v3_gate_records_queue_but_requires_all_full_cycles_and_owned_completion() {
        let mut trace = capacity_fixture();
        trace["binding"] = json!({"release_profile":RELEASE_PROFILE_V3});
        for row in trace["observations"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .skip(1)
        {
            let offered = row["started_ns"].as_u64().unwrap();
            row["deadline_ns"] = json!(offered + 600_000_000_000);
            row["finished_ns"] = json!(offered + 3_000_000_000);
            row["offsets_ns"]["bounded_worker_admitted"] = json!(offered + 2_000_000_000);
            row["offsets_ns"]["issuer_cycle_complete"] = json!(offered + 3_000_000_000);
        }
        let gate = capacity_gate(&trace);
        assert_eq!(gate["status"], "PASS");
        assert_eq!(gate["maximum_queue_wait_ns"], 2_000_000_000u64);
        assert_eq!(gate["all_admitted_in_offer_window"], false);
        trace["observations"][27]["spendable"] = json!(false);
        assert_eq!(capacity_gate(&trace)["status"], "FAIL");
        trace["observations"][27]["spendable"] = json!(true);
        trace["observations"][27]["offsets_ns"]["issuer_cycle_complete"] =
            json!(trace["observations"][27]["deadline_ns"].as_u64().unwrap() + 1);
        assert_eq!(capacity_gate(&trace)["status"], "FAIL");
    }
    #[test]
    fn prospective_release_shape_is_explicit_and_keeps_general_v5_unchanged() {
        let reference = Path::new("/run/reference.json");
        let value = plan(vec![]);
        for cell in ["M4", "M4_CAPACITY"] {
            let mut row = release_concurrent(cell);
            assert!(concurrent_shape(&row, reference, &value, cell).is_ok());
            row.arrival_interval_ms = 251;
            row.offered_interval_ms = row.measured_actions as u64 * 251;
            assert!(concurrent_shape(&row, reference, &value, cell).is_err());
            row.arrival_interval_ms = 250;
            row.offered_interval_ms = row.measured_actions as u64 * 250;
            row.issuer_workers = 2;
            assert!(concurrent_shape(&row, reference, &value, cell).is_err());
        }
        let mut old = concurrent("M4");
        old.issuer_workers = 12;
        assert!(concurrent_shape(&old, reference, &value, "M4").is_err());
        let mut release = release_concurrent("M4");
        release.capacity_gate_trace_file = None;
        assert!(concurrent_shape(&release, reference, &value, "M4").is_err());
        assert!(!release_plan_shape(
            &release_concurrent("M4_CAPACITY"),
            "M3"
        ));
        let schema: Value = serde_json::from_str(RELEASE_PLAN_SCHEMA).unwrap();
        assert_eq!(schema["$id"], RELEASE_SCHEMA);
        assert_eq!(schema["properties"]["issuer_workers"]["const"], 12);
    }
    #[test]
    fn issuer14_release_shape_is_versioned_exact_and_requires32_cpu_lane() {
        assert_eq!(
            release_resource_scope(Some(RELEASE_PROFILE)),
            "24_sender_network+2_recipient+2_reserve; native_coexecution72_separate; idle_OS_threads_unbounded_by_this_lane"
        );
        assert_eq!(
            release_resource_scope(Some(RELEASE_PROFILE14)),
            "28_sender_network+2_recipient+2_reserve; native_coexecution72_separate; idle_OS_threads_unbounded_by_this_lane"
        );
        assert_eq!(
            release_resource_scope(Some(RELEASE_PROFILE_V3)),
            "26_sender_network+2_recipient+2_reserve; native_coexecution72_separate; idle_OS_threads_unbounded_by_this_lane"
        );
        let reference = Path::new("/run/reference.json");
        let value = plan(vec![]);
        for cell in ["M4", "M4_CAPACITY"] {
            let mut row = release_concurrent(cell);
            row.schema = RELEASE_SCHEMA14.into();
            row.release_profile = Some(RELEASE_PROFILE14.into());
            row.issuer_workers = 14;
            assert!(concurrent_shape(&row, reference, &value, cell).is_ok());
            for wrong in [12, 13, 15] {
                row.issuer_workers = wrong;
                assert!(concurrent_shape(&row, reference, &value, cell).is_err());
            }
            row.issuer_workers = 14;
            row.schema = RELEASE_SCHEMA.into();
            assert!(concurrent_shape(&row, reference, &value, cell).is_err());
            row.schema = RELEASE_SCHEMA14.into();
            let r = row.preparation_resources.as_mut().unwrap();
            r.effective_cpu_count = 28;
            r.cpu_budget = 28;
            r.preparation_workers = 8;
            r.shared_proof_threads = 8;
            r.representative_subset = 16;
            row.preparation_workers = 8;
            assert!(concurrent_shape(&row, reference, &value, cell).is_err());
            row.schema = RELEASE_SCHEMA.into();
            row.release_profile = Some(RELEASE_PROFILE.into());
            row.issuer_workers = 12;
            assert!(concurrent_shape(&row, reference, &value, cell).is_ok());
        }
        let schema: Value = serde_json::from_str(RELEASE_PLAN_SCHEMA14).unwrap();
        assert_eq!(schema["$id"], RELEASE_SCHEMA14);
        assert_eq!(schema["properties"]["issuer_workers"]["const"], 14);
        assert_eq!(
            schema["properties"]["preparation_resources"]["properties"]["effective_cpu_count"]["minimum"],
            32
        );
    }
    fn capacity_fixture() -> Value {
        let rows = (0usize..65).map(|index| {
            let start = 10_000_000_000_u64 + index.saturating_sub(1) as u64 * 250_000_000;
            json!({"index":index,"sample":if index==0 {"warmup"}else{"measured"},"status":"PASS","timely":true,"dispatched":true,"admitted":true,
                "authenticated_final":true,"checkpointed":true,"spendable":true,
                "observed_in_late_census":false,"started_ns":start,"finished_ns":start+1_000_000_000,
                "deadline_ns":start+300_000_000_000_u64,
                "offsets_ns":{"bounded_worker_admitted":start,"issuer_cycle_complete":start+1_000_000_000}})
        }).collect::<Vec<_>>();
        json!({"observations":rows,"release_capacity_observation":{"held_count":64,"held_at_ns":9_000_000_000_u64,
            "offer_count":64,"offer_started_ns":10_000_000_000_u64,"arrival_interval_ms":250,"offered_interval_ms":16000}})
    }
    #[test]
    fn capacity_gate_requires_held_population_admission_queue_full_cycles_and_timely_authentication()
     {
        let trace = capacity_fixture();
        let gate = capacity_gate(&trace);
        assert_eq!(gate["status"], "PASS");
        assert_eq!(gate["issuer_cycle_total_ns"], 64_000_000_000_u64);
        let mut changed = trace.clone();
        changed["release_capacity_observation"]["held_count"] = json!(63);
        assert_eq!(capacity_gate(&changed)["status"], "FAIL");
        changed = trace.clone();
        changed["observations"][1]["offsets_ns"]["bounded_worker_admitted"] =
            json!(10_250_000_001_u64);
        assert_eq!(capacity_gate(&changed)["status"], "FAIL");
        changed = trace.clone();
        changed["observations"][64]["offsets_ns"]["bounded_worker_admitted"] =
            json!(26_000_000_000_u64);
        assert_eq!(capacity_gate(&changed)["status"], "FAIL");
        changed = trace.clone();
        for row in changed["observations"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .skip(1)
        {
            row["offsets_ns"]["issuer_cycle_complete"] =
                json!(row["started_ns"].as_u64().unwrap() + 2_500_000_001);
        }
        assert_eq!(capacity_gate(&changed)["status"], "FAIL");
        for key in ["timely", "authenticated_final", "checkpointed", "spendable"] {
            changed = trace.clone();
            changed["observations"][0][key] = json!(false);
            assert_eq!(capacity_gate(&changed)["status"], "FAIL");
        }
    }
    #[test]
    fn public_file_capacity_prerequisite_binds_episode_manifest_paths_adapter_and_presence() {
        for profile in [RELEASE_PROFILE, RELEASE_PROFILE14, RELEASE_PROFILE_V3] {
            public_file_capacity_prerequisite_for_profile(profile);
        }
    }
    fn public_file_capacity_prerequisite_for_profile(profile: &str) {
        let (schema, workers, _) = release_spec(profile).unwrap();
        // Public synthetic DATA exercises the real pre-preparation guard. No
        // RuntimeEnvironment, wallet, actor, native API or proof is opened.
        let root = std::env::temp_dir().join(format!(
            "cec-capacity-prerequisite-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        make_dir(&root).unwrap();
        let controls = root.join("evidence/M4_CAPACITY/plans");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(controls.join("trace"))
            .unwrap();
        let reference_path = controls.join("reference-plan.json");
        let concurrent_path = controls.join("concurrent-plan.json");
        let trace_path = controls.join("trace/trace.json");
        let mut main = plan(
            (0..1001)
                .map(|index| {
                    let mut action = action(
                        index,
                        if index == 0 {
                            Sample::Warmup
                        } else {
                            Sample::Measured
                        },
                    );
                    action.sender_config = root.join(format!("wallet-configs/main-s{index}.json"));
                    action.recipient_config = root.join("wallet-configs/main-recipient.json");
                    action
                })
                .collect(),
        );
        main.run_directory = root.clone();
        main.output_directory = root.join("evidence/M4/plans/trace");
        main.initializer_proof_threads = Some(32);
        let v3 = profile == RELEASE_PROFILE_V3;
        if v3 {
            main.schema = "cec-wallet-end-to-end-plan-v5".into();
            main.max_polls_per_action = 600;
            for a in main.actions.iter_mut().skip(1) {
                a.deadline_seconds = 600;
            }
        }
        let actions = (0..65).map(|index| json!({
            "sample":if index == 0 {"warmup"}else{"measured"},
            "sender_config":root.join(format!("wallet-configs/control-s{index}.json")),
            "recipient_config":root.join(if index == 0 {"wallet-configs/control-warm-r.json"} else {"wallet-configs/control-r.json"}),
            "request_file":controls.join(format!("requests/{index:04}.json")),
            "deadline_seconds":if v3 && index>0 {600}else{300},"depends_on":null})).collect::<Vec<_>>();
        let reference = json!({"schema":if v3 {"cec-wallet-end-to-end-plan-v5"}else{"cec-wallet-end-to-end-plan-v4"},"run_directory":root,
            "run_id":main.run_id,"run_manifest_sha256":main.run_manifest_sha256,
            "output_directory":controls.join("trace"),"poll_interval_ms":1000,"max_polls_per_action":if v3 {600}else{300},
            "artifact_timeout_ms":2000,"max_exact_retries":2,"drain_seconds":600,
            "initializer_proof_threads":32,"actions":actions});
        write_new(&reference_path, &reference).unwrap();
        let resources = release_concurrent("M4_CAPACITY")
            .preparation_resources
            .unwrap();
        let concurrent = json!({"schema":schema,"release_profile":profile,
            "reference_plan_file":reference_path,"kind":"consensus_only","measured_actions":64,
            "arrival_interval_ms":250,"offered_interval_ms":16000,"drain_seconds":600,
            "artifact_poll_interval_ms":1000,"history_poll_interval_ms":1000,"observer_roles":2,"retry_rounds":2,
            "action_deadline_seconds":if v3 {600}else{300},"preparation_deadline_seconds":1800,"preparation_workers":10,
            "preparation_resources":resources,"issuer_workers":workers});
        write_new(&concurrent_path, &concurrent).unwrap();
        let mut trace = capacity_fixture();
        trace["schema"] = json!("cec-llwr-runtime-healthy-trace-v1");
        trace["arm"] = json!("B1");
        trace["cell"] = json!("M4_CAPACITY");
        trace["status"] = json!("PASS");
        trace["binding"] = json!({"cell":"M4_CAPACITY","release_profile":profile,
            "reference_plan_sha256":file_hash(&reference_path).unwrap(),
            "concurrent_plan_sha256":file_hash(&concurrent_path).unwrap(),
            "manifest_sha256":main.run_manifest_sha256,
            "adapter_sha256":file_hash(&std::env::current_exe().unwrap()).unwrap(),
            "action_seconds":if v3 {600}else{300},"drain_seconds":600,"active_sender_limit":workers,
            "arrival_interval_ms":250,"offered_interval_ms":16000});
        for (index, row) in trace["observations"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .enumerate()
        {
            row["tx_id_hex"] = json!(format!("{:064x}", index + 1));
        }
        trace["release_capacity_gate"] = capacity_gate(&trace);
        write_new(&trace_path, &trace).unwrap();
        let reference_raw = fs::read(&reference_path).unwrap();
        let concurrent_raw = fs::read(&concurrent_path).unwrap();
        let trace_raw = fs::read(&trace_path).unwrap();
        let mut value = release_concurrent("M4");
        value.schema = schema.into();
        value.release_profile = Some(profile.into());
        value.issuer_workers = workers;
        value.action_deadline_seconds = if v3 { 600 } else { 300 };
        value.capacity_reference_plan_file = Some(reference_path.clone());
        value.capacity_concurrent_plan_file = Some(concurrent_path.clone());
        value.capacity_gate_trace_file = Some(trace_path.clone());
        assert!(verify_capacity_prerequisite(&value, &main).is_ok());

        let (foreign_schema, foreign_workers, _) = release_spec(if profile == RELEASE_PROFILE {
            RELEASE_PROFILE14
        } else {
            RELEASE_PROFILE
        })
        .unwrap();
        let mut mixed = concurrent.clone();
        mixed["schema"] = json!(foreign_schema);
        mixed["release_profile"] = json!(if profile == RELEASE_PROFILE {
            RELEASE_PROFILE14
        } else {
            RELEASE_PROFILE
        });
        mixed["issuer_workers"] = json!(foreign_workers);
        if v3 {
            mixed["action_deadline_seconds"] = json!(600);
        }
        fs::write(&concurrent_path, serde_json::to_vec(&mixed).unwrap()).unwrap();
        assert_eq!(
            verify_capacity_prerequisite(&value, &main).unwrap_err().0,
            if v3 {
                "CONCURRENT_REFERENCE_CHANGED"
            } else {
                "M4_CAPACITY_FRESH_CONTROL_BINDING"
            }
        );
        fs::write(&concurrent_path, &concurrent_raw).unwrap();
        let mut foreign = reference.clone();
        foreign["run_directory"] = json!(root.join("foreign"));
        fs::write(&reference_path, serde_json::to_vec(&foreign).unwrap()).unwrap();
        assert_eq!(
            verify_capacity_prerequisite(&value, &main).unwrap_err().0,
            "M4_CAPACITY_FRESH_CONTROL_BINDING"
        );
        fs::write(&reference_path, &reference_raw).unwrap();
        foreign = reference.clone();
        foreign["run_manifest_sha256"] = json!("c".repeat(64));
        fs::write(&reference_path, serde_json::to_vec(&foreign).unwrap()).unwrap();
        assert_eq!(
            verify_capacity_prerequisite(&value, &main).unwrap_err().0,
            "M4_CAPACITY_FRESH_CONTROL_BINDING"
        );
        fs::write(&reference_path, &reference_raw).unwrap();
        foreign = reference.clone();
        foreign["initializer_proof_threads"] = json!(8);
        fs::write(&reference_path, serde_json::to_vec(&foreign).unwrap()).unwrap();
        assert_eq!(
            verify_capacity_prerequisite(&value, &main).unwrap_err().0,
            "M4_CAPACITY_FRESH_CONTROL_BINDING"
        );
        fs::write(&reference_path, &reference_raw).unwrap();

        value.capacity_gate_trace_file = Some(root.join("evidence/foreign/plans/trace/trace.json"));
        assert_eq!(
            verify_capacity_prerequisite(&value, &main).unwrap_err().0,
            "M4_CAPACITY_EXACT_CONTROL_PATHS"
        );
        value.capacity_gate_trace_file = Some(trace_path.clone());
        for field in [
            "adapter_sha256",
            "manifest_sha256",
            "reference_plan_sha256",
            "concurrent_plan_sha256",
        ] {
            let mut changed = trace.clone();
            changed["binding"][field] = json!("0".repeat(64));
            fs::write(&trace_path, serde_json::to_vec(&changed).unwrap()).unwrap();
            assert_eq!(
                verify_capacity_prerequisite(&value, &main).unwrap_err().0,
                "M4_CAPACITY_TRACE_BINDING"
            );
        }
        fs::write(&trace_path, &trace_raw).unwrap();
        let mut changed = trace.clone();
        changed["observations"][1]["authenticated_final"] = json!(false);
        changed["release_capacity_gate"] = capacity_gate(&changed);
        fs::write(&trace_path, serde_json::to_vec(&changed).unwrap()).unwrap();
        assert_eq!(
            verify_capacity_prerequisite(&value, &main).unwrap_err().0,
            "M4_CAPACITY_GATE_REQUIRED_BEFORE_PREPARATION"
        );
        fs::write(&trace_path, &trace_raw).unwrap();
        fs::rename(&trace_path, controls.join("trace/public-saved.json")).unwrap();
        assert_eq!(
            verify_capacity_prerequisite(&value, &main).unwrap_err().0,
            "PATH_IO"
        );
        fs::rename(controls.join("trace/public-saved.json"), &trace_path).unwrap();
        assert_eq!(fs::read(&reference_path).unwrap(), reference_raw);
        assert_eq!(fs::read(&concurrent_path).unwrap(), concurrent_raw);
        assert_eq!(fs::read(&trace_path).unwrap(), trace_raw);
        assert!(verify_capacity_prerequisite(&value, &main).is_ok());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn capacity_observation_is_recorded_from_actual_global_events() {
        let root = std::env::temp_dir().join(format!(
            "cec-capacity-events-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        make_dir(&root).unwrap();
        let journal = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("events.jsonl"))
            .unwrap();
        let mut evidence = Evidence {
            directory: root.clone(),
            journal,
            rows: vec![],
            failed: false,
            report_sequence: 0,
            report_refs: vec![],
            origin: Instant::now(),
            poll: PollBudget {
                interval: Duration::from_secs(1),
                max: 300,
            },
            resumes: BTreeMap::new(),
            capacity_observation: json!({}),
            execution_end: None,
            safety_deadline: None,
        };
        evidence
            .emit(
                usize::MAX,
                "all_genuine_proofs_held_before_offer",
                json!({"count":64,"invocation_ns":8}),
            )
            .unwrap();
        evidence.emit(usize::MAX,"fixed_offer_window_started",json!({"count":64,"invocation_ns":9,"arrival_interval_ms":250,"offered_interval_ms":16000})).unwrap();
        assert_eq!(
            evidence.capacity_observation,
            json!({"held_count":64,"held_at_ns":8,"offer_count":64,
            "offer_started_ns":9,"arrival_interval_ms":250,"offered_interval_ms":16000})
        );
        drop(evidence);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn concurrent_binding_rejects_old_m3_cadence_foreign_reference_and_worker_swap() {
        let reference = Path::new("/run/reference.json");
        let value = plan(vec![]);
        for cell in ["M3", "M4"] {
            let mut row = concurrent(cell);
            assert!(concurrent_shape(&row, reference, &value, cell).is_ok());
            row.arrival_interval_ms = 1000;
            row.offered_interval_ms = row.measured_actions as u64 * 1000;
            assert!(concurrent_shape(&row, reference, &value, cell).is_err());
            row = concurrent(cell);
            row.reference_plan_file = PathBuf::from("/run/other-reference.json");
            assert!(concurrent_shape(&row, reference, &value, cell).is_err());
            row = concurrent(cell);
            row.issuer_workers = 4;
            assert!(concurrent_shape(&row, reference, &value, cell).is_err());
        }
    }
    #[test]
    fn independent_poll_cursors_count_errors_and_enforce_original_then_late_limits() {
        for maximum in [300, 600] {
            let start = Instant::now();
            let budget = PollBudget {
                interval: Duration::from_secs(1),
                max: maximum,
            };
            let deadline = start + Duration::from_secs(maximum as u64);
            let mut first = Ready::new(1, "a".into(), deadline);
            first.next_due = start;
            let second = Ready {
                index: 2,
                tx: "b".into(),
                deadline,
                next_due: start + Duration::from_millis(500),
                timely_attempts: 0,
                late_attempts: 0,
            };
            assert!(first.due(start, budget, 600));
            assert!(!second.due(start, budget, 600));
            // Every attempted query, including an error, consumes one attempt.
            for i in 0..maximum {
                let now = start + Duration::from_secs(i as u64);
                assert!(first.due(now, budget, 600));
                // The caller consumes attempts before receiving success or error.
                first.attempted(now, budget);
                let failed_query: Result<()> = Err(Failure("SYNTHETIC_QUERY_ERROR"));
                assert!(failed_query.is_err());
                assert_eq!(first.timely_attempts, i + 1);
                assert!(!first.due(now + Duration::from_millis(999), budget, 600));
            }
            assert_eq!(first.timely_attempts, maximum);
            // Exhaustion refuses even when the due-time cursor permits a query.
            first.next_due = deadline - Duration::from_millis(1);
            assert!(!first.due(first.next_due, budget, 600));
            for i in 0..600 {
                let now = deadline + Duration::from_secs(i as u64);
                assert!(first.due(now, budget, 600));
                first.attempted(now, budget);
            }
            assert_eq!(first.timely_attempts, maximum);
            assert_eq!(first.late_attempts, 600);
            first.next_due = deadline;
            assert!(!first.due(deadline + Duration::from_secs(600), budget, 600));
        }
    }
    #[test]
    fn missing_closed_anchor_preserves_all_held_zero_offers_for64_and1000() {
        for count in [64, 1000] {
            let root = std::env::temp_dir().join(format!(
                "cec-anchor-readiness-{}-{}-{}",
                std::process::id(),
                count,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            make_dir(&root).unwrap();
            let log=Arc::new(Mutex::new(Evidence {
                directory:root.clone(),journal:OpenOptions::new().write(true).create_new(true).mode(0o600).open(root.join("events.jsonl")).unwrap(),
                rows:(0..=count).map(|_|json!({"status":"NOT_RUN","constructed":false,"offered":false,"offsets_ns":{},"offset_intervals_ns":{}})).collect(),
                failed:false,report_sequence:0,report_refs:vec![],origin:Instant::now(),
                poll:PollBudget{interval:Duration::from_secs(1),max:600},resumes:BTreeMap::new(),capacity_observation:json!({}),execution_end:None,safety_deadline:None,
            }));
            let mut prepared = BTreeMap::new();
            for index in 1..=count {
                event(&log, index, "proof_held", Value::Null).unwrap();
                prepared.insert(
                    index,
                    Preparation {
                        local_request_id: "public-synthetic-request".into(),
                        command_id: "public-synthetic-command".into(),
                        request_sha256: None,
                        closed_anchor: Some(m4_age::ClosedAnchor {
                            index,
                            slot_index: index,
                            config_path: root.join(format!("public-{index}.json")),
                            config_sha256: "01".repeat(32),
                            snapshot_ns: 1,
                            stop_ns: 2,
                            height: 2,
                            block_hash_hex: "02".repeat(32),
                            genesis_hash_hex: "03".repeat(32),
                            public_record_hash_hex: "04".repeat(32),
                        }),
                    },
                );
            }
            event(
                &log,
                usize::MAX,
                "all_genuine_proofs_held_before_offer",
                json!({"count":count}),
            )
            .unwrap();
            assert!(require_preparation_closed_anchors(&prepared, count, &log).is_ok());
            prepared.get_mut(&(count / 2)).unwrap().closed_anchor = None;
            assert_eq!(
                require_preparation_closed_anchors(&prepared, count, &log)
                    .unwrap_err()
                    .0,
                "M4_AGE_CLOSED_ANCHOR_MISSING"
            );
            let guard = log.lock().unwrap();
            assert_eq!(guard.capacity_observation["held_count"], count);
            assert_eq!(
                guard.capacity_observation["public_age"]["held_count"],
                count
            );
            assert_eq!(guard.capacity_observation["public_age"]["offered_count"], 0);
            assert_eq!(
                guard.capacity_observation["public_age"]["preparation"],
                "COMPLETE_HELD_NOT_OFFERED"
            );
            assert!(guard.rows.iter().skip(1).all(|r| r["constructed"] == true
                && r["offered"] == false
                && r["dispatched"] == false
                && r["status"] == "NOT_DISPATCHED"));
            drop(guard);
            drop(log);
            let events = fs::read_to_string(root.join("events.jsonl")).unwrap();
            assert!(!events.contains("fixed_offer_window_started"));
            assert_eq!(
                events
                    .lines()
                    .filter(|line| serde_json::from_str::<Value>(line).unwrap()["stage"]
                        == "preparation_no_offer")
                    .count(),
                count
            );
            fs::remove_dir_all(root).unwrap();
        }
    }
    #[test]
    fn fallible_scope_cancels_and_joins_even_with_queue_sender_still_open() {
        let (_send, rx) = mpsc::channel::<usize>();
        let finished = Arc::new(AtomicBool::new(false));
        let ended = finished.clone();
        let mut guard = Threads::new();
        let cancel = guard.cancel.clone();
        guard.spawn(move || {
            assert!(next_job(&Mutex::new(rx), &cancel).is_none());
            ended.store(true, Ordering::Release);
            Ok(())
        });
        let failed = (|| -> Result<()> {
            let _owned = guard;
            Err(Failure("INJECTED_EVIDENCE_ERROR"))
        })();
        assert!(failed.is_err());
        assert!(finished.load(Ordering::Acquire));
    }
    #[test]
    fn panic_join_cancels_remaining_idle_worker_and_preserves_error() {
        let (_send, rx) = mpsc::channel::<usize>();
        let finished = Arc::new(AtomicBool::new(false));
        let ended = finished.clone();
        let mut guard = Threads::new();
        let cancel = guard.cancel.clone();
        guard.spawn(move || {
            let _ = next_job(&Mutex::new(rx), &cancel);
            ended.store(true, Ordering::Release);
            Ok(())
        });
        guard.workers.push(thread::spawn(|| -> Result<()> {
            panic!("synthetic owned worker failure")
        }));
        assert!(guard.join().is_err());
        assert!(finished.load(Ordering::Acquire));
    }
    #[test]
    fn actual_late_witness_stays_late_and_repeated_retry_stages_keep_first_intervals() {
        let directory = std::env::temp_dir().join(format!(
            "cec-runtime-driver-events-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        make_dir(&directory).unwrap();
        let journal = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(directory.join("events.jsonl"))
            .unwrap();
        let origin = Instant::now();
        let log = Arc::new(Mutex::new(Evidence {
            directory: directory.clone(),
            journal,
            rows: vec![json!({"offsets_ns":{},"status":"NOT_RUN","observed_in_late_census":false})],
            failed: false,
            report_sequence: 0,
            report_refs: vec![],
            origin,
            poll: PollBudget {
                interval: Duration::from_secs(1),
                max: 300,
            },
            resumes: BTreeMap::new(),
            capacity_observation: json!({}),
            execution_end: None,
            safety_deadline: None,
        }));
        user_action(&log, 0, Instant::now(), Value::Null).unwrap();
        event(&log, 0, "failure", json!("ACTION_DEADLINE_UNKNOWN")).unwrap();
        event(
            &log,
            0,
            "late_owned_recipient_witness",
            json!({"structural_event_only":true}),
        )
        .unwrap();
        mark_finished(&log, 0).unwrap();
        let payload = cec_wallet::runtime_ipc::ReceivedSpendabilityPayload {
            included: true,
            owned_output_count: 1,
            witness_verified_output_count: 1,
            verified_height: 7,
            private_scan_height: 7,
        };
        let expired = Instant::now();
        assert!(!observe_recipient_payload(&payload, &log, 0, false, expired).unwrap());
        assert_eq!(log.lock().unwrap().rows[0]["status"], "LATE");
        assert!(
            observe_recipient_payload(
                &payload,
                &log,
                0,
                true,
                Instant::now() + Duration::from_secs(1)
            )
            .unwrap()
        );
        let row = log.lock().unwrap().rows[0].clone();
        assert_eq!(row["status"], "LATE");
        assert_eq!(row["timely"], false);
        assert_eq!(row["error_code"], "ACTION_DEADLINE_UNKNOWN");
        assert!(row["finished_ns"].as_u64().unwrap() < row["deadline_ns"].as_u64().unwrap());
        for (stage, key) in [
            ("actual_dispatch_observed", "first_dispatch"),
            ("validator_admission_observed", "admission"),
            ("constructed_durable_observed", "constructed_durable"),
            (
                "authenticated_final_durable_observed",
                "authenticated_final",
            ),
        ] {
            event(
                &log,
                0,
                stage,
                json!({"driver_offset_interval_ns":[10,12],"structural_event_only":true}),
            )
            .unwrap();
            event(
                &log,
                0,
                stage,
                json!({"driver_offset_interval_ns":[20,22],"structural_event_only":true}),
            )
            .unwrap();
            assert_eq!(
                log.lock().unwrap().rows[0]["offset_intervals_ns"][key],
                json!([10, 12])
            );
        }
        drop(log);
        let events = fs::read_to_string(directory.join("events.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            events
                .iter()
                .filter(|v| v["stage"] == "actual_dispatch_observed")
                .count(),
            2
        );
        fs::remove_file(directory.join("events.jsonl")).unwrap();
        fs::remove_dir(directory).unwrap();
    }
    #[test]
    fn exact_stage_correlation_excludes_other_commands_and_rejects_ambiguous_intents() {
        let local = "01".repeat(16);
        let own = "11".repeat(32);
        let other = "22".repeat(32);
        let mut report = json!({"stages":[
            {"id_hex":other,"local_command_id_hex":"02".repeat(16),"phase":"network_submit_invoked","offset_ns":90},
            {"id_hex":own,"local_command_id_hex":local,"phase":"outbox_durable","offset_ns":20},
            {"id_hex":own,"phase":"authenticated_final_durable","offset_ns":80},
            {"id_hex":other,"phase":"authenticated_final_durable","offset_ns":85}]});
        let (intent, stages) = correlated_stages(&report, &local).unwrap();
        assert_eq!(intent, own);
        assert_eq!(
            stages
                .iter()
                .filter(|s| s["id_hex"] == intent && s["phase"] == "authenticated_final_durable")
                .count(),
            1
        );
        assert!(correlated_stages(&report, &"03".repeat(16)).is_err());
        report["stages"].as_array_mut().unwrap().push(json!({"id_hex":other,"local_command_id_hex":local,"phase":"network_submit_invoked","offset_ns":95}));
        assert!(correlated_stages(&report, &local).is_err());
        assert!(correlated_stages(&json!({}), &local).is_err());
    }
    #[test]
    fn returned_worker_error_cancels_siblings_before_join_is_requested() {
        let mut guard = Threads::new();
        let cancelled = guard.cancel.clone();
        guard.spawn(|| Err(Failure("INJECTED_WORKER_JOURNAL_ERROR")));
        let cutoff = Instant::now() + Duration::from_secs(2);
        while !cancelled.load(Ordering::Acquire) && Instant::now() < cutoff {
            thread::yield_now();
        }
        assert!(cancelled.load(Ordering::Acquire));
        assert!(guard.join().is_err());
    }
}
