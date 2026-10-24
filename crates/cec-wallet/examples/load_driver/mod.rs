//! Bounded experiment only; no additional node feature or signing authority.
//! Scheduled arrivals continue while the one wallet client proves. All
//! recipient and certificate verification is serialized after submission, and that observation
//! delay is retained in every latency rather than backdated to a server event.
use super::*;
use cec_wallet::WalletTimings;
use std::sync::mpsc::{self, SyncSender, TrySendError};

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    RealWallet,
    ConsensusOnly,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Schedule {
    schema: String,
    kind: Kind,
    measured_actions: usize,
    arrival_interval_ms: u64,
    drain_seconds: u64,
    retry_rounds: u8,
}
impl Schedule {
    fn validate(&self, plan: &Plan) -> Result<()> {
        require(
            self.schema == "cec-finite-arrival-plan-v1"
                && plan.drain_seconds.is_none()
                && (1..=15).contains(&self.measured_actions)
                && self.measured_actions + 1 == plan.actions.len()
                && (1..=5000).contains(&self.arrival_interval_ms)
                && (1..=120).contains(&self.drain_seconds)
                && self.retry_rounds <= 2
                && plan.actions[0].sample == Sample::Warmup
                && plan.actions[1..]
                    .iter()
                    .all(|a| a.sample == Sample::Measured && a.depends_on.is_none()),
            "ARRIVAL_PLAN_BOUND",
        )?;
        let mut wallets = BTreeSet::new();
        for action in &plan.actions {
            require(
                wallets.insert(&action.sender_config) && wallets.insert(&action.recipient_config),
                "DISTINCT_SOURCE_AND_RECIPIENT_CONFIGS_REQUIRED",
            )?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Serialize)]
struct Arrival {
    index: usize,
    scheduled_ns: u64,
    offered_ns: u64,
}

fn atomic_json(directory: &Path, name: &str, value: &Value) -> Result<()> {
    let raw = checked(serde_json::to_vec_pretty(value), "LOAD_ENCODING")?;
    require(raw.len() <= MAX_TRACE, "LOAD_TRACE_LIMIT")?;
    let temporary = directory.join(format!("{name}.next"));
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary),
        "LOAD_TRACE_IO",
    )?;
    checked(file.write_all(&raw), "LOAD_TRACE_IO")?;
    checked(file.sync_all(), "LOAD_TRACE_IO")?;
    checked(fs::rename(temporary, directory.join(name)), "LOAD_TRACE_IO")?;
    checked(
        checked(File::open(directory), "LOAD_TRACE_IO")?.sync_all(),
        "LOAD_TRACE_IO",
    )
}

fn append_arrival(file: &mut File, value: Value) -> Result<()> {
    let mut raw = checked(serde_json::to_vec(&value), "ARRIVAL_ENCODING")?;
    require(raw.len() <= 1024, "ARRIVAL_RECORD_LIMIT")?;
    raw.push(b'\n');
    checked(file.write_all(&raw), "ARRIVAL_LOG_IO")?;
    checked(file.sync_all(), "ARRIVAL_LOG_IO")
}

fn arrival_census(raw: &[u8], count: usize, start: u64, spacing: u64) -> Result<Value> {
    require(
        raw.len() <= 65536 && (1..=15).contains(&count),
        "ARRIVAL_LOG_BOUND",
    )?;
    let end = start
        .checked_add(
            (count as u64)
                .checked_mul(spacing)
                .ok_or(Failure("CLOCK_BOUND"))?,
        )
        .ok_or(Failure("CLOCK_BOUND"))?;
    let mut offered = BTreeMap::<usize, (u64, u64)>::new();
    let mut dispositions = BTreeMap::<usize, (String, u64, u64)>::new();
    let mut ended = None;
    let mut records = 0usize;
    let mut last_clock = start;
    for line in raw.split(|b| *b == b'\n').filter(|line| !line.is_empty()) {
        records += 1;
        require(
            line.len() <= 1024 && records <= 2 * count + 1 && ended.is_none(),
            "ARRIVAL_LOG_BOUND",
        )?;
        let value: Value = checked(serde_json::from_slice(line), "ARRIVAL_LOG_ENCODING")?;
        let event = field(&value, "event")?;
        if event == "ARRIVALS_ENDED" {
            ended = Some(
                value["observed_ns"]
                    .as_u64()
                    .ok_or(Failure("ARRIVAL_CLOCK"))?,
            );
            continue;
        }
        let (index, scheduled, actual) = if event == "OFFERED" {
            (
                &value["arrival"]["index"],
                &value["arrival"]["scheduled_ns"],
                &value["arrival"]["offered_ns"],
            )
        } else {
            (&value["index"], &Value::Null, &Value::Null)
        };
        let index = index.as_u64().ok_or(Failure("ARRIVAL_INDEX"))?;
        require(index > 0 && index <= count as u64, "ARRIVAL_INDEX")?;
        let index = index as usize;
        if event == "OFFERED" {
            let scheduled = scheduled.as_u64().ok_or(Failure("ARRIVAL_CLOCK"))?;
            let actual = actual.as_u64().ok_or(Failure("ARRIVAL_CLOCK"))?;
            require(
                scheduled == start + (index as u64 - 1) * spacing
                    && actual >= scheduled
                    && actual >= last_clock
                    && offered.len() == dispositions.len()
                    && index == offered.len() + 1
                    && offered.insert(index, (scheduled, actual)).is_none(),
                "ARRIVAL_ORDER",
            )?;
            last_clock = actual;
        } else {
            require(
                matches!(event, "ENQUEUED" | "CLIENT_QUEUE_FULL" | "CLIENT_STOPPED"),
                "ARRIVAL_EVENT",
            )?;
            let a = value["enqueue_started_ns"]
                .as_u64()
                .ok_or(Failure("ARRIVAL_CLOCK"))?;
            let b = value["enqueue_finished_ns"]
                .as_u64()
                .ok_or(Failure("ARRIVAL_CLOCK"))?;
            require(
                offered.get(&index).is_some_and(|(_, at)| a >= *at)
                    && b >= a
                    && a >= last_clock
                    && index == offered.len()
                    && dispositions
                        .insert(index, (event.to_owned(), a, b))
                        .is_none(),
                "ARRIVAL_ORDER",
            )?;
            last_clock = b;
        }
    }
    if let Some(ended) = ended {
        require(
            offered.len() == count
                && dispositions.len() == count
                && dispositions.values().all(|(_, _, b)| ended >= *b),
            "ARRIVAL_END_INCOMPLETE",
        )?;
    }
    let first = offered.values().map(|(_, t)| *t).min();
    let last = offered.values().map(|(_, t)| *t).max();
    let enqueued = dispositions
        .values()
        .filter(|(d, _, _)| d == "ENQUEUED")
        .count();
    Ok(
        json!({"scheduled":count,"actually_offered":offered.len(),"enqueued":enqueued,
        "client_queue_full":dispositions.values().filter(|(d,_,_)|d=="CLIENT_QUEUE_FULL").count(),
        "client_stopped":dispositions.values().filter(|(d,_,_)|d=="CLIENT_STOPPED").count(),
        "enqueue_disposition_unknown":offered.len()-dispositions.len(),
        "first_actual_offer_ns":first,"last_actual_offer_ns":last,
        "actual_offer_span_ns":last.zip(first).map(|(b,a)|b-a),
        "max_offer_lateness_ns":offered.values().map(|(s,t)|t-s).max(),
        "offered_within_scheduled_window":offered.values().filter(|(_,t)|*t<end).count(),
        "offered_at_or_after_window_end":offered.values().filter(|(_,t)|*t>=end).count(),
        "enqueue_bracket_started_at_or_after_window_end":dispositions.values().filter(|(d,a,_)|d=="ENQUEUED" && *a>=end).count(),
        "enqueue_bracket_straddled_window_end":dispositions.values().filter(|(d,a,b)|d=="ENQUEUED" && *a<end && *b>=end).count(),
        "arrivals_ended_ns":ended,"complete":ended.is_some(),
        "scope":"actual scheduled/offered/enqueue observations; raw enqueue brackets do not claim a single exact dispatch instant"}),
    )
}

fn saved_arrival_census(directory: &Path, schedule: &Schedule, load: &Value) -> Result<Value> {
    arrival_census(
        &read(&directory.join("arrivals.jsonl"), 65536, true)?,
        schedule.measured_actions,
        load["arrival_start_ns"]
            .as_u64()
            .ok_or(Failure("LOAD_SCHEMA"))?,
        schedule.arrival_interval_ms * 1_000_000,
    )
}

fn offer_arrivals(
    mut log: File,
    sender: SyncSender<Arrival>,
    origin: Instant,
    start_ns: u64,
    count: usize,
    spacing_ns: u64,
) -> Result<()> {
    for offset in 0..count {
        let scheduled_ns = start_ns
            .checked_add(
                (offset as u64)
                    .checked_mul(spacing_ns)
                    .ok_or(Failure("CLOCK_BOUND"))?,
            )
            .ok_or(Failure("CLOCK_BOUND"))?;
        if let Some(wait) = scheduled_ns.checked_sub(ns(origin)) {
            thread::sleep(Duration::from_nanos(wait));
        }
        let arrival = Arrival {
            index: offset + 1,
            scheduled_ns,
            offered_ns: ns(origin),
        };
        // The intent record precedes dispatch. A killed process can leave an
        // intent without a recorded enqueue result; that is explicitly unknown.
        append_arrival(&mut log, json!({"event":"OFFERED","arrival":arrival}))?;
        let enqueue_started_ns = ns(origin);
        let disposition = match sender.try_send(arrival) {
            Ok(()) => "ENQUEUED",
            Err(TrySendError::Full(_)) => "CLIENT_QUEUE_FULL",
            Err(TrySendError::Disconnected(_)) => "CLIENT_STOPPED",
        };
        append_arrival(
            &mut log,
            json!({"event":disposition,"index":arrival.index,
            "enqueue_started_ns":enqueue_started_ns,"enqueue_finished_ns":ns(origin),
            "scope":"enqueue occurs in this bracket; offered precedes the durable intent write"}),
        )?;
        if disposition == "CLIENT_STOPPED" {
            return Err(Failure("CLIENT_STOPPED"));
        }
    }
    append_arrival(
        &mut log,
        json!({"event":"ARRIVALS_ENDED","observed_ns":ns(origin)}),
    )
}

fn trace_for(run: &Run, schedule: &Schedule) -> Result<Trace> {
    let mut provenance = provenance()?;
    provenance["load_module_sha256"] = json!(sha(include_bytes!("mod.rs")));
    provenance["load_entry_sha256"] = json!(sha(include_bytes!("../open_loop.rs")));
    Ok(Trace {
        schema: "cec-wallet-load-trace-v1",
        state: "SETUP",
        clock: "single-process-Instant-origin-nanoseconds",
        run_id: run.plan.run_id.clone(),
        run_manifest_sha256: run.plan.run_manifest_sha256.clone(),
        mode: mode_name(run.genesis.ledger().descriptor().mode()),
        provenance,
        bounds: json!({"kind":schedule.kind,"measured_actions":schedule.measured_actions,
            "arrival_interval_ms":schedule.arrival_interval_ms,"drain_seconds":schedule.drain_seconds,
            "client_queue_slots":schedule.measured_actions,"wallet_client_workers":1,"library_proof_threads":2,"retry_rounds":schedule.retry_rounds,
            "poll_interval_ms":run.plan.poll_interval_ms,"max_polls_per_action":run.plan.max_polls_per_action,
            "artifact_timeout_ms":run.plan.artifact_timeout_ms,"declared_resources":safe_resources(&run.manifest),
            "max_history_height":MAX_HEIGHT,"max_history_bytes":MAX_HISTORY,
            "production_cli_http_timeout_seconds":90,
            "deadline_semantics":"dispatch and observation boundary; late completion remains censored; no wallet unlock",
            "observation_schedule":"all strict certificates, recipient and eligibility observations serialized in drain; no observation work between first submissions in either mode",
            "scope":"finite arrival window with client and node backlog observations; no sustained-saturation assumption"}),
        setup_commands: Vec::new(),
        initial_empty_wallet_checks: Vec::new(),
        actions: run.plan.actions.iter().map(Observation::new).collect(),
        summary: None,
    })
}

fn check_empty_recipients(
    run: &Run,
    trace: &mut Trace,
    writer: &Writer,
    origin: Instant,
) -> Result<()> {
    for (index, action) in run.plan.actions.iter().enumerate() {
        let mut timing = CommandTimings::new(origin);
        let outcome = checked(
            current_wallet_command::run_with_timings(
                &args("status", &action.recipient_config, None, None)?,
                &mut timing,
            ),
            "INITIAL_RECIPIENT_SCAN",
        )?;
        trace
            .setup_commands
            .push(checked(timing.public_json(), "SAFE_TIMING_ENCODING")?);
        require(
            outcome.exit_code == 0
                && [
                    "SPENDABLE",
                    "FINAL_NOT_YET_SPENDABLE",
                    "PENDING",
                    "GUARDED_SEED_RECOVERY",
                ]
                .into_iter()
                .all(|key| outcome.value["balances_atomic"][key].as_str() == Some("0"))
                && outcome.value["pending_tx_ids"]
                    .as_array()
                    .is_some_and(Vec::is_empty),
            "RECIPIENT_NOT_INITIALLY_EMPTY",
        )?;
        trace.initial_empty_wallet_checks.push(RecipientEmptyCheck {
            phase: RecipientEmptyCheckPhase::Legacy,
            representative_index: index,
        });
        writer.save(trace)?;
    }
    Ok(())
}

fn retain_payment(run: &Run, trace: &mut Trace, index: usize, tx: Id) -> Result<Vec<u8>> {
    let bytes = original_payment(&run.configs[&run.plan.actions[index].sender_config], &tx)?;
    require(
        cec_crypto::transaction_id(&bytes) == tx,
        "PENDING_PAYMENT_ID",
    )?;
    trace.actions[index].tx_id_hex = Some(hex::encode(tx));
    trace.actions[index].artifact_bytes.payment = Some(bytes.len());
    trace.actions[index]
        .artifact_sha256
        .insert("payment", sha(&bytes));
    Ok(bytes)
}

fn prepare_consensus_only(
    run: &Run,
    trace: &mut Trace,
    writer: &Writer,
    origin: Instant,
) -> Result<BTreeMap<usize, Vec<u8>>> {
    let mut prepared = BTreeMap::new();
    let mut records = Vec::new();
    let preparation_start = ns(origin);
    let preparation_deadline = preparation_start
        .checked_add(300_000_000_000)
        .ok_or(Failure("CLOCK_BOUND"))?;
    let mut nullifiers = BTreeSet::new();
    for index in 1..run.plan.actions.len() {
        require(ns(origin) < preparation_deadline, "PREPARATION_DEADLINE")?;
        run.stable_inputs(index)?;
        let action = &run.plan.actions[index];
        let config = &run.configs[&action.sender_config];
        let mut command_timing = CommandTimings::new(origin);
        let scanned = checked(
            current_wallet_command::run_with_timings(
                &args("scan", &action.sender_config, None, None)?,
                &mut command_timing,
            ),
            "PREGEN_SCAN",
        )?;
        trace.setup_commands.push(checked(
            command_timing.public_json(),
            "SAFE_TIMING_ENCODING",
        )?);
        let (verified, _history_lock) = history(config, &run.genesis, height(&scanned)?)?;
        let mut wallet = checked(
            Wallet::open(&config.configuration_path),
            "PREGEN_WALLET_OPEN",
        )?;
        verified.scan(&mut wallet, &run.genesis)?;
        require(
            checked(wallet.pending_ids(), "CURRENT_PENDING_IDS")?.is_empty(),
            "PREGEN_PENDING_OPERATION",
        )?;
        let mut timings = WalletTimings::new(origin);
        let submission = checked(
            wallet.prepare_payment_with_timings(
                &run.genesis.crypto(),
                &run.requests[index],
                &mut timings,
            ),
            "PREGEN_NATIVE_PREPARATION",
        )?;
        let tx = *submission.tx_id();
        let original = submission.bytes().to_vec();
        let ledger = verified.ledger(&run.genesis);
        let payment = checked(
            run.genesis.crypto().verify_payment(
                &original,
                &ledger.payment_context(),
                ledger.accepted_roots(),
            ),
            "PREGEN_NATIVE_VALIDATION",
        )?;
        require(
            payment.nullifiers().iter().all(|n| nullifiers.insert(*n)),
            "PREGEN_OVERLAPPING_NULLIFIER",
        )?;
        drop(wallet);
        require(
            retain_payment(run, trace, index, tx)? == original,
            "PREGEN_DURABLE_BYTES",
        )?;
        records.push(json!({"index":index,"preparation":checked(timings.public_json(),"SAFE_TIMING_ENCODING")?,
            "scope":"genuine proof and durable exact pending operation, before arrivals; excluded from consensus-only interval"}));
        prepared.insert(index, original);
        writer.save(trace)?;
        atomic_json(
            &writer.directory,
            "preparation.json",
            &json!({"schema":"cec-load-preparation-v1","records":records,
                "started_ns":preparation_start,"deadline_ns":preparation_deadline,
                "latest_completed_ns":ns(origin),"distinct_native_nullifiers_verified":nullifiers.len(),
                "scope":"300-second dispatch/completion boundary; external watchdog bounds blocking operations"}),
        )?;
        require(ns(origin) <= preparation_deadline, "PREPARATION_DEADLINE")?;
    }
    Ok(prepared)
}

fn submit_prepared(
    run: &Run,
    trace: &mut Trace,
    writer: &Writer,
    origin: Instant,
    index: usize,
    original: &[u8],
) -> Result<Value> {
    run.stable_inputs(index)?;
    trace.actions[index].remaining(origin)?;
    let source = &run.configs[&run.plan.actions[index].sender_config];
    let tx = cec_crypto::transaction_id(original);
    require(
        original_payment(source, &tx)? == original,
        "PREPARED_BYTES_CHANGED",
    )?;
    trace.actions[index].attempted = true;
    trace.actions[index].in_flight_command = Some("submit_prepared");
    writer.save(trace)?;
    let started = ns(origin);
    let timeout = trace.actions[index]
        .remaining(origin)?
        .min(Duration::from_millis(run.plan.artifact_timeout_ms));
    let result = post_blocking(
        source.api_address,
        &Request::SubmitPayment {
            payment_b64: cec_api::encode(original),
        },
        MAX_RESPONSE,
        timeout,
    )
    .and_then(|r| r.into_result());
    let finished = ns(origin);
    let (admitted, code, invalid_evidence) = match result {
        Ok(v) => {
            let valid = v["tx_id_hex"].as_str() == Some(hex::encode(tx).as_str())
                && matches!(
                    v["status"].as_str(),
                    Some("PENDING_UNKNOWN" | "CHECKPOINTED")
                );
            (valid, None, !valid)
        }
        Err(code) => (false, Some(code.to_string()), false),
    };
    trace.actions[index].in_flight_command = None;
    if admitted {
        trace.actions[index].mark("admission_reported", finished);
    }
    let event = json!({"index":index,"started_ns":started,"finished_ns":finished,"admission_reported":admitted,
        "code":code,"invalid_evidence":invalid_evidence,"tx_id_hex":hex::encode(tx),
        "scope":"direct submit of previously proven durable wallet bytes; API response is not finality"});
    writer.save(trace)?;
    Ok(event)
}

fn validate_submission(event: &Value) -> Result<()> {
    require(event["invalid_evidence"] != true, "INVALID_SUBMIT_EVIDENCE")?;
    require(
        event["code"].is_null()
            || matches!(
                event["code"].as_str(),
                Some(
                    "BUSY"
                        | "UNAVAILABLE"
                        | "NOT_READY"
                        | "ALREADY_CHECKPOINTED"
                        | "CAPACITY_EXHAUSTED"
                        | "OBSERVATION_DEADLINE"
                )
            ),
        "UNEXPECTED_VALID_PAYMENT_REJECTION",
    )
}

fn indexed_failure(action: &mut Observation, error: Failure, now: u64) {
    action.outcome = if matches!(
        error.0,
        "INVALID_SUBMIT_EVIDENCE"
            | "INVALID_RESERVATION_CERTIFICATE"
            | "INVALID_RECEIPT_CERTIFICATES"
            | "RECEIPT_PAYMENT_CHANGED"
            | "ARTIFACT_IDENTITY"
            | "ARTIFACT_ENCODING"
            | "EVIDENCE_FIELD"
            | "INVALID_IDENTITY"
            | "NATIVE_RECIPIENT_REJECTED"
            | "SIGNED_SCAN_REJECTED"
            | "INDEPENDENT_NATIVE_REPLAY"
            | "COMMITTED_PAYMENT_MISSING"
            | "COMMITTED_PAYMENT_BYTES_CHANGED"
            | "PAYMENT_AT_GENESIS"
            | "COMMITTED_BLOCK_MISSING"
            | "TARGET_NOTE_VALIDATION"
            | "COMMAND_TX_MISMATCH"
            | "PENDING_PAYMENT_ID"
            | "PREPARED_BYTES_CHANGED"
            | "PREGEN_NATIVE_VALIDATION"
            | "PREGEN_OVERLAPPING_NULLIFIER"
    ) {
        "INVALID_EVIDENCE"
    } else {
        "ACTION_FAILED"
    };
    action.failure_code = Some(error.0);
    action.finished_ns = Some(now);
}

fn dispatch_cutoff(action: &mut Observation, index: usize, now: u64) -> Value {
    action.in_flight_command = None;
    if !action.attempted {
        action.outcome = "NOT_DISPATCHED_BEFORE_DEADLINE";
        action.finished_ns = Some(now);
    }
    json!({"index":index,"started_ns":null,"finished_ns":null,
        "admission_reported":false,"code":"OBSERVATION_DEADLINE",
        "cutoff_observed_ns":now,"scope":"no new dispatch; existing pending bytes retained"})
}

fn submission_events(load: &Value) -> Result<Vec<&Value>> {
    Ok(load["submissions"]
        .as_array()
        .ok_or(Failure("LOAD_SCHEMA"))?
        .iter()
        .chain(
            load["retry_submissions"]
                .as_array()
                .ok_or(Failure("LOAD_SCHEMA"))?
                .iter()
                .map(|r| &r["submission"]),
        )
        .collect())
}

fn submitted_indices(load: &Value) -> Result<BTreeSet<usize>> {
    let mut indices = BTreeSet::new();
    for event in submission_events(load)? {
        if event["started_ns"].as_u64().is_some() {
            let index = event["index"].as_u64().ok_or(Failure("SUBMISSION_INDEX"))?;
            require((1..=15).contains(&index), "SUBMISSION_INDEX")?;
            indices.insert(index as usize);
        }
    }
    Ok(indices)
}

fn counts(actions: &[Observation], load: &Value) -> Result<Value> {
    require(!actions.is_empty(), "ACTION_POPULATION")?;
    let selected = &actions[1..];
    let events = submission_events(load)?;
    let actual = events.iter().filter(|e| e["started_ns"].is_u64()).count();
    let submitted = submitted_indices(load)?;
    require(
        submitted.iter().all(|i| *i < actions.len()),
        "SUBMISSION_INDEX",
    )?;
    let mut response_codes = BTreeMap::<&str, usize>::new();
    for event in &events {
        if let Some(code) = event["code"].as_str() {
            *response_codes.entry(code).or_default() += 1;
        }
    }
    Ok(json!({"planned":selected.len(),
        "logical_client_actions_attempted":selected.iter().filter(|a|a.attempted).count(),
        "wallet_send_commands":selected.iter().flat_map(|a|&a.commands).filter(|c|c["command"]=="send").count(),
        "logical_payments_actually_submitted":submitted.len(),"http_submit_attempts":actual,
        "http_retry_attempts":load["retry_submissions"].as_array().ok_or(Failure("LOAD_SCHEMA"))?
            .iter().filter(|r|r["submission"]["started_ns"].is_u64()).count(),
        "submission_response_codes":response_codes,
        "payment_prepared":selected.iter().filter(|a|a.artifact_sha256.contains_key("payment")).count(),
        "native_id_without_durable_readback":selected.iter().filter(|a|a.tx_id_hex.is_some() && !a.artifact_sha256.contains_key("payment")).count(),
        "admission_reported":selected.iter().filter(|a|a.timely("admission_reported")).count(),
        "strict_rc":selected.iter().filter(|a|a.timely("rc_strictly_verified")).count(),
        "strict_pc":selected.iter().filter(|a|a.timely("pc_strictly_verified")).count(),
        "final":selected.iter().filter(|a|a.timely("final_verified")).count(),
        "checkpointed":selected.iter().filter(|a|a.timely("checkpoint_inclusion_verified")).count(),
        "spendable":selected.iter().filter(|a|a.timely("target_notes_spendable")).count(),
        "uncompleted_prepared":selected.iter().filter(|a|a.artifact_sha256.contains_key("payment") && !a.timely("checkpoint_inclusion_verified")).count(),
        "locally_rejected":selected.iter().filter(|a|a.outcome=="LOCAL_REJECTED").count(),
        "invalid_evidence":selected.iter().filter(|a|a.outcome=="INVALID_EVIDENCE").count(),
        "other_action_failures":selected.iter().filter(|a|a.outcome=="ACTION_FAILED").count(),
        "interrupted_unknown":selected.iter().filter(|a|a.outcome=="INTERRUPTED_UNKNOWN").count(),
        "stalled":selected.iter().filter(|a|a.outcome=="POLL_LIMIT").count(),
        "timed_out":selected.iter().filter(|a|a.outcome=="TIMED_OUT").count(),
        "no_client_attempt":selected.iter().filter(|a|!a.attempted).count(),
        "not_actually_submitted":selected.len()-submitted.len(),
        "scope":"invalid_evidence identifies rejected verification, not proof that an honest node caused it"}))
}

fn drain_census(
    actions: &[Observation],
    submitted: &BTreeSet<usize>,
    arrivals_end: u64,
) -> Result<Value> {
    require(
        !actions.is_empty() && submitted.iter().all(|i| *i > 0 && *i < actions.len()),
        "SUBMISSION_INDEX",
    )?;
    let unresolved = submitted
        .iter()
        .filter(|&&i| !actions[i].timely("checkpoint_inclusion_verified"))
        .count();
    let last = submitted
        .iter()
        .filter_map(|&i| actions[i].at("checkpoint_inclusion_verified"))
        .max();
    Ok(
        json!({"selected_backlog":"actually submitted logical payments without timely independently verified checkpoint inclusion",
        "actually_submitted":submitted.len(),"unresolved_submitted":unresolved,
        "prepared_not_submitted":actions.iter().enumerate().skip(1)
            .filter(|(i,a)|a.artifact_sha256.contains_key("payment") && !submitted.contains(i)).count(),
        "observed_drain_ns":if unresolved==0 {Some(last.map_or(0,|t|t.saturating_sub(arrivals_end)))} else {None},
        "drain_is_censored":unresolved!=0,
        "scope":"local rejections and never-submitted prepared bytes are reported separately; no wallet lock is released"}),
    )
}

fn first_submission(
    run: &Run,
    trace: &mut Trace,
    writer: &Writer,
    origin: Instant,
    index: usize,
    kind: Kind,
    prepared: &BTreeMap<usize, Vec<u8>>,
) -> Result<Value> {
    if kind == Kind::ConsensusOnly {
        return submit_prepared(
            run,
            trace,
            writer,
            origin,
            index,
            prepared.get(&index).ok_or(Failure("PREGEN_MISSING"))?,
        );
    }
    let action = &run.plan.actions[index];
    let result = command(
        run,
        trace,
        writer,
        origin,
        index,
        "send",
        &args(
            "send",
            &action.sender_config,
            Some(&action.request_file),
            None,
        )?,
    )?;
    let recorded = trace.actions[index]
        .commands
        .last()
        .ok_or(Failure("SEND_CLOCK_REQUIRED"))?;
    let submission = json!({"index":index,"started_ns":recorded["offsets_ns"]["submit_request_started"],
        "finished_ns":recorded["offsets_ns"]["submit_request_complete"],
        "admission_reported":trace.actions[index].at("admission_reported").is_some(),
        "command_succeeded":recorded["succeeded"],"code":recorded["error_code"],
        "invalid_evidence":trace.actions[index].tx_id_hex.is_none() && result.is_ok()});
    if trace.actions[index].tx_id_hex.is_none() && result.is_err() {
        trace.actions[index].outcome = "LOCAL_REJECTED";
        trace.actions[index].finished_ns = Some(ns(origin));
    }
    Ok(submission)
}

fn execute(plan_path: &Path, origin: Instant) -> Result<bool> {
    let run = Run::load(plan_path)?;
    let schedule_path = plan_path
        .parent()
        .ok_or(Failure("PLAN_PARENT"))?
        .join("load-schedule.json");
    inside(&run.plan.run_directory, &schedule_path, true)?;
    let schedule_raw = read(&schedule_path, MAX_PLAN, true)?;
    let schedule: Schedule = checked(
        serde_json::from_slice(&schedule_raw),
        "ARRIVAL_PLAN_ENCODING",
    )?;
    schedule.validate(&run.plan)?;
    let writer = Writer::new(&run.plan.output_directory)?;
    let mut trace = trace_for(&run, &schedule)?;
    writer.save(&trace)?;
    let mut wallets = BTreeSet::new();
    let mut keyrings = BTreeSet::new();
    for config in run.configs.values() {
        require(
            wallets.insert(&config.wallet_dir) && keyrings.insert(&config.keyring_dir),
            "DISTINCT_PRIVATE_WALLET_AND_KEYRING_REQUIRED",
        )?;
    }
    match experiment(
        &run,
        &schedule,
        &sha(&schedule_raw),
        &writer,
        &mut trace,
        origin,
    ) {
        Ok(result) => Ok(result),
        Err(error) => {
            trace.state = "FAIL";
            for action in &mut trace.actions {
                if matches!(action.outcome, "RUNNING" | "NOT_STARTED") {
                    action.outcome = "INTERRUPTED_UNKNOWN";
                    action.failure_code = Some(error.0);
                    // An unfinished in-process command cannot acquire a made-up
                    // completion clock merely because the outer run failed.
                }
            }
            writer.save(&trace)?;
            let load_path = writer.directory.join("load.json");
            if load_path.exists() {
                let mut load = json_file(&load_path, MAX_TRACE)?;
                load["state"] = json!("FAIL");
                load["failure_code"] = json!(error.0);
                load["failure_observed_ns"] = json!(ns(origin));
                load["counts"] = counts(&trace.actions, &load)?;
                if writer.directory.join("arrivals.jsonl").exists() {
                    match saved_arrival_census(&writer.directory, &schedule, &load) {
                        Ok(value) => load["actual_arrivals"] = value,
                        Err(census_error) => load["arrival_census_failure"] = json!(census_error.0),
                    }
                }
                let submitted = submitted_indices(&load)?;
                if let Some(end) = load["arrival_window_end_ns"].as_u64() {
                    load["drain"] = drain_census(&trace.actions, &submitted, end)?;
                }
                atomic_json(&writer.directory, "load.json", &load)?;
            }
            atomic_json(
                &writer.directory,
                "failure.json",
                &json!({"state":"FAIL","code":error.0,
                "scope":"fixed diagnostic only; incomplete actions remain unknown and pending bytes retained"}),
            )?;
            Err(error)
        }
    }
}

fn experiment(
    run: &Run,
    schedule: &Schedule,
    schedule_sha256: &str,
    writer: &Writer,
    trace: &mut Trace,
    origin: Instant,
) -> Result<bool> {
    setup(run, trace, writer, origin)?;
    check_empty_recipients(run, trace, writer, origin)?;
    let warm_started = ns(origin);
    trace.actions[0].started_ns = Some(warm_started);
    trace.actions[0].deadline_ns =
        Some(warm_started + run.plan.actions[0].deadline_seconds * 1_000_000_000);
    trace.actions[0].outcome = "RUNNING";
    if let Err(error) = perform(run, trace, writer, origin, 0) {
        indexed_failure(&mut trace.actions[0], error, ns(origin));
        return Err(error);
    }
    trace.actions[0].finished_ns = Some(ns(origin));
    writer.save(trace)?;
    let mut prepared = if schedule.kind == Kind::ConsensusOnly {
        prepare_consensus_only(run, trace, writer, origin)?
    } else {
        BTreeMap::new()
    };
    let spacing = schedule.arrival_interval_ms * 1_000_000;
    let arrivals_start = ns(origin)
        .checked_add(100_000_000)
        .ok_or(Failure("CLOCK_BOUND"))?;
    let arrivals_end = arrivals_start
        .checked_add(schedule.measured_actions as u64 * spacing)
        .ok_or(Failure("CLOCK_BOUND"))?;
    let drain_deadline = arrivals_end
        .checked_add(schedule.drain_seconds * 1_000_000_000)
        .ok_or(Failure("CLOCK_BOUND"))?;
    for action in &mut trace.actions[1..] {
        action.deadline_ns = Some(drain_deadline);
    }
    trace.state = "RUNNING";
    writer.save(trace)?;
    let mut load = json!({"schema":"cec-finite-arrival-events-v1","state":"RUNNING","kind":schedule.kind,
        "run_id":run.plan.run_id,"schedule_sha256":schedule_sha256,"arrival_start_ns":arrivals_start,
        "arrival_window_end_ns":arrivals_end,"drain_deadline_ns":drain_deadline,
        "arrivals":[],"submissions":[],"backlog_observations":[],"retry_submissions":[],
        "limitations":["Finite arrival window, not a claim of sustained saturation.",
            "The scheduled window does not guarantee timely enqueue; actual offer and enqueue brackets remain in arrivals.jsonl.",
            "Only one proving/submission client; offered work can queue before transaction generation.",
            "Native recipient and witness observations happen after submission processing and include that delay.",
            "All uncompleted operations retain exact wallet bytes and locks; no timeout unlock."]});
    atomic_json(&writer.directory, "load.json", &load)?;
    let log = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(writer.directory.join("arrivals.jsonl")),
        "ARRIVAL_LOG_IO",
    )?;
    let (sender, receiver) = mpsc::sync_channel(schedule.measured_actions);
    let count = schedule.measured_actions;
    let scheduler =
        thread::spawn(move || offer_arrivals(log, sender, origin, arrivals_start, count, spacing));
    // No finality/recipient wait in this client loop. The independent scheduler
    // continues placing work while the unchanged CLI scans and proves.
    let processing = (|| -> Result<()> {
        while let Ok(arrival) = receiver.recv() {
            let index = arrival.index;
            require(index > 0 && index < run.plan.actions.len(), "ARRIVAL_INDEX")?;
            trace.actions[index].started_ns = Some(arrival.offered_ns);
            trace.actions[index].outcome = "RUNNING";
            let dequeued = ns(origin);
            load["arrivals"]
                .as_array_mut()
                .ok_or(Failure("LOAD_SCHEMA"))?
                .push(json!({"arrival":arrival,"dequeued_ns":dequeued}));
            if dequeued >= drain_deadline {
                trace.actions[index].outcome = "NOT_DISPATCHED_BEFORE_DEADLINE";
                trace.actions[index].finished_ns = Some(dequeued);
                writer.save(trace)?;
                continue;
            }
            let submission =
                match first_submission(run, trace, writer, origin, index, schedule.kind, &prepared)
                {
                    Ok(event) => event,
                    Err(Failure("OBSERVATION_DEADLINE")) => {
                        dispatch_cutoff(&mut trace.actions[index], index, ns(origin))
                    }
                    Err(error) => {
                        indexed_failure(&mut trace.actions[index], error, ns(origin));
                        writer.save(trace)?;
                        return Err(error);
                    }
                };
            let validation = validate_submission(&submission);
            load["submissions"]
                .as_array_mut()
                .ok_or(Failure("LOAD_SCHEMA"))?
                .push(submission);
            atomic_json(&writer.directory, "load.json", &load)?;
            if let Err(error) = validation {
                indexed_failure(&mut trace.actions[index], error, ns(origin));
                writer.save(trace)?;
                return Err(error);
            }
            // Persist the completed HTTP observation before validating the
            // separate durable readback. A failed wallet read must not erase
            // an already observed request or its unresolved network backlog.
            if schedule.kind == Kind::RealWallet
                && let Some(encoded) = &trace.actions[index].tx_id_hex
            {
                let retention = ident(encoded).and_then(|tx| retain_payment(run, trace, index, tx));
                match retention {
                    Ok(original) => {
                        prepared.insert(index, original);
                    }
                    Err(error) => {
                        indexed_failure(&mut trace.actions[index], error, ns(origin));
                        writer.save(trace)?;
                        return Err(error);
                    }
                }
            }
            let offered = ((ns(origin).saturating_sub(arrivals_start) / spacing) + 1)
                .min(schedule.measured_actions as u64);
            let dequeued_count = load["arrivals"].as_array().map(Vec::len);
            load["backlog_observations"].as_array_mut().ok_or(Failure("LOAD_SCHEMA"))?.push(json!({"observed_ns":ns(origin),
                "scheduled_arrivals_due":offered,"client_dequeued":dequeued_count,
                "scope":"scheduled-due minus dequeued is planned client demand backlog; actual offers in arrivals.jsonl"}));
            atomic_json(&writer.directory, "load.json", &load)?;
        }
        Ok(())
    })();
    drop(receiver);
    let scheduled = checked(scheduler.join(), "ARRIVAL_THREAD_FAILED").and_then(|r| r);
    load["scheduler_outcome"] = json!({"completed":scheduled.is_ok(),
        "failure_code":scheduled.as_ref().err().map(|e|e.0)});
    let census = saved_arrival_census(&writer.directory, schedule, &load);
    if let Ok(value) = &census {
        load["actual_arrivals"] = value.clone();
    }
    let saved = atomic_json(&writer.directory, "load.json", &load);
    // Shutdown can disconnect the queue after an indexed validation failure.
    // Preserve that primary cause instead of reporting only CLIENT_STOPPED.
    processing?;
    scheduled?;
    saved?;
    require(census?["complete"] == true, "ARRIVAL_END_INCOMPLETE")?;
    let submission_phase_end = ns(origin);
    load["submission_processing_end_ns"] = json!(submission_phase_end);
    // Retries use the same retained bytes. Retry counts/rejections are separate
    // from first attempts and cannot turn an admission response into finality.
    for round in 0..schedule.retry_rounds {
        for (&index, original) in &prepared {
            if trace.actions[index].at("admission_reported").is_none()
                && ns(origin) < drain_deadline
            {
                let event = match submit_prepared(run, trace, writer, origin, index, original) {
                    Ok(event) => event,
                    Err(Failure("OBSERVATION_DEADLINE")) => {
                        dispatch_cutoff(&mut trace.actions[index], index, ns(origin))
                    }
                    Err(error) => {
                        indexed_failure(&mut trace.actions[index], error, ns(origin));
                        writer.save(trace)?;
                        return Err(error);
                    }
                };
                if event["started_ns"].is_u64() {
                    trace.actions[index].exact_retries += 1;
                }
                let validation = validate_submission(&event);
                load["retry_submissions"]
                    .as_array_mut()
                    .ok_or(Failure("LOAD_SCHEMA"))?
                    .push(json!({"round":round,"submission":event}));
                atomic_json(&writer.directory, "load.json", &load)?;
                if let Err(error) = validation {
                    indexed_failure(&mut trace.actions[index], error, ns(origin));
                    writer.save(trace)?;
                    return Err(error);
                }
            }
        }
        atomic_json(&writer.directory, "load.json", &load)?;
        if ns(origin) < drain_deadline {
            thread::sleep(Duration::from_millis(run.plan.poll_interval_ms));
        }
    }
    let submitted = submitted_indices(&load)?;
    for &index in prepared.keys() {
        if !submitted.contains(&index) {
            trace.actions[index].outcome = "PREPARED_NOT_SUBMITTED";
            trace.actions[index].finished_ns = Some(ns(origin));
        }
    }
    while ns(origin) < drain_deadline {
        let mut pending = 0usize;
        for (&index, original) in &prepared {
            if !submitted.contains(&index) {
                continue;
            }
            if trace.actions[index].outcome == "PASS" {
                continue;
            }
            if ns(origin) >= drain_deadline {
                break;
            }
            pending += 1;
            if trace.actions[index].poll_count >= run.plan.max_polls_per_action {
                continue;
            }
            match observe_once(
                run,
                trace,
                writer,
                origin,
                index,
                &cec_crypto::transaction_id(original),
                original,
            ) {
                Ok(true) => {
                    trace.actions[index].finished_ns = Some(ns(origin));
                }
                Ok(false) => {}
                Err(Failure("OBSERVATION_DEADLINE")) => {
                    trace.actions[index].outcome = "TIMED_OUT";
                    trace.actions[index].finished_ns = Some(ns(origin));
                }
                Err(error) => {
                    indexed_failure(&mut trace.actions[index], error, ns(origin));
                    writer.save(trace)?;
                    return Err(error);
                }
            }
        }
        load["backlog_observations"].as_array_mut().ok_or(Failure("LOAD_SCHEMA"))?.push(json!({"observed_ns":ns(origin),
            "prepared_without_verified_completion":trace.actions.iter().skip(1).filter(|a|a.tx_id_hex.is_some() && a.outcome!="PASS").count(),
            "scope":"client independently observed final/checkpoint/spendable completion backlog"}));
        atomic_json(&writer.directory, "load.json", &load)?;
        if pending == 0
            || trace.actions[1..]
                .iter()
                .all(|a| a.outcome == "PASS" || a.tx_id_hex.is_none())
        {
            break;
        }
        let remaining = drain_deadline.saturating_sub(ns(origin));
        if remaining == 0 {
            break;
        }
        thread::sleep(Duration::from_nanos(
            remaining.min(run.plan.poll_interval_ms * 1_000_000),
        ));
    }
    let finished = ns(origin);
    for action in &mut trace.actions[1..] {
        if action.outcome == "RUNNING" {
            action.outcome = if action.poll_count >= run.plan.max_polls_per_action {
                "POLL_LIMIT"
            } else {
                "TIMED_OUT"
            };
            action.finished_ns = Some(finished);
        }
    }
    let all_complete = trace.actions[1..].iter().all(|a| a.outcome == "PASS");
    load["state"] = json!("OBSERVATION_COMPLETE");
    load["finished_ns"] = json!(finished);
    load["all_measured_complete"] = json!(all_complete);
    load["drain"] = drain_census(&trace.actions, &submitted, arrivals_end)?;
    load["counts"] = counts(&trace.actions, &load)?;
    // PASS here means the finite observation completed with verified evidence;
    // individual censored/rejected outcomes remain visible, never all-success.
    trace.state = "PASS";
    trace.summary = Some(
        json!({"scope":"finite arrival experiment; see load.json counts and censoring; no closed-loop throughput formula"}),
    );
    writer.save(trace)?;
    atomic_json(&writer.directory, "load.json", &load)?;
    Ok(true)
}

pub(super) fn main_entry() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("LOAD_DRIVER_PANIC_REDACTED")));
    // Bound the direct library pre-generation path before genesis verification
    // can initialize Rayon. CLI operations also enforce their pinned config.
    if rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build_global()
        .is_err()
    {
        eprintln!("LOAD_PROOF_POOL_INITIALIZATION_FAILED");
        return ExitCode::FAILURE;
    }
    let values = std::env::args_os().skip(1).collect::<Vec<_>>();
    if values.len() != 2 || values[0] != "--plan" {
        eprintln!("LOAD_PRIVATE_PLAN_REQUIRED");
        return ExitCode::FAILURE;
    }
    match execute(Path::new(&values[1]), Instant::now()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(_) => {
            eprintln!("LOAD_DRIVER_FAILED_PRIVATE_DETAILS_SUPPRESSED");
            ExitCode::FAILURE
        }
    }
}
