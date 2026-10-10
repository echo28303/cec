//! Exactly two ordinary payments, through the maintained actor and client.
//! All private DATA projections stay in the prospective owner-only output.
use super::*;
use cec_wallet::runtime_daemon::{CommandInspection, InventoryInspection, RuntimeReport};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PilotPlan {
    schema: String,
    run_directory: PathBuf,
    run_id: String,
    run_manifest_sha256: String,
    output_directory: PathBuf,
    configurations: [PathBuf; 3],
    before_signed_height: u64,
    before_signed_capture: PathBuf,
    funding_origin_hex: String,
    funding_value_atomic: u64,
    amounts_atomic: [u64; 2],
    changes_atomic: [u64; 2],
    fee_atomic: u64,
    admission_seconds: u64,
    action_seconds: u64,
}
fn shape(p: &PilotPlan) -> Result<()> {
    need(
        p.schema == "cec-llwr-two-payment-runtime-plan-v1"
            && p.run_id.len() == 32
            && p.run_manifest_sha256.len() == 64
            && p.funding_origin_hex.len() == 64
            && p.before_signed_height > 0
            && p.action_seconds == 300
            && p.admission_seconds == 600
            && p.fee_atomic == 1
            && p.amounts_atomic.iter().all(|v| *v > 0)
            && p.changes_atomic[1] == 0
            && u128::from(p.funding_value_atomic)
                == u128::from(p.amounts_atomic[0])
                    + u128::from(p.changes_atomic[0])
                    + u128::from(p.fee_atomic)
            && u128::from(p.amounts_atomic[0])
                == u128::from(p.amounts_atomic[1]) + u128::from(p.fee_atomic)
            && p.configurations.iter().collect::<BTreeSet<_>>().len() == 3,
        "TWO_PAYMENT_PLAN_SCOPE",
    )
}
fn counter_next(mut value: [u8; 11]) -> Result<[u8; 11]> {
    for b in &mut value {
        let (next, carry) = b.overflowing_add(1);
        *b = next;
        if !carry {
            return Ok(value);
        }
    }
    Err(Failure("COUNTER_EXHAUSTED"))
}
pub(super) fn inventory(
    env: &RuntimeEnvironment,
    slot: &Slot,
    path: &Path,
    deadline: Instant,
) -> Result<InventoryInspection> {
    let result = checked(
        env.inspect_inventory(&slot.config, deadline),
        "AUTHENTICATED_INVENTORY",
    )?;
    write_new(
        path,
        &checked(serde_json::to_value(&result), "INVENTORY_ENCODING")?,
    )?;
    Ok(result)
}
pub(super) fn inspect(
    env: &RuntimeEnvironment,
    slot: &Slot,
    command: &str,
    path: &Path,
    deadline: Instant,
) -> Result<CommandInspection> {
    let local = checked(hex::decode(command), "COMMAND_ID")?;
    let local = checked(local.try_into(), "COMMAND_ID")?;
    let value = checked(
        env.inspect_command(&slot.config, local, deadline),
        "AUTHENTICATED_COMMAND",
    )?;
    write_new(
        path,
        &checked(serde_json::to_value(&value), "INSPECTION_ENCODING")?,
    )?;
    Ok(value)
}
fn stop(mut session: Session, stage: &str) -> Result<RuntimeReport> {
    event(
        &session.log,
        session.index,
        &format!("{stage}_started"),
        json!({"slot":session.slot.index}),
    )?;
    session.snapshot()?;
    let stats = checked(
        session
            .handle
            .take()
            .ok_or(Failure("RUNTIME_CLOSED"))?
            .shutdown(),
        "CLEAN_STOP_UNKNOWN",
    )?;
    event(
        &session.log,
        session.index,
        &format!("{stage}_complete"),
        json!({"slot":session.slot.index,"actor":stats}),
    )?;
    Ok(stats)
}
fn synchronized(session: &Session, height: u64, deadline: Instant) -> Result<()> {
    loop {
        need(Instant::now() < deadline, "INITIAL_AUTHENTICATION_DEADLINE")?;
        let status = checked(session.client()?.status_details(), "INITIAL_STATUS_UNKNOWN")?;
        need(
            !status.seed_only_guard && !status.contradiction_guard && !status.policy_enabled,
            "ORIGINAL_AUTHORITY_GUARDED",
        )?;
        if status.verified_height >= height && status.private_scan_height == status.verified_height
        {
            need(
                status.pending_commands == 0 && status.active_recovery_roots == 0,
                "UNRELATED_PENDING_WORK",
            )?;
            event(
                &session.log,
                usize::MAX,
                "original_wallet_synchronized",
                json!({"slot":session.slot.index,"status":status}),
            )?;
            return Ok(());
        }
        thread::sleep(Duration::from_millis(200));
    }
}
fn new_receiver(session: &Session, deadline: Instant) -> Result<String> {
    let client = session.client()?;
    let retained = checked(client.receive(), "RECEIVE_RETAIN")?;
    let reply = checked(client.deliver_once(&retained), "RECEIVE_UNKNOWN")?;
    need(
        !matches!(reply.status, ResponseStatus::Refused),
        "RECEIVE_REFUSED",
    )?;
    event(
        &session.log,
        usize::MAX,
        "receiver_assignment_requested",
        json!({"slot":session.slot.index,
        "original_request":retained.local_request_id(),"command_id":retained.command_id()}),
    )?;
    loop {
        need(Instant::now() < deadline, "RECEIVE_DEADLINE_UNKNOWN")?;
        if let Ok(address) = client.receive_address(&retained) {
            return Ok(address);
        }
        thread::sleep(Duration::from_millis(100));
    }
}
fn eligible(n: &cec_wallet::runtime_daemon::OwnedNoteInspection) -> bool {
    n.value_atomic > 0 && n.spent_by_hex.is_none() && !n.reserved && !n.sealed && n.witness_verified
}
fn clean_inventory(i: &InventoryInspection) -> Result<()> {
    need(
        i.active_ordinary == 0
            && i.active_recovery == 0
            && i.fee_atomic == 1
            && i.private_scan_height == i.verified_height
            && i.unspent_lock_count == 0
            && i.notes.iter().all(|n| {
                n.value_atomic == 0
                    || n.spent_by_hex.is_some()
                    || !n.reserved && !n.sealed && n.witness_verified
            }),
        "SELECTED_WALLET_OBLIGATIONS",
    )
}
pub(super) fn same_command(a: &CommandInspection, b: &CommandInspection) -> bool {
    a.command_id == b.command_id
        && a.kind == b.kind
        && a.payload_sha256 == b.payload_sha256
        && a.outbox_sha256 == b.outbox_sha256
        && a.transaction_id_hex == b.transaction_id_hex
        && a.input_origins_hex == b.input_origins_hex
        && a.input_nullifiers_hex == b.input_nullifiers_hex
        && a.internal_counter_digest == b.internal_counter_digest
        && a.external_counter_digest == b.external_counter_digest
        && a.owned_input_value_atomic == b.owned_input_value_atomic
        && a.payment_amount_atomic == b.payment_amount_atomic
        && a.change_amount_atomic == b.change_amount_atomic
        && a.fee_atomic == b.fee_atomic
}
fn held_inspection(
    i: &CommandInspection,
    p: &PilotPlan,
    index: usize,
    tx: &str,
    origin: &str,
) -> Result<()> {
    need(
        i.coherent
            && i.kind == "prepare"
            && i.transaction_id_hex.as_deref() == Some(tx)
            && i.owned_input_count == 1
            && i.reservation_owned_count == 1
            && i.authenticated_spent_count == 0
            && i.input_origins_hex == [origin]
            && i.payment_amount_atomic == Some(p.amounts_atomic[index])
            && i.change_amount_atomic == Some(p.changes_atomic[index])
            && i.fee_atomic == Some(p.fee_atomic),
        "HELD_FINANCIAL_LINEAGE",
    )
}
fn prepare_held(
    session: &Session,
    address: &str,
    amount: u64,
    deadline: Instant,
    index: usize,
    retry: bool,
) -> Result<(Preparation, String, String)> {
    let client = session.client()?;
    let retained = checked(
        client.prepare_send(address.to_owned(), amount),
        "PREPARE_RETAIN",
    )?;
    let command = retained
        .command_id()
        .ok_or(Failure("COMMAND_ID"))?
        .to_owned();
    let before = read(
        &checked(client.request_file(&retained), "REQUEST_PATH")?,
        65536,
    )?;
    event(
        &session.log,
        index,
        "prepare_started",
        json!({"command_id":command,"local_request_id":retained.local_request_id(),
        "request_sha256":retained.request_sha256_hex()}),
    )?;
    let reply = checked(client.deliver_once(&retained), "PREPARE_UNKNOWN")?;
    need(
        !matches!(reply.status, ResponseStatus::Refused),
        "PREPARE_REFUSED",
    )?;
    let tx = progress(&client, &command, deadline, true, &session.log, index)?;
    event(&session.log, index, "durable_held", json!({"tx_id_hex":tx}))?;
    if retry {
        event(
            &session.log,
            index,
            "deliberate_exact_retry_started",
            Value::Null,
        )?;
        let repeated = checked(
            client.retain(TypedRuntimeCommand::Prepare {
                command_id: command.clone(),
                address: address.to_owned(),
                amount,
            }),
            "EXACT_RETRY_RETAIN",
        )?;
        need(
            repeated.command_id() == retained.command_id()
                && repeated.request_sha256_hex() == retained.request_sha256_hex(),
            "EXACT_RETRY_CHANGED",
        )?;
        let reply = checked(client.deliver_once(&repeated), "EXACT_RETRY_UNKNOWN")?;
        need(
            reply.status == ResponseStatus::Observed
                && reply.command_progress == Some(CommandProgress::ProvedHeld),
            "EXACT_RETRY_NOT_HELD",
        )?;
        let query = checked(client.query_original(&repeated), "EXACT_RETRY_QUERY")?;
        need(
            query.transaction_id_hex.as_deref() == Some(&tx)
                && query.command_progress == Some(CommandProgress::ProvedHeld)
                && before
                    == read(
                        &checked(client.request_file(&retained), "REQUEST_PATH")?,
                        65536,
                    )?,
            "EXACT_RETRY_IDENTITY",
        )?;
        event(
            &session.log,
            index,
            "deliberate_exact_retry_complete",
            json!({"same_command_request_transaction":true}),
        )?;
    }
    session.snapshot()?;
    Ok((
        Preparation {
            local_request_id: retained.local_request_id().into(),
            command_id: command,
            request_sha256: Some(retained.request_sha256_hex().into()),
            closed_anchor: None,
        },
        tx,
        retained.request_sha256_hex().into(),
    ))
}
fn expected_receiver(
    i: &InventoryInspection,
    tx: &str,
    address: &str,
    amount: u64,
    network: &[u8; 32],
) -> Result<()> {
    let request = checked(
        cec_wallet::PaymentRequest::from_address(address, network, amount),
        "RECIPIENT_EXPECTATION",
    )?;
    let notes: Vec<_> = i
        .notes
        .iter()
        .filter(|n| n.origin_hex == tx && eligible(n))
        .collect();
    need(
        notes.len() == 1
            && notes[0].value_atomic == amount
            && notes[0].recipient_hex == hex::encode(request.receiver().to_raw_address_bytes()),
        "INDEPENDENT_RECIPIENT_VALUE_OWNERSHIP",
    )
}

pub(super) fn run(args: &[std::ffi::OsString]) -> Result<bool> {
    need(
        args.len() == 4 && args[0] == "--pilot-plan" && args[2] == "--socket-root",
        "PILOT_ARGUMENTS",
    )?;
    let path = PathBuf::from(&args[1]);
    let sockets = PathBuf::from(&args[3]);
    private(&sockets, true)?;
    need(
        sockets.is_absolute()
            && checked(sockets.canonicalize(), "SOCKET_ROOT")? == sockets
            && sockets.as_os_str().as_encoded_bytes().len() < 80,
        "SHORT_SOCKET_ROOT_REQUIRED",
    )?;
    let raw = read(&path, MAX_PLAN)?;
    let p: PilotPlan = checked(serde_json::from_slice(&raw), "PILOT_PLAN_ENCODING")?;
    shape(&p)?;
    inside(&p.run_directory, &path)?;
    let manifest_path = p.run_directory.join("manifest.json");
    let manifest_raw = read(&manifest_path, MAX_PLAN)?;
    need(
        hash(&manifest_raw) == p.run_manifest_sha256,
        "MANIFEST_CHANGED",
    )?;
    let manifest: Value = checked(serde_json::from_slice(&manifest_raw), "MANIFEST_ENCODING")?;
    need(
        manifest["run_id"] == p.run_id
            && manifest["mode"] == "cec"
            && manifest["validators"]
                .as_array()
                .is_some_and(|v| v.len() == 9)
            && manifest["resources"]["checkpoint_interval_ms"] == 15000,
        "PILOT_N9_BINDING",
    )?;
    let descriptor = read(
        &p.run_directory.join("engine-genesis.json"),
        48 * 1024 * 1024,
    )?;
    let genesis: Value = checked(serde_json::from_slice(&descriptor), "GENESIS_ENCODING")?;
    let descriptor = checked(
        hex::decode(
            genesis["app_state"]["network_descriptor_hex"]
                .as_str()
                .ok_or(Failure("DESCRIPTOR"))?,
        ),
        "DESCRIPTOR",
    )?;
    let descriptor = checked(
        cec_ledger::NetworkDescriptor::parse(&descriptor),
        "DESCRIPTOR",
    )?;
    need(
        !descriptor.recovery_v2_enabled() && descriptor.fee() == p.fee_atomic,
        "ORDINARY_V0_SCOPE",
    )?;
    let template = Plan {
        timing_policy: None,
        schema: String::new(),
        run_directory: p.run_directory.clone(),
        run_id: p.run_id.clone(),
        run_manifest_sha256: p.run_manifest_sha256.clone(),
        output_directory: p.output_directory.clone(),
        poll_interval_ms: 1000,
        max_polls_per_action: 300,
        artifact_timeout_ms: 2000,
        max_exact_retries: 0,
        drain_seconds: None,
        serial_completion_seconds: None,
        initializer_proof_threads: None,
        actions: vec![],
    };
    let mut wallets = BTreeSet::new();
    let mut keyrings = BTreeSet::new();
    for config in &p.configurations {
        let (wallet, keyring) = validate_config(config, &template, &manifest)?;
        need(
            wallets.insert(wallet) && keyrings.insert(keyring),
            "ALIASED_WALLETS",
        )?;
    }
    need(
        p.before_signed_capture
            == p.output_directory
                .parent()
                .ok_or(Failure("OUTPUT_PARENT"))?
                .join("before-signed.json"),
        "BEFORE_CAPTURE_SCOPE",
    )?;
    let before_capture: Value = checked(
        serde_json::from_slice(&read(&p.before_signed_capture, MAX_PLAN)?),
        "BEFORE_CAPTURE_ENCODING",
    )?;
    let before_height = before_capture["height"]
        .as_u64()
        .ok_or(Failure("BEFORE_CAPTURE_HEIGHT"))?;
    need(
        before_capture["status"] == "PASS"
            && before_capture["validators"] == 9
            && before_height >= p.before_signed_height,
        "BEFORE_CAPTURE_TARGET",
    )?;
    inside(
        &p.run_directory,
        p.output_directory
            .parent()
            .ok_or(Failure("OUTPUT_PARENT"))?,
    )?;
    need(
        p.output_directory
            .starts_with(p.run_directory.join("evidence")),
        "OUTPUT_SCOPE",
    )?;
    make_dir(&p.output_directory)?;
    make_dir(&p.output_directory.join("reports"))?;
    make_dir(&p.output_directory.join("clients"))?;
    let slots: Vec<_> = p
        .configurations
        .iter()
        .enumerate()
        .map(|(index, config)| {
            let state = p.output_directory.join("clients").join(index.to_string());
            make_dir(&state)?;
            Ok(Slot {
                index,
                config: config.clone(),
                socket: sockets.join(format!("p{index}.sock")),
                client_state: state,
            })
        })
        .collect::<Result<_>>()?;
    let journal = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(p.output_directory.join("events.jsonl")),
        "JOURNAL_IO",
    )?;
    let origin = Instant::now();
    let log = Arc::new(Mutex::new(Evidence {execution_end:None,safety_deadline:None,directory:p.output_directory.clone(),journal,
        rows:(0..2).map(|index|json!({"index":index,"sample":"measured","status":"NOT_RUN","offsets_ns":{},"offset_intervals_ns":{},"query_counts":{},"recipient_query_error_counts":{},"tx_id_hex":null,"spendable":false})).collect(),
        failed:false,report_sequence:0,report_refs:vec![],capacity_observation:json!({}),origin,poll:PollBudget {interval:Duration::from_secs(1),max:300},resumes:BTreeMap::new()}));
    let admission_deadline = origin + Duration::from_secs(p.admission_seconds);
    let mut active = BTreeMap::new();
    let mut cleanup_errors = Vec::new();
    let result = (|| -> Result<()> {
        event(&log, usize::MAX, "environment_load_started", Value::Null)?;
        let trace = Trace::new(origin);
        let env = checked(
            RuntimeEnvironment::load_until_observed(
                &slots[0].config,
                admission_deadline,
                Some(&trace),
            ),
            "ENVIRONMENT_LOAD",
        )?;
        event(
            &log,
            usize::MAX,
            "environment_load_complete",
            json!({"trace":trace.snapshot()}),
        )?;
        let mut addresses = BTreeMap::new();
        let mut baseline = Vec::new();
        for (index, slot) in slots.iter().enumerate() {
            active.insert(
                index,
                Session::open(&env, slot, usize::MAX, &log, admission_deadline)?,
            );
            synchronized(&active[&index], before_height, admission_deadline)?;
            stop(
                active.remove(&index).ok_or(Failure("SESSION_MISSING"))?,
                "initial_authentication_stop",
            )?;
            let before = inventory(
                &env,
                slot,
                &p.output_directory.join(format!("initial-{index}.json")),
                admission_deadline,
            )?;
            clean_inventory(&before)?;
            if index == 0 {
                let notes: Vec<_> = before.notes.iter().filter(|n| eligible(n)).collect();
                need(
                    notes.len() == 1
                        && notes[0].origin_hex == p.funding_origin_hex
                        && notes[0].value_atomic == p.funding_value_atomic,
                    "FUNDING_AUTHORITY_MISMATCH",
                )?;
            } else {
                need(!before.notes.iter().any(eligible), "RECIPIENT_NOT_EMPTY")?;
                active.insert(
                    index,
                    Session::open(&env, slot, usize::MAX, &log, admission_deadline)?,
                );
                let address = new_receiver(&active[&index], admission_deadline)?;
                addresses.insert(index, address);
                stop(
                    active.remove(&index).ok_or(Failure("SESSION_MISSING"))?,
                    "receiver_assignment_stop",
                )?;
            }
            let current = inventory(
                &env,
                slot,
                &p.output_directory.join(format!("baseline-{index}.json")),
                admission_deadline,
            )?;
            need(
                current.next_change == before.next_change
                    && current.next_receiver
                        == if index == 0 {
                            before.next_receiver
                        } else {
                            counter_next(before.next_receiver)?
                        },
                "RECEIVER_COUNTER_BEHAVIOR",
            )?;
            baseline.push(current);
        }
        write_new(
            &p.output_directory.join("requests.json"),
            &json!({"P1":{"address":addresses[&1],"amount":p.amounts_atomic[0]},"P2":{"address":addresses[&2],"amount":p.amounts_atomic[1]}}),
        )?;
        event(
            &log,
            usize::MAX,
            "financial_preconditions_authenticated",
            json!({"selected_original_authority":true,"no_unrelated_pending":true,"fee_and_note_shape":true}),
        )?;
        let mut prior_tx = p.funding_origin_hex.clone();
        let mut predecessor_nf = baseline[0]
            .notes
            .iter()
            .find(|n| eligible(n))
            .ok_or(Failure("FUNDING_NOTE"))?
            .nullifier_hex
            .clone();
        for index in 0..2 {
            let started = Instant::now();
            let deadline = started + Duration::from_secs(p.action_seconds);
            user_action(&log, index, started, Value::Null)?;
            event(
                &log,
                index,
                "effective_action_deadline",
                json!({"deadline_ns":u64::try_from(deadline.duration_since(origin).as_nanos()).unwrap_or(u64::MAX)}),
            )?;
            let sender = index;
            let recipient = index + 1;
            active.insert(
                sender,
                Session::open(&env, &slots[sender], index, &log, deadline)?,
            );
            active.insert(
                recipient,
                Session::open(&env, &slots[recipient], index, &log, deadline)?,
            );
            let (held, tx, request_sha) = prepare_held(
                &active[&sender],
                &addresses[&recipient],
                p.amounts_atomic[index],
                deadline,
                index,
                index == 0,
            )?;
            let stats = stop(
                active.remove(&sender).ok_or(Failure("SESSION_MISSING"))?,
                "held_clean_stop",
            )?;
            need(
                stats.proof_jobs_started == 1 && stats.worker_failures == 0,
                "ONE_GENUINE_PROOF_REQUIRED",
            )?;
            let held_proof = inspect(
                &env,
                &slots[sender],
                &held.command_id,
                &p.output_directory.join(format!("held-{index}.json")),
                deadline,
            )?;
            held_inspection(&held_proof, &p, index, &tx, &prior_tx)?;
            need(
                held_proof.input_nullifiers_hex == [predecessor_nf.clone()],
                "EXACT_PREDECESSOR_NULLIFIER",
            )?;
            let held_inventory = inventory(
                &env,
                &slots[sender],
                &p.output_directory
                    .join(format!("held-inventory-{index}.json")),
                deadline,
            )?;
            need(
                held_inventory.next_receiver == baseline[sender].next_receiver
                    && held_inventory.next_change
                        == if p.changes_atomic[index] > 0 {
                            counter_next(baseline[sender].next_change)?
                        } else {
                            baseline[sender].next_change
                        },
                "PREPARE_COUNTER_BEHAVIOR",
            )?;
            event(&log, index, "clean_reopen_started", Value::Null)?;
            active.insert(
                sender,
                Session::open(&env, &slots[sender], index, &log, deadline)?,
            );
            let client = active[&sender].client()?;
            let original = checked(
                client.load(&held.local_request_id),
                "ORIGINAL_REQUEST_REOPEN",
            )?;
            need(
                original.command_id() == Some(held.command_id.as_str())
                    && original.request_sha256_hex() == request_sha,
                "REOPEN_ORIGINAL_REQUEST_BYTES",
            )?;
            let query = checked(client.query_original(&original), "ORIGINAL_HELD_QUERY")?;
            need(
                query.command_progress == Some(CommandProgress::ProvedHeld)
                    && query.transaction_id_hex.as_deref() == Some(&tx),
                "REOPEN_HELD_IDENTITY",
            )?;
            event(
                &log,
                index,
                "clean_reopen_complete",
                json!({"same_original_command_transaction":true}),
            )?;
            let action = Action {
                sample: Sample::Measured,
                sender_config: slots[sender].config.clone(),
                recipient_config: slots[recipient].config.clone(),
                request_file: PathBuf::new(),
                deadline_seconds: 300,
                depends_on: (index == 1).then_some(0),
            };
            event(&log, index, "release_started", Value::Null)?;
            let released = issue(
                &active[&sender],
                &action,
                index,
                Some(&held),
                &log,
                0,
                deadline,
            )?;
            need(released == tx, "RELEASE_IDENTITY")?;
            event(&log, index, "authenticated_sender_final", Value::Null)?;
            await_recipient(&active[&recipient], &tx, deadline, &log, index)?;
            let stats = stop(
                active.remove(&sender).ok_or(Failure("SESSION_MISSING"))?,
                "completed_sender_stop",
            )?;
            need(
                stats.proof_jobs_started == 0 && stats.worker_failures == 0,
                "REOPEN_NEW_PROOF_OR_WORKER_FAILURE",
            )?;
            stop(
                active
                    .remove(&recipient)
                    .ok_or(Failure("SESSION_MISSING"))?,
                "independent_recipient_stop",
            )?;
            let after = inspect(
                &env,
                &slots[sender],
                &held.command_id,
                &p.output_directory
                    .join(format!("completed-command-{index}.json")),
                deadline,
            )?;
            need(
                same_command(&held_proof, &after)
                    && after.authenticated_spent_count == 1
                    && after.input_spenders_hex == [Some(tx.clone())],
                "FINAL_SAME_FINANCIAL_COMMAND",
            )?;
            let recipient_inventory = inventory(
                &env,
                &slots[recipient],
                &p.output_directory.join(format!("recipient-{index}.json")),
                deadline,
            )?;
            expected_receiver(
                &recipient_inventory,
                &tx,
                &addresses[&recipient],
                p.amounts_atomic[index],
                &descriptor.network_id(),
            )?;
            predecessor_nf = recipient_inventory
                .notes
                .iter()
                .find(|n| n.origin_hex == tx && eligible(n))
                .ok_or(Failure("ACTUAL_RECEIVED_NOTE"))?
                .nullifier_hex
                .clone();
            need(
                Instant::now() < deadline,
                "RECIPIENT_VALUE_VERIFICATION_AFTER_DEADLINE",
            )?;
            event(
                &log,
                index,
                "durable_recipient_value_spendability_verified",
                json!({"value_and_receiver":true,"height":recipient_inventory.verified_height}),
            )?;
            checked(log.lock(), "JOURNAL_LOCK")?.rows[index]["finished_ns"] = json!(ns(origin));
            mark_finished(&log, index)?;
            prior_tx = tx;
        }
        for (index, slot) in slots.iter().enumerate() {
            inventory(
                &env,
                slot,
                &p.output_directory
                    .join(format!("final-wallet-{index}.json")),
                Instant::now() + Duration::from_secs(30),
            )?;
        }
        Ok(())
    })();
    for (_, session) in active {
        if stop(session, "failure_cleanup_stop").is_err() {
            cleanup_errors.push("RUNTIME_CLEAN_STOP_FAILED");
        }
    }
    if let Err(error) = result {
        event(&log, usize::MAX, "pilot_failure", json!(error.0))?;
    }
    let mut state = checked(log.lock(), "JOURNAL_LOCK")?;
    if result.is_err() {
        for row in &mut state.rows {
            if row["status"] == "NOT_RUN" {
                row["status"] = json!("NOT_REACHED");
            } else if row["status"] != "PASS" {
                row["status"] = json!("UNKNOWN");
            }
        }
    }
    let pass = result.is_ok()
        && cleanup_errors.is_empty()
        && state.rows.iter().all(|r| r["status"] == "PASS");
    let value = json!({"schema":"cec-llwr-two-payment-runtime-result-v1","status":if pass{"PASS"}else{"FAIL"},
        "plan_sha256":hash(&raw),"manifest_sha256":p.run_manifest_sha256,"observations":state.rows,"reports":state.report_refs,
        "failure_code":result.err().map(|e|e.0),"cleanup_errors":cleanup_errors,"planned":2,"finished_ns":ns(origin),
        "clock":"one_driver_Instant_origin; backend_origins_are_bounded_intervals","no_latency_tail_or_scaling_claim":true});
    checked(state.journal.sync_all(), "JOURNAL_IO")?;
    write_new(&p.output_directory.join("trace.json"), &value)?;
    Ok(pass)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan() -> PilotPlan {
        PilotPlan {
            schema: "cec-llwr-two-payment-runtime-plan-v1".into(),
            run_directory: "/run/fixture".into(),
            run_id: "ab".repeat(16),
            run_manifest_sha256: "cd".repeat(32),
            output_directory: "/run/fixture/evidence/pilot".into(),
            configurations: ["/run/a".into(), "/run/b".into(), "/run/c".into()],
            before_signed_height: 1,
            before_signed_capture: "/run/fixture/evidence/before-signed.json".into(),
            funding_origin_hex: "ef".repeat(32),
            funding_value_atomic: 7,
            amounts_atomic: [5, 4],
            changes_atomic: [1, 0],
            fee_atomic: 1,
            admission_seconds: 600,
            action_seconds: 300,
        }
    }
    #[test]
    fn two_payment_shape_requires_conservation_dependency_and_finite_deadlines() {
        assert!(shape(&plan()).is_ok());
        let mut p = plan();
        p.amounts_atomic[1] = 5;
        assert!(shape(&p).is_err());
        p = plan();
        p.changes_atomic[1] = 1;
        assert!(shape(&p).is_err());
        p = plan();
        p.action_seconds = 301;
        assert!(shape(&p).is_err());
        p = plan();
        p.configurations[2] = p.configurations[1].clone();
        assert!(shape(&p).is_err());
    }
    #[test]
    fn counter_advance_is_exact_and_exhaustion_refuses() {
        assert_eq!(
            counter_next([0; 11]).unwrap(),
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        let mut x = [0; 11];
        x[0] = 255;
        let mut y = [0; 11];
        y[1] = 1;
        assert_eq!(counter_next(x).unwrap(), y);
        assert!(counter_next([255; 11]).is_err());
    }
    #[test]
    fn pilot_argument_schema_refuses_extra_or_reordered_options_before_io() {
        assert!(run(&["--pilot-plan".into()]).is_err());
        assert!(
            run(&[
                "--pilot-plan".into(),
                "/nonexistent".into(),
                "--changed".into(),
                "/nonexistent".into()
            ])
            .is_err()
        );
    }
}
