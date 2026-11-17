//! The independent validator's normal protected owner producer. Preparation and
//! submission are separate so the exact exit proof precedes the held Fund.
use super::*;
use crate::{
    dpos_owner::Command as Staking, runtime_client::RetainedCommand,
    runtime_ipc::TypedRuntimeCommand,
};

fn approved(run: &Run) -> Check {
    let value: Value = ck(
        serde_json::from_slice(&read(&run.root.join("requests/dpos-approval.json"), 16384)?),
        "S18_DPOS_APPROVAL",
    )?;
    let validators = ck(
        cec_core::pndr_swaps_s18_binding::validator_keys(
            &run.genesis
                .ledger()
                .descriptor()
                .local_pndr_authorization()
                .ok_or("S18_DPOS_PERMIT")?
                .manifest()["pndr_binding"],
        ),
        "S18_DPOS_VALIDATORS",
    )?;
    need(
        run.swaps_s18_journey()
            && value["schema"] == "cec-swaps-s18-dpos-approval-v1"
            && value["owner"] == "validator3"
            && value["owner_hex"] == hex::encode(validators[3])
            && value["approve"] == true
            && value["fee_per_action"] == 1
            && value["exit_atoms"] == crate::dpos_genesis::S18_DPOS_EXIT_ATOMS,
        "S18_DPOS_EXACT_INDEPENDENT_APPROVAL",
    )
}

fn closed_observation(
    run: &Run,
    label: &str,
    stage: &str,
    retained: &RetainedCommand,
    response: &crate::runtime_ipc::RuntimeResponse,
) -> Check {
    append_observation(
        run,
        label,
        stage,
        &json!({
            "schema":"cec-swaps-s18-dpos-closed-observation-v1", "stage":stage,
            "local_request_id":retained.local_request_id(),
            "request_sha256":retained.request_sha256_hex(),
            "status":response.status, "error_code":response.error_code,
            "retained":response.staking.as_ref().and_then(|v|v["retained"].as_bool()),
            "plan_present":response.staking.as_ref().is_some_and(|v|v["plan"].is_string()),
            "transaction_present":response.staking.as_ref().is_some_and(|v|v["transaction"].is_string())
        }),
    )
}

fn append_observation(run: &Run, label: &str, stage: &str, value: &Value) -> Check {
    let directory = run.root.join("dpos-observations");
    new_dir(&directory)?;
    let raw = ck(serde_json::to_vec(value), "S18_DPOS_OBSERVATION_CODEC")?;
    for sequence in 0..256 {
        let path = directory.join(format!("{label}-{stage}-{sequence:06}.json"));
        match std::fs::symlink_metadata(&path) {
            Ok(_) => continue,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return ck(setup::write_new(&path, &raw), "S18_DPOS_OBSERVATION_WRITE");
            }
            Err(_) => return Err("S18_DPOS_OBSERVATION_UNAVAILABLE".into()),
        }
    }
    Err("S18_DPOS_OBSERVATION_LIMIT".into())
}

fn adopt_result(
    run: &Run,
    original: &RetainedCommand,
    actual: &RetainedCommand,
    staking: Value,
) -> Check<Value> {
    let mut result = json!({"local_request_id":actual.local_request_id(),
        "request_sha256":actual.request_sha256_hex(),"staking":staking});
    if actual.local_request_id() != original.local_request_id() {
        result["history_continuation"] = json!({
            "link":"dpos-originals/dpos-adopt-prepare-history-continuation.json",
            "original_local_request_id":original.local_request_id(),
            "original_request_sha256":original.request_sha256_hex()});
    }
    retain_result(run, "dpos-adopt-prepare", &result)?;
    Ok(staking)
}

fn same_result_original(saved: &Value, current: &Value) -> bool {
    saved["local_request_id"] == current["local_request_id"]
        && saved["request_sha256"] == current["request_sha256"]
        && saved.get("history_continuation") == current.get("history_continuation")
        && ["plan", "transaction", "candidate_sha256", "outputs"]
            .iter()
            .all(|field| {
                let previous = &saved["staking"][*field];
                previous.is_null() || previous == &current["staking"][*field]
            })
}

fn retain_result(run: &Run, label: &str, result: &Value) -> Check {
    let path = run.root.join("results").join(format!("{label}.json"));
    if path.exists() {
        let saved: Value = ck(
            serde_json::from_slice(&read(&path, 128 * 1024)?),
            "S18_DPOS_SAVED_RESULT",
        )?;
        // Current owning queries establish authority and current state. Keep
        // the earlier snapshot intact as plans acquire proof/submission/history;
        // it only pins original identity and already-recorded immutable bytes.
        need(
            same_result_original(&saved, result),
            "S18_DPOS_SAVED_ORIGINAL_CHANGED",
        )
    } else {
        save(&path, result)
    }
}

fn same_command(left: &TypedRuntimeCommand, right: &TypedRuntimeCommand) -> Check<bool> {
    Ok(ck(serde_json::to_vec(left), "S18_DPOS_COMMAND_CODEC")?
        == ck(serde_json::to_vec(right), "S18_DPOS_COMMAND_CODEC")?)
}

fn sync_owner(
    run: &Run,
    wallet: &crate::native_session::NativeWallet,
    session: &crate::interactive_authority::Session,
    client: &RuntimeClient,
    target: u64,
) -> Check {
    let synced = action(
        run,
        wallet,
        session,
        client,
        &format!("dpos-history-{target}"),
        Staking::Sync { height: target },
    )?;
    need(
        synced["height"]
            .as_u64()
            .is_some_and(|height| height >= target),
        "S18_DPOS_AUTHENTICATED_OWNER_HISTORY_REQUIRED",
    )
}

fn adopt_sync(
    run: &Run,
    wallet: &crate::native_session::NativeWallet,
    session: &crate::interactive_authority::Session,
    client: &RuntimeClient,
    height: u64,
) -> Check {
    let label = "dpos-adopt-sync";
    let references = run.root.join("dpos-originals");
    if references.join(format!("{label}.retained")).exists() {
        let original = super::swaps_s09_resident::original(client, &references, label)?;
        need(
            matches!(original.command(), TypedRuntimeCommand::Staking {
                operation: Staking::Sync { height: original_height }
            } if *original_height == height),
            "S18_DPOS_ORIGINAL_SYNC_HEIGHT_CHANGED",
        )?;
        let observed = ck(
            client.query_original(&original),
            "S18_DPOS_ORIGINAL_SYNC_QUERY",
        )?;
        closed_observation(run, label, "before-history", &original, &observed)?;
        need(
            observed.status == ResponseStatus::Observed && observed.error_code.is_none(),
            "S18_DPOS_ORIGINAL_SYNC_UNRESOLVED",
        )?;
        let current = observed
            .staking
            .as_ref()
            .and_then(|value| value["height"].as_u64())
            .ok_or("S18_DPOS_ORIGINAL_SYNC_STATUS_HEIGHT")?;
        if current < height {
            // A normal finite history intake can repair the selected prefix.
            // It does not redeliver the refused original or alter its target;
            // any replay failure still closes this phase before Confirm/Exit.
            sync_owner(run, wallet, session, client, height)?;
        }
    }
    action(
        run,
        wallet,
        session,
        client,
        label,
        Staking::Sync { height },
    )?;
    Ok(())
}

fn adopt_absence_matches(observed: &crate::runtime_ipc::RuntimeResponse, expected: &Value) -> bool {
    observed.status == ResponseStatus::Observed
        && observed.error_code.is_none()
        && observed.staking.as_ref() == Some(expected)
}

fn proof_complete(value: &Value, plan: &str) -> bool {
    crate::dpos_owner::retained_plan_observation(value, plan)
        && value["proof_started"] == true
        && value["transaction"].is_string()
        && value["candidate_sha256"].is_string()
}

fn submission_worker_finished(value: &Value, plan: &str) -> bool {
    crate::dpos_owner::retained_plan_observation(value, plan)
        && value["submission_reply"].is_object()
        && !matches!(
            value["submission_reply"]["submission"]["observation"].as_str(),
            Some("PROOF_COMMITTED_NO_SUBMIT" | "SUBMIT_INTENT_RETAINED")
        )
}

fn adopt_preparation(
    run: &Run,
    wallet: &crate::native_session::NativeWallet,
    session: &crate::interactive_authority::Session,
    client: &RuntimeClient,
    target: u64,
    entitlement: Id,
    validator: Id,
) -> Check<Value> {
    use crate::runtime_ipc::ResponseCode;
    let label = "dpos-adopt-prepare";
    let references = run.root.join("dpos-originals");
    let original_reference = references.join(format!("{label}.retained"));
    let link = references.join("dpos-adopt-prepare-history-continuation.json");
    if !original_reference.exists() {
        need(
            !run.root.join("dpos-adoption.json").exists(),
            "S18_DPOS_COMPLETED_ADOPTION_QUERY_ONLY",
        )?;
        sync_owner(run, wallet, session, client, target)?;
        return action(
            run,
            wallet,
            session,
            client,
            label,
            Staking::Adopt {
                admission: crate::WalletAdmissionPolicy::NoExpiration,
                fee: 1,
                entitlement: hex::encode(entitlement),
            },
        );
    }
    let original = super::swaps_s09_resident::original(client, &references, label)?;
    let command = TypedRuntimeCommand::Staking {
        operation: Staking::Adopt {
            admission: crate::WalletAdmissionPolicy::NoExpiration,
            fee: 1,
            entitlement: hex::encode(entitlement),
        },
    };
    need(
        same_command(original.command(), &command)?,
        "S18_DPOS_ORIGINAL_IMMUTABLE",
    )?;
    // Query the exact original before Sync or any preparation. The lookup owns
    // the complete current source/plan/funding-lock audit; a lost reply is never
    // evidence of absence and cannot appoint a child.
    let before = ck(
        client.query_original(&original),
        "S18_DPOS_ADOPT_ORIGINAL_LOOKUP",
    )?;
    closed_observation(run, label, "before-sync", &original, &before)?;
    if before.status == ResponseStatus::Observed
        && before.error_code.is_none()
        && !link.exists()
        && before
            .staking
            .as_ref()
            .is_some_and(|v| v["retained"] == true && v["plan"].is_string())
    {
        return adopt_result(
            run,
            &original,
            &original,
            before.staking.ok_or("S18_DPOS_TYPED_RESULT")?,
        );
    }
    let authenticated_refusal =
        client.validate_original_staking_adopt_history_refusal_with_digest(&original);
    let exact_refused = authenticated_refusal.as_ref().is_ok_and(|(operation, _)| {
        same_command(
            &TypedRuntimeCommand::Staking {
                operation: operation.clone(),
            },
            &command,
        )
        .unwrap_or(false)
    });
    append_observation(
        run,
        label,
        "original-refusal",
        &json!({"schema":"cec-swaps-s18-dpos-original-refusal-v1",
            "local_request_id":original.local_request_id(),"request_sha256":original.request_sha256_hex(),
            "authenticated_refused_history_not_ready":exact_refused}),
    )?;
    need(
        exact_refused
            && before.status != ResponseStatus::Unknown
            && (before.status == ResponseStatus::Observed
                || (before.status == ResponseStatus::Refused
                    && before.error_code == Some(ResponseCode::HistoryNotReady))),
        "S18_DPOS_ORIGINAL_NOT_EXACT_HISTORY_REFUSAL",
    )?;
    // Bind the exact authenticated logical receipt, not its protected storage
    // envelope or a path outside the owning client's record reader.
    let (_, original_receipt_sha256) = ck(
        authenticated_refusal,
        "S18_DPOS_ORIGINAL_AUTHENTICATED_RECEIPT",
    )?;
    if link.exists() {
        let saved: Value = ck(
            serde_json::from_slice(&read(&link, 16384)?),
            "S18_DPOS_CONTINUATION_LINK",
        )?;
        need(
            saved["schema"] == "cec-swaps-s18-adopt-history-continuation-v1"
                && saved["original_local_request_id"] == original.local_request_id()
                && saved["original_request_sha256"] == original.request_sha256_hex()
                && saved["original_receipt_sha256"] == original_receipt_sha256,
            "S18_DPOS_CONTINUATION_ORIGINAL_CHANGED",
        )?;
        let child = ck(
            client.load(
                saved["child_local_request_id"]
                    .as_str()
                    .ok_or("S18_DPOS_CHILD_ID")?,
            ),
            "S18_DPOS_LOAD_CHILD",
        )?;
        need(
            child.local_request_id() != original.local_request_id()
                && saved["child_request_sha256"].as_str() == Some(child.request_sha256_hex())
                && same_command(child.command(), &command)?,
            "S18_DPOS_CHILD_IMMUTABLE",
        )?;
        // An existing link consumes the sole child slot, including a crash
        // before receipt. Reentry observes it and never dispatches it again.
        let response = ck(client.query_original(&child), "S18_DPOS_CHILD_QUERY_ONLY")?;
        closed_observation(run, label, "child", &child, &response)?;
        need(
            response.status == ResponseStatus::Observed
                && response.error_code.is_none()
                && response
                    .staking
                    .as_ref()
                    .is_some_and(|v| v["retained"] == true && v["plan"].is_string()),
            "S18_DPOS_CHILD_UNRESOLVED_QUERY_ONLY",
        )?;
        return adopt_result(
            run,
            &original,
            &child,
            response.staking.ok_or("S18_DPOS_TYPED_RESULT")?,
        );
    }
    need(
        !run.root.join("dpos-adoption.json").exists(),
        "S18_DPOS_COMPLETED_ADOPTION_QUERY_ONLY",
    )?;
    sync_owner(run, wallet, session, client, target)?;
    let observed = ck(
        client.query_original(&original),
        "S18_DPOS_ADOPT_AFTER_SYNC_LOOKUP",
    )?;
    closed_observation(run, label, "after-sync", &original, &observed)?;
    if observed.status == ResponseStatus::Observed
        && observed.error_code.is_none()
        && observed
            .staking
            .as_ref()
            .is_some_and(|v| v["retained"] == true && v["plan"].is_string())
    {
        return adopt_result(
            run,
            &original,
            &original,
            observed.staking.ok_or("S18_DPOS_TYPED_RESULT")?,
        );
    }
    let context = run.genesis.ledger().descriptor().nam_context();
    let expected = json!({"schema":"cec-dpos-retained-adopt-v1","audited":true,"retained":false,
        "owner":hex::encode(validator),"binding":hex::encode(run.genesis.ledger().staking().ok_or("S18_DPOS_STAKING")?.binding()),
        "profile":hex::encode(cec_nam::dpos::Artifacts::profile()),"nam_context":hex::encode(context.identity()),
        "policy":hex::encode(context.policy),"entitlement":hex::encode(entitlement),"fee":1});
    need(
        adopt_absence_matches(&observed, &expected),
        "S18_DPOS_EXACT_AUDITED_ABSENCE_REQUIRED",
    )?;
    let child = {
        let child = ck(client.retain(command), "S18_DPOS_RETAIN_ONE_CHILD")?;
        let raw = ck(
            serde_json::to_vec(
                &json!({"schema":"cec-swaps-s18-adopt-history-continuation-v1",
            "original_local_request_id":original.local_request_id(),"original_request_sha256":original.request_sha256_hex(),
            "original_receipt_sha256":original_receipt_sha256,"child_local_request_id":child.local_request_id(),
            "child_request_sha256":child.request_sha256_hex()}),
            ),
            "S18_DPOS_LINK_CODEC",
        )?;
        ck(
            setup::write_new(&link, &raw),
            "S18_DPOS_LINK_BEFORE_DISPATCH",
        )?;
        child
    };
    let preview = ck(
        wallet.preview_command(session, child.command()),
        "S18_DPOS_CHILD_CURRENT_PREVIEW",
    )?;
    let approval = ck(
        wallet.approve(session, &preview),
        "S18_DPOS_CHILD_CURRENT_APPROVAL",
    )?;
    let response = ck(
        client.deliver_once_authorized(&child, &approval),
        "S18_DPOS_CHILD_DELIVER_ONCE",
    )?;
    closed_observation(run, label, "child", &child, &response)?;
    need(
        response.status == ResponseStatus::Observed
            && response.error_code.is_none()
            && response
                .staking
                .as_ref()
                .is_some_and(|v| v["plan"].is_string()),
        "S18_DPOS_CHILD_UNRESOLVED_QUERY_ONLY",
    )?;
    adopt_result(
        run,
        &original,
        &child,
        response.staking.ok_or("S18_DPOS_TYPED_RESULT")?,
    )
}

fn action(
    run: &Run,
    wallet: &crate::native_session::NativeWallet,
    session: &crate::interactive_authority::Session,
    client: &RuntimeClient,
    label: &str,
    operation: Staking,
) -> Check<Value> {
    let requests = run.root.join("dpos-originals");
    new_dir(&requests)?;
    let reference = requests.join(format!("{label}.retained"));
    let command = TypedRuntimeCommand::Staking { operation };
    let retained: RetainedCommand = if reference.exists() {
        let retained = super::swaps_s09_resident::original(client, &requests, label)?;
        need(
            ck(
                serde_json::to_vec(retained.command()),
                "S18_DPOS_ORIGINAL_CODEC",
            )? == ck(serde_json::to_vec(&command), "S18_DPOS_COMMAND_CODEC")?,
            "S18_DPOS_ORIGINAL_IMMUTABLE",
        )?;
        retained
    } else {
        let retained = ck(client.retain(command), "S18_DPOS_RETAIN_BEFORE_APPROVAL")?;
        ck(
            setup::write_new(&reference, retained.local_request_id().as_bytes()),
            "S18_DPOS_RETAINED_ID",
        )?;
        let preview = ck(
            wallet.preview_command(session, retained.command()),
            "S18_DPOS_CURRENT_ACTION_PREVIEW",
        )?;
        let approval = ck(
            wallet.approve(session, &preview),
            "S18_DPOS_CURRENT_ONE_USE_APPROVAL",
        )?;
        let reply = ck(
            client.deliver_once_authorized(&retained, &approval),
            "S18_DPOS_ORIGINAL_DELIVERY",
        )?;
        closed_observation(run, label, "delivery", &retained, &reply)?;
        need(
            !matches!(
                reply.status,
                ResponseStatus::Refused | ResponseStatus::Stopped
            ),
            "S18_DPOS_ORIGINAL_REFUSED",
        )?;
        retained
    };
    let deadline = fees::phase_deadline()?;
    loop {
        need(Instant::now() < deadline, "S18_DPOS_ORIGINAL_PARENT")?;
        let reply = ck(client.query_original(&retained), "S18_DPOS_ORIGINAL_QUERY")?;
        if matches!(
            reply.status,
            ResponseStatus::Refused | ResponseStatus::Stopped
        ) {
            closed_observation(run, label, "query", &retained, &reply)?;
        }
        need(
            !matches!(
                reply.status,
                ResponseStatus::Refused | ResponseStatus::Stopped
            ),
            "S18_DPOS_ORIGINAL_REFUSED",
        )?;
        if reply.status == ResponseStatus::Observed {
            let value = reply.staking.ok_or("S18_DPOS_TYPED_RESULT")?;
            if let TypedRuntimeCommand::Staking {
                operation: Staking::Sync { height },
            } = retained.command()
            {
                if !value["height"]
                    .as_u64()
                    .is_some_and(|actual| actual >= *height)
                {
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }
            }
            // LookupPlan can already be Observed while this exact proof is
            // queued. Wait for its original transaction rather than dispatch
            // again or treating informational status as proof completion.
            if let TypedRuntimeCommand::Staking {
                operation: Staking::Prove { plan },
            } = retained.command()
            {
                // RuntimeClient already validates this owning observation.
                if !proof_complete(&value, plan) {
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }
            }
            if let TypedRuntimeCommand::Staking {
                operation: Staking::Submit { plan },
            } = retained.command()
            {
                // Observed LookupPlan exists before its async Submit finishes.
                // The owner installs this matching transport observation and
                // clears the worker in one actor turn. UNKNOWN/DEFERRED remain
                // uncertainty DATA, not inclusion or permission to submit again.
                if !submission_worker_finished(&value, plan) {
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }
            }
            retain_result(
                run,
                label,
                &json!({"local_request_id":retained.local_request_id(),"request_sha256":retained.request_sha256_hex(),"staking":value}),
            )?;
            return Ok(value);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn confirmed_height(run: &Run, transaction: &str) -> Check<u64> {
    let address = ck(
        run.manifest["validators"][3]["api_address"]
            .as_str()
            .ok_or("S18_DPOS_API")?
            .parse(),
        "S18_DPOS_API",
    )?;
    let deadline = fees::phase_deadline()?;
    loop {
        need(Instant::now() < deadline, "S18_DPOS_CONFIRM_PARENT")?;
        let row = ck(
            ck(
                cec_api::http::post_blocking(
                    address,
                    &cec_api::Request::GetPaymentStatus {
                        tx_id_hex: transaction.into(),
                    },
                    65536,
                    Duration::from_secs(3),
                ),
                "S18_DPOS_NATIVE_STATUS",
            )?
            .into_result(),
            "S18_DPOS_NATIVE_STATUS",
        )?;
        if row["status"] == "CHECKPOINTED" {
            return row["checkpoint_height"]
                .as_u64()
                .ok_or("S18_DPOS_CHECKPOINT_HEIGHT".into());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn validator_entitlement(run: &Run) -> Check<(Id, Id)> {
    let validator = run.s09_with_selected(3, |selected, _| {
        Ok(ck(
            crate::nam_owner_from_seed(
                selected.secrets()[..32]
                    .try_into()
                    .map_err(|_| "S18_DPOS_SEED_LENGTH")?,
            ),
            "S18_DPOS_OWNER",
        )?)
    })?;
    let entitlement = run
        .genesis
        .ledger()
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .find(|e| {
            e.owner.bytes() == validator && e.role == cec_nam::genesis_partition::Role::SelfBond
        })
        .ok_or("S18_DPOS_INITIAL_SELF_BOND")?
        .identity;
    Ok((validator, entitlement))
}

fn adoption_marker(
    run: &Run,
    validator: Id,
    adoption: &Value,
    transaction: &str,
    checkpoint: u64,
) -> Check<Value> {
    let preparation: Value = ck(
        serde_json::from_slice(&read(
            &run.root.join("results/dpos-adopt-prepare.json"),
            128 * 1024,
        )?),
        "S18_DPOS_ADOPTION_PROVENANCE",
    )?;
    let plan = adoption["plan"].as_str().ok_or("S18_DPOS_ADOPT_PLAN")?;
    let claim = adoption["outputs"][0]
        .as_str()
        .ok_or("S18_DPOS_ADOPTED_CLAIM")?;
    let request_id = preparation["local_request_id"]
        .as_str()
        .ok_or("S18_DPOS_ADOPTION_REQUEST_ID")?;
    let request_sha256 = preparation["request_sha256"]
        .as_str()
        .ok_or("S18_DPOS_ADOPTION_REQUEST_HASH")?;
    need(
        preparation["staking"]["plan"] == plan,
        "S18_DPOS_ADOPTION_PROVENANCE_PLAN",
    )?;
    let sync_height = checkpoint.checked_add(1).ok_or("S18_DPOS_HEIGHT")?;
    Ok(
        json!({"schema":"cec-swaps-s18-adoption-v1","owner":"validator3",
        "owner_hex":hex::encode(validator),
        "genesis_hash":hex::encode(run.genesis.ledger().genesis_hash()),
        "nam_context":hex::encode(run.genesis.ledger().descriptor().nam_context().identity()),
        "adopt_plan":plan,"adopt_transaction":transaction,"checkpoint_height":checkpoint,
        "sync_height":sync_height,"claim":claim,"preparation_local_request_id":request_id,
        "preparation_request_sha256":request_sha256}),
    )
}

fn prepare(run: &Run, target: u64) -> Check {
    approved(run)?;
    need(
        !run.root.join("dpos-prepared.json").exists(),
        "S18_DPOS_PREPARATION_ALREADY_COMPLETE",
    )?;
    let (validator, entitlement) = validator_entitlement(run)?;
    let initial_path = run.root.join("dpos-initial-fee-note.json");
    if !initial_path.exists() {
        let mut current = run.published(3, &run.config(3, target, false)?)?;
        let mut initial = None;
        for note in ck(
            current.wallet.store.nam_notes(None, 128),
            "S18_DPOS_INITIAL_NOTES",
        )? {
            let opening = ck(note.opening(), "S18_DPOS_INITIAL_NOTE")?;
            if opening.asset == cec_nam::note::NATIVE
                && opening.amount == crate::dpos_genesis::S18_DPOS_FEE_ATOMS
            {
                need(
                    initial.is_none()
                        && opening.owner.bytes() == validator
                        && run
                            .genesis
                            .ledger()
                            .descriptor()
                            .nam_genesis()
                            .commitments()
                            .get(note.position as usize)
                            .map(|cm| cm.bytes())
                            == Some(note.commitment),
                    "S18_DPOS_INITIAL_GENESIS_FEE_STOCK",
                )?;
                ck(
                    current
                        .wallet
                        .pndr_eligible(&mut current.view, note.nullifier),
                    "S18_DPOS_INITIAL_FEE_ELIGIBLE",
                )?;
                initial = Some(
                    json!({"owner":"validator3","owner_hex":hex::encode(validator),"ordinal":crate::dpos_genesis::S18_DPOS_FEE_ORDINAL,"asset":hex::encode(opening.asset),"amount":opening.amount,"nullifier":hex::encode(note.nullifier),"commitment":hex::encode(note.commitment),"origin":hex::encode(note.origin),"index":note.output_index,"eligible":true,"spent":false,"locked":false}),
                );
            }
        }
        save(&initial_path, &initial.ok_or("S18_DPOS_INITIAL_FEE_NOTE")?)?;
    }
    let marker = run.s09_with_managed(3, target, |wallet, session, client| {
        let adoption =
            adopt_preparation(run, wallet, session, client, target, entitlement, validator)?;
        let adopt_plan = adoption["plan"]
            .as_str()
            .ok_or("S18_DPOS_ADOPT_PLAN")?
            .to_owned();
        let proof = action(
            run,
            wallet,
            session,
            client,
            "dpos-adopt-prove",
            Staking::Prove {
                plan: adopt_plan.clone(),
            },
        )?;
        let tx = proof["transaction"]
            .as_str()
            .ok_or("S18_DPOS_ADOPT_TRANSACTION")?
            .to_owned();
        action(
            run,
            wallet,
            session,
            client,
            "dpos-adopt-submit",
            Staking::Submit {
                plan: adopt_plan.clone(),
            },
        )?;
        let checkpoint = confirmed_height(run, &tx)?;
        adoption_marker(run, validator, &adoption, &tx, checkpoint)
    })?;
    // The owning process has stopped healthy before this public coordination
    // record exists. The controller now captures/publishes signed history; the
    // next phase still re-queries genuine owners and native inclusion.
    save(&run.root.join("dpos-adoption.json"), &marker)
}

fn prepare_exit(run: &Run, target: u64) -> Check {
    approved(run)?;
    let selected = run.root.join("dpos-prepared.json");
    need(!selected.exists(), "S18_DPOS_PREPARATION_ALREADY_COMPLETE")?;
    let marker: Value = ck(
        serde_json::from_slice(&read(&run.root.join("dpos-adoption.json"), 16384)?),
        "S18_DPOS_ADOPTION_MARKER",
    )?;
    need(
        marker["schema"] == "cec-swaps-s18-adoption-v1"
            && marker["sync_height"].as_u64() == Some(target),
        "S18_DPOS_ADOPTION_FIXED_SYNC_HEIGHT",
    )?;
    for label in [
        "dpos-adopt-prepare",
        "dpos-adopt-prove",
        "dpos-adopt-submit",
    ] {
        need(
            run.root
                .join("dpos-originals")
                .join(format!("{label}.retained"))
                .exists(),
            "S18_DPOS_COMPLETED_ADOPTION_ORIGINALS_REQUIRED",
        )?;
    }
    let (validator, entitlement) = validator_entitlement(run)?;
    run.s09_with_managed(3,target,|wallet,session,client| {
        let adoption=adopt_preparation(run,wallet,session,client,target,entitlement,validator)?;
        let adopt_plan=adoption["plan"].as_str().ok_or("S18_DPOS_ADOPT_PLAN")?.to_owned();
        let proof=action(run,wallet,session,client,"dpos-adopt-prove",Staking::Prove{plan:adopt_plan.clone()})?;
        let tx=proof["transaction"].as_str().ok_or("S18_DPOS_ADOPT_TRANSACTION")?.to_owned();
        action(run,wallet,session,client,"dpos-adopt-submit",Staking::Submit{plan:adopt_plan.clone()})?;
        let checkpoint=confirmed_height(run,&tx)?;
        need(marker==adoption_marker(run,validator,&adoption,&tx,checkpoint)?,"S18_DPOS_ADOPTION_MARKER_CHANGED")?;
        adopt_sync(run,wallet,session,client,target)?;
        let confirmed=action(run,wallet,session,client,"dpos-adopt-confirm",Staking::Confirm{plan:adopt_plan.clone()})?;
        let claim=adoption["outputs"][0].as_str().ok_or("S18_DPOS_ADOPTED_CLAIM")?.to_owned();
        sync_owner(run,wallet,session,client,target)?;
        let request=action(run,wallet,session,client,"dpos-exit-prepare",Staking::Request{admission:crate::WalletAdmissionPolicy::NoExpiration,fee:1,claim,units:u128::from(crate::dpos_genesis::S18_DPOS_EXIT_ATOMS)*u128::from(cec_nam::dpos::Q)})?;
        let plan=request["plan"].as_str().ok_or("S18_DPOS_EXIT_PLAN")?.to_owned();
        let proof=action(run,wallet,session,client,"dpos-exit-prove",Staking::Prove{plan:plan.clone()})?;
        save(&selected,&json!({"schema":"cec-swaps-s18-prepared-dpos-v1","owner":"validator3","owner_hex":hex::encode(validator),"adopt_plan":adopt_plan,"adopt_confirmed":confirmed,"exit_plan":plan,"exit_proof":proof,"exit_atoms":crate::dpos_genesis::S18_DPOS_EXIT_ATOMS,"fee_per_action":1,"fund_not_dispatched_by_this_phase":true}))
    })
}

fn submit(run: &Run, target: u64) -> Check {
    approved(run)?;
    let prepared: Value = ck(
        serde_json::from_slice(&read(&run.root.join("dpos-prepared.json"), 65536)?),
        "S18_DPOS_PREPARED",
    )?;
    let plan = prepared["exit_plan"]
        .as_str()
        .ok_or("S18_DPOS_EXIT_PLAN")?
        .to_owned();
    run.s09_with_managed(3,target,|wallet,session,client| {
        let result=action(run,wallet,session,client,"dpos-exit-submit",Staking::Submit{plan})?;
        save(&run.root.join("dpos-submitted.json"),&json!({"schema":"cec-swaps-s18-submitted-dpos-v1","original":prepared,"result":result,"target_effective_delay_blocks":2,"later_exit_completion":"NOT_AUTHORIZED"}))
    })
}

fn capture(run: &Run, target: u64) -> Check {
    need(target > 1, "S18_DPOS_CAPTURE_CURRENT_HISTORY_TARGET")?;
    let prepared: Value = ck(
        serde_json::from_slice(&read(&run.root.join("dpos-prepared.json"), 65536)?),
        "S18_DPOS_PREPARED",
    )?;
    let plan = prepared["exit_plan"]
        .as_str()
        .ok_or("S18_DPOS_EXIT_PLAN")?
        .to_owned();
    run.s09_with_managed(3, target, |wallet, session, client| {
        // Opening with history_target does not advance the authenticated view.
        // Finish that owning work before inspecting or approving confirmation.
        sync_owner(run, wallet, session, client, target)?;
        if run.root.as_os_str()
            == Path::new(cec_core::pndr_swaps_s18_binding::FRESH_R3.root).as_os_str()
        {
            let label = "dpos-exit-confirm";
            let retained = super::swaps_s09_resident::original(
                client,
                &run.root.join("dpos-originals"),
                label,
            )?;
            need(
                retained.local_request_id() == "3e53fd3f5c28f87dc28d73c359192d80"
                    && retained.request_sha256_hex()
                        == "ee582e0a5f38a9abca4a48e84ace5ff085aa0ccaa374b663796476b888c8154d"
                    && same_command(
                        retained.command(),
                        &TypedRuntimeCommand::Staking {
                            operation: Staking::Confirm { plan: plan.clone() },
                        },
                    )?,
                "S18_DPOS_EXACT_REFUSED_CONFIRM_ORIGINAL",
            )?;
            let deadline = fees::phase_deadline()?;
            let response = ck(
                client.continue_original_staking_confirmation_authorized(
                    &retained,
                    || Instant::now() < deadline,
                    |command| {
                        let preview = wallet
                            .preview_command(session, command)
                            .map_err(|_| crate::runtime_client::ClientError::Authorization)?;
                        wallet
                            .approve(session, &preview)
                            .map_err(|_| crate::runtime_client::ClientError::Authorization)
                    },
                ),
                "S18_DPOS_ORIGINAL_CONFIRM_CONTINUATION",
            )?;
            closed_observation(run, label, "continuation", &retained, &response)?;
            need(
                response.status == ResponseStatus::Observed && response.error_code.is_none(),
                "S18_DPOS_ORIGINAL_CONFIRM_UNRESOLVED",
            )?;
            let value = response.staking.ok_or("S18_DPOS_TYPED_RESULT")?;
            let submitted: Value = ck(
                serde_json::from_slice(&read(&run.root.join("dpos-submitted.json"), 262144)?),
                "S18_DPOS_ORIGINAL_SUBMITTED",
            )?;
            need(
                value["plan"] == plan
                    && value["transaction"] == submitted["result"]["transaction"]
                    && value["height"].as_u64().is_some_and(|height| height > 0),
                "S18_DPOS_ORIGINAL_CONFIRM_RESULT",
            )?;
            retain_result(
                run,
                label,
                &json!({
                    "local_request_id":retained.local_request_id(),
                    "request_sha256":retained.request_sha256_hex(), "staking":value,
                }),
            )?;
        } else {
            action(
                run,
                wallet,
                session,
                client,
                "dpos-exit-confirm",
                Staking::Confirm { plan },
            )?;
        }
        Ok(())
    })?;
    let mut owner = run.published(3, &run.config(3, target, false)?)?;
    let mut notes = std::collections::BTreeMap::new();
    for note in ck(
        owner.wallet.store.nam_notes(None, 128),
        "S18_DPOS_FINAL_NOTES",
    )? {
        let opening = ck(note.opening(), "S18_DPOS_NOTE")?;
        let spent = ck(owner.view.spend(&note.nullifier), "S18_DPOS_SPEND")?;
        let locked = ck(
            owner.wallet.store.lock_data(&note.nullifier),
            "S18_DPOS_LOCK",
        )?
        .is_some();
        let eligible = owner
            .wallet
            .pndr_eligible(&mut owner.view, note.nullifier)
            .is_ok();
        notes.insert(note.nullifier,json!({"nullifier":hex::encode(note.nullifier),"commitment":hex::encode(note.commitment),"amount":opening.amount,"asset":hex::encode(opening.asset),"owner":"validator3","owner_hex":hex::encode(opening.owner.bytes()),"origin":hex::encode(note.origin),"index":note.output_index,"eligible":eligible,"spent":spent.is_some(),"spent_by":spent.map(hex::encode),"locked":locked}));
    }
    let mut effects = Vec::new();
    for (field, name) in [("adopt_plan", "Adopt"), ("exit_plan", "RequestExit")] {
        let id = hash(prepared[field].as_str().ok_or("S18_DPOS_PLAN")?)?;
        let plan = ck(owner.wallet.store.dpos_plan(&id), "S18_DPOS_PLAN")?;
        let statement = ck(plan.public(), "S18_DPOS_STATEMENT")?;
        let retained = ck(owner.wallet.store.dpos_candidate(&id), "S18_DPOS_CANDIDATE")?
            .ok_or("S18_DPOS_CANDIDATE")?;
        let bytes = ck(
            cec_api::decode(&retained.bytes, cec_nam::operation::MAX_CANDIDATE),
            "S18_DPOS_CANDIDATE",
        )?;
        let native_inputs = plan
            .funding
            .iter()
            .map(|nf| notes.get(nf).cloned().ok_or("S18_DPOS_INPUT_NOTE".into()))
            .collect::<Check<Vec<_>>>()?;
        let mut outputs = notes
            .values()
            .filter(|n| n["origin"] == hex::encode(retained.id))
            .cloned()
            .collect::<Vec<_>>();
        outputs.sort_by_key(|note| note["index"].as_u64());
        let included = ck(owner.view.applied(&retained.id), "S18_DPOS_INCLUDED")?
            .ok_or("S18_DPOS_INCLUDED")?;
        effects.push(json!({"transaction":hex::encode(retained.id),"action":name,"owner":"validator3","fee":plan.fee,"exit_atoms":if name=="RequestExit"{Some(crate::dpos_genesis::S18_DPOS_EXIT_ATOMS)}else{None},"claim_nullifiers":statement.nullifiers.iter().map(|nf|hex::encode(nf.bytes())).collect::<Vec<_>>(),"native_inputs":native_inputs,"native_outputs":outputs,"candidate_sha256":hex::encode(Sha256::digest(&bytes)),"included_height":included.0,"target_effective_height":if name=="RequestExit"{included.0.checked_add(2)}else{None}}));
    }
    let initial: Value = ck(
        serde_json::from_slice(&read(&run.root.join("dpos-initial-fee-note.json"), 16384)?),
        "S18_DPOS_INITIAL_FEE_NOTE",
    )?;
    save(
        &run.root.join("dpos-effects.json"),
        &json!({"schema":"cec-swaps-s18-dpos-effects-v1","height":target,"dpos_effects":effects,"dpos_fee_stock":{"initial_note":initial,"final_notes":notes.values().filter(|note|note["eligible"]==true && note["spent"]==false && note["locked"]==false).cloned().collect::<Vec<_>>()},"remaining_exit_obligation_atoms":crate::dpos_genesis::S18_DPOS_EXIT_ATOMS,"later_exit_completion":"NOT_RUN_NOT_AUTHORIZED"}),
    )
}

pub(super) fn dispatch(run: &Run, phase: &str, target: u64) -> Check {
    need(run.swaps_s18_journey(), "S18_DPOS_EXACT_SCOPE")?;
    match phase {
        "dpos-prepare" => prepare(run, target),
        "dpos-prepare-exit" => prepare_exit(run, target),
        "dpos-submit" => submit(run, target),
        "dpos-capture" => capture(run, target),
        _ => Err("S18_DPOS_UNKNOWN_PHASE".into()),
    }
}

#[test]
fn s18_submit_waits_for_original_worker_observation_without_promoting_uncertainty() {
    let plan = "11".repeat(32);
    let transaction = "22".repeat(32);
    let candidate = "33".repeat(32);
    let mut value = json!({"schema":"cec-dpos-retained-plan-v2","freshness":"retained",
        "audited":true,"plan":plan,"admission":crate::WalletAdmissionPolicy::NoExpiration,
        "proof_started":true,"transaction":transaction,"candidate_sha256":candidate,
        "submission_reply":null,"submission_continuation":null,"confirmed":null});
    assert!(proof_complete(&value, &plan));
    assert!(!submission_worker_finished(&value, &plan));
    for observation in ["PROOF_COMMITTED_NO_SUBMIT", "SUBMIT_INTENT_RETAINED"] {
        value["submission_reply"] = json!({"plan":plan,"transaction":transaction,
            "candidate_sha256":candidate,"submission":{"status":"UNKNOWN","observation":observation}});
        assert!(!submission_worker_finished(&value, &plan));
    }
    value["submission_reply"] = json!({"plan":plan,"transaction":transaction,
        "candidate_sha256":candidate,"submission":{"status":"UNKNOWN",
        "observation":"TRANSPORT_UNCERTAIN","api_code":"UNAVAILABLE"}});
    assert!(submission_worker_finished(&value, &plan));
    assert_eq!(value["submission_reply"]["submission"]["status"], "UNKNOWN");
    assert!(value["confirmed"].is_null());
    value["submission_reply"]["transaction"] = json!("44".repeat(32));
    assert!(!submission_worker_finished(&value, &plan));
}

#[test]
fn s18_saved_result_reentry_preserves_original_and_candidate() {
    let saved = json!({"local_request_id":"11".repeat(16),"request_sha256":"22".repeat(32),
        "staking":{"plan":"33".repeat(32),"transaction":"44".repeat(32),
        "candidate_sha256":"55".repeat(32),"outputs":["66".repeat(32)],
        "confirmed":null,"submission_reply":null}});
    let mut current = saved.clone();
    current["staking"]["confirmed"] = json!([88, 0]);
    current["staking"]["submission_reply"] = json!({"observed":true});
    assert!(same_result_original(&saved, &current));
    for pointer in [
        "/local_request_id",
        "/request_sha256",
        "/staking/plan",
        "/staking/transaction",
        "/staking/candidate_sha256",
        "/staking/outputs/0",
    ] {
        let mut changed = current.clone();
        *changed.pointer_mut(pointer).unwrap() = json!("ff".repeat(32));
        assert!(!same_result_original(&saved, &changed), "{pointer}");
    }
    current["history_continuation"] = json!({"unexpected":true});
    assert!(!same_result_original(&saved, &current));
}

#[test]
fn s18_adopt_continuation_requires_exact_audited_absence() {
    let expected = json!({"schema":"cec-dpos-retained-adopt-v1","audited":true,"retained":false,
        "owner":"11".repeat(32),"binding":"22".repeat(32),"profile":"33".repeat(32),
        "nam_context":"44".repeat(32),"policy":"55".repeat(32),
        "entitlement":"66".repeat(32),"fee":1});
    let mut response = crate::runtime_ipc::RuntimeResponse::new(ResponseStatus::Observed);
    response.staking = Some(expected.clone());
    assert!(adopt_absence_matches(&response, &expected));
    for field in expected.as_object().unwrap().keys() {
        let mut changed = expected.clone();
        changed[field] = Value::Null;
        response.staking = Some(changed);
        assert!(!adopt_absence_matches(&response, &expected));
    }
    response.staking = Some(expected.clone());
    response.status = ResponseStatus::Unknown;
    assert!(!adopt_absence_matches(&response, &expected));
    response.status = ResponseStatus::Observed;
    response.error_code = Some(crate::runtime_ipc::ResponseCode::HistoryNotReady);
    assert!(!adopt_absence_matches(&response, &expected));
}

#[test]
fn s18_prove_waits_for_exact_durable_candidate_observation() {
    let plan = "11".repeat(32);
    let mut value = json!({"schema":"cec-dpos-retained-plan-v2","freshness":"retained",
        "audited":true,"plan":plan,"admission":crate::WalletAdmissionPolicy::NoExpiration,
        "proof_started":true,"transaction":null,"candidate_sha256":null,
        "submission_reply":null,"submission_continuation":null,"confirmed":null});
    assert!(crate::dpos_owner::retained_plan_observation(&value, &plan));
    assert!(!proof_complete(&value, &plan));
    // A retained proof result alone is not the committed candidate/status.
    value["candidate_sha256"] = json!("22".repeat(32));
    assert!(!proof_complete(&value, &plan));
    value["transaction"] = json!("33".repeat(32));
    assert!(proof_complete(&value, &plan));
    assert!(!proof_complete(&value, &"44".repeat(32)));
    value["candidate_sha256"] = Value::Null;
    assert!(!proof_complete(&value, &plan));
}
