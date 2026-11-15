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
        need(
            !matches!(
                reply.status,
                ResponseStatus::Refused | ResponseStatus::Stopped
            ),
            "S18_DPOS_ORIGINAL_REFUSED",
        )?;
        if reply.status == ResponseStatus::Observed {
            let value = reply.staking.ok_or("S18_DPOS_TYPED_RESULT")?;
            save(
                &run.root.join("results").join(format!("{label}.json")),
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

fn prepare(run: &Run, target: u64) -> Check {
    approved(run)?;
    let selected = run.root.join("dpos-prepared.json");
    need(!selected.exists(), "S18_DPOS_PREPARATION_ALREADY_COMPLETE")?;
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
    run.s09_with_managed(3,target,|wallet,session,client| {
        let adoption=action(run,wallet,session,client,"dpos-adopt-prepare",Staking::Adopt{admission:crate::WalletAdmissionPolicy::NoExpiration,fee:1,entitlement:hex::encode(entitlement)})?;
        let adopt_plan=adoption["plan"].as_str().ok_or("S18_DPOS_ADOPT_PLAN")?.to_owned();
        let proof=action(run,wallet,session,client,"dpos-adopt-prove",Staking::Prove{plan:adopt_plan.clone()})?;
        let tx=proof["transaction"].as_str().ok_or("S18_DPOS_ADOPT_TRANSACTION")?.to_owned();
        action(run,wallet,session,client,"dpos-adopt-submit",Staking::Submit{plan:adopt_plan.clone()})?;
        let height=confirmed_height(run,&tx)?.checked_add(1).ok_or("S18_DPOS_HEIGHT")?;
        action(run,wallet,session,client,"dpos-adopt-sync",Staking::Sync{height})?;
        let confirmed=action(run,wallet,session,client,"dpos-adopt-confirm",Staking::Confirm{plan:adopt_plan.clone()})?;
        let claim=adoption["outputs"][0].as_str().ok_or("S18_DPOS_ADOPTED_CLAIM")?.to_owned();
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
    let prepared: Value = ck(
        serde_json::from_slice(&read(&run.root.join("dpos-prepared.json"), 65536)?),
        "S18_DPOS_PREPARED",
    )?;
    let plan = prepared["exit_plan"]
        .as_str()
        .ok_or("S18_DPOS_EXIT_PLAN")?
        .to_owned();
    run.s09_with_managed(3, target, |wallet, session, client| {
        action(
            run,
            wallet,
            session,
            client,
            "dpos-exit-confirm",
            Staking::Confirm { plan },
        )?;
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
        "dpos-submit" => submit(run, target),
        "dpos-capture" => capture(run, target),
        _ => Err("S18_DPOS_UNKNOWN_PHASE".into()),
    }
}
