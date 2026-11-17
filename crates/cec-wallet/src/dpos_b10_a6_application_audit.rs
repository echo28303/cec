//! Exact stopped Root06 Target20: proposal versus authenticated native fold.
//! No producer, owner command, prover, Guard Stage/Commit or financial effect.
use super::*;
use cec_core::pndr_dpos_b10_a6_binding as a6;

pub(super) fn run() {
    assert_eq!(
        std::env::var("CEC_B10_A6_V6_H20_APPLICATION_AUDIT").unwrap(),
        "1"
    );
    let root = PathBuf::from(std::env::var_os("CEC_B10_A6_V6_AREA").unwrap());
    assert_eq!(root, Path::new(a6::OWNER_HISTORY_RUN_ROOT));
    assert_eq!(root.canonicalize().unwrap(), root);
    let deadline = Instant::now() + Duration::from_secs(300);
    WORK_END.set(deadline).unwrap();
    let helper = PathBuf::from(std::env::var_os("CEC_B10_A6_V6_HELPER").unwrap());
    let engine = root.join("engine/config/genesis.json");
    let blocks = root.join("public/blocks");
    assert!(blocks.join("block-20.json").is_file());
    assert!(!blocks.join("block-21.json").exists());
    let authorization = resume::private_file(&root.join("authorization.json"), 262144);
    let fields: Value = serde_json::from_slice(&authorization).unwrap();
    let profile = cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap();
    let mut loaded = profile
        .load_application(
            &helper,
            &engine,
            id(&fields["engine_genesis_sha256"]),
            id(&fields["config_hash_hex"]),
            Some(&authorization),
            deadline,
        )
        .unwrap();
    let rpc = signed::PublicRpc::new(blocks.clone());
    loaded
        .bind_b10_local_rpc(&engine, id(&fields["engine_genesis_sha256"]), &rpc.url())
        .unwrap();
    let replay = loaded.ledger().replay_history_verifier(&blocks).unwrap();
    let genesis = Arc::new(loaded);
    let writers = (0..4)
        .map(|index| {
            Arc::new(
                DurableWriter::open_nam_with_limits_and_replay_history(
                    config(&root, index),
                    genesis.ledger().clone(),
                    limits(),
                    &replay,
                )
                .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let before = writers
        .iter()
        .map(|w| {
            (
                w.status().unwrap(),
                w.financial_handover_status().unwrap(),
                w.snapshot().unwrap().state_hash(),
                w.checkpoint_record(20).unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let snapshot = writers[0].snapshot().unwrap();
    assert_eq!(snapshot.height(), 19);
    for writer in &writers {
        assert_eq!(writer.snapshot().unwrap().height(), 19);
        assert_eq!(
            writer.snapshot().unwrap().state_hash(),
            snapshot.state_hash()
        );
    }
    let api: SocketAddr = fields["nodes"][0]["api_address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let mut retained = owner_resume::open_stopped(
        &root,
        genesis.clone(),
        &helper,
        &engine,
        &writers,
        api,
        19,
        17,
    )
    .unwrap();
    let receipt = resume::private_file(
        &root.join(format!("requests/{}.receipt", retained.plan)),
        2 * 1024 * 1024,
    );
    assert_eq!(
        receipt,
        resume::private_file(
            &root.join("controls/held-target-publication.receipt"),
            2 * 1024 * 1024
        )
    );
    let verified = Receipt::decode_selected(
        &receipt,
        &snapshot.context(),
        &snapshot.cec_roster_at(20).unwrap(),
        snapshot.descriptor().limits().max_transaction_bytes,
        snapshot.descriptor().receipt_profile(),
    )
    .unwrap();
    assert_eq!(verified.payment, retained.raw);
    let mut entry = Vec::new();
    put_bytes(&mut entry, &receipt).unwrap();
    assert_eq!(
        entry,
        resume::private_file(
            &root.join("controls/held-target-publication.entry"),
            2 * 1024 * 1024
        )
    );
    let request: Value = serde_json::from_slice(&resume::private_file(
        &root.join("driver-decisions/0022-request.json"),
        2 * 1024 * 1024,
    ))
    .unwrap();
    let response: Value = serde_json::from_slice(&resume::private_file(
        &root.join("driver-decisions/0022-response.json"),
        2 * 1024 * 1024,
    ))
    .unwrap();
    let entries = vec![entry];
    let previous = powers(&snapshot, 19);
    let current = powers(&snapshot, 20);
    let next = powers(&snapshot, 21);
    let mut exact = signed::BlockRequest::new(20, snapshot.state_hash(), &entries);
    exact.previous_validators = Some(&previous);
    exact.current_validators = Some(&current);
    exact.next_validators = Some(&next);
    exact.time = Some((328, 123));
    assert_eq!(request, exact.encode());
    assert_eq!(response["height"], 20);
    assert_eq!(response["time_seconds"], 328);
    assert_eq!(response["time_nanos"], 123);
    let context = cec_ledger::BlockContext {
        height: 20,
        time: Some(cec_core::block_context::ConsensusTime {
            seconds: 328,
            nanos: 123,
        }),
        engine_hash: Some(id(&response["block_hash_hex"])),
    };
    let prior = writers[0].checkpoint_record(19).unwrap().unwrap();
    let native = cec_ledger::NativeBlockInput {
        current,
        next,
        evidence_hash: prior.native_input.as_ref().unwrap().evidence_hash,
        evidence: vec![],
    };
    for (_, _, _, pending) in &before {
        if let Some(pending) = pending {
            assert!(!pending.committed);
            assert_eq!(pending.height, 20);
            assert_eq!(pending.entries, entries);
            assert_eq!(pending.engine_block_hash, context.engine_hash.unwrap());
            assert_eq!(pending.time, context.time);
            assert_eq!(pending.native_input.as_ref(), Some(&native));
        }
    }
    let candidate = Candidate::decode(&retained.raw).unwrap();
    let Kind::DposClaim { statement } = &candidate.body.kind else {
        panic!("Target claim")
    };
    let statement = cec_nam::dpos::Statement::decode(statement).unwrap();
    assert_eq!(statement.action, cec_nam::dpos::Action::RequestTarget);
    let claim_anchor_unchanged = statement.checkpoint == snapshot.staking().unwrap().checkpoint();
    let advisory = match snapshot.validate_operational_native_controls(
        &writers[0].crypto(),
        context,
        &entries,
    ) {
        Ok(()) => json!({"ok":true}),
        Err(error) => json!({"ok":false,"error":error.to_string()}),
    };
    let finalized = match snapshot.prepare_with_native_context(
        &writers[0].crypto(),
        context,
        &entries,
        &native,
    ) {
        Ok(prepared) => {
            json!({"ok":true,"prepared_height":20,"input_hash":hex::encode(prepared.input_hash()),"derived_state_hash":hex::encode(prepared.state_hash())})
        }
        Err(error) => json!({"ok":false,"error":error.to_string()}),
    };
    retained.check_unchanged().unwrap();
    let mut stages = Vec::new();
    for (index, (writer, (status, financial, state, pending))) in
        writers.iter().zip(before).enumerate()
    {
        assert_eq!(writer.status().unwrap(), status);
        assert_eq!(writer.financial_handover_status().unwrap(), financial);
        assert_eq!(writer.snapshot().unwrap().state_hash(), state);
        let after = writer.checkpoint_record(20).unwrap();
        assert_eq!(
            after.as_ref().map(|r| (r.input_hash, r.committed)),
            pending.as_ref().map(|r| (r.input_hash, r.committed))
        );
        stages.push(json!({"writer":index,"committed_height":19,"checkpoint20_present":pending.is_some(),"checkpoint20_committed":pending.as_ref().map(|r|r.committed),"known_originals":financial.lifetime_known_originals,"durable_sequence":status.durable_sequence}));
    }
    let record = json!({"status":"A6_H20_EXACT_APPLICATION_DIAGNOSTIC_COMPLETE","root":root,"committed_height":19,"already_signed_target":20,"claim_anchor_unchanged":claim_anchor_unchanged,"advisory":advisory,"authenticated_native_prepare":finalized,"writers":stages,"owner":retained.audit_record(),"new_native_signatures":0,"new_owner_commands":0,"new_plans_or_proofs":0,"guard_sequence_ledger_and_stage_unchanged":true,"derived_public_page_writes_permitted":true});
    retain_json(&root.join("h20-application-audit-after-fix.json"), &record);
    assert_eq!(record["claim_anchor_unchanged"], true);
    assert_eq!(
        record["advisory"]["ok"], true,
        "exact genuine Target must pass ordered proposal fold"
    );
    assert_eq!(
        record["authenticated_native_prepare"]["ok"], true,
        "exact genuine Target must pass authenticated native preparation"
    );
    println!(
        "A6_H20_EXACT_APPLICATION_DIAGNOSTIC {}",
        serde_json::to_string(&record).unwrap()
    );
}
