//! One fresh signed offline retirement/handover path. No native/provider service
//! or historical signing store is opened. All cryptographic authorities are real.
use super::*;
use cec_core::handover::{Completion, Manifest};
use cec_nam::{
    note::Opening,
    proof::{NoteTree, Prover, SpendWitness, TransferKind},
};
use rand_core::RngCore;

fn framed(request: &cec_nam::dpos::admin::Retire) -> Vec<u8> {
    let mut out = vec![];
    put_bytes(&mut out, &request.encode().unwrap()).unwrap();
    out
}

#[test]
#[ignore = "S08-P1 exact original new-store Stage reconciliation; zero signing or proofs"]
fn retirement_reconcile_original_stage_after_commit_dispatch_fix() {
    let root =
        PathBuf::from(std::env::var_os("CEC_S08_STAGE_ROOT").expect("exact original S08 root"))
            .canonicalize()
            .unwrap();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local/dpos-s08-retirement")
        .canonicalize()
        .unwrap();
    assert_eq!(root.parent(), Some(parent.as_path()));
    assert!(
        root.file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("joined-")
    );
    assert!(!root.join("stage-reconciled.json").exists());
    let observed_root = root.join("stage-public-observation");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&observed_root)
        .unwrap();
    let observed = Core::observe_s07_prefix(&root, &observed_root, 5, 5);
    assert!(observed.writers.is_empty());
    let writer =
        DurableWriter::open_nam_with_limits(config(&root, 0), observed.initial.clone(), limits())
            .unwrap();
    assert_eq!(writer.snapshot().unwrap().height(), 4);
    let staged = writer.checkpoint_record(5).unwrap().unwrap();
    assert!(!staged.committed);
    let raw: serde_json::Value = serde_json::from_slice(
        &std::fs::read(root.join("signed-public/blocks/block-5.json")).unwrap(),
    )
    .unwrap();
    let entries = raw["block"]["data"]["txs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| cec_api::decode(row.as_str().unwrap(), 512 * 1024).unwrap())
        .collect::<Vec<_>>();
    let context = observed.ledger.block_context();
    let native = observed
        .ledger
        .staking()
        .unwrap()
        .finalized_native_input(5)
        .unwrap();
    let exact = writer
        .prepare_checkpoint_with_native_context(
            context,
            &entries,
            context.engine_hash.unwrap(),
            &native,
        )
        .unwrap();
    assert_eq!(exact, staged);
    let reserved_before = writer.status().unwrap().reserve_count;
    writer.commit_checkpoint(5, staged.input_hash).unwrap();
    assert_eq!(
        writer.snapshot().unwrap().state_hash(),
        observed.ledger.state_hash()
    );
    let exact = writer
        .prepare_checkpoint_with_native_context(
            context,
            &entries,
            context.engine_hash.unwrap(),
            &native,
        )
        .unwrap();
    assert!(exact.committed);
    assert_eq!(exact.input_hash, staged.input_hash);
    assert_eq!(writer.status().unwrap().reserve_count, reserved_before);
    let receipt = writer
        .snapshot()
        .unwrap()
        .staking()
        .unwrap()
        .retirement_receipt()
        .unwrap()
        .clone();
    assert_eq!(
        (
            receipt.accepted_height,
            receipt.accepted_operation,
            receipt.emitted_height,
            receipt.effective_height
        ),
        (5, 1, Some(5), None)
    );
    drop(writer);
    std::fs::write(root.join("stage-reconciled.json"), serde_json::to_vec_pretty(&serde_json::json!({
        "passed":true,"same_writer":true,"interruption_cases":1,"new_signatures":0,"new_proofs":0,
        "R":5,"H":5,"E_observed":false,"retained_reservations":reserved_before,
        "state_hash":hex::encode(observed.ledger.state_hash()),"original_failure":"journey-01.log: Activate financial receipt dispatch"
    })).unwrap()).unwrap();
    eprintln!("S08_STAGE_RECONCILIATION_PASS root={}", root.display());
}

#[test]
#[ignore = "S08-P1 fresh signed component; primary build/signing owner; 600-second budget"]
fn retirement_genuine_admin_stage_handover_and_independent_replay() {
    let started = Instant::now();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/dpos-s08-retirement");
    assert!(parent.is_dir());
    let mut nonce = [0; 16];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let root = parent
        .canonicalize()
        .unwrap()
        .join(format!("joined-{}", hex::encode(nonce)));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    eprintln!(
        "S08_P1 root={} offline-specialized-one-second blocks=12 proofs=3 budget_seconds=600",
        root.display()
    );
    let mut seeds = [[0; 32]; 3];
    for seed in &mut seeds {
        rand_core::OsRng.fill_bytes(seed);
    }
    let [old_secret, liquid_secret, operator] =
        seeds.map(|s| crate::nam_spending_secret(&s).unwrap());
    let mut core = Core::new_s08(&root, old_secret, liquid_secret, operator);
    let reused_stage = std::env::var_os("CEC_S08_STAGE_EVIDENCE").map(PathBuf::from);
    if let Some(path) = &reused_stage {
        let facts: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(facts["passed"], true);
        assert_eq!(facts["same_writer"], true);
        assert_eq!(facts["interruption_cases"], 1);
        assert_eq!(facts["new_signatures"], 0);
    }
    let initial = core.initial.clone();
    let retired = core.own_pool;
    assert!(initial.staking().unwrap().config().retirement());
    assert!(initial.staking().unwrap().config().pr01_h());
    assert_eq!(initial.staking().unwrap().config().epoch_blocks(), 5);
    assert!(!initial.descriptor().network_admission_allowed());
    let pool_before = initial.staking().unwrap().diagnostics_for(retired).unwrap();
    // One genuine ordinary candidate creates the carried Reserve/Publish facts.
    // Its original note and proof remain valid while empty/admin blocks progress.
    let (position, input) = (0..initial.tree_size())
        .map(|i| {
            (
                i,
                initial
                    .descriptor()
                    .nam_genesis()
                    .opening(i as usize)
                    .unwrap(),
            )
        })
        .find(|(_, o)| o.owner == owner(liquid_secret))
        .unwrap();
    let tree = NoteTree::new(
        &initial
            .commitments()
            .iter()
            .map(|c| FieldBytes::new(*c).unwrap())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let output = Opening::new(NATIVE, input.amount - 1, owner(liquid_secret)).unwrap();
    let prover = Prover::new(initial.descriptor().nam_artifacts()).unwrap();
    let candidate_bytes = prover
        .build(
            initial.descriptor().nam_context(),
            TransferKind::Payment,
            vec![
                SpendWitness::new(
                    input,
                    liquid_secret.field(),
                    tree.membership(position as u32).unwrap(),
                )
                .unwrap(),
            ],
            &[output],
            1,
        )
        .unwrap();
    let candidate = Candidate::decode(&candidate_bytes).unwrap();
    core.proof_count += 1;
    let old_roster = initial.cec_roster_at(1).unwrap();
    let original_reserves = core
        .writers
        .iter()
        .map(|w| vote(w.reserve(&candidate_bytes).unwrap()))
        .collect::<Vec<_>>();
    let old_rc = certificate(&initial, &old_roster, Phase::Reserve, &original_reserves);
    let original_publish = vote(
        core.writers[0]
            .publish(&candidate_bytes, &old_rc.encode().unwrap())
            .unwrap(),
    );
    old_roster
        .verify_vote(&initial.context(), &original_publish)
        .unwrap();
    for h in 1..5 {
        core.apply_signed_at(None, 99 + h, 123, None, false);
    }
    // One funded entry supplies the actual same-block order witness. It uses
    // the separate ten-atom fixture note, leaving the carried candidate exact.
    let state = core.ledger.staking().unwrap();
    let source = [82; 32];
    let pending = state
        .pending_entry_metadata(
            retired,
            gp::Role::Delegation,
            dpos::Units::from_atoms(2).unwrap(),
            source,
        )
        .unwrap();
    let witness = Witness::deposit(
        state.binding(),
        state.checkpoint(),
        source,
        liquid_secret.field(),
        pending,
        core.ledger.descriptor().nam_context().identity(),
        FieldBytes::new(core.ledger.root()).unwrap(),
    )
    .unwrap();
    let (entry_position, entry_input) = (0..initial.tree_size())
        .map(|i| {
            (
                i,
                initial
                    .descriptor()
                    .nam_genesis()
                    .opening(i as usize)
                    .unwrap(),
            )
        })
        .find(|(_, o)| o.owner == owner(liquid_secret) && o.amount == 10)
        .unwrap();
    let change = Opening::new(NATIVE, 8, owner(liquid_secret)).unwrap();
    let deposit = prover
        .fund_claim(
            initial.descriptor().nam_context(),
            &core.proofs,
            &witness,
            vec![
                SpendWitness::new(
                    entry_input,
                    liquid_secret.field(),
                    tree.membership(entry_position as u32).unwrap(),
                )
                .unwrap(),
            ],
            &[change],
            0,
        )
        .unwrap();
    core.proof_count += 2; // one owner proof and one genuine monetary funding proof
    let deposit_entry = core.certified_entries(Some(&deposit)).remove(0);
    let deposit_id = core.ledger.entry_id(&deposit_entry).unwrap();
    // Client request identity permits cheap genuine admin signing, without
    // regenerating a monetary proof merely to choose canonical operation order.
    let request = (0..4096)
        .map(|_| core.retirement_request(retired))
        .find(|r| r.identity().unwrap() > deposit_id)
        .expect("canonical entry-before-admin identity");
    let admin_entry = framed(&request);
    let promised = core.ledger.staking().unwrap().authority_at(6).unwrap();
    let before_ledger = core.ledger.clone();
    let before_hash = before_ledger.state_hash();
    core.apply_signed_entries_at(
        vec![deposit_entry.clone(), admin_entry.clone()],
        104,
        123,
        None,
        None,
        reused_stage.is_none(),
    );
    let (context, _, native) = core.journal.last().unwrap();
    // Reuse the actual authenticated H5 context, but evaluate the reversed
    // proposed operations on the unchanged H4 parent. Refusal is admission,
    // before the invalid batch's ordering check; no prefix is committed.
    assert!(matches!(
        before_ledger.prepare_with_native_context(
            &core.crypto,
            *context,
            &[admin_entry.clone(), deposit_entry],
            native
        ),
        Err(cec_ledger::LedgerError::Staking(
            dpos::Reject::Authorization
        ))
    ));
    assert_eq!(before_ledger.state_hash(), before_hash);
    let other_pool = before_ledger
        .staking()
        .unwrap()
        .pool_ids()
        .into_iter()
        .find(|p| *p != retired)
        .unwrap();
    let mut double_admin = vec![
        admin_entry.clone(),
        framed(&core.retirement_request(other_pool)),
    ];
    double_admin.sort_by_key(|entry| before_ledger.entry_id(entry).unwrap());
    assert!(matches!(
        before_ledger.prepare_with_native_context(&core.crypto, *context, &double_admin, native),
        Err(cec_ledger::LedgerError::Staking(dpos::Reject::Conflict))
    ));
    assert_eq!(before_ledger.state_hash(), before_hash);
    let r = core.ledger.staking().unwrap().retirement_receipt().unwrap();
    assert_eq!(
        (r.accepted_height, r.emitted_height, r.effective_height),
        (5, Some(5), None)
    );
    assert_eq!(
        core.ledger.staking().unwrap().authority_at(6).unwrap(),
        promised
    );
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .authority_at(7)
            .unwrap()
            .len(),
        3
    );
    core.apply_signed_at(None, 105, 123, None, false);
    let through_e_minus_one = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(retired)
        .unwrap();
    core.apply_signed_at(None, 106, 123, None, false);
    let state = core.ledger.staking().unwrap();
    assert_eq!(
        state.retirement_receipt().unwrap().effective_height,
        Some(7)
    );
    let after = state.diagnostics_for(retired).unwrap();
    assert_eq!(after.funded_rewards, through_e_minus_one.funded_rewards);
    assert_eq!(after.operator_units, pool_before.operator_units);
    assert!(after.delegator_units >= pool_before.delegator_units);
    assert_eq!(
        after.funded_deposits,
        u128::from(dpos::Units::from_atoms(2).unwrap().get())
    );
    assert!(state.serious_events().is_empty());
    let receipt = state.retirement_receipt().unwrap().clone();
    let target = core.ledger.cec_roster_at(8).unwrap();
    let retired_writer = core
        .writers
        .iter()
        .position(|w| !active_writer(&target, w))
        .unwrap();
    let active = core
        .writers
        .iter()
        .filter(|w| active_writer(&target, w))
        .collect::<Vec<_>>();
    assert_eq!(active.len(), 3);
    assert!(
        core.writers
            .iter()
            .all(|w| !w.financial_handover_status().unwrap().ready)
    );
    let transition = core.writers[0].handover_transition().unwrap();
    let reports = core
        .writers
        .iter()
        .map(|w| w.seal_financial(&transition).unwrap())
        .collect::<Vec<_>>();
    let incomplete_reports = reports
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != retired_writer)
        .map(|(_, r)| r.clone())
        .collect();
    assert!(Manifest::new(incomplete_reports, &old_roster, &target).is_err());
    assert!(
        core.writers
            .iter()
            .all(|w| !w.financial_handover_status().unwrap().ready)
    );
    let manifest = Manifest::new(reports, &old_roster, &target).unwrap();
    let acks = active
        .iter()
        .map(|w| w.install_financial(&manifest).unwrap())
        .collect::<Vec<_>>();
    let missing_ack = Completion {
        manifest: manifest.clone(),
        acks: acks[..2].to_vec(),
    };
    assert!(missing_ack.verify(&old_roster, &target).is_err());
    for w in &active {
        assert!(w.release_financial(&missing_ack).is_err());
        assert!(!w.financial_handover_status().unwrap().ready);
    }
    let completion = Completion { manifest, acks };
    completion.verify(&old_roster, &target).unwrap();
    for w in &active {
        w.release_financial(&completion).unwrap();
        assert!(w.financial_handover_status().unwrap().ready);
    }
    assert!(
        !core.writers[retired_writer]
            .financial_handover_status()
            .unwrap()
            .ready
    );
    // Original restrictions survive; exact continuation signatures retry exactly.
    let mut publishes = vec![];
    for w in &active {
        let reserves_before = w.status().unwrap().reserve_count;
        let continued = vote(
            w.continue_financial(Phase::Reserve, &candidate_bytes, None)
                .unwrap(),
        );
        target.verify_vote(&initial.context(), &continued).unwrap();
        assert_eq!(
            continued,
            vote(
                w.continue_financial(Phase::Reserve, &candidate_bytes, None)
                    .unwrap()
            )
        );
        assert_eq!(w.status().unwrap().reserve_count, reserves_before);
        let publish = vote(
            w.continue_financial(
                Phase::Publish,
                &candidate_bytes,
                Some(&old_rc.encode().unwrap()),
            )
            .unwrap(),
        );
        assert_eq!(
            publish,
            vote(
                w.continue_financial(
                    Phase::Publish,
                    &candidate_bytes,
                    Some(&old_rc.encode().unwrap())
                )
                .unwrap()
            )
        );
        publishes.push(publish);
    }
    let pc = certificate(&core.ledger, &target, Phase::Publish, &publishes);
    let mut carried = vec![];
    put_bytes(
        &mut carried,
        &Receipt::encode_selected(&candidate_bytes, &old_rc, &pc, ReceiptProfile::Nam).unwrap(),
    )
    .unwrap();
    core.apply_signed_entries_at(vec![carried], 107, 123, None, None, false);
    assert!(
        core.ledger
            .spends()
            .contains_key(&candidate.body.nullifiers[0].bytes())
    );
    assert_eq!(core.ledger.staking().unwrap().funded_fee_atoms(), 1);
    // Later genuine security evidence remains authoritative, even with finance closed.
    let excluded = core.ledger.staking().unwrap().authority_at(9).unwrap()[0].clone();
    core.apply_signed_at(
        None,
        108,
        123,
        Some(SignedEvidence {
            case: "duplicate_vote",
            reference_height: 1,
            conflicting_height: 1,
            duplicate_consensus: Some(excluded.consensus),
        }),
        false,
    );
    for h in 10..=11 {
        core.apply_signed_at(None, 99 + h, 123, None, false);
    }
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .authority_at(11)
            .unwrap()
            .len(),
        2
    );
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .serious_event(excluded.pool)
            .is_some()
    );
    assert_eq!(
        core.ledger.staking().unwrap().retirement_receipt(),
        Some(&receipt)
    );
    assert!(
        core.writers
            .iter()
            .all(|w| !w.financial_handover_status().unwrap().ready)
    );
    let f_hash = core.ledger.state_hash();
    let f_staking = core.ledger.staking().unwrap().encode().unwrap();
    std::fs::write(root.join("F11-staking.bin"), &f_staking).unwrap();
    core.apply_signed_entries_at(vec![admin_entry], 111, 123, None, None, false);
    let f1_hash = core.ledger.state_hash();
    core.finish_signed();
    // Public-only copied history: no identities, keys, writer DB or private guard.
    let copy = root.join("public-only");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&copy)
        .unwrap();
    for name in ["descriptor.json", "genesis.bin", "pins.json"] {
        std::fs::copy(root.join(name), copy.join(name)).unwrap();
    }
    let public = copy.join("signed-public");
    std::fs::create_dir(&public).unwrap();
    std::fs::create_dir(public.join("blocks")).unwrap();
    for (name, bytes) in signed_public_files(&root.join("signed-public"), 12).unwrap() {
        std::fs::write(public.join(name), bytes).unwrap();
    }
    let observe = root.join("fresh-observation");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&observe)
        .unwrap();
    let observed = Core::observe_s07_prefix(&copy, &observe, 11, 12);
    assert!(observed.writers.is_empty());
    assert_eq!(observed.proof_count, 0);
    assert_eq!(observed.ledger.state_hash(), f_hash);
    assert_eq!(
        observed.ledger.staking().unwrap().encode().unwrap(),
        f_staking
    );
    assert_eq!(observed.pages.state_hash(), f_hash);
    let signed = observed.signed.as_ref().unwrap();
    let follow = observed
        .signed_replay()
        .verify_follow_on_until(
            &signed.genesis,
            &signed.helper,
            &public.join("engine-genesis.json"),
            &public.join("blocks"),
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
    assert_eq!(follow.height, 12);
    assert_eq!(follow.state_hash, f1_hash);
    let missing = public.join("blocks/block-5.json");
    let saved = std::fs::read(&missing).unwrap();
    std::fs::remove_file(&missing).unwrap();
    assert!(
        VerifiedReplay::replay_until(
            &signed.genesis,
            &signed.helper,
            &public.join("engine-genesis.json"),
            &public.join("blocks"),
            11,
            Instant::now() + Duration::from_secs(120)
        )
        .is_err()
    );
    std::fs::write(&missing, saved).unwrap();
    std::fs::write(root.join("result.json"), serde_json::to_vec_pretty(&serde_json::json!({
        "scope":"S08-P1 genuine signed offline component", "R":5,"H":5,"E":7,"F":11,"F1":12,
        "old_reports":4,"target_acks":3,"proofs":core.proof_count,"funded_entry_atoms":2,"same_block_entry_before_admin":true,"stage_reopens":usize::from(reused_stage.is_none()),"reused_stage_evidence":reused_stage,
        "retirement":hex::encode(request.identity().unwrap()), "F_state":hex::encode(f_hash),"F1_state":hex::encode(f1_hash),
        "security_two_members":true,"owner_operations_under_two":0,"elapsed_ms":started.elapsed().as_millis()
    })).unwrap()).unwrap();
    drop(observed);
    drop(core);
    assert!(started.elapsed() < Duration::from_secs(600));
    eprintln!(
        "S08_P1_COMPONENT_PASS root={} elapsed_ms={}",
        root.display(),
        started.elapsed().as_millis()
    );
}
