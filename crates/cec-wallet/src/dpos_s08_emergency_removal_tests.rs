//! Fresh P3 only: authenticated off-epoch removal, original financial obligation.
//! No P1 private store, signing history or financial journey is opened.
use super::*;
use cec_core::handover::{Completion, Manifest};
use cec_nam::{
    note::Opening,
    proof::{NoteTree, Prover, SpendWitness, TransferKind},
};
use rand_core::RngCore;
use sha2::{Digest, Sha256};
type Id = [u8; 32];

fn frame(r: &cec_nam::dpos::admin::EmergencyRemove) -> Vec<u8> {
    let mut bytes = vec![];
    put_bytes(&mut bytes, &r.encode().unwrap()).unwrap();
    bytes
}
fn complete_removal_finance(
    core: &Core,
    old: &Roster,
    target: &Roster,
    bytes: &[u8],
    rc: &Certificate,
) -> Vec<u8> {
    assert_eq!(old.keys().count(), 4);
    assert_eq!(target.keys().count(), 4);
    assert_eq!(active_writer_count(target), 3);
    let removed = core
        .writers
        .iter()
        .position(|w| !active_writer(target, w))
        .unwrap();
    let active = core
        .writers
        .iter()
        .filter(|w| active_writer(target, w))
        .collect::<Vec<_>>();
    assert_ne!(old.authority_tag(), target.authority_tag());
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
    assert_eq!(reports.len(), 4);
    assert!(
        Manifest::new(
            reports
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != removed)
                .map(|(_, r)| r.clone())
                .collect(),
            old,
            target
        )
        .is_err()
    );
    assert!(
        core.writers
            .iter()
            .all(|w| !w.financial_handover_status().unwrap().ready)
    );
    let manifest = Manifest::new(reports, old, target).unwrap();
    let acks = active
        .iter()
        .map(|w| w.install_financial(&manifest).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(acks.len(), 3);
    let incomplete = Completion {
        manifest: manifest.clone(),
        acks: acks[..2].to_vec(),
    };
    assert!(incomplete.verify(old, target).is_err());
    for w in &active {
        assert!(w.release_financial(&incomplete).is_err());
        assert!(!w.financial_handover_status().unwrap().ready);
    }
    let complete = Completion { manifest, acks };
    complete.verify(old, target).unwrap();
    for w in &active {
        w.release_financial(&complete).unwrap();
        assert!(w.financial_handover_status().unwrap().ready);
    }
    let mut publishes = vec![];
    for w in &active {
        let count = w.status().unwrap().reserve_count;
        let continued = vote(w.continue_financial(Phase::Reserve, bytes, None).unwrap());
        target
            .verify_vote(&core.ledger.context(), &continued)
            .unwrap();
        assert_eq!(
            continued,
            vote(w.continue_financial(Phase::Reserve, bytes, None).unwrap())
        );
        assert_eq!(w.status().unwrap().reserve_count, count);
        let published = vote(
            w.continue_financial(Phase::Publish, bytes, Some(&rc.encode().unwrap()))
                .unwrap(),
        );
        assert_eq!(
            published,
            vote(
                w.continue_financial(Phase::Publish, bytes, Some(&rc.encode().unwrap()))
                    .unwrap()
            )
        );
        publishes.push(published);
    }
    let pc = certificate(&core.ledger, target, Phase::Publish, &publishes);
    let mut entry = vec![];
    put_bytes(
        &mut entry,
        &Receipt::encode_selected(bytes, rc, &pc, ReceiptProfile::Nam).unwrap(),
    )
    .unwrap();
    entry
}
fn assert_last_commit(root: &Path, height: u64, old: Id, want_old: bool) {
    let raw: serde_json::Value = serde_json::from_slice(
        &std::fs::read(root.join(format!("signed-public/blocks/block-{height}.json"))).unwrap(),
    )
    .unwrap();
    let addresses = raw["block"]["last_commit"]["signatures"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["validator_address"].as_str())
        .map(str::to_ascii_uppercase)
        .collect::<Vec<_>>();
    let addr = |key: Id| hex::encode_upper(&Sha256::digest(key)[..20]);
    assert_eq!(addresses.contains(&addr(old)), want_old);
}

// Exact continuation of an original P3 H5 cut. No genesis, candidate, admin
// request, reservation or prior signature is regenerated. Public replay checks
// the original state before any next financial report is emitted.
fn resume_original_at_five(root: &Path) -> (Core, Vec<u8>, Certificate) {
    let observed = root.join("continuation-public-at-five");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&observed)
        .unwrap();
    let mut core = Core::observe_s07_prefix(root, &observed, 5, 5);
    let state = core.ledger.staking().unwrap();
    assert!(state.config().emergency_removal());
    let receipt = state.emergency_removal_receipt().unwrap();
    assert_eq!(
        (
            receipt.accepted_height,
            receipt.emitted_height,
            receipt.effective_height
        ),
        (3, Some(3), Some(5))
    );
    assert!(state.serious_events().is_empty());
    core.writers = (0..4)
        .map(|i| {
            DurableWriter::open_nam_with_limits(config(root, i), core.initial.clone(), limits())
                .unwrap()
        })
        .collect();
    for w in &core.writers {
        assert_eq!(w.snapshot().unwrap().state_hash(), core.ledger.state_hash());
        assert!(w.checkpoint_record(3).unwrap().unwrap().committed);
        assert!(!w.financial_handover_status().unwrap().ready);
    }
    let original = core.initial.cec_roster_at(1).unwrap();
    let transition = core.writers[0].handover_transition().unwrap();
    // The first original report is durably signed once. The ordinary handover
    // below retries that exact report; its authenticated dependencies retain T/RC.
    let report = core.writers[0].seal_financial(&transition).unwrap();
    assert_eq!(report.dependencies.len(), 1);
    let mut reader = cec_core::wire::Reader::new(
        &report.dependencies[0],
        cec_core::handover::MAX_DEPENDENCY_BYTES,
    )
    .unwrap();
    let tag = b"CEC-P4-DEPENDENCY-1\0";
    assert_eq!(reader.take(tag.len()).unwrap(), tag);
    let bytes = reader
        .bytes(cec_core::handover::MAX_DEPENDENCY_BYTES)
        .unwrap()
        .to_vec();
    let count = reader.u8().unwrap();
    let mut rc = None;
    for _ in 0..count {
        let phase = reader.u8().unwrap();
        let raw = reader
            .bytes(cec_core::handover::MAX_DEPENDENCY_BYTES)
            .unwrap();
        if phase == Phase::Reserve as u8 {
            assert!(rc.is_none());
            rc = Some(Certificate::decode(raw, &original).unwrap());
        }
    }
    reader.finish().unwrap();
    let rc = rc.unwrap();
    let candidate = Candidate::decode(&bytes).unwrap();
    assert_eq!(rc.tx_id(), candidate.identity().unwrap());
    rc.verify(&core.initial.context(), &original).unwrap();
    assert_eq!(
        core.ledger
            .spends()
            .get(&candidate.body.nullifiers[0].bytes()),
        None
    );
    assert_eq!(core.ledger.staking().unwrap().funded_fee_atoms(), 0);
    core.root = root.to_path_buf();
    core.proof_count = 1;
    let mut keys = vec![];
    for member in core.initial.descriptor().members() {
        let path = root.join(format!(
            "native-consensus-{}.key",
            hex::encode(member.comet_public_key)
        ));
        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert!(meta.is_file() && !meta.file_type().is_symlink());
        assert_eq!(std::os::unix::fs::MetadataExt::mode(&meta) & 0o777, 0o600);
        let seed = std::fs::read(path).unwrap();
        assert_eq!(seed.len(), 32);
        keys.push(hex::encode(seed));
    }
    let signed = core.signed.as_mut().unwrap();
    let binary = PathBuf::from(std::env::var_os("CEC_S07_FIXTURE_BIN").unwrap());
    let mut driver =
        SignedDriver::with_timeout(&binary, &signed.public_root, Duration::from_secs(600));
    let response=driver.call(serde_json::json!({"op":"resume_emergency_removal","genesis_sha256":hex::encode(signed.genesis.engine_sha256()),"tip_block_hash_hex":hex::encode(core.ledger.block_context().engine_hash.unwrap()),"native_key_seeds_hex":keys}));
    assert_eq!(response["op"], "resume_emergency_removal");
    assert_eq!(response["height"], 5);
    signed.driver = Some(driver);
    (core, bytes, rc)
}

#[test]
#[ignore = "S08-P3 fresh emergency removal; sole build/signing owner; 600-second budget"]
fn emergency_removal_genuine_admin_stage_finance_historical_evidence_and_public_replay() {
    let started = Instant::now();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local/dpos-s08-emergency-removal")
        .canonicalize()
        .unwrap();
    if let Some(selected) = std::env::var_os("CEC_S08_P3_RESUME_ROOT") {
        let root = PathBuf::from(selected).canonicalize().unwrap();
        assert_eq!(root.parent(), Some(parent.as_path()));
        assert!(
            root.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("joined-")
        );
        assert!(!root.join("financial-result.json").exists());
        let (core, bytes, rc) = resume_original_at_five(&root);
        finish_original_at_five(core, root, bytes, rc, started, true);
        return;
    }
    let mut nonce = [0; 16];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let root = parent.join(format!("joined-{}", hex::encode(nonce)));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    eprintln!(
        "S08_P3 root={} blocks=8 transfer_proofs=1 stage_reopens=1 budget_seconds=600 specialized_offline_one_second",
        root.display()
    );
    let mut seeds = [[0; 32]; 3];
    for s in &mut seeds {
        rand_core::OsRng.fill_bytes(s);
    }
    let [old_owner, liquid, operator] = seeds.map(|s| crate::nam_spending_secret(&s).unwrap());
    let mut core = Core::new_s08_emergency_removal(&root, old_owner, liquid, operator);
    let initial = core.initial.clone();
    let pool = core.own_pool;
    let r = core.emergency_removal_request(pool);
    let admin = frame(&r);
    let original_descriptor = initial.descriptor().bytes().to_vec();
    let old_roster = initial.cec_roster_at(1).unwrap();
    let cec_keys = old_roster.keys().collect::<Vec<_>>();
    assert_eq!(cec_keys.len(), 4);
    assert_eq!(initial.staking().unwrap().config().epoch_blocks(), 5);
    assert!(!initial.descriptor().network_admission_allowed());
    // One genuine original candidate is sufficient for carried money/history.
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
        .find(|(_, o)| o.owner == owner(liquid))
        .unwrap();
    let tree = NoteTree::new(
        &initial
            .commitments()
            .iter()
            .map(|c| FieldBytes::new(*c).unwrap())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let output = Opening::new(NATIVE, input.amount - 1, owner(liquid)).unwrap();
    let bytes = Prover::new(initial.descriptor().nam_artifacts())
        .unwrap()
        .build(
            initial.descriptor().nam_context(),
            TransferKind::Payment,
            vec![
                SpendWitness::new(
                    input,
                    liquid.field(),
                    tree.membership(position as u32).unwrap(),
                )
                .unwrap(),
            ],
            &[output],
            1,
        )
        .unwrap();
    let candidate = Candidate::decode(&bytes).unwrap();
    core.proof_count += 1;
    let votes = core
        .writers
        .iter()
        .map(|w| vote(w.reserve(&bytes).unwrap()))
        .collect::<Vec<_>>();
    let rc = certificate(&initial, &old_roster, Phase::Reserve, &votes);
    let original_publish = vote(
        core.writers[0]
            .publish(&bytes, &rc.encode().unwrap())
            .unwrap(),
    );
    old_roster
        .verify_vote(&initial.context(), &original_publish)
        .unwrap();

    for h in 1..3 {
        core.apply_signed_at(None, 99 + h, 123, None, false);
    }
    let before = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(pool)
        .unwrap();
    let promised = core.ledger.staking().unwrap().authority_at(4).unwrap();
    core.apply_signed_entries_at(vec![admin.clone()], 102, 123, None, None, true);
    let receipt = core
        .ledger
        .staking()
        .unwrap()
        .emergency_removal_receipt()
        .unwrap();
    assert_eq!(
        (
            receipt.accepted_height,
            receipt.emitted_height,
            receipt.effective_height
        ),
        (3, Some(3), None)
    );
    assert_eq!(
        core.ledger.staking().unwrap().authority_at(4).unwrap(),
        promised
    );
    assert!(!core.ledger.staking().unwrap().is_retired(pool));
    assert!(core.ledger.staking().unwrap().is_disabled(pool));
    assert!(
        !core
            .ledger
            .staking()
            .unwrap()
            .consensus_key_tombstoned(r.consensus)
    );
    core.apply_signed_at(None, 103, 123, None, false);
    let through_four = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(pool)
        .unwrap();
    assert!(
        core.ledger
            .staking()
            .unwrap()
            .authority_at(4)
            .unwrap()
            .iter()
            .any(|p| p.pool == pool)
    );
    core.apply_signed_at(None, 104, 123, None, false);
    let state = core.ledger.staking().unwrap();
    assert!(
        !state
            .authority_at(5)
            .unwrap()
            .iter()
            .any(|p| p.pool == pool)
    );
    assert_eq!(
        state.emergency_removal_receipt().unwrap().effective_height,
        Some(5)
    );
    assert_eq!(
        state
            .authority_at(1)
            .unwrap()
            .iter()
            .find(|p| p.pool == pool)
            .unwrap()
            .consensus,
        r.consensus
    );
    let after = state.diagnostics_for(pool).unwrap();
    assert_eq!(before.operator_units, after.operator_units);
    assert_eq!(before.delegator_units, after.delegator_units);
    assert_eq!(after.funded_rewards, through_four.funded_rewards);
    assert!(state.serious_events().is_empty());
    assert_eq!(state.locked_treasury(), dpos::Units::ZERO);
    assert_eq!(core.ledger.descriptor().bytes(), original_descriptor);
    assert_last_commit(&root, 5, r.consensus, true);
    finish_original_at_five(core, root, bytes, rc, started, false);
}

fn finish_original_at_five(
    mut core: Core,
    root: PathBuf,
    bytes: Vec<u8>,
    rc: Certificate,
    started: Instant,
    resumed: bool,
) {
    let initial = core.initial.clone();
    let r = core
        .ledger
        .staking()
        .unwrap()
        .emergency_removal_receipt()
        .unwrap()
        .request
        .clone();
    let pool = r.pool;
    let admin = frame(&r);
    let old_roster = initial.cec_roster_at(1).unwrap();
    let cec_keys = old_roster.keys().collect::<Vec<_>>();
    let candidate = Candidate::decode(&bytes).unwrap();
    let target = core.ledger.cec_roster_at(6).unwrap();
    assert!(target.keys().all(|k| cec_keys.contains(&k)));
    let carried = complete_removal_finance(&core, &old_roster, &target, &bytes, &rc);
    core.apply_signed_entries_at(vec![carried], 105, 123, None, None, false);
    assert_last_commit(&root, 6, r.consensus, false);
    assert_eq!(
        core.ledger
            .spends()
            .get(&candidate.body.nullifiers[0].bytes()),
        Some(&candidate.identity().unwrap())
    );
    assert_eq!(core.ledger.staking().unwrap().funded_fee_atoms(), 1);
    std::fs::write(root.join("financial-result.json"),serde_json::to_vec_pretty(&serde_json::json!({"R":3,"E":5,"included_height":6,"candidate":hex::encode(candidate.identity().unwrap()),"fee_atoms":1,"proofs":1,"old_reports":4,"target_acks":3,"stage_reopens":1})).unwrap()).unwrap();
    core.apply_signed_at(
        None,
        106,
        123,
        Some(SignedEvidence {
            case: "duplicate_vote",
            reference_height: 1,
            conflicting_height: 1,
            duplicate_consensus: Some(r.consensus),
        }),
        false,
    );
    let state = core.ledger.staking().unwrap();
    let event = state.serious_event(pool).unwrap();
    assert_eq!(event.validator, pool);
    assert_eq!(event.historical_consensus, r.consensus);
    assert_eq!(event.attribution_height, 1);
    let event_identity = event.identity;
    assert_eq!(state.serious_events().len(), 1);
    assert!(state.consensus_key_tombstoned(r.consensus));
    let assessment = state.monetary_assessment(pool).unwrap();
    let paid = state.penalty_outflows();
    let held = state.held_penalty_outflows();
    let penalties = paid
        .values()
        .chain(held.values())
        .try_fold(dpos::Units::ZERO, |sum, n| sum.checked_add(*n))
        .unwrap();
    assert_eq!(assessment.collected, penalties);
    assert_eq!(
        assessment.nominal,
        assessment.collected.checked_add(assessment.debt).unwrap()
    );
    assert_eq!(state.locked_treasury(), penalties);
    assert!(penalties > dpos::Units::ZERO);
    let nominal = assessment.nominal.get();
    let debt = assessment.debt.get();
    let actual_bytes = state.encode().unwrap().len();
    let bound_bytes = state.maximum_encoded_bytes().unwrap();
    assert!(actual_bytes <= bound_bytes && bound_bytes <= 16 * 1024 * 1024);
    let f = core.ledger.state_hash();
    let f_staking = state.encode().unwrap();
    let accepted = state.emergency_removal_receipt().unwrap().clone();
    std::fs::write(root.join("F7-staking.bin"), &f_staking).unwrap();
    core.apply_signed_entries_at(vec![admin], 107, 123, None, None, false);
    assert_eq!(
        core.ledger.staking().unwrap().emergency_removal_receipt(),
        Some(&accepted)
    );
    let f1 = core.ledger.state_hash();
    core.finish_signed();
    let mut facts = serde_json::json!({"scope":"S08-P3 genuine signed offline emergency removal","R":3,"H":3,"E":5,"F":7,"F1":8,"blocks":8,"proofs":core.proof_count,"genesis_owner_proofs":2,"original_admin_signatures":1,"financial_signatures":{"original_reserve":4,"original_publish":1,"old_reports":4,"target_acks":3,"continued_reserve":3,"continued_publish":3},"old_reports":4,"target_acks":3,"stage_reopens":1,"candidate":hex::encode(candidate.identity().unwrap()),"removal":hex::encode(r.identity().unwrap()),"F_state":hex::encode(f),"F1_state":hex::encode(f1),"historical_event":hex::encode(event_identity),"event_attribution":1,"event_finalized":7,"nominal_quanta":nominal,"collected_quanta":penalties.get(),"debt_quanta":debt,"actual_staking_bytes":actual_bytes,"maximum_staking_bytes":bound_bytes,"owner_operations_after_evidence":0,"continued_original_H5":resumed,"continuation_new_proofs":0,"elapsed_ms":started.elapsed().as_millis()});
    std::fs::write(
        root.join("joined-result-before-public.json"),
        serde_json::to_vec_pretty(&facts).unwrap(),
    )
    .unwrap();
    let copied = root.join("public-only");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&copied)
        .unwrap();
    for name in ["descriptor.json", "genesis.bin", "pins.json"] {
        std::fs::copy(root.join(name), copied.join(name)).unwrap();
    }
    let public = copied.join("signed-public");
    std::fs::create_dir(&public).unwrap();
    std::fs::create_dir(public.join("blocks")).unwrap();
    for (name, data) in signed_public_files(&root.join("signed-public"), 8).unwrap() {
        std::fs::write(public.join(name), data).unwrap();
    }
    let observe = root.join("fresh-observation");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&observe)
        .unwrap();
    let observed = Core::observe_s07_prefix(&copied, &observe, 7, 8);
    assert_eq!(observed.ledger.state_hash(), f);
    assert_eq!(observed.pages.state_hash(), f);
    assert_eq!(
        observed.ledger.staking().unwrap().encode().unwrap(),
        f_staking
    );
    assert!(observed.writers.is_empty());
    assert_eq!(observed.proof_count, 0);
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
    assert_eq!(follow.height, 8);
    assert_eq!(follow.state_hash, f1);
    let required = public.join("blocks/validators-5.json");
    let saved = std::fs::read(&required).unwrap();
    std::fs::remove_file(&required).unwrap();
    assert!(
        VerifiedReplay::replay_until(
            &signed.genesis,
            &signed.helper,
            &public.join("engine-genesis.json"),
            &public.join("blocks"),
            7,
            Instant::now() + Duration::from_secs(120)
        )
        .is_err()
    );
    std::fs::write(required, saved).unwrap();
    let block3 = public.join("blocks/block-3.json");
    let original = std::fs::read(&block3).unwrap();
    let mut tampered: serde_json::Value = serde_json::from_slice(&original).unwrap();
    let encoded = tampered["block"]["data"]["txs"][0].as_str().unwrap();
    let mut control = cec_api::decode(encoded, 512 * 1024).unwrap();
    let last = control.len() - 1;
    control[last] ^= 1;
    tampered["block"]["data"]["txs"][0] = serde_json::json!(cec_api::encode(&control));
    std::fs::write(&block3, serde_json::to_vec(&tampered).unwrap()).unwrap();
    assert!(
        VerifiedReplay::replay_until(
            &signed.genesis,
            &signed.helper,
            &public.join("engine-genesis.json"),
            &public.join("blocks"),
            7,
            Instant::now() + Duration::from_secs(120)
        )
        .is_err()
    );
    std::fs::write(&block3, original).unwrap();
    facts["missing_required_validator_refused"] = serde_json::json!(true);
    facts["tampered_control_refused"] = serde_json::json!(true);
    facts["public_F_F1_replay"] = serde_json::json!("PASS");
    facts["elapsed_ms"] = serde_json::json!(started.elapsed().as_millis());
    std::fs::write(
        root.join("result.json"),
        serde_json::to_vec_pretty(&facts).unwrap(),
    )
    .unwrap();
    drop(observed);
    drop(core);
    assert!(started.elapsed() < Duration::from_secs(600));
    eprintln!(
        "S08_P3_COMPONENT_PASS root={} elapsed_ms={}",
        root.display(),
        started.elapsed().as_millis()
    );
}
