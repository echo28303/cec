//! Fresh P2 only: checked rotation, signed native history, original CEC finance.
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

fn frame(r: &cec_nam::dpos::admin::Rotate) -> Vec<u8> {
    let mut bytes = vec![];
    put_bytes(&mut bytes, &r.encode().unwrap()).unwrap();
    bytes
}
fn complete_rotation_finance(
    core: &Core,
    old: &Roster,
    target: &Roster,
    bytes: &[u8],
    rc: &Certificate,
) -> Vec<u8> {
    assert_eq!(
        old.keys().collect::<Vec<_>>(),
        target.keys().collect::<Vec<_>>()
    );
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
    assert!(Manifest::new(reports[..3].to_vec(), old, target).is_err());
    assert!(
        core.writers
            .iter()
            .all(|w| !w.financial_handover_status().unwrap().ready)
    );
    let manifest = Manifest::new(reports, old, target).unwrap();
    let acks = core
        .writers
        .iter()
        .map(|w| w.install_financial(&manifest).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(acks.len(), 4);
    let incomplete = Completion {
        manifest: manifest.clone(),
        acks: acks[..3].to_vec(),
    };
    assert!(incomplete.verify(old, target).is_err());
    for w in &core.writers {
        assert!(w.release_financial(&incomplete).is_err());
        assert!(!w.financial_handover_status().unwrap().ready);
    }
    let complete = Completion { manifest, acks };
    complete.verify(old, target).unwrap();
    for w in &core.writers {
        w.release_financial(&complete).unwrap();
        assert!(w.financial_handover_status().unwrap().ready);
    }
    let mut publishes = vec![];
    for w in &core.writers {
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
fn assert_last_commit(root: &Path, height: u64, old: Id, new: Id, want_old: bool) {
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
    assert_eq!(addresses.contains(&addr(new)), !want_old);
}

#[test]
#[ignore = "S08-P2 fresh signed rotation; sole primary signing/build owner; 600-second budget"]
fn rotation_genuine_admin_pop_stage_finance_old_key_evidence_and_replay() {
    let started = Instant::now();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local/dpos-s08-rotation")
        .canonicalize()
        .unwrap();
    let mut nonce = [0; 16];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let root = parent.join(format!("joined-{}", hex::encode(nonce)));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    eprintln!(
        "S08_P2 root={} blocks=12 transfer_proofs=1 stage_reopens=1 budget_seconds=600 specialized_offline_one_second",
        root.display()
    );
    let mut seeds = [[0; 32]; 3];
    for s in &mut seeds {
        rand_core::OsRng.fill_bytes(s);
    }
    let [old_owner, liquid, operator] = seeds.map(|s| crate::nam_spending_secret(&s).unwrap());
    let mut core = Core::new_s08_rotation(&root, old_owner, liquid, operator);
    let initial = core.initial.clone();
    let pool = core.own_pool;
    let r = core.rotation_request(pool);
    let admin = frame(&r);
    let slots = initial.descriptor().financial_pool_slots().unwrap();
    let old_roster = initial.cec_roster_at(1).unwrap();
    let cec_keys = old_roster.keys().collect::<Vec<_>>();
    assert_eq!(slots.len(), 4);
    assert_eq!(initial.staking().unwrap().used_consensus_keys().len(), 4);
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
    for h in 1..5 {
        core.apply_signed_at(None, 99 + h, 123, None, false);
    }
    let promised = core.ledger.staking().unwrap().authority_at(6).unwrap();
    let before = core
        .ledger
        .staking()
        .unwrap()
        .diagnostics_for(pool)
        .unwrap();
    let original_registration = initial
        .descriptor()
        .nam_genesis()
        .partition()
        .pools()
        .iter()
        .find(|p| p.registration.pool == pool)
        .unwrap()
        .registration
        .clone();
    core.apply_signed_entries_at(vec![admin.clone()], 104, 123, None, None, true);
    let receipt = core.ledger.staking().unwrap().rotation_receipt().unwrap();
    assert_eq!(
        (
            receipt.accepted_height,
            receipt.emitted_height,
            receipt.effective_height
        ),
        (5, Some(5), None)
    );
    assert_eq!(
        core.ledger.staking().unwrap().authority_at(6).unwrap(),
        promised
    );
    core.apply_signed_at(None, 105, 123, None, false);
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .consensus_at(pool, 6)
            .unwrap(),
        Some(r.old_key)
    );
    core.apply_signed_at(None, 106, 123, None, false);
    let state = core.ledger.staking().unwrap();
    assert_eq!(state.consensus_at(pool, 7).unwrap(), Some(r.new_key));
    assert_eq!(state.consensus_at(pool, 1).unwrap(), Some(r.old_key));
    assert_eq!(state.rotation_receipt().unwrap().effective_height, Some(7));
    assert_eq!(state.used_consensus_keys().len(), 5);
    let after = state.diagnostics_for(pool).unwrap();
    assert_eq!(before.operator_units, after.operator_units);
    assert_eq!(before.delegator_units, after.delegator_units);
    assert_eq!(state.locked_treasury(), dpos::Units::ZERO);
    assert!(state.serious_events().is_empty());
    assert!(
        initial
            .descriptor()
            .nam_genesis()
            .partition()
            .pools()
            .iter()
            .find(|p| p.registration.pool == pool)
            .unwrap()
            .registration
            == original_registration
    );
    assert_last_commit(&root, 7, r.old_key, r.new_key, true);
    let target = core.ledger.cec_roster_at(8).unwrap();
    assert_eq!(target.keys().collect::<Vec<_>>(), cec_keys);
    assert_eq!(
        core.ledger.descriptor().financial_pool_slots().unwrap(),
        slots
    );
    let carried = complete_rotation_finance(&core, &old_roster, &target, &bytes, &rc);
    core.apply_signed_entries_at(vec![carried], 107, 123, None, None, false);
    assert_last_commit(&root, 8, r.old_key, r.new_key, false);
    assert_eq!(
        core.ledger
            .spends()
            .get(&candidate.body.nullifiers[0].bytes()),
        Some(&candidate.identity().unwrap())
    );
    assert_eq!(core.ledger.staking().unwrap().funded_fee_atoms(), 1);
    // The old key signs its authorized historical offense. Finalization after
    // E must charge the stable pool and exclude its replacement, without reset.
    let old_power = core
        .ledger
        .staking()
        .unwrap()
        .authority_at(1)
        .unwrap()
        .into_iter()
        .find(|p| p.pool == pool)
        .unwrap();
    assert_eq!(old_power.consensus, r.old_key);
    core.apply_signed_at(
        None,
        108,
        123,
        Some(SignedEvidence {
            case: "duplicate_vote",
            reference_height: 1,
            conflicting_height: 1,
            duplicate_consensus: Some(r.old_key),
        }),
        false,
    );
    let state = core.ledger.staking().unwrap();
    let event = state.serious_event(pool).unwrap();
    assert_eq!(event.validator, pool);
    assert_eq!(event.historical_consensus, r.old_key);
    assert_eq!(event.attribution_height, 1);
    let event_identity = event.identity;
    assert_eq!(state.serious_events().len(), 1);
    assert!(state.consensus_key_tombstoned(r.new_key));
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
    for h in 10..=11 {
        core.apply_signed_at(None, 99 + h, 123, None, false);
    }
    let state = core.ledger.staking().unwrap();
    assert_eq!(state.authority_at(11).unwrap().len(), 3);
    assert_eq!(state.consensus_at(pool, 11).unwrap(), None);
    assert_eq!(state.rotation_receipt().unwrap().effective_height, Some(7));
    assert!(
        core.writers
            .iter()
            .all(|w| !w.financial_handover_status().unwrap().ready)
    );
    let f = core.ledger.state_hash();
    let f_staking = state.encode().unwrap();
    let accepted = state.rotation_receipt().unwrap().clone();
    std::fs::write(root.join("F11-staking.bin"), &f_staking).unwrap();
    core.apply_signed_entries_at(vec![admin], 111, 123, None, None, false);
    assert_eq!(
        core.ledger.staking().unwrap().rotation_receipt(),
        Some(&accepted)
    );
    let f1 = core.ledger.state_hash();
    core.finish_signed();
    let mut facts = serde_json::json!({"scope":"S08-P2 genuine signed offline rotation",
        "R":5,"H":5,"E":7,"F":11,"F1":12,"original_financial_slots":4,"old_reports":4,"target_acks":4,
        "proofs":core.proof_count,"stage_reopens":1,"rotation":hex::encode(r.identity().unwrap()),"old_key":hex::encode(r.old_key),
        "successor_key":hex::encode(r.new_key),"F_state":hex::encode(f),"F1_state":hex::encode(f1),"penalty_quanta":penalties.get(),
        "historical_event":hex::encode(event_identity),"assessment":"qualified first event, conserved Treasury collection",
        "owner_operations_after_security":0,"elapsed_ms":started.elapsed().as_millis()});
    std::fs::write(
        root.join("financial-result.json"),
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
    for (name, data) in signed_public_files(&root.join("signed-public"), 12).unwrap() {
        std::fs::write(public.join(name), data).unwrap();
    }
    let observe = root.join("fresh-observation");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&observe)
        .unwrap();
    let observed = Core::observe_s07_prefix(&copied, &observe, 11, 12);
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
    assert_eq!(follow.height, 12);
    assert_eq!(follow.state_hash, f1);
    let required = public.join("blocks/validators-7.json");
    let saved = std::fs::read(&required).unwrap();
    std::fs::remove_file(&required).unwrap();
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
    std::fs::write(required, saved).unwrap();
    let block5 = public.join("blocks/block-5.json");
    let original = std::fs::read(&block5).unwrap();
    let mut tampered: serde_json::Value = serde_json::from_slice(&original).unwrap();
    let encoded = tampered["block"]["data"]["txs"][0].as_str().unwrap();
    let mut control = cec_api::decode(encoded, 512 * 1024).unwrap();
    let last = control.len() - 1;
    control[last] ^= 1;
    tampered["block"]["data"]["txs"][0] = serde_json::json!(cec_api::encode(&control));
    std::fs::write(&block5, serde_json::to_vec(&tampered).unwrap()).unwrap();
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
    std::fs::write(&block5, original).unwrap();
    facts["tampered_rotation_refused"] = serde_json::json!(true);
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
        "S08_P2_COMPONENT_PASS root={} elapsed_ms={}",
        root.display(),
        started.elapsed().as_millis()
    );
}
