//! One fresh P4 history; never opens prior P1/P2/P3 private stores.
// Both ignored cases use the genuine signed-history observer in their shared
// public-tail helper; that observer is available only in fault-test builds.
#![cfg(feature = "local-fault-tests")]

use super::*;
use cec_core::handover::{Completion, Manifest};
use cec_nam::{
    note::Opening,
    proof::{NoteTree, Prover, SpendWitness, TransferKind},
};
use rand_core::RngCore;
use sha2::{Digest, Sha256};
type Id = [u8; 32];

fn complete_finance(
    core: &Core,
    old: &Roster,
    target: &Roster,
    bytes: &[u8],
    rc: &Certificate,
) -> (Vec<u8>, serde_json::Value) {
    assert_eq!(old.keys().count(), 4);
    assert_eq!(target.keys().count(), 4);
    let active = core
        .writers
        .iter()
        .filter(|w| active_writer(target, w))
        .collect::<Vec<_>>();
    let count = active.len();
    assert!(matches!(count, 3 | 4));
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
    let missing = core
        .writers
        .iter()
        .position(|w| !active_writer(target, w))
        .unwrap_or(3);
    assert!(
        Manifest::new(
            reports
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != missing)
                .map(|(_, r)| r.clone())
                .collect(),
            old,
            target
        )
        .is_err()
    );
    let manifest = Manifest::new(reports, old, target).unwrap();
    let acks = active
        .iter()
        .map(|w| w.install_financial(&manifest).unwrap())
        .collect::<Vec<_>>();
    let incomplete = Completion {
        manifest: manifest.clone(),
        acks: acks[..count - 1].to_vec(),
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
        let n = w.status().unwrap().reserve_count;
        let reserve = vote(w.continue_financial(Phase::Reserve, bytes, None).unwrap());
        target
            .verify_vote(&core.ledger.context(), &reserve)
            .unwrap();
        assert_eq!(
            reserve,
            vote(w.continue_financial(Phase::Reserve, bytes, None).unwrap())
        );
        assert_eq!(w.status().unwrap().reserve_count, n);
        let publish = vote(
            w.continue_financial(Phase::Publish, bytes, Some(&rc.encode().unwrap()))
                .unwrap(),
        );
        assert_eq!(
            publish,
            vote(
                w.continue_financial(Phase::Publish, bytes, Some(&rc.encode().unwrap()))
                    .unwrap()
            )
        );
        publishes.push(publish);
    }
    let pc = certificate(&core.ledger, target, Phase::Publish, &publishes);
    let mut entry = vec![];
    put_bytes(
        &mut entry,
        &Receipt::encode_selected(bytes, rc, &pc, ReceiptProfile::Nam).unwrap(),
    )
    .unwrap();
    let status = active[0].financial_handover_status().unwrap();
    (
        entry,
        serde_json::json!({"transition":hex::encode(transition.id().unwrap()),"completion":hex::encode(complete.root().unwrap()),"old_height":old.authority_tag().unwrap().effective_height,"target_height":target.authority_tag().unwrap().effective_height,"old_reports":4,"target_acks":count,"pc_sha256":hex::encode(Sha256::digest(pc.encode().unwrap())),"reserved_journal_bytes":status.reserved_journal_bytes,"max_journal_bytes":status.max_journal_bytes}),
    )
}
fn save(root: &Path, name: &str, value: &serde_json::Value) {
    std::fs::write(root.join(name), serde_json::to_vec_pretty(value).unwrap()).unwrap();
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
#[ignore = "S08-P4 one fresh joined signed history; primary signing/build owner; 600-second budget"]
fn rotation_removal_genuine_joined_two_handovers_one_candidate_stage_and_public_replay() {
    let started = Instant::now();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local/dpos-s08-rotation-removal")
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
        "S08_P4 root={} blocks=13 transfer_proofs=1 stage_reopens=1 budget_seconds=600 specialized_offline_one_second",
        root.display()
    );
    let mut seeds = [[0; 32]; 3];
    for s in &mut seeds {
        rand_core::OsRng.fill_bytes(s);
    }
    let [old_owner, liquid, operator] = seeds.map(|s| crate::nam_spending_secret(&s).unwrap());
    let mut core = Core::new_s08_rotation_removal(&root, old_owner, liquid, operator);
    let initial = core.initial.clone();
    let pool = core.own_pool;
    let rotation = core.rotation_request(pool);
    let mut rotate_frame = vec![];
    put_bytes(&mut rotate_frame, &rotation.encode().unwrap()).unwrap();
    let slots = initial.descriptor().financial_pool_slots().unwrap();
    let old_roster = initial.cec_roster_at(1).unwrap();
    let financial_keys = old_roster.keys().collect::<Vec<_>>();
    assert_eq!(slots.len(), 4);
    assert_eq!(initial.staking().unwrap().config().epoch_blocks(), 5);
    assert!(!initial.descriptor().network_admission_allowed());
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

    for (name, data) in [
        ("candidate.bin", bytes.clone()),
        ("reserve.bin", rc.encode().unwrap()),
        ("original-publish.bin", original_publish.encode()),
        ("rotation.bin", rotation.encode().unwrap()),
    ] {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(name))
            .unwrap();
        std::io::Write::write_all(&mut file, &data).unwrap();
    }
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
    core.apply_signed_entries_at(vec![rotate_frame.clone()], 104, 123, None, None, false);
    assert_eq!(
        core.ledger.staking().unwrap().authority_at(6).unwrap(),
        promised
    );
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .rotation_receipt()
            .unwrap()
            .effective_height,
        None
    );
    core.apply_signed_at(None, 105, 123, None, false);
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .consensus_at(pool, 6)
            .unwrap(),
        Some(rotation.old_key)
    );
    core.apply_signed_at(None, 106, 123, None, false);
    let state = core.ledger.staking().unwrap();
    assert_eq!(state.consensus_at(pool, 7).unwrap(), Some(rotation.new_key));
    assert_eq!(state.rotation_receipt().unwrap().effective_height, Some(7));
    assert_eq!(state.used_consensus_keys().len(), 5);
    let after = state.diagnostics_for(pool).unwrap();
    assert_eq!(before.operator_units, after.operator_units);
    assert_eq!(before.delegator_units, after.delegator_units);
    assert_eq!(state.locked_treasury(), dpos::Units::ZERO);
    assert!(state.serious_events().is_empty());
    assert_last_commit(&root, 7, rotation.old_key, rotation.new_key, true);
    let rotated = core.ledger.cec_roster_at(8).unwrap();
    assert_eq!(rotated.keys().collect::<Vec<_>>(), financial_keys);
    assert_eq!(active_writer_count(&rotated), 4);
    let (_, first) = complete_finance(&core, &old_roster, &rotated, &bytes, &rc);
    save(&root, "first-handover.json", &first);
    assert!(
        core.ledger
            .spends()
            .get(&candidate.body.nullifiers[0].bytes())
            .is_none()
    );
    let removal = core.remove_after_rotation_request(pool);
    assert_eq!(removal.consensus, rotation.new_key);
    let mut remove_frame = vec![];
    put_bytes(&mut remove_frame, &removal.encode().unwrap()).unwrap();
    std::fs::write(root.join("removal.bin"), removal.encode().unwrap()).unwrap();
    let first_receipt = core
        .ledger
        .staking()
        .unwrap()
        .rotation_receipt()
        .unwrap()
        .clone();
    let counts = core
        .writers
        .iter()
        .map(|w| w.status().unwrap().reserve_count)
        .collect::<Vec<_>>();
    core.apply_signed_entries_at(vec![remove_frame.clone()], 107, 123, None, None, true);
    assert_last_commit(&root, 8, rotation.old_key, rotation.new_key, false);
    assert!(
        core.writers
            .iter()
            .all(|w| w.financial_handover_status().unwrap().ready)
    );
    assert_eq!(
        core.ledger.staking().unwrap().rotation_receipt(),
        Some(&first_receipt)
    );
    assert_eq!(
        core.writers
            .iter()
            .map(|w| w.status().unwrap().reserve_count)
            .collect::<Vec<_>>(),
        counts
    );
    let removed = core
        .ledger
        .staking()
        .unwrap()
        .removal_after_rotation_receipt()
        .unwrap();
    assert_eq!(
        (
            removed.accepted_height,
            removed.emitted_height,
            removed.effective_height
        ),
        (8, Some(8), None)
    );
    core.apply_signed_at(None, 108, 123, None, false);
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .consensus_at(pool, 9)
            .unwrap(),
        Some(rotation.new_key)
    );
    core.apply_signed_at(None, 109, 123, None, false);
    let state = core.ledger.staking().unwrap();
    assert_eq!(state.consensus_at(pool, 10).unwrap(), None);
    assert_eq!(
        state
            .removal_after_rotation_receipt()
            .unwrap()
            .effective_height,
        Some(10)
    );
    assert_eq!(state.rotation_receipt().unwrap().effective_height, Some(7));
    assert!(state.serious_events().is_empty());
    assert_eq!(state.locked_treasury(), dpos::Units::ZERO);
    assert!(!state.consensus_key_tombstoned(rotation.old_key));
    assert!(!state.consensus_key_tombstoned(rotation.new_key));
    assert_eq!(
        core.ledger.descriptor().financial_pool_slots().unwrap(),
        slots
    );
    assert_last_commit(&root, 10, rotation.old_key, rotation.new_key, false);
    let target = core.ledger.cec_roster_at(11).unwrap();
    assert_eq!(target.keys().collect::<Vec<_>>(), financial_keys);
    assert_eq!(active_writer_count(&target), 3);
    let (entry, second) = complete_finance(&core, &rotated, &target, &bytes, &rc);
    save(&root, "second-handover.json", &second);
    core.apply_signed_entries_at(vec![entry], 110, 123, None, None, false);
    assert_eq!(
        core.ledger
            .spends()
            .get(&candidate.body.nullifiers[0].bytes()),
        Some(&candidate.identity().unwrap())
    );
    assert_eq!(core.ledger.staking().unwrap().funded_fee_atoms(), 1);
    let last: serde_json::Value = serde_json::from_slice(
        &std::fs::read(root.join("signed-public/blocks/block-11.json")).unwrap(),
    )
    .unwrap();
    let excluded = hex::encode_upper(&Sha256::digest(rotation.new_key)[..20]);
    assert!(
        last["block"]["last_commit"]["signatures"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v["validator_address"]
                .as_str()
                .unwrap()
                .to_ascii_uppercase()
                != excluded)
    );
    assert_eq!(
        core.writers
            .iter()
            .map(|w| w.status().unwrap().reserve_count)
            .collect::<Vec<_>>(),
        counts
    );

    let mut facts = serde_json::json!({"scope":"S08-P4 genuine signed offline composed rotation-removal","rotation_H":5,"rotation_E":7,"removal_R":8,"removal_E":10,"F":12,"F1":13,"original_financial_slots":4,"handovers":[first,second],"completed_transition_count":2,"transition_capacity":cec_core::handover::Capacity::Legacy.max_transitions(),"runtime_transfer_proofs":core.proof_count,"genesis_owner_partition_proofs":2,"stage_reopens":1,"candidate":hex::encode(candidate.identity().unwrap()),"candidate_sha256":hex::encode(Sha256::digest(&bytes)),"original_rc_sha256":hex::encode(Sha256::digest(rc.encode().unwrap())),"included_height":11,"included_fee_atoms":1,"rotation":hex::encode(rotation.identity().unwrap()),"removal":hex::encode(removal.identity().unwrap()),"old_key":hex::encode(rotation.old_key),"successor_key":hex::encode(rotation.new_key),"elapsed_ms":started.elapsed().as_millis()});
    save(&root, "financial-result.json", &facts);
    core.apply_signed_at(
        None,
        111,
        123,
        Some(SignedEvidence {
            case: "duplicate_vote",
            reference_height: 6,
            conflicting_height: 6,
            duplicate_consensus: Some(rotation.old_key),
        }),
        false,
    );
    let state = core.ledger.staking().unwrap();
    let event = state.serious_event(pool).unwrap();
    assert_eq!(event.validator, pool);
    assert_eq!(event.historical_consensus, rotation.old_key);
    assert_eq!(event.attribution_height, 6);
    assert_eq!(state.serious_events().len(), 1);
    assert!(state.consensus_key_tombstoned(rotation.old_key));
    assert!(state.consensus_key_tombstoned(rotation.new_key));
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
    let f = core.ledger.state_hash();
    let f_staking = state.encode().unwrap();
    let accepted_rotate = state.rotation_receipt().unwrap().clone();
    let accepted_remove = state.removal_after_rotation_receipt().unwrap().clone();
    std::fs::write(root.join("F12-staking.bin"), &f_staking).unwrap();
    facts["F_state"] = serde_json::json!(hex::encode(f));
    facts["event"] = serde_json::json!(hex::encode(event.identity));
    facts["penalty_quanta"] = serde_json::json!(penalties.get());
    save(&root, "financial-result.json", &facts);
    let mut retries = vec![
        (rotation.identity().unwrap(), rotate_frame),
        (removal.identity().unwrap(), remove_frame),
    ];
    retries.sort_by_key(|(id, _)| *id);
    core.apply_signed_entries_at(
        retries.into_iter().map(|(_, bytes)| bytes).collect(),
        112,
        123,
        None,
        None,
        false,
    );
    assert_eq!(
        core.ledger.staking().unwrap().rotation_receipt(),
        Some(&accepted_rotate)
    );
    assert_eq!(
        core.ledger
            .staking()
            .unwrap()
            .removal_after_rotation_receipt(),
        Some(&accepted_remove)
    );
    let f1 = core.ledger.state_hash();
    core.finish_signed();
    facts["F1_state"] = serde_json::json!(hex::encode(f1));
    facts["elapsed_ms"] = serde_json::json!(started.elapsed().as_millis());
    save(&root, "financial-result.json", &facts);
    drop(core);
    verify_public_tail(&root, facts);
    assert!(started.elapsed() < Duration::from_secs(600));
    eprintln!(
        "S08_P4_COMPONENT_PASS root={} elapsed_ms={}",
        root.display(),
        started.elapsed().as_millis()
    );
}

/// Complete only public authentication after a collector/assertion failure.
/// Does not open writers, a signing driver, keys, proofs or owner operations.
#[test]
#[ignore = "S08-P4 public-only continuation of the completed original instance"]
fn rotation_removal_completed_original_public_tail() {
    let root =
        PathBuf::from(std::env::var("CEC_S08_P4_PUBLIC_ROOT").expect("exact completed P4 root"))
            .canonicalize()
            .unwrap();
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local/dpos-s08-rotation-removal")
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
    let facts = serde_json::from_slice(&std::fs::read(root.join("financial-result.json")).unwrap())
        .unwrap();
    verify_public_tail(&root, facts);
}
fn verify_public_tail(root: &Path, mut facts: serde_json::Value) {
    let started = Instant::now();
    assert_eq!(
        facts["scope"],
        "S08-P4 genuine signed offline composed rotation-removal"
    );
    assert_eq!(facts["F"], 12);
    assert_eq!(facts["F1"], 13);
    let f: Id = hex::decode(facts["F_state"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let f1: Id = hex::decode(facts["F1_state"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let f_staking = std::fs::read(root.join("F12-staking.bin")).unwrap();
    let mut nonce = [0; 8];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let suffix = hex::encode(nonce);
    let copied = root.join(format!("public-only-{suffix}"));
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
    for (name, data) in signed_public_files(&root.join("signed-public"), 13).unwrap() {
        std::fs::write(public.join(name), data).unwrap();
    }
    let observe = root.join(format!("fresh-observation-{suffix}"));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&observe)
        .unwrap();
    let observed = Core::observe_s07_prefix(&copied, &observe, 12, 13);
    assert!(
        observed
            .ledger
            .staking()
            .unwrap()
            .config()
            .rotation_removal()
    );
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
    assert_eq!(follow.height, 13);
    assert_eq!(follow.state_hash, f1);

    for name in ["validators-7.json", "validators-10.json", "block-6.json"] {
        let required = public.join("blocks").join(name);
        let saved = std::fs::read(&required).unwrap();
        std::fs::remove_file(&required).unwrap();
        let refused = VerifiedReplay::replay_until(
            &signed.genesis,
            &signed.helper,
            &public.join("engine-genesis.json"),
            &public.join("blocks"),
            12,
            Instant::now() + Duration::from_secs(120),
        )
        .is_err();
        std::fs::write(required, saved).unwrap();
        assert!(
            refused,
            "missing required reference or altered control was accepted"
        );
    }
    for h in [5, 8] {
        let path = public.join(format!("blocks/block-{h}.json"));
        let original = std::fs::read(&path).unwrap();
        let mut bad: serde_json::Value = serde_json::from_slice(&original).unwrap();
        let encoded = bad["block"]["data"]["txs"][0].as_str().unwrap();
        let mut control = cec_api::decode(encoded, 512 * 1024).unwrap();
        let last = control.len() - 1;
        control[last] ^= 1;
        bad["block"]["data"]["txs"][0] = serde_json::json!(cec_api::encode(&control));
        std::fs::write(&path, serde_json::to_vec(&bad).unwrap()).unwrap();
        let refused = VerifiedReplay::replay_until(
            &signed.genesis,
            &signed.helper,
            &public.join("engine-genesis.json"),
            &public.join("blocks"),
            12,
            Instant::now() + Duration::from_secs(120),
        )
        .is_err();
        std::fs::write(path, original).unwrap();
        assert!(
            refused,
            "missing required reference or altered control was accepted"
        );
    }
    facts["public_F_F1_replay"] = serde_json::json!("PASS");
    facts["missing_rotation_removal_historical_references_refused"] = serde_json::json!(true);
    facts["tampered_controls_refused"] = serde_json::json!(true);
    facts["public_tail_elapsed_ms"] = serde_json::json!(started.elapsed().as_millis());
    save(&root, "result.json", &facts);
    drop(observed);
    eprintln!(
        "S08_P4_PUBLIC_CONTINUATION_PASS root={} public_tail_ms={}",
        root.display(),
        started.elapsed().as_millis()
    );
}
