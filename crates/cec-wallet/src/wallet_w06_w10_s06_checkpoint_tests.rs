//! Independent cryptographic component for the SAME submit-to-sign guard used
//! by the finite S06 carrier. No wallet/recovery/provider service is started.
//! The existing read-only S07 evidence component deliberately preserves its
//! scripted one-second timestamps and authenticated five-block epochs. Its signer identities and history
//! are fresh and cannot become a parent of the funded R5 qualification.
use crate::{
    wallet_w04_w05_s01b_native::{certificates::Custody, financial_fixture as f, signed_fixture},
    wallet_w06_w10_s06_checkpoint::CheckedProposal,
    wallet_w06_w10_s06_fee::finalized_payment_evidence,
};
use cec_abci::{
    genesis::{ApplicationGenesis, EngineAppState},
    observer::VerifiedReplay,
};
use cec_core::{
    Id,
    certificate::{Certificate, Roster, Vote},
    wire::{Phase, put_bytes},
};
use cec_crypto::NativeCrypto;
use cec_ledger::Ledger;
use cec_nam::{
    note::NATIVE,
    operation::Candidate,
    proof::{Artifacts, TransferKind},
};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

fn key() -> SigningKey {
    let mut seed = [0; 32];
    OsRng.fill_bytes(&mut seed);
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    key
}
fn id(value: &Value) -> Id {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
fn framed(candidate: &[u8], reserve: &[u8], publish: &[u8]) -> Vec<u8> {
    let mut receipt = Vec::new();
    for part in [candidate, reserve, publish] {
        put_bytes(&mut receipt, part).unwrap();
    }
    let mut entry = Vec::new();
    put_bytes(&mut entry, &receipt).unwrap();
    entry
}
fn foreign_certificate(ledger: &Ledger, candidate: Id) -> Certificate {
    // Real signatures and a valid weighted certificate for a DIFFERENT fresh
    // authority. Its validity there cannot appoint it in this ledger.
    let keys: [SigningKey; 4] = std::array::from_fn(|_| key());
    let roster = Roster::from_weighted_keys(
        &keys
            .iter()
            .map(|k| (k.verifying_key().to_bytes(), 1))
            .collect::<Vec<_>>(),
        3,
        [117; 32],
    )
    .unwrap();
    let votes = keys
        .iter()
        .enumerate()
        .map(|(i, k)| Vote {
            phase: Phase::Reserve,
            tx: candidate,
            signer: i as u32,
            signature: k
                .sign(&roster.statement(&ledger.context(), Phase::Reserve, candidate))
                .to_bytes(),
        })
        .collect::<Vec<_>>();
    let cert = Certificate::collect(
        &ledger.context(),
        &roster,
        Phase::Reserve,
        candidate,
        &votes,
    )
    .unwrap();
    cert.verify(&ledger.context(), &roster).unwrap();
    cert
}
fn refuses_before_sign(ledger: &Ledger, tip: Id, entry: Vec<u8>, label: &str) {
    let calls = Cell::new(0usize);
    let result = CheckedProposal::validate(ledger, tip, 3, (102, 123), vec![entry])
        .and_then(|checked| checked.sign(ledger, tip, |_| calls.set(calls.get() + 1)));
    assert!(result.is_err(), "{label} reached checkpoint signing");
    assert_eq!(calls.get(), 0, "{label} requested a signature");
    eprintln!("S06_R5_COMPONENT refusal={label} checkpoint_sign_calls=0");
}

/// A transport-only empty block proves the selected funded profile uses the
/// Driver's fixed genesis power-vector grammar. No recovery/payment/proof or
/// native service runs in this independent subroot.
fn s06_fixed_power_transport(
    root: &Path,
    fixture_binary: &Path,
    artifacts: Arc<Artifacts>,
) -> Value {
    fs::DirBuilder::new().mode(0o700).create(root).unwrap();
    let public_root = root.join("public");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&public_root)
        .unwrap();
    let financial: [SigningKey; 4] = std::array::from_fn(|_| key());
    let public = financial.each_ref().map(|k| k.verifying_key().to_bytes());
    let native: [SigningKey; 4] = std::array::from_fn(|_| key());
    let mut fixture = f::financial_handover::fixture_with_native_keys(&public, artifacts, &native);
    drop(financial);
    let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-dpos-s06-local-v3");
    descriptor["staking"] = json!({"initial_height":1,"protocol_minimum":1,
        "trust_seconds":3000,"evidence_seconds":3600,"unbonding_seconds":4200,
        "local_profile_hex":hex::encode(cec_core::pndr_s28_capacity::DposS06Local::identity())});
    fixture.descriptor = cec_core::cj::encode(&descriptor).unwrap();
    fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
    let ledger = fixture.ledger(&NativeCrypto::new());
    assert!(ledger.descriptor().dpos_s06_local());
    assert_eq!(ledger.staking().unwrap().config().epoch_blocks(), 5);
    assert_eq!(
        cec_core::pndr_s28_capacity::DposS06Local::BLOCK_INTERVAL_MS,
        12000
    );
    let app = EngineAppState {
        network_descriptor: fixture.descriptor.clone(),
        nam_genesis: fixture.genesis_bytes.clone(),
        config_hash: ledger.context().config,
    };
    let powers = ledger.staking().unwrap().authority_at(1).unwrap();
    let validators = native
        .iter()
        .map(|k| {
            json!({"seed_hex":hex::encode(k.to_bytes()),
        "power":powers.iter().find(|p| p.consensus == k.verifying_key().to_bytes()).unwrap().power})
        })
        .collect::<Vec<_>>();
    let mut driver = signed_fixture::Driver::with_timeout(
        fixture_binary,
        &public_root,
        Duration::from_secs(120),
    );
    driver.call(json!({"op":"init","chain_id":ledger.chain_id(),
        "app_state_hex":hex::encode(app.encode().unwrap()),"app_hash_hex":hex::encode(ledger.state_hash()),"validators":validators}));
    drop(native);
    let checked = CheckedProposal::validate(&ledger, [0; 32], 1, (100, 123), vec![]).unwrap();
    let calls = Cell::new(0usize);
    let answer = checked
        .sign(&ledger, [0; 32], |request| {
            assert_eq!(request.app_hash, ledger.state_hash());
            assert_eq!(request.time, Some((100, 123)));
            assert!(request.entries.is_empty());
            assert!(request.previous_validators.is_none());
            assert!(request.current_validators.is_none());
            assert!(request.next_validators.is_none());
            assert_eq!(request.current_powers.unwrap().len(), 4);
            assert_eq!(request.next_powers.unwrap().len(), 4);
            calls.set(calls.get() + 1);
            driver.block(request)
        })
        .unwrap();
    assert_eq!(calls.get(), 1);
    assert_ne!(id(&answer["block_hash_hex"]), [0; 32]);
    let signed: Value =
        serde_json::from_slice(&fs::read(public_root.join("blocks/block-1.json")).unwrap())
            .unwrap();
    assert_eq!(
        signed["block"]["header"]["app_hash"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase(),
        hex::encode(ledger.state_hash())
    );
    // The generic fixture's finish protocol requires at least two blocks for
    // full/suffix replay. This one-block transport check makes no replay claim.
    // The completed block response is synchronized; Drop stops and joins only
    // this owned component process. The full H1..H4 component finishes normally.
    drop(driver);
    eprintln!(
        "S06_R5_COMPONENT transport=DposS06Local fixed_power_checkpoint_sign_calls=1 payment_candidates=0"
    );
    json!({"scope":"S06 fixed-power Driver transport component only; no wallet/recovery/service/payment execution",
        "profile":hex::encode(cec_core::pndr_s28_capacity::DposS06Local::identity()),
        "block_interval_ms":12000,"epoch_blocks":5,"checkpoint_sign_calls":calls.get(),
        "payment_proof_starts":0,"payment_candidates":0,"h1":answer["block_hash_hex"]})
}

#[test]
#[ignore = "fresh independent genuine proof/certificates, pre-sign refusals and signed fee-flow component"]
fn genuine_certified_checkpoint_guard_and_native_fee_flow() {
    let started = Instant::now();
    let helper = PathBuf::from(
        std::env::var("CEC_S06_R5_COMPONENT_OBSERVER")
            .expect("pinned S07 evidence component observer"),
    );
    let fixture_binary = PathBuf::from(
        std::env::var("CEC_S06_R5_COMPONENT_FIXTURE").expect("pinned generic signed fixture"),
    );
    let root = PathBuf::from(
        std::env::var("CEC_S06_R5_COMPONENT_ROOT").expect("absent independent component root"),
    );
    assert!(root.is_absolute() && !root.exists());
    assert!(
        !["w6s3", "w6s5", "w6s8", "w6s9", "w6s10"]
            .iter()
            .any(|name| root.components().any(|p| p.as_os_str() == *name))
    );
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let public_root = root.join("public");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&public_root)
        .unwrap();
    eprintln!("S06_R5_COMPONENT retained={}", root.display());
    let mut custody = Custody::provision(&root.join("certificates"));
    let public = custody.public_keys();
    let native: [SigningKey; 4] = std::array::from_fn(|_| key());
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let transport = s06_fixed_power_transport(
        &root.join("s06-transport"),
        &fixture_binary,
        artifacts.clone(),
    );
    let mut fixture =
        f::financial_handover::fixture_with_native_keys(&public, artifacts.clone(), &native);
    let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-dpos-s07-core-v1");
    descriptor["staking"]["local_profile_hex"] =
        json!(hex::encode(cec_ledger::staking::s07_profile()));
    descriptor["staking"]["trust_seconds"] = json!(5 * 86400);
    descriptor["staking"]["evidence_seconds"] = json!(6 * 86400);
    descriptor["staking"]["unbonding_seconds"] = json!(7 * 86400);
    fixture.descriptor = cec_core::cj::encode(&descriptor).unwrap();
    fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
    let unbound = fixture.ledger(&NativeCrypto::new());
    assert_eq!(unbound.staking().unwrap().config().epoch_blocks(), 5);
    assert!(
        !unbound.descriptor().network_admission_allowed(),
        "isolated component grants no network admission"
    );
    assert!(unbound.descriptor().financial_handover_enabled());
    let app = EngineAppState {
        network_descriptor: fixture.descriptor.clone(),
        nam_genesis: fixture.genesis_bytes.clone(),
        config_hash: unbound.context().config,
    };
    let powers = unbound.staking().unwrap().authority_at(1).unwrap();
    let validators = native
        .iter()
        .map(|k| {
            json!({"seed_hex":hex::encode(k.to_bytes()),
        "power":powers.iter().find(|p| p.consensus == k.verifying_key().to_bytes()).unwrap().power})
        })
        .collect::<Vec<_>>();
    let mut driver = signed_fixture::Driver::with_timeout(
        &fixture_binary,
        &public_root,
        Duration::from_secs(600),
    );
    let initialized = driver.call(json!({"op":"init","chain_id":unbound.chain_id(),
        "app_state_hex":hex::encode(app.encode().unwrap()),"app_hash_hex":hex::encode(unbound.state_hash()),"validators":validators}));
    drop(native);
    let engine = public_root.join("engine-genesis.json");
    let history = public_root.join("blocks");
    let genesis = ApplicationGenesis::load_s07_component(
        &helper,
        &engine,
        &history,
        id(&initialized["genesis_sha256"]),
        unbound.context().config,
        artifacts,
        &fixture.trust,
    )
    .unwrap();
    custody.initialize(genesis.ledger());
    let mut replay = None;
    for height in 1..=2 {
        let before = replay
            .as_ref()
            .map_or(genesis.ledger(), |r: &VerifiedReplay| r.ledger());
        let tip = replay.as_ref().map_or([0; 32], VerifiedReplay::native_tip);
        let checked =
            CheckedProposal::validate(before, tip, height, (100 + (height - 1), 123), vec![])
                .unwrap();
        checked
            .sign(before, tip, |request| driver.block(request))
            .unwrap();
        let verified =
            VerifiedReplay::replay(&genesis, &helper, &engine, &history, height).unwrap();
        custody.advance(verified.ledger(), &[]).unwrap();
        replay = Some(verified);
    }
    let h2 = replay.take().unwrap();
    let before = h2.ledger();
    // Exactly one component proof; these are ordinary disposable public fixture
    // allocations, never a retained private wallet or the selected R5 payment.
    eprintln!("S06_R5_COMPONENT proof_starts=1");
    let proof_started = Instant::now();
    let raw = fixture
        .prover
        .build(
            before.descriptor().nam_context(),
            TransferKind::Payment,
            f::installed_spends(before, &fixture.genesis, &[0]),
            &[f::output(NATIVE, 5, 11), f::output(NATIVE, 994, 11)],
            1,
        )
        .unwrap();
    eprintln!(
        "S06_R5_COMPONENT proof_completions=1 proof_seconds={:.6}",
        proof_started.elapsed().as_secs_f64()
    );
    let candidate = Candidate::decode(&raw).unwrap();
    let tx = candidate.identity().unwrap();
    let certification_started = Instant::now();
    let selected = custody.certify(before, &raw).unwrap();
    let certification_seconds = certification_started.elapsed().as_secs_f64();
    eprintln!("S06_R5_COMPONENT receipt_certification_seconds={certification_seconds:.6}");
    let decisions = custody.decision_calls();
    let repeated = custody.certify(before, &raw).unwrap();
    assert_eq!(
        custody.decision_calls(),
        decisions,
        "identical certification requested another decision"
    );
    assert_eq!(selected.reserve, repeated.reserve);
    assert_eq!(selected.publish, repeated.publish);
    assert_eq!(selected.receipt, repeated.receipt);
    assert_eq!(selected.entry, repeated.entry);
    let tip = h2.native_tip();
    refuses_before_sign(before, tip, raw.clone(), "raw-NAM2");
    let mut bare = Vec::new();
    put_bytes(&mut bare, &raw).unwrap();
    refuses_before_sign(before, tip, bare, "outer-framed-bare-NAM2");
    refuses_before_sign(
        before,
        tip,
        framed(&raw, &[], &selected.publish),
        "missing-Reserve",
    );
    let mut altered = selected.publish.clone();
    *altered.last_mut().unwrap() ^= 1;
    refuses_before_sign(
        before,
        tip,
        framed(&raw, &selected.reserve, &altered),
        "altered-Publish",
    );
    refuses_before_sign(
        before,
        tip,
        framed(&raw, &selected.publish, &selected.publish),
        "foreign-phase",
    );
    let foreign = foreign_certificate(before, tx).encode().unwrap();
    refuses_before_sign(
        before,
        tip,
        framed(&raw, &foreign, &selected.publish),
        "wrong-authority",
    );
    let mut crossed = candidate.clone();
    crossed.body.fee = 2;
    let crossed = crossed.encode().unwrap();
    assert_ne!(Candidate::decode(&crossed).unwrap().identity().unwrap(), tx);
    refuses_before_sign(
        before,
        tip,
        framed(&crossed, &selected.reserve, &selected.publish),
        "crossed-candidate",
    );
    assert!(
        custody.certify(before, &crossed).is_err(),
        "one-candidate custody changed selection"
    );
    // Duplicate ordered entries fail the same complete fold; two individually
    // valid receipts do not authorize two applications of their shared input.
    let calls = Cell::new(0usize);
    let predecessor_time = before.block_context().time.unwrap();
    assert!(
        CheckedProposal::validate(
            before,
            tip,
            3,
            (predecessor_time.seconds as u64, predecessor_time.nanos),
            vec![selected.entry.clone()]
        )
        .and_then(|p| p.sign(before, tip, |_| calls.set(calls.get() + 1)))
        .is_err()
    );
    assert_eq!(
        calls.get(),
        0,
        "equal predecessor time requested a signature"
    );
    eprintln!("S06_R5_COMPONENT refusal=equal-predecessor-time checkpoint_sign_calls=0");
    assert!(
        CheckedProposal::validate(
            before,
            tip,
            3,
            (102, 123),
            vec![selected.entry.clone(), selected.entry.clone()]
        )
        .and_then(|p| p.sign(before, tip, |_| calls.set(calls.get() + 1)))
        .is_err()
    );
    assert_eq!(calls.get(), 0);
    let wrong_tip =
        CheckedProposal::validate(before, tip, 3, (102, 123), vec![selected.entry.clone()])
            .unwrap();
    assert!(
        wrong_tip
            .sign(before, [0; 32], |_| calls.set(calls.get() + 1))
            .is_err()
    );
    assert_eq!(calls.get(), 0);
    let stale = CheckedProposal::validate(before, tip, 3, (102, 123), vec![selected.entry.clone()])
        .unwrap();
    let mut caller_entries = vec![selected.entry.clone()];
    let checked =
        CheckedProposal::validate(before, tip, 3, (102, 123), caller_entries.clone()).unwrap();
    caller_entries[0][0] ^= 1;
    let mut sign_calls = 0usize;
    let h3_answer = checked
        .sign(before, tip, |request| {
            assert_eq!(request.height, 3);
            assert_eq!(request.app_hash, before.state_hash());
            assert_eq!(request.time, Some((102, 123)));
            assert_eq!(request.entries, &[selected.entry.clone()]);
            assert_ne!(request.entries, caller_entries.as_slice());
            sign_calls += 1;
            driver.block(request)
        })
        .unwrap();
    let h3_replay_started = Instant::now();
    let h3 = h2
        .qualification_extend_until(
            &genesis,
            &helper,
            &engine,
            &history,
            3,
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
    let h3_replay_seconds = h3_replay_started.elapsed().as_secs_f64();
    assert_eq!(h3.native_tip(), id(&h3_answer["block_hash_hex"]));
    assert_eq!(h3.ledger().applied().get(&tx), Some(&(3, 0)));
    assert!(
        stale
            .sign(h3.ledger(), h3.native_tip(), |_| calls.set(calls.get() + 1))
            .is_err()
    );
    assert_eq!(calls.get(), 0, "changed prestate requested a signature");
    custody
        .advance(h3.ledger(), &[selected.entry.clone()])
        .unwrap();
    let h4 =
        CheckedProposal::validate(h3.ledger(), h3.native_tip(), 4, (103, 123), vec![]).unwrap();
    let h4_answer = h4
        .sign(h3.ledger(), h3.native_tip(), |request| {
            assert_eq!(request.app_hash, h3.ledger().state_hash());
            assert_eq!(request.time, Some((103, 123)));
            assert!(request.entries.is_empty());
            sign_calls += 1;
            driver.block(request)
        })
        .unwrap();
    let successor_replay_started = Instant::now();
    let successor = h3
        .verify_follow_on_until(
            &genesis,
            &helper,
            &engine,
            &history,
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
    assert_eq!(successor.height, 4);
    assert_eq!(successor.block_hash, id(&h4_answer["block_hash_hex"]));
    let terminal = h3
        .qualification_extend_until(
            &genesis,
            &helper,
            &engine,
            &history,
            4,
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
    let successor_replay_seconds = successor_replay_started.elapsed().as_secs_f64();
    // Inspect BOTH retained signed headers together, in addition to the native
    // replay's cryptographic checks. H4 authenticates H3's applied app hash and
    // retains its exact previous block and validator transition.
    let signed3: Value =
        serde_json::from_slice(&fs::read(history.join("block-3.json")).unwrap()).unwrap();
    let signed4: Value =
        serde_json::from_slice(&fs::read(history.join("block-4.json")).unwrap()).unwrap();
    let header3 = &signed3["block"]["header"];
    let header4 = &signed4["block"]["header"];
    let hex_field = |value: &Value| value.as_str().unwrap().to_ascii_lowercase();
    assert_eq!(
        hex_field(&header3["app_hash"]),
        hex::encode(before.state_hash())
    );
    assert_eq!(
        hex_field(&header3["last_block_id"]["hash"]),
        hex::encode(tip)
    );
    assert_eq!(
        hex_field(&header4["app_hash"]),
        hex::encode(h3.ledger().state_hash())
    );
    assert_eq!(
        hex_field(&header4["last_block_id"]["hash"]),
        hex::encode(h3.native_tip())
    );
    assert_eq!(header3["next_validators_hash"], header4["validators_hash"]);
    assert_eq!(signed3["block"]["data"]["txs"].as_array().unwrap().len(), 1);
    assert!(
        signed4["block"]["data"]["txs"].is_null()
            || signed4["block"]["data"]["txs"]
                .as_array()
                .is_some_and(Vec::is_empty)
    );
    custody.advance(terminal.ledger(), &[]).unwrap();
    let fee = finalized_payment_evidence(before, terminal.ledger(), &candidate).unwrap();
    let mut wrong_fee = candidate.clone();
    wrong_fee.body.fee = 2;
    assert!(finalized_payment_evidence(before, terminal.ledger(), &wrong_fee).is_err());
    assert_eq!(sign_calls, 2);
    let roster = before.cec_roster_at(3).unwrap();
    let mut report = json!({"schema":"cec-wallet-s06-r5-checkpoint-component-v1",
        "scope":"independent component only; funded S06 acceptance NOT_RUN",
        "component_profile":"existing read-only S07 evidence component; specialized scripted one-second times and authenticated five-block epochs",
        "timings_seconds":{"receipt_certification":certification_seconds,"h3_signed_replay":h3_replay_seconds,"successor_verification_and_h4_replay":successor_replay_seconds},
        "proof_starts":1,"proof_completions":1,"candidate_count":1,"bootstrap_empty_checkpoint_sign_calls":2,"monetary_and_successor_checkpoint_sign_calls":sign_calls,
        "certificate_source":"fresh descriptor CEC financial ProvisionedIdentity/DurableWriter custody; consensus keys separate",
        "certificate_roster_keys":roster.keys().map(hex::encode).collect::<Vec<_>>(),
        "certificate_authority":roster.authority_tag(),"reserve_calls":decisions.0,"publish_calls":decisions.1,
        "candidate":hex::encode(tx),"candidate_sha256":hex::encode(Sha256::digest(&raw)),
        "reserve_sha256":hex::encode(Sha256::digest(&selected.reserve)),"publish_sha256":hex::encode(Sha256::digest(&selected.publish)),
        "receipt_sha256":hex::encode(Sha256::digest(&selected.receipt)),"entry_sha256":hex::encode(Sha256::digest(&selected.entry)),
        "h3":hex::encode(h3.native_tip()),"h4":hex::encode(terminal.native_tip()),
        "pre_sign_refusals":11,"refusal_checkpoint_sign_calls":0,"fee_evidence":fee,
        "s06_fixed_power_transport":transport,
        "stage_reconciliation":{"submission_calls":3,"additional_checkpoint_sign_calls":0,
            "additional_proofs":0,"same_candidate_and_exact_signed_bytes":true,
            "first_terminal_publication_reply":"UNAVAILABLE","repeated_terminal_status":"CHECKPOINTED"},
        "elapsed_seconds":started.elapsed().as_secs_f64()});
    crate::wallet_w06_w10_s06_native::component_stage_reconciliation(
        Arc::new(genesis),
        helper,
        engine,
        history,
        root.join("reconciliation"),
        driver,
        raw,
        selected,
    );
    report["elapsed_seconds"] = json!(started.elapsed().as_secs_f64());
    crate::wallet_w04_w05_s01b_native::save(&root.join("component-result.json"), &report);
    eprintln!(
        "S06_R5_COMPONENT PASS checkpoint_sign_calls=2 refusal_sign_calls=0 fee=1 retained={}",
        root.display()
    );
}
