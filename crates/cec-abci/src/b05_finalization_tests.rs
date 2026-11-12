//! Signed-offline B05 predecessor-key evidence regression. Fresh scratch custody only; the
//! transport supplies public fixture bytes to the ordinary pinned inspector.
use crate::{
    NativeApplication,
    application::CecApplication,
    genesis::{ApplicationGenesis, EngineAppState},
    nam_fixtures::{self as f, financial_handover},
    native_messages::*,
    observer::{VerifiedReplay, inspect_finalized_native},
    s07_native_tests::{id, limits, save},
};
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    wire::{Phase, put_bytes},
};
use cec_crypto::NativeCrypto;
use cec_ledger::{BlockContext, ConsensusTime, NativePower};
use cec_nam::{
    dpos::admin::{ControlAction, ControlRequest},
    note::FieldBytes,
    operation::{Candidate, Kind},
    proof::Artifacts,
};
use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::{
    fs,
    io::Read,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
#[path = "s07_fixture.rs"]
mod signed_fixture;

fn random() -> [u8; 32] {
    let mut bytes = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    bytes
}
fn key() -> SigningKey {
    let mut seed = random();
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    key
}
fn private_dir(path: &std::path::Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}
fn powers(ledger: &cec_ledger::Ledger, height: u64) -> Vec<NativePower> {
    let mut rows = ledger
        .staking()
        .unwrap()
        .authority_at(height)
        .unwrap()
        .iter()
        .map(|p| NativePower {
            consensus: p.consensus,
            power: p.power,
        })
        .collect::<Vec<_>>();
    rows.sort_by_key(|p| p.consensus);
    rows
}
fn observe(app: &CecApplication, ledger: &cec_ledger::Ledger) {
    let info = app.info(RequestInfo::default());
    assert_eq!(info.last_block_height, ledger.height() as i64);
    assert_eq!(info.last_block_app_hash.as_ref(), ledger.state_hash());
    let response = app.query(RequestQuery {
        path: "/cec/state".into(),
        ..Default::default()
    });
    assert_eq!(response.code, 0);
    let query: Value = serde_json::from_slice(&response.value).unwrap();
    assert_eq!(query["height"], ledger.height());
    assert_eq!(query["state_hash"], hex::encode(ledger.state_hash()));
    assert_eq!(query["issued_atomic"], ledger.issued().to_string());
}

#[test]
#[ignore = "finite B05 fresh-key signed-offline Finalize/Commit; explicit pinned helper and scratch root"]
fn signed_offline_predecessor_evidence_finalization() {
    use cec_ledger::staking::{EvidenceCategory, EvidenceDisposition, SeriousAssessment};
    use signed_fixture::{BlockRequest, Driver, PublicRpc};
    let root = PathBuf::from(std::env::var("CEC_B05_COMPONENT_ROOT").unwrap());
    assert!(root.is_absolute() && !root.exists());
    private_dir(&root);
    let helper = PathBuf::from(std::env::var("CEC_B05_HELPER").unwrap());
    let worker = PathBuf::from(std::env::var("CEC_B05_FIXTURE_BIN").unwrap());
    let identity = ProvisionedIdentity::provision(&root.join("identity")).unwrap();
    let financial: [_; 3] = std::array::from_fn(|_| key());
    let public = [
        identity.public_key(),
        financial[0].verifying_key().to_bytes(),
        financial[1].verifying_key().to_bytes(),
        financial[2].verifying_key().to_bytes(),
    ];
    let native: [_; 4] = std::array::from_fn(|_| key());
    let operators = std::array::from_fn(|_| key());
    let finalizer = key();
    let successor = key();
    let mut secret = random();
    secret[30..].fill(0);
    secret[0] |= 1;
    let keys = financial_handover::OperationalEntryFixtureKeys {
        operators: &operators,
        finalizer: &finalizer,
        bond_secret: FieldBytes::new(secret).unwrap(),
        network: random(),
    };
    secret.fill(0);
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let (mut fixture, _) = financial_handover::fixture_with_operational_entry_keys(
        &public,
        artifacts.clone(),
        &native,
        &keys,
    );
    let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-dpos-b03-authority-continuity-local-v1");
    descriptor["staking"]["local_profile_hex"] = json!(hex::encode(
        cec_ledger::staking::authority_continuity_profile()
    ));
    descriptor["staking"]["trust_seconds"] = json!(5 * 86400);
    descriptor["staking"]["evidence_seconds"] = json!(6 * 86400);
    descriptor["staking"]["unbonding_seconds"] = json!(7 * 86400);
    fixture.descriptor = f::cj::encode(&descriptor).unwrap();
    fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
    let initial = fixture.ledger(&NativeCrypto::new());
    assert_eq!(initial.staking().unwrap().config().epoch_blocks(), 5);
    assert!(!initial.descriptor().network_admission_allowed());
    // The operational-entry fixture has four original equal small bonds. Pick
    // the minimum historical power, without depending on random key ordering.
    let offender = *initial
        .staking()
        .unwrap()
        .authority_at(1)
        .unwrap()
        .iter()
        .min_by_key(|row| (row.power, row.consensus))
        .unwrap();
    let old_total: u64 = powers(&initial, 1).iter().map(|row| row.power).sum();
    assert!((old_total - offender.power) * 3 > old_total * 2);
    let original = initial
        .staking()
        .unwrap()
        .registration(offender.pool)
        .unwrap();
    let operator = operators
        .iter()
        .find(|key| key.verifying_key().to_bytes() == original.operator)
        .unwrap();
    let mut rotation = ControlRequest {
        context: initial
            .descriptor()
            .retirement_context(initial.staking().unwrap()),
        nam_context: initial.descriptor().nam_context().identity(),
        pool: offender.pool,
        request_id: random(),
        sequence: 1,
        action: ControlAction::RotateConsensus {
            old_key: offender.consensus,
            new_key: successor.verifying_key().to_bytes(),
            possession: [0; 64],
        },
    };
    let pop = successor
        .sign(&rotation.possession_message().unwrap())
        .to_bytes();
    if let ControlAction::RotateConsensus { possession, .. } = &mut rotation.action {
        *possession = pop;
    }
    let mut candidate = fixture
        .prover
        .funded(
            initial.descriptor().nam_context(),
            Kind::DposAdmin {
                statement: rotation.encode().unwrap(),
            },
            vec![],
            &[],
            0,
            FieldBytes::new(initial.root()).unwrap(),
        )
        .unwrap();
    candidate.signature = Some(
        operator
            .sign(&candidate.authorization_message().unwrap())
            .to_bytes(),
    );
    let payment = candidate.encode().unwrap();
    let tx = Candidate::decode(&payment).unwrap().identity().unwrap();
    let roster = initial.cec_roster_at(1).unwrap();
    let certificate = |phase| {
        let message = roster.statement(&initial.context(), phase, tx);
        let votes = financial
            .iter()
            .enumerate()
            .map(|(i, key)| Vote {
                phase,
                tx,
                signer: (i + 1) as u32,
                signature: key.sign(&message).to_bytes(),
            })
            .collect::<Vec<_>>();
        Certificate::collect(&initial.context(), &roster, phase, tx, &votes).unwrap()
    };
    let receipt = Receipt::encode_selected(
        &payment,
        &certificate(Phase::Reserve),
        &certificate(Phase::Publish),
        ReceiptProfile::Nam,
    )
    .unwrap();
    let mut entry = Vec::new();
    put_bytes(&mut entry, &receipt).unwrap();
    let history = root.join("public");
    private_dir(&history);
    let mut driver = Driver::with_timeout(&worker, &history, Duration::from_secs(300));
    let app_state = EngineAppState {
        network_descriptor: fixture.descriptor.clone(),
        nam_genesis: fixture.genesis_bytes.clone(),
        config_hash: initial.context().config,
    };
    let validators = native.iter().map(|key| json!({
        "seed_hex":hex::encode(key.to_bytes()),
        "power":powers(&initial,1).iter().find(|p|p.consensus==key.verifying_key().to_bytes()).unwrap().power,
    })).collect::<Vec<_>>();
    let init = driver.call(json!({"op":"init","chain_id":initial.chain_id(),
        "app_state_hex":hex::encode(app_state.encode().unwrap()),"app_hash_hex":hex::encode(initial.state_hash()),
        "validators":validators,"successor_seed_hex":hex::encode(successor.to_bytes())}));
    let engine_dir = root.join("engine/config");
    fs::create_dir_all(&engine_dir).unwrap();
    fs::set_permissions(&engine_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let engine = engine_dir.join("genesis.json");
    fs::copy(history.join("engine-genesis.json"), &engine).unwrap();
    let rpc = PublicRpc::new(history.join("blocks"));
    let genesis = Arc::new(
        ApplicationGenesis::load_authority_continuity(
            &helper,
            &engine,
            &rpc.url(),
            id(&init["genesis_sha256"]),
            initial.context().config,
            artifacts.clone(),
            &fixture.trust,
        )
        .unwrap(),
    );
    let config = WriterConfig {
        database: root.join("db"),
        identity: root.join("identity"),
    };
    let mut writer = Arc::new(
        DurableWriter::create_nam_with_limits(
            config.clone(),
            identity,
            genesis.ledger().clone(),
            limits(),
        )
        .unwrap(),
    );
    let mut app = CecApplication::new_dpos_authority_continuity(
        writer.clone(),
        genesis.clone(),
        &engine,
        &rpc.url(),
    )
    .unwrap();
    let mut results = Vec::new();
    let mut frozen_events = None;
    let mut frozen_treasury = None;
    let mut named_final = None;
    for height in 1..=9u64 {
        let before = writer.snapshot().unwrap();
        let entries = if height == 1 {
            vec![entry.clone()]
        } else {
            vec![]
        };
        let sequence = writer.status().unwrap().durable_sequence;
        let seconds = 100 + 12 * (height - 1);
        let time = tendermint_proto::google::protobuf::Timestamp {
            seconds: seconds as i64,
            nanos: 123,
        };
        let previous = powers(&before, height.saturating_sub(1).max(1));
        let current = powers(&before, height);
        let next = powers(&before, height + 1);
        assert_eq!(
            current.iter().any(|p| p.consensus == offender.consensus),
            height < 7
        );
        assert_eq!(
            current
                .iter()
                .any(|p| p.consensus == successor.verifying_key().to_bytes()),
            height >= 7
        );
        let mut request = BlockRequest::new(height, before.state_hash(), &entries);
        request.previous_validators = Some(&previous);
        request.current_validators = Some(&current);
        request.next_validators = Some(&next);
        request.time = Some((seconds, 123));
        if height == 8 {
            request.evidence_case = "duplicate_vote";
            request.reference_height = Some(1);
            request.duplicate_consensus = Some(offender.consensus);
        }
        let signed = driver.block(request);
        let hash = id(&signed["block_hash_hex"]);
        // There is neither the current commit nor any future signed header at
        // the real FinalizeBlock boundary. Historical commits remain available.
        let commit = history.join(format!("blocks/commit-{height}.json"));
        let held = history.join(format!("held-commit-{height}.json"));
        fs::rename(&commit, &held).unwrap();
        assert!(
            !history
                .join(format!("blocks/block-{}.json", height + 1))
                .exists()
        );
        let context = BlockContext {
            height,
            time: Some(ConsensusTime {
                seconds: seconds as i64,
                nanos: 123,
            }),
            engine_hash: Some(hash),
        };
        if height == 8 {
            // Alter only a genuine evidence signature in the public container.
            // The pinned inspector must refuse the changed signed body. This
            // is container/signature binding evidence, not a recomputed signed
            // container with a cryptographically invalid evidence signature.
            let path = history.join("blocks/block-8.json");
            let original_bytes = fs::read(&path).unwrap();
            let mut altered: Value = serde_json::from_slice(&original_bytes).unwrap();
            let signature = altered
                .pointer_mut("/block/evidence/evidence/0/value/vote_a/signature")
                .unwrap();
            let mut bytes = signature.as_str().unwrap().as_bytes().to_vec();
            bytes[0] = if bytes[0] == b'A' { b'B' } else { b'A' };
            *signature = json!(String::from_utf8(bytes).unwrap());
            fs::write(&path, serde_json::to_vec(&altered).unwrap()).unwrap();
            assert!(
                inspect_finalized_native(
                    &genesis,
                    &genesis.native_executable().unwrap(),
                    &engine,
                    &rpc.url(),
                    context,
                    before.state_hash(),
                    &entries,
                    before.staking().unwrap()
                )
                .is_err()
            );
            fs::write(&path, &original_bytes).unwrap();
            let path = history.join("blocks/validators-1.json");
            let original_bytes = fs::read(&path).unwrap();
            let mut absent: Value = serde_json::from_slice(&original_bytes).unwrap();
            absent["validators"] = json!([]);
            absent["count"] = json!("0");
            absent["total"] = json!("0");
            fs::write(&path, serde_json::to_vec(&absent).unwrap()).unwrap();
            assert!(
                inspect_finalized_native(
                    &genesis,
                    &genesis.native_executable().unwrap(),
                    &engine,
                    &rpc.url(),
                    context,
                    before.state_hash(),
                    &entries,
                    before.staking().unwrap()
                )
                .is_err()
            );
            fs::write(&path, &original_bytes).unwrap();
            assert_eq!(writer.status().unwrap().durable_sequence, sequence);
            assert_eq!(writer.snapshot().unwrap().state_hash(), before.state_hash());
            assert!(writer.checkpoint_record(height).unwrap().is_none());
        }
        let finalize = || RequestFinalizeBlock {
            height: height as i64,
            time: Some(time.clone()),
            hash: hash.to_vec().into(),
            txs: entries.iter().cloned().map(Into::into).collect(),
            ..Default::default()
        };
        let finalized = app.finalize_block(finalize());
        assert_eq!(finalized.tx_results.len(), entries.len());
        assert!(finalized.tx_results.iter().all(|r| r.code == 0));
        assert_eq!(writer.snapshot().unwrap().height(), height - 1);
        let staged = writer.checkpoint_record(height).unwrap().unwrap();
        assert!(!staged.committed);
        if height == 8 {
            let staged_sequence = writer.status().unwrap().durable_sequence;
            drop(app);
            drop(writer);
            writer = Arc::new(
                // This is an uncommitted finalized block. The original live
                // binding owns that context; a completed-history override
                // would require the current commit that does not exist yet.
                DurableWriter::open_nam_with_limits(
                    config.clone(),
                    genesis.ledger().clone(),
                    limits(),
                )
                .unwrap(),
            );
            assert_eq!(writer.snapshot().unwrap().state_hash(), before.state_hash());
            assert_eq!(writer.checkpoint_record(height).unwrap().unwrap(), staged);
            assert_eq!(writer.status().unwrap().durable_sequence, staged_sequence);
            app = CecApplication::new_dpos_authority_continuity(
                writer.clone(),
                genesis.clone(),
                &engine,
                &rpc.url(),
            )
            .unwrap();
            let retry = app.finalize_block(finalize());
            assert_eq!(retry.app_hash, finalized.app_hash);
            assert_eq!(writer.checkpoint_record(height).unwrap().unwrap(), staged);
            assert_eq!(writer.status().unwrap().durable_sequence, staged_sequence);
        }
        app.commit();
        fs::rename(&held, &commit).unwrap();
        let after = writer.snapshot().unwrap();
        let record = writer.checkpoint_record(height).unwrap().unwrap();
        assert!(record.committed);
        assert_eq!(record.state_hash, after.state_hash());
        assert_eq!(finalized.app_hash.as_ref(), after.state_hash());
        assert_eq!(after.staking().unwrap().control_receipts().count(), 1);
        assert_eq!(
            after.issued(),
            initial.issued() + u128::from(height) * 4_000_000
        );
        assert_eq!(after.collected_fees(), initial.collected_fees());
        let state = after.staking().unwrap();
        let base = initial.staking().unwrap().diagnostics();
        let now = state.diagnostics();
        assert_eq!(state.funded_fee_atoms(), 0);
        assert_eq!(
            u128::from(now.backing.get())
                + u128::from(now.commission_reserve.get())
                + u128::from(state.locked_treasury().get()),
            u128::from(base.backing.get())
                + u128::from(base.commission_reserve.get())
                + state.funded_subsidy_atoms() * u128::from(cec_nam::dpos::Q)
        );
        assert_eq!(now.held_reserve, base.held_reserve);
        assert_eq!(now.paid_native, base.paid_native);
        assert_eq!(after.tree_size(), initial.tree_size());
        assert_eq!(after.spends(), initial.spends());
        if height < 8 {
            assert!(state.serious_events().is_empty());
            assert_eq!(state.locked_treasury().get(), 0);
        } else {
            assert_eq!(state.serious_events().len(), 1);
            assert_eq!(state.evidence_verdicts().len(), 1);
            let verdict = &state.evidence_verdicts()[0].verdict;
            assert_eq!(verdict.disposition, EvidenceDisposition::VerifiedTimely);
            assert!(!verdict.engine_expired);
            assert_eq!(verdict.offenders.len(), 1);
            assert_eq!(verdict.offenders[0].consensus, offender.consensus);
            assert_eq!(verdict.offenders[0].power, offender.power);
            assert_eq!(verdict.offenders[0].attribution_height, 1);
            let event = state.serious_event(offender.pool).unwrap();
            assert_eq!(event.category, EvidenceCategory::DuplicateVote);
            assert_eq!(event.reference_height, 1);
            assert_eq!(event.attribution_height, 1);
            assert_eq!(event.historical_consensus, offender.consensus);
            assert_eq!(event.finalized_height, 8);
            assert_eq!(event.evidence, verdict.identity);
            assert!(state.is_tombstoned(offender.pool));
            assert!(state.consensus_key_tombstoned(offender.consensus));
            assert!(state.consensus_key_tombstoned(successor.verifying_key().to_bytes()));
            assert!(
                state
                    .authority_at(9)
                    .unwrap()
                    .iter()
                    .any(|p| p.pool == offender.pool)
            );
            assert!(
                !state
                    .authority_at(10)
                    .unwrap()
                    .iter()
                    .any(|p| p.pool == offender.pool)
            );
            assert_eq!(
                state.serious_assessment(offender.pool),
                Some(SeriousAssessment::FullyCollected)
            );
            let assessment = state.monetary_assessment(offender.pool).unwrap();
            assert!(assessment.collected.get() > 0);
            assert_eq!(assessment.collected, state.locked_treasury());
            if let Some(old) = &frozen_events {
                assert_eq!(state.serious_events(), old);
                assert_eq!(Some(state.locked_treasury()), frozen_treasury);
            } else {
                frozen_events = Some(state.serious_events().clone());
                frozen_treasury = Some(state.locked_treasury());
            }
            if height == 8 {
                named_final = Some(after.clone());
            }
        }
        observe(&app, &after);
        results.push(json!({"height":height,"block_hash_hex":hex::encode(hash),
            "state_hash_hex":hex::encode(after.state_hash()),"committed":true,
            "current_commit_absent_during_finalize":true,"treasury_quanta":state.locked_treasury().get().to_string()}));
    }
    let durable = writer.snapshot().unwrap();
    let replay_genesis = ApplicationGenesis::load_authority_continuity_component(
        &helper,
        &engine,
        &history.join("blocks"),
        id(&init["genesis_sha256"]),
        initial.context().config,
        artifacts,
        &fixture.trust,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let replay = VerifiedReplay::replay_until(
        &replay_genesis,
        &helper,
        &engine,
        &history.join("blocks"),
        8,
        deadline,
    )
    .unwrap();
    assert_eq!(
        replay.ledger().state_hash(),
        named_final.unwrap().state_hash()
    );
    assert_eq!(
        replay.ledger().state_hash(),
        writer.checkpoint_record(8).unwrap().unwrap().state_hash
    );
    assert_eq!(
        replay
            .verify_follow_on_until(
                &replay_genesis,
                &helper,
                &engine,
                &history.join("blocks"),
                deadline,
            )
            .unwrap()
            .height,
        9
    );
    let replay = replay
        .qualification_extend_until(
            &replay_genesis,
            &helper,
            &engine,
            &history.join("blocks"),
            9,
            deadline,
        )
        .unwrap();
    assert_eq!(replay.ledger().state_hash(), durable.state_hash());
    assert_eq!(
        replay.ledger().staking().unwrap().serious_events(),
        durable.staking().unwrap().serious_events()
    );
    assert_eq!(
        replay.ledger().staking().unwrap().locked_treasury(),
        durable.staking().unwrap().locked_treasury()
    );
    drop(app);
    drop(writer);
    let verifier = genesis
        .ledger()
        .replay_history_verifier(&history.join("blocks"))
        .unwrap();
    let reopened = DurableWriter::open_nam_with_limits_and_replay_history(
        config,
        genesis.ledger().clone(),
        limits(),
        &verifier,
    )
    .unwrap();
    assert_eq!(
        reopened.snapshot().unwrap().state_hash(),
        durable.state_hash()
    );
    assert_eq!(
        reopened
            .snapshot()
            .unwrap()
            .staking()
            .unwrap()
            .serious_events(),
        durable.staking().unwrap().serious_events()
    );
    drop(reopened);
    driver.finish();
    drop(rpc);
    save(
        root.join("finalization-results.json"),
        &json!({
            "status":"PASS_SIGNED_OFFLINE_B05_PREDECESSOR_EVIDENCE_FINALIZATION",
            "scope":"scripted 12-second signed component coordinates; no native daemon or live signer",
            "profile_hex":hex::encode(cec_ledger::staking::authority_continuity_profile()),
            "rotation_request_R":1,"rotation_emission_H":5,"rotation_activation_E":7,
            "offense_height":1,"evidence_R":8,"exclusion_effective_height":10,
            "historical_consensus_hex":hex::encode(offender.consensus),"historical_power":offender.power,
            "F":8,"signed_follow_on_height":9,"finalizations":results,
            "refusals":["altered containing evidence signature binding","missing historical H1 roster"],
            "stage_reopen_exact_finalize_retry":true,"durable_reopen":true,
            "owner_mature_redeem":"NOT_RUN: separate fresh timing fixture",
        }),
    );
    println!(
        "B05_SIGNED_OFFLINE_PREDECESSOR_FINALIZATION=PASS R1 H5 E7 offense1 R8 F8+H9 exact Stage/reopen/Finalize/Commit and replay"
    );
}

/// Bounded reconciliation of the original failed timely invocation. No fixture
/// signer, key generation, proof construction, new block or new evidence exists
/// in this selector. The retained writer is resumed at its original Stage8.
#[test]
#[ignore = "ONE original stopped B05 Stage8 reconciliation; exact retained root and genesis hash"]
fn retained_stopped_stage8_exact_reconciliation() {
    use cec_ledger::{
        InitializationTrust,
        staking::{EvidenceCategory, EvidenceDisposition},
    };
    use cec_nam::fees::{ResourcePolicy, ResourceUsage};
    use sha2::{Digest, Sha256};
    use signed_fixture::PublicRpc;

    let root = PathBuf::from(std::env::var("CEC_B05_COMPONENT_ROOT").unwrap());
    let expected_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local/dpos-b05/offline-timely")
        .canonicalize()
        .unwrap();
    assert_eq!(root, expected_root);
    let output = root.join("retained-stage8-reconciliation.json");
    assert!(
        !output.exists(),
        "the one original reconciliation already has a result"
    );
    let helper = PathBuf::from(std::env::var("CEC_B05_HELPER").unwrap());
    // This independently selected complete original engine-genesis pin binds
    // every recovered public initialization byte before it appoints any trust.
    let expected_engine = id(&json!(
        std::env::var("CEC_B05_RETAINED_GENESIS_SHA256").unwrap()
    ));
    let engine = root.join("engine/config/genesis.json");
    let engine_bytes = fs::read(&engine).unwrap();
    assert_eq!(
        <[u8; 32]>::from(Sha256::digest(&engine_bytes)),
        expected_engine
    );
    let native_genesis: Value = serde_json::from_slice(&engine_bytes).unwrap();
    let app_state = EngineAppState::decode(
        &serde_json::to_vec(&native_genesis["app_state"]).unwrap(),
        crate::genesis::GenesisLimits {
            app_state_bytes: 64 * 1024 * 1024,
            descriptor_bytes: cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES,
            genesis_bytes: cec_nam::genesis::MAX_ARTIFACT_BYTES,
        },
    )
    .unwrap();
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    // These are the original operational fixture's unchanged public policy
    // and deterministic verifier parameters, not a regenerated genesis/proof.
    let policy = ResourcePolicy {
        weights: ResourceUsage {
            public_bytes: 1,
            decode_items: 1,
            monetary_proofs: 1,
            auth_signatures: 1,
            state_queries: 1,
            nullifier_writes: 1,
            output_appends: 1,
        },
        max_public_bytes: 1_048_576,
        max_work: 2_000_000,
    };
    let trust = InitializationTrust {
        genesis: cec_nam::genesis::Trust {
            artifact: cec_nam::genesis::artifact_identity(&app_state.nam_genesis),
            proof: artifacts.identity(),
            policy: policy.id().unwrap(),
        },
        descriptor: cec_ledger::descriptor_digest(&app_state.network_descriptor),
    };
    let history = root.join("public");
    let blocks = history.join("blocks");
    assert_eq!(
        fs::read(history.join("engine-genesis.json")).unwrap(),
        engine_bytes
    );
    let held = history.join("held-commit-8.json");
    let commit = blocks.join("commit-8.json");
    assert!(held.is_file() && !commit.exists());
    assert!(!blocks.join("block-9.json").exists());
    let held_bytes = fs::read(&held).unwrap();
    let block_bytes = fs::read(blocks.join("block-8.json")).unwrap();
    let signed: Value = serde_json::from_slice(&block_bytes).unwrap();
    let block_hash = id(&signed["block_id"]["hash"]);
    // The transport only serves already retained public bytes; no signer runs.
    let rpc = PublicRpc::new(blocks.clone());
    let genesis = Arc::new(
        ApplicationGenesis::load_authority_continuity(
            &helper,
            &engine,
            &rpc.url(),
            expected_engine,
            app_state.config_hash,
            artifacts.clone(),
            &trust,
        )
        .unwrap(),
    );
    let config = WriterConfig {
        database: root.join("db"),
        identity: root.join("identity"),
    };
    let writer = Arc::new(
        DurableWriter::open_nam_with_limits(config.clone(), genesis.ledger().clone(), limits())
            .unwrap(),
    );
    let before = writer.snapshot().unwrap();
    assert_eq!(before.height(), 7);
    assert!(before.staking().unwrap().serious_events().is_empty());
    assert_eq!(before.staking().unwrap().locked_treasury().get(), 0);
    let staged = writer.checkpoint_record(8).unwrap().unwrap();
    assert!(!staged.committed);
    assert_eq!(staged.previous_hash, before.state_hash());
    assert_eq!(staged.engine_block_hash, block_hash);
    assert!(staged.entries.is_empty());
    let native = staged.native_input.as_ref().unwrap();
    assert_eq!(native.evidence.len(), 1);
    let sequence = writer.status().unwrap().durable_sequence;
    let app = CecApplication::new_dpos_authority_continuity(
        writer.clone(),
        genesis.clone(),
        &engine,
        &rpc.url(),
    )
    .unwrap();
    let time = staged.time.unwrap();
    let finalized = app.finalize_block(RequestFinalizeBlock {
        height: 8,
        time: Some(tendermint_proto::google::protobuf::Timestamp {
            seconds: time.seconds,
            nanos: time.nanos as i32,
        }),
        hash: staged.engine_block_hash.to_vec().into(),
        txs: staged.entries.iter().cloned().map(Into::into).collect(),
        ..Default::default()
    });
    assert!(finalized.tx_results.is_empty());
    assert_eq!(finalized.app_hash.as_ref(), staged.state_hash);
    assert_eq!(writer.snapshot().unwrap().state_hash(), before.state_hash());
    assert_eq!(writer.checkpoint_record(8).unwrap().unwrap(), staged);
    assert_eq!(writer.status().unwrap().durable_sequence, sequence);
    assert!(!commit.exists());
    app.commit();
    // Restore the original already signed commit as public observation only,
    // after original Stage8 activation. Retain its withheld copy and bytes.
    fs::copy(&held, &commit).unwrap();
    assert_eq!(fs::read(&commit).unwrap(), held_bytes);
    assert_eq!(fs::read(&held).unwrap(), held_bytes);
    assert_eq!(writer.status().unwrap().durable_sequence, sequence + 1);
    let committed = writer.checkpoint_record(8).unwrap().unwrap();
    let mut expected = staged.clone();
    expected.committed = true;
    assert_eq!(committed, expected);
    let after = writer.snapshot().unwrap();
    assert_eq!(after.height(), 8);
    assert_eq!(after.state_hash(), staged.state_hash);
    let state = after.staking().unwrap();
    assert_eq!(state.serious_events().len(), 1);
    assert_eq!(state.evidence_verdicts().len(), 1);
    let verdict = &state.evidence_verdicts()[0].verdict;
    assert_eq!(verdict.disposition, EvidenceDisposition::VerifiedTimely);
    assert!(!verdict.engine_expired);
    assert_eq!(verdict.offenders.len(), 1);
    let offender = &verdict.offenders[0];
    assert_eq!(offender.attribution_height, 1);
    let event = state.serious_events().values().next().unwrap();
    assert_eq!(event.category, EvidenceCategory::DuplicateVote);
    assert_eq!(event.reference_height, 1);
    assert_eq!(event.attribution_height, 1);
    assert_eq!(event.finalized_height, 8);
    assert_eq!(event.finalized_block, block_hash);
    assert_eq!(event.historical_consensus, offender.consensus);
    assert_eq!(event.evidence, verdict.identity);
    let historical = genesis.ledger().staking().unwrap().authority_at(1).unwrap();
    let original = historical
        .iter()
        .find(|row| row.pool == event.validator)
        .unwrap();
    assert_eq!(original.consensus, offender.consensus);
    assert_eq!(original.power, offender.power);
    assert!(
        !state
            .authority_at(8)
            .unwrap()
            .iter()
            .any(|row| row.consensus == offender.consensus)
    );
    assert!(
        state
            .authority_at(9)
            .unwrap()
            .iter()
            .any(|row| row.pool == event.validator)
    );
    assert!(
        !state
            .authority_at(10)
            .unwrap()
            .iter()
            .any(|row| row.pool == event.validator)
    );
    let assessment = state.monetary_assessment(event.validator).unwrap();
    assert!(assessment.collected.get() > 0);
    assert_eq!(assessment.collected, state.locked_treasury());
    assert_eq!(after.issued(), before.issued() + 4_000_000);
    assert_eq!(after.spends(), before.spends());
    assert_eq!(after.tree_size(), before.tree_size());
    let old_money = before.staking().unwrap().diagnostics();
    let new_money = state.diagnostics();
    assert_eq!(
        u128::from(new_money.backing.get())
            + u128::from(new_money.commission_reserve.get())
            + u128::from(state.locked_treasury().get()),
        u128::from(old_money.backing.get())
            + u128::from(old_money.commission_reserve.get())
            + 4_000_000u128 * u128::from(cec_nam::dpos::Q)
    );
    let frozen_events = state.serious_events().clone();
    let treasury = state.locked_treasury();
    observe(&app, &after);
    drop(app);
    drop(writer);
    let replay_genesis = ApplicationGenesis::load_authority_continuity_component(
        &helper,
        &engine,
        &blocks,
        expected_engine,
        app_state.config_hash,
        artifacts,
        &trust,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let f7 = VerifiedReplay::replay_until(&replay_genesis, &helper, &engine, &blocks, 7, deadline)
        .unwrap();
    assert_eq!(f7.ledger().state_hash(), before.state_hash());
    assert_eq!(
        f7.verify_follow_on_until(&replay_genesis, &helper, &engine, &blocks, deadline,)
            .unwrap()
            .height,
        8
    );
    let derived8 = f7
        .qualification_extend_until(&replay_genesis, &helper, &engine, &blocks, 8, deadline)
        .unwrap();
    assert_eq!(derived8.ledger().state_hash(), after.state_hash());
    assert_eq!(
        derived8.ledger().staking().unwrap().serious_events(),
        &frozen_events
    );
    assert_eq!(
        derived8.ledger().staking().unwrap().locked_treasury(),
        treasury
    );
    let verifier = genesis.ledger().replay_history_verifier(&blocks).unwrap();
    let reopened = DurableWriter::open_nam_with_limits_and_replay_history(
        config,
        genesis.ledger().clone(),
        limits(),
        &verifier,
    )
    .unwrap();
    assert_eq!(
        reopened.snapshot().unwrap().state_hash(),
        after.state_hash()
    );
    assert_eq!(
        reopened
            .snapshot()
            .unwrap()
            .staking()
            .unwrap()
            .serious_events(),
        &frozen_events
    );
    assert_eq!(
        reopened
            .snapshot()
            .unwrap()
            .staking()
            .unwrap()
            .locked_treasury(),
        treasury
    );
    assert_eq!(reopened.checkpoint_record(8).unwrap().unwrap(), committed);
    assert_eq!(
        reopened.checkpoint_record(7).unwrap().unwrap().state_hash,
        before.state_hash()
    );
    let final_sequence = reopened.status().unwrap().durable_sequence;
    assert_eq!(final_sequence, sequence + 1);
    drop(reopened);
    drop(rpc);
    assert!(!blocks.join("block-9.json").exists());
    save(
        output,
        &json!({
            "status":"PASS_ORIGINAL_STAGE8_STOPPED_RECONCILIATION_PARTIAL_B05",
            "scope":"original stopped signed component only; no new signer/proof/block/evidence",
            "original_failed_invocation_preserved":true,"original_genesis_sha256":hex::encode(expected_engine),
            "staged_input_hash_hex":hex::encode(staged.input_hash),"stage8_state_hash_hex":hex::encode(staged.state_hash),
            "repeated_finalize_appended_no_stage":true,"commit_original_stage8_once":true,
            "sequence_before_exact_retry":sequence,"sequence_after_original_commit":final_sequence,
            "event_identity_hex":hex::encode(event.identity),"evidence_identity_hex":hex::encode(event.evidence),
            "historical_consensus_hex":hex::encode(offender.consensus),"historical_power":offender.power,
            "treasury_quanta":treasury.get().to_string(),"evidence_R":8,"exclusion_effective_height":10,
            "F":7,"signed_follow_on_height":8,"derived_state_height":8,
            "signed_H9":"NOT_RUN: original fixture keys gone; no replacement signatures authorized",
            "F8_follow_on_authentication":"NOT_RUN","held_commit8_restored_as_observation_only":true,
            "held_commit8_sha256":hex::encode(Sha256::digest(&held_bytes)),
            "native_campaign":"NOT_RUN","owner_mature_redeem":"NOT_RUN: separate timing failure retained",
        }),
    );
    println!(
        "B05_RETAINED_STAGE8_RECONCILIATION=PASS_PARTIAL original Stage8 retried/committed once; F7 signed H8; derived S8 without H9"
    );
}
