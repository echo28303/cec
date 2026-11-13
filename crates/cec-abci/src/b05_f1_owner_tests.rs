//! ONE independent B05-F1 same-block timely-evidence/owner component instance.
//! The Exit result is observed before proving Realize; its immutable nominal
//! metadata is distinguished from the accountant's currently owned net assets.
use crate::{
    NativeApplication,
    application::CecApplication,
    b05_terminal_tests::{
        certified, config, powers, private_dir, put_private, retain_witness, save_private_json,
        saved_field, saved_key,
    },
    genesis::{ApplicationGenesis, EngineAppState},
    nam_fixtures::{self as f, financial_handover},
    native_messages::*,
    observer::{VerifiedReplay, inspect_finalized_native},
    s07_native_tests::{id, limits},
};
use cec_crypto::NativeCrypto;
use cec_ledger::{BlockContext, ConsensusTime, Ledger, staking::EvidenceDisposition};
use cec_nam::{
    dpos::{Action, Artifacts as ClaimArtifacts, Claim, Class, Shares, Witness},
    note::FieldBytes,
    operation::Candidate,
    proof::{Artifacts, NoteTree, Prover},
};
use cec_store::{DurableWriter, ProvisionedIdentity};
use ed25519_dalek::SigningKey;
use prost::Message;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

#[path = "s07_fixture.rs"]
mod signed_fixture;
use signed_fixture::{BlockRequest, Driver, PublicRpc};

fn private_read(path: &Path) -> Vec<u8> {
    let parent = fs::symlink_metadata(path.parent().unwrap()).unwrap();
    assert!(parent.is_dir() && !parent.file_type().is_symlink());
    assert_eq!(parent.permissions().mode() & 0o777, 0o700);
    let metadata = fs::symlink_metadata(path).unwrap();
    assert!(metadata.is_file() && !metadata.file_type().is_symlink());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    fs::read(path).unwrap()
}

fn private_array(path: &Path) -> [u8; 32] {
    let mut bytes = private_read(path);
    assert!(bytes.len() == 32, "retained private input length invalid");
    let mut value = [0; 32];
    value.copy_from_slice(&bytes);
    bytes.fill(0);
    value
}

fn retained_claim(path: &Path, index: usize) -> Claim {
    let saved: Value = serde_json::from_slice(&private_read(path)).unwrap();
    Claim::decode(&hex::decode(saved["outputs_hex"][index].as_str().unwrap()).unwrap()).unwrap()
}

fn check_candidate_spends(ledger: &Ledger, initial: &Ledger, root: &Path, height: u64) {
    let mut expected_spends = initial.spends().clone();
    let mut expected_applied = initial.applied().clone();
    for included_height in 1..=height {
        let path = root.join(format!("owner-{included_height}.candidate"));
        if !path.exists() {
            continue;
        }
        let candidate = Candidate::decode(&private_read(&path)).unwrap();
        let tx = candidate.identity().unwrap();
        assert!(expected_applied.insert(tx, (included_height, 0)).is_none());
        for nf in &candidate.body.nullifiers {
            assert!(expected_spends.insert(nf.bytes(), tx).is_none());
        }
        let cec_nam::operation::Kind::DposClaim { statement } = &candidate.body.kind else {
            panic!("retained owner candidate must be a claim");
        };
        for nf in cec_nam::dpos::Statement::decode(statement)
            .unwrap()
            .nullifiers
        {
            assert!(ledger.staking().unwrap().claim_spent(nf.bytes()));
        }
    }
    assert_eq!(ledger.spends(), &expected_spends);
    assert_eq!(ledger.applied(), &expected_applied);
}

fn continuation(
    ledger: &Ledger,
    owner: FieldBytes,
    input: &Claim,
    outputs: Vec<cec_nam::dpos::Metadata>,
    action: Action,
) -> Witness {
    let state = ledger.staking().unwrap();
    let commitment = input
        .commitment(state.binding(), ClaimArtifacts::profile())
        .unwrap();
    let position = state
        .commitments()
        .iter()
        .position(|cm| *cm == commitment)
        .unwrap();
    let tree = NoteTree::new(state.commitments()).unwrap();
    Witness::continuation(
        state.binding(),
        state.checkpoint(),
        tree.root(),
        std::slice::from_ref(input),
        vec![tree.membership(position as u32).unwrap()],
        owner.field(),
        outputs,
        action,
        None,
        ledger.descriptor().nam_context().identity(),
        FieldBytes::new(ledger.root()).unwrap(),
    )
    .unwrap()
}

#[test]
#[ignore = "ONE fresh B05-F1 same-block timely owner, genuine proof/Finalize/Commit/replay"]
fn signed_offline_same_block_timely_owner() {
    run_case(false);
}

#[test]
#[ignore = "SAME B05-F1 owner instance, reconcile original committed H2 then append only"]
fn continue_signed_offline_same_block_timely_owner() {
    run_case(true);
}

fn run_case(resume: bool) {
    let started = Instant::now();
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let local = checkout.join(".local");
    assert!(
        !fs::symlink_metadata(&local)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let parent = local.join("dpos-b05-f1");
    if !parent.exists() {
        private_dir(&parent);
    }
    let metadata = fs::symlink_metadata(&parent).unwrap();
    assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
    let root = parent.join("offline-timely-owner");
    assert_eq!(
        root.exists(),
        resume,
        "ONE selected instance; never replace retained state"
    );
    if resume {
        let metadata = fs::symlink_metadata(&root).unwrap();
        assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
    }
    let helper = PathBuf::from(std::env::var("CEC_B05_HELPER").unwrap())
        .canonicalize()
        .unwrap();
    let worker = PathBuf::from(std::env::var("CEC_B05_FIXTURE_BIN").unwrap())
        .canonicalize()
        .unwrap();
    let (
        artifacts,
        fixture_trust,
        prover,
        initialized,
        history,
        engine,
        rpc,
        genesis,
        initial,
        mut writer,
        mut app,
        mut driver,
        financial,
        owner,
        adoption,
        adopted,
        mut reserved,
        mut request_id,
        start_height,
        mut rows,
    ) = if !resume {
        // This create-new, private, fsynced selection precedes all fresh keys,
        // genesis signatures, owner proof construction and worker requests.
        save_private_json(
            parent.join("timely-owner-selection.json"),
            &json!({"schema":"cec-dpos-b05-f1-offline-selection-v1",
            "purpose":"same-block timely evidence before otherwise-valid original-owner RealizeExit",
            "root":root,"helper":helper,"worker":worker,
            "new_independent_instance":true,"replacement_allowed":false,
            "component_budget_seconds":600,"block_interval_seconds":12,"epoch_blocks":5,
            "profile_hex":hex::encode(cec_ledger::staking::authority_continuity_profile())}),
        );
        private_dir(&root);
        let custody = root.join("custody");
        private_dir(&custody);
        let identity = ProvisionedIdentity::provision(&config(&root).identity).unwrap();
        let selected_identity = identity.public_key();
        assert_eq!(
            ProvisionedIdentity::open_unbound(&config(&root).identity)
                .unwrap()
                .public_key(),
            selected_identity
        );
        let financial: [SigningKey; 3] =
            std::array::from_fn(|i| saved_key(&custody.join(format!("financial-{i}.seed"))));
        let public = [
            selected_identity,
            financial[0].verifying_key().to_bytes(),
            financial[1].verifying_key().to_bytes(),
            financial[2].verifying_key().to_bytes(),
        ];
        let native: [SigningKey; 4] =
            std::array::from_fn(|i| saved_key(&custody.join(format!("native-{i}.seed"))));
        let operators: [SigningKey; 4] =
            std::array::from_fn(|i| saved_key(&custody.join(format!("operator-{i}.seed"))));
        let finalizer = saved_key(&custody.join("finalizer.seed"));
        let owner = saved_field(&custody.join("owner.secret"));
        let network = saved_key(&custody.join("network.seed")).to_bytes();
        save_private_json(
            custody.join("selected-identities.json"),
            &json!({"financial":public.iter().map(hex::encode).collect::<Vec<_>>(),
            "native":native.iter().map(|k|hex::encode(k.verifying_key().to_bytes())).collect::<Vec<_>>(),
            "operators":operators.iter().map(|k|hex::encode(k.verifying_key().to_bytes())).collect::<Vec<_>>(),
            "finalizer":hex::encode(finalizer.verifying_key().to_bytes()),
            "owner":hex::encode(FieldBytes::from_field(cec_nam::note::owner(owner.field()).unwrap()).bytes()),
            "network":hex::encode(network)}),
        );
        let operational = financial_handover::OperationalEntryFixtureKeys {
            operators: &operators,
            finalizer: &finalizer,
            bond_secret: owner,
            network,
        };
        let artifacts = Arc::new(Artifacts::derive().unwrap());
        let (mut fixture, plan) = financial_handover::fixture_with_operational_entry_keys(
            &public,
            artifacts.clone(),
            &native,
            &operational,
        );
        for i in 0..4 {
            let selected = plan
                .registrations
                .iter()
                .find(|r| r.registration.operator == operators[i].verifying_key().to_bytes())
                .unwrap();
            assert_eq!(
                selected.registration.consensus,
                native[i].verifying_key().to_bytes()
            );
            assert!(
                selected.registration.financial_owner
                    == FieldBytes::from_field(cec_nam::note::owner(owner.field()).unwrap())
            );
        }
        assert_eq!(plan.config.finalizer, finalizer.verifying_key().to_bytes());
        assert_eq!(plan.config.network, network);
        put_private(custody.join("partition-plan.bin"), &plan.encode().unwrap());
        let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
        for (slot, expected) in descriptor["roster"].as_array().unwrap().iter().zip(public) {
            assert_eq!(id(&slot["cec_public_key_hex"]), expected);
        }
        descriptor["schema_version"] = json!("cec-network-dpos-b03-authority-continuity-local-v1");
        descriptor["staking"]["local_profile_hex"] = json!(hex::encode(
            cec_ledger::staking::authority_continuity_profile()
        ));
        descriptor["staking"]["trust_seconds"] = json!(5 * 86400);
        descriptor["staking"]["evidence_seconds"] = json!(6 * 86400);
        descriptor["staking"]["unbonding_seconds"] = json!(7 * 86400);
        fixture.descriptor = f::cj::encode(&descriptor).unwrap();
        fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
        put_private(root.join("network-descriptor.json"), &fixture.descriptor);
        put_private(root.join("nam-genesis.bin"), &fixture.genesis_bytes);
        let unbound = fixture.ledger(&NativeCrypto::new());
        assert_eq!(unbound.staking().unwrap().config().epoch_blocks(), 5);
        assert!(unbound.descriptor().dpos_authority_continuity());
        assert!(!unbound.descriptor().network_admission_allowed());
        let history = root.join("public");
        private_dir(&history);
        let mut driver = Driver::with_retained_timeout(&worker, &history, Duration::from_secs(600));
        let app_state = EngineAppState {
            network_descriptor: fixture.descriptor.clone(),
            nam_genesis: fixture.genesis_bytes.clone(),
            config_hash: unbound.context().config,
        };
        let validators = native.iter().map(|key| json!({
        "seed_hex":hex::encode(key.to_bytes()),
        "power":powers(&unbound,1).iter().find(|p|p.consensus==key.verifying_key().to_bytes()).unwrap().power
    })).collect::<Vec<_>>();
        let initialized = driver.call(json!({"op":"init","chain_id":unbound.chain_id(),
        "app_state_hex":hex::encode(app_state.encode().unwrap()),
        "app_hash_hex":hex::encode(unbound.state_hash()),"validators":validators}));
        drop(native);
        private_dir(&root.join("engine"));
        private_dir(&root.join("engine/config"));
        let engine = root.join("engine/config/genesis.json");
        put_private(
            &engine,
            &fs::read(history.join("engine-genesis.json")).unwrap(),
        );
        let rpc = PublicRpc::new(history.join("blocks"));
        let genesis = Arc::new(
            ApplicationGenesis::load_authority_continuity(
                &helper,
                &engine,
                &rpc.url(),
                id(&initialized["genesis_sha256"]),
                unbound.context().config,
                artifacts.clone(),
                &fixture.trust,
            )
            .unwrap(),
        );
        let initial = genesis.ledger().clone();
        let mut writer = Arc::new(
            DurableWriter::create_nam_with_limits(
                config(&root),
                identity,
                initial.clone(),
                limits(),
            )
            .unwrap(),
        );
        let app = CecApplication::new_dpos_authority_continuity(
            writer.clone(),
            genesis.clone(),
            &engine,
            &rpc.url(),
        )
        .unwrap();
        let entitlement = fixture.genesis.partition().entitlements()[0].identity;
        let state = initial.staking().unwrap();
        let adoption = Witness::adoption(
            state.binding(),
            state.checkpoint(),
            entitlement,
            owner.field(),
            state.initial_metadata(entitlement).unwrap(),
            initial.descriptor().nam_context().identity(),
            FieldBytes::new(initial.root()).unwrap(),
        )
        .unwrap();
        let adopted = adoption.output_claims()[0].clone();
        (
            artifacts,
            fixture.trust,
            fixture.prover,
            initialized,
            history,
            engine,
            rpc,
            genesis,
            initial,
            writer,
            app,
            driver,
            financial,
            owner,
            Some(adoption),
            adopted,
            None,
            [0; 32],
            1u64,
            vec![],
        )
    } else {
        // Read original custody only. No Fixture constructor, new seed, owner
        // witness, proof, genesis signature, or worker init is reachable here.
        let selection: Value =
            serde_json::from_slice(&private_read(&parent.join("timely-owner-selection.json")))
                .unwrap();
        assert_eq!(selection["root"], json!(root));
        assert_eq!(
            selection["purpose"],
            "same-block timely evidence before otherwise-valid original-owner RealizeExit"
        );
        let custody = root.join("custody");
        let selected: Value =
            serde_json::from_slice(&private_read(&custody.join("selected-identities.json")))
                .unwrap();
        let load_key = |stem: &str| {
            let mut seed = private_array(&custody.join(stem));
            let key = SigningKey::from_bytes(&seed);
            seed.fill(0);
            key
        };
        let financial: [SigningKey; 3] =
            std::array::from_fn(|i| load_key(&format!("financial-{i}.seed")));
        for i in 0..3 {
            assert_eq!(
                id(&selected["financial"][i + 1]),
                financial[i].verifying_key().to_bytes()
            );
        }
        for i in 0..4 {
            assert_eq!(
                id(&selected["native"][i]),
                load_key(&format!("native-{i}.seed"))
                    .verifying_key()
                    .to_bytes()
            );
            assert_eq!(
                id(&selected["operators"][i]),
                load_key(&format!("operator-{i}.seed"))
                    .verifying_key()
                    .to_bytes()
            );
        }
        assert_eq!(
            id(&selected["finalizer"]),
            load_key("finalizer.seed").verifying_key().to_bytes()
        );
        assert_eq!(
            id(&selected["network"]),
            load_key("network.seed").to_bytes()
        );
        let mut owner_bytes = private_array(&custody.join("owner.secret"));
        let owner = FieldBytes::new(owner_bytes).unwrap();
        owner_bytes.fill(0);
        assert_eq!(
            id(&selected["owner"]),
            FieldBytes::from_field(cec_nam::note::owner(owner.field()).unwrap()).bytes()
        );
        let descriptor = private_read(&root.join("network-descriptor.json"));
        let descriptor_json: Value = serde_json::from_slice(&descriptor).unwrap();
        let artifacts = Arc::new(Artifacts::derive().unwrap());
        // The original fixture's independently selected policy is unchanged.
        let policy = cec_nam::fees::ResourcePolicy {
            weights: cec_nam::fees::ResourceUsage {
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
        let trust = cec_ledger::InitializationTrust {
            genesis: cec_nam::genesis::Trust {
                artifact: id(&descriptor_json["genesis_artifact"]),
                proof: artifacts.identity(),
                policy: policy.id().unwrap(),
            },
            descriptor: cec_ledger::descriptor_digest(&descriptor),
        };
        let initialized: Value = serde_json::from_slice(&private_read(
            &root.join("driver-decisions/0000-response.json"),
        ))
        .unwrap();
        let expected_genesis = std::env::var("CEC_B05_F1_OWNER_RETAINED_GENESIS_SHA256").unwrap();
        assert_eq!(initialized["genesis_sha256"], expected_genesis);
        let history = root.join("public");
        let engine = root.join("engine/config/genesis.json");
        assert_eq!(
            private_read(&engine),
            private_read(&history.join("engine-genesis.json"))
        );
        let rpc = PublicRpc::new(history.join("blocks"));
        let engine_json: Value = serde_json::from_slice(&private_read(&engine)).unwrap();
        let config_hash = id(&engine_json["app_state"]["config_hash_hex"]);
        let genesis = Arc::new(
            ApplicationGenesis::load_authority_continuity(
                &helper,
                &engine,
                &rpc.url(),
                id(&initialized["genesis_sha256"]),
                config_hash,
                artifacts.clone(),
                &trust,
            )
            .unwrap(),
        );
        let initial = genesis.ledger().clone();
        assert_eq!(initial.descriptor().bytes(), descriptor.as_slice());
        assert_eq!(initial.staking().unwrap().config().epoch_blocks(), 5);
        let verifier = initial
            .replay_history_verifier(&history.join("blocks"))
            .unwrap();
        let writer = Arc::new(
            DurableWriter::open_nam_with_limits_and_replay_history(
                config(&root),
                initial.clone(),
                limits(),
                &verifier,
            )
            .unwrap(),
        );
        assert_eq!(id(&selected["financial"][0]), writer.public_key().unwrap());
        assert_eq!(writer.snapshot().unwrap().height(), 2);
        assert!(writer.checkpoint_record(3).unwrap().is_none());
        assert!(!history.join("blocks/block-3.json").exists());
        assert!(!history.join("blocks/commit-3.json").exists());
        assert!(!history.join("held-commit-2.json").exists());
        let replay_genesis = ApplicationGenesis::load_authority_continuity_component(
            &helper,
            &engine,
            &history.join("blocks"),
            id(&initialized["genesis_sha256"]),
            config_hash,
            artifacts.clone(),
            &trust,
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(120);
        let replay = VerifiedReplay::replay_until(
            &replay_genesis,
            &helper,
            &engine,
            &history.join("blocks"),
            1,
            deadline,
        )
        .unwrap();
        assert_eq!(
            replay
                .verify_follow_on_until(
                    &replay_genesis,
                    &helper,
                    &engine,
                    &history.join("blocks"),
                    deadline
                )
                .unwrap()
                .height,
            2
        );
        let replay = replay
            .qualification_extend_until(
                &replay_genesis,
                &helper,
                &engine,
                &history.join("blocks"),
                2,
                deadline,
            )
            .unwrap();
        assert_eq!(
            replay.ledger().state_hash(),
            writer.snapshot().unwrap().state_hash()
        );
        let adopted = retained_claim(&custody.join("owner-1.witness.json"), 0);
        let reserved_outputs: Value =
            serde_json::from_slice(&private_read(&custody.join("owner-2.witness.json"))).unwrap();
        let reserved = retained_claim(
            &custody.join("owner-2.witness.json"),
            reserved_outputs["outputs_hex"].as_array().unwrap().len() - 1,
        );
        let request_id = reserved.metadata.reservation;
        assert_eq!(reserved.metadata.class, Class::Reserved);
        assert_eq!(
            request_id,
            adopted
                .nullifier(
                    initial.staking().unwrap().binding(),
                    ClaimArtifacts::profile(),
                    owner.field()
                )
                .unwrap()
                .bytes()
        );
        let durable = writer.snapshot().unwrap();
        let mut rows = vec![];
        for height in 1..=2 {
            let candidate = Candidate::decode(&private_read(
                &root.join(format!("owner-{height}.candidate")),
            ))
            .unwrap();
            let entry = private_read(&root.join(format!("owner-{height}.entry")));
            let record = writer.checkpoint_record(height).unwrap().unwrap();
            assert!(record.committed);
            assert_eq!(record.entries, vec![entry.clone()]);
            let response: Value = serde_json::from_slice(&private_read(
                &root.join(format!("driver-decisions/{height:04}-response.json")),
            ))
            .unwrap();
            assert_eq!(record.engine_block_hash, id(&response["block_hash_hex"]));
            let request = RequestFinalizeBlock::decode(
                private_read(&root.join(format!("finalize-{height}.request.pb"))).as_slice(),
            )
            .unwrap();
            assert_eq!(request.height, height as i64);
            assert_eq!(request.hash.as_ref(), record.engine_block_hash);
            assert_eq!(request.txs.len(), 1);
            assert_eq!(request.txs[0].as_ref(), entry.as_slice());
            let finalized = ResponseFinalizeBlock::decode(
                private_read(&root.join(format!("finalize-{height}.response.pb"))).as_slice(),
            )
            .unwrap();
            assert_eq!(finalized.tx_results.len(), 1);
            assert_eq!(finalized.tx_results[0].code, 0);
            assert_eq!(finalized.app_hash.as_ref(), record.state_hash);
            let tx = candidate.identity().unwrap();
            assert_eq!(durable.applied().get(&tx), Some(&(height, 0)));
            for nf in candidate.body.nullifiers {
                assert_eq!(durable.spends().get(&nf.bytes()), Some(&tx));
            }
            rows.push(json!({"height":height,"block_hash_hex":hex::encode(record.engine_block_hash),
                "state_hash_hex":hex::encode(record.state_hash),"entries":1,"committed":true,"reused_original_prefix":true}));
        }
        check_candidate_spends(&durable, &initial, &root, 2);
        save_private_json(
            root.join("retained-h2-reconciliation.json"),
            &json!({
            "schema":"cec-dpos-b05-f1-owner-original-prefix-v1","status":"PASS_COMMITTED_H2",
            "genesis_sha256":initialized["genesis_sha256"],"height":2,
            "state_hash_hex":hex::encode(durable.state_hash()),
            "durable_sequence":writer.status().unwrap().durable_sequence,
            "original_candidates_reused":true,"new_proofs_or_signatures":false,"next_height":3}),
        );
        let mut driver =
            Driver::with_retained_continuation(&worker, &history, Duration::from_secs(600));
        let tip: Value = serde_json::from_slice(&private_read(
            &root.join("driver-decisions/0002-response.json"),
        ))
        .unwrap();
        let resumed = driver.call(
            json!({"op":"resume_b05_f1_h2","genesis_sha256":expected_genesis,
            "tip_block_hash_hex":tip["block_hash_hex"],"purpose":"timely-owner"}),
        );
        assert_eq!(resumed["op"], "resume_b05_f1_h2");
        assert_eq!(resumed["height"], 2);
        let app = CecApplication::new_dpos_authority_continuity(
            writer.clone(),
            genesis.clone(),
            &engine,
            &rpc.url(),
        )
        .unwrap();
        let prover = Prover::new(artifacts.clone()).unwrap();
        (
            artifacts,
            trust,
            prover,
            initialized,
            history,
            engine,
            rpc,
            genesis,
            initial,
            writer,
            app,
            driver,
            financial,
            owner,
            None,
            adopted,
            Some(reserved),
            request_id,
            3u64,
            rows,
        )
    };
    let custody = root.join("custody");
    let claim_artifacts = ClaimArtifacts::derive().unwrap();
    let state = initial.staking().unwrap();
    let offender = *state
        .authority_at(1)
        .unwrap()
        .iter()
        .find(|p| p.pool == adopted.metadata.pool)
        .unwrap();
    let mut original_e = None;
    let mut realized = None;
    let mut owner_height = None;
    let mut named_final = None;
    let mut frozen_events = None;
    let mut frozen_assessment = None;
    let mut owner_receipt = None;
    for height in start_height..=12u64 {
        assert!(
            started.elapsed() < Duration::from_secs(540),
            "600s component budget; cleanup reserve"
        );
        let before = writer.snapshot().unwrap();
        let state = before.staking().unwrap();
        let witness = if height == 1 {
            Some(adoption.as_ref().unwrap().clone())
        } else if height == 2 {
            request_id = adopted
                .nullifier(state.binding(), ClaimArtifacts::profile(), owner.field())
                .unwrap()
                .bytes();
            let outputs = state
                .requested_metadata(
                    &adopted.metadata,
                    Shares::new(adopted.metadata.units.get() / 4),
                    request_id,
                )
                .unwrap();
            let witness = continuation(&before, owner, &adopted, outputs, Action::RequestExit);
            reserved = Some(witness.output_claims().last().unwrap().clone());
            Some(witness)
        } else if owner_height.is_none() && state.result(request_id).is_some() {
            let result = state.result(request_id).unwrap().clone();
            assert!(
                result.effective_height < height,
                "E must already be observed"
            );
            assert_eq!(result.effective_nanos, 123);
            assert_eq!(
                result.metadata.maturity_seconds,
                u128::from(result.effective_seconds + 7 * 86400 + 1)
            );
            assert_eq!(
                result.liability_deadline,
                result.effective_seconds + 6 * 86400
            );
            assert_eq!(result.request, request_id);
            original_e = Some(result);
            let reserved = reserved.as_ref().unwrap();
            let witness = continuation(
                &before,
                owner,
                reserved,
                vec![state.realized_metadata(&reserved.metadata).unwrap()],
                Action::RealizeExit,
            );
            state.check(&witness.statement).unwrap();
            realized = Some(witness.output_claims()[0].clone());
            owner_height = Some(height);
            Some(witness)
        } else {
            None
        };
        let is_owner = owner_height == Some(height);
        let mut baseline_net = None;
        let entries = witness
            .map(|witness| {
                retain_witness(
                    &custody.join(format!("owner-{height}.witness.json")),
                    &witness,
                );
                let candidate = prover
                    .fund_claim(
                        before.descriptor().nam_context(),
                        &claim_artifacts,
                        &witness,
                        vec![],
                        &[],
                        0,
                    )
                    .unwrap()
                    .encode()
                    .unwrap();
                put_private(root.join(format!("owner-{height}.candidate")), &candidate);
                if is_owner {
                    // Otherwise-valid proof and owner operation through the ordinary
                    // verifier/accountant. This clone is never published or signed.
                    let checked = before
                        .verify_payment(&NativeCrypto::new(), &candidate)
                        .unwrap();
                    let claim = checked.nam().unwrap().dpos_claim().unwrap();
                    let mut counterfactual = state.clone();
                    let effects = counterfactual.apply_checked(claim).unwrap();
                    assert_eq!(effects.payout_atoms, 0);
                    assert_eq!(effects.outputs.len(), 1);
                    let net = counterfactual
                        .owned_assets(&realized.as_ref().unwrap().metadata)
                        .unwrap();
                    assert_eq!(
                        u128::from(net.get()),
                        original_e.as_ref().unwrap().metadata.units.get()
                    );
                    baseline_net = Some(net);
                    assert_eq!(writer.snapshot().unwrap().state_hash(), before.state_hash());
                }
                let entry = certified(&before, &financial, &candidate);
                put_private(root.join(format!("owner-{height}.entry")), &entry);
                vec![entry]
            })
            .unwrap_or_default();
        let seconds = 100 + 12 * (height - 1);
        let previous = powers(&before, height.saturating_sub(1).max(1));
        let current = powers(&before, height);
        let next = powers(&before, height + 1);
        let mut request = BlockRequest::new(height, before.state_hash(), &entries);
        request.previous_validators = Some(&previous);
        request.current_validators = Some(&current);
        request.next_validators = Some(&next);
        request.time = Some((seconds, 123));
        if is_owner {
            request.evidence_case = "duplicate_vote";
            request.reference_height = Some(1);
            request.duplicate_consensus = Some(offender.consensus);
        }
        let signed = driver.block(request);
        let hash = id(&signed["block_hash_hex"]);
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
        let mut expected_net = None;
        if is_owner {
            let native = inspect_finalized_native(
                &genesis,
                &genesis.native_executable().unwrap(),
                &engine,
                &rpc.url(),
                context,
                before.state_hash(),
                &entries,
                state,
            )
            .unwrap();
            put_private(
                root.join("owner-native-input.bin"),
                &native.encode().unwrap(),
            );
            // Read-only evidence-first composition: same authenticated native
            // body and accountant, with no owner effects. No alternate header,
            // block, signature or durable decision is made from this value.
            let evidence_only = before
                .prepare_with_native_context(&NativeCrypto::new(), context, &[], &native)
                .unwrap();
            let expected = evidence_only.staking().unwrap();
            let net = expected
                .owned_assets(&realized.as_ref().unwrap().metadata)
                .unwrap();
            assert!(net < baseline_net.unwrap());
            assert!(expected.locked_treasury().get() > 0);
            expected_net = Some(net);
            put_private(
                root.join("evidence-before-owner-state.bin"),
                &expected.encode().unwrap(),
            );
        }
        let finalize_request = RequestFinalizeBlock {
            height: height as i64,
            time: Some(tendermint_proto::google::protobuf::Timestamp {
                seconds: seconds as i64,
                nanos: 123,
            }),
            hash: hash.to_vec().into(),
            txs: entries.iter().cloned().map(Into::into).collect(),
            ..Default::default()
        };
        put_private(
            root.join(format!("finalize-{height}.request.pb")),
            &finalize_request.encode_to_vec(),
        );
        let finalized = app.finalize_block(finalize_request.clone());
        put_private(
            root.join(format!("finalize-{height}.response.pb")),
            &finalized.encode_to_vec(),
        );
        assert_eq!(finalized.tx_results.len(), entries.len());
        assert!(finalized.tx_results.iter().all(|r| r.code == 0));
        assert_eq!(writer.snapshot().unwrap().state_hash(), before.state_hash());
        let staged = writer.checkpoint_record(height).unwrap().unwrap();
        assert!(!staged.committed);
        if is_owner {
            let sequence = writer.status().unwrap().durable_sequence;
            drop(app);
            drop(writer);
            writer = Arc::new(
                DurableWriter::open_nam_with_limits(config(&root), initial.clone(), limits())
                    .unwrap(),
            );
            assert_eq!(writer.checkpoint_record(height).unwrap().unwrap(), staged);
            assert_eq!(writer.snapshot().unwrap().state_hash(), before.state_hash());
            app = CecApplication::new_dpos_authority_continuity(
                writer.clone(),
                genesis.clone(),
                &engine,
                &rpc.url(),
            )
            .unwrap();
            assert_eq!(app.finalize_block(finalize_request.clone()), finalized);
            assert_eq!(writer.status().unwrap().durable_sequence, sequence);
        }
        app.commit();
        fs::rename(&held, &commit).unwrap();
        let after = writer.snapshot().unwrap();
        let state = after.staking().unwrap();
        assert_eq!(after.height(), height);
        assert_eq!(after.state_hash().as_slice(), finalized.app_hash.as_ref());
        assert!(writer.checkpoint_record(height).unwrap().unwrap().committed);
        assert_eq!(
            after.issued(),
            initial.issued() + u128::from(height) * 4_000_000
        );
        assert_eq!(after.collected_fees(), initial.collected_fees());
        assert_eq!(state.funded_fee_atoms(), 0);
        assert_eq!(after.tree_size(), initial.tree_size());
        check_candidate_spends(&after, &initial, &root, height);
        let base = initial.staking().unwrap().diagnostics();
        let now = state.diagnostics();
        assert_eq!(now.paid_native, 0);
        assert_eq!(
            u128::from(now.backing.get())
                + u128::from(now.commission_reserve.get())
                + u128::from(now.held_reserve.get())
                + u128::from(now.unbonded.get())
                + u128::from(state.locked_treasury().get())
                + now.paid_native,
            u128::from(base.backing.get())
                + u128::from(base.commission_reserve.get())
                + u128::from(base.held_reserve.get())
                + u128::from(base.unbonded.get())
                + state.funded_subsidy_atoms() * u128::from(cec_nam::dpos::Q)
        );
        if is_owner {
            assert_eq!(state.evidence_verdicts().len(), 1);
            let verdict = &state.evidence_verdicts()[0].verdict;
            assert_eq!(verdict.disposition, EvidenceDisposition::VerifiedTimely);
            assert!(!verdict.engine_expired);
            assert_eq!(verdict.offenders.len(), 1);
            assert_eq!(verdict.offenders[0].consensus, offender.consensus);
            assert_eq!(verdict.offenders[0].power, offender.power);
            assert_eq!(verdict.offenders[0].attribution_height, 1);
            let event = state.serious_event(offender.pool).unwrap();
            assert_eq!(event.evidence, verdict.identity);
            assert_eq!(event.historical_consensus, offender.consensus);
            assert_eq!(event.reference_height, 1);
            assert_eq!(event.finalized_height, height);
            let assessment = state.monetary_assessment(offender.pool).unwrap();
            assert!(assessment.nominal.get() > 0);
            assert_eq!(assessment.nominal, assessment.collected);
            assert_eq!(assessment.debt.get(), 0);
            assert_eq!(state.locked_treasury(), assessment.collected);
            assert!(state.is_tombstoned(offender.pool));
            let claim = realized.as_ref().unwrap();
            assert_eq!(claim.metadata.class, Class::Exit);
            assert!(state.result(request_id).unwrap() == original_e.as_ref().unwrap());
            let net = state.owned_assets(&claim.metadata).unwrap();
            assert_eq!(Some(net), expected_net);
            assert!(net < baseline_net.unwrap());
            assert!(
                state.claim_spent(
                    reserved
                        .as_ref()
                        .unwrap()
                        .nullifier(state.binding(), ClaimArtifacts::profile(), owner.field())
                        .unwrap()
                        .bytes()
                )
            );
            assert!(
                state.commitments().contains(
                    &claim
                        .commitment(state.binding(), ClaimArtifacts::profile())
                        .unwrap()
                )
            );
            frozen_events = Some(state.serious_events().clone());
            frozen_assessment = Some(assessment);
            named_final = Some(after.clone());
            let sequence = writer.status().unwrap().durable_sequence;
            assert_eq!(app.finalize_block(finalize_request), finalized);
            app.commit();
            assert_eq!(writer.status().unwrap().durable_sequence, sequence);
            assert_eq!(writer.snapshot().unwrap().state_hash(), after.state_hash());
            let result = original_e.as_ref().unwrap();
            owner_receipt = Some(json!({"owner_height":height,"action":"RealizeExit",
                "otherwise_valid_without_evidence":true,"owner_accepted":true,"payout_atoms":"0",
                "original_E":result.effective_height,"original_E_seconds":result.effective_seconds,
                "original_E_nanos":result.effective_nanos,"immutable_exit_hex":hex::encode(result.identity().unwrap()),
                "liability_deadline_seconds":result.liability_deadline,
                "rounded_maturity_seconds":result.metadata.maturity_seconds.to_string(),
                "nominal_exit_quanta":result.metadata.units.get().to_string(),
                "pre_evidence_owned_quanta":baseline_net.unwrap().get().to_string(),
                "post_evidence_owned_quanta":net.get().to_string(),
                "assessed_quanta":assessment.nominal.get().to_string(),
                "collected_quanta":assessment.collected.get().to_string(),"debt_quanta":"0",
                "locked_treasury_quanta":state.locked_treasury().get().to_string(),
                "first_event_hex":hex::encode(event.identity),"offender_pool_hex":hex::encode(offender.pool),
                "historical_consensus_hex":hex::encode(offender.consensus),"historical_power":offender.power,
                "exact_Stage_reopen_retry":true,"exact_Commit_retry":true}));
        } else if owner_height.is_some() {
            assert_eq!(state.serious_events(), frozen_events.as_ref().unwrap());
            assert_eq!(state.monetary_assessment(offender.pool), frozen_assessment);
            assert_eq!(
                state.locked_treasury(),
                frozen_assessment.unwrap().collected
            );
        } else {
            assert!(state.serious_events().is_empty());
            assert_eq!(state.locked_treasury().get(), 0);
        }
        rows.push(json!({"height":height,"block_hash_hex":hex::encode(hash),
            "state_hash_hex":hex::encode(after.state_hash()),"entries":entries.len(),
            "current_commit_absent_during_finalize":true,"committed":true}));
        if owner_height.is_some_and(|r| height == r + 1) {
            break;
        }
    }
    let owner_height = owner_height.expect("observed E and same-block owner path were reached");
    driver.finish();
    let durable = writer.snapshot().unwrap();
    assert_eq!(durable.height(), owner_height + 1);
    let replay_genesis = ApplicationGenesis::load_authority_continuity_component(
        &helper,
        &engine,
        &history.join("blocks"),
        id(&initialized["genesis_sha256"]),
        initial.context().config,
        artifacts,
        &fixture_trust,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let replay = VerifiedReplay::replay_until(
        &replay_genesis,
        &helper,
        &engine,
        &history.join("blocks"),
        owner_height,
        deadline,
    )
    .unwrap();
    assert_eq!(
        replay.ledger().state_hash(),
        named_final.unwrap().state_hash()
    );
    assert_eq!(
        replay
            .verify_follow_on_until(
                &replay_genesis,
                &helper,
                &engine,
                &history.join("blocks"),
                deadline
            )
            .unwrap()
            .height,
        owner_height + 1
    );
    let replay = replay
        .qualification_extend_until(
            &replay_genesis,
            &helper,
            &engine,
            &history.join("blocks"),
            owner_height + 1,
            deadline,
        )
        .unwrap();
    assert_eq!(replay.ledger().state_hash(), durable.state_hash());
    assert_eq!(
        replay.ledger().staking().unwrap().encode().unwrap(),
        durable.staking().unwrap().encode().unwrap()
    );
    drop(app);
    drop(writer);
    let history_verifier = initial
        .replay_history_verifier(&history.join("blocks"))
        .unwrap();
    let reopened = DurableWriter::open_nam_with_limits_and_replay_history(
        config(&root),
        initial,
        limits(),
        &history_verifier,
    )
    .unwrap();
    assert_eq!(
        reopened.snapshot().unwrap().state_hash(),
        durable.state_hash()
    );
    save_private_json(
        root.join("completion.json"),
        &json!({
            "schema":"cec-dpos-b05-f1-timely-owner-component-v1","status":"PASS",
            "scope":"new signed-offline component; native services NOT_RUN",
            "root":root,"owner":owner_receipt.unwrap(),"blocks":rows,
            "signed_follow_on_height":owner_height+1,"independent_replay":"PASS",
            "committed_reopen":"PASS","conservation":"PASS","elapsed_seconds":started.elapsed().as_secs_f64(),
            "note":"Realize retains immutable E nominal metadata; current lawful owned net reflects the same-block evidence. This net convergence check alone does not detect swapping reducer order; source callback ordering is reviewed independently. No mature withdrawal claimed."
        }),
    );
    eprintln!(
        "B05_F1_TIMELY_OWNER=PASS owner_height={owner_height} signed_follow_on={}",
        owner_height + 1
    );
}
