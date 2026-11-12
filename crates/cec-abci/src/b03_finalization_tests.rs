//! Signed-offline B03 application regression. Fresh scratch custody only; the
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
    genesis_partition as gp,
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
#[ignore = "finite fresh signed-offline B03 finalization; explicit scratch root/helper/fixture"]
fn signed_offline_finalization() {
    use signed_fixture::{BlockRequest, Driver, PublicRpc};
    let root = PathBuf::from(std::env::var("CEC_B03_COMPONENT_ROOT").unwrap());
    assert!(root.is_absolute() && !root.exists());
    private_dir(&root);
    let helper = PathBuf::from(std::env::var("CEC_B03_HELPER").unwrap());
    let worker = PathBuf::from(std::env::var("CEC_B03_FIXTURE_BIN").unwrap());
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
    let admin = key();
    let joining = key();
    let pool = gp::stable_pool_id(
        initial.descriptor().network_id(),
        admin.verifying_key().to_bytes(),
    );
    let mut owner_secret = random();
    owner_secret[30..].fill(0);
    owner_secret[0] |= 1;
    let economic_owner = FieldBytes::from_field(
        cec_nam::note::owner(FieldBytes::new(owner_secret).unwrap().field()).unwrap(),
    );
    owner_secret.fill(0);
    let registration = gp::Registration {
        pool,
        operator: admin.verifying_key().to_bytes(),
        consensus: joining.verifying_key().to_bytes(),
        financial_owner: economic_owner,
        initial_commission: 0,
        commission: 0,
        maximum_commission: 0,
        self_bond_minimum: 1,
        metadata: "B03 signed-offline finalization".into(),
        sequence: 0,
        paused: false,
        retired: false,
    };
    let mut request = ControlRequest {
        context: initial
            .descriptor()
            .retirement_context(initial.staking().unwrap()),
        nam_context: initial.descriptor().nam_context().identity(),
        pool,
        request_id: random(),
        sequence: 1,
        action: ControlAction::Register {
            registration: registration.clone(),
            consensus_pop: [0; 64],
        },
    };
    let pop = joining
        .sign(&request.registration_pop_message().unwrap())
        .to_bytes();
    if let ControlAction::Register { consensus_pop, .. } = &mut request.action {
        *consensus_pop = pop;
    }
    let mut candidate = fixture
        .prover
        .funded(
            initial.descriptor().nam_context(),
            Kind::DposAdmin {
                statement: request.encode().unwrap(),
            },
            vec![],
            &[],
            0,
            FieldBytes::new(initial.root()).unwrap(),
        )
        .unwrap();
    candidate.signature = Some(
        admin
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
            .map(|(i, k)| Vote {
                phase,
                tx,
                signer: (i + 1) as u32,
                signature: k.sign(&message).to_bytes(),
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
    let validators = native.iter().map(|k| json!({"seed_hex":hex::encode(k.to_bytes()),"power":
        powers(&initial,1).iter().find(|p| p.consensus==k.verifying_key().to_bytes()).unwrap().power})).collect::<Vec<_>>();
    let successor = key();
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
    let writer = Arc::new(
        DurableWriter::create_nam_with_limits(
            config.clone(),
            identity,
            genesis.ledger().clone(),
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
    observe(&app, &initial);
    let mut results = Vec::new();
    for height in 1..=2u64 {
        let before = writer.snapshot().unwrap();
        let entries = if height == 1 {
            vec![entry.clone()]
        } else {
            vec![]
        };
        let sequence = writer.status().unwrap().durable_sequence;
        for entry in &entries {
            assert_eq!(
                app.check_tx(RequestCheckTx {
                    tx: entry.clone().into(),
                    ..Default::default()
                })
                .code,
                0
            );
        }
        let seconds = 100 + 12 * (height - 1);
        let time = tendermint_proto::google::protobuf::Timestamp {
            seconds: seconds as i64,
            nanos: 123,
        };
        let prepared = app.prepare_proposal(RequestPrepareProposal {
            height: height as i64,
            time: Some(time.clone()),
            max_tx_bytes: 2_097_152,
            txs: entries.iter().cloned().map(Into::into).collect(),
            ..Default::default()
        });
        assert_eq!(
            prepared.txs.iter().map(|x| x.to_vec()).collect::<Vec<_>>(),
            entries
        );
        let previous = powers(&before, height.saturating_sub(1).max(1));
        let current = powers(&before, height);
        let next = powers(&before, height + 1);
        let mut block = BlockRequest::new(height, before.state_hash(), &entries);
        block.previous_validators = Some(&previous);
        block.current_validators = Some(&current);
        block.next_validators = Some(&next);
        block.time = Some((seconds, 123));
        let signed = driver.block(block);
        let hash = id(&signed["block_hash_hex"]);
        assert_eq!(
            app.process_proposal(RequestProcessProposal {
                height: height as i64,
                time: Some(time.clone()),
                hash: hash.to_vec().into(),
                txs: prepared.txs,
                ..Default::default()
            })
            .status,
            response_process_proposal::ProposalStatus::Accept as i32
        );
        assert_eq!(writer.status().unwrap().durable_sequence, sequence);
        assert_eq!(writer.snapshot().unwrap().state_hash(), before.state_hash());
        // The real FinalizeBlock boundary has neither this height's commit nor
        // a future post-state/header. Only the previous committed block exists.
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
        let mut bad_hash = context;
        bad_hash.engine_hash = Some([0x42; 32]);
        assert!(
            inspect_finalized_native(
                &genesis,
                &genesis.native_executable().unwrap(),
                &engine,
                &rpc.url(),
                bad_hash,
                before.state_hash(),
                &entries,
                before.staking().unwrap()
            )
            .is_err()
        );
        assert!(
            inspect_finalized_native(
                &genesis,
                &genesis.native_executable().unwrap(),
                &engine,
                &rpc.url(),
                context,
                [0x43; 32],
                &entries,
                before.staking().unwrap()
            )
            .is_err()
        );
        assert_eq!(writer.status().unwrap().durable_sequence, sequence);
        assert!(writer.checkpoint_record(height).unwrap().is_none());
        let finalized = app.finalize_block(RequestFinalizeBlock {
            height: height as i64,
            time: Some(time),
            hash: hash.to_vec().into(),
            txs: entries.iter().cloned().map(Into::into).collect(),
            ..Default::default()
        });
        assert_eq!(finalized.tx_results.len(), entries.len());
        assert!(finalized.tx_results.iter().all(|r| r.code == 0));
        assert_eq!(writer.snapshot().unwrap().height(), height - 1);
        assert!(!writer.checkpoint_record(height).unwrap().unwrap().committed);
        app.commit();
        fs::rename(&held, &commit).unwrap();
        let after = writer.snapshot().unwrap();
        let record = writer.checkpoint_record(height).unwrap().unwrap();
        assert!(record.committed);
        assert_eq!(record.state_hash, after.state_hash());
        assert_eq!(finalized.app_hash.as_ref(), after.state_hash());
        assert!(after.staking().unwrap().registration(pool).unwrap() == &registration);
        assert_eq!(after.staking().unwrap().candidates().count(), 5);
        assert_eq!(after.staking().unwrap().control_receipts().count(), 1);
        assert_eq!(
            after.issued(),
            initial.issued() + u128::from(height) * 4_000_000
        );
        assert_eq!(after.collected_fees(), initial.collected_fees());
        observe(&app, &after);
        results.push(json!({"height":height,"block_hash_hex":hex::encode(hash),"state_hash_hex":hex::encode(after.state_hash()),
            "committed":true,"current_commit_absent_during_finalize":true,"registration_count":1,"issued":after.issued().to_string()}));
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
    let s1 = VerifiedReplay::replay_until(
        &replay_genesis,
        &helper,
        &engine,
        &history.join("blocks"),
        1,
        deadline,
    )
    .unwrap();
    assert_eq!(
        s1.ledger().state_hash(),
        writer.checkpoint_record(1).unwrap().unwrap().state_hash
    );
    assert_eq!(
        s1.verify_follow_on_until(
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
    let replay = s1
        .qualification_extend_until(
            &replay_genesis,
            &helper,
            &engine,
            &history.join("blocks"),
            2,
            deadline,
        )
        .unwrap();
    assert_eq!(replay.ledger().state_hash(), durable.state_hash());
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
            .control_receipts()
            .count(),
        1
    );
    drop(reopened);
    driver.finish();
    drop(rpc);
    save(
        root.join("finalization-results.json"),
        &json!({"status":"PASS_SIGNED_OFFLINE_B03_FINALIZATION",
        "scope":"scripted signed component history; no native daemon or live signer", "profile_hex":hex::encode(cec_ledger::staking::authority_continuity_profile()),
        "finalizations":results,"refusals":4,"signed_follow_on_height":2,"signed_follow_on_authenticates_state_height":1,"reopen":true}),
    );
    println!(
        "B03_SIGNED_OFFLINE_FINALIZATION=PASS H1/H2 actual Finalize/Commit, Info/query, durable reopen, signed H2->S1; four real-helper refusals"
    );
}
