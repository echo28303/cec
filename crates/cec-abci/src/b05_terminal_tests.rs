//! Fresh signed-offline B05 terminal integration through the current application.
//! H1 adopts an owner claim, H2 requests Exit, H3 removes every eligible pool.
//! The unresolved Exit is retained; no terminal H+1 is constructed or signed.
use crate::{
    NativeApplication,
    application::CecApplication,
    genesis::{ApplicationGenesis, EngineAppState},
    nam_fixtures::{self as f, financial_handover},
    native_messages::*,
    observer::{ReplayError, VerifiedReplay},
    s07_native_tests::{id, limits, save, trust},
};
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    wire::{Phase, put_bytes},
};
use cec_crypto::NativeCrypto;
use cec_ledger::{Ledger, NativePower, staking::TerminalHaltReason};
use cec_nam::{
    dpos::{Action, Artifacts as ClaimArtifacts, Class, Witness},
    note::FieldBytes,
    operation::Candidate,
    proof::{Artifacts, NoteTree},
};
use cec_store::{DurableWriter, ProvisionedIdentity, StoreError, WriterConfig};
use ed25519_dalek::{Signer, SigningKey};
use prost::Message;
use serde_json::{Value, json};
use std::{
    fs,
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

#[path = "s07_fixture.rs"]
mod signed_fixture;
use signed_fixture::{BlockRequest, Driver, PublicRpc};

fn random() -> [u8; 32] {
    let mut seed = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut seed)
        .unwrap();
    seed
}
fn key() -> SigningKey {
    let mut seed = random();
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    key
}
fn private_dir(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}
fn config(root: &Path) -> WriterConfig {
    WriterConfig {
        database: root.join("db"),
        identity: root.join("identity"),
    }
}
fn powers(ledger: &Ledger, height: u64) -> Vec<NativePower> {
    let mut powers = ledger
        .staking()
        .unwrap()
        .authority_at(height)
        .unwrap()
        .into_iter()
        .map(|p| NativePower {
            consensus: p.consensus,
            power: p.power,
        })
        .collect::<Vec<_>>();
    powers.sort_by_key(|p| p.consensus);
    powers
}
fn certified(ledger: &Ledger, financial: &[SigningKey; 3], bytes: &[u8]) -> Vec<u8> {
    let tx = Candidate::decode(bytes).unwrap().identity().unwrap();
    let roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
    let certificate = |phase| {
        let message = roster.statement(&ledger.context(), phase, tx);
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
        Certificate::collect(&ledger.context(), &roster, phase, tx, &votes).unwrap()
    };
    let receipt = Receipt::encode_selected(
        bytes,
        &certificate(Phase::Reserve),
        &certificate(Phase::Publish),
        ReceiptProfile::Nam,
    )
    .unwrap();
    let mut framed = vec![];
    put_bytes(&mut framed, &receipt).unwrap();
    framed
}
fn fenced(writer: &DurableWriter, height: u64) {
    assert_eq!(writer.snapshot().unwrap().height(), height);
    assert!(writer.status().unwrap().signing_halted);
    assert!(matches!(
        writer.reserve(&[]),
        Err(StoreError::SigningHalted)
    ));
}

#[test]
#[ignore = "finite fresh B05 signed-offline current terminal callback, retained Stage/reopen/retry"]
fn signed_offline_terminal_finalize_commit_reopen() {
    let started = Instant::now();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/dpos-b05/offline-terminal");
    assert!(
        !root.exists(),
        "retained terminal fixture must never be overwritten"
    );
    fs::create_dir_all(root.parent().unwrap()).unwrap();
    private_dir(&root);
    let root = root.canonicalize().unwrap();
    let helper = PathBuf::from(std::env::var("CEC_B05_HELPER").unwrap());
    let worker = PathBuf::from(std::env::var("CEC_B05_FIXTURE_BIN").unwrap());
    let identity = ProvisionedIdentity::provision(&config(&root).identity).unwrap();
    let financial = std::array::from_fn(|_| key());
    let public = [
        identity.public_key(),
        financial[0].verifying_key().to_bytes(),
        financial[1].verifying_key().to_bytes(),
        financial[2].verifying_key().to_bytes(),
    ];
    let native = std::array::from_fn(|_| key());
    let operators = std::array::from_fn(|_| key());
    let finalizer = key();
    let mut seed = random();
    seed[30..].fill(0);
    seed[0] |= 1;
    let owner = FieldBytes::new(seed).unwrap();
    seed.fill(0);
    let operational = financial_handover::OperationalEntryFixtureKeys {
        operators: &operators,
        finalizer: &finalizer,
        bond_secret: owner,
        network: random(),
    };
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let (mut fixture, _) = financial_handover::fixture_with_operational_entry_keys(
        &public,
        artifacts.clone(),
        &native,
        &operational,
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
    let unbound = fixture.ledger(&NativeCrypto::new());
    assert!(unbound.descriptor().dpos_authority_continuity());
    assert_eq!(unbound.staking().unwrap().config().epoch_blocks(), 5);
    assert!(!unbound.descriptor().network_admission_allowed());
    let history = root.join("public");
    private_dir(&history);
    let mut driver = Driver::with_timeout(&worker, &history, Duration::from_secs(600));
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
    fs::create_dir(root.join("engine")).unwrap();
    private_dir(&root.join("engine/config"));
    let engine = root.join("engine/config/genesis.json");
    fs::copy(history.join("engine-genesis.json"), &engine).unwrap();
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
    let replay_verifier = initial
        .replay_history_verifier(&history.join("blocks"))
        .unwrap();
    let mut writer = Arc::new(
        DurableWriter::create_nam_with_limits(config(&root), identity, initial.clone(), limits())
            .unwrap(),
    );
    let mut app = CecApplication::new_dpos_authority_continuity(
        writer.clone(),
        genesis.clone(),
        &engine,
        &rpc.url(),
    )
    .unwrap();
    let claims = ClaimArtifacts::derive().unwrap();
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
    let mut pending = None;
    let mut pending_commitment = None;
    let mut pending_nullifier = None;
    let mut request_id = [0; 32];
    let mut terminal_record = None;
    let mut ordinary_hash = [0; 32];
    let mut ordinary_ledger = None;
    for height in 1..=3u64 {
        let before = writer.snapshot().unwrap();
        let state = before.staking().unwrap();
        let witness = match height {
            1 => Some(adoption.clone()),
            2 => {
                request_id = adopted
                    .nullifier(state.binding(), ClaimArtifacts::profile(), owner.field())
                    .unwrap()
                    .bytes();
                let requested = state
                    .requested_metadata(&adopted.metadata, adopted.metadata.units, request_id)
                    .unwrap();
                assert_eq!(requested.len(), 1);
                assert_eq!(requested[0].class, Class::Reserved);
                assert_eq!(requested[0].maturity_seconds, 0);
                pending = Some(requested[0].clone());
                let tree = NoteTree::new(state.commitments()).unwrap();
                let commitment = adopted
                    .commitment(state.binding(), ClaimArtifacts::profile())
                    .unwrap();
                let position = state
                    .commitments()
                    .iter()
                    .position(|cm| *cm == commitment)
                    .unwrap();
                let witness = Witness::continuation(
                    state.binding(),
                    state.checkpoint(),
                    tree.root(),
                    std::slice::from_ref(&adopted),
                    vec![tree.membership(position as u32).unwrap()],
                    owner.field(),
                    requested,
                    Action::RequestExit,
                    None,
                    before.descriptor().nam_context().identity(),
                    FieldBytes::new(before.root()).unwrap(),
                )
                .unwrap();
                pending_commitment = Some(
                    witness.output_claims()[0]
                        .commitment(state.binding(), ClaimArtifacts::profile())
                        .unwrap(),
                );
                pending_nullifier = Some(
                    witness.output_claims()[0]
                        .nullifier(state.binding(), ClaimArtifacts::profile(), owner.field())
                        .unwrap()
                        .bytes(),
                );
                Some(witness)
            }
            _ => None,
        };
        let entries = witness
            .map(|witness| {
                let bytes = fixture
                    .prover
                    .fund_claim(
                        before.descriptor().nam_context(),
                        &claims,
                        &witness,
                        vec![],
                        &[],
                        0,
                    )
                    .unwrap()
                    .encode()
                    .unwrap();
                vec![certified(&before, &financial, &bytes)]
            })
            .unwrap_or_default();
        let seconds = 100 + 12 * (height - 1);
        let time = tendermint_proto::google::protobuf::Timestamp {
            seconds: seconds as i64,
            nanos: 123,
        };
        let previous = powers(&before, height.saturating_sub(1).max(1));
        let current = powers(&before, height);
        let next = powers(&before, height + 1);
        let mut request = BlockRequest::new(height, before.state_hash(), &entries);
        request.previous_validators = Some(&previous);
        request.current_validators = Some(&current);
        request.next_validators = Some(&next);
        request.time = Some((seconds, 123));
        if height == 3 {
            ordinary_hash = before.state_hash();
            ordinary_ledger = Some(before.clone());
            request.evidence_case = "light_client_invalid_header";
            request.reference_height = Some(1);
            request.conflicting_height = Some(2);
        }
        let signed = driver.block(request);
        let hash = id(&signed["block_hash_hex"]);
        // The real callback cannot consult its own commit or any following header.
        let commit = history.join(format!("blocks/commit-{height}.json"));
        let held = history.join(format!("held-commit-{height}.json"));
        fs::rename(&commit, &held).unwrap();
        let finalize_request = RequestFinalizeBlock {
            height: height as i64,
            time: Some(time),
            hash: hash.to_vec().into(),
            txs: entries.iter().cloned().map(Into::into).collect(),
            ..Default::default()
        };
        let finalized = app.finalize_block(finalize_request.clone());
        assert!(finalized.tx_results.iter().all(|r| r.code == 0));
        assert_eq!(finalized.tx_results.len(), entries.len());
        assert_eq!(writer.snapshot().unwrap().height(), height - 1);
        let stage = writer.checkpoint_record(height).unwrap().unwrap();
        assert!(!stage.committed);
        if height == 3 {
            assert_eq!(
                stage.terminal_halt.unwrap().reason,
                TerminalHaltReason::NoEligibleValidators
            );
            assert!(stage.validator_update.is_none());
            assert_eq!(
                finalized
                    .events
                    .iter()
                    .filter(|e| e.r#type == "cec.terminal")
                    .count(),
                1
            );
            assert!(finalized.validator_updates.is_empty());
            fenced(&writer, 2);
            assert_eq!(writer.snapshot().unwrap().state_hash(), ordinary_hash);
            save(
                root.join("terminal-guard-job.json"),
                &json!({
                    "schema":"cec-dpos-b05-terminal-guard-job-v1", "height":height,
                    "block_hash_hex":hex::encode(hash), "config_hash_hex":hex::encode(initial.context().config),
                    "finalize_response_hex":hex::encode(finalized.encode_to_vec())
                }),
            );
            // Restore the original public signed commit for history validation;
            // this does not activate the application's retained durable Stage.
            fs::rename(&held, &commit).unwrap();
            drop(app);
            drop(writer);
            writer = Arc::new(
                DurableWriter::open_nam_with_limits_and_replay_history(
                    config(&root),
                    initial.clone(),
                    limits(),
                    &replay_verifier,
                )
                .unwrap(),
            );
            fenced(&writer, 2);
            assert_eq!(writer.checkpoint_record(3).unwrap().unwrap(), stage);
            app = CecApplication::new_dpos_authority_continuity(
                writer.clone(),
                genesis.clone(),
                &engine,
                &rpc.url(),
            )
            .unwrap();
            let sequence = writer.status().unwrap().durable_sequence;
            let retried = app.finalize_block(finalize_request.clone());
            assert_eq!(retried, finalized);
            assert_eq!(writer.status().unwrap().durable_sequence, sequence);
            assert_eq!(writer.checkpoint_record(3).unwrap().unwrap(), stage);
            terminal_record = Some(stage);
        }
        app.commit();
        if height != 3 {
            fs::rename(&held, &commit).unwrap();
        }
        let after = writer.snapshot().unwrap();
        assert_eq!(after.height(), height);
        assert_eq!(finalized.app_hash.as_ref(), after.state_hash());
        assert!(writer.checkpoint_record(height).unwrap().unwrap().committed);
        assert_eq!(
            after.issued(),
            initial.issued() + u128::from(height) * 4_000_000
        );
        assert_eq!(after.collected_fees(), initial.collected_fees());
        if height == 3 {
            let sequence = writer.status().unwrap().durable_sequence;
            assert_eq!(app.finalize_block(finalize_request), finalized);
            app.commit();
            assert_eq!(writer.status().unwrap().durable_sequence, sequence);
        }
    }
    driver.finish();
    assert!(!history.join("blocks/block-4.json").exists());
    assert!(!history.join("blocks/commit-4.json").exists());
    let durable = writer.snapshot().unwrap();
    let state = durable.staking().unwrap();
    let ordinary_ledger = ordinary_ledger.unwrap();
    assert_eq!(durable.tree_size(), ordinary_ledger.tree_size());
    assert_eq!(durable.spends(), ordinary_ledger.spends());
    assert!(state.commitments() == ordinary_ledger.staking().unwrap().commitments());
    assert_eq!(
        state.diagnostics().paid_native,
        ordinary_ledger.staking().unwrap().diagnostics().paid_native
    );
    let pending = pending.unwrap();
    assert!(
        state.result(request_id).is_none(),
        "unobserved E cannot produce an Exit result"
    );
    assert!(state.commitments().contains(&pending_commitment.unwrap()));
    assert!(!pending.exposures.is_empty());
    assert_eq!(pending.reservation, request_id);
    assert_eq!(pending.maturity_seconds, 0);
    let encoded_pending = pending.encode().unwrap();
    assert!(
        state
            .encode()
            .unwrap()
            .windows(encoded_pending.len())
            .any(|bytes| bytes == encoded_pending)
    );
    assert!(state.claim_spent(request_id));
    assert!(!state.claim_spent(pending_nullifier.unwrap()));
    assert_eq!(state.serious_events().len(), 4);
    assert_eq!(state.funding_record(3).unwrap().allocations.len(), 4);
    assert!(state.funding_record(4).is_err());
    // The already-promised H+1 power vector remains historical metadata.
    assert_eq!(powers(&durable, 4), powers(&initial, 1));
    let mut collected = 0u128;
    for power in initial.staking().unwrap().authority_at(1).unwrap() {
        let event = state.serious_event(power.pool).unwrap();
        assert_eq!(event.finalized_height, 3);
        assert!(state.is_tombstoned(power.pool));
        assert!(state.consensus_key_tombstoned(power.consensus));
        let assessment = state.monetary_assessment(power.pool).unwrap();
        collected += u128::from(assessment.collected.get());
    }
    assert_eq!(collected, u128::from(state.locked_treasury().get()));
    let replay_genesis = ApplicationGenesis::load_authority_continuity_component(
        &helper,
        &engine,
        &history.join("blocks"),
        id(&initialized["genesis_sha256"]),
        initial.context().config,
        artifacts,
        &fixture.trust,
    )
    .unwrap();
    let replay = VerifiedReplay::replay_until(
        &replay_genesis,
        &helper,
        &engine,
        &history.join("blocks"),
        3,
        Instant::now() + Duration::from_secs(120),
    )
    .unwrap();
    let terminal = replay.terminal_history().unwrap();
    assert_eq!(terminal.last_ordinary_state(), (2, ordinary_hash));
    assert_eq!(terminal.signed_terminal_block().height, 3);
    assert_eq!(terminal.derived_ledger().state_hash(), durable.state_hash());
    assert!(matches!(
        replay.verify_follow_on_until(
            &replay_genesis,
            &helper,
            &engine,
            &history.join("blocks"),
            Instant::now() + Duration::from_secs(120),
        ),
        Err(ReplayError::Halted)
    ));
    drop(app);
    drop(writer);
    let writer = Arc::new(
        DurableWriter::open_nam_with_limits_and_replay_history(
            config(&root),
            initial.clone(),
            limits(),
            &replay_verifier,
        )
        .unwrap(),
    );
    fenced(&writer, 3);
    assert_eq!(
        writer.snapshot().unwrap().state_hash(),
        durable.state_hash()
    );
    assert_eq!(
        writer
            .snapshot()
            .unwrap()
            .staking()
            .unwrap()
            .encode()
            .unwrap(),
        state.encode().unwrap()
    );
    let stage = terminal_record.unwrap();
    let mut committed = stage.clone();
    committed.committed = true;
    let native = state.finalized_native_input(3).unwrap();
    assert_eq!(
        writer
            .prepare_checkpoint_with_native_context(
                durable.block_context(),
                &[],
                stage.engine_block_hash,
                &native
            )
            .unwrap(),
        committed
    );
    let app = CecApplication::new_dpos_authority_continuity(
        writer.clone(),
        genesis.clone(),
        &engine,
        &rpc.url(),
    )
    .unwrap();
    assert_eq!(
        app.process_proposal(RequestProcessProposal {
            height: 4,
            hash: vec![0x46; 32].into(),
            time: Some(tendermint_proto::google::protobuf::Timestamp {
                seconds: 136,
                nanos: 123,
            }),
            ..Default::default()
        })
        .status,
        response_process_proposal::ProposalStatus::Reject as i32
    );
    save(
        root.join("reopen.json"),
        &json!({
            "schema":"cec-dpos-b05-terminal-reopen-v1", "genesis_sha256":initialized["genesis_sha256"],
            "config_hash_hex":hex::encode(initial.context().config),
            "trust":{"artifact":hex::encode(fixture.trust.genesis.artifact),"proof":hex::encode(fixture.trust.genesis.proof),
                "policy":hex::encode(fixture.trust.genesis.policy),"descriptor":hex::encode(fixture.trust.descriptor)}
        }),
    );
    drop(app);
    drop(writer);
    // FinalizeBlock's fatal callback contract is tested in a bounded child. It
    // reopens the SAME original state and must exit78 before touching H+1 input.
    let refusal = Command::new("timeout")
        .args(["45s"])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "b05_terminal_tests::terminal_finalize_after_reopen_must_refuse",
            "--nocapture",
        ])
        .env("CEC_B05_TERMINAL_REFUSAL_ROOT", &root)
        .stdout(Stdio::from(
            fs::File::create(root.join("post-h-refusal.stdout")).unwrap(),
        ))
        .stderr(Stdio::from(
            fs::File::create(root.join("post-h-refusal.stderr")).unwrap(),
        ))
        .status()
        .unwrap();
    assert_eq!(refusal.code(), Some(78));
    assert!(
        fs::read_to_string(root.join("post-h-refusal.stderr"))
            .unwrap()
            .contains("HALTED_NO_ELIGIBLE_VALIDATORS")
    );
    let reopened = DurableWriter::open_nam_with_limits_and_replay_history(
        config(&root),
        initial,
        limits(),
        &replay_verifier,
    )
    .unwrap();
    fenced(&reopened, 3);
    assert_eq!(
        reopened.snapshot().unwrap().state_hash(),
        durable.state_hash()
    );
    // A conflicting body at a retained height deliberately appends the existing
    // durable integrity halt. Exercise ordinary terminal reopen/callbacks FIRST;
    // the conflict is not a harmless parser refusal and cannot be reset later.
    let mut changed = durable.block_context();
    changed.engine_hash = Some([0x45; 32]);
    assert!(matches!(
        reopened.prepare_checkpoint_with_native_context(changed, &[], [0x45; 32], &native,),
        Err(StoreError::ReplayMismatch)
    ));
    let mut post = durable.block_context();
    post.height = 4;
    post.engine_hash = Some([0x46; 32]);
    assert!(
        reopened
            .prepare_checkpoint_with_native_context(post, &[], [0x46; 32], &native)
            .is_err()
    );
    assert!(matches!(
        reopened.native_authority_projection(),
        Err(StoreError::Integrity)
    ));
    assert_eq!(
        reopened.snapshot().unwrap().state_hash(),
        durable.state_hash()
    );
    drop(reopened);
    let halted = Arc::new(
        DurableWriter::open_nam_with_limits_and_replay_history(
            config(&root),
            genesis.ledger().clone(),
            limits(),
            &replay_verifier,
        )
        .unwrap(),
    );
    fenced(&halted, 3);
    assert!(matches!(
        CecApplication::new_dpos_authority_continuity(halted, genesis, &engine, &rpc.url(),),
        Err(StoreError::Integrity)
    ));
    save(
        root.join("result.json"),
        &json!({
            "schema":"cec-dpos-b05-offline-terminal-v1", "terminal_height":3,"last_ordinary_height":2,
            "terminal_block_hash_hex":hex::encode(terminal.halt().block),"state_hash_hex":hex::encode(durable.state_hash()),
            "partial_stage_reopen_exact_retry":true,"application_commit":true,"signed_terminal_replay":true,
            "pending_exit_retained":true,"original_E_unobserved":true,"post_h_finalize_exit":78,
            "terminal_follow_on_header":false,"intentional_conflicting_body_integrity_halt_retained":true,
            "collected_quanta":collected.to_string(),"elapsed_ms":started.elapsed().as_millis()
        }),
    );
}

#[test]
#[ignore = "child-only exact original-store post-terminal fatal FinalizeBlock refusal"]
fn terminal_finalize_after_reopen_must_refuse() {
    let root = PathBuf::from(std::env::var("CEC_B05_TERMINAL_REFUSAL_ROOT").unwrap());
    let metadata: Value =
        serde_json::from_slice(&fs::read(root.join("reopen.json")).unwrap()).unwrap();
    let helper = PathBuf::from(std::env::var("CEC_B05_HELPER").unwrap());
    let engine = root.join("engine/config/genesis.json");
    let rpc = PublicRpc::new(root.join("public/blocks"));
    let genesis = Arc::new(
        ApplicationGenesis::load_authority_continuity(
            &helper,
            &engine,
            &rpc.url(),
            id(&metadata["genesis_sha256"]),
            id(&metadata["config_hash_hex"]),
            Arc::new(Artifacts::derive().unwrap()),
            &trust(&metadata),
        )
        .unwrap(),
    );
    let verifier = genesis
        .ledger()
        .replay_history_verifier(&root.join("public/blocks"))
        .unwrap();
    let writer = Arc::new(
        DurableWriter::open_nam_with_limits_and_replay_history(
            config(&root),
            genesis.ledger().clone(),
            limits(),
            &verifier,
        )
        .unwrap(),
    );
    fenced(&writer, 3);
    let app = CecApplication::new_dpos_authority_continuity(writer, genesis, &engine, &rpc.url())
        .unwrap();
    app.finalize_block(RequestFinalizeBlock {
        height: 4,
        ..Default::default()
    });
    panic!("post-terminal FinalizeBlock returned instead of refusing");
}

/// Read the original failed fixture without creating keys, proofs, blocks,
/// signatures or another financial operation. Its conflicting-body integrity
/// halt is retained and explicitly distinguished from ordinary terminal halt.
#[test]
#[ignore = "ONE stopped original B05 terminal collector; retained genesis hash required"]
fn retained_stopped_terminal_reconciliation() {
    use cec_ledger::InitializationTrust;
    use cec_nam::{
        dpos::Statement,
        fees::{ResourcePolicy, ResourceUsage},
        operation::Kind,
    };
    use sha2::{Digest, Sha256};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local/dpos-b05/offline-terminal")
        .canonicalize()
        .unwrap();
    let output = root.join("retained-terminal-reconciliation.json");
    assert!(
        !output.exists(),
        "retain the original stopped collector result"
    );
    let helper = PathBuf::from(std::env::var("CEC_B05_HELPER").unwrap());
    // This pin must be selected outside this collector from the ORIGINAL
    // retained fixture. Deriving it from the file here would not authenticate
    // reconstruction of the missing public trust manifest.
    let expected_engine = id(&json!(
        std::env::var("CEC_B05_RETAINED_GENESIS_SHA256").unwrap()
    ));
    let engine = root.join("engine/config/genesis.json");
    let engine_bytes = fs::read(&engine).unwrap();
    assert_eq!(
        <[u8; 32]>::from(Sha256::digest(&engine_bytes)),
        expected_engine
    );
    assert_eq!(
        fs::read(root.join("public/engine-genesis.json")).unwrap(),
        engine_bytes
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
    // Recover the original unchanged public policy and deterministic verifier
    // parameters only after checking the complete external engine-genesis pin.
    // Artifacts::derive creates verifier parameters, never a new owner proof.
    let artifacts = Arc::new(Artifacts::derive().unwrap());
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
    let recovered = InitializationTrust {
        genesis: cec_nam::genesis::Trust {
            artifact: cec_nam::genesis::artifact_identity(&app_state.nam_genesis),
            proof: artifacts.identity(),
            policy: policy.id().unwrap(),
        },
        descriptor: cec_ledger::descriptor_digest(&app_state.network_descriptor),
    };
    let blocks = root.join("public/blocks");
    assert!(!blocks.join("block-4.json").exists());
    assert!(!blocks.join("commit-4.json").exists());
    assert!(
        !root.join("reopen.json").exists(),
        "original attempt unexpectedly reached its later child setup"
    );
    assert!(!root.join("post-h-refusal.stderr").exists());
    let rpc = PublicRpc::new(blocks.clone());
    let genesis = Arc::new(
        ApplicationGenesis::load_authority_continuity(
            &helper,
            &engine,
            &rpc.url(),
            expected_engine,
            app_state.config_hash,
            artifacts.clone(),
            &recovered,
        )
        .unwrap(),
    );
    let initial = genesis.ledger().clone();
    let history_verifier = initial.replay_history_verifier(&blocks).unwrap();
    let writer = Arc::new(
        DurableWriter::open_nam_with_limits_and_replay_history(
            config(&root),
            initial.clone(),
            limits(),
            &history_verifier,
        )
        .unwrap(),
    );
    fenced(&writer, 3);
    let sequence = writer.status().unwrap().durable_sequence;
    let ledger = writer.snapshot().unwrap();
    let state = ledger.staking().unwrap();
    let record = writer.checkpoint_record(3).unwrap().unwrap();
    assert!(record.committed);
    assert_eq!(record.state_hash, ledger.state_hash());
    assert!(record.entries.is_empty());
    assert!(record.validator_update.is_none());
    assert!(writer.checkpoint_record(4).unwrap().is_none());
    let halt = record.terminal_halt.unwrap();
    assert_eq!(halt, state.terminal_halt().unwrap());
    assert_eq!(halt.reason, TerminalHaltReason::NoEligibleValidators);
    assert_eq!(halt.height, 3);
    let job: Value =
        serde_json::from_slice(&fs::read(root.join("terminal-guard-job.json")).unwrap()).unwrap();
    assert_eq!(job["schema"], "cec-dpos-b05-terminal-guard-job-v1");
    assert_eq!(job["height"], 3);
    assert_eq!(id(&job["block_hash_hex"]), halt.block);
    assert_eq!(id(&job["config_hash_hex"]), initial.context().config);
    let finalized = ResponseFinalizeBlock::decode(
        hex::decode(job["finalize_response_hex"].as_str().unwrap())
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    assert_eq!(finalized.app_hash.as_ref(), ledger.state_hash());
    assert!(finalized.validator_updates.is_empty());
    assert_eq!(
        finalized
            .events
            .iter()
            .filter(|e| e.r#type == "cec.terminal")
            .count(),
        1
    );
    let native = state.finalized_native_input(3).unwrap();
    // An exact retained checkpoint lookup is nonmutating even though the later
    // deliberate conflicting body permanently fenced ordinary startup.
    assert_eq!(
        writer
            .prepare_checkpoint_with_native_context(
                ledger.block_context(),
                &[],
                record.engine_block_hash,
                &native,
            )
            .unwrap(),
        record
    );
    assert!(matches!(
        writer.native_authority_projection(),
        Err(StoreError::Integrity)
    ));
    assert!(matches!(
        CecApplication::new_dpos_authority_continuity(
            writer.clone(),
            genesis.clone(),
            &engine,
            &rpc.url(),
        ),
        Err(StoreError::Integrity)
    ));
    assert_eq!(writer.status().unwrap().durable_sequence, sequence);

    let replay_genesis = ApplicationGenesis::load_authority_continuity_component(
        &helper,
        &engine,
        &blocks,
        expected_engine,
        app_state.config_hash,
        artifacts,
        &recovered,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let ordinary =
        VerifiedReplay::replay_until(&replay_genesis, &helper, &engine, &blocks, 2, deadline)
            .unwrap();
    let ledger2 = ordinary.ledger();
    assert_eq!(
        ledger2.state_hash(),
        writer.checkpoint_record(2).unwrap().unwrap().state_hash
    );
    let owner_record = writer.checkpoint_record(2).unwrap().unwrap();
    assert_eq!(owner_record.entries.len(), 1);
    let descriptor_limits = initial.descriptor().limits();
    let mut framed =
        cec_core::wire::Reader::new(&owner_record.entries[0], descriptor_limits.max_frame_bytes)
            .unwrap();
    let body = framed.bytes(descriptor_limits.max_frame_bytes).unwrap();
    framed.finish().unwrap();
    let receipt = Receipt::decode_selected(
        body,
        &initial.context(),
        &initial.cec_roster_at(1).unwrap(),
        descriptor_limits.max_transaction_bytes,
        ReceiptProfile::Nam,
    )
    .unwrap();
    let candidate = Candidate::decode(receipt.payment).unwrap();
    let Kind::DposClaim { statement } = candidate.body.kind else {
        panic!("original H2 owner claim missing")
    };
    let statement = Statement::decode(&statement).unwrap();
    assert_eq!(statement.action, Action::RequestExit);
    assert_eq!(statement.outputs.len(), 1);
    assert_eq!(statement.nullifiers.len(), 1);
    let request = statement.nullifiers[0].bytes();
    let (pending_commitment, pending) = &statement.outputs[0];
    assert_eq!(pending.class, Class::Reserved);
    assert_eq!(pending.reservation, request);
    assert_eq!(pending.maturity_seconds, 0);
    assert!(!pending.exposures.is_empty());
    assert!(state.result(request).is_none());
    assert!(state.claim_spent(request));
    assert!(state.commitments().contains(pending_commitment));
    assert!(state.commitments() == ledger2.staking().unwrap().commitments());
    let encoded_pending = pending.encode().unwrap();
    assert!(
        state
            .encode()
            .unwrap()
            .windows(encoded_pending.len())
            .any(|bytes| bytes == encoded_pending)
    );
    assert_eq!(
        state.diagnostics().paid_native,
        ledger2.staking().unwrap().diagnostics().paid_native
    );
    assert_eq!(state.diagnostics().paid_native, 0);
    assert_eq!(ledger.tree_size(), ledger2.tree_size());
    assert_eq!(ledger.spends(), ledger2.spends());
    assert_eq!(powers(&ledger, 4), powers(&initial, 1));
    assert_eq!(ledger.issued(), initial.issued() + 3 * 4_000_000);
    assert_eq!(ledger.collected_fees(), initial.collected_fees());
    assert_eq!(state.funded_subsidy_atoms(), 3 * 4_000_000);
    assert_eq!(state.serious_events().len(), 4);
    assert_eq!(state.funding_record(3).unwrap().allocations.len(), 4);
    assert!(state.funding_record(4).is_err());
    let mut collected = 0u128;
    let mut nominal = 0u128;
    let mut debt = 0u128;
    for power in initial.staking().unwrap().authority_at(1).unwrap() {
        let event = state.serious_event(power.pool).unwrap();
        assert_eq!(event.finalized_height, 3);
        assert!(state.is_tombstoned(power.pool));
        assert!(state.consensus_key_tombstoned(power.consensus));
        let assessment = state.monetary_assessment(power.pool).unwrap();
        collected += u128::from(assessment.collected.get());
        nominal += u128::from(assessment.nominal.get());
        debt += u128::from(assessment.debt.get());
    }
    assert_eq!(collected, u128::from(state.locked_treasury().get()));
    assert_eq!(nominal, collected + debt);
    let terminal_replay = ordinary
        .qualification_extend_until(&replay_genesis, &helper, &engine, &blocks, 3, deadline)
        .unwrap();
    let terminal = terminal_replay.terminal_history().unwrap();
    assert_eq!(terminal.signed_terminal_block().height, 3);
    assert_eq!(terminal.halt(), halt);
    assert_eq!(terminal.last_ordinary_state(), (2, ledger2.state_hash()));
    assert_eq!(terminal.derived_ledger().state_hash(), ledger.state_hash());
    assert!(matches!(
        terminal_replay.verify_follow_on_until(
            &replay_genesis,
            &helper,
            &engine,
            &blocks,
            deadline,
        ),
        Err(ReplayError::Halted)
    ));
    let state_bytes = state.encode().unwrap();
    assert_eq!(writer.status().unwrap().durable_sequence, sequence);
    drop(writer);
    let reopened = DurableWriter::open_nam_with_limits_and_replay_history(
        config(&root),
        initial,
        limits(),
        &history_verifier,
    )
    .unwrap();
    fenced(&reopened, 3);
    assert_eq!(reopened.status().unwrap().durable_sequence, sequence);
    assert_eq!(
        reopened.snapshot().unwrap().state_hash(),
        ledger.state_hash()
    );
    assert_eq!(
        reopened
            .snapshot()
            .unwrap()
            .staking()
            .unwrap()
            .encode()
            .unwrap(),
        state_bytes
    );
    assert!(matches!(
        reopened.native_authority_projection(),
        Err(StoreError::Integrity)
    ));
    save(
        output,
        &json!({
            "schema":"cec-dpos-b05-retained-terminal-reconciliation-v1",
            "status":"PASS_STOPPED_COMMITTED_TERMINAL_RECONCILIATION",
            "original_attempt":"FAIL: later constructor expected success after deliberately recording conflicting-body integrity halt",
            "scope":"same original identities, DB, signed history and terminal response; no new signature, proof, block, Commit or financial effect",
            "genesis_sha256":hex::encode(expected_engine),"terminal_height":3,"last_ordinary_height":2,
            "terminal_block_hash_hex":hex::encode(halt.block),"state_hash_hex":hex::encode(ledger.state_hash()),
            "application_commit":true,"signed_terminal_replay":true,"exact_retained_checkpoint_retry":true,
            "intentional_conflicting_body_integrity_halt_retained":true,"ordinary_reopen_constructor":"REFUSED_INTEGRITY",
            "post_h_financial_reservation":"REFUSED_SIGNING_HALTED",
            "post_h_natural_finalize_child":"NOT_RUN: original failure preceded child setup; retained integrity halt now blocks constructor",
            "terminal_follow_on_header":false,"pending_request_retained":true,"original_E_unobserved":true,
            "promised_powers_retained_as_metadata":true,"durable_sequence":sequence,
            "nominal_quanta":nominal.to_string(),"collected_quanta":collected.to_string(),"debt_quanta":debt.to_string()
        }),
    );
    println!(
        "B05_STOPPED_TERMINAL=PASS_COMMITTED_H3_REPLAY_ORIGINAL_INTEGRITY_HALT_RETAINED natural_post_H_FinalizeBlock=NOT_RUN"
    );
}
