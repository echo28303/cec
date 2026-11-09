//! Three genuinely signed COMPONENT blocks across the terminal writer seam.
//! No native engine, wallet/provider service, or retained signing run is started.
use crate::{
    genesis::{ApplicationGenesis, EngineAppState},
    nam_fixtures::{self as f, financial_handover},
    observer::{ReplayError, VerifiedReplay},
};
use cec_crypto::NativeCrypto;
use cec_ledger::{
    Ledger,
    paged_state::PagedLedger,
    staking::{EvidenceCategory, SeriousAssessment, TerminalHaltReason},
};
use cec_nam::proof::Artifacts;
use cec_store::{
    DurableWriter, ProvisionedIdentity, StoreError, WriterConfig, WriterResourceLimits,
};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use std::{
    fs,
    io::Read,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use tendermint_abci::Application;

#[path = "s07_fixture.rs"]
mod signed_fixture;
use signed_fixture::{BlockRequest, Driver};

fn id(value: &Value) -> [u8; 32] {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
fn fresh_key() -> SigningKey {
    let mut seed = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut seed)
        .unwrap();
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    key
}
fn config(root: &Path) -> WriterConfig {
    WriterConfig {
        database: root.join("db"),
        identity: root.join("identity"),
    }
}
fn limits() -> WriterResourceLimits {
    // Reuse P3's enrolled writer envelope at every create/reopen.
    WriterResourceLimits {
        max_journal_bytes: 64 * 1024 * 1024 * 1024,
        ..Default::default()
    }
}
fn assert_money(initial: &Ledger, ledger: &Ledger) {
    let state = ledger.staking().unwrap();
    let before = initial.staking().unwrap().diagnostics();
    let after = state.diagnostics();
    assert_eq!(
        ledger.issued(),
        initial.issued() + state.funded_subsidy_atoms()
    );
    assert_eq!(ledger.collected_fees(), 0);
    assert_eq!(state.funded_fee_atoms(), 0);
    assert_eq!(
        u128::from(after.backing.get())
            + u128::from(after.commission_reserve.get())
            + u128::from(state.locked_treasury().get()),
        u128::from(before.backing.get())
            + u128::from(before.commission_reserve.get())
            + state.funded_subsidy_atoms() * u128::from(cec_nam::dpos::Q)
    );
    assert_eq!(after.held_reserve, before.held_reserve);
    assert_eq!(after.paid_native, before.paid_native);
    assert_eq!(ledger.tree_size(), initial.tree_size());
    assert_eq!(ledger.spends(), initial.spends());
}
fn assert_fenced(writer: &DurableWriter, committed_height: u64) {
    assert!(writer.status().unwrap().signing_halted);
    assert_eq!(writer.snapshot().unwrap().height(), committed_height);
    // The terminal guard runs before parsing or requesting a new financial
    // signature. This is an exact refusal, not invalid-payment coverage.
    assert!(matches!(
        writer.reserve(&[]),
        Err(StoreError::SigningHalted)
    ));
}

#[test]
#[ignore = "S07-H01 genuine signed terminal history and original writer interruption/reopen"]
fn s07_h01_signed_terminal_stage_reopen_and_exact_retry() {
    let started = Instant::now();
    let helper = PathBuf::from(std::env::var("CEC_S07_OBSERVER").expect("pinned observer"));
    let fixture_binary =
        PathBuf::from(std::env::var("CEC_S07_FIXTURE_BIN").expect("signed fixture"));
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local/s07-h01")
        .join(format!(
            "component-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&root)
        .unwrap();
    let root = root.canonicalize().unwrap();
    let public_root = root.join("public");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&public_root)
        .unwrap();
    eprintln!("S07_H01 component retained {}", root.display());
    let identity = ProvisionedIdentity::provision(&config(&root).identity).unwrap();
    let public = [
        identity.public_key(),
        fresh_key().verifying_key().to_bytes(),
        fresh_key().verifying_key().to_bytes(),
        fresh_key().verifying_key().to_bytes(),
    ];
    let keys: [SigningKey; 4] = std::array::from_fn(|_| fresh_key());
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let mut fixture =
        financial_handover::fixture_with_native_keys(&public, artifacts.clone(), &keys);
    let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-dpos-s07-core-v1");
    descriptor["staking"]["local_profile_hex"] =
        json!(hex::encode(cec_ledger::staking::s07_profile()));
    descriptor["staking"]["trust_seconds"] = json!(5 * 86400);
    descriptor["staking"]["evidence_seconds"] = json!(6 * 86400);
    descriptor["staking"]["unbonding_seconds"] = json!(7 * 86400);
    fixture.descriptor = f::cj::encode(&descriptor).unwrap();
    fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
    let unbound = fixture.ledger(&NativeCrypto::new());
    assert_eq!(unbound.staking().unwrap().config().epoch_blocks(), 5);
    assert!(!unbound.descriptor().network_admission_allowed());
    let app = EngineAppState {
        network_descriptor: fixture.descriptor.clone(),
        nam_genesis: fixture.genesis_bytes.clone(),
        config_hash: unbound.context().config,
    };
    let powers = unbound.staking().unwrap().authority_at(1).unwrap();
    let validators = keys.iter().map(|key| json!({"seed_hex":hex::encode(key.to_bytes()),"power":powers.iter().find(|p|p.consensus==key.verifying_key().to_bytes()).unwrap().power})).collect::<Vec<_>>();
    let mut driver = Driver::new(&fixture_binary, &public_root);
    let initialized = driver.call(json!({"op":"init","chain_id":unbound.chain_id(),"app_state_hex":hex::encode(app.encode().unwrap()),"app_hash_hex":hex::encode(unbound.state_hash()),"validators":validators}));
    drop(keys);
    let genesis = ApplicationGenesis::load_s07_component(
        &helper,
        &public_root.join("engine-genesis.json"),
        &public_root.join("blocks"),
        id(&initialized["genesis_sha256"]),
        unbound.context().config,
        artifacts,
        &fixture.trust,
    )
    .unwrap();
    let initial = genesis.ledger().clone();
    let mut writer = Some(
        DurableWriter::create_nam_with_limits(config(&root), identity, initial.clone(), limits())
            .unwrap(),
    );
    let page_root = root.join("pages");
    let mut pages = PagedLedger::import_genesis(&page_root, &initial).unwrap();
    let mut replay: Option<VerifiedReplay> = None;
    let mut terminal_record = None;
    let mut parent_state_hash = [0; 32];
    let mut genesis_order = powers.clone();
    genesis_order.sort_by_key(|power| power.consensus);
    for height in 1..=3 {
        let before = replay.as_ref().map_or(&initial, |r| r.ledger());
        let mut request = BlockRequest::new(height, before.state_hash(), &[]);
        let vector = |at| {
            let selected = before.staking().unwrap().authority_at(at).unwrap();
            genesis_order
                .iter()
                .map(|key| {
                    selected
                        .iter()
                        .find(|p| p.consensus == key.consensus)
                        .map_or(0, |p| p.power)
                })
                .collect::<Vec<_>>()
        };
        let current = vector(height);
        let next = vector(height + 1);
        request.current_powers = Some(&current);
        request.next_powers = Some(&next);
        if height == 3 {
            parent_state_hash = before.state_hash();
            request.evidence_case = "light_client_invalid_header";
            request.reference_height = Some(1);
            request.conflicting_height = Some(2);
        }
        let answer = driver.block(request);
        let verified = if let Some(prior) = &replay {
            prior
                .qualification_extend_until(
                    &genesis,
                    &helper,
                    &public_root.join("engine-genesis.json"),
                    &public_root.join("blocks"),
                    height,
                    Instant::now() + Duration::from_secs(120),
                )
                .unwrap()
        } else {
            VerifiedReplay::replay_until(
                &genesis,
                &helper,
                &public_root.join("engine-genesis.json"),
                &public_root.join("blocks"),
                height,
                Instant::now() + Duration::from_secs(120),
            )
            .unwrap()
        };
        let ledger = verified.ledger();
        let context = ledger.block_context();
        assert_eq!(context.engine_hash, Some(id(&answer["block_hash_hex"])));
        let native = ledger
            .staking()
            .unwrap()
            .finalized_native_input(height)
            .unwrap();
        let page_prepared = pages
            .prepare_with_native_context(&NativeCrypto::new(), context, &[], &native)
            .unwrap();
        assert_eq!(page_prepared.state_hash(), ledger.state_hash());
        pages.activate(&page_prepared).unwrap();
        let stage_started = Instant::now();
        let staged = writer
            .as_ref()
            .unwrap()
            .prepare_checkpoint_with_native_context(
                context,
                &[],
                context.engine_hash.unwrap(),
                &native,
            )
            .unwrap();
        assert!(!staged.committed);
        if height < 3 {
            assert!(staged.terminal_halt.is_none());
            assert!(verified.terminal_history().is_err());
            assert!(!writer.as_ref().unwrap().status().unwrap().signing_halted);
        } else {
            let terminal = verified.terminal_history().unwrap();
            assert_eq!(terminal.halt().height, 3);
            assert_eq!(terminal.halt().block, context.engine_hash.unwrap());
            assert_eq!(
                terminal.halt().reason,
                TerminalHaltReason::NoEligibleValidators
            );
            assert_eq!(terminal.last_ordinary_state(), (2, parent_state_hash));
            assert_eq!(terminal.signed_terminal_block().height, 3);
            assert_eq!(terminal.derived_ledger().state_hash(), ledger.state_hash());
            assert_eq!(staged.terminal_halt, Some(terminal.halt()));
            assert_fenced(writer.as_ref().unwrap(), 2);
            assert_eq!(
                writer.as_ref().unwrap().snapshot().unwrap().state_hash(),
                parent_state_hash
            );
            // Interrupt after durable Stage with no Activate/Commit. The same
            // original journal reopens fenced with its old committed snapshot.
            drop(writer.take());
            writer = Some(
                DurableWriter::open_nam_with_limits(config(&root), initial.clone(), limits())
                    .unwrap(),
            );
            assert_fenced(writer.as_ref().unwrap(), 2);
            assert_eq!(
                writer
                    .as_ref()
                    .unwrap()
                    .checkpoint_record(3)
                    .unwrap()
                    .unwrap(),
                staged
            );
            let retried = writer
                .as_ref()
                .unwrap()
                .prepare_checkpoint_with_native_context(
                    context,
                    &[],
                    context.engine_hash.unwrap(),
                    &native,
                )
                .unwrap();
            assert_eq!(retried, staged);
            terminal_record = Some(staged.clone());
        }
        writer
            .as_ref()
            .unwrap()
            .commit_checkpoint(height, staged.input_hash)
            .unwrap();
        assert_eq!(
            writer.as_ref().unwrap().snapshot().unwrap().state_hash(),
            ledger.state_hash()
        );
        assert_money(&initial, ledger);
        eprintln!(
            "S07_H01 height={height} stage_reopen_commit_ms={}",
            stage_started.elapsed().as_millis()
        );
        replay = Some(verified);
    }
    driver.finish();
    assert!(!public_root.join("blocks/block-4.json").exists());
    assert!(!public_root.join("blocks/commit-4.json").exists());
    let replay = replay.unwrap();
    let terminal = replay.terminal_history().unwrap();
    let final_ledger = terminal.derived_ledger();
    let state = final_ledger.staking().unwrap();
    assert_eq!(state.serious_events().len(), powers.len());
    let mut nominal = 0u128;
    let mut collected = 0u128;
    let mut debt = 0u128;
    for power in &powers {
        let event = state.serious_event(power.pool).unwrap();
        assert_eq!(event.finalized_height, 3);
        assert_eq!(
            event.category,
            EvidenceCategory::AttributableLightClientAttack
        );
        assert!(state.is_tombstoned(power.pool));
        assert!(state.consensus_key_tombstoned(power.consensus));
        assert_eq!(
            state.serious_assessment(power.pool),
            Some(SeriousAssessment::FullyCollected)
        );
        let assessment = state.monetary_assessment(power.pool).unwrap();
        nominal += u128::from(assessment.nominal.get());
        collected += u128::from(assessment.collected.get());
        debt += u128::from(assessment.debt.get());
    }
    assert!(nominal > 0);
    assert_eq!(nominal, collected);
    assert_eq!(collected, u128::from(state.locked_treasury().get()));
    assert_eq!(debt, 0);
    assert_eq!(state.funding_record(3).unwrap().reward_atoms, 4_000_000);
    assert_eq!(state.funding_record(3).unwrap().allocations.len(), 4);
    assert!(state.funding_record(4).is_err());
    assert_eq!(state.funded_subsidy_atoms(), 3 * 4_000_000);
    assert!(matches!(
        replay.verify_follow_on_until(
            &genesis,
            &helper,
            &public_root.join("engine-genesis.json"),
            &public_root.join("blocks"),
            Instant::now() + Duration::from_secs(120)
        ),
        Err(ReplayError::Halted)
    ));
    let mut post = final_ledger.block_context();
    post.height = 4;
    post.engine_hash = Some([123; 32]);
    let native = state.finalized_native_input(3).unwrap();
    assert!(
        final_ledger
            .prepare_with_native_context(&NativeCrypto::new(), post, &[], &native)
            .is_err()
    );
    assert!(
        writer
            .as_ref()
            .unwrap()
            .prepare_checkpoint_with_native_context(post, &[], post.engine_hash.unwrap(), &native)
            .is_err()
    );
    assert_fenced(writer.as_ref().unwrap(), 3);
    drop(writer.take());
    writer = Some(
        DurableWriter::open_nam_with_limits(config(&root), initial.clone(), limits()).unwrap(),
    );
    assert_fenced(writer.as_ref().unwrap(), 3);
    let reopened = writer.as_ref().unwrap().snapshot().unwrap();
    assert_eq!(reopened.state_hash(), final_ledger.state_hash());
    assert_eq!(
        reopened.staking().unwrap().serious_events(),
        state.serious_events()
    );
    assert_eq!(
        reopened.staking().unwrap().locked_treasury(),
        state.locked_treasury()
    );
    let sequence = writer.as_ref().unwrap().status().unwrap().durable_sequence;
    let staged = terminal_record.unwrap();
    let retried = writer
        .as_ref()
        .unwrap()
        .prepare_checkpoint_with_native_context(
            final_ledger.block_context(),
            &[],
            staged.engine_block_hash,
            &native,
        )
        .unwrap();
    let mut committed = staged.clone();
    committed.committed = true;
    assert_eq!(retried, committed);
    writer
        .as_ref()
        .unwrap()
        .commit_checkpoint(3, staged.input_hash)
        .unwrap();
    assert_eq!(
        writer.as_ref().unwrap().status().unwrap().durable_sequence,
        sequence
    );
    assert_eq!(
        writer.as_ref().unwrap().snapshot().unwrap().state_hash(),
        final_ledger.state_hash()
    );
    assert_money(&initial, &writer.as_ref().unwrap().snapshot().unwrap());
    let reopened_pages =
        PagedLedger::open_from_genesis(&page_root, &initial, &pages.descriptor()).unwrap();
    assert_eq!(reopened_pages.state_hash(), final_ledger.state_hash());
    // Exercise the application acceptance boundary itself. This well-formed
    // H+1 proposal is refused before the unused loopback evidence endpoint can
    // be consulted, independently of a mismatched native-input negative.
    let app = crate::application::CecApplication::s07_evidence_only_for_test(
        Arc::new(writer.take().unwrap()),
        Arc::new(genesis),
        &public_root.join("engine-genesis.json"),
        "http://127.0.0.1:1",
    )
    .unwrap();
    let at = final_ledger.block_context().time.unwrap();
    let response = app.process_proposal(crate::native_messages::RequestProcessProposal {
        height: 4,
        hash: vec![123; 32].into(),
        time: Some(tendermint_proto::google::protobuf::Timestamp {
            seconds: i64::try_from(at.seconds).unwrap(),
            nanos: at.nanos as i32,
        }),
        ..Default::default()
    });
    assert_eq!(
        response.status,
        crate::native_messages::response_process_proposal::ProposalStatus::Reject as i32
    );
    eprintln!(
        "S07_H01 terminal_h=3 ordinary_h=2 terminal_block={} derived_state={} nominal_quanta={nominal} collected_quanta={collected} debt_quanta={debt} total_ms={}",
        hex::encode(terminal.halt().block),
        hex::encode(final_ledger.state_hash()),
        started.elapsed().as_millis()
    );
}
