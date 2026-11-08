//! Genuine short signed COMPONENT history. No engine, provider or wallet service.
//! The existing common observer/reducer/writer/pages are the only replay path.
use crate::{
    genesis::{ApplicationGenesis, EngineAppState},
    nam_fixtures::{self as f, financial_handover},
    observer::VerifiedReplay,
};
use cec_crypto::NativeCrypto;
use cec_ledger::{
    Ledger,
    paged_state::PagedLedger,
    staking::{EvidenceCategory, EvidenceStatus, SeriousAssessment},
};
use cec_nam::proof::Artifacts;
use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig, WriterResourceLimits};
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

#[path = "s07_fixture.rs"]
mod signed_fixture;
use signed_fixture::{BlockRequest, Driver};

fn id(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
// Existing S07/P2 component envelope, selected at every create/reopen. The
// general writer default remains16GiB; no production capacity is changed.
fn limits() -> WriterResourceLimits {
    WriterResourceLimits {
        max_journal_bytes: 64 * 1024 * 1024 * 1024,
        ..Default::default()
    }
}

fn config(root: &Path) -> WriterConfig {
    WriterConfig {
        database: root.join("db"),
        identity: root.join("identity"),
    }
}
fn check_money(initial: &Ledger, current: &Ledger) {
    let state = current.staking().unwrap();
    let base = initial.staking().unwrap().diagnostics();
    let now = state.diagnostics();
    assert_eq!(
        current.issued(),
        initial.issued() + state.funded_subsidy_atoms()
    );
    assert_eq!(current.collected_fees(), 0);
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
    assert_eq!(current.tree_size(), initial.tree_size());
    assert_eq!(current.spends(), initial.spends());
}

#[test]
#[ignore = "S07 genuine pinned verifier, original-store Stage interruption, independent retained replay"]
fn s07_signed_evidence_stage_reopen_and_independent_history() {
    let started = Instant::now();
    let helper = PathBuf::from(std::env::var("CEC_S07_OBSERVER").expect("exact S07 observer"));
    let fixture_binary =
        PathBuf::from(std::env::var("CEC_S07_FIXTURE_BIN").expect("test-only fixture"));
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local/s07-p3")
        .join(format!(
            "signed-{}-{}",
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
    let native_root = root.join("public");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&native_root)
        .unwrap();
    eprintln!("S07 retained component evidence {}", root.display());
    let identity = ProvisionedIdentity::provision(&config(&root).identity).unwrap();
    let public = [
        identity.public_key(),
        SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes(),
        SigningKey::from_bytes(&[78; 32]).verifying_key().to_bytes(),
        SigningKey::from_bytes(&[79; 32]).verifying_key().to_bytes(),
    ];
    let keys: [SigningKey; 4] = std::array::from_fn(|_| {
        let mut bytes = [0; 32];
        fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut bytes)
            .unwrap();
        let k = SigningKey::from_bytes(&bytes);
        bytes.fill(0);
        k
    });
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
    let validators = keys.iter().map(|k| json!({"seed_hex":hex::encode(k.to_bytes()), "power":powers.iter().find(|p| p.consensus==k.verifying_key().to_bytes()).unwrap().power})).collect::<Vec<_>>();
    let mut driver = Driver::new(&fixture_binary, &native_root);
    let init = driver.call(json!({"op":"init","chain_id":unbound.chain_id(),"app_state_hex":hex::encode(app.encode().unwrap()),"app_hash_hex":hex::encode(unbound.state_hash()),"validators":validators}));
    drop(keys);
    let engine_sha = id(&init["genesis_sha256"]);
    let load = |directory: &Path| {
        ApplicationGenesis::load_s07_component(
            &helper,
            &directory.join("engine-genesis.json"),
            &directory.join("blocks"),
            engine_sha,
            unbound.context().config,
            artifacts.clone(),
            &fixture.trust,
        )
    };
    let genesis = load(&native_root).unwrap();
    let initial = genesis.ledger().clone();
    eprintln!(
        "S07 writer_capacity staking_max_bytes={} registry_max_bytes={} native_input_max_bytes={} financial_s06={}",
        initial.staking().unwrap().maximum_encoded_bytes().unwrap(),
        cec_ledger::MAX_REGISTRY_STATE_BYTES,
        cec_ledger::NativeBlockInput::MAX_CANONICAL_ENCODED_BYTES,
        initial.descriptor().dpos_s06_local()
    );
    let mut writer = Some(
        DurableWriter::create_nam_with_limits(config(&root), identity, initial.clone(), limits())
            .unwrap(),
    );
    let budget = writer
        .as_ref()
        .unwrap()
        .financial_handover_status()
        .unwrap();
    eprintln!(
        "S07 writer_capacity reserved_journal_bytes={} max_journal_bytes={}",
        budget.reserved_journal_bytes, budget.max_journal_bytes
    );
    let page_root = root.join("pages");
    let mut pages = PagedLedger::import_genesis(&page_root, &initial).unwrap();
    let mut replay: Option<VerifiedReplay> = None;
    let mut frozen_events = None;
    let mut genesis_order = powers.clone();
    genesis_order.sort_by_key(|power| power.consensus);
    let offender = genesis_order[0];
    for height in 1..=9 {
        let before = replay.as_ref().map_or(&initial, |r| r.ledger());
        let mut block = BlockRequest::new(height, before.state_hash(), &[]);
        let vector = |at| {
            let current = before.staking().unwrap().authority_at(at).unwrap();
            genesis_order
                .iter()
                .map(|original| {
                    current
                        .iter()
                        .find(|power| power.consensus == original.consensus)
                        .map_or(0, |power| power.power)
                })
                .collect::<Vec<_>>()
        };
        let current = vector(height);
        let next = vector(height + 1);
        block.current_powers = Some(&current);
        block.next_powers = Some(&next);
        block.evidence_case = if height == 6 {
            "duplicate_vote"
        } else {
            "none"
        };
        block.duplicate_consensus = Some(offender.consensus);
        let answer = driver.block(block);
        let verified = if let Some(prior) = &replay {
            prior
                .qualification_extend_until(
                    &genesis,
                    &helper,
                    &native_root.join("engine-genesis.json"),
                    &native_root.join("blocks"),
                    height,
                    Instant::now() + Duration::from_secs(120),
                )
                .unwrap()
        } else {
            VerifiedReplay::replay_until(
                &genesis,
                &helper,
                &native_root.join("engine-genesis.json"),
                &native_root.join("blocks"),
                height,
                Instant::now() + Duration::from_secs(120),
            )
            .unwrap()
        };
        let ledger = verified.ledger();
        let ctx = ledger.block_context();
        assert_eq!(ctx.engine_hash, Some(id(&answer["block_hash_hex"])));
        let native = ledger
            .staking()
            .unwrap()
            .finalized_native_input(height)
            .unwrap();
        if height == 6 {
            let mut omitted = native.clone();
            omitted.evidence.clear();
            assert!(
                before
                    .prepare_with_native_context(&NativeCrypto::new(), ctx, &[], &omitted)
                    .is_err()
            );
            let mut forged = native.clone();
            forged.evidence[0].validator = Some([55; 32]);
            assert!(
                before
                    .prepare_with_native_context(&NativeCrypto::new(), ctx, &[], &forged)
                    .is_err()
            );
            let mut wrong = ctx;
            wrong.engine_hash = Some([56; 32]);
            assert!(
                before
                    .prepare_with_native_context(&NativeCrypto::new(), wrong, &[], &native)
                    .is_err()
            );
        }
        let page_started = Instant::now();
        let prepared = pages
            .prepare_with_native_context(&NativeCrypto::new(), ctx, &[], &native)
            .unwrap();
        assert_eq!(prepared.state_hash(), ledger.state_hash());
        pages.activate(&prepared).unwrap();
        let page_ms = page_started.elapsed().as_millis();
        let store_started = Instant::now();
        let staged = writer
            .as_ref()
            .unwrap()
            .prepare_checkpoint_with_native_context(ctx, &[], ctx.engine_hash.unwrap(), &native)
            .unwrap();
        if height == 6 {
            assert!(!staged.committed);
            assert_eq!(writer.as_ref().unwrap().snapshot().unwrap().height(), 5);
            // Stop after durable Stage, before Activate. Reopen the original
            // identity/journal/database; no private signing history is copied.
            drop(writer.take());
            writer = Some(
                DurableWriter::open_nam_with_limits(config(&root), initial.clone(), limits())
                    .unwrap(),
            );
            assert_eq!(writer.as_ref().unwrap().snapshot().unwrap().height(), 5);
            let retried = writer
                .as_ref()
                .unwrap()
                .prepare_checkpoint_with_native_context(ctx, &[], ctx.engine_hash.unwrap(), &native)
                .unwrap();
            assert_eq!(retried, staged);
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
        check_money(&initial, ledger);
        if height >= 6 {
            let state = ledger.staking().unwrap();
            assert_eq!(state.evidence_status(), EvidenceStatus::Complete);
            assert_eq!(state.serious_events().len(), 1);
            let event = state.serious_event(offender.pool).unwrap();
            assert_eq!(event.category, EvidenceCategory::DuplicateVote);
            assert_eq!(event.finalized_height, 6);
            assert_eq!(
                state.serious_assessment(offender.pool),
                Some(SeriousAssessment::FullyCollected)
            );
            assert!(state.is_tombstoned(offender.pool));
            assert!(state.consensus_key_tombstoned(offender.consensus));
            assert_eq!(
                state
                    .authority_at(height)
                    .unwrap()
                    .iter()
                    .any(|p| p.pool == offender.pool),
                height <= 7
            );
            assert_eq!(
                state
                    .funding_record(height)
                    .unwrap()
                    .allocations
                    .contains_key(&offender.pool),
                height <= 7
            );
            let assessment = state.monetary_assessment(offender.pool).unwrap();
            assert_eq!(assessment.collected, state.locked_treasury());
            if let Some(old) = &frozen_events {
                assert_eq!(state.serious_events(), old);
            } else {
                frozen_events = Some(state.serious_events().clone());
            }
        }
        eprintln!(
            "S07 height={height} page_verify_persist_ms={page_ms} writer_stage_reopen_activate_ms={}",
            store_started.elapsed().as_millis()
        );
        replay = Some(verified);
    }
    driver.finish();
    let final_ledger = replay.as_ref().unwrap().ledger();
    let reopened =
        PagedLedger::open_from_genesis(&page_root, &initial, &pages.descriptor()).unwrap();
    assert_eq!(reopened.state_hash(), final_ledger.state_hash());
    drop(writer.take());
    let original =
        DurableWriter::open_nam_with_limits(config(&root), initial.clone(), limits()).unwrap();
    assert_eq!(
        original.snapshot().unwrap().state_hash(),
        final_ledger.state_hash()
    );
    let imported = root.join("independent-public");
    fs::DirBuilder::new().mode(0o700).create(&imported).unwrap();
    fs::create_dir(imported.join("blocks")).unwrap();
    fs::copy(
        native_root.join("engine-genesis.json"),
        imported.join("engine-genesis.json"),
    )
    .unwrap();
    for h in 1..=9 {
        for kind in ["block", "commit"] {
            let name = format!("{kind}-{h}.json");
            fs::copy(
                native_root.join("blocks").join(&name),
                imported.join("blocks").join(name),
            )
            .unwrap();
        }
    }
    for h in 1..=10 {
        let name = format!("validators-{h}.json");
        fs::copy(
            native_root.join("blocks").join(&name),
            imported.join("blocks").join(name),
        )
        .unwrap();
    }
    let independent = load(&imported).unwrap();
    let replay_import = || {
        VerifiedReplay::replay_until(
            &independent,
            &helper,
            &imported.join("engine-genesis.json"),
            &imported.join("blocks"),
            9,
            Instant::now() + Duration::from_secs(120),
        )
    };
    assert_eq!(
        replay_import().unwrap().ledger().state_hash(),
        final_ledger.state_hash()
    );
    assert!(
        VerifiedReplay::replay_until(
            &genesis,
            &helper,
            &native_root.join("engine-genesis.json"),
            &imported.join("blocks"),
            9,
            Instant::now() + Duration::from_secs(120)
        )
        .is_err()
    );
    let duty = imported.join("blocks/validators-8.json");
    let saved_duty = fs::read(&duty).unwrap();
    fs::remove_file(&duty).unwrap();
    assert!(replay_import().is_err());
    fs::write(&duty, saved_duty).unwrap();
    let dependency = imported.join("blocks/commit-1.json");
    let saved = fs::read(&dependency).unwrap();
    fs::remove_file(&dependency).unwrap();
    assert!(replay_import().is_err());
    fs::write(&dependency, &saved).unwrap();
    let evidence = imported.join("blocks/block-6.json");
    let saved_evidence = fs::read(&evidence).unwrap();
    let mut changed: Value = serde_json::from_slice(&saved_evidence).unwrap();
    changed["block"]["evidence"]["evidence"] = json!([]);
    fs::write(&evidence, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(replay_import().is_err());
    fs::write(&evidence, &saved_evidence).unwrap();
    let genesis_file = imported.join("engine-genesis.json");
    let saved_genesis = fs::read(&genesis_file).unwrap();
    let mut changed: Value = serde_json::from_slice(&saved_genesis).unwrap();
    changed["validators"][0]["power"] = json!("1");
    fs::write(&genesis_file, serde_json::to_vec(&changed).unwrap()).unwrap();
    assert!(replay_import().is_err());
    fs::write(&genesis_file, &saved_genesis).unwrap();
    // Conflicting original-stage bytes refuse and preserve the committed state.
    let native = final_ledger
        .staking()
        .unwrap()
        .finalized_native_input(9)
        .unwrap();
    let mut wrong = native.clone();
    wrong.evidence_hash = [87; 32];
    assert!(
        original
            .prepare_checkpoint_with_native_context(
                final_ledger.block_context(),
                &[],
                final_ledger.block_context().engine_hash.unwrap(),
                &wrong
            )
            .is_err()
    );
    assert_eq!(
        original.snapshot().unwrap().state_hash(),
        final_ledger.state_hash()
    );
    eprintln!(
        "S07 signed component PASS elapsed_ms={} heights=9 events=1 H=6 H_plus_1=7 removal=8 H_plus_3=9 owned_fixture_stopped=true",
        started.elapsed().as_millis()
    );
}
