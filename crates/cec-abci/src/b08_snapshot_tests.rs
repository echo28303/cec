//! Fresh signed-offline DATA clock; no native service invocation or old custody.
use super::*;
use crate::{
    nam_fixtures::{self as f, financial_handover},
    s07_native_tests::{id, limits},
};
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    wire::{Phase, put_bytes},
};
use cec_crypto::NativeCrypto;
use cec_nam::{
    genesis_partition as gp,
    note::{self, FieldBytes, NATIVE, Opening},
    proof::{Artifacts, SpendWitness, TransferKind},
    vesting,
};
use cec_store::{
    B08WriterContinuity, DurableWriter, ProvisionedIdentity, VoteOutcome, WriterConfig,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
#[path = "s07_fixture.rs"]
mod signed_fixture;

fn directory(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}
fn random() -> Id {
    let mut b = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut b)
        .unwrap();
    b
}
fn key(root: &Path, name: &str) -> SigningKey {
    let mut seed = random();
    write_new(&root.join(name), &seed).unwrap();
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    key
}
fn field() -> FieldBytes {
    let mut b = random();
    b[30..].fill(0);
    b[0] |= 1;
    FieldBytes::new(b).unwrap()
}
fn owner(secret: FieldBytes) -> FieldBytes {
    FieldBytes::from_field(note::owner(secret.field()).unwrap())
}
fn receipt(ledger: &Ledger, payment: &[u8], financial: &[SigningKey; 3]) -> Vec<u8> {
    let tx = cec_nam::operation::Candidate::decode(payment)
        .unwrap()
        .identity()
        .unwrap();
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
    Receipt::encode_selected(
        payment,
        &certificate(Phase::Reserve),
        &certificate(Phase::Publish),
        ReceiptProfile::Nam,
    )
    .unwrap()
}
fn entry(receipt: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_bytes(&mut out, receipt).unwrap();
    out
}
fn powers(ledger: &Ledger, height: u64) -> Vec<cec_ledger::NativePower> {
    let mut rows = ledger
        .staking()
        .unwrap()
        .authority_at(height)
        .unwrap()
        .iter()
        .map(|p| cec_ledger::NativePower {
            consensus: p.consensus,
            power: p.power,
        })
        .collect::<Vec<_>>();
    rows.sort_by_key(|p| p.consensus);
    rows
}

#[test]
#[ignore = "explicit fresh B08 root, pinned helper+fixture; genuine proofs and signed-offline cutover"]
fn signed_offline_current_to_successor_preserves_original_obligation() {
    use signed_fixture::{BlockRequest, Driver};
    let root = PathBuf::from(std::env::var("CEC_B08_SNAPSHOT_ROOT").unwrap());
    let preinit_continuation =
        std::env::var("CEC_B08_SNAPSHOT_PREINIT_CONTINUATION").as_deref() == Ok("1");
    let first_block_continuation =
        std::env::var("CEC_B08_SNAPSHOT_FIRST_BLOCK_CONTINUATION").as_deref() == Ok("1");
    assert!(!(preinit_continuation && first_block_continuation));
    let continuation = preinit_continuation || first_block_continuation;
    assert!(root.is_absolute());
    if continuation {
        assert!(root.is_dir());
    } else {
        assert!(!root.exists());
        directory(&root);
    }
    let helper = PathBuf::from(std::env::var("CEC_B08_HELPER").unwrap());
    let worker = PathBuf::from(std::env::var("CEC_B08_FIXTURE_BIN").unwrap());
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let (identity, financial, fixture, liquid_secret, locked_secret, unbound, init_request) =
        if continuation {
            // This is the original locally retained producer request, selected BEFORE
            // any native genesis existed. Its descriptor is the original independent
            // complete-genesis fixture anchor, never a root copied from a snapshot.
            let original = read(&root.join("driver-decisions/0000-request.json")).unwrap();
            let request: Value = serde_json::from_slice(&original).unwrap();
            let mut canonical = serde_json::to_vec(&request).unwrap();
            canonical.push(b'\n');
            assert!(
                original == canonical,
                "original init request changed encoding"
            );
            assert_eq!(request["op"], "init");
            let identity = if first_block_continuation {
                assert!(root.join("db").is_dir() && root.join("pages").is_dir());
                None
            } else {
                assert!(!root.join("db").exists() && !root.join("pages").exists());
                assert_eq!(
                    fs::metadata(root.join("identity/cec-continuity.bin"))
                        .unwrap()
                        .len(),
                    80
                );
                Some(ProvisionedIdentity::open_unbound(&root.join("identity")).unwrap())
            };
            let financial: [_; 3] = std::array::from_fn(|i| {
                SigningKey::from_bytes(
                    &read(&root.join(format!("financial-{i}.seed")))
                        .unwrap()
                        .try_into()
                        .unwrap(),
                )
            });
            for (i, validator) in request["validators"].as_array().unwrap().iter().enumerate() {
                assert!(
                    hex::decode(validator["seed_hex"].as_str().unwrap()).unwrap()
                        == read(&root.join(format!("native-{i}.seed"))).unwrap(),
                    "native custody differs from original init request"
                );
            }
            let liquid_secret = FieldBytes::new(
                read(&root.join("liquid.secret"))
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
            .unwrap();
            let locked_secret = FieldBytes::new(
                read(&root.join("locked.secret"))
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
            .unwrap();
            let app = crate::genesis::EngineAppState::decode(
                &hex::decode(request["app_state_hex"].as_str().unwrap()).unwrap(),
                crate::genesis::GenesisLimits {
                    app_state_bytes: 64 * 1024 * 1024,
                    descriptor_bytes: 1024 * 1024,
                    genesis_bytes: cec_nam::genesis::MAX_ARTIFACT_BYTES,
                },
            )
            .unwrap();
            let descriptor: Value = serde_json::from_slice(&app.network_descriptor).unwrap();
            assert_eq!(
                descriptor["schema_version"],
                cec_core::pndr_dpos_b08_binding::DESCRIPTOR_SCHEMA
            );
            assert_eq!(
                descriptor["staking"]["local_profile_hex"],
                hex::encode(cec_core::pndr_dpos_b08_binding::profile())
            );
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
                    artifact: id(&descriptor["genesis_artifact"]),
                    proof: artifacts.identity(),
                    policy: policy.id().unwrap(),
                },
                descriptor: cec_ledger::descriptor_digest(&app.network_descriptor),
            };
            let fixture = f::Fixture {
                artifacts: artifacts.clone(),
                prover: cec_nam::proof::Prover::new(artifacts.clone()).unwrap(),
                genesis: cec_nam::genesis::Genesis::authenticate(&app.nam_genesis, &trust.genesis)
                    .unwrap(),
                genesis_bytes: app.nam_genesis,
                descriptor: app.network_descriptor,
                trust,
            };
            let unbound = fixture.ledger(&NativeCrypto::new());
            let retained_public = [
                identity.as_ref().map_or_else(
                    || unbound.descriptor().roster().keys().next().unwrap(),
                    |i| i.public_key(),
                ),
                financial[0].verifying_key().to_bytes(),
                financial[1].verifying_key().to_bytes(),
                financial[2].verifying_key().to_bytes(),
            ];
            assert_eq!(
                unbound.descriptor().roster().keys().collect::<Vec<_>>(),
                retained_public
            );
            assert_eq!(request["chain_id"], unbound.chain_id());
            assert_eq!(request["app_hash_hex"], hex::encode(unbound.state_hash()));
            assert_eq!(app.config_hash, unbound.context().config);
            assert!(
                fixture.genesis.opening(0).unwrap().owner == owner(liquid_secret),
                "original liquid owner custody differs"
            );
            assert!(
                unbound
                    .staking()
                    .unwrap()
                    .locked_allocation()
                    .unwrap()
                    .owner
                    == owner(locked_secret),
                "original locked owner custody differs"
            );
            assert_eq!(
                fixture.genesis.allocations().bootstrap().network,
                unbound.context().network
            );
            if preinit_continuation {
                let marker = json!({"purpose":"same-original-b08-preinit-routing-correction","parent_request_sha256":hex::encode(Sha256::digest(&original)),"original_worker_result":"Rust CLI rejected Go flags before reading input","public_outputs":0,"native_signatures_before_continuation":0});
                write_new(
                    &root.join("preinit-continuation.json"),
                    &serde_json::to_vec_pretty(&marker).unwrap(),
                )
                .unwrap();
            }
            (
                identity,
                financial,
                fixture,
                liquid_secret,
                locked_secret,
                unbound,
                request,
            )
        } else {
            let identity = ProvisionedIdentity::provision(&root.join("identity")).unwrap();
            let financial: [_; 3] =
                std::array::from_fn(|i| key(&root, &format!("financial-{i}.seed")));
            let public = [
                identity.public_key(),
                financial[0].verifying_key().to_bytes(),
                financial[1].verifying_key().to_bytes(),
                financial[2].verifying_key().to_bytes(),
            ];
            let native: [_; 4] = std::array::from_fn(|i| key(&root, &format!("native-{i}.seed")));
            let operators: [_; 4] =
                std::array::from_fn(|i| key(&root, &format!("operator-{i}.seed")));
            let finalizer = key(&root, "finalizer.seed");
            let bond_secret = field();
            let liquid_secret = field();
            let locked_secret = field();
            for (name, secret) in [
                ("bond.secret", bond_secret),
                ("liquid.secret", liquid_secret),
                ("locked.secret", locked_secret),
            ] {
                write_new(&root.join(name), &secret.bytes()).unwrap();
            }
            let keys = financial_handover::OperationalEntryFixtureKeys {
                operators: &operators,
                finalizer: &finalizer,
                bond_secret,
                network: random(),
            };
            let mut sink = |_role: &str, _key: Id, _message: &[u8], _signature: Option<&[u8]>| {};
            let (mut fixture, _plan) = financial_handover::fixture_with_prospective_genesis(
                &public,
                artifacts.clone(),
                &native,
                &keys,
                owner(liquid_secret),
                financial_handover::ProspectiveGenesisParameters {
                    schedule: gp::Schedule {
                        origin_height: 0,
                        interval_blocks: 1,
                    },
                    self_bond_minimum: 10,
                    locked_owner: owner(locked_secret),
                },
                &mut sink,
            );
            let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
            descriptor["schema_version"] =
                json!(cec_core::pndr_dpos_b08_binding::DESCRIPTOR_SCHEMA);
            descriptor["staking"]["local_profile_hex"] =
                json!(hex::encode(cec_core::pndr_dpos_b08_binding::profile()));
            descriptor["staking"]["trust_seconds"] = json!(5 * 86400);
            descriptor["staking"]["evidence_seconds"] = json!(6 * 86400);
            descriptor["staking"]["unbonding_seconds"] = json!(7 * 86400);
            fixture.descriptor = f::cj::encode(&descriptor).unwrap();
            fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
            let unbound = fixture.ledger(&NativeCrypto::new());
            let history = root.join("public");
            directory(&history);
            let app = crate::genesis::EngineAppState {
                network_descriptor: fixture.descriptor.clone(),
                nam_genesis: fixture.genesis_bytes.clone(),
                config_hash: unbound.context().config,
            };
            let validators=native.iter().map(|key|json!({"seed_hex":hex::encode(key.to_bytes()),"power":powers(&unbound,1).iter().find(|p|p.consensus==key.verifying_key().to_bytes()).unwrap().power})).collect::<Vec<_>>();
            let request = json!({"op":"init","chain_id":unbound.chain_id(),"app_state_hex":hex::encode(app.encode().unwrap()),"app_hash_hex":hex::encode(unbound.state_hash()),"validators":validators});
            (
                Some(identity),
                financial,
                fixture,
                liquid_secret,
                locked_secret,
                unbound,
                request,
            )
        };
    let history = root.join("public");
    let (mut driver, init) = if first_block_continuation {
        Driver::with_b08_original_first_block(&worker, &history, Duration::from_secs(540))
    } else if preinit_continuation {
        Driver::with_b08_original_preinit(
            &worker,
            &history,
            Duration::from_secs(540),
            &init_request,
        )
    } else {
        let mut driver = Driver::with_retained_timeout(&worker, &history, Duration::from_secs(540));
        let init = driver.call(init_request);
        (driver, init)
    };
    let engine = history.join("engine-genesis.json");
    let blocks = history.join("blocks");
    let genesis = ApplicationGenesis::load_dpos_b08_component(
        &helper,
        &engine,
        &blocks,
        id(&init["genesis_sha256"]),
        unbound.context().config,
        artifacts.clone(),
        &fixture.trust,
    )
    .unwrap();
    let initial = genesis.ledger();
    assert!(initial.descriptor().dpos_b08_local());
    assert_eq!(initial.staking().unwrap().config().epoch_blocks(), 5);
    let config = WriterConfig {
        database: root.join("db"),
        identity: root.join("identity"),
    };
    let mut writer = Some(if first_block_continuation {
        let writer =
            DurableWriter::open_nam_with_limits(config.clone(), initial.clone(), limits()).unwrap();
        assert_eq!(writer.snapshot().unwrap().height(), 0);
        assert_eq!(
            writer.snapshot().unwrap().state_hash(),
            initial.state_hash()
        );
        assert!(writer.checkpoint_record(1).unwrap().is_none());
        assert_eq!(writer.status().unwrap().reserve_count, 0);
        writer
    } else {
        DurableWriter::create_nam_with_limits(
            config.clone(),
            identity.unwrap(),
            initial.clone(),
            limits(),
        )
        .unwrap()
    });
    let pages_root = root.join("pages");
    // The failed first call preceded persistence of its public descriptor. One
    // deterministic genesis reconstruction reuses the original immutable pages;
    // it cannot reset the normally reopened writer or change any financial data.
    let mut pages = if first_block_continuation {
        PagedLedger::import_genesis_reusing_objects(&pages_root, initial).unwrap()
    } else {
        PagedLedger::import_genesis(&pages_root, initial).unwrap()
    };
    let untouched = pages.public_root_descriptor().unwrap();
    let output = if first_block_continuation {
        Opening::decode(&read(&root.join("tranche1.opening")).unwrap()).unwrap()
    } else {
        let output = Opening::new(NATIVE, gp::TRILLION, owner(locked_secret)).unwrap();
        write_new(&root.join("tranche1.opening"), &output.encode().unwrap()).unwrap();
        output
    };
    let state = initial.staking().unwrap();
    let statement = vesting::Statement::for_locked(
        initial.descriptor().nam_context(),
        state.binding(),
        cec_core::pndr_dpos_b08_binding::profile(),
        state.locked_allocation().unwrap(),
        1,
        output.commitment().unwrap(),
    )
    .unwrap();
    assert!(state.check_vesting(&statement, 0).is_err());
    let (_payment, _first_receipt, entries) = if first_block_continuation {
        let payment = read(&root.join("tranche1.candidate")).unwrap();
        let candidate = cec_nam::operation::Candidate::decode(&payment).unwrap();
        let cec_nam::operation::Kind::Vesting { statement: raw } = &candidate.body.kind else {
            panic!("original candidate kind")
        };
        assert!(vesting::Statement::decode(raw).unwrap() == statement);
        statement.check_body(&candidate.body).unwrap();
        statement
            .check_locked(
                state.locked_allocation().unwrap(),
                initial.descriptor().nam_context(),
                state.binding(),
                cec_core::pndr_dpos_b08_binding::profile(),
                1,
            )
            .unwrap();
        vesting::Artifacts::shared()
            .unwrap()
            .verify(&candidate.body, &candidate.proof)
            .unwrap();
        let original: Value = serde_json::from_slice(
            &read(&root.join("driver-decisions/0001-request.json")).unwrap(),
        )
        .unwrap();
        let entries = original["entries_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| hex::decode(e.as_str().unwrap()).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(entries.len(), 1);
        let mut outer = cec_core::wire::Reader::new(&entries[0], 1024 * 1024).unwrap();
        let first_receipt = outer.bytes(1024 * 1024).unwrap().to_vec();
        outer.finish().unwrap();
        let decoded = Receipt::decode_selected(
            &first_receipt,
            &initial.context(),
            &initial.cec_roster_at(1).unwrap(),
            cec_nam::operation::MAX_CANDIDATE,
            ReceiptProfile::Nam,
        )
        .unwrap();
        assert!(
            decoded.payment == payment,
            "original receipt differs from retained candidate"
        );
        (payment, first_receipt, entries)
    } else {
        let payment = vesting::Artifacts::shared()
            .unwrap()
            .deliver(
                initial.descriptor().nam_context(),
                FieldBytes::new(initial.root()).unwrap(),
                cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                statement.clone(),
                locked_secret,
                &output,
            )
            .unwrap()
            .encode()
            .unwrap();
        write_new(&root.join("tranche1.candidate"), &payment).unwrap();
        let first_receipt = receipt(initial, &payment, &financial);
        {
            let entries = vec![entry(&first_receipt)];
            (payment, first_receipt, entries)
        }
    };
    let current = powers(initial, 1);
    let next = powers(initial, 2);
    let mut request = BlockRequest::new(1, initial.state_hash(), &entries);
    request.previous_validators = Some(&current);
    request.current_validators = Some(&current);
    request.next_validators = Some(&next);
    request.time = Some((100, 123));
    if first_block_continuation {
        driver.block_b08_original_first(request);
    } else {
        driver.block(request);
    }
    let replay = VerifiedReplay::replay_until(
        &genesis,
        &helper,
        &engine,
        &blocks,
        1,
        Instant::now() + Duration::from_secs(120),
    )
    .unwrap();
    let ledger = replay.ledger();
    let ctx = ledger.block_context();
    let native_input = ledger.staking().unwrap().finalized_native_input(1).unwrap();
    let prepared = pages
        .prepare_with_native_context(&NativeCrypto::new(), ctx, &entries, &native_input)
        .unwrap();
    pages.activate(&prepared).unwrap();
    let staged = writer
        .as_ref()
        .unwrap()
        .prepare_checkpoint_with_native_context(
            ctx,
            &entries,
            ctx.engine_hash.unwrap(),
            &native_input,
        )
        .unwrap();
    assert!(!staged.committed);
    drop(writer.take());
    writer = Some(
        DurableWriter::open_nam_with_limits(config.clone(), initial.clone(), limits()).unwrap(),
    );
    assert_eq!(
        writer
            .as_ref()
            .unwrap()
            .prepare_checkpoint_with_native_context(
                ctx,
                &entries,
                ctx.engine_hash.unwrap(),
                &native_input
            )
            .unwrap(),
        staged
    );
    writer
        .as_ref()
        .unwrap()
        .commit_checkpoint(1, staged.input_hash)
        .unwrap();
    assert_eq!(
        writer.as_ref().unwrap().snapshot().unwrap().state_hash(),
        ledger.state_hash()
    );
    assert_eq!(ledger.staking().unwrap().vesting_consumed_bitmap(), 1);
    assert_eq!(ledger.issued(), initial.issued() + 4_000_000);
    assert!(
        ledger
            .staking()
            .unwrap()
            .check_vesting(&statement, 1)
            .is_err()
    );
    // Genuine second original: spend the known liquid genesis note, with exact
    // private opening retained before the financial reservation and signatures.
    let liquid = fixture.genesis.opening(0).unwrap();
    assert!(liquid.owner == owner(liquid_secret));
    let transfer_output = Opening::new(NATIVE, liquid.amount, owner(liquid_secret)).unwrap();
    write_new(
        &root.join("pending.opening"),
        &transfer_output.encode().unwrap(),
    )
    .unwrap();
    let spend = SpendWitness::new(
        liquid,
        liquid_secret.field(),
        ledger.tree().nam_witness(0).unwrap(),
    )
    .unwrap();
    let pending = fixture
        .prover
        .build(
            ledger.descriptor().nam_context(),
            TransferKind::Payment,
            vec![spend],
            &[transfer_output],
            0,
        )
        .unwrap();
    write_new(&root.join("pending.candidate"), &pending).unwrap();
    let vote = writer.as_ref().unwrap().reserve(&pending).unwrap();
    assert!(matches!(vote, VoteOutcome::Vote(_)));
    let pending_receipt = receipt(ledger, &pending, &financial);
    write_new(&root.join("pending.receipt"), &pending_receipt).unwrap();
    writer
        .as_ref()
        .unwrap()
        .learn_receipt(&pending_receipt)
        .unwrap();
    let tx = cec_nam::operation::Candidate::decode(&pending)
        .unwrap()
        .identity()
        .unwrap();
    assert!(
        writer
            .as_ref()
            .unwrap()
            .historical_payment_duties(tx)
            .unwrap()
            .has_duty()
    );
    let continuity = writer.as_ref().unwrap().b08_private_continuity().unwrap();
    write_new(
        &root.join("continuity.private"),
        &continuity.encode_private(),
    )
    .unwrap();
    assert_eq!(
        B08WriterContinuity::decode_private(&continuity.encode_private()).unwrap(),
        continuity
    );
    let pending_entries = vec![entry(&pending_receipt)];
    let previous = powers(ledger, 1);
    let current = powers(ledger, 2);
    let next = powers(ledger, 3);
    let mut request = BlockRequest::new(2, ledger.state_hash(), &pending_entries);
    request.previous_validators = Some(&previous);
    request.current_validators = Some(&current);
    request.next_validators = Some(&next);
    request.time = Some((112, 123));
    driver.block(request);
    let anchor = replay
        .b08_snapshot_anchor_until(
            &genesis,
            &helper,
            &engine,
            &blocks,
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
    assert_eq!(anchor.height(), 1);
    assert_eq!(anchor.signed_follow_on().height, 2);
    let selection = root.join("selection");
    directory(&selection);
    let original = pages.public_root_descriptor().unwrap();
    initialize_current(&selection, initial, &original).unwrap();
    assert!(matches!(
        interrupt_before_selection(&selection, &pages_root, initial, &anchor, 10_000),
        Err(Error::Interrupted)
    ));
    assert_eq!(read(&selection.join(CURRENT)).unwrap(), original);
    let selected = cutover(&selection, &pages_root, initial, &anchor, 10_000).unwrap();
    let successor = selected.public_root_descriptor().unwrap();
    assert!(successor.starts_with(b"CECDPS03"));
    assert!(successor.len() < original.len());
    assert_eq!(read(&selection.join(ORIGINAL)).unwrap(), original);
    assert!(
        open_selected(
            &selection,
            &pages_root,
            initial,
            &anchor,
            B08SnapshotFormat::DposJsonV2,
            10_000
        )
        .is_err()
    );
    let reopened = open_selected(
        &selection,
        &pages_root,
        initial,
        &anchor,
        B08SnapshotFormat::DposBinaryV3,
        10_000,
    )
    .unwrap();
    assert_eq!(reopened.state_hash(), ledger.state_hash());
    assert_eq!(reopened.staking().unwrap().vesting_consumed_bitmap(), 1);
    // Wrong/missing/truncated/version/context/counter and restored-right DATA
    // each refuse before serving; the exact original remains selected afterward.
    let mut corrupt = successor.clone();
    corrupt[400] ^= 1;
    for raw in [
        &corrupt[..],
        &successor[..successor.len() - 1],
        &original[..],
    ] {
        fs::write(selection.join(CURRENT), raw).unwrap();
        assert!(
            open_selected(
                &selection,
                &pages_root,
                initial,
                &anchor,
                B08SnapshotFormat::DposBinaryV3,
                10_000
            )
            .is_err()
        );
    }
    for offset in [8usize, 8 + 32 * 8, 8 + 32 * 10] {
        let mut crossed = successor.clone();
        crossed[offset] ^= 1;
        let length = crossed.len() - 32;
        let hash = Sha256::digest(&crossed[..length]);
        crossed[length..].copy_from_slice(&hash);
        fs::write(selection.join(CURRENT), crossed).unwrap();
        assert!(
            open_selected(
                &selection,
                &pages_root,
                initial,
                &anchor,
                B08SnapshotFormat::DposBinaryV3,
                10_000
            )
            .is_err()
        );
    }
    let restored = PagedStateDescriptor::decode_b08(&untouched, B08SnapshotFormat::DposJsonV2)
        .unwrap()
        .encode_b08(B08SnapshotFormat::DposBinaryV3)
        .unwrap();
    fs::write(selection.join(CURRENT), restored).unwrap();
    assert!(
        open_selected(
            &selection,
            &pages_root,
            initial,
            &anchor,
            B08SnapshotFormat::DposBinaryV3,
            10_000
        )
        .is_err()
    );
    fs::write(selection.join(CURRENT), &successor).unwrap();
    let selected_file = selection.join(CURRENT);
    let held = selection.join("held-current");
    fs::rename(&selected_file, &held).unwrap();
    assert!(
        open_selected(
            &selection,
            &pages_root,
            initial,
            &anchor,
            B08SnapshotFormat::DposBinaryV3,
            10_000
        )
        .is_err()
    );
    fs::rename(&held, &selected_file).unwrap();
    let fee_root: Value =
        serde_json::from_slice(&pages.descriptor().index_roots()[6].encode()).unwrap();
    let fee_page = pages_root
        .join("fee_holdings/objects")
        .join(fee_root["index"]["hash"].as_str().unwrap());
    let held = root.join("held-page");
    fs::rename(&fee_page, &held).unwrap();
    assert!(
        open_selected(
            &selection,
            &pages_root,
            initial,
            &anchor,
            B08SnapshotFormat::DposBinaryV3,
            10_000
        )
        .is_err()
    );
    fs::rename(&held, &fee_page).unwrap();
    // A snapshot cannot replace the missing SAME retained financial history.
    drop(writer.take());
    let journal = config.identity.join("cec-continuity.bin");
    let held = root.join("held-private-journal");
    fs::rename(&journal, &held).unwrap();
    assert!(
        DurableWriter::open_nam_with_limits(config.clone(), initial.clone(), limits()).is_err()
    );
    fs::rename(&held, &journal).unwrap();
    writer = Some(
        DurableWriter::open_nam_with_limits(config.clone(), initial.clone(), limits()).unwrap(),
    );
    writer
        .as_ref()
        .unwrap()
        .b08_check_private_continuity(&continuity)
        .unwrap();
    let sequence = writer.as_ref().unwrap().status().unwrap().durable_sequence;
    assert_eq!(writer.as_ref().unwrap().reserve(&pending).unwrap(), vote);
    assert_eq!(
        writer.as_ref().unwrap().status().unwrap().durable_sequence,
        sequence
    );
    let continued = replay
        .qualification_extend_until(
            &genesis,
            &helper,
            &engine,
            &blocks,
            2,
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
    let ctx = continued.ledger().block_context();
    let native = continued
        .ledger()
        .staking()
        .unwrap()
        .finalized_native_input(2)
        .unwrap();
    let staged = writer
        .as_ref()
        .unwrap()
        .prepare_checkpoint_with_native_context(
            ctx,
            &pending_entries,
            ctx.engine_hash.unwrap(),
            &native,
        )
        .unwrap();
    writer
        .as_ref()
        .unwrap()
        .commit_checkpoint(2, staged.input_hash)
        .unwrap();
    writer
        .as_ref()
        .unwrap()
        .commit_checkpoint(2, staged.input_hash)
        .unwrap();
    let final_ledger = writer.as_ref().unwrap().snapshot().unwrap();
    assert_eq!(final_ledger.state_hash(), continued.ledger().state_hash());
    assert!(final_ledger.applied().contains_key(&tx));
    assert_eq!(final_ledger.tree_size(), ledger.tree_size() + 1);
    assert_eq!(final_ledger.staking().unwrap().vesting_consumed_bitmap(), 1);
    assert!(
        writer
            .as_ref()
            .unwrap()
            .b08_check_private_continuity(&continuity)
            .is_err()
    );
    driver.finish();
    drop(writer.take());
    let report = json!({"status":"PASS","preinit_continuation":continuation,"scope":"fresh_b08_signed_offline","source":"cec-paged-ledger-dpos-p2-v2","successor":"CECDPS03/dpos-p2-v3","authenticated_F":1,"signed_follow_on":2,"committed_original_pending_height":2,"first_tranche_consumed":true,"public_sync":"observation_only","same_financial_custody":true,"private_native_history":"same fixture driver and retained decisions, no native signing resume","original_bytes":original.len(),"successor_bytes":successor.len()});
    write_new(
        &root.join("result.json"),
        &serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
}
