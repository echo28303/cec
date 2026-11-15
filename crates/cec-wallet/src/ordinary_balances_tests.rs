//! Bounded genuine owning-note component, never a wallet/network journey.
//! Existing B03 authority-continuity COMPONENT: authenticated 12-second cadence
//! and five-block epochs; public/native network admission remains disabled.
//! All private state is fresh beneath the primary's exclusively created root.
use crate::{
    ordinary_balances::OrdinaryBalances,
    pndr_import_history::{self, HistoryPaths},
    wallet_store::{
        CursorData, IntentData, NamNoteData, WitnessData, pndr_import::ImportAssociation,
    },
    wallet_v2::WalletV2,
};
use cec_abci::{
    genesis::{ApplicationGenesis, EngineAppState},
    observer::VerifiedReplay,
};
use cec_core::Id;
use cec_crypto::NativeCrypto;
use cec_nam::{
    genesis,
    note::{FieldBytes, NATIVE, Opening},
    operation::Candidate,
    proof::{Artifacts, Prover, SpendWitness, TransferKind},
    registry::GenesisConfig,
    supply::{self, Allocation},
};
use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig};
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

#[path = "../../cec-abci/src/nam_fixtures.rs"]
mod f;
#[path = "../../cec-abci/src/s07_fixture.rs"]
mod signed;

// Reuse the existing prospective genesis/signing constructor with an already
// selected allocation base. This adapter exists only inside this cfg(test)
// owning module; it cannot change production profile/admission dispatch.
#[allow(dead_code, unused_imports)]
mod financial {
    use super::f::*;
    use cec_core::{certificate::Roster, handover::Capacity};
    use cec_store::VoteOutcome;
    include!("../../cec-store/tests/nam/financial_fixture.rs");

    pub(super) fn owning_from_base(
        base: Fixture,
        public: &[Id; 4],
        native: &[SigningKey; 4],
        owner: FieldBytes,
        keys: &OperationalEntryFixtureKeys<'_>,
        sink: &mut dyn FnMut(&str, Id, &[u8], Option<&[u8]>),
    ) -> Fixture {
        fixture_from_base_with_sign_sink(
            public,
            false,
            1,
            false,
            None,
            base,
            Some(native),
            Some(owner),
            Some(keys),
            None,
            Some(sink),
        )
        .0
    }
}

const TOKEN: Id = [1; 32];
const INITIAL_OWNED: usize = 130;
const SIGNED_HEADERS: u64 = 12;
const INITIAL_HEIGHT: u64 = 10;
const PAYMENT_HEIGHT: u64 = 11;
const BLOCK_SECONDS: u64 = 12;
const TRANSFER_PROOFS: u64 = 1;
fn random() -> Id {
    let mut x = [0; 32];
    OsRng.fill_bytes(&mut x);
    x
}
fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}
fn retain(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}
fn hash(path: &Path) -> String {
    hex::encode(Sha256::digest(fs::read(path).unwrap()))
}
fn id(value: &Value) -> Id {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
fn remaining(end: u64) -> Duration {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let seconds = end
        .checked_sub(now)
        .expect("original offline deadline elapsed");
    assert!(
        seconds > 120 && seconds <= 900,
        "preserve primary cleanup reserve/deadline"
    );
    Duration::from_secs(seconds - 120)
}
fn totals(snapshot: &OrdinaryBalances, asset: Id, held: &str, reserved: &str, available: &str) {
    let found = snapshot.assets.iter().find(|a| a.asset == asset).unwrap();
    assert_eq!(found.precision, Some(0));
    assert_eq!(found.ordinary_held.to_string(), held);
    assert_eq!(found.reserved_inputs.to_string(), reserved);
    assert_eq!(found.available_at_cut.to_string(), available);
}
fn capture(
    wallet: &mut WalletV2,
    view: &mut cec_abci::incremental::VerifiedIncremental,
) -> OrdinaryBalances {
    let generation = wallet.store.generation();
    let selection = view.selection_hash();
    let work = wallet.store.work();
    let result = wallet.ordinary_balances(view).unwrap();
    let after = wallet.store.work();
    assert_eq!(
        wallet.store.generation(),
        generation,
        "balance read selected private state"
    );
    assert_eq!(
        view.selection_hash(),
        selection,
        "balance read changed selected history"
    );
    assert_eq!(after.objects_written, work.objects_written);
    assert_eq!(after.ciphertext_written, work.ciphertext_written);
    assert_eq!(after.encryption_calls, work.encryption_calls);
    assert_eq!(after.syncs, work.syncs);
    result
}

/// Reuse the authenticated complete NAM genesis grammar. Only prospectively
/// selected allocations/identities change; no verified-history token is forged.
fn fixture(
    artifacts: Arc<Artifacts>,
    public: [Id; 4],
    native: &[SigningKey; 4],
    owner: FieldBytes,
    network: Id,
    root: &Path,
    end: u64,
    helper: &Path,
    binary: &Path,
) -> f::Fixture {
    let base = f::Fixture::new_with_artifacts(public[0], artifacts.clone());
    let state = base.genesis.allocations();
    let mut allocations = state
        .allocations()
        .iter()
        .filter(|a| a.asset != TOKEN)
        .cloned()
        .collect::<Vec<_>>();
    allocations
        .iter_mut()
        .find(|a| a.asset == NATIVE && a.ordinal == 0)
        .unwrap()
        .owner = owner;
    allocations.push(Allocation {
        asset: TOKEN,
        ordinal: 0,
        amount: 1272,
        owner,
    });
    for ordinal in 1..=128 {
        allocations.push(Allocation {
            asset: TOKEN,
            ordinal,
            amount: 1,
            owner,
        });
    }
    allocations.sort_by_key(|a| (a.asset, a.ordinal));
    let mut bootstrap = state.bootstrap().clone();
    bootstrap.network = network;
    bootstrap.admission_key = public[0];
    let bootstrap = bootstrap.encode().unwrap();
    let mut tokens = state.tokens().to_vec();
    for token in &mut tokens {
        token.issuer = public[0];
    }
    let registry = supply::encode_registry(state.native(), &tokens).unwrap();
    let allocations = supply::encode_allocations(&allocations).unwrap();
    let old: Value = serde_json::from_slice(&base.descriptor).unwrap();
    let weights = &old["resource_policy"]["weights"];
    let policy = cec_nam::fees::ResourcePolicy {
        weights: cec_nam::fees::ResourceUsage {
            public_bytes: weights[0].as_u64().unwrap(),
            decode_items: weights[1].as_u64().unwrap(),
            monetary_proofs: weights[2].as_u64().unwrap(),
            auth_signatures: weights[3].as_u64().unwrap(),
            state_queries: weights[4].as_u64().unwrap(),
            nullifier_writes: weights[5].as_u64().unwrap(),
            output_appends: weights[6].as_u64().unwrap(),
        },
        max_public_bytes: 1_048_576,
        max_work: 2_000_000,
    };
    let bytes = genesis::build(
        &GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocations,
        },
        artifacts.identity(),
        policy.id().unwrap(),
    )
    .unwrap();
    let mut fixture = f::Fixture::complete(
        public[0],
        artifacts.clone(),
        Prover::new(artifacts).unwrap(),
        bytes,
        policy,
    );
    let operators: [SigningKey; 4] = std::array::from_fn(|_| SigningKey::from_bytes(&random()));
    let finalizer = SigningKey::from_bytes(&random());
    let mut bond_bytes = random();
    bond_bytes[30..].fill(0);
    bond_bytes[0] |= 1;
    let bond_secret = FieldBytes::new(bond_bytes).unwrap();
    bond_bytes.fill(0);
    assert!(FieldBytes::from_field(cec_nam::note::owner(bond_secret.field()).unwrap()) != owner);
    retain(&root.join("base-genesis.bin"), &fixture.genesis_bytes);
    retain(&root.join("base-descriptor.json"), &fixture.descriptor);
    retain(
        &root.join("genesis-finalizer-seed.bin"),
        &finalizer.to_bytes(),
    );
    retain(&root.join("genesis-bond-secret.bin"), &bond_secret.bytes());
    for (i, key) in operators.iter().enumerate() {
        retain(
            &root.join(format!("operator-seed-{i}.bin")),
            &key.to_bytes(),
        );
    }
    let prospective = json!({"scope":"fresh independent supported B03 offline owning component",
        "base_genesis_sha256":hash(&root.join("base-genesis.bin")),
        "base_descriptor_sha256":hash(&root.join("base-descriptor.json")),
        "network":hex::encode(network), "owning_public":hex::encode(owner.bytes()),
        "financial_keys":public.iter().map(hex::encode).collect::<Vec<_>>(),
        "native_keys":native.iter().map(|k|hex::encode(k.verifying_key().to_bytes())).collect::<Vec<_>>(),
        "operator_keys":operators.iter().map(|k|hex::encode(k.verifying_key().to_bytes())).collect::<Vec<_>>(),
        "finalizer":hex::encode(finalizer.verifying_key().to_bytes()),
        "bond_owner":hex::encode(FieldBytes::from_field(cec_nam::note::owner(bond_secret.field()).unwrap()).bytes()),
        "descriptor_schema":"cec-network-dpos-b03-authority-continuity-local-v1",
        "local_profile":hex::encode(cec_ledger::staking::authority_continuity_profile()),
        "block_interval_ms":12000, "epoch_blocks":5, "trust_seconds":432000,
        "evidence_seconds":518400,"unbonding_seconds":604800,
        "observer":helper,"observer_sha256":hash(helper),"fixture":binary,"fixture_sha256":hash(binary),
        "initial_owned_notes":INITIAL_OWNED,"maximum_retained_note_rows":135,
        "maximum_transfer_proof_jobs":TRANSFER_PROOFS,"maximum_signed_headers":SIGNED_HEADERS,
        "original_deadline_unix":end,"production_admission_change":false});
    retain(
        &root.join("prospective-genesis-inputs.json"),
        &serde_json::to_vec_pretty(&prospective).unwrap(),
    );
    fs::File::open(root).unwrap().sync_all().unwrap();
    remaining(end);
    let keys = financial::OperationalEntryFixtureKeys {
        operators: &operators,
        finalizer: &finalizer,
        bond_secret,
        network,
    };
    let duties = root.join("genesis-duties");
    mkdir(&duties);
    let mut sequence = 0u64;
    let mut pending: Option<(String, Id, Vec<u8>)> = None;
    let mut sink = |purpose: &str, public: Id, message: &[u8], answer: Option<&[u8]>| {
        remaining(end);
        if let Some(answer) = answer {
            let original = pending
                .take()
                .expect("signature requires retained original duty");
            assert!(original.0 == purpose && original.1 == public && original.2 == message);
            retain(&duties.join(format!("{sequence:04}-response.bin")), answer);
            fs::File::open(&duties).unwrap().sync_all().unwrap();
            sequence += 1;
        } else {
            // Transport key creation is DATA retention, not an Ed25519 duty.
            if purpose.starts_with("transport-key-") {
                retain(&duties.join(format!("{purpose}.bin")), message);
                return;
            }
            assert!(pending.is_none(), "unfinished genesis duty");
            let request = json!({"purpose":purpose,"public":hex::encode(public),"message":hex::encode(message)});
            retain(
                &duties.join(format!("{sequence:04}-request.json")),
                &serde_json::to_vec(&request).unwrap(),
            );
            fs::File::open(&duties).unwrap().sync_all().unwrap();
            pending = Some((purpose.to_owned(), public, message.to_vec()));
        }
    };
    fixture = financial::owning_from_base(fixture, &public, native, owner, &keys, &mut sink);
    assert!(pending.is_none());
    let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-dpos-b03-authority-continuity-local-v1");
    descriptor["staking"]["local_profile_hex"] = json!(hex::encode(
        cec_ledger::staking::authority_continuity_profile()
    ));
    descriptor["staking"]["trust_seconds"] = json!(432000);
    descriptor["staking"]["evidence_seconds"] = json!(518400);
    descriptor["staking"]["unbonding_seconds"] = json!(604800);
    fixture.descriptor = cec_core::cj::encode(&descriptor).unwrap();
    fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
    fixture
}
fn writer_config(root: &Path, i: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("db-{i}")),
        identity: root.join(format!("identity-{i}")),
    }
}
fn block(
    driver: &mut signed::Driver,
    genesis: &ApplicationGenesis,
    helper: &Path,
    native: &Path,
    writers: &[DurableWriter],
    prior: Option<VerifiedReplay>,
    entries: &[Vec<u8>],
    end: u64,
) -> VerifiedReplay {
    let before = prior
        .as_ref()
        .map_or(genesis.ledger(), VerifiedReplay::ledger);
    let height = before.height() + 1;
    assert!(height <= SIGNED_HEADERS);
    let mut request = signed::BlockRequest::new(height, before.state_hash(), entries);
    let powers = |at| {
        let mut rows = before
            .staking()
            .unwrap()
            .authority_at(at)
            .unwrap()
            .iter()
            .map(|p| cec_ledger::NativePower {
                consensus: p.consensus,
                power: p.power,
            })
            .collect::<Vec<_>>();
        rows.sort_by_key(|p| p.consensus);
        rows
    };
    let previous = powers(height.saturating_sub(1).max(1));
    let current = powers(height);
    let next = powers(height + 1);
    request.previous_validators = Some(&previous);
    request.current_validators = Some(&current);
    request.next_validators = Some(&next);
    request.time = Some((100 + BLOCK_SECONDS * (height - 1), 123));
    remaining(end);
    let response = driver.block(request);
    let deadline = Instant::now() + remaining(end);
    let replay = match prior {
        Some(prior) => prior
            .qualification_extend_until(
                genesis,
                helper,
                &native.join("engine-genesis.json"),
                &native.join("blocks"),
                height,
                deadline,
            )
            .unwrap(),
        None => VerifiedReplay::replay_until(
            genesis,
            helper,
            &native.join("engine-genesis.json"),
            &native.join("blocks"),
            height,
            deadline,
        )
        .unwrap(),
    };
    assert_eq!(replay.native_tip(), id(&response["block_hash_hex"]));
    for writer in writers {
        let context = replay.ledger().block_context();
        let native_input = replay
            .ledger()
            .staking()
            .unwrap()
            .finalized_native_input(height)
            .unwrap();
        let record = writer
            .prepare_checkpoint_with_native_context(
                context,
                entries,
                replay.native_tip(),
                &native_input,
            )
            .unwrap();
        assert_eq!(record.state_hash, replay.ledger().state_hash());
        writer.commit_checkpoint(height, record.input_hash).unwrap();
    }
    replay
}

#[test]
#[ignore = "S02 owning qualification currently BLOCKED: B03 keyed protected publication unsupported; see S02 report; requires fresh bound fixture"]
fn genuine_encrypted_ordinary_balances_and_native_publication() {
    let started = Instant::now();
    let parent = PathBuf::from(std::env::var_os("CEC_W11_W15_S02_ROOT").unwrap());
    assert!(parent.is_absolute());
    assert_eq!(
        fs::symlink_metadata(&parent).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let root = parent.join("owning-01");
    mkdir(&root);
    // The absent worker is never inspected or launched: the existing protected
    // operational-root gate must refuse this fresh authorized component root.
    let absent_worker = root.join("absent-rootgate-worker");
    assert!(!absent_worker.exists());
    assert!(matches!(
        super::pndr_recovery::PinnedArchiveWorker::pin_protected(&absent_worker, [0; 32], &root),
        Err(crate::WalletError::Permissions)
    ));
    eprintln!("S02_NATIVE_ROOT_ADMISSION_REFUSED");
    let helper = PathBuf::from(std::env::var_os("CEC_W11_W15_S02_OBSERVER").unwrap());
    let binary = PathBuf::from(std::env::var_os("CEC_W11_W15_S02_FIXTURE").unwrap());
    assert!(helper.is_absolute() && binary.is_absolute());
    let end: u64 = std::env::var("CEC_W11_W15_S02_DEADLINE_UNIX")
        .unwrap()
        .parse()
        .unwrap();
    remaining(end);
    let seed = Zeroizing::new(random());
    let secret = crate::nam_spending_secret(&seed).unwrap();
    let owner = FieldBytes::from_field(cec_nam::note::owner(secret.field()).unwrap());
    let native_keys: [SigningKey; 4] = std::array::from_fn(|_| SigningKey::from_bytes(&random()));
    let financial = root.join("financial");
    mkdir(&financial);
    let identities = (0..4)
        .map(|i| ProvisionedIdentity::provision(&writer_config(&financial, i).identity).unwrap())
        .collect::<Vec<_>>();
    let public = std::array::from_fn(|i| identities[i].public_key());
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    retain(&root.join("owning-seed.bin"), seed.as_slice());
    for (i, key) in native_keys.iter().enumerate() {
        retain(&root.join(format!("native-seed-{i}.bin")), &key.to_bytes());
    }
    let fixture = fixture(
        artifacts.clone(),
        public,
        &native_keys,
        owner,
        random(),
        &root,
        end,
        &helper,
        &binary,
    );
    let unbound = fixture.ledger(&NativeCrypto::new());
    assert!(unbound.descriptor().dpos_authority_continuity());
    assert!(unbound.descriptor().financial_handover_enabled());
    assert!(!unbound.descriptor().network_admission_allowed());
    assert!(!unbound.descriptor().admission_deadlines_enabled());
    assert_eq!(unbound.staking().unwrap().config().epoch_blocks(), 5);
    assert_eq!(
        (0..unbound.tree_size())
            .filter(|&i| fixture.genesis.opening(i as usize).unwrap().owner == owner)
            .count(),
        INITIAL_OWNED
    );
    let app = EngineAppState {
        network_descriptor: fixture.descriptor.clone(),
        nam_genesis: fixture.genesis_bytes.clone(),
        config_hash: unbound.context().config,
    };
    let app = app.encode().unwrap();
    retain(&root.join("descriptor.json"), &fixture.descriptor);
    retain(&root.join("nam-genesis.bin"), &fixture.genesis_bytes);
    retain(&root.join("engine-app-state.bin"), &app);
    let binding = json!({"scope":"fresh offline B03 authority-continuity owning component;12-second blocks/five-block epochs;no live qualification", "genesis":hex::encode(unbound.genesis_hash()),"network":hex::encode(unbound.context().network),"configuration":hex::encode(unbound.context().config),"profile":hex::encode(unbound.context().profile),"descriptor_sha256":hash(&root.join("descriptor.json")),"nam_genesis_sha256":hash(&root.join("nam-genesis.bin")),"app_state_sha256":hash(&root.join("engine-app-state.bin")),"observer":helper,"observer_sha256":hash(&helper),"fixture":binary,"fixture_sha256":hash(&binary),"transfer_proofs":TRANSFER_PROOFS,"signed_headers":SIGNED_HEADERS,"maximum_retained_note_rows":135,"initial_owned_notes":INITIAL_OWNED,"original_deadline_unix":end});
    retain(
        &root.join("input-bindings.json"),
        &serde_json::to_vec_pretty(&binding).unwrap(),
    );
    fs::File::open(&root).unwrap().sync_all().unwrap();
    let native = root.join("native");
    mkdir(&native);
    let initial_powers = unbound.staking().unwrap().authority_at(1).unwrap();
    let validators = native_keys
        .iter()
        .map(|k| json!({"seed_hex":hex::encode(k.to_bytes()),"power":initial_powers.iter().find(|p|p.consensus==k.verifying_key().to_bytes()).unwrap().power}))
        .collect::<Vec<_>>();
    let mut driver = signed::Driver::with_retained_timeout(&binary, &native, remaining(end));
    let initialized = driver.call(json!({"op":"init","chain_id":unbound.chain_id(),"app_state_hex":hex::encode(app),"app_hash_hex":hex::encode(unbound.state_hash()),"validators":validators}));
    drop(native_keys);
    let engine = native.join("engine-genesis.json");
    let blocks = native.join("blocks");
    let genesis = Arc::new(
        ApplicationGenesis::load_authority_continuity_component(
            &helper,
            &engine,
            &blocks,
            id(&initialized["genesis_sha256"]),
            unbound.context().config,
            artifacts,
            &fixture.trust,
        )
        .unwrap(),
    );
    assert_eq!(genesis.ledger().genesis_hash(), unbound.genesis_hash());
    let writers = identities
        .into_iter()
        .enumerate()
        .map(|(i, identity)| {
            DurableWriter::create_nam(
                writer_config(&financial, i),
                identity,
                genesis.ledger().clone(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let mut replay = None;
    for height in 1..=INITIAL_HEIGHT {
        let checked = block(
            &mut driver,
            &genesis,
            &helper,
            &native,
            &writers,
            replay,
            &[],
            end,
        );
        assert_eq!(checked.ledger().height(), height);
        if matches!(height, 1 | 5 | 10) {
            retain(&root.join(format!("basic-gate-h{height}.json")), &serde_json::to_vec(&json!({"height":height,"state":hex::encode(checked.ledger().state_hash()),"native_tip":hex::encode(checked.native_tip()),"epoch_blocks":5,"block_interval_ms":12000})).unwrap());
            eprintln!("S02_OWNING basic_gate_height={height} PASS");
        }
        replay = Some(checked);
    }
    let initial_replay = replay.unwrap();
    let pages = root.join("public-pages");
    let paths = HistoryPaths {
        helper: &helper,
        engine_genesis: &engine,
        blocks: &blocks,
        pages: &pages,
    };
    let (mut wallet, mut view) = pndr_import_history::create_fresh_local_network_until(
        &root.join("wallet"),
        &root.join("keyring"),
        seed,
        &genesis,
        &paths,
        INITIAL_HEIGHT,
        Arc::new(AtomicBool::new(false)),
        Instant::now() + remaining(end),
    )
    .unwrap();
    let setup_seconds = started.elapsed().as_secs_f64();
    let scan = Instant::now();
    let initial = capture(&mut wallet, &mut view);
    totals(&initial, NATIVE, "1000", "0", "1000");
    totals(&initial, TOKEN, "1400", "0", "1400");
    assert_eq!(initial.coverage.enumerated_notes, 130);
    assert_eq!(initial.coverage.spent_notes, 0);
    assert!(initial.coverage.local_enumeration_complete && initial.coverage.scan_coherent);
    assert!(!initial.coverage.restricted_included);
    let first = wallet.store.nam_notes(None, 128).unwrap();
    assert_eq!(first.len(), 128);
    let second = wallet
        .store
        .nam_notes(Some(first.last().unwrap().nullifier), 128)
        .unwrap();
    assert_eq!(second.len(), 2);
    assert!(
        wallet
            .store
            .nam_notes(Some(second.last().unwrap().nullifier), 128)
            .unwrap()
            .is_empty()
    );
    // This seam changes only the real encrypted range's byte budget; it neither
    // creates note facts nor bypasses the collector's genuine validation.
    super::pndr_import::with_test_note_page_bytes(8192, || {
        let short = wallet.store.nam_notes(None, 128).unwrap();
        assert!(!short.is_empty() && short.len() < 128);
        let short_result = capture(&mut wallet, &mut view);
        totals(&short_result, NATIVE, "1000", "0", "1000");
        totals(&short_result, TOKEN, "1400", "0", "1400");
        assert!(
            short_result == initial,
            "byte-limited pages changed the captured cut or totals"
        );
    });
    let scan_seconds = scan.elapsed().as_secs_f64();
    let cec = first
        .iter()
        .chain(&second)
        .find(|n| n.opening().unwrap().asset == NATIVE)
        .unwrap()
        .clone();
    let token = first
        .iter()
        .chain(&second)
        .find(|n| n.opening().unwrap().asset == TOKEN && n.opening().unwrap().amount == 1272)
        .unwrap()
        .clone();
    let inputs = [cec.clone(), token.clone()];
    let witnesses = inputs
        .iter()
        .map(|note| {
            SpendWitness::new(
                note.opening().unwrap(),
                secret.field(),
                view.nam_witness(note.position).unwrap(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let membership = view.nam_witness(cec.position).unwrap();
    let command = random();
    wallet
        .store
        .reserve_intent_with_extra(
            IntentData {
                id: command,
                snapshot: CursorData {
                    height: view.height(),
                    state_hash: view.state_hash(),
                },
                anchor: view.root(),
                inputs: vec![cec.nullifier],
                receiver: owner.bytes().to_vec(),
                sequence: 0,
                witnesses: vec![WitnessData {
                    position: membership.position,
                    siblings: membership.siblings.iter().map(|s| s.bytes()).collect(),
                }],
                selection_hash: view.selection_hash(),
            },
            32768,
            None,
        )
        .unwrap();
    wallet.refresh_view(&mut view).unwrap();
    let reserved = capture(&mut wallet, &mut view);
    // Full 1000 input, not the self-recipient payout5 or fee1.
    totals(&reserved, NATIVE, "1000", "1000", "0");
    totals(&reserved, TOKEN, "1400", "0", "1400");
    let outputs = [
        Opening::new(NATIVE, 5, owner).unwrap(),
        Opening::new(NATIVE, 994, owner).unwrap(),
        Opening::new(TOKEN, 7, owner).unwrap(),
        Opening::new(TOKEN, 1265, owner).unwrap(),
    ];
    let proof_inputs = json!({"input_nullifiers":inputs.iter().map(|n|hex::encode(n.nullifier)).collect::<Vec<_>>(),"input_commitments":inputs.iter().map(|n|hex::encode(n.commitment)).collect::<Vec<_>>(),"anchor":hex::encode(view.root()),"output_commitments":outputs.iter().map(|o|hex::encode(o.commitment().unwrap().bytes())).collect::<Vec<_>>(),"fee":1,"command":hex::encode(command),"proof_jobs":1});
    retain(
        &root.join("proof-inputs.json"),
        &serde_json::to_vec_pretty(&proof_inputs).unwrap(),
    );
    for (i, output) in outputs.iter().enumerate() {
        retain(
            &root.join(format!("output-{i}.bin")),
            &output.encode().unwrap(),
        );
    }
    remaining(end);
    let proving = Instant::now();
    let raw = fixture
        .prover
        .build(
            initial_replay.ledger().descriptor().nam_context(),
            TransferKind::Payment,
            witnesses,
            &outputs,
            1,
        )
        .unwrap();
    let proof_seconds = proving.elapsed().as_secs_f64();
    retain(&root.join("transfer.bin"), &raw);
    let candidate = Candidate::decode(&raw).unwrap();
    let tx = candidate.identity().unwrap();
    let entry = financial::certified_entry(&writers, &raw);
    let payment_replay = block(
        &mut driver,
        &genesis,
        &helper,
        &native,
        &writers,
        Some(initial_replay),
        &[entry],
        end,
    );
    let payment_state = payment_replay.ledger().state_hash();
    let final_replay = block(
        &mut driver,
        &genesis,
        &helper,
        &native,
        &writers,
        Some(payment_replay),
        &[],
        end,
    );
    view = pndr_import_history::advance_until(
        &mut wallet,
        &genesis,
        &paths,
        PAYMENT_HEIGHT,
        Instant::now() + remaining(end),
    )
    .unwrap();
    let (height, _) = view.applied(&tx).unwrap().unwrap();
    assert_eq!(height, PAYMENT_HEIGHT);
    let selected = wallet.store.payment_position(&tx).unwrap().unwrap();
    let row = view.payment(selected.global_index).unwrap();
    for (index, opening) in outputs.iter().enumerate() {
        let note = NamNoteData {
            origin: tx,
            output_index: index as u16,
            nullifier: opening.nullifier(secret.field()).unwrap().bytes(),
            commitment: opening.commitment().unwrap().bytes(),
            opening: opening.encode().unwrap().to_vec(),
            internal: index % 2 == 1,
            position: row.first_position + index as u64,
        };
        let association = ImportAssociation {
            network: view.context().network,
            genesis: view.genesis_hash(),
            profile: view.context().profile,
            tid: tx,
            output_index: index as u16,
            commitment: note.commitment,
            nullifier: note.nullifier,
            position: note.position,
            accepted_height: height,
            accepted_state: view.state_hash_at(height).unwrap(),
        };
        let mut batch = wallet.store.batch();
        wallet
            .store
            .nam_append_owned_note(&mut batch, &note, &association)
            .unwrap();
        wallet.store.commit(batch).unwrap();
    }
    wallet.refresh_view(&mut view).unwrap();
    assert_eq!(view.spend(&cec.nullifier).unwrap(), Some(tx));
    assert_eq!(view.spend(&token.nullifier).unwrap(), Some(tx));
    assert_eq!(
        wallet
            .store
            .lock_data(&cec.nullifier)
            .unwrap()
            .unwrap()
            .original,
        command
    );
    let final_result = capture(&mut wallet, &mut view);
    totals(&final_result, NATIVE, "999", "0", "999");
    totals(&final_result, TOKEN, "1400", "0", "1400");
    assert_eq!(final_result.coverage.enumerated_notes, 134);
    assert_eq!(final_result.coverage.spent_notes, 2);
    assert_eq!(view.state_hash(), payment_state);
    assert_eq!(final_replay.ledger().height(), SIGNED_HEADERS);
    // Native module builds fresh protected method-custody/session DATA and
    // feeds this actual production capture through its real completion gate.
    let expected_wallet = wallet
        .store
        .joint_head()
        .unwrap()
        .wallet_identity()
        .unwrap();
    let context = genesis.ledger().context();
    // Independent expectations come from the fixture producer channel and
    // prospectively selected genesis, before the native consumer opens its pin.
    let producer: Value = serde_json::from_slice(
        &fs::read(root.join("driver-decisions/0012-response.json")).unwrap(),
    )
    .unwrap();
    let producer_request: Value =
        serde_json::from_slice(&fs::read(root.join("driver-decisions/0012-request.json")).unwrap())
            .unwrap();
    assert_eq!(producer_request["height"], SIGNED_HEADERS);
    assert_eq!(producer_request["time_seconds"], 232);
    assert_eq!(producer_request["time_nanos"], 123);
    assert_eq!(id(&producer_request["header_app_hash_hex"]), payment_state);
    let pin_bytes = serde_json::to_vec(&json!({"schema":"cec-s07-independent-header-pin-v1",
        "chain_id":unbound.chain_id(),"engine_genesis_sha256":initialized["genesis_sha256"],
        "cec_genesis_hash":hex::encode(unbound.genesis_hash()),"descriptor":hex::encode(fixture.trust.descriptor),
        "config_hash":hex::encode(unbound.context().config),"local_profile":hex::encode(cec_ledger::staking::authority_continuity_profile()),
        "header_height":SIGNED_HEADERS,"header_hash":producer["block_hash_hex"]})).unwrap();
    retain(&root.join("independent-header-pin.json"), &pin_bytes);
    crate::native_balances::verify_owning_publication(
        final_result.clone(),
        expected_wallet,
        crate::wallet_accounts::AccountContext {
            network: context.network,
            configuration: context.config,
            profile: context.profile,
            genesis: genesis.ledger().genesis_hash(),
        },
        &root,
        crate::native_balances::NativePublicationTrust {
            genesis: genesis.clone(),
            helper: &helper,
            engine: &engine,
            blocks: &blocks,
            pin_bytes: &pin_bytes,
            evaluated_at: cec_core::block_context::ConsensusTime {
                seconds: 233,
                nanos: 123,
            },
            deadline: Instant::now() + remaining(end),
        },
    );
    // A real encrypted row whose opening is owned but whose append association
    // falsely points at a genesis position must refuse the composed collector.
    let forged = Opening::new(TOKEN, 1, owner).unwrap();
    let forged_note = NamNoteData {
        origin: view.genesis_hash(),
        output_index: 0,
        nullifier: forged.nullifier(secret.field()).unwrap().bytes(),
        commitment: forged.commitment().unwrap().bytes(),
        opening: forged.encode().unwrap().to_vec(),
        internal: false,
        position: 0,
    };
    let forged_association = ImportAssociation {
        network: view.context().network,
        genesis: view.genesis_hash(),
        profile: view.context().profile,
        tid: view.genesis_hash(),
        output_index: 0,
        commitment: forged_note.commitment,
        nullifier: forged_note.nullifier,
        position: 0,
        accepted_height: 0,
        accepted_state: genesis.ledger().state_hash(),
    };
    let mut note_key = b"p/nam-note/".to_vec();
    note_key.extend(forged_note.nullifier);
    let mut association_key = b"p/nam-note-association/".to_vec();
    association_key.extend(forged_note.nullifier);
    let mut batch = wallet.store.batch();
    batch.retained(note_key, &forged_note).unwrap();
    batch
        .retained(association_key, &forged_association)
        .unwrap();
    wallet.store.commit(batch).unwrap();
    wallet.refresh_view(&mut view).unwrap();
    let generation = wallet.store.generation();
    assert!(
        wallet.ordinary_balances(&mut view).is_err(),
        "invalid append association credited money"
    );
    assert_eq!(wallet.store.generation(), generation);
    assert_eq!(
        wallet
            .store
            .lock_data(&cec.nullifier)
            .unwrap()
            .unwrap()
            .original,
        command
    );
    driver.finish();
    retain(&root.join("result.json"),&serde_json::to_vec_pretty(&json!({"scope":"owning validation and native publication component only","initial_owned_notes":130,"retained_final_rows":135,"proof_jobs":1,"signed_headers":SIGNED_HEADERS,"profile":"B03 authority continuity;12seconds/five-block epochs","basic_gates":[1,5,10],"setup_seconds":setup_seconds,"scan_seconds":scan_seconds,"proof_seconds":proof_seconds,"total_seconds":started.elapsed().as_secs_f64(),"pagination":"128+2+empty and real byte-limited short nonterminal pages","invalid_association":"refused","retained_spent_lock":"preserved"})).unwrap());
}
