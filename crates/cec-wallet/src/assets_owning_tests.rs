//! Fresh S04 H0 read component: authenticated native genesis, encrypted owning
//! selection and the production collector. No history driver or monetary proof.
use crate::{
    asset_actions::{IssuerActionAdvice, inspect_issuer_request},
    assets::{AssetFacts, AssetMetadata, AssetPolicy, AssetReadSelection},
    pndr_import_history::{self, HistoryPaths},
    wallet_accounts::AccountContext,
};
use cec_abci::genesis::{ApplicationGenesis, EngineAppState};
use cec_core::Id;
use cec_crypto::NativeCrypto;
use cec_nam::{
    genesis,
    note::{FieldBytes, NATIVE},
    proof::{Artifacts, Prover},
    registry::GenesisConfig,
    supply,
};
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

#[path = "../../cec-abci/src/nam_fixtures.rs"]
mod f;

const HELPER_SHA256: &str = "339586ba735a69e781ff08882cded4779832d66cd61219497a4db27cc127418d";
const HELD: Id = [1; 32];
const UNHELD: Id = [2; 32];

fn random() -> Id {
    let mut value = [0; 32];
    OsRng.fill_bytes(&mut value);
    value
}
fn save(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}
fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}
fn hash(path: &Path) -> String {
    hex::encode(Sha256::digest(fs::read(path).unwrap()))
}
fn work_deadline(end: u64) -> Instant {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let remaining = end.checked_sub(now).expect("original S04 clock expired");
    assert!(
        remaining > 120 && remaining <= 900,
        "retain cleanup reserve"
    );
    Instant::now() + Duration::from_secs(remaining - 120)
}

fn engine_bytes(fixture: &f::Fixture) -> Vec<u8> {
    let ledger = fixture.ledger(&NativeCrypto::new());
    let state = EngineAppState {
        network_descriptor: fixture.descriptor.clone(),
        nam_genesis: fixture.genesis_bytes.clone(),
        config_hash: ledger.context().config,
    };
    // Existing source-owned NAM H0 grammar. No validator signs a duty and no
    // chain is started: these public keys merely bind the native genesis.
    let validators = (5..=8)
        .map(|n| {
            let key = SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes();
            json!({"address":hex::encode_upper(&Sha256::digest(key)[..20]),
                "pub_key":{"type":"tendermint/PubKeyEd25519","value":cec_api::encode(&key)},
                "power":"10","name":""})
        })
        .collect::<Vec<_>>();
    serde_json::to_vec(&json!({
        "genesis_time":"2026-01-01T00:00:00Z","chain_id":state.chain_id(),"initial_height":"1",
        "consensus_params":{"block":{"max_bytes":"33554432","max_gas":"-1"},
            "evidence":{"max_age_num_blocks":"100000","max_age_duration":"172800000000000","max_bytes":"1048576"},
            "validator":{"pub_key_types":["ed25519"]},"version":{"app":"0"},"abci":{"vote_extensions_enable_height":"0"}},
        "validators":validators,"app_hash":hex::encode(ledger.state_hash()),
        "app_state":serde_json::from_slice::<Value>(&state.encode().unwrap()).unwrap()
    })).unwrap()
}

fn build_fixture(
    owner: FieldBytes,
    network: Id,
    issuers: [Id; 2],
    artifacts: Arc<Artifacts>,
) -> f::Fixture {
    let key = SigningKey::from_bytes(&random()).verifying_key().to_bytes();
    let base = f::Fixture::new_with_artifacts(key, artifacts.clone());
    let state = base.genesis.allocations();
    let mut bootstrap = state.bootstrap().clone();
    bootstrap.network = network;
    let bootstrap = bootstrap.encode().unwrap();
    let mut tokens = state.tokens().to_vec();
    tokens
        .iter_mut()
        .find(|t| t.asset == HELD)
        .unwrap()
        .precision = 7;
    tokens.iter_mut().find(|t| t.asset == HELD).unwrap().issuer = issuers[0];
    tokens
        .iter_mut()
        .find(|t| t.asset == UNHELD)
        .unwrap()
        .issuer = issuers[1];
    let registry = supply::encode_registry(state.native(), &tokens).unwrap();
    let mut allocations = state.allocations().to_vec();
    for allocation in &mut allocations {
        if allocation.ordinal == 0 && matches!(allocation.asset, NATIVE | HELD) {
            allocation.owner = owner;
        }
    }
    let allocations = supply::encode_allocations(&allocations).unwrap();
    let original = base.ledger(&NativeCrypto::new());
    let policy = original.descriptor().resource_policy().clone();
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
    f::Fixture::complete(
        key,
        artifacts.clone(),
        Prover::new(artifacts).unwrap(),
        bytes,
        policy,
    )
}

#[test]
#[ignore = "fresh S04 case and original 900-second envelope; exact observer/test pins required"]
fn genuine_h0_assets_registry_ordinary_and_native_publication() {
    let root = PathBuf::from(std::env::var_os("CEC_S04_CASE_ROOT").unwrap());
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    assert_eq!(
        root.parent(),
        Some(source.join(".local/w11-w15/s04").as_path())
    );
    assert_eq!(root.canonicalize().unwrap(), root);
    let metadata = fs::symlink_metadata(&root).unwrap();
    assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
    let end: u64 = std::env::var("CEC_S04_CASE_DEADLINE")
        .unwrap()
        .parse()
        .unwrap();
    let deadline = work_deadline(end);
    let helper = PathBuf::from(std::env::var_os("CEC_S04_OBSERVER").unwrap());
    assert!(helper.is_absolute());
    // This happens before key/material derivation or genesis construction.
    cec_ledger::native_verifier::NativeExecutable::pin_controlled(
        &helper,
        Arc::new(AtomicBool::new(false)),
        deadline,
    )
    .expect("unchanged Original native observer compiled pin");
    assert_eq!(hash(&helper), HELPER_SHA256);
    let executable = std::env::current_exe().unwrap().canonicalize().unwrap();
    let selected_test = PathBuf::from(std::env::var_os("CEC_S04_FIXTURE").unwrap())
        .canonicalize()
        .unwrap();
    assert_eq!(
        executable, selected_test,
        "run the compiler-selected frozen test"
    );
    save(&root.join("owning-started.json"), &serde_json::to_vec_pretty(&json!({
        "scope":"fresh offline NAM H0 read component; no block/epoch driver",
        "helper":helper,"helper_sha256":HELPER_SHA256,
        "helper_build_lock":serde_json::from_slice::<Value>(include_bytes!("../../../artifacts/abci-observer-lock.json")).unwrap(),
        "test":executable,"test_sha256":hash(&executable),"original_deadline_unix":end,
        "wallet":root.join("owner/wallet"),"keyring":root.join("owner/keyring"),
        "public_pages":root.join("owner/public-pages"),"worker":null,
        "maximum_signed_headers":0,"maximum_genesis_owner_proofs":0,"maximum_transaction_proofs":0,
        "maximum_owned_rows":2,"proof_workers":0,"operational_factory":"reused unchanged S02 evidence; new attachment executed"
    })).unwrap());
    fs::File::open(&root).unwrap().sync_all().unwrap();

    let seed = Zeroizing::new(random());
    save(&root.join("owner-seed.bin"), seed.as_slice());
    let secret = crate::nam_spending_secret(&seed).unwrap();
    let owner = FieldBytes::from_field(cec_nam::note::owner(secret.field()).unwrap());
    let issuer_seeds = [Zeroizing::new(random()), Zeroizing::new(random())];
    let issuers = issuer_seeds
        .each_ref()
        .map(|s| SigningKey::from_bytes(s).verifying_key().to_bytes());
    for (i, issuer_seed) in issuer_seeds.iter().enumerate() {
        save(
            &root.join(format!("authority-{i}-seed.bin")),
            issuer_seed.as_slice(),
        );
    }
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let fixture = build_fixture(owner, random(), issuers, artifacts.clone());
    let engine = root.join("engine-genesis.json");
    let blocks = root.join("empty-history");
    mkdir(&blocks);
    save(&engine, &engine_bytes(&fixture));
    save(&root.join("descriptor.json"), &fixture.descriptor);
    save(&root.join("nam-genesis.bin"), &fixture.genesis_bytes);
    let initial = fixture.ledger(&NativeCrypto::new());
    save(&root.join("prospective-owner-inputs.json"), &serde_json::to_vec_pretty(&json!({
        "owner":hex::encode(owner.bytes()),"engine_sha256":hash(&engine),
        "descriptor_sha256":hash(&root.join("descriptor.json")),
        "nam_genesis_sha256":hash(&root.join("nam-genesis.bin")),
        "network":hex::encode(initial.context().network),"configuration":hex::encode(initial.context().config),
        "profile":hex::encode(initial.context().profile),"genesis":hex::encode(initial.genesis_hash()),
        "held_asset":hex::encode(HELD),"unheld_admitted_asset":hex::encode(UNHELD),
        "issuer_public":issuers.iter().map(hex::encode).collect::<Vec<_>>(),
        "authority_purposes":["issuer","admission"],
        "signed_headers":0,"genesis_owner_proofs":0,"transaction_proofs":0,"original_deadline_unix":end
    })).unwrap());
    let genesis = ApplicationGenesis::load_nam_with_cancel(
        &helper,
        &engine,
        Sha256::digest(fs::read(&engine).unwrap()).into(),
        initial.context().config,
        artifacts.clone(),
        &fixture.trust,
        Arc::new(AtomicBool::new(false)),
        work_deadline(end),
    )
    .unwrap();
    assert_eq!(genesis.ledger().height(), 0);
    let owning = root.join("owner");
    mkdir(&owning);
    let paths = HistoryPaths {
        helper: &helper,
        engine_genesis: &engine,
        blocks: &blocks,
        pages: &owning.join("public-pages"),
    };
    let (mut wallet, mut view) = pndr_import_history::create_fresh_local_network_until(
        &owning.join("wallet"),
        &owning.join("keyring"),
        seed,
        &genesis,
        &paths,
        0,
        Arc::new(AtomicBool::new(false)),
        work_deadline(end),
    )
    .unwrap();
    assert_eq!(view.height(), 0);
    assert!(wallet.nam_owner().unwrap() == owner);
    let registry = view.nam_registry().unwrap();
    let generation = wallet.store.generation();
    let selection_hash = view.selection_hash();
    let work = wallet.store.work();
    let metadata = serde_json::to_vec(wallet.store.metadata().unwrap()).unwrap();
    let request = |asset| crate::pndr_api::SupplyRequest::Burn {
        admission: crate::WalletAdmissionPolicy::NoExpiration,
        asset_hex: hex::encode(asset),
        amount: 1,
        fee: 0,
    };
    let selection = AssetReadSelection {
        followed: Vec::new(),
        detail: Some(HELD),
        issuer_request: Some(request(HELD)),
    };
    let started = Instant::now();
    let snapshot = wallet
        .assets(&mut view, Some(genesis.ledger()), &selection)
        .unwrap();
    assert_eq!(snapshot.balances.cut.verified_height, 0);
    assert_eq!(snapshot.balances.cut.private_generation, generation);
    assert_eq!(
        snapshot.nam_context,
        view.network_descriptor().nam_context().identity()
    );
    assert_eq!(snapshot.selection, selection);
    assert_eq!(
        snapshot.issuer_advice,
        Some(IssuerActionAdvice::RequiresIssuerKey)
    );
    assert_eq!(snapshot.balances.coverage.enumerated_notes, 2);
    assert_eq!(snapshot.balances.assets.len(), 2);
    for (asset, held, precision) in [(NATIVE, "1000", 0), (HELD, "700", 7)] {
        let row = snapshot
            .balances
            .assets
            .iter()
            .find(|row| row.asset == asset)
            .unwrap();
        assert_eq!(row.ordinary_held.to_string(), held);
        assert_eq!(row.available_at_cut.to_string(), held);
        assert_eq!(row.reserved_inputs.to_string(), "0");
        assert_eq!(row.precision, Some(precision));
    }
    // The source-owned registry facts and exact public codec are independently
    // compared below once, rather than a new registry traversal for each detail.
    let held_record = registry.tokens().get(&HELD).unwrap();
    assert!(registry.tokens().contains_key(&UNHELD));
    assert_eq!(snapshot.rows.len(), 2);
    assert_eq!(
        snapshot.rows.iter().map(|r| r.asset).collect::<Vec<_>>(),
        vec![NATIVE, HELD]
    );
    assert!(snapshot.rows.iter().all(|r| !r.followed && r.held));
    let held_row = snapshot.rows.iter().find(|row| row.asset == HELD).unwrap();
    assert_eq!(held_row.metadata, AssetMetadata::Unavailable);
    assert_eq!(snapshot.detail.as_ref(), Some(held_row));
    match &held_row.facts {
        AssetFacts::Token {
            precision,
            issuer,
            policy,
            lifetime_issued,
            burned,
            outstanding,
            authority_nonce,
            next_nonce,
        } => {
            assert_eq!(*precision, held_record.precision);
            assert_eq!(*issuer, held_record.issuer);
            assert_eq!(lifetime_issued.atomic().0, held_record.lifetime_issued);
            assert_eq!(burned.atomic().0, held_record.burned);
            assert_eq!(outstanding.atomic().0, held_record.outstanding().unwrap());
            assert_eq!(*authority_nonce, held_record.authority_nonce);
            assert_eq!(*next_nonce, Some(held_record.next_nonce().unwrap()));
            assert!(matches!(policy, AssetPolicy::LifetimeCap { cap, remaining }
                if cap.to_string() == "2000" && remaining.to_string() == "600"));
        }
        _ => panic!("held token must expose its genuine token record"),
    }
    match &snapshot.rows[0].facts {
        AssetFacts::Native {
            precision,
            genesis_issued,
            future_issued,
            burned,
            outstanding,
            eligible_rewards,
        } => {
            let native = registry.native();
            assert_eq!(*precision, native.precision);
            assert_eq!(genesis_issued.atomic().0, native.genesis_issued);
            assert_eq!(future_issued.atomic().0, native.future_issued);
            assert_eq!(burned.atomic().0, native.burned);
            assert_eq!(
                outstanding.atomic().0,
                native.genesis_issued + native.future_issued - native.burned
            );
            assert_eq!(*eligible_rewards, native.eligible_rewards);
        }
        _ => panic!("CEC must retain its own native representation"),
    }
    assert!(snapshot.valid());
    let wire = serde_json::to_value(&snapshot).unwrap();
    let rows = wire["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(snapshot.detail.is_some());
    assert_eq!(wallet.store.generation(), generation);
    assert_eq!(view.selection_hash(), selection_hash);
    assert_eq!(
        serde_json::to_vec(wallet.store.metadata().unwrap()).unwrap(),
        metadata
    );
    let after = wallet.store.work();
    assert_eq!(after.objects_written, work.objects_written);
    assert_eq!(after.ciphertext_written, work.ciphertext_written);
    assert_eq!(after.encryption_calls, work.encryption_calls);
    assert_eq!(after.syncs, work.syncs);
    let context = AccountContext {
        network: snapshot.balances.cut.network,
        configuration: snapshot.balances.cut.config,
        genesis: snapshot.balances.cut.genesis,
        profile: snapshot.balances.cut.profile,
    };
    crate::native_assets::verify_asset_publication_data(
        snapshot.clone(),
        snapshot.balances.wallet_id,
        context,
        &root,
    );
    assert_eq!(wallet.store.generation(), generation);
    eprintln!(
        "S04 H0 genuine assets acquisition {:?}; 2 owned rows; 0 headers/proofs",
        started.elapsed()
    );
    work_deadline(end);

    // Genuine foreign authenticated input is rejected by the collector before
    // any owner scan. This creates no second private wallet or native history.
    let foreign = build_fixture(owner, random(), issuers, artifacts).ledger(&NativeCrypto::new());
    assert!(
        wallet
            .assets(&mut view, Some(&foreign), &selection)
            .is_err()
    );
    assert_eq!(wallet.store.generation(), generation);

    // Provisioning is an explicit protected setup mutation, separate from the
    // read counters above. It both exercises actual key custody and invalidates
    // the old selection; no financial command, signature or proof is produced.
    assert_eq!(
        inspect_issuer_request(&mut wallet, &view, &request(HELD)).unwrap(),
        IssuerActionAdvice::RequiresIssuerKey
    );
    assert_eq!(
        wallet
            .provision_nam_authority(crate::NamAuthorityPurpose::Issuer, *issuer_seeds[0])
            .unwrap(),
        issuers[0]
    );
    assert_ne!(wallet.store.generation(), generation);
    assert!(wallet.assets(&mut view, None, &selection).is_err());
    wallet.refresh_view(&mut view).unwrap();
    assert!(
        wallet
            .store
            .nam_authority_present(crate::NamAuthorityPurpose::Issuer, issuers[0])
            .unwrap()
    );
    assert_eq!(
        inspect_issuer_request(&mut wallet, &view, &request(HELD)).unwrap(),
        IssuerActionAdvice::CanOpenExistingReview
    );
    let unavailable = crate::asset_actions::IssuerActionAdvice::Unsupported {
        reason: crate::asset_actions::IssuerUnsupportedReason::ProfileOrExactRequestNotAdmitted,
    };
    for bad in [
        crate::pndr_api::SupplyRequest::Burn {
            admission: crate::WalletAdmissionPolicy::NoExpiration,
            asset_hex: hex::encode(HELD),
            amount: 0,
            fee: 0,
        },
        crate::pndr_api::SupplyRequest::Burn {
            admission: crate::WalletAdmissionPolicy::ThroughHeight(1),
            asset_hex: hex::encode(HELD),
            amount: 1,
            fee: 0,
        },
        request([99; 32]),
    ] {
        assert_eq!(
            inspect_issuer_request(&mut wallet, &view, &bad).unwrap(),
            unavailable
        );
    }
    let provisioned_generation = wallet.store.generation();
    let provisioned_work = wallet.store.work();
    let qualified = wallet
        .assets(&mut view, Some(genesis.ledger()), &selection)
        .unwrap();
    assert_eq!(
        qualified.issuer_advice,
        Some(IssuerActionAdvice::CanOpenExistingReview)
    );
    assert_eq!(wallet.store.generation(), provisioned_generation);
    let after_qualified_read = wallet.store.work();
    assert_eq!(
        after_qualified_read.objects_written,
        provisioned_work.objects_written
    );
    assert_eq!(
        after_qualified_read.ciphertext_written,
        provisioned_work.ciphertext_written
    );
    assert_eq!(
        after_qualified_read.encryption_calls,
        provisioned_work.encryption_calls
    );
    assert_eq!(after_qualified_read.syncs, provisioned_work.syncs);
    assert_eq!(wallet.store.metadata().unwrap().intent_count, 0);
    assert_eq!(wallet.store.metadata().unwrap().operation_count, 0);
    assert_eq!(
        wallet
            .provision_nam_authority(crate::NamAuthorityPurpose::Admission, *issuer_seeds[1])
            .unwrap(),
        issuers[1]
    );
    wallet.refresh_view(&mut view).unwrap();
    assert_eq!(
        inspect_issuer_request(&mut wallet, &view, &request(UNHELD)).unwrap(),
        IssuerActionAdvice::RequiresIssuerKey
    );
    assert!(
        !wallet
            .store
            .nam_authority_present(crate::NamAuthorityPurpose::Issuer, issuers[1])
            .unwrap()
    );
    work_deadline(end);
    drop(wallet);
    eprintln!("S04 genuine H0 registry/owning/native attachment PASS; original case retained");
}
