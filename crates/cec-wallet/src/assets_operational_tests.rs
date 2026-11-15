//! One fresh authenticated signed read case; no monetary dispatch or transaction proof.
//! Reuses S02's B03 constructor and durable checkpoint/handover implementation.
use super::*;

const CASE: &str = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w11-w15/cec/.local/w11-w15/s04/assets-operational-case-02";
const B03_HELPER_SHA256: &str = "198acad0e0b1b7199603fc62bd160227e6f762944022b7c722127c2397dfdf98";

#[test]
#[ignore = "fresh S04 exact operational case; original 900-second clock, frozen pins and preflight required"]
fn genuine_signed_assets_native_factory_acquisition() {
    let root = PathBuf::from(std::env::var_os("CEC_S04_CASE_ROOT").unwrap());
    assert_eq!(root, Path::new(CASE));
    assert_eq!(root.canonicalize().unwrap(), root);
    let metadata = fs::symlink_metadata(&root).unwrap();
    assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
    let end: u64 = std::env::var("CEC_S04_CASE_DEADLINE")
        .unwrap()
        .parse()
        .unwrap();
    let helper = PathBuf::from(std::env::var_os("CEC_S04_B03_OBSERVER").unwrap());
    let binary = PathBuf::from(std::env::var_os("CEC_S04_DRIVER").unwrap());
    let binary_sha = std::env::var("CEC_S04_DRIVER_SHA256").unwrap();
    let executable = std::env::current_exe().unwrap().canonicalize().unwrap();
    let selected = PathBuf::from(std::env::var_os("CEC_S04_FIXTURE").unwrap())
        .canonicalize()
        .unwrap();
    assert_eq!(executable, selected);
    assert!(helper.is_absolute() && binary.is_absolute());
    // Match the compiled B03 profile pin before custody, keys or proof work.
    cec_ledger::native_verifier::NativeExecutable::pin_authority_continuity_controlled(
        &helper,
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
        Instant::now() + remaining(end),
    )
    .expect("exact B03 observer pin before effects");
    assert_eq!(hash(&helper), B03_HELPER_SHA256);
    assert_eq!(hash(&binary), binary_sha);
    let worker = PathBuf::from(std::env::var_os("CEC_S04_ARCHIVE_WORKER").unwrap());
    let worker_sha = std::env::var("CEC_S04_ARCHIVE_WORKER_SHA256").unwrap();
    assert_eq!(hash(&worker), worker_sha);
    retain(&root.join("owning-started.json"), &serde_json::to_vec_pretty(&json!({
        "scope":"fresh S04 signed B03 read-only public factory/acquire component",
        "helper":helper,"helper_sha256":B03_HELPER_SHA256,
        "helper_build_lock":serde_json::from_slice::<Value>(include_bytes!("../../../artifacts/abci-observer-b03-authority-continuity-lock.json")).unwrap(),
        "driver":binary,"driver_sha256":binary_sha,"test":executable,"test_sha256":hash(&executable),
        "archive_worker":worker,"archive_worker_sha256":worker_sha,
        "authority":root.join("custody/account"),"component_scope":root.join("component-scope"),
        "protected_worker":root.join("component-scope/protected-worker"),
        "block_interval_ms":12000,"epoch_blocks":5,"maximum_signed_headers":12,
        "maximum_genesis_owner_proofs":2,"maximum_transaction_proofs":0,"maximum_owned_rows":2,
        "proof_workers":1,"original_deadline_unix":end
    })).unwrap());
    fs::File::open(&root).unwrap().sync_all().unwrap();
    let custody_directory = root.join("custody");
    let vault = random();
    let slot = [1; 16];
    let credential = || Credential::Password {
        slot,
        password: b"S04 read-only disposable component",
    };
    let mut custody = ProtectedSetup::create(
        &custody_directory,
        vault,
        Protection::Password {
            slot,
            password: b"S04 read-only disposable component",
        },
        random(),
        random(),
        "S04 signed assets read-only owner",
    )
    .unwrap();
    custody.allocate_initial_catalog(credential()).unwrap();
    let owner = FieldBytes::new(custody.public_owner().unwrap()).unwrap();
    // Select and retain the actual token issuer before the genesis binding.
    // Its later protected setup is explicit, never a signing probe.
    let issuer_seed = Zeroizing::new(random());
    retain(&root.join("token-issuer-seed.bin"), issuer_seed.as_slice());
    let issuer = SigningKey::from_bytes(&issuer_seed)
        .verifying_key()
        .to_bytes();
    retain(&root.join("token-issuer-public.bin"), &issuer);
    let native_keys: [SigningKey; 4] = std::array::from_fn(|_| SigningKey::from_bytes(&random()));
    let financial = root.join("financial");
    mkdir(&financial);
    let identities = (0..4)
        .map(|i| ProvisionedIdentity::provision(&writer_config(&financial, i).identity).unwrap())
        .collect::<Vec<_>>();
    let public = std::array::from_fn(|i| identities[i].public_key());
    let artifacts = Arc::new(Artifacts::derive().unwrap());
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
        true,
        Some(issuer),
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
        2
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
    let binding = json!({"scope":"fresh offline B03 authority-continuity owning component;12-second blocks/five-block epochs;no live qualification", "genesis":hex::encode(unbound.genesis_hash()),"network":hex::encode(unbound.context().network),"configuration":hex::encode(unbound.context().config),"profile":hex::encode(unbound.context().profile),"descriptor_sha256":hash(&root.join("descriptor.json")),"nam_genesis_sha256":hash(&root.join("nam-genesis.bin")),"app_state_sha256":hash(&root.join("engine-app-state.bin")),"observer":helper,"observer_sha256":hash(&helper),"fixture":binary,"fixture_sha256":hash(&binary),"transfer_proofs":0,"genesis_owner_proofs":1,"maximum_signed_headers":12,"maximum_retained_note_rows":2,"initial_owned_notes":2,"original_deadline_unix":end});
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
            eprintln!("S04_OWNING basic_gate_height={height} PASS");
        }
        replay = Some(checked);
    }
    let initial_replay = replay.unwrap();
    let worker = PathBuf::from(std::env::var_os("CEC_S04_ARCHIVE_WORKER").unwrap());
    let worker_sha: Id = hex::decode(std::env::var("CEC_S04_ARCHIVE_WORKER_SHA256").unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let env = SetupEnvironment {
        genesis: genesis.clone(),
        history_helper: &helper,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: INITIAL_HEIGHT,
        archive_worker: ArchiveWorkerPin {
            path: worker,
            sha256: worker_sha,
        },
    };
    let context = AccountContext::from_setup(&env);
    let binding = AccountBinding {
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: random(),
            version: 1,
            genesis: context.genesis,
            configuration: context.configuration,
            profile: context.profile,
        },
        context,
    };
    let request = CreateWallet {
        command_id: random()[..16].try_into().unwrap(),
        directory: custody_directory.join("account"),
        transport: TransportMode::Off,
    };
    let status = custody
        .initialize(credential(), &binding, &request, &env)
        .unwrap();
    assert_eq!(status.verified_height, INITIAL_HEIGHT);
    // initialize closes its owning reader. A second authenticated entry opens
    // the same ciphertext/selection and executes the real NativePrefix restore.
    let reopened = custody
        .initialize(credential(), &binding, &request, &env)
        .unwrap();
    assert_eq!(status.wallet_id, reopened.wallet_id);
    assert_eq!(status.selected_head, reopened.selected_head);
    assert_eq!(status.private_generation, reopened.private_generation);
    assert_eq!(status.verified_height, reopened.verified_height);
    eprintln!("S04_KEYED_AUTHENTICATED_REOPEN_PASS height={INITIAL_HEIGHT}");
    let mut original = [0; 160];
    for (at, id) in [
        context.network,
        context.configuration,
        context.profile,
        context.genesis,
        status.wallet_id,
    ]
    .into_iter()
    .enumerate()
    {
        original[at * 32..(at + 1) * 32].copy_from_slice(&id);
    }
    let scope = cec_core::pndr_in_process::ComponentScope::create(
        &root.join("component-scope"),
        random(),
        original,
    )
    .unwrap();
    let mut foreign_original = original;
    foreign_original[0] ^= 1;
    assert!(
        crate::wallet_store::pndr_recovery::PinnedArchiveWorker::pin_protected_selected(
            &env.archive_worker.path,
            env.archive_worker.sha256,
            &request.directory,
            &crate::wallet_store::pndr_recovery::Original(foreign_original),
        )
        .is_err(),
        "a valid component marker cannot admit another original/context"
    );
    let selected = custody
        .enroll(credential(), &binding, &request, &env)
        .unwrap();
    assert_eq!(selected.original().unwrap().0, original);
    assert_eq!(selected.public_owner().unwrap(), owner.bytes());
    scope.check_current().unwrap();
    eprintln!("S04_PROTECTED_ENROLLED_OWNER_PASS");
    let pages = request.directory.join("public-pages");
    let (mut wallet, mut view) = pndr_import_history::reopen_with_identity(
        &request.directory.join("wallet"),
        &request.directory.join("keyring"),
        &genesis,
        &pages,
        selected.identity(),
    )
    .unwrap();
    assert!(wallet.nam_owner().unwrap() == owner);
    assert_eq!(view.height(), 10);
    assert_eq!(
        wallet
            .provision_nam_authority(crate::NamAuthorityPurpose::Issuer, *issuer_seed)
            .unwrap(),
        issuer
    );
    wallet.refresh_view(&mut view).unwrap();
    assert_eq!(
        view.nam_registry()
            .unwrap()
            .tokens()
            .get(&TOKEN)
            .unwrap()
            .issuer,
        issuer
    );
    assert!(
        wallet
            .store
            .nam_authority_present(crate::NamAuthorityPurpose::Issuer, issuer)
            .unwrap()
    );
    assert_eq!(wallet.store.metadata().unwrap().intent_count, 0);
    assert_eq!(wallet.store.metadata().unwrap().operation_count, 0);
    // The one successor authenticates the selected H10 application state; no
    // additional financial/private state transition is needed for that read.
    let successor = block(
        &mut driver,
        &genesis,
        &helper,
        &native,
        &writers,
        Some(initial_replay),
        &[],
        end,
    );
    assert_eq!(successor.ledger().height(), 11);
    assert_eq!(view.height(), 10);
    let producer: Value = serde_json::from_slice(
        &fs::read(root.join("driver-decisions/0011-response.json")).unwrap(),
    )
    .unwrap();
    let producer_request: Value =
        serde_json::from_slice(&fs::read(root.join("driver-decisions/0011-request.json")).unwrap())
            .unwrap();
    assert_eq!(producer_request["height"], 11);
    assert_eq!(producer_request["time_seconds"], 220);
    assert_eq!(producer_request["time_nanos"], 123);
    assert_eq!(
        id(&producer_request["header_app_hash_hex"]),
        view.state_hash()
    );
    let pin_bytes = serde_json::to_vec(&json!({"schema":"cec-s07-independent-header-pin-v1",
        "chain_id":unbound.chain_id(),"engine_genesis_sha256":initialized["genesis_sha256"],
        "cec_genesis_hash":hex::encode(unbound.genesis_hash()),"descriptor":hex::encode(fixture.trust.descriptor),
        "config_hash":hex::encode(unbound.context().config),"local_profile":hex::encode(cec_ledger::staking::authority_continuity_profile()),
        "header_height":11,"header_hash":producer["block_hash_hex"]})).unwrap();
    retain(&root.join("independent-header-pin.json"), &pin_bytes);
    let installed = random();
    let configuration = crate::native_network::NetworkConfiguration::new(
        vec![crate::native_network::InstalledNetwork {
            id: installed,
            label: "S04 signed offline component".into(),
            context,
            kind: crate::native_network::NetworkKind::Mainnet,
            enabled: true,
            release_qualified: true,
        }],
        crate::native_network::ReleaseDefault::Production { mainnet: installed },
    )
    .unwrap();
    let mut network =
        crate::native_network::NativeNetwork::open(&mut custody, credential(), configuration)
            .unwrap();
    let account = crate::native_network::AccountRoute::authenticate(&custody, &binding).unwrap();
    drop(custody);
    let (mut native_wallet, session) = crate::native_session::NativeWallet::open(
        &custody_directory,
        vault,
        credential(),
        &binding,
        &request,
        &env,
    )
    .unwrap();
    network.attach_native(&native_wallet, &session).unwrap();
    let acquired = crate::native_assets::verify_connected_asset_publication(
        &mut native_wallet,
        &session,
        &account,
        &network,
        &mut wallet,
        &mut view,
        &root,
        crate::native_balances::NativePublicationTrust {
            genesis: genesis.clone(),
            helper: &helper,
            engine: &engine,
            blocks: &blocks,
            pin_bytes: &pin_bytes,
            evaluated_at: cec_core::block_context::ConsensusTime {
                seconds: 221,
                nanos: 123,
            },
            deadline: Instant::now() + remaining(end),
        },
    );
    totals(&acquired.balances, NATIVE, "1000", "0", "1000");
    totals(&acquired.balances, TOKEN, "1400", "0", "1400");
    assert_eq!(acquired.balances.coverage.enumerated_notes, 2);
    assert_eq!(acquired.balances.cut.verified_height, 10);
    assert_eq!(
        acquired.issuer_advice,
        Some(crate::asset_actions::IssuerActionAdvice::CanOpenExistingReview)
    );
    assert_eq!(
        acquired
            .rows
            .iter()
            .map(|row| row.asset)
            .collect::<Vec<_>>(),
        vec![NATIVE, TOKEN]
    );
    assert_eq!(view.height(), 10);
    assert_eq!(wallet.store.metadata().unwrap().intent_count, 0);
    assert_eq!(wallet.store.metadata().unwrap().operation_count, 0);
    scope.check_current().unwrap();
    driver.finish();
    remaining(end);
    retain(
        &root.join("operational-read-result.json"),
        &serde_json::to_vec_pretty(&json!({
            "scope":"fresh signed B03 native asset factory/acquire read only",
            "selected_height":10,"independent_successor_height":11,"signed_headers":11,
            "genesis_owner_proofs":1,"transaction_proofs":0,"owned_notes":2,
            "intent_count":0,"operation_count":0,"original_deadline_unix":end
        }))
        .unwrap(),
    );
}
