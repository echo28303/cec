//! Ordinary protected NativeWallet caller with a fresh S28 original and real
//! independently enrolled provider stores. The fixture never starts a financial
//! API server. Its separate disposal hook removes one actual recipient copy.
use super::*;
use cec_wallet::{
    native_protection::{
        NativeProtectionDisplay, NativeProtectionProgress, NativeProtectionQuery,
        ProtectionCopyState, ProtectionNotice, ProtectionRepair, ProtectionRepairOutcome,
        ProtectionStatus,
    },
    pndr_owner_runtime::ServiceSettings,
    runtime_client::{OriginalCommandRoute, RuntimeClient},
    s03_financial_fixture::W21StagedProtection,
};

pub(super) const ALTERNATE_VIEW: Id = [0x34; 32];

pub(super) fn public_engine_genesis_path(selection: &Path, selected: &Value) -> PathBuf {
    let path = PathBuf::from(selected["public_engine_genesis"].as_str().unwrap());
    let evidence = selection.parent().unwrap();
    assert_eq!(evidence.canonicalize().unwrap(), evidence);
    let expected = evidence
        .join(format!(
            "{}-public-inputs",
            selection.file_stem().unwrap().to_str().unwrap()
        ))
        .join("engine-genesis.json");
    assert_eq!(path, expected);
    assert!(!path.starts_with("/dev"));
    assert!(!path.parent().unwrap().exists());
    path
}

pub(super) fn retain_public_engine_genesis(chain: &mut Chain, path: PathBuf) {
    use std::os::unix::fs::PermissionsExt;

    // The archive verifier never mounts a public dependency under /dev.
    // Keep the original signer and provider state in their exact roots.
    let bytes = fs::read(&chain.engine).unwrap();
    assert_eq!(
        <Id>::from(Sha256::digest(&bytes)),
        chain.genesis.engine_sha256()
    );
    mkdir(path.parent().unwrap());
    put(&path, &bytes);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    chain.engine = path;
}

pub(super) fn validate_root() {
    assert_eq!(root(), Fixture::W21ProtectionRepair.root());
    assert_eq!(
        root().parent().unwrap().canonicalize().unwrap(),
        Path::new("/dev/shm")
    );
    mkdir(root());
    for name in ["w", "runtime-captures", "protected-worker"] {
        mkdir(&root().join(name));
    }
}

fn collect(
    owner: &Owner,
    query: &mut NativeProtectionQuery<'_>,
    mut progress: NativeProtectionProgress,
    deadline: Instant,
) -> Box<NativeProtectionDisplay> {
    loop {
        match progress {
            NativeProtectionProgress::Complete(display) => return display,
            NativeProtectionProgress::Pending => {
                assert!(
                    Instant::now() < deadline,
                    "native protection observation exceeded deadline"
                );
                std::thread::sleep(Duration::from_millis(25));
                progress = owner
                    .network
                    .collect_original_protection(
                        &owner.wallet,
                        &owner.session,
                        &owner.account,
                        query,
                    )
                    .unwrap();
            }
        }
    }
}

pub(super) fn observe<'a>(
    owner: &Owner,
    client: &'a RuntimeClient,
    route: &'a OriginalCommandRoute,
    deadline: Instant,
) -> (NativeProtectionQuery<'a>, Box<NativeProtectionDisplay>) {
    let mut query = owner
        .network
        .begin_original_protection(&owner.wallet, &owner.session, &owner.account, client, route)
        .unwrap();
    let started = owner
        .network
        .start_original_protection_observation(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &mut query,
        )
        .unwrap();
    let display = collect(owner, &mut query, started, deadline);
    (query, display)
}

fn record(name: &str, display: &NativeProtectionDisplay) {
    put(
        &root().join(name),
        &serde_json::to_vec_pretty(display).unwrap(),
    );
    assert_eq!(display.coverage.enumerated_obligations, 1);
    assert!(!display.coverage.complete);
}

pub(super) fn run(
    chain: &mut Chain,
    owner: &mut Owner,
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    required_until: u64,
    stage_only: Option<&Path>,
) {
    let deadline = Instant::now() + Duration::from_secs(900);
    // This selected NAM fixture has no staking and no epochs. Finish its
    // independent empty successor and sign no further blocks or candidates.
    let replay = VerifiedReplay::replay(
        &chain.genesis,
        env.history_helper,
        &chain.engine,
        &chain.blocks,
        2,
    )
    .unwrap();
    let successor = sign_block(chain, replay.ledger().state_hash(), &[]);
    save_pin(chain, 3, &successor);
    chain.driver.finish();
    trust(owner, env, 3, cec_abci::client_trust::GuardMode::Create);

    let mut settings = owner
        .wallet
        .fixture_service_settings(
            &owner.session,
            fixture(),
            Role::Payer,
            workers,
            required_until,
        )
        .unwrap();
    settings.writer_context = owner
        .wallet
        .fixture_retain_runtime_writer(&owner.session, fixture(), Role::Payer)
        .unwrap();
    // Normal Start establishes the prospective local transport pin. The
    // owning store refuses to retrofit this pin once any intent exists.
    let config = runtime_config_with_settings(owner, env, workers, None, Role::Payer, &settings);
    let socket = config.socket.clone();
    owner
        .wallet
        .start(&owner.session, config, deadline)
        .unwrap();
    let startup = owner.wallet.lock().unwrap().unwrap();
    assert_eq!(startup.proof_jobs_started, 0);
    assert_eq!(startup.network_jobs_started, 0);
    assert_eq!(startup.unfinished_workers, 0);
    assert!(!socket.exists());
    *owner = open_retained_owner(env);
    trust(owner, env, 3, cec_abci::client_trust::GuardMode::Open);
    let writer = owner
        .wallet
        .fixture_retain_runtime_writer(&owner.session, fixture(), Role::Payer)
        .unwrap();
    assert_eq!(writer.path, settings.writer_context.path);
    assert_eq!(writer.sha256_hex, settings.writer_context.sha256_hex);
    eprintln!("W21_S04_FIXTURE_STAGE stage=PROSPECTIVE_TRANSPORT_PIN proof=0 network_jobs=0");

    let original: [u8; 16] = random()[..16].try_into().unwrap();
    let staged = owner
        .wallet
        .fixture_stage_w21_protection(
            &owner.session,
            &owner.request,
            env,
            &settings,
            workers,
            original,
            deadline,
        )
        .unwrap();
    eprintln!("W21_S04_ORIGINAL_STAGED proof=1 monetary_submissions=0 signed_history_tip=3");
    if let Some(selection) = stage_only {
        stage_s17(selection, owner, env, workers, &settings, &staged, deadline);
        return;
    }
    inspect_repair(owner, env, workers, &settings, staged, deadline, false);
}

pub(super) fn s17_password(selection: &Path) -> Vec<u8> {
    use std::os::unix::fs::MetadataExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(selection.with_file_name("disposable-factor"))
        .unwrap();
    let mode = file.metadata().unwrap();
    assert!(mode.is_file() && mode.nlink() == 1 && mode.mode() & 0o077 == 0);
    assert_eq!(mode.uid(), unsafe { libc::geteuid() });
    let data = std::io::read_to_string(std::io::Read::take(file, 65)).unwrap();
    assert_eq!(data.len(), 64);
    assert!(data.bytes().all(|byte| byte.is_ascii_hexdigit()));
    data.into_bytes()
}

fn stage_s17(
    selection: &Path,
    owner: &mut Owner,
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    settings: &ServiceSettings,
    staged: &W21StagedProtection,
    deadline: Instant,
) {
    let config = runtime_config_with_settings(owner, env, workers, None, Role::Payer, settings);
    let socket = config.socket.clone();
    let state = owner.request.directory.join("s04-native-client");
    let runtime = root().join("s17-observation-runtime.json");
    put(&runtime, &serde_json::to_vec(&config).unwrap());
    mkdir(&state);
    owner
        .wallet
        .start(&owner.session, config, deadline)
        .unwrap();
    let client = Arc::new(
        owner
            .wallet
            .runtime_client(&owner.session, &socket, &state)
            .unwrap(),
    );
    let original = owner
        .wallet
        .fixture_bind_w21_protection_route(
            &owner.session,
            &owner.network,
            &owner.account,
            &client,
            staged,
        )
        .unwrap();
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    let stopped = owner.wallet.lock().unwrap().unwrap();
    assert_eq!(
        (
            stopped.proof_jobs_started,
            stopped.network_jobs_started,
            stopped.unfinished_workers
        ),
        (0, 0, 0)
    );
    assert!(stopped.terminal_error.is_none());
    assert!(!socket.exists());

    let path = selection.with_file_name("desktop-selection.json");
    let authorization = root().join("local-authorization.json");
    let anchor = root().join("native/independent-pin-3.json");
    let funded_until =
        cec_core::pndr_s28_grant::verify_s28_endpoint_files(&root().join("p/c.sock"))
            .unwrap()
            .max_funded_until;
    assert!(settings.required_until < funded_until && now() < funded_until);
    put(
        &path,
        &serde_json::to_vec_pretty(&json!({
            "schema": "cec-wallet-gui-s17-protection-desktop-v1",
            "root": root(),
            "owner_opening": pin(&root().join("owner-p.json")),
            "runtime": pin(&runtime),
            "authorization": pin(&authorization),
            "engine_genesis": pin(env.engine_genesis),
            "observer": pin(env.history_helper),
            "independent_pin": pin(&anchor),
            "archive": workers.archive,
            "original": pin(&root().join("s04-fixture-original-intent")),
            "funded_until": funded_until,
        }))
        .unwrap(),
    );
    put(
        &selection.with_file_name("setup-result.json"),
        &serde_json::to_vec_pretty(&json!({
            "fixture_original_command_id": original.local_request_id(),
            "fixture_original_request_sha256": original.request_sha256_hex(),
            "staged_financial_state_sha256": hex::encode(staged.financial_state),
            "one_test_proof": true,
            "initial_provider_protection_established": true,
            "monetary_submissions": 0,
            "repair_operations": 0,
            "signed_public_tip": 3,
            "protected_owner_cut": 2,
        }))
        .unwrap(),
    );
}

pub(super) fn serve_s17(workers: &Workers) {
    assert!(!root().join("s04-copy-repair").exists());
    assert!(!root().join("s04-copy-lost").exists());
    let authority =
        cec_core::pndr_s28_grant::verify_s28_endpoint_files(&root().join("p/c.sock")).unwrap();
    assert!(
        now() < authority.max_funded_until,
        "selected S28 service term elapsed"
    );
    let services = Services::resume_fixture(
        fixture(),
        workers,
        &workers.coordinator,
        Instant::now() + Duration::from_secs(120),
    )
    .unwrap();
    let clock = WallClock::start();
    println!("S17_PROTECTION_SERVICES_READY");
    std::io::stdout().flush().unwrap();
    let mut end = [0];
    assert_eq!(
        std::io::Read::read(&mut std::io::stdin().lock(), &mut end).unwrap(),
        0
    );
    services.stop().unwrap();
    drop(clock);
    assert!(
        ["p", "q", "r"]
            .iter()
            .all(|role| !root().join(role).join("c.sock").exists())
    );
    println!("S17_PROTECTION_SERVICES_JOINED");
}

pub(super) fn audit_s17(
    selection: &Path,
    selected: &Value,
    workers: &Workers,
    helper: &Path,
    after: bool,
) {
    let protocol: Value = serde_json::from_slice(
        &fs::read(selection.with_file_name("desktop-selection.json")).unwrap(),
    )
    .unwrap();
    let authorization = fs::read(root().join("local-authorization.json")).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&authorization)),
        protocol["authorization"]["sha256_hex"]
    );
    let manifest: Value = serde_json::from_slice(&authorization).unwrap();
    let id = |key: &str| -> Id {
        hex::decode(manifest[key].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let engine = PathBuf::from(selected["public_engine_genesis"].as_str().unwrap());
    assert_eq!(
        hex::encode(sha(&engine)),
        protocol["engine_genesis"]["sha256_hex"]
    );
    let blocks = root().join("native/blocks");
    let profile = cec_abci::cli::NamProfileFiles::load(&root().join("profile")).unwrap();
    let genesis = Arc::new(
        ApplicationGenesis::load_nam_local(
            helper,
            &engine,
            id("engine_genesis_sha256_hex"),
            id("config_hash_hex"),
            profile.artifacts(),
            profile.trust(),
            &authorization,
        )
        .unwrap(),
    );
    let env = SetupEnvironment {
        genesis,
        history_helper: helper,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: 2,
        archive_worker: ArchiveWorkerPin {
            path: workers.archive.path.clone(),
            sha256: hex::decode(&workers.archive.sha256_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        },
    };
    let mut owner = open_retained_owner(&env);
    let guard = cec_abci::client_trust::GuardMode::Open;
    trust(&owner, &env, 3, guard);
    let intent = sha(&root().join("s04-fixture-original-intent"));
    assert_eq!(hex::encode(intent), protocol["original"]["sha256_hex"]);
    let staged = owner
        .wallet
        .fixture_load_w21_protected_original(&owner.session, intent)
        .unwrap();
    let keyring = owner.request.directory.join("keyring/current-head");
    let financial = json!({
        "protected_original_sha256": hex::encode(intent),
        "guarded_financial_state_sha256": hex::encode(staged.financial_state),
        "original_financial_command_sha256": hex::encode(Sha256::digest(staged.command)),
        "current_head_sha256": hex::encode(sha(&keyring)),
        "one_retained_proved_original": true,
        "one_retained_lock": true,
        "no_submission_receipt": true,
    });
    if !after {
        put(
            &selection.with_file_name("audit-before.json"),
            &serde_json::to_vec_pretty(&financial).unwrap(),
        );
        owner.wallet.close().unwrap();
        return;
    }
    let before: Value =
        serde_json::from_slice(&fs::read(selection.with_file_name("audit-before.json")).unwrap())
            .unwrap();
    assert_eq!(financial, before);
    let runtime = root().join("s17-observation-runtime.json");
    assert_eq!(
        hex::encode(sha(&runtime)),
        protocol["runtime"]["sha256_hex"]
    );
    let runtime: cec_wallet::pndr_owner_runtime::OwnerRuntimeConfig =
        serde_json::from_slice(&fs::read(runtime).unwrap()).unwrap();
    let socket = runtime.socket.clone();
    let deadline = Instant::now() + Duration::from_secs(120);
    owner
        .wallet
        .start(&owner.session, runtime, deadline)
        .unwrap();
    let state = owner.request.directory.join("s04-native-client");
    let client = Arc::new(
        owner
            .wallet
            .runtime_client(&owner.session, &socket, &state)
            .unwrap(),
    );
    let setup: Value =
        serde_json::from_slice(&fs::read(selection.with_file_name("setup-result.json")).unwrap())
            .unwrap();
    let original = owner
        .network
        .open_original_with_client(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            setup["fixture_original_command_id"].as_str().unwrap(),
        )
        .unwrap();
    assert_eq!(
        original.request_sha256_hex(),
        setup["fixture_original_request_sha256"]
    );
    let (_, display) = observe(&owner, &client, &original, deadline);
    assert!(display.observation.initial_protection_verified);
    assert_eq!(display.observation.checked_public_height, Some(2));
    assert_eq!(display.coverage.enumerated_obligations, 1);
    assert!(!display.coverage.complete);
    let observation_jobs = match display.observation.status {
        ProtectionStatus::Protected => 1,
        ProtectionStatus::NeedsAttention
            if display.observation.reason
                == cec_wallet::native_protection::ProtectionReason::SelectedAssuranceTermElapsed => 0,
        _ => panic!("expected either verified copies or authenticated elapsed assurance"),
    };
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    let stopped = owner.wallet.lock().unwrap().unwrap();
    assert_eq!(
        (
            stopped.proof_jobs_started,
            stopped.network_jobs_started,
            stopped.unfinished_workers
        ),
        (0, observation_jobs, 0)
    );
    assert!(stopped.terminal_error.is_none() && !socket.exists());
    assert_eq!(hex::encode(sha(&keyring)), financial["current_head_sha256"]);
    owner.wallet.close().unwrap();
    put(
        &selection.with_file_name("audit-after.json"),
        &serde_json::to_vec_pretty(&json!({
            "same_financial_evidence": financial,
            "independent_native_display": display,
            "zero_actor_financial_dispatches_and_proofs": true,
            "provider_observation_jobs": observation_jobs,
            "actor_socket_removed": true,
        }))
        .unwrap(),
    );
}

pub(super) fn resume_v6(selection: &Path, selected: &Value, workers: &Workers, helper: &Path) {
    assert_eq!(selected["schema"], "cec-w21-w27-s04-resume-v6-v1");
    assert_eq!(root(), Fixture::W21ProtectionRepair.root());
    let evidence = selection.parent().unwrap();
    assert_eq!(evidence.canonicalize().unwrap(), evidence);
    let read = |path: &Path| serde_json::from_slice::<Value>(&fs::read(path).unwrap()).unwrap();
    let prior_path = evidence.join("fixture-selection-v6.json");
    assert_eq!(
        hex::encode(sha(&prior_path)),
        selected["prior_selection_sha256_hex"]
    );
    let prior = read(&prior_path);
    assert_eq!(prior["schema"], "cec-w21-w27-s04-fixture-selection-v6");
    for key in [
        "fixture",
        "workers",
        "history_helper",
        "signed_fixture",
        "public_engine_genesis",
    ] {
        assert_eq!(prior[key], selected[key]);
    }
    assert_eq!(
        read(&evidence.join("fixture-result-v6.json"))["exit_code"],
        101
    );
    let pinned_path = evidence.join("fixture-stopped-v6-pre-resume-pins.json");
    assert_eq!(
        hex::encode(sha(&pinned_path)),
        selected["stopped_pins_sha256_hex"]
    );
    let pins = read(&pinned_path);
    let names = [
        "provider-setup-plan",
        "clock",
        "s04-fixture-original-intent",
        "local-authorization.json",
        "custody/p/account/keyring/current-head",
    ];
    assert_eq!(pins.as_object().unwrap().len(), names.len());
    for name in names {
        let path = root().join(name);
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.len(), pins[name]["size"].as_u64().unwrap());
        assert_eq!(hex::encode(sha(&path)), pins[name]["sha256"]);
    }
    for role in ["p", "q", "r"] {
        assert!(!root().join(role).join("c.sock").exists());
    }
    for name in [
        "s04-before.json",
        "s04-copy-repair",
        "clock-next",
        "custody/p/account/actor.sock",
    ] {
        assert!(!root().join(name).exists());
    }
    let id = |value: &Value| -> Id {
        hex::decode(value.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let original_digest = id(&pins["s04-fixture-original-intent"]["sha256"]);
    let authorization = fs::read(root().join("local-authorization.json")).unwrap();
    let manifest: Value = serde_json::from_slice(&authorization).unwrap();
    let engine = PathBuf::from(prior["public_engine_genesis"].as_str().unwrap());
    assert_eq!(
        engine,
        evidence.join("fixture-selection-v6-public-inputs/engine-genesis.json")
    );
    let blocks = root().join("native/blocks");
    let profile = cec_abci::cli::NamProfileFiles::load(&root().join("profile")).unwrap();
    let genesis = Arc::new(
        ApplicationGenesis::load_nam_local(
            helper,
            &engine,
            id(&manifest["engine_genesis_sha256_hex"]),
            id(&manifest["config_hash_hex"]),
            profile.artifacts(),
            profile.trust(),
            &authorization,
        )
        .unwrap(),
    );
    let env = SetupEnvironment {
        genesis,
        history_helper: helper,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: 2,
        archive_worker: ArchiveWorkerPin {
            path: workers.archive.path.clone(),
            sha256: hex::decode(&workers.archive.sha256_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        },
    };
    let origin_bytes = fs::read(root().join("funding-origin")).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&origin_bytes)),
        selected["funding_origin_sha256_hex"]
    );
    let origin = u64::from_be_bytes(origin_bytes.try_into().unwrap());
    let until = origin.checked_add(1800).unwrap();
    let seconds = until
        .checked_sub(now())
        .filter(|&remaining| remaining > 0)
        .expect("original funded term remains current");
    let deadline = Instant::now() + Duration::from_secs(seconds.min(900));
    let mut owner = open_retained_owner(&env);
    trust(&owner, &env, 3, cec_abci::client_trust::GuardMode::Open);
    let staged = owner
        .wallet
        .fixture_load_w21_protected_original(&owner.session, original_digest)
        .unwrap();
    let services =
        Services::resume_fixture(fixture(), workers, &workers.coordinator, deadline).unwrap();
    let clock = WallClock::start();
    let mut settings = owner
        .wallet
        .fixture_service_settings(&owner.session, fixture(), Role::Payer, workers, until)
        .unwrap();
    settings.writer_context = owner
        .wallet
        .fixture_retain_runtime_writer(&owner.session, fixture(), Role::Payer)
        .unwrap();
    eprintln!("W21_S04_ORIGINAL_REAUTHENTICATED proof=0 initial_uploads=0 signed_history_tip=3");
    inspect_repair(&mut owner, &env, workers, &settings, staged, deadline, true);
    owner.wallet.close().unwrap();
    services.stop().unwrap();
    drop(clock);
}

fn inspect_repair(
    owner: &mut Owner,
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    settings: &ServiceSettings,
    staged: W21StagedProtection,
    deadline: Instant,
    resumed: bool,
) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let config = runtime_config_with_settings(owner, env, workers, None, Role::Payer, settings);
    let socket = config.socket.clone();
    let state = owner.request.directory.join("s04-native-client");
    if resumed && state.exists() {
        let info = state.symlink_metadata().unwrap();
        assert!(info.is_dir());
        assert_eq!(info.uid(), unsafe { libc::geteuid() });
        assert_eq!(info.permissions().mode() & 0o7777, 0o700);
    } else {
        mkdir(&state);
    }
    owner
        .wallet
        .start(&owner.session, config, deadline)
        .unwrap();
    let current_head = owner.request.directory.join("keyring/current-head");
    let current_head_before = sha(&current_head);
    let client = Arc::new(
        owner
            .wallet
            .runtime_client(&owner.session, &socket, &state)
            .unwrap(),
    );
    // Retain a protected native route to the exact already admitted fixture
    // original. No client Confirm or Continue dispatch is called.
    let route = owner
        .wallet
        .fixture_bind_w21_protection_route(
            &owner.session,
            &owner.network,
            &owner.account,
            &client,
            &staged,
        )
        .unwrap();
    let (mut baseline_query, baseline) = observe(owner, &client, &route, deadline);
    record("s04-before.json", &baseline);
    assert_eq!(baseline.observation.status, ProtectionStatus::Protected);
    assert_eq!(
        baseline.observation.copy_states,
        [ProtectionCopyState::Verified; 2]
    );
    assert_eq!(baseline.observation.repair, ProtectionRepair::NotNeeded);
    assert!(
        owner
            .network
            .start_original_protection_repair(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &mut baseline_query,
            )
            .is_err()
    );

    owner
        .wallet
        .fixture_lose_w21_recipient_copy(&owner.session, &staged)
        .unwrap();
    let (mut degraded_query, degraded) = observe(owner, &client, &route, deadline);
    record("s04-degraded.json", &degraded);
    assert_eq!(
        degraded.observation.status,
        ProtectionStatus::ReducedRedundancy
    );
    assert_eq!(
        degraded.observation.copy_states,
        [ProtectionCopyState::Missing, ProtectionCopyState::Verified]
    );
    assert_eq!(degraded.observation.repair, ProtectionRepair::Eligible);
    assert_eq!(
        degraded.observation.notice,
        Some(ProtectionNotice::Degraded)
    );

    let started = owner
        .network
        .start_original_protection_repair(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &mut degraded_query,
        )
        .unwrap();
    let repaired = collect(owner, &mut degraded_query, started, deadline);
    record("s04-repaired.json", &repaired);
    assert_eq!(repaired.observation.status, ProtectionStatus::Protected);
    assert_eq!(
        repaired.observation.copy_states,
        [ProtectionCopyState::Verified; 2]
    );
    assert_eq!(repaired.observation.repair, ProtectionRepair::NotNeeded);
    assert_eq!(
        repaired.observation.notice,
        Some(ProtectionNotice::Restored)
    );
    assert_eq!(
        repaired.observation.last_repair.unwrap().outcome,
        ProtectionRepairOutcome::VerifiedRestored
    );
    let repeated = owner
        .network
        .collect_original_protection(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &mut degraded_query,
        )
        .unwrap();
    let NativeProtectionProgress::Complete(repeated) = repeated else {
        panic!("repair readback must remain fully observed on the same ticket");
    };
    assert_eq!(repeated.observation.status, ProtectionStatus::Protected);
    assert!(repeated.observation.notice.is_none());

    owner.network.select(random(), ALTERNATE_VIEW).unwrap();
    assert!(
        owner
            .network
            .begin_original_protection(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &client,
                &route,
            )
            .is_err()
    );
    owner.network.select(random(), [0x33; 32]).unwrap();
    assert!(
        owner
            .network
            .collect_original_protection(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &mut degraded_query,
            )
            .is_err()
    );
    let mut pending_query = owner
        .network
        .begin_original_protection(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            &route,
        )
        .unwrap();
    assert!(matches!(
        owner
            .network
            .start_original_protection_observation(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &mut pending_query,
            )
            .unwrap(),
        NativeProtectionProgress::Pending
    ));
    assert_eq!(client.financial_dispatch_counts(), (0, 0));

    let stopped = owner.wallet.lock().unwrap().unwrap();
    assert_eq!(sha(&current_head), current_head_before);
    assert!(
        owner
            .network
            .collect_original_protection(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &mut pending_query,
            )
            .is_err()
    );
    assert_eq!(stopped.proof_jobs_started, 0);
    assert_eq!(stopped.unfinished_workers, 0);

    let mut reopened = open_retained_owner(env);
    trust(&reopened, env, 3, cec_abci::client_trust::GuardMode::Open);
    assert_eq!(
        reopened
            .wallet
            .fixture_w21_protection_financial_state(&reopened.session, staged.command,)
            .unwrap(),
        staged.financial_state
    );
    let config = runtime_config_with_settings(&reopened, env, workers, None, Role::Payer, settings);
    reopened
        .wallet
        .start(&reopened.session, config, deadline)
        .unwrap();
    let cold_client = Arc::new(
        reopened
            .wallet
            .runtime_client(&reopened.session, &socket, &state)
            .unwrap(),
    );
    let cold_route = reopened
        .network
        .open_original_with_client(
            &reopened.wallet,
            &reopened.session,
            &reopened.account,
            &cold_client,
            route.local_request_id(),
        )
        .unwrap();
    let (_, cold) = observe(&reopened, &cold_client, &cold_route, deadline);
    record("s04-cold.json", &cold);
    assert_eq!(cold.observation.status, ProtectionStatus::Protected);
    assert_eq!(
        cold.observation.last_repair.unwrap().outcome,
        ProtectionRepairOutcome::VerifiedRestored
    );
    assert_eq!(cold_client.financial_dispatch_counts(), (0, 0));
    let cold_stopped = reopened.wallet.close().unwrap().unwrap();
    assert_eq!(cold_stopped.proof_jobs_started, 0);
    assert_eq!(cold_stopped.unfinished_workers, 0);
    put(&root().join("s04-financial-boundary.json"), &serde_json::to_vec_pretty(&json!({
        "same_retained_financial_state": true,
        "disposable_fixture_proofs": 1,
        "fixture_setup_proofs_this_invocation": u8::from(!resumed),
        "same_native_financial_head_after_lock": true,
        "observation_repair_proof_jobs": stopped.proof_jobs_started + cold_stopped.proof_jobs_started,
        "financial_api_servers": 0,
        "financial_dispatches": 0,
            "duplicate_notice_suppressed": true,
            "previous_selection_and_locked_pending_readbacks_refused": true,
        "signed_nam_history_tip": 3,
        "epoch_blocks": null,
        "native_output_ciphertext_sha256": hex::encode(staged.ciphertext_sha256),
    })).unwrap());
}
