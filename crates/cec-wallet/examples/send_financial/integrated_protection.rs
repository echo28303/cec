//! S16 Home publication for the exact retained S04 payment on an isolated copy.
use super::*;
use cec_wallet::{
    native_network::presentation::{
        ActivityPresentation, AttentionCoverage, AttentionReason, Home, HomeSuggestion,
        PresentationOwner, PresentationToken, RecentActivity, RecentActivityFreshness,
        RecentActivitySource,
    },
    native_protection::{
        NativeProtectionDisplay, NativeProtectionNextAction, NativeProtectionProgress,
        ProtectionCheck, ProtectionCopyState, ProtectionReason, ProtectionRepair, ProtectionStatus,
    },
};

const ORIGINAL_INTENT: &str = "s04-fixture-original-intent";
const PUBLIC_TIP: u64 = 3;
const OWNER_CUT: u64 = 2;

pub(super) fn run(selection: &Path, selected: &Value, workers: &Workers, helper: &Path) {
    assert_eq!(fixture(), Fixture::W21ProtectionRepair);
    assert_eq!(selected["schema"], "cec-w21-w27-s16-protection-v1");
    let evidence = selection.parent().unwrap();
    assert_eq!(evidence.canonicalize().unwrap(), evidence);
    let clone = Path::new(selected["custody_copy"].as_str().unwrap());
    assert_eq!(clone.canonicalize().unwrap(), clone);
    assert_eq!(clone.parent(), Some(Path::new("/dev/shm")));
    assert_ne!(clone, root());
    {
        use std::os::unix::fs::MetadataExt;
        let clone = clone.metadata().unwrap();
        let fixture = root().metadata().unwrap();
        assert_eq!((fixture.dev(), fixture.ino()), (clone.dev(), clone.ino()));
        assert_eq!(clone.mode() & 0o7777, 0o700);
        assert_eq!(clone.uid(), unsafe { libc::geteuid() });
    }
    // The historical S04 coordinator's copy-loss trigger must stay outside
    // the active fixture. Only its already repaired provider state is reused.
    assert!(!root().join("s04-copy-repair").exists());
    assert!(!root().join("s04-copy-lost").exists());
    for role in ["p", "q", "r"] {
        assert!(!root().join(role).join("c.sock").exists());
    }
    let authenticate = |name: &str| {
        let digest = sha(&root().join(name));
        assert_eq!(hex::encode(digest), selected["retained_sha256"][name]);
        digest
    };
    let original_digest = authenticate(ORIGINAL_INTENT);
    for path in [
        "funding-origin",
        "clock",
        "local-authorization.json",
        "native/independent-pin-3.json",
        "provider-setup-plan",
        "s04-cold.json",
        "custody/p/account/keyring/current-head",
    ] {
        authenticate(path);
    }
    let historical: Value =
        serde_json::from_slice(&fs::read(root().join("s04-cold.json")).unwrap()).unwrap();
    let funding = u64::from_be_bytes(
        fs::read(root().join("funding-origin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let original_term = funding.checked_add(1800).unwrap();
    let funded_until =
        cec_core::pndr_s28_grant::verify_s28_endpoint_files(&root().join("p/c.sock"))
            .expect("independent signed S28 term")
            .max_funded_until;
    let observed_at = now();
    assert!(original_term <= observed_at && observed_at < funded_until);
    assert_eq!(historical["observation"]["status"], "protected");
    assert_eq!(historical["observation"]["verified_copies"], 2);
    assert!(
        historical["observation"]["checked_at_unix"]
            .as_u64()
            .is_some_and(|at| funding <= at && at < original_term)
    );

    let authorization = fs::read(root().join("local-authorization.json")).unwrap();
    let manifest: Value = serde_json::from_slice(&authorization).unwrap();
    let id = |key: &str| -> Id {
        hex::decode(manifest[key].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let engine = PathBuf::from(selected["public_engine_genesis"].as_str().unwrap());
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
        original_height: OWNER_CUT,
        archive_worker: ArchiveWorkerPin {
            path: workers.archive.path.clone(),
            sha256: hex::decode(&workers.archive.sha256_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        },
    };
    let mut owner = open_retained_owner(&env);
    trust(
        &owner,
        &env,
        PUBLIC_TIP,
        cec_abci::client_trust::GuardMode::Open,
    );
    let staged = owner
        .wallet
        .fixture_load_w21_protected_original(&owner.session, original_digest)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(240);
    let services = Services::resume_fixture(fixture(), workers, &workers.coordinator, deadline)
        .expect("reopen exact provider arrangement");
    let clock = WallClock::start();
    // Wait for the first actual wall-clock sample before starting the reader.
    while u64::from_be_bytes(fs::read(root().join("clock")).unwrap().try_into().unwrap())
        < observed_at
    {
        assert!(
            Instant::now() < deadline,
            "fixture wall clock did not start"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut settings = owner
        .wallet
        .fixture_service_settings(
            &owner.session,
            fixture(),
            Role::Payer,
            workers,
            original_term,
        )
        .unwrap();
    settings.writer_context = owner
        .wallet
        .fixture_retain_runtime_writer(&owner.session, fixture(), Role::Payer)
        .unwrap();
    let runtime = runtime_config_with_settings(&owner, &env, workers, None, Role::Payer, &settings);
    let socket = runtime.socket.clone();
    let keyring = owner.request.directory.join("keyring");
    let head = sha(&keyring.join("current-head"));
    let state = owner.request.directory.join("s04-native-client");
    assert!(state.is_dir());
    owner
        .wallet
        .start(&owner.session, runtime, deadline)
        .unwrap();
    let client = Arc::new(
        owner
            .wallet
            .runtime_client(&owner.session, &socket, &state)
            .unwrap(),
    );
    let route = owner
        .network
        .open_original_with_client(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            historical["original_command_id"].as_str().unwrap(),
        )
        .unwrap();
    assert_eq!(
        route.request_sha256_hex(),
        historical["original_request_sha256_hex"]
    );
    let window = owner
        .network
        .acquire_logical_activity(&owner.wallet, &owner.session, &owner.account, &client, None)
        .unwrap();
    let mut pages = PresentationOwner::default();
    let token = pages
        .select(
            &owner.network,
            &owner.wallet,
            &owner.session,
            &owner.account,
            Some(NATIVE),
        )
        .unwrap();
    let activity = || ActivityPresentation::new(&client, None, &window);
    let missing = publish(&pages, &token, &owner, activity()).unwrap();
    assert_eq!(
        missing.verified_attention.coverage,
        AttentionCoverage::OwnerDutyCensusUnavailable
    );
    assert!(missing.verified_attention.items.is_empty() && missing.optional_next_action.is_none());
    let RecentActivity::Available(ref preflight_activity) = missing.activity else {
        panic!("managed owner Activity required before observation");
    };
    assert_eq!(
        preflight_activity.freshness,
        RecentActivityFreshness::MatchedNativeCutAtPublication
    );
    assert_eq!(
        preflight_activity
            .coverage
            .checkpoint
            .as_ref()
            .map(|cut| cut.height),
        Some(OWNER_CUT)
    );

    let (mut query, display) =
        protection_repair_fixture::observe(&owner, &client, &route, deadline);
    let observation = &display.observation;
    put(
        &evidence.join("retention-observation.json"),
        &serde_json::to_vec_pretty(&display).unwrap(),
    );
    assert_eq!(display.original_command_id, route.local_request_id());
    assert_eq!(
        display.original_request_sha256_hex,
        route.request_sha256_hex()
    );
    assert_eq!(observation.status, ProtectionStatus::NeedsAttention);
    assert_eq!(
        observation.reason,
        ProtectionReason::SelectedAssuranceTermElapsed
    );
    assert_eq!(observation.assurance_until_unix, Some(original_term));
    assert_eq!(observation.retention, ProtectionCheck::Unverified);
    assert_eq!(observation.native_cut, ProtectionCheck::Verified);
    assert!(observation.checked_native_generation.is_some());
    assert_eq!(observation.checked_public_height, Some(OWNER_CUT));
    assert!(
        observation
            .checked_at_unix
            .is_some_and(|at| observed_at <= at && at <= now())
    );
    assert!(observation.initial_protection_verified);
    assert_eq!(observation.required_copies, 2);
    assert_eq!(observation.verified_copies, 0);
    assert_eq!(
        observation.copy_states,
        [ProtectionCopyState::Unverified; 2]
    );
    assert_eq!(observation.recovery, ProtectionCheck::Unverified);
    assert_eq!(observation.capacity, ProtectionCheck::Unverified);
    assert_eq!(observation.repair, ProtectionRepair::Ineligible);
    assert_eq!(
        display.next_action,
        NativeProtectionNextAction::InspectRequirements
    );
    assert_eq!(display.coverage.enumerated_obligations, 1);
    assert_eq!(display.coverage.protected_obligations, 0);
    assert!(!display.coverage.complete);

    let publish_protection = |display: &NativeProtectionDisplay| {
        publish(&pages, &token, &owner, activity().with_protection(display))
    };
    assert_eq!(
        json!(publish(&pages, &token, &owner, activity()).unwrap()),
        json!(missing)
    );
    let home = publish_protection(&display).unwrap();
    assert_eq!(home.context.account, hex::encode(display.account));
    let RecentActivity::Available(ref recent) = home.activity else {
        panic!("managed owner Activity required");
    };
    assert_eq!(recent.source, RecentActivitySource::ManagedOwner);
    assert_eq!(
        recent.freshness,
        RecentActivityFreshness::MatchedNativeCutAtPublication
    );
    assert_eq!(
        recent.coverage.checkpoint.as_ref().map(|cut| cut.height),
        Some(OWNER_CUT)
    );
    assert_eq!(
        home.verified_attention.coverage,
        AttentionCoverage::SelectedOriginalProtectionOnly
    );
    let [duty] = home.verified_attention.items.as_slice() else {
        panic!("expected the exact selected original duty");
    };
    assert_eq!(
        duty.reason,
        AttentionReason::OriginalProtectionAssuranceElapsed
    );
    assert!(recent.rows.iter().any(|row| row.key == duty.original));
    assert_eq!(
        home.optional_next_action,
        Some(HomeSuggestion::InspectProtection(duty.original))
    );
    put(
        &evidence.join("retention-home.json"),
        &serde_json::to_vec_pretty(&home).unwrap(),
    );
    let again = publish_protection(&display).unwrap();
    assert_eq!(json!(again), json!(home));

    assert!(
        owner
            .network
            .start_original_protection_repair(
                &owner.wallet,
                &owner.session,
                &owner.account,
                &mut query
            )
            .is_err()
    );
    // Same-ticket Collect can read fresh DATA without extending its lifetime.
    std::thread::sleep(Duration::from_secs(20));
    let NativeProtectionProgress::Complete(recollected) = owner
        .network
        .collect_original_protection(&owner.wallet, &owner.session, &owner.account, &mut query)
        .unwrap()
    else {
        panic!("elapsed retention observation returned Pending");
    };
    assert_eq!(
        recollected.observation.checked_at_unix,
        observation.checked_at_unix
    );
    assert_eq!(
        json!(publish_protection(&recollected).unwrap()),
        json!(home)
    );
    assert!(publish_protection(&display).is_err());

    std::thread::sleep(Duration::from_secs(12));
    assert!(publish_protection(&recollected).is_err());
    let NativeProtectionProgress::Complete(mut stale) = owner
        .network
        .collect_original_protection(&owner.wallet, &owner.session, &owner.account, &mut query)
        .unwrap()
    else {
        panic!("expired observation returned Pending");
    };
    assert_eq!(
        stale.observation.status,
        ProtectionStatus::VerificationUnavailable
    );
    stale.observation = display.observation.clone();
    let forged = publish_protection(&stale).unwrap();
    assert_eq!(
        forged.verified_attention.coverage,
        AttentionCoverage::OwnerDutyCensusUnavailable
    );
    assert!(forged.verified_attention.items.is_empty() && forged.optional_next_action.is_none());

    let (dispatch_attempts, dispatch_writes) = client.financial_dispatch_counts();
    assert_eq!((dispatch_attempts, dispatch_writes), (0, 0));
    let stopped = owner.wallet.lock().unwrap().unwrap();
    assert_eq!(stopped.proof_jobs_started, 0);
    assert_eq!(stopped.network_jobs_started, 0);
    assert_eq!(stopped.unfinished_workers, 0);
    assert!(!socket.exists());
    assert_eq!(sha(&keyring.join("current-head")), head);
    owner = open_retained_owner(&env);
    assert_eq!(
        owner
            .wallet
            .fixture_w21_protection_financial_state(&owner.session, staged.command)
            .unwrap(),
        staged.financial_state
    );
    owner.wallet.close().unwrap();
    services.stop().unwrap();
    drop(clock);
    assert!(!root().join("s04-copy-repair").exists());
    assert!(!root().join("s04-copy-lost").exists());
    put(
        &evidence.join("retention-result.json"),
        &serde_json::to_vec_pretty(&json!({
            "schema": "cec-w21-w27-s16-protection-result-v1",
            "proof_jobs": stopped.proof_jobs_started,
            "owner_network_jobs": stopped.network_jobs_started,
            "financial_dispatches": [dispatch_attempts, dispatch_writes],
            "same_financial_head_and_original_state": true,
            "provider_loss_trigger_absent": true,
            "signed_nam_history_tip": PUBLIC_TIP,
            "checked_public_height": observation.checked_public_height,
            "checked_native_generation": observation.checked_native_generation,
            "checked_at_unix": observation.checked_at_unix,
            "original_required_until_unix": original_term,
            "signed_funded_upper_bound_unix": funded_until,
            "historical_verified_copies": 2,
            "current_copy_coverage": "unverified_after_selected_assurance_term",
            "missing_stale_forged_and_repair_refusals": true,
            "one_suggestion_and_one_verified_selected_duty": true,
            "account_census": "incomplete",
        }))
        .unwrap(),
    );
}

fn publish(
    pages: &PresentationOwner,
    token: &PresentationToken,
    owner: &Owner,
    activity: ActivityPresentation<'_>,
) -> cec_wallet::Result<Home> {
    pages.publish_home(
        token,
        &owner.network,
        &owner.wallet,
        &owner.session,
        &owner.account,
        Some(activity),
        |home| home,
    )
}
