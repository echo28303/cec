//! Genuine fresh S02 restore and post-recovery interaction boundary. The saved
//! original, native restore/FENCE/audits and recovered owner are real; no payment
//! or proof job is admitted. Requires its own empty-filesystem launcher run.
use crate::{
    native_session::NativeWallet,
    pndr_owner_restore::OwnerRestoreRequest,
    pndr_owner_runtime::ArchiveCodecSettings,
    pndr_owner_setup::{CreateWallet, SetupState},
    pndr_recovery_kit::{KitCheckRequest, KitTrust, RecoveryFactor, TransportMode},
    protected_setup::{Credential, ProtectedSetup, Protection},
    runtime_ipc::ResponseStatus,
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_w04_w05_s01b_native::{self as common, NativeFixture},
};
use cec_core::pndr_wallet_s02_binding;
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

fn restore_request(fixture: &NativeFixture, trust: &KitTrust, kit: PathBuf) -> OwnerRestoreRequest {
    OwnerRestoreRequest {
        kit: KitCheckRequest {
            trust: trust.clone(),
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            kit,
            worker: fixture.roles["archive"].archive(),
            workspace: common::root().join("unused-restore-workspace"),
        },
        destination: PathBuf::from(pndr_wallet_s02_binding::RESTORED_OWNER_ROOT),
        coordinator: common::root().join("p/c.sock"),
        archive_verifier: fixture.roles["verifier"].archive(),
        envelope_worker: fixture.roles["envelope"].archive(),
        provider_worker: fixture.roles["provider"].archive(),
        history_helper: fixture.roles["helper"].archive(),
        engine_genesis: fixture.engine.clone(),
        clock: common::root().join("clock"),
        archive_codec: ArchiveCodecSettings::DposI5LocalV1,
        // Preserve the real restore's full 600s publication allowance plus
        // setup/audit headroom beneath the unchanged outer 3300s fixture bound.
        timeout_seconds: 900,
    }
}

#[test]
#[ignore = "fresh S02 empty-filesystem recovery launcher and immutable roles required"]
fn recovered_start_requires_fresh_exact_authorization() {
    common::isolation();
    let deadline = Instant::now() + Duration::from_secs(3300);
    let slot = [0x63; 16];
    let password = b"S02 fresh recovered Start password";
    let credential = || Credential::Password { slot, password };
    let directory = common::root().join("retained/v");
    let vault_id = common::random();
    let mut vault = ProtectedSetup::create(
        &directory,
        vault_id,
        Protection::Password { slot, password },
        common::random(),
        common::random(),
        "S02 fresh recovery owner",
    )
    .unwrap();
    let fixture = NativeFixture::build_s02(
        common::selected_roles("cec-wallet-w04-w05-s02-artifacts-v1"),
        vault.public_owner().unwrap(),
    );
    let env = fixture.environment();
    let context = fixture.genesis.ledger().context();
    let request = CreateWallet {
        command_id: [0x63; 16],
        directory: directory.join("account"),
        transport: TransportMode::Off,
    };
    let binding = AccountBinding {
        context: AccountContext::from_setup(&env),
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: common::random(),
            version: 1,
            genesis: fixture.genesis.ledger().genesis_hash(),
            configuration: context.config,
            profile: context.profile,
        },
    };
    assert_eq!(
        vault
            .initialize(credential(), &binding, &request, &env)
            .unwrap()
            .verified_height,
        1
    );
    let selected = vault
        .enroll(credential(), &binding, &request, &env)
        .unwrap();
    let services = fixture.services(&selected);
    let history = fixture.history_service(&selected);
    let protected = selected
        .protect(
            &request,
            &env,
            fixture.settings(&selected),
            fixture.history_trust.clone(),
        )
        .unwrap();
    let trust = protected.recovery_card();
    let saved = selected.directory().join("saved");
    common::directory(&saved);
    let kit = saved.join("original-kit.cec");
    let card = saved.join("original-card.cec");
    selected.save_recovery(&protected, &kit, &card).unwrap();
    assert!(selected.protection_status(&protected).unwrap().state == SetupState::ReadyToReceive);
    let source_state = selected.directory().join("runtime-client");
    common::directory(&source_state);
    let source_config = fixture.config(&selected, &trust);
    // Preserve source-selected public configuration before the genuine FENCE.
    // The recovered constructor rewrites only its actual restored layout/pins.
    let ordinary_config = fixture.config(&selected, &trust);
    let preview_config = fixture.config(&selected, &trust);
    let stale_config = fixture.config(&selected, &trust);
    let recovered_config = fixture.config(&selected, &trust);
    drop(protected);
    drop(selected);
    drop(vault);

    // The source retains its authenticated height1 checkpoint; the existing
    // restore will separately verify the fixture's signed height2 history.
    // Record Pause through actual current native approval. No
    // monetary command, proving, or network job is scheduled by this test.
    let (mut source, source_session) = NativeWallet::begin_open(&directory, vault_id)
        .unwrap()
        .open(credential(), &binding, &request, &env)
        .unwrap();
    source
        .start(&source_session, source_config, deadline)
        .unwrap();
    let source_client = source
        .runtime_client(&source_session, &common::root().join("o"), &source_state)
        .unwrap();
    assert_eq!(source_client.status_details().unwrap().verified_height, 1);
    let pause = source_client.pause().unwrap();
    let pause_preview = source
        .preview_command(&source_session, pause.command())
        .unwrap();
    let pause_grant = source.approve(&source_session, &pause_preview).unwrap();
    assert!(matches!(
        source_client
            .deliver_once_authorized(&pause, &pause_grant)
            .unwrap()
            .status,
        ResponseStatus::Observed
    ));
    assert!(source_client.status_details().unwrap().paused);
    common::healthy(&source.lock().unwrap().expect("source actor stopped"));
    drop(source_client);
    drop(source);

    // Only the current native factor can select this exact retained original.
    // Restore completion revokes this recovery interaction without auto-start.
    let (mut recovery, recovery_session) = NativeWallet::begin_open(&directory, vault_id)
        .unwrap()
        .open_recovery(credential())
        .unwrap();
    let action = recovery
        .recovery_preview(
            &recovery_session,
            &binding,
            &request,
            &env,
            restore_request(&fixture, &trust, kit),
            &card,
            false,
        )
        .unwrap();
    recovery
        .restore(
            &recovery_session,
            action,
            credential(),
            &binding,
            &request,
            &env,
        )
        .unwrap();
    assert!(!recovery.interaction_status().active);
    assert!(
        recovery
            .authorize_sensitive(&recovery_session, &pause_preview, credential())
            .is_err()
    );
    let destination = PathBuf::from(pndr_wallet_s02_binding::RESTORED_OWNER_ROOT);
    assert!(destination.join("restore-complete").is_file());
    let fence = std::fs::read(destination.join("same-pair-fence")).unwrap();
    assert!(!fence.is_empty());
    drop(recovery);

    let (mut recovered, first_session) = NativeWallet::begin_open(&directory, vault_id)
        .unwrap()
        .open_recovered(credential(), &binding, &request, &env)
        .unwrap();
    // Ordinary Start cannot bypass the recovered-specific policy/consent route.
    assert!(
        recovered
            .start(&first_session, ordinary_config, deadline)
            .is_err()
    );
    let configured = recovered
        .selected(&first_session)
        .unwrap()
        .configure_restored(preview_config)
        .unwrap();
    let stale_action = recovered
        .recovered_start_preview(
            &first_session,
            &request,
            &env,
            &configured.services,
            false,
            deadline,
        )
        .unwrap();
    let initial_policy = recovered
        .recovered_start_display(&first_session, &stale_action)
        .unwrap();
    assert!(
        !initial_policy.paused
            && initial_policy.local_pause_was_not_restored
            && !initial_policy.pause_first
    );
    let stale_grant = recovered
        .authorize_sensitive(
            &first_session,
            stale_action.authorization_preview(),
            credential(),
        )
        .unwrap();
    assert!(recovered.lock().unwrap().is_none());
    assert!(
        recovered
            .recovered_start_display(&first_session, &stale_action)
            .is_err()
    );
    drop(recovered);

    // A new opening really authenticates the current password and reopens the
    // completed same-account restore. Old preview/grant metadata cannot start it.
    let (mut recovered, session) = NativeWallet::begin_open(&directory, vault_id)
        .unwrap()
        .open_recovered(credential(), &binding, &request, &env)
        .unwrap();
    assert!(
        recovered
            .start_recovered(
                &session,
                stale_action,
                &stale_grant,
                &request,
                &env,
                &configured.services,
                stale_config,
                deadline
            )
            .is_err()
    );
    assert!(recovered.interaction_status().active);
    let action = recovered
        .recovered_start_preview(
            &session,
            &request,
            &env,
            &configured.services,
            true,
            deadline,
        )
        .unwrap();
    let policy = recovered
        .recovered_start_display(&session, &action)
        .unwrap();
    assert!(!policy.paused && policy.local_pause_was_not_restored && policy.pause_first);
    let grant = recovered
        .authorize_sensitive(&session, action.authorization_preview(), credential())
        .unwrap();
    let client_state = destination.join("runtime-client");
    common::directory(&client_state);
    let socket = configured.socket.clone();
    recovered
        .start_recovered(
            &session,
            action,
            &grant,
            &request,
            &env,
            &configured.services,
            recovered_config,
            deadline,
        )
        .unwrap();
    let client = recovered
        .runtime_client(&session, &socket, &client_state)
        .unwrap();
    let status = client.status_details().unwrap();
    assert!(status.paused);
    assert_eq!(status.verified_height, 2);
    common::healthy(&recovered.lock().unwrap().expect("recovered actor stopped"));
    assert!(client.status_details().is_err());
    drop(client);
    drop(recovered);
    assert!(
        std::fs::read(destination.join("same-pair-fence")).unwrap() == fence,
        "completed recovery start changed its original FENCE"
    );
    drop(history);
    drop(services);
    assert!(Instant::now() < deadline);
    println!("S02_RECOVERED_START_PASS");
}
