//! Genuine quote -> retained Confirm -> actual durable input reservation.
//! A fresh S02 permit and prospective funded genesis use the established fixed
//! LOGICAL sandbox ABI; all private backing/runtime is new. No proof is dispatched.
use crate::{
    native_session::NativeWallet,
    pndr_api::{Command, PaymentLeg, Response},
    pndr_owner_setup::{CreateWallet, SetupState},
    pndr_recovery_kit::TransportMode,
    pndr_send_contact::CheckedReceivingPolicy,
    protected_setup::{Credential, ProtectedSetup, Protection, SelectedOwner},
    runtime_client::ClientError,
    runtime_ipc::{ResponseStatus, TypedRuntimeCommand},
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_w04_w05_s01b_native::{self as common, NativeFixture},
};
use std::{
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

/// This observation is private in-memory equality DATA, never an output DTO.
fn reservation(
    selected: &SelectedOwner,
    request: &CreateWallet,
    fixture: &NativeFixture,
    command: [u8; 16],
    quote: &crate::pndr_api::Quote,
    deadline: Instant,
) -> Vec<u8> {
    let mut current = selected
        .open_current(
            request,
            &fixture.environment(),
            &fixture.settings(selected),
            deadline,
        )
        .unwrap();
    let operations = current
        .wallet
        .store
        .pndr_workflow_operations(None, 32)
        .unwrap();
    assert_eq!(operations.len(), 1);
    let operation = &operations[0];
    assert!(operation.command == command && operation.payment_quote().unwrap() == quote);
    let native = operation.native_command;
    let intent = current.wallet.store.intent_data(&native).unwrap();
    assert!(!intent.inputs.is_empty());
    let locks = current.wallet.store.inspection_locks().unwrap();
    assert_eq!(locks.len(), intent.inputs.len());
    for nf in &intent.inputs {
        let lock = current.wallet.store.lock_data(nf).unwrap().unwrap();
        assert!(lock.original == native);
    }
    assert!(!current.wallet.pndr_owner_proof_dispatched(native).unwrap());
    assert!(current.wallet.store.pndr_outbox(&native).unwrap().is_none());
    let send = current
        .wallet
        .store
        .pndr_send_request(&native)
        .unwrap()
        .unwrap();
    serde_json::to_vec(&(operation, intent, locks, send)).unwrap()
}

#[test]
#[ignore = "fresh S02 empty-filesystem launcher and exact immutable role selection required"]
fn ordinary_confirm_lock_close_preserves_reservation() {
    common::isolation();
    let deadline = Instant::now() + Duration::from_secs(3300);
    let slot = [0x62; 16];
    let password = b"S02 fresh isolated password";
    let credential = || Credential::Password { slot, password };
    let directory = common::root().join("retained/v");
    let vault_id = common::random();
    let mut vault = ProtectedSetup::create(
        &directory,
        vault_id,
        Protection::Password { slot, password },
        common::random(),
        common::random(),
        "S02 fresh owner",
    )
    .unwrap();
    let fixture = NativeFixture::build_s02(
        common::selected_roles("cec-wallet-w04-w05-s02-artifacts-v1"),
        vault.public_owner().unwrap(),
    );
    let env = fixture.environment();
    let context = fixture.genesis.ledger().context();
    let request = CreateWallet {
        command_id: [0x62; 16],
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
    let card = protected.recovery_card();
    let saved = selected.directory().join("saved");
    common::directory(&saved);
    selected
        .save_recovery(
            &protected,
            &saved.join("original-kit.cec"),
            &saved.join("original-card.cec"),
        )
        .unwrap();
    assert!(selected.protection_status(&protected).unwrap().state == SetupState::ReadyToReceive);
    let client_state = selected.directory().join("runtime-client");
    common::directory(&client_state);
    let config = fixture.config(&selected, &card);
    drop(protected);
    drop(selected);
    drop(vault);

    // The live coordinator selects custody through current native authentication.
    let (mut coordinator, session) = NativeWallet::begin_open(&directory, vault_id)
        .unwrap()
        .open(credential(), &binding, &request, &env)
        .unwrap();
    crate::native_session::verify_native_selected_public_repair(
        &coordinator,
        &session,
        &request,
        &env,
        &fixture,
        deadline,
    );
    crate::native_session::verify_native_selected_views(
        &mut coordinator,
        &session,
        credential(),
        &request,
        &env,
        &fixture,
        deadline,
    );
    // Setup issues signed receiving bundles; it does not create contact-history
    // observations. Establish those policies through the actual managed consumer,
    // just as the maintained NAM owner path does before its first quote.
    let own_histories = {
        let selected = coordinator.selected(&session).unwrap();
        let mut current = selected
            .open_current(&request, &env, &fixture.settings(selected), deadline)
            .unwrap();
        assert!(
            current
                .wallet
                .store
                .pndr_workflow_operations(None, 32)
                .unwrap()
                .is_empty()
        );
        assert!(current.wallet.store.inspection_locks().unwrap().is_empty());
        let notes = current.wallet.store.nam_notes(None, 32).unwrap();
        let native_total: u64 = notes
            .iter()
            .map(|note| note.opening().unwrap())
            .filter(|opening| opening.asset == cec_nam::note::NATIVE)
            .map(|opening| opening.amount)
            .sum();
        assert!(native_total == 1000);
        [
            (card.receive_root, "receive-bundle"),
            (card.change_root, "change-bundle"),
        ]
        .map(|(root, name)| {
            assert!(current.wallet.store.pndr_contact(&root).unwrap().is_none());
            let raw = selected
                .read(
                    &selected.directory().join(name),
                    cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64,
                )
                .unwrap();
            (root, raw)
        })
    };
    coordinator.start(&session, config, deadline).unwrap();
    let client = coordinator
        .runtime_client(&session, &common::root().join("o"), &client_state)
        .unwrap();
    for (index, (root, raw)) in own_histories.into_iter().enumerate() {
        let label = "S02 original enrolled owner";
        let expected_context = cec_crypto::pndr_nd1::Context::new(
            context.network,
            context.config,
            context.profile,
            fixture.genesis.ledger().genesis_hash(),
            cec_crypto::pndr_nd1::Purpose::Delivery,
            index as u8 + 1,
            1,
        )
        .unwrap();
        let now = u64::from_be_bytes(
            std::fs::read(common::root().join("clock"))
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let expected = CheckedReceivingPolicy::verify(&raw, root, &expected_context, now).unwrap();
        let operation = Command::VerifyContact {
            root_hex: hex::encode(root),
            label: label.into(),
            history_b64: vec![cec_api::encode(&raw)],
        };
        let retained = client
            .retain(TypedRuntimeCommand::ContactPayment { operation })
            .unwrap();
        let preview = coordinator
            .preview_command(&session, retained.command())
            .unwrap();
        let approval = coordinator.approve(&session, &preview).unwrap();
        // Exactly one mutation attempt. A short IPC reply allowance may expire
        // while its original two protected history/trust commits are progressing.
        let attempted = client
            .deliver_once_authorized(&retained, &approval)
            .unwrap();
        let unknown = matches!(attempted.status, ResponseStatus::Unknown);
        let request_path = client.request_file(&retained).unwrap();
        let receipt_path = client.receipt_file(&retained).unwrap();
        let request_after_attempt = std::fs::read(&request_path).unwrap();
        let receipt_after_attempt = std::fs::read(&receipt_path).unwrap();
        let observed = if unknown {
            // Contact is the existing read-only lookup for this nonfinancial
            // original; query_original requires a financial command ID. No new
            // grant, VerifyContact redelivery or receipt rewrite follows UNKNOWN.
            let end = deadline.min(Instant::now() + Duration::from_secs(30));
            loop {
                assert!(
                    Instant::now() < end,
                    "original contact observation budget expired"
                );
                match client.contact_payment(Command::Contact {
                    root_hex: hex::encode(root),
                }) {
                    Ok(response) => break response,
                    Err(ClientError::UnknownQueryOriginal) => {
                        std::thread::sleep(
                            Duration::from_millis(200)
                                .min(end.saturating_duration_since(Instant::now())),
                        );
                    }
                    Err(_) => panic!("original contact completion lookup refused"),
                }
            }
        } else {
            assert!(matches!(attempted.status, ResponseStatus::Observed));
            attempted
                .contact_payment
                .expect("original contact response")
        };
        let Response::Contact { contact } = observed else {
            panic!("original contact lookup shape");
        };
        assert!(
            contact.root_hex == hex::encode(root)
                && contact.label == label
                && contact.bundle_id_hex == hex::encode(expected.bundle_id())
                && contact.policy_commitment_hex == hex::encode(expected.policy_commitment())
                && contact.bundle_generation == expected.generation()
                && contact.valid_until == expected.valid_until()
        );
        if unknown {
            assert!(std::fs::read(&request_path).unwrap() == request_after_attempt);
            assert!(std::fs::read(&receipt_path).unwrap() == receipt_after_attempt);
        }
    }
    let quote = match client
        .contact_payment(Command::Quote {
            legs: vec![PaymentLeg {
                root_hex: hex::encode(card.receive_root),
                asset_hex: hex::encode(cec_nam::note::NATIVE),
                amount: 5,
            }],
            fee: 1,
            memo: "S02 exact ordinary approval".into(),
            request_id: None,
        })
        .unwrap()
    {
        Response::Quote { quote } => quote,
        _ => panic!("expected actual owner quote"),
    };
    assert!(quote.valid());
    let command: [u8; 16] = common::random()[..16].try_into().unwrap();
    let reserved = crate::pndr_owner_backend::test_hold_confirmed(command);
    let retained = client
        .retain_contact_confirmation(hex::encode(command), quote.clone())
        .unwrap();
    let request_path = client.request_file(&retained).unwrap();
    let receipt_path = client.receipt_file(&retained).unwrap();
    let original_digest = retained.request_sha256_hex().to_owned();
    let original_id = retained.local_request_id().to_owned();
    let original_request = std::fs::read(&request_path).unwrap();
    let preview = coordinator
        .preview_command(&session, retained.command())
        .unwrap();
    let approval = coordinator.approve(&session, &preview).unwrap();
    let admitted = client
        .deliver_once_authorized(&retained, &approval)
        .unwrap();
    assert!(matches!(
        admitted.status,
        ResponseStatus::Accepted | ResponseStatus::Deferred | ResponseStatus::Unknown
    ));
    let original_receipt = std::fs::read(&receipt_path).unwrap();
    assert!(
        client
            .deliver_once_authorized(&retained, &approval)
            .is_err()
    );
    while !reserved.load(Ordering::SeqCst) {
        assert!(
            coordinator.interaction_status().active,
            "owner stopped before reservation; original guarded state retained"
        );
        assert!(
            Instant::now() < deadline,
            "genuine input reservation budget expired"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    // Lock orders revocation before the actual owner stop/join. The exact
    // admitted pending intent remains locked, without entering a prover.
    let report = coordinator.lock().unwrap().expect("running owner stopped");
    common::healthy(&report);
    assert!(client.query_original(&retained).is_err());
    coordinator.close().unwrap();
    drop(client);
    assert!(std::fs::read(&request_path).unwrap() == original_request);
    assert!(std::fs::read(&receipt_path).unwrap() == original_receipt);

    let inspect = || {
        let vault = ProtectedSetup::open(&directory, vault_id, credential()).unwrap();
        let selected = vault
            .selected_owner(credential(), &binding, &request, &env)
            .unwrap();
        drop(vault);
        reservation(&selected, &request, &fixture, command, &quote, deadline)
    };
    let before_reopen = inspect();
    let (mut reopened, new_session) = NativeWallet::begin_open(&directory, vault_id)
        .unwrap()
        .open(credential(), &binding, &request, &env)
        .unwrap();
    let config = fixture.config(reopened.selected(&new_session).unwrap(), &card);
    reopened.start(&new_session, config, deadline).unwrap();
    let client = reopened
        .runtime_client(&new_session, &common::root().join("o"), &client_state)
        .unwrap();
    let original = client.load(&original_id).unwrap();
    assert!(
        original.request_sha256_hex() == original_digest
            && original.command_id() == Some(hex::encode(command).as_str())
    );
    let queried = client.query_original(&original).unwrap();
    assert!(matches!(
        queried.status,
        ResponseStatus::Observed | ResponseStatus::Accepted | ResponseStatus::Deferred
    ));
    assert!(client.deliver_once(&original).is_err());
    let report = reopened.lock().unwrap().unwrap();
    common::healthy(&report);
    reopened.close().unwrap();
    drop(client);
    assert!(inspect() == before_reopen);
    assert!(std::fs::read(&request_path).unwrap() == original_request);
    assert!(std::fs::read(&receipt_path).unwrap() == original_receipt);
    drop(history);
    drop(services);
    println!("S02_ORDINARY_CONFIRM_RESERVATION_PASS");
}
