use super::*;
use crate::{
    WalletError,
    native_session::{
        NativeWallet,
        shared_writer::{Coordinator, Endpoint, LocalHolder, Operation, Relationship},
    },
    pndr_owner_restore::OwnerRestoreRequest,
    pndr_owner_runtime::ArchiveCodecSettings,
    pndr_recovery_kit::{KitCheckRequest, RecoveryFactor},
    protected_setup::ImportedAccountApproval,
    wallet_recovery_package::OfflineChecker,
};
use cec_crypto::pndr_contacts::BUNDLE_BODY_LEN;
use cec_disclosure::account_view::PinnedHelpers;
use cec_wallet_catalog::ImportedOrigin;
use std::sync::Mutex;

#[path = "wallet_w04_w05_s08_peer.rs"]
mod peer;

fn device_id(device: &str) -> Id {
    cec_abci::local_custody::read_marker(&root().join(device))
        .unwrap()
        .unwrap()
}

fn restore_request(
    fixture: &LiveFixture,
    card: &KitTrust,
    kit: PathBuf,
    destination: &str,
) -> OwnerRestoreRequest {
    OwnerRestoreRequest {
        kit: KitCheckRequest {
            trust: card.clone(),
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            kit,
            worker: fixture.roles["archive"].archive(),
            workspace: root().join("check"),
        },
        destination: PathBuf::from(destination),
        coordinator: root().join("p/c.sock"),
        archive_verifier: fixture.roles["verifier"].archive(),
        envelope_worker: fixture.roles["envelope"].archive(),
        provider_worker: fixture.roles["provider"].archive(),
        history_helper: fixture.roles["helper"].archive(),
        engine_genesis: fixture.engine.clone(),
        clock: root().join("clock"),
        archive_codec: ArchiveCodecSettings::DposI5LocalV1,
        timeout_seconds: 900,
    }
}

fn enroll(
    native: &NativeWallet,
    session: &crate::interactive_authority::Session,
    endpoint: &Endpoint,
    relationship: &Relationship,
    secret: &[u8],
) {
    let preview = native
        .preview_shared_writer_enrollment(session, endpoint, relationship)
        .unwrap();
    let approval = native
        .authorize_sensitive(session, &preview, credential(secret))
        .unwrap();
    native
        .enroll_shared_writer(session, endpoint, relationship, &approval)
        .unwrap();
    assert!(
        native
            .enroll_shared_writer(session, endpoint, relationship, &approval)
            .is_err()
    );
}

fn audit_payments(fixture: &LiveFixture, a: &Payment, b: &Payment, height: u64, deadline: Instant) {
    use cec_abci::observer::VerifiedReplay;
    use std::collections::BTreeSet;

    let replay = VerifiedReplay::replay_until(
        &fixture.genesis,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &Path::new(binding::RETURN_ROOT).join("history-cache"),
        height,
        deadline,
    )
    .unwrap();
    let ledger = replay.ledger();
    let expected = [a, b]
        .into_iter()
        .map(|payment| payment.settled.transaction_id_hex.as_ref().unwrap().clone())
        .collect::<BTreeSet<_>>();
    let mut seen = BTreeSet::new();
    let mut consumed = BTreeSet::new();
    let mut fees = 0u128;
    for row in ledger.committed_payments() {
        let payment = row.payment();
        let candidate = payment.nam_candidate().unwrap();
        if !matches!(candidate.body.kind, cec_nam::operation::Kind::Transfer) {
            continue;
        }
        assert!(payment.nam().is_some());
        let id = hex::encode(payment.tx_id());
        assert!(expected.contains(&id) && seen.insert(id));
        assert!(ledger.applied().contains_key(payment.tx_id()));
        assert!(!payment.nullifiers().is_empty());
        assert!(!payment.commitments().is_empty());
        for nullifier in payment.nullifiers() {
            assert!(consumed.insert(*nullifier));
        }
        assert_eq!(payment.fee(), 1);
        fees += u128::from(payment.fee());
    }
    assert_eq!(seen, expected);
    assert_eq!(fees, 2);
    assert_eq!(
        ledger.collected_fees() + ledger.staking().unwrap().funded_fee_atoms(),
        fees
    );
}

fn original_confirmation(
    client: &RuntimeClient,
    directory: &Path,
) -> crate::runtime_client::RetainedCommand {
    let mut original = None;
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if !path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with(".request.json")
        {
            continue;
        }
        let retained = client.load_retained_file(&path).unwrap();
        if matches!(
            retained.command(),
            crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Confirm { .. }
            }
        ) {
            assert!(
                original.replace(retained).is_none(),
                "one exact original Confirm"
            );
        }
    }
    original.expect("original retained Confirm")
}

fn continue_original_payment(
    native: &NativeWallet,
    session: &crate::interactive_authority::Session,
    client: &RuntimeClient,
    directory: &Path,
    deadline: Instant,
) -> Payment {
    let retained = original_confirmation(client, directory);
    client.validate_original_contact_attempt(&retained).unwrap();
    let request = client.request_file(&retained).unwrap();
    let prior = fs::read(&request).unwrap();
    let operation = loop {
        assert!(
            Instant::now() < deadline,
            "S08 original query remained guarded"
        );
        if let Ok(observed) = client.query_original(&retained) {
            if let Some(crate::pndr_api::Response::Operation { operation }) =
                observed.contact_payment
            {
                break operation;
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    let observe_signed_b =
        std::env::var("CEC_W04_W05_S08_RESUME_PREFLIGHT").as_deref() == Ok("b-payment")
            && operation.transaction_id_hex.is_some();
    if operation.financial != crate::pndr_api::FinancialState::VerifiedFinal && !observe_signed_b {
        let continuation = client
            .retain(crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Continue {
                    command_id: retained.command_id().unwrap().to_owned(),
                },
            })
            .unwrap();
        let preview = native
            .preview_command(session, continuation.command())
            .unwrap();
        let approval = native.approve(session, &preview).unwrap();
        let response = client
            .deliver_once_authorized(&continuation, &approval)
            .unwrap();
        assert!(matches!(
            response.status,
            crate::runtime_ipc::ResponseStatus::Accepted
                | crate::runtime_ipc::ResponseStatus::Deferred
                | crate::runtime_ipc::ResponseStatus::Unknown
                | crate::runtime_ipc::ResponseStatus::Observed
        ));
    }
    let paid = wait_payment(native, session, client, retained, deadline);
    assert_eq!(fs::read(request).unwrap(), prior);
    paid
}

#[test]
#[ignore = "child of the exact S08 live journey"]
fn restarted_original_writer_refuses() {
    assert_eq!(
        std::env::var("CEC_W04_W05_S08_STALE_ORIGINAL").as_deref(),
        Ok("1")
    );
    let fixture = LiveFixture::load();
    let env = fixture.environment();
    let password = password("a");
    let context = fixture.genesis.ledger().context();
    let opaque_id: Id = hex::decode(std::env::var("CEC_W04_W05_S08_ORIGINAL_BACKEND").unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let binding = AccountBinding {
        context: AccountContext::from_setup(&env),
        backend: cec_wallet_catalog::BackendReference {
            opaque_id,
            version: 1,
            genesis: fixture.genesis.ledger().genesis_hash(),
            configuration: context.config,
            profile: context.profile,
        },
    };
    let request = CreateWallet {
        command_id: [0x51; 16],
        directory: PathBuf::from(binding::OWNER_ROOT),
        transport: TransportMode::Off,
    };
    let (mut native, session) = NativeWallet::open(
        &root().join("a"),
        device_id("a"),
        credential(&password),
        &binding,
        &request,
        &env,
    )
    .unwrap();
    let selected = native.selected(&session).unwrap();
    let card = selected.retained_recovery_trust().unwrap();
    let config = fixture.config(selected, &card, &root().join("a.sock"));
    assert!(native.start(&session, config, parent_deadline()).is_err());
    assert!(native.close().unwrap().is_none());
}

fn check_restarted_original_writer(backend: Id) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "wallet_w04_w05_s08_native::journey::restarted_original_writer_refuses",
            "--ignored",
            "--test-threads=1",
        ])
        .env("CEC_W04_W05_S08_STALE_ORIGINAL", "1")
        .env("CEC_W04_W05_S08_ORIGINAL_BACKEND", hex::encode(backend))
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "S08 fresh original-owner process failed"
    );
    assert!(
        output
            .stdout
            .windows(b"1 passed; 0 failed".len())
            .any(|line| line == b"1 passed; 0 failed")
    );
}

fn parent_deadline() -> Instant {
    let cutoff: u128 = std::env::var("CEC_W04_W05_S08_DEADLINE_NS")
        .unwrap()
        .parse()
        .unwrap();
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) },
        0
    );
    let elapsed =
        u128::try_from(now.tv_sec).unwrap() * 1_000_000_000 + u128::try_from(now.tv_nsec).unwrap();
    let remaining: u64 = cutoff.checked_sub(elapsed).unwrap().try_into().unwrap();
    Instant::now() + Duration::from_nanos(remaining)
}

#[test]
#[ignore = "one fresh isolated S08 live journey with pinned workers"]
fn shared_writer_journey() {
    assert_eq!(std::env::var("CEC_W04_W05_S08").as_deref(), Ok("journey"));
    let deadline = parent_deadline();
    let resume_payment =
        std::env::var("CEC_W04_W05_S08_RESUME_PREFLIGHT").as_deref() == Ok("a-payment");
    let resume_b = matches!(
        std::env::var("CEC_W04_W05_S08_RESUME_PREFLIGHT").as_deref(),
        Ok("b-current" | "b-payment")
    );
    let resume_existing = resume_payment || resume_b;
    let fixture = Arc::new(LiveFixture::load());
    let env = fixture.environment();
    let a_password = password("a");
    let b_password = password("b");
    let mut a_vault = vault("a", &a_password);
    let mut b_vault = vault("b", &b_password);
    let (account, request, selected) = match std::env::var("CEC_W04_W05_S08_RESUME_PREFLIGHT") {
        Err(std::env::VarError::NotPresent) => fixture.initialize(&mut a_vault, &a_password),
        Ok(value)
            if value == "1"
                || value == "providers"
                || value == "a-payment"
                || value == "b-current"
                || value == "b-payment" =>
        {
            // Reopen only the retained enrollment before the first provider
            // grant or wallet runtime. An admitted payment or FENCE must use
            // its existing exact continuation.
            for path in [
                PathBuf::from(binding::RETURN_ROOT),
                root().join("p/send/active-device-fence"),
            ] {
                assert!(
                    !path.try_exists().unwrap(),
                    "S08 pre-provider continuation boundary"
                );
            }
            assert_eq!(
                Path::new(binding::IMPORT_ROOT).try_exists().unwrap(),
                resume_b
            );
            for path in [
                PathBuf::from(binding::OWNER_ROOT).join("writer-context"),
                PathBuf::from(binding::OWNER_ROOT).join("saved"),
                PathBuf::from(binding::OWNER_ROOT).join("runtime-client"),
                root().join("initial-share.cec"),
            ] {
                assert_eq!(
                    path.try_exists().unwrap(),
                    resume_existing,
                    "S08 exact original payment continuation boundary"
                );
            }
            for name in ["p/enrollment", "p/sa", "p/sb", "p/ra", "p/rb"] {
                assert_eq!(
                    root().join(name).try_exists().unwrap(),
                    value != "1",
                    "S08 exact provider continuation boundary",
                );
            }
            if value == "providers" || resume_existing {
                for name in ["p/sa", "p/sb", "p/ra", "p/rb"] {
                    assert!(root().join(name).join("config").is_file());
                    assert!(root().join(name).join("db").is_dir());
                }
                // Signed-domain reopening, original pair comparison and fresh
                // locked audits occur in the unchanged pinned coordinator.
                if !resume_existing {
                    assert_eq!(std::fs::read_dir(root().join("p/send")).unwrap().count(), 0);
                }
            }
            let request = CreateWallet {
                command_id: [0x51; 16],
                directory: PathBuf::from(binding::OWNER_ROOT),
                transport: TransportMode::Off,
            };
            let account = a_vault.verifier_diagnostic_account_binding(&env).unwrap();
            let selected = a_vault
                .selected_owner(credential(&a_password), &account, &request, &env)
                .unwrap();
            (account, request, selected)
        }
        _ => panic!("S08 pre-provider continuation selector"),
    };
    let selected = Arc::new(selected);
    let services = fixture.start_services(&selected);
    if !resume_b {
        fixture.bind_initial_writer(&selected);
    }
    let settings = fixture.settings(&selected);
    let floor = settings.required_until;
    let saved = selected.directory().join("saved");
    let kit = saved.join("original-kit.cec");
    let recovery_card = saved.join("original-card.cec");
    let card = if resume_existing {
        selected.retained_recovery_trust().unwrap()
    } else {
        let protection = selected
            .protect(&request, &env, settings, fixture.history_trust.clone())
            .unwrap();
        let card = protection.recovery_card();
        base::directory(&saved);
        selected
            .save_recovery(&protection, &kit, &recovery_card)
            .unwrap();
        card
    };

    let recipient_bundle = selected
        .read(
            &selected.directory().join("receive-bundle"),
            BUNDLE_BODY_LEN + 64,
        )
        .unwrap();
    let change_bundle = selected
        .read(
            &selected.directory().join("change-bundle"),
            BUNDLE_BODY_LEN + 64,
        )
        .unwrap();
    let initial_socket = root().join("a.sock");
    let initial_client = selected.directory().join("runtime-client");
    if !initial_client.exists() {
        base::directory(&initial_client);
    }
    let initial_config = || fixture.config(&selected, &card, &initial_socket);
    let checker = OfflineChecker {
        worker: fixture.roles["archive"].archive(),
        workspace: root().join("check"),
    };
    if !checker.workspace.exists() {
        base::directory(&checker.workspace);
    }
    if !resume_existing {
        a_vault
            .allocate_private_sibling(
                credential(&a_password),
                base::random(),
                base::random(),
                "S08 private sibling Q",
            )
            .unwrap();
        b_vault
            .allocate_private_initial(credential(&b_password))
            .unwrap();
    }
    let carrier_recipient = b_vault.import_recipient(credential(&b_password)).unwrap();
    let custody = b_vault.import_destination().unwrap();
    let capture = a_vault
        .capture_selected_spending(&request, &checker)
        .unwrap();
    let a_endpoint = Endpoint::derived(&selected, capture.authority()).unwrap();
    let expected = capture.authority().expectation(floor);
    capture.recheck().unwrap();
    drop(capture);
    drop(a_vault);
    drop(b_vault);

    let a_open = || {
        NativeWallet::open(
            &root().join("a"),
            device_id("a"),
            credential(&a_password),
            &account,
            &request,
            &env,
        )
        .unwrap()
    };
    let b_open = || {
        NativeWallet::open_methods(&root().join("b"), device_id("b"), credential(&b_password))
            .unwrap()
    };
    let (mut a, a_session) = a_open();
    let transfer = root().join("initial-share.cec");
    let receipt = if resume_existing {
        let b_vault = vault("b", &b_password);
        b_vault
            .reopen_imported_spending(credential(&b_password), &expected, &checker)
            .unwrap()
            .receipt()
            .clone()
    } else {
        let action = a
            .selected_spending_preview(
                &a_session,
                credential(&a_password),
                &request,
                base::random(),
                custody,
                &carrier_recipient,
                &transfer,
                floor,
                &checker,
            )
            .unwrap();
        let approval = action.transfer_approval().clone();
        assert!(approval.expected == expected);
        assert_eq!(
            a.export_selected_spending(
                &a_session,
                action,
                credential(&a_password),
                &request,
                &checker
            )
            .unwrap(),
            expected.authority_digest,
        );
        let mut b_vault = vault("b", &b_password);
        let view_crypto = fixture.roles["view_crypto"].archive();
        let view_scopes = fixture.roles["view_scopes"].archive();
        let helpers = PinnedHelpers::pin(
            &view_crypto.path,
            view_crypto.sha256,
            &view_scopes.path,
            view_scopes.sha256,
        )
        .unwrap();
        let imported = b_vault
            .import_spending_saved(
                credential(&b_password),
                &transfer,
                &approval,
                &ImportedAccountApproval {
                    request_id: approval.binding.request_id,
                    destination: custody,
                    recipient: approval.binding.recipient,
                    identity: expected.identity,
                    origin: ImportedOrigin::Spending,
                    authority_digest: expected.authority_digest,
                },
                &checker,
                &helpers,
            )
            .unwrap();
        assert_eq!(imported.status(), "INACTIVE_IMPORT");
        let receipt = imported.receipt().clone();
        drop(imported);
        drop(b_vault);
        receipt
    };
    let b_vault = vault("b", &b_password);
    let b_endpoint = Endpoint::imported(
        b_vault
            .shared_import_binding(credential(&b_password), &expected, &checker)
            .unwrap(),
    );
    drop(b_vault);
    let dispatch_bytes = Zeroizing::new(
        crate::secret_store::read_private(Path::new("/inputs/dispatch"), 32).unwrap(),
    );
    let dispatch = SigningKey::from_bytes(dispatch_bytes.as_slice().try_into().unwrap());
    let relationship = Relationship::pair(
        &a_endpoint,
        &b_endpoint,
        dispatch.verifying_key().to_bytes(),
    )
    .unwrap();
    let (mut b, b_session) = b_open();
    if resume_existing {
        assert!(Relationship::reopen(&a_endpoint).unwrap() == relationship);
        assert!(Relationship::reopen(&b_endpoint).unwrap() == relationship);
    } else {
        enroll(&a, &a_session, &a_endpoint, &relationship, &a_password);
        enroll(&b, &b_session, &b_endpoint, &relationship, &b_password);
    }
    let catalog_hashes = ["a", "b"].map(|device| {
        <Id>::from(Sha256::digest(
            fs::read(root().join(device).join("catalog/catalog.enc")).unwrap(),
        ))
    });
    let vault_selections = ["a", "b"].map(|device| {
        <Id>::from(Sha256::digest(
            fs::read(
                root()
                    .join(device)
                    .join(cec_abci::local_custody::VAULT_DIRECTORY)
                    .join("CURRENT"),
            )
            .unwrap(),
        ))
    });
    assert!(
        b.preview_shared_writer_enrollment(&b_session, &a_endpoint, &relationship)
            .is_err()
    );

    let paid_a = if resume_b {
        None
    } else {
        eprintln!("S08 stage=A_PAYMENT");
        a.start(&a_session, initial_config(), deadline).unwrap();
        let a_client = a
            .runtime_client(&a_session, &initial_socket, &initial_client)
            .unwrap();
        // The retained Confirm already binds the originally authenticated routes.
        // Resume observes that original command before admitting any continuation.
        if !resume_payment {
            verify_recipient(
                &a,
                &a_session,
                &a_client,
                card.receive_root,
                &recipient_bundle,
                deadline,
            );
            verify_recipient(
                &a,
                &a_session,
                &a_client,
                card.change_root,
                &change_bundle,
                deadline,
            );
        }
        let payment = if resume_payment {
            continue_original_payment(&a, &a_session, &a_client, &initial_client, deadline)
        } else {
            payment(
                &a,
                &a_session,
                &a_client,
                quote(&a_client, card.receive_root, 5),
                deadline,
            )
        };
        drop(a_client);
        Some(payment)
    };

    let enrollment =
        crate::secret_store::read_private(&root().join("p/enrollment"), 16384).unwrap();
    let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&enrollment).unwrap();
    let endpoint = root().join("p/c.sock");
    let b_socket = root().join("b.sock");
    let b_client_state = Path::new(binding::IMPORT_ROOT).join("runtime-client");
    let b_coordinator = |holder: Option<LocalHolder>| {
        let prepare_fixture = fixture.clone();
        let configure_fixture = fixture.clone();
        let b_card = card.clone();
        let prepare_card = card.clone();
        let b_password = b_password.clone();
        let b_expected = expected.clone();
        let b_socket = b_socket.clone();
        let checker = OfflineChecker {
            worker: fixture.roles["archive"].archive(),
            workspace: checker.workspace.clone(),
        };
        Coordinator::new(
            pair.clone(),
            endpoint.clone(),
            holder,
            move |id, generation| {
                let pending = vault("b", &b_password).prepare_shared_import(
                    credential(&b_password),
                    &b_expected,
                    &checker,
                    id,
                    generation,
                )?;
                let mut restore = restore_request(
                    &prepare_fixture,
                    &prepare_card,
                    root().join("unused-original-kit"),
                    binding::IMPORT_ROOT,
                );
                restore.destination = pending.directory().to_owned();
                Ok((pending, restore))
            },
            move |owner| Ok(configure_fixture.restored_config(owner, &b_card, &b_socket)),
        )
    };
    if resume_b {
        drop(a);
        b.close().unwrap();
        assert!(
            !selected
                .financial_keyring()
                .join(crate::native_session::shared_writer::INCOMPLETE)
                .exists()
        );
    } else {
        eprintln!("S08 stage=FIRST_HANDOFF_LOST_REPLY");
        {
            let a = Arc::new(Mutex::new((a, a_session)));
            let mut coordinator = b_coordinator(Some(LocalHolder::new(
                a.clone(),
                a_endpoint.clone(),
                dispatch.clone(),
            )));
            coordinator.lose_next_reply();
            b.use_shared_writer(
                &b_session,
                b_endpoint.clone(),
                relationship.clone(),
                coordinator,
            )
            .unwrap();
            assert!(matches!(
                b.start(&b_session, initial_config(), deadline),
                Err(WalletError::PersistenceUncertain)
            ));
            b.close().unwrap();
            drop(a);
        }

        eprintln!("S08 stage=RECONCILE");
        let first_id = b_endpoint.retained_incoming(1).unwrap().unwrap();
        let first = Operation::reopen(&b_endpoint, &relationship, &pair, first_id).unwrap();
        first
            .reconcile_source(
                &a_endpoint,
                &b_endpoint,
                &relationship,
                &pair,
                &endpoint,
                &selected.financial_keyring(),
                deadline,
            )
            .unwrap();
    }
    let first_id = b_endpoint.retained_incoming(1).unwrap().unwrap();
    let first = Operation::reopen(&b_endpoint, &relationship, &pair, first_id).unwrap();
    eprintln!("S08 stage=SOURCE_DENIED_B_PAYMENT");
    peer::run(&expected, &recipient_bundle, &change_bundle);
    let (mut b, b_session) = b_open();
    b.use_shared_writer(
        &b_session,
        b_endpoint.clone(),
        relationship.clone(),
        b_coordinator(None),
    )
    .unwrap();
    b.start_shared(&b_session, deadline).unwrap();
    let b_client = b
        .runtime_client(&b_session, &b_socket, &b_client_state)
        .unwrap();
    let paid_b = peer::payment_result(&b_client);
    let paid_a = paid_a.unwrap_or_else(|| {
        let original_data = RuntimeClient::open_protected(
            &initial_socket,
            &initial_client,
            selected.records().clone(),
        )
        .unwrap();
        let retained = original_confirmation(&original_data, &initial_client);
        original_data
            .validate_original_contact_attempt(&retained)
            .unwrap();
        let crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
            operation: crate::pndr_api::Command::Confirm { command_id, quote },
        } = retained.command()
        else {
            unreachable!()
        };
        let operation = loop {
            assert!(
                Instant::now() < deadline,
                "S08 original A observation remained guarded"
            );
            if let Ok(crate::pndr_api::Response::Operation { operation }) = b_client
                .contact_payment(crate::pndr_api::Command::Query {
                    command_id: command_id.clone(),
                })
            {
                break operation;
            }
            std::thread::sleep(Duration::from_millis(500));
        };
        assert!(operation.financial == crate::pndr_api::FinancialState::VerifiedFinal);
        assert_eq!(operation.command_id.as_deref(), Some(command_id.as_str()));
        assert!(operation.legs == quote.payments());
        assert_eq!(operation.fee, Some(quote.fee));
        Payment {
            retained,
            settled: operation,
        }
    });
    assert_ne!(
        paid_a.settled.transaction_id_hex,
        paid_b.settled.transaction_id_hex
    );
    assert_ne!(
        paid_a.retained.request_sha256_hex(),
        paid_b.retained.request_sha256_hex()
    );
    drop(b_client);

    eprintln!("S08 stage=RESTARTED_SOURCE_REFUSAL");
    check_restarted_original_writer(account.backend.opaque_id);

    eprintln!("S08 stage=RETURN");
    let (mut returned, returned_session) = a_open();
    let return_socket = root().join("return.sock");
    let return_coordinator = |holder: Option<LocalHolder>| {
        let prepare_fixture = fixture.clone();
        let configure_fixture = fixture.clone();
        let prepare_card = card.clone();
        let runtime_card = card.clone();
        let recovery_card = recovery_card.clone();
        let kit = kit.clone();
        let selected = selected.clone();
        let socket = return_socket.clone();
        Coordinator::new(
            pair.clone(),
            endpoint.clone(),
            holder,
            move |id, generation| {
                let mut restore = restore_request(
                    &prepare_fixture,
                    &prepare_card,
                    kit.clone(),
                    binding::RETURN_ROOT,
                );
                restore.destination =
                    binding::operation_destination(binding::RETURN_ROOT, id, generation)
                        .map_err(|_| WalletError::RecoveryGuarded)?;
                let pending =
                    selected.prepare_shared_return(&restore, &recovery_card, id, generation)?;
                Ok((pending, restore))
            },
            move |owner| Ok(configure_fixture.restored_config(owner, &runtime_card, &socket)),
        )
    };
    let holder = Arc::new(Mutex::new((b, b_session)));
    returned
        .use_shared_writer(
            &returned_session,
            a_endpoint.clone(),
            relationship.clone(),
            return_coordinator(Some(LocalHolder::new(
                holder.clone(),
                b_endpoint.clone(),
                dispatch,
            ))),
        )
        .unwrap();
    returned
        .start(&returned_session, initial_config(), deadline)
        .unwrap();
    base::directory(&Path::new(binding::RETURN_ROOT).join("runtime-client"));
    let client = returned
        .runtime_client(
            &returned_session,
            &return_socket,
            &Path::new(binding::RETURN_ROOT).join("runtime-client"),
        )
        .unwrap();
    verify_recipient(
        &returned,
        &returned_session,
        &client,
        card.receive_root,
        &recipient_bundle,
        deadline,
    );
    let returned_quote = quote(&client, card.receive_root, 5);
    assert!(returned_quote.valid());
    let final_height = client.status_details().unwrap().verified_height;
    // A's receipt was spendable at settlement. B may have used that
    // receipt's outputs in the second payment before returning the writer.
    let latest = paid_b.settled.transaction_id_hex.as_ref().unwrap();
    assert!(client.received_spendability(latest).unwrap().spendable());
    drop(client);
    returned.close().unwrap();
    drop(holder);

    let (mut stale_b, stale_b_session) = b_open();
    let pending_b = vault("b", &b_password)
        .prepare_shared_import(credential(&b_password), &expected, &checker, first_id, 1)
        .unwrap();
    let restore_b = restore_request(
        &fixture,
        &card,
        root().join("unused-original-kit"),
        binding::IMPORT_ROOT,
    );
    let stale_b_owner = first
        .restore(
            &b_endpoint,
            &relationship,
            &pair,
            &endpoint,
            pending_b,
            restore_b,
            |owner| Ok(fixture.restored_config(owner, &card, &b_socket)),
            deadline,
        )
        .unwrap();
    assert!(
        stale_b
            .start_retained_shared_for_test(&stale_b_session, stale_b_owner, deadline)
            .is_err()
    );
    stale_b.close().unwrap();

    let (mut reopened, reopened_session) = a_open();
    reopened
        .use_shared_writer(
            &reopened_session,
            a_endpoint.clone(),
            relationship.clone(),
            return_coordinator(None),
        )
        .unwrap();
    reopened
        .start(&reopened_session, initial_config(), deadline)
        .unwrap();
    let reopened_client = reopened
        .runtime_client(
            &reopened_session,
            &return_socket,
            &Path::new(binding::RETURN_ROOT).join("runtime-client"),
        )
        .unwrap();
    assert!(quote(&reopened_client, card.receive_root, 5).valid());
    drop(reopened_client);
    reopened.close().unwrap();
    audit_payments(&fixture, &paid_a, &paid_b, final_height, deadline);

    for (index, device) in ["a", "b"].into_iter().enumerate() {
        assert_eq!(
            <Id>::from(Sha256::digest(
                fs::read(root().join(device).join("catalog/catalog.enc")).unwrap()
            )),
            catalog_hashes[index],
        );
        assert_eq!(
            <Id>::from(Sha256::digest(
                fs::read(
                    root()
                        .join(device)
                        .join(cec_abci::local_custody::VAULT_DIRECTORY)
                        .join("CURRENT")
                )
                .unwrap()
            )),
            vault_selections[index],
        );
    }
    let b_vault = vault("b", &b_password);
    assert!(
        b_vault
            .reopen_imported_spending(credential(&b_password), &expected, &checker)
            .unwrap()
            .receipt()
            == &receipt
    );
    base::save(
        &root().join("S08-result.json"),
        &serde_json::json!({
            "schema":"cec-wallet-w04-w05-s08-native-result-v1",
            "payments":[
                {"transaction":paid_a.settled.transaction_id_hex,"fee":paid_a.settled.fee,"amount":5},
                {"transaction":paid_b.settled.transaction_id_hex,"fee":paid_b.settled.fee,"amount":7}
            ],
            "first_operation":hex::encode(first_id),
            "lost_reply_reconciled":true,
            "source_denied_destination_process":true,
            "fresh_stale_original_process_refused":true,
            "stale_destination_owner_refused":true,
            "returned_quote":returned_quote.quote_id,
            "current_owner_reopened":true,
            "private_allocations_unchanged":true,
            "authenticated_final_height":final_height,
            "verified_payment_fees":2
        }),
    );
    drop(services);
}
