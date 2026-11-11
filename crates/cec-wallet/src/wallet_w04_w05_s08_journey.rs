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
    let fixture = Arc::new(LiveFixture::load());
    let env = fixture.environment();
    let a_password = password("a");
    let b_password = password("b");
    let mut a_vault = vault("a", &a_password);
    let mut b_vault = vault("b", &b_password);
    let (account, request, selected) = match std::env::var("CEC_W04_W05_S08_RESUME_PREFLIGHT") {
        Err(std::env::VarError::NotPresent) => fixture.initialize(&mut a_vault, &a_password),
        Ok(value) if value == "1" => {
            // Reopen only the retained enrollment before the first provider
            // grant or wallet runtime. An admitted payment or FENCE must use
            // its existing exact continuation.
            for path in [
                PathBuf::from(binding::OWNER_ROOT).join("writer-context"),
                PathBuf::from(binding::OWNER_ROOT).join("saved"),
                PathBuf::from(binding::OWNER_ROOT).join("runtime-client"),
                PathBuf::from(binding::IMPORT_ROOT),
                PathBuf::from(binding::RETURN_ROOT),
                root().join("initial-share.cec"),
                root().join("p/enrollment"),
                root().join("p/sa"),
                root().join("p/sb"),
                root().join("p/ra"),
                root().join("p/rb"),
            ] {
                assert!(
                    !path.try_exists().unwrap(),
                    "S08 pre-provider continuation boundary"
                );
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
    fixture.bind_initial_writer(&selected);
    let settings = fixture.settings(&selected);
    let floor = settings.required_until;
    let protection = selected
        .protect(&request, &env, settings, fixture.history_trust.clone())
        .unwrap();
    let card = protection.recovery_card();
    let saved = selected.directory().join("saved");
    base::directory(&saved);
    let kit = saved.join("original-kit.cec");
    let recovery_card = saved.join("original-card.cec");
    selected
        .save_recovery(&protection, &kit, &recovery_card)
        .unwrap();
    drop(protection);

    let recipient_bundle = selected
        .read(
            &selected.directory().join("receive-bundle"),
            BUNDLE_BODY_LEN + 64,
        )
        .unwrap();
    let initial_socket = root().join("a.sock");
    let initial_client = selected.directory().join("runtime-client");
    base::directory(&initial_client);
    let initial_config = || fixture.config(&selected, &card, &initial_socket);
    let checker = OfflineChecker {
        worker: fixture.roles["archive"].archive(),
        workspace: root().join("check"),
    };
    base::directory(&checker.workspace);
    let (sibling_id, sibling_scope) = (base::random(), base::random());
    let sibling = a_vault
        .allocate_private_sibling(
            credential(&a_password),
            sibling_id,
            sibling_scope,
            "S08 private sibling Q",
        )
        .unwrap();
    let private_b = b_vault
        .allocate_private_initial(credential(&b_password))
        .unwrap();
    let carrier_recipient = b_vault.import_recipient(credential(&b_password)).unwrap();
    let custody = b_vault.import_destination().unwrap();
    let capture = a_vault
        .capture_selected_spending(&request, &checker)
        .unwrap();
    let a_endpoint = Endpoint::derived(&selected, capture.authority()).unwrap();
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
    let expected = approval.expected.clone();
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
    let b_endpoint = Endpoint::imported(
        b_vault
            .shared_import_binding(credential(&b_password), &expected, &checker)
            .unwrap(),
    );
    drop(imported);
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
    enroll(&a, &a_session, &a_endpoint, &relationship, &a_password);
    enroll(&b, &b_session, &b_endpoint, &relationship, &b_password);
    assert!(
        b.preview_shared_writer_enrollment(&b_session, &a_endpoint, &relationship)
            .is_err()
    );

    eprintln!("S08 stage=A_PAYMENT");
    a.start(&a_session, initial_config(), deadline).unwrap();
    let a_client = a
        .runtime_client(&a_session, &initial_socket, &initial_client)
        .unwrap();
    verify_recipient(
        &a,
        &a_session,
        &a_client,
        card.receive_root,
        &recipient_bundle,
        deadline,
    );
    let paid_a = payment(
        &a,
        &a_session,
        &a_client,
        quote(&a_client, card.receive_root, 5),
        deadline,
    );
    drop(a_client);

    let enrollment =
        crate::secret_store::read_private(&root().join("p/enrollment"), 16384).unwrap();
    let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&enrollment).unwrap();
    let endpoint = root().join("p/c.sock");
    eprintln!("S08 stage=FIRST_HANDOFF_LOST_REPLY");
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
            move |id| {
                let pending = vault("b", &b_password).prepare_shared_import(
                    credential(&b_password),
                    &b_expected,
                    &checker,
                    id,
                )?;
                let restore = restore_request(
                    &prepare_fixture,
                    &prepare_card,
                    root().join("unused-original-kit"),
                    binding::IMPORT_ROOT,
                );
                Ok((pending, restore))
            },
            move |owner, _| Ok(configure_fixture.restored_config(owner, &b_card, &b_socket)),
        )
    };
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
    let (mut b, b_session) = b_open();
    b.use_shared_writer(
        &b_session,
        b_endpoint.clone(),
        relationship.clone(),
        b_coordinator(None),
    )
    .unwrap();
    b.start(&b_session, initial_config(), deadline).unwrap();
    base::directory(&b_client_state);
    let b_client = b
        .runtime_client(&b_session, &b_socket, &b_client_state)
        .unwrap();
    eprintln!("S08 stage=B_PAYMENT");
    verify_recipient(
        &b,
        &b_session,
        &b_client,
        card.receive_root,
        &recipient_bundle,
        deadline,
    );
    let paid_b = payment(
        &b,
        &b_session,
        &b_client,
        quote(&b_client, card.receive_root, 7),
        deadline,
    );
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
            move |id| {
                let restore = restore_request(
                    &prepare_fixture,
                    &prepare_card,
                    kit.clone(),
                    binding::RETURN_ROOT,
                );
                let pending = selected.prepare_shared_return(&restore, &recovery_card, id)?;
                Ok((pending, restore))
            },
            move |owner, _| Ok(configure_fixture.restored_config(owner, &runtime_card, &socket)),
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
        .prepare_shared_import(credential(&b_password), &expected, &checker, first_id)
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

    let mut a_vault = vault("a", &a_password);
    assert!(
        a_vault
            .allocate_private_sibling(
                credential(&a_password),
                sibling_id,
                sibling_scope,
                "S08 private sibling Q",
            )
            .unwrap()
            == sibling
    );
    let mut b_vault = vault("b", &b_password);
    assert!(
        b_vault
            .allocate_private_initial(credential(&b_password))
            .unwrap()
            == private_b
    );
    assert!(
        b_vault
            .reopen_imported_spending(credential(&b_password), &expected, &checker)
            .unwrap()
            .receipt()
            == &receipt
    );
    drop(services);
}
