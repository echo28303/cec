//! Independent signed public accounting and stopped installed-wallet evidence.
use super::*;
use cec_nam::operation::AdmissionPolicy;
use cec_wallet::{
    installed_setup::{INSTALLED_PASSWORD_SLOT, InstalledSetup},
    native_setup::{BackupAdvice, CreatedWallet, Stage},
    pndr_api::{Command as ContactCommand, Response as ContactResponse},
    runtime_client::{OriginalDeliveryEvidence, RuntimeClient},
    runtime_ipc::{ResponseStatus, TypedRuntimeCommand},
};
use zeroize::Zeroizing;

pub(super) fn audit(env: &SetupEnvironment<'_>, incoming_tx_hex: &str, outgoing_tx_hex: &str) {
    let expected = [incoming_tx_hex, outgoing_tx_hex];
    assert_ne!(expected[0], expected[1]);
    audit_selected(env, &expected);
}

pub(super) fn audit_empty_installation(env: &SetupEnvironment<'_>) {
    assert_eq!(fixture(), Fixture::InstalledWallet);
    audit_selected(env, &[]);
}

fn audit_selected(env: &SetupEnvironment<'_>, selected: &[&str]) {
    let started = Instant::now();
    let expected = selected.iter().map(|&text| {
        let id = cec_api::id(text).expect("canonical payment identity");
        assert_eq!(hex::encode(id), text);
        id
    }).collect::<Vec<_>>();
    let latest = fs::read_dir(env.history_blocks)
        .unwrap()
        .filter_map(|entry| {
            let name = entry.unwrap().file_name();
            let name = name.to_str()?;
            let height: u64 = name
                .strip_prefix("commit-")?
                .strip_suffix(".json")?
                .parse()
                .ok()?;
            (name == format!("commit-{height}.json")).then_some(height)
        })
        .max()
        .expect("signed successor file");
    let height = latest.checked_sub(1).expect("nonzero signed cut");
    assert!(height >= 10);
    let replay = VerifiedReplay::replay_until(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        height,
        Instant::now() + Duration::from_secs(300),
    )
    .expect("independent signed replay");
    let successor = replay
        .verify_follow_on_until(
            &env.genesis,
            env.history_helper,
            env.engine_genesis,
            env.history_blocks,
            Instant::now() + Duration::from_secs(120),
        )
        .expect("independent signed successor");
    assert_eq!(successor.height, latest);
    let ledger = replay.ledger();
    assert!(ledger.descriptor().dpos_s06_local());
    let payments = ledger.committed_payments();
    assert_eq!(payments.len(), expected.len());
    let staking = ledger.staking().expect("selected DPoS accounting");
    let mut total_fee = 0_u128;
    let mut joined = Vec::new();
    for (committed, expected_id) in payments.iter().zip(&expected) {
        let payment = committed.payment();
        assert_eq!(payment.tx_id(), expected_id);
        assert_eq!(ledger.applied()[expected_id].0, committed.height());
        assert_eq!(payment.nullifiers().len(), 1);
        assert_eq!(
            ledger.spends().get(&payment.nullifiers()[0]),
            Some(expected_id)
        );
        assert_eq!(payment.commitments().len(), 2);
        let candidate = Candidate::decode(payment.bytes()).expect("canonical signed candidate");
        assert_eq!(candidate.identity().unwrap(), *expected_id);
        assert!(matches!(candidate.body.kind, Kind::Transfer));
        assert!(matches!(
            candidate.body.admission,
            AdmissionPolicy::HistoricalNam2
        ));
        assert!(!candidate.proof.is_empty());
        let inclusion_index = usize::try_from(committed.height() - 1).unwrap();
        let inclusion = &replay.blocks()[inclusion_index];
        let following = replay
            .blocks()
            .get(inclusion_index + 1)
            .unwrap_or(&successor);
        assert_eq!(following.height, inclusion.height + 1);
        let funded = staking.funding_record(inclusion.height).unwrap();
        assert_eq!(funded.fee_atoms, payment.fee());
        total_fee += u128::from(funded.fee_atoms);
        for (index, commitment) in payment.commitments().iter().enumerate() {
            assert_eq!(
                ledger.commitments()[committed.first_position() as usize + index],
                *commitment
            );
        }
        joined.push(json!({
            "candidate": hex::encode(expected_id),
            "candidate_sha256": hex::encode(Sha256::digest(payment.bytes())),
            "proof_sha256": hex::encode(Sha256::digest(&candidate.proof)),
            "proof_bytes": candidate.proof.len(),
            "nullifiers": payment.nullifiers().iter().map(hex::encode).collect::<Vec<_>>(),
            "first_position": committed.first_position(),
            "commitments": payment.commitments().iter().map(hex::encode).collect::<Vec<_>>(),
            "height": inclusion.height,
            "block_hash": hex::encode(inclusion.block_hash),
            "state_hash": hex::encode(inclusion.state_hash),
            "signed_successor_height": following.height,
            "signed_successor_hash": hex::encode(following.block_hash),
            "fee_atoms": payment.fee(),
            "block_subsidy_atoms": funded.reward_atoms,
        }));
    }
    if expected.len() == 2 {
        assert!(payments[0].height() < payments[1].height());
    }
    assert_eq!(ledger.spends().len(), expected.len());
    assert_eq!(staking.funded_fee_atoms(), total_fee);
    assert_eq!(ledger.collected_fees(), 0);
    let (output, schema) = if fixture() == Fixture::GuiS25 {
        let source: Value = load("s25-source-stopped-accounting.json");
        assert_eq!(source["schema"], "cec-wallet-gui-s25-source-stopped-accounting-v1");
        assert_eq!(source["funding_candidate"], selected[0]);
        assert!(
            source["funding_output_commitment"]
                == hex::encode(payments[0].payment().commitments()[0])
                && source["funding_output_nullifier"]
                    == hex::encode(payments[1].payment().nullifiers()[0]),
            "recovered payment must spend the authenticated source note"
        );
        assert!(
            source["authenticated_checkpoint"]["height"].as_u64().unwrap() < payments[1].height()
        );
        assert_eq!(payments[0].payment().fee(), FEE);
        assert_eq!(payments[1].payment().fee(), FEE);
        (
            "s25-signed-accounting.json",
            "cec-wallet-gui-s25-signed-accounting-v1",
        )
    } else if fixture() == Fixture::InstalledWallet && expected.is_empty() {
        (
            "installed-empty-signed-accounting.json",
            "cec-wallet-installed-empty-signed-accounting-v1",
        )
    } else {
        (
            "s18-signed-accounting.json",
            "cec-wallet-gui-s18-signed-accounting-v1",
        )
    };
    let context = ledger.context();
    save(
        output,
        &json!({
            "schema": schema,
            "elapsed_ms": started.elapsed().as_millis(),
            "height": height,
            "state_hash": hex::encode(ledger.state_hash()),
            "block_hash": hex::encode(replay.native_tip()),
            "signed_successor_height": successor.height,
            "signed_successor_hash": hex::encode(successor.block_hash),
            "engine_genesis_sha256": hex::encode(replay.engine_genesis_sha256()),
            "genesis": hex::encode(ledger.genesis_hash()),
            "network": hex::encode(context.network),
            "configuration": hex::encode(context.config),
            "profile": hex::encode(context.profile),
            "payments": joined,
            "spent_nullifiers": ledger.spends().len(),
            "initial_issued_atoms": env.genesis.ledger().issued().to_string(),
            "issued_atoms": ledger.issued().to_string(),
            "funded_subsidy_atoms": staking.funded_subsidy_atoms().to_string(),
            "funded_fee_atoms": total_fee.to_string(),
            "residual_fee_holding_atoms": ledger.collected_fees().to_string(),
        }),
    );
}

fn open_installed_audit_owner(
    env: &SetupEnvironment<'_>,
    install: &InstalledSetup,
    installation_digest: Id,
) -> (NativeSetup, CreatedWallet, CreateWallet) {
    let password = Zeroizing::new(fs::read(root().join("audit-password")).unwrap());
    open_installed_owner(env, install, installation_digest, &password)
}

fn open_installed_owner(
    env: &SetupEnvironment<'_>,
    install: &InstalledSetup,
    installation_digest: Id,
    password: &[u8],
) -> (NativeSetup, CreatedWallet, CreateWallet) {
    assert!(install.supports_managed());
    let context = AccountContext::from_setup(env);
    assert!(AccountContext::from_setup(&install.environment()) == context);
    let source = install.owner_directory();
    let credential = || Credential::Password {
        slot: INSTALLED_PASSWORD_SLOT,
        password,
    };
    let mut setup = NativeSetup::open_password_create(
        &install.installation_directory().join("onboarding-intent"),
        source,
        INSTALLED_PASSWORD_SLOT,
        context,
        installation_digest,
    )
    .unwrap();
    let opening = setup.begin_created_wallet_opening().unwrap();
    drop(setup.open_created_root(credential()).unwrap());
    let (create_command, backend) = setup.created_route_ids().unwrap();
    let request = CreateWallet {
        command_id: create_command,
        directory: source.join("account"),
        transport: TransportMode::Off,
    };
    let created = setup
        .attach_created_wallet(
            opening,
            credential(),
            &install.account_binding(backend),
            &request,
            &install.environment(),
            NetworkConfiguration::new_isolated(
                context.network,
                "Isolated CEC network".into(),
                context,
            )
            .unwrap(),
        )
        .unwrap();
    let progress = setup.progress().unwrap();
    assert!(progress.initial_allocated && !progress.paused && !progress.pending_original);
    assert_eq!(progress.stage, Stage::Receiving);
    if fixture() != Fixture::GuiS25 {
        assert_eq!(progress.backup, BackupAdvice::Postponed);
    }
    assert!(created.wallet.runtime_is_finished());
    (setup, created, request)
}

fn load_operational(installation: &str, issuer: &str, instance: &str) -> (InstalledSetup, Id) {
    assert_eq!(fixture(), Fixture::InstalledWallet);
    let digest = |value: &str| {
        let value_bytes = cec_api::id(value).unwrap();
        assert!(value_bytes != [0; 32] && hex::encode(value_bytes) == value, "expected a canonical launch identity");
        value_bytes
    };
    let selection = digest(installation);
    let path = root().join("public-retained/installation.json");
    (
        InstalledSetup::load_operational(&path, selection, digest(issuer), digest(instance)).unwrap(),
        selection,
    )
}

pub(super) fn reproject_owner(env: &SetupEnvironment<'_>, installation: &str, issuer: &str, instance: &str) {
    let (install, selection) = load_operational(installation, issuer, instance);
    let password = installed_password_from_stdin();
    let (_, mut created, _) = open_installed_owner(env, &install, selection, &password);
    drop(password);
    assert!(!root().join("runtime/account/actor.sock").exists());
    install.reproject_provider_bootstrap(&created.wallet, &created.session).unwrap();
    assert!(created.wallet.close().unwrap().is_none());
}

pub(super) fn audit_empty_installed_owner(
    env: &SetupEnvironment<'_>, installation: &str, issuer: &str, instance: &str,
) {
    let (install, selection) = load_operational(installation, issuer, instance);
    let password = installed_password_from_stdin();
    let (_, mut created, request) = open_installed_owner(env, &install, selection, &password);
    drop(password);
    let actor = root().join("runtime/account/actor.sock");
    assert!(!actor.exists());
    let state = request.directory.join("runtime-client");
    let client = created.wallet.runtime_client(&created.session, &actor, &state).unwrap();
    let mut checked = 0;
    for entry in fs::read_dir(&state).unwrap() {
        let path = entry.unwrap().path();
        if !path.file_name().and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(".request.json"))
        {
            continue;
        }
        let retained = client.load_retained_file(&path).unwrap();
        assert!(!matches!(retained.command(), TypedRuntimeCommand::ContactPayment {
            operation: ContactCommand::Confirm { .. }
                | ContactCommand::Reserve { .. }
                | ContactCommand::Contribute { .. }
                | ContactCommand::Supply { .. }
                | ContactCommand::Continue { .. },
        }), "unexpected retained financial request in the new installation");
        checked += 1;
    }
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    drop(client);
    assert!(created.wallet.close().unwrap().is_none());
    save("installed-empty-owner-accounting.json", &json!({
        "schema": "cec-wallet-installed-empty-owner-accounting-v1",
        "installation_sha256": installation,
        "authenticated_retained_requests": checked,
        "retained_financial_requests": 0,
        "auditor_financial_dispatches": 0,
    }));
}

pub(super) fn installed_expiry_audit(
    env: &SetupEnvironment<'_>,
    signed_height: u64,
    signed_hash: &str,
) {
    installed_receipts_at_cut(env, signed_height, signed_hash, S21_SELECTION);
}

pub(super) fn installed_receipt_audit(
    env: &SetupEnvironment<'_>,
    signed_height: u64,
    signed_hash: &str,
) {
    installed_receipts_at_cut(env, signed_height, signed_hash, S22_SELECTION);
}

pub(super) fn installed_warm_audit(env: &SetupEnvironment<'_>, signed_height: u64, signed_hash: &str) {
    installed_receipts_at_cut(env, signed_height, signed_hash, S23_SELECTION);
}

pub(super) fn installed_s25_source_audit(
    env: &SetupEnvironment<'_>,
    signed_height: u64,
    signed_hash: &str,
) {
    assert_eq!(fixture(), Fixture::GuiS25);
    installed_receipts_at_cut(env, signed_height, signed_hash, S25_SELECTION);
}

pub(super) fn installed_s25_source_catalog(env: &SetupEnvironment<'_>) {
    assert_eq!(fixture(), Fixture::GuiS25);
    let installation = root().join("public-retained/installation.json");
    let digest = sha(&installation);
    let install = InstalledSetup::load(&installation, digest).unwrap();
    assert!(install.supports_financial_recovery());
    let (setup, mut created, request) = open_installed_audit_owner(env, &install, digest);
    let password = Zeroizing::new(fs::read(root().join("audit-password")).unwrap());
    let opening = setup
        .begin_created_backup_catalog(&created.wallet, &created.session, &request)
        .unwrap();
    let (mut catalog, session) = opening
        .open_installed_source(
            Credential::Password { slot: INSTALLED_PASSWORD_SLOT, password: &password },
            [root().join("q/sa/m.sock"), root().join("q/sb/m.sock")],
        )
        .unwrap();
    let current = catalog.current_writer_snapshot(&session).unwrap();
    let decision = current.decision();
    let floor = decision.floor();
    assert_eq!(floor.head, decision.head());
    let projection = json!({
        "schema": "cec-wallet-gui-s25-source-catalog-current-v1",
        "installation_sha256": hex::encode(digest),
        "head": hex::encode(decision.head()),
        "generation": decision.state().generation,
        "epoch": decision.epoch(),
        "index": floor.index,
        "lineage": hex::encode(decision.enrollment().identity().unwrap()),
    });
    catalog.lock();
    drop(catalog);
    assert!(created.wallet.close().unwrap().is_none());
    save("trust/source-catalog-current.json", &projection);
}

fn save_s25_recovery_inputs(
    env: &SetupEnvironment<'_>,
    install: &InstalledSetup,
    wallet: &NativeWallet,
    session: &Session,
) {
    let password = Zeroizing::new(fs::read(root().join("audit-password")).unwrap());
    let inputs = wallet
        .fixture_gui_s25_recovery_inputs(
            session, env, install,
            Credential::Password { slot: INSTALLED_PASSWORD_SLOT, password: &password },
        )
        .unwrap();
    let trust = root().join("trust");
    put(&trust.join("change-bundle"), &inputs.change_bundle);
    put(&trust.join("receiver-endpoint-evidence"), &inputs.receiver_evidence);
    save("trust/source-financial-writer.json", &inputs.source_writer_evidence);
    save(
        "trust/source-recovery-public-projection.json",
        &json!({
            "schema": "cec-wallet-gui-s25-source-recovery-public-projection-v1",
            "installation_sha256": hex::encode(install.selection_digest()),
            "account": {
                "row": 0,
                "version": inputs.path.version.as_u16(),
                "network_namespace_hex": hex::encode(inputs.path.network_namespace),
                "account_index": inputs.path.account_index,
                "purpose": inputs.path.purpose.as_u16(),
                "original_hex": hex::encode(inputs.card.original),
                "receive_root_hex": hex::encode(inputs.card.receive_root),
                "change_root_hex": hex::encode(inputs.card.change_root),
                "required_until": inputs.card.required_until,
            },
            "change_bundle_sha256": hex::encode(Sha256::digest(&inputs.change_bundle)),
            "receiver_endpoint_evidence_sha256": hex::encode(Sha256::digest(&inputs.receiver_evidence)),
        }),
    );
}

fn installed_receipts_at_cut(
    env: &SetupEnvironment<'_>,
    signed_height: u64,
    signed_hash: &str,
    schema: &str,
) {
    use cec_wallet::{
        asset_activity::{AssetActivityAssociation, AssetActivityCoverage},
        native_network::{
            NativeActivityFilter,
            presentation::{AssetActivityObservation, PresentationOwner},
        },
        pndr_api::{ActivityDirection, FinancialState, Freshness},
    };

    let selection: Value = load("selection.json");
    assert_eq!(selection["qualification"]["schema"], schema);
    let renewed = schema == S22_SELECTION;
    let path = root().join("public-retained/installation.json");
    let installation_digest = sha(&path);
    let install = InstalledSetup::load(&path, installation_digest).unwrap();
    let interval = install.initial_managed_interval().unwrap();
    let (_, valid_until) = interval;
    if matches!(schema, S23_SELECTION | S25_SELECTION) {
        if schema == S25_SELECTION {
            assert_eq!(interval, original_action_interval());
        }
        if schema == S23_SELECTION {
            assert!(now() < valid_until);
        }
        assert!(!root().join("admission/managed-successor-01.json").exists());
    } else {
        assert!(now() >= valid_until);
    }
    let funding: Value = load("peer-incoming-settlement.json");
    let funding_height = funding["height"].as_u64().unwrap();
    let candidate = funding["candidate"].as_str().unwrap();
    let output_index = usize::try_from(funding["output_index"].as_u64().unwrap()).unwrap();
    let mut settled = vec![&funding];
    let successor = renewed.then(|| load::<Value>("peer-renewed-settlement.json"));
    settled.extend(successor.as_ref());
    let last_payment_height = settled.last().unwrap()["height"].as_u64().unwrap();
    assert!(signed_height > last_payment_height + 1);
    let replay = VerifiedReplay::replay(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        signed_height,
    )
    .unwrap();
    let tip = replay.blocks().last().unwrap();
    assert_eq!(tip.height, signed_height);
    assert_eq!(hex::encode(tip.block_hash), signed_hash);
    let ledger = replay.ledger();
    let payments = ledger.committed_payments();
    assert_eq!(payments.len(), settled.len());
    let mut amounts = Vec::new();
    let mut receipt_pins = Vec::new();
    for (committed, receipt) in payments.iter().zip(settled) {
        let payment = committed.payment();
        let received_height = receipt["height"].as_u64().unwrap();
        let index = usize::try_from(receipt["output_index"].as_u64().unwrap()).unwrap();
        assert_eq!(committed.height(), received_height);
        assert_eq!(
            hex::encode(payment.tx_id()),
            receipt["candidate"].as_str().unwrap()
        );
        assert_eq!(payment.fee(), receipt["fee"].as_u64().unwrap());
        assert_eq!(
            hex::encode(payment.commitments()[index]),
            receipt["recipient_commitment"].as_str().unwrap()
        );
        amounts.push(receipt["principal"].as_u64().unwrap());
        receipt_pins.push(json!({
            "candidate": receipt["candidate"], "height": received_height, "output_index": index,
            "output_commitment": receipt["recipient_commitment"], "principal": receipt["principal"],
        }));
    }
    amounts.sort_unstable();

    let (_setup, mut created, request) =
        open_installed_audit_owner(env, &install, installation_digest);
    let wallet = &created.wallet;
    let session = &created.session;
    let network = &created.network;
    let account = &created.account;
    let s25_admission = (schema == S25_SELECTION).then(|| {
        let (admitted, issuance) = install
            .fixture_guarded_s25_stopped_admission(wallet, session)
            .unwrap();
        assert_eq!(admitted.history_blocks, env.history_blocks);
        let approved: Value = load("peer-incoming-original.json");
        assert_eq!(hex::encode(issuance), approved["recipient_package_sha256"]);
        assert_eq!(issuance, sha(&root().join("exchange/receiving-share.bin")));
        (admitted, issuance)
    });
    let actor = request.directory.join("actor.sock");
    assert!(!actor.exists());
    let state = request.directory.join("runtime-client");
    if schema == S25_SELECTION {
        assert!(
            fs::symlink_metadata(state.join("context.json"))
                .unwrap()
                .is_file()
        );
    }
    let client = Arc::new(wallet.runtime_client(session, &actor, &state).unwrap());
    let authenticated_genesis = s25_admission
        .as_ref()
        .map_or(env.genesis.as_ref(), |(admitted, _)| admitted.genesis.as_ref());
    let reader = wallet
        .open_retained_activity_owner(session, authenticated_genesis)
        .unwrap();
    let mut assets = network.asset_cache(wallet, session, account, None).unwrap();
    assets
        .acquire_retained(network, wallet, session, account, &reader, &replay)
        .unwrap();
    let snapshot = assets
        .publish(network, |view| view.snapshot.unwrap())
        .unwrap();
    let principal = amounts.iter().sum::<u64>();
    assert_eq!(
        activity_fixture::cec_funding(&snapshot.balances),
        (principal.into(), 0, principal.into())
    );
    assert!(
        snapshot
            .balances
            .assets
            .iter()
            .all(|row| row.reserved_inputs.atomic().0 == 0)
    );
    assert!(snapshot.balances.coverage.local_enumeration_complete);
    assert!(snapshot.balances.coverage.scan_coherent);
    assert_eq!(
        snapshot.balances.coverage.enumerated_notes as usize,
        amounts.len()
    );
    assert_eq!(snapshot.balances.coverage.spent_notes, 0);
    let cut = snapshot.owner_checkpoint.unwrap();
    assert!(last_payment_height < cut.height && cut.height < signed_height);
    let source_note = if let Some((owner_env, issuance)) = &s25_admission {
        let commitment = cec_api::id(funding["recipient_commitment"].as_str().unwrap()).unwrap();
        let note = wallet
            .fixture_gui_s25_source_note(session, owner_env, cec_api::id(candidate).unwrap(), commitment)
            .unwrap();
        assert_eq!(note.atoms, INCOMING);
        assert_eq!(note.height, cut.height);
        assert_eq!(note.commitment, commitment);
        Some((note, issuance))
    } else {
        None
    };

    // The stopped logical page covers outgoing originals. The separate
    // stopped Asset Detail reader independently checks the incoming note's
    // protected import association against the signed payment and output.
    let window = network
        .acquire_retained_activity(wallet, session, account, &client, None, &reader)
        .unwrap();
    let activity_coverage = network
        .publish_logical_activity_page(
            wallet,
            session,
            account,
            &client,
            None,
            &window,
            &NativeActivityFilter::default(),
            2,
            None,
            |page| {
                assert!(page.next.is_none() && !page.coverage.may_have_more_owner_history);
                assert!(!page.coverage.traversal_limit_reached);
                // S25 separately traverses the exact stopped owner, both
                // original-route locations and every retained client request.
                assert!(schema == S25_SELECTION || !page.coverage.exact_originals_partial);
                assert!(page.coverage.incoming_partial && page.rows.is_empty());
                assert_eq!(page.coverage.checkpoint.as_ref(), Some(&cut));
                json!(page.coverage)
            },
        )
        .unwrap();
    let mut presentation = PresentationOwner::default();
    let token = presentation
        .select(network, wallet, session, account, Some(NATIVE))
        .unwrap();
    presentation
        .acquire_retained_assets(&token, network, wallet, session, account, &reader, &replay)
        .unwrap();
    presentation
        .acquire_retained_asset_activity(
            &token, network, wallet, session, account, &reader, &replay,
        )
        .unwrap();
    let retained_cec_activity = presentation
        .publish_wallets_assets(&token, network, wallet, session, account, |view| {
            let activity = view.detail.unwrap().activity.unwrap();
            let AssetActivityObservation::StoppedRetainedOwner { checkpoint } =
                &activity.observation
            else {
                panic!("expected stopped CEC owner Activity")
            };
            assert_eq!(checkpoint, &cut);
            assert_eq!(activity.asset, NATIVE);
            assert_eq!(activity.coverage, AssetActivityCoverage::BoundedScannedPage);
            assert!(
                usize::from(activity.scanned_items) == amounts.len() && !activity.more_in_owner
            );
            assert_eq!(activity.items.len(), amounts.len());
            let mut retained_amounts = Vec::new();
            for row in &activity.items {
                assert_eq!(row.associations, [AssetActivityAssociation::PaymentLeg]);
                assert!(
                    row.direction == ActivityDirection::Incoming
                        && row.financial == FinancialState::OwnedAwaitingEligibility
                );
                assert!(
                    row.freshness_at_acquisition == Freshness::Cached
                        && row.owner_observed_height == cut.height
                );
                if let Some(exact) = row.amounts.exact() {
                    let [leg] = exact.selected_asset_legs.as_slice() else {
                        panic!("expected a sole visible CEC leg")
                    };
                    retained_amounts.push(u64::try_from(leg.atomic().0).unwrap());
                    assert!(
                        exact.approved_fee_cec.is_none() && exact.selected_asset_burn.is_none()
                    );
                } else {
                    assert!(view.context.hide_amounts);
                }
            }
            if !view.context.hide_amounts {
                retained_amounts.sort_unstable();
                assert_eq!(retained_amounts, amounts);
            }
            json!(activity)
        })
        .unwrap();

    let mut approvals = 0;
    let mut retained_client_requests = 0;
    for entry in fs::read_dir(&state).unwrap() {
        let path = entry.unwrap().path();
        if path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .ends_with(".request.json")
        {
            let retained = client.load_retained_file(&path).unwrap();
            retained_client_requests += 1;
            if schema == S25_SELECTION {
                assert!(matches!(
                    retained.command(),
                    TypedRuntimeCommand::Sync
                        | TypedRuntimeCommand::ContactPayment {
                            operation: ContactCommand::Discover { .. }
                        }
                ));
            }
            if matches!(
                retained.command(),
                TypedRuntimeCommand::ContactPayment {
                    operation: ContactCommand::Confirm { .. }
                        | ContactCommand::Reserve { .. }
                        | ContactCommand::Contribute { .. }
                        | ContactCommand::Supply { .. }
                        | ContactCommand::Continue { .. },
                }
            ) {
                approvals += 1;
            }
        }
    }
    assert_eq!(approvals, 0);
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    let mut evidence = json!({
        "schema": match schema {
            S21_SELECTION => "cec-wallet-gui-s21-installed-stopped-accounting-v1",
            S22_SELECTION => "cec-wallet-gui-s22-installed-stopped-accounting-v1",
            S23_SELECTION => "cec-wallet-gui-s23-installed-stopped-accounting-v1",
            S25_SELECTION => "cec-wallet-gui-s25-source-stopped-accounting-v1",
            _ => unreachable!(),
        },
        "installation_sha256": hex::encode(installation_digest),
        "funding_candidate": candidate, "funding_height": funding_height,
        "funding_output_index": output_index, "funding_output_commitment": funding["recipient_commitment"],
        "signed_funding_transactions": amounts.len(), "owned_imports": amounts.len(),
        "held_atoms": principal, "reserved_atoms": 0, "balance_cut": snapshot.balances.cut,
        "balance_coverage": snapshot.balances.coverage, "activity_coverage": activity_coverage,
        "retained_cec_activity": retained_cec_activity, "retained_incoming_identity_visible": false,
        "authenticated_checkpoint": cut, "independent_signed_height": signed_height,
        "independent_signed_hash": signed_hash, "retained_payment_approvals": approvals,
        "auditor_dispatch_counts": [0, 0], "service_actor_started": false,
    });
    if let Some((note, issuance)) = source_note {
        evidence["stopped_outgoing_census"] = json!({
            "empty_operation_inventory_sha256": hex::encode(note.empty_operation_inventory),
            "retained_client_requests": retained_client_requests,
            "all_retained_requests_sync_or_discover": true,
            "retained_original_routes": 0,
        });
        evidence["funding_output_nullifier"] = json!(hex::encode(note.nullifier));
        evidence["original_receiving_package_sha256"] = json!(hex::encode(issuance));
        evidence["original_action_valid_until"] = json!(valid_until);
        evidence["current_spendability_checked"] = json!(false);
        if now() < valid_until {
            let (admitted, _) = s25_admission.as_ref().unwrap();
            save_s25_recovery_inputs(admitted, &install, wallet, session);
            evidence["recovery_adjuncts"] = json!("retained");
        } else {
            evidence["recovery_adjuncts"] = json!("skipped_expired_original_term");
        }
    }
    drop(client);
    if renewed {
        let share = root().join("exchange/renewed-receiving-share.bin");
        let share_sha = sha(&share);
        let package = wallet
            .acquire_receiving(session, network, account)
            .unwrap()
            .publish(network, wallet, session, account, |view, package| {
                let successor = view
                    .managed_successor
                    .expect("retained managed receiving result");
                assert_eq!(successor.package_sha256, share_sha);
                let canonical =
                    cec_wallet::native_share::encode_complete_receiving(package.unwrap())
                        .expect("canonical complete receiving share");
                assert_eq!(canonical, fs::read(&share).unwrap());
                json!({
                    "bundle_id": hex::encode(successor.bundle_id),
                    "proposal_sha256": hex::encode(successor.proposal_sha256),
                    "result_id": hex::encode(successor.result_id),
                    "package_sha256": hex::encode(successor.package_sha256),
                })
            })
            .unwrap();
        evidence["retained_receiving"] = package;
        evidence["signed_receipts"] = json!(receipt_pins);
    }
    assert!(created.wallet.close().unwrap().is_none() && !actor.exists());
    let output = match schema {
        S21_SELECTION => "s21-installed-stopped-accounting.json",
        S22_SELECTION => "s22-installed-receipt-accounting.json",
        S23_SELECTION => "s23-installed-stopped-accounting.json",
        S25_SELECTION => "s25-source-stopped-accounting.json",
        _ => unreachable!(),
    };
    save(output, &evidence);
}

pub(super) fn installed_retained_attempt(
    env: &SetupEnvironment<'_>,
    original: &str,
    request_sha256: &str,
    approved_change: &str,
) {
    let selection: Value = load("selection.json");
    assert_eq!(
        selection["qualification"]["schema"],
        "cec-wallet-gui-s20-renewal-selection-v1"
    );
    let path = root().join("public-retained/installation.json");
    let installation_digest = sha(&path);
    let install = InstalledSetup::load(&path, installation_digest).unwrap();
    let (_setup, created, request) = open_installed_audit_owner(env, &install, installation_digest);
    let account = request.directory;
    let socket = account.join("actor.sock");
    let state = account.join("runtime-client");
    assert!(
        matches!(fs::symlink_metadata(&socket), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    );
    assert!(
        fs::symlink_metadata(state.join("context.json"))
            .unwrap()
            .is_file()
    );
    let client = Arc::new(
        created
            .wallet
            .runtime_client(&created.session, &socket, &state)
            .unwrap(),
    );
    let route = created
        .network
        .open_original_with_client(
            &created.wallet,
            &created.session,
            &created.account,
            &client,
            original,
        )
        .unwrap();
    assert_eq!(route.local_request_id(), original);
    assert_eq!(route.request_sha256_hex(), request_sha256);
    let retained = route.load_original().unwrap();
    let TypedRuntimeCommand::ContactPayment {
        operation: ContactCommand::Confirm { command_id, quote },
    } = retained.command()
    else {
        panic!("expected the original native Confirm");
    };
    assert_eq!(command_id, original);
    let Some([change]) = quote.reviewed_changes.as_deref() else {
        panic!("expected one reviewed CEC change row");
    };
    assert!(change.asset_hex == hex::encode(NATIVE) && change.amount == approved_change);
    let (attempt, attempt_read_error) = match route.delivery_evidence() {
        Ok(attempt) => (Some(attempt), None),
        Err(error) => (None, Some(error.to_string())),
    };
    let (transport, receipt_read_error) = match route.recorded_response_with_client(&client) {
        Ok(receipt) => {
            let transport = receipt.map(|reply| {
                let operation = match reply.contact_payment {
                    Some(ContactResponse::Operation { operation }) => Some(json!({
                        "command_matches": operation.command_id.as_deref() == Some(original),
                        "request_matches": operation.original_request_sha256_hex.as_deref() == Some(request_sha256),
                        "candidate": operation.transaction_id_hex,
                        "financial": operation.financial,
                        "delivery": operation.delivery,
                        "initial_protection": operation.initial_protection,
                        "verified_height": operation.verified_height,
                    })),
                    _ => None,
                };
                json!({"status": reply.status, "error_code": reply.error_code,
                    "command_matches": reply.command_id.as_deref() == Some(original), "operation": operation})
            });
            (transport, None)
        }
        Err(error) => (None, Some(error.to_string())),
    };
    let original_bytes: [u8; 16] = hex::decode(original).unwrap().try_into().unwrap();
    let (guarded_disposition, guarded_read_error) =
        match created.wallet.fixture_guarded_original_disposition(
            &created.session,
            Fixture::GuiS18,
            Role::Recipient,
            original_bytes,
        ) {
            Ok(disposition) => {
                let preproof = disposition.installed_preproof.map(|exact| {
                    assert_eq!(hex::encode(exact.request_sha256), request_sha256);
                    exact.reserved_inputs
                });
                (
                    Some(json!({
                        "retained_public_height": disposition.retained_public_height,
                        "workflow_present": disposition.workflow_present,
                        "native_disposition": disposition.retained,
                        "exact_preproof_reserved_inputs": preproof,
                        "owner_reserved_inputs": disposition.installed_owner_reserved_inputs,
                    })),
                    None,
                )
            }
            Err(error) => (None, Some(error.to_string())),
        };
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    assert!(created.wallet.runtime_is_finished());
    drop(route);
    drop(client);
    assert!(created.wallet.close().unwrap().is_none());
    serde_json::to_writer(
        std::io::stdout().lock(),
        &json!({
            "schema": "cec-wallet-gui-s20-retained-attempt-v1",
            "installation_sha256": hex::encode(installation_digest),
            "original_id": original, "request_sha256": request_sha256,
            "reviewed_change_matches": true,
            "attempt": attempt, "attempt_read_error": attempt_read_error,
            "transport": transport, "receipt_read_error": receipt_read_error,
            "guarded_disposition": guarded_disposition, "guarded_read_error": guarded_read_error,
            "auditor_financial_dispatch_counts": [0, 0], "auditor_proof_jobs": 0,
        }),
    )
    .unwrap();
}

pub(super) fn installed_audit(env: &SetupEnvironment<'_>, original: &str, request_sha256: &str) {
    let path = root().join("public-retained/installation.json");
    let digest = sha(&path);
    let install = InstalledSetup::load(&path, digest).unwrap();
    let password = Zeroizing::new(fs::read(root().join("audit-password")).unwrap());
    installed_payment_audit(env, install, digest, &password, original, request_sha256);
}

pub(super) fn operational_installed_audit(
    env: &SetupEnvironment<'_>, installation: &str, issuer: &str, instance: &str,
    original: &str, request_sha256: &str,
) {
    let (install, digest) = load_operational(installation, issuer, instance);
    let password = installed_password_from_stdin();
    installed_payment_audit(env, install, digest, &password, original, request_sha256);
}

fn installed_payment_audit(
    env: &SetupEnvironment<'_>, install: InstalledSetup, installation_digest: Id, password: &[u8],
    original: &str, request_sha256: &str,
) {
    let started = Instant::now();
    let selection: Value = load("selection.json");
    let s20 = selection["qualification"]["schema"] == "cec-wallet-gui-s20-renewal-selection-v1";
    let operational = fixture() == Fixture::InstalledWallet;
    let detached = std::env::var_os("CEC_GUI_S20_DETACHED_AUDIT").is_some();
    assert!(!detached || s20);
    let original_bytes: [u8; 16] = hex::decode(original).unwrap().try_into().unwrap();
    assert_eq!(hex::encode(original_bytes), original);
    assert_eq!(
        hex::encode(cec_api::id(request_sha256).unwrap()),
        request_sha256
    );
    let (mut setup, mut created, request) =
        open_installed_owner(env, &install, installation_digest, password);
    let (create_command, backend) = setup.created_route_ids().unwrap();
    let progress = setup.progress().unwrap();
    setup
        .refresh_copies(&created.wallet, &created.session, &mut created.copies)
        .unwrap();
    assert!(created.wallet.runtime_is_finished());
    let state = request.directory.join("runtime-client");
    let actor = if operational {
        root().join("runtime/account/actor.sock")
    } else {
        request.directory.join("actor.sock")
    };
    assert!(!actor.exists());
    let client = Arc::new(
        created
            .wallet
            .runtime_client(
                &created.session,
                &actor,
                &state,
            )
            .unwrap(),
    );
    let route = created
        .network
        .open_original_with_client(
            &created.wallet,
            &created.session,
            &created.account,
            &client,
            original,
        )
        .unwrap();
    assert_eq!(route.local_request_id(), original);
    assert_eq!(route.request_sha256_hex(), request_sha256);
    assert_eq!(
        route.delivery_evidence().unwrap(),
        OriginalDeliveryEvidence::AttemptReceipt
    );
    let retained = route.load_original().unwrap();
    let TypedRuntimeCommand::ContactPayment {
        operation: ContactCommand::Confirm { command_id, quote },
    } = retained.command()
    else {
        panic!("retained original must be the native payment approval");
    };
    assert_eq!(command_id, original);
    let [recipient] = quote.legs.as_slice() else {
        panic!("expected one approved CEC payment leg");
    };
    let enrolled_peer: Value = load("peer-receiving.json");
    let peer: Value = if !operational && root().join("admission/managed-successor-01.json").is_file() {
        let renewed: Value = load("peer-receiving-successor.json");
        assert_eq!(renewed["contact_root"], enrolled_peer["contact_root"]);
        assert_eq!(renewed["destination"], enrolled_peer["destination"]);
        assert_eq!(
            renewed["delivery_generation"],
            enrolled_peer["delivery_generation"]
        );
        assert_eq!(
            renewed["policy_commitment"],
            enrolled_peer["policy_commitment"]
        );
        assert_eq!(renewed["policy_generation"], recipient.bundle_generation);
        assert_ne!(renewed["bundle_id"], enrolled_peer["bundle_id"]);
        renewed
    } else {
        enrolled_peer
    };
    assert_eq!(recipient.payment.root_hex, peer["contact_root"]);
    assert_eq!(recipient.policy_commitment_hex, peer["policy_commitment"]);
    assert_eq!(recipient.bundle_id_hex, peer["bundle_id"]);
    assert_eq!(recipient.payment.asset_hex, hex::encode(NATIVE));
    let incoming: Value = load("peer-incoming-settlement.json");
    let signed: Value = load("s18-signed-accounting.json");
    let payment = &signed["payments"][1];
    assert_eq!(signed["payments"][0]["candidate"], incoming["candidate"]);
    let stored = install
        .fixture_guarded_installed_accounting(&created.wallet, &created.session, original_bytes)
        .unwrap();
    assert_eq!(stored.fees.original_request_sha256_hex, request_sha256);
    assert_eq!(stored.fees.approved_fee, quote.fee);
    assert_eq!(
        stored.fees.collected.as_ref().unwrap().checkpoint.height,
        payment["height"]
    );
    assert_eq!(hex::encode(stored.candidate), payment["candidate"]);
    assert_eq!(
        hex::encode(stored.candidate_sha256),
        payment["candidate_sha256"]
    );
    assert_eq!(hex::encode(stored.proof_sha256), payment["proof_sha256"]);
    assert_eq!(
        stored.inputs.iter().map(hex::encode).collect::<Vec<_>>(),
        *payment["nullifiers"].as_array().unwrap()
    );
    let [owned_input] = stored.input_origins.as_slice() else {
        panic!("expected one received and subsequently spent input");
    };
    assert_eq!(hex::encode(owned_input.origin), incoming["candidate"]);
    assert_eq!(
        hex::encode(owned_input.commitment),
        incoming["recipient_commitment"]
    );
    assert_eq!(owned_input.output_index, incoming["output_index"]);
    assert_eq!(owned_input.atoms, incoming["principal"]);
    assert_eq!(owned_input.nullifier, stored.inputs[0]);
    assert!(stored.fixed_request.is_none());
    let [recipient_output, change] = stored.outputs.as_slice() else {
        panic!("expected exact recipient and change outputs");
    };
    assert!(!recipient_output.change && change.change);
    assert_eq!(recipient_output.atoms, recipient.payment.amount);
    assert!(!(s20 || operational) || quote.reviewed_changes.is_some());
    if let Some(changes) = &quote.reviewed_changes {
        let [reviewed] = changes.as_slice() else {
            panic!("expected one reviewed CEC change row");
        };
        assert_eq!(reviewed.asset_hex, hex::encode(NATIVE));
        assert_eq!(reviewed.amount, change.atoms.to_string());
    }
    for output in &stored.outputs {
        assert_eq!(
            hex::encode(output.commitment),
            payment["commitments"][usize::from(output.index)]
        );
    }
    assert_eq!(
        incoming["principal"],
        recipient_output.atoms + quote.fee + change.atoms
    );
    assert!(stored.balances.valid());
    let cec = stored
        .balances
        .assets
        .iter()
        .find(|row| row.asset == NATIVE)
        .unwrap();
    assert_eq!(cec.ordinary_held.atomic().0, u128::from(change.atoms));
    assert_eq!(cec.available_at_cut.atomic().0, u128::from(change.atoms));
    assert_eq!(cec.reserved_inputs.atomic().0, 0);
    let receipt = route
        .recorded_response_with_client(&client)
        .unwrap()
        .unwrap();
    let mut admitted = Vec::new();
    for entry in fs::read_dir(&state).unwrap() {
        let path = entry.unwrap().path();
        if !path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .ends_with(".request.json")
        {
            continue;
        }
        let request = client.load_retained_file(&path).unwrap();
        if matches!(
            request.command(),
            TypedRuntimeCommand::ContactPayment {
                operation: ContactCommand::Confirm { .. }
                    | ContactCommand::Reserve { .. }
                    | ContactCommand::Contribute { .. },
            }
        ) && state
            .join(format!("{}.delivery.lock", request.local_request_id()))
            .exists()
        {
            admitted.push(request.local_request_id().to_owned());
        }
    }
    assert_eq!(admitted, [original]);
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    let mut evidence = json!({
        "schema": if operational { "cec-wallet-installed-owner-accounting-v1" }
            else { "cec-wallet-gui-s18-installed-accounting-v1" },
        "installation_sha256": hex::encode(installation_digest),
        "setup_command": hex::encode(create_command),
        "setup_backend": hex::encode(backend),
        "catalog_allocated": progress.initial_allocated,
        "backup_postponed": true,
        "wallet_id": hex::encode(stored.balances.wallet_id),
        "original": original,
        "request_sha256": request_sha256,
        "candidate": hex::encode(stored.candidate),
        "approved_fee_atoms": quote.fee,
        "principal_atoms": recipient_output.atoms,
        "change_atoms": change.atoms,
        "signed_input_nullifiers": stored.inputs.iter().map(hex::encode).collect::<Vec<_>>(),
        "spent_received_output": {
            "candidate": hex::encode(owned_input.origin),
            "index": owned_input.output_index,
            "commitment": hex::encode(owned_input.commitment),
            "nullifier": hex::encode(owned_input.nullifier),
            "atoms": owned_input.atoms,
        },
        "initial_protection": "established",
        "retained_attempt_state": "receipt",
        "retained_reply_status": receipt.status,
        "protected_request_sha256": hex::encode(sha(&client.request_file(&retained).unwrap())),
        "protected_receipt_sha256": hex::encode(sha(&client.receipt_file(&retained).unwrap())),
        "delivery_lock_sha256": hex::encode(sha(&state.join(format!("{original}.delivery.lock")))),
        "exact_admitted_money_originals": admitted,
        "balances": stored.balances,
        "auditor_proof_jobs": 0,
        "auditor_financial_dispatch_counts": [0, 0],
        "elapsed_ms": started.elapsed().as_millis(),
    });
    if let Some(changes) = &quote.reviewed_changes {
        evidence["reviewed_changes"] = json!(changes);
    }
    drop(route);
    drop(client);
    if !s20 && !operational {
        verify_installed_tor_refusal(&install, &setup, &mut created);
    }
    assert!(created.wallet.close().unwrap().is_none());
    if detached {
        serde_json::to_writer(std::io::stdout().lock(), &evidence).unwrap();
    } else if operational {
        save("installed-owner-accounting.json", &evidence);
    } else {
        save("s18-installed-accounting.json", &evidence);
    }
}

fn open_stopped_accepted_original(
    env: &SetupEnvironment<'_>,
    install: &InstalledSetup,
    installation_digest: Id,
    original: &str,
    request_sha256: &str,
) -> (NativeSetup, CreatedWallet, Arc<RuntimeClient>) {
    let source = install.owner_directory();
    for name in ["network-view-v1", "saved-copy-records-v1"] {
        assert!(fs::symlink_metadata(source.join(name)).unwrap().is_file());
        let candidate = source.join(format!("{name}-candidate"));
        assert!(matches!(
            fs::symlink_metadata(candidate), Err(err) if err.kind() == std::io::ErrorKind::NotFound
        ));
    }
    let (setup, created, request) = open_installed_audit_owner(env, install, installation_digest);
    assert!(created.recovered_draft.is_none());
    let state = request.directory.join("runtime-client");
    assert!(fs::symlink_metadata(state.join("context.json")).unwrap().is_file());
    let client = Arc::new(
        created
            .wallet
            .runtime_client(&created.session, &request.directory.join("actor.sock"), &state)
            .unwrap(),
    );
    let route = created
        .network
        .open_original_with_client(
            &created.wallet, &created.session, &created.account, &client, original,
        )
        .unwrap();
    assert_eq!(route.local_request_id(), original);
    assert_eq!(route.request_sha256_hex(), request_sha256);
    let retained = route.load_original().unwrap();
    assert!(matches!(retained.command(), TypedRuntimeCommand::ContactPayment {
        operation: ContactCommand::Confirm { command_id, .. },
    } if command_id == original));
    assert_eq!(
        route.delivery_evidence().unwrap(),
        OriginalDeliveryEvidence::AttemptReceipt
    );
    let receipt = route.recorded_response_with_client(&client).unwrap().unwrap();
    assert!(receipt.status == ResponseStatus::Accepted);
    assert_eq!(receipt.command_id.as_deref(), Some(original));
    let Some(ContactResponse::Operation { operation }) = receipt.contact_payment.as_ref() else {
        panic!("expected the retained native acceptance for this exact original");
    };
    assert_eq!(operation.command_id.as_deref(), Some(original));
    assert_eq!(
        operation.original_request_sha256_hex.as_deref(),
        Some(request_sha256)
    );
    drop(route);
    (setup, created, client)
}

pub(super) fn installed_predispatch_audit(
    env: &SetupEnvironment<'_>,
    original: &str,
    request_sha256: &str,
) {
    use cec_wallet::s03_financial_fixture::S03GuardedIntentState;

    let original_bytes: [u8; 16] = hex::decode(original).unwrap().try_into().unwrap();
    assert_eq!(hex::encode(original_bytes), original);
    let request_digest = cec_api::id(request_sha256).unwrap();
    assert_eq!(hex::encode(request_digest), request_sha256);
    let path = root().join("public-retained/installation.json");
    let installation_digest = sha(&path);
    let install = InstalledSetup::load(&path, installation_digest).unwrap();
    let (_setup, created, client) =
        open_stopped_accepted_original(env, &install, installation_digest, original, request_sha256);

    let disposition = created
        .wallet
        .fixture_guarded_original_disposition(
            &created.session,
            Fixture::GuiS18,
            Role::Recipient,
            original_bytes,
        )
        .unwrap();
    assert!(disposition.workflow_present);
    let exact = disposition.installed_preproof.unwrap();
    assert_eq!(exact.request_sha256, request_digest);
    assert_eq!(exact.reserved_inputs, 1);
    let native = disposition.retained.unwrap();
    assert!(native.send_request_present && matches!(native.intent, S03GuardedIntentState::Prepared));
    assert!(!native.proof_dispatched && !native.outbox_present && !native.receipt_present);
    assert!(!native.potential_external_exposure);
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    let evidence = json!({
        "schema": "cec-wallet-gui-s18-installed-predispatch-v1",
        "installation_sha256": hex::encode(installation_digest),
        "original": original,
        "request_sha256": request_sha256,
        "retained_reply_status": ResponseStatus::Accepted,
        "retained_public_height": disposition.retained_public_height,
        "reserved_inputs": exact.reserved_inputs,
        "native_disposition": native,
        "auditor_financial_dispatch_counts": [0, 0],
    });
    drop(client);
    assert!(created.wallet.close().unwrap().is_none());
    save("s18-installed-predispatch-audit.json", &evidence);
}

pub(super) fn installed_outbox_audit(
    env: &SetupEnvironment<'_>,
    original: &str,
    request_sha256: &str,
) {
    let original_bytes: [u8; 16] = hex::decode(original).unwrap().try_into().unwrap();
    assert_eq!(hex::encode(original_bytes), original);
    let request_digest = cec_api::id(request_sha256).unwrap();
    assert_eq!(hex::encode(request_digest), request_sha256);
    let path = root().join("public-retained/installation.json");
    let installation_digest = sha(&path);
    let install = InstalledSetup::load(&path, installation_digest).unwrap();
    let (_setup, created, client) =
        open_stopped_accepted_original(env, &install, installation_digest, original, request_sha256);
    let outbox = install
        .fixture_guarded_installed_outbox(
            &created.wallet,
            &created.session,
            original_bytes,
            request_digest,
        )
        .unwrap();
    assert_eq!(outbox.frame_count, 2);
    assert_eq!(outbox.reserved_inputs, 1);
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    let ledger = env.genesis.ledger();
    let context = ledger.context();
    let evidence = json!({
        "schema": "cec-wallet-gui-s18-installed-outbox-audit-v1",
        "installation_sha256": hex::encode(installation_digest),
        "original": original,
        "request_sha256": request_sha256,
        "retained_reply_status": ResponseStatus::Accepted,
        "retained_public_height": outbox.retained_public_height,
        "retained_public_block_sha256": hex::encode(outbox.retained_public_block_sha256),
        "retained_public_state_sha256": hex::encode(outbox.retained_public_state_sha256),
        "genesis": hex::encode(ledger.genesis_hash()),
        "network": hex::encode(context.network),
        "configuration": hex::encode(context.config),
        "profile": hex::encode(context.profile),
        "candidate": hex::encode(outbox.candidate),
        "candidate_sha256": hex::encode(outbox.candidate_sha256),
        "proof_sha256": hex::encode(outbox.proof_sha256),
        "intent": "proved",
        "proof_dispatched": true,
        "initial_protection": true,
        "potential_external_exposure": true,
        "submission_acknowledgment_present": false,
        "owner_receipt_present": false,
        "frame_count": outbox.frame_count,
        "reserved_inputs": outbox.reserved_inputs,
        "auditor_financial_dispatch_counts": [0, 0],
    });
    drop(client);
    assert!(created.wallet.close().unwrap().is_none());
    save("s18-installed-outbox-audit.json", &evidence);
}

fn verify_installed_tor_refusal(
    installation: &cec_wallet::installed_setup::InstalledSetup,
    setup: &NativeSetup,
    created: &mut cec_wallet::native_setup::CreatedWallet,
) {
    use cec_core::pndr_private_routes::{self as wire, Binding, Manifest, Route, RouteRole};
    use cec_wallet::native_network::{
        HistoryRoute, ServicePurpose, ServiceRoutes, ServiceTransport,
    };
    use ed25519_dalek::Signer;
    use std::{cell::Cell, io::ErrorKind, os::unix::net::UnixListener};

    assert!(matches!(
        installation.start_managed(
            setup,
            &mut created.wallet,
            &created.session,
            &created.network,
            &created.account,
            || false,
        ),
        Err(cec_wallet::WalletError::RecoveryGuarded)
    ));
    assert!(created.wallet.runtime_is_finished());
    let environment = installation.environment();
    let directory_key = SigningKey::from_bytes(&random());
    let service_key = SigningKey::from_bytes(&random()).verifying_key().to_bytes();
    let binding = Binding::new(
        environment.genesis.ledger().context().network,
        HistoryRoute::onion_context(&environment.genesis),
        random(),
        directory_key.verifying_key().to_bytes(),
    )
    .unwrap();
    let mut digest = Command::new("/usr/bin/openssl")
        .args(["dgst", "-sha3-256", "-binary"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut input = digest.stdin.take().unwrap();
        input.write_all(b".onion checksum").unwrap();
        input.write_all(&service_key).unwrap();
        input.write_all(&[3]).unwrap();
    }
    let digest = digest.wait_with_output().unwrap();
    assert!(digest.status.success() && digest.stdout.len() == 32);
    let mut address_bytes = service_key.to_vec();
    address_bytes.extend(&digest.stdout[..2]);
    address_bytes.push(3);
    let alphabet = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut onion = String::new();
    let mut window = 0_u16;
    let mut bits = 0;
    for byte in address_bytes {
        window = (window << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            onion.push(alphabet[usize::from((window >> bits) & 31)] as char);
        }
    }
    assert_eq!(bits, 0);
    onion.push_str(".onion");
    assert_eq!(wire::onion_identity(&onion).unwrap(), service_key);
    let alias = "s18-payment-policy-test";
    let route = Route::new(
        RouteRole::PublicHistory,
        service_key,
        alias.into(),
        onion,
        80,
        vec![17],
    )
    .unwrap();
    let moment = now();
    let mut manifest = Manifest::new(
        binding.clone(),
        1,
        [0; 32],
        moment - 1,
        moment + 300,
        vec![route],
    )
    .unwrap()
    .encode()
    .unwrap();
    let message = wire::signature_message(&manifest).unwrap();
    manifest.extend(directory_key.sign(&message).to_bytes());
    let socket = installation
        .installation_directory()
        .join("route-policy-test.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let tor = HistoryRoute::tor_required(
        &environment.genesis,
        binding,
        &manifest,
        wire::signed_digest(&manifest).unwrap(),
        service_key,
        alias,
        &socket,
        Duration::from_secs(3),
    )
    .unwrap();
    let tor_id = tor.id();
    let routes = ServiceRoutes::new(None, vec![tor]).unwrap();
    created.network.bind_service_routes(&routes).unwrap();
    let choice = created
        .network
        .review_service_route(
            &created.wallet,
            &created.session,
            &created.account,
            &routes,
            tor_id,
        )
        .unwrap();
    created
        .network
        .select_service_route(
            &created.wallet,
            &created.session,
            &created.account,
            &routes,
            random(),
            choice,
        )
        .unwrap();
    assert_eq!(
        created
            .network
            .service_route(
                &created.wallet,
                &created.session,
                &created.account,
                &routes,
                ServicePurpose::PublicHistory,
            )
            .unwrap()
            .transport,
        ServiceTransport::TorRequired
    );
    assert!(matches!(
        installation.review_managed_start(
            setup,
            &created.wallet,
            &created.session,
            &created.network,
            &created.account,
        ),
        Err(cec_wallet::WalletError::ServiceTransportRequired)
    ));
    let checks = Cell::new(0);
    assert!(matches!(
        installation.start_managed(
            setup,
            &mut created.wallet,
            &created.session,
            &created.network,
            &created.account,
            || {
                checks.set(checks.get() + 1);
                true
            },
        ),
        Err(cec_wallet::WalletError::ServiceTransportRequired)
    ));
    assert_eq!(
        checks.get(),
        1,
        "refused at the first current account/policy guard"
    );
    assert!(created.wallet.runtime_is_finished());
    assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    drop(listener);
    fs::remove_file(socket).unwrap();
    save(
        "s18-installed-tor-refusal.json",
        &json!({
            "schema": "cec-wallet-gui-s18-installed-tor-refusal-v1",
            "stale_current_refused": true,
            "saved_tor_required": true,
            "typed_start_transport_refusal": true,
            "native_review_transport_refusal": true,
            "first_current_policy_check_refused": true,
            "actor_started": false,
            "tor_connections": 0,
            "admission_and_provider_lane_entered": false,
        }),
    );
}
