//! S16 live managed Home, Assets and exact Send Review in the ordinary host.
use super::*;
use cec_wallet::{
    native_balances::{BalanceAcquisition, BalanceFreshness},
    native_network::{
        CapabilityRole,
        presentation::{BalanceRead, BalanceReader, PresentationOwner, ReadUnavailable},
    },
    native_privacy_display::AssetDisplayKind,
    native_session::LifecycleEvent,
    ordinary_balances::DiscoveryCoverage,
};

const EXPECTED: [(Id, u128); 3] = [(NATIVE, 1_070), ([1; 32], 700), ([2; 32], 900)];
const PRINCIPAL: u64 = 500;

fn file_inventory(directory: &Path) -> BTreeMap<PathBuf, Id> {
    let mut inventory = BTreeMap::new();
    for entry in fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        assert!(entry.file_type().unwrap().is_file());
        inventory.insert(entry.file_name().into(), sha(&entry.path()));
    }
    inventory
}

fn exact_review(owner: &mut Owner, other: &Owner, client: &Arc<RuntimeClient>) -> Value {
    let receiving = fs::read(root().join("q-receive.public")).unwrap();
    let delivery = payment_input_context(owner);
    let recipient_root = hex::encode(&receiving[11..43]);
    let inputs = [payment_input(&receiving, &delivery)];
    let (draft, revision) = (random(), random());
    let fields = DraftFields {
        rows: vec![DraftRow {
            input: receiving.clone(),
            payment: PaymentLeg {
                root_hex: recipient_root.clone(),
                asset_hex: hex::encode(NATIVE),
                amount: PRINCIPAL,
            },
        }],
        memo: String::new(),
        private_note: String::new(),
        request_id: None,
        fee: TARGET_FEE,
    };
    let token = owner.network.token().unwrap();
    owner
        .network
        .edit_draft(
            &token,
            &owner.account,
            draft,
            None,
            revision,
            fields.clone(),
        )
        .unwrap();
    let plan = owner
        .network
        .plan_send(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            draft,
            revision,
            &inputs,
            SendChoices {
                maximum: false,
                fee: FeeChoice::Custom {
                    atoms: TARGET_FEE.to_string(),
                },
                deadline: DeadlineChoice::NoExpiration,
            },
        )
        .unwrap();
    let mut review = owner
        .network
        .review_send(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            plan,
            &inputs,
        )
        .unwrap();
    let view = owner
        .network
        .publish_send_review(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            &mut review,
            &inputs,
            |view| {
                assert_eq!(view.recipient_root_hex, recipient_root);
                assert_eq!(view.payment.asset_hex, hex::encode(NATIVE));
                assert_eq!(view.payment.atoms, PRINCIPAL.to_string());
                assert_eq!(view.payment.precision, 0);
                assert_eq!(view.cec_fee.asset_hex, hex::encode(NATIVE));
                assert_eq!(view.cec_fee.atoms, TARGET_FEE.to_string());
                assert_eq!(
                    view.total_cec_funding.atoms,
                    (PRINCIPAL + TARGET_FEE).to_string()
                );
                json!(view)
            },
        )
        .unwrap();
    let foreign = owner.network.publish_send_review(
        &owner.wallet,
        &owner.session,
        &other.account,
        client,
        &mut review,
        &inputs,
        |_| panic!("foreign account published the exact review"),
    );
    assert!(foreign.is_err());

    let mut amended = fields;
    amended.rows[0].payment.amount += 1;
    amended.fee += 1;
    owner
        .network
        .edit_draft(
            &owner.network.token().unwrap(),
            &owner.account,
            draft,
            Some(revision),
            random(),
            amended,
        )
        .unwrap();
    let stale = owner.network.publish_send_review(
        &owner.wallet,
        &owner.session,
        &owner.account,
        client,
        &mut review,
        &inputs,
        |_| panic!("old review published after amount and fee changed"),
    );
    assert!(stale.is_err());
    let original_id = review.original_id().to_owned();
    let Err(failure) = owner.network.approve_send(
        &owner.wallet,
        &owner.session,
        &owner.account,
        client,
        review,
        &inputs,
    ) else {
        panic!("old exact review approved after amount and fee changed");
    };
    assert_eq!(failure.original_id, original_id);
    assert!(!failure.retention_may_have_completed);
    assert!(failure.retained_original.is_none());
    assert!(matches!(
        client.load(&original_id),
        Err(cec_wallet::runtime_client::ClientError::Io
            | cec_wallet::runtime_client::ClientError::PrivateFile)
    ));
    view
}

pub(super) fn run(env: &SetupEnvironment<'_>, workers: &Workers, authorization: &Value) {
    let owner_keys = std::array::from_fn(|index| {
        cec_api::id(
            authorization["pndr_binding"]["owners"][index]["owner_key_hex"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
    });
    let baseline = monetary_counts(&env.genesis);
    let (mut owners, services, clock) = enroll(env, owner_keys, workers, |_| {});
    let (payer, others) = owners.split_at_mut(1);
    let owner = &mut payer[0];
    let other = &others[0];

    save(
        "wallet-start-anchor-request.json",
        &json!({"original_height": env.original_height}),
    );
    let anchor = wait("current authenticated startup anchor", || {
        fs::read(root().join("wallet-start-anchor.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
    });
    trust(owner, env, anchor, GuardMode::Create);
    let (actor, state) = activity_fixture::start(owner, env, workers, Role::Payer);
    let client = Arc::new(
        owner
            .wallet
            .runtime_client(&owner.session, &actor, &state)
            .unwrap(),
    );
    sync(owner, &client, env);
    let receiving = fs::read(root().join("q-receive.public")).unwrap();
    let change = fs::read(root().join("p-change.public")).unwrap();
    import_policy(owner, &client, &change, "S16 payer change");
    import_policy(owner, &client, &receiving, "S16 selected recipient");

    let status = client.status_details().unwrap();
    assert!(!status.paused && !status.seed_only_guard && !status.contradiction_guard);
    assert_eq!(status.pending_commands, 0);
    let private = client.ordinary_balances().unwrap();
    let cut = &private.cut;
    assert_eq!(cut.verified_height, status.verified_height);
    assert_eq!(cut.private_scan_height, status.private_scan_height);
    assert_eq!(cut.private_scan_height, cut.verified_height);
    assert!(cut.private_generation > 0);
    assert_eq!(cut.public_scan_count, 0);
    assert!(private.coverage.local_enumeration_complete && private.coverage.scan_coherent);
    assert_eq!(private.coverage.discovery, DiscoveryCoverage::Unknown);

    let current = json!(
        owner
            .wallet
            .current_chain_observation(&owner.session)
            .unwrap()
    );
    assert_eq!(current["state_height"], cut.verified_height);
    assert_eq!(current["anchor_height"], cut.verified_height + 1);
    let files_before = file_inventory(&state);
    let keyring = owner.request.directory.join("keyring");
    let head_before = cec_abci::joint_head::retained_selection_identity(&keyring).unwrap();
    assert_eq!(monetary_counts(&env.genesis), baseline);
    assert_eq!(client.financial_dispatch_counts(), (0, 0));

    let mut pages = PresentationOwner::default();
    let selection = pages
        .select(
            &owner.network,
            &owner.wallet,
            &owner.session,
            &owner.account,
            Some(NATIVE),
        )
        .unwrap();
    pages
        .acquire_assets(
            &selection,
            &owner.network,
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
        )
        .unwrap();
    let home = pages
        .publish_home(
            &selection,
            &owner.network,
            &owner.wallet,
            &owner.session,
            &owner.account,
            None,
            |home| home,
        )
        .unwrap();
    let assets = pages
        .publish_wallets_assets(
            &selection,
            &owner.network,
            &owner.wallet,
            &owner.session,
            &owner.account,
            |assets| assets,
        )
        .unwrap();
    let BalanceRead::LastVerifiedAtCut {
        evidence,
        available,
    } = &home.balances
    else {
        panic!("verified managed balance absent");
    };
    assert_eq!(evidence.reader, BalanceReader::ManagedOwner);
    assert_eq!(evidence.latest_acquisition, BalanceAcquisition::Succeeded);
    assert_eq!(evidence.freshness, BalanceFreshness::LastVerifiedAtCut);
    assert!(evidence.current_at_publication);
    assert_eq!(assets.balance_evidence.as_ref(), Some(evidence));
    assert_eq!(&evidence.cut, cut);
    assert_eq!(evidence.coverage, private.coverage);
    assert_eq!(home.context, assets.context);
    assert_eq!(home.context.role, CapabilityRole::SelectedOwner);
    assert_eq!(home.context.network, hex::encode(cut.network));
    assert_eq!(home.context.configuration, hex::encode(cut.config));
    assert_eq!(home.context.profile, hex::encode(cut.profile));
    assert_eq!(home.context.genesis, hex::encode(cut.genesis));
    assert_eq!(home.context.allocation_revision, 1);
    assert_eq!(home.context.network_choice, hex::encode([0x33; 32]));

    let snapshot = assets.assets.as_ref().unwrap().snapshot.as_ref().unwrap();
    assert_eq!(snapshot.balances.cut.as_ref(), Some(cut));
    assert_eq!(
        snapshot.owner_checkpoint.as_ref(),
        Some(&evidence.checkpoint)
    );
    assert_eq!(
        snapshot.nam_context,
        env.genesis.ledger().descriptor().nam_context().identity()
    );
    assert_eq!(assets.detail.as_ref().unwrap().row.asset, NATIVE);
    assert_eq!(snapshot.rows.len(), EXPECTED.len());
    assert_eq!(available.len(), EXPECTED.len());
    for ((row, summary), (id, held)) in snapshot.rows.iter().zip(available).zip(EXPECTED) {
        assert_eq!(row.asset, id);
        assert_eq!(
            row.kind,
            if id == NATIVE {
                AssetDisplayKind::Native
            } else {
                AssetDisplayKind::Token
            }
        );
        assert_eq!(row.precision, Some(0));
        assert!(row.held);
        let amounts = row.ordinary.as_ref().unwrap().amounts.exact().unwrap();
        assert_eq!(amounts.ordinary_held.atomic().0, held);
        assert_eq!(amounts.available_at_cut.atomic().0, held);
        assert_eq!(amounts.reserved_inputs.atomic().0, 0);
        assert_eq!(summary.asset, hex::encode(id));
        assert_eq!(summary.precision, Some(0));
        assert_eq!(
            summary
                .available_at_cut
                .as_ref()
                .unwrap()
                .exact()
                .unwrap()
                .atomic()
                .0,
            held
        );
    }

    let crossed = pages
        .select(
            &other.network,
            &other.wallet,
            &other.session,
            &other.account,
            Some(NATIVE),
        )
        .unwrap();
    assert!(
        pages
            .acquire_assets(
                &crossed,
                &other.network,
                &other.wallet,
                &other.session,
                &other.account,
                &client,
            )
            .is_err()
    );
    let unavailable = pages
        .publish_home(
            &crossed,
            &other.network,
            &other.wallet,
            &other.session,
            &other.account,
            None,
            |home| home,
        )
        .unwrap();
    assert!(matches!(
        unavailable.balances,
        BalanceRead::Unavailable {
            reason: ReadUnavailable::OwnerReadRefused
        }
    ));
    assert!(
        pages
            .publish_home(
                &selection,
                &owner.network,
                &owner.wallet,
                &owner.session,
                &owner.account,
                None,
                |_| panic!("old selection published after account switch"),
            )
            .is_err()
    );

    let review = exact_review(owner, other, &client);
    assert_eq!(review["source_account_hex"], home.context.account);
    assert_eq!(review["source_wallet_hex"], hex::encode(private.wallet_id));
    assert_eq!(file_inventory(&state), files_before);
    assert_eq!(
        cec_abci::joint_head::retained_selection_identity(&keyring).unwrap(),
        head_before
    );
    assert_eq!(client.ordinary_balances().unwrap(), private);

    let pause = client.pause().unwrap();
    let preview = owner
        .wallet
        .preview_command(&owner.session, pause.command())
        .unwrap();
    let grant = owner.wallet.approve(&owner.session, &preview).unwrap();
    assert!(matches!(
        client
            .deliver_once_authorized(&pause, &grant)
            .unwrap()
            .status,
        ResponseStatus::Observed
    ));
    let paused_status = client.status_details().unwrap();
    assert!(paused_status.paused);
    assert_eq!(paused_status.verified_height, cut.verified_height);
    let paused = pages
        .select(
            &owner.network,
            &owner.wallet,
            &owner.session,
            &owner.account,
            Some(NATIVE),
        )
        .unwrap();
    assert!(
        pages
            .acquire_assets(
                &paused,
                &owner.network,
                &owner.wallet,
                &owner.session,
                &owner.account,
                &client,
            )
            .is_err()
    );
    assert!(matches!(
        pages
            .publish_home(
                &paused,
                &owner.network,
                &owner.wallet,
                &owner.session,
                &owner.account,
                None,
                |home| home,
            )
            .unwrap()
            .balances,
        BalanceRead::Unavailable {
            reason: ReadUnavailable::OwnerReadRefused
        }
    ));
    let resume = client.resume().unwrap();
    let preview = owner
        .wallet
        .preview_command(&owner.session, resume.command())
        .unwrap();
    let grant = owner.wallet.approve(&owner.session, &preview).unwrap();
    assert!(matches!(
        client
            .deliver_once_authorized(&resume, &grant)
            .unwrap()
            .status,
        ResponseStatus::Observed
    ));
    assert!(!client.status_details().unwrap().paused);

    // Replay once, including the signed successor authenticating the named
    // balance state and the additional signed head used for stale rejection.
    let next_anchor = cut.verified_height + 2;
    wait("signed successor beyond the managed balance cut", || {
        let marker = env
            .history_blocks
            .join(format!("commit-{next_anchor}.json"));
        marker
            .metadata()
            .ok()
            .filter(|meta| meta.len() > 0)
            .map(|_| ())
    });
    let replay = VerifiedReplay::replay_until(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        next_anchor,
        Instant::now() + Duration::from_secs(120),
    )
    .unwrap();
    let signed_cut = &replay.blocks()[usize::try_from(cut.verified_height - 1).unwrap()];
    let successor = &replay.blocks()[usize::try_from(cut.verified_height).unwrap()];
    assert_eq!(signed_cut.height, evidence.checkpoint.height);
    assert_eq!(
        evidence.checkpoint.block_hash_hex,
        Some(hex::encode(signed_cut.block_hash))
    );
    assert_eq!(
        evidence.checkpoint.state_hash_hex,
        hex::encode(signed_cut.state_hash)
    );
    assert_eq!(current["state_hash"], evidence.checkpoint.state_hash_hex);
    assert_eq!(current["anchor_hash"], hex::encode(successor.block_hash));
    assert!(replay.ledger().committed_payments().is_empty());
    owner
        .wallet
        .renew_chain_trust(
            &owner.session,
            env.engine_genesis,
            env.history_blocks,
            next_anchor,
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
    let stale = pages
        .select(
            &owner.network,
            &owner.wallet,
            &owner.session,
            &owner.account,
            Some(NATIVE),
        )
        .unwrap();
    assert!(
        pages
            .acquire_assets(
                &stale,
                &owner.network,
                &owner.wallet,
                &owner.session,
                &owner.account,
                &client,
            )
            .is_err()
    );
    assert!(matches!(
        pages
            .publish_home(
                &stale,
                &owner.network,
                &owner.wallet,
                &owner.session,
                &owner.account,
                None,
                |home| home,
            )
            .unwrap()
            .balances,
        BalanceRead::Unavailable {
            reason: ReadUnavailable::OwnerReadRefused
        }
    ));
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    assert_eq!(monetary_counts(&env.genesis), baseline);

    let report = activity_fixture::lock(
        owner,
        "managed-balance-lock.json",
        LifecycleEvent::ManualLock,
    );
    assert_eq!(report.proof_jobs_started, 0);
    assert!(
        pages
            .publish_home(
                &stale,
                &owner.network,
                &owner.wallet,
                &owner.session,
                &owner.account,
                None,
                |_| panic!("locked selection published"),
            )
            .is_err()
    );
    save(
        "managed-balance-result.json",
        &json!({
            "process": std::process::id(),
            "current_independent_observation": current,
            "independent_signed_cut": signed_cut,
            "signed_successor": successor,
            "latest_signed_anchor": &replay.blocks().last().unwrap(),
            "home": home,
            "assets": assets,
            "exact_unapproved_review": review,
            "stale_cut_refused": true,
        "paused_acquisition_refused": true,
            "crossed_account_refused": true,
            "locked_selection_refused": true,
            "review_account_and_amount_fee_drift_refused": true,
        "stale_approval_refused_before_retention": true,
            "zero_financial_dispatches": true,
            "zero_proof_jobs": true,
            "unchanged_runtime_client_files": files_before.len(),
            "unchanged_joint_owner_head": hex::encode(head_before),
            "monetary_counts": baseline,
        }),
    );
    drop(client);
    for owner in owners {
        owner.wallet.close().unwrap();
    }
    drop(clock);
    services.stop().unwrap();
}
