//! S08 ordinary Send over the managed actor's own socket and independent Check.
#[path = "repeat_payment_fixture.rs"]
mod repeat_payment_fixture;
use super::*;
use activity_fixture::{cec_funding, lock, start, wait_for_admission};
use cec_nam::operation::AdmissionPolicy;
use cec_wallet::{
    native_network::{NativeDraftPaymentPlan, NativeOutgoingActivity, NativeOutgoingStatus},
    native_send_planning::NativeSendPlan,
    native_session::LifecycleEvent,
    pndr_api::{InitialProtection, Quote},
    runtime_client::ClientError,
    runtime_ipc::{RuntimeResponse, TypedRuntimeCommand},
};
use serde::{Deserialize, Serialize};

const MESSAGE: &str = "S08 message intended for the selected recipient";
const PRIVATE_NOTE: &str = "S08 installation-private annotation";

fn principal() -> u64 {
    // Preserve the original three-note selection, with funds for a fresh review.
    if fixture().is_repeat_fixture() {
        500
    } else {
        PRINCIPAL
    }
}

#[derive(Serialize, Deserialize)]
struct Original {
    process: u32,
    id: String,
    request_sha256: String,
    quote: Quote,
}

fn connect(owner: &mut Owner, env: &SetupEnvironment<'_>, workers: &Workers) -> Arc<RuntimeClient> {
    let (actor, state) = start(owner, env, workers, Role::Payer);
    Arc::new(
        owner
            .wallet
            .runtime_client(&owner.session, &actor, &state)
            .unwrap(),
    )
}

fn single_plan(
    owner: &Owner,
    client: &RuntimeClient,
    draft: Id,
    revision: Id,
    inputs: &[SignedInput<'_>],
) -> NativeSendPlan {
    match owner
        .network
        .plan_draft_payment(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            draft,
            revision,
            inputs,
            SendChoices {
                maximum: false,
                fee: FeeChoice::Custom {
                    atoms: TARGET_FEE.to_string(),
                },
                deadline: DeadlineChoice::NoExpiration,
            },
        )
        .unwrap()
    {
        NativeDraftPaymentPlan::Send(plan) => plan,
        NativeDraftPaymentPlan::Batch(_) => panic!("one protected leg selected Batch"),
    }
}

fn quote(route: &OriginalCommandRoute) -> Quote {
    let request = route.load_original().unwrap();
    let TypedRuntimeCommand::ContactPayment {
        operation: WalletCommand::Confirm { command_id, quote },
    } = request.command()
    else {
        panic!("retained original is not Confirm");
    };
    assert_eq!(command_id, route.local_request_id());
    assert_eq!(quote.legs.len(), 1);
    assert_eq!(quote.legs[0].payment.amount, principal());
    assert_eq!(quote.legs[0].payment.asset_hex, hex::encode(NATIVE));
    assert_eq!(quote.fee, TARGET_FEE);
    assert!(quote.admission.is_none());
    assert_eq!(quote.memo, MESSAGE);
    assert!(quote.request_id.is_none());
    assert!(
        !serde_json::to_string(&quote)
            .unwrap()
            .contains(PRIVATE_NOTE)
    );
    quote.clone()
}

fn durable_original(client: &RuntimeClient, route: &OriginalCommandRoute, state: &Path) -> Value {
    let retained = route.load_original().unwrap();
    let lock = state.join(format!("{}.delivery.lock", route.local_request_id()));
    assert!(fs::symlink_metadata(&lock).unwrap().is_file());
    json!({
        "protected_request_sha256": hex::encode(sha(&client.request_file(&retained).unwrap())),
        "protected_receipt_sha256": hex::encode(sha(&client.receipt_file(&retained).unwrap())),
        "delivery_lock_sha256": hex::encode(sha(&lock)),
    })
}

fn assert_status(view: &NativeOutgoingActivity, original: &Original, receipt: &RuntimeResponse) {
    assert_eq!(view.original_id, original.id);
    assert_eq!(hex::encode(view.request_hash), original.request_sha256);
    assert!(view.status == NativeOutgoingStatus::Confirmed);
    assert!(view.confirmation.is_some());
    assert!(view.approval_retained && view.proof_dispatched && view.candidate_prepared);
    assert!(view.initial_protection == InitialProtection::Established);
    assert!(view.historical_transport == Some(receipt.status));
    assert_eq!(view.fees.original_id, original.id);
    assert_eq!(hex::encode(view.fees.request_hash), original.request_sha256);
    assert!(view.fees.historical_transport == Some(receipt.status));
    assert!(view.fees.collection.is_some());
}

fn assert_hidden(view: &NativeOutgoingActivity) {
    assert!(view.amounts.exact().is_none());
    assert!(view.fees.approved_fee_cec.exact().is_none());
    assert!(
        view.fees
            .collection
            .as_ref()
            .unwrap()
            .fee_cec
            .exact()
            .is_none()
    );
    let data = serde_json::to_string(view).unwrap();
    assert!(!data.contains(PRIVATE_NOTE) && !data.contains(MESSAGE));
}

fn live(env: &SetupEnvironment<'_>, workers: &Workers, selection: &Path, authorization: &Value) {
    let owners = authorization["pndr_binding"]["owners"].as_array().unwrap();
    let owner_keys =
        std::array::from_fn(|i| cec_api::id(owners[i]["owner_key_hex"].as_str().unwrap()).unwrap());
    let baseline = monetary_counts(&env.genesis);
    let repeat = fixture().is_repeat_fixture();
    let mut capacity = None;
    let (mut wallets, services, _clock) = enroll(env, owner_keys, workers, |payer| {
        if !repeat {
            capacity = Some(capacity_fixture::prepare(payer, env, workers));
        }
    });
    let (payer, other) = wallets.split_at_mut(1);
    let sender = &mut payer[0];
    let recipient = &other[0];
    save(
        "wallet-start-anchor-request.json",
        &json!({"original_height":env.original_height}),
    );
    let anchor = wait("current authenticated startup anchor", || {
        fs::read(root().join("wallet-start-anchor.json"))
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
    });
    trust(sender, env, anchor, GuardMode::Create);
    let required_until = u64::from_be_bytes(
        fs::read(root().join("funding-origin"))
            .unwrap()
            .try_into()
            .unwrap(),
    ) + FUNDED_SECONDS;
    let settings = sender
        .wallet
        .fixture_service_settings(
            &sender.session,
            fixture(),
            Role::Payer,
            workers,
            required_until,
        )
        .unwrap();
    let funding = sender
        .wallet
        .fixture_fee_funding(
            &sender.session,
            &sender.request,
            env,
            &settings,
            Instant::now() + Duration::from_secs(180),
        )
        .unwrap();
    assert_eq!(funding.keys().copied().collect::<Vec<_>>(), [30, 40, 1000]);
    let client = connect(sender, env, workers);
    let receiving = fs::read(root().join("q-receive.public")).unwrap();
    let change = fs::read(root().join("p-change.public")).unwrap();
    import_policy(sender, &client, &change, "S08 payer change");
    sync(sender, &client, env);
    if repeat {
        import_policy(
            sender,
            &client,
            &receiving,
            "S13 independent protected recipient",
        );
    } else if let Some(capacity) = capacity {
        capacity_fixture::check(sender, &client, env, capacity);
    }

    let before = client.ordinary_balances().unwrap();
    assert_eq!(cec_funding(&before), (1070, 0, 1070));
    assert_eq!(monetary_counts(&env.genesis), baseline);
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    save("direct-sender-before.json", &before);

    sender.network.set_hide_amounts(random(), true).unwrap();
    let (draft, revision) = (random(), random());
    let fields = DraftFields {
        rows: vec![DraftRow {
            input: receiving.clone(),
            payment: PaymentLeg {
                root_hex: hex::encode(&receiving[11..43]),
                asset_hex: hex::encode(NATIVE),
                amount: principal(),
            },
        }],
        memo: MESSAGE.into(),
        private_note: PRIVATE_NOTE.into(),
        request_id: None,
        fee: TARGET_FEE,
    };
    sender
        .network
        .edit_draft(
            &sender.network.token().unwrap(),
            &sender.account,
            draft,
            None,
            revision,
            fields,
        )
        .unwrap();
    let saved = sender
        .network
        .working_draft(&sender.network.token().unwrap(), &sender.account)
        .unwrap()
        .unwrap();
    assert_eq!(saved.id, draft);
    assert_eq!(saved.revision, revision);
    assert_eq!(saved.fields.private_note, PRIVATE_NOTE);
    let delivery = payment_input_context(sender);
    let inputs = [payment_input(&receiving, &delivery)];
    let plan = single_plan(sender, &client, draft, revision, &inputs);
    sender
        .network
        .publish_send_plan(
            &sender.wallet,
            &sender.session,
            &sender.account,
            &client,
            &plan,
            &inputs,
            |view| {
                assert_eq!(view.recipient_message, MESSAGE);
                assert_eq!(view.plan.precision, 0);
                assert_eq!(view.plan.input_count, Some(1));
                assert_eq!(view.plan.change_output_count, Some(1));
                assert!(view.plan.network_admission_allowed);
                // This selected DposS06Local profile authenticates the
                // predecessor NAM2 grammar and has no signed height deadline.
                assert!(view.plan.quote.as_ref().unwrap().admission.is_none());
                assert!(!serde_json::to_string(view).unwrap().contains(PRIVATE_NOTE));
                save("direct-current-plan.json", view);
            },
        )
        .unwrap();
    let mut review = sender
        .network
        .review_send(
            &sender.wallet,
            &sender.session,
            &sender.account,
            &client,
            plan,
            &inputs,
        )
        .unwrap();
    // A genuine other account cannot publish this payer's exact review.
    assert!(
        sender
            .network
            .publish_send_review(
                &sender.wallet,
                &sender.session,
                &recipient.account,
                &client,
                &mut review,
                &inputs,
                |_| panic!("wrong account published a review"),
            )
            .is_err()
    );
    let same_revision = sender
        .network
        .review_send(
            &sender.wallet,
            &sender.session,
            &sender.account,
            &client,
            single_plan(sender, &client, draft, revision, &inputs),
            &inputs,
        )
        .unwrap();
    assert_eq!(review.original_id(), same_revision.original_id());
    assert!(matches!(
        client.load(review.original_id()),
        Err(ClientError::Io | ClientError::PrivateFile)
    ));
    drop(same_revision);
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    assert_eq!(client.ordinary_balances().unwrap(), before);
    assert_eq!(monetary_counts(&env.genesis), baseline);
    save(
        "direct-review-guards.json",
        &json!({
            "wrong_account_refused": true,
            "same_revision_original": review.original_id(),
            "before_approval": true,
            "financial_dispatch_counts": client.financial_dispatch_counts(),
            "validator_counts": baseline,
        }),
    );

    sender
        .network
        .publish_send_review(
            &sender.wallet,
            &sender.session,
            &sender.account,
            &client,
            &mut review,
            &inputs,
            |view| {
                assert_eq!(view.payment.atoms, principal().to_string());
                assert_eq!(view.payment.precision, 0);
                assert_eq!(view.cec_fee.atoms, TARGET_FEE.to_string());
                assert_eq!(
                    view.total_cec_funding.atoms,
                    (principal() + TARGET_FEE).to_string()
                );
                assert_eq!(view.recipient_message, MESSAGE);
                assert!(
                    view.message_audience
                        .contains("This payment cannot deliver message text.")
                );
                assert!(!view.render_text().contains(PRIVATE_NOTE));
                save("direct-exact-review.json", view);
            },
        )
        .unwrap();
    let approved = sender
        .network
        .approve_send(
            &sender.wallet,
            &sender.session,
            &sender.account,
            &client,
            review,
            &inputs,
        )
        .unwrap_or_else(|failure| {
            save(
                "direct-approval-failure.json",
                &json!({
                    "original": failure.original_id,
                    "retention_may_have_completed": failure.retention_may_have_completed,
                    "retained_original": failure.retained_original.is_some(),
                }),
            );
            panic!("exact review approval refused; retain its original if present")
        });
    let route = approved.original();
    let original = Original {
        process: std::process::id(),
        id: route.local_request_id().to_owned(),
        request_sha256: route.request_sha256_hex().to_owned(),
        quote: quote(route),
    };
    assert!(
        route
            .recorded_response_with_client(&client)
            .unwrap()
            .is_none()
    );
    save("direct-original.json", &original);
    let direct = approved.deliver_once(&client);
    let route = direct.original;
    match direct.result {
        Ok(reply) => save("direct-initial-transport.json", &reply),
        Err(error) => save("direct-delivery-error.json", &error.to_string()),
    }
    let receipt = route
        .recorded_response_with_client(&client)
        .unwrap()
        .unwrap();
    assert!(matches!(
        receipt.status,
        ResponseStatus::Accepted | ResponseStatus::Unknown
    ));
    assert_eq!(client.financial_dispatch_counts(), (1, 1));
    save("direct-historical-receipt.json", &receipt);

    let address = authorization["nodes"][0]["api_address"].as_str().unwrap();
    let metrics_token =
        fs::read_to_string(root().join("native/validators/v000/metrics-token")).unwrap();
    wait_for_admission(address, &format!("Bearer {}", metrics_token.trim()));

    // Explicit owner Sync advances authenticated history and reconciles the
    // already released original. It has its own native grant and evidence.
    let synchronized = wait("signed inclusion available to the paid original", || {
        assert!(!sender.wallet.runtime_is_finished(), "payer actor stopped");
        sync(sender, &client, env);
        let view = observe(sender, &client, &route);
        view.confirmation
            .as_ref()
            .is_some_and(|confirmation| {
                !repeat || confirmation.observation.height > confirmation.inclusion.height
            })
            .then_some(view)
    });
    let verified = client.ordinary_balances().unwrap();
    save(
        "direct-owner-sync.json",
        &json!({
            "before_cut": before.cut,
            "after_cut": verified.cut,
            "original": original.id,
            "financial_dispatch_counts": client.financial_dispatch_counts(),
            "validator_counts": monetary_counts(&env.genesis),
        }),
    );
    assert_status(&synchronized, &original, &receipt);
    let remainder = u128::from(1070 - principal() - TARGET_FEE);
    assert_eq!(cec_funding(&verified), (remainder, 0, remainder));
    assert_eq!(
        verified.coverage.spent_notes,
        before.coverage.spent_notes + 1
    );
    assert!(
        before
            .assets
            .iter()
            .filter(|row| row.asset != NATIVE)
            .eq(verified.assets.iter().filter(|row| row.asset != NATIVE))
    );

    let signed = signed_payment(env, &synchronized, &funding);
    save("direct-signed-accounting.json", &signed);
    let counts = monetary_counts(&env.genesis);
    assert!(
        counts
            .as_array()
            .unwrap()
            .iter()
            .zip(baseline.as_array().unwrap())
            .all(|(after, before)| after["fee_market"] == before["fee_market"])
    );
    assert_eq!(
        counts
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["ordinary"].as_u64().unwrap())
            .sum::<u64>(),
        1,
    );

    // A host event and manual Check both use native passive publication. Record
    // them separately from owner Sync and retain the user's Hide Amounts choice.
    let hidden = observe(sender, &client, &route);
    assert_status(&hidden, &original, &receipt);
    assert_hidden(&hidden);
    save("direct-live-hidden.json", &hidden);
    sender.network.set_hide_amounts(random(), false).unwrap();
    let visible = check(sender, &client, &route);
    assert_status(&visible, &original, &receipt);
    assert_eq!(visible.transaction_id_hex, synchronized.transaction_id_hex);
    let rows = visible.amounts.exact().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].asset_hex, hex::encode(NATIVE));
    assert_eq!(rows[0].amount.to_string(), principal().to_string());
    assert_eq!(
        visible.fees.approved_fee_cec.exact().unwrap().to_string(),
        TARGET_FEE.to_string()
    );
    assert_eq!(
        visible
            .fees
            .collection
            .as_ref()
            .unwrap()
            .fee_cec
            .exact()
            .unwrap()
            .to_string(),
        TARGET_FEE.to_string(),
    );
    let state = sender.request.directory.join("runtime-client");
    let original_files = durable_original(&client, &route, &state);
    if repeat {
        let before_repeat = client.financial_dispatch_counts();
        let pending_before_repeat = client.status_details().unwrap().pending_commands;
        repeat_payment_fixture::create_draft(sender, recipient, &client, &original);
        let after_repeat = client.financial_dispatch_counts();
        let pending_after_repeat = client.status_details().unwrap().pending_commands;
        assert_eq!(before_repeat, after_repeat);
        assert_eq!(pending_before_repeat, pending_after_repeat);
        assert_eq!(client.ordinary_balances().unwrap(), verified);
        assert_eq!(monetary_counts(&env.genesis), counts);
        assert_eq!(durable_original(&client, &route, &state), original_files);
        save(
            "s13-no-repeat-effects.json",
            &json!({
                "financial_dispatch_before": before_repeat,
                "financial_dispatch_after": after_repeat,
                "pending_before": pending_before_repeat,
                "pending_after": pending_after_repeat,
                "owner_balance_and_cut_unchanged": true,
                "original_files_unchanged": original_files,
                "validator_counters_unchanged": counts,
            }),
        );
    }
    sender.network.set_hide_amounts(random(), true).unwrap();
    assert_eq!(client.ordinary_balances().unwrap(), verified);
    assert_eq!(client.financial_dispatch_counts(), (1, 1));
    assert_eq!(monetary_counts(&env.genesis), counts);
    save(
        "direct-live-passive.json",
        &json!({
            "activity": visible,
            "balances": verified,
            "financial_dispatch_counts": client.financial_dispatch_counts(),
            "validator_counts": counts,
        }),
    );
    assert_eq!(durable_original(&client, &route, &state), original_files);
    save("direct-original-files.json", &original_files);
    drop(route);
    drop(client);
    let report = lock(
        sender,
        "direct-live-stop.json",
        LifecycleEvent::WindowClosed,
    );
    assert_eq!(report.proof_jobs_started, 1);
    assert_eq!(report.worker_failures, 0);
    save(
        "wallet-cold-anchor-request.json",
        &(verified.cut.verified_height + 1),
    );
    wait("valid signed independent cold anchor", || {
        root()
            .join("wallet-cold-anchor.json")
            .is_file()
            .then_some(())
    });
    let cold = Command::new(std::env::current_exe().unwrap())
        .arg(selection)
        .args(["--phase", "direct-cold"])
        .status()
        .unwrap();
    assert!(cold.success(), "independent managed cold process failed");
    assert_eq!(monetary_counts(&env.genesis), counts);
    for owner in wallets {
        owner.wallet.close().unwrap();
    }
    services.stop().unwrap();
}

fn observe(
    owner: &Owner,
    client: &RuntimeClient,
    route: &OriginalCommandRoute,
) -> NativeOutgoingActivity {
    owner
        .network
        .observe_original_activity(&owner.wallet, &owner.session, &owner.account, client, route)
        .unwrap()
}

fn check(
    owner: &Owner,
    client: &RuntimeClient,
    route: &OriginalCommandRoute,
) -> NativeOutgoingActivity {
    owner
        .network
        .check_original_status(&owner.wallet, &owner.session, &owner.account, client, route)
        .unwrap()
}

fn signed_payment(
    env: &SetupEnvironment<'_>,
    view: &NativeOutgoingActivity,
    funding: &BTreeMap<u64, Id>,
) -> Value {
    let confirmation = view.confirmation.as_ref().unwrap();
    let inclusion = confirmation.inclusion.height;
    let candidate = cec_api::id(view.transaction_id_hex.as_deref().unwrap()).unwrap();
    let replay = VerifiedReplay::replay(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        inclusion,
    )
    .unwrap();
    let following = replay
        .verify_follow_on_until(
            &env.genesis,
            env.history_helper,
            env.engine_genesis,
            env.history_blocks,
            Instant::now() + Duration::from_secs(180),
        )
        .unwrap();
    assert_eq!(following.height, inclusion + 1);
    let ledger = replay.ledger();
    assert_eq!(
        confirmation.inclusion.state_hash_hex,
        hex::encode(ledger.state_hash())
    );
    assert_eq!(
        confirmation.inclusion.block_hash_hex.as_deref(),
        Some(hex::encode(replay.native_tip()).as_str())
    );
    assert_eq!(ledger.applied().get(&candidate).unwrap().0, inclusion);
    let payments = ledger.committed_payments();
    assert_eq!(payments.len(), 1);
    assert_eq!(payments[0].height(), inclusion);
    let payment = payments[0].payment();
    assert_eq!(payment.tx_id(), &candidate);
    assert_eq!(payment.fee(), TARGET_FEE);
    assert_eq!(payment.commitments().len(), 2);
    assert_eq!(payment.nullifiers(), [funding[&1000]]);
    assert_eq!(ledger.spends().get(&funding[&1000]), Some(&candidate));
    assert!(
        !ledger.spends().contains_key(&funding[&30])
            && !ledger.spends().contains_key(&funding[&40])
    );

    let payment_candidate = Candidate::decode(payment.bytes()).unwrap();
    assert_eq!(payment_candidate.identity().unwrap(), candidate);
    assert!(matches!(payment_candidate.body.kind, Kind::Transfer));
    assert!(matches!(
        payment_candidate.body.admission,
        AdmissionPolicy::HistoricalNam2
    ));
    assert!(!payment_candidate.proof.is_empty());
    let staking = ledger.staking().unwrap();
    let funded = staking.funding_record(inclusion).unwrap();
    assert_eq!(funded.fee_atoms, TARGET_FEE);
    assert_eq!(staking.funded_fee_atoms(), u128::from(TARGET_FEE));
    assert_eq!(ledger.collected_fees(), 0);
    json!({
        "original": view.original_id,
        "request_sha256": hex::encode(view.request_hash),
        "candidate": hex::encode(candidate),
        "committed_candidate_sha256": hex::encode(Sha256::digest(payment.bytes())),
        "proof_sha256": hex::encode(Sha256::digest(&payment_candidate.proof)),
        "checkpoint": confirmation.inclusion,
        "successor": following.height,
        "successor_hash": hex::encode(following.block_hash),
        "cec_inputs": [1000],
        "unused_cec_inputs": [30, 40],
        "nullifier": hex::encode(funding[&1000]),
        "payment_commitments": payment.commitments().iter().map(hex::encode).collect::<Vec<_>>(),
        "recipient_cec_atoms": principal(),
        "change_cec_atoms": 1000 - principal() - TARGET_FEE,
        "initial_protection": view.initial_protection,
        "funded_fee_atoms": funded.fee_atoms,
        "funded_subsidy_atoms": funded.reward_atoms,
        "residual_fee_holding_atoms": ledger.collected_fees(),
    })
}

fn cold(env: &SetupEnvironment<'_>, workers: &Workers) {
    let original: Original = load("direct-original.json");
    assert_ne!(original.process, std::process::id());
    let mut sender = open_retained_owner(env);
    let anchor = load("wallet-cold-anchor.json");
    trust(&sender, env, anchor, GuardMode::Open);
    let client = connect(&mut sender, env, workers);
    let route = sender
        .network
        .open_original_with_client(
            &sender.wallet,
            &sender.session,
            &sender.account,
            &client,
            &original.id,
        )
        .unwrap();
    assert_eq!(route.request_sha256_hex(), original.request_sha256);
    assert!(quote(&route) == original.quote);
    let receipt = route
        .recorded_response_with_client(&client)
        .unwrap()
        .unwrap();
    let historical: Value = load("direct-historical-receipt.json");
    assert_eq!(serde_json::to_value(&receipt).unwrap(), historical);

    let state = sender.request.directory.join("runtime-client");
    let retained_files: Value = load("direct-original-files.json");
    assert_eq!(durable_original(&client, &route, &state), retained_files);
    let balances = client.ordinary_balances().unwrap();
    let status = client.status_details().unwrap();
    let counts = monetary_counts(&env.genesis);
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    let automatic = observe(&sender, &client, &route);
    let manual = check(&sender, &client, &route);
    let signed: Value = load("direct-signed-accounting.json");
    for view in [&automatic, &manual] {
        assert_status(view, &original, &receipt);
        assert_hidden(view);
        assert_eq!(
            view.transaction_id_hex.as_deref(),
            signed["candidate"].as_str()
        );
        assert_eq!(
            serde_json::to_value(&view.confirmation.as_ref().unwrap().inclusion).unwrap(),
            signed["checkpoint"]
        );
    }
    assert_eq!(client.ordinary_balances().unwrap(), balances);
    assert_eq!(
        client.status_details().unwrap().pending_commands,
        status.pending_commands
    );
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    assert_eq!(monetary_counts(&env.genesis), counts);
    assert_eq!(durable_original(&client, &route, &state), retained_files);
    assert!(matches!(
        client.deliver_once(&route.load_original().unwrap()),
        Err(ClientError::Authorization)
    ));
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    assert_eq!(durable_original(&client, &route, &state), retained_files);
    save(
        "direct-cold-passive.json",
        &json!({
            "process":std::process::id(),
            "prior_process":original.process,
            "authenticated_anchor": anchor,
            "quote": original.quote,
            "historical_receipt":receipt,
            "automatic":automatic,
            "manual":manual,
            "balances":balances,
            "unchanged_original_files":retained_files,
            "attempted_without_approval_refused_before_ipc":true,
            "financial_dispatch_counts":client.financial_dispatch_counts(),
            "validator_counts":counts,
            "owner_sync":false,
        }),
    );
    if fixture().is_repeat_fixture() {
        repeat_payment_fixture::approve_draft(&mut sender, &client, &original);
        assert_eq!(client.ordinary_balances().unwrap(), balances);
        assert_eq!(client.financial_dispatch_counts(), (0, 0));
        assert_eq!(monetary_counts(&env.genesis), counts);
        assert_eq!(durable_original(&client, &route, &state), retained_files);
    }
    drop(route);
    drop(client);
    let report = lock(
        &mut sender,
        "direct-cold-stop.json",
        LifecycleEvent::WindowClosed,
    );
    assert_eq!(report.proof_jobs_started, 0);
    assert_eq!(report.network_jobs_started, 0);
    assert_eq!(report.worker_failures, 0);
}

fn resume_review(env: &SetupEnvironment<'_>, workers: &Workers, selection: &Path) {
    assert_eq!(fixture(), Fixture::W21RepeatR3);
    let record = selection.parent().unwrap();
    assert_eq!(record, root().join("review-resume-01"));
    let funded_until = u64::from_be_bytes(
        fs::read(root().join("funding-origin"))
            .unwrap()
            .try_into()
            .unwrap(),
    ) + FUNDED_SECONDS;
    let remaining = funded_until
        .checked_sub(now())
        .expect("original service window expired");
    let clock = WallClock::start();
    let services = Services::resume_fixture(
        fixture(),
        workers,
        &workers.coordinator,
        Instant::now() + Duration::from_secs(remaining.min(300)),
    )
    .unwrap();
    let original: Original = load("direct-original.json");
    let signed: Value = load("direct-signed-accounting.json");
    let retained_files: Value = load("direct-original-files.json");
    let mut sender = open_retained_owner(env);
    let anchor: u64 =
        serde_json::from_slice(&fs::read(record.join("wallet-resumed-anchor.json")).unwrap())
            .unwrap();
    trust(&sender, env, anchor, GuardMode::Open);
    let client = connect(&mut sender, env, workers);
    let route = sender
        .network
        .open_original_with_client(
            &sender.wallet,
            &sender.session,
            &sender.account,
            &client,
            &original.id,
        )
        .unwrap();
    assert_eq!(route.request_sha256_hex(), original.request_sha256);
    assert!(quote(&route) == original.quote);
    let receipt = route
        .recorded_response_with_client(&client)
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::to_value(&receipt).unwrap(),
        load::<Value>("direct-historical-receipt.json")
    );
    let state = sender.request.directory.join("runtime-client");
    assert_eq!(durable_original(&client, &route, &state), retained_files);
    let before = client.ordinary_balances().unwrap();
    let counts = monetary_counts(&env.genesis);
    assert_eq!(client.financial_dispatch_counts(), (0, 0));

    // A separate user Sync joins current signed history and the retained
    // spender's private scan. The passive cold-view evidence remains intact.
    sync(&sender, &client, env);
    let after = client.ordinary_balances().unwrap();
    let trusted = serde_json::to_value(
        sender
            .wallet
            .current_chain_observation(&sender.session)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        after.cut.verified_height,
        trusted["state_height"].as_u64().unwrap()
    );
    assert_eq!(after.cut.private_scan_height, after.cut.verified_height);
    assert!(after.cut.verified_height > before.cut.verified_height);
    assert_eq!(after.assets, before.assets);
    let old = check(&sender, &client, &route);
    assert_status(&old, &original, &receipt);
    assert_eq!(
        old.transaction_id_hex.as_deref(),
        signed["candidate"].as_str()
    );
    assert_eq!(
        serde_json::to_value(&old.confirmation.as_ref().unwrap().inclusion).unwrap(),
        signed["checkpoint"]
    );
    assert_eq!(durable_original(&client, &route, &state), retained_files);
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    save_at(
        &record.join("s13-resumed-owner-sync.json"),
        &json!({
            "original": original.id, "candidate": old.transaction_id_hex, "anchor": anchor,
            "prior_private_cut": before.cut, "current_private_cut": after.cut, "signed_client_cut":trusted,
            "original_files_unchanged": retained_files,
            "financial_dispatch_counts":client.financial_dispatch_counts(),
        }),
    );

    repeat_payment_fixture::resume_draft_review(&sender, &client, &original, record);
    assert_eq!(client.ordinary_balances().unwrap(), after);
    assert_eq!(client.status_details().unwrap().pending_commands, 0);
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    assert_eq!(monetary_counts(&env.genesis), counts);
    assert_eq!(durable_original(&client, &route, &state), retained_files);
    drop(route);
    drop(client);
    let report = lock(
        &mut sender,
        "review-resume-01/s13-resumed-owner-stop.json",
        LifecycleEvent::WindowClosed,
    );
    assert_eq!(report.proof_jobs_started, 0);
    assert_eq!(report.worker_failures, 0);
    services.stop().unwrap();
    drop(clock);
}

pub(super) fn run(
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    selection: &Path,
    authorization: &Value,
    phase: &[String],
) {
    match phase {
        [flag, mode] if flag == "--phase" && mode == "direct-live" => {
            live(env, workers, selection, authorization)
        }
        [flag, mode] if flag == "--phase" && mode == "direct-cold" => cold(env, workers),
        [flag, mode] if flag == "--phase" && mode == "repeat-review-resume" => {
            resume_review(env, workers, selection)
        }
        _ => panic!("expected selected direct or Repeat review phase"),
    }
}
