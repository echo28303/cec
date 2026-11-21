//! A normal managed Transfer through native Lock, a separate-process reopen,
//! and independent recipient import. The local proxy withholds one real reply.
use super::*;
use cec_wallet::{
    native_network::{NativeIncomingStatus, NativeOutgoingStatus},
    native_session::LifecycleEvent,
    ordinary_balances::OrdinaryBalances,
    pndr_owner_runtime::OwnerRuntimeReport,
};

fn funded_deadline() -> Instant {
    let origin = u64::from_be_bytes(
        fs::read(root().join("funding-origin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let remaining = (UNIX_EPOCH + Duration::from_secs(origin + FUNDED_SECONDS))
        .duration_since(SystemTime::now())
        .expect("selected service window expired");
    Instant::now() + remaining
}

pub(super) fn start(
    owner: &mut Owner,
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    role: Role,
) -> (PathBuf, PathBuf) {
    let origin = u64::from_be_bytes(
        fs::read(root().join("funding-origin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let config = runtime_config_for_role(owner, env, workers, origin + FUNDED_SECONDS, None, role);
    owner
        .wallet
        .start(&owner.session, config, funded_deadline())
        .unwrap();
    let state = owner.request.directory.join("runtime-client");
    if !state.exists() {
        mkdir(&state);
    }
    (owner.request.directory.join("actor.sock"), state)
}

pub(super) fn cec_funding(balances: &OrdinaryBalances) -> (u128, u128, u128) {
    balances
        .assets
        .iter()
        .find(|row| row.asset == NATIVE)
        .map_or((0, 0, 0), |row| {
            (
                row.ordinary_held.atomic().0,
                row.reserved_inputs.atomic().0,
                row.available_at_cut.atomic().0,
            )
        })
}

pub(super) fn lock(owner: &mut Owner, record: &str, event: LifecycleEvent) -> OwnerRuntimeReport {
    let start = Instant::now();
    assert!(owner.wallet.lifecycle_handle().notify(event).unwrap());
    let revoked = owner.wallet.interaction_status();
    assert!(!revoked.active && revoked.cleanup_pending);
    assert!(owner.network.token().is_err());
    let revoked_ms = start.elapsed().as_millis();
    let report = owner.wallet.finish_pending_cleanup().unwrap().unwrap();
    let stopped = owner.wallet.interaction_status();
    save(
        record,
        &json!({
            "process": std::process::id(),
            "access_revoked_ms": revoked_ms,
            "cleanup_elapsed_ms": start.elapsed().as_millis(),
            "report": report,
            "access_active": stopped.active,
            "cleanup_pending": stopped.cleanup_pending,
            "cleanup_failed": stopped.cleanup_failed,
        }),
    );
    assert!(!stopped.active && !stopped.cleanup_pending && !stopped.cleanup_failed);
    assert_eq!(report.unfinished_workers, 0);
    assert!(report.terminal_error.is_none());
    report
}

fn live(env: &SetupEnvironment<'_>, workers: &Workers, selection: &Path, authorization: &Value) {
    let owners = authorization["pndr_binding"]["owners"].as_array().unwrap();
    let owner_keys = std::array::from_fn(|index| {
        cec_api::id(owners[index]["owner_key_hex"].as_str().unwrap()).unwrap()
    });
    let (mut wallets, services, _clock) = enroll(env, owner_keys, workers, |_| {});
    save(
        "wallet-start-anchor-request.json",
        &json!({"original_height":env.original_height}),
    );
    let anchor: u64 = wait("fresh authenticated startup anchor", || {
        fs::read(root().join("wallet-start-anchor.json"))
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
    });
    let sender = &mut wallets[0];
    trust(sender, env, anchor, GuardMode::Create);
    let (actor, state) = start(sender, env, workers, Role::Payer);
    let proxy = sender.request.directory.join("client.sock");
    let loss = reply_loss::ReplyLoss::exact(
        &proxy,
        &actor,
        &root().join("activity-withheld-confirm.json"),
    );
    let client = Arc::new(
        sender
            .wallet
            .runtime_client(&sender.session, &proxy, &state)
            .unwrap(),
    );
    let receiving = fs::read(root().join("q-receive.public")).unwrap();
    let change = fs::read(root().join("p-change.public")).unwrap();
    import_policy(sender, &client, &change, "S07 exact payer change");
    import_policy(sender, &client, &receiving, "S07 authenticated recipient");
    sync(sender, &client, env);

    let before = client.ordinary_balances().unwrap();
    assert_eq!(cec_funding(&before), (1070, 0, 1070));
    sender.network.set_hide_amounts(random(), true).unwrap();
    let (draft, revision) = payment_draft(sender, &receiving, "S07 selected ordinary Transfer");
    let delivery = payment_input_context(sender);
    let inputs = [payment_input(&receiving, &delivery)];
    let mut review = sender
        .network
        .review_send(
            &sender.wallet,
            &sender.session,
            &sender.account,
            &client,
            payment_plan(sender, &client, draft, revision, &inputs),
            &inputs,
        )
        .unwrap();
    sender
        .network
        .publish_send_review(
            &sender.wallet,
            &sender.session,
            &sender.account,
            &client,
            &mut review,
            &inputs,
            |view| save("activity-exact-review.json", view),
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
        .unwrap();
    let route = approved.original();
    save(
        "activity-original.json",
        &json!({
            "original": route.local_request_id(),
            "request_sha256": route.request_sha256_hex(),
            "process": std::process::id(),
            "approved_fee": TARGET_FEE,
        }),
    );
    save("activity-sender-before.json", &before);
    loss.withhold_once(route.local_request_id());
    let dispatched = approved.deliver_once(&client);
    let receipt = dispatched.result.unwrap();
    assert!(matches!(receipt.status, ResponseStatus::Unknown));
    assert!(loss.dropped.load(std::sync::atomic::Ordering::Acquire));
    save("activity-initial-transport.json", &receipt);
    let withheld: Value = load("activity-withheld-confirm.json");
    assert!(matches!(
        withheld["actor_status"].as_str(),
        Some("accepted" | "unknown")
    ));

    let route = dispatched.original;
    let stale_view = sender.network.token().unwrap();
    let queued_callback = sender
        .network
        .begin_original_activity(
            &sender.wallet,
            &sender.session,
            &sender.account,
            &client,
            &route,
        )
        .unwrap();
    let address = authorization["nodes"][0]["api_address"].as_str().unwrap();
    let metrics_token =
        fs::read_to_string(root().join("native/validators/v000/metrics-token")).unwrap();
    let metrics_auth = format!("Bearer {}", metrics_token.trim());

    // The isolated node increments this counter after ordinary admission.
    // Use it to time Lock without waiting for a wallet refresh or callback.
    // Signed history below verifies the exact original and the Lock boundary.
    let (lock_time, report) = std::thread::scope(|scope| {
        let callback = scope.spawn(move || queued_callback.read());
        wait_for_admission(address, &metrics_auth);
        let lock_time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let report = lock(
            sender,
            "activity-sender-stop.json",
            LifecycleEvent::ManualLock,
        );
        let late_read = callback.join().unwrap();
        assert!(
            sender
                .network
                .finish_original_activity(
                    &sender.wallet,
                    &sender.session,
                    &sender.account,
                    late_read,
                )
                .is_err()
        );
        (lock_time, report)
    });
    let post_lock_height = api(address, Request::GetHealth).unwrap()["height"]
        .as_u64()
        .unwrap();
    let post_lock_time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    assert!(
        sender
            .network
            .publish(&stale_view, || panic!("revoked view published"))
            .is_err()
    );
    assert!(
        sender
            .network
            .check_original_status(
                &sender.wallet,
                &sender.session,
                &sender.account,
                &client,
                &route,
            )
            .is_err()
    );
    assert_eq!(report.proof_jobs_started, 1);
    assert_eq!(loss.financial_dispatches(), [1, 0, 0]);
    assert_eq!(loss.contribution_dispatches(), 0);
    assert_eq!(loss.forwarded_financial(), [1, 0, 0, 0]);
    save(
        "activity-lock-boundary.json",
        &json!({
            "original": route.local_request_id(),
            "request_sha256": route.request_sha256_hex(),
            "ordinary_admission_counter_at_revocation": 1,
            "lock_unix_ms": lock_time.as_millis(),
            "after_cleanup_unix_ms": post_lock_time.as_millis(),
            "after_cleanup_live_height": post_lock_height,
            "old_view_and_route_refused": true,
            "attempted_financial_dispatches": loss.financial_dispatches(),
            "forwarded_financial_dispatches": loss.forwarded_financial(),
        }),
    );
    drop(client);
    drop(loss);

    // The fixture parent keeps the exact providers, writer and service clock
    // alive. The separate child must authenticate the original custody itself.
    save(
        "wallet-cold-anchor-request.json",
        &(before.cut.verified_height + 1),
    );
    let cold_anchor: u64 = wait("fresh signed cold anchor", || {
        fs::read(root().join("wallet-cold-anchor.json"))
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
    });
    let counts = monetary_counts(&env.genesis);
    let cold = Command::new(std::env::current_exe().unwrap())
        .arg(selection)
        .args(["--phase", "activity-cold"])
        .status()
        .unwrap();
    assert!(cold.success(), "independent managed cold process failed");
    assert_eq!(monetary_counts(&env.genesis), counts);

    let recipient = &mut wallets[1];
    let finality: Value = load("activity-cold-confirmed.json");
    let candidate = finality["transaction_id_hex"]
        .as_str()
        .expect("exact original candidate");
    let inclusion = finality["confirmation"]["inclusion"]["height"]
        .as_u64()
        .unwrap();
    let accounting = verify_release(env, candidate, inclusion);
    save("activity-signed-accounting.json", &accounting);
    receive(
        recipient,
        env,
        workers,
        cold_anchor,
        GuardMode::Create,
        candidate,
        &finality,
    );
    for owner in wallets {
        owner.wallet.close().unwrap();
    }
    services.stop().unwrap();
}

pub(super) fn wait_for_admission(address: &str, authorization: &str) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let request = serde_json::to_vec(&Request::GetMetrics).unwrap();
    let address = address.parse().unwrap();
    let deadline = funded_deadline();
    loop {
        let raw = runtime
            .block_on(cec_api::http::post_raw(
                address,
                "/v0",
                request.clone(),
                1024 * 1024,
                Duration::from_secs(2),
                Some(authorization),
            ))
            .unwrap();
        let metrics = serde_json::from_slice::<cec_api::Response>(&raw)
            .unwrap()
            .into_result()
            .unwrap();
        match metrics["submitted"].as_u64().unwrap() {
            0 => {}
            1 => return,
            _ => panic!("unexpected ordinary admission in the isolated run"),
        }
        assert!(
            Instant::now() < deadline,
            "no admission within the selected service window"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn cold(env: &SetupEnvironment<'_>, workers: &Workers) {
    let mut sender = open_retained_owner(env);
    let anchor = load("wallet-cold-anchor.json");
    trust(&sender, env, anchor, GuardMode::Open);
    let (actor, state) = start(&mut sender, env, workers, Role::Payer);
    let proxy = sender.request.directory.join("client.sock");
    let observation = reply_loss::ReplyLoss::observe_only(
        &proxy,
        &actor,
        &root().join("activity-cold-unexpected-financial.json"),
    );
    let client = Arc::new(
        sender
            .wallet
            .runtime_client(&sender.session, &proxy, &state)
            .unwrap(),
    );
    let original: Value = load("activity-original.json");
    assert_ne!(original["process"], std::process::id());
    let route = sender
        .network
        .open_original_with_client(
            &sender.wallet,
            &sender.session,
            &sender.account,
            &client,
            original["original"].as_str().unwrap(),
        )
        .unwrap();
    assert_eq!(
        route.request_sha256_hex(),
        original["request_sha256"].as_str().unwrap()
    );
    let counters = monetary_counts(&env.genesis);
    let before = client.ordinary_balances().unwrap();
    let forwarded = observation.observation_forwards();
    let (reached, release) = observation.hold_next_observation();
    let begin = || {
        sender
            .network
            .begin_original_activity(
                &sender.wallet,
                &sender.session,
                &sender.account,
                &client,
                &route,
            )
            .unwrap()
    };
    let automatic = begin();
    let manual = begin();
    let (automatic, manual) = std::thread::scope(|scope| {
        let automatic = scope.spawn(move || automatic.read());
        reached.recv_timeout(Duration::from_secs(120)).unwrap();
        let (entered, joined) = std::sync::mpsc::sync_channel(1);
        let manual = scope.spawn(move || {
            entered.send(()).unwrap();
            manual.read()
        });
        joined.recv_timeout(Duration::from_secs(5)).unwrap();
        release.send(()).unwrap();
        (automatic.join().unwrap(), manual.join().unwrap())
    });
    let finish = |result| {
        sender
            .network
            .finish_original_activity(&sender.wallet, &sender.session, &sender.account, result)
            .unwrap()
    };
    let (automatic, manual) = (finish(automatic), finish(manual));
    assert_eq!(observation.observation_forwards(), forwarded + 1);
    assert_eq!(automatic.transaction_id_hex, manual.transaction_id_hex);
    assert!(
        automatic.approval_retained && automatic.proof_dispatched && automatic.candidate_prepared
    );
    assert!(automatic.transaction_id_hex.is_some());
    assert!(matches!(
        automatic.initial_protection,
        cec_wallet::pndr_api::InitialProtection::Established
    ));
    assert!(matches!(
        automatic.historical_transport,
        Some(ResponseStatus::Unknown)
    ));
    assert!(automatic.amounts.exact().is_none());
    assert!(automatic.fees.approved_fee_cec.exact().is_none());
    assert_eq!(cec_funding(&before), (1070, 1000, 70));
    assert!(matches!(
        route
            .recorded_response_with_client(&client)
            .unwrap()
            .unwrap()
            .status,
        ResponseStatus::Unknown
    ));
    assert_eq!(client.ordinary_balances().unwrap(), before);
    assert_eq!(monetary_counts(&env.genesis), counters);
    assert_eq!(observation.financial_dispatches(), [0; 3]);
    assert_eq!(observation.contribution_dispatches(), 0);
    assert_eq!(observation.forwarded_financial(), [0; 4]);
    save(
        "activity-cold-passive.json",
        &json!({
            "process": std::process::id(),
            "automatic": automatic,
            "manual": manual,
            "unchanged_balances": before,
            "unchanged_node_counters": counters,
            "attempted_financial_dispatches": observation.financial_dispatches(),
            "forwarded_financial_dispatches": observation.forwarded_financial(),
        }),
    );

    // Separate explicit owning Sync reconciles signed inclusion. The original
    // was already released before Lock and no financial continuation is used.
    let confirmed = wait("signed finality of the exact pre-Lock release", || {
        sync(&sender, &client, env);
        let view = sender
            .network
            .check_original_status(
                &sender.wallet,
                &sender.session,
                &sender.account,
                &client,
                &route,
            )
            .unwrap();
        view.confirmation.is_some().then_some(view)
    });
    assert_eq!(automatic.transaction_id_hex, confirmed.transaction_id_hex);
    assert_eq!(confirmed.status, NativeOutgoingStatus::Confirmed);
    let candidate = confirmed.transaction_id_hex.as_deref().unwrap();
    let payer_incoming = sender
        .network
        .observe_incoming_activity(
            &sender.wallet,
            &sender.session,
            &sender.account,
            &client,
            candidate,
        )
        .unwrap();
    assert!(payer_incoming.outputs.is_empty());
    save("activity-payer-recipient-refusal.json", &payer_incoming);
    let after = client.ordinary_balances().unwrap();
    assert_eq!(cec_funding(&after), (319, 0, 319));
    save("activity-cold-confirmed.json", &confirmed);
    save("activity-sender-final-balances.json", &after);
    assert_eq!(observation.financial_dispatches(), [0; 3]);
    assert_eq!(observation.contribution_dispatches(), 0);
    assert_eq!(observation.forwarded_financial(), [0; 4]);
    drop(client);
    drop(observation);
    let report = lock(
        &mut sender,
        "activity-cold-stop.json",
        LifecycleEvent::WindowClosed,
    );
    assert_eq!(report.proof_jobs_started, 0);
}

fn verify_release(env: &SetupEnvironment<'_>, candidate: &str, inclusion: u64) -> Value {
    let lock: Value = load("activity-lock-boundary.json");
    let replay = VerifiedReplay::replay(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        inclusion,
    )
    .unwrap();
    let included = cec_api::id(candidate).unwrap();
    let ledger = replay.ledger();
    assert_eq!(ledger.applied().get(&included).unwrap().0, inclusion);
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
    let time = ledger.block_context().time.unwrap();
    let finality_time = following.consensus_time.unwrap();
    let finality_ms = u128::try_from(finality_time.seconds).unwrap() * 1000
        + u128::from(finality_time.nanos) / 1_000_000;
    let sealed_after_lock = finality_ms > u128::from(lock["lock_unix_ms"].as_u64().unwrap());
    let absent_through_cleanup = inclusion > lock["after_cleanup_live_height"].as_u64().unwrap();
    assert!(
        sealed_after_lock || absent_through_cleanup,
        "signed finality preceded native Lock"
    );
    let payments = ledger.committed_payments();
    assert_eq!(payments.len(), 1);
    assert_eq!(payments[0].height(), inclusion);
    assert_eq!(payments[0].payment().fee(), TARGET_FEE);
    let staking = ledger.staking().unwrap();
    let funded = staking.funding_record(inclusion).unwrap();
    assert_eq!(funded.fee_atoms, TARGET_FEE);
    assert_eq!(staking.funded_fee_atoms(), u128::from(TARGET_FEE));
    json!({
        "candidate": candidate,
        "inclusion": inclusion,
        "signed_block": hex::encode(replay.native_tip()),
        "signed_state": hex::encode(ledger.state_hash()),
        "inclusion_time": time,
        "successor": following.height,
        "successor_hash": hex::encode(following.block_hash),
        "successor_time": finality_time,
        "signed_finality_after_lock": sealed_after_lock,
        "absent_through_cleanup": absent_through_cleanup,
        "collected_fee": TARGET_FEE,
        "residual_fee_holding": ledger.collected_fees(),
        "funded_fee": funded.fee_atoms,
        "funded_subsidy": funded.reward_atoms,
    })
}

fn receive(
    recipient: &mut Owner,
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    anchor: u64,
    mode: GuardMode,
    candidate: &str,
    finality: &Value,
) {
    trust(recipient, env, anchor, mode);
    let (actor, state) = start(recipient, env, workers, Role::Recipient);
    let client = recipient
        .wallet
        .runtime_client(&recipient.session, &actor, &state)
        .unwrap();
    sync(recipient, &client, env);
    let available = wait("recipient-owned import with current eligibility", || {
        let request = client
            .retain(
                cec_wallet::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                    operation: WalletCommand::Discover {
                        limit: cec_wallet::pndr_api::MAX_ACTIVITY,
                    },
                },
            )
            .unwrap();
        let preview = recipient
            .wallet
            .preview_command(&recipient.session, request.command())
            .unwrap();
        let grant = recipient
            .wallet
            .approve(&recipient.session, &preview)
            .unwrap();
        match client.deliver_once_authorized(&request, &grant) {
            Ok(reply)
                if matches!(
                    reply.status,
                    ResponseStatus::Accepted
                        | ResponseStatus::Observed
                        | ResponseStatus::Deferred
                        | ResponseStatus::Unknown
                ) => {}
            Ok(reply) => {
                eprintln!(
                    "S07 recipient discovery reply {}",
                    serde_json::json!({
                        "status":reply.status, "code":reply.error_code,
                    })
                );
            }
            Err(error) => eprintln!("S07 recipient discovery transport {error}"),
        }
        let view = recipient
            .network
            .observe_incoming_activity(
                &recipient.wallet,
                &recipient.session,
                &recipient.account,
                &client,
                candidate,
            )
            .ok()?;
        view.outputs
            .iter()
            .any(|row| row.status == NativeIncomingStatus::Available)
            .then_some(view)
    });
    let cut = available.availability_cut.as_ref().unwrap();
    assert_eq!(available.outputs.len(), 1);
    let output = &available.outputs[0];
    assert_eq!(output.asset, NATIVE);
    assert_eq!(
        output.amount.exact().unwrap().atomic().0,
        u128::from(PRINCIPAL)
    );
    let balances = client.ordinary_balances().unwrap();
    assert_eq!(&balances.cut, cut);
    let (_, reserved, available_cec) = cec_funding(&balances);
    assert_eq!(reserved, 0);
    assert!(available_cec >= u128::from(PRINCIPAL));
    save(
        "activity-recipient-current.json",
        &json!({
            "candidate": candidate,
            "sender_confirmation": finality["confirmation"],
            "recipient_owned": available,
            "recipient_balances": balances,
        }),
    );
    recipient.network.set_hide_amounts(random(), true).unwrap();
    let hidden = recipient
        .network
        .observe_incoming_activity(
            &recipient.wallet,
            &recipient.session,
            &recipient.account,
            &client,
            candidate,
        )
        .unwrap();
    assert_eq!(hidden.outputs[0].status, NativeIncomingStatus::Available);
    assert!(hidden.outputs[0].amount.exact().is_none());
    save("activity-recipient-hidden.json", &hidden);
    // Move only the trusted public view. The authenticated local import
    // persists, but its older private scan cannot qualify current availability.
    let later_successor = cut.verified_height + 2;
    wait("recipient next independently checked successor", || {
        env.history_blocks
            .join(format!("commit-{later_successor}.json"))
            .exists()
            .then_some(())
    });
    recipient
        .wallet
        .renew_chain_trust(
            &recipient.session,
            env.engine_genesis,
            env.history_blocks,
            later_successor,
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
    let received = recipient
        .network
        .observe_incoming_activity(
            &recipient.wallet,
            &recipient.session,
            &recipient.account,
            &client,
            candidate,
        )
        .unwrap();
    assert!(received.availability_cut.is_none());
    assert_eq!(received.outputs.len(), 1);
    assert_eq!(received.outputs[0].status, NativeIncomingStatus::Received);
    assert_eq!(received.outputs[0].output_index, output.output_index);
    save("activity-recipient-guarded.json", &received);
    drop(client);
    let report = lock(
        recipient,
        "activity-recipient-stop.json",
        LifecycleEvent::ScreenLock,
    );
    assert_eq!(report.proof_jobs_started, 0);
}

fn guarded_original(env: &SetupEnvironment<'_>, selection: &Path) {
    let original: Value = load("activity-original.json");
    let owner = open_retained_owner(env);
    let client = Arc::new(
        owner
            .wallet
            .runtime_client(
                &owner.session,
                &owner.request.directory.join("client.sock"),
                &owner.request.directory.join("runtime-client"),
            )
            .unwrap(),
    );
    let original_id = original["original"].as_str().unwrap();
    let route = owner
        .network
        .open_original_with_client(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            original_id,
        )
        .unwrap();
    assert_eq!(
        route.request_sha256_hex(),
        original["request_sha256"].as_str().unwrap()
    );
    let receipt = route
        .recorded_response_with_client(&client)
        .unwrap()
        .unwrap();
    assert!(matches!(receipt.status, ResponseStatus::Unknown));
    let state = owner
        .wallet
        .fixture_guarded_original_disposition(
            &owner.session,
            fixture(),
            Role::Payer,
            hex::decode(original_id).unwrap().try_into().unwrap(),
        )
        .unwrap();
    save_at(
        &selection
            .parent()
            .unwrap()
            .join("guarded-original-data.json"),
        &json!({
            "original": original_id,
            "request_sha256": route.request_sha256_hex(),
            "historical_transport": receipt.status,
            "guarded_retained_data": state,
        }),
    );
    owner.wallet.close().unwrap();
}

fn resume_recipient(env: &SetupEnvironment<'_>, workers: &Workers, selection: &Path, anchor: u64) {
    assert!(matches!(fixture(), Fixture::S07LifecycleR3));
    let settings: Value = serde_json::from_slice(&fs::read(selection).unwrap()).unwrap();
    let service =
        Services::resume_fixture(fixture(), workers, &workers.coordinator, funded_deadline())
            .unwrap();
    let _clock = WallClock::start();
    let mut recipient = open_retained_role(env, Role::Recipient);
    let finality: Value = load("activity-cold-confirmed.json");
    let accounting: Value = load("activity-signed-accounting.json");
    assert_eq!(accounting["candidate"], finality["transaction_id_hex"]);
    assert_eq!(settings["recipient_original"], finality["original_id"]);
    let candidate = finality["transaction_id_hex"].as_str().unwrap();
    receive(
        &mut recipient,
        env,
        workers,
        anchor,
        GuardMode::Open,
        candidate,
        &finality,
    );
    recipient.wallet.close().unwrap();
    service.stop().unwrap();
}

pub(super) fn run(
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    selection: &Path,
    authorization: &Value,
    phase: &[String],
) {
    match phase {
        [flag, mode] if flag == "--phase" && mode == "activity-live" => {
            live(env, workers, selection, authorization)
        }
        [flag, mode] if flag == "--phase" && mode == "activity-cold" => cold(env, workers),
        [flag, mode, anchor] if flag == "--phase" && mode == "activity-recipient" => {
            resume_recipient(env, workers, selection, anchor.parse().unwrap())
        }

        [flag, mode] if flag == "--phase" && mode == "activity-retained-data" => {
            guarded_original(env, selection)
        }

        _ => panic!("unexpected S07 fixture phase"),
    }
}
