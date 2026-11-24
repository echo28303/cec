//! Verify one payment already released by the ordinary GUI. The sender is
//! read from the stopped protected store. Only the receiver's own signed-history
//! intake and incoming discovery may do work.
use super::*;
use cec_nam::operation::AdmissionPolicy;
use cec_wallet::{
    native_network::NativeIncomingStatus,
    native_session::NativeTrustInput,
    ordinary_balances::OrdinaryBalances,
    pndr_owner_runtime::{OwnerRuntimeConfig, ReleaseSettings},
    runtime_client::OriginalDeliveryEvidence,
    runtime_ipc::{RuntimeResponse, TypedRuntimeCommand},
    s03_financial_fixture::GuiS02Accounting,
};

fn selected_live_manifest(env: &SetupEnvironment<'_>) -> Value {
    assert_eq!(
        PathBuf::from(std::env::var_os("CEC_S02_FIXTURE_STAGE").unwrap()),
        root()
    );
    let name = std::env::var("CEC_S02_SELECTION_NAME").unwrap();
    let height: u64 = name
        .strip_prefix("gui-s02-selection-")
        .and_then(|name| name.strip_suffix(".json"))
        .unwrap()
        .parse()
        .unwrap();
    assert!(height > env.original_height);
    assert_eq!(name, format!("gui-s02-selection-{height}.json"));
    let expected = std::env::var("CEC_S02_SELECTION_SHA256").unwrap();
    assert_eq!(hex::encode(sha(&root().join(&name))), expected);
    let manifest: Value = load(&name);
    assert_eq!(manifest["schema"], "cec-tauri-s02-live-v1");
    assert_eq!(manifest["root"], json!(root()));
    assert_eq!(manifest["original_height"], env.original_height);
    assert_eq!(
        manifest["native"]["observer_sha256"],
        hex::encode(sha(env.history_helper))
    );
    assert_eq!(
        manifest["native"]["engine_genesis_sha256"],
        hex::encode(env.genesis.engine_sha256())
    );
    assert_eq!(
        manifest["native"]["config_hash"],
        hex::encode(env.genesis.ledger().context().config)
    );
    assert_eq!(
        manifest["native"]["permit_sha256"],
        hex::encode(sha(&root().join("native/pndr-local-authorization.json")))
    );
    assert_eq!(
        manifest["pin"]["path"],
        json!(root().join(format!("native/independent-pin-{height}.json")))
    );
    manifest
}

fn check_owner_files(manifest: &Value, role: &str) {
    for (file, field) in [
        (format!("owner-{role}.json"), "opening_sha256"),
        (format!("{role}-runtime.json"), "runtime_sha256"),
    ] {
        assert_eq!(
            manifest["owners"][role][field],
            hex::encode(sha(&root().join(file)))
        );
    }
}

fn signed_accounting(
    env: &SetupEnvironment<'_>,
    stored: &GuiS02Accounting,
    before: &OrdinaryBalances,
    principal: u64,
    fee: u64,
) -> Value {
    let collected = stored.fees.collected.as_ref().unwrap();
    let inclusion = collected.checkpoint.height;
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
    assert_eq!(collected.fee, fee);
    assert_eq!(
        collected.checkpoint.state_hash_hex,
        hex::encode(ledger.state_hash())
    );
    assert_eq!(
        collected.checkpoint.block_hash_hex.as_deref(),
        Some(hex::encode(replay.native_tip()).as_str()),
    );
    assert_eq!(
        ledger.applied().get(&stored.candidate).unwrap().0,
        inclusion
    );
    let payments = ledger.committed_payments();
    assert_eq!(payments.len(), 1);
    let committed = &payments[0];
    let payment = committed.payment();
    assert_eq!(committed.height(), inclusion);
    assert_eq!(payment.tx_id(), &stored.candidate);
    assert_eq!(payment.fee(), fee);
    assert_eq!(payment.nullifiers(), stored.inputs);
    assert_eq!(
        stored.candidate_sha256,
        <Id>::from(Sha256::digest(payment.bytes()))
    );
    let decoded = Candidate::decode(payment.bytes()).unwrap();
    assert_eq!(decoded.identity().unwrap(), stored.candidate);
    assert_eq!(
        stored.proof_sha256,
        <Id>::from(Sha256::digest(&decoded.proof))
    );
    assert!(matches!(decoded.body.kind, Kind::Transfer));
    assert!(matches!(
        decoded.body.admission,
        AdmissionPolicy::HistoricalNam2
    ));
    assert_eq!(payment.commitments().len(), stored.outputs.len());
    for output in &stored.outputs {
        let index = usize::from(output.index);
        assert_eq!(payment.commitments()[index], output.commitment);
        assert_eq!(
            ledger.commitments()[committed.first_position() as usize + index],
            output.commitment
        );
    }

    let funding: BTreeMap<u64, String> = load("sender-funding.json");
    assert_eq!(funding.keys().copied().collect::<Vec<_>>(), [30, 40, 1000]);
    let input = cec_api::id(&funding[&1000]).unwrap();
    assert_eq!(payment.nullifiers(), [input]);
    assert_eq!(ledger.spends().get(&input), Some(&stored.candidate));
    for amount in [30, 40] {
        let untouched = cec_api::id(&funding[&amount]).unwrap();
        assert!(!ledger.spends().contains_key(&untouched));
    }
    let change = stored.outputs.iter().find(|output| output.change).unwrap();
    assert_eq!(1000, principal + fee + change.atoms);
    assert!(before.valid());
    assert!(stored.balances.valid());
    assert_eq!(before.wallet_id, stored.balances.wallet_id);
    assert_eq!(activity_fixture::cec_funding(before), (1070, 0, 1070));
    let remaining = 70 + u128::from(change.atoms);
    assert_eq!(
        activity_fixture::cec_funding(&stored.balances),
        (remaining, 0, remaining)
    );
    assert_eq!(
        stored.balances.coverage.spent_notes,
        before.coverage.spent_notes + 1
    );
    assert!(
        before
            .assets
            .iter()
            .filter(|row| row.asset != NATIVE)
            .eq(stored
                .balances
                .assets
                .iter()
                .filter(|row| row.asset != NATIVE))
    );

    let staking = ledger.staking().unwrap();
    let funded = staking.funding_record(inclusion).unwrap();
    assert_eq!(funded.fee_atoms, fee);
    assert_eq!(staking.funded_fee_atoms(), u128::from(fee));
    assert_eq!(ledger.collected_fees(), 0);
    json!({
        "candidate": hex::encode(stored.candidate),
        "candidate_sha256": hex::encode(stored.candidate_sha256),
        "proof_sha256": hex::encode(stored.proof_sha256),
        "checkpoint": collected.checkpoint,
        "successor_height": following.height,
        "successor_hash": hex::encode(following.block_hash),
        "settlement_signed_time": replay.blocks().last().unwrap().consensus_time,
        "funded_fee_atoms": funded.fee_atoms,
        "funded_subsidy_atoms": funded.reward_atoms,
        "residual_fee_holding_atoms": ledger.collected_fees(),
        "inputs_atoms": [1000],
        "unaffected_inputs_atoms": [30, 40],
        "spent_nullifier": hex::encode(input),
        "principal_atoms": principal,
        "fee_atoms": fee,
        "output_commitments": stored.outputs.iter().map(|output| json!({
            "index":output.index, "atoms":output.atoms, "commitment":hex::encode(output.commitment),
            "role": if output.change { "change" } else { "recipient" },
        })).collect::<Vec<_>>(),
        "change_atoms": change.atoms,
        "sender_before_held_reserved_available": [1070, 0, 1070],
        "sender_after_held_reserved_available": [remaining, 0, remaining],
        "sender_before_cut": before.cut,
        "sender_after_cut": stored.balances.cut,
        "non_cec_assets_unchanged": true,
    })
}

struct RecipientSettlement<'a> {
    root: &'a str,
    candidate: Id,
    inclusion: u64,
    principal: u64,
    commitments: &'a [Id],
    expected_index: Option<u16>,
}

fn open_live_recipient(
    env: &SetupEnvironment<'_>,
    manifest: &Value,
    contact_root: &str,
) -> (Owner, RuntimeClient, Instant) {
    check_owner_files(manifest, "q");
    let mut recipient = open_retained_role(env, Role::Recipient);
    let config: OwnerRuntimeConfig = load("q-runtime.json");
    assert!(config.receive_only);
    assert_eq!(config.own_contact_root_hex, contact_root);
    assert_eq!(config.owner_root, recipient.request.directory);
    assert_eq!(config.socket, config.owner_root.join("actor.sock"));
    assert_eq!(config.history_blocks, env.history_blocks);
    let ReleaseSettings::Local { api_address, .. } = &config.release else {
        panic!("recipient requires selected isolated chain");
    };
    assert!(
        api_address
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .ip()
            .is_loopback()
    );
    let until = manifest["funded_until"].as_u64().unwrap();
    assert_eq!(config.services.required_until, until);
    let deadline = Instant::now() + Duration::from_secs(until.checked_sub(now()).unwrap());
    let guard = config.owner_root.join("native-chain-guard");
    let mode = if guard.exists() {
        GuardMode::Open
    } else {
        GuardMode::Create
    };
    let input = NativeTrustInput::new(
        cec_api::id(manifest["pin"]["sha256"].as_str().unwrap()).unwrap(),
        "Independently selected S02 signed pin".into(),
        manifest["pin"]["path"].as_str().unwrap().into(),
        env.history_helper.into(),
        env.engine_genesis.into(),
        env.history_blocks.into(),
        guard,
        mode,
    )
    .unwrap();
    recipient
        .wallet
        .provision_chain_trust(
            &recipient.session,
            env.genesis.clone(),
            &input,
            (Instant::now() + Duration::from_secs(120)).min(deadline),
        )
        .unwrap();
    let socket = config.socket.clone();
    let state = config.owner_root.join("runtime-client");
    recipient
        .wallet
        .start(&recipient.session, config, deadline)
        .unwrap();
    let client = recipient
        .wallet
        .runtime_client(&recipient.session, &socket, &state)
        .unwrap();
    (recipient, client, deadline)
}

fn discover_recipient(recipient: &Owner, client: &RuntimeClient) -> RuntimeResponse {
    let discovery = client
        .retain(TypedRuntimeCommand::ContactPayment {
            operation: WalletCommand::Discover {
                limit: cec_wallet::pndr_api::MAX_ACTIVITY,
            },
        })
        .unwrap();
    let preview = recipient
        .wallet
        .preview_command(&recipient.session, discovery.command())
        .unwrap();
    let grant = recipient
        .wallet
        .approve(&recipient.session, &preview)
        .unwrap();
    client.deliver_once_authorized(&discovery, &grant).unwrap()
}

/// Exercise the exact receiving owner and its live provider before Send Review.
pub(super) fn recipient_preflight(env: &SetupEnvironment<'_>) {
    let started = Instant::now();
    let manifest = selected_live_manifest(env);
    let enrollment: Value = load("receiving-evidence.json");
    let before = monetary_counts(&env.genesis);
    assert_eq!(before, load::<Value>("validator-before.json"));
    let (mut recipient, client, deadline) =
        open_live_recipient(env, &manifest, enrollment["contact_root"].as_str().unwrap());
    sync(&recipient, &client, env);
    let status = client.status_details().unwrap();
    let native_cut = serde_json::to_value(
        recipient
            .wallet
            .current_chain_observation(&recipient.session)
            .unwrap(),
    )
    .unwrap();
    assert!(status.verified_height > env.original_height);
    assert_eq!(status.private_scan_height, status.verified_height);
    assert_eq!(status.pending_commands, 0);
    assert!(!status.seed_only_guard && !status.contradiction_guard);
    let first = discover_recipient(&recipient, &client);
    // Repeat the nonfinancial call only to collect completion of the pending
    // pass. A refusal or lost reply is evidence, and must leave preflight false.
    let mut completion = first.clone();
    while completion.status == ResponseStatus::Accepted && Instant::now() < deadline {
        std::thread::sleep(Duration::from_secs(2));
        if Instant::now() < deadline {
            completion = discover_recipient(&recipient, &client);
        }
    }
    let financial_dispatch_counts = client.financial_dispatch_counts();
    drop(client);
    let stopped = recipient.wallet.close().unwrap().unwrap();
    let after = monetary_counts(&env.genesis);
    let authenticated_empty = completion.status == ResponseStatus::Observed
        && completion.error_code.is_none()
        && matches!(
            completion.contact_payment,
            Some(WalletResponse::Discovery {
                new_requests: 0,
                new_payments: 0,
            })
        );
    let passed = authenticated_empty
        && financial_dispatch_counts == (0, 0)
        && stopped.network_jobs_started == 1
        && stopped.proof_jobs_started == 0
        && stopped.worker_failures == 0
        && stopped.unfinished_workers == 0
        && stopped.terminal_error.is_none()
        && before == after;
    println!(
        "{}",
        json!({
            "schema":"cec-wallet-gui-s02-recipient-provider-preflight-v1",
            "passed":passed,
            "contact_root":enrollment["contact_root"],
            "bundle_id":enrollment["bundle_id"],
            "policy_commitment":enrollment["policy_commitment"],
            "before_discovery_owner_status":status,
            "before_discovery_native_cut":native_cut,
            "receive_only":true,
            "funded_until":manifest["funded_until"],
            "discovery_initial_status":first.status,
            "discovery_initial_code":first.error_code,
            "discovery_completion_status":completion.status,
            "discovery_completion_code":completion.error_code,
            "discovery_result":completion.contact_payment,
            "financial_dispatch_counts":financial_dispatch_counts,
            "validator_counts_before":before,
            "validator_counts_after":after,
            "stop_report":stopped,
            "elapsed_seconds":started.elapsed().as_secs_f64(),
        })
    );
    assert!(
        passed,
        "independent Q provider preflight refused or incomplete"
    );
}

fn recipient_evidence(
    env: &SetupEnvironment<'_>,
    manifest: &Value,
    settlement: RecipientSettlement<'_>,
) -> Value {
    let (mut recipient, client, deadline) = open_live_recipient(env, manifest, settlement.root);
    sync(&recipient, &client, env);
    let after_sync = client.status_details().unwrap();
    let inclusion = settlement.inclusion;
    assert!(after_sync.verified_height >= inclusion);
    assert_eq!(after_sync.private_scan_height, after_sync.verified_height);
    recipient.network.set_hide_amounts(random(), false).unwrap();
    let candidate = hex::encode(settlement.candidate);
    let observe = || {
        recipient.network.observe_incoming_activity(
            &recipient.wallet,
            &recipient.session,
            &recipient.account,
            &client,
            &candidate,
        )
    };
    let (incoming, discovery_status) = match observe().unwrap() {
        existing if !existing.outputs.is_empty() => (existing, None),
        _ => {
            let result = discover_recipient(&recipient, &client);
            assert!(matches!(
                result.status,
                ResponseStatus::Accepted
                    | ResponseStatus::Observed
                    | ResponseStatus::Deferred
                    | ResponseStatus::Unknown
            ));
            let received = loop {
                match observe() {
                    Ok(observed) if !observed.outputs.is_empty() => break observed,
                    Ok(_)
                    | Err(
                        cec_wallet::WalletError::UnknownOperation
                        | cec_wallet::WalletError::NotSynchronized,
                    ) => {}
                    Err(error) => panic!("authenticated recipient observation refused: {error}"),
                }
                assert!(
                    Instant::now() < deadline,
                    "recipient incoming observation exhausted its funded window"
                );
                std::thread::sleep(Duration::from_secs(2));
            };
            (received, Some(result.status))
        }
    };
    assert_eq!(incoming.transaction_id_hex, candidate);
    assert_eq!(incoming.outputs.len(), 1);
    let output = &incoming.outputs[0];
    if let Some(index) = settlement.expected_index {
        assert_eq!(output.output_index, index);
    }
    assert_eq!(output.asset, NATIVE);
    assert_eq!(output.received_height, inclusion);
    assert_eq!(
        output.amount.exact().unwrap().atomic().0,
        u128::from(settlement.principal)
    );
    assert_eq!(output.status, NativeIncomingStatus::Received);
    assert!(incoming.availability_cut.is_none());
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    drop(client);
    let stopped = recipient.wallet.close().unwrap().unwrap();
    assert_eq!(stopped.proof_jobs_started, 0);
    assert_eq!(stopped.unfinished_workers, 0);
    assert!(stopped.terminal_error.is_none());
    json!({
        "incoming": incoming,
        "matched_commitment": hex::encode(settlement.commitments[usize::from(output.output_index)]),
        "discovery_status": discovery_status,
        "receive_only": true,
        "financial_dispatch_counts": [0, 0],
        "stop_report": stopped,
    })
}

pub(super) fn run(
    env: &SetupEnvironment<'_>,
    original: &str,
    request_sha256: &str,
    include_recipient: bool,
) {
    let started = Instant::now();
    let id: [u8; 16] = hex::decode(original).unwrap().try_into().unwrap();
    assert_eq!(hex::encode(id), original);
    assert_eq!(
        hex::encode(cec_api::id(request_sha256).unwrap()),
        request_sha256
    );
    let manifest = selected_live_manifest(env);
    check_owner_files(&manifest, "p");
    let before_counts: Value = load("validator-before.json");
    let sender = open_retained_owner(env);
    let state = sender.request.directory.join("runtime-client");
    let client = Arc::new(
        sender
            .wallet
            .runtime_client(
                &sender.session,
                &sender.request.directory.join("actor.sock"),
                &state,
            )
            .unwrap(),
    );
    let route = sender
        .network
        .open_original_with_client(
            &sender.wallet,
            &sender.session,
            &sender.account,
            &client,
            original,
        )
        .unwrap();
    assert_eq!(route.local_request_id(), original);
    assert_eq!(route.request_sha256_hex(), request_sha256);
    let retained = route.load_original().unwrap();
    let TypedRuntimeCommand::ContactPayment {
        operation: WalletCommand::Confirm { command_id, quote },
    } = retained.command()
    else {
        panic!("exact original is not a single payment approval");
    };
    let [leg] = quote.legs.as_slice() else {
        panic!("expected one approved recipient");
    };
    let recipient: Value = load("receiving-evidence.json");
    assert_eq!(command_id, original);
    assert_eq!(leg.payment.root_hex, recipient["contact_root"]);
    assert_eq!(leg.bundle_id_hex, recipient["bundle_id"]);
    assert_eq!(leg.policy_commitment_hex, recipient["policy_commitment"]);
    assert_eq!(
        leg.bundle_generation,
        recipient["policy_generation"].as_u64().unwrap()
    );
    assert_eq!(leg.payment.asset_hex, hex::encode(NATIVE));
    assert_eq!(quote.fee, TARGET_FEE);
    assert!(quote.memo.is_empty() && quote.request_id.is_none());
    assert!(quote.admission.is_none());
    let receipt = route
        .recorded_response_with_client(&client)
        .unwrap()
        .unwrap();
    assert_eq!(
        route.delivery_evidence().unwrap(),
        OriginalDeliveryEvidence::AttemptReceipt
    );
    let durable = json!({
        "protected_request_sha256": hex::encode(sha(&client.request_file(&retained).unwrap())),
        "protected_receipt_sha256": hex::encode(sha(&client.receipt_file(&retained).unwrap())),
        "delivery_lock_sha256": hex::encode(sha(&state.join(format!("{original}.delivery.lock")))),
    });

    let stored = sender
        .wallet
        .fixture_guarded_gui_s02_accounting(&sender.session, env, id)
        .unwrap();
    assert_eq!(stored.fees.original_request_sha256_hex, request_sha256);
    assert_eq!(stored.fees.approved_fee, quote.fee);
    let before: OrdinaryBalances = load("sender-before.json");
    let signed = signed_accounting(env, &stored, &before, leg.payment.amount, quote.fee);
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    drop(route);
    drop(client);
    assert!(sender.wallet.close().unwrap().is_none());

    eprintln!("S02 guarded sender accounting and independent signed replay verified");
    let commitments: Vec<_> = stored
        .outputs
        .iter()
        .map(|output| output.commitment)
        .collect();
    let recipient = include_recipient.then(|| {
        recipient_evidence(
            env,
            &manifest,
            RecipientSettlement {
                root: &leg.payment.root_hex,
                candidate: stored.candidate,
                inclusion: stored.fees.collected.as_ref().unwrap().checkpoint.height,
                principal: leg.payment.amount,
                commitments: &commitments,
                expected_index: Some(
                    stored
                        .outputs
                        .iter()
                        .find(|output| !output.change)
                        .unwrap()
                        .index,
                ),
            },
        )
    });
    let after_counts = include_recipient.then(|| monetary_counts(&env.genesis));
    let admissions = after_counts.as_ref().map(|after| {
        let before = before_counts.as_array().unwrap();
        let after = after.as_array().unwrap();
        assert_eq!(before.len(), after.len());
        let mut admissions = 0;
        for (before, after) in before.iter().zip(after) {
            assert_eq!(after["fee_market"], before["fee_market"]);
            admissions += after["ordinary"]
                .as_u64()
                .unwrap()
                .checked_sub(before["ordinary"].as_u64().unwrap())
                .unwrap();
        }
        assert_eq!(admissions, 1);
        admissions
    });
    let result = json!({
        "schema": "cec-wallet-gui-s02-accounting-v1",
        "original_id":original, "request_sha256":request_sha256,
        "quote_id":quote.quote_id, "quote_valid_until":quote.valid_until,
        "historical_transport":receipt.status,
        "durable_original":durable,
        "initial_protection":"established",
        "selected_funding_deadline":manifest["funded_until"],
        "signed_accounting":signed,
        "recipient":recipient,
        "validator_counts_before":before_counts,
        "validator_counts_after":after_counts,
        "ordinary_admission_delta":admissions,
        "helper_elapsed_seconds":started.elapsed().as_secs_f64(),
    });
    println!("{result}");
}

/// Authenticate the attempted original and the stopped actor store without
/// starting a network/runtime worker or attempting delivery.
pub(super) fn audit_attempt(env: &SetupEnvironment<'_>, original: &str, request_sha256: &str) {
    let id: [u8; 16] = hex::decode(original).unwrap().try_into().unwrap();
    assert_eq!(hex::encode(id), original);
    let manifest = selected_live_manifest(env);
    check_owner_files(&manifest, "p");
    let sender = open_retained_owner(env);
    let socket = sender.request.directory.join("actor.sock");
    assert!(!socket.exists(), "Payer actor must be stopped");
    let state = sender.request.directory.join("runtime-client");
    let client = Arc::new(
        sender
            .wallet
            .runtime_client(&sender.session, &socket, &state)
            .unwrap(),
    );
    let route = sender
        .network
        .open_original_with_client(
            &sender.wallet,
            &sender.session,
            &sender.account,
            &client,
            original,
        )
        .unwrap();
    assert_eq!(route.request_sha256_hex(), request_sha256);
    let request = route.load_original().unwrap();
    let TypedRuntimeCommand::ContactPayment {
        operation: WalletCommand::Confirm { quote, .. },
    } = request.command()
    else {
        panic!("expected the retained original payment Confirm");
    };
    let receipt = route.recorded_response_with_client(&client).unwrap();
    let delivery = route.delivery_evidence().unwrap();
    let disposition = sender
        .wallet
        .fixture_guarded_original_disposition(&sender.session, fixture(), Role::Payer, id)
        .unwrap();
    let reservation_count = sender
        .wallet
        .fixture_gui_s02_guarded_reservation_count(&sender.session)
        .unwrap();
    let owner_observation = sender
        .wallet
        .fixture_gui_s02_retained_observation(&sender.session, env, original, request_sha256)
        .unwrap();
    assert_eq!(owner_observation.is_some(), disposition.workflow_present);
    let owner_status = owner_observation.as_ref().map(|data| {
        let activity = &data.activity;
        assert_eq!(activity.command_id.as_deref(), Some(original));
        assert_eq!(
            activity.original_request_sha256_hex.as_deref(),
            Some(request_sha256)
        );
        json!({
            "financial":activity.financial, "delivery":activity.delivery,
            "protection":activity.protection, "initial_protection":activity.initial_protection,
            "freshness":activity.freshness, "submitted":data.submitted,
            "proof_dispatched":data.proof_dispatched, "candidate":activity.transaction_id_hex,
            "observation":data.observation, "inclusion":data.inclusion,
        })
    });
    let [leg] = quote.legs.as_slice() else {
        panic!("expected a single approved recipient");
    };
    let enrollment: Value = load("receiving-evidence.json");
    let receiver = cec_crypto::pndr_contacts::ContactPublicKey::parse(
        cec_api::id(&leg.payment.root_hex).unwrap(),
    )
    .unwrap();
    let package = cec_wallet::receiving_package::ReceivingPackage::verify(
        &fs::read(root().join("q-receive.public")).unwrap(),
        receiver,
        &payment_input_context(&sender),
        cec_api::id(enrollment["destination"].as_str().unwrap()).unwrap(),
        quote.valid_until.checked_sub(1).unwrap(),
    )
    .unwrap();
    assert_eq!(hex::encode(package.bundle_id()), leg.bundle_id_hex);
    assert_eq!(
        hex::encode(package.policy_commitment()),
        leg.policy_commitment_hex
    );
    assert_eq!(package.generation(), leg.bundle_generation);
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    let observed = now();
    let funded_until = manifest["funded_until"].as_u64().unwrap();
    let record = json!({
        "schema":"cec-wallet-gui-s02-original-attempt-audit-v1",
        "original_id":original,
        "request_sha256":request_sha256,
        "quote_id":quote.quote_id,
        "quote_valid_until":quote.valid_until,
        "quote_expired":observed >= quote.valid_until,
        "selected_funding_deadline":funded_until,
        "funded_window_expired":observed >= funded_until,
        "observed_at":observed,
        "historical_transport":receipt.as_ref().map(|value|value.status),
        "historical_transport_code":receipt.as_ref().and_then(|value|value.error_code),
        "delivery":delivery,
        "recipient_policy_valid_until":package.valid_until(),
        "recipient_policy_expired":observed >= package.valid_until(),
        "authenticated_actor_status":owner_status,
        "actor_store":disposition,
        "protected_account_reservation_count":reservation_count,
        "readback_dispatch_counts":[0,0],
    });
    drop(route);
    drop(client);
    assert!(sender.wallet.close().unwrap().is_none());
    println!("{record}");
}

/// Independent recipient receipt after signed inclusion. The approved GUI
/// review, held response and cold observation are evidence bindings only.
fn checked_gui_evidence(path: &Path, expected_sha256: &str) -> Value {
    assert!(path.is_absolute() && path.starts_with(root()));
    assert_eq!(path.canonicalize().unwrap(), path);
    let metadata = fs::symlink_metadata(path).unwrap();
    assert!(metadata.is_file() && metadata.len() <= 64 * 1024);
    let bytes = fs::read(path).unwrap();
    assert_eq!(hex::encode(Sha256::digest(&bytes)), expected_sha256);
    serde_json::from_slice(&bytes).unwrap()
}

pub(super) fn recipient_readback(env: &SetupEnvironment<'_>, evidence: &Path, digest: &str) {
    let started = Instant::now();
    let manifest = selected_live_manifest(env);
    let evidence = checked_gui_evidence(evidence, digest);
    assert_eq!(
        evidence["schema"],
        "cec-wallet-gui-s02-recipient-evidence-selection-v1"
    );
    let read = |field: &str| {
        checked_gui_evidence(
            Path::new(evidence[field]["path"].as_str().unwrap()),
            evidence[field]["sha256"].as_str().unwrap(),
        )
    };
    let approval = read("approved_review");
    let held = read("held_response");
    let cold = read("cold_check");
    let review = &approval["review"];
    let original = &cold["original"];
    let original_id = original["original_id"].as_str().unwrap();
    let request_sha256 = original["request_sha256"].as_str().unwrap();
    assert_eq!(review["command_id"], original_id);
    assert_eq!(held["native_response"]["original_id"], original_id);
    assert_eq!(held["native_response"]["request_digest"], request_sha256);
    assert_eq!(cold["row"]["original_id"], original_id);
    assert_ne!(held["process"], cold["process"]);
    assert_eq!(original["attempt"], "attempt_receipt");
    assert_eq!(original["initial_protection"], "established");
    assert!(matches!(
        original["status"].as_str().unwrap(),
        "submitted" | "awaiting_confirmation" | "confirmed"
    ));
    let candidate = cec_api::id(original["transaction_id"].as_str().unwrap()).unwrap();
    let receiver = review["recipient_root_hex"].as_str().unwrap();
    let enrollment: Value = load("receiving-evidence.json");
    assert_eq!(receiver, enrollment["contact_root"]);
    assert_eq!(
        review["recipient_destination_hex"],
        enrollment["destination"]
    );
    assert_eq!(review["recipient_bundle_hex"], enrollment["bundle_id"]);
    assert_eq!(
        review["recipient_policy_commitment_hex"],
        enrollment["policy_commitment"]
    );
    assert_eq!(approval["package_sha256"], enrollment["package_sha256"]);
    let principal: u64 = review["payment"]["atoms"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(review["cec_fee"]["atoms"], TARGET_FEE.to_string());
    assert!(principal > 0);
    assert_eq!(review["payment"]["asset_hex"], hex::encode(NATIVE));
    assert_eq!(
        review["total_cec_funding"]["atoms"],
        principal.checked_add(TARGET_FEE).unwrap().to_string()
    );
    assert_eq!(review["change_output_count"], 1);

    let inclusion = evidence["height"].as_u64().unwrap();
    let replay = VerifiedReplay::replay(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        inclusion,
    )
    .unwrap();
    let next = replay
        .verify_follow_on_until(
            &env.genesis,
            env.history_helper,
            env.engine_genesis,
            env.history_blocks,
            Instant::now() + Duration::from_secs(180),
        )
        .unwrap();
    assert_eq!(next.height, inclusion + 1);
    assert_eq!(replay.ledger().committed_payments().len(), 1);
    let committed = &replay.ledger().committed_payments()[0];
    let payment = committed.payment();
    assert_eq!(committed.height(), inclusion);
    assert_eq!(payment.tx_id(), &candidate);
    assert_eq!(payment.fee(), TARGET_FEE);
    assert_eq!(payment.commitments().len(), 2);

    let before = monetary_counts(&env.genesis);
    let recipient = recipient_evidence(
        env,
        &manifest,
        RecipientSettlement {
            root: receiver,
            candidate,
            inclusion,
            principal,
            commitments: payment.commitments(),
            expected_index: None,
        },
    );
    assert_eq!(monetary_counts(&env.genesis), before);
    println!(
        "{}",
        json!({
            "schema": "cec-wallet-gui-s02-recipient-readback-v1",
            "selection_sha256": digest,
            "original_id":original_id,
            "request_sha256":request_sha256,
            "candidate":hex::encode(candidate),
            "signed_inclusion_height":inclusion,
            "signed_inclusion_hash":hex::encode(replay.native_tip()),
            "signed_successor_height":next.height,
            "signed_successor_hash":hex::encode(next.block_hash),
            "principal_atoms":principal,
            "recipient":recipient,
            "validator_submission_counters_unchanged":true,
            "elapsed_seconds":started.elapsed().as_secs_f64(),
        })
    );
}
