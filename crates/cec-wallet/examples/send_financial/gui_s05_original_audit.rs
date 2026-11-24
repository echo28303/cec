//! Scoped stopped-owner readback of the actual interrupted R1 batch original.
use super::{
    gui_s02_accounting::{GuiSelection, check_owner_files, selected_manifest},
    *,
};
use cec_abci::client_trust::IndependentHeaderPin;
use cec_wallet::{
    pndr_api::InitialProtection, runtime_client::OriginalDeliveryEvidence,
    runtime_ipc::TypedRuntimeCommand, s03_financial_fixture::S03GuardedIntentState,
};

pub(super) fn audit(env: &SetupEnvironment<'_>, original: &str, request_sha256: &str) {
    let started = Instant::now();
    assert!(fixture() == Fixture::GuiS05R1);
    let id: [u8; 16] = hex::decode(original).unwrap().try_into().unwrap();
    assert_ne!(id, [0; 16]);
    assert_eq!(hex::encode(id), original);
    assert_eq!(
        hex::encode(cec_api::id(request_sha256).unwrap()),
        request_sha256
    );
    let manifest = selected_manifest(env, GuiSelection::S05);
    check_owner_files(&manifest, "p");
    let baseline: Value = load("validator-before.json");
    assert_eq!(monetary_counts(&env.genesis), baseline);

    let owner = open_retained_owner(env);
    let socket = owner.request.directory.join("actor.sock");
    assert!(!socket.exists());
    let token = owner.network.token().unwrap();
    let draft = owner
        .network
        .working_draft(&token, &owner.account)
        .unwrap()
        .unwrap();
    let group = owner
        .wallet
        .fixture_s05_accounting_group(
            &owner.session,
            env,
            &owner.network,
            &owner.account,
            draft.id,
            draft.revision,
        )
        .unwrap();
    assert_eq!(group["rows"], 4);
    assert_eq!(
        group["parts"],
        json!([{
            "original": original, "request_sha256": request_sha256, "start": 0, "end": 4,
        }])
    );
    let state = owner.request.directory.join("runtime-client");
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
            original,
        )
        .unwrap();
    assert_eq!(route.request_sha256_hex(), request_sha256);
    assert_eq!(
        route.delivery_evidence().unwrap(),
        OriginalDeliveryEvidence::AttemptReceipt
    );
    let request = route.load_original().unwrap();
    let TypedRuntimeCommand::ContactPayment {
        operation: command @ WalletCommand::Confirm { quote, .. },
    } = request.command()
    else {
        panic!("expected the retained batch Confirm");
    };
    assert_eq!(quote.legs.len(), 4);
    assert!(quote.request_id.is_none());
    let response = route
        .recorded_response_with_client(&client)
        .unwrap()
        .unwrap();
    assert!(response.status == ResponseStatus::Accepted);

    let disposition = owner
        .wallet
        .fixture_guarded_original_disposition(&owner.session, Fixture::GuiS05R1, Role::Payer, id)
        .unwrap();
    assert!(disposition.workflow_present);
    let retained = disposition.retained.unwrap();
    assert!(retained.send_request_present && retained.proof_dispatched);
    assert!(matches!(retained.intent, S03GuardedIntentState::Prepared));
    assert!(
        !retained.outbox_present
            && !retained.receipt_present
            && !retained.potential_external_exposure
    );
    let reservations = owner
        .wallet
        .fixture_gui_s02_guarded_reservation_count(&owner.session)
        .unwrap();
    let observed = owner
        .wallet
        .fixture_gui_s02_retained_observation(&owner.session, env, original, request_sha256)
        .unwrap()
        .unwrap();
    assert_eq!(observed.activity.command_id.as_deref(), Some(original));
    assert_eq!(
        observed.activity.original_request_sha256_hex.as_deref(),
        Some(request_sha256)
    );
    assert!(observed.proof_dispatched && !observed.submitted && observed.inclusion.is_none());
    assert!(observed.activity.transaction_id_hex.is_none());
    assert!(observed.activity.initial_protection == InitialProtection::NotEstablished);
    assert_eq!(
        observed.observation.height,
        disposition.retained_public_height
    );
    let fees = observed.fees.as_ref().unwrap();
    assert!(fees.valid() && fees.valid_for_original(command));
    assert!(fees.collected.is_none() && fees.released_uncollected.is_none());
    let funding = fees.locked_funding.as_ref().unwrap();
    assert_eq!(reservations, funding.inputs.len());
    assert!(reservations > 0);
    let mut reserved = BTreeMap::<&str, u128>::new();
    for input in &funding.inputs {
        *reserved.entry(&input.asset_hex).or_default() += u128::from(input.amount);
    }
    let reserved = reserved
        .into_iter()
        .map(|(asset, amount)| (asset, amount.to_string()))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    drop(route);
    drop(client);
    assert!(owner.wallet.close().unwrap().is_none());

    let pin_path = Path::new(manifest["pin"]["path"].as_str().unwrap());
    assert_eq!(hex::encode(sha(pin_path)), manifest["pin"]["sha256"]);
    let pin = IndependentHeaderPin::load(pin_path).unwrap();
    let header: Value = serde_json::from_slice(&fs::read(pin_path).unwrap()).unwrap();
    let replay = VerifiedReplay::replay(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        pin.header_height(),
    )
    .unwrap();
    assert_eq!(hex::encode(replay.native_tip()), header["header_hash"]);
    assert!(replay.ledger().committed_payments().is_empty());
    let retained_cut = &observed.observation;
    let signed_cut = &replay.blocks()[usize::try_from(retained_cut.height - 1).unwrap()];
    assert_eq!(signed_cut.height, retained_cut.height);
    assert_eq!(
        hex::encode(signed_cut.state_hash),
        retained_cut.state_hash_hex
    );
    assert_eq!(
        retained_cut.block_hash_hex,
        Some(hex::encode(signed_cut.block_hash))
    );
    let successor = &replay.blocks()[usize::try_from(retained_cut.height).unwrap()];
    assert_eq!(successor.height, retained_cut.height + 1);
    let after = monetary_counts(&env.genesis);
    assert_eq!(after, baseline);
    let funded_until = manifest["funded_until"].as_u64().unwrap();
    let observed_at = now();
    println!(
        "{}",
        json!({
            "schema": "cec-wallet-gui-s05-original-audit-v1",
            "original_id": original, "request_sha256": request_sha256, "group": group,
            "historical_transport": response.status, "candidate": observed.activity.transaction_id_hex,
            "actor_store": disposition, "financial": observed.activity.financial,
            "initial_protection": observed.activity.initial_protection, "submitted": observed.submitted,
            "reservation_count": reservations, "reserved_atoms_by_asset": reserved,
            "approved_fee": fees.approved_fee.to_string(), "collected_fee": fees.collected,
            "retained_cut": retained_cut, "retained_cut_successor": successor.height,
            "signed_head": pin.header_height(), "signed_head_block": replay.native_tip(),
            "committed_ordinary_payments": replay.ledger().committed_payments().len(),
            "validator_counts_before": baseline, "validator_counts_after": after,
            "quote_valid_until": quote.valid_until, "quote_expired": observed_at >= quote.valid_until,
            "funded_until": funded_until, "funded_window_expired": observed_at >= funded_until,
            "readback_dispatch_counts": [0, 0], "runtime_started": false,
            "elapsed_seconds": started.elapsed().as_secs_f64(),
        })
    );
}
