//! Prepare a fresh GUI selection and keep its funded services alive.
use super::*;
use cec_wallet::{native_share::encode_complete_receiving, receiving_package::ReceivingPackage};

pub(super) fn run(env: &SetupEnvironment<'_>, workers: &Workers, authorization: &Value) {
    let owner_keys = std::array::from_fn(|index| {
        cec_api::id(
            authorization["pndr_binding"]["owners"][index]["owner_key_hex"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
    });
    let before = monetary_counts(&env.genesis);
    save("validator-before.json", &before);
    let (owners, services, clock) = enroll(env, owner_keys, workers, |_| {});
    let funding_origin = u64::from_be_bytes(
        fs::read(root().join("funding-origin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let required_until = funding_origin
        .checked_add(fixture().gui_payment_funded_seconds().unwrap())
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(required_until.checked_sub(now()).unwrap());

    let recipient = &owners[1];
    let details = recipient
        .wallet
        .acquire_receiving(&recipient.session, &recipient.network, &recipient.account)
        .unwrap();
    details
        .publish(
            &recipient.network,
            &recipient.wallet,
            &recipient.session,
            &recipient.account,
            |view, bytes| {
                assert!(view.original_protection_retained);
                let bytes = bytes.unwrap();
                let policy = ReceivingPackage::verify(
                    bytes,
                    cec_crypto::pndr_contacts::ContactPublicKey::parse(view.contact_root).unwrap(),
                    &payment_input_context(recipient),
                    view.destination,
                    view.observed_at,
                )
                .unwrap();
                let envelope = encode_complete_receiving(bytes).unwrap();
                let mut evidence = json!({
                        "contact_root": hex::encode(view.contact_root),
                        "destination": hex::encode(view.destination),
                        "delivery_generation": view.delivery_generation.unwrap(),
                        "policy_generation": view.generation.unwrap(),
                        "bundle_id": hex::encode(view.bundle_id.unwrap()),
                        "policy_commitment": hex::encode(policy.policy_commitment()),
                        "issued_at": view.issued_at.unwrap(),
                        "valid_until": view.valid_until.unwrap(),
                        "package_sha256": hex::encode(Sha256::digest(envelope)),
                });
                if fixture() == Fixture::GuiS04R1 {
                    let contact_root = |index, role| {
                        let owner: &Owner = &owners[index];
                        let policies = owner.wallet
                            .fixture_signed_policies(&owner.session, fixture(), role)
                            .unwrap();
                        hex::encode(&policies[0][11..43])
                    };
                    evidence["payer_contact_root"] = json!(contact_root(0, Role::Payer));
                    evidence["wrong_payer_contact_root"] = json!(contact_root(2, Role::Onward));
                }
                save("receiving-evidence.json", &evidence);
            },
        )
        .unwrap();

    save(
        "wallet-start-anchor-request.json",
        &json!({"original_height":env.original_height}),
    );
    let anchor = wait("GUI authenticated startup anchor", || {
        fs::read(root().join("wallet-start-anchor.json"))
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
    });
    let incoming_selection = matches!(fixture(), Fixture::GuiS03R1 | Fixture::GuiS04R1);
    for (index, mut owner) in owners.into_iter().enumerate() {
        if index > 1 && !incoming_selection {
            owner.wallet.close().unwrap();
            break;
        }
        let role = role(index);
        let mut config = runtime_config_for_role(&owner, env, workers, required_until, None, role);
        let state = owner.request.directory.join("runtime-client");
        mkdir(&state);
        if !incoming_selection && matches!(role, Role::Recipient) {
            config.receive_only = true;
        }
        if fixture() == Fixture::GuiS04R1 && role == Role::Recipient {
            config.requests = Some(owner.wallet
                .fixture_s04_request_signer(&owner.session, env, workers)
                .unwrap());
        }
        save(&format!("{}-runtime.json", role.name()), &config);
        if incoming_selection || !config.receive_only {
            trust(&owner, env, anchor, GuardMode::Create);
        }
        if config.receive_only {
            owner.wallet.close().unwrap();
            continue;
        }
        let socket = config.socket.clone();
        if role == Role::Payer {
            let funding = owner
                .wallet
                .fixture_fee_funding(
                    &owner.session,
                    &owner.request,
                    env,
                    &config.services,
                    deadline,
                )
                .unwrap();
            assert_eq!(funding.keys().copied().collect::<Vec<_>>(), [30, 40, 1000]);
            save(
                "sender-funding.json",
                &funding
                    .into_iter()
                    .map(|(amount, nullifier)| (amount, hex::encode(nullifier)))
                    .collect::<BTreeMap<_, _>>(),
            );
        }
        owner
            .wallet
            .start(&owner.session, config, deadline)
            .unwrap();
        let client = owner
            .wallet
            .runtime_client(&owner.session, &socket, &state)
            .unwrap();
        import_policy(
            &owner,
            &client,
            &fs::read(root().join(format!("{}-change.public", role.name()))).unwrap(),
            "My funded change policy",
        );
        sync(&owner, &client, env);
        let balances = client.ordinary_balances().unwrap();
        assert_eq!(client.financial_dispatch_counts(), (0, 0));
        if role == Role::Payer {
            assert_eq!(activity_fixture::cec_funding(&balances), (1070, 0, 1070));
            save("sender-before.json", &balances);
        } else {
            assert!(balances.valid());
            assert_eq!(activity_fixture::cec_funding(&balances), (30, 0, 30));
            assert_eq!(balances.assets.len(), 1);
            save("recipient-before.json", &balances);
        }
        drop(client);
        owner.wallet.close().unwrap();
    }
    assert_eq!(monetary_counts(&env.genesis), before);
    save(
        "gui-ready.json",
        &json!({"anchor":anchor,"funded_until":required_until}),
    );
    hold_services(services, clock);
}

/// Resume the same stopped provider image inside its original funding term.
/// The supervisor authenticates and restores the image in its private mounts.
pub(super) fn resume_services(workers: &Workers) {
    assert_eq!(fixture(), Fixture::GuiS03R1);
    let read_second =
        |file| u64::from_be_bytes(fs::read(root().join(file)).unwrap().try_into().unwrap());
    let origin = read_second("funding-origin");
    let stopped_clock = read_second("clock");
    let ready: Value = load("gui-ready.json");
    let funded_until = ready["funded_until"].as_u64().unwrap();
    assert_eq!(
        origin.checked_add(fixture().gui_payment_funded_seconds().unwrap()),
        Some(funded_until),
    );
    let observed_at = now();
    assert!(
        origin <= stopped_clock && stopped_clock <= observed_at && observed_at < funded_until,
        "stopped S03 provider image is outside its original funding window",
    );
    let startup = Instant::now() + Duration::from_secs((funded_until - observed_at).min(300));
    let clock = WallClock::start();
    let services =
        Services::resume_fixture(fixture(), workers, &workers.coordinator, startup).unwrap();
    assert!(
        now() < funded_until,
        "S03 provider startup exhausted its funding window"
    );
    println!(
        "{}",
        json!({"status":"S03_SERVICES_RESUMED","funded_until":funded_until})
    );
    std::io::stdout().flush().unwrap();
    hold_services(services, clock);
}

fn hold_services(services: Services, clock: WallClock) {
    // The controller owns this pipe and closes it after the GUI and its
    // verification helpers have retired. Every service is then joined here.
    let mut close = String::new();
    std::io::stdin().read_line(&mut close).unwrap();
    drop(clock);
    services.stop().unwrap();
}
