//! Verify one payment already released by the ordinary GUI. The sender is
//! read from the stopped protected store. The S03 readback also uses passive
//! reads of the recipient's independently authenticated owner. S04 joins two
//! independently authenticated request stores to that same accounting path.
use super::*;
use cec_crypto::{
    pndr_contacts::ContactPublicKey,
    pndr_nd1::{Context, Purpose},
};
use cec_nam::operation::AdmissionPolicy;
use cec_wallet::{
    native_network::{
        NativeActivityBody, NativeActivityDirection, NativeActivityFilter, NativeIncomingStatus,
        NativeLogicalActivityKind,
    },
    native_session::NativeTrustInput,
    native_share::{ShareExpectations, encode_complete_receiving, verify_complete},
    ordinary_balances::OrdinaryBalances,
    pndr_owner_runtime::{OwnerRuntimeConfig, OwnerRuntimeReport, ReleaseSettings},
    runtime_client::{ClientError, OriginalDeliveryEvidence},
    runtime_ipc::{RuntimeResponse, TypedRuntimeCommand},
    s03_financial_fixture::{GuiS02Accounting, GuiS04RecipientCorrelation},
};

#[path = "gui_s05_accounting.rs"]
mod gui_s05_accounting;
pub(super) use gui_s05_accounting::{
    s05_accounting, s05_recipient_preflight, s05_stopped_accounting, s07_recipient_preflight,
};

#[derive(Clone, Copy)]
pub(super) enum GuiSelection {
    S02,
    S03,
    S04,
    S05,
    S07,
}

fn selected_live_manifest(env: &SetupEnvironment<'_>) -> Value {
    selected_manifest(env, GuiSelection::S02)
}

pub(super) fn selected_manifest(env: &SetupEnvironment<'_>, selection: GuiSelection) -> Value {
    let (env_prefix, file_prefix, schema) = match selection {
        GuiSelection::S02 => ("CEC_S02", "gui-s02-selection-", "cec-tauri-s02-live-v1"),
        GuiSelection::S03 => ("CEC_S03", "gui-s03-selection-", "cec-tauri-s03-live-r1-v1"),
        GuiSelection::S04 => ("CEC_S04", "gui-s04-selection-", "cec-tauri-s04-live-r1-v1"),
        GuiSelection::S05 => {
            let schema = match fixture() {
                Fixture::GuiS05R1 => "cec-tauri-s05-live-r1-v1",
                Fixture::GuiS05R2 => "cec-tauri-s05-live-r2-v1",
                Fixture::GuiS05R3 => "cec-tauri-s05-live-r3-v1",
                _ => panic!("unexpected S05 owner fixture"),
            };
            ("CEC_S05", "gui-s05-selection-", schema)
        }
        GuiSelection::S07 => {
            let schema = match fixture() {
                Fixture::GuiS07R1 => "cec-tauri-s07-live-r1-v1",
                Fixture::GuiS07R2 => "cec-tauri-s07-live-r2-v1",
                Fixture::GuiS07R3 => "cec-tauri-s07-live-r3-v1",
                _ => panic!("unexpected S07 owner fixture"),
            };
            ("CEC_S07", "gui-s07-selection-", schema)
        }
    };
    assert_eq!(
        PathBuf::from(std::env::var_os(format!("{env_prefix}_FIXTURE_STAGE")).unwrap()),
        root()
    );
    let name = std::env::var(format!("{env_prefix}_SELECTION_NAME")).unwrap();
    let height: u64 = name
        .strip_prefix(file_prefix)
        .and_then(|name| name.strip_suffix(".json"))
        .unwrap()
        .parse()
        .unwrap();
    assert!(height > env.original_height);
    assert_eq!(name, format!("{file_prefix}{height}.json"));
    let expected = std::env::var(format!("{env_prefix}_SELECTION_SHA256")).unwrap();
    assert_eq!(hex::encode(sha(&root().join(&name))), expected);
    let manifest: Value = load(&name);
    assert_eq!(manifest["schema"], schema);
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

pub(super) fn check_owner_files(manifest: &Value, role: &str) {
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
    selected_tip: Option<(u64, Id)>,
) -> Value {
    let collected = stored.fees.collected.as_ref().unwrap();
    let inclusion = collected.checkpoint.height;
    let end = selected_tip.map_or(inclusion, |(height, _)| height);
    assert!(end >= inclusion);
    let replay = VerifiedReplay::replay(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        end,
    )
    .unwrap();
    let end_successor = replay
        .verify_follow_on_until(
            &env.genesis,
            env.history_helper,
            env.engine_genesis,
            env.history_blocks,
            Instant::now() + Duration::from_secs(180),
        )
        .unwrap();
    assert_eq!(end_successor.height, end + 1);
    if let Some((_, expected)) = selected_tip {
        assert_eq!(replay.native_tip(), expected);
    }
    let inclusion_block = &replay.blocks()[usize::try_from(inclusion - 1).unwrap()];
    let following = replay.blocks().get(usize::try_from(inclusion).unwrap())
        .unwrap_or(&end_successor);
    assert_eq!(following.height, inclusion + 1);
    let ledger = replay.ledger();
    assert_eq!(collected.fee, fee);
    assert_eq!(
        collected.checkpoint.state_hash_hex,
        hex::encode(inclusion_block.state_hash)
    );
    assert_eq!(
        collected.checkpoint.block_hash_hex.as_deref(),
        Some(hex::encode(inclusion_block.block_hash).as_str()),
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
    let mut evidence = json!({
        "candidate": hex::encode(stored.candidate),
        "candidate_sha256": hex::encode(stored.candidate_sha256),
        "proof_sha256": hex::encode(stored.proof_sha256),
        "checkpoint": collected.checkpoint,
        "successor_height": following.height,
        "successor_hash": hex::encode(following.block_hash),
        "settlement_signed_time": inclusion_block.consensus_time,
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
    });
    if selected_tip.is_some() {
        evidence["selected_tip"] = json!({
            "height": end,
            "hash": hex::encode(replay.native_tip()),
            "successor_height": end_successor.height,
            "successor_hash": hex::encode(end_successor.block_hash),
            "ordinary_payments": payments.len(),
            "funded_fee_atoms": staking.funded_fee_atoms(),
        });
    }
    evidence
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
    open_managed_role(env, manifest, Role::Recipient, true, Some(contact_root))
}

fn open_managed_role(
    env: &SetupEnvironment<'_>,
    manifest: &Value,
    role: Role,
    receive_only: bool,
    contact_root: Option<&str>,
) -> (Owner, RuntimeClient, Instant) {
    check_owner_files(manifest, role.name());
    let mut recipient = open_retained_role(env, role);
    let config: OwnerRuntimeConfig = load(&format!("{}-runtime.json", role.name()));
    assert_eq!(config.receive_only, receive_only);
    if let Some(contact_root) = contact_root {
        assert_eq!(config.own_contact_root_hex, contact_root);
    }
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
        "Independently selected GUI signed pin".into(),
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
    if matches!(role, Role::Onward) && receive_only {
        let mut wrong_role: OwnerRuntimeConfig =
            serde_json::from_value(serde_json::to_value(&config).unwrap()).unwrap();
        wrong_role.receive_only = false;
        assert!(matches!(
            recipient
                .wallet
                .start(&recipient.session, wrong_role, deadline),
            Err(cec_wallet::WalletError::RecoveryGuarded)
        ));
        assert!(!config.socket.exists());
    }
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

/// Establish the ordinary recipient's baseline and independently exercise the
/// receive-only role on the same isolated provider route before P can approve.
pub(super) fn s03_recipient_preflight(env: &SetupEnvironment<'_>) {
    ordinary_recipient_preflight(
        env,
        GuiSelection::S03,
        "cec-wallet-gui-s03-recipient-provider-preflight-v1",
    );
}

pub(super) fn s04_recipient_preflight(env: &SetupEnvironment<'_>) {
    ordinary_recipient_preflight(
        env,
        GuiSelection::S04,
        "cec-wallet-gui-s04-recipient-provider-preflight-v1",
    );
}

fn ordinary_recipient_preflight(env: &SetupEnvironment<'_>, selection: GuiSelection, schema: &str) {
    let started = Instant::now();
    let manifest = selected_manifest(env, selection);
    let enrollment: Value = load("receiving-evidence.json");
    let before: Value = load("validator-before.json");
    assert_eq!(monetary_counts(&env.genesis), before);
    let ordinary = preflight_role(env, &manifest, Role::Recipient, &enrollment, false);
    let receive_only = preflight_role(env, &manifest, Role::Onward, &enrollment, true);
    let after = monetary_counts(&env.genesis);
    assert_eq!(after, before);
    println!(
        "{}",
        json!({
            "schema": schema,
            "passed": true,
            "contact_root": enrollment["contact_root"],
            "bundle_id": enrollment["bundle_id"],
            "policy_commitment": enrollment["policy_commitment"],
            "funded_until": manifest["funded_until"],
            "ordinary": ordinary,
            "receive_only": receive_only,
            "validator_counts_before": before,
            "validator_counts_after": after,
            "elapsed_seconds": started.elapsed().as_secs_f64(),
        })
    );
}

fn preflight_role(
    env: &SetupEnvironment<'_>,
    manifest: &Value,
    role: Role,
    enrollment: &Value,
    receive_only: bool,
) -> Value {
    let recipient_root = enrollment["contact_root"].as_str().unwrap();
    let expected_root = (!receive_only).then_some(recipient_root);
    let (owner, client, deadline) =
        open_managed_role(env, manifest, role, receive_only, expected_root);
    let client = Arc::new(client);
    sync(&owner, &client, env);
    let status = client.status_details().unwrap();
    let native_cut = serde_json::to_value(
        owner
            .wallet
            .current_chain_observation(&owner.session)
            .unwrap(),
    )
    .unwrap();
    assert!(status.verified_height > env.original_height);
    assert_eq!(status.private_scan_height, status.verified_height);
    assert_eq!(native_cut["state_height"], status.verified_height);
    assert_eq!(status.pending_commands, 0);
    assert!(!status.paused && !status.seed_only_guard && !status.contradiction_guard);

    let mut baseline = None;
    let mut read_only_quote_refused = false;
    let mut financial_preview_refused = false;
    if receive_only {
        // Quote is a structurally valid request with no grant, proof or
        // submission. The receiving-only actor must refuse it before planning.
        let leg = PaymentLeg {
            root_hex: recipient_root.to_owned(),
            asset_hex: hex::encode(NATIVE),
            amount: 1,
        };
        let quote = WalletCommand::Quote {
            legs: vec![leg.clone()],
            memo: String::new(),
            request_id: None,
            fee: TARGET_FEE,
        };
        assert!(quote.valid());
        assert!(matches!(
            client.contact_payment(quote),
            Err(ClientError::RuntimeRefused)
        ));
        read_only_quote_refused = true;

        // Supply a structurally valid reserve request to the native preview
        // gate. This test quote never reaches retention, approval or IPC.
        use cec_wallet::pndr_api::{Quote, QuoteLeg, ServiceAllowance};
        let context = AccountContext::from_setup(env);
        let reserve = WalletCommand::Reserve {
            command_id: hex::encode(&random()[..16]),
            quote: Quote {
                admission: None,
                quote_id: hex::encode(random()),
                legs: vec![QuoteLeg {
                    payment: leg,
                    bundle_id_hex: enrollment["bundle_id"].as_str().unwrap().to_owned(),
                    policy_commitment_hex: enrollment["policy_commitment"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                    bundle_generation: enrollment["policy_generation"].as_u64().unwrap(),
                }],
                reviewed_changes: None,
                sender_bundle_id_hex: hex::encode(random()),
                sender_policy_commitment_hex: hex::encode(random()),
                sender_bundle_generation: 1,
                network_hex: hex::encode(context.network),
                config_hex: hex::encode(context.configuration),
                profile_hex: hex::encode(context.profile),
                genesis_hex: hex::encode(context.genesis),
                fee: TARGET_FEE,
                memo: String::new(),
                request_id: None,
                valid_until: manifest["funded_until"].as_u64().unwrap(),
                service_allowance: ServiceAllowance::Covered,
            },
        };
        assert!(reserve.valid());
        assert!(matches!(
            owner.wallet.preview_command(
                &owner.session,
                &TypedRuntimeCommand::ContactPayment { operation: reserve }
            ),
            Err(cec_wallet::WalletError::RecoveryGuarded)
        ));
        financial_preview_refused = true;
    } else {
        let (baseline_file, atoms) = match role {
            Role::Recipient => ("recipient-before.json", 30),
            Role::Onward if fixture().is_gui_s05() || fixture().is_gui_s07() => {
                ("onward-before.json", 0)
            }
            _ => panic!("unexpected ordinary recipient role"),
        };
        let selected: OrdinaryBalances = load(baseline_file);
        let observed = client.ordinary_balances().unwrap();
        assert!(selected.valid() && observed.valid());
        assert_eq!(observed.wallet_id, selected.wallet_id);
        assert_eq!(observed.cut.verified_height, status.verified_height);
        assert_eq!(activity_fixture::cec_funding(&observed), (atoms, 0, atoms));
        assert_eq!(observed.coverage.enumerated_notes, u64::from(atoms != 0));
        assert_eq!(observed.assets, selected.assets);
        assert_eq!(observed.assets.len(), usize::from(atoms != 0));
        assert_eq!(activity_page(&owner, &client).0["rows"], json!([]));
        if fixture().is_gui_s05() || fixture().is_gui_s07() {
            let receiving = owner
                .wallet
                .acquire_receiving(&owner.session, &owner.network, &owner.account)
                .unwrap();
            receiving
                .publish(
                    &owner.network,
                    &owner.wallet,
                    &owner.session,
                    &owner.account,
                    |view, bytes| {
                        assert_eq!(hex::encode(view.contact_root), enrollment["contact_root"]);
                        assert_eq!(hex::encode(view.destination), enrollment["destination"]);
                        assert_eq!(view.generation, Some(1));
                        assert_eq!(view.delivery_generation, Some(1));
                        assert!(
                            view.original_protection_retained
                                && view.observed_at < view.valid_until.unwrap()
                        );
                        assert_eq!(
                            hex::encode(view.bundle_id.unwrap()),
                            enrollment["bundle_id"]
                        );
                        let envelope = encode_complete_receiving(bytes.unwrap()).unwrap();
                        assert_eq!(
                            hex::encode(Sha256::digest(envelope)),
                            enrollment["package_sha256"]
                        );
                    },
                )
                .unwrap();
        }
        baseline = Some(observed);
    }

    let first = discover_recipient(&owner, &client);
    let mut completion = first.clone();
    while completion.status == ResponseStatus::Accepted && Instant::now() < deadline {
        std::thread::sleep(Duration::from_secs(2));
        assert!(
            Instant::now() < deadline,
            "recipient provider preflight expired"
        );
        completion = discover_recipient(&owner, &client);
    }
    let joined = close_passive_recipient(owner, client);
    assert!(
        matches!(completion.status, ResponseStatus::Observed),
        "{} discovery preflight refused or pending: {}",
        role.name(),
        serde_json::to_string(&completion.error_code).unwrap()
    );
    assert!(completion.error_code.is_none());
    assert!(matches!(
        completion.contact_payment,
        Some(WalletResponse::Discovery {
            new_requests: 0,
            new_payments: 0,
        })
    ));
    assert!(joined.network_jobs_started >= 1);
    json!({
        "role": role.name(),
        "receive_only": receive_only,
        "before_discovery_owner_status": status,
        "before_discovery_native_cut": native_cut,
        "baseline_ordinary_balances": baseline,
        "read_only_quote_refused": read_only_quote_refused,
        "financial_preview_refused": financial_preview_refused,
        "role_change_refused": receive_only,
        "discovery_initial_status": first.status,
        "discovery_initial_code": first.error_code,
        "discovery_completion_status": completion.status,
        "discovery_result": completion.contact_payment,
        "financial_dispatch_counts": [0, 0],
        "stop_report": joined,
    })
}

fn close_passive_recipient(mut owner: Owner, client: Arc<RuntimeClient>) -> OwnerRuntimeReport {
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    drop(client);
    let joined = owner.wallet.close().unwrap().unwrap();
    assert_eq!(joined.proof_jobs_started, 0);
    assert_eq!(joined.worker_failures, 0);
    assert_eq!(joined.unfinished_workers, 0);
    assert!(joined.terminal_error.is_none());
    joined
}

fn activity_page(
    owner: &Owner,
    client: &Arc<RuntimeClient>,
) -> (Value, Option<cec_wallet::native_network::NativeActivityKey>) {
    let window = owner
        .network
        .acquire_logical_activity(&owner.wallet, &owner.session, &owner.account, client, None)
        .unwrap();
    let (mut page, key) = owner
        .network
        .publish_logical_activity_page(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            None,
            &window,
            &NativeActivityFilter::default(),
            cec_wallet::pndr_api::MAX_ACTIVITY,
            None,
            |page| {
                assert!(page.next.is_none() && !page.coverage.may_have_more_owner_history);
                assert!(
                    !page.coverage.incoming_partial,
                    "recipient incoming coverage is partial"
                );
                assert!(
                    !page.coverage.exact_originals_partial,
                    "recipient exact-original coverage is partial"
                );
                let key = match page.rows.as_slice() {
                    [] => None,
                    [row] => {
                        assert_eq!(row.kind, NativeLogicalActivityKind::Incoming);
                        assert_eq!(row.direction, NativeActivityDirection::Received);
                        assert!(row.original_id.is_none());
                        Some(row.key)
                    }
                    _ => panic!("disposable recipient has unexpected extra Activity rows"),
                };
                (serde_json::to_value(page).unwrap(), key)
            },
        )
        .unwrap();
    if let Some(key) = key {
        page["detail"] = owner
            .network
            .publish_logical_activity_detail(
                &owner.wallet,
                &owner.session,
                &owner.account,
                client,
                None,
                &window,
                &key,
                |detail| {
                    assert!(matches!(&detail.body, NativeActivityBody::Incoming(_)));
                    serde_json::to_value(detail).unwrap()
                },
            )
            .unwrap();
    }
    (page, key)
}

fn s03_recipient_evidence(
    env: &SetupEnvironment<'_>,
    manifest: &Value,
    settlement: RecipientSettlement<'_>,
    creations: Option<[[u8; 16]; 2]>,
) -> Value {
    let (owner, client, deadline) =
        open_managed_role(env, manifest, Role::Recipient, false, Some(settlement.root));
    let client = Arc::new(client);

    // The normal Activity index must find the receipt without our being told
    // which transaction to select by the sender or any renderer state.
    let (activity, key) = activity_page(&owner, &client);
    assert!(key.is_some());
    let id = activity["rows"][0]["transaction_id"].as_str().unwrap();
    assert_eq!(id, hex::encode(settlement.candidate));
    assert_eq!(activity["detail"]["row"], activity["rows"][0]);
    let WalletResponse::IncomingActivity { facts } = client
        .contact_payment(WalletCommand::IncomingActivity {
            tx_id_hex: id.to_owned(),
        })
        .unwrap()
    else {
        panic!("recipient owner did not return authenticated incoming DATA");
    };
    let [output] = facts.outputs.as_slice() else {
        panic!("expected exactly one incoming output owned by Q");
    };
    let index = settlement.expected_index.unwrap();
    assert_eq!(output.output_index, index);
    assert_eq!(output.asset, NATIVE);
    assert_eq!(output.received_height, settlement.inclusion);
    assert_eq!(output.amount.atomic().0, u128::from(settlement.principal));
    assert!(output.eligible_at_cut);
    let eligibility = facts
        .availability
        .as_ref()
        .expect("missing owning eligibility");
    assert_eq!(
        eligibility.service_valid_until_unix,
        manifest["funded_until"].as_u64().unwrap()
    );
    assert!(now() < eligibility.service_valid_until_unix);
    assert_eq!(facts.transaction_id_hex, id);

    let before: OrdinaryBalances = load("recipient-before.json");
    let after = client.ordinary_balances().unwrap();
    assert!(before.valid() && after.valid());
    assert_eq!(before.wallet_id, after.wallet_id);
    assert_eq!(facts.context.wallet_id, after.wallet_id);
    assert_eq!(facts.context.selection.network, after.cut.network);
    assert_eq!(facts.context.selection.config, after.cut.config);
    assert_eq!(facts.context.selection.profile, after.cut.profile);
    assert_eq!(facts.context.selection.genesis, after.cut.genesis);
    assert_eq!(eligibility.cut, after.cut);
    assert_eq!(facts.observation.height, after.cut.verified_height);
    assert_eq!(facts.observation.height, after.cut.private_scan_height);
    assert!(facts.observation.height >= settlement.inclusion);
    assert_eq!(activity["coverage"]["checkpoint"], json!(facts.observation));
    let baseline = activity_fixture::cec_funding(&before);
    assert_eq!(baseline, (30, 0, 30));
    let principal = u128::from(settlement.principal);
    let expected = baseline.0.checked_add(principal).unwrap();
    assert_eq!(
        activity_fixture::cec_funding(&after),
        (expected, 0, expected)
    );
    assert_eq!(after.assets.len(), 1);
    assert_eq!(
        after.coverage.enumerated_notes,
        before.coverage.enumerated_notes + 1
    );
    assert_eq!(after.coverage.spent_notes, 0);
    assert_eq!(before.coverage.spent_notes, 0);
    let witness = client.received_spendability(id).unwrap();
    assert_eq!(witness.owned_output_count, 1);
    assert_eq!(witness.witness_verified_output_count, 1);
    assert_eq!(witness.verified_height, after.cut.verified_height);
    assert_eq!(witness.private_scan_height, after.cut.private_scan_height);
    assert!(witness.spendable());

    let retained = recipient_command_inventory(&owner, &client, creations);
    let joined = close_passive_recipient(owner, client);
    assert_eq!(joined.network_jobs_started, 0);

    // Verify Q's cut separately from P's inclusion/settlement replay.
    let replay = VerifiedReplay::replay_until(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        facts.observation.height,
        deadline,
    )
    .unwrap();
    let successor = replay
        .verify_follow_on_until(
            &env.genesis,
            env.history_helper,
            env.engine_genesis,
            env.history_blocks,
            deadline,
        )
        .unwrap();
    assert_eq!(successor.height, facts.observation.height + 1);
    let ledger = replay.ledger();
    assert_eq!(
        hex::encode(ledger.state_hash()),
        facts.observation.state_hash_hex
    );
    assert_eq!(
        Some(hex::encode(replay.native_tip())),
        facts.observation.block_hash_hex
    );
    assert_eq!(ledger.committed_payments().len(), 1);
    let committed = &ledger.committed_payments()[0];
    assert_eq!(committed.payment().tx_id(), &settlement.candidate);
    assert_eq!(committed.height(), settlement.inclusion);
    let commitment = settlement.commitments[usize::from(index)];
    assert_eq!(
        committed.payment().commitments()[usize::from(index)],
        commitment
    );
    assert_eq!(
        ledger.commitments()[committed.first_position() as usize + usize::from(index)],
        commitment
    );

    let mut report = json!({
        "process": std::process::id(),
        "activity": activity,
        "output_index": index,
        "matched_commitment": hex::encode(commitment),
        "eligibility": eligibility,
        "witness": witness,
        "signed_cut": facts.observation,
        "successor_height": successor.height,
        "successor_hash": hex::encode(successor.block_hash),
        "baseline": before,
        "ordinary_balances": after,
        "held_reserved_available_atoms": [expected.to_string(), String::from("0"), expected.to_string()],
        "retained_commands": retained,
        "financial_dispatch_counts": [0, 0],
        "stop_report": joined,
    });
    if creations.is_some() {
        report["position"] = json!(
            committed
                .first_position()
                .checked_add(u64::from(index))
                .unwrap()
        );
    }
    report
}

fn recipient_command_inventory(
    owner: &Owner,
    client: &RuntimeClient,
    creations: Option<[[u8; 16]; 2]>,
) -> Value {
    let state = owner.request.directory.join("runtime-client");
    let mut syncs = 0;
    let mut discoveries = 0;
    let mut contact_acceptances = 0;
    let mut request_creations = Vec::new();
    let mut request_exports = 0;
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
        let retained = client.load_retained_file(&path).unwrap();
        match retained.command() {
            TypedRuntimeCommand::Sync => syncs += 1,
            TypedRuntimeCommand::ContactPayment {
                operation: WalletCommand::Discover { .. },
            } => {
                discoveries += 1;
            }
            TypedRuntimeCommand::ContactPayment {
                operation: WalletCommand::AcceptContact { .. },
            } => contact_acceptances += 1,
            TypedRuntimeCommand::ContactPayment {
                operation: WalletCommand::CreateFixedRequest { command_id, .. },
            } if creations.is_some() => request_creations.push(creation_id(command_id)),
            TypedRuntimeCommand::ContactPayment {
                operation: WalletCommand::ExportFixedRequest { command_id },
            } if creations.is_some_and(|ids| ids.contains(&creation_id(command_id))) => {
                request_exports += 1;
            }
            _ => panic!("unexpected protected request retained by the disposable recipient"),
        }
    }
    assert!(syncs >= 1 && discoveries >= 1);
    let mut report = json!({
        "sync_requests": syncs,
        "discover_requests": discoveries,
        "contact_acceptance_requests": contact_acceptances,
        "financial_requests": 0,
    });
    if let Some(mut expected) = creations {
        expected.sort_unstable();
        request_creations.sort_unstable();
        assert_eq!(request_creations, expected);
        report["fixed_request_creation_commands"] = json!(
            request_creations
                .into_iter()
                .map(hex::encode)
                .collect::<Vec<_>>()
        );
        report["fixed_request_export_commands"] = json!(request_exports);
    }
    report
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
    run_selected(
        env,
        original,
        request_sha256,
        GuiSelection::S02,
        include_recipient,
        None,
    );
}

pub(super) fn s03_accounting(env: &SetupEnvironment<'_>, original: &str, request_sha256: &str) {
    run_selected(env, original, request_sha256, GuiSelection::S03, true, None);
}

pub(super) fn s07_accounting(
    env: &SetupEnvironment<'_>,
    original: &str,
    request_sha256: &str,
) {
    run_selected(env, original, request_sha256, GuiSelection::S07, false, None);
}

pub(super) fn s07_zero_accounting(env: &SetupEnvironment<'_>) {
    let started = Instant::now();
    assert_eq!(fixture(), Fixture::GuiS07R3);
    let manifest = selected_manifest(env, GuiSelection::S07);
    let pin_path = Path::new(manifest["pin"]["path"].as_str().unwrap());
    assert_eq!(hex::encode(sha(pin_path)), manifest["pin"]["sha256"]);
    let pin: Value = serde_json::from_slice(&fs::read(pin_path).unwrap()).unwrap();
    let height = pin["header_height"].as_u64().unwrap();
    let deadline = manifest["funded_until"].as_u64().unwrap();
    let replay = VerifiedReplay::replay(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        height,
    )
    .unwrap();
    let successor = replay
        .verify_follow_on_until(
            &env.genesis,
            env.history_helper,
            env.engine_genesis,
            env.history_blocks,
            Instant::now() + Duration::from_secs(deadline.checked_sub(now()).unwrap().min(180)),
        )
        .unwrap();
    assert_eq!(hex::encode(replay.native_tip()), pin["header_hash"]);
    assert_eq!(successor.height, height + 1);
    let ledger = replay.ledger();
    let staking = ledger.staking().unwrap();
    assert!(ledger.committed_payments().is_empty());
    assert!(ledger.spends().is_empty());
    assert_eq!(ledger.collected_fees(), 0);
    assert_eq!(staking.funded_fee_atoms(), 0);

    let before_counts: Value = load("validator-before.json");
    assert_eq!(monetary_counts(&env.genesis), before_counts);
    for row in before_counts.as_array().unwrap() {
        assert_eq!(row["ordinary"], 0);
        assert!(row["fee_market"].as_object().unwrap().values().all(|value| value == 0));
    }
    let (mut payer, client, _) = open_managed_role(env, &manifest, Role::Payer, false, None);
    sync(&payer, &client, env);
    let balances = client.ordinary_balances().unwrap();
    let funding: OrdinaryBalances = load("sender-before.json");
    assert!(balances.valid());
    assert_eq!(balances.wallet_id, funding.wallet_id);
    assert_eq!(balances.assets, funding.assets);
    assert_eq!(balances.coverage, funding.coverage);
    assert!(balances.cut.verified_height >= height);
    assert_eq!(activity_fixture::cec_funding(&balances), (1070, 0, 1070));
    assert_eq!(balances.assets.len(), 2);
    let token = &balances.assets[1];
    assert_eq!(token.asset, [1; 32]);
    assert_eq!(token.precision, Some(2));
    assert_eq!(token.available_at_cut.atomic().0, 85);
    assert_eq!(token.reserved_inputs.atomic().0, 0);
    assert_eq!(balances.coverage.retained_delivered, 0);
    assert_eq!(balances.coverage.retained_reconciled, 0);
    assert_eq!(balances.coverage.retained_completed, 0);
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    drop(client);
    let stopped = payer.wallet.close().unwrap().unwrap();
    assert_eq!(stopped.proof_jobs_started, 0);
    assert_eq!(stopped.worker_failures, 0);
    assert_eq!(stopped.unfinished_workers, 0);
    assert!(stopped.terminal_error.is_none());
    let after_counts = monetary_counts(&env.genesis);
    assert_eq!(after_counts, before_counts);
    println!(
        "{}",
        json!({
            "schema": "cec-wallet-gui-s07-zero-accounting-v1",
            "funded_until": deadline,
            "signed_tip": {
                "height": height,
                "hash": hex::encode(replay.native_tip()),
                "successor_height": successor.height,
                "successor_hash": hex::encode(successor.block_hash),
            },
            "monetary": {
                "wallet_id": balances.wallet_id,
                "assets": balances.assets,
                "coverage": balances.coverage,
                "ordinary_payments": ledger.committed_payments().len(),
                "spent_nullifiers": ledger.spends().len(),
                "funded_fee_atoms": staking.funded_fee_atoms(),
                "residual_fee_holding_atoms": ledger.collected_fees(),
                "financial_dispatch_counts": [0, 0],
                "proof_jobs_started": stopped.proof_jobs_started,
                "validator_counts": after_counts,
            },
            "payer_balance_height": balances.cut.verified_height,
            "helper_elapsed_seconds": started.elapsed().as_secs_f64(),
        })
    );
}

struct S04RequestInputs<'a> {
    creations: [[u8; 16]; 2],
    share: &'a Path,
}

fn creation_id(text: &str) -> [u8; 16] {
    let id: [u8; 16] = hex::decode(text).unwrap().try_into().unwrap();
    assert_eq!(hex::encode(id), text);
    assert_ne!(id, [0; 16]);
    id
}

pub(super) fn s04_accounting(
    env: &SetupEnvironment<'_>,
    original: &str,
    request_sha256: &str,
    creation: &str,
    other_creation: &str,
    share: &Path,
) {
    run_selected(
        env,
        original,
        request_sha256,
        GuiSelection::S04,
        true,
        Some(S04RequestInputs {
            creations: [creation_id(creation), creation_id(other_creation)],
            share,
        }),
    );
}

fn run_selected(
    env: &SetupEnvironment<'_>,
    original: &str,
    request_sha256: &str,
    selection: GuiSelection,
    include_recipient: bool,
    s04: Option<S04RequestInputs<'_>>,
) {
    let started = Instant::now();
    let id: [u8; 16] = hex::decode(original).unwrap().try_into().unwrap();
    assert_eq!(hex::encode(id), original);
    assert_eq!(
        hex::encode(cec_api::id(request_sha256).unwrap()),
        request_sha256
    );
    let manifest = selected_manifest(env, selection);
    check_owner_files(&manifest, "p");
    let before_counts: Value = load("validator-before.json");
    let sender = open_retained_owner(env);
    let payer_contact = s04.as_ref().map(|_| {
        let receiving = sender
            .wallet
            .acquire_receiving(&sender.session, &sender.network, &sender.account)
            .unwrap();
        let payer = receiving
            .publish(
                &sender.network,
                &sender.wallet,
                &sender.session,
                &sender.account,
                |view, _| ContactPublicKey::parse(view.contact_root).unwrap(),
            )
            .unwrap();
        let config: OwnerRuntimeConfig = load("p-runtime.json");
        assert_eq!(
            config.own_contact_root_hex,
            hex::encode(payer.contact_exchange_bytes())
        );
        payer
    });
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
    if s04.is_some() {
        assert!(quote.request_id.is_some() && !quote.memo.is_empty());
    } else {
        assert!(quote.memo.is_empty() && quote.request_id.is_none());
    }
    assert!(quote.admission.is_none());
    let receipt = route
        .recorded_response_with_client(&client)
        .unwrap()
        .unwrap();
    assert_eq!(
        route.delivery_evidence().unwrap(),
        OriginalDeliveryEvidence::AttemptReceipt
    );
    let s07 = matches!(selection, GuiSelection::S07);
    if s07 {
        assert_eq!(leg.payment.amount, 400);
    }
    let sender_effects = (s04.is_some() || s07).then(|| {
        let mut deliveries = Vec::new();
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
            let retained = client.load_retained_file(&path).unwrap();
            let financial = matches!(
                retained.command(),
                TypedRuntimeCommand::ContactPayment {
                    operation: WalletCommand::Confirm { .. }
                        | WalletCommand::Reserve { .. }
                        | WalletCommand::Contribute { .. },
                }
            );
            let id = retained.local_request_id();
            if financial && state.join(format!("{id}.delivery.lock")).exists() {
                deliveries.push(id.to_owned());
            }
        }
        assert_eq!(deliveries, [original]);
        json!({
            "retained_financial_delivery_locks": deliveries.len(),
            "retained_proof_dispatch_records": 1,
            "verifier_financial_dispatch_counts": [0, 0],
        })
    });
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
    assert_eq!(stored.fixed_request.is_some(), s04.is_some());
    let before: OrdinaryBalances = load("sender-before.json");
    let selected_tip = s07.then(|| {
        let path = Path::new(manifest["pin"]["path"].as_str().unwrap());
        assert_eq!(hex::encode(sha(path)), manifest["pin"]["sha256"]);
        let pin: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        (
            pin["header_height"].as_u64().unwrap(),
            cec_api::id(pin["header_hash"].as_str().unwrap()).unwrap(),
        )
    });
    let signed = signed_accounting(env, &stored, &before, leg.payment.amount, quote.fee, selected_tip);
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    drop(route);
    drop(client);
    assert!(sender.wallet.close().unwrap().is_none());

    eprintln!("Guarded sender accounting and independent signed replay verified");
    let commitments: Vec<_> = stored
        .outputs
        .iter()
        .map(|output| output.commitment)
        .collect();
    let issuer_enrollment = recipient;
    let recipient = include_recipient.then(|| {
        let settlement = RecipientSettlement {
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
        };
        match selection {
            GuiSelection::S02 => recipient_evidence(env, &manifest, settlement),
            GuiSelection::S03 | GuiSelection::S04 | GuiSelection::S07 => s03_recipient_evidence(
                env,
                &manifest,
                settlement,
                s04.as_ref().map(|input| input.creations),
            ),
            GuiSelection::S05 => unreachable!("S05 uses batch accounting"),
        }
    });
    let fixed_request = s04.map(|input| {
        let payer = payer_contact.unwrap();
        let recipient = recipient.as_ref().unwrap();
        let commitment = cec_api::id(recipient["matched_commitment"].as_str().unwrap()).unwrap();
        let correlation = s04_correlation(env, &manifest, input.creations, commitment);
        assert_eq!(correlation.candidate, stored.candidate);
        assert_eq!(
            correlation.accepted_height,
            stored.fees.collected.as_ref().unwrap().checkpoint.height
        );
        assert_eq!(correlation.output_index, 0);
        assert_eq!(recipient["output_index"], correlation.output_index);
        assert_eq!(recipient["position"], correlation.position);
        assert!(stored.fixed_request.as_ref() == Some(&correlation.issued));
        let managed: OrdinaryBalances =
            serde_json::from_value(recipient["ordinary_balances"].clone()).unwrap();
        assert_eq!(correlation.balances.cut, managed.cut);
        assert_eq!(correlation.balances.wallet_id, managed.wallet_id);
        assert_eq!(correlation.balances.assets, managed.assets);
        assert_eq!(correlation.balances.coverage, managed.coverage);
        assert_eq!(
            quote.request_id.as_deref(),
            Some(hex::encode(correlation.issued.request_id).as_str())
        );
        assert_eq!(quote.memo.len(), correlation.issued.memo_bytes);
        assert_eq!(
            <Id>::from(Sha256::digest(quote.memo.as_bytes())),
            correlation.issued.memo_sha256
        );
        let share = verify_issuer_share(env, &issuer_enrollment, &correlation, payer, input.share);
        json!({
            "creation_commands": input.creations.map(hex::encode),
            "correlation": correlation,
            "share": share,
            "payer_contact_root": hex::encode(payer.contact_exchange_bytes()),
        })
    });
    let after_counts = (include_recipient || matches!(selection, GuiSelection::S07))
        .then(|| monetary_counts(&env.genesis));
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
    let mut result = json!({
        "schema": match selection {
            GuiSelection::S02 => "cec-wallet-gui-s02-accounting-v1",
            GuiSelection::S03 => "cec-wallet-gui-s03-accounting-v1",
            GuiSelection::S04 => "cec-wallet-gui-s04-accounting-v1",
            GuiSelection::S05 => unreachable!("S05 uses batch accounting"),
            GuiSelection::S07 => "cec-wallet-gui-s07-accounting-v1",
        },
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
    if let Some(facts) = fixed_request {
        result["fixed_request"] = facts;
    }
    if let Some(effects) = sender_effects {
        result["sender_effects"] = effects;
    }
    println!("{result}");
}

fn s04_correlation(
    env: &SetupEnvironment<'_>,
    manifest: &Value,
    creations: [[u8; 16]; 2],
    commitment: Id,
) -> GuiS04RecipientCorrelation {
    check_owner_files(manifest, Role::Recipient.name());
    let recipient = open_retained_role(env, Role::Recipient);
    assert!(!recipient.request.directory.join("actor.sock").exists());
    let result = recipient
        .wallet
        .fixture_gui_s04_recipient_correlation(
            &recipient.session,
            env,
            creations[0],
            creations[1],
            commitment,
        )
        .unwrap();
    assert!(recipient.wallet.close().unwrap().is_none());
    result
}

fn verify_issuer_share(
    env: &SetupEnvironment<'_>,
    enrollment: &Value,
    correlation: &GuiS04RecipientCorrelation,
    payer: ContactPublicKey,
    path: &Path,
) -> Value {
    assert!(path.starts_with(root()));
    let clipboard = fs::read_to_string(path).unwrap();
    assert!(clipboard.len() <= 2 * cec_wallet::native_share::MAX_COMPLETE_BYTES);
    let bytes = hex::decode(&clipboard).unwrap();
    assert_eq!(hex::encode(&bytes), clipboard);
    let issuer =
        ContactPublicKey::parse(cec_api::id(enrollment["contact_root"].as_str().unwrap()).unwrap())
            .unwrap();
    let context = AccountContext::from_setup(env);
    let delivery = Context::new(
        context.network,
        context.configuration,
        context.profile,
        context.genesis,
        Purpose::Delivery,
        1,
        enrollment["delivery_generation"].as_u64().unwrap(),
    )
    .unwrap();
    let expected = ShareExpectations {
        recipient: issuer,
        delivery: &delivery,
        destination: cec_api::id(enrollment["destination"].as_str().unwrap()).unwrap(),
        payer,
    };
    // The protected issuance time permits a readback of the exact historical
    // package even if the offer is no longer current during accounting.
    let checked = verify_complete(&bytes, &expected, correlation.issued.issued_at).unwrap();
    let request = checked.fixed_request().unwrap().request();
    let body = request.body();
    let receiving = checked.receiving();
    assert_eq!(body.request_id, correlation.issued.request_id);
    assert_eq!(body.content_id().unwrap(), correlation.issued.content_id);
    assert_eq!(
        body.requester.contact_exchange_bytes(),
        correlation.issued.issuer
    );
    assert_eq!(body.amount, correlation.issued.amount);
    assert_eq!(
        <Id>::from(Sha256::digest(request.encode().unwrap().as_slice())),
        correlation.issued.signed_sha256
    );
    assert_eq!(hex::encode(receiving.bundle_id()), enrollment["bundle_id"]);
    assert_eq!(
        hex::encode(receiving.policy_commitment()),
        enrollment["policy_commitment"]
    );
    assert_eq!(receiving.generation(), enrollment["policy_generation"]);
    assert_eq!(
        hex::encode(Sha256::digest(
            encode_complete_receiving(receiving.export()).unwrap()
        )),
        enrollment["package_sha256"]
    );
    json!({
        "exact_complete_package_sha256": hex::encode(Sha256::digest(bytes)),
        "exact_signed_request_sha256": hex::encode(correlation.issued.signed_sha256),
        "clipboard_sha256": hex::encode(Sha256::digest(clipboard.as_bytes())),
        "independent_package_verification_at_issued_time": correlation.issued.issued_at,
    })
}

/// Run in a distinct process after the first accounting job has joined. This
/// phase opens only Q custody and keeps its recipient actor stopped.
pub(super) fn s04_recipient_cold(env: &SetupEnvironment<'_>, report: &Path, sha256: &str) {
    let started = Instant::now();
    let manifest = selected_manifest(env, GuiSelection::S04);
    assert!(report.starts_with(root()));
    assert_eq!(hex::encode(sha(report)), sha256);
    let prior: Value = serde_json::from_slice(&fs::read(report).unwrap()).unwrap();
    assert_eq!(prior["schema"], "cec-wallet-gui-s04-accounting-v1");
    assert_ne!(prior["recipient"]["process"], std::process::id());
    assert_eq!(prior["selected_funding_deadline"], manifest["funded_until"]);
    let evidence = &prior["fixed_request"];
    let [issued, other] = evidence["creation_commands"].as_array().unwrap().as_slice() else {
        panic!("expected two retained issuer originals");
    };
    let creations = [
        creation_id(issued.as_str().unwrap()),
        creation_id(other.as_str().unwrap()),
    ];
    let previously_verified: GuiS04RecipientCorrelation =
        serde_json::from_value(evidence["correlation"].clone()).unwrap();
    let result = s04_correlation(env, &manifest, creations, previously_verified.commitment);
    assert!(result == previously_verified);
    println!(
        "{}",
        json!({
            "schema":"cec-wallet-gui-s04-recipient-cold-v1",
            "process":std::process::id(),
            "accounting_report_sha256":sha256,
            "creation_commands":evidence["creation_commands"],
            "correlation":result,
            "same_receipt_and_balance_cut":true,
            "runtime_started":false,
            "elapsed_seconds":started.elapsed().as_secs_f64(),
        })
    );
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
