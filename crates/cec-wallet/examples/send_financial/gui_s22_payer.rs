//! Independent initial funding using an exact mandate and the protected native Send path.
use super::*;
use cec_wallet::{
    native_network::{ReceivingDraftEdit, ShareDraftChoice, ShareDraftOutcome},
    native_share::{VerifiedShareProposal, verify_complete_receiving_successor},
    pndr_api::Command as ContactCommand,
    pndr_owner_runtime::s22_funding::{
        BODY_FILE, InitialFunding, PAYER_ACTION_SECONDS, PayerOriginal, SCHEMA, SIGNATURE_FILE,
        validate_s25_selection_qualification, validate_selection_qualification,
    },
    runtime_client::OriginalCommandRoute,
};

const ORIGINAL_SHARE: &str = "exchange/receiving-share.bin";
const RENEWED_SHARE: &str = "exchange/renewed-receiving-share.bin";
const STAGED: &str = "s22-initial-funding-mandate.json";
const S23_PREFLIGHT: &str = "s23-payer-preflight.json";
const S23_PREFLIGHT_JOIN: &str = "s23-payer-preflight-join.json";
const RENEWED_REVIEW: &str = "peer-renewed-review.json";
const RENEWED_APPROVAL: &str = "s22-payer-renewed-approval.json";
const RENEWED_AUTHORITY: &str = "s22-payer-renewed-authority.json";
const RENEWED_RELEASE: &str = "peer-renewed-released.json";
const RENEWED_RELEASE_SCHEMA: &str = "cec-wallet-gui-s22-payer-released-v1";

struct OriginalTrust {
    root: ContactPublicKey,
    destination: Id,
    original: Vec<u8>,
}

fn digest(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}

fn file_id(path: &str) -> String {
    hex::encode(sha(&root().join(path)))
}

fn read(path: &str) -> Vec<u8> {
    fs::read(root().join(path)).unwrap()
}

fn selected_until() -> (u64, u64, u64) {
    let (origin, q_until) = original_action_interval();
    if fixture() == Fixture::InstalledWallet {
        let p_until = payer_until();
        assert!(q_until < p_until);
        return (origin, q_until, p_until);
    }
    let selection: Value = load("selection.json");
    let mode = &selection["qualification"];
    if fixture() == Fixture::GuiS25 {
        let profile = validate_s25_selection_qualification(mode).unwrap();
        assert!(Some(&profile) == GUI_S25_INITIAL_ACTION_PROFILE.get());
        assert_eq!(q_until - origin, profile.seconds());
    } else {
        validate_selection_qualification(mode).unwrap();
    }
    (origin, q_until, origin.checked_add(PAYER_ACTION_SECONDS).unwrap())
}

fn s23() -> bool {
    let selection: Value = load("selection.json");
    selection["qualification"]["schema"] == S23_SELECTION
}

fn original_trust() -> OriginalTrust {
    let admission = read("w/q/setup-admission");
    assert_eq!(admission.len(), 160);
    assert_eq!(
        admission[..32],
        sha(&root().join("public-retained/installation.json"))
    );
    OriginalTrust {
        root: ContactPublicKey::parse(admission[96..128].try_into().unwrap()).unwrap(),
        destination: admission[32..64].try_into().unwrap(),
        original: if fixture() == Fixture::InstalledWallet {
            cec_swap_core::private_io::read_private(&root().join(ORIGINAL_SHARE), 32768).unwrap()
        } else {
            read(ORIGINAL_SHARE)
        },
    }
}

fn authenticate_installed_recipient(
    env: &SetupEnvironment<'_>, trust: &OriginalTrust, share: &str, until: u64,
) -> Id {
    assert_eq!(fixture(), Fixture::InstalledWallet);
    assert_eq!(sha(&root().join("selection.json")), *INSTALLED_PEER_SELECTION.get().unwrap());
    assert_eq!(hex::encode(digest(&trust.original)), share);
    assert!(cec_swap_core::private_io::read_private(&root().join(ORIGINAL_SHARE), 32768)
        .is_ok_and(|current| current == trust.original), "the copied receiving package changed");
    let installation = sha(&root().join("public-retained/installation.json"));
    cec_wallet::s03_financial_fixture::fixture_verify_installed_receiver(
        env,
        installation,
        trust.destination,
        trust.root.contact_exchange_bytes(),
        until,
    ).unwrap();
    installation
}

fn require_new_installed_funding() {
    let selection: Value = load("selection.json");
    assert_eq!(selection["funding_authorized"], true);
    assert!(!root().join("peer-incoming-original.json").exists(), "reconcile the retained payer original");
}

fn payer_original(owner: &Owner, authorization: &Value, payer_until: u64) -> PayerOriginal {
    let original = owner
        .wallet
        .fixture_s22_payer_original(&owner.session, owner.binding.context, now())
        .unwrap();
    assert_eq!(
        authorization_owner("p", authorization),
        hex::encode(original.owner)
    );
    assert_eq!(original.valid_until, payer_until);
    original
}

pub(super) fn protect_peer(env: &SetupEnvironment<'_>, workers: &Workers, authorization: &Value) {
    let (_, q_until, p_until) = selected_until();
    assert!(now() < q_until && q_until < p_until);
    super::protect_peer_until(env, workers, authorization, p_until);
}

fn stage_draft(
    owner: &mut Owner,
    proposal: &VerifiedShareProposal,
    amount: u64,
) -> (Id, Id, String) {
    let draft = random();
    let revision = random();
    let intake = owner
        .network
        .begin_share_intake(&owner.wallet, &owner.session, &owner.account)
        .unwrap();
    // The exact complete envelope passes through ordinary verified draft intake.
    let prepared = owner
        .network
        .prepare_receiving_draft_edit(
            &owner.account,
            proposal,
            ReceivingDraftEdit {
                id: draft,
                parent: None,
                revision,
                asset: NATIVE,
                amount,
                memo: String::new(),
                private_note: String::new(),
            },
        )
        .unwrap();
    owner
        .network
        .edit_receiving_draft(
            &intake,
            &owner.wallet,
            &owner.session,
            &owner.account,
            proposal,
            prepared,
            || Ok(()),
        )
        .unwrap();
    let original = owner
        .network
        .working_draft_payment_original_id(&owner.network.token().unwrap(), &owner.account)
        .unwrap()
        .unwrap();
    (draft, revision, original)
}

pub(super) fn stage_initial_funding(env: &SetupEnvironment<'_>, authorization: &Value) {
    stage_initial(env, authorization, None);
}

pub(super) fn stage_installed_funding(env: &SetupEnvironment<'_>, authorization: &Value, share: &str) {
    stage_initial(env, authorization, Some(share));
}

fn stage_initial(env: &SetupEnvironment<'_>, authorization: &Value, installed_share: Option<&str>) {
    let mut owner = open_retained_owner(env);
    if fixture() == Fixture::GuiS25 {
        assert!(!root().join("peer-incoming-original.json").exists());
    }
    let (origin, required_until, payer_until) = selected_until();
    let trust = original_trust();
    if let Some(share) = installed_share {
        require_new_installed_funding();
        authenticate_installed_recipient(env, &trust, share, required_until);
        assert!(!root().join(STAGED).exists() && !root().join(BODY_FILE).exists());
        assert!(owner.network.working_draft(&owner.network.token().unwrap(), &owner.account)
            .unwrap().is_none(), "retain the existing unapproved payer draft");
    }
    let proposal = verify_complete_receiving(
        &trust.original,
        trust.root,
        &payment_input_context(&owner),
        trust.destination,
        now(),
    )
    .unwrap();
    let q = proposal.receiving();
    assert_eq!(q.generation(), 1);
    assert_eq!(q.delivery_generation(), 1);
    assert_eq!(q.valid_until(), required_until);
    let (draft, revision, original) = stage_draft(&mut owner, &proposal, INCOMING);
    let mandate = initial_funding_mandate(
        &owner, authorization, &trust, q, &original, (origin, required_until, payer_until),
    );
    save_initial_funding(&mandate, Some((draft, revision)), None);
    owner.wallet.close().unwrap();
}

fn initial_funding_mandate(
    owner: &Owner,
    authorization: &Value,
    trust: &OriginalTrust,
    q: &ReceivingPackage,
    original: &str,
    (origin, required_until, payer_until): (u64, u64, u64),
) -> InitialFunding {
    let p = payer_original(owner, authorization, payer_until);
    let selected = owner.binding.context;
    InitialFunding {
        schema: SCHEMA.into(),
        selection: sha(&root().join("selection.json")),
        installation: sha(&root().join("public-retained/installation.json")),
        p_owner: p.owner,
        p_original: p.original,
        q_destination: q.destination(),
        q_root: q.root(),
        q_package: digest(&trust.original),
        q_signed: digest(q.signed_bundle()),
        q_bundle: q.bundle_id(),
        q_policy: q.policy_commitment(),
        p_change_signed: p.change_signed,
        p_change_bundle: p.change_bundle,
        p_change_policy: p.change_policy,
        context: [
            selected.network,
            selected.configuration,
            selected.profile,
            selected.genesis,
        ],
        original: hex::decode(original).unwrap().try_into().unwrap(),
        origin,
        required_until,
        payer_until,
        principal: INCOMING,
        fee: FEE,
    }
}

fn save_initial_funding(mandate: &InitialFunding, draft: Option<(Id, Id)>, retained: Option<Value>) {
    let body = mandate.encode().unwrap();
    put(&root().join(BODY_FILE), &body);
    let mut stage = json!({
        "schema": "cec-wallet-gui-s22-staged-funding-v1",
        "draft": draft.map(|(draft, _)| hex::encode(draft)),
        "revision": draft.map(|(_, revision)| hex::encode(revision)),
        "body_sha256": hex::encode(digest(&body)),
        "mandate": mandate,
    });
    if let Some(retained) = retained {
        stage["retained"] = retained;
    }
    save(STAGED, &stage);
}

fn stopped_s25_original(
    owner: &Owner,
    env: &SetupEnvironment<'_>,
    mandate: &InitialFunding,
) -> Value {
    use cec_wallet::s03_financial_fixture::S03GuardedIntentState;

    assert_eq!(fixture(), Fixture::GuiS25);
    assert!(owner.wallet.runtime_is_finished());
    let retained: Value = load("peer-incoming-original.json");
    let original = hex::encode(mandate.original);
    let request_sha256 = retained["request_sha256"].as_str().unwrap();
    assert_eq!(retained["original"], original);
    assert_eq!(retained["recipient_package_sha256"], hex::encode(mandate.q_package));
    let actor = owner.request.directory.join("actor.sock");
    assert!(!actor.exists());
    let client = Arc::new(
        owner.wallet.runtime_client(
            &owner.session, &actor, &owner.request.directory.join("runtime-client"),
        ).unwrap(),
    );
    let route = owner.network.open_original_with_client(
        &owner.wallet, &owner.session, &owner.account, &client, &original,
    ).unwrap();
    assert_eq!(route.request_sha256_hex(), request_sha256);
    let command = route.load_original().unwrap();
    let TypedRuntimeCommand::ContactPayment {
        operation: ContactCommand::Confirm { command_id, quote },
    } = command.command() else {
        panic!("expected the retained ordinary payer confirmation");
    };
    let [leg] = quote.legs.as_slice() else { panic!("expected one funding recipient") };
    assert_eq!(command_id, &original);
    assert_eq!(leg.payment.root_hex, hex::encode(mandate.q_root));
    assert_eq!(leg.payment.asset_hex, hex::encode(NATIVE));
    assert_eq!(leg.payment.amount, mandate.principal);
    assert_eq!(leg.bundle_id_hex, hex::encode(mandate.q_bundle));
    assert_eq!(leg.policy_commitment_hex, hex::encode(mandate.q_policy));
    assert_eq!(quote.sender_bundle_id_hex, hex::encode(mandate.p_change_bundle));
    assert_eq!(quote.sender_policy_commitment_hex, hex::encode(mandate.p_change_policy));
    assert_eq!(quote.fee, mandate.fee);
    assert!(quote.memo.is_empty() && quote.request_id.is_none() && quote.valid_until <= mandate.required_until);
    let receipt = route.recorded_response_with_client(&client).unwrap().unwrap();
    assert!(matches!(receipt.status, ResponseStatus::Accepted));
    assert!(serde_json::to_vec(&receipt).unwrap() == read("peer-incoming-receipt.json"));
    let disposition = owner.wallet.fixture_guarded_original_disposition(
        &owner.session, Fixture::GuiS25, Role::Payer, mandate.original,
    ).unwrap();
    let op = disposition.retained.unwrap();
    let guarded = disposition.installed_preproof.unwrap();
    assert!(disposition.workflow_present
        && op.send_request_present
        && matches!(op.intent, S03GuardedIntentState::Prepared)
        && !op.proof_dispatched && !op.outbox_present
        && !op.receipt_present && !op.potential_external_exposure);
    assert_eq!(hex::encode(guarded.request_sha256), request_sha256);
    assert_eq!(guarded.reserved_inputs, 1);
    assert_eq!(disposition.installed_owner_reserved_inputs, Some(1));
    let passive = owner.wallet.fixture_gui_s02_retained_observation(
        &owner.session, env, &original, request_sha256,
    ).unwrap().unwrap();
    assert!(!passive.proof_dispatched && !passive.submitted
        && passive.inclusion.is_none() && passive.activity.transaction_id_hex.is_none());
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    json!({
        "original": original, "request_sha256": request_sha256,
        "accepted_receipt_sha256": file_id("peer-incoming-receipt.json"),
        "reserved_inputs": guarded.reserved_inputs, "retained_public_height": disposition.retained_public_height,
        "proof_dispatched": false, "outbox_present": false, "receipt_present": false,
        "potential_external_exposure": false,
    })
}

/// Read one stopped installed payer's pending original through protected native
/// custody. The historical review's time authenticates its copied contact;
/// this command checks data and never supplies a live actor or current grant.
pub(super) fn audit_installed_pending(
    env: &SetupEnvironment<'_>, authorization: &Value, original: &str, request: &str,
) {
    use cec_wallet::{runtime_client::OriginalDeliveryEvidence, s03_financial_fixture::S03GuardedIntentState};

    let id: [u8; 16] = hex::decode(original).unwrap().try_into().unwrap();
    assert!(id != [0; 16] && hex::encode(id) == original);
    assert_eq!(hex::encode(cec_api::id(request).unwrap()), request);
    let prior: Value = load("peer-incoming-original.json");
    let approval: Value = load("installed-peer-approval-request.json");
    let review: Value = load("peer-incoming-review.json");
    assert_eq!(prior["original"], original);
    assert_eq!(prior["request_sha256"], request);
    assert_eq!(approval["original"], original);
    assert_eq!(approval["selection_sha256"], file_id("selection.json"));
    assert_eq!(approval["native_review_sha256"], file_id("peer-incoming-review.json"));
    assert_eq!(approval["recipient_package_sha256"], prior["recipient_package_sha256"]);
    assert_eq!(review["command_id"], original);
    let share = prior["recipient_package_sha256"].as_str().unwrap();
    let (origin, until) = original_action_interval();
    let planned = review["planned_at"].as_u64().unwrap();
    assert!(origin <= planned && planned < until);
    let trust = original_trust();
    let installation = authenticate_installed_recipient(env, &trust, share, until);
    let mut owner = open_retained_owner(env);
    assert!(owner.wallet.runtime_is_finished());
    let proposal = verify_complete_receiving(
        &trust.original, trust.root, &payment_input_context(&owner), trust.destination, planned,
    ).unwrap();
    let recipient = proposal.receiving();
    let p = owner.wallet.fixture_s22_payer_original(&owner.session, owner.binding.context, planned)
        .unwrap();
    assert_eq!(authorization_owner("p", authorization), hex::encode(p.owner));
    assert_eq!(p.valid_until, payer_until());
    assert_eq!(recipient.valid_until(), until);
    let actor = owner.request.directory.join("actor.sock");
    let state = owner.request.directory.join("runtime-client");
    assert!(!actor.exists());
    assert!(fs::symlink_metadata(state.join("context.json")).unwrap().is_file());
    let client = Arc::new(owner.wallet.runtime_client(&owner.session, &actor, &state).unwrap());
    let route = owner.network.open_original_with_client(
        &owner.wallet, &owner.session, &owner.account, &client, original,
    ).unwrap();
    assert_eq!(route.request_sha256_hex(), request);
    assert_eq!(route.delivery_evidence().unwrap(), OriginalDeliveryEvidence::AttemptReceipt);
    let command = route.load_original().unwrap();
    let TypedRuntimeCommand::ContactPayment {
        operation: ContactCommand::Confirm { command_id, quote },
    } = command.command() else {
        panic!("expected the exact retained funding confirmation");
    };
    let [leg] = quote.legs.as_slice() else { panic!("expected one funding recipient"); };
    assert_eq!(command_id, original);
    assert_eq!(leg.payment.root_hex, hex::encode(recipient.root()));
    assert_eq!(leg.bundle_id_hex, hex::encode(recipient.bundle_id()));
    assert_eq!(leg.policy_commitment_hex, hex::encode(recipient.policy_commitment()));
    assert_eq!(quote.sender_bundle_id_hex, hex::encode(p.change_bundle));
    assert_eq!(quote.sender_policy_commitment_hex, hex::encode(p.change_policy));
    assert_eq!(leg.payment.asset_hex, hex::encode(NATIVE));
    assert_eq!((leg.payment.amount, quote.fee), (INCOMING, FEE));
    assert!(quote.memo.is_empty() && quote.request_id.is_none() && planned < quote.valid_until && quote.valid_until <= until);
    let receipt = route.recorded_response_with_client(&client).unwrap().unwrap();
    assert!(matches!(receipt.status, ResponseStatus::Accepted));
    assert!(serde_json::to_vec(&receipt).unwrap() == read("peer-incoming-receipt.json"));

    let native = owner.wallet.fixture_guarded_original_disposition(
        &owner.session, Fixture::InstalledWallet, Role::Payer, id,
    ).unwrap();
    let operation = native.retained.unwrap();
    let prepared = native.installed_preproof.unwrap();
    assert_eq!(hex::encode(prepared.request_sha256), request);
    assert_eq!(native.installed_owner_reserved_inputs, Some(prepared.reserved_inputs));
    assert!(native.workflow_present && operation.send_request_present
        && matches!(operation.intent, S03GuardedIntentState::Prepared)
        && !operation.proof_dispatched && !operation.outbox_present
        && !operation.receipt_present && !operation.potential_external_exposure);
    let passive = owner.wallet.fixture_gui_s02_retained_observation(&owner.session, env, original, request)
        .unwrap().unwrap();
    assert!(!passive.proof_dispatched && !passive.submitted && passive.inclusion.is_none()
        && passive.activity.transaction_id_hex.is_none());
    let fees = passive.fees.expect("retained prepared original fee accounting");
    assert_eq!(fees.original_request_sha256_hex, request);
    assert_eq!(fees.approved_fee, FEE);
    assert!(fees.collected.is_none() && fees.released_uncollected.is_none());
    let funding = fees.locked_funding.expect("retained funding input");
    let [input] = funding.inputs.as_slice() else { panic!("expected one retained funding input"); };
    assert_eq!(input.asset_hex, hex::encode(NATIVE));
    assert_eq!(prepared.reserved_inputs, funding.inputs.len());
    let request_path = client.request_file(&command).unwrap();
    let receipt_path = client.receipt_file(&command).unwrap();
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    drop(route);
    drop(client);
    assert!(owner.wallet.close().unwrap().is_none());
    println!("{}", json!({
        "schema": "cec-wallet-installed-pending-owner-audit-v1",
        "selection_sha256": file_id("selection.json"), "installation_sha256": hex::encode(installation),
        "original": original, "request_sha256": request, "recipient_package_sha256": share,
        "native_review_sha256": approval["native_review_sha256"],
        "request_record_sha256": hex::encode(sha(&request_path)),
        "receipt_record_sha256": hex::encode(sha(&receipt_path)),
        "receipt_status": receipt.status, "retained_public_height": native.retained_public_height,
        "principal_atoms": INCOMING, "approved_fee_atoms": FEE, "reserved_inputs": prepared.reserved_inputs,
        "reserved_atoms": input.amount, "intent": operation.intent, "proof_dispatched": operation.proof_dispatched,
        "outbox_present": operation.outbox_present, "retained_candidate_count": 0, "retained_sealed_frame_count": 0,
        "external_exposure_indicated_by_retained_original": operation.potential_external_exposure,
        "reservation_released": false, "auditor_financial_dispatches": 0,
    }));
}

pub(super) fn stage_s25_retained_funding(env: &SetupEnvironment<'_>, authorization: &Value) {
    let mut owner = open_retained_owner(env);
    let terms = selected_until();
    let trust = original_trust();
    let proposal = verify_complete_receiving(
        &trust.original, trust.root, &payment_input_context(&owner), trust.destination, now(),
    ).unwrap();
    let q = proposal.receiving();
    assert_eq!(q.generation(), 1);
    assert_eq!(q.delivery_generation(), 1);
    assert_eq!(q.valid_until(), terms.1);
    let prior: Value = load("peer-incoming-original.json");
    let original = prior["original"].as_str().unwrap();
    let mandate = initial_funding_mandate(&owner, authorization, &trust, q, original, terms);
    let retained = stopped_s25_original(&owner, env, &mandate);
    save_initial_funding(&mandate, None, Some(retained));
    owner.wallet.close().unwrap();
}

fn connect(
    owner: &mut Owner,
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    payer_until: u64,
    action_until: u64,
    initial: bool,
    guard: GuardMode,
) -> Arc<RuntimeClient> {
    let height: u64 = load("peer-anchor.json");
    trust(owner, env, height, guard);
    let mut config = runtime_config_for_role(owner, env, workers, payer_until, None, Role::Payer);
    assert_eq!(config.services.required_until, payer_until);
    if initial {
        config.s22_initial_funding = Some(pin(&root().join(BODY_FILE)));
    }
    let actor = config.socket.clone();
    let state = owner.request.directory.join("runtime-client");
    if !state.exists() {
        mkdir(&state);
    }
    let remaining = action_until
        .checked_sub(now())
        .filter(|value| *value > 0)
        .unwrap();
    owner
        .wallet
        .start(
            &owner.session,
            config,
            Instant::now() + Duration::from_secs(remaining),
        )
        .unwrap();
    Arc::new(
        owner
            .wallet
            .runtime_client(&owner.session, &actor, &state)
            .unwrap(),
    )
}

fn import_receiving(owner: &Owner, client: &RuntimeClient, receiving: &ReceivingPackage) {
    use cec_wallet::pndr_api::Response;
    let root_hex = hex::encode(receiving.root());
    let label = "Installed recipient".to_string();
    let history_b64: Vec<_> = receiving
        .records()
        .iter()
        .map(|row| cec_api::encode(row))
        .collect();
    let preview = client
        .contact_payment(ContactCommand::PreviewContact {
            root_hex: root_hex.clone(),
            label: label.clone(),
            history_b64: history_b64.clone(),
        })
        .unwrap();
    let Response::ContactPreview { review, .. } = preview else {
        panic!("expected owner contact review");
    };
    assert_eq!(review.root_hex, root_hex);
    let acceptance_id_hex = hex::encode(random());
    let retained = client
        .retain(TypedRuntimeCommand::ContactPayment {
            operation: ContactCommand::AcceptContact {
                acceptance_id_hex: acceptance_id_hex.clone(),
                review: review.clone(),
                label,
                history_b64,
            },
        })
        .unwrap();
    let preview = owner
        .wallet
        .preview_command(&owner.session, retained.command())
        .unwrap();
    let grant = owner.wallet.approve(&owner.session, &preview).unwrap();
    let response = client.deliver_once_authorized(&retained, &grant).unwrap();
    assert!(response.error_code.is_none());
    assert!(matches!(
        response.contact_payment, Some(Response::ContactAccepted { acceptance_id_hex: accepted, review: actual }) if accepted == acceptance_id_hex && actual == review
    ));
}

fn balances(
    owner: &Owner,
    client: &Arc<RuntimeClient>,
    env: &SetupEnvironment<'_>,
    atoms: u128,
) -> Value {
    sync(owner, client, env);
    let value = client.ordinary_balances().unwrap();
    assert_eq!(activity_fixture::cec_funding(&value), (atoms, 0, atoms));
    serde_json::to_value(value).unwrap()
}

fn require_installed_actor(owner: &mut Owner, stage: &str) {
    if fixture() != Fixture::InstalledWallet || !owner.wallet.runtime_is_finished() {
        return;
    }
    // Lock joins the already-finished actor and reports any native terminal
    // stage and error class before surrendering the protected owner.
    match owner.wallet.lock() {
        Ok(Some(report)) => eprintln!(
            "INSTALLED_PAYER_ACTOR_STOPPED stage={stage} unfinished_workers={}",
            report.unfinished_workers,
        ),
        Ok(None) => eprintln!("INSTALLED_PAYER_ACTOR_STOPPED stage={stage} join=missing"),
        Err(_) => eprintln!("INSTALLED_PAYER_ACTOR_STOPPED stage={stage} join=refused"),
    }
    panic!("installed payer actor stopped during {stage}; retain the exact original");
}

fn await_release(
    owner: &mut Owner,
    client: &Arc<RuntimeClient>,
    original: &OriginalCommandRoute,
    until: u64,
) -> NativeOutgoingActivity {
    let mut last = None;
    wait("S22 exact payer original release", || {
        require_installed_actor(owner, "release");
        assert!(now() < until);
        let observed = owner
            .network
            .check_original_status(
                &owner.wallet,
                &owner.session,
                &owner.account,
                client,
                original,
            );
        require_installed_actor(owner, "release");
        let view = observed.ok()?;
        assert!(!matches!(
            view.status,
            NativeOutgoingStatus::Refused | NativeOutgoingStatus::RetiredUncollected
        ));
        let phase = if view.submitted || view.status == NativeOutgoingStatus::Confirmed {
            "released"
        } else if view.initial_protection == InitialProtection::Established {
            "protected"
        } else if view.candidate_prepared {
            "candidate_prepared"
        } else if view.proof_dispatched {
            "proof_dispatched"
        } else {
            "intent_retained"
        };
        if last != Some(phase) {
            eprintln!("S22_PAYER_PHASE phase={phase}");
            last = Some(phase);
        }
        (phase == "released").then_some(view)
    })
}

fn await_confirmation(
    owner: &mut Owner,
    client: &Arc<RuntimeClient>,
    env: &SetupEnvironment<'_>,
    original: &OriginalCommandRoute,
    until: u64,
) -> NativeOutgoingActivity {
    wait("S22 exact payer original signed confirmation", || {
        require_installed_actor(owner, "confirmation");
        assert!(now() < until);
        sync(owner, client, env);
        require_installed_actor(owner, "confirmation");
        let observed = owner
            .network
            .observe_original_activity(
                &owner.wallet,
                &owner.session,
                &owner.account,
                client,
                original,
            );
        require_installed_actor(owner, "confirmation");
        let view = observed.unwrap();
        view.can_finish_confirmed_send().then_some(view)
    })
}

struct Pay<'a> {
    proposal: &'a VerifiedShareProposal,
    expected_original: &'a str,
    prefix: &'a str,
    principal: u64,
    effective_until: u64,
    payer_until: u64,
}

fn submit_payment(
    owner: &Owner,
    client: &Arc<RuntimeClient>,
    selected: &Pay<'_>,
    approve: impl FnOnce(&str),
) -> (OriginalCommandRoute, Id, Id) {
    let tokens = owner.network.token().unwrap();
    let draft = owner
        .network
        .working_draft(&tokens, &owner.account)
        .unwrap()
        .unwrap();
    let inputs = [draft.signed_receiving_input(&owner.account).unwrap()];
    assert_eq!(draft.fields.rows[0].input, selected.proposal.bytes());
    import_receiving(owner, client, selected.proposal.receiving());
    let plan = payment_plan(owner, client, draft.id, draft.revision, &inputs);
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
    assert_eq!(review.original_id(), selected.expected_original);
    let review_file = format!("{}-review.json", selected.prefix);
    owner
        .network
        .publish_send_review(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            &mut review,
            &inputs,
            |view| {
                assert_eq!(view.payment.atoms, selected.principal.to_string());
                assert_eq!(view.cec_fee.atoms, FEE.to_string());
                assert_eq!(
                    view.total_cec_funding.atoms,
                    (selected.principal + FEE).to_string()
                );
                assert_eq!(
                    view.recipient_valid_until,
                    selected.proposal.receiving().valid_until()
                );
                assert_eq!(view.sender_valid_until, selected.payer_until);
                assert!(view.planned_at < selected.effective_until);
                assert!(
                    selected.effective_until
                        <= view.recipient_valid_until.min(view.sender_valid_until)
                );
                save(&review_file, view);
            },
        )
        .unwrap();
    approve(&file_id(&review_file));
    assert!(
        now() < selected.effective_until,
        "payer authority expired before actual approval"
    );
    let approved = owner
        .network
        .approve_send(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            review,
            &inputs,
        )
        .unwrap_or_else(|failure| {
            if fixture() == Fixture::InstalledWallet {
                save("peer-incoming-approval-failure.json", &json!({
                    "original": failure.original_id,
                    "retention_may_have_completed": failure.retention_may_have_completed,
                    "request_sha256": failure.retained_original.as_ref()
                        .map(|original| original.request_sha256_hex()),
                }));
            }
            panic!("exact p approval refused; inspect the selected original")
        });
    save(
        &format!("{}-original.json", selected.prefix),
        &json!({
            "original": approved.original().local_request_id(),
            "request_sha256": approved.original().request_sha256_hex(),
            "recipient_package_sha256": hex::encode(digest(selected.proposal.bytes())),
        }),
    );
    let delivered = approved.deliver_once(client);
    let original = delivered.original;
    let receipt = original
        .recorded_response_with_client(client)
        .unwrap()
        .unwrap();
    assert!(matches!(
        receipt.status,
        ResponseStatus::Accepted | ResponseStatus::Unknown
    ));
    save(&format!("{}-receipt.json", selected.prefix), &receipt);
    (original, draft.id, draft.revision)
}

fn payment(
    owner: &mut Owner,
    client: &Arc<RuntimeClient>,
    env: &SetupEnvironment<'_>,
    selected: &Pay<'_>,
    approve: impl FnOnce(&str),
) -> NativeOutgoingActivity {
    let (original, draft, revision) = submit_payment(owner, client, selected, approve);
    await_release(owner, client, &original, selected.effective_until);
    let confirmed = await_confirmation(owner, client, env, &original, selected.effective_until);
    owner
        .network
        .finish_confirmed_receiving_draft(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            &original,
            draft,
            revision,
            random(),
            || Ok(()),
        )
        .unwrap();
    assert_eq!(client.financial_dispatch_counts(), (1, 1));
    confirmed
}

/// Exercise the ordinary native Start with the exact S23 signed mandate.
/// No funding review is prepared and the original is left for the real stale lane.
pub(super) fn preflight_s23_initial_funding(env: &SetupEnvironment<'_>, workers: &Workers) {
    assert!(s23());
    let (_, until, payer_until) = selected_until();
    let mut owner = open_retained_owner(env);
    let client = connect(&mut owner, env, workers, payer_until, until, true, GuardMode::Create);
    let status = client.status_details().unwrap();
    assert!(!status.paused && !status.seed_only_guard && !status.contradiction_guard);
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    drop(client);
    let joined = activity_fixture::lock(
        &mut owner,
        S23_PREFLIGHT_JOIN,
        LifecycleEvent::WindowClosed,
    );
    assert_eq!(joined.proof_jobs_started, 0);
    assert_eq!(joined.network_jobs_started, 0);
    owner.wallet.close().unwrap();
    save(
        S23_PREFLIGHT,
        &json!({
            "schema": "cec-wallet-gui-s23-payer-preflight-v1",
            "selection_sha256": file_id("selection.json"),
            "mandate_sha256": file_id(BODY_FILE),
            "joined_sha256": file_id(S23_PREFLIGHT_JOIN),
            "verified_height": status.verified_height,
            "private_scan_height": status.private_scan_height,
            "financial_dispatches": 0,
        }),
    );
}

pub(super) fn fund_installed(env: &SetupEnvironment<'_>, workers: &Workers, authorization: &Value) {
    fund_initial(env, workers, authorization, None);
}

pub(super) fn fund_operational(
    env: &SetupEnvironment<'_>, workers: &Workers, authorization: &Value, share: &str,
) {
    fund_initial(env, workers, authorization, Some(share));
}

fn fund_initial(
    env: &SetupEnvironment<'_>, workers: &Workers, authorization: &Value, installed_share: Option<&str>,
) {
    let (_, until, payer_until) = selected_until();
    let mut owner = open_retained_owner(env);
    let trust = original_trust();
    let proposal = verify_complete_receiving(
        &trust.original,
        trust.root,
        &payment_input_context(&owner),
        trust.destination,
        now(),
    )
    .unwrap();
    let staged: Value = load(STAGED);
    let body = read(BODY_FILE);
    let mandate = InitialFunding::decode(&body).unwrap();
    assert_eq!(staged["body_sha256"], hex::encode(digest(&body)));
    assert_eq!(mandate.required_until, until);
    let signature = installed_share.map(|share| {
        require_new_installed_funding();
        let installation = authenticate_installed_recipient(env, &trust, share, until);
        assert_eq!(mandate.installation, installation);
        assert_eq!(mandate.selection, *INSTALLED_PEER_SELECTION.get().unwrap());
        assert_eq!(mandate.q_package, digest(&trust.original));
        assert_eq!(mandate.payer_until, payer_until);
        assert_eq!(staged["mandate"], json!(mandate));
        let signature = read(SIGNATURE_FILE);
        assert_eq!(signature.len(), 64);
        digest(&signature)
    });
    if matches!(fixture(), Fixture::GuiS25 | Fixture::InstalledWallet) {
        assert!(!root().join("peer-incoming-original.json").exists());
        assert!(staged["retained"].is_null());
        let draft = owner.network.working_draft(&owner.network.token().unwrap(), &owner.account)
            .unwrap().unwrap();
        assert_eq!(staged["draft"], hex::encode(draft.id));
        assert_eq!(staged["revision"], hex::encode(draft.revision));
    }
    let p = payer_original(&owner, authorization, payer_until);
    let settings = owner
        .wallet
        .fixture_service_settings(&owner.session, fixture(), Role::Payer, workers, payer_until)
        .unwrap();
    let funding = owner
        .wallet
        .fixture_fee_funding(
            &owner.session,
            &owner.request,
            env,
            &settings,
            Instant::now() + Duration::from_secs(180),
        )
        .unwrap();
    let guard = if s23() {
        let preflight: Value = load(S23_PREFLIGHT);
        assert_eq!(preflight["schema"], "cec-wallet-gui-s23-payer-preflight-v1");
        assert_eq!(preflight["selection_sha256"], file_id("selection.json"));
        assert_eq!(preflight["mandate_sha256"], file_id(BODY_FILE));
        assert_eq!(preflight["joined_sha256"], file_id(S23_PREFLIGHT_JOIN));
        assert_eq!(preflight["financial_dispatches"], 0);
        GuardMode::Open
    } else {
        GuardMode::Create
    };
    let client = connect(&mut owner, env, workers, payer_until, until, true, guard);
    let [_, change] = owner
        .wallet
        .fixture_signed_policies(&owner.session, fixture(), Role::Payer)
        .unwrap();
    import_policy(&owner, &client, &change, "Peer change");
    save(
        "peer-before.json",
        &balances(&owner, &client, env, OPENING.into()),
    );
    let selected = Pay {
        proposal: &proposal,
        expected_original: &hex::encode(mandate.original),
        prefix: "peer-incoming",
        principal: INCOMING,
        effective_until: until,
        payer_until,
    };
    let confirmed = payment(&mut owner, &client, env, &selected, |review| {
        if let Some((share, signature)) = installed_share.zip(signature) {
            approve_installed_funding(env, &trust, share, &mandate, digest(&body), signature, review);
        }
        // The normal Start read authenticated the unmodified kit/configuration
        // before accepting both the signed mandate and the exact displayed review.
        save(
            "s22-payer-initial-authority.json",
            &json!({
                "schema": "cec-wallet-gui-s22-payer-initial-authority-v1",
                "saved_payer_original": p,
                "body_sha256": file_id(BODY_FILE),
                "native_review_sha256": review,
                "effective_required_until": until,
            }),
        );
    });
    let remainder = u128::from(OPENING - INCOMING - FEE);
    save(
        "peer-after-funding.json",
        &balances(&owner, &client, env, remainder),
    );
    let signed = signed_funding(env, &confirmed, &funding);
    save("peer-incoming-settlement.json", &signed);
    let peer: Value = load("peer-receiving.json");
    assert_eq!(peer["destination"], authorization_owner("p", authorization));
    if fixture() != Fixture::GuiS25 {
        save(
            "exchange/funded.json",
            &json!({
                "schema": "cec-wallet-gui-s18-funded-v1",
                "candidate": signed["candidate"], "height": signed["height"], "output_index": 0,
                "principal": INCOMING.to_string(), "fee": FEE.to_string(), "installed_initial_atoms": "0",
                "onward_principal": ONWARD.to_string(), "onward_fee": FEE.to_string(),
                "audit_sha256": file_id("peer-incoming-settlement.json"),
                "peer_receiving": peer,
            }),
        );
    }
    drop(client);
    activity_fixture::lock(
        &mut owner,
        "peer-payment-joined.json",
        LifecycleEvent::WindowClosed,
    );
    owner.wallet.close().unwrap();
}

fn approve_installed_funding(
    env: &SetupEnvironment<'_>, trust: &OriginalTrust, share: &str, mandate: &InitialFunding,
    body: Id, signature: Id, review_digest: &str,
) {
    use std::io::Read;

    let review: Value = load("peer-incoming-review.json");
    let original = hex::encode(mandate.original);
    assert_eq!(review["command_id"], original);
    assert_eq!(review["recipient_destination_hex"], hex::encode(mandate.q_destination));
    assert_eq!(review["recipient_root_hex"], hex::encode(mandate.q_root));
    assert_eq!(review["recipient_bundle_hex"], hex::encode(mandate.q_bundle));
    let expires = mandate.required_until
        .min(review["quote_valid_until"].as_u64().unwrap())
        .min(review["plan_valid_until"].as_u64().unwrap());
    let native_review = cec_api::id(review_digest).unwrap();
    let mut approval = Sha256::new();
    approval.update(b"CEC-WALLET-INSTALLED-PEER-APPROVAL\x01");
    approval.update(native_review);
    approval.update(body);
    approval.update(signature);
    approval.update(mandate.required_until.to_be_bytes());
    let approval_digest = hex::encode(approval.finalize());
    save("installed-peer-approval-request.json", &json!({
        "schema": "cec-wallet-installed-peer-approval-request-v1",
        "selection_sha256": hex::encode(mandate.selection),
        "installation_sha256": hex::encode(mandate.installation),
        "mandate_sha256": hex::encode(body),
        "mandate_signature_sha256": hex::encode(signature),
        "original": original,
        "native_review_sha256": review_digest,
        "approval_sha256": approval_digest,
        "recipient_package_sha256": share,
        "principal": mandate.principal,
        "fee": mandate.fee,
        "workflow_valid_until": mandate.required_until,
        "expires": expires,
    }));
    // Operator consent names the review the native owner still holds.
    let mut confirmation = Vec::new();
    std::io::stdin().lock().take(66).read_until(b'\n', &mut confirmation).unwrap();
    if confirmation.last() == Some(&b'\n') {
        confirmation.pop();
    }
    assert!(confirmation == approval_digest.as_bytes(), "payer did not approve the exact review and mandate");
    assert!(now() < expires, "payer review expired");
    assert_eq!(file_id("peer-incoming-review.json"), review_digest);
    assert_eq!(sha(&root().join(BODY_FILE)), body);
    assert_eq!(sha(&root().join(SIGNATURE_FILE)), signature);
    require_new_installed_funding();
    assert_eq!(
        authenticate_installed_recipient(env, trust, share, mandate.required_until),
        mandate.installation,
    );
}

pub(super) fn resume_s25_funding(env: &SetupEnvironment<'_>, workers: &Workers) {
    let continuation_record = "peer-incoming-continuation-intent.json";
    assert!(!root().join(continuation_record).exists());
    assert!(!root().join("peer-incoming-settlement.json").exists());
    let mut owner = open_retained_owner(env);
    let (origin, until, payer_until) = selected_until();
    let staged: Value = load(STAGED);
    let mandate = InitialFunding::decode(&read(BODY_FILE)).unwrap();
    assert_eq!(staged["body_sha256"], file_id(BODY_FILE));
    assert!(staged["draft"].is_null() && staged["revision"].is_null());
    assert_eq!((mandate.origin, mandate.required_until, mandate.payer_until), (origin, until, payer_until));
    let stopped = stopped_s25_original(&owner, env, &mandate);
    assert_eq!(staged["retained"], stopped);
    let funding = owner.wallet.fixture_gui_s25_preproof_funding(&owner.session, env, mandate.original).unwrap();
    let client = connect(&mut owner, env, workers, payer_until, until, true, GuardMode::Open);
    let original = hex::encode(mandate.original);
    let route = owner.network.open_original_with_client(
        &owner.wallet, &owner.session, &owner.account, &client, &original,
    ).unwrap();
    assert_eq!(route.request_sha256_hex(), stopped["request_sha256"].as_str().unwrap());
    let observed = route.query_original().unwrap();
    let Some(cec_wallet::pndr_api::Response::Operation { operation }) = &observed.contact_payment else {
        panic!("expected the same exact current owner original");
    };
    assert!(matches!(observed.status, ResponseStatus::Observed));
    assert_eq!(operation.command_id.as_deref(), Some(original.as_str()));
    assert_eq!(operation.original_request_sha256_hex.as_deref(), Some(route.request_sha256_hex()));
    assert!(operation.transaction_id_hex.is_none());
    let before = client.ordinary_balances().unwrap();
    assert_eq!(activity_fixture::cec_funding(&before), (OPENING.into(), 1000, 70));
    save("peer-before-continuation.json", &before);
    let continuation = client.retain(TypedRuntimeCommand::ContactPayment {
        operation: ContactCommand::Continue { command_id: original.clone() },
    }).unwrap();
    let preview = owner.wallet.preview_command(&owner.session, continuation.command()).unwrap();
    let authorization = owner.wallet.approve(&owner.session, &preview).unwrap();
    save(continuation_record, &json!({
        "original": original, "request_sha256": route.request_sha256_hex(),
        "continue_request_sha256": continuation.request_sha256_hex(),
        "mandate_sha256": file_id(BODY_FILE),
    }));
    let response = client.deliver_once_authorized(&continuation, &authorization).unwrap();
    save("peer-incoming-continuation-receipt.json", &response);
    assert!(matches!(response.status, ResponseStatus::Accepted | ResponseStatus::Observed | ResponseStatus::Unknown));
    await_release(&mut owner, &client, &route, until);
    let confirmed = await_confirmation(&mut owner, &client, env, &route, until);
    let remainder = u128::from(OPENING - INCOMING - FEE);
    save("peer-after-funding.json", &balances(&owner, &client, env, remainder));
    let signed = signed_funding(env, &confirmed, &funding);
    assert_eq!(signed["original"], original);
    assert_eq!(signed["request_sha256"], route.request_sha256_hex());
    assert_eq!(client.financial_dispatch_counts(), (1, 1));
    save("peer-incoming-settlement.json", &signed);
    drop(client);
    activity_fixture::lock(&mut owner, "peer-payment-joined.json", LifecycleEvent::WindowClosed);
    owner.wallet.close().unwrap();
}

fn signed_renewed_at(
    env: &SetupEnvironment<'_>,
    original: &str,
    request_sha256: &str,
    hash: Id,
    height: u64,
    initial_protection: InitialProtection,
) -> Value {
    assert!(initial_protection == InitialProtection::Established);
    let prior: Value = load("peer-incoming-settlement.json");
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
            Instant::now() + Duration::from_secs(180),
        )
        .unwrap();
    let ledger = replay.ledger();
    let tip = replay.tip_evidence().unwrap();
    assert_eq!(ledger.state_hash(), tip.state_hash);
    assert_eq!(tip.height, height);
    let inclusion = cec_wallet::pndr_api::FeeCut {
        height,
        state_hash_hex: hex::encode(tip.state_hash),
        block_hash_hex: Some(hex::encode(tip.block_hash)),
    };
    assert_eq!(ledger.applied().get(&hash).unwrap().0, height);
    let initial_id = cec_api::id(prior["candidate"].as_str().unwrap()).unwrap();
    assert_ne!(initial_id, hash);
    assert_eq!(
        ledger.applied().get(&initial_id).unwrap().0,
        prior["height"].as_u64().unwrap()
    );
    let payment = ledger
        .committed_payments()
        .iter()
        .map(|row| row.payment())
        .find(|payment| *payment.tx_id() == hash)
        .unwrap();
    assert_eq!(payment.fee(), FEE);
    assert_eq!(payment.commitments().len(), 2);
    assert!(!payment.nullifiers().is_empty());
    assert!(
        payment
            .nullifiers()
            .iter()
            .all(|input| ledger.spends().get(input) == Some(&hash))
    );
    let candidate = Candidate::decode(payment.bytes()).unwrap();
    assert_eq!(candidate.identity().unwrap(), hash);
    assert!(matches!(candidate.body.kind, Kind::Transfer) && !candidate.proof.is_empty());
    let staking = ledger.staking().unwrap();
    let funded = staking.funding_record(height).unwrap();
    assert_eq!(funded.fee_atoms, FEE);
    assert_eq!(staking.funded_fee_atoms(), u128::from(2 * FEE));
    assert_eq!(ledger.collected_fees(), 0);
    json!({
        "original": original,
        "request_sha256": request_sha256,
        "candidate": hex::encode(hash),
        "candidate_sha256": hex::encode(digest(payment.bytes())),
        "height": height,
        "output_index": 0,
        "recipient_commitment": hex::encode(payment.commitments()[0]),
        "change_commitment": hex::encode(payment.commitments()[1]),
        "nullifiers": payment.nullifiers().iter().map(hex::encode).collect::<Vec<_>>(),
        "proof_sha256": hex::encode(digest(&candidate.proof)),
        "initial_protection": initial_protection,
        "principal": ONWARD, "fee": FEE, "inclusion": inclusion,
        "signed_successor": successor.height,
        "signed_successor_hash": hex::encode(successor.block_hash),
        "funded_subsidy_atoms": funded.reward_atoms,
    })
}

pub(super) fn pay_renewed(
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    authorization: &Value,
    package_sha256: &str,
    term_sha256: &str,
    term_valid_until: u64,
) {
    use cec_core::{pndr_publication::Capacity, pndr_s28_grant::verify_local_endpoint_files};
    let mut owner = open_retained_owner(env);
    let (_, original_q_until, payer_until) = selected_until();
    assert!(original_q_until <= now() && now() < payer_until);
    let p = payer_original(&owner, authorization, payer_until);
    let initial: Value = load("s22-payer-initial-authority.json");
    assert_eq!(
        initial["saved_payer_original"],
        serde_json::to_value(&p).unwrap()
    );
    let installed = peer_installation();
    let checked_term = installed
        .review_managed_peer_term(&owner.wallet, &owner.session)
        .unwrap();
    let term = checked_term.successor();
    assert_eq!(term_sha256, hex::encode(term.proposal_sha256));
    assert_eq!(term_valid_until, term.valid_until);
    assert!(term.not_before >= original_q_until);
    let capacity = Capacity::DposI5LocalV1.identity();
    let p_provider = verify_local_endpoint_files(&root().join("p/c.sock"), capacity).unwrap();
    let q_provider = verify_local_endpoint_files(&root().join("q/c.sock"), capacity).unwrap();
    assert_eq!(p_provider.origin, q_provider.origin);
    let provider_ceiling = p_provider.max_funded_until.min(q_provider.max_funded_until);
    let trust = original_trust();
    let package = read(RENEWED_SHARE);
    assert_eq!(hex::encode(digest(&package)), package_sha256);
    let delivery = payment_input_context(&owner);
    let proposal = verify_complete_receiving_successor(
        &package,
        &trust.original,
        trust.root,
        &delivery,
        trust.destination,
        now(),
    )
    .unwrap();
    assert!(
        verify_complete_receiving(
            &trust.original,
            trust.root,
            &delivery,
            trust.destination,
            now(),
        )
        .is_err()
    );
    let q = proposal.receiving();
    assert_eq!(q.issued_at(), term.not_before);
    assert_eq!(q.valid_until(), term.valid_until);
    assert!(now() < payer_until && payer_until <= q.valid_until());
    assert!(payer_until < provider_ceiling && q.valid_until() < provider_ceiling);
    assert!(
        verify_complete_receiving_successor(
            &trust.original,
            &trust.original,
            trust.root,
            &delivery,
            trust.destination,
            now(),
        )
        .is_err()
    );
    let client = connect(
        &mut owner, env, workers, payer_until, payer_until, false, GuardMode::Open,
    );
    let opening = u128::from(OPENING - INCOMING - FEE);
    save(
        "peer-before-renewed.json",
        &balances(&owner, &client, env, opening),
    );
    let (_, _, original) = stage_draft(&mut owner, &proposal, ONWARD);
    assert_ne!(
        original,
        load::<Value>("peer-incoming-original.json")["original"]
    );
    let selected = Pay {
        proposal: &proposal,
        expected_original: &original,
        prefix: "peer-renewed",
        principal: ONWARD,
        effective_until: payer_until,
        payer_until,
    };
    let (original, _, _) = submit_payment(&owner, &client, &selected, |review| {
        save(
            RENEWED_AUTHORITY,
            &json!({
                "schema": "cec-wallet-gui-s22-payer-renewed-authority-v1",
                "saved_payer_original": p,
                "original": original,
                "native_review_sha256": review,
                "copied_package_sha256": package_sha256,
                "original_package_sha256": hex::encode(digest(&trust.original)),
                "term_proposal_sha256": term_sha256,
                "recipient_bundle_id": hex::encode(q.bundle_id()),
                "recipient_policy_commitment": hex::encode(q.policy_commitment()),
                "recipient_policy_generation": q.generation(),
                "recipient_valid_until": q.valid_until(),
                "payer_valid_until": payer_until,
                "effective_required_until": payer_until,
                "provider_ceiling": provider_ceiling,
            }),
        );
        let selected_consent = json!({
            "schema": "cec-wallet-gui-s22-payer-renewed-approval-v1",
            "selection_sha256": file_id("selection.json"),
            "original": original,
            "native_review_sha256": review,
            "copied_package_sha256": package_sha256,
            "term_proposal_sha256": term_sha256,
        });
        wait("S22 exact independent payer approval", || {
            assert!(now() < payer_until);
            let path = root().join(RENEWED_APPROVAL);
            if !path.is_file() {
                return None;
            }
            assert_eq!(load::<Value>(RENEWED_APPROVAL), selected_consent);
            Some(())
        });
        assert_eq!(file_id(RENEWED_REVIEW), review);
        assert_eq!(file_id(RENEWED_SHARE), package_sha256);
        assert_eq!(file_id("admission/managed-successor-01.json"), term_sha256);
    });
    // Leave the assigned draft and exact financial original in custody.
    // The independent controller owns signed inclusion and the stopped payer
    // consumes that signed history separately from the live financial actor.
    let released = await_release(&mut owner, &client, &original, payer_until);
    assert!(released.approval_retained && released.proof_dispatched && released.candidate_prepared);
    assert!(released.submitted && released.initial_protection == InitialProtection::Established);
    assert_eq!(released.original_id, original.local_request_id());
    let request_sha256 = hex::encode(released.request_hash);
    assert_eq!(request_sha256, original.request_sha256_hex());
    let candidate = released.transaction_id_hex.as_deref().unwrap();
    assert_eq!(hex::encode(cec_api::id(candidate).unwrap()), candidate);
    assert_eq!(client.financial_dispatch_counts(), (1, 1));
    save(
        RENEWED_RELEASE,
        &json!({
            "schema": RENEWED_RELEASE_SCHEMA,
            "original": released.original_id,
            "request_sha256": request_sha256,
            "recipient_package_sha256": package_sha256,
            "candidate": candidate,
            "principal": ONWARD, "fee": FEE,
            "owner_observed_height": released.observation.as_ref().unwrap().checkpoint.height,
            "owner_submission_receipt_retained": released.submitted,
            "proof_dispatched": released.proof_dispatched,
            "initial_protection": released.initial_protection,
        }),
    );
    drop(original);
    drop(client);
    let report = activity_fixture::lock(
        &mut owner,
        "peer-renewed-payment-joined.json",
        LifecycleEvent::WindowClosed,
    );
    assert_eq!(report.proof_jobs_started, 1);
    owner.wallet.close().unwrap();
}

pub(super) fn read_peer_renewed(env: &SetupEnvironment<'_>, original: &str, request_sha256: &str) {
    let prior: Value = load("peer-renewed-original.json");
    let signed: Value = load("peer-renewed-settlement.json");
    assert_eq!(prior["original"], original);
    assert_eq!(prior["request_sha256"], request_sha256);
    assert_eq!(prior["recipient_package_sha256"], file_id(RENEWED_SHARE));
    let mut owner = open_retained_owner(env);
    assert!(owner.wallet.runtime_is_finished());
    let actor = owner.request.directory.join("actor.sock");
    assert!(!actor.exists());
    let client = Arc::new(
        owner
            .wallet
            .runtime_client(
                &owner.session,
                &actor,
                &owner.request.directory.join("runtime-client"),
            )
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
    let retained = route.load_original().unwrap();
    let TypedRuntimeCommand::ContactPayment {
        operation: ContactCommand::Confirm { command_id, quote },
    } = retained.command()
    else {
        panic!("expected exact retained second p payment");
    };
    assert_eq!(command_id, original);
    let [recipient] = quote.legs.as_slice() else {
        panic!("expected one renewed recipient");
    };
    let authority: Value = load(RENEWED_AUTHORITY);
    assert_eq!(recipient.bundle_id_hex, authority["recipient_bundle_id"]);
    assert_eq!(recipient.bundle_generation, 2);
    assert_eq!(recipient.payment.amount, ONWARD);
    assert_eq!(quote.fee, FEE);
    let observed = owner
        .wallet
        .fixture_gui_s02_retained_observation(&owner.session, env, original, request_sha256)
        .unwrap()
        .unwrap();
    let candidate = observed.activity.transaction_id_hex.as_deref().unwrap();
    assert!(observed.proof_dispatched);
    assert_eq!(signed["candidate"], candidate);
    let first: Value = load("peer-incoming-original.json");
    let exact = owner
        .wallet
        .fixture_guarded_gui_s22_payer_accounting(
            &owner.session,
            env,
            hex::decode(original).unwrap().try_into().unwrap(),
            hex::decode(first["original"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap();
    assert_eq!(hex::encode(exact.candidate), candidate);
    assert_eq!(exact.fees.original_request_sha256_hex, request_sha256);
    assert_eq!(exact.fees.approved_fee, quote.fee);
    assert_eq!(
        exact.fees.collected.as_ref().unwrap().checkpoint.height,
        signed["height"]
    );
    let opening = OPENING - INCOMING - FEE;
    let remainder = u128::from(opening - recipient.payment.amount - quote.fee);
    assert_eq!(
        activity_fixture::cec_funding(&exact.balances),
        (remainder, 0, remainder)
    );
    assert_eq!(
        owner
            .wallet
            .fixture_gui_s02_guarded_reservation_count(&owner.session)
            .unwrap(),
        0
    );
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    save(
        "s22-payer-renewed-stopped-accounting.json",
        &json!({
            "schema": "cec-wallet-gui-s22-payer-renewed-stopped-accounting-v1",
            "original": original, "request_sha256": request_sha256, "candidate": candidate,
            "approved_principal_atoms": recipient.payment.amount, "collected_fee_atoms": quote.fee,
            "opening_atoms": opening, "remainder_atoms": remainder, "reserved_atoms": 0,
            "balance_cut": exact.balances.cut, "auditor_dispatch_counts": [0, 0],
        }),
    );
    save(
        "peer-renewed-stopped-observation.json",
        &json!({
            "original": original, "request_sha256": request_sha256, "candidate": candidate,
            "recipient_package_sha256": prior["recipient_package_sha256"],
            "principal": recipient.payment.amount, "fee": quote.fee,
            "proof_dispatched": observed.proof_dispatched,
            "owner_submission_receipt_retained": observed.submitted,
            "owner_inclusion": observed.inclusion, "owner_observed_height": observed.observation.height,
            "financial_state": observed.activity.financial, "protection": observed.activity.protection,
            "initial_protection": observed.activity.initial_protection,
        }),
    );
    drop(route);
    drop(client);
    owner.wallet.close().unwrap();
}

/// Select the same approved original and exact copied bytes. Historical Run01
/// used the part of the controller which guarded the second namespace.
fn selected_reconciliation(
    original: &str,
    request_sha256: &str,
    current: Option<(u64, &str)>,
) -> (Value, u64, Option<Value>) {
    let prior: Value = load("peer-renewed-original.json");
    assert_eq!(prior["original"], original);
    assert_eq!(prior["request_sha256"], request_sha256);
    if let Some((inclusion, copy_sha256)) = current {
        assert_eq!(hex::encode(cec_api::id(copy_sha256).unwrap()), copy_sha256);
        assert_eq!(file_id(RENEWED_SHARE), copy_sha256);
        assert_eq!(prior["recipient_package_sha256"], copy_sha256);
        let released: Value = load(RENEWED_RELEASE);
        assert_eq!(released["schema"], RENEWED_RELEASE_SCHEMA);
        assert_eq!(released["original"], original);
        assert_eq!(released["request_sha256"], request_sha256);
        assert_eq!(released["recipient_package_sha256"], copy_sha256);
        assert_eq!(released["principal"], ONWARD);
        assert_eq!(released["fee"], FEE);
        assert_eq!(released["owner_submission_receipt_retained"], true);
        assert_eq!(released["proof_dispatched"], true);
        assert_eq!(released["initial_protection"], "established");
        return (prior, inclusion, Some(released));
    }
    let selection: Value = load("selection.json");
    let backing = Path::new(selection["qualification"]["backing"].as_str().unwrap());
    assert_eq!(backing.file_name().unwrap(), "gui-s22-r1-01");
    let copy = "s22-run01-reconcile-02/exchange/renewed-receiving-share.bin";
    assert_eq!(prior["recipient_package_sha256"], file_id(copy));
    (prior, 111, None)
}

/// Join a stopped p owner's exact released candidate to independently signed
/// history. This phase has no live runtime, provider service, approval or dispatch.
pub(super) fn reconcile_released(
    env: &SetupEnvironment<'_>,
    original: &str,
    request_sha256: &str,
    current: Option<(u64, &str)>,
) {
    let (prior, inclusion_height, release) =
        selected_reconciliation(original, request_sha256, current);
    let approved: Value = load(RENEWED_APPROVAL);
    let authority: Value = load(RENEWED_AUTHORITY);
    assert_eq!(approved["original"], original);
    assert_eq!(
        approved["copied_package_sha256"],
        prior["recipient_package_sha256"]
    );
    assert_eq!(approved["native_review_sha256"], file_id(RENEWED_REVIEW));
    assert_eq!(
        approved["term_proposal_sha256"],
        authority["term_proposal_sha256"]
    );

    let mut owner = open_retained_owner(env);
    let actor = owner.request.directory.join("actor.sock");
    assert!(owner.wallet.runtime_is_finished() && !actor.exists());
    let guarded = owner
        .wallet
        .fixture_guarded_original_disposition(
            &owner.session,
            Fixture::GuiS18,
            Role::Payer,
            hex::decode(original).unwrap().try_into().unwrap(),
        )
        .unwrap();
    let retained = guarded.retained.unwrap();
    assert!(
        guarded.workflow_present
            && retained.send_request_present
            && retained.proof_dispatched
            && retained.outbox_present
    );
    let client = Arc::new(
        owner
            .wallet
            .runtime_client(
                &owner.session,
                &actor,
                &owner.request.directory.join("runtime-client"),
            )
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
    let request = route.load_original().unwrap();
    let TypedRuntimeCommand::ContactPayment {
        operation: ContactCommand::Confirm { command_id, quote },
    } = request.command()
    else {
        panic!("expected the exact retained second p Confirm");
    };
    let [leg] = quote.legs.as_slice() else {
        panic!("expected one recipient");
    };
    assert_eq!(command_id, original);
    assert_eq!(leg.bundle_id_hex, authority["recipient_bundle_id"]);
    assert_eq!(leg.bundle_generation, 2);
    assert_eq!(leg.payment.asset_hex, hex::encode(NATIVE));
    assert_eq!((leg.payment.amount, quote.fee), (ONWARD, FEE));
    assert!(quote.request_id.is_none() && quote.memo.is_empty());
    let observed = owner
        .wallet
        .fixture_gui_s02_retained_observation(&owner.session, env, original, request_sha256)
        .unwrap()
        .unwrap();
    assert!(observed.proof_dispatched && observed.submitted);
    assert!(observed.activity.initial_protection == InitialProtection::Established);
    let candidate = observed.activity.transaction_id_hex.as_deref().unwrap();
    if let Some(release) = release {
        assert_eq!(release["candidate"], candidate);
        assert!(observed.observation.height >= release["owner_observed_height"].as_u64().unwrap());
    }
    let signed = signed_renewed_at(
        env,
        original,
        request_sha256,
        cec_api::id(candidate).unwrap(),
        inclusion_height,
        observed.activity.initial_protection,
    );
    if let Some(inclusion) = &observed.inclusion {
        assert_eq!(
            signed["inclusion"],
            serde_json::to_value(inclusion).unwrap()
        );
    }
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    assert!(!root().join("peer-renewed-settlement.json").exists());
    assert!(
        !root()
            .join("peer-renewed-stopped-observation.json")
            .exists()
    );
    save("peer-renewed-settlement.json", &signed);
    save(
        "peer-renewed-stopped-observation.json",
        &json!({
            "original": original, "request_sha256": request_sha256, "candidate": candidate,
            "recipient_package_sha256": prior["recipient_package_sha256"],
            "principal": leg.payment.amount, "fee": quote.fee,
            "proof_dispatched": observed.proof_dispatched,
            "owner_submission_receipt_retained": observed.submitted,
            "owner_inclusion": observed.inclusion, "owner_observed_height": observed.observation.height,
            "financial_state": observed.activity.financial, "protection": observed.activity.protection,
            "initial_protection": observed.activity.initial_protection,
        }),
    );
    drop(route);
    drop(client);
    owner.wallet.close().unwrap();
}

/// Finish only signed local payer bookkeeping for the reconciled original.
pub(super) fn reconcile_payer_history(
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    original: &str,
    request_sha256: &str,
    current: Option<(u64, &str)>,
) {
    let (prior, inclusion_height, release) =
        selected_reconciliation(original, request_sha256, current);
    let successor_height = inclusion_height.checked_add(1).unwrap();
    let signed: Value = load("peer-renewed-settlement.json");
    let stopped: Value = load("peer-renewed-stopped-observation.json");
    for evidence in [&signed, &stopped, &prior] {
        assert_eq!(evidence["original"], original);
        assert_eq!(evidence["request_sha256"], request_sha256);
    }
    assert_eq!(signed["candidate"], stopped["candidate"]);
    if let Some(release) = release {
        assert_eq!(release["candidate"], signed["candidate"]);
    }
    assert_eq!(signed["height"], inclusion_height);
    assert_eq!(signed["signed_successor"], successor_height);
    assert_eq!(signed["fee"], FEE);
    assert_eq!(signed["principal"], ONWARD);
    let (_, _, payer_until) = selected_until();
    let mut owner = open_retained_owner(env);
    let settings = owner
        .wallet
        .fixture_service_settings(&owner.session, fixture(), Role::Payer, workers, payer_until)
        .unwrap();
    let deadline = Instant::now()
        + Duration::from_secs(
            payer_until
                .checked_sub(now())
                .expect("same current payer term"),
        );
    let replay = VerifiedReplay::replay_until(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        successor_height,
        deadline,
    )
    .unwrap();
    assert_eq!(
        hex::encode(replay.native_tip()),
        signed["signed_successor_hash"]
    );
    let original = hex::decode(original).unwrap().try_into().unwrap();
    let candidate = cec_api::id(signed["candidate"].as_str().unwrap()).unwrap();
    owner
        .wallet
        .fixture_reconcile_s22_released_history(
            &owner.session,
            &owner.request,
            env,
            &settings,
            original,
            request_sha256,
            candidate,
            inclusion_height,
            &replay,
            deadline,
        )
        .unwrap();
    let first: Value = load("peer-incoming-original.json");
    let first = hex::decode(first["original"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let exact = owner
        .wallet
        .fixture_guarded_gui_s22_payer_accounting(&owner.session, env, original, first)
        .unwrap();
    assert_eq!(exact.candidate, candidate);
    assert_eq!(exact.fees.original_request_sha256_hex, request_sha256);
    assert_eq!(exact.fees.approved_fee, FEE);
    assert_eq!(
        exact.fees.collected.as_ref().unwrap().checkpoint.height,
        signed["height"]
    );
    let opening = OPENING - INCOMING - FEE;
    let remainder = u128::from(opening - ONWARD - FEE);
    assert_eq!(
        activity_fixture::cec_funding(&exact.balances),
        (remainder, 0, remainder)
    );
    assert_eq!(
        owner
            .wallet
            .fixture_gui_s02_guarded_reservation_count(&owner.session)
            .unwrap(),
        0
    );
    save(
        "s22-payer-renewed-stopped-accounting.json",
        &json!({
            "schema": "cec-wallet-gui-s22-payer-renewed-stopped-accounting-v1",
            "original": hex::encode(original), "request_sha256": request_sha256,
            "candidate": hex::encode(candidate), "approved_principal_atoms": ONWARD,
            "collected_fee_atoms": FEE, "opening_atoms": opening, "remainder_atoms": remainder,
            "reserved_atoms": 0, "balance_cut": exact.balances.cut, "auditor_dispatch_counts": [0, 0],
        }),
    );
    assert!(owner.wallet.close().unwrap().is_none());
}
