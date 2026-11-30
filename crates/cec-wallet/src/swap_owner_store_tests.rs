use super::*;
use cec_nam::proof::NoteTree;
use cec_swap_core::nam_terms::*;
use ed25519_dalek::SigningKey;
const NOW: u64 = 1_700_000_000;
fn terms(native: &SigningKey, external: &SigningKey) -> Terms {
    Terms {
        format: Format::V1,
        protocol: Protocol::WholeSha256Htlc,
        context: NativeContext {
            nam: NamContext {
                bootstrap: [1; 32],
                genesis: [2; 32],
                proof: [3; 32],
                policy: [4; 32],
            },
            network: [5; 32],
            configuration: [6; 32],
            suite: 1,
            profile: [7; 32],
            engine_genesis: [8; 32],
        },
        native_asset: [0; 32],
        native_atoms: 123_456,
        external: External::Bitcoin {
            genesis: [9; 32],
            script_template: [10; 32],
        },
        external_atoms: 100_000,
        external_minimum: 100_000,
        native_identity: native.verifying_key().to_bytes(),
        external_identity: external.verifying_key().to_bytes(),
        beneficiaries: Beneficiaries {
            native_claim: crate::nam_owner_from_seed(&[7; 32]).unwrap(),
            native_refund: crate::nam_owner_from_seed(&[7; 32]).unwrap(),
            external_claim: ExternalDestination::BitcoinScript(vec![0, 20, 13]),
            external_refund: ExternalDestination::BitcoinScript(vec![0, 20, 14]),
        },
        fees: Fees {
            native_funding: NativeFee {
                ceiling: 11,
                payer: Role::NativeContributor,
            },
            native_claim: NativeFee {
                ceiling: 12,
                payer: Role::ExternalContributor,
            },
            native_refund: NativeFee {
                ceiling: 13,
                payer: Role::NativeContributor,
            },
            external_funding: ExternalFee {
                ceiling: 101,
                payer: Role::ExternalContributor,
            },
            external_claim: ExternalFee {
                ceiling: 102,
                payer: Role::NativeContributor,
            },
            external_refund: ExternalFee {
                ceiling: 103,
                payer: Role::ExternalContributor,
            },
            external_withdrawal: ExternalFee {
                ceiling: 0,
                payer: Role::NativeContributor,
            },
        },
        timing: Timing {
            quote_expiry: NOW + 100,
            last_new_exposure: NOW + 200,
            native_refund: NOW + 2000,
            external_refund: NOW + 1000,
            native_clock_lag: 10,
            external_clock_lag: 10,
            clock_uncertainty: 2,
            max_observation_age: 20,
            external_resolution: 30,
            secret_observation: 40,
            native_claim: 50,
            native_recovery: 60,
            external_claim: 70,
            safety_margin: 80,
        },
        hashlock: Sha256::digest([42; 32]).into(),
        nonce: [16; 32],
        execution_policy: [17; 32],
        finality_policy: [18; 32],
        asset_behavior_policy: [19; 32],
    }
}
fn fixture(role: Role) -> TradeData {
    let native = SigningKey::from_bytes(&[31; 32]);
    let external = SigningKey::from_bytes(&[32; 32]);
    let t = terms(&native, &external);
    fixture_terms(role, t)
}
fn fixture_terms(role: Role, t: Terms) -> TradeData {
    let native = SigningKey::from_bytes(&[31; 32]);
    let external = SigningKey::from_bytes(&[32; 32]);
    let ne = ExpectedTerms::new(
        &t,
        Role::NativeContributor,
        native.verifying_key().to_bytes(),
    )
    .unwrap();
    let ee = ExpectedTerms::new(
        &t,
        Role::ExternalContributor,
        external.verifying_key().to_bytes(),
    )
    .unwrap();
    let signed = SignedOffer::create(t.clone(), &native, &ne, NOW)
        .unwrap()
        .countersign(&external, &ee, NOW)
        .unwrap();
    let escrow = EscrowOpening::new(cec_swap_core::nam_intent::native_intent(&t).unwrap()).unwrap();
    TradeData::approved(
        &signed,
        if role == Role::NativeContributor {
            &ne
        } else {
            &ee
        },
        &t.context,
        &escrow,
        crate::nam_owner_from_seed(&[7; 32]).unwrap(),
        NOW,
    )
    .unwrap()
}
fn context(t: &TradeData) -> cec_abci::joint_head::Context {
    cec_abci::joint_head::Context {
        network: t.native.network,
        config: t.native.configuration,
        genesis: t.native.nam.genesis,
        profile: t.native.nam.proof,
    }
}
fn from_engine(mut engine: IndexedStore) -> WalletStore {
    let metadata = decode(engine.metadata().unwrap()).unwrap();
    let generation = engine.generation();
    WalletStore {
        engine,
        metadata,
        committed_metadata: None,
        #[cfg(feature = "pndr-send-candidate")]
        dpos_owner_checked_generation: None,
        committed_generation: generation,
        final_operation_failure: None,
        intent_reservation_failure: None,
    }
}
fn fresh(t: &TradeData) -> (std::path::PathBuf, WalletStore) {
    let path = std::env::temp_dir().join(format!(
        "cec-swap-store-{}-{}",
        std::process::id(),
        hex::encode(t.id)
    ));
    let c = context(t);
    let metadata = Metadata {
        schema: DOMAIN.into(),
        seed: [7; 32],
        network: c.network,
        profile: c.profile,
        binding: Some(BindingData {
            config: c.config,
            genesis: c.genesis,
        }),
        seed_only_guard: false,
        contradiction_guard: false,
        contradiction: None,
        observed_floor: None,
        private_floor: None,
        operation_count: 0,
        receipt_count: 0,
        event_count: 0,
        intent_count: 0,
        public_scan_count: 0,
        active_ordinary: 0,
        admission: Admission {
            ordinary_active: 4096,
        },
        completion: CompletionBudget::default(),
    };
    let store = from_engine(
        IndexedStore::component_create(&path, encode(&metadata).unwrap().to_vec(), [51; 32], c)
            .unwrap(),
    );
    (path, store)
}
/// Structural store fixture only: proof validity, encrypted transport and
/// authenticated inclusion are exercised by the native/runtime boundaries.
fn handoff_fixture(trade: &TradeData) -> (Vec<u8>, cec_ledger::paged_state::PublicPaymentRow) {
    let (approval, _) = trade.restore(&trade.native, trade.owner).unwrap();
    let native = approval.intent();
    let statement = Statement {
        context: native.context.identity(),
        profile: [43; 32],
        native_bindings: native.native_bindings,
        refund_after: native.refund_after,
        intent: native.commitment().unwrap(),
        branch: Branch::Funding,
        root: field({
            let mut b = [0; 32];
            b[0] = 9;
            b
        })
        .unwrap(),
        escrow: field(trade.escrow).unwrap(),
        consumption: field(trade.consumption).unwrap(),
        fee: 0,
        nullifiers: vec![
            field({
                let mut b = [0; 32];
                b[0] = 8;
                b
            })
            .unwrap(),
        ],
        outputs: vec![field(trade.escrow).unwrap()],
        preimage: None,
    };
    let candidate = cec_nam::operation::Candidate {
        body: statement
            .body(
                native.context.clone(),
                cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            )
            .unwrap(),
        proof: vec![1],
        signature: None,
    };
    let tx = candidate.identity().unwrap();
    let mut frame = vec![0; cec_crypto::pndr_escrow::ENVELOPE_LEN];
    frame[..16].copy_from_slice(cec_crypto::pndr_escrow::ENVELOPE_PREFIX);
    frame[16..18].copy_from_slice(&1120u16.to_be_bytes());
    frame[18..22].copy_from_slice(&906u32.to_be_bytes());
    (
        frame,
        cec_ledger::paged_state::PublicPaymentRow {
            height: 5,
            index: 2,
            first_position: 17,
            tx,
            nullifiers: candidate
                .body
                .nullifiers
                .iter()
                .map(|n| n.bytes())
                .collect(),
            output_positions: vec![17],
            payment: candidate.encode().unwrap(),
        },
    )
}
fn handoff_auth(
    store: &mut WalletStore,
    trade: &TradeData,
    tx: Id,
) -> (cec_crypto::pndr_escrow::ParticipantPackage, [u8; 64], Id) {
    use cec_crypto::{
        pndr_contacts::{BUNDLE_BODY_LEN, ContactIssuer},
        pndr_nd1::{Context, Purpose},
    };
    let issuer = ContactIssuer::generate().unwrap();
    let root = issuer.public_key().contact_exchange_bytes();
    let mut body = b"PNDRS08B\x02".to_vec();
    body.extend(1u16.to_be_bytes());
    body.extend(root);
    for id in [
        trade.native.network,
        trade.native.configuration,
        trade.native.nam.proof,
        trade.native.nam.genesis,
    ] {
        body.extend(id);
    }
    body.extend(1u64.to_be_bytes());
    body.extend([0; 32]);
    body.extend(NOW.to_be_bytes());
    body.extend((NOW + 2000).to_be_bytes());
    body.push(4);
    body.extend(trade.owner);
    body.extend(1u64.to_be_bytes());
    body.extend([5; 1216]);
    body.extend(1u64.to_be_bytes());
    body.extend([6; 1216]);
    body.push(0);
    for n in [0x647au16, 1, 3] {
        body.extend(n.to_be_bytes());
    }
    for id in [[7; 32], [8; 32], [9; 32], [10; 32]] {
        body.extend(id);
    }
    body.push(1);
    assert_eq!(body.len(), BUNDLE_BODY_LEN);
    let bundle_sig = issuer.sign_bundle(&body).unwrap();
    body.extend(bundle_sig);
    let data = pndr_contact_store::ContactData {
        root,
        context: [
            trade.native.network,
            trade.native.configuration,
            trade.native.nam.proof,
            trade.native.nam.genesis,
        ]
        .concat(),
        history: vec![body],
        highwater: NOW,
        conflict: None,
    };
    store.pndr_save_contact(&data).unwrap();
    store
        .pndr_workflow_trust(root, "Original funder".into())
        .unwrap();
    let context = Context::new(
        trade.native.network,
        trade.native.configuration,
        trade.native.nam.proof,
        trade.native.nam.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    let delivery_key = cec_crypto::pndr_nd1::key_id(&[5; 1216]).unwrap();
    let recovery_key = cec_crypto::pndr_nd1::key_id(&[6; 1216]).unwrap();
    let mut commitment = Sha256::new();
    commitment.update(b"CEC-NAM-LOCAL-GRANT-v1");
    commitment.update([44; 32]);
    commitment.update(context.encode().as_slice());
    store
        .pndr_write_ring(&[pndr_import::GrantData {
            context: context.encode().to_vec(),
            seed_commitment: commitment.finalize().into(),
            seed: Some([44; 32]),
            recipient: trade.owner,
            delivery_key,
            recovery_key,
        }])
        .unwrap();
    let (_, escrow) = trade.restore(&trade.native, trade.owner).unwrap();
    let package = cec_crypto::pndr_escrow::ParticipantPackage::new(
        tx,
        0,
        cec_nam::private::Association {
            recipient: trade.owner,
            delivery_key,
            recovery_key,
            generation: 1,
            purpose: cec_nam::private::KeyPurpose::Delivery,
        },
        escrow,
    )
    .unwrap();
    let signature = issuer.sign_escrow_package(&package).unwrap();
    (package, signature, root)
}
/// Component tests insert controlled public-position DATA. The genuine-zero
/// case supplies the actual committed dense native row index; production obtains
/// this reference exclusively from authenticated public history scanning.
fn retain_funding_position(
    store: &mut WalletStore,
    row: &cec_ledger::paged_state::PublicPaymentRow,
    global_index: u64,
) {
    let position = PaymentPositionData {
        global_index,
        height: row.height,
        index: row.index,
        first_position: row.first_position,
    };
    if let Some(old) = store.payment_position(&row.tx).unwrap() {
        assert!(old == position);
        return;
    }
    let mut batch = store.batch();
    batch
        .current(current_key(b"public-payment/", &row.tx).unwrap(), &position)
        .unwrap();
    batch.metadata.public_scan_count = batch.metadata.public_scan_count.max(global_index + 1);
    store.commit(batch).unwrap();
}
fn retain_claimant_trade(store: &mut WalletStore, trade: &TradeData) {
    let (frame, funding) = handoff_fixture(trade);
    let (package, signature, root) = handoff_auth(store, trade, funding.tx);
    retain_funding_position(store, &funding, 0);
    store
        .retain_swap_handoff(trade, &frame, &funding, &package, &signature, root)
        .unwrap();
}
fn zero_claim(t: &TradeData, command: Id) -> (IntentData, SwapPlanData) {
    let tree = NoteTree::new(&[field(t.escrow).unwrap()]).unwrap();
    let m = tree.membership(0).unwrap();
    let intent = IntentData {
        id: command,
        snapshot: CursorData {
            height: 1,
            state_hash: [5; 32],
        },
        anchor: tree.root().bytes(),
        inputs: vec![],
        receiver: vec![0; 32],
        sequence: 1,
        witnesses: vec![],
        selection_hash: [6; 32],
    };
    let (approval, _) = t.restore(&t.native, t.owner).unwrap();
    let payout = Opening::new(
        approval.intent().asset,
        approval.intent().principal,
        field(t.owner).unwrap(),
    )
    .unwrap();
    let mut plan = SwapPlanData {
        admission: None,
        schema: "cec-swap-owner-plan-v1".into(),
        trade: t.id,
        branch: 2,
        fee: 0,
        swap_profile: [43; 32],
        statement: String::new(),
        principal_input: None,
        payout: Some(cec_api::encode(&payout.encode().unwrap())),
        principal_change: None,
        fee_change: None,
        escrow_membership: Some(PathData {
            position: m.position,
            siblings: m.siblings.iter().map(|f| f.bytes()).collect(),
        }),
        preimage: Some([42; 32]),
    };
    plan.statement = cec_api::encode(&plan.build_statement(t, &intent).unwrap().encode().unwrap());
    (intent, plan)
}
fn request(
    store: &mut WalletStore,
    intent: &mut IntentData,
    plan: SwapPlanData,
) -> pndr_send_store::SendRequestData {
    let trade = store.swap_trade(&plan.trade).unwrap();
    let handoff = store.swap_handoff(&trade.id).unwrap().unwrap();
    request_with_contact(store, intent, plan, handoff.funder_contact)
}
fn request_with_contact(
    store: &mut WalletStore,
    intent: &mut IntentData,
    plan: SwapPlanData,
    root: Id,
) -> pndr_send_store::SendRequestData {
    use crate::pndr_send_contact::CheckedReceivingPolicy;
    use cec_crypto::pndr_nd1::{Context, Purpose};
    let trade = store.swap_trade(&plan.trade).unwrap();
    let policy = store.pndr_contact(&root).unwrap().unwrap().history[0].clone();
    let context = Context::new(
        trade.native.network,
        trade.native.configuration,
        trade.native.nam.proof,
        trade.native.nam.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    let recipient =
        CheckedReceivingPolicy::verify_inner(&policy, root, &context, NOW, false, false).unwrap();
    let sender_context = Context::new(
        trade.native.network,
        trade.native.configuration,
        trade.native.nam.proof,
        trade.native.nam.genesis,
        Purpose::Delivery,
        2,
        1,
    )
    .unwrap();
    let sender =
        CheckedReceivingPolicy::verify_inner(&policy, root, &sender_context, NOW, false, false)
            .unwrap();
    let (approval, _) = trade.restore(&trade.native, trade.owner).unwrap();
    let recipient = pndr_send_store::RecipientData {
        policy: recipient.signed_bundle().to_vec(),
        context: recipient.context().encode().to_vec(),
        key: recipient.delivery_key().to_vec(),
        recovery_key: recipient.recovery_key().to_vec(),
        until: recipient.valid_until(),
        directory: recipient.directory_root(),
        arrangement: recipient.arrangement_root(),
        receiving_policy: recipient.policy_commitment(),
        recovery_locator: recipient.locator(),
    };
    let r = pndr_send_store::SendRequestData {
        admission: None,
        command: intent.id,
        local_command: [2; 16],
        legs: vec![pndr_send_store::SendLegData {
            asset: approval.intent().asset,
            amount: approval.intent().principal,
            recipient,
        }],
        supply: None,
        contribution: None,
        fee: plan.fee,
        swap: Some(plan),
        reserve_only: false,
        sender_policy: sender.signed_bundle().to_vec(),
        change_context: sender_context.encode().to_vec(),
        sender_key: sender.delivery_key().to_vec(),
        sender_recovery_key: sender.recovery_key().to_vec(),
        changes: vec![],
        memo: vec![],
        checked_at: NOW,
        sender_until: sender.valid_until(),
        sender_directory: sender.directory_root(),
        sender_arrangement: sender.arrangement_root(),
        sender_receiving_policy: sender.policy_commitment(),
        sender_recovery_locator: sender.locator(),
        completion_reserve: 32768,
    };
    intent.receiver = r.intent_commitment().unwrap().to_vec();
    r
}
fn confirm_request(store: &mut WalletStore, r: &pndr_send_store::SendRequestData) {
    use crate::{
        pndr_api::{PaymentLeg, Quote, QuoteLeg, ServiceAllowance},
        pndr_send_contact::CheckedReceivingPolicy,
    };
    use cec_crypto::pndr_nd1::Context;
    let root: Id = r.legs[0].recipient.policy[11..43].try_into().unwrap();
    let recipient = CheckedReceivingPolicy::verify_inner(
        &r.legs[0].recipient.policy,
        root,
        &Context::decode(&r.legs[0].recipient.context).unwrap(),
        r.checked_at,
        false,
        false,
    )
    .unwrap();
    let sender_context = Context::decode(&r.change_context).unwrap();
    let sender_root = r.sender_policy[11..43].try_into().unwrap();
    let sender = CheckedReceivingPolicy::verify_inner(
        &r.sender_policy,
        sender_root,
        &sender_context,
        r.checked_at,
        false,
        false,
    )
    .unwrap();
    let mut quote = Quote {
        admission: None,
        quote_id: String::new(),
        legs: vec![QuoteLeg {
            payment: PaymentLeg {
                root_hex: hex::encode(root),
                asset_hex: hex::encode(r.legs[0].asset),
                amount: r.legs[0].amount,
            },
            bundle_id_hex: hex::encode(recipient.bundle_id()),
            policy_commitment_hex: hex::encode(recipient.policy_commitment()),
            bundle_generation: recipient.generation(),
        }],
        reviewed_changes: None,
        sender_bundle_id_hex: hex::encode(sender.bundle_id()),
        sender_policy_commitment_hex: hex::encode(sender.policy_commitment()),
        sender_bundle_generation: sender.generation(),
        network_hex: hex::encode(sender_context.network()),
        config_hex: hex::encode(sender_context.config()),
        profile_hex: hex::encode(sender_context.profile()),
        genesis_hex: hex::encode(sender_context.genesis()),
        fee: r.fee,
        memo: String::new(),
        request_id: None,
        valid_until: recipient.valid_until().min(sender.valid_until()),
        service_allowance: ServiceAllowance::Covered,
    };
    quote.quote_id = crate::pndr_contact_runtime::digest_quote(&quote).unwrap();
    let plan = r.swap.as_ref().unwrap();
    let approval = crate::swap_owner::SwapApproval {
        admission: None,
        reviewed_inputs: None,
        trade: plan.trade,
        branch: plan.branch,
        fee: plan.fee,
        preimage: plan.preimage,
        delivery: quote,
    };
    store
        .pndr_workflow_confirm_swap(r.local_command, &approval, r.command, None)
        .unwrap();
    store.pndr_check_swap_workflow(r).unwrap();
}
fn install(store: &mut WalletStore, intent: &IntentData, r: &pndr_send_store::SendRequestData) {
    confirm_request(store, r);
    let mut batch = store.batch();
    store
        .reserve_swap_plan(&mut batch, intent, r.swap.as_ref().unwrap())
        .unwrap();
    batch
        .retained(key(b"p/intent/", &intent.id), intent)
        .unwrap();
    batch
        .retained(key(b"p/nam-send-request/", &intent.id), r)
        .unwrap();
    batch.metadata.intent_count = 1;
    store.commit(batch).unwrap();
}

/// Reservation DATA fixture, not an authenticated ledger or proof fixture.
/// Openings, ownership/nullifiers, paths, original approval, signed policies and
/// workflow are checked by the maintained reservation entrypoint. In particular,
/// the CEC principal has surplus, but only a distinct CEC note may pay the fee.
fn funding_reservation(
    fee: u64,
    fee_atoms: u64,
) -> (
    std::path::PathBuf,
    WalletStore,
    TradeData,
    IntentData,
    pndr_send_store::SendRequestData,
    Vec<(Id, WitnessData)>,
) {
    let original = fixture(Role::NativeContributor);
    let (path, mut store) = fresh(&original);
    let approval = original.approval_data();
    store.retain_swap_approval(&approval).unwrap();
    let command = [91; 32];
    let trade = store.funding_swap_trade(command, &approval).unwrap();
    let (_, _, contact) = handoff_auth(&mut store, &trade, [92; 32]);
    let principal = approval
        .restore(&trade.native, trade.owner)
        .unwrap()
        .intent()
        .principal;
    let owner = field(trade.owner).unwrap();
    let notes = [principal + 1000, fee_atoms, 1, 1]
        .map(|amount| Opening::new(NATIVE, amount, owner).unwrap());
    let commitments = notes
        .iter()
        .map(|note| note.commitment().unwrap())
        .collect::<Vec<_>>();
    let tree = NoteTree::new(&commitments).unwrap();
    let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
    let mut inputs = Vec::new();
    let mut batch = store.batch();
    for (position, note) in notes.iter().enumerate() {
        let nullifier = note.nullifier(secret.field()).unwrap().bytes();
        let membership = tree.membership(position as u32).unwrap();
        let row = NamNoteData {
            origin: trade.native.nam.genesis,
            output_index: position as u16,
            nullifier,
            commitment: commitments[position].bytes(),
            opening: note.encode().unwrap().to_vec(),
            internal: false,
            position: position as u64,
        };
        assert!(store.nam_stage_note(&mut batch, &row).unwrap());
        inputs.push((
            nullifier,
            WitnessData {
                position: membership.position,
                siblings: membership.siblings.iter().map(|f| f.bytes()).collect(),
            },
        ));
    }
    store.commit(batch).unwrap();
    let principal_nf = inputs[0].0;
    let mut selected = inputs[..2].to_vec();
    selected.sort_by_key(|(nf, _)| *nf);
    let mut intent = IntentData {
        id: command,
        snapshot: CursorData {
            height: 1,
            state_hash: [93; 32],
        },
        anchor: tree.root().bytes(),
        inputs: selected.iter().map(|(nf, _)| *nf).collect(),
        receiver: vec![0; 32],
        sequence: 1,
        witnesses: selected.into_iter().map(|(_, path)| path).collect(),
        selection_hash: [94; 32],
    };
    let change = |amount| {
        cec_api::encode(
            &Opening::new(NATIVE, amount, owner)
                .unwrap()
                .encode()
                .unwrap(),
        )
    };
    let mut plan = SwapPlanData {
        admission: None,
        schema: "cec-swap-owner-plan-v1".into(),
        trade: trade.id,
        branch: 1,
        fee,
        swap_profile: [43; 32],
        statement: String::new(),
        principal_input: Some(
            intent
                .inputs
                .iter()
                .position(|nf| *nf == principal_nf)
                .unwrap() as u8,
        ),
        payout: None,
        principal_change: Some(change(1000)),
        fee_change: fee_atoms.checked_sub(fee).filter(|n| *n > 0).map(change),
        escrow_membership: None,
        preimage: None,
    };
    plan.statement = cec_api::encode(
        &plan
            .build_statement(&trade, &intent)
            .unwrap()
            .encode()
            .unwrap(),
    );
    let request = request_with_contact(&mut store, &mut intent, plan, contact);
    confirm_request(&mut store, &request);
    (path, store, trade, intent, request, inputs)
}

/// Hash every selected index row and metadata without displaying private DATA.
/// This catches leaked credits/events, requests, dispatches, outboxes, ordinary
/// locks and typed-N associations, rather than checking only the intent count.
fn reservation_snapshot(store: &mut WalletStore) -> (u64, Id) {
    let mut digest = Sha256::new();
    digest.update(store.financial_metadata_bytes().unwrap().as_slice());
    let mut cursor = None;
    loop {
        let page = store
            .engine
            .page(cursor.as_ref(), indexed_store::MAX_PAGE_ROWS)
            .unwrap();
        for (key, value) in page.rows {
            digest.update((key.len() as u64).to_be_bytes());
            digest.update(key);
            digest.update((value.len() as u64).to_be_bytes());
            digest.update(value.as_slice());
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    (store.generation(), digest.finalize().into())
}

#[derive(Clone, Copy)]
enum ReservationRefusal {
    FeeCap,
    IndependentFee,
    Duplicate,
    Oversized,
}

fn assert_reservation_refusal(case: ReservationRefusal) {
    let (fee, fee_atoms) = match case {
        ReservationRefusal::FeeCap => (12, 17), // Original funding cap is 11.
        ReservationRefusal::IndependentFee => (5, 4),
        _ => (5, 17),
    };
    let (path, mut store, trade, mut intent, request, all_inputs) =
        funding_reservation(fee, fee_atoms);
    match case {
        ReservationRefusal::Duplicate => {
            intent.inputs.insert(0, intent.inputs[0]);
            intent.witnesses.insert(0, intent.witnesses[0].clone());
            assert!(intent.inputs.windows(2).all(|w| w[0] <= w[1]));
        }
        ReservationRefusal::Oversized => {
            let mut selected = all_inputs.clone();
            selected.sort_by_key(|(nf, _)| *nf);
            intent.inputs = selected.iter().map(|(nf, _)| *nf).collect();
            intent.witnesses = selected.into_iter().map(|(_, path)| path).collect();
            assert!(intent.inputs.len() > cec_nam::note::INPUTS);
        }
        _ => (),
    }
    store.pndr_check_swap_workflow(&request).unwrap();
    assert!(!store.pndr_workflow_proof_dispatched(&intent.id).unwrap());
    let before = reservation_snapshot(&mut store);
    let result = store.pndr_reserve_send(intent.clone(), &request, 32768);
    match case {
        ReservationRefusal::FeeCap | ReservationRefusal::IndependentFee => {
            assert!(matches!(result, Err(WalletError::Request)))
        }
        _ => assert!(matches!(result, Err(WalletError::RecoveryGuarded))),
    }
    assert_eq!(reservation_snapshot(&mut store), before);
    assert!(store.pndr_send_request(&intent.id).unwrap().is_none());
    assert!(store.intent_state(&intent.id).unwrap().is_none());
    assert!(store.pndr_outbox(&intent.id).unwrap().is_none());
    assert!(!store.pndr_workflow_proof_dispatched(&intent.id).unwrap());
    for (nf, _) in &all_inputs {
        assert!(store.lock_data(nf).unwrap().is_none());
    }
    assert!(
        store
            .engine
            .read(current_key(LOCK, &trade.consumption).unwrap().as_bytes())
            .unwrap()
            .is_none()
    );
    drop(store);
    std::fs::remove_dir_all(path).unwrap();

    // Independent fresh control, with its own original approval/opening/history;
    // no failed command or retained monetary history is reset for the control.
    let (path, mut store, trade, intent, request, _) = funding_reservation(5, 17);
    let reserved = store.pndr_reserve_send(intent, &request, 32768).unwrap();
    store
        .check_swap_reservation(&reserved, request.swap.as_ref().unwrap())
        .unwrap();
    for nf in &reserved.inputs {
        assert_eq!(store.lock_data(nf).unwrap().unwrap().original, reserved.id);
    }
    assert!(store.pndr_send_request(&reserved.id).unwrap().is_some());
    assert!(store.pndr_outbox(&reserved.id).unwrap().is_none());
    assert!(!store.pndr_workflow_proof_dispatched(&reserved.id).unwrap());
    assert!(
        store
            .engine
            .read(current_key(LOCK, &trade.consumption).unwrap().as_bytes())
            .unwrap()
            .is_none()
    );
    store.audit_swap_owner().unwrap();
    drop(store);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn swap_reservation_fee_cap_refuses_before_dispatch() {
    assert_reservation_refusal(ReservationRefusal::FeeCap);
}
#[test]
fn swap_reservation_independent_cec_deficit_refuses_before_dispatch() {
    assert_reservation_refusal(ReservationRefusal::IndependentFee);
}
#[test]
fn swap_reservation_duplicate_input_refuses_before_dispatch() {
    assert_reservation_refusal(ReservationRefusal::Duplicate);
}
#[test]
fn swap_reservation_oversized_inputs_refuse_before_dispatch() {
    assert_reservation_refusal(ReservationRefusal::Oversized);
}

#[test]
fn retained_approval_exact_reopen_rejects_foreign_and_missing_dependencies() {
    let trade = fixture(Role::ExternalContributor);
    let (approved, escrow) = trade.restore(&trade.native, trade.owner).unwrap();
    assert!(
        approved
            .check_new_funding(approved.intent(), NOW + 101)
            .is_err()
    );
    assert_eq!(
        escrow.encode_private().unwrap().as_slice(),
        bytes(&trade.opening, 2048).unwrap().as_slice()
    );
    let (path, mut store) = fresh(&trade);
    assert!(store.retain_swap_trade(&trade).is_err());
    store.retain_swap_approval(&trade.approval_data()).unwrap();
    retain_claimant_trade(&mut store, &trade);
    let (mut intent, plan) = zero_claim(&trade, [61; 32]);
    let r = request(&mut store, &mut intent, plan);
    let generation = store.generation();
    assert!(store.pndr_reserve_send(intent.clone(), &r, 32768).is_err());
    assert_eq!(store.generation(), generation);
    install(&mut store, &intent, &r);
    store.audit_swap_owner().unwrap();
    let mut changed = r.clone();
    changed.local_command[0] ^= 1;
    assert!(store.pndr_check_swap_workflow(&changed).is_err());
    let mut changed = r.clone();
    changed.swap.as_mut().unwrap().preimage = Some([55; 32]);
    assert!(store.pndr_check_swap_workflow(&changed).is_err());
    let mut changed = r.clone();
    changed.legs[0].amount += 1;
    assert!(store.pndr_check_swap_workflow(&changed).is_err());
    let mut changed = r.clone();
    changed.swap.as_mut().unwrap().branch = 3;
    assert!(store.pndr_check_swap_workflow(&changed).is_err());
    let mut changed = r.clone();
    changed.fee += 1;
    assert!(store.pndr_check_swap_workflow(&changed).is_err());
    let mut changed = r.clone();
    changed.sender_until += 1;
    assert!(store.pndr_check_swap_workflow(&changed).is_err());

    store.mark_swap_exposed(intent.id).unwrap();
    drop(store);
    let mut store =
        from_engine(IndexedStore::component_reopen(&path, context(&trade), [51; 32]).unwrap());
    store.audit_swap_owner().unwrap();
    assert!(store.swap_exposed(&intent.id).unwrap());
    assert!(store.swap_trade(&trade.id).unwrap() == trade);
    let mut bad = trade.clone();
    bad.expected.clear();
    assert!(bad.restore(&bad.native, bad.owner).is_err());
    let mut bad = trade.clone();
    // Build malformed retained DATA in this test only; the checked signing
    // APIs correctly refuse to encode a corrupted bilateral signature.
    let mut signed = SignedTerms::from_canonical(&bytes(&bad.agreement, 32768).unwrap()).unwrap();
    signed.acceptance[0] ^= 1;
    let payload = serde_json::to_vec(&signed).unwrap();
    let mut raw = b"CEC-NAM-SWAP-AGREEMENT-v1\0".to_vec();
    raw.extend((payload.len() as u32).to_be_bytes());
    raw.extend(payload);
    bad.agreement = cec_api::encode(&raw);
    assert!(bad.restore(&bad.native, bad.owner).is_err());
    let mut bad = trade.clone();
    bad.escrow[0] ^= 1;
    assert!(bad.restore(&bad.native, bad.owner).is_err());
    let mut bad = trade.clone();
    let mut opening = bytes(&bad.opening, 2048).unwrap().to_vec();
    let last = opening.len() - 1;
    opening[last] ^= 1;
    bad.opening = cec_api::encode(&opening);
    assert!(bad.restore(&bad.native, bad.owner).is_err());
    let mut bad = trade.clone();
    bad.identity = [1; 32];
    assert!(bad.restore(&bad.native, bad.owner).is_err());
    let mut bad = trade.clone();
    bad.opening.push('A');
    assert!(bad.restore(&bad.native, bad.owner).is_err());
    let mut bad = trade.clone();
    bad.native.configuration = [8; 32];
    assert!(store.check_swap_trade(&bad).is_err());
    // A recovered archive cannot use the agreement embedded in a trade to
    // replace its missing original independent approval row.
    let mut rows = Vec::new();
    let mut cursor = None;
    loop {
        let page = store.engine.page(cursor.as_ref(), 32).unwrap();
        rows.extend(page.rows.into_iter().map(|(k, raw)| (k, raw.to_vec())));
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    for prefix in [
        APPROVAL.to_vec(),
        CurrentIndexKey::new(b"s25-operation/")
            .unwrap()
            .as_bytes()
            .to_vec(),
    ] {
        let changed = rows
            .iter()
            .filter(|(k, _)| !k.starts_with(&prefix))
            .cloned()
            .collect::<Vec<_>>();
        assert!(changed.len() < rows.len());
        let (missing_path, engine) = indexed_store::tests::workflow_audit_snapshot(
            store.engine.metadata().unwrap().to_vec(),
            [51; 32],
            Sha256::digest(serde_json::to_vec(&context(&trade)).unwrap()).into(),
            changed,
        );
        let mut incomplete = pndr_recovery::retained_projection_store(engine).unwrap();
        assert!(incomplete.audit_swap_owner().is_err());
        drop(incomplete);
        std::fs::remove_dir_all(missing_path).unwrap();
    }
    let mut batch = store.batch();
    batch
        .removed
        .push(current_key(LOCK, &trade.consumption).unwrap());
    store.commit(batch).unwrap();
    assert!(store.audit_swap_owner().is_err());
    drop(store);
    std::fs::remove_dir_all(path).unwrap();
}
#[test]
fn zero_fee_resolution_has_typed_n_lock_and_refuses_competing_resolution() {
    let trade = fixture(Role::ExternalContributor);
    let (path, mut store) = fresh(&trade);
    store.retain_swap_approval(&trade.approval_data()).unwrap();
    retain_claimant_trade(&mut store, &trade);
    let (mut intent, plan) = zero_claim(&trade, [62; 32]);
    assert!(plan.allows_no_inputs());
    assert_eq!(
        plan.candidate_scope(&trade, &[]).unwrap(),
        vec![trade.consumption]
    );
    let r = request(&mut store, &mut intent, plan.clone());
    install(&mut store, &intent, &r);
    let mut competing = intent.clone();
    competing.id = [63; 32];
    let mut batch = store.batch();
    assert!(
        store
            .reserve_swap_plan(&mut batch, &competing, &plan)
            .is_err()
    );
    let mut bad = plan.clone();
    bad.preimage = Some([44; 32]);
    assert!(store.check_swap_plan(&intent, &bad).is_err());
    let mut bad = plan.clone();
    bad.escrow_membership.as_mut().unwrap().position = 1;
    assert!(store.check_swap_plan(&intent, &bad).is_err());
    let mut batch = store.batch();
    batch
        .retained(
            key(EXPOSURE, &[99; 32]),
            &ExposureData {
                admission: None,
                native: None,
                command: [99; 32],
                trade: trade.id,
                preimage_digest: [1; 32],
            },
        )
        .unwrap();
    store.commit(batch).unwrap();
    assert!(store.audit_swap_owner().is_err());
    drop(store);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn funding_command_reuses_original_opening_after_reopen_and_rejects_new_command() {
    let original = fixture(Role::NativeContributor);
    let approval = original.approval_data();
    let (path, mut store) = fresh(&original);
    store.retain_swap_approval(&approval).unwrap();
    let trade = store.funding_swap_trade([71; 32], &approval).unwrap();
    assert!(store.funding_swap_trade([71; 32], &approval).unwrap() == trade);
    store.audit_swap_owner().unwrap();
    drop(store);
    let mut store =
        from_engine(IndexedStore::component_reopen(&path, context(&original), [51; 32]).unwrap());
    assert!(store.funding_swap_trade([71; 32], &approval).unwrap() == trade);
    assert!(store.funding_swap_trade([72; 32], &approval).is_err());
    let mut changed = approval.clone();
    changed.expected.clear();
    assert!(store.funding_swap_trade([71; 32], &changed).is_err());
    store.audit_swap_owner().unwrap();
    let mut batch = store.batch();
    batch
        .retained(
            key(FUNDING, &[73; 32]),
            &FundingData {
                command: [73; 32],
                approval: approval.id,
                trade: [99; 32],
            },
        )
        .unwrap();
    store.commit(batch).unwrap();
    assert!(store.audit_swap_owner().is_err());
    drop(store);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn participant_handoff_is_required_and_retains_exact_funding_locator() {
    let trade = fixture(Role::ExternalContributor);
    let (path, mut store) = fresh(&trade);
    let (frame, mut funding) = handoff_fixture(&trade);
    let (package, signature, root) = handoff_auth(&mut store, &trade, funding.tx);
    assert!(
        store
            .retain_swap_handoff(&trade, &frame, &funding, &package, &signature, root)
            .is_err()
    );
    store.retain_swap_approval(&trade.approval_data()).unwrap();
    assert!(
        store
            .retain_swap_handoff(&trade, &frame, &funding, &package, &signature, root)
            .is_err()
    );
    retain_funding_position(&mut store, &funding, 0);

    let mut wrong = signature;
    wrong[0] ^= 1;
    assert!(
        store
            .retain_swap_handoff(&trade, &frame, &funding, &package, &wrong, root)
            .is_err()
    );
    let mut bad = frame.clone();
    bad[0] ^= 1;
    assert!(
        store
            .retain_swap_handoff(&trade, &bad, &funding, &package, &signature, root)
            .is_err()
    );
    funding.output_positions[0] += 1;
    assert!(
        store
            .retain_swap_handoff(&trade, &frame, &funding, &package, &signature, root)
            .is_err()
    );
    funding.output_positions[0] -= 1;
    assert!(
        store
            .retain_swap_handoff(&trade, &frame, &funding, &package, &signature, root)
            .unwrap()
    );
    assert!(
        !store
            .retain_swap_handoff(&trade, &frame, &funding, &package, &signature, root)
            .unwrap()
    );
    store.audit_swap_owner().unwrap();
    drop(store);
    let mut store =
        from_engine(IndexedStore::component_reopen(&path, context(&trade), [51; 32]).unwrap());
    store.audit_swap_native_context(&trade.native).unwrap();
    let mut foreign = trade.native.clone();
    foreign.engine_genesis[0] ^= 1;
    assert!(store.audit_swap_native_context(&foreign).is_err());
    let mut foreign = trade.native.clone();
    foreign.nam.policy[0] ^= 1;
    assert!(store.audit_swap_native_context(&foreign).is_err());
    assert_eq!(store.swap_trade_ids().unwrap(), vec![trade.id]);
    assert_eq!(store.swap_handoffs().unwrap().len(), 1);
    let retained = store.swap_handoff(&trade.id).unwrap().unwrap();
    assert_eq!(retained.frame_bytes().unwrap().as_slice(), frame.as_slice());
    assert_eq!(retained.funding().unwrap().payment, funding.payment);
    store.audit_swap_owner().unwrap();
    funding.height += 1;
    assert!(
        store
            .retain_swap_handoff(&trade, &frame, &funding, &package, &signature, root)
            .is_err()
    );
    let mut rows = Vec::new();
    let mut cursor = None;
    loop {
        let page = store.engine.page(cursor.as_ref(), 32).unwrap();
        rows.extend(page.rows.into_iter().map(|(k, raw)| (k, raw.to_vec())));
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    for prefix in [
        HANDOFF.to_vec(),
        CurrentIndexKey::new(b"s25-contact/")
            .unwrap()
            .as_bytes()
            .to_vec(),
        CurrentIndexKey::new(b"public-payment/")
            .unwrap()
            .as_bytes()
            .to_vec(),
        CurrentIndexKey::new(b"nam-delivery-ring/")
            .unwrap()
            .as_bytes()
            .to_vec(),
    ] {
        let changed = rows
            .iter()
            .filter(|(k, _)| !k.starts_with(&prefix))
            .cloned()
            .collect::<Vec<_>>();
        assert!(changed.len() < rows.len());
        let (missing_path, engine) = indexed_store::tests::workflow_audit_snapshot(
            store.engine.metadata().unwrap().to_vec(),
            [51; 32],
            Sha256::digest(serde_json::to_vec(&context(&trade)).unwrap()).into(),
            changed,
        );
        let mut incomplete = pndr_recovery::retained_projection_store(engine).unwrap();
        assert!(incomplete.audit_swap_owner().is_err());
        assert!(incomplete.swap_trade(&trade.id).is_err());
        drop(incomplete);
        std::fs::remove_dir_all(missing_path).unwrap();
    }
    drop(store);
    std::fs::remove_dir_all(path).unwrap();
}

#[path = "swap_owner_zero_fee.rs"]
mod zero_fee;

#[test]
fn bitcoin_approval_and_input_reservations_survive_reopen_and_refuse_other_trades() {
    fn approval(nonce: u8, separate: bool) -> ApprovalData {
        let native = SigningKey::from_bytes(&[31; 32]);
        let external = SigningKey::from_bytes(&[32; 32]);
        let mut t = terms(&native, &external);
        t.nonce = [nonce; 32];
        if separate {
            t.hashlock = Sha256::digest([nonce; 32]).into();
            if let External::Bitcoin {
                script_template, ..
            } = &mut t.external
            {
                *script_template = [nonce; 32];
            }
        }
        let ne = ExpectedTerms::new(
            &t,
            Role::NativeContributor,
            native.verifying_key().to_bytes(),
        )
        .unwrap();
        let ee = ExpectedTerms::new(
            &t,
            Role::ExternalContributor,
            external.verifying_key().to_bytes(),
        )
        .unwrap();
        let signed = SignedOffer::create(t.clone(), &native, &ne, NOW)
            .unwrap()
            .countersign(&external, &ee, NOW)
            .unwrap();
        ApprovalData::approved(
            &signed,
            &ne,
            &t.context,
            crate::nam_owner_from_seed(&[7; 32]).unwrap(),
            NOW,
        )
        .unwrap()
    }
    let trade = fixture(Role::NativeContributor);
    let (path, mut store) = fresh(&trade);
    let first = approval(91, false);
    let alias = approval(92, false);
    let separate = approval(93, true);
    let scopes = vec![[61; 32], [62; 32], [63; 32]];
    assert!(
        store
            .retain_bitcoin_approval(&first, [71; 32], scopes.clone())
            .unwrap()
    );
    assert!(
        !store
            .retain_bitcoin_approval(&first, [71; 32], scopes.clone())
            .unwrap()
    );
    // A new nonce cannot create native authority over an existing BTC script,
    // secret or own fee reserve. Refusal leaves no second approval behind.
    assert!(
        store
            .retain_bitcoin_approval(&alias, [71; 32], scopes.clone())
            .is_err()
    );
    assert!(store.swap_approval(&alias.id).is_err());
    assert!(
        store
            .retain_bitcoin_approval(&separate, [72; 32], vec![[64; 32], [65; 32], [63; 32]])
            .is_err()
    );
    let independent = vec![[64; 32], [65; 32], [66; 32]];
    store
        .retain_bitcoin_approval(&separate, [72; 32], independent.clone())
        .unwrap();
    assert!(
        store
            .reserve_bitcoin_inputs(first.id, &[[81; 32], [63; 32]])
            .unwrap()
    );
    assert!(
        !store
            .reserve_bitcoin_inputs(first.id, &[[81; 32], [63; 32]])
            .unwrap()
    );
    assert!(
        store
            .reserve_bitcoin_inputs(separate.id, &[[81; 32]])
            .is_err()
    );
    assert!(
        store
            .reserve_bitcoin_inputs(separate.id, &[[82; 32]])
            .unwrap()
    );
    store.audit_swap_owner().unwrap();
    drop(store);
    let mut reopened =
        from_engine(IndexedStore::component_reopen(&path, context(&trade), [51; 32]).unwrap());
    reopened
        .require_bitcoin_approval(&first, [71; 32], &scopes)
        .unwrap();
    assert!(
        reopened
            .require_bitcoin_approval(&first, [72; 32], &scopes)
            .is_err()
    );
    assert!(
        reopened
            .retain_bitcoin_approval(&alias, [71; 32], scopes)
            .is_err()
    );
    assert!(
        reopened
            .reserve_bitcoin_inputs(separate.id, &[[81; 32]])
            .is_err()
    );
    assert!(
        !reopened
            .reserve_bitcoin_inputs(first.id, &[[81; 32], [63; 32]])
            .unwrap()
    );
    reopened.audit_swap_owner().unwrap();
    drop(reopened);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn external_history_dependency_survives_reopen_and_refuses_missing_both_journals() {
    use std::os::unix::fs::DirBuilderExt;
    let trade = fixture(Role::NativeContributor);
    let (path, mut store) = fresh(&trade);
    store.retain_swap_approval(&trade.approval_data()).unwrap();
    store.retain_swap_trade(&trade).unwrap();
    let owner = path.with_extension("external-owner");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&owner)
        .unwrap();
    let parent = owner.join("swap-external");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&parent)
        .unwrap();
    let row = ExternalHistoryData {
        schema: "cec-swap-external-history-dependency-v1".into(),
        trade: trade.id,
        approval: trade.approval,
        owner: trade.owner,
        role: trade.role,
        selection: [61; 32],
        selection_path: owner.join("swap-external-selection.json"),
        signer_key_path: owner.join("swap-external-key"),
        directory: parent.join(hex::encode(trade.id)),
        keyring: parent.join(format!("{}-keyring", hex::encode(trade.id))),
    };
    assert!(!store.swap_external_history(&row).unwrap());
    // Genuine encrypted filesystem journal; no monetary proof is changed here.
    let journal = cec_swap_core::store::EncryptedJournal::create(
        &row.directory,
        &row.keyring,
        b"original-external-state",
    )
    .unwrap();
    assert!(store.retain_swap_external_history(&row).unwrap());
    assert!(!store.retain_swap_external_history(&row).unwrap());
    store.audit_swap_owner().unwrap();
    drop(journal);
    drop(store);
    let mut store =
        from_engine(IndexedStore::component_reopen(&path, context(&trade), [51; 32]).unwrap());
    assert!(store.swap_external_history(&row).unwrap());
    let (journal, original) =
        cec_swap_core::store::EncryptedJournal::open(&row.directory, &row.keyring).unwrap();
    assert_eq!(original.as_slice(), b"original-external-state");
    drop(journal);
    let mut changed = row.clone();
    changed.selection[0] ^= 1;
    assert!(matches!(
        store.swap_external_history(&changed),
        Err(WalletError::History)
    ));
    let mut changed = row.clone();
    changed.role = Role::ExternalContributor;
    assert!(matches!(
        store.swap_external_history(&changed),
        Err(WalletError::History)
    ));
    std::fs::remove_dir_all(&row.directory).unwrap();
    std::fs::remove_dir_all(&row.keyring).unwrap();
    assert!(matches!(
        store.swap_external_history(&row),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(!row.directory.exists() && !row.keyring.exists());
    drop(store);
    let mut store =
        from_engine(IndexedStore::component_reopen(&path, context(&trade), [51; 32]).unwrap());
    assert!(matches!(
        store.swap_external_history(&row),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(!row.directory.exists() && !row.keyring.exists());
    // Missing external history guards external action; native restoration keeps
    // its original independent audit and does not invent external recovery.
    store.audit_swap_owner().unwrap();
    drop(store);
    std::fs::remove_dir_all(&owner).unwrap();
    std::fs::remove_dir_all(&path).unwrap();
}

#[test]
fn s08_monitor_retains_one_enrollment_and_refuses_authority_or_progress_rollback() {
    use crate::swap_monitor::{Bounds, Mode, MonitorData, Policy};
    let trade = fixture(Role::ExternalContributor);
    let (path, mut store) = fresh(&trade);
    store.retain_swap_approval(&trade.approval_data()).unwrap();
    retain_claimant_trade(&mut store, &trade);
    let (approved, _) = trade.restore(&trade.native, trade.owner).unwrap();
    let signed = SignedTerms::from_canonical(&bytes(&trade.agreement, 32768).unwrap()).unwrap();
    let policy = Policy {
        trade: trade.id,
        approval: trade.approval,
        owner: trade.owner,
        role: trade.role,
        native: trade.native.clone(),
        terms: approved.intent().terms,
        backend: signed.offer.terms.external,
        beneficiary: trade.owner,
        command: [71; 16],
        fee: 1,
        bounds: Bounds {
            start_unix: NOW,
            deadline_unix: NOW + 100,
            max_height: 1000,
            max_ticks: 20,
            poll_seconds: 1,
            max_backoff_seconds: 5,
        },
    };
    let mut row = MonitorData::new(policy, [72; 32]).unwrap();
    assert!(store.retain_swap_monitor(&row).unwrap());
    let generation = store.generation();
    assert!(!store.retain_swap_monitor(&row).unwrap());
    assert_eq!(generation, store.generation());
    let mut crossed = row.clone();
    crossed.policy.command[0] ^= 1;
    crossed.policy_digest = crossed.policy.digest().unwrap();
    assert!(store.retain_swap_monitor(&crossed).is_err());
    let mut expensive = row.clone();
    expensive.policy.fee = approved.intent().claim_fee_cap + 1;
    expensive.policy_digest = expensive.policy.digest().unwrap();
    assert!(store.retain_swap_monitor(&expensive).is_err());
    let original = row.clone();
    row.begin_tick(NOW, 10).unwrap();
    row.issued = true;
    assert!(store.retain_swap_monitor(&row).unwrap());
    assert!(store.retain_swap_monitor(&original).is_err());
    row.set_mode(Mode::Paused).unwrap();
    store.retain_swap_monitor(&row).unwrap();
    drop(store);
    let mut store =
        from_engine(IndexedStore::component_reopen(&path, context(&trade), [51; 32]).unwrap());
    let mut reopened = store.swap_monitor(&trade.id).unwrap().unwrap();
    assert!(reopened.issued && reopened.mode == Mode::Paused);
    reopened.set_mode(Mode::Revoked).unwrap();
    store.retain_swap_monitor(&reopened).unwrap();
    assert!(store.retain_swap_monitor(&row).is_err());
    store.audit_swap_owner().unwrap();
    let enrollment: MonitorData = store.required(&key(MONITOR, &trade.id)).unwrap();
    assert!(enrollment == original);
    // Removing just one side of the enrollment/current join is corruption,
    // never permission to reenroll or erase an issued command.
    let mut incomplete = store.batch();
    incomplete
        .removed
        .push(current_key(MONITOR_STATE, &trade.id).unwrap());
    store.commit(incomplete).unwrap();
    assert!(store.swap_monitor(&trade.id).is_err());
    assert!(store.audit_swap_owner().is_err());
    drop(store);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn s08_relocation_keeps_original_dependency_and_requires_exact_snapshot() {
    use std::os::unix::fs::DirBuilderExt;
    let trade = fixture(Role::NativeContributor);
    let (path, mut store) = fresh(&trade);
    store.retain_swap_approval(&trade.approval_data()).unwrap();
    store.retain_swap_trade(&trade).unwrap();
    let root = path.with_extension("s08-relocation");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    let make = |name: &str, selection: Id, create: bool| {
        let owner = root.join(name);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&owner)
            .unwrap();
        let parent = owner.join("swap-external");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&parent)
            .unwrap();
        let row = ExternalHistoryData {
            schema: "cec-swap-external-history-dependency-v1".into(),
            trade: trade.id,
            approval: trade.approval,
            owner: trade.owner,
            role: trade.role,
            selection,
            selection_path: owner.join("swap-external-selection.json"),
            signer_key_path: owner.join("swap-external-key"),
            directory: parent.join(hex::encode(trade.id)),
            keyring: parent.join(format!("{}-keyring", hex::encode(trade.id))),
        };
        if create {
            let journal = cec_swap_core::store::EncryptedJournal::create(
                &row.directory,
                &row.keyring,
                b"original-component-history",
            )
            .unwrap();
            drop(journal);
        }
        row
    };
    let original = make("original", [81; 32], true);
    let current = make("current", [82; 32], false);
    let (mut original_journal, _) =
        cec_swap_core::store::EncryptedJournal::open(&original.directory, &original.keyring)
            .unwrap();
    let older_head = std::fs::read(original.keyring.join("current-head")).unwrap();
    original_journal
        .append(1, b"later-original-signing-history")
        .unwrap();
    let portable = original_journal.capture_complete().unwrap();
    let external_checkpoint = portable.checkpoint().unwrap();
    drop(original_journal);
    portable
        .restore(&current.directory, &current.keyring)
        .unwrap();
    store.retain_swap_external_history(&original).unwrap();
    // Synthetic native association component; no native FENCE or payment claim.
    let snapshot = NativeRecoveryState {
        schema: "cec-swap-native-recovery-state-v1".into(),
        owner: trade.owner,
        generation: store.generation(),
        native_head: [83; 32],
        observed_floor: None,
        private_floor: None,
        trade: trade.clone(),
        approval: trade.approval_data(),
        handoff: None,
        external: original.clone(),
        monitor_enrollment: None,
        monitor: None,
        monitor_successor_enrollment: None,
        monitor_successor: None,
        public_preimage: None,
        monitor_completion_enrollment: None,
        monitor_completion: None,
        claim_recovery: None,
        claim_recovery_state: None,
        claim_recovery_reissue: None,
        claim_recovery_reissue_state: None,
        claim_recovery_unknown_reissue: None,
        claim_recovery_unknown_reissue_state: None,
        claim_recovery_unit4_reissue: None,
        claim_recovery_unit4_reissue_state: None,
        retained_candidate_completion: None,
        protected_candidate_completion: None,
        protected_readiness_completion: None,
        protected_release_completion: None,
        protected_handover_completion: None,
        operational_completion: None,
        operational_effect_lease: None,
        operational_effect_lease_run3: None,
        operational_effect_lease_run4: None,
        operational_effect_lease_run5: None,
        operational_further_leases: Vec::new(),
        bitcoin_approval: None,
        bitcoin_reservations: vec![],
        funding: vec![],
        commands: vec![],
    };
    let raw = snapshot.canonical_bytes().unwrap();
    let checked = NativeRecoveryState::from_canonical(&raw).unwrap();
    let checkpoint = snapshot.checkpoint_identity().unwrap();
    assert_eq!(checked.checkpoint_identity().unwrap(), checkpoint);
    let receipt = crate::swap_recovery::Receipt {
        preview: crate::swap_recovery::Preview {
            owner: trade.owner,
            trade: trade.id,
            role: trade.role,
            content_digest: [86; 32],
            recipient_commitment: [87; 32],
            journal: external_checkpoint,
            native_checkpoint: checkpoint,
        },
        ciphertext_digest: [88; 32],
    };
    let relocation = ExternalRecoveryData {
        schema: "cec-swap-external-relocation-v1".into(),
        trade: trade.id,
        original: original.clone(),
        current: current.clone(),
        receipt,
        native_checkpoint: checkpoint,
        external_checkpoint,
    };
    let mut crossed = relocation.clone();
    crossed.current.trade[0] ^= 1;
    assert!(store.activate_swap_recovery(&snapshot, &crossed).is_err());
    assert!(
        store
            .activate_swap_recovery(&snapshot, &relocation)
            .unwrap()
    );
    let generation = store.generation();
    assert!(
        !store
            .activate_swap_recovery(&snapshot, &relocation)
            .unwrap()
    );
    assert_eq!(generation, store.generation());
    std::fs::remove_dir_all(&original.directory).unwrap();
    std::fs::remove_dir_all(&original.keyring).unwrap();
    assert!(store.swap_external_history(&original).is_err());
    assert!(store.swap_external_history(&current).unwrap());
    store.audit_swap_owner().unwrap();
    // Normal cryptographic reopening can authenticate a complete older chain;
    // the independently retained native relocation floor must still reject it.
    let floor = store
        .swap_external_recovery(&trade.id)
        .unwrap()
        .unwrap()
        .external_checkpoint;
    let latest_head = std::fs::read(current.keyring.join("current-head")).unwrap();
    let open = || {
        cec_swap_core::store::EncryptedJournal::open(&current.directory, &current.keyring)
            .unwrap()
            .0
    };
    let journal = open();
    journal.require_recovery_checkpoint(&floor).unwrap();
    drop(journal);
    std::fs::remove_file(current.keyring.join("recovery-checkpoint")).unwrap();
    let journal = open();
    assert!(journal.require_recovery_checkpoint(&floor).is_err());
    drop(journal);
    crate::pndr_owner_setup::write_new(&current.keyring.join("recovery-checkpoint"), &floor.digest)
        .unwrap();
    // Retain the latest checkpoint marker while replacing only the chain head.
    std::fs::write(current.keyring.join("current-head"), &older_head).unwrap();
    let journal = open();
    assert!(journal.require_recovery_checkpoint(&floor).is_err());
    drop(journal);
    std::fs::write(current.keyring.join("current-head"), &latest_head).unwrap();
    let journal = open();
    journal.require_recovery_checkpoint(&floor).unwrap();
    drop(journal);
    let retained: ExternalHistoryData = store.required(&key(EXTERNAL_HISTORY, &trade.id)).unwrap();
    assert!(retained == original);
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn s08_c1_successor_keeps_original_budget_reopens_and_refuses_conflict_rollback_missing() {
    use crate::swap_monitor::{
        Bounds, Mode, MonitorData, Policy, RecoveredAuthority, SuccessorGrant,
    };
    let trade = fixture(Role::ExternalContributor);
    let (path, mut store) = fresh(&trade);
    store.retain_swap_approval(&trade.approval_data()).unwrap();
    retain_claimant_trade(&mut store, &trade);
    let (approved, _) = trade.restore(&trade.native, trade.owner).unwrap();
    let signed = SignedTerms::from_canonical(&bytes(&trade.agreement, 32768).unwrap()).unwrap();
    let policy = Policy {
        trade: trade.id,
        approval: trade.approval,
        owner: trade.owner,
        role: trade.role,
        native: trade.native.clone(),
        terms: approved.intent().terms,
        backend: signed.offer.terms.external,
        beneficiary: trade.owner,
        command: [71; 16],
        fee: 1,
        bounds: Bounds {
            start_unix: NOW,
            deadline_unix: NOW + 100,
            max_height: 1000,
            max_ticks: 64,
            poll_seconds: 1,
            max_backoff_seconds: 5,
        },
    };
    let mut original = MonitorData::new(policy, [72; 32]).unwrap();
    store.retain_swap_monitor(&original).unwrap();
    for t in [NOW, NOW + 5, NOW + 10] {
        original.begin_tick(t, 10).unwrap();
        original.complete(crate::swap_monitor::Observation::Waiting);
        store.retain_swap_monitor(&original).unwrap();
    }
    let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) },
        0
    );
    let started = clock.tv_sec as u64 * 1_000_000_000 + clock.tv_nsec as u64;
    let grant = SuccessorGrant {
        original_policy_digest: original.policy_digest,
        original_progress_digest: original.progress_digest().unwrap(),
        native_command: original.native_command,
        escrow: trade.escrow,
        consumption: trade.consumption,
        fee_note: [81; 32],
        fee_nullifier: [82; 32],
        authority: RecoveredAuthority {
            wallet: [83; 32],
            pair: [84; 32],
            generation: 2,
            session: [85; 32],
        },
        supplement: [89; 32],
        boot_id: std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .unwrap()
            .trim()
            .into(),
        started_monotonic_ns: started,
        action_deadline_monotonic_ns: started + 6_600_000_000_000,
        bounds: Bounds {
            start_unix: NOW + 100,
            deadline_unix: NOW + 6700,
            ..original.policy.bounds.clone()
        },
    };
    let mut successor = original.succeed(grant.clone()).unwrap();
    assert_eq!(successor.ticks, 3);
    assert_eq!(successor.policy.bounds.max_ticks, 64);
    assert_eq!(original.action_bounds().deadline_unix, NOW + 100);
    assert_eq!(successor.action_bounds().deadline_unix, NOW + 6700);
    assert!(!original.permits_action(NOW + 100, 10));
    assert!(successor.permits_action(NOW + 100, 10));
    assert!(store.retain_swap_monitor(&successor).unwrap());
    assert!(!store.retain_swap_monitor(&successor).unwrap());
    let mut changed = grant.clone();
    changed.native_command[0] ^= 1;
    assert!(original.succeed(changed).is_err());
    let mut changed = grant.clone();
    changed.original_policy_digest[0] ^= 1;
    assert!(original.succeed(changed).is_err());
    let mut changed = grant.clone();
    changed.bounds.max_ticks += 1;
    assert!(original.succeed(changed).is_err());
    // Recovered authority is the actual plain FENCE epoch tuple. Any other
    // wallet, pair, generation or session conflicts with the retained grant.
    for field in 0..4 {
        let mut changed = grant.clone();
        match field {
            0 => changed.authority.wallet[0] ^= 1,
            1 => changed.authority.pair[0] ^= 1,
            2 => changed.authority.generation += 1,
            _ => changed.authority.session[0] ^= 1,
        }
        assert!(
            store
                .retain_swap_monitor(&original.succeed(changed).unwrap())
                .is_err()
        );
    }
    let mut original_writer = grant.clone();
    original_writer.authority.generation = 1;
    assert!(original.succeed(original_writer).is_err());
    let enrollment = successor.clone();
    successor.begin_tick(NOW + 100, 10).unwrap();
    successor.issued = true;
    store.retain_swap_monitor(&successor).unwrap();
    assert!(store.retain_swap_monitor(&enrollment).is_err());
    assert!(store.retain_swap_monitor(&original).is_err());
    let stored_original = store.swap_monitor_original(&trade.id).unwrap().unwrap();
    assert!(stored_original == original);
    drop(store);
    let mut store =
        from_engine(IndexedStore::component_reopen(&path, context(&trade), [51; 32]).unwrap());
    assert!(store.swap_monitor(&trade.id).unwrap().unwrap() == successor);
    store.audit_swap_owner().unwrap();
    successor.set_mode(Mode::Paused).unwrap();
    store.retain_swap_monitor(&successor).unwrap();
    assert!(!successor.permits_action(NOW + 101, 10));
    successor.set_mode(Mode::Enabled).unwrap();
    assert!(successor.permits_action(NOW + 101, 10));
    assert!(!successor.permits_action(NOW + 6700, 10));
    let mut expired = successor.clone();
    expired.successor.as_mut().unwrap().started_monotonic_ns = 0;
    expired
        .successor
        .as_mut()
        .unwrap()
        .action_deadline_monotonic_ns = 1;
    assert!(!expired.permits_action(NOW + 101, 10));
    successor.set_mode(Mode::Revoked).unwrap();
    store.retain_swap_monitor(&successor).unwrap();
    assert!(store.retain_swap_monitor(&enrollment).is_err());
    let mut incomplete = store.batch();
    incomplete
        .removed
        .push(current_key(MONITOR_SUCCESSOR_STATE, &trade.id).unwrap());
    store.commit(incomplete).unwrap();
    assert!(store.swap_monitor(&trade.id).is_err());
    assert!(store.audit_swap_owner().is_err());
    drop(store);
    std::fs::remove_dir_all(path).unwrap();
}

#[path = "swaps_s08_c2_proof_tests.rs"]
mod swaps_s08_c2_proof_tests;

#[test]
fn s08_c2r_swap_claim_recovery_consumption_keeps_old_rows_and_requires_exact_retained_lineage() {
    use crate::swap_monitor::{
        Bounds, CompletionGrant, MonitorData, Policy, RecoveredAuthority, SuccessorGrant,
    };
    use cec_swap_btc::bitcoin::{self, hashes::Hash as _};
    // Structural DATA in a fresh encrypted store. This exercises persistence,
    // joins and the RAM capability; genuine adapter provenance and actual
    // wallet proof gates are covered separately by c2_proof. No accepted native
    // anchor, cryptographic Claim or current writer is asserted by this case.
    let a = SigningKey::from_bytes(&[31; 32]);
    let b = SigningKey::from_bytes(&[32; 32]);
    let mut t = terms(&a, &b);
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let public = |seed| {
        bitcoin::PublicKey::new(bitcoin::secp256k1::PublicKey::from_secret_key(
            &secp,
            &bitcoin::secp256k1::SecretKey::from_slice(&[seed; 32]).unwrap(),
        ))
    };
    let external = cec_swap_btc::Escrow {
        hash: t.hashlock,
        claim_key: public(21),
        refund_key: public(22),
        expiry: t.timing.external_refund as u32,
    };
    t.external = External::Bitcoin {
        genesis: [9; 32],
        script_template: Sha256::digest(external.witness_script().unwrap().as_bytes()).into(),
    };
    let trade = fixture_terms(Role::ExternalContributor, t);
    let (path, mut store) = fresh(&trade);
    store.retain_swap_approval(&trade.approval_data()).unwrap();
    retain_claimant_trade(&mut store, &trade);
    let (mut intent, mut plan) = zero_claim(&trade, [73; 32]);
    let fee_note = Opening::new(NATIVE, 30, field(trade.owner).unwrap()).unwrap();
    let commitment = fee_note.commitment().unwrap();
    let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
    let fee_nf = fee_note.nullifier(secret.field()).unwrap().bytes();
    let tree = NoteTree::new(&[field(trade.escrow).unwrap(), commitment]).unwrap();
    intent.anchor = tree.root().bytes();
    intent.inputs = vec![fee_nf];
    let membership = tree.membership(1).unwrap();
    intent.witnesses = vec![WitnessData {
        position: membership.position,
        siblings: membership.siblings.iter().map(|f| f.bytes()).collect(),
    }];
    let membership = tree.membership(0).unwrap();
    plan.escrow_membership = Some(PathData {
        position: membership.position,
        siblings: membership.siblings.iter().map(|f| f.bytes()).collect(),
    });
    plan.fee = 1;
    plan.fee_change = Some(cec_api::encode(
        &Opening::new(NATIVE, 29, field(trade.owner).unwrap())
            .unwrap()
            .encode()
            .unwrap(),
    ));
    plan.statement = cec_api::encode(
        &plan
            .build_statement(&trade, &intent)
            .unwrap()
            .encode()
            .unwrap(),
    );
    let mut request = request(&mut store, &mut intent, plan);
    // This case now retains a complete candidate, including its fee change.
    // Bind the request correctly before any original preparation/grant exists.
    request.changes = request
        .swap
        .as_ref()
        .unwrap()
        .fee_change_openings()
        .unwrap()
        .into_iter()
        .map(|opening| (opening.asset, opening.amount))
        .collect();
    intent.receiver = request.intent_commitment().unwrap().to_vec();
    let mut batch = store.batch();
    store
        .nam_stage_note(
            &mut batch,
            &NamNoteData {
                origin: trade.native.nam.genesis,
                output_index: 0,
                nullifier: fee_nf,
                commitment: commitment.bytes(),
                opening: fee_note.encode().unwrap().to_vec(),
                internal: false,
                position: 1,
            },
        )
        .unwrap();
    store.commit(batch).unwrap();
    install(&mut store, &intent, &request);
    let mut batch = store.batch();
    batch
        .current(
            current_key(b"proof-intent/", &intent.id).unwrap(),
            &IntentState::Prepared,
        )
        .unwrap();
    store.commit(batch).unwrap();
    store.mark_swap_exposed(intent.id).unwrap();
    store
        .pndr_workflow_mark_proof_dispatch(request.local_command, intent.id)
        .unwrap();
    let (approved, _) = trade.restore(&trade.native, trade.owner).unwrap();
    let mut original = MonitorData::new(
        Policy {
            trade: trade.id,
            approval: trade.approval,
            owner: trade.owner,
            role: trade.role,
            native: trade.native.clone(),
            terms: approved.intent().terms,
            backend: External::Bitcoin {
                genesis: [9; 32],
                script_template: Sha256::digest(external.witness_script().unwrap().as_bytes())
                    .into(),
            },
            beneficiary: trade.owner,
            command: request.local_command,
            fee: 1,
            bounds: Bounds {
                start_unix: NOW,
                deadline_unix: NOW + 100,
                max_height: 4095,
                max_ticks: 64,
                poll_seconds: 1,
                max_backoff_seconds: 5,
            },
        },
        intent.id,
    )
    .unwrap();
    store.retain_swap_monitor(&original).unwrap();
    for now in [NOW, NOW + 5, NOW + 10] {
        original.begin_tick(now, 10).unwrap();
        original.complete(crate::swap_monitor::Observation::Waiting);
        store.retain_swap_monitor(&original).unwrap();
    }
    let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) },
        0
    );
    let started = clock.tv_sec as u64 * 1_000_000_000 + clock.tv_nsec as u64;
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .unwrap()
        .trim()
        .to_string();
    let authority = RecoveredAuthority {
        wallet: [51; 32],
        pair: [84; 32],
        generation: 2,
        session: [85; 32],
    };
    let mut c1 = original
        .succeed(SuccessorGrant {
            original_policy_digest: original.policy_digest,
            original_progress_digest: original.progress_digest().unwrap(),
            native_command: intent.id,
            escrow: trade.escrow,
            consumption: trade.consumption,
            fee_note: commitment.bytes(),
            fee_nullifier: fee_nf,
            authority: authority.clone(),
            supplement: [89; 32],
            boot_id: boot.clone(),
            started_monotonic_ns: started,
            action_deadline_monotonic_ns: started + 6_600_000_000_000,
            bounds: Bounds {
                start_unix: NOW + 100,
                deadline_unix: NOW + 6700,
                ..original.policy.bounds.clone()
            },
        })
        .unwrap();
    store.retain_swap_monitor(&c1).unwrap();
    c1.begin_tick(NOW + 100, 10).unwrap();
    c1.issued = true;
    store.retain_swap_monitor(&c1).unwrap();
    let transaction = bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: bitcoin::OutPoint {
                txid: bitcoin::Txid::from_byte_array([98; 32]),
                vout: 0,
            },
            script_sig: bitcoin::ScriptBuf::new(),
            sequence: bitcoin::Sequence::MAX,
            witness: bitcoin::Witness::from_slice(&[
                vec![],
                vec![42; 32],
                vec![1],
                external.witness_script().unwrap().into_bytes(),
            ]),
        }],
        output: vec![],
    };
    let observed = cec_swap_btc::nam::ObservedPreimage {
        secret: [42; 32],
        transaction,
        terms: c1.policy.terms,
    };
    let checked = CheckedPublicPreimage::new(
        &trade,
        &c1,
        [42; 32],
        [61; 32],
        (1, [62; 32]),
        PublicPreimageEvidence::Bitcoin {
            escrow: external,
            observed: serde_json::to_string(&observed).unwrap(),
        },
    )
    .unwrap();
    let dependency = ExternalHistoryData {
        schema: "cec-swap-external-history-dependency-v1".into(),
        trade: trade.id,
        approval: trade.approval,
        owner: trade.owner,
        role: trade.role,
        selection: [61; 32],
        selection_path: path.join("external/swap-external-selection.json"),
        signer_key_path: path.join("external/swap-external-key"),
        directory: path
            .join("external/swap-external")
            .join(hex::encode(trade.id)),
        keyring: path
            .join("external/swap-external")
            .join(format!("{}-keyring", hex::encode(trade.id))),
    };
    let mut batch = store.batch();
    batch
        .retained(key(EXTERNAL_HISTORY, &trade.id), &dependency)
        .unwrap();
    store.commit(batch).unwrap();
    store.retain_swap_public_preimage(checked).unwrap();
    let (request_digest, intent_digest) = store
        .swap_claim_binding_digests(&intent.id)
        .unwrap()
        .unwrap();
    let completion = CompletionGrant {
        c1_progress_digest: c1.progress_digest().unwrap(),
        c1_grant_digest: c1.successor.as_ref().unwrap().digest().unwrap(),
        request_digest,
        intent_digest,
        public_preimage_digest: store
            .swap_public_preimage(&intent.id)
            .unwrap()
            .unwrap()
            .digest()
            .unwrap(),
        authority,
        supplement: [90; 32],
        boot_id: boot,
        started_monotonic_ns: started,
        action_deadline_monotonic_ns: started + 6_600_000_000_000,
        bounds: Bounds {
            start_unix: NOW + 6700,
            deadline_unix: NOW + 13300,
            ..original.policy.bounds.clone()
        },
    };
    let c2 = c1.complete_request(completion.clone()).unwrap();
    store.retain_swap_monitor(&c2).unwrap();
    let mut recovery_completion = completion.clone();
    recovery_completion.supplement = [91; 32];
    recovery_completion.bounds.start_unix = NOW + 13300;
    recovery_completion.bounds.deadline_unix = NOW + 19900;
    let prior = completion.digest().unwrap();
    assert!(
        store
            .swap_claim_recovery_projection(trade.id, [99; 32], &recovery_completion)
            .is_err()
    );
    let mut crossed = recovery_completion.clone();
    crossed.public_preimage_digest[0] ^= 1;
    assert!(
        store
            .swap_claim_recovery_projection(trade.id, prior, &crossed)
            .is_err()
    );
    super::super::pndr_workflow_store::tests::claim_recovery_data_case(
        &mut store,
        &trade,
        c2,
        recovery_completion,
        prior,
    );
    drop(store);
    let mut reopened =
        from_engine(IndexedStore::component_reopen(&path, context(&trade), [51; 32]).unwrap());
    assert!(
        reopened
            .pndr_swap_claim_recovery(&intent.id)
            .unwrap()
            .is_some()
    );
    assert!(
        reopened
            .pndr_swap_claim_recovery_binding(request.local_command, intent.id)
            .is_err()
    );
    drop(reopened);
    std::fs::remove_dir_all(path).unwrap();
}

#[cfg(all(
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
#[path = "swap_freshness_component.rs"]
mod freshness_component;

/// Two protected identities use the same dispatch as the resident owner. This
/// exercises real encrypted commits/reopen and Ed25519, with no financial run.
#[test]
fn s09_encrypted_one_fill_pending_resume_and_required_funding_origin() {
    use super::super::swap_offer_store::PAUSE_BEFORE_SIGN;
    use crate::swap_offer::{Command, dispatch};
    use cec_swap_core::nam_offer::{
        Advertisement, AdvertisementFormat, BitcoinFamily, PublicExternal,
    };
    let fixture = fixture(Role::NativeContributor);
    let peer_fixture = fixture_terms(
        Role::ExternalContributor,
        terms(
            &SigningKey::from_bytes(&[31; 32]),
            &SigningKey::from_bytes(&[32; 32]),
        ),
    );
    let (path, mut issuer) = fresh(&fixture);
    let (peer_path, mut peer) = fresh(&peer_fixture);
    let native = fixture.native.clone();
    let call =
        |store: &mut WalletStore, c: &Command| dispatch(store, c, &native, NOW, true).unwrap();
    let identity = call(
        &mut issuer,
        &Command::Identity {
            command_id: hex::encode([1; 16]),
        },
    );
    let issuer_id: Id = hex::decode(identity["result"]["identity_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let ad = Advertisement {
        format: AdvertisementFormat::V2,
        offer_id: [91; 32],
        issuer: issuer_id,
        context: native.clone(),
        native_asset: [0; 32],
        external: PublicExternal::Bitcoin {
            genesis: [9; 32],
            protocol: BitcoinFamily::P2wshSha256TimestampCltvV1,
        },
        issuer_role: Role::NativeContributor,
        native_atoms: 123_456,
        external_atoms: 100_000,
        expires_at: NOW + 300,
    };
    let published = call(
        &mut issuer,
        &Command::Publish {
            command_id: hex::encode([3; 16]),
            advertisement_b64: cec_api::encode(&serde_json::to_vec(&ad).unwrap()),
        },
    );
    let read = |store: &mut WalletStore| {
        let before = {
            let m = store.metadata().unwrap();
            (
                m.operation_count,
                m.receipt_count,
                m.intent_count,
                m.active_ordinary,
            )
        };
        let value = dispatch(
            store,
            &Command::Status {
                offer_id_hex: Some(hex::encode(ad.offer_id)),
            },
            &native,
            NOW,
            false,
        )
        .unwrap();
        let review: crate::swap_presentation::Review =
            serde_json::from_slice(&serde_json::to_vec(&value["review"]).unwrap()).unwrap();
        let m = store.metadata().unwrap();
        assert_eq!(
            before,
            (
                m.operation_count,
                m.receipt_count,
                m.intent_count,
                m.active_ordinary
            )
        );
        assert!(review.context_matches);
        assert_eq!(review.offer, ad.offer_id);
        assert_eq!(review.native_atoms, "123456");
        assert_eq!(review.external_atoms, "100000");
        assert!(review.native.is_none()); // encrypted-store component has no native cut
        let text = crate::swap_presentation::render(&review).unwrap();
        assert!(text.contains("Native principal: 123456 exact"));
        if review.private.is_some() {
            assert!(text.contains("Fund: native contributor pays CEC ceiling"));
            assert!(text.contains("Terms deadlines (seconds): quote expiry"));
            assert!(!text.contains("terms_b64") && !text.contains("agreement_b64"));
        }
        review
    };
    let offered = read(&mut issuer);
    assert_eq!(offered.state, "OFFERED");
    assert!(offered.private.is_none() && offered.original.is_none());
    assert!(offered.approval.is_none() && offered.trade.is_none());
    let mut wrong_context = native.clone();
    wrong_context.network[0] ^= 1;
    assert!(
        dispatch(
            &mut issuer,
            &Command::Status {
                offer_id_hex: Some(hex::encode(ad.offer_id)),
            },
            &wrong_context,
            NOW,
            false
        )
        .is_err()
    );
    assert!(
        dispatch(
            &mut issuer,
            &Command::Status {
                offer_id_hex: Some(hex::encode([255; 32])),
            },
            &native,
            NOW,
            false
        )
        .is_err()
    );
    // Publish/export before this owner learns the peer identity or chooses
    // any private Terms, refund destination, hashlock or script hash.
    let public_bytes = cec_api::decode(
        published["result"]["advertisement_b64"].as_str().unwrap(),
        cec_swap_core::nam_offer::MAX_PUBLIC_ENVELOPE,
    )
    .unwrap();
    cec_swap_core::nam_offer::SignedAdvertisement::from_json(&public_bytes).unwrap();
    let mut legacy: serde_json::Value = serde_json::from_slice(&public_bytes).unwrap();
    legacy["advertisement"]["format"] = "CEC-NAM-SWAP-ADVERTISEMENT-v1".into();
    legacy["advertisement"]["external"]
        .as_object_mut()
        .unwrap()
        .remove("protocol");
    legacy["advertisement"]["external"]["script_template"] = serde_json::json!(vec![10u8; 32]);
    let old_publish = Command::Publish {
        command_id: hex::encode([9; 16]),
        advertisement_b64: cec_api::encode(&serde_json::to_vec(&legacy["advertisement"]).unwrap()),
    };
    assert!(dispatch(&mut issuer, &old_publish, &native, NOW, true).is_err());
    assert_eq!(
        issuer.swap_offer_query(&hex::encode([9; 16])).unwrap()["state"],
        "NOT_FOUND"
    );
    let old_preview = Command::Preview {
        advertisement_b64: cec_api::encode(&serde_json::to_vec(&legacy).unwrap()),
    };
    assert!(dispatch(&mut issuer, &old_preview, &native, NOW, false).is_err());

    let peer_identity = call(
        &mut peer,
        &Command::Identity {
            command_id: hex::encode([2; 16]),
        },
    );
    let peer_id: Id = hex::decode(peer_identity["result"]["identity_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_ne!(issuer_id, peer_id);
    let mut t = terms(
        &SigningKey::from_bytes(&[31; 32]),
        &SigningKey::from_bytes(&[32; 32]),
    );
    t.native_identity = issuer_id;
    t.external_identity = peer_id;
    let propose = Command::Propose {
        command_id: hex::encode([4; 16]),
        advertisement_b64: published["result"]["advertisement_b64"]
            .as_str()
            .unwrap()
            .into(),
        request_id_hex: hex::encode([92; 32]),
        terms_b64: cec_api::encode(&t.canonical().unwrap()),
        role: Role::NativeContributor,
    };
    PAUSE_BEFORE_SIGN.with(|pause| pause.set(true));
    let pending = call(&mut issuer, &propose);
    assert_eq!(pending["state"], "PENDING");
    assert_eq!(pending["result"], serde_json::json!({}));
    let reserved = read(&mut issuer);
    assert_eq!(reserved.state, "RESERVED");
    let original = reserved.original.unwrap();
    assert_eq!(original.command_id, hex::encode([4; 16]));
    assert_eq!(
        original.request_digest_hex,
        propose.request_digest_hex().unwrap()
    );
    assert_eq!(original.state, "PENDING");
    let private = reserved.private.unwrap();
    assert!(private.role == Role::NativeContributor);
    assert_eq!(private.identity, issuer_id);
    assert_eq!(private.peer, peer_id);
    assert_eq!(private.terms, t.digest().unwrap());
    let q = Command::Query {
        command_id: hex::encode([4; 16]),
        request_digest_hex: propose.request_digest_hex().unwrap(),
    };
    assert_eq!(
        dispatch(&mut issuer, &q, &native, NOW, false).unwrap(),
        pending
    );
    let mut rival = propose.clone();
    if let Command::Propose {
        command_id,
        request_id_hex,
        ..
    } = &mut rival
    {
        *command_id = hex::encode([5; 16]);
        *request_id_hex = hex::encode([93; 32]);
    }
    if let Command::Propose { terms_b64, .. } = &mut rival {
        let mut other = t.clone();
        other.external_identity = SigningKey::from_bytes(&[33; 32]).verifying_key().to_bytes();
        if let External::Bitcoin {
            script_template, ..
        } = &mut other.external
        {
            *script_template = [111; 32];
        }
        *terms_b64 = cec_api::encode(&other.canonical().unwrap());
    }
    assert!(dispatch(&mut issuer, &rival, &native, NOW, true).is_err());
    issuer.audit_swap_owner().unwrap();
    drop(issuer);
    let mut issuer =
        from_engine(IndexedStore::component_reopen(&path, context(&fixture), [51; 32]).unwrap());
    assert_eq!(
        dispatch(&mut issuer, &q, &native, NOW, false).unwrap(),
        pending
    );
    assert_eq!(call(&mut issuer, &propose), pending); // replay is a read, never resume
    let resume = Command::Resume {
        command_id: hex::encode([4; 16]),
        request_digest_hex: propose.request_digest_hex().unwrap(),
    };
    assert!(dispatch(&mut issuer, &resume, &native, NOW, false).is_err());
    let proposal = call(&mut issuer, &resume);
    let resumed = read(&mut issuer);
    assert_eq!(resumed.state, "RESERVED");
    assert_eq!(resumed.original.unwrap().state, "COMPLETED");
    let accept = Command::Accept {
        command_id: hex::encode([6; 16]),
        proposal_b64: proposal["result"]["proposal_b64"].as_str().unwrap().into(),
        terms_b64: cec_api::encode(&t.canonical().unwrap()),
        role: Role::ExternalContributor,
    };
    let accepted = call(&mut peer, &accept);
    let finalize = Command::Finalize {
        command_id: hex::encode([7; 16]),
        acceptance_b64: accepted["result"]["acceptance_b64"]
            .as_str()
            .unwrap()
            .into(),
    };
    let result = call(&mut issuer, &finalize);
    let agreed = read(&mut issuer);
    assert_eq!(agreed.state, "AGREED");
    assert!(agreed.approval.is_none() && agreed.trade.is_none());
    let signed = SignedTerms::from_canonical(
        &cec_api::decode(
            result["result"]["signed_terms_b64"].as_str().unwrap(),
            2 * MAX_ENVELOPE,
        )
        .unwrap(),
    )
    .unwrap();
    let expected = ExpectedTerms::new(&t, Role::NativeContributor, issuer_id).unwrap();
    let owner = crate::nam_owner_from_seed(&[7; 32]).unwrap();
    let mut approval = ApprovalData::approved(&signed, &expected, &native, owner, NOW).unwrap();
    assert!(issuer.retain_swap_approval(&approval).is_err()); // wrapper stripping
    assert!(issuer.require_s09_funding(&approval).is_err());
    issuer.bind_s09_approval(&mut approval).unwrap();
    issuer.retain_swap_approval(&approval).unwrap();
    issuer.require_s09_funding(&approval).unwrap();
    let approved = read(&mut issuer);
    assert_eq!(approved.approval, Some(approval.id));
    assert!(approved.trade.is_none());
    let funded = issuer.funding_swap_trade([94; 32], &approval).unwrap();
    assert!(funded.s09_origin.is_some());
    let retained = read(&mut issuer);
    assert_eq!(retained.trade, Some(funded.id));
    assert_eq!(retained.approval, Some(approval.id));
    assert_eq!(retained.original.unwrap().command_id, hex::encode([4; 16]));
    assert_eq!(
        issuer.funding_swap_trade([94; 32], &approval).unwrap().id,
        funded.id
    );
    assert!(issuer.funding_swap_trade([95; 32], &approval).is_err());
    let cancellation = Command::Cancel {
        command_id: hex::encode([8; 16]),
        offer_id_hex: hex::encode(ad.offer_id),
    };
    call(&mut issuer, &cancellation);
    issuer.require_s09_funding(&approval).unwrap();
    assert_eq!(
        issuer
            .swap_offer_status(Some(&hex::encode(ad.offer_id)))
            .unwrap()["state"],
        "AGREED"
    );
    issuer.audit_swap_owner().unwrap();
    peer.audit_swap_owner().unwrap();
    drop(issuer);
    drop(peer);
    let mut issuer =
        from_engine(IndexedStore::component_reopen(&path, context(&fixture), [51; 32]).unwrap());
    let q_final = Command::Query {
        command_id: hex::encode([7; 16]),
        request_digest_hex: finalize.request_digest_hex().unwrap(),
    };
    assert_eq!(
        dispatch(&mut issuer, &q_final, &native, NOW + 10000, false).unwrap(),
        result
    );
    issuer.require_s09_funding(&approval).unwrap();
    issuer.audit_swap_owner().unwrap();
    // Missing index cannot downgrade a protected-key agreement to legacy, even
    // when both caller-supplied S09 fields are deliberately stripped.
    let terms_key = key(b"p/swap-offer-terms/", &t.digest().unwrap());
    let mut rows = Vec::new();
    let mut cursor = None;
    loop {
        let page = issuer.engine.page(cursor.as_ref(), 32).unwrap();
        rows.extend(page.rows.into_iter().map(|(k, raw)| (k, raw.to_vec())));
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    // A retained unsupported public row refuses new exposure without deleting
    // discovery history or blocking restoration of the monetary obligation.
    let old_ad_key = key(b"p/swap-offer-ad/", &ad.offer_id);
    let old_bytes = serde_json::to_vec(&legacy).unwrap();
    let legacy_rows = rows
        .iter()
        .map(|(k, raw)| {
            (
                k.clone(),
                if *k == old_ad_key {
                    old_bytes.clone()
                } else {
                    raw.clone()
                },
            )
        })
        .collect();
    let (old_path, old_engine) = indexed_store::tests::workflow_audit_snapshot(
        issuer.engine.metadata().unwrap().to_vec(),
        [51; 32],
        Sha256::digest(serde_json::to_vec(&context(&fixture)).unwrap()).into(),
        legacy_rows,
    );
    let mut unsupported = from_engine(old_engine);
    assert!(unsupported.audit_swap_offers().is_err());
    assert!(unsupported.require_s09_funding(&approval).is_err());
    assert!(
        dispatch(
            &mut unsupported,
            &Command::Identity {
                command_id: hex::encode([10; 16])
            },
            &native,
            NOW,
            true
        )
        .is_err()
    );
    assert_eq!(
        unsupported
            .engine
            .read(&old_ad_key)
            .unwrap()
            .unwrap()
            .as_slice(),
        old_bytes.as_slice()
    );
    unsupported.audit_swap_owner().unwrap();
    unsupported
        .swap_trade(&funded.id)
        .unwrap()
        .restore(&native, owner)
        .unwrap();
    drop(unsupported);
    std::fs::remove_dir_all(old_path).unwrap();
    let (engine_path, engine) = indexed_store::tests::workflow_audit_snapshot(
        issuer.engine.metadata().unwrap().to_vec(),
        [51; 32],
        Sha256::digest(serde_json::to_vec(&context(&fixture)).unwrap()).into(),
        rows.into_iter().filter(|(k, _)| *k != terms_key).collect(),
    );
    let mut incomplete = from_engine(engine);
    let mut stripped = approval.clone();
    stripped.schema = "cec-swap-owner-approval-v1".into();
    stripped.s09_origin = None;
    assert!(incomplete.retain_swap_approval(&stripped).is_err());
    assert!(incomplete.bind_s09_approval(&mut stripped).is_err());
    assert!(incomplete.require_s09_funding(&approval).is_err());
    incomplete.audit_swap_owner().unwrap();
    assert!(incomplete.audit_swap_offers().is_err());
    // The original protected monetary obligation remains usable without an
    // ancillary discovery map; this grants no new exposure or signer authority.
    let restored = incomplete.swap_trade(&funded.id).unwrap();
    restored.restore(&native, owner).unwrap();
    assert_eq!(
        incomplete.swap_offer_status(None).unwrap()["state"],
        "S09_HISTORY_INCOMPLETE"
    );
    drop(incomplete);
    drop(issuer);
    std::fs::remove_dir_all(engine_path).unwrap();
    std::fs::remove_dir_all(path).unwrap();
    std::fs::remove_dir_all(peer_path).unwrap();
}

#[path = "swap_offer_ipc_tests.rs"]
mod offer_ipc;

#[test]
fn s09_pending_cancellation_and_expired_resume_never_reopen_a_selected_offer() {
    use super::super::swap_offer_store::PAUSE_BEFORE_SIGN;
    use crate::swap_offer::{Command, dispatch};
    use cec_swap_core::nam_offer::{
        Advertisement, AdvertisementFormat, BitcoinFamily, PublicExternal,
    };
    let fixture = fixture(Role::NativeContributor);
    let (path, mut store) = fresh(&fixture);
    let native = fixture.native.clone();
    let identity = dispatch(
        &mut store,
        &Command::Identity {
            command_id: hex::encode([11; 16]),
        },
        &native,
        NOW,
        true,
    )
    .unwrap();
    let issuer_id: Id = hex::decode(identity["result"]["identity_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let mut t = terms(
        &SigningKey::from_bytes(&[31; 32]),
        &SigningKey::from_bytes(&[32; 32]),
    );
    t.native_identity = issuer_id;
    let ad = Advertisement {
        format: AdvertisementFormat::V2,
        offer_id: [101; 32],
        issuer: issuer_id,
        context: native.clone(),
        native_asset: t.native_asset,
        external: PublicExternal::Bitcoin {
            genesis: [9; 32],
            protocol: BitcoinFamily::P2wshSha256TimestampCltvV1,
        },
        issuer_role: Role::NativeContributor,
        native_atoms: t.native_atoms,
        external_atoms: t.external_atoms,
        expires_at: NOW + 300,
    };
    let publish = Command::Publish {
        command_id: hex::encode([12; 16]),
        advertisement_b64: cec_api::encode(&serde_json::to_vec(&ad).unwrap()),
    };
    assert!(dispatch(&mut store, &publish, &native, NOW + 300, true).is_err());
    assert_eq!(
        store.swap_offer_query(&hex::encode([12; 16])).unwrap()["state"],
        "NOT_FOUND"
    );
    let published = dispatch(&mut store, &publish, &native, NOW, true).unwrap();
    let propose = Command::Propose {
        command_id: hex::encode([13; 16]),
        advertisement_b64: published["result"]["advertisement_b64"]
            .as_str()
            .unwrap()
            .into(),
        request_id_hex: hex::encode([102; 32]),
        terms_b64: cec_api::encode(&t.canonical().unwrap()),
        role: Role::NativeContributor,
    };
    PAUSE_BEFORE_SIGN.with(|pause| pause.set(true));
    let cancel = Command::Cancel {
        command_id: hex::encode([14; 16]),
        offer_id_hex: hex::encode(ad.offer_id),
    };
    let pending = dispatch(&mut store, &cancel, &native, NOW, true).unwrap();
    assert_eq!(pending["state"], "PENDING");
    assert!(dispatch(&mut store, &propose, &native, NOW, true).is_err());
    assert_eq!(
        store
            .swap_offer_status(Some(&hex::encode(ad.offer_id)))
            .unwrap()["state"],
        "CANCELLATION_PENDING"
    );
    let wrong = Command::Resume {
        command_id: hex::encode([14; 16]),
        request_digest_hex: hex::encode([55; 32]),
    };
    assert!(dispatch(&mut store, &wrong, &native, NOW, true).is_err());
    let resume = Command::Resume {
        command_id: hex::encode([14; 16]),
        request_digest_hex: cancel.request_digest_hex().unwrap(),
    };
    dispatch(&mut store, &resume, &native, NOW, true).unwrap();
    assert!(dispatch(&mut store, &propose, &native, NOW, true).is_err());
    let mut replacement_ad = ad.clone();
    replacement_ad.offer_id = [103; 32];
    let replacement = dispatch(
        &mut store,
        &Command::Publish {
            command_id: hex::encode([15; 16]),
            advertisement_b64: cec_api::encode(&serde_json::to_vec(&replacement_ad).unwrap()),
        },
        &native,
        NOW,
        true,
    )
    .unwrap();
    let mut selected = propose;
    if let Command::Propose {
        command_id,
        advertisement_b64,
        request_id_hex,
        ..
    } = &mut selected
    {
        *command_id = hex::encode([16; 16]);
        *advertisement_b64 = replacement["result"]["advertisement_b64"]
            .as_str()
            .unwrap()
            .into();
        *request_id_hex = hex::encode([104; 32]);
    }
    PAUSE_BEFORE_SIGN.with(|pause| pause.set(true));
    let reserved = dispatch(&mut store, &selected, &native, NOW, true).unwrap();
    let resume = Command::Resume {
        command_id: hex::encode([16; 16]),
        request_digest_hex: selected.request_digest_hex().unwrap(),
    };
    assert!(dispatch(&mut store, &resume, &native, NOW + 300, true).is_err());
    assert_eq!(
        store.swap_offer_query(&hex::encode([16; 16])).unwrap(),
        reserved
    );
    assert_eq!(
        store
            .swap_offer_status(Some(&hex::encode(replacement_ad.offer_id)))
            .unwrap()["state"],
        "RESERVED"
    );
    let status = dispatch(
        &mut store,
        &Command::Status {
            offer_id_hex: Some(hex::encode(replacement_ad.offer_id)),
        },
        &native,
        NOW + 300,
        false,
    )
    .unwrap();
    assert_eq!(status["state"], "RESERVED");
    assert_eq!(status["expired"], true);
    assert_eq!(status["next_action"], "QUERY_ORIGINAL_RETAIN_RESERVATION");
    store.audit_swap_owner().unwrap();
    drop(store);
    std::fs::remove_dir_all(path).unwrap();
}
