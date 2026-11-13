//! Two finite normal-runtime payment stages. Recovery never reads the original
//! wallet. Recipient-owned note readback is explicitly separate from the normal
//! linked SystemClock receive/audit and actual onward proof/submission.
use super::*;
use crate::{
    pndr_api as api,
    runtime_ipc::{RuntimeResponse, TypedRuntimeCommand},
};
use cec_nam::{
    note::NATIVE,
    operation::{Candidate, Kind},
};

const PAYMENT_FEE: u64 = 7;

fn contact(command: api::Command) -> TypedRuntimeCommand {
    TypedRuntimeCommand::ContactPayment { operation: command }
}
fn observed(response: &RuntimeResponse) {
    assert!(response.status == crate::runtime_ipc::ResponseStatus::Observed);
    assert!(response.error_code.is_none());
}
fn contacts() -> Value {
    serde_json::from_slice(&fs::read(root().join("retained/payment-contacts.json")).unwrap())
        .unwrap()
}
fn contact_root(value: &Value, name: &str) -> Id {
    serde_json::from_value(value[name].clone()).unwrap()
}
fn verify_recovered_contact(fixture: &NativeFixture, name: &str, root_id: Id, deadline: Instant) {
    let bytes = fs::read(root().join("retained").join(format!("{name}-bundle"))).unwrap();
    let command = api::Command::VerifyContact {
        root_hex: hex::encode(root_id),
        label: format!("B04 independently retained {name}"),
        history_b64: vec![cec_api::encode(&bytes)],
    };
    let result = recovery_tail::phase(
        fixture,
        "execute",
        Some(contact(command.clone())),
        json!({"kind":"observed"}),
        &format!("recipient-verify-{name}"),
        deadline,
    );
    observed(&result);
    assert!(result.contact_payment.as_ref().unwrap().valid_for(&command));
}
fn verify_bob_contact(
    fixture: &NativeFixture,
    bob: &OriginalOwner,
    name: &str,
    root_id: Id,
    deadline: Instant,
) {
    let bytes = fs::read(root().join("retained").join(format!("{name}-bundle"))).unwrap();
    let command = api::Command::VerifyContact {
        root_hex: hex::encode(root_id),
        label: format!("B04 independently retained {name}"),
        history_b64: vec![cec_api::encode(&bytes)],
    };
    let result = normal_phase(
        fixture,
        bob,
        contact(command.clone()),
        json!({"kind":"observed"}),
        &format!("onward-verify-{name}"),
        deadline,
    );
    observed(&result);
    assert!(result.contact_payment.as_ref().unwrap().valid_for(&command));
}
fn operation(response: &RuntimeResponse, command_id: &str) -> api::ActivityItem {
    observed(response);
    let api::Response::Operation { operation } = response.contact_payment.as_ref().unwrap() else {
        panic!("normal owning operation observation required");
    };
    assert!(operation.valid());
    assert_eq!(operation.command_id.as_deref(), Some(command_id));
    assert!(operation.initial_protection == api::InitialProtection::Established);
    assert!(operation.transaction_id_hex.is_some());
    operation.clone()
}
fn wait_receipt(label: &str, deadline: Instant) -> Value {
    let path = root().join(format!("native/{label}-submit-1-durable-receipt"));
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "retain original contact operation; no replacement send"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn receipt_candidate(ledger: &cec_ledger::Ledger, receipt: &Value) -> Candidate {
    let bytes = cec_api::decode(
        receipt["receipt_b64"].as_str().unwrap(),
        cec_nam::operation::MAX_CANDIDATE + 65536,
    )
    .unwrap();
    let checked = cec_core::certificate::Receipt::decode_selected(
        &bytes,
        &ledger.context(),
        &ledger.cec_roster_at(ledger.height() + 1).unwrap(),
        ledger.descriptor().limits().max_transaction_bytes,
        ledger.descriptor().receipt_profile(),
    )
    .unwrap();
    let candidate = Candidate::decode(checked.payment).unwrap();
    assert_eq!(
        receipt["tx_id_hex"],
        hex::encode(candidate.identity().unwrap())
    );
    candidate
}
fn exact_single_input(candidate: &Candidate, nullifier: Id, fee: u64) {
    assert!(matches!(candidate.body.kind, Kind::Transfer));
    assert_eq!(
        candidate
            .body
            .nullifiers
            .iter()
            .map(|nf| nf.bytes())
            .collect::<Vec<_>>(),
        vec![nullifier]
    );
    assert_eq!(
        candidate.body.outputs.len(),
        1,
        "full debit has one recipient output and no change"
    );
    assert_eq!(candidate.body.fee, fee);
}
fn confirmation(value: &Value, plan: &str) -> Value {
    if value["plan"] == plan
        && value["payout_atoms"].as_u64().is_some_and(|n| n > 0)
        && value["payout_nullifier"].is_string()
    {
        return value.clone();
    }
    let values: Vec<&Value> = if let Some(rows) = value.as_array() {
        rows.iter().collect()
    } else if let Some(rows) = value.as_object() {
        rows.values().collect()
    } else {
        vec![]
    };
    let found = values
        .into_iter()
        .filter_map(|child| {
            if child["plan"] == plan
                && child["payout_atoms"].as_u64().is_some_and(|n| n > 0)
                && child["payout_nullifier"].is_string()
            {
                Some(child.clone())
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(found.len(), 1, "one normal confirmed payout observation");
    found[0].clone()
}

/// Same S06 export boundary: after normal receive, open ONLY Bob's own selected
/// published wallet, complete its existing authenticated audit, and read back
/// the exact accepted incoming row. This neither imports a note nor proves
/// receipt on its own. The preceding normal ReceivedSpendability owns that fact.
fn bob_owned_note(
    fixture: &NativeFixture,
    bob: &OriginalOwner,
    transaction: Id,
    commitment: Id,
    deadline: Instant,
) -> crate::wallet_store::NamNoteData {
    let mut current = bob
        .selected
        .open_current(
            &bob.request,
            &fixture.environment(),
            &service_settings(fixture, &bob.selected),
            deadline,
        )
        .unwrap();
    let mut after = None;
    let mut found = Vec::new();
    loop {
        let notes = current.wallet.store.nam_notes(after, 128).unwrap();
        for note in &notes {
            if note.origin == transaction && note.output_index == 0 && note.commitment == commitment
            {
                let opening = note.opening().unwrap();
                assert_eq!(opening.asset, NATIVE);
                assert!(opening.owner == current.wallet.nam_owner().unwrap());
                found.push(note.clone());
            }
        }
        if notes.len() < 128 {
            break;
        }
        after = notes.last().map(|note| note.nullifier);
    }
    assert_eq!(found.len(), 1, "exact independently received Bob output");
    found.remove(0)
}

/// One monetary proof: spend the complete actual Redeem note to independent Bob.
/// The ordinary selector has no explicit input override. Debiting the payout's
/// full amount makes it the smallest sufficient single note; the ACTUAL signed
/// candidate below must still establish the singleton payout nullifier.
pub(super) fn payout_to_recipient(
    tail: &mut SignedTail<'_>,
    exit: &economics::ExitStage,
    payout_plan: &str,
    deadline: Instant,
) {
    assert_eq!(selected_cut(), 44);
    assert!(Instant::now() < deadline);
    let password = Zeroizing::new(fs::read("/inputs/b04-password").unwrap());
    let bob = original_owner(tail.fixture, "bob", &password);
    let retained: Value =
        serde_json::from_slice(&fs::read(root().join("native/payout-stage.json")).unwrap())
            .unwrap();
    assert_eq!(retained["prepared"]["plan"], payout_plan);
    let payout = confirmation(&retained["confirmed"], payout_plan);
    let payout_atoms = payout["payout_atoms"].as_u64().unwrap();
    let payout_nullifier = id(&payout["payout_nullifier"]);
    let amount = payout_atoms
        .checked_sub(PAYMENT_FEE)
        .filter(|n| *n > PAYMENT_FEE)
        .unwrap();
    let original = receipt_candidate(tail.current.ledger(), &retained["receipt"]);
    let Kind::DposClaim { statement } = &original.body.kind else {
        panic!("accepted genuine Redeem");
    };
    let statement = cec_nam::dpos::Statement::decode(statement).unwrap();
    assert!(statement.action == cec_nam::dpos::Action::Redeem);
    assert_eq!(statement.inputs[0].move_lineage, exit.movement.move_result);
    assert_eq!(statement.inputs[0].target_lineage, exit.request);
    assert_eq!(statement.inputs[0].maturity_seconds, exit.maturity_seconds);
    assert_eq!(statement.payout_atoms, payout_atoms);
    assert!(statement.payout_commitment == Some(original.body.outputs[0]));
    assert_eq!(
        tail.current
            .ledger()
            .applied()
            .get(&original.identity().unwrap()),
        Some(&(43, 0))
    );
    let roots = contacts();
    let history = history_service(tail.fixture, deadline);
    let nodes = node_services(tail.fixture, deadline);
    let proxy = LostReplyProxy::forward(deadline, "recipient-send");
    for (name, key) in [
        ("alice-receive", "alice_receive"),
        ("alice-change", "alice_change"),
        ("bob-receive", "bob_receive"),
    ] {
        verify_recovered_contact(tail.fixture, name, contact_root(&roots, key), deadline);
    }
    let quote_command = api::Command::Quote {
        legs: vec![api::PaymentLeg {
            root_hex: hex::encode(contact_root(&roots, "bob_receive")),
            asset_hex: hex::encode(NATIVE),
            amount,
        }],
        memo: "B04 exact recovered payout to independent recipient".into(),
        request_id: None,
        fee: PAYMENT_FEE,
    };
    let quoted = recovery_tail::phase(
        tail.fixture,
        "execute",
        Some(contact(quote_command.clone())),
        json!({"kind":"observed"}),
        "recipient-send-quote",
        deadline,
    );
    observed(&quoted);
    assert!(
        quoted
            .contact_payment
            .as_ref()
            .unwrap()
            .valid_for(&quote_command)
    );
    let api::Response::Quote { quote } = quoted.contact_payment.as_ref().unwrap() else {
        panic!("actual quote");
    };
    let command_id =
        hex::encode(&fresh_seed(&root().join("retained"), "recipient-send-command")[..16]);
    let command = api::Command::Confirm {
        command_id: command_id.clone(),
        quote: quote.clone(),
    };
    let submitted = recovery_tail::phase(
        tail.fixture,
        "execute",
        Some(contact(command.clone())),
        json!({"kind":"contact_submitted","receipt_path":root().join("native/recipient-send-submit-1-durable-receipt")}),
        "recipient-send-confirm",
        deadline,
    );
    let submitted_operation = operation(&submitted, &command_id);
    let receipt = wait_receipt("recipient-send", deadline);
    assert_eq!(
        receipt["tx_id_hex"],
        submitted_operation.transaction_id_hex.as_deref().unwrap()
    );
    let candidate = receipt_candidate(tail.current.ledger(), &receipt);
    exact_single_input(&candidate, payout_nullifier, PAYMENT_FEE);
    drop(proxy);
    drop(nodes);
    drop(history);
    let accepted = tail.include_receipt(&receipt, 45);
    let transaction = candidate.identity().unwrap();
    assert_eq!(
        tail.current.ledger().spends().get(&payout_nullifier),
        Some(&transaction)
    );
    tail.readiness("recipient-send-included");
    let history = history_service(tail.fixture, deadline);
    let nodes = node_services(tail.fixture, deadline);
    let proxy = LostReplyProxy::forward(deadline, "recipient-receive");
    let finalized = recovery_tail::phase(
        tail.fixture,
        "query",
        Some(contact(command)),
        json!({"kind":"contact_final"}),
        "recipient-send-confirm",
        deadline,
    );
    assert!(operation(&finalized, &command_id).financial == api::FinancialState::VerifiedFinal);
    let discovered = normal_phase(
        tail.fixture,
        &bob,
        contact(api::Command::Discover { limit: 32 }),
        json!({"kind":"observed"}),
        "recipient-discover",
        deadline,
    );
    observed(&discovered);
    normal_phase(
        tail.fixture,
        &bob,
        TypedRuntimeCommand::Sync,
        json!({"kind":"observed"}),
        "recipient-sync",
        deadline,
    );
    let received = normal_phase(
        tail.fixture,
        &bob,
        TypedRuntimeCommand::ReceivedSpendability {
            tx_id_hex: hex::encode(transaction),
        },
        json!({"kind":"observed"}),
        "recipient-spendability",
        deadline,
    );
    observed(&received);
    let spendability = received.received_spendability.as_ref().unwrap();
    assert!(spendability.spendable());
    assert_eq!(spendability.owned_output_count, 1);
    let note = bob_owned_note(
        tail.fixture,
        &bob,
        transaction,
        candidate.body.outputs[0].bytes(),
        deadline,
    );
    assert_eq!(note.opening().unwrap().amount, amount);
    let result = json!({"schema":"cec-dpos-b04-independent-recipient-v1","payout_plan":payout_plan,
        "payout_transaction":retained["accepted"]["transaction"],"payout_nullifier":hex::encode(payout_nullifier),
        "payout_atoms":payout_atoms,"recipient_amount":amount,"fee_atoms":PAYMENT_FEE,
        "ordinary_command":command_id,"receipt":receipt,"accepted":accepted,
        "recipient_nullifier":hex::encode(note.nullifier),"recipient_commitment":hex::encode(note.commitment),
        "recipient_position":note.position,"spendability":spendability,
        "recipient_note_readback":"Bob own selected published DATA after normal linked receive/audit; no source getter"});
    save(&root().join("native/recipient-stage.json"), &result);
    drop(proxy);
    drop(nodes);
    drop(history);
}

/// A separate finite invocation spends ONLY Bob's actual received output back
/// to the recovered owner's independently retained receiving root.
pub(super) fn recipient_onward(tail: &mut SignedTail<'_>, deadline: Instant) {
    assert_eq!(selected_cut(), 46);
    let incoming: Value =
        serde_json::from_slice(&fs::read(root().join("native/recipient-stage.json")).unwrap())
            .unwrap();
    let password = Zeroizing::new(fs::read("/inputs/b04-password").unwrap());
    let bob = original_owner(tail.fixture, "bob", &password);
    let roots = contacts();
    let amount = incoming["recipient_amount"]
        .as_u64()
        .unwrap()
        .checked_sub(PAYMENT_FEE)
        .filter(|n| *n > 0)
        .unwrap();
    let required = id(&incoming["recipient_nullifier"]);
    let history = history_service(tail.fixture, deadline);
    let nodes = node_services(tail.fixture, deadline);
    let proxy = LostReplyProxy::forward(deadline, "onward");
    for (name, key) in [
        ("bob-change", "bob_change"),
        ("alice-receive", "alice_receive"),
    ] {
        verify_bob_contact(
            tail.fixture,
            &bob,
            name,
            contact_root(&roots, key),
            deadline,
        );
    }
    let quote_command = api::Command::Quote {
        legs: vec![api::PaymentLeg {
            root_hex: hex::encode(contact_root(&roots, "alice_receive")),
            asset_hex: hex::encode(NATIVE),
            amount,
        }],
        memo: "B04 independent recipient onward payout spend".into(),
        request_id: None,
        fee: PAYMENT_FEE,
    };
    let quoted = normal_phase(
        tail.fixture,
        &bob,
        contact(quote_command.clone()),
        json!({"kind":"observed"}),
        "onward-quote",
        deadline,
    );
    observed(&quoted);
    assert!(
        quoted
            .contact_payment
            .as_ref()
            .unwrap()
            .valid_for(&quote_command)
    );
    let api::Response::Quote { quote } = quoted.contact_payment.as_ref().unwrap() else {
        panic!("actual quote");
    };
    let command_id = hex::encode(&fresh_seed(&root().join("retained"), "onward-command")[..16]);
    let submitted = normal_phase(
        tail.fixture,
        &bob,
        contact(api::Command::Confirm {
            command_id: command_id.clone(),
            quote: quote.clone(),
        }),
        json!({"kind":"contact_submitted","receipt_path":root().join("native/onward-submit-1-durable-receipt")}),
        "onward-confirm",
        deadline,
    );
    let submitted_operation = operation(&submitted, &command_id);
    let receipt = wait_receipt("onward", deadline);
    assert_eq!(
        receipt["tx_id_hex"],
        submitted_operation.transaction_id_hex.as_deref().unwrap()
    );
    let candidate = receipt_candidate(tail.current.ledger(), &receipt);
    exact_single_input(&candidate, required, PAYMENT_FEE);
    drop(proxy);
    drop(nodes);
    drop(history);
    let accepted = tail.include_receipt(&receipt, 47);
    let transaction = candidate.identity().unwrap();
    assert_eq!(
        tail.current.ledger().spends().get(&required),
        Some(&transaction)
    );
    tail.readiness("onward-included");
    let history = history_service(tail.fixture, deadline);
    let nodes = node_services(tail.fixture, deadline);
    let proxy = LostReplyProxy::forward(deadline, "onward-observation");
    let finalized = normal_phase(
        tail.fixture,
        &bob,
        contact(api::Command::Query {
            command_id: command_id.clone(),
        }),
        json!({"kind":"contact_final"}),
        "onward-final",
        deadline,
    );
    assert!(operation(&finalized, &command_id).financial == api::FinancialState::VerifiedFinal);
    recovery_tail::phase(
        tail.fixture,
        "execute",
        Some(contact(api::Command::Discover { limit: 32 })),
        json!({"kind":"observed"}),
        "onward-recovered-discover",
        deadline,
    );
    recovery_tail::phase(
        tail.fixture,
        "execute",
        Some(TypedRuntimeCommand::Sync),
        json!({"kind":"observed"}),
        "onward-recovered-sync",
        deadline,
    );
    let received = recovery_tail::phase(
        tail.fixture,
        "execute",
        Some(TypedRuntimeCommand::ReceivedSpendability {
            tx_id_hex: hex::encode(transaction),
        }),
        json!({"kind":"observed"}),
        "onward-recovered-spendability",
        deadline,
    );
    observed(&received);
    assert!(received.received_spendability.as_ref().unwrap().spendable());
    let preview = recovery_tail::phase(
        tail.fixture,
        "execute",
        Some(TypedRuntimeCommand::DisclosurePreview {
            selector: crate::pndr_disclosure::DisclosureSelector::Incoming {
                transaction_id: transaction,
                output_index: 0,
                include_change: false,
            },
        }),
        json!({"kind":"observed"}),
        "onward-recovered-output",
        deadline,
    );
    observed(&preview);
    let preview = preview.disclosure_preview.as_ref().unwrap();
    assert!(preview.valid());
    assert_eq!(preview.transaction_id, transaction);
    assert_eq!(preview.commitment, candidate.body.outputs[0].bytes());
    assert_eq!(preview.asset_id, NATIVE);
    assert_eq!(preview.atomic_amount, amount.to_string());
    assert_eq!(
        incoming["payout_atoms"].as_u64().unwrap(),
        amount + 2 * PAYMENT_FEE
    );
    save(
        &root().join("native/onward-stage.json"),
        &json!({"schema":"cec-dpos-b04-recipient-onward-v1",
        "recipient_transaction":incoming["accepted"]["transaction"],"required_received_nullifier":hex::encode(required),
        "ordinary_command":command_id,"receipt":receipt,"accepted":accepted,"onward_atoms":amount,
        "fee_atoms":PAYMENT_FEE,"owner_change_atoms":0,"recipient_change_atoms":0,
        "total_payout_atoms":incoming["payout_atoms"],"total_ordinary_fees":2*PAYMENT_FEE,
        "recovered_receive":received.received_spendability,"source_getters_used":false,
        "recovered_output_commitment":hex::encode(preview.commitment),
        "scope":"normal linked SystemClock recipient receive and onward spend over genuine signed offline native history"}),
    );
    drop(proxy);
    drop(nodes);
    drop(history);
}
