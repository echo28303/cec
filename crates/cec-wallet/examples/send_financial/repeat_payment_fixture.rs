//! Deliberate Repeat from a genuinely checkpointed ordinary payment.
use super::*;
use cec_wallet::native_network::{
    NativeActivityFilter, NativeActivityKey, NativeActivityWindow, NativeLogicalActivityKind,
    NativeLogicalActivityStatus, NativeRepeatDraftId, NativeRepeatError, ReceivingDraftEdit,
};

fn activity(
    owner: &Owner,
    client: &Arc<RuntimeClient>,
    original_id: &str,
) -> (
    NativeActivityWindow,
    NativeActivityKey,
    NativeLogicalActivityStatus,
) {
    let window = owner
        .network
        .acquire_logical_activity(&owner.wallet, &owner.session, &owner.account, client, None)
        .unwrap();
    let (key, status) = owner
        .network
        .publish_logical_activity_page(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            None,
            &window,
            &NativeActivityFilter::default(),
            32,
            None,
            |page| {
                let row = page
                    .rows
                    .into_iter()
                    .find(|row| row.original_id.as_deref() == Some(original_id))
                    .expect("selected authenticated original in Activity");
                assert_eq!(row.kind, NativeLogicalActivityKind::Payment);
                (row.key, row.status)
            },
        )
        .unwrap();
    (window, key, status)
}

fn refuse_pending(owner: &Owner, client: &Arc<RuntimeClient>, original: &str, record: &Path) {
    let (window, key, status) = activity(owner, client, original);
    assert_ne!(status, NativeLogicalActivityStatus::Confirmed);
    assert!(matches!(
        owner.network.prepare_repeat_payment(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            None,
            &window,
            &key,
            None,
        ),
        Err(NativeRepeatError::NotEligible | NativeRepeatError::ActivityIncomplete)
    ));
    save_at(
        &record.join("s13-pending-original-refused.json"),
        &json!({
            "original": original, "observed_status": status,
            "financial_dispatch_counts": client.financial_dispatch_counts(),
        }),
    );
}

pub(super) fn create_draft(
    owner: &mut Owner,
    foreign: &Owner,
    client: &Arc<RuntimeClient>,
    original: &Original,
) {
    let (window, key, status) = activity(owner, client, &original.id);
    assert_eq!(status, NativeLogicalActivityStatus::Confirmed);
    let expected = &original.quote.legs[0].payment;
    owner
        .network
        .publish_logical_activity_detail(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            None,
            &window,
            &key,
            |detail| assert!(detail.repeat_available()),
        )
        .unwrap();
    assert!(
        owner
            .network
            .prepare_repeat_payment(
                &owner.wallet,
                &owner.session,
                &foreign.account,
                client,
                None,
                &window,
                &key,
                None,
            )
            .is_err()
    );

    let token = owner.network.token().unwrap();
    let existing = owner
        .network
        .working_draft(&token, &owner.account)
        .unwrap()
        .unwrap();
    assert_eq!(existing.fields.private_note, PRIVATE_NOTE);
    assert!(matches!(
        owner.network.prepare_repeat_payment(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            None,
            &window,
            &key,
            None,
        ),
        Err(NativeRepeatError::DraftOccupied)
    ));
    let preserved = owner
        .network
        .draft(&token, &owner.account, existing.id)
        .unwrap();
    assert_eq!(preserved.revision, existing.revision);
    assert!(preserved.fields == existing.fields);
    owner
        .network
        .discard_draft(
            &token,
            &owner.account,
            existing.id,
            existing.revision,
            random(),
        )
        .unwrap();

    owner.network.set_hide_amounts(random(), true).unwrap();
    assert!(
        owner
            .network
            .prepare_repeat_payment(
                &owner.wallet,
                &owner.session,
                &owner.account,
                client,
                None,
                &window,
                &key,
                None,
            )
            .is_err()
    );
    let (hidden, key, _) = activity(owner, client, &original.id);
    assert!(matches!(
        owner.network.prepare_repeat_payment(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            None,
            &hidden,
            &key,
            None,
        ),
        Err(NativeRepeatError::Hidden)
    ));
    owner.network.set_hide_amounts(random(), false).unwrap();

    let (window, key, _) = activity(owner, client, &original.id);
    let stale = owner
        .network
        .prepare_repeat_payment(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            None,
            &window,
            &key,
            None,
        )
        .unwrap();
    owner.network.select(random(), [0x37; 32]).unwrap();
    assert!(
        owner
            .network
            .acquire_logical_activity(&owner.wallet, &owner.session, &owner.account, client, None,)
            .is_err()
    );
    owner.network.select(random(), [0x33; 32]).unwrap();
    assert!(
        owner
            .network
            .commit_repeat_payment(
                &owner.wallet,
                &owner.session,
                &owner.account,
                client,
                None,
                &stale,
            )
            .is_err()
    );

    let (window, key, status) = activity(owner, client, &original.id);
    assert_eq!(status, NativeLogicalActivityStatus::Confirmed);
    let prepared = owner
        .network
        .prepare_repeat_payment(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            None,
            &window,
            &key,
            None,
        )
        .unwrap();
    let identity = prepared.identity();
    assert_ne!(identity.id, existing.id);
    assert_ne!(identity.revision, existing.revision);
    assert!(
        owner
            .network
            .working_draft(&owner.network.token().unwrap(), &owner.account)
            .unwrap()
            .is_none()
    );
    let committed = owner
        .network
        .commit_repeat_payment(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            None,
            &prepared,
        )
        .unwrap();
    assert!(identity == committed);
    assert_eq!(
        owner
            .network
            .commit_repeat_payment(
                &owner.wallet,
                &owner.session,
                &owner.account,
                client,
                None,
                &prepared,
            )
            .unwrap(),
        identity,
    );
    let saved = owner
        .network
        .draft(&owner.network.token().unwrap(), &owner.account, identity.id)
        .unwrap();
    assert_eq!(saved.revision, identity.revision);
    assert_eq!(saved.parent, None);
    assert_eq!(saved.fields.rows.len(), 1);
    assert!(saved.fields.rows[0].payment == *expected);
    assert_eq!(saved.selected_fee, None);
    assert!(saved.fields.memo.is_empty() && saved.fields.private_note.is_empty());
    assert_eq!(saved.fields.request_id, None);

    let (window, key, _) = activity(owner, client, &original.id);
    assert!(matches!(
        owner.network.prepare_repeat_payment(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            None,
            &window,
            &key,
            None,
        ),
        Err(NativeRepeatError::DraftOccupied)
    ));
    let recovered = owner
        .network
        .repeat_payment_result(&owner.wallet, &owner.session, &owner.account, &identity)
        .unwrap()
        .unwrap();
    assert!(recovered == identity);
    save(
        "s13-repeat-draft.json",
        &json!({
            "id": identity.id,
            "revision": identity.revision,
            "original": original.id,
            "original_draft": existing.id,
            "original_draft_revision": existing.revision,
            "old_draft_preserved_until_explicit_discard": true,
            "foreign_account_refused": true,
            "hide_amounts_refused": true,
            "stale_window_refused": true,
            "crossed_network_and_aba_refused": true,
            "second_repeat_refused_occupied": true,
            "payment": expected,
            "current_receiving_sha256": hex::encode(Sha256::digest(&saved.fields.rows[0].input)),
            "fee_selected": saved.selected_fee,
            "financial_dispatch_counts": client.financial_dispatch_counts(),
        }),
    );
}

fn repeat_identity(evidence: &Value) -> NativeRepeatDraftId {
    NativeRepeatDraftId {
        id: serde_json::from_value(evidence["id"].clone()).unwrap(),
        revision: serde_json::from_value(evidence["revision"].clone()).unwrap(),
    }
}

pub(super) fn approve_draft(owner: &mut Owner, client: &Arc<RuntimeClient>, original: &Original) {
    let evidence: Value = load("s13-repeat-draft.json");
    let identity = repeat_identity(&evidence);
    assert!(matches!(
        owner.network.repeat_payment_result(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &identity,
        ),
        Err(NativeRepeatError::Hidden)
    ));
    owner.network.set_hide_amounts(random(), false).unwrap();
    let recovered = owner
        .network
        .repeat_payment_result(&owner.wallet, &owner.session, &owner.account, &identity)
        .unwrap()
        .unwrap();
    assert!(recovered == identity);
    let token = owner.network.token().unwrap();
    let saved = owner
        .network
        .draft(&token, &owner.account, identity.id)
        .unwrap();
    assert_eq!(saved.revision, identity.revision);
    assert_eq!(saved.selected_fee, None);
    assert!(saved.fields.rows[0].payment == original.quote.legs[0].payment);
    let input = saved.signed_receiving_input(&owner.account).unwrap();
    let proposal = input.verify_receiving_envelope(now()).unwrap();
    let inputs = [input];
    let choices = || SendChoices {
        maximum: false,
        fee: FeeChoice::Custom { atoms: "2".into() },
        deadline: DeadlineChoice::NoExpiration,
    };
    assert!(
        owner
            .network
            .prepare_batch(
                &token,
                &owner.account,
                identity.id,
                identity.revision,
                &inputs,
                now(),
                &owner.wallet,
                &owner.session,
            )
            .is_err()
    );
    let revision = random();
    let intake = owner
        .network
        .begin_share_intake(&owner.wallet, &owner.session, &owner.account)
        .unwrap();
    let prepared = owner
        .network
        .prepare_receiving_draft_edit(
            &owner.account,
            &proposal,
            ReceivingDraftEdit {
                id: identity.id,
                parent: Some(identity.revision),
                revision,
                asset: NATIVE,
                amount: original.quote.legs[0].payment.amount,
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
            &proposal,
            prepared,
            || Ok(()),
        )
        .unwrap();
    assert!(
        owner
            .network
            .plan_send(
                &owner.wallet,
                &owner.session,
                &owner.account,
                client,
                identity.id,
                identity.revision,
                &inputs,
                choices(),
            )
            .is_err()
    );
    review_draft(
        owner,
        client,
        original,
        root(),
        &evidence,
        identity,
        revision,
    );
}

pub(super) fn resume_draft_review(
    owner: &Owner,
    client: &Arc<RuntimeClient>,
    original: &Original,
    record: &Path,
) {
    let evidence: Value = load("s13-repeat-draft.json");
    assert_eq!(evidence["original"], original.id);
    let identity = repeat_identity(&evidence);
    assert!(
        owner
            .network
            .repeat_payment_result(&owner.wallet, &owner.session, &owner.account, &identity,)
            .unwrap()
            .is_none()
    );
    let saved = owner
        .network
        .draft(&owner.network.token().unwrap(), &owner.account, identity.id)
        .unwrap();
    assert_ne!(saved.revision, identity.revision);
    assert_eq!(saved.parent, Some(identity.revision));
    assert_eq!(saved.selected_fee, None);
    assert!(saved.fields.memo.is_empty() && saved.fields.private_note.is_empty());
    assert_eq!(saved.fields.request_id, None);
    assert_eq!(saved.fields.rows.len(), 1);
    assert!(saved.fields.rows[0].payment == original.quote.legs[0].payment);
    assert_eq!(
        hex::encode(Sha256::digest(&saved.fields.rows[0].input)),
        evidence["current_receiving_sha256"]
    );
    save_at(
        &record.join("s13-resumed-exact-edited-draft.json"),
        &json!({
            "id": identity.id, "parent": identity.revision, "revision": saved.revision,
            "retained_fee_atoms": saved.selected_fee,
            "kept_exact_receiver_asset_and_amount": true,
        }),
    );
    review_draft(
        owner,
        client,
        original,
        record,
        &evidence,
        identity,
        saved.revision,
    );
}

fn review_draft(
    owner: &Owner,
    client: &Arc<RuntimeClient>,
    original: &Original,
    record: &Path,
    evidence: &Value,
    identity: NativeRepeatDraftId,
    revision: Id,
) {
    let saved = owner
        .network
        .draft(&owner.network.token().unwrap(), &owner.account, identity.id)
        .unwrap();
    assert_eq!(saved.revision, revision);
    assert_eq!(saved.selected_fee, None);
    let fee = 2u64;
    let inputs = [saved.signed_receiving_input(&owner.account).unwrap()];
    let plan = owner
        .network
        .plan_send(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            identity.id,
            revision,
            &inputs,
            SendChoices {
                maximum: false,
                fee: FeeChoice::Custom {
                    atoms: fee.to_string(),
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
    assert_ne!(review.original_id(), original.id);
    assert!(matches!(
        client.load(review.original_id()),
        Err(ClientError::Io | ClientError::PrivateFile)
    ));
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
                assert_eq!(view.payment.atoms, principal().to_string());
                assert_eq!(view.cec_fee.atoms, fee.to_string());
                assert_eq!(
                    view.total_cec_funding.atoms,
                    (principal() + fee).to_string()
                );
                assert!(view.recipient_message.is_empty());
                save_at(&record.join("s13-separate-exact-review.json"), view);
            },
        )
        .unwrap();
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
        .unwrap();
    let route = approved.original();
    let second = route.load_original().unwrap();
    let TypedRuntimeCommand::ContactPayment {
        operation: WalletCommand::Confirm { command_id, quote },
    } = second.command()
    else {
        panic!("ordinary Confirm required")
    };
    assert_eq!(command_id, route.local_request_id());
    assert_ne!(command_id, &original.id);
    assert_ne!(route.request_sha256_hex(), original.request_sha256);
    assert_eq!(quote.legs.len(), 1);
    assert!(quote.legs[0].payment == original.quote.legs[0].payment);
    assert_eq!(quote.fee, fee);
    assert!(quote.memo.is_empty() && quote.request_id.is_none());
    assert!(
        route
            .recorded_response_with_client(client)
            .unwrap()
            .is_none()
    );
    save_at(
        &record.join("s13-separate-approval.json"),
        &json!({
            "cold_process": std::process::id(),
            "old_original": original.id,
            "new_original": command_id,
            "new_request_sha256": route.request_sha256_hex(),
            "discarded_original_draft": evidence["original_draft"],
            "recovered_repeat_id": identity.id,
            "recovered_repeat_revision": identity.revision,
            "explicitly_reviewed_revision": revision,
            "unselected_fee_refused": true,
            "stale_revision_refused": true,
            "durable_original": true,
            "financial_dispatch_counts": client.financial_dispatch_counts(),
        }),
    );
    refuse_pending(owner, client, command_id, record);
}
