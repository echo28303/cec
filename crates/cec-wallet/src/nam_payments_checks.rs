//! Focused refusal checks using the first real owner payment and its genuine
//! native history. Mutated frames never supply monetary credit or finality.
use crate::{
    nam_payments_native::{Check, Owner, Run},
    pndr_envelope::{self, DeliveryGrant, PinnedWorker},
    pndr_import_history::{self, HistoryPaths},
    pndr_owner_setup as setup,
    pndr_seal::{self, PinnedSealWorker},
    wallet_store::{
        CurrentState, pndr_import::ImportDisposition, pndr_send_store::SignedOutboxData,
    },
};
use cec_abci::incremental::VerifiedIncremental;
use cec_core::Id;
use cec_crypto::pndr_nd1::Context;
use cec_nam::private::Payload;
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

fn ck<T, E>(value: Result<T, E>, class: &str) -> Check<T> {
    value.map_err(|_| class.into())
}
fn need(value: bool, class: &str) -> Check {
    if value { Ok(()) } else { Err(class.into()) }
}
fn id(value: &str) -> Check<Id> {
    ck(ck(hex::decode(value), "CHECK_HEX")?.try_into(), "CHECK_ID")
}
fn save(run: &Run, name: &str, value: &Value) -> Check {
    let raw = ck(serde_json::to_vec(value), "CHECK_ENCODE")?;
    let path = run.root.join(name);
    if path.exists() {
        need(
            ck(setup::read(&path, raw.len()), "CHECK_RETAINED")?.as_slice() == raw,
            "CHECK_RETAINED_CHANGED",
        )
    } else {
        ck(setup::write_new(&path, &raw), "CHECK_WRITE")
    }
}
fn workers(run: &Run) -> Check<(PinnedWorker, PinnedSealWorker)> {
    let open = run.role("envelope")?;
    let seal = run.role("seal")?;
    Ok((
        ck(
            PinnedWorker::pin(&open.path, id(&open.sha256_hex)?),
            "CHECK_OPEN_PIN",
        )?,
        ck(
            PinnedSealWorker::pin(&seal.path, id(&seal.sha256_hex)?),
            "CHECK_SEAL_PIN",
        )?,
    ))
}
fn first_command(run: &Run) -> Check<Id> {
    let row: Value = ck(
        serde_json::from_slice(&ck(
            setup::read(&run.root.join("send-0-retained.json"), 65536),
            "CHECK_SEND_RECORD",
        )?),
        "CHECK_SEND_RECORD_JSON",
    )?;
    id(row["native_command"].as_str().ok_or("CHECK_COMMAND")?)
}
fn advance(
    run: &Run,
    owner: &mut Owner,
    config: &Value,
    target: u64,
) -> Check<Option<VerifiedIncremental>> {
    if target == owner.view.height() {
        return Ok(None);
    }
    need(target > owner.view.height(), "CHECK_HISTORY_NO_REWIND")?;
    let helper = run.role("helper")?;
    let engine = PathBuf::from(
        config["engine_genesis"]["path"]
            .as_str()
            .ok_or("CHECK_ENGINE_PATH")?,
    );
    let blocks = PathBuf::from(
        config["history_blocks"]
            .as_str()
            .ok_or("CHECK_BLOCKS_PATH")?,
    );
    let pages = PathBuf::from(config["public_pages"].as_str().ok_or("CHECK_PAGES_PATH")?);
    let view = ck(
        pndr_import_history::advance_until(
            &mut owner.wallet,
            &run.genesis,
            &HistoryPaths {
                helper: &helper.path,
                engine_genesis: &engine,
                blocks: &blocks,
                pages: &pages,
            },
            target,
            Instant::now() + Duration::from_secs(180),
        ),
        "CHECK_AUTHENTICATED_HISTORY",
    )?;
    Ok(Some(std::mem::replace(&mut owner.view, view)))
}
fn grant(owner: &mut Owner, context: &Context, payload: &Payload) -> Check<DeliveryGrant> {
    let ring = ck(owner.wallet.store.pndr_ring(), "CHECK_RETAINED_GRANTS")?;
    let row = ring
        .iter()
        .find(|row| row.context.as_slice() == context.encode().as_slice())
        .ok_or("CHECK_SELECTED_GRANT")?;
    need(
        row.recipient == payload.association.recipient
            && row.delivery_key == payload.association.delivery_key
            && row.recovery_key == payload.association.recovery_key,
        "CHECK_AUTHENTICATED_GRANT",
    )?;
    Ok(DeliveryGrant::new(
        row.seed.ok_or("CHECK_RETAINED_DELIVERY_KEY")?,
        context.clone(),
        payload.association.clone(),
    ))
}
fn unchanged_pending(
    owner: &mut Owner,
    row: &SignedOutboxData,
    inputs: &[Id],
    generation: u64,
    notes: usize,
) -> Check {
    need(
        owner.wallet.store.generation() == generation,
        "CHECK_NO_PARTIAL_PRIVATE_COMMIT",
    )?;
    need(
        ck(owner.wallet.store.nam_notes(None, 128), "CHECK_NOTES")?.len() == notes,
        "CHECK_NO_PARTIAL_CHANGE_CREDIT",
    )?;
    need(
        ck(
            owner.wallet.store.state_data(&row.tx),
            "CHECK_OPERATION_STATE",
        )?
        .is_some_and(|state| state.state != CurrentState::Checkpointed),
        "CHECK_NOT_FALSE_COMPLETE",
    )?;
    for nf in inputs {
        need(
            ck(owner.wallet.store.lock_data(nf), "CHECK_INPUT_LOCK")?.is_some(),
            "CHECK_CONSUMED_INPUT_STAYS_GUARDED",
        )?;
    }
    Ok(())
}

/// Exercise the actual retained confirmation boundary without changing trusted
/// provider time or creating another payment. Future time is supplied only to
/// the ordinary call whose responsibility is initial-admission quote expiry.
fn confirmations(run: &Run, alice: &mut Owner, config: &Value, command: Id) -> Check {
    use crate::{pndr_contact_runtime::ContactRuntime, pndr_send_contact::PinnedContactWorker};
    use cec_crypto::pndr_contacts::RequestContext;
    let operation = ck(
        alice.wallet.store.pndr_workflow_operations(None, 32),
        "CHECK_ACTUAL_OWNER_OPERATIONS",
    )?
    .into_iter()
    .find(|operation| operation.native_command == command)
    .ok_or("CHECK_ACTUAL_CONFIRMED_OPERATION")?;
    let worker = run.role("contact")?;
    let context = alice.view.context();
    let contact = ContactRuntime {
        own_root: id(config["own_contact_root_hex"]
            .as_str()
            .ok_or("CHECK_OWN_CONTACT_ROOT")?)?,
        change_root: id(config["own_change_root_hex"]
            .as_str()
            .ok_or("CHECK_OWN_CHANGE_ROOT")?)?,
        context: RequestContext {
            network: context.network,
            config: context.config,
            profile: context.profile,
            genesis: alice.view.genesis_hash(),
        },
        worker: ck(
            PinnedContactWorker::pin(&worker.path, id(&worker.sha256_hex)?),
            "CHECK_CURRENT_CONTACT_WORKER",
        )?,
    };
    let generation = alice.wallet.store.generation();
    let metadata = ck(
        alice.wallet.store.metadata(),
        "CHECK_CURRENT_OWNER_METADATA",
    )?;
    let counters = (
        metadata.operation_count,
        metadata.intent_count,
        metadata.active_ordinary,
    );
    let mut fresh = [0; 16];
    OsRng.fill_bytes(&mut fresh);
    need(
        fresh != operation.command
            && ck(
                alice.wallet.store.pndr_workflow_operation(&fresh),
                "CHECK_FRESH_CONFIRMATION_ID",
            )?
            .is_none(),
        "CHECK_FRESH_COMMAND_NOT_RETAINED",
    )?;
    let expired_at = operation.delivery().valid_until;
    need(
        matches!(
            contact.confirm(
                &mut alice.wallet,
                &alice.view,
                &hex::encode(fresh),
                operation.delivery(),
                expired_at
            ),
            Err(crate::WalletError::Request)
        ),
        "CHECK_EXPIRED_UNACCEPTED_QUOTE_REFUSED",
    )?;
    need(
        ck(
            alice.wallet.store.pndr_workflow_operation(&fresh),
            "CHECK_NO_EXPIRED_OPERATION",
        )?
        .is_none(),
        "CHECK_EXPIRED_QUOTE_NO_NEW_OPERATION",
    )?;
    let (retained, is_new) = ck(
        contact.confirm(
            &mut alice.wallet,
            &alice.view,
            &hex::encode(operation.command),
            operation.delivery(),
            expired_at,
        ),
        "CHECK_EXPIRED_EXACT_ACCEPTED_CONTINUATION",
    )?;
    need(
        !is_new && retained == operation,
        "CHECK_ACCEPTED_EXACT_OPERATION_RETAINED",
    )?;
    for field in 0..7 {
        let mut changed = operation.delivery().clone();
        match field {
            0 => {
                let mut asset = id(&changed
                    .legs
                    .last()
                    .ok_or("CHECK_LATE_LEG")?
                    .payment
                    .asset_hex)?;
                asset[0] ^= 1;
                changed
                    .legs
                    .last_mut()
                    .ok_or("CHECK_LATE_LEG")?
                    .payment
                    .asset_hex = hex::encode(asset);
            }
            1 => {
                changed
                    .legs
                    .last_mut()
                    .ok_or("CHECK_LATE_LEG")?
                    .payment
                    .amount += 1
            }
            2 => changed.fee = changed.fee.checked_add(1).ok_or("CHECK_QUOTE_FEE")?,
            3 => {
                let mut root = id(&changed
                    .legs
                    .last()
                    .ok_or("CHECK_LATE_LEG")?
                    .payment
                    .root_hex)?;
                root[0] ^= 1;
                changed
                    .legs
                    .last_mut()
                    .ok_or("CHECK_LATE_LEG")?
                    .payment
                    .root_hex = hex::encode(root);
            }
            4 => {
                let mut context = id(&changed.genesis_hex)?;
                context[0] ^= 1;
                changed.genesis_hex = hex::encode(context);
            }
            5 => {
                changed
                    .legs
                    .last_mut()
                    .ok_or("CHECK_LATE_LEG")?
                    .bundle_generation += 1
            }
            _ => changed.legs.swap(1, 3),
        }
        need(
            matches!(
                contact.confirm(
                    &mut alice.wallet,
                    &alice.view,
                    &hex::encode(operation.command),
                    &changed,
                    expired_at
                ),
                Err(crate::WalletError::Request)
            ),
            "CHECK_ACCEPTED_CONFIRMATION_SUBSTITUTION_REFUSED",
        )?;
    }
    let metadata = ck(
        alice.wallet.store.metadata(),
        "CHECK_UNCHANGED_OWNER_METADATA",
    )?;
    need(
        (
            metadata.operation_count,
            metadata.intent_count,
            metadata.active_ordinary,
        ) == counters
            && alice.wallet.store.generation() == generation,
        "CHECK_CONFIRMATION_REFUSALS_NO_WRITE_OR_NEW_OBLIGATION",
    )?;
    Ok(())
}

/// Run before ordinary Alice completion and ordinary Bob discovery/import.
pub(super) fn after_first(run: &Run, target: u64) -> Check {
    let command = first_command(run)?;
    let config = run.config(0, target, true)?;
    let mut alice = run.published(0, &config)?;
    let mut stale = advance(run, &mut alice, &config, target)?;
    let outbox = ck(
        alice.wallet.store.pndr_outbox(&command),
        "CHECK_ACTUAL_OUTBOX",
    )?
    .ok_or("CHECK_MISSING_OUTBOX")?;
    let request = ck(
        alice.wallet.store.pndr_send_request(&command),
        "CHECK_ACTUAL_REQUEST",
    )?
    .ok_or("CHECK_MISSING_REQUEST")?;
    let intent = ck(
        alice.wallet.store.intent_data(&command),
        "CHECK_ACTUAL_INTENT",
    )?;
    ck(
        alice.wallet.pndr_test_late_invalid_creation(&request),
        "CHECK_LATE_INVALID_POLICY_NO_PARTIAL_FLOORS",
    )?;
    confirmations(run, &mut alice, &config, command)?;
    let frames = ck(
        alice.wallet.store.pndr_frames(&command),
        "CHECK_ACTUAL_FRAMES",
    )?
    .ok_or("CHECK_MISSING_FRAMES")?;
    need(
        frames.len() >= 3 && outbox.outputs.last().map(|output| output.role) == Some(2),
        "CHECK_REAL_LATER_CHANGE",
    )?;
    need(
        ck(
            alice.view.applied(&outbox.tx),
            "CHECK_ACTUAL_NATIVE_INCLUSION",
        )?
        .is_some(),
        "CHECK_ACTUAL_NATIVE_INCLUSION",
    )?;
    let (worker, seal) = workers(run)?;
    let generation = alice.wallet.store.generation();
    let notes = ck(
        alice.wallet.store.nam_notes(None, 128),
        "CHECK_INITIAL_NOTES",
    )?
    .len();
    let included = ck(
        alice
            .wallet
            .pndr_inspect_inclusion(&mut alice.view, &run.genesis.crypto(), command),
        "CHECK_NATIVE_INCLUSION_TOKEN",
    )?;
    need(
        alice
            .wallet
            .pndr_test_complete_with_frames(
                &mut alice.view,
                included,
                command,
                &frames[..frames.len() - 1],
                &worker,
            )
            .is_err(),
        "CHECK_MISSING_LATER_CHANGE_REFUSED",
    )?;
    unchanged_pending(&mut alice, &outbox, &intent.inputs, generation, notes)?;
    let mut corrupt = frames.clone();
    let last = corrupt.last_mut().ok_or("CHECK_LATER_FRAME")?;
    *last.note.last_mut().ok_or("CHECK_NONEMPTY_FRAME")? ^= 1;
    let included = ck(
        alice
            .wallet
            .pndr_inspect_inclusion(&mut alice.view, &run.genesis.crypto(), command),
        "CHECK_NATIVE_INCLUSION_TOKEN",
    )?;
    need(
        alice
            .wallet
            .pndr_test_complete_with_frames(&mut alice.view, included, command, &corrupt, &worker)
            .is_err(),
        "CHECK_INVALID_LATER_CHANGE_REFUSED",
    )?;
    unchanged_pending(&mut alice, &outbox, &intent.inputs, generation, notes)?;
    if let Some(stale) = stale.as_mut() {
        need(
            alice.wallet.pndr_eligible(stale, intent.inputs[0]).is_err(),
            "CHECK_STALE_NATIVE_HISTORY_REFUSED",
        )?;
    }
    for nf in &intent.inputs {
        need(
            ck(alice.view.spend(nf), "CHECK_CURRENT_INPUT_SPENT")? == Some(outbox.tx)
                && ck(alice.wallet.store.lock_data(nf), "CHECK_CURRENT_INPUT_LOCK")?.is_some(),
            "CHECK_NATIVE_SPENT_PRIVATE_LOCKED",
        )?;
        need(
            alice.wallet.pndr_eligible(&mut alice.view, *nf).is_err(),
            "CHECK_SPENT_LOCKED_INELIGIBLE",
        )?;
    }
    for (name, field) in [("delivery_key", 0), ("recovery_key", 1), ("role", 2)] {
        let mut changed = outbox.clone();
        if field == 2 {
            changed.outputs[6].role = 1;
        } else {
            let mut p = ck(
                Payload::decode(&changed.outputs[6].payload),
                "CHECK_PAYLOAD",
            )?;
            if field == 0 {
                p.association.delivery_key[0] ^= 1;
            } else {
                p.association.recovery_key[0] ^= 1;
            }
            changed.outputs[6].payload = ck(p.encode(), "CHECK_PAYLOAD_ENCODE")?.to_vec();
        }
        need(
            alice
                .wallet
                .store
                .pndr_test_validate_outbox_row(&command, &changed)
                .is_err(),
            &format!("CHECK_OUTBOX_{name}_REFUSED"),
        )?;
        unchanged_pending(&mut alice, &outbox, &intent.inputs, generation, notes)?;
    }
    let original = ck(
        Payload::decode(&outbox.outputs[1].payload),
        "CHECK_RECIPIENT_PAYLOAD",
    )?;
    let alice_owner = ck(alice.wallet.nam_owner(), "CHECK_SENDER_OWNER")?;
    drop(alice);
    let config = run.config(1, target, false)?;
    let mut bob = run.published(1, &config)?;
    advance(run, &mut bob, &config, target)?;
    need(
        ck(bob.wallet.store.nam_notes(None, 128), "CHECK_BOB_NOTES")?.is_empty(),
        "CHECK_BOB_STARTS_WITH_ZERO_NOTES",
    )?;
    let context = ck(
        Context::decode(&request.legs[1].recipient.context),
        "CHECK_RECIPIENT_CONTEXT",
    )?;
    let receiving = grant(&mut bob, &context, &original)?;
    need(
        pndr_envelope::open(
            &worker,
            &receiving,
            &frames[3].note,
            Duration::from_secs(30),
        )
        .is_err(),
        "CHECK_BOB_CANNOT_OPEN_CAROL_SIBLING_OUTPUT",
    )?;
    let mut refusals = Vec::new();
    for index in 0..5 {
        let mut changed = original.clone();
        let name = match index {
            0 => {
                changed.opening.asset[0] ^= 0x80;
                "wrong_asset"
            }
            1 => {
                changed.opening.amount = changed
                    .opening
                    .amount
                    .checked_add(1)
                    .ok_or("CHECK_AMOUNT")?;
                "wrong_amount"
            }
            2 => {
                need(
                    changed.opening.owner != alice_owner,
                    "CHECK_DISTINCT_OWNERS",
                )?;
                changed.opening.owner = alice_owner;
                "wrong_owner"
            }
            3 => {
                changed.output_index = 3;
                "wrong_output_locator"
            }
            _ => {
                changed.context[0] ^= 1;
                "wrong_native_context"
            }
        };
        let encoded = ck(changed.encode(), "CHECK_MUTANT_ENCODE")?;
        let sealed = ck(
            pndr_seal::seal(
                &seal,
                &request.legs[1].recipient.key,
                &encoded,
                &context,
                Duration::from_secs(30),
            ),
            "CHECK_MUTANT_REAL_ENCRYPTION",
        )?;
        // Establish actual successful HPKE authentication before exercising the
        // native owner/history association. An AEAD failure is not this case.
        let opened = ck(
            pndr_envelope::open(&worker, &receiving, sealed.frame(), Duration::from_secs(30)),
            "CHECK_MUTANT_DECRYPTABLE",
        )?;
        need(
            ck(opened.payload(), "CHECK_MUTANT_CURRENT_PAYLOAD")? == changed,
            "CHECK_MUTANT_EXACT_PLAINTEXT",
        )?;
        let result =
            bob.wallet
                .pndr_intake(&mut bob.view, name.as_bytes(), sealed.frame(), &worker);
        match result {
            Err(_) => need(index == 2 || index == 4, "CHECK_CORRECT_REFUSAL_BOUNDARY")?,
            Ok(sequence) => {
                need(
                    index != 2 && index != 4,
                    "CHECK_OWNER_CONTEXT_REFUSED_AT_INTAKE",
                )?;
                let plan = ck(
                    bob.wallet.pndr_prepare(
                        &mut bob.view,
                        sequence,
                        &worker,
                        &run.genesis.crypto(),
                    ),
                    "CHECK_NATIVE_MUTANT_PREPARE",
                )?;
                need(
                    plan.disposition() == ImportDisposition::Refused,
                    "CHECK_NATIVE_ASSOCIATION_REFUSED",
                )?;
                need(
                    ck(bob.wallet.pndr_commit(plan), "CHECK_MUTANT_REFUSAL_COMMIT")?
                        == ImportDisposition::Refused,
                    "CHECK_MUTANT_NO_CREDIT",
                )?;
                ck(
                    bob.wallet.refresh_view(&mut bob.view),
                    "CHECK_MUTANT_REFRESH",
                )?;
            }
        }
        need(
            ck(bob.wallet.store.nam_notes(None, 128), "CHECK_NO_BOB_CREDIT")?.is_empty(),
            "CHECK_REFUSALS_GRANT_ZERO_NOTES",
        )?;
        refusals.push(name);
    }
    save(
        run,
        "checks-after-first.json",
        &json!({"status":"PASS","transaction":hex::encode(outbox.tx),"authenticated_height":target,
        "decryptable_private_association_refusals":refusals,"missing_later_change_holds_all_inputs":true,"corrupt_later_change_no_partial_credit":true,
        "outbox_selected_delivery_recovery_key_and_role_refusals":true,"spent_locked_inputs_ineligible":true,"stale_native_selection_refused":stale.is_some(),"bob_credit_before_ordinary_discovery":0,
        "expired_unaccepted_quote_refused":true,"expired_exact_accepted_command_retained":true,
        "accepted_confirmation_substitution_refusals":["later_asset","later_amount","fee","later_recipient","context","later_key_generation","order"],
        "late_invalid_policy_and_floor_batch_no_partial_update":true,"wrong_recipient_sibling_open_refused":true,
        "confirmation_checks_create_no_operation_intent_proof_or_private_generation":true}),
    )
}

/// Run after both ordinary recipients have imported M, before Carol spends.
pub(super) fn after_receive(run: &Run, target: u64) -> Check {
    let command = first_command(run)?;
    let config = run.config(0, target, true)?;
    let mut alice = run.published(0, &config)?;
    let outbox = ck(
        alice.wallet.store.pndr_outbox(&command),
        "CHECK_ACTUAL_OUTBOX",
    )?
    .ok_or("CHECK_MISSING_OUTBOX")?;
    let request = ck(
        alice.wallet.store.pndr_send_request(&command),
        "CHECK_ACTUAL_REQUEST",
    )?
    .ok_or("CHECK_MISSING_REQUEST")?;
    let intent = ck(
        alice.wallet.store.intent_data(&command),
        "CHECK_ACTUAL_INTENT",
    )?;
    for nf in &intent.inputs {
        need(
            ck(alice.wallet.store.lock_data(nf), "CHECK_FINISHED_LOCK")?.is_none()
                && ck(alice.view.spend(nf), "CHECK_SPENT_INPUT")? == Some(outbox.tx)
                && alice.wallet.pndr_eligible(&mut alice.view, *nf).is_err(),
            "CHECK_FINISHED_INPUT_SPENT_UNLOCKED_INELIGIBLE",
        )?;
    }
    let native = ck(
        alice.wallet.store.nam_notes(None, 128),
        "CHECK_NATIVE_NOTES",
    )?
    .into_iter()
    .find(|n| {
        n.internal
            && n.opening()
                .is_ok_and(|o| o.asset == cec_nam::note::NATIVE && o.amount > 2)
    })
    .ok_or("CHECK_NATIVE_CHANGE")?;
    let native_amount = ck(native.opening(), "CHECK_NATIVE_OPENING")?.amount;
    let leg = ck(
        crate::NamPaymentLeg::new(
            cec_nam::note::NATIVE,
            ck(alice.wallet.nam_owner(), "CHECK_OWNER")?.bytes(),
            "1",
        ),
        "CHECK_NATIVE_LEG",
    )?;
    let native_request = ck(
        crate::NamPaymentRequest::new(alice.view.context().network, vec![leg], "1"),
        "CHECK_NATIVE_REQUEST",
    )?;
    let generation = alice.wallet.store.generation();
    let (selected, changes) = ck(
        alice
            .wallet
            .pndr_test_select_nam(&mut alice.view, &native_request),
        "CHECK_SHARED_CEC_SELECTION",
    )?;
    need(
        selected == vec![native.nullifier]
            && changes == vec![(cec_nam::note::NATIVE, native_amount - 2)]
            && alice.wallet.store.generation() == generation,
        "CHECK_CEC_PAYMENT_FEE_COUNTED_ONCE",
    )?;
    drop(alice);
    let config = run.config(2, target, false)?;
    let mut carol = run.published(2, &config)?;
    let before = ck(carol.wallet.store.nam_notes(None, 128), "CHECK_CAROL_NOTES")?;
    need(
        before.len() == 2
            && before
                .iter()
                .all(|n| n.origin == outbox.tx && matches!(n.output_index, 2 | 3)),
        "CHECK_CAROL_ACTUAL_LATER_OUTPUTS",
    )?;
    let mut legs = Vec::new();
    for note in &before {
        let opening = ck(note.opening(), "CHECK_CAROL_OPENING")?;
        need(
            opening.asset != cec_nam::note::NATIVE,
            "CHECK_NO_CEC_ALLOCATION",
        )?;
        drop(ck(
            carol.wallet.pndr_eligible(&mut carol.view, note.nullifier),
            "CHECK_ACTUAL_TOKEN_ELIGIBLE",
        )?);
        legs.push(ck(
            crate::NamPaymentLeg::new(opening.asset, opening.owner.bytes(), "1"),
            "CHECK_TOKEN_LEG",
        )?);
    }
    let generation = carol.wallet.store.generation();
    let mut funding = ck(
        crate::NamPaymentRequest::new(carol.view.context().network, legs, "1"),
        "CHECK_BOTH_TOKEN_REQUEST",
    )?;
    need(
        matches!(
            carol.wallet.pndr_test_select_nam(&mut carol.view, &funding),
            Err(crate::WalletError::Insufficient)
        ),
        "CHECK_TOKENS_CANNOT_FUND_CEC_FEE",
    )?;
    funding.fee = 0;
    let (mut selected, changes) = ck(
        carol.wallet.pndr_test_select_nam(&mut carol.view, &funding),
        "CHECK_ZERO_FEE_BOTH_TOKENS",
    )?;
    let mut actual = before.iter().map(|n| n.nullifier).collect::<Vec<_>>();
    actual.sort();
    selected.sort();
    need(
        selected == actual && changes.len() == 2 && carol.wallet.store.generation() == generation,
        "CHECK_BOTH_ACTUAL_TOKEN_INPUTS_NO_CEC_OR_RESERVATION",
    )?;
    let mut insufficient = funding.clone();
    insufficient.legs.last_mut().ok_or("CHECK_LATE_LEG")?.amount = u64::MAX;
    need(
        carol
            .wallet
            .pndr_test_select_nam(&mut carol.view, &insufficient)
            .is_err(),
        "CHECK_INSUFFICIENT_LATER_ASSET",
    )?;
    let mut oversized = funding.clone();
    oversized.legs = vec![oversized.legs[0].clone(); cec_nam::note::OUTPUTS];
    need(
        carol
            .wallet
            .pndr_test_select_nam(&mut carol.view, &oversized)
            .is_err(),
        "CHECK_FINAL_OUTPUT_SET_TOO_LARGE",
    )?;
    need(
        carol.wallet.store.generation() == generation
            && before.iter().all(|n| {
                carol
                    .wallet
                    .store
                    .lock_data(&n.nullifier)
                    .is_ok_and(|l| l.is_none())
            }),
        "CHECK_FAILED_WHOLE_FUNDING_NO_PARTIAL_RESERVATIONS",
    )?;
    let pages = PathBuf::from(config["public_pages"].as_str().ok_or("CHECK_PAGES")?);
    let mut stale = ck(
        VerifiedIncremental::restore(
            &run.genesis,
            ck(carol.wallet.store.joint_head(), "CHECK_JOINT")?,
            &pages,
        ),
        "CHECK_STALE_VIEW",
    )?;
    let original = ck(
        Payload::decode(&outbox.outputs[2].payload),
        "CHECK_LATE_RECIPIENT_PAYLOAD",
    )?;
    let context = ck(
        Context::decode(&request.legs[2].recipient.context),
        "CHECK_LATE_RECIPIENT_CONTEXT",
    )?;
    let receiving = grant(&mut carol, &context, &original)?;
    let (worker, seal) = workers(run)?;
    let bytes = ck(original.encode(), "CHECK_ALIAS_PAYLOAD")?;
    for alias in 0..2 {
        let sealed = ck(
            pndr_seal::seal(
                &seal,
                &request.legs[2].recipient.key,
                &bytes,
                &context,
                Duration::from_secs(30),
            ),
            "CHECK_ALIAS_REAL_ENCRYPTION",
        )?;
        let opened = ck(
            pndr_envelope::open(&worker, &receiving, sealed.frame(), Duration::from_secs(30)),
            "CHECK_ALIAS_REAL_DECRYPTION",
        )?;
        need(
            ck(opened.payload(), "CHECK_ALIAS_PLAINTEXT")? == original,
            "CHECK_ALIAS_EXACT_CANONICAL_NOTE",
        )?;
        let sequence = ck(
            carol.wallet.pndr_intake(
                &mut carol.view,
                format!("same-current-note-alias-{alias}").as_bytes(),
                sealed.frame(),
                &worker,
            ),
            "CHECK_ALIAS_INTAKE",
        )?;
        let plan = ck(
            carol
                .wallet
                .pndr_prepare(&mut carol.view, sequence, &worker, &run.genesis.crypto()),
            "CHECK_ALIAS_AUTHENTICATED_PREPARE",
        )?;
        need(
            ck(carol.wallet.pndr_commit(plan), "CHECK_ALIAS_COMMIT")?
                == ImportDisposition::Imported,
            "CHECK_ALIAS_VALID_IMPORT",
        )?;
        ck(
            carol.wallet.refresh_view(&mut carol.view),
            "CHECK_ALIAS_REFRESH",
        )?;
        need(
            ck(carol.wallet.store.nam_notes(None, 128), "CHECK_ALIAS_NOTES")? == before,
            "CHECK_ALIAS_ADDS_NO_CREDIT_TWO_DISTINCT_NOTES_STAY",
        )?;
    }
    need(
        carol.wallet.pndr_eligible(&mut stale, actual[0]).is_err(),
        "CHECK_STALE_PRIVATE_GENERATION_REFUSED",
    )?;
    save(
        run,
        "checks-after-receive.json",
        &json!({"status":"PASS","transaction":hex::encode(outbox.tx),"authenticated_height":target,
        "actual_imported_nullifiers":actual.iter().map(hex::encode).collect::<Vec<_>>(),"canonical_note_count":2,"duplicate_new_ciphertexts":2,
        "actual_two_token_selection_no_cec":true,"positive_fee_without_cec_refused":true,"insufficient_later_asset_no_partial_reservation":true,
        "oversized_final_outputs_no_partial_reservation":true,"stale_private_generation_refused":true,"native_amount_fee_counted_once":true}),
    )
}
