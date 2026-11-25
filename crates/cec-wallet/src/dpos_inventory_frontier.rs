//! V2 current projection over the actual checked public owner and complete
//! streamed private archive. No lifetime-sized public or private map is built.
use super::*;
use crate::wallet_store::dpos_owner_store::ClaimData;
use cec_nam::{note::FieldBytes, operation::Candidate};

fn payment(
    store: &mut WalletStore,
    view: &mut impl DposRecoveryView,
    tx: Id,
) -> Result<cec_ledger::paged_state::PublicPaymentRow> {
    let position = store.payment_position(&tx)?.ok_or(WalletError::History)?;
    let row = view.payment(position.global_index)?;
    if row.tx != tx
        || view.applied(&tx)? != Some((row.height, row.index))
        || (position.height, position.index, position.first_position)
            != (row.height, row.index, row.first_position)
    {
        return Err(WalletError::History);
    }
    Ok(row)
}

fn note(
    store: &mut WalletStore,
    view: &mut impl DposRecoveryView,
    genesis: &cec_ledger::Ledger,
    secret: FieldBytes,
    nf: Id,
) -> Result<NamNoteData> {
    let note = store.nam_note(&nf)?.ok_or(WalletError::Note)?;
    let opening = note.opening()?;
    let owner = cec_nam::note::owner(secret.field()).map_err(|_| WalletError::Note)?;
    let association = store.pndr_association(&nf)?.ok_or(WalletError::Note)?;
    if opening.owner != FieldBytes::from_field(owner)
        || opening
            .nullifier(secret.field())
            .map_err(|_| WalletError::Note)?
            .bytes()
            != nf
        || note.nullifier != nf
        || view.commitment(note.position)? != note.commitment
        || association.nullifier != nf
        || association.commitment != note.commitment
        || association.position != note.position
        || association.tid != note.origin
        || association.output_index != note.output_index
        || association.network != genesis.context().network
        || association.genesis != genesis.genesis_hash()
        || association.profile != genesis.context().profile
    {
        return Err(WalletError::Note);
    }
    let accepted = if note.origin == genesis.genesis_hash() {
        if note.internal
            || note.position != u64::from(note.output_index)
            || association.accepted_height != 0
            || genesis
                .descriptor()
                .nam_genesis()
                .opening(note.position as usize)
                .map_err(|_| WalletError::Note)?
                != opening
        {
            return Err(WalletError::Note);
        }
        genesis.state_hash()
    } else {
        let row = payment(store, view, note.origin)?;
        crate::wallet_store::pndr_recovery::validate_nam_note_inclusion(
            &note,
            &association,
            &row,
            genesis.descriptor().nam_context(),
        )?;
        view.state_hash_at(row.height)?
    };
    if accepted != association.accepted_state {
        return Err(WalletError::History);
    }
    Ok(note)
}

fn liquid_output(
    store: &mut WalletStore,
    view: &mut impl DposRecoveryView,
    genesis: &cec_ledger::Ledger,
    secret: FieldBytes,
    row: &cec_ledger::paged_state::PublicPaymentRow,
    opening: &cec_nam::note::Opening,
    index: u16,
) -> Result<()> {
    let nf = opening
        .nullifier(secret.field())
        .map_err(|_| WalletError::Note)?
        .bytes();
    let note = note(store, view, genesis, secret, nf)?;
    if note.opening()? != *opening
        || note.origin != row.tx
        || note.output_index != index
        || !note.internal
        || row.output_positions.get(usize::from(index)) != Some(&note.position)
    {
        return Err(WalletError::Note);
    }
    Ok(())
}

/// Each scan row names one distinct canonical transaction. Checking its exact
/// key/index against the owning dense public table plus count equality proves a
/// bijection without collecting every historical index in RAM.
fn public_coverage(
    store: &mut WalletStore,
    view: &mut impl DposRecoveryView,
    genesis: &cec_ledger::Ledger,
    owner: FieldBytes,
    count: u64,
) -> Result<()> {
    if store.metadata()?.public_scan_count != count {
        return Err(WalletError::History);
    }
    let prefix = CurrentIndexKey::new(b"public-payment/")?;
    let mut cursor = None;
    let mut seen = 0u64;
    loop {
        let page = store.engine.prefix(
            prefix.as_bytes(),
            cursor.as_ref(),
            32,
            crate::indexed_store::MAX_PAGE_BYTES,
        )?;
        for (key, raw) in page.rows {
            let p: PaymentPositionData = decode(&raw)?;
            if p.global_index >= count {
                return Err(WalletError::History);
            }
            let row = view.payment(p.global_index)?;
            if current_key(b"public-payment/", &row.tx)?.as_bytes() != key
                || (p.height, p.index, p.first_position)
                    != (row.height, row.index, row.first_position)
                || view.applied(&row.tx)? != Some((row.height, row.index))
            {
                return Err(WalletError::History);
            }
            let candidate = Candidate::decode(&row.payment).map_err(|_| WalletError::Artifact)?;
            if candidate.identity().map_err(|_| WalletError::Artifact)? != row.tx
                || candidate.body.context != *genesis.descriptor().nam_context()
            {
                return Err(WalletError::History);
            }
            if let cec_nam::operation::Kind::DposClaim { statement } = &candidate.body.kind {
                let s = Statement::decode(statement).map_err(|_| WalletError::Artifact)?;
                // Public associations expose this ownership. Hidden successors
                // are instead covered by the complete private output backlinks.
                if s.action.owner_association() && s.genesis_owner == owner {
                    let plan = store
                        .dpos_transaction_plan(row.tx)?
                        .ok_or(WalletError::History)?;
                    if plan.public()? != s {
                        return Err(WalletError::History);
                    }
                }
            }
            seen = seen.checked_add(1).ok_or(WalletError::Limit)?;
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    if seen != count {
        return Err(WalletError::History);
    }
    Ok(())
}

fn capture_result_join(
    private: &crate::wallet_store::dpos_owner_store::ResultData,
    public: &ReserveResult,
    plan: Id,
    transaction: Id,
    index: u32,
    context: (Id, Id, Id),
) -> Result<()> {
    if private.plan != plan
        || private.transaction != transaction
        || private.index != index
        || private.binding != context.0
        || private.profile != context.1
        || private.nam_context != context.2
        || !private.matches(public)
    {
        return Err(WalletError::History);
    }
    Ok(())
}

fn ordinary_operation_kind(kind: &cec_nam::operation::Kind) -> Result<()> {
    if !matches!(
        kind,
        cec_nam::operation::Kind::Transfer | cec_nam::operation::Kind::FeeContribution { .. }
    ) {
        return Err(WalletError::History);
    }
    Ok(())
}

fn observed_spend_kind(kind: &cec_nam::operation::Kind, private_funding: bool) -> Result<()> {
    if private_funding {
        if !matches!(kind, cec_nam::operation::Kind::DposClaim { .. }) {
            return Err(WalletError::History);
        }
        Ok(())
    } else {
        ordinary_operation_kind(kind)
    }
}

fn plans(
    store: &mut WalletStore,
    view: &mut impl DposRecoveryView,
    genesis: &cec_ledger::Ledger,
    state: &State,
    completion: InventoryCompletion,
    secret: FieldBytes,
    domain: Domain,
) -> Result<u64> {
    let d = genesis.descriptor();
    let verifier = cec_nam::proof::Verifier::new(d.nam_context().clone(), d.nam_artifacts())
        .map_err(|_| WalletError::Artifact)?;
    let mut page = PlanPages::new(store)?;
    let mut spent_outputs = 0u64;
    while let Some(plan) = page.next(store)? {
        let witness = plan.witness(secret)?;
        let s = &witness.statement;
        let pool = common(s, state, d, domain)?;
        let status = store.dpos_status(&plan.id)?;
        let candidate = store.dpos_candidate(&plan.id)?;
        if completion == InventoryCompletion::Complete && status.confirmed.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        if !view.accepted_root(&plan.native_root)? {
            return Err(WalletError::History);
        }
        let actual = candidate
            .as_ref()
            .map(|c| view.applied(&c.id))
            .transpose()?
            .flatten();
        if status.confirmed.is_some_and(|at| Some(at) != actual) {
            return Err(WalletError::History);
        }
        if let Some(c) = &candidate {
            let raw = cec_api::decode(&c.bytes, cec_nam::operation::MAX_CANDIDATE)
                .map_err(|_| WalletError::Artifact)?;
            let parsed = Candidate::decode(&raw).map_err(|_| WalletError::Artifact)?;
            plan.check_candidate(&parsed)?;
            if parsed.identity().map_err(|_| WalletError::Artifact)? != c.id
                || status.tx != Some(c.id)
            {
                return Err(WalletError::History);
            }
            if let Some(at) = actual {
                let row = payment(store, view, c.id)?;
                if row.payment != raw || (row.height, row.index) != at {
                    return Err(WalletError::History);
                }
                // The complete checked public owner already verified this exact
                // proof and transition. Reuse that fact; pending proofs below
                // still cross the ordinary cryptographic verification boundary.
                included(s, state, pool, at.0, at.1)?;
                if status.confirmed.is_some() && s.action == Action::CaptureReserve {
                    let public = state
                        .reserve_result(pool, s.entitlement)
                        .map_err(|_| WalletError::History)?;
                    let private = store.dpos_result(&public.identity)?;
                    capture_result_join(
                        &private,
                        &public,
                        plan.id,
                        c.id,
                        at.1,
                        (s.binding, s.profile, s.nam_context),
                    )?;
                }
                if status.confirmed.is_some() {
                    if let Some(opening) = witness.payout_opening() {
                        liquid_output(store, view, genesis, secret, &row, opening, 0)?;
                    }
                    if let Some(opening) = plan.fee_change_opening()? {
                        liquid_output(
                            store,
                            view,
                            genesis,
                            secret,
                            &row,
                            &opening,
                            u16::from(witness.payout_opening().is_some()),
                        )?;
                    }
                }
            } else {
                verifier.verify(&raw).map_err(|_| WalletError::Crypto)?;
                pending(s, state, pool)?;
            }
        } else {
            if status.tx.is_some() || actual.is_some() {
                return Err(WalletError::History);
            }
            pending(s, state, pool)?;
        }
        for nf in &plan.funding {
            note(store, view, genesis, secret, *nf)?;
            match (view.spend(nf)?, actual, candidate.as_ref()) {
                (Some(tx), Some(_), Some(c)) if tx == c.id => (),
                (None, None, _) => (),
                _ => return Err(WalletError::History),
            }
        }
        for (input, nf) in witness.input_claims().iter().zip(&s.nullifiers) {
            let cm = input
                .commitment(s.binding, s.profile)
                .map_err(|_| WalletError::Crypto)?
                .bytes();
            let source = store.dpos_claim(&cm)?;
            let producer = store.dpos_plan(&source.plan)?;
            let prior = store
                .dpos_status(&source.plan)?
                .confirmed
                .ok_or(WalletError::History)?;
            if source.claim
                != plan.inputs[s
                    .nullifiers
                    .iter()
                    .position(|x| x == nf)
                    .ok_or(WalletError::History)?]
                || producer
                    .public()?
                    .outputs
                    .iter()
                    .all(|(c, _)| c.bytes() != cm)
                || actual.is_some_and(|at| at <= prior)
                || store
                    .dpos_claim_successor(nf.bytes())?
                    .is_none_or(|child| child.id != plan.id)
                || state
                    .claim_spent_checked(nf.bytes())
                    .map_err(|_| WalletError::History)?
                    != actual.is_some()
            {
                return Err(WalletError::History);
            }
        }
        for (index, output) in witness.output_claims().iter().enumerate() {
            if actual.is_none() {
                continue;
            }
            if state
                .claim_position(s.outputs[index].0)
                .map_err(|_| WalletError::History)?
                .is_none()
            {
                return Err(WalletError::History);
            }
            let nf = output
                .nullifier(s.binding, s.profile, secret.field())
                .map_err(|_| WalletError::Crypto)?
                .bytes();
            let spent = state
                .claim_spent_checked(nf)
                .map_err(|_| WalletError::History)?;
            let successor = store.dpos_claim_successor(nf)?;
            let accepted = match successor {
                Some(child) => {
                    let cs = store.dpos_status(&child.id)?;
                    let tx = cs.tx.map(|tx| view.applied(&tx)).transpose()?.flatten();
                    if tx.is_some_and(|at| actual.is_none_or(|prior| at <= prior)) {
                        return Err(WalletError::History);
                    }
                    tx.is_some()
                }
                None => false,
            };
            if spent != accepted {
                return Err(WalletError::History);
            }
            if spent {
                spent_outputs = spent_outputs.checked_add(1).ok_or(WalletError::Limit)?;
            }
        }
    }
    Ok(spent_outputs)
}

fn receipt_payment(
    view: &mut impl DposRecoveryView,
    state: &State,
    genesis: &cec_ledger::Ledger,
    tx: Id,
    bytes: &[u8],
) -> Result<Vec<u8>> {
    if cec_core::conditional::FeeGroup::is_group(bytes) {
        view.verify_fee_group_evidence(bytes)?;
        let group =
            cec_core::conditional::FeeGroup::decode(bytes).map_err(|_| WalletError::Receipt)?;
        if Candidate::decode(&group.target)
            .map_err(|_| WalletError::Receipt)?
            .identity()
            .map_err(|_| WalletError::Receipt)?
            == tx
        {
            return Ok(group.target);
        }
        return group
            .additions
            .into_iter()
            .find(|e| e.binding.contribution == tx)
            .map(|e| e.payment)
            .ok_or(WalletError::Receipt);
    }
    let height = view
        .applied(&tx)?
        .map(|at| at.0)
        .unwrap_or(state.height().checked_add(1).ok_or(WalletError::Limit)?);
    let d = genesis.descriptor();
    let baseline =
        cec_ledger::cec_roster(d, Some(state), height).map_err(|_| WalletError::Receipt)?;
    Ok(cec_core::certificate::Receipt::decode_selected_resolved(
        bytes,
        &genesis.context(),
        &baseline,
        d.limits().max_transaction_bytes,
        d.receipt_profile(),
        |tag| {
            if tag.effective_height > height {
                return Err(cec_core::Error::InvalidCertificate);
            }
            let roster = cec_ledger::cec_roster(d, Some(state), tag.effective_height)
                .map_err(|_| cec_core::Error::InvalidCertificate)?;
            if roster.authority_tag() != Some(tag) {
                return Err(cec_core::Error::InvalidCertificate);
            }
            Ok(roster)
        },
    )
    .map_err(|_| WalletError::Receipt)?
    .payment
    .to_vec())
}

fn ordinary(
    store: &mut WalletStore,
    view: &mut impl DposRecoveryView,
    genesis: &cec_ledger::Ledger,
    state: &State,
    secret: FieldBytes,
    completion: InventoryCompletion,
    staking_balance: bool,
) -> Result<Option<crate::restricted_holdings::StakingLiquidCec>> {
    audit_export_engine(&mut store.engine)?;
    audit_joint_keys(store)?;
    audit_joint_deliveries(store)?;
    store.audit_pndr_send()?;
    audit_conditional_send_history(store, view)?;
    let metadata = store.metadata()?.clone();
    if metadata.seed_only_guard || metadata.contradiction_guard {
        return Err(WalletError::RecoveryGuarded);
    }
    let mut cursor = None;
    loop {
        let page = store.history(HistoryKind::Operations, cursor.as_ref(), 32)?;
        for item in page.items {
            let HistoryItem::Operation(op) = item else {
                return Err(WalletError::Artifact);
            };
            let mut raw = Zeroizing::new(Vec::new());
            store.stream_blob(&op.bytes, &mut *raw)?;
            let c = Candidate::decode(&raw).map_err(|_| WalletError::Artifact)?;
            ordinary_operation_kind(&c.body.kind)?;
            if c.identity().map_err(|_| WalletError::Artifact)? != op.tx
                || c.body.context != *genesis.descriptor().nam_context()
                || c.body
                    .nullifiers
                    .iter()
                    .map(|nf| nf.bytes())
                    .collect::<Vec<_>>()
                    != op.candidate_scope
                || !view.accepted_root(&c.body.root.bytes())?
            {
                return Err(WalletError::History);
            }
            let actual = view.applied(&op.tx)?;
            if actual.is_some() {
                if payment(store, view, op.tx)?.payment != *raw {
                    return Err(WalletError::History);
                }
            } else {
                cec_nam::proof::Verifier::new(
                    genesis.descriptor().nam_context().clone(),
                    genesis.descriptor().nam_artifacts(),
                )
                .map_err(|_| WalletError::Artifact)?
                .verify(&raw)
                .map_err(|_| WalletError::Crypto)?;
            }
            let status = store.state_data(&op.tx)?.ok_or(WalletError::History)?;
            if status.state == CurrentState::Checkpointed && actual.is_none() {
                return Err(WalletError::History);
            }
            if completion == InventoryCompletion::Complete
                && !matches!(
                    status.state,
                    CurrentState::Checkpointed | CurrentState::ConditionalRetired
                )
            {
                return Err(WalletError::RecoveryGuarded);
            }
            for nf in &op.owned_real_inputs {
                note(store, view, genesis, secret, *nf)?;
                if !op.candidate_scope.contains(nf) {
                    return Err(WalletError::History);
                }
                if !matches!(
                    status.state,
                    CurrentState::Checkpointed | CurrentState::ConditionalRetired
                ) && store
                    .lock_data(nf)?
                    .is_none_or(|lock| lock.original != op.tx)
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    let commands = store
        .pndr_send_commands(256)?
        .into_iter()
        .collect::<BTreeSet<_>>();
    audit_sender_frame_inventory(store, &commands)?;
    for command in commands {
        let intent = store.intent_data(&command)?;
        let Some(outbox) = store.pndr_outbox(&command)? else {
            if completion == InventoryCompletion::Complete
                && !store.prepared_conditional_retired_binding(command)?
            {
                return Err(WalletError::RecoveryGuarded);
            }
            for nf in intent.inputs {
                note(store, view, genesis, secret, nf)?;
            }
            continue;
        };
        let operation = store.operation(&outbox.tx)?.ok_or(WalletError::History)?;
        if operation.owned_real_inputs != intent.inputs {
            return Err(WalletError::History);
        }
        if store
            .state_data(&outbox.tx)?
            .is_some_and(|s| s.state == CurrentState::Checkpointed)
        {
            for output in &outbox.outputs {
                let payload = cec_nam::private::Payload::decode(&output.payload)
                    .map_err(|_| WalletError::Artifact)?;
                if payload.opening.owner
                    != FieldBytes::from_field(
                        cec_nam::note::owner(secret.field()).map_err(|_| WalletError::Crypto)?,
                    )
                {
                    continue;
                }
                let nf = payload
                    .opening
                    .nullifier(secret.field())
                    .map_err(|_| WalletError::Note)?
                    .bytes();
                let n = note(store, view, genesis, secret, nf)?;
                if n.origin != outbox.tx
                    || n.output_index != payload.output_index
                    || n.opening()? != payload.opening
                {
                    return Err(WalletError::Note);
                }
            }
        }
    }
    let mut cursor = None;
    loop {
        let page = store.history(HistoryKind::Receipts, cursor.as_ref(), 32)?;
        for item in page.items {
            let HistoryItem::Receipt(record) = item else {
                return Err(WalletError::Artifact);
            };
            let op = store.operation(&record.tx)?.ok_or(WalletError::History)?;
            let mut bytes = Zeroizing::new(Vec::new());
            store.stream_blob(&record.bytes, &mut *bytes)?;
            let raw = receipt_payment(view, state, genesis, record.tx, &bytes)?;
            if record.candidate_scope != op.candidate_scope
                || !store.blob_equals(&op.bytes, &raw)?
            {
                return Err(WalletError::History);
            }
            for nf in &record.candidate_scope {
                if store.optional::<Id>(current_key(b"receipt-final/", nf)?.as_bytes())?
                    != Some(record.tx)
                {
                    return Err(WalletError::History);
                }
            }
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    let (mut held, mut reserved) = (0u128, 0u128);
    let prefix = b"p/nam-note/";
    let mut cursor = None;
    loop {
        let page = store.engine.prefix(
            prefix,
            cursor.as_ref(),
            32,
            crate::indexed_store::MAX_PAGE_BYTES,
        )?;
        for (row_key, _) in page.rows {
            let nullifier: Id = row_key
                .strip_prefix(prefix)
                .ok_or(WalletError::History)?
                .try_into()
                .map_err(|_| WalletError::History)?;
            let n = note(store, view, genesis, secret, nullifier)?;
            if let Some(tx) = view.spend(&n.nullifier)? {
                let local = store
                    .operation(&tx)?
                    .is_some_and(|o| o.owned_real_inputs.contains(&n.nullifier));
                let funded = store
                    .dpos_transaction_plan(tx)?
                    .is_some_and(|p| p.funding.contains(&n.nullifier));
                let spending = Candidate::decode(&payment(store, view, tx)?.payment)
                    .map_err(|_| WalletError::History)?;
                observed_spend_kind(&spending.body.kind, funded)?;
                if !local && !funded {
                    ordinary_operation_kind(&spending.body.kind)?;
                    let spent: OwnedSpendData = store
                        .optional(&key(b"p/nam-note-spent/", &n.nullifier))?
                        .ok_or(WalletError::History)?;
                    if spent.nullifier != n.nullifier
                        || spent.spending_tx != tx
                        || view.applied(&tx)?.is_none_or(|at| at.0 != spent.height)
                        || view.state_hash_at(spent.height)? != spent.state_hash
                    {
                        return Err(WalletError::History);
                    }
                }
                if n.origin != genesis.genesis_hash()
                    && view.applied(&tx)?.ok_or(WalletError::History)?
                        <= view.applied(&n.origin)?.ok_or(WalletError::History)?
                {
                    return Err(WalletError::History);
                }
            } else if staking_balance {
                let opening = n.opening()?;
                if opening.asset == cec_nam::note::NATIVE {
                    let atoms = u128::from(opening.amount);
                    held = held.checked_add(atoms).ok_or(WalletError::Arithmetic)?;
                    if store.lock_data(&n.nullifier)?.is_some() {
                        reserved = reserved.checked_add(atoms).ok_or(WalletError::Arithmetic)?;
                    }
                }
            }
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    // Reverse point checks preserve orphan/receipt-final and spent-row refusal
    // without constructing a second lifetime-sized expected-key representation.
    let final_prefix = CurrentIndexKey::new(b"receipt-final/")?;
    for prefix in [b"p/nam-note-spent/".as_slice(), final_prefix.as_bytes()] {
        let mut cursor = None;
        loop {
            let page = store.engine.prefix(
                prefix,
                cursor.as_ref(),
                32,
                crate::indexed_store::MAX_PAGE_BYTES,
            )?;
            for (k, raw) in page.rows {
                if prefix == b"p/nam-note-spent/" {
                    let spent: OwnedSpendData = decode(&raw)?;
                    if k != key(b"p/nam-note-spent/", &spent.nullifier)
                        || store.nam_note(&spent.nullifier)?.is_none()
                        || view.spend(&spent.nullifier)? != Some(spent.spending_tx)
                        || view
                            .applied(&spent.spending_tx)?
                            .is_none_or(|at| at.0 != spent.height)
                        || view.state_hash_at(spent.height)? != spent.state_hash
                    {
                        return Err(WalletError::History);
                    }
                } else {
                    let tx: Id = decode(&raw)?;
                    let record = store.receipt(&tx)?.ok_or(WalletError::History)?;
                    if !record.candidate_scope.iter().any(|nf| {
                        current_key(b"receipt-final/", nf).is_ok_and(|key| key.as_bytes() == k)
                    }) {
                        return Err(WalletError::History);
                    }
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
    }
    ordinary_reverse_indexes(store)?;
    let available = held.checked_sub(reserved).ok_or(WalletError::Arithmetic)?;
    let amount = cec_nam::amount::Atomic;
    Ok(
        staking_balance.then(|| crate::restricted_holdings::StakingLiquidCec {
            held_atoms: amount(held).into(),
            reserved_atoms: amount(reserved).into(),
            available_atoms: amount(available).into(),
        }),
    )
}

fn ordinary_reverse_indexes(store: &mut WalletStore) -> Result<()> {
    for prefix in [
        b"p/op/".as_slice(),
        b"p/receipt/",
        b"p/nam-commitment/",
        b"p/nam-note-association/",
        b"p/nam-note-position/",
    ] {
        let mut cursor = None;
        loop {
            let page = store.engine.prefix(
                prefix,
                cursor.as_ref(),
                32,
                crate::indexed_store::MAX_PAGE_BYTES,
            )?;
            for (k, raw) in page.rows {
                if prefix == b"p/op/" {
                    let row: OperationRecord = decode(&raw)?;
                    if k != key(prefix, &row.tx)
                        || store.optional::<Id>(&sequence_key(b"p/op-seq/", row.sequence))?
                            != Some(row.tx)
                    {
                        return Err(WalletError::History);
                    }
                } else if prefix == b"p/receipt/" {
                    let row: ReceiptRecord = decode(&raw)?;
                    if k != key(prefix, &row.tx)
                        || store.optional::<Id>(&sequence_key(b"p/receipt-seq/", row.sequence))?
                            != Some(row.tx)
                    {
                        return Err(WalletError::History);
                    }
                } else if prefix == b"p/nam-note-association/" {
                    let row: crate::wallet_store::pndr_import::ImportAssociation = decode(&raw)?;
                    let note = store.nam_note(&row.nullifier)?.ok_or(WalletError::Note)?;
                    if k != key(prefix, &row.nullifier)
                        || note.commitment != row.commitment
                        || note.position != row.position
                    {
                        return Err(WalletError::History);
                    }
                } else {
                    let nf: Id = decode(&raw)?;
                    let note = store.nam_note(&nf)?.ok_or(WalletError::Note)?;
                    let expected = if prefix == b"p/nam-commitment/" {
                        key(prefix, &note.commitment)
                    } else {
                        sequence_key(prefix, note.position)
                    };
                    if k != expected {
                        return Err(WalletError::History);
                    }
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
    }
    let prefix = CurrentIndexKey::new(b"lock/")?;
    let mut cursor = None;
    loop {
        let page = store.engine.prefix(
            prefix.as_bytes(),
            cursor.as_ref(),
            32,
            crate::indexed_store::MAX_PAGE_BYTES,
        )?;
        for (k, raw) in page.rows {
            let nf: Id = k
                .strip_prefix(prefix.as_bytes())
                .ok_or(WalletError::History)?
                .try_into()
                .map_err(|_| WalletError::History)?;
            let lock: LockData = decode(&raw)?;
            store.nam_note(&nf)?.ok_or(WalletError::Note)?;
            if let Some(plan) = store.optional::<crate::wallet_store::dpos_owner_store::PlanData>(
                &key(b"p/dpos-plan/", &lock.original),
            )? {
                if store.dpos_status(&plan.id)?.confirmed.is_some() || !plan.funding.contains(&nf) {
                    return Err(WalletError::History);
                }
            } else if let Some(operation) = store.operation(&lock.original)? {
                if !operation.owned_real_inputs.contains(&nf)
                    || store.state_data(&lock.original)?.is_none_or(|s| {
                        matches!(
                            s.state,
                            CurrentState::Checkpointed | CurrentState::ConditionalRetired
                        )
                    })
                {
                    return Err(WalletError::History);
                }
            } else {
                let intent = store.intent_data(&lock.original)?;
                if !intent.inputs.contains(&nf) || store.pndr_outbox(&lock.original)?.is_some() {
                    return Err(WalletError::History);
                }
            }
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    Ok(())
}

fn current_claim(
    store: &mut WalletStore,
    view: &mut impl DposRecoveryView,
    state: &State,
    secret: FieldBytes,
    retained: &ClaimData,
    projection: Projection,
    staking_actions: Option<&mut StakingActionRows>,
) -> Result<(Id, serde_json::Value, Units, Option<StakingPosition>)> {
    let opening = retained.opening()?;
    let plan = store.dpos_plan(&retained.plan)?;
    let s = plan.public()?;
    let candidate = store
        .dpos_candidate(&plan.id)?
        .ok_or(WalletError::History)?;
    let at = view.applied(&candidate.id)?.ok_or(WalletError::History)?;
    let cm = opening
        .commitment(s.binding, s.profile)
        .map_err(|_| WalletError::History)?;
    let index = s
        .outputs
        .iter()
        .position(|(c, _)| *c == cm)
        .ok_or(WalletError::History)?;
    if retained.claim != plan.outputs[index] || store.dpos_status(&plan.id)?.confirmed != Some(at) {
        return Err(WalletError::History);
    }
    let nf = opening
        .nullifier(s.binding, s.profile, secret.field())
        .map_err(|_| WalletError::Crypto)?
        .bytes();
    let (mut row, assets, current) = opening_summary(&opening, &s, index, secret, state)?;
    if !current {
        return Err(WalletError::History);
    }
    let assets = assets.ok_or(WalletError::History)?;
    row["plan"] = hex::encode(plan.id).into();
    row["transaction"] = hex::encode(candidate.id).into();
    row["inclusion_height"] = at.0.into();
    row["inclusion_index"] = at.1.into();
    row["unspent"] = true.into();
    row["status"] = "CURRENT".into();
    if let Some(actions) = staking_actions {
        actions.record(
            state,
            staking_position_id(secret, cm.bytes())?,
            (cm.bytes(), nf),
            &opening.metadata,
            assets,
            store.dpos_claim_locked(&nf)?,
        )?;
    }
    let position = match projection {
        Projection::Staking { signed_seconds } => Some(staking_position(
            state,
            secret,
            &s,
            (candidate.id, at, index),
            assets,
            (nf, store.dpos_claim_locked(&nf)?),
            signed_seconds,
        )?),
        _ => None,
    };
    Ok((nf, row, assets, position))
}

pub(super) fn audit(
    store: &mut WalletStore,
    view: &mut impl DposRecoveryView,
    genesis: &cec_ledger::Ledger,
    completion: InventoryCompletion,
    projection: Projection,
) -> Result<InventorySummary> {
    let mut owner = view.owning_dpos_inventory()?.ok_or(WalletError::History)?;
    audit_owned(store, &mut owner, genesis, completion, projection)
}

fn audit_owned(
    store: &mut WalletStore,
    view: &mut crate::wallet_store::pndr_recovery::CheckedDposInventoryView<'_>,
    genesis: &cec_ledger::Ledger,
    completion: InventoryCompletion,
    projection: Projection,
) -> Result<InventorySummary> {
    let checked = view.checked_dpos_inventory()?.ok_or(WalletError::History)?;
    if !checked.matches_genesis(genesis) {
        return Err(WalletError::Network);
    }
    store.check_dpos_owner_ledger_format(genesis)?;
    store.audit_dpos_owner()?; // Full private history/backlinks; generation reuse is owning and immutable.
    let private_generation = store.engine.generation();
    let metadata = store.metadata()?.clone();
    if metadata.network != genesis.context().network
        || metadata.profile != genesis.context().profile
        || metadata.binding.as_ref().is_none_or(|b| {
            b.genesis != genesis.genesis_hash() || b.config != genesis.context().config
        })
        || metadata.seed_only_guard
        || metadata.contradiction_guard
    {
        return Err(WalletError::RecoveryGuarded);
    }
    for floor in [&metadata.private_floor, &metadata.observed_floor]
        .into_iter()
        .flatten()
    {
        if floor.height > checked.height() || view.state_hash_at(floor.height)? != floor.state_hash
        {
            return Err(WalletError::JournalRollback);
        }
    }
    let state = view.staking()?.ok_or(WalletError::Network)?;
    if !state.config().retained_frontier()
        || state.height() != checked.height()
        || genesis
            .staking()
            .is_none_or(|initial| initial.binding() != state.binding())
        || view.note_tree()? != checked.note_tree()
    {
        return Err(WalletError::History);
    }
    let secret = crate::nam_spending_secret(&*store.seed_copy()?)?;
    let owner = FieldBytes::from_field(
        cec_nam::note::owner(secret.field()).map_err(|_| WalletError::Crypto)?,
    );
    public_coverage(store, view, genesis, owner, checked.payment_count())?;
    // The retained-frontier format above authenticates the exact funded-entry
    // owner and profile. The older closed-domain selector does not recognize
    // its locally admitted live membership descriptors.
    let domain = match projection {
        Projection::Staking { .. } | Projection::StakingAction if state.config().pr01_h() => {
            Domain::FundedEntry
        }
        _ => Domain::select(genesis.descriptor())?,
    };
    let spent_outputs = plans(store, view, genesis, &state, completion, secret, domain)?;
    let liquid_cec = ordinary(
        store,
        view,
        genesis,
        &state,
        secret,
        completion,
        matches!(projection, Projection::Staking { .. }),
    )?;
    let mut summary = InventorySummary {
        claims: Vec::new(),
        results: Vec::new(),
        pools: Vec::new(),
        restricted: None,
        staking: projection.staking(),
        staking_actions: projection.staking_actions(),
    };
    if let Some(inventory) = &mut summary.staking {
        inventory.spent_claims = spent_outputs;
        inventory.liquid_cec = liquid_cec;
    }
    let mut positions = BTreeMap::new();
    for retained in store.dpos_current_claims()? {
        let (nf, row, assets, position) = current_claim(
            store,
            view,
            &state,
            secret,
            &retained,
            projection,
            summary.staking_actions.as_mut(),
        )?;
        let opening = retained.opening()?;
        if positions
            .insert(nf, (opening.metadata.class as u8, assets))
            .is_some()
        {
            return Err(WalletError::History);
        }
        if let (Some(inventory), Some(position)) = (&mut summary.staking, position) {
            inventory.push_position(position)?;
        }
        summary.claims.push(row);
    }
    for plan in store.dpos_current_plans()? {
        let status = store.dpos_status(&plan.id)?;
        if status.confirmed.is_some() {
            continue;
        }
        let witness = plan.witness(secret)?;
        let s = &witness.statement;
        let actual = status.tx.map(|tx| view.applied(&tx)).transpose()?.flatten();
        if summary.staking_actions.is_some() && actual.is_some() {
            // Accepted outputs may include new Active positions. The owner has
            // yet to adopt the original, so the eligible set is incomplete.
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(inventory) = &mut summary.staking {
            inventory.pending_operation(actual.is_some())?;
        }
        // A prepared successor retains the original inputs and locks until the
        // owning confirmation. Count unspent locked assets without presenting
        // unconfirmed hypothetical outputs as spendable current claims.
        for input in witness.input_claims() {
            let nf = input
                .nullifier(s.binding, s.profile, secret.field())
                .map_err(|_| WalletError::Crypto)?
                .bytes();
            if !state
                .claim_spent_checked(nf)
                .map_err(|_| WalletError::History)?
            {
                let assets = state
                    .owned_assets(&input.metadata)
                    .map_err(|_| WalletError::History)?;
                if positions
                    .insert(nf, (input.metadata.class as u8, assets))
                    .is_some()
                {
                    return Err(WalletError::History);
                }
                if summary.staking.is_some() || summary.staking_actions.is_some() {
                    let cm = input
                        .commitment(s.binding, s.profile)
                        .map_err(|_| WalletError::Crypto)?;
                    let retained = store.dpos_claim(&cm.bytes())?;
                    let (checked_nf, _, checked_assets, position) = current_claim(
                        store,
                        view,
                        &state,
                        secret,
                        &retained,
                        projection,
                        summary.staking_actions.as_mut(),
                    )?;
                    if checked_nf != nf
                        || checked_assets != assets
                        || !store.dpos_claim_locked(&nf)?
                    {
                        return Err(WalletError::History);
                    }
                    if let Some(inventory) = &mut summary.staking {
                        inventory.push_position(position.ok_or(WalletError::History)?)?;
                    }
                }
            }
        }
        summary.results.push(serde_json::json!({"kind":"GUARDED_ORIGINAL","plan":hex::encode(plan.id),
            "action":s.action as u8,"transaction":status.tx.map(hex::encode),"included":actual,
            "proof_started":status.proof_started,"status":if actual.is_some(){"INCLUDED_UNCONFIRMED"}else{"ORIGINAL_UNRESOLVED"},
            "guarded":true,"spendability_established":false}));
    }
    for result in store.dpos_current_results()? {
        let public = state
            .reserve_result_by_identity(result.identity)
            .map_err(|_| WalletError::History)?;
        if !result.matches(&public) {
            return Err(WalletError::History);
        }
        summary.results.push(result_summary(&public));
    }
    let maximum = cec_core::pndr_dpos_b10_a6_binding::OWNER_ACTIVE_FRONTIER;
    if summary
        .claims
        .len()
        .checked_add(summary.results.len())
        .is_none_or(|count| count > maximum)
        || positions.len() > maximum
    {
        return Err(WalletError::Limit);
    }
    if summary
        .staking_actions
        .as_ref()
        .is_some_and(|rows| rows.seen.len() != positions.len())
    {
        return Err(WalletError::History);
    }
    // These scalars are from the same fully authenticated current accountant.
    // Historical actions are not re-folded into growing client maps.
    for pool in state.pool_ids() {
        let diag = state
            .diagnostics_for(pool)
            .map_err(|_| WalletError::History)?;
        let owned = state
            .financial_owner(pool)
            .map_err(|_| WalletError::History)?
            == owner;
        if owned {
            for credit in state
                .commission_credit_records(pool)
                .map_err(|_| WalletError::History)?
            {
                let credit = credit.map_err(|_| WalletError::History)?;
                let mut found = false;
                for plan in store.dpos_source_plans(credit.identity)? {
                    let candidate = store
                        .dpos_candidate(&plan.id)?
                        .ok_or(WalletError::History)?;
                    if view
                        .applied(&candidate.id)?
                        .is_some_and(|at| at.0 == credit.applied_height)
                    {
                        found = true;
                    }
                }
                if !found {
                    return Err(WalletError::History);
                }
            }
        }
        summary.pools.push(serde_json::json!({"pool":hex::encode(pool),"owned":owned,
            "claimed_units":lifetime_value(diag.commission_materialized_units.get()),
            "minted_units":lifetime_value(diag.commission_units.get()),
            "current_operator_units":lifetime_value(diag.operator_units.get()),
            "current_delegation_units":lifetime_value(diag.delegator_units.get()),
            "funded_principal_asset_quanta":lifetime_value(diag.funded_deposits),
            "held_asset_quanta":diag.held_reserve.get(),"paid_asset_quanta":lifetime_value(diag.paid_native),
            "reserve_predecessor":diag.reserve_predecessor}));
    }
    if projection == Projection::Restricted {
        use crate::restricted_holdings::{EconomicValue, RestrictedPosition, StakingHoldings};
        let mut holdings = StakingHoldings {
            positions: Vec::with_capacity(positions.len()),
            spent_claims: spent_outputs,
        };
        for (nf, (class, assets)) in positions {
            holdings.positions.push(RestrictedPosition {
                class,
                value: EconomicValue::from_units(assets),
                locked: store.dpos_claim_locked(&nf)?,
            });
        }
        summary.restricted = Some(holdings);
    }
    if store.engine.generation() != private_generation
        || view.checked_dpos_inventory()?.as_ref() != Some(&checked)
    {
        return Err(WalletError::History);
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_store::dpos_owner_store::ResultData;
    #[test]
    fn archived_capture_join_refuses_false_private_zero_or_positive_and_crossed_context() {
        // DATA regression of the exact private/public join, not a monetary proof.
        // The production caller obtains public results from its actual checked
        // owner and performs this check during the COMPLETE private plan scan.
        for amount in [0, 17] {
            let public = ReserveResult {
                identity: [6; 32],
                source: [7; 32],
                statement: [8; 32],
                pool: [9; 32],
                predecessor: 2,
                applied_height: 12,
                applied_seconds: 100,
                applied_nanos: 123,
                block: [10; 32],
                origin: [11; 32],
                origin_height: 3,
                amount: Units::new(amount).unwrap(),
                realized_height: None,
            };
            let private = ResultData {
                plan: [1; 32],
                transaction: [2; 32],
                index: 4,
                binding: [3; 32],
                profile: [4; 32],
                nam_context: [5; 32],
                identity: public.identity,
                source: public.source,
                statement: public.statement,
                pool: public.pool,
                predecessor: public.predecessor,
                applied_height: public.applied_height,
                applied_seconds: public.applied_seconds,
                applied_nanos: public.applied_nanos,
                block: public.block,
                origin: public.origin,
                origin_height: public.origin_height,
                amount,
            };
            let check = |row: &ResultData| {
                capture_result_join(
                    row,
                    &public,
                    [1; 32],
                    [2; 32],
                    4,
                    ([3; 32], [4; 32], [5; 32]),
                )
            };
            check(&private).unwrap();
            let mut wrong = private.clone();
            wrong.amount = if amount == 0 { 17 } else { 0 };
            assert!(check(&wrong).is_err());
            let mut wrong = private.clone();
            wrong.index += 1;
            assert!(check(&wrong).is_err());
            let mut wrong = private.clone();
            wrong.nam_context[0] ^= 1;
            assert!(check(&wrong).is_err());
            let mut wrong = private;
            wrong.block[0] ^= 1;
            assert!(check(&wrong).is_err());
        }
    }
    #[test]
    fn observed_native_spend_cannot_replace_private_dpos_funding_graph() {
        // Family classification DATA. A valid native proof is established by
        // the owning replay, independently of these private-graph requirements.
        let claim = cec_nam::operation::Kind::DposClaim {
            statement: Vec::new(),
        };
        let transfer = cec_nam::operation::Kind::Transfer;
        assert!(ordinary_operation_kind(&claim).is_err());
        assert!(observed_spend_kind(&claim, false).is_err());
        observed_spend_kind(&claim, true).unwrap();
        ordinary_operation_kind(&transfer).unwrap();
        observed_spend_kind(&transfer, false).unwrap();
        assert!(observed_spend_kind(&transfer, true).is_err());
        assert!(
            observed_spend_kind(
                &cec_nam::operation::Kind::DposAdmin {
                    statement: Vec::new()
                },
                false
            )
            .is_err()
        );
    }
}
