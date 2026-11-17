//! Sole-owner selected historical output resolution. Both IPC and component
//! callers use this exact guarded selection over an authenticated native view.
use super::*;

pub(crate) fn select(
    wallet: &mut WalletV2,
    view: &mut VerifiedIncremental,
    selector: &DisclosureSelector,
    own_root: Id,
) -> Result<(DisclosurePreview, zeroize::Zeroizing<Vec<u8>>)> {
    if !selector.valid() {
        return Err(WalletError::Request);
    }
    read_guard(wallet, view)?;
    let generation = wallet.store.generation();
    let context = view.context();
    let genesis = view.genesis_hash();
    let nam_context = view.network_descriptor().nam_context().clone();
    let (tx, retained) = match selector {
        DisclosureSelector::Outgoing {
            workflow_id,
            output_index,
            include_change,
        } => {
            let operation = wallet
                .store
                .pndr_workflow_operation(workflow_id)?
                .ok_or(WalletError::UnknownOperation)?;
            // Only an ordinary payment or the retained resolution workflow
            // can appoint an outgoing opening. An arbitrary candidate cannot.
            if let Some(approval) = operation.swap() {
                if !approval.valid()
                    || !matches!(approval.branch, 2 | 3)
                    || *output_index != 0
                    || *include_change
                {
                    return Err(WalletError::Request);
                }
            } else {
                operation.payment_quote()?;
            }
            let outbox = wallet
                .store
                .pndr_outbox(&operation.native_command)?
                .ok_or(WalletError::UnknownOperation)?;
            let candidate = cec_nam::operation::Candidate::decode(&outbox.bytes)
                .map_err(|_| WalletError::Artifact)?;
            let origin = cec_disclosure::receipt_origin(&candidate, *output_index)
                .map_err(|_| WalletError::Request)?;
            if let Some(approval) = operation.swap() {
                // pndr_outbox has already joined this approval's trade ID to
                // the retained plan and checked that plan's exact canonical
                // candidate against the restored trade/escrow/intent.
                let branch = match origin {
                    cec_disclosure::ReceiptOrigin::SwapClaim => 2,
                    cec_disclosure::ReceiptOrigin::SwapRefund => 3,
                    _ => return Err(WalletError::Request),
                };
                if approval.branch != branch || approval.fee != candidate.body.fee {
                    return Err(WalletError::History);
                }
            } else {
                origin
                    .require_transfer()
                    .map_err(|_| WalletError::Request)?;
            }
            let selected = outbox
                .outputs
                .get(usize::from(*output_index))
                .ok_or(WalletError::Note)?;
            if selected.role != if *include_change { 2 } else { 1 }
                || selected.role == 1 && selected.leg.is_none()
                || selected.role == 2 && selected.leg.is_some()
            {
                return Err(WalletError::Request);
            }
            let payload = cec_nam::private::Payload::decode(&selected.payload)
                .map_err(|_| WalletError::Note)?;
            if payload.transaction != outbox.tx
                || payload.output_index != *output_index
                || payload.context != nam_context.identity()
                || payload.association.purpose != cec_nam::private::KeyPurpose::Delivery
            {
                return Err(WalletError::Note);
            }
            (
                outbox.tx,
                Some((payload.opening.clone(), outbox.bytes.clone())),
            )
        }
        DisclosureSelector::Incoming { transaction_id, .. } => (*transaction_id, None),
    };
    let (height, index) = view
        .applied(&tx)
        .map_err(|_| WalletError::History)?
        .ok_or(WalletError::NotSynchronized)?;
    let location = wallet
        .store
        .payment_position(&tx)?
        .ok_or(WalletError::NotSynchronized)?;
    if location.global_index >= view.payment_count() {
        return Err(WalletError::History);
    }
    let row = view
        .payment(location.global_index)
        .map_err(|_| WalletError::History)?;
    if row.tx != tx
        || row.height != height
        || row.index != index
        || location.height != height
        || location.index != index
        || location.first_position != row.first_position
    {
        return Err(WalletError::History);
    }
    // A cached row is DATA, not an unchecked monetary authority.
    let candidate =
        cec_nam::operation::Candidate::decode(&row.payment).map_err(|_| WalletError::Artifact)?;
    let output_index = selector.output_index();
    let origin = cec_disclosure::receipt_origin(&candidate, output_index)
        .map_err(|_| WalletError::Request)?;
    let (cut_height, anchor_height) = if origin != cec_disclosure::ReceiptOrigin::Transfer {
        if selector.include_change() {
            return Err(WalletError::Request);
        }
        let (anchor, _) = view
            .selected_native_anchor()
            .map_err(|_| WalletError::History)?;
        let cut = anchor.checked_sub(1).ok_or(WalletError::NotSynchronized)?;
        if height == 0 || height > cut {
            return Err(WalletError::NotSynchronized);
        }
        // VerifiedIncremental owns the complete signed prefix; R's signed
        // previous application hash authenticates this exact F = R - 1 cut.
        view.state_hash_at(cut).map_err(|_| WalletError::History)?;
        (Some(cut), Some(anchor))
    } else {
        (None, None)
    };
    if candidate.body.context != nam_context {
        return Err(WalletError::Request);
    }
    let payment = crate::wallet_v2::native_verifier(view.network_descriptor())?
        .verify(&row.payment)
        .map_err(|_| WalletError::Crypto)?;
    if payment.identity() != tx
        || payment.body().context != nam_context
        || !view
            .accepted_root(&payment.body().root.bytes())
            .map_err(|_| WalletError::History)?
    {
        return Err(WalletError::History);
    }
    let commitment = payment
        .body()
        .outputs
        .get(usize::from(output_index))
        .ok_or(WalletError::Note)?
        .bytes();
    let position = row
        .first_position
        .checked_add(u64::from(output_index))
        .ok_or(WalletError::Arithmetic)?;
    if view
        .commitment(position)
        .map_err(|_| WalletError::History)?
        != commitment
    {
        return Err(WalletError::History);
    }
    let (opening, role) = if let Some((opening, bytes)) = retained {
        if bytes != row.payment {
            return Err(WalletError::History);
        }
        (
            opening,
            if selector.include_change() {
                DisclosureRole::Change
            } else {
                DisclosureRole::OutgoingRecipient
            },
        )
    } else {
        let nf = wallet
            .store
            .pndr_imported_nullifier_at_position(position)?
            .ok_or(WalletError::Note)?;
        let mut note = wallet.store.nam_note(&nf)?.ok_or(WalletError::Note)?;
        // Do not leave a second raw opening alive during subsequent checks.
        let opening_result = note.opening();
        note.opening.zeroize();
        let opening = opening_result?;
        let association = wallet.store.pndr_association(&nf)?;
        DisclosureLocation {
            context,
            genesis,
            tx,
            output_index,
            position,
            commitment,
            height,
            state: view
                .state_hash_at(height)
                .map_err(|_| WalletError::History)?,
        }
        .check_import(nf, &note, association.as_ref(), selector.include_change())?;
        if opening.owner != wallet.nam_owner()?
            || opening
                .nullifier(wallet.nam_secret()?.field())
                .map_err(|_| WalletError::Note)?
                .bytes()
                != nf
        {
            return Err(WalletError::Note);
        }
        (
            opening,
            if note.internal {
                DisclosureRole::Change
            } else {
                DisclosureRole::IncomingOutput
            },
        )
    };
    if opening.commitment().map_err(|_| WalletError::Note)?.bytes() != commitment {
        return Err(WalletError::Note);
    }
    let record = cec_disclosure::SelectedOutputDisclosureV1 {
        context: nam_context,
        transaction: tx,
        output_index,
        opening,
    };
    let bytes = record.encode().map_err(|_| WalletError::Note)?;
    // Bind the canonical record, exact source/role and stable owner context;
    // an unrelated authenticated history advance need not invalidate it.
    let preview_digest = selection_digest(selector, role, &bytes, context, genesis, own_root);
    let preview = DisclosurePreview {
        selector: selector.clone(),
        transaction_id: tx,
        output_index,
        role,
        origin,
        cut_height,
        anchor_height,
        asset_id: record.opening.asset,
        atomic_amount: record.opening.amount.to_string(),
        commitment,
        owner_field: record.opening.owner.bytes(),
        network: context.network,
        config: context.config,
        profile: context.profile,
        genesis,
        disclosed_fields: DISCLOSED_FIELDS.iter().map(|s| (*s).to_owned()).collect(),
        complete_opening_disclosed: true,
        preview_digest,
    };
    wallet.store.check_joint_selection(view.selection_hash())?;
    if generation != wallet.store.generation() {
        return Err(WalletError::History);
    }
    Ok((preview, bytes))
}

fn read_guard(wallet: &mut WalletV2, view: &mut VerifiedIncremental) -> Result<()> {
    wallet.store.check_joint_selection(view.selection_hash())?;
    let context = view.context();
    let genesis = view.genesis_hash();
    let meta = wallet.store.metadata()?;
    let binding = meta.binding.as_ref().ok_or(WalletError::NotSynchronized)?;
    if context.profile != view.network_descriptor().nam_context().proof
        || meta.network != context.network
        || meta.profile != context.profile
        || binding.config != context.config
        || binding.genesis != genesis
    {
        return Err(WalletError::Network);
    }
    if meta.seed_only_guard || meta.contradiction_guard {
        return Err(WalletError::RecoveryGuarded);
    }
    if meta.public_scan_count != view.payment_count()
        || [&meta.observed_floor, &meta.private_floor]
            .into_iter()
            .any(|floor| {
                floor.as_ref().is_none_or(|floor| {
                    floor.height != view.height() || floor.state_hash != view.state_hash()
                })
            })
    {
        return Err(WalletError::NotSynchronized);
    }
    view.state_hash_at(view.height())
        .map_err(|_| WalletError::History)?;
    Ok(())
}

pub(crate) fn export(
    wallet: &mut WalletV2,
    view: &mut VerifiedIncremental,
    selector: &DisclosureSelector,
    own_root: Id,
    consent: Id,
) -> Result<DisclosureExport> {
    let (preview, record) = select(wallet, view, selector, own_root)?;
    if preview.preview_digest != consent {
        return Err(WalletError::Request);
    }
    Ok(DisclosureExport {
        selector: selector.clone(),
        preview_digest: consent,
        record: record.to_vec(),
    })
}
