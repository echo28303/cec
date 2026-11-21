//! Resolve one Activity leg through the guarded CEC-VIEW owner reader. The
//! opening stays in native custody for the exact reviewed file publication.
use super::export::ReceiptLeg;
use crate::{
    Id, Result, VerifiableReceiptReason, WalletError,
    native_retained_activity::NativeRetainedActivityOwner,
    native_session::{NativeWallet, Session},
    pndr_disclosure::DisclosurePreview,
};
use cec_abci::observer::VerifiedReplay;
use cec_disclosure::{ReceiptError, ReceiptOrigin, verify_receipt};
use zeroize::Zeroizing;

pub(super) struct PreparedActivityProof {
    pub(super) preview: DisclosurePreview,
    pub(super) cut_height: u64,
    pub(super) cut_state_hash: Id,
    pub(super) anchor_height: u64,
    pub(super) anchor_hash: Id,
    pub(super) record: Zeroizing<Vec<u8>>,
}

pub(super) fn prepare_proof(
    owner: &NativeRetainedActivityOwner<'_>,
    wallet: &NativeWallet,
    session: &Session,
    leg: &ReceiptLeg,
    replay: &VerifiedReplay,
) -> Result<PreparedActivityProof> {
    owner.check_scope(wallet, session)?;
    let anchor_height = replay.ledger().height();
    let cut_height = anchor_height
        .checked_sub(1)
        .filter(|&cut| leg.included_height > 0 && leg.included_height <= cut)
        .ok_or(WalletError::VerifiableReceiptUnavailable(
            VerifiableReceiptReason::IndependentHistoryRequired,
        ))?;
    if leg.cut.height != cut_height && leg.cut.height != anchor_height {
        return Err(WalletError::VerifiableReceiptUnavailable(
            VerifiableReceiptReason::IndependentHistoryRequired,
        ));
    }
    // The owner may be stopped at F, even when a genuine R already exists
    // in independently selected history. Join the exact retained observation
    // at its own height, without advancing the owner or trusting exporter DATA.
    let observed_index = usize::try_from(leg.cut.height - 1).map_err(|_| WalletError::History)?;
    let observed = replay
        .blocks()
        .get(observed_index)
        .filter(|block| block.height == leg.cut.height)
        .ok_or(WalletError::History)?;
    if leg.cut.state_hash_hex != hex::encode(observed.state_hash)
        || leg.cut.block_hash_hex.as_deref() != Some(hex::encode(observed.block_hash).as_str())
    {
        return Err(WalletError::History);
    }
    let (preview, record) = owner.with_read(|source| {
        source.check_receipt_observation(&leg.cut)?;
        source.selected_receipt_opening(&leg.selector)
    })?;
    if !preview.valid()
        || !preview.matches_selector(&leg.selector)
        || preview.transaction_id != leg.transaction
        || preview.asset_id != leg.asset
        || preview.atomic_amount != leg.amount.to_string()
        || preview.network != leg.context.network
        || preview.config != leg.context.configuration
        || preview.profile != leg.context.profile
        || preview.genesis != leg.context.genesis
    {
        return Err(WalletError::History);
    }
    let receipt =
        verify_receipt(&record, replay, owner.genesis()).map_err(|error| match error {
            ReceiptError::SuccessorRequired | ReceiptError::MonetaryEvidenceRequired => {
                WalletError::VerifiableReceiptUnavailable(
                    VerifiableReceiptReason::IndependentHistoryRequired,
                )
            }
            _ => WalletError::History,
        })?;
    if receipt.committed_height() != leg.included_height
        || receipt.origin() != preview.origin
        || receipt.commitment() != preview.commitment
    {
        return Err(WalletError::History);
    }
    if receipt.origin() != ReceiptOrigin::Transfer
        && (preview.cut_height != Some(receipt.cut_height())
            || preview.anchor_height != Some(receipt.anchor_height()))
    {
        return Err(WalletError::VerifiableReceiptUnavailable(
            VerifiableReceiptReason::IndependentHistoryRequired,
        ));
    }
    Ok(PreparedActivityProof {
        preview,
        cut_height: receipt.cut_height(),
        cut_state_hash: receipt.cut_state_hash(),
        anchor_height: receipt.anchor_height(),
        anchor_hash: receipt.anchor_block_hash(),
        record,
    })
}
