//! Composition owns all three trust boundaries: receipt, knowledge and the
//! complete accepted nullifier index. No decoded report is verification authority.
use crate::{
    AuthenticatedReceipt, ReceiptError, SelectedOutputDisclosureV1,
    control::{self, Attachment, ControlBinding, ControlError, Mode, VerifiedControl},
    verify_transfer_receipt,
};
use cec_abci::{
    genesis::ApplicationGenesis,
    observer::{BlockEvidence, VerifiedReplay},
};
use cec_nam::Id;

/// Descriptive status, usable only as part of an opaque AuthenticatedControl.
/// Absence through F says nothing about spendability or later history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpentStatus {
    NotChecked,
    Unspent {
        cut_height: u64,
    },
    Spent {
        cut_height: u64,
        height: u64,
        transaction_index: u32,
        transaction: Id,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlVerificationError {
    Receipt(ReceiptError),
    Proof(ControlError),
    InconsistentSpend,
}
impl std::fmt::Display for ControlVerificationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CONTROL_VERIFICATION_{self:?}")
    }
}
impl std::error::Error for ControlVerificationError {}

/// Knowledge at proof generation, receipt inclusion through F, and optional
/// single-note status through F. No unchecked constructor or serde authority.
/// ```compile_fail
/// use cec_disclosure::{AuthenticatedControl, AuthenticatedReceipt, SpentStatus};
/// use cec_disclosure::control::VerifiedControl;
/// fn forge(receipt: AuthenticatedReceipt, control: VerifiedControl) -> AuthenticatedControl {
///     AuthenticatedControl { receipt, control, spent: SpentStatus::NotChecked }
/// }
/// ```
pub struct AuthenticatedControl {
    receipt: AuthenticatedReceipt,
    control: VerifiedControl,
    spent: SpentStatus,
}
impl AuthenticatedControl {
    pub fn receipt(&self) -> &AuthenticatedReceipt {
        &self.receipt
    }
    pub fn control(&self) -> &VerifiedControl {
        &self.control
    }
    pub fn spent_status(&self) -> SpentStatus {
        self.spent
    }
}

/// Refusals contain no record, nullifier or other private evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaterObservationError {
    NullifierRequired,
    RecordMismatch,
    HistoryMismatch,
    Receipt(ReceiptError),
    Spend(ControlVerificationError),
}
impl std::fmt::Display for LaterObservationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LATER_OBSERVATION_{self:?}")
    }
}
impl std::error::Error for LaterObservationError {}

/// Later status for the same selected output, preserving its original proof cut.
/// Only this composition can construct it; stored reports are not authority.
pub struct AuthenticatedLaterSpent {
    original_binding: ControlBinding,
    receipt: AuthenticatedReceipt,
    spent: SpentStatus,
}
impl AuthenticatedLaterSpent {
    pub fn original_binding(&self) -> &ControlBinding {
        &self.original_binding
    }
    /// The same exact receipt identity authenticated at the later F/R cut.
    pub fn receipt(&self) -> &AuthenticatedReceipt {
        &self.receipt
    }
    pub fn spent_status(&self) -> SpentStatus {
        self.spent
    }
}

fn receipt_binding(receipt: &AuthenticatedReceipt) -> ControlBinding {
    ControlBinding {
        context: receipt.context(),
        engine_genesis_sha256: receipt.engine_genesis_sha256(),
        committed_height: receipt.committed_height(),
        transaction_index: receipt.transaction_index(),
        position: receipt.position(),
        cut_height: receipt.cut_height(),
        cut_state_hash: receipt.cut_state_hash(),
        anchor_height: receipt.anchor_height(),
        anchor_block_hash: receipt.anchor_block_hash(),
    }
}

/// Observe later spent status from an original composed Nullifier proof.
/// `expected_record` and `expected` are independent caller selections. This does
/// not rebind or reverify an old attachment at a new cut: its opaque original
/// result remains the sole proof authority. Cache readers must reconstruct that
/// original result against its retained original prefix first.
pub fn observe_later_spent(
    original: &AuthenticatedControl,
    later: &VerifiedReplay,
    expected: &ApplicationGenesis,
    expected_record: &SelectedOutputDisclosureV1,
) -> Result<AuthenticatedLaterSpent, LaterObservationError> {
    if original.control.mode() != Mode::Nullifier {
        return Err(LaterObservationError::NullifierRequired);
    }
    let bound = original
        .control
        .bound_nullifier()
        .ok_or(LaterObservationError::NullifierRequired)?;
    let original_receipt = original.receipt();
    let binding = receipt_binding(original_receipt);
    if bound.binding() != &binding {
        return Err(LaterObservationError::HistoryMismatch);
    }
    if original_receipt.disclosure() != expected_record {
        return Err(LaterObservationError::RecordMismatch);
    }
    let bytes = expected_record
        .encode()
        .map_err(|error| LaterObservationError::Receipt(ReceiptError::Association(error)))?;
    let receipt =
        verify_transfer_receipt(&bytes, later, expected).map_err(LaterObservationError::Receipt)?;
    // Cut/anchor fields deliberately differ. Every underlying selected-output,
    // owner, context, commitment and inclusion-location field must remain exact.
    if receipt.disclosure() != original_receipt.disclosure()
        || receipt.context() != original_receipt.context()
        || receipt.engine_genesis_sha256() != original_receipt.engine_genesis_sha256()
        || receipt.commitment() != original_receipt.commitment()
        || receipt.committed_height() != original_receipt.committed_height()
        || receipt.transaction_index() != original_receipt.transaction_index()
        || receipt.position() != original_receipt.position()
        || receipt.included_block_hash() != original_receipt.included_block_hash()
        || receipt.anchor_height() < original_receipt.anchor_height()
    {
        return Err(LaterObservationError::HistoryMismatch);
    }
    // Borrow only evidence retained by genuine VerifiedReplay. Publicly
    // deserialized BlockEvidence cannot enter this trust boundary.
    require_original_cut(&binding, later.blocks())?;
    let spent = resolve_replay_spend(
        later,
        receipt.cut_height(),
        receipt.anchor_height(),
        bound.nullifier().bytes(),
    )
    .map_err(LaterObservationError::Spend)?;
    Ok(AuthenticatedLaterSpent {
        original_binding: binding,
        receipt,
        spent,
    })
}

// Private DATA check. Only observe_later_spent supplies the authenticated rows.
fn require_original_cut(
    binding: &ControlBinding,
    blocks: &[BlockEvidence],
) -> Result<(), LaterObservationError> {
    let at_height = |height: u64| {
        height
            .checked_sub(1)
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| blocks.get(index))
            .filter(|block| block.height == height)
    };
    let original_cut =
        at_height(binding.cut_height).ok_or(LaterObservationError::HistoryMismatch)?;
    let original_anchor =
        at_height(binding.anchor_height).ok_or(LaterObservationError::HistoryMismatch)?;
    if original_cut.state_hash != binding.cut_state_hash
        || original_anchor.block_hash != binding.anchor_block_hash
    {
        return Err(LaterObservationError::HistoryMismatch);
    }
    Ok(())
}

/// Recompute the proof statement from the genuine independently selected receipt.
/// A required missing/invalid proof, wrong mode or wrong challenge always refuses.
/// `challenge` is an independent verifier expectation, never adopted from evidence.
pub fn verify_control(
    disclosure_bytes: &[u8],
    attachment_bytes: &[u8],
    mode: Mode,
    challenge: Id,
    replay: &VerifiedReplay,
    expected: &ApplicationGenesis,
) -> Result<AuthenticatedControl, ControlVerificationError> {
    let receipt = verify_transfer_receipt(disclosure_bytes, replay, expected)
        .map_err(ControlVerificationError::Receipt)?;
    let binding = receipt_binding(&receipt);
    let attachment =
        Attachment::decode(attachment_bytes).map_err(ControlVerificationError::Proof)?;
    let control = control::verify(receipt.disclosure(), &binding, mode, challenge, &attachment)
        .map_err(ControlVerificationError::Proof)?;
    let spent = match control.bound_nullifier() {
        None => SpentStatus::NotChecked,
        Some(bound) => {
            // This token can only originate in successful proof verification.
            // It must describe precisely the receipt/replay used in this call.
            if bound.binding() != &binding {
                return Err(ControlVerificationError::InconsistentSpend);
            }
            resolve_replay_spend(
                replay,
                binding.cut_height,
                binding.anchor_height,
                bound.nullifier().bytes(),
            )?
        }
    };
    Ok(AuthenticatedControl {
        receipt,
        control,
        spent,
    })
}

fn resolve_replay_spend(
    replay: &VerifiedReplay,
    cut: u64,
    anchor: u64,
    nullifier: Id,
) -> Result<SpentStatus, ControlVerificationError> {
    let ledger = replay.ledger();
    match ledger.spends().get(&nullifier) {
        None => Ok(SpentStatus::Unspent { cut_height: cut }),
        Some(transaction) => resolve_indexed_spend(
            cut,
            anchor,
            nullifier,
            *transaction,
            ledger.applied().get(transaction).copied(),
            // All consumers share these checked records; never filter by
            // Transfer kind or DPoS effects().
            ledger.committed_payments().iter().map(|p| {
                (
                    *p.payment().tx_id(),
                    (p.height(), p.index()),
                    p.payment().nullifiers(),
                )
            }),
        ),
    }
}

// Private DATA join, called only after receipt+proof authority checks above.
// Keeping the common-index join here also permits focused inconsistency tests
// without inventing unchecked Ledger/CommittedPayment constructors.
fn resolve_indexed_spend<'a>(
    cut: u64,
    anchor: u64,
    nullifier: Id,
    transaction: Id,
    applied: Option<(u64, u32)>,
    committed: impl Iterator<Item = (Id, (u64, u32), &'a [Id])>,
) -> Result<SpentStatus, ControlVerificationError> {
    let mut matching = committed.filter(|(id, _, _)| *id == transaction);
    let (_, location, nullifiers) = matching
        .next()
        .ok_or(ControlVerificationError::InconsistentSpend)?;
    if matching.next().is_some() || applied != Some(location) || !nullifiers.contains(&nullifier) {
        return Err(ControlVerificationError::InconsistentSpend);
    }
    classify_location(cut, anchor, transaction, location)
}

fn classify_location(
    cut: u64,
    anchor: u64,
    transaction: Id,
    (height, index): (u64, u32),
) -> Result<SpentStatus, ControlVerificationError> {
    if cut.checked_add(1) != Some(anchor) || height == 0 || height > anchor {
        return Err(ControlVerificationError::InconsistentSpend);
    }
    if height > cut {
        Ok(SpentStatus::Unspent { cut_height: cut })
    } else {
        Ok(SpentStatus::Spent {
            cut_height: cut,
            height,
            transaction_index: index,
            transaction,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn original_cut_requires_exact_heights_state_and_anchor() {
        // Synthetic DATA exercises refusal comparisons, never proof authority.
        let binding = ControlBinding {
            context: cec_core::wire::Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
            },
            engine_genesis_sha256: [4; 32],
            committed_height: 1,
            transaction_index: 0,
            position: 0,
            cut_height: 1,
            cut_state_hash: [5; 32],
            anchor_height: 2,
            anchor_block_hash: [6; 32],
        };
        let block = |height, state_hash, block_hash| BlockEvidence {
            height,
            consensus_time: None,
            state_hash,
            block_hash,
            block_file_sha256: [0; 32],
            commit_file_sha256: [0; 32],
            data_hash: [0; 32],
            validator_hash: [0; 32],
            result_hash: [0; 32],
            resource_usage: [0; 7],
            fee_rates: vec![],
        };
        let rows = [block(1, [5; 32], [7; 32]), block(2, [8; 32], [6; 32])];
        assert!(require_original_cut(&binding, &rows).is_ok());
        assert!(require_original_cut(&binding, &rows[..1]).is_err());
        for change in 0..4 {
            let mut conflicting = rows.clone();
            match change {
                0 => conflicting[0].state_hash = [9; 32],
                1 => conflicting[1].block_hash = [9; 32],
                2 => conflicting[0].height = 2,
                _ => conflicting[1].height = 3,
            }
            assert!(require_original_cut(&binding, &conflicting).is_err());
        }
    }
    #[test]
    fn shared_consumer_join_checks_full_membership_and_accepted_location() {
        // Synthetic common-index DATA, representing a funding/control consumer
        // with multiple nullifiers. No operation-specific effects are supplied.
        // Genuine ordinary-Transfer authority is tested by control_history.
        let tx = [9; 32];
        let nf = [7; 32];
        let unrelated = [8; 32];
        let full = [unrelated, nf];
        let row = (tx, (2, 4), full.as_slice());
        assert_eq!(
            resolve_indexed_spend(1, 2, nf, tx, Some((2, 4)), [row].into_iter()).unwrap(),
            SpentStatus::Unspent { cut_height: 1 }
        );
        assert!(matches!(
            resolve_indexed_spend(2, 3, nf, tx, Some((2, 4)), [row].into_iter()).unwrap(),
            SpentStatus::Spent {
                height: 2,
                transaction_index: 4,
                ..
            }
        ));
        assert!(resolve_indexed_spend(2, 3, nf, tx, None, [row].into_iter()).is_err());
        assert!(resolve_indexed_spend(2, 3, nf, tx, Some((1, 4)), [row].into_iter()).is_err());
        assert!(resolve_indexed_spend(2, 3, nf, tx, Some((2, 4)), std::iter::empty()).is_err());
        assert!(resolve_indexed_spend(2, 3, nf, tx, Some((2, 4)), [row, row].into_iter()).is_err());
        let omitted = [unrelated];
        assert!(
            resolve_indexed_spend(
                2,
                3,
                nf,
                tx,
                Some((2, 4)),
                [(tx, (2, 4), omitted.as_slice())].into_iter()
            )
            .is_err()
        );
        assert!(
            resolve_indexed_spend(2, 3, nf, [10; 32], Some((2, 4)), [row].into_iter()).is_err()
        );
    }
    #[test]
    fn complete_index_location_is_kind_independent_and_cut_exact() {
        // The common index supplies a checked location for *any* accepted
        // consumer. This classification deliberately has no operation kind.
        let tx = [9; 32];
        assert_eq!(
            classify_location(1, 2, tx, (2, 7)).unwrap(),
            SpentStatus::Unspent { cut_height: 1 }
        );
        assert_eq!(
            classify_location(2, 3, tx, (2, 7)).unwrap(),
            SpentStatus::Spent {
                cut_height: 2,
                height: 2,
                transaction_index: 7,
                transaction: tx
            }
        );
        for (cut, anchor, height) in [(1, 2, 0), (1, 2, 3), (1, 3, 1), (u64::MAX, 0, 1)] {
            assert!(classify_location(cut, anchor, tx, (height, 0)).is_err());
        }
    }
}
