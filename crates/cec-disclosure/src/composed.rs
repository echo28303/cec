//! Composition owns all three trust boundaries: receipt, knowledge and the
//! complete accepted nullifier index. No decoded report is verification authority.
use crate::{
    AuthenticatedReceipt, ReceiptError,
    control::{self, Attachment, ControlBinding, ControlError, Mode, VerifiedControl},
    verify_receipt,
};
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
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
    let receipt = verify_receipt(disclosure_bytes, replay, expected)
        .map_err(ControlVerificationError::Receipt)?;
    let binding = ControlBinding {
        context: receipt.context(),
        engine_genesis_sha256: receipt.engine_genesis_sha256(),
        committed_height: receipt.committed_height(),
        transaction_index: receipt.transaction_index(),
        position: receipt.position(),
        cut_height: receipt.cut_height(),
        cut_state_hash: receipt.cut_state_hash(),
        anchor_height: receipt.anchor_height(),
        anchor_block_hash: receipt.anchor_block_hash(),
    };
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
            let ledger = replay.ledger();
            let nullifier = bound.nullifier().bytes();
            match ledger.spends().get(&nullifier) {
                None => SpentStatus::Unspent {
                    cut_height: binding.cut_height,
                },
                Some(transaction) => {
                    resolve_indexed_spend(
                        binding.cut_height,
                        binding.anchor_height,
                        nullifier,
                        *transaction,
                        ledger.applied().get(transaction).copied(),
                        // All consumers share these checked records; never
                        // filter by Transfer kind or DPoS effects().
                        ledger.committed_payments().iter().map(|p| {
                            (
                                *p.payment().tx_id(),
                                (p.height(), p.index()),
                                p.payment().nullifiers(),
                            )
                        }),
                    )?
                }
            }
        }
    };
    Ok(AuthenticatedControl {
        receipt,
        control,
        spent,
    })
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
