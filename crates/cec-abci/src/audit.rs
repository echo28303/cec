//! Conditional monetary accounting at an independently authenticated checkpoint.
//!
//! A supplied receipt set is a bounded observation, never a proof that every
//! final receipt issued anywhere has been disclosed. No private values or
//! signing history are read, reconstructed, changed, or exported.

use crate::observer::VerifiedReplay;
use cec_core::{Id, certificate::Receipt};
use cec_crypto::{NativeCrypto, TREE_CAPACITY};
use cec_ledger::Mode;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_RECEIPT_ARTIFACTS: usize = 4096;
pub const MAX_RECEIPT_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("AUDIT_LOCAL_RESOURCE_LIMIT")]
    Limit,
    #[error("AUDIT_CONTROL_HAS_NO_UNCHECKPOINTED_FINAL_RECEIPTS")]
    Mode,
    #[error("AUDIT_CONFLICTING_FINAL_RECEIPT")]
    Conflict,
    #[error("AUDIT_ACCOUNTING_INCONSISTENCY")]
    Accounting,
    #[error(transparent)]
    Core(#[from] cec_core::Error),
    #[error(transparent)]
    Crypto(#[from] cec_crypto::CryptoError),
    #[error(transparent)]
    Ledger(#[from] cec_ledger::LedgerError),
}

#[derive(Serialize)]
pub struct ReceiptAccounting {
    pub tx_id_hex: String,
    pub supplied_artifacts: usize,
    pub checkpointed_height: Option<u64>,
    pub public_fee_atomic: String,
}

#[derive(Serialize)]
pub struct MonetaryAudit {
    pub schema: &'static str,
    pub status: &'static str,
    pub mode: &'static str,
    pub checkpoint_height: u64,
    pub checkpoint_state_hash_hex: String,
    pub checkpoint_root_hex: String,
    pub native_tip_hex: String,
    pub engine_genesis_sha256: String,
    pub checkpoint_tree_size: u64,
    pub checkpoint_spent_nullifiers: usize,
    pub issued_atomic: String,
    pub collected_fees_atomic: String,
    pub supplied_receipt_artifacts: usize,
    pub unique_supplied_final_receipts: usize,
    pub supplied_already_checkpointed_receipts: usize,
    pub known_uncheckpointed_final_receipts: usize,
    pub known_pending_fee_atomic: String,
    pub receipts: Vec<ReceiptAccounting>,
    pub receipt_set_scope: &'static str,
    pub global_final_receipt_census: &'static str,
    pub supply_condition: &'static str,
    pub effects: &'static str,
}

/// Verify every supplied artifact, including equivalent certificate variants,
/// against the native-verified ledger. Deduplicate only after verification.
/// This does not apply a checkpoint or use local reservations/cache state.
pub fn audit_known_final_receipts(
    replay: &VerifiedReplay,
    crypto: &NativeCrypto,
    receipts: &[Vec<u8>],
) -> Result<MonetaryAudit, AuditError> {
    if receipts.len() > MAX_RECEIPT_ARTIFACTS {
        return Err(AuditError::Limit);
    }
    let total = receipts.iter().try_fold(0usize, |sum, bytes| {
        sum.checked_add(bytes.len()).ok_or(AuditError::Limit)
    })?;
    if total > MAX_RECEIPT_BYTES {
        return Err(AuditError::Limit);
    }
    let ledger = replay.ledger();
    if ledger.descriptor().mode() == Mode::BftControl && !receipts.is_empty() {
        return Err(AuditError::Mode);
    }
    let mut observed = BTreeMap::<Id, ReceiptAccounting>::new();
    let mut pending_nullifiers = BTreeSet::new();
    let mut pending_authorities = BTreeSet::new();
    let mut pending_fees = 0u128;
    let mut pending_outputs = 0u64;
    let mut checkpointed = 0usize;
    let mut pending = 0usize;
    for bytes in receipts {
        let receipt = Receipt::decode_selected(
            bytes,
            &ledger.context(),
            ledger.descriptor().roster(),
            ledger.descriptor().limits().max_transaction_bytes,
            ledger.descriptor().receipt_profile(),
        )?;
        // Certificate quorums never replace monetary or authorization checks.
        let payment = ledger.verify_payment(crypto, receipt.payment)?;
        let id = *payment.tx_id();
        if let Some(previous) = observed.get_mut(&id) {
            previous.supplied_artifacts += 1;
            continue;
        }
        let height = ledger.applied().get(&id).map(|position| position.0);
        if height.is_some() {
            if payment
                .nullifiers()
                .iter()
                .any(|nf| ledger.spends().get(nf) != Some(&id))
            {
                return Err(AuditError::Accounting);
            }
            checkpointed += 1;
        } else {
            if cec_ledger::authority_claim(&payment)
                .is_some_and(|claim| !pending_authorities.insert(claim))
            {
                return Err(AuditError::Conflict);
            }
            for nf in payment.nullifiers() {
                if ledger.spends().contains_key(nf) || !pending_nullifiers.insert(*nf) {
                    return Err(AuditError::Conflict);
                }
            }
            pending_fees = pending_fees
                .checked_add(u128::from(payment.fee()))
                .ok_or(AuditError::Accounting)?;
            pending_outputs = pending_outputs
                .checked_add(
                    u64::try_from(payment.commitments().len())
                        .map_err(|_| AuditError::Accounting)?,
                )
                .ok_or(AuditError::Accounting)?;
            pending += 1;
        }
        observed.insert(
            id,
            ReceiptAccounting {
                tx_id_hex: hex::encode(id),
                supplied_artifacts: 1,
                checkpointed_height: height,
                public_fee_atomic: payment.fee().to_string(),
            },
        );
    }
    let pending_leaves = ledger
        .tree_size()
        .checked_add(pending_outputs)
        .ok_or(AuditError::Accounting)?;
    if pending_leaves > TREE_CAPACITY {
        return Err(AuditError::Accounting);
    }
    Ok(MonetaryAudit {
        schema: "cec-nam-monetary-audit-v1",
        status: "VERIFIED_SIGNED_CHECKPOINT_AND_SUPPLIED_FINAL_RECEIPTS",
        mode: match ledger.descriptor().mode() {
            Mode::Cec => "cec",
            Mode::BftControl => "bft-control",
        },
        checkpoint_height: ledger.height(),
        checkpoint_state_hash_hex: hex::encode(ledger.state_hash()),
        checkpoint_root_hex: hex::encode(ledger.root()),
        native_tip_hex: hex::encode(replay.native_tip()),
        engine_genesis_sha256: hex::encode(replay.engine_genesis_sha256()),
        checkpoint_tree_size: ledger.tree_size(),
        checkpoint_spent_nullifiers: ledger.spends().len(),
        issued_atomic: ledger.issued().to_string(),
        collected_fees_atomic: ledger.collected_fees().to_string(),
        supplied_receipt_artifacts: receipts.len(),
        unique_supplied_final_receipts: observed.len(),
        supplied_already_checkpointed_receipts: checkpointed,
        known_uncheckpointed_final_receipts: pending,
        known_pending_fee_atomic: pending_fees.to_string(),
        receipts: observed.into_values().collect(),
        receipt_set_scope: "Only the explicitly supplied retained receipt artifacts; counts are relative to the selected checkpoint.",
        global_final_receipt_census: "NOT_ESTABLISHED; withheld or unprovided final receipts may exist.",
        supply_condition: "Issued CEC includes notes and conserved protocol fee holdings. Pending fees remain in their existing notes until finalized settlement. Hidden-value conservation relies on the NAM proof relation; public counters alone do not prove absence of inflation.",
        effects: "Known pending fees are reported separately and have not been credited to finalized fee holdings. This read-only audit neither signs nor changes state or wallet locks.",
    })
}
