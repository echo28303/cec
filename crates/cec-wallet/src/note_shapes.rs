//! Read-only, opt-in private-note assertions for the finite note-shape example.
//! Expectations carry private amounts; only fixed counts/check facts serialize.
//! Durable real-input locks and native-decrypted notes supply the shape. The
//! public two-action encoding alone is never used to guess real-note counts.
use crate::{CurrentWallet, Id, PaymentRequest, Result, WalletError};
use cec_crypto::NativeCrypto;
use serde::Serialize;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InputOrigin {
    Genesis,
    Recipient(Id),
    Change(Id),
}

/// Deliberately has no Debug/Serialize implementation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedInput {
    pub value: u64,
    pub origin: InputOrigin,
}

#[derive(Serialize)]
pub struct ShapeFacts {
    pub real_input_notes: usize,
    pub recipient_output_notes: usize,
    pub change_output_notes: usize,
    pub native_input_padding_slots: usize,
    pub native_output_padding_slots: usize,
    pub prior_checkpoint_input_notes: usize,
    pub exact_durable_payment_verified: bool,
    pub native_payment_verified: bool,
    pub recipient_and_change_commitments_verified: bool,
    pub eligible_input_witnesses_verified: bool,
    pub checkpoint_output_witnesses_verified: bool,
    pub input_values_fee_and_change_verified: bool,
    pub strictly_prior_checkpoint_dependencies_verified: bool,
    pub cec_receipt_verified: Option<bool>,
    pub native_checkpoint_verified: bool,
}

fn match_inputs(actual: &[ExpectedInput], expected: &[ExpectedInput]) -> Result<()> {
    if actual.is_empty()
        || actual.len() > 2
        || actual.len() != expected.len()
        || expected.iter().any(|input| input.value == 0)
    {
        return Err(WalletError::Note);
    }
    let mut matched = [false; 2];
    for item in actual {
        let Some(index) = expected
            .iter()
            .enumerate()
            .position(|(index, expected)| !matched[index] && item == expected)
        else {
            return Err(WalletError::Note);
        };
        matched[index] = true;
    }
    Ok(())
}

fn checkpoint_output(
    wallet: &mut CurrentWallet,
    reconstructed: &crate::wallet_store::NoteData,
    tx: &Id,
    first_position: u64,
) -> Result<()> {
    let installed = wallet
        .wallet
        .store
        .note_data(&reconstructed.nullifier)?
        .ok_or(WalletError::Note)?;
    let position = first_position
        .checked_add(u64::from(reconstructed.action))
        .ok_or(WalletError::Arithmetic)?;
    let fvk = crate::retained_viewing_key(&wallet.wallet.spending_key()?);
    let note = crate::wallet_v2::reconstruct(reconstructed, &fvk)?;
    let installed_note = crate::wallet_v2::reconstruct(&installed, &fvk)?;
    let commitment = orchard::note::ExtractedNoteCommitment::from(note.commitment());
    if installed.origin != *tx
        || installed.action != reconstructed.action
        || installed.commitment != reconstructed.commitment
        || installed_note != note
        || installed.position != Some(position)
        || wallet
            .view
            .commitment(position)
            .map_err(|_| WalletError::History)?
            != installed.commitment
        || wallet
            .view
            .witness(position)
            .map_err(|_| WalletError::History)?
            .root(commitment)
            .to_bytes()
            != wallet.view.root()
    {
        return Err(WalletError::Note);
    }
    Ok(())
}

impl CurrentWallet {
    pub fn assert_pristine_note_values(&mut self, expected: &[u64]) -> Result<()> {
        self.wallet.check_observer(&mut self.view)?;
        let metadata = self.wallet.store.metadata()?;
        if self.view.height() != 0
            || metadata.operation_count != 0
            || metadata.receipt_count != 0
            || metadata.intent_count != 0
            || metadata.seed_only_guard
            || expected.len() > 3
            || expected.contains(&0)
        {
            return Err(WalletError::History);
        }
        let mut actual = Vec::new();
        for note in self.current_notes()?.iter().filter(|note| note.value > 0) {
            if note.position.is_none()
                || self.wallet.store.lock_data(&note.nullifier)?.is_some()
                || !self
                    .genesis
                    .ledger()
                    .genesis_entries()
                    .iter()
                    .any(|g| *g.entry_id() == note.origin)
            {
                return Err(WalletError::Note);
            }
            actual.push(note.value);
        }
        let mut expected = expected.to_vec();
        actual.sort_unstable();
        expected.sort_unstable();
        if actual != expected {
            return Err(WalletError::Note);
        }
        self.wallet
            .store
            .check_joint_selection(self.view.selection_hash())
    }

    /// Inspect exact current journal inputs and independently verified checkpoint
    /// placement. Reads retain the selected writer lease and grant no new locks.
    pub fn assert_committed_note_shape(
        &mut self,
        crypto: &NativeCrypto,
        recipient: &mut CurrentWallet,
        tx: &Id,
        request: &PaymentRequest,
        expected_inputs: &[ExpectedInput],
        expected_change: u64,
    ) -> Result<ShapeFacts> {
        let context = self.wallet.check_observer(&mut self.view)?;
        recipient.wallet.check_observer(&mut recipient.view)?;
        if self.view.height() == 0
            || self.view.height() != recipient.view.height()
            || self.view.state_hash() != recipient.view.state_hash()
            || self.view.context() != recipient.view.context()
            || request.network != self.view.context().network
            || self.wallet.store.seed_copy()?.as_slice()
                == recipient.wallet.store.seed_copy()?.as_slice()
        {
            return Err(WalletError::History);
        }
        let (own_height, own_index) = self
            .view
            .applied(tx)
            .map_err(|_| WalletError::History)?
            .ok_or(WalletError::History)?;
        let operation = self
            .wallet
            .store
            .operation(tx)?
            .ok_or(WalletError::UnknownOperation)?;
        if self
            .wallet
            .store
            .state_data(tx)?
            .is_none_or(|s| s.state != crate::wallet_store::CurrentState::Checkpointed)
            || operation.owned_real_inputs.is_empty()
            || operation.owned_real_inputs.len() > 2
            || operation
                .owned_real_inputs
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != operation.owned_real_inputs.len()
        {
            return Err(WalletError::Artifact);
        }
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        self.wallet
            .store
            .stream_blob(&operation.bytes, &mut *bytes)?;
        let payment = crate::wallet_v2::verify_payment(crypto, &mut self.view, &context, &bytes)?;
        let position = self
            .wallet
            .store
            .payment_position(tx)?
            .ok_or(WalletError::History)?;
        let committed = self
            .view
            .payment(position.global_index)
            .map_err(|_| WalletError::History)?;
        if payment.tx_id() != tx
            || committed.tx != *tx
            || committed.payment != bytes.as_slice()
            || committed.height != own_height
            || committed.index != own_index
            || position.first_position != committed.first_position
        {
            return Err(WalletError::Artifact);
        }
        let fvk = crate::retained_viewing_key(&self.wallet.spending_key()?);
        let mut actual_inputs = Vec::new();
        for nf in &operation.owned_real_inputs {
            let data = self.wallet.store.note_data(nf)?.ok_or(WalletError::Note)?;
            let note = crate::wallet_v2::reconstruct(&data, &fvk)?;
            let position = data.position.ok_or(WalletError::Note)?;
            if data.value == 0
                || !payment.nullifiers().contains(nf)
                || self.view.spend(nf).map_err(|_| WalletError::History)? != Some(*tx)
                || self
                    .view
                    .commitment(position)
                    .map_err(|_| WalletError::History)?
                    != data.commitment
                || self
                    .view
                    .witness(position)
                    .map_err(|_| WalletError::History)?
                    .root(orchard::note::ExtractedNoteCommitment::from(
                        note.commitment(),
                    ))
                    .to_bytes()
                    != self.view.root()
            {
                return Err(WalletError::Note);
            }
            let origin = if self
                .genesis
                .ledger()
                .genesis_entries()
                .iter()
                .any(|g| *g.entry_id() == data.origin)
            {
                InputOrigin::Genesis
            } else {
                let (prior_height, _) = self
                    .view
                    .applied(&data.origin)
                    .map_err(|_| WalletError::History)?
                    .ok_or(WalletError::History)?;
                if prior_height >= own_height {
                    return Err(WalletError::History);
                }
                if data.internal {
                    InputOrigin::Change(data.origin)
                } else {
                    InputOrigin::Recipient(data.origin)
                }
            };
            actual_inputs.push(ExpectedInput {
                value: data.value,
                origin,
            });
        }
        match_inputs(&actual_inputs, expected_inputs)?;
        let input_value: u128 = actual_inputs.iter().map(|n| u128::from(n.value)).sum();
        if input_value
            != u128::from(request.amount) + u128::from(expected_change) + u128::from(payment.fee())
            || payment.fee() != context.fee
        {
            return Err(WalletError::Request);
        }
        let recipient_fvk = crate::retained_viewing_key(&recipient.wallet.spending_key()?);
        let received: Vec<_> = crate::wallet_v2::payment_notes(
            &payment,
            &recipient_fvk,
            Some(committed.first_position),
        )?
        .into_iter()
        .filter(|n| n.value > 0)
        .collect();
        let change: Vec<_> =
            crate::wallet_v2::payment_notes(&payment, &fvk, Some(committed.first_position))?
                .into_iter()
                .filter(|n| n.value > 0)
                .collect();
        if received.len() != 1
            || received[0].recipient.as_slice() != request.receiver.to_raw_address_bytes()
            || received[0].value != request.amount
            || change.len() != usize::from(expected_change > 0)
            || change
                .iter()
                .any(|n| n.value != expected_change || !n.internal)
            || received
                .iter()
                .chain(&change)
                .map(|n| n.action)
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != received.len() + change.len()
        {
            return Err(WalletError::Note);
        }
        for note in &received {
            checkpoint_output(recipient, note, tx, committed.first_position)?;
        }
        for note in &change {
            checkpoint_output(self, note, tx, committed.first_position)?;
        }
        recipient.receive_checkpointed(tx, request)?;
        let cec_receipt = if self.view.network_descriptor().mode() == cec_ledger::Mode::Cec {
            let cached = recipient
                .wallet
                .store
                .receipt(tx)?
                .ok_or(WalletError::Receipt)?;
            let raw = recipient
                .wallet
                .store
                .read_receipt_blob(&cached.bytes, self.view.network_descriptor().roster())?;
            let receipt = cec_core::certificate::Receipt::decode(
                &raw,
                &self.view.context(),
                self.view.network_descriptor().roster(),
                cec_crypto::PAYMENT_BYTES,
            )
            .map_err(|_| WalletError::Receipt)?;
            let checked = crate::wallet_v2::verify_payment(
                crypto,
                &mut self.view,
                &context,
                receipt.payment,
            )?;
            if checked.bytes() != bytes.as_slice() {
                return Err(WalletError::Receipt);
            }
            Some(true)
        } else {
            None
        };
        self.wallet
            .store
            .check_joint_selection(self.view.selection_hash())?;
        recipient
            .wallet
            .store
            .check_joint_selection(recipient.view.selection_hash())?;
        Ok(ShapeFacts {
            real_input_notes: actual_inputs.len(),
            recipient_output_notes: received.len(),
            change_output_notes: change.len(),
            native_input_padding_slots: 2usize
                .checked_sub(actual_inputs.len())
                .ok_or(WalletError::Note)?,
            native_output_padding_slots: 2usize
                .checked_sub(received.len() + change.len())
                .ok_or(WalletError::Note)?,
            prior_checkpoint_input_notes: actual_inputs
                .iter()
                .filter(|n| n.origin != InputOrigin::Genesis)
                .count(),
            exact_durable_payment_verified: true,
            native_payment_verified: true,
            recipient_and_change_commitments_verified: true,
            eligible_input_witnesses_verified: true,
            checkpoint_output_witnesses_verified: true,
            input_values_fee_and_change_verified: true,
            strictly_prior_checkpoint_dependencies_verified: true,
            cec_receipt_verified: cec_receipt,
            native_checkpoint_verified: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(value: u64, origin: InputOrigin) -> ExpectedInput {
        ExpectedInput { value, origin }
    }

    #[test]
    fn exact_private_input_multiset_is_order_independent_but_not_amount_only() {
        let first = input(5, InputOrigin::Genesis);
        let second = input(6, InputOrigin::Genesis);
        assert!(match_inputs(&[first, second], &[second, first]).is_ok());
        assert!(match_inputs(&[first, second], &[first, first]).is_err());
        assert!(
            match_inputs(
                &[input(5, InputOrigin::Change([1; 32]))],
                &[input(5, InputOrigin::Recipient([1; 32]))]
            )
            .is_err()
        );
        assert!(
            match_inputs(
                &[input(5, InputOrigin::Recipient([1; 32]))],
                &[input(5, InputOrigin::Recipient([2; 32]))]
            )
            .is_err()
        );
    }

    #[test]
    fn expected_real_inputs_are_positive_and_fixed_arity() {
        let positive = input(5, InputOrigin::Genesis);
        assert!(match_inputs(&[], &[]).is_err());
        assert!(match_inputs(&[positive; 3], &[positive; 3]).is_err());
        assert!(
            match_inputs(
                &[input(0, InputOrigin::Genesis)],
                &[input(0, InputOrigin::Genesis)]
            )
            .is_err()
        );
        assert!(match_inputs(&[positive], &[positive, positive]).is_err());
    }
}
