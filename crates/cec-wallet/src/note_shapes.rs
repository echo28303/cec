//! Read-only, opt-in private-note assertions for the finite note-shape example.
//! Expectations carry private amounts; only fixed counts/check facts serialize.
//! Durable real-input locks and native-decrypted notes supply the shape. The
//! public two-action encoding alone is never used to guess real-note counts.
use super::*;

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
    wallet: &Wallet,
    ledger: &Ledger,
    reconstructed: &OwnedNote,
    tx: &Id,
    first_position: u64,
) -> Result<()> {
    let installed = wallet
        .notes
        .get(&reconstructed.nullifier)
        .ok_or(WalletError::Note)?;
    let position = first_position
        .checked_add(reconstructed.action as u64)
        .ok_or(WalletError::Arithmetic)?;
    let index = usize::try_from(position).map_err(|_| WalletError::Note)?;
    let commitment = ExtractedNoteCommitment::from(reconstructed.note.commitment());
    let expected_state = if ledger.spends().contains_key(&installed.nullifier) {
        NoteState::Spent
    } else {
        NoteState::Spendable
    };
    if installed.origin != *tx
        || installed.action != reconstructed.action
        || installed.commitment != reconstructed.commitment
        || installed.note != reconstructed.note
        || installed.position != Some(position)
        || installed.state != expected_state
        || ledger.commitments().get(index) != Some(&installed.commitment)
        || ledger
            .tree()
            .witness(position)
            .map_err(|_| WalletError::Note)?
            .root(commitment)
            != ledger.tree().root()
    {
        return Err(WalletError::Note);
    }
    Ok(())
}

impl Wallet {
    /// Assert the complete initial positive-note inventory at trusted genesis.
    /// The example must first call the unchanged initialize_genesis operation.
    /// Values, commitments, positions, keys and witnesses stay inside the wallet.
    pub fn assert_pristine_note_values(&self, expected: &[u64]) -> Result<()> {
        self.healthy()?;
        self.store.check_current()?;
        let ledger = self.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        if ledger.height() != 0
            || !self.disk.operations.is_empty()
            || !self.disk.receipts.is_empty()
            || self.disk.seed_only_guard
            || expected.len() > 3
            || expected.contains(&0)
        {
            return Err(WalletError::History);
        }
        let mut actual = Vec::new();
        for note in self
            .notes
            .values()
            .filter(|note| note.note.value().inner() > 0)
        {
            if note.state != NoteState::Spendable
                || !ledger
                    .genesis_entries()
                    .iter()
                    .any(|g| g.entry_id() == &note.origin)
            {
                return Err(WalletError::Note);
            }
            actual.push(note.note.value().inner());
        }
        let mut expected = expected.to_vec();
        actual.sort_unstable();
        expected.sort_unstable();
        if actual != expected {
            return Err(WalletError::Note);
        }
        Ok(())
    }

    /// Assert one actual checkpointed outgoing payment and its exact received
    /// and change notes. Both wallets must have scanned the same VerifiedReplay.
    /// This does not prepare, submit, receive, unlock, rewrite, or reserve anything.
    pub fn assert_committed_note_shape(
        &self,
        crypto: &NativeCrypto,
        recipient: &Wallet,
        tx: &Id,
        request: &PaymentRequest,
        expected_inputs: &[ExpectedInput],
        expected_change: u64,
    ) -> Result<ShapeFacts> {
        self.healthy()?;
        recipient.healthy()?;
        self.store.check_current()?;
        recipient.store.check_current()?;
        let ledger = self.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        let other = recipient
            .ledger
            .as_ref()
            .ok_or(WalletError::NotSynchronized)?;
        if ledger.height() == 0
            || ledger.height() != other.height()
            || ledger.state_hash() != other.state_hash()
            || self.disk.network != recipient.disk.network
            || self.disk.profile != recipient.disk.profile
            || request.network != self.disk.network
            || self.disk.seed == recipient.disk.seed
        {
            return Err(WalletError::History);
        }
        let (own_height, _) = ledger.applied().get(tx).ok_or(WalletError::History)?;
        let operation = self
            .disk
            .operations
            .iter()
            .find(|operation| &operation.tx == tx)
            .ok_or(WalletError::UnknownOperation)?;
        if operation.state != OperationState::Checkpointed
            || operation.inputs.is_empty()
            || operation.inputs.len() > 2
            || operation.inputs.iter().collect::<BTreeSet<_>>().len() != operation.inputs.len()
        {
            return Err(WalletError::Artifact);
        }
        let payment = crypto
            .verify_payment(
                &operation.bytes,
                &ledger.payment_context(),
                ledger.accepted_roots(),
            )
            .map_err(|_| WalletError::Artifact)?;
        let committed = ledger
            .committed_payments()
            .iter()
            .find(|entry| entry.payment().tx_id() == tx)
            .ok_or(WalletError::History)?;
        if payment.tx_id() != tx || committed.payment().bytes() != operation.bytes {
            return Err(WalletError::Artifact);
        }
        let fvk = self.viewing_key()?;
        let mut actual_inputs = Vec::new();
        for nullifier in &operation.inputs {
            let note = self.notes.get(nullifier).ok_or(WalletError::Note)?;
            let position = note.position.ok_or(WalletError::Note)?;
            let commitment = ExtractedNoteCommitment::from(note.note.commitment());
            let index = usize::try_from(position).map_err(|_| WalletError::Note)?;
            if note.note.value().inner() == 0
                || note.state != NoteState::Spent
                || note.nullifier != *nullifier
                || note.note.nullifier(&fvk).to_bytes() != *nullifier
                || !payment.nullifiers().contains(nullifier)
                || commitment.to_bytes() != note.commitment
                || ledger.commitments().get(index) != Some(&note.commitment)
                || ledger.spends().get(nullifier) != Some(tx)
                || ledger
                    .tree()
                    .witness(position)
                    .map_err(|_| WalletError::Note)?
                    .root(commitment)
                    != ledger.tree().root()
            {
                return Err(WalletError::Note);
            }
            let origin = if ledger
                .genesis_entries()
                .iter()
                .any(|g| g.entry_id() == &note.origin)
            {
                InputOrigin::Genesis
            } else {
                let (prior_height, _) = ledger
                    .applied()
                    .get(&note.origin)
                    .ok_or(WalletError::History)?;
                if prior_height >= own_height {
                    return Err(WalletError::History);
                }
                match fvk.scope_for_address(&note.note.recipient()) {
                    Some(Scope::External) => InputOrigin::Recipient(note.origin),
                    Some(Scope::Internal) => InputOrigin::Change(note.origin),
                    None => return Err(WalletError::Note),
                }
            };
            actual_inputs.push(ExpectedInput {
                value: note.note.value().inner(),
                origin,
            });
        }
        match_inputs(&actual_inputs, expected_inputs)?;
        let input_value = actual_inputs.iter().try_fold(0_u128, |sum, input| {
            sum.checked_add(u128::from(input.value))
                .ok_or(WalletError::Arithmetic)
        })?;
        if input_value
            != u128::from(request.amount) + u128::from(expected_change) + u128::from(payment.fee())
            || payment.fee() != ledger.payment_context().fee
        {
            return Err(WalletError::Request);
        }

        // Reconstruct both parties' native notes and verify commitments before
        // counting positive outputs. Padding counts are the unused slots after
        // the verified private journal and positive-note reconstruction above.
        let recipient_fvk = recipient.viewing_key()?;
        let mut received = BTreeMap::new();
        let mut sender_outputs = BTreeMap::new();
        collect_payment(&mut received, &recipient_fvk, &payment, None)?;
        collect_payment(&mut sender_outputs, &fvk, &payment, None)?;
        let received: Vec<_> = received
            .values()
            .filter(|note| note.note.value().inner() > 0)
            .collect();
        let change: Vec<_> = sender_outputs
            .values()
            .filter(|note| note.note.value().inner() > 0)
            .collect();
        if received.len() != 1
            || received[0].note.recipient() != request.receiver
            || received[0].note.value().inner() != request.amount
            || change.len() != usize::from(expected_change > 0)
            || change.iter().any(|note| {
                note.note.value().inner() != expected_change
                    || !matches!(
                        fvk.scope_for_address(&note.note.recipient()),
                        Some(Scope::Internal)
                    )
            })
            || received
                .iter()
                .chain(&change)
                .map(|note| note.action)
                .collect::<BTreeSet<_>>()
                .len()
                != received.len() + change.len()
        {
            return Err(WalletError::Note);
        }
        for note in &received {
            checkpoint_output(recipient, ledger, note, tx, committed.first_position())?;
        }
        for note in &change {
            checkpoint_output(self, ledger, note, tx, committed.first_position())?;
        }
        recipient.receive_checkpointed(tx, request)?;
        let cec_receipt = if ledger.descriptor().mode() == Mode::Cec {
            let cached = recipient
                .disk
                .receipts
                .iter()
                .find(|receipt| &receipt.tx == tx)
                .ok_or(WalletError::Receipt)?;
            if verify_receipt(crypto, ledger, &cached.bytes)?.bytes() != operation.bytes {
                return Err(WalletError::Receipt);
            }
            Some(true)
        } else {
            None
        };
        let input_padding = payment
            .nullifiers()
            .len()
            .checked_sub(actual_inputs.len())
            .ok_or(WalletError::Note)?;
        let output_padding = payment
            .commitments()
            .len()
            .checked_sub(received.len() + change.len())
            .ok_or(WalletError::Note)?;
        Ok(ShapeFacts {
            real_input_notes: actual_inputs.len(),
            recipient_output_notes: received.len(),
            change_output_notes: change.len(),
            native_input_padding_slots: input_padding,
            native_output_padding_slots: output_padding,
            prior_checkpoint_input_notes: actual_inputs
                .iter()
                .filter(|input| input.origin != InputOrigin::Genesis)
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
