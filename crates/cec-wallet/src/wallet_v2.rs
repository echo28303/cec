//! Current NAM wallet actor state. Authenticated history, private openings and
//! durable selection remain separate authorities; no predecessor monetary reader.
use crate::{
    Result, WalletError,
    wallet_store::{CursorData, IntentData, IntentState, OwnedSpendData, WalletStore, WitnessData},
};
use cec_abci::incremental::VerifiedIncremental;
use cec_core::Id;
use cec_crypto::{NativeCrypto, PaymentContext};
use zeroize::Zeroizing;

#[cfg(feature = "pndr-note-import-candidate")]
#[path = "pndr_note_import.rs"]
pub(crate) mod pndr_import;
#[cfg(feature = "pndr-send-candidate")]
#[path = "pndr_incoming_activity.rs"]
mod pndr_incoming_activity;
#[cfg(feature = "pndr-send-candidate")]
#[path = "pndr_send.rs"]
pub(crate) mod pndr_send;
/// Complete proof verification bound to the independently selected native
/// descriptor. The native loader authenticates the engine genesis before
/// binding it here; a candidate or delivery never supplies these expectations.
pub(crate) fn native_verifier(
    descriptor: &cec_ledger::descriptor::NetworkDescriptor,
) -> Result<cec_nam::proof::Verifier> {
    let verifier =
        cec_nam::proof::Verifier::new(descriptor.nam_context().clone(), descriptor.nam_artifacts())
            .map_err(|_| WalletError::Artifact)?;
    if descriptor.swaps_enabled() {
        Ok(verifier.with_swap_bindings(
            descriptor
                .swap_native_bindings()
                .map_err(|_| WalletError::Network)?,
        ))
    } else {
        Ok(verifier)
    }
}

/// Funding output zero is a protected escrow commitment, never an ordinary
/// private note. Remaining indexes refer to the encoded nonzero native order.
pub(crate) fn require_ordinary_native_output(
    body: &cec_nam::operation::Body,
    output_index: usize,
) -> Result<()> {
    if body.outputs.get(output_index).is_none() {
        return Err(WalletError::Note);
    }
    if let cec_nam::operation::Kind::Swap { statement } = &body.kind {
        let statement =
            cec_nam::swap::Statement::decode(statement).map_err(|_| WalletError::Artifact)?;
        if statement.branch == cec_nam::swap::Branch::Funding && output_index == 0 {
            return Err(WalletError::Note);
        }
    }
    Ok(())
}

pub(crate) struct ReceivedSpendability {
    pub included: bool,
    pub owned_output_count: u16,
    pub witness_verified_output_count: u16,
    pub verified_height: u64,
    pub private_scan_height: u64,
}
pub(crate) struct StatusData {
    pub network: Id,
    pub profile: Id,
    pub observed_floor: Option<CursorData>,
    pub private_floor: Option<CursorData>,
    pub seed_only_guard: bool,
    pub contradiction_guard: bool,
    pub active_ordinary: u16,
    pub operation_count: u64,
    pub receipt_count: u64,
    pub intent_count: u64,
    pub synchronizing: bool,
}
/// Constructed only from exact authenticated current outbox inclusion.
pub(crate) struct CheckedInclusion {
    tx: Id,
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) height: u64,
    consumed: Vec<Id>,
    selection_hash: Id,
    expected_private_generation: u64,
}
pub(crate) struct WalletV2 {
    pub(crate) store: WalletStore,
}
impl WalletV2 {
    pub(crate) fn from_store(store: WalletStore) -> Self {
        Self { store }
    }
    pub(crate) fn refresh_view(&mut self, view: &mut VerifiedIncremental) -> Result<()> {
        view.refresh(self.store.joint_head()?).map_err(history)
    }

    pub(crate) fn runtime_status(&mut self) -> Result<(StatusData, Id, u64)> {
        let generation = self.store.generation();
        let wallet = self
            .store
            .joint_head()?
            .wallet_identity()
            .map_err(|_| WalletError::History)?;
        let synchronizing = self.store.synchronizing();
        let meta = self.store.metadata()?;
        let status = StatusData {
            network: meta.network,
            profile: meta.profile,
            observed_floor: meta.observed_floor.clone(),
            private_floor: meta.private_floor.clone(),
            seed_only_guard: meta.seed_only_guard,
            contradiction_guard: meta.contradiction_guard,
            active_ordinary: meta.active_ordinary,
            operation_count: meta.operation_count,
            receipt_count: meta.receipt_count,
            intent_count: meta.intent_count,
            synchronizing,
        };
        Ok((status, wallet, generation))
    }

    pub(crate) fn received_spendability(
        &mut self,
        view: &mut VerifiedIncremental,
        _crypto: &NativeCrypto,
        tx: Id,
    ) -> Result<ReceivedSpendability> {
        #[cfg(not(feature = "pndr-note-import-candidate"))]
        {
            let _ = (view, tx);
            return Err(WalletError::Network);
        }
        #[cfg(feature = "pndr-note-import-candidate")]
        {
            let context = self.pndr_context(view)?;
            let metadata = self.store.metadata()?;
            let private = metadata
                .private_floor
                .as_ref()
                .ok_or(WalletError::NotSynchronized)?;
            if private.height != view.height()
                || private.state_hash != view.state_hash()
                || metadata.public_scan_count != view.payment_count()
                || metadata.observed_floor.as_ref().is_none_or(|floor| {
                    floor.height != view.height() || floor.state_hash != view.state_hash()
                })
            {
                return Err(WalletError::NotSynchronized);
            }
            let mut output = ReceivedSpendability {
                included: false,
                owned_output_count: 0,
                witness_verified_output_count: 0,
                verified_height: view.height(),
                private_scan_height: private.height,
            };
            let Some(row) = self.checked_received_payment(view, &tx)? else {
                return Ok(output);
            };
            let payment = native_verifier(view.network_descriptor())?
                .verify(&row.payment)
                .map_err(|_| WalletError::Crypto)?;
            if payment.identity() != tx
                || !view
                    .accepted_root(&payment.body().root.bytes())
                    .map_err(history)?
            {
                return Err(WalletError::History);
            }
            for (index, commitment) in payment.body().outputs.iter().enumerate() {
                let native_position = row
                    .first_position
                    .checked_add(index as u64)
                    .ok_or(WalletError::Arithmetic)?;
                let Some(nf) = self
                    .store
                    .pndr_imported_nullifier_at_position(native_position)?
                else {
                    continue;
                };
                require_ordinary_native_output(payment.body(), index)?;
                let note = self.store.nam_note(&nf)?.ok_or(WalletError::Note)?;
                let association = self.store.pndr_association(&nf)?.ok_or(WalletError::Note)?;
                check_received_pndr_binding(
                    &context,
                    &view.genesis_hash(),
                    tx,
                    index,
                    native_position,
                    &commitment.bytes(),
                    &nf,
                    &note,
                    &association,
                )?;
                drop(self.pndr_eligible_note(view, &note, &association)?);
                output.owned_output_count = output
                    .owned_output_count
                    .checked_add(1)
                    .ok_or(WalletError::Limit)?;
                if view.spend(&nf).map_err(history)?.is_none()
                    && self.store.lock_data(&nf)?.is_none()
                {
                    output.witness_verified_output_count += 1;
                }
            }
            self.store.check_joint_selection(view.selection_hash())?;
            output.included = true;
            Ok(output)
        }
    }

    #[cfg(feature = "pndr-note-import-candidate")]
    fn checked_received_payment(
        &mut self,
        view: &mut VerifiedIncremental,
        tx: &Id,
    ) -> Result<Option<cec_ledger::paged_state::PublicPaymentRow>> {
        let Some((height, index)) = view.applied(tx).map_err(history)? else {
            return Ok(None);
        };
        let position = self
            .store
            .payment_position(tx)?
            .ok_or(WalletError::NotSynchronized)?;
        if position.global_index >= view.payment_count() {
            return Err(WalletError::History);
        }
        let row = view.payment(position.global_index).map_err(history)?;
        if row.tx != *tx
            || row.height != height
            || row.index != index
            || position.height != height
            || position.index != index
            || position.first_position != row.first_position
        {
            return Err(WalletError::History);
        }
        Ok(Some(row))
    }

    pub(crate) fn nam_secret(&mut self) -> Result<cec_nam::note::FieldBytes> {
        crate::nam_spending_secret(&*self.store.seed_copy()?)
    }
    pub(crate) fn nam_owner(&mut self) -> Result<cec_nam::note::FieldBytes> {
        let secret = self.nam_secret()?;
        cec_nam::note::owner(secret.field())
            .map(cec_nam::note::FieldBytes::from_field)
            .map_err(|_| WalletError::Crypto)
    }
}
fn history<E>(_: E) -> WalletError {
    WalletError::History
}
#[cfg(feature = "pndr-note-import-candidate")]
fn check_received_pndr_binding(
    context: &PaymentContext,
    genesis: &Id,
    tx: Id,
    output_index: usize,
    position: u64,
    commitment: &Id,
    nf: &Id,
    note: &crate::wallet_store::NamNoteData,
    association: &crate::wallet_store::pndr_import::ImportAssociation,
) -> Result<()> {
    if association.network != context.network_id
        || association.genesis != *genesis
        || association.profile != context.profile_id
        || association.tid != tx
        || usize::from(association.output_index) != output_index
        || association.position != position
        || association.commitment != *commitment
        || association.nullifier != *nf
        || note.origin != tx
        || usize::from(note.output_index) != output_index
        || note.position != position
        || note.commitment != *commitment
        || note.nullifier != *nf
    {
        return Err(WalletError::Note);
    }
    Ok(())
}

#[cfg(all(test, feature = "pndr-note-import-candidate"))]
mod received_pndr_binding_tests {
    use super::*;
    use crate::wallet_store::{NamNoteData, pndr_import::ImportAssociation};
    #[test]
    fn swap_ordinary_outputs_use_native_indexes_and_never_import_escrow() {
        use cec_nam::{
            note::FieldBytes,
            operation::{Body, Context, Kind},
            swap::{Branch, Statement},
        };
        let field = |n| FieldBytes::new([n; 32]).unwrap();
        let escrow = field(1);
        let fee_change = field(2);
        let consumption = field(3);
        let mut statement = Statement {
            context: [4; 32],
            profile: [5; 32],
            native_bindings: [6; 32],
            refund_after: 10,
            intent: field(7),
            branch: Branch::Funding,
            root: field(8),
            escrow,
            consumption,
            fee: 1,
            nullifiers: vec![field(9)],
            // Circuit slot one is absent: the fee change is native output one.
            outputs: vec![escrow, FieldBytes::new([0; 32]).unwrap(), fee_change],
            preimage: None,
        };
        let mut body = Body {
            context: Context {
                bootstrap: [10; 32],
                genesis: [11; 32],
                proof: [12; 32],
                policy: [13; 32],
            },
            root: statement.root,
            nullifiers: statement.nullifiers.clone(),
            outputs: vec![escrow, fee_change],
            fee: 1,
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            kind: Kind::Swap {
                statement: statement.encode().unwrap(),
            },
        };
        assert!(require_ordinary_native_output(&body, 0).is_err());
        require_ordinary_native_output(&body, 1).unwrap();
        assert!(require_ordinary_native_output(&body, 2).is_err());
        for branch in [Branch::Claim, Branch::Refund] {
            statement.branch = branch;
            statement.nullifiers = vec![consumption];
            statement.outputs = vec![field(14), fee_change];
            statement.preimage = (branch == Branch::Claim).then_some([15; 32]);
            body.outputs = statement.outputs.clone();
            body.kind = Kind::Swap {
                statement: statement.encode().unwrap(),
            };
            require_ordinary_native_output(&body, 0).unwrap();
            require_ordinary_native_output(&body, 1).unwrap();
            assert!(require_ordinary_native_output(&body, 2).is_err());
        }
        body.kind = Kind::Transfer;
        require_ordinary_native_output(&body, 0).unwrap();
    }
    #[test]
    fn imported_current_output_requires_exact_context_position_and_native_identity() {
        // Structural association checks only. The production caller additionally
        // verifies genuine NAM proof/history, opening/owner and current witness.
        let context = PaymentContext {
            network_id: [1; 32],
            config_hash: [2; 32],
            profile_id: [3; 32],
        };
        let genesis = [4; 32];
        let tx = [5; 32];
        let nf = [6; 32];
        let commitment = [7; 32];
        let note = NamNoteData {
            origin: tx,
            output_index: 6,
            nullifier: nf,
            commitment,
            opening: vec![],
            internal: true,
            position: 11,
        };
        let association = ImportAssociation {
            request: None,
            network: context.network_id,
            genesis,
            profile: context.profile_id,
            tid: tx,
            output_index: 6,
            commitment,
            nullifier: nf,
            position: 11,
            accepted_height: 5,
            accepted_state: [11; 32],
        };
        let check = |note: &NamNoteData, association: &ImportAssociation| {
            check_received_pndr_binding(
                &context,
                &genesis,
                tx,
                6,
                11,
                &commitment,
                &nf,
                note,
                association,
            )
        };
        assert!(check(&note, &association).is_ok());
        let mut changed = vec![association.clone(); 8];
        changed[0].network = [20; 32];
        changed[1].genesis = [20; 32];
        changed[2].profile = [20; 32];
        changed[3].tid = [20; 32];
        changed[4].output_index = 0;
        changed[5].position = 12;
        changed[6].commitment = [20; 32];
        changed[7].nullifier = [20; 32];
        for wrong in changed {
            assert!(matches!(check(&note, &wrong), Err(WalletError::Note)));
        }
        let mut changed = vec![note.clone(); 5];
        changed[0].origin = [20; 32];
        changed[1].output_index = 0;
        changed[2].position = 12;
        changed[3].commitment = [20; 32];
        changed[4].nullifier = [20; 32];
        for wrong in changed {
            assert!(matches!(
                check(&wrong, &association),
                Err(WalletError::Note)
            ));
        }
    }
}
