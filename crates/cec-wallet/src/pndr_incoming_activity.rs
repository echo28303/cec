//! Recipient-side join of authenticated private import and signed append data.
use super::*;
use crate::{
    pndr_api::{
        IncomingActivityFacts, IncomingActivityOutput, IncomingAvailability,
        OwnerPaymentObservationContext,
    },
    pndr_fee_projection::fee_cut,
};
use cec_nam::{amount::Atomic, operation::Candidate};

impl WalletV2 {
    pub(crate) fn pndr_incoming_activity(
        &mut self,
        view: &mut VerifiedIncremental,
        tx: Id,
        service_valid_until_unix: Option<u64>,
    ) -> Result<IncomingActivityFacts> {
        let selection = view.selection_hash();
        self.store.check_joint_selection(selection)?;
        let source = view.context();
        let wallet_id = self
            .store
            .joint_head()?
            .wallet_identity()
            .map_err(history)?;
        let nam = view.network_descriptor().nam_context();
        let mut facts = IncomingActivityFacts {
            transaction_id_hex: hex::encode(tx),
            context: OwnerPaymentObservationContext {
                wallet_id,
                selection: cec_abci::joint_head::Context {
                    network: source.network,
                    config: source.config,
                    profile: source.profile,
                    genesis: view.genesis_hash(),
                },
                nam_context_hex: hex::encode(nam.identity()),
                proof_hex: hex::encode(nam.proof),
                policy_hex: hex::encode(nam.policy),
            },
            observation: fee_cut(view, view.height())?,
            private_selection: Some(selection),
            availability: None,
            outputs: Vec::new(),
        };
        let Some(row) = self.checked_received_payment(view, &tx)? else {
            return Ok(facts);
        };
        // The verified append already authenticated the proof. Rejoin the
        // exact candidate and its output order with the local import index.
        let candidate = Candidate::decode(&row.payment).map_err(history)?;
        if candidate.identity().map_err(history)? != tx
            || &candidate.body.context != view.network_descriptor().nam_context()
        {
            return Err(WalletError::History);
        }
        let context = PaymentContext {
            network_id: source.network,
            config_hash: source.config,
            profile_id: source.profile,
        };
        let current: Result<_> = service_valid_until_unix
            .map(|until| {
                let (_, cut) = self.ordinary_plan_cut(view)?;
                let checked = self.pndr_ordinary_validation(view)?;
                Ok((
                    IncomingAvailability {
                        cut,
                        service_valid_until_unix: until,
                    },
                    checked,
                ))
            })
            .transpose();
        let mut current = match current {
            Ok(value) => value,
            Err(WalletError::NotSynchronized | WalletError::RecoveryGuarded) => None,
            Err(error) => return Err(error),
        };
        let mut historical = None;
        for (output_index, commitment) in candidate.body.outputs.iter().enumerate() {
            let position = row
                .first_position
                .checked_add(u64::try_from(output_index).map_err(|_| WalletError::Limit)?)
                .ok_or(WalletError::Arithmetic)?;
            let Some(nullifier) = self.store.pndr_imported_nullifier_at_position(position)? else {
                continue;
            };
            let note = self.store.nam_note(&nullifier)?.ok_or(WalletError::Note)?;
            if note.internal {
                continue;
            }
            require_ordinary_native_output(&candidate.body, output_index)?;
            let association = self
                .store
                .pndr_association(&nullifier)?
                .ok_or(WalletError::Note)?;
            let commitment = commitment.bytes();
            check_received_pndr_binding(
                &context,
                &facts.context.selection.genesis,
                tx,
                output_index,
                position,
                &commitment,
                &nullifier,
                &note,
                &association,
            )?;
            let (opening, eligible_at_cut) = if let Some((_, checked)) = &mut current
                && self.store.lock_data(&nullifier)?.is_none()
                && view.spend(&nullifier).map_err(history)?.is_none()
            {
                let eligible =
                    self.pndr_eligible_note_at_cut(view, &note, &association, checked)?;
                (eligible.opening, true)
            } else {
                // Receipt remains available through the authenticated append
                // and owned opening, without asserting current membership.
                if historical.is_none() {
                    historical = Some((
                        Zeroizing::new(self.nam_secret()?),
                        view.state_hash_at(row.height).map_err(history)?,
                    ));
                }
                let (secret, received_state) = historical.as_ref().ok_or(WalletError::Note)?;
                let opening = note.opening()?;
                if association.accepted_height != row.height
                    || association.accepted_state != *received_state
                    || opening.commitment().map_err(|_| WalletError::Note)?.bytes() != commitment
                    || opening
                        .nullifier(secret.field())
                        .map_err(|_| WalletError::Note)?
                        .bytes()
                        != nullifier
                {
                    return Err(WalletError::Note);
                }
                (opening, false)
            };
            facts.outputs.push(IncomingActivityOutput {
                output_index: note.output_index,
                received_height: row.height,
                asset: opening.asset,
                amount: Atomic(u128::from(opening.amount)).into(),
                eligible_at_cut,
            });
        }
        self.store.check_joint_selection(selection)?;
        if facts.outputs.iter().any(|output| output.eligible_at_cut) {
            facts.availability = current.map(|(availability, _)| availability);
        }
        Ok(facts)
    }
}
