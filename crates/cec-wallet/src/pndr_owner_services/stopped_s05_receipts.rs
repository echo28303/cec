//! Exact historical receipt verification for the stopped R2 fixture.

use super::*;
use cec_abci::observer::VerifiedReplay;
use cec_nam::operation::Candidate;
use serde::Serialize;

#[derive(Serialize)]
pub(crate) struct StoppedReceipt {
    candidate: String,
    output_index: u16,
    asset: String,
    atoms: String,
    commitment: String,
    position: u64,
    inclusion_height: u64,
    frame_sha256: String,
}

impl PndrOwnerServices {
    pub(crate) fn fixture_stopped_s05_receipts(
        &self,
        wallet: &mut WalletV2,
        own_view: &mut VerifiedIncremental,
        replay: &VerifiedReplay,
        deadline: Instant,
    ) -> Result<Vec<StoppedReceipt>> {
        use crate::wallet_v2::require_ordinary_native_output;

        let role = self
            .config
            .endpoint_root
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(WalletError::Network)?;
        let stage = crate::s03_financial_fixture::Fixture::GuiS05R2.root();
        if !matches!(role, "q" | "r")
            || self.config.endpoint_root != stage.join(role)
            || self.config.history_blocks != stage.join("history")
            || replay.ledger().height() != 214
            || replay.ledger().context() != own_view.context()
            || replay.ledger().genesis_hash() != own_view.genesis_hash()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        wallet.pndr_context(own_view)?;
        let owner = wallet.nam_owner()?;
        let found = self.discover(Some(deadline))?;
        let ledger = replay.ledger();
        let mut seen = BTreeSet::new();
        let mut receipts = Vec::new();
        for (transaction, frame) in found.frames {
            check_discovery_deadline(Some(deadline))?;
            let Some(opened) = wallet.pndr_open(own_view, &frame, &self.envelope)? else {
                return Err(WalletError::Note);
            };
            let payload = opened.payload;
            if opened.internal || payload.transaction != transaction || payload.request.is_some() {
                return Err(WalletError::Note);
            }
            let signed = ledger
                .committed_payments()
                .iter()
                .find(|entry| entry.payment().tx_id() == &transaction)
                .ok_or(WalletError::UnknownOperation)?;
            let candidate =
                Candidate::decode(signed.payment().bytes()).map_err(|_| WalletError::Artifact)?;
            let index = usize::from(payload.output_index);
            let position = signed
                .first_position()
                .checked_add(index as u64)
                .ok_or(WalletError::Arithmetic)?;
            let commitment = payload
                .opening
                .commitment()
                .map_err(|_| WalletError::Note)?
                .bytes();
            require_ordinary_native_output(&candidate.body, index)?;
            payload
                .check_association(
                    &candidate.body.outputs,
                    &candidate.body.context.identity(),
                    &transaction,
                    owner,
                    &payload.association,
                )
                .map_err(|_| WalletError::Note)?;
            if candidate.identity().map_err(|_| WalletError::Artifact)? != transaction
                || ledger
                    .applied()
                    .get(&transaction)
                    .map(|(height, _)| *height)
                    != Some(signed.height())
                || ledger.commitments().get(position as usize) != Some(&commitment)
                || !seen.insert((transaction, payload.output_index))
            {
                return Err(WalletError::History);
            }
            receipts.push(StoppedReceipt {
                candidate: hex::encode(transaction),
                output_index: payload.output_index,
                asset: hex::encode(payload.opening.asset),
                atoms: payload.opening.amount.to_string(),
                commitment: hex::encode(commitment),
                position,
                inclusion_height: signed.height(),
                frame_sha256: hex::encode(Sha256::digest(&frame)),
            });
        }
        if receipts.is_empty() {
            return Err(WalletError::UnknownOperation);
        }
        Ok(receipts)
    }
}
