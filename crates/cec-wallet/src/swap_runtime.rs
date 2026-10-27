//! Rooted native escrow authority for the production actor. Ordinary IntentData
//! is deliberately absent: both native branches use their separate swap domain.
const SELECTION_ROWS: usize = 128;
use super::*;
use crate::wallet_store::{SwapIntentData, SwapOutboxData};
use cec_crypto::swap::{SwapBranch, SwapPublicTerms, VerifiedSwapLock};
use orchard::Address;
use sha2::{Digest, Sha256};

pub(crate) struct SwapProofIntent {
    request: SwapIntentData,
    inputs: Vec<SpendInput>,
    claim: [PaymentOutput; 2],
    refund: [PaymentOutput; 2],
    terms: SwapPublicTerms,
    anchor: Anchor,
}
pub(crate) struct SwapProofResult {
    request: SwapIntentData,
    bytes: Zeroizing<Vec<u8>>,
}
impl SwapProofResult {
    pub(crate) fn id(&self) -> Id {
        self.request.id
    }
}
pub(crate) struct CheckedSwapProof {
    outbox: SwapOutboxData,
    generation: u64,
    selection: Id,
}
impl SwapProofIntent {
    pub(crate) fn prove(self, crypto: &NativeCrypto) -> Result<SwapProofResult> {
        let bytes = crypto
            .build_swap_lock(
                &self.terms,
                &self.inputs,
                &self.claim,
                &self.refund,
                self.anchor,
            )
            .map_err(|_| WalletError::Crypto)?;
        Ok(SwapProofResult {
            request: self.request,
            bytes: Zeroizing::new(bytes),
        })
    }
}
impl WalletV2 {
    pub(crate) fn swap_viewing_key(&mut self) -> Result<FullViewingKey> {
        Ok(FullViewingKey::from(&self.spending_key()?))
    }
    /// Returns an exact previous outbox, never a replacement authorization.
    pub(crate) fn swap_outbox(&mut self, id: Id) -> Result<Option<SwapOutboxData>> {
        self.store.swap_outbox(&id)
    }
    pub(crate) fn swap_pending(&mut self, after: Option<&Id>) -> Result<Vec<Id>> {
        self.store.pending_swaps(after, 32)
    }
    pub(crate) fn swap_request_digest(
        terms: &SwapPublicTerms,
        claim: &PaymentRequest,
        refund: &PaymentRequest,
    ) -> Result<Id> {
        let mut raw = Zeroizing::new(terms.encode().map_err(|_| WalletError::Request)?);
        raw.extend_from_slice(&claim.receiver.to_raw_address_bytes());
        raw.extend_from_slice(&claim.amount.to_le_bytes());
        raw.extend_from_slice(&refund.receiver.to_raw_address_bytes());
        Ok(Sha256::digest(&raw).into())
    }
    /// Selects at most one bounded indexed note page. If that page cannot form
    /// two positive native inputs, callers retain the operation and consolidate
    /// through a separately finalized ordinary self-payment before retrying.
    pub(crate) fn reserve_swap_proof(
        &mut self,
        view: &mut VerifiedIncremental,
        id: Id,
        terms: &SwapPublicTerms,
        claim: &PaymentRequest,
        refund: &PaymentRequest,
    ) -> Result<SwapProofIntent> {
        let context = self.check_view(view)?;
        if !view.network_descriptor().swaps_enabled()
            || terms.context != context
            || terms.genesis_hash != view.genesis_hash()
            || claim.network != context.network_id
            || refund.network != context.network_id
            || claim.amount != refund.amount
        {
            return Err(WalletError::Network);
        }
        let digest = Self::swap_request_digest(terms, claim, refund)?;
        if let Some(old) = self.store.swap_intent(&id)? {
            if old.request_digest != digest {
                return Err(WalletError::Request);
            }
            return self.retry_swap_proof(view, id);
        }
        if let Some(old) = self.store.swap_outbox(&id)? {
            return Err(if old.request_digest == digest {
                WalletError::TerminalOperation
            } else {
                WalletError::Request
            });
        }
        let sk = self.spending_key()?;
        let fvk = FullViewingKey::from(&sk);
        if fvk.scope_for_address(&refund.receiver).is_none() {
            return Err(WalletError::Request);
        }
        let required = u128::from(claim.amount) + u128::from(context.fee);
        let (ids, more) = self.store.candidate_ids_seek(None, SELECTION_ROWS)?;
        let mut candidates = Vec::new();
        for nf in ids {
            if self.store.lock_data(&nf)?.is_some()
                || view.spend(&nf).map_err(history)?.is_some()
                || view.sealed_by(&nf).map_err(history)?.is_some()
            {
                continue;
            }
            let data = self.store.note_data(&nf)?.ok_or(WalletError::Note)?;
            if data.value == 0 {
                continue;
            }
            let note = reconstruct(&data, &fvk)?;
            let position = data.position.ok_or(WalletError::NotSynchronized)?;
            let path = view.witness(position).map_err(history)?;
            if view.commitment(position).map_err(history)? != data.commitment
                || path
                    .root(ExtractedNoteCommitment::from(note.commitment()))
                    .to_bytes()
                    != view.root()
            {
                return Err(WalletError::Note);
            }
            candidates.push((data, note, path));
        }
        let mut chosen = None;
        for (i, a) in candidates.iter().enumerate() {
            for (j, b) in candidates.iter().enumerate().skip(i + 1) {
                let total = u128::from(a.0.value) + u128::from(b.0.value);
                if total >= required
                    && total - required <= u128::from(u64::MAX)
                    && chosen.is_none_or(|(old, _, _)| total < old)
                {
                    chosen = Some((total, i, j));
                }
            }
        }
        let Some((total, i, j)) = chosen else {
            return Err(if more.is_some() {
                WalletError::NotSynchronized
            } else {
                WalletError::Consolidation
            });
        };
        let selected = [&candidates[i], &candidates[j]];
        let request = SwapIntentData {
            id,
            request_digest: digest,
            terms: terms.encode().map_err(|_| WalletError::Request)?,
            claim_receiver: claim.receiver.to_raw_address_bytes().to_vec(),
            refund_receiver: refund.receiver.to_raw_address_bytes().to_vec(),
            amount: claim.amount,
            inputs: [selected[0].0.nullifier, selected[1].0.nullifier],
            witnesses: selected
                .iter()
                .map(|n| WitnessData {
                    position: n.2.position(),
                    siblings: n.2.auth_path().iter().map(|n| n.to_bytes()).collect(),
                })
                .collect(),
            anchor: view.root(),
            snapshot: CursorData {
                height: view.height(),
                state_hash: view.state_hash(),
            },
            selection_hash: view.selection_hash(),
            change: (total - required) as u64,
            change_index: [0; 11],
        };
        self.store.check_joint_selection(view.selection_hash())?;
        let request = self.store.reserve_swap(request)?;
        self.refresh_view(view)?;
        self.retry_swap_proof(view, request.id)
    }
    pub(crate) fn retry_swap_proof(
        &mut self,
        view: &mut VerifiedIncremental,
        id: Id,
    ) -> Result<SwapProofIntent> {
        let context = self.check_view(view)?;
        let request = self
            .store
            .swap_intent(&id)?
            .ok_or(WalletError::UnknownOperation)?;
        let terms = SwapPublicTerms::decode(&request.terms).map_err(|_| WalletError::Artifact)?;
        if terms.context != context
            || terms.genesis_hash != view.genesis_hash()
            || !view.accepted_root(&request.anchor).map_err(history)?
        {
            return Err(WalletError::History);
        }
        let sk = self.spending_key()?;
        let fvk = FullViewingKey::from(&sk);
        let mut inputs = Vec::with_capacity(2);
        for (nf, witness) in request.inputs.iter().zip(&request.witnesses) {
            if view.spend(nf).map_err(history)?.is_some()
                || view.sealed_by(nf).map_err(history)?.is_some()
                || self
                    .store
                    .lock_data(nf)?
                    .is_none_or(|l| l.original != id || l.current_child.is_some())
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let data = self.store.note_data(nf)?.ok_or(WalletError::Note)?;
            let note = reconstruct(&data, &fvk)?;
            let path = decode_witness(witness)?;
            if data.position != Some(u64::from(witness.position))
                || view
                    .commitment(u64::from(witness.position))
                    .map_err(history)?
                    != data.commitment
                || path
                    .root(ExtractedNoteCommitment::from(note.commitment()))
                    .to_bytes()
                    != request.anchor
            {
                return Err(WalletError::Note);
            }
            inputs.push(SpendInput {
                spending_key: sk.clone(),
                note,
                path,
            });
        }
        let address = |raw: &[u8]| -> Result<cec_crypto::Address> {
            let bytes = raw.try_into().map_err(|_| WalletError::Artifact)?;
            Option::from(cec_crypto::Address::from_raw_address_bytes(&bytes))
                .ok_or(WalletError::Artifact)
        };
        let change = fvk.address_at(
            zip32::DiversifierIndex::from(request.change_index),
            Scope::Internal,
        );
        let claim = [
            PaymentOutput::new(address(&request.claim_receiver)?, request.amount),
            PaymentOutput::new(change, request.change),
        ];
        let refund = [
            PaymentOutput::new(address(&request.refund_receiver)?, request.amount),
            PaymentOutput::new(change, request.change),
        ];
        let anchor = Option::from(Anchor::from_bytes(request.anchor)).ok_or(WalletError::Note)?;
        Ok(SwapProofIntent {
            request,
            inputs,
            claim,
            refund,
            terms,
            anchor,
        })
    }
    pub(crate) fn verified_swap_lock(
        &mut self,
        crypto: &NativeCrypto,
        view: &mut VerifiedIncremental,
        bytes: &[u8],
    ) -> Result<VerifiedSwapLock> {
        // Observing and recovering a saved fixed-payee escrow does not authorize
        // new baseline spending. Seed/contradiction guards remain on preparation
        // and funding, while monitoring and fixed branch recovery remain usable.
        let context = self.check_observer(view)?;
        let hints =
            cec_crypto::swap::unverified_swap_anchor_hints(bytes, &context, &view.genesis_hash())
                .map_err(|_| WalletError::Artifact)?;
        struct Roots(Vec<Id>);
        impl RootMembership for Roots {
            fn contains_root(&self, id: &Id) -> bool {
                self.0.contains(id)
            }
        }
        let mut roots = Vec::with_capacity(2);
        for root in hints {
            if view.accepted_root(&root).map_err(history)? {
                roots.push(root);
            }
        }
        crypto
            .verify_swap_lock(bytes, &context, &view.genesis_hash(), &Roots(roots))
            .map_err(|_| WalletError::Crypto)
    }
    pub(crate) fn check_swap_proof(
        &mut self,
        crypto: &NativeCrypto,
        view: &mut VerifiedIncremental,
        result: SwapProofResult,
    ) -> Result<CheckedSwapProof> {
        let request = self
            .store
            .swap_intent(&result.request.id)?
            .ok_or(WalletError::UnknownOperation)?;
        if request.request_digest != result.request.request_digest
            || request.inputs != result.request.inputs
        {
            return Err(WalletError::Artifact);
        }
        let verified = self.verified_swap_lock(crypto, view, &result.bytes)?;
        if verified
            .terms()
            .encode()
            .map_err(|_| WalletError::Artifact)?
            != request.terms
            || request
                .inputs
                .iter()
                .any(|nf| !verified.nullifiers().contains(nf))
        {
            return Err(WalletError::Artifact);
        }
        for nf in &request.inputs {
            if view.spend(nf).map_err(history)?.is_some()
                || view.sealed_by(nf).map_err(history)?.is_some()
                || self
                    .store
                    .lock_data(nf)?
                    .is_none_or(|l| l.original != request.id || l.current_child.is_some())
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let fvk = FullViewingKey::from(&self.spending_key()?);
        let raw = request
            .refund_receiver
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let address = Option::from(cec_crypto::Address::from_raw_address_bytes(&raw))
            .ok_or(WalletError::Artifact)?;
        let scope = fvk.scope_for_address(&address).ok_or(WalletError::Note)?;
        verified
            .check_private_output(
                SwapBranch::Refund,
                &fvk.to_ivk(scope),
                &address,
                request.amount,
            )
            .map_err(|_| WalletError::Note)?;
        Ok(CheckedSwapProof {
            outbox: SwapOutboxData {
                id: request.id,
                request_digest: request.request_digest,
                lock_id: *verified.lock_id(),
                inputs: request.inputs,
                bytes: result.bytes.to_vec(),
            },
            generation: self.store.generation(),
            selection: view.selection_hash(),
        })
    }
    pub(crate) fn publish_swap_proof(&mut self, checked: CheckedSwapProof) -> Result<Id> {
        if self.store.generation() != checked.generation {
            return Err(WalletError::JournalRollback);
        }
        self.store.check_joint_selection(checked.selection)?;
        self.store.finish_swap(&checked.outbox)?;
        Ok(checked.outbox.lock_id)
    }
}

impl WalletV2 {
    /// Verifies the uniquely agreed payout action after authenticated branch
    /// release and private scan completion. Owned change cannot substitute for
    /// a spent, reserved or missing beneficiary payout.
    pub(crate) fn native_public_recipient_spendable(
        &mut self,
        view: &mut VerifiedIncremental,
        crypto: &NativeCrypto,
        lock: &VerifiedSwapLock,
        record: &cec_ledger::SwapRecord,
        branch: SwapBranch,
        agreement: &cec_swap_core::terms::Agreement,
    ) -> Result<bool> {
        let metadata = self.store.metadata()?;
        if metadata.seed_only_guard || metadata.contradiction_guard {
            return Ok(false);
        }
        self.native_release_provenance(view, crypto, lock, record, branch, [0; 32], agreement)?;
        let fvk = self.scan_viewing_key()?;
        let raw: [u8; 43] = match branch {
            SwapBranch::Claim => &agreement.cec_claim_destination,
            SwapBranch::Refund => &agreement.cec_refund_destination,
        }
        .as_slice()
        .try_into()
        .map_err(|_| WalletError::Address)?;
        let address = Option::<Address>::from(Address::from_raw_address_bytes(&raw))
            .ok_or(WalletError::Address)?;
        let scope = fvk
            .scope_for_address(&address)
            .ok_or(WalletError::Address)?;
        let payout = lock
            .check_private_output(
                branch,
                &fvk.to_ivk(scope),
                &address,
                agreement.cec_min_receive,
            )
            .map_err(|_| WalletError::Note)?;
        let mut selected = None;
        for received in lock.trial_decrypt(branch, &fvk.to_ivk(scope)) {
            let data = received_data(
                record.lock_id,
                &lock.commitments(branch),
                received,
                &fvk,
                scope,
                record.first_position,
            )?;
            if usize::from(data.action) == payout.action_index {
                if selected.replace(data.nullifier).is_some() {
                    return Err(WalletError::Note);
                }
            }
        }
        let nf = selected.ok_or(WalletError::Note)?;
        Ok(view.spend(&nf).map_err(history)?.is_none() && self.store.lock_data(&nf)?.is_none())
    }
    /// Mint an opaque local recipient capability only after genuine protected
    /// release/private replay, exact agreed payout decoding and reservation checks.
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub(crate) fn native_recipient_spendability_snapshot(
        &mut self,
        view: &mut VerifiedIncremental,
        crypto: &NativeCrypto,
        lock: &VerifiedSwapLock,
        lock_bytes: &[u8],
        record: &cec_ledger::SwapRecord,
        branch: SwapBranch,
        agreement: &cec_swap_core::terms::Agreement,
        role: cec_swap_core::terms::Role,
        cursor: cec_swap_core::adapter::Cursor,
        captured_at: u64,
    ) -> Result<crate::swap_native::VerifiedNativeRecipientSpendabilitySnapshot> {
        if !matches!(
            (role, branch),
            (
                cec_swap_core::terms::Role::ExternalContributor,
                SwapBranch::Claim
            ) | (
                cec_swap_core::terms::Role::CecContributor,
                SwapBranch::Refund
            )
        ) || !self
            .native_public_recipient_spendable(view, crypto, lock, record, branch, agreement)?
        {
            return Err(WalletError::Note);
        }
        let native = view.consensus_time().ok_or(WalletError::History)?;
        let native_ceiling = u64::try_from(native.seconds)
            .map_err(|_| WalletError::History)?
            .checked_add(u64::from(native.nanos > 0))
            .ok_or(WalletError::History)?;
        if captured_at < native_ceiling {
            return Err(WalletError::History);
        }
        let recipient: [u8; 43] = match branch {
            SwapBranch::Claim => &agreement.cec_claim_destination,
            SwapBranch::Refund => &agreement.cec_refund_destination,
        }
        .as_slice()
        .try_into()
        .map_err(|_| WalletError::Address)?;
        let address = Option::<Address>::from(Address::from_raw_address_bytes(&recipient))
            .ok_or(WalletError::Address)?;
        let fvk = self.scan_viewing_key()?;
        let scope = fvk
            .scope_for_address(&address)
            .ok_or(WalletError::Address)?;
        let payout = lock
            .check_private_output(
                branch,
                &fvk.to_ivk(scope),
                &address,
                agreement.cec_min_receive,
            )
            .map_err(|_| WalletError::Note)?;
        let mut selected = None;
        for received in lock.trial_decrypt(branch, &fvk.to_ivk(scope)) {
            let data = received_data(
                record.lock_id,
                &lock.commitments(branch),
                received,
                &fvk,
                scope,
                record.first_position,
            )?;
            if usize::from(data.action) == payout.action_index {
                if selected.replace(data).is_some() {
                    return Err(WalletError::Note);
                }
            }
        }
        let note = selected.ok_or(WalletError::Note)?;
        Ok(
            crate::swap_native::VerifiedNativeRecipientSpendabilitySnapshot {
                agreement: agreement.digest().map_err(|_| WalletError::Note)?,
                context: [
                    agreement.cec_network,
                    agreement.cec_configuration,
                    agreement.cec_genesis,
                    agreement.native_profile,
                ],
                cursor,
                lock_id: *lock.lock_id(),
                lock_digest: Sha256::digest(lock_bytes).into(),
                branch,
                branches: [
                    Sha256::digest(lock.branch_bytes(SwapBranch::Claim)).into(),
                    Sha256::digest(lock.branch_bytes(SwapBranch::Refund)).into(),
                ],
                recipient_role: role,
                recipient_identity: match role {
                    cec_swap_core::terms::Role::CecContributor => agreement.cec_identity,
                    cec_swap_core::terms::Role::ExternalContributor => agreement.external_identity,
                },
                recipient,
                commitment: note.commitment,
                position: note.position.ok_or(WalletError::Note)?,
                action: payout.action_index,
                release_height: record.resolution_height.ok_or(WalletError::History)?,
                release_index: record.resolution_index.ok_or(WalletError::History)?,
                captured_at,
            },
        )
    }
    /// The counterpart's own original Joint observer validates every public
    /// binding and signed commitment at the recipient's exact historical cursor.
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub(crate) fn check_native_recipient_snapshot(
        &mut self,
        view: &mut VerifiedIncremental,
        lock: &VerifiedSwapLock,
        lock_bytes: &[u8],
        record: &cec_ledger::SwapRecord,
        agreement: &cec_swap_core::terms::Agreement,
        role: cec_swap_core::terms::Role,
        state: &cec_swap_core::adapter::LegState,
        cursor: &cec_swap_core::adapter::Cursor,
        latest: u64,
        snapshot: &crate::swap_native::VerifiedNativeRecipientSpendabilitySnapshot,
    ) -> Result<()> {
        self.check_observer(view)?;
        let metadata = self.store.metadata()?;
        if metadata.seed_only_guard
            || metadata.contradiction_guard
            || metadata
                .private_floor
                .as_ref()
                .is_none_or(|p| p.height != view.height() || p.state_hash != view.state_hash())
            || metadata
                .observed_floor
                .as_ref()
                .is_none_or(|p| p.height != view.height() || p.state_hash != view.state_hash())
            || metadata.public_scan_count != view.payment_count()
            || metadata.swap_scan_count != view.swap_release_count()
        {
            return Err(WalletError::NotSynchronized);
        }
        let native = view.consensus_time().ok_or(WalletError::History)?;
        let native_ceiling = u64::try_from(native.seconds)
            .map_err(|_| WalletError::History)?
            .checked_add(u64::from(native.nanos > 0))
            .ok_or(WalletError::History)?;
        snapshot
            .check_actor_binding(
                agreement,
                role,
                lock_bytes,
                state,
                cursor,
                native_ceiling,
                latest,
                [
                    Sha256::digest(lock.branch_bytes(SwapBranch::Claim)).into(),
                    Sha256::digest(lock.branch_bytes(SwapBranch::Refund)).into(),
                ],
            )
            .map_err(|_| WalletError::History)?;
        let commitment = lock
            .commitments(snapshot.branch)
            .get(snapshot.action)
            .copied()
            .ok_or(WalletError::Note)?;
        if record.lock_id != *lock.lock_id()
            || snapshot.lock_id != *lock.lock_id()
            || record.scope != *lock.nullifiers()
            || record.resolution_height != Some(snapshot.release_height)
            || record.resolution_index != Some(snapshot.release_index)
            || record
                .first_position
                .and_then(|p| p.checked_add(snapshot.action as u64))
                != Some(snapshot.position)
            || snapshot.commitment != commitment
            || view.commitment(snapshot.position).map_err(history)? != commitment
        {
            return Err(WalletError::History);
        }
        Ok(())
    }
    /// Point-bounded owner observation from the protected selected release and
    /// ordinary checkpoint. Private notes/nullifiers never leave the wallet.
    pub(crate) fn native_release_provenance(
        &mut self,
        view: &mut VerifiedIncremental,
        crypto: &NativeCrypto,
        lock: &VerifiedSwapLock,
        record: &cec_ledger::SwapRecord,
        branch: SwapBranch,
        ordinary_tx: Id,
        agreement: &cec_swap_core::terms::Agreement,
    ) -> Result<(u8, u8, u8, bool)> {
        let context = self.check_observer(view)?;
        let metadata = self.store.metadata()?;
        if metadata
            .private_floor
            .as_ref()
            .is_none_or(|p| p.height != view.height() || p.state_hash != view.state_hash())
            || metadata.public_scan_count != view.payment_count()
            || metadata.swap_scan_count != view.swap_release_count()
            || metadata
                .observed_floor
                .as_ref()
                .is_none_or(|p| p.height != view.height() || p.state_hash != view.state_hash())
        {
            return Err(WalletError::NotSynchronized);
        }
        let status = match branch {
            SwapBranch::Claim => cec_ledger::SwapStatus::Claimed,
            SwapBranch::Refund => cec_ledger::SwapStatus::Refunded,
        };
        let first = record.first_position.ok_or(WalletError::History)?;
        if record.status != status
            || record.lock_id != *lock.lock_id()
            || record.resolution_height.is_none()
            || record.resolution_index.is_none()
            || record.scope != *lock.nullifiers()
        {
            return Err(WalletError::History);
        }
        let payment = if let Some((height, index)) = view.applied(&ordinary_tx).map_err(history)? {
            let location = self
                .store
                .payment_position(&ordinary_tx)?
                .ok_or(WalletError::NotSynchronized)?;
            let row = view.payment(location.global_index).map_err(history)?;
            if row.tx != ordinary_tx
                || row.height != height
                || row.index != index
                || location.height != height
                || location.index != index
                || row.first_position != location.first_position
            {
                return Err(WalletError::History);
            }
            Some(verify_payment(crypto, view, &context, &row.payment)?)
        } else {
            None
        };
        let fvk = self.scan_viewing_key()?;
        let expected_destination = match branch {
            SwapBranch::Claim => &agreement.cec_claim_destination,
            SwapBranch::Refund => &agreement.cec_refund_destination,
        };
        let address_raw: [u8; 43] = expected_destination
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Address)?;
        let address = Option::<Address>::from(Address::from_raw_address_bytes(&address_raw))
            .ok_or(WalletError::Address)?;
        let scope = fvk
            .scope_for_address(&address)
            .ok_or(WalletError::Address)?;
        let payout = lock
            .check_private_output(
                branch,
                &fvk.to_ivk(scope),
                &address,
                agreement.cec_min_receive,
            )
            .map_err(|_| WalletError::Note)?;
        let expected_action = payout.action_index;
        let (mut owned, mut spendable, mut consumed) = (0u8, 0u8, 0u8);
        let mut seen = Vec::with_capacity(2);
        for scope in [Scope::External, Scope::Internal] {
            for received in lock.trial_decrypt(branch, &fvk.to_ivk(scope)) {
                let data = received_data(
                    record.lock_id,
                    &lock.commitments(branch),
                    received,
                    &fvk,
                    scope,
                    Some(first),
                )?;
                if data.value == 0 {
                    continue;
                }
                if seen.contains(&data.nullifier) || owned >= 2 {
                    return Err(WalletError::Note);
                }
                seen.push(data.nullifier);
                let retained = self
                    .store
                    .note_data(&data.nullifier)?
                    .ok_or(WalletError::Note)?;
                if retained.origin != record.lock_id
                    || retained.action != data.action
                    || retained.nullifier != data.nullifier
                    || retained.commitment != data.commitment
                    || retained.position != data.position
                    || retained.value != data.value
                {
                    return Err(WalletError::Note);
                }
                let position = data.position.ok_or(WalletError::Note)?;
                if view.commitment(position).map_err(history)? != data.commitment
                    || view
                        .witness(position)
                        .map_err(history)?
                        .root(ExtractedNoteCommitment::from(
                            reconstruct(&data, &fvk)?.commitment(),
                        ))
                        .to_bytes()
                        != view.root()
                {
                    return Err(WalletError::Note);
                }
                owned += 1;
                let spent = view.spend(&data.nullifier).map_err(history)?;
                if spent.is_none() && self.store.lock_data(&data.nullifier)?.is_none() {
                    spendable += 1;
                }
                if spent == Some(ordinary_tx) {
                    let verified = payment.as_ref().ok_or(WalletError::History)?;
                    if !verified.nullifiers().contains(&data.nullifier) {
                        return Err(WalletError::History);
                    }
                    if usize::from(data.action) == expected_action {
                        consumed += 1;
                    }
                }
            }
        }
        Ok((owned, spendable, consumed, payment.is_some()))
    }
}
