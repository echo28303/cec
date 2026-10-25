//! Default-off genuine sender. Signed-private results have no Submission or raw
//! byte conversion; only the fenced coordinator may expose retained bytes.
use super::*;
use crate::wallet_store::pndr_send_store::{SendRequestData, SignedOutboxData};
use crate::{
    pndr_seal::{self, PinnedSealWorker},
    pndr_send_contact::CheckedReceivingPolicy,
};
use cec_crypto::{pndr_nd1 as nd1, pndr_public as public};
use orchard::{
    builder::{Builder, BundleType},
    circuit::ProvingKey,
    keys::{OutgoingViewingKey, SpendAuthorizingKey},
};
use rand_core::{OsRng, RngCore};
use rand_core_10::UnwrapErr;
use sha2::{Digest, Sha256};
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

/// Both explicitly checked transports enter the same durable release and
/// write-time authorization gates. A Tor selection never selects loopback.
pub(crate) enum SubmissionTransport<'a> {
    Private(&'a crate::private_network::CheckedSelection),
    #[cfg(feature = "pndr-local-network-candidate")]
    Local(&'a crate::pndr_owner_runtime::CheckedLocalSelection),
}
impl SubmissionTransport<'_> {
    fn request_deadline(&self) -> Option<std::time::Instant> {
        match self {
            Self::Private(_) => cec_abci::pndr_transport::current_request_deadline(),
            #[cfg(feature = "pndr-local-network-candidate")]
            Self::Local(selection) => selection.request_deadline(),
        }
    }
    fn durable_pin(&self) -> &[u8] {
        match self {
            Self::Private(selection) => selection.durable_pin(),
            #[cfg(feature = "pndr-local-network-candidate")]
            Self::Local(selection) => selection.durable_pin(),
        }
    }
    fn matches_genesis(&self, genesis: &cec_abci::genesis::ApplicationGenesis) -> bool {
        match self {
            Self::Private(selection) => selection.matches_genesis(genesis),
            #[cfg(feature = "pndr-local-network-candidate")]
            Self::Local(selection) => selection.matches_genesis(genesis),
        }
    }
    fn post_guarded<F: FnMut() -> cec_api::Result<()>>(
        &self,
        request: &cec_api::Request,
        maximum: usize,
        timeout: Duration,
        guard: F,
    ) -> cec_api::Result<cec_api::Response> {
        match self {
            Self::Private(selection) => selection.post_guarded(request, maximum, timeout, guard),
            #[cfg(feature = "pndr-local-network-candidate")]
            Self::Local(selection) => selection.post_guarded(request, maximum, timeout, guard),
        }
    }
}

pub(crate) enum PndrBegin {
    Proof(PndrProofIntent),
    Retained,
}
pub(crate) struct PndrProofIntent {
    request: IntentData,
    inputs: Vec<SpendInput>,
    outputs: Vec<PaymentOutput>,
    context: PaymentContext,
    genesis: Id,
    generations: [u64; 2],
    signing_deadline: Option<std::time::Instant>,
}
pub(crate) struct PndrProofResult {
    row: SignedOutboxData,
    context: PaymentContext,
    genesis: Id,
    inputs: Vec<Id>,
    snapshot: CursorData,
}
/// An ephemeral result of the complete common release gate. It cannot be
/// constructed or serialized by a caller, and never supplies a reusable allow
/// flag: the private HTTP path rechecks its exact ESCAPE at every socket write.
struct CheckedRelease {
    bytes: Zeroizing<Vec<u8>>,
    native_head: Id,
    native_generation: u64,
    escape: cec_core::pndr_send_protection::EscapeIntent,
    decision: Vec<u8>,
    checked_at: u64,
    recipient_until: u64,
    sender_until: u64,
}
// Test-only action-order control: the ordinary builder still creates genuine
// commitments/proofs. Only its u32 choices are controlled; secret scalars/bytes
// retain OS randomness. This deliberately biased generator is NOT CryptoRng.
#[cfg(test)]
thread_local! { static FIXTURE_CHANGE_SLOT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) }; }
#[cfg(test)]
pub(crate) fn with_fixture_change_slot<T>(slot: usize, call: impl FnOnce() -> T) -> T {
    assert!(slot <= 1);
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            FIXTURE_CHANGE_SLOT.set(None);
        }
    }
    assert!(FIXTURE_CHANGE_SLOT.replace(Some(slot)).is_none());
    let _reset = Reset;
    call()
}
#[cfg(test)]
struct FixtureBuildRng {
    inner: UnwrapErr<rand_10::rngs::SysRng>,
    slot: Option<usize>,
}
#[cfg(test)]
impl rand_core_10::TryRng for FixtureBuildRng {
    type Error = std::convert::Infallible;
    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        use rand_core_10::Rng;
        Ok(match self.slot {
            Some(0) => 0,
            Some(1) => u32::MAX,
            _ => self.inner.next_u32(),
        })
    }
    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        use rand_core_10::Rng;
        Ok(self.inner.next_u64())
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> std::result::Result<(), Self::Error> {
        use rand_core_10::Rng;
        self.inner.fill_bytes(out);
        Ok(())
    }
}
impl PndrProofIntent {
    /// The actor mints this bounded job only after current policy validation.
    /// Contact mutation stays fenced until this job is reconciled.
    pub(crate) fn prove_current(self, crypto: &NativeCrypto) -> Result<PndrProofResult> {
        if self.signing_deadline.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.prove(crypto)
    }
    pub(crate) fn command_id(&self) -> Id {
        self.request.id
    }
    fn prove(self, crypto: &NativeCrypto) -> Result<PndrProofResult> {
        if self.request.original.is_some()
            || self.inputs.is_empty()
            || self.inputs.len() > 2
            || self.context.profile_id != public::descriptor_id()
        {
            return Err(WalletError::Network);
        }
        let anchor = Option::<Anchor>::from(Anchor::from_bytes(self.request.anchor))
            .ok_or(WalletError::Note)?;
        let mut temporary = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(temporary.as_mut())
            .map_err(|_| WalletError::Crypto)?;
        let ovk = OutgoingViewingKey::from(*temporary);
        let mut builder = Builder::new(
            BundleType::Transactional {
                bundle_required: true,
                pad_to_minimum: Some(2),
            },
            cec_crypto::VERSION,
            cec_crypto::PAYMENT_FLAGS,
            anchor,
        )
        .map_err(|_| WalletError::Crypto)?;
        for input in &self.inputs {
            builder
                .add_spend(
                    FullViewingKey::from(&input.spending_key),
                    input.note,
                    input.path.clone(),
                )
                .map_err(|_| WalletError::Note)?;
        }
        for output in &self.outputs {
            builder
                .add_output(
                    Some(ovk.clone()),
                    output.address,
                    NoteValue::from_raw(output.value),
                    output.memo,
                )
                .map_err(|_| WalletError::Note)?;
        }
        let mut rng = UnwrapErr(rand_10::rngs::SysRng);
        #[cfg(test)]
        let mut build_rng = FixtureBuildRng {
            inner: UnwrapErr(rand_10::rngs::SysRng),
            slot: FIXTURE_CHANGE_SLOT.get(),
        };
        #[cfg(test)]
        let builder_rng = &mut build_rng;
        #[cfg(not(test))]
        let builder_rng = &mut rng;
        let (unsigned, metadata) = builder
            .build::<i64>(builder_rng)
            .map_err(|_| WalletError::Crypto)?
            .ok_or(WalletError::Crypto)?;
        #[cfg(test)]
        if let Some(expected) = FIXTURE_CHANGE_SLOT.get() {
            if metadata.output_action_index(1) != Some(expected) {
                return Err(WalletError::Crypto);
            }
        }
        if unsigned.actions().len() != 2
            || unsigned.circuit_version() != cec_crypto::VERSION.circuit_version()
        {
            return Err(WalletError::Crypto);
        }
        let effects = public::Effects {
            native_version: 3,
            header: self
                .context
                .header_bytes()
                .map_err(|_| WalletError::Network)?,
            genesis: self.genesis,
            flags: unsigned.flag_byte(),
            count: 2,
            balance: *unsigned.value_balance(),
            anchor: unsigned.anchor().to_bytes(),
            actions: std::array::from_fn(|i| {
                let a = &unsigned.actions()[i];
                public::Action {
                    cv: a.cv_net().to_bytes(),
                    nf: a.nullifier().to_bytes(),
                    rk: a.rk().into(),
                    cmx: a.cmx().to_bytes(),
                }
            }),
        };
        if effects.balance < 0
            || effects.balance as u64 != self.context.fee
            || self
                .request
                .inputs
                .iter()
                .any(|nf| !effects.actions.iter().any(|a| a.nf == *nf))
        {
            return Err(WalletError::Note);
        }
        let eid = effects.id();
        let mut packages = Vec::with_capacity(self.outputs.len());
        let mut slots = Vec::with_capacity(self.outputs.len());
        for (i, output) in self.outputs.iter().enumerate() {
            let slot = metadata.output_action_index(i).ok_or(WalletError::Crypto)?;
            if slot > 1 || slots.contains(&slot) {
                return Err(WalletError::Crypto);
            }
            slots.push(slot);
            let (note, address, mut memo) = unsigned
                .recover_output_with_ovk(slot, &ovk)
                .ok_or(WalletError::Crypto)?;
            let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
            if address != output.address
                || note.recipient() != address
                || note.value().inner() != output.value
                || memo != output.memo
                || note.version() != NoteVersion::V3
                || cmx != effects.actions[slot].cmx
                || note.rho().to_bytes() != effects.actions[slot].nf
            {
                memo.zeroize();
                return Err(WalletError::Note);
            }
            let opening = cec_crypto::pndr_private::Opening {
                version: 3,
                cmx,
                address: address.to_raw_address_bytes(),
                value: note.value().inner(),
                rho: note.rho().to_bytes(),
                rseed: *note.rseed().as_bytes(),
                memo,
            };
            memo.zeroize();
            // Reconstruct the native commitment independently of the recovered Note.
            let rho =
                Option::<Rho>::from(Rho::from_bytes(&opening.rho)).ok_or(WalletError::Note)?;
            let seed = Option::<RandomSeed>::from(RandomSeed::from_bytes(opening.rseed, &rho))
                .ok_or(WalletError::Note)?;
            let rebuilt = Option::<Note>::from(Note::from_parts(
                address,
                NoteValue::from_raw(opening.value),
                rho,
                seed,
                NoteVersion::V3,
            ))
            .ok_or(WalletError::Note)?;
            if ExtractedNoteCommitment::from(rebuilt.commitment()).to_bytes() != cmx {
                return Err(WalletError::Note);
            }
            let package = nd1::Package {
                role: (i + 1) as u8,
                eid,
                slot: slot as u8,
                generation: self.generations[i],
                opening,
            };
            packages.push(
                package
                    .encode()
                    .map_err(|_| WalletError::Artifact)?
                    .to_vec(),
            );
        }
        drop(ovk);
        temporary.zeroize();
        // All inputs reached this job only after the encrypted native reservation.
        let pk = ProvingKey::build(cec_crypto::VERSION.circuit_version());
        let proven = unsigned
            .create_proof(&pk, &mut rng)
            .map_err(|_| WalletError::Crypto)?;
        let keys = self
            .inputs
            .iter()
            .map(|i| SpendAuthorizingKey::from(&i.spending_key))
            .collect::<Vec<_>>();
        if self
            .signing_deadline
            .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let preview = proven
            .clone()
            .apply_signatures(&mut rng, [0; 32], &keys)
            .map_err(|_| WalletError::Crypto)?;
        let digest =
            public::authorization_digest(&effects, preview.authorization().proof().as_ref());
        if self
            .signing_deadline
            .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let signed = proven
            .apply_signatures(&mut rng, digest, &keys)
            .map_err(|_| WalletError::Crypto)?;
        let bytes = public::Candidate {
            effects,
            proof: signed
                .authorization()
                .proof()
                .as_ref()
                .try_into()
                .map_err(|_| WalletError::Crypto)?,
            signatures: std::array::from_fn(|i| signed.actions()[i].authorization().into()),
            binding: signed.authorization().binding_signature().into(),
        }
        .encode();
        let verified = crypto
            .verify_checked_payment(
                &bytes,
                &self.context,
                &self.genesis,
                &SelectedRoot(self.request.anchor),
                cec_crypto::PaymentProfile::PndrPublic,
            )
            .map_err(|_| WalletError::Crypto)?;
        let tx = *verified.tx_id();
        let references = packages
            .iter()
            .map(|raw| {
                let p = nd1::Package::decode(raw).map_err(|_| WalletError::Artifact)?;
                nd1::Reference {
                    tid: tx,
                    eid,
                    slot: p.slot,
                }
                .encode()
                .map(|v| v.to_vec())
                .map_err(|_| WalletError::Artifact)
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(PndrProofResult { row:SignedOutboxData{command:self.request.id,tx,eid,bytes,packages,references,exposure:crate::wallet_store::pndr_send_store::ExposurePresumption::PotentialExternalExposure},context:self.context,genesis:self.genesis,inputs:self.request.inputs,snapshot:self.request.snapshot })
    }
}

impl WalletV2 {
    /// A durable owner-runtime dispatch record is conservative: even a crash
    /// between this record and worker delivery forbids reconstruction/reproof.
    /// This history is selected and retained in the encrypted financial archive.
    pub(crate) fn pndr_owner_proof_dispatched(&mut self, command: Id) -> Result<bool> {
        self.store.pndr_workflow_proof_dispatched(&command)
    }
    pub(crate) fn pndr_mark_owner_proof_dispatch(
        &mut self,
        owner_command: [u8; 16],
        command: Id,
    ) -> Result<()> {
        let operation = self
            .store
            .pndr_workflow_operation(&owner_command)?
            .ok_or(WalletError::UnknownOperation)?;
        if operation.native_command != command
            || self.pndr_owner_proof_dispatched(command)?
            || self.store.pndr_send_request(&command)?.is_none()
            || self.store.pndr_outbox(&command)?.is_some()
            || !matches!(
                self.store.intent_state(&command)?,
                Some(IntentState::Prepared)
            )
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.store
            .pndr_workflow_mark_proof_dispatch(owner_command, command)
    }
    /// Only an existing exact S25 confirmation may recover an undispatched
    /// unsigned reservation. Native-only commands are never adopted here.
    pub(crate) fn pndr_resume_owner_contact_send(
        &mut self,
        view: &mut VerifiedIncremental,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
        request: &PaymentRequest,
        recipient: &CheckedReceivingPolicy,
        sender: &CheckedReceivingPolicy,
        trusted_now: u64,
        memo: &[u8],
    ) -> Result<PndrProofIntent> {
        let command = operation.native_command;
        if self
            .store
            .pndr_workflow_operation(&operation.command)?
            .as_ref()
            != Some(operation)
            || self.pndr_owner_proof_dispatched(command)?
            || self.store.pndr_send_request(&command)?.is_none()
            || self.store.pndr_outbox(&command)?.is_some()
            || !matches!(
                self.store.intent_state(&command)?,
                Some(IntentState::Prepared)
            )
        {
            return Err(WalletError::RecoveryGuarded);
        }
        // This existing retained branch compares every signed policy, key,
        // context, amount, fee and memo byte; it cannot reserve a second intent.
        if !matches!(
            self.pndr_begin_contact_send(
                view,
                command,
                request,
                recipient,
                sender,
                trusted_now,
                memo,
            )?,
            PndrBegin::Retained
        ) {
            return Err(WalletError::Artifact);
        }
        let saved = self
            .store
            .pndr_send_request(&command)?
            .ok_or(WalletError::Artifact)?;
        self.pndr_validate_saved_creation(&saved, trusted_now)?;
        self.refresh_view(view)?;
        let context = self.pndr_context(view)?;
        let ProofIntent {
            request: intent,
            inputs,
            mut outputs,
            context,
            ..
        } = self.rebuild_reserved_in_context(view, command, context)?;
        if intent.original.is_some()
            || intent.amount != request.amount
            || intent.receiver.as_slice() != request.receiver.to_raw_address_bytes()
            || saved.fee != context.fee
            || saved.memo != memo
        {
            return Err(WalletError::Artifact);
        }
        let total = inputs.iter().try_fold(0u128, |total, input| {
            total
                .checked_add(u128::from(input.note.value().inner()))
                .ok_or(WalletError::Arithmetic)
        })?;
        if total != u128::from(intent.amount) + u128::from(intent.change) + u128::from(context.fee)
        {
            return Err(WalletError::Artifact);
        }
        let recipient_context =
            nd1::Context::decode(&saved.recipient_context).map_err(|_| WalletError::Artifact)?;
        let sender_context =
            nd1::Context::decode(&saved.change_context).map_err(|_| WalletError::Artifact)?;
        outputs[0].memo[..saved.memo.len()].copy_from_slice(&saved.memo);
        Ok(PndrProofIntent {
            request: intent,
            inputs,
            outputs,
            context,
            genesis: view.genesis_hash(),
            generations: [recipient_context.generation(), sender_context.generation()],
            signing_deadline: None,
        })
    }
    /// One authenticated 1->2 local rotation selects the new contact floor and
    /// both delivery purposes in a single native private-index publication.
    pub(crate) fn pndr_rotate_contact_with_grants(
        &mut self,
        worker: &crate::pndr_send_contact::PinnedContactWorker,
        view: &mut VerifiedIncremental,
        root: Id,
        expected_context: &nd1::Context,
        records: &[Vec<u8>],
        grants: &[crate::pndr_envelope::DeliveryGrant],
        trusted_now: u64,
    ) -> Result<CheckedReceivingPolicy> {
        let native = self.pndr_context(view)?;
        if grants.len() != 2
            || self.pndr_contact_generation(root)? != 1
            || expected_context.network() != native.network_id
            || expected_context.config() != native.config_hash
            || expected_context.profile() != native.profile_id
            || expected_context.genesis() != view.genesis_hash()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let seed = grants[0].seed_copy();
        if grants[1].seed_copy().as_slice() != seed.as_slice() {
            return Err(WalletError::Request);
        }
        let (data, policy) = self.pndr_prepare_contact_history(
            worker,
            root,
            expected_context,
            records,
            trusted_now,
            Some(&seed),
        )?;
        policy.valid_at(trusted_now)?;
        if data.history.len() != 2 || policy.context().generation() != 2 {
            return Err(WalletError::RecoveryGuarded);
        }
        policy.pndr_rotation_preserves_original(&data.history[0])?;
        let mut purposes = std::collections::BTreeSet::new();
        let mut ring = self.store.pndr_ring()?;
        for grant in grants {
            let c = grant.context();
            let p = policy.context();
            if c.network() != p.network()
                || c.config() != p.config()
                || c.profile() != p.profile()
                || c.genesis() != p.genesis()
                || c.role() != p.role()
                || c.generation() != p.generation()
                || !purposes.insert(c.purpose() as u8)
            {
                return Err(WalletError::Request);
            }
            let encoded = c.encode();
            let mut hash = Sha256::new();
            hash.update(b"CEC-ND1-LOCAL-GRANT-v1");
            hash.update(seed.as_slice());
            hash.update(encoded.as_slice());
            let commitment: Id = hash.finalize().into();
            if let Some(old) = ring.iter_mut().find(|r| r.context == *encoded) {
                if old.seed_commitment != commitment
                    || old.seed.as_ref().is_some_and(|s| s != &*seed)
                {
                    return Err(WalletError::Note);
                }
                old.seed = Some(*seed);
            } else {
                ring.push(crate::wallet_store::pndr_import::GrantData {
                    context: encoded.to_vec(),
                    seed_commitment: commitment,
                    seed: Some(*seed),
                });
            }
        }
        if purposes
            != [nd1::Purpose::Note as u8, nd1::Purpose::LaterReference as u8]
                .into_iter()
                .collect()
        {
            return Err(WalletError::Request);
        }
        self.store.check_joint_selection(view.selection_hash())?;
        self.store.pndr_save_contact_with_ring(&data, Some(&ring))?;
        self.refresh_view(view)?;
        Ok(policy)
    }
    /// The local IPC identifier is independently generated and durably joined
    /// to the full native command in the pre-signing reservation. Reopen reads
    /// this same mapping; no native hash prefix can select a different command.
    pub(crate) fn pndr_local_command_id(&mut self, command: Id) -> Result<String> {
        let request = self
            .store
            .pndr_send_request(&command)?
            .ok_or(WalletError::UnknownOperation)?;
        if request.command != command || request.local_command == [0; 16] {
            return Err(WalletError::Artifact);
        }
        Ok(hex::encode(request.local_command))
    }
    pub(crate) fn pndr_begin_send(
        &mut self,
        view: &mut VerifiedIncremental,
        command: Id,
        request: &PaymentRequest,
        recipient: &CheckedReceivingPolicy,
        sender: &CheckedReceivingPolicy,
        trusted_now: u64,
    ) -> Result<PndrBegin> {
        self.pndr_begin_contact_send(view, command, request, recipient, sender, trusted_now, &[])
    }
    pub(crate) fn pndr_begin_contact_send(
        &mut self,
        view: &mut VerifiedIncremental,
        command: Id,
        request: &PaymentRequest,
        recipient: &CheckedReceivingPolicy,
        sender: &CheckedReceivingPolicy,
        trusted_now: u64,
        memo: &[u8],
    ) -> Result<PndrBegin> {
        let context = self.pndr_context(view)?;
        if request.amount == 0
            || memo.len() > 512
            || request.network != context.network_id
            || request.receiver.to_raw_address_bytes() != recipient.destination()
        {
            return Err(WalletError::Request);
        }
        for policy in [recipient, sender] {
            let c = policy.context();
            if c.network() != context.network_id
                || c.config() != context.config_hash
                || c.profile() != context.profile_id
                || c.genesis() != view.genesis_hash()
                || c.purpose() != nd1::Purpose::Note
            {
                return Err(WalletError::Network);
            }
        }
        if recipient.context().role() != 1 || sender.context().role() != 2 {
            return Err(WalletError::Request);
        }
        let retained = self.store.pndr_send_request(&command)?;
        let local_command = if let Some(old) = &retained {
            old.local_command
        } else {
            let mut local = [0u8; 16];
            OsRng
                .try_fill_bytes(&mut local)
                .map_err(|_| WalletError::Entropy)?;
            if local == [0; 16] {
                return Err(WalletError::Entropy);
            }
            local
        };
        let mut data = SendRequestData {
            command,
            local_command,
            recipient_policy: recipient.signed_bundle().to_vec(),
            sender_policy: sender.signed_bundle().to_vec(),
            recipient_key: recipient.delivery_key().to_vec(),
            sender_key: sender.delivery_key().to_vec(),
            recipient_context: recipient.context().encode().to_vec(),
            change_context: sender.context().encode().to_vec(),
            amount: request.amount,
            memo: memo.to_vec(),
            fee: context.fee,
            checked_at: trusted_now,
            recipient_until: recipient.valid_until(),
            sender_until: sender.valid_until(),
            recipient_directory: recipient.directory_root(),
            recipient_arrangement: recipient.arrangement_root(),
            recipient_receiving_policy: recipient.policy_commitment(),
            sender_directory: sender.directory_root(),
            sender_arrangement: sender.arrangement_root(),
            sender_receiving_policy: sender.policy_commitment(),
            recipient_recovery_locator: recipient.locator(),
            sender_recovery_locator: sender.locator(),
            completion_reserve: 32768,
        };
        if let Some(old) = retained {
            // Fresh authentication time is an observation, not a new command.
            // Keep the original durable observation while comparing all exact
            // semantic command, signed-policy and native-context bytes.
            data.checked_at = old.checked_at;
            if old != data {
                return Err(WalletError::Request);
            }
            return Ok(PndrBegin::Retained);
        }
        // Exact retained retries above preserve their original signed policy and
        // frames. Fresh creation must re-read current protected floors and time.
        self.pndr_validate_current_creation(recipient, trusted_now)?;
        self.pndr_validate_current_creation(sender, trusted_now)?;
        self.refresh_view(view)?;
        let selected = self.select_payment_context(view, command, request, context)?;
        let fvk = crate::retained_viewing_key(&self.spending_key()?);
        let enrolled_owner = Option::<cec_crypto::Address>::from(
            cec_crypto::Address::from_raw_address_bytes(&sender.destination()),
        )
        .ok_or(WalletError::Request)?;
        if fvk.scope_for_address(&enrolled_owner).is_none() {
            return Err(WalletError::Request);
        }
        if self.store.generation() != selected.expected_private_generation {
            return Err(WalletError::JournalRollback);
        }
        self.store
            .check_joint_selection(selected.request.selection_hash)?;
        let intent =
            self.store
                .pndr_reserve_send(selected.request, &data, selected.receipt_limit)?;
        let fvk = crate::retained_viewing_key(&self.spending_key()?);
        let mut outputs = outputs(&intent, &fvk)?;
        outputs[0].memo[..memo.len()].copy_from_slice(memo);
        Ok(PndrBegin::Proof(PndrProofIntent {
            request: intent,
            inputs: selected.inputs,
            outputs,
            context: selected.context,
            genesis: view.genesis_hash(),
            generations: [
                recipient.context().generation(),
                sender.context().generation(),
            ],
            signing_deadline: None,
        }))
    }
    /// Before dispatching a proof worker, re-read the durable policy/floors and
    /// restrict its signing deadline to the remaining authenticated lifetime.
    /// The owner must prevent contact mutations until the result is reconciled.
    pub(crate) fn pndr_prepare_current_proof(
        &mut self,
        view: &mut VerifiedIncremental,
        intent: &mut PndrProofIntent,
        trusted_now: u64,
        deadline: std::time::Instant,
    ) -> Result<()> {
        self.pndr_check_proof_intent(view, intent, trusted_now)?;
        let request = self
            .store
            .pndr_send_request(&intent.request.id)?
            .ok_or(WalletError::Artifact)?;
        let remaining = request
            .recipient_until
            .min(request.sender_until)
            .checked_sub(trusted_now)
            .filter(|n| *n > 0)
            .ok_or(WalletError::RecoveryGuarded)?;
        let policy_deadline = std::time::Instant::now()
            .checked_add(Duration::from_secs(remaining))
            .ok_or(WalletError::Limit)?;
        if std::time::Instant::now() >= deadline {
            return Err(WalletError::RecoveryGuarded);
        }
        intent.signing_deadline = Some(deadline.min(policy_deadline));
        Ok(())
    }
    /// Synchronous proof/signing owns the actor borrow while current persisted
    /// contact floors/time are checked; detached intents cannot sign themselves.
    pub(crate) fn pndr_prove_current(
        &mut self,
        view: &mut VerifiedIncremental,
        crypto: &NativeCrypto,
        intent: PndrProofIntent,
        trusted_now: u64,
    ) -> Result<PndrProofResult> {
        self.pndr_check_proof_intent(view, &intent, trusted_now)?;
        intent.prove(crypto)
    }
    fn pndr_check_proof_intent(
        &mut self,
        view: &mut VerifiedIncremental,
        intent: &PndrProofIntent,
        trusted_now: u64,
    ) -> Result<()> {
        let context = self.pndr_context(view)?;
        let request = self
            .store
            .pndr_send_request(&intent.request.id)?
            .ok_or(WalletError::Artifact)?;
        if context != intent.context
            || intent.genesis != view.genesis_hash()
            || self.store.pndr_outbox(&intent.request.id)?.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.pndr_validate_saved_creation(&request, trusted_now)?;
        self.refresh_view(view)?;
        Ok(())
    }
    pub(crate) fn pndr_commit_signed(
        &mut self,
        view: &mut VerifiedIncremental,
        crypto: &NativeCrypto,
        result: PndrProofResult,
    ) -> Result<Id> {
        let context = self.pndr_context(view)?;
        let intent = self.store.intent_data(&result.row.command)?;
        if result.context != context
            || result.genesis != view.genesis_hash()
            || result.inputs != intent.inputs
            || result.snapshot != intent.snapshot
            || intent.original.is_some()
        {
            return Err(WalletError::Artifact);
        }
        let parsed = public::parse(&result.row.bytes).map_err(|_| WalletError::Artifact)?;
        let root = parsed.effects.anchor;
        if root != intent.anchor || !view.accepted_root(&root).map_err(history)? {
            return Err(WalletError::History);
        }
        let checked = crypto
            .verify_checked_payment(
                &result.row.bytes,
                &context,
                &view.genesis_hash(),
                &SelectedRoot(root),
                view.network_descriptor().payment_profile(),
            )
            .map_err(|_| WalletError::Crypto)?;
        if *checked.tx_id() != result.row.tx
            || checked.kind() != PaymentKind::Ordinary
            || intent
                .inputs
                .iter()
                .any(|nf| !checked.nullifiers().contains(nf))
            || view.applied(checked.tx_id()).map_err(history)?.is_some()
        {
            return Err(WalletError::Artifact);
        }
        for nf in &intent.inputs {
            if view.spend(nf).map_err(history)?.is_some()
                || view.sealed_by(nf).map_err(history)?.is_some()
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        self.store.check_joint_selection(view.selection_hash())?;
        self.store
            .pndr_finish_send(&result.row, *checked.nullifiers())?;
        #[cfg(test)]
        maybe_native_boundary(crate::pndr_s17_kill_tests::Boundary::SignedPrivate)?;
        Ok(result.row.tx)
    }
    pub(crate) fn pndr_seal_outbox(
        &mut self,
        view: &mut VerifiedIncremental,
        command: Id,
        worker: &PinnedSealWorker,
        timeout: Duration,
        trusted_now: u64,
    ) -> Result<()> {
        self.pndr_seal_outbox_with_policy(
            view,
            command,
            worker,
            timeout,
            trusted_now,
            nd1::EnvelopePolicy::Legacy,
        )
    }
    pub(crate) fn pndr_seal_outbox_with_policy(
        &mut self,
        view: &mut VerifiedIncremental,
        command: Id,
        worker: &PinnedSealWorker,
        timeout: Duration,
        trusted_now: u64,
        envelope_policy: nd1::EnvelopePolicy,
    ) -> Result<()> {
        self.pndr_context(view)?;
        if self.store.pndr_frames(&command)?.is_some() {
            return Ok(());
        }
        let row = self
            .store
            .pndr_outbox(&command)?
            .ok_or(WalletError::UnknownOperation)?;
        let request = self
            .store
            .pndr_send_request(&command)?
            .ok_or(WalletError::Artifact)?;
        // A partial retained frame set may be retransmitted exactly, but any
        // missing frame is fresh encryption and needs current policy/time.
        self.pndr_validate_saved_creation(&request, trusted_now)?;
        self.refresh_view(view)?;
        for (i, (package, reference)) in row.packages.iter().zip(&row.references).enumerate() {
            let raw = if i == 0 {
                &request.recipient_context
            } else {
                &request.change_context
            };
            let context = nd1::Context::decode(raw).map_err(|_| WalletError::Artifact)?;
            let public_key = if i == 0 {
                &request.recipient_key
            } else {
                &request.sender_key
            };
            if self
                .store
                .pndr_frame(&command, i, nd1::Purpose::Note)?
                .is_none()
            {
                let note = pndr_seal::seal_with_policy(
                    worker,
                    public_key,
                    package,
                    &context,
                    timeout,
                    envelope_policy,
                )
                .map_err(|_| WalletError::Crypto)?;
                self.store.check_joint_selection(view.selection_hash())?;
                self.store
                    .pndr_retain_frame(command, i, nd1::Purpose::Note, note.frame())?;
                self.refresh_view(view)?;
            }
            if self
                .store
                .pndr_frame(&command, i, nd1::Purpose::LaterReference)?
                .is_none()
            {
                let reference_context = nd1::Context::new(
                    context.network(),
                    context.config(),
                    context.profile(),
                    context.genesis(),
                    nd1::Purpose::LaterReference,
                    context.role(),
                    context.generation(),
                )
                .map_err(|_| WalletError::Artifact)?;
                let later = pndr_seal::seal_with_policy(
                    worker,
                    public_key,
                    reference,
                    &reference_context,
                    timeout,
                    envelope_policy,
                )
                .map_err(|_| WalletError::Crypto)?;
                self.store.check_joint_selection(view.selection_hash())?;
                self.store.pndr_retain_frame(
                    command,
                    i,
                    nd1::Purpose::LaterReference,
                    later.frame(),
                )?;
                self.refresh_view(view)?;
            }
        }
        self.store
            .pndr_frames(&command)?
            .ok_or(WalletError::Artifact)?;
        Ok(())
    }
}

impl WalletV2 {
    /// Shared signed-byte boundary. A checked protection token alone is not
    /// sufficient: this joins it to the selected exact native candidate, actual
    /// frames and authenticated owner-archive recovery before writer commit.
    pub(crate) fn pndr_release_to(
        &mut self,
        view: &mut VerifiedIncremental,
        crypto: &NativeCrypto,
        command: Id,
        protection: &crate::pndr_send_protection::CheckedProtection,
        archive: &crate::wallet_store::pndr_recovery::CheckedSenderArchive,
        native: &cec_abci::pndr_publication::Authority,
        authority: &mut dyn crate::pndr_send_protection::EscapeAuthority,
        sink: &mut dyn std::io::Write,
    ) -> Result<()> {
        let released = self.pndr_prepare_release(
            view, crypto, command, protection, archive, native, authority,
        )?;
        // Any sink error stays possibly exposed. The complete original gate
        // and this legacy sink contract are shared with the private path below.
        sink.write_all(&released.bytes)
            .map_err(|_| WalletError::Io)?;
        sink.flush().map_err(|_| WalletError::Io)?;
        Ok(())
    }

    /// Submit the exact retained private outbox at the real guarded HTTP write
    /// boundary. The response is only an admission hint; authenticated native
    /// history remains the sole authority for inclusion and final accounting.
    pub(crate) fn pndr_submit_private(
        &mut self,
        view: &mut VerifiedIncremental,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        command: Id,
        protection: &crate::pndr_send_protection::CheckedProtection,
        archive: &crate::wallet_store::pndr_recovery::CheckedSenderArchive,
        native: &cec_abci::pndr_publication::Authority,
        selection: &crate::private_network::CheckedSelection,
        max_response: usize,
        timeout: Duration,
    ) -> Result<cec_api::Response> {
        self.pndr_submit_transport(
            view,
            genesis,
            command,
            protection,
            archive,
            native,
            SubmissionTransport::Private(selection),
            max_response,
            timeout,
        )
    }

    pub(crate) fn pndr_submit_transport(
        &mut self,
        view: &mut VerifiedIncremental,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        command: Id,
        protection: &crate::pndr_send_protection::CheckedProtection,
        archive: &crate::wallet_store::pndr_recovery::CheckedSenderArchive,
        native: &cec_abci::pndr_publication::Authority,
        selection: SubmissionTransport<'_>,
        max_response: usize,
        timeout: Duration,
    ) -> Result<cec_api::Response> {
        // The actor's original parent crosses the thread boundary explicitly.
        // Its scope also bounds preparation and every nested provider guard;
        // no stage creates a new caller allowance.
        let deadline = selection.request_deadline();
        if deadline.is_some_and(|end| std::time::Instant::now() >= end) {
            return Err(WalletError::RecoveryGuarded);
        }
        let _deadline_scope = deadline.map(cec_abci::pndr_transport::request_deadline_scope);
        if max_response == 0
            || max_response > 64 * 1024 * 1024
            || timeout.is_zero()
            || timeout > Duration::from_secs(120)
        {
            return Err(WalletError::Request);
        }
        if !selection.matches_genesis(genesis)
            || view.context() != genesis.ledger().context()
            || view.genesis_hash() != genesis.ledger().genesis_hash()
        {
            return Err(WalletError::Network);
        }
        // This idempotent check refuses an absent or changed retained pin. Its
        // prospective first-install rules forbid rerouting an existing intent.
        self.store
            .private_transport_pin(Some(selection.durable_pin()))
            .inspect_err(|error| {
                eprintln!("PNDR_SUBMIT stage=TRANSPORT_PIN class={error}");
            })?;
        let mut authority =
            crate::pndr_send_protection::NativeEscapeAuthority { authority: native };
        eprintln!("PNDR_SUBMIT stage=PREPARE_RELEASE begin");
        let released = self
            .pndr_prepare_release(
                view,
                &genesis.crypto(),
                command,
                protection,
                archive,
                native,
                &mut authority,
            )
            .inspect_err(|error| {
                eprintln!("PNDR_SUBMIT stage=PREPARE_RELEASE class={error}");
            })?;
        eprintln!("PNDR_SUBMIT stage=PREPARE_RELEASE done");
        let request = cec_api::Request::SubmitPayment {
            payment_b64: cec_api::encode(&released.bytes),
        };
        let mut guard_failure = None;
        eprintln!("PNDR_SUBMIT stage=GUARDED_HTTP begin");
        let response = {
            let mut guard = || -> cec_api::Result<()> {
                self.pndr_recheck_release(view, &released, protection, &mut authority)
                    .map_err(|error| {
                        guard_failure = Some(error);
                        cec_api::Code::RecoveryGuarded
                    })?;
                #[cfg(all(
                    test,
                    feature = "local-fault-tests",
                    feature = "pndr-local-network-candidate"
                ))]
                crate::pndr_s28_native::pndr_s29_native::capture_live_release(
                    self,
                    view,
                    command,
                    protection,
                    &released.decision,
                )
                .map_err(|_| cec_api::Code::RecoveryGuarded)?;
                Ok(())
            };
            // Checked transport never changes policy or endpoint on failure.
            // Both HTTP implementations invoke this gate again on every actual
            // write, including later writes after backpressure or reply loss.
            selection.post_guarded(&request, max_response, timeout, &mut guard)
        };
        eprintln!("PNDR_SUBMIT stage=GUARDED_HTTP returned");
        if let Some(error) = guard_failure {
            eprintln!("PNDR_SUBMIT stage=WRITE_AUTHORIZATION class={error}");
            return Err(error);
        }
        // A transport failure cannot prove non-delivery, even when this local
        // attempt failed during connect. The original conservative exposure,
        // locks, candidate, frames, fees and counters remain unchanged.
        response.map_err(|code| {
            eprintln!("PNDR_SUBMIT stage=GUARDED_HTTP api_code={}", code as u16);
            WalletError::Io
        })
    }

    fn pndr_recheck_release(
        &mut self,
        view: &VerifiedIncremental,
        released: &CheckedRelease,
        protection: &crate::pndr_send_protection::CheckedProtection,
        authority: &mut dyn crate::pndr_send_protection::EscapeAuthority,
    ) -> Result<()> {
        self.store.check_native_writable()?;
        if self.store.generation() != released.native_generation
            || view.selection_hash() != released.native_head
        {
            return Err(WalletError::JournalRollback);
        }
        self.store.check_joint_selection(released.native_head)?;
        if released.escape.native_head != released.native_head {
            return Err(WalletError::RecoveryGuarded);
        }
        // This is the same exact intent, not a new permission. The real shared
        // authority checks the full current context/certificate and both fresh
        // provider observations; the provider checks writer/head/epoch, funded closure and current
        // expiry before returning an existing record; its idempotent readback
        // does not debit another ESCAPE transaction. A status precheck alone is
        // deliberately not substituted for this genuine authority operation.
        let decision = authority
            .commit_escape(protection, &released.escape)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if decision.intent() != &released.escape
            || decision.bytes() != released.decision.as_slice()
            || decision.recorded_at() < released.checked_at
            || decision.recorded_at() >= released.recipient_until
            || decision.recorded_at() >= released.sender_until
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if self.store.generation() != released.native_generation {
            return Err(WalletError::JournalRollback);
        }
        self.store.check_joint_selection(released.native_head)
    }

    fn pndr_prepare_release(
        &mut self,
        view: &mut VerifiedIncremental,
        crypto: &NativeCrypto,
        command: Id,
        protection: &crate::pndr_send_protection::CheckedProtection,
        archive: &crate::wallet_store::pndr_recovery::CheckedSenderArchive,
        native: &cec_abci::pndr_publication::Authority,
        authority: &mut dyn crate::pndr_send_protection::EscapeAuthority,
    ) -> Result<CheckedRelease> {
        use crate::pndr_send_protection::{Role, Scope as ProtectedScope};
        use sha2::{Digest, Sha256};
        let context = self.pndr_context(view)?;
        self.store.check_native_writable()?;
        self.store.audit_pndr_send()?;
        let row = self
            .store
            .pndr_outbox(&command)?
            .ok_or(WalletError::UnknownOperation)?;
        let request = self
            .store
            .pndr_send_request(&command)?
            .ok_or(WalletError::Artifact)?;
        let frames = self
            .store
            .pndr_frames(&command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let intent = self.store.intent_data(&command)?;
        if view.applied(&row.tx).map_err(history)?.is_some() {
            return Err(WalletError::TerminalOperation);
        }
        let parsed = public::parse(&row.bytes).map_err(|_| WalletError::Artifact)?;
        let root = parsed.effects.anchor;
        if !view.accepted_root(&root).map_err(history)? {
            return Err(WalletError::History);
        }
        let payment = crypto
            .verify_checked_payment(
                &row.bytes,
                &context,
                &view.genesis_hash(),
                &SelectedRoot(root),
                view.network_descriptor().payment_profile(),
            )
            .map_err(|_| WalletError::Crypto)?;
        if payment.kind() != PaymentKind::Ordinary || *payment.tx_id() != row.tx {
            return Err(WalletError::Artifact);
        }
        for nf in &intent.inputs {
            if view.spend(nf).map_err(history)?.is_some()
                || view.sealed_by(nf).map_err(history)?.is_some()
                || self
                    .store
                    .lock_data(nf)?
                    .is_none_or(|l| l.original != row.tx || l.current_child.is_some())
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let candidate: Id = Sha256::digest(&row.bytes).into();
        let local_state = self.store.pndr_send_local_state(&command)?;
        if protection
            .pair()
            .identity()
            .map_err(|_| WalletError::RecoveryGuarded)?
            != native
                .pair_identity()
                .map_err(|_| WalletError::RecoveryGuarded)?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        for (scope, directory, arrangement, policy) in [
            (
                ProtectedScope::Recipient,
                request.recipient_directory,
                request.recipient_arrangement,
                request.recipient_receiving_policy,
            ),
            (
                ProtectedScope::Sender,
                request.sender_directory,
                request.sender_arrangement,
                request.sender_receiving_policy,
            ),
        ] {
            let enrolled = protection.contact_references(scope);
            if enrolled.directory != directory
                || enrolled.arrangement != arrangement
                || enrolled.policy != policy
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let obligation = protection.obligation();
        if obligation.command != command
            || obligation.candidate != candidate
            || obligation.local_state != local_state
            || archive.command() != command
            || archive.candidate() != candidate
            || archive.local_state() != local_state
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut expected_frames = Vec::new();
        for (i, frame) in frames.iter().enumerate() {
            let c = nd1::Context::decode(if i == 0 {
                &request.recipient_context
            } else {
                &request.change_context
            })
            .map_err(|_| WalletError::Artifact)?;
            let scope = if i == 0 {
                ProtectedScope::Recipient
            } else {
                ProtectedScope::Sender
            };
            for (role, bytes) in [
                (Role::Note, &frame.note),
                (Role::FinalReference, &frame.reference),
            ] {
                let digest: Id = Sha256::digest(bytes).into();
                expected_frames.push((scope, role, digest, bytes.len() as u32, c.generation()));
            }
        }
        for (scope, role, digest, length, generation) in &expected_frames {
            if obligation
                .nodes
                .iter()
                .filter(|n| {
                    n.scope == *scope
                        && n.role == *role
                        && n.digest == *digest
                        && n.length == *length
                        && n.generation == *generation
                })
                .count()
                != 1
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        for node in obligation
            .nodes
            .iter()
            .filter(|n| matches!(n.role, Role::Note | Role::FinalReference))
        {
            if !expected_frames.contains(&(
                node.scope,
                node.role,
                node.digest,
                node.length,
                node.generation,
            )) {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        for (index, (digest, object)) in archive
            .archive_digests()
            .iter()
            .zip(archive.objects())
            .enumerate()
        {
            let role = if index == 0 {
                Role::OwnerCapsule
            } else {
                Role::FinancialArchive
            };
            if obligation
                .nodes
                .iter()
                .filter(|n| {
                    n.scope == ProtectedScope::Sender
                        && n.role == role
                        && n.digest == *digest
                        && n.length == object.len() as u32
                })
                .count()
                != 1
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        for (scope, locator, raw) in [
            (
                ProtectedScope::Recipient,
                request.recipient_recovery_locator,
                &request.recipient_context,
            ),
            (
                ProtectedScope::Sender,
                request.sender_recovery_locator,
                &request.change_context,
            ),
        ] {
            let c = nd1::Context::decode(raw).map_err(|_| WalletError::Artifact)?;
            if obligation
                .nodes
                .iter()
                .filter(|n| {
                    n.scope == scope
                        && n.role == Role::RecoveryKey
                        && n.digest == locator
                        && n.generation == c.generation()
                })
                .count()
                != 1
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        // No serialized preparation or remembered allow flag can substitute for
        // freshly challenged current shared writer/publication context.
        self.store.check_joint_selection(view.selection_hash())?;
        let native_selection = view.selection_hash();
        let native_generation = self.store.generation();
        let (publication, generation, session) = native
            .escape_context(native_selection)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let escape = protection
            .escape_intent(native_selection, publication, generation, session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let decision = authority
            .commit_escape(protection, &escape)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if decision.intent() != &escape
            || decision.recorded_at() < request.checked_at
            || decision.recorded_at() >= request.recipient_until
            || decision.recorded_at() >= request.sender_until
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if self.store.generation() != native_generation {
            return Err(WalletError::JournalRollback);
        }
        self.store.check_joint_selection(native_selection)?;
        // The actual shared provider ESCAPE record is the authoritative durable
        // decision under the same native writer fence. Immutable native C was
        // already durably PotentialExternalExposure and supplies the original
        // command/candidate recovery lookup. No recursive local acknowledgement
        // publication is required. Any sink error stays possibly exposed and
        // never changes locks, fees, counters, candidate or retained frames.
        Ok(CheckedRelease {
            bytes: Zeroizing::new(row.bytes.clone()),
            native_head: native_selection,
            native_generation,
            escape,
            decision: decision.bytes().to_vec(),
            checked_at: request.checked_at,
            recipient_until: request.recipient_until,
            sender_until: request.sender_until,
        })
    }
    pub(crate) fn pndr_inspect_inclusion(
        &mut self,
        view: &mut VerifiedIncremental,
        crypto: &NativeCrypto,
        command: Id,
    ) -> Result<CheckedInclusion> {
        let context = self.pndr_context(view)?;
        let row = self
            .store
            .pndr_outbox(&command)?
            .ok_or(WalletError::UnknownOperation)?;
        let operation = self
            .store
            .operation(&row.tx)?
            .ok_or(WalletError::Artifact)?;
        if view.applied(&row.tx).map_err(history)?.is_none() {
            return Err(WalletError::NotSynchronized);
        }
        let parsed = public::parse(&row.bytes).map_err(|_| WalletError::Artifact)?;
        if !view
            .accepted_root(&parsed.effects.anchor)
            .map_err(history)?
        {
            return Err(WalletError::History);
        }
        let payment = crypto
            .verify_checked_payment(
                &row.bytes,
                &context,
                &view.genesis_hash(),
                &SelectedRoot(parsed.effects.anchor),
                view.network_descriptor().payment_profile(),
            )
            .map_err(|_| WalletError::Crypto)?;
        if *payment.tx_id() != row.tx
            || *payment.nullifiers() != operation.candidate_scope
            || operation.original.is_some()
        {
            return Err(WalletError::Artifact);
        }
        for nf in &operation.owned_real_inputs {
            if view.spend(nf).map_err(history)? != Some(row.tx) {
                return Err(WalletError::History);
            }
        }
        Ok(CheckedInclusion {
            tx: row.tx,
            original: None,
            consumed: operation.owned_real_inputs,
            late_child: None,
            selection_hash: view.selection_hash(),
            expected_private_generation: self.store.generation(),
        })
    }
}

#[cfg(test)]
pub(crate) fn maybe_native_boundary(boundary: crate::pndr_s17_kill_tests::Boundary) -> Result<()> {
    if std::env::var(crate::pndr_s17_kill_tests::MODE_ENV)
        .ok()
        .as_deref()
        == Some(boundary.label())
    {
        crate::pndr_s17_kill_tests::native_boundary(boundary).map_err(|_| WalletError::Artifact)?;
    }
    Ok(())
}
