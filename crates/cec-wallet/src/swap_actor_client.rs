//! Native half of the shared engine backed by the current bounded wallet actor.
//! The owner-local authenticated IPC endpoint owns protected replay and private
//! note authority; frontend DTOs cannot mint proofs, money, or finality.
use crate::runtime_ipc::{
    self, NativeSwapContext, ResponseStatus, SwapNativeCommand, SwapNativeResponse,
    TypedRuntimeCommand,
};
use cec_swap_core::{
    Error, Hash, Result, Secret,
    adapter::*,
    terms::{Agreement, Role, SignedAgreement},
};
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    path::{Path, PathBuf},
};

/// Map an immutable engine intent to the actor's canonical 16-byte local
/// command domain. Use the same result for the request and all status polls;
/// the original 32-byte engine intent remains unchanged in the swap journal.
pub fn actor_command_id(intent: Hash) -> String {
    let mut digest = Sha256::new();
    digest.update(b"CEC_SWAP_ACTOR_COMMAND_V1\0");
    digest.update(intent);
    hex::encode(&digest.finalize()[..16])
}

/// Frozen encrypted branches returned by the owner-local actor. Data until the
/// native adapter independently validates proof/payout/history during acceptance.
pub struct PreparedActorEscrow {
    pub lock_id: Hash,
    pub lock: Vec<u8>,
}
/// Protected provenance response. It contains no private note or witness bytes.
pub struct ReleasedNoteProvenance {
    pub lock_id: Hash,
    pub branch: runtime_ipc::NativeBranch,
    pub ordinary_txid: Hash,
    pub owned_outputs: u8,
    pub spendable_outputs: u8,
    /// Zero or one: only the uniquely validated agreed payout action counts.
    /// Spending another owned change output cannot satisfy this field.
    pub consumed_by_ordinary_tx: u8,
    pub ordinary_included: bool,
    pub release_height: u64,
    pub release_index: u32,
    pub release_first_position: u64,
    pub checkpoint: Cursor,
}

pub struct ActorCecWallet {
    socket: PathBuf,
    quote: SignedAgreement,
    lock: Vec<u8>,
    salt: Secret,
    role: Role,
}
impl ActorCecWallet {
    /// Queue genuine two-input preparation. The caller polls `prepared_escrow`
    /// under its existing absolute deadline; this call never waits for proving.
    pub fn request_escrow(
        socket: &Path,
        intent: Hash,
        quote: &SignedAgreement,
        salt: &Secret,
    ) -> Result<runtime_ipc::RuntimeResponse> {
        quote.verify()?;
        let a = &quote.terms;
        let terms = cec_crypto::swap::SwapPublicTerms {
            context: cec_crypto::PaymentContext {
                network_id: a.cec_network,
                config_hash: a.cec_configuration,
                profile_id: a.native_profile,
                fee: a.fees.cec_native_fee,
            },
            genesis_hash: a.cec_genesis,
            capability_version: cec_crypto::swap::SWAP_CAPABILITY_VERSION,
            nonce: a.nonce,
            secret_hash: a.hashlock,
            expiry_unix_seconds: a.cec_expiry,
            activation_cutoff_unix_seconds: a.cec_activation_cutoff,
            minimum_remaining_seconds: a.cec_minimum_remaining,
            fee_policy_id: a.cec_fee_policy,
            private_terms_commitment: a.private_commitment(salt)?,
        };
        let address = |raw: &[u8]| -> Result<String> {
            let raw: [u8; 43] = raw.try_into().map_err(|_| Error::Terms)?;
            let address = Option::<cec_crypto::Address>::from(
                cec_crypto::Address::from_raw_address_bytes(&raw),
            )
            .ok_or(Error::Terms)?;
            crate::address::encode_address(&a.cec_network, &address).map_err(|_| Error::Terms)
        };
        runtime_ipc::call(
            socket,
            TypedRuntimeCommand::SwapPrepare {
                command_id: actor_command_id(intent),
                terms_hex: hex::encode(terms.encode().map_err(|_| Error::Terms)?),
                claim_address: address(&a.cec_claim_destination)?,
                refund_address: address(&a.cec_refund_destination)?,
                amount: a.cec_min_receive,
            },
        )
        .map_err(|_| Error::Adapter)
    }
    pub fn prepared_escrow(socket: &Path, intent: Hash) -> Result<Option<PreparedActorEscrow>> {
        let command_id = actor_command_id(intent);
        let reply = runtime_ipc::call(
            socket,
            TypedRuntimeCommand::SwapPrepared {
                command_id: command_id.clone(),
            },
        )
        .map_err(|_| Error::Adapter)?;
        if reply.schema == runtime_ipc::SCHEMA
            && reply.status == ResponseStatus::Deferred
            && reply.error_code.is_none()
        {
            return Ok(None);
        }
        if reply.schema != runtime_ipc::SCHEMA
            || reply.status != ResponseStatus::Observed
            || reply.error_code.is_some()
            || reply.command_id.as_deref() != Some(command_id.as_str())
        {
            return Err(Error::Observation);
        }
        if matches!(
            reply.command_progress,
            Some(
                runtime_ipc::CommandProgress::SwapReserved | runtime_ipc::CommandProgress::Unknown
            )
        ) {
            return Ok(None);
        }
        Self::prepared_bytes(&reply).map(Some)
    }
    fn prepared_bytes(reply: &runtime_ipc::RuntimeResponse) -> Result<PreparedActorEscrow> {
        if reply.schema != runtime_ipc::SCHEMA
            || reply.status != ResponseStatus::Observed
            || reply.error_code.is_some()
            || reply.command_progress != Some(runtime_ipc::CommandProgress::SwapFrozen)
        {
            return Err(Error::Observation);
        }
        let encoded_id = reply.swap_lock_id_hex.as_ref().ok_or(Error::Observation)?;
        let raw_id = hex::decode(encoded_id).map_err(|_| Error::Observation)?;
        if hex::encode(&raw_id) != *encoded_id {
            return Err(Error::Observation);
        }
        let lock_id = raw_id.try_into().map_err(|_| Error::Observation)?;
        let encoded = reply.swap_lock_b64.as_ref().ok_or(Error::Observation)?;
        let lock = cec_api::decode(encoded, cec_crypto::swap::SWAP_LOCK_BYTES)
            .map_err(|_| Error::Terms)?;
        if lock.len() != cec_crypto::swap::SWAP_LOCK_BYTES {
            return Err(Error::Terms);
        }
        Ok(PreparedActorEscrow { lock_id, lock })
    }
    /// Build the native adapter from an explicit authenticated SwapPrepared
    /// query. Returned bytes are data; the actor revalidates native authority
    /// during adapter observation/acceptance before the shared engine can act.
    pub fn from_prepared_response(
        socket: PathBuf,
        quote: SignedAgreement,
        reply: &runtime_ipc::RuntimeResponse,
        salt: Secret,
        role: Role,
    ) -> Result<Self> {
        Self::new(socket, quote, Self::prepared_bytes(reply)?.lock, salt, role)
    }
    pub fn released_note_provenance(
        &self,
        expected_lock_id: Hash,
        branch: runtime_ipc::NativeBranch,
        ordinary_txid: Hash,
    ) -> Result<ReleasedNoteProvenance> {
        let role_branch = match self.role {
            Role::CecContributor => runtime_ipc::NativeBranch::Refund,
            Role::ExternalContributor => runtime_ipc::NativeBranch::Claim,
        };
        if branch != role_branch {
            return Err(Error::Terms);
        }
        let reply = self.call(
            SwapNativeCommand::ReceivedSpent {
                context: self.context(&self.quote.terms)?,
                branch,
                ordinary_txid,
            },
            || Ok(()),
        )?;
        let SwapNativeResponse::ReceivedSpent {
            lock_id,
            branch: actual_branch,
            ordinary_txid: actual_tx,
            owned_outputs,
            spendable_outputs,
            consumed_by_ordinary_tx,
            ordinary_included,
            release_height,
            release_index,
            release_first_position,
            checkpoint,
        } = reply
        else {
            return Err(Error::Observation);
        };
        if lock_id != expected_lock_id
            || actual_branch != branch
            || actual_tx != ordinary_txid
            || owned_outputs > cec_crypto::ACTIONS as u8
            || spendable_outputs > owned_outputs
            || consumed_by_ordinary_tx > owned_outputs
            || consumed_by_ordinary_tx > 1
            || spendable_outputs.saturating_add(consumed_by_ordinary_tx) > owned_outputs
            || (consumed_by_ordinary_tx > 0 && !ordinary_included)
            || release_height == 0
            || release_height > checkpoint.height
            || release_first_position > cec_crypto::TREE_CAPACITY - cec_crypto::ACTIONS as u64
        {
            return Err(Error::Observation);
        }
        Ok(ReleasedNoteProvenance {
            lock_id,
            branch,
            ordinary_txid,
            owned_outputs,
            spendable_outputs,
            consumed_by_ordinary_tx,
            ordinary_included,
            release_height,
            release_index,
            release_first_position,
            checkpoint,
        })
    }
    pub fn new(
        socket: PathBuf,
        quote: SignedAgreement,
        lock: Vec<u8>,
        salt: Secret,
        role: Role,
    ) -> Result<Self> {
        if !socket.is_absolute() || lock.len() != cec_crypto::swap::SWAP_LOCK_BYTES {
            return Err(Error::Terms);
        }
        quote.verify()?;
        Ok(Self {
            socket,
            quote,
            lock,
            salt,
            role,
        })
    }
    fn context(&self, a: &Agreement) -> Result<NativeSwapContext> {
        if a.digest()? != self.quote.verify()? {
            return Err(Error::Terms);
        }
        Ok(NativeSwapContext {
            agreement: a.clone(),
            quote: self.quote.clone(),
            role: self.role,
            lock_b64: cec_api::encode(&self.lock),
            salt_b64: cec_api::encode(self.salt.as_bytes()),
        })
    }
    fn call(
        &self,
        operation: SwapNativeCommand,
        mut guard: impl FnMut() -> Result<()>,
    ) -> Result<SwapNativeResponse> {
        guard()?;
        let refusal = RefCell::new(None);
        let reply = runtime_ipc::call_guarded(
            &self.socket,
            TypedRuntimeCommand::SwapNative { operation },
            || {
                guard().map_err(|error| {
                    refusal.replace(Some(error));
                    runtime_ipc::IpcError::InvalidFrame
                })
            },
        );
        if let Some(error) = refusal.into_inner() {
            return Err(error);
        }
        let reply = reply.map_err(|_| Error::Adapter)?;
        if !matches!(
            reply.status,
            ResponseStatus::Accepted | ResponseStatus::Observed
        ) {
            return Err(Error::Adapter);
        }
        reply.swap_native.ok_or(Error::Observation)
    }
    fn validate_effect_binding(&self, e: &PreparedEffect) -> Result<()> {
        if e.agreement_digest != self.quote.verify()?
            || e.adapter_version != 1
            || e.signer.scheme != SignerScheme::CecNative
            || e.payload_digest != Hash::from(Sha256::digest(&e.payload))
            || e.replacement_of.is_some()
        {
            return Err(Error::Terms);
        }
        Ok(())
    }
    fn prepared(
        &self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        signer: &SignerRef,
        secret_b64: Option<String>,
        funding_valid_until: Option<u64>,
        disclosure_valid_until: Option<u64>,
        guard: impl FnMut() -> Result<()>,
    ) -> Result<PreparedEffect> {
        if signer.scheme != SignerScheme::CecNative {
            return Err(Error::Signer);
        }
        let reply = self.call(
            SwapNativeCommand::Prepare {
                context: self.context(a)?,
                action,
                intent,
                signer: signer.clone(),
                secret_b64,
                funding_valid_until,
                disclosure_valid_until,
            },
            guard,
        )?;
        let SwapNativeResponse::Prepared { effect } = reply else {
            return Err(Error::Observation);
        };
        self.validate_effect_binding(&effect)?;
        if effect.action != action || effect.signer != *signer {
            return Err(Error::Terms);
        }
        Ok(effect)
    }
    fn queued(
        &self,
        e: &PreparedEffect,
        funding_valid_until: Option<u64>,
        disclosure_valid_until: Option<u64>,
        guard: impl FnMut() -> Result<()>,
    ) -> Result<Receipt> {
        self.validate_effect_binding(e)?;
        let reply = self.call(
            SwapNativeCommand::Submit {
                context: self.context(&self.quote.terms)?,
                effect: e.clone(),
                funding_valid_until,
                disclosure_valid_until,
            },
            guard,
        )?;
        Self::receipt(reply, e)
    }
    fn receipt(reply: SwapNativeResponse, e: &PreparedEffect) -> Result<Receipt> {
        let SwapNativeResponse::Queued { receipt } = reply else {
            return Err(Error::Observation);
        };
        if receipt.payload_digest != e.payload_digest
            || receipt.locator.is_empty()
            || receipt.locator.len() > 512
        {
            return Err(Error::Terms);
        }
        Ok(receipt)
    }
}
impl NativeCecLeg for ActorCecWallet {
    fn refresh_native_public_census(
        &mut self,
        _agreement: &Agreement,
        _budget: &cec_swap_core::public_store::SharedRoleBudget,
        _class: cec_swap_core::public_store::WriteClass,
    ) -> Result<()> {
        // This process does not hold the actor's original native writer lease.
        // A separate census RPC followed by a public operation would leave a
        // mutation window; no delegated quota authority is implemented here.
        // Genuine observation and historical actor commands stay independent.
        Err(Error::ProductionDisabled)
    }
    fn confirmed_native_effect(
        &mut self,
        a: &Agreement,
        e: &PreparedEffect,
        observed: &LegState,
    ) -> Result<Option<Receipt>> {
        // Authenticate current native finality before considering any retained
        // claim preimage. A copied UI/caller status cannot mint this receipt.
        let Some(expected_id) =
            crate::swap_native::completed_native_locator(a, e, &self.lock, observed)?
        else {
            return Ok(None);
        };
        let (actual, _, _, _) = self.observe_native(a)?;
        let Some(id) = crate::swap_native::completed_native_locator(a, e, &self.lock, &actual)?
        else {
            return Ok(None);
        };
        if id != expected_id {
            return Err(Error::Observation);
        }
        crate::swap_native::completed_control_binding(a, e, &self.lock, id)?;
        // Keep the retained control local. Observe already authenticated exact
        // quote/lock proofs, payout and committed locator; local canonical/H
        // checks bind this old effect without exporting its claim preimage.
        Ok(Some(Receipt {
            locator: id.to_vec(),
            payload_digest: e.payload_digest,
        }))
    }
    fn observe_native(&mut self, a: &Agreement) -> Result<(LegState, Cursor, u64, u64)> {
        let reply = self.call(
            SwapNativeCommand::Observe {
                context: self.context(a)?,
            },
            || Ok(()),
        )?;
        let SwapNativeResponse::Observation {
            state,
            cursor,
            common_now_latest,
            common_now_earliest,
        } = reply
        else {
            return Err(Error::Observation);
        };
        if common_now_earliest > common_now_latest
            || cursor.native_time > common_now_latest.saturating_add(a.deadlines.clock_uncertainty)
        {
            return Err(Error::Observation);
        }
        let observed = cursor.native_time;
        Ok((state, cursor, common_now_latest, observed))
    }
    fn observe_native_public(
        &mut self,
        a: &Agreement,
    ) -> Result<(cec_swap_core::public_policy::CecVerifiedEvidence, u64)> {
        let reply = self.call(
            SwapNativeCommand::ObservePublic {
                context: self.context(a)?,
            },
            || Ok(()),
        )?;
        let SwapNativeResponse::ObservationPublic {
            version: 2,
            evidence,
            common_now_latest,
        } = reply
        else {
            return Err(Error::Observation);
        };
        evidence.time.validate()?;
        let verified = crate::swap_native::native_public_evidence(
            evidence.state.clone(),
            evidence.cursor.clone(),
            cec_core::block_context::ConsensusTime {
                seconds: i64::try_from(evidence.time.seconds).map_err(|_| Error::Observation)?,
                nanos: evidence.time.nanoseconds,
            },
            evidence.branches,
            evidence.recipient_spendable,
            evidence.observed_at,
        )?;
        let start = self
            .lock
            .len()
            .checked_sub(2 * cec_crypto::GENESIS_BYTES)
            .ok_or(Error::Terms)?;
        let expected_branches = [
            <[u8; 32]>::from(Sha256::digest(
                &self.lock[start..start + cec_crypto::GENESIS_BYTES],
            )),
            <[u8; 32]>::from(Sha256::digest(
                &self.lock[start + cec_crypto::GENESIS_BYTES..],
            )),
        ];
        let owns_selected = matches!(
            (&evidence.state, self.role),
            (LegState::Claimed { .. }, Role::ExternalContributor)
                | (LegState::Refunded { .. }, Role::CecContributor)
        );
        if evidence.evidence_ref != verified.evidence_ref
            || evidence.branches != expected_branches
            || evidence.time.seconds > common_now_latest
            || evidence.observed_at > common_now_latest
            || (evidence.recipient_spendable && !owns_selected)
        {
            return Err(Error::Observation);
        }
        Ok((evidence, common_now_latest))
    }
    fn validate_native_artifacts(
        &mut self,
        a: &Agreement,
        claim: &[u8],
        refund: &[u8],
    ) -> Result<()> {
        // Exact saved byte slices, then the actor verifies both native proofs,
        // joint authorization, protected historical roots and this role's payout.
        let start = self
            .lock
            .len()
            .checked_sub(2 * cec_crypto::GENESIS_BYTES)
            .ok_or(Error::Terms)?;
        if &self.lock[start..start + cec_crypto::GENESIS_BYTES] != claim
            || &self.lock[start + cec_crypto::GENESIS_BYTES..] != refund
        {
            return Err(Error::Terms);
        }
        self.observe_native(a)?;
        Ok(())
    }
    fn validate_native_lock(&mut self, a: &Agreement, lock: &[u8]) -> Result<()> {
        if lock != self.lock {
            return Err(Error::Terms);
        }
        self.observe_native(a)?;
        Ok(())
    }
    fn prepare_native(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        signer: &SignerRef,
        permit: Option<&ExposurePermit<'_>>,
    ) -> Result<PreparedEffect> {
        match action {
            Action::FundCec | Action::FundExternal => Err(Error::State),
            Action::ClaimCec => {
                let p = permit.ok_or(Error::State)?;
                if p.agreement_digest() != a.digest()? || p.intent() != intent {
                    return Err(Error::Terms);
                }
                p.check_disclosure_time()?;
                self.prepared(
                    a,
                    action,
                    intent,
                    signer,
                    Some(cec_api::encode(p.secret())),
                    None,
                    p.valid_until(),
                    || p.check_disclosure_time(),
                )
            }
            Action::RefundCec => {
                self.prepared(a, action, intent, signer, None, None, None, || Ok(()))
            }
            _ => Err(Error::Network),
        }
    }
    fn prepare_native_with_funding_guard(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        signer: &SignerRef,
        permit: &FundingPermit,
    ) -> Result<PreparedEffect> {
        if action != Action::FundCec
            || permit.action() != action
            || permit.intent() != intent
            || permit.agreement_digest() != a.digest()?
        {
            return Err(Error::Terms);
        }
        self.prepared(
            a,
            action,
            intent,
            signer,
            None,
            Some(permit.valid_until()),
            None,
            || permit.check_funding_time(),
        )
    }
    fn validate_native_effect(&mut self, a: &Agreement, e: &PreparedEffect) -> Result<()> {
        self.validate_effect_binding(e)?;
        let tail = match (e.action, self.role) {
            (Action::FundCec, Role::CecContributor) => 0,
            (Action::ClaimCec, Role::ExternalContributor) => 64,
            (Action::RefundCec, Role::CecContributor) => 32,
            _ => return Err(Error::Terms),
        };
        let id = if tail == 0 {
            [0; 32]
        } else {
            let start = e.payload.len().checked_sub(tail).ok_or(Error::Terms)?;
            e.payload
                .get(start..start + 32)
                .ok_or(Error::Terms)?
                .try_into()
                .map_err(|_| Error::Terms)?
        };
        // Reconstruct exact canonical control locally, including H and fee.
        // A retained Claim preimage must never enter an unguarded Validate IPC.
        crate::swap_native::completed_control_binding(a, e, &self.lock, id)?;
        let (state, cursor, _, _) = self.observe_native(a)?;
        if tail != 0 {
            let locator = match state {
                LegState::Funded(f) if f.assurance == Assurance::CanonicalFinalized => f.locator,
                LegState::Claimed {
                    locator,
                    assurance: Assurance::CanonicalFinalized,
                }
                | LegState::Refunded {
                    locator,
                    assurance: Assurance::CanonicalFinalized,
                } => locator,
                _ => return Err(Error::Observation),
            };
            if locator.as_slice() != id {
                return Err(Error::Observation);
            }
            if (e.action == Action::ClaimCec && cursor.native_time >= a.cec_expiry)
                || (e.action == Action::RefundCec && cursor.native_time < a.cec_expiry)
            {
                return Err(Error::Deadline);
            }
        }
        Ok(())
    }
    fn submit_native_with_funding_guard(
        &mut self,
        e: &PreparedEffect,
        permit: &FundingPermit,
    ) -> Result<Receipt> {
        if e.action != Action::FundCec
            || permit.action() != e.action
            || permit.agreement_digest() != e.agreement_digest
        {
            return Err(Error::Terms);
        }
        self.validate_effect_binding(e)?;
        let reply = self.call(
            SwapNativeCommand::AuthorizeFunding {
                context: self.context(&self.quote.terms)?,
                effect: e.clone(),
                intent: permit.intent(),
                funding_valid_until: permit.valid_until(),
            },
            || permit.check_funding_time(),
        )?;
        Self::receipt(reply, e)
    }
    fn submit_native(
        &mut self,
        e: &PreparedEffect,
        permit: Option<&ExposurePermit<'_>>,
    ) -> Result<Receipt> {
        match e.action {
            Action::FundCec | Action::FundExternal => Err(Error::State),
            Action::ClaimCec => {
                let p = permit.ok_or(Error::State)?;
                if p.agreement_digest() != e.agreement_digest {
                    return Err(Error::Terms);
                }
                self.queued(e, None, p.valid_until(), || p.check_disclosure_time())
            }
            Action::RefundCec => self.queued(e, None, None, || Ok(())),
            _ => Err(Error::Network),
        }
    }
}

#[cfg(test)]
mod command_identity_tests {
    use super::*;

    #[test]
    fn full_intent_is_bound_to_stable_canonical_actor_identity() {
        let intent = [7; 32];
        let id = actor_command_id(intent);
        assert_eq!(id, "cee47c28d0458397350d6a34b1dcf29e");
        assert_eq!(id, actor_command_id(intent));
        let mut changed_high_half = intent;
        changed_high_half[31] ^= 1;
        assert_ne!(id, actor_command_id(changed_high_half));
        assert_ne!(id, hex::encode(&intent[..16]));
    }

    #[test]
    fn mapped_identity_passes_request_poll_status_and_send_validation() {
        let intent = [7; 32];
        let command_id = actor_command_id(intent);
        for command in [
            TypedRuntimeCommand::SwapPrepare {
                command_id: command_id.clone(),
                terms_hex: "00".repeat(cec_crypto::swap::SWAP_TERMS_BYTES),
                claim_address: "destination".into(),
                refund_address: "destination".into(),
                amount: 99,
            },
            TypedRuntimeCommand::SwapPrepared {
                command_id: command_id.clone(),
            },
            TypedRuntimeCommand::CommandStatus {
                command_id: command_id.clone(),
            },
            TypedRuntimeCommand::Send {
                command_id,
                address: "destination".into(),
                amount: 40,
            },
        ] {
            let bytes = serde_json::to_vec(&runtime_ipc::RuntimeRequest {
                schema: runtime_ipc::SCHEMA.into(),
                command,
            })
            .unwrap();
            assert!(runtime_ipc::decode_request(&bytes).is_ok());
        }
        // This was the actual pre-socket refusal in ROOTED-BTC-pilot01.
        let rejected = serde_json::to_vec(&runtime_ipc::RuntimeRequest {
            schema: runtime_ipc::SCHEMA.into(),
            command: TypedRuntimeCommand::SwapPrepared {
                command_id: hex::encode(intent),
            },
        })
        .unwrap();
        assert!(runtime_ipc::decode_request(&rejected).is_err());
    }
}
