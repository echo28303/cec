//! Shared conditional groups. All monetary effects still pass through the common
//! evaluator and its single Stage/Activate transition; this module adds evidence
//! and scheduling metadata, never a second ledger or reward consumer.
use crate::{
    Id, LedgerError, NativeCrypto, Result,
    state_view::{CheckedEntry, Evaluator, StateView},
};
use cec_core::{
    certificate::{Certificate, VerifiedCertificate},
    conditional::FeeGroup,
    wire::{Phase, Reader},
};
use cec_nam::{
    fees::ResourceUsage,
    operation::{Candidate, Kind},
};
use std::collections::BTreeSet;

/// Authenticated target disposition. An absent response is never a terminal result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetState {
    Pending,
    Included { height: u64 },
    Invalidated { winner: Id },
}
/// One checkpoint reserve, shared by proposer, evaluator and advice. It is
/// never multiplied by candidate count or debited from a wallet offer.
pub fn checkpoint_resources(staking: Option<&crate::staking::State>) -> Result<ResourceUsage> {
    let base = ResourceUsage {
        public_bytes: 4,
        decode_items: 1,
        state_queries: 6,
        ..Default::default()
    };
    match staking {
        Some(state) => base
            .checked_add(
                state
                    .mandatory_fee_resources()
                    .map_err(LedgerError::Staking)?,
            )
            .map_err(LedgerError::Nam),
        None => Ok(base),
    }
}
/// The maximum canonical certificate for the selected authority class. This
/// bound is advisory; immutable signatures and current authority are verified
/// independently before any financial promise.
fn advisory_certificate_bytes(descriptor: &crate::NetworkDescriptor) -> Result<usize> {
    Certificate::max_size(descriptor.roster())?
        .checked_add(if descriptor.dpos_enabled() {
            cec_core::certificate::AuthorityTag::SIZE
        } else {
            0
        })
        .ok_or(LedgerError::Arithmetic)
}

fn advisory_field(value: u64) -> cec_nam::note::FieldBytes {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&value.to_le_bytes());
    cec_nam::note::FieldBytes::new(bytes).expect("small canonical field")
}

/// Build only bounded DATA for the canonical resource mapper. These placeholder
/// proof/signature bytes never leave this calculation or authorize an operation.
fn advisory_candidate(
    descriptor: &crate::NetworkDescriptor,
    kind: &Kind,
    fee: u64,
) -> Result<Candidate> {
    use cec_nam::operation::{Body, MAX_INPUTS, MAX_OUTPUTS};
    let zero_control = fee == 0
        && matches!(
            kind,
            Kind::Register { .. } | Kind::Rotate { .. } | Kind::DposAdmin { .. }
        );
    if matches!(kind, Kind::NativeReward { .. }) {
        return Err(LedgerError::UnsupportedKind);
    }
    let mut body = Body {
        admission: if descriptor.admission_deadlines_enabled() {
            cec_nam::operation::AdmissionPolicy::NoExpiration
        } else {
            cec_nam::operation::AdmissionPolicy::HistoricalNam2
        },
        context: descriptor.nam_context().clone(),
        root: advisory_field(if zero_control { 0 } else { 1 }),
        nullifiers: if zero_control || (fee == 0 && matches!(kind, Kind::Mint { .. })) {
            vec![]
        } else {
            (1..=MAX_INPUTS as u64).map(advisory_field).collect()
        },
        outputs: if zero_control {
            vec![]
        } else {
            (16..16 + MAX_OUTPUTS as u64).map(advisory_field).collect()
        },
        fee,
        kind: kind.clone(),
    };
    if let Kind::DposClaim { statement } = kind {
        let claim = cec_nam::dpos::Statement::decode(statement).map_err(LedgerError::Staking)?;
        body.root = claim.native_root;
        body.nullifiers = claim.nullifiers.clone();
        body.outputs = claim.payout_commitment.into_iter().collect();
        if fee > 0 || claim.principal_atoms().map_err(LedgerError::Staking)? > 0 {
            let mut value = 1;
            while body.nullifiers.len() < MAX_INPUTS {
                let field = advisory_field(value);
                value += 1;
                if !body.nullifiers.contains(&field) {
                    body.nullifiers.push(field);
                }
            }
            while body.outputs.len() < MAX_OUTPUTS {
                let field = advisory_field(value);
                value += 1;
                if !body.outputs.contains(&field) {
                    body.outputs.push(field);
                }
            }
        }
        body.nullifiers.sort_by_key(|f| f.bytes());
    }
    body.validate().map_err(LedgerError::Nam)?;
    let mut candidate = Candidate {
        body,
        proof: vec![],
        signature: kind.needs_signature().then_some([0; 64]),
    };
    bound_advisory_proof(&mut candidate)?;
    Ok(candidate)
}

fn bound_advisory_proof(candidate: &mut Candidate) -> Result<()> {
    if !candidate.body.needs_proof() {
        candidate.proof.clear();
        return Ok(());
    }
    let body = candidate.body.encode().map_err(LedgerError::Nam)?.len();
    let room = cec_nam::operation::MAX_CANDIDATE
        .checked_sub(body)
        .and_then(|n| n.checked_sub(4 + 64 * usize::from(candidate.signature.is_some())))
        .ok_or(LedgerError::Capacity)?
        .min(cec_nam::operation::MAX_PROOF);
    candidate.proof = if matches!(candidate.body.kind, Kind::DposClaim { .. }) {
        // Current frame has a sixteen-byte tag and two u32 lengths. Canonical
        // framing, rather than a sender count, selects one or two proof classes.
        let payload = room
            .checked_sub(24)
            .filter(|n| *n >= 2)
            .ok_or(LedgerError::Capacity)?;
        let funded = candidate.body.fee > 0
            || match &candidate.body.kind {
                Kind::DposClaim { statement } => {
                    cec_nam::dpos::Statement::decode(statement)
                        .and_then(|claim| claim.principal_atoms())
                        .map_err(LedgerError::Staking)?
                        > 0
                }
                _ => false,
            };
        let (claim, funding) = if !funded {
            (vec![0; payload], vec![])
        } else {
            (vec![0], vec![0; payload - 1])
        };
        cec_nam::proof::encode_claim_proofs(&claim, &funding).map_err(LedgerError::Nam)?
    } else {
        vec![0; room]
    };
    Ok(())
}

/// Candidate-local conservative DATA for a current kind/offer. Zero controls
/// acquire neither artificial inputs/outputs nor a monetary proof. Claim proof
/// counts come from the same current canonical claim/funding frame as admission.
pub fn conservative_candidate_resources(
    descriptor: &crate::NetworkDescriptor,
    kind: &Kind,
    fee: u64,
) -> Result<ResourceUsage> {
    cec_nam::fees::candidate_resources(&advisory_candidate(descriptor, kind, fee)?)
        .map_err(LedgerError::Nam)
}

/// Reuse a maintained owner's exact planned body, replacing only advisory proof
/// bytes with the finite codec ceiling. No new fee or monetary authority results.
pub fn conservative_enclosed_candidate_resources(
    descriptor: &crate::NetworkDescriptor,
    candidate: &Candidate,
) -> Result<ResourceUsage> {
    if candidate.body.context != *descriptor.nam_context() {
        return Err(LedgerError::Nam(cec_nam::Reject::Context));
    }
    let mut bound = candidate.clone();
    bound_advisory_proof(&mut bound)?;
    let local = cec_nam::fees::candidate_resources(&bound).map_err(LedgerError::Nam)?;
    let cert = advisory_certificate_bytes(descriptor)?;
    let entry = usize::try_from(local.public_bytes)
        .map_err(|_| LedgerError::Arithmetic)?
        .checked_add(cert.checked_mul(2).ok_or(LedgerError::Arithmetic)?)
        .and_then(|n| n.checked_add(16))
        .ok_or(LedgerError::Arithmetic)?;
    enclose_resources(
        &[(local, local.output_appends)],
        entry,
        (descriptor.roster().len() as u64)
            .checked_mul(2)
            .ok_or(LedgerError::Arithmetic)?,
        6,
    )
}

/// Conservative current operation plus full quorum/native framing. Advice never
/// changes the approved exact offer; finality derives exact resources separately.
pub fn conservative_operation_resources(
    descriptor: &crate::NetworkDescriptor,
    kind: &Kind,
    fee: u64,
) -> Result<ResourceUsage> {
    conservative_enclosed_candidate_resources(
        descriptor,
        &advisory_candidate(descriptor, kind, fee)?,
    )
}

pub fn conservative_transfer_resources(
    descriptor: &crate::NetworkDescriptor,
) -> Result<ResourceUsage> {
    conservative_operation_resources(descriptor, &Kind::Transfer, 0)
}

/// Contribution advice uses the complete unchanged target plus the addition,
/// including the addition's own proof/evidence cost in the rate denominator.
/// The caller separately authenticates the target and Reserve eligibility.
pub fn conservative_contribution_resources(
    descriptor: &crate::NetworkDescriptor,
    target: &Candidate,
    reserve: &[u8],
    fee: u64,
) -> Result<ResourceUsage> {
    if !descriptor.fee_acceleration_allowed()
        || !matches!(target.body.kind, Kind::Transfer)
        || target.body.context != *descriptor.nam_context()
    {
        return Err(LedgerError::UnsupportedKind);
    }
    let target_id = target.identity().map_err(LedgerError::Nam)?;
    let exclusion =
        cec_nam::fees::exclusion_evidence_id(target.body.context.identity(), target_id, reserve)
            .map_err(LedgerError::Nam)?;
    let kind = Kind::FeeContribution {
        target: target_id,
        exclusion,
    };
    let addition = advisory_candidate(descriptor, &kind, fee)?;
    let binding = cec_core::conditional::ConditionalBinding {
        context: target.body.context.identity(),
        target: target_id,
        contribution: addition.identity().map_err(LedgerError::Nam)?,
        exclusion,
        slot: 0,
    };
    let certificate = vec![0; advisory_certificate_bytes(descriptor)?];
    let group = FeeGroup {
        target: target.encode().map_err(LedgerError::Nam)?,
        reserve: reserve.to_vec(),
        publish: None,
        additions: vec![cec_core::conditional::ConditionalEntry {
            payment: addition.encode().map_err(LedgerError::Nam)?,
            binding,
            certificate,
        }],
    };
    let entry = group
        .encode()?
        .len()
        .checked_add(4)
        .ok_or(LedgerError::Arithmetic)?;
    let target_usage = cec_nam::fees::candidate_resources(target).map_err(LedgerError::Nam)?;
    let addition_usage = cec_nam::fees::candidate_resources(&addition).map_err(LedgerError::Nam)?;
    enclose_resources(
        &[
            (target_usage, target_usage.output_appends),
            (addition_usage, addition_usage.output_appends),
        ],
        entry,
        (descriptor.roster().len() as u64)
            .checked_mul(2)
            .ok_or(LedgerError::Arithmetic)?,
        9,
    )
}
/// Stateless enclosing work arithmetic shared by authenticated native paths
/// and prospective component calibration. Inputs here are DATA, not a proof.
pub fn enclose_resources(
    candidates: &[(ResourceUsage, u64)],
    entry_length: usize,
    signatures: u64,
    records: u64,
) -> Result<ResourceUsage> {
    let mut usage = ResourceUsage::default();
    for (local, outputs) in candidates {
        let mut local = *local;
        local.public_bytes = 0;
        local.state_queries = local
            .state_queries
            .checked_add(
                outputs
                    .checked_mul(2)
                    .and_then(|n| n.checked_add(1))
                    .ok_or(LedgerError::Arithmetic)?,
            )
            .ok_or(LedgerError::Arithmetic)?;
        usage = usage.checked_add(local).map_err(LedgerError::Nam)?;
    }
    let mut varint = 1u64;
    let mut length = entry_length;
    while length >= 128 {
        varint += 1;
        length >>= 7;
    }
    usage.public_bytes = u64::try_from(entry_length)
        .map_err(|_| LedgerError::Arithmetic)?
        .checked_add(1 + varint)
        .ok_or(LedgerError::Arithmetic)?;
    usage.auth_signatures = usage
        .auth_signatures
        .checked_add(signatures)
        .ok_or(LedgerError::Arithmetic)?;
    usage.decode_items = usage
        .decode_items
        .checked_add(
            signatures
                .checked_add(records)
                .ok_or(LedgerError::Arithmetic)?,
        )
        .ok_or(LedgerError::Arithmetic)?;
    Ok(usage)
}
impl CheckedEntry {
    /// Reserve-only groups are optional; an ordinary Publish is a binding duty.
    pub fn mandatory(&self) -> bool {
        self.admission.is_none() && self.fee_group.as_ref().is_none_or(|g| g.publish.is_some())
    }
    pub fn offered_fee(&self) -> Result<u128> {
        self.payments.iter().try_fold(0u128, |n, p| {
            n.checked_add(p.fee() as u128)
                .ok_or(LedgerError::Arithmetic)
        })
    }
    pub fn fee_group(&self) -> Option<&FeeGroup> {
        self.fee_group.as_ref()
    }
}
impl<'a, V: StateView> Evaluator<'a, V> {
    fn fee_certificate(&self, raw: &[u8]) -> Result<VerifiedCertificate> {
        let state = self.view.staking();
        let height = self
            .view
            .summary()
            .height
            .checked_add(1)
            .ok_or(LedgerError::Arithmetic)?;
        let baseline = crate::cec_roster(self.descriptor, state, height)?;
        let roster = match Certificate::authority_tag_from_bytes(raw)? {
            Some(tag) => {
                if !self.descriptor.dpos_enabled() || tag.effective_height > height {
                    return Err(cec_core::Error::InvalidCertificate.into());
                }
                let roster = crate::cec_roster(self.descriptor, state, tag.effective_height)?;
                if roster.authority_tag() != Some(tag) {
                    return Err(cec_core::Error::InvalidCertificate.into());
                }
                roster
            }
            None if baseline.authority_tag().is_none() => baseline,
            None => return Err(cec_core::Error::InvalidCertificate.into()),
        };
        let cert = Certificate::decode(raw, &roster)?;
        if cert.encode()? != raw {
            return Err(cec_core::Error::Malformed.into());
        }
        Ok(cert.verify(&self.context_for_fees(), &roster)?)
    }
    /// Permission-only admission of an independently funded contribution in its
    /// real target context. Reuses the ordinary proof/certificate primitives;
    /// importantly this does not require a ConditionalPublish certificate.
    pub(crate) fn validate_conditional_admission(
        &mut self,
        crypto: &NativeCrypto,
        raw: &[u8],
        target_raw: &[u8],
        reserve_raw: &[u8],
    ) -> Result<(
        crate::VerifiedPayment,
        crate::VerifiedPayment,
        VerifiedCertificate,
    )> {
        if !self.descriptor.conditional_admission() {
            return Err(LedgerError::UnsupportedKind);
        }
        let target = Candidate::decode(target_raw).map_err(LedgerError::Nam)?;
        let candidate = Candidate::decode(raw).map_err(LedgerError::Nam)?;
        let target_payment = self.validate_candidate_inner(crypto, target_raw)?;
        let payment = self.verify(crypto, raw)?;
        let id = *target_payment.tx_id();
        let reserve = self.fee_certificate(reserve_raw)?;
        let exclusion =
            cec_nam::fees::exclusion_evidence_id(target.body.context.identity(), id, reserve_raw)
                .map_err(LedgerError::Nam)?;
        if reserve.phase() != Phase::Reserve
            || reserve.tx_id() != id
            || !matches!(candidate.body.kind, Kind::FeeContribution { target, exclusion: bound }
                if target == id && bound == exclusion)
        {
            return Err(cec_core::Error::InvalidCertificate.into());
        }
        cec_nam::fees::check_group_shape(&target, &[candidate]).map_err(LedgerError::Nam)?;
        if !self.unspent(&payment)? {
            return Err(LedgerError::Spent);
        }
        for commitment in target_payment.commitments() {
            if self.view.commitment_exists(commitment)? {
                return Err(LedgerError::Spent);
            }
        }
        // A target's finite permission remains valid after its own cutoff, but
        // a Reserve certificate cannot manufacture that permission.
        if !crate::admission::admitted(self.view, self.descriptor, &target)? {
            return Err(LedgerError::AdmissionRequired);
        }
        self.check_conditional_capacity(&target_payment, &payment)?;
        Ok((target_payment, payment, reserve))
    }
    /// Full future eight-slot envelope, reserved before a new conditional
    /// financial promise. The joined current circuit has fixed padded proof
    /// shape; successful verification consumes its entire fixed transcript, so
    /// its genuine proof length supplies the bound (padding is unsupported).
    pub fn check_conditional_capacity(
        &mut self,
        target: &crate::VerifiedPayment,
        addition: &crate::VerifiedPayment,
    ) -> Result<()> {
        let target = target.nam_candidate().ok_or(LedgerError::UnsupportedKind)?;
        let addition = addition
            .nam_candidate()
            .ok_or(LedgerError::UnsupportedKind)?;
        self.check_conditional_candidate_capacity(target, addition)
    }

    /// Reuse the writer's whole-slot envelope before exact owner review. The
    /// placeholder addition only supplies a conservative serialized shape.
    pub fn check_prospective_conditional_capacity(
        &mut self,
        target: &Candidate,
        reserve: &[u8],
        fee: u64,
    ) -> Result<()> {
        let target_id = target.identity().map_err(LedgerError::Nam)?;
        let exclusion = cec_nam::fees::exclusion_evidence_id(
            target.body.context.identity(),
            target_id,
            reserve,
        )
        .map_err(LedgerError::Nam)?;
        let mut addition = advisory_candidate(
            self.descriptor,
            &Kind::FeeContribution {
                target: target_id,
                exclusion,
            },
            fee,
        )?;
        // A verified target supplies the exact fixed proof shape expected by
        // the writer; resources use the bounded maximum input/output shape.
        if target.proof.len() > addition.proof.len() {
            return Err(LedgerError::Capacity);
        }
        addition.proof.truncate(target.proof.len());
        self.check_conditional_candidate_capacity(target, &addition)
    }

    fn check_conditional_candidate_capacity(
        &mut self,
        target_candidate: &Candidate,
        addition_candidate: &Candidate,
    ) -> Result<()> {
        if !self.descriptor.nam_fee_local() || !self.descriptor.fee_acceleration_allowed() {
            return Err(LedgerError::UnsupportedKind);
        }
        if !matches!(target_candidate.body.kind, Kind::Transfer)
            || !matches!(addition_candidate.body.kind, Kind::FeeContribution { .. })
            || target_candidate.proof.len() != addition_candidate.proof.len()
        {
            return Err(LedgerError::UnsupportedKind);
        }
        let upper = |candidate: &Candidate| -> Result<(ResourceUsage, u64)> {
            let mut usage =
                cec_nam::fees::candidate_resources(candidate).map_err(LedgerError::Nam)?;
            let missing_inputs = cec_nam::operation::MAX_INPUTS - candidate.body.nullifiers.len();
            let missing_outputs = cec_nam::operation::MAX_OUTPUTS - candidate.body.outputs.len();
            usage.public_bytes = usage
                .public_bytes
                .checked_add(((missing_inputs + missing_outputs) * 32) as u64)
                .ok_or(LedgerError::Arithmetic)?;
            usage.decode_items = usage
                .decode_items
                .checked_add((missing_inputs + missing_outputs) as u64)
                .ok_or(LedgerError::Arithmetic)?;
            usage.state_queries = usage
                .state_queries
                .checked_add((missing_inputs * 2) as u64)
                .ok_or(LedgerError::Arithmetic)?;
            usage.nullifier_writes = cec_nam::operation::MAX_INPUTS as u64;
            usage.output_appends = cec_nam::operation::MAX_OUTPUTS as u64;
            Ok((usage, cec_nam::operation::MAX_OUTPUTS as u64))
        };
        let target_usage = upper(target_candidate)?;
        let addition_usage = upper(addition_candidate)?;
        let n = cec_nam::fees::MAX_CONTRIBUTIONS;
        let cert = Certificate::max_size(self.descriptor.roster())?
            .checked_add(cec_core::certificate::AuthorityTag::SIZE)
            .ok_or(LedgerError::Arithmetic)?;
        // Full group includes both target certificates if its ordinary Publish
        // becomes mandatory, plus every slot's conditional certificate.
        let length = 18usize
            .checked_add(13)
            .and_then(|v| v.checked_add(target_usage.0.public_bytes as usize))
            .and_then(|v| v.checked_add(2 * cert))
            .and_then(|v| {
                v.checked_add(n * (129 + 8 + addition_usage.0.public_bytes as usize + cert))
            })
            .and_then(|v| v.checked_add(4))
            .ok_or(LedgerError::Arithmetic)?;
        if length > self.descriptor.limits().max_frame_bytes
            || length > self.descriptor.limits().max_checkpoint_bytes
            || n + 1 > self.descriptor.limits().max_checkpoint_transactions
        {
            return Err(LedgerError::Capacity);
        }
        let mut locals = vec![target_usage];
        locals.extend(std::iter::repeat_n(addition_usage, n));
        let signatures = ((n + 2) * self.descriptor.roster().len()) as u64;
        let mut usage = enclose_resources(&locals, length, signatures, 6 + 3 * n as u64)?;
        // Durable target-terminal/conditional-slot retirements are logical
        // read/modify/write records, distinct from real append/nullifier terms.
        usage.state_queries = usage
            .state_queries
            .checked_add(4 * n as u64)
            .ok_or(LedgerError::Arithmetic)?;
        let usage = checkpoint_resources(self.view.staking())?
            .checked_add(usage)
            .map_err(LedgerError::Nam)?;
        self.descriptor
            .resource_policy()
            .check_capacity(usage)
            .map_err(LedgerError::Nam)?;
        let reserve = self
            .view
            .staking()
            .as_ref()
            .map_or(0, |s| s.native_completion_reserve());
        crate::ensure_capacity_with_reserve(
            self.view.summary().tree_size,
            (n + 1) * cec_nam::operation::MAX_OUTPUTS,
            reserve,
        )?;
        self.check_fee_source(
            (target_candidate.body.fee as u128)
                .checked_add(addition_candidate.body.fee as u128)
                .ok_or(LedgerError::Arithmetic)?,
        )
    }
    pub(crate) fn check_fee_source(&mut self, offered: u128) -> Result<()> {
        if self.descriptor.dpos_enabled() {
            let mut registry = self.view.registry()?;
            let subsidy = registry
                .finalize_native_subsidy()
                .map_err(LedgerError::Nam)?;
            u64::try_from(offered)
                .ok()
                .and_then(|n| n.checked_add(subsidy))
                .ok_or(LedgerError::Arithmetic)?;
        }
        Ok(())
    }
    /// Exact current public target eligibility. Certificate verification owns
    /// immutable signatures; monetary/root/terminal checks remain live.
    pub fn validate_fee_target(
        &mut self,
        crypto: &NativeCrypto,
        target: &[u8],
        reserve: &[u8],
    ) -> Result<Id> {
        if !self.descriptor.nam_fee_local() {
            return Err(LedgerError::UnsupportedKind);
        }
        let candidate = Candidate::decode(target).map_err(LedgerError::Nam)?;
        if !matches!(candidate.body.kind, Kind::Transfer) || candidate.body.nullifiers.is_empty() {
            return Err(LedgerError::UnsupportedKind);
        }
        let p = self.validate_candidate_inner(crypto, target)?;
        let cert = self.fee_certificate(reserve)?;
        if cert.phase() != Phase::Reserve || cert.tx_id() != *p.tx_id() {
            return Err(cec_core::Error::InvalidCertificate.into());
        }
        // In S02 the wallet uses this verdict before approving a new offer.
        // A genuine historical Reserve establishes the exclusion, while the
        // target's finite admission still comes from authenticated native state.
        if self.descriptor.dpos_s02_candidate()
            && !crate::admission::admitted(self.view, self.descriptor, &candidate)?
        {
            return Err(LedgerError::AdmissionRequired);
        }
        Ok(*p.tx_id())
    }
    /// Terminality comes only from rooted applied/spend records.
    pub fn fee_target_state(&mut self, target: &[u8]) -> Result<TargetState> {
        let candidate = Candidate::decode(target).map_err(LedgerError::Nam)?;
        if candidate.body.context != *self.descriptor.nam_context()
            || !matches!(candidate.body.kind, Kind::Transfer)
            || candidate.body.nullifiers.is_empty()
        {
            return Err(LedgerError::UnsupportedKind);
        }
        let id = candidate.identity().map_err(LedgerError::Nam)?;
        if let Some((height, _)) = self.view.applied(&id)? {
            return Ok(TargetState::Included { height });
        }
        for nf in &candidate.body.nullifiers {
            if let Some(winner) = self.view.spend(&nf.bytes())? {
                if winner == id {
                    return Err(LedgerError::PublicStateCorrupt);
                }
                return Ok(TargetState::Invalidated { winner });
            }
        }
        Ok(TargetState::Pending)
    }
    pub fn validate_fee_group(
        &mut self,
        crypto: &NativeCrypto,
        raw: &[u8],
    ) -> Result<CheckedEntry> {
        let checked = self.verify_fee_group_evidence(crypto, raw)?;
        for p in checked.payments() {
            if !self.unspent(p)? {
                return Err(LedgerError::Spent);
            }
        }
        let mut outer = Vec::new();
        cec_core::wire::put_bytes(&mut outer, raw)?;
        let usage = self.entry_resources(&outer, &checked)?;
        let resources = checkpoint_resources(self.view.staking())?
            .checked_add(usage)
            .map_err(LedgerError::Nam)?;
        self.descriptor
            .resource_policy()
            .check_capacity(resources)
            .map_err(LedgerError::Nam)?;
        if checked.payments().len() > self.descriptor.limits().max_checkpoint_transactions {
            return Err(LedgerError::Capacity);
        }
        let outputs = checked.payments().iter().try_fold(0usize, |n, p| {
            n.checked_add(p.commitments().len())
                .ok_or(LedgerError::Arithmetic)
        })?;
        let reserve = self
            .view
            .staking()
            .as_ref()
            .map_or(0, |s| s.native_completion_reserve());
        crate::ensure_capacity_with_reserve(self.view.summary().tree_size, outputs, reserve)?;
        self.check_fee_source(checked.offered_fee()?)?;
        Ok(checked)
    }
    /// Immutable signature/proof association only, for already-terminal archive
    /// rows. This never grants present funding eligibility or an unlock verdict.
    pub fn verify_fee_group_evidence(
        &mut self,
        crypto: &NativeCrypto,
        raw: &[u8],
    ) -> Result<CheckedEntry> {
        if !self.descriptor.nam_fee_local() {
            return Err(LedgerError::UnsupportedKind);
        }
        let group = FeeGroup::decode(raw)?;
        if !group.additions.is_empty() && !self.descriptor.fee_acceleration_allowed() {
            return Err(LedgerError::UnsupportedKind);
        }
        let target = Candidate::decode(&group.target).map_err(LedgerError::Nam)?;
        if !matches!(target.body.kind, Kind::Transfer) || target.body.nullifiers.is_empty() {
            return Err(LedgerError::UnsupportedKind);
        }
        let target_payment = self.verify(crypto, &group.target)?;
        let id = *target_payment.tx_id();
        let reserve = self.fee_certificate(&group.reserve)?;
        if reserve.phase() != Phase::Reserve || reserve.tx_id() != id {
            return Err(cec_core::Error::InvalidCertificate.into());
        }
        let additions = group
            .additions
            .iter()
            .map(|a| Candidate::decode(&a.payment).map_err(LedgerError::Nam))
            .collect::<Result<Vec<_>>>()?;
        let offered =
            cec_nam::fees::check_group_shape(&target, &additions).map_err(LedgerError::Nam)?;
        if self.descriptor.dpos_enabled() && offered > u64::MAX as u128 {
            return Err(LedgerError::Arithmetic);
        }
        if let Some(publish) = &group.publish {
            let cert = self.fee_certificate(publish)?;
            if cert.phase() != Phase::Publish || cert.tx_id() != id {
                return Err(cec_core::Error::InvalidCertificate.into());
            }
        }
        let exclusion = cec_nam::fees::exclusion_evidence_id(
            target.body.context.identity(),
            id,
            &group.reserve,
        )
        .map_err(LedgerError::Nam)?;
        let mut slots = BTreeSet::new();
        let mut payments = vec![target_payment];
        for (addition, candidate) in group.additions.iter().zip(&additions) {
            let binding = addition.binding;
            if binding.context != target.body.context.identity()
                || binding.target != id
                || binding.contribution != candidate.identity().map_err(LedgerError::Nam)?
                || binding.exclusion != exclusion
                || !slots.insert(binding.slot)
                || !matches!(candidate.body.kind,Kind::FeeContribution{target,exclusion:bound} if target==id && bound==exclusion)
                || !binding.matches(&self.fee_certificate(&addition.certificate)?)
            {
                return Err(cec_core::Error::InvalidCertificate.into());
            }
            payments.push(self.verify(crypto, &addition.payment)?);
        }
        for payment in &payments {
            let candidate = payment
                .nam_candidate()
                .ok_or(LedgerError::UnsupportedKind)?;
            if !crate::admission::admitted(self.view, self.descriptor, candidate)? {
                return Err(LedgerError::AdmissionRequired);
            }
        }
        Ok(CheckedEntry {
            lifetime: None,
            retained: None,
            admission: None,
            admission_target: None,
            admin: None,
            id,
            payments,
            fee_group: Some(group),
        })
    }
    /// Exact full-entry accounting. The canonical candidate is counted once;
    /// enclosing evidence, native protobuf framing and terminal writes are extra.
    pub fn entry_resources(&self, raw: &[u8], checked: &CheckedEntry) -> Result<ResourceUsage> {
        let mut candidates = Vec::with_capacity(checked.payments().len());
        for p in checked.payments() {
            let c = p.nam_candidate().ok_or(LedgerError::UnsupportedKind)?;
            candidates.push((
                cec_nam::fees::candidate_resources(c).map_err(LedgerError::Nam)?,
                p.commitments().len() as u64,
            ));
        }
        if let Some(payment) = &checked.admission {
            let candidate = payment
                .nam_candidate()
                .ok_or(LedgerError::UnsupportedKind)?;
            let mut usage =
                cec_nam::fees::candidate_resources(candidate).map_err(LedgerError::Nam)?;
            // Admission validates ownership and current eligibility but does not
            // spend or append. Its sole durable effect is one permission row.
            usage.nullifier_writes = 0;
            usage.output_appends = 0;
            candidates.push((usage, 0));
        }
        if let Some((target, _)) = &checked.admission_target {
            let candidate = target.nam_candidate().ok_or(LedgerError::UnsupportedKind)?;
            let mut usage =
                cec_nam::fees::candidate_resources(candidate).map_err(LedgerError::Nam)?;
            usage.nullifier_writes = 0;
            usage.output_appends = 0;
            candidates.push((usage, 0));
        }
        let mut r = Reader::new(raw, self.descriptor.limits().max_checkpoint_bytes)?;
        let framed = r.bytes(self.descriptor.limits().max_checkpoint_bytes)?;
        r.finish()?;
        let (signatures, records) = if let Some(group) = checked.fee_group() {
            let mut signatures = self
                .fee_certificate(&group.reserve)?
                .certificate()
                .signature_count() as u64;
            if let Some(p) = &group.publish {
                signatures = signatures
                    .checked_add(self.fee_certificate(p)?.certificate().signature_count() as u64)
                    .ok_or(LedgerError::Arithmetic)?;
            }
            for a in &group.additions {
                signatures = signatures
                    .checked_add(
                        self.fee_certificate(&a.certificate)?
                            .certificate()
                            .signature_count() as u64,
                    )
                    .ok_or(LedgerError::Arithmetic)?;
            }
            (signatures, 6 + 3 * group.additions.len() as u64)
        } else if let Some((_, reserve)) = &checked.admission_target {
            (reserve.certificate().signature_count() as u64, 1)
        } else if !checked.payments.is_empty() {
            let receipt = self.decode_receipt(framed)?;
            (
                (receipt.reserve.certificate().signature_count()
                    + receipt.publish.certificate().signature_count()) as u64,
                6,
            )
        } else if let Some(admin) = &checked.admin {
            (
                match admin {
                    crate::state_view::CheckedAdmin::Retire(_) => 1,
                    crate::state_view::CheckedAdmin::EmergencyRemove(_) => 1,
                    crate::state_view::CheckedAdmin::RemoveAfterRotation(_) => 1,
                    crate::state_view::CheckedAdmin::Rotate(_) => 2,
                },
                9,
            )
        } else {
            (0, 1)
        };
        enclose_resources(&candidates, raw.len(), signatures, records)
    }
}

#[cfg(test)]
pub(crate) fn assert_s01_acceleration_group_refusal(
    ledger: &crate::Ledger,
    candidate: &crate::NetworkDescriptor,
    a8: &crate::NetworkDescriptor,
    crypto: &NativeCrypto,
) {
    // The deliberately invalid target distinguishes reaching normal target
    // decoding from refusing an unavailable group before monetary validation.
    let mut group = FeeGroup {
        target: vec![1],
        reserve: vec![2],
        publish: None,
        additions: vec![cec_core::conditional::ConditionalEntry {
            payment: vec![3],
            certificate: vec![4],
            binding: cec_core::conditional::ConditionalBinding {
                context: [1; 32],
                target: [2; 32],
                contribution: [3; 32],
                exclusion: [4; 32],
                slot: 0,
            },
        }],
    };
    let mut view = crate::state_view::MemoryView { ledger };
    let mut selected = Evaluator::new(&mut view, candidate, ledger.context());
    let with_addition = group.encode().unwrap();
    assert!(matches!(
        selected.verify_fee_group_evidence(crypto, &with_addition),
        Err(LedgerError::UnsupportedKind)
    ));
    group.additions.clear();
    assert!(matches!(
        selected.verify_fee_group_evidence(crypto, &group.encode().unwrap()),
        Err(LedgerError::Nam(_))
    ));

    let mut view = crate::state_view::MemoryView { ledger };
    let mut historical = Evaluator::new(&mut view, a8, ledger.context());
    assert!(matches!(
        historical.verify_fee_group_evidence(crypto, &with_addition),
        Err(LedgerError::Nam(_))
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn complete_envelope_counts_native_framing_and_shared_evidence_once() {
        let local = ResourceUsage {
            public_bytes: 100,
            decode_items: 2,
            monetary_proofs: 1,
            state_queries: 3,
            nullifier_writes: 1,
            output_appends: 2,
            ..Default::default()
        };
        let usage = enclose_resources(&[(local, 2), (local, 2)], 128, 3, 9).unwrap();
        assert_eq!(usage.terms(), [131, 16, 2, 3, 16, 2, 4]);
        assert_eq!(enclose_resources(&[], 127, 0, 1).unwrap().public_bytes, 129);
        assert_eq!(enclose_resources(&[], 128, 0, 1).unwrap().public_bytes, 131);
        assert!(enclose_resources(&[], usize::MAX, 0, 1).is_err());
        assert!(enclose_resources(&[(local, u64::MAX)], 1, 0, 0).is_err());
        assert!(enclose_resources(&[], 1, u64::MAX, 1).is_err());
        assert_eq!(
            checkpoint_resources(None).unwrap().terms(),
            [4, 1, 0, 0, 6, 0, 0]
        );
    }
}
