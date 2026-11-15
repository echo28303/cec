//! Shared, stateless fee arithmetic. None of these public values is a proof,
//! verified exclusion, settlement receipt, or authority to unlock funding.
//! The maintained lifecycle and trust boundaries are in `docs/nam-fees.md`.
use crate::{
    Id, Reject, Result, digest,
    note::FieldBytes,
    operation::{Candidate, Kind, MAX_INPUTS},
};

/// Consensus encoding bound; scheduling may impose a smaller bound.
pub const MAX_CONTRIBUTIONS: usize = 8;
pub const MAX_EXCLUSION_CERTIFICATE_BYTES: usize = 32_768;

/// Syntactic evidence digest only. The caller must supply canonical certificate
/// bytes; this helper neither validates that encoding nor authenticates a
/// quorum, roster, phase, target, context or current exclusion state.
pub fn exclusion_evidence_id(
    context: Id,
    target: Id,
    canonical_certificate_bytes: &[u8],
) -> Result<Id> {
    if canonical_certificate_bytes.is_empty()
        || canonical_certificate_bytes.len() > MAX_EXCLUSION_CERTIFICATE_BYTES
    {
        return Err(Reject::Bounds);
    }
    Ok(digest(
        b"NAM/exclusion",
        &[&context, &target, canonical_certificate_bytes],
    ))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResourceUsage {
    pub public_bytes: u64,
    pub decode_items: u64,
    pub monetary_proofs: u64,
    pub auth_signatures: u64,
    pub state_queries: u64,
    pub nullifier_writes: u64,
    pub output_appends: u64,
}

impl ResourceUsage {
    pub fn terms(self) -> [u64; 7] {
        [
            self.public_bytes,
            self.decode_items,
            self.monetary_proofs,
            self.auth_signatures,
            self.state_queries,
            self.nullifier_writes,
            self.output_appends,
        ]
    }

    pub fn checked_add(self, other: Self) -> Result<Self> {
        let a = self.terms();
        let b = other.terms();
        let mut terms = [0; 7];
        for i in 0..7 {
            terms[i] = a[i].checked_add(b[i]).ok_or(Reject::Overflow)?;
        }
        Ok(Self::from_terms(terms))
    }

    pub fn from_terms(t: [u64; 7]) -> Self {
        Self {
            public_bytes: t[0],
            decode_items: t[1],
            monetary_proofs: t[2],
            auth_signatures: t[3],
            state_queries: t[4],
            nullifier_writes: t[5],
            output_appends: t[6],
        }
    }
}

/// Candidate-local work, derived from canonical bytes and shape, never supplied
/// by a sender. Enclosing certificate/checkpoint work is added by its evaluator.
/// Successful encoding is syntactic validation, not proof verification.
pub fn candidate_resources(candidate: &Candidate) -> Result<ResourceUsage> {
    let public_bytes = u64::try_from(candidate.encode()?.len()).map_err(|_| Reject::Bounds)?;
    let inputs = u64::try_from(candidate.body.nullifiers.len()).map_err(|_| Reject::Bounds)?;
    let outputs = u64::try_from(candidate.body.outputs.len()).map_err(|_| Reject::Bounds)?;
    let monetary_proofs = if matches!(candidate.body.kind, Kind::DposClaim { .. }) {
        let (_, funding) = crate::proof::decode_claim_proofs(&candidate.proof)?;
        1 + u64::from(!funding.is_empty())
    } else {
        u64::from(!candidate.proof.is_empty())
    };
    let auth_signatures = match &candidate.body.kind {
        Kind::DposAdmin { statement } => {
            crate::dpos::admin::ControlRequest::decode(statement)?.authorization_signatures()
        }
        _ => u64::from(candidate.signature.is_some()),
    };
    let kind_queries = match &candidate.body.kind {
        Kind::Transfer => 0,
        // Prior committed head, retained native input and staking block/time.
        Kind::Swap { .. } => 3,
        Kind::FeeContribution { .. } => 3,
        // Live staking checkpoint, entitlement/claim membership and immutable
        // cohort are checked in addition to the common monetary lookups.
        Kind::DposClaim { .. } => 3,
        Kind::Vesting { .. } => 3,
        // Current registry, immutable origin/key history and exact sequence.
        Kind::DposAdmin { .. } => 3,
        Kind::Register { .. }
        | Kind::Mint { .. }
        | Kind::Burn { .. }
        | Kind::Rotate { .. }
        | Kind::NativeReward { .. } => 1,
    };
    // All individual counts are bounded by the canonical decoder (3/7 slots).
    Ok(ResourceUsage {
        public_bytes,
        decode_items: inputs + outputs + 1 + auth_signatures,
        monetary_proofs,
        auth_signatures,
        state_queries: 1 + u64::from(candidate.body.needs_proof()) + 2 * inputs + kind_queries,
        nullifier_writes: inputs,
        output_appends: outputs,
    })
}

/// Weights use the same dimensions and order as ResourceUsage. There is no
/// default calibration, price formula, minimum fee, or ranking implementation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourcePolicy {
    pub weights: ResourceUsage,
    pub max_public_bytes: u64,
    pub max_work: u128,
}

impl ResourcePolicy {
    pub fn validate(&self) -> Result<()> {
        if self.max_public_bytes == 0 || self.max_work == 0 || self.weights.terms().contains(&0) {
            return Err(Reject::Bounds);
        }
        Ok(())
    }

    /// Immutable authenticated policy identity. Pending operations must drain
    /// before replacing it; changing an offer's retained policy is forbidden.
    pub fn id(&self) -> Result<Id> {
        self.validate()?;
        let mut bytes = Vec::with_capacity(82);
        for weight in self.weights.terms() {
            bytes.extend(weight.to_le_bytes());
        }
        bytes.extend(self.max_public_bytes.to_le_bytes());
        bytes.extend(self.max_work.to_le_bytes());
        bytes.extend((MAX_CONTRIBUTIONS as u16).to_le_bytes());
        Ok(digest(b"CEC-NAM-resource-policy", &[&bytes]))
    }

    pub fn work(&self, usage: ResourceUsage) -> Result<u128> {
        self.validate()?;
        usage
            .terms()
            .into_iter()
            .zip(self.weights.terms())
            .try_fold(0u128, |total, (count, weight)| {
                total
                    .checked_add(u128::from(count) * u128::from(weight))
                    .ok_or(Reject::Overflow)
            })
    }

    /// Both limits apply independently. An ample work limit cannot compensate
    /// for excess bytes; a small serialized proof is not zero-cost work.
    pub fn check_capacity(&self, usage: ResourceUsage) -> Result<()> {
        let work = self.work(usage)?;
        if usage.public_bytes > self.max_public_bytes || work > self.max_work {
            return Err(Reject::Bounds);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeComponent {
    pub operation: Id,
    pub offered: u64,
}

/// Arithmetic over an already selected settlement package. The contribution
/// list is strictly ID-ordered, positive, unique and excludes the target.
/// This does not establish eligibility, funding, collection or finality.
pub fn total_offered_fee(target: FeeComponent, additions: &[FeeComponent]) -> Result<u128> {
    if additions.len() > MAX_CONTRIBUTIONS {
        return Err(Reject::Bounds);
    }
    let mut previous = None;
    let mut total = u128::from(target.offered);
    for addition in additions {
        if addition.offered == 0
            || addition.operation == target.operation
            || previous.is_some_and(|old| old >= addition.operation)
        {
            return Err(Reject::Shape);
        }
        previous = Some(addition.operation);
        total = total
            .checked_add(u128::from(addition.offered))
            .ok_or(Reject::Overflow)?;
    }
    Ok(total)
}

/// Canonical public conflict-set check only: authenticated membership, current
/// spent/exclusion state and owner knowledge are checked elsewhere.
pub fn check_disjoint_funding(target: &[FieldBytes], additions: &[&[FieldBytes]]) -> Result<()> {
    if additions.len() > MAX_CONTRIBUTIONS {
        return Err(Reject::Bounds);
    }
    let mut seen = std::collections::BTreeSet::new();
    for inputs in std::iter::once(target).chain(additions.iter().copied()) {
        if inputs.is_empty() || inputs.len() > MAX_INPUTS {
            return Err(Reject::Bounds);
        }
        for input in inputs {
            if input.bytes() == [0; 32] || !seen.insert(input.bytes()) {
                return Err(Reject::Shape);
            }
        }
    }
    Ok(())
}

/// Target-first, canonical package shape and accounting. This does not verify
/// proofs/certificates, current eligibility, change protection or finality.
pub fn check_group_shape(target: &Candidate, additions: &[Candidate]) -> Result<u128> {
    if additions.len() > MAX_CONTRIBUTIONS {
        return Err(Reject::Bounds);
    }
    if !matches!(target.body.kind, Kind::Transfer) {
        return Err(Reject::Shape);
    }
    let target_id = target.identity()?;
    let mut components = Vec::with_capacity(additions.len());
    let mut funding = Vec::with_capacity(additions.len());
    for addition in additions {
        if addition.body.context != target.body.context {
            return Err(Reject::Context);
        }
        match &addition.body.kind {
            Kind::FeeContribution { target, .. } if *target == target_id => {}
            _ => return Err(Reject::Shape),
        }
        components.push(FeeComponent {
            operation: addition.identity()?,
            offered: addition.body.fee,
        });
        funding.push(addition.body.nullifiers.as_slice());
    }
    check_disjoint_funding(&target.body.nullifiers, &funding)?;
    total_offered_fee(
        FeeComponent {
            operation: target_id,
            offered: target.body.fee,
        },
        &components,
    )
}

/// Candidate-local package work: target exactly once and every addition once.
/// The evaluator must still add enclosing authenticated evidence/state work.
pub fn group_resources(target: &Candidate, additions: &[Candidate]) -> Result<ResourceUsage> {
    check_group_shape(target, additions)?;
    additions
        .iter()
        .try_fold(candidate_resources(target)?, |usage, addition| {
            usage.checked_add(candidate_resources(addition)?)
        })
}

/// Contract equation only. Callers must obtain all three values from proved
/// CEC effects; token deficits cannot contribute to these terms.
pub fn check_cec_conservation(inputs: u128, outputs: u128, collected: u128) -> Result<()> {
    if outputs.checked_add(collected).ok_or(Reject::Overflow)? != inputs {
        return Err(Reject::Shape);
    }
    Ok(())
}

/// A finalized holding destination, not a monetary capability. The checkpoint
/// evaluator owns its durable once-only credit and economics owns consumption.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HoldingKey {
    pub context: Id,
    /// Authenticated consensus engine block hash, available before application
    /// state hashing. Never the resulting application state hash.
    pub checkpoint: Id,
}
impl HoldingKey {
    pub fn id(&self) -> Id {
        digest(b"CEC-NAM-fee-holding", &[&self.context, &self.checkpoint])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exclusion_digest_is_bounded_and_binds_each_syntactic_part() {
        let context = [1; 32];
        let target = [2; 32];
        let bytes = [3, 4];
        let id = exclusion_evidence_id(context, target, &bytes).unwrap();
        assert_eq!(
            exclusion_evidence_id(context, target, &[]),
            Err(Reject::Bounds)
        );
        assert!(
            exclusion_evidence_id(context, target, &vec![0; MAX_EXCLUSION_CERTIFICATE_BYTES])
                .is_ok()
        );
        assert_eq!(
            exclusion_evidence_id(
                context,
                target,
                &vec![0; MAX_EXCLUSION_CERTIFICATE_BYTES + 1]
            ),
            Err(Reject::Bounds)
        );
        assert_ne!(id, exclusion_evidence_id([5; 32], target, &bytes).unwrap());
        assert_ne!(id, exclusion_evidence_id(context, [5; 32], &bytes).unwrap());
        assert_ne!(id, exclusion_evidence_id(context, target, &[3, 5]).unwrap());
        // Arbitrary nonempty bytes are accepted: no certificate validity claim.
        assert!(exclusion_evidence_id(context, target, &[255]).is_ok());
    }
    fn component(n: u8, offered: u64) -> FeeComponent {
        FeeComponent {
            operation: [n; 32],
            offered,
        }
    }
    fn policy() -> ResourcePolicy {
        ResourcePolicy {
            weights: ResourceUsage::from_terms([1; 7]),
            max_public_bytes: 100,
            max_work: 200,
        }
    }
    fn field(n: u8) -> FieldBytes {
        let mut bytes = [0; 32];
        bytes[0] = n;
        FieldBytes::new(bytes).unwrap()
    }
    fn transfer() -> Candidate {
        use crate::operation::{Body, Context};
        Candidate {
            body: Body {
                admission: crate::operation::AdmissionPolicy::HistoricalNam2,
                context: Context {
                    bootstrap: [1; 32],
                    genesis: [2; 32],
                    proof: [3; 32],
                    policy: [4; 32],
                },
                root: field(1),
                nullifiers: vec![field(2)],
                outputs: vec![field(3)],
                fee: 7,
                kind: Kind::Transfer,
            },
            proof: vec![1],
            signature: None,
        }
    }
    fn addition(target: &Candidate, input: u8) -> Candidate {
        let mut c = target.clone();
        c.body.nullifiers = vec![field(input)];
        c.body.outputs = vec![field(input + 1)];
        c.body.fee = 3;
        c.body.kind = Kind::FeeContribution {
            target: target.identity().unwrap(),
            exclusion: [7; 32],
        };
        c
    }
    #[test]
    fn real_field_conflict_sets_refuse_target_and_cross_addition_reuse() {
        let target = [field(1), field(2)];
        let a = [field(3)];
        let b = [field(4)];
        assert_eq!(check_disjoint_funding(&target, &[&a, &b]), Ok(()));
        assert_eq!(
            check_disjoint_funding(&target, &[&target[..1]]),
            Err(Reject::Shape)
        );
        assert_eq!(
            check_disjoint_funding(&target, &[&a, &a]),
            Err(Reject::Shape)
        );
        assert_eq!(
            check_disjoint_funding(&[field(1), field(1)], &[]),
            Err(Reject::Shape)
        );
        assert_eq!(check_disjoint_funding(&target, &[&[]]), Err(Reject::Bounds));
    }
    #[test]
    fn target_first_exact_binding_and_combined_fee_shape() {
        let target = transfer();
        let a = addition(&target, 10);
        let b = addition(&target, 20);
        let mut additions = vec![a.clone(), b];
        additions.sort_by_key(|c| c.identity().unwrap());
        assert_eq!(check_group_shape(&target, &additions), Ok(13));
        let expected = candidate_resources(&target)
            .unwrap()
            .checked_add(candidate_resources(&additions[0]).unwrap())
            .unwrap()
            .checked_add(candidate_resources(&additions[1]).unwrap())
            .unwrap();
        assert_eq!(group_resources(&target, &additions), Ok(expected));
        assert_eq!(check_group_shape(&a, &[target.clone()]), Err(Reject::Shape));
        let mut reversed = additions.clone();
        reversed.reverse();
        assert_eq!(check_group_shape(&target, &reversed), Err(Reject::Shape));
        assert_eq!(
            check_group_shape(&target, &[a.clone(), a.clone()]),
            Err(Reject::Shape)
        );
        let mut wrong = a.clone();
        wrong.body.context.policy = [8; 32];
        assert_eq!(check_group_shape(&target, &[wrong]), Err(Reject::Context));
        let mut wrong = a.clone();
        if let Kind::FeeContribution { target, .. } = &mut wrong.body.kind {
            *target = [8; 32];
        }
        assert_eq!(check_group_shape(&target, &[wrong]), Err(Reject::Shape));
        let mut wrong = a;
        wrong.body.nullifiers = target.body.nullifiers.clone();
        assert_eq!(check_group_shape(&target, &[wrong]), Err(Reject::Shape));
    }
    #[test]
    fn counts_come_from_the_canonical_candidate() {
        use crate::{
            note::FieldBytes,
            operation::{Body, Context},
        };
        fn field(n: u8) -> FieldBytes {
            let mut bytes = [0; 32];
            bytes[0] = n;
            FieldBytes::new(bytes).unwrap()
        }
        let mut candidate = Candidate {
            body: Body {
                admission: crate::operation::AdmissionPolicy::HistoricalNam2,
                context: Context {
                    bootstrap: [1; 32],
                    genesis: [2; 32],
                    proof: [3; 32],
                    policy: [4; 32],
                },
                root: field(1),
                nullifiers: vec![field(2), field(3)],
                outputs: vec![field(4), field(5)],
                fee: 0,
                kind: Kind::Transfer,
            },
            proof: vec![1],
            signature: None,
        };
        let resources = candidate_resources(&candidate).unwrap();
        assert_eq!(
            resources,
            ResourceUsage {
                public_bytes: candidate.encode().unwrap().len() as u64,
                decode_items: 5,
                monetary_proofs: 1,
                auth_signatures: 0,
                state_queries: 6,
                nullifier_writes: 2,
                output_appends: 2,
            }
        );
        candidate.body.fee = 3;
        assert_eq!(candidate_resources(&candidate).unwrap(), resources);
        candidate.body.kind = Kind::FeeContribution {
            target: [8; 32],
            exclusion: [9; 32],
        };
        let added = candidate_resources(&candidate).unwrap();
        assert_eq!(added.state_queries, resources.state_queries + 3);
        assert_eq!(added.public_bytes, resources.public_bytes + 64);
        candidate.proof.clear();
        assert!(candidate_resources(&candidate).is_err());
    }
    #[test]
    fn zero_fee_and_wide_collected_sum() {
        assert_eq!(total_offered_fee(component(0, 0), &[]), Ok(0));
        let additions: Vec<_> = (1..=8).map(|n| component(n, u64::MAX)).collect();
        assert_eq!(
            total_offered_fee(component(0, u64::MAX), &additions),
            Ok(9 * u128::from(u64::MAX))
        );
    }
    #[test]
    fn duplicate_unordered_zero_and_excess_additions_refuse() {
        for additions in [
            vec![component(1, 1), component(1, 2)],
            vec![component(2, 1), component(1, 2)],
            vec![component(0, 1)],
            vec![component(1, 0)],
        ] {
            assert_eq!(
                total_offered_fee(component(0, 7), &additions),
                Err(Reject::Shape)
            );
        }
        assert_eq!(
            total_offered_fee(component(0, 0), &[component(1, 1); 9]),
            Err(Reject::Bounds)
        );
    }
    #[test]
    fn conservation_and_consumption_do_not_mint() {
        assert_eq!(check_cec_conservation(100, 97, 3), Ok(()));
        assert_eq!(check_cec_conservation(100, 97, 4), Err(Reject::Shape));
        assert_eq!(check_cec_conservation(0, 0, 1), Err(Reject::Shape));
        assert_eq!(
            check_cec_conservation(u128::MAX, u128::MAX, 1),
            Err(Reject::Overflow)
        );
        // Same equation for consumption: prior holding = remainder + payout.
        assert_eq!(check_cec_conservation(10, 0, 10), Ok(()));
    }
    #[test]
    fn independent_capacity_and_checked_aggregation() {
        let p = policy();
        assert_eq!(
            p.check_capacity(ResourceUsage {
                public_bytes: 100,
                monetary_proofs: 100,
                ..Default::default()
            }),
            Ok(())
        );
        assert_eq!(
            p.check_capacity(ResourceUsage {
                public_bytes: 101,
                ..Default::default()
            }),
            Err(Reject::Bounds)
        );
        assert_eq!(
            p.check_capacity(ResourceUsage {
                monetary_proofs: 201,
                ..Default::default()
            }),
            Err(Reject::Bounds)
        );
        assert_eq!(
            ResourceUsage {
                public_bytes: u64::MAX,
                ..Default::default()
            }
            .checked_add(ResourceUsage {
                public_bytes: 1,
                ..Default::default()
            }),
            Err(Reject::Overflow)
        );
        let huge = ResourcePolicy {
            weights: ResourceUsage::from_terms([u64::MAX; 7]),
            max_public_bytes: u64::MAX,
            max_work: u128::MAX,
        };
        assert_eq!(
            huge.work(ResourceUsage::from_terms([u64::MAX; 7])),
            Err(Reject::Overflow)
        );
    }
    #[test]
    fn policy_and_holding_identity_bind_every_field() {
        let p = policy();
        let mut changed = p;
        changed.weights.state_queries += 1;
        assert_ne!(p.id(), changed.id());
        changed = p;
        changed.max_public_bytes += 1;
        assert_ne!(p.id(), changed.id());
        changed = p;
        changed.max_work += 1;
        assert_ne!(p.id(), changed.id());
        changed = p;
        changed.weights.auth_signatures = 0;
        assert_eq!(changed.id(), Err(Reject::Bounds));
        let key = HoldingKey {
            context: [1; 32],
            checkpoint: [2; 32],
        };
        assert_ne!(
            key.id(),
            HoldingKey {
                context: [3; 32],
                ..key
            }
            .id()
        );
        assert_ne!(
            key.id(),
            HoldingKey {
                checkpoint: [3; 32],
                ..key
            }
            .id()
        );
    }
}
