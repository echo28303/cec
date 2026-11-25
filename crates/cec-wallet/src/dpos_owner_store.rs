//! Claim-private rows live in the sole encrypted wallet and ordinary PNDR archive.
use super::*;
use cec_nam::dpos::{Claim, Statement, Witness};
const PLAN: &[u8] = b"p/dpos-plan/";
const CLAIM: &[u8] = b"p/dpos-claim/";
const CANDIDATE: &[u8] = b"p/dpos-candidate/";
const RESULT: &[u8] = b"p/dpos-reserve-result/";
const STATUS: &[u8] = b"dpos-status/";
const LOCK: &[u8] = b"dpos-lock/";
const ADOPT: &[u8] = b"dpos-adopt/";
const STAKE_GROUP: &[u8] = b"p/dpos-stake-guide/";
const STAKE_GROUP_ORIGINAL: &[u8] = b"p/dpos-stake-guide-original/";
const MAX_STAKE_GROUP_MANIFEST_BYTES: usize = 64 * 1024;
pub(crate) const MAX_PLANS: usize = 32;
const _: () = assert!(MAX_PLANS == cec_core::pndr_dpos_b10_a6_binding::OWNER_ACTIVE_FRONTIER);
pub(crate) const MAX_RESERVE_CAPTURES: usize = 3;

#[path = "dpos_owner_frontier.rs"]
mod frontier;
pub(crate) use frontier::OwnerHistoryPage;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PathData {
    position: u32,
    siblings: Vec<Id>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClaimData {
    pub binding: Id,
    pub profile: Id,
    pub claim: String,
    pub plan: Id,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlanData {
    pub schema: String,
    pub id: Id,
    pub statement: String,
    pub native_root: Id,
    pub inputs: Vec<String>,
    pub paths: Vec<PathData>,
    pub outputs: Vec<String>,
    pub payout: Option<String>,
    pub fee: u64,
    pub admission: crate::WalletAdmissionPolicy,
    pub nam3: bool,
    pub owner_command: String,
    pub funding: Vec<Id>,
    pub funding_paths: Vec<PathData>,
    pub fee_change: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerStakeAssociation {
    pub(crate) group: Id,
    pub(crate) index: usize,
}

impl OwnerStakeAssociation {
    fn key(self) -> Vec<u8> {
        key(
            STAKE_GROUP_ORIGINAL,
            &cec_nam::digest(
                b"CEC/DPoS/stake-guide-original/v1",
                &[&self.group, &(self.index as u64).to_le_bytes()],
            ),
        )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerStakeGroupChild {
    pub(crate) claim: Id,
    pub(crate) pool: Id,
    pub(crate) units: u128,
}

pub(crate) struct OwnerStakeGroupRead {
    pub(crate) manifest: Zeroizing<Vec<u8>>,
    pub(crate) children: Vec<OwnerStakeGroupChild>,
    pub(crate) fee: u64,
    pub(crate) admission: crate::WalletAdmissionPolicy,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StakeGroupRecord {
    group: Id,
    manifest: String,
    children: Vec<OwnerStakeGroupChild>,
    fee: u64,
    admission: crate::WalletAdmissionPolicy,
}

impl StakeGroupRecord {
    fn check_terms(
        group: Id,
        manifest_len: usize,
        children: &[OwnerStakeGroupChild],
        admission: crate::WalletAdmissionPolicy,
    ) -> Result<()> {
        if group == [0; 32]
            || manifest_len == 0
            || manifest_len > MAX_STAKE_GROUP_MANIFEST_BYTES
            || !admission.valid()
            || children.is_empty()
            || children.len() > MAX_PLANS
        {
            return Err(WalletError::Request);
        }
        let mut claims = std::collections::BTreeSet::new();
        for child in children {
            if child.claim == [0; 32]
                || child.pool == [0; 32]
                || child.units == 0
                || child.units > cec_nam::dpos::MAX_CLAIM_SHARES
                || !claims.insert(child.claim)
            {
                return Err(WalletError::Request);
            }
        }
        Ok(())
    }

    fn checked_manifest(&self, group: Id) -> Result<Zeroizing<Vec<u8>>> {
        if self.group != group {
            return Err(WalletError::Artifact);
        }
        let manifest = decode_bytes(&self.manifest, MAX_STAKE_GROUP_MANIFEST_BYTES)?;
        Self::check_terms(group, manifest.len(), &self.children, self.admission)
            .map_err(|_| WalletError::Artifact)?;
        Ok(manifest)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StakeGroupOriginal {
    association: OwnerStakeAssociation,
    plan: Id,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct CandidateData {
    pub id: Id,
    pub bytes: String,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct StatusData {
    pub proof_started: bool,
    pub tx: Option<Id>,
    pub confirmed: Option<(u64, u32)>,
}
/// Immutable authenticated capture data. This is a protected reference to the
/// existing accountant result, never a second balance or a claim opening.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResultData {
    pub plan: Id,
    pub transaction: Id,
    pub index: u32,
    pub binding: Id,
    pub profile: Id,
    pub nam_context: Id,
    pub identity: Id,
    pub source: Id,
    pub statement: Id,
    pub pool: Id,
    pub predecessor: u64,
    pub applied_height: u64,
    pub applied_seconds: u64,
    pub applied_nanos: u32,
    pub block: Id,
    pub origin: Id,
    pub origin_height: u64,
    pub amount: u64,
}
impl ResultData {
    pub(crate) fn authenticated(
        plan: &PlanData,
        transaction: Id,
        inclusion: (u64, u32),
        result: &cec_ledger::staking::ReserveResult,
    ) -> Result<Self> {
        let s = plan.public()?;
        let selection = s.reserve_selection.ok_or(WalletError::History)?;
        if s.action != cec_nam::dpos::Action::CaptureReserve
            || result.source != s.entitlement
            || result.pool != selection.pool
            || result.predecessor != selection.predecessor
            || result.statement
                != cec_nam::digest(
                    b"CEC/DPoS/reserve-owner-request/v1",
                    &[&s.encode().map_err(|_| WalletError::Artifact)?],
                )
            || result.applied_height != inclusion.0
        {
            return Err(WalletError::History);
        }
        Ok(Self {
            plan: plan.id,
            transaction,
            index: inclusion.1,
            binding: s.binding,
            profile: s.profile,
            nam_context: s.nam_context,
            identity: result.identity,
            source: result.source,
            statement: result.statement,
            pool: result.pool,
            predecessor: result.predecessor,
            applied_height: result.applied_height,
            applied_seconds: result.applied_seconds,
            applied_nanos: result.applied_nanos,
            block: result.block,
            origin: result.origin,
            origin_height: result.origin_height,
            amount: result.amount.get(),
        })
    }
    pub(crate) fn matches(&self, result: &cec_ledger::staking::ReserveResult) -> bool {
        self.identity == result.identity
            && self.source == result.source
            && self.statement == result.statement
            && self.pool == result.pool
            && self.predecessor == result.predecessor
            && self.applied_height == result.applied_height
            && self.applied_seconds == result.applied_seconds
            && self.applied_nanos == result.applied_nanos
            && self.block == result.block
            && self.origin == result.origin
            && self.origin_height == result.origin_height
            && self.amount == result.amount.get()
    }
}
fn decode_bytes(value: &str, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    cec_api::decode(value, max)
        .map(Zeroizing::new)
        .map_err(|_| WalletError::Artifact)
}
impl PlanData {
    #[cfg(test)]
    pub(crate) fn from_witness(w: &Witness, native_root: Id) -> Result<Self> {
        Self::from_witness_with_admission(
            w,
            native_root,
            crate::WalletAdmissionPolicy::NoExpiration,
            false,
        )
    }
    pub(crate) fn from_witness_with_admission(
        w: &Witness,
        native_root: Id,
        admission: crate::WalletAdmissionPolicy,
        nam3: bool,
    ) -> Result<Self> {
        if (!nam3 && admission != crate::WalletAdmissionPolicy::NoExpiration) || !admission.valid()
        {
            return Err(WalletError::Request);
        }
        if w.statement.native_root.bytes() != native_root {
            return Err(WalletError::History);
        }
        let statement = w.statement.encode().map_err(|_| WalletError::Artifact)?;
        let id = Self::plan_identity(
            &statement,
            native_root,
            admission,
            nam3,
            "",
            0,
            &[],
            &[],
            None,
        )?;
        Ok(Self {
            schema: "cec-dpos-owner-plan-v3".into(),
            admission,
            nam3,
            owner_command: String::new(),
            id,
            statement: cec_api::encode(&statement),
            native_root,
            inputs: w
                .input_claims()
                .iter()
                .map(|c| {
                    c.encode()
                        .map(|b| cec_api::encode(&b))
                        .map_err(|_| WalletError::Artifact)
                })
                .collect::<Result<_>>()?,
            paths: w
                .input_memberships()
                .iter()
                .map(|p| PathData {
                    position: p.position,
                    siblings: p.siblings.iter().map(|s| s.bytes()).collect(),
                })
                .collect(),
            outputs: w
                .output_claims()
                .iter()
                .map(|c| {
                    c.encode()
                        .map(|b| cec_api::encode(&b))
                        .map_err(|_| WalletError::Artifact)
                })
                .collect::<Result<_>>()?,
            fee: 0,
            funding: vec![],
            funding_paths: vec![],
            fee_change: None,
            payout: w
                .payout_opening()
                .map(|p| {
                    p.encode()
                        .map(|b| cec_api::encode(&b))
                        .map_err(|_| WalletError::Artifact)
                })
                .transpose()?,
        })
    }
    fn plan_identity(
        statement: &[u8],
        root: Id,
        admission: crate::WalletAdmissionPolicy,
        nam3: bool,
        owner_command: &str,
        fee: u64,
        funding: &[Id],
        paths: &[PathData],
        change: Option<&str>,
    ) -> Result<Id> {
        if !admission.valid() || (!nam3 && admission != crate::WalletAdmissionPolicy::NoExpiration)
        {
            return Err(WalletError::Artifact);
        }
        let mut bytes = serde_json::to_vec(&admission).map_err(|_| WalletError::Artifact)?;
        bytes.push(u8::from(nam3));
        bytes.extend(
            u32::try_from(owner_command.len())
                .map_err(|_| WalletError::Limit)?
                .to_le_bytes(),
        );
        bytes.extend(owner_command.as_bytes());
        bytes.extend(fee.to_le_bytes());
        bytes.push(u8::try_from(funding.len()).map_err(|_| WalletError::Limit)?);
        for (nf, path) in funding.iter().zip(paths) {
            bytes.extend(nf);
            bytes.extend(path.position.to_le_bytes());
            for sibling in &path.siblings {
                bytes.extend(sibling);
            }
        }
        let change = change.map(|c| decode_bytes(c, 104)).transpose()?;
        if let Some(change) = change {
            bytes.extend(change.as_slice());
        }
        Ok(cec_nam::digest(
            b"CEC/DPoS/owner-plan/v3",
            &[statement, &root, &bytes],
        ))
    }
    /// Store the exact semantic request approved by the native owner. Transport
    /// request IDs cannot supply or replace this immutable preparation choice.
    pub(crate) fn with_owner_command(
        mut self,
        command: &crate::dpos_owner::Command,
    ) -> Result<Self> {
        if !command.valid()
            || !command.prepares_plan()
            || command.admission() != Some(self.admission)
            || !command.owner_statement_matches(&self.public()?)
        {
            return Err(WalletError::Request);
        }
        self.owner_command = serde_json::to_string(command).map_err(|_| WalletError::Artifact)?;
        self.id = Self::plan_identity(
            &self.public()?.encode().map_err(|_| WalletError::Artifact)?,
            self.native_root,
            self.admission,
            self.nam3,
            &self.owner_command,
            self.fee,
            &self.funding,
            &self.funding_paths,
            self.fee_change.as_deref(),
        )?;
        Ok(self)
    }
    /// Complete exact fee approval and independently selected liquid funding.
    /// The unchanged claim opening can never provide this CEC source.
    pub(crate) fn with_funding(
        mut self,
        fee: u64,
        intent: &IntentData,
        change: Option<&cec_nam::note::Opening>,
    ) -> Result<Self> {
        let statement = self.public()?;
        self.fee = fee;
        self.funding = intent.inputs.clone();
        self.funding_paths = intent
            .witnesses
            .iter()
            .map(|w| PathData {
                position: w.position,
                siblings: w.siblings.clone(),
            })
            .collect();
        self.fee_change = change
            .map(|o| {
                o.encode()
                    .map(|b| cec_api::encode(&b))
                    .map_err(|_| WalletError::Note)
            })
            .transpose()?;
        let needs_funding = fee > 0
            || statement
                .principal_atoms()
                .map_err(|_| WalletError::Artifact)?
                > 0;
        if intent.anchor != self.native_root
            || (!needs_funding && (!self.funding.is_empty() || change.is_some()))
            || (needs_funding && self.funding.is_empty())
            || statement.nullifiers.len() + self.funding.len() > cec_nam::operation::MAX_INPUTS
            || change.is_some_and(|o| o.asset != cec_nam::note::NATIVE)
        {
            return Err(WalletError::Request);
        }
        self.id = Self::plan_identity(
            &statement.encode().map_err(|_| WalletError::Artifact)?,
            self.native_root,
            self.admission,
            self.nam3,
            &self.owner_command,
            fee,
            &self.funding,
            &self.funding_paths,
            self.fee_change.as_deref(),
        )?;
        Ok(self)
    }
    pub(crate) fn native_admission(&self) -> cec_nam::operation::AdmissionPolicy {
        if self.nam3 {
            self.admission.native()
        } else {
            cec_nam::operation::AdmissionPolicy::HistoricalNam2
        }
    }
    pub(crate) fn fee_change_opening(&self) -> Result<Option<cec_nam::note::Opening>> {
        self.fee_change
            .as_deref()
            .map(|s| {
                cec_nam::note::Opening::decode(&decode_bytes(s, 104)?)
                    .map_err(|_| WalletError::Note)
            })
            .transpose()
    }
    fn candidate_body(
        &self,
        context: &cec_nam::operation::Context,
    ) -> Result<cec_nam::operation::Body> {
        let s = self.public()?;
        let mut nullifiers = s
            .nullifiers
            .iter()
            .map(|n| n.bytes())
            .chain(self.funding.iter().copied())
            .collect::<Vec<_>>();
        nullifiers.sort();
        let nullifiers = nullifiers
            .into_iter()
            .map(|n| cec_nam::note::FieldBytes::new(n).map_err(|_| WalletError::Artifact))
            .collect::<Result<Vec<_>>>()?;
        let mut outputs = s.payout_commitment.into_iter().collect::<Vec<_>>();
        if let Some(change) = self.fee_change_opening()? {
            outputs.push(change.commitment().map_err(|_| WalletError::Note)?);
        }
        let body = cec_nam::operation::Body {
            context: context.clone(),
            root: cec_nam::note::FieldBytes::new(self.native_root)
                .map_err(|_| WalletError::Artifact)?,
            nullifiers,
            outputs,
            fee: self.fee,
            admission: self.native_admission(),
            kind: cec_nam::operation::Kind::DposClaim {
                statement: s.encode().map_err(|_| WalletError::Artifact)?,
            },
        };
        body.validate().map_err(|_| WalletError::Artifact)?;
        Ok(body)
    }
    pub(crate) fn check_candidate(&self, candidate: &cec_nam::operation::Candidate) -> Result<()> {
        if candidate.body != self.candidate_body(&candidate.body.context)? {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
    /// Advisory pre-proof bound derived from the current body/codec and common
    /// resource mapper. The short synthetic proof framing establishes only the
    /// canonical class count, never a valid proof or monetary candidate.
    pub(crate) fn resource_bound(
        &self,
        descriptor: &cec_ledger::NetworkDescriptor,
    ) -> Result<cec_nam::fees::ResourceUsage> {
        let body = self.candidate_body(descriptor.nam_context())?;
        let needs_funding = self.fee > 0
            || self
                .public()?
                .principal_atoms()
                .map_err(|_| WalletError::Artifact)?
                > 0;
        let proof =
            cec_nam::proof::encode_claim_proofs(&[1], if needs_funding { &[1] } else { &[] })
                .map_err(|_| WalletError::Artifact)?;
        let candidate = cec_nam::operation::Candidate {
            body,
            proof,
            signature: None,
        };
        // Bound this exact claim body with the maintained full proof ceiling
        // and quorum framing; a transfer's smaller body is not a claim bound.
        cec_ledger::fee_market::conservative_enclosed_candidate_resources(descriptor, &candidate)
            .map_err(|_| WalletError::Limit)
    }
    pub(crate) fn public(&self) -> Result<Statement> {
        Statement::decode(&decode_bytes(
            &self.statement,
            cec_nam::dpos::MAX_STATEMENT_BYTES,
        )?)
        .map_err(|_| WalletError::Artifact)
    }
    pub(crate) fn witness(&self, secret: cec_nam::note::FieldBytes) -> Result<Witness> {
        let statement = self.public()?;
        if self.owner_command.is_empty() {
            if self.nam3 {
                return Err(WalletError::Artifact);
            }
        } else {
            let command: crate::dpos_owner::Command =
                serde_json::from_str(&self.owner_command).map_err(|_| WalletError::Artifact)?;
            if !command.valid()
                || !command.prepares_plan()
                || command.admission() != Some(self.admission)
                || !command.owner_statement_matches(&statement)
                || command.owner_fee() != Some(self.fee)
                || serde_json::to_string(&command).map_err(|_| WalletError::Artifact)?
                    != self.owner_command
            {
                return Err(WalletError::Artifact);
            }
        }
        if statement.native_root.bytes() != self.native_root {
            return Err(WalletError::Artifact);
        }
        if self.schema != "cec-dpos-owner-plan-v3"
            || self.id
                != Self::plan_identity(
                    &statement.encode().map_err(|_| WalletError::Artifact)?,
                    self.native_root,
                    self.admission,
                    self.nam3,
                    &self.owner_command,
                    self.fee,
                    &self.funding,
                    &self.funding_paths,
                    self.fee_change.as_deref(),
                )?
            || self.paths.len() > 2
            || self.funding.len() != self.funding_paths.len()
            || self.funding.len() + statement.nullifiers.len() > cec_nam::operation::MAX_INPUTS
            || self.funding_paths.iter().any(|p| p.siblings.len() != 32)
            || self.funding.windows(2).any(|p| p[0] >= p[1])
            || self
                .funding
                .iter()
                .any(|n| statement.nullifiers.iter().any(|c| c.bytes() == *n))
            || (self.fee == 0
                && statement
                    .principal_atoms()
                    .map_err(|_| WalletError::Artifact)?
                    == 0
                && (!self.funding.is_empty() || self.fee_change.is_some()))
            || ((self.fee > 0
                || statement
                    .principal_atoms()
                    .map_err(|_| WalletError::Artifact)?
                    > 0)
                && self.funding.is_empty())
        {
            return Err(WalletError::Artifact);
        }
        let claims = |values: &[String]| {
            values
                .iter()
                .map(|v| {
                    Claim::decode(&decode_bytes(v, cec_nam::dpos::MAX_CLAIM_BYTES)?)
                        .map_err(|_| WalletError::Artifact)
                })
                .collect::<Result<Vec<_>>>()
        };
        let paths = self
            .paths
            .iter()
            .map(|p| {
                if p.siblings.len() != 32 {
                    return Err(WalletError::Artifact);
                }
                let siblings = p
                    .siblings
                    .iter()
                    .map(|b| cec_nam::note::FieldBytes::new(*b).map_err(|_| WalletError::Artifact))
                    .collect::<Result<Vec<_>>>()?
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?;
                Ok(cec_nam::proof::Membership {
                    position: p.position,
                    siblings,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let payout = self
            .payout
            .as_ref()
            .map(|p| {
                cec_nam::note::Opening::decode(&decode_bytes(p, 104)?)
                    .map_err(|_| WalletError::Artifact)
            })
            .transpose()?;
        Witness::retained(
            statement,
            secret.field(),
            claims(&self.inputs)?,
            paths,
            claims(&self.outputs)?,
            payout,
        )
        .map_err(|_| WalletError::Artifact)
    }
}
impl ClaimData {
    pub(crate) fn opening(&self) -> Result<Claim> {
        Claim::decode(&decode_bytes(&self.claim, cec_nam::dpos::MAX_CLAIM_BYTES)?)
            .map_err(|_| WalletError::Artifact)
    }
}
/// Private reservation follows the SAME financial source as authority signing.
/// A retained uncertain prefix cannot be replaced by another cutoff/randomness.
pub(crate) fn financial_source(s: &Statement) -> Result<Option<Id>> {
    if !s.action.owner_association() {
        return Ok(None);
    }
    Ok(Some(if let Some(selection) = s.reserve_selection {
        selection.source(s.binding)
    } else if let Some(selection) = s.commission_selection {
        selection.source(
            s.binding,
            s.outputs.first().ok_or(WalletError::Artifact)?.1.pool,
        )
    } else {
        s.entitlement
    }))
}
// These private openings identify an exact owner branch, unlike equal public
// metadata belonging to different claims. Context prevents cross-profile reuse.
type PrivateClaim = (Id, Id, Id, String);
type CarryGroup = (Id, Id, Id, Id, u8);
fn private_claim(s: &Statement, claim: &str) -> PrivateClaim {
    (s.binding, s.profile, s.nam_context, claim.to_owned())
}
fn carry_group(s: &Statement, metadata: &cec_nam::dpos::Metadata) -> CarryGroup {
    (
        s.binding,
        s.profile,
        s.nam_context,
        metadata.pool,
        metadata.role as u8,
    )
}
fn check_plan_capacity(plans: usize, future: usize) -> Result<()> {
    if plans
        .checked_add(future)
        .is_none_or(|total| total > MAX_PLANS)
    {
        return Err(WalletError::Limit);
    }
    Ok(())
}
/// Immutable request shape only: retention must not reinterpret an already
/// signed request using a later price or clearance observation.
pub(crate) fn move_request_outputs(s: &Statement) -> Result<Vec<cec_nam::dpos::Metadata>> {
    use cec_nam::dpos::{Class, Units};
    let input = s.inputs.first().ok_or(WalletError::Artifact)?;
    let pending = &s.outputs.last().ok_or(WalletError::Artifact)?.1;
    let destination = s.move_destination.ok_or(WalletError::Artifact)?;
    if input.class != Class::Active
        || input.role != cec_nam::genesis_partition::Role::Delegation
        || destination == input.pool
        || destination == [0; 32]
        || pending.units == Units::ZERO
        || pending.units > input.units
    {
        return Err(WalletError::Artifact);
    }
    let mut expected = if pending.units == input.units {
        vec![input.clone()]
    } else {
        cec_nam::dpos::split_metadata(
            input,
            input
                .units
                .checked_sub(pending.units)
                .map_err(|_| WalletError::Artifact)?,
        )
        .map_err(|_| WalletError::Artifact)?
    };
    let reserved = expected.last_mut().ok_or(WalletError::Artifact)?;
    reserved.class = Class::MoveReserved;
    reserved.reservation = s.nullifiers.first().ok_or(WalletError::Artifact)?.bytes();
    if expected.len() == 2 && expected[0].target_lineage == [0; 32] {
        expected[0].target_lineage = s.nullifiers[0].bytes();
    }
    if expected != s.outputs.iter().map(|(_, m)| m.clone()).collect::<Vec<_>>() {
        return Err(WalletError::Artifact);
    }
    Ok(expected)
}
/// Target and move work beyond the retained plans themselves. Pending selection promises
/// realization + an Active full-exit chain + Exit settlement/redemption. Exact
/// confirmed realization outputs alone may remove an absent branch. An uncertain
/// realization occupies its prepaid slot but cannot reduce either branch's rights.
fn target_capacity(
    plans: &[&PlanData],
    confirmed: &std::collections::BTreeSet<Id>,
) -> Result<(usize, Vec<PrivateClaim>, Vec<CarryGroup>, Vec<PrivateClaim>)> {
    use cec_nam::dpos::{Action, Class};
    let statements = plans
        .iter()
        .map(|p| p.public())
        .collect::<Result<Vec<_>>>()?;
    let mut consumers = std::collections::BTreeMap::new();
    let mut realizations = std::collections::BTreeMap::new();
    for (index, (plan, s)) in plans.iter().zip(&statements).enumerate() {
        if plan.inputs.len() != s.inputs.len() || plan.outputs.len() != s.outputs.len() {
            return Err(WalletError::Artifact);
        }
        for input in &plan.inputs {
            if consumers.insert(private_claim(s, input), index).is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        if matches!(
            s.action,
            Action::RealizeTarget | Action::RealizeMove | Action::RealizeEntry
        ) {
            let input = plan.inputs.first().ok_or(WalletError::Artifact)?;
            if realizations
                .insert(private_claim(s, input), index)
                .is_some()
            {
                return Err(WalletError::Artifact);
            }
        }
    }
    let mut future = 0;
    let mut exits = Vec::new();
    let mut carries = Vec::new();
    let mut active = Vec::new();
    let mut entry_mature = Vec::new();
    for (plan, s) in plans.iter().zip(&statements) {
        if s.action == Action::Deposit {
            let pending = &s.outputs.first().ok_or(WalletError::Artifact)?.1;
            if s.outputs.len() != 1
                || !s.inputs.is_empty()
                || pending.class != Class::PendingEntry
                || s.principal_atoms().map_err(|_| WalletError::Artifact)? == 0
            {
                return Err(WalletError::Artifact);
            }
            let group = carry_group(s, pending);
            let temporary = private_claim(s, plan.outputs.first().ok_or(WalletError::Artifact)?);
            let Some(index) = realizations.get(&temporary) else {
                // Realize, complete the Active branch, refund the unbonded
                // branch, then preserve their possible carry Merge separately.
                future += 6;
                carries.extend([group, group]);
                continue;
            };
            let realization = plans[*index];
            let selected = &statements[*index];
            if selected.action != Action::RealizeEntry {
                return Err(WalletError::Artifact);
            }
            if !confirmed.contains(&realization.id) {
                future += 5;
                carries.extend([group, group]);
                continue;
            }
            for (claim, (_, metadata)) in realization.outputs.iter().zip(&selected.outputs) {
                let key = private_claim(selected, claim);
                match metadata.class {
                    Class::Active => active.push((key, carry_group(selected, metadata))),
                    Class::EntryResidual => {
                        carries.push(carry_group(selected, metadata));
                        let Some(refund_index) = consumers.get(&key) else {
                            future += 1;
                            continue;
                        };
                        let refund = plans[*refund_index];
                        let returned = &statements[*refund_index];
                        let mut expected = metadata.clone();
                        let (atoms, carry) = expected
                            .units
                            .units()
                            .map_err(|_| WalletError::History)?
                            .atoms_and_carry();
                        expected.class = Class::Mature;
                        expected.units = carry.into();
                        expected.exposures.clear();
                        if returned.action != Action::RefundEntry
                            || returned.inputs != vec![metadata.clone()]
                            || returned.outputs.len() != 1
                            || returned.outputs[0].1 != expected
                            || returned.payout_atoms != atoms
                        {
                            return Err(WalletError::Artifact);
                        }
                        entry_mature.push(private_claim(
                            returned,
                            refund.outputs.first().ok_or(WalletError::Artifact)?,
                        ));
                    }
                    _ => return Err(WalletError::Artifact),
                }
            }
            continue;
        }
        if !matches!(s.action, Action::RequestTarget | Action::RequestMove) {
            continue;
        }
        let moving = s.action == Action::RequestMove;
        let temporary = private_claim(s, plan.outputs.last().ok_or(WalletError::Artifact)?);
        // A partial move's unaffected source remainder is an independent Active
        // branch even while the requested lot is waiting for effective exchange.
        if moving && s.outputs.len() == 2 {
            active.push((
                private_claim(s, plan.outputs.first().ok_or(WalletError::Artifact)?),
                carry_group(s, &s.outputs[0].1),
            ));
        }
        let pending_groups = || -> Result<Vec<CarryGroup>> {
            let source = carry_group(s, &s.inputs[0]);
            let mut destination = source;
            if moving {
                destination.3 = s.move_destination.ok_or(WalletError::Artifact)?;
            }
            Ok(vec![source, destination])
        };
        let Some(index) = realizations.get(&temporary) else {
            future += 7;
            carries.extend(pending_groups()?);
            continue;
        };
        let realization = plans[*index];
        if !confirmed.contains(&realization.id) {
            future += 6;
            carries.extend(pending_groups()?);
            continue;
        }
        let statement = &statements[*index];
        for (claim, (_, metadata)) in realization.outputs.iter().zip(&statement.outputs) {
            let key = private_claim(statement, claim);
            let group = carry_group(statement, metadata);
            match metadata.class {
                Class::Active => active.push((key, group)),
                Class::Exit => {
                    exits.push(key);
                    carries.push(group);
                }
                _ => return Err(WalletError::Artifact),
            }
        }
    }
    // Follow only this target's exact private Active descendants. A nested target
    // owns its own seven-slot promise; a full ordinary request trades this Active
    // promise for the existing three-slot exit chain without counting both.
    let mut visited = std::collections::BTreeSet::new();
    while let Some((key, group)) = active.pop() {
        if !visited.insert(key.clone()) {
            return Err(WalletError::Artifact);
        }
        let Some(index) = consumers.get(&key) else {
            future += 4;
            carries.push(group);
            continue;
        };
        let plan = plans[*index];
        let s = &statements[*index];
        if !confirmed.contains(&plan.id) {
            let input = s.inputs.first().ok_or(WalletError::Artifact)?;
            let outputs = s
                .outputs
                .iter()
                .map(|(_, metadata)| metadata.clone())
                .collect::<Vec<_>>();
            let expected = match s.action {
                Action::Split => cec_nam::dpos::split_metadata(input, outputs[0].units)
                    .map_err(|_| WalletError::Artifact)?,
                Action::RequestExit => {
                    let units = outputs.last().ok_or(WalletError::Artifact)?.units;
                    if !input.class.is_shares()
                        || units == cec_nam::dpos::Units::ZERO
                        || units > input.units
                    {
                        return Err(WalletError::Artifact);
                    }
                    let mut expected = if units == input.units {
                        vec![input.clone()]
                    } else {
                        cec_nam::dpos::split_metadata(
                            input,
                            input
                                .units
                                .checked_sub(units)
                                .map_err(|_| WalletError::Artifact)?,
                        )
                        .map_err(|_| WalletError::Artifact)?
                    };
                    let pending = expected.last_mut().ok_or(WalletError::Artifact)?;
                    pending.class = Class::Reserved;
                    pending.reservation = s.nullifiers[0].bytes();
                    expected
                }
                Action::RequestMove => move_request_outputs(s)?,
                Action::RequestTarget => {
                    let mut pending = input.clone();
                    pending.class = Class::TargetReserved;
                    pending.reservation = s.nullifiers[0].bytes();
                    vec![pending]
                }
                // New history and direct exit metadata depend on accepted ledger
                // state. Until confirmation retain the original Active promise.
                Action::AttachSelectedHistory | Action::Exit => {
                    future += 4;
                    carries.push(group);
                    continue;
                }
                _ => return Err(WalletError::Artifact),
            };
            if outputs != expected {
                return Err(WalletError::Artifact);
            }
        }
        match s.action {
            Action::RequestTarget => (),
            Action::RequestMove => (),
            Action::Split | Action::AttachSelectedHistory | Action::RequestExit => {
                for (claim, (_, metadata)) in plan.outputs.iter().zip(&s.outputs) {
                    if metadata.class == Class::Active {
                        active.push((private_claim(s, claim), carry_group(s, metadata)));
                    }
                }
            }
            Action::Exit => {
                let (claim, (_, metadata)) = plan
                    .outputs
                    .iter()
                    .zip(&s.outputs)
                    .next()
                    .ok_or(WalletError::Artifact)?;
                if metadata.class != Class::Exit {
                    return Err(WalletError::Artifact);
                }
                exits.push(private_claim(s, claim));
                carries.push(carry_group(s, metadata));
            }
            _ => return Err(WalletError::Artifact),
        }
    }
    Ok((future, exits, carries, entry_mature))
}
/// Positive captures already promise materialization, a full asset request and
/// three exit continuations. Follow authenticated result metadata and the exact
/// private materialized claim; entitlement labels alone cannot trade that promise.
fn reserve_capacity(
    plans: &[&PlanData],
    results: &std::collections::BTreeMap<Id, ResultData>,
) -> Result<(usize, Vec<CarryGroup>)> {
    use cec_nam::dpos::{Action, Class};
    let statements = plans
        .iter()
        .map(|p| p.public())
        .collect::<Result<Vec<_>>>()?;
    let mut future = 0usize;
    let mut carries = Vec::new();
    for (capture, statement) in plans.iter().zip(&statements) {
        if statement.action != Action::CaptureReserve {
            continue;
        }
        let selection = statement.reserve_selection.ok_or(WalletError::Artifact)?;
        let group = (
            statement.binding,
            statement.profile,
            statement.nam_context,
            selection.pool,
            cec_nam::genesis_partition::Role::SelfBond as u8,
        );
        let Some(result) = results.get(&capture.id) else {
            future += 5;
            carries.push(group);
            continue;
        };
        if result.amount == 0 {
            continue;
        }
        let expected = cec_ledger::staking::ReserveResult {
            identity: result.identity,
            source: result.source,
            statement: result.statement,
            pool: result.pool,
            predecessor: result.predecessor,
            applied_height: result.applied_height,
            applied_seconds: result.applied_seconds,
            applied_nanos: result.applied_nanos,
            block: result.block,
            origin: result.origin,
            origin_height: result.origin_height,
            amount: cec_nam::dpos::Units::new(result.amount).map_err(|_| WalletError::Artifact)?,
            realized_height: None,
        }
        .metadata()
        .map_err(|_| WalletError::Artifact)?;
        let mut matching = plans.iter().zip(&statements).filter(|(_, s)| {
            s.action == Action::RealizeReserve
                && s.entitlement == result.identity
                && s.binding == statement.binding
                && s.profile == statement.profile
                && s.nam_context == statement.nam_context
        });
        let Some((realized, realization)) = matching.next() else {
            future += 5;
            carries.push(group);
            continue;
        };
        if matching.next().is_some()
            || realization.genesis_owner != statement.genesis_owner
            || realization.outputs.len() != 1
            || realization.outputs[0].1 != expected
            || realized.outputs.len() != 1
        {
            return Err(WalletError::Artifact);
        }
        let materialized = private_claim(realization, &realized.outputs[0]);
        let mut requests = plans.iter().zip(&statements).filter(|(p, s)| {
            s.action == Action::RequestReserve
                && p.inputs
                    .first()
                    .is_some_and(|input| private_claim(s, input) == materialized)
        });
        if let Some((request, s)) = requests.next() {
            let mut pending = expected.clone();
            pending.class = Class::ReserveReserved;
            pending.reservation = s.nullifiers.first().ok_or(WalletError::Artifact)?.bytes();
            if requests.next().is_some()
                || s.inputs != vec![expected]
                || s.outputs.len() != 1
                || s.outputs[0].1 != pending
                || request.inputs.len() != 1
                || request.outputs.len() != 1
            {
                return Err(WalletError::Artifact);
            }
            // The shared request loop owns its three continuations and carry.
        } else {
            future += 4;
            carries.push(group);
        }
    }
    Ok((future, carries))
}
impl WalletStore {
    pub(crate) fn dpos_plan(&mut self, id: &Id) -> Result<PlanData> {
        self.optional(&key(PLAN, id))?
            .ok_or(WalletError::UnknownOperation)
    }
    pub(crate) fn dpos_status(&mut self, id: &Id) -> Result<StatusData> {
        self.optional(current_key(STATUS, id)?.as_bytes())?
            .ok_or(WalletError::UnknownOperation)
    }
    pub(crate) fn dpos_candidate(&mut self, id: &Id) -> Result<Option<CandidateData>> {
        self.optional(&key(CANDIDATE, id))
    }
    pub(crate) fn dpos_claim(&mut self, cm: &Id) -> Result<ClaimData> {
        self.optional(&key(CLAIM, cm))?.ok_or(WalletError::Note)
    }
    pub(crate) fn dpos_result(&mut self, identity: &Id) -> Result<ResultData> {
        let result: ResultData = self
            .optional(&key(RESULT, identity))?
            .ok_or(WalletError::History)?;
        if result.identity != *identity {
            return Err(WalletError::Artifact);
        }
        Ok(result)
    }
    pub(crate) fn dpos_results(&mut self) -> Result<Vec<ResultData>> {
        let page =
            self.engine
                .prefix(RESULT, None, MAX_PLANS + 1, indexed_store::MAX_PAGE_BYTES)?;
        if page.next.is_some() || page.rows.len() > MAX_PLANS {
            return Err(WalletError::Limit);
        }
        page.rows.into_iter().map(|(_, raw)| decode(&raw)).collect()
    }
    pub(crate) fn dpos_claim_locked(&mut self, nf: &Id) -> Result<bool> {
        Ok(self
            .engine
            .read(current_key(LOCK, nf)?.as_bytes())?
            .is_some())
    }
    pub(crate) fn dpos_source_locked(&mut self, source: &Id) -> Result<bool> {
        Ok(self
            .engine
            .read(current_key(ADOPT, source)?.as_bytes())?
            .is_some())
    }
    pub(crate) fn dpos_plans(&mut self) -> Result<Vec<PlanData>> {
        let page = self
            .engine
            .prefix(PLAN, None, MAX_PLANS + 1, indexed_store::MAX_PAGE_BYTES)?;
        if page.next.is_some() || page.rows.len() > MAX_PLANS {
            return Err(WalletError::Limit);
        }
        page.rows.into_iter().map(|(_, raw)| decode(&raw)).collect()
    }
    pub(crate) fn dpos_claims(&mut self) -> Result<Vec<ClaimData>> {
        let page = self.engine.prefix(
            CLAIM,
            None,
            MAX_PLANS * 2 + 1,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if page.next.is_some() || page.rows.len() > MAX_PLANS * 2 {
            return Err(WalletError::Limit);
        }
        page.rows.into_iter().map(|(_, raw)| decode(&raw)).collect()
    }
    pub(crate) fn dpos_funding_witnesses(
        &mut self,
        plan: &PlanData,
    ) -> Result<Vec<cec_nam::proof::SpendWitness>> {
        let secret = crate::nam_spending_secret(&*self.seed_copy()?)?;
        let mut total = 0u128;
        let mut witnesses = Vec::new();
        for (nf, path) in plan.funding.iter().zip(&plan.funding_paths) {
            let note = self.nam_note(nf)?.ok_or(WalletError::Note)?;
            let opening = note.opening()?;
            if opening.asset != cec_nam::note::NATIVE || note.position != u64::from(path.position) {
                return Err(WalletError::Note);
            }
            let membership = cec_nam::proof::Membership {
                position: path.position,
                siblings: path
                    .siblings
                    .iter()
                    .map(|s| cec_nam::note::FieldBytes::new(*s).map_err(|_| WalletError::Note))
                    .collect::<Result<Vec<_>>>()?
                    .try_into()
                    .map_err(|_| WalletError::Note)?,
            };
            let witness =
                cec_nam::proof::SpendWitness::new(opening.clone(), secret.field(), membership)
                    .map_err(|_| WalletError::Note)?;
            if witness.nullifier().map_err(|_| WalletError::Note)?.bytes() != *nf
                || witness.root().map_err(|_| WalletError::Note)?.bytes() != plan.native_root
            {
                return Err(WalletError::Note);
            }
            total = total
                .checked_add(u128::from(opening.amount))
                .ok_or(WalletError::Arithmetic)?;
            witnesses.push(witness);
        }
        let change = plan.fee_change_opening()?;
        let owner = cec_nam::note::FieldBytes::from_field(
            cec_nam::note::owner(secret.field()).map_err(|_| WalletError::Note)?,
        );
        if change
            .as_ref()
            .is_some_and(|o| o.owner != owner || o.asset != cec_nam::note::NATIVE)
            || total
                != u128::from(plan.fee)
                    + u128::from(
                        plan.public()?
                            .principal_atoms()
                            .map_err(|_| WalletError::Artifact)?,
                    )
                    + u128::from(change.map(|o| o.amount).unwrap_or(0))
        {
            return Err(WalletError::Note);
        }
        Ok(witnesses)
    }
    pub(crate) fn dpos_reserve(&mut self, plan: &PlanData) -> Result<()> {
        self.ensure_committed()?;
        self.check_native_writable()?;
        if self.dpos_frontier_format()?.is_some() {
            return match self.dpos_frontier_reservation(plan)? {
                Some(batch) => self.commit_dpos_checked(batch),
                None => Ok(()),
            };
        }
        self.dpos_reserve_legacy(plan)
    }
    fn dpos_reserve_legacy(&mut self, plan: &PlanData) -> Result<()> {
        if let Some(retained) = self.optional::<PlanData>(&key(PLAN, &plan.id))? {
            return if retained == *plan {
                Ok(())
            } else {
                Err(WalletError::RecoveryGuarded)
            };
        }
        let plans = self.dpos_plans()?;
        let statement = plan.public()?;
        self.dpos_funding_witnesses(plan)?;
        if plans.len() >= MAX_PLANS {
            return Err(WalletError::Limit);
        }
        // Optional work preserves either role's realization, settlement, redemption
        // and the two-input Merge of the resulting carries,
        // in the same budget as the complete captured-Reserve lifecycle. An uncertain capture
        // may produce a positive result; only confirmed EMPTY removes that obligation.
        // A retained realization already occupies its promised plan slot, even
        // when its outcome is uncertain. Original locks remain unchanged.
        let mut exits = std::collections::BTreeSet::new();
        let mut exit_realizations = std::collections::BTreeMap::new();
        let mut settlements = std::collections::BTreeMap::new();
        let mut redemptions = std::collections::BTreeMap::new();
        let mut merges = Vec::new();
        let mut carry_counts = std::collections::BTreeMap::new();
        let mut captures = Vec::new();
        for p in plans.iter().chain(std::iter::once(plan)) {
            let s = p.public()?;
            match s.action {
                cec_nam::dpos::Action::CaptureReserve => {
                    captures.push((p.id, s));
                }
                cec_nam::dpos::Action::RequestExit | cec_nam::dpos::Action::RequestReserve => {
                    let pending = &s.outputs.last().ok_or(WalletError::Artifact)?.1;
                    *carry_counts
                        .entry((
                            s.binding,
                            s.profile,
                            s.nam_context,
                            pending.pool,
                            pending.role as u8,
                        ))
                        .or_insert(0usize) += 1;
                    exits.insert((
                        s.binding,
                        s.profile,
                        s.nam_context,
                        p.outputs.last().ok_or(WalletError::Artifact)?.clone(),
                    ));
                }
                cec_nam::dpos::Action::RealizeExit => {
                    let input = (
                        s.binding,
                        s.profile,
                        s.nam_context,
                        p.inputs.first().ok_or(WalletError::Artifact)?.clone(),
                    );
                    let output = (
                        s.binding,
                        s.profile,
                        s.nam_context,
                        p.outputs.first().ok_or(WalletError::Artifact)?.clone(),
                    );
                    if exit_realizations.insert(input, output).is_some() {
                        return Err(WalletError::Artifact);
                    }
                }
                cec_nam::dpos::Action::Settle => {
                    let input = (
                        s.binding,
                        s.profile,
                        s.nam_context,
                        p.inputs.first().ok_or(WalletError::Artifact)?.clone(),
                    );
                    let output = (
                        s.binding,
                        s.profile,
                        s.nam_context,
                        p.outputs.first().ok_or(WalletError::Artifact)?.clone(),
                    );
                    if settlements.insert(input, output).is_some() {
                        return Err(WalletError::Artifact);
                    }
                }
                cec_nam::dpos::Action::Redeem => {
                    let input = (
                        s.binding,
                        s.profile,
                        s.nam_context,
                        p.inputs.first().ok_or(WalletError::Artifact)?.clone(),
                    );
                    let output = (
                        s.binding,
                        s.profile,
                        s.nam_context,
                        p.outputs.first().ok_or(WalletError::Artifact)?.clone(),
                    );
                    if redemptions.insert(input, output).is_some() {
                        return Err(WalletError::Artifact);
                    }
                }
                cec_nam::dpos::Action::Merge => {
                    merges.push((p, s));
                }
                _ => (),
            }
        }
        let adding_capture = statement.action == cec_nam::dpos::Action::CaptureReserve;
        if adding_capture && captures.len() > MAX_RESERVE_CAPTURES {
            return Err(WalletError::Limit);
        }
        // Exact private lineage, rather than a caller-supplied reservation tag,
        // discharges each promise. Each retained plan occupies its own slot;
        // realization leaves Settle and Redeem outstanding, settlement leaves Redeem.
        let all_plans = plans
            .iter()
            .chain(std::iter::once(plan))
            .collect::<Vec<_>>();
        let mut confirmed = std::collections::BTreeSet::new();
        for retained in &plans {
            if self.dpos_status(&retained.id)?.confirmed.is_some() {
                confirmed.insert(retained.id);
            }
        }
        let (mut future, target_exits, target_carries, entry_mature) =
            target_capacity(&all_plans, &confirmed)?;
        for group in target_carries {
            *carry_counts.entry(group).or_insert(0usize) += 1;
        }
        let results = self.dpos_results()?;
        let mut captured_results = std::collections::BTreeMap::new();
        for (id, s) in captures {
            if id == plan.id {
                continue;
            }
            let status = self.dpos_status(&id)?;
            let mut matching = results.iter().filter(|r| r.plan == id);
            let result = matching.next();
            let selection = s.reserve_selection.ok_or(WalletError::Artifact)?;
            let statement_id = cec_nam::digest(
                b"CEC/DPoS/reserve-owner-request/v1",
                &[&s.encode().map_err(|_| WalletError::Artifact)?],
            );
            if matching.next().is_some()
                || status.confirmed.is_some() != result.is_some()
                || result.is_some_and(|r| {
                    status.tx != Some(r.transaction)
                        || status.confirmed != Some((r.applied_height, r.index))
                        || r.source != s.entitlement
                        || r.binding != s.binding
                        || r.profile != s.profile
                        || r.nam_context != s.nam_context
                        || r.pool != selection.pool
                        || r.predecessor != selection.predecessor
                        || r.statement != statement_id
                })
            {
                return Err(WalletError::Artifact);
            }
            if let Some(result) = result {
                captured_results.insert(id, result.clone());
            }
        }
        let (reserve_future, reserve_carries) = reserve_capacity(&all_plans, &captured_results)?;
        future += reserve_future;
        for group in reserve_carries {
            *carry_counts.entry(group).or_insert(0usize) += 1;
        }
        let mut mature = entry_mature
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        for exit in target_exits {
            future += match settlements.get(&exit) {
                None => 2,
                Some(resolved) => match redemptions.get(resolved) {
                    None => 1,
                    Some(carry) => {
                        mature.insert(carry.clone());
                        0
                    }
                },
            };
        }
        for exit in exits {
            future += match exit_realizations.get(&exit) {
                None => 3,
                Some(realized) => match settlements.get(realized) {
                    None => 2,
                    Some(resolved) => match redemptions.get(resolved) {
                        None => 1,
                        Some(carry) => {
                            mature.insert(carry.clone());
                            0
                        }
                    },
                },
            };
        }
        // Retained randomized private claims identify BOTH branches exactly.
        // A plan consumes one prepaid slot even while its result is uncertain;
        // its original two locks remain installed by the same encrypted batch.
        let mut consumed_merges = std::collections::BTreeSet::new();
        loop {
            let mut progress = false;
            for (p, s) in &merges {
                if consumed_merges.contains(&p.id) || p.inputs.len() != 2 {
                    continue;
                }
                let inputs = p
                    .inputs
                    .iter()
                    .map(|claim| (s.binding, s.profile, s.nam_context, claim.clone()))
                    .collect::<Vec<_>>();
                if inputs[0] == inputs[1] || inputs.iter().any(|input| !mature.contains(input)) {
                    continue;
                }
                for input in inputs {
                    mature.remove(&input);
                }
                mature.insert((
                    s.binding,
                    s.profile,
                    s.nam_context,
                    p.outputs.first().ok_or(WalletError::Artifact)?.clone(),
                ));
                let first = &s.inputs[0];
                let count = carry_counts
                    .get_mut(&(
                        s.binding,
                        s.profile,
                        s.nam_context,
                        first.pool,
                        first.role as u8,
                    ))
                    .ok_or(WalletError::Artifact)?;
                *count = count.checked_sub(1).ok_or(WalletError::Artifact)?;
                consumed_merges.insert(p.id);
                progress = true;
            }
            if !progress {
                break;
            }
        }
        future += carry_counts
            .values()
            .map(|count| count.saturating_sub(1))
            .sum::<usize>();
        check_plan_capacity(plans.len() + 1, future)?;
        let secret = crate::nam_spending_secret(&*self.seed_copy()?)?;
        let witness = plan.witness(secret)?;
        let statement = &witness.statement;
        for nf in &statement.nullifiers {
            if self.dpos_claim_locked(&nf.bytes())? {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let source = financial_source(statement)?;
        if let Some(source) = source
            && self
                .engine
                .read(current_key(ADOPT, &source)?.as_bytes())?
                .is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        for nf in &plan.funding {
            if self.lock_data(nf)?.is_some() || self.nam_note(nf)?.is_none() {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let mut batch = self.batch();
        for nf in &plan.funding {
            batch.current(lock_key(nf)?, &LockData { original: plan.id })?;
        }
        batch.retained(key(PLAN, &plan.id), plan)?;
        batch.current(
            current_key(STATUS, &plan.id)?,
            &StatusData {
                proof_started: false,
                tx: None,
                confirmed: None,
            },
        )?;
        for nf in &statement.nullifiers {
            batch.current(current_key(LOCK, &nf.bytes())?, &plan.id)?;
        }
        if let Some(source) = source {
            batch.current(current_key(ADOPT, &source)?, &plan.id)?;
        }
        self.commit_dpos_checked(batch)
    }
    pub(crate) fn check_new_dpos_reservation(&mut self, plan: &PlanData) -> Result<()> {
        self.ensure_committed()?;
        self.check_native_writable()?;
        if self.dpos_frontier_reservation(plan)?.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    pub(crate) fn reserve_new_dpos_action(
        &mut self,
        plan: &PlanData,
        association: Option<OwnerStakeAssociation>,
        guard: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.ensure_committed()?;
        self.check_native_writable()?;
        let mut batch = self
            .dpos_frontier_reservation(plan)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if let Some(association) = association {
            let group = self
                .staking_group_record(association.group)?
                .ok_or(WalletError::RecoveryGuarded)?;
            Self::check_staking_group_child(&group, association.index, plan)?;
            let key = association.key();
            if self.engine.read(&key)?.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            batch.retained(
                key,
                &StakeGroupOriginal {
                    association,
                    plan: plan.id,
                },
            )?;
        }
        guard()?;
        self.commit_dpos_checked(batch)
    }
    pub(crate) fn retain_staking_group(
        &mut self,
        group: Id,
        manifest: &[u8],
        children: Vec<OwnerStakeGroupChild>,
        fee: u64,
        admission: crate::WalletAdmissionPolicy,
        guard: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.ensure_committed()?;
        self.check_native_writable()?;
        StakeGroupRecord::check_terms(group, manifest.len(), &children, admission)?;
        let key = key(STAKE_GROUP, &group);
        if self.engine.read(&key)?.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut batch = self.batch();
        batch.retained(
            key,
            &StakeGroupRecord {
                group,
                manifest: cec_api::encode(manifest),
                children,
                fee,
                admission,
            },
        )?;
        guard()?;
        self.commit_dpos_checked(batch)
    }
    fn staking_group_record(&mut self, group: Id) -> Result<Option<StakeGroupRecord>> {
        self.ensure_committed()?;
        let record: Option<StakeGroupRecord> = self.optional(&key(STAKE_GROUP, &group))?;
        if record.as_ref().is_some_and(|record| record.group != group) {
            return Err(WalletError::Artifact);
        }
        Ok(record)
    }
    pub(crate) fn read_staking_group(&mut self, group: Id) -> Result<Option<OwnerStakeGroupRead>> {
        self.staking_group_record(group)?
            .map(|record| {
                Ok(OwnerStakeGroupRead {
                    manifest: record.checked_manifest(group)?,
                    children: record.children,
                    fee: record.fee,
                    admission: record.admission,
                })
            })
            .transpose()
    }

    /// Enumerate only the existing typed staking-group records. The caller
    /// must subsequently join each manifest to the selected account and links.
    pub(crate) fn staking_group_ids(&mut self, limit: usize) -> Result<Vec<Id>> {
        self.ensure_committed()?;
        let mut ids = Vec::new();
        let mut cursor = None;
        loop {
            let page = self.engine.prefix(
                STAKE_GROUP,
                cursor.as_ref(),
                MAX_PLANS,
                indexed_store::MAX_PAGE_BYTES,
            )?;
            if page.rows.is_empty() && page.next.is_some() {
                return Err(WalletError::History);
            }
            for (key, _) in page.rows {
                if ids.len() >= limit {
                    return Err(WalletError::Limit);
                }
                let id = key
                    .strip_prefix(STAKE_GROUP)
                    .ok_or(WalletError::Artifact)?
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?;
                ids.push(id);
            }
            cursor = page.next;
            if cursor.is_none() {
                return Ok(ids);
            }
        }
    }
    pub(crate) fn read_staking_group_child(
        &mut self,
        association: OwnerStakeAssociation,
    ) -> Result<Option<Id>> {
        let group = self
            .staking_group_record(association.group)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if association.index >= group.children.len() {
            return Err(WalletError::RecoveryGuarded);
        }
        let record: Option<StakeGroupOriginal> = self.optional(&association.key())?;
        let Some(record) = record else {
            return Ok(None);
        };
        if record.association != association {
            return Err(WalletError::RecoveryGuarded);
        }
        let plan = self.dpos_plan(&record.plan)?;
        Self::check_staking_group_child(&group, association.index, &plan)?;
        Ok(Some(record.plan))
    }
    fn check_staking_group_child(
        group: &StakeGroupRecord,
        index: usize,
        plan: &PlanData,
    ) -> Result<()> {
        let child = group
            .children
            .get(index)
            .ok_or(WalletError::RecoveryGuarded)?;
        let statement = plan.public()?;
        let [metadata] = statement.inputs.as_slice() else {
            return Err(WalletError::RecoveryGuarded);
        };
        let [(_, output)] = statement.outputs.as_slice() else {
            return Err(WalletError::RecoveryGuarded);
        };
        let [input] = plan.inputs.as_slice() else {
            return Err(WalletError::RecoveryGuarded);
        };
        let input = Claim::decode(&decode_bytes(input, cec_nam::dpos::MAX_CLAIM_BYTES)?)
            .map_err(|_| WalletError::Artifact)?;
        let claim = input
            .commitment(statement.binding, statement.profile)
            .map_err(|_| WalletError::Artifact)?;
        if statement.action != cec_nam::dpos::Action::RequestExit
            || metadata.role != cec_nam::genesis_partition::Role::Delegation
            || metadata.class != cec_nam::dpos::Class::Active
            || output.class != cec_nam::dpos::Class::Reserved
            || metadata.pool != child.pool
            || metadata.units.get() != child.units
            || output.units != metadata.units
            || claim.bytes() != child.claim
            || plan.fee != group.fee
            || plan.admission != group.admission
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    /// Once a worker may have produced authorization bytes, absence of its
    /// reply is not permission to produce a different randomized proof.
    pub(crate) fn dpos_begin_proof(&mut self, plan: Id) -> Result<()> {
        self.ensure_committed()?;
        self.check_native_writable()?;
        self.dpos_plan(&plan)?;
        let status = self.dpos_status(&plan)?;
        if status.proof_started || status.tx.is_some() || status.confirmed.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut batch = self.batch();
        batch.current(
            current_key(STATUS, &plan)?,
            &StatusData {
                proof_started: true,
                tx: None,
                confirmed: None,
            },
        )?;
        self.commit_dpos_checked(batch)
    }
    /// Every archived operation barrier must belong to an inventoried original.
    /// An orphan cannot disappear behind a missing plan during B04 restoration.
    pub(crate) fn audit_dpos_submission_keys(
        &mut self,
        ids: &std::collections::BTreeSet<Id>,
    ) -> Result<()> {
        if ids.len() > MAX_PLANS * 3 {
            return Err(WalletError::Limit);
        }
        let mut expected = ids
            .iter()
            .map(|id| current_key(b"b06-submit/", id).map(|key| key.as_bytes().to_vec()))
            .collect::<Result<std::collections::BTreeSet<_>>>()?;
        let prefix = CurrentIndexKey::new(b"b06-submit/")?;
        let mut cursor = None;
        loop {
            let page = self.engine.prefix(
                prefix.as_bytes(),
                cursor.as_ref(),
                32,
                indexed_store::MAX_PAGE_BYTES,
            )?;
            for (key, _) in page.rows {
                if !expected.remove(&key) {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        if !expected.is_empty() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    pub(crate) fn dpos_retain_candidate(
        &mut self,
        plan: &PlanData,
        candidate: &cec_nam::operation::Candidate,
    ) -> Result<()> {
        self.dpos_retain_candidate_inner(plan, candidate, None)
    }
    /// The fresh B06/B04 candidate and authenticated never-submitted marker select
    /// together. Reobserving an old candidate cannot manufacture this marker.
    pub(crate) fn dpos_retain_candidate_b06(
        &mut self,
        plan: &PlanData,
        candidate: &cec_nam::operation::Candidate,
        marker_id: Id,
        marker: &[u8],
    ) -> Result<()> {
        self.dpos_retain_candidate_inner(plan, candidate, Some((marker_id, marker)))
    }
    fn dpos_retain_candidate_inner(
        &mut self,
        plan: &PlanData,
        candidate: &cec_nam::operation::Candidate,
        marker: Option<(Id, &[u8])>,
    ) -> Result<()> {
        let retained = self.dpos_plan(&plan.id)?;
        plan.check_candidate(candidate)?;
        let statement = retained.public()?;
        if retained != *plan
            || !matches!(&candidate.body.kind,cec_nam::operation::Kind::DposClaim{statement:bytes} if *bytes==statement.encode().map_err(|_|WalletError::Artifact)?)
            || candidate.body.root.bytes() != plan.native_root
        {
            return Err(WalletError::Artifact);
        }
        let bytes = candidate.encode().map_err(|_| WalletError::Artifact)?;
        let tx = candidate.identity().map_err(|_| WalletError::Artifact)?;
        if let Some(old) = self.dpos_candidate(&plan.id)? {
            if self.dpos_owner_frontier_enabled()?
                && self
                    .dpos_transaction_plan(tx)?
                    .is_none_or(|indexed| indexed.id != plan.id)
            {
                return Err(WalletError::RecoveryGuarded);
            }
            if let Some((id, bytes)) = marker {
                if self
                    .b06_submission_record(id)?
                    .as_ref()
                    .map(|raw| raw.as_slice())
                    != Some(bytes)
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            return if old
                == (CandidateData {
                    id: tx,
                    bytes: cec_api::encode(&bytes),
                }) {
                Ok(())
            } else {
                Err(WalletError::RecoveryGuarded)
            };
        }
        let mut batch = self.batch();
        batch.retained(
            key(CANDIDATE, &plan.id),
            &CandidateData {
                id: tx,
                bytes: cec_api::encode(&bytes),
            },
        )?;
        self.dpos_retain_transaction_index(&mut batch, plan.id, tx)?;
        batch.current(
            current_key(STATUS, &plan.id)?,
            &StatusData {
                proof_started: true,
                tx: Some(tx),
                confirmed: None,
            },
        )?;
        if let Some((id, bytes)) = marker {
            if bytes.len() > 64 * 1024 || self.b06_submission_record(id)?.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            batch.current(current_key(b"b06-submit/", &id)?, &cec_api::encode(bytes))?;
        }
        self.commit_dpos_checked(batch)
    }
    pub(crate) fn dpos_confirm_rows(
        &mut self,
        plan: &PlanData,
        tx: Id,
        inclusion: (u64, u32),
        note: Option<(&NamNoteData, &pndr_import::ImportAssociation)>,
        result: Option<&ResultData>,
    ) -> Result<()> {
        self.dpos_confirm_funded_rows(plan, tx, inclusion, note, None, result)
    }
    pub(crate) fn dpos_confirm_funded_rows(
        &mut self,
        plan: &PlanData,
        tx: Id,
        inclusion: (u64, u32),
        note: Option<(&NamNoteData, &pndr_import::ImportAssociation)>,
        fee_note: Option<(&NamNoteData, &pndr_import::ImportAssociation)>,
        result: Option<&ResultData>,
    ) -> Result<()> {
        self.dpos_confirm_funded_rows_inner(plan, tx, inclusion, note, fee_note, result, false)
    }
    /// Revalidate all durable private effects without permitting a write branch.
    pub(crate) fn dpos_check_confirmed_funded_rows(
        &mut self,
        plan: &PlanData,
        tx: Id,
        inclusion: (u64, u32),
        note: Option<(&NamNoteData, &pndr_import::ImportAssociation)>,
        fee_note: Option<(&NamNoteData, &pndr_import::ImportAssociation)>,
        result: Option<&ResultData>,
    ) -> Result<()> {
        self.dpos_confirm_funded_rows_inner(plan, tx, inclusion, note, fee_note, result, true)
    }
    fn dpos_confirm_funded_rows_inner(
        &mut self,
        plan: &PlanData,
        tx: Id,
        inclusion: (u64, u32),
        note: Option<(&NamNoteData, &pndr_import::ImportAssociation)>,
        fee_note: Option<(&NamNoteData, &pndr_import::ImportAssociation)>,
        result: Option<&ResultData>,
        completed_only: bool,
    ) -> Result<()> {
        if self.dpos_plan(&plan.id)? != *plan {
            return Err(WalletError::RecoveryGuarded);
        }
        let status = self.dpos_status(&plan.id)?;
        if status.tx != Some(tx) {
            return Err(WalletError::RecoveryGuarded);
        }
        // Reconstruct the exact private witness even for an idempotent retry:
        // the old status alone cannot establish retained payout/carry ownership.
        let secret = crate::nam_spending_secret(&*self.seed_copy()?)?;
        let witness = plan.witness(secret)?;
        let statement = &witness.statement;
        if (statement.action == cec_nam::dpos::Action::CaptureReserve) != result.is_some()
            || result.is_some_and(|r| {
                r.plan != plan.id || r.transaction != tx || (r.applied_height, r.index) != inclusion
            })
        {
            return Err(WalletError::History);
        }
        match (witness.payout_opening(), note) {
            (Some(opening), Some((note, association))) => {
                let nf = opening
                    .nullifier(secret.field())
                    .map_err(|_| WalletError::Note)?
                    .bytes();
                let metadata = self.metadata()?;
                if note.origin != tx
                    || note.output_index != 0
                    || !note.internal
                    || note.nullifier != nf
                    || note.opening()? != *opening
                    || association.network != metadata.network
                    || association.genesis
                        != metadata
                            .binding
                            .as_ref()
                            .ok_or(WalletError::Network)?
                            .genesis
                    || association.profile != metadata.profile
                    || association.tid != tx
                    || association.output_index != 0
                    || association.commitment != note.commitment
                    || association.nullifier != nf
                    || association.position != note.position
                    || association.accepted_height != inclusion.0
                {
                    return Err(WalletError::Note);
                }
            }
            (None, None) => (),
            _ => return Err(WalletError::Note),
        }
        let expected_change = plan.fee_change_opening()?;
        match (expected_change.as_ref(), fee_note) {
            (Some(opening), Some((change, association))) => {
                let index = u16::from(witness.payout_opening().is_some());
                let metadata = self.metadata()?;
                if change.origin != tx
                    || change.output_index != index
                    || !change.internal
                    || change.opening()? != *opening
                    || change.nullifier
                        != opening
                            .nullifier(secret.field())
                            .map_err(|_| WalletError::Note)?
                            .bytes()
                    || association.tid != tx
                    || association.output_index != index
                    || association.nullifier != change.nullifier
                    || association.commitment != change.commitment
                    || association.position != change.position
                    || association.accepted_height != inclusion.0
                    || association.network != metadata.network
                    || association.profile != metadata.profile
                    || Some(association.genesis) != metadata.binding.as_ref().map(|b| b.genesis)
                {
                    return Err(WalletError::Note);
                }
            }
            (None, None) => (),
            _ => return Err(WalletError::Note),
        }
        if let Some(old) = status.confirmed {
            if old != inclusion {
                return Err(WalletError::History);
            }
            if let Some(result) = result
                && self.dpos_result(&result.identity)? != *result
            {
                return Err(WalletError::History);
            }
            for ((cm, _), claim) in statement.outputs.iter().zip(&plan.outputs) {
                let row = self.dpos_claim(&cm.bytes())?;
                if row.binding != statement.binding
                    || row.profile != statement.profile
                    || row.claim != *claim
                    || row.plan != plan.id
                {
                    return Err(WalletError::History);
                }
            }
            if let Some((note, association)) = note
                && (self.nam_note(&note.nullifier)?.as_ref() != Some(note)
                    || self.pndr_association(&note.nullifier)?.as_ref() != Some(association))
            {
                return Err(WalletError::Note);
            }
            if let Some((change, association)) = fee_note {
                if self.nam_note(&change.nullifier)?.as_ref() != Some(change)
                    || self.pndr_association(&change.nullifier)?.as_ref() != Some(association)
                {
                    return Err(WalletError::Note);
                }
            }
            for nf in &plan.funding {
                if self.lock_data(nf)?.is_some() {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            return Ok(());
        }
        if completed_only {
            return Err(WalletError::RecoveryGuarded);
        }
        for nf in &plan.funding {
            if self.lock_data(nf)?.is_none_or(|l| l.original != plan.id) {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let mut batch = self.batch();
        for nf in &plan.funding {
            batch.removed.push(lock_key(nf)?);
        }
        if let Some((change, association)) = fee_note {
            self.nam_append_owned_note(&mut batch, change, association)?;
        }
        if let Some(result) = result {
            batch.retained(key(RESULT, &result.identity), result)?;
        }
        for ((cm, _), claim) in statement.outputs.iter().zip(&plan.outputs) {
            batch.retained(
                key(CLAIM, &cm.bytes()),
                &ClaimData {
                    binding: statement.binding,
                    profile: statement.profile,
                    claim: claim.clone(),
                    plan: plan.id,
                },
            )?;
        }
        if let Some((note, association)) = note {
            self.nam_append_owned_note(&mut batch, note, association)?;
        }
        batch.current(
            current_key(STATUS, &plan.id)?,
            &StatusData {
                proof_started: true,
                tx: Some(tx),
                confirmed: Some(inclusion),
            },
        )?;
        self.dpos_frontier_confirm(&mut batch, plan, result)?;
        self.commit_dpos_checked(batch)
    }
    pub(crate) fn audit_dpos_owner(&mut self) -> Result<()> {
        if self.dpos_frontier_format()?.is_some() {
            return self.audit_dpos_frontier();
        }
        let secret = crate::nam_spending_secret(&*self.seed_copy()?)?;
        let plans = self.dpos_plans()?;
        let mut inventory: std::collections::BTreeMap<
            Vec<u8>,
            std::collections::BTreeSet<Vec<u8>>,
        > = [PLAN, CLAIM, CANDIDATE, RESULT]
            .into_iter()
            .map(|prefix| (prefix.to_vec(), Default::default()))
            .collect();
        for prefix in [STATUS, LOCK, ADOPT] {
            inventory.insert(
                CurrentIndexKey::new(prefix)?.as_bytes().to_vec(),
                Default::default(),
            );
        }
        let mut expect = |prefix: &[u8], id: &Id, current: bool| -> Result<()> {
            let (prefix, row) = if current {
                (
                    CurrentIndexKey::new(prefix)?.as_bytes().to_vec(),
                    current_key(prefix, id)?.as_bytes().to_vec(),
                )
            } else {
                (prefix.to_vec(), key(prefix, id))
            };
            if !inventory
                .get_mut(&prefix)
                .ok_or(WalletError::Artifact)?
                .insert(row)
            {
                return Err(WalletError::Artifact);
            }
            Ok(())
        };
        for plan in plans {
            expect(PLAN, &plan.id, false)?;
            expect(STATUS, &plan.id, true)?;
            let witness = plan.witness(secret)?;
            self.dpos_funding_witnesses(&plan)?;
            let s = &witness.statement;
            let status = self.dpos_status(&plan.id)?;
            for nf in &plan.funding {
                match (status.confirmed, self.lock_data(nf)?) {
                    (None, Some(lock)) if lock.original == plan.id => (),
                    (Some(_), None) => (),
                    _ => return Err(WalletError::RecoveryGuarded),
                }
            }
            for nf in &s.nullifiers {
                expect(LOCK, &nf.bytes(), true)?;
                let lock: Id = self
                    .optional(current_key(LOCK, &nf.bytes())?.as_bytes())?
                    .ok_or(WalletError::Artifact)?;
                if lock != plan.id {
                    return Err(WalletError::Artifact);
                }
            }
            if let Some(source) = financial_source(s)? {
                expect(ADOPT, &source, true)?;
                let owner: Id = self
                    .optional(current_key(ADOPT, &source)?.as_bytes())?
                    .ok_or(WalletError::Artifact)?;
                if owner != plan.id {
                    return Err(WalletError::Artifact);
                }
            }
            if let Some(candidate) = self.dpos_candidate(&plan.id)? {
                expect(CANDIDATE, &plan.id, false)?;
                let c = cec_nam::operation::Candidate::decode(&decode_bytes(
                    &candidate.bytes,
                    cec_nam::operation::MAX_CANDIDATE,
                )?)
                .map_err(|_| WalletError::Artifact)?;
                plan.check_candidate(&c)?;
                if candidate.id != c.identity().map_err(|_| WalletError::Artifact)?
                    || !status.proof_started
                    || status.tx != Some(candidate.id)
                    || !matches!(&c.body.kind,cec_nam::operation::Kind::DposClaim{statement} if *statement==s.encode().map_err(|_|WalletError::Artifact)?)
                {
                    return Err(WalletError::Artifact);
                }
            } else if status.tx.is_some() || status.confirmed.is_some() {
                return Err(WalletError::Artifact);
            }
            if status.confirmed.is_some() {
                if s.action == cec_nam::dpos::Action::CaptureReserve {
                    let rows = self.dpos_results()?;
                    if rows.iter().filter(|r| r.plan == plan.id).count() != 1 {
                        return Err(WalletError::Artifact);
                    }
                }
                if let Some(opening) = witness.payout_opening() {
                    let nf = opening
                        .nullifier(secret.field())
                        .map_err(|_| WalletError::Note)?
                        .bytes();
                    let note = self.nam_note(&nf)?.ok_or(WalletError::Note)?;
                    let association = self.pndr_association(&nf)?.ok_or(WalletError::Note)?;
                    if Some(note.origin) != status.tx
                        || note.output_index != 0
                        || note.commitment
                            != opening.commitment().map_err(|_| WalletError::Note)?.bytes()
                        || note
                            .opening()?
                            .encode()
                            .map_err(|_| WalletError::Note)?
                            .as_slice()
                            != opening.encode().map_err(|_| WalletError::Note)?.as_slice()
                        || association.tid != note.origin
                        || association.commitment != note.commitment
                        || association.nullifier != nf
                        || association.position != note.position
                    {
                        return Err(WalletError::Note);
                    }
                }
                if let Some(change) = plan.fee_change_opening()? {
                    let nf = change
                        .nullifier(secret.field())
                        .map_err(|_| WalletError::Note)?
                        .bytes();
                    let row = self.nam_note(&nf)?.ok_or(WalletError::Note)?;
                    let association = self.pndr_association(&nf)?.ok_or(WalletError::Note)?;
                    let index = u16::from(witness.payout_opening().is_some());
                    if Some(row.origin) != status.tx
                        || row.output_index != index
                        || row.opening()? != change
                        || association.tid != row.origin
                        || association.output_index != index
                        || association.commitment != row.commitment
                        || association.nullifier != nf
                        || association.position != row.position
                        || Some(association.accepted_height) != status.confirmed.map(|at| at.0)
                    {
                        return Err(WalletError::Note);
                    }
                }
                for (cm, _) in &s.outputs {
                    expect(CLAIM, &cm.bytes(), false)?;
                    let row = self.dpos_claim(&cm.bytes())?;
                    if row.plan != plan.id
                        || row
                            .opening()?
                            .commitment(row.binding, row.profile)
                            .map_err(|_| WalletError::Artifact)?
                            != *cm
                    {
                        return Err(WalletError::Artifact);
                    }
                }
            }
        }
        for row in self.dpos_results()? {
            expect(RESULT, &row.identity, false)?;
            let plan = self.dpos_plan(&row.plan)?;
            let s = plan.public()?;
            let status = self.dpos_status(&row.plan)?;
            let selection = s.reserve_selection.ok_or(WalletError::Artifact)?;
            if s.action != cec_nam::dpos::Action::CaptureReserve
                || status.tx != Some(row.transaction)
                || status.confirmed != Some((row.applied_height, row.index))
                || row.binding != s.binding
                || row.profile != s.profile
                || row.nam_context != s.nam_context
                || row.source != s.entitlement
                || row.pool != selection.pool
                || row.predecessor != selection.predecessor
                || row.statement
                    != cec_nam::digest(
                        b"CEC/DPoS/reserve-owner-request/v1",
                        &[&s.encode().map_err(|_| WalletError::Artifact)?],
                    )
                || row.identity == [0; 32]
                || row.origin == [0; 32]
                || row.block == [0; 32]
                || row.origin_height > row.applied_height
                || row.applied_nanos >= 1_000_000_000
                || self.dpos_result(&row.identity)? != row
            {
                return Err(WalletError::Artifact);
            }
        }
        for row in self.dpos_claims()? {
            let claim = row.opening()?;
            let plan = self.dpos_plan(&row.plan)?;
            let s = plan.public()?;
            if self.dpos_status(&row.plan)?.confirmed.is_none()
                || row.binding != s.binding
                || row.profile != s.profile
                || !s.outputs.iter().any(|(cm, m)| {
                    claim.commitment(row.binding, row.profile).ok() == Some(*cm)
                        && claim.metadata == *m
                })
            {
                return Err(WalletError::Artifact);
            }
        }
        drop(expect);
        // Enumerate owning namespaces as well as following references: an orphan
        // candidate/status/claim/source cannot disappear behind a missing plan.
        let known_keys = inventory
            .values()
            .flat_map(|keys| keys.iter().cloned())
            .collect::<std::collections::BTreeSet<_>>();
        for (prefix, expected) in inventory {
            let page = self.engine.prefix(
                &prefix,
                None,
                MAX_PLANS * 2 + 1,
                indexed_store::MAX_PAGE_BYTES,
            )?;
            if page.next.is_some()
                || page
                    .rows
                    .into_iter()
                    .map(|(key, _)| key)
                    .collect::<std::collections::BTreeSet<_>>()
                    != expected
            {
                return Err(WalletError::Artifact);
            }
        }
        // Reject unknown DPoS namespaces too, rather than silently ignoring
        // unsupported inventory. Page within existing limits; fail on the first
        // unknown key, so traversal is bounded by the expected closure plus one.
        let current_prefix = CurrentIndexKey::new(b"dpos-")?;
        for prefix in [b"p/dpos-".as_slice(), current_prefix.as_bytes()] {
            let mut cursor = None;
            let mut seen = 0usize;
            loop {
                let page = self.engine.prefix(
                    prefix,
                    cursor.as_ref(),
                    32,
                    indexed_store::MAX_PAGE_BYTES,
                )?;
                for (key, _) in page.rows {
                    seen = seen.checked_add(1).ok_or(WalletError::Limit)?;
                    if seen > known_keys.len() || !known_keys.contains(&key) {
                        return Err(WalletError::Artifact);
                    }
                }
                cursor = page.next;
                if cursor.is_none() {
                    break;
                }
            }
        }
        Ok(())
    }
}

impl Drop for PlanData {
    fn drop(&mut self) {
        self.owner_command.zeroize();
        self.inputs.zeroize();
        self.outputs.zeroize();
        self.payout.zeroize();
        self.fee_change.zeroize();
        self.funding.zeroize();
        for path in &mut self.funding_paths {
            path.siblings.zeroize();
            path.position.zeroize();
        }
        for path in &mut self.paths {
            path.siblings.zeroize();
            path.position.zeroize();
        }
    }
}
impl Drop for ClaimData {
    fn drop(&mut self) {
        self.claim.zeroize();
    }
}

#[cfg(test)]
mod target_capacity_tests {
    use super::*;
    use cec_nam::{
        dpos::{Action, Artifacts, Class, Metadata, Q, Units},
        genesis_partition::Role,
        note::FieldBytes,
        proof::NoteTree,
    };

    fn metadata(class: Class, units: u64) -> Metadata {
        Metadata {
            pool: [1; 32],
            role: Role::Delegation,
            class,
            units: Units::new(units).unwrap().into(),
            effective_height: 1,
            maturity_seconds: if class == Class::Exit { 9 } else { 0 },
            reservation: if matches!(class, Class::Reserved | Class::TargetReserved) {
                [6; 32]
            } else {
                [0; 32]
            },
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![],
        }
    }
    fn native_root() -> FieldBytes {
        let mut bytes = [0; 32];
        bytes[0] = 9;
        FieldBytes::new(bytes).unwrap()
    }
    fn request(input: Option<Claim>, seed: u8) -> Witness {
        let secret = crate::nam_spending_secret(&[seed; 32]).unwrap();
        let input = input.unwrap_or_else(|| {
            Claim::new(secret.field(), [4; 32], metadata(Class::Active, 6 * Q)).unwrap()
        });
        let tree =
            NoteTree::new(&[input.commitment([3; 32], Artifacts::profile()).unwrap()]).unwrap();
        let mut temporary = input.metadata.clone();
        temporary.class = Class::TargetReserved;
        temporary.reservation = input
            .nullifier([3; 32], Artifacts::profile(), secret.field())
            .unwrap()
            .bytes();
        Witness::target_request(
            [3; 32],
            [8; 32],
            tree.root(),
            &[input],
            vec![tree.membership(0).unwrap()],
            secret.field(),
            temporary,
            2,
            [9; 32],
            native_root(),
        )
        .unwrap()
    }
    fn continuation(input: Claim, outputs: Vec<Metadata>, action: Action) -> Witness {
        let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
        let tree =
            NoteTree::new(&[input.commitment([3; 32], Artifacts::profile()).unwrap()]).unwrap();
        Witness::continuation(
            [3; 32],
            [8; 32],
            tree.root(),
            &[input],
            vec![tree.membership(0).unwrap()],
            secret.field(),
            outputs,
            action,
            None,
            [9; 32],
            native_root(),
        )
        .unwrap()
    }
    pub(super) fn plan(w: &Witness) -> PlanData {
        PlanData::from_witness(w, native_root().bytes()).unwrap()
    }
    fn realization(request: &Witness, no_excess: bool) -> Witness {
        let mut active = metadata(
            Class::Active,
            if no_excess {
                request.output_claims()[0]
                    .metadata
                    .units
                    .units()
                    .unwrap()
                    .get()
            } else {
                4 * Q
            },
        );
        active.target_lineage = [5; 32];
        let mut outputs = vec![active];
        if !no_excess {
            outputs.push(metadata(Class::Exit, 2 * Q));
        }
        continuation(
            request.output_claims()[0].clone(),
            outputs,
            Action::RealizeTarget,
        )
    }

    fn capacity(
        plans: &[&PlanData],
        confirmed: &[&PlanData],
    ) -> (usize, Vec<PrivateClaim>, Vec<CarryGroup>) {
        let (future, exits, carries, _) =
            target_capacity(plans, &confirmed.iter().map(|p| p.id).collect()).unwrap();
        (future, exits, carries)
    }
    fn exit(input: Claim, units: u64) -> Witness {
        let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
        let units = Units::new(units).unwrap();
        let mut outputs = if units == input.metadata.units {
            vec![input.metadata.clone()]
        } else {
            cec_nam::dpos::split_metadata(
                &input.metadata,
                input.metadata.units.checked_sub(units).unwrap(),
            )
            .unwrap()
        };
        let pending = outputs.last_mut().unwrap();
        pending.class = Class::Reserved;
        pending.reservation = input
            .nullifier([3; 32], Artifacts::profile(), secret.field())
            .unwrap()
            .bytes();
        continuation(input, outputs, Action::RequestExit)
    }
    // Authenticated-result seam DATA with real randomized private openings.
    // The joined funded trace owns the monetary and finalized-result evidence.
    fn reserve_fixture(predecessor: u64, amount: u64) -> (PlanData, ResultData, Witness) {
        use cec_nam::dpos::ReserveSelection;
        let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
        let capture = plan(
            &Witness::reserve_capture(
                [3; 32],
                [8; 32],
                ReserveSelection {
                    pool: [1; 32],
                    predecessor,
                },
                secret.field(),
                [9; 32],
                native_root(),
            )
            .unwrap(),
        );
        let statement = capture.public().unwrap();
        let result = cec_ledger::staking::ReserveResult {
            identity: [40 + predecessor as u8; 32],
            source: statement.entitlement,
            statement: cec_nam::digest(
                b"CEC/DPoS/reserve-owner-request/v1",
                &[&statement.encode().unwrap()],
            ),
            pool: [1; 32],
            predecessor,
            applied_height: predecessor + 2,
            applied_seconds: 10 + predecessor,
            applied_nanos: 0,
            block: [12; 32],
            origin: [13; 32],
            origin_height: 1,
            amount: Units::new(amount).unwrap(),
            realized_height: None,
        };
        let row =
            ResultData::authenticated(&capture, [14; 32], (result.applied_height, 0), &result)
                .unwrap();
        let realized = Witness::reserve_realization(
            [3; 32],
            [8; 32],
            result.identity,
            secret.field(),
            result.metadata().unwrap(),
            [9; 32],
            native_root(),
        )
        .unwrap();
        (capture, row, realized)
    }
    fn reserve_request(input: Claim) -> Witness {
        let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
        let mut pending = input.metadata.clone();
        pending.class = Class::ReserveReserved;
        pending.reservation = input
            .nullifier([3; 32], Artifacts::profile(), secret.field())
            .unwrap()
            .bytes();
        continuation(input, vec![pending], Action::RequestReserve)
    }
    #[test]
    fn s06_p7_wallet_unknown_empty_positive_and_exact_private_completion_capacity() {
        let (capture, row, realized) = reserve_fixture(0, Q + 17);
        let realization = plan(&realized);
        let request = plan(&reserve_request(realized.output_claims()[0].clone()));
        let no_results = std::collections::BTreeMap::new();
        let results = std::collections::BTreeMap::from([(capture.id, row.clone())]);
        assert_eq!(reserve_capacity(&[&capture], &no_results).unwrap().0, 5);
        assert_eq!(
            reserve_capacity(&[&capture, &realization], &no_results)
                .unwrap()
                .0,
            5
        );
        assert_eq!(reserve_capacity(&[&capture], &results).unwrap().0, 5);
        let (future, carries) = reserve_capacity(&[&capture, &realization], &results).unwrap();
        assert_eq!((future, carries.len()), (4, 1));
        // Each exact retained operation occupies one prepaid slot; an uncertain
        // proposal cannot remove the future exit, payout or carry obligation.
        assert!(check_plan_capacity(27, 5).is_ok());
        assert!(check_plan_capacity(28, future).is_ok());
        assert!(check_plan_capacity(29, future).is_err());
        let (future, carries) =
            reserve_capacity(&[&capture, &realization, &request], &results).unwrap();
        assert_eq!((future, carries.len()), (0, 0)); // shared request loop owns 3 + carry
        assert!(check_plan_capacity(29, future + 3).is_ok());
        let mut empty = row.clone();
        empty.amount = 0;
        let empty = std::collections::BTreeMap::from([(capture.id, empty)]);
        assert_eq!(reserve_capacity(&[&capture], &empty).unwrap(), (0, vec![]));
        // A genuine positive sub-atom source still promises the complete chain.
        let (tiny, tiny_row, _) = reserve_fixture(1, 1);
        let tiny_result = std::collections::BTreeMap::from([(tiny.id, tiny_row)]);
        assert_eq!(reserve_capacity(&[&tiny], &tiny_result).unwrap().0, 5);
        // Equal public metadata does not identify the realized private claim.
        let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
        let other = Claim::new(
            secret.field(),
            [4; 32],
            realized.output_claims()[0].metadata.clone(),
        )
        .unwrap();
        let foreign = plan(&reserve_request(other));
        assert_eq!(
            reserve_capacity(&[&capture, &realization, &foreign], &results)
                .unwrap()
                .0,
            4
        );
        let mut wrong = realized.output_claims()[0].metadata.clone();
        wrong.units = Units::new(1).unwrap().into();
        wrong.exposures[0].basis = wrong.units;
        let invalid = plan(
            &Witness::reserve_realization(
                [3; 32],
                [8; 32],
                row.identity,
                secret.field(),
                wrong,
                [9; 32],
                native_root(),
            )
            .unwrap(),
        );
        assert!(reserve_capacity(&[&capture, &invalid], &results).is_err());
    }
    #[test]
    fn s06_p7_wallet_capture_target_and_carry_promises_share_unchanged_limit() {
        let target = plan(&request(None, 7));
        let (a, _, _) = reserve_fixture(0, 1);
        let (b, _, _) = reserve_fixture(1, 1);
        let (c, _, _) = reserve_fixture(2, 1);
        let plans = [&target, &a, &b, &c];
        let (target_future, _, target_carries, _) =
            target_capacity(&plans, &Default::default()).unwrap();
        let (reserve_future, reserve_carries) =
            reserve_capacity(&plans, &Default::default()).unwrap();
        let future = target_future
            + reserve_future
            + target_carries.len().saturating_sub(1)
            + reserve_carries.len().saturating_sub(1);
        assert_eq!(future, 25); // 7 target + 15 Reserve + 1 target Merge + 2 Reserve Merges
        assert!(check_plan_capacity(7, future).is_ok());
        assert!(check_plan_capacity(8, future).is_err());
    }
    #[test]
    fn target_completion_counts_exact_fit_and_one_over() {
        let request = request(None, 7);
        let p = plan(&request);
        let (future, exits, carries) = capacity(&[&p], &[]);
        assert_eq!((future, exits.len(), carries.len()), (7, 0, 2));
        // Three same-role target requests promise 21 completion operations and
        // six possible carries, hence five merges. Three unrelated retained
        // plans exactly fill the remaining 32-plan envelope.
        let p2 = plan(&self::request(None, 8));
        let p3 = plan(&self::request(None, 9));
        let (future, exits, carries) = capacity(&[&p, &p2, &p3], &[]);
        assert_eq!((future, exits.len(), carries.len()), (21, 0, 6));
        let total_future = future + carries.len() - 1;
        assert!(check_plan_capacity(6, total_future).is_ok());
        assert!(matches!(
            check_plan_capacity(7, total_future),
            Err(WalletError::Limit)
        ));
        let returned = plan(&realization(&request, true));
        let (future, exits, carries) = capacity(&[&p, &returned], &[&returned]);
        assert_eq!((future, exits.len(), carries.len()), (4, 0, 1));
        let (pending, exits, carries) = capacity(&[&p, &returned], &[]);
        assert_eq!((pending, exits.len(), carries.len()), (6, 0, 2));
        // Realization consumes its prepaid slot even when unconfirmed, so an
        // already admitted target can complete at the exact 32-plan boundary.
        assert!(check_plan_capacity(24, 7 + 1).is_ok());
        assert!(check_plan_capacity(25, pending + carries.len() - 1).is_ok());
    }

    #[test]
    fn unconfirmed_target_shapes_cannot_release_capacity() {
        let request = request(None, 7);
        let p = plan(&request);
        // Both a plausible single-Active no-exit shape and fabricated units are
        // only owner proposals until the accepted receipt confirms them.
        for outputs in [
            vec![metadata(Class::Active, 6 * Q)],
            vec![metadata(Class::Active, 1)],
        ] {
            let proposed = plan(&continuation(
                request.output_claims()[0].clone(),
                outputs,
                Action::RealizeTarget,
            ));
            let (future, exits, carries) = capacity(&[&p, &proposed], &[]);
            assert_eq!((future, exits.len(), carries.len()), (6, 0, 2));
        }
        let realized = realization(&request, false);
        let r = plan(&realized);
        let original = realized.output_claims()[0].clone();
        let malformed = plan(&continuation(
            original,
            vec![metadata(Class::Active, 1), metadata(Class::Active, 1)],
            Action::Split,
        ));
        assert!(matches!(
            target_capacity(
                &[&p, &r, &malformed],
                &std::collections::BTreeSet::from([r.id])
            ),
            Err(WalletError::Artifact)
        ));
    }

    #[test]
    fn target_active_private_lineage_tracks_splits_exits_and_nested_targets() {
        let request = request(None, 7);
        let p = plan(&request);
        let realized = realization(&request, false);
        let r = plan(&realized);
        let original = realized.output_claims()[0].clone();
        let (future, exits, carries) = capacity(&[&p, &r], &[&r]);
        assert_eq!((future, exits.len(), carries.len()), (4, 1, 2));
        let split = plan(&continuation(
            original.clone(),
            cec_nam::dpos::split_metadata(&original.metadata, Units::new(2 * Q).unwrap()).unwrap(),
            Action::Split,
        ));
        let (future, exits, carries) = capacity(&[&split, &r, &p], &[&r]);
        assert_eq!((future, exits.len(), carries.len()), (8, 1, 3));
        let full = plan(&exit(original.clone(), 4 * Q));
        let (future, exits, carries) = capacity(&[&p, &r, &full], &[&r]);
        // Its ordinary exit chain/carry is counted by the unchanged exit loop.
        assert_eq!((future, exits.len(), carries.len()), (0, 1, 1));
        // The ordinary pending chain contributes three operations and its carry;
        // the original target Exit contributes two and the two carries one Merge.
        assert!(check_plan_capacity(25, 4 + 2 + 1).is_ok());
        assert!(check_plan_capacity(26, future + 2 + 3 + 1).is_ok());
        let partial = plan(&exit(original.clone(), 2 * Q));
        let (future, exits, carries) = capacity(&[&p, &r, &partial], &[&r]);
        assert_eq!((future, exits.len(), carries.len()), (4, 1, 2));
        let child = self::request(Some(original.clone()), 7);
        let nested = plan(&child);
        let (future, exits, carries) = capacity(&[&nested, &p, &r], &[&r]);
        assert_eq!((future, exits.len(), carries.len()), (7, 1, 3));
        let returned = plan(&realization(&child, true));
        let (future, exits, carries) = capacity(&[&returned, &nested, &p, &r], &[&r, &returned]);
        assert_eq!((future, exits.len(), carries.len()), (4, 1, 2));
        // Equal public metadata from an unrelated private claim discharges none
        // of the target's retained Active promise.
        let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
        let unrelated = Claim::new(secret.field(), [4; 32], original.metadata.clone()).unwrap();
        let foreign = plan(&exit(unrelated, 4 * Q));
        let (future, exits, carries) = capacity(&[&p, &r, &foreign], &[&r]);
        assert_eq!((future, exits.len(), carries.len()), (4, 1, 2));
    }

    fn move_capacity_request(input: Claim, units: u64) -> Witness {
        let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
        let tree =
            NoteTree::new(&[input.commitment([3; 32], Artifacts::profile()).unwrap()]).unwrap();
        let mut outputs = if units == input.metadata.units.units().unwrap().get() {
            vec![input.metadata.clone()]
        } else {
            cec_nam::dpos::split_metadata(
                &input.metadata,
                input
                    .metadata
                    .units
                    .checked_sub(Units::new(units).unwrap())
                    .unwrap(),
            )
            .unwrap()
        };
        let request = input
            .nullifier([3; 32], Artifacts::profile(), secret.field())
            .unwrap()
            .bytes();
        let pending = outputs.last_mut().unwrap();
        pending.class = Class::MoveReserved;
        pending.reservation = request;
        if outputs.len() == 2 && outputs[0].target_lineage == [0; 32] {
            outputs[0].target_lineage = request;
        }
        Witness::move_request(
            [3; 32],
            [8; 32],
            tree.root(),
            &[input],
            vec![tree.membership(0).unwrap()],
            secret.field(),
            outputs,
            [2; 32],
            [9; 32],
            native_root(),
        )
        .unwrap()
    }

    fn move_capacity_realization(request: &Witness, no_move: bool, residual: bool) -> Witness {
        let pending = request.output_claims().last().unwrap();
        let mut active = if no_move {
            pending.metadata.clone()
        } else {
            let mut destination = metadata(Class::Active, 3 * Q);
            destination.pool = [2; 32];
            destination.move_lineage = [31; 32];
            destination
        };
        active.class = Class::Active;
        active.reservation = [0; 32];
        let mut outputs = vec![active];
        if residual {
            let mut exit = metadata(Class::Exit, 19);
            exit.move_lineage = [31; 32];
            outputs.push(exit);
        }
        continuation(pending.clone(), outputs, Action::RealizeMove)
    }

    fn move_capacity_total(plans: &[&PlanData], confirmed: &[&PlanData]) -> usize {
        let (future, exits, carries) = capacity(plans, confirmed);
        let mut groups = std::collections::BTreeMap::new();
        for group in carries {
            *groups.entry(group).or_insert(0usize) += 1;
        }
        future + 2 * exits.len() + groups.values().map(|n| n.saturating_sub(1)).sum::<usize>()
    }

    pub(super) fn move_capacity_store(path: &std::path::Path) -> WalletStore {
        use cec_abci::joint_head::Context;
        let context = Context {
            network: [1; 32],
            config: [2; 32],
            genesis: [3; 32],
            profile: [4; 32],
        };
        let metadata = super::super::Metadata {
            schema: DOMAIN.into(),
            seed: [7; 32],
            network: context.network,
            profile: context.profile,
            binding: Some(BindingData {
                config: context.config,
                genesis: context.genesis,
            }),
            seed_only_guard: false,
            contradiction_guard: false,
            contradiction: None,
            observed_floor: None,
            private_floor: None,
            operation_count: 0,
            receipt_count: 0,
            event_count: 0,
            intent_count: 0,
            public_scan_count: 0,
            active_ordinary: 0,
            admission: Admission {
                ordinary_active: 4096,
            },
            completion: CompletionBudget::default(),
        };
        let engine = IndexedStore::component_create(
            path,
            encode(&metadata).unwrap().to_vec(),
            [5; 32],
            context,
        )
        .unwrap();
        let generation = engine.generation();
        WalletStore {
            engine,
            metadata,
            committed_metadata: None,
            #[cfg(feature = "pndr-send-candidate")]
            dpos_owner_checked_generation: None,
            committed_generation: generation,
            final_operation_failure: None,
            intent_reservation_failure: None,
        }
    }

    #[test]
    fn b04_archive_submission_namespace_refuses_missing_and_orphan_barriers() {
        let root = crate::tests::scratch();
        let mut store = move_capacity_store(&root.join("b04-barrier-closure"));
        let mut selected = std::collections::BTreeSet::new();
        store.audit_dpos_submission_keys(&selected).unwrap();
        selected.insert([61; 32]);
        assert!(store.audit_dpos_submission_keys(&selected).is_err());
        store
            .b06_submission_records_write(&[([61; 32], b"original")])
            .unwrap();
        store.audit_dpos_submission_keys(&selected).unwrap();
        store
            .b06_submission_records_write(&[([62; 32], b"unselected")])
            .unwrap();
        assert!(store.audit_dpos_submission_keys(&selected).is_err());
        selected.insert([62; 32]);
        store.audit_dpos_submission_keys(&selected).unwrap();
        selected.clear();
        assert!(store.audit_dpos_submission_keys(&selected).is_err());
    }

    /// Storage atomicity only. Syntactic candidate DATA has no monetary proof.
    #[test]
    fn b06_fresh_candidate_and_unused_fence_are_atomic_without_legacy_retrofit() {
        let root = crate::tests::scratch();
        let mut store = move_capacity_store(&root.join("b06-candidate-fence"));
        let context = cec_nam::operation::Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        };
        let mut witness = move_capacity_adoption(45);
        witness.statement.nam_context = context.identity();
        let p = plan(&witness);
        store.dpos_reserve(&p).unwrap();
        store.dpos_begin_proof(p.id).unwrap();
        let candidate = cec_nam::operation::Candidate {
            body: p.candidate_body(&context).unwrap(),
            proof: vec![1],
            signature: None,
        };
        let generation = store.engine.generation();
        let marker_id = [61; 32];
        let marker = b"caller-owned unused marker DATA";
        store
            .dpos_retain_candidate_b06(&p, &candidate, marker_id, marker)
            .unwrap();
        assert_eq!(store.engine.generation(), generation + 1);
        assert_eq!(
            store
                .b06_submission_record(marker_id)
                .unwrap()
                .unwrap()
                .as_slice(),
            marker
        );
        assert!(store.dpos_candidate(&p.id).unwrap().is_some());
        // The maintained financial-row auditor accepts the retained opaque KV;
        // no Plan/Status/Candidate codec or owning namespace was changed.
        store.audit_dpos_owner().unwrap();
        let generation = store.engine.generation();
        assert!(
            store
                .dpos_retain_candidate_b06(&p, &candidate, marker_id, b"replacement marker")
                .is_err()
        );
        assert_eq!(store.engine.generation(), generation);
        let mut witness = move_capacity_adoption(46);
        witness.statement.nam_context = context.identity();
        let old = plan(&witness);
        store.dpos_reserve(&old).unwrap();
        store.dpos_begin_proof(old.id).unwrap();
        let candidate = cec_nam::operation::Candidate {
            body: old.candidate_body(&context).unwrap(),
            proof: vec![1],
            signature: None,
        };
        store.dpos_retain_candidate(&old, &candidate).unwrap();
        let generation = store.engine.generation();
        assert!(
            store
                .dpos_retain_candidate_b06(&old, &candidate, [62; 32], marker)
                .is_err()
        );
        assert!(store.b06_submission_record([62; 32]).unwrap().is_none());
        assert_eq!(store.engine.generation(), generation);
    }

    pub(super) fn move_capacity_adoption(source: u8) -> Witness {
        let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
        Witness::adoption(
            [3; 32],
            [8; 32],
            [source; 32],
            secret.field(),
            metadata(Class::Active, 6 * Q),
            [9; 32],
            native_root(),
        )
        .unwrap()
    }

    fn move_capacity_confirm(store: &mut WalletStore, p: &PlanData) {
        // Resource seam DATA only: no accepted payment, proof or public receipt.
        let mut batch = store.batch();
        batch
            .current(
                current_key(STATUS, &p.id).unwrap(),
                &StatusData {
                    proof_started: true,
                    tx: Some([42; 32]),
                    confirmed: Some((2, 0)),
                },
            )
            .unwrap();
        store.commit(batch).unwrap();
    }

    fn move_capacity_asset_tail(input: Claim) -> Vec<Witness> {
        let mut resolved = input.metadata.clone();
        resolved.class = Class::Resolved;
        let settlement = continuation(input, vec![resolved], Action::Settle);
        let mut mature = settlement.output_claims()[0].metadata.clone();
        mature.class = Class::Mature;
        mature.maturity_seconds = 0;
        mature.target_lineage = [0; 32];
        mature.move_lineage = [0; 32];
        mature.exposures.clear();
        let redemption = continuation(
            settlement.output_claims()[0].clone(),
            vec![mature],
            Action::Redeem,
        );
        vec![settlement, redemption]
    }

    pub(super) fn move_capacity_share_tail(input: Claim, assets: u64) -> Vec<Witness> {
        let request = exit(input.clone(), input.metadata.units.units().unwrap().get());
        let mut asset = request.output_claims()[0].metadata.clone();
        asset.class = Class::Exit;
        asset.reservation = [0; 32];
        asset.units = Units::new(assets).unwrap().into();
        asset.maturity_seconds = 9;
        let realization = continuation(
            request.output_claims()[0].clone(),
            vec![asset],
            Action::RealizeExit,
        );
        let mut tail = move_capacity_asset_tail(realization.output_claims()[0].clone());
        let mut chain = vec![request, realization];
        chain.append(&mut tail);
        chain
    }

    #[test]
    fn s06_p9_move_capacity_exact32_full_partial_and_complete_private_branches() {
        // Synthetic resource seam with genuine randomized owner openings and
        // actual encrypted reservation/lock writes. No monetary/proof claim.
        for partial in [false, true] {
            let root = crate::tests::scratch();
            let mut store = move_capacity_store(&root.join("move-capacity"));
            let original = move_capacity_adoption(4);
            store.dpos_reserve(&plan(&original)).unwrap();
            let request = move_capacity_request(
                original.output_claims()[0].clone(),
                if partial { 2 * Q } else { 6 * Q },
            );
            let p = plan(&request);
            assert_eq!(
                move_capacity_total(&[&p], &[]),
                if partial { 12 } else { 7 }
            );
            for source in 50..if partial { 68 } else { 73 } {
                store
                    .dpos_reserve(&plan(&move_capacity_adoption(source)))
                    .unwrap();
            }
            store.dpos_reserve(&p).unwrap();
            assert_eq!(
                store.dpos_plans().unwrap().len(),
                if partial { 20 } else { 25 }
            );
            let optional = plan(&move_capacity_adoption(99));
            let generation = store.generation();
            assert!(matches!(
                store.dpos_reserve(&optional),
                Err(WalletError::Limit)
            ));
            assert_eq!(store.generation(), generation);
            assert!(
                store
                    .dpos_claim_locked(&p.public().unwrap().nullifiers[0].bytes())
                    .unwrap()
            );
            let realization = move_capacity_realization(&request, false, true);
            let realized = plan(&realization);
            store.dpos_reserve(&realized).unwrap();
            let destination = move_capacity_share_tail(realization.output_claims()[0].clone(), 17);
            // A proposed realization occupies its slot but cannot discharge
            // destination/residual promises before confirmed accepted shape.
            assert!(matches!(
                store.dpos_reserve(&plan(&destination[0])),
                Err(WalletError::Limit)
            ));
            // A synthetic proof/submission observation without confirmed
            // inclusion also keeps every prepaid economic branch outstanding.
            let mut observed = store.batch();
            observed
                .current(
                    current_key(STATUS, &realized.id).unwrap(),
                    &StatusData {
                        proof_started: true,
                        tx: Some([41; 32]),
                        confirmed: None,
                    },
                )
                .unwrap();
            store.commit(observed).unwrap();
            assert!(matches!(
                store.dpos_reserve(&plan(&destination[0])),
                Err(WalletError::Limit)
            ));
            move_capacity_confirm(&mut store, &realized);
            for witness in &destination {
                store.dpos_reserve(&plan(witness)).unwrap();
            }
            let residual = move_capacity_asset_tail(realization.output_claims()[1].clone());
            for witness in &residual {
                store.dpos_reserve(&plan(witness)).unwrap();
            }
            if partial {
                let remainder = move_capacity_share_tail(request.output_claims()[0].clone(), 13);
                for witness in &remainder {
                    store.dpos_reserve(&plan(witness)).unwrap();
                }
                let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
                let mut inputs = vec![
                    remainder.last().unwrap().output_claims()[0].clone(),
                    residual.last().unwrap().output_claims()[0].clone(),
                ];
                inputs.sort_by_key(|claim| {
                    claim
                        .nullifier([3; 32], Artifacts::profile(), secret.field())
                        .unwrap()
                        .bytes()
                });
                let commitments = inputs
                    .iter()
                    .map(|c| c.commitment([3; 32], Artifacts::profile()).unwrap())
                    .collect::<Vec<_>>();
                let tree = NoteTree::new(&commitments).unwrap();
                let mut output = inputs[0].metadata.clone();
                output.units = Units::new(32).unwrap().into();
                let merge = Witness::continuation(
                    [3; 32],
                    [8; 32],
                    tree.root(),
                    &inputs,
                    vec![tree.membership(0).unwrap(), tree.membership(1).unwrap()],
                    secret.field(),
                    vec![output],
                    Action::Merge,
                    None,
                    [9; 32],
                    native_root(),
                )
                .unwrap();
                store.dpos_reserve(&plan(&merge)).unwrap();
            }
            assert_eq!(store.dpos_plans().unwrap().len(), MAX_PLANS);
            assert!(matches!(
                store.dpos_reserve(&optional),
                Err(WalletError::Limit)
            ));
        }
    }

    #[test]
    fn s06_p9_move_capacity_no_move_zero_residual_require_confirmed_shape() {
        for partial in [false, true] {
            let original = move_capacity_adoption(4);
            let request = move_capacity_request(
                original.output_claims()[0].clone(),
                if partial { 2 * Q } else { 6 * Q },
            );
            let p = plan(&request);
            let pending = move_capacity_total(&[&p], &[]);
            assert_eq!(pending, if partial { 12 } else { 7 });
            assert!(check_plan_capacity(MAX_PLANS - pending, pending).is_ok());
            assert!(matches!(
                check_plan_capacity(MAX_PLANS - pending + 1, pending),
                Err(WalletError::Limit)
            ));
            for no_move in [false, true] {
                let realized = plan(&move_capacity_realization(&request, no_move, false));
                let unconfirmed = move_capacity_total(&[&p, &realized], &[]);
                assert_eq!(unconfirmed, pending - 1);
                // Exact retained witness reconstruction grants no authenticated
                // confirmation or branch cancellation.
                realized
                    .witness(crate::nam_spending_secret(&[7; 32]).unwrap())
                    .unwrap();
                assert_eq!(move_capacity_total(&[&p, &realized], &[]), unconfirmed);
                let confirmed = move_capacity_total(&[&p, &realized], &[&realized]);
                assert_eq!(
                    confirmed,
                    if partial {
                        if no_move { 9 } else { 8 }
                    } else {
                        4
                    }
                );
                assert!(check_plan_capacity(MAX_PLANS - confirmed, confirmed).is_ok());
                assert!(matches!(
                    check_plan_capacity(MAX_PLANS - confirmed + 1, confirmed),
                    Err(WalletError::Limit)
                ));
            }
        }
    }
}

#[cfg(test)]
mod funded_entry_capacity_tests {
    use super::*;
    use cec_nam::{
        dpos::{Action, Artifacts, Class, Exposure, Metadata, Q, Units},
        genesis_partition::Role,
        note::FieldBytes,
        proof::NoteTree,
    };

    fn root() -> FieldBytes {
        let mut bytes = [0; 32];
        bytes[0] = 9;
        FieldBytes::new(bytes).unwrap()
    }
    fn deposit() -> Witness {
        let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
        let source = [6; 32];
        let principal = Units::from_atoms(6).unwrap();
        let pending = Metadata {
            pool: [1; 32],
            role: Role::Delegation,
            class: Class::PendingEntry,
            units: principal.into(),
            effective_height: 1,
            maturity_seconds: 0,
            reservation: source,
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![Exposure::new(source, principal)],
        };
        Witness::deposit(
            [3; 32],
            [8; 32],
            source,
            secret.field(),
            pending,
            [9; 32],
            root(),
        )
        .unwrap()
    }
    fn continue_claim(input: Claim, outputs: Vec<Metadata>, action: Action) -> Witness {
        let secret = crate::nam_spending_secret(&[7; 32]).unwrap();
        let cm = input.commitment([3; 32], Artifacts::profile()).unwrap();
        let tree = NoteTree::new(&[cm]).unwrap();
        Witness::continuation(
            [3; 32],
            [8; 32],
            tree.root(),
            &[input],
            vec![tree.membership(0).unwrap()],
            secret.field(),
            outputs,
            action,
            None,
            [9; 32],
            root(),
        )
        .unwrap()
    }
    pub(super) fn plan(witness: &Witness) -> PlanData {
        PlanData::from_witness(witness, root().bytes()).unwrap()
    }
    #[test]
    fn funded_entry_private_capacity_keeps_unknown_branches_and_exact_refund() {
        let deposit = deposit();
        let pending = plan(&deposit);
        let mut active = deposit.output_claims()[0].metadata.clone();
        active.class = Class::Active;
        active.reservation = [0; 32];
        active.effective_height = 242;
        active.units = Units::from_atoms(4).unwrap().into();
        active.exposures = vec![Exposure::new([5; 32], active.units)];
        let mut residual = active.clone();
        residual.class = Class::EntryResidual;
        residual.units = Units::new(7).unwrap().into();
        residual.exposures = vec![Exposure::new([5; 32], residual.units)];
        let realized = continue_claim(
            deposit.output_claims()[0].clone(),
            vec![active, residual.clone()],
            Action::RealizeEntry,
        );
        let realization = plan(&realized);
        let none = Default::default();
        let (future, _, carries, _) = target_capacity(&[&pending], &none).unwrap();
        assert_eq!((future, carries.len()), (6, 2));
        let (future, _, carries, _) = target_capacity(&[&pending, &realization], &none).unwrap();
        assert_eq!((future, carries.len()), (5, 2));
        let confirmed = std::collections::BTreeSet::from([realization.id]);
        let (future, _, carries, _) =
            target_capacity(&[&pending, &realization], &confirmed).unwrap();
        assert_eq!((future, carries.len()), (5, 2));
        assert!(check_plan_capacity(26, future + 1).is_ok());
        assert!(matches!(
            check_plan_capacity(27, future + 1),
            Err(WalletError::Limit)
        ));
        residual.class = Class::Mature;
        residual.exposures.clear();
        assert!(residual.units.units().unwrap().get() < Q);
        let refund = continue_claim(
            realized.output_claims()[1].clone(),
            vec![residual],
            Action::RefundEntry,
        );
        let refund = plan(&refund);
        let (future, _, carries, mature) =
            target_capacity(&[&pending, &realization, &refund], &confirmed).unwrap();
        assert_eq!((future, carries.len(), mature.len()), (4, 2, 1));
        // The retained refund occupies its promised plan even before observation.
        assert!(check_plan_capacity(27, future + 1).is_ok());
        assert!(matches!(
            check_plan_capacity(28, future + 1),
            Err(WalletError::Limit)
        ));
    }
}
