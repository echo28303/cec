//! Canonical synthetic genesis publication and local receipt/freeze boundary.
//!
//! The existing finalizer records receipts and adopts the complete public set.
//! Its signatures attest that adoption, never global arrival time or absence of
//! censorship. Before freeze an owner can verify its exact receipt/instruction
//! and challenge omissions with that same finalizer. No new clock or authority
//! is introduced. A resulting genesis pin still needs independent deployment
//! selection; reconstructing a publication does not authorize activation.
use crate::{
    Id, Reader, Reject, Result, digest, genesis,
    genesis_partition::{AllocationKey, OwnerArtifacts, OwnerEvidence, Plan, SignedInstruction},
    registry::{AllocationState, GenesisConfig},
    supply,
};
use ed25519_dalek::Signature;
use std::collections::BTreeMap;

const TAG: &[u8; 6] = b"NAMPB1";
pub const MAX_RECEIPTS: usize = 4096;
pub const MAX_BUNDLE_BYTES: usize = 48 * 1024 * 1024;

/// Locally selected synthetic inventory/profile/height coordinates. Schedule,
/// precision, allocation classes and campaign/cutoff are in the embedded genesis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parameters {
    pub allocation_source: Id,
    pub profile: Id,
    pub initial_height: u64,
}
impl Parameters {
    fn validate(self) -> Result<()> {
        if self.allocation_source == [0; 32] || self.profile == [0; 32] || self.initial_height == 0
        {
            return Err(Reject::Context);
        }
        Ok(())
    }
}
/// Independently selected identities, never copied from an untrusted bundle.
#[derive(Clone, Copy)]
pub struct Trust {
    pub parameters: Parameters,
    pub network: Id,
    pub campaign: Id,
    pub rules: Id,
    pub cutoff_policy: Id,
    pub finalizer: Id,
    pub proof: Id,
    pub policy: Id,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    Selected,
    Superseded,
    Rejected(Reject),
}
#[derive(Clone)]
pub struct Receipt {
    /// Contiguous local recording order, with no global time claim.
    pub sequence: u32,
    pub instruction: SignedInstruction,
    pub disposition: Disposition,
}

/// Only this open object admits revisions. Its immutable registration/configuration
/// context cannot change underneath already received owner proofs.
pub struct Draft {
    parameters: Parameters,
    bootstrap: Vec<u8>,
    registry: Vec<u8>,
    allocations: Vec<u8>,
    state: AllocationState,
    plan: Plan,
    proof: Id,
    policy: Id,
    context: Id,
    owner_artifacts: Option<OwnerArtifacts>,
    receipts: Vec<Receipt>,
    latest: BTreeMap<AllocationKey, u32>,
    frozen: bool,
    archive_bytes: usize,
}
impl Draft {
    pub fn new(
        parameters: Parameters,
        input: &GenesisConfig<'_>,
        plan: Plan,
        proof: Id,
        policy: Id,
    ) -> Result<Self> {
        parameters.validate()?;
        if !plan.instructions.is_empty() || plan.finalizer_signature != [0; 64] {
            return Err(Reject::Shape);
        }
        plan.encode()?;
        let state = AllocationState::initialize(input, input)?;
        let context = plan.instruction_context(&state, proof, policy)?;
        Ok(Self {
            parameters,
            bootstrap: input.bootstrap.to_vec(),
            registry: input.registry.to_vec(),
            allocations: input.allocations.to_vec(),
            state,
            plan,
            proof,
            policy,
            context,
            owner_artifacts: None,
            receipts: Vec::new(),
            latest: BTreeMap::new(),
            frozen: false,
            archive_bytes: 0,
        })
    }
    pub fn instruction_context(&self) -> Id {
        self.context
    }
    pub fn receipts(&self) -> &[Receipt] {
        &self.receipts
    }
    /// Framing errors are refused outright; canonical signed submissions receive
    /// a retained disposition, including stale/duplicate and invalid-owner inputs.
    pub fn submit(&mut self, instruction: SignedInstruction) -> Result<Disposition> {
        if self.frozen {
            return Err(Reject::Authorization);
        }
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err(Reject::Bounds);
        }
        let receipt_bytes = encode_instruction(&instruction)?
            .len()
            .checked_add(9)
            .ok_or(Reject::Bounds)?;
        let archive_bytes = self
            .archive_bytes
            .checked_add(receipt_bytes)
            .ok_or(Reject::Bounds)?;
        if archive_bytes > crate::genesis_partition::MAX_PLAN_BYTES {
            return Err(Reject::Bounds);
        }
        let checked = revision_check(&self.latest, &instruction).and_then(|()| {
            validate_instruction(&self.state, &self.plan, &instruction)?;
            if self.owner_artifacts.is_none() {
                self.owner_artifacts = Some(OwnerArtifacts::derive()?);
            }
            let owner = allocation(&self.state, &instruction)?.owner;
            self.owner_artifacts
                .as_ref()
                .ok_or(Reject::Artifact)?
                .verify(
                    owner,
                    instruction.instruction.message(self.context)?,
                    &instruction.evidence,
                )
        });
        let disposition = match checked {
            Ok(()) => {
                for receipt in &mut self.receipts {
                    if receipt.instruction.instruction.allocation
                        == instruction.instruction.allocation
                        && receipt.disposition == Disposition::Selected
                    {
                        receipt.disposition = Disposition::Superseded;
                    }
                }
                self.latest.insert(
                    instruction.instruction.allocation,
                    instruction.instruction.revision,
                );
                Disposition::Selected
            }
            Err(Reject::Artifact) => return Err(Reject::Artifact),
            Err(error) => Disposition::Rejected(error),
        };
        self.archive_bytes = archive_bytes;
        self.receipts.push(Receipt {
            sequence: self.receipts.len() as u32 + 1,
            instruction,
            disposition,
        });
        Ok(disposition)
    }
    fn adopted_plan(&self) -> Result<Plan> {
        let mut plan = self.plan.clone();
        plan.instructions = self
            .receipts
            .iter()
            .filter(|r| !matches!(r.disposition, Disposition::Rejected(_)))
            .map(|r| r.instruction.clone())
            .collect();
        plan.instructions
            .sort_by_key(|s| (s.instruction.allocation, s.instruction.revision));
        plan.encode()?;
        Ok(plan)
    }
    pub fn finalization_message(&self) -> Result<Id> {
        if self.frozen {
            return Err(Reject::Authorization);
        }
        self.adopted_plan()?
            .manifest_message(&self.state, self.proof, self.policy)
    }
    /// The existing plan signature first authenticates the complete allocation
    /// partition. A second same-finalizer adoption binds receipts and final hashes.
    /// A successful call permanently closes this draft, even before publication.
    pub fn prepare_freeze(&mut self, plan_signature: [u8; 64]) -> Result<Prepared> {
        if self.frozen {
            return Err(Reject::Authorization);
        }
        let mut plan = self.adopted_plan()?;
        plan.finalizer_signature = plan_signature;
        let input = GenesisConfig {
            bootstrap: &self.bootstrap,
            registry: &self.registry,
            allocations: &self.allocations,
        };
        let genesis = genesis::build_partitioned(&input, self.proof, self.policy, &plan.encode()?)?;
        let prepared = Prepared {
            parameters: self.parameters,
            genesis,
            receipts: self.receipts.clone(),
            finalizer: plan.config.finalizer,
        };
        prepared.unsigned_bytes()?;
        self.frozen = true;
        Ok(prepared)
    }
}

pub struct Prepared {
    parameters: Parameters,
    genesis: Vec<u8>,
    receipts: Vec<Receipt>,
    finalizer: Id,
}
impl Prepared {
    fn unsigned_bytes(&self) -> Result<Vec<u8>> {
        unsigned_bytes(self.parameters, &self.genesis, &self.receipts)
    }
    pub fn adoption_message(&self) -> Result<Id> {
        Ok(digest(
            b"NAM/genesis-publication-adoption/v1",
            &[&self.unsigned_bytes()?],
        ))
    }
    pub fn genesis_bytes(&self) -> &[u8] {
        &self.genesis
    }
    pub fn seal(self, signature: [u8; 64]) -> Result<Vec<u8>> {
        verify_signature(self.finalizer, self.adoption_message()?, signature)?;
        let mut bytes = self.unsigned_bytes()?;
        bytes.extend(signature);
        Ok(bytes)
    }
}
/// Independently reconstructed complete genesis, including canonical partition,
/// allocations, descriptor context, output commitments and all monetary totals.
pub struct Reconstructed {
    pub parameters: Parameters,
    pub genesis: genesis::Genesis,
    pub receipts: Vec<Receipt>,
    pub publication_identity: Id,
}

/// Decode and verify the complete published bundle without any producer object.
/// All accepted revisions are in the embedded signed plan, including superseded
/// ones; highest successfully recorded revision wins. Rejected entries cannot
/// silently enter that plan. Noncanonical order, extensions and omissions refuse.
pub fn reconstruct(bytes: &[u8], trust: &Trust) -> Result<Reconstructed> {
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(Reject::Bounds);
    }
    let mut reader = Reader::new(bytes);
    if &reader.array::<6>()? != TAG {
        return Err(Reject::Encoding);
    }
    let parameters = Parameters {
        allocation_source: reader.array()?,
        profile: reader.array()?,
        initial_height: reader.u64()?,
    };
    parameters.validate()?;
    if parameters != trust.parameters {
        return Err(Reject::Context);
    }
    let genesis_bytes = reader.bytes(genesis::MAX_ARTIFACT_BYTES)?;
    let count = reader.u32()? as usize;
    if count > MAX_RECEIPTS {
        return Err(Reject::Bounds);
    }
    let mut receipts = Vec::with_capacity(count);
    for _ in 0..count {
        let sequence = reader.u32()?;
        let encoded = reader.bytes(crate::genesis_partition::MAX_PLAN_BYTES)?;
        let mut input = Reader::new(&encoded);
        let instruction = crate::genesis_partition::Instruction::decode(&mut input)?;
        let evidence = OwnerEvidence {
            proof: input.bytes(65536)?,
        };
        input.end()?;
        let disposition = read_disposition(reader.byte()?)?;
        receipts.push(Receipt {
            sequence,
            instruction: SignedInstruction {
                instruction,
                evidence,
            },
            disposition,
        });
    }
    let signature = reader.array()?;
    reader.end()?;
    let unsigned = unsigned_bytes(parameters, &genesis_bytes, &receipts)?;
    if unsigned.len().checked_add(64) != Some(bytes.len())
        || unsigned.as_slice() != &bytes[..bytes.len() - 64]
    {
        return Err(Reject::Encoding);
    }
    let (bootstrap, registry, allocations, proof, policy, plan) = genesis_inputs(&genesis_bytes)?;
    let config = &plan.config;
    if config.network != trust.network
        || config.campaign != trust.campaign
        || config.rules != trust.rules
        || config.cutoff_policy != trust.cutoff_policy
        || config.finalizer != trust.finalizer
        || proof != trust.proof
        || policy != trust.policy
    {
        return Err(Reject::Context);
    }
    verify_signature(
        trust.finalizer,
        digest(b"NAM/genesis-publication-adoption/v1", &[&unsigned]),
        signature,
    )?;
    let input = GenesisConfig {
        bootstrap: &bootstrap,
        registry: &registry,
        allocations: &allocations,
    };
    let state = AllocationState::initialize(&input, &input)?;
    let context = plan.instruction_context(&state, proof, policy)?;
    let mut latest = BTreeMap::new();
    let mut admitted = Vec::new();
    let mut owner_artifacts = None;
    for (index, receipt) in receipts.iter().enumerate() {
        if receipt.sequence as usize != index + 1 {
            return Err(Reject::Encoding);
        }
        let instruction = &receipt.instruction;
        let structural = revision_check(&latest, instruction)
            .and_then(|()| validate_instruction(&state, &plan, instruction));
        match receipt.disposition {
            Disposition::Selected | Disposition::Superseded => {
                structural?;
                // Exact accepted proof bytes below are authenticated once by the
                // ordinary complete Genesis reader, not trusted by this archive.
                latest.insert(
                    instruction.instruction.allocation,
                    instruction.instruction.revision,
                );
                admitted.push(instruction.clone());
            }
            Disposition::Rejected(expected) => {
                let checked = structural.and_then(|()| {
                    if owner_artifacts.is_none() {
                        owner_artifacts = Some(OwnerArtifacts::derive()?);
                    }
                    owner_artifacts.as_ref().ok_or(Reject::Artifact)?.verify(
                        allocation(&state, instruction)?.owner,
                        instruction.instruction.message(context)?,
                        &instruction.evidence,
                    )
                });
                if checked != Err(expected) {
                    return Err(Reject::Authorization);
                }
            }
        }
    }
    for receipt in &receipts {
        if !matches!(receipt.disposition, Disposition::Rejected(_)) {
            let selected = latest.get(&receipt.instruction.instruction.allocation)
                == Some(&receipt.instruction.instruction.revision);
            if (receipt.disposition == Disposition::Selected) != selected {
                return Err(Reject::Encoding);
            }
        }
    }
    admitted.sort_by_key(|s| (s.instruction.allocation, s.instruction.revision));
    if admitted != plan.instructions {
        return Err(Reject::Authorization);
    }
    let authenticated = genesis::Genesis::authenticate(
        &genesis_bytes,
        &genesis::Trust {
            artifact: genesis::artifact_identity(&genesis_bytes),
            proof,
            policy,
        },
    )?;
    Ok(Reconstructed {
        parameters,
        genesis: authenticated,
        receipts,
        publication_identity: digest(b"NAM/genesis-publication/v1", &[bytes]),
    })
}

fn allocation<'a>(
    state: &'a AllocationState,
    instruction: &SignedInstruction,
) -> Result<&'a supply::Allocation> {
    state
        .allocations()
        .iter()
        .find(|a| AllocationKey::of(a) == instruction.instruction.allocation)
        .ok_or(Reject::Context)
}
fn revision_check(
    latest: &BTreeMap<AllocationKey, u32>,
    instruction: &SignedInstruction,
) -> Result<()> {
    if latest
        .get(&instruction.instruction.allocation)
        .is_some_and(|revision| *revision >= instruction.instruction.revision)
    {
        return Err(Reject::Authorization);
    }
    Ok(())
}
fn validate_instruction(
    state: &AllocationState,
    plan: &Plan,
    signed: &SignedInstruction,
) -> Result<()> {
    signed.instruction.encode()?;
    let a = allocation(state, signed)?;
    let index = state
        .allocations()
        .iter()
        .position(|candidate| AllocationKey::of(candidate) == signed.instruction.allocation)
        .ok_or(Reject::Context)?;
    let class = *plan.config.classes.get(index).ok_or(Reject::Context)?;
    crate::genesis_partition::check_instruction(a, class, &signed.instruction, |id| {
        plan.registrations
            .iter()
            .find(|pool| pool.registration.pool == id)
            .map(|pool| &pool.registration)
    })
}
fn encode_instruction(signed: &SignedInstruction) -> Result<Vec<u8>> {
    if signed.evidence.proof.is_empty() || signed.evidence.proof.len() > 65536 {
        return Err(Reject::Bounds);
    }
    let mut bytes = signed.instruction.encode()?;
    crate::put_bytes(&mut bytes, &signed.evidence.proof)?;
    Ok(bytes)
}
fn unsigned_bytes(parameters: Parameters, genesis: &[u8], receipts: &[Receipt]) -> Result<Vec<u8>> {
    parameters.validate()?;
    if genesis.len() > genesis::MAX_ARTIFACT_BYTES || receipts.len() > MAX_RECEIPTS {
        return Err(Reject::Bounds);
    }
    let mut bytes = TAG.to_vec();
    bytes.extend(parameters.allocation_source);
    bytes.extend(parameters.profile);
    bytes.extend(parameters.initial_height.to_le_bytes());
    crate::put_bytes(&mut bytes, genesis)?;
    bytes.extend((receipts.len() as u32).to_le_bytes());
    let archive_start = bytes.len();
    for (index, receipt) in receipts.iter().enumerate() {
        if receipt.sequence as usize != index + 1 {
            return Err(Reject::Encoding);
        }
        bytes.extend(receipt.sequence.to_le_bytes());
        crate::put_bytes(&mut bytes, &encode_instruction(&receipt.instruction)?)?;
        bytes.push(disposition_byte(receipt.disposition));
        if bytes.len() - archive_start > crate::genesis_partition::MAX_PLAN_BYTES {
            return Err(Reject::Bounds);
        }
        if bytes
            .len()
            .checked_add(64)
            .is_none_or(|n| n > MAX_BUNDLE_BYTES)
        {
            return Err(Reject::Bounds);
        }
    }
    Ok(bytes)
}
fn disposition_byte(d: Disposition) -> u8 {
    match d {
        Disposition::Selected => 1,
        Disposition::Superseded => 2,
        Disposition::Rejected(r) => {
            10 + match r {
                Reject::Encoding => 0,
                Reject::Bounds => 1,
                Reject::Context => 2,
                Reject::Shape => 3,
                Reject::Authorization => 4,
                Reject::Overflow => 5,
                Reject::Proof => 6,
                Reject::Artifact => 7,
            }
        }
    }
}
fn read_disposition(byte: u8) -> Result<Disposition> {
    Ok(match byte {
        1 => Disposition::Selected,
        2 => Disposition::Superseded,
        10 => Disposition::Rejected(Reject::Encoding),
        11 => Disposition::Rejected(Reject::Bounds),
        12 => Disposition::Rejected(Reject::Context),
        13 => Disposition::Rejected(Reject::Shape),
        14 => Disposition::Rejected(Reject::Authorization),
        15 => Disposition::Rejected(Reject::Overflow),
        16 => Disposition::Rejected(Reject::Proof),
        17 => return Err(Reject::Artifact),
        _ => return Err(Reject::Encoding),
    })
}
fn verify_signature(key: Id, message: Id, signature: [u8; 64]) -> Result<()> {
    supply::key(key)?
        .verify_strict(&message, &Signature::from_bytes(&signature))
        .map_err(|_| Reject::Authorization)
}
/// Read only the canonical framing; ordinary Genesis::authenticate owns the
/// complete leaves/root/partition checks and there is no second proof traversal.
fn genesis_inputs(bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, Id, Id, Plan)> {
    let mut r = Reader::new(bytes);
    if r.array::<5>()? != *b"NAMI2" {
        return Err(Reject::Encoding);
    }
    let bootstrap = r.bytes(70)?;
    let registry = r.bytes(genesis::MAX_ARTIFACT_BYTES)?;
    let allocations = r.bytes(genesis::MAX_ARTIFACT_BYTES)?;
    let proof = r.array()?;
    let policy = r.array()?;
    let plan = Plan::decode(&r.bytes(crate::genesis_partition::MAX_PLAN_BYTES)?)?;
    Ok((bootstrap, registry, allocations, proof, policy, plan))
}

#[cfg(test)]
mod tests;
