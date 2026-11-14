//! Authenticated genesis-only native partition. Rights are backed records, never
//! ordinary notes; this module exposes no staking, redemption or lifecycle setter.
//! Genesis ownership is already public. The signed financial mapping deliberately
//! commits that public owner without exporting S03's private authority-tree salt.
use crate::{
    Id, Reader, Reject, Result, digest,
    note::{self, FieldBytes},
    registry::AllocationState,
    supply::{self, Allocation},
};
use ed25519_dalek::Signature;
use std::collections::{BTreeMap, BTreeSet};

pub const TRILLION: u64 = 1_000_000_000_000;
/// Supported bounded bootstrap encoding, not a candidate-count protocol policy.
pub const MAX_PLAN_BYTES: usize = 16 * 1024 * 1024;
/// Shared producer/storage encoding bound. A compact plan may expand into larger
/// protected-rights records; successful initialization must fit both boundaries.
pub const MAX_STATE_BYTES: usize = 16 * 1024 * 1024;
const STATE_HEADER_BYTES: usize =
    b"NAM-GENESIS-RIGHTS1".len() + 1 + 3 * 32 + 5 * 16 + 16 + 8 + 16 + 4 + 4 + 1;
const ENTITLEMENT_BYTES: usize = 32 + 36 + 32 + 32 + 1 + 8 + 1;
const LOCKED_BYTES: usize = 32 + 36 + 32 + 8 + 8 + 8 + 1 + 8 + 8 + 3 + 16 + 16;
const MAX_RECORDS: usize = 4096;
pub const MAX_METADATA: usize = 256;
pub const COMMISSION_SCALE: u32 = 1_000_000;
const PLAN_TAG: &[u8; 6] = b"NAMPD1";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AllocationKey {
    pub asset: Id,
    pub ordinal: u32,
}
impl AllocationKey {
    pub fn of(a: &Allocation) -> Self {
        Self {
            asset: a.asset,
            ordinal: a.ordinal,
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AllocationClass {
    PublicRecipient,
    PublicInventory,
    PeerLync,
    Token,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Schedule {
    pub origin_height: u64,
    pub interval_blocks: u64,
}
impl Schedule {
    pub fn validate(&self) -> Result<()> {
        if self.interval_blocks == 0 {
            return Err(Reject::Bounds);
        }
        self.height(45)?;
        Ok(())
    }
    pub fn height(&self, tranche: u64) -> Result<u64> {
        if tranche == 0 || tranche > 45 || self.interval_blocks == 0 {
            return Err(Reject::Bounds);
        }
        self.origin_height
            .checked_add(
                tranche
                    .checked_mul(self.interval_blocks)
                    .ok_or(Reject::Overflow)?,
            )
            .ok_or(Reject::Overflow)
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct Config {
    pub network: Id,
    pub campaign: Id,
    pub rules: Id,
    pub cutoff_policy: Id,
    pub finalizer: Id,
    pub protocol_self_bond_minimum: u64,
    pub schedule: Schedule,
    /// One adopted custody class for every allocation, in canonical declaration order.
    pub classes: Vec<AllocationClass>,
}
impl Config {
    fn encode(&self) -> Result<Vec<u8>> {
        for id in [self.network, self.campaign, self.rules, self.cutoff_policy] {
            if id == [0; 32] {
                return Err(Reject::Context);
            }
        }
        supply::key(self.finalizer)?;
        self.schedule.validate()?;
        if self.protocol_self_bond_minimum == 0 || self.classes.len() > supply::MAX_ALLOCATIONS {
            return Err(Reject::Bounds);
        }
        let mut b = Vec::new();
        for id in [
            self.network,
            self.campaign,
            self.rules,
            self.cutoff_policy,
            self.finalizer,
        ] {
            b.extend(id);
        }
        b.extend(self.protocol_self_bond_minimum.to_le_bytes());
        b.extend(self.schedule.origin_height.to_le_bytes());
        b.extend(self.schedule.interval_blocks.to_le_bytes());
        b.extend((self.classes.len() as u32).to_le_bytes());
        for c in &self.classes {
            b.push(match c {
                AllocationClass::PublicRecipient => 1,
                AllocationClass::PublicInventory => 2,
                AllocationClass::PeerLync => 3,
                AllocationClass::Token => 4,
            });
        }
        Ok(b)
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let network = r.array()?;
        let campaign = r.array()?;
        let rules = r.array()?;
        let cutoff_policy = r.array()?;
        let finalizer = r.array()?;
        let protocol_self_bond_minimum = r.u64()?;
        let schedule = Schedule {
            origin_height: r.u64()?,
            interval_blocks: r.u64()?,
        };
        let n = count(r, supply::MAX_ALLOCATIONS)?;
        let mut classes = Vec::with_capacity(n);
        for _ in 0..n {
            classes.push(match r.byte()? {
                1 => AllocationClass::PublicRecipient,
                2 => AllocationClass::PublicInventory,
                3 => AllocationClass::PeerLync,
                4 => AllocationClass::Token,
                _ => return Err(Reject::Encoding),
            });
        }
        let config = Self {
            network,
            campaign,
            rules,
            cutoff_policy,
            finalizer,
            protocol_self_bond_minimum,
            schedule,
            classes,
        };
        config.encode()?;
        Ok(config)
    }
}

pub fn stable_pool_id(network: Id, initial_admin: Id) -> Id {
    digest(b"NAM/DPoS/stable-pool/v1", &[&network, &initial_admin])
}
pub fn financial_commitment(pool: Id, owner: FieldBytes) -> Id {
    digest(
        b"NAM/DPoS/genesis-financial-owner/v1",
        &[&pool, &owner.bytes()],
    )
}
/// Bootstrap-only accepted registration. Nonzero revisions and retirement are
/// explicitly unsupported here; this does not impose lifetime commission rules.
#[derive(Clone, PartialEq, Eq)]
pub struct Registration {
    pub pool: Id,
    pub operator: Id,
    pub consensus: Id,
    pub financial_owner: FieldBytes,
    pub initial_commission: u32,
    pub commission: u32,
    pub maximum_commission: u32,
    pub self_bond_minimum: u64,
    pub metadata: String,
    pub sequence: u32,
    pub paused: bool,
    pub retired: bool,
}
impl Registration {
    /// Canonical public origin bytes; encoding alone grants no registration authority.
    pub fn encode(&self) -> Result<Vec<u8>> {
        supply::key(self.operator)?;
        supply::key(self.consensus)?;
        if self.operator == self.consensus || self.financial_owner.is_zero() {
            return Err(Reject::Authorization);
        }
        if self.sequence != 0 || self.retired {
            return Err(Reject::Shape);
        }
        if self.self_bond_minimum == 0
            || self.metadata.len() > MAX_METADATA
            || self.initial_commission > COMMISSION_SCALE
            || self.maximum_commission > COMMISSION_SCALE
            || self.commission > self.maximum_commission
            || self.commission > self.initial_commission
        {
            return Err(Reject::Bounds);
        }
        let mut b = Vec::new();
        b.extend(self.pool);
        b.extend(self.operator);
        b.extend(self.consensus);
        b.extend(self.financial_owner.bytes());
        b.extend(financial_commitment(self.pool, self.financial_owner));
        for n in [
            self.initial_commission,
            self.commission,
            self.maximum_commission,
            self.sequence,
        ] {
            b.extend(n.to_le_bytes());
        }
        b.extend(self.self_bond_minimum.to_le_bytes());
        crate::put_bytes(&mut b, self.metadata.as_bytes())?;
        b.extend([u8::from(self.paused), u8::from(self.retired)]);
        Ok(b)
    }
    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let pool = r.array()?;
        let operator = r.array()?;
        let consensus = r.array()?;
        let financial_owner = FieldBytes::new(r.array()?)?;
        let commitment = r.array()?;
        let initial_commission = r.u32()?;
        let commission = r.u32()?;
        let maximum_commission = r.u32()?;
        let sequence = r.u32()?;
        let self_bond_minimum = r.u64()?;
        let metadata = String::from_utf8(r.bytes(MAX_METADATA)?).map_err(|_| Reject::Encoding)?;
        let paused = boolean(r)?;
        let retired = boolean(r)?;
        let reg = Self {
            pool,
            operator,
            consensus,
            financial_owner,
            initial_commission,
            commission,
            maximum_commission,
            self_bond_minimum,
            metadata,
            sequence,
            paused,
            retired,
        };
        reg.encode()?;
        if commitment != financial_commitment(pool, financial_owner) {
            return Err(Reject::Authorization);
        }
        Ok(reg)
    }
    pub fn admin_message(&self, context: Id) -> Result<Id> {
        Ok(digest(
            b"NAM/DPoS/genesis-administration/v1",
            &[&context, &self.encode()?],
        ))
    }
    pub fn pop_message(&self, context: Id) -> Result<Id> {
        Ok(digest(
            b"NAM/DPoS/genesis-consensus-possession/NOT-A-VOTE/v1",
            &[&context, &self.encode()?],
        ))
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct SignedRegistration {
    pub registration: Registration,
    pub admin_signature: [u8; 64],
    pub consensus_pop: [u8; 64],
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    SelfBond,
    Delegation,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Leg {
    pub pool: Id,
    pub amount: u64,
    pub role: Role,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Instruction {
    pub allocation: AllocationKey,
    pub revision: u32,
    pub legs: Vec<Leg>,
}
impl Instruction {
    pub fn bonded_amount(&self) -> Result<u64> {
        self.legs.iter().try_fold(0u64, |n, leg| {
            n.checked_add(leg.amount).ok_or(Reject::Overflow)
        })
    }
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        self.bonded_amount()?;
        if self.revision == 0 || self.legs.len() > MAX_RECORDS {
            return Err(Reject::Bounds);
        }
        let mut b = Vec::new();
        put_key(&mut b, self.allocation);
        b.extend(self.revision.to_le_bytes());
        b.extend((self.legs.len() as u32).to_le_bytes());
        let mut previous = None;
        for l in &self.legs {
            if l.amount == 0 || previous.is_some_and(|p| p >= l.pool) {
                return Err(Reject::Encoding);
            }
            previous = Some(l.pool);
            b.extend(l.pool);
            b.extend(l.amount.to_le_bytes());
            b.push(role_byte(l.role));
        }
        Ok(b)
    }
    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let allocation = read_key(r)?;
        let revision = r.u32()?;
        let n = count(r, MAX_RECORDS)?;
        let mut legs = Vec::with_capacity(n);
        for _ in 0..n {
            legs.push(Leg {
                pool: r.array()?,
                amount: r.u64()?,
                role: match r.byte()? {
                    1 => Role::SelfBond,
                    2 => Role::Delegation,
                    _ => return Err(Reject::Encoding),
                },
            });
        }
        let i = Self {
            allocation,
            revision,
            legs,
        };
        i.encode()?;
        Ok(i)
    }
    pub fn message(&self, context: Id) -> Result<Id> {
        Ok(digest(
            b"NAM/DPoS/genesis-owner-instruction/v1",
            &[&context, &self.encode()?],
        ))
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct SignedInstruction {
    pub instruction: Instruction,
    pub evidence: OwnerEvidence,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Plan {
    pub config: Config,
    pub registrations: Vec<SignedRegistration>,
    pub instructions: Vec<SignedInstruction>,
    pub finalizer_signature: [u8; 64],
}
impl Plan {
    fn unsigned_bytes(&self) -> Result<Vec<u8>> {
        if self.registrations.len() > MAX_RECORDS || self.instructions.len() > MAX_RECORDS {
            return Err(Reject::Bounds);
        }
        let mut b = PLAN_TAG.to_vec();
        crate::put_bytes(&mut b, &self.config.encode()?)?;
        b.extend((self.registrations.len() as u32).to_le_bytes());
        let mut previous = None;
        for s in &self.registrations {
            if previous.is_some_and(|p| p >= s.registration.pool) {
                return Err(Reject::Encoding);
            }
            previous = Some(s.registration.pool);
            crate::put_bytes(&mut b, &s.registration.encode()?)?;
            b.extend(s.admin_signature);
            b.extend(s.consensus_pop);
        }
        b.extend((self.instructions.len() as u32).to_le_bytes());
        let mut previous = None;
        for s in &self.instructions {
            let key = (s.instruction.allocation, s.instruction.revision);
            if previous.is_some_and(|p| p >= key) {
                return Err(Reject::Encoding);
            }
            previous = Some(key);
            crate::put_bytes(&mut b, &s.instruction.encode()?)?;
            if s.evidence.proof.is_empty() || s.evidence.proof.len() > 65536 {
                return Err(Reject::Bounds);
            }
            crate::put_bytes(&mut b, &s.evidence.proof)?;
        }
        if b.len().checked_add(64).is_none_or(|n| n > MAX_PLAN_BYTES) {
            return Err(Reject::Bounds);
        }
        Ok(b)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut b = self.unsigned_bytes()?;
        b.extend(self.finalizer_signature);
        Ok(b)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_PLAN_BYTES {
            return Err(Reject::Bounds);
        }
        let mut r = Reader::new(bytes);
        if &r.array::<6>()? != PLAN_TAG {
            return Err(Reject::Encoding);
        }
        let config_bytes = r.bytes(MAX_PLAN_BYTES)?;
        let mut config_reader = Reader::new(&config_bytes);
        let config = Config::decode(&mut config_reader)?;
        config_reader.end()?;
        let n = count(&mut r, MAX_RECORDS)?;
        let mut registrations = Vec::with_capacity(n);
        for _ in 0..n {
            let b = r.bytes(512 + MAX_METADATA)?;
            let mut rr = Reader::new(&b);
            let registration = Registration::decode(&mut rr)?;
            rr.end()?;
            registrations.push(SignedRegistration {
                registration,
                admin_signature: r.array()?,
                consensus_pop: r.array()?,
            });
        }
        let n = count(&mut r, MAX_RECORDS)?;
        let mut instructions = Vec::with_capacity(n);
        for _ in 0..n {
            let b = r.bytes(44 + MAX_RECORDS * 41)?;
            let mut rr = Reader::new(&b);
            let instruction = Instruction::decode(&mut rr)?;
            rr.end()?;
            instructions.push(SignedInstruction {
                instruction,
                evidence: OwnerEvidence {
                    proof: r.bytes(65536)?,
                },
            });
        }
        let finalizer_signature = r.array()?;
        r.end()?;
        let p = Self {
            config,
            registrations,
            instructions,
            finalizer_signature,
        };
        if p.encode()? != bytes {
            return Err(Reject::Encoding);
        }
        Ok(p)
    }
    pub fn registration_context(
        &self,
        allocations: &AllocationState,
        proof: Id,
        policy: Id,
    ) -> Result<Id> {
        validate_declarations(&self.config, allocations, proof, policy)?;
        Ok(digest(
            b"NAM/DPoS/genesis-registration-context/v1",
            &[
                &self.config.encode()?,
                &allocations.bootstrap().encode()?,
                &supply::encode_registry(allocations.native(), allocations.tokens())?,
                &supply::encode_allocations(allocations.allocations())?,
                &proof,
                &policy,
                &OwnerArtifacts::profile(),
            ],
        ))
    }
    pub fn registry_root(
        &self,
        allocations: &AllocationState,
        proof: Id,
        policy: Id,
    ) -> Result<Id> {
        let context = self.registration_context(allocations, proof, policy)?;
        let mut b = Vec::new();
        b.extend((self.registrations.len() as u32).to_le_bytes());
        let mut previous = None;
        let mut operators = BTreeSet::new();
        let mut consensus = BTreeSet::new();
        for s in &self.registrations {
            let r = &s.registration;
            if previous.is_some_and(|p| p >= r.pool)
                || r.pool != stable_pool_id(self.config.network, r.operator)
            {
                return Err(Reject::Context);
            }
            previous = Some(r.pool);
            if r.operator == self.config.finalizer
                || r.consensus == self.config.finalizer
                || !operators.insert(r.operator)
                || !consensus.insert(r.consensus)
            {
                return Err(Reject::Authorization);
            }
            verify_signature(r.operator, r.admin_message(context)?, s.admin_signature)?;
            verify_signature(r.consensus, r.pop_message(context)?, s.consensus_pop)?;
            crate::put_bytes(&mut b, &r.encode()?)?;
        }
        if operators.iter().any(|k| consensus.contains(k)) {
            return Err(Reject::Authorization);
        }
        Ok(digest(b"NAM/DPoS/genesis-registry/v1", &[&context, &b]))
    }
    pub fn instruction_context(
        &self,
        allocations: &AllocationState,
        proof: Id,
        policy: Id,
    ) -> Result<Id> {
        Ok(digest(
            b"NAM/DPoS/genesis-instruction-context/v1",
            &[
                &self.registration_context(allocations, proof, policy)?,
                &self.registry_root(allocations, proof, policy)?,
            ],
        ))
    }
    /// Signs the adopted closed input set, not global receipt or cutoff timing.
    pub fn manifest_message(
        &self,
        allocations: &AllocationState,
        proof: Id,
        policy: Id,
    ) -> Result<Id> {
        Ok(digest(
            b"NAM/DPoS/genesis-finalize/v1",
            &[
                &self.instruction_context(allocations, proof, policy)?,
                &self.unsigned_bytes()?,
            ],
        ))
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Totals {
    pub liquid: u128,
    pub bonded: u128,
    pub locked: u128,
    pub issued: u128,
    pub future_unissued: u128,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Pool {
    pub registration: Registration,
    pub self_bond: u128,
    pub delegation: u128,
    pub selected: bool,
    pub power: u128,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Entitlement {
    pub identity: Id,
    pub allocation: AllocationKey,
    pub owner: FieldBytes,
    pub pool: Id,
    pub role: Role,
    pub amount: u64,
    pub consumed: bool,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Locked {
    pub identity: Id,
    pub allocation: AllocationKey,
    pub owner: FieldBytes,
    pub amount: u64,
    pub schedule: Schedule,
    pub last_observed_height: u64,
    pub eligible_tranches: u8,
    pub released_tranches: u8,
    pub redeemed_tranches: u8,
    pub released_amount: u128,
    pub redeemed_amount: u128,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Partition {
    liquid: Vec<Allocation>,
    state: Vec<u8>,
    dpos: bool,
    protocol_self_bond_minimum: Option<u64>,
    totals: Totals,
    pools: Vec<Pool>,
    entitlements: Vec<Entitlement>,
    locked: Option<Locked>,
}
pub fn state_digest(bytes: &[u8]) -> Id {
    digest(b"NAM/genesis-rights-state", &[bytes])
}
impl Partition {
    pub fn authenticate(
        bytes: &[u8],
        allocations: &AllocationState,
        proof: Id,
        policy: Id,
    ) -> Result<Self> {
        if bytes.is_empty() {
            let totals = Totals {
                liquid: allocations.native().genesis_issued,
                bonded: 0,
                locked: 0,
                issued: allocations.native().genesis_issued,
                future_unissued: supply::atoms(supply::FUTURE_CEC, allocations.native().precision)?,
            };
            let mut p = Self {
                liquid: allocations.allocations().to_vec(),
                state: Vec::new(),
                dpos: false,
                protocol_self_bond_minimum: None,
                totals,
                pools: Vec::new(),
                entitlements: Vec::new(),
                locked: None,
            };
            p.state = p.encode_state([0; 32], [0; 32], [0; 32])?;
            return Ok(p);
        }
        let plan = Plan::decode(bytes)?;
        let registration_context = plan.registration_context(allocations, proof, policy)?;
        let registry_root = plan.registry_root(allocations, proof, policy)?;
        let instruction_context = digest(
            b"NAM/DPoS/genesis-instruction-context/v1",
            &[&registration_context, &registry_root],
        );
        verify_signature(
            plan.config.finalizer,
            digest(
                b"NAM/DPoS/genesis-finalize/v1",
                &[&instruction_context, &plan.unsigned_bytes()?],
            ),
            plan.finalizer_signature,
        )?;
        let identity = digest(b"NAM/DPoS/genesis-plan/v1", &[bytes]);
        let mut pools = plan
            .registrations
            .iter()
            .map(|s| Pool {
                registration: s.registration.clone(),
                self_bond: 0,
                delegation: 0,
                selected: false,
                power: 0,
            })
            .collect::<Vec<_>>();
        let pool_index = pools
            .iter()
            .enumerate()
            .map(|(i, p)| (p.registration.pool, i))
            .collect::<BTreeMap<_, _>>();
        let allocation_index = allocations
            .allocations()
            .iter()
            .enumerate()
            .map(|(i, a)| (AllocationKey::of(a), i))
            .collect::<BTreeMap<_, _>>();
        // Derive verifier material once for the entire external-input boundary.
        let owner_artifacts = if plan.instructions.is_empty() {
            None
        } else {
            Some(OwnerArtifacts::derive()?)
        };
        let mut chosen = BTreeMap::new();
        let mut previous = None;
        for s in &plan.instructions {
            let i = &s.instruction;
            let key = (i.allocation, i.revision);
            if previous.is_some_and(|p| p >= key) {
                return Err(Reject::Encoding);
            }
            previous = Some(key);
            let index = *allocation_index.get(&i.allocation).ok_or(Reject::Context)?;
            let a = &allocations.allocations()[index];
            check_instruction(a, plan.config.classes[index], i, |pool| {
                pool_index
                    .get(&pool)
                    .map(|index| &pools[*index].registration)
            })?;
            owner_artifacts.as_ref().ok_or(Reject::Artifact)?.verify(
                a.owner,
                i.message(instruction_context)?,
                &s.evidence,
            )?;
            chosen.insert(i.allocation, i);
        }
        let mut liquid = Vec::new();
        let mut entitlements = Vec::new();
        let mut locked = None;
        let mut totals = Totals {
            liquid: 0,
            bonded: 0,
            locked: 0,
            issued: supply::GENESIS_CEC,
            future_unissued: supply::FUTURE_CEC,
        };
        for (index, a) in allocations.allocations().iter().enumerate() {
            let key = AllocationKey::of(a);
            let mut bonded = 0u64;
            if let Some(i) = chosen.get(&key) {
                for leg in &i.legs {
                    bonded = bonded.checked_add(leg.amount).ok_or(Reject::Overflow)?;
                    let pool =
                        &mut pools[*pool_index.get(&leg.pool).ok_or(Reject::Authorization)?];
                    let target = match leg.role {
                        Role::SelfBond => &mut pool.self_bond,
                        Role::Delegation => &mut pool.delegation,
                    };
                    *target = target
                        .checked_add(u128::from(leg.amount))
                        .ok_or(Reject::Overflow)?;
                    let mut provenance = Vec::new();
                    put_key(&mut provenance, key);
                    provenance.extend(a.owner.bytes());
                    provenance.extend(leg.pool);
                    provenance.push(role_byte(leg.role));
                    provenance.extend(leg.amount.to_le_bytes());
                    provenance.extend(i.revision.to_le_bytes());
                    entitlements.push(Entitlement {
                        identity: digest(
                            b"NAM/DPoS/genesis-entitlement/v1",
                            &[&identity, &provenance],
                        ),
                        allocation: key,
                        owner: a.owner,
                        pool: leg.pool,
                        role: leg.role,
                        amount: leg.amount,
                        consumed: false,
                    });
                }
            }
            let lock = if plan.config.classes[index] == AllocationClass::PeerLync {
                45 * TRILLION
            } else {
                0
            };
            let amount = a
                .amount
                .checked_sub(bonded)
                .and_then(|n| n.checked_sub(lock))
                .ok_or(Reject::Overflow)?;
            if amount > 0 {
                liquid.push(Allocation {
                    ordinal: a.ordinal,
                    asset: a.asset,
                    owner: a.owner,
                    amount,
                });
            }
            if a.asset == note::NATIVE {
                totals.liquid = totals
                    .liquid
                    .checked_add(u128::from(amount))
                    .ok_or(Reject::Overflow)?;
                totals.bonded = totals
                    .bonded
                    .checked_add(u128::from(bonded))
                    .ok_or(Reject::Overflow)?;
                totals.locked = totals
                    .locked
                    .checked_add(u128::from(lock))
                    .ok_or(Reject::Overflow)?;
            }
            if lock > 0 {
                let mut provenance = Vec::new();
                put_key(&mut provenance, key);
                provenance.extend(a.owner.bytes());
                provenance.extend(lock.to_le_bytes());
                locked = Some(Locked {
                    identity: digest(b"NAM/DPoS/genesis-locked/v1", &[&identity, &provenance]),
                    allocation: key,
                    owner: a.owner,
                    amount: lock,
                    schedule: plan.config.schedule,
                    last_observed_height: plan.config.schedule.origin_height,
                    eligible_tranches: 0,
                    released_tranches: 0,
                    redeemed_tranches: 0,
                    released_amount: 0,
                    redeemed_amount: 0,
                });
            }
        }
        if totals
            .liquid
            .checked_add(totals.bonded)
            .and_then(|n| n.checked_add(totals.locked))
            != Some(supply::GENESIS_CEC)
            || totals.locked != u128::from(45 * TRILLION)
        {
            return Err(Reject::Bounds);
        }
        let mut eligible = Vec::new();
        for (index, pool) in pools.iter_mut().enumerate() {
            pool.power = pool
                .self_bond
                .checked_add(pool.delegation)
                .ok_or(Reject::Overflow)?;
            if pool.power > i64::MAX as u128 {
                return Err(Reject::Bounds);
            }
            if !pool.registration.paused
                && pool.self_bond
                    >= u128::from(
                        pool.registration
                            .self_bond_minimum
                            .max(plan.config.protocol_self_bond_minimum),
                    )
                && pool.power > 0
            {
                eligible.push(index);
            }
        }
        eligible.sort_by(|a, b| {
            pools[*b].power.cmp(&pools[*a].power).then_with(|| {
                pools[*a]
                    .registration
                    .pool
                    .cmp(&pools[*b].registration.pool)
            })
        });
        eligible.truncate(32);
        let selected_power = eligible.iter().try_fold(0u128, |n, i| {
            n.checked_add(pools[*i].power).ok_or(Reject::Overflow)
        })?;
        if eligible.is_empty() || selected_power > (i64::MAX / 8) as u128 {
            return Err(Reject::Bounds);
        }
        for index in eligible {
            pools[index].selected = true;
        }
        let mut p = Self {
            liquid,
            state: Vec::new(),
            dpos: true,
            protocol_self_bond_minimum: Some(plan.config.protocol_self_bond_minimum),
            totals,
            pools,
            entitlements,
            locked,
        };
        p.state = p.encode_state(identity, registry_root, instruction_context)?;
        Ok(p)
    }
    pub fn liquid_allocations(&self) -> &[Allocation] {
        &self.liquid
    }
    pub fn state_bytes(&self) -> &[u8] {
        &self.state
    }
    pub fn state_digest(&self) -> Id {
        state_digest(&self.state)
    }
    pub fn is_dpos(&self) -> bool {
        self.dpos
    }
    /// Immutable minimum from the authenticated genesis plan. Runtime callers
    /// cannot choose a different floor from the one signed at initialization.
    pub fn protocol_self_bond_minimum(&self) -> Option<u64> {
        self.protocol_self_bond_minimum
    }
    pub fn totals(&self) -> &Totals {
        &self.totals
    }
    pub fn pools(&self) -> &[Pool] {
        &self.pools
    }
    pub fn entitlements(&self) -> &[Entitlement] {
        &self.entitlements
    }
    pub fn locked(&self) -> Option<&Locked> {
        self.locked.as_ref()
    }
    fn encoded_state_size(&self) -> Result<usize> {
        u32::try_from(self.pools.len()).map_err(|_| Reject::Bounds)?;
        u32::try_from(self.entitlements.len()).map_err(|_| Reject::Bounds)?;
        let rights = self
            .entitlements
            .len()
            .checked_mul(ENTITLEMENT_BYTES)
            .ok_or(Reject::Bounds)?;
        let mut size = STATE_HEADER_BYTES
            .checked_add(rights)
            .ok_or(Reject::Bounds)?;
        if self.locked.is_some() {
            size = size.checked_add(LOCKED_BYTES).ok_or(Reject::Bounds)?;
        }
        if size > MAX_STATE_BYTES {
            return Err(Reject::Bounds);
        }
        for pool in &self.pools {
            let registration_size = pool.registration.encode()?.len();
            size = size
                .checked_add(4 + registration_size + 3 * 16 + 1)
                .ok_or(Reject::Bounds)?;
            if size > MAX_STATE_BYTES {
                return Err(Reject::Bounds);
            }
        }
        Ok(size)
    }
    fn encode_state(&self, plan: Id, registry: Id, instructions: Id) -> Result<Vec<u8>> {
        // Check the complete expansion before allocating its output buffer.
        let expected_size = self.encoded_state_size()?;
        let mut b = Vec::with_capacity(expected_size);
        b.extend(b"NAM-GENESIS-RIGHTS1");
        b.push(u8::from(self.dpos));
        for id in [plan, registry, instructions] {
            b.extend(id);
        }
        for n in [
            self.totals.liquid,
            self.totals.bonded,
            self.totals.locked,
            self.totals.issued,
            self.totals.future_unissued,
        ] {
            b.extend(n.to_le_bytes());
        }
        // No genesis fee holding, subsidy count, or cumulative subsidy is issued.
        b.extend(0u128.to_le_bytes());
        b.extend(0u64.to_le_bytes());
        b.extend(0u128.to_le_bytes());
        b.extend((self.pools.len() as u32).to_le_bytes());
        for p in &self.pools {
            crate::put_bytes(&mut b, &p.registration.encode()?)?;
            b.extend(p.self_bond.to_le_bytes());
            b.extend(p.delegation.to_le_bytes());
            b.extend(p.power.to_le_bytes());
            b.push(u8::from(p.selected));
        }
        b.extend((self.entitlements.len() as u32).to_le_bytes());
        for e in &self.entitlements {
            b.extend(e.identity);
            put_key(&mut b, e.allocation);
            b.extend(e.owner.bytes());
            b.extend(e.pool);
            b.push(role_byte(e.role));
            b.extend(e.amount.to_le_bytes());
            b.push(u8::from(e.consumed));
        }
        b.push(u8::from(self.locked.is_some()));
        if let Some(l) = &self.locked {
            b.extend(l.identity);
            put_key(&mut b, l.allocation);
            b.extend(l.owner.bytes());
            b.extend(l.amount.to_le_bytes());
            b.extend(l.schedule.origin_height.to_le_bytes());
            b.extend(l.schedule.interval_blocks.to_le_bytes());
            b.push(45);
            b.extend(TRILLION.to_le_bytes());
            b.extend(l.last_observed_height.to_le_bytes());
            b.extend([
                l.eligible_tranches,
                l.released_tranches,
                l.redeemed_tranches,
            ]);
            b.extend(l.released_amount.to_le_bytes());
            b.extend(l.redeemed_amount.to_le_bytes());
        }
        if b.len() != expected_size {
            return Err(Reject::Encoding);
        }
        Ok(b)
    }
}
fn validate_declarations(
    config: &Config,
    state: &AllocationState,
    proof: Id,
    policy: Id,
) -> Result<()> {
    config.encode()?;
    if config.network != state.bootstrap().network
        || state.native().precision != 0
        || state.bootstrap().native_precision != 0
        || proof == [0; 32]
        || policy == [0; 32]
        || config.classes.len() != state.allocations().len()
    {
        return Err(Reject::Context);
    }
    let mut public = 0u128;
    let mut peer = 0u128;
    let mut peers = 0usize;
    for (a, class) in state.allocations().iter().zip(&config.classes) {
        match class {
            AllocationClass::PublicRecipient | AllocationClass::PublicInventory
                if a.asset == note::NATIVE =>
            {
                public = public
                    .checked_add(u128::from(a.amount))
                    .ok_or(Reject::Overflow)?
            }
            AllocationClass::PeerLync if a.asset == note::NATIVE => {
                peer = peer
                    .checked_add(u128::from(a.amount))
                    .ok_or(Reject::Overflow)?;
                peers += 1;
            }
            AllocationClass::Token if a.asset != note::NATIVE => {}
            _ => return Err(Reject::Context),
        }
    }
    if public != 150 * u128::from(TRILLION)
        || peer != 50 * u128::from(TRILLION)
        || peers != 1
        || state.native().genesis_issued != supply::GENESIS_CEC
        || state.native().future_issued != 0
        || state.native().burned != 0
        || state.native().eligible_rewards != 0
    {
        return Err(Reject::Bounds);
    }
    Ok(())
}
/// Shared pre-genesis admission and final partition economic checks. The caller
/// supplies its already selected registration index; owner proof verification
/// remains at each external-input boundary.
pub(crate) fn check_instruction<'a>(
    allocation: &Allocation,
    class: AllocationClass,
    instruction: &Instruction,
    pool: impl Fn(Id) -> Option<&'a Registration>,
) -> Result<()> {
    if allocation.asset != note::NATIVE || AllocationKey::of(allocation) != instruction.allocation {
        return Err(Reject::Authorization);
    }
    let mut bonded = 0u64;
    for leg in &instruction.legs {
        let registration = pool(leg.pool).ok_or(Reject::Authorization)?;
        if leg.role == Role::SelfBond && registration.financial_owner != allocation.owner {
            return Err(Reject::Authorization);
        }
        bonded = bonded.checked_add(leg.amount).ok_or(Reject::Overflow)?;
    }
    let unlocked = if class == AllocationClass::PeerLync {
        5 * TRILLION
    } else {
        allocation.amount
    };
    if bonded > unlocked
        || (class == AllocationClass::PublicInventory && !instruction.legs.is_empty())
    {
        return Err(Reject::Authorization);
    }
    Ok(())
}

fn verify_signature(key: Id, message: Id, signature: [u8; 64]) -> Result<()> {
    supply::key(key)?
        .verify_strict(&message, &Signature::from_bytes(&signature))
        .map_err(|_| Reject::Authorization)
}
fn count(r: &mut Reader<'_>, max: usize) -> Result<usize> {
    let n = r.u32()? as usize;
    if n > max { Err(Reject::Bounds) } else { Ok(n) }
}
fn boolean(r: &mut Reader<'_>) -> Result<bool> {
    match r.byte()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Reject::Encoding),
    }
}
fn put_key(b: &mut Vec<u8>, key: AllocationKey) {
    b.extend(key.asset);
    b.extend(key.ordinal.to_le_bytes());
}
fn read_key(r: &mut Reader<'_>) -> Result<AllocationKey> {
    Ok(AllocationKey {
        asset: r.array()?,
        ordinal: r.u32()?,
    })
}
fn role_byte(role: Role) -> u8 {
    match role {
        Role::SelfBond => 1,
        Role::Delegation => 2,
    }
}

mod owner_gadget {
    // Minimal local adapter for the genesis owner-knowledge relation.
    use ff::{Field, PrimeField};
    use halo2_gadgets::poseidon::{
        Hash, Pow5Chip, Pow5Config,
        primitives::{ConstantLength, P128Pow5T3},
    };
    use halo2_proofs::{
        circuit::{AssignedCell, Layouter, Value},
        plonk::{Advice, Column, ConstraintSystem, Error, Instance, Selector},
        poly::Rotation,
    };
    use pasta_curves::Fp;
    pub(crate) type Cell = AssignedCell<Fp, Fp>;
    #[derive(Clone, Debug)]
    pub(crate) struct Config {
        a: [Column<Advice>; 4],
        pub(crate) instance: Column<Instance>,
        mac: Selector,
        range: Selector,
        poseidon: Pow5Config<Fp, 3, 2>,
    }
    impl Config {
        pub(crate) fn configure(m: &mut ConstraintSystem<Fp>) -> Self {
            let a = std::array::from_fn(|_| m.advice_column());
            let instance = m.instance_column();
            m.enable_equality(instance);
            for c in a {
                m.enable_equality(c);
            }
            let fixed = m.fixed_column();
            m.enable_constant(fixed);
            let mac = m.selector();
            m.create_gate("out=a*b+c", |m| {
                let s = m.query_selector(mac);
                let v = a.map(|c| m.query_advice(c, Rotation::cur()));
                vec![s * (v[3].clone() - v[0].clone() * v[1].clone() - v[2].clone())]
            });
            let range = m.selector();
            m.create_gate("binary range", |m| {
                let s = m.query_selector(range);
                let x = m.query_advice(a[0], Rotation::cur());
                let bit = m.query_advice(a[1], Rotation::cur());
                let next = m.query_advice(a[0], Rotation::next());
                vec![
                    s.clone()
                        * bit.clone()
                        * (bit.clone() - halo2_proofs::plonk::Expression::Constant(Fp::ONE)),
                    s * (next - x.clone() - x - bit),
                ]
            });
            let state = std::array::from_fn(|_| m.advice_column());
            let partial = m.advice_column();
            let ra = std::array::from_fn(|_| m.fixed_column());
            let rb = std::array::from_fn(|_| m.fixed_column());
            let poseidon = Pow5Chip::configure::<P128Pow5T3>(m, state, partial, ra, rb);
            Self {
                a,
                instance,
                mac,
                range,
                poseidon,
            }
        }
        pub(crate) fn load(&self, l: &mut impl Layouter<Fp>, v: Value<Fp>) -> Result<Cell, Error> {
            l.assign_region(
                || "private",
                |mut r| r.assign_advice(|| "value", self.a[0], 0, || v),
            )
        }
        pub(crate) fn constant(&self, l: &mut impl Layouter<Fp>, v: Fp) -> Result<Cell, Error> {
            l.assign_region(
                || "constant",
                |mut r| r.assign_advice_from_constant(|| "constant", self.a[0], 0, v),
            )
        }
        pub(crate) fn equal(
            &self,
            l: &mut impl Layouter<Fp>,
            a: &Cell,
            b: &Cell,
        ) -> Result<(), Error> {
            l.assign_region(|| "equal", |mut r| r.constrain_equal(a.cell(), b.cell()))
        }
        pub(crate) fn mac(
            &self,
            l: &mut impl Layouter<Fp>,
            a: &Cell,
            b: &Cell,
            c: &Cell,
        ) -> Result<Cell, Error> {
            l.assign_region(
                || "mac",
                |mut r| {
                    self.mac.enable(&mut r, 0)?;
                    for (i, v) in [a, b, c].iter().enumerate() {
                        v.copy_advice(|| "operand", &mut r, self.a[i], 0)?;
                    }
                    r.assign_advice(
                        || "result",
                        self.a[3],
                        0,
                        || a.value().copied() * b.value() + c.value(),
                    )
                },
            )
        }
        pub(crate) fn mul(
            &self,
            l: &mut impl Layouter<Fp>,
            a: &Cell,
            b: &Cell,
        ) -> Result<Cell, Error> {
            let z = self.constant(l, Fp::ZERO)?;
            self.mac(l, a, b, &z)
        }
        pub(crate) fn nonzero(&self, l: &mut impl Layouter<Fp>, a: &Cell) -> Result<(), Error> {
            let inv = self.load(l, a.value().map(|a| a.invert().unwrap_or(Fp::ZERO)))?;
            let p = self.mul(l, a, &inv)?;
            let one = self.constant(l, Fp::ONE)?;
            self.equal(l, &p, &one)
        }
        pub(crate) fn range(
            &self,
            l: &mut impl Layouter<Fp>,
            a: &Cell,
            bits: usize,
        ) -> Result<(), Error> {
            l.assign_region(
                || "unsigned range",
                |mut r| {
                    let mut acc =
                        r.assign_advice_from_constant(|| "zero", self.a[0], 0, Fp::ZERO)?;
                    for row in 0..bits {
                        self.range.enable(&mut r, row)?;
                        let v = a.value().map(|v| {
                            let b = v.to_repr();
                            let bit = bits - 1 - row;
                            Fp::from(((b[bit / 8] >> (bit % 8)) & 1) as u64)
                        });
                        r.assign_advice(|| "bit", self.a[1], row, || v)?;
                        acc = r.assign_advice(
                            || "acc",
                            self.a[0],
                            row + 1,
                            || acc.value().map(|v| *v + *v) + v,
                        )?;
                    }
                    r.constrain_equal(acc.cell(), a.cell())
                },
            )
        }
        pub(crate) fn hash<const N: usize>(
            &self,
            l: &mut impl Layouter<Fp>,
            x: [Cell; N],
        ) -> Result<Cell, Error> {
            Hash::<_, _, P128Pow5T3, ConstantLength<N>, 3, 2>::init(
                Pow5Chip::construct(self.poseidon.clone()),
                l.namespace(|| "hash init"),
            )?
            .hash(l.namespace(|| "hash"), x)
        }
    }
}

// Genuine owner knowledge for preparation data; never a native payment proof.
use ff::Field;
use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    plonk::{Circuit, ConstraintSystem, Error},
};
use halo2_proofs::{
    plonk::{
        ProvingKey, SingleVerifier, VerifyingKey, create_proof, keygen_pk, keygen_vk, verify_proof,
    },
    poly::commitment::Params,
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};
use owner_gadget::Config as OwnerConfig;
use pasta_curves::{Fp, vesta};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::io::Cursor;

const OWNER_K: u32 = 10;
#[derive(Clone)]
struct OwnerCircuit {
    secret: Fp,
    public: Vec<Fp>,
    unknown: bool,
}
impl Circuit<Fp> for OwnerCircuit {
    type Config = OwnerConfig;
    type FloorPlanner = SimpleFloorPlanner;
    fn without_witnesses(&self) -> Self {
        Self {
            unknown: true,
            ..self.clone()
        }
    }
    fn configure(meta: &mut ConstraintSystem<Fp>) -> OwnerConfig {
        OwnerConfig::configure(meta)
    }
    fn synthesize(
        &self,
        c: OwnerConfig,
        mut l: impl Layouter<Fp>,
    ) -> std::result::Result<(), Error> {
        let value = |v| {
            if self.unknown {
                Value::unknown()
            } else {
                Value::known(v)
            }
        };
        let s = c.load(&mut l, value(self.secret))?;
        c.nonzero(&mut l, &s)?;
        let tag = c.constant(&mut l, Fp::from(note::OWNER_TAG))?;
        let owner = c.hash(&mut l, [tag, s])?;
        l.constrain_instance(owner.cell(), c.instance, 0)?;
        // All four digest/profile limbs enter the circuit and transcript. They
        // cannot be retargeted without a fresh owner-knowledge proof.
        for (i, v) in self.public.iter().enumerate().skip(1) {
            let x = c.load(&mut l, value(*v))?;
            c.range(&mut l, &x, 128)?;
            l.constrain_instance(x.cell(), c.instance, i)?;
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct OwnerEvidence {
    pub proof: Vec<u8>,
}
pub struct OwnerArtifacts {
    params: Params<vesta::Affine>,
    pk: ProvingKey<vesta::Affine>,
    vk: VerifyingKey<vesta::Affine>,
}
impl OwnerArtifacts {
    pub fn profile() -> Id {
        digest(
            b"NAM/DPoS/genesis-owner-authorization/v1",
            &[
                include_bytes!("genesis_partition.rs"),
                include_bytes!("../Cargo.toml"),
                include_bytes!("../../../Cargo.lock"),
                include_bytes!("note.rs"),
            ],
        )
    }
    fn public(owner: FieldBytes, instruction: Id) -> Vec<Fp> {
        let mut p = vec![owner.field()];
        p.extend(note::asset_limbs(instruction));
        p.extend(note::asset_limbs(Self::profile()));
        p
    }
    pub fn derive() -> Result<Self> {
        let params = Params::new(OWNER_K);
        let circuit = OwnerCircuit {
            secret: Fp::ONE,
            public: Self::public(FieldBytes::from_field(note::owner_hash(Fp::ONE)), [1; 32]),
            unknown: false,
        };
        let vk = keygen_vk(&params, &circuit).map_err(|_| Reject::Artifact)?;
        let pk = keygen_pk(&params, vk.clone(), &circuit).map_err(|_| Reject::Artifact)?;
        Ok(Self { params, pk, vk })
    }
    pub fn prove(&self, secret: Fp, instruction: Id) -> Result<OwnerEvidence> {
        let owner = FieldBytes::from_field(note::owner(secret).map_err(|_| Reject::Authorization)?);
        let public = Self::public(owner, instruction);
        let c = OwnerCircuit {
            secret,
            public: public.clone(),
            unknown: false,
        };
        let mut t = Blake2bWrite::<_, vesta::Affine, Challenge255<_>>::init(vec![]);
        create_proof(
            &self.params,
            &self.pk,
            &[c],
            &[&[public.as_slice()]],
            UnwrapErr(SysRng),
            &mut t,
        )
        .map_err(|_| Reject::Proof)?;
        Ok(OwnerEvidence {
            proof: t.finalize(),
        })
    }
    pub fn verify(
        &self,
        owner: FieldBytes,
        instruction: Id,
        evidence: &OwnerEvidence,
    ) -> Result<()> {
        if owner.is_zero() || evidence.proof.is_empty() || evidence.proof.len() > 65536 {
            return Err(Reject::Encoding);
        }
        let public = Self::public(owner, instruction);
        let mut cursor = Cursor::new(evidence.proof.as_slice());
        let mut transcript = Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(&mut cursor);
        verify_proof(
            &self.params,
            &self.vk,
            SingleVerifier::new(&self.params),
            &[&[public.as_slice()]],
            &mut transcript,
        )
        .map_err(|_| Reject::Authorization)?;
        drop(transcript);
        if cursor.position() != evidence.proof.len() as u64 {
            return Err(Reject::Encoding);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn signing_key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }
    fn public_key(n: u8) -> Id {
        signing_key(n).verifying_key().to_bytes()
    }
    fn registration() -> Registration {
        Registration {
            pool: stable_pool_id([1; 32], public_key(1)),
            operator: public_key(1),
            consensus: public_key(2),
            financial_owner: FieldBytes::from_field(Fp::from(7)),
            initial_commission: 100_000,
            commission: 80_000,
            maximum_commission: 150_000,
            self_bond_minimum: 1,
            metadata: String::new(),
            sequence: 0,
            paused: false,
            retired: false,
        }
    }
    fn empty_plan() -> Plan {
        Plan {
            config: Config {
                network: [1; 32],
                campaign: [2; 32],
                rules: [3; 32],
                cutoff_policy: [4; 32],
                finalizer: public_key(3),
                protocol_self_bond_minimum: 1,
                schedule: Schedule {
                    origin_height: 0,
                    interval_blocks: 1,
                },
                classes: Vec::new(),
            },
            registrations: Vec::new(),
            instructions: Vec::new(),
            finalizer_signature: [0; 64],
        }
    }
    #[test]
    fn schedule_and_instruction_boundaries() {
        assert!(
            Schedule {
                origin_height: 10,
                interval_blocks: 2
            }
            .height(45)
                == Ok(100)
        );
        assert!(
            Schedule {
                origin_height: 0,
                interval_blocks: 0
            }
            .validate()
            .is_err()
        );
        assert!(
            Schedule {
                origin_height: u64::MAX,
                interval_blocks: 1
            }
            .validate()
            .is_err()
        );
        assert!(
            Schedule {
                origin_height: 0,
                interval_blocks: u64::MAX
            }
            .validate()
            .is_err()
        );
        let mut i = Instruction {
            allocation: AllocationKey {
                asset: note::NATIVE,
                ordinal: 0,
            },
            revision: 1,
            legs: vec![Leg {
                pool: [1; 32],
                amount: 10,
                role: Role::Delegation,
            }],
        };
        assert!(i.bonded_amount() == Ok(10));
        let message = i.message([3; 32]).unwrap();
        i.legs[0].role = Role::SelfBond;
        assert!(i.message([3; 32]).unwrap() != message);
        i.legs.push(i.legs[0].clone());
        assert!(i.encode().is_err());
        i.legs[0].amount = u64::MAX;
        i.legs[1].pool = [2; 32];
        i.legs[1].amount = 1;
        assert!(i.encode() == Err(Reject::Overflow));
        i.legs.clear();
        i.revision = 0;
        assert!(i.encode().is_err());
    }
    #[test]
    fn registration_authority_domains_and_bootstrap_scope() {
        let mut r = registration();
        let context = [9; 32];
        // A maximum above initial is harmless: current is bounded by both. No
        // initial==maximum fixture requirement becomes production policy.
        assert!(r.encode().is_ok());
        let admin = r.admin_message(context).unwrap();
        let pop = r.pop_message(context).unwrap();
        assert!(admin != pop);
        let sig = signing_key(1).sign(&admin).to_bytes();
        assert!(verify_signature(r.operator, admin, sig).is_ok());
        assert!(verify_signature(r.consensus, admin, sig).is_err());
        assert!(verify_signature(r.operator, pop, sig).is_err());
        assert!(r.admin_message([8; 32]).unwrap() != admin);
        r.financial_owner = FieldBytes::from_field(Fp::from(8));
        assert!(r.admin_message(context).unwrap() != admin);
        r.sequence = 1;
        assert!(r.encode().is_err());
        r.sequence = 0;
        r.retired = true;
        assert!(r.encode().is_err());
        r.retired = false;
        r.consensus = r.operator;
        assert!(r.encode().is_err());
        r = registration();
        r.commission = r.initial_commission + 1;
        assert!(r.encode().is_err());
        r = registration();
        r.maximum_commission = r.commission - 1;
        assert!(r.encode().is_err());
    }
    #[test]
    fn canonical_decoder_refuses_extensions_and_duplicates() {
        let mut p = empty_plan();
        let bytes = p.encode().unwrap();
        assert!(Plan::decode(&bytes).unwrap() == p);
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(Plan::decode(&trailing).is_err());
        assert!(Plan::decode(&bytes[..bytes.len() - 1]).is_err());
        assert!(Plan::decode(b"NAMPD2").is_err());
        assert!(Plan::decode(&vec![0; MAX_PLAN_BYTES + 1]).is_err());
        let mut bad = bytes.clone();
        bad[6..10].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Plan::decode(&bad).is_err());
        let signed = SignedRegistration {
            registration: registration(),
            admin_signature: [0; 64],
            consensus_pop: [0; 64],
        };
        p.registrations = vec![signed.clone(), signed];
        assert!(p.encode().is_err());
        p.registrations.clear();
        let i = SignedInstruction {
            instruction: Instruction {
                allocation: AllocationKey {
                    asset: note::NATIVE,
                    ordinal: 0,
                },
                revision: 1,
                legs: Vec::new(),
            },
            evidence: OwnerEvidence { proof: vec![1] },
        };
        p.instructions = vec![i.clone(), i.clone()];
        assert!(p.encode().is_err());
        p.instructions[1].instruction.legs = vec![Leg {
            pool: [7; 32],
            amount: 1,
            role: Role::Delegation,
        }];
        assert!(p.encode().is_err());
        p.instructions = vec![i];
        assert!(Plan::decode(&p.encode().unwrap()).unwrap() == p);
    }
    #[test]
    fn state_encoding_refuses_expansion_beyond_storage_bound() {
        let mut partition = Partition {
            liquid: Vec::new(),
            state: Vec::new(),
            dpos: false,
            protocol_self_bond_minimum: None,
            totals: Totals {
                liquid: 0,
                bonded: 0,
                locked: 0,
                issued: 0,
                future_unissued: 0,
            },
            pools: Vec::new(),
            entitlements: Vec::new(),
            locked: None,
        };
        assert!(
            partition
                .encode_state([0; 32], [0; 32], [0; 32])
                .unwrap()
                .len()
                == STATE_HEADER_BYTES
        );
        let entitlement = Entitlement {
            identity: [1; 32],
            allocation: AllocationKey {
                asset: note::NATIVE,
                ordinal: 0,
            },
            owner: FieldBytes::from_field(Fp::from(7)),
            pool: [2; 32],
            role: Role::Delegation,
            amount: 1,
            consumed: false,
        };
        partition.pools.push(Pool {
            registration: registration(),
            self_bond: 1,
            delegation: 1,
            selected: true,
            power: 2,
        });
        partition.entitlements.push(entitlement.clone());
        partition.locked = Some(Locked {
            identity: [3; 32],
            allocation: entitlement.allocation,
            owner: entitlement.owner,
            amount: 45 * TRILLION,
            schedule: Schedule {
                origin_height: 10,
                interval_blocks: 2,
            },
            last_observed_height: 10,
            eligible_tranches: 0,
            released_tranches: 0,
            redeemed_tranches: 0,
            released_amount: 0,
            redeemed_amount: 0,
        });
        let expected = STATE_HEADER_BYTES
            + 4
            + registration().encode().unwrap().len()
            + 3 * 16
            + 1
            + ENTITLEMENT_BYTES
            + LOCKED_BYTES;
        assert!(
            partition
                .encode_state([1; 32], [2; 32], [3; 32])
                .unwrap()
                .len()
                == expected
        );
        // No proofs or large output allocation: exercise the actual emitter's
        // checked expansion refusal with synthetic in-memory rights.
        partition
            .entitlements
            .resize(MAX_STATE_BYTES / ENTITLEMENT_BYTES + 1, entitlement);
        assert!(partition.encode_state([1; 32], [2; 32], [3; 32]) == Err(Reject::Bounds));
    }
}
