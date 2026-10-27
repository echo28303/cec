//! Authenticated preparation DATA, never a second initializer or monetary ledger.
//! Independent configuration and finalization pins are selected by the consumer.
use crate::{
    Id, Reject, Result, digest,
    owner_auth::{OwnerArtifacts, OwnerEvidence},
    registry::{Funded, Registry, Selected},
};
use cec_nam::{
    note::{self, FieldBytes},
    supply::{self, Allocation},
};
use ed25519_dalek::Signature;
use std::collections::{BTreeMap, BTreeSet};

pub const TRILLION: u64 = 1_000_000_000_000;
fn native_supply() -> supply::NativeSupply {
    supply::NativeSupply {
        precision: 0,
        genesis_issued: supply::GENESIS_CEC,
        future_issued: 0,
        burned: 0,
        eligible_rewards: 0,
    }
}
const MAX_REVISIONS: u32 = 64;
const MAX_LEGS: usize = 64;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocationClass {
    PublicRecipient,
    PublicInventory,
    PeerLync,
    Token,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    pub origin_height: u64,
    pub interval_blocks: u64,
}
impl Schedule {
    pub fn validate(self) -> Result<()> {
        if self.interval_blocks == 0 {
            return Err(Reject::Bounds);
        }
        self.height(45)?;
        Ok(())
    }
    pub fn height(self, n: u64) -> Result<u64> {
        if n == 0 || n > 45 || self.interval_blocks == 0 {
            return Err(Reject::Bounds);
        }
        self.origin_height
            .checked_add(n.checked_mul(self.interval_blocks).ok_or(Reject::Bounds)?)
            .ok_or(Reject::Bounds)
    }
}
/// These are independent selected configuration inputs, never fields of a sender
/// instruction or a self-selected genesis artifact. Exact digest is pinned again
/// at plan adoption, following NAM's separate-trust pattern.
#[derive(Clone, PartialEq, Eq)]
pub struct PreparationConfig {
    pub network: Id,
    pub campaign: Id,
    pub profile: Id,
    pub rules: Id,
    pub cutoff_policy: Id,
    pub finalizer: Id,
    pub registry_context: Id,
    pub allocations_digest: Id,
    pub token_records_digest: Id,
    pub classes: BTreeMap<AllocationKey, AllocationClass>,
    pub schedule: Schedule,
}
impl PreparationConfig {
    pub fn encode(&self) -> Result<Vec<u8>> {
        supply::key(self.finalizer).map_err(|_| Reject::Authorization)?;
        self.schedule.validate()?;
        if self.classes.len() > supply::MAX_ALLOCATIONS
            || [
                self.network,
                self.campaign,
                self.profile,
                self.rules,
                self.cutoff_policy,
                self.registry_context,
            ]
            .contains(&[0; 32])
        {
            return Err(Reject::Bounds);
        }
        let mut b = b"DPoS-PREP1".to_vec();
        for x in [
            self.network,
            self.campaign,
            self.profile,
            self.rules,
            self.cutoff_policy,
            self.finalizer,
            self.registry_context,
            self.allocations_digest,
            self.token_records_digest,
        ] {
            b.extend(x);
        }
        framed(
            &mut b,
            &native_supply().encode().map_err(|_| Reject::Encoding)?,
        );
        b.extend(self.schedule.origin_height.to_le_bytes());
        b.extend(self.schedule.interval_blocks.to_le_bytes());
        b.extend((self.classes.len() as u32).to_le_bytes());
        for (k, c) in &self.classes {
            key_bytes(&mut b, *k);
            b.push(match c {
                AllocationClass::PublicRecipient => 1,
                AllocationClass::PublicInventory => 2,
                AllocationClass::PeerLync => 3,
                AllocationClass::Token => 4,
            });
        }
        Ok(b)
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(b"DPoS/S03/preparation", &[&self.encode()?]))
    }
}
pub fn allocations_digest(a: &[Allocation]) -> Result<Id> {
    Ok(digest(
        b"DPoS/S03/entitlements",
        &[&supply::encode_allocations(a).map_err(|_| Reject::Encoding)?],
    ))
}
pub fn token_records_digest(records: &[Vec<u8>]) -> Result<Id> {
    let b = encode_tokens(records)?;
    Ok(digest(b"DPoS/S03/token-records", &[&b]))
}
fn encode_tokens(records: &[Vec<u8>]) -> Result<Vec<u8>> {
    if records.len() > supply::MAX_TOKENS {
        return Err(Reject::Bounds);
    }
    let mut b = Vec::new();
    b.extend((records.len() as u32).to_le_bytes());
    let mut prev = None;
    for bytes in records {
        let r = supply::TokenRecord::decode(bytes).map_err(|_| Reject::Encoding)?;
        if prev.is_some_and(|p| p >= r.asset) {
            return Err(Reject::Encoding);
        }
        prev = Some(r.asset);
        b.extend((bytes.len() as u32).to_le_bytes());
        b.extend(bytes);
    }
    Ok(b)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    SelfBond,
    Delegation,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leg {
    pub pool: Id,
    pub amount: u64,
    pub role: Role,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Submission {
    Applied,
    ExactRetry,
    RecordedOlder,
    EquivocationRecorded,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instruction {
    pub allocation: AllocationKey,
    pub revision: u32,
    pub legs: Vec<Leg>,
}
fn key_bytes(b: &mut Vec<u8>, k: AllocationKey) {
    b.extend(k.asset);
    b.extend(k.ordinal.to_le_bytes());
}
impl Instruction {
    fn encode(&self, context: Id) -> Result<Vec<u8>> {
        if self.revision == 0 || self.revision > MAX_REVISIONS || self.legs.len() > MAX_LEGS {
            return Err(Reject::Bounds);
        }
        let mut b = b"DPoS-INSTRUCTION1".to_vec();
        b.extend(context);
        key_bytes(&mut b, self.allocation);
        b.extend(self.revision.to_le_bytes());
        b.extend((self.legs.len() as u32).to_le_bytes());
        let mut prev = None;
        for leg in &self.legs {
            if leg.amount == 0 || prev.is_some_and(|p| p >= leg.pool) {
                return Err(Reject::Encoding);
            }
            prev = Some(leg.pool);
            b.extend(leg.pool);
            b.extend(leg.amount.to_le_bytes());
            b.push(match leg.role {
                Role::SelfBond => 1,
                Role::Delegation => 2,
            });
        }
        Ok(b)
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct Preparation {
    config: PreparationConfig,
    context: Id,
    allocations: Vec<Allocation>,
    token_records: Vec<Vec<u8>>,
    registry_root: Id,
    latest: BTreeMap<AllocationKey, Instruction>,
    accepted: BTreeMap<(AllocationKey, u32), BTreeSet<Id>>,
    frozen: bool,
}
impl Preparation {
    pub fn new(
        config: PreparationConfig,
        allocations: Vec<Allocation>,
        token_records: Vec<Vec<u8>>,
        registry: &Registry,
    ) -> Result<Self> {
        let context = config.identity()?;
        if config.profile != crate::Artifacts::profile()
            || config.network != registry.network()
            || config.registry_context != registry.context()
            || allocations_digest(&allocations)? != config.allocations_digest
            || token_records_digest(&token_records)? != config.token_records_digest
            || config.classes.len() != allocations.len()
        {
            return Err(Reject::Context);
        }
        // Reuse the one NAM declaration/accounting checker; the preparation
        // finalizer is used here only as a valid local declaration key. These
        // bytes confer no NAM admission or initialization authority.
        let parsed_tokens = token_records
            .iter()
            .map(|b| supply::TokenRecord::decode(b).map_err(|_| Reject::Encoding))
            .collect::<Result<Vec<_>>>()?;
        let bootstrap = supply::Bootstrap {
            network: config.network,
            native_precision: 0,
            admission_key: config.finalizer,
        };
        supply::check_genesis_declarations(
            &bootstrap,
            &native_supply(),
            &parsed_tokens,
            &allocations,
        )
        .map_err(|_| Reject::Bounds)?;
        let mut public = 0u128;
        let mut peer = 0u128;
        let mut peer_count = 0;
        let assets = token_records
            .iter()
            .map(|b| {
                supply::TokenRecord::decode(b)
                    .map(|r| r.asset)
                    .map_err(|_| Reject::Encoding)
            })
            .collect::<Result<BTreeSet<_>>>()?;
        for a in &allocations {
            match config
                .classes
                .get(&AllocationKey::of(a))
                .ok_or(Reject::Context)?
            {
                AllocationClass::PublicRecipient if a.asset == note::NATIVE => {
                    public = public.checked_add(a.amount as u128).ok_or(Reject::Bounds)?;
                }
                AllocationClass::PublicInventory if a.asset == note::NATIVE => {
                    public = public.checked_add(a.amount as u128).ok_or(Reject::Bounds)?;
                }
                AllocationClass::PeerLync if a.asset == note::NATIVE => {
                    peer = peer.checked_add(a.amount as u128).ok_or(Reject::Bounds)?;
                    peer_count += 1;
                }
                AllocationClass::Token if a.asset != note::NATIVE && assets.contains(&a.asset) => {}
                _ => return Err(Reject::Context),
            }
        }
        if public != 150 * TRILLION as u128
            || peer != 50 * TRILLION as u128
            || peer_count != 1
            || public.checked_add(peer) != Some(supply::GENESIS_CEC)
        {
            return Err(Reject::Bounds);
        }
        Ok(Self {
            config,
            context,
            allocations,
            token_records,
            registry_root: registry.root(),
            latest: BTreeMap::new(),
            accepted: BTreeMap::new(),
            frozen: false,
        })
    }
    pub fn identity(&self) -> Id {
        self.context
    }
    pub fn instruction_digest(&self, i: &Instruction) -> Result<Id> {
        Ok(digest(
            b"DPoS/S03/owner-instruction",
            &[&i.encode(self.context)?],
        ))
    }
    fn allocation(&self, k: AllocationKey) -> Result<&Allocation> {
        self.allocations
            .iter()
            .find(|a| AllocationKey::of(a) == k)
            .ok_or(Reject::Context)
    }
    fn check_registry(&self, r: &Registry) -> Result<()> {
        if r.network() != self.config.network
            || r.context() != self.config.registry_context
            || r.root() != self.registry_root
        {
            Err(Reject::Context)
        } else {
            Ok(())
        }
    }
    pub fn submit(
        &mut self,
        r: &Registry,
        auth: &OwnerArtifacts,
        i: &Instruction,
        e: &OwnerEvidence,
    ) -> Result<Submission> {
        if self.frozen {
            return Err(Reject::State);
        }
        self.check_registry(r)?;
        let hash = self.instruction_digest(i)?;
        let a = self.allocation(i.allocation)?;
        if a.asset != note::NATIVE {
            return Err(Reject::Authorization);
        }
        let unlocked = if self.config.classes[&i.allocation] == AllocationClass::PeerLync {
            5 * TRILLION
        } else {
            a.amount
        };
        let mut sum = 0u64;
        for leg in &i.legs {
            let rec = r.get(&leg.pool)?;
            if !rec.accepts_delegation()
                || (leg.role == Role::SelfBond && rec.financial_owner() != a.owner)
            {
                return Err(Reject::Authorization);
            }
            sum = sum.checked_add(leg.amount).ok_or(Reject::Bounds)?;
        }
        if sum > unlocked {
            return Err(Reject::Bounds);
        }
        auth.verify(a.owner, hash, e)?;
        let key = (i.allocation, i.revision);
        if let Some(prior) = self.accepted.get(&key) {
            if prior.contains(&hash) {
                return Ok(Submission::ExactRetry);
            }
            // Real owner equivocation cannot be selected by gossip order. The
            // conflicted revision cannot freeze; a valid higher revision resolves.
            let hashes = self.accepted.get_mut(&key).unwrap();
            if hashes.len() >= 2 && !hashes.contains(&hash) {
                return Err(Reject::Bounds);
            }
            hashes.insert(hash);
            return Ok(Submission::EquivocationRecorded);
        }
        self.accepted.insert(key, BTreeSet::from([hash]));
        if self
            .latest
            .get(&i.allocation)
            .is_none_or(|old| old.revision < i.revision)
        {
            self.latest.insert(i.allocation, i.clone());
            return Ok(Submission::Applied);
        }
        Ok(Submission::RecordedOlder)
    }
    /// Custody-program policy, deliberately separate from the native consensus
    /// money rule. Unlocked inventory is ordinary CEC; approved manifest forbids
    /// staking its custody entitlement in this campaign only.
    pub fn check_inventory_policy(&self) -> Result<()> {
        if self.latest.iter().any(|(key, i)| {
            self.config.classes[key] == AllocationClass::PublicInventory && !i.legs.is_empty()
        }) {
            Err(Reject::Authorization)
        } else {
            Ok(())
        }
    }
    fn partition(&self, r: &Registry) -> Result<Partition> {
        self.check_registry(r)?;
        self.check_inventory_policy()?;
        if self.latest.iter().any(|(key, i)| {
            self.accepted
                .get(&(*key, i.revision))
                .is_some_and(|hashes| hashes.len() > 1)
        }) {
            return Err(Reject::Conflict);
        }
        let mut totals = Totals {
            liquid: 0,
            bonded: 0,
            locked: 0,
            issued: supply::GENESIS_CEC,
            future_unissued: supply::FUTURE_CEC,
            subsidy_paid_blocks: 0,
            cumulative_subsidy: 0,
            fee_holdings: 0,
        };
        let mut dispositions = Vec::new();
        let mut funded: BTreeMap<Id, Funded> = BTreeMap::new();
        let mut locked = None;
        for a in &self.allocations {
            let key = AllocationKey::of(a);
            let class = self.config.classes[&key];
            let legs = self
                .latest
                .get(&key)
                .map_or_else(Vec::new, |i| i.legs.clone());
            let bonded = legs
                .iter()
                .try_fold(0u64, |n, l| n.checked_add(l.amount).ok_or(Reject::Bounds))?;
            let lock = if class == AllocationClass::PeerLync {
                45 * TRILLION
            } else {
                0
            };
            let liquid = a
                .amount
                .checked_sub(bonded)
                .and_then(|v| v.checked_sub(lock))
                .ok_or(Reject::Bounds)?;
            for l in &legs {
                let f = funded.entry(l.pool).or_insert(Funded {
                    self_bond: 0,
                    delegation: 0,
                });
                let dest = match l.role {
                    Role::SelfBond => &mut f.self_bond,
                    Role::Delegation => &mut f.delegation,
                };
                *dest = dest.checked_add(l.amount as u128).ok_or(Reject::Bounds)?;
            }
            if a.asset == note::NATIVE {
                totals.liquid = totals
                    .liquid
                    .checked_add(liquid as u128)
                    .ok_or(Reject::Bounds)?;
                totals.bonded = totals
                    .bonded
                    .checked_add(bonded as u128)
                    .ok_or(Reject::Bounds)?;
                totals.locked = totals
                    .locked
                    .checked_add(lock as u128)
                    .ok_or(Reject::Bounds)?;
            }
            if lock > 0 {
                locked = Some(LockedGrant {
                    allocation: key,
                    owner: a.owner,
                    amount: lock,
                    initial_unlocked: 5 * TRILLION,
                    schedule: self.config.schedule,
                });
            }
            dispositions.push(Disposition {
                allocation: key,
                owner: a.owner,
                liquid,
                bonded: legs,
                locked: lock,
            });
        }
        if totals
            .liquid
            .checked_add(totals.bonded)
            .and_then(|n| n.checked_add(totals.locked))
            != Some(supply::GENESIS_CEC)
        {
            return Err(Reject::Bounds);
        }
        let selection = r.select_initial(&funded)?;
        Ok(Partition {
            totals,
            dispositions,
            selection,
            locked: locked.ok_or(Reject::State)?,
        })
    }
    /// Signed complete closed-input manifest. It authenticates what was selected,
    /// not global receipt, absence of withholding, or wall-clock cutoff truth.
    pub fn manifest(&self, r: &Registry) -> Result<Vec<u8>> {
        if self.frozen {
            return Err(Reject::State);
        }
        let p = self.partition(r)?;
        let mut b = b"DPoS-FROZEN1".to_vec();
        b.extend(self.context);
        b.extend(self.registry_root);
        framed(&mut b, &self.config.encode()?);
        framed(
            &mut b,
            &supply::encode_allocations(&self.allocations).map_err(|_| Reject::Encoding)?,
        );
        framed(&mut b, &encode_tokens(&self.token_records)?);
        b.extend((self.latest.len() as u32).to_le_bytes());
        for i in self.latest.values() {
            framed(&mut b, &i.encode(self.context)?);
        }
        b.extend((self.accepted.len() as u32).to_le_bytes());
        for ((key, seq), hashes) in &self.accepted {
            key_bytes(&mut b, *key);
            b.extend(seq.to_le_bytes());
            b.extend((hashes.len() as u32).to_le_bytes());
            for hash in hashes {
                b.extend(hash);
            }
            b.push((hashes.len() > 1) as u8);
        }
        encode_partition(&mut b, &p);
        Ok(b)
    }
    pub fn freeze(&mut self, r: &Registry, signature: [u8; 64]) -> Result<FrozenPreparation> {
        let manifest = self.manifest(r)?;
        supply::key(self.config.finalizer)
            .map_err(|_| Reject::Authorization)?
            .verify_strict(
                &digest(b"DPoS/S03/finalize", &[&manifest]),
                &Signature::from_bytes(&signature),
            )
            .map_err(|_| Reject::Authorization)?;
        let p = self.partition(r)?;
        let mut bytes = b"DPoS-PLAN1".to_vec();
        framed(&mut bytes, &manifest);
        bytes.extend(signature);
        self.frozen = true;
        Ok(FrozenPreparation {
            bytes,
            context: self.context,
            registry_root: self.registry_root,
            partition: p,
            allocations: self.allocations.clone(),
            token_records: self.token_records.clone(),
        })
    }
}
fn framed(b: &mut Vec<u8>, v: &[u8]) {
    b.extend((v.len() as u32).to_le_bytes());
    b.extend(v);
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Totals {
    pub liquid: u128,
    pub bonded: u128,
    pub locked: u128,
    pub issued: u128,
    pub future_unissued: u128,
    pub subsidy_paid_blocks: u64,
    pub cumulative_subsidy: u128,
    pub fee_holdings: u128,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Disposition {
    pub allocation: AllocationKey,
    pub owner: FieldBytes,
    pub liquid: u64,
    pub bonded: Vec<Leg>,
    pub locked: u64,
}
#[derive(Clone)]
pub(crate) struct LockedGrant {
    pub(crate) allocation: AllocationKey,
    pub(crate) owner: FieldBytes,
    pub(crate) amount: u64,
    pub(crate) initial_unlocked: u64,
    pub(crate) schedule: Schedule,
}
#[derive(Clone)]
struct Partition {
    totals: Totals,
    dispositions: Vec<Disposition>,
    selection: Vec<Selected>,
    locked: LockedGrant,
}
fn encode_partition(b: &mut Vec<u8>, p: &Partition) {
    for n in [
        p.totals.liquid,
        p.totals.bonded,
        p.totals.locked,
        p.totals.issued,
        p.totals.future_unissued,
        p.totals.cumulative_subsidy,
        p.totals.fee_holdings,
    ] {
        b.extend(n.to_le_bytes());
    }
    b.extend(p.totals.subsidy_paid_blocks.to_le_bytes());
    b.extend((p.dispositions.len() as u32).to_le_bytes());
    for d in &p.dispositions {
        key_bytes(b, d.allocation);
        b.extend(d.owner.bytes());
        b.extend(d.liquid.to_le_bytes());
        b.extend(d.locked.to_le_bytes());
        b.extend((d.bonded.len() as u32).to_le_bytes());
        for l in &d.bonded {
            b.extend(l.pool);
            b.extend(l.amount.to_le_bytes());
            b.push(match l.role {
                Role::SelfBond => 1,
                Role::Delegation => 2,
            });
        }
    }
    b.extend((p.selection.len() as u32).to_le_bytes());
    for s in &p.selection {
        b.extend(s.pool);
        b.extend(s.power.to_le_bytes());
    }
}
#[derive(Clone)]
pub struct FrozenPreparation {
    bytes: Vec<u8>,
    context: Id,
    registry_root: Id,
    partition: Partition,
    allocations: Vec<Allocation>,
    token_records: Vec<Vec<u8>>,
}
impl FrozenPreparation {
    pub fn plan_bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn preparation(&self) -> Id {
        self.context
    }
}
#[derive(Clone, Copy)]
pub struct PlanTrust {
    pub artifact: Id,
    pub preparation: Id,
}
pub fn plan_identity(bytes: &[u8]) -> Id {
    digest(b"DPoS/S03/initialization-plan", &[bytes])
}
/// No public unchecked construction. This is checked DATA with no spend/mint API.
#[derive(Clone)]
pub struct InitializationPlan {
    frozen: FrozenPreparation,
}
impl InitializationPlan {
    pub fn authenticate(
        bytes: &[u8],
        trust: &PlanTrust,
        frozen: &FrozenPreparation,
    ) -> Result<Self> {
        if trust.preparation != frozen.context
            || plan_identity(bytes) != trust.artifact
            || bytes != frozen.bytes
        {
            return Err(Reject::Authorization);
        }
        Ok(Self {
            frozen: frozen.clone(),
        })
    }
    pub fn totals(&self) -> &Totals {
        &self.frozen.partition.totals
    }
    pub fn dispositions(&self) -> &[Disposition] {
        &self.frozen.partition.dispositions
    }
    pub fn selection(&self) -> &[Selected] {
        &self.frozen.partition.selection
    }
    pub fn allocations(&self) -> &[Allocation] {
        &self.frozen.allocations
    }
    pub fn token_records(&self) -> &[Vec<u8>] {
        &self.frozen.token_records
    }
    pub fn registry_root(&self) -> Id {
        self.frozen.registry_root
    }
    pub fn identity(&self) -> Id {
        plan_identity(&self.frozen.bytes)
    }
    pub fn preparation(&self) -> Id {
        self.frozen.context
    }
    /// Reconstruct stake once from the checked S03 dispositions. No desired
    /// validator vector, claim value, liquid allocation or locked grant is stake.
    pub fn checked_funding(
        &self,
        trust: &PlanTrust,
        registry: &Registry,
    ) -> Result<BTreeMap<Id, Funded>> {
        if self.identity() != trust.artifact
            || self.preparation() != trust.preparation
            || self.registry_root() != registry.root()
        {
            return Err(Reject::Context);
        }
        let mut funded: BTreeMap<Id, Funded> = BTreeMap::new();
        let mut liquid = 0u128;
        let mut bonded = 0u128;
        let mut locked = 0u128;
        let mut seen = BTreeSet::new();
        for disposition in self.dispositions() {
            if !seen.insert(disposition.allocation) {
                return Err(Reject::Conflict);
            }
            let allocation = self
                .allocations()
                .iter()
                .find(|a| AllocationKey::of(a) == disposition.allocation)
                .ok_or(Reject::Context)?;
            if allocation.owner != disposition.owner {
                return Err(Reject::Authorization);
            }
            let mut amount = u128::from(disposition.liquid)
                .checked_add(u128::from(disposition.locked))
                .ok_or(Reject::Bounds)?;
            for leg in &disposition.bonded {
                let record = registry.get(&leg.pool)?;
                if disposition.allocation.asset != note::NATIVE
                    || leg.amount == 0
                    || (leg.role == Role::SelfBond && record.financial_owner() != disposition.owner)
                {
                    return Err(Reject::Authorization);
                }
                let entry = funded.entry(leg.pool).or_default();
                let value = match leg.role {
                    Role::SelfBond => &mut entry.self_bond,
                    Role::Delegation => &mut entry.delegation,
                };
                *value = value
                    .checked_add(u128::from(leg.amount))
                    .ok_or(Reject::Bounds)?;
                amount = amount
                    .checked_add(u128::from(leg.amount))
                    .ok_or(Reject::Bounds)?;
                bonded = bonded
                    .checked_add(u128::from(leg.amount))
                    .ok_or(Reject::Bounds)?;
            }
            if amount != u128::from(allocation.amount) {
                return Err(Reject::Bounds);
            }
            if disposition.allocation.asset == note::NATIVE {
                liquid = liquid
                    .checked_add(u128::from(disposition.liquid))
                    .ok_or(Reject::Bounds)?;
                locked = locked
                    .checked_add(u128::from(disposition.locked))
                    .ok_or(Reject::Bounds)?;
            } else if disposition.locked != 0 {
                return Err(Reject::Authorization);
            }
        }
        let totals = self.totals();
        if seen.len() != self.allocations().len()
            || liquid != totals.liquid
            || bonded != totals.bonded
            || locked != totals.locked
            || liquid
                .checked_add(bonded)
                .and_then(|v| v.checked_add(locked))
                != Some(totals.issued)
            || totals.issued != supply::GENESIS_CEC
            || totals.future_unissued != supply::FUTURE_CEC
            || totals.issued.checked_add(totals.future_unissued) != Some(supply::TOTAL_CEC)
            || totals.subsidy_paid_blocks != 0
            || totals.cumulative_subsidy != 0
            || totals.fee_holdings != 0
            || registry.select_initial(&funded)? != self.selection()
        {
            return Err(Reject::Bounds);
        }
        Ok(funded)
    }
    pub(crate) fn locked_grant(&self) -> LockedGrant {
        self.frozen.partition.locked.clone()
    }
    /// Required follow-on: single NAM initializer/descriptor, state hash/replay,
    /// atomic ledger installation, and ordinary spending/bond/lock guards.
    pub fn install_native(&self) -> Result<()> {
        Err(Reject::State)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        registry::{FinancialMapping, Request, SignedRequest, stable_id},
        vesting::{FinalizedHeight, Vesting},
    };
    use ed25519_dalek::{Signer, SigningKey};
    use pasta_curves::Fp;
    pub(crate) fn sk(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }
    pub(crate) fn pk(n: u8) -> Id {
        sk(n).verifying_key().to_bytes()
    }
    pub(crate) fn owner(n: u64) -> FieldBytes {
        FieldBytes::from_field(note::owner(Fp::from(n)).unwrap())
    }
    pub(crate) fn register(r: &mut Registry, n: u8, financial: u64) -> Id {
        let pool = stable_id([1; 32], pk(n));
        let request = Request {
            network: [1; 32],
            context: [2; 32],
            pool,
            operator: pk(n),
            consensus_algorithm: 1,
            consensus: pk(n + 100),
            financial: FinancialMapping::new(
                pool,
                owner(financial),
                FieldBytes::from_field(Fp::from(financial + 90)),
            )
            .unwrap(),
            initial_commission: 100_000,
            commission: 100_000,
            maximum_commission: 100_000,
            self_bond_minimum: 250_000_000_000,
            metadata: String::new(),
            sequence: 0,
            paused: false,
            retired: false,
        };
        let signed = SignedRequest {
            admin_signature: sk(n).sign(&request.admin_message().unwrap()).to_bytes(),
            consensus_pop: sk(n + 100).sign(&request.pop_message().unwrap()).to_bytes(),
            request,
        };
        r.apply(&signed).unwrap();
        pool
    }
    pub(crate) fn fixture() -> (Preparation, Registry, Id, Id) {
        let mut r = Registry::new([1; 32], [2; 32], pk(250), 250_000_000_000).unwrap();
        let a = register(&mut r, 1, 10);
        let b = register(&mut r, 2, 8);
        let allocations = vec![
            Allocation {
                ordinal: 0,
                asset: note::NATIVE,
                owner: owner(7),
                amount: 10 * TRILLION,
            },
            Allocation {
                ordinal: 1,
                asset: note::NATIVE,
                owner: owner(8),
                amount: 20 * TRILLION,
            },
            Allocation {
                ordinal: 2,
                asset: note::NATIVE,
                owner: owner(7),
                amount: 120 * TRILLION,
            },
            Allocation {
                ordinal: 3,
                asset: note::NATIVE,
                owner: owner(10),
                amount: 50 * TRILLION,
            },
            Allocation {
                ordinal: 0,
                asset: [1; 32],
                owner: owner(11),
                amount: 555,
            },
        ];
        let token = supply::TokenRecord {
            asset: [1; 32],
            precision: 2,
            issuer: pk(22),
            policy: supply::SupplyPolicy::LifetimeCap(777),
            lifetime_issued: 555,
            burned: 0,
            authority_nonce: 0,
        }
        .encode()
        .unwrap();
        let records = vec![token];
        let classes = allocations
            .iter()
            .map(|x| {
                (
                    AllocationKey::of(x),
                    match (x.asset, x.ordinal) {
                        (asset, _) if asset != note::NATIVE => AllocationClass::Token,
                        (_, 2) => AllocationClass::PublicInventory,
                        (_, 3) => AllocationClass::PeerLync,
                        _ => AllocationClass::PublicRecipient,
                    },
                )
            })
            .collect();
        let cfg = PreparationConfig {
            network: [1; 32],
            campaign: [3; 32],
            profile: crate::Artifacts::profile(),
            rules: [4; 32],
            cutoff_policy: [5; 32],
            finalizer: pk(240),
            registry_context: [2; 32],
            allocations_digest: allocations_digest(&allocations).unwrap(),
            token_records_digest: token_records_digest(&records).unwrap(),
            classes,
            schedule: Schedule {
                origin_height: 10,
                interval_blocks: 172800,
            },
        };
        (
            Preparation::new(cfg, allocations, records, &r).unwrap(),
            r,
            a,
            b,
        )
    }
    pub(crate) fn instruction(ordinal: u32, revision: u32, mut legs: Vec<Leg>) -> Instruction {
        legs.sort_by_key(|l| l.pool);
        Instruction {
            allocation: AllocationKey {
                asset: note::NATIVE,
                ordinal,
            },
            revision,
            legs,
        }
    }
    pub(crate) fn leg(pool: Id, amount: u64, role: Role) -> Leg {
        Leg { pool, amount, role }
    }
    #[test]
    fn genuine_owner_revisions_full_partition_manifest_and_vesting_join() {
        let auth = OwnerArtifacts::derive().unwrap();
        let (mut prep, r, a, b) = fixture();
        let first = instruction(0, 1, vec![leg(b, TRILLION / 2, Role::Delegation)]);
        let first_e = auth
            .prove(Fp::from(7), prep.instruction_digest(&first).unwrap())
            .unwrap();
        prep.submit(&r, &auth, &first, &first_e).unwrap();
        let selected = prep.latest.clone();
        let snapshot = prep.clone();
        prep.submit(&r, &auth, &first, &first_e).unwrap();
        assert!(prep.latest == selected);
        let mut bad = first.clone();
        bad.revision = 64;
        bad.legs[0].amount = TRILLION;
        assert!(prep.submit(&r, &auth, &bad, &first_e).is_err());
        assert!(prep == snapshot); // invalid higher never erases valid
        for mutate in 0..4 {
            let mut bad = first.clone();
            match mutate {
                0 => bad.legs[0].pool = a,
                1 => bad.legs[0].role = Role::SelfBond,
                2 => bad.legs[0].amount += 1,
                3 => bad.allocation.ordinal = 1,
                _ => unreachable!(),
            };
            assert!(prep.submit(&r, &auth, &bad, &first_e).is_err());
            assert!(prep == snapshot);
        }
        let instruction_digest = prep.instruction_digest(&first).unwrap();
        auth.verify(owner(7), instruction_digest, &first_e).unwrap();
        assert!(auth.verify(owner(8), instruction_digest, &first_e).is_err());
        assert!(auth.verify(owner(7), [99; 32], &first_e).is_err());
        for mutation in 0..3 {
            let mut malformed = first_e.clone();
            match mutation {
                0 => malformed.proof.push(0),
                1 => {
                    malformed.proof.pop();
                }
                _ => malformed.proof[0] ^= 1,
            }
            assert!(
                auth.verify(owner(7), instruction_digest, &malformed)
                    .is_err()
            );
        }
        let mut other_campaign = prep.clone();
        other_campaign.config.campaign = [8; 32];
        other_campaign.context = other_campaign.config.identity().unwrap();
        assert!(other_campaign.submit(&r, &auth, &first, &first_e).is_err());
        // Real same-revision equivocation: neither arrival order may freeze it.
        let conflict = instruction(0, 1, vec![leg(a, TRILLION / 2, Role::Delegation)]);
        let conflict_e = auth
            .prove(Fp::from(7), prep.instruction_digest(&conflict).unwrap())
            .unwrap();
        let mut reversed = fixture().0;
        reversed.submit(&r, &auth, &conflict, &conflict_e).unwrap();
        assert_eq!(
            reversed.submit(&r, &auth, &first, &first_e),
            Ok(Submission::EquivocationRecorded)
        );
        assert_eq!(
            prep.submit(&r, &auth, &conflict, &conflict_e),
            Ok(Submission::EquivocationRecorded)
        );
        assert!(prep.manifest(&r).is_err());
        assert!(reversed.manifest(&r).is_err());
        let latest = instruction(
            0,
            2,
            vec![
                leg(a, TRILLION, Role::Delegation),
                leg(b, 7 * TRILLION / 4, Role::Delegation),
            ],
        );
        let latest_e = auth
            .prove(Fp::from(7), prep.instruction_digest(&latest).unwrap())
            .unwrap();
        prep.submit(&r, &auth, &latest, &latest_e).unwrap();
        reversed.submit(&r, &auth, &latest, &latest_e).unwrap();
        let public_self = instruction(1, 1, vec![leg(b, TRILLION / 4, Role::SelfBond)]);
        let public_e = auth
            .prove(Fp::from(8), prep.instruction_digest(&public_self).unwrap())
            .unwrap();
        let peer_self = instruction(3, 1, vec![leg(a, TRILLION, Role::SelfBond)]);
        let peer_e = auth
            .prove(Fp::from(10), prep.instruction_digest(&peer_self).unwrap())
            .unwrap();
        for p in [&mut prep, &mut reversed] {
            p.submit(&r, &auth, &public_self, &public_e).unwrap();
            p.submit(&r, &auth, &peer_self, &peer_e).unwrap();
        }
        assert!(prep.manifest(&r).unwrap() == reversed.manifest(&r).unwrap()); // no gossip-order choice after resolution
        let mut locked_overspend = peer_self.clone();
        locked_overspend.revision = 2;
        locked_overspend.legs[0].amount = 6 * TRILLION;
        let snapshot = prep.clone();
        assert!(prep.submit(&r, &auth, &locked_overspend, &peer_e).is_err());
        assert!(prep == snapshot);
        let mut token = latest.clone();
        token.allocation = AllocationKey {
            asset: [1; 32],
            ordinal: 0,
        };
        assert_eq!(
            prep.submit(&r, &auth, &token, &latest_e),
            Err(Reject::Authorization)
        );
        assert!(prep == snapshot);
        // Inventory is consensus ordinary CEC. Its separate approved custody
        // mandate is enforced by finalization, rather than an asset class rule.
        let inventory = instruction(2, 1, vec![leg(a, TRILLION, Role::Delegation)]);
        let inventory_e = auth
            .prove(Fp::from(7), prep.instruction_digest(&inventory).unwrap())
            .unwrap();
        let mut program_violation = prep.clone();
        program_violation
            .submit(&r, &auth, &inventory, &inventory_e)
            .unwrap();
        assert_eq!(
            program_violation.check_inventory_policy(),
            Err(Reject::Authorization)
        );
        assert!(program_violation.manifest(&r).is_err());
        let manifest = prep.manifest(&r).unwrap();
        let mut signature = sk(240)
            .sign(&digest(b"DPoS/S03/finalize", &[&manifest]))
            .to_bytes();
        signature[0] ^= 1;
        assert!(prep.freeze(&r, signature).is_err());
        assert!(prep == snapshot);
        let wrong = sk(1)
            .sign(&digest(b"DPoS/S03/finalize", &[&manifest]))
            .to_bytes();
        assert!(prep.freeze(&r, wrong).is_err());
        assert!(prep == snapshot);
        let signed = sk(240)
            .sign(&digest(b"DPoS/S03/finalize", &[&manifest]))
            .to_bytes();
        // Signature authentication also rejects changed canonical manifest fields
        // before artifact pinning; no old signature authorizes a new schedule.
        let mut altered_manifest = prep.clone();
        altered_manifest.config.schedule.origin_height += 1;
        let before = altered_manifest.clone();
        assert!(altered_manifest.freeze(&r, signed).is_err());
        assert!(altered_manifest == before);
        let frozen = prep.freeze(&r, signed).unwrap();
        let snapshot = prep.clone();
        assert!(prep.submit(&r, &auth, &latest, &latest_e).is_err());
        assert!(prep == snapshot);
        let trust = PlanTrust {
            artifact: plan_identity(frozen.plan_bytes()),
            preparation: frozen.preparation(),
        };
        let plan = InitializationPlan::authenticate(frozen.plan_bytes(), &trust, &frozen).unwrap();
        let replay =
            InitializationPlan::authenticate(frozen.plan_bytes(), &trust, &frozen).unwrap();
        assert_eq!(plan.totals(), replay.totals());
        let t = plan.totals();
        assert_eq!(
            (t.liquid, t.bonded, t.locked, t.issued, t.future_unissued),
            (
                151 * TRILLION as u128,
                4 * TRILLION as u128,
                45 * TRILLION as u128,
                200 * TRILLION as u128,
                800 * TRILLION as u128
            )
        );
        assert_eq!(
            (t.subsidy_paid_blocks, t.cumulative_subsidy, t.fee_holdings),
            (0, 0, 0)
        );
        assert_eq!(plan.selection().len(), 2);
        for s in plan.selection() {
            assert_eq!(s.power, 2 * TRILLION as u128);
        }
        assert!(plan.allocations() == prep.allocations);
        assert!(plan.token_records() == prep.token_records);
        assert_eq!(plan.registry_root(), r.root());
        assert_eq!(plan.install_native(), Err(Reject::State));
        let d = plan.dispositions();
        assert_eq!(d[0].liquid + d[1].liquid, 27 * TRILLION);
        assert_eq!(d[2].liquid, 120 * TRILLION);
        assert_eq!(d[3].liquid, 4 * TRILLION);
        assert_eq!(d[3].locked, 45 * TRILLION);
        assert_eq!(d[4].liquid, 555);
        assert!(d[4].bonded.is_empty());
        for field in [
            0,
            20,
            60,
            manifest.len() / 2,
            manifest.len() - 1,
            frozen.plan_bytes().len() - 1,
        ] {
            let mut malicious = frozen.plan_bytes().to_vec();
            malicious[field] ^= 1;
            assert_ne!(plan_identity(&malicious), trust.artifact);
            assert!(InitializationPlan::authenticate(&malicious, &trust, &frozen).is_err());
        }
        let mut noncanonical = frozen.plan_bytes().to_vec();
        noncanonical.push(0);
        assert!(InitializationPlan::authenticate(&noncanonical, &trust, &frozen).is_err());
        assert!(InitializationPlan::authenticate(b"DPoS-PLAN2", &trust, &frozen).is_err());
        let wrong_pin = PlanTrust {
            preparation: [44; 32],
            ..trust
        };
        assert!(
            InitializationPlan::authenticate(frozen.plan_bytes(), &wrong_pin, &frozen).is_err()
        );
        let mut vesting = Vesting::from_plan(&plan).unwrap();
        assert!(vesting.owner() == owner(10));
        assert_eq!(vesting.initial_unlocked(), 5 * TRILLION);
        assert!(vesting.release_through(1).is_err());
        vesting
            .observe(FinalizedHeight::from_verified_application(172810))
            .unwrap();
        let released = vesting.release_through(1).unwrap();
        assert!(released.owner() == owner(10));
        assert_eq!(released.amount(), TRILLION);
        assert_eq!(released.plan(), plan.identity());
        assert_eq!(vesting.consumed_amount(), TRILLION);
        println!(
            "S03_GENESIS_PASS genuine owner proofs=6; real revised owner consent; equivocation convergence; pinned finalization; full200T integer partition; native install refused; plan-owned vesting join"
        );
    }
    #[test]
    fn preparation_configuration_and_encoding_refusals() {
        let (prep, r, a, _) = fixture();
        let mut cfg = prep.config.clone();
        cfg.schedule.interval_blocks = 0;
        assert!(
            Preparation::new(
                cfg,
                prep.allocations.clone(),
                prep.token_records.clone(),
                &r
            )
            .is_err()
        );
        let mut cfg = prep.config.clone();
        cfg.schedule.origin_height = u64::MAX;
        assert!(
            Preparation::new(
                cfg,
                prep.allocations.clone(),
                prep.token_records.clone(),
                &r
            )
            .is_err()
        );
        let mut cfg = prep.config.clone();
        cfg.network = [4; 32];
        assert!(
            Preparation::new(
                cfg,
                prep.allocations.clone(),
                prep.token_records.clone(),
                &r
            )
            .is_err()
        );
        let mut allocations = prep.allocations.clone();
        allocations[0].amount += 1;
        assert!(
            Preparation::new(
                prep.config.clone(),
                allocations,
                prep.token_records.clone(),
                &r
            )
            .is_err()
        );
        let mut cfg = prep.config.clone();
        cfg.profile = [4; 32];
        assert!(
            Preparation::new(
                cfg,
                prep.allocations.clone(),
                prep.token_records.clone(),
                &r
            )
            .is_err()
        );
        let mut cfg = prep.config.clone();
        cfg.classes.insert(
            AllocationKey {
                asset: note::NATIVE,
                ordinal: 3,
            },
            AllocationClass::PublicRecipient,
        );
        assert!(
            Preparation::new(
                cfg,
                prep.allocations.clone(),
                prep.token_records.clone(),
                &r
            )
            .is_err()
        );
        let mut records = prep.token_records.clone();
        records[0].push(0);
        assert!(
            Preparation::new(prep.config.clone(), prep.allocations.clone(), records, &r).is_err()
        );
        // Rehashing a malicious declaration does not authorize unsupported supply.
        let mut records = prep.token_records.clone();
        let mut token = supply::TokenRecord::decode(&records[0]).unwrap();
        token.lifetime_issued = 556;
        records[0] = token.encode().unwrap();
        let mut cfg = prep.config.clone();
        cfg.token_records_digest = token_records_digest(&records).unwrap();
        assert!(Preparation::new(cfg, prep.allocations.clone(), records, &r).is_err());
        for revision in [0, 65, u32::MAX] {
            assert!(
                prep.instruction_digest(&instruction(0, revision, vec![]))
                    .is_err()
            );
        }
        let i = instruction(
            0,
            1,
            vec![leg(a, 1, Role::Delegation), leg(a, 2, Role::Delegation)],
        );
        assert!(prep.instruction_digest(&i).is_err());
        let i = instruction(0, 1, vec![leg(a, 0, Role::Delegation)]);
        assert!(prep.instruction_digest(&i).is_err());
        let i = instruction(0, 1, vec![leg(a, 1, Role::Delegation); 65]);
        assert!(prep.instruction_digest(&i).is_err());
    }
}
