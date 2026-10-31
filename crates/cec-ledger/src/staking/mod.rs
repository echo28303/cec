//! Bounded, authenticated single-pool staking for the separately authorized local profile.
//! The common ledger owns activation, issuance, fee debit and native note append.
mod accountant;
mod codec;
mod registry;
mod rewards;
mod scheduler;
#[cfg(test)]
mod tests;

pub use accountant::ClaimEffects;
use cec_nam::{
    Id, digest,
    dpos::{Class, Metadata, Pool, Reject, Result, Units},
    genesis::{Genesis, Trust},
    genesis_partition::{Entitlement, Role},
    note::FieldBytes,
};
pub use codec::MAX_STATE_BYTES;
pub use registry::{AuthoritySnapshot, Power};
pub use rewards::{CommissionCredit, CommissionKind, commission_core_profile};
pub use scheduler::{
    BlockEffects, EvidenceAssessment, EvidenceStatus, ExitResult, ObservedEvidence,
};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_CLAIMS: usize = 4096;
pub const MAX_BLOCKS: usize = cec_core::pndr_s28_capacity::DposI5Local::MAX_NATIVE_HEIGHT as usize;
pub const EPOCH: u64 = 240;
pub const TRUST_SECONDS: u64 = 432000;
pub const EVIDENCE_SECONDS: u64 = 518400;
pub const UNBONDING_SECONDS: u64 = 604800;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub initial_height: u64,
    pub protocol_minimum: u64,
    pub trust_seconds: u64,
    pub evidence_seconds: u64,
    pub unbonding_seconds: u64,
    /// Explicit independently authorized local-profile identity, never a path.
    pub local_profile: Id,
}
impl Config {
    pub(crate) fn validate(self) -> Result<()> {
        if self.initial_height == 0
            || self
                .initial_height
                .checked_add(MAX_BLOCKS as u64 + 2)
                .is_none()
            || self.protocol_minimum == 0
            || (self.local_profile != cec_core::pndr_s28_capacity::DposI5Local::identity()
                && self.local_profile != commission_core_profile())
            || self.trust_seconds == 0
            || u128::from(self.trust_seconds) * 6 != u128::from(self.evidence_seconds) * 5
            || u128::from(self.trust_seconds) * 7 != u128::from(self.unbonding_seconds) * 5
            || self.unbonding_seconds > UNBONDING_SECONDS
        {
            return Err(Reject::Context);
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct State {
    // Immutable authenticated construction retained outside the mutable codec.
    genesis: Genesis,
    config: Config,
    binding: Id,
    cohort: Id,
    pool_id: Id,
    consensus: Id,
    minimum: u64,
    initial_assets: Units,
    pool: Pool,
    operator: Units,
    delegation: Units,
    commission: rewards::Commission,
    held: Units,
    // Diagnostics of actual transfers out of this module, never spendable balances.
    paid_native: u128,
    funded_rewards: u128,
    commitments: Vec<FieldBytes>,
    spent: BTreeSet<Id>,
    consumed: BTreeSet<Id>,
    reserved_slots: u32,
    requests: BTreeMap<Id, scheduler::Request>,
    height: u64,
    seconds: u64,
    nanos: u32,
    blocks: BTreeMap<u64, scheduler::BlockRecord>,
    current: Power,
    schedules: BTreeMap<u64, scheduler::Scheduled>,
    history: BTreeMap<u64, Power>,
    evidence: Vec<ObservedEvidence>,
    in_progress: Option<BlockEffects>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Diagnostics {
    pub backing: Units,
    pub held_reserve: Units,
    pub paid_native: u128,
    pub funded_rewards: u128,
    pub operator_units: Units,
    pub delegator_units: Units,
    pub commission_units: Units,
    pub commission_reserve: Units,
    pub commission_materialized_units: Units,
    pub commission_materialized_reserve: Units,
    pub commission_rate_carry: u32,
    pub claim_count: usize,
    pub reserved_slots: u32,
    pub evidence: EvidenceStatus,
}
impl State {
    pub fn initialize(genesis: &Genesis, trust: &Trust, config: Config) -> Result<Self> {
        config.validate()?;
        let authenticated =
            Genesis::authenticate(genesis.bytes(), trust).map_err(|_| Reject::Context)?;
        if &authenticated != genesis || !genesis.partition().is_dpos() {
            return Err(Reject::Context);
        }
        if genesis.partition().protocol_self_bond_minimum() != Some(config.protocol_minimum) {
            return Err(Reject::Context);
        }
        let pools = genesis.partition().pools();
        if pools.len() != 1 || genesis.partition().entitlements().len() > MAX_CLAIMS / 8 {
            return Err(Reject::Bounds);
        }
        let p = &pools[0];
        let r = &p.registration;
        if !p.selected
            || (config.local_profile != commission_core_profile()
                && (r.commission != 0 || r.initial_commission != 0 || r.maximum_commission != 0))
            || r.paused
            || r.retired
            || r.sequence != 0
        {
            return Err(Reject::Authorization);
        }
        let operator = Units::from_atoms(u64::try_from(p.self_bond).map_err(|_| Reject::Bounds)?)?;
        let delegation =
            Units::from_atoms(u64::try_from(p.delegation).map_err(|_| Reject::Bounds)?)?;
        let total = operator.checked_add(delegation)?;
        let minimum = config.protocol_minimum.max(r.self_bond_minimum);
        let power = registry::select(
            r.pool,
            r.consensus,
            Pool::new(total, total)?,
            operator,
            minimum,
        )?;
        if u128::from(power.power) != p.power {
            return Err(Reject::Context);
        }
        let binding = digest(
            b"CEC/DPoS/local-state/v1",
            &[
                &genesis.artifact_identity(),
                &genesis.partition().state_digest(),
                &codec::config_bytes(config),
            ],
        );
        let cohort = digest(
            b"CEC/DPoS/immutable-genesis-cohort/v1",
            &[&binding, &r.pool],
        );
        let mut history = BTreeMap::new();
        history.insert(config.initial_height, power);
        let state = Self {
            genesis: genesis.clone(),
            config,
            binding,
            cohort,
            pool_id: r.pool,
            consensus: r.consensus,
            minimum,
            initial_assets: total,
            pool: Pool::new(total, total)?,
            operator,
            delegation,
            commission: rewards::Commission::default(),
            held: Units::ZERO,
            paid_native: 0,
            funded_rewards: 0,
            commitments: vec![],
            spent: BTreeSet::new(),
            consumed: BTreeSet::new(),
            reserved_slots: (genesis.partition().entitlements().len() * 8) as u32
                + if config.local_profile == commission_core_profile() {
                    16
                } else {
                    0
                },
            requests: BTreeMap::new(),
            height: config.initial_height - 1,
            seconds: 0,
            nanos: 0,
            blocks: BTreeMap::new(),
            current: power,
            schedules: BTreeMap::new(),
            history,
            evidence: vec![],
            in_progress: None,
        };
        state.validate()?;
        Ok(state)
    }
    pub fn binding(&self) -> Id {
        self.binding
    }
    pub fn config(&self) -> Config {
        self.config
    }
    pub fn height(&self) -> u64 {
        self.height
    }
    pub fn nanos(&self) -> u32 {
        self.nanos
    }
    pub fn seconds(&self) -> u64 {
        self.seconds
    }
    pub fn pool(&self) -> Pool {
        self.pool
    }
    pub fn commitments(&self) -> &[FieldBytes] {
        &self.commitments
    }
    pub fn root(&self) -> Result<FieldBytes> {
        // The authenticated initial state has no adopted private claims. NAM's
        // membership-tree constructor requires at least one leaf; derive its
        // canonical empty root without inventing a claim or consuming a slot.
        if self.commitments.is_empty() {
            let mut empty = FieldBytes::new([0; 32]).map_err(|_| Reject::State)?.field();
            for level in 0..cec_nam::note::DEPTH {
                empty = cec_nam::note::tree_hash(level, empty, empty);
            }
            return Ok(FieldBytes::from_field(empty));
        }
        cec_nam::proof::NoteTree::new(&self.commitments)
            .map(|t| t.root())
            .map_err(|_| Reject::State)
    }
    /// Owner proofs remain valid while finalized blocks update rewards/time.
    pub fn checkpoint(&self) -> Id {
        let mut b = Vec::new();
        for c in &self.commitments {
            b.extend(c.bytes());
        }
        b.extend((self.commitments.len() as u32).to_le_bytes());
        for s in [&self.spent, &self.consumed] {
            b.extend((s.len() as u32).to_le_bytes());
            for id in s {
                b.extend(id);
            }
        }
        digest(b"CEC/DPoS/claim-anchor/v1", &[&self.binding, &b])
    }
    pub fn entitlement(&self, id: Id) -> Result<&Entitlement> {
        self.genesis
            .partition()
            .entitlements()
            .iter()
            .find(|e| e.identity == id && !e.consumed)
            .ok_or(Reject::Authorization)
    }
    pub fn initial_metadata(&self, id: Id) -> Result<Metadata> {
        let e = self.entitlement(id)?;
        Ok(Metadata {
            pool: e.pool,
            role: e.role,
            class: Class::Active,
            units: Units::from_atoms(e.amount)?,
            effective_height: self.config.initial_height,
            maturity_seconds: 0,
            reservation: [0; 32],
            exposures: vec![cec_nam::dpos::Exposure::new(
                self.cohort,
                Units::from_atoms(e.amount)?,
            )],
        })
    }
    pub fn diagnostics(&self) -> Diagnostics {
        Diagnostics {
            backing: self.pool.backing,
            held_reserve: self.held,
            paid_native: self.paid_native,
            funded_rewards: self.funded_rewards,
            operator_units: self.operator,
            delegator_units: self.delegation,
            commission_units: self.commission.minted,
            commission_reserve: self.commission.reserve,
            commission_materialized_units: self.commission.claimed_units,
            commission_materialized_reserve: self.commission.claimed_reserve,
            commission_rate_carry: self.commission.rate_carry,
            claim_count: self.commitments.len(),
            reserved_slots: self.reserved_slots,
            evidence: self.evidence_status(),
        }
    }
    fn validate(&self) -> Result<()> {
        self.config.validate()?;
        Pool::new(self.pool.backing, self.pool.supply)?;
        if self.operator.checked_add(self.delegation)? != self.pool.supply
            || u128::from(self.pool.backing.get())
                .checked_add(u128::from(self.commission.reserve.get()))
                .and_then(|v| v.checked_add(u128::from(self.held.get())))
                .and_then(|v| v.checked_add(self.paid_native))
                .ok_or(Reject::Bounds)?
                != u128::from(self.initial_assets.get())
                    .checked_add(self.funded_rewards)
                    .ok_or(Reject::Bounds)?
            || self.commitments.len() + self.reserved_slots as usize > MAX_CLAIMS
            || self.requests.len() > MAX_CLAIMS
            || self.blocks.len() > MAX_BLOCKS
            || self.evidence.len() > MAX_CLAIMS
        {
            return Err(Reject::State);
        }
        self.validate_commission()?;
        self.root()?;
        let reserved = self
            .requests
            .values()
            .filter(|r| r.result.is_none())
            .try_fold(Units::ZERO, |u, r| u.checked_add(r.pending.units))?;
        if reserved > self.delegation {
            return Err(Reject::State);
        }
        registry::select(
            self.pool_id,
            self.consensus,
            self.pool,
            self.operator,
            self.minimum,
        )?;
        Ok(())
    }
}
