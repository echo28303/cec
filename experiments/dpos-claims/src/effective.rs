//! S04 selected-component DATA and in-memory scheduling. No native finality,
//! monetary authorization, persistence, signer fencing or production certificate.
//! The shared scheduler owns timing and emitted authority, while its accounting
//! backend owns the only monetary state. The default Fraction backend remains
//! selected historical component bookkeeping; I3 uses the bounded I2 accountant.
use crate::genesis_plan::{InitializationPlan, PlanTrust, Role};
use crate::i2_value::Units;
use crate::registry::{
    self, ENGINE_MAX_TOTAL_POWER, ExactStake, Funded, Lifecycle, Registry, SignedRequest,
};
use crate::{Id, Reject, Result, digest};
use std::collections::{BTreeMap, BTreeSet};

pub const EPOCH_BLOCKS: u64 = 240;
pub const EXIT_SECONDS: u64 = 604_800;

/// Checked, exact, nonnegative rational. An integral snapshot must be explicitly
/// obtained before direct power conversion; there is no floor or normalization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fraction {
    n: u128,
    d: u128,
}
impl Fraction {
    pub const ZERO: Self = Self { n: 0, d: 1 };
    pub fn new(n: u128, d: u128) -> Result<Self> {
        if d == 0 {
            return Err(Reject::Bounds);
        }
        fn gcd(mut a: u128, mut b: u128) -> u128 {
            while b != 0 {
                (a, b) = (b, a % b);
            }
            a
        }
        let g = gcd(n, d);
        Ok(Self { n: n / g, d: d / g })
    }
    pub fn signed(n: i128, d: u128) -> Result<Self> {
        Self::new(u128::try_from(n).map_err(|_| Reject::Bounds)?, d)
    }
    pub fn atoms(n: u128) -> Self {
        Self { n, d: 1 }
    }
    pub fn parts(self) -> (u128, u128) {
        (self.n, self.d)
    }
    pub fn whole(self) -> Result<u128> {
        if self.d == 1 {
            Ok(self.n)
        } else {
            Err(Reject::Bounds)
        }
    }
    pub fn positive_atoms(self) -> Result<u128> {
        let n = self.whole()?;
        if n == 0 || n > cec_nam::supply::TOTAL_CEC {
            Err(Reject::Bounds)
        } else {
            Ok(n)
        }
    }
    fn add(self, b: Self) -> Result<Self> {
        Self::new(
            self.n
                .checked_mul(b.d)
                .and_then(|x| b.n.checked_mul(self.d).and_then(|y| x.checked_add(y)))
                .ok_or(Reject::Bounds)?,
            self.d.checked_mul(b.d).ok_or(Reject::Bounds)?,
        )
    }
    fn sub(self, b: Self) -> Result<Self> {
        Self::new(
            self.n
                .checked_mul(b.d)
                .and_then(|x| b.n.checked_mul(self.d).and_then(|y| x.checked_sub(y)))
                .ok_or(Reject::Bounds)?,
            self.d.checked_mul(b.d).ok_or(Reject::Bounds)?,
        )
    }
    fn mul(self, b: Self) -> Result<Self> {
        // Cancel before multiplying, preserving useful headroom for exact shares.
        let a = Self::new(self.n, b.d)?;
        let c = Self::new(b.n, self.d)?;
        Self::new(
            a.n.checked_mul(c.n).ok_or(Reject::Bounds)?,
            a.d.checked_mul(c.d).ok_or(Reject::Bounds)?,
        )
    }
    fn div(self, b: Self) -> Result<Self> {
        if b.n == 0 {
            Err(Reject::Bounds)
        } else {
            self.mul(Self::new(b.d, b.n)?)
        }
    }
    fn bytes(self, b: &mut Vec<u8>) {
        b.extend(self.n.to_le_bytes());
        b.extend(self.d.to_le_bytes());
    }
}

/// TEST/COMPONENT origin convention: first snapshot = initial_height + 239.
/// This is not a selected mainnet genesis or wall-clock rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochClock {
    pub initial_height: u64,
}
impl EpochClock {
    pub fn first_snapshot(self) -> Result<u64> {
        if self.initial_height == 0 {
            return Err(Reject::Bounds);
        }
        self.initial_height
            .checked_add(EPOCH_BLOCKS - 1)
            .ok_or(Reject::Bounds)
    }
    pub fn is_snapshot(self, h: u64) -> Result<bool> {
        let first = self.first_snapshot()?;
        Ok(h >= first && (h - first) % EPOCH_BLOCKS == 0)
    }
    pub fn activation(h: u64) -> Result<u64> {
        h.checked_add(2).ok_or(Reject::Bounds)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Member {
    pub pool: Id,
    pub key: Id,
    pub power: i64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roster {
    network: Id,
    context: Id,
    start: u64,
    transition: Id,
    members: Vec<Member>,
    total: u128,
    id: Id,
}
impl Roster {
    fn new(
        network: Id,
        context: Id,
        start: u64,
        transition: Id,
        mut members: Vec<Member>,
    ) -> Result<Self> {
        members.sort_by_key(|x| x.pool);
        if members.is_empty() || members.len() > 32 {
            return Err(Reject::State);
        }
        let mut pools = BTreeSet::new();
        let mut keys = BTreeSet::new();
        let mut total = 0u128;
        let mut b = vec![];
        b.extend(network);
        b.extend(context);
        b.extend(start.to_le_bytes());
        b.extend(transition);
        for m in &members {
            if m.power <= 0 || !pools.insert(m.pool) || !keys.insert(m.key) {
                return Err(Reject::Bounds);
            }
            cec_nam::supply::key(m.key).map_err(|_| Reject::Authorization)?;
            total = total.checked_add(m.power as u128).ok_or(Reject::Bounds)?;
            b.extend(m.pool);
            b.extend(m.key);
            b.extend(m.power.to_le_bytes());
        }
        if total > ENGINE_MAX_TOTAL_POWER || total > cec_nam::supply::TOTAL_CEC {
            return Err(Reject::Bounds);
        }
        let id = digest(b"CEC/DPoS/S04/logical-roster/NOT-COMET-HASH/v1", &[&b]);
        Ok(Self {
            network,
            context,
            start,
            transition,
            members,
            total,
            id,
        })
    }
    pub fn id(&self) -> Id {
        self.id
    }
    pub fn effective_start(&self) -> u64 {
        self.start
    }
    pub fn transition(&self) -> Id {
        self.transition
    }
    pub fn members(&self) -> &[Member] {
        &self.members
    }
    pub fn total_power(&self) -> u128 {
        self.total
    }
    pub fn contains(&self, pool: Id) -> bool {
        self.members.iter().any(|x| x.pool == pool)
    }
    pub fn message(&self, height: u64, purpose: Id, payload: Id) -> ComponentMessage {
        ComponentMessage {
            network: self.network,
            context: self.context,
            height,
            roster: self.id,
            purpose,
            payload,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delta {
    pub key: Id,
    pub power: i64,
}
fn deltas(old: &Roster, new: &Roster) -> Vec<Delta> {
    let old: BTreeMap<_, _> = old.members.iter().map(|m| (m.key, m.power)).collect();
    let new: BTreeMap<_, _> = new.members.iter().map(|m| (m.key, m.power)).collect();
    old.keys()
        .chain(new.keys())
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter_map(|key| {
            let power = *new.get(&key).unwrap_or(&0);
            (old.get(&key).copied().unwrap_or(0) != power).then_some(Delta { key, power })
        })
        .collect()
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scheduled {
    pub emitted_at: u64,
    pub effective_at: u64,
    pub transition: Id,
    pub deltas: Vec<Delta>,
    roster: Roster,
    operations: Vec<Id>,
}
impl Scheduled {
    pub fn roster(&self) -> &Roster {
        &self.roster
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Position {
    pub pool: Id,
    pub role: Role,
    pub shares: Fraction,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pool {
    backing: Fraction,
    shares: Fraction,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exited {
    pub value: Fraction,
    pub effective_height: u64,
    pub started_at: u64,
    pub mature_at: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
enum Pending {
    Deposit {
        pool: Id,
        role: Role,
        amount: u128,
    },
    Outgoing {
        position: Id,
        shares: Fraction,
        destination: Option<Id>,
    },
}
#[derive(Clone, PartialEq, Eq)]
pub struct Economy {
    positions: BTreeMap<Id, Position>,
    pools: BTreeMap<Id, Pool>,
    pending: BTreeMap<Id, Pending>,
    exits: BTreeMap<Id, Exited>,
    liquid: Fraction,
    locked: Fraction,
    issued: u128,
}

/// The bounded accounting boundary used by the existing scheduler. All methods
/// operate on one backend; a projection is only a disposable clone. Fraction
/// quantities are legacy command views, not permission for an I3 backend to
/// store rational balances: I3 admits only checked integer ownership units.
pub trait Accounting: Clone + PartialEq + Eq {
    fn begin_block(&mut self, _height: u64, _time: u64) -> Result<()> {
        Ok(())
    }
    fn funded(&self) -> Result<BTreeMap<Id, ExactStake>>;
    fn position(&self, id: Id) -> Result<Position>;
    fn reward_positions(&self, roster: &Roster) -> Vec<Id>;
    fn pending_ids(&self) -> Vec<Id>;
    fn has_outgoing(&self, position: Id) -> bool;
    fn settle(
        &mut self,
        ids: &[Id],
        height: u64,
        time: u64,
        source_state: Id,
        transition: Id,
    ) -> Result<()>;
    fn queue_outgoing(
        &mut self,
        id: Id,
        position: Id,
        shares: Fraction,
        destination: Option<Id>,
    ) -> Result<()>;
    fn queue_deposit(&mut self, id: Id, pool: Id, role: Role, amount: Fraction) -> Result<()>;
    fn net_reward(&mut self, pool: Id, amount: Fraction) -> Result<()>;
    fn conserved(&self) -> Result<()>;
    fn bytes(&self) -> Vec<u8>;
    fn initial_ids(&self) -> BTreeSet<Id>;
}

impl Accounting for Economy {
    fn funded(&self) -> Result<BTreeMap<Id, ExactStake>> {
        Economy::funded(self)?
            .into_iter()
            .map(|(pool, value)| Ok((pool, value.exact()?)))
            .collect()
    }
    fn position(&self, id: Id) -> Result<Position> {
        self.positions.get(&id).cloned().ok_or(Reject::State)
    }
    fn reward_positions(&self, roster: &Roster) -> Vec<Id> {
        self.positions
            .iter()
            .filter_map(|(id, p)| roster.contains(p.pool).then_some(*id))
            .collect()
    }
    fn pending_ids(&self) -> Vec<Id> {
        self.pending.keys().copied().collect()
    }
    fn has_outgoing(&self, position: Id) -> bool {
        self.pending
            .values()
            .any(|p| matches!(p, Pending::Outgoing { position: old, .. } if *old == position))
    }
    fn settle(
        &mut self,
        ids: &[Id],
        height: u64,
        time: u64,
        _source_state: Id,
        _transition: Id,
    ) -> Result<()> {
        Economy::settle(self, ids, height, time)
    }
    fn queue_outgoing(
        &mut self,
        id: Id,
        position: Id,
        shares: Fraction,
        destination: Option<Id>,
    ) -> Result<()> {
        self.pending.insert(
            id,
            Pending::Outgoing {
                position,
                shares,
                destination,
            },
        );
        Ok(())
    }
    fn queue_deposit(&mut self, id: Id, pool: Id, role: Role, amount: Fraction) -> Result<()> {
        let amount_atoms = amount.positive_atoms()?;
        self.liquid = self.liquid.sub(amount)?;
        self.pending.insert(
            id,
            Pending::Deposit {
                pool,
                role,
                amount: amount_atoms,
            },
        );
        Ok(())
    }
    fn net_reward(&mut self, pool: Id, amount: Fraction) -> Result<()> {
        amount.positive_atoms()?;
        self.liquid = self.liquid.sub(amount)?;
        let p = self.pools.get_mut(&pool).ok_or(Reject::State)?;
        p.backing = p.backing.add(amount)?;
        Ok(())
    }
    fn conserved(&self) -> Result<()> {
        Economy::conserved(self)
    }
    fn bytes(&self) -> Vec<u8> {
        Economy::bytes(self)
    }
    fn initial_ids(&self) -> BTreeSet<Id> {
        self.positions.keys().copied().collect()
    }
}
impl Economy {
    fn value(&self, id: Id) -> Result<Fraction> {
        let p = self.positions.get(&id).ok_or(Reject::State)?;
        let pool = self.pools.get(&p.pool).ok_or(Reject::State)?;
        p.shares.mul(pool.backing)?.div(pool.shares)
    }
    fn funded(&self) -> Result<BTreeMap<Id, Funded>> {
        let mut exact: BTreeMap<Id, (Fraction, Fraction)> = BTreeMap::new();
        for (id, p) in &self.positions {
            let amount = self.value(*id)?;
            let values = exact
                .entry(p.pool)
                .or_insert((Fraction::ZERO, Fraction::ZERO));
            match p.role {
                Role::SelfBond => values.0 = values.0.add(amount)?,
                Role::Delegation => values.1 = values.1.add(amount)?,
            }
        }
        exact
            .into_iter()
            .map(|(p, (s, d))| {
                Ok((
                    p,
                    Funded {
                        self_bond: s.whole()?,
                        delegation: d.whole()?,
                    },
                ))
            })
            .collect()
    }
    fn insert(&mut self, id: Id, pool: Id, role: Role, value: Fraction) -> Result<()> {
        if self.positions.contains_key(&id) || value == Fraction::ZERO {
            return Err(Reject::Conflict);
        }
        let p = self.pools.entry(pool).or_insert(Pool {
            backing: Fraction::ZERO,
            shares: Fraction::ZERO,
        });
        let shares = if p.shares == Fraction::ZERO {
            value
        } else {
            value.mul(p.shares)?.div(p.backing)?
        };
        p.backing = p.backing.add(value)?;
        p.shares = p.shares.add(shares)?;
        self.positions.insert(id, Position { pool, role, shares });
        Ok(())
    }
    fn remove(&mut self, id: Id, shares: Fraction) -> Result<(Position, Fraction)> {
        let mut pos = self.positions.get(&id).ok_or(Reject::State)?.clone();
        if shares == Fraction::ZERO {
            return Err(Reject::Bounds);
        }
        let remain = pos.shares.sub(shares)?;
        let pool = self.pools.get_mut(&pos.pool).ok_or(Reject::State)?;
        let value = shares.mul(pool.backing)?.div(pool.shares)?;
        pool.backing = pool.backing.sub(value)?;
        pool.shares = pool.shares.sub(shares)?;
        if remain == Fraction::ZERO {
            self.positions.remove(&id);
        } else {
            self.positions.get_mut(&id).unwrap().shares = remain;
        }
        pos.shares = shares;
        Ok((pos, value))
    }
    fn settle(&mut self, ids: &[Id], height: u64, time: u64) -> Result<()> {
        // Price all outgoing rights before inserting any entrant. This is a single
        // selected transition, not an order-dependent mint/share-pricing engine.
        let mut incoming = vec![];
        for id in ids {
            match self.pending.remove(id).ok_or(Reject::State)? {
                Pending::Deposit { pool, role, amount } => {
                    incoming.push((*id, pool, role, Fraction::atoms(amount)))
                }
                Pending::Outgoing {
                    position,
                    shares,
                    destination,
                } => {
                    let (old, value) = self.remove(position, shares)?;
                    if let Some(pool) = destination {
                        incoming.push((*id, pool, old.role, value));
                    } else {
                        self.exits.insert(
                            *id,
                            Exited {
                                value,
                                effective_height: height,
                                started_at: time,
                                mature_at: time.checked_add(EXIT_SECONDS).ok_or(Reject::Bounds)?,
                            },
                        );
                    }
                }
            }
        }
        for (id, pool, role, value) in incoming {
            self.insert(id, pool, role, value)?;
        }
        Ok(())
    }
    fn conserved(&self) -> Result<()> {
        let mut total = self.liquid.add(self.locked)?;
        for p in self.pools.values() {
            total = total.add(p.backing)?;
        }
        for e in self.exits.values() {
            total = total.add(e.value)?;
        }
        for p in self.pending.values() {
            if let Pending::Deposit { amount, .. } = p {
                total = total.add(Fraction::atoms(*amount))?;
            }
        }
        if total != Fraction::atoms(self.issued) || self.issued > cec_nam::supply::TOTAL_CEC {
            return Err(Reject::Bounds);
        }
        Ok(())
    }
    fn bytes(&self) -> Vec<u8> {
        let mut b = vec![];
        self.liquid.bytes(&mut b);
        self.locked.bytes(&mut b);
        b.extend(self.issued.to_le_bytes());
        b.extend((self.positions.len() as u64).to_le_bytes());
        for (id, p) in &self.positions {
            b.extend(id);
            b.extend(p.pool);
            b.push(role(p.role));
            p.shares.bytes(&mut b);
        }
        b.extend((self.pools.len() as u64).to_le_bytes());
        for (id, p) in &self.pools {
            b.extend(id);
            p.backing.bytes(&mut b);
            p.shares.bytes(&mut b);
        }
        b.extend((self.pending.len() as u64).to_le_bytes());
        for (id, p) in &self.pending {
            b.extend(id);
            match p {
                Pending::Deposit {
                    pool,
                    role: r,
                    amount,
                } => {
                    b.push(1);
                    b.extend(pool);
                    b.push(role(*r));
                    b.extend(amount.to_le_bytes());
                }
                Pending::Outgoing {
                    position,
                    shares,
                    destination,
                } => {
                    b.push(2);
                    b.extend(position);
                    shares.bytes(&mut b);
                    b.push(destination.is_some() as u8);
                    b.extend(destination.unwrap_or([0; 32]));
                }
            }
        }
        b.extend((self.exits.len() as u64).to_le_bytes());
        for (id, e) in &self.exits {
            b.extend(id);
            e.value.bytes(&mut b);
            b.extend(e.effective_height.to_le_bytes());
            b.extend(e.started_at.to_le_bytes());
            b.extend(e.mature_at.to_le_bytes());
        }
        b
    }
}
fn role(r: Role) -> u8 {
    match r {
        Role::SelfBond => 1,
        Role::Delegation => 2,
    }
}

#[derive(Clone)]
pub enum Operation {
    Registration(SignedRequest),
    /// Existing independently selected S03 lifecycle signature is COMPONENT DATA,
    /// not a production emergency-evidence verifier or privileged operator key.
    SecurityRemoval(Lifecycle),
    Deposit {
        pool: Id,
        role: Role,
        amount: Fraction,
    },
    Exit {
        position: Id,
        shares: Fraction,
    },
    /// Canonical owner intent is part of the event identity. Proof bytes are
    /// bounded witness data; only a transactional authorization hook may admit
    /// this operation. The backend must require its actually verified intent.
    AuthorizedExit {
        position: Id,
        units: Units,
        statement: Vec<u8>,
        proof: Vec<u8>,
    },
    Redelegate {
        position: Id,
        shares: Fraction,
        destination: Id,
    },
    /// Selected net reward already accounted externally. Transferred from this
    /// fixture's liquid reserve: this scheduler cannot mint subsidy or fees.
    NetReward {
        pool: Id,
        amount: Fraction,
    },
}
#[derive(Clone)]
pub struct Event {
    pub id: Id,
    pub operation: Operation,
}
impl Event {
    fn encode(&self, b: &mut Vec<u8>) -> Result<()> {
        b.extend(self.id);
        match &self.operation {
            Operation::Registration(x) => {
                b.push(1);
                let v = x.request.bytes()?;
                b.extend((v.len() as u64).to_le_bytes());
                b.extend(v);
                b.extend(x.admin_signature);
                b.extend(x.consensus_pop);
            }
            Operation::SecurityRemoval(x) => {
                b.push(2);
                b.extend(x.message());
                b.extend(x.signature);
            }
            Operation::Deposit {
                pool,
                role: r,
                amount,
            } => {
                b.push(3);
                b.extend(pool);
                b.push(role(*r));
                amount.bytes(b);
            }
            Operation::Exit { position, shares } => {
                b.push(4);
                b.extend(position);
                shares.bytes(b);
            }
            Operation::AuthorizedExit {
                position,
                units,
                statement,
                proof,
            } => {
                if statement.is_empty()
                    || statement.len() > 1024
                    || proof.is_empty()
                    || proof.len() > 65536
                    || *units == Units::ZERO
                {
                    return Err(Reject::Bounds);
                }
                b.push(7);
                b.extend(position);
                b.extend(units.encode());
                b.extend((statement.len() as u16).to_le_bytes());
                b.extend(statement);
            }
            Operation::Redelegate {
                position,
                shares,
                destination,
            } => {
                b.push(5);
                b.extend(position);
                shares.bytes(b);
                b.extend(destination);
            }
            Operation::NetReward { pool, amount } => {
                b.push(6);
                b.extend(pool);
                amount.bytes(b);
            }
        }
        Ok(())
    }
}
/// Tests select these block records. This API does not establish native finality.
/// `state` commits the previous registry, backing, queues and logical history.
#[derive(Clone)]
pub struct ComponentBlock {
    pub network: Id,
    pub context: Id,
    pub height: u64,
    pub block: Id,
    pub state: Id,
    pub maturity_time: u64,
    pub events: Vec<Event>,
}
impl ComponentBlock {
    fn identity(&self) -> Result<Id> {
        let mut b = vec![];
        b.extend(self.network);
        b.extend(self.context);
        b.extend(self.height.to_le_bytes());
        b.extend(self.block);
        b.extend(self.state);
        b.extend(self.maturity_time.to_le_bytes());
        b.extend((self.events.len() as u64).to_le_bytes());
        for event in &self.events {
            event.encode(&mut b)?;
        }
        Ok(digest(
            b"CEC/DPoS/S04/selected-block/NOT-FINALITY/v1",
            &[&b],
        ))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub block: Id,
    pub height: u64,
    pub reward_roster: Id,
    pub next_roster: Id,
    pub last_commit_roster: Option<Id>,
    pub reward_positions: Vec<Id>,
    pub update: Option<Scheduled>,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Reducer<E: Accounting = Economy> {
    registry: Registry,
    context: Id,
    clock: EpochClock,
    height: u64,
    time: u64,
    economy: E,
    scheduled: BTreeMap<u64, Scheduled>,
    history: BTreeMap<u64, Roster>,
    accepted: BTreeMap<u64, (Id, Outcome)>,
    event_ids: BTreeSet<Id>,
    example_admissions: BTreeSet<Id>,
    obligations: BTreeSet<Id>,
}
impl Reducer<Economy> {
    pub fn from_plan(
        plan: &InitializationPlan,
        trust: &PlanTrust,
        registry: Registry,
        clock: EpochClock,
    ) -> Result<Self> {
        let funded = plan.checked_funding(trust, &registry)?;
        let mut positions = vec![];
        for d in plan.dispositions() {
            for leg in &d.bonded {
                let mut b = vec![];
                b.extend(d.allocation.asset);
                b.extend(d.allocation.ordinal.to_le_bytes());
                b.extend(leg.pool);
                b.push(role(leg.role));
                positions.push((
                    digest(b"CEC/DPoS/S04/initial-position/v1", &[&b]),
                    leg.pool,
                    leg.role,
                    u128::from(leg.amount),
                ));
            }
        }
        let totals = plan.totals();
        let context = digest(
            b"CEC/DPoS/S04/checked-plan-context/v1",
            &[
                &registry.network(),
                &registry.context(),
                &trust.preparation,
                &trust.artifact,
            ],
        );
        let state = Self::initialize(
            registry,
            context,
            clock,
            positions,
            totals.liquid,
            totals.locked,
            totals.issued,
        )?;
        if state.economy.funded()? != funded {
            return Err(Reject::Context);
        }
        Ok(state)
    }
    fn initialize(
        registry: Registry,
        context: Id,
        clock: EpochClock,
        positions: Vec<(Id, Id, Role, u128)>,
        liquid: u128,
        locked: u128,
        issued: u128,
    ) -> Result<Self> {
        clock.first_snapshot()?;
        let mut economy = Economy {
            positions: BTreeMap::new(),
            pools: BTreeMap::new(),
            pending: BTreeMap::new(),
            exits: BTreeMap::new(),
            liquid: Fraction::atoms(liquid),
            locked: Fraction::atoms(locked),
            issued,
        };
        for (id, pool, role, amount) in positions {
            registry.get(&pool)?;
            economy.insert(id, pool, role, Fraction::atoms(amount))?;
        }
        Self::from_accounting(registry, context, clock, economy)
    }
    #[cfg(test)]
    pub(crate) fn selected_fixture(
        registry: Registry,
        clock: EpochClock,
        funded: BTreeMap<Id, Funded>,
        liquid: u128,
    ) -> Result<Self> {
        let mut positions = vec![];
        let mut issued = liquid;
        for (pool, f) in funded {
            for (r, n) in [
                (Role::SelfBond, f.self_bond),
                (Role::Delegation, f.delegation),
            ] {
                issued = issued.checked_add(n).ok_or(Reject::Bounds)?;
                if n > 0 {
                    positions.push((Self::fixture_position(pool, r), pool, r, n));
                }
            }
        }
        Self::initialize(registry, [77; 32], clock, positions, liquid, 0, issued)
    }
    #[cfg(test)]
    pub(crate) fn fixture_position(pool: Id, r: Role) -> Id {
        digest(b"S04/test-only/position", &[&pool, &[role(r)]])
    }
    pub fn positions(&self) -> &BTreeMap<Id, Position> {
        &self.economy.positions
    }
    pub fn exited(&self, id: Id) -> Option<&Exited> {
        self.economy.exits.get(&id)
    }
    pub fn position_value(&self, id: Id) -> Result<Fraction> {
        self.economy.value(id)
    }
    pub fn backing(&self, pool: Id) -> Result<Fraction> {
        Ok(self.economy.pools.get(&pool).ok_or(Reject::State)?.backing)
    }
    pub fn total_shares(&self, pool: Id) -> Result<Fraction> {
        Ok(self.economy.pools.get(&pool).ok_or(Reject::State)?.shares)
    }
    pub fn deferred_power(&self, pool: Id) -> Result<Fraction> {
        let r = self.roster_internal(self.height)?;
        let p = r
            .members
            .iter()
            .find(|x| x.pool == pool)
            .ok_or(Reject::State)?
            .power as u128;
        self.backing(pool)?.sub(Fraction::atoms(p))
    }
}
impl<E: Accounting> Reducer<E> {
    pub(crate) fn from_accounting(
        registry: Registry,
        context: Id,
        clock: EpochClock,
        economy: E,
    ) -> Result<Self> {
        clock.first_snapshot()?;
        if context == [0; 32] {
            return Err(Reject::Context);
        }
        economy.conserved()?;
        let members = registry
            .select_exact_with_incumbents(&economy.funded()?, &BTreeSet::new())?
            .into_iter()
            .map(|s| {
                Ok(Member {
                    pool: s.pool,
                    key: registry.get(&s.pool)?.consensus,
                    power: i64::try_from(s.power).map_err(|_| Reject::Bounds)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let roster = Roster::new(
            registry.network(),
            context,
            clock.initial_height,
            context,
            members,
        )?;
        let initial_ids = economy.initial_ids();
        Ok(Self {
            registry,
            context,
            clock,
            height: clock.initial_height - 1,
            time: 0,
            economy,
            scheduled: BTreeMap::new(),
            history: BTreeMap::from([(clock.initial_height, roster)]),
            accepted: BTreeMap::new(),
            event_ids: initial_ids,
            example_admissions: BTreeSet::new(),
            obligations: BTreeSet::new(),
        })
    }
    pub(crate) fn accounting(&self) -> &E {
        &self.economy
    }
    pub(crate) fn accounting_mut(&mut self) -> &mut E {
        &mut self.economy
    }
    pub fn context(&self) -> Id {
        self.context
    }
    pub fn height(&self) -> u64 {
        self.height
    }
    pub(crate) fn applied_transition(&self, height: u64) -> Option<Id> {
        self.accepted.get(&height).map(|(id, _)| *id)
    }
    /// Optional-domain preflight. Use the SAME accountant/selector on a
    /// disposable projection, honoring every emitted batch before later queued
    /// requests. No projected receipt becomes an applied transition or authority.
    pub(crate) fn check_exit_domain(&self) -> Result<()> {
        let mut projected = self.economy.clone();
        let incumbents = self
            .roster_internal(self.height)?
            .members
            .iter()
            .map(|m| m.pool)
            .collect();
        self.registry
            .select_exact_with_incumbents(&projected.funded()?, &incumbents)?;
        let source = self.state_binding();
        for update in self.scheduled.values() {
            update.effective_at.checked_add(1).ok_or(Reject::Bounds)?;
            projected.settle(
                &update.operations,
                update.effective_at,
                self.time,
                source,
                update.transition,
            )?;
            self.registry
                .select_exact_with_incumbents(&projected.funded()?, &incumbents)?;
        }
        let pending = projected.pending_ids();
        if !pending.is_empty() {
            let first = self.clock.first_snapshot()?;
            let snapshot = if self.height < first {
                first
            } else {
                let epochs = (self.height - first) / EPOCH_BLOCKS + 1;
                first
                    .checked_add(epochs.checked_mul(EPOCH_BLOCKS).ok_or(Reject::Bounds)?)
                    .ok_or(Reject::Bounds)?
            };
            let effective = EpochClock::activation(snapshot)?;
            effective.checked_add(1).ok_or(Reject::Bounds)?;
            projected.settle(&pending, effective, self.time, source, source)?;
            self.registry
                .select_exact_with_incumbents(&projected.funded()?, &incumbents)?;
        }
        Ok(())
    }
    pub fn registry(&self) -> &Registry {
        &self.registry
    }
    pub fn pending_count(&self) -> usize {
        self.economy.pending_ids().len()
    }
    pub fn history(&self) -> &BTreeMap<u64, Roster> {
        &self.history
    }
    pub fn scheduled(&self) -> &BTreeMap<u64, Scheduled> {
        &self.scheduled
    }
    pub fn obligations(&self) -> &BTreeSet<Id> {
        &self.obligations
    }
    /// Canonical binding for selected block DATA; not an authenticated state root.
    pub fn state_binding(&self) -> Id {
        let mut b = self.economy.bytes();
        b.extend(self.registry.root());
        b.extend(self.context);
        b.extend(self.clock.initial_height.to_le_bytes());
        b.extend(self.height.to_le_bytes());
        b.extend(self.time.to_le_bytes());
        b.extend((self.history.len() as u64).to_le_bytes());
        for (h, r) in &self.history {
            b.extend(h.to_le_bytes());
            b.extend(r.id());
        }
        b.extend((self.scheduled.len() as u64).to_le_bytes());
        for (h, s) in &self.scheduled {
            b.extend(h.to_le_bytes());
            b.extend(s.emitted_at.to_le_bytes());
            b.extend(s.effective_at.to_le_bytes());
            b.extend(s.transition);
            b.extend(s.roster.id());
            b.extend((s.deltas.len() as u64).to_le_bytes());
            for d in &s.deltas {
                b.extend(d.key);
                b.extend(d.power.to_le_bytes());
            }
            b.extend((s.operations.len() as u64).to_le_bytes());
            for id in &s.operations {
                b.extend(id);
            }
        }
        b.extend((self.accepted.len() as u64).to_le_bytes());
        for (h, (id, _)) in &self.accepted {
            b.extend(h.to_le_bytes());
            b.extend(id);
        }
        b.extend((self.event_ids.len() as u64).to_le_bytes());
        for id in &self.event_ids {
            b.extend(id);
        }
        b.extend((self.example_admissions.len() as u64).to_le_bytes());
        for id in &self.example_admissions {
            b.extend(id);
        }
        b.extend((self.obligations.len() as u64).to_le_bytes());
        for id in &self.obligations {
            b.extend(id);
        }
        digest(b"CEC/DPoS/S04/component-state/v1", &[&b])
    }
    fn roster_internal(&self, h: u64) -> Result<&Roster> {
        self.history
            .range(..=h)
            .next_back()
            .map(|(_, r)| r)
            .ok_or(Reject::State)
    }
    pub fn historical_roster(&self, h: u64) -> Result<&Roster> {
        if h > self.height {
            return Err(Reject::State);
        }
        self.roster_internal(h)
    }
    fn projected(&self, h: u64) -> Result<Roster> {
        let mut r = self.roster_internal(h)?.clone();
        for (_, s) in self.scheduled.range(..=h) {
            r = s.roster.clone();
        }
        Ok(r)
    }
    /// Preview performs all checks against a clone and leaves every queue and
    /// committed field untouched. It is not a finalized state transition.
    pub fn prepare(&self, b: &ComponentBlock) -> Result<Outcome> {
        let mut copy = self.clone();
        copy.apply_selected_block(b)
    }
    pub fn apply_selected_block(&mut self, b: &ComponentBlock) -> Result<Outcome> {
        if b.events
            .iter()
            .any(|e| matches!(&e.operation, Operation::AuthorizedExit { .. }))
        {
            return Err(Reject::Authorization);
        }
        self.apply_selected_block_with(b, |_, _, _, _| Ok(()))
    }
    /// Changes only the cloned backend after ordinary block/replay checks.
    /// The I3 hook stages checked canonical intent; its enclosing transaction
    /// verifies every owner proof before publishing the candidate reducer.
    pub(crate) fn apply_selected_block_with<F>(
        &mut self,
        b: &ComponentBlock,
        mut hook: F,
    ) -> Result<Outcome>
    where
        F: FnMut(&mut E, &Event, u64, u64) -> Result<()>,
    {
        let id = b.identity()?;
        if let Some((old, outcome)) = self.accepted.get(&b.height) {
            return if *old == id {
                Ok(outcome.clone())
            } else {
                Err(Reject::Conflict)
            };
        }
        let mut next = self.clone();
        let outcome = next.apply_new(b, id, &mut hook)?;
        *self = next;
        Ok(outcome)
    }
    fn apply_new<F>(&mut self, b: &ComponentBlock, id: Id, hook: &mut F) -> Result<Outcome>
    where
        F: FnMut(&mut E, &Event, u64, u64) -> Result<()>,
    {
        if b.network != self.registry.network()
            || b.context != self.context
            || b.state != self.state_binding()
            || b.block == [0; 32]
        {
            return Err(Reject::Context);
        }
        if b.height != self.height.checked_add(1).ok_or(Reject::Bounds)?
            || b.maturity_time < self.time
        {
            return Err(Reject::Conflict);
        }
        self.economy.begin_block(b.height, b.maturity_time)?;
        // Apply emitted authority before H+2 reward selection; no current-registry
        // eligibility recheck may cancel an already emitted normal transition.
        if let Some(update) = self.scheduled.remove(&b.height) {
            self.economy
                .settle(&update.operations, b.height, b.maturity_time, b.state, id)?;
            self.history.insert(b.height, update.roster);
        }
        let reward = self.roster_internal(b.height)?.clone();
        let reward_positions = self.economy.reward_positions(&reward);
        let previous = if b.height > self.clock.initial_height {
            Some(self.roster_internal(b.height - 1)?.id())
        } else {
            None
        };
        let mut removals = BTreeSet::new();
        for e in &b.events {
            if e.id == [0; 32] || !self.event_ids.insert(e.id) {
                return Err(Reject::Conflict);
            }
            hook(&mut self.economy, e, b.height, b.maturity_time)?;
            match &e.operation {
                Operation::Registration(s) => self.registry.apply(s)?,
                Operation::SecurityRemoval(s) => {
                    self.registry.lifecycle(s)?;
                    removals.insert(s.pool);
                }
                Operation::Deposit { pool, role, amount } => {
                    if !self.registry.get(pool)?.accepts_delegation() {
                        return Err(Reject::State);
                    }
                    self.economy.queue_deposit(e.id, *pool, *role, *amount)?;
                }
                Operation::Exit { position, shares } => {
                    self.request_outgoing(e.id, *position, *shares, None, b, id, &reward)?
                }
                Operation::AuthorizedExit {
                    position, units, ..
                } => self.request_outgoing(
                    e.id,
                    *position,
                    Fraction::atoms(u128::from(units.get())),
                    None,
                    b,
                    id,
                    &reward,
                )?,
                Operation::Redelegate {
                    position,
                    shares,
                    destination,
                } => {
                    if !self.registry.get(destination)?.accepts_delegation() {
                        return Err(Reject::State);
                    }
                    // Self-bond is operator-specific; moving it cannot silently
                    // claim self-bond authority at another registered pool.
                    if self.economy.position(*position)?.role == Role::SelfBond {
                        return Err(Reject::Authorization);
                    }
                    self.request_outgoing(
                        e.id,
                        *position,
                        *shares,
                        Some(*destination),
                        b,
                        id,
                        &reward,
                    )?;
                }
                Operation::NetReward { pool, amount } => {
                    amount.positive_atoms()?;
                    if !reward.contains(*pool) {
                        return Err(Reject::Authorization);
                    }
                    self.economy.net_reward(*pool, *amount)?;
                }
            }
        }
        let routine = self.clock.is_snapshot(b.height)?;
        let update = if routine || !removals.is_empty() {
            let effective = EpochClock::activation(b.height)?;
            let old = self.projected(effective)?;
            let (members, operations) = if routine {
                let reserved: BTreeSet<_> = self
                    .scheduled
                    .values()
                    .flat_map(|s| s.operations.iter().copied())
                    .collect();
                let operations: Vec<_> = self
                    .economy
                    .pending_ids()
                    .into_iter()
                    .filter(|x| !reserved.contains(x))
                    .collect();
                let mut projected = self.economy.clone();
                projected.settle(&operations, effective, b.maturity_time, b.state, id)?;
                let funded = projected.funded()?;
                let incumbents = reward.members.iter().map(|m| m.pool).collect();
                let selected = self
                    .registry
                    .select_exact_with_incumbents(&funded, &incumbents)?;
                let members = selected
                    .into_iter()
                    .map(|s| {
                        Ok(Member {
                            pool: s.pool,
                            key: self.registry.get(&s.pool)?.consensus,
                            power: i64::try_from(s.power).map_err(|_| Reject::Bounds)?,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                (members, operations)
            } else {
                (
                    old.members
                        .iter()
                        .filter(|m| !removals.contains(&m.pool))
                        .copied()
                        .collect(),
                    vec![],
                )
            };
            let roster = Roster::new(
                self.registry.network(),
                self.context,
                effective,
                id,
                members,
            )?;
            let update = Scheduled {
                emitted_at: b.height,
                effective_at: effective,
                transition: id,
                deltas: deltas(&old, &roster),
                roster,
                operations,
            };
            if self.scheduled.insert(effective, update.clone()).is_some() {
                return Err(Reject::Conflict);
            }
            Some(update)
        } else {
            None
        };
        self.economy.conserved()?;
        self.height = b.height;
        self.time = b.maturity_time;
        let outcome = Outcome {
            block: b.block,
            height: b.height,
            reward_roster: reward.id(),
            next_roster: self
                .projected(b.height.checked_add(1).ok_or(Reject::Bounds)?)?
                .id(),
            last_commit_roster: previous,
            reward_positions,
            update,
        };
        self.accepted.insert(b.height, (id, outcome.clone()));
        Ok(outcome)
    }
    fn request_outgoing(
        &mut self,
        id: Id,
        position: Id,
        shares: Fraction,
        destination: Option<Id>,
        b: &ComponentBlock,
        transition: Id,
        current: &Roster,
    ) -> Result<()> {
        let p = self.economy.position(position)?;
        if shares == Fraction::ZERO {
            return Err(Reject::Bounds);
        }
        p.shares.sub(shares)?;
        if self.economy.has_outgoing(position) {
            return Err(Reject::Conflict);
        }
        // Amended30C.1: a finalized, emitted future activation commits this
        // pool's backing/eligibility even before it has effective voting power.
        // Keep the owner-requested exit pending for the next routine calculation;
        // do not consume committed backing or invent an expedited ordinary update.
        let inactive = !current.contains(p.pool)
            && !self.scheduled.values().any(|s| s.roster.contains(p.pool));
        self.economy
            .queue_outgoing(id, position, shares, destination)?;
        if inactive && destination.is_none() {
            self.economy
                .settle(&[id], b.height, b.maturity_time, b.state, transition)?;
        }
        Ok(())
    }
    /// Read-only attribution under the independently selected historical roster.
    /// This grants no current admission, monetary validity or obligation release.
    pub fn attribute_historical(
        &self,
        message: &ComponentMessage,
        signatures: &[(Id, [u8; 64])],
    ) -> Result<()> {
        let r = self.historical_roster(message.height)?;
        check_weighted(r, message, signatures)
    }
    /// A component replay/height boundary only. It records an outstanding reference
    /// and has no reserve/spend/cancel API. Native cross-roster obligation transfer
    /// and enforcement are mandatory before activation.
    pub fn record_current_example(
        &mut self,
        message: &ComponentMessage,
        signatures: &[(Id, [u8; 64])],
        purpose: Id,
        payload: Id,
        obligation: Id,
    ) -> Result<()> {
        if message.height != self.height
            || message.purpose != purpose
            || message.payload != payload
            || obligation == [0; 32]
        {
            return Err(Reject::Context);
        }
        self.attribute_historical(message, signatures)?;
        let id = message.bytes();
        if self.example_admissions.contains(&id) {
            return Err(Reject::Conflict);
        }
        self.example_admissions.insert(id);
        self.obligations.insert(obligation);
        Ok(())
    }
}

/// There is deliberately no serialized replacement Certificate family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentMessage {
    pub network: Id,
    pub context: Id,
    pub height: u64,
    pub roster: Id,
    pub purpose: Id,
    pub payload: Id,
}
impl ComponentMessage {
    pub fn bytes(&self) -> Id {
        digest(
            b"CEC/DPoS/S04/weighted-component-evidence/NOT-NATIVE/v1",
            &[
                &self.network,
                &self.context,
                &self.height.to_le_bytes(),
                &self.roster,
                &self.purpose,
                &self.payload,
            ],
        )
    }
}
pub fn check_weighted(
    roster: &Roster,
    message: &ComponentMessage,
    signatures: &[(Id, [u8; 64])],
) -> Result<()> {
    if message.network != roster.network
        || message.context != roster.context
        || message.roster != roster.id
        || message.height < roster.start
    {
        return Err(Reject::Context);
    }
    let mut signers = BTreeSet::new();
    let mut signed = 0u128;
    for (key, signature) in signatures {
        if !signers.insert(*key) {
            return Err(Reject::Conflict);
        }
        let member = roster
            .members
            .iter()
            .find(|m| m.key == *key)
            .ok_or(Reject::Authorization)?;
        registry::verify(*key, &message.bytes(), *signature)?;
        signed = signed
            .checked_add(member.power as u128)
            .ok_or(Reject::Bounds)?;
    }
    if signed.checked_mul(3).ok_or(Reject::Bounds)?
        <= roster.total.checked_mul(2).ok_or(Reject::Bounds)?
    {
        return Err(Reject::Authorization);
    }
    Ok(())
}
