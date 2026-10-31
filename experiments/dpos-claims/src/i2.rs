//! Finite ownership-unit experiment, never native admission or another ledger.
#[path = "i3.rs"]
pub mod i3;

pub use crate::i2_proof::Artifacts;
use crate::{
    Reject, Result,
    i2_value::{MAX, Pool, Q, Units, exact_basis_split},
};
use cec_nam::{
    Id, digest,
    genesis::{Genesis, Trust},
    genesis_partition::{self as gp, Entitlement, Role},
    note::{self, FieldBytes},
    proof::{Membership, NoteTree},
};
use ff::Field;
use pasta_curves::Fp;
use std::collections::{BTreeMap, BTreeSet};
pub const MAX_HISTORIES: usize = 2;
pub const MAX_CLAIMS: usize = 4096;
pub const EXIT_SECONDS: u64 = 604800;
pub(crate) const CLAIM_TAG: u64 = 0x49324311;
pub(crate) const NF_TAG: u64 = 0x49324312;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Pending = 1,
    Committed = 2,
    Active = 3,
    Exit = 4,
    Mature = 5,
    Resolved = 6,
    Reserved = 7,
}
impl Class {
    pub fn is_shares(self) -> bool {
        matches!(self, Self::Pending | Self::Committed | Self::Active)
    }
}
/// Selected immutable historical snapshot. Basis is in THAT snapshot's units;
/// neither this record nor its digest authenticates misconduct/native finality.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct History {
    pub validator: Id,
    pub start_height: u64,
    pub end_height: u64,
    pub liability_end_seconds: u64,
    pub backing: Units,
    pub supply: Units,
}
impl History {
    pub fn identity(&self) -> Result<Id> {
        if self.validator == [0; 32]
            || self.start_height == 0
            || self.end_height < self.start_height
            || self.liability_end_seconds == 0
            || self.supply == Units::ZERO
        {
            return Err(Reject::Bounds);
        }
        Pool::new(self.backing, self.supply)?;
        Ok(digest(
            b"DPoS/I2/units-history/v2/seconds",
            &[
                &self.validator,
                &self.start_height.to_le_bytes(),
                &self.end_height.to_le_bytes(),
                &self.liability_end_seconds.to_le_bytes(),
                &self.backing.encode(),
                &self.supply.encode(),
            ],
        ))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exposure {
    pub history: Id,
    pub basis: Units,
    pub accounted: Units,
    pub paid: Units,
    pub debt: Units,
}
impl Exposure {
    pub fn new(history: Id, basis: Units) -> Self {
        Self {
            history,
            basis,
            accounted: Units::ZERO,
            paid: Units::ZERO,
            debt: Units::ZERO,
        }
    }
}
/// Share and Reserved classes use ownership units. Reserved units are bound to
/// one accepted request. Exit uses asset quanta. Mature contains only the same
/// owner's freely mergeable carry strictly below one native atom.
#[derive(Clone, PartialEq, Eq)]
pub struct Metadata {
    pub pool: Id,
    pub role: Role,
    pub class: Class,
    pub units: Units,
    pub effective_height: u64,
    pub maturity_seconds: u128,
    pub reservation: Id,
    pub exposures: Vec<Exposure>,
}
impl Metadata {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.pool == [0; 32]
            || self.effective_height == 0
            || self.exposures.len() > MAX_HISTORIES
            || ((self.class.is_shares() || self.class == Class::Reserved)
                && (self.units == Units::ZERO || self.maturity_seconds != 0))
            || ((self.class == Class::Reserved) != (self.reservation != [0; 32]))
            || (matches!(self.class, Class::Exit | Class::Resolved) && self.maturity_seconds == 0)
            || (self.class == Class::Mature
                && (self.units.get() >= Q
                    || self.maturity_seconds != 0
                    || !self.exposures.is_empty()))
            || self.maturity_seconds > u128::from(u64::MAX) + u128::from(EXIT_SECONDS)
        {
            return Err(Reject::Bounds);
        }
        let mut b = b"DPI2M\x03".to_vec();
        b.extend(self.pool);
        b.push(match self.role {
            Role::SelfBond => 1,
            Role::Delegation => 2,
        });
        b.push(self.class as u8);
        b.extend(self.units.encode());
        b.extend(self.effective_height.to_le_bytes());
        b.extend(self.maturity_seconds.to_le_bytes());
        b.extend(self.reservation);
        b.push(self.exposures.len() as u8);
        let mut previous = None;
        for e in &self.exposures {
            if e.history == [0; 32]
                || e.basis == Units::ZERO
                || previous.is_some_and(|p| p >= e.history)
                || (self.class != Class::Resolved
                    && (e.accounted != Units::ZERO
                        || e.paid != Units::ZERO
                        || e.debt != Units::ZERO))
            {
                return Err(Reject::Encoding);
            }
            previous = Some(e.history);
            b.extend(e.history);
            b.extend(e.basis.encode());
            b.extend(e.accounted.encode());
            b.extend(e.paid.encode());
            b.extend(e.debt.encode());
        }
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 105 || &b[..6] != b"DPI2M\x03" {
            return Err(Reject::Encoding);
        }
        let count = b[104] as usize;
        if count > MAX_HISTORIES || b.len() != 105 + 64 * count {
            return Err(Reject::Encoding);
        }
        let exposures = b[105..]
            .chunks_exact(64)
            .map(|e| {
                Ok(Exposure {
                    history: e[..32].try_into().unwrap(),
                    basis: Units::decode(&e[32..40])?,
                    accounted: Units::decode(&e[40..48])?,
                    paid: Units::decode(&e[48..56])?,
                    debt: Units::decode(&e[56..64])?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let value = Self {
            pool: b[6..38].try_into().unwrap(),
            role: match b[38] {
                1 => Role::SelfBond,
                2 => Role::Delegation,
                _ => return Err(Reject::Encoding),
            },
            class: match b[39] {
                1 => Class::Pending,
                2 => Class::Committed,
                3 => Class::Active,
                4 => Class::Exit,
                5 => Class::Mature,
                6 => Class::Resolved,
                7 => Class::Reserved,
                _ => return Err(Reject::Encoding),
            },
            units: Units::decode(&b[40..48])?,
            effective_height: u64::from_le_bytes(b[48..56].try_into().unwrap()),
            maturity_seconds: u128::from_le_bytes(b[56..72].try_into().unwrap()),
            reservation: b[72..104].try_into().unwrap(),
            exposures,
        };
        if value.encode()? != b {
            return Err(Reject::Encoding);
        }
        Ok(value)
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(b"DPoS/I2/unit-public-facts/v3", &[&self.encode()?]))
    }
    /// Terminal append budget: each additional history, full exit request,
    /// realization, approved liability resolution, redemption, and eventual
    /// mature-carry merge.
    /// Mature merges free two/use one reserve.
    pub fn reserved_slots(&self) -> u32 {
        if self.class.is_shares() {
            (MAX_HISTORIES - self.exposures.len()) as u32 + 5
        } else if self.class == Class::Reserved {
            4
        } else if self.class == Class::Exit {
            3
        } else if self.class == Class::Resolved {
            2
        } else {
            1
        }
    }
}
#[derive(Clone)]
pub struct Claim {
    pub(crate) owner: FieldBytes,
    pub(crate) origin: Id,
    pub(crate) rho: FieldBytes,
    pub metadata: Metadata,
}
impl Claim {
    pub fn commitment(&self, binding: Id, profile: Id) -> Result<FieldBytes> {
        if self.owner.is_zero() || self.rho.is_zero() || self.origin == [0; 32] {
            return Err(Reject::Authorization);
        }
        let values = [
            note::asset_limbs(binding).to_vec(),
            note::asset_limbs(profile).to_vec(),
            note::asset_limbs(self.origin).to_vec(),
            note::asset_limbs(self.metadata.identity()?).to_vec(),
            vec![self.owner.field(), self.rho.field()],
        ]
        .concat();
        Ok(FieldBytes::from_field(
            values
                .into_iter()
                .fold(Fp::from(CLAIM_TAG), |h, x| note::hash([h, x])),
        ))
    }
    pub fn nullifier(&self, binding: Id, profile: Id, secret: Fp) -> Result<FieldBytes> {
        Ok(FieldBytes::from_field(note::hash([
            Fp::from(NF_TAG),
            secret,
            self.commitment(binding, profile)?.field(),
        ])))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Adopt = 1,
    Split = 2,
    AttachSelectedHistory = 3,
    Exit = 4,
    Redeem = 5,
    Merge = 6,
    Settle = 7,
    RequestExit = 8,
    RealizeExit = 9,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Statement {
    pub binding: Id,
    pub profile: Id,
    pub checkpoint: Id,
    pub action: Action,
    pub entitlement: Id,
    pub genesis_owner: FieldBytes,
    pub root: FieldBytes,
    pub nullifiers: Vec<FieldBytes>,
    pub inputs: Vec<Metadata>,
    pub outputs: Vec<(FieldBytes, Metadata)>,
    pub payout_atoms: u64,
}
impl Statement {
    pub(crate) fn fields(&self) -> Result<Vec<Fp>> {
        if [self.binding, self.profile, self.checkpoint].contains(&[0; 32]) {
            return Err(Reject::Context);
        }
        let shape = (self.inputs.len(), self.outputs.len());
        let valid = match self.action {
            Action::Adopt => shape == (0, 1),
            Action::Split => shape == (1, 2),
            Action::AttachSelectedHistory | Action::RequestExit => {
                matches!(shape, (1, 1) | (1, 2))
            }
            Action::Exit | Action::Redeem | Action::Settle | Action::RealizeExit => shape == (1, 1),
            Action::Merge => shape == (2, 1),
        };
        if !valid
            || self.nullifiers.len() != shape.0
            || self.payout_atoms > cec_nam::supply::TOTAL_CEC as u64
        {
            return Err(Reject::Encoding);
        }
        let mut fields = [
            note::asset_limbs(self.binding).to_vec(),
            note::asset_limbs(self.profile).to_vec(),
            note::asset_limbs(self.checkpoint).to_vec(),
            vec![Fp::from(self.action as u64), Fp::from(self.payout_atoms)],
        ]
        .concat();
        if self.action == Action::Adopt {
            if self.entitlement == [0; 32]
                || self.genesis_owner.is_zero()
                || !self.root.is_zero()
                || self.payout_atoms != 0
            {
                return Err(Reject::Encoding);
            }
            fields.extend(note::asset_limbs(self.entitlement));
            fields.push(self.genesis_owner.field());
        } else {
            if self.entitlement != [0; 32]
                || !self.genesis_owner.is_zero()
                || self.root.is_zero()
                || self.nullifiers.iter().any(|n| n.is_zero())
                || self
                    .nullifiers
                    .iter()
                    .map(|n| n.bytes())
                    .collect::<BTreeSet<_>>()
                    .len()
                    != shape.0
            {
                return Err(Reject::Encoding);
            }
            fields.push(self.root.field());
            for (n, m) in self.nullifiers.iter().zip(&self.inputs) {
                fields.push(n.field());
                fields.extend(note::asset_limbs(m.identity()?));
            }
        }
        for (cm, m) in &self.outputs {
            if cm.is_zero() {
                return Err(Reject::Bounds);
            }
            fields.push(cm.field());
            fields.extend(note::asset_limbs(m.identity()?));
        }
        Ok(fields)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.fields()?;
        let mut b = b"DPI2S\x03".to_vec();
        b.extend(self.binding);
        b.extend(self.profile);
        b.extend(self.checkpoint);
        b.push(self.action as u8);
        b.extend(self.payout_atoms.to_le_bytes());
        b.extend(self.entitlement);
        b.extend(self.genesis_owner.bytes());
        b.extend(self.root.bytes());
        b.push(self.outputs.len() as u8);
        for n in &self.nullifiers {
            b.extend(n.bytes());
        }
        for m in self
            .inputs
            .iter()
            .chain(self.outputs.iter().map(|(_, m)| m))
        {
            let bytes = m.encode()?;
            b.extend((bytes.len() as u16).to_le_bytes());
            b.extend(bytes);
        }
        for (cm, _) in &self.outputs {
            b.extend(cm.bytes());
        }
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 208 || b.len() > 1024 || &b[..6] != b"DPI2S\x03" {
            return Err(Reject::Encoding);
        }
        let action = match b[102] {
            1 => Action::Adopt,
            2 => Action::Split,
            3 => Action::AttachSelectedHistory,
            4 => Action::Exit,
            5 => Action::Redeem,
            6 => Action::Merge,
            7 => Action::Settle,
            8 => Action::RequestExit,
            9 => Action::RealizeExit,
            _ => return Err(Reject::Encoding),
        };
        let ni = if action == Action::Adopt {
            0
        } else if action == Action::Merge {
            2
        } else {
            1
        };
        let no = b[207] as usize;
        if no == 0 || no > 2 {
            return Err(Reject::Encoding);
        }
        let mut offset = 208;
        let mut nullifiers = vec![];
        let field = |start: usize| {
            FieldBytes::new(
                b.get(start..start + 32)
                    .ok_or(Reject::Encoding)?
                    .try_into()
                    .unwrap(),
            )
            .map_err(|_| Reject::Encoding)
        };
        for _ in 0..ni {
            nullifiers.push(field(offset)?);
            offset += 32;
        }
        let mut metadata = vec![];
        for _ in 0..ni + no {
            let len = u16::from_le_bytes(
                b.get(offset..offset + 2)
                    .ok_or(Reject::Encoding)?
                    .try_into()
                    .unwrap(),
            ) as usize;
            offset += 2;
            if len > 233 {
                return Err(Reject::Bounds);
            }
            metadata.push(Metadata::decode(
                b.get(offset..offset + len).ok_or(Reject::Encoding)?,
            )?);
            offset += len;
        }
        let outputs_meta = metadata.split_off(ni);
        let mut outputs = vec![];
        for m in outputs_meta {
            outputs.push((field(offset)?, m));
            offset += 32;
        }
        if offset != b.len() {
            return Err(Reject::Encoding);
        }
        let statement = Self {
            binding: b[6..38].try_into().unwrap(),
            profile: b[38..70].try_into().unwrap(),
            checkpoint: b[70..102].try_into().unwrap(),
            action,
            payout_atoms: u64::from_le_bytes(b[103..111].try_into().unwrap()),
            entitlement: b[111..143].try_into().unwrap(),
            genesis_owner: field(143)?,
            root: field(175)?,
            nullifiers,
            inputs: metadata,
            outputs,
        };
        if statement.encode()? != b {
            return Err(Reject::Encoding);
        }
        Ok(statement)
    }
}
#[derive(Clone)]
pub struct Evidence {
    pub statement: Statement,
    pub proof: Vec<u8>,
}
#[derive(Clone)]
pub struct Witness {
    pub(crate) secret: Fp,
    pub(crate) inputs: Vec<Claim>,
    pub(crate) memberships: Vec<Membership>,
    pub(crate) outputs: Vec<Claim>,
    pub statement: Statement,
}
#[derive(Clone, PartialEq, Eq)]
pub struct SelectedHistory {
    pub height: u64,
    pub input_metadata: Id,
    pub records: Vec<History>,
    pub exposures: Vec<Exposure>,
    pub settlement_sink: Id,
}
/// Already approved owner-attributed asset-quanta allocation. This does not
/// select a rate/offense or authenticate a native penalty. The trusted caller
/// supplies this separately from owner-produced Evidence.
#[derive(Clone, PartialEq, Eq)]
pub struct LiabilityAllocation {
    pub history: Id,
    pub assessed: Units,
    pub due: Units,
    pub paid: Units,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Settlement {
    pub binding: Id,
    pub claim_nullifier: FieldBytes,
    pub input_metadata: Id,
    pub allocations: Vec<LiabilityAllocation>,
}
/// Total arithmetic over a bounded already-approved allocation. Full available
/// backing is used up to approved debt; insolvent remainder stays an obligation.
/// There is no offense/rate selection here and no loss charged to other shares.
pub fn resolve_allocations(
    input: &Metadata,
    allocations: &[LiabilityAllocation],
) -> Result<(Metadata, Units)> {
    input.encode()?;
    if input.class != Class::Exit || allocations.len() != input.exposures.len() {
        return Err(Reject::Encoding);
    }
    let (mut due, mut paid) = (0u128, 0u128);
    let mut out = input.clone();
    for ((old, new), a) in input
        .exposures
        .iter()
        .zip(&mut out.exposures)
        .zip(allocations)
    {
        if old.history != a.history
            || a.paid > a.due
            || (a.assessed == Units::ZERO && (a.due != Units::ZERO || a.paid != Units::ZERO))
        {
            return Err(Reject::Authorization);
        }
        due += u128::from(a.due.get());
        paid += u128::from(a.paid.get());
        new.accounted = a.assessed;
        new.paid = a.paid;
        new.debt = a.due.checked_sub(a.paid)?;
    }
    if paid != due.min(u128::from(input.units.get())) {
        return Err(Reject::Bounds);
    }
    let paid = Units::new(u64::try_from(paid).map_err(|_| Reject::Bounds)?)?;
    out.class = Class::Resolved;
    out.units = input.units.checked_sub(paid)?;
    out.encode()?;
    Ok((out, paid))
}
/// Independently selected APPLICATION DATA for an ALREADY EFFECTIVE closed
/// inactive/unscheduled exit epoch covering this pool's preexisting rights.
/// This is not a fresh owner request; late proof preserves the original maturity.
/// No later funding/assignment API exists here. Native roster verification is
/// still the caller's boundary, and a second/new epoch is not supported.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExitContext {
    pub height: u64,
    pub finalized_seconds: u64,
    pub effective_power: u64,
    pub emitted_backing_commitment: bool,
}
impl SelectedHistory {
    fn validate(&self) -> Result<()> {
        if self.height == 0
            || self.settlement_sink == [0; 32]
            || self.input_metadata == [0; 32]
            || self.records.len() != self.exposures.len()
            || self.records.is_empty()
            || self.records.len() > MAX_HISTORIES
        {
            return Err(Reject::Bounds);
        }
        let map = self
            .records
            .iter()
            .map(|r| Ok((r.identity()?, r)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        if map.len() != self.records.len() {
            return Err(Reject::Conflict);
        }
        let mut seen = BTreeSet::new();
        for e in &self.exposures {
            let r = map.get(&e.history).ok_or(Reject::Context)?;
            if !seen.insert(e.history)
                || e.basis == Units::ZERO
                || e.basis > r.supply
                || r.end_height > self.height
                || e.accounted != Units::ZERO
                || e.paid != Units::ZERO
                || e.debt != Units::ZERO
            {
                return Err(Reject::Bounds);
            }
        }
        Ok(())
    }
}
/// In-memory proof consumer. Native rights stay immutable. Asset effects here
/// are arithmetic DATA against initialized backing, never a delivered note.
#[derive(Clone, PartialEq, Eq)]
pub struct Harness {
    pub(crate) binding: Id,
    pub(crate) profile: Id,
    genesis: Genesis,
    consumed_entitlements: BTreeSet<Id>,
    spent: BTreeSet<Id>,
    commitments: Vec<FieldBytes>,
    selected: Option<SelectedHistory>,
    effective_height: u64,
    pools: BTreeMap<Id, Pool>,
    held_assets: Units,
    released_assets: Units,
    penalty_assets: Units,
    source_assets: Units,
    allocated_source: Units,
    observed_seconds: u128,
    reserved: u32,
    liabilities: BTreeMap<Id, Units>,
    exit_contexts: BTreeMap<Id, ExitContext>,
}
impl Harness {
    pub fn new(
        genesis: &Genesis,
        expected: Trust,
        effective_height: u64,
        selected: Option<SelectedHistory>,
    ) -> Result<Self> {
        if genesis.artifact_identity() != expected.artifact
            || genesis.context().proof != expected.proof
            || genesis.context().policy != expected.policy
            || effective_height == 0
        {
            return Err(Reject::Context);
        }
        if let Some(s) = &selected {
            s.validate()?;
        }
        let binding = digest(
            b"DPoS/I2/authenticated-unit-initialization/v2",
            &[
                &genesis.allocations().bootstrap().network,
                &genesis.context().identity(),
                &expected.artifact,
                &gp::state_digest(genesis.partition().state_bytes()),
            ],
        );
        let pools = genesis
            .partition()
            .pools()
            .iter()
            .map(|p| {
                let atoms =
                    u64::try_from(p.self_bond + p.delegation).map_err(|_| Reject::Bounds)?;
                let q = Units::from_atoms(atoms)?;
                Ok((p.registration.pool, Pool::new(q, q)?))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let reserved = u32::try_from(genesis.partition().entitlements().len())
            .map_err(|_| Reject::Bounds)?
            .checked_mul(8)
            .ok_or(Reject::Bounds)?;
        if reserved as usize > MAX_CLAIMS {
            return Err(Reject::Bounds);
        }
        let liabilities = selected
            .as_ref()
            .map(|s| {
                s.exposures
                    .iter()
                    .map(|e| (e.history, Units::ZERO))
                    .collect()
            })
            .unwrap_or_default();
        let h = Self {
            binding,
            profile: Artifacts::profile(),
            genesis: genesis.clone(),
            consumed_entitlements: BTreeSet::new(),
            spent: BTreeSet::new(),
            commitments: vec![],
            selected,
            effective_height,
            pools,
            held_assets: Units::ZERO,
            released_assets: Units::ZERO,
            penalty_assets: Units::ZERO,
            source_assets: Units::ZERO,
            allocated_source: Units::ZERO,
            observed_seconds: 0,
            reserved,
            liabilities,
            exit_contexts: BTreeMap::new(),
        };
        h.check_assets()?;
        Ok(h)
    }
    pub fn binding(&self) -> Id {
        self.binding
    }
    /// Public aggregate accounting DATA: bonded backing, owner-held assets,
    /// released native-amount DATA, and the selected liability sink balance.
    pub fn asset_totals(&self) -> (u128, Units, Units, Units) {
        (
            self.pools
                .values()
                .map(|p| u128::from(p.backing.get()))
                .sum(),
            self.held_assets,
            self.released_assets,
            self.penalty_assets,
        )
    }
    /// The joined component may allocate a bounded reward source from the
    /// authenticated liquid partition. It is separate from bonded backing and
    /// can only transfer existing assets inside this fixed envelope.
    fn check_assets(&self) -> Result<()> {
        let totals = self.genesis.partition().totals();
        let liquid = totals
            .liquid
            .checked_mul(u128::from(Q))
            .ok_or(Reject::Bounds)?;
        let expected = totals
            .bonded
            .checked_mul(u128::from(Q))
            .and_then(|n| n.checked_add(u128::from(self.allocated_source.get())))
            .ok_or(Reject::Bounds)?;
        if u128::from(self.allocated_source.get()) > liquid
            || self.source_assets > self.allocated_source
            || expected > u128::from(MAX)
        {
            return Err(Reject::Bounds);
        }
        let mut total = 0u128;
        for pool in self.pools.values() {
            Pool::new(pool.backing, pool.supply)?;
            total = total
                .checked_add(u128::from(pool.backing.get()))
                .ok_or(Reject::Bounds)?;
        }
        for assets in [
            self.held_assets,
            self.released_assets,
            self.penalty_assets,
            self.source_assets,
        ] {
            total = total
                .checked_add(u128::from(assets.get()))
                .ok_or(Reject::Bounds)?;
        }
        if total != expected {
            return Err(Reject::Bounds);
        }
        Ok(())
    }
    pub fn checkpoint(&self) -> Id {
        let mut b = vec![];
        b.extend((self.pools.len() as u32).to_le_bytes());
        for (id, p) in &self.pools {
            b.extend(id);
            b.extend(p.backing.encode());
            b.extend(p.supply.encode());
        }
        b.extend(self.held_assets.encode());
        b.extend(self.released_assets.encode());
        b.extend(self.penalty_assets.encode());
        b.extend(self.source_assets.encode());
        b.extend(self.allocated_source.encode());
        b.extend(self.observed_seconds.to_le_bytes());
        b.push(u8::from(self.selected.is_some()));
        if let Some(s) = &self.selected {
            b.extend(s.height.to_le_bytes());
            b.extend(s.input_metadata);
            b.extend(s.settlement_sink);
            b.push(s.records.len() as u8);
            for r in &s.records {
                b.extend(r.identity().expect("selected checked record"));
            }
            for e in &s.exposures {
                b.extend(e.history);
                b.extend(e.basis.encode());
            }
        }
        b.extend((self.liabilities.len() as u32).to_le_bytes());
        for (id, q) in &self.liabilities {
            b.extend(id);
            b.extend(q.encode());
        }
        b.extend((self.exit_contexts.len() as u32).to_le_bytes());
        for (id, c) in &self.exit_contexts {
            b.extend(id);
            b.extend(c.height.to_le_bytes());
            b.extend(c.finalized_seconds.to_le_bytes());
            b.extend(c.effective_power.to_le_bytes());
            b.push(u8::from(c.emitted_backing_commitment));
        }
        digest(b"DPoS/I2/selected-unit-checkpoint/v3", &[&self.binding, &b])
    }
    pub fn initial_metadata(&self, id: Id) -> Result<Metadata> {
        let e = self.entitlement(id)?;
        Ok(Metadata {
            pool: e.pool,
            role: e.role,
            class: Class::Pending,
            units: Units::from_atoms(e.amount)?,
            effective_height: self.effective_height,
            maturity_seconds: 0,
            reservation: [0; 32],
            exposures: vec![],
        })
    }
    fn entitlement(&self, id: Id) -> Result<&Entitlement> {
        let e = self
            .genesis
            .partition()
            .entitlements()
            .iter()
            .find(|e| e.identity == id)
            .ok_or(Reject::Authorization)?;
        let pool = self
            .genesis
            .partition()
            .pools()
            .iter()
            .find(|p| p.registration.pool == e.pool)
            .ok_or(Reject::Context)?;
        if e.consumed || (e.role == Role::SelfBond && pool.registration.financial_owner != e.owner)
        {
            return Err(Reject::Authorization);
        }
        Ok(e)
    }
    pub fn adoption(&self, id: Id, secret: Fp) -> Result<Witness> {
        let e = self.entitlement(id)?;
        let out = Claim {
            owner: FieldBytes::from_field(note::owner_hash(secret)),
            origin: id,
            rho: FieldBytes::from_field(crate::random()),
            metadata: self.initial_metadata(id)?,
        };
        let statement = Statement {
            binding: self.binding,
            profile: self.profile,
            checkpoint: self.checkpoint(),
            action: Action::Adopt,
            entitlement: id,
            genesis_owner: e.owner,
            root: FieldBytes::from_field(Fp::ZERO),
            nullifiers: vec![],
            inputs: vec![],
            outputs: vec![(
                out.commitment(self.binding, self.profile)?,
                out.metadata.clone(),
            )],
            payout_atoms: 0,
        };
        Ok(Witness {
            secret,
            inputs: vec![],
            memberships: vec![],
            outputs: vec![out],
            statement,
        })
    }
    pub fn continuation(
        &self,
        inputs: &[Claim],
        secret: Fp,
        outputs: Vec<Metadata>,
        action: Action,
        payout_atoms: u64,
    ) -> Result<Witness> {
        self.continuation_selected(inputs, secret, outputs, action, payout_atoms, None)
    }
    pub fn settlement_witness(
        &self,
        input: &Claim,
        secret: Fp,
        selected: &Settlement,
    ) -> Result<Witness> {
        let nf = input.nullifier(self.binding, self.profile, secret)?;
        let (out, _) = self.resolution_metadata(&input.metadata, nf, selected)?;
        self.continuation_selected(
            &[input.clone()],
            secret,
            vec![out],
            Action::Settle,
            0,
            Some(selected),
        )
    }
    fn continuation_selected(
        &self,
        inputs: &[Claim],
        secret: Fp,
        outputs: Vec<Metadata>,
        action: Action,
        payout_atoms: u64,
        selected: Option<&Settlement>,
    ) -> Result<Witness> {
        let w = self.continuation_unchecked(
            inputs,
            secret,
            outputs,
            action,
            payout_atoms,
            self.checkpoint(),
        )?;
        self.check_claim_context(&w.statement, self.checkpoint())?;
        self.check_accounting(&w.statement, selected)?;
        Ok(w)
    }
    /// Builds private membership and ownership inputs only. The caller must
    /// validate its action-specific public accounting before using the witness;
    /// admission still requires current context and a genuine proof.
    fn continuation_unchecked(
        &self,
        inputs: &[Claim],
        secret: Fp,
        outputs: Vec<Metadata>,
        action: Action,
        payout_atoms: u64,
        checkpoint: Id,
    ) -> Result<Witness> {
        if inputs.is_empty() || inputs.len() > 2 || action == Action::Adopt {
            return Err(Reject::Encoding);
        }
        let tree = NoteTree::new(&self.commitments).map_err(|_| Reject::State)?;
        let mut memberships = vec![];
        let mut nullifiers = vec![];
        for input in inputs {
            let cm = input.commitment(self.binding, self.profile)?;
            let pos = self
                .commitments
                .iter()
                .position(|x| *x == cm)
                .ok_or(Reject::State)?;
            memberships.push(tree.membership(pos as u32).map_err(|_| Reject::State)?);
            nullifiers.push(input.nullifier(self.binding, self.profile, secret)?);
        }
        let produced = outputs
            .into_iter()
            .map(|metadata| Claim {
                owner: FieldBytes::from_field(note::owner_hash(secret)),
                origin: inputs[0].origin,
                rho: FieldBytes::from_field(crate::random()),
                metadata,
            })
            .collect::<Vec<_>>();
        let statement = Statement {
            binding: self.binding,
            profile: self.profile,
            checkpoint,
            action,
            entitlement: [0; 32],
            genesis_owner: FieldBytes::from_field(Fp::ZERO),
            root: tree.root(),
            nullifiers,
            inputs: inputs.iter().map(|c| c.metadata.clone()).collect(),
            outputs: produced
                .iter()
                .map(|c| {
                    Ok((
                        c.commitment(self.binding, self.profile)?,
                        c.metadata.clone(),
                    ))
                })
                .collect::<Result<_>>()?,
            payout_atoms,
        };
        statement.fields()?;
        Ok(Witness {
            secret,
            inputs: inputs.to_vec(),
            memberships,
            outputs: produced,
            statement,
        })
    }
    pub fn claims(w: &Witness) -> Vec<Claim> {
        w.outputs.clone()
    }
    pub fn split_metadata(input: &Metadata, left: Units) -> Result<Vec<Metadata>> {
        if !input.class.is_shares() || left == Units::ZERO || left >= input.units {
            return Err(Reject::Bounds);
        }
        let mut a = input.clone();
        let mut b = input.clone();
        a.units = left;
        b.units = input.units.checked_sub(left)?;
        for ((old, x), y) in input
            .exposures
            .iter()
            .zip(&mut a.exposures)
            .zip(&mut b.exposures)
        {
            x.basis = exact_basis_split(old.basis, left, input.units)?;
            y.basis = old.basis.checked_sub(x.basis)?;
        }
        a.encode()?;
        b.encode()?;
        Ok(vec![a, b])
    }
    pub fn selected_metadata(&self, input: &Metadata) -> Result<Metadata> {
        let s = self.selected.as_ref().ok_or(Reject::Authorization)?;
        s.validate()?;
        if input.identity()? != s.input_metadata
            || !input.exposures.is_empty()
            || !matches!(input.class, Class::Pending | Class::Committed)
            || s.height < input.effective_height
        {
            return Err(Reject::State);
        }
        let mut out = input.clone();
        out.class = Class::Active;
        out.exposures = s.exposures.clone();
        out.exposures.sort_by_key(|e| e.history);
        out.encode()?;
        Ok(out)
    }
    pub fn exit_metadata(&self, input: &Metadata) -> Result<Metadata> {
        if !input.class.is_shares() {
            return Err(Reject::State);
        }
        let context = self
            .exit_contexts
            .get(&input.pool)
            .ok_or(Reject::Authorization)?;
        if context.effective_power != 0 || context.emitted_backing_commitment {
            return Err(Reject::Authorization);
        }
        if context.height < input.effective_height {
            return Err(Reject::Context);
        }
        let pool = *self.pools.get(&input.pool).ok_or(Reject::Context)?;
        let (_, assets) = pool.exit(input.units)?;
        let mut out = input.clone();
        out.class = Class::Exit;
        out.units = assets;
        out.maturity_seconds = u128::from(context.finalized_seconds) + u128::from(EXIT_SECONDS);
        out.encode()?;
        Ok(out)
    }
    pub fn redeem_metadata(&self, input: &Metadata) -> Result<(Metadata, u64)> {
        if !matches!(input.class, Class::Exit | Class::Resolved)
            || self.observed_seconds < input.maturity_seconds
        {
            return Err(Reject::State);
        }
        for e in &input.exposures {
            let records = self.selected.as_ref().ok_or(Reject::Authorization)?;
            let r = records
                .records
                .iter()
                .find(|r| r.identity().ok() == Some(e.history))
                .ok_or(Reject::Context)?;
            if self.observed_seconds < u128::from(r.liability_end_seconds) {
                return Err(Reject::State);
            }
            let assessed = *self.liabilities.get(&e.history).ok_or(Reject::Context)?;
            if (input.class == Class::Exit && assessed != Units::ZERO)
                || (input.class == Class::Resolved
                    && (e.accounted != assessed || e.debt != Units::ZERO))
            {
                return Err(Reject::Authorization);
            }
        }
        let (atoms, carry) = input.units.atoms_and_carry();
        let mut out = input.clone();
        out.class = Class::Mature;
        out.units = carry;
        out.maturity_seconds = 0;
        out.exposures.clear();
        Ok((out, atoms))
    }
    pub fn merge_metadata(a: &Metadata, b: &Metadata) -> Result<(Metadata, u64)> {
        if a.class != Class::Mature || b.class != Class::Mature {
            return Err(Reject::Context);
        }
        let sum = a.units.checked_add(b.units)?;
        let (atoms, carry) = sum.atoms_and_carry();
        let mut out = a.clone();
        out.units = carry;
        out.effective_height = a.effective_height.max(b.effective_height);
        Ok((out, atoms))
    }
    /// Time is separately selected DATA; u128 comparison covers a complete
    /// seven-day deadline following even the largest u64 native timestamp.
    pub fn observe_time(&mut self, seconds: u128) -> Result<()> {
        if seconds < self.observed_seconds
            || seconds > u128::from(u64::MAX) + u128::from(EXIT_SECONDS)
        {
            return Err(Reject::Bounds);
        }
        self.observed_seconds = seconds;
        Ok(())
    }
    pub fn select_exit_context(&mut self, pool: Id, context: ExitContext) -> Result<()> {
        if !self.pools.contains_key(&pool)
            || context.height < self.effective_height
            || self
                .selected
                .as_ref()
                .is_some_and(|s| context.height < s.height)
            || context.effective_power != 0
            || context.emitted_backing_commitment
        {
            return Err(Reject::Authorization);
        }
        if let Some(old) = self.exit_contexts.get(&pool) {
            return if old == &context {
                Ok(())
            } else {
                Err(Reject::Conflict)
            };
        }
        self.exit_contexts.insert(pool, context);
        self.observed_seconds = self
            .observed_seconds
            .max(u128::from(context.finalized_seconds));
        Ok(())
    }
    /// Monotone bounded liability DATA in the original snapshot's units. This
    /// never debits B: doing so would charge later entrants for an old offense.
    pub fn record_liability(&mut self, history: Id, total: Units) -> Result<()> {
        let s = self.selected.as_ref().ok_or(Reject::Authorization)?;
        let r = s
            .records
            .iter()
            .find(|r| r.identity().ok() == Some(history))
            .ok_or(Reject::Context)?;
        let old = *self.liabilities.get(&history).ok_or(Reject::Context)?;
        if total < old || total > r.supply {
            return Err(Reject::Bounds);
        }
        if total > old && self.observed_seconds >= u128::from(r.liability_end_seconds) {
            return Err(Reject::Authorization);
        }
        self.liabilities.insert(history, total);
        Ok(())
    }
    pub fn resolution_metadata(
        &self,
        input: &Metadata,
        nf: FieldBytes,
        selected: &Settlement,
    ) -> Result<(Metadata, Units)> {
        if selected.binding != self.binding
            || selected.claim_nullifier != nf
            || selected.input_metadata != input.identity()?
            || nf.is_zero()
        {
            return Err(Reject::Context);
        }
        let records = self.selected.as_ref().ok_or(Reject::Authorization)?;
        for (e, a) in input.exposures.iter().zip(&selected.allocations) {
            let record = records
                .records
                .iter()
                .find(|r| r.identity().ok() == Some(e.history))
                .ok_or(Reject::Context)?;
            if self.observed_seconds < u128::from(record.liability_end_seconds) {
                return Err(Reject::State);
            }
            let marker = *self.liabilities.get(&e.history).ok_or(Reject::Context)?;
            if a.assessed != marker
                || (marker == Units::ZERO && (a.due != Units::ZERO || a.paid != Units::ZERO))
            {
                return Err(Reject::Authorization);
            }
        }
        resolve_allocations(input, &selected.allocations)
    }
    /// Shared claim consumer boundary. The joined reducer supplies its own
    /// authenticated component checkpoint; this method never treats it as
    /// authority for the requested economic effect.
    fn check_claim_context(&self, s: &Statement, expected_checkpoint: Id) -> Result<()> {
        s.fields()?;
        if s.binding != self.binding || s.profile != self.profile {
            return Err(Reject::Context);
        }
        if s.action == Action::Adopt {
            if self.consumed_entitlements.contains(&s.entitlement) {
                return Err(Reject::Conflict);
            }
        } else if s
            .nullifiers
            .iter()
            .any(|nf| self.spent.contains(&nf.bytes()))
        {
            return Err(Reject::Conflict);
        }
        if s.checkpoint != expected_checkpoint {
            return Err(Reject::Context);
        }
        if s.action == Action::Adopt {
            let old = self.entitlement(s.entitlement)?;
            if old.owner != s.genesis_owner
                || self.initial_metadata(s.entitlement)? != s.outputs[0].1
            {
                return Err(Reject::Context);
            }
            return Ok(());
        }
        let root = NoteTree::new(&self.commitments)
            .map_err(|_| Reject::State)?
            .root();
        if s.root != root {
            return Err(Reject::State);
        }
        for input in &s.inputs {
            let id = input.identity()?;
            if self.selected.as_ref().is_some_and(|h| {
                h.input_metadata == id
                    && h.height >= input.effective_height
                    && matches!(input.class, Class::Pending | Class::Committed)
            }) && s.action != Action::AttachSelectedHistory
            {
                return Err(Reject::Authorization);
            }
        }
        Ok(())
    }
    fn check_accounting(&self, s: &Statement, settlement: Option<&Settlement>) -> Result<()> {
        s.fields()?;
        if s.action == Action::Adopt {
            return Err(Reject::State);
        }
        let input = &s.inputs[0];
        let outputs = s.outputs.iter().map(|(_, m)| m).collect::<Vec<_>>();
        match s.action {
            Action::Split | Action::AttachSelectedHistory => {
                if s.payout_atoms != 0 {
                    return Err(Reject::Bounds);
                }
                let base = if s.action == Action::AttachSelectedHistory {
                    self.selected_metadata(input)?
                } else {
                    input.clone()
                };
                if outputs.len() == 1 {
                    if *outputs[0] != base {
                        return Err(Reject::Context);
                    }
                } else {
                    let expected = Self::split_metadata(&base, outputs[0].units)?;
                    if outputs[0].units.checked_add(outputs[1].units)? != input.units {
                        return Err(Reject::Bounds);
                    }
                    for (actual, expected) in outputs.iter().zip(expected) {
                        if **actual != expected {
                            return Err(Reject::Context);
                        }
                    }
                }
            }
            Action::Exit => {
                if s.payout_atoms != 0 {
                    return Err(Reject::Bounds);
                }
                if *outputs[0] != self.exit_metadata(input)? {
                    return Err(Reject::Context);
                }
            }
            Action::Redeem => {
                let (out, payout) = self.redeem_metadata(input)?;
                if *outputs[0] != out || s.payout_atoms != payout {
                    return Err(Reject::Context);
                }
            }
            Action::Merge => {
                let (out, payout) = Self::merge_metadata(input, &s.inputs[1])?;
                if *outputs[0] != out || s.payout_atoms != payout {
                    return Err(Reject::Context);
                }
            }
            Action::Settle => {
                if s.payout_atoms != 0 {
                    return Err(Reject::Bounds);
                }
                let (out, _) = self.resolution_metadata(
                    input,
                    s.nullifiers[0],
                    settlement.ok_or(Reject::Authorization)?,
                )?;
                if *outputs[0] != out {
                    return Err(Reject::Context);
                }
            }
            Action::Adopt => unreachable!(),
            Action::RequestExit | Action::RealizeExit => return Err(Reject::Authorization),
        }
        Ok(())
    }
    pub fn admit(&mut self, a: &Artifacts, e: &Evidence) -> Result<()> {
        self.admit_selected(a, e, None)
    }
    /// `selected` must come from independently authenticated application
    /// allocation/penalty authority, not from the owner transaction. This
    /// experiment passes explicitly synthetic selected DATA at this boundary.
    pub fn admit_settlement(
        &mut self,
        a: &Artifacts,
        e: &Evidence,
        selected: &Settlement,
    ) -> Result<()> {
        if e.statement.action != Action::Settle {
            return Err(Reject::Encoding);
        }
        self.admit_selected(a, e, Some(selected))
    }
    fn admit_selected(
        &mut self,
        a: &Artifacts,
        e: &Evidence,
        settlement: Option<&Settlement>,
    ) -> Result<()> {
        self.admit_selected_at(a, e, settlement, self.checkpoint())
    }
    fn admit_selected_at(
        &mut self,
        a: &Artifacts,
        e: &Evidence,
        settlement: Option<&Settlement>,
        expected_checkpoint: Id,
    ) -> Result<()> {
        let s = &e.statement;
        self.check_claim_context(s, expected_checkpoint)?;
        if s.action != Action::Adopt {
            self.check_accounting(s, settlement)?;
        }
        let mut next = self.clone();
        next.append_claims(s)?;
        if s.action == Action::Exit {
            let input = &s.inputs[0];
            let (pool, assets) = next.pools[&input.pool].exit(input.units)?;
            next.pools.insert(input.pool, pool);
            next.held_assets = next.held_assets.checked_add(assets)?;
        }
        if matches!(s.action, Action::Redeem | Action::Merge) {
            let paid = Units::from_atoms(s.payout_atoms)?;
            next.held_assets = next.held_assets.checked_sub(paid)?;
            next.released_assets = next.released_assets.checked_add(paid)?;
        }
        if s.action == Action::Settle {
            let (_, paid) = self.resolution_metadata(
                &s.inputs[0],
                s.nullifiers[0],
                settlement.ok_or(Reject::Authorization)?,
            )?;
            next.held_assets = next.held_assets.checked_sub(paid)?;
            next.penalty_assets = next.penalty_assets.checked_add(paid)?;
        }
        next.check_assets()?;
        a.verify(e)?;
        *self = next;
        Ok(())
    }
    /// Append and mark consumption only on the caller's transactional clone,
    /// after context/accounting checks. This does not authorize any action or
    /// verify a proof; the caller commits its clone only after both succeed.
    fn append_claims(&mut self, s: &Statement) -> Result<()> {
        let freed = if s.action == Action::Adopt {
            8
        } else {
            s.inputs.iter().map(Metadata::reserved_slots).sum()
        };
        let added: u32 = s.outputs.iter().map(|(_, m)| m.reserved_slots()).sum();
        let reserved = self
            .reserved
            .checked_sub(freed)
            .and_then(|n| n.checked_add(added))
            .ok_or(Reject::State)?;
        let next_used = self
            .commitments
            .len()
            .checked_add(s.outputs.len())
            .ok_or(Reject::Bounds)?;
        if next_used
            .checked_add(reserved as usize)
            .ok_or(Reject::Bounds)?
            > MAX_CLAIMS
        {
            return Err(Reject::Bounds);
        }
        let mut next = self.commitments.clone();
        next.extend(s.outputs.iter().map(|(cm, _)| *cm));
        NoteTree::new(&next).map_err(|_| Reject::Conflict)?;
        self.commitments = next;
        self.reserved = reserved;
        if s.action == Action::Adopt {
            self.consumed_entitlements.insert(s.entitlement);
        } else {
            self.spent.extend(s.nullifiers.iter().map(|n| n.bytes()));
        }
        Ok(())
    }
}
