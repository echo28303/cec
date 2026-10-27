//! I2 initialization-to-claim component. Public exact accounting and selected
//! application DATA surround a small private owner/association relation.
//! No rights mutator, ledger, native clock, delivery, or spend authority.
use crate::{Reject, Result, i2_value::Rational};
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

pub use crate::i2_proof::Artifacts;
pub const MAX_HISTORIES: usize = 2;
pub const MAX_CLAIMS: usize = 4096;
pub(crate) const CLAIM_TAG: u64 = 0x49324301;
pub(crate) const NF_TAG: u64 = 0x49324302;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Pending = 1,
    Committed = 2,
    Active = 3,
    Exit = 4,
}

/// Independently selected application history, NOT authenticated misconduct or
/// native finality. Identity commits the complete record including time units.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct History {
    pub validator: Id,
    pub start_height: u64,
    pub end_height: u64,
    pub liability_end_seconds: u64,
    pub total_basis: Rational,
}
impl History {
    pub fn identity(&self) -> Result<Id> {
        if self.validator == [0; 32]
            || self.start_height == 0
            || self.end_height < self.start_height
            || self.liability_end_seconds == 0
            || self.total_basis.is_zero()
        {
            return Err(Reject::Bounds);
        }
        Ok(digest(
            b"DPoS/I2/history/v1/seconds",
            &[
                &self.validator,
                &self.start_height.to_le_bytes(),
                &self.end_height.to_le_bytes(),
                &self.liability_end_seconds.to_le_bytes(),
                &self.total_basis.encode(),
            ],
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exposure {
    pub history: Id,
    pub basis: Rational,
}

/// Public Option-B facts. Owner, origin, randomness and input index stay private
/// in continuations. Exact public facts are hashed canonically, then bound by ZK.
#[derive(Clone, PartialEq, Eq)]
pub struct Metadata {
    pub pool: Id,
    pub role: Role,
    pub class: Class,
    pub value: Rational,
    pub effective_height: u64,
    pub maturity_seconds: u64,
    pub exposures: Vec<Exposure>,
}
impl Metadata {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.pool == [0; 32]
            || self.value.is_zero()
            || self.effective_height == 0
            || self.exposures.len() > MAX_HISTORIES
            || (self.class == Class::Exit) != (self.maturity_seconds != 0)
        {
            return Err(Reject::Bounds);
        }
        let mut bytes = b"DPI2M\x01".to_vec();
        bytes.extend(self.pool);
        bytes.push(match self.role {
            Role::SelfBond => 1,
            Role::Delegation => 2,
        });
        bytes.push(self.class as u8);
        bytes.extend(self.value.encode());
        bytes.extend(self.effective_height.to_le_bytes());
        bytes.extend(self.maturity_seconds.to_le_bytes());
        bytes.push(self.exposures.len() as u8);
        let mut prior = None;
        for e in &self.exposures {
            if e.history == [0; 32] || e.basis.is_zero() || prior.is_some_and(|p| p >= e.history) {
                return Err(Reject::Encoding);
            }
            prior = Some(e.history);
            bytes.extend(e.history);
            bytes.extend(e.basis.encode());
        }
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        const HEAD: usize = 6 + 32 + 2 + 24 + 16 + 1;
        if bytes.len() < HEAD || &bytes[..6] != b"DPI2M\x01" {
            return Err(Reject::Encoding);
        }
        let n = bytes[HEAD - 1] as usize;
        if n > MAX_HISTORIES || bytes.len() != HEAD + n * 56 {
            return Err(Reject::Encoding);
        }
        let mut exposures = Vec::with_capacity(n);
        for chunk in bytes[HEAD..].chunks_exact(56) {
            exposures.push(Exposure {
                history: chunk[..32].try_into().unwrap(),
                basis: Rational::decode(&chunk[32..])?,
            });
        }
        let value = Self {
            pool: bytes[6..38].try_into().unwrap(),
            role: match bytes[38] {
                1 => Role::SelfBond,
                2 => Role::Delegation,
                _ => return Err(Reject::Encoding),
            },
            class: match bytes[39] {
                1 => Class::Pending,
                2 => Class::Committed,
                3 => Class::Active,
                4 => Class::Exit,
                _ => return Err(Reject::Encoding),
            },
            value: Rational::decode(&bytes[40..64])?,
            effective_height: u64::from_le_bytes(bytes[64..72].try_into().unwrap()),
            maturity_seconds: u64::from_le_bytes(bytes[72..80].try_into().unwrap()),
            exposures,
        };
        if value.encode()? != bytes {
            return Err(Reject::Encoding);
        }
        Ok(value)
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(b"DPoS/I2/public-facts", &[&self.encode()?]))
    }
}

/// Complete privately held claim opening. Never Debug or a public export.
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
        let cm = values
            .into_iter()
            .fold(Fp::from(CLAIM_TAG), |h, x| note::hash([h, x]));
        Ok(FieldBytes::from_field(cm))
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
}

#[derive(Clone, PartialEq, Eq)]
pub struct Statement {
    pub binding: Id,
    pub profile: Id,
    pub action: Action,
    /// Used only by adoption; zero in continuations. No runtime owner identifier.
    pub entitlement: Id,
    pub genesis_owner: FieldBytes,
    pub root: FieldBytes,
    pub nullifier: FieldBytes,
    pub input: Option<Metadata>,
    pub outputs: Vec<(FieldBytes, Metadata)>,
}
impl Statement {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        const HEAD: usize = 6 + 64 + 1 + 128;
        if bytes.len() < HEAD || bytes.len() > 848 || &bytes[..6] != b"DPI2S\x01" {
            return Err(Reject::Encoding);
        }
        let action = match bytes[70] {
            1 => Action::Adopt,
            2 => Action::Split,
            3 => Action::AttachSelectedHistory,
            _ => return Err(Reject::Encoding),
        };
        let mut offset = HEAD;
        let mut metadata = vec![];
        for _ in 0..if action == Action::Adopt { 1 } else { 3 } {
            let len = u16::from_le_bytes(
                bytes
                    .get(offset..offset + 2)
                    .ok_or(Reject::Encoding)?
                    .try_into()
                    .unwrap(),
            ) as usize;
            offset += 2;
            if len > 193 {
                return Err(Reject::Bounds);
            }
            metadata.push(Metadata::decode(
                bytes.get(offset..offset + len).ok_or(Reject::Encoding)?,
            )?);
            offset += len;
        }
        let input = if action == Action::Adopt {
            None
        } else {
            Some(metadata.remove(0))
        };
        let mut outputs = vec![];
        for m in metadata {
            let cm = FieldBytes::new(
                bytes
                    .get(offset..offset + 32)
                    .ok_or(Reject::Encoding)?
                    .try_into()
                    .unwrap(),
            )
            .map_err(|_| Reject::Encoding)?;
            offset += 32;
            outputs.push((cm, m));
        }
        if offset != bytes.len() {
            return Err(Reject::Encoding);
        }
        let field = |start| {
            FieldBytes::new(bytes[start..start + 32].try_into().unwrap())
                .map_err(|_| Reject::Encoding)
        };
        let s = Self {
            binding: bytes[6..38].try_into().unwrap(),
            profile: bytes[38..70].try_into().unwrap(),
            action,
            entitlement: bytes[71..103].try_into().unwrap(),
            genesis_owner: field(103)?,
            root: field(135)?,
            nullifier: field(167)?,
            input,
            outputs,
        };
        if s.encode()? != bytes {
            return Err(Reject::Encoding);
        }
        Ok(s)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.fields()?;
        let mut b = b"DPI2S\x01".to_vec();
        b.extend(self.binding);
        b.extend(self.profile);
        b.push(self.action as u8);
        b.extend(self.entitlement);
        b.extend(self.genesis_owner.bytes());
        b.extend(self.root.bytes());
        b.extend(self.nullifier.bytes());
        for metadata in self.input.iter().chain(self.outputs.iter().map(|(_, m)| m)) {
            let m = metadata.encode()?;
            b.extend((m.len() as u16).to_le_bytes());
            b.extend(m);
        }
        for (cm, _) in &self.outputs {
            b.extend(cm.bytes());
        }
        Ok(b)
    }
    pub(crate) fn fields(&self) -> Result<Vec<Fp>> {
        if self.binding == [0; 32] || self.profile == [0; 32] {
            return Err(Reject::Context);
        }
        let mut f = [
            note::asset_limbs(self.binding).to_vec(),
            note::asset_limbs(self.profile).to_vec(),
        ]
        .concat();
        if self.action == Action::Adopt {
            if self.entitlement == [0; 32]
                || self.genesis_owner.is_zero()
                || !self.root.is_zero()
                || !self.nullifier.is_zero()
                || self.input.is_some()
                || self.outputs.len() != 1
            {
                return Err(Reject::Encoding);
            }
            f.extend(note::asset_limbs(self.entitlement));
            f.push(self.genesis_owner.field());
            f.push(self.outputs[0].0.field());
            f.extend(note::asset_limbs(self.outputs[0].1.identity()?));
        } else {
            if self.entitlement != [0; 32]
                || !self.genesis_owner.is_zero()
                || self.root.is_zero()
                || self.nullifier.is_zero()
                || self.outputs.len() != 2
            {
                return Err(Reject::Encoding);
            }
            f.push(self.root.field());
            f.push(self.nullifier.field());
            f.extend(note::asset_limbs(
                self.input.as_ref().ok_or(Reject::Encoding)?.identity()?,
            ));
            for (cm, m) in &self.outputs {
                f.push(cm.field());
                f.extend(note::asset_limbs(m.identity()?));
            }
            f.push(Fp::from(self.action as u64));
        }
        if self.outputs.iter().any(|(cm, _)| cm.is_zero()) {
            return Err(Reject::Bounds);
        }
        Ok(f)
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
    pub(crate) input: Option<Claim>,
    pub(crate) membership: Option<Membership>,
    pub(crate) outputs: Vec<Claim>,
    pub statement: Statement,
}

/// A synthetic already-selected application checkpoint; this cannot establish
/// native time, scheduling, or misconduct. Its exact history is fixed separately
/// from the owner request. All references are checked, not merely hashed.
#[derive(Clone, PartialEq, Eq)]
pub struct SelectedHistory {
    pub height: u64,
    pub input_metadata: Id,
    pub records: Vec<History>,
    pub exposures: Vec<Exposure>,
}
impl SelectedHistory {
    fn validate(&self) -> Result<()> {
        if self.height == 0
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
                || e.basis.is_zero()
                || e.basis > r.total_basis
                || r.end_height > self.height
            {
                return Err(Reject::Bounds);
            }
        }
        Ok(())
    }
}

/// Only the small exactly-once test adapter. Production rights remain immutable.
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
            b"DPoS/I2/authenticated-initialization",
            &[
                &genesis.allocations().bootstrap().network,
                &genesis.context().identity(),
                &expected.artifact,
                &gp::state_digest(genesis.partition().state_bytes()),
            ],
        );
        Ok(Self {
            binding,
            profile: Artifacts::profile(),
            genesis: genesis.clone(),
            consumed_entitlements: BTreeSet::new(),
            spent: BTreeSet::new(),
            commitments: vec![],
            selected,
            effective_height,
        })
    }
    pub fn binding(&self) -> Id {
        self.binding
    }
    pub fn initial_metadata(&self, id: Id) -> Result<Metadata> {
        let e = self.entitlement(id)?;
        Ok(Metadata {
            pool: e.pool,
            role: e.role,
            class: Class::Pending,
            value: Rational::integer(e.amount)?,
            effective_height: self.effective_height,
            maturity_seconds: 0,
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
            action: Action::Adopt,
            entitlement: id,
            genesis_owner: e.owner,
            root: FieldBytes::from_field(Fp::ZERO),
            nullifier: FieldBytes::from_field(Fp::ZERO),
            input: None,
            outputs: vec![(
                out.commitment(self.binding, self.profile)?,
                out.metadata.clone(),
            )],
        };
        Ok(Witness {
            secret,
            input: None,
            membership: None,
            outputs: vec![out],
            statement,
        })
    }
    pub fn continuation(
        &self,
        input: &Claim,
        secret: Fp,
        outputs: [Metadata; 2],
        action: Action,
    ) -> Result<Witness> {
        if action == Action::Adopt {
            return Err(Reject::Encoding);
        }
        let cm = input.commitment(self.binding, self.profile)?;
        let position = self
            .commitments
            .iter()
            .position(|x| *x == cm)
            .ok_or(Reject::State)?;
        let tree = NoteTree::new(&self.commitments).map_err(|_| Reject::State)?;
        let produced = outputs
            .map(|metadata| Claim {
                owner: FieldBytes::from_field(note::owner_hash(secret)),
                origin: input.origin,
                rho: FieldBytes::from_field(crate::random()),
                metadata,
            })
            .to_vec();
        let statement = Statement {
            binding: self.binding,
            profile: self.profile,
            action,
            entitlement: [0; 32],
            genesis_owner: FieldBytes::from_field(Fp::ZERO),
            root: tree.root(),
            nullifier: input.nullifier(self.binding, self.profile, secret)?,
            input: Some(input.metadata.clone()),
            outputs: produced
                .iter()
                .map(|c| {
                    Ok((
                        c.commitment(self.binding, self.profile)?,
                        c.metadata.clone(),
                    ))
                })
                .collect::<Result<_>>()?,
        };
        self.check_accounting(&statement)?;
        Ok(Witness {
            secret,
            input: Some(input.clone()),
            membership: Some(
                tree.membership(position as u32)
                    .map_err(|_| Reject::State)?,
            ),
            outputs: produced,
            statement,
        })
    }
    pub fn claims(w: &Witness) -> Vec<Claim> {
        w.outputs.clone()
    }
    fn check_accounting(&self, s: &Statement) -> Result<()> {
        s.fields()?;
        let input = s.input.as_ref().ok_or(Reject::Encoding)?;
        let input_identity = input.identity()?;
        let mut base = input.clone();
        // An already-selected history is binding on consumption, regardless of
        // the owner's action choice. Splitting must not evade its source windows.
        if self.selected.as_ref().is_some_and(|selected| {
            selected.input_metadata == input_identity
                && selected.height >= input.effective_height
                && matches!(input.class, Class::Pending | Class::Committed)
        }) && s.action != Action::AttachSelectedHistory
        {
            return Err(Reject::Authorization);
        }
        if s.action == Action::AttachSelectedHistory {
            let selected = self.selected.as_ref().ok_or(Reject::Authorization)?;
            selected.validate()?;
            if input.identity()? != selected.input_metadata
                || !input.exposures.is_empty()
                || !matches!(input.class, Class::Pending | Class::Committed)
                || selected.height < input.effective_height
            {
                return Err(Reject::State);
            }
            base.exposures = selected.exposures.clone();
            base.exposures.sort_by_key(|e| e.history);
            base.class = Class::Active;
        }
        let a = &s.outputs[0].1;
        let b = &s.outputs[1].1;
        if a.value.checked_add(b.value)? != input.value {
            return Err(Reject::Bounds);
        }
        for out in [a, b] {
            if out.pool != base.pool
                || out.role != base.role
                || out.class != base.class
                || out.effective_height != base.effective_height
                || out.maturity_seconds != base.maturity_seconds
                || out.exposures.len() != base.exposures.len()
            {
                return Err(Reject::Context);
            }
            for (old, new) in base.exposures.iter().zip(&out.exposures) {
                if old.history != new.history
                    || !proportional(new.basis, old.basis, out.value, input.value)
                {
                    return Err(Reject::Bounds);
                }
            }
        }
        for (i, e) in base.exposures.iter().enumerate() {
            if a.exposures[i].basis.checked_add(b.exposures[i].basis)? != e.basis {
                return Err(Reject::Bounds);
            }
        }
        Ok(())
    }
    pub fn admit(&mut self, a: &Artifacts, e: &Evidence) -> Result<()> {
        let s = &e.statement;
        if s.binding != self.binding || s.profile != self.profile {
            return Err(Reject::Context);
        }
        s.fields()?;
        if self
            .commitments
            .len()
            .checked_add(s.outputs.len())
            .ok_or(Reject::Bounds)?
            > MAX_CLAIMS
        {
            return Err(Reject::Bounds);
        }
        if s.action == Action::Adopt {
            if self.consumed_entitlements.contains(&s.entitlement) {
                return Err(Reject::Conflict);
            }
            let original = self.entitlement(s.entitlement)?;
            if original.owner != s.genesis_owner
                || self.initial_metadata(s.entitlement)? != s.outputs[0].1
            {
                return Err(Reject::Context);
            }
        } else {
            if self.spent.contains(&s.nullifier.bytes()) {
                return Err(Reject::Conflict);
            }
            let root = NoteTree::new(&self.commitments)
                .map_err(|_| Reject::State)?
                .root();
            if root != s.root {
                return Err(Reject::State);
            }
            self.check_accounting(s)?;
        }
        let mut next = self.commitments.clone();
        next.extend(s.outputs.iter().map(|(cm, _)| *cm));
        NoteTree::new(&next).map_err(|_| Reject::Conflict)?;
        a.verify(e)?;
        // No mutation precedes any fallible operation. Backing and the retained
        // Genesis object, including every production consumed marker, never change.
        self.commitments = next;
        if s.action == Action::Adopt {
            self.consumed_entitlements.insert(s.entitlement);
        } else {
            self.spent.insert(s.nullifier.bytes());
        }
        Ok(())
    }
}

// Exact proportion equality by cross-cancellation, with no large products or
// field arithmetic. All four rationals are positive at this boundary.
fn proportional(a: Rational, b: Rational, c: Rational, d: Rational) -> bool {
    let mut left = [
        a.numerator(),
        u128::from(b.denominator()),
        u128::from(c.denominator()),
        d.numerator(),
    ];
    let mut right = [
        u128::from(a.denominator()),
        b.numerator(),
        c.numerator(),
        u128::from(d.denominator()),
    ];
    if left.contains(&0) || right.contains(&0) {
        return false;
    }
    for l in &mut left {
        for r in &mut right {
            let (mut x, mut y) = (*l, *r);
            while y != 0 {
                (x, y) = (y, x % y);
            }
            *l /= x;
            *r /= x;
        }
    }
    left == [1; 4] && right == [1; 4]
}
