//! Stable-slot financial handover: retained fixed-four lanes and bounded B03 enrollment.
//! Signed safety knowledge is public protocol data; it is never another signer's private signing history.
use crate::{
    Error, Id, Result,
    certificate::{AuthorityTag, Roster},
    protocol::{AuthorityClaim, PaymentFacts},
    wire::{Context, Phase, Reader, put_bytes},
};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub use crate::pndr_s28_capacity::handover_limits::{
    MAX_COMPLETION_BYTES, MAX_DEPENDENCY_BYTES, MAX_LOCAL_PAYMENTS, MAX_MANIFEST_BYTES,
    MAX_PAYMENTS, MAX_REPORT_BYTES, MAX_TRANSITIONS, SIGNERS,
};
/// An immutable envelope selected by a trusted descriptor owner. It is never
/// inferred from a report, its context, or any other untrusted wire bytes.
/// Legacy/S06 retain their signed bytes. B03 selects explicit v3 transition,
/// report and transport domains with bounded append-only financial slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capacity {
    Legacy,
    DposS06Local,
    DposB03Local,
    DposB08Local,
}
impl Capacity {
    pub const fn stable_slots(self) -> bool {
        matches!(self, Self::DposB03Local | Self::DposB08Local)
    }
    pub const fn max_slots(self) -> usize {
        match self {
            Self::DposB03Local | Self::DposB08Local => {
                crate::pndr_s28_capacity::handover_limits::B03_MAX_SLOTS
            }
            _ => SIGNERS,
        }
    }
    pub const fn max_active(self) -> usize {
        match self {
            Self::DposB03Local | Self::DposB08Local => {
                crate::pndr_s28_capacity::handover_limits::B03_MAX_ACTIVE
            }
            _ => SIGNERS,
        }
    }
    pub const fn max_local_payments(self) -> usize {
        match self {
            Self::DposB03Local | Self::DposB08Local => {
                crate::pndr_s28_capacity::handover_limits::B03_MAX_LOCAL_PAYMENTS
            }
            _ => MAX_LOCAL_PAYMENTS,
        }
    }
    pub const fn max_payments(self) -> usize {
        match self {
            Self::DposB03Local | Self::DposB08Local => {
                crate::pndr_s28_capacity::handover_limits::B03_MAX_PAYMENTS
            }
            _ => MAX_PAYMENTS,
        }
    }
    pub const fn max_transition_bytes(self) -> usize {
        match self {
            Self::DposB03Local | Self::DposB08Local => {
                crate::pndr_s28_capacity::handover_limits::B03_MAX_TRANSITION_BYTES
            }
            _ => 1024,
        }
    }
    pub const fn max_ack_bytes(self) -> usize {
        match self {
            Self::DposB03Local | Self::DposB08Local => {
                crate::pndr_s28_capacity::handover_limits::B03_MAX_ACK_BYTES
            }
            _ => 2048,
        }
    }
    fn domain(self, legacy: &'static [u8], b03: &'static [u8]) -> &'static [u8] {
        if self.stable_slots() { b03 } else { legacy }
    }

    pub const fn max_transitions(self) -> u8 {
        match self {
            Self::DposB08Local => crate::pndr_dpos_b08_binding::MAX_TRANSITIONS,
            Self::DposB03Local => crate::pndr_s28_capacity::handover_limits::B03_MAX_TRANSITIONS,
            Self::Legacy => MAX_TRANSITIONS,
            Self::DposS06Local => crate::pndr_s28_capacity::handover_limits::S06_MAX_TRANSITIONS,
        }
    }
    pub const fn max_intents(self) -> usize {
        match self {
            Self::DposB08Local => crate::pndr_s28_capacity::handover_limits::B08_MAX_INTENTS,
            Self::DposB03Local => crate::pndr_s28_capacity::handover_limits::B03_MAX_INTENTS,
            Self::Legacy => MAX_INTENTS,
            Self::DposS06Local => crate::pndr_s28_capacity::handover_limits::S06_MAX_INTENTS,
        }
    }
    pub const fn max_projection_bytes(self) -> usize {
        match self {
            Self::DposB08Local => {
                crate::pndr_s28_capacity::handover_limits::B08_MAX_PROJECTION_BYTES
            }
            Self::DposB03Local => {
                crate::pndr_s28_capacity::handover_limits::B03_MAX_PROJECTION_BYTES
            }
            Self::Legacy => MAX_REPORT_BYTES,
            Self::DposS06Local => {
                crate::pndr_s28_capacity::handover_limits::S06_MAX_PROJECTION_BYTES
            }
        }
    }
    pub const fn max_origin_dependency_bytes(self) -> usize {
        match self {
            Self::DposB03Local | Self::DposB08Local => {
                crate::pndr_s28_capacity::handover_limits::B03_MAX_ORIGIN_DEPENDENCY_BYTES
            }
            _ => self.local_dependency_bytes(),
        }
    }
    pub const fn local_dependency_bytes(self) -> usize {
        match self {
            Self::DposB03Local | Self::DposB08Local => {
                crate::pndr_s28_capacity::handover_limits::B03_MAX_DEPENDENCY_UNION_BYTES
            }
            Self::Legacy => 512 * 1024,
            Self::DposS06Local => {
                crate::pndr_s28_capacity::handover_limits::S06_LOCAL_DEPENDENCY_BYTES
            }
        }
    }
    pub const fn global_dependency_bytes(self) -> usize {
        if self.stable_slots() {
            self.local_dependency_bytes()
        } else {
            SIGNERS * self.local_dependency_bytes()
        }
    }
    pub const fn max_report_bytes(self) -> usize {
        match self {
            Self::DposB08Local => crate::pndr_s28_capacity::handover_limits::B08_MAX_REPORT_BYTES,
            Self::DposB03Local => crate::pndr_s28_capacity::handover_limits::B03_MAX_REPORT_BYTES,
            Self::Legacy => MAX_REPORT_BYTES,
            Self::DposS06Local => crate::pndr_s28_capacity::handover_limits::S06_MAX_REPORT_BYTES,
        }
    }
    pub const fn max_manifest_bytes(self) -> usize {
        match self {
            Self::DposB08Local => crate::pndr_s28_capacity::handover_limits::B08_MAX_MANIFEST_BYTES,
            Self::DposB03Local => crate::pndr_s28_capacity::handover_limits::B03_MAX_MANIFEST_BYTES,
            Self::Legacy => MAX_MANIFEST_BYTES,
            Self::DposS06Local => crate::pndr_s28_capacity::handover_limits::S06_MAX_MANIFEST_BYTES,
        }
    }
    pub const fn max_completion_bytes(self) -> usize {
        match self {
            Self::DposB08Local => {
                crate::pndr_s28_capacity::handover_limits::B08_MAX_COMPLETION_BYTES
            }
            Self::DposB03Local => {
                crate::pndr_s28_capacity::handover_limits::B03_MAX_COMPLETION_BYTES
            }
            Self::Legacy => MAX_COMPLETION_BYTES,
            Self::DposS06Local => {
                crate::pndr_s28_capacity::handover_limits::S06_MAX_COMPLETION_BYTES
            }
        }
    }
}

const MAX_INTENTS: usize = MAX_PAYMENTS * 3 * (MAX_TRANSITIONS as usize + 1);

pub(crate) fn digest(domain: &[u8], raw: &[u8]) -> Id {
    let mut h = Sha256::new();
    h.update(domain);
    h.update((raw.len() as u64).to_le_bytes());
    h.update(raw);
    h.finalize().into()
}
fn context_put(out: &mut Vec<u8>, c: Context) {
    out.extend(c.network);
    out.extend(c.config);
    out.extend(c.profile);
}
fn context_read(r: &mut Reader<'_>) -> Result<Context> {
    Ok(Context {
        network: r.fixed()?,
        config: r.fixed()?,
        profile: r.fixed()?,
    })
}
fn tag_read(r: &mut Reader<'_>) -> Result<AuthorityTag> {
    AuthorityTag::decode(r.take(AuthorityTag::SIZE)?)
}
fn verify_signature(
    roster: &Roster,
    signer: u32,
    msg: &[u8],
    signature: &[u8; 64],
    capacity: Capacity,
) -> Result<()> {
    Snapshot::new(roster)?.check_with_capacity(capacity)?;
    if roster.power(signer) == 0 {
        return Err(Error::InvalidRoster);
    }
    let key = roster
        .keys()
        .nth(signer as usize)
        .ok_or(Error::InvalidRoster)?;
    VerifyingKey::from_bytes(&key)
        .map_err(|_| Error::InvalidRoster)?
        .verify_strict(msg, &Signature::from_bytes(signature))
        .map_err(|_| Error::InvalidCertificate)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub tag: AuthorityTag,
    pub members: Vec<(Id, u64)>,
}
impl Snapshot {
    pub(crate) fn new(roster: &Roster) -> Result<Self> {
        let value = Self {
            tag: roster.authority_tag().ok_or(Error::InvalidRoster)?,
            members: roster
                .keys()
                .enumerate()
                .map(|(i, k)| (k, roster.power(i as u32)))
                .collect(),
        };
        Ok(value)
    }
    pub(crate) fn check_with_capacity(&self, capacity: Capacity) -> Result<()> {
        let slots = self.members.len();
        if slots > capacity.max_slots()
            || (!capacity.stable_slots() && slots != SIGNERS)
            || !(3..=capacity.max_active()).contains(&self.active_signers().count())
            || self
                .members
                .iter()
                .map(|(k, _)| k)
                .collect::<BTreeSet<_>>()
                .len()
                != slots
        {
            return Err(Error::InvalidRoster);
        }
        // Revalidate every key even in dormant slots; no aliases or weak keys.
        Roster::from_weighted_keys(&self.members, self.tag.effective_height, self.tag.identity)?;
        Ok(())
    }
    /// Original descriptor indices remain key identities after removal. A zero
    /// power slot stays authenticated but cannot report or acknowledge.
    pub fn active_signers(&self) -> impl Iterator<Item = u32> + '_ {
        self.members
            .iter()
            .enumerate()
            .filter_map(|(i, (_, p))| (*p > 0).then_some(i as u32))
    }
    pub fn contains_signer(&self, signer: u32) -> bool {
        self.members
            .get(signer as usize)
            .is_some_and(|(_, p)| *p > 0)
    }
    fn matches(&self, r: &Roster) -> bool {
        Self::new(r).is_ok_and(|v| v == *self)
    }
    fn put(&self, out: &mut Vec<u8>, capacity: Capacity) {
        out.extend(self.tag.encode());
        if capacity.stable_slots() {
            out.extend((self.members.len() as u32).to_le_bytes());
        }
        for (k, p) in &self.members {
            out.extend(k);
            out.extend(p.to_le_bytes());
        }
    }
    fn read(r: &mut Reader<'_>, capacity: Capacity) -> Result<Self> {
        let tag = tag_read(r)?;
        let slots = if capacity.stable_slots() {
            count(r, capacity.max_slots())?
        } else {
            SIGNERS
        };
        let mut members = Vec::with_capacity(slots);
        for _ in 0..slots {
            members.push((r.fixed()?, r.u64()?));
        }
        let v = Self { tag, members };
        v.check_with_capacity(capacity)?;
        Ok(v)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transition {
    pub context: Context,
    pub old: Snapshot,
    pub target: Snapshot,
    pub reference: Id,
}
impl Transition {
    pub fn new(context: Context, old: &Roster, target: &Roster, reference: Id) -> Result<Self> {
        Self::new_with_capacity(context, old, target, reference, Capacity::Legacy)
    }
    pub fn new_with_capacity(
        context: Context,
        old: &Roster,
        target: &Roster,
        reference: Id,
        capacity: Capacity,
    ) -> Result<Self> {
        let value = Self {
            context,
            old: Snapshot::new(old)?,
            target: Snapshot::new(target)?,
            reference,
        };
        value.check_with_capacity(capacity)?;
        Ok(value)
    }
    pub(crate) fn check(&self) -> Result<()> {
        self.check_with_capacity(Capacity::Legacy)
    }
    pub(crate) fn check_with_capacity(&self, capacity: Capacity) -> Result<()> {
        self.old.check_with_capacity(capacity)?;
        self.target.check_with_capacity(capacity)?;
        if self.reference == [0; 32]
            || self.target.tag.effective_height <= self.old.tag.effective_height
        {
            return Err(Error::InvalidRoster);
        }
        if capacity.stable_slots() {
            // Append-only global slots: retirement changes power, never index meaning.
            if self.target.members.len() < self.old.members.len()
                || self
                    .old
                    .members
                    .iter()
                    .zip(&self.target.members)
                    .any(|(old, target)| old.0 != target.0)
            {
                return Err(Error::InvalidRoster);
            }
        } else if self
            .target
            .active_signers()
            .any(|i| !self.old.contains_signer(i))
            || self
                .old
                .members
                .iter()
                .map(|x| x.0)
                .ne(self.target.members.iter().map(|x| x.0))
        {
            return Err(Error::InvalidRoster);
        }
        Ok(())
    }
    pub fn verify(&self, old: &Roster, target: &Roster) -> Result<()> {
        self.verify_with_capacity(old, target, Capacity::Legacy)
    }
    pub fn verify_with_capacity(
        &self,
        old: &Roster,
        target: &Roster,
        capacity: Capacity,
    ) -> Result<()> {
        self.check_with_capacity(capacity)?;
        if !self.old.matches(old) || !self.target.matches(target) {
            return Err(Error::InvalidRoster);
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_with_capacity(Capacity::Legacy)
    }
    pub fn encode_with_capacity(&self, capacity: Capacity) -> Result<Vec<u8>> {
        self.check_with_capacity(capacity)?;
        let mut out = capacity
            .domain(
                b"CEC-HANDOVER-TRANSITION-v2\0",
                b"CEC-HANDOVER-TRANSITION-v3\0",
            )
            .to_vec();
        context_put(&mut out, self.context);
        self.old.put(&mut out, capacity);
        self.target.put(&mut out, capacity);
        out.extend(self.reference);
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        Self::decode_with_capacity(raw, Capacity::Legacy)
    }
    pub fn decode_with_capacity(raw: &[u8], capacity: Capacity) -> Result<Self> {
        let mut r = Reader::new(raw, capacity.max_transition_bytes())?;
        let domain = capacity.domain(
            b"CEC-HANDOVER-TRANSITION-v2\0",
            b"CEC-HANDOVER-TRANSITION-v3\0",
        );
        if r.take(domain.len())? != domain {
            return Err(Error::Malformed);
        }
        let value = Self {
            context: context_read(&mut r)?,
            old: Snapshot::read(&mut r, capacity)?,
            target: Snapshot::read(&mut r, capacity)?,
            reference: r.fixed()?,
        };
        r.finish()?;
        value.check_with_capacity(capacity)?;
        Ok(value)
    }
    pub fn id(&self) -> Result<Id> {
        self.id_with_capacity(Capacity::Legacy)
    }
    pub fn id_with_capacity(&self, capacity: Capacity) -> Result<Id> {
        Ok(digest(
            capacity.domain(b"CEC-HANDOVER-ID-v2\0", b"CEC-HANDOVER-ID-v3\0"),
            &self.encode_with_capacity(capacity)?,
        ))
    }
}

/// Exact map entry, including contradictory claims. Kinds preserve different
/// trust levels; a signed report alone never upgrades a reservation to a certificate.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Restriction {
    pub kind: u8,
    pub scope: Scope,
    pub owner: Id,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    Nullifier(Id),
    Authority(AuthorityClaim),
}
pub const RESERVE: u8 = 1;
pub const ACTIVE_RESERVE: u8 = 2;
pub const PUBLICATION: u8 = 3;
pub const FINALIZED: u8 = 4;
pub const CERTIFIED: u8 = 5;
pub const CHECKPOINT: u8 = 6;
pub const PENDING_AUTHORITY: u8 = 10;
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct IntentRecord {
    pub phase: Phase,
    pub tx: Id,
    pub authority: AuthorityTag,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyProjection {
    pub facts: Vec<PaymentFacts>,
    pub restrictions: Vec<Restriction>,
    pub intents: Vec<IntentRecord>,
    pub conditional: Vec<crate::conditional::ConditionalBinding>,
    pub reserve_count: u64,
    pub obligated_leaves: u64,
    pub halted: bool,
}
impl Default for SafetyProjection {
    fn default() -> Self {
        Self {
            facts: vec![],
            restrictions: vec![],
            intents: vec![],
            conditional: vec![],
            reserve_count: 0,
            obligated_leaves: 0,
            halted: false,
        }
    }
}
fn claim_put(out: &mut Vec<u8>, claim: AuthorityClaim) {
    match claim {
        AuthorityClaim::Admission { asset } => {
            out.push(1);
            out.extend(asset)
        }
        AuthorityClaim::Issuer { asset, nonce } => {
            out.push(2);
            out.extend(asset);
            out.extend(nonce.to_le_bytes())
        }
        AuthorityClaim::Entitlement { identity } => {
            out.push(3);
            out.extend(identity)
        }
        AuthorityClaim::Staking { pool, sequence } => {
            out.push(4);
            out.extend(pool);
            out.extend(sequence.to_le_bytes())
        }
    }
}
fn claim_read(r: &mut Reader<'_>) -> Result<AuthorityClaim> {
    Ok(match r.u8()? {
        1 => AuthorityClaim::Admission { asset: r.fixed()? },
        2 => AuthorityClaim::Issuer {
            asset: r.fixed()?,
            nonce: r.u64()?,
        },
        3 => AuthorityClaim::Entitlement {
            identity: r.fixed()?,
        },
        4 => AuthorityClaim::Staking {
            pool: r.fixed()?,
            sequence: r.u64()?,
        },
        _ => return Err(Error::Malformed),
    })
}
fn count(r: &mut Reader<'_>, max: usize) -> Result<usize> {
    let n = r.u32()? as usize;
    if n > max {
        return Err(Error::LimitExceeded);
    }
    Ok(n)
}
impl SafetyProjection {
    pub fn payment_facts(&self) -> &[PaymentFacts] {
        &self.facts
    }
    pub fn certified_transactions(&self) -> Vec<(Id, Phase)> {
        let mut v = BTreeSet::new();
        for r in &self.restrictions {
            let phase = match r.kind {
                PUBLICATION | CERTIFIED => Some(Phase::Reserve),
                FINALIZED => Some(Phase::Publish),
                _ => None,
            };
            if let Some(p) = phase {
                v.insert((r.owner, p));
            }
        }
        v.into_iter().collect()
    }
    pub fn check(&self) -> Result<()> {
        self.check_with_capacity(Capacity::Legacy)
    }
    pub fn check_with_capacity(&self, capacity: Capacity) -> Result<()> {
        if self.facts.len() > capacity.max_payments()
            || self.restrictions.len() > capacity.max_payments() * 64
            || self.intents.len() > capacity.max_intents()
            || self.conditional.len() > capacity.max_payments()
        {
            return Err(Error::CapacityExhausted);
        }
        if self.facts.windows(2).any(|w| w[0].tx >= w[1].tx)
            || self.restrictions.windows(2).any(|w| w[0] >= w[1])
            || self.intents.windows(2).any(|w| w[0] >= w[1])
            || self.conditional.windows(2).any(|w| w[0] >= w[1])
        {
            return Err(Error::Malformed);
        }
        let facts = self
            .facts
            .iter()
            .map(|p| (p.tx, p))
            .collect::<BTreeMap<_, _>>();
        for p in &self.facts {
            p.check()?;
        }
        for r in &self.restrictions {
            if !matches!(r.kind, RESERVE..=CHECKPOINT | PENDING_AUTHORITY)
                || (r.kind == PENDING_AUTHORITY && !matches!(r.scope, Scope::Authority(_)))
            {
                return Err(Error::Malformed);
            }
            let p = facts.get(&r.owner).ok_or(Error::InvalidState)?;
            if match r.scope {
                Scope::Nullifier(n) => !p.nullifiers.contains(&n),
                Scope::Authority(a) => p.authority != Some(a),
            } {
                return Err(Error::InvalidState);
            }
        }
        for binding in &self.conditional {
            binding.check()?;
            let target = facts.get(&binding.target).ok_or(Error::InvalidState)?;
            let contribution = facts
                .get(&binding.contribution)
                .ok_or(Error::InvalidState)?;
            if target.authority.is_some()
                || target.nullifiers.is_empty()
                || contribution.authority.is_some()
                || contribution.nullifiers.is_empty()
            {
                return Err(Error::InvalidState);
            }
        }
        for i in &self.intents {
            if if i.phase == Phase::ConditionalPublish {
                !self
                    .conditional
                    .iter()
                    .any(|b| b.statement_id().ok() == Some(i.tx))
            } else {
                !facts.contains_key(&i.tx)
            } {
                return Err(Error::InvalidState);
            }
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_with_capacity(Capacity::Legacy)
    }
    pub fn encode_with_capacity(&self, capacity: Capacity) -> Result<Vec<u8>> {
        self.check_with_capacity(capacity)?;
        let mut out = b"CEC-HANDOVER-SAFETY-v3\0".to_vec();
        out.extend(self.reserve_count.to_le_bytes());
        out.extend(self.obligated_leaves.to_le_bytes());
        out.push(u8::from(self.halted));
        out.extend((self.facts.len() as u32).to_le_bytes());
        for p in &self.facts {
            out.extend(p.tx);
            out.push(p.nullifiers.len() as u8);
            for n in &p.nullifiers {
                out.extend(n)
            }
            out.push(u8::from(p.authority.is_some()));
            if let Some(a) = p.authority {
                claim_put(&mut out, a)
            }
            out.push(p.output_count)
        }
        out.extend((self.restrictions.len() as u32).to_le_bytes());
        for v in &self.restrictions {
            out.push(v.kind);
            match v.scope {
                Scope::Nullifier(n) => {
                    out.push(0);
                    out.extend(n)
                }
                Scope::Authority(a) => {
                    out.push(1);
                    claim_put(&mut out, a)
                }
            }
            out.extend(v.owner)
        }
        out.extend((self.intents.len() as u32).to_le_bytes());
        for i in &self.intents {
            out.push(i.phase as u8);
            out.extend(i.tx);
            out.extend(i.authority.encode())
        }
        out.extend((self.conditional.len() as u32).to_le_bytes());
        for binding in &self.conditional {
            out.extend(binding.encode()?);
        }
        if out.len() > capacity.max_projection_bytes() {
            return Err(Error::CapacityExhausted);
        }
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        Self::decode_with_capacity(raw, Capacity::Legacy)
    }
    pub fn decode_with_capacity(raw: &[u8], capacity: Capacity) -> Result<Self> {
        let mut r = Reader::new(raw, capacity.max_projection_bytes())?;
        if r.take(b"CEC-HANDOVER-SAFETY-v3\0".len())? != b"CEC-HANDOVER-SAFETY-v3\0" {
            return Err(Error::Malformed);
        }
        let reserve_count = r.u64()?;
        let obligated_leaves = r.u64()?;
        let halted = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(Error::Malformed),
        };
        let mut facts = vec![];
        for _ in 0..count(&mut r, capacity.max_payments())? {
            let tx = r.fixed()?;
            let n = r.u8()? as usize;
            if n > crate::protocol::MAX_INPUT_NULLIFIERS {
                return Err(Error::LimitExceeded);
            }
            let mut nullifiers = vec![];
            for _ in 0..n {
                nullifiers.push(r.fixed()?)
            }
            let authority = match r.u8()? {
                0 => None,
                1 => Some(claim_read(&mut r)?),
                _ => return Err(Error::Malformed),
            };
            facts.push(PaymentFacts {
                tx,
                nullifiers,
                authority,
                output_count: r.u8()?,
            });
        }
        let mut restrictions = vec![];
        for _ in 0..count(&mut r, capacity.max_payments() * 64)? {
            let kind = r.u8()?;
            let scope = match r.u8()? {
                0 => Scope::Nullifier(r.fixed()?),
                1 => Scope::Authority(claim_read(&mut r)?),
                _ => return Err(Error::Malformed),
            };
            restrictions.push(Restriction {
                kind,
                scope,
                owner: r.fixed()?,
            });
        }
        let mut intents = vec![];
        for _ in 0..count(&mut r, capacity.max_intents())? {
            intents.push(IntentRecord {
                phase: r.u8()?.try_into()?,
                tx: r.fixed()?,
                authority: tag_read(&mut r)?,
            });
        }
        let mut conditional = vec![];
        for _ in 0..count(&mut r, capacity.max_payments())? {
            conditional.push(crate::conditional::ConditionalBinding::decode(
                r.take(crate::conditional::ConditionalBinding::SIZE)?,
            )?);
        }
        r.finish()?;
        let v = Self {
            facts,
            conditional,
            restrictions,
            intents,
            reserve_count,
            obligated_leaves,
            halted,
        };
        v.check_with_capacity(capacity)?;
        Ok(v)
    }
    pub(crate) fn merge_with_capacity(
        parts: impl IntoIterator<Item = Self>,
        capacity: Capacity,
    ) -> Result<Self> {
        let mut result = Self::default();
        let mut facts = BTreeMap::new();
        let mut restrictions = BTreeSet::new();
        let mut intents = BTreeSet::new();
        let mut conditional = BTreeSet::new();
        for p in parts {
            p.check_with_capacity(capacity)?;
            for f in p.facts {
                if facts.insert(f.tx, f.clone()).is_some_and(|old| old != f) {
                    return Err(Error::InvalidState);
                }
            }
            restrictions.extend(p.restrictions);
            intents.extend(p.intents);
            conditional.extend(p.conditional);
            result.halted |= p.halted;
        }
        result.facts = facts.into_values().collect();
        result.restrictions = restrictions.into_iter().collect();
        result.intents = intents.into_iter().collect();
        result.conditional = conditional.into_iter().collect();
        let mut slots = BTreeMap::new();
        let mut contributions = BTreeMap::new();
        for binding in &result.conditional {
            let statement = binding.statement_id()?;
            result.halted |= slots
                .insert((binding.target, binding.slot), statement)
                .is_some_and(|old| old != statement)
                || contributions
                    .insert(binding.contribution, statement)
                    .is_some_and(|old| old != statement);
        }
        result.check_with_capacity(capacity)?;
        Ok(result)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub transition: Transition,
    pub signer: u32,
    pub cut: u64,
    pub projection: SafetyProjection,
    pub dependencies: Vec<Vec<u8>>,
    pub signature: [u8; 64],
}
impl Report {
    pub fn statement(&self) -> Result<Vec<u8>> {
        self.statement_with_capacity(Capacity::Legacy)
    }
    pub fn statement_with_capacity(&self, capacity: Capacity) -> Result<Vec<u8>> {
        if !self.transition.old.contains_signer(self.signer)
            || self.cut == 0
            || self.dependencies.len() > capacity.max_payments()
        {
            return Err(Error::LimitExceeded);
        }
        if capacity.stable_slots()
            && self
                .dependencies
                .iter()
                .try_fold(0usize, |sum, d| sum.checked_add(d.len()))
                .is_none_or(|sum| sum > capacity.global_dependency_bytes())
        {
            return Err(Error::CapacityExhausted);
        }
        let mut out = capacity
            .domain(b"CEC-HANDOVER-REPORT-v2\0", b"CEC-HANDOVER-REPORT-v3\0")
            .to_vec();
        put_bytes(&mut out, &self.transition.encode_with_capacity(capacity)?)?;
        out.extend(self.signer.to_le_bytes());
        out.extend(self.cut.to_le_bytes());
        put_bytes(&mut out, &self.projection.encode_with_capacity(capacity)?)?;
        out.extend((self.dependencies.len() as u32).to_le_bytes());
        for d in &self.dependencies {
            if d.len() > MAX_DEPENDENCY_BYTES {
                return Err(Error::LimitExceeded);
            }
            put_bytes(&mut out, d)?;
        }
        if out
            .len()
            .checked_add(64)
            .is_none_or(|len| len > capacity.max_report_bytes())
        {
            return Err(Error::CapacityExhausted);
        }
        Ok(out)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_with_capacity(Capacity::Legacy)
    }
    pub fn encode_with_capacity(&self, capacity: Capacity) -> Result<Vec<u8>> {
        let mut out = self.statement_with_capacity(capacity)?;
        out.extend(self.signature);
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        Self::decode_with_capacity(raw, Capacity::Legacy)
    }
    pub fn decode_with_capacity(raw: &[u8], capacity: Capacity) -> Result<Self> {
        let mut r = Reader::new(raw, capacity.max_report_bytes())?;
        let domain = capacity.domain(b"CEC-HANDOVER-REPORT-v2\0", b"CEC-HANDOVER-REPORT-v3\0");
        if r.take(domain.len())? != domain {
            return Err(Error::Malformed);
        }
        let transition =
            Transition::decode_with_capacity(r.bytes(capacity.max_transition_bytes())?, capacity)?;
        let signer = r.u32()?;
        let cut = r.u64()?;
        let projection = SafetyProjection::decode_with_capacity(
            r.bytes(capacity.max_projection_bytes())?,
            capacity,
        )?;
        let mut dependencies = vec![];
        for _ in 0..count(&mut r, capacity.max_payments())? {
            dependencies.push(r.bytes(MAX_DEPENDENCY_BYTES)?.to_vec())
        }
        let signature = r.fixed()?;
        r.finish()?;
        let v = Self {
            transition,
            signer,
            cut,
            projection,
            dependencies,
            signature,
        };
        v.statement_with_capacity(capacity)?;
        Ok(v)
    }
    pub fn verify(&self, old: &Roster, target: &Roster) -> Result<()> {
        self.transition.verify(old, target)?;
        self.verify_bound()
    }
    pub fn verify_with_capacity(
        &self,
        old: &Roster,
        target: &Roster,
        capacity: Capacity,
    ) -> Result<()> {
        self.transition
            .verify_with_capacity(old, target, capacity)?;
        self.verify_bound_with_capacity(capacity)
    }
    pub(crate) fn verify_bound(&self) -> Result<()> {
        self.verify_bound_with_capacity(Capacity::Legacy)
    }
    pub(crate) fn verify_bound_with_capacity(&self, capacity: Capacity) -> Result<()> {
        self.transition.check_with_capacity(capacity)?;
        let key = self
            .transition
            .old
            .members
            .get(self.signer as usize)
            .ok_or(Error::InvalidRoster)?
            .0;
        VerifyingKey::from_bytes(&key)
            .map_err(|_| Error::InvalidRoster)?
            .verify_strict(
                &self.statement_with_capacity(capacity)?,
                &Signature::from_bytes(&self.signature),
            )
            .map_err(|_| Error::InvalidCertificate)
    }
}
// Canonical dictionaries change only manifest transport. Signed Report bytes are
// reconstructed exactly before verification. Every index is bounded before use.
fn put_indices<T: Ord>(out: &mut Vec<u8>, values: &[T], dictionary: &[T]) -> Result<()> {
    out.extend((values.len() as u32).to_le_bytes());
    for value in values {
        let index = dictionary
            .binary_search(value)
            .map_err(|_| Error::InvalidState)?;
        out.extend((index as u32).to_le_bytes());
    }
    Ok(())
}
fn put_bitmap<T: Ord>(out: &mut Vec<u8>, values: &[T], dictionary: &[T]) -> Result<()> {
    if values.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Error::Malformed);
    }
    let mut bitmap = vec![0u8; dictionary.len().div_ceil(8)];
    for value in values {
        let index = dictionary
            .binary_search(value)
            .map_err(|_| Error::InvalidState)?;
        bitmap[index / 8] |= 1 << (index % 8);
    }
    out.extend(bitmap);
    Ok(())
}
fn read_bitmap<T: Clone>(r: &mut Reader<'_>, dictionary: &[T]) -> Result<Vec<T>> {
    let bitmap = r.take(dictionary.len().div_ceil(8))?;
    if dictionary.len() % 8 != 0
        && bitmap
            .last()
            .is_some_and(|last| *last >> (dictionary.len() % 8) != 0)
    {
        return Err(Error::Malformed);
    }
    Ok(dictionary
        .iter()
        .enumerate()
        .filter_map(|(i, value)| (bitmap[i / 8] & (1 << (i % 8)) != 0).then(|| value.clone()))
        .collect())
}
fn read_indices<T: Clone>(r: &mut Reader<'_>, dictionary: &[T], maximum: usize) -> Result<Vec<T>> {
    let n = count(r, maximum)?;
    let mut result = Vec::with_capacity(n);
    for _ in 0..n {
        result.push(
            dictionary
                .get(r.u32()? as usize)
                .ok_or(Error::Malformed)?
                .clone(),
        );
    }
    Ok(result)
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub reports: Vec<Report>,
}
impl Manifest {
    pub fn new(reports: Vec<Report>, old: &Roster, target: &Roster) -> Result<Self> {
        Self::new_with_capacity(reports, old, target, Capacity::Legacy)
    }
    pub fn new_with_capacity(
        mut reports: Vec<Report>,
        old: &Roster,
        target: &Roster,
        capacity: Capacity,
    ) -> Result<Self> {
        reports.sort_by_key(|r| r.signer);
        let v = Self { reports };
        v.verify_with_capacity(old, target, capacity)?;
        Ok(v)
    }
    pub fn transition(&self) -> Result<&Transition> {
        self.reports
            .first()
            .map(|r| &r.transition)
            .ok_or(Error::InvalidState)
    }
    pub fn projection(&self) -> Result<SafetyProjection> {
        self.projection_with_capacity(Capacity::Legacy)
    }
    pub fn projection_with_capacity(&self, capacity: Capacity) -> Result<SafetyProjection> {
        SafetyProjection::merge_with_capacity(
            self.reports.iter().map(|r| r.projection.clone()),
            capacity,
        )
    }
    pub fn verify(&self, old: &Roster, target: &Roster) -> Result<()> {
        self.transition()?.verify(old, target)?;
        self.verify_bound()
    }
    pub fn verify_with_capacity(
        &self,
        old: &Roster,
        target: &Roster,
        capacity: Capacity,
    ) -> Result<()> {
        self.transition()?
            .verify_with_capacity(old, target, capacity)?;
        self.verify_bound_with_capacity(capacity)
    }
    pub(crate) fn verify_bound(&self) -> Result<()> {
        self.verify_bound_with_capacity(Capacity::Legacy)
    }
    pub(crate) fn verify_bound_with_capacity(&self, capacity: Capacity) -> Result<()> {
        if self.reports.len() != self.transition()?.old.active_signers().count() {
            return Err(Error::InvalidCertificate);
        }
        let t = self.transition()?;
        for (signer, r) in t.old.active_signers().zip(&self.reports) {
            if r.signer != signer || r.transition != *t {
                return Err(Error::InvalidCertificate);
            }
            r.verify_bound_with_capacity(capacity)?;
        }
        self.projection_with_capacity(capacity)?;
        if capacity.stable_slots() {
            let dependencies = self
                .reports
                .iter()
                .flat_map(|r| r.dependencies.iter().map(Vec::as_slice))
                .collect::<BTreeSet<_>>();
            if dependencies
                .iter()
                .try_fold(0usize, |sum, bytes| sum.checked_add(bytes.len()))
                .is_none_or(|sum| sum > capacity.global_dependency_bytes())
            {
                return Err(Error::CapacityExhausted);
            }
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_with_capacity(Capacity::Legacy)
    }
    pub fn encode_with_capacity(&self, capacity: Capacity) -> Result<Vec<u8>> {
        if self.reports.len() != self.transition()?.old.active_signers().count() {
            return Err(Error::InvalidCertificate);
        }
        let mut out = capacity
            .domain(b"CEC-HANDOVER-MANIFEST-v2\0", b"CEC-HANDOVER-MANIFEST-v3\0")
            .to_vec();
        out.push(self.reports.len() as u8);
        if capacity.stable_slots() {
            let projection = self.projection_with_capacity(capacity)?;
            let dependencies = self
                .reports
                .iter()
                .flat_map(|r| r.dependencies.iter().cloned())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            if dependencies.len() > capacity.max_payments()
                || dependencies
                    .iter()
                    .try_fold(0usize, |sum, d| sum.checked_add(d.len()))
                    .is_none_or(|n| n > capacity.global_dependency_bytes())
            {
                return Err(Error::CapacityExhausted);
            }
            put_bytes(&mut out, &projection.encode_with_capacity(capacity)?)?;
            out.extend((dependencies.len() as u32).to_le_bytes());
            for d in &dependencies {
                put_bytes(&mut out, d)?;
            }
            for report in &self.reports {
                report.statement_with_capacity(capacity)?;
                let mut header = report.clone();
                header.projection = SafetyProjection::default();
                header.dependencies.clear();
                put_bytes(&mut out, &header.encode_with_capacity(capacity)?)?;
                out.extend(report.projection.reserve_count.to_le_bytes());
                out.extend(report.projection.obligated_leaves.to_le_bytes());
                out.push(u8::from(report.projection.halted));
                put_bitmap(&mut out, &report.projection.facts, &projection.facts)?;
                put_bitmap(
                    &mut out,
                    &report.projection.restrictions,
                    &projection.restrictions,
                )?;
                put_bitmap(&mut out, &report.projection.intents, &projection.intents)?;
                put_bitmap(
                    &mut out,
                    &report.projection.conditional,
                    &projection.conditional,
                )?;
                put_indices(&mut out, &report.dependencies, &dependencies)?;
            }
        } else {
            for report in &self.reports {
                put_bytes(&mut out, &report.encode_with_capacity(capacity)?)?;
            }
        }
        if out.len() > capacity.max_manifest_bytes() {
            return Err(Error::LimitExceeded);
        }
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        Self::decode_with_capacity(raw, Capacity::Legacy)
    }
    pub fn decode_with_capacity(raw: &[u8], capacity: Capacity) -> Result<Self> {
        let mut r = Reader::new(raw, capacity.max_manifest_bytes())?;
        let domain = capacity.domain(b"CEC-HANDOVER-MANIFEST-v2\0", b"CEC-HANDOVER-MANIFEST-v3\0");
        if r.take(domain.len())? != domain {
            return Err(Error::Malformed);
        }
        let n = r.u8()? as usize;
        if !(3..=capacity.max_active()).contains(&n) {
            return Err(Error::InvalidCertificate);
        }
        let mut reports = Vec::with_capacity(n);
        if capacity.stable_slots() {
            let projection = SafetyProjection::decode_with_capacity(
                r.bytes(capacity.max_projection_bytes())?,
                capacity,
            )?;
            let dcount = count(&mut r, capacity.max_payments())?;
            let mut dependencies: Vec<Vec<u8>> = Vec::with_capacity(dcount);
            let mut total = 0usize;
            for _ in 0..dcount {
                let raw = r.bytes(MAX_DEPENDENCY_BYTES)?;
                total = total.checked_add(raw.len()).ok_or(Error::LimitExceeded)?;
                if total > capacity.global_dependency_bytes()
                    || dependencies.last().is_some_and(|d| d.as_slice() >= raw)
                {
                    return Err(Error::Malformed);
                }
                dependencies.push(raw.to_vec());
            }
            for _ in 0..n {
                let mut report =
                    Report::decode_with_capacity(r.bytes(capacity.max_report_bytes())?, capacity)?;
                if report.projection != SafetyProjection::default()
                    || !report.dependencies.is_empty()
                {
                    return Err(Error::Malformed);
                }
                let reserve_count = r.u64()?;
                let obligated_leaves = r.u64()?;
                let halted = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::Malformed),
                };
                report.projection = SafetyProjection {
                    facts: read_bitmap(&mut r, &projection.facts)?,
                    restrictions: read_bitmap(&mut r, &projection.restrictions)?,
                    intents: read_bitmap(&mut r, &projection.intents)?,
                    conditional: read_bitmap(&mut r, &projection.conditional)?,
                    reserve_count,
                    obligated_leaves,
                    halted,
                };
                report.dependencies = read_indices(&mut r, &dependencies, capacity.max_payments())?;
                reports.push(report);
            }
            let value = Self { reports };
            // Reject unused dictionary entries, alternative counter fields and any
            // noncanonical index ordering through exact reconstruction.
            if value.projection_with_capacity(capacity)? != projection
                || value
                    .reports
                    .iter()
                    .flat_map(|r| r.dependencies.iter().cloned())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect::<Vec<_>>()
                    != dependencies
            {
                return Err(Error::Malformed);
            }
            r.finish()?;
            value.verify_bound_with_capacity(capacity)?;
            Ok(value)
        } else {
            for _ in 0..n {
                reports.push(Report::decode_with_capacity(
                    r.bytes(capacity.max_report_bytes())?,
                    capacity,
                )?);
            }
            r.finish()?;
            let value = Self { reports };
            value.verify_bound_with_capacity(capacity)?;
            Ok(value)
        }
    }
    pub fn root(&self) -> Result<Id> {
        self.root_with_capacity(Capacity::Legacy)
    }
    pub fn root_with_capacity(&self, capacity: Capacity) -> Result<Id> {
        Ok(digest(
            capacity.domain(
                b"CEC-HANDOVER-MANIFEST-ROOT-v2\0",
                b"CEC-HANDOVER-MANIFEST-ROOT-v3\0",
            ),
            &self.encode_with_capacity(capacity)?,
        ))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallAck {
    pub transition: Transition,
    pub manifest_root: Id,
    pub signer: u32,
    pub signature: [u8; 64],
}
impl InstallAck {
    pub fn statement(&self) -> Result<Vec<u8>> {
        self.statement_with_capacity(Capacity::Legacy)
    }
    pub fn statement_with_capacity(&self, capacity: Capacity) -> Result<Vec<u8>> {
        if !self.transition.target.contains_signer(self.signer) {
            return Err(Error::InvalidCertificate);
        }
        let mut out = capacity
            .domain(b"CEC-HANDOVER-INSTALL-v2\0", b"CEC-HANDOVER-INSTALL-v3\0")
            .to_vec();
        put_bytes(&mut out, &self.transition.encode_with_capacity(capacity)?)?;
        out.extend(self.manifest_root);
        out.extend(self.signer.to_le_bytes());
        Ok(out)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_with_capacity(Capacity::Legacy)
    }
    pub fn encode_with_capacity(&self, capacity: Capacity) -> Result<Vec<u8>> {
        let mut out = self.statement_with_capacity(capacity)?;
        out.extend(self.signature);
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        Self::decode_with_capacity(raw, Capacity::Legacy)
    }
    pub fn decode_with_capacity(raw: &[u8], capacity: Capacity) -> Result<Self> {
        let mut r = Reader::new(raw, capacity.max_ack_bytes())?;
        let domain = capacity.domain(b"CEC-HANDOVER-INSTALL-v2\0", b"CEC-HANDOVER-INSTALL-v3\0");
        if r.take(domain.len())? != domain {
            return Err(Error::Malformed);
        }
        let v = Self {
            transition: Transition::decode_with_capacity(
                r.bytes(capacity.max_transition_bytes())?,
                capacity,
            )?,
            manifest_root: r.fixed()?,
            signer: r.u32()?,
            signature: r.fixed()?,
        };
        r.finish()?;
        v.statement_with_capacity(capacity)?;
        Ok(v)
    }
    pub fn verify(&self, manifest: &Manifest, old: &Roster, target: &Roster) -> Result<()> {
        self.verify_with_capacity(manifest, old, target, Capacity::Legacy)
    }
    pub fn verify_with_capacity(
        &self,
        manifest: &Manifest,
        old: &Roster,
        target: &Roster,
        capacity: Capacity,
    ) -> Result<()> {
        if self.transition != *manifest.transition()?
            || self.manifest_root != manifest.root_with_capacity(capacity)?
        {
            return Err(Error::InvalidCertificate);
        }
        self.transition
            .verify_with_capacity(old, target, capacity)?;
        verify_signature(
            target,
            self.signer,
            &self.statement_with_capacity(capacity)?,
            &self.signature,
            capacity,
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Completion {
    pub manifest: Manifest,
    pub acks: Vec<InstallAck>,
}
impl Completion {
    pub fn root(&self) -> Result<Id> {
        self.root_with_capacity(Capacity::Legacy)
    }
    pub fn root_with_capacity(&self, capacity: Capacity) -> Result<Id> {
        Ok(digest(
            capacity.domain(
                b"CEC-HANDOVER-COMPLETION-ROOT-v2\0",
                b"CEC-HANDOVER-COMPLETION-ROOT-v3\0",
            ),
            &self.encode_with_capacity(capacity)?,
        ))
    }
    pub fn verify(&self, old: &Roster, target: &Roster) -> Result<()> {
        self.manifest.transition()?.verify(old, target)?;
        self.verify_bound()
    }
    pub fn verify_with_capacity(
        &self,
        old: &Roster,
        target: &Roster,
        capacity: Capacity,
    ) -> Result<()> {
        self.manifest
            .transition()?
            .verify_with_capacity(old, target, capacity)?;
        self.verify_bound_with_capacity(capacity)
    }
    pub(crate) fn verify_bound(&self) -> Result<()> {
        self.verify_bound_with_capacity(Capacity::Legacy)
    }
    pub(crate) fn verify_bound_with_capacity(&self, capacity: Capacity) -> Result<()> {
        self.manifest.verify_bound_with_capacity(capacity)?;
        if self.acks.len() != self.manifest.transition()?.target.active_signers().count() {
            return Err(Error::InvalidCertificate);
        }
        let manifest_root = self.manifest.root_with_capacity(capacity)?;
        for (signer, a) in self
            .manifest
            .transition()?
            .target
            .active_signers()
            .zip(&self.acks)
        {
            if a.signer != signer {
                return Err(Error::InvalidCertificate);
            }
            if a.transition != *self.manifest.transition()? || a.manifest_root != manifest_root {
                return Err(Error::InvalidCertificate);
            }
            let key = a.transition.target.members[signer as usize].0;
            VerifyingKey::from_bytes(&key)
                .map_err(|_| Error::InvalidRoster)?
                .verify_strict(
                    &a.statement_with_capacity(capacity)?,
                    &Signature::from_bytes(&a.signature),
                )
                .map_err(|_| Error::InvalidCertificate)?;
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_with_capacity(Capacity::Legacy)
    }
    pub fn encode_with_capacity(&self, capacity: Capacity) -> Result<Vec<u8>> {
        if self.acks.len() != self.manifest.transition()?.target.active_signers().count() {
            return Err(Error::InvalidCertificate);
        }
        let mut out = capacity
            .domain(b"CEC-HANDOVER-COMPLETE-v2\0", b"CEC-HANDOVER-COMPLETE-v3\0")
            .to_vec();
        put_bytes(&mut out, &self.manifest.encode_with_capacity(capacity)?)?;
        out.push(self.acks.len() as u8);
        for a in &self.acks {
            put_bytes(&mut out, &a.encode_with_capacity(capacity)?)?;
        }
        if out.len() > capacity.max_completion_bytes() {
            return Err(Error::LimitExceeded);
        }
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        Self::decode_with_capacity(raw, Capacity::Legacy)
    }
    pub fn decode_with_capacity(raw: &[u8], capacity: Capacity) -> Result<Self> {
        let mut r = Reader::new(raw, capacity.max_completion_bytes())?;
        let domain = capacity.domain(b"CEC-HANDOVER-COMPLETE-v2\0", b"CEC-HANDOVER-COMPLETE-v3\0");
        if r.take(domain.len())? != domain {
            return Err(Error::Malformed);
        }
        let manifest =
            Manifest::decode_with_capacity(r.bytes(capacity.max_manifest_bytes())?, capacity)?;
        let count = r.u8()? as usize;
        if !(3..=capacity.max_active()).contains(&count) {
            return Err(Error::InvalidCertificate);
        }
        let mut acks = vec![];
        for _ in 0..count {
            acks.push(InstallAck::decode_with_capacity(
                r.bytes(capacity.max_ack_bytes())?,
                capacity,
            )?)
        }
        r.finish()?;
        let value = Self { manifest, acks };
        value.verify_bound_with_capacity(capacity)?;
        Ok(value)
    }
}

#[cfg(test)]
mod capacity_tests {
    use super::*;
    #[test]
    fn b03_projection_bitmaps_are_sorted_exact_and_refuse_unused_bits() {
        let dictionary = [10u32, 20, 30];
        let mut out = vec![];
        put_bitmap(&mut out, &[10, 30], &dictionary).unwrap();
        assert_eq!(out, vec![5]);
        let mut reader = Reader::new(&out, 1).unwrap();
        assert_eq!(read_bitmap(&mut reader, &dictionary).unwrap(), vec![10, 30]);
        reader.finish().unwrap();
        let mut reader = Reader::new(&[0x85], 1).unwrap();
        assert!(read_bitmap(&mut reader, &dictionary).is_err());
        assert!(put_bitmap(&mut vec![], &[10, 10], &dictionary).is_err());
        assert!(put_bitmap(&mut vec![], &[30, 10], &dictionary).is_err());
        assert!(put_bitmap(&mut vec![], &[40], &dictionary).is_err());
    }
    use crate::protocol::LocalState;
    use ed25519_dalek::{Signer, SigningKey};

    fn fixture() -> (Context, Vec<SigningKey>, Roster, Roster) {
        let context = Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        let keys = (11..15)
            .map(|n| SigningKey::from_bytes(&[n; 32]))
            .collect::<Vec<_>>();
        let members = keys
            .iter()
            .map(|key| (key.verifying_key().to_bytes(), 1))
            .collect::<Vec<_>>();
        let old = Roster::from_weighted_keys(&members, 1, [4; 32]).unwrap();
        let target = Roster::from_weighted_keys(&members, 2, [5; 32]).unwrap();
        (context, keys, old, target)
    }
    fn signed_report(transition: &Transition, signer: u32, key: &SigningKey) -> Report {
        let mut report = Report {
            transition: transition.clone(),
            signer,
            cut: 1,
            projection: SafetyProjection::default(),
            dependencies: vec![],
            signature: [0; 64],
        };
        report.signature = key.sign(&report.statement().unwrap()).to_bytes();
        report
    }
    fn complete(manifest: Manifest, keys: &[SigningKey], capacity: Capacity) -> Completion {
        let transition = manifest.transition().unwrap();
        let root = manifest.root_with_capacity(capacity).unwrap();
        let acks = transition
            .target
            .active_signers()
            .map(|signer| {
                let mut ack = InstallAck {
                    transition: transition.clone(),
                    signer,
                    manifest_root: root,
                    signature: [0; 64],
                };
                ack.signature = keys[signer as usize]
                    .sign(&ack.statement_with_capacity(capacity).unwrap())
                    .to_bytes();
                ack
            })
            .collect();
        Completion { manifest, acks }
    }
    fn fill_report(report: &mut Report, capacity: Capacity) {
        // Six individually bounded dependencies fill the aggregate envelope.
        // These are signed protocol DATA; monetary dependency verification is
        // independently owned by the durable writer's existing trust boundary.
        let count = capacity.max_report_bytes().div_ceil(MAX_DEPENDENCY_BYTES);
        let base = report.encode_with_capacity(capacity).unwrap().len();
        let mut remaining = capacity
            .max_report_bytes()
            .checked_sub(base.checked_add(count * 4).unwrap())
            .unwrap();
        for _ in 0..count {
            let bytes = remaining.min(MAX_DEPENDENCY_BYTES);
            report.dependencies.push(vec![7; bytes]);
            remaining = remaining.checked_sub(bytes).unwrap();
        }
        assert_eq!(remaining, 0);
    }

    #[test]
    fn retained_intervals_cross_eight_with_constant_current_intent_delta_and_old_exclusion() {
        let capacity = Capacity::DposB03Local;
        let (context, keys, mut old, _) = fixture();
        let members = keys
            .iter()
            .map(|key| (key.verifying_key().to_bytes(), 1))
            .collect::<Vec<_>>();
        let payment = PaymentFacts {
            tx: [51; 32],
            nullifiers: vec![[52; 32]],
            authority: None,
            output_count: 1,
        };
        let mut states = keys
            .iter()
            .map(|_| {
                let mut state = LocalState::new(context, 0, &old).unwrap();
                state.enable_handover_with_capacity(capacity).unwrap();
                state.enable_retained_handover_intervals().unwrap();
                state.reserve(&payment).unwrap();
                state
            })
            .collect::<Vec<_>>();
        let mut completed_roots = BTreeSet::new();
        for ordinal in 1..=12u64 {
            if ordinal == 5 || ordinal == 9 {
                let generation = (ordinal - 1) / 4;
                for state in &mut states {
                    let prior = state.handover_completed_root();
                    let unchanged = state.clone();
                    assert!(
                        state
                            .select_retained_handover_interval(generation, [255; 32])
                            .is_err()
                    );
                    assert_eq!(*state, unchanged);
                    state
                        .select_retained_handover_interval(generation, prior)
                        .unwrap();
                    assert_eq!(state.remaining_handover_allowance().unwrap(), 8);
                }
            }
            let target =
                Roster::from_weighted_keys(&members, ordinal + 1, [ordinal as u8 + 90; 32])
                    .unwrap();
            let transition = Transition::new_with_capacity(
                context,
                &old,
                &target,
                digest(
                    b"CEC-RETAINED-TEST-REFERENCE-v1",
                    &states[0].handover_completed_root(),
                ),
                capacity,
            )
            .unwrap();
            let mut reports = Vec::new();
            for (signer, state) in states.iter_mut().enumerate() {
                state.transition_authority(&target).unwrap();
                let projection = state
                    .seal_handover_with_capacity(&transition, signer as u32, ordinal, capacity)
                    .unwrap();
                assert_eq!(
                    projection.intents.len(),
                    1,
                    "only the uncarried current authority intent is on the wire"
                );
                assert_eq!(projection.facts.len(), 1);
                let mut report = Report {
                    transition: transition.clone(),
                    signer: signer as u32,
                    cut: ordinal,
                    projection,
                    dependencies: vec![],
                    signature: [0; 64],
                };
                report.signature = keys[signer]
                    .sign(&report.statement_with_capacity(capacity).unwrap())
                    .to_bytes();
                reports.push(report);
            }
            let manifest = Manifest::new_with_capacity(reports, &old, &target, capacity).unwrap();
            let completion = complete(manifest, &keys, capacity);
            let mut incomplete = completion.clone();
            incomplete.acks.pop();
            for (signer, state) in states.iter_mut().enumerate() {
                state
                    .install_handover_with_capacity(&completion.manifest, signer as u32, capacity)
                    .unwrap();
                let unchanged = state.clone();
                assert!(
                    state
                        .release_handover_with_capacity(&incomplete, capacity)
                        .is_err()
                );
                assert_eq!(*state, unchanged);
                state
                    .release_handover_with_capacity(&completion, capacity)
                    .unwrap();
                assert_eq!(state.completed_handovers(), ordinal);
                assert!(state.handover_projection().unwrap().intents.is_empty());
                let mut conflict = payment.clone();
                conflict.tx = [53; 32];
                assert!(matches!(
                    state.reserve_completion(&conflict),
                    Err(crate::Error::ReservationConflict)
                ));
                state.continue_reserve(&payment).unwrap();
            }
            assert!(completed_roots.insert(states[0].handover_completed_root()));
            assert!(
                states
                    .iter()
                    .all(|s| s.handover_completed_root() == states[0].handover_completed_root())
            );
            old = target;
        }
        for ordinal in 0..15u8 {
            let extra = PaymentFacts {
                tx: [ordinal + 110; 32],
                nullifiers: vec![[ordinal + 150; 32]],
                authority: None,
                output_count: 1,
            };
            states[0].reserve_completion(&extra).unwrap();
        }
        let seventeenth = PaymentFacts {
            tx: [200; 32],
            nullifiers: vec![[201; 32]],
            authority: None,
            output_count: 1,
        };
        assert_eq!(
            states[0].reserve_completion(&seventeenth),
            Err(crate::Error::CapacityExhausted)
        );
        assert_eq!(capacity.max_local_payments(), 16);
        assert_eq!(capacity.max_origin_dependency_bytes(), 524288);
    }

    #[test]
    fn retained_unused_target_imports_ten_cuts_and_refuses_missing_or_own_private_history() {
        let capacity = Capacity::DposB03Local;
        let (context, mut keys, _, _) = fixture();
        keys.push(SigningKey::from_bytes(&[55; 32]));
        let members = keys
            .iter()
            .enumerate()
            .map(|(i, key)| (key.verifying_key().to_bytes(), if i == 4 { 0 } else { 1 }))
            .collect::<Vec<_>>();
        let initial = Roster::from_weighted_keys(&members, 1, [66; 32]).unwrap();
        let fresh = || {
            let mut state = LocalState::new(context, 0, &initial).unwrap();
            state.enable_handover_with_capacity(capacity).unwrap();
            state.enable_retained_handover_intervals().unwrap();
            state
        };
        let mut states = (0..4).map(|_| fresh()).collect::<Vec<_>>();
        let mut unused = fresh();
        let mut missing = fresh();
        let mut old = initial;
        for ordinal in 1..=10u64 {
            if ordinal == 5 || ordinal == 9 {
                for state in &mut states {
                    state
                        .select_retained_handover_interval(
                            (ordinal - 1) / 4,
                            state.handover_completed_root(),
                        )
                        .unwrap();
                }
            }
            let target =
                Roster::from_weighted_keys(&members, ordinal + 1, [ordinal as u8 + 100; 32])
                    .unwrap();
            let transition = Transition::new_with_capacity(
                context,
                &old,
                &target,
                digest(
                    b"CEC-RETAINED-TEST-REFERENCE-v1",
                    &states[0].handover_completed_root(),
                ),
                capacity,
            )
            .unwrap();
            let mut reports = Vec::new();
            for (i, state) in states.iter_mut().enumerate() {
                state.transition_authority(&target).unwrap();
                let projection = state
                    .seal_handover_with_capacity(&transition, i as u32, ordinal, capacity)
                    .unwrap();
                let mut report = Report {
                    transition: transition.clone(),
                    signer: i as u32,
                    cut: ordinal,
                    projection,
                    dependencies: vec![],
                    signature: [0; 64],
                };
                report.signature = keys[i]
                    .sign(&report.statement_with_capacity(capacity).unwrap())
                    .to_bytes();
                reports.push(report);
            }
            let completion = complete(
                Manifest::new_with_capacity(reports, &old, &target, capacity).unwrap(),
                &keys,
                capacity,
            );
            unused.transition_authority(&target).unwrap();
            missing.transition_authority(&target).unwrap();
            if ordinal == 1 {
                let mut own = unused.clone();
                let before = own.clone();
                assert!(
                    own.import_retained_handover_history(&completion, 0)
                        .is_err()
                );
                assert_eq!(own, before);
                let mut altered = completion.clone();
                altered.acks.pop();
                let before = unused.clone();
                assert!(
                    unused
                        .import_retained_handover_history(&altered, 4)
                        .is_err()
                );
                assert_eq!(unused, before);
                let mut altered = completion.clone();
                altered.manifest.reports[0].projection.halted = true;
                assert!(
                    unused
                        .import_retained_handover_history(&altered, 4)
                        .is_err()
                );
                assert_eq!(unused, before);
            }
            unused
                .import_retained_handover_history(&completion, 4)
                .unwrap();
            if ordinal != 10 {
                missing
                    .import_retained_handover_history(&completion, 4)
                    .unwrap();
            }
            for (i, state) in states.iter_mut().enumerate() {
                state
                    .install_handover_with_capacity(&completion.manifest, i as u32, capacity)
                    .unwrap();
                state
                    .release_handover_with_capacity(&completion, capacity)
                    .unwrap();
            }
            assert_eq!(
                unused.handover_completed_root(),
                states[0].handover_completed_root()
            );
            assert_eq!(unused.remaining_handover_allowance().unwrap(), 8);
            old = target;
        }
        let mut active = members;
        active[4].1 = 1;
        let target = Roster::from_weighted_keys(&active, 12, [122; 32]).unwrap();
        unused.transition_authority(&target).unwrap();
        missing.transition_authority(&target).unwrap();
        let transition = Transition::new_with_capacity(
            context,
            &old,
            &target,
            digest(
                b"CEC-RETAINED-TEST-REFERENCE-v1",
                &unused.handover_completed_root(),
            ),
            capacity,
        )
        .unwrap();
        assert!(
            missing
                .admit_handover_target_with_capacity(&transition, 4, capacity)
                .is_err()
        );
        unused
            .admit_handover_target_with_capacity(&transition, 4, capacity)
            .unwrap();
        assert_eq!(unused.completed_handovers(), 10);
        assert_eq!(unused.pending_handover_transition(), Some(&transition));
        assert!(!unused.financial_ready());
    }
    #[test]
    fn s06_pinned_cut_survives_native_advance_and_releases_before_catchup() {
        let capacity = Capacity::DposS06Local;
        let (context, keys, old, _) = fixture();
        let members = keys
            .iter()
            .enumerate()
            .map(|(i, key)| (key.verifying_key().to_bytes(), if i == 3 { 0 } else { 1 }))
            .collect::<Vec<_>>();
        let target = Roster::from_weighted_keys(&members, 2, [5; 32]).unwrap();
        let latest = Roster::from_weighted_keys(&members, 3, [7; 32]).unwrap();
        let pinned = Transition::new(context, &old, &target, [6; 32]).unwrap();
        let catchup = Transition::new(context, &target, &latest, [8; 32]).unwrap();
        let mut states = Vec::new();
        let mut reports = Vec::new();
        for (signer, key) in keys.iter().enumerate() {
            let mut state = LocalState::new(context, 0, &old).unwrap();
            state.enable_handover_with_capacity(capacity).unwrap();
            let payment = PaymentFacts {
                tx: [20 + signer as u8; 32],
                nullifiers: vec![[30 + signer as u8; 32]],
                output_count: 1,
                authority: None,
            };
            state.reserve(&payment).unwrap();
            state.transition_authority(&target).unwrap();
            // The first old signer cuts before native advancement, the others
            // afterwards. All sign precisely the initially selected transition.
            if signer > 0 {
                state.transition_authority(&latest).unwrap();
            }
            let projection = state
                .seal_handover_with_capacity(&pinned, signer as u32, 1, capacity)
                .unwrap();
            if signer == 0 {
                state.transition_authority(&latest).unwrap();
            }
            assert_eq!(state.pending_handover_transition(), Some(&pinned));
            let mut wrong = pinned.clone();
            wrong.reference = [99; 32];
            assert!(
                state
                    .seal_handover_with_capacity(&wrong, signer as u32, 1, capacity)
                    .is_err()
            );
            let overtaking = Transition::new(context, &old, &latest, [9; 32]).unwrap();
            assert!(
                state
                    .seal_handover_with_capacity(&overtaking, signer as u32, 1, capacity)
                    .is_err()
            );
            let mut report = signed_report(&pinned, signer as u32, key);
            report.projection = projection;
            report.signature = key
                .sign(&report.statement_with_capacity(capacity).unwrap())
                .to_bytes();
            report
                .verify_with_capacity(&old, &target, capacity)
                .unwrap();
            assert!(
                report
                    .verify_with_capacity(&old, &latest, capacity)
                    .is_err()
            );
            reports.push(report);
            states.push(state);
        }
        let manifest = Manifest::new_with_capacity(reports, &old, &target, capacity).unwrap();
        let completion = complete(manifest, &keys, capacity);
        for (signer, state) in states.iter_mut().enumerate().take(3) {
            state
                .install_handover_with_capacity(&completion.manifest, signer as u32, capacity)
                .unwrap();
            state
                .release_handover_with_capacity(&completion, capacity)
                .unwrap();
            state
                .release_handover_with_capacity(&completion, capacity)
                .unwrap();
            assert_eq!(state.pending_handover_transition(), None);
            assert_eq!(state.financial_authority_tag(), target.authority_tag());
            assert!(!state.financial_ready());
        }
        let mut reports = Vec::new();
        for (signer, state) in states.iter_mut().enumerate().take(3) {
            let projection = state
                .seal_handover_with_capacity(&catchup, signer as u32, 2, capacity)
                .unwrap();
            assert_eq!(projection.facts.len(), 4);
            assert_eq!(
                projection
                    .restrictions
                    .iter()
                    .filter(|r| r.kind == RESERVE)
                    .count(),
                4
            );
            let mut report = signed_report(&catchup, signer as u32, &keys[signer]);
            report.cut = 2;
            report.projection = projection;
            report.signature = keys[signer]
                .sign(&report.statement_with_capacity(capacity).unwrap())
                .to_bytes();
            reports.push(report);
        }
        let completion = complete(
            Manifest::new_with_capacity(reports, &target, &latest, capacity).unwrap(),
            &keys,
            capacity,
        );
        for (signer, state) in states.iter_mut().enumerate().take(3) {
            state
                .install_handover_with_capacity(&completion.manifest, signer as u32, capacity)
                .unwrap();
            state
                .release_handover_with_capacity(&completion, capacity)
                .unwrap();
            assert!(state.financial_ready());
        }
        // The departed fourth slot retains its original unfinished seal.
        assert_eq!(states[3].pending_handover_transition(), Some(&pinned));
    }

    #[test]
    fn transition_codec_is_bounded_closed_and_preserves_original_key_slots() {
        let (context, _, old, target) = fixture();
        let transition = Transition::new(context, &old, &target, [6; 32]).unwrap();
        let raw = transition.encode().unwrap();
        assert_eq!(Transition::decode(&raw).unwrap(), transition);
        assert!(Transition::decode(&vec![0; 1025]).is_err());
        let mut trailing = raw.clone();
        trailing.push(0);
        assert!(Transition::decode(&trailing).is_err());
        assert!(Transition::decode(&raw[..raw.len() - 1]).is_err());
        let mut alias = transition.clone();
        alias.target.members[0].0 = alias.target.members[1].0;
        assert!(alias.encode().is_err());
        let mut reordered = transition;
        reordered.target.members.swap(0, 1);
        assert!(reordered.encode().is_err());
    }

    #[test]
    fn capacity_selection_preserves_legacy_signed_bytes_and_roots() {
        let legacy = Capacity::Legacy;
        let selected = Capacity::DposS06Local;
        assert_eq!(legacy.local_dependency_bytes(), 512 * 1024);
        assert_eq!(legacy.global_dependency_bytes(), 2 * 1024 * 1024);
        assert_eq!(legacy.max_report_bytes(), MAX_REPORT_BYTES);
        assert_eq!(legacy.max_manifest_bytes(), MAX_MANIFEST_BYTES);
        assert_eq!(legacy.max_completion_bytes(), MAX_COMPLETION_BYTES);
        assert_eq!(selected.local_dependency_bytes(), 1024 * 1024);
        assert_eq!(selected.global_dependency_bytes(), 4 * 1024 * 1024);
        assert_eq!(selected.max_report_bytes(), 8_361_170);
        assert_eq!(
            selected.max_manifest_bytes(),
            SIGNERS * selected.max_report_bytes() + 4096
        );
        assert_eq!(
            selected.max_completion_bytes(),
            selected.max_manifest_bytes() + 4096
        );
        let (context, keys, old, target) = fixture();
        let transition = Transition::new(context, &old, &target, [6; 32]).unwrap();
        let reports = keys
            .iter()
            .enumerate()
            .map(|(signer, key)| signed_report(&transition, signer as u32, key))
            .collect::<Vec<_>>();
        for report in &reports {
            assert_eq!(
                report.statement().unwrap(),
                report.statement_with_capacity(selected).unwrap()
            );
            assert_eq!(
                report.encode().unwrap(),
                report.encode_with_capacity(selected).unwrap()
            );
            report
                .verify_with_capacity(&old, &target, selected)
                .unwrap();
        }
        let manifest = Manifest::new(reports.clone(), &old, &target).unwrap();
        let widened = Manifest::new_with_capacity(reports, &old, &target, selected).unwrap();
        assert_eq!(
            manifest.encode().unwrap(),
            widened.encode_with_capacity(selected).unwrap()
        );
        assert_eq!(
            manifest.root().unwrap(),
            widened.root_with_capacity(selected).unwrap()
        );
        let completion = complete(manifest, &keys, legacy);
        for ack in &completion.acks {
            ack.verify(&completion.manifest, &old, &target).unwrap();
            ack.verify_with_capacity(&completion.manifest, &old, &target, selected)
                .unwrap();
        }
        assert_eq!(
            completion.encode().unwrap(),
            completion.encode_with_capacity(selected).unwrap()
        );
        assert_eq!(
            completion.root().unwrap(),
            completion.root_with_capacity(selected).unwrap()
        );
        assert_eq!(
            Completion::decode(&completion.encode().unwrap()).unwrap(),
            completion
        );
    }

    #[test]
    fn selected_maximal_four_report_union_roundtrips_and_legacy_refuses() {
        let capacity = Capacity::DposS06Local;
        let (context, keys, old, target) = fixture();
        let transition = Transition::new(context, &old, &target, [6; 32]).unwrap();
        let mut states = vec![];
        let mut reports = vec![];
        for (signer, key) in keys.iter().enumerate() {
            let mut state = LocalState::new(context, 0, &old).unwrap();
            state.enable_handover_with_capacity(capacity).unwrap();
            state
                .reserve(&PaymentFacts {
                    tx: [20 + signer as u8; 32],
                    nullifiers: vec![[30 + signer as u8; 32]],
                    output_count: 1,
                    authority: None,
                })
                .unwrap();
            state.transition_authority(&target).unwrap();
            let projection = state
                .seal_handover_with_capacity(&transition, signer as u32, 1, capacity)
                .unwrap();
            let mut report = signed_report(&transition, signer as u32, key);
            report.projection = projection;
            fill_report(&mut report, capacity);
            report.signature = key
                .sign(&report.statement_with_capacity(capacity).unwrap())
                .to_bytes();
            let raw = report.encode_with_capacity(capacity).unwrap();
            assert_eq!(raw.len(), capacity.max_report_bytes());
            assert!(Report::decode(&raw).is_err());
            assert!(report.verify(&old, &target).is_err());
            assert_eq!(
                Report::decode_with_capacity(&raw, capacity).unwrap(),
                report
            );
            reports.push(report);
            states.push(state);
        }
        let manifest = Manifest::new_with_capacity(reports, &old, &target, capacity).unwrap();
        assert_eq!(
            manifest
                .projection_with_capacity(capacity)
                .unwrap()
                .facts
                .len(),
            SIGNERS
        );
        let raw = manifest.encode_with_capacity(capacity).unwrap();
        assert!(raw.len() <= capacity.max_manifest_bytes());
        assert!(raw.len() > MAX_MANIFEST_BYTES);
        assert!(Manifest::decode(&raw).is_err());
        assert_eq!(
            Manifest::decode_with_capacity(&raw, capacity).unwrap(),
            manifest
        );
        let completion = complete(manifest, &keys, capacity);
        let raw = completion.encode_with_capacity(capacity).unwrap();
        assert!(raw.len() <= capacity.max_completion_bytes());
        assert!(Completion::decode(&raw).is_err());
        completion
            .verify_with_capacity(&old, &target, capacity)
            .unwrap();
        assert_eq!(
            Completion::decode_with_capacity(&raw, capacity).unwrap(),
            completion
        );
        for (signer, state) in states.iter_mut().enumerate() {
            assert!(
                state
                    .install_handover(&completion.manifest, signer as u32)
                    .is_err()
            );
            state
                .install_handover_with_capacity(&completion.manifest, signer as u32, capacity)
                .unwrap();
            assert!(!state.financial_ready());
            state
                .release_handover_with_capacity(&completion, capacity)
                .unwrap();
            state
                .release_handover_with_capacity(&completion, capacity)
                .unwrap();
            assert!(state.financial_ready());
        }
    }

    #[test]
    fn b08_derived_projection_roundtrips_and_b03_refuses_over_its_bound() {
        let capacity = Capacity::DposB08Local;
        assert_eq!(capacity.max_transitions(), 16);
        assert_eq!(capacity.max_payments(), 512);
        assert_eq!(capacity.max_local_payments(), 16);
        assert_eq!(capacity.max_intents(), 26112);
        let mut projection = SafetyProjection::default();
        projection.facts.push(PaymentFacts {
            tx: [9; 32],
            nullifiers: vec![],
            authority: Some(AuthorityClaim::Entitlement { identity: [10; 32] }),
            output_count: 0,
        });
        for height in 1..=capacity.max_intents() as u64 {
            projection.intents.push(IntentRecord {
                phase: Phase::Reserve,
                tx: [9; 32],
                authority: AuthorityTag {
                    effective_height: height,
                    identity: [11; 32],
                },
            });
        }
        let raw = projection.encode_with_capacity(capacity).unwrap();
        assert_eq!(
            SafetyProjection::decode_with_capacity(&raw, capacity).unwrap(),
            projection
        );
        assert!(
            projection
                .encode_with_capacity(Capacity::DposB03Local)
                .is_err()
        );
        assert!(SafetyProjection::decode_with_capacity(&raw, Capacity::DposB03Local).is_err());
        projection.intents.push(IntentRecord {
            phase: Phase::Reserve,
            tx: [9; 32],
            authority: AuthorityTag {
                effective_height: capacity.max_intents() as u64 + 1,
                identity: [11; 32],
            },
        });
        assert!(projection.encode_with_capacity(capacity).is_err());
        let mut oversized = raw;
        oversized.resize(capacity.max_projection_bytes() + 1, 0);
        assert!(SafetyProjection::decode_with_capacity(&oversized, capacity).is_err());
    }
    #[test]
    fn selected_intent_projection_roundtrips_and_one_over_refuses() {
        let capacity = Capacity::DposS06Local;
        assert_eq!(Capacity::Legacy.max_transitions(), 8);
        assert_eq!(capacity.max_transitions(), 50);
        assert_eq!(capacity.max_intents(), 39168);
        assert_eq!(capacity.max_projection_bytes(), 4 * 1024 * 1024);
        assert_eq!(
            crate::pndr_s28_capacity::DposS06Local::MAX_HANDOVER_ENCODED_PROJECTION_BYTES,
            4_165_176
        );
        let mut projection = SafetyProjection::default();
        projection.facts.push(PaymentFacts {
            tx: [9; 32],
            nullifiers: vec![],
            authority: Some(AuthorityClaim::Entitlement { identity: [10; 32] }),
            output_count: 0,
        });
        for height in 1..=capacity.max_intents() as u64 {
            projection.intents.push(IntentRecord {
                phase: Phase::Reserve,
                tx: [9; 32],
                authority: AuthorityTag {
                    effective_height: height,
                    identity: [11; 32],
                },
            });
        }
        let raw = projection.encode_with_capacity(capacity).unwrap();
        assert!(raw.len() <= capacity.max_projection_bytes());
        assert_eq!(
            SafetyProjection::decode_with_capacity(&raw, capacity).unwrap(),
            projection
        );
        assert!(projection.encode().is_err());
        assert!(SafetyProjection::decode(&raw).is_err());
        projection.intents.push(IntentRecord {
            phase: Phase::Reserve,
            tx: [9; 32],
            authority: AuthorityTag {
                effective_height: capacity.max_intents() as u64 + 1,
                identity: [11; 32],
            },
        });
        assert!(projection.check_with_capacity(capacity).is_err());
        assert!(projection.encode_with_capacity(capacity).is_err());
        let mut oversized = raw;
        oversized.resize(capacity.max_projection_bytes() + 1, 0);
        assert!(SafetyProjection::decode_with_capacity(&oversized, capacity).is_err());
    }

    #[test]
    fn report_capacity_exact_fit_plus_one_and_individual_dependency_limit() {
        let (context, keys, old, target) = fixture();
        let transition = Transition::new(context, &old, &target, [6; 32]).unwrap();
        for capacity in [Capacity::Legacy, Capacity::DposS06Local] {
            let mut report = signed_report(&transition, 0, &keys[0]);
            fill_report(&mut report, capacity);
            assert_eq!(
                report.encode_with_capacity(capacity).unwrap().len(),
                capacity.max_report_bytes()
            );
            report.dependencies.last_mut().unwrap().push(8);
            assert!(report.encode_with_capacity(capacity).is_err());
            report.dependencies = vec![vec![9; MAX_DEPENDENCY_BYTES + 1]];
            assert!(report.encode_with_capacity(capacity).is_err());
            assert_eq!(
                capacity
                    .local_dependency_bytes()
                    .checked_mul(SIGNERS)
                    .unwrap(),
                capacity.global_dependency_bytes()
            );
            assert!(
                capacity.global_dependency_bytes().checked_add(1).unwrap()
                    > capacity
                        .local_dependency_bytes()
                        .checked_mul(SIGNERS)
                        .unwrap()
            );
        }
    }
}
