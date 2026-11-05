//! Stable-slot development financial handover with one four-to-three removal.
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
const MAX_RESTRICTIONS: usize = MAX_PAYMENTS * 64;
const MAX_INTENTS: usize = MAX_PAYMENTS * 3 * (MAX_TRANSITIONS as usize + 1);

fn digest(domain: &[u8], raw: &[u8]) -> Id {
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
fn verify_signature(roster: &Roster, signer: u32, msg: &[u8], signature: &[u8; 64]) -> Result<()> {
    if roster.len() != SIGNERS || roster.power(signer) == 0 {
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
    fn check(&self) -> Result<()> {
        if self.members.len() != SIGNERS
            || !(3..=SIGNERS).contains(&self.active_signers().count())
            || self
                .members
                .iter()
                .map(|(k, _)| k)
                .collect::<BTreeSet<_>>()
                .len()
                != SIGNERS
        {
            return Err(Error::InvalidRoster);
        }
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
    fn put(&self, out: &mut Vec<u8>) {
        out.extend(self.tag.encode());
        for (k, p) in &self.members {
            out.extend(k);
            out.extend(p.to_le_bytes());
        }
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let tag = tag_read(r)?;
        let mut members = Vec::with_capacity(SIGNERS);
        for _ in 0..SIGNERS {
            members.push((r.fixed()?, r.u64()?));
        }
        let v = Self { tag, members };
        v.check()?;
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
        let v = Self {
            context,
            old: Snapshot::new(old)?,
            target: Snapshot::new(target)?,
            reference,
        };
        v.check()?;
        Ok(v)
    }
    pub(crate) fn check(&self) -> Result<()> {
        self.old.check()?;
        self.target.check()?;
        if self.reference == [0; 32]
            || self.target.tag.effective_height <= self.old.tag.effective_height
            || self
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
        self.check()?;
        if !self.old.matches(old) || !self.target.matches(target) {
            return Err(Error::InvalidRoster);
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut out = b"CEC-HANDOVER-TRANSITION-v2\0".to_vec();
        context_put(&mut out, self.context);
        self.old.put(&mut out);
        self.target.put(&mut out);
        out.extend(self.reference);
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw, 1024)?;
        if r.take(b"CEC-HANDOVER-TRANSITION-v2\0".len())? != b"CEC-HANDOVER-TRANSITION-v2\0" {
            return Err(Error::Malformed);
        }
        let v = Self {
            context: context_read(&mut r)?,
            old: Snapshot::read(&mut r)?,
            target: Snapshot::read(&mut r)?,
            reference: r.fixed()?,
        };
        r.finish()?;
        v.check()?;
        Ok(v)
    }
    pub fn id(&self) -> Result<Id> {
        Ok(digest(b"CEC-HANDOVER-ID-v2\0", &self.encode()?))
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
        if self.facts.len() > MAX_PAYMENTS
            || self.restrictions.len() > MAX_RESTRICTIONS
            || self.intents.len() > MAX_INTENTS
            || self.conditional.len() > MAX_PAYMENTS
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
        self.check()?;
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
        if out.len() > MAX_REPORT_BYTES {
            return Err(Error::CapacityExhausted);
        }
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw, MAX_REPORT_BYTES)?;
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
        for _ in 0..count(&mut r, MAX_PAYMENTS)? {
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
        for _ in 0..count(&mut r, MAX_RESTRICTIONS)? {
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
        for _ in 0..count(&mut r, MAX_INTENTS)? {
            intents.push(IntentRecord {
                phase: r.u8()?.try_into()?,
                tx: r.fixed()?,
                authority: tag_read(&mut r)?,
            });
        }
        let mut conditional = vec![];
        for _ in 0..count(&mut r, MAX_PAYMENTS)? {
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
        v.check()?;
        Ok(v)
    }
    pub(crate) fn merge(parts: impl IntoIterator<Item = Self>) -> Result<Self> {
        let mut result = Self::default();
        let mut facts = BTreeMap::new();
        let mut restrictions = BTreeSet::new();
        let mut intents = BTreeSet::new();
        let mut conditional = BTreeSet::new();
        for p in parts {
            p.check()?;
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
        result.check()?;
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
        if !self.transition.old.contains_signer(self.signer)
            || self.cut == 0
            || self.dependencies.len() > MAX_PAYMENTS
        {
            return Err(Error::LimitExceeded);
        }
        let mut out = b"CEC-HANDOVER-REPORT-v2\0".to_vec();
        put_bytes(&mut out, &self.transition.encode()?)?;
        out.extend(self.signer.to_le_bytes());
        out.extend(self.cut.to_le_bytes());
        put_bytes(&mut out, &self.projection.encode()?)?;
        out.extend((self.dependencies.len() as u32).to_le_bytes());
        for d in &self.dependencies {
            if d.len() > MAX_DEPENDENCY_BYTES {
                return Err(Error::LimitExceeded);
            }
            put_bytes(&mut out, d)?;
        }
        if out.len() + 64 > MAX_REPORT_BYTES {
            return Err(Error::CapacityExhausted);
        }
        Ok(out)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.statement()?;
        out.extend(self.signature);
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw, MAX_REPORT_BYTES)?;
        if r.take(b"CEC-HANDOVER-REPORT-v2\0".len())? != b"CEC-HANDOVER-REPORT-v2\0" {
            return Err(Error::Malformed);
        }
        let transition = Transition::decode(r.bytes(1024)?)?;
        let signer = r.u32()?;
        let cut = r.u64()?;
        let projection = SafetyProjection::decode(r.bytes(MAX_REPORT_BYTES)?)?;
        let mut dependencies = vec![];
        for _ in 0..count(&mut r, MAX_PAYMENTS)? {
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
        v.statement()?;
        Ok(v)
    }
    pub fn verify(&self, old: &Roster, target: &Roster) -> Result<()> {
        self.transition.verify(old, target)?;
        self.verify_bound()
    }
    pub(crate) fn verify_bound(&self) -> Result<()> {
        self.transition.check()?;
        let key = self
            .transition
            .old
            .members
            .get(self.signer as usize)
            .ok_or(Error::InvalidRoster)?
            .0;
        VerifyingKey::from_bytes(&key)
            .map_err(|_| Error::InvalidRoster)?
            .verify_strict(&self.statement()?, &Signature::from_bytes(&self.signature))
            .map_err(|_| Error::InvalidCertificate)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub reports: Vec<Report>,
}
impl Manifest {
    pub fn new(mut reports: Vec<Report>, old: &Roster, target: &Roster) -> Result<Self> {
        reports.sort_by_key(|r| r.signer);
        let v = Self { reports };
        v.verify(old, target)?;
        Ok(v)
    }
    pub fn transition(&self) -> Result<&Transition> {
        self.reports
            .first()
            .map(|r| &r.transition)
            .ok_or(Error::InvalidState)
    }
    pub fn projection(&self) -> Result<SafetyProjection> {
        SafetyProjection::merge(self.reports.iter().map(|r| r.projection.clone()))
    }
    pub fn verify(&self, old: &Roster, target: &Roster) -> Result<()> {
        self.transition()?.verify(old, target)?;
        self.verify_bound()
    }
    pub(crate) fn verify_bound(&self) -> Result<()> {
        if self.reports.len() != self.transition()?.old.active_signers().count() {
            return Err(Error::InvalidCertificate);
        }
        let t = self.transition()?;
        for (signer, r) in t.old.active_signers().zip(&self.reports) {
            if r.signer != signer || r.transition != *t {
                return Err(Error::InvalidCertificate);
            }
            r.verify_bound()?;
        }
        self.projection()?;
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.reports.len() != self.transition()?.old.active_signers().count() {
            return Err(Error::InvalidCertificate);
        }
        let mut out = b"CEC-HANDOVER-MANIFEST-v2\0".to_vec();
        out.push(self.reports.len() as u8);
        for r in &self.reports {
            put_bytes(&mut out, &r.encode()?)?;
        }
        if out.len() > MAX_MANIFEST_BYTES {
            return Err(Error::LimitExceeded);
        }
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw, MAX_MANIFEST_BYTES)?;
        if r.take(b"CEC-HANDOVER-MANIFEST-v2\0".len())? != b"CEC-HANDOVER-MANIFEST-v2\0" {
            return Err(Error::Malformed);
        }
        let count = r.u8()? as usize;
        if !(3..=SIGNERS).contains(&count) {
            return Err(Error::InvalidCertificate);
        }
        let mut reports = vec![];
        for _ in 0..count {
            reports.push(Report::decode(r.bytes(MAX_REPORT_BYTES)?)?)
        }
        r.finish()?;
        let value = Self { reports };
        value.verify_bound()?;
        Ok(value)
    }
    pub fn root(&self) -> Result<Id> {
        Ok(digest(b"CEC-HANDOVER-MANIFEST-ROOT-v2\0", &self.encode()?))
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
        if !self.transition.target.contains_signer(self.signer) {
            return Err(Error::InvalidCertificate);
        }
        let mut out = b"CEC-HANDOVER-INSTALL-v2\0".to_vec();
        put_bytes(&mut out, &self.transition.encode()?)?;
        out.extend(self.manifest_root);
        out.extend(self.signer.to_le_bytes());
        Ok(out)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.statement()?;
        out.extend(self.signature);
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw, 2048)?;
        if r.take(b"CEC-HANDOVER-INSTALL-v2\0".len())? != b"CEC-HANDOVER-INSTALL-v2\0" {
            return Err(Error::Malformed);
        }
        let v = Self {
            transition: Transition::decode(r.bytes(1024)?)?,
            manifest_root: r.fixed()?,
            signer: r.u32()?,
            signature: r.fixed()?,
        };
        r.finish()?;
        v.statement()?;
        Ok(v)
    }
    pub fn verify(&self, manifest: &Manifest, old: &Roster, target: &Roster) -> Result<()> {
        if self.transition != *manifest.transition()? || self.manifest_root != manifest.root()? {
            return Err(Error::InvalidCertificate);
        }
        self.transition.verify(old, target)?;
        verify_signature(target, self.signer, &self.statement()?, &self.signature)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Completion {
    pub manifest: Manifest,
    pub acks: Vec<InstallAck>,
}
impl Completion {
    pub fn root(&self) -> Result<Id> {
        Ok(digest(
            b"CEC-HANDOVER-COMPLETION-ROOT-v2\0",
            &self.encode()?,
        ))
    }
    pub fn verify(&self, old: &Roster, target: &Roster) -> Result<()> {
        self.manifest.transition()?.verify(old, target)?;
        self.verify_bound()
    }
    pub(crate) fn verify_bound(&self) -> Result<()> {
        self.manifest.verify_bound()?;
        if self.acks.len() != self.manifest.transition()?.target.active_signers().count() {
            return Err(Error::InvalidCertificate);
        }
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
            if a.transition != *self.manifest.transition()?
                || a.manifest_root != self.manifest.root()?
            {
                return Err(Error::InvalidCertificate);
            }
            let key = a.transition.target.members[signer as usize].0;
            VerifyingKey::from_bytes(&key)
                .map_err(|_| Error::InvalidRoster)?
                .verify_strict(&a.statement()?, &Signature::from_bytes(&a.signature))
                .map_err(|_| Error::InvalidCertificate)?;
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.acks.len() != self.manifest.transition()?.target.active_signers().count() {
            return Err(Error::InvalidCertificate);
        }
        let mut out = b"CEC-HANDOVER-COMPLETE-v2\0".to_vec();
        put_bytes(&mut out, &self.manifest.encode()?)?;
        out.push(self.acks.len() as u8);
        for a in &self.acks {
            put_bytes(&mut out, &a.encode()?)?;
        }
        if out.len() > MAX_COMPLETION_BYTES {
            return Err(Error::LimitExceeded);
        }
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw, MAX_COMPLETION_BYTES)?;
        if r.take(b"CEC-HANDOVER-COMPLETE-v2\0".len())? != b"CEC-HANDOVER-COMPLETE-v2\0" {
            return Err(Error::Malformed);
        }
        let manifest = Manifest::decode(r.bytes(MAX_MANIFEST_BYTES)?)?;
        let count = r.u8()? as usize;
        if !(3..=SIGNERS).contains(&count) {
            return Err(Error::InvalidCertificate);
        }
        let mut acks = vec![];
        for _ in 0..count {
            acks.push(InstallAck::decode(r.bytes(2048)?)?)
        }
        r.finish()?;
        let value = Self { manifest, acks };
        value.verify_bound()?;
        Ok(value)
    }
}
