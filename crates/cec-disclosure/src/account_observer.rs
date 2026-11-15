//! Bounded owner-free observation. Snapshots retain evidence, never serialized
//! verifier authority. Historical packages can verify retained observations only;
//! new reads use exactly the currently selected approved package.
use crate::{
    AuthenticatedControl, AuthenticatedLaterSpent, AuthenticatedReceipt,
    SelectedOutputDisclosureV1,
    account_reader::{AuthenticatedRead, PinnedReader},
    account_reader_wire as rw,
    account_view::{self, ImportExpectations, PinnedHelpers, ValidatedAccountView},
    account_view_wire::{self, ReadScope},
    control,
    observation_cache::{self, CacheKey, Identity, ObservationCache},
    observe_later_spent, verify_control, verify_transfer_receipt,
};
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_crypto::pndr_nd1;
use cec_nam::private::Payload;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Instant,
};
use zeroize::Zeroizing;

type Id = [u8; 32];
pub type Histories = BTreeMap<u64, VerifiedReplay>;
const MAX_POLLS: usize = 16;
const MAX_PACKAGES: usize = 8;
const MAX_CONTROLS: usize = 128;
const MAX_NOTES: usize = 512;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding,
    Limit,
    Package,
    Context,
    History,
    Reader,
    Proof,
    Conflict,
    Cache,
    Entropy,
    Unavailable,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ACCOUNT_OBSERVER_{self:?}")
    }
}
impl std::error::Error for Error {}
type Result<T> = std::result::Result<T, Error>;

#[derive(Clone)]
struct Package {
    digest: Id,
    ciphertext: Zeroizing<Vec<u8>>,
}
#[derive(Clone)]
struct Poll {
    package: usize,
    anchor: u64,
    request: Zeroizing<Vec<u8>>,
    evidence: Zeroizing<Vec<u8>>,
}
/// Explicit owner-approved proof input for a previously observed output. Challenge
/// and original anchor are independently selected, not inferred from attachment.
#[derive(Clone)]
pub struct ControlInput {
    pub transaction: Id,
    pub output_index: u16,
    pub challenge: Id,
    pub anchor: u64,
    pub attachment: Zeroizing<Vec<u8>>,
}
#[derive(Clone)]
struct Snapshot {
    packages: Vec<Package>,
    polls: Vec<Poll>,
    controls: Vec<ControlInput>,
    latest: u64,
}

struct Decode<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Decode<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Limit)?;
        let v = self.raw.get(self.at..end).ok_or(Error::Encoding)?;
        self.at = end;
        Ok(v)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Encoding)
    }
    fn n(&mut self) -> Result<usize> {
        Ok(u32::from_be_bytes(self.array()?) as usize)
    }
    fn height(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn blob(&mut self, max: usize) -> Result<Zeroizing<Vec<u8>>> {
        let n = self.n()?;
        if n > max {
            return Err(Error::Limit);
        }
        Ok(Zeroizing::new(self.take(n)?.to_vec()))
    }
}
fn blob(out: &mut Vec<u8>, v: &[u8]) {
    out.extend((v.len() as u32).to_be_bytes());
    out.extend(v);
}
impl Snapshot {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        if self.packages.is_empty()
            || self.packages.len() > MAX_PACKAGES
            || self.polls.len() > MAX_POLLS
            || self.controls.len() > MAX_CONTROLS
        {
            return Err(Error::Limit);
        }
        let mut v = Zeroizing::new(b"CECWOEV1".to_vec());
        v.extend(self.latest.to_be_bytes());
        v.extend((self.packages.len() as u32).to_be_bytes());
        for p in &self.packages {
            v.extend(p.digest);
            blob(&mut v, &p.ciphertext);
        }
        v.extend((self.polls.len() as u32).to_be_bytes());
        for p in &self.polls {
            v.extend((p.package as u32).to_be_bytes());
            v.extend(p.anchor.to_be_bytes());
            blob(&mut v, &p.request);
            blob(&mut v, &p.evidence);
        }
        v.extend((self.controls.len() as u32).to_be_bytes());
        for c in &self.controls {
            v.extend(c.transaction);
            v.extend(c.output_index.to_be_bytes());
            v.extend(c.challenge);
            v.extend(c.anchor.to_be_bytes());
            blob(&mut v, &c.attachment);
        }
        if v.len() > observation_cache::MAX_PLAINTEXT_BYTES {
            return Err(Error::Limit);
        }
        Ok(v)
    }
    fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() > observation_cache::MAX_PLAINTEXT_BYTES {
            return Err(Error::Limit);
        }
        let mut d = Decode { raw, at: 0 };
        if d.take(8)? != b"CECWOEV1" {
            return Err(Error::Encoding);
        }
        let latest = d.height()?;
        let n = d.n()?;
        if !(1..=MAX_PACKAGES).contains(&n) {
            return Err(Error::Limit);
        }
        let mut packages = Vec::new();
        for _ in 0..n {
            packages.push(Package {
                digest: d.array()?,
                ciphertext: d.blob(account_view::MAX_CIPHERTEXT_BYTES)?,
            });
        }
        let n = d.n()?;
        if n > MAX_POLLS {
            return Err(Error::Limit);
        }
        let mut polls = Vec::new();
        for _ in 0..n {
            polls.push(Poll {
                package: d.n()?,
                anchor: d.height()?,
                request: d.blob(65536)?,
                evidence: d.blob(rw::MAX_WIRE)?,
            });
        }
        let n = d.n()?;
        if n > MAX_CONTROLS {
            return Err(Error::Limit);
        }
        let mut controls = Vec::new();
        for _ in 0..n {
            controls.push(ControlInput {
                transaction: d.array()?,
                output_index: u16::from_be_bytes(d.array()?),
                challenge: d.array()?,
                anchor: d.height()?,
                attachment: d.blob(1024 * 1024)?,
            });
        }
        let s = Self {
            packages,
            polls,
            controls,
            latest,
        };
        if d.at != raw.len() || s.encode()?.as_slice() != raw {
            return Err(Error::Encoding);
        }
        Ok(s)
    }
    fn anchors(&self) -> BTreeSet<u64> {
        self.polls
            .iter()
            .map(|p| p.anchor)
            .chain(self.controls.iter().map(|c| c.anchor))
            .chain((self.latest > 0).then_some(self.latest))
            .collect()
    }
}
/// Read-only predecode of authenticated cache bytes to select public histories.
/// It returns DATA only; `Observer::reopen` still verifies every retained input.
pub fn required_histories(payload: &[u8]) -> Result<BTreeSet<u64>> {
    Ok(Snapshot::decode(payload)?.anchors())
}

fn scope_id(s: &ReadScope) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-W03-OBSERVER-SCOPE-v1\0");
    h.update([s.role, s.domain]);
    for id in [
        s.network,
        s.service,
        s.public_key,
        s.failure_domain,
        s.namespace,
        s.account,
        s.policy,
        s.catalog,
        s.configuration,
    ] {
        h.update(id);
    }
    h.update(s.max_events.to_be_bytes());
    h.update(s.generation.to_be_bytes());
    h.update(&s.discover);
    h.update(&s.read);
    h.finalize().into()
}
fn context(view: &ValidatedAccountView, g: &ApplicationGenesis) -> Result<()> {
    let c = view.context();
    let native = g.ledger().context();
    if c.network != native.network
        || c.configuration != native.config
        || c.profile != native.profile
        || c.genesis != g.ledger().genesis_hash()
    {
        return Err(Error::Context);
    }
    Ok(())
}
pub fn cache_identity(expected: &ImportExpectations, g: &ApplicationGenesis) -> Identity {
    Identity {
        owner: expected.owner,
        context: expected.context,
        initialization: g.ledger().state_hash(),
        package_digest: expected.content_digest,
    }
}
fn history<'a>(
    histories: &'a Histories,
    height: u64,
    g: &ApplicationGenesis,
) -> Result<&'a VerifiedReplay> {
    let r = histories.get(&height).ok_or(Error::History)?;
    if height < 2
        || height > 4096
        || r.ledger().height() != height
        || r.engine_genesis_sha256() != g.engine_sha256()
        || r.genesis_state_hash() != g.ledger().state_hash()
        || r.ledger().context() != g.ledger().context()
    {
        return Err(Error::History);
    }
    Ok(r)
}
fn extends(old: &VerifiedReplay, new: &VerifiedReplay) -> Result<()> {
    if new.ledger().height() < old.ledger().height()
        || new.engine_genesis_sha256() != old.engine_genesis_sha256()
    {
        return Err(Error::History);
    }
    for a in old.blocks() {
        let b = new
            .blocks()
            .iter()
            .find(|b| b.height == a.height)
            .ok_or(Error::History)?;
        if a.block_hash != b.block_hash
            || a.state_hash != b.state_hash
            || a.result_hash != b.result_hash
        {
            return Err(Error::History);
        }
    }
    Ok(())
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectStatus {
    OutsideCurrentFrameSize,
    GetUnavailable,
    MalformedFrame,
    OpeningUnresolved,
    ReceiptPending,
    VerifiedReceipt,
}
/// Exact catalog provenance. Objects can remain gaps while other receipts commit.
pub struct ObjectObservation {
    scope_identity: Id,
    pub package_digest: Id,
    pub scope: usize,
    pub object: Id,
    pub length: u32,
    pub status: ObjectStatus,
}
pub struct ScopeObservation {
    pub package_digest: Id,
    pub scope: usize,
    pub outcome: rw::Outcome,
    pub accepted_floor: Option<rw::Floor>,
}
pub struct NoteObservation {
    receipt: AuthenticatedReceipt,
    role: u8,
    proof: Option<AuthenticatedControl>,
    later: Option<AuthenticatedLaterSpent>,
}
impl NoteObservation {
    pub fn receipt(&self) -> &AuthenticatedReceipt {
        &self.receipt
    }
    pub fn role(&self) -> u8 {
        self.role
    }
    pub fn original_control(&self) -> Option<&AuthenticatedControl> {
        self.proof.as_ref()
    }
    pub fn later(&self) -> Option<&AuthenticatedLaterSpent> {
        self.later.as_ref()
    }
}
struct Verified {
    views: Vec<ValidatedAccountView>,
    notes: BTreeMap<(Id, u16), NoteObservation>,
    floors: BTreeMap<Id, rw::Floor>,
    objects: Vec<ObjectObservation>,
    incomplete_scopes: Vec<(Id, usize)>,
    scopes: BTreeMap<Id, ScopeObservation>,
}
impl Verified {
    fn apply(
        &mut self,
        p: &Poll,
        q: &rw::Request,
        r: &AuthenticatedRead,
        h: &VerifiedReplay,
        g: &ApplicationGenesis,
        helpers: &PinnedHelpers,
    ) -> Result<()> {
        let v = self.views.get(p.package).ok_or(Error::Package)?;
        if q.scopes.as_slice()
            != account_view_wire::encode_scopes(v.read_scopes())
                .map_err(|_| Error::Encoding)?
                .as_slice()
        {
            return Err(Error::Package);
        }
        for (i, s) in v.read_scopes().iter().enumerate() {
            let key = scope_id(s);
            if q.floors.get(i) != Some(&self.floors.get(&key).copied()) {
                return Err(Error::Conflict);
            }
            let result = r.scopes().get(i).ok_or(Error::Reader)?;
            self.scopes.insert(
                key,
                ScopeObservation {
                    package_digest: v.content_digest(),
                    scope: i,
                    outcome: result.outcome,
                    accepted_floor: result.floor.or_else(|| self.floors.get(&key).copied()),
                },
            );
            self.incomplete_scopes
                .retain(|entry| *entry != (v.content_digest(), i));
            let Some(floor) = result.floor else {
                self.incomplete_scopes.push((v.content_digest(), i));
                continue;
            };
            self.floors.insert(key, floor);
            self.objects.retain(|object| object.scope_identity != key);
            for object in &result.objects {
                let length = object.signed_length();
                let mut status = ObjectStatus::OutsideCurrentFrameSize;
                if length == rw::ND1_BYTES as u32 {
                    status = ObjectStatus::GetUnavailable;
                    if !object.body.is_empty() {
                        status = ObjectStatus::MalformedFrame;
                        if pndr_nd1::parse_frame(&object.body, pndr_nd1::Purpose::Delivery).is_ok()
                        {
                            status = ObjectStatus::OpeningUnresolved;
                            if let Ok(raw) = v.open_delivery(helpers, s.role, &object.body) {
                                if let Ok(payload) = Payload::decode(&raw) {
                                    let nam = g.ledger().descriptor().nam_context();
                                    if payload.context == nam.identity()
                                        && payload.opening.owner.bytes() == v.owner()
                                        && payload.association.purpose
                                            == cec_nam::private::KeyPurpose::Delivery
                                    {
                                        let record = SelectedOutputDisclosureV1 {
                                            context: nam.clone(),
                                            transaction: payload.transaction,
                                            output_index: payload.output_index,
                                            opening: payload.opening.clone(),
                                        };
                                        status = ObjectStatus::ReceiptPending;
                                        if let Ok(receipt) = verify_transfer_receipt(
                                            &record.encode().map_err(|_| Error::Encoding)?,
                                            h,
                                            g,
                                        ) {
                                            let k = (record.transaction, record.output_index);
                                            if let Some(old) = self.notes.get(&k) {
                                                if old.receipt.disclosure() != receipt.disclosure()
                                                    || old.receipt.commitment()
                                                        != receipt.commitment()
                                                    || old.receipt.position() != receipt.position()
                                                    || old.receipt.committed_height()
                                                        != receipt.committed_height()
                                                    || old.role != s.role
                                                {
                                                    return Err(Error::Conflict);
                                                }
                                            } else {
                                                if self.notes.len() >= MAX_NOTES {
                                                    return Err(Error::Limit);
                                                }
                                                self.notes.insert(
                                                    k,
                                                    NoteObservation {
                                                        receipt,
                                                        role: s.role,
                                                        proof: None,
                                                        later: None,
                                                    },
                                                );
                                            }
                                            status = ObjectStatus::VerifiedReceipt;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                self.objects.push(ObjectObservation {
                    scope_identity: key,
                    package_digest: v.content_digest(),
                    scope: i,
                    object: object.object_id(),
                    length,
                    status,
                });
            }
        }
        Ok(())
    }
}
fn reconstruct(
    s: &Snapshot,
    expected: &ImportExpectations,
    identity: &account_view::Identity,
    helpers: &PinnedHelpers,
    reader: &PinnedReader,
    histories: &Histories,
    g: &ApplicationGenesis,
    deadline: Instant,
) -> Result<Verified> {
    if s.packages.last().ok_or(Error::Package)?.digest != expected.content_digest {
        return Err(Error::Package);
    }
    let mut views = Vec::new();
    for p in &s.packages {
        let e = ImportExpectations {
            owner: expected.owner,
            context: expected.context,
            content_digest: p.digest,
        };
        let v = account_view::import(&p.ciphertext, identity, &e, helpers)
            .map_err(|_| Error::Package)?;
        context(&v, g)?;
        views.push(v);
    }
    let mut out = Verified {
        views,
        notes: BTreeMap::new(),
        floors: BTreeMap::new(),
        objects: Vec::new(),
        incomplete_scopes: Vec::new(),
        scopes: BTreeMap::new(),
    };
    let mut ids = BTreeSet::new();
    let mut last = 0;
    let mut package = 0;
    for p in &s.polls {
        if p.package < package || p.package >= s.packages.len() || p.anchor < last {
            return Err(Error::Conflict);
        }
        let h = history(histories, p.anchor, g)?;
        if last > 0 {
            extends(history(histories, last, g)?, h)?;
        }
        let q = rw::decode_request(&p.request).map_err(|_| Error::Encoding)?;
        if !ids.insert(q.identity) {
            return Err(Error::Conflict);
        }
        let e = rw::decode_evidence(&p.evidence).map_err(|_| Error::Encoding)?;
        let r = reader
            .reverify(&q, &e, deadline)
            .map_err(|_| Error::Reader)?;
        out.apply(p, &q, &r, h, g, helpers)?;
        last = p.anchor;
        package = p.package;
    }
    let mut selectors = BTreeSet::new();
    for c in &s.controls {
        if !selectors.insert((c.transaction, c.output_index)) {
            return Err(Error::Conflict);
        }
        let note = out
            .notes
            .get_mut(&(c.transaction, c.output_index))
            .ok_or(Error::Proof)?;
        let h = history(histories, c.anchor, g)?;
        let original = verify_control(
            &note
                .receipt
                .disclosure()
                .encode()
                .map_err(|_| Error::Encoding)?,
            &c.attachment,
            control::Mode::Nullifier,
            c.challenge,
            h,
            g,
        )
        .map_err(|_| Error::Proof)?;
        if s.latest < c.anchor {
            return Err(Error::History);
        }
        let later = observe_later_spent(
            &original,
            history(histories, s.latest, g)?,
            g,
            note.receipt.disclosure(),
        )
        .map_err(|_| Error::History)?;
        note.proof = Some(original);
        note.later = Some(later);
    }
    if last > 0 {
        extends(
            history(histories, last, g)?,
            history(histories, s.latest, g)?,
        )?;
    }
    if s.latest > 0 {
        history(histories, s.latest, g)?;
    }
    Ok(out)
}
/// Coherent selected package, encrypted snapshot and reconstructed facts. After
/// uncertain filesystem selection, all access checks fail until authenticated reopen.
pub struct Observer {
    cache: ObservationCache,
    state: Snapshot,
    verified: Verified,
}
impl Observer {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        path: &Path,
        key: CacheKey,
        ciphertext: &[u8],
        recipient: &account_view::Identity,
        expected: &ImportExpectations,
        helpers: &PinnedHelpers,
        g: &ApplicationGenesis,
    ) -> Result<Self> {
        let view = account_view::import(ciphertext, recipient, expected, helpers)
            .map_err(|_| Error::Package)?;
        context(&view, g)?;
        let state = Snapshot {
            packages: vec![Package {
                digest: expected.content_digest,
                ciphertext: Zeroizing::new(ciphertext.to_vec()),
            }],
            polls: vec![],
            controls: vec![],
            latest: 0,
        };
        let raw = state.encode()?;
        let cache = ObservationCache::create(path, key, cache_identity(expected, g), &raw)
            .map_err(|_| Error::Cache)?;
        let verified = Verified {
            views: vec![view],
            notes: BTreeMap::new(),
            floors: BTreeMap::new(),
            objects: vec![],
            incomplete_scopes: vec![],
            scopes: BTreeMap::new(),
        };
        Ok(Self {
            cache,
            state,
            verified,
        })
    }
    #[allow(clippy::too_many_arguments)]
    pub fn reopen(
        cache: ObservationCache,
        recipient: &account_view::Identity,
        expected: &ImportExpectations,
        helpers: &PinnedHelpers,
        reader: &PinnedReader,
        histories: &Histories,
        g: &ApplicationGenesis,
        deadline: Instant,
    ) -> Result<Self> {
        if cache.identity().map_err(|_| Error::Cache)? != cache_identity(expected, g) {
            return Err(Error::Context);
        }
        let state = Snapshot::decode(cache.snapshot().map_err(|_| Error::Cache)?)?;
        let verified = reconstruct(
            &state, expected, recipient, helpers, reader, histories, g, deadline,
        )?;
        Ok(Self {
            cache,
            state,
            verified,
        })
    }
    fn usable(&self) -> Result<()> {
        self.cache.identity().map_err(|_| Error::Cache)?;
        Ok(())
    }
    pub fn notes(&self) -> Result<impl Iterator<Item = &NoteObservation>> {
        self.usable()?;
        Ok(self.verified.notes.values())
    }
    pub fn objects(&self) -> Result<&[ObjectObservation]> {
        self.usable()?;
        Ok(&self.verified.objects)
    }
    pub fn incomplete_scopes(&self) -> Result<&[(Id, usize)]> {
        self.usable()?;
        Ok(&self.verified.incomplete_scopes)
    }
    pub fn scopes(&self) -> Result<impl Iterator<Item = &ScopeObservation>> {
        self.usable()?;
        Ok(self.verified.scopes.values())
    }
    pub fn latest_anchor(&self) -> Result<u64> {
        self.usable()?;
        Ok(self.state.latest)
    }
    pub fn package_digest(&self) -> Result<Id> {
        self.usable()?;
        Ok(self
            .verified
            .views
            .last()
            .ok_or(Error::Package)?
            .content_digest())
    }
    pub fn request(&self, endpoints: Vec<rw::Endpoint>, limits: rw::Limits) -> Result<rw::Request> {
        self.usable()?;
        let v = self.verified.views.last().ok_or(Error::Package)?;
        let floors = v
            .read_scopes()
            .iter()
            .map(|s| self.verified.floors.get(&scope_id(s)).copied())
            .collect();
        let mut id = [0; 32];
        OsRng.try_fill_bytes(&mut id).map_err(|_| Error::Entropy)?;
        PinnedReader::request(v, id, endpoints, floors, limits).map_err(|_| Error::Reader)
    }
    #[allow(clippy::too_many_arguments)]
    fn select(
        &mut self,
        candidate: Snapshot,
        recipient: &account_view::Identity,
        expected: &ImportExpectations,
        helpers: &PinnedHelpers,
        reader: &PinnedReader,
        histories: &Histories,
        g: &ApplicationGenesis,
        deadline: Instant,
    ) -> Result<()> {
        self.usable()?;
        let raw = candidate.encode()?;
        let checked = reconstruct(
            &candidate, expected, recipient, helpers, reader, histories, g, deadline,
        )?;
        let prior = self.cache.identity().map_err(|_| Error::Cache)?;
        let next = cache_identity(expected, g);
        if prior == next {
            self.cache.publish(&raw)
        } else {
            self.cache.replace(prior, next, &raw)
        }
        .map_err(|_| Error::Cache)?;
        self.state = candidate;
        self.verified = checked;
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    pub fn accept_poll(
        &mut self,
        request: &rw::Request,
        evidence: &rw::Evidence,
        anchor: u64,
        recipient: &account_view::Identity,
        expected: &ImportExpectations,
        helpers: &PinnedHelpers,
        reader: &PinnedReader,
        histories: &Histories,
        g: &ApplicationGenesis,
        deadline: Instant,
    ) -> Result<()> {
        self.usable()?;
        if anchor < self.state.latest {
            return Err(Error::History);
        }
        let mut candidate = self.state.clone();
        candidate.polls.push(Poll {
            package: candidate.packages.len() - 1,
            anchor,
            request: rw::encode_request(request).map_err(|_| Error::Encoding)?,
            evidence: rw::encode_evidence(evidence).map_err(|_| Error::Encoding)?,
        });
        candidate.latest = anchor;
        self.select(
            candidate, recipient, expected, helpers, reader, histories, g, deadline,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        controls: Vec<ControlInput>,
        anchor: u64,
        recipient: &account_view::Identity,
        expected: &ImportExpectations,
        helpers: &PinnedHelpers,
        reader: &PinnedReader,
        histories: &Histories,
        g: &ApplicationGenesis,
        deadline: Instant,
    ) -> Result<()> {
        self.usable()?;
        if anchor < self.state.latest {
            return Err(Error::History);
        }
        if self.state.latest > 0 {
            extends(
                history(histories, self.state.latest, g)?,
                history(histories, anchor, g)?,
            )?;
        }
        let mut candidate = self.state.clone();
        candidate.controls.extend(controls);
        candidate.latest = anchor;
        self.select(
            candidate, recipient, expected, helpers, reader, histories, g, deadline,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn replace(
        &mut self,
        expected_prior: Id,
        ciphertext: &[u8],
        approved_digest: Id,
        recipient: &account_view::Identity,
        helpers: &PinnedHelpers,
        reader: &PinnedReader,
        histories: &Histories,
        g: &ApplicationGenesis,
        deadline: Instant,
    ) -> Result<()> {
        self.usable()?;
        let view = self.verified.views.last().ok_or(Error::Package)?;
        let next = account_view::replace(
            view,
            expected_prior,
            ciphertext,
            recipient,
            approved_digest,
            helpers,
        )
        .map_err(|_| Error::Package)?;
        let expected = ImportExpectations {
            owner: next.owner(),
            context: next.context(),
            content_digest: next.content_digest(),
        };
        let mut candidate = self.state.clone();
        candidate.packages.push(Package {
            digest: approved_digest,
            ciphertext: Zeroizing::new(ciphertext.to_vec()),
        });
        self.select(
            candidate, recipient, &expected, helpers, reader, histories, g, deadline,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn evidence_encoding_has_no_status_authority_and_refuses_trailing_or_unbounded_data() {
        let s = Snapshot {
            packages: vec![Package {
                digest: [1; 32],
                ciphertext: Zeroizing::new(vec![2; 20]),
            }],
            polls: vec![],
            controls: vec![],
            latest: 0,
        };
        let raw = s.encode().unwrap();
        assert!(required_histories(&raw).unwrap().is_empty());
        let mut trailing = raw.clone();
        trailing.push(0);
        assert!(Snapshot::decode(&trailing).is_err());
        let mut too_many = raw.clone();
        too_many[16..20].copy_from_slice(&9u32.to_be_bytes());
        assert!(Snapshot::decode(&too_many).is_err());
        assert!(Snapshot::decode(b"AUTHENTICATED_SPENT").is_err());
    }
}
