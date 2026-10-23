//! Inactive contact planning. No financial release, directory transport or active writer.
use super::{Context, Purpose, authority_vault as vault};
use cec_crypto::{Address, PaymentContext, pndr_contacts as sig, pndr_private::public::Policy};
use hpke::{Deserializable, Kem, Serializable, kem::XWing};
use sha2::{Digest, Sha256};
pub use sig::{ContactIssuer, ContactPublicKey};
use zeroize::Zeroizing;

pub const BUNDLE_BODY_LEN: usize = 2855;
pub const BUNDLE_LEN: usize = BUNDLE_BODY_LEN + 64;
pub const NOTICE_BODY_LEN: usize = 265;
pub const NOTICE_LEN: usize = NOTICE_BODY_LEN + 64;
pub const CAP: usize = 4096;
pub const MAX_LIFETIME: u64 = 2_592_000;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Bounds,
    Encoding,
    Key,
    Address,
    Signature,
    Root,
    Context,
    Policy,
    Authority,
    Generation,
    NeedsHistory,
    KeyGeneration,
    Conflict,
    Future,
    NeedsAuthenticatedRefresh,
    ClockRollback,
    Guarded,
    MissingState,
    Vault,
    Association,
}
pub type Result<T> = std::result::Result<T, Error>;
fn hash(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}
fn signature(e: sig::Error) -> Error {
    match e {
        sig::Error::Signature => Error::Signature,
        sig::Error::Key => Error::Key,
        sig::Error::Bounds => Error::Bounds,
        _ => Error::Encoding,
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct TrustedContext {
    pub network: [u8; 32],
    pub config: [u8; 32],
    pub profile: [u8; 32],
    pub genesis: [u8; 32],
}
impl TrustedContext {
    fn encode(&self, b: &mut Vec<u8>) {
        for v in [&self.network, &self.config, &self.profile, &self.genesis] {
            b.extend_from_slice(v);
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            network: r.array()?,
            config: r.array()?,
            profile: r.array()?,
            genesis: r.array()?,
        })
    }
    fn delivery_context(&self, generation: u64) -> Result<Context> {
        Context::new(
            &Policy {
                context: PaymentContext {
                    network_id: self.network,
                    config_hash: self.config,
                    profile_id: self.profile,
                    fee: 0,
                },
                genesis: self.genesis,
            },
            Purpose::Note,
            1,
            generation,
        )
        .map_err(|_| Error::Context)
    }
    fn matches_enrollment(&self, e: &vault::Enrollment) -> bool {
        self.network == e.network
            && self.config == e.config
            && self.profile == e.profile
            && self.genesis == e.genesis
    }
}
/// An issuer-side body. Its public fields do not constitute an authenticated selection.
#[derive(Clone)]
pub struct BundleBody {
    pub authentication_suite: u16,
    pub root: ContactPublicKey,
    pub context: TrustedContext,
    pub generation: u64,
    pub parent: [u8; 32],
    pub issued_at: u64,
    pub new_send_until: u64,
    pub destination: [u8; 43],
    pub delivery_generation: u64,
    pub delivery_key: [u8; 1216],
    pub recovery_generation: u64,
    pub recovery_key: [u8; 1216],
    pub mode: u8,
    pub kem: u16,
    pub kdf: u16,
    pub aead: u16,
    pub directory_root: [u8; 32],
    pub arrangement_root: [u8; 32],
    pub policy_commitment: [u8; 32],
    pub locator: [u8; 32],
    pub authority: u8,
}
impl BundleBody {
    pub fn contact_sharing_body(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(BUNDLE_BODY_LEN);
        b.extend_from_slice(b"PNDRS08B\x01");
        b.extend_from_slice(&self.authentication_suite.to_be_bytes());
        b.extend_from_slice(&self.root.contact_exchange_bytes());
        self.context.encode(&mut b);
        b.extend_from_slice(&self.generation.to_be_bytes());
        b.extend_from_slice(&self.parent);
        b.extend_from_slice(&self.issued_at.to_be_bytes());
        b.extend_from_slice(&self.new_send_until.to_be_bytes());
        b.push(3);
        b.extend_from_slice(&self.destination);
        b.extend_from_slice(&self.delivery_generation.to_be_bytes());
        b.extend_from_slice(&self.delivery_key);
        b.extend_from_slice(&self.recovery_generation.to_be_bytes());
        b.extend_from_slice(&self.recovery_key);
        b.push(self.mode);
        for v in [self.kem, self.kdf, self.aead] {
            b.extend_from_slice(&v.to_be_bytes());
        }
        for v in [
            &self.directory_root,
            &self.arrangement_root,
            &self.policy_commitment,
            &self.locator,
        ] {
            b.extend_from_slice(v);
        }
        b.push(self.authority);
        b
    }
    pub fn issue_for_contact_sharing(&self, issuer: &ContactIssuer) -> Result<Vec<u8>> {
        if issuer.public_key() != self.root {
            return Err(Error::Root);
        }
        let mut b = self.contact_sharing_body();
        let s = issuer.sign_bundle(&b).map_err(signature)?;
        b.extend_from_slice(&s);
        Ok(b)
    }
}
struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, p: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.p.checked_add(n).ok_or(Error::Bounds)?;
        let b = self.b.get(self.p..end).ok_or(Error::Bounds)?;
        self.p = end;
        Ok(b)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Bounds)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn end(&self) -> Result<()> {
        if self.p == self.b.len() {
            Ok(())
        } else {
            Err(Error::Encoding)
        }
    }
}
fn key(b: &[u8; 1216]) -> Result<()> {
    let pk = <XWing as Kem>::PublicKey::from_bytes(b).map_err(|_| Error::Key)?;
    if pk.to_bytes().as_slice() != b {
        return Err(Error::Key);
    }
    Ok(())
}
/// Parsing is canonicality only, not trust or signature authentication.
pub struct SignedBundle {
    body: BundleBody,
    bytes: Vec<u8>,
    signature: [u8; 64],
    id: [u8; 32],
}
impl SignedBundle {
    /// Untrusted parsed fields; authentication still requires the retained contact floor.
    pub fn body(&self) -> &BundleBody {
        &self.body
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > CAP || bytes.len() != BUNDLE_LEN {
            return Err(Error::Bounds);
        }
        let mut r = Reader::new(bytes);
        if r.take(9)? != b"PNDRS08B\x01" {
            return Err(Error::Encoding);
        }
        let authentication_suite = r.u16()?;
        let root = ContactPublicKey::parse(r.array()?).map_err(signature)?;
        let context = TrustedContext::decode(&mut r)?;
        let generation = r.u64()?;
        let parent = r.array()?;
        let issued_at = r.u64()?;
        let new_send_until = r.u64()?;
        if r.u8()? != 3 {
            return Err(Error::Address);
        }
        let destination = r.array()?;
        let addr = Option::<Address>::from(Address::from_raw_address_bytes(&destination))
            .ok_or(Error::Address)?;
        if addr.to_raw_address_bytes() != destination {
            return Err(Error::Address);
        }
        let delivery_generation = r.u64()?;
        let delivery_key = r.array()?;
        key(&delivery_key)?;
        let recovery_generation = r.u64()?;
        let recovery_key = r.array()?;
        key(&recovery_key)?;
        let body = BundleBody {
            authentication_suite,
            root,
            context,
            generation,
            parent,
            issued_at,
            new_send_until,
            destination,
            delivery_generation,
            delivery_key,
            recovery_generation,
            recovery_key,
            mode: r.u8()?,
            kem: r.u16()?,
            kdf: r.u16()?,
            aead: r.u16()?,
            directory_root: r.array()?,
            arrangement_root: r.array()?,
            policy_commitment: r.array()?,
            locator: r.array()?,
            authority: r.u8()?,
        };
        let signature = r.array()?;
        r.end()?;
        let mut h = Sha256::new();
        h.update(b"CEC-PNDR-S08-BUNDLE-ID\x01");
        h.update((BUNDLE_BODY_LEN as u32).to_be_bytes());
        h.update(&bytes[..BUNDLE_BODY_LEN]);
        Ok(Self {
            body,
            bytes: bytes.to_vec(),
            signature,
            id: h.finalize().into(),
        })
    }
    pub fn verify_self_consistency(&self) -> Result<()> {
        self.body
            .root
            .verify_bundle(&self.bytes[..BUNDLE_BODY_LEN], &self.signature)
            .map_err(signature)
    }
    pub fn contact_sharing_record(&self) -> &[u8] {
        &self.bytes
    }
    pub fn body_id(&self) -> [u8; 32] {
        self.id
    }
    fn policy(&self) -> Result<()> {
        let b = &self.body;
        if b.authentication_suite != 1 || (b.mode, b.kem, b.kdf, b.aead) != (0, 0x647a, 1, 3) {
            return Err(Error::Policy);
        }
        if b.authority != 1 {
            return Err(Error::Authority);
        }
        if b.generation == 0 || b.delivery_generation == 0 || b.recovery_generation == 0 {
            return Err(Error::Generation);
        }
        if (b.generation == 1) != (b.parent == [0; 32]) {
            return Err(Error::NeedsHistory);
        }
        if b.new_send_until
            .checked_sub(b.issued_at)
            .filter(|d| *d > 0 && *d <= MAX_LIFETIME)
            .is_none()
        {
            return Err(Error::Policy);
        }
        Ok(())
    }
    fn time(&self, now: u64, highwater: u64) -> Result<()> {
        if now < highwater {
            return Err(Error::ClockRollback);
        }
        if now < self.body.issued_at {
            return Err(Error::Future);
        }
        if now >= self.body.new_send_until {
            return Err(Error::NeedsAuthenticatedRefresh);
        }
        Ok(())
    }
}
/// Sole initial trust constructor. The application must obtain the full key via
/// independent owner verification. Ingestion has no path to this constructor.
pub struct OwnerTrustEvent;
impl OwnerTrustEvent {
    pub fn independently_verified_exchange(
        local_id: [u8; 16],
        local_label: &[u8],
        full_key: [u8; 32],
        context: TrustedContext,
    ) -> Result<ContactState> {
        if local_label.is_empty() || local_label.len() > 64 {
            return Err(Error::Bounds);
        }
        Ok(ContactState {
            local_id,
            local_label: local_label.to_vec(),
            root: ContactPublicKey::parse(full_key).map_err(signature)?,
            context,
            generation: 0,
            id: [0; 32],
            delivery_generation: 0,
            delivery_hash: [0; 32],
            recovery_generation: 0,
            recovery_hash: [0; 32],
            highwater: 0,
            conflict: false,
        })
    }
}
/// A directory is only a byte source. Absence of an independently saved contact
/// is unavailable trust, never a self-enrollment instruction.
pub fn plan_from_directory(
    saved: Option<&ContactState>,
    bytes: &[u8],
    trusted_now: u64,
) -> Result<PlannedUpdate> {
    saved
        .ok_or(Error::MissingState)?
        .plan_update(bytes, trusted_now)
}
pub struct UnverifiedDisplayName;
impl UnverifiedDisplayName {
    pub fn provenance(&self) -> &'static str {
        "UNVERIFIED_DISPLAY_NAME"
    }
}
/// Private owner state. Clone supports pure planning, never an active financial capability.
#[derive(Clone)]
pub struct ContactState {
    local_id: [u8; 16],
    local_label: Vec<u8>,
    root: ContactPublicKey,
    context: TrustedContext,
    generation: u64,
    id: [u8; 32],
    delivery_generation: u64,
    delivery_hash: [u8; 32],
    recovery_generation: u64,
    recovery_hash: [u8; 32],
    highwater: u64,
    conflict: bool,
}
pub enum PlannedUpdate {
    Accepted(ProposedContactState),
    Conflict(ContactState),
}
/// Requires durable protected-state persistence and future S12/S17 qualification
/// before financial use. No method returns a live release or writer permission.
pub struct ProposedContactState {
    state: ContactState,
    material: ProposedReceivingMaterial,
}
impl ProposedContactState {
    pub fn state(&self) -> &ContactState {
        &self.state
    }
    pub fn material(&self) -> &ProposedReceivingMaterial {
        &self.material
    }
    pub fn into_state(self) -> ContactState {
        self.state
    }
}
pub struct ProposedReceivingMaterial {
    destination: [u8; 43],
    delivery: [u8; 1216],
    recovery: [u8; 1216],
    context: Context,
    id: [u8; 32],
    generation: u64,
}
impl ProposedReceivingMaterial {
    pub fn proposed_destination(&self) -> [u8; 43] {
        self.destination
    }
    pub fn proposed_delivery_key(&self) -> &[u8; 1216] {
        &self.delivery
    }
    pub fn proposed_recovery_key(&self) -> &[u8; 1216] {
        &self.recovery
    }
    pub fn proposed_context(&self) -> &Context {
        &self.context
    }
    pub fn bundle_id(&self) -> [u8; 32] {
        self.id
    }
    pub fn bundle_generation(&self) -> u64 {
        self.generation
    }
}
impl ContactState {
    pub fn contact_root(&self) -> ContactPublicKey {
        self.root
    }
    pub fn trusted_context(&self) -> &TrustedContext {
        &self.context
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn accepted_time_highwater(&self) -> u64 {
        self.highwater
    }
    pub fn conflicted(&self) -> bool {
        self.conflict
    }
    /// Independently retain before accepting a disputed archive. This is private
    /// contact state, not a latest-state oracle or public sidecar.
    pub fn retained_floor(&self) -> ContactFloor {
        ContactFloor(self.clone())
    }
    pub fn plan_update(&self, record: &[u8], trusted_now: u64) -> Result<PlannedUpdate> {
        self.plan_update_inner(record, trusted_now, false)
    }
    /// Historical authentication/linkage only. Expired records remain evidence;
    /// this does not grant current creation authority or change the host clock.
    pub fn plan_history_update(&self, record: &[u8], trusted_now: u64) -> Result<PlannedUpdate> {
        self.plan_update_inner(record, trusted_now, true)
    }
    fn plan_update_inner(
        &self,
        record: &[u8],
        trusted_now: u64,
        historical: bool,
    ) -> Result<PlannedUpdate> {
        if self.conflict {
            return Err(Error::Conflict);
        }
        let v = SignedBundle::parse(record)?;
        if v.body.root != self.root {
            return Err(Error::Root);
        }
        if v.body.context != self.context {
            return Err(Error::Context);
        }
        v.verify_self_consistency()?;
        v.policy()?;
        if v.body.generation < self.generation {
            return Err(Error::Generation);
        }
        if v.body.generation == self.generation && v.id != self.id {
            let mut state = self.clone();
            state.conflict = true;
            return Ok(PlannedUpdate::Conflict(state));
        }
        if historical {
            if trusted_now < self.highwater {
                return Err(Error::ClockRollback);
            }
            if trusted_now < v.body.issued_at {
                return Err(Error::Future);
            }
        } else {
            v.time(trusted_now, self.highwater)?;
        }
        if v.body.generation != self.generation {
            if self.generation.checked_add(1) != Some(v.body.generation) || v.body.parent != self.id
            {
                return Err(Error::NeedsHistory);
            }
        }
        if v.body.delivery_generation < self.delivery_generation
            || v.body.recovery_generation < self.recovery_generation
            || (v.body.delivery_generation == self.delivery_generation
                && hash(&v.body.delivery_key) != self.delivery_hash)
            || (v.body.recovery_generation == self.recovery_generation
                && hash(&v.body.recovery_key) != self.recovery_hash)
        {
            return Err(Error::KeyGeneration);
        }
        let mut state = self.clone();
        state.generation = v.body.generation;
        state.id = v.id;
        state.delivery_generation = v.body.delivery_generation;
        state.delivery_hash = hash(&v.body.delivery_key);
        state.recovery_generation = v.body.recovery_generation;
        state.recovery_hash = hash(&v.body.recovery_key);
        state.highwater = trusted_now;
        let material = ProposedReceivingMaterial {
            destination: v.body.destination,
            delivery: v.body.delivery_key,
            recovery: v.body.recovery_key,
            context: self.context.delivery_context(v.body.delivery_generation)?,
            id: v.id,
            generation: v.body.generation,
        };
        Ok(PlannedUpdate::Accepted(ProposedContactState {
            state,
            material,
        }))
    }
    /// Single-contact experimental container, not a production contact-count limit.
    /// Opaque financial state is independently length-delimited and never interpreted.
    pub fn protected_state(&self, exact_pending: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if self.generation == 0 || exact_pending.is_empty() {
            return Err(Error::MissingState);
        }
        let mut c = Zeroizing::new(Vec::new());
        c.extend_from_slice(&self.local_id);
        c.push(self.local_label.len() as u8);
        c.extend_from_slice(&self.local_label);
        c.extend_from_slice(&1u16.to_be_bytes());
        c.extend_from_slice(&self.root.contact_exchange_bytes());
        self.context.encode(&mut c);
        c.extend_from_slice(&[0, 0x64, 0x7a, 0, 1, 0, 3, 1]);
        c.extend_from_slice(&self.generation.to_be_bytes());
        c.extend_from_slice(&self.id);
        c.extend_from_slice(&self.delivery_generation.to_be_bytes());
        c.extend_from_slice(&self.delivery_hash);
        c.extend_from_slice(&self.recovery_generation.to_be_bytes());
        c.extend_from_slice(&self.recovery_hash);
        c.extend_from_slice(&self.highwater.to_be_bytes());
        c.push(u8::from(self.conflict));
        let len = 9usize
            .checked_add(2 + c.len())
            .and_then(|n| n.checked_add(4 + exact_pending.len()))
            .ok_or(Error::Bounds)?;
        if len > CAP {
            return Err(Error::Bounds);
        }
        let mut b = Zeroizing::new(b"PNDRS08S\x01".to_vec());
        b.extend_from_slice(&(c.len() as u16).to_be_bytes());
        b.extend_from_slice(&c);
        b.extend_from_slice(&(exact_pending.len() as u32).to_be_bytes());
        b.extend_from_slice(exact_pending);
        Ok(b)
    }
}
pub struct ContactFloor(ContactState);
impl ContactFloor {
    fn check(&self, s: &ContactState) -> Result<()> {
        let k = &self.0;
        if s.root != k.root || s.context != k.context || s.local_id != k.local_id {
            return Err(Error::Root);
        }
        if s.conflict || k.conflict {
            return Err(Error::Conflict);
        }
        if s.generation < k.generation {
            return Err(Error::Generation);
        }
        if s.generation == k.generation && s.id != k.id {
            return Err(Error::Conflict);
        }
        if s.highwater < k.highwater {
            return Err(Error::ClockRollback);
        }
        if s.delivery_generation < k.delivery_generation
            || s.recovery_generation < k.recovery_generation
            || (s.delivery_generation == k.delivery_generation
                && s.delivery_hash != k.delivery_hash)
            || (s.recovery_generation == k.recovery_generation
                && s.recovery_hash != k.recovery_hash)
        {
            return Err(Error::KeyGeneration);
        }
        Ok(())
    }
}
struct DecodedState {
    contact: ContactState,
    pending: Zeroizing<Vec<u8>>,
}
fn decode_state(b: &[u8]) -> Result<DecodedState> {
    if b.len() > CAP {
        return Err(Error::Bounds);
    }
    let mut r = Reader::new(b);
    if r.take(9)? != b"PNDRS08S\x01" {
        return Err(Error::Encoding);
    }
    let n = r.u16()? as usize;
    let mut c = Reader::new(r.take(n)?);
    let local_id = c.array()?;
    let n = c.u8()? as usize;
    if !(1..=64).contains(&n) {
        return Err(Error::Bounds);
    }
    let local_label = c.take(n)?.to_vec();
    if c.u16()? != 1 {
        return Err(Error::Policy);
    }
    let root = ContactPublicKey::parse(c.array()?).map_err(signature)?;
    let context = TrustedContext::decode(&mut c)?;
    if c.take(8)? != [0, 0x64, 0x7a, 0, 1, 0, 3, 1] {
        return Err(Error::Policy);
    }
    let generation = c.u64()?;
    let id = c.array()?;
    let delivery_generation = c.u64()?;
    let delivery_hash = c.array()?;
    let recovery_generation = c.u64()?;
    let recovery_hash = c.array()?;
    let highwater = c.u64()?;
    let conflict = match c.u8()? {
        0 => false,
        1 => true,
        _ => return Err(Error::Encoding),
    };
    c.end()?;
    if generation == 0 || delivery_generation == 0 || recovery_generation == 0 || id == [0; 32] {
        return Err(Error::MissingState);
    }
    let n = u32::from_be_bytes(r.array()?) as usize;
    if n == 0 || n > CAP {
        return Err(Error::MissingState);
    }
    let pending = Zeroizing::new(r.take(n)?.to_vec());
    r.end()?;
    Ok(DecodedState {
        contact: ContactState {
            local_id,
            local_label,
            root,
            context,
            generation,
            id,
            delivery_generation,
            delivery_hash,
            recovery_generation,
            recovery_hash,
            highwater,
            conflict,
        },
        pending,
    })
}
fn writer_state(grant: vault::DomainGrant) -> Result<DecodedState> {
    let raw = grant.writer_record().map_err(|_| Error::Vault)?;
    let (_, state) = vault::writer_parts(&raw).map_err(|_| Error::Vault)?;
    let decoded = decode_state(state)?;
    if !decoded
        .contact
        .context
        .matches_enrollment(&grant.enrollment)
    {
        return Err(Error::Context);
    }
    Ok(decoded)
}
/// Ordinary unlock requires the original local backend through the actual S07 Owner.
pub struct UnlockedContactState(DecodedState);
impl UnlockedContactState {
    pub fn from_owner(owner: &vault::Owner) -> Result<Self> {
        Ok(Self(writer_state(owner.grant(vault::Domain::Writer))?))
    }
    pub fn contact(&self) -> &ContactState {
        &self.0.contact
    }
    pub fn exact_pending(&self) -> &[u8] {
        &self.0.pending
    }
}
/// Owns the actual GuardedRecovered. No contact getter, raw decode, unguard or
/// new-send material API. Signatures cannot upgrade S07 recovery into a writer.
pub struct GuardedContactState {
    recovered: vault::GuardedRecovered,
    state: DecodedState,
}
impl GuardedContactState {
    pub fn attach(recovered: vault::GuardedRecovered) -> Result<Self> {
        let state = writer_state(recovered.grant(vault::Domain::Writer))?;
        Ok(Self { recovered, state })
    }
    pub fn attach_with_floor(
        recovered: vault::GuardedRecovered,
        independent_floor: &ContactFloor,
    ) -> Result<Self> {
        let guarded = Self::attach(recovered)?;
        independent_floor.check(&guarded.state.contact)?;
        Ok(guarded)
    }
    pub fn generation(&self) -> u64 {
        self.state.contact.generation
    }
    pub fn accepted_time_highwater(&self) -> u64 {
        self.state.contact.highwater
    }
    pub fn conflicted(&self) -> bool {
        self.state.contact.conflict
    }
    pub fn pending_len(&self) -> usize {
        self.state.pending.len()
    }
    /// Observation only; even an acceptable signed record emits no selection.
    pub fn observe_record(&self, record: &[u8], trusted_now: u64) -> Result<()> {
        match self.state.contact.plan_update(record, trusted_now)? {
            PlannedUpdate::Accepted(_) => Ok(()),
            PlannedUpdate::Conflict(_) => Err(Error::Conflict),
        }
    }
    pub fn request_new_send(&self) -> Result<()> {
        Err(Error::Guarded)
    }
    pub fn request_live_writer(&self) -> Result<()> {
        self.recovered
            .grant(vault::Domain::Writer)
            .request_live_writer()
            .map_err(|_| Error::Guarded)
    }
}

/// Private associations only; never an S06 header or chain projection.
#[derive(Clone, PartialEq, Eq)]
pub struct NoticeAssociations {
    pub context: TrustedContext,
    pub recipient: ContactPublicKey,
    pub bundle_id: [u8; 32],
    pub frame_digest: [u8; 32],
    pub memo_digest: [u8; 32],
}
impl NoticeAssociations {
    pub fn from_held(
        context: TrustedContext,
        recipient: ContactPublicKey,
        bundle_id: [u8; 32],
        held: &[u8],
        memo: &[u8],
    ) -> Self {
        Self {
            context,
            recipient,
            bundle_id,
            frame_digest: hash(held),
            memo_digest: hash(memo),
        }
    }
    fn body(&self) -> Zeroizing<Vec<u8>> {
        let mut b = Zeroizing::new(b"PNDRS08N\x01".to_vec());
        self.context.encode(&mut b);
        b.extend_from_slice(&self.recipient.contact_exchange_bytes());
        b.extend_from_slice(&self.bundle_id);
        b.extend_from_slice(&self.frame_digest);
        b.extend_from_slice(&self.memo_digest);
        b
    }
    /// Signing provides no storage or delivery encryption. S17/S23 must encrypt it.
    pub fn sign_private_statement(&self, issuer: &ContactIssuer) -> Result<Zeroizing<Vec<u8>>> {
        let mut b = self.body();
        let s = issuer.sign_notice(&b).map_err(signature)?;
        b.extend_from_slice(&s);
        Ok(b)
    }
}
pub struct VerifiedContactStatement {
    local_label: Vec<u8>,
}
impl VerifiedContactStatement {
    pub fn owner_local_label(&self) -> &[u8] {
        &self.local_label
    }
    pub fn provenance(&self) -> &'static str {
        "CONTACT_SIGNED_STATEMENT_ONLY"
    }
}
pub fn verify_private_statement(
    expected_sender: &ContactState,
    expected: &NoticeAssociations,
    bytes: &[u8],
) -> Result<VerifiedContactStatement> {
    if bytes.len() > CAP || bytes.len() != NOTICE_LEN {
        return Err(Error::Bounds);
    }
    if expected.context != expected_sender.context {
        return Err(Error::Context);
    }
    let s = bytes[NOTICE_BODY_LEN..]
        .try_into()
        .map_err(|_| Error::Bounds)?;
    expected_sender
        .root
        .verify_notice(&bytes[..NOTICE_BODY_LEN], &s)
        .map_err(signature)?;
    if bytes[..NOTICE_BODY_LEN] != *expected.body() {
        return Err(Error::Association);
    }
    Ok(VerifiedContactStatement {
        local_label: expected_sender.local_label.clone(),
    })
}

/// S21 bounded authenticated-history role. Its result is IPC data only; the
/// native wallet independently checks ND1 fields and persists protected floors.
/// Historical replay never calls the current-send authorization path.
pub fn run_history_worker() -> Result<()> {
    use std::io::{Read, Write};
    const INPUT_CAP: usize = 32768;
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take((INPUT_CAP + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| Error::Bounds)?;
    let response = history_worker_output(&raw)?;
    std::io::stdout()
        .write_all(&response)
        .map_err(|_| Error::Bounds)?;
    std::io::stdout().flush().map_err(|_| Error::Bounds)
}
fn history_worker_output(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    const INPUT_CAP: usize = 32768;
    const MAX_RECORDS: usize = 4;
    if raw.len() > INPUT_CAP {
        return Err(Error::Bounds);
    }
    let mut r = Reader::new(raw);
    if r.take(b"CEC-S21-CONTACTQ\x01".len())? != b"CEC-S21-CONTACTQ\x01" {
        return Err(Error::Encoding);
    }
    let _: [u8; 32] = r.array()?;
    let root = r.array()?;
    let context = TrustedContext::decode(&mut r)?;
    let now = r.u64()?;
    let highwater = r.u64()?;
    if now < highwater {
        return Err(Error::ClockRollback);
    }
    let read_chain = |r: &mut Reader<'_>| -> Result<Vec<Vec<u8>>> {
        let count = r.u8()? as usize;
        if count > MAX_RECORDS {
            return Err(Error::Bounds);
        }
        let mut records = Vec::with_capacity(count);
        for _ in 0..count {
            records.push(r.take(BUNDLE_LEN)?.to_vec());
        }
        Ok(records)
    };
    let saved = read_chain(&mut r)?;
    let supplied = read_chain(&mut r)?;
    let delivery_seed = match r.u8()? {
        0 => None,
        1 => Some(Zeroizing::new(r.array::<32>()?)),
        _ => return Err(Error::Encoding),
    };
    r.end()?;
    if supplied.is_empty() {
        return Err(Error::MissingState);
    }
    let initial = OwnerTrustEvent::independently_verified_exchange([1; 16], b"S21", root, context)?;
    let replay = |records: &[Vec<u8>]| -> Result<ContactState> {
        let mut state = initial.clone();
        for record in records {
            state = match state.plan_history_update(record, now)? {
                PlannedUpdate::Accepted(p) => p.into_state(),
                PlannedUpdate::Conflict(_) => return Err(Error::Conflict),
            };
        }
        Ok(state)
    };
    let previous = replay(&saved)?;
    let common = saved
        .iter()
        .zip(&supplied)
        .take_while(|(a, b)| a.get(..BUNDLE_BODY_LEN) == b.get(..BUNDLE_BODY_LEN))
        .count();
    let conflict = if common < saved.len().min(supplied.len()) {
        let prefix = replay(&saved[..common])?;
        let accepted = match prefix.plan_history_update(&saved[common], now)? {
            PlannedUpdate::Accepted(p) => p.into_state(),
            PlannedUpdate::Conflict(_) => return Err(Error::Conflict),
        };
        match accepted.plan_history_update(&supplied[common], now)? {
            PlannedUpdate::Conflict(_) => true,
            PlannedUpdate::Accepted(_) => return Err(Error::Generation),
        }
    } else {
        if supplied.len() < saved.len() {
            return Err(Error::Generation);
        }
        let current = replay(&supplied)?;
        previous.retained_floor().check(&current)?;
        false
    };
    if !conflict {
        if let Some(seed) = delivery_seed {
            let key = crate::nd1::DeliveryKey::from_seed(*seed).map_err(|_| Error::Key)?;
            let selected = SignedBundle::parse(supplied.last().ok_or(Error::MissingState)?)?;
            if key.public_key() != selected.body.delivery_key {
                return Err(Error::Key);
            }
        }
    }
    let mut response = Zeroizing::new(b"CEC-S21-CONTACTR\x01".to_vec());
    response.extend(Sha256::digest(raw));
    response.push(u8::from(conflict));
    Ok(response)
}

#[cfg(test)]
mod s21_history_tests {
    use super::*;
    use cec_crypto::{FullViewingKey, Scope, SpendingKey};
    fn body(issuer: &ContactIssuer) -> BundleBody {
        let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes([7; 32]))
            .expect("CONTACT_HISTORY_NATIVE_KEY");
        let destination = FullViewingKey::from(&sk)
            .address_at(0u32, Scope::External)
            .to_raw_address_bytes();
        let key =
            crate::nd1::DeliveryKey::from_seed([8; 32]).expect("CONTACT_HISTORY_DELIVERY_KEY");
        let recovery =
            crate::nd1::DeliveryKey::from_seed([9; 32]).expect("CONTACT_HISTORY_RECOVERY_KEY");
        BundleBody {
            authentication_suite: 1,
            root: issuer.public_key(),
            context: TrustedContext {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
                genesis: [4; 32],
            },
            generation: 1,
            parent: [0; 32],
            issued_at: 100,
            new_send_until: 200,
            destination,
            delivery_generation: 1,
            delivery_key: key.public_key().try_into().expect("CONTACT_HISTORY_PUBLIC"),
            recovery_generation: 1,
            recovery_key: recovery
                .public_key()
                .try_into()
                .expect("CONTACT_HISTORY_PUBLIC"),
            mode: 0,
            kem: 0x647a,
            kdf: 1,
            aead: 3,
            directory_root: [5; 32],
            arrangement_root: [6; 32],
            policy_commitment: [7; 32],
            locator: [8; 32],
            authority: 1,
        }
    }
    fn accepted(result: Result<PlannedUpdate>) -> ContactState {
        match result {
            Ok(PlannedUpdate::Accepted(p)) => p.into_state(),
            _ => panic!("CONTACT_HISTORY_EXPECTED_ACCEPT"),
        }
    }
    #[test]
    fn expired_intermediate_is_authentic_history_but_never_current_send() {
        let issuer = ContactIssuer::generate().expect("CONTACT_HISTORY_ISSUER");
        let first = body(&issuer);
        let record = first
            .issue_for_contact_sharing(&issuer)
            .expect("CONTACT_HISTORY_SIGN");
        let initial = OwnerTrustEvent::independently_verified_exchange(
            [1; 16],
            b"contact",
            issuer.public_key().contact_exchange_bytes(),
            first.context.clone(),
        )
        .expect("CONTACT_HISTORY_TRUST");
        assert!(matches!(
            initial.plan_update(&record, 300),
            Err(Error::NeedsAuthenticatedRefresh)
        ));
        let retained = accepted(initial.plan_history_update(&record, 300));
        assert!(matches!(
            retained.plan_update(&record, 300),
            Err(Error::NeedsAuthenticatedRefresh)
        ));
        let mut second = first.clone();
        second.generation = 2;
        second.parent = SignedBundle::parse(&record)
            .expect("CONTACT_HISTORY_PARSE")
            .body_id();
        second.issued_at = 250;
        second.new_send_until = 500;
        second.delivery_generation = 2;
        let key =
            crate::nd1::DeliveryKey::from_seed([10; 32]).expect("CONTACT_HISTORY_ROTATED_KEY");
        second.delivery_key = key.public_key().try_into().expect("CONTACT_HISTORY_PUBLIC");
        let new_record = second
            .issue_for_contact_sharing(&issuer)
            .expect("CONTACT_HISTORY_SIGN");
        let current = accepted(retained.plan_update(&new_record, 300));
        assert_eq!(current.generation(), 2);
        assert!(matches!(
            current.plan_update(&record, 300),
            Err(Error::Generation)
        ));
        let mut wrong = second.clone();
        wrong.parent = [77; 32];
        let wrong_record = wrong
            .issue_for_contact_sharing(&issuer)
            .expect("CONTACT_HISTORY_SIGN");
        assert!(matches!(
            retained.plan_history_update(&wrong_record, 300),
            Err(Error::NeedsHistory)
        ));
        let mut equivocation = second;
        equivocation.locator = [99; 32];
        let disputed = equivocation
            .issue_for_contact_sharing(&issuer)
            .expect("CONTACT_HISTORY_SIGN");
        assert!(matches!(
            current.plan_history_update(&disputed, 300),
            Ok(PlannedUpdate::Conflict(_))
        ));
        assert!(matches!(
            current.plan_history_update(&new_record, 299),
            Err(Error::ClockRollback)
        ));
    }
    fn request(
        first: &BundleBody,
        saved: &[Vec<u8>],
        supplied: &[Vec<u8>],
        seed: Option<[u8; 32]>,
    ) -> Zeroizing<Vec<u8>> {
        let mut raw = Zeroizing::new(b"CEC-S21-CONTACTQ\x01".to_vec());
        raw.extend([11; 32]);
        raw.extend(first.root.contact_exchange_bytes());
        first.context.encode(&mut raw);
        raw.extend(300u64.to_be_bytes());
        raw.extend(150u64.to_be_bytes());
        for chain in [saved, supplied] {
            raw.push(chain.len() as u8);
            for record in chain {
                raw.extend(record);
            }
        }
        match seed {
            None => raw.push(0),
            Some(seed) => {
                raw.push(1);
                raw.extend(seed);
            }
        }
        raw
    }
    #[test]
    fn bounded_worker_authenticates_resigned_history_and_real_seed_without_permit_flags() {
        let issuer = ContactIssuer::generate().expect("CONTACT_HISTORY_ISSUER");
        let first = body(&issuer);
        let old = first
            .issue_for_contact_sharing(&issuer)
            .expect("CONTACT_HISTORY_SIGN");
        let resigned = first
            .issue_for_contact_sharing(&issuer)
            .expect("CONTACT_HISTORY_SIGN");
        let raw = request(&first, &[old.clone()], &[resigned], Some([8; 32]));
        let response = history_worker_output(&raw).expect("CONTACT_HISTORY_WORKER");
        let tag = b"CEC-S21-CONTACTR\x01";
        assert_eq!(&response[..tag.len()], tag);
        assert!(response[tag.len()..tag.len() + 32] == Sha256::digest(raw.as_slice())[..]);
        assert_eq!(response[tag.len() + 32], 0);
        assert!(matches!(
            history_worker_output(&request(
                &first,
                &[old.clone()],
                &[old.clone()],
                Some([99; 32])
            )),
            Err(Error::Key)
        ));
        let mut equivocation = first.clone();
        equivocation.locator = [98; 32];
        let changed = equivocation
            .issue_for_contact_sharing(&issuer)
            .expect("CONTACT_HISTORY_SIGN");
        let conflicted = history_worker_output(&request(&first, &[old.clone()], &[changed], None))
            .expect("CONTACT_HISTORY_CONFLICT");
        assert_eq!(conflicted[tag.len() + 32], 1);
        let mut bad = request(&first, &[], &[old], None);
        bad.push(0);
        assert!(matches!(history_worker_output(&bad), Err(Error::Encoding)));
        assert!(matches!(
            history_worker_output(&vec![0; 32769]),
            Err(Error::Bounds)
        ));
    }
}
