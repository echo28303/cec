//! Inactive S06 private-package component. No transport, wallet credit or sender identity.
//! HPKE operation selection follows S05 as requalified under S06b's combined lock.
pub mod authority_vault;
pub mod contacts;
pub mod nd1;
pub mod payment_requests;
pub mod s13_enrollment;
pub mod s23_enrollment;
use cec_crypto::{FullViewingKey, pndr_private as native};
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::XWing,
};
use std::{sync::Mutex, time::Instant};
use x_wing::{Decapsulator, KeyExport};
use zeroize::{Zeroize, Zeroizing};

pub const PACKAGE_LEN: usize = 717;
pub const PAIR_LEN: usize = 1435;
pub const REFERENCE_LEN: usize = 80;
pub const INFO_LEN: usize = 156;
pub const HEADER_LEN: usize = 1142;
pub const NOTE_FRAME_LEN: usize = 1875;
pub const REFERENCE_FRAME_LEN: usize = 1238;
pub const FRAME_CAP: usize = 16384;
const PACKAGE_TAG: &[u8; 15] = b"CEC-PNDR-S06-P\x01";
const REFERENCE_TAG: &[u8; 15] = b"CEC-PNDR-S03-R\x01";
const FRAME_PREFIX: &[u8; 16] = b"PNDRS06E\x01\x00\x64\x7a\x00\x01\x00\x03";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Length,
    PackageTag,
    Role,
    Generation,
    Slot,
    NoteVersion,
    NativeEncoding,
    Count,
    DuplicateSlot,
    DuplicateRole,
    Order,
    Effects,
    Owner,
    Rho,
    Commitment,
    Context,
    FinalReference,
    FrameHeader,
    FrameLength,
    PurposeLength,
    Key,
    Random,
    SenderSetup,
    ReceiverSetup,
    Seal,
    Open,
    Authentication,
}
pub type Result<T> = std::result::Result<T, Reject>;
fn native_error(e: native::ImportReject) -> Reject {
    match e {
        native::ImportReject::Encoding => Reject::NativeEncoding,
        native::ImportReject::NoteVersion => Reject::NoteVersion,
        native::ImportReject::Owner => Reject::Owner,
        native::ImportReject::Rho => Reject::Rho,
        native::ImportReject::Commitment => Reject::Commitment,
    }
}

#[derive(Clone)]
pub struct Package {
    pub role: u8,
    pub eid: [u8; 32],
    pub slot: u8,
    pub generation: u64,
    pub opening: native::Opening,
}
impl Drop for Package {
    fn drop(&mut self) {
        self.role.zeroize();
        self.eid.zeroize();
        self.slot.zeroize();
        self.generation.zeroize();
    }
}
impl Package {
    pub fn from_capture(c: &native::CapturedOutput, effects: &native::public::Effects) -> Self {
        Self {
            role: c.role,
            eid: effects.id(),
            slot: c.slot,
            generation: c.generation,
            opening: c.opening.clone(),
        }
    }
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(PACKAGE_LEN));
        out.extend_from_slice(PACKAGE_TAG);
        out.push(self.role);
        out.extend_from_slice(&self.eid);
        out.push(self.slot);
        out.push(self.opening.version);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.opening.cmx);
        out.extend_from_slice(&self.opening.address);
        out.extend_from_slice(&self.opening.value.to_le_bytes());
        out.extend_from_slice(&self.opening.rho);
        out.extend_from_slice(&self.opening.rseed);
        out.extend_from_slice(&self.opening.memo);
        out
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PACKAGE_LEN {
            return Err(Reject::Length);
        }
        let mut r = Reader { bytes, pos: 0 };
        if &r.read::<15>()? != PACKAGE_TAG {
            return Err(Reject::PackageTag);
        }
        let role = r.read::<1>()?[0];
        if !(1..=2).contains(&role) {
            return Err(Reject::Role);
        }
        let eid = r.read()?;
        let slot = r.read::<1>()?[0];
        if slot > 1 {
            return Err(Reject::Slot);
        }
        let version = r.read::<1>()?[0];
        if version != 3 {
            return Err(Reject::NoteVersion);
        }
        let generation = u64::from_le_bytes(r.read()?);
        if generation == 0 {
            return Err(Reject::Generation);
        }
        let opening = native::Opening {
            version,
            cmx: r.read()?,
            address: r.read()?,
            value: u64::from_le_bytes(r.read()?),
            rho: r.read()?,
            rseed: r.read()?,
            memo: r.read()?,
        };
        native::canonical_opening(&opening).map_err(native_error)?;
        if r.pos != bytes.len() {
            return Err(Reject::Length);
        }
        Ok(Self {
            role,
            eid,
            slot,
            generation,
            opening,
        })
    }
}
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl Reader<'_> {
    fn read<const N: usize>(&mut self) -> Result<[u8; N]> {
        let end = self.pos.checked_add(N).ok_or(Reject::Length)?;
        let value = self.bytes.get(self.pos..end).ok_or(Reject::Length)?;
        self.pos = end;
        value.try_into().map_err(|_| Reject::Length)
    }
}
fn check_set(packages: &[Package]) -> Result<()> {
    if packages.is_empty() || packages.len() > 2 {
        return Err(Reject::Count);
    }
    for p in packages {
        Package::decode(&p.encode())?;
    }
    if packages.len() == 2 {
        if packages[0].slot == packages[1].slot {
            return Err(Reject::DuplicateSlot);
        }
        if packages[0].role == packages[1].role {
            return Err(Reject::DuplicateRole);
        }
        if packages[0].slot > packages[1].slot {
            return Err(Reject::Order);
        }
    }
    Ok(())
}
pub fn encode_set(packages: &[Package]) -> Result<Zeroizing<Vec<u8>>> {
    check_set(packages)?;
    let len = packages
        .len()
        .checked_mul(PACKAGE_LEN)
        .and_then(|n| n.checked_add(1))
        .ok_or(Reject::Length)?;
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    out.push(packages.len() as u8);
    for p in packages {
        out.extend_from_slice(&p.encode());
    }
    Ok(out)
}
pub fn decode_set(bytes: &[u8]) -> Result<Vec<Package>> {
    let count = usize::from(*bytes.first().ok_or(Reject::Length)?);
    let len = count
        .checked_mul(PACKAGE_LEN)
        .and_then(|n| n.checked_add(1))
        .ok_or(Reject::Length)?;
    if !(1..=2).contains(&count) {
        return Err(Reject::Count);
    }
    if bytes.len() != len {
        return Err(Reject::Length);
    }
    // Count and exact byte bounds precede allocation.
    let mut packages = Vec::with_capacity(count);
    for chunk in bytes[1..].chunks_exact(PACKAGE_LEN) {
        packages.push(Package::decode(chunk)?);
    }
    check_set(&packages)?;
    Ok(packages)
}

pub struct Expected {
    pub owner: native::OwnerExpectation,
    pub role: u8,
    pub slot: u8,
    pub generation: u64,
}
pub fn import_package(
    p: &Package,
    verified: &native::public::Verified,
    expected: &Expected,
    owner: &FullViewingKey,
) -> Result<PrivateValidation> {
    if p.eid != verified.effects().id() {
        return Err(Reject::Effects);
    }
    if p.slot != expected.slot || p.slot > 1 {
        return Err(Reject::Slot);
    }
    if p.role != expected.role || !(1..=2).contains(&p.role) {
        return Err(Reject::Role);
    }
    if p.generation == 0 || p.generation != expected.generation {
        return Err(Reject::Generation);
    }
    let material = native::reconstruct(
        &p.opening,
        &verified.effects().actions[usize::from(p.slot)],
        &expected.owner,
        owner,
    )
    .map_err(native_error)?;
    Ok(PrivateValidation { material })
}
/// Deliberately carries neither contact identity nor accepted history/credit.
pub struct PrivateValidation {
    pub material: native::Reconstructed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderAuthentication {
    UnauthenticatedBase,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FinancialStatus {
    PrivateMaterialOnly,
}
impl PrivateValidation {
    pub fn sender_authentication(&self) -> SenderAuthentication {
        SenderAuthentication::UnauthenticatedBase
    }
    pub fn financial_status(&self) -> FinancialStatus {
        FinancialStatus::PrivateMaterialOnly
    }
}
pub fn later_reference(
    verified: &native::public::Verified,
    slot: u8,
) -> Result<Zeroizing<Vec<u8>>> {
    if slot > 1 {
        return Err(Reject::Slot);
    }
    let mut out = Zeroizing::new(REFERENCE_TAG.to_vec());
    out.extend_from_slice(&verified.tid());
    out.extend_from_slice(&verified.effects().id());
    out.push(slot);
    Ok(out)
}
pub fn validate_reference(
    bytes: &[u8],
    verified: &native::public::Verified,
    slot: u8,
) -> Result<()> {
    let expected = later_reference(verified, slot)?;
    if bytes != expected.as_slice() {
        return Err(Reject::FinalReference);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Purpose {
    Note = 1,
    LaterReference = 2,
}
impl Purpose {
    fn plaintext_len(self) -> usize {
        match self {
            Self::Note => PACKAGE_LEN,
            Self::LaterReference => REFERENCE_LEN,
        }
    }
}
/// Pre-decryption input, obtained from trusted public state and local policy.
/// There is no packet-selected key generation, EID, TID, slot, address or handle.
#[derive(Clone)]
pub struct Context {
    network: [u8; 32],
    config: [u8; 32],
    profile: [u8; 32],
    genesis: [u8; 32],
    purpose: Purpose,
    role: u8,
    generation: u64,
}
impl Context {
    pub fn new(
        policy: &native::public::Policy,
        purpose: Purpose,
        role: u8,
        generation: u64,
    ) -> Result<Self> {
        if !(1..=2).contains(&role) {
            return Err(Reject::Role);
        }
        if generation == 0 {
            return Err(Reject::Generation);
        }
        Ok(Self {
            network: policy.context.network_id,
            config: policy.context.config_hash,
            profile: policy.context.profile_id,
            genesis: policy.genesis,
            purpose,
            role,
            generation,
        })
    }
    pub fn info(&self) -> Zeroizing<Vec<u8>> {
        let mut info = Zeroizing::new(b"CEC-PNDR-S06-INFO\x01".to_vec());
        for x in [&self.network, &self.config, &self.profile, &self.genesis] {
            info.extend_from_slice(x);
        }
        info.push(self.purpose as u8);
        info.push(self.role);
        info.extend_from_slice(&self.generation.to_le_bytes());
        info
    }
    fn matches(&self, v: &native::public::Verified, expected: &Expected) -> bool {
        let e = v.effects();
        self.purpose == Purpose::Note
            && self.role == expected.role
            && self.generation == expected.generation
            && self.network == e.header[2..34]
            && self.config == e.header[34..66]
            && self.profile == e.header[66..98]
            && self.genesis == e.genesis
    }
}

pub struct DeliveryKey {
    seed: Zeroizing<[u8; 32]>,
    public: Vec<u8>,
}
type PrivateKey = <XWing as Kem>::PrivateKey;
type PublicKey = <XWing as Kem>::PublicKey;
impl DeliveryKey {
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(seed.as_mut()).map_err(|_| Reject::Random)?;
        let raw = x_wing::DecapsulationKey::from(*seed);
        let public = raw.encapsulation_key().to_bytes().to_vec();
        // Public raw32 import, never arbitrary-IKM derivation or a custom RNG.
        let imported = PrivateKey::from_bytes(raw.as_bytes()).map_err(|_| Reject::Key)?;
        let pk = PublicKey::from_bytes(&public).map_err(|_| Reject::Key)?;
        if XWing::sk_to_pk(&imported) != pk {
            return Err(Reject::Key);
        }
        Ok(Self { seed, public })
    }
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }
}

pub struct Frame<'a> {
    pub header: &'a [u8],
    pub encapsulation: &'a [u8],
    pub ciphertext: &'a [u8],
}
impl Frame<'_> {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.header.to_vec();
        out.extend_from_slice(self.ciphertext);
        out
    }
}
fn header(enc: &[u8], ct_len: usize) -> Vec<u8> {
    let mut out = FRAME_PREFIX.to_vec();
    out.extend_from_slice(&1120_u16.to_be_bytes());
    out.extend_from_slice(&(ct_len as u32).to_be_bytes());
    out.extend_from_slice(enc);
    out
}
/// Canonical framing only. Success is explicitly NOT authenticated opening.
pub fn parse_frame(bytes: &[u8]) -> Result<Frame<'_>> {
    if bytes.len() > FRAME_CAP || bytes.len() < HEADER_LEN + 16 {
        return Err(Reject::FrameLength);
    }
    if &bytes[..16] != FRAME_PREFIX {
        return Err(Reject::FrameHeader);
    }
    let enc_len =
        u16::from_be_bytes(bytes[16..18].try_into().map_err(|_| Reject::FrameLength)?) as usize;
    let ct_len =
        u32::from_be_bytes(bytes[18..22].try_into().map_err(|_| Reject::FrameLength)?) as usize;
    let len = 22_usize
        .checked_add(enc_len)
        .and_then(|n| n.checked_add(ct_len))
        .ok_or(Reject::FrameLength)?;
    if enc_len != 1120
        || len != bytes.len()
        || ![PACKAGE_LEN + 16, REFERENCE_LEN + 16].contains(&ct_len)
    {
        return Err(Reject::FrameLength);
    }
    Ok(Frame {
        header: &bytes[..HEADER_LEN],
        encapsulation: &bytes[22..HEADER_LEN],
        ciphertext: &bytes[HEADER_LEN..],
    })
}

#[derive(Clone, Copy, Default)]
pub struct Metrics {
    pub sender_setups: u64,
    pub sender_setup_ns: u64,
    pub seals: u64,
    pub seal_ns: u64,
    pub receiver_setups: u64,
    pub receiver_setup_ns: u64,
    pub opens: u64,
    pub open_ns: u64,
    pub authenticated_opens: u64,
    pub authentication_rejections: u64,
}
static METRICS: Mutex<Metrics> = Mutex::new(Metrics {
    sender_setups: 0,
    sender_setup_ns: 0,
    seals: 0,
    seal_ns: 0,
    receiver_setups: 0,
    receiver_setup_ns: 0,
    opens: 0,
    open_ns: 0,
    authenticated_opens: 0,
    authentication_rejections: 0,
});
pub fn metrics() -> Metrics {
    *METRICS.lock().expect("METRICS_LOCK")
}
fn observe(f: impl FnOnce(&mut Metrics)) {
    f(&mut METRICS.lock().expect("METRICS_LOCK"));
}
fn ns(t: Instant) -> u64 {
    t.elapsed().as_nanos() as u64
}

/// Every call has a fresh sender context and exactly one seal. Retransmission
/// means retaining the complete returned bytes; it must not call this function.
pub fn seal(public_key: &[u8], plaintext: &[u8], context: &Context) -> Result<Vec<u8>> {
    if plaintext.len() != context.purpose.plaintext_len() {
        return Err(Reject::PurposeLength);
    }
    let pk = PublicKey::from_bytes(public_key).map_err(|_| Reject::Key)?;
    let info = context.info();
    observe(|m| m.sender_setups += 1);
    let start = Instant::now();
    let setup =
        hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, XWing>(&OpModeS::Base, &pk, &info);
    observe(|m| m.sender_setup_ns += ns(start));
    let (enc, mut sender) = setup.map_err(|_| Reject::SenderSetup)?;
    let mut frame = header(&enc.to_bytes(), plaintext.len() + 16);
    observe(|m| m.seals += 1);
    let start = Instant::now();
    let ciphertext = sender.seal(plaintext, &frame);
    observe(|m| m.seal_ns += ns(start));
    frame.extend_from_slice(&ciphertext.map_err(|_| Reject::Seal)?);
    Ok(frame)
}
pub fn open(key: &DeliveryKey, bytes: &[u8], context: &Context) -> Result<Zeroizing<Vec<u8>>> {
    let frame = parse_frame(bytes)?;
    if frame.ciphertext.len() != context.purpose.plaintext_len() + 16 {
        return Err(Reject::PurposeLength);
    }
    let sk = PrivateKey::from_bytes(key.seed.as_ref()).map_err(|_| Reject::Key)?;
    let enc = <XWing as Kem>::EncappedKey::from_bytes(frame.encapsulation)
        .map_err(|_| Reject::FrameHeader)?;
    let info = context.info();
    observe(|m| m.receiver_setups += 1);
    let start = Instant::now();
    let setup = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        &sk,
        &enc,
        &info,
    );
    observe(|m| m.receiver_setup_ns += ns(start));
    let mut receiver = setup.map_err(|_| Reject::ReceiverSetup)?;
    observe(|m| m.opens += 1);
    let start = Instant::now();
    let plaintext = receiver.open(frame.ciphertext, frame.header);
    observe(|m| m.open_ns += ns(start));
    match plaintext {
        Ok(p) => {
            observe(|m| m.authenticated_opens += 1);
            Ok(Zeroizing::new(p))
        }
        Err(hpke::HpkeError::OpenError) => {
            observe(|m| m.authentication_rejections += 1);
            Err(Reject::Authentication)
        }
        Err(_) => Err(Reject::Open),
    }
}
pub fn receive_note(
    key: &DeliveryKey,
    bytes: &[u8],
    context: &Context,
    verified: &native::public::Verified,
    expected: &Expected,
    owner: &FullViewingKey,
) -> Result<PrivateValidation> {
    let plaintext = open(key, bytes, context)?;
    let package = Package::decode(&plaintext)?;
    if !context.matches(verified, expected) {
        return Err(Reject::Context);
    }
    import_package(&package, verified, expected, owner)
}
