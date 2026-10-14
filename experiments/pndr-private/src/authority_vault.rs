//! Inactive S07 software vault. Recovered material is never a live-wallet permit.
//! The crate boundary, not a serialized role flag, owns grant construction.
use cec_crypto::{FullViewingKey, SpendingKey};
use hmac::{Hmac, KeyInit, Mac};
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::XWing,
};
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::Mutex,
};
use x_wing::{Decapsulator, KeyExport};
use zeroize::{Zeroize, Zeroizing};

pub const PLAINTEXT_CAP: usize = 8192;
pub const FRAME_CAP: usize = 16384;
pub const ARCHIVE_CAP: usize = 65536;
const PREFIX: &[u8; 16] = b"PNDRS07E\x01\x00\x64\x7a\x00\x01\x00\x03";
const HEADER: usize = 1142;
type Sk = <XWing as Kem>::PrivateKey;
type Pk = <XWing as Kem>::PublicKey;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Bounds,
    Encoding,
    Domain,
    Context,
    CapsuleAuthentication,
    HpkeAuthentication,
    Completeness,
    Key,
    Permission,
    Guarded,
    Rollback,
    Fork,
    StaleWriter,
    UnsupportedRecovery,
    Storage,
    Random,
    Crypto,
}
pub type Result<T> = std::result::Result<T, Error>;

/// Counts only this adapter's calls, not upstream primitive internals.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Metrics {
    pub root_keygen: u64,
    pub domain_keygen: u64,
    pub delivery_keygen: u64,
    pub native_keygen: u64,
    pub credential_random: u64,
    pub seals: u64,
    pub opens: u64,
    pub opened: u64,
    pub hpke_refused: u64,
    pub mac_tags: u64,
    pub mac_checks: u64,
    pub mac_refused: u64,
    pub cleared_secrets: u64,
}
static COUNTS: Mutex<Metrics> = Mutex::new(Metrics {
    root_keygen: 0,
    domain_keygen: 0,
    delivery_keygen: 0,
    native_keygen: 0,
    credential_random: 0,
    seals: 0,
    opens: 0,
    opened: 0,
    hpke_refused: 0,
    mac_tags: 0,
    mac_checks: 0,
    mac_refused: 0,
    cleared_secrets: 0,
});
pub fn metrics() -> Metrics {
    *COUNTS.lock().expect("COUNTER_LOCK")
}
pub(crate) fn count(f: impl FnOnce(&mut Metrics)) {
    f(&mut COUNTS.lock().expect("COUNTER_LOCK"));
}

// No Debug, public byte accessor, shared owner pointer, or secret-bearing callback.
pub(crate) struct Secret(pub(crate) Zeroizing<[u8; 32]>);
impl Secret {
    pub(crate) fn random() -> Result<Self> {
        let mut b = Zeroizing::new([0; 32]);
        getrandom::fill(b.as_mut()).map_err(|_| Error::Random)?;
        Ok(Self(b))
    }
    pub(crate) fn copy(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }
    pub(crate) fn public(&self) -> Result<Vec<u8>> {
        let raw = x_wing::DecapsulationKey::from(*self.0);
        let pk = raw.encapsulation_key().to_bytes().to_vec();
        let sk = Sk::from_bytes(self.0.as_ref()).map_err(|_| Error::Key)?;
        if XWing::sk_to_pk(&sk) != Pk::from_bytes(&pk).map_err(|_| Error::Key)? {
            return Err(Error::Key);
        }
        Ok(pk)
    }
}
impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
        // Safe observation of this still-live owned buffer, not freed memory.
        if self.0.iter().all(|b| *b == 0) {
            count(|m| m.cleared_secrets += 1);
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Enrollment {
    pub network: [u8; 32],
    pub config: [u8; 32],
    pub profile: [u8; 32],
    pub genesis: [u8; 32],
    pub vault: [u8; 32],
}
impl Enrollment {
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        for v in [
            &self.network,
            &self.config,
            &self.profile,
            &self.genesis,
            &self.vault,
        ] {
            out.extend_from_slice(v);
        }
    }
    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            network: r.array()?,
            config: r.array()?,
            profile: r.array()?,
            genesis: r.array()?,
            vault: r.array()?,
        })
    }
    pub(crate) fn info(
        &self,
        purpose: u8,
        route: u8,
        domain: u8,
        generation: u64,
        id: &[u8; 32],
    ) -> Zeroizing<Vec<u8>> {
        let mut b = Zeroizing::new(b"CEC-PNDR-S07-INFO\x01".to_vec());
        self.encode(&mut b);
        b.extend_from_slice(&[purpose, route, domain]);
        b.extend_from_slice(&generation.to_be_bytes());
        b.extend_from_slice(id);
        b
    }
    pub(crate) fn capsule_info(&self, route: Route) -> Zeroizing<Vec<u8>> {
        self.info(2, route as u8, 0, 0, &[0; 32])
    }
    pub(crate) fn delivery_context(&self, generation: u64) -> Result<super::Context> {
        super::Context::new(
            &cec_crypto::pndr_private::public::Policy {
                context: cec_crypto::PaymentContext {
                    network_id: self.network,
                    config_hash: self.config,
                    profile_id: self.profile,
                    fee: 0,
                },
                genesis: self.genesis,
            },
            super::Purpose::Note,
            1,
            generation,
        )
        .map_err(|_| Error::Context)
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Route {
    Local = 1,
    Recovery = 2,
}
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Domain {
    Spending = 1,
    Viewing = 2,
    Delivery = 3,
    Discovery = 4,
    Writer = 5,
}
impl Domain {
    pub(crate) fn parse(n: u8) -> Result<Self> {
        match n {
            1 => Ok(Self::Spending),
            2 => Ok(Self::Viewing),
            3 => Ok(Self::Delivery),
            4 => Ok(Self::Discovery),
            5 => Ok(Self::Writer),
            _ => Err(Error::Domain),
        }
    }
    pub(crate) fn index(self) -> usize {
        self as usize - 1
    }
}
pub const DOMAINS: [Domain; 5] = [
    Domain::Spending,
    Domain::Viewing,
    Domain::Delivery,
    Domain::Discovery,
    Domain::Writer,
];

pub(crate) struct Reader<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) pos: usize,
}
impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::Bounds)?;
        let b = self.bytes.get(self.pos..end).ok_or(Error::Bounds)?;
        self.pos = end;
        Ok(b)
    }
    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Bounds)
    }
    pub(crate) fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    pub(crate) fn blob(&mut self, cap: usize) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        if n > cap {
            return Err(Error::Bounds);
        }
        self.take(n)
    }
    pub(crate) fn end(&self) -> Result<()> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::Encoding)
        }
    }
    fn tag(&mut self, tag: &[u8]) -> Result<()> {
        if self.take(tag.len())? == tag {
            Ok(())
        } else {
            Err(Error::Encoding)
        }
    }
}
pub(crate) fn blob(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}
pub(crate) fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
pub(crate) fn parse_frame(bytes: &[u8]) -> Result<(&[u8], &[u8], &[u8])> {
    if !(HEADER + 16..=FRAME_CAP).contains(&bytes.len()) {
        return Err(Error::Bounds);
    }
    let mut r = Reader::new(bytes);
    r.tag(PREFIX)?;
    if u16::from_be_bytes(r.array()?) != 1120 {
        return Err(Error::Encoding);
    }
    let n = u32::from_be_bytes(r.array()?) as usize;
    if !(16..=PLAINTEXT_CAP + 16).contains(&n) || HEADER.checked_add(n) != Some(bytes.len()) {
        return Err(Error::Bounds);
    }
    Ok((&bytes[..HEADER], &bytes[22..HEADER], &bytes[HEADER..]))
}
pub(crate) fn encrypt(pk: &[u8], plaintext: &[u8], info: &[u8]) -> Result<Vec<u8>> {
    if plaintext.len() > PLAINTEXT_CAP {
        return Err(Error::Bounds);
    }
    let pk = Pk::from_bytes(pk).map_err(|_| Error::Key)?;
    let (enc, mut ctx) =
        hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, XWing>(&OpModeS::Base, &pk, info)
            .map_err(|_| Error::Crypto)?;
    let mut frame = PREFIX.to_vec();
    frame.extend_from_slice(&1120u16.to_be_bytes());
    frame.extend_from_slice(&((plaintext.len() + 16) as u32).to_be_bytes());
    frame.extend_from_slice(&enc.to_bytes());
    count(|m| m.seals += 1);
    let ciphertext = ctx.seal(plaintext, &frame).map_err(|_| Error::Crypto)?;
    frame.extend_from_slice(&ciphertext);
    Ok(frame)
}
pub(crate) fn decrypt(key: &Secret, frame: &[u8], info: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (aad, enc, ct) = parse_frame(frame)?;
    let sk = Sk::from_bytes(key.0.as_ref()).map_err(|_| Error::Key)?;
    let enc = <XWing as Kem>::EncappedKey::from_bytes(enc).map_err(|_| Error::Encoding)?;
    let mut ctx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        &sk,
        &enc,
        info,
    )
    .map_err(|_| Error::Crypto)?;
    count(|m| m.opens += 1);
    match ctx.open(ct, aad) {
        Ok(b) => {
            count(|m| m.opened += 1);
            Ok(Zeroizing::new(b))
        }
        Err(hpke::HpkeError::OpenError) => {
            count(|m| m.hpke_refused += 1);
            Err(Error::HpkeAuthentication)
        }
        Err(_) => Err(Error::Crypto),
    }
}
fn mac_state(key: &[u8], info: &[u8], frame: &[u8]) -> Result<Hmac<Sha256>> {
    if info.len() > 1024 || frame.len() > FRAME_CAP {
        return Err(Error::Bounds);
    }
    let mut h = <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| Error::Key)?;
    h.update(b"CEC-PNDR-S07-CAPSULE-MAC\x01");
    h.update(&(info.len() as u32).to_be_bytes());
    h.update(info);
    h.update(&(frame.len() as u32).to_be_bytes());
    h.update(frame);
    Ok(h)
}
pub(crate) fn tag(key: &Secret, info: &[u8], frame: &[u8]) -> Result<[u8; 32]> {
    count(|m| m.mac_tags += 1);
    Ok(mac_state(key.0.as_ref(), info, frame)?
        .finalize()
        .into_bytes()
        .into())
}
fn verify_tag(key: &Secret, info: &[u8], frame: &[u8], tag: &[u8]) -> Result<()> {
    count(|m| m.mac_checks += 1);
    mac_state(key.0.as_ref(), info, frame)?
        .verify_slice(tag)
        .map_err(|_| {
            count(|m| m.mac_refused += 1);
            Error::CapsuleAuthentication
        })
}

/// A backend credential is one software secret bundle, not two-factor secrecy.
pub struct SoftwareBackend {
    pub(crate) seed: Secret,
    pub(crate) mac: Secret,
    pub(crate) enrollment: Enrollment,
    pub(crate) route: Route,
}
impl SoftwareBackend {
    pub fn enroll(enrollment: Enrollment, route: Route) -> Result<Self> {
        let seed = Secret::random()?;
        let mac = Secret::random()?;
        seed.public()?;
        count(|m| m.root_keygen += 1);
        Ok(Self {
            seed,
            mac,
            enrollment,
            route,
        })
    }
    pub fn sealing_grant(&self) -> Result<SealingGrant> {
        Ok(SealingGrant {
            public: self.seed.public()?,
            mac: self.mac.copy(),
            enrollment: self.enrollment.clone(),
            route: self.route,
        })
    }
}
/// This includes MAC authority. It is owner-private, never a provider projection.
pub struct SealingGrant {
    pub(crate) public: Vec<u8>,
    pub(crate) mac: Secret,
    pub(crate) enrollment: Enrollment,
    pub(crate) route: Route,
}
impl SealingGrant {
    fn copy(&self) -> Self {
        Self {
            public: self.public.clone(),
            mac: self.mac.copy(),
            enrollment: self.enrollment.clone(),
            route: self.route,
        }
    }
}
mod sealed {
    pub trait Provider {}
}
pub struct AuthenticatedManifest {
    pub(crate) manifest: Manifest,
}
/// Login cannot implement authenticated encrypted unwrap by claiming success.
/// The sealed component interface has no raw-root export or caller-verified flag.
pub trait RecoveryKeyProvider: sealed::Provider {
    fn authenticated_unwrap(
        &self,
        expected: &Enrollment,
        archive: &Archive,
    ) -> Result<AuthenticatedManifest>;
}
impl sealed::Provider for SoftwareBackend {}
impl RecoveryKeyProvider for SoftwareBackend {
    fn authenticated_unwrap(
        &self,
        expected: &Enrollment,
        archive: &Archive,
    ) -> Result<AuthenticatedManifest> {
        if expected != &self.enrollment {
            return Err(Error::Context);
        }
        let info = expected.capsule_info(self.route);
        verify_tag(&self.mac, &info, &archive.capsule, &archive.mac)?;
        let plaintext = decrypt(&self.seed, &archive.capsule, &info)?;
        let mut manifest = Manifest::decode(&plaintext, expected, self.route)?;
        if self.route == Route::Recovery {
            manifest.sealing = Some(self.sealing_grant()?);
        }
        Ok(AuthenticatedManifest { manifest })
    }
}
pub struct LoginOnly;
impl sealed::Provider for LoginOnly {}
impl RecoveryKeyProvider for LoginOnly {
    fn authenticated_unwrap(&self, _: &Enrollment, _: &Archive) -> Result<AuthenticatedManifest> {
        Err(Error::UnsupportedRecovery)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Selection {
    pub generation: u64,
    pub identity: [u8; 32],
    pub private_head: [u8; 32],
    pub public_head: [u8; 32],
    pub writer_generation: u64,
    pub writer_session: [u8; 32],
    pub required_delivery: [u64; 2],
}
impl Selection {
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.identity);
        out.extend_from_slice(&self.private_head);
        out.extend_from_slice(&self.public_head);
        out.extend_from_slice(&self.writer_generation.to_be_bytes());
        out.extend_from_slice(&self.writer_session);
        out.push(2);
        for g in self.required_delivery {
            out.extend_from_slice(&g.to_be_bytes());
        }
    }
    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let generation = r.u64()?;
        let identity = r.array()?;
        let private_head = r.array()?;
        let public_head = r.array()?;
        let writer_generation = r.u64()?;
        let writer_session = r.array()?;
        if r.byte()? != 2 {
            return Err(Error::Completeness);
        }
        let required_delivery = [r.u64()?, r.u64()?];
        if generation == 0
            || writer_generation == 0
            || required_delivery[0] == 0
            || required_delivery[0] >= required_delivery[1]
        {
            return Err(Error::Encoding);
        }
        Ok(Self {
            generation,
            identity,
            private_head,
            public_head,
            writer_generation,
            writer_session,
            required_delivery,
        })
    }
}
#[derive(Clone)]
pub(crate) struct Descriptor {
    pub(crate) domain: Domain,
    pub(crate) generation: u64,
    pub(crate) id: [u8; 32],
    pub(crate) length: u32,
    pub(crate) hash: [u8; 32],
}
impl Descriptor {
    pub(crate) fn info(&self, e: &Enrollment) -> Zeroizing<Vec<u8>> {
        e.info(1, 0, self.domain as u8, self.generation, &self.id)
    }
    pub(crate) fn encode(&self, b: &mut Vec<u8>) {
        b.push(self.domain as u8);
        b.extend_from_slice(&self.generation.to_be_bytes());
        b.extend_from_slice(&self.id);
        b.extend_from_slice(&self.length.to_be_bytes());
        b.extend_from_slice(&self.hash);
    }
    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let d = Self {
            domain: Domain::parse(r.byte()?)?,
            generation: r.u64()?,
            id: r.array()?,
            length: u32::from_be_bytes(r.array()?),
            hash: r.array()?,
        };
        if d.generation == 0 || !(HEADER + 16..=FRAME_CAP).contains(&(d.length as usize)) {
            return Err(Error::Bounds);
        }
        Ok(d)
    }
}
pub(crate) struct Entry {
    pub(crate) descriptor: Descriptor,
    pub(crate) seed: Secret,
}
pub(crate) struct Manifest {
    pub(crate) selection: Selection,
    pub(crate) state_hash: [u8; 32],
    pub(crate) entries: Vec<Entry>,
    pub(crate) sealing: Option<SealingGrant>,
}
impl Manifest {
    pub(crate) fn encode(&self, route: Route) -> Result<Zeroizing<Vec<u8>>> {
        if self.entries.len() != 5 {
            return Err(Error::Completeness);
        }
        let mut b = Zeroizing::new(b"PNDRS07M\x01".to_vec());
        self.selection.encode(&mut b);
        b.extend_from_slice(&self.state_hash);
        b.push(5);
        for (d, e) in DOMAINS.iter().zip(&self.entries) {
            if *d != e.descriptor.domain {
                return Err(Error::Domain);
            }
            e.descriptor.encode(&mut b);
            b.extend_from_slice(e.seed.0.as_ref());
        }
        if route == Route::Local {
            let s = self.sealing.as_ref().ok_or(Error::Completeness)?;
            if s.route != Route::Recovery || s.public.len() != 1216 {
                return Err(Error::Context);
            }
            b.push(1);
            b.extend_from_slice(&s.public);
            b.extend_from_slice(s.mac.0.as_ref());
        } else {
            b.push(0);
        }
        if b.len() > PLAINTEXT_CAP {
            return Err(Error::Bounds);
        }
        Ok(b)
    }
    pub(crate) fn decode(b: &[u8], e: &Enrollment, route: Route) -> Result<Self> {
        if b.len() > PLAINTEXT_CAP {
            return Err(Error::Bounds);
        }
        let mut r = Reader::new(b);
        r.tag(b"PNDRS07M\x01")?;
        let selection = Selection::decode(&mut r)?;
        let state_hash = r.array()?;
        if r.byte()? != 5 {
            return Err(Error::Completeness);
        }
        let mut entries = Vec::with_capacity(5);
        for domain in DOMAINS {
            let descriptor = Descriptor::decode(&mut r)?;
            if descriptor.domain != domain {
                return Err(Error::Domain);
            }
            entries.push(Entry {
                descriptor,
                seed: Secret(Zeroizing::new(r.array()?)),
            });
        }
        let sealing = match (route, r.byte()?) {
            (Route::Local, 1) => {
                let public = r.take(1216)?.to_vec();
                Pk::from_bytes(&public).map_err(|_| Error::Key)?;
                Some(SealingGrant {
                    public,
                    mac: Secret(Zeroizing::new(r.array()?)),
                    enrollment: e.clone(),
                    route: Route::Recovery,
                })
            }
            (Route::Recovery, 0) => None,
            _ => return Err(Error::Context),
        };
        r.end()?;
        Ok(Self {
            selection,
            state_hash,
            entries,
            sealing,
        })
    }
}

/// Structural fields and opaque ciphertext only. The count is not completeness.
#[derive(Clone)]
pub struct Archive {
    pub(crate) capsule: Vec<u8>,
    pub(crate) mac: [u8; 32],
    pub(crate) records: Vec<(Domain, Vec<u8>)>,
}
impl Archive {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.records.len() > 5 {
            return Err(Error::Bounds);
        }
        parse_frame(&self.capsule)?;
        let mut b = b"PNDRS07A\x01".to_vec();
        blob(&mut b, &self.capsule);
        b.extend_from_slice(&self.mac);
        b.push(self.records.len() as u8);
        let mut last = 0;
        for (d, f) in &self.records {
            if *d as u8 <= last {
                return Err(Error::Domain);
            }
            last = *d as u8;
            parse_frame(f)?;
            b.push(*d as u8);
            blob(&mut b, f);
        }
        if b.len() > ARCHIVE_CAP {
            return Err(Error::Bounds);
        }
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() > ARCHIVE_CAP {
            return Err(Error::Bounds);
        }
        let mut r = Reader::new(b);
        r.tag(b"PNDRS07A\x01")?;
        let capsule = r.blob(FRAME_CAP)?;
        parse_frame(capsule)?;
        let mac = r.array()?;
        let n = r.byte()? as usize;
        if n > 5 {
            return Err(Error::Bounds);
        }
        // All borrowed lengths and order are validated before ciphertext allocation.
        let mut spans = [(Domain::Spending, &[][..]); 5];
        let mut last = 0;
        for span in spans.iter_mut().take(n) {
            let d = Domain::parse(r.byte()?)?;
            if d as u8 <= last {
                return Err(Error::Domain);
            }
            last = d as u8;
            let f = r.blob(FRAME_CAP)?;
            parse_frame(f)?;
            *span = (d, f);
        }
        r.end()?;
        Ok(Self {
            capsule: capsule.to_vec(),
            mac,
            records: spans[..n].iter().map(|(d, f)| (*d, f.to_vec())).collect(),
        })
    }
    pub fn sizes(&self) -> Result<(Vec<usize>, usize, usize)> {
        Ok((
            self.records.iter().map(|(_, b)| b.len()).collect(),
            self.capsule.len(),
            self.encode()?.len(),
        ))
    }
    pub fn write_new(&self, path: &Path) -> Result<()> {
        private_parents(path)?;
        let b = self.encode()?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| Error::Storage)?;
        file.write_all(&b).map_err(|_| Error::Storage)
    }
    pub fn read(path: &Path) -> Result<Self> {
        private_parents(path)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| Error::Storage)?;
        let m = file.metadata().map_err(|_| Error::Storage)?;
        if !m.is_file()
            || m.uid() != unsafe { libc::geteuid() }
            || m.permissions().mode() & 0o777 != 0o600
            || m.len() > ARCHIVE_CAP as u64
        {
            return Err(Error::Storage);
        }
        let mut b = Vec::with_capacity(m.len() as usize);
        file.take((ARCHIVE_CAP + 1) as u64)
            .read_to_end(&mut b)
            .map_err(|_| Error::Storage)?;
        Self::decode(&b)
    }
}
fn private_parents(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(Error::Storage);
    }
    let parent = path.parent().ok_or(Error::Storage)?;
    for p in parent.ancestors() {
        let m = p.symlink_metadata().map_err(|_| Error::Storage)?;
        if m.file_type().is_symlink() || !m.is_dir() {
            return Err(Error::Storage);
        }
    }
    let m = parent.metadata().map_err(|_| Error::Storage)?;
    if m.uid() != unsafe { libc::geteuid() } || m.permissions().mode() & 0o777 != 0o700 {
        return Err(Error::Storage);
    }
    Ok(())
}

pub(crate) fn record_plain(d: &Descriptor, payload: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if payload.len() > PLAINTEXT_CAP - 54 {
        return Err(Error::Bounds);
    }
    let mut b = Zeroizing::new(b"PNDRS07D\x01".to_vec());
    b.push(d.domain as u8);
    b.extend_from_slice(&d.generation.to_be_bytes());
    b.extend_from_slice(&d.id);
    blob(&mut b, payload);
    if b.len() > PLAINTEXT_CAP {
        return Err(Error::Bounds);
    }
    Ok(b)
}
fn record_open(e: &Enrollment, entry: &Entry, frame: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let d = &entry.descriptor;
    if frame.len() != d.length as usize || digest(frame) != d.hash {
        return Err(Error::Completeness);
    }
    let b = decrypt(&entry.seed, frame, &d.info(e))?;
    let mut r = Reader::new(&b);
    r.tag(b"PNDRS07D\x01")?;
    if r.byte()? != d.domain as u8 || r.u64()? != d.generation || r.array::<32>()? != d.id {
        return Err(Error::Context);
    }
    let payload = r.blob(PLAINTEXT_CAP)?;
    r.end()?;
    Ok(Zeroizing::new(payload.to_vec()))
}

pub(crate) fn delivery_payload(
    e: &Enrollment,
    keys: &[(u64, super::DeliveryKey)],
) -> Result<Zeroizing<Vec<u8>>> {
    if keys.len() != 2 {
        return Err(Error::Completeness);
    }
    let mut b = Zeroizing::new(vec![2]);
    let mut last = 0;
    for (g, k) in keys {
        if *g <= last {
            return Err(Error::Completeness);
        }
        last = *g;
        b.extend_from_slice(&g.to_be_bytes());
        b.extend_from_slice(k.seed.as_ref());
        b.extend_from_slice(&e.delivery_context(*g)?.info());
    }
    Ok(b)
}
fn delivery_keys(e: &Enrollment, b: &[u8]) -> Result<Vec<(u64, super::DeliveryKey)>> {
    let mut r = Reader::new(b);
    if r.byte()? != 2 {
        return Err(Error::Completeness);
    }
    let mut keys = Vec::with_capacity(2);
    let mut last = 0;
    for _ in 0..2 {
        let g = r.u64()?;
        if g <= last {
            return Err(Error::Completeness);
        }
        last = g;
        let seed = Secret(Zeroizing::new(r.array()?));
        if r.take(super::INFO_LEN)? != e.delivery_context(g)?.info().as_slice() {
            return Err(Error::Context);
        }
        let public = seed.public()?;
        keys.push((
            g,
            super::DeliveryKey {
                seed: Zeroizing::new(*seed.0),
                public,
            },
        ));
    }
    r.end()?;
    Ok(keys)
}
pub fn encode_writer(
    credential: &[u8; 32],
    selection: &Selection,
    protected_state: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if protected_state.is_empty() || protected_state.len() > 4096 {
        return Err(Error::Completeness);
    }
    let mut b = Zeroizing::new(b"PNDRS07W\x01".to_vec());
    b.extend_from_slice(credential);
    selection.encode(&mut b);
    blob(&mut b, protected_state);
    Ok(b)
}
pub(crate) fn writer_parts(b: &[u8]) -> Result<(Selection, &[u8])> {
    let mut r = Reader::new(b);
    r.tag(b"PNDRS07W\x01")?;
    r.take(32)?;
    let s = Selection::decode(&mut r)?;
    let state = r.blob(4096)?;
    if state.is_empty() {
        return Err(Error::Completeness);
    }
    r.end()?;
    Ok((s, state))
}
fn spending(b: &[u8]) -> Result<SpendingKey> {
    let b = Zeroizing::new(<[u8; 32]>::try_from(b).map_err(|_| Error::Key)?);
    Option::<SpendingKey>::from(SpendingKey::from_bytes(*b)).ok_or(Error::Key)
}
fn viewing(b: &[u8]) -> Result<FullViewingKey> {
    let b = Zeroizing::new(<[u8; 96]>::try_from(b).map_err(|_| Error::Key)?);
    FullViewingKey::from_bytes(&b).ok_or(Error::Key)
}

/// Owns exactly one independent domain seed and its trusted context/descriptor.
pub struct DomainGrant {
    pub(crate) enrollment: Enrollment,
    pub(crate) entry: Entry,
    pub(crate) frame: Vec<u8>,
}
impl DomainGrant {
    pub fn domain(&self) -> Domain {
        self.entry.descriptor.domain
    }
    pub(crate) fn payload(&self) -> Result<Zeroizing<Vec<u8>>> {
        record_open(&self.enrollment, &self.entry, &self.frame)
    }
    fn require(&self, d: Domain) -> Result<()> {
        if self.domain() == d {
            Ok(())
        } else {
            Err(Error::Permission)
        }
    }
    pub fn spending_material(&self) -> Result<SpendingKey> {
        self.require(Domain::Spending)?;
        spending(&self.payload()?)
    }
    pub fn viewing_material(&self) -> Result<FullViewingKey> {
        self.require(Domain::Viewing)?;
        viewing(&self.payload()?)
    }
    pub fn open_delivery(&self, generation: u64, frame: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.require(Domain::Delivery)?;
        let payload = self.payload()?;
        let keys = delivery_keys(&self.enrollment, &payload)?;
        let (_, key) = keys
            .iter()
            .find(|(g, _)| *g == generation)
            .ok_or(Error::Completeness)?;
        super::open(key, frame, &self.enrollment.delivery_context(generation)?).map_err(|e| match e
        {
            super::Reject::Authentication => Error::HpkeAuthentication,
            _ => Error::Crypto,
        })
    }
    pub fn discovery_record(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.require(Domain::Discovery)?;
        self.payload()
    }
    pub fn writer_record(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.require(Domain::Writer)?;
        self.payload()
    }
    pub fn request_root_administration(&self) -> Result<()> {
        Err(Error::Permission)
    }
    pub fn request_retirement(&self) -> Result<()> {
        Err(Error::Permission)
    }
    pub fn request_live_writer(&self) -> Result<()> {
        Err(Error::Guarded)
    }
    pub fn request_selection_reset(&self) -> Result<()> {
        Err(Error::Permission)
    }
}

/// Construction is private except enrollment and authenticated complete unlock.
pub struct Owner {
    pub(crate) enrollment: Enrollment,
    pub(crate) manifest: Manifest,
    pub(crate) records: Vec<(Domain, Vec<u8>)>,
}
impl Owner {
    pub fn enroll(
        enrollment: Enrollment,
        selection: Selection,
        payloads: [Zeroizing<Vec<u8>>; 5],
        recovery: &SealingGrant,
    ) -> Result<Self> {
        if recovery.enrollment != enrollment || recovery.route != Route::Recovery {
            return Err(Error::Context);
        }
        let (writer_selection, state) = writer_parts(&payloads[4])?;
        if writer_selection != selection {
            return Err(Error::Context);
        }
        let state_hash = digest(state);
        let mut entries = Vec::with_capacity(5);
        let mut records = Vec::with_capacity(5);
        for (domain, payload) in DOMAINS.into_iter().zip(payloads) {
            let seed = Secret::random()?;
            count(|m| m.domain_keygen += 1);
            let mut id = [0; 32];
            getrandom::fill(&mut id).map_err(|_| Error::Random)?;
            let mut d = Descriptor {
                domain,
                generation: selection.generation,
                id,
                length: 0,
                hash: [0; 32],
            };
            let frame = encrypt(
                &seed.public()?,
                &record_plain(&d, &payload)?,
                &d.info(&enrollment),
            )?;
            d.length = frame.len() as u32;
            d.hash = digest(&frame);
            entries.push(Entry {
                descriptor: d,
                seed,
            });
            records.push((domain, frame));
        }
        let owner = Self {
            enrollment,
            manifest: Manifest {
                selection,
                state_hash,
                entries,
                sealing: Some(recovery.copy()),
            },
            records,
        };
        owner.validate()?;
        Ok(owner)
    }
    pub fn unlock(
        provider: &SoftwareBackend,
        expected: &Enrollment,
        archive: &Archive,
    ) -> Result<Self> {
        if provider.route != Route::Local {
            return Err(Error::Permission);
        }
        Self::complete(
            expected,
            archive,
            provider.authenticated_unwrap(expected, archive)?,
        )
    }
    fn complete(
        expected: &Enrollment,
        archive: &Archive,
        unwrapped: AuthenticatedManifest,
    ) -> Result<Self> {
        let owner = Self {
            enrollment: expected.clone(),
            manifest: unwrapped.manifest,
            records: archive.records.clone(),
        };
        owner.validate()?;
        Ok(owner)
    }
    fn validate(&self) -> Result<()> {
        if self.records.len() != 5 || self.manifest.entries.len() != 5 {
            return Err(Error::Completeness);
        }
        let mut contents = Vec::with_capacity(5);
        for ((domain, frame), entry) in self.records.iter().zip(&self.manifest.entries) {
            if *domain != entry.descriptor.domain || *domain != DOMAINS[contents.len()] {
                return Err(Error::Domain);
            }
            contents.push(record_open(&self.enrollment, entry, frame)?);
        }
        let sk = spending(&contents[0])?;
        let fvk = viewing(&contents[1])?;
        let expected = Zeroizing::new(FullViewingKey::from(&sk).to_bytes());
        let actual = Zeroizing::new(fvk.to_bytes());
        if *expected != *actual {
            return Err(Error::Key);
        }
        let keys = delivery_keys(&self.enrollment, &contents[2])?;
        if keys.iter().map(|(g, _)| *g).collect::<Vec<_>>()
            != self.manifest.selection.required_delivery
        {
            return Err(Error::Completeness);
        }
        // Discovery payload is exactly opaque namespace/bootstrap plus read secret.
        if contents[3].len() != 96 {
            return Err(Error::Completeness);
        }
        let (selection, state) = writer_parts(&contents[4])?;
        if selection != self.manifest.selection || digest(state) != self.manifest.state_hash {
            return Err(Error::Context);
        }
        Ok(())
    }
    pub fn grant(&self, domain: Domain) -> DomainGrant {
        let e = &self.manifest.entries[domain.index()];
        DomainGrant {
            enrollment: self.enrollment.clone(),
            entry: Entry {
                descriptor: e.descriptor.clone(),
                seed: e.seed.copy(),
            },
            frame: self.records[domain.index()].1.clone(),
        }
    }
    pub fn archive(&self, sealing: &SealingGrant) -> Result<Archive> {
        if sealing.enrollment != self.enrollment {
            return Err(Error::Context);
        }
        self.validate()?;
        let info = self.enrollment.capsule_info(sealing.route);
        let plaintext = self.manifest.encode(sealing.route)?;
        let capsule = encrypt(&sealing.public, &plaintext, &info)?;
        let mac = tag(&sealing.mac, &info, &capsule)?;
        let archive = Archive {
            capsule,
            mac,
            records: self.records.clone(),
        };
        archive.encode()?;
        Ok(archive)
    }
}

/// Independently retained observation; never reconstructed from the tested archive.
pub struct KnownFloor {
    pub selection: Selection,
}
pub struct GuardedRecovered {
    pub(crate) owner: Owner,
}
impl GuardedRecovered {
    pub fn grant(&self, domain: Domain) -> DomainGrant {
        self.owner.grant(domain)
    }
    pub fn selection(&self) -> &Selection {
        &self.owner.manifest.selection
    }
    pub fn latest_history_verified(&self) -> bool {
        false
    }
    pub fn request_live_spending(&self) -> Result<()> {
        Err(Error::Guarded)
    }
    pub fn observe_writer(&self, generation: u64, session: &[u8; 32]) -> Result<()> {
        let s = self.selection();
        if generation != s.writer_generation || session != &s.writer_session {
            Err(Error::StaleWriter)
        } else {
            Err(Error::Guarded)
        }
    }
    pub fn rewrap(&self, sealing: &SealingGrant) -> Result<Archive> {
        if sealing.route != Route::Recovery {
            return Err(Error::Permission);
        }
        self.owner.archive(sealing)
    }
}
pub fn recover(
    provider: &impl RecoveryKeyProvider,
    expected: &Enrollment,
    archive: &Archive,
    floor: Option<&KnownFloor>,
) -> Result<GuardedRecovered> {
    let owner = Owner::complete(
        expected,
        archive,
        provider.authenticated_unwrap(expected, archive)?,
    )?;
    if let Some(f) = floor {
        let s = &owner.manifest.selection;
        let k = &f.selection;
        if s.generation < k.generation {
            return Err(Error::Rollback);
        }
        if s.generation == k.generation
            && (s.identity != k.identity
                || s.private_head != k.private_head
                || s.public_head != k.public_head)
        {
            return Err(Error::Fork);
        }
        if s.writer_generation < k.writer_generation
            || (s.writer_generation == k.writer_generation && s.writer_session != k.writer_session)
        {
            return Err(Error::StaleWriter);
        }
    }
    Ok(GuardedRecovered { owner })
}

#[path = "recovery_contents.rs"]
pub mod recovery_contents;
