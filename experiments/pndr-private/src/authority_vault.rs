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
/// Explicit S18 lab control profile; the legacy packet API remains capped at 32KiB.
pub const S18_CONTROL_PLAIN_CAP: usize = 51200;
/// 17-byte header plus eight chunks, each with 1239 bytes of framing/authentication.
pub const S18_CONTROL_OBJECT_CAP: usize = 61129;
const S28_CONTROL_INFO: &[u8] = b"CEC-PNDR-S28-LOCAL-OWNER-CONTROL-v1\0plain=1048576;chunk=7000";
const S18_CONTROL_INFO: &[u8] = b"CEC-PNDR-S18-LAB-OWNER-CONTROL-v1\0plain=51200;chunk=7000";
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
            &cec_crypto::PaymentContext {
                network_id: self.network,
                config_hash: self.config,
                profile_id: self.profile,
                fee: 0,
            },
            self.genesis,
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
    parse_frame_bounded(bytes, PLAINTEXT_CAP)
}
// Only the explicit J6 piece entry points select the larger plaintext limit.
// The encrypted-frame ceiling, header/AAD and primitive remain unchanged.
const JOINT_V6_PIECE_PLAIN_CAP: usize = 15_226;
fn parse_frame_bounded(bytes: &[u8], plaintext_cap: usize) -> Result<(&[u8], &[u8], &[u8])> {
    if !(HEADER + 16..=FRAME_CAP).contains(&bytes.len()) {
        return Err(Error::Bounds);
    }
    let mut r = Reader::new(bytes);
    r.tag(PREFIX)?;
    if u16::from_be_bytes(r.array()?) != 1120 {
        return Err(Error::Encoding);
    }
    let n = u32::from_be_bytes(r.array()?) as usize;
    if !(16..=plaintext_cap + 16).contains(&n) || HEADER.checked_add(n) != Some(bytes.len()) {
        return Err(Error::Bounds);
    }
    Ok((&bytes[..HEADER], &bytes[22..HEADER], &bytes[HEADER..]))
}
pub(crate) fn encrypt(pk: &[u8], plaintext: &[u8], info: &[u8]) -> Result<Vec<u8>> {
    if plaintext.len() > PLAINTEXT_CAP {
        return Err(Error::Bounds);
    }
    encrypt_checked(pk, plaintext, info)
}
fn encrypt_checked(pk: &[u8], plaintext: &[u8], info: &[u8]) -> Result<Vec<u8>> {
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
    decrypt_checked(key, aad, enc, ct, info)
}
fn decrypt_checked(
    key: &Secret,
    aad: &[u8],
    enc: &[u8],
    ct: &[u8],
    info: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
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
// These are not a general caller-selected capacity API: only the exact J6
// piece purpose is admitted. Root capsules keep the legacy helpers and bounds.
fn joint_v6_piece_info(info: &[u8]) -> Result<()> {
    let prefix = b"CEC-PNDR-S12H-JOINT\x02";
    let purpose = prefix.len() + 160;
    if info.len() != purpose + 3 + 32 + 8
        || !info.starts_with(prefix)
        || info.get(purpose..purpose + 3) != Some([6, 6, 1].as_slice())
    {
        return Err(Error::Domain);
    }
    Ok(())
}
pub(crate) fn encrypt_joint_v6_piece(pk: &[u8], plaintext: &[u8], info: &[u8]) -> Result<Vec<u8>> {
    joint_v6_piece_info(info)?;
    if plaintext.len() > JOINT_V6_PIECE_PLAIN_CAP {
        return Err(Error::Bounds);
    }
    let frame = encrypt_checked(pk, plaintext, info)?;
    parse_frame_bounded(&frame, JOINT_V6_PIECE_PLAIN_CAP)?;
    Ok(frame)
}
pub(crate) fn decrypt_joint_v6_piece(
    key: &Secret,
    frame: &[u8],
    info: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    joint_v6_piece_info(info)?;
    let (aad, enc, ct) = parse_frame_bounded(frame, JOINT_V6_PIECE_PLAIN_CAP)?;
    decrypt_checked(key, aad, enc, ct, info)
}
// S28LocalV1 keeps the exact J6 piece framing and primitive, with its own
// authenticated purpose. No caller-selected arbitrary plaintext cap is exposed.
fn s28_local_piece_info(info: &[u8]) -> Result<()> {
    let prefix = b"CEC-PNDR-S28-LOCAL-JOINT-v1\0";
    let purpose = prefix.len() + 160;
    if info.len() != purpose + 3 + 32 + 8
        || !info.starts_with(prefix)
        || info.get(purpose..purpose + 3) != Some([40, 1, 1].as_slice())
    {
        return Err(Error::Domain);
    }
    Ok(())
}
pub(crate) fn encrypt_s28_local_piece(pk: &[u8], plaintext: &[u8], info: &[u8]) -> Result<Vec<u8>> {
    s28_local_piece_info(info)?;
    if plaintext.len() > JOINT_V6_PIECE_PLAIN_CAP {
        return Err(Error::Bounds);
    }
    let frame = encrypt_checked(pk, plaintext, info)?;
    parse_frame_bounded(&frame, JOINT_V6_PIECE_PLAIN_CAP)?;
    Ok(frame)
}
pub(crate) fn decrypt_s28_local_piece(
    key: &Secret,
    frame: &[u8],
    info: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    s28_local_piece_info(info)?;
    let (aad, enc, ct) = parse_frame_bounded(frame, JOINT_V6_PIECE_PLAIN_CAP)?;
    decrypt_checked(key, aad, enc, ct, info)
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
    /// Original recovery enrollment public key only. This does not export the
    /// root seed, MAC authority, a native key or a decryption grant.
    pub fn recovery_public_key(&self) -> Result<Vec<u8>> {
        if self.route != Route::Recovery {
            return Err(Error::Permission);
        }
        self.seed.public()
    }
    /// Original software recovery credential in an opaque owner-only file.
    /// OS ownership protects this root secret; this is not encryption at rest.
    pub fn write_owner_private_new(&self, path: &Path) -> Result<()> {
        private_parents(path)?;
        let mut raw = Zeroizing::new(b"PNDRS12K\x02".to_vec());
        self.enrollment.encode(&mut raw);
        raw.push(self.route as u8);
        raw.extend_from_slice(self.seed.0.as_ref());
        raw.extend_from_slice(self.mac.0.as_ref());
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| Error::Storage)?;
        file.write_all(&raw)
            .and_then(|_| file.sync_all())
            .map_err(|_| Error::Storage)?;
        std::fs::File::open(path.parent().ok_or(Error::Storage)?)
            .and_then(|f| f.sync_all())
            .map_err(|_| Error::Storage)
    }
    pub fn read_owner_private(path: &Path, expected: &Enrollment, route: Route) -> Result<Self> {
        private_parents(path)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| Error::Storage)?;
        let m = file.metadata().map_err(|_| Error::Storage)?;
        if !m.is_file()
            || m.uid() != unsafe { libc::geteuid() }
            || m.mode() & 0o7777 != 0o600
            || m.nlink() != 1
            || m.len() != 234
        {
            return Err(Error::Storage);
        }
        let mut raw = Zeroizing::new(Vec::new());
        file.take(235)
            .read_to_end(&mut raw)
            .map_err(|_| Error::Storage)?;
        let mut r = Reader::new(&raw);
        r.tag(b"PNDRS12K\x02")?;
        let enrollment = Enrollment::decode(&mut r)?;
        if enrollment != *expected || r.byte()? != route as u8 {
            return Err(Error::Context);
        }
        let seed = Secret(Zeroizing::new(r.array()?));
        let mac = Secret(Zeroizing::new(r.array()?));
        r.end()?;
        seed.public()?;
        Ok(Self {
            seed,
            mac,
            enrollment,
            route,
        })
    }
    /// Owner-authenticated additive data. It is not provider/native authority.
    pub fn seal_owner_data(
        &self,
        purpose: OwnerDataPurpose,
        ordinal: u8,
        plain: &[u8],
    ) -> Result<Vec<u8>> {
        let cap = purpose.cap(ordinal)?;
        if plain.is_empty() || plain.len() > cap {
            return Err(Error::Bounds);
        }
        let info = owner_data_info(&self.enrollment, self.route, purpose, ordinal);
        let frame = encrypt(&self.seed.public()?, plain, &info)?;
        let mac = tag(&self.mac, &info, &frame)?;
        let mut raw = b"PNDRS12V\x01".to_vec();
        raw.extend([self.route as u8, purpose as u8, ordinal]);
        blob(&mut raw, &frame);
        raw.extend(mac);
        if purpose == OwnerDataPurpose::Coordinator && raw.len() > 4096 {
            return Err(Error::Bounds);
        }
        Ok(raw)
    }
    pub fn open_owner_data(
        &self,
        purpose: OwnerDataPurpose,
        ordinal: u8,
        raw: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let cap = purpose.cap(ordinal)?;
        if raw.len() > cap + 1206 {
            return Err(Error::Bounds);
        }
        let mut r = Reader::new(raw);
        r.tag(b"PNDRS12V\x01")?;
        if r.byte()? != self.route as u8 || r.byte()? != purpose as u8 || r.byte()? != ordinal {
            return Err(Error::Domain);
        }
        let frame = r.blob(FRAME_CAP)?;
        let mac = r.array::<32>()?;
        r.end()?;
        let info = owner_data_info(&self.enrollment, self.route, purpose, ordinal);
        verify_tag(&self.mac, &info, frame, &mac)?;
        let plain = decrypt(&self.seed, frame, &info)?;
        if plain.is_empty() || plain.len() > cap {
            return Err(Error::Bounds);
        }
        Ok(plain)
    }
    /// Additive large control profile. The complete object stays within Y's
    /// existing64KiB object cap; service funding/reserves must admit its actual
    /// bytes separately. The v1 4KiB control decoder never accepts this packet.
    pub fn seal_owner_coordinator_packet(&self, ordinal: u8, plain: &[u8]) -> Result<Vec<u8>> {
        self.seal_owner_coordinator_packet_profile(ordinal, plain, false)
    }
    /// Explicit finite S18 lab profile. Selection alone grants no provider authority.
    pub fn seal_owner_coordinator_packet_s18(&self, ordinal: u8, plain: &[u8]) -> Result<Vec<u8>> {
        self.seal_owner_coordinator_packet_profile(ordinal, plain, true)
    }
    fn seal_owner_coordinator_packet_profile(
        &self,
        ordinal: u8,
        plain: &[u8],
        s18: bool,
    ) -> Result<Vec<u8>> {
        let cap = if s18 { S18_CONTROL_PLAIN_CAP } else { 32768 };
        if ordinal >= 6 || plain.is_empty() || plain.len() > cap {
            return Err(Error::Bounds);
        }
        let count = plain.len().div_ceil(7000);
        let whole = digest(plain);
        let mut out = if s18 {
            b"PNDRS12V\x03"
        } else {
            b"PNDRS12V\x02"
        }
        .to_vec();
        out.extend([self.route as u8, 4, ordinal]);
        out.extend((plain.len() as u32).to_be_bytes());
        out.push(count as u8);
        for (index, bytes) in plain.chunks(7000).enumerate() {
            let mut info = owner_data_info(
                &self.enrollment,
                self.route,
                OwnerDataPurpose::CoordinatorPacket,
                ordinal,
            );
            if s18 {
                info.extend_from_slice(S18_CONTROL_INFO);
            }
            info.extend((plain.len() as u32).to_be_bytes());
            info.extend([count as u8, index as u8]);
            let mut p = Zeroizing::new(
                if s18 {
                    b"PNDRS12C\x03"
                } else {
                    b"PNDRS12C\x02"
                }
                .to_vec(),
            );
            p.extend(whole);
            blob(&mut p, bytes);
            let frame = encrypt(&self.seed.public()?, &p, &info)?;
            let mac = tag(&self.mac, &info, &frame)?;
            blob(&mut out, &frame);
            out.extend(mac);
        }
        let object_cap = if s18 { S18_CONTROL_OBJECT_CAP } else { 65536 };
        if out.len() > object_cap {
            return Err(Error::Bounds);
        }
        Ok(out)
    }
    pub fn open_owner_coordinator_packet(
        &self,
        ordinal: u8,
        raw: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.open_owner_coordinator_packet_profile(ordinal, raw, false)
    }
    pub fn open_owner_coordinator_packet_s18(
        &self,
        ordinal: u8,
        raw: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.open_owner_coordinator_packet_profile(ordinal, raw, true)
    }
    fn open_owner_coordinator_packet_profile(
        &self,
        ordinal: u8,
        raw: &[u8],
        s18: bool,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let cap = if s18 { S18_CONTROL_PLAIN_CAP } else { 32768 };
        let object_cap = if s18 { S18_CONTROL_OBJECT_CAP } else { 65536 };
        if ordinal >= 6 || raw.len() > object_cap {
            return Err(Error::Bounds);
        }
        let mut r = Reader::new(raw);
        r.tag(if s18 {
            b"PNDRS12V\x03"
        } else {
            b"PNDRS12V\x02"
        })?;
        if r.byte()? != self.route as u8 || r.byte()? != 4 || r.byte()? != ordinal {
            return Err(Error::Domain);
        }
        let total = u32::from_be_bytes(r.array()?) as usize;
        let count = r.byte()? as usize;
        if total == 0 || total > cap || count != total.div_ceil(7000) {
            return Err(Error::Bounds);
        }
        let mut out = Zeroizing::new(Vec::with_capacity(total));
        let mut whole = None;
        for index in 0..count {
            let frame = r.blob(FRAME_CAP)?;
            let mac = r.array::<32>()?;
            let mut info = owner_data_info(
                &self.enrollment,
                self.route,
                OwnerDataPurpose::CoordinatorPacket,
                ordinal,
            );
            if s18 {
                info.extend_from_slice(S18_CONTROL_INFO);
            }
            info.extend((total as u32).to_be_bytes());
            info.extend([count as u8, index as u8]);
            verify_tag(&self.mac, &info, frame, &mac)?;
            let p = decrypt(&self.seed, frame, &info)?;
            let mut chunk = Reader::new(&p);
            chunk.tag(if s18 {
                b"PNDRS12C\x03"
            } else {
                b"PNDRS12C\x02"
            })?;
            let hash = chunk.array::<32>()?;
            if whole.is_some_and(|prior| prior != hash) {
                return Err(Error::Completeness);
            }
            whole = Some(hash);
            let bytes = chunk.blob(7000)?;
            let expected = if index + 1 == count {
                total - index * 7000
            } else {
                7000
            };
            if bytes.len() != expected {
                return Err(Error::Completeness);
            }
            chunk.end()?;
            out.extend_from_slice(bytes);
        }
        r.end()?;
        if out.len() != total || Some(digest(&out)) != whole {
            return Err(Error::Completeness);
        }
        Ok(out)
    }
    /// Explicit finite S28LocalV1 control codec. Provider grants are independently checked.
    pub fn seal_owner_coordinator_packet_s28_local_v1(
        &self,
        ordinal: u8,
        plain: &[u8],
    ) -> Result<Vec<u8>> {
        let cap = crate::s28_capacity::S28Local::CONTROL_PLAINTEXT_BYTES;
        if ordinal >= 6 || plain.is_empty() || plain.len() > cap {
            return Err(Error::Bounds);
        }
        let count = plain.len().div_ceil(7000);
        let sealed = count
            .checked_mul(1239)
            .and_then(|n| n.checked_add(plain.len()))
            .and_then(|n| n.checked_add(17))
            .ok_or(Error::Bounds)?;
        if count > u8::MAX as usize || sealed > crate::s28_capacity::S28Local::CONTROL_SEALED_BYTES
        {
            return Err(Error::Bounds);
        }
        let whole = digest(plain);
        let mut out = b"PNDRS12V\x28".to_vec();
        out.extend([self.route as u8, 4, ordinal]);
        out.extend((plain.len() as u32).to_be_bytes());
        out.push(count as u8);
        for (index, bytes) in plain.chunks(7000).enumerate() {
            let mut info = owner_data_info(
                &self.enrollment,
                self.route,
                OwnerDataPurpose::CoordinatorPacket,
                ordinal,
            );
            info.extend_from_slice(S28_CONTROL_INFO);
            info.extend((plain.len() as u32).to_be_bytes());
            info.extend([count as u8, index as u8]);
            let mut p = Zeroizing::new(b"PNDRS12C\x28".to_vec());
            p.extend(whole);
            blob(&mut p, bytes);
            let frame = encrypt(&self.seed.public()?, &p, &info)?;
            let mac = tag(&self.mac, &info, &frame)?;
            blob(&mut out, &frame);
            out.extend(mac);
        }
        let object_cap = crate::s28_capacity::S28Local::CONTROL_SEALED_BYTES;
        if out.len() > object_cap {
            return Err(Error::Bounds);
        }
        Ok(out)
    }
    pub fn open_owner_coordinator_packet_s28_local_v1(
        &self,
        ordinal: u8,
        raw: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let cap = crate::s28_capacity::S28Local::CONTROL_PLAINTEXT_BYTES;
        let object_cap = crate::s28_capacity::S28Local::CONTROL_SEALED_BYTES;
        if ordinal >= 6 || raw.len() > object_cap {
            return Err(Error::Bounds);
        }
        let mut r = Reader::new(raw);
        r.tag(b"PNDRS12V\x28")?;
        if r.byte()? != self.route as u8 || r.byte()? != 4 || r.byte()? != ordinal {
            return Err(Error::Domain);
        }
        let total = u32::from_be_bytes(r.array()?) as usize;
        let count = r.byte()? as usize;
        if total == 0 || total > cap || count != total.div_ceil(7000) {
            return Err(Error::Bounds);
        }
        let mut out = Zeroizing::new(Vec::with_capacity(total));
        let mut whole = None;
        for index in 0..count {
            let frame = r.blob(FRAME_CAP)?;
            let mac = r.array::<32>()?;
            let mut info = owner_data_info(
                &self.enrollment,
                self.route,
                OwnerDataPurpose::CoordinatorPacket,
                ordinal,
            );
            info.extend_from_slice(S28_CONTROL_INFO);
            info.extend((total as u32).to_be_bytes());
            info.extend([count as u8, index as u8]);
            verify_tag(&self.mac, &info, frame, &mac)?;
            let p = decrypt(&self.seed, frame, &info)?;
            let mut chunk = Reader::new(&p);
            chunk.tag(b"PNDRS12C\x28")?;
            let hash = chunk.array::<32>()?;
            if whole.is_some_and(|prior| prior != hash) {
                return Err(Error::Completeness);
            }
            whole = Some(hash);
            let bytes = chunk.blob(7000)?;
            let expected = if index + 1 == count {
                total - index * 7000
            } else {
                7000
            };
            if bytes.len() != expected {
                return Err(Error::Completeness);
            }
            chunk.end()?;
            out.extend_from_slice(bytes);
        }
        r.end()?;
        if out.len() != total || Some(digest(&out)) != whole {
            return Err(Error::Completeness);
        }
        Ok(out)
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OwnerDataPurpose {
    DeliveryLineage = 1,
    Coordinator = 2,
    Identity = 3,
    CoordinatorPacket = 4,
}
impl OwnerDataPurpose {
    fn cap(self, ordinal: u8) -> Result<usize> {
        match self {
            Self::Coordinator if ordinal < 6 => Ok(2890),
            Self::DeliveryLineage | Self::Identity if ordinal == 0 => Ok(8192),
            _ => Err(Error::Bounds),
        }
    }
}
fn owner_data_info(
    e: &Enrollment,
    route: Route,
    purpose: OwnerDataPurpose,
    ordinal: u8,
) -> Vec<u8> {
    let mut b = b"CEC-PNDR-S12H-OWNER-DATA\x01".to_vec();
    e.encode(&mut b);
    b.extend([route as u8, purpose as u8, ordinal]);
    b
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

/// Original journal credentials only. Verification and registration stay in Y;
/// this grant never contains payload, owner, native or replacement-writer state.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum JournalAccess {
    Read,
    Recovery,
}
pub struct JournalGrant {
    pub(crate) wire: Zeroizing<Vec<u8>>,
    pub(crate) access: JournalAccess,
}
impl JournalGrant {
    pub fn access(&self) -> JournalAccess {
        self.access
    }
    /// Endpoint, enrolled pin/context and one capability for the isolated Y worker.
    pub fn export_original(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.wire.to_vec())
    }
    pub fn request_root_administration(&self) -> Result<()> {
        Err(Error::Permission)
    }
    pub fn request_live_writer(&self) -> Result<()> {
        Err(Error::Guarded)
    }
    pub fn request_live_spending(&self) -> Result<()> {
        Err(Error::Guarded)
    }
}
/// Original PUT/funded credentials; input to a ciphertext-only Y repair worker.
pub struct CiphertextRepairGrant {
    pub(crate) wire: Zeroizing<Vec<u8>>,
}
impl CiphertextRepairGrant {
    pub fn export_original(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.wire.to_vec())
    }
    pub fn request_root_administration(&self) -> Result<()> {
        Err(Error::Permission)
    }
    pub fn request_live_writer(&self) -> Result<()> {
        Err(Error::Guarded)
    }
    pub fn request_live_spending(&self) -> Result<()> {
        Err(Error::Guarded)
    }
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
    pub fn selection(&self) -> &Selection {
        &self.manifest.selection
    }
    pub fn delivery_public(&self, generation: u64) -> Result<Vec<u8>> {
        let keys = delivery_keys(&self.enrollment, &self.grant(Domain::Delivery).payload()?)?;
        keys.into_iter()
            .find(|(g, _)| *g == generation)
            .map(|(_, k)| k.public)
            .ok_or(Error::Completeness)
    }
    /// Use the actual original native key supplied by the owned native exporter.
    /// This creates delivery/domain credentials, never a replacement native key.
    pub fn enroll_original_native(
        e: Enrollment,
        selection: Selection,
        native_seed: &[u8; 32],
        discovery: [u8; 96],
        protected_state: &[u8],
        grant: &SealingGrant,
    ) -> Result<Self> {
        if selection.required_delivery != [1, 2] {
            return Err(Error::Completeness);
        }
        // This is the retained native wallet ZIP32 seed, not encoded Orchard
        // SpendingKey bytes. Match WalletV2's existing coin/account derivation.
        let sk =
            SpendingKey::from_zip32_seed(native_seed, 1, 0u32.try_into().map_err(|_| Error::Key)?)
                .map_err(|_| Error::Key)?;
        let viewing = FullViewingKey::from(&sk);
        let first = super::DeliveryKey::generate().map_err(|_| Error::Crypto)?;
        let second = super::DeliveryKey::generate().map_err(|_| Error::Crypto)?;
        count(|m| m.delivery_keygen += 2);
        let delivery = delivery_payload(&e, &[(1, first), (2, second)])?;
        let credential = Secret::random()?;
        count(|m| m.credential_random += 1);
        let writer = encode_writer(&credential.0, &selection, protected_state)?;
        Self::enroll(
            e,
            selection,
            [
                Zeroizing::new(sk.to_bytes().to_vec()),
                Zeroizing::new(viewing.to_bytes().to_vec()),
                delivery,
                Zeroizing::new(discovery.to_vec()),
                writer,
            ],
            grant,
        )
    }
    /// New owner snapshot, optionally one genuine next delivery generation.
    /// Exact older encrypted delivery records and unwrap material are retained.
    pub fn next_snapshot(
        &self,
        selection: Selection,
        protected_state: &[u8],
        rotate: bool,
        lineage: &mut RetainedDeliveryLineage,
        grant: &SealingGrant,
    ) -> Result<Self> {
        self.validate()?;
        lineage.verify_owner(self)?;
        if selection.generation
            != self
                .manifest
                .selection
                .generation
                .checked_add(1)
                .ok_or(Error::Bounds)?
            || selection.identity != self.manifest.selection.identity
        {
            return Err(Error::Context);
        }
        let mut payloads: Vec<Zeroizing<Vec<u8>>> = DOMAINS
            .iter()
            .map(|d| self.grant(*d).payload())
            .collect::<Result<_>>()?;
        let old_delivery = self.grant(Domain::Delivery);
        let mut keys = delivery_keys(&self.enrollment, &payloads[2])?;
        if rotate {
            if lineage.entries.len() >= 2 {
                return Err(Error::Bounds);
            }
            let next = keys[1].0.checked_add(1).ok_or(Error::Bounds)?;
            let new = super::DeliveryKey::generate().map_err(|_| Error::Crypto)?;
            count(|m| m.delivery_keygen += 1);
            keys.remove(0);
            keys.push((next, new));
            payloads[2] = delivery_payload(&self.enrollment, &keys)?;
        }
        if selection.required_delivery != [keys[0].0, keys[1].0] {
            return Err(Error::Completeness);
        }
        let mut r = Reader::new(&payloads[4]);
        r.tag(b"PNDRS07W\x01")?;
        let credential = Zeroizing::new(r.array::<32>()?);
        payloads[4] = encode_writer(&credential, &selection, protected_state)?;
        let all: [Zeroizing<Vec<u8>>; 5] = payloads.try_into().map_err(|_| Error::Completeness)?;
        let next = Self::enroll(self.enrollment.clone(), selection, all, grant)?;
        if rotate {
            lineage.entries.push(old_delivery);
        }
        lineage.verify_owner(&next)?;
        Ok(next)
    }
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

/// Versioned complete old delivery records, not a list of replacement keys.
/// Encodings contain owner secret material and require owner-encrypted storage.
pub struct RetainedDeliveryLineage {
    enrollment: Enrollment,
    entries: Vec<DomainGrant>,
}
pub struct DeliveryLineageInspection {
    pub rotations: usize,
    pub generations: usize,
    pub first: u64,
    pub last: u64,
}
/// Material compatibility only. Native ancestry and current publication
/// authority are checked by their independent native and provider guards.
pub struct OwnerCompatibilityInspection {
    pub current_generations: usize,
    pub candidate_generations: usize,
}
impl RetainedDeliveryLineage {
    pub fn original(e: Enrollment) -> Self {
        Self {
            enrollment: e,
            entries: Vec::new(),
        }
    }
    pub fn open_retained_delivery(
        &self,
        generation: u64,
        frame: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        for grant in &self.entries {
            match grant.open_delivery(generation, frame) {
                Ok(bytes) => return Ok(bytes),
                Err(Error::Completeness) => {}
                Err(e) => return Err(e),
            }
        }
        Err(Error::Completeness)
    }
    pub fn encode_owner_private(&self) -> Result<Zeroizing<Vec<u8>>> {
        if self.entries.len() > 2 {
            return Err(Error::Bounds);
        }
        let mut out = Zeroizing::new(b"PNDRS12L\x01".to_vec());
        self.enrollment.encode(&mut out);
        out.push(self.entries.len() as u8);
        for entry in &self.entries {
            if entry.enrollment != self.enrollment || entry.domain() != Domain::Delivery {
                return Err(Error::Context);
            }
            entry.entry.descriptor.encode(&mut out);
            out.extend_from_slice(entry.entry.seed.0.as_ref());
            blob(&mut out, &entry.frame);
        }
        if out.len() > 8192 {
            return Err(Error::Bounds);
        }
        Ok(out)
    }
    pub fn decode_owner_private(bytes: &[u8], expected: &Enrollment) -> Result<Self> {
        if bytes.len() > 8192 {
            return Err(Error::Bounds);
        }
        let mut r = Reader::new(bytes);
        r.tag(b"PNDRS12L\x01")?;
        let enrollment = Enrollment::decode(&mut r)?;
        if enrollment != *expected {
            return Err(Error::Context);
        }
        let count = r.byte()? as usize;
        if count > 2 {
            return Err(Error::Bounds);
        }
        let mut entries = Vec::new();
        for _ in 0..count {
            let descriptor = Descriptor::decode(&mut r)?;
            if descriptor.domain != Domain::Delivery {
                return Err(Error::Permission);
            }
            let seed = Secret(Zeroizing::new(r.array()?));
            let frame = r.blob(FRAME_CAP)?.to_vec();
            let entry = DomainGrant {
                enrollment: enrollment.clone(),
                entry: Entry { descriptor, seed },
                frame,
            };
            delivery_keys(&enrollment, &entry.payload()?)?;
            entries.push(entry);
        }
        r.end()?;
        Ok(Self {
            enrollment,
            entries,
        })
    }
    pub(crate) fn verify_owner(&self, owner: &Owner) -> Result<DeliveryLineageInspection> {
        if self.enrollment != owner.enrollment || self.entries.len() > 2 {
            return Err(Error::Context);
        }
        let mut all: std::collections::BTreeMap<u64, Zeroizing<[u8; 32]>> =
            std::collections::BTreeMap::new();
        for (index, grant) in self.entries.iter().enumerate() {
            let keys = delivery_keys(&self.enrollment, &grant.payload()?)?;
            if [keys[0].0, keys[1].0] != [index as u64 + 1, index as u64 + 2] {
                return Err(Error::Completeness);
            }
            for (generation, key) in keys {
                if let Some(prior) = all.get(&generation) {
                    if prior.as_slice() != key.seed.as_slice() {
                        return Err(Error::Fork);
                    }
                } else {
                    all.insert(generation, Zeroizing::new(*key.seed));
                }
            }
        }
        let current = delivery_keys(&self.enrollment, &owner.grant(Domain::Delivery).payload()?)?;
        let expected = [self.entries.len() as u64 + 1, self.entries.len() as u64 + 2];
        if owner.selection().required_delivery != expected {
            return Err(Error::Completeness);
        }
        for (generation, key) in current {
            if let Some(prior) = all.get(&generation) {
                if prior.as_slice() != key.seed.as_slice() {
                    return Err(Error::Fork);
                }
            } else {
                all.insert(generation, Zeroizing::new(*key.seed));
            }
        }
        let generations = all.len();
        // Retained temporary key copies clear on every normal/refusal path.
        for value in all.values_mut() {
            value.zeroize();
        }
        Ok(DeliveryLineageInspection {
            rotations: self.entries.len(),
            generations,
            first: 1,
            last: self.entries.len() as u64 + 2,
        })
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
    /// Explicit producer-only laboratory fixture. Both records come from
    /// authenticated owners; this deliberately creates a semantic overlap fork,
    /// without editing a key, ciphertext, native payload or current owner.
    pub fn conflicting_middle_fixture(
        &self,
        complete: &RetainedDeliveryLineage,
        sibling: &Owner,
    ) -> Result<RetainedDeliveryLineage> {
        let positive = complete.verify_owner(&self.owner)?;
        sibling.validate()?;
        if positive.rotations != 2
            || positive.generations != 4
            || sibling.enrollment != self.owner.enrollment
            || sibling.selection().required_delivery != [2, 3]
        {
            return Err(Error::Completeness);
        }
        for domain in [Domain::Spending, Domain::Viewing, Domain::Discovery] {
            if self.grant(domain).payload()?.as_slice()
                != sibling.grant(domain).payload()?.as_slice()
            {
                return Err(Error::Key);
            }
        }
        let first = &complete.entries[0];
        let oldest = delivery_keys(&self.owner.enrollment, &first.payload()?)?;
        let middle = sibling.grant(Domain::Delivery);
        let middle_keys = delivery_keys(&self.owner.enrollment, &middle.payload()?)?;
        let active = delivery_keys(
            &self.owner.enrollment,
            &self.grant(Domain::Delivery).payload()?,
        )?;
        if [oldest[0].0, oldest[1].0] != [1, 2]
            || [middle_keys[0].0, middle_keys[1].0] != [2, 3]
            || oldest[1].1.seed.as_slice() != middle_keys[0].1.seed.as_slice()
            || middle_keys[1].1.seed.as_slice() == active[0].1.seed.as_slice()
        {
            return Err(Error::Completeness);
        }
        let mixed = RetainedDeliveryLineage {
            enrollment: complete.enrollment.clone(),
            entries: vec![
                DomainGrant {
                    enrollment: first.enrollment.clone(),
                    entry: Entry {
                        descriptor: first.entry.descriptor.clone(),
                        seed: first.entry.seed.copy(),
                    },
                    frame: first.frame.clone(),
                },
                middle,
            ],
        };
        // Reopen both exact, genuine records independently before expecting the
        // existing complete-owner overlap comparison to reject key3B vs key3A.
        let checked = RetainedDeliveryLineage::decode_owner_private(
            &mixed.encode_owner_private()?,
            &self.owner.enrollment,
        )?;
        if !matches!(checked.verify_owner(&self.owner), Err(Error::Fork)) {
            return Err(Error::Completeness);
        }
        Ok(checked)
    }
    /// Compare actual authenticated recovered owners without an expected source
    /// fixture. No live signing/writer handle is released by a compatible result.
    pub fn check_successor_material(
        &self,
        candidate: &Self,
        current_lineage: &RetainedDeliveryLineage,
        candidate_lineage: &RetainedDeliveryLineage,
    ) -> Result<OwnerCompatibilityInspection> {
        let current = current_lineage.verify_owner(&self.owner)?;
        let next = candidate_lineage.verify_owner(&candidate.owner)?;
        if self.owner.enrollment != candidate.owner.enrollment {
            return Err(Error::Context);
        }
        if candidate.selection().generation < self.selection().generation {
            return Err(Error::Rollback);
        }
        for domain in [Domain::Spending, Domain::Viewing] {
            if self.grant(domain).payload()?.as_slice()
                != candidate.grant(domain).payload()?.as_slice()
            {
                return Err(Error::Key);
            }
        }
        let keys = |owner: &Owner,
                    lineage: &RetainedDeliveryLineage|
         -> Result<std::collections::BTreeMap<u64, Zeroizing<[u8; 32]>>> {
            let mut keys = std::collections::BTreeMap::new();
            let active = owner.grant(Domain::Delivery);
            for grant in lineage.entries.iter().chain(std::iter::once(&active)) {
                for (generation, key) in delivery_keys(&owner.enrollment, &grant.payload()?)? {
                    keys.insert(generation, Zeroizing::new(*key.seed));
                }
            }
            Ok(keys)
        };
        let before = keys(&self.owner, current_lineage)?;
        let after = keys(&candidate.owner, candidate_lineage)?;
        for (generation, key) in &before {
            let next = after.get(generation).ok_or(Error::Completeness)?;
            if key.as_slice() != next.as_slice() {
                return Err(Error::Fork);
            }
        }
        Ok(OwnerCompatibilityInspection {
            current_generations: current.generations,
            candidate_generations: next.generations,
        })
    }
    /// Checker-only equality of already authenticated secret material. This
    /// returns no signing handle or key bytes and never generates a key.
    pub fn check_original_and_exact_material(
        &self,
        original: &Self,
        expected: &Self,
        lineage: &RetainedDeliveryLineage,
        expected_lineage: &RetainedDeliveryLineage,
    ) -> Result<DeliveryLineageInspection> {
        let inspection = lineage.verify_owner(&self.owner)?;
        expected_lineage.verify_owner(&expected.owner)?;
        if self.owner.enrollment != original.owner.enrollment
            || self.owner.enrollment != expected.owner.enrollment
            || original.selection().required_delivery != [1, 2]
            || self.selection() != expected.selection()
            || self.owner.manifest.state_hash != expected.owner.manifest.state_hash
            || lineage.encode_owner_private()?.as_slice()
                != expected_lineage.encode_owner_private()?.as_slice()
        {
            return Err(Error::Context);
        }
        for domain in DOMAINS {
            let actual = self.grant(domain).payload()?;
            if actual.as_slice() != expected.grant(domain).payload()?.as_slice() {
                return Err(Error::Key);
            }
            if matches!(domain, Domain::Spending | Domain::Viewing)
                && actual.as_slice() != original.grant(domain).payload()?.as_slice()
            {
                return Err(Error::Key);
            }
        }
        let earliest = if let Some(first) = lineage.entries.first() {
            first.payload()?
        } else {
            self.grant(Domain::Delivery).payload()?
        };
        if earliest.as_slice() != original.grant(Domain::Delivery).payload()?.as_slice() {
            return Err(Error::Key);
        }
        Ok(inspection)
    }
    pub fn verify_retained_delivery(
        &self,
        lineage: &RetainedDeliveryLineage,
    ) -> Result<DeliveryLineageInspection> {
        lineage.verify_owner(&self.owner)
    }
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

#[cfg(test)]
mod s18_control_tests {
    use super::*;

    #[test]
    fn s18_full_control_packet_preserves_legacy_bounds_and_authenticates_chunks() {
        let enrollment = Enrollment {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
            vault: [5; 32],
        };
        let backend = SoftwareBackend::enroll(enrollment, Route::Recovery).unwrap();
        let plain = vec![0x63; S18_CONTROL_PLAIN_CAP];
        assert!(backend.seal_owner_coordinator_packet(0, &plain).is_err());
        let cipher = backend
            .seal_owner_coordinator_packet_s18(0, &plain)
            .unwrap();
        assert_eq!(cipher.len(), S18_CONTROL_OBJECT_CAP);
        assert!(cipher.len() <= 65536);
        assert_eq!(
            backend
                .open_owner_coordinator_packet_s18(0, &cipher)
                .unwrap()
                .as_slice(),
            plain
        );
        assert!(backend.open_owner_coordinator_packet(0, &cipher).is_err());
        assert!(
            backend
                .seal_owner_coordinator_packet_s18(0, &vec![0; S18_CONTROL_PLAIN_CAP + 1])
                .is_err()
        );
        assert!(
            backend
                .seal_owner_coordinator_packet_s18(6, b"bounded")
                .is_err()
        );
        assert!(
            backend
                .open_owner_coordinator_packet_s18(1, &cipher)
                .is_err()
        );

        let legacy = backend
            .seal_owner_coordinator_packet(0, b"same DATA")
            .unwrap();
        assert!(
            backend
                .open_owner_coordinator_packet_s18(0, &legacy)
                .is_err()
        );
        let mut relabeled = legacy.clone();
        relabeled[8] = 3;
        assert!(
            backend
                .open_owner_coordinator_packet_s18(0, &relabeled)
                .is_err()
        );
        let mut relabeled = cipher.clone();
        relabeled[8] = 2;
        assert!(
            backend
                .open_owner_coordinator_packet(0, &relabeled)
                .is_err()
        );

        let first = u32::from_be_bytes(cipher[17..21].try_into().unwrap()) as usize + 36;
        let mut reordered = cipher.clone();
        reordered[17..17 + first].copy_from_slice(&cipher[17 + first..17 + 2 * first]);
        reordered[17 + first..17 + 2 * first].copy_from_slice(&cipher[17..17 + first]);
        assert!(
            backend
                .open_owner_coordinator_packet_s18(0, &reordered)
                .is_err()
        );
        let mut missing = cipher.clone();
        missing.drain(17..17 + first);
        assert!(
            backend
                .open_owner_coordinator_packet_s18(0, &missing)
                .is_err()
        );
        let mut corrupt = cipher.clone();
        corrupt[21] ^= 1;
        assert!(
            backend
                .open_owner_coordinator_packet_s18(0, &corrupt)
                .is_err()
        );
        assert!(
            backend
                .open_owner_coordinator_packet_s18(0, &cipher[..cipher.len() - 1])
                .is_err()
        );
    }
}
