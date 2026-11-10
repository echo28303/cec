//! Current software backend for owner key records and authenticated archive bytes.
//! The crate boundary, not a serialized role flag, owns grant construction.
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
const S28_CONTROL_INFO: &[u8] = b"CEC-PNDR-S28-LOCAL-OWNER-CONTROL-v1\0plain=1048576;chunk=7000";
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
    Storage,
    Random,
    Crypto,
}
pub type Result<T> = std::result::Result<T, Error>;

/// Counts only this adapter's calls, not upstream primitive internals.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Metrics {
    pub root_keygen: u64,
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
}
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Route {
    Recovery = 2,
}
struct Reader<'a> {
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
// Only the explicit S28 piece entry points select the larger plaintext limit.
// The encrypted-frame ceiling, header/AAD and primitive remain unchanged.
const CURRENT_PIECE_PLAIN_CAP: usize = 15_226;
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
// S28LocalV1 bounds each piece under its exact authenticated purpose. No caller-selected arbitrary plaintext cap is exposed.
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
    if plaintext.len() > CURRENT_PIECE_PLAIN_CAP {
        return Err(Error::Bounds);
    }
    let frame = encrypt_checked(pk, plaintext, info)?;
    parse_frame_bounded(&frame, CURRENT_PIECE_PLAIN_CAP)?;
    Ok(frame)
}
pub(crate) fn decrypt_s28_local_piece(
    key: &Secret,
    frame: &[u8],
    info: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    s28_local_piece_info(info)?;
    let (aad, enc, ct) = parse_frame_bounded(frame, CURRENT_PIECE_PLAIN_CAP)?;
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
    /// Bounded secret codec for authenticated custody or private IPC. This is
    /// exactly the owner-file encoding; it provides no additional authority.
    pub fn encode_owner_credential(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut raw = Zeroizing::new(b"PNDRS12K\x02".to_vec());
        self.enrollment.encode(&mut raw);
        raw.push(self.route as u8);
        raw.extend_from_slice(self.seed.0.as_ref());
        raw.extend_from_slice(self.mac.0.as_ref());
        if raw.len() != 234 {
            return Err(Error::Encoding);
        }
        Ok(raw)
    }
    pub fn decode_owner_credential(
        raw: &[u8],
        expected: &Enrollment,
        route: Route,
    ) -> Result<Self> {
        if raw.len() != 234 {
            return Err(Error::Bounds);
        }
        let mut r = Reader::new(raw);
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
    /// Original software recovery credential in an opaque owner-only file.
    /// OS ownership protects this root secret; this is not encryption at rest.
    pub fn write_owner_private_new(&self, path: &Path) -> Result<()> {
        private_parents(path)?;
        let raw = self.encode_owner_credential()?;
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
        Self::decode_owner_credential(&raw, expected, route)
    }
    /// Owner-authenticated additive data. It is not provider/native authority.
    /// Additive large control profile. The complete object stays within Y's
    /// existing64KiB object cap; service funding/reserves must admit its actual
    /// bytes separately. The v1 4KiB control decoder never accepts this packet.
    pub fn seal_owner_coordinator_packet(&self, ordinal: u8, plain: &[u8]) -> Result<Vec<u8>> {
        let cap = 32768;
        if ordinal >= 6 || plain.is_empty() || plain.len() > cap {
            return Err(Error::Bounds);
        }
        let count = plain.len().div_ceil(7000);
        let whole = digest(plain);
        let mut out = b"PNDRS12V\x02".to_vec();
        out.extend([self.route as u8, 4, ordinal]);
        out.extend((plain.len() as u32).to_be_bytes());
        out.push(count as u8);
        for (index, bytes) in plain.chunks(7000).enumerate() {
            let mut info = owner_data_info(&self.enrollment, self.route, ordinal);
            info.extend((plain.len() as u32).to_be_bytes());
            info.extend([count as u8, index as u8]);
            let mut p = Zeroizing::new(b"PNDRS12C\x02".to_vec());
            p.extend(whole);
            blob(&mut p, bytes);
            let frame = encrypt(&self.seed.public()?, &p, &info)?;
            let mac = tag(&self.mac, &info, &frame)?;
            blob(&mut out, &frame);
            out.extend(mac);
        }
        let object_cap = 65536;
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
        let cap = 32768;
        let object_cap = 65536;
        if ordinal >= 6 || raw.len() > object_cap {
            return Err(Error::Bounds);
        }
        let mut r = Reader::new(raw);
        r.tag(b"PNDRS12V\x02")?;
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
            let mut info = owner_data_info(&self.enrollment, self.route, ordinal);
            info.extend((total as u32).to_be_bytes());
            info.extend([count as u8, index as u8]);
            verify_tag(&self.mac, &info, frame, &mac)?;
            let p = decrypt(&self.seed, frame, &info)?;
            let mut chunk = Reader::new(&p);
            chunk.tag(b"PNDRS12C\x02")?;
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
            let mut info = owner_data_info(&self.enrollment, self.route, ordinal);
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
            let mut info = owner_data_info(&self.enrollment, self.route, ordinal);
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
fn owner_data_info(e: &Enrollment, route: Route, ordinal: u8) -> Vec<u8> {
    let mut b = b"CEC-PNDR-S12H-OWNER-DATA\x01".to_vec();
    e.encode(&mut b);
    b.extend([route as u8, 4, ordinal]);
    b
}
/// This includes MAC authority. It is owner-private, never a provider projection.
pub struct SealingGrant {
    pub(crate) public: Vec<u8>,
    pub(crate) mac: Secret,
    pub(crate) enrollment: Enrollment,
    pub(crate) route: Route,
}
#[path = "recovery_contents.rs"]
pub mod recovery_contents;

#[cfg(test)]
mod credential_custody_tests {
    use super::*;
    #[test]
    fn exact_original_credential_codec_preserves_crypto_and_refuses_substitution() {
        let enrollment = Enrollment {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
            vault: [5; 32],
        };
        let original = SoftwareBackend::enroll(enrollment.clone(), Route::Recovery).unwrap();
        let raw = original.encode_owner_credential().unwrap();
        assert_eq!(raw.len(), 234);
        let restored =
            SoftwareBackend::decode_owner_credential(&raw, &enrollment, Route::Recovery).unwrap();
        assert_eq!(
            restored.recovery_public_key().unwrap(),
            original.recovery_public_key().unwrap()
        );
        let cipher = original
            .seal_owner_coordinator_packet(0, b"original contact authority")
            .unwrap();
        assert_eq!(
            restored
                .open_owner_coordinator_packet(0, &cipher)
                .unwrap()
                .as_slice(),
            b"original contact authority"
        );
        assert!(restored.open_owner_coordinator_packet(1, &cipher).is_err());
        let replacement = SoftwareBackend::enroll(enrollment.clone(), Route::Recovery).unwrap();
        assert!(
            replacement
                .open_owner_coordinator_packet(0, &cipher)
                .is_err()
        );
        for offset in [9, 41, 73, 105, 137, 169] {
            let mut wrong = Zeroizing::new(raw.to_vec());
            wrong[offset] ^= 1;
            assert!(
                SoftwareBackend::decode_owner_credential(&wrong, &enrollment, Route::Recovery)
                    .is_err()
            );
        }
        for length in [0, 233, 235] {
            let mut wrong = Zeroizing::new(raw.to_vec());
            wrong.resize(length, 0);
            assert!(
                SoftwareBackend::decode_owner_credential(&wrong, &enrollment, Route::Recovery)
                    .is_err()
            );
        }
    }
}
