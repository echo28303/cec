//! Private, bounded custody for trusted setup. No transport or signing grant.
//!
//! CURRENT is the sole selection. CANDIDATE is never an opening fallback: its
//! presence guards ordinary opening until the exact operation is resumed.
use crate::native_hardware::{HardwareDescriptor, HardwareMaterial, HardwareReadback};
use crate::native_passkey::{PasskeyDescriptor, PasskeyMaterial, PasskeyReadback};
const MAX_DESCRIPTOR_BYTES: usize =
    if crate::native_hardware::MAX_DESCRIPTOR_BYTES > crate::native_passkey::MAX_DESCRIPTOR_BYTES {
        crate::native_hardware::MAX_DESCRIPTOR_BYTES
    } else {
        crate::native_passkey::MAX_DESCRIPTOR_BYTES
    };

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum FactorDescriptor {
    Hardware(HardwareDescriptor),
    Passkey(PasskeyDescriptor),
}
impl FactorDescriptor {
    fn encode(&self) -> Vec<u8> {
        match self {
            Self::Hardware(d) => d.encode(),
            Self::Passkey(d) => d.encode(),
        }
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.starts_with(b"CECHW001") {
            Ok(Self::Hardware(HardwareDescriptor::decode(bytes)?))
        } else {
            Ok(Self::Passkey(PasskeyDescriptor::decode(bytes)?))
        }
    }
    fn vault_id(&self) -> [u8; 32] {
        match self {
            Self::Hardware(d) => d.vault_id(),
            Self::Passkey(d) => d.vault_id(),
        }
    }
    fn slot_id(&self) -> [u8; 16] {
        match self {
            Self::Hardware(d) => d.slot_id(),
            Self::Passkey(d) => d.slot_id(),
        }
    }
    fn kind(&self) -> u8 {
        match self {
            Self::Hardware(_) => 2,
            Self::Passkey(_) => 3,
        }
    }
}
#[derive(Clone, Copy)]
pub(crate) enum FactorMaterial<'a> {
    Hardware(&'a HardwareMaterial),
    Passkey(&'a PasskeyMaterial),
}
impl FactorMaterial<'_> {
    fn descriptor(&self) -> FactorDescriptor {
        match self {
            Self::Hardware(m) => FactorDescriptor::Hardware(m.descriptor().clone()),
            Self::Passkey(m) => FactorDescriptor::Passkey(m.descriptor().clone()),
        }
    }
    fn key_for(&self, d: &FactorDescriptor, op: [u8; 32]) -> Result<Key> {
        match (self, d) {
            (Self::Hardware(m), FactorDescriptor::Hardware(d)) => Ok(m.key_for(d, op)?),
            (Self::Passkey(m), FactorDescriptor::Passkey(d)) => Ok(m.key_for(d, op)?),
            _ => Err(Error::Authentication),
        }
    }
    fn retire(&self) {
        match self {
            Self::Hardware(m) => m.retire(),
            Self::Passkey(m) => m.retire(),
        }
    }
}
enum FreshMaterial {
    Hardware(HardwareMaterial),
    Passkey(PasskeyMaterial),
}
impl FreshMaterial {
    /// The first verified assertion is still available inside this enrollment
    /// operation after its KEK is retired. Compare only that exact credential;
    /// these mutable observations never become persistent slot identity.
    fn check_prior_observation(&self, prior: Option<FactorMaterial<'_>>) -> Result<()> {
        if let (Self::Passkey(fresh), Some(FactorMaterial::Passkey(prior))) = (self, prior)
            && fresh.descriptor() == prior.descriptor()
        {
            let previous = prior.observation().sign_count;
            let current = fresh.observation().sign_count;
            if previous != 0 && current != 0 && current <= previous {
                return Err(crate::native_passkey::Error::CounterAnomaly.into());
            }
        }
        Ok(())
    }
    fn borrowed(&self) -> FactorMaterial<'_> {
        match self {
            Self::Hardware(m) => FactorMaterial::Hardware(m),
            Self::Passkey(m) => FactorMaterial::Passkey(m),
        }
    }
}
#[derive(Clone, Copy)]
pub(crate) enum FactorReadback<'a> {
    Hardware(&'a dyn HardwareReadback),
    Passkey(&'a dyn PasskeyReadback),
}
impl FactorReadback<'_> {
    fn check_current(&self) -> Result<()> {
        match self {
            Self::Hardware(r) => Ok(r.check_current()?),
            Self::Passkey(r) => Ok(r.check_current()?),
        }
    }
    fn authenticate(
        &self,
        d: &FactorDescriptor,
        generation: u64,
        configuration: [u8; 32],
    ) -> Result<FreshMaterial> {
        match (self, d) {
            (Self::Hardware(r), FactorDescriptor::Hardware(d)) => {
                Ok(FreshMaterial::Hardware(r.authenticate(d)?))
            }
            (Self::Passkey(r), FactorDescriptor::Passkey(d)) => Ok(FreshMaterial::Passkey(
                r.authenticate_bound(d, generation, configuration)?,
            )),
            _ => Err(Error::Authentication),
        }
    }
}
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{AeadInPlace, KeyInit},
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"CECVLT01";
const PURPOSE: &[u8] = b"cec-trusted-local-setup-vault-v1";
const MAX_PAYLOAD: usize = 65536;
// Header/payload plus eight maximum bounded hardware descriptors and wraps.
const MAX_ENVELOPE: usize = MAX_PAYLOAD + 1024 + MAX_SLOTS * (MAX_DESCRIPTOR_BYTES + 92);
const MAX_SLOTS: usize = 8;
const MEMORY_KIB: u32 = 65536;
const PASSES: u32 = 3;
const LANES: u32 = 4;
type Key = Zeroizing<[u8; 32]>;
type Bytes = Zeroizing<Vec<u8>>;
type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Error {
    #[error(transparent)]
    Hardware(#[from] crate::native_hardware::Error),
    #[error(transparent)]
    Passkey(#[from] crate::native_passkey::Error),
    #[error("LOCAL_VAULT_IO")]
    Io,
    #[error("LOCAL_VAULT_INVALID")]
    Invalid,
    #[error("LOCAL_VAULT_AUTHENTICATION")]
    Authentication,
    #[error("LOCAL_VAULT_LIMIT")]
    Limit,
    #[error("LOCAL_VAULT_BUSY")]
    Busy,
    #[error("LOCAL_VAULT_STALE")]
    Stale,
    #[error("LOCAL_VAULT_PENDING_EXACT_RESUME")]
    Pending,
}

pub(crate) enum Protection<'a> {
    Unprotected,
    Password {
        slot: [u8; 16],
        password: &'a [u8],
    },
    Factor {
        enrollment: FactorMaterial<'a>,
        operation_id: [u8; 32],
        readback: FactorReadback<'a>,
    },
}
pub(crate) enum Unlock<'a> {
    Unprotected,
    Password {
        slot: [u8; 16],
        password: &'a [u8],
    },
    Factor {
        material: FactorMaterial<'a>,
        operation_id: [u8; 32],
    },
}
pub(crate) enum Change<'a> {
    Payload(&'a [u8]),
    AddPassword {
        slot: [u8; 16],
        password: &'a [u8],
    },
    ReplacePassword {
        slot: [u8; 16],
        password: &'a [u8],
    },
    RemovePassword {
        slot: [u8; 16],
    },
    Protect {
        slot: [u8; 16],
        password: &'a [u8],
    },
    AddFactor {
        descriptor: FactorDescriptor,
        enrollment: Option<FactorMaterial<'a>>,
        operation_id: [u8; 32],
        readback: FactorReadback<'a>,
    },
    ProtectFactor {
        descriptor: FactorDescriptor,
        enrollment: Option<FactorMaterial<'a>>,
        operation_id: [u8; 32],
        readback: FactorReadback<'a>,
    },
    RemoveFactor {
        slot: [u8; 16],
        passkey: bool,
    },
    Unprotect,
}

// These are public ciphertext and bounded unlock metadata, never secret keys.
#[derive(Clone, PartialEq, Eq)]
struct Slot {
    id: [u8; 16],
    salt: [u8; 16],
    factor: Option<FactorDescriptor>,
    nonce: [u8; 24],
    wrapped: [u8; 48],
}
struct Envelope {
    id: [u8; 32],
    epoch: [u8; 16],
    generation: u64,
    base: u64,
    mutation: [u8; 32],
    operation_nonce: [u8; 24],
    operation_tag: [u8; 16],
    clear: Option<Key>,
    slots: Vec<Slot>,
    payload_nonce: [u8; 24],
    ciphertext: Vec<u8>,
    config_nonce: [u8; 24],
    config_tag: [u8; 16],
}

pub(crate) struct Vault {
    dir: PathBuf,
    // The inode is never replaced, including across CURRENT replacement.
    lock: File,
    selected_hash: [u8; 32],
    envelope: Envelope,
    dek: Key,
    payload: Bytes,
}

#[cfg(all(
    test,
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    feature = "local-fault-tests"
))]
pub(crate) struct SelectedPasswordAudit {
    pub(crate) generation: u64,
    pub(crate) base_generation: u64,
    pub(crate) mutation_id: [u8; 32],
    pub(crate) password_slot: [u8; 16],
    pub(crate) slot_count: usize,
    pub(crate) current_sha256: [u8; 32],
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    OsRng.try_fill_bytes(&mut bytes).map_err(|_| Error::Io)?;
    Ok(bytes)
}
pub(crate) fn password_limit(password: &[u8]) -> Result<()> {
    // Blank is an error, never an implicit mode change. All other bytes are
    // exact, including whitespace, UTF-8 or non-UTF-8; no normalization.
    if password.is_empty() || password.len() > 1024 {
        return Err(Error::Limit);
    }
    Ok(())
}
fn derive(password: &[u8], salt: &[u8; 16]) -> Result<Key> {
    password_limit(password)?;
    let params = Params::new(MEMORY_KIB, PASSES, LANES, Some(32)).map_err(|_| Error::Invalid)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    // Argon2's allocating convenience API does not zero its allocated blocks.
    // Own the entire workspace, including error paths, in a zeroizing buffer.
    let mut workspace = Zeroizing::new(vec![Block::default(); MEMORY_KIB as usize]);
    let mut key = Zeroizing::new([0; 32]);
    argon
        .hash_password_into_with_memory(password, salt, &mut *key, &mut *workspace)
        .map_err(|_| Error::Authentication)?;
    Ok(key)
}
fn seal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], bytes: &mut Vec<u8>) -> Result<()> {
    XChaCha20Poly1305::new(key.into())
        .encrypt_in_place(XNonce::from_slice(nonce), aad, bytes)
        .map_err(|_| Error::Authentication)
}
fn unseal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], bytes: &mut Vec<u8>) -> Result<()> {
    XChaCha20Poly1305::new(key.into())
        .decrypt_in_place(XNonce::from_slice(nonce), aad, bytes)
        .map_err(|_| Error::Authentication)
}
fn scope(id: &[u8; 32], epoch: &[u8; 16], domain: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(PURPOSE);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(id);
    out.extend_from_slice(epoch);
    out.push(domain);
    out
}
fn slot_aad(id: &[u8; 32], epoch: &[u8; 16], slot: &Slot) -> Vec<u8> {
    let mut aad = scope(id, epoch, 1);
    aad.extend_from_slice(&slot.id);
    slot_metadata(slot, &mut aad);
    aad
}
fn slot_metadata(slot: &Slot, out: &mut Vec<u8>) {
    match &slot.factor {
        None => {
            out.extend_from_slice(&[1, 0x13]);
            for cost in [MEMORY_KIB, PASSES, LANES] {
                out.extend_from_slice(&cost.to_le_bytes());
            }
            out.extend_from_slice(&slot.salt);
        }
        Some(descriptor) => {
            out.extend_from_slice(&[descriptor.kind(), 1]);
            let bytes = descriptor.encode();
            out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&bytes);
        }
    }
}
fn make_hardware_slot(
    id: &[u8; 32],
    epoch: &[u8; 16],
    descriptor: &FactorDescriptor,
    material: &FactorMaterial<'_>,
    operation_id: [u8; 32],
    dek: &Key,
) -> Result<Slot> {
    if descriptor.vault_id() != *id {
        return Err(Error::Authentication);
    }
    let kek = material.key_for(descriptor, operation_id)?;
    material.retire();
    let mut result = Slot {
        id: descriptor.slot_id(),
        salt: [0; 16],
        factor: Some(descriptor.clone()),
        nonce: random()?,
        wrapped: [0; 48],
    };
    let mut wrapped = Zeroizing::new(Vec::with_capacity(48));
    wrapped.extend_from_slice(&**dek);
    seal(
        &kek,
        &result.nonce,
        &slot_aad(id, epoch, &result),
        &mut wrapped,
    )?;
    result.wrapped.copy_from_slice(&wrapped);
    Ok(result)
}
fn make_slot(
    id: &[u8; 32],
    epoch: &[u8; 16],
    slot: [u8; 16],
    password: &[u8],
    dek: &Key,
) -> Result<Slot> {
    password_limit(password)?;
    let mut result = Slot {
        id: slot,
        salt: random()?,
        factor: None,
        nonce: random()?,
        wrapped: [0; 48],
    };
    let kek = derive(password, &result.salt)?;
    let mut wrapped = Zeroizing::new(Vec::with_capacity(48));
    wrapped.extend_from_slice(&**dek);
    seal(
        &kek,
        &result.nonce,
        &slot_aad(id, epoch, &result),
        &mut wrapped,
    )?;
    result.wrapped.copy_from_slice(&wrapped);
    Ok(result)
}

impl Envelope {
    fn bytes_without_config_tag(&self) -> Bytes {
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_ENVELOPE));
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&self.epoch);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.base.to_le_bytes());
        out.extend_from_slice(&self.mutation);
        out.extend_from_slice(&self.operation_nonce);
        out.extend_from_slice(&self.operation_tag);
        out.push(if self.clear.is_some() { 0 } else { 1 });
        if let Some(clear) = &self.clear {
            out.extend_from_slice(&**clear);
        }
        out.push(self.slots.len() as u8);
        for slot in &self.slots {
            out.extend_from_slice(&slot.id);
            slot_metadata(slot, &mut out);
            out.extend_from_slice(&slot.nonce);
            out.extend_from_slice(&slot.wrapped);
        }
        out.extend_from_slice(&self.payload_nonce);
        out.extend_from_slice(&(self.ciphertext.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(&self.config_nonce);
        out
    }
    fn encode(&self) -> Bytes {
        let mut out = self.bytes_without_config_tag();
        out.extend_from_slice(&self.config_tag);
        out
    }
    fn payload_aad(&self) -> Vec<u8> {
        let mut aad = scope(&self.id, &self.epoch, 2);
        aad.extend_from_slice(&self.generation.to_le_bytes());
        aad
    }
    fn finish(&mut self, key: &Key, payload: &[u8]) -> Result<()> {
        if payload.len() > MAX_PAYLOAD {
            return Err(Error::Limit);
        }
        self.payload_nonce = random()?;
        // Reserve the tag before copying plaintext: AEAD append must not
        // reallocate and release an unwiped plaintext allocation.
        let mut encrypted = Zeroizing::new(Vec::with_capacity(payload.len() + 16));
        encrypted.extend_from_slice(payload);
        seal(
            key,
            &self.payload_nonce,
            &self.payload_aad(),
            &mut encrypted,
        )?;
        self.ciphertext = encrypted.to_vec();
        self.config_nonce = random()?;
        let mut tag = Vec::new();
        seal(
            key,
            &self.config_nonce,
            &self.bytes_without_config_tag(),
            &mut tag,
        )?;
        self.config_tag.copy_from_slice(&tag);
        Ok(())
    }
    /// Initial admission and saved readback pin the exact envelope, including
    /// configurations retaining the same credential. Subsequent mutations run
    /// under the authenticated vault lease and its exact CURRENT hash.
    fn unlock_bound(&self, unlock: &Unlock<'_>) -> Result<(Key, Bytes)> {
        if let Unlock::Factor {
            material: FactorMaterial::Passkey(material),
            ..
        } = unlock
        {
            material.check_context(self.generation, Sha256::digest(self.encode()).into())?;
        }
        self.unlock(unlock)
    }
    fn unlock(&self, unlock: &Unlock<'_>) -> Result<(Key, Bytes)> {
        let key = match (&self.clear, unlock) {
            (Some(clear), Unlock::Unprotected) => Zeroizing::new(**clear),
            (None, Unlock::Password { slot, password }) => {
                password_limit(password)?;
                let saved = self
                    .slots
                    .iter()
                    .find(|saved| saved.id == *slot)
                    .ok_or(Error::Authentication)?;
                if saved.factor.is_some() {
                    return Err(Error::Authentication);
                }
                let kek = derive(password, &saved.salt)?;
                let mut bytes = Zeroizing::new(saved.wrapped.to_vec());
                unseal(
                    &kek,
                    &saved.nonce,
                    &slot_aad(&self.id, &self.epoch, saved),
                    &mut bytes,
                )?;
                let mut key = Zeroizing::new([0; 32]);
                key.copy_from_slice(&bytes);
                key
            }
            (
                None,
                Unlock::Factor {
                    material,
                    operation_id,
                },
            ) => {
                let descriptor = material.descriptor();
                let saved = self
                    .slots
                    .iter()
                    .find(|saved| saved.id == descriptor.slot_id())
                    .ok_or(Error::Authentication)?;
                let expected = saved.factor.as_ref().ok_or(Error::Authentication)?;
                if expected.vault_id() != self.id {
                    return Err(Error::Authentication);
                }
                let kek = material.key_for(expected, *operation_id)?;
                let mut bytes = Zeroizing::new(saved.wrapped.to_vec());
                unseal(
                    &kek,
                    &saved.nonce,
                    &slot_aad(&self.id, &self.epoch, saved),
                    &mut bytes,
                )?;
                let mut key = Zeroizing::new([0; 32]);
                key.copy_from_slice(&bytes);
                key
            }
            _ => return Err(Error::Authentication),
        };
        let payload = self.authenticate_payload(&key)?;
        Ok((key, payload))
    }
    fn authenticate_payload(&self, key: &Key) -> Result<Bytes> {
        let mut tag = self.config_tag.to_vec();
        unseal(
            &key,
            &self.config_nonce,
            &self.bytes_without_config_tag(),
            &mut tag,
        )?;
        let mut payload = Zeroizing::new(self.ciphertext.clone());
        unseal(&key, &self.payload_nonce, &self.payload_aad(), &mut payload)?;
        Ok(payload)
    }
    fn decode(bytes: &[u8], expected: &[u8; 32]) -> Result<Self> {
        if bytes.len() > MAX_ENVELOPE {
            return Err(Error::Limit);
        }
        let mut r = Reader(bytes);
        if &r.array::<8>()? != MAGIC {
            return Err(Error::Invalid);
        }
        let id = r.array()?;
        if &id != expected {
            return Err(Error::Authentication);
        }
        let epoch = r.array()?;
        let generation = r.u64()?;
        let base = r.u64()?;
        if generation == 0
            || (generation == 1 && base != 0)
            || (generation > 1 && base != generation - 1)
        {
            return Err(Error::Invalid);
        }
        let mutation = r.array()?;
        let operation_nonce = r.array()?;
        let operation_tag = r.array()?;
        let clear = match r.byte()? {
            0 => Some(Zeroizing::new(r.array()?)),
            1 => None,
            _ => return Err(Error::Invalid),
        };
        let count = r.byte()? as usize;
        if count > MAX_SLOTS || (clear.is_some() && count != 0) || (clear.is_none() && count == 0) {
            return Err(Error::Invalid);
        }
        let mut slots: Vec<Slot> = Vec::with_capacity(count);
        for _ in 0..count {
            let id = r.array()?;
            if slots.iter().any(|s| s.id == id) {
                return Err(Error::Invalid);
            }
            let (salt, factor) = match (r.byte()?, r.byte()?) {
                (1, 0x13) => {
                    if r.u32()? != MEMORY_KIB || r.u32()? != PASSES || r.u32()? != LANES {
                        return Err(Error::Limit);
                    }
                    (r.array()?, None)
                }
                (kind @ (2 | 3), 1) => {
                    let len = u16::from_le_bytes(r.array()?) as usize;
                    if len == 0 || len > MAX_DESCRIPTOR_BYTES {
                        return Err(Error::Limit);
                    }
                    let descriptor = FactorDescriptor::decode(r.take(len)?)?;
                    if descriptor.kind() != kind
                        || descriptor.vault_id() != *expected
                        || descriptor.slot_id() != id
                    {
                        return Err(Error::Authentication);
                    }
                    ([0; 16], Some(descriptor))
                }
                _ => return Err(Error::Invalid),
            };
            slots.push(Slot {
                id,
                salt,
                factor,
                nonce: r.array()?,
                wrapped: r.array()?,
            });
        }
        let payload_nonce = r.array()?;
        let len = r.u32()? as usize;
        if !(16..=MAX_PAYLOAD + 16).contains(&len) {
            return Err(Error::Limit);
        }
        let ciphertext = r.take(len)?.to_vec();
        let config_nonce = r.array()?;
        let config_tag = r.array()?;
        if !r.0.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(Self {
            id,
            epoch,
            generation,
            base,
            mutation,
            operation_nonce,
            operation_tag,
            clear,
            slots,
            payload_nonce,
            ciphertext,
            config_nonce,
            config_tag,
        })
    }
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        if count > self.0.len() {
            return Err(Error::Invalid);
        }
        let (a, b) = self.0.split_at(count);
        self.0 = b;
        Ok(a)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Invalid)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }
}

fn io<T>(result: std::io::Result<T>) -> Result<T> {
    result.map_err(|_| Error::Io)
}
fn sync_dir(dir: &Path) -> Result<()> {
    io(File::open(dir).and_then(|file| file.sync_all()))
}
fn read(dir: &Path, name: &str) -> Result<Bytes> {
    crate::secret_store::private_dir(dir).map_err(|_| Error::Invalid)?;
    crate::secret_store::read_private(&dir.join(name), MAX_ENVELOPE)
        .map(Zeroizing::new)
        .map_err(|_| Error::Invalid)
}
fn exists(dir: &Path, name: &str) -> Result<bool> {
    match fs::symlink_metadata(dir.join(name)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Error::Io),
    }
}
fn lock(dir: &Path, create: bool) -> Result<File> {
    crate::secret_store::private_dir(dir).map_err(|_| Error::Invalid)?;
    let path = dir.join("LOCK");
    let file = if create {
        let file = io(OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path))?;
        io(file.sync_all())?;
        sync_dir(dir)?;
        file
    } else {
        crate::secret_store::open_private(&path).map_err(|_| Error::Invalid)?
    };
    file.try_lock().map_err(|_| Error::Busy)?;
    Ok(file)
}
/// Hold the existing vault lock against CURRENT selection while published
/// protected DATA is released. This opens no credential or mutation route.
pub(crate) fn current_read_lease(dir: &Path) -> crate::Result<File> {
    crate::secret_store::private_dir(dir)?;
    let path = dir.join("LOCK");
    let file = crate::secret_store::open_private(&path)?;
    file.try_lock_shared()
        .map_err(|_| crate::WalletError::Busy)?;
    crate::wallet_recovery_package::files::lease_current(&path, &file)?;
    Ok(file)
}
fn write_candidate(dir: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(test)]
    if FAIL_BEFORE_CANDIDATE.with(|flag| flag.replace(false)) {
        return Err(Error::Io);
    }
    let mut file = io(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("CANDIDATE")))?;
    io(file.write_all(bytes))?;
    io(file.sync_all())?;
    sync_dir(dir)?;
    // One shared test-only interruption boundary covers both initial creation
    // and mutations, after durable bytes and before any saved readback.
    #[cfg(test)]
    if INTERRUPT.with(|flag| flag.replace(false)) {
        return Err(Error::Pending);
    }
    Ok(())
}
fn select_candidate(dir: &Path) -> Result<()> {
    io(fs::rename(dir.join("CANDIDATE"), dir.join("CURRENT")))?;
    sync_dir(dir)
}
const INTENT: &str = "HARDWARE-INTENT";
const DESCRIPTOR: &str = "HARDWARE-DESCRIPTOR";
// Keep S03 filenames/bytes intact; S04 uses a distinct admitted mechanism magic.
fn passkey_pending(dir: &Path) -> Result<bool> {
    Ok(exists(dir, INTENT)? && read(dir, INTENT)?.starts_with(b"CECPKI01"))
}
fn write_once(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut file = io(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir.join(name)))?;
    io(file.write_all(bytes))?;
    io(file.sync_all())?;
    sync_dir(dir)
}
fn hardware_intent(
    id: [u8; 32],
    mutation: [u8; 32],
    generation: u64,
    slot: [u8; 16],
    operation: [u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"CECHWI01");
    out.extend_from_slice(&id);
    out.extend_from_slice(&mutation);
    out.extend_from_slice(&generation.to_le_bytes());
    out.extend_from_slice(&slot);
    out.extend_from_slice(&operation);
    out
}
fn factor_intent(
    passkey: bool,
    id: [u8; 32],
    mutation: [u8; 32],
    generation: u64,
    slot: [u8; 16],
    operation: [u8; 32],
) -> Vec<u8> {
    let mut bytes = hardware_intent(id, mutation, generation, slot, operation);
    if passkey {
        bytes[..8].copy_from_slice(b"CECPKI01");
    }
    bytes
}
fn require_descriptor_kind(dir: &Path, descriptor: &FactorDescriptor) -> Result<()> {
    let bytes = read(dir, INTENT)?;
    let prefix = if descriptor.kind() == 2 {
        b"CECHWI01"
    } else {
        b"CECPKI01"
    };
    if !bytes.starts_with(prefix) {
        return Err(Error::Pending);
    }
    Ok(())
}
fn require_hardware_intent(
    dir: &Path,
    id: [u8; 32],
    mutation: [u8; 32],
    generation: u64,
    slot: [u8; 16],
    operation: [u8; 32],
) -> Result<()> {
    let saved = read(dir, INTENT)?;
    let mut expected = hardware_intent(id, mutation, generation, slot, operation);
    if saved.starts_with(b"CECPKI01") {
        expected[..8].copy_from_slice(b"CECPKI01");
    }
    if saved.as_slice() != expected {
        return Err(Error::Pending);
    }
    Ok(())
}
fn finish_hardware_intent(dir: &Path) -> Result<()> {
    // Descriptor receipt is retained until selection has become durable.
    if exists(dir, DESCRIPTOR)? {
        io(fs::remove_file(dir.join(DESCRIPTOR)))?;
    }
    if exists(dir, INTENT)? {
        io(fs::remove_file(dir.join(INTENT)))?;
    }
    sync_dir(dir)
}
fn request_aad(envelope: &Envelope, change: &Change<'_>) -> Result<Bytes> {
    let mut out = Zeroizing::new(scope(&envelope.id, &envelope.epoch, 3));
    out.extend_from_slice(&envelope.base.to_le_bytes());
    out.extend_from_slice(&envelope.mutation);
    match change {
        Change::Payload(bytes) => {
            if bytes.len() > MAX_PAYLOAD {
                return Err(Error::Limit);
            }
            out.push(0);
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
        }
        Change::AddPassword { slot, password }
        | Change::ReplacePassword { slot, password }
        | Change::Protect { slot, password } => {
            password_limit(password)?;
            out.push(match change {
                Change::AddPassword { .. } => 1,
                Change::ReplacePassword { .. } => 2,
                _ => 4,
            });
            out.extend_from_slice(slot);
            out.extend_from_slice(&(password.len() as u16).to_le_bytes());
            out.extend_from_slice(password);
        }
        Change::RemovePassword { slot } => {
            out.push(3);
            out.extend_from_slice(slot);
        }
        Change::AddFactor { descriptor, .. } | Change::ProtectFactor { descriptor, .. } => {
            out.push(
                match (
                    matches!(change, Change::AddFactor { .. }),
                    descriptor.kind(),
                ) {
                    (true, 2) => 6,
                    (false, 2) => 7,
                    (true, _) => 9,
                    (false, _) => 10,
                },
            );
            out.extend_from_slice(&descriptor.encode());
        }
        Change::RemoveFactor { slot, .. } => {
            out.push(
                if matches!(change, Change::RemoveFactor { passkey: true, .. }) {
                    11
                } else {
                    8
                },
            );
            out.extend_from_slice(slot);
        }
        Change::Unprotect => out.push(5),
    }
    Ok(out)
}
fn verify_request(envelope: &Envelope, key: &Key, change: &Change<'_>) -> Result<()> {
    let mut tag = envelope.operation_tag.to_vec();
    unseal(
        key,
        &envelope.operation_nonce,
        &request_aad(envelope, change)?,
        &mut tag,
    )
}
fn candidate_open(
    candidate: &Envelope,
    current_key: &Key,
    change: &Change<'_>,
) -> Result<(Key, Bytes)> {
    match change {
        Change::AddPassword { slot, password }
        | Change::ReplacePassword { slot, password }
        | Change::Protect { slot, password } => candidate.unlock(&Unlock::Password {
            slot: *slot,
            password,
        }),
        Change::AddFactor {
            descriptor,
            enrollment,
            operation_id,
            readback,
            ..
        }
        | Change::ProtectFactor {
            descriptor,
            enrollment,
            operation_id,
            readback,
            ..
        } => {
            let saved = candidate
                .slots
                .iter()
                .find(|s| s.id == descriptor.slot_id())
                .and_then(|s| s.factor.as_ref())
                .ok_or(Error::Authentication)?;
            if saved != descriptor {
                return Err(Error::Authentication);
            }
            // Registration material is never used for saved-candidate readback.
            readback.check_current()?;
            let fresh = readback.authenticate(
                saved,
                candidate.generation,
                Sha256::digest(candidate.encode()).into(),
            )?;
            fresh.check_prior_observation(*enrollment)?;
            candidate.unlock_bound(&Unlock::Factor {
                material: fresh.borrowed(),
                operation_id: *operation_id,
            })
        }
        _ => Ok((
            Zeroizing::new(**current_key),
            candidate.authenticate_payload(current_key)?,
        )),
    }
}
// An enrollment credential alone must never authenticate a replacement payload
// or DEK for an interrupted add/replace. Bind the candidate to CURRENT too.
fn verify_continuation(
    old: &Envelope,
    new: &Envelope,
    old_key: &Key,
    new_key: &Key,
    old_payload: &[u8],
    new_payload: &[u8],
    change: &Change<'_>,
) -> Result<()> {
    let expected_payload = match change {
        Change::Payload(bytes) => *bytes,
        _ => old_payload,
    };
    if expected_payload != new_payload {
        return Err(Error::Authentication);
    }
    if !matches!(
        change,
        Change::Protect { .. } | Change::ProtectFactor { .. }
    ) && (**old_key != **new_key || old.epoch != new.epoch)
    {
        return Err(Error::Authentication);
    }
    let valid = match change {
        Change::Payload(_) => {
            old.clear.as_deref() == new.clear.as_deref() && old.slots == new.slots
        }
        Change::AddFactor { descriptor, .. } => {
            let slot = descriptor.slot_id();
            old.clear.is_none()
                && new.clear.is_none()
                && new.slots.len() == old.slots.len() + 1
                && new.slots[..old.slots.len()] == old.slots
                && new
                    .slots
                    .last()
                    .is_some_and(|s| s.id == slot && s.factor.as_ref() == Some(descriptor))
                && !old.slots.iter().any(|s| s.id == slot)
        }
        Change::ProtectFactor { descriptor, .. } => {
            old.clear.is_some()
                && new.clear.is_none()
                && old.epoch != new.epoch
                && **old_key != **new_key
                && new.slots.len() == 1
                && new.slots[0].factor.as_ref() == Some(descriptor)
        }
        Change::AddPassword { slot, .. } => {
            old.clear.is_none()
                && new.clear.is_none()
                && new.slots.len() == old.slots.len() + 1
                && new.slots[..old.slots.len()] == old.slots
                && new.slots.last().is_some_and(|s| s.id == *slot)
                && !old.slots.iter().any(|s| s.id == *slot)
        }
        Change::ReplacePassword { slot, .. } => {
            old.clear.is_none()
                && new.clear.is_none()
                && old.slots.len() == new.slots.len()
                && old
                    .slots
                    .iter()
                    .zip(&new.slots)
                    .all(|(a, b)| if a.id == *slot { b.id == *slot } else { a == b })
                && old.slots.iter().any(|s| s.id == *slot)
        }
        Change::RemovePassword { slot } | Change::RemoveFactor { slot, .. } => {
            old.clear.is_none()
                && new.clear.is_none()
                && old.slots.len() == new.slots.len() + 1
                && old
                    .slots
                    .iter()
                    .filter(|s| s.id != *slot)
                    .eq(new.slots.iter())
        }
        Change::Protect { slot, .. } => {
            old.clear.is_some()
                && new.clear.is_none()
                && old.epoch != new.epoch
                && **old_key != **new_key
                && new.slots.len() == 1
                && new.slots[0].id == *slot
        }
        Change::Unprotect => {
            old.clear.is_none()
                && new.clear.as_ref().is_some_and(|key| **key == **old_key)
                && new.slots.is_empty()
        }
    };
    if !valid {
        return Err(Error::Authentication);
    }
    Ok(())
}

fn validate_change(change: &Change<'_>) -> Result<()> {
    match change {
        Change::Payload(bytes) if bytes.len() > MAX_PAYLOAD => Err(Error::Limit),
        Change::AddPassword { password, .. }
        | Change::ReplacePassword { password, .. }
        | Change::Protect { password, .. } => password_limit(password),
        _ => Ok(()),
    }
}

impl Vault {
    pub(crate) fn create(
        dir: &Path,
        id: [u8; 32],
        payload: &[u8],
        protection: Protection<'_>,
    ) -> Result<Self> {
        Self::create_inner(dir, id, payload, protection, false)
    }
    /// Trusted original-master adoption may continue an empty pre-ciphertext
    /// directory with its retained LOCK. Saved candidates still require the
    /// exact authenticated resume API; this never replaces existing bytes.
    pub(crate) fn create_recovered(
        dir: &Path,
        id: [u8; 32],
        payload: &[u8],
        protection: Protection<'_>,
    ) -> Result<Self> {
        Self::create_inner(dir, id, payload, protection, true)
    }
    fn create_inner(
        dir: &Path,
        id: [u8; 32],
        payload: &[u8],
        protection: Protection<'_>,
        allow_empty_prefix: bool,
    ) -> Result<Self> {
        if payload.len() > MAX_PAYLOAD {
            return Err(Error::Limit);
        }
        if let Protection::Password { password, .. } = &protection {
            password_limit(password)?;
        }
        if dir.try_exists().map_err(|_| Error::Io)? {
            crate::secret_store::private_dir(dir).map_err(|_| Error::Invalid)?;
            if io(fs::read_dir(dir))?.next().is_some() {
                match &protection {
                    Protection::Factor {
                        enrollment,
                        operation_id,
                        ..
                    } => {
                        require_hardware_intent(
                            dir,
                            id,
                            [0; 32],
                            0,
                            enrollment.descriptor().slot_id(),
                            *operation_id,
                        )?;
                        if exists(dir, "CURRENT")? || exists(dir, "CANDIDATE")? {
                            return Err(Error::Pending);
                        }
                        for entry in io(fs::read_dir(dir))? {
                            let name = io(entry)?.file_name();
                            if name != "LOCK" && name != INTENT && name != DESCRIPTOR {
                                return Err(Error::Invalid);
                            }
                        }
                    }
                    _ if allow_empty_prefix => {
                        for entry in io(fs::read_dir(dir))? {
                            if io(entry)?.file_name() != "LOCK" {
                                return Err(Error::Pending);
                            }
                        }
                    }
                    _ => return Err(Error::Invalid),
                }
            }
        } else {
            crate::secret_store::create_private_dir(dir).map_err(|_| Error::Io)?;
        }
        let lock = lock(dir, !exists(dir, "LOCK")?)?;
        if let Protection::Factor {
            enrollment,
            operation_id,
            ..
        } = &protection
        {
            require_hardware_intent(
                dir,
                id,
                [0; 32],
                0,
                enrollment.descriptor().slot_id(),
                *operation_id,
            )?;
            if exists(dir, DESCRIPTOR)? {
                if read(dir, DESCRIPTOR)?.as_slice() != enrollment.descriptor().encode() {
                    return Err(Error::Pending);
                }
            } else {
                write_once(dir, DESCRIPTOR, &enrollment.descriptor().encode())?;
            }
        }
        let dek = Zeroizing::new(random()?);
        let mut envelope = Envelope {
            id,
            epoch: random()?,
            generation: 1,
            base: 0,
            mutation: match &protection {
                Protection::Factor {
                    enrollment: FactorMaterial::Passkey(_),
                    operation_id,
                    ..
                } => *operation_id,
                _ => [0; 32],
            },
            operation_nonce: random()?,
            operation_tag: [0; 16],
            clear: None,
            slots: Vec::new(),
            payload_nonce: [0; 24],
            ciphertext: Vec::new(),
            config_nonce: [0; 24],
            config_tag: [0; 16],
        };
        let unlock = match &protection {
            Protection::Unprotected => {
                envelope.clear = Some(Zeroizing::new(*dek));
                Unlock::Unprotected
            }
            Protection::Factor {
                enrollment,
                operation_id,
                ..
            } => {
                envelope.slots.push(make_hardware_slot(
                    &id,
                    &envelope.epoch,
                    &enrollment.descriptor(),
                    enrollment,
                    *operation_id,
                    &dek,
                )?);
                // This value is not used for the hardware readback below.
                Unlock::Unprotected
            }
            Protection::Password { slot, password } => {
                envelope
                    .slots
                    .push(make_slot(&id, &envelope.epoch, *slot, password, &dek)?);
                Unlock::Password {
                    slot: *slot,
                    password,
                }
            }
        };
        envelope.finish(&dek, payload)?;
        write_candidate(dir, &envelope.encode())?;
        // Verify the persisted envelope with the actual enrolled opening method.
        let saved = read(dir, "CANDIDATE")?;
        let persisted = Envelope::decode(&saved, &id)?;
        // The functional readback must recover the saved DEK, rather than retain
        // the original create key alongside the new assertion. Keep only its
        // one-way comparison value through this boundary.
        let expected_key = Sha256::digest(&*dek);
        drop(dek);
        drop(envelope);
        let (saved_key, saved_payload) = match &protection {
            Protection::Factor {
                enrollment,
                operation_id,
                readback,
                ..
            } => {
                let descriptor = persisted
                    .slots
                    .first()
                    .and_then(|s| s.factor.as_ref())
                    .ok_or(Error::Authentication)?;
                readback.check_current()?;
                let fresh = readback.authenticate(
                    descriptor,
                    persisted.generation,
                    Sha256::digest(&saved).into(),
                )?;
                fresh.check_prior_observation(Some(*enrollment))?;
                persisted.unlock_bound(&Unlock::Factor {
                    material: fresh.borrowed(),
                    operation_id: *operation_id,
                })?
            }
            _ => persisted.unlock(&unlock)?,
        };
        if Sha256::digest(&*saved_key) != expected_key || saved_payload.as_slice() != payload {
            return Err(Error::Authentication);
        }
        if let Protection::Factor {
            enrollment,
            operation_id,
            readback,
        } = &protection
        {
            readback.check_current()?;
            require_hardware_intent(
                dir,
                id,
                [0; 32],
                0,
                enrollment.descriptor().slot_id(),
                *operation_id,
            )?;
            if read(dir, DESCRIPTOR)?.as_slice() != enrollment.descriptor().encode() {
                return Err(Error::Pending);
            }
        }
        let held = io(lock.metadata())?;
        let named = io(fs::symlink_metadata(dir.join("LOCK")))?;
        if (held.dev(), held.ino()) != (named.dev(), named.ino())
            || !named.is_file()
            || named.file_type().is_symlink()
            || named.nlink() != 1
        {
            return Err(Error::Stale);
        }
        if read(dir, "CANDIDATE")?.as_slice() != saved.as_slice() {
            return Err(Error::Stale);
        }
        select_candidate(dir)?;
        if matches!(protection, Protection::Factor { .. }) {
            finish_hardware_intent(dir)?;
        }
        Ok(Self {
            dir: dir.to_owned(),
            lock,
            selected_hash: Sha256::digest(&saved).into(),
            envelope: persisted,
            dek: saved_key,
            payload: saved_payload,
        })
    }
    /// Complete the exact original password/unprotected create ciphertext.
    /// Factor creates retain their independent registration/readback protocol.
    pub(crate) fn resume_created_original(
        dir: &Path,
        id: [u8; 32],
        current: Unlock<'_>,
        validate: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<Self> {
        if matches!(current, Unlock::Factor { .. }) {
            return Err(Error::Authentication);
        }
        let lock = lock(dir, false)?;
        let candidate = exists(dir, "CANDIDATE")?;
        if candidate && exists(dir, "CURRENT")? {
            return Err(Error::Pending);
        }
        for entry in io(fs::read_dir(dir))? {
            let name = io(entry)?.file_name();
            if name != "LOCK" && name != "CANDIDATE" && name != "CURRENT" {
                return Err(Error::Pending);
            }
        }
        let name = if candidate { "CANDIDATE" } else { "CURRENT" };
        let raw = read(dir, name)?;
        let saved = Envelope::decode(&raw, &id)?;
        let shape = match &current {
            Unlock::Unprotected => saved.clear.is_some() && saved.slots.is_empty(),
            Unlock::Password { slot, .. } => {
                saved.clear.is_none() && saved.slots.len() == 1 && saved.slots[0].id == *slot
            }
            Unlock::Factor { .. } => false,
        };
        if saved.base != 0
            || saved.generation != 1
            || saved.mutation != [0; 32]
            || !shape
            || saved.slots.iter().any(|s| s.factor.is_some())
        {
            return Err(Error::Stale);
        }
        let (dek, payload) = saved.unlock_bound(&current)?;
        validate(&payload)?;
        let held = io(lock.metadata())?;
        let named = io(fs::symlink_metadata(dir.join("LOCK")))?;
        if (held.dev(), held.ino()) != (named.dev(), named.ino())
            || !named.is_file()
            || named.file_type().is_symlink()
            || named.nlink() != 1
            || read(dir, name)?.as_slice() != raw.as_slice()
            || (candidate && exists(dir, "CURRENT")?)
            || (!candidate && exists(dir, "CANDIDATE")?)
        {
            return Err(Error::Stale);
        }
        if candidate {
            select_candidate(dir)?;
        } else {
            sync_dir(dir)?;
        }
        Ok(Self {
            dir: dir.into(),
            lock,
            selected_hash: Sha256::digest(&*raw).into(),
            envelope: saved,
            dek,
            payload,
        })
    }
    /// Authenticate and select only an original saved hardware create. No
    /// payload, request, salts or DEK are generated on this continuation path.
    /// A failure leaves the exact saved bytes and reservation in place.
    pub(crate) fn resume_created_hardware(
        dir: &Path,
        id: [u8; 32],
        slot: [u8; 16],
        operation: [u8; 32],
        readback: &dyn HardwareReadback,
        validate: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<Self> {
        if operation == [0; 32] {
            return Err(Error::Invalid);
        }
        let lock = lock(dir, false)?;
        let candidate = exists(dir, "CANDIDATE")?;
        if candidate && exists(dir, "CURRENT")? {
            return Err(Error::Pending);
        }
        let name = if candidate { "CANDIDATE" } else { "CURRENT" };
        let raw = read(dir, name)?;
        let saved = Envelope::decode(&raw, &id)?;
        if saved.base != 0
            || saved.generation != 1
            || saved.mutation != [0; 32]
            || saved.clear.is_some()
            || saved.slots.len() != 1
            || saved.slots[0].id != slot
        {
            return Err(Error::Stale);
        }
        let descriptor = saved.slots[0]
            .factor
            .as_ref()
            .ok_or(Error::Authentication)?;
        let FactorDescriptor::Hardware(hardware) = descriptor else {
            return Err(Error::Authentication);
        };
        if candidate || exists(dir, INTENT)? {
            require_hardware_intent(dir, id, [0; 32], 0, slot, operation)?;
            require_descriptor_kind(dir, descriptor)?;
            if read(dir, DESCRIPTOR)?.as_slice() != descriptor.encode() {
                return Err(Error::Pending);
            }
        }
        readback.check_current()?;
        let fresh = readback.authenticate(hardware)?;
        let unlocked = saved.unlock_bound(&Unlock::Factor {
            material: FactorMaterial::Hardware(&fresh),
            operation_id: operation,
        });
        fresh.retire();
        let (dek, payload) = unlocked?;
        validate(&payload)?;
        readback.check_current()?;
        let held = io(lock.metadata())?;
        let named = io(fs::symlink_metadata(dir.join("LOCK")))?;
        if (held.dev(), held.ino()) != (named.dev(), named.ino())
            || !named.is_file()
            || named.file_type().is_symlink()
            || named.nlink() != 1
            || read(dir, name)?.as_slice() != raw.as_slice()
            || (candidate && exists(dir, "CURRENT")?)
            || (!candidate && exists(dir, "CANDIDATE")?)
        {
            return Err(Error::Stale);
        }
        if candidate {
            require_hardware_intent(dir, id, [0; 32], 0, slot, operation)?;
            require_descriptor_kind(dir, descriptor)?;
            if read(dir, DESCRIPTOR)?.as_slice() != descriptor.encode() {
                return Err(Error::Pending);
            }
            select_candidate(dir)?;
        }
        if exists(dir, INTENT)? {
            finish_hardware_intent(dir)?;
        }
        Ok(Self {
            dir: dir.into(),
            lock,
            selected_hash: Sha256::digest(&*raw).into(),
            envelope: saved,
            dek,
            payload,
        })
    }
    /// Complete only the original saved S04 create. Fresh decryption owns the
    /// saved envelope and payload; roots and candidate bytes are never rebuilt.
    pub(crate) fn resume_created_passkey(
        dir: &Path,
        id: [u8; 32],
        slot: [u8; 16],
        operation: [u8; 32],
        readback: &dyn PasskeyReadback,
        validate: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<Self> {
        if operation == [0; 32] {
            return Err(Error::Invalid);
        }
        let lock = lock(dir, false)?;
        let candidate = exists(dir, "CANDIDATE")?;
        if candidate && exists(dir, "CURRENT")? {
            return Err(Error::Pending);
        }
        let name = if candidate { "CANDIDATE" } else { "CURRENT" };
        let raw = read(dir, name)?;
        let saved = Envelope::decode(&raw, &id)?;
        if saved.base != 0
            || saved.generation != 1
            || saved.mutation != operation
            || saved.clear.is_some()
            || saved.slots.len() != 1
            || saved.slots[0].id != slot
        {
            return Err(Error::Stale);
        }
        let descriptor = saved.slots[0]
            .factor
            .as_ref()
            .ok_or(Error::Authentication)?;
        let FactorDescriptor::Passkey(passkey) = descriptor else {
            return Err(Error::Authentication);
        };
        if candidate || exists(dir, INTENT)? {
            require_hardware_intent(dir, id, [0; 32], 0, slot, operation)?;
            require_descriptor_kind(dir, descriptor)?;
            if read(dir, DESCRIPTOR)?.as_slice() != descriptor.encode() {
                return Err(Error::Pending);
            }
        }
        readback.check_current()?;
        let fresh =
            readback.authenticate_bound(passkey, saved.generation, Sha256::digest(&*raw).into())?;
        let (dek, payload) = saved.unlock_bound(&Unlock::Factor {
            material: FactorMaterial::Passkey(&fresh),
            operation_id: operation,
        })?;
        fresh.retire();
        validate(&payload)?;
        readback.check_current()?;
        let held = io(lock.metadata())?;
        let named = io(fs::symlink_metadata(dir.join("LOCK")))?;
        if (held.dev(), held.ino()) != (named.dev(), named.ino())
            || !named.is_file()
            || named.file_type().is_symlink()
            || named.nlink() != 1
            || read(dir, name)?.as_slice() != raw.as_slice()
            || (candidate && exists(dir, "CURRENT")?)
            || (!candidate && exists(dir, "CANDIDATE")?)
        {
            return Err(Error::Stale);
        }
        if candidate {
            require_hardware_intent(dir, id, [0; 32], 0, slot, operation)?;
            require_descriptor_kind(dir, descriptor)?;
            if read(dir, DESCRIPTOR)?.as_slice() != descriptor.encode() {
                return Err(Error::Pending);
            }
            select_candidate(dir)?;
        }
        if exists(dir, INTENT)? {
            finish_hardware_intent(dir)?;
        }
        Ok(Self {
            dir: dir.into(),
            lock,
            selected_hash: Sha256::digest(&*raw).into(),
            envelope: saved,
            dek,
            payload,
        })
    }
    pub(crate) fn open(dir: &Path, id: [u8; 32], unlock: Unlock<'_>) -> Result<Self> {
        Self::open_inner(dir, id, &unlock, false)
    }
    /// Trusted initialization continuation only: authenticate CURRENT while
    /// retaining a pending candidate for typed, phase-bound validation. This
    /// never selects CANDIDATE and cannot initialize a missing CURRENT.
    pub(crate) fn open_for_initialization_resume(
        dir: &Path,
        id: [u8; 32],
        current: Unlock<'_>,
    ) -> Result<Self> {
        Self::open_inner(dir, id, &current, true)
    }
    fn open_inner(
        dir: &Path,
        id: [u8; 32],
        unlock: &Unlock<'_>,
        allow_pending: bool,
    ) -> Result<Self> {
        let lock = lock(dir, false)?;
        if !allow_pending && (exists(dir, "CANDIDATE")? || passkey_pending(dir)?) {
            return Err(Error::Pending);
        }
        let selected = read(dir, "CURRENT")?;
        let envelope = Envelope::decode(&selected, &id)?;
        let (dek, payload) = envelope.unlock_bound(unlock)?;
        Ok(Self {
            dir: dir.to_owned(),
            lock,
            selected_hash: Sha256::digest(&selected).into(),
            envelope,
            dek,
            payload,
        })
    }
    /// Exact continuation only. A missing CURRENT is never initialized here.
    pub(crate) fn resume(
        dir: &Path,
        id: [u8; 32],
        mutation: [u8; 32],
        expected_generation: u64,
        current: Unlock<'_>,
        change: Change<'_>,
    ) -> Result<Self> {
        let mut vault = Self::open_inner(dir, id, &current, true)?;
        vault.apply(mutation, expected_generation, current, change)?;
        Ok(vault)
    }
    /// A native restart continuation must find the original candidate or its
    /// already selected result. It cannot turn an absent attempt into a write.
    pub(crate) fn resume_retained(
        dir: &Path,
        id: [u8; 32],
        mutation: [u8; 32],
        expected_generation: u64,
        current: Unlock<'_>,
        change: Change<'_>,
    ) -> Result<Self> {
        let mut vault = Self::open_inner(dir, id, &current, true)?;
        vault.resume_retained_change(mutation, expected_generation, current, change)?;
        Ok(vault)
    }

    pub(crate) fn resume_retained_change(
        &mut self,
        mutation: [u8; 32],
        expected_generation: u64,
        current: Unlock<'_>,
        change: Change<'_>,
    ) -> Result<()> {
        if !exists(&self.dir, "CANDIDATE")?
            && (self.envelope.mutation != mutation || self.envelope.base != expected_generation)
        {
            return Err(Error::Stale);
        }
        self.apply(mutation, expected_generation, current, change)
    }
    /// Identity lookup under the selected Vault lock. The identity is a hint
    /// until the typed resume verifies the candidate and its exact payload.
    pub(crate) fn pending_payload_mutation(&self) -> Result<Option<[u8; 32]>> {
        self.check_lock()?;
        if !exists(&self.dir, "CANDIDATE")? {
            return Ok(None);
        }
        let raw = read(&self.dir, "CANDIDATE")?;
        let candidate = Envelope::decode(&raw, &self.envelope.id)?;
        Ok(Some(candidate.mutation))
    }

    /// Resume only an exact payload mutation. The trusted typed caller owns
    /// initialization-phase and identity checks; it sees authenticated bytes
    /// before the shared exact mutation path can select the candidate.
    pub(crate) fn resume_payload(
        &mut self,
        mutation: [u8; 32],
        expected_generation: u64,
        current: Unlock<'_>,
        validate: impl FnOnce(&[u8], &[u8]) -> Result<()>,
    ) -> Result<()> {
        if mutation == [0; 32] {
            return Err(Error::Invalid);
        }
        let next = expected_generation.checked_add(1).ok_or(Error::Limit)?;
        let (selected, current_key, current_payload) = self.current_authenticated(&current)?;
        let candidate_payload = if exists(&self.dir, "CANDIDATE")? {
            if selected.generation != expected_generation {
                return Err(Error::Stale);
            }
            let raw = read(&self.dir, "CANDIDATE")?;
            let candidate = Envelope::decode(&raw, &selected.id)?;
            if candidate.mutation != mutation
                || candidate.base != expected_generation
                || candidate.generation != next
            {
                return Err(Error::Pending);
            }
            let payload = candidate.authenticate_payload(&current_key)?;
            let change = Change::Payload(&payload);
            verify_request(&candidate, &current_key, &change)?;
            verify_continuation(
                &selected,
                &candidate,
                &current_key,
                &current_key,
                &current_payload,
                &payload,
                &change,
            )?;
            payload
        } else {
            if selected.mutation != mutation
                || selected.base != expected_generation
                || selected.generation != next
            {
                return Err(Error::Stale);
            }
            verify_request(&selected, &current_key, &Change::Payload(&current_payload))?;
            Zeroizing::new(current_payload.to_vec())
        };
        validate(&current_payload, &candidate_payload)?;
        self.apply(
            mutation,
            expected_generation,
            current,
            Change::Payload(&candidate_payload),
        )?;
        // The original rename may have succeeded before its directory sync
        // reported an error. Confirm durability on exact selected replay.
        sync_dir(&self.dir)
    }
    #[cfg(test)]
    pub(crate) fn begin_hardware_create(
        dir: &Path,
        id: [u8; 32],
        slot: [u8; 16],
        operation: [u8; 32],
    ) -> Result<()> {
        Self::begin_factor_create(false, dir, id, slot, operation)
    }
    #[cfg(test)]
    pub(crate) fn begin_hardware_enrollment(
        &self,
        mutation: [u8; 32],
        generation: u64,
        slot: [u8; 16],
        operation: [u8; 32],
    ) -> Result<()> {
        self.begin_factor_enrollment(false, mutation, generation, slot, operation)
    }
    pub(crate) fn locked_context(
        dir: &Path,
        id: [u8; 32],
        candidate: bool,
    ) -> Result<(u64, [u8; 32])> {
        let raw = read(dir, if candidate { "CANDIDATE" } else { "CURRENT" })?;
        let envelope = Envelope::decode(&raw, &id)?;
        Ok((envelope.generation, Sha256::digest(raw).into()))
    }
    pub(crate) fn intent_context(
        dir: &Path,
        id: [u8; 32],
        slot: [u8; 16],
        operation: [u8; 32],
    ) -> Result<(u64, [u8; 32])> {
        require_hardware_intent(dir, id, [0; 32], 0, slot, operation)?;
        let bytes = read(dir, INTENT)?;
        if !bytes.starts_with(b"CECPKI01") {
            return Err(Error::Pending);
        }
        Ok((0, Sha256::digest(bytes).into()))
    }
    pub(crate) fn begin_factor_create(
        passkey: bool,
        dir: &Path,
        id: [u8; 32],
        slot: [u8; 16],
        operation: [u8; 32],
    ) -> Result<()> {
        if operation == [0; 32] || dir.try_exists().map_err(|_| Error::Io)? {
            return Err(Error::Invalid);
        }
        crate::secret_store::create_private_dir(dir).map_err(|_| Error::Io)?;
        let _lock = lock(dir, true)?;
        write_once(
            dir,
            INTENT,
            &factor_intent(passkey, id, [0; 32], 0, slot, operation),
        )
    }
    /// Reserve the exact approved local reuse and persist its fresh descriptor
    /// before any assertion. This performs no registration. The portable
    /// descriptor must come from authenticated package contents; parsing it is
    /// not evidence of its authority. Reentry returns only the original receipt.
    pub(crate) fn prepare_hardware_reuse_create(
        dir: &Path,
        id: [u8; 32],
        package: &crate::native_hardware::PackageHardwareDescriptor,
        slot: [u8; 16],
        operation: [u8; 32],
    ) -> Result<HardwareDescriptor> {
        if id == [0; 32] || slot == [0; 16] || operation == [0; 32] {
            return Err(Error::Invalid);
        }
        // Validate the source and destination metadata before creating files.
        let fresh = package.reuse_for_local(id, slot)?;
        if dir.try_exists().map_err(|_| Error::Io)? {
            crate::secret_store::private_dir(dir).map_err(|_| Error::Invalid)?;
        } else {
            crate::secret_store::create_private_dir(dir).map_err(|_| Error::Io)?;
        }
        let _lease = lock(dir, !exists(dir, "LOCK")?)?;
        for entry in io(fs::read_dir(dir))? {
            let name = io(entry)?.file_name();
            if name != "LOCK" && name != INTENT && name != DESCRIPTOR {
                return Err(Error::Pending);
            }
        }
        if exists(dir, INTENT)? {
            require_hardware_intent(dir, id, [0; 32], 0, slot, operation)?;
            require_descriptor_kind(dir, &FactorDescriptor::Hardware(fresh.clone()))?;
        } else {
            if exists(dir, DESCRIPTOR)? {
                return Err(Error::Pending);
            }
            write_once(
                dir,
                INTENT,
                &hardware_intent(id, [0; 32], 0, slot, operation),
            )?;
        }
        if exists(dir, DESCRIPTOR)? {
            let FactorDescriptor::Hardware(saved) =
                Self::locked_enrollment_descriptor(dir, id, [0; 32], 0, slot, operation)?
            else {
                return Err(Error::Authentication);
            };
            if !package.matches_local_credential(&saved)? {
                return Err(Error::Authentication);
            }
            return Ok(saved);
        }
        write_once(dir, DESCRIPTOR, &fresh.encode())?;
        Ok(fresh)
    }
    /// Registered credential continuation is eligible only before any custody
    /// payload has been written. The returned descriptor confers no authority.
    pub(crate) fn preflight_registered_hardware_create(
        dir: &Path,
        id: [u8; 32],
        slot: [u8; 16],
        operation: [u8; 32],
    ) -> Result<FactorDescriptor> {
        let lease = lock(dir, false)?;
        for entry in io(fs::read_dir(dir))? {
            let name = io(entry)?.file_name();
            if name != "LOCK" && name != INTENT && name != DESCRIPTOR {
                return Err(Error::Pending);
            }
        }
        let descriptor = Self::locked_enrollment_descriptor(dir, id, [0; 32], 0, slot, operation)?;
        let held = io(lease.metadata())?;
        let named = io(fs::symlink_metadata(dir.join("LOCK")))?;
        if (held.dev(), held.ino()) != (named.dev(), named.ino())
            || !named.is_file()
            || named.file_type().is_symlink()
            || named.nlink() != 1
        {
            return Err(Error::Stale);
        }
        Ok(descriptor)
    }
    pub(crate) fn record_hardware_create_descriptor(
        dir: &Path,
        id: [u8; 32],
        descriptor: &FactorDescriptor,
        operation: [u8; 32],
    ) -> Result<()> {
        let _lease = lock(dir, false)?;
        require_hardware_intent(dir, id, [0; 32], 0, descriptor.slot_id(), operation)?;
        require_descriptor_kind(dir, descriptor)?;
        if descriptor.vault_id() != id || exists(dir, "CURRENT")? || exists(dir, "CANDIDATE")? {
            return Err(Error::Pending);
        }
        if exists(dir, DESCRIPTOR)? {
            if read(dir, DESCRIPTOR)?.as_slice() != descriptor.encode() {
                return Err(Error::Pending);
            }
            return Ok(());
        }
        write_once(dir, DESCRIPTOR, &descriptor.encode())
    }
    pub(crate) fn locked_enrollment_descriptor(
        dir: &Path,
        id: [u8; 32],
        mutation: [u8; 32],
        generation: u64,
        slot: [u8; 16],
        operation: [u8; 32],
    ) -> Result<FactorDescriptor> {
        require_hardware_intent(dir, id, mutation, generation, slot, operation)?;
        let descriptor = FactorDescriptor::decode(&read(dir, DESCRIPTOR)?)?;
        require_descriptor_kind(dir, &descriptor)?;
        if descriptor.vault_id() != id || descriptor.slot_id() != slot {
            return Err(Error::Authentication);
        }
        Ok(descriptor)
    }
    pub(crate) fn abandon_hardware_create(
        dir: &Path,
        id: [u8; 32],
        slot: [u8; 16],
        operation: [u8; 32],
    ) -> Result<()> {
        let lease = lock(dir, false)?;
        require_hardware_intent(dir, id, [0; 32], 0, slot, operation)?;
        for entry in io(fs::read_dir(dir))? {
            let name = io(entry)?.file_name();
            if name != "LOCK" && name != INTENT {
                return Err(Error::Pending);
            }
        }
        let held = io(lease.metadata())?;
        let named = io(fs::symlink_metadata(dir.join("LOCK")))?;
        if (held.dev(), held.ino()) != (named.dev(), named.ino()) {
            return Err(Error::Stale);
        }
        io(fs::remove_file(dir.join(INTENT)))?;
        io(fs::remove_file(dir.join("LOCK")))?;
        sync_dir(dir)?;
        io(fs::remove_dir(dir))?;
        sync_dir(dir.parent().ok_or(Error::Invalid)?)
    }
    pub(crate) fn begin_factor_enrollment(
        &self,
        passkey: bool,
        mutation: [u8; 32],
        generation: u64,
        slot: [u8; 16],
        operation: [u8; 32],
    ) -> Result<()> {
        if mutation == [0; 32] || operation == [0; 32] || generation != self.generation() {
            return Err(Error::Stale);
        }
        self.is_protected()?;
        if self.envelope.slots.len() >= MAX_SLOTS
            || self.envelope.slots.iter().any(|saved| saved.id == slot)
        {
            return Err(Error::Invalid);
        }
        if exists(&self.dir, INTENT)? {
            return Err(Error::Pending);
        }
        write_once(
            &self.dir,
            INTENT,
            &factor_intent(
                passkey,
                self.envelope.id,
                mutation,
                generation,
                slot,
                operation,
            ),
        )
    }
    pub(crate) fn record_hardware_descriptor(
        &self,
        mutation: [u8; 32],
        generation: u64,
        descriptor: &FactorDescriptor,
        operation: [u8; 32],
    ) -> Result<()> {
        self.check_lock()?;
        require_hardware_intent(
            &self.dir,
            self.envelope.id,
            mutation,
            generation,
            descriptor.slot_id(),
            operation,
        )?;
        require_descriptor_kind(&self.dir, descriptor)?;
        if descriptor.vault_id() != self.envelope.id {
            return Err(Error::Authentication);
        }
        if exists(&self.dir, DESCRIPTOR)? {
            if read(&self.dir, DESCRIPTOR)?.as_slice() != descriptor.encode() {
                return Err(Error::Pending);
            }
            return Ok(());
        }
        write_once(&self.dir, DESCRIPTOR, &descriptor.encode())
    }
    /// Only an explicitly certain no-creation provider outcome permits clearing.
    pub(crate) fn cancel_hardware_enrollment(
        &self,
        mutation: [u8; 32],
        generation: u64,
        slot: [u8; 16],
        operation: [u8; 32],
    ) -> Result<()> {
        self.check_lock()?;
        require_hardware_intent(
            &self.dir,
            self.envelope.id,
            mutation,
            generation,
            slot,
            operation,
        )?;
        if exists(&self.dir, DESCRIPTOR)? || exists(&self.dir, "CANDIDATE")? {
            return Err(Error::Pending);
        }
        finish_hardware_intent(&self.dir)
    }
    /// Bounded untrusted metadata only. A later actual unwrap authenticates it.
    pub(crate) fn locked_hardware_descriptor(
        dir: &Path,
        id: [u8; 32],
        slot: [u8; 16],
        candidate: bool,
    ) -> Result<FactorDescriptor> {
        let envelope = Envelope::decode(
            &read(dir, if candidate { "CANDIDATE" } else { "CURRENT" })?,
            &id,
        )?;
        envelope
            .slots
            .into_iter()
            .find(|s| s.id == slot)
            .and_then(|s| s.factor)
            .ok_or(Error::Authentication)
    }
    /// Exact retained mutation projection. CURRENT is eligible only as the
    /// already-selected result of this same mutation, never an opening fallback.
    pub(crate) fn locked_resume_descriptor(
        dir: &Path,
        id: [u8; 32],
        mutation: [u8; 32],
        generation: u64,
        slot: [u8; 16],
    ) -> Result<FactorDescriptor> {
        if mutation == [0; 32] {
            return Err(Error::Invalid);
        }
        let raw = read(
            dir,
            if exists(dir, "CANDIDATE")? {
                "CANDIDATE"
            } else {
                "CURRENT"
            },
        )?;
        let saved = Envelope::decode(&raw, &id)?;
        if saved.mutation != mutation
            || saved.base != generation
            || saved.generation != generation.checked_add(1).ok_or(Error::Limit)?
        {
            return Err(Error::Stale);
        }
        saved
            .slots
            .into_iter()
            .find(|s| s.id == slot)
            .and_then(|s| s.factor)
            .ok_or(Error::Authentication)
    }
    pub(crate) fn hardware_descriptor(&self, slot: [u8; 16]) -> Result<FactorDescriptor> {
        self.is_protected()?;
        self.envelope
            .slots
            .iter()
            .find(|s| s.id == slot)
            .and_then(|s| s.factor.clone())
            .ok_or(Error::Authentication)
    }
    #[cfg(test)]
    pub(crate) fn custody_identity(&self) -> ([u8; 16], [u8; 32]) {
        (self.envelope.epoch, Sha256::digest(&*self.dek).into())
    }
    #[cfg(test)]
    pub(crate) fn method_inventory(&self) -> Result<Vec<([u8; 16], u8)>> {
        self.check_lock()?;
        self.is_protected()?;
        Ok(self
            .envelope
            .slots
            .iter()
            .map(|slot| {
                (
                    slot.id,
                    slot.factor.as_ref().map_or(1, FactorDescriptor::kind),
                )
            })
            .collect())
    }
    #[cfg(all(
        test,
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        feature = "local-fault-tests"
    ))]
    pub(crate) fn audit_selected_password(
        &self,
        slot: [u8; 16],
        replacement: Option<&[u8]>,
    ) -> Result<SelectedPasswordAudit> {
        if !self.is_protected()? {
            return Err(Error::Authentication);
        }
        let method_inventory = self.method_inventory()?;
        if method_inventory.as_slice() != [(slot, 1)] {
            return Err(Error::Authentication);
        }
        if let Some(password) = replacement {
            verify_request(
                &self.envelope,
                &self.dek,
                &Change::ReplacePassword { slot, password },
            )?;
        }
        Ok(SelectedPasswordAudit {
            generation: self.envelope.generation,
            base_generation: self.envelope.base,
            mutation_id: self.envelope.mutation,
            password_slot: slot,
            slot_count: method_inventory.len(),
            current_sha256: self.selected_hash,
        })
    }

    pub(crate) fn generation(&self) -> u64 {
        self.envelope.generation
    }
    /// A bounded public-envelope selection pin, containing no key or lease.
    /// It detects external CURRENT changes, pending mutation and lock loss
    /// without another password derivation on each interactive operation.
    pub(crate) fn configuration_check(
        &self,
    ) -> Result<std::sync::Arc<dyn Fn() -> bool + Send + Sync>> {
        self.is_protected()?;
        let directory = self.dir.clone();
        let selected = self.selected_hash;
        let metadata = io(self.lock.metadata())?;
        let identity = (metadata.dev(), metadata.ino());
        Ok(std::sync::Arc::new(move || {
            let check = || -> Result<bool> {
                crate::secret_store::private_dir(&directory).map_err(|_| Error::Invalid)?;
                let lock = io(fs::symlink_metadata(directory.join("LOCK")))?;
                if !lock.is_file()
                    || lock.file_type().is_symlink()
                    || lock.nlink() != 1
                    || (lock.dev(), lock.ino()) != identity
                    || exists(&directory, "CANDIDATE")?
                    || passkey_pending(&directory)?
                {
                    return Ok(false);
                }
                Ok(<[u8; 32]>::from(Sha256::digest(read(&directory, "CURRENT")?)) == selected)
            };
            check().unwrap_or(false)
        }))
    }
    pub(crate) fn is_protected(&self) -> Result<bool> {
        self.check_lock()?;
        if exists(&self.dir, "CANDIDATE")? {
            return Err(Error::Pending);
        }
        self.selected_is_protected()
    }
    fn selected_is_protected(&self) -> Result<bool> {
        let raw = read(&self.dir, "CURRENT")?;
        if <[u8; 32]>::from(Sha256::digest(&raw)) != self.selected_hash {
            return Err(Error::Stale);
        }
        Ok(self.envelope.clear.is_none())
    }
    pub(crate) fn payload(&self) -> &[u8] {
        &self.payload
    }
    #[cfg(feature = "wallet-accounts-candidate")]
    pub(crate) fn confirm_selected_durable(&self) -> Result<()> {
        if !self.is_protected()? {
            return Err(Error::Authentication);
        }
        sync_dir(&self.dir)
    }
    #[cfg(feature = "wallet-accounts-candidate")]
    pub(crate) fn derive_external_swap_record_key(&self) -> Result<Key> {
        self.check_lock()?;
        if !self.selected_is_protected()? {
            return Err(Error::Authentication);
        }
        let mut key = Zeroizing::new([0; 32]);
        hkdf::Hkdf::<Sha256>::new(Some(&self.envelope.id), &*self.dek)
            .expand(b"CEC-W21-S07-EXTERNAL-SWAP-CUSTODY-v1", &mut *key)
            .map_err(|_| Error::Authentication)?;
        Ok(key)
    }
    fn check_lock(&self) -> Result<()> {
        crate::secret_store::private_dir(&self.dir).map_err(|_| Error::Invalid)?;
        let saved = io(self.lock.metadata())?;
        let named = io(fs::symlink_metadata(self.dir.join("LOCK")))?;
        if saved.dev() != named.dev()
            || saved.ino() != named.ino()
            || named.nlink() != 1
            || !named.is_file()
            || named.file_type().is_symlink()
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    fn current_authenticated(&self, current: &Unlock<'_>) -> Result<(Envelope, Key, Bytes)> {
        self.check_lock()?;
        let raw = read(&self.dir, "CURRENT")?;
        if <[u8; 32]>::from(Sha256::digest(&raw)) != self.selected_hash {
            return Err(Error::Stale);
        }
        let selected = Envelope::decode(&raw, &self.envelope.id)?;
        let (key, payload) = selected.unlock(current)?;
        Ok((selected, key, payload))
    }
    /// Fresh CURRENT factor verification under this handle's stable lease.
    /// Pending writes guard effectful users; `resume` is the sole continuation.
    pub(crate) fn authenticate_current(&self, current: Unlock<'_>) -> Result<()> {
        if exists(&self.dir, "CANDIDATE")? {
            return Err(Error::Pending);
        }
        self.current_authenticated(&current).map(|_| ())
    }
    pub(crate) fn apply(
        &mut self,
        mutation: [u8; 32],
        expected_generation: u64,
        current: Unlock<'_>,
        change: Change<'_>,
    ) -> Result<()> {
        validate_change(&change)?;
        if mutation == [0; 32] {
            return Err(Error::Invalid);
        }
        let (selected, current_key, current_payload) = self.current_authenticated(&current)?;
        if selected.mutation == mutation && selected.base == expected_generation {
            if exists(&self.dir, "CANDIDATE")? {
                return Err(Error::Pending);
            }
            verify_request(&selected, &current_key, &change)?;
            if exists(&self.dir, INTENT)? {
                if let Change::AddFactor {
                    descriptor,
                    operation_id,
                    ..
                }
                | Change::ProtectFactor {
                    descriptor,
                    operation_id,
                    ..
                } = &change
                {
                    self.require_owned_hardware_intent(
                        mutation,
                        expected_generation,
                        descriptor,
                        *operation_id,
                    )?;
                    finish_hardware_intent(&self.dir)?;
                } else {
                    return Err(Error::Pending);
                }
            }
            return Ok(());
        }
        if exists(&self.dir, INTENT)? {
            match &change {
                Change::AddFactor {
                    descriptor,
                    operation_id,
                    ..
                }
                | Change::ProtectFactor {
                    descriptor,
                    operation_id,
                    ..
                } => {
                    require_hardware_intent(
                        &self.dir,
                        self.envelope.id,
                        mutation,
                        expected_generation,
                        descriptor.slot_id(),
                        *operation_id,
                    )?;
                    self.record_hardware_descriptor(
                        mutation,
                        expected_generation,
                        descriptor,
                        *operation_id,
                    )?;
                }
                _ => return Err(Error::Pending),
            }
        } else if matches!(
            change,
            Change::AddFactor { .. } | Change::ProtectFactor { .. }
        ) {
            return Err(Error::Pending);
        }
        if selected.generation != expected_generation {
            return Err(Error::Stale);
        }
        if exists(&self.dir, "CANDIDATE")? {
            let raw = read(&self.dir, "CANDIDATE")?;
            let candidate = Envelope::decode(&raw, &selected.id)?;
            if candidate.mutation != mutation
                || candidate.base != expected_generation
                || candidate.generation != expected_generation.checked_add(1).ok_or(Error::Limit)?
            {
                return Err(Error::Pending);
            }
            let (key, payload) = candidate_open(&candidate, &current_key, &change)?;
            verify_request(&candidate, &key, &change)?;
            verify_continuation(
                &selected,
                &candidate,
                &current_key,
                &key,
                &current_payload,
                &payload,
                &change,
            )?;
            // Candidate was written for these exact bytes. Re-prove new methods
            // even after an interruption before their original verification.
            self.before_select(&change, &raw)?;
            self.install(candidate, key, payload, &raw)?;
            return Ok(());
        }
        let mut candidate = Envelope::decode(&selected.encode(), &selected.id)?;
        candidate.base = expected_generation;
        candidate.generation = expected_generation.checked_add(1).ok_or(Error::Limit)?;
        candidate.mutation = mutation;
        let mut key = current_key;
        let payload = match &change {
            Change::Payload(bytes) => Zeroizing::new(bytes.to_vec()),
            _ => current_payload,
        };
        match &change {
            Change::Payload(_) => (),
            Change::AddFactor {
                descriptor,
                enrollment,
                operation_id,
                ..
            } => {
                if candidate.clear.is_some()
                    || candidate.slots.len() >= MAX_SLOTS
                    || candidate.slots.iter().any(|s| s.id == descriptor.slot_id())
                {
                    return Err(Error::Invalid);
                }
                let material = enrollment.ok_or(Error::Authentication)?;
                candidate.slots.push(make_hardware_slot(
                    &candidate.id,
                    &candidate.epoch,
                    descriptor,
                    &material,
                    *operation_id,
                    &key,
                )?);
            }
            Change::ProtectFactor {
                descriptor,
                enrollment,
                operation_id,
                ..
            } => {
                if candidate.clear.is_none() {
                    return Err(Error::Invalid);
                }
                let material = enrollment.ok_or(Error::Authentication)?;
                key = Zeroizing::new(random()?);
                candidate.epoch = random()?;
                candidate.clear = None;
                candidate.slots.push(make_hardware_slot(
                    &candidate.id,
                    &candidate.epoch,
                    descriptor,
                    &material,
                    *operation_id,
                    &key,
                )?);
            }
            Change::AddPassword { slot, password } => {
                if candidate.clear.is_some()
                    || candidate.slots.len() >= MAX_SLOTS
                    || candidate.slots.iter().any(|s| s.id == *slot)
                {
                    return Err(Error::Invalid);
                }
                candidate.slots.push(make_slot(
                    &candidate.id,
                    &candidate.epoch,
                    *slot,
                    password,
                    &key,
                )?);
            }
            Change::ReplacePassword { slot, password } => {
                let index = candidate
                    .slots
                    .iter()
                    .position(|s| s.id == *slot)
                    .ok_or(Error::Invalid)?;
                if candidate.slots[index].factor.is_some() {
                    return Err(Error::Invalid);
                }
                candidate.slots[index] =
                    make_slot(&candidate.id, &candidate.epoch, *slot, password, &key)?;
            }
            Change::RemovePassword { slot } | Change::RemoveFactor { slot, .. } => {
                if candidate.slots.len() <= 1 {
                    return Err(Error::Invalid);
                }
                let index = candidate
                    .slots
                    .iter()
                    .position(|s| s.id == *slot)
                    .ok_or(Error::Invalid)?;
                if candidate.slots[index]
                    .factor
                    .as_ref()
                    .map(FactorDescriptor::kind)
                    != match change {
                        Change::RemoveFactor { passkey: true, .. } => Some(3),
                        Change::RemoveFactor { passkey: false, .. } => Some(2),
                        _ => None,
                    }
                {
                    return Err(Error::Invalid);
                }
                candidate.slots.remove(index);
            }
            Change::Protect { slot, password } => {
                if candidate.clear.is_none() {
                    return Err(Error::Invalid);
                }
                key = Zeroizing::new(random()?);
                candidate.epoch = random()?;
                candidate.clear = None;
                candidate.slots.push(make_slot(
                    &candidate.id,
                    &candidate.epoch,
                    *slot,
                    password,
                    &key,
                )?);
            }
            Change::Unprotect => {
                if candidate.clear.is_some() {
                    return Err(Error::Invalid);
                }
                candidate.slots.clear();
                candidate.clear = Some(Zeroizing::new(*key));
            }
        }
        candidate.operation_nonce = random()?;
        let mut tag = Vec::new();
        seal(
            &key,
            &candidate.operation_nonce,
            &request_aad(&candidate, &change)?,
            &mut tag,
        )?;
        candidate.operation_tag.copy_from_slice(&tag);
        candidate.finish(&key, &payload)?;
        write_candidate(&self.dir, &candidate.encode())?;
        let raw = read(&self.dir, "CANDIDATE")?;
        let saved = Envelope::decode(&raw, &candidate.id)?;
        let (saved_key, saved_payload) = candidate_open(&saved, &key, &change)?;
        verify_request(&saved, &saved_key, &change)?;
        if *saved_key != *key || saved_payload != payload {
            return Err(Error::Authentication);
        }
        self.before_select(&change, &raw)?;
        self.install(saved, saved_key, saved_payload, &raw)
    }
    fn require_owned_hardware_intent(
        &self,
        mutation: [u8; 32],
        generation: u64,
        descriptor: &FactorDescriptor,
        operation: [u8; 32],
    ) -> Result<()> {
        require_hardware_intent(
            &self.dir,
            self.envelope.id,
            mutation,
            generation,
            descriptor.slot_id(),
            operation,
        )?;
        require_descriptor_kind(&self.dir, descriptor)?;
        if exists(&self.dir, DESCRIPTOR)?
            && read(&self.dir, DESCRIPTOR)?.as_slice() != descriptor.encode()
        {
            return Err(Error::Pending);
        }
        Ok(())
    }
    fn before_select(&self, change: &Change<'_>, candidate: &[u8]) -> Result<()> {
        if let Change::AddFactor {
            descriptor,
            operation_id,
            readback,
            ..
        }
        | Change::ProtectFactor {
            descriptor,
            operation_id,
            readback,
            ..
        } = change
        {
            readback.check_current()?;
            let saved = Envelope::decode(candidate, &self.envelope.id)?;
            self.require_owned_hardware_intent(
                saved.mutation,
                saved.base,
                descriptor,
                *operation_id,
            )?;
        } else if exists(&self.dir, INTENT)? {
            return Err(Error::Pending);
        }
        self.check_lock()?;
        if <[u8; 32]>::from(Sha256::digest(read(&self.dir, "CURRENT")?)) != self.selected_hash
            || read(&self.dir, "CANDIDATE")?.as_slice() != candidate
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    fn install(&mut self, envelope: Envelope, key: Key, payload: Bytes, raw: &[u8]) -> Result<()> {
        select_candidate(&self.dir)?;
        if exists(&self.dir, INTENT)? {
            finish_hardware_intent(&self.dir)?;
        }
        self.selected_hash = Sha256::digest(raw).into();
        self.envelope = envelope;
        self.dek = key;
        self.payload = payload;
        Ok(())
    }
}

#[cfg(test)]
thread_local! { static INTERRUPT: std::cell::Cell<bool> = const {std::cell::Cell::new(false)}; }
#[cfg(test)]
thread_local! { static FAIL_BEFORE_CANDIDATE: std::cell::Cell<bool> = const {std::cell::Cell::new(false)}; }

/// Inject a candidate-open failure without creating a file on the calling test thread.
#[cfg(test)]
pub(crate) fn fail_next_candidate_open() {
    FAIL_BEFORE_CANDIDATE.with(|flag| flag.set(true));
}

/// Interrupt the calling test thread after durable candidate persistence and
/// before verification/selection. Production builds contain no fault switch.
#[cfg(test)]
pub(crate) fn fail_next_selection() {
    INTERRUPT.with(|flag| flag.set(true));
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "cec-local-vault-{}-{}",
                std::process::id(),
                hex::encode(random::<16>().unwrap())
            ));
            crate::secret_store::create_private_dir(&path).unwrap();
            Self(path)
        }
        fn vault(&self) -> PathBuf {
            self.0.join("vault")
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    const ID: [u8; 32] = [42; 32];
    const A: [u8; 16] = [1; 16];
    const B: [u8; 16] = [2; 16];
    const PAYLOAD: &[u8] = b"synthetic-vault-custody-sentinel-unchanged-identity";
    #[test]
    fn local_reuse_reserves_exact_descriptor_and_resumes_only_original_saved_ciphertext() {
        use crate::native_hardware::PackageHardwareDescriptor;
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let signing = p256::ecdsa::SigningKey::from_bytes((&[1; 32]).into()).unwrap();
        let mut bytes = HardwareDescriptor::test_fixture([3; 32], B, 3).encode();
        let n = bytes.len();
        bytes[n - 64..]
            .copy_from_slice(&signing.verifying_key().to_encoded_point(false).as_bytes()[1..]);
        let source = HardwareDescriptor::decode(&bytes).unwrap();
        let package = PackageHardwareDescriptor::reuse(&source, [4; 32], B).unwrap();
        let operation = [71; 32];
        let descriptor =
            Vault::prepare_hardware_reuse_create(&dir, ID, &package, A, operation).unwrap();
        let receipt = read(&dir, DESCRIPTOR).unwrap();
        let intent = read(&dir, INTENT).unwrap();
        assert!(
            Vault::prepare_hardware_reuse_create(&dir, ID, &package, A, operation).unwrap()
                == descriptor
        );
        assert!(Vault::prepare_hardware_reuse_create(&dir, ID, &package, A, [72; 32]).is_err());
        let other_source = HardwareDescriptor::test_fixture([3; 32], B, 4);
        let mut other_bytes = other_source.encode();
        let n = other_bytes.len();
        other_bytes[n - 64..]
            .copy_from_slice(&signing.verifying_key().to_encoded_point(false).as_bytes()[1..]);
        let other = PackageHardwareDescriptor::reuse(
            &HardwareDescriptor::decode(&other_bytes).unwrap(),
            [4; 32],
            B,
        )
        .unwrap();
        assert!(Vault::prepare_hardware_reuse_create(&dir, ID, &other, A, operation).is_err());
        assert_eq!(*read(&dir, DESCRIPTOR).unwrap(), *receipt);
        assert_eq!(*read(&dir, INTENT).unwrap(), *intent);
        let initial = HardwareMaterial::test_fixture(descriptor.clone(), [9; 32], operation);
        let mut callback = readback(&descriptor, Some(&initial), operation);
        callback.cancelled.set(true);
        assert!(matches!(
            Vault::create_recovered(
                &dir,
                ID,
                PAYLOAD,
                Protection::Factor {
                    enrollment: FactorMaterial::Hardware(&initial),
                    operation_id: operation,
                    readback: FactorReadback::Hardware(&callback),
                }
            ),
            Err(Error::Hardware(crate::native_hardware::Error::Cancelled))
        ));
        let candidate = read(&dir, "CANDIDATE").unwrap();
        assert!(initial.key_for(&descriptor, operation).is_err());
        callback.cancelled.set(false);
        assert!(
            Vault::resume_created_hardware(&dir, ID, A, [72; 32], &callback, |_| Ok(())).is_err()
        );
        assert_eq!(callback.calls.get(), 0);
        callback.key = [8; 32];
        assert!(
            Vault::resume_created_hardware(&dir, ID, A, operation, &callback, |_| Ok(())).is_err()
        );
        callback.key = [9; 32];
        assert!(
            Vault::resume_created_hardware(&dir, ID, A, operation, &callback, |_| Err(
                Error::Authentication
            ))
            .is_err()
        );
        assert_eq!(*read(&dir, "CANDIDATE").unwrap(), *candidate);
        assert_eq!(*read(&dir, DESCRIPTOR).unwrap(), *receipt);
        assert_eq!(*read(&dir, INTENT).unwrap(), *intent);
        let saved = Vault::resume_created_hardware(&dir, ID, A, operation, &callback, |payload| {
            if payload == PAYLOAD {
                Ok(())
            } else {
                Err(Error::Authentication)
            }
        })
        .unwrap();
        assert_eq!(saved.payload(), PAYLOAD);
        assert_eq!(*read(&dir, "CURRENT").unwrap(), *candidate);
        assert!(!exists(&dir, "CANDIDATE").unwrap());
        assert!(!exists(&dir, INTENT).unwrap());
        assert!(!exists(&dir, DESCRIPTOR).unwrap());
        drop(saved);
        let cold = HardwareMaterial::test_fixture(descriptor, [9; 32], [73; 32]);
        let reopened = Vault::open(
            &dir,
            ID,
            Unlock::Factor {
                material: FactorMaterial::Hardware(&cold),
                operation_id: [73; 32],
            },
        )
        .unwrap();
        assert_eq!(reopened.payload(), PAYLOAD);
    }
    fn pw(slot: [u8; 16], password: &[u8]) -> Unlock<'_> {
        Unlock::Password { slot, password }
    }

    #[test]
    fn recovered_original_create_resumes_only_exact_initial_candidate() {
        for protected in [false, true] {
            let scratch = Scratch::new();
            let dir = scratch.vault();
            let method = || {
                if protected {
                    Protection::Password {
                        slot: A,
                        password: b" original ",
                    }
                } else {
                    Protection::Unprotected
                }
            };
            let credential = || {
                if protected {
                    pw(A, b" original ")
                } else {
                    Unlock::Unprotected
                }
            };
            fail_next_selection();
            assert!(matches!(
                Vault::create_recovered(&dir, ID, PAYLOAD, method()),
                Err(Error::Pending)
            ));
            let candidate = read(&dir, "CANDIDATE").unwrap();
            assert!(!exists(&dir, "CURRENT").unwrap());
            assert!(Vault::open(&dir, ID, credential()).is_err());
            // A wrong intended adoption leaves the actual retained candidate
            // untouched rather than silently selecting or replacing its keys.
            assert!(
                Vault::resume_created_original(&dir, ID, credential(), |_| Err(
                    Error::Authentication
                ))
                .is_err()
            );
            assert_eq!(
                read(&dir, "CANDIDATE").unwrap().as_slice(),
                candidate.as_slice()
            );
            if protected {
                assert!(
                    Vault::resume_created_original(&dir, ID, pw(A, b"wrong"), |_| Ok(())).is_err()
                );
            }
            let vault = Vault::resume_created_original(&dir, ID, credential(), |bytes| {
                if bytes == PAYLOAD {
                    Ok(())
                } else {
                    Err(Error::Authentication)
                }
            })
            .unwrap();
            assert_eq!(vault.payload(), PAYLOAD);
            assert_eq!(
                read(&dir, "CURRENT").unwrap().as_slice(),
                candidate.as_slice()
            );
            drop(vault);
            // Lost terminal local reply can authenticate the same selected
            // original ciphertext without regenerating its DEK or record key.
            let reopened = Vault::resume_created_original(&dir, ID, credential(), |bytes| {
                if bytes == PAYLOAD {
                    Ok(())
                } else {
                    Err(Error::Authentication)
                }
            })
            .unwrap();
            assert_eq!(reopened.payload(), PAYLOAD);
        }
    }
    #[test]
    fn recovered_create_preserves_empty_prefix_lock_and_refuses_saved_bytes() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        crate::secret_store::create_private_dir(&dir).unwrap();
        let held = lock(&dir, true).unwrap();
        let identity = io(held.metadata()).unwrap().ino();
        drop(held);
        assert!(Vault::create(&dir, ID, PAYLOAD, Protection::Unprotected).is_err());
        let vault = Vault::create_recovered(&dir, ID, PAYLOAD, Protection::Unprotected).unwrap();
        assert_eq!(vault.lock.metadata().unwrap().ino(), identity);
        let selected = read(&dir, "CURRENT").unwrap();
        drop(vault);
        assert!(Vault::create_recovered(&dir, ID, b"changed", Protection::Unprotected).is_err());
        assert_eq!(
            read(&dir, "CURRENT").unwrap().as_slice(),
            selected.as_slice()
        );
    }

    // Deterministic provider material exercises custody, not physical hardware.
    struct TestReadback<'a> {
        descriptor: &'a HardwareDescriptor,
        enrollment: Option<&'a HardwareMaterial>,
        operation: [u8; 32],
        key: [u8; 32],
        calls: std::cell::Cell<usize>,
        cancelled: std::cell::Cell<bool>,
    }
    impl HardwareReadback for TestReadback<'_> {
        fn check_current(&self) -> crate::native_hardware::Result<()> {
            if self.cancelled.get() {
                Err(crate::native_hardware::Error::Cancelled)
            } else {
                Ok(())
            }
        }
        fn authenticate(
            &self,
            saved: &HardwareDescriptor,
        ) -> crate::native_hardware::Result<HardwareMaterial> {
            self.check_current()?;
            assert!(saved == self.descriptor);
            if let Some(initial) = self.enrollment {
                assert!(
                    initial.key_for(saved, self.operation).is_err(),
                    "registration secret must be cleared before readback"
                );
            }
            self.calls.set(self.calls.get() + 1);
            Ok(HardwareMaterial::test_fixture(
                saved.clone(),
                self.key,
                self.operation,
            ))
        }
    }
    fn readback<'a>(
        descriptor: &'a HardwareDescriptor,
        enrollment: Option<&'a HardwareMaterial>,
        operation: [u8; 32],
    ) -> TestReadback<'a> {
        TestReadback {
            descriptor,
            enrollment,
            operation,
            key: [9; 32],
            calls: std::cell::Cell::new(0),
            cancelled: std::cell::Cell::new(false),
        }
    }
    struct TestPasskeyReadback<'a> {
        descriptor: &'a PasskeyDescriptor,
        enrollment: Option<&'a PasskeyMaterial>,
        operation: [u8; 32],
        calls: std::cell::Cell<usize>,
        sign_count: std::cell::Cell<u32>,
        cancelled: std::cell::Cell<bool>,
    }
    impl PasskeyReadback for TestPasskeyReadback<'_> {
        fn check_current(&self) -> crate::native_passkey::Result<()> {
            if self.cancelled.get() {
                Err(crate::native_passkey::Error::Cancelled)
            } else {
                Ok(())
            }
        }
        fn authenticate(
            &self,
            _: &PasskeyDescriptor,
        ) -> crate::native_passkey::Result<PasskeyMaterial> {
            panic!("saved context required")
        }
        fn authenticate_bound(
            &self,
            saved: &PasskeyDescriptor,
            generation: u64,
            configuration: [u8; 32],
        ) -> crate::native_passkey::Result<PasskeyMaterial> {
            self.check_current()?;
            assert!(saved == self.descriptor);
            assert!(generation > 0);
            assert_ne!(configuration, [0; 32]);
            if let Some(initial) = self.enrollment {
                assert!(
                    initial.key_for(saved, self.operation).is_err(),
                    "enrollment secret retired before saved assertion"
                );
            }
            self.calls.set(self.calls.get() + 1);
            Ok(
                PasskeyMaterial::test_fixture(saved.clone(), [9; 32], self.operation)
                    .test_observation(crate::native_passkey::AssertionObservation {
                        backup_state: true,
                        sign_count: self.sign_count.get(),
                    })
                    .test_bound_context(generation, configuration),
            )
        }
    }
    fn passkey_readback<'a>(
        descriptor: &'a PasskeyDescriptor,
        enrollment: Option<&'a PasskeyMaterial>,
        operation: [u8; 32],
    ) -> TestPasskeyReadback<'a> {
        TestPasskeyReadback {
            descriptor,
            enrollment,
            operation,
            calls: std::cell::Cell::new(0),
            sign_count: std::cell::Cell::new(0),
            cancelled: std::cell::Cell::new(false),
        }
    }
    #[test]
    fn hardware_intent_abandon_requires_exact_no_creation_reservation() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let op = [61; 32];
        Vault::begin_hardware_create(&dir, ID, A, op).unwrap();
        assert!(Vault::abandon_hardware_create(&dir, ID, A, [62; 32]).is_err());
        assert!(dir.exists());
        Vault::abandon_hardware_create(&dir, ID, A, op).unwrap();
        assert!(!dir.exists());
        let v = Vault::create(&dir, ID, PAYLOAD, Protection::Unprotected).unwrap();
        v.begin_hardware_enrollment([63; 32], 1, A, op).unwrap();
        v.authenticate_current(Unlock::Unprotected).unwrap();
        v.cancel_hardware_enrollment([63; 32], 1, A, op).unwrap();
        v.begin_hardware_enrollment([64; 32], 1, A, op).unwrap();
        let descriptor = HardwareDescriptor::test_fixture(ID, A, 8);
        v.record_hardware_descriptor(
            [64; 32],
            1,
            &FactorDescriptor::Hardware(descriptor.clone()),
            op,
        )
        .unwrap();
        assert!(v.cancel_hardware_enrollment([64; 32], 1, A, op).is_err());
        v.authenticate_current(Unlock::Unprotected).unwrap();
    }
    #[test]
    fn hardware_custody_direct_create_or_alternative_and_metadata_refusal() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let op = [31; 32];
        let descriptor = HardwareDescriptor::test_fixture(ID, A, 3);
        let enrollment = HardwareMaterial::test_fixture(descriptor.clone(), [9; 32], op);
        let callback = readback(&descriptor, Some(&enrollment), op);
        Vault::begin_hardware_create(&dir, ID, A, op).unwrap();
        assert!(Vault::begin_hardware_create(&dir, ID, A, op).is_err());
        assert!(Vault::preflight_registered_hardware_create(&dir, ID, A, op).is_err());
        Vault::record_hardware_create_descriptor(
            &dir,
            ID,
            &FactorDescriptor::Hardware(descriptor.clone()),
            op,
        )
        .unwrap();
        assert!(
            Vault::preflight_registered_hardware_create(&dir, ID, A, op).unwrap()
                == FactorDescriptor::Hardware(descriptor.clone())
        );
        assert!(
            Vault::locked_enrollment_descriptor(&dir, ID, [0; 32], 0, A, op).unwrap()
                == FactorDescriptor::Hardware(descriptor.clone())
        );
        assert!(Vault::locked_enrollment_descriptor(&dir, ID, [0; 32], 0, B, op).is_err());
        assert!(Vault::abandon_hardware_create(&dir, ID, A, op).is_err());
        let v = Vault::create(
            &dir,
            ID,
            PAYLOAD,
            Protection::Factor {
                enrollment: FactorMaterial::Hardware(&enrollment),
                operation_id: op,
                readback: FactorReadback::Hardware(&callback),
            },
        )
        .unwrap();
        assert_eq!(callback.calls.get(), 1);
        assert!(v.envelope.clear.is_none());
        assert_eq!(v.envelope.slots.len(), 1);
        assert!(!exists(&dir, INTENT).unwrap());
        drop(v);
        assert!(Vault::preflight_registered_hardware_create(&dir, ID, A, op).is_err());
        let material = HardwareMaterial::test_fixture(descriptor.clone(), [9; 32], [32; 32]);
        assert!(matches!(
            Vault::open(
                &dir,
                ID,
                Unlock::Factor {
                    material: FactorMaterial::Hardware(&material),
                    operation_id: op
                }
            ),
            Err(Error::Hardware(crate::native_hardware::Error::StaleContext))
        ));
        let mut v = Vault::open(
            &dir,
            ID,
            Unlock::Factor {
                material: FactorMaterial::Hardware(&material),
                operation_id: [32; 32],
            },
        )
        .unwrap();
        assert_eq!(v.payload(), PAYLOAD);
        let mut changed = Envelope::decode(&read(&dir, "CURRENT").unwrap(), &ID).unwrap();
        changed.slots[0].factor = Some(FactorDescriptor::Hardware(
            HardwareDescriptor::test_fixture(ID, A, 4),
        ));
        assert!(
            changed
                .unlock(&Unlock::Factor {
                    material: FactorMaterial::Hardware(&material),
                    operation_id: [32; 32]
                })
                .is_err()
        );
        assert!(
            v.apply(
                [33; 32],
                1,
                Unlock::Factor {
                    material: FactorMaterial::Hardware(&material),
                    operation_id: [32; 32]
                },
                Change::RemoveFactor {
                    slot: A,
                    passkey: false
                }
            )
            .is_err()
        );
        v.apply(
            [34; 32],
            1,
            Unlock::Factor {
                material: FactorMaterial::Hardware(&material),
                operation_id: [32; 32],
            },
            Change::AddPassword {
                slot: B,
                password: b"alternative",
            },
        )
        .unwrap();
        v.apply(
            [35; 32],
            2,
            pw(B, b"alternative"),
            Change::RemoveFactor {
                slot: A,
                passkey: false,
            },
        )
        .unwrap();
        drop(v);
        assert!(
            Vault::open(
                &dir,
                ID,
                Unlock::Factor {
                    material: FactorMaterial::Hardware(&material),
                    operation_id: [32; 32]
                }
            )
            .is_err()
        );
        assert_eq!(
            Vault::open(&dir, ID, pw(B, b"alternative"))
                .unwrap()
                .payload(),
            PAYLOAD
        );
    }
    #[test]
    fn hardware_candidate_exact_resume_requires_current_and_fresh_saved_assertion() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let op = [41; 32];
        let mutation = [42; 32];
        let mut v = Vault::create(
            &dir,
            ID,
            PAYLOAD,
            Protection::Password {
                slot: A,
                password: b"a",
            },
        )
        .unwrap();
        let original_key = Zeroizing::new(*v.dek);
        let original_slot = v.envelope.slots[0].clone();
        v.begin_hardware_enrollment(mutation, 1, B, op).unwrap();
        // Intent alone leaves CURRENT usable, while competing mutation refuses.
        v.authenticate_current(pw(A, b"a")).unwrap();
        assert!(v.begin_hardware_enrollment(mutation, 1, B, op).is_err());
        assert!(matches!(
            v.apply([43; 32], 1, pw(A, b"a"), Change::Unprotect),
            Err(Error::Pending)
        ));
        let descriptor = HardwareDescriptor::test_fixture(ID, B, 5);
        let enrollment = HardwareMaterial::test_fixture(descriptor.clone(), [9; 32], op);
        let callback = readback(&descriptor, Some(&enrollment), op);
        fail_next_selection();
        assert!(matches!(
            v.apply(
                mutation,
                1,
                pw(A, b"a"),
                Change::AddFactor {
                    descriptor: FactorDescriptor::Hardware(descriptor.clone()),
                    enrollment: Some(FactorMaterial::Hardware(&enrollment)),
                    operation_id: op,
                    readback: FactorReadback::Hardware(&callback)
                }
            ),
            Err(Error::Pending)
        ));
        assert_eq!(callback.calls.get(), 0);
        drop(v);
        assert!(matches!(
            Vault::open(&dir, ID, pw(A, b"a")),
            Err(Error::Pending)
        ));
        assert!(
            Vault::resume_retained(
                &dir,
                ID,
                [44; 32],
                1,
                pw(A, b"a"),
                Change::AddFactor {
                    descriptor: FactorDescriptor::Hardware(descriptor.clone()),
                    enrollment: None,
                    operation_id: op,
                    readback: FactorReadback::Hardware(&callback)
                }
            )
            .is_err()
        );
        assert!(
            Vault::resume_retained(
                &dir,
                ID,
                mutation,
                1,
                pw(A, b"wrong"),
                Change::AddFactor {
                    descriptor: FactorDescriptor::Hardware(descriptor.clone()),
                    enrollment: None,
                    operation_id: op,
                    readback: FactorReadback::Hardware(&callback)
                }
            )
            .is_err()
        );
        let mut v = Vault::resume_retained(
            &dir,
            ID,
            mutation,
            1,
            pw(A, b"a"),
            Change::AddFactor {
                descriptor: FactorDescriptor::Hardware(descriptor.clone()),
                enrollment: None,
                operation_id: op,
                readback: FactorReadback::Hardware(&callback),
            },
        )
        .unwrap();
        assert_eq!(callback.calls.get(), 1);
        assert_eq!(*v.dek, *original_key);
        assert!(v.envelope.slots[0] == original_slot);
        assert_eq!(v.payload(), PAYLOAD);
        let later_descriptor = HardwareDescriptor::test_fixture(ID, [3; 16], 11);
        v.begin_hardware_enrollment([46; 32], 2, [3; 16], [47; 32])
            .unwrap();
        v.record_hardware_descriptor(
            [46; 32],
            2,
            &FactorDescriptor::Hardware(later_descriptor.clone()),
            [47; 32],
        )
        .unwrap();
        let later_intent = read(&dir, INTENT).unwrap();
        let later_receipt = read(&dir, DESCRIPTOR).unwrap();
        assert!(matches!(
            v.apply(
                mutation,
                1,
                pw(A, b"a"),
                Change::AddFactor {
                    descriptor: FactorDescriptor::Hardware(descriptor.clone()),
                    enrollment: None,
                    operation_id: op,
                    readback: FactorReadback::Hardware(&callback)
                }
            ),
            Err(Error::Pending)
        ));
        assert_eq!(*read(&dir, INTENT).unwrap(), *later_intent);
        assert_eq!(*read(&dir, DESCRIPTOR).unwrap(), *later_receipt);
        drop(v);
        let material = HardwareMaterial::test_fixture(descriptor, [9; 32], [45; 32]);
        assert_eq!(
            Vault::open(
                &dir,
                ID,
                Unlock::Factor {
                    material: FactorMaterial::Hardware(&material),
                    operation_id: [45; 32]
                }
            )
            .unwrap()
            .payload(),
            PAYLOAD
        );
    }
    #[test]
    fn hardware_protect_cancelled_readback_retains_exact_candidate_and_rotates_custody() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let op = [51; 32];
        let mutation = [52; 32];
        let mut v = Vault::create(&dir, ID, PAYLOAD, Protection::Unprotected).unwrap();
        let old_key = Zeroizing::new(*v.dek);
        let current = read(&dir, "CURRENT").unwrap();
        v.begin_hardware_enrollment(mutation, 1, A, op).unwrap();
        let descriptor = HardwareDescriptor::test_fixture(ID, A, 7);
        let enrollment = HardwareMaterial::test_fixture(descriptor.clone(), [9; 32], op);
        let callback = readback(&descriptor, Some(&enrollment), op);
        callback.cancelled.set(true);
        assert!(matches!(
            v.apply(
                mutation,
                1,
                Unlock::Unprotected,
                Change::ProtectFactor {
                    descriptor: FactorDescriptor::Hardware(descriptor.clone()),
                    enrollment: Some(FactorMaterial::Hardware(&enrollment)),
                    operation_id: op,
                    readback: FactorReadback::Hardware(&callback)
                }
            ),
            Err(Error::Hardware(crate::native_hardware::Error::Cancelled))
        ));
        assert_eq!(*read(&dir, "CURRENT").unwrap(), *current);
        assert!(exists(&dir, "CANDIDATE").unwrap());
        drop(v);
        callback.cancelled.set(false);
        let mut v = Vault::resume_retained(
            &dir,
            ID,
            mutation,
            1,
            Unlock::Unprotected,
            Change::ProtectFactor {
                descriptor: FactorDescriptor::Hardware(descriptor.clone()),
                enrollment: None,
                operation_id: op,
                readback: FactorReadback::Hardware(&callback),
            },
        )
        .unwrap();
        assert_ne!(*v.dek, *old_key);
        assert!(v.envelope.clear.is_none());
        assert_eq!(v.envelope.slots.len(), 1);
        assert_eq!(v.payload(), PAYLOAD);
        let current = HardwareMaterial::test_fixture(descriptor.clone(), [9; 32], [53; 32]);
        v.apply(
            [54; 32],
            2,
            Unlock::Factor {
                material: FactorMaterial::Hardware(&current),
                operation_id: [53; 32],
            },
            Change::Unprotect,
        )
        .unwrap();
        drop(v);
        let unprotected = Vault::open(&dir, ID, Unlock::Unprotected).unwrap();
        assert!(unprotected.envelope.slots.is_empty());
        assert_eq!(unprotected.payload(), PAYLOAD);
    }

    #[test]
    fn mixed_hardware_passkey_or_methods_preserve_custody_and_mechanism_aad() {
        // Synthetic provider keys exercise real vault AEAD and exact mutation;
        // this is component evidence, not physical provider qualification.
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let c = [3; 16];
        let hardware = HardwareDescriptor::test_fixture(ID, A, 7);
        let initial = HardwareMaterial::test_fixture(hardware.clone(), [9; 32], [90; 32]);
        let initial_readback = readback(&hardware, Some(&initial), [90; 32]);
        Vault::begin_factor_create(false, &dir, ID, A, [90; 32]).unwrap();
        Vault::record_hardware_create_descriptor(
            &dir,
            ID,
            &FactorDescriptor::Hardware(hardware.clone()),
            [90; 32],
        )
        .unwrap();
        let mut vault = Vault::create(
            &dir,
            ID,
            PAYLOAD,
            Protection::Factor {
                enrollment: FactorMaterial::Hardware(&initial),
                operation_id: [90; 32],
                readback: FactorReadback::Hardware(&initial_readback),
            },
        )
        .unwrap();
        let original = vault.custody_identity();
        let original_slot = vault.envelope.slots[0].clone();
        let current = HardwareMaterial::test_fixture(hardware.clone(), [9; 32], [91; 32]);
        let passkey = PasskeyDescriptor::test_fixture(ID, B, 8);
        let enrolled = PasskeyMaterial::test_fixture(passkey.clone(), [9; 32], [92; 32]);
        let saved_readback = passkey_readback(&passkey, Some(&enrolled), [92; 32]);
        vault
            .begin_factor_enrollment(true, [92; 32], 1, B, [92; 32])
            .unwrap();
        vault
            .record_hardware_descriptor(
                [92; 32],
                1,
                &FactorDescriptor::Passkey(passkey.clone()),
                [92; 32],
            )
            .unwrap();
        vault
            .apply(
                [92; 32],
                1,
                Unlock::Factor {
                    material: FactorMaterial::Hardware(&current),
                    operation_id: [91; 32],
                },
                Change::AddFactor {
                    descriptor: FactorDescriptor::Passkey(passkey.clone()),
                    enrollment: Some(FactorMaterial::Passkey(&enrolled)),
                    operation_id: [92; 32],
                    readback: FactorReadback::Passkey(&saved_readback),
                },
            )
            .unwrap();
        assert_eq!(vault.custody_identity(), original);
        assert!(vault.envelope.slots[0] == original_slot);
        drop(vault);
        let (generation, context) = Vault::locked_context(&dir, ID, false).unwrap();
        let current = PasskeyMaterial::test_fixture(passkey.clone(), [9; 32], [93; 32])
            .test_bound_context(generation, context);
        let mut vault = Vault::open(
            &dir,
            ID,
            Unlock::Factor {
                material: FactorMaterial::Passkey(&current),
                operation_id: [93; 32],
            },
        )
        .unwrap();
        let second = HardwareDescriptor::test_fixture(ID, c, 9);
        let enrolled = HardwareMaterial::test_fixture(second.clone(), [9; 32], [94; 32]);
        let saved_readback = readback(&second, Some(&enrolled), [94; 32]);
        vault
            .begin_factor_enrollment(false, [94; 32], 2, c, [94; 32])
            .unwrap();
        vault
            .record_hardware_descriptor(
                [94; 32],
                2,
                &FactorDescriptor::Hardware(second.clone()),
                [94; 32],
            )
            .unwrap();
        vault
            .apply(
                [94; 32],
                2,
                Unlock::Factor {
                    material: FactorMaterial::Passkey(&current),
                    operation_id: [93; 32],
                },
                Change::AddFactor {
                    descriptor: FactorDescriptor::Hardware(second.clone()),
                    enrollment: Some(FactorMaterial::Hardware(&enrolled)),
                    operation_id: [94; 32],
                    readback: FactorReadback::Hardware(&saved_readback),
                },
            )
            .unwrap();
        assert_eq!(vault.custody_identity(), original);
        assert!(vault.envelope.slots[0] == original_slot);
        assert!(matches!(
            vault.envelope.slots[0].factor,
            Some(FactorDescriptor::Hardware(_))
        ));
        assert!(matches!(
            vault.envelope.slots[1].factor,
            Some(FactorDescriptor::Passkey(_))
        ));
        assert!(matches!(
            vault.envelope.slots[2].factor,
            Some(FactorDescriptor::Hardware(_))
        ));
        let before = read(&dir, "CURRENT").unwrap();
        assert!(
            vault
                .apply(
                    [95; 32],
                    3,
                    Unlock::Factor {
                        material: FactorMaterial::Passkey(&current),
                        operation_id: [93; 32]
                    },
                    Change::RemoveFactor {
                        slot: B,
                        passkey: false
                    }
                )
                .is_err()
        );
        assert_eq!(*read(&dir, "CURRENT").unwrap(), *before);
        // Re-labeling the same slot and key as hardware cannot satisfy either
        // typed provider dispatch or the authenticated wrapping metadata.
        let retyped = HardwareDescriptor::test_fixture(ID, B, 8);
        let wrong = HardwareMaterial::test_fixture(retyped.clone(), [9; 32], [96; 32]);
        assert!(
            vault
                .envelope
                .unlock(&Unlock::Factor {
                    material: FactorMaterial::Hardware(&wrong),
                    operation_id: [96; 32]
                })
                .is_err()
        );
        let mut altered = Envelope::decode(&before, &ID).unwrap();
        altered.slots[1].factor = Some(FactorDescriptor::Hardware(retyped));
        assert!(
            altered
                .unlock(&Unlock::Factor {
                    material: FactorMaterial::Hardware(&wrong),
                    operation_id: [96; 32]
                })
                .is_err()
        );
        vault
            .apply(
                [97; 32],
                3,
                Unlock::Factor {
                    material: FactorMaterial::Passkey(&current),
                    operation_id: [93; 32],
                },
                Change::RemoveFactor {
                    slot: c,
                    passkey: false,
                },
            )
            .unwrap();
        assert_eq!(vault.custody_identity(), original);
        assert_eq!(vault.payload(), PAYLOAD);
        drop(vault);
        let retained = HardwareMaterial::test_fixture(hardware, [9; 32], [98; 32]);
        let vault = Vault::open(
            &dir,
            ID,
            Unlock::Factor {
                material: FactorMaterial::Hardware(&retained),
                operation_id: [98; 32],
            },
        )
        .unwrap();
        assert_eq!(vault.custody_identity(), original);
        assert!(vault.envelope.slots[0] == original_slot);
        drop(vault);
        let (generation, context) = Vault::locked_context(&dir, ID, false).unwrap();
        let retained = PasskeyMaterial::test_fixture(passkey, [9; 32], [99; 32])
            .test_bound_context(generation, context);
        let vault = Vault::open(
            &dir,
            ID,
            Unlock::Factor {
                material: FactorMaterial::Passkey(&retained),
                operation_id: [99; 32],
            },
        )
        .unwrap();
        assert_eq!(vault.custody_identity(), original);
        assert_eq!(vault.payload(), PAYLOAD);
        drop(vault);
        let removed = HardwareMaterial::test_fixture(second, [9; 32], [100; 32]);
        assert!(
            Vault::open(
                &dir,
                ID,
                Unlock::Factor {
                    material: FactorMaterial::Hardware(&removed),
                    operation_id: [100; 32]
                }
            )
            .is_err()
        );
    }
    #[test]
    fn passkey_saved_readback_checks_available_counter_before_selection() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let op = [71; 32];
        let mutation = [72; 32];
        let mut vault = Vault::create(&dir, ID, PAYLOAD, Protection::Unprotected).unwrap();
        let current = read(&dir, "CURRENT").unwrap();
        let original_custody = vault.custody_identity();
        let descriptor = PasskeyDescriptor::test_fixture(ID, A, 6);
        let enrollment = PasskeyMaterial::test_fixture(descriptor.clone(), [9; 32], op)
            .test_observation(crate::native_passkey::AssertionObservation {
                backup_state: true,
                sign_count: 7,
            });
        let callback = passkey_readback(&descriptor, Some(&enrollment), op);
        callback.sign_count.set(7);
        vault
            .begin_factor_enrollment(true, mutation, 1, A, op)
            .unwrap();
        vault
            .record_hardware_descriptor(
                mutation,
                1,
                &FactorDescriptor::Passkey(descriptor.clone()),
                op,
            )
            .unwrap();
        assert!(matches!(
            vault.apply(
                mutation,
                1,
                Unlock::Unprotected,
                Change::ProtectFactor {
                    descriptor: FactorDescriptor::Passkey(descriptor.clone()),
                    enrollment: Some(FactorMaterial::Passkey(&enrollment)),
                    operation_id: op,
                    readback: FactorReadback::Passkey(&callback)
                }
            ),
            Err(Error::Passkey(crate::native_passkey::Error::CounterAnomaly))
        ));
        assert_eq!(callback.calls.get(), 1);
        assert!(
            enrollment.key_for(&descriptor, op).is_err(),
            "initial KEK is retired before saved assertion"
        );
        let candidate = read(&dir, "CANDIDATE").unwrap();
        assert_eq!(*read(&dir, "CURRENT").unwrap(), *current);
        assert_eq!(vault.payload(), PAYLOAD);
        assert_eq!(vault.custody_identity(), original_custody);
        drop(vault);
        callback.sign_count.set(8);
        let resumed = Vault::resume_retained(
            &dir,
            ID,
            mutation,
            1,
            Unlock::Unprotected,
            Change::ProtectFactor {
                descriptor: FactorDescriptor::Passkey(descriptor.clone()),
                enrollment: Some(FactorMaterial::Passkey(&enrollment)),
                operation_id: op,
                readback: FactorReadback::Passkey(&callback),
            },
        )
        .unwrap();
        assert_eq!(callback.calls.get(), 2);
        assert_eq!(resumed.payload(), PAYLOAD);
        assert_ne!(
            resumed.custody_identity(),
            original_custody,
            "explicit Protect rotates custody"
        );
        assert_eq!(*read(&dir, "CURRENT").unwrap(), *candidate);
        assert!(!exists(&dir, "CANDIDATE").unwrap());
    }
    #[test]
    fn passkey_saved_create_and_selected_lost_reply_resume_original_bytes() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let op = [74; 32];
        let descriptor = PasskeyDescriptor::test_fixture(ID, A, 4);
        let enrollment = PasskeyMaterial::test_fixture(descriptor.clone(), [9; 32], op);
        let original = passkey_readback(&descriptor, Some(&enrollment), op);
        Vault::begin_factor_create(true, &dir, ID, A, op).unwrap();
        Vault::record_hardware_create_descriptor(
            &dir,
            ID,
            &FactorDescriptor::Passkey(descriptor.clone()),
            op,
        )
        .unwrap();
        fail_next_selection();
        assert!(matches!(
            Vault::create(
                &dir,
                ID,
                PAYLOAD,
                Protection::Factor {
                    enrollment: FactorMaterial::Passkey(&enrollment),
                    operation_id: op,
                    readback: FactorReadback::Passkey(&original)
                }
            ),
            Err(Error::Pending)
        ));
        assert_eq!(original.calls.get(), 0);
        let exact = read(&dir, "CANDIDATE").unwrap();
        let fresh = passkey_readback(&descriptor, None, op);
        assert!(Vault::resume_created_passkey(&dir, ID, A, [75; 32], &fresh, |_| Ok(())).is_err());
        assert_eq!(
            fresh.calls.get(),
            0,
            "foreign operation refuses before provider work"
        );
        assert!(
            Vault::resume_created_passkey(&dir, ID, A, op, &fresh, |_| Err(Error::Authentication))
                .is_err()
        );
        assert!(!exists(&dir, "CURRENT").unwrap());
        assert_eq!(*read(&dir, "CANDIDATE").unwrap(), *exact);
        let vault = Vault::resume_created_passkey(&dir, ID, A, op, &fresh, |payload| {
            if payload == PAYLOAD {
                Ok(())
            } else {
                Err(Error::Authentication)
            }
        })
        .unwrap();
        let identity = vault.custody_identity();
        assert_eq!(vault.payload(), PAYLOAD);
        drop(vault);
        assert_eq!(*read(&dir, "CURRENT").unwrap(), *exact);
        assert!(!exists(&dir, INTENT).unwrap());
        assert!(!exists(&dir, DESCRIPTOR).unwrap());
        let selected = Vault::resume_created_passkey(&dir, ID, A, op, &fresh, |payload| {
            if payload == PAYLOAD {
                Ok(())
            } else {
                Err(Error::Authentication)
            }
        })
        .unwrap();
        assert_eq!(selected.custody_identity(), identity);
        assert_eq!(selected.payload(), PAYLOAD);
        drop(selected);
        assert_eq!(*read(&dir, "CURRENT").unwrap(), *exact);
        assert!(Vault::resume_created_passkey(&dir, ID, A, [75; 32], &fresh, |_| Ok(())).is_err());
    }
    #[test]
    fn passkey_intent_guards_ordinary_open_and_rejects_other_mechanism_receipt() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let op = [81; 32];
        let mutation = [82; 32];
        let vault = Vault::create(&dir, ID, PAYLOAD, Protection::Unprotected).unwrap();
        let check = vault.configuration_check().unwrap();
        assert!(check());
        vault
            .begin_factor_enrollment(true, mutation, 1, A, op)
            .unwrap();
        assert!(
            !check(),
            "durable S04 enrollment retires ordinary authority pins"
        );
        let other = FactorDescriptor::Hardware(HardwareDescriptor::test_fixture(ID, A, 3));
        assert!(matches!(
            vault.record_hardware_descriptor(mutation, 1, &other, op),
            Err(Error::Pending)
        ));
        assert!(!exists(&dir, DESCRIPTOR).unwrap());
        let pending = read(&dir, INTENT).unwrap();
        drop(vault);
        assert!(matches!(
            Vault::open(&dir, ID, Unlock::Unprotected),
            Err(Error::Pending)
        ));
        assert_eq!(*read(&dir, INTENT).unwrap(), *pending);
        // The restricted continuation still authenticates original CURRENT;
        // public coordinator additionally requires the exact saved receipt.
        let retained =
            Vault::open_for_initialization_resume(&dir, ID, Unlock::Unprotected).unwrap();
        assert_eq!(retained.payload(), PAYLOAD);
    }
    #[test]
    fn passkey_initial_open_binds_exact_current_even_when_descriptor_survives() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let op = [91; 32];
        let descriptor = PasskeyDescriptor::test_fixture(ID, A, 3);
        let initial = PasskeyMaterial::test_fixture(descriptor.clone(), [9; 32], op);
        let callback = passkey_readback(&descriptor, Some(&initial), op);
        Vault::begin_factor_create(true, &dir, ID, A, op).unwrap();
        Vault::record_hardware_create_descriptor(
            &dir,
            ID,
            &FactorDescriptor::Passkey(descriptor.clone()),
            op,
        )
        .unwrap();
        let mut vault = Vault::create(
            &dir,
            ID,
            PAYLOAD,
            Protection::Factor {
                enrollment: FactorMaterial::Passkey(&initial),
                operation_id: op,
                readback: FactorReadback::Passkey(&callback),
            },
        )
        .unwrap();
        let (generation, context) = Vault::locked_context(&dir, ID, false).unwrap();
        let authenticated = PasskeyMaterial::test_fixture(descriptor.clone(), [9; 32], op)
            .test_bound_context(generation, context);
        // Repeated checks within this already-admitted lexical operation may
        // advance only this authenticated lease's exact CURRENT.
        vault
            .apply(
                [92; 32],
                1,
                Unlock::Factor {
                    material: FactorMaterial::Passkey(&authenticated),
                    operation_id: op,
                },
                Change::Payload(b"same-operation update"),
            )
            .unwrap();
        drop(vault);
        assert!(matches!(
            Vault::open(
                &dir,
                ID,
                Unlock::Factor {
                    material: FactorMaterial::Passkey(&authenticated),
                    operation_id: op
                }
            ),
            Err(Error::Passkey(crate::native_passkey::Error::StaleContext))
        ));
        let (generation, context) = Vault::locked_context(&dir, ID, false).unwrap();
        let fresh = PasskeyMaterial::test_fixture(descriptor, [9; 32], [93; 32])
            .test_bound_context(generation, context);
        let vault = Vault::open(
            &dir,
            ID,
            Unlock::Factor {
                material: FactorMaterial::Passkey(&fresh),
                operation_id: [93; 32],
            },
        )
        .unwrap();
        assert_eq!(vault.payload(), b"same-operation update");
    }
    #[test]
    fn passkey_custody_direct_create_or_alternative_and_metadata_refusal() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let op = [31; 32];
        let descriptor = PasskeyDescriptor::test_fixture(ID, A, 3);
        let enrollment = PasskeyMaterial::test_fixture(descriptor.clone(), [9; 32], op);
        let callback = passkey_readback(&descriptor, Some(&enrollment), op);
        Vault::begin_factor_create(true, &dir, ID, A, op).unwrap();
        assert!(Vault::begin_factor_create(true, &dir, ID, A, op).is_err());
        assert!(Vault::preflight_registered_hardware_create(&dir, ID, A, op).is_err());
        Vault::record_hardware_create_descriptor(
            &dir,
            ID,
            &FactorDescriptor::Passkey(descriptor.clone()),
            op,
        )
        .unwrap();
        assert!(
            Vault::preflight_registered_hardware_create(&dir, ID, A, op).unwrap()
                == FactorDescriptor::Passkey(descriptor.clone())
        );
        assert!(
            Vault::locked_enrollment_descriptor(&dir, ID, [0; 32], 0, A, op).unwrap()
                == FactorDescriptor::Passkey(descriptor.clone())
        );
        assert!(Vault::locked_enrollment_descriptor(&dir, ID, [0; 32], 0, B, op).is_err());
        assert!(Vault::abandon_hardware_create(&dir, ID, A, op).is_err());
        let v = Vault::create(
            &dir,
            ID,
            PAYLOAD,
            Protection::Factor {
                enrollment: FactorMaterial::Passkey(&enrollment),
                operation_id: op,
                readback: FactorReadback::Passkey(&callback),
            },
        )
        .unwrap();
        assert_eq!(callback.calls.get(), 1);
        assert!(v.envelope.clear.is_none());
        assert_eq!(v.envelope.slots.len(), 1);
        assert!(!exists(&dir, INTENT).unwrap());
        drop(v);
        assert!(Vault::preflight_registered_hardware_create(&dir, ID, A, op).is_err());
        let material = PasskeyMaterial::test_fixture(descriptor.clone(), [9; 32], [32; 32]);
        assert!(matches!(
            Vault::open(
                &dir,
                ID,
                Unlock::Factor {
                    material: FactorMaterial::Passkey(&material),
                    operation_id: op
                }
            ),
            Err(Error::Passkey(crate::native_passkey::Error::StaleContext))
        ));
        let mut v = Vault::open(
            &dir,
            ID,
            Unlock::Factor {
                material: FactorMaterial::Passkey(&material),
                operation_id: [32; 32],
            },
        )
        .unwrap();
        assert_eq!(v.payload(), PAYLOAD);
        let mut changed = Envelope::decode(&read(&dir, "CURRENT").unwrap(), &ID).unwrap();
        changed.slots[0].factor = Some(FactorDescriptor::Passkey(PasskeyDescriptor::test_fixture(
            ID, A, 4,
        )));
        assert!(
            changed
                .unlock(&Unlock::Factor {
                    material: FactorMaterial::Passkey(&material),
                    operation_id: [32; 32]
                })
                .is_err()
        );
        assert!(
            v.apply(
                [33; 32],
                1,
                Unlock::Factor {
                    material: FactorMaterial::Passkey(&material),
                    operation_id: [32; 32]
                },
                Change::RemoveFactor {
                    slot: A,
                    passkey: true
                }
            )
            .is_err()
        );
        v.apply(
            [34; 32],
            1,
            Unlock::Factor {
                material: FactorMaterial::Passkey(&material),
                operation_id: [32; 32],
            },
            Change::AddPassword {
                slot: B,
                password: b"alternative",
            },
        )
        .unwrap();
        v.apply(
            [35; 32],
            2,
            pw(B, b"alternative"),
            Change::RemoveFactor {
                slot: A,
                passkey: true,
            },
        )
        .unwrap();
        drop(v);
        assert!(
            Vault::open(
                &dir,
                ID,
                Unlock::Factor {
                    material: FactorMaterial::Passkey(&material),
                    operation_id: [32; 32]
                }
            )
            .is_err()
        );
        assert_eq!(
            Vault::open(&dir, ID, pw(B, b"alternative"))
                .unwrap()
                .payload(),
            PAYLOAD
        );
    }
    #[test]
    fn passkey_candidate_exact_resume_requires_current_and_fresh_saved_assertion() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let op = [41; 32];
        let mutation = [42; 32];
        let mut v = Vault::create(
            &dir,
            ID,
            PAYLOAD,
            Protection::Password {
                slot: A,
                password: b"a",
            },
        )
        .unwrap();
        let original_key = Zeroizing::new(*v.dek);
        let original_slot = v.envelope.slots[0].clone();
        v.begin_factor_enrollment(true, mutation, 1, B, op).unwrap();
        // Intent alone leaves CURRENT usable, while competing mutation refuses.
        v.authenticate_current(pw(A, b"a")).unwrap();
        assert!(v.begin_factor_enrollment(true, mutation, 1, B, op).is_err());
        assert!(matches!(
            v.apply([43; 32], 1, pw(A, b"a"), Change::Unprotect),
            Err(Error::Pending)
        ));
        let descriptor = PasskeyDescriptor::test_fixture(ID, B, 5);
        let enrollment = PasskeyMaterial::test_fixture(descriptor.clone(), [9; 32], op);
        let callback = passkey_readback(&descriptor, Some(&enrollment), op);
        fail_next_selection();
        assert!(matches!(
            v.apply(
                mutation,
                1,
                pw(A, b"a"),
                Change::AddFactor {
                    descriptor: FactorDescriptor::Passkey(descriptor.clone()),
                    enrollment: Some(FactorMaterial::Passkey(&enrollment)),
                    operation_id: op,
                    readback: FactorReadback::Passkey(&callback)
                }
            ),
            Err(Error::Pending)
        ));
        assert_eq!(callback.calls.get(), 0);
        drop(v);
        assert!(matches!(
            Vault::open(&dir, ID, pw(A, b"a")),
            Err(Error::Pending)
        ));
        assert!(
            Vault::resume_retained(
                &dir,
                ID,
                [44; 32],
                1,
                pw(A, b"a"),
                Change::AddFactor {
                    descriptor: FactorDescriptor::Passkey(descriptor.clone()),
                    enrollment: None,
                    operation_id: op,
                    readback: FactorReadback::Passkey(&callback)
                }
            )
            .is_err()
        );
        assert!(
            Vault::resume_retained(
                &dir,
                ID,
                mutation,
                1,
                pw(A, b"wrong"),
                Change::AddFactor {
                    descriptor: FactorDescriptor::Passkey(descriptor.clone()),
                    enrollment: None,
                    operation_id: op,
                    readback: FactorReadback::Passkey(&callback)
                }
            )
            .is_err()
        );
        let mut v = Vault::resume_retained(
            &dir,
            ID,
            mutation,
            1,
            pw(A, b"a"),
            Change::AddFactor {
                descriptor: FactorDescriptor::Passkey(descriptor.clone()),
                enrollment: None,
                operation_id: op,
                readback: FactorReadback::Passkey(&callback),
            },
        )
        .unwrap();
        assert_eq!(callback.calls.get(), 1);
        assert_eq!(*v.dek, *original_key);
        assert!(v.envelope.slots[0] == original_slot);
        assert_eq!(v.payload(), PAYLOAD);
        let later_descriptor = PasskeyDescriptor::test_fixture(ID, [3; 16], 11);
        v.begin_factor_enrollment(true, [46; 32], 2, [3; 16], [47; 32])
            .unwrap();
        v.record_hardware_descriptor(
            [46; 32],
            2,
            &FactorDescriptor::Passkey(later_descriptor.clone()),
            [47; 32],
        )
        .unwrap();
        let later_intent = read(&dir, INTENT).unwrap();
        let later_receipt = read(&dir, DESCRIPTOR).unwrap();
        assert!(matches!(
            v.apply(
                mutation,
                1,
                pw(A, b"a"),
                Change::AddFactor {
                    descriptor: FactorDescriptor::Passkey(descriptor.clone()),
                    enrollment: None,
                    operation_id: op,
                    readback: FactorReadback::Passkey(&callback)
                }
            ),
            Err(Error::Pending)
        ));
        assert_eq!(*read(&dir, INTENT).unwrap(), *later_intent);
        assert_eq!(*read(&dir, DESCRIPTOR).unwrap(), *later_receipt);
        drop(v);
        let material = PasskeyMaterial::test_fixture(descriptor, [9; 32], [45; 32]);
        assert!(
            matches!(
                Vault::open(
                    &dir,
                    ID,
                    Unlock::Factor {
                        material: FactorMaterial::Passkey(&material),
                        operation_id: [45; 32]
                    }
                ),
                Err(Error::Pending)
            ),
            "the distinct later S04 intent guards ordinary opening"
        );
        let retained = Vault::open_for_initialization_resume(
            &dir,
            ID,
            Unlock::Factor {
                material: FactorMaterial::Passkey(&material),
                operation_id: [45; 32],
            },
        )
        .unwrap();
        assert_eq!(retained.payload(), PAYLOAD);
        assert_eq!(*read(&dir, INTENT).unwrap(), *later_intent);
        assert_eq!(*read(&dir, DESCRIPTOR).unwrap(), *later_receipt);
    }
    #[test]
    fn passkey_protect_cancelled_readback_retains_exact_candidate_and_rotates_custody() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let op = [51; 32];
        let mutation = [52; 32];
        let mut v = Vault::create(&dir, ID, PAYLOAD, Protection::Unprotected).unwrap();
        let old_key = Zeroizing::new(*v.dek);
        let current = read(&dir, "CURRENT").unwrap();
        v.begin_factor_enrollment(true, mutation, 1, A, op).unwrap();
        let descriptor = PasskeyDescriptor::test_fixture(ID, A, 7);
        let enrollment = PasskeyMaterial::test_fixture(descriptor.clone(), [9; 32], op);
        let callback = passkey_readback(&descriptor, Some(&enrollment), op);
        callback.cancelled.set(true);
        assert!(matches!(
            v.apply(
                mutation,
                1,
                Unlock::Unprotected,
                Change::ProtectFactor {
                    descriptor: FactorDescriptor::Passkey(descriptor.clone()),
                    enrollment: Some(FactorMaterial::Passkey(&enrollment)),
                    operation_id: op,
                    readback: FactorReadback::Passkey(&callback)
                }
            ),
            Err(Error::Passkey(crate::native_passkey::Error::Cancelled))
        ));
        assert_eq!(*read(&dir, "CURRENT").unwrap(), *current);
        assert!(exists(&dir, "CANDIDATE").unwrap());
        drop(v);
        callback.cancelled.set(false);
        let mut v = Vault::resume_retained(
            &dir,
            ID,
            mutation,
            1,
            Unlock::Unprotected,
            Change::ProtectFactor {
                descriptor: FactorDescriptor::Passkey(descriptor.clone()),
                enrollment: None,
                operation_id: op,
                readback: FactorReadback::Passkey(&callback),
            },
        )
        .unwrap();
        assert_ne!(*v.dek, *old_key);
        assert!(v.envelope.clear.is_none());
        assert_eq!(v.envelope.slots.len(), 1);
        assert_eq!(v.payload(), PAYLOAD);
        let current = PasskeyMaterial::test_fixture(descriptor.clone(), [9; 32], [53; 32]);
        v.apply(
            [54; 32],
            2,
            Unlock::Factor {
                material: FactorMaterial::Passkey(&current),
                operation_id: [53; 32],
            },
            Change::Unprotect,
        )
        .unwrap();
        drop(v);
        let unprotected = Vault::open(&dir, ID, Unlock::Unprotected).unwrap();
        assert!(unprotected.envelope.slots.is_empty());
        assert_eq!(unprotected.payload(), PAYLOAD);
    }

    #[test]
    fn password_alternatives_exact_bytes_replacement_and_current_authority() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        assert!(matches!(
            Vault::create(
                &dir,
                ID,
                PAYLOAD,
                Protection::Password {
                    slot: A,
                    password: b""
                }
            ),
            Err(Error::Limit)
        ));
        assert!(!dir.exists());
        let mut v = Vault::create(
            &dir,
            ID,
            PAYLOAD,
            Protection::Password {
                slot: A,
                password: b"a",
            },
        )
        .unwrap();
        assert!(v.is_protected().unwrap());
        assert_eq!(v.payload(), PAYLOAD);
        assert!(matches!(
            Vault::open(&dir, ID, pw(A, b"a")),
            Err(Error::Busy)
        ));
        let before = read(&dir, "CURRENT").unwrap();
        assert!(matches!(
            v.apply(
                [1; 32],
                1,
                pw(A, b"wrong"),
                Change::AddPassword {
                    slot: B,
                    password: b"b"
                }
            ),
            Err(Error::Authentication)
        ));
        assert_eq!(*before, *read(&dir, "CURRENT").unwrap());
        let exact = " é \t".as_bytes();
        v.apply(
            [1; 32],
            1,
            pw(A, b"a"),
            Change::AddPassword {
                slot: B,
                password: exact,
            },
        )
        .unwrap();
        assert_eq!(v.generation(), 2);
        drop(v);
        assert!(matches!(
            Vault::open(&dir, ID, pw(B, "é \t".as_bytes())),
            Err(Error::Authentication)
        ));
        let mut v = Vault::open(&dir, ID, pw(B, exact)).unwrap();
        assert_eq!(v.payload(), PAYLOAD);
        v.apply(
            [2; 32],
            2,
            pw(B, exact),
            Change::ReplacePassword {
                slot: A,
                password: b"new-a",
            },
        )
        .unwrap();
        // Completed exact retry is recognized, but a reused id for another
        // request is refused even if the caller knows a current factor.
        v.apply(
            [2; 32],
            2,
            pw(B, exact),
            Change::ReplacePassword {
                slot: A,
                password: b"new-a",
            },
        )
        .unwrap();
        assert!(
            v.apply(
                [2; 32],
                2,
                pw(B, exact),
                Change::ReplacePassword {
                    slot: A,
                    password: b"other"
                }
            )
            .is_err()
        );
        assert!(matches!(
            v.apply([3; 32], 2, pw(B, exact), Change::Payload(b"replacement")),
            Err(Error::Stale)
        ));
        assert!(matches!(
            v.apply([3; 32], 3, pw(A, b"a"), Change::Payload(b"replacement")),
            Err(Error::Authentication)
        ));
        assert!(matches!(
            v.authenticate_current(pw(A, b"a")),
            Err(Error::Authentication)
        ));
        v.authenticate_current(pw(B, exact)).unwrap();
        drop(v);
        assert!(Vault::open(&dir, ID, pw(A, b"a")).is_err());
        let mut v = Vault::open(&dir, ID, pw(A, b"new-a")).unwrap();
        assert_eq!(v.payload(), PAYLOAD);
        // Removing a slot may authenticate with that exact current slot.
        v.apply([3; 32], 3, pw(B, exact), Change::RemovePassword { slot: B })
            .unwrap();
        assert!(matches!(
            v.apply(
                [4; 32],
                4,
                pw(A, b"new-a"),
                Change::RemovePassword { slot: A }
            ),
            Err(Error::Invalid)
        ));
        drop(v);
        assert!(Vault::open(&dir, ID, pw(B, exact)).is_err());
        assert_eq!(
            Vault::open(&dir, ID, pw(A, b"new-a")).unwrap().payload(),
            PAYLOAD
        );
        let bytes = read(&dir, "CURRENT").unwrap();
        assert!(!bytes.windows(PAYLOAD.len()).any(|window| window == PAYLOAD));
    }

    #[test]
    fn mode_transitions_guard_interrupted_clear_key_and_rotate_dek() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let mut v = Vault::create(&dir, ID, PAYLOAD, Protection::Unprotected).unwrap();
        let old_key = Zeroizing::new(*v.dek);
        INTERRUPT.with(|flag| flag.set(true));
        assert!(matches!(
            v.apply(
                [10; 32],
                1,
                Unlock::Unprotected,
                Change::Protect {
                    slot: A,
                    password: b"a"
                }
            ),
            Err(Error::Pending)
        ));
        drop(v);
        assert!(matches!(
            Vault::open(&dir, ID, Unlock::Unprotected),
            Err(Error::Pending)
        ));
        assert!(
            Vault::resume(
                &dir,
                ID,
                [11; 32],
                1,
                Unlock::Unprotected,
                Change::Protect {
                    slot: A,
                    password: b"a"
                }
            )
            .is_err()
        );
        let mut v = Vault::resume(
            &dir,
            ID,
            [10; 32],
            1,
            Unlock::Unprotected,
            Change::Protect {
                slot: A,
                password: b"a",
            },
        )
        .unwrap();
        assert!(v.is_protected().unwrap());
        assert_ne!(*old_key, *v.dek);
        assert_eq!(v.payload(), PAYLOAD);
        let current = read(&dir, "CURRENT").unwrap();
        assert!(!current.windows(32).any(|w| w == old_key.as_slice()));
        assert!(
            v.apply([12; 32], 2, pw(A, b"wrong"), Change::Unprotect)
                .is_err()
        );
        INTERRUPT.with(|flag| flag.set(true));
        assert!(matches!(
            v.apply([12; 32], 2, pw(A, b"a"), Change::Unprotect),
            Err(Error::Pending)
        ));
        assert!(matches!(v.is_protected(), Err(Error::Pending)));
        assert!(matches!(
            v.authenticate_current(pw(A, b"a")),
            Err(Error::Pending)
        ));
        drop(v);
        assert!(matches!(
            Vault::open(&dir, ID, pw(A, b"a")),
            Err(Error::Pending)
        ));
        let mut v = Vault::resume(&dir, ID, [12; 32], 2, pw(A, b"a"), Change::Unprotect).unwrap();
        assert!(!v.is_protected().unwrap());
        assert_eq!(v.payload(), PAYLOAD);
        let clear = Zeroizing::new(*v.dek);
        v.apply(
            [13; 32],
            3,
            Unlock::Unprotected,
            Change::Protect {
                slot: B,
                password: b"b",
            },
        )
        .unwrap();
        assert_ne!(*clear, *v.dek);
        drop(v);
        assert!(Vault::open(&dir, ID, Unlock::Unprotected).is_err());
        let v = Vault::open(&dir, ID, pw(B, b"b")).unwrap();
        assert_eq!(v.payload(), PAYLOAD);
        drop(v);
        let names = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(names.len(), 2);
        assert!(!exists(&dir, "CANDIDATE").unwrap());
        assert!(
            !read(&dir, "CURRENT")
                .unwrap()
                .windows(32)
                .any(|w| w == clear.as_slice())
        );
    }

    #[test]
    fn bounded_codec_foreign_context_and_authenticated_configuration_refuse() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let v = Vault::create(
            &dir,
            ID,
            PAYLOAD,
            Protection::Password {
                slot: A,
                password: b"a",
            },
        )
        .unwrap();
        drop(v);
        let bytes = read(&dir, "CURRENT").unwrap();
        assert!(matches!(
            Envelope::decode(&bytes, &[43; 32]),
            Err(Error::Authentication)
        ));
        let mut excessive = bytes.to_vec();
        excessive[164..168].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            Envelope::decode(&excessive, &ID),
            Err(Error::Limit)
        ));
        assert!(matches!(password_limit(&[0; 1025]), Err(Error::Limit)));
        let mut unknown_method = bytes.to_vec();
        unknown_method[162] = 99;
        assert!(matches!(
            Envelope::decode(&unknown_method, &ID),
            Err(Error::Invalid)
        ));
        let mut unsupported = bytes.to_vec();
        unsupported[0] = 0;
        assert!(matches!(
            Envelope::decode(&unsupported, &ID),
            Err(Error::Invalid)
        ));
        let mut trailing = bytes.to_vec();
        trailing.push(0);
        assert!(matches!(
            Envelope::decode(&trailing, &ID),
            Err(Error::Invalid)
        ));
        assert!(Envelope::decode(&bytes[..bytes.len() - 1], &ID).is_err());
        assert!(matches!(
            Envelope::decode(&vec![0; MAX_ENVELOPE + 1], &ID),
            Err(Error::Limit)
        ));
        let mut envelope = Envelope::decode(&bytes, &ID).unwrap();
        envelope.mutation[0] ^= 1;
        assert!(envelope.unlock(&pw(A, b"a")).is_err());
        let mut envelope = Envelope::decode(&bytes, &ID).unwrap();
        envelope.slots[0].salt[0] ^= 1;
        assert!(envelope.unlock(&pw(A, b"a")).is_err());
        let mut envelope = Envelope::decode(&bytes, &ID).unwrap();
        envelope.ciphertext[0] ^= 1;
        assert!(envelope.unlock(&pw(A, b"a")).is_err());
        // Lost selection amid retained artifacts cannot become a fresh vault.
        fs::remove_file(dir.join("CURRENT")).unwrap();
        assert!(Vault::open(&dir, ID, pw(A, b"a")).is_err());
        assert!(Vault::create(&dir, ID, PAYLOAD, Protection::Unprotected).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    }

    #[test]
    fn exact_payload_resume_validates_authenticated_phase_and_refuses_methods() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let mut v = Vault::create(
            &dir,
            ID,
            PAYLOAD,
            Protection::Password {
                slot: A,
                password: b"a",
            },
        )
        .unwrap();
        fail_next_selection();
        assert!(matches!(
            v.apply(
                [30; 32],
                1,
                pw(A, b"a"),
                Change::Payload(b"persisted-next-phase")
            ),
            Err(Error::Pending)
        ));
        drop(v);
        assert!(matches!(
            Vault::open(&dir, ID, pw(A, b"a")),
            Err(Error::Pending)
        ));
        assert!(matches!(
            Vault::open_for_initialization_resume(&dir, ID, pw(A, b"wrong")),
            Err(Error::Authentication)
        ));
        let mut v = Vault::open_for_initialization_resume(&dir, ID, pw(A, b"a")).unwrap();
        assert_eq!(v.pending_payload_mutation().unwrap(), Some([30; 32]));
        let before = read(&dir, "CURRENT").unwrap();
        let candidate = read(&dir, "CANDIDATE").unwrap();
        assert!(matches!(
            v.resume_payload([31; 32], 1, pw(A, b"a"), |_, _| panic!(
                "foreign mutation reached validator"
            )),
            Err(Error::Pending)
        ));
        assert!(matches!(
            v.resume_payload([30; 32], 1, pw(A, b"wrong"), |_, _| panic!(
                "wrong factor reached validator"
            )),
            Err(Error::Authentication)
        ));
        assert!(matches!(
            v.resume_payload([30; 32], 1, pw(A, b"a"), |old, new| {
                assert_eq!(old, PAYLOAD);
                assert_eq!(new, b"persisted-next-phase");
                Err(Error::Invalid)
            }),
            Err(Error::Invalid)
        ));
        assert_eq!(*before, *read(&dir, "CURRENT").unwrap());
        assert_eq!(*candidate, *read(&dir, "CANDIDATE").unwrap());
        v.resume_payload([30; 32], 1, pw(A, b"a"), |old, new| {
            assert_eq!(old, PAYLOAD);
            assert_eq!(new, b"persisted-next-phase");
            Ok(())
        })
        .unwrap();
        assert_eq!(v.generation(), 2);
        assert_eq!(v.payload(), b"persisted-next-phase");
        assert_eq!(v.pending_payload_mutation().unwrap(), None);
        let completed = read(&dir, "CURRENT").unwrap();
        v.resume_payload([30; 32], 1, pw(A, b"a"), |old, new| {
            assert_eq!(old, b"persisted-next-phase");
            assert_eq!(old, new);
            Ok(())
        })
        .unwrap();
        assert_eq!(*completed, *read(&dir, "CURRENT").unwrap());
        fail_next_selection();
        assert!(matches!(
            v.apply(
                [31; 32],
                2,
                pw(A, b"a"),
                Change::AddPassword {
                    slot: B,
                    password: b"b"
                }
            ),
            Err(Error::Pending)
        ));
        assert!(matches!(
            v.resume_payload([31; 32], 2, pw(A, b"a"), |_, _| panic!(
                "method mutation reached initialization validator"
            )),
            Err(Error::Authentication)
        ));
        assert_eq!(*completed, *read(&dir, "CURRENT").unwrap());
        drop(v);
        let v = Vault::resume(
            &dir,
            ID,
            [31; 32],
            2,
            pw(A, b"a"),
            Change::AddPassword {
                slot: B,
                password: b"b",
            },
        )
        .unwrap();
        assert_eq!(v.payload(), b"persisted-next-phase");
    }

    #[test]
    fn payload_mutation_and_lock_inode_guard() {
        let scratch = Scratch::new();
        let dir = scratch.vault();
        let mut v = Vault::create(&dir, ID, PAYLOAD, Protection::Unprotected).unwrap();
        v.apply(
            [20; 32],
            1,
            Unlock::Unprotected,
            Change::Payload(b"exact-custody-progress"),
        )
        .unwrap();
        assert_eq!(v.payload(), b"exact-custody-progress");
        drop(v);
        let mut v = Vault::open(&dir, ID, Unlock::Unprotected).unwrap();
        assert_eq!(v.payload(), b"exact-custody-progress");
        fs::rename(dir.join("LOCK"), dir.join("OLD-LOCK")).unwrap();
        io(OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join("LOCK")))
        .unwrap();
        assert!(matches!(
            v.apply([21; 32], 2, Unlock::Unprotected, Change::Payload(b"bad")),
            Err(Error::Stale)
        ));
    }

    #[test]
    fn production_argon2id_measurement() {
        let started = std::time::Instant::now();
        let key = derive(b"a", &[9; 16]).unwrap();
        assert_ne!(*key, [0; 32]);
        let hwm = fs::read_to_string("/proc/self/status")
            .unwrap_or_default()
            .lines()
            .find(|line| line.starts_with("VmHWM:"))
            .unwrap_or("VmHWM unavailable")
            .to_owned();
        eprintln!(
            "S01A Argon2id v19 m=65536KiB t=3 p=4 salt=16 output=32 elapsed_ms={} workspace_bytes={} process_{}",
            started.elapsed().as_millis(),
            MEMORY_KIB as usize * std::mem::size_of::<Block>(),
            hwm
        );
    }
}
