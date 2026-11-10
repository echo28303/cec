//! Private, bounded custody for trusted setup. No transport or signing grant.
//!
//! CURRENT is the sole selection. CANDIDATE is never an opening fallback: its
//! presence guards ordinary opening until the exact operation is resumed.
use crate::native_hardware::{
    HardwareDescriptor, HardwareMaterial, HardwareReadback, MAX_DESCRIPTOR_BYTES,
};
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
    Hardware {
        enrollment: &'a HardwareMaterial,
        operation_id: [u8; 32],
        readback: &'a dyn HardwareReadback,
    },
}
pub(crate) enum Unlock<'a> {
    Unprotected,
    Password {
        slot: [u8; 16],
        password: &'a [u8],
    },
    Hardware {
        material: &'a HardwareMaterial,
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
    AddHardware {
        descriptor: &'a HardwareDescriptor,
        enrollment: Option<&'a HardwareMaterial>,
        operation_id: [u8; 32],
        readback: &'a dyn HardwareReadback,
    },
    ProtectHardware {
        descriptor: &'a HardwareDescriptor,
        enrollment: Option<&'a HardwareMaterial>,
        operation_id: [u8; 32],
        readback: &'a dyn HardwareReadback,
    },
    RemoveHardware {
        slot: [u8; 16],
    },
    Unprotect,
}

// These are public ciphertext and bounded unlock metadata, never secret keys.
#[derive(Clone, PartialEq, Eq)]
struct Slot {
    id: [u8; 16],
    salt: [u8; 16],
    hardware: Option<HardwareDescriptor>,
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

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    OsRng.try_fill_bytes(&mut bytes).map_err(|_| Error::Io)?;
    Ok(bytes)
}
fn password_limit(password: &[u8]) -> Result<()> {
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
    match &slot.hardware {
        None => {
            out.extend_from_slice(&[1, 0x13]);
            for cost in [MEMORY_KIB, PASSES, LANES] {
                out.extend_from_slice(&cost.to_le_bytes());
            }
            out.extend_from_slice(&slot.salt);
        }
        Some(descriptor) => {
            out.extend_from_slice(&[2, 1]);
            let bytes = descriptor.encode();
            out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&bytes);
        }
    }
}
fn make_hardware_slot(
    id: &[u8; 32],
    epoch: &[u8; 16],
    descriptor: &HardwareDescriptor,
    material: &HardwareMaterial,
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
        hardware: Some(descriptor.clone()),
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
        hardware: None,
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
                if saved.hardware.is_some() {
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
                Unlock::Hardware {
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
                let expected = saved.hardware.as_ref().ok_or(Error::Authentication)?;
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
            let (salt, hardware) = match (r.byte()?, r.byte()?) {
                (1, 0x13) => {
                    if r.u32()? != MEMORY_KIB || r.u32()? != PASSES || r.u32()? != LANES {
                        return Err(Error::Limit);
                    }
                    (r.array()?, None)
                }
                (2, 1) => {
                    let len = u16::from_le_bytes(r.array()?) as usize;
                    if len == 0 || len > MAX_DESCRIPTOR_BYTES {
                        return Err(Error::Limit);
                    }
                    let descriptor = HardwareDescriptor::decode(r.take(len)?)?;
                    if descriptor.vault_id() != *expected || descriptor.slot_id() != id {
                        return Err(Error::Authentication);
                    }
                    ([0; 16], Some(descriptor))
                }
                _ => return Err(Error::Invalid),
            };
            slots.push(Slot {
                id,
                salt,
                hardware,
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
fn write_candidate(dir: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = io(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("CANDIDATE")))?;
    io(file.write_all(bytes))?;
    io(file.sync_all())?;
    sync_dir(dir)
}
fn select_candidate(dir: &Path) -> Result<()> {
    io(fs::rename(dir.join("CANDIDATE"), dir.join("CURRENT")))?;
    sync_dir(dir)
}
const INTENT: &str = "HARDWARE-INTENT";
const DESCRIPTOR: &str = "HARDWARE-DESCRIPTOR";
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
fn require_hardware_intent(
    dir: &Path,
    id: [u8; 32],
    mutation: [u8; 32],
    generation: u64,
    slot: [u8; 16],
    operation: [u8; 32],
) -> Result<()> {
    if read(dir, INTENT)?.as_slice() != hardware_intent(id, mutation, generation, slot, operation) {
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
        Change::AddHardware { descriptor, .. } | Change::ProtectHardware { descriptor, .. } => {
            out.push(if matches!(change, Change::AddHardware { .. }) {
                6
            } else {
                7
            });
            out.extend_from_slice(&descriptor.encode());
        }
        Change::RemoveHardware { slot } => {
            out.push(8);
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
        Change::AddHardware {
            descriptor,
            operation_id,
            readback,
            ..
        }
        | Change::ProtectHardware {
            descriptor,
            operation_id,
            readback,
            ..
        } => {
            let saved = candidate
                .slots
                .iter()
                .find(|s| s.id == descriptor.slot_id())
                .and_then(|s| s.hardware.as_ref())
                .ok_or(Error::Authentication)?;
            if saved != *descriptor {
                return Err(Error::Authentication);
            }
            // Registration material is never used for saved-candidate readback.
            readback.check_current()?;
            let fresh = readback.authenticate(saved)?;
            candidate.unlock(&Unlock::Hardware {
                material: &fresh,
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
        Change::Protect { .. } | Change::ProtectHardware { .. }
    ) && (**old_key != **new_key || old.epoch != new.epoch)
    {
        return Err(Error::Authentication);
    }
    let valid = match change {
        Change::Payload(_) => {
            old.clear.as_deref() == new.clear.as_deref() && old.slots == new.slots
        }
        Change::AddHardware { descriptor, .. } => {
            let slot = descriptor.slot_id();
            old.clear.is_none()
                && new.clear.is_none()
                && new.slots.len() == old.slots.len() + 1
                && new.slots[..old.slots.len()] == old.slots
                && new
                    .slots
                    .last()
                    .is_some_and(|s| s.id == slot && s.hardware.as_ref() == Some(*descriptor))
                && !old.slots.iter().any(|s| s.id == slot)
        }
        Change::ProtectHardware { descriptor, .. } => {
            old.clear.is_some()
                && new.clear.is_none()
                && old.epoch != new.epoch
                && **old_key != **new_key
                && new.slots.len() == 1
                && new.slots[0].hardware.as_ref() == Some(*descriptor)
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
        Change::RemovePassword { slot } | Change::RemoveHardware { slot } => {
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
                    Protection::Hardware {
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
                    _ => return Err(Error::Invalid),
                }
            }
        } else {
            crate::secret_store::create_private_dir(dir).map_err(|_| Error::Io)?;
        }
        let lock = lock(dir, !exists(dir, "LOCK")?)?;
        if let Protection::Hardware {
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
            mutation: [0; 32],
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
            Protection::Hardware {
                enrollment,
                operation_id,
                ..
            } => {
                envelope.slots.push(make_hardware_slot(
                    &id,
                    &envelope.epoch,
                    enrollment.descriptor(),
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
        let (saved_key, saved_payload) = match &protection {
            Protection::Hardware {
                operation_id,
                readback,
                ..
            } => {
                let descriptor = persisted
                    .slots
                    .first()
                    .and_then(|s| s.hardware.as_ref())
                    .ok_or(Error::Authentication)?;
                readback.check_current()?;
                let fresh = readback.authenticate(descriptor)?;
                persisted.unlock(&Unlock::Hardware {
                    material: &fresh,
                    operation_id: *operation_id,
                })?
            }
            _ => persisted.unlock(&unlock)?,
        };
        if *saved_key != *dek || saved_payload.as_slice() != payload {
            return Err(Error::Authentication);
        }
        if let Protection::Hardware {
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
        if matches!(protection, Protection::Hardware { .. }) {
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
        if exists(dir, "CANDIDATE")? && !allow_pending {
            return Err(Error::Pending);
        }
        let selected = read(dir, "CURRENT")?;
        let envelope = Envelope::decode(&selected, &id)?;
        let (dek, payload) = envelope.unlock(unlock)?;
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
        if !exists(dir, "CANDIDATE")?
            && (vault.envelope.mutation != mutation || vault.envelope.base != expected_generation)
        {
            return Err(Error::Stale);
        }
        vault.apply(mutation, expected_generation, current, change)?;
        Ok(vault)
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
        )
    }
    pub(crate) fn begin_hardware_create(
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
            &hardware_intent(id, [0; 32], 0, slot, operation),
        )
    }
    /// Registered credential continuation is eligible only before any custody
    /// payload has been written. The returned descriptor confers no authority.
    pub(crate) fn preflight_registered_hardware_create(
        dir: &Path,
        id: [u8; 32],
        slot: [u8; 16],
        operation: [u8; 32],
    ) -> Result<HardwareDescriptor> {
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
        descriptor: &HardwareDescriptor,
        operation: [u8; 32],
    ) -> Result<()> {
        let _lease = lock(dir, false)?;
        require_hardware_intent(dir, id, [0; 32], 0, descriptor.slot_id(), operation)?;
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
    ) -> Result<HardwareDescriptor> {
        require_hardware_intent(dir, id, mutation, generation, slot, operation)?;
        let descriptor = HardwareDescriptor::decode(&read(dir, DESCRIPTOR)?)?;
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
    pub(crate) fn begin_hardware_enrollment(
        &self,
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
            &hardware_intent(self.envelope.id, mutation, generation, slot, operation),
        )
    }
    pub(crate) fn record_hardware_descriptor(
        &self,
        mutation: [u8; 32],
        generation: u64,
        descriptor: &HardwareDescriptor,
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
    ) -> Result<HardwareDescriptor> {
        let envelope = Envelope::decode(
            &read(dir, if candidate { "CANDIDATE" } else { "CURRENT" })?,
            &id,
        )?;
        envelope
            .slots
            .into_iter()
            .find(|s| s.id == slot)
            .and_then(|s| s.hardware)
            .ok_or(Error::Authentication)
    }
    pub(crate) fn hardware_descriptor(&self, slot: [u8; 16]) -> Result<HardwareDescriptor> {
        self.is_protected()?;
        self.envelope
            .slots
            .iter()
            .find(|s| s.id == slot)
            .and_then(|s| s.hardware.clone())
            .ok_or(Error::Authentication)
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
        let raw = read(&self.dir, "CURRENT")?;
        if <[u8; 32]>::from(Sha256::digest(&raw)) != self.selected_hash {
            return Err(Error::Stale);
        }
        Ok(self.envelope.clear.is_none())
    }
    pub(crate) fn payload(&self) -> &[u8] {
        &self.payload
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
                if let Change::AddHardware {
                    descriptor,
                    operation_id,
                    ..
                }
                | Change::ProtectHardware {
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
                Change::AddHardware {
                    descriptor,
                    operation_id,
                    ..
                }
                | Change::ProtectHardware {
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
            Change::AddHardware { .. } | Change::ProtectHardware { .. }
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
            Change::AddHardware {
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
                    material,
                    *operation_id,
                    &key,
                )?);
            }
            Change::ProtectHardware {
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
                    material,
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
                if candidate.slots[index].hardware.is_some() {
                    return Err(Error::Invalid);
                }
                candidate.slots[index] =
                    make_slot(&candidate.id, &candidate.epoch, *slot, password, &key)?;
            }
            Change::RemovePassword { slot } | Change::RemoveHardware { slot } => {
                if candidate.slots.len() <= 1 {
                    return Err(Error::Invalid);
                }
                let index = candidate
                    .slots
                    .iter()
                    .position(|s| s.id == *slot)
                    .ok_or(Error::Invalid)?;
                if candidate.slots[index].hardware.is_some()
                    != matches!(change, Change::RemoveHardware { .. })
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
        #[cfg(test)]
        if INTERRUPT.with(|flag| flag.replace(false)) {
            return Err(Error::Pending);
        }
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
        descriptor: &HardwareDescriptor,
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
        if exists(&self.dir, DESCRIPTOR)?
            && read(&self.dir, DESCRIPTOR)?.as_slice() != descriptor.encode()
        {
            return Err(Error::Pending);
        }
        Ok(())
    }
    fn before_select(&self, change: &Change<'_>, candidate: &[u8]) -> Result<()> {
        if let Change::AddHardware {
            descriptor,
            operation_id,
            readback,
            ..
        }
        | Change::ProtectHardware {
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
    fn pw(slot: [u8; 16], password: &[u8]) -> Unlock<'_> {
        Unlock::Password { slot, password }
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
        v.record_hardware_descriptor([64; 32], 1, &descriptor, op)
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
        Vault::record_hardware_create_descriptor(&dir, ID, &descriptor, op).unwrap();
        assert!(
            Vault::preflight_registered_hardware_create(&dir, ID, A, op).unwrap() == descriptor
        );
        assert!(
            Vault::locked_enrollment_descriptor(&dir, ID, [0; 32], 0, A, op).unwrap() == descriptor
        );
        assert!(Vault::locked_enrollment_descriptor(&dir, ID, [0; 32], 0, B, op).is_err());
        assert!(Vault::abandon_hardware_create(&dir, ID, A, op).is_err());
        let v = Vault::create(
            &dir,
            ID,
            PAYLOAD,
            Protection::Hardware {
                enrollment: &enrollment,
                operation_id: op,
                readback: &callback,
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
                Unlock::Hardware {
                    material: &material,
                    operation_id: op
                }
            ),
            Err(Error::Hardware(crate::native_hardware::Error::StaleContext))
        ));
        let mut v = Vault::open(
            &dir,
            ID,
            Unlock::Hardware {
                material: &material,
                operation_id: [32; 32],
            },
        )
        .unwrap();
        assert_eq!(v.payload(), PAYLOAD);
        let mut changed = Envelope::decode(&read(&dir, "CURRENT").unwrap(), &ID).unwrap();
        changed.slots[0].hardware = Some(HardwareDescriptor::test_fixture(ID, A, 4));
        assert!(
            changed
                .unlock(&Unlock::Hardware {
                    material: &material,
                    operation_id: [32; 32]
                })
                .is_err()
        );
        assert!(
            v.apply(
                [33; 32],
                1,
                Unlock::Hardware {
                    material: &material,
                    operation_id: [32; 32]
                },
                Change::RemoveHardware { slot: A }
            )
            .is_err()
        );
        v.apply(
            [34; 32],
            1,
            Unlock::Hardware {
                material: &material,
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
            Change::RemoveHardware { slot: A },
        )
        .unwrap();
        drop(v);
        assert!(
            Vault::open(
                &dir,
                ID,
                Unlock::Hardware {
                    material: &material,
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
                Change::AddHardware {
                    descriptor: &descriptor,
                    enrollment: Some(&enrollment),
                    operation_id: op,
                    readback: &callback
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
                Change::AddHardware {
                    descriptor: &descriptor,
                    enrollment: None,
                    operation_id: op,
                    readback: &callback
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
                Change::AddHardware {
                    descriptor: &descriptor,
                    enrollment: None,
                    operation_id: op,
                    readback: &callback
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
            Change::AddHardware {
                descriptor: &descriptor,
                enrollment: None,
                operation_id: op,
                readback: &callback,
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
        v.record_hardware_descriptor([46; 32], 2, &later_descriptor, [47; 32])
            .unwrap();
        let later_intent = read(&dir, INTENT).unwrap();
        let later_receipt = read(&dir, DESCRIPTOR).unwrap();
        assert!(matches!(
            v.apply(
                mutation,
                1,
                pw(A, b"a"),
                Change::AddHardware {
                    descriptor: &descriptor,
                    enrollment: None,
                    operation_id: op,
                    readback: &callback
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
                Unlock::Hardware {
                    material: &material,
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
                Change::ProtectHardware {
                    descriptor: &descriptor,
                    enrollment: Some(&enrollment),
                    operation_id: op,
                    readback: &callback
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
            Change::ProtectHardware {
                descriptor: &descriptor,
                enrollment: None,
                operation_id: op,
                readback: &callback,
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
            Unlock::Hardware {
                material: &current,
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
