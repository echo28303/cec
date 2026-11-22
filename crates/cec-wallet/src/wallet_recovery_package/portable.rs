//! S05 FullWallet protection. Package authority is independent of local unlock.
//! Only an opaque inactive import leaves this module; no restore capability.
use super::*;
use crate::native_hardware::{PackageHardwareDescriptor, PackageHardwareMaterial};
use crate::native_passkey::{PackagePasskeyDescriptor, PackagePasskeyMaterial};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{AeadInPlace, KeyInit},
};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};

const MAGIC: &[u8; 10] = b"CECW05RP\0\x01";
const CONTEXT: &[u8; 10] = b"CECW05FC\0\x01";
const MAX_CONTEXT: usize = 16384;
const MAX_DESCRIPTOR: usize = 4096;
const MAX_METHODS: usize = 3;
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut value = [0; N];
    OsRng
        .try_fill_bytes(&mut value)
        .map_err(|_| WalletError::Crypto)?;
    Ok(value)
}
pub fn random_package_id() -> Result<[u8; 32]> {
    random()
}
fn tagged(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(bytes);
    h.finalize().into()
}
#[derive(Clone)]
pub enum MethodDescriptor {
    Password {
        slot: [u8; 16],
        salt: [u8; 16],
        hkdf_salt: [u8; 32],
    },
    Passkey(PackagePasskeyDescriptor),
    Hardware(PackageHardwareDescriptor),
}
impl MethodDescriptor {
    pub fn password(slot: [u8; 16]) -> Result<Self> {
        Ok(Self::Password {
            slot,
            salt: random()?,
            hkdf_salt: random()?,
        })
    }
    pub fn slot_id(&self) -> [u8; 16] {
        match self {
            Self::Password { slot, .. } => *slot,
            Self::Passkey(d) => d.slot_id(),
            Self::Hardware(d) => d.slot_id(),
        }
    }
    fn kind(&self) -> u8 {
        match self {
            Self::Password { .. } => 1,
            Self::Passkey(_) => 2,
            Self::Hardware(_) => 3,
        }
    }
    fn encode(&self) -> Vec<u8> {
        match self {
            Self::Password {
                salt, hkdf_salt, ..
            } => [salt.as_slice(), hkdf_salt.as_slice()].concat(),
            Self::Passkey(d) => d.encode(),
            Self::Hardware(d) => d.encode(),
        }
    }
}
#[derive(Clone)]
struct Slot {
    descriptor: MethodDescriptor,
    nonce: [u8; 24],
}
/// Public opening metadata only. Full source identity and coverage stay encrypted.
#[derive(Clone)]
pub struct PortablePlan {
    package_id: [u8; 32],
    nonce: [u8; 24],
    slots: Vec<Slot>,
}
impl PortablePlan {
    pub fn new(package_id: [u8; 32], methods: Vec<MethodDescriptor>) -> Result<Self> {
        let plan = Self {
            package_id,
            nonce: random()?,
            slots: methods
                .into_iter()
                .map(|descriptor| {
                    Ok(Slot {
                        descriptor,
                        nonce: random()?,
                    })
                })
                .collect::<Result<_>>()?,
        };
        Self::decode(&plan.encode())
    }
    pub fn package_id(&self) -> [u8; 32] {
        self.package_id
    }
    pub fn methods(&self) -> impl Iterator<Item = &MethodDescriptor> {
        self.slots.iter().map(|s| &s.descriptor)
    }
    pub fn context_commitment(&self) -> [u8; 32] {
        tagged(b"CEC-S05-FULLWALLET-CONTEXT-v1\0", &self.encode())
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = CONTEXT.to_vec();
        out.extend(self.package_id);
        out.extend(self.nonce);
        out.push(self.slots.len() as u8);
        for slot in &self.slots {
            out.push(slot.descriptor.kind());
            out.extend(slot.descriptor.slot_id());
            out.extend(slot.nonce);
            let d = slot.descriptor.encode();
            out.extend((d.len() as u16).to_be_bytes());
            out.extend(d);
        }
        out
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        require(raw.len() <= MAX_CONTEXT)?;
        let mut r = Reader::new(raw);
        require(r.take(CONTEXT.len())? == CONTEXT)?;
        let package_id = r.array()?;
        require(package_id != [0; 32])?;
        let nonce = r.array()?;
        let count = r.byte()? as usize;
        require(count > 0 && count <= MAX_METHODS)?;
        let mut slots = Vec::new();
        let mut previous = None;
        let mut kinds = Vec::new();
        for _ in 0..count {
            let kind = r.byte()?;
            let id = r.array()?;
            require(id != [0; 16] && previous.is_none_or(|p| p < id) && !kinds.contains(&kind))?;
            previous = Some(id);
            kinds.push(kind);
            let nonce = r.array()?;
            let n = u16::from_be_bytes(r.array()?) as usize;
            require(n > 0 && n <= MAX_DESCRIPTOR)?;
            let d = r.take(n)?;
            let descriptor = match kind {
                1 => {
                    require(d.len() == 48)?;
                    MethodDescriptor::Password {
                        slot: id,
                        salt: d[..16].try_into().unwrap(),
                        hkdf_salt: d[16..].try_into().unwrap(),
                    }
                }
                2 => {
                    let v =
                        PackagePasskeyDescriptor::decode(d).map_err(|_| WalletError::Artifact)?;
                    require(v.package_id() == package_id && v.slot_id() == id)?;
                    MethodDescriptor::Passkey(v)
                }
                3 => {
                    let v =
                        PackageHardwareDescriptor::decode(d).map_err(|_| WalletError::Artifact)?;
                    require(v.package_id() == package_id && v.slot_id() == id)?;
                    MethodDescriptor::Hardware(v)
                }
                _ => return Err(WalletError::Artifact),
            };
            slots.push(Slot { descriptor, nonce });
        }
        r.end()?;
        let plan = Self {
            package_id,
            nonce,
            slots,
        };
        require(plan.encode() == raw)?;
        Ok(plan)
    }
}
/// Native-only fresh inputs. No constructor accepts a local vault material.
pub enum MethodMaterial {
    Password {
        slot: [u8; 16],
        password: Zeroizing<Vec<u8>>,
    },
    Passkey {
        descriptor: PackagePasskeyDescriptor,
        material: PackagePasskeyMaterial,
        operation: [u8; 32],
    },
    Hardware {
        descriptor: PackageHardwareDescriptor,
        material: PackageHardwareMaterial,
        operation: [u8; 32],
    },
}
impl MethodMaterial {
    fn slot_id(&self) -> [u8; 16] {
        match self {
            Self::Password { slot, .. } => *slot,
            Self::Passkey { descriptor, .. } => descriptor.slot_id(),
            Self::Hardware { descriptor, .. } => descriptor.slot_id(),
        }
    }
    fn key(self, expected: &MethodDescriptor, context: [u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        match (self, expected) {
            (
                Self::Password { slot, password },
                MethodDescriptor::Password {
                    slot: want,
                    salt,
                    hkdf_salt,
                },
            ) => {
                require(slot == *want && !password.is_empty() && password.len() <= 1024)?;
                let params = Params::new(65536, 3, 4, Some(32)).map_err(|_| WalletError::Crypto)?;
                let mut memory = Zeroizing::new(vec![Block::default(); 65536]);
                let mut base = Zeroizing::new([0; 32]);
                Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                    .hash_password_into_with_memory(&password, salt, &mut *base, &mut *memory)
                    .map_err(|_| WalletError::Crypto)?;
                let mut key = Zeroizing::new([0; 32]);
                let mut info = b"CEC-S05-PASSWORD-KEK-v1\0".to_vec();
                info.extend(context);
                info.extend(slot);
                Hkdf::<Sha256>::new(Some(hkdf_salt), &*base)
                    .expand(&info, &mut *key)
                    .map_err(|_| WalletError::Crypto)?;
                Ok(key)
            }
            (
                Self::Passkey {
                    descriptor,
                    material,
                    operation,
                },
                MethodDescriptor::Passkey(want),
            ) => {
                require(descriptor.encode() == want.encode())?;
                material
                    .key_for(want, operation, context)
                    .map_err(|_| WalletError::RecoveryGuarded)
            }
            (
                Self::Hardware {
                    descriptor,
                    material,
                    operation,
                },
                MethodDescriptor::Hardware(want),
            ) => {
                require(descriptor.encode() == want.encode())?;
                material
                    .key_for(want, operation, context)
                    .map_err(|_| WalletError::RecoveryGuarded)
            }
            _ => Err(WalletError::RecoveryGuarded),
        }
    }
}
fn seal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], data: &mut Vec<u8>) -> Result<()> {
    XChaCha20Poly1305::new(key.into())
        .encrypt_in_place(XNonce::from_slice(nonce), aad, data)
        .map_err(|_| WalletError::Crypto)
}
fn unseal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], data: &mut Vec<u8>) -> Result<()> {
    XChaCha20Poly1305::new(key.into())
        .decrypt_in_place(XNonce::from_slice(nonce), aad, data)
        .map_err(|_| WalletError::Crypto)
}
fn wrapper_aad(context: &[u8], content: [u8; 32], slot: [u8; 16]) -> Vec<u8> {
    let mut b = b"CEC-S05-KEY-WRAP-v1\0".to_vec();
    b.extend((context.len() as u32).to_be_bytes());
    b.extend(context);
    b.extend(content);
    b.extend(slot);
    b
}
/// Fresh method authority consumed before the final admission check. Only these
/// opaque package-bound keys survive into already-admitted encrypted file work.
pub(crate) struct PreparedMethods {
    context: [u8; 32],
    keys: Vec<Zeroizing<[u8; 32]>>,
}
/// Exact protected candidate, retained before no-clobber publication. No key.
pub struct PortableCandidate {
    bytes: Zeroizing<Vec<u8>>,
}
impl PortableCandidate {
    pub fn seal(
        plan: &PortablePlan,
        capture: &RecoveryCapture,
        materials: Vec<MethodMaterial>,
    ) -> Result<Self> {
        Self::seal_body(plan, &capture.raw, materials)
    }
    pub(crate) fn seal_body(
        plan: &PortablePlan,
        body: &[u8],
        materials: Vec<MethodMaterial>,
    ) -> Result<Self> {
        Self::seal_body_with_key(plan, body, materials, Zeroizing::new(random::<32>()?))
    }
    pub(crate) fn seal_body_with_key(
        plan: &PortablePlan,
        body: &[u8],
        materials: Vec<MethodMaterial>,
        key: Zeroizing<[u8; 32]>,
    ) -> Result<Self> {
        require(wire::portable_context(body)? == plan.context_commitment())?;
        let prepared = Self::prepare_methods(plan, materials)?;
        Self::seal_prepared(plan, body, prepared, key)
    }
    pub(crate) fn prepare_methods(
        plan: &PortablePlan,
        materials: Vec<MethodMaterial>,
    ) -> Result<PreparedMethods> {
        require(materials.len() == plan.slots.len())?;
        let mut materials = materials.into_iter().map(Some).collect::<Vec<_>>();
        let mut keys = Vec::with_capacity(plan.slots.len());
        for slot in &plan.slots {
            let i = materials
                .iter()
                .position(|m| {
                    m.as_ref()
                        .is_some_and(|m| m.slot_id() == slot.descriptor.slot_id())
                })
                .ok_or(WalletError::RecoveryGuarded)?;
            keys.push(
                materials[i]
                    .take()
                    .unwrap()
                    .key(&slot.descriptor, plan.context_commitment())?,
            );
        }
        Ok(PreparedMethods {
            context: plan.context_commitment(),
            keys,
        })
    }
    pub(crate) fn seal_prepared(
        plan: &PortablePlan,
        body: &[u8],
        prepared: PreparedMethods,
        key: Zeroizing<[u8; 32]>,
    ) -> Result<Self> {
        require(
            prepared.context == plan.context_commitment()
                && prepared.keys.len() == plan.slots.len(),
        )?;
        require(wire::portable_context(body)? == prepared.context)?;
        let context = plan.encode();
        let content = tagged(b"CEC-S05-CONTENT-v1\0", body);
        let mut header = MAGIC.to_vec();
        header.extend((context.len() as u32).to_be_bytes());
        header.extend(&context);
        header.extend(content);
        for (slot, kek) in plan.slots.iter().zip(prepared.keys) {
            let mut wrapped = Zeroizing::new(key.to_vec());
            seal(
                &kek,
                &slot.nonce,
                &wrapper_aad(&context, content, slot.descriptor.slot_id()),
                &mut wrapped,
            )?;
            require(wrapped.len() == 48)?;
            header.extend(wrapped.iter());
        }
        let mut encrypted = Zeroizing::new(body.to_vec());
        seal(&key, &plan.nonce, &header, &mut encrypted)?;
        require(header.len() + encrypted.len() <= MAX_CIPHERTEXT)?;
        header.extend(encrypted.iter());
        Ok(Self {
            bytes: Zeroizing::new(header),
        })
    }
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub(crate) fn into_bytes(self) -> Zeroizing<Vec<u8>> {
        self.bytes
    }
    pub(crate) fn from_retained(plan: &PortablePlan, bytes: &[u8]) -> Result<Self> {
        let parsed = parse(bytes)?;
        require(parsed.plan.encode() == plan.encode())?;
        Ok(Self {
            bytes: Zeroizing::new(bytes.to_vec()),
        })
    }
    pub fn ciphertext_digest(&self) -> [u8; 32] {
        digest(&self.bytes)
    }
    pub(crate) fn publish_saved(&self, path: &Path) -> Result<()> {
        if files::exists(path)? {
            require(files::read(path, MAX_CIPHERTEXT)?.as_slice() == self.bytes.as_slice())?;
        } else {
            files::publish_new(path, &self.bytes)?;
        }
        files::resync(path, &self.bytes)
    }
}
struct Parsed<'a> {
    plan: PortablePlan,
    context: &'a [u8],
    content: [u8; 32],
    wrappers: Vec<&'a [u8]>,
    header: &'a [u8],
    ciphertext: &'a [u8],
}
fn parse(raw: &[u8]) -> Result<Parsed<'_>> {
    require(raw.len() <= MAX_CIPHERTEXT)?;
    let mut r = Reader::new(raw);
    require(r.take(MAGIC.len())? == MAGIC)?;
    let n = u32::from_be_bytes(r.array()?) as usize;
    require(n > 0 && n <= MAX_CONTEXT)?;
    let context = r.take(n)?;
    let plan = PortablePlan::decode(context)?;
    let content = r.array()?;
    let mut wrappers = Vec::new();
    for _ in &plan.slots {
        wrappers.push(r.take(48)?);
    }
    let header = &raw[..r.at];
    let ciphertext = &raw[r.at..];
    require(ciphertext.len() >= 16 && ciphertext.len() <= MAX_PLAINTEXT + 16)?;
    Ok(Parsed {
        plan,
        context,
        content,
        wrappers,
        header,
        ciphertext,
    })
}
fn open_body(
    raw: &[u8],
    expected: &PortablePlan,
    material: MethodMaterial,
) -> Result<Zeroizing<Vec<u8>>> {
    let p = parse(raw)?;
    require(p.plan.encode() == expected.encode())?;
    let i = p
        .plan
        .slots
        .iter()
        .position(|s| s.descriptor.slot_id() == material.slot_id())
        .ok_or(WalletError::RecoveryGuarded)?;
    let slot = &p.plan.slots[i];
    let kek = material.key(&slot.descriptor, p.plan.context_commitment())?;
    let mut key = Zeroizing::new(p.wrappers[i].to_vec());
    unseal(
        &kek,
        &slot.nonce,
        &wrapper_aad(p.context, p.content, slot.descriptor.slot_id()),
        &mut key,
    )?;
    require(key.len() == 32)?;
    let mut key_array = Zeroizing::new([0; 32]);
    key_array.copy_from_slice(&key);
    let mut body = Zeroizing::new(p.ciphertext.to_vec());
    unseal(&key_array, &p.plan.nonce, p.header, &mut body)?;
    require(
        tagged(b"CEC-S05-CONTENT-v1\0", &body) == p.content
            && wire::portable_context(&body)? == p.plan.context_commitment(),
    )?;
    Ok(body)
}
/// Deliberately omits W03's select_account/restore and any writable Catalog API.
pub struct InactiveImport {
    plan: PortablePlan,
    intended_digest: [u8; 32],
    saved_file: Option<SavedFileVerification>,
    verified_at: std::time::Instant,
    exercised_method: crate::native_session::OpeningMethod,
    exercised_slot: [u8; 16],
    package: ValidatedRecoveryPackage,
    ciphertext_digest: [u8; 32],
    package_id: [u8; 32],
}
/// Owning saved-file evidence, minted only after authenticated full-file opening
/// and material validation. It grants no financial restore or writer authority.
/// Paths, descriptors and authenticated capture joins stay private, with no
/// Debug, serialization, Clone or caller-supplied constructor.
pub(crate) struct SavedFileVerification {
    identity: files::SavedIdentity,
    package_id: [u8; 32],
    body_version: u8,
    summary: RecoveryPreview,
    enrolled_methods: Vec<crate::native_session::OpeningMethod>,
    exercised_method: crate::native_session::OpeningMethod,
    exercised_slot: [u8; 16],
    verified_at_unix_ms: u64,
}
impl SavedFileVerification {
    pub(crate) fn verify_location(&self, path: &Path) -> Result<()> {
        self.identity.recheck(path)
    }
    pub(crate) fn ciphertext_digest(&self) -> [u8; 32] {
        self.identity.digest()
    }
    pub(crate) fn ciphertext_len(&self) -> u64 {
        self.identity.len()
    }
    pub(crate) fn package_id(&self) -> [u8; 32] {
        self.package_id
    }
    pub(crate) fn body_version(&self) -> u8 {
        self.body_version
    }
    pub(crate) fn summary(&self) -> &RecoveryPreview {
        &self.summary
    }
    pub(crate) fn enrolled_methods(&self) -> Vec<crate::native_session::OpeningMethod> {
        self.enrolled_methods.clone()
    }
    pub(crate) fn exercised_method(&self) -> crate::native_session::OpeningMethod {
        self.exercised_method
    }
    pub(crate) fn exercised_slot(&self) -> [u8; 16] {
        self.exercised_slot
    }
    /// Historical local wall-clock observation, not a monotonic age or trusted
    /// service timestamp. Persist this original cut unchanged on later display.
    pub(crate) fn verified_at_unix_ms(&self) -> u64 {
        self.verified_at_unix_ms
    }
}
impl InactiveImport {
    pub(crate) fn check_external_swap_derived_owner(&self, expected: [u8; 32]) -> Result<()> {
        let payload = wire::decode_current(&self.package._raw)?;
        let root = cec_wallet_keys::RootSecret::from_bytes(*payload.derived.root);
        let mut present = false;
        for row in self.captured_accounts() {
            let leaf = root.derive_nam_account_seed(row.path);
            if crate::nam_owner_from_seed(leaf.borrow_for_nam())? == expected {
                require(!present)?;
                present = true;
            }
        }
        require(present)
    }

    pub(crate) fn into_saved_file_verification(self) -> Result<SavedFileVerification> {
        self.saved_file.ok_or(WalletError::RecoveryGuarded)
    }

    pub(crate) fn matches_intended(&self, intended: &IntendedCapture) -> Result<bool> {
        Ok(self.intended_digest
            == digest(
                &serde_json::to_vec(&super::records::IntendedRecord::new(intended))
                    .map_err(|_| WalletError::Artifact)?,
            ))
    }
    /// Only native lifecycle/application code receives authenticated contents.
    pub(crate) fn verified_personal_snapshot(
        &self,
    ) -> Result<crate::personal_records::PersonalSnapshot> {
        require(self.saved_file.is_some())?;
        self.package.verified_personal_snapshot()
    }
    pub(crate) fn inventory_verified_at(&self) -> std::time::Instant {
        self.verified_at
    }
    pub(crate) fn inventory_saved_file_verified(&self) -> bool {
        self.saved_file.is_some()
    }
    pub(crate) fn inventory_exercised_method(&self) -> crate::native_session::OpeningMethod {
        self.exercised_method
    }
    pub(crate) fn saved_file_verification(&self) -> Result<&SavedFileVerification> {
        self.saved_file.as_ref().ok_or(WalletError::RecoveryGuarded)
    }
    pub(crate) fn inventory_package(&self) -> &ValidatedRecoveryPackage {
        &self.package
    }
    pub(crate) fn inventory_methods(&self) -> Vec<crate::native_session::OpeningMethod> {
        use crate::native_session::OpeningMethod;
        self.plan
            .methods()
            .map(|m| match m {
                MethodDescriptor::Password { .. } => OpeningMethod::Password,
                MethodDescriptor::Hardware(..) => OpeningMethod::Hardware,
                MethodDescriptor::Passkey(..) => OpeningMethod::Passkey,
            })
            .collect()
    }
    /// Consumed only by the native protected-master adoption boundary. No public
    /// imported value can turn captured metadata into a writable Catalog.
    pub(crate) fn into_validated_master(self) -> Result<super::ValidatedMasterMaterial> {
        super::ValidatedMasterMaterial::from_package(self.package)
    }
    pub fn summary(&self) -> &RecoveryPreview {
        self.package.summary()
    }
    pub fn captured_accounts(&self) -> &[Account] {
        self.package.snapshot.accounts()
    }
    pub fn captured_imports(&self) -> &[cec_wallet_catalog::ImportReceipt] {
        self.package.snapshot.imports()
    }
    pub fn later_account_count(&self) -> Option<u64> {
        None
    }
    pub fn package_id(&self) -> [u8; 32] {
        self.package_id
    }
    pub fn ciphertext_digest(&self) -> [u8; 32] {
        self.ciphertext_digest
    }
    pub fn status(&self) -> &'static str {
        "INACTIVE_IMPORT"
    }
}
pub fn saved_plan(path: &Path) -> Result<PortablePlan> {
    Ok(parse(&files::read(path, MAX_CIPHERTEXT)?)?.plan)
}
pub fn import_file(
    path: &Path,
    plan: &PortablePlan,
    material: MethodMaterial,
    intended: &IntendedCapture,
    approval: &RecoveryPreview,
    checker: &OfflineChecker,
) -> Result<InactiveImport> {
    import_saved_file(path, plan, material, intended, approval, checker, None)
}
/// Explicit current-body import; original S05 import remains a v1-only route.
/// Trusted helper pins are installation inputs, never supplied by the package.
pub fn import_file_with_imports(
    path: &Path,
    plan: &PortablePlan,
    material: MethodMaterial,
    intended: &IntendedCapture,
    approval: &RecoveryPreview,
    checker: &OfflineChecker,
    helpers: &cec_disclosure::account_view::PinnedHelpers,
) -> Result<InactiveImport> {
    import_saved_file(
        path,
        plan,
        material,
        intended,
        approval,
        checker,
        Some(helpers),
    )
}
fn import_saved_file(
    path: &Path,
    plan: &PortablePlan,
    material: MethodMaterial,
    intended: &IntendedCapture,
    approval: &RecoveryPreview,
    checker: &OfflineChecker,
    helpers: Option<&cec_disclosure::account_view::PinnedHelpers>,
) -> Result<InactiveImport> {
    let selected = files::SavedRead::open(path, MAX_CIPHERTEXT)?;
    let mut inactive = import_bytes(
        selected.bytes(),
        plan,
        material,
        intended,
        approval,
        checker,
        helpers,
    )?;
    let identity = selected.finish()?;
    require(identity.digest() == inactive.ciphertext_digest)?;
    let verified_at_unix_ms = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| WalletError::RecoveryGuarded)?
            .as_millis(),
    )
    .map_err(|_| WalletError::Limit)?;
    inactive.saved_file = Some(SavedFileVerification {
        identity,
        package_id: inactive.package_id,
        body_version: if wire::is_current(&inactive.package._raw) {
            3
        } else {
            1
        },
        summary: inactive.summary().clone(),
        enrolled_methods: inactive.inventory_methods(),
        exercised_method: inactive.exercised_method,
        exercised_slot: inactive.exercised_slot,
        verified_at_unix_ms,
    });
    inactive.verified_at = std::time::Instant::now();
    Ok(inactive)
}

// S07 opens these same checked inner bytes from its authenticated saved outer
// file. Both direct and paired imports use the original inactive validators.
pub(crate) fn import_bytes(
    raw: &[u8],
    plan: &PortablePlan,
    material: MethodMaterial,
    intended: &IntendedCapture,
    approval: &RecoveryPreview,
    checker: &OfflineChecker,
    helpers: Option<&cec_disclosure::account_view::PinnedHelpers>,
) -> Result<InactiveImport> {
    let exercised_slot = material.slot_id();
    let exercised_method = plan
        .methods()
        .find(|descriptor| descriptor.slot_id() == exercised_slot)
        .map(|descriptor| match descriptor {
            MethodDescriptor::Password { .. } => crate::native_session::OpeningMethod::Password,
            MethodDescriptor::Hardware(..) => crate::native_session::OpeningMethod::Hardware,
            MethodDescriptor::Passkey(..) => crate::native_session::OpeningMethod::Passkey,
        })
        .ok_or(WalletError::RecoveryGuarded)?;
    let body = open_body(raw, plan, material)?;
    require(
        approval.recipient_commitment == plan.context_commitment()
            && approval.content_digest == digest(&body),
    )?;
    let package = match helpers {
        Some(helpers) => validate_portable_with_imports(body, intended, checker, helpers)?,
        None => validate_portable(body, intended, checker)?,
    };
    require(package.summary() == approval)?;
    Ok(InactiveImport {
        plan: plan.clone(),
        intended_digest: digest(
            &serde_json::to_vec(&super::records::IntendedRecord::new(intended))
                .map_err(|_| WalletError::Artifact)?,
        ),
        saved_file: None,
        verified_at: std::time::Instant::now(),
        exercised_method,
        exercised_slot,
        package,
        ciphertext_digest: digest(raw),
        package_id: plan.package_id,
    })
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self { raw, at: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(n)
            .filter(|e| *e <= self.raw.len())
            .ok_or(WalletError::Artifact)?;
        let b = &self.raw[self.at..end];
        self.at = end;
        Ok(b)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| WalletError::Artifact)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn end(&self) -> Result<()> {
        require(self.at == self.raw.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan() -> PortablePlan {
        PortablePlan::new([41; 32], vec![MethodDescriptor::password([1; 16]).unwrap()]).unwrap()
    }
    fn password(value: &[u8]) -> MethodMaterial {
        MethodMaterial::Password {
            slot: [1; 16],
            password: Zeroizing::new(value.to_vec()),
        }
    }
    fn body(plan: &PortablePlan) -> Zeroizing<Vec<u8>> {
        wire::encode_portable(&wire::Payload {
            root: Zeroizing::new([11; 32]),
            key: Zeroizing::new([12; 32]),
            recipient: plan.context_commitment(),
            catalog: Expectation {
                scope: cec_wallet_catalog::Scope {
                    wallet_id: [13; 32],
                    root_ref: [14; 32],
                },
                generation: 1,
                digest: [15; 32],
            },
            checkpoint: Zeroizing::new(vec![16; 100]),
            factors: vec![wire::Factor {
                path: cec_wallet_keys::DerivationPath {
                    version: cec_wallet_keys::DerivationVersion::DevV1,
                    network_namespace: [17; 32],
                    account_index: 0,
                    purpose: cec_wallet_keys::Purpose::FinancialSeed,
                },
                association: [18; 32],
                kit: Zeroizing::new(vec![19; 100]),
                card: Zeroizing::new(vec![20; 100]),
            }],
        })
        .unwrap()
    }
    #[test]
    fn password_saved_candidate_exact_continuation_and_authenticated_eof() {
        let plan = plan();
        let body = body(&plan);
        let candidate =
            PortableCandidate::seal_body(&plan, &body, vec![password(b" exact \0bytes")]).unwrap();
        let directory =
            std::env::temp_dir().join(format!("cec-s05-{}", hex::encode(random::<16>().unwrap())));
        std::fs::create_dir(&directory).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("package.cec");
        candidate.publish_saved(&path).unwrap();
        // Simulate reply loss after publication. Resume exact retained bytes;
        // no new key or password enrollment is generated by continuation.
        let retained = PortableCandidate::from_retained(&plan, candidate.as_bytes()).unwrap();
        retained.publish_saved(&path).unwrap();
        let saved = files::read(&path, MAX_CIPHERTEXT).unwrap();
        assert_eq!(saved.as_slice(), candidate.as_bytes());
        assert_eq!(
            *open_body(&saved, &plan, password(b" exact \0bytes")).unwrap(),
            *body
        );
        assert!(open_body(&saved, &plan, password(b"exact \0bytes")).is_err());
        let mut tampered = saved.to_vec();
        let at = tampered.len() - 1;
        tampered[at] ^= 1;
        assert!(open_body(&tampered, &plan, password(b" exact \0bytes")).is_err());
        assert!(
            open_body(
                &saved[..saved.len() - 1],
                &plan,
                password(b" exact \0bytes")
            )
            .is_err()
        );
        let mut trailing = saved.to_vec();
        trailing.push(0);
        assert!(open_body(&trailing, &plan, password(b" exact \0bytes")).is_err());
        let different = super::tests::plan();
        assert!(retained.publish_saved(&directory.join("other")).is_ok());
        assert!(PortableCandidate::from_retained(&different, &saved).is_err());
        assert!(open_body(&saved, &different, password(b" exact \0bytes")).is_err());
        // The framing fixture is intentionally not valid original recovery.
        assert!(
            validate_portable(
                body,
                &IntendedCapture {
                    personal: None,
                    current: None,
                    catalog: Expectation {
                        scope: cec_wallet_catalog::Scope {
                            wallet_id: [0; 32],
                            root_ref: [0; 32]
                        },
                        generation: 0,
                        digest: [0; 32]
                    },
                    accounts: vec![]
                },
                &OfflineChecker {
                    worker: ArchiveWorkerPin {
                        path: "/no-validator".into(),
                        sha256: [0; 32]
                    },
                    workspace: directory.clone()
                }
            )
            .is_err()
        );
        std::fs::remove_dir_all(directory).unwrap();
    }
    /// Exercises only the changed selected-personal codec/protection boundary.
    /// Financial factor blobs reuse the framing fixture, never recovery authority.
    #[test]
    fn s05_selected_contact_current_fullwallet_saved_codec() {
        use crate::personal_records::{
            ContactDestination, ContactProvenance, PersonalMutation, PersonalValue,
        };
        use crate::protected_setup::{Credential, ProtectedSetup, Protection};
        use cec_wallet_catalog::ImportedIdentity;
        use std::os::unix::fs::DirBuilderExt;
        let parent =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.local/w11-w15/s05");
        let parent = std::fs::canonicalize(parent).unwrap();
        assert!(parent.is_dir());
        let directory = parent.join(format!(
            "fullwallet-codec-{}",
            hex::encode(random::<16>().unwrap())
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let credential = || Credential::Password {
            slot: [1; 16],
            password: b"S05 local metadata custody",
        };
        let mut custody = ProtectedSetup::create(
            &directory.join("custody"),
            [8; 32],
            Protection::Password {
                slot: [1; 16],
                password: b"S05 local metadata custody",
            },
            [9; 32],
            [10; 32],
            "local catalog",
        )
        .unwrap();
        custody.allocate_initial_catalog(credential()).unwrap();
        let store = custody.open_personal_records(credential()).unwrap();
        let identity = ImportedIdentity {
            owner: [1; 32],
            network: [2; 32],
            configuration: [3; 32],
            profile: [4; 32],
            genesis: [5; 32],
        };
        let mut recipient = [0; 32];
        recipient[0] = 7;
        let mut additional = recipient;
        additional[0] = 8;
        let value = PersonalValue::Contact {
            name: "codec contact".into(),
            recipient,
            identity: identity.clone(),
            provenance: ContactProvenance::UserEntered,
            additional_destinations: vec![ContactDestination {
                recipient: additional,
                identity: ImportedIdentity {
                    network: [6; 32],
                    ..identity
                },
            }],
            favorite: true,
            private_note: "S05_PRIVATE_CODEC_NOTE".into(),
        };
        store
            .mutate(
                &PersonalMutation {
                    request_id: [20; 32],
                    record_id: [21; 32],
                    expected_parent: None,
                    value: Some(value.clone()),
                },
                || Ok(()),
            )
            .unwrap();
        // This is the same authenticated selected-snapshot owner used by both
        // current protected capture paths; no raw JSON is injected into it.
        let selected = custody.personal_snapshot().unwrap();
        let summary = PersonalCaptureSummary::capture(selected.scope(), &selected);
        let plan = plan();
        let mut derived = wire::decode_portable(&body(&plan)).unwrap();
        derived.catalog.scope = selected.scope();
        let payload = wire::CurrentPayload {
            derived,
            imports: vec![],
            personal: selected.clone(),
        };
        let raw = wire::encode_current(&payload).unwrap();
        assert!(wire::is_current(&raw));
        let candidate =
            PortableCandidate::seal_body(&plan, &raw, vec![password(b"S05 package")]).unwrap();
        let path = directory.join("selected-contact.cecrp");
        candidate.publish_saved(&path).unwrap();
        let saved = files::read(&path, MAX_CIPHERTEXT).unwrap();
        assert!(
            !saved
                .windows(b"S05_PRIVATE_CODEC_NOTE".len())
                .any(|s| s == b"S05_PRIVATE_CODEC_NOTE")
        );
        assert!(open_body(&saved, &plan, password(b"wrong")).is_err());
        let opened = open_body(&saved, &plan, password(b"S05 package")).unwrap();
        let restored = wire::decode_current(&opened).unwrap();
        assert_eq!(restored.personal, selected);
        assert_eq!(restored.personal.records()[0].value.as_ref(), Some(&value));
        assert!(
            PersonalCaptureSummary::capture(restored.derived.catalog.scope, &restored.personal)
                == summary
        );
        assert_eq!(*wire::encode_current(&restored).unwrap(), *raw);
        let mut trailing = opened.to_vec();
        trailing.push(0);
        assert!(wire::decode_current(&trailing).is_err());
        let mut foreign = payload;
        foreign.derived.catalog.scope.wallet_id = [99; 32];
        assert!(wire::encode_current(&foreign).is_err());
        // Retain genuine encrypted files under the private S05 root.
    }

    #[test]
    fn prepared_methods_are_consumed_before_file_work_and_bind_exact_plan() {
        let original = plan();
        let raw = body(&original);
        let prepared =
            PortableCandidate::prepare_methods(&original, vec![password(b"chosen")]).unwrap();
        let changed = plan();
        assert!(
            PortableCandidate::seal_prepared(
                &changed,
                &body(&changed),
                prepared,
                Zeroizing::new([31; 32])
            )
            .is_err()
        );
        let prepared =
            PortableCandidate::prepare_methods(&original, vec![password(b"chosen")]).unwrap();
        // No provider/password object remains at this admitted file boundary.
        let saved =
            PortableCandidate::seal_prepared(&original, &raw, prepared, Zeroizing::new([32; 32]))
                .unwrap();
        assert_eq!(
            *open_body(saved.as_bytes(), &original, password(b"chosen")).unwrap(),
            *raw
        );
    }
    #[test]
    fn bounded_canonical_method_and_purpose_refusals() {
        let p = plan();
        assert_eq!(
            PortablePlan::decode(&p.encode()).unwrap().encode(),
            p.encode()
        );
        let mut trailing = p.encode();
        trailing.push(0);
        assert!(PortablePlan::decode(&trailing).is_err());
        assert!(PortablePlan::decode(&vec![0; MAX_CONTEXT + 1]).is_err());
        assert!(PortablePlan::new([1; 32], vec![]).is_err());
        assert!(
            PortablePlan::new(
                [1; 32],
                vec![
                    MethodDescriptor::password([1; 16]).unwrap(),
                    MethodDescriptor::password([2; 16]).unwrap()
                ]
            )
            .is_err()
        );
        assert!(
            PortablePlan::new([0; 32], vec![MethodDescriptor::password([1; 16]).unwrap()]).is_err()
        );
        let body = body(&p);
        assert!(wire::decode(&body).is_err());
        let legacy = wire::encode(&wire::decode_portable(&body).unwrap()).unwrap();
        assert!(wire::decode_portable(&legacy).is_err());
        assert!(PortableCandidate::seal_body(&p, &legacy, vec![password(b"x")]).is_err());
        assert!(PortableCandidate::seal_body(&p, &body, vec![]).is_err());
    }
}
