//! Explicit portable S05 credential derivation. Local material is never accepted.
use super::*;
use zeroize::Zeroize;
const MAGIC: &[u8; 8] = b"CECPPK01";
const PROFILE: [u8; 7] = [2, 1, 1, 1, 1, 1, 1];
/// Public package opening metadata; no local scope, seeds or slot is retained.
#[derive(Clone, PartialEq, Eq)]
pub struct PackagePasskeyDescriptor {
    package: [u8; 32],
    slot: [u8; 16],
    seed: [u8; 32],
    kdf_salt: [u8; 32],
    user: [u8; 32],
    credential: Vec<u8>,
    public_key: [u8; 65],
    backup_eligible: bool,
}
impl PackagePasskeyDescriptor {
    /// Call only for an explicitly selected, authenticated eligible credential.
    /// This creates metadata, never authority or a provider-side credential.
    pub fn reuse(local: &PasskeyDescriptor, package: [u8; 32], slot: [u8; 16]) -> Result<Self> {
        PasskeyDescriptor::decode(&local.encode())?;
        if !local.prf_enabled {
            return Err(Error::Unsupported);
        }
        let descriptor = Self {
            package,
            slot,
            seed: random(),
            kdf_salt: random(),
            user: local.user,
            credential: local.credential.clone(),
            public_key: local.public_key,
            backup_eligible: local.backup_eligible,
        };
        Self::decode(&descriptor.encode())
    }
    pub fn package_id(&self) -> [u8; 32] {
        self.package
    }
    pub fn slot_id(&self) -> [u8; 16] {
        self.slot
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(MAX_DESCRIPTOR_BYTES);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&PROFILE);
        bytes.push(self.backup_eligible as u8);
        bytes.extend_from_slice(&self.package);
        bytes.extend_from_slice(&self.slot);
        bytes.extend_from_slice(&self.seed);
        bytes.extend_from_slice(&self.kdf_salt);
        bytes.extend_from_slice(&self.user);
        bytes.extend_from_slice(&(self.credential.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&self.credential);
        bytes.extend_from_slice(&self.public_key);
        bytes
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_DESCRIPTOR_BYTES {
            return Err(Error::Descriptor);
        }
        let mut r = Reader(bytes);
        if r.take(8)? != MAGIC || r.take(PROFILE.len())? != PROFILE {
            return Err(Error::Descriptor);
        }
        let flags = r.take(1)?[0];
        if flags > 1 {
            return Err(Error::Descriptor);
        }
        let backup_eligible = flags == 1;
        let package = r.array()?;
        let slot = r.array()?;
        let seed = r.array()?;
        let kdf_salt = r.array()?;
        let user = r.array()?;
        let n = u16::from_le_bytes(r.array()?) as usize;
        if n == 0 || n > MAX_CREDENTIAL_ID {
            return Err(Error::Descriptor);
        }
        let credential = r.take(n)?.to_vec();
        let public_key = r.array()?;
        if !r.0.is_empty()
            || package == [0; 32]
            || slot == [0; 16]
            || seed == [0; 32]
            || kdf_salt == [0; 32]
            || user == [0; 32]
        {
            return Err(Error::Descriptor);
        }
        if p256::ecdsa::VerifyingKey::from_sec1_bytes(&public_key).is_err() {
            return Err(Error::Descriptor);
        }
        Ok(Self {
            package,
            slot,
            seed,
            kdf_salt,
            user,
            credential,
            public_key,
            backup_eligible,
        })
    }
    fn input(&self) -> Vec<u8> {
        let mut input = b"CEC/S05/passkey/portable-package/input/v1".to_vec();
        input.extend_from_slice(&self.package);
        input.extend_from_slice(&self.slot);
        input.extend_from_slice(&self.seed);
        input
    }
    fn derive_key(&self, secret: &[u8], context: [u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        if secret.len() != 32 {
            return Err(Error::MalformedSecret);
        }
        let mut key = Zeroizing::new([0; 32]);
        let (mut prk, hkdf) = Hkdf::<Sha256>::extract(Some(&self.kdf_salt), secret);
        prk.as_mut_slice().zeroize();
        let mut info = b"CEC/S05/passkey/portable-package/KEK/v1".to_vec();
        info.extend_from_slice(&self.encode());
        info.extend_from_slice(&context);
        hkdf.expand(&info, key.as_mut())
            .map_err(|_| Error::MalformedSecret)?;
        Ok(key)
    }
}
/// Opaque expiring package KEK from one fresh verified native assertion.
pub struct PackagePasskeyMaterial {
    descriptor: PackagePasskeyDescriptor,
    key: std::sync::Mutex<Option<Zeroizing<[u8; 32]>>>,
    operation: [u8; 32],
    context: [u8; 32],
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
    observation: AssertionObservation,
}
impl PackagePasskeyMaterial {
    pub fn descriptor(&self) -> &PackagePasskeyDescriptor {
        &self.descriptor
    }
    pub(crate) fn retire(&self) {
        if let Ok(mut key) = self.key.lock() {
            *key = None;
        }
    }
    pub(crate) fn operation_id(&self) -> [u8; 32] {
        self.operation
    }
    pub(crate) fn key_for(
        &self,
        descriptor: &PackagePasskeyDescriptor,
        operation: [u8; 32],
        context: [u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Deadline);
        }
        if &self.descriptor != descriptor || self.operation != operation || self.context != context
        {
            return Err(Error::StaleContext);
        }
        self.key
            .lock()
            .map_err(|_| Error::Unavailable)?
            .as_ref()
            .map(|key| Zeroizing::new(**key))
            .ok_or(Error::StaleContext)
    }
    pub fn observation(&self) -> AssertionObservation {
        self.observation
    }
}
pub(crate) type PackagePasskeyWorker = OwnedWorker<PackagePasskeyMaterial>;
impl PackagePasskeyWorker {
    pub(crate) fn authenticate(
        descriptor: PackagePasskeyDescriptor,
        operation: [u8; 32],
        deadline: Instant,
        profile: BrowserProfile,
        context: [u8; 32],
    ) -> Result<Self> {
        PackagePasskeyDescriptor::decode(&descriptor.encode())?;
        if context == [0; 32] {
            return Err(Error::StaleContext);
        }
        let binding = profile.binding.as_ref().ok_or(Error::StaleContext)?;
        if binding.configuration != context
            || !matches!(
                binding.purpose,
                CeremonyPurpose::PackageDerive | CeremonyPurpose::PackageOpen
            )
        {
            return Err(Error::StaleContext);
        }
        Self::spawn(
            operation,
            deadline,
            profile,
            false,
            move |control, profile| {
                let identity = PasskeyAssertionIdentity {
                    namespace: &descriptor.package,
                    slot: &descriptor.slot,
                    user: &descriptor.user,
                    credential: &descriptor.credential,
                    public_key: &descriptor.public_key,
                    backup_eligible: descriptor.backup_eligible,
                };
                broker::authenticate_with(
                    &identity,
                    control,
                    profile,
                    &descriptor.input(),
                    |secret, observation| {
                        control.check()?;
                        let key = descriptor.derive_key(secret, context)?;
                        Ok(PackagePasskeyMaterial {
                            descriptor: descriptor.clone(),
                            key: std::sync::Mutex::new(Some(key)),
                            operation,
                            context,
                            deadline,
                            cancelled: control.cancelled.clone(),
                            observation,
                        })
                    },
                )
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn local() -> PasskeyDescriptor {
        let mut local = PasskeyDescriptor::test_fixture([1; 32], [2; 16], 3);
        local.prf_enabled = true;
        local
    }
    #[test]
    fn package_descriptor_has_separate_scope_and_fresh_inputs() {
        let local = local();
        let package = PackagePasskeyDescriptor::reuse(&local, [4; 32], [5; 16]).unwrap();
        let another = PackagePasskeyDescriptor::reuse(&local, [4; 32], [5; 16]).unwrap();
        assert!(PackagePasskeyDescriptor::decode(&package.encode()).unwrap() == package);
        assert!(PackagePasskeyDescriptor::decode(&local.encode()).is_err());
        assert!(PasskeyDescriptor::decode(&package.encode()).is_err());
        assert!(package.seed != another.seed && package.kdf_salt != another.kdf_salt);
        assert!(package.slot != local.slot);
        assert!(
            package.credential == local.credential
                && package.public_key == local.public_key
                && package.user == local.user
        );
        assert!(PackagePasskeyDescriptor::reuse(&local, [0; 32], [5; 16]).is_err());
        assert!(PackagePasskeyDescriptor::reuse(&local, [4; 32], [0; 16]).is_err());
        let bytes = package.encode();
        for end in 0..bytes.len() {
            assert!(PackagePasskeyDescriptor::decode(&bytes[..end]).is_err());
        }
        assert!(PackagePasskeyDescriptor::decode(&[bytes, vec![0]].concat()).is_err());
    }
    #[test]
    fn package_input_domain_and_field_order_are_frozen() {
        let mut descriptor = PackagePasskeyDescriptor::reuse(&local(), [4; 32], [5; 16]).unwrap();
        descriptor.seed = [6; 32];
        let mut expected = b"CEC/S05/passkey/portable-package/input/v1".to_vec();
        expected.extend_from_slice(&[4; 32]);
        expected.extend_from_slice(&[5; 16]);
        expected.extend_from_slice(&[6; 32]);
        assert_eq!(descriptor.input(), expected);
        assert_eq!(&descriptor.encode()[..8], b"CECPPK01");
    }
    #[test]
    fn package_kek_binds_full_descriptor_context_and_exact_provider_output() {
        let local = local();
        let descriptor = PackagePasskeyDescriptor::reuse(&local, [4; 32], [5; 16]).unwrap();
        let key = descriptor.derive_key(&[9; 32], [6; 32]).unwrap();
        assert!(*key != *descriptor.derive_key(&[9; 32], [7; 32]).unwrap());
        let mut changed = descriptor.clone();
        changed.package[0] ^= 1;
        assert!(*key != *changed.derive_key(&[9; 32], [6; 32]).unwrap());
        changed = descriptor.clone();
        changed.seed[0] ^= 1;
        assert!(*key != *changed.derive_key(&[9; 32], [6; 32]).unwrap());
        assert!(descriptor.derive_key(&[9; 31], [6; 32]).is_err());
        assert!(descriptor.derive_key(&[9; 33], [6; 32]).is_err());
    }
    #[test]
    fn package_material_refuses_wrong_scope_operation_context_revocation_and_retirement() {
        let descriptor = PackagePasskeyDescriptor::reuse(&local(), [4; 32], [5; 16]).unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let material = PackagePasskeyMaterial {
            descriptor: descriptor.clone(),
            key: std::sync::Mutex::new(Some(Zeroizing::new([9; 32]))),
            operation: [8; 32],
            context: [6; 32],
            deadline: Instant::now() + MAX_OPERATION,
            cancelled: cancelled.clone(),
            observation: AssertionObservation {
                backup_state: true,
                sign_count: 0,
            },
        };
        assert!(material.key_for(&descriptor, [8; 32], [6; 32]).is_ok());
        assert!(material.key_for(&descriptor, [7; 32], [6; 32]).is_err());
        assert!(material.key_for(&descriptor, [8; 32], [7; 32]).is_err());
        let mut wrong = descriptor.clone();
        wrong.slot[0] ^= 1;
        assert!(material.key_for(&wrong, [8; 32], [6; 32]).is_err());
        cancelled.store(true, Ordering::Release);
        assert!(material.key_for(&descriptor, [8; 32], [6; 32]).is_err());
        cancelled.store(false, Ordering::Release);
        material.retire();
        assert!(material.key_for(&descriptor, [8; 32], [6; 32]).is_err());
    }
}
