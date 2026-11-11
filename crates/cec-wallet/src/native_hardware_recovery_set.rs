//! S10 companion-opening hardware factor. Package and local keys cannot substitute.
use super::*;
use zeroize::Zeroize;
const MAGIC: &[u8; 8] = b"CECSHW01";
const PROFILE: [u8; 8] = [3, 1, 1, 1, 1, 1, 1, 1];
/// Public companion-opening metadata; no local scope, seeds or slot is retained.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoverySetHardwareDescriptor {
    set_id: [u8; 32],
    slot: [u8; 16],
    seed: [u8; 32],
    kdf_salt: [u8; 32],
    user: [u8; 32],
    credential: Vec<u8>,
    public_key: [u8; 64],
}
impl RecoverySetHardwareDescriptor {
    /// Call only for an explicitly selected, authenticated eligible credential.
    /// This creates metadata, never authority or a provider-side credential.
    pub fn reuse(local: &HardwareDescriptor, set_id: [u8; 32], slot: [u8; 16]) -> Result<Self> {
        HardwareDescriptor::decode(&local.encode())?;
        let descriptor = Self {
            set_id,
            slot,
            seed: random(),
            kdf_salt: random(),
            user: local.user,
            credential: local.credential.clone(),
            public_key: local.public_key,
        };
        Self::decode(&descriptor.encode())
    }
    pub fn set_id(&self) -> [u8; 32] {
        self.set_id
    }
    pub fn slot_id(&self) -> [u8; 16] {
        self.slot
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(MAX_DESCRIPTOR_BYTES);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&PROFILE);
        bytes.extend_from_slice(&self.set_id);
        bytes.extend_from_slice(&self.slot);
        bytes.extend_from_slice(&self.seed);
        bytes.extend_from_slice(&self.kdf_salt);
        bytes.extend_from_slice(&self.user);
        bytes.extend_from_slice(RP.as_bytes());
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
        let set_id = r.array()?;
        let slot = r.array()?;
        let seed = r.array()?;
        let kdf_salt = r.array()?;
        let user = r.array()?;
        if r.take(RP.len())? != RP.as_bytes() {
            return Err(Error::Descriptor);
        }
        let n = u16::from_le_bytes(r.array()?) as usize;
        if n == 0 || n > MAX_CREDENTIAL_ID {
            return Err(Error::Descriptor);
        }
        let credential = r.take(n)?.to_vec();
        let public_key = r.array()?;
        if !r.0.is_empty()
            || set_id == [0; 32]
            || slot == [0; 16]
            || seed == [0; 32]
            || kdf_salt == [0; 32]
            || user == [0; 32]
        {
            return Err(Error::Descriptor);
        }
        let mut sec1 = [4u8; 65];
        sec1[1..].copy_from_slice(&public_key);
        if p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).is_err() {
            return Err(Error::Descriptor);
        }
        Ok(Self {
            set_id,
            slot,
            seed,
            kdf_salt,
            user,
            credential,
            public_key,
        })
    }
    fn input(&self) -> Vec<u8> {
        let mut input = b"CEC/S10/hardware/companion-opening/input/v1".to_vec();
        input.extend_from_slice(&self.set_id);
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
        let mut info = b"CEC/S10/hardware/companion-opening/KEK/v1".to_vec();
        info.extend_from_slice(&self.encode());
        info.extend_from_slice(&context);
        hkdf.expand(&info, key.as_mut())
            .map_err(|_| Error::MalformedSecret)?;
        Ok(key)
    }
}
/// Opaque expiring companion-opening KEK from one fresh verified native assertion.
pub struct RecoverySetHardwareMaterial {
    descriptor: RecoverySetHardwareDescriptor,
    key: std::sync::Mutex<Option<Zeroizing<[u8; 32]>>>,
    operation: [u8; 32],
    context: [u8; 32],
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
}
impl RecoverySetHardwareMaterial {
    pub fn descriptor(&self) -> &RecoverySetHardwareDescriptor {
        &self.descriptor
    }
    #[cfg(test)]
    pub(crate) fn test_fixture(
        descriptor: RecoverySetHardwareDescriptor,
        operation: [u8; 32],
        context: [u8; 32],
        secret: [u8; 32],
    ) -> Self {
        let key = descriptor.derive_key(&secret, context).unwrap();
        Self {
            descriptor,
            key: std::sync::Mutex::new(Some(key)),
            operation,
            context,
            deadline: Instant::now() + MAX_OPERATION,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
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
        descriptor: &RecoverySetHardwareDescriptor,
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
}
pub(crate) type RecoverySetHardwareWorker = OwnedWorker<RecoverySetHardwareMaterial>;
impl RecoverySetHardwareWorker {
    pub(crate) fn authenticate(
        descriptor: RecoverySetHardwareDescriptor,
        operation: [u8; 32],
        deadline: Instant,
        hint: DeviceHint,
        context: [u8; 32],
    ) -> Result<Self> {
        RecoverySetHardwareDescriptor::decode(&descriptor.encode())?;
        if context == [0; 32] {
            return Err(Error::StaleContext);
        }
        Self::spawn(operation, deadline, move |control| {
            let identity = HardwareAssertionIdentity {
                credential: &descriptor.credential,
                public_key: &descriptor.public_key,
            };
            let salt: [u8; 32] = Sha256::digest(descriptor.input()).into();
            ffi::authenticate_with(
                &hint,
                &identity,
                control,
                &salt,
                &descriptor.encode(),
                true,
                |secret| {
                    control.check()?;
                    let key = descriptor.derive_key(secret, context)?;
                    Ok(RecoverySetHardwareMaterial {
                        descriptor: descriptor.clone(),
                        key: std::sync::Mutex::new(Some(key)),
                        operation,
                        context,
                        deadline,
                        cancelled: control.cancelled.clone(),
                    })
                },
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn local() -> HardwareDescriptor {
        let mut local = HardwareDescriptor::test_fixture([1; 32], [2; 16], 3);
        let key = p256::ecdsa::SigningKey::from_bytes((&[1; 32]).into()).unwrap();
        local
            .public_key
            .copy_from_slice(&key.verifying_key().to_encoded_point(false).as_bytes()[1..]);
        local
    }
    #[test]
    fn companion_descriptor_has_separate_scope_and_fresh_inputs() {
        let local = local();
        let set_id = RecoverySetHardwareDescriptor::reuse(&local, [4; 32], [5; 16]).unwrap();
        let another = RecoverySetHardwareDescriptor::reuse(&local, [4; 32], [5; 16]).unwrap();
        assert!(RecoverySetHardwareDescriptor::decode(&set_id.encode()).unwrap() == set_id);
        assert!(RecoverySetHardwareDescriptor::decode(&local.encode()).is_err());
        assert!(HardwareDescriptor::decode(&set_id.encode()).is_err());
        assert!(PackageHardwareDescriptor::decode(&set_id.encode()).is_err());
        let package = PackageHardwareDescriptor::reuse(&local, [4; 32], [5; 16]).unwrap();
        assert_eq!(&package.encode()[..8], b"CECPHW01");
        assert!(RecoverySetHardwareDescriptor::decode(&package.encode()).is_err());
        assert!(set_id.seed != another.seed && set_id.kdf_salt != another.kdf_salt);
        assert!(set_id.slot != local.slot);
        assert!(
            set_id.credential == local.credential
                && set_id.public_key == local.public_key
                && set_id.user == local.user
        );
        assert!(RecoverySetHardwareDescriptor::reuse(&local, [0; 32], [5; 16]).is_err());
        assert!(RecoverySetHardwareDescriptor::reuse(&local, [4; 32], [0; 16]).is_err());
        let bytes = set_id.encode();
        for end in 0..bytes.len() {
            assert!(RecoverySetHardwareDescriptor::decode(&bytes[..end]).is_err());
        }
        assert!(RecoverySetHardwareDescriptor::decode(&[bytes, vec![0]].concat()).is_err());
    }
    #[test]
    fn companion_input_domain_and_field_order_are_frozen() {
        let mut descriptor =
            RecoverySetHardwareDescriptor::reuse(&local(), [4; 32], [5; 16]).unwrap();
        descriptor.seed = [6; 32];
        let mut expected = b"CEC/S10/hardware/companion-opening/input/v1".to_vec();
        expected.extend_from_slice(&[4; 32]);
        expected.extend_from_slice(&[5; 16]);
        expected.extend_from_slice(&[6; 32]);
        assert_eq!(descriptor.input(), expected);
        assert_eq!(&descriptor.encode()[..8], b"CECSHW01");
    }
    #[test]
    fn companion_kek_binds_full_descriptor_context_and_exact_provider_output() {
        let local = local();
        let descriptor = RecoverySetHardwareDescriptor::reuse(&local, [4; 32], [5; 16]).unwrap();
        let key = descriptor.derive_key(&[9; 32], [6; 32]).unwrap();
        assert!(*key != *descriptor.derive_key(&[9; 32], [7; 32]).unwrap());
        let mut changed = descriptor.clone();
        changed.set_id[0] ^= 1;
        assert!(*key != *changed.derive_key(&[9; 32], [6; 32]).unwrap());
        changed = descriptor.clone();
        changed.seed[0] ^= 1;
        assert!(*key != *changed.derive_key(&[9; 32], [6; 32]).unwrap());
        assert!(descriptor.derive_key(&[9; 31], [6; 32]).is_err());
        assert!(descriptor.derive_key(&[9; 33], [6; 32]).is_err());
    }
    #[test]
    fn companion_material_refuses_wrong_scope_operation_context_revocation_and_retirement() {
        let descriptor = RecoverySetHardwareDescriptor::reuse(&local(), [4; 32], [5; 16]).unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let material = RecoverySetHardwareMaterial {
            descriptor: descriptor.clone(),
            key: std::sync::Mutex::new(Some(Zeroizing::new([9; 32]))),
            operation: [8; 32],
            context: [6; 32],
            deadline: Instant::now() + MAX_OPERATION,
            cancelled: cancelled.clone(),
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
