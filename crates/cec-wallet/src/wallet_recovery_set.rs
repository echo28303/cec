//! A bounded S10 companion opener, not an authority source or general archive.
//! The trusted caller supplies the independent intended set and exact components.
//! Only a canonical age identity is encrypted; FullWallet and CECS09LC stay intact.
use crate::{
    Result, WalletError,
    native_hardware::{RecoverySetHardwareDescriptor, RecoverySetHardwareMaterial},
    wallet_recovery_package::{MAX_CIPHERTEXT, files},
};
use age::{secrecy::ExposeSecret, x25519};
use cec_wallet_catalog::Scope;
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{AeadInPlace, KeyInit},
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"CECS10CO";
const VERSION: u16 = 1;
const IDENTITY_LEN: usize = 74;
const BODY_LEN: usize = IDENTITY_LEN + 16;
pub const MAX_ENVELOPE_BYTES: usize = 4096;
pub const MAX_COMPANION_BYTES: usize = 65536 + 4096;
const EXPECTATION_LEN: usize = 32 * 8 + 8 * 2;

fn require(value: bool) -> Result<()> {
    if value {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Exact encrypted-file identity. Computing this does not authenticate its origin.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentIdentity {
    pub sha256: [u8; 32],
    pub length: u64,
}
impl ComponentIdentity {
    pub fn of(bytes: &[u8]) -> Self {
        Self {
            sha256: hash(bytes),
            length: bytes.len() as u64,
        }
    }
}
/// Must come from independently authenticated custody/intention, never the
/// envelope being inspected. Enrollment is the original Enrollment::identity().
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverySetExpectation {
    pub set_id: [u8; 32],
    pub root_binding: [u8; 32],
    pub enrollment: [u8; 32],
    pub scope: Scope,
    pub package: ComponentIdentity,
    pub companion: ComponentIdentity,
    pub companion_recipient: [u8; 32],
}
impl RecoverySetExpectation {
    pub fn recipient_commitment(recipient: &x25519::Recipient) -> [u8; 32] {
        hash(recipient.to_string().as_bytes())
    }
    fn validate(&self) -> Result<()> {
        require(
            [
                self.set_id,
                self.root_binding,
                self.enrollment,
                self.scope.wallet_id,
                self.scope.root_ref,
                self.package.sha256,
                self.companion.sha256,
                self.companion_recipient,
            ]
            .into_iter()
            .all(|id| id != [0; 32]),
        )?;
        require(
            self.package.length > 0
                && self.package.length <= MAX_CIPHERTEXT as u64
                && self.companion.length > 0
                && self.companion.length <= MAX_COMPANION_BYTES as u64,
        )
    }
    fn components(&self, package: &[u8], companion: &[u8]) -> Result<()> {
        self.validate()?;
        // Bound before hashing and preserve each original component codec.
        require(package.len() <= MAX_CIPHERTEXT && companion.len() <= MAX_COMPANION_BYTES)?;
        require(
            self.package == ComponentIdentity::of(package)
                && self.companion == ComponentIdentity::of(companion),
        )
    }
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(EXPECTATION_LEN);
        for id in [
            self.set_id,
            self.root_binding,
            self.enrollment,
            self.scope.wallet_id,
            self.scope.root_ref,
            self.package.sha256,
            self.companion.sha256,
            self.companion_recipient,
        ] {
            out.extend_from_slice(&id);
        }
        out.extend_from_slice(&self.package.length.to_be_bytes());
        out.extend_from_slice(&self.companion.length.to_be_bytes());
        out
    }
}

/// Frozen public plan. Inspecting it is not authentication or recovery authority.
#[derive(Clone)]
pub struct RecoverySetEnvelope {
    expected: RecoverySetExpectation,
    descriptor: RecoverySetHardwareDescriptor,
    header: Vec<u8>,
    nonce: [u8; 24],
}
impl RecoverySetEnvelope {
    /// Freeze and retain this plan before starting the initial native assertion.
    pub fn prepare(
        expected: &RecoverySetExpectation,
        descriptor: &RecoverySetHardwareDescriptor,
    ) -> Result<Self> {
        expected.validate()?;
        require(descriptor.set_id() == expected.set_id)?;
        let descriptor = RecoverySetHardwareDescriptor::decode(&descriptor.encode())
            .map_err(WalletError::Hardware)?;
        let mut nonce = [0; 24];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| WalletError::Entropy)?;
        let encoded = descriptor.encode();
        let mut header = MAGIC.to_vec();
        header.extend_from_slice(&VERSION.to_be_bytes());
        header.extend_from_slice(&expected.encode());
        header.extend_from_slice(&(encoded.len() as u16).to_be_bytes());
        header.extend_from_slice(&encoded);
        header.extend_from_slice(&nonce);
        header.extend_from_slice(&(BODY_LEN as u16).to_be_bytes());
        require(header.len() + BODY_LEN <= MAX_ENVELOPE_BYTES)?;
        Ok(Self {
            expected: expected.clone(),
            descriptor,
            header,
            nonce,
        })
    }
    /// Public frozen header for protected source-side continuation. Not authority.
    pub fn encode(&self) -> Vec<u8> {
        self.header.clone()
    }
    pub fn decode(header: &[u8], expected: &RecoverySetExpectation) -> Result<Self> {
        require(header.len() <= MAX_ENVELOPE_BYTES - BODY_LEN)?;
        let mut framed = header.to_vec();
        framed.resize(header.len() + BODY_LEN, 0);
        Self::parse(&framed, expected)
    }
    pub fn descriptor(&self) -> &RecoverySetHardwareDescriptor {
        &self.descriptor
    }
    pub fn context(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"CEC/S10/companion-opening/context/v1\0");
        hash.update(&self.header);
        hash.finalize().into()
    }
    /// Check independent commitments and full outer EOF before prompting. The
    /// descriptor remains untrusted until open authenticates its complete AAD.
    pub fn inspect(
        path: &Path,
        expected: &RecoverySetExpectation,
        package: &[u8],
        companion: &[u8],
    ) -> Result<Self> {
        expected.components(package, companion)?;
        let bytes = files::read(path, MAX_ENVELOPE_BYTES)?;
        Self::parse(&bytes, expected)
    }
    fn parse(bytes: &[u8], expected: &RecoverySetExpectation) -> Result<Self> {
        expected.validate()?;
        require(bytes.len() <= MAX_ENVELOPE_BYTES)?;
        let mut r = Reader(bytes);
        require(r.take(8)? == MAGIC && r.array::<2>()? == VERSION.to_be_bytes())?;
        require(r.take(EXPECTATION_LEN)? == expected.encode())?;
        let length = u16::from_be_bytes(r.array()?) as usize;
        require(length <= crate::native_hardware::MAX_DESCRIPTOR_BYTES)?;
        let descriptor = RecoverySetHardwareDescriptor::decode(r.take(length)?)
            .map_err(WalletError::Hardware)?;
        require(descriptor.set_id() == expected.set_id)?;
        let nonce = r.array()?;
        require(u16::from_be_bytes(r.array()?) as usize == BODY_LEN && r.0.len() == BODY_LEN)?;
        let header = bytes[..bytes.len() - BODY_LEN].to_vec();
        Ok(Self {
            expected: expected.clone(),
            descriptor,
            header,
            nonce,
        })
    }
    /// Seal only after exact native full-set export admission. The returned
    /// candidate contains no plaintext identity and must survive uncertainty.
    pub fn seal(
        &self,
        package: &[u8],
        companion: &[u8],
        identity: &x25519::Identity,
        material: &RecoverySetHardwareMaterial,
        operation: [u8; 32],
    ) -> Result<RecoverySetCandidate> {
        self.expected.components(package, companion)?;
        require(operation != [0; 32])?;
        require(
            RecoverySetExpectation::recipient_commitment(&identity.to_public())
                == self.expected.companion_recipient,
        )?;
        let key = material
            .key_for(&self.descriptor, operation, self.context())
            .map_err(WalletError::Hardware)?;
        let secret = identity.to_string();
        let mut body = Zeroizing::new(secret.expose_secret().as_bytes().to_vec());
        require(body.len() == IDENTITY_LEN)?;
        XChaCha20Poly1305::new_from_slice(key.as_ref())
            .map_err(|_| WalletError::Crypto)?
            .encrypt_in_place(XNonce::from_slice(&self.nonce), &self.header, &mut *body)
            .map_err(|_| WalletError::Crypto)?;
        require(body.len() == BODY_LEN)?;
        let mut bytes = self.header.clone();
        bytes.extend_from_slice(&body);
        Ok(RecoverySetCandidate {
            envelope: self.clone(),
            bytes,
            initial_operation: operation,
        })
    }
    /// Reopens and fully authenticates the selected saved bytes. Caller retains
    /// independent expected trust and validates the original two component bodies
    /// through their normal FullWallet/CECS09LC readers after this opener succeeds.
    pub fn open(
        &self,
        path: &Path,
        package: &[u8],
        companion: &[u8],
        material: &RecoverySetHardwareMaterial,
        operation: [u8; 32],
    ) -> Result<x25519::Identity> {
        self.expected.components(package, companion)?;
        let bytes = files::read(path, MAX_ENVELOPE_BYTES)?;
        let identity = self.open_bytes(&bytes, material, operation)?;
        files::resync(path, &bytes)?;
        Ok(identity)
    }
    fn open_bytes(
        &self,
        bytes: &[u8],
        material: &RecoverySetHardwareMaterial,
        operation: [u8; 32],
    ) -> Result<x25519::Identity> {
        let saved = Self::parse(bytes, &self.expected)?;
        require(saved.header == self.header)?;
        let key = material
            .key_for(&self.descriptor, operation, self.context())
            .map_err(WalletError::Hardware)?;
        let mut body = Zeroizing::new(bytes[self.header.len()..].to_vec());
        XChaCha20Poly1305::new_from_slice(key.as_ref())
            .map_err(|_| WalletError::Crypto)?
            .decrypt_in_place(XNonce::from_slice(&self.nonce), &self.header, &mut *body)
            .map_err(|_| WalletError::Encryption)?;
        require(body.len() == IDENTITY_LEN)?;
        let text = std::str::from_utf8(&body).map_err(|_| WalletError::RecoveryGuarded)?;
        let identity: x25519::Identity = text.parse().map_err(|_| WalletError::RecoveryGuarded)?;
        require(
            identity.to_string().expose_secret() == text
                && RecoverySetExpectation::recipient_commitment(&identity.to_public())
                    == self.expected.companion_recipient,
        )?;
        Ok(identity)
    }
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        require(count <= self.0.len())?;
        let (value, rest) = self.0.split_at(count);
        self.0 = rest;
        Ok(value)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| WalletError::RecoveryGuarded)
    }
}

/// Exact original candidate: retain it across uncertain publication; do not seal
/// another random plan to recover from an interrupted save.
pub struct RecoverySetCandidate {
    envelope: RecoverySetEnvelope,
    bytes: Vec<u8>,
    initial_operation: [u8; 32],
}
impl RecoverySetCandidate {
    /// Resume the protected exact candidate. Authentication is still required
    /// with fresh native material by SavedRecoverySet::verify_readback.
    pub fn from_retained(
        envelope: &RecoverySetEnvelope,
        ciphertext: &[u8],
        initial_operation: [u8; 32],
    ) -> Result<Self> {
        let parsed = RecoverySetEnvelope::parse(ciphertext, &envelope.expected)?;
        require(parsed.header == envelope.header && initial_operation != [0; 32])?;
        Ok(Self {
            envelope: envelope.clone(),
            bytes: ciphertext.to_vec(),
            initial_operation,
        })
    }
    pub fn ciphertext(&self) -> &[u8] {
        &self.bytes
    }
    /// No replacement. Even a valid alternate ciphertext is a conflicting file.
    /// This returns pending saved state, never successful functional readback.
    pub fn publish(&self, path: &Path) -> Result<SavedRecoverySet> {
        if !files::exists(path)? {
            files::publish_new(path, &self.bytes)?;
        }
        files::resync(path, &self.bytes)?;
        Ok(SavedRecoverySet {
            envelope: self.envelope.clone(),
            bytes: self.bytes.clone(),
            path: path.to_owned(),
            initial_operation: self.initial_operation,
        })
    }
}
/// Saved candidate awaiting a distinct fresh verified native hardware assertion.
pub struct SavedRecoverySet {
    envelope: RecoverySetEnvelope,
    bytes: Vec<u8>,
    path: PathBuf,
    initial_operation: [u8; 32],
}
impl SavedRecoverySet {
    pub fn descriptor(&self) -> &RecoverySetHardwareDescriptor {
        self.envelope.descriptor()
    }
    pub fn context(&self) -> [u8; 32] {
        self.envelope.context()
    }
    /// Caller drops initial identity/material before starting this readback.
    /// Native admission owns freshness; this layer additionally forbids reuse of
    /// the initial operation and confirms the exact original saved candidate.
    pub fn verify_readback(
        &self,
        package: &[u8],
        companion: &[u8],
        material: &RecoverySetHardwareMaterial,
        operation: [u8; 32],
    ) -> Result<VerifiedRecoverySet> {
        require(operation != [0; 32] && operation != self.initial_operation)?;
        self.envelope.expected.components(package, companion)?;
        let bytes = files::read(&self.path, MAX_ENVELOPE_BYTES)?;
        require(bytes.as_slice() == self.bytes)?;
        let identity = self.envelope.open_bytes(&bytes, material, operation)?;
        drop(identity);
        files::resync(&self.path, &bytes)?;
        Ok(VerifiedRecoverySet {
            expectation: self.envelope.expected.clone(),
            ciphertext: ComponentIdentity::of(&bytes),
        })
    }
}
/// Local successful saved readback only. This grants no recovery/Restore authority.
pub struct VerifiedRecoverySet {
    expectation: RecoverySetExpectation,
    ciphertext: ComponentIdentity,
}
impl VerifiedRecoverySet {
    pub fn expectation(&self) -> &RecoverySetExpectation {
        &self.expectation
    }
    pub fn ciphertext(&self) -> ComponentIdentity {
        self.ciphertext
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_hardware::HardwareDescriptor;
    use std::{fs, io::Read, os::unix::fs::DirBuilderExt};

    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let mut nonce = [0; 16];
            OsRng.fill_bytes(&mut nonce);
            let path =
                std::env::temp_dir().join(format!("cec-s10-opener-test-{}", hex::encode(nonce)));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
        fn file(&self) -> PathBuf {
            self.0.join("companion-opening.enc")
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    struct Fixture {
        envelope: RecoverySetEnvelope,
        identity: x25519::Identity,
        package: Vec<u8>,
        companion: Vec<u8>,
    }
    impl Fixture {
        fn new() -> Self {
            let identity = x25519::Identity::generate();
            // This test establishes opener encryption/commitments, not FullWallet
            // semantics. Existing production readers retain that responsibility.
            let package = b"fixture encrypted FullWallet commitment".to_vec();
            let mut companion = b"CECS09LC\x01".to_vec();
            companion.extend(age::encrypt(&identity.to_public(), b"private continuity").unwrap());
            let expected = RecoverySetExpectation {
                set_id: [1; 32],
                root_binding: [2; 32],
                enrollment: [3; 32],
                scope: Scope {
                    wallet_id: [4; 32],
                    root_ref: [5; 32],
                },
                package: ComponentIdentity::of(&package),
                companion: ComponentIdentity::of(&companion),
                companion_recipient: RecoverySetExpectation::recipient_commitment(
                    &identity.to_public(),
                ),
            };
            let mut local = HardwareDescriptor::test_fixture([6; 32], [7; 16], 8).encode();
            let key = p256::ecdsa::SigningKey::from_bytes((&[9; 32]).into()).unwrap();
            let offset = local.len() - 64;
            local[offset..]
                .copy_from_slice(&key.verifying_key().to_encoded_point(false).as_bytes()[1..]);
            let local = HardwareDescriptor::decode(&local).unwrap();
            let descriptor =
                RecoverySetHardwareDescriptor::reuse(&local, expected.set_id, [10; 16]).unwrap();
            let envelope = RecoverySetEnvelope::prepare(&expected, &descriptor).unwrap();
            Self {
                envelope,
                identity,
                package,
                companion,
            }
        }
        fn material(&self, operation: [u8; 32]) -> RecoverySetHardwareMaterial {
            RecoverySetHardwareMaterial::test_fixture(
                self.envelope.descriptor.clone(),
                operation,
                self.envelope.context(),
                [11; 32],
            )
        }
        fn candidate(&self) -> RecoverySetCandidate {
            self.envelope
                .seal(
                    &self.package,
                    &self.companion,
                    &self.identity,
                    &self.material([12; 32]),
                    [12; 32],
                )
                .unwrap()
        }
    }

    #[test]
    fn saved_candidate_requires_distinct_readback_and_opens_original_age_companion() {
        let fixture = Fixture::new();
        let directory = Directory::new();
        let candidate = fixture.candidate();
        let initial_secret = fixture.identity.to_string();
        assert!(
            !candidate
                .ciphertext()
                .windows(IDENTITY_LEN)
                .any(|window| window == initial_secret.expose_secret().as_bytes())
        );
        let retained_plan = fixture.envelope.encode();
        let plan = RecoverySetEnvelope::decode(&retained_plan, &fixture.envelope.expected).unwrap();
        assert!(plan.context() == fixture.envelope.context());
        let candidate =
            RecoverySetCandidate::from_retained(&plan, candidate.ciphertext(), [12; 32]).unwrap();
        let saved = candidate.publish(&directory.file()).unwrap();
        // Initial factor material must never satisfy completion.
        assert!(
            saved
                .verify_readback(
                    &fixture.package,
                    &fixture.companion,
                    &fixture.material([12; 32]),
                    [12; 32]
                )
                .is_err()
        );
        drop(initial_secret);
        drop(fixture.identity);
        let fresh = RecoverySetHardwareMaterial::test_fixture(
            plan.descriptor.clone(),
            [13; 32],
            plan.context(),
            [11; 32],
        );
        let verified = saved
            .verify_readback(&fixture.package, &fixture.companion, &fresh, [13; 32])
            .unwrap();
        assert!(verified.expectation() == &plan.expected);
        assert!(verified.ciphertext() == ComponentIdentity::of(candidate.ciphertext()));
        let inspected = RecoverySetEnvelope::inspect(
            &directory.file(),
            &plan.expected,
            &fixture.package,
            &fixture.companion,
        )
        .unwrap();
        let reopened = inspected
            .open(
                &directory.file(),
                &fixture.package,
                &fixture.companion,
                &fresh,
                [13; 32],
            )
            .unwrap();
        let decryptor = age::Decryptor::new_buffered(&fixture.companion[9..]).unwrap();
        let mut reader = decryptor
            .decrypt(std::iter::once(&reopened as &dyn age::Identity))
            .unwrap();
        let mut plaintext = Zeroizing::new(Vec::new());
        reader.read_to_end(&mut plaintext).unwrap();
        assert_eq!(plaintext.as_slice(), b"private continuity");
    }

    #[test]
    fn independent_trust_components_and_recipient_are_not_self_authorized() {
        let fixture = Fixture::new();
        let candidate = fixture.candidate();
        let original = &fixture.envelope.expected;
        let mut alternatives = Vec::new();
        for field in 0..10 {
            let mut changed = original.clone();
            match field {
                0 => changed.set_id[0] ^= 1,
                1 => changed.root_binding[0] ^= 1,
                2 => changed.enrollment[0] ^= 1,
                3 => changed.scope.wallet_id[0] ^= 1,
                4 => changed.scope.root_ref[0] ^= 1,
                5 => changed.package.sha256[0] ^= 1,
                6 => changed.companion.sha256[0] ^= 1,
                7 => changed.companion_recipient[0] ^= 1,
                8 => changed.package.length += 1,
                _ => changed.companion.length += 1,
            }
            alternatives.push(changed);
        }
        for changed in alternatives {
            assert!(RecoverySetEnvelope::parse(candidate.ciphertext(), &changed).is_err());
        }
        assert!(
            fixture
                .envelope
                .seal(
                    &fixture.package,
                    &fixture.companion,
                    &x25519::Identity::generate(),
                    &fixture.material([12; 32]),
                    [12; 32]
                )
                .is_err()
        );
        let mut package = fixture.package.clone();
        package[0] ^= 1;
        assert!(
            fixture
                .envelope
                .seal(
                    &package,
                    &fixture.companion,
                    &fixture.identity,
                    &fixture.material([12; 32]),
                    [12; 32]
                )
                .is_err()
        );
        let mut companion = fixture.companion.clone();
        companion.push(0);
        assert!(
            fixture
                .envelope
                .seal(
                    &fixture.package,
                    &companion,
                    &fixture.identity,
                    &fixture.material([12; 32]),
                    [12; 32]
                )
                .is_err()
        );
    }

    #[test]
    fn framing_tamper_wrong_factor_and_context_refuse_without_replacing_candidate() {
        let fixture = Fixture::new();
        let candidate = fixture.candidate();
        let directory = Directory::new();
        candidate.publish(&directory.file()).unwrap();
        let fresh = fixture.material([13; 32]);
        for end in 0..candidate.ciphertext().len() {
            assert!(
                RecoverySetEnvelope::parse(
                    &candidate.ciphertext()[..end],
                    &fixture.envelope.expected
                )
                .is_err()
            );
        }
        let mut trailing = candidate.ciphertext().to_vec();
        trailing.push(0);
        assert!(RecoverySetEnvelope::parse(&trailing, &fixture.envelope.expected).is_err());
        let mut tampered = candidate.ciphertext().to_vec();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(
            fixture
                .envelope
                .open_bytes(&tampered, &fresh, [13; 32])
                .is_err()
        );
        let wrong_factor = RecoverySetHardwareMaterial::test_fixture(
            fixture.envelope.descriptor.clone(),
            [13; 32],
            fixture.envelope.context(),
            [14; 32],
        );
        assert!(
            fixture
                .envelope
                .open(
                    &directory.file(),
                    &fixture.package,
                    &fixture.companion,
                    &wrong_factor,
                    [13; 32]
                )
                .is_err()
        );
        assert!(
            fixture
                .envelope
                .open(
                    &directory.file(),
                    &fixture.package,
                    &fixture.companion,
                    &fresh,
                    [14; 32]
                )
                .is_err()
        );
        let changed_plan =
            RecoverySetEnvelope::prepare(&fixture.envelope.expected, &fixture.envelope.descriptor)
                .unwrap();
        assert!(changed_plan.context() != fixture.envelope.context());
        assert!(
            changed_plan
                .open(
                    &directory.file(),
                    &fixture.package,
                    &fixture.companion,
                    &fresh,
                    [13; 32]
                )
                .is_err()
        );
        // A new random plan is not a substitute for the exact original candidate.
        let alternate_material = RecoverySetHardwareMaterial::test_fixture(
            changed_plan.descriptor.clone(),
            [12; 32],
            changed_plan.context(),
            [11; 32],
        );
        let alternate = changed_plan
            .seal(
                &fixture.package,
                &fixture.companion,
                &fixture.identity,
                &alternate_material,
                [12; 32],
            )
            .unwrap();
        assert!(alternate.publish(&directory.file()).is_err());
        assert_eq!(fs::read(directory.file()).unwrap(), candidate.ciphertext());
        // Exact original retry is idempotent, preserving the original ciphertext.
        candidate.publish(&directory.file()).unwrap();
        fs::write(directory.file(), &tampered).unwrap();
        assert!(candidate.publish(&directory.file()).is_err());
        assert_eq!(fs::read(directory.file()).unwrap(), tampered);
    }
}
