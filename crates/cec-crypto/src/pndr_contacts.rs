//! Inactive application contact authority. Never a native SpendingKey or signer.
use orchard::primitives::redpallas::{Signature, SigningKey, SpendAuth, VerificationKey};
use rand_core::RngCore;
use std::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

pub const BUNDLE_BODY_LEN: usize = 2855;
pub const NOTICE_BODY_LEN: usize = 265;
pub const OBJECT_CAP: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Bounds,
    Kind,
    Key,
    Entropy,
    Signature,
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Default)]
pub struct Metrics {
    pub keys: u64,
    pub exports: u64,
    pub import_attempts: u64,
    pub imports: u64,
    pub draws: u64,
    pub signs: u64,
    pub verifies: u64,
}
static COUNTS: Mutex<Metrics> = Mutex::new(Metrics {
    keys: 0,
    exports: 0,
    import_attempts: 0,
    imports: 0,
    draws: 0,
    signs: 0,
    verifies: 0,
});
pub fn metrics() -> Metrics {
    *COUNTS.lock().expect("CONTACT_COUNTER")
}

/// Full canonical nonidentity key. No alias, directory trust bit or short fingerprint.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ContactPublicKey([u8; 32]);
impl ContactPublicKey {
    pub fn parse(bytes: [u8; 32]) -> Result<Self> {
        let vk = VerificationKey::<SpendAuth>::try_from(bytes).map_err(|_| Error::Key)?;
        if vk.is_identity() || <[u8; 32]>::from(&vk) != bytes {
            return Err(Error::Key);
        }
        Ok(Self(bytes))
    }
    /// Explicit contact sharing; callers must not put this in public telemetry.
    pub fn contact_exchange_bytes(&self) -> [u8; 32] {
        self.0
    }
    pub fn verify_bundle(&self, body: &[u8], signature: &[u8; 64]) -> Result<()> {
        self.verify(1, body, signature)
    }
    pub fn verify_notice(&self, body: &[u8], signature: &[u8; 64]) -> Result<()> {
        self.verify(2, body, signature)
    }
    fn verify(&self, kind: u8, body: &[u8], signature: &[u8; 64]) -> Result<()> {
        let msg = message(kind, body)?;
        let vk = VerificationKey::<SpendAuth>::try_from(self.0).map_err(|_| Error::Key)?;
        if vk.is_identity() {
            return Err(Error::Key);
        }
        COUNTS.lock().expect("CONTACT_COUNTER").verifies += 1;
        vk.verify(&msg, &Signature::<SpendAuth>::from(*signature))
            .map_err(|_| Error::Signature)
    }
}

/// Secret owner-recovery bytes for private persistence only. No Clone or Debug.
/// Owned bytes clear on drop; caller copies and upstream temporaries are not
/// covered by an all-copy erasure guarantee.
pub struct OwnerRecoveryMaterial([u8; 32]);
impl OwnerRecoveryMaterial {
    pub fn from_owner_recovery_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub fn owner_recovery_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
impl Drop for OwnerRecoveryMaterial {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Independent issuer authority. No Clone or Debug; owner recovery is explicit.
/// Supported owned bytes and upstream scalars clear on drop; not all-copy erasure.
pub struct ContactIssuer(SigningKey<SpendAuth>);
impl ContactIssuer {
    pub fn generate() -> Result<Self> {
        for _ in 0..128 {
            let mut bytes = Zeroizing::new([0; 32]);
            COUNTS.lock().expect("CONTACT_COUNTER").draws += 1;
            rand_core::OsRng
                .try_fill_bytes(bytes.as_mut())
                .map_err(|_| Error::Entropy)?;
            if let Ok(sk) = SigningKey::<SpendAuth>::try_from(*bytes) {
                if !VerificationKey::from(&sk).is_identity() {
                    COUNTS.lock().expect("CONTACT_COUNTER").keys += 1;
                    return Ok(Self(sk));
                }
            }
        }
        Err(Error::Entropy)
    }
    pub fn public_key(&self) -> ContactPublicKey {
        ContactPublicKey(<[u8; 32]>::from(&VerificationKey::from(&self.0)))
    }
    /// Export only for private owner recovery; never log or publish these bytes.
    pub fn export_owner_recovery(&self) -> OwnerRecoveryMaterial {
        let material = OwnerRecoveryMaterial(self.0.to_bytes());
        COUNTS.lock().expect("CONTACT_COUNTER").exports += 1;
        material
    }
    /// Restore the exact canonical issuer scalar bound to the retained public key.
    /// No randomness is drawn and no substitute issuer is generated on failure.
    pub fn import_owner_recovery(
        material: OwnerRecoveryMaterial,
        expected: ContactPublicKey,
    ) -> Result<Self> {
        COUNTS.lock().expect("CONTACT_COUNTER").import_attempts += 1;
        let sk = SigningKey::<SpendAuth>::try_from(*material.owner_recovery_bytes())
            .map_err(|_| Error::Key)?;
        let canonical = Zeroizing::new(sk.to_bytes());
        let vk = VerificationKey::from(&sk);
        if &*canonical != material.owner_recovery_bytes()
            || vk.is_identity()
            || <[u8; 32]>::from(&vk) != expected.0
        {
            return Err(Error::Key);
        }
        COUNTS.lock().expect("CONTACT_COUNTER").imports += 1;
        Ok(Self(sk))
    }
    pub fn sign_bundle(&self, body: &[u8]) -> Result<[u8; 64]> {
        self.sign(1, body)
    }
    pub fn sign_notice(&self, body: &[u8]) -> Result<[u8; 64]> {
        self.sign(2, body)
    }
    fn sign(&self, kind: u8, body: &[u8]) -> Result<[u8; 64]> {
        let msg = message(kind, body)?;
        COUNTS.lock().expect("CONTACT_COUNTER").signs += 1;
        // The maintained native OS RNG panics on entropy failure. Convert that
        // failure to an error; never substitute randomness or a deterministic RNG.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            <[u8; 64]>::from(&self.0.sign(super::native_rng(), &msg))
        }))
        .map_err(|_| Error::Entropy)
    }
}
fn message(kind: u8, body: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (len, tag): (usize, &[u8]) = match kind {
        1 => (BUNDLE_BODY_LEN, b"PNDRS08B\x01"),
        2 => (NOTICE_BODY_LEN, b"PNDRS08N\x01"),
        _ => return Err(Error::Kind),
    };
    if body.len() != len || body.len() + 64 > OBJECT_CAP {
        return Err(Error::Bounds);
    }
    if !body.starts_with(tag) {
        return Err(Error::Kind);
    }
    let mut out = Zeroizing::new(b"CEC-PNDR-S08-AUTH\x01".to_vec());
    out.push(kind);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}
