//! S04 development-only Chrome/GPM WebAuthn PRF factor.
//!
//! Only the owned trusted broker can construct factor material. Public receipts
//! never confer authority. The localhost RP is shared with other local apps and
//! is deliberately not a production application-exclusive RP claim.
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

#[path = "native_passkey_broker.rs"]
mod broker;
#[path = "native_passkey_webauthn.rs"]
mod webauthn;

pub const RP: &str = "localhost";
pub const MAX_CREDENTIAL_ID: usize = 1024;
pub const MAX_DESCRIPTOR_BYTES: usize = 8 + 8 + 32 + 16 + 32 + 32 + 32 + 2 + MAX_CREDENTIAL_ID + 65;
pub const MAX_OPERATION: Duration = Duration::from_secs(120);
const MAGIC: &[u8; 8] = b"CECPK001";
// Local purpose, WebAuthn PRF semantics, HKDF, RP/origin policy, ES256,
// discoverable required, UP/UV required. BE is separately immutable.
const PROFILE: [u8; 7] = [1, 1, 1, 1, 1, 1, 1];
pub type Result<T> = std::result::Result<T, Error>;

/// Redacted native observation location. Neither the stage nor cause establishes
/// whether the provider created a credential when no validated receipt exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollmentStage {
    BrokerLaunch,
    BrokerTransport,
    ProviderCompletion,
    ReceiptValidation,
    ReceiptDrain,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollmentCause {
    Unavailable,
    Unsupported,
    DeniedOrCancelled,
    Cancelled,
    Deadline,
    Io,
    VerificationRejected,
    MalformedResult,
    MalformedReceipt,
    StaleContext,
    CounterAnomaly,
    Protocol,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("controlled passkey browser/provider unavailable")]
    Unavailable,
    #[error("passkey PRF or credential policy unsupported")]
    Unsupported,
    #[error("provider declined or cancelled ceremony; exact cause unavailable")]
    DeniedOrCancelled,
    #[error("passkey interaction cancelled")]
    Cancelled,
    #[error("passkey operation deadline exceeded")]
    Deadline,
    #[error("passkey broker I/O failed")]
    Io,
    #[error("wrong passkey assertion context or signature")]
    WrongCredential,
    #[error("malformed passkey PRF output")]
    MalformedSecret,
    #[error("invalid passkey descriptor or registration structure")]
    Descriptor,
    #[error("stale passkey operation context")]
    StaleContext,
    #[error("passkey counter anomaly; explicit reconciliation required")]
    CounterAnomaly,
    #[error("credential creation may have occurred; preserve original intent")]
    EnrollmentUncertain,
    #[error("credential creation uncertain at {stage:?} ({cause:?}); preserve original intent")]
    EnrollmentUncertainDetails {
        stage: EnrollmentStage,
        cause: EnrollmentCause,
    },
    #[error("passkey provider returned an unclassified failure; exact cause unavailable")]
    ProviderUnknown,
    #[error("passkey broker protocol rejected")]
    Protocol,
}
impl Error {
    /// Retain only the adapter's bounded observed cause. No raw provider error
    /// text, credential material, inferred device outcome or retry permission.
    pub(crate) fn enrollment_uncertain(self, stage: EnrollmentStage) -> Self {
        let cause = match self {
            Self::Unavailable => EnrollmentCause::Unavailable,
            Self::Unsupported => EnrollmentCause::Unsupported,
            Self::DeniedOrCancelled => EnrollmentCause::DeniedOrCancelled,
            Self::Cancelled => EnrollmentCause::Cancelled,
            Self::Deadline => EnrollmentCause::Deadline,
            Self::Io => EnrollmentCause::Io,
            Self::WrongCredential => EnrollmentCause::VerificationRejected,
            Self::MalformedSecret => EnrollmentCause::MalformedResult,
            Self::Descriptor => EnrollmentCause::MalformedReceipt,
            Self::StaleContext => EnrollmentCause::StaleContext,
            Self::CounterAnomaly => EnrollmentCause::CounterAnomaly,
            Self::Protocol => EnrollmentCause::Protocol,
            Self::ProviderUnknown => EnrollmentCause::Unknown,
            Self::EnrollmentUncertain | Self::EnrollmentUncertainDetails { .. } => return self,
        };
        Self::EnrollmentUncertainDetails { stage, cause }
    }
    /// This classifier is deliberately conservative: once Chrome is launched a
    /// missing receipt can never authorize a replacement registration.
    pub fn creation_definitely_not_occurred(&self) -> bool {
        matches!(
            self,
            Self::Unavailable | Self::StaleContext | Self::Descriptor
        )
    }
}

/// Bounded immutable public registration receipt. Contains no PRF or authority;
/// identifiers remain private metadata, without Debug/Serde diagnostics.
#[derive(Clone)]
pub struct PasskeyDescriptor {
    vault: [u8; 32],
    slot: [u8; 16],
    seed: [u8; 32],
    kdf_salt: [u8; 32],
    user: [u8; 32],
    credential: Vec<u8>,
    public_key: [u8; 65],
    backup_eligible: bool,
    prf_enabled: bool,
}
impl PartialEq for PasskeyDescriptor {
    fn eq(&self, other: &Self) -> bool {
        self.encode() == other.encode()
    }
}
impl Eq for PasskeyDescriptor {}
impl PasskeyDescriptor {
    pub fn vault_id(&self) -> [u8; 32] {
        self.vault
    }
    pub fn slot_id(&self) -> [u8; 16] {
        self.slot
    }
    pub fn prf_enabled(&self) -> bool {
        self.prf_enabled
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(MAX_DESCRIPTOR_BYTES);
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&PROFILE);
        b.push(self.backup_eligible as u8 | (self.prf_enabled as u8) << 1);
        b.extend_from_slice(&self.vault);
        b.extend_from_slice(&self.slot);
        b.extend_from_slice(&self.seed);
        b.extend_from_slice(&self.kdf_salt);
        b.extend_from_slice(&self.user);
        b.extend_from_slice(&(self.credential.len() as u16).to_le_bytes());
        b.extend_from_slice(&self.credential);
        b.extend_from_slice(&self.public_key);
        b
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        let fixed = MAX_DESCRIPTOR_BYTES - MAX_CREDENTIAL_ID;
        if b.len() <= fixed || b.len() > MAX_DESCRIPTOR_BYTES {
            return Err(Error::Descriptor);
        }
        let mut r = Reader(b);
        if r.take(8)? != MAGIC || r.take(7)? != PROFILE {
            return Err(Error::Descriptor);
        }
        let flags = r.take(1)?[0];
        if flags > 3 {
            return Err(Error::Descriptor);
        }
        let backup_eligible = flags & 1 != 0;
        let prf_enabled = flags & 2 != 0;
        let vault = r.array()?;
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
            || user == [0; 32]
            || seed == [0; 32]
            || kdf_salt == [0; 32]
            || p256::ecdsa::VerifyingKey::from_sec1_bytes(&public_key).is_err()
        {
            return Err(Error::Descriptor);
        }
        Ok(Self {
            vault,
            slot,
            seed,
            kdf_salt,
            user,
            credential,
            public_key,
            backup_eligible,
            prf_enabled,
        })
    }
    fn prf_input(&self) -> Vec<u8> {
        // Pass the versioned bytes directly to WebAuthn. Its specified
        // WebAuthn PRF transformation is performed by Chrome exactly once.
        let mut b = b"CEC/S04/passkey/local-unlock/v1".to_vec();
        b.extend_from_slice(&self.vault);
        b.extend_from_slice(&self.slot);
        b.extend_from_slice(&self.seed);
        b
    }
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let b = self.0.get(..n).ok_or(Error::Descriptor)?;
        self.0 = &self.0[n..];
        Ok(b)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Descriptor)
    }
}

/// Immutable public assertion identity and explicit ceremony namespace. Contains
/// no local slot descriptor, KDF configuration or previous factor material.
struct PasskeyAssertionIdentity<'a> {
    namespace: &'a [u8; 32],
    slot: &'a [u8; 16],
    user: &'a [u8; 32],
    credential: &'a [u8],
    public_key: &'a [u8; 65],
    backup_eligible: bool,
}
impl<'a> PasskeyAssertionIdentity<'a> {
    fn local(descriptor: &'a PasskeyDescriptor) -> Self {
        Self {
            namespace: &descriptor.vault,
            slot: &descriptor.slot,
            user: &descriptor.user,
            credential: &descriptor.credential,
            public_key: &descriptor.public_key,
            backup_eligible: descriptor.backup_eligible,
        }
    }
}

/// Observations are intentionally outside descriptor/KDF/configuration identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssertionObservation {
    pub backup_state: bool,
    pub sign_count: u32,
}

pub struct PasskeyMaterial {
    descriptor: PasskeyDescriptor,
    key: std::sync::Mutex<Option<Zeroizing<[u8; 32]>>>,
    operation: [u8; 32],
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
    observation: AssertionObservation,
    binding: Option<Binding>,
}
impl PasskeyMaterial {
    pub fn descriptor(&self) -> &PasskeyDescriptor {
        &self.descriptor
    }
    pub fn observation(&self) -> AssertionObservation {
        self.observation
    }
    pub(crate) fn retire(&self) {
        if let Ok(mut k) = self.key.lock() {
            *k = None;
        }
    }
    pub(crate) fn operation_id(&self) -> [u8; 32] {
        self.operation
    }
    pub(crate) fn check_context(&self, generation: u64, configuration: [u8; 32]) -> Result<()> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Deadline);
        }
        match &self.binding {
            Some(b)
                if b.generation == generation
                    && b.configuration == configuration
                    && b.purpose != CeremonyPurpose::Register =>
            {
                Ok(())
            }
            #[cfg(test)]
            None => Ok(()),
            _ => Err(Error::StaleContext),
        }
    }
    pub(crate) fn key_for(
        &self,
        descriptor: &PasskeyDescriptor,
        operation: [u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Deadline);
        }
        if descriptor != &self.descriptor || operation != self.operation {
            return Err(Error::StaleContext);
        }
        self.key
            .lock()
            .map_err(|_| Error::Unavailable)?
            .as_ref()
            .map(|k| Zeroizing::new(**k))
            .ok_or(Error::StaleContext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn enrollment_failure_keeps_redacted_observed_cause_and_uncertain_intent() {
        for (error, cause) in [
            (Error::Unavailable, EnrollmentCause::Unavailable),
            (Error::Unsupported, EnrollmentCause::Unsupported),
            (Error::DeniedOrCancelled, EnrollmentCause::DeniedOrCancelled),
            (Error::Cancelled, EnrollmentCause::Cancelled),
            (Error::Deadline, EnrollmentCause::Deadline),
            (Error::Io, EnrollmentCause::Io),
            (
                Error::WrongCredential,
                EnrollmentCause::VerificationRejected,
            ),
            (Error::MalformedSecret, EnrollmentCause::MalformedResult),
            (Error::Descriptor, EnrollmentCause::MalformedReceipt),
            (Error::StaleContext, EnrollmentCause::StaleContext),
            (Error::CounterAnomaly, EnrollmentCause::CounterAnomaly),
            (Error::Protocol, EnrollmentCause::Protocol),
            (Error::ProviderUnknown, EnrollmentCause::Unknown),
        ] {
            let uncertain = error.enrollment_uncertain(EnrollmentStage::ProviderCompletion);
            assert_eq!(
                uncertain,
                Error::EnrollmentUncertainDetails {
                    stage: EnrollmentStage::ProviderCompletion,
                    cause
                }
            );
            assert!(!uncertain.creation_definitely_not_occurred());
            assert_eq!(
                uncertain.enrollment_uncertain(EnrollmentStage::BrokerTransport),
                uncertain
            );
        }
        // Retained historical UNKNOWN is not retrospectively assigned a cause.
        assert_eq!(
            Error::EnrollmentUncertain.enrollment_uncertain(EnrollmentStage::ProviderCompletion),
            Error::EnrollmentUncertain
        );
        assert!(!Error::EnrollmentUncertain.creation_definitely_not_occurred());
        assert!(Error::Unavailable.creation_definitely_not_occurred());
        assert!(Error::StaleContext.creation_definitely_not_occurred());
        assert!(Error::Descriptor.creation_definitely_not_occurred());
    }
    #[test]
    fn descriptor_domain_is_distinct_bounded_and_canonical() {
        let d = PasskeyDescriptor::test_fixture([1; 32], [2; 16], 3);
        let bytes = d.encode();
        assert_eq!(&bytes[..8], b"CECPK001");
        assert!(PasskeyDescriptor::decode(&bytes).unwrap() == d);
        assert!(
            d.prf_input()
                .starts_with(b"CEC/S04/passkey/local-unlock/v1")
        );
        assert!(PasskeyDescriptor::decode(&[bytes.clone(), vec![0]].concat()).is_err());
        let mut wrong = bytes.clone();
        wrong[..8].copy_from_slice(b"CECHW001");
        assert!(PasskeyDescriptor::decode(&wrong).is_err());
        wrong = bytes.clone();
        wrong[8] = 2;
        assert!(PasskeyDescriptor::decode(&wrong).is_err());
        wrong = bytes;
        let end = wrong.len();
        wrong[end - 65..].fill(0);
        assert!(PasskeyDescriptor::decode(&wrong).is_err());
    }
    #[test]
    fn material_is_original_operation_configuration_and_revocation_bound() {
        let d = PasskeyDescriptor::test_fixture([1; 32], [2; 16], 3);
        let material = PasskeyMaterial::test_fixture(d.clone(), [4; 32], [5; 32])
            .test_bound_context(8, [6; 32]);
        assert!(material.key_for(&d, [5; 32]).is_ok());
        assert!(material.key_for(&d, [7; 32]).is_err());
        assert!(material.check_context(8, [6; 32]).is_ok());
        assert!(material.check_context(9, [6; 32]).is_err());
        assert!(material.check_context(8, [7; 32]).is_err());
        material.cancelled.store(true, Ordering::Release);
        assert!(material.key_for(&d, [5; 32]).is_err());
        assert!(material.check_context(8, [6; 32]).is_err());
        material.retire();
        assert!(material.key.lock().unwrap().is_none());
    }
    #[test]
    fn successful_join_preserves_material_but_dropping_owned_worker_revokes_it() {
        let descriptor = PasskeyDescriptor::test_fixture([1; 32], [2; 16], 3);
        let cancelled = Arc::new(AtomicBool::new(false));
        let control = Control {
            operation: [5; 32],
            deadline: Instant::now() + MAX_OPERATION,
            cancelled: cancelled.clone(),
            binding: Some(Binding {
                generation: 8,
                configuration: [6; 32],
                purpose: CeremonyPurpose::Open,
            }),
        };
        let enrolled = descriptor.clone();
        let worker = OwnedWorker {
            cancelled: cancelled.clone(),
            worker: Some(std::thread::spawn(move || {
                control.material(
                    enrolled,
                    &[4; 32],
                    AssertionObservation {
                        backup_state: true,
                        sign_count: 0,
                    },
                )
            })),
        };
        let material = worker.join().unwrap();
        assert!(!cancelled.load(Ordering::Acquire));
        assert!(material.key_for(&descriptor, [5; 32]).is_ok());
        assert!(material.check_context(8, [6; 32]).is_ok());

        let (send, receive) = std::sync::mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let shared = cancelled.clone();
        let enrolled = descriptor.clone();
        let worker = OwnedWorker {
            cancelled: cancelled.clone(),
            worker: Some(std::thread::spawn(move || {
                let control = Control {
                    operation: [5; 32],
                    deadline: Instant::now() + MAX_OPERATION,
                    cancelled: shared,
                    binding: None,
                };
                assert!(
                    send.send(control.material(
                        enrolled,
                        &[4; 32],
                        AssertionObservation {
                            backup_state: true,
                            sign_count: 0,
                        },
                    )?)
                    .is_ok()
                );
                Ok(())
            })),
        };
        let material = receive.recv_timeout(Duration::from_secs(2)).unwrap();
        drop(worker);
        assert!(cancelled.load(Ordering::Acquire));
        assert!(matches!(
            material.key_for(&descriptor, [5; 32]),
            Err(Error::Cancelled)
        ));
    }
    #[test]
    fn known_unsupported_registration_receipt_survives_revocation_without_authority() {
        let mut d = PasskeyDescriptor::test_fixture([1; 32], [2; 16], 3);
        d.prf_enabled = false;
        let d = PasskeyDescriptor::decode(&d.encode()).unwrap();
        assert!(!d.prf_enabled());
        let receipt = RegistrationReceipt::test_fixture(d.clone(), Some(Error::Cancelled));
        let (saved, revoked) = receipt.into_parts();
        assert!(saved == d);
        assert_eq!(revoked, Some(Error::Cancelled));
        // A bounded diagnostic never replaces or discards a known receipt.
        let status = Error::Deadline.enrollment_uncertain(EnrollmentStage::ReceiptDrain);
        let receipt = RegistrationReceipt::test_fixture(saved.clone(), Some(status));
        let retained: Result<RegistrationReceipt> = Ok(receipt);
        let (retained, observed) = retained
            .map_err(|error| error.enrollment_uncertain(EnrollmentStage::BrokerTransport))
            .unwrap()
            .into_parts();
        assert!(retained == saved);
        assert_eq!(observed, Some(status));
    }
}
pub trait PasskeyReadback {
    fn check_current(&self) -> Result<()>;
    fn authenticate(&self, descriptor: &PasskeyDescriptor) -> Result<PasskeyMaterial>;
    fn authenticate_bound(
        &self,
        descriptor: &PasskeyDescriptor,
        _generation: u64,
        _configuration: [u8; 32],
    ) -> Result<PasskeyMaterial> {
        self.authenticate(descriptor)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CeremonyPurpose {
    Register,
    Derive,
    Readback,
    Open,
    Action,
    PackageDerive,
    PackageOpen,
}
impl CeremonyPurpose {
    fn as_str(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::Derive => "derive",
            Self::Readback => "readback",
            Self::Open => "open",
            Self::Action => "action",
            Self::PackageDerive => "package-derive",
            Self::PackageOpen => "package-open",
        }
    }
}
#[derive(Clone)]
struct Binding {
    generation: u64,
    configuration: [u8; 32],
    purpose: CeremonyPurpose,
}

/// Native-selected absolute Chrome executable and dedicated private profile.
/// Construction validates ownership only; it does not assert GPM readiness.
/// It cannot name an ordinary renderer, supply assets, or supply arbitrary launch flags.
#[derive(Clone)]
pub struct BrowserProfile {
    executable: PathBuf,
    directory: PathBuf,
    binding: Option<Binding>,
    prior: Option<AssertionObservation>,
    package_proxy: Option<std::net::SocketAddrV4>,
}
impl BrowserProfile {
    pub fn new(executable: impl AsRef<Path>, directory: impl AsRef<Path>) -> Result<Self> {
        let p = Self {
            executable: executable.as_ref().to_owned(),
            directory: directory.as_ref().to_owned(),
            binding: None,
            prior: None,
            package_proxy: None,
        };
        broker::validate_profile(&p)?;
        Ok(p)
    }
    /// The native coordinator supplies the authenticated CURRENT configuration,
    /// or the distinct exact durable initial-enrollment intent configuration.
    pub fn with_context(
        mut self,
        generation: u64,
        configuration: [u8; 32],
        purpose: CeremonyPurpose,
    ) -> Self {
        self.binding = Some(Binding {
            generation,
            configuration,
            purpose,
        });
        self
    }
    /// Optional explicit proxy for a source-denied package ceremony. The native
    /// host owns the private-network loopback bridge and filters its upstream.
    /// This method never configures a proxy for local vault authentication.
    pub fn with_package_proxy(mut self, endpoint: std::net::SocketAddrV4) -> Result<Self> {
        self.package_proxy = Some(endpoint);
        broker::package_proxy_arguments(&self)?;
        Ok(self)
    }
    /// Only an authenticated prior observation may be supplied by native custody.
    pub fn with_prior_observation(mut self, observation: AssertionObservation) -> Self {
        self.prior = Some(observation);
        self
    }
}

pub(crate) struct OwnedWorker<T> {
    cancelled: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<T>>>,
}
pub(crate) type PasskeyWorker = OwnedWorker<PasskeyMaterial>;
pub(crate) type RegistrationWorker = OwnedWorker<RegistrationReceipt>;
/// A validated public receipt survives revocation. Its status cannot confer
/// authority and must be examined only after durably retaining the descriptor.
pub(crate) struct RegistrationReceipt {
    descriptor: PasskeyDescriptor,
    revoked: Option<Error>,
}
impl RegistrationReceipt {
    pub(crate) fn into_parts(self) -> (PasskeyDescriptor, Option<Error>) {
        (self.descriptor, self.revoked)
    }
    #[cfg(test)]
    pub(crate) fn test_fixture(descriptor: PasskeyDescriptor, revoked: Option<Error>) -> Self {
        Self {
            descriptor,
            revoked,
        }
    }
}
impl RegistrationWorker {
    pub(crate) fn register(
        vault: [u8; 32],
        slot: [u8; 16],
        operation: [u8; 32],
        deadline: Instant,
        profile: BrowserProfile,
    ) -> Result<Self> {
        Self::spawn(
            operation,
            deadline,
            profile,
            true,
            move |control, profile| broker::register(vault, slot, control, profile),
        )
    }
}
impl PasskeyWorker {
    pub(crate) fn authenticate(
        descriptor: PasskeyDescriptor,
        operation: [u8; 32],
        deadline: Instant,
        profile: BrowserProfile,
    ) -> Result<Self> {
        PasskeyDescriptor::decode(&descriptor.encode())?;
        if profile.binding.as_ref().is_some_and(|b| {
            matches!(
                b.purpose,
                CeremonyPurpose::PackageDerive | CeremonyPurpose::PackageOpen
            )
        }) {
            return Err(Error::StaleContext);
        }
        if !descriptor.prf_enabled {
            return Err(Error::Unsupported);
        }
        Self::spawn(
            operation,
            deadline,
            profile,
            false,
            move |control, profile| broker::authenticate(descriptor, control, profile),
        )
    }
}
impl<T: Send + 'static> OwnedWorker<T> {
    fn spawn(
        operation: [u8; 32],
        deadline: Instant,
        profile: BrowserProfile,
        registration: bool,
        run: impl FnOnce(&Control, &BrowserProfile) -> Result<T> + Send + 'static,
    ) -> Result<Self> {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(Error::Deadline)?;
        let binding = profile.binding.as_ref().ok_or(Error::StaleContext)?;
        if remaining > MAX_OPERATION
            || operation == [0; 32]
            || binding.configuration == [0; 32]
            || binding.generation > 9_007_199_254_740_991
            || registration != (binding.purpose == CeremonyPurpose::Register)
        {
            return Err(Error::StaleContext);
        }
        broker::validate_profile(&profile)?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let control = Control {
            operation,
            deadline,
            cancelled: cancelled.clone(),
            binding: profile.binding.clone(),
        };
        let worker = std::thread::Builder::new()
            .name("cec-passkey-broker".into())
            .spawn(move || {
                control.check()?;
                let result = run(&control, &profile)?;
                // A known receipt survives revocation; never publish late secrets.
                if !registration {
                    control.check()?;
                }
                Ok(result)
            })
            .map_err(|_| Error::Unavailable)?;
        Ok(Self {
            cancelled,
            worker: Some(worker),
        })
    }
    pub(crate) fn join(mut self) -> Result<T> {
        self.worker
            .take()
            .ok_or(Error::Cancelled)?
            .join()
            .map_err(|_| Error::Unavailable)?
    }
    #[cfg(test)]
    pub(crate) fn test_worker(run: impl FnOnce() -> Result<T> + Send + 'static) -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            worker: Some(std::thread::spawn(run)),
        }
    }
}
impl<T> OwnedWorker<T> {
    pub(crate) fn is_finished(&self) -> bool {
        self.worker.as_ref().is_none_or(|w| w.is_finished())
    }
    pub(crate) fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}
impl<T> Drop for OwnedWorker<T> {
    fn drop(&mut self) {
        if let Some(w) = self.worker.take() {
            self.cancel();
            let _ = w.join();
        }
    }
}
struct Control {
    operation: [u8; 32],
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
    binding: Option<Binding>,
}
impl Control {
    fn check(&self) -> Result<()> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Deadline);
        }
        Ok(())
    }
    fn material(
        &self,
        descriptor: PasskeyDescriptor,
        secret: &[u8],
        observation: AssertionObservation,
    ) -> Result<PasskeyMaterial> {
        self.check()?;
        if secret.len() != 32 {
            return Err(Error::MalformedSecret);
        }
        let mut key = Zeroizing::new([0; 32]);
        let (mut prk, hkdf) = Hkdf::<Sha256>::extract(Some(&descriptor.kdf_salt), secret);
        prk.as_mut_slice().zeroize();
        let mut info = b"CEC/S04/passkey/local-unlock/KEK/v1".to_vec();
        info.extend_from_slice(RP.as_bytes());
        info.extend_from_slice(&descriptor.encode());
        hkdf.expand(&info, key.as_mut())
            .map_err(|_| Error::MalformedSecret)?;
        Ok(PasskeyMaterial {
            descriptor,
            key: std::sync::Mutex::new(Some(key)),
            operation: self.operation,
            deadline: self.deadline,
            cancelled: self.cancelled.clone(),
            observation,
            binding: self.binding.clone(),
        })
    }
}
fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    OsRng.fill_bytes(&mut b);
    b
}

#[cfg(test)]
impl PasskeyDescriptor {
    pub(crate) fn test_fixture(vault: [u8; 32], slot: [u8; 16], tag: u8) -> Self {
        let key = p256::ecdsa::SigningKey::from_bytes((&[1; 32]).into()).expect("fixture key");
        Self {
            vault,
            slot,
            seed: [tag; 32],
            kdf_salt: [tag.wrapping_add(1); 32],
            user: [1; 32],
            credential: vec![tag; 32],
            public_key: key
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .try_into()
                .unwrap(),
            backup_eligible: true,
            prf_enabled: true,
        }
    }
}
#[cfg(test)]
impl PasskeyMaterial {
    pub(crate) fn test_observation(mut self, observation: AssertionObservation) -> Self {
        self.observation = observation;
        self
    }
    pub(crate) fn test_fixture(
        descriptor: PasskeyDescriptor,
        key: [u8; 32],
        operation: [u8; 32],
    ) -> Self {
        Self {
            descriptor,
            key: std::sync::Mutex::new(Some(Zeroizing::new(key))),
            operation,
            deadline: Instant::now() + MAX_OPERATION,
            cancelled: Arc::new(AtomicBool::new(false)),
            observation: AssertionObservation {
                backup_state: true,
                sign_count: 0,
            },
            binding: None,
        }
    }
    pub(crate) fn test_bound_context(mut self, generation: u64, configuration: [u8; 32]) -> Self {
        self.binding = Some(Binding {
            generation,
            configuration,
            purpose: CeremonyPurpose::Open,
        });
        self
    }
}

#[path = "native_passkey_package.rs"]
mod package;
pub(crate) use package::PackagePasskeyWorker;
pub use package::{PackagePasskeyDescriptor, PackagePasskeyMaterial};
