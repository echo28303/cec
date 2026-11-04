//! Current NAM checked-payment adapter and retained pre-NAM wallet primitives.
//! Ironwood construction/decryption remains for actual S06–S09 callers until
//! those journeys move; it grants no admission to the current NAM ledger.
//! Wallet secrets are native objects and deliberately excluded from Debug and Serde.
mod anchor_hint;
mod nam_tree;
#[cfg(feature = "pndr-private-candidate")]
pub mod pndr_contacts;
#[cfg(feature = "pndr-private-candidate")]
pub mod pndr_nd1;
#[cfg(feature = "pndr-private-candidate")]
pub mod pndr_private;
#[cfg(feature = "pndr-public-candidate")]
pub mod pndr_public;
pub mod swap;
mod timings;
pub mod tree_pages;
mod verification;
pub use anchor_hint::{UnverifiedAnchorHint, unverified_anchor_hint};
use nonempty::NonEmpty;
use orchard::{
    Action, Bundle, Proof,
    builder::{Builder, BundleType},
    bundle::{Authorization, Authorized, BundleVersion, Flags},
    circuit::{ProvingKey, VerifyingKey},
    keys::SpendAuthorizingKey,
    note::{ExtractedNoteCommitment, Nullifier, TransmittedNoteCiphertext},
    note_encryption::NoteBytesData,
    primitives::redpallas,
    tree::MerkleHashOrchard,
    value::{NoteValue, ValueCommitment},
};
use rand_core::OsRng;
use rand_core_10::{CryptoRng, Rng, UnwrapErr};
use sha2::{Digest, Sha256};
use std::{
    sync::{Arc, OnceLock},
    time::Instant,
};
use thiserror::Error;
pub use timings::{NativeBuildStage, NativeBuildTimings};
use verification::{Lane, VerificationService};
pub use verification::{RootMembership, VerificationStats};
pub use zeroize::Zeroizing;

pub use orchard::{
    Address, Note,
    keys::{FullViewingKey, IncomingViewingKey, Scope, SpendingKey},
    tree::{Anchor, MerklePath},
};

pub const ACTIONS: usize = 2;
pub const HEADER_BYTES: usize = 115;
pub const ACTION_BYTES: usize = 820;
pub const PROOF_BYTES: usize = Proof::expected_proof_size(ACTIONS);
pub const BODY_BYTES: usize = 1682 + 4 + PROOF_BYTES;
pub const AUTH_BYTES: usize = 192;
pub const PAYMENT_BYTES: usize = HEADER_BYTES + BODY_BYTES + AUTH_BYTES;
pub const GENESIS_BYTES: usize = BODY_BYTES + AUTH_BYTES;
pub const TREE_DEPTH: u8 = 32;
pub const TREE_CAPACITY: u64 = 1_u64 << TREE_DEPTH;
/// The single active native profile; callers cannot select a different verifier.
pub const VERSION: BundleVersion = BundleVersion::ironwood_v3();
pub const PAYMENT_FLAGS: Flags = Flags::ENABLED;
pub const GENESIS_FLAGS: Flags = Flags::SPENDS_DISABLED;
pub const PROFILE_NAME: &str = "CEC-IRONWOOD-V3";
pub const PROFILE_SCHEMA_VERSION: &str = "cec-crypto-profile-v1";
pub const LOCK_SCHEMA_VERSION: &str = "cec-crypto-lock-v1";
pub const BUNDLE_SELECTOR: &str = "BundleVersion::ironwood_v3";
pub const VK_FINGERPRINT_METHOD: &str = "sha256-cec-ironwood-vk-canonical-v1";

struct BundlePolicy {
    anchor: Anchor,
    flags: Flags,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("malformed or noncanonical native payment: {0}")]
    Malformed(&'static str),
    #[error("wrong network, configuration, profile, epoch, or payment kind")]
    WrongContext,
    #[error("NAM verification rejected: {0:?}")]
    Nam(cec_nam::Reject),
    #[error("invalid fixed fee or value balance")]
    InvalidFee,
    #[error("native proof verification failed")]
    InvalidProof,
    #[error("native authorization verification failed")]
    InvalidAuthorization,
    #[error("duplicate action nullifier")]
    DuplicateNullifier,
    #[error("anchor is not a committed root")]
    UnknownAnchor,
    #[error("required cryptographic profile artifact is absent")]
    MissingProfile,
    #[error("cryptographic profile, key fingerprint, or dependency lock mismatch")]
    ProfileMismatch,
    #[error("local native verification capacity is busy")]
    VerificationBusy,
    #[error("local native verification execution failed")]
    VerificationExecution,
    #[error("native builder rejected private input or output")]
    Build,
    #[error("commitment tree capacity exhausted")]
    TreeFull,
    #[error("commitment witness position is not committed")]
    Witness,
}
pub type Result<T> = std::result::Result<T, CryptoError>;

/// Authorization domain in the existing fixed-size CEC payment header.
/// Native verification authenticates this byte; admission must additionally
/// enforce the network's opt-in recovery policy and the requested operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PaymentKind {
    Ordinary = 1,
    Recovery = 2,
}
impl TryFrom<u8> for PaymentKind {
    type Error = CryptoError;
    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Ordinary),
            2 => Ok(Self::Recovery),
            _ => Err(CryptoError::WrongContext),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentContext {
    pub network_id: [u8; 32],
    pub config_hash: [u8; 32],
    pub profile_id: [u8; 32],
    pub fee: u64,
}
impl PaymentContext {
    pub fn header_bytes(&self) -> Result<[u8; HEADER_BYTES]> {
        self.header_bytes_for(PaymentKind::Ordinary)
    }
    pub fn header_bytes_for(&self, kind: PaymentKind) -> Result<[u8; HEADER_BYTES]> {
        i64::try_from(self.fee).map_err(|_| CryptoError::InvalidFee)?;
        let mut b = [0; HEADER_BYTES];
        b[2..34].copy_from_slice(&self.network_id);
        b[34..66].copy_from_slice(&self.config_hash);
        b[66..98].copy_from_slice(&self.profile_id);
        b[106..114].copy_from_slice(&self.fee.to_le_bytes());
        b[114] = kind as u8;
        Ok(b)
    }
}

/// The CEC domain encoding; tags in this adapter are compile-time constants.
fn hash(tag: &str, fields: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"CEC\0");
    h.update((tag.len() as u16).to_le_bytes());
    h.update(tag.as_bytes());
    h.update((fields.len() as u16).to_le_bytes());
    for field in fields {
        h.update((field.len() as u64).to_le_bytes());
        h.update(field);
    }
    h.finalize().into()
}
pub fn wallet_digest(unsigned_payment: &[u8]) -> [u8; 32] {
    hash("WALLET-AUTH", &[unsigned_payment])
}
pub fn transaction_id(payment: &[u8]) -> [u8; 32] {
    hash("TX-ID", &[payment])
}

/// Explicit startup artifacts. A node supplies its configured files so absence is an
/// error; embedded() is available for the reference KAT and build validation.
#[derive(Clone, Copy)]
pub struct ProfileArtifacts<'a> {
    pub profile: Option<&'a [u8]>,
    pub lock: Option<&'a [u8]>,
    pub verification_key: Option<&'a [u8]>,
    pub cargo_lock: Option<&'a [u8]>,
}
impl ProfileArtifacts<'static> {
    pub fn embedded() -> Self {
        Self {
            profile: Some(include_bytes!("../../../artifacts/crypto-profile.json")),
            lock: Some(include_bytes!("../../../artifacts/crypto-lock.json")),
            verification_key: Some(include_bytes!("../../../artifacts/verification-key.bin")),
            cargo_lock: Some(include_bytes!("../../../Cargo.lock")),
        }
    }
}
pub fn reference_profile_id() -> [u8; 32] {
    hash(
        "PROFILE",
        &[include_bytes!("../../../artifacts/crypto-profile.json")],
    )
}

// Explicit semantic checks also fail closed while the embedded artifacts still
// describe the historical profile. Exact-byte identity alone is insufficient
// during a source/profile migration. These fields are shared by profile and lock.
fn profile_selection_matches(value: &serde_json::Value) -> bool {
    let (Some(payment_flags), Some(genesis_flags)) = (
        PAYMENT_FLAGS.to_byte(VERSION),
        GENESIS_FLAGS.to_byte(VERSION),
    ) else {
        return false;
    };
    value["profile_name"] == PROFILE_NAME
        && value["bundle_selector"] == BUNDLE_SELECTOR
        && value["protocol_version"] == format!("{:?}", VERSION.protocol_version())
        && value["value_pool"] == format!("{:?}", VERSION.value_pool())
        && value["note_version"] == format!("{:?}", VERSION.note_version())
        && value["circuit_version"] == format!("{:?}", VERSION.circuit_version())
        && value["payment_flags"].as_u64() == Some(u64::from(payment_flags))
        && value["genesis_flags"].as_u64() == Some(u64::from(genesis_flags))
        && value["proof_length_bytes"].as_u64() == Some(PROOF_BYTES as u64)
        && value["verification_key_fingerprint"]["method"] == VK_FINGERPRINT_METHOD
}

/// Verify the exact reviewed reference descriptor, schema-conformant lock, canonical
/// exported key, workspace lock and known-answer vector hashes before enabling a signer.
/// This validates artifact identity; checked_with_profile also runs native verification.
pub fn verify_profile_artifacts(
    artifacts: ProfileArtifacts<'_>,
    expected_profile_id: &[u8; 32],
) -> Result<[u8; 32]> {
    let profile = artifacts.profile.ok_or(CryptoError::MissingProfile)?;
    let lock = artifacts.lock.ok_or(CryptoError::MissingProfile)?;
    let key = artifacts
        .verification_key
        .ok_or(CryptoError::MissingProfile)?;
    let cargo = artifacts.cargo_lock.ok_or(CryptoError::MissingProfile)?;
    if [profile, lock, key, cargo].iter().any(|b| b.is_empty()) {
        return Err(CryptoError::MissingProfile);
    }
    let id = hash("PROFILE", &[profile]);
    // Exact pinned bytes also reject duplicate keys, unknown fields and noncanonical
    // descriptor encodings, without accepting an unchecked alternate local profile.
    if &id != expected_profile_id
        || profile != include_bytes!("../../../artifacts/crypto-profile.json")
        || lock != include_bytes!("../../../artifacts/crypto-lock.json")
    {
        return Err(CryptoError::ProfileMismatch);
    }
    let descriptor: serde_json::Value =
        serde_json::from_slice(profile).map_err(|_| CryptoError::ProfileMismatch)?;
    let metadata: serde_json::Value =
        serde_json::from_slice(lock).map_err(|_| CryptoError::ProfileMismatch)?;
    let equal_sha = |bytes: &[u8], value: &serde_json::Value| {
        value.as_str() == Some(hex::encode(Sha256::digest(bytes)).as_str())
    };
    if descriptor["schema_version"] != PROFILE_SCHEMA_VERSION
        || metadata["schema_version"] != LOCK_SCHEMA_VERSION
        || !profile_selection_matches(&descriptor)
        || !profile_selection_matches(&metadata)
        || descriptor["wire_revision"].as_u64() != Some(0)
        || descriptor["actions_per_payment"].as_u64() != Some(ACTIONS as u64)
        || descriptor["tree_depth"].as_u64() != Some(u64::from(TREE_DEPTH))
        || metadata["status"] != "VERIFIED_LOCAL"
        || descriptor["verification_key_fingerprint"] != metadata["verification_key_fingerprint"]
        || !equal_sha(key, &metadata["verification_key_fingerprint"]["value_hex"])
        || !equal_sha(cargo, &metadata["cargo_lock_sha256"])
        || !equal_sha(
            include_bytes!("../../../artifacts/native-vectors/payment.bin"),
            &metadata["positive_vector_sha256"],
        )
        || !equal_sha(
            include_bytes!("../../../artifacts/native-vectors/duplicate-nullifier.bin"),
            &metadata["negative_vector_sha256"],
        )
    {
        return Err(CryptoError::ProfileMismatch);
    }
    Ok(id)
}

// Orchard 0.16 accepts rand_core 0.10 RNGs. This stateless adapter retains
// operating-system entropy and the existing fail-closed panic on entropy failure.
fn native_rng() -> UnwrapErr<rand_10::rngs::SysRng> {
    UnwrapErr(rand_10::rngs::SysRng)
}

/// Secret key generation always uses OS entropy. Test fixtures may use native seed APIs explicitly.
pub fn generate_spending_key() -> SpendingKey {
    generate_spending_key_with(&mut OsRng)
}
fn generate_spending_key_with(rng: &mut impl rand_core::RngCore) -> SpendingKey {
    loop {
        let mut seed = Zeroizing::new([0; 32]);
        rng.fill_bytes(seed.as_mut());
        if let Some(key) = SpendingKey::from_bytes(*seed).into() {
            return key;
        }
    }
}
pub struct SpendInput {
    pub spending_key: SpendingKey,
    pub note: Note,
    pub path: MerklePath,
}
pub struct PaymentOutput {
    pub address: Address,
    pub value: u64,
    pub memo: [u8; 512],
}
impl PaymentOutput {
    pub fn new(address: Address, value: u64) -> Self {
        Self {
            address,
            value,
            memo: [0; 512],
        }
    }
}

/// Only construction through complete verification can produce this public effect record.
#[derive(Clone)]
pub struct VerifiedPayment {
    tx_id: [u8; 32],
    nullifiers: [[u8; 32]; ACTIONS],
    commitments: [[u8; 32]; ACTIONS],
    anchor: [u8; 32],
    fee: u64,
    kind: PaymentKind,
    bytes: Arc<[u8]>,
    bundle: Arc<Bundle<Authorized, i64>>,
}

/// A fully verified monetary effect. Only NAM is accepted by the current ledger;
/// predecessor variants remain for current S06–S09 wallet/delivery callers.
/// This carries no finality claim or decryption facade.
#[derive(Clone)]
pub enum CheckedPayment {
    Legacy(VerifiedPayment),
    Nam(CheckedNamOperation),
    #[cfg(feature = "pndr-ledger-candidate")]
    PndrPublic(CheckedPublicPayment),
}

/// Opaque public-only effect; only the native PNDR verifier can construct it.
#[cfg(feature = "pndr-ledger-candidate")]
#[derive(Clone)]
pub struct CheckedPublicPayment {
    tx_id: [u8; 32],
    nullifiers: [[u8; 32]; ACTIONS],
    commitments: [[u8; 32]; ACTIONS],
    anchor: [u8; 32],
    fee: u64,
    bytes: Arc<[u8]>,
}

impl From<VerifiedPayment> for CheckedPayment {
    fn from(payment: VerifiedPayment) -> Self {
        Self::Legacy(payment)
    }
}

/// Checked current NAM operation. Control operations have real authority and no
/// monetary proof; monetary operations retain their inseparable proof evidence.
/// Current registry/root/spend eligibility is rechecked at application.
#[derive(Clone)]
pub struct CheckedNamOperation {
    verified: Option<cec_nam::proof::VerifiedOperation>,
    candidate: cec_nam::operation::Candidate,
    bytes: Arc<[u8]>,
    tx_id: [u8; 32],
    nullifiers: Vec<[u8; 32]>,
    commitments: Vec<[u8; 32]>,
    anchor: [u8; 32],
}

impl CheckedPayment {
    pub fn legacy(&self) -> Option<&VerifiedPayment> {
        match self {
            Self::Legacy(payment) => Some(payment),
            Self::Nam(_) => None,
            #[cfg(feature = "pndr-ledger-candidate")]
            Self::PndrPublic(_) => None,
        }
    }
    pub fn nam(&self) -> Option<&cec_nam::proof::VerifiedOperation> {
        match self {
            Self::Nam(payment) => payment.verified.as_ref(),
            _ => None,
        }
    }
    /// The exact checked current body for both monetary and control operations.
    /// This does not replace fresh authority/counter checks against staged state.
    pub fn nam_candidate(&self) -> Option<&cec_nam::operation::Candidate> {
        match self {
            Self::Nam(payment) => Some(&payment.candidate),
            _ => None,
        }
    }
    pub fn tx_id(&self) -> &[u8; 32] {
        match self {
            Self::Legacy(payment) => payment.tx_id(),
            Self::Nam(payment) => &payment.tx_id,
            #[cfg(feature = "pndr-ledger-candidate")]
            Self::PndrPublic(payment) => &payment.tx_id,
        }
    }
    pub fn nullifiers(&self) -> &[[u8; 32]] {
        match self {
            Self::Legacy(payment) => payment.nullifiers(),
            Self::Nam(payment) => &payment.nullifiers,
            #[cfg(feature = "pndr-ledger-candidate")]
            Self::PndrPublic(payment) => &payment.nullifiers,
        }
    }
    pub fn commitments(&self) -> &[[u8; 32]] {
        match self {
            Self::Legacy(payment) => payment.commitments(),
            Self::Nam(payment) => &payment.commitments,
            #[cfg(feature = "pndr-ledger-candidate")]
            Self::PndrPublic(payment) => &payment.commitments,
        }
    }
    pub fn anchor(&self) -> &[u8; 32] {
        match self {
            Self::Legacy(payment) => payment.anchor(),
            Self::Nam(payment) => &payment.anchor,
            #[cfg(feature = "pndr-ledger-candidate")]
            Self::PndrPublic(payment) => &payment.anchor,
        }
    }
    pub fn fee(&self) -> u64 {
        match self {
            Self::Legacy(payment) => payment.fee(),
            Self::Nam(payment) => payment.candidate.body.fee,
            #[cfg(feature = "pndr-ledger-candidate")]
            Self::PndrPublic(payment) => payment.fee,
        }
    }
    pub fn kind(&self) -> PaymentKind {
        match self {
            Self::Legacy(payment) => payment.kind(),
            Self::Nam(_) => PaymentKind::Ordinary,
            #[cfg(feature = "pndr-ledger-candidate")]
            Self::PndrPublic(_) => PaymentKind::Ordinary,
        }
    }
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Legacy(payment) => payment.bytes(),
            Self::Nam(payment) => &payment.bytes,
            #[cfg(feature = "pndr-ledger-candidate")]
            Self::PndrPublic(payment) => &payment.bytes,
        }
    }
}

/// Trusted evaluation selection; never inferred from incoming payment bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentProfile {
    Legacy,
    #[cfg(feature = "pndr-ledger-candidate")]
    PndrPublic,
}
impl VerifiedPayment {
    pub fn tx_id(&self) -> &[u8; 32] {
        &self.tx_id
    }
    pub fn nullifiers(&self) -> &[[u8; 32]; ACTIONS] {
        &self.nullifiers
    }
    pub fn commitments(&self) -> &[[u8; 32]; ACTIONS] {
        &self.commitments
    }
    pub fn anchor(&self) -> &[u8; 32] {
        &self.anchor
    }
    pub fn fee(&self) -> u64 {
        self.fee
    }
    pub fn kind(&self) -> PaymentKind {
        self.kind
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn trial_decrypt(&self, key: &IncomingViewingKey) -> Vec<ReceivedNote> {
        decrypt(&self.bundle, key)
    }
    /// One native action attempt for opt-in observers. Returns no note for an
    /// out-of-bounds index and uses the same mapping as `trial_decrypt`.
    pub fn trial_decrypt_action(
        &self,
        action_index: usize,
        key: &IncomingViewingKey,
    ) -> Option<ReceivedNote> {
        decrypt_action(&self.bundle, action_index, key)
    }
}
#[derive(Clone)]
pub struct VerifiedGenesis {
    entry_id: [u8; 32],
    nullifiers: [[u8; 32]; ACTIONS],
    commitments: [[u8; 32]; ACTIONS],
    issued: u64,
    bytes: Vec<u8>,
    bundle: Bundle<Authorized, i64>,
}
impl VerifiedGenesis {
    pub fn entry_id(&self) -> &[u8; 32] {
        &self.entry_id
    }
    pub fn nullifiers(&self) -> &[[u8; 32]; ACTIONS] {
        &self.nullifiers
    }
    pub fn commitments(&self) -> &[[u8; 32]; ACTIONS] {
        &self.commitments
    }
    pub fn issued(&self) -> u64 {
        self.issued
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn trial_decrypt(&self, key: &IncomingViewingKey) -> Vec<ReceivedNote> {
        decrypt(&self.bundle, key)
    }
    /// One native action attempt for opt-in observers. Returns no note for an
    /// out-of-bounds index and uses the same mapping as `trial_decrypt`.
    pub fn trial_decrypt_action(
        &self,
        action_index: usize,
        key: &IncomingViewingKey,
    ) -> Option<ReceivedNote> {
        decrypt_action(&self.bundle, action_index, key)
    }
}
/// Decrypted notes remain wallet-private and have no serialization or logging trait.
pub struct ReceivedNote {
    pub action_index: usize,
    pub note: Note,
    pub address: Address,
    pub memo: [u8; 512],
}
fn decrypt_action(
    bundle: &Bundle<Authorized, i64>,
    i: usize,
    key: &IncomingViewingKey,
) -> Option<ReceivedNote> {
    if i >= ACTIONS {
        return None;
    }
    bundle
        .decrypt_output_with_key(i, key)
        .map(|(note, address, memo)| ReceivedNote {
            action_index: i,
            note,
            address,
            memo,
        })
}
fn decrypt(bundle: &Bundle<Authorized, i64>, key: &IncomingViewingKey) -> Vec<ReceivedNote> {
    (0..ACTIONS)
        .filter_map(|i| decrypt_action(bundle, i, key))
        .collect()
}

/// Fixed keys built by the exact unmodified upstream corrected-circuit implementation.
/// Verification constructs only its key; the first proof initializes this instance's prover.
pub struct NativeCrypto {
    proving_key: OnceLock<ProvingKey>,
    verifying_key: VerifyingKey,
    verification: VerificationService,
    #[cfg(feature = "pndr-ledger-candidate")]
    checked_base: bool,
    #[cfg(feature = "pndr-ledger-candidate")]
    checked_public_descriptor: std::sync::OnceLock<Result<()>>,
}
impl Default for NativeCrypto {
    fn default() -> Self {
        Self::new()
    }
}
impl NativeCrypto {
    pub fn new() -> Self {
        let verifying_key = VerifyingKey::build(VERSION.circuit_version());
        Self {
            proving_key: OnceLock::new(),
            verifying_key,
            verification: VerificationService::default(),
            #[cfg(feature = "pndr-ledger-candidate")]
            checked_base: false,
            #[cfg(feature = "pndr-ledger-candidate")]
            checked_public_descriptor: std::sync::OnceLock::new(),
        }
    }
    fn proving_key(&self) -> &ProvingKey {
        self.proving_key
            .get_or_init(|| ProvingKey::build(VERSION.circuit_version()))
    }
    /// Startup check against embedded public fixtures produced by the unmodified native
    /// runtime. The node must separately check its profile and lock before voting.
    pub fn verify_known_answers(&self) -> Result<()> {
        let meta: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../artifacts/native-vectors/roundtrip.json"
        ))
        .map_err(|_| CryptoError::Malformed("native known-answer metadata"))?;
        let context = PaymentContext {
            network_id: [1; 32],
            config_hash: [2; 32],
            profile_id: [3; 32],
            fee: 1,
        };
        let g = self.verify_genesis(
            include_bytes!("../../../artifacts/native-vectors/genesis.bin"),
            &[4; 32],
            0,
            100,
        )?;
        let mut tree = CommitmentTree::from_commitments(g.commitments())?;
        if self
            .verify_payment(
                include_bytes!("../../../artifacts/native-vectors/duplicate-nullifier.bin"),
                &context,
                &[tree.root().to_bytes()],
            )
            .err()
            != Some(CryptoError::DuplicateNullifier)
        {
            return Err(CryptoError::Malformed("duplicate-nullifier known answer"));
        }
        for (file, root_field, id_field) in [
            (
                include_bytes!("../../../artifacts/native-vectors/payment.bin").as_slice(),
                "genesis_root",
                Some("payment_tx_id"),
            ),
            (
                include_bytes!("../../../artifacts/native-vectors/respend.bin").as_slice(),
                "payment_root",
                Some("respend_tx_id"),
            ),
            (
                include_bytes!("../../../artifacts/native-vectors/merge.bin").as_slice(),
                "respend_root",
                None,
            ),
        ] {
            if meta[root_field].as_str() != Some(hex::encode(tree.root().to_bytes()).as_str()) {
                return Err(CryptoError::Malformed("native known-answer root"));
            }
            let p = self.verify_payment(file, &context, &[tree.root().to_bytes()])?;
            if id_field
                .is_some_and(|field| meta[field].as_str() != Some(hex::encode(p.tx_id()).as_str()))
            {
                return Err(CryptoError::Malformed("native known-answer identity"));
            }
            tree.append(p.commitments())?;
        }
        if meta["merge_root"].as_str() != Some(hex::encode(tree.root().to_bytes()).as_str()) {
            return Err(CryptoError::Malformed("native known-answer final root"));
        }
        Ok(())
    }
    pub fn checked_new() -> Result<Self> {
        Self::checked_with_profile(ProfileArtifacts::embedded(), &reference_profile_id())
    }
    /// Node startup entry point: check the supplied run artifacts and expected network
    /// profile before verifier construction and the genuine native known-answer test.
    pub fn checked_with_profile(
        artifacts: ProfileArtifacts<'_>,
        expected_profile_id: &[u8; 32],
    ) -> Result<Self> {
        verify_profile_artifacts(artifacts, expected_profile_id)?;
        let c = Self::new();
        c.verify_known_answers()?;
        #[cfg(feature = "pndr-ledger-candidate")]
        let c = Self {
            checked_base: true,
            ..c
        };
        Ok(c)
    }
    /// Configure the shared bounded CPU service before sharing this checked instance.
    /// Existing immutable evidence is discarded; startup verification remains mandatory.
    pub fn configure_verification(&mut self, workers: usize, queued: usize) -> Result<()> {
        if workers == 0 || workers > 256 || queued > 65_536 {
            return Err(CryptoError::VerificationExecution);
        }
        self.verification = VerificationService::new(workers, queued);
        Ok(())
    }
    pub fn verification_workers(&self) -> usize {
        self.verification.workers()
    }
    pub fn verification_stats(&self) -> VerificationStats {
        self.verification.stats()
    }

    #[cfg(feature = "pndr-ledger-candidate")]
    fn check_public_profile(&self) -> Result<()> {
        if !self.checked_base {
            return Err(CryptoError::ProfileMismatch);
        }
        self.checked_public_descriptor
            .get_or_init(pndr_public::checked_descriptor)
            .clone()
    }

    /// Evaluation-factory preflight, before genesis or persistent-state work.
    /// Legacy startup behavior is retained; candidate composition requires the
    /// successful checked native startup and exact embedded S14 descriptor.
    pub fn check_payment_profile(&self, profile: PaymentProfile) -> Result<()> {
        match profile {
            PaymentProfile::Legacy => Ok(()),
            #[cfg(feature = "pndr-ledger-candidate")]
            PaymentProfile::PndrPublic => self.check_public_profile(),
        }
    }

    /// Current operation entry. The registry is authenticated live state, never
    /// selected by the request. The common reducer rechecks it at each enforcing
    /// boundary; immutable proof-cache hits do not cache issuer/nonce/cap checks.
    pub fn verify_nam_operation<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &cec_nam::operation::Context,
        artifacts: Arc<cec_nam::proof::Artifacts>,
        accepted_roots: &R,
        registry: &cec_nam::registry::Registry,
    ) -> Result<CheckedPayment> {
        self.verify_nam_operation_lane(
            bytes,
            context,
            artifacts,
            accepted_roots,
            registry,
            Lane::Consensus,
            false,
        )
    }
    pub fn verify_nam_operation_admission<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &cec_nam::operation::Context,
        artifacts: Arc<cec_nam::proof::Artifacts>,
        accepted_roots: &R,
        registry: &cec_nam::registry::Registry,
    ) -> Result<CheckedPayment> {
        self.verify_nam_operation_lane(
            bytes,
            context,
            artifacts,
            accepted_roots,
            registry,
            Lane::Admission,
            false,
        )
    }
    /// Immutable contribution funding verification only. The common evaluator
    /// must separately authenticate the conditional certificate and atomic group.
    pub fn verify_nam_conditional_operation<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &cec_nam::operation::Context,
        artifacts: Arc<cec_nam::proof::Artifacts>,
        accepted_roots: &R,
        registry: &cec_nam::registry::Registry,
    ) -> Result<CheckedPayment> {
        self.verify_nam_operation_lane(
            bytes,
            context,
            artifacts,
            accepted_roots,
            registry,
            Lane::Consensus,
            true,
        )
    }
    pub fn verify_nam_conditional_operation_admission<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &cec_nam::operation::Context,
        artifacts: Arc<cec_nam::proof::Artifacts>,
        accepted_roots: &R,
        registry: &cec_nam::registry::Registry,
    ) -> Result<CheckedPayment> {
        self.verify_nam_operation_lane(
            bytes,
            context,
            artifacts,
            accepted_roots,
            registry,
            Lane::Admission,
            true,
        )
    }
    fn verify_nam_operation_lane<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &cec_nam::operation::Context,
        artifacts: Arc<cec_nam::proof::Artifacts>,
        accepted_roots: &R,
        registry: &cec_nam::registry::Registry,
        lane: Lane,
        conditional: bool,
    ) -> Result<CheckedPayment> {
        use cec_nam::operation::Kind;
        self.verification.request();
        let candidate = cec_nam::operation::Candidate::decode(bytes).map_err(CryptoError::Nam)?;
        if candidate.body.context != *context
            || registry.context() != context
            || artifacts.identity() != context.proof
        {
            return Err(CryptoError::WrongContext);
        }
        if matches!(candidate.body.kind, Kind::FeeContribution { .. }) != conditional {
            return Err(CryptoError::WrongContext);
        }
        if !matches!(
            candidate.body.kind,
            Kind::Transfer
                | Kind::FeeContribution { .. }
                | Kind::Register { .. }
                | Kind::Mint { .. }
                | Kind::Burn { .. }
                | Kind::Rotate { .. }
                | Kind::DposClaim { .. }
        ) {
            return Err(CryptoError::WrongContext);
        }
        self.verification.state_recheck();
        registry.check(&candidate).map_err(CryptoError::Nam)?;
        let anchor = candidate.body.root.bytes();
        let proof = if candidate.body.needs_proof() {
            if !accepted_roots.contains_root(&anchor) {
                return Err(CryptoError::UnknownAnchor);
            }
            let artifact_id = if matches!(candidate.body.kind, Kind::DposClaim { .. }) {
                cec_nam::digest(
                    b"CEC/checked-DPoS-artifact-binding/v1",
                    &[&artifacts.identity(), &cec_nam::dpos::Artifacts::profile()],
                )
            } else {
                artifacts.identity()
            };
            let verifier = cec_nam::proof::Verifier::new(context.clone(), artifacts)
                .map_err(CryptoError::Nam)?;
            Some(
                self.verification
                    .verify_nam(bytes, context, artifact_id, lane, |bytes| {
                        self.verification.cold_reparse();
                        self.verification.proof_check();
                        let started = Instant::now();
                        let result = verifier.verify(&bytes).map_err(CryptoError::Nam);
                        self.verification.proof_elapsed(started.elapsed());
                        result
                    })?,
            )
        } else {
            // The parser and registry enforce exact zero-input/output/fee/root
            // control shape and its real configured/current signature.
            None
        };
        Ok(CheckedPayment::Nam(CheckedNamOperation {
            tx_id: candidate.identity().map_err(CryptoError::Nam)?,
            nullifiers: candidate
                .body
                .nullifiers
                .iter()
                .map(|value| value.bytes())
                .collect(),
            commitments: candidate
                .body
                .outputs
                .iter()
                .map(|value| value.bytes())
                .collect(),
            anchor,
            candidate,
            bytes: Arc::from(bytes),
            verified: proof,
        }))
    }
    /// Bounded, context-checked advisory parsing before committed-root lookup.
    /// This never verifies proof/signatures or authorizes any ledger mutation.
    pub fn selected_anchor_hint(
        &self,
        bytes: &[u8],
        context: &PaymentContext,
        genesis: &[u8; 32],
        profile: PaymentProfile,
    ) -> Result<[u8; 32]> {
        #[cfg(not(feature = "pndr-ledger-candidate"))]
        let _ = genesis;
        match profile {
            PaymentProfile::Legacy => Ok(unverified_anchor_hint(bytes, context)?.root()),
            #[cfg(feature = "pndr-ledger-candidate")]
            PaymentProfile::PndrPublic => {
                self.check_public_profile()?;
                Ok(pndr_public::parse_context(bytes, context, genesis)?
                    .effects
                    .anchor)
            }
        }
    }

    pub fn verify_checked_payment<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &PaymentContext,
        genesis: &[u8; 32],
        accepted_roots: &R,
        profile: PaymentProfile,
    ) -> Result<CheckedPayment> {
        self.verify_checked_payment_lane(
            bytes,
            context,
            genesis,
            accepted_roots,
            profile,
            Lane::Consensus,
        )
    }

    /// Bounded evaluation admission; this grants no network-admission authority.
    pub fn verify_checked_payment_admission<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &PaymentContext,
        genesis: &[u8; 32],
        accepted_roots: &R,
        profile: PaymentProfile,
    ) -> Result<CheckedPayment> {
        self.verify_checked_payment_lane(
            bytes,
            context,
            genesis,
            accepted_roots,
            profile,
            Lane::Admission,
        )
    }

    fn verify_checked_payment_lane<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &PaymentContext,
        genesis: &[u8; 32],
        accepted_roots: &R,
        profile: PaymentProfile,
        lane: Lane,
    ) -> Result<CheckedPayment> {
        #[cfg(not(feature = "pndr-ledger-candidate"))]
        let _ = genesis;
        match profile {
            PaymentProfile::Legacy => self
                .verify_payment_lane(bytes, context, accepted_roots, lane)
                .map(Into::into),
            #[cfg(feature = "pndr-ledger-candidate")]
            PaymentProfile::PndrPublic => {
                self.check_public_profile()?;
                pndr_public::verify_lane(self, context, genesis, bytes, accepted_roots, lane)
                    .map(Into::into)
                    .map_err(Into::into)
            }
        }
    }
    /// Compatibility entry point: complete consensus verification, with a correct
    /// cold path under local cache/queue pressure. Root membership is always current.
    pub fn verify_payment<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &PaymentContext,
        accepted_roots: &R,
    ) -> Result<VerifiedPayment> {
        self.verify_payment_lane(bytes, context, accepted_roots, Lane::Consensus)
    }
    /// Locally bounded admission may return VerificationBusy, never protocol invalidity.
    pub fn verify_payment_admission<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &PaymentContext,
        accepted_roots: &R,
    ) -> Result<VerifiedPayment> {
        self.verify_payment_lane(bytes, context, accepted_roots, Lane::Admission)
    }
    fn verify_payment_lane<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &PaymentContext,
        accepted_roots: &R,
        lane: Lane,
    ) -> Result<VerifiedPayment> {
        self.verify_payment_lane_observed(bytes, context, accepted_roots, lane, |_, _| {})
    }
    /// Local observations only: called around this invocation's genuine cold
    /// verification job. Hits and joined flights produce no callback; no cache,
    /// permit, current-root or error behavior is altered. The caller must not
    /// use an observation as monetary validity or signing authorization.
    pub fn verify_payment_admission_observed<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &PaymentContext,
        accepted_roots: &R,
        observer: impl FnMut(bool, bool),
    ) -> Result<VerifiedPayment> {
        self.verify_payment_lane_observed(bytes, context, accepted_roots, Lane::Admission, observer)
    }
    fn verify_payment_lane_observed<R: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        context: &PaymentContext,
        accepted_roots: &R,
        lane: Lane,
        mut observer: impl FnMut(bool, bool),
    ) -> Result<VerifiedPayment> {
        self.verification.request();
        let bundle = anchor_hint::parse_payment(bytes, context)?;
        let anchor = bundle.anchor().to_bytes();
        // Complete bounded canonical parsing preserves existing error precedence.
        // Do not retain an allocated bundle while waiting for shared work.
        drop(bundle);
        self.verification.state_recheck();
        if !accepted_roots.contains_root(&anchor) {
            return Err(CryptoError::UnknownAnchor);
        }
        self.verification.verify(bytes, context, lane, |bytes| {
            self.verification.cold_reparse();
            let bundle = anchor_hint::parse_payment(&bytes, context)?;
            let digest = wallet_digest(&bytes[..HEADER_BYTES + BODY_BYTES]);
            // start=true is not a validity result; start=false carries whether
            // this call actually finished all strict authorizations and proof.
            observer(true, false);
            let verified = self.verify_bundle(&bundle, &digest);
            observer(false, verified.is_ok());
            verified?;
            let (nullifiers, commitments) = effects(&bundle);
            Ok(VerifiedPayment {
                tx_id: transaction_id(&bytes),
                nullifiers,
                commitments,
                anchor,
                fee: context.fee,
                kind: PaymentKind::try_from(bytes[HEADER_BYTES - 1])?,
                bytes,
                bundle: Arc::new(bundle),
            })
        })
    }
    pub fn verify_genesis(
        &self,
        bytes: &[u8],
        boot_id: &[u8; 32],
        index: u32,
        issued: u64,
    ) -> Result<VerifiedGenesis> {
        let bundle = parse_bundle(bytes, GENESIS_FLAGS)?;
        if bundle.anchor() != &Anchor::empty_tree() {
            return Err(CryptoError::UnknownAnchor);
        }
        if *bundle.value_balance() > 0
            || u64::try_from(-i128::from(*bundle.value_balance())).ok() != Some(issued)
        {
            return Err(CryptoError::InvalidFee);
        }
        let digest = hash(
            "GENESIS-AUTH",
            &[boot_id, &index.to_le_bytes(), &bytes[..BODY_BYTES]],
        );
        let _permit = self.verification.permit(Lane::Consensus)?;
        self.verify_bundle(&bundle, &digest)?;
        let (nullifiers, commitments) = effects(&bundle);
        Ok(VerifiedGenesis {
            entry_id: hash("GENESIS", &[boot_id, &index.to_le_bytes(), bytes]),
            nullifiers,
            commitments,
            issued,
            bytes: bytes.to_vec(),
            bundle,
        })
    }
    fn verify_bundle(&self, bundle: &Bundle<Authorized, i64>, digest: &[u8; 32]) -> Result<()> {
        if bundle.actions()[0].nullifier() == bundle.actions()[1].nullifier() {
            return Err(CryptoError::DuplicateNullifier);
        }
        // Authorization is independent of proof verification; every action (including dummy)
        // and the binding signature must verify under the complete CEC unsigned bytes.
        for action in bundle.actions() {
            self.verification.authorization_check();
            let start = Instant::now();
            let verification = action.rk().verify(digest, action.authorization());
            self.verification.authorization_elapsed(start.elapsed());
            verification.map_err(|_| CryptoError::InvalidAuthorization)?;
        }
        self.verification.authorization_check();
        let start = Instant::now();
        let verification = bundle
            .binding_validating_key()
            .verify(digest, bundle.authorization().binding_signature());
        self.verification.authorization_elapsed(start.elapsed());
        verification.map_err(|_| CryptoError::InvalidAuthorization)?;
        self.verification.proof_check();
        let start = Instant::now();
        let verification = bundle.verify_proof(&self.verifying_key);
        self.verification.proof_elapsed(start.elapsed());
        verification.map_err(|_| CryptoError::InvalidProof)
    }

    pub fn build_payment(
        &self,
        context: &PaymentContext,
        inputs: &[SpendInput],
        outputs: &[PaymentOutput],
        anchor: Anchor,
    ) -> Result<Vec<u8>> {
        self.build_kind(
            context,
            inputs,
            outputs,
            anchor,
            PaymentKind::Ordinary,
            None,
        )
    }
    /// Genuine native payment in the recovery authorization domain. This does
    /// not unlock inputs: a Recover quorum and verified checkpoint are required.
    pub fn build_recovery_payment(
        &self,
        context: &PaymentContext,
        inputs: &[SpendInput],
        outputs: &[PaymentOutput],
        anchor: Anchor,
    ) -> Result<Vec<u8>> {
        self.build_kind(
            context,
            inputs,
            outputs,
            anchor,
            PaymentKind::Recovery,
            None,
        )
    }
    /// Same production path and RNG as build_payment. Only optional monotonic
    /// observations differ; partial stages remain available when building fails.
    pub fn build_payment_with_timings(
        &self,
        context: &PaymentContext,
        inputs: &[SpendInput],
        outputs: &[PaymentOutput],
        anchor: Anchor,
        timings: &mut NativeBuildTimings,
    ) -> Result<Vec<u8>> {
        self.build_kind(
            context,
            inputs,
            outputs,
            anchor,
            PaymentKind::Ordinary,
            Some(timings),
        )
    }
    fn build_kind(
        &self,
        context: &PaymentContext,
        inputs: &[SpendInput],
        outputs: &[PaymentOutput],
        anchor: Anchor,
        kind: PaymentKind,
        timings: Option<&mut NativeBuildTimings>,
    ) -> Result<Vec<u8>> {
        self.build(
            context,
            inputs,
            outputs,
            anchor,
            kind,
            &mut native_rng(),
            timings,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn build(
        &self,
        context: &PaymentContext,
        inputs: &[SpendInput],
        outputs: &[PaymentOutput],
        anchor: Anchor,
        kind: PaymentKind,
        rng: &mut (impl Rng + CryptoRng),
        mut timings: Option<&mut NativeBuildTimings>,
    ) -> Result<Vec<u8>> {
        if let Some(timings) = timings.as_deref_mut() {
            timings.begin();
        }
        let header = context.header_bytes_for(kind)?;
        if inputs.len() > ACTIONS || outputs.len() > ACTIONS {
            return Err(CryptoError::Build);
        }
        // At most two u64 values per side: i128 exactly covers every native sum.
        let input_total: i128 = inputs
            .iter()
            .map(|i| i128::from(i.note.value().inner()))
            .sum();
        let output_total: i128 = outputs.iter().map(|o| i128::from(o.value)).sum();
        if input_total - output_total != i128::from(context.fee) {
            return Err(CryptoError::InvalidFee);
        }
        let body = self.build_bundle(
            inputs,
            outputs,
            BundlePolicy {
                anchor,
                flags: PAYMENT_FLAGS,
            },
            rng,
            |unsigned| {
                let mut u = header.to_vec();
                u.extend_from_slice(unsigned);
                wallet_digest(&u)
            },
            timings.as_deref_mut(),
        )?;
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(&body);
        let parsed = parse_bundle(&body, PAYMENT_FLAGS)?;
        if *parsed.value_balance()
            != i64::try_from(context.fee).map_err(|_| CryptoError::InvalidFee)?
        {
            return Err(CryptoError::InvalidFee);
        }
        timings::mark(&mut timings, NativeBuildStage::Complete);
        Ok(bytes)
    }
    pub fn build_genesis(
        &self,
        boot_id: &[u8; 32],
        index: u32,
        outputs: &[PaymentOutput],
    ) -> Result<Vec<u8>> {
        self.build_bundle(
            &[],
            outputs,
            BundlePolicy {
                anchor: Anchor::empty_tree(),
                flags: GENESIS_FLAGS,
            },
            &mut native_rng(),
            |unsigned| hash("GENESIS-AUTH", &[boot_id, &index.to_le_bytes(), unsigned]),
            None,
        )
    }
    fn build_bundle(
        &self,
        inputs: &[SpendInput],
        outputs: &[PaymentOutput],
        policy: BundlePolicy,
        rng: &mut (impl Rng + CryptoRng),
        digest: impl FnOnce(&[u8]) -> [u8; 32],
        mut timings: Option<&mut NativeBuildTimings>,
    ) -> Result<Vec<u8>> {
        if inputs.len() > ACTIONS || outputs.len() > ACTIONS {
            return Err(CryptoError::Build);
        }
        timings::mark(&mut timings, NativeBuildStage::UnsignedStarted);
        let mut builder = Builder::new(
            BundleType::Transactional {
                bundle_required: true,
                pad_to_minimum: Some(2),
            },
            VERSION,
            policy.flags,
            policy.anchor,
        )
        .map_err(|_| CryptoError::Build)?;
        let mut signing_keys = Vec::with_capacity(inputs.len());
        for input in inputs {
            let fvk = FullViewingKey::from(&input.spending_key);
            builder
                .add_spend(fvk, input.note, input.path.clone())
                .map_err(|_| CryptoError::Build)?;
            signing_keys.push(SpendAuthorizingKey::from(&input.spending_key));
        }
        for output in outputs {
            builder
                .add_output(
                    None,
                    output.address,
                    NoteValue::from_raw(output.value),
                    output.memo,
                )
                .map_err(|_| CryptoError::Build)?;
        }
        let (unsigned, _) = builder
            .build::<i64>(&mut *rng)
            .map_err(|_| CryptoError::Build)?
            .ok_or(CryptoError::Build)?;
        if unsigned.actions().len() != ACTIONS
            || unsigned.circuit_version() != VERSION.circuit_version()
        {
            return Err(CryptoError::Build);
        }
        timings::mark(&mut timings, NativeBuildStage::UnsignedComplete);
        let proving_key = self.proving_key();
        timings::mark(&mut timings, NativeBuildStage::ProofStarted);
        let proven = unsigned
            .create_proof(proving_key, &mut *rng)
            .map_err(|_| CryptoError::Build)?;
        timings::mark(&mut timings, NativeBuildStage::ProofComplete);
        // Upstream does not expose the proof inside InProgress. Clone and authorize once
        // only in memory to obtain the proof bytes. These temporary signatures are dropped;
        // the final signatures below authorize the exact completed proof-bearing CEC body.
        timings::mark(&mut timings, NativeBuildStage::AuthorizationStarted);
        let preview = proven
            .clone()
            .apply_signatures(&mut *rng, [0; 32], &signing_keys)
            .map_err(|_| CryptoError::Build)?;
        let body = encode_unsigned(&preview);
        let bundle = proven
            .apply_signatures(&mut *rng, digest(&body), &signing_keys)
            .map_err(|_| CryptoError::Build)?;
        let mut bytes = body;
        append_signatures(&mut bytes, &bundle);
        timings::mark(&mut timings, NativeBuildStage::AuthorizationComplete);
        Ok(bytes)
    }
}

fn effects(bundle: &Bundle<Authorized, i64>) -> ([[u8; 32]; 2], [[u8; 32]; 2]) {
    (
        std::array::from_fn(|i| bundle.actions()[i].nullifier().to_bytes()),
        std::array::from_fn(|i| bundle.actions()[i].cmx().to_bytes()),
    )
}
fn encode_action<A>(out: &mut Vec<u8>, action: &Action<A>) {
    out.extend_from_slice(&action.cv_net().to_bytes());
    out.extend_from_slice(&action.nullifier().to_bytes());
    out.extend_from_slice(&<[u8; 32]>::from(action.rk()));
    out.extend_from_slice(&action.cmx().to_bytes());
    let c = action.encrypted_note();
    out.extend_from_slice(&c.epk_bytes);
    out.extend_from_slice(&c.enc_ciphertext.0);
    out.extend_from_slice(&c.out_ciphertext);
}
fn encode_effects<A: Authorization>(bundle: &Bundle<A, i64>) -> Vec<u8> {
    let mut out = Vec::with_capacity(BODY_BYTES);
    out.push(bundle.flag_byte());
    out.extend_from_slice(&bundle.value_balance().to_le_bytes());
    out.extend_from_slice(&bundle.anchor().to_bytes());
    out.push(ACTIONS as u8);
    for action in bundle.actions() {
        encode_action(&mut out, action);
    }
    out
}
fn encode_unsigned(bundle: &Bundle<Authorized, i64>) -> Vec<u8> {
    let mut out = encode_effects(bundle);
    let proof = bundle.authorization().proof().as_ref();
    out.extend_from_slice(&(proof.len() as u32).to_le_bytes());
    out.extend_from_slice(proof);
    out
}
fn append_signatures(out: &mut Vec<u8>, bundle: &Bundle<Authorized, i64>) {
    for action in bundle.actions() {
        out.extend_from_slice(&<[u8; 64]>::from(action.authorization()));
    }
    out.extend_from_slice(&<[u8; 64]>::from(
        bundle.authorization().binding_signature(),
    ));
}

struct Reader<'a> {
    input: &'a [u8],
    position: usize,
}
impl<'a> Reader<'a> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let end = self
            .position
            .checked_add(N)
            .ok_or(CryptoError::Malformed("length"))?;
        let a = self
            .input
            .get(self.position..end)
            .ok_or(CryptoError::Malformed("truncated"))?
            .try_into()
            .map_err(|_| CryptoError::Malformed("length"))?;
        self.position = end;
        Ok(a)
    }
}
fn parse_bundle(bytes: &[u8], expected_flags: Flags) -> Result<Bundle<Authorized, i64>> {
    if bytes.len() != GENESIS_BYTES {
        return Err(CryptoError::Malformed("body length"));
    }
    let mut r = Reader {
        input: bytes,
        position: 0,
    };
    let flags = r.array::<1>()?[0];
    if Some(flags) != expected_flags.to_byte(VERSION) {
        return Err(CryptoError::Malformed("flags"));
    }
    let flags = Flags::from_byte(flags, VERSION).ok_or(CryptoError::Malformed("flags"))?;
    let balance = i64::from_le_bytes(r.array()?);
    let anchor = Option::<Anchor>::from(Anchor::from_bytes(r.array()?))
        .ok_or(CryptoError::Malformed("anchor"))?;
    if r.array::<1>()?[0] != ACTIONS as u8 {
        return Err(CryptoError::Malformed("actions"));
    }
    let mut public_actions = Vec::with_capacity(ACTIONS);
    for _ in 0..ACTIONS {
        let cv = Option::<ValueCommitment>::from(ValueCommitment::from_bytes(&r.array()?))
            .ok_or(CryptoError::Malformed("value commitment"))?;
        let nf = Option::<Nullifier>::from(Nullifier::from_bytes(&r.array()?))
            .ok_or(CryptoError::Malformed("nullifier"))?;
        let rk = redpallas::VerificationKey::try_from(r.array::<32>()?)
            .map_err(|_| CryptoError::Malformed("spend key"))?;
        let cmx = Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(
            &r.array()?,
        ))
        .ok_or(CryptoError::Malformed("note commitment"))?;
        let ciphertext = TransmittedNoteCiphertext {
            epk_bytes: r.array()?,
            enc_ciphertext: NoteBytesData(r.array::<580>()?),
            out_ciphertext: r.array()?,
        };
        public_actions.push((cv, nf, rk, cmx, ciphertext));
    }
    if u32::from_le_bytes(r.array()?) as usize != PROOF_BYTES {
        return Err(CryptoError::Malformed("proof length"));
    }
    let proof = Proof::new(r.array::<PROOF_BYTES>()?.to_vec());
    let mut actions = Vec::with_capacity(ACTIONS);
    for (cv, nf, rk, cmx, ciphertext) in public_actions {
        let sig = redpallas::Signature::from(r.array::<64>()?);
        actions.push(
            Action::from_parts(nf, rk, cmx, ciphertext, cv, sig)
                .map_err(|_| CryptoError::Malformed("action point"))?,
        );
    }
    let authorization = Authorized::from_parts(proof, redpallas::Signature::from(r.array::<64>()?));
    let bundle = Bundle::try_from_parts(
        NonEmpty::from_vec(actions).ok_or(CryptoError::Malformed("empty actions"))?,
        flags,
        balance,
        anchor,
        authorization,
        VERSION,
    )
    .map_err(|_| CryptoError::Malformed("native bundle"))?;
    let mut canonical = encode_unsigned(&bundle);
    append_signatures(&mut canonical, &bundle);
    if canonical != bytes {
        return Err(CryptoError::Malformed("noncanonical"));
    }
    Ok(bundle)
}

mod tree;
pub use tree::{CommitmentTree, TreeWorkSnapshot};

#[cfg(test)]
mod tests;
