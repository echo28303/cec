//! Fixed Ironwood V3 adapter for CEC. No alternate verifier or mock mode.
//! Wallet secrets are native objects and deliberately excluded from Debug and Serde.
mod anchor_hint;
mod timings;
pub use anchor_hint::{UnverifiedAnchorHint, unverified_anchor_hint};
use incrementalmerkletree::{Hashable, Level};
use nonempty::NonEmpty;
use orchard::{
    Action, Bundle, Proof,
    builder::{Builder, BundleType},
    bundle::{Authorization, Authorized, BundleVersion, Flags},
    circuit::{ProvingKey, VerifyingKey},
    keys::SpendAuthorizingKey,
    note::{ExtractedNoteCommitment, Nullifier, TransmittedNoteCiphertext},
    primitives::redpallas,
    tree::MerkleHashOrchard,
    value::{NoteValue, ValueCommitment},
};
use rand_core::{CryptoRng, OsRng, RngCore};
use sha2::{Digest, Sha256};
use thiserror::Error;
pub use timings::{NativeBuildStage, NativeBuildTimings};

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

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("malformed or noncanonical native payment: {0}")]
    Malformed(&'static str),
    #[error("wrong network, configuration, profile, epoch, or payment kind")]
    WrongContext,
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
    #[error("native builder rejected private input or output")]
    Build,
    #[error("commitment tree capacity exhausted")]
    TreeFull,
    #[error("commitment witness position is not committed")]
    Witness,
}
pub type Result<T> = std::result::Result<T, CryptoError>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentContext {
    pub network_id: [u8; 32],
    pub config_hash: [u8; 32],
    pub profile_id: [u8; 32],
    pub fee: u64,
}
impl PaymentContext {
    pub fn header_bytes(&self) -> Result<[u8; HEADER_BYTES]> {
        i64::try_from(self.fee).map_err(|_| CryptoError::InvalidFee)?;
        let mut b = [0; HEADER_BYTES];
        b[2..34].copy_from_slice(&self.network_id);
        b[34..66].copy_from_slice(&self.config_hash);
        b[66..98].copy_from_slice(&self.profile_id);
        b[106..114].copy_from_slice(&self.fee.to_le_bytes());
        b[114] = 1;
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

/// Secret key generation always uses OS entropy. Test fixtures may use native seed APIs explicitly.
pub fn generate_spending_key() -> SpendingKey {
    loop {
        let mut b = [0; 32];
        OsRng.fill_bytes(&mut b);
        if let Some(k) = SpendingKey::from_bytes(b).into() {
            return k;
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
    bytes: Vec<u8>,
    bundle: Bundle<Authorized, i64>,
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
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn trial_decrypt(&self, key: &IncomingViewingKey) -> Vec<ReceivedNote> {
        decrypt(&self.bundle, key)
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
}
/// Decrypted notes remain wallet-private and have no serialization or logging trait.
pub struct ReceivedNote {
    pub action_index: usize,
    pub note: Note,
    pub address: Address,
    pub memo: [u8; 512],
}
fn decrypt(bundle: &Bundle<Authorized, i64>, key: &IncomingViewingKey) -> Vec<ReceivedNote> {
    (0..ACTIONS)
        .filter_map(|i| {
            bundle
                .decrypt_output_with_key(i, key)
                .map(|(note, address, memo)| ReceivedNote {
                    action_index: i,
                    note,
                    address,
                    memo,
                })
        })
        .collect()
}

/// Fixed keys built by the exact unmodified upstream corrected-circuit implementation.
pub struct NativeCrypto {
    proving_key: ProvingKey,
    verifying_key: VerifyingKey,
}
impl Default for NativeCrypto {
    fn default() -> Self {
        Self::new()
    }
}
impl NativeCrypto {
    pub fn new() -> Self {
        let circuit = VERSION.circuit_version();
        Self {
            proving_key: ProvingKey::build(circuit),
            verifying_key: VerifyingKey::build(circuit),
        }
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
    /// profile before key construction and the genuine native known-answer test.
    pub fn checked_with_profile(
        artifacts: ProfileArtifacts<'_>,
        expected_profile_id: &[u8; 32],
    ) -> Result<Self> {
        verify_profile_artifacts(artifacts, expected_profile_id)?;
        let c = Self::new();
        c.verify_known_answers()?;
        Ok(c)
    }
    pub fn verify_payment(
        &self,
        bytes: &[u8],
        context: &PaymentContext,
        accepted_roots: &[[u8; 32]],
    ) -> Result<VerifiedPayment> {
        let bundle = anchor_hint::parse_payment(bytes, context)?;
        let anchor = bundle.anchor().to_bytes();
        if !accepted_roots.contains(&anchor) {
            return Err(CryptoError::UnknownAnchor);
        }
        let digest = wallet_digest(&bytes[..HEADER_BYTES + BODY_BYTES]);
        self.verify_bundle(&bundle, &digest)?;
        let (nullifiers, commitments) = effects(&bundle);
        Ok(VerifiedPayment {
            tx_id: transaction_id(bytes),
            nullifiers,
            commitments,
            anchor,
            fee: context.fee,
            bytes: bytes.to_vec(),
            bundle,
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
            action
                .rk()
                .verify(digest, action.authorization())
                .map_err(|_| CryptoError::InvalidAuthorization)?;
        }
        bundle
            .binding_validating_key()
            .verify(digest, bundle.authorization().binding_signature())
            .map_err(|_| CryptoError::InvalidAuthorization)?;
        bundle
            .verify_proof(&self.verifying_key)
            .map_err(|_| CryptoError::InvalidProof)
    }
    pub fn build_payment(
        &self,
        context: &PaymentContext,
        inputs: &[SpendInput],
        outputs: &[PaymentOutput],
        anchor: Anchor,
    ) -> Result<Vec<u8>> {
        self.build(context, inputs, outputs, anchor, &mut OsRng, None)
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
        self.build(context, inputs, outputs, anchor, &mut OsRng, Some(timings))
    }
    fn build(
        &self,
        context: &PaymentContext,
        inputs: &[SpendInput],
        outputs: &[PaymentOutput],
        anchor: Anchor,
        rng: &mut (impl RngCore + CryptoRng),
        mut timings: Option<&mut NativeBuildTimings>,
    ) -> Result<Vec<u8>> {
        if let Some(timings) = timings.as_deref_mut() {
            timings.begin();
        }
        let header = context.header_bytes()?;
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
            &mut OsRng,
            |unsigned| hash("GENESIS-AUTH", &[boot_id, &index.to_le_bytes(), unsigned]),
            None,
        )
    }
    fn build_bundle(
        &self,
        inputs: &[SpendInput],
        outputs: &[PaymentOutput],
        policy: BundlePolicy,
        rng: &mut (impl RngCore + CryptoRng),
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
        timings::mark(&mut timings, NativeBuildStage::ProofStarted);
        let proven = unsigned
            .create_proof(&self.proving_key, &mut *rng)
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
    out.extend_from_slice(&c.enc_ciphertext);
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
            enc_ciphertext: r.array()?,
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

/// Full-history reference tree. Appends are atomic in memory; callers persist the public
/// commitments with their checkpoint. Root and witness derive only from this exact history.
#[derive(Clone, Default)]
pub struct CommitmentTree {
    leaves: Vec<MerkleHashOrchard>,
}
impl CommitmentTree {
    pub fn from_commitments(commitments: &[[u8; 32]]) -> Result<Self> {
        let mut t = Self::default();
        t.append(commitments)?;
        Ok(t)
    }
    pub fn len(&self) -> u64 {
        self.leaves.len() as u64
    }
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }
    pub fn append(&mut self, commitments: &[[u8; 32]]) -> Result<()> {
        if self
            .len()
            .checked_add(commitments.len() as u64)
            .ok_or(CryptoError::TreeFull)?
            > TREE_CAPACITY
        {
            return Err(CryptoError::TreeFull);
        }
        let leaves = commitments
            .iter()
            .map(|c| {
                Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(c))
                    .map(|c| MerkleHashOrchard::from_cmx(&c))
                    .ok_or(CryptoError::Malformed("tree commitment"))
            })
            .collect::<Result<Vec<_>>>()?;
        self.leaves.extend(leaves);
        Ok(())
    }
    pub fn root(&self) -> Anchor {
        self.root_and_path(None).0
    }
    pub fn witness(&self, position: u64) -> Result<MerklePath> {
        if position >= self.len() {
            return Err(CryptoError::Witness);
        }
        let (_, path) = self.root_and_path(Some(position as usize));
        Ok(MerklePath::from_parts(
            u32::try_from(position).map_err(|_| CryptoError::Witness)?,
            path,
        ))
    }
    fn root_and_path(&self, position: Option<usize>) -> (Anchor, [MerkleHashOrchard; 32]) {
        let mut nodes = self.leaves.clone();
        let mut pos = position.unwrap_or(0);
        let mut path = [MerkleHashOrchard::empty_leaf(); 32];
        for depth in 0..TREE_DEPTH {
            let level = Level::from(depth);
            let empty = MerkleHashOrchard::empty_root(level);
            path[depth as usize] = nodes.get(pos ^ 1).copied().unwrap_or(empty);
            nodes = nodes
                .chunks(2)
                .map(|pair| {
                    MerkleHashOrchard::combine(level, &pair[0], pair.get(1).unwrap_or(&empty))
                })
                .collect();
            pos /= 2;
        }
        (
            nodes
                .first()
                .copied()
                .unwrap_or_else(|| MerkleHashOrchard::empty_root(Level::from(TREE_DEPTH)))
                .into(),
            path,
        )
    }
}

#[cfg(test)]
mod tests;
