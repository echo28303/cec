//! Disabled public payment candidate: native Ironwood V3 monetary semantics,
//! ciphertext-free framing and separate authorization domains. No live admission.
//! Only checked base startup plus the exact descriptor can create a verification policy.

use crate::{
    CryptoError, NativeCrypto, ProfileArtifacts, RootMembership, reference_profile_id,
    verification::Lane,
};
use sha2::{Digest, Sha256};

use crate::{
    ACTIONS, AUTH_BYTES, HEADER_BYTES, PAYMENT_FLAGS, PROOF_BYTES, PaymentContext, PaymentKind,
    Reader, VERSION, hash,
};
use orchard::{
    Proof,
    bundle::Flags,
    circuit::{Instance, VerifyingKey},
    note::{ExtractedNoteCommitment, Nullifier},
    primitives::redpallas,
    tree::Anchor,
    value::{NoteValue, ValueCommitTrapdoor, ValueCommitment},
};

pub const E_TAG: &[u8; 15] = b"CEC-PNDR-PUB-E\x01";
pub const T_TAG: &[u8; 15] = b"CEC-PNDR-PUB-T\x01";
pub const E_LEN: usize = 15 + 1 + HEADER_BYTES + 32 + 1 + 1 + 8 + 32 + 128 * ACTIONS;
pub const T_LEN: usize = 15 + E_LEN + 4 + PROOF_BYTES + AUTH_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Length,
    Format,
    Canonical,
    Version,
    Flags,
    ActionCount,
    ProofLength,
    DuplicateNullifier,
    IdentityRk,
    Network,
    ConfigGenesis,
    Profile,
    Context,
    Kind,
    Fee,
    Anchor,
    ActionSignature(usize),
    BindingSignature,
    Proof,
    Busy,
    Execution,
}
type R<T> = std::result::Result<T, Reject>;

#[derive(Clone)]
pub struct Action {
    pub cv: [u8; 32],
    pub nf: [u8; 32],
    pub rk: [u8; 32],
    pub cmx: [u8; 32],
}
#[derive(Clone)]
pub struct Effects {
    pub native_version: u8,
    pub header: [u8; HEADER_BYTES],
    pub genesis: [u8; 32],
    pub flags: u8,
    pub count: u8,
    pub balance: i64,
    pub anchor: [u8; 32],
    pub actions: [Action; ACTIONS],
}
impl Effects {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(E_LEN);
        out.extend_from_slice(E_TAG);
        out.push(self.native_version); // 3 means precisely BundleVersion::ironwood_v3().
        out.extend_from_slice(&self.header);
        out.extend_from_slice(&self.genesis);
        out.push(self.flags);
        out.push(self.count);
        out.extend_from_slice(&self.balance.to_le_bytes());
        out.extend_from_slice(&self.anchor);
        for a in &self.actions {
            for field in [&a.cv, &a.nf, &a.rk, &a.cmx] {
                out.extend_from_slice(field);
            }
        }
        out
    }
    pub fn id(&self) -> [u8; 32] {
        hash("PNDR-PUBLIC-EFFECTS-v1", &[&self.encode()])
    }
}
#[derive(Clone)]
pub struct Candidate {
    pub effects: Effects,
    pub proof: [u8; PROOF_BYTES],
    pub signatures: [[u8; 64]; ACTIONS],
    pub binding: [u8; 64],
}
impl Candidate {
    pub fn digest(&self) -> [u8; 32] {
        authorization_digest(&self.effects, &self.proof)
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(T_LEN);
        out.extend_from_slice(T_TAG);
        out.extend_from_slice(&self.effects.encode());
        out.extend_from_slice(&(self.proof.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.proof);
        for sig in &self.signatures {
            out.extend_from_slice(sig);
        }
        out.extend_from_slice(&self.binding);
        out
    }
}
pub fn authorization_digest(e: &Effects, q: &[u8]) -> [u8; 32] {
    hash("PNDR-PUBLIC-AUTH-v1", &[&e.encode(), q])
}
pub fn transaction_id(t: &[u8]) -> [u8; 32] {
    hash("PNDR-PUBLIC-TXID-v1", &[t])
}
fn read<const N: usize>(r: &mut Reader<'_>) -> R<[u8; N]> {
    r.array().map_err(|_| Reject::Length)
}
pub fn parse(bytes: &[u8]) -> R<Candidate> {
    // Bound all reads and allocation before parsing any attacker-controlled length.
    if bytes.len() != T_LEN {
        return Err(Reject::Length);
    }
    let mut r = Reader {
        input: bytes,
        position: 0,
    };
    if &read::<15>(&mut r)? != T_TAG || &read::<15>(&mut r)? != E_TAG {
        return Err(Reject::Format);
    }
    let native_version = read::<1>(&mut r)?[0];
    if native_version != 3 {
        return Err(Reject::Version);
    }
    let header: [u8; HEADER_BYTES] = read(&mut r)?;
    if header[..2] != [0; 2] || header[98..106] != [0; 8] {
        return Err(Reject::Context);
    }
    if header[114] != PaymentKind::Ordinary as u8 {
        return Err(Reject::Kind);
    }
    let genesis = read(&mut r)?;
    let flags = read::<1>(&mut r)?[0];
    if Some(flags) != PAYMENT_FLAGS.to_byte(VERSION) {
        return Err(Reject::Flags);
    }
    let count = read::<1>(&mut r)?[0];
    if count != ACTIONS as u8 {
        return Err(Reject::ActionCount);
    }
    let balance = i64::from_le_bytes(read(&mut r)?);
    let anchor = read(&mut r)?;
    let mut actions = Vec::with_capacity(ACTIONS);
    for _ in 0..ACTIONS {
        actions.push(Action {
            cv: read(&mut r)?,
            nf: read(&mut r)?,
            rk: read(&mut r)?,
            cmx: read(&mut r)?,
        });
    }
    if u32::from_le_bytes(read(&mut r)?) as usize != PROOF_BYTES {
        return Err(Reject::ProofLength);
    }
    let proof = read::<PROOF_BYTES>(&mut r)?;
    let signatures = [read(&mut r)?, read(&mut r)?];
    let binding = read(&mut r)?;
    let effects = Effects {
        native_version,
        header,
        genesis,
        flags,
        count,
        balance,
        anchor,
        actions: actions.try_into().map_err(|_| Reject::ActionCount)?,
    };
    if effects.actions[0].nf == effects.actions[1].nf {
        return Err(Reject::DuplicateNullifier);
    }
    instances(&effects)?; // checked canonical points/fields, including nonidentity rk
    let c = Candidate {
        effects,
        proof,
        signatures,
        binding,
    };
    if r.position != bytes.len() || c.encode() != bytes {
        return Err(Reject::Canonical);
    }
    Ok(c)
}
fn instances(e: &Effects) -> R<Vec<Instance>> {
    if e.native_version != 3 {
        return Err(Reject::Version);
    }
    if e.count != ACTIONS as u8 {
        return Err(Reject::ActionCount);
    }
    if Some(e.flags) != PAYMENT_FLAGS.to_byte(VERSION) {
        return Err(Reject::Flags);
    }
    let flags = Flags::from_byte(e.flags, VERSION).ok_or(Reject::Flags)?;
    let anchor = Option::<Anchor>::from(Anchor::from_bytes(e.anchor)).ok_or(Reject::Canonical)?;
    e.actions
        .iter()
        .map(|a| {
            let cv = Option::<ValueCommitment>::from(ValueCommitment::from_bytes(&a.cv))
                .ok_or(Reject::Canonical)?;
            let nf =
                Option::<Nullifier>::from(Nullifier::from_bytes(&a.nf)).ok_or(Reject::Canonical)?;
            let rk = redpallas::VerificationKey::try_from(a.rk).map_err(|_| Reject::Canonical)?;
            if rk.is_identity() {
                return Err(Reject::IdentityRk);
            }
            let cmx = Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(
                &a.cmx,
            ))
            .ok_or(Reject::Canonical)?;
            Instance::from_parts(anchor, cv, nf, rk, cmx, flags).ok_or(Reject::IdentityRk)
        })
        .collect()
}
// Native public-input mapping. Private to this module; a proof-only result can
// never be converted to a verified payment. Tests distinguish this layer explicitly.
fn direct_proof(e: &Effects, q: &[u8], vk: &VerifyingKey) -> R<()> {
    if q.len() != PROOF_BYTES {
        return Err(Reject::ProofLength);
    }
    Proof::new(q.to_vec())
        .verify(vk, &instances(e)?)
        .map_err(|_| Reject::Proof)
}
fn binding_key(e: &Effects) -> R<redpallas::VerificationKey<redpallas::Binding>> {
    let commitments = e
        .actions
        .iter()
        .map(|a| {
            Option::<ValueCommitment>::from(ValueCommitment::from_bytes(&a.cv))
                .ok_or(Reject::Canonical)
        })
        .collect::<R<Vec<_>>>()?;
    // Public equivalent of Bundle::binding_validating_key. into_bvk,
    // ValueSum::from_raw and trapdoor::zero are all crate-private upstream.
    let magnitude = NoteValue::from_raw(e.balance.unsigned_abs());
    let value = if e.balance >= 0 {
        magnitude - NoteValue::ZERO
    } else {
        NoteValue::ZERO - magnitude
    };
    let zero = Option::<ValueCommitTrapdoor>::from(ValueCommitTrapdoor::from_bytes([0; 32]))
        .ok_or(Reject::Canonical)?;
    let key_bytes = (commitments.iter().sum::<ValueCommitment>()
        - ValueCommitment::derive(value, zero))
    .to_bytes();
    redpallas::VerificationKey::try_from(key_bytes).map_err(|_| Reject::Canonical)
}

pub const PROFILE_NAME: &str = "CEC-PNDR-PUBLIC-V1";
pub const DESCRIPTOR: &[u8] = include_bytes!("../../../artifacts/pndr-public-v1/profile.json");

/// Candidate identity commits to the exact descriptor, with no vector/source hash cycle.
pub fn descriptor_id() -> [u8; 32] {
    hash("PNDR-PUBLIC-PROFILE-v1", &[DESCRIPTOR])
}

// This is also checked against compiled native constants and the actual embedded VK.
// Exact canonical bytes alone would not catch a stale descriptor during a source edit.
fn expected_descriptor() -> serde_json::Value {
    serde_json::json!({
        "schema": "cec-pndr-public-profile-v1",
        "name": PROFILE_NAME,
        "base_profile_name": crate::PROFILE_NAME,
        "base_profile_id": hex::encode(reference_profile_id()),
        "vk_fingerprint": {
            "method": crate::VK_FINGERPRINT_METHOD,
            "sha256": hex::encode(Sha256::digest(include_bytes!("../../../artifacts/verification-key.bin")))
        },
        "native": {
            "selector": 3,
            "bundle": crate::BUNDLE_SELECTOR,
            "protocol": format!("{:?}", VERSION.protocol_version()),
            "pool": format!("{:?}", VERSION.value_pool()),
            "circuit": format!("{:?}", VERSION.circuit_version()),
            "note": format!("{:?}", VERSION.note_version()),
            "actions": ACTIONS,
            "flags": PAYMENT_FLAGS.to_byte(VERSION),
            "proof_bytes": PROOF_BYTES,
            "proof_system": "halo2-ipa-pasta",
            "authorization": "RedPallas"
        },
        "policy": {
            "kind": 1, "revision": 0, "epoch": 0,
            "balance": "nonnegative-i64-equals-trusted-u64-fee",
            "fee_max": i64::MAX,
            "roots": "trusted-external-membership-rechecked-every-verification",
            "admission": "disabled"
        },
        "encoding": {
            "integers": "little-endian",
            "canonical_native_fields": true,
            "identity_rk": "reject",
            "duplicate_nullifiers": "reject",
            "trailing_bytes": "reject",
            "unknown_fields_versions_kinds": "reject",
            "effects_tag_hex": hex::encode(E_TAG),
            "transaction_tag_hex": hex::encode(T_TAG),
            "effects_bytes": E_LEN,
            "transaction_bytes": T_LEN,
            "header_fields": [
                ["revision",0,2], ["network",2,32], ["config",34,32],
                ["profile",66,32], ["epoch",98,8], ["fee",106,8], ["kind",114,1]
            ],
            "effects_fields": [
                ["tag",0,15], ["native_selector",15,1], ["header",16,115],
                ["genesis",131,32], ["flags",163,1], ["action_count",164,1],
                ["value_balance",165,8], ["anchor",173,32],
                ["action0_cv_net",205,32], ["action0_nullifier",237,32],
                ["action0_rk",269,32], ["action0_cmx",301,32],
                ["action1_cv_net",333,32], ["action1_nullifier",365,32],
                ["action1_rk",397,32], ["action1_cmx",429,32]
            ],
            "transaction_fields": [
                ["tag",0,15], ["effects",15,E_LEN],
                ["proof_length",15+E_LEN,4], ["proof",19+E_LEN,PROOF_BYTES],
                ["action0_signature",19+E_LEN+PROOF_BYTES,64],
                ["action1_signature",83+E_LEN+PROOF_BYTES,64],
                ["binding_signature",147+E_LEN+PROOF_BYTES,64]
            ]
        },
        "hash": {
            "algorithm": "sha256",
            "framing": "CEC\\0 || u16le(tag_length) || tag || u16le(field_count) || each(u64le(field_length) || field)",
            "profile": "PNDR-PUBLIC-PROFILE-v1",
            "effects": "PNDR-PUBLIC-EFFECTS-v1",
            "authorization": "PNDR-PUBLIC-AUTH-v1",
            "transaction": "PNDR-PUBLIC-TXID-v1",
            "fields": {"profile":["descriptor"],"effects":["E"],"authorization":["E","Q"],"transaction":["T"]}
        }
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum StartupError {
    Base(CryptoError),
    MissingDescriptor,
    Descriptor,
}

fn validate_descriptor(bytes: Option<&[u8]>) -> std::result::Result<(), StartupError> {
    let bytes = bytes
        .filter(|b| !b.is_empty())
        .ok_or(StartupError::MissingDescriptor)?;
    let mut expected =
        serde_json::to_vec(&expected_descriptor()).map_err(|_| StartupError::Descriptor)?;
    expected.push(b'\n');
    if bytes != DESCRIPTOR || bytes != expected || descriptor_id() == reference_profile_id() {
        return Err(StartupError::Descriptor);
    }
    Ok(())
}

/// Checked composition, not a caller-selected verification key or unchecked profile.
pub struct CheckedProfile {
    native: NativeCrypto,
}
impl CheckedProfile {
    pub fn new() -> std::result::Result<Self, StartupError> {
        Self::with_artifacts(
            ProfileArtifacts::embedded(),
            &reference_profile_id(),
            Some(DESCRIPTOR),
        )
    }

    pub fn with_artifacts(
        base: ProfileArtifacts<'_>,
        expected_base: &[u8; 32],
        descriptor: Option<&[u8]>,
    ) -> std::result::Result<Self, StartupError> {
        // Reject unsupported descriptors before expensive native startup. Success
        // still requires the complete maintained artifact checks and native KATs.
        validate_descriptor(descriptor)?;
        let native =
            NativeCrypto::checked_with_profile(base, expected_base).map_err(StartupError::Base)?;
        Ok(Self { native })
    }

    /// These are trusted external context inputs, never values learned from a payment.
    pub fn policy(&self, context: PaymentContext, genesis: [u8; 32]) -> R<CheckedPolicy<'_>> {
        if context.profile_id != descriptor_id() {
            return Err(Reject::Profile);
        }
        context.header_bytes().map_err(|_| Reject::Fee)?;
        Ok(CheckedPolicy {
            profile: self,
            context,
            genesis,
        })
    }
}

pub struct CheckedPolicy<'a> {
    profile: &'a CheckedProfile,
    context: PaymentContext,
    genesis: [u8; 32],
}
impl CheckedPolicy<'_> {
    /// Public monetary effects only. No private capture, mailbox, Bundle or key input.
    /// Immutable native verification evidence shares the bounded service with
    /// legacy payments, under a distinct typed and fully bound cache identity.
    /// Canonical/context and current-root checks still run on every call.
    pub fn verify<Rt: RootMembership + ?Sized>(&self, bytes: &[u8], roots: &Rt) -> R<Verified> {
        verify_lane(
            &self.profile.native,
            &self.context,
            &self.genesis,
            bytes,
            roots,
            Lane::Admission,
        )
    }

    /// Consensus verification waits for the existing priority permit; local
    /// admission saturation cannot become a consensus-invalid payment.
    #[cfg(feature = "pndr-ledger-candidate")]
    pub fn verify_consensus<Rt: RootMembership + ?Sized>(
        &self,
        bytes: &[u8],
        roots: &Rt,
    ) -> R<Verified> {
        verify_lane(
            &self.profile.native,
            &self.context,
            &self.genesis,
            bytes,
            roots,
            Lane::Consensus,
        )
    }
}

pub(crate) fn parse_context(
    bytes: &[u8],
    context: &PaymentContext,
    genesis: &[u8; 32],
) -> R<Candidate> {
    if context.profile_id != descriptor_id() {
        return Err(Reject::Profile);
    }
    let c = parse(bytes)?;
    let e = &c.effects;
    let h = &e.header;
    let expected = context.header_bytes().map_err(|_| Reject::Fee)?;
    if h[2..34] != expected[2..34] {
        return Err(Reject::Network);
    }
    if h[34..66] != expected[34..66] || &e.genesis != genesis {
        return Err(Reject::ConfigGenesis);
    }
    if h[66..98] != expected[66..98] {
        return Err(Reject::Profile);
    }
    if h[106..114] != expected[106..114]
        || e.balance < 0
        || u64::try_from(e.balance).ok() != Some(context.fee)
    {
        return Err(Reject::Fee);
    }
    Ok(c)
}

pub(crate) fn verify_lane<Rt: RootMembership + ?Sized>(
    native: &NativeCrypto,
    context: &PaymentContext,
    genesis: &[u8; 32],
    bytes: &[u8],
    roots: &Rt,
    lane: Lane,
) -> R<Verified> {
    verify_lane_inner(native, context, genesis, bytes, roots, lane, true)
}

/// Uncached strict verification used for differential component qualification.
/// It is independent of positive entries and in-progress computations.
#[cfg(test)]
pub(crate) fn verify_lane_cold<Rt: RootMembership + ?Sized>(
    native: &NativeCrypto,
    context: &PaymentContext,
    genesis: &[u8; 32],
    bytes: &[u8],
    roots: &Rt,
    lane: Lane,
) -> R<Verified> {
    verify_lane_inner(native, context, genesis, bytes, roots, lane, false)
}

fn verify_lane_inner<Rt: RootMembership + ?Sized>(
    native: &NativeCrypto,
    context: &PaymentContext,
    genesis: &[u8; 32],
    bytes: &[u8],
    roots: &Rt,
    lane: Lane,
    reuse: bool,
) -> R<Verified> {
    native.verification.request();
    let c = parse_context(bytes, context, genesis)?;
    native.verification.state_recheck();
    if !roots.contains_root(&c.effects.anchor) {
        return Err(Reject::Anchor);
    }
    let job = |owned| {
        verify_native(native, &c)?;
        Ok(NativeEvidence { bytes: owned })
    };
    let evidence = if reuse {
        native
            .verification
            .verify_pndr(bytes, context, *genesis, lane, job)?
    } else {
        native.verification.verify_pndr_cold(bytes, lane, job)?
    };
    Ok(Verified {
        effects: c.effects,
        tid: transaction_id(&evidence.bytes),
        #[cfg(feature = "pndr-ledger-candidate")]
        bytes: evidence.bytes,
    })
}

/// Only successful direct native proof and every authorization can create this
/// opaque token. It contains no legacy Bundle or private delivery information.
#[derive(Clone)]
pub(super) struct NativeEvidence {
    bytes: std::sync::Arc<[u8]>,
}

fn verify_native(native: &NativeCrypto, c: &Candidate) -> R<()> {
    let e = &c.effects;
    let ad = c.digest();
    for (i, a) in e.actions.iter().enumerate() {
        let rk = redpallas::VerificationKey::<redpallas::SpendAuth>::try_from(a.rk)
            .map_err(|_| Reject::Canonical)?;
        native.verification.authorization_check();
        let started = std::time::Instant::now();
        let verified = rk.verify(&ad, &c.signatures[i].into());
        native.verification.authorization_elapsed(started.elapsed());
        verified.map_err(|_| Reject::ActionSignature(i))?;
    }
    let bvk = binding_key(e)?;
    native.verification.authorization_check();
    let started = std::time::Instant::now();
    let verified = bvk.verify(&ad, &c.binding.into());
    native.verification.authorization_elapsed(started.elapsed());
    verified.map_err(|_| Reject::BindingSignature)?;
    native.verification.proof_check();
    let started = std::time::Instant::now();
    let verified = direct_proof(e, &c.proof, &native.verifying_key);
    native.verification.proof_elapsed(started.elapsed());
    verified?;
    Ok(())
}

#[cfg(feature = "pndr-ledger-candidate")]
pub(crate) fn checked_descriptor() -> crate::Result<()> {
    validate_descriptor(Some(DESCRIPTOR)).map_err(|_| CryptoError::ProfileMismatch)
}

#[cfg(feature = "pndr-ledger-candidate")]
impl From<Reject> for CryptoError {
    fn from(reject: Reject) -> Self {
        match reject {
            Reject::Network
            | Reject::ConfigGenesis
            | Reject::Profile
            | Reject::Context
            | Reject::Kind => Self::WrongContext,
            Reject::Fee => Self::InvalidFee,
            Reject::Anchor => Self::UnknownAnchor,
            Reject::DuplicateNullifier => Self::DuplicateNullifier,
            Reject::ActionSignature(_) | Reject::BindingSignature => Self::InvalidAuthorization,
            Reject::Proof => Self::InvalidProof,
            Reject::Busy => Self::VerificationBusy,
            Reject::Execution => Self::VerificationExecution,
            _ => Self::Malformed("PNDR public framing"),
        }
    }
}

#[cfg(feature = "pndr-ledger-candidate")]
impl From<Verified> for crate::CheckedPayment {
    fn from(verified: Verified) -> Self {
        let effects = verified.effects;
        Self::PndrPublic(crate::CheckedPublicPayment {
            tx_id: verified.tid,
            nullifiers: effects.actions.each_ref().map(|action| action.nf),
            commitments: effects.actions.each_ref().map(|action| action.cmx),
            anchor: effects.anchor,
            // Complete native verification checked the nonnegative fixed fee.
            fee: effects.balance.unsigned_abs(),
            bytes: verified.bytes,
        })
    }
}

/// A component validity result. It grants no finality, spent-set, delivery or wallet credit.
/// Conversion into the common effect remains public-only; no legacy Bundle is constructed.
#[derive(Clone)]
pub struct Verified {
    #[cfg(feature = "pndr-ledger-candidate")]
    bytes: std::sync::Arc<[u8]>,
    effects: Effects,
    tid: [u8; 32],
}
impl Verified {
    pub fn effects(&self) -> &Effects {
        &self.effects
    }
    pub fn tid(&self) -> [u8; 32] {
        self.tid
    }
    pub fn eid(&self) -> [u8; 32] {
        self.effects.id()
    }
}

#[cfg(test)]
#[path = "pndr_public_tests.rs"]
mod tests;

#[cfg(all(test, feature = "pndr-ledger-candidate"))]
mod ledger_startup_tests {
    use crate::{CryptoError, NativeCrypto, PaymentProfile};

    #[test]
    fn pndr_ledger_evaluation_requires_checked_base_startup() {
        // Building native keys alone is insufficient; no proof is generated.
        let native = NativeCrypto::new();
        assert_eq!(native.check_payment_profile(PaymentProfile::Legacy), Ok(()));
        assert_eq!(
            native.check_payment_profile(PaymentProfile::PndrPublic),
            Err(CryptoError::ProfileMismatch)
        );
        assert!(native.checked_public_descriptor.get().is_none());
    }
}

#[cfg(test)]
mod immutable_cache_tests {
    use super::*;
    use std::cell::Cell;

    fn fixture(raw: &[u8]) -> (Vec<u8>, PaymentContext, [u8; 32], [u8; 32]) {
        let v: serde_json::Value = serde_json::from_slice(raw).unwrap();
        let field = |name: &str| -> [u8; 32] {
            hex::decode(v[name].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        };
        (
            hex::decode(v["public_candidate_hex"].as_str().unwrap()).unwrap(),
            PaymentContext {
                network_id: field("network_hex"),
                config_hash: field("config_hex"),
                profile_id: field("profile_hex"),
                fee: v["fee"].as_u64().unwrap(),
            },
            field("genesis_hex"),
            field("trusted_root_hex"),
        )
    }
    struct CurrentRoots {
        root: [u8; 32],
        allowed: Cell<bool>,
        calls: Cell<u64>,
    }
    impl RootMembership for CurrentRoots {
        fn contains_root(&self, root: &[u8; 32]) -> bool {
            self.calls.set(self.calls.get() + 1);
            self.allowed.get() && root == &self.root
        }
    }

    #[test]
    fn pndr_public_success_cache_rechecks_scope_bytes_and_current_roots() {
        // Existing public fixtures contain genuine proofs; this test generates
        // no proof, signing material, private wallet or financial-state token.
        let mut profile = CheckedProfile::new().unwrap();
        assert!(profile.native.proving_key.get().is_none());
        // Exercise the shared bounded service at a reduced test-only capacity.
        // Startup remains checked; no independent positive cache is installed.
        profile.native.verification =
            crate::verification::VerificationService::with_cache_limits(1, 1, 1);
        let (bytes, context, genesis, root) = fixture(include_bytes!(
            "../../../artifacts/pndr-public-v1/vector-1.json"
        ));
        let roots = CurrentRoots {
            root,
            allowed: Cell::new(true),
            calls: Cell::new(0),
        };
        {
            let policy = profile.policy(context.clone(), genesis).unwrap();
            let before = profile.native.verification_stats();
            let verified = policy.verify(&bytes, &roots).unwrap();
            let cold = profile.native.verification_stats();
            assert_eq!(cold.proof_checks, before.proof_checks + 1);
            assert_eq!(cold.authorization_checks, before.authorization_checks + 3);
            assert_eq!(cold.cache_items, 1);
            assert!(cold.retained_bytes <= cold.retained_limit);
            assert_eq!(policy.verify(&bytes, &roots).unwrap().tid(), verified.tid());
            let warm = profile.native.verification_stats();
            assert_eq!(warm.proof_checks, cold.proof_checks);
            assert_eq!(warm.authorization_checks, cold.authorization_checks);
            assert_eq!(warm.hits, cold.hits + 1);
            assert_eq!(roots.calls.get(), 2);
            // A warmed success must never retain the earlier root decision.
            roots.allowed.set(false);
            assert!(matches!(policy.verify(&bytes, &roots), Err(Reject::Anchor)));
            assert_eq!(profile.native.verification_stats().hits, warm.hits);
            roots.allowed.set(true);
            assert_eq!(policy.verify(&bytes, &roots).unwrap().tid(), verified.tid());
            assert_eq!(roots.calls.get(), 4);
            for field in 0..4 {
                let mut foreign = context.clone();
                match field {
                    0 => foreign.network_id[0] ^= 1,
                    1 => foreign.config_hash[0] ^= 1,
                    2 => foreign.profile_id[0] ^= 1,
                    _ => foreign.fee += 1,
                }
                let before_foreign = profile.native.verification_stats();
                assert!(
                    profile
                        .policy(foreign, genesis)
                        .and_then(|p| p.verify(&bytes, &roots))
                        .is_err()
                );
                let after_foreign = profile.native.verification_stats();
                assert_eq!(after_foreign.hits, before_foreign.hits);
                assert_eq!(after_foreign.proof_checks, before_foreign.proof_checks);
                assert_eq!(
                    after_foreign.authorization_checks,
                    before_foreign.authorization_checks
                );
            }
            let mut foreign_genesis = genesis;
            foreign_genesis[0] ^= 1;
            let before_genesis = profile.native.verification_stats();
            assert!(matches!(
                profile
                    .policy(context.clone(), foreign_genesis)
                    .unwrap()
                    .verify(&bytes, &roots),
                Err(Reject::ConfigGenesis)
            ));
            let after_genesis = profile.native.verification_stats();
            assert_eq!(after_genesis.hits, before_genesis.hits);
            assert_eq!(after_genesis.proof_checks, before_genesis.proof_checks);
            assert_eq!(
                after_genesis.authorization_checks,
                before_genesis.authorization_checks
            );
            let before_failure = profile.native.verification_stats();
            let mut changed = bytes.clone();
            *changed.last_mut().unwrap() ^= 1; // Canonical bytes, invalid binding authorization.
            for _ in 0..2 {
                assert!(matches!(
                    policy.verify(&changed, &roots),
                    Err(Reject::BindingSignature)
                ));
            }
            let after_failure = profile.native.verification_stats();
            assert_eq!(
                after_failure.authorization_checks,
                before_failure.authorization_checks + 6
            );
            assert_eq!(after_failure.proof_checks, before_failure.proof_checks);
            assert_eq!(after_failure.misses, before_failure.misses + 2);
            assert_eq!(after_failure.hits, before_failure.hits);
            assert_eq!(after_failure.cache_items, 1);
            // Failures are not cached and do not evict the genuine success.
            assert_eq!(policy.verify(&bytes, &roots).unwrap().tid(), verified.tid());
            let after_good = profile.native.verification_stats();
            assert_eq!(
                after_good.authorization_checks,
                after_failure.authorization_checks
            );
            assert_eq!(after_good.proof_checks, after_failure.proof_checks);
            assert_eq!(after_good.hits, after_failure.hits + 1);
            assert_eq!(after_good.active, 0);
        }
        #[cfg(feature = "pndr-ledger-candidate")]
        {
            // Checked native startup remains mandatory even with a genuine
            // positive entry already resident under this exact verifier.
            profile.native.checked_base = false;
            assert!(matches!(
                profile.native.verify_checked_payment(
                    &bytes,
                    &context,
                    &genesis,
                    &roots,
                    crate::PaymentProfile::PndrPublic
                ),
                Err(CryptoError::ProfileMismatch)
            ));
            profile.native.checked_base = true;
        }
        let (second, second_context, second_genesis, second_root) = fixture(include_bytes!(
            "../../../artifacts/pndr-public-v1/vector-2.json"
        ));
        let before_second = profile.native.verification_stats();
        profile
            .policy(second_context.clone(), second_genesis)
            .unwrap()
            .verify(&second, &[second_root])
            .unwrap();
        assert_eq!(
            profile.native.verification_stats().proof_checks,
            before_second.proof_checks + 1
        );
        // A second genuine success evicts the first from the shared service's
        // one-entry test capacity. Verify behavior through the public path and
        // charged-service counters, without inspecting a separate cache.
        let second_cold = profile.native.verification_stats();
        assert_eq!(second_cold.cache_items, 1);
        assert_eq!(second_cold.evictions, before_second.evictions + 1);
        assert!(second_cold.retained_bytes <= second_cold.retained_limit);
        profile
            .policy(second_context.clone(), second_genesis)
            .unwrap()
            .verify(&second, &[second_root])
            .unwrap();
        let second_warm = profile.native.verification_stats();
        assert_eq!(second_warm.proof_checks, second_cold.proof_checks);
        assert_eq!(
            second_warm.authorization_checks,
            second_cold.authorization_checks
        );
        assert_eq!(second_warm.hits, second_cold.hits + 1);
        profile
            .policy(context, genesis)
            .unwrap()
            .verify(&bytes, &roots)
            .unwrap();
        let first_rechecked = profile.native.verification_stats();
        assert_eq!(first_rechecked.proof_checks, second_warm.proof_checks + 1);
        assert_eq!(
            first_rechecked.authorization_checks,
            second_warm.authorization_checks + 3
        );
        assert_eq!(first_rechecked.evictions, second_warm.evictions + 1);
        assert_eq!(first_rechecked.cache_items, 1);
        assert!(first_rechecked.retained_bytes <= first_rechecked.retained_limit);
        profile.native.configure_verification(1, 1).unwrap();
        let reconfigured = profile.native.verification_stats();
        assert_eq!(reconfigured.cache_items, 0);
        assert_eq!(reconfigured.retained_bytes, 0);
        assert_eq!(reconfigured.active, 0);
        // Reconfiguration clears immutable evidence, requiring native work again.
        profile
            .policy(second_context, second_genesis)
            .unwrap()
            .verify(&second, &[second_root])
            .unwrap();
        let after_reconfiguration = profile.native.verification_stats();
        assert!(profile.native.proving_key.get().is_none());
        assert_eq!(
            after_reconfiguration.proof_checks,
            reconfigured.proof_checks + 1
        );
        assert_eq!(
            after_reconfiguration.authorization_checks,
            reconfigured.authorization_checks + 3
        );
        assert_eq!(after_reconfiguration.active, 0);
    }
}
