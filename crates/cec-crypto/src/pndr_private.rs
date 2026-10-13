//! Inactive S06 component capability; not a payment profile or wallet importer.
//! Public transcript/verification and disposable input seam are adapted from the
//! unchanged S03 pndr_split_tests.rs (b5d3f2e868b5559dbf22115ad6032082d4e0b484).
//! No secret-bearing type implements Debug. Native Note/OVK/circuit copies are
//! upstream-owned and cannot all be erased through their public APIs.

use super::*;
use orchard::{
    builder::UnauthorizedBundle,
    keys::OutgoingViewingKey,
    note::{NoteVersion, RandomSeed, Rho},
};
use std::sync::Mutex;
use zeroize::Zeroize;

pub type PrivateResult<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy, Default)]
pub struct Metrics {
    pub startup_calls: u64,
    pub startup_ns: u64,
    pub capture_calls: u64,
    pub captured_outputs: u64,
    pub capture_ns: u64,
    pub proof_attempts: u64,
    pub proofs_completed: u64,
    pub proof_ns: u64,
    pub signing_attempts: u64,
    pub signing_completed: u64,
    pub signing_ns: u64,
    pub public_verifications: u64,
    pub reconstruction_attempts: u64,
    pub reconstructions_completed: u64,
    pub reconstruction_ns: u64,
}

/// Private raw opening; supported owned buffers are cleared on drop. Native
/// values and compiler/upstream copies have separate, explicitly limited lifetimes.
#[derive(Clone)]
pub struct Opening {
    pub version: u8,
    pub cmx: [u8; 32],
    pub address: [u8; 43],
    pub value: u64,
    pub rho: [u8; 32],
    pub rseed: [u8; 32],
    pub memo: [u8; 512],
}
impl Drop for Opening {
    fn drop(&mut self) {
        self.version.zeroize();
        self.cmx.zeroize();
        self.address.zeroize();
        self.value.zeroize();
        self.rho.zeroize();
        self.rseed.zeroize();
        self.memo.zeroize();
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportReject {
    Encoding,
    NoteVersion,
    Owner,
    Rho,
    Commitment,
}

/// Bounded native decoding only, without proof/signature/HPKE work or allocation.
pub fn canonical_opening(o: &Opening) -> std::result::Result<(), ImportReject> {
    if o.version != 3 {
        return Err(ImportReject::NoteVersion);
    }
    Option::<Address>::from(Address::from_raw_address_bytes(&o.address))
        .ok_or(ImportReject::Encoding)?;
    Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(&o.cmx))
        .ok_or(ImportReject::Encoding)?;
    let rho = Option::<Rho>::from(Rho::from_bytes(&o.rho)).ok_or(ImportReject::Encoding)?;
    Option::<RandomSeed>::from(RandomSeed::from_bytes(o.rseed, &rho))
        .ok_or(ImportReject::Encoding)?;
    Ok(())
}

pub struct OwnerExpectation {
    pub address: Address,
    pub scope: Scope,
}
/// Private validation only: no accepted history, position, witness, credit or key.
pub struct Reconstructed {
    cmx: [u8; 32],
    future_nullifier: [u8; 32],
    memo: Zeroizing<[u8; 512]>,
}
impl Reconstructed {
    pub fn commitment(&self) -> [u8; 32] {
        self.cmx
    }
    pub fn future_nullifier(&self) -> [u8; 32] {
        self.future_nullifier
    }
    pub fn memo(&self) -> &[u8; 512] {
        &self.memo
    }
}
impl Drop for Reconstructed {
    fn drop(&mut self) {
        self.cmx.zeroize();
        self.future_nullifier.zeroize();
    }
}
pub fn reconstruct(
    o: &Opening,
    action: &public::Action,
    expected: &OwnerExpectation,
    owner: &FullViewingKey,
) -> std::result::Result<Reconstructed, ImportReject> {
    observe(|m| m.reconstruction_attempts += 1);
    let start = Instant::now();
    let result = (|| {
        canonical_opening(o)?;
        let address = Option::<Address>::from(Address::from_raw_address_bytes(&o.address))
            .ok_or(ImportReject::Encoding)?;
        if address != expected.address || owner.scope_for_address(&address) != Some(expected.scope)
        {
            return Err(ImportReject::Owner);
        }
        if o.rho != action.nf {
            return Err(ImportReject::Rho);
        }
        let rho = Option::<Rho>::from(Rho::from_bytes(&o.rho)).ok_or(ImportReject::Encoding)?;
        let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(o.rseed, &rho))
            .ok_or(ImportReject::Encoding)?;
        // Reconstruct from decoded bytes only, never a captured Note/control object.
        let note = Option::<Note>::from(Note::from_parts(
            address,
            NoteValue::from_raw(o.value),
            rho,
            rseed,
            NoteVersion::V3,
        ))
        .ok_or(ImportReject::Encoding)?;
        let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
        if cmx != o.cmx || cmx != action.cmx {
            return Err(ImportReject::Commitment);
        }
        Ok(Reconstructed {
            cmx,
            future_nullifier: note.nullifier(owner).to_bytes(),
            memo: Zeroizing::new(o.memo),
        })
    })();
    observe(|m| {
        m.reconstruction_ns += ns(start);
        if result.is_ok() {
            m.reconstructions_completed += 1;
        }
    });
    result
}

pub struct OutputPlan {
    pub output: PaymentOutput,
    pub role: u8,
    pub generation: u64,
}
impl Drop for OutputPlan {
    fn drop(&mut self) {
        self.output.memo.zeroize();
        self.output.value.zeroize();
    }
}
pub struct CapturedOutput {
    pub opening: Opening,
    pub slot: u8,
    pub role: u8,
    pub generation: u64,
    // Private comparison oracle only; importer never receives this object.
    control: Note,
}
impl CapturedOutput {
    pub fn control_identity(&self, owner: &FullViewingKey) -> ([u8; 32], [u8; 32]) {
        (
            ExtractedNoteCommitment::from(self.control.commitment()).to_bytes(),
            self.control.nullifier(owner).to_bytes(),
        )
    }
}
/// Owns the one actual unsigned bundle after recovery. No temporary OVK is retained.
pub struct Construction {
    bundle: UnauthorizedBundle<i64>,
    signing_keys: Vec<SpendAuthorizingKey>,
    effects: public::Effects,
    outputs: [CapturedOutput; 2],
    policy: public::Policy,
}
impl Construction {
    pub fn effects(&self) -> &public::Effects {
        &self.effects
    }
    pub fn outputs(&self) -> &[CapturedOutput; 2] {
        &self.outputs
    }
    /// Call after private packages have been serialized. One proof, exactly three
    /// signing rounds: preview to expose proof bytes, legacy control, candidate.
    pub fn finish(self, checked: &CheckedNative) -> PrivateResult<SignedCandidate> {
        let mut rng = native_rng();
        observe(|m| m.proof_attempts += 1);
        let start = Instant::now();
        let proven = self.bundle.create_proof(&checked.0.proving_key, &mut rng);
        observe(|m| {
            m.proof_ns += ns(start);
            if proven.is_ok() {
                m.proofs_completed += 1;
            }
        });
        let proven = proven.map_err(|_| "NATIVE_PROOF")?;
        observe(|m| m.signing_attempts += 1);
        let start = Instant::now();
        let preview = proven
            .clone()
            .apply_signatures(&mut rng, [0; 32], &self.signing_keys);
        observe(|m| {
            m.signing_ns += ns(start);
            if preview.is_ok() {
                m.signing_completed += 1;
            }
        });
        let preview = preview.map_err(|_| "SIGN_PREVIEW")?;
        let mut legacy = Zeroizing::new(
            self.policy
                .context
                .header_bytes()
                .map_err(|_| "HEADER")?
                .to_vec(),
        );
        let legacy_body = Zeroizing::new(encode_unsigned(&preview));
        legacy.extend_from_slice(&legacy_body);
        observe(|m| m.signing_attempts += 1);
        let start = Instant::now();
        let legacy_bundle =
            proven
                .clone()
                .apply_signatures(&mut rng, wallet_digest(&legacy), &self.signing_keys);
        observe(|m| {
            m.signing_ns += ns(start);
            if legacy_bundle.is_ok() {
                m.signing_completed += 1;
            }
        });
        let legacy_bundle = legacy_bundle.map_err(|_| "SIGN_LEGACY")?;
        append_signatures(&mut legacy, &legacy_bundle);
        let q = preview.authorization().proof().as_ref();
        let ad = public::authorization_digest(&self.effects, q);
        observe(|m| m.signing_attempts += 1);
        let start = Instant::now();
        let signed = proven.apply_signatures(&mut rng, ad, &self.signing_keys);
        observe(|m| {
            m.signing_ns += ns(start);
            if signed.is_ok() {
                m.signing_completed += 1;
            }
        });
        let signed = signed.map_err(|_| "SIGN_CANDIDATE")?;
        if public_effects(&legacy_bundle, &self.policy)?.encode() != self.effects.encode()
            || public_effects(&signed, &self.policy)?.encode() != self.effects.encode()
            || signed.authorization().proof().as_ref() != q
            || legacy_bundle.authorization().proof().as_ref() != q
        {
            return Err("SHARED_EFFECTS");
        }
        // Legacy bytes are private transient control, never exported/archived.
        let legacy_parsed = anchor_hint::parse_payment(&legacy, &self.policy.context)
            .map_err(|_| "LEGACY_PARSE_CONTROL")?;
        checked
            .0
            .verify_bundle(
                &legacy_parsed,
                &wallet_digest(&legacy[..HEADER_BYTES + BODY_BYTES]),
            )
            .map_err(|_| "LEGACY_CONTROL")?;
        let derived: [u8; 32] = public::binding_key(&self.effects)
            .map_err(|_| "BINDING_KEY")?
            .into();
        let native: [u8; 32] = signed.binding_validating_key().into();
        if derived != native {
            return Err("BINDING_KEY_CONTROL");
        }
        let candidate = public::Candidate {
            effects: self.effects,
            proof: q.to_vec(),
            signatures: std::array::from_fn(|i| signed.actions()[i].authorization().into()),
            binding: signed.authorization().binding_signature().into(),
        };
        Ok(SignedCandidate {
            bytes: candidate.encode(),
            legacy_control_passed: true,
        })
    }
}
pub struct SignedCandidate {
    pub bytes: Vec<u8>,
    pub legacy_control_passed: bool,
}

pub fn validate_mapping(slots: [usize; 2]) -> PrivateResult<()> {
    if slots[0] == slots[1] || slots.iter().any(|s| *s >= ACTIONS) {
        Err("CAPTURE_MAPPING")
    } else {
        Ok(())
    }
}

/// Sender-only API: inputs carry only sender spending authority; output plans
/// contain addresses/values/memos and private assignments. No recipient key,
/// authority callback or global key lookup exists on this construction path.
pub fn capture(
    inputs: &[SpendInput],
    policy: &public::Policy,
    anchor: Anchor,
    plans: &[OutputPlan; 2],
) -> PrivateResult<Construction> {
    observe(|m| m.capture_calls += 1);
    let start = Instant::now();
    let result = (|| {
        if inputs.len() != 1
            || plans[0].role == plans[1].role
            || plans
                .iter()
                .any(|p| !(1..=2).contains(&p.role) || p.generation == 0)
        {
            return Err("CAPTURE_INPUTS");
        }
        let mut seed = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(seed.as_mut());
        let ovk = OutgoingViewingKey::from(*seed);
        let mut builder = Builder::new(
            BundleType::Transactional {
                bundle_required: true,
                pad_to_minimum: Some(2),
            },
            VERSION,
            PAYMENT_FLAGS,
            anchor,
        )
        .map_err(|_| "CAPTURE_BUILDER")?;
        let input = &inputs[0];
        builder
            .add_spend(
                FullViewingKey::from(&input.spending_key),
                input.note,
                input.path.clone(),
            )
            .map_err(|_| "CAPTURE_SPEND")?;
        for plan in plans {
            builder
                .add_output(
                    Some(ovk.clone()),
                    plan.output.address,
                    NoteValue::from_raw(plan.output.value),
                    plan.output.memo,
                )
                .map_err(|_| "CAPTURE_OUTPUT")?;
        }
        let (bundle, metadata) = builder
            .build::<i64>(&mut native_rng())
            .map_err(|_| "CAPTURE_BUILD")?
            .ok_or("CAPTURE_EMPTY")?;
        if bundle.circuit_version() != VERSION.circuit_version() {
            return Err("CAPTURE_CIRCUIT");
        }
        let effects = public_effects(&bundle, policy)?;
        if effects.balance < 0
            || effects.balance as u64 != policy.context.fee
            || !effects.actions.iter().any(|a| {
                a.nf == input
                    .note
                    .nullifier(&FullViewingKey::from(&input.spending_key))
                    .to_bytes()
            })
        {
            return Err("CAPTURE_VALUE_INPUT");
        }
        let slots = [
            metadata.output_action_index(0).ok_or("CAPTURE_MAPPING")?,
            metadata.output_action_index(1).ok_or("CAPTURE_MAPPING")?,
        ];
        validate_mapping(slots)?;
        let mut outputs = Vec::with_capacity(2);
        for (i, plan) in plans.iter().enumerate() {
            let slot = slots[i];
            let (note, address, mut memo) = bundle
                .recover_output_with_ovk(slot, &ovk)
                .ok_or("CAPTURE_RECOVERY")?;
            let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
            if address != plan.output.address
                || note.recipient() != address
                || note.value().inner() != plan.output.value
                || memo != plan.output.memo
                || note.version() != NoteVersion::V3
                || cmx != effects.actions[slot].cmx
                || note.rho().to_bytes() != effects.actions[slot].nf
            {
                memo.zeroize();
                return Err("CAPTURE_MISMATCH");
            }
            let opening = Opening {
                version: 3,
                cmx,
                address: address.to_raw_address_bytes(),
                value: note.value().inner(),
                rho: note.rho().to_bytes(),
                rseed: *note.rseed().as_bytes(),
                memo,
            };
            memo.zeroize();
            // Independently rebuild cmx from the captured native fields, before proof.
            let rho = Option::<Rho>::from(Rho::from_bytes(&opening.rho)).ok_or("CAPTURE_RHO")?;
            let seed = Option::<RandomSeed>::from(RandomSeed::from_bytes(opening.rseed, &rho))
                .ok_or("CAPTURE_RSEED")?;
            let rebuilt = Option::<Note>::from(Note::from_parts(
                address,
                NoteValue::from_raw(opening.value),
                rho,
                seed,
                NoteVersion::V3,
            ))
            .ok_or("CAPTURE_RECONSTRUCT")?;
            if ExtractedNoteCommitment::from(rebuilt.commitment()).to_bytes() != cmx {
                return Err("CAPTURE_COMMITMENT");
            }
            outputs.push(CapturedOutput {
                opening,
                slot: slot as u8,
                role: plan.role,
                generation: plan.generation,
                control: note,
            });
            observe(|m| m.captured_outputs += 1);
        }
        // End intended recovery-key lifetime here. Upstream OVK clones have no
        // zeroizing Drop; scope exit is NOT a forensic-erasure assertion.
        drop(ovk);
        seed.zeroize();
        Ok(Construction {
            bundle,
            signing_keys: vec![SpendAuthorizingKey::from(&input.spending_key)],
            effects,
            outputs: outputs.try_into().map_err(|_| "CAPTURE_COUNT")?,
            policy: policy.clone(),
        })
    })();
    observe(|m| m.capture_ns += ns(start));
    result
}

fn public_effects<A: Authorization>(
    b: &Bundle<A, i64>,
    policy: &public::Policy,
) -> PrivateResult<public::Effects> {
    if b.actions().len() != ACTIONS {
        return Err("NATIVE_ACTION_COUNT");
    }
    Ok(public::Effects {
        native_version: 3,
        header: policy.context.header_bytes().map_err(|_| "HEADER")?,
        genesis: policy.genesis,
        flags: b.flag_byte(),
        count: ACTIONS as u8,
        balance: *b.value_balance(),
        anchor: b.anchor().to_bytes(),
        actions: std::array::from_fn(|i| {
            let a = &b.actions()[i];
            public::Action {
                cv: a.cv_net().to_bytes(),
                nf: a.nullifier().to_bytes(),
                rk: a.rk().into(),
                cmx: a.cmx().to_bytes(),
            }
        }),
    })
}

/// S03's disposable in-memory owned note/root. No funding/genesis proof or history.
pub fn component_input(sender: &SpendingKey) -> PrivateResult<(SpendInput, Anchor)> {
    let address = FullViewingKey::from(sender).address_at(0_u32, Scope::External);
    for _ in 0..128 {
        let mut rho_bytes = Zeroizing::new([0; 32]);
        let mut seed = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(rho_bytes.as_mut());
        OsRng.fill_bytes(seed.as_mut());
        if let Some(rho) = Option::<Rho>::from(Rho::from_bytes(&rho_bytes)) {
            if let Some(rseed) = Option::<RandomSeed>::from(RandomSeed::from_bytes(*seed, &rho)) {
                if let Some(note) = Option::<Note>::from(Note::from_parts(
                    address,
                    NoteValue::from_raw(1000),
                    rho,
                    rseed,
                    NoteVersion::V3,
                )) {
                    let tree = CommitmentTree::from_commitments(&[ExtractedNoteCommitment::from(
                        note.commitment(),
                    )
                    .to_bytes()])
                    .map_err(|_| "FIXTURE_TREE")?;
                    return Ok((
                        SpendInput {
                            spending_key: sender.clone(),
                            note,
                            path: tree.witness(0).map_err(|_| "FIXTURE_WITNESS")?,
                        },
                        tree.root(),
                    ));
                }
            }
        }
    }
    Err("FIXTURE_NOTE")
}
pub fn component_policy(anchor: Anchor) -> public::Policy {
    let mut network = [0; 32];
    OsRng.fill_bytes(&mut network);
    let genesis = hash(
        "PNDR-S03-EXPERIMENT-GENESIS-v1",
        &[&network, &anchor.to_bytes()],
    );
    let profile = reference_profile_id();
    public::Policy {
        context: PaymentContext {
            network_id: network,
            config_hash: hash(
                "PNDR-S03-EXPERIMENT-CONFIG-v1",
                &[&network, &genesis, &profile, &1_u64.to_le_bytes()],
            ),
            profile_id: profile,
            fee: 1,
        },
        genesis,
    }
}
static METRICS: Mutex<Metrics> = Mutex::new(Metrics {
    startup_calls: 0,
    startup_ns: 0,
    capture_calls: 0,
    captured_outputs: 0,
    capture_ns: 0,
    proof_attempts: 0,
    proofs_completed: 0,
    proof_ns: 0,
    signing_attempts: 0,
    signing_completed: 0,
    signing_ns: 0,
    public_verifications: 0,
    reconstruction_attempts: 0,
    reconstructions_completed: 0,
    reconstruction_ns: 0,
});
pub fn metrics() -> Metrics {
    *METRICS.lock().expect("METRICS_LOCK")
}
fn observe(f: impl FnOnce(&mut Metrics)) {
    f(&mut METRICS.lock().expect("METRICS_LOCK"));
}
fn ns(start: Instant) -> u64 {
    start.elapsed().as_nanos() as u64
}

/// Only maintained checked startup creates this wrapper. No supplied VK/cache.
pub struct CheckedNative(NativeCrypto);
impl CheckedNative {
    pub fn new() -> PrivateResult<Self> {
        observe(|m| m.startup_calls += 1);
        let start = Instant::now();
        let result = NativeCrypto::checked_new()
            .map(Self)
            .map_err(|_| "NATIVE_STARTUP");
        observe(|m| m.startup_ns += ns(start));
        result
    }
    pub fn verify(
        &self,
        bytes: &[u8],
        policy: &public::Policy,
        roots: &[[u8; 32]],
    ) -> std::result::Result<public::Verified, public::Reject> {
        observe(|m| m.public_verifications += 1);
        public::verify(bytes, &self.0.verifying_key, policy, roots)
    }
    /// Proof-layer control only. Does not produce a Verified candidate.
    pub fn proof_only(
        &self,
        e: &public::Effects,
        q: &[u8],
    ) -> std::result::Result<(), public::Reject> {
        public::direct_proof(e, q, &self.0.verifying_key)
    }
    pub fn active_parser_refuses(&self, bytes: &[u8], policy: &public::Policy) -> bool {
        anchor_hint::parse_payment(bytes, &policy.context).is_err()
    }
}

pub mod public {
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

    pub const E_TAG: &[u8; 15] = b"CEC-PNDR-S03-E\x01";
    pub const T_TAG: &[u8; 15] = b"CEC-PNDR-S03-T\x01";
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
            hash("PNDR-S03-EXPERIMENT-EFFECTS-v1", &[&self.encode()])
        }
    }
    #[derive(Clone)]
    pub struct Candidate {
        pub effects: Effects,
        pub proof: Vec<u8>,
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
        hash("PNDR-S03-EXPERIMENT-AUTH-v1", &[&e.encode(), q])
    }
    pub fn transaction_id(t: &[u8]) -> [u8; 32] {
        hash("PNDR-S03-EXPERIMENT-TXID-v1", &[t])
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
        let header = read(&mut r)?;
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
        let proof = read::<PROOF_BYTES>(&mut r)?.to_vec();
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
    pub fn instances(e: &Effects) -> R<Vec<Instance>> {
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
        let anchor =
            Option::<Anchor>::from(Anchor::from_bytes(e.anchor)).ok_or(Reject::Canonical)?;
        e.actions
            .iter()
            .map(|a| {
                let cv = Option::<ValueCommitment>::from(ValueCommitment::from_bytes(&a.cv))
                    .ok_or(Reject::Canonical)?;
                let nf = Option::<Nullifier>::from(Nullifier::from_bytes(&a.nf))
                    .ok_or(Reject::Canonical)?;
                let rk =
                    redpallas::VerificationKey::try_from(a.rk).map_err(|_| Reject::Canonical)?;
                if rk.is_identity() {
                    return Err(Reject::IdentityRk);
                }
                let cmx = Option::<ExtractedNoteCommitment>::from(
                    ExtractedNoteCommitment::from_bytes(&a.cmx),
                )
                .ok_or(Reject::Canonical)?;
                Instance::from_parts(anchor, cv, nf, rk, cmx, flags).ok_or(Reject::IdentityRk)
            })
            .collect()
    }
    // No Bundle constructor or fabricated ciphertext. Call this directly in T04/T05
    // to distinguish native proof binding from policy, parser and signature refusal.
    pub(super) fn direct_proof(e: &Effects, q: &[u8], vk: &VerifyingKey) -> R<()> {
        if q.len() != PROOF_BYTES {
            return Err(Reject::ProofLength);
        }
        Proof::new(q.to_vec())
            .verify(vk, &instances(e)?)
            .map_err(|_| Reject::Proof)
    }
    pub fn binding_key(e: &Effects) -> R<redpallas::VerificationKey<redpallas::Binding>> {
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
    #[derive(Clone)]
    pub struct Policy {
        pub context: PaymentContext,
        pub genesis: [u8; 32],
    }
    // A component validity result only: no inclusion/finality/spent-set/credit claim.
    pub struct Verified {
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
    }
    pub(super) fn verify(
        bytes: &[u8],
        vk: &VerifyingKey,
        policy: &Policy,
        roots: &[[u8; 32]],
    ) -> R<Verified> {
        let c = parse(bytes)?;
        let e = &c.effects;
        let h = &e.header;
        let expected = policy
            .context
            .header_bytes_for(PaymentKind::Ordinary)
            .map_err(|_| Reject::Fee)?;
        if h[2..34] != expected[2..34] {
            return Err(Reject::Network);
        }
        if h[34..66] != expected[34..66] || e.genesis != policy.genesis {
            return Err(Reject::ConfigGenesis);
        }
        if h[66..98] != expected[66..98] {
            return Err(Reject::Profile);
        }
        if h[114] != PaymentKind::Ordinary as u8 {
            return Err(Reject::Kind);
        }
        if h[..2] != expected[..2] || h[98..106] != expected[98..106] {
            return Err(Reject::Context);
        }
        if h[106..114] != expected[106..114]
            || e.balance < 0
            || u64::try_from(e.balance).ok() != Some(policy.context.fee)
        {
            return Err(Reject::Fee);
        }
        if !roots.contains(&e.anchor) {
            return Err(Reject::Anchor);
        }
        let ad = c.digest();
        for (i, a) in e.actions.iter().enumerate() {
            let rk = redpallas::VerificationKey::<redpallas::SpendAuth>::try_from(a.rk)
                .map_err(|_| Reject::Canonical)?;
            rk.verify(&ad, &c.signatures[i].into())
                .map_err(|_| Reject::ActionSignature(i))?;
        }
        binding_key(e)?
            .verify(&ad, &c.binding.into())
            .map_err(|_| Reject::BindingSignature)?;
        direct_proof(e, &c.proof, vk)?;
        Ok(Verified {
            effects: c.effects,
            tid: transaction_id(bytes),
        })
    }
}
