//! Public native protected escrow proofs over the maintained monetary relation.
//! Immutable verification establishes exact bytes and predicates; committed
//! backing, time, unspentness and signing obligations belong to common admission.
use crate::{
    Id, Reader, Reject, Result,
    circuit::{Config, Note, Payment, Spend},
    digest,
    note::{self, FieldBytes, INPUTS, OUTPUTS, Opening},
    operation::{AdmissionPolicy, Body, Candidate, Context, Kind},
    proof::{Membership, SpendWitness},
};
use ff::Field;
use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner},
    plonk::{
        Circuit, ConstraintSystem, Error, ProvingKey, SingleVerifier, VerifyingKey, create_proof,
        keygen_pk, keygen_vk, verify_proof,
    },
    poly::commitment::Params,
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};
use pasta_curves::{Fp, vesta};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::{io::Cursor, sync::Arc};
use zeroize::Zeroizing;

pub(crate) const INTENT_TAG: u64 = 0x4e414d20;
pub(crate) const ESCROW_TAG: u64 = 0x4e414d21;
pub(crate) const CONSUME_TAG: u64 = 0x4e414d22;
pub const K: u32 = 15;
pub const MAX_STATEMENT: usize = 1024;
/// Exact private intent1 encoding length; the existing digest grammar is unchanged.
pub const NATIVE_INTENT_LEN: usize = 440;
const OPENING_DOMAIN: &[u8] = b"NAM-swap-opening1";
pub const ESCROW_OPENING_LEN: usize = 17 + NATIVE_INTENT_LEN + 32;
/// Shared with the canonical native protobuf Timestamp domain.
pub const MAX_REFUND_SECONDS: u64 = 253_402_300_799;
pub const LAYOUT: &[u8] = b"NAM/native-swap-v2:depth32:in3:out7:u64:asset128x2;monetary23,I,C,N,fixed_branch,context128x2,native128x2,refund64,condition128x2;body-intent;slot-nf-sorted-union;nonzero-output-order;private-u64-cap-difference;late-claims;Poseidon22/3/2;SHA256-public-preimage32;Blake2b-Challenge255";

/// All enforced fields, plus exact opaque references compared at the S01 adapter.
/// Asset/principal/beneficiaries/opening stay out of public component bytes. The
/// verifier expectation is retained private approval data, not a terms digest.
#[derive(Clone, PartialEq, Eq)]
pub struct NativeIntent {
    pub context: Context,
    pub terms: Id,
    pub nonce: Id,
    pub asset: Id,
    pub principal: u64,
    pub claim_owner: FieldBytes,
    pub refund_owner: FieldBytes,
    pub condition: Id,
    pub refund_after: u64,
    pub funding_fee_cap: u64,
    pub claim_fee_cap: u64,
    pub refund_fee_cap: u64,
    pub native_bindings: Id,
    pub external_bindings: Id,
}
impl NativeIntent {
    pub fn validate(&self) -> Result<()> {
        if self.principal == 0
            || self.claim_owner.is_zero()
            || self.refund_owner.is_zero()
            || self.terms == [0; 32]
            || self.nonce == [0; 32]
            || self.condition == [0; 32]
            || self.refund_after > MAX_REFUND_SECONDS
        {
            return Err(Reject::Bounds);
        }
        Ok(())
    }
    /// Fixed v1 bytes: domain, four context IDs; terms,nonce,asset; principal LE;
    /// canonical owner fields LE; condition; refund/caps LE; native/external refs.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut b = b"NAM-swap-intent1".to_vec();
        for id in [
            self.context.bootstrap,
            self.context.genesis,
            self.context.proof,
            self.context.policy,
            self.terms,
            self.nonce,
            self.asset,
        ] {
            b.extend(id);
        }
        b.extend(self.principal.to_le_bytes());
        b.extend(self.claim_owner.bytes());
        b.extend(self.refund_owner.bytes());
        b.extend(self.condition);
        for n in [
            self.refund_after,
            self.funding_fee_cap,
            self.claim_fee_cap,
            self.refund_fee_cap,
        ] {
            b.extend(n.to_le_bytes());
        }
        b.extend(self.native_bindings);
        b.extend(self.external_bindings);
        Ok(b)
    }
    /// Structural private decoder only. Callers must independently bind the
    /// result to authenticated approval and the selected native environment.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != NATIVE_INTENT_LEN {
            return Err(Reject::Encoding);
        }
        let mut r = Reader::new(bytes);
        if r.array::<16>()? != *b"NAM-swap-intent1" {
            return Err(Reject::Encoding);
        }
        let intent = Self {
            context: Context {
                bootstrap: r.array()?,
                genesis: r.array()?,
                proof: r.array()?,
                policy: r.array()?,
            },
            terms: r.array()?,
            nonce: r.array()?,
            asset: r.array()?,
            principal: r.u64()?,
            claim_owner: FieldBytes::new(r.array()?)?,
            refund_owner: FieldBytes::new(r.array()?)?,
            condition: r.array()?,
            refund_after: r.u64()?,
            funding_fee_cap: r.u64()?,
            claim_fee_cap: r.u64()?,
            refund_fee_cap: r.u64()?,
            native_bindings: r.array()?,
            external_bindings: r.array()?,
        };
        r.end()?;
        if intent.encode()? != bytes {
            return Err(Reject::Encoding);
        }
        Ok(intent)
    }
    /// Decode only within the independently selected current native context.
    pub fn decode_checked(bytes: &[u8], context: &Context, native_bindings: Id) -> Result<Self> {
        let intent = Self::decode(bytes)?;
        if &intent.context != context || intent.native_bindings != native_bindings {
            return Err(Reject::Context);
        }
        Ok(intent)
    }
    pub fn digest(&self) -> Result<Id> {
        Ok(digest(b"NAM/swap-intent", &[&self.encode()?]))
    }
    pub(crate) fn fields(&self) -> [Fp; 21] {
        let context = note::asset_limbs(self.context.identity());
        let terms = note::asset_limbs(self.terms);
        let nonce = note::asset_limbs(self.nonce);
        let asset = note::asset_limbs(self.asset);
        let condition = note::asset_limbs(self.condition);
        let native = note::asset_limbs(self.native_bindings);
        let external = note::asset_limbs(self.external_bindings);
        [
            context[0],
            context[1],
            terms[0],
            terms[1],
            nonce[0],
            nonce[1],
            asset[0],
            asset[1],
            Fp::from(self.principal),
            self.claim_owner.field(),
            self.refund_owner.field(),
            condition[0],
            condition[1],
            Fp::from(self.refund_after),
            Fp::from(self.funding_fee_cap),
            Fp::from(self.claim_fee_cap),
            Fp::from(self.refund_fee_cap),
            native[0],
            native[1],
            external[0],
            external[1],
        ]
    }
    pub fn commitment(&self) -> Result<FieldBytes> {
        self.validate()?;
        let mut fields = [Fp::ZERO; 22];
        fields[0] = Fp::from(INTENT_TAG);
        fields[1..].copy_from_slice(&self.fields());
        Ok(FieldBytes::from_field(note::hash(fields)))
    }
    fn fee_cap(&self, branch: Branch) -> u64 {
        match branch {
            Branch::Funding => self.funding_fee_cap,
            Branch::Claim => self.claim_fee_cap,
            Branch::Refund => self.refund_fee_cap,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Branch {
    Funding = 1,
    Claim = 2,
    Refund = 3,
}
impl Branch {
    fn read(n: u8) -> Result<Self> {
        match n {
            1 => Ok(Self::Funding),
            2 => Ok(Self::Claim),
            3 => Ok(Self::Refund),
            _ => Err(Reject::Encoding),
        }
    }
    pub(crate) fn index(self) -> usize {
        self as usize - 1
    }
}
/// Private retained protected opening; no Debug or public serialization.
#[derive(Clone)]
pub struct EscrowOpening {
    intent: NativeIntent,
    rho: FieldBytes,
}
impl EscrowOpening {
    pub fn new(intent: NativeIntent) -> Result<Self> {
        intent.validate()?;
        Ok(Self {
            intent,
            rho: FieldBytes::from_field(Fp::random(&mut UnwrapErr(SysRng))),
        })
    }
    /// Private material for the encrypted owner/archive or checked participant
    /// handoff only. The exact original rho is retained, never regenerated.
    pub fn encode_private(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(ESCROW_OPENING_LEN));
        bytes.extend(OPENING_DOMAIN);
        bytes.extend(self.intent.encode()?);
        bytes.extend(self.rho.bytes());
        Ok(bytes)
    }
    /// The expected intent and C/N must come from the authenticated retained
    /// trade/command association, not from this opening packet. Full intent
    /// equality includes terms, beneficiaries, native context and all fee caps.
    pub fn decode_private(
        bytes: &[u8],
        expected_intent: &NativeIntent,
        expected_commitment: FieldBytes,
        expected_consumption: FieldBytes,
    ) -> Result<Self> {
        if bytes.len() != ESCROW_OPENING_LEN || !bytes.starts_with(OPENING_DOMAIN) {
            return Err(Reject::Encoding);
        }
        let split = OPENING_DOMAIN.len() + NATIVE_INTENT_LEN;
        let intent = NativeIntent::decode_checked(
            &bytes[OPENING_DOMAIN.len()..split],
            &expected_intent.context,
            expected_intent.native_bindings,
        )?;
        if &intent != expected_intent || intent.digest()? != expected_intent.digest()? {
            return Err(Reject::Authorization);
        }
        let opening = Self {
            intent,
            rho: FieldBytes::new(bytes[split..].try_into().map_err(|_| Reject::Encoding)?)?,
        };
        if opening.commitment()? != expected_commitment
            || opening.consumption()? != expected_consumption
        {
            return Err(Reject::Authorization);
        }
        Ok(opening)
    }
    pub fn intent(&self) -> &NativeIntent {
        &self.intent
    }
    pub fn commitment(&self) -> Result<FieldBytes> {
        Ok(FieldBytes::from_field(note::hash([
            Fp::from(ESCROW_TAG),
            self.intent.commitment()?.field(),
            self.rho.field(),
        ])))
    }
    pub fn consumption(&self) -> Result<FieldBytes> {
        Ok(FieldBytes::from_field(note::hash([
            Fp::from(CONSUME_TAG),
            self.commitment()?.field(),
        ])))
    }
    fn note(&self) -> Note {
        Note {
            active: Fp::ONE,
            asset: note::asset_limbs(self.intent.asset),
            amount: Fp::from(self.intent.principal),
            owner: Fp::ZERO,
            rho: self.rho.field(),
        }
    }
}
/// Fixed branch is part of the compiled key, never a witness toggle.
#[derive(Clone)]
pub(crate) struct CircuitWitness {
    pub(crate) intent: NativeIntent,
    pub(crate) rho: Fp,
    pub(crate) branch: Branch,
}
#[derive(Clone)]
struct ComponentCircuit {
    payment: Payment,
    escrow: CircuitWitness,
}
impl Circuit<Fp> for ComponentCircuit {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;
    fn without_witnesses(&self) -> Self {
        let mut c = self.clone();
        c.payment.unknown = true;
        c
    }
    fn configure(m: &mut ConstraintSystem<Fp>) -> Config {
        Payment::configure(m)
    }
    fn synthesize(&self, c: Config, l: impl Layouter<Fp>) -> std::result::Result<(), Error> {
        self.payment.synthesize_component(c, l, Some(&self.escrow))
    }
}
fn placeholder(branch: Branch) -> ComponentCircuit {
    ComponentCircuit {
        payment: crate::proof::empty(),
        escrow: CircuitWitness {
            intent: NativeIntent {
                context: Context {
                    bootstrap: [0; 32],
                    genesis: [0; 32],
                    proof: [0; 32],
                    policy: [0; 32],
                },
                terms: [1; 32],
                nonce: [2; 32],
                asset: [0; 32],
                principal: 1,
                claim_owner: FieldBytes::from_field(Fp::ONE),
                refund_owner: FieldBytes::from_field(Fp::ONE),
                condition: [3; 32],
                refund_after: 1,
                funding_fee_cap: 1,
                claim_fee_cap: 1,
                refund_fee_cap: 1,
                native_bindings: [0; 32],
                external_bindings: [0; 32],
            },
            rho: Fp::ZERO,
            branch,
        },
    }
}
/// Trusted current compiled artifacts. Ordinary NAM identity is retained as the
/// context proof ID; component profile is additional and cannot replace it.
pub struct Artifacts {
    params: Params<vesta::Affine>,
    vks: [VerifyingKey<vesta::Affine>; 3],
    identity: Id,
    source: Id,
    nam: Arc<crate::proof::Artifacts>,
}
impl Artifacts {
    pub fn derive() -> Result<Self> {
        Self::with_nam(Arc::new(crate::proof::Artifacts::derive()?))
    }
    pub fn shared(nam: Arc<crate::proof::Artifacts>) -> Result<Arc<Self>> {
        static SHARED: std::sync::OnceLock<std::sync::Mutex<Option<Arc<Artifacts>>>> =
            std::sync::OnceLock::new();
        let mut slot = SHARED
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| Reject::Artifact)?;
        if let Some(a) = slot.as_ref() {
            if a.nam.identity() == nam.identity() {
                return Ok(a.clone());
            }
        }
        let a = Arc::new(Self::with_nam(nam)?);
        *slot = Some(a.clone());
        Ok(a)
    }
    fn with_nam(nam: Arc<crate::proof::Artifacts>) -> Result<Self> {
        let params = Params::new(K);
        let mut keys = Vec::new();
        for b in [Branch::Funding, Branch::Claim, Branch::Refund] {
            keys.push(keygen_vk(&params, &placeholder(b)).map_err(|_| Reject::Artifact)?);
        }
        let vks: [VerifyingKey<vesta::Affine>; 3] =
            keys.try_into().map_err(|_| Reject::Artifact)?;
        let source = digest(
            b"NAM/swap-source",
            &[
                include_bytes!("swap.rs"),
                include_bytes!("circuit.rs"),
                include_bytes!("proof.rs"),
                include_bytes!("note.rs"),
                include_bytes!("operation.rs"),
                include_bytes!("lib.rs"),
                include_bytes!("supply.rs"),
                include_bytes!("../Cargo.toml"),
                include_bytes!("../../../Cargo.lock"),
                LAYOUT,
            ],
        );
        let mut parameter_bytes = Vec::new();
        params
            .write(&mut parameter_bytes)
            .map_err(|_| Reject::Artifact)?;
        let verifier_bytes =
            format!("{:?}", vks.iter().map(|v| v.pinned()).collect::<Vec<_>>()).into_bytes();
        let identity = digest(
            b"NAM/swap-artifacts",
            &[&source, &parameter_bytes, &verifier_bytes],
        );
        Ok(Self {
            params,
            vks,
            identity,
            source,
            nam,
        })
    }
    pub fn identity(&self) -> Id {
        self.identity
    }
    pub fn source_identity(&self) -> Id {
        self.source
    }
    pub fn nam_artifacts(&self) -> Arc<crate::proof::Artifacts> {
        self.nam.clone()
    }
}
/// Canonical public statement. Actual asset/principal/owners/intent opening are
/// private; claim preimage and condition become public to the recipient/verifier.
#[derive(Clone, PartialEq, Eq)]
pub struct Statement {
    pub context: Id,
    pub profile: Id,
    pub native_bindings: Id,
    pub refund_after: u64,
    pub intent: FieldBytes,
    pub branch: Branch,
    pub root: FieldBytes,
    pub escrow: FieldBytes,
    pub consumption: FieldBytes,
    pub fee: u64,
    pub nullifiers: Vec<FieldBytes>,
    pub outputs: Vec<FieldBytes>,
    pub preimage: Option<Id>,
}
impl Statement {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.refund_after > MAX_REFUND_SECONDS
            || self.intent.is_zero()
            || self.escrow.is_zero()
            || self.consumption.is_zero()
        {
            return Err(Reject::Bounds);
        }
        if self.nullifiers.is_empty()
            || self.nullifiers.len() > INPUTS
            || self.outputs.is_empty()
            || self.outputs.len() > OUTPUTS
            || (self.branch == Branch::Claim) != self.preimage.is_some()
        {
            return Err(Reject::Shape);
        }
        for (is_output, group) in [(false, &self.nullifiers), (true, &self.outputs)] {
            let mut seen = std::collections::BTreeSet::new();
            for (i, x) in group.iter().enumerate() {
                if x.is_zero() {
                    if !(is_output && self.branch == Branch::Funding && i == 1 && group.len() > 2) {
                        return Err(Reject::Shape);
                    }
                } else if !seen.insert(x.bytes()) {
                    return Err(Reject::Shape);
                }
            }
        }
        if self.branch == Branch::Funding {
            if self.outputs[0] != self.escrow || self.nullifiers.contains(&self.consumption) {
                return Err(Reject::Shape);
            }
        } else if self.nullifiers[0] != self.consumption {
            return Err(Reject::Shape);
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut b = b"NAM-swap-stmt2".to_vec();
        b.extend(self.context);
        b.extend(self.profile);
        b.extend(self.native_bindings);
        b.extend(self.refund_after.to_le_bytes());
        b.extend(self.intent.bytes());
        b.push(self.branch as u8);
        b.extend(self.root.bytes());
        b.extend(self.escrow.bytes());
        b.extend(self.consumption.bytes());
        b.extend(self.fee.to_le_bytes());
        b.push(self.nullifiers.len() as u8);
        for x in &self.nullifiers {
            b.extend(x.bytes());
        }
        b.push(self.outputs.len() as u8);
        for x in &self.outputs {
            b.extend(x.bytes());
        }
        if let Some(x) = self.preimage {
            b.extend(x);
        }
        Ok(b)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if r.array::<14>()? != *b"NAM-swap-stmt2" {
            return Err(Reject::Encoding);
        }
        let context = r.array()?;
        let profile = r.array()?;
        let native_bindings = r.array()?;
        let refund_after = r.u64()?;
        let intent = FieldBytes::new(r.array()?)?;
        let branch = Branch::read(r.byte()?)?;
        let root = FieldBytes::new(r.array()?)?;
        let escrow = FieldBytes::new(r.array()?)?;
        let consumption = FieldBytes::new(r.array()?)?;
        let fee = r.u64()?;
        let n = r.byte()? as usize;
        if n > INPUTS {
            return Err(Reject::Shape);
        }
        let mut nullifiers = Vec::new();
        for _ in 0..n {
            nullifiers.push(FieldBytes::new(r.array()?)?);
        }
        let n = r.byte()? as usize;
        if n > OUTPUTS {
            return Err(Reject::Shape);
        }
        let mut outputs = Vec::new();
        for _ in 0..n {
            outputs.push(FieldBytes::new(r.array()?)?);
        }
        let preimage = if branch == Branch::Claim {
            Some(r.array()?)
        } else {
            None
        };
        r.end()?;
        let s = Self {
            context,
            profile,
            native_bindings,
            refund_after,
            intent,
            branch,
            root,
            escrow,
            consumption,
            fee,
            nullifiers,
            outputs,
            preimage,
        };
        if s.encode()? != bytes {
            return Err(Reject::Encoding);
        }
        Ok(s)
    }
    pub(crate) fn public(&self, native_intent: Id) -> Result<Vec<Fp>> {
        let mut v = vec![self.root.field(), Fp::from(self.fee)];
        v.extend((0..INPUTS).map(|i| self.nullifiers.get(i).map_or(Fp::ZERO, |x| x.field())));
        v.extend((0..OUTPUTS).map(|i| self.outputs.get(i).map_or(Fp::ZERO, |x| x.field())));
        v.extend(note::asset_limbs(native_intent));
        v.extend([Fp::ZERO; 9]);
        v.extend([
            self.intent.field(),
            self.escrow.field(),
            self.consumption.field(),
            Fp::from(self.branch as u64),
        ]);
        v.extend(note::asset_limbs(self.context));
        v.extend(note::asset_limbs(self.native_bindings));
        v.push(Fp::from(self.refund_after));
        let condition = self
            .preimage
            .map(|p| {
                use sha2::{Digest, Sha256};
                <Id>::from(Sha256::digest(p))
            })
            .unwrap_or([0; 32]);
        v.extend(note::asset_limbs(condition));
        Ok(v)
    }
    /// Canonical projection: slot order is proof-owned; native nullifiers are
    /// sorted unique, while nonzero outputs preserve their original order.
    /// The explicit policy is selected before proving and joins the complete
    /// body intent; it does not change the escrow or private trade grammar.
    pub fn body(&self, context: Context, admission: AdmissionPolicy) -> Result<Body> {
        if admission == AdmissionPolicy::ThroughHeight(0) {
            return Err(Reject::Shape);
        }
        let mut nullifiers = self.nullifiers.clone();
        nullifiers.sort_by_key(|n| n.bytes());
        Ok(Body {
            admission,
            context,
            root: self.root,
            nullifiers,
            outputs: self
                .outputs
                .iter()
                .filter(|x| !x.is_zero())
                .copied()
                .collect(),
            fee: self.fee,
            kind: Kind::Swap {
                statement: self.encode()?,
            },
        })
    }
    pub(crate) fn check_body(&self, body: &Body, admission: AdmissionPolicy) -> Result<()> {
        if self.context != body.context.identity()
            || self.body(body.context.clone(), admission)? != *body
        {
            return Err(Reject::Context);
        }
        Ok(())
    }
}
pub struct Prover {
    artifacts: Arc<Artifacts>,
    keys: [ProvingKey<vesta::Affine>; 3],
}
impl Prover {
    pub fn new(artifacts: Arc<Artifacts>) -> Result<Self> {
        let mut keys = Vec::new();
        for branch in [Branch::Funding, Branch::Claim, Branch::Refund] {
            keys.push(
                keygen_pk(
                    &artifacts.params,
                    artifacts.vks[branch.index()].clone(),
                    &placeholder(branch),
                )
                .map_err(|_| Reject::Artifact)?,
            );
        }
        Ok(Self {
            artifacts,
            keys: keys.try_into().map_err(|_| Reject::Artifact)?,
        })
    }
    /// One principal input (with optional principal change), at most two separate
    /// CEC fee inputs, protected output and at most five CEC fee-change outputs.
    pub fn fund(
        &self,
        admission: AdmissionPolicy,
        escrow: &EscrowOpening,
        principal: SpendWitness,
        fee_inputs: Vec<SpendWitness>,
        principal_change: Option<Opening>,
        fee_change: &[Opening],
        fee: u64,
    ) -> Result<Candidate> {
        if fee_inputs.len() > 2 || fee_change.len() > 5 {
            return Err(Reject::Shape);
        }
        let root = principal.root()?;
        let mut payment = crate::proof::empty();
        payment.unknown = false;
        assign_spend(&mut payment, 0, &principal)?;
        for (i, input) in fee_inputs.iter().enumerate() {
            assign_spend(&mut payment, i + 1, input)?;
            if input.root()? != root {
                return Err(Reject::Context);
            }
        }
        payment.outputs[0] = escrow.note();
        if let Some(change) = principal_change {
            change.validate()?;
            payment.outputs[1] = crate::proof::circuit_note(&change);
        }
        for (i, change) in fee_change.iter().enumerate() {
            change.validate()?;
            payment.outputs[i + 2] = crate::proof::circuit_note(change);
        }
        self.prove(admission, escrow, Branch::Funding, root, payment, fee, None)
    }
    /// Third parties may trigger the fixed beneficiary payout; no negotiation,
    /// viewing key or preimage permits redirecting or spending another output.
    pub fn resolve(
        &self,
        admission: AdmissionPolicy,
        escrow: &EscrowOpening,
        branch: Branch,
        membership: Membership,
        fee_inputs: Vec<SpendWitness>,
        payout: &Opening,
        fee_change: &[Opening],
        fee: u64,
        preimage: Option<Id>,
    ) -> Result<Candidate> {
        if branch == Branch::Funding || fee_inputs.len() > 2 || fee_change.len() > 6 {
            return Err(Reject::Shape);
        }
        payout.validate()?;
        let root = membership.root(escrow.commitment()?);
        let mut payment = crate::proof::empty();
        payment.unknown = false;
        payment.inputs[0] = Spend {
            note: escrow.note(),
            secret: Fp::ZERO,
            siblings: membership.siblings.map(FieldBytes::field),
            right: std::array::from_fn(|l| Fp::from(((membership.position >> l) & 1) as u64)),
        };
        for (i, input) in fee_inputs.iter().enumerate() {
            if input.root()? != root {
                return Err(Reject::Context);
            }
            assign_spend(&mut payment, i + 1, input)?;
        }
        payment.outputs[0] = crate::proof::circuit_note(payout);
        for (i, out) in fee_change.iter().enumerate() {
            out.validate()?;
            payment.outputs[i + 1] = crate::proof::circuit_note(out);
        }
        self.prove(admission, escrow, branch, root, payment, fee, preimage)
    }
    fn prove(
        &self,
        admission: AdmissionPolicy,
        escrow: &EscrowOpening,
        branch: Branch,
        root: FieldBytes,
        payment: Payment,
        fee: u64,
        preimage: Option<Id>,
    ) -> Result<Candidate> {
        escrow.intent.validate()?;
        if escrow.intent.context.proof != self.artifacts.nam.identity() {
            return Err(Reject::Artifact);
        }
        if fee > escrow.intent.fee_cap(branch) {
            return Err(Reject::Bounds);
        }
        let (statement, circuit) = assemble(
            admission,
            escrow,
            branch,
            root,
            payment,
            fee,
            preimage,
            self.artifacts.identity,
        )?;
        let body = statement.body(escrow.intent.context.clone(), admission)?;
        let public = statement.public(body.intent()?)?;
        let mut transcript = Blake2bWrite::<_, _, Challenge255<_>>::init(Vec::new());
        create_proof(
            &self.artifacts.params,
            &self.keys[branch.index()],
            &[circuit],
            &[&[&public]],
            UnwrapErr(SysRng),
            &mut transcript,
        )
        .map_err(|_| Reject::Proof)?;
        let candidate = Candidate {
            body,
            proof: transcript.finalize(),
            signature: None,
        };
        candidate.encode()?;
        Ok(candidate)
    }
}
fn assemble(
    admission: AdmissionPolicy,
    escrow: &EscrowOpening,
    branch: Branch,
    root: FieldBytes,
    mut payment: Payment,
    fee: u64,
    preimage: Option<Id>,
    profile: Id,
) -> Result<(Statement, ComponentCircuit)> {
    payment.root = root.field();
    payment.fee = Fp::from(fee);
    payment.refresh_effects();
    if branch == Branch::Funding {
        payment.commitments[0] = escrow.commitment()?.field();
    } else {
        payment.nullifiers[0] = escrow.consumption()?.field();
    }
    // Preserve the optional principal-change slot as an explicit zero. This
    // single distinguished placeholder is canonical and constrained inactive.
    let mut outputs = payment
        .commitments
        .iter()
        .map(|x| FieldBytes::from_field(*x))
        .collect::<Vec<_>>();
    while outputs.last().is_some_and(|x| x.is_zero()) {
        outputs.pop();
    }
    let nullifiers = payment
        .nullifiers
        .iter()
        .take_while(|x| **x != Fp::ZERO)
        .map(|x| FieldBytes::from_field(*x))
        .collect();
    let statement = Statement {
        context: escrow.intent.context.identity(),
        profile,
        native_bindings: escrow.intent.native_bindings,
        refund_after: escrow.intent.refund_after,
        intent: escrow.intent.commitment()?,
        branch,
        root,
        escrow: escrow.commitment()?,
        consumption: escrow.consumption()?,
        fee,
        nullifiers,
        outputs,
        preimage,
    };
    let body = statement.body(escrow.intent.context.clone(), admission)?;
    let native_intent = body.intent()?;
    let public = statement.public(native_intent)?;
    payment.intent = note::asset_limbs(native_intent);
    let circuit = ComponentCircuit {
        payment,
        escrow: CircuitWitness {
            intent: escrow.intent.clone(),
            rho: escrow.rho.field(),
            branch,
        },
    };
    debug_assert_eq!(public.len(), 34);
    Ok((statement, circuit))
}
fn assign_spend(payment: &mut Payment, i: usize, input: &SpendWitness) -> Result<()> {
    payment.inputs[i] = Spend {
        note: crate::proof::circuit_note(&input.opening),
        secret: input.secret,
        siblings: input.membership.siblings.map(FieldBytes::field),
        right: std::array::from_fn(|l| Fp::from(((input.membership.position >> l) & 1) as u64)),
    };
    Ok(())
}
pub(crate) fn verify_native(
    body: &Body,
    proof: &[u8],
    nam: Arc<crate::proof::Artifacts>,
) -> Result<()> {
    let Kind::Swap { statement } = &body.kind else {
        return Err(Reject::Shape);
    };
    let s = Statement::decode(statement)?;
    s.check_body(body, body.admission)?;
    let a = Artifacts::shared(nam)?;
    if s.profile != a.identity {
        return Err(Reject::Artifact);
    }
    let public = s.public(body.intent()?)?;
    let mut reader = Cursor::new(proof);
    {
        let mut transcript = Blake2bRead::<_, _, Challenge255<_>>::init(&mut reader);
        verify_proof(
            &a.params,
            &a.vks[s.branch.index()],
            SingleVerifier::new(&a.params),
            &[&[&public]],
            &mut transcript,
        )
        .map_err(|_| Reject::Proof)?;
    }
    if reader.position() as usize != proof.len() {
        return Err(Reject::Proof);
    }
    Ok(())
}
/// Single binding grammar shared by trade approval and native descriptor checks.
pub fn native_bindings(
    network: Id,
    configuration: Id,
    suite: u32,
    profile: Id,
    engine_genesis: Id,
) -> Id {
    digest(
        b"CEC-SWAPS/native-bindings/v1",
        &[
            &network,
            &configuration,
            &suite.to_le_bytes(),
            &profile,
            &engine_genesis,
        ],
    )
}
#[cfg(test)]
#[path = "swap_tests.rs"]
mod tests;
