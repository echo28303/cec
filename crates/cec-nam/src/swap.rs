//! Protected escrow proof component only. No operation kind or ledger authority.
//! The caller supplies a separately approved immutable NativeIntent and trusted
//! root/time expectations. A fixture tree is never authenticated chain state.
use crate::{
    Id, Reader, Reject, Result,
    circuit::{Config, Note, Payment, Spend},
    digest,
    note::{self, FieldBytes, INPUTS, OUTPUTS, Opening},
    operation::Context,
    proof::{Membership, SpendWitness},
    put_bytes,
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

pub(crate) const INTENT_TAG: u64 = 0x4e414d20;
pub(crate) const ESCROW_TAG: u64 = 0x4e414d21;
pub(crate) const CONSUME_TAG: u64 = 0x4e414d22;
pub const K: u32 = 15;
pub const MAX_COMPONENT: usize = 68_000;
pub const LAYOUT:&[u8] = b"NAM/escrow-v1:depth32:in3:out7:u64:asset128x2;monetary20,intent,protected,consumption,fixed_branch;funding:principal-input0,protected-output0,principal-change1,CEC-fees-rest;resolution:protected-input0,payout-output0,CEC-fees-rest;Poseidon22/3/2;public-preimage32;Blake2b-Challenge255";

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
    fn index(self) -> usize {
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
        let nam = Arc::new(crate::proof::Artifacts::derive()?);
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
    fn validate(&self) -> Result<()> {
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
            if self.outputs[0] != self.escrow {
                return Err(Reject::Shape);
            }
        } else if self.nullifiers[0] != self.consumption {
            return Err(Reject::Shape);
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut b = b"NAM-swap-stmt1".to_vec();
        b.extend(self.context);
        b.extend(self.profile);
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
        if r.array::<14>()? != *b"NAM-swap-stmt1" {
            return Err(Reject::Encoding);
        }
        let context = r.array()?;
        let profile = r.array()?;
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
    fn public(&self) -> Result<Vec<Fp>> {
        let digest = digest(b"NAM/swap-statement", &[&self.encode()?]);
        let mut v = vec![self.root.field(), Fp::from(self.fee)];
        v.extend((0..INPUTS).map(|i| self.nullifiers.get(i).map_or(Fp::ZERO, |x| x.field())));
        v.extend((0..OUTPUTS).map(|i| self.outputs.get(i).map_or(Fp::ZERO, |x| x.field())));
        v.extend(note::asset_limbs(digest));
        v.extend([Fp::ZERO; 6]);
        v.extend([
            self.intent.field(),
            self.escrow.field(),
            self.consumption.field(),
            Fp::from(self.branch as u64),
        ]);
        Ok(v)
    }
}
/// Untrusted producer value. Only Verifier creates a VerifiedComponent.
pub struct Evidence {
    pub statement: Statement,
    pub proof: Vec<u8>,
}
impl Evidence {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.proof.is_empty() || self.proof.len() > crate::operation::MAX_PROOF {
            return Err(Reject::Proof);
        }
        let mut b = b"NAM-swap-proof1".to_vec();
        put_bytes(&mut b, &self.statement.encode()?)?;
        put_bytes(&mut b, &self.proof)?;
        if b.len() > MAX_COMPONENT {
            return Err(Reject::Bounds);
        }
        Ok(b)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_COMPONENT {
            return Err(Reject::Bounds);
        }
        let mut r = Reader::new(bytes);
        if r.array::<15>()? != *b"NAM-swap-proof1" {
            return Err(Reject::Encoding);
        }
        let statement = Statement::decode(&r.bytes(1024)?)?;
        let proof = r.bytes(crate::operation::MAX_PROOF)?;
        r.end()?;
        let e = Self { statement, proof };
        if e.encode()? != bytes {
            return Err(Reject::Encoding);
        }
        Ok(e)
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
        escrow: &EscrowOpening,
        principal: SpendWitness,
        fee_inputs: Vec<SpendWitness>,
        principal_change: Option<Opening>,
        fee_change: &[Opening],
        fee: u64,
    ) -> Result<Evidence> {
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
        self.prove(escrow, Branch::Funding, root, payment, fee, None)
    }
    /// Third parties may trigger the fixed beneficiary payout; no negotiation,
    /// viewing key or preimage permits redirecting or spending another output.
    pub fn resolve(
        &self,
        escrow: &EscrowOpening,
        branch: Branch,
        membership: Membership,
        fee_inputs: Vec<SpendWitness>,
        payout: &Opening,
        fee_change: &[Opening],
        fee: u64,
        preimage: Option<Id>,
    ) -> Result<Evidence> {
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
        self.prove(escrow, branch, root, payment, fee, preimage)
    }
    fn prove(
        &self,
        escrow: &EscrowOpening,
        branch: Branch,
        root: FieldBytes,
        payment: Payment,
        fee: u64,
        preimage: Option<Id>,
    ) -> Result<Evidence> {
        escrow.intent.validate()?;
        if escrow.intent.context.proof != self.artifacts.nam.identity() {
            return Err(Reject::Artifact);
        }
        if fee > escrow.intent.fee_cap(branch) {
            return Err(Reject::Bounds);
        }
        let (statement, circuit) = assemble(
            escrow,
            branch,
            root,
            payment,
            fee,
            preimage,
            self.artifacts.identity,
        )?;
        let public = statement.public()?;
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
        Ok(Evidence {
            statement,
            proof: transcript.finalize(),
        })
    }
}
fn assemble(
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
    let public = statement.public()?;
    payment.intent = note::asset_limbs(digest(b"NAM/swap-statement", &[&statement.encode()?]));
    let circuit = ComponentCircuit {
        payment,
        escrow: CircuitWitness {
            intent: escrow.intent.clone(),
            rho: escrow.rho.field(),
            branch,
        },
    };
    debug_assert_eq!(public.len(), 24);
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
/// Supplied by authenticated state in S03. Test callers must label fixture roots
/// and synthetic native times as expectations, never certificates or finality.
pub struct Expectations {
    pub root: FieldBytes,
    pub escrow: FieldBytes,
    pub branch: Branch,
    pub native_time: u64,
}
#[derive(Clone)]
pub struct VerifiedComponent(Arc<VerifiedInner>);
struct VerifiedInner {
    bytes: Arc<[u8]>,
    statement: Statement,
    identity: Id,
}
impl VerifiedComponent {
    pub fn bytes(&self) -> &[u8] {
        &self.0.bytes
    }
    pub fn statement(&self) -> &Statement {
        &self.0.statement
    }
    pub fn identity(&self) -> Id {
        self.0.identity
    }
}
pub struct Verifier {
    artifacts: Arc<Artifacts>,
    context: Context,
}
impl Verifier {
    pub fn new(context: Context, artifacts: Arc<Artifacts>) -> Result<Self> {
        if context.proof != artifacts.nam.identity() {
            return Err(Reject::Artifact);
        }
        Ok(Self { artifacts, context })
    }
    pub fn verify(
        &self,
        bytes: &[u8],
        intent: &NativeIntent,
        expected: &Expectations,
    ) -> Result<VerifiedComponent> {
        use sha2::{Digest, Sha256};
        intent.validate()?;
        let evidence = Evidence::decode(bytes)?;
        let s = &evidence.statement;
        if intent.context != self.context
            || s.context != self.context.identity()
            || s.profile != self.artifacts.identity
            || s.intent != intent.commitment()?
            || s.root != expected.root
            || s.escrow != expected.escrow
            || s.branch != expected.branch
        {
            return Err(Reject::Context);
        }
        if s.fee > intent.fee_cap(s.branch) {
            return Err(Reject::Bounds);
        }
        match s.branch {
            Branch::Funding => {}
            Branch::Claim => {
                if expected.native_time >= intent.refund_after
                    || <[u8; 32]>::from(Sha256::digest(s.preimage.ok_or(Reject::Encoding)?))
                        != intent.condition
                {
                    return Err(Reject::Authorization);
                }
            }
            Branch::Refund => {
                if expected.native_time < intent.refund_after {
                    return Err(Reject::Authorization);
                }
            }
        }
        let public = s.public()?;
        let mut reader = Cursor::new(&evidence.proof);
        {
            let mut transcript = Blake2bRead::<_, _, Challenge255<_>>::init(&mut reader);
            verify_proof(
                &self.artifacts.params,
                &self.artifacts.vks[s.branch.index()],
                SingleVerifier::new(&self.artifacts.params),
                &[&[&public]],
                &mut transcript,
            )
            .map_err(|_| Reject::Proof)?;
        }
        if reader.position() as usize != evidence.proof.len() {
            return Err(Reject::Proof);
        }
        Ok(VerifiedComponent(Arc::new(VerifiedInner {
            identity: digest(b"NAM/swap-component", &[bytes]),
            bytes: Arc::from(bytes),
            statement: evidence.statement,
        })))
    }
}
#[cfg(test)]
#[path = "swap_tests.rs"]
mod tests;
