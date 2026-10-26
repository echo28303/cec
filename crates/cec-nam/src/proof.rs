//! Complete immutable cryptographic evidence, with no ledger admission authority.
//! Context is supplied by authenticated configuration; artifacts derive only from
//! this compiled relation. Callers cannot supply a verifier key or checked effects.
use crate::{
    Id, Reject, Result,
    circuit::{self, Note, Payment, Spend},
    digest,
    note::{self, DEPTH, FieldBytes, INPUTS, OUTPUTS, Opening},
    operation::{Body, Candidate, Context, Kind},
};
use ff::Field;
use halo2_proofs::{
    plonk::{
        ProvingKey, SingleVerifier, VerifyingKey, create_proof, keygen_pk, keygen_vk, verify_proof,
    },
    poly::commitment::Params,
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};
use pasta_curves::{Fp, vesta};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::{collections::BTreeMap, io::Cursor, sync::Arc};

/// One fixed public-input interpretation; changes select a new compiled profile.
pub const LAYOUT: &[u8] = b"NAM/transfer:depth32:in3:out7:u64:asset128x2;root,fee,nf3,cm7,intent128x2,contribution;prefix-zero;Blake2b-Challenge255";

/// Deterministically derived public parameters and verifier for the compiled path.
/// No external material can appoint a different relation. Share this object and
/// Prover across operations; setup is deliberately separate from proving.
pub struct Artifacts {
    params: Params<vesta::Affine>,
    vk: VerifyingKey<vesta::Affine>,
    parameters: Vec<u8>,
    verifier: Vec<u8>,
    source: Id,
    identity: Id,
}
impl Artifacts {
    pub fn derive() -> Result<Self> {
        let params = Params::new(circuit::K);
        let vk = keygen_vk(&params, &empty()).map_err(|_| Reject::Artifact)?;
        let mut parameters = vec![];
        params
            .write(&mut parameters)
            .map_err(|_| Reject::Artifact)?;
        // This is the backend's own pinned representation used in its VK
        // transcript. The exact backend dependency lock is included below.
        let verifier = format!("{:?}", vk.pinned()).into_bytes();
        let source = digest(
            b"NAM/source",
            &[
                include_bytes!("circuit.rs"),
                include_bytes!("note.rs"),
                include_bytes!("operation.rs"),
                include_bytes!("proof.rs"),
                include_bytes!("../Cargo.toml"),
                include_bytes!("../../../Cargo.lock"),
                LAYOUT,
            ],
        );
        let identity = digest(b"NAM/artifacts", &[&source, &parameters, &verifier]);
        Ok(Self {
            params,
            vk,
            parameters,
            verifier,
            source,
            identity,
        })
    }
    pub fn identity(&self) -> Id {
        self.identity
    }
    pub fn source_identity(&self) -> Id {
        self.source
    }
    pub fn parameter_bytes(&self) -> &[u8] {
        &self.parameters
    }
    pub fn verifier_bytes(&self) -> &[u8] {
        &self.verifier
    }
    /// Validate a retained export against this trusted compiled derivation. These
    /// bytes are never deserialized into an attacker-selected key/parameters.
    pub fn check_material(&self, parameters: &[u8], verifier: &[u8]) -> Result<()> {
        if parameters != self.parameters || verifier != self.verifier {
            return Err(Reject::Artifact);
        }
        Ok(())
    }
}

/// Merkle path over current commitments, not authenticated inclusion evidence.
#[derive(Clone)]
pub struct Membership {
    pub position: u32,
    pub siblings: [FieldBytes; DEPTH],
}
impl Membership {
    pub fn root(&self, commitment: FieldBytes) -> FieldBytes {
        let mut node = commitment.field();
        for (level, sibling) in self.siblings.iter().enumerate() {
            let (left, right) = if (self.position >> level) & 1 == 0 {
                (node, sibling.field())
            } else {
                (sibling.field(), node)
            };
            node = note::tree_hash(level, left, right);
        }
        FieldBytes::from_field(node)
    }
}
/// Small direct current-tree constructor reusable by genesis assembly/tests.
/// Its root is not accepted state. S05 authenticates and installs the whole tree.
pub struct NoteTree {
    levels: Vec<Vec<Fp>>,
    empty: [Fp; DEPTH],
}
impl NoteTree {
    pub fn new(commitments: &[FieldBytes]) -> Result<Self> {
        if commitments.is_empty() || commitments.len() as u64 > (1u64 << DEPTH) {
            return Err(Reject::Bounds);
        }
        let mut seen = std::collections::BTreeSet::new();
        for cm in commitments {
            if cm.is_zero() || !seen.insert(cm.bytes()) {
                return Err(Reject::Shape);
            }
        }
        let mut levels = vec![commitments.iter().map(|cm| cm.field()).collect::<Vec<_>>()];
        let mut empty = [Fp::ZERO; DEPTH];
        for level in 0..DEPTH {
            if level > 0 {
                empty[level] = note::tree_hash(level - 1, empty[level - 1], empty[level - 1]);
            }
            let nodes = &levels[level];
            let parents = nodes
                .chunks(2)
                .map(|pair| note::tree_hash(level, pair[0], *pair.get(1).unwrap_or(&empty[level])))
                .collect();
            levels.push(parents);
        }
        Ok(Self { levels, empty })
    }
    pub fn root(&self) -> FieldBytes {
        FieldBytes::from_field(self.levels[DEPTH][0])
    }
    pub fn membership(&self, position: u32) -> Result<Membership> {
        if position as usize >= self.levels[0].len() {
            return Err(Reject::Bounds);
        }
        Ok(Membership {
            position,
            siblings: std::array::from_fn(|level| {
                FieldBytes::from_field(
                    self.levels[level]
                        .get(((position as usize) >> level) ^ 1)
                        .copied()
                        .unwrap_or(self.empty[level]),
                )
            }),
        })
    }
}
/// Private owned spending witness. No Debug/serialization; no ledger capability.
/// As with upstream circuit field temporaries, compiler copies are not erased.
pub struct SpendWitness {
    opening: Opening,
    secret: Fp,
    membership: Membership,
}
impl SpendWitness {
    pub fn new(opening: Opening, secret: Fp, membership: Membership) -> Result<Self> {
        opening.nullifier(secret)?;
        Ok(Self {
            opening,
            secret,
            membership,
        })
    }
    pub fn nullifier(&self) -> Result<FieldBytes> {
        self.opening.nullifier(self.secret)
    }
    pub fn root(&self) -> Result<FieldBytes> {
        Ok(self.membership.root(self.opening.commitment()?))
    }
}

/// The only operations accepted by this monetary relation. Supply operations
/// have no mint/burn/skip-membership mode in this verifier.
#[derive(Clone)]
pub enum TransferKind {
    Payment,
    Contribution { target: Id, exclusion: Id },
}
impl TransferKind {
    fn kind(&self) -> Kind {
        match self {
            Self::Payment => Kind::Transfer,
            Self::Contribution { target, exclusion } => Kind::FeeContribution {
                target: *target,
                exclusion: *exclusion,
            },
        }
    }
}

pub struct Prover {
    artifacts: Arc<Artifacts>,
    pk: ProvingKey<vesta::Affine>,
}
impl Prover {
    pub fn new(artifacts: Arc<Artifacts>) -> Result<Self> {
        let pk = keygen_pk(&artifacts.params, artifacts.vk.clone(), &empty())
            .map_err(|_| Reject::Artifact)?;
        Ok(Self { artifacts, pk })
    }
    /// Produces final proof-bearing canonical bytes directly. The proof of
    /// knowledge authorizes the full intent; no temporary upstream signature.
    /// Producer output is unverified until Verifier::verify accepts these bytes.
    pub fn build(
        &self,
        context: &Context,
        kind: TransferKind,
        inputs: Vec<SpendWitness>,
        outputs: &[Opening],
        fee: u64,
    ) -> Result<Vec<u8>> {
        if context.proof != self.artifacts.identity() {
            return Err(Reject::Artifact);
        }
        let (body, payment) = prepare(context, kind, inputs, outputs, fee)?;
        let public = statement(&body)?;
        debug_assert_eq!(payment.public(), public);
        let mut transcript = Blake2bWrite::<_, _, Challenge255<_>>::init(vec![]);
        create_proof(
            &self.artifacts.params,
            &self.pk,
            &[payment],
            &[&[&public]],
            UnwrapErr(SysRng),
            &mut transcript,
        )
        .map_err(|_| Reject::Proof)?;
        Candidate {
            body,
            proof: transcript.finalize(),
            signature: None,
        }
        .encode()
    }
}
// Shared constructor mapping, also exercised by generated-output spending tests.
fn prepare(
    context: &Context,
    kind: TransferKind,
    mut inputs: Vec<SpendWitness>,
    outputs: &[Opening],
    fee: u64,
) -> Result<(Body, Payment)> {
    if inputs.is_empty() || inputs.len() > INPUTS || outputs.len() > OUTPUTS {
        return Err(Reject::Shape);
    }
    inputs.sort_by_key(|s| s.nullifier().expect("validated witness").bytes());
    let root = inputs[0].root()?;
    let mut balances = BTreeMap::<Id, (u128, u128)>::new();
    for input in &inputs {
        if input.root()? != root {
            return Err(Reject::Context);
        }
        let amount = &mut balances.entry(input.opening.asset).or_default().0;
        *amount = amount
            .checked_add(input.opening.amount as u128)
            .ok_or(Reject::Overflow)?;
    }
    for output in outputs {
        output.validate()?;
        let amount = &mut balances.entry(output.asset).or_default().1;
        *amount = amount
            .checked_add(output.amount as u128)
            .ok_or(Reject::Overflow)?;
    }
    balances.entry(note::NATIVE).or_default().1 += fee as u128;
    if balances.iter().any(|(asset, (i, o))| {
        i != o || (matches!(kind, TransferKind::Contribution { .. }) && *asset != note::NATIVE)
    }) {
        return Err(Reject::Bounds);
    }
    let body = Body {
        context: context.clone(),
        root,
        nullifiers: inputs
            .iter()
            .map(SpendWitness::nullifier)
            .collect::<Result<_>>()?,
        outputs: outputs
            .iter()
            .map(Opening::commitment)
            .collect::<Result<_>>()?,
        fee,
        kind: kind.kind(),
    };
    body.validate()?;
    let mut payment = empty();
    for (i, input) in inputs.iter().enumerate() {
        payment.inputs[i] = Spend {
            note: circuit_note(&input.opening),
            secret: input.secret,
            siblings: input.membership.siblings.map(FieldBytes::field),
            right: std::array::from_fn(|level| {
                Fp::from(((input.membership.position >> level) & 1) as u64)
            }),
        };
    }
    for (i, output) in outputs.iter().enumerate() {
        payment.outputs[i] = circuit_note(output);
    }
    payment.unknown = false;
    payment.root = root.field();
    payment.fee = Fp::from(fee);
    payment.intent = note::asset_limbs(body.intent()?);
    payment.contribution = Fp::from(u64::from(matches!(kind, TransferKind::Contribution { .. })));
    payment.refresh_effects();
    Ok((body, payment))
}
fn circuit_note(opening: &Opening) -> Note {
    Note {
        active: Fp::ONE,
        asset: note::asset_limbs(opening.asset),
        amount: Fp::from(opening.amount),
        owner: opening.owner.field(),
        rho: opening.rho.field(),
    }
}
fn empty() -> Payment {
    Payment {
        inputs: std::array::from_fn(|_| Spend {
            note: Note::default(),
            secret: Fp::ZERO,
            siblings: [Fp::ZERO; DEPTH],
            right: [Fp::ZERO; DEPTH],
        }),
        outputs: std::array::from_fn(|_| Note::default()),
        intent: [Fp::ZERO; 2],
        contribution: Fp::ZERO,
        fee: Fp::ZERO,
        root: Fp::ZERO,
        nullifiers: [Fp::ZERO; INPUTS],
        commitments: [Fp::ZERO; OUTPUTS],
        equality_override: None,
        unknown: true,
    }
}
fn statement(body: &Body) -> Result<Vec<Fp>> {
    body.validate()?;
    let contribution = match body.kind {
        Kind::Transfer => Fp::ZERO,
        Kind::FeeContribution { .. } => Fp::ONE,
        _ => return Err(Reject::Shape),
    };
    let mut public = vec![body.root.field(), Fp::from(body.fee)];
    public.extend((0..INPUTS).map(|i| body.nullifiers.get(i).map_or(Fp::ZERO, |n| n.field())));
    public.extend((0..OUTPUTS).map(|i| body.outputs.get(i).map_or(Fp::ZERO, |n| n.field())));
    public.extend(note::asset_limbs(body.intent()?));
    public.push(contribution);
    Ok(public)
}

/// Immutable successful result, inseparable from its exact candidate/context/kind.
/// There is no public constructor or mutable access. This is NOT finality,
/// unspentness, an accepted anchor, exclusion eligibility, or spendability.
#[derive(Clone)]
pub struct VerifiedTransfer(Arc<VerifiedInner>);
struct VerifiedInner {
    bytes: Arc<[u8]>,
    body: Body,
    identity: Id,
}
impl VerifiedTransfer {
    pub fn bytes(&self) -> &[u8] {
        &self.0.bytes
    }
    pub fn body(&self) -> &Body {
        &self.0.body
    }
    pub fn identity(&self) -> Id {
        self.0.identity
    }
    pub fn effects(&self) -> Effects<'_> {
        match &self.0.body.kind {
            Kind::Transfer => Effects::Payment {
                nullifiers: &self.0.body.nullifiers,
                outputs: &self.0.body.outputs,
                fee: self.0.body.fee,
            },
            Kind::FeeContribution { target, exclusion } => Effects::ConditionalContribution {
                nullifiers: &self.0.body.nullifiers,
                change: &self.0.body.outputs,
                offer: self.0.body.fee,
                target: *target,
                exclusion: *exclusion,
            },
            _ => unreachable!("only transfer kinds can be verified"),
        }
    }
}
/// A view of immutable evidence, not an independently applicable effect object.
pub enum Effects<'a> {
    Payment {
        nullifiers: &'a [FieldBytes],
        outputs: &'a [FieldBytes],
        fee: u64,
    },
    ConditionalContribution {
        nullifiers: &'a [FieldBytes],
        change: &'a [FieldBytes],
        offer: u64,
        target: Id,
        exclusion: Id,
    },
}

/// Synchronous immutable entry point for S05. No separate scheduler/cache or
/// state service. S05 can place this call in its existing bounded executor and
/// cache exact bytes + trusted context + artifact identity, rechecking state.
pub struct Verifier {
    context: Context,
    artifacts: Arc<Artifacts>,
}
impl Verifier {
    pub fn new(context: Context, artifacts: Arc<Artifacts>) -> Result<Self> {
        if context.proof != artifacts.identity() {
            return Err(Reject::Artifact);
        }
        Ok(Self { context, artifacts })
    }
    pub fn verify(&self, bytes: &[u8]) -> Result<VerifiedTransfer> {
        let candidate = Candidate::decode(bytes)?;
        if candidate.body.context != self.context {
            return Err(Reject::Context);
        }
        let public = statement(&candidate.body)?;
        let mut reader = Cursor::new(candidate.proof.as_slice());
        {
            let mut transcript = Blake2bRead::<_, _, Challenge255<_>>::init(&mut reader);
            verify_proof(
                &self.artifacts.params,
                &self.artifacts.vk,
                SingleVerifier::new(&self.artifacts.params),
                &[&[&public]],
                &mut transcript,
            )
            .map_err(|_| Reject::Proof)?;
        }
        if reader.position() as usize != candidate.proof.len() {
            return Err(Reject::Proof);
        }
        Ok(VerifiedTransfer(Arc::new(VerifiedInner {
            identity: candidate.identity()?,
            body: candidate.body,
            bytes: Arc::from(bytes),
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_proofs::dev::MockProver;
    #[test]
    fn constructed_output_reopens_and_spends_with_current_witness() {
        let sender = Fp::from(7);
        let recipient = Fp::from(8);
        let asset = [0xff; 32];
        let original = Opening::new(
            asset,
            u64::MAX,
            FieldBytes::from_field(note::owner(sender).unwrap()),
        )
        .unwrap();
        let tree = NoteTree::new(&[original.commitment().unwrap()]).unwrap();
        let input = SpendWitness::new(original, sender, tree.membership(0).unwrap()).unwrap();
        let output = Opening::new(
            asset,
            u64::MAX,
            FieldBytes::from_field(note::owner(recipient).unwrap()),
        )
        .unwrap();
        let context = Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        };
        let (body, payment) = prepare(
            &context,
            TransferKind::Payment,
            vec![input],
            &[output.clone()],
            0,
        )
        .unwrap();
        MockProver::run(circuit::K, &payment, vec![statement(&body).unwrap()])
            .unwrap()
            .assert_satisfied();
        let reopened = Opening::decode(&output.encode().unwrap()).unwrap();
        assert!(reopened.commitment().unwrap() == body.outputs[0]);
        let appended = NoteTree::new(&body.outputs).unwrap();
        let owned =
            SpendWitness::new(reopened, recipient, appended.membership(0).unwrap()).unwrap();
        let nf = owned.nullifier().unwrap();
        assert!(owned.root().unwrap() == appended.root());
        let next = Opening::new(
            asset,
            u64::MAX,
            FieldBytes::from_field(note::owner(sender).unwrap()),
        )
        .unwrap();
        let (next_body, next_payment) =
            prepare(&context, TransferKind::Payment, vec![owned], &[next], 0).unwrap();
        assert!(next_body.nullifiers[0] == nf);
        MockProver::run(
            circuit::K,
            &next_payment,
            vec![statement(&next_body).unwrap()],
        )
        .unwrap()
        .assert_satisfied();
        // This is a synthetic tree/constraint composition, never ledger acceptance.
    }
}
