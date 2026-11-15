//! Complete immutable cryptographic evidence, with no ledger admission authority.
//! Context is supplied by authenticated configuration; artifacts derive only from
//! this compiled relation. Callers cannot supply a verifier key or checked effects.
use crate::{
    Id, Reject, Result,
    circuit::{self, Note, Payment, Spend},
    digest,
    note::{self, DEPTH, FieldBytes, INPUTS, OUTPUTS, Opening},
    operation::{AdmissionPolicy, Body, Candidate, Context, Kind},
};
use ff::{Field, PrimeField};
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
pub const LAYOUT: &[u8] = b"NAM/monetary:depth32:in3:out7:u64:asset128x2:delta128;root,fee,nf3,cm7,intent128x2,cec_only,mint,burn,supply_asset128x2,supply_delta,stake_principal64,stake_owner_rho_blinded,stake_public_owner;prefix-zero:unique-effects:funded-controls-mint-claim-stake-v3;Blake2b-Challenge255";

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
                include_bytes!("lib.rs"),
                include_bytes!("supply.rs"),
                include_bytes!("proof.rs"),
                include_bytes!("swap.rs"),
                include_bytes!("vesting.rs"),
                include_bytes!("dpos/gadget.rs"),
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
    pub(crate) opening: Opening,
    pub(crate) secret: Fp,
    pub(crate) membership: Membership,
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

/// Ordinary monetary operations accepted alongside the explicit supply methods.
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
        self.build_with_admission(
            context,
            kind,
            inputs,
            outputs,
            fee,
            AdmissionPolicy::HistoricalNam2,
        )
    }
    /// Select the canonical admission policy before creating the ownership proof.
    /// Mutating this choice on completed bytes invalidates the proof's intent.
    pub fn build_with_admission(
        &self,
        context: &Context,
        kind: TransferKind,
        inputs: Vec<SpendWitness>,
        outputs: &[Opening],
        fee: u64,
        admission: AdmissionPolicy,
    ) -> Result<Vec<u8>> {
        if context.proof != self.artifacts.identity() {
            return Err(Reject::Artifact);
        }
        let (body, payment) = prepare_monetary_with_admission(
            context,
            kind.kind(),
            inputs,
            outputs,
            fee,
            None,
            admission,
        )?;
        self.prove(body, payment)?.encode()
    }
    /// One joined funded operation. Supply authority is deliberately separate:
    /// the caller signs the completed body AND proof before publication.
    pub fn funded(
        &self,
        context: &Context,
        kind: Kind,
        inputs: Vec<SpendWitness>,
        outputs: &[Opening],
        fee: u64,
        root: FieldBytes,
    ) -> Result<Candidate> {
        self.funded_with_admission(
            context,
            kind,
            inputs,
            outputs,
            fee,
            root,
            AdmissionPolicy::HistoricalNam2,
        )
    }
    /// Bind the selected policy into both monetary proof intent and the final
    /// control authorization message, including controls without a note proof.
    pub fn funded_with_admission(
        &self,
        context: &Context,
        kind: Kind,
        inputs: Vec<SpendWitness>,
        outputs: &[Opening],
        fee: u64,
        root: FieldBytes,
        admission: AdmissionPolicy,
    ) -> Result<Candidate> {
        if !matches!(
            kind,
            Kind::Register { .. }
                | Kind::Rotate { .. }
                | Kind::Mint { .. }
                | Kind::Burn { .. }
                | Kind::DposAdmin { .. }
        ) {
            return Err(Reject::Shape);
        }
        if context.proof != self.artifacts.identity() {
            return Err(Reject::Artifact);
        }
        if matches!(
            kind,
            Kind::Register { .. } | Kind::Rotate { .. } | Kind::DposAdmin { .. }
        ) && fee == 0
        {
            let body = Body {
                context: context.clone(),
                root: FieldBytes::from_field(Fp::ZERO),
                nullifiers: vec![],
                outputs: vec![],
                fee,
                admission,
                kind,
            };
            if !inputs.is_empty() || !outputs.is_empty() {
                return Err(Reject::Shape);
            }
            body.validate()?;
            return Ok(Candidate {
                body,
                proof: vec![],
                signature: None,
            });
        }
        let (body, payment) = prepare_monetary_with_admission(
            context,
            kind,
            inputs,
            outputs,
            fee,
            Some(root),
            admission,
        )?;
        self.prove(body, payment)
    }
    /// Bind the actual claim effect and independent liquid CEC funding to one
    /// completed intent. Claim backing/payout is never a funding input.
    pub fn fund_claim(
        &self,
        context: &Context,
        claim_artifacts: &crate::dpos::Artifacts,
        witness: &crate::dpos::Witness,
        inputs: Vec<SpendWitness>,
        change: &[Opening],
        fee: u64,
    ) -> Result<Candidate> {
        self.fund_claim_with_admission(
            context,
            claim_artifacts,
            witness,
            inputs,
            change,
            fee,
            AdmissionPolicy::HistoricalNam2,
        )
    }
    /// NAM3 claims carry explicit NoExpiration or ThroughHeight consent. The
    /// shielded owner proof binds the completed canonical intent through its
    /// Fiat-Shamir transcript, even when there is no liquid funding proof.
    /// Independent funding, when present, binds that same intent. Changing only
    /// the policy therefore requires a new owner proof, not a recomputed ID.
    pub fn fund_claim_with_admission(
        &self,
        context: &Context,
        claim_artifacts: &crate::dpos::Artifacts,
        witness: &crate::dpos::Witness,
        inputs: Vec<SpendWitness>,
        change: &[Opening],
        fee: u64,
        admission: AdmissionPolicy,
    ) -> Result<Candidate> {
        let statement = &witness.statement;
        if context.proof != self.artifacts.identity() || statement.nam_context != context.identity()
        {
            return Err(Reject::Context);
        }
        let kind = Kind::DposClaim {
            statement: statement.encode().map_err(|_| Reject::Encoding)?,
        };
        let principal = statement.principal_atoms().map_err(|_| Reject::Encoding)?;
        if principal > 0
            && inputs
                .iter()
                .any(|input| input.opening.owner != witness.output_claims()[0].owner())
        {
            return Err(Reject::Authorization);
        }
        let (body, funding) = if fee == 0 && principal == 0 {
            if !inputs.is_empty() || !change.is_empty() {
                return Err(Reject::Shape);
            }
            let mut nullifiers = statement.nullifiers.clone();
            nullifiers.sort_by_key(|n| n.bytes());
            let body = Body {
                context: context.clone(),
                root: statement.native_root,
                nullifiers,
                outputs: statement.payout_commitment.into_iter().collect(),
                fee,
                admission,
                kind,
            };
            body.validate()?;
            (body, vec![])
        } else {
            let (body, mut payment) = prepare_monetary_with_admission(
                context,
                kind,
                inputs,
                change,
                fee,
                Some(statement.native_root),
                admission,
            )?;
            if principal > 0 {
                payment.stake_blinding = witness.output_claims()[0].rho.field();
            }
            let candidate = self.prove(body, payment)?;
            (candidate.body, candidate.proof)
        };
        let evidence = claim_artifacts
            .prove_bound(witness, body.intent()?)
            .map_err(|_| Reject::Proof)?;
        Ok(Candidate {
            body,
            proof: encode_claim_proofs(&evidence.proof, &funding)?,
            signature: None,
        })
    }
    /// Build an unsigned proof-bearing mint. `root` is the current canonical
    /// anchor, even though mint has no inputs. Caller must authorize the final
    /// proof with the current issuer before Candidate::encode can succeed.
    pub fn mint(
        &self,
        context: &Context,
        root: FieldBytes,
        asset: Id,
        amount: u128,
        nonce: u64,
        outputs: &[Opening],
    ) -> Result<Candidate> {
        self.mint_with_admission(
            context,
            root,
            asset,
            amount,
            nonce,
            outputs,
            AdmissionPolicy::HistoricalNam2,
        )
    }
    /// NAM3 minting selects NoExpiration; finite user deadlines are unsupported.
    pub fn mint_with_admission(
        &self,
        context: &Context,
        root: FieldBytes,
        asset: Id,
        amount: u128,
        nonce: u64,
        outputs: &[Opening],
        admission: AdmissionPolicy,
    ) -> Result<Candidate> {
        let (body, payment) = prepare_monetary_with_admission(
            context,
            Kind::Mint {
                asset,
                amount,
                nonce,
            },
            vec![],
            outputs,
            0,
            Some(root),
            admission,
        )?;
        self.prove(body, payment)
    }
    /// Build a burn with real note ownership/membership and optional CEC fee.
    /// The unsigned result must receive current issuer authorization over
    /// authorization_message(), which includes this final proof, before encoding.
    pub fn burn(
        &self,
        context: &Context,
        asset: Id,
        amount: u128,
        nonce: u64,
        inputs: Vec<SpendWitness>,
        outputs: &[Opening],
        fee: u64,
    ) -> Result<Candidate> {
        self.burn_with_admission(
            context,
            asset,
            amount,
            nonce,
            inputs,
            outputs,
            fee,
            AdmissionPolicy::HistoricalNam2,
        )
    }
    /// NAM3 burning selects NoExpiration; finite user deadlines are unsupported.
    pub fn burn_with_admission(
        &self,
        context: &Context,
        asset: Id,
        amount: u128,
        nonce: u64,
        inputs: Vec<SpendWitness>,
        outputs: &[Opening],
        fee: u64,
        admission: AdmissionPolicy,
    ) -> Result<Candidate> {
        let (body, payment) = prepare_monetary_with_admission(
            context,
            Kind::Burn {
                asset,
                amount,
                nonce,
            },
            inputs,
            outputs,
            fee,
            None,
            admission,
        )?;
        self.prove(body, payment)
    }
    fn prove(&self, body: Body, payment: Payment) -> Result<Candidate> {
        if body.context.proof != self.artifacts.identity() {
            return Err(Reject::Artifact);
        }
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
        Ok(Candidate {
            body,
            proof: transcript.finalize(),
            signature: None,
        })
    }
}
// Shared constructor mapping, also exercised by generated-output spending tests.
#[cfg(test)]
fn prepare(
    context: &Context,
    kind: TransferKind,
    inputs: Vec<SpendWitness>,
    outputs: &[Opening],
    fee: u64,
) -> Result<(Body, Payment)> {
    prepare_monetary_with_admission(
        context,
        kind.kind(),
        inputs,
        outputs,
        fee,
        None,
        AdmissionPolicy::HistoricalNam2,
    )
}
fn prepare_monetary_with_admission(
    context: &Context,
    kind: Kind,
    mut inputs: Vec<SpendWitness>,
    outputs: &[Opening],
    fee: u64,
    mint_root: Option<FieldBytes>,
    admission: AdmissionPolicy,
) -> Result<(Body, Payment)> {
    if inputs.len() > INPUTS || outputs.len() > OUTPUTS {
        return Err(Reject::Shape);
    }
    inputs.sort_by_key(|s| s.nullifier().expect("validated witness").bytes());
    let root = match mint_root {
        Some(root) => root,
        None => inputs.first().ok_or(Reject::Shape)?.root()?,
    };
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
    match &kind {
        Kind::Mint { asset, amount, .. } => {
            let value = &mut balances.entry(*asset).or_default().0;
            *value = value.checked_add(*amount).ok_or(Reject::Overflow)?;
        }
        Kind::Burn { asset, amount, .. } => {
            let value = &mut balances.entry(*asset).or_default().1;
            *value = value.checked_add(*amount).ok_or(Reject::Overflow)?;
        }
        Kind::DposClaim { statement } => {
            let claim = crate::dpos::Statement::decode(statement).map_err(|_| Reject::Encoding)?;
            let principal = claim.principal_atoms().map_err(|_| Reject::Encoding)?;
            balances.entry(note::NATIVE).or_default().1 += u128::from(principal);
        }
        Kind::Swap { .. } => return Err(Reject::Shape),
        Kind::Transfer
        | Kind::FeeContribution { .. }
        | Kind::Register { .. }
        | Kind::Rotate { .. }
        | Kind::DposAdmin { .. } => {}
        _ => return Err(Reject::Shape),
    }
    if balances
        .iter()
        .any(|(asset, (i, o))| i != o || (cec_only(&kind) && *asset != note::NATIVE))
    {
        return Err(Reject::Bounds);
    }
    let mut body = Body {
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
        admission,
        kind,
    };
    if let Kind::DposClaim { statement } = &body.kind {
        let claim = crate::dpos::Statement::decode(statement).map_err(|_| Reject::Encoding)?;
        body.nullifiers.extend(&claim.nullifiers);
        body.nullifiers.sort_by_key(|n| n.bytes());
        if let Some(payout) = claim.payout_commitment {
            body.outputs.insert(0, payout);
        }
    }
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
    payment.contribution = Fp::from(u64::from(cec_only(&body.kind)));
    if let Kind::DposClaim { statement } = &body.kind {
        let claim = crate::dpos::Statement::decode(statement).map_err(|_| Reject::Encoding)?;
        payment.stake_principal = Fp::from(claim.principal_atoms().map_err(|_| Reject::Encoding)?);
        if payment.stake_principal != Fp::ZERO {
            payment.stake_public_owner = Fp::from(u64::from(claim.deposit_public_owner()));
            payment.stake_owner = claim.genesis_owner.field();
        }
    }
    match body.kind {
        Kind::Mint { asset, amount, .. } => {
            payment.mint = Fp::ONE;
            payment.supply_asset = note::asset_limbs(asset);
            payment.supply_delta = Fp::from_u128(amount);
        }
        Kind::Burn { asset, amount, .. } => {
            payment.burn = Fp::ONE;
            payment.supply_asset = note::asset_limbs(asset);
            payment.supply_delta = Fp::from_u128(amount);
        }
        _ => {}
    }
    payment.refresh_effects();
    Ok((body, payment))
}
pub(crate) fn circuit_note(opening: &Opening) -> Note {
    Note {
        active: Fp::ONE,
        asset: note::asset_limbs(opening.asset),
        amount: Fp::from(opening.amount),
        owner: opening.owner.field(),
        rho: opening.rho.field(),
    }
}
pub(crate) fn empty() -> Payment {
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
        mint: Fp::ZERO,
        burn: Fp::ZERO,
        supply_asset: [Fp::ZERO; 2],
        supply_delta: Fp::ZERO,
        fee: Fp::ZERO,
        stake_principal: Fp::ZERO,
        stake_owner: Fp::ZERO,
        stake_blinding: Fp::ZERO,
        stake_public_owner: Fp::ZERO,
        root: Fp::ZERO,
        nullifiers: [Fp::ZERO; INPUTS],
        commitments: [Fp::ZERO; OUTPUTS],
        equality_override: None,
        unknown: true,
    }
}
fn cec_only(kind: &Kind) -> bool {
    matches!(
        kind,
        Kind::FeeContribution { .. }
            | Kind::Register { .. }
            | Kind::Rotate { .. }
            | Kind::DposClaim { .. }
            | Kind::DposAdmin { .. }
    )
}

/// Current canonical claim proof frame, including the (possibly absent) separate
/// liquid-funding proof. No raw predecessor claim-proof reader is accepted.
pub fn encode_claim_proofs(claim: &[u8], funding: &[u8]) -> Result<Vec<u8>> {
    if claim.is_empty() {
        return Err(Reject::Proof);
    }
    let mut bytes = b"NAM-claim-proof2".to_vec();
    crate::put_bytes(&mut bytes, claim)?;
    crate::put_bytes(&mut bytes, funding)?;
    if bytes.len() > crate::operation::MAX_PROOF {
        return Err(Reject::Bounds);
    }
    Ok(bytes)
}
pub fn decode_claim_proofs(bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if bytes.len() > crate::operation::MAX_PROOF {
        return Err(Reject::Bounds);
    }
    let mut r = crate::Reader::new(bytes);
    if r.array::<16>()? != *b"NAM-claim-proof2" {
        return Err(Reject::Encoding);
    }
    let claim = r.bytes(crate::operation::MAX_PROOF)?;
    let funding = r.bytes(crate::operation::MAX_PROOF)?;
    r.end()?;
    if encode_claim_proofs(&claim, &funding)? != bytes {
        return Err(Reject::Encoding);
    }
    Ok((claim, funding))
}
fn statement(body: &Body) -> Result<Vec<Fp>> {
    body.validate()?;
    let (contribution, mint, burn, asset, delta) = match body.kind {
        Kind::Swap { .. } => return Err(Reject::Shape),
        Kind::Transfer => (0, 0, 0, note::NATIVE, 0),
        Kind::FeeContribution { .. }
        | Kind::Register { .. }
        | Kind::Rotate { .. }
        | Kind::DposClaim { .. }
        | Kind::DposAdmin { .. } => (1, 0, 0, note::NATIVE, 0),
        Kind::Mint { asset, amount, .. } => (0, 1, 0, asset, amount),
        Kind::Burn { asset, amount, .. } => (0, 0, 1, asset, amount),
        _ => return Err(Reject::Shape),
    };
    let claim = if let Kind::DposClaim { statement } = &body.kind {
        Some(crate::dpos::Statement::decode(statement).map_err(|_| Reject::Encoding)?)
    } else {
        None
    };
    let funding_nullifiers;
    let (nullifiers, outputs) = if let Some(claim) = &claim {
        funding_nullifiers = body.claim_funding_nullifiers(claim)?;
        (
            funding_nullifiers.as_slice(),
            body.claim_funding_outputs(claim)?,
        )
    } else {
        (body.nullifiers.as_slice(), body.outputs.as_slice())
    };
    let mut public = vec![body.root.field(), Fp::from(body.fee)];
    public.extend((0..INPUTS).map(|i| nullifiers.get(i).map_or(Fp::ZERO, |n| n.field())));
    public.extend((0..OUTPUTS).map(|i| outputs.get(i).map_or(Fp::ZERO, |n| n.field())));
    public.extend(note::asset_limbs(body.intent()?));
    public.extend([Fp::from(contribution), Fp::from(mint), Fp::from(burn)]);
    public.extend(note::asset_limbs(asset));
    public.push(Fp::from_u128(delta));
    let principal = claim
        .as_ref()
        .map_or(Ok(0), crate::dpos::Statement::principal_atoms)
        .map_err(|_| Reject::Encoding)?;
    public.push(Fp::from(principal));
    public.push(if principal > 0 {
        claim.as_ref().unwrap().genesis_owner.field()
    } else {
        Fp::ZERO
    });
    public.push(Fp::from(u64::from(
        claim
            .as_ref()
            .is_some_and(crate::dpos::Statement::deposit_public_owner),
    )));
    Ok(public)
}

/// Immutable successful result, inseparable from its exact candidate/context/kind.
/// There is no public constructor or mutable access. This is NOT finality,
/// unspentness, current issuer authorization, an accepted anchor, exclusion
/// eligibility, or spendability. Supply signatures require authenticated state.
#[derive(Clone)]
pub struct VerifiedOperation(Arc<VerifiedInner>);
struct VerifiedInner {
    bytes: Arc<[u8]>,
    body: Body,
    identity: Id,
    dpos: Option<crate::dpos::CheckedClaim>,
}
impl VerifiedOperation {
    pub fn bytes(&self) -> &[u8] {
        &self.0.bytes
    }
    pub fn body(&self) -> &Body {
        &self.0.body
    }
    pub fn identity(&self) -> Id {
        self.0.identity
    }
    pub fn dpos_claim(&self) -> Option<&crate::dpos::CheckedClaim> {
        self.0.dpos.as_ref()
    }
    pub fn effects(&self) -> Effects<'_> {
        match &self.0.body.kind {
            Kind::DposClaim { .. } => {
                let claim = self
                    .0
                    .dpos
                    .as_ref()
                    .expect("compiled claim verifier result");
                Effects::DposClaim {
                    claim,
                    payout: claim.statement().payout_commitment.as_ref(),
                }
            }
            Kind::Register { .. } | Kind::Rotate { .. } | Kind::DposAdmin { .. } => {
                Effects::Control {
                    nullifiers: &self.0.body.nullifiers,
                    outputs: &self.0.body.outputs,
                    fee: self.0.body.fee,
                }
            }
            Kind::Transfer | Kind::Swap { .. } | Kind::Vesting { .. } => Effects::Payment {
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
            Kind::Mint {
                asset,
                amount,
                nonce,
            } => Effects::Mint {
                asset: *asset,
                amount: *amount,
                nonce: *nonce,
                outputs: &self.0.body.outputs,
                nullifiers: &self.0.body.nullifiers,
                fee: self.0.body.fee,
            },
            Kind::Burn {
                asset,
                amount,
                nonce,
            } => Effects::Burn {
                asset: *asset,
                amount: *amount,
                nonce: *nonce,
                nullifiers: &self.0.body.nullifiers,
                outputs: &self.0.body.outputs,
                fee: self.0.body.fee,
            },
            _ => unreachable!("only monetary kinds can be verified"),
        }
    }
}
/// A view of immutable evidence, not an independently applicable effect object.
pub enum Effects<'a> {
    DposClaim {
        claim: &'a crate::dpos::CheckedClaim,
        payout: Option<&'a FieldBytes>,
    },
    Control {
        nullifiers: &'a [FieldBytes],
        outputs: &'a [FieldBytes],
        fee: u64,
    },
    Mint {
        nullifiers: &'a [FieldBytes],
        fee: u64,
        asset: Id,
        amount: u128,
        nonce: u64,
        outputs: &'a [FieldBytes],
    },
    Burn {
        asset: Id,
        amount: u128,
        nonce: u64,
        nullifiers: &'a [FieldBytes],
        outputs: &'a [FieldBytes],
        fee: u64,
    },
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
    swap_bindings: Option<Id>,
    context: Context,
    artifacts: Arc<Artifacts>,
}
impl Verifier {
    pub fn new(context: Context, artifacts: Arc<Artifacts>) -> Result<Self> {
        if context.proof != artifacts.identity() {
            return Err(Reject::Artifact);
        }
        Ok(Self {
            context,
            artifacts,
            swap_bindings: None,
        })
    }
    /// Trusted public native context supplied by the authenticated descriptor
    /// and exact native-genesis loader. No private trade data is accepted.
    pub fn with_swap_bindings(mut self, bindings: Id) -> Self {
        self.swap_bindings = Some(bindings);
        self
    }
    fn verify_joined(&self, body: &Body, proof: &[u8]) -> Result<()> {
        let public = statement(body)?;
        let mut reader = Cursor::new(proof);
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
        if reader.position() as usize != proof.len() {
            return Err(Reject::Proof);
        }
        Ok(())
    }
    pub fn verify(&self, bytes: &[u8]) -> Result<VerifiedOperation> {
        let candidate = Candidate::decode(bytes)?;
        if candidate.body.context != self.context {
            return Err(Reject::Context);
        }
        let dpos = if let Kind::DposClaim { statement: bytes } = &candidate.body.kind {
            let statement = crate::dpos::Statement::decode(bytes).map_err(|_| Reject::Encoding)?;
            if statement.nam_context != self.context.identity() {
                return Err(Reject::Context);
            }
            let (claim_proof, funding_proof) = decode_claim_proofs(&candidate.proof)?;
            let principal = statement.principal_atoms().map_err(|_| Reject::Encoding)?;
            if (candidate.body.fee == 0 && principal == 0) != funding_proof.is_empty() {
                return Err(Reject::Shape);
            }
            if !funding_proof.is_empty() {
                self.verify_joined(&candidate.body, &funding_proof)?;
            }
            let evidence = crate::dpos::Evidence {
                statement,
                proof: claim_proof,
            };
            Some(
                crate::dpos::Artifacts::shared()
                    .map_err(|_| Reject::Artifact)?
                    .verify_bound(&evidence, candidate.body.intent()?)
                    .map_err(|_| Reject::Proof)?,
            )
        } else if matches!(candidate.body.kind, Kind::Vesting { .. }) {
            crate::vesting::Artifacts::shared()?.verify(&candidate.body, &candidate.proof)?;
            None
        } else if matches!(candidate.body.kind, Kind::Swap { .. }) {
            let Kind::Swap { statement } = &candidate.body.kind else {
                unreachable!()
            };
            if Some(crate::swap::Statement::decode(statement)?.native_bindings)
                != self.swap_bindings
            {
                return Err(Reject::Context);
            }
            crate::swap::verify_native(&candidate.body, &candidate.proof, self.artifacts.clone())?;
            None
        } else {
            if candidate.body.needs_proof() {
                self.verify_joined(&candidate.body, &candidate.proof)?;
            }
            None
        };
        Ok(VerifiedOperation(Arc::new(VerifiedInner {
            identity: candidate.identity()?,
            body: candidate.body,
            bytes: Arc::from(bytes),
            dpos,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_proofs::dev::MockProver;
    #[test]
    fn prepared_admission_policy_reaches_monetary_public_inputs() {
        let secret = Fp::from(7);
        let owner = FieldBytes::from_field(note::owner(secret).unwrap());
        let opening = Opening::new(note::NATIVE, 9, owner).unwrap();
        let tree = NoteTree::new(&[opening.commitment().unwrap()]).unwrap();
        let input = SpendWitness::new(opening, secret, tree.membership(0).unwrap()).unwrap();
        let output = Opening::new(note::NATIVE, 8, owner).unwrap();
        let context = Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        };
        let (body, payment) = prepare_monetary_with_admission(
            &context,
            Kind::Transfer,
            vec![input],
            &[output],
            1,
            None,
            AdmissionPolicy::ThroughHeight(9),
        )
        .unwrap();
        assert_eq!(body.admission, AdmissionPolicy::ThroughHeight(9));
        assert_eq!(payment.intent, note::asset_limbs(body.intent().unwrap()));
        let original = statement(&body).unwrap();
        assert_eq!(payment.public(), original);
        for admission in [
            AdmissionPolicy::NoExpiration,
            AdmissionPolicy::ThroughHeight(10),
            AdmissionPolicy::HistoricalNam2,
        ] {
            let mut changed = body.clone();
            changed.admission = admission;
            let public = statement(&changed).unwrap();
            let offset = 2 + INPUTS + OUTPUTS;
            assert_ne!(&public[offset..offset + 2], &original[offset..offset + 2]);
            assert_eq!(&public[..offset], &original[..offset]);
            assert_eq!(&public[offset + 2..], &original[offset + 2..]);
            assert_ne!(payment.public(), public);
        }
    }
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
