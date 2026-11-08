//! Separate off-chain NAM owner knowledge. This module grants no receipt, ledger,
//! spending, identity or historical-ownership authority. Public statement bytes
//! become history claims only when independently composed with `verify_receipt`.
use crate::SelectedOutputDisclosureV1;
use cec_core::wire::Context;
use cec_nam::{
    Id, digest,
    note::{self, FieldBytes},
};
use ff::Field;
use halo2_gadgets::poseidon::{
    Hash, Pow5Chip, Pow5Config,
    primitives::{ConstantLength, P128Pow5T3},
};
use halo2_proofs::{
    circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value},
    plonk::{
        Advice, Circuit, Column, ConstraintSystem, Error, Instance, ProvingKey, Selector,
        SingleVerifier, VerifyingKey, create_proof, keygen_pk, keygen_vk, verify_proof,
    },
    poly::{Rotation, commitment::Params},
    transcript::{Blake2bRead, Blake2bWrite, Challenge255, Transcript},
};
use pasta_curves::{Fp, vesta};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::{io::Cursor, sync::OnceLock};
use zeroize::Zeroizing;

pub const K: u32 = 9;
pub const LAYOUT: &[u8] = b"CEC-VIEW/control/v1;K9;instance:O,C,m,N;secret-inverse-nonzero;O=Poseidon(OWNER_TAG,s);m*m=m;T=Poseidon(NF_TAG,s,C);N=m*T;fixed-mode-independent-layout;statement128x2-before-proof;Blake2b-Challenge255";
pub const MAX_PROOF_BYTES: usize = 4096;
pub const MAX_ATTACHMENT_BYTES: usize = 8 + 32 + 32 + 1 + 32 + 4 + MAX_PROOF_BYTES;
const TAG: &[u8; 8] = b"CECVCP01";

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    ControlOnly = 0,
    Nullifier = 1,
}
impl Mode {
    pub fn from_byte(value: u8) -> Result<Self, ControlError> {
        match value {
            0 => Ok(Self::ControlOnly),
            1 => Ok(Self::Nullifier),
            _ => Err(ControlError::Encoding),
        }
    }
    pub fn byte(self) -> u8 {
        self as u8
    }
}

/// Public statement data. Constructing it does not authenticate any history.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ControlBinding {
    pub context: Context,
    pub engine_genesis_sha256: Id,
    pub committed_height: u64,
    pub transaction_index: u32,
    pub position: u64,
    pub cut_height: u64,
    pub cut_state_hash: Id,
    pub anchor_height: u64,
    pub anchor_block_hash: Id,
}
impl ControlBinding {
    fn validate(&self) -> Result<(), ControlError> {
        if self.committed_height == 0
            || self.committed_height > self.cut_height
            || self.cut_height.checked_add(1) != Some(self.anchor_height)
        {
            return Err(ControlError::Binding);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlError {
    Encoding,
    Opening,
    Binding,
    Profile,
    Authorization,
    Artifact,
    Proof,
}
impl std::fmt::Display for ControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CONTROL_{self:?}")
    }
}
impl std::error::Error for ControlError {}

/// Untrusted bounded attachment. It contains no record, owner witness, parameters
/// or appointed verifier. Decode alone establishes no cryptographic authority.
pub struct Attachment {
    profile: Id,
    statement: Id,
    mode: Mode,
    nullifier: Option<FieldBytes>,
    proof: Zeroizing<Vec<u8>>,
}
impl Attachment {
    pub fn mode(&self) -> Mode {
        self.mode
    }
    pub fn nullifier(&self) -> Option<FieldBytes> {
        self.nullifier
    }
    pub fn statement_digest(&self) -> Id {
        self.statement
    }
    pub fn profile_identity(&self) -> Id {
        self.profile
    }
    pub fn proof_len(&self) -> usize {
        self.proof.len()
    }
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        self.validate()?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            77 + usize::from(self.mode == Mode::Nullifier) * 32 + self.proof.len(),
        ));
        bytes.extend_from_slice(TAG);
        bytes.extend(self.profile);
        bytes.extend(self.statement);
        bytes.push(self.mode.byte());
        if let Some(nf) = self.nullifier {
            bytes.extend(nf.bytes());
        }
        bytes.extend((self.proof.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&self.proof);
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, ControlError> {
        if bytes.len() < 77 || bytes.len() > MAX_ATTACHMENT_BYTES || !bytes.starts_with(TAG) {
            return Err(ControlError::Encoding);
        }
        let mode = Mode::from_byte(bytes[72])?;
        let length_offset = if mode == Mode::Nullifier { 105 } else { 73 };
        if bytes.len() < length_offset + 4 {
            return Err(ControlError::Encoding);
        }
        let length = u32::from_le_bytes(
            bytes[length_offset..length_offset + 4]
                .try_into()
                .map_err(|_| ControlError::Encoding)?,
        ) as usize;
        if length == 0 || length > MAX_PROOF_BYTES || length_offset + 4 + length != bytes.len() {
            return Err(ControlError::Encoding);
        }
        let nullifier = if mode == Mode::Nullifier {
            Some(
                FieldBytes::new(
                    bytes[73..105]
                        .try_into()
                        .map_err(|_| ControlError::Encoding)?,
                )
                .map_err(|_| ControlError::Encoding)?,
            )
        } else {
            None
        };
        let attachment = Self {
            profile: bytes[8..40]
                .try_into()
                .map_err(|_| ControlError::Encoding)?,
            statement: bytes[40..72]
                .try_into()
                .map_err(|_| ControlError::Encoding)?,
            mode,
            nullifier,
            proof: Zeroizing::new(bytes[length_offset + 4..].to_vec()),
        };
        attachment.validate()?;
        if attachment.profile != profile_identity()? {
            return Err(ControlError::Profile);
        }
        Ok(attachment)
    }
    fn validate(&self) -> Result<(), ControlError> {
        if self.proof.is_empty() || self.proof.len() > MAX_PROOF_BYTES {
            return Err(ControlError::Encoding);
        }
        match (self.mode, self.nullifier) {
            (Mode::ControlOnly, None) => Ok(()),
            (Mode::Nullifier, Some(nf)) if !nf.is_zero() => Ok(()),
            _ => Err(ControlError::Encoding),
        }
    }
}

/// Private-construction result; no deserializer or mutable access.
/// ```compile_fail
/// use cec_disclosure::control::VerifiedControl;
/// fn forge() -> VerifiedControl { VerifiedControl { } }
/// ```
pub struct VerifiedControl {
    binding: ControlBinding,
    statement: Id,
    mode: Mode,
    nullifier: Option<VerifiedNullifier>,
}
impl VerifiedControl {
    pub fn binding(&self) -> &ControlBinding {
        &self.binding
    }
    pub fn statement_digest(&self) -> Id {
        self.statement
    }
    pub fn mode(&self) -> Mode {
        self.mode
    }
    pub fn bound_nullifier(&self) -> Option<&VerifiedNullifier> {
        self.nullifier.as_ref()
    }
}
/// Only successful mode1 verification creates this token. A bare claimed N is
/// never interchangeable with it.
/// ```compile_fail
/// use cec_disclosure::control::VerifiedNullifier;
/// fn forge() -> VerifiedNullifier { VerifiedNullifier { } }
/// ```
pub struct VerifiedNullifier {
    nullifier: FieldBytes,
    binding: ControlBinding,
    statement: Id,
}
impl VerifiedNullifier {
    pub fn nullifier(&self) -> FieldBytes {
        self.nullifier
    }
    pub fn binding(&self) -> &ControlBinding {
        &self.binding
    }
    pub fn statement_digest(&self) -> Id {
        self.statement
    }
}

/// Canonical domain-framed ordered statement parts. Every identity remains all
/// 32 bytes. The resulting digest enters the proof transcript as two exact
/// 128-bit field limbs, never reduction of the digest modulo Fp.
pub fn statement_digest(
    record: &SelectedOutputDisclosureV1,
    binding: &ControlBinding,
    mode: Mode,
    challenge: Id,
) -> Result<Id, ControlError> {
    binding.validate()?;
    let record = record.encode().map_err(|_| ControlError::Opening)?;
    Ok(digest(
        b"CEC-VIEW/owner-control/statement/v1",
        &[
            &profile_identity()?,
            &[mode.byte()],
            &record,
            &binding.context.network,
            &binding.context.config,
            &binding.context.profile,
            &binding.engine_genesis_sha256,
            &binding.committed_height.to_le_bytes(),
            &binding.transaction_index.to_le_bytes(),
            &binding.position.to_le_bytes(),
            &binding.cut_height.to_le_bytes(),
            &binding.cut_state_hash,
            &binding.anchor_height.to_le_bytes(),
            &binding.anchor_block_hash,
            &challenge,
        ],
    ))
}

pub fn profile_identity() -> Result<Id, ControlError> {
    Ok(artifacts()?.identity)
}

pub fn prove(
    record: &SelectedOutputDisclosureV1,
    binding: &ControlBinding,
    mode: Mode,
    challenge: Id,
    secret: Zeroizing<FieldBytes>,
) -> Result<Attachment, ControlError> {
    let artifacts = artifacts()?;
    let statement = statement_digest(record, binding, mode, challenge)?;
    let real_nf = record
        .opening
        .nullifier(secret.field())
        .map_err(|_| ControlError::Authorization)?;
    let nullifier = if mode == Mode::Nullifier {
        Some(real_nf)
    } else {
        None
    };
    let public = fields(record, mode, nullifier)?;
    let inverse = Zeroizing::new(FieldBytes::from_field(
        secret.field().invert().unwrap_or(Fp::ZERO),
    ));
    let relation = Relation {
        secret,
        inverse,
        public,
        unknown: false,
    };
    let mut transcript = Blake2bWrite::<_, vesta::Affine, Challenge255<_>>::init(vec![]);
    for limb in note::asset_limbs(statement) {
        transcript
            .common_scalar(limb)
            .map_err(|_| ControlError::Proof)?;
    }
    create_proof(
        &artifacts.params,
        &artifacts.pk,
        &[relation],
        &[&[public.as_slice()]],
        UnwrapErr(SysRng),
        &mut transcript,
    )
    .map_err(|_| ControlError::Proof)?;
    let attachment = Attachment {
        profile: artifacts.identity,
        statement,
        mode,
        nullifier,
        proof: Zeroizing::new(transcript.finalize()),
    };
    attachment.validate()?;
    Ok(attachment)
}

pub fn verify(
    record: &SelectedOutputDisclosureV1,
    binding: &ControlBinding,
    mode: Mode,
    challenge: Id,
    attachment: &Attachment,
) -> Result<VerifiedControl, ControlError> {
    attachment.validate()?;
    let artifacts = artifacts()?;
    if attachment.profile != artifacts.identity {
        return Err(ControlError::Profile);
    }
    let statement = statement_digest(record, binding, mode, challenge)?;
    if attachment.mode != mode || attachment.statement != statement {
        return Err(ControlError::Binding);
    }
    let public = fields(record, mode, attachment.nullifier)?;
    let mut cursor = Cursor::new(attachment.proof.as_slice());
    let mut transcript = Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(&mut cursor);
    for limb in note::asset_limbs(statement) {
        transcript
            .common_scalar(limb)
            .map_err(|_| ControlError::Proof)?;
    }
    verify_proof(
        &artifacts.params,
        &artifacts.vk,
        SingleVerifier::new(&artifacts.params),
        &[&[public.as_slice()]],
        &mut transcript,
    )
    .map_err(|_| ControlError::Proof)?;
    drop(transcript);
    if cursor.position() != attachment.proof.len() as u64 {
        return Err(ControlError::Encoding);
    }
    Ok(VerifiedControl {
        binding: *binding,
        statement,
        mode,
        nullifier: attachment.nullifier.map(|nullifier| VerifiedNullifier {
            nullifier,
            binding: *binding,
            statement,
        }),
    })
}

fn fields(
    record: &SelectedOutputDisclosureV1,
    mode: Mode,
    nf: Option<FieldBytes>,
) -> Result<[Fp; 4], ControlError> {
    let commitment = record
        .opening
        .commitment()
        .map_err(|_| ControlError::Opening)?;
    let n = match (mode, nf) {
        (Mode::ControlOnly, None) => Fp::ZERO,
        (Mode::Nullifier, Some(n)) if !n.is_zero() => n.field(),
        _ => return Err(ControlError::Encoding),
    };
    Ok([
        record.opening.owner.field(),
        commitment.field(),
        Fp::from(u64::from(mode.byte())),
        n,
    ])
}

struct Artifacts {
    params: Params<vesta::Affine>,
    vk: VerifyingKey<vesta::Affine>,
    pk: ProvingKey<vesta::Affine>,
    identity: Id,
}
fn artifacts() -> Result<&'static Artifacts, ControlError> {
    static ARTIFACTS: OnceLock<Result<Artifacts, ControlError>> = OnceLock::new();
    ARTIFACTS
        .get_or_init(|| {
            let params = Params::new(K);
            let relation = Relation::empty();
            let vk = keygen_vk(&params, &relation).map_err(|_| ControlError::Artifact)?;
            let pk =
                keygen_pk(&params, vk.clone(), &relation).map_err(|_| ControlError::Artifact)?;
            let mut parameters = vec![];
            params
                .write(&mut parameters)
                .map_err(|_| ControlError::Artifact)?;
            let verifier = format!("{:?}", vk.pinned()).into_bytes();
            let source = digest(
                b"CEC-VIEW/control/source/v1",
                &[
                    include_bytes!("control.rs"),
                    include_bytes!("lib.rs"),
                    include_bytes!("../../cec-nam/src/note.rs"),
                    include_bytes!("../../cec-nam/src/lib.rs"),
                    include_bytes!("../Cargo.toml"),
                    include_bytes!("../../../Cargo.lock"),
                    LAYOUT,
                    &K.to_le_bytes(),
                ],
            );
            let identity = digest(
                b"CEC-VIEW/control/artifacts/v1",
                &[&source, &parameters, &verifier],
            );
            Ok(Artifacts {
                params,
                vk,
                pk,
                identity,
            })
        })
        .as_ref()
        .map_err(|error| *error)
}

type Cell = AssignedCell<Fp, Fp>;
#[derive(Clone, Debug)]
struct Config {
    advice: [Column<Advice>; 4],
    instance: Column<Instance>,
    mul: Selector,
    poseidon: Pow5Config<Fp, 3, 2>,
}
impl Config {
    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self {
        let advice = std::array::from_fn(|_| meta.advice_column());
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        for column in advice {
            meta.enable_equality(column);
        }
        let constant = meta.fixed_column();
        meta.enable_constant(constant);
        let mul = meta.selector();
        meta.create_gate("out=a*b", |meta| {
            let selector = meta.query_selector(mul);
            let a = meta.query_advice(advice[0], Rotation::cur());
            let b = meta.query_advice(advice[1], Rotation::cur());
            let out = meta.query_advice(advice[2], Rotation::cur());
            vec![selector * (out - a * b)]
        });
        let state = std::array::from_fn(|_| meta.advice_column());
        let partial = meta.advice_column();
        let ra = std::array::from_fn(|_| meta.fixed_column());
        let rb = std::array::from_fn(|_| meta.fixed_column());
        let poseidon = Pow5Chip::configure::<P128Pow5T3>(meta, state, partial, ra, rb);
        Self {
            advice,
            instance,
            mul,
            poseidon,
        }
    }
    fn load(&self, l: &mut impl Layouter<Fp>, value: Value<Fp>) -> Result<Cell, Error> {
        l.assign_region(
            || "private/public scalar",
            |mut r| r.assign_advice(|| "scalar", self.advice[0], 0, || value),
        )
    }
    fn constant(&self, l: &mut impl Layouter<Fp>, value: Fp) -> Result<Cell, Error> {
        l.assign_region(
            || "constant",
            |mut r| r.assign_advice_from_constant(|| "constant", self.advice[0], 0, value),
        )
    }
    fn equal(&self, l: &mut impl Layouter<Fp>, a: &Cell, b: &Cell) -> Result<(), Error> {
        l.assign_region(
            || "copy constraint",
            |mut r| r.constrain_equal(a.cell(), b.cell()),
        )
    }
    fn mul(&self, l: &mut impl Layouter<Fp>, a: &Cell, b: &Cell) -> Result<Cell, Error> {
        l.assign_region(
            || "multiply",
            |mut r| {
                self.mul.enable(&mut r, 0)?;
                a.copy_advice(|| "a", &mut r, self.advice[0], 0)?;
                b.copy_advice(|| "b", &mut r, self.advice[1], 0)?;
                r.assign_advice(
                    || "out",
                    self.advice[2],
                    0,
                    || a.value().copied() * b.value(),
                )
            },
        )
    }
    fn hash<const N: usize>(
        &self,
        l: &mut impl Layouter<Fp>,
        values: [Cell; N],
    ) -> Result<Cell, Error> {
        Hash::<_, _, P128Pow5T3, ConstantLength<N>, 3, 2>::init(
            Pow5Chip::construct(self.poseidon.clone()),
            l.namespace(|| "Poseidon init"),
        )?
        .hash(l.namespace(|| "Poseidon"), values)
    }
}

/// Only owned canonical secret bytes are retained. Best-effort clearing covers
/// these buffers on all paths, not upstream field temporaries/compiler copies.
struct Relation {
    secret: Zeroizing<FieldBytes>,
    inverse: Zeroizing<FieldBytes>,
    public: [Fp; 4],
    unknown: bool,
}
impl Relation {
    fn empty() -> Self {
        Self {
            secret: Zeroizing::new(FieldBytes::from_field(Fp::ZERO)),
            inverse: Zeroizing::new(FieldBytes::from_field(Fp::ZERO)),
            public: [Fp::ZERO; 4],
            unknown: true,
        }
    }
    fn value(&self, v: Fp) -> Value<Fp> {
        if self.unknown {
            Value::unknown()
        } else {
            Value::known(v)
        }
    }
}
impl Circuit<Fp> for Relation {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;
    fn without_witnesses(&self) -> Self {
        Self::empty()
    }
    fn configure(meta: &mut ConstraintSystem<Fp>) -> Config {
        Config::configure(meta)
    }
    fn synthesize(&self, c: Config, mut l: impl Layouter<Fp>) -> Result<(), Error> {
        let mut public = vec![];
        for (index, value) in self.public.iter().enumerate() {
            let cell = c.load(&mut l, self.value(*value))?;
            l.constrain_instance(cell.cell(), c.instance, index)?;
            public.push(cell);
        }
        let secret = c.load(&mut l, self.value(self.secret.field()))?;
        let inverse = c.load(&mut l, self.value(self.inverse.field()))?;
        let product = c.mul(&mut l, &secret, &inverse)?;
        let one = c.constant(&mut l, Fp::ONE)?;
        c.equal(&mut l, &product, &one)?;
        let owner_tag = c.constant(&mut l, Fp::from(note::OWNER_TAG))?;
        let owner = c.hash(&mut l, [owner_tag, secret.clone()])?;
        c.equal(&mut l, &owner, &public[0])?;
        let mode_square = c.mul(&mut l, &public[2], &public[2])?;
        c.equal(&mut l, &mode_square, &public[2])?;
        let nf_tag = c.constant(&mut l, Fp::from(note::NF_TAG))?;
        let nf = c.hash(&mut l, [nf_tag, secret, public[1].clone()])?;
        let masked = c.mul(&mut l, &public[2], &nf)?;
        c.equal(&mut l, &masked, &public[3])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_proofs::dev::MockProver;
    #[test]
    fn control_constraints_reject_host_bypass() {
        fn relation(secret: Fp, owner: Fp, mode: Fp, n: Fp, inverse: Fp) -> Relation {
            Relation {
                secret: Zeroizing::new(FieldBytes::from_field(secret)),
                inverse: Zeroizing::new(FieldBytes::from_field(inverse)),
                public: [owner, Fp::from(11), mode, n],
                unknown: false,
            }
        }
        let s = Fp::from(7);
        let owner = note::owner_hash(s);
        let nf = note::nullifier_hash(s, Fp::from(11));
        let inv = s.invert().unwrap();
        for mode in [Fp::ZERO, Fp::ONE] {
            let r = relation(s, owner, mode, mode * nf, inv);
            MockProver::run(K, &r, vec![r.public.to_vec()])
                .unwrap()
                .assert_satisfied();
        }
        for r in [
            relation(
                Fp::ZERO,
                note::owner_hash(Fp::ZERO),
                Fp::ZERO,
                Fp::ZERO,
                Fp::ZERO,
            ),
            relation(s, owner + Fp::ONE, Fp::ZERO, Fp::ZERO, inv),
            relation(
                Fp::from(8),
                owner,
                Fp::ZERO,
                Fp::ZERO,
                Fp::from(8).invert().unwrap(),
            ),
            relation(s, owner, Fp::from(2), nf * Fp::from(2), inv),
            relation(s, owner, Fp::ONE, nf + Fp::ONE, inv),
            relation(s, owner, Fp::ZERO, nf, inv),
            relation(s, owner, Fp::ZERO, Fp::ZERO, Fp::ZERO),
        ] {
            assert!(
                MockProver::run(K, &r, vec![r.public.to_vec()])
                    .unwrap()
                    .verify()
                    .is_err()
            );
        }
    }
}
