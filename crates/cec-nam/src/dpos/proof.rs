//! Maintained private claim association. The ledger checks economic authority;
//! public metadata digests are full 256-bit IDs, never reduced modulo Fp.
use super::{
    Reject, Result,
    claim::{self as i2, Action, Claim, Evidence, Statement, Witness},
    gadget::{Cell, Config},
};
use crate::{
    Id, digest,
    note::{self, FieldBytes},
};
use ff::Field;
use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    plonk::{
        Circuit, ConstraintSystem, Error, ProvingKey, SingleVerifier, VerifyingKey, create_proof,
        keygen_pk, keygen_vk, verify_proof,
    },
    poly::commitment::Params,
    transcript::{Blake2bRead, Blake2bWrite, Challenge255, Transcript},
};
use pasta_curves::{Fp, vesta};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::{
    io::Cursor,
    time::{Duration, Instant},
};

pub(crate) const ADOPTION_K: u32 = 12;
pub(crate) const CONTINUATION_K: u32 = 14;
pub(crate) const MERGE_K: u32 = 15;
const MAX_PROOF_BYTES: usize = 65536;

pub(crate) fn shape_k(inputs: usize, outputs: usize) -> Result<u32> {
    match (inputs, outputs) {
        (0, 0 | 1) => Ok(ADOPTION_K),
        (1, 1 | 2) => Ok(CONTINUATION_K),
        (2, 1) => Ok(MERGE_K),
        _ => Err(Reject::Bounds),
    }
}

// Call fields() first: it owns canonical public metadata and action-specific
// shape rules. This dispatch additionally excludes adoption/merge key aliases.
fn statement_shape(s: &Statement) -> Result<(usize, usize)> {
    let shape = (s.inputs.len(), s.outputs.len());
    match (s.action, shape) {
        (Action::CaptureReserve, (0, 0))
        | (
            Action::Adopt | Action::AdoptCommission | Action::RealizeReserve | Action::Deposit,
            (0, 1),
        )
        | (Action::Merge, (2, 1)) => Ok(shape),
        (
            Action::Split
            | Action::AttachSelectedHistory
            | Action::Exit
            | Action::Redeem
            | Action::Settle
            | Action::RequestExit,
            (1, 1 | 2),
        ) => Ok(shape),
        (
            Action::RealizeExit
            | Action::RequestTarget
            | Action::RequestReserve
            | Action::RefundEntry,
            (1, 1),
        )
        | (
            Action::RealizeTarget
            | Action::RequestMove
            | Action::RealizeMove
            | Action::RealizeEntry,
            (1, 1 | 2),
        ) => Ok(shape),
        _ => Err(Reject::Encoding),
    }
}

#[derive(Clone)]
pub(crate) struct Relation<const INPUTS: usize, const OUTPUTS: usize> {
    pub(crate) witness: Witness,
    pub(crate) public: Vec<Fp>,
    unknown: bool,
}
impl<const INPUTS: usize, const OUTPUTS: usize> Relation<INPUTS, OUTPUTS> {
    pub(crate) fn new(w: &Witness) -> Result<Self> {
        let public = w.statement.fields()?;
        if let Some(payout) = &w.payout {
            if payout.asset != note::NATIVE
                || payout.amount != w.statement.payout_atoms
                || payout.owner.field() != note::owner_hash(w.secret)
                || Some(payout.commitment().map_err(|_| Reject::Encoding)?)
                    != w.statement.payout_commitment
            {
                return Err(Reject::Authorization);
            }
        } else if w.statement.payout_atoms != 0 {
            return Err(Reject::Encoding);
        }
        shape_k(INPUTS, OUTPUTS)?;
        if statement_shape(&w.statement)? != (INPUTS, OUTPUTS)
            || w.inputs.len() != INPUTS
            || w.memberships.len() != INPUTS
            || w.outputs.len() != OUTPUTS
        {
            return Err(Reject::Encoding);
        }
        Ok(Self {
            witness: w.clone(),
            public,
            unknown: false,
        })
    }
    fn value(&self, v: Fp) -> Value<Fp> {
        if self.unknown {
            Value::unknown()
        } else {
            Value::known(v)
        }
    }
    fn load(
        &self,
        c: &Config,
        l: &mut impl Layouter<Fp>,
        v: Fp,
    ) -> std::result::Result<Cell, Error> {
        c.load(l, self.value(v))
    }
    fn opening(
        &self,
        c: &Config,
        l: &mut impl Layouter<Fp>,
        claim: &Claim,
        public: &[Cell],
        metadata: [Cell; 2],
        owner: &Cell,
    ) -> std::result::Result<(Cell, Cell, [Cell; 2]), Error> {
        let private_owner = self.load(c, l, claim.owner.field())?;
        c.equal(l, &private_owner, owner)?;
        let limbs = note::asset_limbs(claim.origin);
        let origin = [self.load(c, l, limbs[0])?, self.load(c, l, limbs[1])?];
        for limb in &origin {
            c.range(l, limb, 128)?;
        }
        let rho = self.load(c, l, claim.rho.field())?;
        c.nonzero(l, &rho)?;
        let values = [
            public[0].clone(),
            public[1].clone(),
            public[2].clone(),
            public[3].clone(),
            origin[0].clone(),
            origin[1].clone(),
            metadata[0].clone(),
            metadata[1].clone(),
            private_owner,
            rho.clone(),
        ];
        Ok((c.tagged(l, i2::CLAIM_TAG, values)?, rho, origin))
    }
}
impl<const INPUTS: usize, const OUTPUTS: usize> Circuit<Fp> for Relation<INPUTS, OUTPUTS> {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;
    fn without_witnesses(&self) -> Self {
        Self {
            unknown: true,
            ..self.clone()
        }
    }
    fn configure(meta: &mut ConstraintSystem<Fp>) -> Config {
        Config::configure(meta)
    }
    fn synthesize(&self, c: Config, mut l: impl Layouter<Fp>) -> std::result::Result<(), Error> {
        shape_k(INPUTS, OUTPUTS).map_err(|_| Error::Synthesis)?;
        let expected = if INPUTS == 0 {
            20 + 3 * OUTPUTS
        } else {
            18 + 3 * INPUTS + 3 * OUTPUTS
        };
        // Target and destination extend every compiled shape, preserving existing
        // metadata, anchor, payout and Reserve indices.
        if self.public.len() != expected + 4
            || self.witness.inputs.len() != INPUTS
            || self.witness.memberships.len() != INPUTS
            || self.witness.outputs.len() != OUTPUTS
        {
            return Err(Error::Synthesis);
        }
        let mut public = Vec::with_capacity(expected + 4);
        for (i, v) in self.public.iter().enumerate() {
            let cell = self.load(&c, &mut l, *v)?;
            let limb = (i >= expected - 7 && i < expected - 5)
                || (i >= expected - 3 && i < expected - 1)
                || i < 6
                || i > expected
                || if INPUTS == 0 {
                    matches!(i, 8 | 9) || (i >= 11 && i < 11 + 3 * OUTPUTS && (i - 11) % 3 != 0)
                } else {
                    i >= 9 && i < expected - 9 && (i - 9) % 3 != 0
                };
            if limb {
                c.range(&mut l, &cell, 128)?;
            } else if i == 6 {
                c.range(&mut l, &cell, 5)?;
            } else if i == 7
                || (i >= expected - 5 && i < expected - 3)
                || i == expected - 1
                || i == expected
            {
                c.range(&mut l, &cell, 64)?;
            }
            l.constrain_instance(cell.cell(), c.instance, i)?;
            public.push(cell);
        }
        c.boolean(&mut l, &public[expected + 3])?;
        // Range alone admits unused tags 0 and 21..31. Reject them in the
        // relation too, while keeping one fixed circuit per input/output shape.
        let mut action_product = c.constant(&mut l, Fp::ONE)?;
        for tag in 1u64..=20 {
            let tag = c.constant(&mut l, Fp::from(tag))?;
            let delta = c.sub(&mut l, &public[6], &tag)?;
            action_product = c.mul(&mut l, &action_product, &delta)?;
        }
        let zero = c.constant(&mut l, Fp::ZERO)?;
        c.equal(&mut l, &action_product, &zero)?;
        let secret = self.load(&c, &mut l, self.witness.secret)?;
        c.nonzero(&mut l, &secret)?;
        let tag = c.constant(&mut l, Fp::from(note::OWNER_TAG))?;
        let owner = c.hash(&mut l, [tag, secret.clone()])?;
        if INPUTS == 0 {
            if OUTPUTS == 0 {
                c.equal(&mut l, &owner, &public[10])?;
            }
            if OUTPUTS == 1 {
                let (cm, rho, origin) = self.opening(
                    &c,
                    &mut l,
                    &self.witness.outputs[0],
                    &public,
                    [public[12].clone(), public[13].clone()],
                    &owner,
                )?;
                c.equal(&mut l, &origin[0], &public[8])?;
                c.equal(&mut l, &origin[1], &public[9])?;
                c.equal(&mut l, &cm, &public[11])?;
                // A deposit publishes only a fresh randomized owner tag. The
                // same rho is constrained in this pending claim commitment and
                // privately reused by the native funding proof.
                let entry_tag = c.constant(&mut l, Fp::from(i2::ENTRY_OWNER_TAG))?;
                let joined_owner = c.hash(&mut l, [entry_tag, owner.clone(), rho])?;
                let deposit_tag = c.constant(&mut l, Fp::from(Action::Deposit as u64))?;
                let difference = c.sub(&mut l, &public[6], &deposit_tag)?;
                let is_deposit = self.load(
                    &c,
                    &mut l,
                    Fp::from(u64::from(self.witness.statement.action == Action::Deposit)),
                )?;
                c.boolean(&mut l, &is_deposit)?;
                let inverse = c.load(
                    &mut l,
                    difference.value().map(|x| x.invert().unwrap_or(Fp::ZERO)),
                )?;
                let nonzero = c.mul(&mut l, &difference, &inverse)?;
                let one = c.constant(&mut l, Fp::ONE)?;
                let ordinary = c.sub(&mut l, &one, &is_deposit)?;
                c.equal(&mut l, &nonzero, &ordinary)?;
                let selected_zero = c.mul(&mut l, &difference, &is_deposit)?;
                c.equal(&mut l, &selected_zero, &zero)?;
                let delta = c.sub(&mut l, &joined_owner, &owner)?;
                let private_mode = c.sub(&mut l, &one, &public[expected + 3])?;
                let blind_deposit = c.mul(&mut l, &is_deposit, &private_mode)?;
                let selected = c.mac(&mut l, &delta, &blind_deposit, &owner)?;
                c.equal(&mut l, &selected, &public[10])?;
            }
        } else {
            let mut rhos = Vec::with_capacity(INPUTS + OUTPUTS);
            let mut first_origin = None;
            for (j, input) in self.witness.inputs.iter().enumerate() {
                let i = 9 + 3 * j;
                let (cm, rho, origin) = self.opening(
                    &c,
                    &mut l,
                    input,
                    &public,
                    [public[i + 1].clone(), public[i + 2].clone()],
                    &owner,
                )?;
                let membership = &self.witness.memberships[j];
                let root = c.tree(
                    &mut l,
                    cm.clone(),
                    &membership.siblings.map(|s| s.field()),
                    membership.position,
                    self.unknown,
                    note::TREE_TAG,
                )?;
                c.equal(&mut l, &root, &public[8])?;
                let tag = c.constant(&mut l, Fp::from(i2::NF_TAG))?;
                let nf = c.hash(&mut l, [tag, secret.clone(), cm])?;
                c.equal(&mut l, &nf, &public[i])?;
                rhos.push(rho);
                if j == 0 {
                    first_origin = Some(origin);
                }
            }
            // A merge may consume distinct private genesis origins. Retaining
            // the first is provenance, not a cap on the merged public units.
            let origin = first_origin.ok_or(Error::Synthesis)?;
            for (j, out) in self.witness.outputs.iter().enumerate() {
                let i = 9 + 3 * INPUTS + 3 * j;
                let (cm, rho, out_origin) = self.opening(
                    &c,
                    &mut l,
                    out,
                    &public,
                    [public[i + 1].clone(), public[i + 2].clone()],
                    &owner,
                )?;
                c.equal(&mut l, &out_origin[0], &origin[0])?;
                c.equal(&mut l, &out_origin[1], &origin[1])?;
                c.equal(&mut l, &cm, &public[i])?;
                for old in &rhos {
                    let d = c.sub(&mut l, &rho, old)?;
                    c.nonzero(&mut l, &d)?;
                }
                rhos.push(rho);
            }
        }
        // Fixed shape for all actions: the positive amount and exact public
        // native commitment are active together. Inactive carry has amount/cm 0.
        // Economic legality remains the ledger's responsibility.
        let amount = &public[7];
        let payout_cm = &public[expected - 9];
        let active = self.load(
            &c,
            &mut l,
            Fp::from(u64::from(self.witness.statement.payout_atoms > 0)),
        )?;
        c.boolean(&mut l, &active)?;
        let inverse = self.load(
            &c,
            &mut l,
            Fp::from(self.witness.statement.payout_atoms)
                .invert()
                .unwrap_or(Fp::ZERO),
        )?;
        let product = c.mul(&mut l, amount, &inverse)?;
        c.equal(&mut l, &product, &active)?;
        let one = c.constant(&mut l, Fp::ONE)?;
        let inactive = c.sub(&mut l, &one, &active)?;
        let zero = c.constant(&mut l, Fp::ZERO)?;
        let inactive_amount = c.mul(&mut l, amount, &inactive)?;
        c.equal(&mut l, &inactive_amount, &zero)?;
        let inactive_cm = c.mul(&mut l, payout_cm, &inactive)?;
        c.equal(&mut l, &inactive_cm, &zero)?;
        let rho = self.load(
            &c,
            &mut l,
            self.witness
                .payout
                .as_ref()
                .map_or(Fp::ZERO, |p| p.rho.field()),
        )?;
        let tag = c.constant(&mut l, Fp::from(note::NOTE_TAG))?;
        let native_lo = c.constant(&mut l, Fp::ZERO)?;
        let native_hi = c.constant(&mut l, Fp::ZERO)?;
        let cm = c.hash(
            &mut l,
            [tag, native_lo, native_hi, amount.clone(), owner, rho],
        )?;
        let difference = c.sub(&mut l, &cm, payout_cm)?;
        let active_difference = c.mul(&mut l, &difference, &active)?;
        c.equal(&mut l, &active_difference, &zero)?;
        Ok(())
    }
}

struct Keys {
    vk: VerifyingKey<vesta::Affine>,
    pk: ProvingKey<vesta::Affine>,
}
impl Keys {
    fn derive<const INPUTS: usize, const OUTPUTS: usize>(
        params: &Params<vesta::Affine>,
        witness: &Witness,
    ) -> Result<Self> {
        let circuit = Relation::<INPUTS, OUTPUTS>::new(witness)?;
        let vk = keygen_vk(params, &circuit).map_err(|_| Reject::Artifact)?;
        let pk = keygen_pk(params, vk.clone(), &circuit).map_err(|_| Reject::Artifact)?;
        Ok(Self { vk, pk })
    }
    fn prove<const INPUTS: usize, const OUTPUTS: usize>(
        &self,
        params: &Params<vesta::Affine>,
        witness: &Witness,
        fields: &[Fp],
        authorization: Id,
    ) -> Result<Vec<u8>> {
        let mut transcript = Blake2bWrite::<_, vesta::Affine, Challenge255<_>>::init(vec![]);
        for limb in note::asset_limbs(authorization) {
            transcript.common_scalar(limb).map_err(|_| Reject::Proof)?;
        }
        create_proof(
            params,
            &self.pk,
            &[Relation::<INPUTS, OUTPUTS>::new(witness)?],
            &[&[fields]],
            UnwrapErr(SysRng),
            &mut transcript,
        )
        .map_err(|_| Reject::Proof)?;
        let proof = transcript.finalize();
        if proof.is_empty() || proof.len() > MAX_PROOF_BYTES {
            return Err(Reject::Encoding);
        }
        Ok(proof)
    }
}

pub struct Artifacts {
    profile: Id,
    adoption_params: Params<vesta::Affine>,
    continuation_params: Params<vesta::Affine>,
    merge_params: Params<vesta::Affine>,
    capture: Keys,
    adoption: Keys,
    single: Keys,
    split: Keys,
    merge: Keys,
    /// One-time setup for (inputs, outputs); shared K14 parameters are charged
    /// once, to (1, 1). No caller-supplied parameters or keys are accepted.
    pub setup: Vec<(usize, usize, Duration)>,
}
impl Artifacts {
    pub fn profile() -> Id {
        digest(b"CEC/DPoS/maintained-private-claim/v1", &[
            b"Q4096:metadata-v7:private-quantity-u128:public-canonical-meta-binding:move-reserved11:target-lineage256:move-lineage256:PR01-H-post-reward-economic-settlement:stable-lot-key256:immutable-economic-body256:final-E-vector256:H+1-source-exposure-bridge:authenticated-E-observation:statement-v9:deposit18:realize-entry19:refund-entry20:pending-asset12:entry-residual13:private-native-owner-rho-blinded-join:selfbond-public-owner-mode:request-move16:realize-move17:target64:move-destination256:0x0-K12/0x1-K12/1x1-K14/1x2-K14/2x1-K15:ctx256:nam-context256:profile256:claim-anchor256:native-note-anchor:action5:valid-actions1-20:full-operation-intent256-transcript:payout64:native-self-note:origin256:meta256:reserve-pool256:reserve-predecessor64:private-owner:private-index32:action-independent-NF:first-input-origin:Blake2b-Challenge255",
            include_bytes!("mod.rs"), include_bytes!("claim.rs"), include_bytes!("units.rs"),
            include_bytes!("proof.rs"), include_bytes!("gadget.rs"), include_bytes!("../note.rs"),
            include_bytes!("../supply.rs"), include_bytes!("../genesis_partition.rs"),
            include_bytes!("../../Cargo.toml"), include_bytes!("../../../../Cargo.lock"),
        ])
    }
    /// One compiled claim setup per process. Failure stays fail-closed; this
    /// cache contains no root freshness, economic or authorization decisions.
    pub fn shared() -> Result<std::sync::Arc<Self>> {
        static SHARED: std::sync::OnceLock<Result<std::sync::Arc<Artifacts>>> =
            std::sync::OnceLock::new();
        SHARED
            .get_or_init(|| Self::derive().map(std::sync::Arc::new))
            .clone()
    }
    pub fn derive() -> Result<Self> {
        let profile = Self::profile();
        let mut setup = Vec::with_capacity(5);
        let started = Instant::now();
        let adoption_params = Params::new(ADOPTION_K);
        let adoption = Keys::derive::<0, 1>(
            &adoption_params,
            &keygen_witness::<0, 1>(profile, Action::Adopt)?,
        )?;
        setup.push((0, 1, started.elapsed()));
        let started = Instant::now();
        let capture = Keys::derive::<0, 0>(
            &adoption_params,
            &Witness::reserve_capture(
                [4; 32],
                [5; 32],
                i2::ReserveSelection {
                    pool: [1; 32],
                    predecessor: 0,
                },
                Fp::ONE,
                [6; 32],
                FieldBytes::from_field(Fp::from(9)),
            )?,
        )?;
        setup.push((0, 0, started.elapsed()));
        let started = Instant::now();
        let continuation_params = Params::new(CONTINUATION_K);
        let single = Keys::derive::<1, 1>(
            &continuation_params,
            &keygen_witness::<1, 1>(profile, Action::Settle)?,
        )?;
        setup.push((1, 1, started.elapsed()));
        let started = Instant::now();
        let split = Keys::derive::<1, 2>(
            &continuation_params,
            &keygen_witness::<1, 2>(profile, Action::Split)?,
        )?;
        setup.push((1, 2, started.elapsed()));
        let started = Instant::now();
        let merge_params = Params::new(MERGE_K);
        let merge = Keys::derive::<2, 1>(
            &merge_params,
            &keygen_witness::<2, 1>(profile, Action::Merge)?,
        )?;
        setup.push((2, 1, started.elapsed()));
        Ok(Self {
            profile,
            adoption_params,
            continuation_params,
            merge_params,
            capture,
            adoption,
            single,
            split,
            merge,
            setup,
        })
    }
    /// Standalone claim evidence is bound to its exact public statement. It is
    /// not a NAM candidate proof: NAM requires prove_bound with the full body intent.
    pub fn prove(&self, w: &Witness) -> Result<Evidence> {
        self.prove_bound(w, standalone_intent(&w.statement)?)
    }
    pub fn prove_bound(&self, w: &Witness, authorization: Id) -> Result<Evidence> {
        if authorization == [0; 32] {
            return Err(Reject::Context);
        }
        if w.statement.profile != self.profile {
            return Err(Reject::Context);
        }
        let fields = w.statement.fields()?;
        let proof = match statement_shape(&w.statement)? {
            (0, 0) => self
                .capture
                .prove::<0, 0>(&self.adoption_params, w, &fields, authorization),
            (0, 1) => self
                .adoption
                .prove::<0, 1>(&self.adoption_params, w, &fields, authorization),
            (1, 1) => {
                self.single
                    .prove::<1, 1>(&self.continuation_params, w, &fields, authorization)
            }
            (1, 2) => {
                self.split
                    .prove::<1, 2>(&self.continuation_params, w, &fields, authorization)
            }
            (2, 1) => self
                .merge
                .prove::<2, 1>(&self.merge_params, w, &fields, authorization),
            _ => Err(Reject::Encoding),
        }?;
        Ok(Evidence {
            statement: w.statement.clone(),
            proof,
        })
    }
    pub fn verify(&self, e: &Evidence) -> Result<CheckedClaim> {
        self.verify_bound(e, standalone_intent(&e.statement)?)
    }
    pub fn verify_bound(&self, e: &Evidence, authorization: Id) -> Result<CheckedClaim> {
        if authorization == [0; 32] {
            return Err(Reject::Context);
        }
        if e.statement.profile != self.profile {
            return Err(Reject::Context);
        }
        let fields = e.statement.fields()?;
        if e.proof.is_empty() || e.proof.len() > MAX_PROOF_BYTES {
            return Err(Reject::Encoding);
        }
        let (params, keys) = match statement_shape(&e.statement)? {
            (0, 0) => (&self.adoption_params, &self.capture),
            (0, 1) => (&self.adoption_params, &self.adoption),
            (1, 1) => (&self.continuation_params, &self.single),
            (1, 2) => (&self.continuation_params, &self.split),
            (2, 1) => (&self.merge_params, &self.merge),
            _ => return Err(Reject::Encoding),
        };
        let mut cursor = Cursor::new(e.proof.as_slice());
        let mut transcript = Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(&mut cursor);
        for limb in note::asset_limbs(authorization) {
            transcript.common_scalar(limb).map_err(|_| Reject::Proof)?;
        }
        verify_proof(
            params,
            &keys.vk,
            SingleVerifier::new(params),
            &[&[fields.as_slice()]],
            &mut transcript,
        )
        .map_err(|_| Reject::Proof)?;
        drop(transcript);
        if cursor.position() != e.proof.len() as u64 {
            return Err(Reject::Encoding);
        }
        Ok(CheckedClaim {
            statement: e.statement.clone(),
            evidence_id: e.identity()?,
        })
    }
}

fn standalone_intent(statement: &Statement) -> Result<Id> {
    Ok(digest(
        b"CEC/DPoS/standalone-claim-intent/v1",
        &[&statement.encode()?],
    ))
}

/// Fixed-shape non-authoritative openings for key generation only. They do not
/// adopt an entitlement or run economic admission; all keys are compiled here.
fn keygen_witness<const INPUTS: usize, const OUTPUTS: usize>(
    profile: Id,
    action: Action,
) -> Result<Witness> {
    let metadata = i2::Metadata {
        pool: [1; 32],
        role: crate::genesis_partition::Role::Delegation,
        class: i2::Class::Pending,
        units: super::units::Units::from_atoms(1)?.into(),
        effective_height: 1,
        maturity_seconds: 0,
        reservation: [0; 32],
        target_lineage: [0; 32],
        move_lineage: [0; 32],
        exposures: vec![],
    };
    let binding = [4; 32];
    let owner = FieldBytes::from_field(note::owner_hash(Fp::ONE));
    let zero = FieldBytes::from_field(Fp::ZERO);
    let mut inputs = Vec::with_capacity(INPUTS);
    let mut commitments = Vec::with_capacity(INPUTS);
    let mut nullifiers = Vec::with_capacity(INPUTS);
    for j in 0..INPUTS {
        let claim = Claim {
            owner,
            origin: [2 + j as u8; 32],
            rho: FieldBytes::from_field(Fp::from(3 + j as u64)),
            metadata: metadata.clone(),
        };
        commitments.push(claim.commitment(binding, profile)?);
        nullifiers.push(claim.nullifier(binding, profile, Fp::ONE)?);
        inputs.push(claim);
    }
    let mut memberships = Vec::with_capacity(INPUTS);
    let root = if INPUTS == 0 {
        zero
    } else {
        let tree = crate::proof::NoteTree::new(&commitments).map_err(|_| Reject::Artifact)?;
        for j in 0..INPUTS {
            memberships.push(tree.membership(j as u32).map_err(|_| Reject::Artifact)?);
        }
        tree.root()
    };
    let mut outputs = Vec::with_capacity(OUTPUTS);
    let mut public_outputs = Vec::with_capacity(OUTPUTS);
    for j in 0..OUTPUTS {
        let claim = Claim {
            owner,
            origin: [2; 32],
            rho: FieldBytes::from_field(Fp::from(10 + j as u64)),
            metadata: metadata.clone(),
        };
        public_outputs.push((claim.commitment(binding, profile)?, metadata.clone()));
        outputs.push(claim);
    }
    Ok(Witness {
        secret: Fp::ONE,
        inputs,
        memberships,
        outputs,
        payout: None,
        statement: Statement {
            nam_context: [6; 32],
            native_root: FieldBytes::from_field(Fp::from(9)),
            binding,
            profile,
            checkpoint: [5; 32],
            action,
            entitlement: if INPUTS == 0 { [2; 32] } else { [0; 32] },
            commission_selection: None,
            reserve_selection: None,
            target_atoms: None,
            move_destination: None,
            genesis_owner: if INPUTS == 0 { owner } else { zero },
            root,
            nullifiers,
            inputs: vec![metadata; INPUTS],
            outputs: public_outputs,
            payout_atoms: 0,
            payout_commitment: None,
        },
    })
}

/// A proof-verified private association, constructed only by this compiled verifier.
/// It does not attest live chain context, nullifier freshness or economic authority.
#[derive(Clone)]
pub struct CheckedClaim {
    statement: Statement,
    evidence_id: Id,
}
impl CheckedClaim {
    pub fn statement(&self) -> &Statement {
        &self.statement
    }
    pub fn profile(&self) -> Id {
        self.statement.profile
    }
    pub fn evidence_id(&self) -> Id {
        self.evidence_id
    }
}
