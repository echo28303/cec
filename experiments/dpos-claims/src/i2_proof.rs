//! Targeted private association. All public arithmetic is checked by Harness;
//! public metadata digests are full 256-bit IDs, never reduced modulo Fp.
use crate::{
    Reject, Result,
    gadget::{Cell, Config},
    i2::{self, Action, Claim, Evidence, Statement, Witness},
};
use cec_nam::{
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
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};
use pasta_curves::{Fp, vesta};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::{
    io::Cursor,
    time::{Duration, Instant},
};

pub(crate) const ADOPTION_K: u32 = 12;
pub(crate) const CONTINUATION_K: u32 = 14;
#[derive(Clone)]
pub(crate) struct Relation<const ADOPT: bool> {
    pub(crate) witness: Witness,
    pub(crate) public: Vec<Fp>,
    unknown: bool,
}
impl<const ADOPT: bool> Relation<ADOPT> {
    pub(crate) fn new(w: &Witness) -> Result<Self> {
        Ok(Self {
            witness: w.clone(),
            public: w.statement.fields()?,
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
        origin: &[Cell; 2],
    ) -> std::result::Result<(Cell, Cell), Error> {
        let private_owner = self.load(c, l, claim.owner.field())?;
        c.equal(l, &private_owner, owner)?;
        let limbs = note::asset_limbs(claim.origin);
        for (v, expected) in limbs.iter().zip(origin) {
            let x = self.load(c, l, *v)?;
            c.range(l, &x, 128)?;
            c.equal(l, &x, expected)?;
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
        Ok((c.tagged(l, i2::CLAIM_TAG, values)?, rho))
    }
}
impl<const ADOPT: bool> Circuit<Fp> for Relation<ADOPT> {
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
        let expected = if ADOPT { 10 } else { 15 };
        if self.public.len() != expected || self.witness.outputs.len() != if ADOPT { 1 } else { 2 }
        {
            return Err(Error::Synthesis);
        }
        let mut public = Vec::with_capacity(expected);
        for (i, v) in self.public.iter().enumerate() {
            let cell = self.load(&c, &mut l, *v)?;
            let limb = if ADOPT {
                matches!(i,0..=5|8..=9)
            } else {
                matches!(i,0..=3|6..=7|9..=10|12..=13)
            };
            if limb {
                c.range(&mut l, &cell, 128)?;
            }
            if !ADOPT && i == 14 {
                c.range(&mut l, &cell, 2)?;
            }
            l.constrain_instance(cell.cell(), c.instance, i)?;
            public.push(cell);
        }
        let secret = self.load(&c, &mut l, self.witness.secret)?;
        c.nonzero(&mut l, &secret)?;
        let tag = c.constant(&mut l, Fp::from(note::OWNER_TAG))?;
        let owner = c.hash(&mut l, [tag, secret.clone()])?;
        let origin = if ADOPT {
            [public[4].clone(), public[5].clone()]
        } else {
            let input = self.witness.input.as_ref().ok_or(Error::Synthesis)?;
            let limbs = note::asset_limbs(input.origin);
            let a = self.load(&c, &mut l, limbs[0])?;
            let b = self.load(&c, &mut l, limbs[1])?;
            c.range(&mut l, &a, 128)?;
            c.range(&mut l, &b, 128)?;
            [a, b]
        };
        if ADOPT {
            c.equal(&mut l, &owner, &public[6])?;
            let (cm, _) = self.opening(
                &c,
                &mut l,
                &self.witness.outputs[0],
                &public,
                [public[8].clone(), public[9].clone()],
                &owner,
                &origin,
            )?;
            c.equal(&mut l, &cm, &public[7])?;
        } else {
            let input = self.witness.input.as_ref().ok_or(Error::Synthesis)?;
            let (cm, input_rho) = self.opening(
                &c,
                &mut l,
                input,
                &public,
                [public[6].clone(), public[7].clone()],
                &owner,
                &origin,
            )?;
            let membership = self.witness.membership.as_ref().ok_or(Error::Synthesis)?;
            let root = c.tree(
                &mut l,
                cm.clone(),
                &membership.siblings.map(|s| s.field()),
                membership.position,
                self.unknown,
                note::TREE_TAG,
            )?;
            c.equal(&mut l, &root, &public[4])?;
            let tag = c.constant(&mut l, Fp::from(i2::NF_TAG))?;
            let nf = c.hash(&mut l, [tag, secret, cm])?;
            c.equal(&mut l, &nf, &public[5])?;
            let mut rhos = vec![input_rho];
            for (j, out) in self.witness.outputs.iter().enumerate() {
                let i = 8 + 3 * j;
                let (cm, rho) = self.opening(
                    &c,
                    &mut l,
                    out,
                    &public,
                    [public[i + 1].clone(), public[i + 2].clone()],
                    &owner,
                    &origin,
                )?;
                c.equal(&mut l, &cm, &public[i])?;
                for old in &rhos {
                    let d = c.sub(&mut l, &rho, old)?;
                    c.nonzero(&mut l, &d)?;
                }
                rhos.push(rho);
            }
        }
        Ok(())
    }
}

pub struct Artifacts {
    adoption_params: Params<vesta::Affine>,
    continuation_params: Params<vesta::Affine>,
    adoption_vk: VerifyingKey<vesta::Affine>,
    adoption_pk: ProvingKey<vesta::Affine>,
    continuation_vk: VerifyingKey<vesta::Affine>,
    continuation_pk: ProvingKey<vesta::Affine>,
    pub adoption_setup: Duration,
    pub continuation_setup: Duration,
}
impl Artifacts {
    pub fn profile() -> Id {
        digest(b"DPoS/I2/compiled-private-association/v1",&[
        b"adopt-K12/continue-K14:canonical-public-u128-u64:ctx256:profile256:origin256:meta256:private-owner:private-index32:action-independent-NF:Blake2b-Challenge255",
        include_bytes!("i2.rs"),include_bytes!("i2_value.rs"),include_bytes!("i2_proof.rs"),include_bytes!("gadget.rs"),
        include_bytes!("../Cargo.toml"),include_bytes!("../Cargo.lock"),include_bytes!("../../../Cargo.lock"),
        include_bytes!("../../../crates/cec-nam/Cargo.toml"),include_bytes!("../../../crates/cec-nam/src/lib.rs"),
        include_bytes!("../../../crates/cec-nam/src/registry.rs"),include_bytes!("../../../crates/cec-nam/src/supply.rs"),
        include_bytes!("../../../crates/cec-nam/src/note.rs"),include_bytes!("../../../crates/cec-nam/src/genesis.rs"),
        include_bytes!("../../../crates/cec-nam/src/genesis_partition.rs"),include_bytes!("../../../crates/cec-nam/src/proof.rs"),
        include_bytes!("../../../crates/cec-nam/src/operation.rs"),
    ])
    }
    pub fn derive() -> Result<Self> {
        // Fixed-shape non-authoritative keygen witness. Values do not create
        // accepted rights; both VKs come only from the compiled circuits.
        let dummy = crate::i2::Metadata {
            pool: [1; 32],
            role: cec_nam::genesis_partition::Role::Delegation,
            class: crate::i2::Class::Pending,
            value: crate::i2_value::Rational::integer(1)?,
            effective_height: 1,
            maturity_seconds: 0,
            exposures: vec![],
        };
        let claim = Claim {
            owner: FieldBytes::from_field(note::owner_hash(Fp::ONE)),
            origin: [2; 32],
            rho: FieldBytes::from_field(Fp::from(3)),
            metadata: dummy.clone(),
        };
        let zero = FieldBytes::from_field(Fp::ZERO);
        let cm = claim.commitment([4; 32], Self::profile())?;
        let mut w = Witness {
            secret: Fp::ONE,
            input: None,
            membership: None,
            outputs: vec![claim.clone()],
            statement: Statement {
                binding: [4; 32],
                profile: Self::profile(),
                action: Action::Adopt,
                entitlement: [2; 32],
                genesis_owner: claim.owner,
                root: zero,
                nullifier: zero,
                input: None,
                outputs: vec![(cm, dummy.clone())],
            },
        };
        let started = Instant::now();
        let adoption_params = Params::new(ADOPTION_K);
        let circuit = Relation::<true>::new(&w)?;
        let adoption_vk = keygen_vk(&adoption_params, &circuit).map_err(|_| Reject::Artifact)?;
        let adoption_pk = keygen_pk(&adoption_params, adoption_vk.clone(), &circuit)
            .map_err(|_| Reject::Artifact)?;
        let adoption_setup = started.elapsed();
        let tree = cec_nam::proof::NoteTree::new(&[cm]).map_err(|_| Reject::Artifact)?;
        w.input = Some(claim.clone());
        w.membership = Some(tree.membership(0).map_err(|_| Reject::Artifact)?);
        w.outputs.push(claim);
        w.statement.action = Action::Split;
        w.statement.entitlement = [0; 32];
        w.statement.genesis_owner = zero;
        w.statement.root = tree.root();
        w.statement.nullifier = FieldBytes::from_field(Fp::ONE);
        w.statement.input = Some(dummy.clone());
        w.statement.outputs.push((cm, dummy));
        let started = Instant::now();
        let continuation_params = Params::new(CONTINUATION_K);
        let circuit = Relation::<false>::new(&w)?;
        let continuation_vk =
            keygen_vk(&continuation_params, &circuit).map_err(|_| Reject::Artifact)?;
        let continuation_pk = keygen_pk(&continuation_params, continuation_vk.clone(), &circuit)
            .map_err(|_| Reject::Artifact)?;
        Ok(Self {
            adoption_params,
            continuation_params,
            adoption_vk,
            adoption_pk,
            continuation_vk,
            continuation_pk,
            adoption_setup,
            continuation_setup: started.elapsed(),
        })
    }
    pub fn prove(&self, w: &Witness) -> Result<Evidence> {
        if w.statement.profile != Self::profile() {
            return Err(Reject::Context);
        }
        let fields = w.statement.fields()?;
        let mut transcript = Blake2bWrite::<_, vesta::Affine, Challenge255<_>>::init(vec![]);
        if w.statement.action == Action::Adopt {
            create_proof(
                &self.adoption_params,
                &self.adoption_pk,
                &[Relation::<true>::new(w)?],
                &[&[fields.as_slice()]],
                UnwrapErr(SysRng),
                &mut transcript,
            )
        } else {
            create_proof(
                &self.continuation_params,
                &self.continuation_pk,
                &[Relation::<false>::new(w)?],
                &[&[fields.as_slice()]],
                UnwrapErr(SysRng),
                &mut transcript,
            )
        }
        .map_err(|_| Reject::Proof)?;
        Ok(Evidence {
            statement: w.statement.clone(),
            proof: transcript.finalize(),
        })
    }
    pub fn verify(&self, e: &Evidence) -> Result<()> {
        if e.statement.profile != Self::profile() {
            return Err(Reject::Context);
        }
        let fields = e.statement.fields()?;
        if e.proof.is_empty() || e.proof.len() > 65536 {
            return Err(Reject::Encoding);
        }
        let (params, vk) = if e.statement.action == Action::Adopt {
            (&self.adoption_params, &self.adoption_vk)
        } else {
            (&self.continuation_params, &self.continuation_vk)
        };
        let mut cursor = Cursor::new(e.proof.as_slice());
        let mut transcript = Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(&mut cursor);
        verify_proof(
            params,
            vk,
            SingleVerifier::new(params),
            &[&[fields.as_slice()]],
            &mut transcript,
        )
        .map_err(|_| Reject::Proof)?;
        drop(transcript);
        if cursor.position() != e.proof.len() as u64 {
            return Err(Reject::Encoding);
        }
        Ok(())
    }
}
