//! Preparation-only knowledge of the existing NAM financial owner secret.
//! This authorizes canonical preparation data, never a native spend or signature.
use crate::{gadget::Config, *};
use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    plonk::{Circuit, ConstraintSystem, Error},
};

const OWNER_K: u32 = 10;
#[derive(Clone)]
struct OwnerCircuit {
    secret: Fp,
    public: Vec<Fp>,
    unknown: bool,
}
impl Circuit<Fp> for OwnerCircuit {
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
        let value = |v| {
            if self.unknown {
                Value::unknown()
            } else {
                Value::known(v)
            }
        };
        let s = c.load(&mut l, value(self.secret))?;
        c.nonzero(&mut l, &s)?;
        let tag = c.constant(&mut l, Fp::from(note::OWNER_TAG))?;
        let owner = c.hash(&mut l, [tag, s])?;
        l.constrain_instance(owner.cell(), c.instance, 0)?;
        // All four digest/profile limbs enter the circuit and transcript. They
        // cannot be retargeted without a fresh owner-knowledge proof.
        for (i, v) in self.public.iter().enumerate().skip(1) {
            let x = c.load(&mut l, value(*v))?;
            c.range(&mut l, &x, 128)?;
            l.constrain_instance(x.cell(), c.instance, i)?;
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct OwnerEvidence {
    pub(crate) proof: Vec<u8>,
}
pub struct OwnerArtifacts {
    params: Params<vesta::Affine>,
    pk: ProvingKey<vesta::Affine>,
    vk: VerifyingKey<vesta::Affine>,
}
impl OwnerArtifacts {
    pub fn profile() -> Id {
        digest(
            b"DPoS/S03/NAM-owner-authorization/v1",
            &[
                include_bytes!("owner_auth.rs"),
                include_bytes!("gadget.rs"),
                include_bytes!("../Cargo.toml"),
                include_bytes!("../Cargo.lock"),
                include_bytes!("../../../crates/cec-nam/src/note.rs"),
            ],
        )
    }
    fn public(owner: FieldBytes, instruction: Id) -> Vec<Fp> {
        let mut p = vec![owner.field()];
        p.extend(note::asset_limbs(instruction));
        p.extend(note::asset_limbs(Self::profile()));
        p
    }
    pub fn derive() -> Result<Self> {
        let params = Params::new(OWNER_K);
        let circuit = OwnerCircuit {
            secret: Fp::ONE,
            public: Self::public(FieldBytes::from_field(note::owner_hash(Fp::ONE)), [1; 32]),
            unknown: false,
        };
        let vk = keygen_vk(&params, &circuit).map_err(|_| Reject::Artifact)?;
        let pk = keygen_pk(&params, vk.clone(), &circuit).map_err(|_| Reject::Artifact)?;
        Ok(Self { params, pk, vk })
    }
    pub fn prove(&self, secret: Fp, instruction: Id) -> Result<OwnerEvidence> {
        let owner = FieldBytes::from_field(note::owner(secret).map_err(|_| Reject::Authorization)?);
        let public = Self::public(owner, instruction);
        let c = OwnerCircuit {
            secret,
            public: public.clone(),
            unknown: false,
        };
        let mut t = Blake2bWrite::<_, vesta::Affine, Challenge255<_>>::init(vec![]);
        create_proof(
            &self.params,
            &self.pk,
            &[c],
            &[&[public.as_slice()]],
            UnwrapErr(SysRng),
            &mut t,
        )
        .map_err(|_| Reject::Proof)?;
        Ok(OwnerEvidence {
            proof: t.finalize(),
        })
    }
    pub fn verify(
        &self,
        owner: FieldBytes,
        instruction: Id,
        evidence: &OwnerEvidence,
    ) -> Result<()> {
        if owner.is_zero() || evidence.proof.is_empty() || evidence.proof.len() > 65536 {
            return Err(Reject::Encoding);
        }
        let public = Self::public(owner, instruction);
        let mut cursor = Cursor::new(evidence.proof.as_slice());
        let mut transcript = Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(&mut cursor);
        verify_proof(
            &self.params,
            &self.vk,
            SingleVerifier::new(&self.params),
            &[&[public.as_slice()]],
            &mut transcript,
        )
        .map_err(|_| Reject::Authorization)?;
        drop(transcript);
        if cursor.position() != evidence.proof.len() as u64 {
            return Err(Reject::Encoding);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_proofs::dev::MockProver;
    #[test]
    fn private_owner_witness_refusals() {
        let owner = FieldBytes::from_field(note::owner(Fp::from(7)).unwrap());
        let public = OwnerArtifacts::public(owner, [3; 32]);
        for secret in [Fp::ZERO, Fp::from(8)] {
            let circuit = OwnerCircuit {
                secret,
                public: public.clone(),
                unknown: false,
            };
            assert!(
                MockProver::run(OWNER_K, &circuit, vec![public.clone()])
                    .unwrap()
                    .verify()
                    .is_err()
            );
        }
        let circuit = OwnerCircuit {
            secret: Fp::from(7),
            public: public.clone(),
            unknown: false,
        };
        assert!(
            MockProver::run(OWNER_K, &circuit, vec![public])
                .unwrap()
                .verify()
                .is_ok()
        );
    }
}
