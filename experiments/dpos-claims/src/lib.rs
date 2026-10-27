//! Isolated S02 proof component. No production admission, signing, storage or PNDR.
mod circuit;
pub mod effective;
mod gadget;
pub mod i2;
mod i2_proof;
pub mod i2_value;
#[cfg(test)]
mod i2_fixture;
#[cfg(test)]
mod i2_tests;
pub mod genesis_plan;
pub mod owner_auth;
pub mod registry;
#[cfg(test)]
mod s03_tests;
#[cfg(test)]
mod s04_tests;
mod state;
#[cfg(test)]
mod tests;
pub mod vesting;
use cec_nam::{
    Id, digest,
    note::{self, FieldBytes, Opening},
    operation::Context,
    proof::Membership,
};
use circuit::{Continuation, Funding};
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
pub use state::{ContinuationWitness, FixtureState, FundingWitness, OwnedClaim};
use std::{
    io::Cursor,
    time::{Duration, Instant},
};
const CLAIM_TAG: u64 = 0x44504301;
const CLAIM_NF_TAG: u64 = 0x44504302;
const AUTH_TAG: u64 = 0x44504303;
const AUTH_TREE_TAG: u64 = 0x44504304;
const WINDOW: u64 = 604800;
pub const K: u32 = 14;
pub const LAYOUT:&[u8]=b"CEC/DPoS/S02/v1:fund-native32/claim32:owner-private:NF-NAM/action-independent-claim:context128x2,profile128x2,pool128x2:rat-u32-den1or3:one-history:Blake2b-Challenge255";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Encoding,
    Bounds,
    Context,
    State,
    Conflict,
    Proof,
    Artifact,
    Authorization,
}
pub type Result<T> = std::result::Result<T, Reject>;
#[derive(Clone, PartialEq, Eq)]
pub struct Binding {
    pub context: Context,
    pub network: Id,
    pub profile: Id,
    pub pool: Id,
}
impl Binding {
    fn identity(&self) -> Id {
        digest(
            b"DPoS/S02/context",
            &[&self.network, &self.context.identity()],
        )
    }
    fn public(&self, epoch: u32) -> Vec<Fp> {
        [
            note::asset_limbs(self.identity()).to_vec(),
            note::asset_limbs(self.profile).to_vec(),
            note::asset_limbs(self.pool).to_vec(),
            vec![Fp::from(epoch as u64)],
        ]
        .concat()
    }
    pub fn synthetic(profile: Id) -> Self {
        Self {
            network: digest(b"DPoS fixture/network", &[]),
            context: Context {
                bootstrap: digest(b"DPoS fixture/bootstrap", &[]),
                genesis: digest(b"DPoS fixture/genesis", &[]),
                proof: digest(b"DPoS fixture/NAM-profile", &[]),
                policy: digest(b"DPoS fixture/policy", &[]),
            },
            profile,
            pool: digest(b"DPoS fixture/pool", &[]),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Fund = 1,
    SplitExit = 2,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Statement {
    action: Action,
    values: Vec<Fp>,
}
impl Statement {
    pub fn action(&self) -> Action {
        self.action
    }
    pub fn field_count(&self) -> usize {
        self.values.len()
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut b = b"CEC-DPoS-S02\x01".to_vec();
        b.push(self.action as u8);
        for x in &self.values {
            b.extend(x.to_repr());
        }
        b
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let tag = b"CEC-DPoS-S02\x01";
        if !bytes.starts_with(tag) {
            return Err(Reject::Encoding);
        }
        let action = match bytes.get(tag.len()) {
            Some(1) => Action::Fund,
            Some(2) => Action::SplitExit,
            _ => return Err(Reject::Encoding),
        };
        let n = match action {
            Action::Fund => 16,
            Action::SplitExit => 26,
        };
        if bytes.len() != tag.len() + 1 + n * 32 {
            return Err(Reject::Encoding);
        }
        let mut values = vec![];
        for p in bytes[tag.len() + 1..].chunks_exact(32) {
            values.push(
                Option::<Fp>::from(Fp::from_repr(p.try_into().unwrap())).ok_or(Reject::Encoding)?,
            );
        }
        Ok(Self { action, values })
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct Evidence {
    pub statement: Statement,
    pub proof: Vec<u8>,
}
pub struct Observations {
    pub funding_setup: Duration,
    pub continuation_setup: Duration,
}
/// Parameters/VKs are derived from the two compiled circuits; none can be supplied.
/// Source/lock identity is independently bound by the public profile and verifier.
pub struct Artifacts {
    params: Params<vesta::Affine>,
    funding_vk: VerifyingKey<vesta::Affine>,
    funding_pk: ProvingKey<vesta::Affine>,
    continuation_vk: VerifyingKey<vesta::Affine>,
    continuation_pk: ProvingKey<vesta::Affine>,
    profile: Id,
    pub observations: Observations,
}
impl Artifacts {
    pub fn profile() -> Id {
        digest(
            b"DPoS/S02/compiled-profile",
            &[
                LAYOUT,
                include_bytes!("circuit.rs"),
                include_bytes!("gadget.rs"),
                include_bytes!("lib.rs"),
                include_bytes!("state.rs"),
                include_bytes!("registry.rs"),
                include_bytes!("owner_auth.rs"),
                include_bytes!("genesis_plan.rs"),
                include_bytes!("vesting.rs"),
                include_bytes!("../Cargo.toml"),
                include_bytes!("../Cargo.lock"),
                include_bytes!("../../../crates/cec-nam/src/note.rs"),
                include_bytes!("../../../crates/cec-nam/src/operation.rs"),
                include_bytes!("../../../crates/cec-nam/src/proof.rs"),
            ],
        )
    }
    pub fn derive() -> Result<Self> {
        let start = Instant::now();
        let params = Params::new(K);
        let (f, c) = state::empty_circuits(Self::profile());
        let funding_vk = keygen_vk(&params, &f).map_err(|_| Reject::Artifact)?;
        let funding_pk =
            keygen_pk(&params, funding_vk.clone(), &f).map_err(|_| Reject::Artifact)?;
        let funding_setup = start.elapsed();
        let start = Instant::now();
        let continuation_vk = keygen_vk(&params, &c).map_err(|_| Reject::Artifact)?;
        let continuation_pk =
            keygen_pk(&params, continuation_vk.clone(), &c).map_err(|_| Reject::Artifact)?;
        Ok(Self {
            params,
            funding_vk,
            funding_pk,
            continuation_vk,
            continuation_pk,
            profile: Self::profile(),
            observations: Observations {
                funding_setup,
                continuation_setup: start.elapsed(),
            },
        })
    }
    fn check_profile(&self, s: &Statement) -> Result<()> {
        if s.values.get(2..4) != Some(note::asset_limbs(self.profile).as_slice()) {
            return Err(Reject::Context);
        }
        Ok(())
    }
    pub fn prove_funding(&self, w: &FundingWitness) -> Result<Evidence> {
        self.prove_f(&w.0)
    }
    fn prove_f(&self, w: &Funding) -> Result<Evidence> {
        let statement = Statement {
            action: Action::Fund,
            values: w.public.clone(),
        };
        self.check_profile(&statement)?;
        let mut transcript = Blake2bWrite::<_, vesta::Affine, Challenge255<_>>::init(vec![]);
        create_proof(
            &self.params,
            &self.funding_pk,
            &[w.clone()],
            &[&[statement.values.as_slice()]],
            UnwrapErr(SysRng),
            &mut transcript,
        )
        .map_err(|_| Reject::Proof)?;
        Ok(Evidence {
            statement,
            proof: transcript.finalize(),
        })
    }
    pub fn prove_continuation(&self, w: &ContinuationWitness) -> Result<Evidence> {
        let statement = Statement {
            action: Action::SplitExit,
            values: w.0.public.clone(),
        };
        self.check_profile(&statement)?;
        let mut transcript = Blake2bWrite::<_, vesta::Affine, Challenge255<_>>::init(vec![]);
        create_proof(
            &self.params,
            &self.continuation_pk,
            &[w.0.clone()],
            &[&[statement.values.as_slice()]],
            UnwrapErr(SysRng),
            &mut transcript,
        )
        .map_err(|_| Reject::Proof)?;
        Ok(Evidence {
            statement,
            proof: transcript.finalize(),
        })
    }
    pub fn verify(&self, e: &Evidence) -> Result<()> {
        let n = match e.statement.action {
            Action::Fund => 16,
            Action::SplitExit => 26,
        };
        if e.statement.values.len() != n || e.proof.is_empty() || e.proof.len() > 65536 {
            return Err(Reject::Encoding);
        }
        self.check_profile(&e.statement)?;
        let vk = match e.statement.action {
            Action::Fund => &self.funding_vk,
            Action::SplitExit => &self.continuation_vk,
        };
        let mut cursor = Cursor::new(e.proof.as_slice());
        let mut transcript = Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(&mut cursor);
        verify_proof(
            &self.params,
            vk,
            SingleVerifier::new(&self.params),
            &[&[e.statement.values.as_slice()]],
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
fn random() -> Fp {
    Fp::random(&mut UnwrapErr(SysRng))
}
