//! Owner-authorized delivery of one already-issued genesis locked right.
//! Proofs authorize an exact native note; only the native ledger consumes backing.
use crate::{
    Id, Reader, Reject, Result, digest,
    dpos::gadget::Config,
    genesis_partition::{AllocationKey, Locked, TRILLION},
    note::{self, FieldBytes, Opening},
    operation::{AdmissionPolicy, Body, Candidate, Context, Kind},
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
    sync::{Arc, OnceLock},
};

pub const MAX_STATEMENT: usize = 6 + 32 * 7 + 4 + 1 + 8 + 8;
const TAG: &[u8; 6] = b"NAMVS1";
const K: u32 = 11;

#[derive(Clone, PartialEq, Eq)]
pub struct Statement {
    pub nam_context: Id,
    /// Authenticated native genesis, schedule, config and initial-height binding.
    pub binding: Id,
    pub profile: Id,
    pub locked: Id,
    pub allocation: AllocationKey,
    pub owner: FieldBytes,
    pub tranche: u8,
    pub eligible_height: u64,
    pub amount: u64,
    pub output: FieldBytes,
}
impl Statement {
    pub fn for_locked(
        context: &Context,
        binding: Id,
        profile: Id,
        locked: &Locked,
        tranche: u8,
        output: FieldBytes,
    ) -> Result<Self> {
        let s = Self {
            nam_context: context.identity(),
            binding,
            profile,
            locked: locked.identity,
            allocation: locked.allocation,
            owner: locked.owner,
            tranche,
            eligible_height: locked.schedule.height(u64::from(tranche))?,
            amount: TRILLION,
            output,
        };
        s.encode()?;
        Ok(s)
    }
    /// Every right is independent. Claiming tranche45 never claims tranches2..44.
    pub fn source(&self) -> Id {
        source(self.locked, self.tranche)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        if [self.nam_context, self.binding, self.profile, self.locked].contains(&[0; 32])
            || self.allocation.asset != note::NATIVE
            || self.owner.is_zero()
            || self.output.is_zero()
            || !(1..=45).contains(&self.tranche)
            || self.amount != TRILLION
        {
            return Err(Reject::Bounds);
        }
        let mut b = TAG.to_vec();
        for id in [
            self.nam_context,
            self.binding,
            self.profile,
            self.locked,
            self.allocation.asset,
        ] {
            b.extend(id);
        }
        b.extend(self.allocation.ordinal.to_le_bytes());
        b.extend(self.owner.bytes());
        b.push(self.tranche);
        b.extend(self.eligible_height.to_le_bytes());
        b.extend(self.amount.to_le_bytes());
        b.extend(self.output.bytes());
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() > MAX_STATEMENT {
            return Err(Reject::Bounds);
        }
        let mut r = Reader::new(b);
        if r.array::<6>()? != *TAG {
            return Err(Reject::Encoding);
        }
        let s = Self {
            nam_context: r.array()?,
            binding: r.array()?,
            profile: r.array()?,
            locked: r.array()?,
            allocation: AllocationKey {
                asset: r.array()?,
                ordinal: r.u32()?,
            },
            owner: FieldBytes::new(r.array()?)?,
            tranche: r.byte()?,
            eligible_height: r.u64()?,
            amount: r.u64()?,
            output: FieldBytes::new(r.array()?)?,
        };
        r.end()?;
        if s.encode()? != b {
            return Err(Reject::Encoding);
        }
        Ok(s)
    }
    pub fn check_body(&self, b: &Body) -> Result<()> {
        if self.nam_context != b.context.identity() {
            return Err(Reject::Context);
        }
        // Zero fees are the selected policy. No fee may silently debit principal.
        if b.fee != 0 || !b.nullifiers.is_empty() || b.outputs != [self.output] || b.root.is_zero()
        {
            return Err(Reject::Shape);
        }
        Ok(())
    }
    pub fn check_locked(
        &self,
        locked: &Locked,
        context: &Context,
        binding: Id,
        profile: Id,
        height: u64,
    ) -> Result<()> {
        self.encode()?;
        if self.nam_context != context.identity()
            || self.binding != binding
            || self.profile != profile
            || self.locked != locked.identity
            || self.allocation != locked.allocation
            || self.owner != locked.owner
        {
            return Err(Reject::Authorization);
        }
        if locked.amount != 45 * TRILLION
            || self.eligible_height != locked.schedule.height(u64::from(self.tranche))?
            || height < self.eligible_height
        {
            return Err(Reject::Bounds);
        }
        Ok(())
    }
}
pub fn source(locked: Id, tranche: u8) -> Id {
    digest(b"NAM/vesting-original-right/v1", &[&locked, &[tranche]])
}

#[derive(Clone)]
struct Relation {
    secret: Fp,
    rho: Fp,
    public: Vec<Fp>,
    unknown: bool,
}
impl Circuit<Fp> for Relation {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;
    fn without_witnesses(&self) -> Self {
        Self {
            unknown: true,
            ..self.clone()
        }
    }
    fn configure(m: &mut ConstraintSystem<Fp>) -> Config {
        Config::configure(m)
    }
    fn synthesize(&self, c: Config, mut l: impl Layouter<Fp>) -> std::result::Result<(), Error> {
        let value = |v| {
            if self.unknown {
                Value::unknown()
            } else {
                Value::known(v)
            }
        };
        if self.public.len() != 7 {
            return Err(Error::Synthesis);
        }
        let mut public = Vec::new();
        for (i, v) in self.public.iter().enumerate() {
            let x = c.load(&mut l, value(*v))?;
            if i >= 3 {
                c.range(&mut l, &x, 128)?;
            }
            if i == 1 {
                c.range(&mut l, &x, 64)?;
            }
            l.constrain_instance(x.cell(), c.instance, i)?;
            public.push(x);
        }
        let secret = c.load(&mut l, value(self.secret))?;
        c.nonzero(&mut l, &secret)?;
        let owner_tag = c.constant(&mut l, Fp::from(note::OWNER_TAG))?;
        let owner = c.hash(&mut l, [owner_tag, secret])?;
        c.equal(&mut l, &owner, &public[0])?;
        let rho = c.load(&mut l, value(self.rho))?;
        let tag = c.constant(&mut l, Fp::from(note::NOTE_TAG))?;
        let zero = c.constant(&mut l, Fp::ZERO)?;
        let cm = c.hash(
            &mut l,
            [tag, zero.clone(), zero, public[1].clone(), owner, rho],
        )?;
        c.equal(&mut l, &cm, &public[2])?;
        Ok(())
    }
}
pub struct Artifacts {
    params: Params<vesta::Affine>,
    pk: ProvingKey<vesta::Affine>,
    vk: VerifyingKey<vesta::Affine>,
}
impl Artifacts {
    pub fn profile() -> Id {
        digest(
            b"NAM/vesting-owner-native-note/v1",
            &[
                include_bytes!("vesting.rs"),
                include_bytes!("dpos/gadget.rs"),
                include_bytes!("note.rs"),
                include_bytes!("../Cargo.toml"),
                include_bytes!("../../../Cargo.lock"),
            ],
        )
    }
    fn public(body: &Body) -> Result<Vec<Fp>> {
        let Kind::Vesting { statement } = &body.kind else {
            return Err(Reject::Shape);
        };
        let s = Statement::decode(statement)?;
        s.check_body(body)?;
        let mut p = vec![s.owner.field(), Fp::from(s.amount), s.output.field()];
        p.extend(note::asset_limbs(body.intent()?));
        p.extend(note::asset_limbs(Self::profile()));
        Ok(p)
    }
    pub fn derive() -> Result<Self> {
        let params = Params::new(K);
        let c = Relation {
            secret: Fp::ONE,
            rho: Fp::ONE,
            public: vec![Fp::ONE; 7],
            unknown: true,
        };
        let vk = keygen_vk(&params, &c).map_err(|_| Reject::Artifact)?;
        let pk = keygen_pk(&params, vk.clone(), &c).map_err(|_| Reject::Artifact)?;
        Ok(Self { params, pk, vk })
    }
    pub fn shared() -> Result<Arc<Self>> {
        static CACHE: OnceLock<Result<Arc<Artifacts>>> = OnceLock::new();
        CACHE.get_or_init(|| Self::derive().map(Arc::new)).clone()
    }
    /// Select the owner admission terms before proving; historical callers must
    /// explicitly select HistoricalNam2 rather than inheriting an absent policy.
    pub fn deliver(
        &self,
        context: &Context,
        root: FieldBytes,
        admission: AdmissionPolicy,
        statement: Statement,
        secret: FieldBytes,
        opening: &Opening,
    ) -> Result<Candidate> {
        if opening.asset != note::NATIVE
            || opening.amount != statement.amount
            || opening.owner != statement.owner
            || opening.commitment()? != statement.output
            || note::owner(secret.field())? != statement.owner.field()
        {
            return Err(Reject::Authorization);
        }
        let body = Body {
            admission,
            context: context.clone(),
            root,
            nullifiers: vec![],
            outputs: vec![statement.output],
            fee: 0,
            kind: Kind::Vesting {
                statement: statement.encode()?,
            },
        };
        let public = Self::public(&body)?;
        let c = Relation {
            secret: secret.field(),
            rho: opening.rho.field(),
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
        let candidate = Candidate {
            body,
            proof: t.finalize(),
            signature: None,
        };
        candidate.encode()?;
        Ok(candidate)
    }
    pub fn verify(&self, body: &Body, proof: &[u8]) -> Result<()> {
        let public = Self::public(body)?;
        if proof.is_empty() || proof.len() > crate::operation::MAX_PROOF {
            return Err(Reject::Proof);
        }
        let mut cursor = Cursor::new(proof);
        let mut t = Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(&mut cursor);
        verify_proof(
            &self.params,
            &self.vk,
            SingleVerifier::new(&self.params),
            &[&[public.as_slice()]],
            &mut t,
        )
        .map_err(|_| Reject::Proof)?;
        drop(t);
        if cursor.position() != proof.len() as u64 {
            return Err(Reject::Encoding);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::genesis_partition::Schedule;
    #[test]
    fn genuine_vesting_owner_output_and_exact_context() {
        let context = Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        };
        let secret = FieldBytes::from_field(Fp::from(7));
        let owner = FieldBytes::from_field(note::owner(secret.field()).unwrap());
        let locked = Locked {
            identity: [8; 32],
            allocation: AllocationKey {
                asset: note::NATIVE,
                ordinal: 4,
            },
            owner,
            amount: 45 * TRILLION,
            schedule: Schedule {
                origin_height: 11,
                interval_blocks: 2,
            },
            last_observed_height: 0,
            eligible_tranches: 0,
            released_tranches: 0,
            redeemed_tranches: 0,
            released_amount: 0,
            redeemed_amount: 0,
        };
        let output = Opening::new(note::NATIVE, TRILLION, owner).unwrap();
        let statement = Statement::for_locked(
            &context,
            [9; 32],
            [10; 32],
            &locked,
            45,
            output.commitment().unwrap(),
        )
        .unwrap();
        assert_eq!(statement.eligible_height, 101);
        assert!(
            statement
                .check_locked(&locked, &context, [9; 32], [10; 32], 100)
                .is_err()
        );
        statement
            .check_locked(&locked, &context, [9; 32], [10; 32], 101)
            .unwrap();
        let a = Artifacts::shared().unwrap();
        let c = a
            .deliver(
                &context,
                FieldBytes::from_field(Fp::ONE),
                AdmissionPolicy::ThroughHeight(101),
                statement.clone(),
                secret,
                &output,
            )
            .unwrap();
        a.verify(&c.body, &c.proof).unwrap();
        let bytes = c.encode().unwrap();
        assert!(Candidate::decode(&bytes).unwrap() == c);
        let policy_offset = 4 + 1 + 128 + 32 + 1 + 1 + 32 + 8;
        let mut missing = bytes.clone();
        missing.drain(policy_offset..policy_offset + 9);
        assert!(Candidate::decode(&missing).is_err());
        let mut unknown = bytes.clone();
        unknown[policy_offset] = 255;
        assert!(Candidate::decode(&unknown).is_err());
        let mut extended = bytes.clone();
        extended.insert(policy_offset + 9, 1);
        assert!(Candidate::decode(&extended).is_err());
        let original_id = c.identity().unwrap();
        for admission in [
            AdmissionPolicy::HistoricalNam2,
            AdmissionPolicy::NoExpiration,
            AdmissionPolicy::ThroughHeight(100),
            AdmissionPolicy::ThroughHeight(102),
            AdmissionPolicy::ThroughHeight(u64::MAX),
        ] {
            let mut changed = c.clone();
            changed.body.admission = admission;
            // Recomputed public identity cannot repair the original owner proof.
            assert_ne!(changed.identity().unwrap(), original_id);
            assert_eq!(a.verify(&changed.body, &changed.proof), Err(Reject::Proof));
        }
        let explicit = a
            .deliver(
                &context,
                c.body.root,
                AdmissionPolicy::NoExpiration,
                statement.clone(),
                secret,
                &output,
            )
            .unwrap();
        a.verify(&explicit.body, &explicit.proof).unwrap();
        assert_eq!(explicit.body.admission, AdmissionPolicy::NoExpiration);
        assert!(Candidate::decode(&explicit.encode().unwrap()).unwrap() == explicit);
        assert!(matches!(
            a.deliver(
                &context,
                c.body.root,
                AdmissionPolicy::ThroughHeight(0),
                statement.clone(),
                secret,
                &output,
            ),
            Err(Reject::Shape)
        ));
        for change in 0..9 {
            let mut b = c.body.clone();
            let mut s = statement.clone();
            match change {
                0 => s.owner = FieldBytes::from_field(Fp::from(9)),
                1 => s.tranche = 44,
                2 => {
                    s.output = FieldBytes::from_field(Fp::from(2));
                    b.outputs = vec![s.output];
                }
                3 => s.amount -= 1,
                4 => {
                    b.context.genesis[0] ^= 1;
                    s.nam_context = b.context.identity();
                }
                5 => b.fee = 1,
                6 => s.eligible_height -= 1,
                7 => s.binding[0] ^= 1,
                _ => s.profile[0] ^= 1,
            }
            if let Ok(encoded) = s.encode() {
                b.kind = Kind::Vesting { statement: encoded };
            } else {
                continue;
            }
            assert!(a.verify(&b, &c.proof).is_err());
        }
        assert!(
            a.deliver(
                &context,
                c.body.root,
                AdmissionPolicy::HistoricalNam2,
                statement,
                FieldBytes::from_field(Fp::from(9)),
                &output
            )
            .is_err()
        );
        assert_ne!(source(locked.identity, 1), source(locked.identity, 45));
    }
}
