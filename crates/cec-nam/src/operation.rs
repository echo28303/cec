//! Explicit profile-selected wire contracts. Candidate means syntactically parsed only.
//! Monetary proof bytes are opaque here: there is no VerifiedEffect constructor.
use crate::{Id, Reader, Reject, Result, digest, note::FieldBytes, put_bytes, supply};
use ed25519_dalek::Signature;

pub const MAX_INPUTS: usize = crate::note::INPUTS;
pub const MAX_OUTPUTS: usize = crate::note::OUTPUTS;
pub const MAX_PROOF: usize = 65_536;
pub const MAX_CANDIDATE: usize = 67_000;
#[derive(Clone, PartialEq, Eq)]
pub struct Context {
    pub bootstrap: Id,
    pub genesis: Id,
    pub proof: Id,
    pub policy: Id,
}
impl Context {
    fn put(&self, out: &mut Vec<u8>) {
        out.extend(self.bootstrap);
        out.extend(self.genesis);
        out.extend(self.proof);
        out.extend(self.policy);
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            bootstrap: r.array()?,
            genesis: r.array()?,
            proof: r.array()?,
            policy: r.array()?,
        })
    }
    pub fn identity(&self) -> Id {
        let mut bytes = Vec::with_capacity(128);
        self.put(&mut bytes);
        digest(b"NAM/context", &[&bytes])
    }
}
#[derive(Clone, PartialEq, Eq)]
pub enum Kind {
    Transfer,
    /// Current public protected swap statement; one raw proof in Candidate.proof.
    Swap {
        statement: Vec<u8>,
    },
    /// Canonical maintained claim statement; proof bytes live in Candidate.proof.
    DposClaim {
        statement: Vec<u8>,
    },
    /// Live staking administration, distinct from token issuer controls.
    DposAdmin {
        statement: Vec<u8>,
    },
    /// One already-issued locked genesis right delivered to its proved owner.
    Vesting {
        statement: Vec<u8>,
    },
    FeeContribution {
        target: Id,
        exclusion: Id,
    },
    Register {
        asset: Id,
        precision: u8,
        policy: supply::SupplyPolicy,
        issuer: Id,
        nonce: u64,
    },
    Mint {
        asset: Id,
        amount: u128,
        nonce: u64,
    },
    Burn {
        asset: Id,
        amount: u128,
        nonce: u64,
    },
    Rotate {
        asset: Id,
        new_issuer: Id,
        nonce: u64,
    },
    NativeReward {
        eligible_index: u64,
        amount: u128,
    },
}
impl Kind {
    pub fn tag(&self) -> u8 {
        match self {
            Self::Transfer => 1,
            Self::Swap { .. } => 9,
            Self::FeeContribution { .. } => 2,
            Self::Register { .. } => 3,
            Self::Mint { .. } => 4,
            Self::Burn { .. } => 5,
            Self::Rotate { .. } => 6,
            Self::NativeReward { .. } => 7,
            Self::DposClaim { .. } => 8,
            Self::DposAdmin { .. } => 10,
            Self::Vesting { .. } => 11,
        }
    }
    pub fn needs_signature(&self) -> bool {
        matches!(
            self,
            Self::Register { .. }
                | Self::Mint { .. }
                | Self::Burn { .. }
                | Self::Rotate { .. }
                | Self::DposAdmin { .. }
        )
    }
}
/// Owner-authenticated first-reservation admission policy. A height bound is
/// inclusive and never authorizes cancellation or release of an existing duty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionPolicy {
    /// The unchanged NAM2 grammar for explicitly supported historical profiles.
    /// This is not an absent-field spelling of NAM3 NoExpiration.
    HistoricalNam2,
    NoExpiration,
    ThroughHeight(u64),
}

#[derive(Clone, PartialEq, Eq)]
pub struct Body {
    pub context: Context,
    pub root: FieldBytes,
    /// Strict ascending canonical field-byte order. No zero/dummy wire entries.
    pub nullifiers: Vec<FieldBytes>,
    /// Author-selected order, retained by proof, append and all private locators.
    pub outputs: Vec<FieldBytes>,
    pub fee: u64,
    pub admission: AdmissionPolicy,
    pub kind: Kind,
}
impl Body {
    /// Fee-free controls have no fictitious note proof in either selected grammar.
    pub fn needs_proof(&self) -> bool {
        !matches!(
            self.kind,
            Kind::Register { .. } | Kind::Rotate { .. } | Kind::DposAdmin { .. }
        ) || self.fee != 0
    }
    pub fn validate(&self) -> Result<()> {
        if let AdmissionPolicy::ThroughHeight(height) = self.admission {
            if height == 0
                || !matches!(
                    self.kind,
                    Kind::Transfer
                        | Kind::FeeContribution { .. }
                        | Kind::DposAdmin { .. }
                        | Kind::DposClaim { .. }
                        | Kind::Register { .. }
                        | Kind::Mint { .. }
                        | Kind::Burn { .. }
                        | Kind::Rotate { .. }
                        | Kind::Vesting { .. }
                )
            {
                return Err(Reject::Shape);
            }
        }
        if self.nullifiers.len() > MAX_INPUTS || self.outputs.len() > MAX_OUTPUTS {
            return Err(Reject::Bounds);
        }
        for n in self.nullifiers.iter().chain(self.outputs.iter()) {
            if n.bytes() == [0; 32] {
                return Err(Reject::Shape);
            }
        }
        if self
            .nullifiers
            .windows(2)
            .any(|p| p[0].bytes() >= p[1].bytes())
            || self
                .outputs
                .iter()
                .enumerate()
                .any(|(i, c)| self.outputs[..i].contains(c))
        {
            return Err(Reject::Shape);
        }
        if self.needs_proof() && self.root.bytes() == [0; 32] {
            return Err(Reject::Shape);
        }
        match &self.kind {
            Kind::Vesting { statement } => {
                crate::vesting::Statement::decode(statement)?.check_body(self)?;
            }
            Kind::DposAdmin { statement } => {
                let control = crate::dpos::admin::ControlRequest::decode(statement)?;
                if control.nam_context != self.context.identity() {
                    return Err(Reject::Context);
                }
                self.control_shape()?;
            }
            Kind::Swap { statement } => {
                let s = crate::swap::Statement::decode(statement)?;
                s.check_body(self)?;
            }
            Kind::DposClaim { statement } => {
                let claim =
                    crate::dpos::Statement::decode(statement).map_err(|_| Reject::Encoding)?;
                if claim.nam_context != self.context.identity() || claim.native_root != self.root {
                    return Err(Reject::Context);
                }
                // Claim nullifiers and liquid funding are distinct authenticated domains.
                // The common native conflict set includes their sorted union once.
                if claim
                    .nullifiers
                    .iter()
                    .any(|n| !self.nullifiers.contains(n))
                {
                    return Err(Reject::Shape);
                }
                let funding = self.claim_funding_nullifiers(&claim)?;
                let change = self.claim_funding_outputs(&claim)?;
                let principal = claim.principal_atoms().map_err(|_| Reject::Encoding)?;
                if (self.fee == 0 && principal == 0 && (!funding.is_empty() || !change.is_empty()))
                    || ((self.fee > 0 || principal > 0) && funding.is_empty())
                {
                    return Err(Reject::Shape);
                }
            }
            Kind::Transfer => {
                if self.nullifiers.is_empty() || self.outputs.is_empty() {
                    return Err(Reject::Shape);
                }
            }
            Kind::FeeContribution { target, exclusion } => {
                if self.nullifiers.is_empty()
                    || self.fee == 0
                    || *target == [0; 32]
                    || *exclusion == [0; 32]
                {
                    return Err(Reject::Shape);
                }
            }
            Kind::Register {
                asset,
                precision,
                policy,
                issuer,
                nonce,
            } => {
                if *asset == [0; 32] || *precision > supply::MAX_PRECISION || *nonce != 0 {
                    return Err(Reject::Bounds);
                }
                policy.validate()?;
                supply::key(*issuer)?;
                self.control_shape()?;
            }
            Kind::Rotate {
                asset, new_issuer, ..
            } => {
                if *asset == [0; 32] {
                    return Err(Reject::Authorization);
                }
                supply::key(*new_issuer)?;
                self.control_shape()?;
            }
            Kind::Mint { asset, amount, .. } => {
                if *asset == [0; 32] {
                    return Err(Reject::Authorization);
                }
                self.issuance_shape(*amount)?;
            }
            Kind::NativeReward {
                eligible_index,
                amount,
            } => {
                if *eligible_index >= supply::ELIGIBLE_BLOCKS {
                    return Err(Reject::Bounds);
                }
                if self.fee != 0 || !self.nullifiers.is_empty() {
                    return Err(Reject::Shape);
                }
                self.issuance_shape(*amount)?;
            }
            Kind::Burn { asset, amount, .. } => {
                if *asset == [0; 32] {
                    return Err(Reject::Authorization);
                }
                if self.nullifiers.is_empty()
                    || *amount == 0
                    || *amount > self.nullifiers.len() as u128 * u64::MAX as u128
                {
                    return Err(Reject::Shape);
                }
            }
        }
        Ok(())
    }
    fn control_shape(&self) -> Result<()> {
        if self.fee == 0 {
            if !self.nullifiers.is_empty() || !self.outputs.is_empty() || !self.root.is_zero() {
                return Err(Reject::Shape);
            }
        } else if self.nullifiers.is_empty() || self.root.is_zero() {
            return Err(Reject::Shape);
        }
        Ok(())
    }
    fn issuance_shape(&self, amount: u128) -> Result<()> {
        if self.outputs.is_empty()
            || amount == 0
            || amount > MAX_OUTPUTS as u128 * u64::MAX as u128
            || (self.fee == 0 && !self.nullifiers.is_empty())
            || (self.fee > 0 && self.nullifiers.is_empty())
        {
            Err(Reject::Shape)
        } else {
            Ok(())
        }
    }
    /// CEC note nullifiers only. Claim nullifiers remain owned by the claim verifier.
    pub fn claim_funding_nullifiers(
        &self,
        claim: &crate::dpos::Statement,
    ) -> Result<Vec<FieldBytes>> {
        if claim
            .nullifiers
            .iter()
            .any(|n| !self.nullifiers.contains(n))
        {
            return Err(Reject::Shape);
        }
        Ok(self
            .nullifiers
            .iter()
            .filter(|n| !claim.nullifiers.contains(n))
            .copied()
            .collect())
    }
    /// The proved claim payout is first; every subsequent native note is CEC change.
    pub fn claim_funding_outputs<'a>(
        &'a self,
        claim: &crate::dpos::Statement,
    ) -> Result<&'a [FieldBytes]> {
        match claim.payout_commitment {
            Some(cm) if self.outputs.first() == Some(&cm) => Ok(&self.outputs[1..]),
            Some(_) => Err(Reject::Shape),
            None => Ok(&self.outputs),
        }
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = match self.admission {
            AdmissionPolicy::HistoricalNam2 => b"NAM2".to_vec(),
            AdmissionPolicy::NoExpiration | AdmissionPolicy::ThroughHeight(_) => b"NAM3".to_vec(),
        };
        out.push(self.kind.tag());
        self.context.put(&mut out);
        out.extend(self.root.bytes());
        out.push(self.nullifiers.len() as u8);
        for n in &self.nullifiers {
            out.extend(n.bytes());
        }
        out.push(self.outputs.len() as u8);
        for c in &self.outputs {
            out.extend(c.bytes());
        }
        out.extend(self.fee.to_le_bytes());
        match self.admission {
            AdmissionPolicy::HistoricalNam2 => {}
            AdmissionPolicy::NoExpiration => out.push(0),
            AdmissionPolicy::ThroughHeight(height) => {
                out.push(1);
                out.extend(height.to_le_bytes());
            }
        }
        match &self.kind {
            Kind::Transfer => {}
            Kind::DposClaim { statement }
            | Kind::Swap { statement }
            | Kind::Vesting { statement }
            | Kind::DposAdmin { statement } => put_bytes(&mut out, statement)?,
            Kind::FeeContribution { target, exclusion } => {
                out.extend(target);
                out.extend(exclusion);
            }
            Kind::Register {
                asset,
                precision,
                policy,
                issuer,
                nonce,
            } => {
                out.extend(asset);
                out.push(*precision);
                policy.put(&mut out)?;
                out.extend(issuer);
                out.extend(nonce.to_le_bytes());
            }
            Kind::Mint {
                asset,
                amount,
                nonce,
            } => {
                out.extend(asset);
                out.extend(amount.to_le_bytes());
                out.extend(nonce.to_le_bytes());
            }
            Kind::Burn {
                asset,
                amount,
                nonce,
            } => {
                out.extend(asset);
                out.extend(amount.to_le_bytes());
                out.extend(nonce.to_le_bytes());
            }
            Kind::Rotate {
                asset,
                new_issuer,
                nonce,
            } => {
                out.extend(asset);
                out.extend(new_issuer);
                out.extend(nonce.to_le_bytes());
            }
            Kind::NativeReward {
                eligible_index,
                amount,
            } => {
                out.extend(eligible_index.to_le_bytes());
                out.extend(amount.to_le_bytes());
            }
        }
        Ok(out)
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let version = r.array::<4>()?;
        if version != *b"NAM2" && version != *b"NAM3" {
            return Err(Reject::Encoding);
        }
        let tag = r.byte()?;
        if !(1..=11).contains(&tag) {
            return Err(Reject::Encoding);
        }
        let context = Context::read(r)?;
        let root = FieldBytes::new(r.array()?)?;
        let count = r.byte()? as usize;
        if count > MAX_INPUTS {
            return Err(Reject::Bounds);
        }
        let mut nullifiers = Vec::with_capacity(count);
        for _ in 0..count {
            nullifiers.push(FieldBytes::new(r.array()?)?);
        }
        let count = r.byte()? as usize;
        if count > MAX_OUTPUTS {
            return Err(Reject::Bounds);
        }
        let mut outputs = Vec::with_capacity(count);
        for _ in 0..count {
            outputs.push(FieldBytes::new(r.array()?)?);
        }
        let fee = r.u64()?;
        let admission = if version == *b"NAM2" {
            AdmissionPolicy::HistoricalNam2
        } else {
            match r.byte()? {
                0 => AdmissionPolicy::NoExpiration,
                1 => AdmissionPolicy::ThroughHeight(r.u64()?),
                _ => return Err(Reject::Encoding),
            }
        };
        let kind = match tag {
            1 => Kind::Transfer,
            2 => Kind::FeeContribution {
                target: r.array()?,
                exclusion: r.array()?,
            },
            3 => Kind::Register {
                asset: r.array()?,
                precision: r.byte()?,
                policy: supply::SupplyPolicy::read(r)?,
                issuer: r.array()?,
                nonce: r.u64()?,
            },
            4 => Kind::Mint {
                asset: r.array()?,
                amount: r.u128()?,
                nonce: r.u64()?,
            },
            5 => Kind::Burn {
                asset: r.array()?,
                amount: r.u128()?,
                nonce: r.u64()?,
            },
            6 => Kind::Rotate {
                asset: r.array()?,
                new_issuer: r.array()?,
                nonce: r.u64()?,
            },
            7 => Kind::NativeReward {
                eligible_index: r.u64()?,
                amount: r.u128()?,
            },
            8 => Kind::DposClaim {
                statement: r.bytes(crate::dpos::MAX_STATEMENT_BYTES)?,
            },
            9 => Kind::Swap {
                statement: r.bytes(crate::swap::MAX_STATEMENT)?,
            },
            10 => Kind::DposAdmin {
                statement: r.bytes(crate::dpos::admin::MAX_CONTROL_BYTES)?,
            },
            11 => Kind::Vesting {
                statement: r.bytes(crate::vesting::MAX_STATEMENT)?,
            },
            _ => unreachable!(),
        };
        let b = Self {
            context,
            root,
            nullifiers,
            outputs,
            fee,
            admission,
            kind,
        };
        b.validate()?;
        Ok(b)
    }
    pub fn intent(&self) -> Result<Id> {
        Ok(digest(b"NAM/intent", &[&self.encode()?]))
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct Candidate {
    pub body: Body,
    pub proof: Vec<u8>,
    pub signature: Option<[u8; 64]>,
}
impl Candidate {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.proof.len() > MAX_PROOF
            || self.body.needs_proof() == self.proof.is_empty()
            || self.signature.is_some() != self.body.kind.needs_signature()
        {
            return Err(Reject::Shape);
        }
        let mut out = self.body.encode()?;
        put_bytes(&mut out, &self.proof)?;
        if let Some(s) = self.signature {
            out.extend(s);
        }
        if out.len() > MAX_CANDIDATE {
            return Err(Reject::Bounds);
        }
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CANDIDATE {
            return Err(Reject::Bounds);
        }
        let mut r = Reader::new(bytes);
        let body = Body::read(&mut r)?;
        let proof = r.bytes(MAX_PROOF)?;
        let signature = if body.kind.needs_signature() {
            Some(r.array()?)
        } else {
            None
        };
        r.end()?;
        let c = Self {
            body,
            proof,
            signature,
        };
        c.encode()?;
        Ok(c)
    }
    pub fn authorization_message(&self) -> Result<Id> {
        Ok(digest(
            b"NAM/authorization",
            &[&self.body.encode()?, &self.proof],
        ))
    }
    /// expected_key must come from authenticated current admission/issuer state.
    /// This verifies a signature, never a monetary proof or a state effect.
    pub fn check_signature(&self, expected_context: &Context, expected_key: Id) -> Result<()> {
        self.encode()?;
        if &self.body.context != expected_context {
            return Err(Reject::Context);
        }
        let signature = self.signature.ok_or(Reject::Authorization)?;
        supply::key(expected_key)?
            .verify_strict(
                &self.authorization_message()?,
                &Signature::from_bytes(&signature),
            )
            .map_err(|_| Reject::Authorization)
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(b"NAM/transaction", &[&self.encode()?]))
    }
}

impl Candidate {
    /// Issuer-role check against a supplied authenticated token record. Does not
    /// update its nonce/counters, verify the monetary proof, or grant admission.
    pub fn check_token_authority(
        &self,
        context: &Context,
        record: &supply::TokenRecord,
    ) -> Result<()> {
        record.validate()?;
        let (asset, nonce) = match self.body.kind {
            Kind::Mint {
                asset,
                amount,
                nonce,
            } => {
                record.check_mint_amount(amount)?;
                (asset, nonce)
            }
            Kind::Burn {
                asset,
                amount,
                nonce,
            } => {
                if amount == 0 || amount > record.outstanding()? {
                    return Err(Reject::Bounds);
                }
                (asset, nonce)
            }
            Kind::Rotate { asset, nonce, .. } => (asset, nonce),
            _ => return Err(Reject::Authorization),
        };
        if asset != record.asset || nonce != record.next_nonce()? {
            return Err(Reject::Authorization);
        }
        self.check_signature(context, record.issuer)
    }
    pub fn check_registration(&self, context: &Context, admission_key: Id) -> Result<()> {
        if !matches!(self.body.kind, Kind::Register { .. }) {
            return Err(Reject::Authorization);
        }
        self.check_signature(context, admission_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use pasta_curves::Fp;
    fn f(n: u64) -> FieldBytes {
        FieldBytes::from_field(Fp::from(n))
    }
    fn ctx() -> Context {
        Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        }
    }
    fn transfer() -> Candidate {
        Candidate {
            body: Body {
                admission: AdmissionPolicy::HistoricalNam2,
                context: ctx(),
                root: f(2),
                nullifiers: vec![f(3), f(4), f(5)],
                outputs: (10..17).map(f).collect(),
                fee: 7,
                kind: Kind::Transfer,
            },
            proof: vec![1, 2, 3],
            signature: None,
        }
    }
    fn round(c: &Candidate) {
        let bytes = c.encode().unwrap();
        assert!(Candidate::decode(&bytes).unwrap() == *c);
        if c.body.admission == AdmissionPolicy::HistoricalNam2 {
            // Syntax coverage only: a changed policy still requires a new proof
            // and, for controls, a new authorization before actual admission.
            let mut current = c.clone();
            current.body.admission = AdmissionPolicy::NoExpiration;
            let current_bytes = current.encode().unwrap();
            assert_eq!(&current_bytes[..4], b"NAM3");
            assert!(Candidate::decode(&current_bytes).unwrap() == current);
            assert_ne!(current.body.intent().unwrap(), c.body.intent().unwrap());
            assert_ne!(current.identity().unwrap(), c.identity().unwrap());
            assert_ne!(
                current.authorization_message().unwrap(),
                c.authorization_message().unwrap()
            );
        }
    }
    #[test]
    fn admission_policy_canonical_codec_and_owner_intent() {
        let historical = transfer();
        let old_body = historical.body.encode().unwrap();
        let policy_offset = old_body.len(); // Transfer has no kind-specific tail.
        assert_eq!(&old_body[..4], b"NAM2");
        for admission in [
            AdmissionPolicy::NoExpiration,
            AdmissionPolicy::ThroughHeight(1),
            AdmissionPolicy::ThroughHeight(u64::MAX),
        ] {
            let mut current = historical.clone();
            current.body.admission = admission;
            round(&current);
            let mut body = current.body.encode().unwrap();
            assert_eq!(&body[..4], b"NAM3");
            match admission {
                AdmissionPolicy::NoExpiration => assert_eq!(&body[policy_offset..], &[0]),
                AdmissionPolicy::ThroughHeight(height) => {
                    assert_eq!(body[policy_offset], 1);
                    assert_eq!(&body[policy_offset + 1..], &height.to_le_bytes());
                }
                AdmissionPolicy::HistoricalNam2 => unreachable!(),
            }
            body.truncate(policy_offset);
            body[..4].copy_from_slice(b"NAM2");
            assert_eq!(body, old_body); // Historical encoding is byte-for-byte unchanged.
            assert_ne!(
                current.body.intent().unwrap(),
                historical.body.intent().unwrap()
            );
            assert_ne!(current.identity().unwrap(), historical.identity().unwrap());
            let mut changed = current.clone();
            changed.body.admission = AdmissionPolicy::ThroughHeight(2);
            assert_ne!(
                changed.body.intent().unwrap(),
                current.body.intent().unwrap()
            );
            assert_ne!(changed.identity().unwrap(), current.identity().unwrap());
            assert_ne!(
                changed.authorization_message().unwrap(),
                current.authorization_message().unwrap()
            );
        }
    }
    #[test]
    fn contribution_admission_binds_exact_monetary_body_intent() {
        // Codec/intent boundary only. The genuine proof verifier is exercised
        // by the conditional owner/native integration, not these opaque bytes.
        let mut historical = transfer();
        historical.body.kind = Kind::FeeContribution {
            target: [1; 32],
            exclusion: [2; 32],
        };
        let old = historical.encode().unwrap();
        for admission in [
            AdmissionPolicy::NoExpiration,
            AdmissionPolicy::ThroughHeight(1),
            AdmissionPolicy::ThroughHeight(u64::MAX),
        ] {
            let mut candidate = historical.clone();
            candidate.body.admission = admission;
            round(&candidate);
            assert_ne!(
                candidate.body.intent().unwrap(),
                historical.body.intent().unwrap()
            );
            for changed in [
                AdmissionPolicy::HistoricalNam2,
                AdmissionPolicy::NoExpiration,
                AdmissionPolicy::ThroughHeight(2),
            ] {
                if changed == admission {
                    continue;
                }
                let mut mutated = candidate.clone();
                mutated.body.admission = changed;
                assert_ne!(
                    candidate.body.intent().unwrap(),
                    mutated.body.intent().unwrap()
                );
            }
        }
        assert_eq!(historical.encode().unwrap(), old);
        historical.body.admission = AdmissionPolicy::ThroughHeight(0);
        assert_eq!(historical.body.validate(), Err(Reject::Shape));
    }
    #[test]
    fn admission_policy_malformed_missing_unknown_and_extended_refuse() {
        let mut c = transfer();
        let policy_offset = c.body.encode().unwrap().len();
        c.body.admission = AdmissionPolicy::ThroughHeight(9);
        let bytes = c.encode().unwrap();
        for end in 0..bytes.len() {
            assert!(
                Candidate::decode(&bytes[..end]).is_err(),
                "truncated at {end}"
            );
        }
        for tag in [2, 255] {
            let mut bad = bytes.clone();
            bad[policy_offset] = tag;
            assert!(Candidate::decode(&bad).is_err());
        }
        let mut zero = bytes.clone();
        zero[policy_offset + 1..policy_offset + 9].fill(0);
        assert!(Candidate::decode(&zero).is_err());
        c.body.admission = AdmissionPolicy::ThroughHeight(0);
        assert_eq!(c.encode(), Err(Reject::Shape));
        let mut extended = bytes.clone();
        extended.insert(policy_offset + 9, 1); // A ninth bound byte is not a u64.
        assert!(Candidate::decode(&extended).is_err());
        let mut trailing = bytes;
        trailing.push(0);
        assert!(Candidate::decode(&trailing).is_err());
        c.body.admission = AdmissionPolicy::NoExpiration;
        let mut missing = c.encode().unwrap();
        missing.remove(policy_offset);
        assert!(Candidate::decode(&missing).is_err());
        let mut absent = transfer().encode().unwrap();
        absent[..4].copy_from_slice(b"NAM3");
        assert!(Candidate::decode(&absent).is_err());
    }
    #[test]
    fn admission_policy_finite_excludes_unselected_families() {
        let mut c = transfer();
        c.body.admission = AdmissionPolicy::ThroughHeight(9);
        assert_eq!(c.body.validate(), Ok(()));
        c.body.kind = Kind::FeeContribution {
            target: [1; 32],
            exclusion: [2; 32],
        };
        assert_eq!(c.body.validate(), Ok(()));
        for kind in [
            Kind::NativeReward {
                eligible_index: 0,
                amount: 1,
            },
            Kind::Swap { statement: vec![] },
        ] {
            c.body.kind = kind;
            // The policy guard must refuse before unrelated statement decoding.
            assert_eq!(c.body.validate(), Err(Reject::Shape));
        }
        let request = crate::dpos::admin::ControlRequest {
            context: crate::dpos::admin::Context {
                network: [1; 32],
                genesis: [2; 32],
                configuration: [3; 32],
                profile: [4; 32],
                state_binding: [5; 32],
            },
            nam_context: ctx().identity(),
            pool: [6; 32],
            request_id: [7; 32],
            sequence: 1,
            action: crate::dpos::admin::ControlAction::Pause,
        };
        c.body.kind = Kind::DposAdmin {
            statement: request.encode().unwrap(),
        };
        c.body.root = f(0);
        c.body.nullifiers.clear();
        c.body.outputs.clear();
        c.body.fee = 0;
        c.proof.clear();
        c.signature = Some([0; 64]);
        assert_eq!(c.body.validate(), Ok(()));
        round(&c);
        let finite_intent = c.body.intent().unwrap();
        c.body.admission = AdmissionPolicy::NoExpiration;
        round(&c);
        assert_ne!(finite_intent, c.body.intent().unwrap());
    }
    #[test]
    fn required_operation_roundtrips() {
        let c = transfer();
        round(&c);
        let mut zero = c.clone();
        zero.body.fee = 0;
        round(&zero); // Asset privacy means no token/CEC label on the wire.
        let mut fee = c.clone();
        fee.body.kind = Kind::FeeContribution {
            target: c.identity().unwrap(),
            exclusion: [8; 32],
        };
        fee.body.nullifiers = vec![f(8)];
        fee.body.outputs = vec![f(18)];
        fee.body.fee = 3;
        round(&fee);
        assert_ne!(fee.identity().unwrap(), c.identity().unwrap());
        let key = SigningKey::from_bytes(&[7; 32]);
        for kind in [
            Kind::Register {
                asset: [1; 32],
                precision: 8,
                policy: supply::SupplyPolicy::LifetimeCap(1000),
                issuer: key.verifying_key().to_bytes(),
                nonce: 0,
            },
            Kind::Rotate {
                asset: [1; 32],
                new_issuer: key.verifying_key().to_bytes(),
                nonce: 4,
            },
        ] {
            let c = Candidate {
                body: Body {
                    admission: AdmissionPolicy::HistoricalNam2,
                    context: ctx(),
                    root: f(0),
                    nullifiers: vec![],
                    outputs: vec![],
                    fee: 0,
                    kind,
                },
                proof: vec![],
                signature: Some([0; 64]),
            };
            round(&c);
        }
        for kind in [
            Kind::Mint {
                asset: [1; 32],
                amount: 800,
                nonce: 4,
            },
            Kind::NativeReward {
                eligible_index: 0,
                amount: 4_000_000,
            },
        ] {
            let sig = kind.needs_signature().then_some([0; 64]);
            let c = Candidate {
                body: Body {
                    admission: AdmissionPolicy::HistoricalNam2,
                    context: ctx(),
                    root: f(1),
                    nullifiers: vec![],
                    outputs: vec![f(2)],
                    fee: 0,
                    kind,
                },
                proof: vec![1],
                signature: sig,
            };
            round(&c);
        }
        let mut burn = c.clone();
        burn.body.kind = Kind::Burn {
            asset: [1; 32],
            amount: 5,
            nonce: 1,
        };
        burn.signature = Some([0; 64]);
        round(&burn);
    }
    #[test]
    fn strict_bounded_current_only_decode() {
        let c = transfer();
        let bytes = c.encode().unwrap();
        for end in 0..bytes.len() {
            assert!(Candidate::decode(&bytes[..end]).is_err(), "{end}");
        }
        let mut b = bytes.clone();
        b.push(0);
        assert!(Candidate::decode(&b).is_err());
        for tag in [0, 9, 255] {
            let mut b = bytes.clone();
            b[4] = tag;
            assert!(Candidate::decode(&b).is_err());
        }
        let mut b = bytes.clone();
        b[3] = b'0';
        assert!(Candidate::decode(&b).is_err());
        let mut b = bytes.clone();
        b[165] = 4;
        assert!(Candidate::decode(&b).is_err());
        let mut b = bytes.clone();
        b[133..165].fill(255);
        assert!(Candidate::decode(&b).is_err());
        let mut b = bytes.clone();
        let offset = b.len() - c.proof.len() - 4;
        b[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Candidate::decode(&b).is_err());
        for old in [b"PNDRND1E".as_slice(), b"CECPAY02", b"Ironwood"] {
            assert!(Candidate::decode(old).is_err());
        }
        let mut bad = c.clone();
        bad.body.nullifiers.swap(0, 1);
        assert!(bad.encode().is_err());
        bad = c.clone();
        bad.body.outputs[1] = bad.body.outputs[0];
        assert!(bad.encode().is_err());
        bad = c.clone();
        bad.body.nullifiers[0] = f(0);
        assert!(bad.encode().is_err());
        bad = c.clone();
        bad.proof = vec![1; MAX_PROOF + 1];
        assert!(bad.encode().is_err());
    }
    #[test]
    fn supply_current_policies_bind_real_authorities() {
        let issuer = SigningKey::from_bytes(&[7; 32]);
        let admission_key = SigningKey::from_bytes(&[8; 32]);
        let new_issuer = SigningKey::from_bytes(&[9; 32]);
        for policy in [
            supply::SupplyPolicy::LifetimeCap(1000),
            supply::SupplyPolicy::IssuerManaged,
        ] {
            let record = supply::TokenRecord {
                asset: [1; 32],
                precision: 8,
                issuer: issuer.verifying_key().to_bytes(),
                policy,
                lifetime_issued: 100,
                burned: 50,
                authority_nonce: 3,
            };
            for kind in [
                Kind::Register {
                    asset: record.asset,
                    precision: record.precision,
                    policy,
                    issuer: record.issuer,
                    nonce: 0,
                },
                Kind::Mint {
                    asset: record.asset,
                    amount: 10,
                    nonce: 4,
                },
                Kind::Burn {
                    asset: record.asset,
                    amount: 10,
                    nonce: 4,
                },
                Kind::Rotate {
                    asset: record.asset,
                    new_issuer: new_issuer.verifying_key().to_bytes(),
                    nonce: 4,
                },
            ] {
                let registration = matches!(kind, Kind::Register { .. });
                let control = matches!(kind, Kind::Register { .. } | Kind::Rotate { .. });
                let check = |c: &Candidate| {
                    if registration {
                        c.check_registration(&ctx(), admission_key.verifying_key().to_bytes())
                    } else {
                        c.check_token_authority(&ctx(), &record)
                    }
                };
                for admission in [
                    AdmissionPolicy::NoExpiration,
                    AdmissionPolicy::ThroughHeight(9),
                ] {
                    // Monetary proof verification is covered by the monetary owner;
                    // this test isolates real signature authorization, including
                    // fee-free controls that have no note proof at all.
                    let mut c = Candidate {
                        body: Body {
                            admission,
                            context: ctx(),
                            root: if control { f(0) } else { f(2) },
                            nullifiers: if matches!(kind, Kind::Burn { .. }) {
                                vec![f(3)]
                            } else {
                                vec![]
                            },
                            outputs: if control { vec![] } else { vec![f(4)] },
                            fee: 0,
                            kind: kind.clone(),
                        },
                        proof: if control { vec![] } else { vec![1] },
                        signature: None,
                    };
                    let signer = if registration {
                        &admission_key
                    } else {
                        &issuer
                    };
                    c.signature = Some(signer.sign(&c.authorization_message().unwrap()).to_bytes());
                    assert_eq!(check(&c), Ok(()));
                    round(&c);
                    let policy_offset = 4
                        + 1
                        + 128
                        + 32
                        + 1
                        + 32 * c.body.nullifiers.len()
                        + 1
                        + 32 * c.body.outputs.len()
                        + 8;
                    let policy_width = if admission == AdmissionPolicy::NoExpiration {
                        1
                    } else {
                        9
                    };
                    let bytes = c.encode().unwrap();
                    let mut missing = bytes.clone();
                    missing.drain(policy_offset..policy_offset + policy_width);
                    assert!(Candidate::decode(&missing).is_err());
                    let mut unknown = bytes.clone();
                    unknown[policy_offset] = 255;
                    assert!(Candidate::decode(&unknown).is_err());
                    let mut extended = bytes.clone();
                    extended.insert(policy_offset + policy_width, 1);
                    assert!(Candidate::decode(&extended).is_err());
                    let id = c.identity().unwrap();
                    for changed_policy in [
                        AdmissionPolicy::HistoricalNam2,
                        AdmissionPolicy::NoExpiration,
                        AdmissionPolicy::ThroughHeight(8),
                        AdmissionPolicy::ThroughHeight(10),
                        AdmissionPolicy::ThroughHeight(u64::MAX),
                    ] {
                        if changed_policy == admission {
                            continue;
                        }
                        let mut changed = c.clone();
                        changed.body.admission = changed_policy;
                        assert_ne!(changed.identity().unwrap(), id);
                        assert_eq!(check(&changed), Err(Reject::Authorization));
                    }
                    let mut wrong = c.clone();
                    wrong.signature = Some(
                        new_issuer
                            .sign(&wrong.authorization_message().unwrap())
                            .to_bytes(),
                    );
                    assert_eq!(check(&wrong), Err(Reject::Authorization));
                    if registration {
                        wrong.signature = Some(
                            issuer
                                .sign(&wrong.authorization_message().unwrap())
                                .to_bytes(),
                        );
                        assert_eq!(check(&wrong), Err(Reject::Authorization));
                    }
                    let mut crossed = c.clone();
                    crossed.body.context.genesis[0] ^= 1;
                    assert_eq!(check(&crossed), Err(Reject::Context));
                    let mut zero = c.clone();
                    zero.body.admission = AdmissionPolicy::ThroughHeight(0);
                    assert_eq!(zero.encode(), Err(Reject::Shape));
                }
            }
        }
    }
    #[test]
    fn real_issuer_signature_and_modified_message_refusals() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let mut c = Candidate {
            body: Body {
                admission: AdmissionPolicy::HistoricalNam2,
                context: ctx(),
                root: f(2),
                nullifiers: vec![],
                outputs: vec![f(3), f(4)],
                fee: 0,
                kind: Kind::Mint {
                    asset: [1; 32],
                    amount: 800,
                    nonce: 4,
                },
            },
            proof: vec![1, 2, 3],
            signature: Some([0; 64]),
        };
        c.signature = Some(key.sign(&c.authorization_message().unwrap()).to_bytes());
        let record = supply::TokenRecord {
            asset: [1; 32],
            precision: 8,
            issuer: key.verifying_key().to_bytes(),
            policy: supply::SupplyPolicy::LifetimeCap(1000),
            lifetime_issued: 100,
            burned: 50,
            authority_nonce: 3,
        };
        assert_eq!(c.check_token_authority(&ctx(), &record), Ok(()));
        round(&c);
        let mut changes = vec![];
        let mut b = c.clone();
        b.body.outputs.swap(0, 1);
        changes.push(b);
        let mut b = c.clone();
        b.proof[0] ^= 1;
        changes.push(b);
        let mut b = c.clone();
        b.body.context.genesis[0] ^= 1;
        changes.push(b);
        let mut b = c.clone();
        b.body.kind = Kind::Mint {
            asset: [1; 32],
            amount: 801,
            nonce: 4,
        };
        changes.push(b);
        let mut b = c.clone();
        b.body.kind = Kind::Mint {
            asset: [2; 32],
            amount: 800,
            nonce: 4,
        };
        changes.push(b);
        let mut b = c.clone();
        b.body.kind = Kind::Rotate {
            asset: [1; 32],
            new_issuer: key.verifying_key().to_bytes(),
            nonce: 4,
        };
        b.body.root = f(0);
        b.body.outputs.clear();
        b.proof.clear();
        changes.push(b);
        for b in changes {
            assert!(b.check_signature(&ctx(), record.issuer).is_err());
        }
        let wrong = SigningKey::from_bytes(&[8; 32]);
        assert!(
            c.check_signature(&ctx(), wrong.verifying_key().to_bytes())
                .is_err()
        );
        let mut r = record.clone();
        r.authority_nonce = 4;
        assert!(c.check_token_authority(&ctx(), &r).is_err());
        r = record.clone();
        r.lifetime_issued = 300;
        assert!(c.check_token_authority(&ctx(), &r).is_err());
        assert!(c.check_registration(&ctx(), record.issuer).is_err());
        let mut reg = Candidate {
            body: Body {
                admission: AdmissionPolicy::HistoricalNam2,
                context: ctx(),
                root: f(0),
                nullifiers: vec![],
                outputs: vec![],
                fee: 0,
                kind: Kind::Register {
                    asset: [2; 32],
                    precision: 8,
                    policy: supply::SupplyPolicy::LifetimeCap(1000),
                    issuer: wrong.verifying_key().to_bytes(),
                    nonce: 0,
                },
            },
            proof: vec![],
            signature: Some([0; 64]),
        };
        reg.signature = Some(key.sign(&reg.authorization_message().unwrap()).to_bytes());
        assert_eq!(
            reg.check_registration(&ctx(), key.verifying_key().to_bytes()),
            Ok(())
        );
        assert!(
            reg.check_registration(&ctx(), wrong.verifying_key().to_bytes())
                .is_err()
        );
    }
    #[test]
    fn native_and_impossible_shape_refusals() {
        let mut c = transfer();
        c.body.kind = Kind::Mint {
            asset: [0; 32],
            amount: 1,
            nonce: 1,
        };
        c.body.nullifiers.clear();
        c.body.fee = 0;
        c.signature = Some([0; 64]);
        assert!(c.encode().is_err());
        let mut c = transfer();
        c.body.kind = Kind::FeeContribution {
            target: [1; 32],
            exclusion: [1; 32],
        };
        c.body.fee = 0;
        assert!(c.encode().is_err());
    }
    #[test]
    fn burn_requires_current_issuer_and_shared_nonce_over_exact_effects() {
        let issuer = SigningKey::from_bytes(&[17; 32]);
        let other = SigningKey::from_bytes(&[18; 32]);
        let record = supply::TokenRecord {
            asset: [9; 32],
            precision: 0,
            issuer: issuer.verifying_key().to_bytes(),
            policy: supply::SupplyPolicy::LifetimeCap(100),
            lifetime_issued: 80,
            burned: 20,
            authority_nonce: 2,
        };
        // Opaque proof bytes test the authorization boundary only. Monetary
        // validity is independently enforced by the maintained proof verifier.
        let mut burn = Candidate {
            body: Body {
                admission: AdmissionPolicy::HistoricalNam2,
                context: ctx(),
                root: f(20),
                nullifiers: vec![f(21), f(22)],
                outputs: vec![f(23), f(24)],
                fee: 7,
                kind: Kind::Burn {
                    asset: record.asset,
                    amount: 20,
                    nonce: 3,
                },
            },
            proof: vec![1, 2, 3],
            signature: None,
        };
        assert_eq!(burn.encode(), Err(Reject::Shape)); // holder-only refuses
        burn.signature = Some(
            issuer
                .sign(&burn.authorization_message().unwrap())
                .to_bytes(),
        );
        assert_eq!(burn.check_token_authority(&ctx(), &record), Ok(()));
        round(&burn);
        let original = burn.encode().unwrap();
        // The displaced no-nonce/no-issuer-signature burn cannot be decoded.
        let mut old = original[..original.len() - 64].to_vec();
        let nonce_offset = burn.body.encode().unwrap().len() - 8;
        old.drain(nonce_offset..nonce_offset + 8);
        assert!(Candidate::decode(&old).is_err());
        let mut changed = burn.clone();
        changed.signature = Some(
            other
                .sign(&changed.authorization_message().unwrap())
                .to_bytes(),
        );
        assert_eq!(
            changed.check_token_authority(&ctx(), &record),
            Err(Reject::Authorization)
        );
        for change in 0..7 {
            let mut changed = burn.clone();
            match change {
                0 => changed.body.fee += 1,
                1 => changed.body.outputs.swap(0, 1),
                2 => changed.proof[0] ^= 1,
                3 => changed.body.context.genesis[0] ^= 1,
                4 => {
                    if let Kind::Burn { nonce, .. } = &mut changed.body.kind {
                        *nonce += 1;
                    }
                }
                5 => {
                    if let Kind::Burn { amount, .. } = &mut changed.body.kind {
                        *amount += 1;
                    }
                }
                _ => {
                    if let Kind::Burn { asset, .. } = &mut changed.body.kind {
                        asset[0] ^= 1;
                    }
                }
            }
            assert!(changed.check_token_authority(&ctx(), &record).is_err());
        }
        let mut rotated = record.clone();
        rotated.issuer = other.verifying_key().to_bytes();
        assert_eq!(
            burn.check_token_authority(&ctx(), &rotated),
            Err(Reject::Authorization)
        );
        let mut consumed = record.clone();
        consumed.authority_nonce = 3;
        assert_eq!(
            burn.check_token_authority(&ctx(), &consumed),
            Err(Reject::Authorization)
        );
        let mut insufficient = record.clone();
        insufficient.burned = 61;
        assert_eq!(
            burn.check_token_authority(&ctx(), &insufficient),
            Err(Reject::Bounds)
        );
        let mut exhausted_nonce = record.clone();
        exhausted_nonce.authority_nonce = u64::MAX;
        assert_eq!(
            burn.check_token_authority(&ctx(), &exhausted_nonce),
            Err(Reject::Overflow)
        );
        // A genuine exact/full-burn proof may have no output and fee0. The
        // codec must not require a fabricated change note or ciphertext.
        burn.body.outputs.clear();
        burn.body.fee = 0;
        burn.signature = Some(
            issuer
                .sign(&burn.authorization_message().unwrap())
                .to_bytes(),
        );
        assert_eq!(burn.check_token_authority(&ctx(), &record), Ok(()));
        round(&burn);
        if let Kind::Burn { asset, .. } = &mut burn.body.kind {
            *asset = crate::note::NATIVE;
        }
        assert_eq!(burn.body.validate(), Err(Reject::Authorization));
    }
}

#[cfg(test)]
mod final_boundary_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use pasta_curves::Fp;
    fn f(n: u64) -> FieldBytes {
        FieldBytes::from_field(Fp::from(n))
    }
    #[test]
    fn positive_issuance_actual_burn_capacity_and_rotation() {
        let context = Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        };
        let key = SigningKey::from_bytes(&[7; 32]);
        let new = SigningKey::from_bytes(&[8; 32]);
        let mut c = Candidate {
            body: Body {
                admission: AdmissionPolicy::HistoricalNam2,
                context: context.clone(),
                root: f(1),
                nullifiers: vec![],
                outputs: vec![f(2), f(3)],
                fee: 0,
                kind: Kind::Mint {
                    asset: [1; 32],
                    amount: 1,
                    nonce: 1,
                },
            },
            proof: vec![1],
            signature: Some([0; 64]),
        };
        assert!(c.encode().is_err());
        c.body.kind = Kind::Burn {
            asset: [1; 32],
            amount: u64::MAX as u128 + 1,
            nonce: 1,
        };
        c.body.nullifiers = vec![f(5)];
        c.body.outputs.clear();
        c.signature = Some([0; 64]);
        assert!(c.encode().is_err());
        c.body.kind = Kind::Rotate {
            asset: [1; 32],
            new_issuer: new.verifying_key().to_bytes(),
            nonce: 4,
        };
        c.body.nullifiers.clear();
        c.body.root = f(0);
        c.proof.clear();
        c.signature = Some(key.sign(&c.authorization_message().unwrap()).to_bytes());
        let r = supply::TokenRecord {
            asset: [1; 32],
            precision: 9,
            issuer: key.verifying_key().to_bytes(),
            policy: supply::SupplyPolicy::LifetimeCap(1000),
            lifetime_issued: 700,
            burned: 200,
            authority_nonce: 3,
        };
        assert_eq!(c.check_token_authority(&context, &r), Ok(()));
        assert!(
            c.check_signature(&context, new.verifying_key().to_bytes())
                .is_err()
        );
        let mut changed = c.clone();
        changed.body.kind = Kind::Rotate {
            asset: [1; 32],
            new_issuer: key.verifying_key().to_bytes(),
            nonce: 4,
        };
        assert!(changed.check_token_authority(&context, &r).is_err());
    }
}

#[cfg(test)]
mod dpos_wire_tests {
    use super::*;
    use crate::{
        dpos::{self, Action, Class, Exposure, Metadata, Units},
        genesis_partition::Role,
    };
    fn field(value: u8) -> FieldBytes {
        let mut bytes = [0; 32];
        bytes[0] = value;
        FieldBytes::new(bytes).unwrap()
    }
    fn context() -> Context {
        Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        }
    }
    fn metadata() -> Metadata {
        Metadata {
            pool: [1; 32],
            role: Role::Delegation,
            class: Class::Active,
            units: Units::new(6).unwrap().into(),
            effective_height: 1,
            maturity_seconds: 0,
            reservation: [0; 32],
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![
                Exposure::new([10; 32], Units::new(12).unwrap()),
                Exposure::new([11; 32], Units::new(18).unwrap()),
            ],
        }
    }
    #[test]
    fn dpos_statement_exact_projection_context_and_full_wire_bound() {
        let context = context();
        let statement = dpos::Statement {
            nam_context: context.identity(),
            native_root: field(12),
            binding: [5; 32],
            profile: [6; 32],
            checkpoint: [7; 32],
            action: Action::RequestExit,
            reserve_selection: None,
            target_atoms: None,
            move_destination: None,
            entitlement: [0; 32],
            commission_selection: None,
            genesis_owner: field(0),
            root: field(8),
            nullifiers: vec![field(9)],
            inputs: vec![metadata()],
            outputs: vec![(field(10), metadata()), (field(11), metadata())],
            payout_atoms: 0,
            payout_commitment: None,
        };
        let candidate = Candidate {
            body: Body {
                admission: AdmissionPolicy::HistoricalNam2,
                context,
                root: field(12),
                nullifiers: statement.nullifiers.clone(),
                outputs: vec![],
                fee: 0,
                kind: Kind::DposClaim {
                    statement: statement.encode().unwrap(),
                },
            },
            proof: vec![1; MAX_PROOF],
            signature: None,
        };
        let bytes = candidate.encode().unwrap();
        assert!(bytes.len() <= MAX_CANDIDATE);
        assert!(Candidate::decode(&bytes).unwrap() == candidate);
        let mut current = candidate.clone();
        current.body.admission = AdmissionPolicy::NoExpiration;
        let current_bytes = current.encode().unwrap();
        assert!(Candidate::decode(&current_bytes).unwrap() == current);
        for height in [1, 9, u64::MAX] {
            current.body.admission = AdmissionPolicy::ThroughHeight(height);
            let current_bytes = current.encode().unwrap();
            assert!(Candidate::decode(&current_bytes).unwrap() == current);
            assert_ne!(
                current.body.intent().unwrap(),
                candidate.body.intent().unwrap()
            );
        }
        current.body.admission = AdmissionPolicy::ThroughHeight(0);
        assert_eq!(current.encode(), Err(Reject::Shape));
        assert_eq!(candidate.body.outputs.len(), 0); // Claim commitments are not NAM leaves.
        for change in 0..6 {
            let mut bad = candidate.clone();
            match change {
                0 => bad.body.context.genesis[0] ^= 1,
                1 => bad.body.fee = 1,
                2 => bad.body.nullifiers.clear(),
                3 => bad.body.outputs.push(field(20)),
                4 => bad.body.root = field(21),
                _ => bad.signature = Some([0; 64]),
            }
            assert!(bad.encode().is_err());
        }
        let mut bad = bytes;
        bad.push(0);
        assert!(Candidate::decode(&bad).is_err());
        let mut oversized = statement.encode().unwrap();
        oversized.push(0);
        let mut bad = candidate;
        bad.body.kind = Kind::DposClaim {
            statement: oversized,
        };
        assert!(bad.encode().is_err());
    }
}
