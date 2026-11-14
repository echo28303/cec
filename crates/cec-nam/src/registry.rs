//! Current token authority/supply reducer and authenticated initial allocations.
//! Live token authority and supply; monetary effects require exact proof evidence.
use crate::{
    Id, Reject, Result,
    operation::{Candidate, Context, Kind},
    supply::{self, Allocation, Bootstrap, NativeSupply, TokenRecord},
};
use std::collections::BTreeMap;

/// Exact S02 canonical bytes selected by the development configuration.
/// This is data, not a verified-genesis token. The caller must obtain the trusted
/// instance independently of the supplied input (just as it selects a trust key).
/// S05 must authenticate the complete genesis, including real commitments/root.
pub struct GenesisConfig<'a> {
    pub bootstrap: &'a [u8],
    pub registry: &'a [u8],
    pub allocations: &'a [u8],
}

/// Validated, configuration-authorized declarations; these are not spendable notes.
/// Owned records and immutable getters prevent post-validation substitutions.
#[derive(Clone, PartialEq, Eq)]
pub struct AllocationState {
    bootstrap: Bootstrap,
    native: NativeSupply,
    tokens: Vec<TokenRecord>,
    allocations: Vec<Allocation>,
}
impl AllocationState {
    /// The trusted configuration authorizes *every* identity, policy, counter,
    /// recipient and amount. Matching an untrusted input against itself conveys
    /// no authority. There is no additional signature scheme or final-hash cycle.
    /// All checks complete before any initialized state is returned.
    pub fn initialize(trusted: &GenesisConfig<'_>, supplied: &GenesisConfig<'_>) -> Result<Self> {
        if trusted.bootstrap != supplied.bootstrap
            || trusted.registry != supplied.registry
            || trusted.allocations != supplied.allocations
        {
            return Err(Reject::Authorization);
        }
        let bootstrap = Bootstrap::decode(supplied.bootstrap)?;
        let (native, tokens) = supply::decode_registry(supplied.registry)?;
        let allocations = supply::decode_allocations(supplied.allocations)?;
        supply::check_genesis_declarations(&bootstrap, &native, &tokens, &allocations)?;
        Ok(Self {
            bootstrap,
            native,
            tokens,
            allocations,
        })
    }
    pub fn bootstrap(&self) -> &Bootstrap {
        &self.bootstrap
    }
    pub fn native(&self) -> &NativeSupply {
        &self.native
    }
    pub fn tokens(&self) -> &[TokenRecord] {
        &self.tokens
    }
    pub fn allocations(&self) -> &[Allocation] {
        &self.allocations
    }

    /// Create the reusable registry under an independently authenticated current
    /// descriptor. S05 supplies its real final genesis/proof/policy identities;
    /// this component can check the bootstrap binding, not complete genesis.
    pub fn registry(&self, authenticated_context: Context) -> Result<Registry> {
        if authenticated_context.bootstrap != self.bootstrap.identity()? {
            return Err(Reject::Context);
        }
        Ok(Registry {
            context: authenticated_context,
            admission_key: self.bootstrap.admission_key,
            native: self.native.clone(),
            tokens: self.tokens.iter().map(|t| (t.asset, t.clone())).collect(),
            registrations: BTreeMap::new(),
        })
    }
}

/// One bounded current registry. Native CEC has its separate protocol supply
/// record and cannot inhabit the token map. Supply mutation requires exact opaque
/// proof evidence as well as the current issuer's signature and sequence.
#[derive(Clone, PartialEq, Eq)]
pub struct Registry {
    context: Context,
    admission_key: Id,
    native: NativeSupply,
    tokens: BTreeMap<Id, TokenRecord>,
    /// Runtime admission identity, keyed by asset; genesis is direct allocation,
    /// not a synthetic Register. This index is bounded by the token count.
    registrations: BTreeMap<Id, Id>,
}
pub const MAX_STATE_BYTES: usize = 256 + supply::MAX_TOKENS * 200;
impl Registry {
    /// Validate current authority and supply headroom without changing state.
    pub fn check(&self, candidate: &Candidate) -> Result<()> {
        if candidate.body.context != self.context {
            return Err(Reject::Context);
        }
        candidate.encode()?;
        match candidate.body.kind {
            Kind::Register { asset, .. } => {
                candidate.check_registration(&self.context, self.admission_key)?;
                if self.tokens.contains_key(&asset) {
                    return Err(Reject::Authorization);
                }
                if self.tokens.len() >= supply::MAX_TOKENS {
                    return Err(Reject::Bounds);
                }
            }
            Kind::Mint { asset, .. } | Kind::Burn { asset, .. } | Kind::Rotate { asset, .. } => {
                candidate.check_token_authority(
                    &self.context,
                    self.tokens.get(&asset).ok_or(Reject::Authorization)?,
                )?;
            }
            Kind::Transfer
            | Kind::FeeContribution { .. }
            | Kind::DposClaim { .. }
            | Kind::DposAdmin { .. }
            | Kind::Vesting { .. }
            | Kind::Swap { .. } => {}
            _ => return Err(Reject::Authorization),
        }
        Ok(())
    }
    /// Join exact proof bytes and current signature/state checks before mutation.
    /// Every funded control/supply/payment requires its exact immutable proof.
    pub fn apply(
        &mut self,
        candidate: &Candidate,
        proof: Option<&crate::proof::VerifiedOperation>,
    ) -> Result<Id> {
        self.check(candidate)?;
        let id = candidate.identity()?;
        if candidate.body.needs_proof() {
            let bytes = candidate.encode()?;
            if proof.is_none_or(|p| {
                p.bytes() != bytes
                    || (matches!(candidate.body.kind, Kind::DposClaim { .. })
                        && p.dpos_claim().is_none())
            }) {
                return Err(Reject::Proof);
            }
        }
        match candidate.body.kind {
            Kind::Register { .. } => self.register_checked(candidate),
            Kind::Mint {
                asset,
                amount,
                nonce,
            }
            | Kind::Burn {
                asset,
                amount,
                nonce,
            } => {
                let mut token = self.tokens[&asset].clone();
                if matches!(candidate.body.kind, Kind::Mint { .. }) {
                    token.lifetime_issued = token
                        .lifetime_issued
                        .checked_add(amount)
                        .ok_or(Reject::Overflow)?;
                } else {
                    token.burned = token.burned.checked_add(amount).ok_or(Reject::Overflow)?;
                }
                token.authority_nonce = nonce;
                token.validate()?;
                self.tokens.insert(asset, token);
                Ok(id)
            }
            Kind::Rotate {
                asset,
                new_issuer,
                nonce,
            } => {
                let mut token = self.tokens[&asset].clone();
                token.issuer = new_issuer;
                token.authority_nonce = nonce;
                token.validate()?;
                self.tokens.insert(asset, token);
                Ok(id)
            }
            Kind::Transfer
            | Kind::FeeContribution { .. }
            | Kind::DposClaim { .. }
            | Kind::DposAdmin { .. }
            | Kind::Vesting { .. }
            | Kind::Swap { .. } => Ok(id),
            _ => Err(Reject::Authorization),
        }
    }
    /// Complete canonical current registry, including runtime admission identity.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = b"NAM-LIVE1".to_vec();
        out.extend(self.context.bootstrap);
        out.extend(self.context.genesis);
        out.extend(self.context.proof);
        out.extend(self.context.policy);
        supply::key(self.admission_key)?;
        out.extend(self.admission_key);
        crate::put_bytes(&mut out, &self.encode_records()?)?;
        out.extend((self.registrations.len() as u16).to_le_bytes());
        for (asset, id) in &self.registrations {
            if !self.tokens.contains_key(asset) || *id == [0; 32] {
                return Err(Reject::Encoding);
            }
            out.extend(asset);
            out.extend(id);
        }
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(Reject::Bounds);
        }
        let mut r = crate::Reader::new(bytes);
        if r.array::<9>()? != *b"NAM-LIVE1" {
            return Err(Reject::Encoding);
        }
        let context = Context {
            bootstrap: r.array()?,
            genesis: r.array()?,
            proof: r.array()?,
            policy: r.array()?,
        };
        let admission_key = r.array()?;
        let (native, tokens) = supply::decode_registry(&r.bytes(MAX_STATE_BYTES)?)?;
        let n = r.u16()? as usize;
        if n > tokens.len() {
            return Err(Reject::Bounds);
        }
        let mut registrations = BTreeMap::new();
        let mut last = None;
        for _ in 0..n {
            let asset = r.array()?;
            let id = r.array()?;
            if last.is_some_and(|p| p >= asset) {
                return Err(Reject::Encoding);
            }
            last = Some(asset);
            registrations.insert(asset, id);
        }
        r.end()?;
        let registry = Self {
            context,
            admission_key,
            native,
            tokens: tokens.into_iter().map(|t| (t.asset, t)).collect(),
            registrations,
        };
        if registry.encode()? != bytes {
            return Err(Reject::Encoding);
        }
        Ok(registry)
    }
    pub fn digest(&self) -> Result<Id> {
        Ok(crate::digest(b"NAM/live-registry", &[&self.encode()?]))
    }

    pub fn context(&self) -> &Context {
        &self.context
    }
    pub fn admission_key(&self) -> Id {
        self.admission_key
    }
    pub fn native(&self) -> &NativeSupply {
        &self.native
    }
    /// Fixed protocol subsidy arithmetic. Only the common finalized-block reducer
    /// supplies authority/idempotence and atomically allocates this issued value.
    /// Transactions, including NativeReward, cannot invoke this through apply().
    pub fn finalize_native_subsidy(&mut self) -> Result<u64> {
        self.native.finalize_subsidy()
    }
    /// Current issuer/policy/counters. Both token policies require genuine note
    /// spending evidence plus current issuer authorization for burns. Issuer
    /// status alone is not note spending authority.
    pub fn tokens(&self) -> &BTreeMap<Id, TokenRecord> {
        &self.tokens
    }
    pub fn registration_id(&self, asset: &Id) -> Option<Id> {
        self.registrations.get(asset).copied()
    }
    /// Canonical supply records in deterministic asset order. These bytes omit
    /// context/admission replay state; use encode() for a complete current state.
    pub fn encode_records(&self) -> Result<Vec<u8>> {
        let tokens: Vec<_> = self.tokens.values().cloned().collect();
        supply::encode_registry(&self.native, &tokens)
    }

    /// Verify the genuine signature, recheck current state and atomically admit.
    /// Exact retry and conflicting duplicate both refuse, with no second effect.
    /// The canonical Register nonce is per-asset zero; it initializes the future
    /// issuer nonce, not a global admission counter. Registration never mints.
    /// The common ledger stages this reducer and commits it with monetary state;
    /// registration itself has no note or supply delta.
    pub fn register(&mut self, candidate: &Candidate) -> Result<Id> {
        if candidate.body.needs_proof() {
            return Err(Reject::Proof);
        }
        self.register_checked(candidate)
    }
    fn register_checked(&mut self, candidate: &Candidate) -> Result<Id> {
        candidate.check_registration(&self.context, self.admission_key)?;
        let Kind::Register {
            asset,
            precision,
            policy,
            issuer,
            nonce,
        } = candidate.body.kind
        else {
            return Err(Reject::Authorization);
        };
        if self.tokens.contains_key(&asset) {
            return Err(Reject::Authorization);
        }
        if self.tokens.len() >= supply::MAX_TOKENS {
            return Err(Reject::Bounds);
        }
        let token = TokenRecord {
            asset,
            precision,
            issuer,
            policy,
            lifetime_issued: 0,
            burned: 0,
            authority_nonce: nonce,
        };
        token.validate()?;
        let operation = candidate.identity()?;
        // No fallible work after this point. These two bounded indexes share
        // exactly one insertion; every refusal above preserves the entire state.
        self.tokens.insert(asset, token);
        self.registrations.insert(asset, operation);
        Ok(operation)
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;
    use crate::{note::FieldBytes, operation::Body, supply::SupplyPolicy};
    use ed25519_dalek::{Signer, SigningKey};
    fn fixture() -> (Registry, SigningKey) {
        let key = SigningKey::from_bytes(&[1; 32]);
        let context = Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        };
        let token = TokenRecord {
            asset: [5; 32],
            precision: 0,
            issuer: key.verifying_key().to_bytes(),
            policy: SupplyPolicy::LifetimeCap(100),
            lifetime_issued: 80,
            burned: 20,
            authority_nonce: 0,
        };
        (
            Registry {
                context,
                admission_key: key.verifying_key().to_bytes(),
                native: NativeSupply {
                    precision: 0,
                    genesis_issued: supply::GENESIS_CEC,
                    future_issued: 0,
                    burned: 0,
                    eligible_rewards: 0,
                },
                tokens: [(token.asset, token)].into(),
                registrations: BTreeMap::new(),
            },
            key,
        )
    }
    fn signed(registry: &Registry, key: &SigningKey, kind: Kind) -> Candidate {
        let proof = if !matches!(kind, Kind::Register { .. } | Kind::Rotate { .. }) {
            vec![1]
        } else {
            vec![]
        };
        let field = |value| {
            let mut b = [0; 32];
            b[0] = value;
            FieldBytes::new(b).unwrap()
        };
        let outputs = if !matches!(kind, Kind::Register { .. } | Kind::Rotate { .. }) {
            vec![field(1)]
        } else {
            vec![]
        };
        let mut c = Candidate {
            body: Body {
                admission: crate::operation::AdmissionPolicy::HistoricalNam2,
                context: registry.context.clone(),
                root: field(u8::from(!matches!(
                    kind,
                    Kind::Register { .. } | Kind::Rotate { .. }
                ))),
                nullifiers: vec![],
                outputs,
                fee: 0,
                kind,
            },
            proof,
            signature: None,
        };
        c.signature = Some(key.sign(&c.authorization_message().unwrap()).to_bytes());
        c
    }
    #[test]
    fn live_codec_authority_and_unverified_supply_refusal() {
        let (mut registry, key) = fixture();
        let before = registry.encode().unwrap();
        assert_eq!(Registry::decode(&before).unwrap().encode().unwrap(), before);
        let over = signed(
            &registry,
            &key,
            Kind::Mint {
                asset: [5; 32],
                amount: 21,
                nonce: 1,
            },
        );
        assert!(registry.check(&over).is_err());
        let allowed = signed(
            &registry,
            &key,
            Kind::Mint {
                asset: [5; 32],
                amount: 20,
                nonce: 1,
            },
        );
        registry.check(&allowed).unwrap();
        assert_eq!(registry.apply(&allowed, None), Err(Reject::Proof));
        assert_eq!(registry.encode().unwrap(), before);
        let next = SigningKey::from_bytes(&[2; 32]);
        let rotate = signed(
            &registry,
            &key,
            Kind::Rotate {
                asset: [5; 32],
                new_issuer: next.verifying_key().to_bytes(),
                nonce: 1,
            },
        );
        registry.apply(&rotate, None).unwrap();
        assert!(registry.check(&allowed).is_err());
        assert_eq!(registry.tokens()[&[5; 32]].remaining(), Ok(Some(20)));
        let allowed = signed(
            &registry,
            &next,
            Kind::Mint {
                asset: [5; 32],
                amount: 20,
                nonce: 2,
            },
        );
        registry.check(&allowed).unwrap();
        let bytes = registry.encode().unwrap();
        for end in [0, 8, 160, bytes.len() - 1] {
            assert!(Registry::decode(&bytes[..end]).is_err());
        }
        let mut extra = bytes;
        extra.push(0);
        assert!(Registry::decode(&extra).is_err());
        let token = registry.tokens.get_mut(&[5; 32]).unwrap();
        token.policy = SupplyPolicy::IssuerManaged;
        token.lifetime_issued = u128::MAX - 10;
        let overflow = signed(
            &registry,
            &next,
            Kind::Mint {
                asset: [5; 32],
                amount: 11,
                nonce: 2,
            },
        );
        assert_eq!(registry.check(&overflow), Err(Reject::Overflow));
    }
}

#[cfg(test)]
mod native_subsidy_tests {
    use super::*;
    use crate::{note::FieldBytes, operation::Body};
    use ed25519_dalek::SigningKey;
    #[test]
    fn finalized_subsidy_is_separate_from_owner_native_reward_admission() {
        let mut registry = Registry {
            context: Context {
                bootstrap: [1; 32],
                genesis: [2; 32],
                proof: [3; 32],
                policy: [4; 32],
            },
            admission_key: SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes(),
            native: NativeSupply {
                precision: 0,
                genesis_issued: supply::GENESIS_CEC,
                future_issued: 0,
                burned: 0,
                eligible_rewards: 0,
            },
            tokens: BTreeMap::new(),
            registrations: BTreeMap::new(),
        };
        let before = registry.encode().unwrap();
        let candidate = Candidate {
            body: Body {
                admission: crate::operation::AdmissionPolicy::HistoricalNam2,
                context: registry.context.clone(),
                root: FieldBytes::from_field(pasta_curves::Fp::from(1)),
                nullifiers: vec![],
                outputs: vec![FieldBytes::from_field(pasta_curves::Fp::from(2))],
                fee: 0,
                kind: Kind::NativeReward {
                    eligible_index: 0,
                    amount: supply::REWARD_CEC,
                },
            },
            proof: vec![1],
            signature: None,
        };
        assert_eq!(registry.apply(&candidate, None), Err(Reject::Authorization));
        assert_eq!(registry.encode().unwrap(), before);
        assert_eq!(
            registry.finalize_native_subsidy(),
            Ok(supply::REWARD_CEC as u64)
        );
        assert_eq!(registry.native().eligible_rewards, 1);
        assert_eq!(registry.native().future_issued, supply::REWARD_CEC);
        assert!(registry.tokens().is_empty());
        assert_eq!(registry.native().genesis_issued, supply::GENESIS_CEC);
    }
}
