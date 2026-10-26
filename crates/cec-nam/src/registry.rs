//! Curated registry reducer and authenticated initial allocation records.
//! No notes, proof artifacts, roots, persistence, fee collection or live admission.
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
/// record and cannot inhabit the token map. No public supply/authority mutator
/// exists: S08 must join genuine note effects and issuer authorization first.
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
impl Registry {
    pub fn context(&self) -> &Context {
        &self.context
    }
    pub fn admission_key(&self) -> Id {
        self.admission_key
    }
    pub fn native(&self) -> &NativeSupply {
        &self.native
    }
    /// Current issuer/policy/counters for S05/S08. Both token policies allow only
    /// issuer-held/returned burns: issuer status is not note spending authority.
    /// S04/S08 must enforce actual finalized-note ownership AND current issuer
    /// authorization; the existing Burn syntax alone establishes neither.
    pub fn tokens(&self) -> &BTreeMap<Id, TokenRecord> {
        &self.tokens
    }
    pub fn registration_id(&self, asset: &Id) -> Option<Id> {
        self.registrations.get(asset).copied()
    }
    /// Use the existing S02 registry codec, including deterministic asset order.
    /// These record bytes omit context/admission replay state, so are not a full
    /// checkpoint codec. Reconstruct this reducer by replaying ordered admissions.
    pub fn encode_records(&self) -> Result<Vec<u8>> {
        let tokens: Vec<_> = self.tokens.values().cloned().collect();
        supply::encode_registry(&self.native, &tokens)
    }

    /// Verify the genuine signature, recheck current state and atomically admit.
    /// Exact retry and conflicting duplicate both refuse, with no second effect.
    /// The canonical Register nonce is per-asset zero; it initializes the future
    /// issuer nonce, not a global admission counter. Registration never mints.
    /// S05 can stage this reducer on its proposed state and commit it with the
    /// common ledger; no caller-constructible verified-effect bypass is exposed.
    pub fn register(&mut self, candidate: &Candidate) -> Result<Id> {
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
