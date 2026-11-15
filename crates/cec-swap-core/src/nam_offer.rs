//! S09 public whole-order advertisements and private bilateral linkage.
//!
//! Public export is built from `Advertisement`'s explicit allowlist; neither
//! `Proposal` nor `Acceptance` is public data. Signatures establish an issuer's
//! claim, never available funds, route admission, current writer authority or
//! financial execution. The owner store must retain immutable signing intent
//! before calling a signing method, and retain its result before delivery.
//!
//! Every signed frame is DOMAIN || u32-BE JSON length || compact struct JSON.
//! Declaration order is canonical. Existing Terms and their digest are intact.
//! Proposal linkage signs the binding and exact private SignedOffer; acceptance
//! linkage signs that complete proposal and the exact bilateral SignedTerms.
use crate::nam_terms::{
    EvmAsset, ExpectedTerms, External, NativeContext, Role, SignedOffer, SignedTerms, Terms,
    TokenImplementation, decimal64, decimal128,
};
use crate::{Error, Hash, Result, hash};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub const MAX_PUBLIC_ENVELOPE: usize = 8 * 1024;
pub const MAX_PRIVATE_ENVELOPE: usize = 64 * 1024;
const AD_DOMAIN: &[u8] = b"CEC-NAM-SWAP-ADVERTISEMENT-v2\0";
const CANCEL_DOMAIN: &[u8] = b"CEC-NAM-SWAP-CANCELLATION-v1\0";
const BINDING_DOMAIN: &[u8] = b"CEC-NAM-SWAP-FILL-BINDING-v1\0";
const PROPOSAL_DOMAIN: &[u8] = b"CEC-NAM-SWAP-FILL-PROPOSAL-v1\0";
const ACCEPTANCE_DOMAIN: &[u8] = b"CEC-NAM-SWAP-FILL-ACCEPTANCE-v1\0";

macro_rules! format {
    ($name:ident, $variant:ident, $tag:literal) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub enum $name {
            $variant,
        }
        impl From<$name> for String {
            fn from(_: $name) -> Self {
                $tag.into()
            }
        }
        impl TryFrom<String> for $name {
            type Error = &'static str;
            fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
                if value == $tag {
                    Ok(Self::$variant)
                } else {
                    Err("SWAP_INVALID_TAG")
                }
            }
        }
    };
}
format!(AdvertisementFormat, V2, "CEC-NAM-SWAP-ADVERTISEMENT-v2");
format!(CancellationFormat, V1, "CEC-NAM-SWAP-CANCELLATION-v1");
format!(FillFormat, V1, "CEC-NAM-SWAP-FILL-BINDING-v1");

/// Closed discovery family for the supported Bitcoin route. This identifies
/// protocol shape, not a particular witness script or approval to fund it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BitcoinFamily {
    #[serde(rename = "p2wsh-sha256-timestamp-cltv-v1")]
    P2wshSha256TimestampCltvV1,
}

/// Public discovery has no Bitcoin peer key, script hash, hashlock or refund
/// deadline. EVM retains its exact deployed contract and asset identities.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "family")]
pub enum PublicExternal {
    #[serde(rename = "bitcoin")]
    Bitcoin {
        genesis: Hash,
        protocol: BitcoinFamily,
    },
    #[serde(rename = "evm")]
    Evm {
        chain_id: u64,
        genesis: Hash,
        asset: EvmAsset,
        escrow: [u8; 20],
        escrow_code_hash: Hash,
        template: Hash,
    },
}
impl PublicExternal {
    /// Market compatibility only. The complete private Bitcoin script remains
    /// bound by Terms and must pass each owner's independent selected policy.
    fn matches_terms(&self, external: &External) -> bool {
        match (self, external) {
            (
                Self::Bitcoin {
                    genesis,
                    protocol: BitcoinFamily::P2wshSha256TimestampCltvV1,
                },
                External::Bitcoin {
                    genesis: private, ..
                },
            ) => genesis == private,
            (
                Self::Evm {
                    chain_id,
                    genesis,
                    asset,
                    escrow,
                    escrow_code_hash,
                    template,
                },
                External::Evm {
                    chain_id: private_chain,
                    genesis: private_genesis,
                    asset: private_asset,
                    escrow: private_escrow,
                    escrow_code_hash: private_code,
                    template: private_template,
                },
            ) => {
                chain_id == private_chain
                    && genesis == private_genesis
                    && asset == private_asset
                    && escrow == private_escrow
                    && escrow_code_hash == private_code
                    && template == private_template
            }
            _ => false,
        }
    }
}

/// Intentionally public fields only. No destinations, peer, fee policy,
/// hashlock, nonce, private terms, recovery state or wallet data belong here.
/// No rendezvous field is needed for deliberate manual file transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Advertisement {
    pub format: AdvertisementFormat,
    pub offer_id: Hash,
    pub issuer: Hash,
    pub context: NativeContext,
    pub native_asset: Hash,
    pub external: PublicExternal,
    pub issuer_role: Role,
    #[serde(with = "decimal64")]
    pub native_atoms: u64,
    #[serde(with = "decimal128")]
    pub external_atoms: u128,
    pub expires_at: u64,
}

fn nonzero(bytes: &[u8]) -> bool {
    bytes.iter().any(|v| *v != 0)
}
fn valid_key(identity: &Hash) -> Result<VerifyingKey> {
    let key = VerifyingKey::from_bytes(identity).map_err(|_| Error::Signature)?;
    if key.is_weak() {
        return Err(Error::Signature);
    }
    Ok(key)
}
fn strict(identity: &Hash, bytes: &[u8], signature: &[u8]) -> Result<()> {
    let key = valid_key(identity)?;
    let signature = Signature::from_slice(signature).map_err(|_| Error::Signature)?;
    key.verify_strict(bytes, &signature)
        .map_err(|_| Error::Signature)
}
fn json<T: Serialize>(value: &T, limit: usize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| Error::Terms)?;
    if bytes.len() > limit {
        return Err(Error::Limit);
    }
    Ok(bytes)
}
fn parse<T: DeserializeOwned>(bytes: &[u8], limit: usize) -> Result<T> {
    if bytes.len() > limit {
        return Err(Error::Limit);
    }
    serde_json::from_slice(bytes).map_err(|_| Error::Terms)
}
fn frame<T: Serialize>(domain: &[u8], value: &T, limit: usize) -> Result<Vec<u8>> {
    let payload = json(value, limit)?;
    let mut bytes = domain.to_vec();
    bytes.extend(
        u32::try_from(payload.len())
            .map_err(|_| Error::Limit)?
            .to_be_bytes(),
    );
    bytes.extend(payload);
    if bytes.len() > limit {
        return Err(Error::Limit);
    }
    Ok(bytes)
}
fn identity(terms: &Terms, role: Role) -> Hash {
    match role {
        Role::NativeContributor => terms.native_identity,
        Role::ExternalContributor => terms.external_identity,
    }
}
fn other(role: Role) -> Role {
    match role {
        Role::NativeContributor => Role::ExternalContributor,
        Role::ExternalContributor => Role::NativeContributor,
    }
}
impl Advertisement {
    pub fn validate(&self) -> Result<()> {
        valid_key(&self.issuer)?;
        let c = &self.context;
        if self.native_atoms == 0
            || self.external_atoms == 0
            || self.expires_at == 0
            || c.suite != 1
            || [
                self.offer_id,
                c.nam.bootstrap,
                c.nam.genesis,
                c.nam.proof,
                c.nam.policy,
                c.network,
                c.configuration,
                c.profile,
                c.engine_genesis,
            ]
            .iter()
            .any(|v| !nonzero(v))
        {
            return Err(Error::Terms);
        }
        match &self.external {
            PublicExternal::Bitcoin { genesis, .. } => {
                if !nonzero(genesis) || self.external_atoms > 21_000_000 * 100_000_000u128 {
                    return Err(Error::Terms);
                }
            }
            PublicExternal::Evm {
                chain_id,
                genesis,
                asset,
                escrow,
                escrow_code_hash,
                template,
            } => {
                if *chain_id == 0
                    || !nonzero(genesis)
                    || !nonzero(escrow)
                    || !nonzero(escrow_code_hash)
                    || !nonzero(template)
                {
                    return Err(Error::Terms);
                }
                if let EvmAsset::Erc20 {
                    token,
                    code_hash,
                    implementation,
                } = asset
                {
                    if !nonzero(token) || token == escrow || !nonzero(code_hash) {
                        return Err(Error::Terms);
                    }
                    if let TokenImplementation::Proxy { address, code_hash } = implementation {
                        if !nonzero(address) || !nonzero(code_hash) {
                            return Err(Error::Terms);
                        }
                    }
                }
            }
        }
        Ok(())
    }
    pub fn canonical(&self) -> Result<Vec<u8>> {
        self.validate()?;
        frame(AD_DOMAIN, self, MAX_PUBLIC_ENVELOPE)
    }
    pub fn digest(&self) -> Result<Hash> {
        Ok(hash(&self.canonical()?))
    }
    /// `local` and `now` must come from the owner's authenticated context and
    /// trusted current-time boundary, never the imported advertisement/peer.
    pub fn check_current(&self, local: &NativeContext, now: u64) -> Result<()> {
        self.validate()?;
        if &self.context != local {
            return Err(Error::Network);
        }
        if now >= self.expires_at {
            return Err(Error::Deadline);
        }
        Ok(())
    }
    pub fn check_terms(&self, terms: &Terms, peer: Hash) -> Result<()> {
        self.validate()?;
        terms.validate()?;
        if self.context != terms.context
            || self.native_asset != terms.native_asset
            || !self.external.matches_terms(&terms.external)
            || self.native_atoms != terms.native_atoms
            || self.external_atoms != terms.external_atoms
            || self.issuer != identity(terms, self.issuer_role)
            || peer != identity(terms, other(self.issuer_role))
            || terms.timing.quote_expiry > self.expires_at
        {
            return Err(Error::Terms);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAdvertisement {
    pub advertisement: Advertisement,
    pub signature: Vec<u8>,
}
impl SignedAdvertisement {
    pub fn create(advertisement: Advertisement, key: &SigningKey, now: u64) -> Result<Self> {
        advertisement.check_current(&advertisement.context, now)?;
        if key.verifying_key().to_bytes() != advertisement.issuer {
            return Err(Error::Signature);
        }
        let signature = key.sign(&advertisement.canonical()?).to_bytes().to_vec();
        let result = Self {
            advertisement,
            signature,
        };
        result.to_json()?;
        Ok(result)
    }
    /// Historical authenticity only; does not check expiry or cancellation.
    pub fn verify(&self) -> Result<Hash> {
        strict(
            &self.advertisement.issuer,
            &self.advertisement.canonical()?,
            &self.signature,
        )?;
        self.advertisement.digest()
    }
    pub fn verify_current(&self, local: &NativeContext, now: u64) -> Result<Hash> {
        let digest = self.verify()?;
        self.advertisement.check_current(local, now)?;
        Ok(digest)
    }
    pub fn digest(&self) -> Result<Hash> {
        self.verify()
    }
    pub fn to_json(&self) -> Result<Vec<u8>> {
        self.verify()?;
        json(self, MAX_PUBLIC_ENVELOPE)
    }
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let result: Self = parse(bytes, MAX_PUBLIC_ENVELOPE)?;
        result.verify()?;
        Ok(result)
    }
}

/// Authenticated discovery tombstone. It releases no selected fill or financial
/// obligation. Owner cancellation/selection state is authoritative over copies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCancellation {
    pub format: CancellationFormat,
    pub ad_digest: Hash,
    pub issuer: Hash,
    pub signature: Vec<u8>,
}
impl SignedCancellation {
    fn message(&self) -> Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Payload {
            format: CancellationFormat,
            ad_digest: Hash,
            issuer: Hash,
        }
        frame(
            CANCEL_DOMAIN,
            &Payload {
                format: self.format,
                ad_digest: self.ad_digest,
                issuer: self.issuer,
            },
            MAX_PUBLIC_ENVELOPE,
        )
    }
    pub fn create(ad: &SignedAdvertisement, key: &SigningKey) -> Result<Self> {
        let ad_digest = ad.verify()?;
        let issuer = ad.advertisement.issuer;
        if key.verifying_key().to_bytes() != issuer {
            return Err(Error::Signature);
        }
        let mut result = Self {
            format: CancellationFormat::V1,
            ad_digest,
            issuer,
            signature: vec![],
        };
        result.signature = key.sign(&result.message()?).to_bytes().to_vec();
        Ok(result)
    }
    pub fn verify(&self, ad: &SignedAdvertisement) -> Result<()> {
        if self.ad_digest != ad.verify()? || self.issuer != ad.advertisement.issuer {
            return Err(Error::Terms);
        }
        self.verify_signature()
    }
    fn verify_signature(&self) -> Result<()> {
        if !nonzero(&self.ad_digest) {
            return Err(Error::Terms);
        }
        strict(&self.issuer, &self.message()?, &self.signature)
    }
    pub fn to_json(&self) -> Result<Vec<u8>> {
        self.verify_signature()?;
        json(self, MAX_PUBLIC_ENVELOPE)
    }
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let result: Self = parse(bytes, MAX_PUBLIC_ENVELOPE)?;
        result.verify_signature()?;
        Ok(result)
    }
}

/// Private off-chain binding; this adds no fields to the consensus Terms codec.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FillBinding {
    pub format: FillFormat,
    pub ad_digest: Hash,
    pub request_id: Hash,
    pub terms_digest: Hash,
    pub issuer: Hash,
    pub peer: Hash,
    pub issuer_role: Role,
}
impl FillBinding {
    pub fn canonical(&self) -> Result<Vec<u8>> {
        if [self.ad_digest, self.request_id, self.terms_digest]
            .iter()
            .any(|v| !nonzero(v))
            || self.issuer == self.peer
        {
            return Err(Error::Terms);
        }
        valid_key(&self.issuer)?;
        valid_key(&self.peer)?;
        frame(BINDING_DOMAIN, self, MAX_PRIVATE_ENVELOPE)
    }
    pub fn digest(&self) -> Result<Hash> {
        Ok(hash(&self.canonical()?))
    }
    pub fn check(&self, ad: &SignedAdvertisement, terms: &Terms) -> Result<()> {
        self.canonical()?;
        if self.ad_digest != ad.verify()?
            || self.terms_digest != terms.digest()?
            || self.issuer != ad.advertisement.issuer
            || self.issuer_role != ad.advertisement.issuer_role
        {
            return Err(Error::Terms);
        }
        ad.advertisement.check_terms(terms, self.peer)
    }
}

/// Targeted private message. It is never an advertisement/public export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub ad: SignedAdvertisement,
    pub binding: FillBinding,
    pub offer: SignedOffer,
    pub signature: Vec<u8>,
}
impl Proposal {
    fn message(&self) -> Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Payload<'a> {
            binding: &'a FillBinding,
            offer: &'a SignedOffer,
        }
        frame(
            PROPOSAL_DOMAIN,
            &Payload {
                binding: &self.binding,
                offer: &self.offer,
            },
            MAX_PRIVATE_ENVELOPE,
        )
    }
    /// Call only after the store durably selects this exact immutable intent.
    pub fn create(
        ad: SignedAdvertisement,
        request_id: Hash,
        terms: Terms,
        key: &SigningKey,
        expected: &ExpectedTerms,
        now: u64,
    ) -> Result<Self> {
        ad.verify_current(&terms.context, now)?;
        let issuer = ad.advertisement.issuer;
        let issuer_role = ad.advertisement.issuer_role;
        if expected.role() != issuer_role || expected.identity() != issuer {
            return Err(Error::Signature);
        }
        let binding = FillBinding {
            format: FillFormat::V1,
            ad_digest: ad.digest()?,
            request_id,
            terms_digest: terms.digest()?,
            issuer,
            peer: identity(&terms, other(issuer_role)),
            issuer_role,
        };
        binding.check(&ad, &terms)?;
        let offer = SignedOffer::create(terms, key, expected, now)?;
        let mut result = Self {
            ad,
            binding,
            offer,
            signature: vec![],
        };
        result.signature = key.sign(&result.message()?).to_bytes().to_vec();
        result.to_json()?;
        Ok(result)
    }
    pub fn verify(&self) -> Result<Hash> {
        self.binding.check(&self.ad, &self.offer.terms)?;
        if self.offer.author != self.binding.issuer_role {
            return Err(Error::Signature);
        }
        let digest = self.offer.verify()?;
        strict(&self.binding.issuer, &self.message()?, &self.signature)?;
        Ok(digest)
    }
    pub fn verify_expected(&self, expected: &ExpectedTerms, now: u64) -> Result<Hash> {
        self.verify()?;
        self.ad.verify_current(&self.offer.terms.context, now)?;
        self.offer.verify_expected(expected, now)
    }
    /// Peer-only signing, after the peer store durably reserves this intent.
    pub fn accept(
        self,
        key: &SigningKey,
        expected: &ExpectedTerms,
        now: u64,
    ) -> Result<Acceptance> {
        self.verify_expected(expected, now)?;
        if expected.identity() != self.binding.peer
            || expected.role() != other(self.binding.issuer_role)
            || key.verifying_key().to_bytes() != self.binding.peer
        {
            return Err(Error::Signature);
        }
        let agreement = self.offer.clone().countersign(key, expected, now)?;
        let mut result = Acceptance {
            proposal: self,
            agreement,
            signature: vec![],
        };
        result.signature = key.sign(&result.message()?).to_bytes().to_vec();
        result.to_json()?;
        Ok(result)
    }
    pub fn to_json(&self) -> Result<Vec<u8>> {
        self.verify()?;
        json(self, MAX_PRIVATE_ENVELOPE)
    }
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let result: Self = parse(bytes, MAX_PRIVATE_ENVELOPE)?;
        result.verify()?;
        Ok(result)
    }
}

/// Private final response, retained before delivery. Both identities sign the
/// ad/request/whole Terms linkage, in addition to unchanged bilateral Terms.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acceptance {
    pub proposal: Proposal,
    pub agreement: SignedTerms,
    pub signature: Vec<u8>,
}
impl Acceptance {
    fn message(&self) -> Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Payload<'a> {
            proposal: &'a Proposal,
            agreement: &'a SignedTerms,
        }
        frame(
            ACCEPTANCE_DOMAIN,
            &Payload {
                proposal: &self.proposal,
                agreement: &self.agreement,
            },
            MAX_PRIVATE_ENVELOPE,
        )
    }
    pub fn verify(&self) -> Result<Hash> {
        let digest = self.proposal.verify()?;
        if self.agreement.offer != self.proposal.offer {
            return Err(Error::Terms);
        }
        if self.agreement.verify()? != digest {
            return Err(Error::Terms);
        }
        strict(
            &self.proposal.binding.peer,
            &self.message()?,
            &self.signature,
        )?;
        Ok(digest)
    }
    pub fn verify_retained(&self, expected: &ExpectedTerms) -> Result<Hash> {
        self.verify()?;
        self.agreement.verify_retained(expected)
    }
    pub fn verify_expected(&self, expected: &ExpectedTerms, now: u64) -> Result<Hash> {
        self.verify()?;
        self.proposal
            .ad
            .verify_current(&self.agreement.offer.terms.context, now)?;
        self.agreement.verify_expected(expected, now)
    }
    pub fn to_json(&self) -> Result<Vec<u8>> {
        self.verify()?;
        json(self, MAX_PRIVATE_ENVELOPE)
    }
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let result: Self = parse(bytes, MAX_PRIVATE_ENVELOPE)?;
        result.verify()?;
        Ok(result)
    }
}
