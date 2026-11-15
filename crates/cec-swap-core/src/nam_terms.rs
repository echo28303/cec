//! Current-NAM negotiation only. Parsing and signatures confer no monetary,
//! context-authentication, policy-admission, disclosure or execution authority.
//!
//! Wire v1 is described in `docs/swaps/nam-swap-contract.md`. The canonical
//! binary frame is DOMAIN || u32-BE payload length || compact canonical JSON.
//! Struct declaration order fixes fields; enum tags are explicit ASCII strings;
//! arrays are ordered decimal bytes. Economic integers are decimal strings.
//! This reuses serde's fixed struct encoding instead of a second field codec.
//! No arbitrary maps, flattened data, optional fields or legacy readers exist.
use crate::{Error, Hash, Result, hash};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

pub const MAX_ENVELOPE: usize = 16 * 1024;
pub const MAX_DESTINATION: usize = 512;
pub const TERMS_DOMAIN: &[u8] = b"CEC-NAM-SWAP-TERMS-v1\0";
const OFFER_DOMAIN: &[u8] = b"CEC-NAM-SWAP-OFFER-v1\0";
const ACCEPT_DOMAIN: &[u8] = b"CEC-NAM-SWAP-ACCEPT-v1\0";
const AGREEMENT_DOMAIN: &[u8] = b"CEC-NAM-SWAP-AGREEMENT-v1\0";
const APPROVAL_DOMAIN: &[u8] = b"CEC-NAM-SWAP-APPROVAL-v1\0";
const BTC_MAX_MONEY: u128 = 21_000_000 * 100_000_000;

macro_rules! wire_enum {
    ($name:ident { $($variant:ident => $tag:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub enum $name {
            $($variant),+
        }
        impl From<$name> for String {
            fn from(value: $name) -> Self {
                match value { $($name::$variant => $tag.into()),+ }
            }
        }
        impl TryFrom<String> for $name {
            type Error = &'static str;
            fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
                match value.as_str() {
                    $($tag => Ok(Self::$variant)),+,
                    _ => Err("SWAP_INVALID_TAG"),
                }
            }
        }
    };
}
wire_enum!(Format { V1 => "CEC-NAM-SWAP-TERMS-v1" });
wire_enum!(Protocol { WholeSha256Htlc => "whole-sha256-htlc" });
wire_enum!(OfferFormat { V1 => "CEC-NAM-SWAP-OFFER-v1" });
wire_enum!(AgreementFormat { V1 => "CEC-NAM-SWAP-AGREEMENT-v1" });
wire_enum!(Role {
    NativeContributor => "native-contributor",
    ExternalContributor => "external-contributor",
});
impl Role {
    fn other(self) -> Self {
        match self {
            Self::NativeContributor => Self::ExternalContributor,
            Self::ExternalContributor => Self::NativeContributor,
        }
    }
    fn tag(self) -> u8 {
        match self {
            Self::NativeContributor => 0,
            Self::ExternalContributor => 1,
        }
    }
}

// Unlike the historical amount codec, every economic quantity is a string,
// including zero. Checked parsing never uses floating point or truncation.
macro_rules! decimal_codec {
    ($module:ident, $ty:ty, $digits:literal) => {
        pub(crate) mod $module {
            use serde::{Deserialize, Deserializer, Serializer, de::Error};
            pub fn serialize<S: Serializer>(v: &$ty, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&v.to_string())
            }
            pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<$ty, D::Error> {
                let raw = Box::<serde_json::value::RawValue>::deserialize(d)?;
                let s = raw
                    .get()
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .ok_or_else(|| D::Error::custom("SWAP_INVALID_AMOUNT"))?;
                if s.is_empty()
                    || s.len() > $digits
                    || !s.bytes().all(|b| b.is_ascii_digit())
                    || (s.len() > 1 && s.starts_with('0'))
                {
                    return Err(D::Error::custom("SWAP_INVALID_AMOUNT"));
                }
                s.parse()
                    .map_err(|_| D::Error::custom("SWAP_INVALID_AMOUNT"))
            }
        }
    };
}
decimal_codec!(decimal64, u64, 20);
decimal_codec!(decimal128, u128, 39);

/// Four opaque current NAM IDs. Deliberately no second Context::identity hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamContext {
    pub bootstrap: Hash,
    pub genesis: Hash,
    pub proof: Hash,
    pub policy: Hash,
}

/// Additional core bindings from the historical native interface. These are
/// identities to compare against authenticated state at the future boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeContext {
    pub nam: NamContext,
    pub network: Hash,
    pub configuration: Hash,
    pub suite: u32,
    pub profile: Hash,
    pub engine_genesis: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind")]
pub enum TokenImplementation {
    #[serde(rename = "direct")]
    Direct {},
    #[serde(rename = "proxy")]
    Proxy { address: [u8; 20], code_hash: Hash },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind")]
pub enum EvmAsset {
    #[serde(rename = "native-coin")]
    NativeCoin {},
    #[serde(rename = "erc20")]
    Erc20 {
        token: [u8; 20],
        code_hash: Hash,
        implementation: TokenImplementation,
    },
}

/// Descriptor identity, never a declaration that a token/chain is qualified.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "family")]
pub enum External {
    #[serde(rename = "bitcoin")]
    Bitcoin {
        genesis: Hash,
        script_template: Hash,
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", content = "bytes")]
pub enum ExternalDestination {
    /// Raw Bitcoin scriptPubKey, not a display address or arbitrary call data.
    #[serde(rename = "bitcoin-script")]
    BitcoinScript(Vec<u8>),
    #[serde(rename = "evm-address")]
    EvmAddress([u8; 20]),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Beneficiaries {
    /// Current NAM recipient owner commitment (canonical nonzero Pasta Fp LE).
    pub native_claim: Hash,
    pub native_refund: Hash,
    pub external_claim: ExternalDestination,
    pub external_refund: ExternalDestination,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeFee {
    #[serde(with = "decimal64")]
    pub ceiling: u64,
    pub payer: Role,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalFee {
    #[serde(with = "decimal128")]
    pub ceiling: u128,
    pub payer: Role,
}
/// Native fees are always CEC; external fees always BTC/EVM native coin.
/// Ceilings are separate funding sources and never reduce either principal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fees {
    pub native_funding: NativeFee,
    pub native_claim: NativeFee,
    pub native_refund: NativeFee,
    pub external_funding: ExternalFee,
    pub external_claim: ExternalFee,
    pub external_refund: ExternalFee,
    pub external_withdrawal: ExternalFee,
}

/// Signed common-time policy, seconds throughout. Native/EVM thresholds use >=;
/// Bitcoin uses timestamp CLTV with previous-block MTP strictly > threshold.
/// Clock lag bounds total common-time lag. `clock_uncertainty` bounds both
/// calibration error and future skew, costing twice that bound for maturity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timing {
    pub quote_expiry: u64,
    pub last_new_exposure: u64,
    pub native_refund: u64,
    pub external_refund: u64,
    pub native_clock_lag: u64,
    pub external_clock_lag: u64,
    pub clock_uncertainty: u64,
    pub max_observation_age: u64,
    pub external_resolution: u64,
    pub secret_observation: u64,
    pub native_claim: u64,
    pub native_recovery: u64,
    pub external_claim: u64,
    pub safety_margin: u64,
}
impl Timing {
    /// Exclusive reveal cutoff derived from the exact signed envelope. This is
    /// arithmetic only; current DPoS supplies no bounded financial liveness.
    pub fn reveal_before(&self, external: &External) -> Result<u64> {
        let skew = self
            .clock_uncertainty
            .checked_mul(2)
            .ok_or(Error::Deadline)?;
        self.external_threshold(external)?
            .checked_sub(skew)
            .and_then(|v| v.checked_sub(self.external_claim))
            .and_then(|v| v.checked_sub(self.safety_margin))
            .ok_or(Error::Deadline)
    }
    fn external_threshold(&self, external: &External) -> Result<u64> {
        self.external_refund
            .checked_add(u64::from(matches!(external, External::Bitcoin { .. })))
            .ok_or(Error::Deadline)
    }
    fn validate(&self, external: &External) -> Result<()> {
        if [
            self.quote_expiry,
            self.last_new_exposure,
            self.native_clock_lag,
            self.external_clock_lag,
            self.clock_uncertainty,
            self.max_observation_age,
            self.external_resolution,
            self.secret_observation,
            self.native_claim,
            self.native_recovery,
            self.external_claim,
            self.safety_margin,
        ]
        .contains(&0)
            || self.clock_uncertainty > 3600
            || self.quote_expiry > self.last_new_exposure
            || (matches!(external, External::Bitcoin { .. })
                && (self.external_refund < 500_000_000 || self.external_refund >= u32::MAX as u64))
        {
            return Err(Error::Deadline);
        }
        let earliest_native = self
            .native_refund
            .checked_sub(
                self.clock_uncertainty
                    .checked_mul(2)
                    .ok_or(Error::Deadline)?,
            )
            .ok_or(Error::Deadline)?;
        let latest_external = self
            .external_threshold(external)?
            .checked_add(self.external_clock_lag)
            .ok_or(Error::Deadline)?;
        let finish = [
            self.external_resolution,
            self.secret_observation,
            self.native_claim,
            self.native_recovery,
            self.safety_margin,
        ]
        .into_iter()
        .try_fold(latest_external, |a, b| a.checked_add(b))
        .ok_or(Error::Deadline)?;
        if earliest_native <= finish || self.last_new_exposure >= self.reveal_before(external)? {
            return Err(Error::Deadline);
        }
        Ok(())
    }
}

/// All fields are signed. This type cannot enter the historical engine:
///
/// ```compile_fail
/// use cec_swap_core::{nam_terms::SignedTerms, terms::SignedAgreement};
/// fn historical_import(_: &SignedAgreement) {}
/// fn invalid_dispatch(terms: &SignedTerms) { historical_import(terms); }
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Terms {
    pub format: Format,
    pub protocol: Protocol,
    pub context: NativeContext,
    pub native_asset: Hash,
    #[serde(with = "decimal64")]
    pub native_atoms: u64,
    pub external: External,
    /// v1 supports at most u128::MAX external atoms, NOT full EVM uint256.
    #[serde(with = "decimal128")]
    pub external_atoms: u128,
    /// Exact delivery in v1. No fee-on-transfer/rebasing/deducted-fee support.
    #[serde(with = "decimal128")]
    pub external_minimum: u128,
    pub native_identity: Hash,
    pub external_identity: Hash,
    pub beneficiaries: Beneficiaries,
    pub fees: Fees,
    pub timing: Timing,
    pub hashlock: Hash,
    pub nonce: Hash,
    pub execution_policy: Hash,
    pub finality_policy: Hash,
    pub asset_behavior_policy: Hash,
}

fn nonzero(bytes: &[u8]) -> bool {
    bytes.iter().any(|b| *b != 0)
}

// Current recipient owner encoding is a canonical Pasta Fp little-endian value.
// Only a byte-range check; no proof, note ownership, or context hash is copied.
fn native_destination(bytes: &Hash) -> bool {
    const MODULUS_LE: Hash = [
        1, 0, 0, 0, 237, 48, 45, 153, 27, 249, 76, 9, 252, 152, 70, 34, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 64,
    ];
    nonzero(bytes) && bytes.iter().rev().cmp(MODULUS_LE.iter().rev()).is_lt()
}

impl Terms {
    pub fn validate(&self) -> Result<()> {
        let c = &self.context;
        if self.native_atoms == 0
            || self.external_atoms == 0
            || self.external_minimum != self.external_atoms
            || self.native_identity == self.external_identity
            || c.suite != 1
            || [
                c.nam.bootstrap,
                c.nam.genesis,
                c.nam.proof,
                c.nam.policy,
                c.network,
                c.configuration,
                c.profile,
                c.engine_genesis,
                self.hashlock,
                self.nonce,
                self.execution_policy,
                self.finality_policy,
                self.asset_behavior_policy,
            ]
            .iter()
            .any(|b| !nonzero(b))
            || !native_destination(&self.beneficiaries.native_claim)
            || !native_destination(&self.beneficiaries.native_refund)
        {
            return Err(Error::Terms);
        }
        for identity in [self.native_identity, self.external_identity] {
            let key = VerifyingKey::from_bytes(&identity).map_err(|_| Error::Signature)?;
            if key.is_weak() {
                return Err(Error::Signature);
            }
        }
        let f = &self.fees;
        // Fixed v1 contributor/beneficiary payers. Negotiation author is unrelated.
        if f.native_funding.payer != Role::NativeContributor
            || f.native_claim.payer != Role::ExternalContributor
            || f.native_refund.payer != Role::NativeContributor
            || f.external_funding.payer != Role::ExternalContributor
            || f.external_claim.payer != Role::NativeContributor
            || f.external_refund.payer != Role::ExternalContributor
            || f.external_withdrawal.payer != Role::NativeContributor
        {
            return Err(Error::Fee);
        }
        let native_total = [
            f.native_funding.ceiling,
            f.native_claim.ceiling,
            f.native_refund.ceiling,
        ]
        .into_iter()
        .try_fold(0u64, |a, b| a.checked_add(b))
        .ok_or(Error::Fee)?;
        if self.native_asset == [0; 32] {
            self.native_atoms
                .checked_add(native_total)
                .ok_or(Error::Fee)?;
        }
        let external_total = [
            f.external_funding.ceiling,
            f.external_claim.ceiling,
            f.external_refund.ceiling,
            f.external_withdrawal.ceiling,
        ]
        .into_iter()
        .try_fold(0u128, |a, b| a.checked_add(b))
        .ok_or(Error::Fee)?;
        match &self.external {
            External::Bitcoin {
                genesis,
                script_template,
            } => {
                if !nonzero(genesis)
                    || !nonzero(script_template)
                    || f.external_withdrawal.ceiling != 0
                    || self
                        .external_atoms
                        .checked_add(external_total)
                        .is_none_or(|v| v > BTC_MAX_MONEY)
                {
                    return Err(Error::Terms);
                }
                for d in [
                    &self.beneficiaries.external_claim,
                    &self.beneficiaries.external_refund,
                ] {
                    match d {
                        ExternalDestination::BitcoinScript(b)
                            if !b.is_empty() && b.len() <= MAX_DESTINATION => {}
                        _ => return Err(Error::Terms),
                    }
                }
            }
            External::Evm {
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
                match asset {
                    EvmAsset::NativeCoin {} => {
                        self.external_atoms
                            .checked_add(external_total)
                            .ok_or(Error::Fee)?;
                        if f.external_withdrawal.ceiling == 0 {
                            return Err(Error::Fee);
                        }
                    }
                    EvmAsset::Erc20 {
                        token,
                        code_hash,
                        implementation,
                    } => {
                        if !nonzero(token)
                            || token == escrow
                            || !nonzero(code_hash)
                            || f.external_withdrawal.ceiling != 0
                        {
                            return Err(Error::Terms);
                        }
                        if let TokenImplementation::Proxy { address, code_hash } = implementation {
                            if !nonzero(address) || !nonzero(code_hash) {
                                return Err(Error::Terms);
                            }
                        }
                    }
                }
                for d in [
                    &self.beneficiaries.external_claim,
                    &self.beneficiaries.external_refund,
                ] {
                    match d {
                        ExternalDestination::EvmAddress(b) if nonzero(b) => {}
                        _ => return Err(Error::Terms),
                    }
                }
            }
        }
        self.timing.validate(&self.external)
    }
    pub fn canonical(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let payload = serde_json::to_vec(self).map_err(|_| Error::Terms)?;
        let mut bytes = TERMS_DOMAIN.to_vec();
        bytes.extend_from_slice(
            &(u32::try_from(payload.len()).map_err(|_| Error::Limit)?).to_be_bytes(),
        );
        bytes.extend(payload);
        if bytes.len() > MAX_ENVELOPE {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }
    pub fn from_canonical(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ENVELOPE {
            return Err(Error::Limit);
        }
        let payload = bytes.strip_prefix(TERMS_DOMAIN).ok_or(Error::Terms)?;
        let (size, payload) = payload.split_at_checked(4).ok_or(Error::Terms)?;
        let size = u32::from_be_bytes(size.try_into().map_err(|_| Error::Terms)?) as usize;
        if payload.len() != size {
            return Err(Error::Terms);
        }
        let terms: Self = parse_json(payload)?;
        if terms.canonical()? != bytes {
            return Err(Error::Terms);
        }
        Ok(terms)
    }
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let terms: Self = parse_json(bytes)?;
        terms.canonical()?;
        Ok(terms)
    }
    pub fn digest(&self) -> Result<Hash> {
        Ok(hash(&self.canonical()?))
    }
    fn identity(&self, role: Role) -> Hash {
        match role {
            Role::NativeContributor => self.native_identity,
            Role::ExternalContributor => self.external_identity,
        }
    }
    /// Pure synthetic/common-clock gate. Not proof of funding or liveness.
    pub fn check_negotiation_time(&self, now: u64) -> Result<()> {
        self.validate()?;
        if now >= self.timing.quote_expiry || now >= self.timing.last_new_exposure {
            return Err(Error::Deadline);
        }
        Ok(())
    }
    /// Only term-policy arithmetic; callers still need authentic funding,
    /// current observations and future execution authority before disclosure.
    pub fn check_reveal_time(&self, now: u64) -> Result<()> {
        self.validate()?;
        if now >= self.timing.reveal_before(&self.external)? {
            return Err(Error::Deadline);
        }
        Ok(())
    }
}

fn parse_json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_ENVELOPE {
        return Err(Error::Limit);
    }
    serde_json::from_slice(bytes).map_err(|_| Error::Terms)
}

/// Retain this from locally approved terms, including own destinations, full
/// context, counterparty and policy requirements. Constructing it from an
/// unchecked incoming offer would discard the independent expectation check.
#[derive(Clone)]
pub struct ExpectedTerms {
    role: Role,
    identity: Hash,
    digest: Hash,
}
impl ExpectedTerms {
    pub fn new(approved: &Terms, role: Role, own_identity: Hash) -> Result<Self> {
        let digest = approved.digest()?;
        if approved.identity(role) != own_identity {
            return Err(Error::Signature);
        }
        Ok(Self {
            role,
            identity: own_identity,
            digest,
        })
    }
    /// Only export to authenticated local approval storage and its audited
    /// recovery archive. This record is independent of the agreement/handoff.
    pub fn encode_private(&self) -> Vec<u8> {
        let mut bytes = APPROVAL_DOMAIN.to_vec();
        bytes.push(self.role.tag());
        bytes.extend(self.identity);
        bytes.extend(self.digest);
        bytes
    }
    /// `bytes` must be authenticated owner approval state, never supplied by
    /// an incoming agreement or participant packet. Independently selected role
    /// and own identity prevent the stored record appointing a different actor.
    /// Restoration still rechecks bilateral signatures and exact native mapping.
    pub fn decode_private(bytes: &[u8], role: Role, own_identity: Hash) -> Result<Self> {
        let payload = bytes.strip_prefix(APPROVAL_DOMAIN).ok_or(Error::Terms)?;
        if payload.len() != 65 || payload[0] != role.tag() {
            return Err(Error::Terms);
        }
        let identity: Hash = payload[1..33].try_into().map_err(|_| Error::Terms)?;
        let digest: Hash = payload[33..65].try_into().map_err(|_| Error::Terms)?;
        let key = VerifyingKey::from_bytes(&identity).map_err(|_| Error::Signature)?;
        if identity != own_identity || key.is_weak() || !nonzero(&digest) {
            return Err(Error::Signature);
        }
        Ok(Self {
            role,
            identity,
            digest,
        })
    }
    pub fn role(&self) -> Role {
        self.role
    }
    pub fn identity(&self) -> Hash {
        self.identity
    }
    pub fn digest(&self) -> Hash {
        self.digest
    }
    fn check(&self, terms: &Terms) -> Result<()> {
        if terms.identity(self.role) != self.identity {
            return Err(Error::Signature);
        }
        if terms.digest()? != self.digest {
            return Err(Error::Terms);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOffer {
    pub envelope: OfferFormat,
    pub author: Role,
    pub terms: Terms,
    pub signature: Vec<u8>,
}
fn offer_message(terms: &Terms, author: Role) -> Result<Vec<u8>> {
    let mut bytes = OFFER_DOMAIN.to_vec();
    bytes.push(author.tag());
    bytes.extend(terms.canonical()?);
    Ok(bytes)
}
fn strict(key: Hash, message: &[u8], signature: &[u8]) -> Result<()> {
    let key = VerifyingKey::from_bytes(&key).map_err(|_| Error::Signature)?;
    let signature = Signature::from_slice(signature).map_err(|_| Error::Signature)?;
    key.verify_strict(message, &signature)
        .map_err(|_| Error::Signature)
}
impl SignedOffer {
    /// One actor, one key. Author role does not alter funding order.
    pub fn create(
        terms: Terms,
        key: &SigningKey,
        expected: &ExpectedTerms,
        now: u64,
    ) -> Result<Self> {
        expected.check(&terms)?;
        terms.check_negotiation_time(now)?;
        if key.verifying_key().to_bytes() != expected.identity {
            return Err(Error::Signature);
        }
        let signature = key
            .sign(&offer_message(&terms, expected.role)?)
            .to_bytes()
            .to_vec();
        let offer = Self {
            envelope: OfferFormat::V1,
            author: expected.role,
            terms,
            signature,
        };
        offer.to_json()?;
        Ok(offer)
    }
    /// Cryptographic validity remains meaningful after expiry; signing/import
    /// approval additionally checks the explicit synthetic/common clock.
    pub fn verify(&self) -> Result<Hash> {
        strict(
            self.terms.identity(self.author),
            &offer_message(&self.terms, self.author)?,
            &self.signature,
        )?;
        Ok(self.terms.digest()?)
    }
    pub fn verify_expected(&self, expected: &ExpectedTerms, now: u64) -> Result<Hash> {
        let digest = self.verify()?;
        expected.check(&self.terms)?;
        self.terms.check_negotiation_time(now)?;
        Ok(digest)
    }
    pub fn countersign(
        self,
        key: &SigningKey,
        expected: &ExpectedTerms,
        now: u64,
    ) -> Result<SignedTerms> {
        self.verify_expected(expected, now)?;
        if expected.role != self.author.other()
            || key.verifying_key().to_bytes() != expected.identity
        {
            return Err(Error::Signature);
        }
        let acceptance = key.sign(&self.accept_message()?).to_bytes().to_vec();
        let signed = SignedTerms {
            envelope: AgreementFormat::V1,
            offer: self,
            acceptance,
        };
        signed.to_json()?;
        Ok(signed)
    }
    fn accept_message(&self) -> Result<Vec<u8>> {
        let mut bytes = ACCEPT_DOMAIN.to_vec();
        bytes.extend(offer_message(&self.terms, self.author)?);
        bytes.extend(&self.signature); // strict verification fixes length to 64
        Ok(bytes)
    }
    pub fn to_json(&self) -> Result<Vec<u8>> {
        self.verify()?;
        encode_json(self)
    }
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let offer: Self = parse_json(bytes)?;
        offer.verify()?;
        Ok(offer)
    }
}

/// Valid bilateral terms only; no `Agreement` conversion, execution binding,
/// native adapter, activation flag, funds or private recovery state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTerms {
    pub envelope: AgreementFormat,
    pub offer: SignedOffer,
    pub acceptance: Vec<u8>,
}
impl SignedTerms {
    /// Canonical bounded retained agreement; no signature or public proof
    /// grammar changes. JSON import remains available for negotiation transport.
    pub fn canonical(&self) -> Result<Vec<u8>> {
        let payload = self.to_json()?;
        let mut bytes = AGREEMENT_DOMAIN.to_vec();
        bytes.extend((payload.len() as u32).to_be_bytes());
        bytes.extend(payload);
        if bytes.len() > MAX_ENVELOPE {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }
    pub fn from_canonical(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ENVELOPE {
            return Err(Error::Limit);
        }
        let payload = bytes.strip_prefix(AGREEMENT_DOMAIN).ok_or(Error::Terms)?;
        let (size, payload) = payload.split_at_checked(4).ok_or(Error::Terms)?;
        let size = u32::from_be_bytes(size.try_into().map_err(|_| Error::Terms)?) as usize;
        if size != payload.len() {
            return Err(Error::Terms);
        }
        let signed = Self::from_json(payload)?;
        if signed.canonical()? != bytes {
            return Err(Error::Terms);
        }
        Ok(signed)
    }
    pub fn verify(&self) -> Result<Hash> {
        let digest = self.offer.verify()?;
        strict(
            self.offer.terms.identity(self.offer.author.other()),
            &self.offer.accept_message()?,
            &self.acceptance,
        )?;
        Ok(digest)
    }
    /// Reauthenticate independently retained approval for protective resolution.
    /// This establishes no funding, native maturity or new-exposure authority.
    pub fn verify_retained(&self, expected: &ExpectedTerms) -> Result<Hash> {
        let digest = self.verify()?;
        expected.check(&self.offer.terms)?;
        Ok(digest)
    }
    pub fn verify_expected(&self, expected: &ExpectedTerms, now: u64) -> Result<Hash> {
        let digest = self.verify_retained(expected)?;
        self.offer.terms.check_negotiation_time(now)?;
        Ok(digest)
    }
    pub fn to_json(&self) -> Result<Vec<u8>> {
        self.verify()?;
        encode_json(self)
    }
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let signed: Self = parse_json(bytes)?;
        signed.verify()?;
        Ok(signed)
    }
}
fn encode_json(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| Error::Terms)?;
    if bytes.len() > MAX_ENVELOPE {
        return Err(Error::Limit);
    }
    Ok(bytes)
}
