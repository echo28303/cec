//! Read-only S08 projection. The existing private whole-fill acceptance joins
//! a signed advertisement to bilateral Terms. Nothing here makes an original
//! or grants a signing, funding, or execution capability.
use crate::Id;
use crate::native_session::{ExternalSwapAccounts, PreFundSwapPolicy};
use crate::native_swap_original::check_swap_beneficiaries;
use crate::native_swap_quote_source::{SwapQuoteSelector, SwapQuoteSourceDisclosure};
use crate::native_swap_signer::{ExternalAccountIdentity, ExternalChain};
use crate::wallet_accounts::AccountContext;
use cec_swap_core::{
    nam_offer::{
        Acceptance, BitcoinFamily, MAX_PRIVATE_ENVELOPE, MAX_PUBLIC_ENVELOPE, PublicExternal,
        SignedAdvertisement, SignedCancellation,
    },
    nam_terms::{EvmAsset, ExpectedTerms, External, NativeContext, Role, SignedTerms, Terms},
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use thiserror::Error;

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum SwapQuoteError {
    #[error("invalid signed swap offer material")]
    Offer,
    #[error("swap quote differs from the independently selected policy or account")]
    Policy,
    #[error("swap quote does not match the exact pay amount")]
    Amount,
    #[error("swap quote is outside its signed review window")]
    Expired,
    #[error("swap offer was cancelled by its issuer")]
    Cancelled,
}

type Result<T> = std::result::Result<T, SwapQuoteError>;

/// The host obtains these pins from an independent reviewed contract. Never
/// build them from the advertisement, lookup reply, or its agreement.
#[derive(Clone)]
pub struct FixedQuoteExpectation {
    expected: ExpectedTerms,
    reviewed: Terms,
    local_gas_reserve_wei: Option<String>,
    valid_until: u64,
}

impl FixedQuoteExpectation {
    pub fn new(
        reviewed_terms: &Terms,
        role: Role,
        own_identity: Id,
        external_policy: PreFundSwapPolicy,
    ) -> Result<Self> {
        let expected = ExpectedTerms::new(reviewed_terms, role, own_identity)
            .map_err(|_| SwapQuoteError::Policy)?;
        check_external_policy(&external_policy, reviewed_terms)?;
        Ok(Self {
            expected,
            reviewed: reviewed_terms.clone(),
            local_gas_reserve_wei: match external_policy {
                PreFundSwapPolicy::Evm {
                    emergency_reserve, ..
                } => Some(emergency_reserve.to_string()),
                PreFundSwapPolicy::Bitcoin(_) => None,
            },
            valid_until: terms_valid_until(reviewed_terms)?,
        })
    }
}

/// Native, external and issuer pins are owned by the caller's trust boundary.
/// An indicative-only policy has no expected private Terms.
#[derive(Clone)]
pub struct SwapQuotePolicy {
    native: NativeContext,
    native_asset: Id,
    external: PublicExternal,
    role: Role,
    ad_digest: Id,
    fixed: Option<FixedQuoteExpectation>,
}

impl SwapQuotePolicy {
    pub fn new(
        native: NativeContext,
        native_asset: Id,
        external: PublicExternal,
        role: Role,
        ad_digest: Id,
        fixed: Option<FixedQuoteExpectation>,
    ) -> Result<Self> {
        // S08 supports CEC paired with regtest Bitcoin or selected local ETH.
        if native.suite != 1
            || native_asset != [0; 32]
            || ad_digest == [0; 32]
            || fixed.as_ref().is_some_and(|fixed| {
                fixed.reviewed.context != native
                    || fixed.reviewed.native_asset != native_asset
                    || public_external(&fixed.reviewed.external) != external
                    || fixed.expected.role() != role
            })
        {
            return Err(SwapQuoteError::Policy);
        }
        Ok(Self {
            native,
            native_asset,
            external,
            role,
            ad_digest,
            fixed,
        })
    }

    pub(crate) fn check_time(&self, now: u64) -> Result<()> {
        if self
            .fixed
            .as_ref()
            .is_some_and(|fixed| now >= fixed.valid_until)
        {
            return Err(SwapQuoteError::Expired);
        }
        Ok(())
    }

    pub(crate) fn check_find_time(&self, now: u64) -> Result<()> {
        self.fixed.as_ref().ok_or(SwapQuoteError::Policy)?;
        self.check_time(now)
    }

    pub(crate) fn check_scope(
        &self,
        selector: &SwapQuoteSelector,
        installed: &NativeContext,
        accounts: &ExternalSwapAccounts,
    ) -> Result<()> {
        if &self.native != installed {
            return Err(SwapQuoteError::Policy);
        }
        let account = self.check_selector(selector, accounts)?;
        if let Some(fixed) = &self.fixed {
            check_swap_beneficiaries(self.role, accounts.owner, &fixed.reviewed, account)
                .map_err(|_| SwapQuoteError::Policy)?;
        }
        Ok(())
    }

    fn check_selector<'a>(
        &self,
        selector: &SwapQuoteSelector,
        accounts: &'a ExternalSwapAccounts,
    ) -> Result<&'a ExternalAccountIdentity> {
        if self.native != selector.native
            || self.native_asset != selector.native_asset
            || self.external != selector.external
            || self.role != selector.role
        {
            return Err(SwapQuoteError::Policy);
        }
        let pay = match self.role {
            Role::NativeContributor => selector.pay_atoms.parse::<u64>().ok().map(u128::from),
            Role::ExternalContributor => selector.pay_atoms.parse::<u128>().ok(),
        };
        if !canonical_pay_amount(self.role, &selector.pay_atoms)
            || self.fixed.as_ref().is_some_and(|fixed| {
                pay != Some(match self.role {
                    Role::NativeContributor => fixed.reviewed.native_atoms.into(),
                    Role::ExternalContributor => fixed.reviewed.external_atoms,
                })
            })
        {
            return Err(SwapQuoteError::Amount);
        }
        match (&self.external, &accounts.bitcoin.chain, &accounts.evm.chain) {
            (
                PublicExternal::Bitcoin {
                    genesis,
                    protocol: BitcoinFamily::P2wshSha256TimestampCltvV1,
                },
                ExternalChain::BitcoinRegtest { genesis: selected },
                _,
            ) if genesis == selected => Ok(&accounts.bitcoin),
            (
                PublicExternal::Evm {
                    chain_id,
                    genesis,
                    asset: EvmAsset::NativeCoin {},
                    escrow,
                    escrow_code_hash,
                    template,
                },
                _,
                ExternalChain::EvmLocal { identity },
            ) if identity.local_fixture
                && *chain_id == identity.chain
                && *genesis == identity.genesis
                && *escrow == identity.escrow
                && *escrow_code_hash == identity.escrow_code_hash
                && *template == cec_swap_base::native_eth::domain() =>
            {
                Ok(&accounts.evm)
            }
            _ => Err(SwapQuoteError::Policy),
        }
    }
}

pub(crate) fn check_installed_context(
    native: &NativeContext,
    installed: AccountContext,
) -> Result<()> {
    if native.network != installed.network
        || native.configuration != installed.configuration
        || native.profile != installed.profile
        || native.nam.genesis != installed.genesis
        || native.nam.proof != installed.profile
        || native.suite != 1
        || [
            native.nam.bootstrap,
            native.nam.proof,
            native.nam.policy,
            native.engine_genesis,
        ]
        .contains(&[0; 32])
    {
        return Err(SwapQuoteError::Policy);
    }
    Ok(())
}

pub(crate) fn canonical_pay_amount(role: Role, amount: &str) -> bool {
    !amount.is_empty()
        && amount.len() <= 39
        && amount.as_bytes()[0] != b'0'
        && amount.bytes().all(|b| b.is_ascii_digit())
        && match role {
            Role::NativeContributor => amount.parse::<u64>().is_ok(),
            Role::ExternalContributor => amount.parse::<u128>().is_ok(),
        }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FeePurpose {
    Funding,
    Claim,
    Refund,
    Withdrawal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FeeDenomination {
    CecAtoms,
    BtcSatoshis,
    EthWei,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FeeCost {
    Unknown,
    NotApplicable,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct FeeCeiling {
    pub payer: Role,
    pub denomination: FeeDenomination,
    pub purpose: FeePurpose,
    pub signed_ceiling_atoms: String,
    pub actual: FeeCost,
    pub estimate: FeeCost,
    /// Payable from the payer's fee asset independently of either principal
    /// when this action is needed. The signed ceiling is not a live balance.
    pub separate_fee_funding: bool,
    /// Under the signed local ETH policy, the refund ceiling includes both
    /// refund and its credit withdrawal. The withdrawal row is for claim.
    pub includes_refund_credit_withdrawal: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuoteAvailability {
    Unverified,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuoteExecution {
    Disabled,
}

/// Conditions a preview cannot establish. Also provide the route's
/// immutable privacy and timing consequences before any future decision.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct QuoteLimitations {
    pub unmet_dependencies: &'static [&'static str],
    pub pair_privacy: &'static str,
    pub refund_and_timing: &'static str,
}

fn limitations() -> QuoteLimitations {
    QuoteLimitations {
        unmet_dependencies: &[
            "Current liquidity and offer-owner availability",
            "Eligible funding inputs, chain state, finality, and observed fees",
            "Separate current approval for any financial action",
        ],
        pair_privacy: "A future swap can link activity on the two chains through its shared hashlock and public settlement details.",
        refund_and_timing: "Refund eligibility depends on authenticated chain time and state. Delays or a missed claim window can require active recovery and additional fees.",
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QuoteOrigin {
    DirectImport,
    LocalFixture {
        name: &'static str,
        endpoint: SocketAddr,
        signer: Id,
        enrollment: Id,
        reply_expires_at: u64,
    },
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct IndicativeSwapQuote {
    pub offer_id: Id,
    pub advertisement_digest: Id,
    pub source: QuoteOrigin,
    pub issuer: Id,
    pub issuer_role: Role,
    pub native: NativeContext,
    pub native_asset: Id,
    pub external: PublicExternal,
    pub role: Role,
    pub pay_atoms: String,
    pub receive_atoms: String,
    pub expires_at: u64,
    pub needs_private_terms: bool,
    pub availability: QuoteAvailability,
    pub execution: QuoteExecution,
    pub limitations: QuoteLimitations,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct FixedSwapQuote {
    pub offer_id: Id,
    pub advertisement_digest: Id,
    pub source: QuoteOrigin,
    pub terms_digest: Id,
    pub peer_identity: Id,
    pub native: NativeContext,
    pub native_asset: Id,
    pub external: External,
    pub role: Role,
    /// These two strings are also the denominator and numerator of the exact
    /// atomic-unit receive/pay ratio. They must never be reparsed as floats.
    pub pay_atoms: String,
    pub receive_atoms: String,
    pub fees: [FeeCeiling; 7],
    pub service_charge: FeeCost,
    /// Independently selected local policy reserve, outside the signed fees.
    /// No current balance or fee estimate is supplied by this read.
    pub unsigned_local_gas_reserve_wei: Option<String>,
    pub native_refund: u64,
    pub external_refund: u64,
    pub quote_expiry: u64,
    pub last_new_exposure: u64,
    pub reveal_before: u64,
    pub advertisement_expiry: u64,
    pub execution_policy: Id,
    pub finality_policy: Id,
    pub asset_behavior_policy: Id,
    /// Neither current chain liquidity nor unseen issuer cancellation is
    /// authenticated by a valid bilateral agreement.
    pub availability: QuoteAvailability,
    pub execution: QuoteExecution,
    pub limitations: QuoteLimitations,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SwapQuote {
    Indicative(IndicativeSwapQuote),
    Fixed(Box<FixedSwapQuote>),
}

impl SwapQuote {
    pub fn valid_until(&self) -> u64 {
        match self {
            Self::Indicative(quote) => quote.expires_at,
            Self::Fixed(quote) => {
                let until = quote
                    .advertisement_expiry
                    .min(quote.quote_expiry)
                    .min(quote.last_new_exposure)
                    .min(quote.reveal_before);
                match quote.source {
                    QuoteOrigin::DirectImport => until,
                    QuoteOrigin::LocalFixture {
                        reply_expires_at, ..
                    } => until.min(reply_expires_at),
                }
            }
        }
    }

    pub(crate) fn bind_local_source(
        &mut self,
        disclosure: &SwapQuoteSourceDisclosure,
        reply_expires_at: u64,
    ) -> Result<()> {
        let Self::Fixed(quote) = self else {
            return Err(SwapQuoteError::Policy);
        };
        quote.source = QuoteOrigin::LocalFixture {
            name: disclosure.name,
            endpoint: disclosure.endpoint,
            signer: disclosure.signer,
            enrollment: disclosure.enrollment,
            reply_expires_at,
        };
        Ok(())
    }
}

/// The native consumer can use the checked agreement, independently pinned
/// expectation and S08 projection together. Only the projection leaves Rust.
pub(crate) struct CheckedSwapQuote {
    pub(crate) display: SwapQuote,
    pub(crate) agreement: Option<Box<CheckedSwapAgreement>>,
}

pub(crate) struct CheckedSwapAgreement {
    pub(crate) signed: SignedTerms,
    pub(crate) expected: ExpectedTerms,
}

pub(crate) fn verify_quote(
    advertisement: &[u8],
    acceptance: Option<&[u8]>,
    cancellation: Option<&[u8]>,
    selector: &SwapQuoteSelector,
    policy: &SwapQuotePolicy,
    accounts: &ExternalSwapAccounts,
    now: u64,
    own_listing: bool,
) -> Result<CheckedSwapQuote> {
    let ad: SignedAdvertisement = decode(advertisement, MAX_PUBLIC_ENVELOPE)?;
    let account = policy.check_selector(selector, accounts)?;
    let digest = ad.verify().map_err(|_| SwapQuoteError::Offer)?;
    let (pay_atoms, receive_atoms) = check_ad(&ad, digest, selector, policy, now, own_listing)?;
    if own_listing && acceptance.is_none() {
        return Err(SwapQuoteError::Policy);
    }
    if let Some(bytes) = cancellation {
        let cancellation: SignedCancellation = decode(bytes, MAX_PUBLIC_ENVELOPE)?;
        cancellation
            .verify(&ad)
            .map_err(|_| SwapQuoteError::Offer)?;
        return Err(SwapQuoteError::Cancelled);
    }
    if let Some(bytes) = acceptance {
        let acceptance: Acceptance = decode(bytes, MAX_PRIVATE_ENVELOPE)?;
        if acceptance.proposal.ad != ad {
            return Err(SwapQuoteError::Offer);
        }
        return fixed_quote(acceptance, digest, account, accounts.owner, policy, now);
    }
    let ad = ad.advertisement;
    let display = SwapQuote::Indicative(IndicativeSwapQuote {
        offer_id: ad.offer_id,
        advertisement_digest: digest,
        source: QuoteOrigin::DirectImport,
        issuer: ad.issuer,
        issuer_role: ad.issuer_role,
        native: ad.context,
        native_asset: ad.native_asset,
        external: ad.external,
        role: policy.role,
        pay_atoms,
        receive_atoms,
        expires_at: ad.expires_at,
        needs_private_terms: true,
        availability: QuoteAvailability::Unverified,
        execution: QuoteExecution::Disabled,
        limitations: limitations(),
    });
    Ok(CheckedSwapQuote {
        display,
        agreement: None,
    })
}

pub(crate) fn verify_discovered_quote(
    acceptance: Acceptance,
    selector: &SwapQuoteSelector,
    policy: &SwapQuotePolicy,
    accounts: &ExternalSwapAccounts,
    now: u64,
) -> Result<CheckedSwapQuote> {
    let account = policy.check_selector(selector, accounts)?;
    let ad = &acceptance.proposal.ad;
    let digest = acceptance.proposal.binding.ad_digest;
    check_ad(ad, digest, selector, policy, now, false)?;
    // The canonical Acceptance verifier reauthenticates this exact embedded
    // ad, its digest, both identities and the complete private whole fill.
    fixed_quote(acceptance, digest, account, accounts.owner, policy, now)
}

fn check_ad(
    signed: &SignedAdvertisement,
    digest: Id,
    selector: &SwapQuoteSelector,
    policy: &SwapQuotePolicy,
    now: u64,
    own_listing: bool,
) -> Result<(String, String)> {
    let ad = &signed.advertisement;
    let issuer_matches = if own_listing {
        ad.issuer_role == policy.role
            && policy
                .fixed
                .as_ref()
                .is_some_and(|fixed| fixed.expected.identity() == ad.issuer)
    } else {
        ad.issuer_role != policy.role
    };
    if digest != policy.ad_digest
        || ad.context != policy.native
        || ad.native_asset != policy.native_asset
        || ad.external != policy.external
        || !issuer_matches
    {
        return Err(SwapQuoteError::Policy);
    }
    if now == 0 || now >= ad.expires_at {
        return Err(SwapQuoteError::Expired);
    }
    let amounts = amounts(policy.role, ad.native_atoms, ad.external_atoms);
    if amounts.0 != selector.pay_atoms {
        return Err(SwapQuoteError::Amount);
    }
    Ok(amounts)
}

fn fixed_quote(
    acceptance: Acceptance,
    ad_digest: Id,
    account: &ExternalAccountIdentity,
    owner: Id,
    policy: &SwapQuotePolicy,
    now: u64,
) -> Result<CheckedSwapQuote> {
    let fixed = policy.fixed.as_ref().ok_or(SwapQuoteError::Policy)?;
    let terms = &acceptance.agreement.offer.terms;
    policy.check_time(now)?;
    let terms_digest = acceptance
        .verify_expected(&fixed.expected, now)
        .map_err(|_| SwapQuoteError::Offer)?;
    check_swap_beneficiaries(policy.role, owner, terms, account)
        .map_err(|_| SwapQuoteError::Policy)?;
    let reveal_before = terms
        .timing
        .reveal_before(&terms.external)
        .map_err(|_| SwapQuoteError::Offer)?;
    if now >= reveal_before {
        return Err(SwapQuoteError::Expired);
    }
    let ad = &acceptance.proposal.ad.advertisement;
    let (pay_atoms, receive_atoms) = amounts(policy.role, terms.native_atoms, terms.external_atoms);
    let display = SwapQuote::Fixed(Box::new(FixedSwapQuote {
        offer_id: ad.offer_id,
        advertisement_digest: ad_digest,
        source: QuoteOrigin::DirectImport,
        terms_digest,
        peer_identity: ad.issuer,
        native: terms.context.clone(),
        native_asset: terms.native_asset,
        external: terms.external.clone(),
        role: policy.role,
        pay_atoms,
        receive_atoms,
        fees: fees(terms),
        service_charge: FeeCost::Unknown,
        unsigned_local_gas_reserve_wei: fixed.local_gas_reserve_wei.clone(),
        native_refund: terms.timing.native_refund,
        external_refund: terms.timing.external_refund,
        quote_expiry: terms.timing.quote_expiry,
        last_new_exposure: terms.timing.last_new_exposure,
        reveal_before,
        advertisement_expiry: ad.expires_at,
        execution_policy: terms.execution_policy,
        finality_policy: terms.finality_policy,
        asset_behavior_policy: terms.asset_behavior_policy,
        availability: QuoteAvailability::Unverified,
        execution: QuoteExecution::Disabled,
        limitations: limitations(),
    }));
    Ok(CheckedSwapQuote {
        display,
        agreement: Some(Box::new(CheckedSwapAgreement {
            signed: acceptance.agreement,
            expected: fixed.expected.clone(),
        })),
    })
}

fn public_external(external: &External) -> PublicExternal {
    match external {
        External::Bitcoin { genesis, .. } => PublicExternal::Bitcoin {
            genesis: *genesis,
            protocol: BitcoinFamily::P2wshSha256TimestampCltvV1,
        },
        External::Evm {
            chain_id,
            genesis,
            asset,
            escrow,
            escrow_code_hash,
            template,
        } => PublicExternal::Evm {
            chain_id: *chain_id,
            genesis: *genesis,
            asset: asset.clone(),
            escrow: *escrow,
            escrow_code_hash: *escrow_code_hash,
            template: *template,
        },
    }
}

fn check_external_policy(policy: &PreFundSwapPolicy, terms: &Terms) -> Result<()> {
    match policy {
        PreFundSwapPolicy::Bitcoin(policy) => policy.check(terms),
        PreFundSwapPolicy::Evm { policy, .. } => policy.check_native_eth_quote(terms),
    }
    .map_err(|_| SwapQuoteError::Policy)
}

fn terms_valid_until(terms: &Terms) -> Result<u64> {
    let reveal = terms
        .timing
        .reveal_before(&terms.external)
        .map_err(|_| SwapQuoteError::Policy)?;
    Ok(reveal
        .min(terms.timing.quote_expiry)
        .min(terms.timing.last_new_exposure))
}

fn decode<T: for<'de> Deserialize<'de> + Serialize>(bytes: &[u8], limit: usize) -> Result<T> {
    if bytes.len() > limit {
        return Err(SwapQuoteError::Offer);
    }
    let value = serde_json::from_slice(bytes).map_err(|_| SwapQuoteError::Offer)?;
    if serde_json::to_vec(&value).map_err(|_| SwapQuoteError::Offer)? != bytes {
        return Err(SwapQuoteError::Offer);
    }
    Ok(value)
}

fn amounts(role: Role, native: u64, external: u128) -> (String, String) {
    match role {
        Role::NativeContributor => (native.to_string(), external.to_string()),
        Role::ExternalContributor => (external.to_string(), native.to_string()),
    }
}

fn fees(terms: &Terms) -> [FeeCeiling; 7] {
    use FeePurpose::{Claim, Funding, Refund, Withdrawal};
    let f = &terms.fees;
    let btc = matches!(terms.external, External::Bitcoin { .. });
    let external_denomination = if btc {
        FeeDenomination::BtcSatoshis
    } else {
        FeeDenomination::EthWei
    };
    let native = |fee: &cec_swap_core::nam_terms::NativeFee, purpose| {
        fee_row(
            fee.ceiling.into(),
            fee.payer,
            FeeDenomination::CecAtoms,
            purpose,
            true,
        )
    };
    let external = |fee: &cec_swap_core::nam_terms::ExternalFee, purpose| {
        fee_row(
            fee.ceiling,
            fee.payer,
            external_denomination,
            purpose,
            !(btc && purpose == Withdrawal),
        )
    };
    let mut external_refund = external(&f.external_refund, Refund);
    external_refund.includes_refund_credit_withdrawal = !btc;
    [
        native(&f.native_funding, Funding),
        native(&f.native_claim, Claim),
        native(&f.native_refund, Refund),
        external(&f.external_funding, Funding),
        external(&f.external_claim, Claim),
        external_refund,
        external(&f.external_withdrawal, Withdrawal),
    ]
}

fn fee_row(
    ceiling: u128,
    payer: Role,
    denomination: FeeDenomination,
    purpose: FeePurpose,
    applicable: bool,
) -> FeeCeiling {
    let observed = if applicable {
        FeeCost::Unknown
    } else {
        FeeCost::NotApplicable
    };
    FeeCeiling {
        payer,
        denomination,
        purpose,
        signed_ceiling_atoms: ceiling.to_string(),
        actual: observed,
        estimate: observed,
        separate_fee_funding: applicable,
        includes_refund_credit_withdrawal: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_atomic_strings_and_direction_have_no_numeric_roundtrip() {
        for invalid in ["", "0", "012", "+1", "-1", " 1", "1.0", "1e0", "١"] {
            assert!(!canonical_pay_amount(Role::NativeContributor, invalid));
            assert!(!canonical_pay_amount(Role::ExternalContributor, invalid));
        }
        let cec = u64::MAX.to_string();
        let external = u128::MAX.to_string();
        assert!(canonical_pay_amount(Role::NativeContributor, &cec));
        assert!(!canonical_pay_amount(Role::NativeContributor, &external));
        assert!(canonical_pay_amount(Role::ExternalContributor, &external));
        assert!(!canonical_pay_amount(
            Role::ExternalContributor,
            &format!("{external}0")
        ));
        assert_eq!(
            amounts(Role::NativeContributor, u64::MAX, u128::MAX),
            (cec.clone(), external.clone()),
        );
        assert_eq!(
            amounts(Role::ExternalContributor, u64::MAX, u128::MAX),
            (external, cec),
        );
    }
}
