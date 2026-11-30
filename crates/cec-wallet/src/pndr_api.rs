//! Owner-private contact payment DTOs. These values carry data, never signing,
//! finality, recipient identity, or spending authority. Only the durable actor
//! authenticates the evidence from which a response is projected.
use crate::{fee_estimator::AssetAmount, native_amounts::Amount};
use serde::{Deserialize, Serialize};

pub const MAX_ACTIVITY: u16 = 32;
pub const MAX_MEMO_BYTES: usize = 512;
pub const MAX_CONTACT_HISTORY: usize = 4;

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    /// Authenticate a complete offer without accepting its recipient.
    PreviewContact {
        root_hex: String,
        label: String,
        history_b64: Vec<String>,
    },
    /// Exact explicit acceptance, independently checked again by the owner.
    AcceptContact {
        acceptance_id_hex: String,
        review: ContactReview,
        label: String,
        history_b64: Vec<String>,
    },
    /// Passive lookup of one exact protected acceptance.
    LookupContactAcceptance {
        acceptance_id_hex: String,
        request_digest_hex: String,
    },
    /// Routine signed maintenance of an already exactly accepted destination.
    VerifyContact {
        root_hex: String,
        label: String,
        history_b64: Vec<String>,
    },
    Contact {
        root_hex: String,
    },
    /// Read selected receiving bytes and asset eligibility at the owner cut.
    RepeatRecipient {
        leg: PaymentLeg,
    },
    /// Explicit read-only provisional single-Send plan.
    PlanSend {
        request: crate::send_planning::SendPlanRequest,
    },
    /// Read-only ordered whole-draft fit and guided partition assessment.
    PlanBatchSend {
        request: crate::send_planning::BatchSendPlanRequest,
    },
    /// Advisory work/fee context for an ordinary Send with these payment legs.
    Estimate {
        legs: Vec<PaymentLeg>,
        max_age_seconds: u64,
    },
    /// Kind-specific supply advice; the echoed request retains its exact offer.
    EstimateSupply {
        request: SupplyRequest,
        max_age_seconds: u64,
    },
    /// Complete target-plus-contribution work; advice covers only an added fee.
    EstimateContribution {
        request: ContributionRequest,
        max_age_seconds: u64,
    },
    PreviewContribution {
        request: ContributionRequest,
    },
    PreviewBudgetedContribution {
        command_id: String,
        request: ContributionRequest,
    },
    ContributionLimits,
    SetContributionLimits {
        expected_generation: u64,
        limits: ContributionLimits,
    },
    Quote {
        legs: Vec<PaymentLeg>,
        memo: String,
        request_id: Option<String>,
        #[serde(with = "atomic_fee")]
        fee: u64,
    },
    Confirm {
        command_id: String,
        quote: Quote,
    },
    Supply {
        command_id: String,
        request: SupplyRequest,
    },
    Reserve {
        command_id: String,
        quote: Quote,
    },
    /// A manual exact offer using only public target/evidence and this owner's CEC.
    Contribute {
        command_id: String,
        request: ContributionRequest,
    },
    /// Explicitly continue an already authenticated, accepted payment.
    Continue {
        command_id: String,
    },
    Query {
        command_id: String,
    },
    /// Read one immutable approved original without reconciliation.
    ObserveOriginal {
        command_id: String,
        original_request_sha256_hex: String,
    },
    /// Native-selected PNDR protection work, separate from the financial original.
    Protection {
        request: crate::native_protection::ProtectionRequest,
    },
    FeeEvidence {
        command_id: String,
    },
    FeeFacts {
        command_id: String,
    },
    Activity {
        after: Option<String>,
        limit: u16,
    },
    /// Bounded census of authenticated originals and imported payment IDs.
    PassiveActivity {
        after: Option<String>,
        limit: u16,
    },
    /// Exact recipient-local read of ordinary imported outputs.
    IncomingActivity {
        tx_id_hex: String,
    },
    CreateRequest {
        command_id: String,
        root_hex: String,
        asset_hex: String,
        #[serde(with = "atomic_note")]
        amount: u64,
        memo: String,
        valid_until: u64,
    },
    CreateFixedRequest {
        command_id: String,
        payer_rule: FixedPayerRule,
        asset_hex: String,
        #[serde(with = "atomic_note")]
        amount: u64,
        memo: String,
        valid_until: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        receiving_bundle_id_hex: Option<String>,
    },
    /// Retain an authenticated incoming proposal, or query its same original.
    /// Reimport never approves, reserves or signs. Exact old imports survive expiry.
    ImportFixedRequest {
        signed_request_b64: String,
    },
    /// Query the immutable payer financial original; expiry does not erase it.
    RequestOriginal {
        request_id: String,
    },
    /// Read the scope-qualified fixed terms and any immutable payer original.
    IssuerRequestOriginal {
        request_id: String,
        issuer_root_hex: String,
    },
    InspectFixedRequest {
        request_id: String,
    },
    ExportFixedRequest {
        command_id: String,
    },
    FixedRequestHistory {
        after: Option<String>,
        limit: u16,
    },
    InspectRequest {
        request_id: String,
    },
    DismissRequest {
        request_id: String,
    },
    Discover {
        limit: u16,
    },
}

pub(crate) fn hex_id(value: &str, digits: usize) -> bool {
    value.len() == digits
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum ActivityCursor {
    Outgoing([u8; 16]),
    Incoming([u8; 32]),
}
pub(crate) fn activity_cursor(value: &str) -> Option<ActivityCursor> {
    if let Some(raw) = value.strip_prefix("incoming:") {
        if !hex_id(raw, 64) {
            return None;
        }
        return Some(ActivityCursor::Incoming(
            hex::decode(raw).ok()?.try_into().ok()?,
        ));
    }
    let raw = value.strip_prefix("outgoing:").unwrap_or(value);
    if !hex_id(raw, 32) {
        return None;
    }
    Some(ActivityCursor::Outgoing(
        hex::decode(raw).ok()?.try_into().ok()?,
    ))
}
pub(crate) fn memo_valid(value: &str) -> bool {
    value.len() <= MAX_MEMO_BYTES && !value.chars().any(char::is_control)
}
fn request_id_valid(value: &Option<String>) -> bool {
    value.as_ref().is_none_or(|v| hex_id(v, 64))
}
impl Command {
    pub(crate) fn contact_acceptance_digest(&self) -> crate::Result<crate::Id> {
        use sha2::{Digest, Sha256};
        if !matches!(self, Self::AcceptContact { .. }) || !self.valid() {
            return Err(crate::WalletError::Request);
        }
        let mut digest = Sha256::new();
        digest.update(b"CEC-EXACT-RECIPIENT-ACCEPTANCE-REQUEST\x01");
        digest.update(serde_json::to_vec(self).map_err(|_| crate::WalletError::Artifact)?);
        Ok(digest.finalize().into())
    }

    pub fn command_id(&self) -> Option<&str> {
        match self {
            Self::Confirm { command_id, .. }
            | Self::Supply { command_id, .. }
            | Self::Contribute { command_id, .. }
            | Self::PreviewBudgetedContribution { command_id, .. }
            | Self::Reserve { command_id, .. }
            | Self::FeeFacts { command_id }
            | Self::FeeEvidence { command_id }
            | Self::Continue { command_id }
            | Self::ObserveOriginal { command_id, .. }
            | Self::CreateRequest { command_id, .. }
            | Self::CreateFixedRequest { command_id, .. }
            | Self::ExportFixedRequest { command_id }
            | Self::Query { command_id } => Some(command_id),
            _ => None,
        }
    }
    pub fn valid(&self) -> bool {
        match self {
            Self::PlanSend { request } => request.valid(),
            Self::PlanBatchSend { request } => request.valid(),
            Self::AcceptContact {
                acceptance_id_hex,
                review,
                label,
                history_b64,
            } => {
                hex_id(acceptance_id_hex, 64)
                    && review.valid()
                    && Self::PreviewContact {
                        root_hex: review.root_hex.clone(),
                        label: label.clone(),
                        history_b64: history_b64.clone(),
                    }
                    .valid()
            }
            Self::LookupContactAcceptance {
                acceptance_id_hex,
                request_digest_hex,
            } => hex_id(acceptance_id_hex, 64) && hex_id(request_digest_hex, 64),
            Self::PreviewContact {
                root_hex,
                label,
                history_b64,
            }
            | Self::VerifyContact {
                root_hex,
                label,
                history_b64,
            } => {
                let bytes = cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64;
                hex_id(root_hex, 64)
                    && !label.is_empty()
                    && label.len() <= 128
                    && !label.chars().any(char::is_control)
                    && !history_b64.is_empty()
                    && history_b64.len() <= MAX_CONTACT_HISTORY
                    && history_b64.iter().all(|b| {
                        b.len() == bytes.div_ceil(3) * 4
                            && cec_api::decode(b, bytes)
                                .is_ok_and(|raw| raw.len() == bytes && cec_api::encode(&raw) == *b)
                    })
            }
            Self::Contact { root_hex } => hex_id(root_hex, 64),
            Self::RepeatRecipient { leg } => leg.valid(),
            Self::Quote {
                legs,
                memo,
                request_id,
                fee,
            } => {
                legs_valid(legs)
                    && debit_totals(legs, *fee).is_some()
                    && memo_valid(memo)
                    && request_id_valid(request_id)
                    && (request_id.is_none() || legs.len() == 1)
            }
            Self::Estimate {
                legs,
                max_age_seconds,
            } => {
                legs_valid(legs)
                    && debit_totals(legs, 0).is_some()
                    && (1..=crate::fee_estimator::MAX_AGE_SECONDS).contains(max_age_seconds)
            }
            Self::EstimateSupply {
                request,
                max_age_seconds,
            } => {
                request.valid()
                    && (1..=crate::fee_estimator::MAX_AGE_SECONDS).contains(max_age_seconds)
            }
            Self::EstimateContribution {
                request,
                max_age_seconds,
            } => {
                request.valid()
                    && (1..=crate::fee_estimator::MAX_AGE_SECONDS).contains(max_age_seconds)
            }
            Self::ContributionLimits => true,
            Self::SetContributionLimits { limits, .. } => limits.valid(),
            Self::PreviewContribution { request } => request.valid(),
            Self::PreviewBudgetedContribution {
                command_id,
                request,
            } => hex_id(command_id, 32) && request.review.is_none() && request.valid(),
            Self::Confirm { command_id, quote } | Self::Reserve { command_id, quote } => {
                hex_id(command_id, 32) && quote.valid()
            }
            Self::Supply {
                command_id,
                request,
            } => hex_id(command_id, 32) && request.valid(),
            Self::Contribute {
                command_id,
                request,
            } => hex_id(command_id, 32) && request.valid(),
            Self::ObserveOriginal {
                command_id,
                original_request_sha256_hex,
            } => hex_id(command_id, 32) && hex_id(original_request_sha256_hex, 64),
            Self::Protection { request } => request.valid(),
            Self::Query { command_id }
            | Self::Continue { command_id }
            | Self::FeeFacts { command_id }
            | Self::FeeEvidence { command_id } => hex_id(command_id, 32),
            Self::Activity { after, limit } | Self::PassiveActivity { after, limit } => {
                *limit > 0
                    && *limit <= MAX_ACTIVITY
                    && after
                        .as_ref()
                        .is_none_or(|id| activity_cursor(id).is_some())
            }
            Self::IncomingActivity { tx_id_hex } => hex_id(tx_id_hex, 64),
            Self::CreateRequest {
                command_id,
                root_hex,
                asset_hex,
                amount,
                memo,
                valid_until,
            } => {
                hex_id(command_id, 32)
                    && hex_id(root_hex, 64)
                    && hex_id(asset_hex, 64)
                    && *amount > 0
                    && memo_valid(memo)
                    && memo.len() <= 256
                    && *valid_until > 0
            }
            Self::ImportFixedRequest { signed_request_b64 } => cec_api::decode(
                signed_request_b64,
                cec_crypto::pndr_contacts::FIXED_REQUEST_LEN,
            )
            .ok()
            .filter(|raw| cec_api::encode(raw) == *signed_request_b64)
            .and_then(|raw| cec_crypto::pndr_contacts::SignedFixedRequest::parse(&raw).ok())
            .is_some(),
            Self::RequestOriginal { request_id } => hex_id(request_id, 64),
            Self::IssuerRequestOriginal { request_id, issuer_root_hex } => {
                hex_id(request_id, 64) && hex_id(issuer_root_hex, 64)
            }
            Self::CreateFixedRequest {
                command_id,
                payer_rule,
                asset_hex,
                amount,
                memo,
                valid_until,
                receiving_bundle_id_hex,
            } => {
                hex_id(command_id, 32)
                    && payer_rule.valid()
                    && hex_id(asset_hex, 64)
                    && *amount > 0
                    && memo_valid(memo)
                    && memo.len() <= 256
                    && *valid_until > 0
                    && receiving_bundle_id_hex
                        .as_ref()
                        .is_none_or(|bundle_id| hex_id(bundle_id, 64))
            }
            Self::ExportFixedRequest { command_id } => hex_id(command_id, 32),
            Self::FixedRequestHistory { after, limit } => {
                after.as_ref().is_none_or(|id| hex_id(id, 32))
                    && (1..=FIXED_REQUEST_PAGE_LIMIT).contains(limit)
            }
            Self::InspectFixedRequest { request_id }
            | Self::InspectRequest { request_id }
            | Self::DismissRequest { request_id } => hex_id(request_id, 64),
            Self::Discover { limit } => *limit > 0 && *limit <= MAX_ACTIVITY,
        }
    }
}

/// Public operation terms only. Signing keys remain purpose-bound private owner data.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "policy", rename_all = "snake_case", deny_unknown_fields)]
pub enum SupplyPolicy {
    LifetimeCap {
        #[serde(with = "atomic_supply")]
        cap: u128,
    },
    IssuerManaged,
}
impl SupplyPolicy {
    pub fn to_native(&self) -> cec_nam::supply::SupplyPolicy {
        match self {
            Self::LifetimeCap { cap } => cec_nam::supply::SupplyPolicy::LifetimeCap(*cap),
            Self::IssuerManaged => cec_nam::supply::SupplyPolicy::IssuerManaged,
        }
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SupplyRequest {
    Register {
        #[serde(deserialize_with = "required_admission_policy")]
        admission: crate::WalletAdmissionPolicy,
        asset_hex: String,
        precision: u8,
        policy: SupplyPolicy,
        issuer_hex: String,
        #[serde(with = "atomic_fee")]
        fee: u64,
    },
    Mint {
        #[serde(deserialize_with = "required_admission_policy")]
        admission: crate::WalletAdmissionPolicy,
        asset_hex: String,
        legs: Vec<PaymentLeg>,
        #[serde(with = "atomic_fee")]
        fee: u64,
    },
    Burn {
        #[serde(deserialize_with = "required_admission_policy")]
        admission: crate::WalletAdmissionPolicy,
        asset_hex: String,
        #[serde(with = "atomic_supply")]
        amount: u128,
        #[serde(with = "atomic_fee")]
        fee: u64,
    },
    Rotate {
        #[serde(deserialize_with = "required_admission_policy")]
        admission: crate::WalletAdmissionPolicy,
        asset_hex: String,
        new_issuer_hex: String,
        #[serde(with = "atomic_fee")]
        fee: u64,
    },
}
fn required_admission_policy<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<crate::WalletAdmissionPolicy, D::Error> {
    let policy = crate::WalletAdmissionPolicy::deserialize(deserializer)?;
    if !policy.valid() {
        return Err(serde::de::Error::custom("invalid admission policy"));
    }
    Ok(policy)
}
impl SupplyRequest {
    pub fn admission(&self) -> crate::WalletAdmissionPolicy {
        match self {
            Self::Register { admission, .. }
            | Self::Mint { admission, .. }
            | Self::Burn { admission, .. }
            | Self::Rotate { admission, .. } => *admission,
        }
    }
    /// The profile selects the wire grammar; the explicit owner choice is never
    /// inferred from an old retained row or from a local service clock.
    pub(crate) fn selected_admission(
        &self,
        descriptor: &cec_ledger::descriptor::NetworkDescriptor,
    ) -> crate::Result<Option<crate::WalletAdmissionPolicy>> {
        if !self.valid() {
            return Err(crate::WalletError::Request);
        }
        if descriptor.admission_deadlines_enabled() {
            Ok(Some(self.admission()))
        } else if self.admission() == crate::WalletAdmissionPolicy::NoExpiration {
            Ok(None)
        } else {
            Err(crate::WalletError::Request)
        }
    }
    pub fn asset_hex(&self) -> &str {
        match self {
            Self::Register { asset_hex, .. }
            | Self::Mint { asset_hex, .. }
            | Self::Burn { asset_hex, .. }
            | Self::Rotate { asset_hex, .. } => asset_hex,
        }
    }
    pub fn payments(&self) -> Vec<PaymentLeg> {
        match self {
            Self::Mint { legs, .. } => legs.clone(),
            _ => Vec::new(),
        }
    }
    pub fn fee(&self) -> u64 {
        match self {
            Self::Register { fee, .. }
            | Self::Mint { fee, .. }
            | Self::Burn { fee, .. }
            | Self::Rotate { fee, .. } => *fee,
        }
    }
    pub fn amount(&self) -> Option<u128> {
        match self {
            Self::Mint { legs, .. } => legs
                .iter()
                .try_fold(0u128, |n, l| n.checked_add(u128::from(l.amount))),
            Self::Burn { amount, .. } => Some(*amount),
            _ => Some(0),
        }
    }
    pub(crate) fn estimate_amounts(&self) -> Option<Vec<crate::fee_estimator::AssetAmount>> {
        if !self.valid() {
            return None;
        }
        match self {
            Self::Burn {
                asset_hex, amount, ..
            } => Some(vec![crate::fee_estimator::AssetAmount {
                asset_hex: asset_hex.clone(),
                amount: amount.to_string(),
            }]),
            _ => debit_totals(&self.payments(), 0).map(|rows| {
                rows.into_iter()
                    .map(|(asset_hex, amount)| crate::fee_estimator::AssetAmount {
                        asset_hex,
                        amount: amount.to_string(),
                    })
                    .collect()
            }),
        }
    }
    pub fn valid(&self) -> bool {
        if !self.admission().valid()
            || !hex_id(self.asset_hex(), 64)
            || self.asset_hex() == "00".repeat(32)
        {
            return false;
        }
        let key_valid = |v: &String| {
            hex_id(v, 64)
                && hex::decode(v)
                    .ok()
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .is_some_and(|b| cec_nam::supply::key(b).is_ok())
        };
        match self {
            Self::Register {
                precision,
                policy,
                issuer_hex,
                ..
            } => {
                *precision <= cec_nam::supply::MAX_PRECISION
                    && policy.to_native().validate().is_ok()
                    && key_valid(issuer_hex)
            }
            Self::Mint {
                asset_hex, legs, ..
            } => {
                legs_valid(legs)
                    && legs.iter().all(|l| l.asset_hex == *asset_hex)
                    && self.amount().is_some_and(|n| n > 0)
            }
            Self::Burn { amount, .. } => *amount > 0,
            Self::Rotate { new_issuer_hex, .. } => key_valid(new_issuer_hex),
        }
    }
    pub(crate) fn kind(&self, nonce: u64) -> crate::Result<cec_nam::operation::Kind> {
        if !self.valid() {
            return Err(crate::WalletError::Request);
        }
        let id = |v: &str| {
            hex::decode(v)
                .map_err(|_| crate::WalletError::Request)?
                .try_into()
                .map_err(|_| crate::WalletError::Request)
        };
        let asset = id(self.asset_hex())?;
        Ok(match self {
            Self::Register {
                precision,
                policy,
                issuer_hex,
                ..
            } => cec_nam::operation::Kind::Register {
                asset,
                precision: *precision,
                policy: policy.to_native(),
                issuer: id(issuer_hex)?,
                nonce,
            },
            Self::Mint { .. } => cec_nam::operation::Kind::Mint {
                asset,
                amount: self.amount().ok_or(crate::WalletError::Arithmetic)?,
                nonce,
            },
            Self::Burn { amount, .. } => cec_nam::operation::Kind::Burn {
                asset,
                amount: *amount,
                nonce,
            },
            Self::Rotate { new_issuer_hex, .. } => cec_nam::operation::Kind::Rotate {
                asset,
                new_issuer: id(new_issuer_hex)?,
                nonce,
            },
        })
    }
}
/// User-selected limits for a rolling window of authenticated finalized blocks.
/// A zero ceiling pauses new approvals. Existing approvals retain their duties.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContributionLimits {
    pub window_blocks: u64,
    #[serde(with = "atomic_fee")]
    pub max_fee_atoms: u64,
    pub max_offers: u32,
    pub max_pending: u32,
}
impl ContributionLimits {
    pub fn valid(&self) -> bool {
        self.window_blocks > 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContributionLimitsSelection {
    pub generation: u64,
    pub limits: ContributionLimits,
}

/// Public independently funded addition. Neither these bytes nor a valid shape
/// establish live Reserve eligibility; the native evaluator must authenticate it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContributionRequest {
    #[serde(deserialize_with = "required_admission_policy")]
    pub admission: crate::WalletAdmissionPolicy,
    pub target_b64: String,
    pub reserve_b64: String,
    pub slot: u8,
    pub certify_only: bool,
    pub funding: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<ContributionReviewBinding>,
    #[serde(with = "atomic_fee")]
    pub fee: u64,
}
impl ContributionRequest {
    /// Exact transaction identifier to display with the separately approved fee.
    pub fn target_id_hex(&self) -> crate::Result<String> {
        self.target()?
            .identity()
            .map(hex::encode)
            .map_err(|_| crate::WalletError::Request)
    }

    /// Explicit current policy uses NAM3 only on its selected capability.
    /// Supported historical profiles retain NAM2 only for explicit NoExpiration.
    pub(crate) fn selected_admission(
        &self,
        descriptor: &cec_ledger::descriptor::NetworkDescriptor,
    ) -> crate::Result<Option<crate::WalletAdmissionPolicy>> {
        if !descriptor.fee_acceleration_allowed() {
            return Err(crate::WalletError::FeeAccelerationUnavailable);
        }
        let kind = self.kind()?;
        let policy = if descriptor.admission_deadlines_enabled() {
            Some(self.admission)
        } else if self.admission == crate::WalletAdmissionPolicy::NoExpiration {
            None
        } else {
            return Err(crate::WalletError::Request);
        };
        crate::check_wallet_admission(policy, descriptor, &kind)?;
        Ok(policy)
    }
    pub(crate) fn target(&self) -> crate::Result<cec_nam::operation::Candidate> {
        let raw = cec_api::decode(&self.target_b64, cec_nam::operation::MAX_CANDIDATE)
            .map_err(|_| crate::WalletError::Request)?;
        if cec_api::encode(&raw) != self.target_b64 {
            return Err(crate::WalletError::Request);
        }
        cec_nam::operation::Candidate::decode(&raw).map_err(|_| crate::WalletError::Request)
    }
    pub(crate) fn reserve(&self) -> crate::Result<Vec<u8>> {
        let raw = cec_api::decode(
            &self.reserve_b64,
            cec_nam::fees::MAX_EXCLUSION_CERTIFICATE_BYTES,
        )
        .map_err(|_| crate::WalletError::Request)?;
        if raw.is_empty() || cec_api::encode(&raw) != self.reserve_b64 {
            return Err(crate::WalletError::Request);
        }
        Ok(raw)
    }
    pub fn valid(&self) -> bool {
        self.admission.valid()
            && self.fee > 0
            && self
                .review
                .as_ref()
                .is_none_or(ContributionReviewBinding::valid)
            && !self.funding.is_empty()
            && self.funding.len() <= cec_nam::note::INPUTS
            && self.funding.iter().all(|nf| hex_id(nf, 64))
            && self.funding.windows(2).all(|w| w[0] < w[1])
            && usize::from(self.slot) < cec_nam::fees::MAX_CONTRIBUTIONS
            && self.reserve().is_ok()
            && self.target().is_ok_and(|c| {
                matches!(c.body.kind, cec_nam::operation::Kind::Transfer)
                    && !c.body.nullifiers.is_empty()
            })
    }
    pub(crate) fn kind(&self) -> crate::Result<cec_nam::operation::Kind> {
        if !self.valid() {
            return Err(crate::WalletError::Request);
        }
        let target = self.target()?;
        let target_id = target.identity().map_err(|_| crate::WalletError::Request)?;
        Ok(cec_nam::operation::Kind::FeeContribution {
            target: target_id,
            exclusion: cec_nam::fees::exclusion_evidence_id(
                target.body.context.identity(),
                target_id,
                &self.reserve()?,
            )
            .map_err(|_| crate::WalletError::Request)?,
        })
    }
}

/// Terms displayed before approving one exact contribution. The fee is the
/// additional CEC amount in atoms and the profile belongs to the verified target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContributionTerms {
    pub target_id_hex: String,
    #[serde(with = "atomic_fee")]
    pub added_fee_atoms: u64,
    pub profile_hex: String,
}
impl ContributionTerms {
    fn valid(&self) -> bool {
        hex_id(&self.target_id_hex, 64)
            && self.added_fee_atoms > 0
            && hex_id(&self.profile_hex, 64)
    }

    pub(crate) fn matches_request(&self, request: &ContributionRequest) -> bool {
        request.review.is_none()
            && self.added_fee_atoms == request.fee
            && request.target().is_ok_and(|target| {
                matches!(target.body.kind, cec_nam::operation::Kind::Transfer)
                    && self.profile_hex == hex::encode(target.body.context.proof)
                    && target.identity().is_ok_and(|id| self.target_id_hex == hex::encode(id))
            })
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContributionApproval {
    pub request: ContributionRequest,
    pub delivery: Quote,
}
impl ContributionApproval {
    pub(crate) fn valid(&self) -> bool {
        self.request.valid()
            && (self.delivery.admission == Some(self.request.admission)
                || (self.delivery.admission.is_none()
                    && self.request.admission == crate::WalletAdmissionPolicy::NoExpiration))
            && self.request.review.as_ref().is_none_or(|review| {
                review.valid_until == self.delivery.valid_until
            })
            && self.delivery.valid_context()
            && self.delivery.legs.is_empty()
            && self.delivery.fee == self.request.fee
            && self.delivery.memo.is_empty()
            && self.delivery.request_id.is_none()
    }
}

/// The selected protected account and authenticated public/private observation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeContext {
    pub wallet_id: [u8; 32],
    pub cut: crate::ordinary_balances::OrdinaryBalanceCut,
    pub nam_context_hex: String,
    pub proof_hex: String,
    pub policy_hex: String,
}
impl FeeContext {
    fn valid(&self, observation: &FeeCut) -> bool {
        self.wallet_id != [0; 32]
            && self.cut.cut_id != [0; 32]
            && self.cut.private_generation > 0
            && self.cut.verified_height == observation.height
            && self.cut.private_scan_height == observation.height
            && [&self.nam_context_hex, &self.proof_hex, &self.policy_hex]
                .iter()
                .all(|id| hex_id(id, 64))
            && observation.valid()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeCut {
    pub height: u64,
    pub state_hash_hex: String,
    pub block_hash_hex: Option<String>,
}
impl FeeCut {
    pub(crate) fn valid(&self) -> bool {
        hex_id(&self.state_hash_hex, 64)
            && match &self.block_hash_hex {
                Some(hash) => self.height > 0 && hex_id(hash, 64),
                None => self.height == 0,
            }
    }
}

/// Owner-private DATA from the joined note and authenticated append indexes.
/// The optional eligibility cut qualifies only the separate eligible flags.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncomingActivityFacts {
    pub transaction_id_hex: String,
    pub context: OwnerPaymentObservationContext,
    pub observation: FeeCut,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_selection: Option<crate::Id>,
    pub availability: Option<IncomingAvailability>,
    pub outputs: Vec<IncomingActivityOutput>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncomingAvailability {
    pub cut: crate::ordinary_balances::OrdinaryBalanceCut,
    pub service_valid_until_unix: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncomingActivityOutput {
    pub output_index: u16,
    pub received_height: u64,
    pub asset: cec_core::Id,
    pub amount: crate::native_amounts::Amount,
    pub eligible_at_cut: bool,
}

impl IncomingActivityFacts {
    fn valid(&self) -> bool {
        let selection = &self.context.selection;
        hex_id(&self.transaction_id_hex, 64)
            && [
                self.context.wallet_id, selection.network, selection.config, selection.profile,
                selection.genesis,
            ]
                .iter()
                .all(|id| *id != [0; 32])
            && hex_id(&self.context.nam_context_hex, 64)
            && self.context.proof_hex == hex::encode(selection.profile)
            && hex_id(&self.context.policy_hex, 64)
            && self.observation.valid()
            && self.outputs.len() <= cec_nam::operation::MAX_OUTPUTS
            && self.outputs.windows(2).all(|pair| pair[0].output_index < pair[1].output_index)
            && self.outputs.iter().all(|output| {
                usize::from(output.output_index) < cec_nam::operation::MAX_OUTPUTS
                    && output.received_height > 0
                    && output.received_height <= self.observation.height
                    && output.amount.atomic().0 > 0
                    && (!output.eligible_at_cut || self.availability.is_some())
            })
            && self.availability.as_ref().is_none_or(|available| {
                let cut = &available.cut;
                available.service_valid_until_unix > 0
                    && cut.cut_id != [0; 32]
                    && cut.private_generation > 0
                    && cut.verified_height == self.observation.height
                    && cut.private_scan_height == self.observation.height
                    && cut.network == selection.network
                    && cut.config == selection.config
                    && cut.profile == selection.profile
                    && cut.genesis == selection.genesis
                    && self.outputs.iter().any(|output| output.eligible_at_cut)
            })
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeFundingInput {
    pub nullifier_hex: String,
    pub asset_hex: String,
    #[serde(with = "atomic_note")]
    pub amount: u64,
}
impl FeeFundingInput {
    fn valid(&self) -> bool {
        hex_id(&self.nullifier_hex, 64) && hex_id(&self.asset_hex, 64) && self.amount > 0
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeAmount {
    pub asset_hex: String,
    pub amount: crate::native_amounts::Amount,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeFunding {
    pub inputs: Vec<FeeFundingInput>,
    pub principal: Vec<FeeAmount>,
    pub change: Vec<FeeAmount>,
}

impl FeeFunding {
    fn valid(&self, fee: u64) -> bool {
        if self.inputs.is_empty()
            || self.inputs.len() > cec_nam::note::INPUTS
            || self
                .inputs
                .windows(2)
                .any(|rows| rows[0].nullifier_hex >= rows[1].nullifier_hex)
            || self.inputs.iter().any(|row| !row.valid())
        {
            return false;
        }
        let mut total = std::collections::BTreeMap::<String, u128>::new();
        for row in &self.inputs {
            // A bounded sum of u64 note values fits in u128.
            *total.entry(row.asset_hex.clone()).or_default() += u128::from(row.amount);
        }
        if fee > 0 {
            let Some(native) = total.get_mut(&hex::encode(cec_nam::note::NATIVE)) else {
                return false;
            };
            let Some(remaining) = native.checked_sub(u128::from(fee)) else {
                return false;
            };
            *native = remaining;
        }
        for rows in [&self.principal, &self.change] {
            if rows.len() > cec_nam::note::OUTPUTS
                || rows
                    .windows(2)
                    .any(|pair| pair[0].asset_hex >= pair[1].asset_hex)
            {
                return false;
            }
            for row in rows {
                let Some(value) = total.get_mut(&row.asset_hex) else {
                    return false;
                };
                let amount = row.amount.atomic().0;
                let Some(remaining) = value.checked_sub(amount) else {
                    return false;
                };
                if amount == 0 {
                    return false;
                }
                *value = remaining;
            }
        }
        total.into_values().all(|remaining| remaining == 0)
    }
}

/// The owner authenticates the receipt against the exact provisional review.
/// Its original public cut remains bound when later current checks advance.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContributionReviewBinding {
    pub observed_height: u64,
    pub observed_state_hex: String,
    pub valid_until: u64,
    pub receipt_hex: String,
}
impl ContributionReviewBinding {
    fn valid(&self) -> bool {
        hex_id(&self.observed_state_hex, 64)
            && hex_id(&self.receipt_hex, 64)
            && self.valid_until > 0
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContributionSlotStatus {
    /// The selected writer did not report a published occupant at this cut.
    /// Quorum, capacity and exclusive slot assignment remain with the writers.
    Provisional,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContributionReview {
    pub request: ContributionRequest,
    pub binding: ContributionReviewBinding,
    pub context: FeeContext,
    pub observation: FeeCut,
    pub target_id_hex: String,
    pub exclusion_id_hex: String,
    #[serde(with = "atomic_fee")]
    pub target_fee: u64,
    pub inputs: Vec<FeeFundingInput>,
    pub input_total: crate::native_amounts::Amount,
    #[serde(with = "atomic_fee")]
    pub change: u64,
    pub valid_until: u64,
    pub cutoff_height: Option<u64>,
    pub slot_status: ContributionSlotStatus,
    pub useful: bool,
}
impl ContributionReview {
    pub fn approved_request(&self) -> ContributionRequest {
        let mut request = self.request.clone();
        request.review = Some(self.binding.clone());
        request
    }

    pub fn valid(&self) -> bool {
        self.context.valid(&self.observation)
            && self.request.valid()
            && self.binding.valid()
            && self.binding.valid_until == self.valid_until
            && self.binding.observed_height <= self.observation.height
            && (self.binding.observed_height < self.observation.height
                || self.binding.observed_state_hex == self.observation.state_hash_hex)
            && self
                .request
                .review
                .as_ref()
                .is_none_or(|binding| binding == &self.binding)
            && self.cutoff_height
                == match self.request.admission {
                    crate::WalletAdmissionPolicy::NoExpiration => None,
                    crate::WalletAdmissionPolicy::ThroughHeight(height) => Some(height),
                }
            && self.request.kind().is_ok_and(|kind| {
                matches!(kind, cec_nam::operation::Kind::FeeContribution { target, exclusion }
                    if hex::encode(target) == self.target_id_hex
                    && hex::encode(exclusion) == self.exclusion_id_hex)
            })
            && self.request.target().is_ok_and(|target| {
                target.body.fee == self.target_fee
                    && hex::encode(target.body.context.identity()) == self.context.nam_context_hex
                    && hex::encode(target.body.context.proof) == self.context.proof_hex
                    && hex::encode(target.body.context.policy) == self.context.policy_hex
            })
            && self.inputs.len() == self.request.funding.len()
            && self
                .inputs
                .iter()
                .zip(&self.request.funding)
                .all(|(input, expected)| {
                    input.valid()
                        && &input.nullifier_hex == expected
                        && input.asset_hex == hex::encode(cec_nam::note::NATIVE)
                })
            && self
                .inputs
                .iter()
                .map(|input| u128::from(input.amount))
                .sum::<u128>()
                == self.input_total.atomic().0
            && self.input_total.atomic().0 == u128::from(self.request.fee) + u128::from(self.change)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeReserve {
    pub target_id_hex: String,
    pub exclusion_id_hex: String,
    pub reserve_b64: String,
}

impl FeeReserve {
    fn valid_for(&self, nam_context: &str, target: &str) -> bool {
        fn decode_id(id: &str) -> Option<[u8; 32]> {
            if !hex_id(id, 64) {
                return None;
            }
            hex::decode(id).ok()?.try_into().ok()
        }
        let (Some(context), Some(target_id)) = (decode_id(nam_context), decode_id(target)) else {
            return false;
        };
        self.target_id_hex == target
            && cec_api::decode(
                &self.reserve_b64,
                cec_nam::fees::MAX_EXCLUSION_CERTIFICATE_BYTES,
            )
            .is_ok_and(|raw| {
                cec_api::encode(&raw) == self.reserve_b64
                    && cec_nam::fees::exclusion_evidence_id(context, target_id, &raw)
                        .is_ok_and(|id| hex::encode(id) == self.exclusion_id_hex)
            })
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeCollection {
    pub checkpoint: FeeCut,
    #[serde(with = "atomic_fee")]
    pub fee: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeRetirement {
    pub checkpoint: FeeCut,
    pub target_id_hex: String,
    pub target_included_height: Option<u64>,
    pub invalidating_winner_hex: Option<String>,
    /// These original inputs were uncharged at the authenticated release cut.
    pub released_inputs: Vec<FeeFundingInput>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeFacts {
    pub command_id: String,
    pub native_command_id_hex: String,
    pub original_request_sha256_hex: String,
    pub transaction_id_hex: Option<String>,
    pub context: FeeContext,
    pub observation: FeeCut,
    #[serde(with = "atomic_fee")]
    pub approved_fee: u64,
    pub quote_valid_until: u64,
    pub target_id_hex: Option<String>,
    pub locked_funding: Option<FeeFunding>,
    pub reserve: Option<FeeReserve>,
    pub collected: Option<FeeCollection>,
    pub released_uncollected: Option<FeeRetirement>,
    pub outcome_uncertain: bool,
}
impl FeeFacts {
    pub fn valid(&self) -> bool {
        self.context.valid(&self.observation)
            && hex_id(&self.command_id, 32)
            && hex_id(&self.native_command_id_hex, 64)
            && hex_id(&self.original_request_sha256_hex, 64)
            && self
                .transaction_id_hex
                .as_ref()
                .is_none_or(|id| hex_id(id, 64))
            && self.target_id_hex.as_ref().is_none_or(|id| hex_id(id, 64))
            && self.quote_valid_until > 0
            && self
                .locked_funding
                .as_ref()
                .is_none_or(|funding| funding.valid(self.approved_fee))
            && self.reserve.as_ref().is_none_or(|reserve| {
                self.target_id_hex
                    .as_ref()
                    .or(self.transaction_id_hex.as_ref())
                    .is_some_and(|target| reserve.valid_for(&self.context.nam_context_hex, target))
            })
            && !(self.collected.is_some() && self.released_uncollected.is_some())
            && self.collected.as_ref().is_none_or(|collected| {
                self.transaction_id_hex.is_some()
                    && collected.checkpoint.valid()
                    && collected.checkpoint.height > 0
                    && collected.checkpoint.height <= self.observation.height
                    && collected.fee == self.approved_fee
                    && !self.outcome_uncertain
            })
            && self.released_uncollected.as_ref().is_none_or(|released| {
                self.target_id_hex.as_ref() == Some(&released.target_id_hex)
                    && released.checkpoint.valid()
                    && released.checkpoint.height > 0
                    && released.checkpoint.height <= self.observation.height
                    && self.locked_funding.is_none()
                    && released
                        .target_included_height
                        .is_none_or(|height| height > 0 && height <= released.checkpoint.height)
                    && released
                        .invalidating_winner_hex
                        .as_ref()
                        .is_none_or(|winner| hex_id(winner, 64))
                    && released.released_inputs.len() <= cec_nam::note::INPUTS
                    && released
                        .released_inputs
                        .windows(2)
                        .all(|pair| pair[0].nullifier_hex < pair[1].nullifier_hex)
                    && released.released_inputs.iter().all(FeeFundingInput::valid)
                    && released.target_included_height.is_some()
                        != released.invalidating_winner_hex.is_some()
                    && !self.outcome_uncertain
            })
    }

    pub fn valid_for_original(&self, original: &Command) -> bool {
        let matches_terms = match original {
            Command::Confirm { quote, .. } | Command::Reserve { quote, .. } => {
                self.approved_fee == quote.fee
                    && self.quote_valid_until == quote.valid_until
                    && self.target_id_hex.is_none()
                    && hex::encode(self.context.cut.network) == quote.network_hex
                    && hex::encode(self.context.cut.config) == quote.config_hex
                    && hex::encode(self.context.cut.profile) == quote.profile_hex
                    && hex::encode(self.context.cut.genesis) == quote.genesis_hex
            }
            Command::Contribute { request, .. } => {
                self.approved_fee == request.fee
                    && request
                        .review
                        .as_ref()
                        .is_none_or(|binding| self.quote_valid_until == binding.valid_until)
                    && self
                        .reserve
                        .as_ref()
                        .is_some_and(|reserve| reserve.reserve_b64 == request.reserve_b64)
                    && request.kind().is_ok_and(|kind| {
                        matches!(kind, cec_nam::operation::Kind::FeeContribution { target, .. }
                        if self.target_id_hex.as_ref() == Some(&hex::encode(target)))
                    })
            }
            _ => false,
        };
        self.valid()
            && matches_terms
            && original.command_id() == Some(&self.command_id)
            && crate::native_session_operation_review::original_request_sha256(original)
                .is_ok_and(|hash| hex::encode(hash) == self.original_request_sha256_hex)
    }
}

/// Selection and proof context of the checked sender observation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerPaymentObservationContext {
    pub wallet_id: crate::Id,
    pub selection: cec_abci::joint_head::Context,
    pub nam_context_hex: String,
    pub proof_hex: String,
    pub policy_hex: String,
}
pub type PassiveOriginalContext = OwnerPaymentObservationContext;

impl OwnerPaymentObservationContext {
    fn valid(&self) -> bool {
        [
            self.wallet_id,
            self.selection.network,
            self.selection.config,
            self.selection.profile,
            self.selection.genesis,
        ]
        .iter()
        .all(|id| *id != [0; 32])
            && hex_id(&self.nam_context_hex, 64)
            && self.proof_hex == hex::encode(self.selection.profile)
            && hex_id(&self.policy_hex, 64)
    }
}

/// Owner-private references from a bounded passive page. Exact amounts,
/// statuses and signed terms are owned by the corresponding detail reads.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "direction", rename_all = "snake_case", deny_unknown_fields)]
pub enum PassiveActivityItem {
    Outgoing {
        command_id: String,
        request_hash: Option<crate::Id>,
        kind: PassiveActivityKind,
    },
    Incoming {
        tx_id_hex: String,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassiveActivityKind {
    Payment,
    ReserveOnly,
    FeeContribution,
    CertifyOnlyContribution,
    Supply,
    Swap,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassiveActivityPage {
    pub context: PassiveOriginalContext,
    pub observation: FeeCut,
    pub private_selection: crate::Id,
    pub items: Vec<PassiveActivityItem>,
    pub next_after: Option<String>,
}

impl PassiveActivityPage {
    fn valid(&self) -> bool {
        self.context.valid()
            && self.observation.valid()
            && self.private_selection != [0; 32]
            && self.items.len() <= usize::from(MAX_ACTIVITY)
            && self.next_after.as_deref().is_none_or(|id| activity_cursor(id).is_some())
            && self.items.iter().all(|item| match item {
                PassiveActivityItem::Outgoing { command_id, request_hash, kind } => {
                    hex_id(command_id, 32)
                        && *request_hash != Some([0; 32])
                        && (request_hash.is_none()
                            == matches!(kind, PassiveActivityKind::Supply | PassiveActivityKind::Swap))
                }
                PassiveActivityItem::Incoming { tx_id_hex } => hex_id(tx_id_hex, 64),
            })
    }

    fn valid_for_page(&self, after: Option<&str>, limit: u16) -> bool {
        let mut lower = after.and_then(activity_cursor);
        let upper = self.next_after.as_deref().and_then(activity_cursor);
        if !(1..=MAX_ACTIVITY).contains(&limit)
            || self.items.len() > usize::from(limit)
            || (after.is_some() && lower.is_none())
            || upper.is_some_and(|end| Some(end) <= lower)
        {
            return false;
        }
        let mut in_received = matches!(lower, Some(ActivityCursor::Incoming(_)));
        for item in &self.items {
            match item {
                PassiveActivityItem::Outgoing { command_id, .. } => {
                    let Some(id @ ActivityCursor::Outgoing(_)) = activity_cursor(command_id) else {
                        return false;
                    };
                    if in_received || Some(id) <= lower || upper.is_some_and(|end| id > end) {
                        return false;
                    }
                    lower = Some(id);
                }
                PassiveActivityItem::Incoming { .. } => {
                    if matches!(upper, Some(ActivityCursor::Outgoing(_))) {
                        return false;
                    }
                    in_received = true;
                }
            }
        }
        !matches!(upper, Some(ActivityCursor::Outgoing(_))) || upper == lower
    }
}

/// Owner-private observation DATA. A native caller projects and redacts it
/// under a fresh publication check before handing it to presentation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassiveOriginalObservation {
    pub activity: ActivityItem,
    pub context: PassiveOriginalContext,
    pub observation: FeeCut,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_selection: Option<crate::Id>,
    pub inclusion: Option<FeeCut>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticated_settlement_time: Option<cec_core::block_context::ConsensusTime>,
    pub fees: Option<FeeFacts>,
    pub proof_dispatched: bool,
    pub submitted: bool,
    pub observed_at: u64,
}
impl PassiveOriginalObservation {
    fn valid(&self) -> bool {
        let activity = &self.activity;
        let context = &self.context;
        activity.valid()
            && activity.direction == ActivityDirection::Outgoing
            && activity.original_request_sha256_hex.is_some()
            && activity.verified_height == self.observation.height
            && self.observed_at > 0
            && context.valid()
            && self.observation.valid()
            && (activity.financial == FinancialState::VerifiedFinal) == self.inclusion.is_some()
            && self.authenticated_settlement_time.is_none_or(|time| {
                self.inclusion.is_some() && time.validate().is_ok()
            })
            && self.inclusion.as_ref().is_none_or(|inclusion| {
                inclusion.valid()
                    && inclusion.height > 0
                    && inclusion.height <= self.observation.height
                    && (inclusion.height < self.observation.height || inclusion == &self.observation)
            })
            && (!self.submitted
                || (activity.transaction_id_hex.is_some()
                    && !activity.reserve_only
                    && activity.contribution.as_ref().is_none_or(|request| !request.certify_only)))
            && self.fees.as_ref().is_none_or(|fees| {
                fees.valid()
                    && activity.command_id.as_ref() == Some(&fees.command_id)
                    && activity.original_request_sha256_hex.as_ref()
                        == Some(&fees.original_request_sha256_hex)
                    && activity.transaction_id_hex == fees.transaction_id_hex
                    && activity.fee == Some(fees.approved_fee)
                    && fees.observation == self.observation
                    && fees.collected.as_ref().map(|value| &value.checkpoint) == self.inclusion.as_ref()
                    && fees.context.wallet_id == context.wallet_id
                    && fees.context.nam_context_hex == context.nam_context_hex
                    && fees.context.proof_hex == context.proof_hex
                    && fees.context.policy_hex == context.policy_hex
                    && fees.context.cut.network == context.selection.network
                    && fees.context.cut.config == context.selection.config
                    && fees.context.cut.profile == context.selection.profile
                    && fees.context.cut.genesis == context.selection.genesis
            })
    }

    pub(crate) fn valid_for_original(&self, original: &Command) -> bool {
        self.valid()
            && Response::Operation { operation: self.activity.clone() }.valid_for(original)
            && crate::native_session_operation_review::original_request_sha256(original)
                .is_ok_and(|hash| {
                    self.activity.original_request_sha256_hex.as_deref()
                        == Some(&hex::encode(hash))
                })
            && self.fees.as_ref().is_none_or(|fees| fees.valid_for_original(original))
    }
}

/// Retained public certificate bytes, never finality or a spending capability.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeReleaseEvidence {
    pub transaction_id_hex: String,
    pub reserve_b64: Option<String>,
    pub group_b64: Option<String>,
}
impl FeeReleaseEvidence {
    pub fn valid(&self) -> bool {
        hex_id(&self.transaction_id_hex, 64)
            && self.reserve_b64.as_ref().is_none_or(|v| {
                cec_api::decode(v, cec_nam::fees::MAX_EXCLUSION_CERTIFICATE_BYTES)
                    .is_ok_and(|b| !b.is_empty() && cec_api::encode(&b) == *v)
            })
            && self.group_b64.as_ref().is_none_or(|v| {
                cec_api::decode(v, cec_core::conditional::MAX_GROUP_BYTES).is_ok_and(|b| {
                    cec_core::conditional::FeeGroup::decode(&b).is_ok() && cec_api::encode(&b) == *v
                })
            })
            && (self.reserve_b64.is_some() || self.group_b64.is_some())
    }
}

/// Exact durable approval, including authenticated authority sequence and contact policies.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SupplyApproval {
    pub format_version: u8,
    pub request: SupplyRequest,
    pub signer_hex: String,
    pub nonce: u64,
    pub delivery: Quote,
}
impl SupplyApproval {
    pub(crate) fn valid(&self) -> bool {
        self.format_version == 1
            && self.request.valid()
            && (self.delivery.admission == Some(self.request.admission())
                || (self.delivery.admission.is_none()
                    && self.request.admission() == crate::WalletAdmissionPolicy::NoExpiration))
            && hex_id(&self.signer_hex, 64)
            && self.delivery.valid_context()
            && self.delivery.reviewed_changes.is_none()
            && self.delivery.payments() == self.request.payments()
            && self.delivery.fee == self.request.fee()
            && self.delivery.memo.is_empty()
            && self.delivery.request_id.is_none()
            && (matches!(self.request, SupplyRequest::Register { .. }) == (self.nonce == 0))
    }
}

/// One owner-approved destination/asset amount. Ordering is retained exactly;
/// duplicate destination/asset pairs refuse before approval.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentLeg {
    pub root_hex: String,
    pub asset_hex: String,
    #[serde(with = "atomic_note")]
    pub amount: u64,
}
impl PaymentLeg {
    pub fn valid(&self) -> bool {
        hex_id(&self.root_hex, 64) && hex_id(&self.asset_hex, 64) && self.amount > 0
    }
}
fn legs_valid(legs: &[PaymentLeg]) -> bool {
    !legs.is_empty()
        && legs.len() <= cec_nam::note::OUTPUTS
        && legs.iter().all(PaymentLeg::valid)
        && legs
            .iter()
            .map(|l| (&l.root_hex, &l.asset_hex))
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == legs.len()
}
/// Checked per-asset funding projection, including the common CEC fee once.
/// The ordered legs remain the sole retained intent representation.
pub(crate) fn debit_totals(legs: &[PaymentLeg], fee: u64) -> Option<Vec<(String, u128)>> {
    let mut totals = std::collections::BTreeMap::<String, u128>::new();
    for leg in legs {
        let value = totals.entry(leg.asset_hex.clone()).or_default();
        *value = value.checked_add(u128::from(leg.amount))?;
    }
    if fee > 0 {
        let value = totals
            .entry(hex::encode(cec_nam::note::NATIVE))
            .or_default();
        *value = value.checked_add(u128::from(fee))?;
    }
    (totals.len() <= cec_nam::note::INPUTS).then(|| totals.into_iter().collect())
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuoteLeg {
    pub payment: PaymentLeg,
    pub bundle_id_hex: String,
    pub policy_commitment_hex: String,
    pub bundle_generation: u64,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Quote {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<crate::WalletAdmissionPolicy>,
    pub quote_id: String,
    pub legs: Vec<QuoteLeg>,
    pub sender_bundle_id_hex: String,
    pub sender_policy_commitment_hex: String,
    pub sender_bundle_generation: u64,
    pub network_hex: String,
    pub config_hex: String,
    pub profile_hex: String,
    pub genesis_hex: String,
    #[serde(with = "atomic_fee")]
    pub fee: u64,
    pub memo: String,
    pub request_id: Option<String>,
    pub valid_until: u64,
    pub service_allowance: ServiceAllowance,
    /// Exact change selected for a single-send review. An empty list records
    /// zero change. Absence preserves the identity of historical and other quotes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed_changes: Option<Vec<AssetAmount>>,
}
impl Quote {
    /// Select an explicit admission policy before normal Confirm approval.
    /// Recomputing the quote ID binds the chosen height independently of its
    /// existing local service expiry. No duration or policy is selected here.
    pub fn with_admission_policy(
        mut self,
        policy: crate::WalletAdmissionPolicy,
    ) -> crate::Result<Self> {
        if !policy.valid() {
            return Err(crate::WalletError::Request);
        }
        self.admission = Some(policy);
        self.quote_id = crate::pndr_contact_runtime::digest_quote(&self)?;
        Ok(self)
    }
    pub fn payments(&self) -> Vec<PaymentLeg> {
        self.legs.iter().map(|leg| leg.payment.clone()).collect()
    }
    pub fn debits(&self) -> Option<Vec<(String, u128)>> {
        debit_totals(&self.payments(), self.fee)
    }
    pub fn valid(&self) -> bool {
        self.valid_context() && legs_valid(&self.payments()) && self.debits().is_some()
    }
    pub(crate) fn valid_context(&self) -> bool {
        [
            &self.quote_id,
            &self.sender_bundle_id_hex,
            &self.sender_policy_commitment_hex,
            &self.network_hex,
            &self.config_hex,
            &self.profile_hex,
            &self.genesis_hex,
        ]
        .iter()
        .all(|v| hex_id(v, 64))
            && self
                .admission
                .is_none_or(crate::WalletAdmissionPolicy::valid)
            && self.sender_bundle_generation > 0
            && self.legs.len() <= cec_nam::note::OUTPUTS
            && (self.legs.is_empty() || legs_valid(&self.payments()))
            && self.reviewed_changes.as_deref().is_none_or(|changes| {
                matches!(self.legs.as_slice(), [leg]
                    if single_send_changes_valid(&leg.payment.asset_hex, self.fee, changes))
            })
            && self.legs.iter().all(|l| {
                hex_id(&l.bundle_id_hex, 64)
                    && hex_id(&l.policy_commitment_hex, 64)
                    && l.bundle_generation > 0
            })
            && self.valid_until > 0
            && memo_valid(&self.memo)
            && request_id_valid(&self.request_id)
            && (self.request_id.is_none() || self.legs.len() == 1)
    }
}

pub(crate) fn single_send_changes_valid(
    payment_asset_hex: &str,
    fee: u64,
    changes: &[AssetAmount],
) -> bool {
    let cec = hex::encode(cec_nam::note::NATIVE);
    changes.len() < cec_nam::note::OUTPUTS
        && changes
            .windows(2)
            .all(|pair| pair[0].asset_hex < pair[1].asset_hex)
        && changes.iter().all(|change| {
            (change.asset_hex == payment_asset_hex || (fee > 0 && change.asset_hex == cec))
                && Amount::parse_canonical(&change.amount)
                    .and_then(Amount::note)
                    .is_ok()
        })
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAllowance {
    Covered,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactView {
    pub root_hex: String,
    pub label: String,
    pub bundle_id_hex: String,
    pub policy_commitment_hex: String,
    pub bundle_generation: u64,
    pub valid_until: u64,
}

/// Owner-private receiving DATA for starting an unapproved ordinary draft.
/// The leg binds the response to the exact request and the selection lets the
/// caller fence publication against private owner changes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepeatRecipient {
    pub leg: PaymentLeg,
    pub private_selection: crate::Id,
    pub receiving: RepeatReceiving,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum RepeatReceiving {
    Current {
        receiving_package_b64: String,
        destination: crate::Id,
        delivery_generation: u64,
        checked_at: u64,
        valid_until: u64,
    },
    NeedsCurrentRecipient,
    AssetUnavailable,
}

impl RepeatRecipient {
    fn valid(&self) -> bool {
        self.leg.valid()
            && self.private_selection != [0; 32]
            && match &self.receiving {
                RepeatReceiving::Current {
                    receiving_package_b64,
                    destination,
                    delivery_generation,
                    checked_at,
                    valid_until,
                } => {
                    const RECORD_BYTES: usize = cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64;
                    const PACKAGE_BYTES: usize = crate::receiving_package::MAX_PACKAGE_BYTES;
                    *destination != [0; 32]
                        && *delivery_generation != 0
                        && *checked_at > 0
                        && checked_at < valid_until
                        && receiving_package_b64.len() <= PACKAGE_BYTES.div_ceil(3) * 4
                        && cec_api::decode(receiving_package_b64, PACKAGE_BYTES).is_ok_and(|raw| {
                            raw.len() >= RECORD_BYTES
                                && cec_api::encode(&raw) == *receiving_package_b64
                        })
                }
                RepeatReceiving::NeedsCurrentRecipient | RepeatReceiving::AssetUnavailable => true,
            }
    }
}

/// Exact public facts from genuine signed history. This is presentation DATA;
/// only native approval plus the protected owner can establish acceptance.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactReview {
    pub accepting_owner_root_hex: String,
    pub root_hex: String,
    pub network_hex: String,
    pub config_hex: String,
    pub profile_hex: String,
    pub genesis_hex: String,
    pub destination_hex: String,
    pub bundle_id_hex: String,
    pub bundle_generation: u64,
    pub parent_hex: String,
    pub policy_commitment_hex: String,
    pub directory_hex: String,
    pub arrangement_hex: String,
    pub locator_hex: String,
    pub delivery_generation: u64,
    pub recovery_generation: u64,
    pub delivery_key_digest_hex: String,
    pub recovery_key_digest_hex: String,
    pub issued_at: u64,
    pub valid_until: u64,
    pub history_id_hex: String,
}
impl ContactReview {
    pub fn valid(&self) -> bool {
        [
            &self.accepting_owner_root_hex,
            &self.root_hex,
            &self.network_hex,
            &self.config_hex,
            &self.profile_hex,
            &self.genesis_hex,
            &self.destination_hex,
            &self.bundle_id_hex,
            &self.parent_hex,
            &self.policy_commitment_hex,
            &self.directory_hex,
            &self.arrangement_hex,
            &self.locator_hex,
            &self.delivery_key_digest_hex,
            &self.recovery_key_digest_hex,
            &self.history_id_hex,
        ]
        .into_iter()
        .all(|v| hex_id(v, 64))
            && self.bundle_generation > 0
            && self.delivery_generation > 0
            && self.recovery_generation > 0
            && self.issued_at < self.valid_until
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContactAcceptanceState {
    Unaccepted,
    CurrentAccepted,
    RequiresNewAcceptance,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinancialState {
    IntentRetained,
    Preparing,
    OutcomeUncertain,
    VerifiedFinal,
    RetiredUncollected,
    OwnedAwaitingEligibility,
    Available,
    OwnedReserved,
    ReceivedSpent,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    NotDispatched,
    Protected,
    Retrieved,
    Unknown,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionState {
    NotEstablished,
    Protected,
    NeedsAttention,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InitialProtection {
    NotEstablished,
    Established,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplayState {
    WaitingToConnect,
    Sending,
    CheckingPayment,
    Sent,
    ReceivedAvailableShortly,
    Available,
    Reserved,
    Spent,
    RetiredUncollected,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Freshness {
    Current,
    Cached,
    Guarded,
}

/// Shared projection of actor-derived dimensions. Current protection degradation
/// does not undo verified financial finality or claim the recipient opened it.
pub fn project_display(financial: FinancialState, initial: InitialProtection) -> DisplayState {
    match financial {
        FinancialState::IntentRetained => DisplayState::WaitingToConnect,
        FinancialState::Preparing => DisplayState::Sending,
        FinancialState::OutcomeUncertain => DisplayState::CheckingPayment,
        FinancialState::RetiredUncollected => DisplayState::RetiredUncollected,
        FinancialState::VerifiedFinal if initial == InitialProtection::Established => {
            DisplayState::Sent
        }
        FinancialState::VerifiedFinal => DisplayState::CheckingPayment,
        FinancialState::OwnedAwaitingEligibility => DisplayState::ReceivedAvailableShortly,
        FinancialState::Available => DisplayState::Available,
        FinancialState::OwnedReserved => DisplayState::Reserved,
        FinancialState::ReceivedSpent => DisplayState::Spent,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityDirection {
    Outgoing,
    Incoming,
}

/// Domain-tagged owner-private identity: incoming rows have no invented client
/// command. Incoming root_hex is the receiver's own root, never a sender claim.
/// Amount is the received note value; this view asserts no unknown sender fee.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityItem {
    pub activity_id: String,
    pub direction: ActivityDirection,
    pub command_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_request_sha256_hex: Option<String>,
    pub sender_identity: SenderIdentity,
    pub transaction_id_hex: Option<String>,
    pub legs: Vec<PaymentLeg>,
    pub supply: Option<SupplyRequest>,
    pub contribution: Option<ContributionRequest>,
    pub reserve_only: bool,
    #[serde(with = "optional_fee")]
    pub fee: Option<u64>,
    pub request_id: Option<String>,
    pub financial: FinancialState,
    pub delivery: DeliveryState,
    pub protection: ProtectionState,
    pub initial_protection: InitialProtection,
    pub display: DisplayState,
    pub freshness: Freshness,
    pub verified_height: u64,
}
impl ActivityItem {
    pub fn valid(&self) -> bool {
        (match self.direction {
            ActivityDirection::Outgoing => {
                self.command_id.as_ref().is_some_and(|id| {
                    hex_id(id, 32) && self.activity_id == format!("outgoing:{id}")
                }) && self.fee.is_some()
                    && !matches!(
                        self.financial,
                        FinancialState::OwnedAwaitingEligibility
                            | FinancialState::Available
                            | FinancialState::OwnedReserved
                            | FinancialState::ReceivedSpent
                    )
            }
            ActivityDirection::Incoming => {
                self.command_id.is_none()
                    && self.fee.is_none()
                    && matches!(
                        activity_cursor(&self.activity_id),
                        Some(ActivityCursor::Incoming(_))
                    )
                    && self.transaction_id_hex.is_some()
                    && matches!(
                        self.financial,
                        FinancialState::OwnedAwaitingEligibility
                            | FinancialState::Available
                            | FinancialState::OwnedReserved
                            | FinancialState::ReceivedSpent
                    )
            }
        }) && match &self.supply {
            Some(request) => {
                self.direction == ActivityDirection::Outgoing
                    && request.valid()
                    && self.legs == request.payments()
                    && self.fee == Some(request.fee())
                    && self.request_id.is_none()
            }
            None => match &self.contribution {
                Some(request) => {
                    self.direction == ActivityDirection::Outgoing
                        && request.valid()
                        && self.legs.is_empty()
                        && self.fee == Some(request.fee)
                        && self.request_id.is_none()
                }
                None => legs_valid(&self.legs),
            },
        } && !(self.supply.is_some() && self.contribution.is_some())
            && (!self.reserve_only
                || self.direction == ActivityDirection::Outgoing
                    && self.supply.is_none()
                    && self.contribution.is_none())
            && (self.direction != ActivityDirection::Incoming || self.legs.len() == 1)
            && self
                .transaction_id_hex
                .as_ref()
                .is_none_or(|id| hex_id(id, 64))
            && self
                .original_request_sha256_hex
                .as_ref()
                .is_none_or(|hash| {
                    self.direction == ActivityDirection::Outgoing && hex_id(hash, 64)
                })
            && request_id_valid(&self.request_id)
            && self.display == project_display(self.financial, self.initial_protection)
            && (self.financial != FinancialState::VerifiedFinal
                || self.transaction_id_hex.is_some())
            && (self.financial != FinancialState::Available || self.freshness == Freshness::Current)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum RequestState {
    Pending,
    Dismissed,
    Approved { command_id: String },
    Paid { command_id: String },
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SenderIdentity {
    Unverified,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestView {
    pub request_id: String,
    /// Local outgoing creation association; absent on independently discovered
    /// incoming requests. It grants no authority to approve or pay the request.
    pub creation_command_id: Option<String>,
    pub issuer_root_hex: String,
    pub payer_root_hex: String,
    pub asset_hex: String,
    #[serde(with = "atomic_note")]
    pub amount: u64,
    pub memo: String,
    pub valid_until: u64,
    pub state: RequestState,
    /// A signed request authenticates its issuer, not a future payment sender.
    pub sender_identity: SenderIdentity,
}

/// An explicit request constraint, never a nullable old payer root.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum FixedPayerRule {
    AnyPayer,
    RestrictedPayer { root_hex: String },
}
impl<'de> Deserialize<'de> for FixedPayerRule {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Serde's internally tagged unit variant can ignore extra fields. An
        // empty struct variant owns the same wire object and refuses extras.
        #[derive(Deserialize)]
        #[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
        enum Wire {
            AnyPayer {},
            RestrictedPayer { root_hex: String },
        }
        Ok(match Wire::deserialize(deserializer)? {
            Wire::AnyPayer {} => Self::AnyPayer,
            Wire::RestrictedPayer { root_hex } => Self::RestrictedPayer { root_hex },
        })
    }
}
impl FixedPayerRule {
    pub fn valid(&self) -> bool {
        self.to_native().is_some()
    }
    pub fn to_native(&self) -> Option<cec_crypto::pndr_contacts::PayerRule> {
        use cec_crypto::pndr_contacts::{ContactPublicKey, PayerRule};
        Some(match self {
            Self::AnyPayer => PayerRule::AnyPayer,
            Self::RestrictedPayer { root_hex } => {
                if !hex_id(root_hex, 64) {
                    return None;
                }
                let root = hex::decode(root_hex).ok()?.try_into().ok()?;
                PayerRule::RestrictedPayer(ContactPublicKey::parse(root).ok()?)
            }
        })
    }
    pub(crate) fn from_native(rule: &cec_crypto::pndr_contacts::PayerRule) -> Self {
        match rule {
            cec_crypto::pndr_contacts::PayerRule::AnyPayer => Self::AnyPayer,
            cec_crypto::pndr_contacts::PayerRule::RestrictedPayer(root) => Self::RestrictedPayer {
                root_hex: hex::encode(root.contact_exchange_bytes()),
            },
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixedRequestState {
    Pending,
    /// Dispatch is durable but no checked signed result is retained. Never re-sign.
    SigningUnknown,
    Retained,
}
pub const FIXED_REQUEST_PAGE_LIMIT: u16 = 16;
/// Public signed terms. This does not identify a sender or assert fulfillment.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixedRequestView {
    pub creation_command_id: String,
    pub request_id: String,
    pub network_hex: String,
    pub config_hex: String,
    pub profile_hex: String,
    pub genesis_hex: String,
    pub issuer_root_hex: String,
    pub payer_rule: FixedPayerRule,
    pub receiving_bundle_id_hex: String,
    pub receiving_bundle_generation: u64,
    pub receiving_policy_commitment_hex: String,
    pub destination_hex: String,
    pub asset_hex: String,
    #[serde(with = "atomic_note")]
    pub amount: u64,
    pub memo: String,
    pub issued_at: u64,
    pub valid_until: u64,
    pub state: FixedRequestState,
}
impl FixedRequestView {
    pub(crate) fn from_body(
        body: &cec_crypto::pndr_contacts::FixedRequestBody,
        command: String,
        state: FixedRequestState,
    ) -> Self {
        Self {
            creation_command_id: command,
            request_id: hex::encode(body.request_id),
            network_hex: hex::encode(body.context.network),
            config_hex: hex::encode(body.context.config),
            profile_hex: hex::encode(body.context.profile),
            genesis_hex: hex::encode(body.context.genesis),
            issuer_root_hex: hex::encode(body.requester.contact_exchange_bytes()),
            payer_rule: FixedPayerRule::from_native(&body.payer_rule),
            receiving_bundle_id_hex: hex::encode(body.receiving_bundle_id),
            receiving_bundle_generation: body.receiving_bundle_generation,
            receiving_policy_commitment_hex: hex::encode(body.receiving_policy_commitment),
            destination_hex: hex::encode(body.destination),
            asset_hex: hex::encode(body.asset),
            amount: body.amount,
            memo: String::from_utf8_lossy(&body.memo).into_owned(),
            issued_at: body.issued_at,
            valid_until: body.expires_at,
            state,
        }
    }
    fn body(&self) -> Option<cec_crypto::pndr_contacts::FixedRequestBody> {
        use cec_crypto::pndr_contacts::{ContactPublicKey, FixedRequestBody, RequestContext};
        let id = |s: &str| -> Option<[u8; 32]> {
            if !hex_id(s, 64) {
                return None;
            }
            hex::decode(s).ok()?.try_into().ok()
        };
        Some(FixedRequestBody {
            context: RequestContext {
                network: id(&self.network_hex)?,
                config: id(&self.config_hex)?,
                profile: id(&self.profile_hex)?,
                genesis: id(&self.genesis_hex)?,
            },
            requester: ContactPublicKey::parse(id(&self.issuer_root_hex)?).ok()?,
            payer_rule: self.payer_rule.to_native()?,
            receiving_bundle_id: id(&self.receiving_bundle_id_hex)?,
            receiving_bundle_generation: self.receiving_bundle_generation,
            receiving_policy_commitment: id(&self.receiving_policy_commitment_hex)?,
            destination: id(&self.destination_hex)?,
            asset: id(&self.asset_hex)?,
            amount: self.amount,
            memo: self.memo.as_bytes().to_vec(),
            request_id: id(&self.request_id)?,
            issued_at: self.issued_at,
            expires_at: self.valid_until,
        })
    }
    pub fn valid(&self) -> bool {
        hex_id(&self.creation_command_id, 32)
            && memo_valid(&self.memo)
            && self.body().is_some_and(|body| body.encode().is_ok())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    /// Owning authenticated lookup found no explicit trust record for this root.
    /// A failed policy read or unavailable runtime is never this result.
    ContactAbsent {
        root_hex: String,
    },
    ContactPreview {
        review: ContactReview,
        acceptance: ContactAcceptanceState,
    },
    ContactAccepted {
        acceptance_id_hex: String,
        review: ContactReview,
    },
    ContactAcceptanceLookup {
        acceptance_id_hex: String,
        request_digest_hex: String,
        review: Option<ContactReview>,
    },
    Contact {
        contact: ContactView,
    },
    RepeatRecipient {
        recipient: RepeatRecipient,
    },
    SendPlan {
        plan: crate::send_planning::SendPlanData,
    },
    BatchSendPlan {
        plan: crate::send_planning::BatchSendPlanData,
    },
    Estimate {
        estimate: crate::fee_estimator::FeeEstimate,
    },
    SupplyEstimate {
        request: SupplyRequest,
        estimate: crate::fee_estimator::FeeEstimate,
    },
    ContributionEstimate {
        request: ContributionRequest,
        estimate: crate::fee_estimator::FeeEstimate,
    },
    ContributionPreview {
        review: ContributionReview,
    },
    BudgetedContributionPreview {
        command_id: String,
        terms: ContributionTerms,
    },
    ContributionLimits {
        selection: Option<ContributionLimitsSelection>,
    },
    Quote {
        quote: Quote,
    },
    Operation {
        operation: ActivityItem,
    },
    PassiveOriginal {
        observation: Box<PassiveOriginalObservation>,
    },
    Protection {
        observation: Box<crate::native_protection::ProtectionResponse>,
    },
    FeeEvidence {
        command_id: String,
        evidence: FeeReleaseEvidence,
    },
    FeeFacts {
        facts: FeeFacts,
    },
    Activity {
        items: Vec<ActivityItem>,
        next_after: Option<String>,
    },
    PassiveActivity {
        page: PassiveActivityPage,
    },
    IncomingActivity {
        facts: IncomingActivityFacts,
    },
    Request {
        request: RequestView,
    },
    RequestOriginal {
        request_id: String,
        original_command_id: Option<String>,
    },
    IssuerRequestOriginal {
        request_id: String,
        issuer_root_hex: String,
        content_id_hex: Option<String>,
        original_command_id: Option<String>,
    },
    FixedRequest {
        request: FixedRequestView,
    },
    /// Explicitly shared public signed terms and memo; no delivery promise.
    FixedRequestExport {
        request: FixedRequestView,
        signed_request_b64: String,
    },
    FixedRequestHistory {
        requests: Vec<FixedRequestView>,
        next: Option<String>,
    },
    Discovery {
        new_requests: u16,
        new_payments: u16,
    },
    Dismissed,
}
impl Response {
    /// Match private results to the exact explicit owner command. Structural
    /// validation alone must not attach a foreign quote/request to this tap.
    pub fn valid_for(&self, command: &Command) -> bool {
        self.valid()
            && match (self, command) {
                (
                    Self::ContributionPreview { review },
                    Command::PreviewContribution { request },
                ) => review.request == *request,
                (Self::FeeFacts { facts }, Command::FeeFacts { command_id }) => {
                    &facts.command_id == command_id
                }
                (
                    Self::PassiveOriginal { observation },
                    Command::ObserveOriginal { command_id, original_request_sha256_hex },
                ) => {
                    observation.activity.command_id.as_ref() == Some(command_id)
                        && observation.activity.original_request_sha256_hex.as_ref()
                            == Some(original_request_sha256_hex)
                }
                (Self::Protection { observation }, Command::Protection { request }) => {
                    &observation.request == request
                }
                (Self::SendPlan { plan }, Command::PlanSend { request }) => plan.valid_for(request),
                (Self::BatchSendPlan { plan }, Command::PlanBatchSend { request }) => {
                    plan.valid_for(request)
                }
                (
                    Self::ContactPreview { review, .. },
                    Command::PreviewContact {
                        root_hex,
                        history_b64,
                        ..
                    },
                ) => {
                    let history = history_b64
                        .iter()
                        .map(|b| cec_api::decode(b, 4096))
                        .collect::<Result<Vec<_>, _>>();
                    &review.root_hex == root_hex
                        && history
                            .ok()
                            .and_then(|h| crate::pndr_send_contact::contact_history_id(&h).ok())
                            .is_some_and(|h| hex::encode(h) == review.history_id_hex)
                }
                (
                    Self::ContactAccepted {
                        acceptance_id_hex: observed,
                        review: accepted,
                    },
                    Command::AcceptContact {
                        acceptance_id_hex,
                        review,
                        ..
                    },
                ) => observed == acceptance_id_hex && accepted == review,
                (
                    Self::ContactAcceptanceLookup {
                        acceptance_id_hex: observed_id,
                        request_digest_hex: observed_digest,
                        ..
                    },
                    Command::LookupContactAcceptance {
                        acceptance_id_hex,
                        request_digest_hex,
                    },
                ) => observed_id == acceptance_id_hex && observed_digest == request_digest_hex,
                (Self::ContactAbsent { root_hex: observed }, Command::Contact { root_hex }) => {
                    observed == root_hex
                }
                (
                    Self::Contact { contact },
                    Command::Contact { root_hex } | Command::VerifyContact { root_hex, .. },
                ) => &contact.root_hex == root_hex,
                (Self::RepeatRecipient { recipient }, Command::RepeatRecipient { leg }) => {
                    &recipient.leg == leg
                }
                (
                    Self::Estimate { estimate },
                    Command::Estimate {
                        legs,
                        max_age_seconds,
                    },
                ) => {
                    let amounts = debit_totals(legs, 0).map(|v| {
                        v.into_iter()
                            .map(|(asset_hex, n)| crate::fee_estimator::AssetAmount {
                                asset_hex,
                                amount: n.to_string(),
                            })
                            .collect::<Vec<_>>()
                    });
                    amounts.as_ref() == Some(&estimate.amounts)
                        && estimate
                            .fresh_until
                            .checked_sub(estimate.estimated_at)
                            .is_some_and(|n| n <= *max_age_seconds)
                }
                (
                    Self::SupplyEstimate {
                        request: observed,
                        estimate,
                    },
                    Command::EstimateSupply {
                        request,
                        max_age_seconds,
                    },
                ) => {
                    observed == request
                        && request.estimate_amounts().as_ref() == Some(&estimate.amounts)
                        && estimate
                            .fresh_until
                            .checked_sub(estimate.estimated_at)
                            .is_some_and(|n| n <= *max_age_seconds)
                }
                (
                    Self::ContributionEstimate {
                        request: observed,
                        estimate,
                    },
                    Command::EstimateContribution {
                        request,
                        max_age_seconds,
                    },
                ) => {
                    observed == request
                        && estimate.amounts.is_empty()
                        && estimate
                            .fresh_until
                            .checked_sub(estimate.estimated_at)
                            .is_some_and(|n| n <= *max_age_seconds)
                }
                (
                    Self::BudgetedContributionPreview {
                        command_id: observed,
                        terms,
                    },
                    Command::PreviewBudgetedContribution {
                        command_id,
                        request,
                    },
                ) => observed == command_id && terms.matches_request(request),
                (Self::ContributionLimits { .. }, Command::ContributionLimits) => true,
                (
                    Self::ContributionLimits {
                        selection: Some(selected),
                    },
                    Command::SetContributionLimits {
                        expected_generation,
                        limits,
                    },
                ) => {
                    expected_generation.checked_add(1) == Some(selected.generation)
                        && *limits == selected.limits
                }
                (
                    Self::Quote { quote },
                    Command::Quote {
                        legs,
                        memo,
                        request_id,
                        fee,
                    },
                ) => {
                    quote.reviewed_changes.is_none()
                        && quote.payments() == *legs
                        && quote.fee == *fee
                        && &quote.memo == memo
                        && &quote.request_id == request_id
                }
                (
                    Self::Operation { operation },
                    Command::Query { command_id } | Command::Continue { command_id },
                ) => operation.command_id.as_ref() == Some(command_id),
                (
                    Self::Operation { operation },
                    Command::Confirm { command_id, quote } | Command::Reserve { command_id, quote },
                ) => {
                    operation.command_id.as_ref() == Some(command_id)
                        && operation.supply.is_none()
                        && operation.contribution.is_none()
                        && operation.reserve_only == matches!(command, Command::Reserve { .. })
                        && operation.legs == quote.payments()
                        && operation.fee == Some(quote.fee)
                        && operation.request_id == quote.request_id
                }
                (
                    Self::Operation { operation },
                    Command::Supply {
                        command_id,
                        request,
                    },
                ) => {
                    operation.command_id.as_ref() == Some(command_id)
                        && operation.supply.as_ref() == Some(request)
                }
                (
                    Self::Operation { operation },
                    Command::Contribute {
                        command_id,
                        request,
                    },
                ) => {
                    operation.command_id.as_ref() == Some(command_id)
                        && operation.contribution.as_ref() == Some(request)
                        && operation.fee == Some(request.fee)
                        && operation.supply.is_none()
                        && operation.legs.is_empty()
                        && operation.request_id.is_none()
                        && !operation.reserve_only
                }
                (
                    Self::FeeEvidence {
                        command_id: observed,
                        ..
                    },
                    Command::FeeEvidence { command_id },
                ) => observed == command_id,
                (Self::Activity { items, .. }, Command::Activity { limit, .. }) => {
                    items.len() <= usize::from(*limit)
                }
                (Self::PassiveActivity { page }, Command::PassiveActivity { after, limit }) => {
                    page.valid_for_page(after.as_deref(), *limit)
                }
                (Self::IncomingActivity { facts }, Command::IncomingActivity { tx_id_hex }) => {
                    &facts.transaction_id_hex == tx_id_hex
                }
                (Self::FixedRequest { request }, Command::InspectFixedRequest { request_id }) => {
                    &request.request_id == request_id
                }
                (
                    Self::FixedRequest { request },
                    Command::CreateFixedRequest {
                        command_id,
                        payer_rule,
                        asset_hex,
                        amount,
                        memo,
                        valid_until,
                        receiving_bundle_id_hex,
                    },
                ) => {
                    request.creation_command_id == *command_id
                        && request.payer_rule == *payer_rule
                        && request.asset_hex == *asset_hex
                        && request.amount == *amount
                        && request.memo == *memo
                        && request.valid_until == *valid_until
                        && receiving_bundle_id_hex.as_ref().is_none_or(|bundle_id|
                            request.receiving_bundle_id_hex == *bundle_id)
                }
                (Self::FixedRequestHistory { requests, next }, Command::FixedRequestHistory { after, limit }) => {
                    requests.len() <= usize::from(*limit)
                        && requests.first().is_none_or(|first|
                            after.as_ref().is_none_or(|after| first.creation_command_id > *after))
                        && next.as_ref().is_none_or(|next|
                            after.as_ref().is_none_or(|after| next > after))
                }
                (Self::FixedRequest { request }, Command::Query { command_id })
                | (
                    Self::FixedRequestExport { request, .. },
                    Command::ExportFixedRequest { command_id },
                ) => request.creation_command_id == *command_id,
                (Self::Request { request }, Command::InspectRequest { request_id }) => {
                    &request.request_id == request_id
                }
                (
                    Self::Request { request },
                    Command::CreateRequest {
                        command_id,
                        root_hex,
                        asset_hex,
                        amount,
                        memo,
                        valid_until,
                        ..
                    },
                ) => {
                    request.creation_command_id.as_ref() == Some(command_id)
                        && &request.payer_root_hex == root_hex
                        && &request.asset_hex == asset_hex
                        && request.amount == *amount
                        && &request.memo == memo
                        && request.valid_until == *valid_until
                }
                (Self::Request { request }, Command::Query { command_id }) => {
                    request.creation_command_id.as_ref() == Some(command_id)
                }
                (
                    Self::Discovery {
                        new_requests,
                        new_payments,
                    },
                    Command::Discover { limit },
                ) => u32::from(*new_requests) + u32::from(*new_payments) <= u32::from(*limit),
                (
                    Self::RequestOriginal { request_id, .. },
                    Command::RequestOriginal {
                        request_id: expected,
                    },
                ) => request_id == expected,
                (
                    Self::IssuerRequestOriginal { request_id, issuer_root_hex, .. },
                    Command::IssuerRequestOriginal {
                        request_id: expected,
                        issuer_root_hex: issuer,
                    },
                ) => request_id == expected && issuer_root_hex == issuer,
                (
                    Self::RequestOriginal { request_id, .. },
                    Command::ImportFixedRequest { signed_request_b64 },
                ) => cec_api::decode(
                    signed_request_b64,
                    cec_crypto::pndr_contacts::FIXED_REQUEST_LEN,
                )
                .ok()
                .and_then(|raw| cec_crypto::pndr_contacts::SignedFixedRequest::parse(&raw).ok())
                .is_some_and(|s| *request_id == hex::encode(s.body().request_id)),
                (Self::Dismissed, Command::DismissRequest { .. }) => true,
                _ => false,
            }
    }
    pub fn valid(&self) -> bool {
        match self {
            Self::ContactPreview { review, .. } => review.valid(),
            Self::ContactAccepted {
                acceptance_id_hex,
                review,
            } => hex_id(acceptance_id_hex, 64) && review.valid(),
            Self::ContactAcceptanceLookup {
                acceptance_id_hex,
                request_digest_hex,
                review,
            } => {
                hex_id(acceptance_id_hex, 64)
                    && hex_id(request_digest_hex, 64)
                    && review.as_ref().is_none_or(ContactReview::valid)
            }
            Self::ContactAbsent { root_hex } => hex_id(root_hex, 64),
            Self::Contact { contact: c } => {
                hex_id(&c.root_hex, 64)
                    && !c.label.is_empty()
                    && c.label.len() <= 128
                    && !c.label.chars().any(char::is_control)
                    && hex_id(&c.bundle_id_hex, 64)
                    && hex_id(&c.policy_commitment_hex, 64)
                    && c.bundle_generation > 0
                    && c.valid_until > 0
            }
            Self::RepeatRecipient { recipient } => recipient.valid(),
            Self::SendPlan { plan } => plan.valid(),
            Self::BatchSendPlan { plan } => plan.valid(),
            Self::Quote { quote } => quote.valid(),
            Self::Estimate { estimate } => estimate.valid(),
            Self::SupplyEstimate { request, estimate } => {
                request.valid()
                    && estimate.valid()
                    && request.estimate_amounts().as_ref() == Some(&estimate.amounts)
            }
            Self::ContributionEstimate { request, estimate } => {
                request.valid() && estimate.valid() && estimate.amounts.is_empty()
            }
            Self::BudgetedContributionPreview { command_id, terms } => {
                hex_id(command_id, 32) && terms.valid()
            }
            Self::ContributionLimits { selection } => selection
                .is_none_or(|selected| selected.generation > 0 && selected.limits.valid()),
            Self::ContributionPreview { review } => review.valid(),
            Self::FeeFacts { facts } => facts.valid(),
            Self::PassiveOriginal { observation } => observation.valid(),
            Self::Protection { observation } => observation.valid(),
            Self::Operation { operation } => operation.valid(),
            Self::FeeEvidence {
                command_id,
                evidence,
            } => hex_id(command_id, 32) && evidence.valid(),
            Self::Activity { items, next_after } => {
                items.len() <= usize::from(MAX_ACTIVITY)
                    && items.iter().all(ActivityItem::valid)
                    && next_after
                        .as_ref()
                        .is_none_or(|id| activity_cursor(id).is_some())
            }
            Self::PassiveActivity { page } => page.valid(),
            Self::IncomingActivity { facts } => facts.valid(),
            Self::RequestOriginal {
                request_id,
                original_command_id,
            } => {
                hex_id(request_id, 64)
                    && original_command_id.as_ref().is_none_or(|id| hex_id(id, 32))
            }
            Self::IssuerRequestOriginal {
                request_id,
                issuer_root_hex,
                content_id_hex,
                original_command_id,
            } => {
                hex_id(request_id, 64)
                    && hex_id(issuer_root_hex, 64)
                    && content_id_hex.as_ref().is_none_or(|id| hex_id(id, 64))
                    && original_command_id
                        .as_ref()
                        .is_none_or(|id| content_id_hex.is_some() && hex_id(id, 32))
            }
            Self::FixedRequest { request } => request.valid(),
            Self::FixedRequestHistory { requests, next } => {
                requests.len() <= usize::from(FIXED_REQUEST_PAGE_LIMIT)
                    && requests.iter().all(FixedRequestView::valid)
                    && requests.windows(2).all(|pair|
                        pair[0].creation_command_id < pair[1].creation_command_id)
                    && next.as_ref().is_none_or(|next| hex_id(next, 32)
                        && requests.last().is_none_or(|last| last.creation_command_id <= *next))
            }
            Self::FixedRequestExport {
                request,
                signed_request_b64,
            } => {
                use cec_crypto::pndr_contacts::{FIXED_REQUEST_LEN, SignedFixedRequest};
                request.valid()
                    && request.state == FixedRequestState::Retained
                    && cec_api::decode(signed_request_b64, FIXED_REQUEST_LEN)
                        .ok()
                        .filter(|raw| cec_api::encode(raw) == *signed_request_b64)
                        .and_then(|raw| SignedFixedRequest::parse(&raw).ok())
                        .is_some_and(|signed| {
                            signed
                                .body()
                                .requester
                                .verify_fixed_request(&signed)
                                .is_ok()
                                && FixedRequestView::from_body(
                                    signed.body(),
                                    request.creation_command_id.clone(),
                                    FixedRequestState::Retained,
                                ) == *request
                        })
            }
            Self::Request { request: r } => {
                hex_id(&r.request_id, 64)
                    && r.creation_command_id
                        .as_ref()
                        .is_none_or(|id| hex_id(id, 32))
                    && hex_id(&r.issuer_root_hex, 64)
                    && hex_id(&r.payer_root_hex, 64)
                    && hex_id(&r.asset_hex, 64)
                    && r.amount > 0
                    && memo_valid(&r.memo)
                    && r.memo.len() <= 256
                    && r.valid_until > 0
                    && match &r.state {
                        RequestState::Approved { command_id }
                        | RequestState::Paid { command_id } => hex_id(command_id, 32),
                        _ => true,
                    }
            }
            Self::Discovery {
                new_requests,
                new_payments,
            } => *new_requests <= MAX_ACTIVITY && *new_payments <= MAX_ACTIVITY,
            Self::Dismissed => true,
        }
    }
}

/// Optional notification serialization is deliberately constant and carries no
/// stable identifiers, amounts, contacts, memo, handles or derived hashes.
pub fn generic_notification() -> &'static str {
    "Wallet activity available"
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fee_funding_conserves_whole_inputs_and_keeps_fee_distinct() {
        let native = hex::encode(cec_nam::note::NATIVE);
        let mut funding = FeeFunding {
            inputs: vec![FeeFundingInput {
                nullifier_hex: "77".repeat(32),
                asset_hex: native.clone(),
                amount: 100,
            }],
            principal: vec![],
            change: vec![FeeAmount {
                asset_hex: native,
                amount: cec_nam::amount::Atomic(99).into(),
            }],
        };
        assert!(funding.valid(1));
        assert!(!funding.valid(100));
        funding.inputs[0].amount = 99;
        assert!(!funding.valid(1));
    }

    #[test]
    fn acceptance_lookup_data_binds_the_exact_original_id_and_digest() {
        let acceptance_id_hex = "11".repeat(32);
        let request_digest_hex = "22".repeat(32);
        let lookup = Command::LookupContactAcceptance {
            acceptance_id_hex: acceptance_id_hex.clone(),
            request_digest_hex: request_digest_hex.clone(),
        };
        let wire = serde_json::to_vec(&lookup).unwrap();
        let parsed = serde_json::from_slice::<Command>(&wire).unwrap();
        assert!(parsed == lookup);
        let absent = Response::ContactAcceptanceLookup {
            acceptance_id_hex: acceptance_id_hex.clone(),
            request_digest_hex: request_digest_hex.clone(),
            review: None,
        };
        assert!(absent.valid_for(&lookup));
        assert!(!absent.valid_for(&Command::LookupContactAcceptance {
            acceptance_id_hex,
            request_digest_hex: "33".repeat(32),
        }));
        assert!(!absent.valid_for(&Command::LookupContactAcceptance {
            acceptance_id_hex: "44".repeat(32),
            request_digest_hex,
        }));
    }

    #[test]
    fn contact_absence_is_exact_read_data_never_a_verification_result() {
        let root_hex = "11".repeat(32);
        let absent = Response::ContactAbsent {
            root_hex: root_hex.clone(),
        };
        assert!(absent.valid_for(&Command::Contact {
            root_hex: root_hex.clone()
        }));
        assert!(!absent.valid_for(&Command::Contact {
            root_hex: "22".repeat(32)
        }));
        assert!(!absent.valid_for(&Command::VerifyContact {
            root_hex: root_hex.clone(),
            label: "original".into(),
            history_b64: vec![]
        }));
        assert!(!absent.valid_for(&Command::Query {
            command_id: "33".repeat(16)
        }));
        assert!(
            !Response::ContactAbsent {
                root_hex: "11".into()
            }
            .valid()
        );
        let bytes = serde_json::to_vec(&absent).unwrap();
        assert!(serde_json::from_slice::<Response>(&bytes).unwrap().valid());
    }
    #[test]
    fn projection_does_not_promote_unprotected_or_uncertain_payment() {
        assert!(
            project_display(
                FinancialState::VerifiedFinal,
                InitialProtection::NotEstablished
            ) == DisplayState::CheckingPayment
        );
        assert!(
            project_display(
                FinancialState::OutcomeUncertain,
                InitialProtection::Established
            ) == DisplayState::CheckingPayment
        );
        assert!(
            project_display(
                FinancialState::VerifiedFinal,
                InitialProtection::Established
            ) == DisplayState::Sent
        );
        assert_eq!(generic_notification(), "Wallet activity available");
    }
    #[test]
    fn incoming_activity_has_its_own_identity_and_current_eligibility() {
        let item = ActivityItem {
            original_request_sha256_hex: None,
            activity_id: format!("incoming:{}", "12".repeat(32)),
            direction: ActivityDirection::Incoming,
            supply: None,
            contribution: None,
            reserve_only: false,
            command_id: None,
            sender_identity: SenderIdentity::Unverified,
            transaction_id_hex: Some("34".repeat(32)),
            legs: vec![PaymentLeg {
                root_hex: "56".repeat(32),
                asset_hex: "aa".repeat(32),
                amount: 23,
            }],
            fee: None,
            request_id: None,
            financial: FinancialState::Available,
            delivery: DeliveryState::Retrieved,
            protection: ProtectionState::NotEstablished,
            initial_protection: InitialProtection::NotEstablished,
            display: DisplayState::Available,
            freshness: Freshness::Current,
            verified_height: 3,
        };
        assert!(item.valid());
        let mut changed = item.clone();
        changed.command_id = Some("ab".repeat(16));
        assert!(!changed.valid());
        changed = item.clone();
        changed.freshness = Freshness::Cached;
        assert!(!changed.valid());
        changed = item;
        changed.direction = ActivityDirection::Outgoing;
        assert!(!changed.valid());
        assert!(activity_cursor(&format!("incoming:{}", "ab".repeat(16))).is_none());
        assert!(matches!(
            activity_cursor(&format!("outgoing:{}", "ab".repeat(16))),
            Some(ActivityCursor::Outgoing(_))
        ));
        assert!(matches!(
            activity_cursor(&format!("incoming:{}", "ab".repeat(32))),
            Some(ActivityCursor::Incoming(_))
        ));
        assert!(
            project_display(
                FinancialState::OwnedReserved,
                InitialProtection::NotEstablished
            ) == DisplayState::Reserved
        );
        assert!(
            project_display(
                FinancialState::ReceivedSpent,
                InitialProtection::NotEstablished
            ) == DisplayState::Spent
        );
    }
    #[test]
    fn request_and_quote_boundaries_are_strict() {
        let command = Command::Quote {
            legs: vec![PaymentLeg {
                root_hex: "ab".repeat(32),
                asset_hex: "00".repeat(32),
                amount: 1,
            }],

            fee: 0,

            memo: String::new(),
            request_id: None,
        };
        assert!(command.valid());
        assert!(
            serde_json::from_str::<Command>(
                r#"{"operation":"discover","operation":"discover","limit":1}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<Command>(r#"{"operation":"discover","limit":1,"limit":2}"#)
                .is_err()
        );
        assert!(
            !(Command::Quote {
                legs: vec![PaymentLeg {
                    root_hex: "AB".repeat(32),
                    asset_hex: "00".repeat(32),
                    amount: 1
                }],

                fee: 0,

                memo: String::new(),
                request_id: None
            })
            .valid()
        );
        assert!(
            !(Command::Quote {
                legs: vec![PaymentLeg {
                    root_hex: "ab".repeat(32),
                    asset_hex: "00".repeat(32),
                    amount: 0
                }],

                fee: 0,

                memo: String::new(),
                request_id: None
            })
            .valid()
        );
        assert!(
            serde_json::from_str::<Command>(r#"{"operation":"discover","limit":1,"paid":true}"#)
                .is_err()
        );
    }
    #[test]
    fn whole_collection_refuses_duplicates_and_old_scalar_payloads() {
        let a = PaymentLeg {
            root_hex: "11".repeat(32),
            asset_hex: "00".repeat(32),
            amount: 100,
        };
        let b = PaymentLeg {
            root_hex: "22".repeat(32),
            asset_hex: "aa".repeat(32),
            amount: 150,
        };
        let c = PaymentLeg {
            root_hex: "11".repeat(32),
            asset_hex: "aa".repeat(32),
            amount: 200,
        };
        let command = |legs: Vec<PaymentLeg>, request_id| Command::Quote {
            legs,
            fee: 7,
            memo: String::new(),
            request_id,
        };
        assert!(command(vec![a.clone(), b.clone(), c.clone()], None).valid());
        assert!(!command(vec![a.clone(), a.clone()], None).valid());
        assert!(!command(vec![a.clone(), b.clone()], Some("33".repeat(32))).valid());
        assert!(!command(vec![], None).valid());
        assert!(
            !command(
                (0..8)
                    .map(|i| PaymentLeg {
                        root_hex: format!("{i:064x}"),
                        ..a.clone()
                    })
                    .collect(),
                None
            )
            .valid()
        );
        let totals = debit_totals(&[a.clone(), b, c], 7).unwrap();
        assert_eq!(totals, vec![("00".repeat(32), 107), ("aa".repeat(32), 350)]);
        let old = serde_json::json!({"operation":"quote","root_hex":a.root_hex,"asset_hex":a.asset_hex,"amount":"100","fee":"7","memo":"","request_id":null});
        assert!(serde_json::from_value::<Command>(old).is_err());
    }
    #[test]
    fn continuation_is_only_an_existing_command_identity() {
        let id = "ab".repeat(16);
        let command = Command::Continue {
            command_id: id.clone(),
        };
        let raw = serde_json::to_vec(&command).unwrap();
        assert!(serde_json::from_slice::<Command>(&raw).unwrap() == command);
        assert!(command.valid());
        assert_eq!(command.command_id(), Some(id.as_str()));
        for raw in [
            format!(r#"{{"operation":"continue","command_id":"{id}","quote":{{}}}}"#),
            format!(r#"{{"operation":"continue","command_id":"{id}","command_id":"{id}"}}"#),
        ] {
            assert!(serde_json::from_str::<Command>(&raw).is_err());
        }
        assert!(
            !Command::Continue {
                command_id: "ab".repeat(32)
            }
            .valid()
        );
    }
    #[test]
    fn current_atomic_client_codec_and_quote_associations_are_exact() {
        let command = Command::Quote {
            legs: vec![PaymentLeg {
                root_hex: "11".repeat(32),
                asset_hex: "aa".repeat(32),
                amount: u64::MAX,
            }],

            fee: 7,
            memo: "private".into(),
            request_id: None,
        };
        let raw = serde_json::to_value(&command).unwrap();
        let decode = |value: &serde_json::Value| {
            serde_json::from_slice::<Command>(&serde_json::to_vec(value).unwrap())
        };
        assert_eq!(raw["legs"][0]["amount"], u64::MAX.to_string());
        assert_eq!(raw["fee"], "7");
        assert!(decode(&raw).unwrap() == command);
        for value in [
            serde_json::json!(1),
            serde_json::json!("01"),
            serde_json::json!("+1"),
            serde_json::json!("1e3"),
            serde_json::json!("18446744073709551616"),
            serde_json::json!("0"),
        ] {
            let mut changed = raw.clone();
            changed["legs"][0]["amount"] = value;
            assert!(decode(&changed).is_err());
        }
        for value in [
            serde_json::json!(0),
            serde_json::json!("00"),
            serde_json::json!("-1"),
            serde_json::json!("18446744073709551616"),
        ] {
            let mut changed = raw.clone();
            changed["fee"] = value;
            assert!(decode(&changed).is_err());
        }
        let quote = Quote {
            admission: None,
            legs: vec![crate::pndr_api::QuoteLeg {
                payment: crate::pndr_api::PaymentLeg {
                    root_hex: "11".repeat(32),
                    asset_hex: "aa".repeat(32),
                    amount: u64::MAX,
                },
                bundle_id_hex: "33".repeat(32),
                policy_commitment_hex: "44".repeat(32),
                bundle_generation: 1,
            }],
            reviewed_changes: None,
            sender_bundle_id_hex: "33".repeat(32),
            sender_policy_commitment_hex: "44".repeat(32),
            sender_bundle_generation: 1,
            quote_id: "22".repeat(32),

            fee: 7,

            network_hex: "55".repeat(32),
            config_hex: "66".repeat(32),
            profile_hex: "77".repeat(32),
            genesis_hex: "88".repeat(32),
            memo: "private".into(),
            request_id: None,
            valid_until: 100,
            service_allowance: ServiceAllowance::Covered,
        };
        let response = Response::Quote {
            quote: quote.clone(),
        };
        assert!(response.valid_for(&command));
        for field in [
            "asset_hex",
            "amount",
            "fee",
            "root_hex",
            "memo",
            "request_id",
        ] {
            let mut changed = raw.clone();
            let value = match field {
                "asset_hex" => serde_json::json!("bb".repeat(32)),
                "amount" => serde_json::json!("23"),
                "fee" => serde_json::json!("0"),
                "root_hex" => serde_json::json!("99".repeat(32)),
                "memo" => serde_json::json!("other"),
                _ => serde_json::json!("99".repeat(32)),
            };
            if matches!(field, "asset_hex" | "amount" | "root_hex") {
                changed["legs"][0][field] = value;
            } else {
                changed[field] = value;
            }
            assert!(!response.valid_for(&decode(&changed).unwrap()));
        }
        let mut multi_quote = quote.clone();
        let mut later = multi_quote.legs[0].clone();
        later.payment.root_hex = "99".repeat(32);
        later.payment.amount = 50;
        multi_quote.legs.push(later);
        let multi_command = Command::Quote {
            legs: multi_quote.payments(),
            fee: multi_quote.fee,
            memo: multi_quote.memo.clone(),
            request_id: None,
        };
        let multi_response = Response::Quote {
            quote: multi_quote.clone(),
        };
        assert!(multi_response.valid_for(&multi_command));
        for change in 0..5 {
            let mut altered = multi_command.clone();
            let Command::Quote { legs, fee, .. } = &mut altered else {
                unreachable!()
            };
            match change {
                0 => legs[1].amount += 1,
                1 => legs[1].asset_hex = "bb".repeat(32),
                2 => legs[1].root_hex = "bb".repeat(32),
                3 => legs.swap(0, 1),
                _ => *fee += 1,
            }
            assert!(!multi_response.valid_for(&altered));
        }
        // Token amount and CEC fee remain independent units, even when their
        // scalar sum would overflow a note amount.
        assert!(quote.valid());
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum CommandWire {
    /// Authenticate a complete offer without accepting its recipient.
    PreviewContact {
        root_hex: String,
        label: String,
        history_b64: Vec<String>,
    },
    /// Exact explicit acceptance, independently checked again by the owner.
    AcceptContact {
        acceptance_id_hex: String,
        review: ContactReview,
        label: String,
        history_b64: Vec<String>,
    },
    LookupContactAcceptance {
        acceptance_id_hex: String,
        request_digest_hex: String,
    },
    /// Routine signed maintenance of an already exactly accepted destination.
    VerifyContact {
        root_hex: String,
        label: String,
        history_b64: Vec<String>,
    },
    Contact {
        root_hex: String,
    },
    RepeatRecipient {
        leg: PaymentLeg,
    },
    PlanSend {
        request: crate::send_planning::SendPlanRequest,
    },
    /// Read-only ordered whole-draft fit and guided partition assessment.
    PlanBatchSend {
        request: crate::send_planning::BatchSendPlanRequest,
    },
    Estimate {
        legs: Vec<PaymentLeg>,
        max_age_seconds: u64,
    },
    EstimateSupply {
        request: SupplyRequest,
        max_age_seconds: u64,
    },
    EstimateContribution {
        request: ContributionRequest,
        max_age_seconds: u64,
    },
    PreviewContribution {
        request: ContributionRequest,
    },
    PreviewBudgetedContribution {
        command_id: String,
        request: ContributionRequest,
    },
    ContributionLimits,
    SetContributionLimits {
        expected_generation: u64,
        limits: ContributionLimits,
    },
    Quote {
        legs: Vec<PaymentLeg>,
        memo: String,
        request_id: Option<String>,
        #[serde(with = "atomic_fee")]
        fee: u64,
    },
    Confirm {
        command_id: String,
        quote: Quote,
    },
    Supply {
        command_id: String,
        request: SupplyRequest,
    },
    Reserve {
        command_id: String,
        quote: Quote,
    },
    Contribute {
        command_id: String,
        request: ContributionRequest,
    },
    Continue {
        command_id: String,
    },
    Query {
        command_id: String,
    },
    ObserveOriginal {
        command_id: String,
        original_request_sha256_hex: String,
    },
    Protection {
        request: crate::native_protection::ProtectionRequest,
    },
    FeeEvidence {
        command_id: String,
    },
    FeeFacts {
        command_id: String,
    },
    Activity {
        after: Option<String>,
        limit: u16,
    },
    /// Bounded census of authenticated originals and imported payment IDs.
    PassiveActivity {
        after: Option<String>,
        limit: u16,
    },
    IncomingActivity {
        tx_id_hex: String,
    },
    CreateRequest {
        command_id: String,
        root_hex: String,
        asset_hex: String,
        #[serde(with = "atomic_note")]
        amount: u64,
        memo: String,
        valid_until: u64,
    },
    CreateFixedRequest {
        command_id: String,
        payer_rule: FixedPayerRule,
        asset_hex: String,
        #[serde(with = "atomic_note")]
        amount: u64,
        memo: String,
        valid_until: u64,
        #[serde(default)]
        receiving_bundle_id_hex: Option<String>,
    },
    /// Retain an authenticated incoming proposal, or query its same original.
    /// Reimport never approves, reserves or signs. Exact old imports survive expiry.
    ImportFixedRequest {
        signed_request_b64: String,
    },
    /// Query the immutable payer financial original; expiry does not erase it.
    RequestOriginal {
        request_id: String,
    },
    IssuerRequestOriginal {
        request_id: String,
        issuer_root_hex: String,
    },
    InspectFixedRequest {
        request_id: String,
    },
    ExportFixedRequest {
        command_id: String,
    },
    FixedRequestHistory {
        after: Option<String>,
        limit: u16,
    },
    InspectRequest {
        request_id: String,
    },
    DismissRequest {
        request_id: String,
    },
    Discover {
        limit: u16,
    },
}

impl<'de> Deserialize<'de> for Command {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = crate::runtime_ipc::lossless_tagged_json(deserializer, "operation")?;
        let wire: CommandWire =
            serde_json::from_str(&raw).map_err(|e| serde::de::Error::custom(format!("{e:?}")))?;
        Ok(match wire {
            CommandWire::PreviewContact {
                root_hex,
                label,
                history_b64,
            } => Self::PreviewContact {
                root_hex,
                label,
                history_b64,
            },
            CommandWire::AcceptContact {
                acceptance_id_hex,
                review,
                label,
                history_b64,
            } => Self::AcceptContact {
                acceptance_id_hex,
                review,
                label,
                history_b64,
            },
            CommandWire::LookupContactAcceptance {
                acceptance_id_hex,
                request_digest_hex,
            } => Self::LookupContactAcceptance {
                acceptance_id_hex,
                request_digest_hex,
            },
            CommandWire::VerifyContact {
                root_hex,
                label,
                history_b64,
            } => Self::VerifyContact {
                root_hex,
                label,
                history_b64,
            },
            CommandWire::Contact { root_hex } => Self::Contact { root_hex },
            CommandWire::RepeatRecipient { leg } => Self::RepeatRecipient { leg },
            CommandWire::PlanSend { request } => Self::PlanSend { request },
            CommandWire::PlanBatchSend { request } => Self::PlanBatchSend { request },
            CommandWire::Estimate {
                legs,
                max_age_seconds,
            } => Self::Estimate {
                legs,
                max_age_seconds,
            },
            CommandWire::EstimateSupply {
                request,
                max_age_seconds,
            } => Self::EstimateSupply {
                request,
                max_age_seconds,
            },
            CommandWire::EstimateContribution {
                request,
                max_age_seconds,
            } => Self::EstimateContribution {
                request,
                max_age_seconds,
            },
            CommandWire::PreviewBudgetedContribution {
                command_id,
                request,
            } => Self::PreviewBudgetedContribution {
                command_id,
                request,
            },
            CommandWire::ContributionLimits => Self::ContributionLimits,
            CommandWire::SetContributionLimits {
                expected_generation,
                limits,
            } => Self::SetContributionLimits {
                expected_generation,
                limits,
            },
            CommandWire::Quote {
                legs,
                memo,
                request_id,
                fee,
            } => Self::Quote {
                legs,
                memo,
                request_id,
                fee,
            },
            CommandWire::Confirm { command_id, quote } => Self::Confirm { command_id, quote },
            CommandWire::Supply {
                command_id,
                request,
            } => Self::Supply {
                command_id,
                request,
            },
            CommandWire::Contribute {
                command_id,
                request,
            } => Self::Contribute {
                command_id,
                request,
            },
            CommandWire::Reserve { command_id, quote } => Self::Reserve { command_id, quote },
            CommandWire::Continue { command_id } => Self::Continue { command_id },
            CommandWire::Query { command_id } => Self::Query { command_id },
            CommandWire::ObserveOriginal { command_id, original_request_sha256_hex } =>
                Self::ObserveOriginal { command_id, original_request_sha256_hex },
            CommandWire::Protection { request } => Self::Protection { request },
            CommandWire::FeeEvidence { command_id } => Self::FeeEvidence { command_id },
            CommandWire::FeeFacts { command_id } => Self::FeeFacts { command_id },
            CommandWire::PreviewContribution { request } => Self::PreviewContribution { request },
            CommandWire::Activity { after, limit } => Self::Activity { after, limit },
            CommandWire::PassiveActivity { after, limit } => Self::PassiveActivity { after, limit },
            CommandWire::IncomingActivity { tx_id_hex } => Self::IncomingActivity { tx_id_hex },
            CommandWire::CreateRequest {
                command_id,
                root_hex,
                asset_hex,
                amount,
                memo,
                valid_until,
            } => Self::CreateRequest {
                command_id,
                root_hex,
                asset_hex,
                amount,
                memo,
                valid_until,
            },
            CommandWire::CreateFixedRequest {
                command_id,
                payer_rule,
                asset_hex,
                amount,
                memo,
                valid_until,
                receiving_bundle_id_hex,
            } => Self::CreateFixedRequest {
                command_id,
                payer_rule,
                asset_hex,
                amount,
                memo,
                valid_until,
                receiving_bundle_id_hex,
            },
            CommandWire::ImportFixedRequest { signed_request_b64 } => {
                Self::ImportFixedRequest { signed_request_b64 }
            }
            CommandWire::RequestOriginal { request_id } => Self::RequestOriginal { request_id },
            CommandWire::IssuerRequestOriginal { request_id, issuer_root_hex } => {
                Self::IssuerRequestOriginal { request_id, issuer_root_hex }
            }
            CommandWire::InspectFixedRequest { request_id } => {
                Self::InspectFixedRequest { request_id }
            }
            CommandWire::ExportFixedRequest { command_id } => {
                Self::ExportFixedRequest { command_id }
            }
            CommandWire::FixedRequestHistory { after, limit } => {
                Self::FixedRequestHistory { after, limit }
            }
            CommandWire::InspectRequest { request_id } => Self::InspectRequest { request_id },
            CommandWire::DismissRequest { request_id } => Self::DismissRequest { request_id },
            CommandWire::Discover { limit } => Self::Discover { limit },
        })
    }
}

/// Canonical NAM client amounts. JSON numbers and alternate decimal spellings
/// are refused before any owner command reaches authorization.
pub(crate) mod atomic_note {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let value = String::deserialize(deserializer)?;
        cec_nam::amount::Atomic::parse(&value)
            .and_then(|n| n.note())
            .map_err(|e| serde::de::Error::custom(format!("{e:?}")))
    }
}
pub(crate) mod atomic_fee {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let value = String::deserialize(deserializer)?;
        cec_nam::amount::Atomic::parse(&value)
            .and_then(|n| n.fee())
            .map_err(|e| serde::de::Error::custom(format!("{e:?}")))
    }
}

pub(crate) mod optional_fee {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(value: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(&value.map(|n| n.to_string()), serializer)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u64>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|s| {
                cec_nam::amount::Atomic::parse(&s)
                    .and_then(|n| n.fee())
                    .map_err(|e| serde::de::Error::custom(format!("{e:?}")))
            })
            .transpose()
    }
}

mod atomic_supply {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(value: &u128, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u128, D::Error> {
        let value = String::deserialize(deserializer)?;
        cec_nam::amount::Atomic::parse(&value)
            .map(|n| n.0)
            .map_err(|e| serde::de::Error::custom(format!("{e:?}")))
    }
}

#[cfg(test)]
mod supply_tests {
    use super::*;
    #[test]
    fn supply_amount_edges_and_cross_asset_legs_refuse() {
        let valid = r#"{"operation":"supply","command_id":"11111111111111111111111111111111","request":{"kind":"burn","admission":{"policy":"no_expiration"},"asset_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","amount":"340282366920938463463374607431768211455","fee":"7"}}"#;
        let parsed: Command = serde_json::from_str(valid).unwrap();
        assert!(parsed.valid());
        for bad in [
            valid.replace(
                "\"340282366920938463463374607431768211455\"",
                "340282366920938463463374607431768211455",
            ),
            valid.replace(
                "340282366920938463463374607431768211455",
                "340282366920938463463374607431768211456",
            ),
            valid.replace("\"7\"", "\"07\""),
        ] {
            assert!(serde_json::from_str::<Command>(&bad).is_err());
        }
        let mut mint = SupplyRequest::Mint {
            admission: crate::WalletAdmissionPolicy::NoExpiration,
            asset_hex: "aa".repeat(32),
            legs: vec![PaymentLeg {
                root_hex: "11".repeat(32),
                asset_hex: "aa".repeat(32),
                amount: 80,
            }],
            fee: 2,
        };
        assert!(mint.valid());
        if let SupplyRequest::Mint { legs, .. } = &mut mint {
            legs[0].asset_hex = "bb".repeat(32);
        }
        assert!(!mint.valid());
        let native = SupplyRequest::Burn {
            admission: crate::WalletAdmissionPolicy::NoExpiration,
            asset_hex: "00".repeat(32),
            amount: 1,
            fee: 0,
        };
        assert!(!native.valid());
    }
    #[test]
    fn current_supply_requires_exact_explicit_admission_on_every_kind() {
        use crate::WalletAdmissionPolicy::{NoExpiration, ThroughHeight};
        let issuer = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&[31; 32])
                .verifying_key()
                .to_bytes(),
        );
        // The maintained command decoder uses RawValue to preserve duplicate
        // fields and exact numeric spelling, so exercise its real byte boundary.
        let parse = |value: &serde_json::Value| {
            serde_json::from_slice::<Command>(&serde_json::to_vec(value).unwrap())
        };
        let asset = "aa".repeat(32);
        let requests = [
            SupplyRequest::Register {
                admission: ThroughHeight(7),
                asset_hex: asset.clone(),
                precision: 0,
                policy: SupplyPolicy::LifetimeCap { cap: 100 },
                issuer_hex: issuer.clone(),
                fee: 0,
            },
            SupplyRequest::Mint {
                admission: ThroughHeight(7),
                asset_hex: asset.clone(),
                legs: vec![PaymentLeg {
                    root_hex: "11".repeat(32),
                    asset_hex: asset.clone(),
                    amount: 20,
                }],
                fee: 3,
            },
            SupplyRequest::Burn {
                admission: ThroughHeight(7),
                asset_hex: asset.clone(),
                amount: 10,
                fee: 0,
            },
            SupplyRequest::Rotate {
                admission: ThroughHeight(7),
                asset_hex: asset,
                new_issuer_hex: issuer,
                fee: 0,
            },
        ];
        for request in requests {
            let command = Command::Supply {
                command_id: "11".repeat(16),
                request: request.clone(),
            };
            let encoded = serde_json::to_value(&command).unwrap();
            let restored: Command = parse(&encoded).unwrap();
            assert!(restored.valid());
            assert!(
                matches!(restored, Command::Supply { request: selected, .. } if selected == request)
            );
            let mut absent = encoded.clone();
            absent["request"]
                .as_object_mut()
                .unwrap()
                .remove("admission");
            assert!(parse(&absent).is_err());
            for invalid in [
                serde_json::Value::Null,
                serde_json::json!({"policy":"through_height", "height":0}),
                serde_json::json!({"policy":"through_height", "height":"7"}),
                serde_json::json!({"policy":"through_height", "height":-1}),
                serde_json::from_str::<serde_json::Value>(
                    r#"{"policy":"through_height","height":18446744073709551616}"#,
                )
                .unwrap(),
                serde_json::json!({"policy":"no_expiration", "height":7}),
                serde_json::json!({"policy":"unknown"}),
            ] {
                let mut changed = encoded.clone();
                changed["request"]["admission"] = invalid;
                assert!(parse(&changed).is_err());
            }
            let mut noexp = encoded;
            noexp["request"]["admission"] = serde_json::to_value(NoExpiration).unwrap();
            let restored: Command = parse(&noexp).unwrap();
            assert!(restored.valid());
            assert!(
                matches!(restored, Command::Supply { request: selected, .. } if selected.admission() == NoExpiration)
            );
        }
    }

    #[test]
    fn zero_output_supply_does_not_enable_empty_ordinary_approval() {
        let quote = Quote {
            admission: None,
            quote_id: "11".repeat(32),
            legs: Vec::new(),
            reviewed_changes: None,
            sender_bundle_id_hex: "22".repeat(32),
            sender_policy_commitment_hex: "33".repeat(32),
            sender_bundle_generation: 1,
            network_hex: "44".repeat(32),
            config_hex: "55".repeat(32),
            profile_hex: "66".repeat(32),
            genesis_hex: "77".repeat(32),
            fee: 7,
            memo: String::new(),
            request_id: None,
            valid_until: 100,
            service_allowance: ServiceAllowance::Covered,
        };
        assert!(!quote.valid());
        let mut approval = SupplyApproval {
            format_version: 1,
            request: SupplyRequest::Burn {
                admission: crate::WalletAdmissionPolicy::NoExpiration,
                asset_hex: "aa".repeat(32),
                amount: 20,
                fee: 7,
            },
            signer_hex: "88".repeat(32),
            nonce: 1,
            delivery: quote,
        };
        assert!(approval.valid());
        let mut current = approval.clone();
        if let SupplyRequest::Burn { admission, .. } = &mut current.request {
            *admission = crate::WalletAdmissionPolicy::ThroughHeight(7);
        }
        // A finite request cannot be represented by a historical delivery plan.
        assert!(!current.valid());
        current.delivery = current
            .delivery
            .with_admission_policy(crate::WalletAdmissionPolicy::ThroughHeight(7))
            .unwrap();
        assert!(current.valid());
        let encoded = serde_json::to_value(&current).unwrap();
        let restored: SupplyApproval = serde_json::from_value(encoded.clone()).unwrap();
        assert!(restored == current && restored.valid());
        for field in ["format_version", "request"] {
            let mut old = encoded.clone();
            if field == "request" {
                old["request"].as_object_mut().unwrap().remove("admission");
            } else {
                old.as_object_mut().unwrap().remove(field);
            }
            assert!(serde_json::from_value::<SupplyApproval>(old).is_err());
        }
        for mutation in 0..3 {
            let mut changed = current.clone();
            match mutation {
                0 => changed.format_version += 1,
                1 => changed.delivery.admission = None,
                _ => {
                    changed.delivery.admission =
                        Some(crate::WalletAdmissionPolicy::ThroughHeight(8))
                }
            }
            assert!(!changed.valid());
        }
        approval.delivery.fee = 0;
        assert!(!approval.valid());
    }
}

#[cfg(test)]
mod s08_fixed_request_tests {
    use super::*;
    use cec_crypto::pndr_contacts::{ContactIssuer, FixedRequestBody, PayerRule, RequestContext};

    pub(super) fn signed_export() -> (Command, Response) {
        let issuer = ContactIssuer::generate().unwrap();
        let body = FixedRequestBody {
            context: RequestContext {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
                genesis: [4; 32],
            },
            requester: issuer.public_key(),
            payer_rule: PayerRule::AnyPayer,
            receiving_bundle_id: [5; 32],
            receiving_bundle_generation: 1,
            receiving_policy_commitment: [6; 32],
            destination: crate::nam_owner_from_seed(&[7; 32]).unwrap(),
            asset: [8; 32],
            amount: 42,
            memo: "shared terms".as_bytes().to_vec(),
            request_id: [9; 32],
            issued_at: 100,
            expires_at: 200,
        };
        let signed = issuer.sign_fixed_request(body.clone()).unwrap();
        let command_id = hex::encode([10; 16]);
        (
            Command::ExportFixedRequest {
                command_id: command_id.clone(),
            },
            Response::FixedRequestExport {
                request: FixedRequestView::from_body(
                    &body,
                    command_id,
                    FixedRequestState::Retained,
                ),
                signed_request_b64: cec_api::encode(&signed.encode().unwrap()),
            },
        )
    }

    #[test]
    fn s08_explicit_payer_dto_and_export_exact_signed_terms() {
        let command = Command::CreateFixedRequest {
            command_id: hex::encode([10; 16]),
            payer_rule: FixedPayerRule::AnyPayer,
            asset_hex: hex::encode([8; 32]),
            amount: 42,
            memo: "shared terms".into(),
            valid_until: 200,
            receiving_bundle_id_hex: None,
        };
        let encoded = serde_json::to_value(&command).unwrap();
        assert!(encoded.get("receiving_bundle_id_hex").is_none());
        let decoded: Command =
            serde_json::from_slice(&serde_json::to_vec(&encoded).unwrap()).unwrap();
        assert!(decoded == command && decoded.valid());
        for (case, bad) in [
            ("null payer rule", serde_json::Value::Null),
            ("unknown payer mode", serde_json::json!({"mode":"unknown"})),
            (
                "AnyPayer extra root",
                serde_json::json!({"mode":"any_payer","root_hex":hex::encode([0;32])}),
            ),
            (
                "restricted zero root",
                serde_json::json!({"mode":"restricted_payer","root_hex":hex::encode([0;32])}),
            ),
        ] {
            let mut changed = encoded.clone();
            changed["payer_rule"] = bad;
            assert!(
                serde_json::from_slice::<Command>(&serde_json::to_vec(&changed).unwrap())
                    .map(|c| !c.valid())
                    .unwrap_or(true),
                "accepted invalid payer rule: {case}"
            );
        }
        for (case, raw) in [
            (
                "duplicate mode",
                r#"{"mode":"any_payer","mode":"any_payer"}"#,
            ),
            (
                "unknown AnyPayer field",
                r#"{"mode":"any_payer","public":true}"#,
            ),
            ("missing restricted root", r#"{"mode":"restricted_payer"}"#),
        ] {
            assert!(
                serde_json::from_str::<FixedPayerRule>(raw).is_err(),
                "accepted {case}"
            );
        }
        let (export_command, export) = signed_export();
        assert!(export.valid_for(&export_command));
        let Response::FixedRequestExport {
            request,
            signed_request_b64,
        } = export
        else {
            unreachable!()
        };
        let view = Response::FixedRequest {
            request: request.clone(),
        };
        assert!(view.valid_for(&command));
        assert!(!view.valid_for(&export_command));
        for field in [
            "network_hex",
            "config_hex",
            "profile_hex",
            "genesis_hex",
            "issuer_root_hex",
            "receiving_bundle_id_hex",
            "receiving_policy_commitment_hex",
            "destination_hex",
            "asset_hex",
            "request_id",
        ] {
            let mut changed = serde_json::to_value(&request).unwrap();
            changed[field] = serde_json::json!(hex::encode([11; 32]));
            let changed = Response::FixedRequestExport {
                request: serde_json::from_value(changed).unwrap(),
                signed_request_b64: signed_request_b64.clone(),
            };
            assert!(!changed.valid());
        }
        let mut changed = request.clone();
        changed.payer_rule = FixedPayerRule::RestrictedPayer {
            root_hex: request.issuer_root_hex.clone(),
        };
        assert!(
            !Response::FixedRequestExport {
                request: changed,
                signed_request_b64: signed_request_b64.clone()
            }
            .valid()
        );
        let mut changed = request.clone();
        changed.state = FixedRequestState::Pending;
        assert!(
            !Response::FixedRequestExport {
                request: changed,
                signed_request_b64
            }
            .valid()
        );
    }

    #[test]
    fn s04_origin_reply_checks_full_reviewed_bundle_and_exact_terms() {
        let (_, Response::FixedRequestExport { request, .. }) = signed_export() else {
            unreachable!()
        };
        let reply = Response::FixedRequest { request: request.clone() };
        let command = Command::CreateFixedRequest {
            command_id: request.creation_command_id.clone(),
            payer_rule: request.payer_rule.clone(),
            asset_hex: request.asset_hex.clone(),
            amount: request.amount,
            memo: request.memo.clone(),
            valid_until: request.valid_until,
            receiving_bundle_id_hex: Some(request.receiving_bundle_id_hex),
        };
        assert!(reply.valid_for(&command));
        let mut different = serde_json::to_value(&command).unwrap();
        let reviewed_bundle = different["receiving_bundle_id_hex"].clone();
        different["receiving_bundle_id_hex"] = serde_json::Value::String("80".repeat(32));
        let changed_bundle =
            serde_json::from_slice::<Command>(&serde_json::to_vec(&different).unwrap()).unwrap();
        assert!(!reply.valid_for(&changed_bundle));
        different["receiving_bundle_id_hex"] = reviewed_bundle;
        different["memo"] = serde_json::Value::String("other terms".into());
        let changed_memo =
            serde_json::from_slice::<Command>(&serde_json::to_vec(&different).unwrap()).unwrap();
        assert!(!reply.valid_for(&changed_memo));
    }
}
