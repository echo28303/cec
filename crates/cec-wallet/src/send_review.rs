//! Exact Send presentation DATA, never a spending or authentication token.
//!
//! The native owner authenticates the plan, recipient destination and current
//! source before calling the constructor. This module only checks structural
//! consistency and projects those facts. There is deliberately no private-note
//! input, masking option, deserializer, quote creator or approval operation.
use crate::{
    Id, Result, WalletAdmissionPolicy, WalletError,
    fee_estimator::{Advice, FeeEstimate},
    native_amounts::{Amount, Precision},
    ordinary_balances::OrdinaryBalanceCut,
    pndr_api::{FixedPayerRule, Quote, ServiceAllowance},
    send_plan_policy::{DeadlineChoice, FeeChoice},
    send_planning::{PlanningConstraint, SendPlanData},
};
use serde::Serialize;
use std::{collections::BTreeMap, fmt::Write};

/// Signed request details joined by the native owner to this exact Review.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct FinancialRequestReview {
    pub request_id: String,
    pub content_id: String,
    pub issuer_root_hex: String,
    pub payer_rule: FixedPayerRule,
    pub requester_memo: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl FinancialRequestReview {
    pub(crate) fn from_signed(body: &cec_crypto::pndr_contacts::FixedRequestBody) -> Result<Self> {
        Ok(Self {
            request_id: hex::encode(body.request_id),
            content_id: hex::encode(body.content_id().map_err(|_| WalletError::Request)?),
            issuer_root_hex: hex::encode(body.requester.contact_exchange_bytes()),
            payer_rule: FixedPayerRule::from_native(&body.payer_rule),
            requester_memo: std::str::from_utf8(&body.memo)
                .map_err(|_| WalletError::Request)?
                .to_owned(),
            issued_at: body.issued_at,
            expires_at: body.expires_at,
        })
    }
}

/// Full exact asset identity and quantity. Atoms and decimal units are strings;
/// no floating point, locale conversion, rounding or identity shortening occurs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReviewAmount {
    pub asset_hex: String,
    pub precision: u8,
    pub atoms: String,
    pub decimal: String,
}

impl ReviewAmount {
    pub(crate) fn new(asset_hex: String, atoms: u128, precision: u8) -> Result<Self> {
        let amount = Amount::from(cec_nam::amount::Atomic(atoms));
        let decimal = Precision::new(precision)
            .map_err(|_| WalletError::Artifact)?
            .format(amount)
            .copy;
        Ok(Self {
            asset_hex,
            precision,
            atoms: atoms.to_string(),
            decimal,
        })
    }
}

macro_rules! write_line {
    ($text:expr, $label:expr, $value:expr) => {
        writeln!($text, "{}: {}", $label, $value).expect("String write")
    };
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SendDisposition {
    Confirm,
    ReserveOnly,
}

/// Bounded native-to-renderer DATA. The constructor is crate-private and this
/// type cannot be deserialized or supplied as consent. The quote's bound values
/// remain visible when ordinary wallet displays use Hide Amounts.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct FinancialReviewView {
    pub source_account_hex: String,
    pub source_wallet_hex: String,
    pub command_id: String,
    pub disposition: SendDisposition,
    pub quote_id: String,
    pub cut: OrdinaryBalanceCut,
    pub recipient_root_hex: String,
    pub recipient_destination_hex: String,
    pub recipient_bundle_hex: String,
    pub recipient_policy_commitment_hex: String,
    pub recipient_bundle_generation: u64,
    pub sender_bundle_hex: String,
    pub sender_policy_commitment_hex: String,
    pub sender_bundle_generation: u64,
    pub payment: ReviewAmount,
    /// Includes the selected CEC fee exactly once, in canonical asset order.
    pub debits: Vec<ReviewAmount>,
    pub cec_fee: ReviewAmount,
    pub total_cec_funding: ReviewAmount,
    /// Exact change when the native quote binds it. An empty list binds no change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changes: Option<Vec<ReviewAmount>>,
    pub maximum: bool,
    pub fee_choice: FeeChoice,
    pub deadline_choice: DeadlineChoice,
    pub admission_basis: String,
    pub resource_policy_hex: String,
    /// public bytes, decode items, monetary proofs, auth signatures, state
    /// queries, nullifier writes, output appends, in the owning mapper's order.
    pub resource_upper_bound: [u64; 7],
    pub input_count: u8,
    pub change_output_count: u8,
    pub planned_at: u64,
    pub recipient_valid_until: u64,
    pub sender_valid_until: u64,
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request: Option<FinancialRequestReview>,
    pub request_valid_until: Option<u64>,
    pub quote_valid_until: u64,
    pub plan_valid_until: u64,
    pub service_allowance: String,
    pub recipient_message: String,
    pub message_audience: String,
    pub fee_estimate: Option<FeeEstimate>,
    pub warnings: Vec<String>,
    pub unavailable_facts: Vec<String>,
}

impl FinancialReviewView {
    /// Caller must supply the fresh authenticated owner result and destination,
    /// rather than a renderer's serialized plan. Validation here does not prove
    /// that provenance or satisfy RequiresCurrentSpendingReview by itself.
    pub(crate) fn from_authenticated_plan(
        source_account: Id,
        command_id: &str,
        plan: &SendPlanData,
        recipient_destination: Id,
    ) -> Result<Self> {
        if source_account == [0; 32]
            || recipient_destination == [0; 32]
            || !crate::pndr_api::hex_id(command_id, 32)
            || !plan.valid()
            || !plan.network_admission_allowed
            || plan
                .constraints
                .iter()
                .any(|constraint| *constraint != PlanningConstraint::RequiresCurrentSpendingReview)
            || (plan.requested_leg.asset_hex == hex::encode(cec_nam::note::NATIVE)
                && plan.precision != 0)
        {
            return Err(WalletError::Request);
        }
        // SendPlanData::valid checks change count, quote hash, terms, context,
        // resource bounds and expiry. Only the quote carries exact change.
        let quote = plan.quote.as_ref().ok_or(WalletError::Request)?;
        if quote.request_id.is_some() != plan.request_valid_until.is_some() {
            return Err(WalletError::Request);
        }
        let payment = &quote.legs[0].payment;
        let amount = ReviewAmount::new(
            payment.asset_hex.clone(),
            u128::from(payment.amount),
            plan.precision,
        )?;
        let debits: Vec<_> = quote
            .debits()
            .ok_or(WalletError::Arithmetic)?
            .into_iter()
            .map(|(asset, atoms)| {
                let precision = if asset == hex::encode(cec_nam::note::NATIVE) {
                    0
                } else {
                    plan.precision
                };
                ReviewAmount::new(asset, atoms, precision)
            })
            .collect::<Result<_>>()?;
        let cec = hex::encode(cec_nam::note::NATIVE);
        let cec_funding = if payment.asset_hex == cec {
            u128::from(payment.amount) + u128::from(quote.fee)
        } else {
            u128::from(quote.fee)
        };
        let changes = quote
            .reviewed_changes
            .as_ref()
            .map(|changes| {
                changes
                    .iter()
                    .map(|change| {
                        let precision = if change.asset_hex == cec {
                            0
                        } else {
                            plan.precision
                        };
                        let atoms = Amount::parse_canonical(&change.amount)
                            .map_err(|_| WalletError::Artifact)?
                            .atomic()
                            .0;
                        ReviewAmount::new(change.asset_hex.clone(), atoms, precision)
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?;
        let (admission_basis, warnings) = review_admission(quote);
        let unavailable_facts = unavailable_facts(plan.estimate.as_ref());
        Ok(Self {
            source_account_hex: hex::encode(source_account),
            source_wallet_hex: hex::encode(plan.wallet_id),
            command_id: command_id.into(),
            disposition: SendDisposition::Confirm,
            quote_id: quote.quote_id.clone(),
            cut: plan.cut.clone(),
            recipient_root_hex: payment.root_hex.clone(),
            recipient_destination_hex: hex::encode(recipient_destination),
            recipient_bundle_hex: quote.legs[0].bundle_id_hex.clone(),
            recipient_policy_commitment_hex: quote.legs[0].policy_commitment_hex.clone(),
            recipient_bundle_generation: quote.legs[0].bundle_generation,
            sender_bundle_hex: quote.sender_bundle_id_hex.clone(),
            sender_policy_commitment_hex: quote.sender_policy_commitment_hex.clone(),
            sender_bundle_generation: quote.sender_bundle_generation,
            payment: amount,
            debits,
            cec_fee: ReviewAmount::new(cec.clone(), u128::from(quote.fee), 0)?,
            total_cec_funding: ReviewAmount::new(cec, cec_funding, 0)?,
            changes,
            maximum: plan.maximum,
            fee_choice: plan.fee_choice.clone(),
            deadline_choice: plan.deadline_choice.clone(),
            admission_basis,
            resource_policy_hex: hex::encode(plan.resource_policy_id),
            resource_upper_bound: plan.resource_upper_bound,
            input_count: plan.input_count.ok_or(WalletError::Request)?,
            change_output_count: plan.change_output_count.ok_or(WalletError::Request)?,
            planned_at: plan.planned_at,
            recipient_valid_until: plan.recipient_valid_until,
            sender_valid_until: plan.sender_valid_until.ok_or(WalletError::Request)?,
            request_id: quote.request_id.clone(),
            request: None,
            request_valid_until: plan.request_valid_until,
            quote_valid_until: quote.valid_until,
            plan_valid_until: plan.plan_valid_until,
            service_allowance: service_allowance(quote.service_allowance).into(),
            recipient_message: quote.memo.clone(),
            message_audience: "Intended for the exact recipient root and destination above. This payment cannot deliver message text.".into(),
            fee_estimate: plan.estimate.clone(),
            warnings,
            unavailable_facts,
        })
    }

    /// Complete plain text review. IDs are never shortened and every monetary
    /// value includes exact decimal units, atomic units and full asset identity.
    pub fn render_text(&self) -> String {
        let mut text = String::new();
        macro_rules! line {
            ($label:expr, $value:expr) => {
                write_line!(&mut text, $label, $value)
            };
        }
        line!("Exact financial review", "native quote projection DATA");
        line!(
            "Quote origin",
            "Protected native contact-owner quote; this projection is not authority"
        );
        line!("Source account", self.source_account_hex);
        line!("Source wallet", self.source_wallet_hex);
        line!("Original command", self.command_id);
        line!(
            "Initial disposition",
            match self.disposition {
                SendDisposition::Confirm => "Confirm and publish this payment",
                SendDisposition::ReserveOnly =>
                    "Reserve only. Authorize funding restrictions, proof, protection and Reserve acquisition. Ordinary publication and any contribution require separate authority.",
            }
        );
        line!("Canonical quote ID", self.quote_id);
        render_cut(&mut text, &self.cut);
        line!("Recipient root", self.recipient_root_hex);
        line!("Recipient destination", self.recipient_destination_hex);
        line!("Recipient bundle", self.recipient_bundle_hex);
        line!(
            "Recipient policy commitment",
            self.recipient_policy_commitment_hex
        );
        line!(
            "Recipient bundle generation",
            self.recipient_bundle_generation
        );
        line!("Sender bundle", self.sender_bundle_hex);
        line!(
            "Sender policy commitment",
            self.sender_policy_commitment_hex
        );
        line!("Sender bundle generation", self.sender_bundle_generation);
        render_amount(&mut text, "Payment", &self.payment);
        for debit in &self.debits {
            render_amount(&mut text, "Total asset debit (fee included once)", debit);
        }
        render_amount(&mut text, "Exact CEC fee", &self.cec_fee);
        render_amount(&mut text, "Total CEC funding", &self.total_cec_funding);
        match self.changes.as_deref() {
            Some([]) => line!("Change amount", "None"),
            Some(changes) => {
                for change in changes {
                    render_amount(&mut text, "Change amount", change);
                }
            }
            None => {}
        }
        line!("Fixed Max selected", self.maximum);
        render_choices(&mut text, &self.fee_choice, &self.deadline_choice);
        line!("Network admission basis", self.admission_basis);
        render_resource_bounds(
            &mut text,
            &self.resource_policy_hex,
            self.resource_upper_bound,
        );
        line!("Selected inputs", self.input_count);
        let change_count_label = if self.changes.is_some() {
            "Change outputs"
        } else {
            "Estimated change outputs"
        };
        line!(change_count_label, self.change_output_count);
        line!("Receiving/service clock at planning", self.planned_at);
        line!(
            "Recipient policy expires (service clock)",
            self.recipient_valid_until
        );
        line!(
            "Sender policy expires (service clock)",
            self.sender_valid_until
        );
        line!("Request ID", self.request_id.as_deref().unwrap_or("None"));
        if let Some(request) = &self.request {
            line!("Signed request content ID", request.content_id);
            line!("Requester contact root", request.issuer_root_hex);
            line!("Request issued (service clock)", request.issued_at);
            match &request.payer_rule {
                FixedPayerRule::AnyPayer => line!("Payer rule", "Any payer"),
                FixedPayerRule::RestrictedPayer { root_hex } => {
                    line!("Intended payer contact root", root_hex)
                }
            }
        }
        line!(
            "Request expires (service clock)",
            self.request_valid_until
                .map_or_else(|| "No request expiry".into(), |v| v.to_string())
        );
        line!("Quote expires (service clock)", self.quote_valid_until);
        line!(
            "Review allowance expires (minimum service bound)",
            self.plan_valid_until
        );
        line!("Service coverage", self.service_allowance);
        let memo_label = if self.request.is_some() {
            "Signed requester memo"
        } else {
            "Recipient message"
        };
        line!(memo_label, format!("{:?}", self.recipient_message));
        line!("Message audience", self.message_audience);
        render_notices(
            &mut text,
            self.fee_estimate.as_ref(),
            &self.warnings,
            &self.unavailable_facts,
        );
        text
    }
}

/// The authenticated recipient facts that are outside the Quote wire grammar,
/// in exactly the quote's leg order.
pub(crate) struct BatchReviewLegInput {
    pub destination: Id,
    pub precision: u8,
    pub valid_until: u64,
}

pub(crate) struct BatchReviewChangeInput {
    pub asset: Id,
    pub atoms: u64,
}

pub(crate) struct BatchReviewInput<'a> {
    pub wallet_id: Id,
    pub cut: &'a OrdinaryBalanceCut,
    pub legs: &'a [BatchReviewLegInput],
    pub fee_choice: &'a FeeChoice,
    pub deadline_choice: &'a DeadlineChoice,
    pub resource_policy_id: Id,
    pub resource_upper_bound: [u64; 7],
    pub input_count: u8,
    pub change_output_count: u8,
    pub changes: &'a [BatchReviewChangeInput],
    pub planned_at: u64,
    pub sender_valid_until: u64,
    pub plan_valid_until: u64,
    pub fee_estimate: Option<&'a FeeEstimate>,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct BatchReviewLeg {
    pub recipient_root_hex: String,
    pub recipient_destination_hex: String,
    pub recipient_bundle_hex: String,
    pub recipient_policy_commitment_hex: String,
    pub recipient_bundle_generation: u64,
    pub recipient_valid_until: u64,
    pub payment: ReviewAmount,
}

/// Full review of one atomic batch transaction or one guided split part.
/// The native review handle owns publication and consent to its exact Confirm.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct BatchFinancialReviewView {
    pub source_account_hex: String,
    pub source_wallet_hex: String,
    pub command_id: String,
    pub quote_id: String,
    pub cut: OrdinaryBalanceCut,
    /// Complete canonical wire order, including independently selected policies.
    pub legs: Vec<BatchReviewLeg>,
    pub sender_bundle_hex: String,
    pub sender_policy_commitment_hex: String,
    pub sender_bundle_generation: u64,
    pub principal_totals: Vec<ReviewAmount>,
    /// Includes the selected CEC fee exactly once, in canonical asset order.
    pub debits: Vec<ReviewAmount>,
    pub cec_fee: ReviewAmount,
    pub total_cec_funding: ReviewAmount,
    pub fee_choice: FeeChoice,
    pub deadline_choice: DeadlineChoice,
    pub admission_basis: String,
    pub resource_policy_hex: String,
    /// Same term order as the single Send review.
    pub resource_upper_bound: [u64; 7],
    pub input_count: u8,
    pub change_output_count: u8,
    pub changes: Vec<ReviewAmount>,
    pub planned_at: u64,
    pub sender_valid_until: u64,
    pub quote_valid_until: u64,
    pub plan_valid_until: u64,
    pub service_allowance: String,
    pub recipient_message: String,
    pub message_audience: String,
    pub fee_estimate: Option<FeeEstimate>,
    pub warnings: Vec<String>,
    pub unavailable_facts: Vec<String>,
}

impl BatchFinancialReviewView {
    /// The native caller must obtain the inputs directly from the current owner
    /// and authenticate their association with the selected part and source.
    pub(crate) fn from_authenticated_plan(
        source_account: Id,
        command_id: &str,
        quote: &Quote,
        plan: BatchReviewInput<'_>,
    ) -> Result<Self> {
        let cut = plan.cut;
        if [
            source_account,
            plan.wallet_id,
            cut.cut_id,
            plan.resource_policy_id,
        ]
        .contains(&[0; 32])
            || !crate::pndr_api::hex_id(command_id, 32)
            || !quote.valid()
            || quote.reviewed_changes.is_some()
            || crate::pndr_contact_runtime::digest_quote(quote)? != quote.quote_id
            || quote.request_id.is_some()
            || quote.network_hex != hex::encode(cut.network)
            || quote.config_hex != hex::encode(cut.config)
            || quote.profile_hex != hex::encode(cut.profile)
            || quote.genesis_hex != hex::encode(cut.genesis)
            || cut.verified_height != cut.private_scan_height
            || plan.legs.len() != quote.legs.len()
            || plan.resource_upper_bound[0] == 0
            || plan.input_count == 0
            || usize::from(plan.input_count) > cec_nam::note::INPUTS
            || usize::from(plan.change_output_count) != plan.changes.len()
            || quote.legs.len() + plan.changes.len() > cec_nam::note::OUTPUTS
            || plan.planned_at == 0
            || plan.plan_valid_until != quote.valid_until
            || quote.valid_until <= plan.planned_at
            || quote.valid_until > plan.sender_valid_until
            || !batch_selected_terms_match(quote, &plan)
        {
            return Err(WalletError::Request);
        }
        let cec = hex::encode(cec_nam::note::NATIVE);
        let mut precision = BTreeMap::from([(cec.clone(), 0)]);
        let mut legs = Vec::with_capacity(quote.legs.len());
        for (leg, input) in quote.legs.iter().zip(plan.legs) {
            let asset = &leg.payment.asset_hex;
            if input.destination == [0; 32]
                || input.valid_until < quote.valid_until
                || precision
                    .insert(asset.clone(), input.precision)
                    .is_some_and(|p| p != input.precision)
            {
                return Err(WalletError::Request);
            }
            legs.push(BatchReviewLeg {
                recipient_root_hex: leg.payment.root_hex.clone(),
                recipient_destination_hex: hex::encode(input.destination),
                recipient_bundle_hex: leg.bundle_id_hex.clone(),
                recipient_policy_commitment_hex: leg.policy_commitment_hex.clone(),
                recipient_bundle_generation: leg.bundle_generation,
                recipient_valid_until: input.valid_until,
                payment: ReviewAmount::new(
                    asset.clone(),
                    u128::from(leg.payment.amount),
                    input.precision,
                )?,
            });
        }
        let totals = quote.debits().ok_or(WalletError::Arithmetic)?;
        let mut principal_totals = Vec::with_capacity(totals.len());
        let mut debits = Vec::with_capacity(totals.len());
        let mut cec_funding = 0;
        for (asset, atoms) in &totals {
            let digits = precision[asset];
            let mut principal = *atoms;
            if asset == &cec {
                cec_funding = *atoms;
                principal = atoms
                    .checked_sub(u128::from(quote.fee))
                    .ok_or(WalletError::Arithmetic)?;
            }
            if principal > 0 {
                principal_totals.push(ReviewAmount::new(asset.clone(), principal, digits)?);
            }
            debits.push(ReviewAmount::new(asset.clone(), *atoms, digits)?);
        }
        let mut changes = BTreeMap::new();
        for change in plan.changes {
            let asset = hex::encode(change.asset);
            if change.atoms == 0
                || !totals.iter().any(|(debited, _)| debited == &asset)
                || changes.insert(asset, change.atoms).is_some()
            {
                return Err(WalletError::Request);
            }
        }
        let changes = changes
            .into_iter()
            .map(|(asset, atoms)| {
                ReviewAmount::new(asset.clone(), u128::from(atoms), precision[&asset])
            })
            .collect::<Result<_>>()?;
        let (admission_basis, warnings) = review_admission(quote);
        Ok(Self {
            source_account_hex: hex::encode(source_account),
            source_wallet_hex: hex::encode(plan.wallet_id),
            command_id: command_id.into(),
            quote_id: quote.quote_id.clone(),
            cut: cut.clone(),
            legs,
            sender_bundle_hex: quote.sender_bundle_id_hex.clone(),
            sender_policy_commitment_hex: quote.sender_policy_commitment_hex.clone(),
            sender_bundle_generation: quote.sender_bundle_generation,
            principal_totals,
            debits,
            cec_fee: ReviewAmount::new(cec.clone(), u128::from(quote.fee), 0)?,
            total_cec_funding: ReviewAmount::new(cec, cec_funding, 0)?,
            fee_choice: plan.fee_choice.clone(),
            deadline_choice: plan.deadline_choice.clone(),
            admission_basis,
            resource_policy_hex: hex::encode(plan.resource_policy_id),
            resource_upper_bound: plan.resource_upper_bound,
            input_count: plan.input_count,
            change_output_count: plan.change_output_count,
            changes,
            planned_at: plan.planned_at,
            sender_valid_until: plan.sender_valid_until,
            quote_valid_until: quote.valid_until,
            plan_valid_until: plan.plan_valid_until,
            service_allowance: service_allowance(quote.service_allowance).into(),
            recipient_message: quote.memo.clone(),
            message_audience: "Intended for every exact recipient root and destination above. This payment cannot deliver message text.".into(),
            fee_estimate: plan.fee_estimate.cloned(),
            warnings,
            unavailable_facts: unavailable_facts(plan.fee_estimate),
        })
    }

    /// Exact display with all terms and individual recipient policies expanded.
    pub fn render_text(&self) -> String {
        let mut text = String::new();
        macro_rules! line {
            ($label:expr, $value:expr) => {
                write_line!(&mut text, $label, $value)
            };
        }
        line!("Exact financial review", "one native batch transaction");
        line!("Source account", self.source_account_hex);
        line!("Source wallet", self.source_wallet_hex);
        line!("Original command", self.command_id);
        line!("Canonical quote ID", self.quote_id);
        render_cut(&mut text, &self.cut);
        for (index, leg) in self.legs.iter().enumerate() {
            line!("Payment leg", index + 1);
            line!("Recipient root", leg.recipient_root_hex);
            line!("Recipient destination", leg.recipient_destination_hex);
            line!("Recipient bundle", leg.recipient_bundle_hex);
            line!(
                "Recipient policy commitment",
                leg.recipient_policy_commitment_hex
            );
            line!(
                "Recipient bundle generation",
                leg.recipient_bundle_generation
            );
            line!(
                "Recipient policy expires (service clock)",
                leg.recipient_valid_until
            );
            render_amount(&mut text, "Payment", &leg.payment);
        }
        line!("Sender bundle", self.sender_bundle_hex);
        line!(
            "Sender policy commitment",
            self.sender_policy_commitment_hex
        );
        line!("Sender bundle generation", self.sender_bundle_generation);
        for amount in &self.principal_totals {
            render_amount(&mut text, "Total recipient principal", amount);
        }
        for debit in &self.debits {
            render_amount(&mut text, "Total asset debit (fee included once)", debit);
        }
        render_amount(&mut text, "Exact CEC fee", &self.cec_fee);
        render_amount(&mut text, "Total CEC funding", &self.total_cec_funding);
        render_choices(&mut text, &self.fee_choice, &self.deadline_choice);
        line!("Network admission basis", self.admission_basis);
        render_resource_bounds(
            &mut text,
            &self.resource_policy_hex,
            self.resource_upper_bound,
        );
        line!("Selected inputs", self.input_count);
        line!("Change outputs", self.change_output_count);
        for change in &self.changes {
            render_amount(&mut text, "Change to source wallet", change);
        }
        line!("Receiving/service clock at planning", self.planned_at);
        line!(
            "Sender policy expires (service clock)",
            self.sender_valid_until
        );
        line!("Quote expires (service clock)", self.quote_valid_until);
        line!(
            "Review allowance expires (minimum service bound)",
            self.plan_valid_until
        );
        line!("Service coverage", self.service_allowance);
        line!(
            "Recipient message",
            format_args!("{:?}", self.recipient_message)
        );
        line!("Message audience", self.message_audience);
        render_notices(
            &mut text,
            self.fee_estimate.as_ref(),
            &self.warnings,
            &self.unavailable_facts,
        );
        text
    }
}

fn batch_selected_terms_match(quote: &Quote, plan: &BatchReviewInput<'_>) -> bool {
    if plan.fee_estimate.is_some_and(|estimate| {
        !estimate.valid() || estimate.policy_id_hex != hex::encode(plan.resource_policy_id)
    }) {
        return false;
    }
    let fee_matches = match plan.fee_choice {
        FeeChoice::Zero => quote.fee == 0,
        FeeChoice::Custom { atoms } => atoms == &quote.fee.to_string(),
        FeeChoice::Suggested => matches!(
            plan.fee_estimate.map(|estimate| &estimate.advice),
            Some(Advice::Recent { suggested_fee, .. }) if suggested_fee == &quote.fee.to_string()
        ),
    };
    fee_matches
        && match (plan.deadline_choice, quote.admission) {
            (DeadlineChoice::NoExpiration, None | Some(WalletAdmissionPolicy::NoExpiration)) => {
                true
            }
            (
                DeadlineChoice::ThroughHeight { height },
                Some(WalletAdmissionPolicy::ThroughHeight(bound)),
            ) => height == &bound.to_string() && bound > plan.cut.verified_height,
            _ => false,
        }
}

fn review_admission(quote: &Quote) -> (String, Vec<String>) {
    let mut warnings = vec![
        "Review DATA is not approval, dispatch, finality, protection, retrieval or spendability evidence. Explicit native approval is still required.".into(),
        "A fee offer does not guarantee inclusion or settlement time.".into(),
    ];
    if quote.fee == 0 {
        warnings.push("The selected exact CEC fee is zero; inclusion is not guaranteed.".into());
    }
    let basis = match quote.admission {
        None => {
            warnings.push("Historical NAM2 admission has no network-enforced expiration.".into());
            "Historical NAM2 grammar: no network-enforced expiration; selected authenticated descriptor/context and verified cut are the basis.".into()
        }
        Some(WalletAdmissionPolicy::NoExpiration) => {
            warnings.push("Network admission has no expiration.".into());
            "NAM3 NoExpiration, bound by the canonical quote; selected authenticated descriptor/context and verified cut are the basis.".into()
        }
        Some(WalletAdmissionPolicy::ThroughHeight(height)) => format!(
            "NAM3 ThroughHeight {height} (inclusive committed height), bound by the canonical quote; selected authenticated descriptor/context and verified cut are the basis. This is admission expiry, not a settlement deadline."
        ),
    };
    (basis, warnings)
}

fn service_allowance(allowance: ServiceAllowance) -> &'static str {
    match allowance {
        ServiceAllowance::Covered => {
            "Covered by quoted service allowance; this does not establish service completion."
        }
    }
}

fn unavailable_facts(estimate: Option<&FeeEstimate>) -> Vec<String> {
    let mut facts = vec![
        "Delivery/protection completion, recipient retrieval/reading, and recipient spendability are not established by a quote.".into(),
        "Independent service retention duration and service availability beyond the quoted allowance are unavailable in this projection.".into(),
        "Settlement time and fiat valuation are unavailable.".into(),
    ];
    if estimate.is_none() {
        facts.push("Authenticated recent market fee advice is unavailable; the exact selected fee remains as displayed.".into());
    }
    facts
}

fn render_cut(text: &mut String, cut: &OrdinaryBalanceCut) {
    write_line!(text, "Network", hex::encode(cut.network));
    write_line!(text, "Configuration", hex::encode(cut.config));
    write_line!(text, "Profile", hex::encode(cut.profile));
    write_line!(text, "Genesis", hex::encode(cut.genesis));
    write_line!(text, "Acquisition cut", hex::encode(cut.cut_id));
    write_line!(text, "Verified height", cut.verified_height);
    write_line!(text, "Private scan height", cut.private_scan_height);
    write_line!(text, "Private generation", cut.private_generation);
    write_line!(text, "Public scan count", cut.public_scan_count);
}

fn render_choices(text: &mut String, fee: &FeeChoice, deadline: &DeadlineChoice) {
    write_line!(
        text,
        "Fee choice",
        match fee {
            FeeChoice::Suggested => "Suggested".into(),
            FeeChoice::Zero => "Zero".into(),
            FeeChoice::Custom { atoms } => format!("Custom {atoms} CEC atoms"),
        }
    );
    write_line!(
        text,
        "Deadline choice",
        match deadline {
            DeadlineChoice::Default => "Default".into(),
            DeadlineChoice::NoExpiration => "NoExpiration".into(),
            DeadlineChoice::ThroughHeight { height } => format!("ThroughHeight {height}"),
        }
    );
}

fn render_resource_bounds(text: &mut String, policy: &str, bounds: [u64; 7]) {
    write_line!(text, "Resource policy", policy);
    for (label, value) in [
        "Public bytes",
        "Decode items",
        "Monetary proofs",
        "Authorization signatures",
        "State queries",
        "Nullifier writes",
        "Output appends",
    ]
    .iter()
    .zip(bounds)
    {
        write_line!(text, format_args!("Resource upper bound - {label}"), value);
    }
}

fn render_notices(
    text: &mut String,
    estimate: Option<&FeeEstimate>,
    warnings: &[String],
    unavailable_facts: &[String],
) {
    if let Some(estimate) = estimate {
        write_line!(
            text,
            "Fee observation details (Unix clock)",
            serde_json::to_string_pretty(estimate).expect("FeeEstimate serialization")
        );
    }
    for warning in warnings {
        write_line!(text, "Warning", warning);
    }
    for fact in unavailable_facts {
        write_line!(text, "Unavailable fact", fact);
    }
}

fn render_amount(text: &mut String, label: &str, amount: &ReviewAmount) {
    writeln!(
        text,
        "{label}: {} units; {} atoms; precision {}; asset {}",
        amount.decimal, amount.atoms, amount.precision, amount.asset_hex
    )
    .expect("String write");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        fee_estimator::AssetAmount,
        pndr_api::{PaymentLeg, Quote, QuoteLeg},
        send_plan_policy::{Availability, SelectedAdmission, SelectedFee},
    };

    // Synthetic DATA only, not authentication, native consent or payment PASS.
    fn plan(asset: Id, precision: u8) -> SendPlanData {
        let payment = PaymentLeg {
            root_hex: hex::encode([7; 32]),
            asset_hex: hex::encode(asset),
            amount: 123456,
        };
        let recipient = QuoteLeg {
            payment: payment.clone(),
            bundle_id_hex: hex::encode([8; 32]),
            policy_commitment_hex: hex::encode([9; 32]),
            bundle_generation: 3,
        };
        let changes = vec![AssetAmount {
            asset_hex: hex::encode(asset),
            amount: "2345".into(),
        }];
        let mut quote = Quote {
            admission: Some(WalletAdmissionPolicy::NoExpiration),
            quote_id: hex::encode([1; 32]),
            legs: vec![recipient.clone()],
            sender_bundle_id_hex: hex::encode([10; 32]),
            sender_policy_commitment_hex: hex::encode([11; 32]),
            sender_bundle_generation: 4,
            network_hex: hex::encode([3; 32]),
            config_hex: hex::encode([4; 32]),
            profile_hex: hex::encode([5; 32]),
            genesis_hex: hex::encode([6; 32]),
            fee: 7,
            memo: "exact recipient message".into(),
            request_id: None,
            valid_until: 1300,
            service_allowance: ServiceAllowance::Covered,
            reviewed_changes: Some(changes),
        };
        quote.quote_id = crate::pndr_contact_runtime::digest_quote(&quote).unwrap();
        SendPlanData {
            wallet_id: [1; 32],
            cut: OrdinaryBalanceCut {
                cut_id: [2; 32],
                network: [3; 32],
                config: [4; 32],
                profile: [5; 32],
                genesis: [6; 32],
                verified_height: 10,
                private_scan_height: 10,
                private_generation: 20,
                public_scan_count: 30,
            },
            planned_at: 1000,
            requested_leg: payment,
            recipient,
            recipient_valid_until: 2000,
            sender_valid_until: Some(2500),
            request_valid_until: None,
            baseline_quote_valid_until: Some(1300),
            plan_valid_until: 1300,
            precision,
            resource_upper_bound: [100, 1, 2, 3, 4, 5, 6],
            resource_policy_id: [14; 32],
            network_admission_allowed: true,
            amount: Some("123456".into()),
            maximum: false,
            fee_choice: FeeChoice::Custom { atoms: "7".into() },
            deadline_choice: DeadlineChoice::NoExpiration,
            fee: Availability::Available {
                value: SelectedFee {
                    choice: FeeChoice::Custom { atoms: "7".into() },
                    atoms: "7".into(),
                },
            },
            admission: Availability::Available {
                value: SelectedAdmission {
                    choice: DeadlineChoice::NoExpiration,
                    wire: Some(WalletAdmissionPolicy::NoExpiration),
                },
            },
            estimate: None,
            quote: Some(quote),
            cec_fee_advice: None,
            input_count: Some(2),
            change_output_count: Some(1),
            constraints: vec![PlanningConstraint::RequiresCurrentSpendingReview],
        }
    }

    fn review(plan: &SendPlanData) -> Result<FinancialReviewView> {
        FinancialReviewView::from_authenticated_plan(
            [15; 32],
            &hex::encode([16; 16]),
            plan,
            [17; 32],
        )
    }

    #[test]
    fn full_identity_exact_decimal_and_cec_funding_are_rendered() {
        let plan = plan([18; 32], 5);
        assert!(plan.valid());
        let view = review(&plan).unwrap();
        assert_eq!(view.payment.decimal, "1.23456");
        assert_eq!(view.total_cec_funding.atoms, "7");
        assert_eq!(view.changes.as_ref().unwrap()[0].decimal, "0.02345");
        assert_eq!(view.debits.len(), 2);
        let text = view.render_text();
        for id in [15, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 14, 17, 18] {
            assert!(text.contains(&hex::encode([id; 32])));
        }
        assert!(text.contains("1.23456 units; 123456 atoms; precision 5"));
        assert!(text.contains("exact recipient message"));
        assert!(text.contains("Message audience: Intended for the exact recipient"));
        assert!(text.contains("This payment cannot deliver message text."));
        assert!(text.contains("1300"));
        assert!(text.contains("2500"));
        assert!(text.contains("2000"));
    }

    #[test]
    fn native_debit_includes_fee_once_and_serialized_schema_has_no_private_note() {
        let view = review(&plan(cec_nam::note::NATIVE, 0)).unwrap();
        assert_eq!(view.debits.len(), 1);
        assert_eq!(view.debits[0].atoms, "123463");
        assert_eq!(view.total_cec_funding.atoms, "123463");
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["payment"]["atoms"], "123456");
        assert_eq!(json["cec_fee"]["atoms"], "7");
        assert_eq!(json["changes"][0]["atoms"], "2345");
        assert!(!json.to_string().contains("private_note"));
        assert!(!json.to_string().contains("hide_amounts"));
    }

    #[test]
    fn quote_hash_and_plan_drift_refuse() {
        let original = plan(cec_nam::note::NATIVE, 0);
        let mut changed = original.clone();
        changed.quote.as_mut().unwrap().memo.push('!');
        assert!(review(&changed).is_err());
        changed = original.clone();
        changed.quote.as_mut().unwrap().fee += 1;
        let quote = changed.quote.as_mut().unwrap();
        quote.quote_id = crate::pndr_contact_runtime::digest_quote(quote).unwrap();
        assert!(review(&changed).is_err());
        changed = original.clone();
        changed.cut.profile[0] ^= 1;
        assert!(review(&changed).is_err());
        changed = original.clone();
        changed.change_output_count = Some(2);
        assert!(review(&changed).is_err());
        assert!(!original.same_fixed_plan(&changed));
        changed = original;
        changed.precision = 1;
        assert!(review(&changed).is_err());
    }

    #[test]
    fn recapture_requires_exact_change_and_canonical_quote_hash() {
        let original = plan(cec_nam::note::NATIVE, 0);
        let mut request = crate::send_planning::SendPlanRequest {
            leg: original.requested_leg.clone(),
            memo: original.quote.as_ref().unwrap().memo.clone(),
            request_id: None,
            fee_choice: original.fee_choice.clone(),
            deadline_choice: original.deadline_choice.clone(),
            maximum: false,
            expected_cut: Some(original.cut.clone()),
            previous_quote: original.quote.clone(),
        };
        assert!(original.valid_for(&request));

        let mut changed = original.clone();
        let quote = changed.quote.as_mut().unwrap();
        quote.reviewed_changes.as_mut().unwrap()[0].amount = "2346".into();
        assert!(!changed.valid());
        let quote = changed.quote.as_mut().unwrap();
        quote.quote_id = crate::pndr_contact_runtime::digest_quote(quote).unwrap();
        assert!(changed.valid());
        assert!(!changed.valid_for(&request));

        let old = request.previous_quote.as_mut().unwrap();
        old.reviewed_changes = None;
        old.quote_id = crate::pndr_contact_runtime::digest_quote(old).unwrap();
        assert!(request.valid());
        assert!(!original.valid_for(&request));

        let mut legacy = original.clone();
        legacy.quote = request.previous_quote.clone();
        assert!(legacy.valid_for(&request));
        assert!(!original.same_fixed_plan(&legacy));
    }

    #[test]
    fn review_distinguishes_legacy_change_estimate_from_bound_no_change() {
        let mut plan = plan(cec_nam::note::NATIVE, 0);
        let quote = plan.quote.as_mut().unwrap();
        quote.reviewed_changes = None;
        quote.quote_id = crate::pndr_contact_runtime::digest_quote(quote).unwrap();

        let legacy = review(&plan).unwrap();
        assert!(legacy.changes.is_none());
        assert!(
            serde_json::to_value(&legacy)
                .unwrap()
                .get("changes")
                .is_none()
        );
        let text = legacy.render_text();
        assert!(!text.contains("Change amount"));
        assert!(text.contains("Estimated change outputs: 1"));

        let legacy_bytes = serde_json::to_vec(&plan).unwrap();
        let legacy_data: serde_json::Value = serde_json::from_slice(&legacy_bytes).unwrap();
        assert!(legacy_data.get("changes").is_none());
        assert!(legacy_data["quote"].get("reviewed_changes").is_none());
        assert_eq!(legacy_data["change_output_count"], serde_json::json!(1));
        let legacy_plan: SendPlanData = serde_json::from_slice(&legacy_bytes).unwrap();
        assert!(review(&legacy_plan).is_ok());
        assert_eq!(serde_json::to_vec(&legacy_plan).unwrap(), legacy_bytes);

        plan.change_output_count = Some(0);
        let quote = plan.quote.as_mut().unwrap();
        quote.reviewed_changes = Some(Vec::new());
        quote.quote_id = crate::pndr_contact_runtime::digest_quote(quote).unwrap();

        let exact = review(&plan).unwrap();
        assert_eq!(exact.changes, Some(Vec::new()));
        assert_eq!(
            serde_json::to_value(&exact).unwrap()["changes"],
            serde_json::json!([])
        );
        let text = exact.render_text();
        assert!(text.contains("Change amount: None"));
        assert!(text.contains("Change outputs: 0"));
        assert!(!text.contains("Estimated change outputs"));
    }

    #[test]
    fn reviewed_change_wire_distinguishes_zero_from_historical_absence() {
        let original = plan([18; 32], 5);
        let mut quote = original.quote.unwrap();
        quote.admission = None;
        quote.reviewed_changes = None;
        quote.quote_id = crate::pndr_contact_runtime::digest_quote(&quote).unwrap();
        assert_eq!(
            quote.quote_id,
            "4ec44b2ffee07fc277ac7b8ed205bb5230e538c51c3c0ee16f825f023fea202c"
        );
        let legacy = serde_json::to_vec(&quote).unwrap();
        let recovered: Quote = serde_json::from_slice(&legacy).unwrap();
        assert!(recovered == quote && recovered.valid());
        assert_eq!(serde_json::to_vec(&recovered).unwrap(), legacy);
        assert!(
            serde_json::to_value(&recovered)
                .unwrap()
                .get("reviewed_changes")
                .is_none()
        );

        quote.reviewed_changes = Some(Vec::new());
        assert!(quote.valid());
        assert_eq!(
            serde_json::to_value(&quote).unwrap()["reviewed_changes"],
            serde_json::json!([])
        );
        assert_ne!(
            crate::pndr_contact_runtime::digest_quote(&quote).unwrap(),
            recovered.quote_id
        );
    }

    #[test]
    fn reviewed_change_requires_ordered_positive_atoms_for_permitted_assets() {
        let original = plan([18; 32], 5);
        let mut quote = original.quote.unwrap();
        let change = AssetAmount {
            asset_hex: hex::encode(cec_nam::note::NATIVE),
            amount: u64::MAX.to_string(),
        };
        quote.reviewed_changes.as_mut().unwrap().insert(0, change);
        assert!(quote.valid());
        let mut changed = quote.clone();
        changed.fee = 0;
        assert!(!changed.valid());
        let mut changed = quote.clone();
        changed.reviewed_changes.as_mut().unwrap().reverse();
        assert!(!changed.valid());
        let mut changed = quote.clone();
        changed.reviewed_changes.as_mut().unwrap()[1].asset_hex =
            hex::encode(cec_nam::note::NATIVE);
        assert!(!changed.valid());
        let mut changed = quote.clone();
        changed.reviewed_changes.as_mut().unwrap()[1].asset_hex = hex::encode([19; 32]);
        assert!(!changed.valid());
        for amount in ["0", "01", "18446744073709551616"] {
            let mut changed = quote.clone();
            changed.reviewed_changes.as_mut().unwrap()[1].amount = amount.into();
            assert!(!changed.valid());
        }
    }

    #[test]
    fn absent_quote_network_or_unresolved_constraint_refuse() {
        let original = plan(cec_nam::note::NATIVE, 0);
        let mut changed = original.clone();
        changed.quote = None;
        assert!(review(&changed).is_err());
        changed = original.clone();
        changed.network_admission_allowed = false;
        changed
            .constraints
            .push(PlanningConstraint::NetworkAdmissionUnavailable);
        assert!(review(&changed).is_err());
        changed = original.clone();
        changed
            .constraints
            .push(PlanningConstraint::RequiresConsolidation);
        assert!(review(&changed).is_err());
        assert!(
            FinancialReviewView::from_authenticated_plan(
                [0; 32],
                &hex::encode([16; 16]),
                &original,
                [17; 32]
            )
            .is_err()
        );
        assert!(
            FinancialReviewView::from_authenticated_plan([15; 32], "invalid", &original, [17; 32])
                .is_err()
        );
    }

    fn mixed_quote() -> (SendPlanData, Quote) {
        let plan = plan(cec_nam::note::NATIVE, 0);
        let mut quote = plan.quote.clone().unwrap();
        quote.reviewed_changes = None;
        let mut token = quote.legs[0].clone();
        token.payment.root_hex = hex::encode([21; 32]);
        token.payment.asset_hex = hex::encode([18; 32]);
        token.payment.amount = u64::MAX;
        token.bundle_id_hex = hex::encode([22; 32]);
        token.policy_commitment_hex = hex::encode([23; 32]);
        token.bundle_generation = 7;
        quote.legs.push(token.clone());
        token.payment.root_hex = hex::encode([25; 32]);
        token.bundle_id_hex = hex::encode([26; 32]);
        token.policy_commitment_hex = hex::encode([27; 32]);
        quote.legs.push(token);
        quote.quote_id = crate::pndr_contact_runtime::digest_quote(&quote).unwrap();
        (plan, quote)
    }

    #[test]
    fn batch_review_preserves_order_exact_terms_wide_totals_and_change() {
        let (plan, mut quote) = mixed_quote();
        let mut legs = [
            BatchReviewLegInput {
                destination: [17; 32],
                precision: 0,
                valid_until: 1400,
            },
            BatchReviewLegInput {
                destination: [24; 32],
                precision: 5,
                valid_until: 1500,
            },
            BatchReviewLegInput {
                destination: [28; 32],
                precision: 5,
                valid_until: 1600,
            },
        ];
        let changes = [BatchReviewChangeInput {
            asset: [18; 32],
            atoms: 4242,
        }];
        let review = |quote: &Quote, legs: &[BatchReviewLegInput]| {
            BatchFinancialReviewView::from_authenticated_plan(
                [15; 32],
                &hex::encode([16; 16]),
                quote,
                BatchReviewInput {
                    wallet_id: plan.wallet_id,
                    cut: &plan.cut,
                    legs,
                    fee_choice: &plan.fee_choice,
                    deadline_choice: &plan.deadline_choice,
                    resource_policy_id: plan.resource_policy_id,
                    resource_upper_bound: plan.resource_upper_bound,
                    input_count: 3,
                    change_output_count: 1,
                    changes: &changes,
                    planned_at: plan.planned_at,
                    sender_valid_until: plan.sender_valid_until.unwrap(),
                    plan_valid_until: plan.plan_valid_until,
                    fee_estimate: None,
                },
            )
        };
        let view = review(&quote, &legs).unwrap();
        let token_total = (u128::from(u64::MAX) * 2).to_string();
        assert_eq!(view.legs.len(), 3);
        assert_eq!(view.legs[1].recipient_root_hex, hex::encode([21; 32]));
        assert_eq!(
            view.legs[2].recipient_destination_hex,
            hex::encode([28; 32])
        );
        assert_eq!(
            view.legs[2].recipient_policy_commitment_hex,
            hex::encode([27; 32])
        );
        assert_eq!(view.legs[2].payment.atoms, u64::MAX.to_string());
        assert_eq!(view.principal_totals[0].atoms, "123456");
        assert_eq!(view.principal_totals[1].atoms, token_total);
        assert_eq!(view.debits[0].atoms, "123463");
        assert_eq!(view.debits[1].atoms, token_total);
        assert_eq!(view.cec_fee.atoms, "7");
        assert_eq!(view.total_cec_funding.atoms, "123463");
        assert_eq!(view.changes[0].decimal, "0.04242");
        let text = view.render_text();
        assert!(text.contains("exact recipient message"));
        assert!(text.contains("Message audience: Intended for every exact recipient"));
        assert!(text.contains("This payment cannot deliver message text."));
        assert!(text.contains("0.04242 units; 4242 atoms; precision 5"));
        assert!(text.contains(&hex::encode([27; 32])));
        assert!(text.contains("Recipient policy expires (service clock): 1600"));
        assert!(
            !serde_json::to_string(&view)
                .unwrap()
                .contains("private_note")
        );

        legs[2].precision = 4;
        assert!(review(&quote, &legs).is_err());
        legs[2].precision = 5;
        legs[2].valid_until = 1299;
        assert!(review(&quote, &legs).is_err());
        legs[2].valid_until = 1600;
        quote.fee += 1;
        quote.quote_id = crate::pndr_contact_runtime::digest_quote(&quote).unwrap();
        assert!(review(&quote, &legs).is_err());
    }

    #[test]
    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    fn batch_original_read_validates_full_confirm_available_facts() {
        use crate::{
            native_session_operation_review::observed_confirm_operation,
            pndr_api::{
                ActivityDirection, ActivityItem, Command, DeliveryState, DisplayState,
                FinancialState, Freshness, InitialProtection, ProtectionState, Response,
                SenderIdentity,
            },
            runtime_ipc::{ResponseCode, ResponseStatus, RuntimeResponse, TypedRuntimeCommand},
        };
        let (_, quote) = mixed_quote();
        let command_id = hex::encode([16; 16]);
        let query = TypedRuntimeCommand::ContactPayment {
            operation: Command::Query {
                command_id: command_id.clone(),
            },
        };
        let activity = ActivityItem {
            original_request_sha256_hex: None,
            activity_id: format!("outgoing:{command_id}"),
            direction: ActivityDirection::Outgoing,
            command_id: Some(command_id.clone()),
            sender_identity: SenderIdentity::Unverified,
            transaction_id_hex: Some(hex::encode([40; 32])),
            legs: quote.payments(),
            supply: None,
            contribution: None,
            reserve_only: false,
            fee: Some(quote.fee),
            request_id: None,
            financial: FinancialState::VerifiedFinal,
            delivery: DeliveryState::Protected,
            protection: ProtectionState::Protected,
            initial_protection: InitialProtection::Established,
            display: DisplayState::Sent,
            freshness: Freshness::Current,
            verified_height: 13,
        };
        let original = Command::Confirm {
            command_id: command_id.clone(),
            quote,
        };
        let reply = |operation: ActivityItem| {
            let mut response = RuntimeResponse::new(ResponseStatus::Observed);
            response.command_id = Some(command_id.clone());
            response.contact_payment = Some(Response::Operation { operation });
            response
        };
        let exact = reply(activity.clone());
        assert!(
            observed_confirm_operation(&original, &exact)
                .unwrap()
                .is_some()
        );

        let mut changed_legs = activity.clone();
        changed_legs.legs.swap(0, 1);
        let mut changed_fee = activity.clone();
        changed_fee.fee = Some(8);
        let mut changed_request = activity.clone();
        changed_request.request_id = Some(hex::encode([45; 32]));
        let mut changed_kind = activity.clone();
        changed_kind.reserve_only = true;
        for changed in [changed_legs, changed_fee, changed_request, changed_kind] {
            let response = reply(changed);
            assert!(response.valid_for(&query));
            assert!(observed_confirm_operation(&original, &response).is_err());
        }
        let refused = RuntimeResponse::refused(ResponseCode::RuntimeRefused);
        assert!(
            observed_confirm_operation(&original, &refused)
                .unwrap()
                .is_none()
        );
    }
}
