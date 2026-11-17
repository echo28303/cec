//! Exact single-Send presentation DATA, never a spending or authentication token.
//!
//! The native owner authenticates the plan, recipient destination and current
//! source before calling the constructor. This module only checks structural
//! consistency and projects those facts. There is deliberately no private-note
//! input, masking option, deserializer, quote creator or approval operation.
use crate::{
    Id, Result, WalletAdmissionPolicy, WalletError,
    fee_estimator::FeeEstimate,
    native_amounts::{Amount, Precision},
    ordinary_balances::OrdinaryBalanceCut,
    pndr_api::ServiceAllowance,
    send_plan_policy::{DeadlineChoice, FeeChoice},
    send_planning::{PlanningConstraint, SendPlanData},
};
use serde::Serialize;
use std::fmt::Write;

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
    fn new(asset_hex: String, atoms: u128, precision: u8) -> Result<Self> {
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

/// Bounded native-to-renderer DATA. The constructor is crate-private and this
/// type cannot be deserialized or supplied as consent. Full values are always
/// available, including when ordinary wallet displays use Hide Amounts.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct FinancialReviewView {
    pub source_account_hex: String,
    pub source_wallet_hex: String,
    pub command_id: String,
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
        // SendPlanData::valid owns quote hash, leg/policy, exact fee/admission,
        // context/cut, selected input counts, resource and expiry consistency.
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
        let mut warnings = vec![
            "Review DATA is not approval, dispatch, finality, protection, retrieval or spendability evidence. Explicit native approval is still required.".into(),
            "A fee offer does not guarantee inclusion or settlement time.".into(),
        ];
        if quote.fee == 0 {
            warnings
                .push("The selected exact CEC fee is zero; inclusion is not guaranteed.".into());
        }
        let admission_basis = match quote.admission {
            None => {
                warnings
                    .push("Historical NAM2 admission has no network-enforced expiration.".into());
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
        let mut unavailable_facts = vec![
            "Delivery/protection completion, recipient retrieval/reading, and recipient spendability are not established by a quote.".into(),
            "Independent service retention duration and service availability beyond the quoted allowance are unavailable in this projection.".into(),
            "Settlement time and fiat valuation are unavailable.".into(),
        ];
        if plan.estimate.is_none() {
            unavailable_facts.push("Authenticated recent market fee advice is unavailable; the exact selected fee remains as displayed.".into());
        }
        Ok(Self {
            source_account_hex: hex::encode(source_account),
            source_wallet_hex: hex::encode(plan.wallet_id),
            command_id: command_id.into(),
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
            request_valid_until: plan.request_valid_until,
            quote_valid_until: quote.valid_until,
            plan_valid_until: plan.plan_valid_until,
            service_allowance: match quote.service_allowance {
                ServiceAllowance::Covered => "Covered by quoted service allowance; this does not establish service completion.".into(),
            },
            recipient_message: quote.memo.clone(),
            message_audience: "Recipient-visible message for the exact recipient root/destination above, included in the approved payment delivery; not an owner-only annotation.".into(),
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
                writeln!(&mut text, "{}: {}", $label, $value).expect("String write")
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
        line!("Canonical quote ID", self.quote_id);
        line!("Network", hex::encode(self.cut.network));
        line!("Configuration", hex::encode(self.cut.config));
        line!("Profile", hex::encode(self.cut.profile));
        line!("Genesis", hex::encode(self.cut.genesis));
        line!("Acquisition cut", hex::encode(self.cut.cut_id));
        line!("Verified height", self.cut.verified_height);
        line!("Private scan height", self.cut.private_scan_height);
        line!("Private generation", self.cut.private_generation);
        line!("Public scan count", self.cut.public_scan_count);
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
        line!("Fixed Max selected", self.maximum);
        line!(
            "Fee choice",
            match &self.fee_choice {
                FeeChoice::Suggested => "Suggested".into(),
                FeeChoice::Zero => "Zero".into(),
                FeeChoice::Custom { atoms } => format!("Custom {atoms} CEC atoms"),
            }
        );
        line!(
            "Deadline choice",
            match &self.deadline_choice {
                DeadlineChoice::Default => "Default".into(),
                DeadlineChoice::NoExpiration => "NoExpiration".into(),
                DeadlineChoice::ThroughHeight { height } => format!("ThroughHeight {height}"),
            }
        );
        line!("Network admission basis", self.admission_basis);
        line!("Resource policy", self.resource_policy_hex);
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
        .zip(self.resource_upper_bound)
        {
            line!(format!("Resource upper bound - {label}"), value);
        }
        line!("Selected inputs", self.input_count);
        line!("Change outputs", self.change_output_count);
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
        line!("Recipient message", format!("{:?}", self.recipient_message));
        line!("Message audience", self.message_audience);
        if let Some(estimate) = &self.fee_estimate {
            // Exact bounded owner observation DATA, including its independent
            // Unix freshness clock and source/capacity/advice limitations.
            line!(
                "Fee observation details (Unix clock)",
                serde_json::to_string_pretty(estimate).expect("FeeEstimate serialization")
            );
        }
        for warning in &self.warnings {
            line!("Warning", warning);
        }
        for fact in &self.unavailable_facts {
            line!("Unavailable fact", fact);
        }
        text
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
        assert_eq!(view.debits.len(), 2);
        let text = view.render_text();
        for id in [15, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 14, 17, 18] {
            assert!(text.contains(&hex::encode([id; 32])));
        }
        assert!(text.contains("1.23456 units; 123456 atoms; precision 5"));
        assert!(text.contains("exact recipient message"));
        assert!(text.contains("Message audience: Recipient-visible"));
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
        changed = original;
        changed.precision = 1;
        assert!(review(&changed).is_err());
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
}
