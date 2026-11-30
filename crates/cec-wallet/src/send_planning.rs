//! Non-spending composition of the existing receiving, fee and input owners.
//! Wire results are DATA. They are never accepted back as approval or authority.
use crate::{
    Id, Result, WalletError,
    fee_estimator::{AssetAmount, FeeEstimate},
    native_amounts::{Amount, Denomination},
    ordinary_balances::OrdinaryBalanceCut,
    pndr_api::{Command, PaymentLeg, Quote, QuoteLeg, debit_totals},
    pndr_contact_runtime::{ContactRuntime, digest_quote},
    pndr_owner_services::PndrOwnerServices,
    send_plan_policy::{
        Availability, DeadlineChoice, FeeChoice, SelectedAdmission, SelectedFee, bind_quote,
        select_admission, select_fee,
    },
    wallet_v2::WalletV2,
};
use cec_abci::incremental::VerifiedIncremental;
use serde::{Deserialize, Serialize};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

mod batch;
pub(crate) use batch::plan_batch_send;
pub use batch::{
    BatchAssessment, BatchChange, BatchPartPlan, BatchRecipientPlan, BatchSendPlanData,
    BatchSendPlanRequest, BatchServiceBasis, MAX_BATCH_SEND_LEGS,
};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendPlanRequest {
    pub leg: PaymentLeg,
    pub memo: String,
    pub request_id: Option<String>,
    pub fee_choice: FeeChoice,
    pub deadline_choice: DeadlineChoice,
    pub maximum: bool,
    pub expected_cut: Option<OrdinaryBalanceCut>,
    pub previous_quote: Option<Quote>,
}
impl SendPlanRequest {
    pub fn valid(&self) -> bool {
        (Command::Quote {
            legs: vec![self.leg.clone()],
            memo: self.memo.clone(),
            request_id: self.request_id.clone(),
            fee: 0,
        })
        .valid()
            && !(self.maximum && self.request_id.is_some())
            && match &self.fee_choice {
                FeeChoice::Custom { atoms } => atoms.len() <= 39,
                _ => true,
            }
            && match &self.deadline_choice {
                DeadlineChoice::ThroughHeight { height } => height.len() <= 39,
                _ => true,
            }
            && self.previous_quote.as_ref().is_none_or(Quote::valid)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanningConstraint {
    /// A provisional selection never establishes final financial authority.
    RequiresCurrentSpendingReview,
    FeeUnavailable,
    AdmissionUnavailable,
    InputsUnavailable,
    InsufficientEligibleInputs,
    InsufficientCecFeeInputs,
    RequiresConsolidation,
    MaximumUnavailable,
    ResourceCapacityUnavailable,
    NetworkAdmissionUnavailable,
    SenderPolicyUnavailable,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendPlanData {
    pub wallet_id: Id,
    pub cut: OrdinaryBalanceCut,
    /// Receiving/service clock only. Estimator timestamps retain real Unix time.
    pub planned_at: u64,
    pub requested_leg: PaymentLeg,
    /// Actual accepted current signed receiving policy, including its generation.
    pub recipient: QuoteLeg,
    pub recipient_valid_until: u64,
    pub sender_valid_until: Option<u64>,
    pub request_valid_until: Option<u64>,
    /// Service-clock quote allowance, independent of chain admission. No
    /// available financial quote is implied when `quote` is absent.
    pub baseline_quote_valid_until: Option<u64>,
    /// Minimum of authenticated signed-policy/request bounds and any actual
    /// quote expiry. Missing sender policy never creates a quote allowance.
    pub plan_valid_until: u64,
    pub precision: u8,
    /// Existing native Transfer mapper's conservative enclosing resource bound.
    pub resource_upper_bound: [u64; 7],
    pub resource_policy_id: Id,
    /// Profile admission is distinct from genuine retained-cut note selection.
    pub network_admission_allowed: bool,
    /// None means no Max was established. An exact requested amount can remain
    /// visible when its input selection is unavailable; counts/quote stay absent.
    pub amount: Option<String>,
    pub maximum: bool,
    pub fee_choice: FeeChoice,
    pub deadline_choice: DeadlineChoice,
    pub fee: Availability<SelectedFee>,
    pub admission: Availability<SelectedAdmission>,
    pub estimate: Option<FeeEstimate>,
    pub quote: Option<Quote>,
    /// Existing W11 arithmetic advice over the same authenticated input scan.
    /// This aggregate may exceed the shared selectable input capacity.
    pub cec_fee_advice: Option<crate::holding_advice::CecFeeAdvice>,
    pub input_count: Option<u8>,
    pub change_output_count: Option<u8>,
    /// Exact amounts returned by the owning selector at this cut.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<AssetAmount>,
    pub constraints: Vec<PlanningConstraint>,
}
impl SendPlanData {
    /// Structural DATA validation, never authentication of the returned scope.
    pub fn valid(&self) -> bool {
        self.valid_for(&SendPlanRequest {
            leg: self.requested_leg.clone(),
            memo: self
                .quote
                .as_ref()
                .map_or_else(String::new, |q| q.memo.clone()),
            request_id: self.quote.as_ref().and_then(|q| q.request_id.clone()),
            fee_choice: self.fee_choice.clone(),
            deadline_choice: self.deadline_choice.clone(),
            maximum: self.maximum,
            expected_cut: None,
            previous_quote: None,
        })
    }

    /// Strict response/request consistency, never authentication of wire DATA.
    pub fn valid_for(&self, request: &SendPlanRequest) -> bool {
        if !request.valid()
            || self.wallet_id == [0; 32]
            || self.cut.cut_id == [0; 32]
            || self.cut.private_scan_height != self.cut.verified_height
            || request
                .expected_cut
                .as_ref()
                .is_some_and(|c| c != &self.cut)
            || self.planned_at == 0
            || self.recipient_valid_until <= self.planned_at
            || self
                .sender_valid_until
                .is_some_and(|until| until <= self.planned_at)
            || self
                .request_valid_until
                .is_some_and(|until| until <= self.planned_at)
            || self
                .baseline_quote_valid_until
                .is_some_and(|until| until <= self.planned_at)
            || self.plan_valid_until <= self.planned_at
            || self.plan_valid_until
                != self
                    .recipient_valid_until
                    .min(self.sender_valid_until.unwrap_or(u64::MAX))
                    .min(self.request_valid_until.unwrap_or(u64::MAX))
                    .min(self.baseline_quote_valid_until.unwrap_or(u64::MAX))
            || self.sender_valid_until.is_some() != self.baseline_quote_valid_until.is_some()
            || self.sender_valid_until.is_some()
                == self
                    .constraints
                    .contains(&PlanningConstraint::SenderPolicyUnavailable)
            || self.requested_leg != request.leg
            || self.recipient.payment != request.leg
            || self.recipient.bundle_generation == 0
            || !crate::pndr_api::hex_id(&self.recipient.bundle_id_hex, 64)
            || !crate::pndr_api::hex_id(&self.recipient.policy_commitment_hex, 64)
            || self.precision > cec_nam::supply::MAX_PRECISION
            || self.resource_upper_bound[0] == 0
            || self.resource_policy_id == [0; 32]
            || self.network_admission_allowed
                == self
                    .constraints
                    .contains(&PlanningConstraint::NetworkAdmissionUnavailable)
            || self.maximum != request.maximum
            || self.fee_choice != request.fee_choice
            || self.deadline_choice != request.deadline_choice
            || self.constraints.is_empty()
            || self.constraints.len() > 8
            || !self
                .constraints
                .contains(&PlanningConstraint::RequiresCurrentSpendingReview)
            || self.estimate.as_ref().is_some_and(|e| !e.valid())
        {
            return false;
        }
        if let Availability::Available { value } = &self.fee {
            if value.choice != request.fee_choice || fee_atoms(&value.atoms).is_none() {
                return false;
            }
            if matches!(value.choice, FeeChoice::Zero) && value.atoms != "0" {
                return false;
            }
            if let FeeChoice::Custom { atoms } = &value.choice {
                if atoms != &value.atoms {
                    return false;
                }
            }
        }
        if let Availability::Available { value } = &self.admission {
            if value.choice != request.deadline_choice {
                return false;
            }
            match (&value.choice, value.wire) {
                (
                    DeadlineChoice::NoExpiration,
                    None | Some(crate::WalletAdmissionPolicy::NoExpiration),
                ) => {}
                (
                    DeadlineChoice::ThroughHeight { height },
                    Some(crate::WalletAdmissionPolicy::ThroughHeight(n)),
                ) if fee_atoms(height) == Some(n) && n > self.cut.verified_height => {}
                _ => return false,
            }
        }
        let amount = match &self.amount {
            Some(amount) => match Amount::parse_canonical(amount).and_then(Amount::note) {
                Ok(n) => Some(n),
                Err(_) => return false,
            },
            None => None,
        };
        if let Some(advice) = &self.cec_fee_advice {
            let Availability::Available { value: fee } = &self.fee else {
                return false;
            };
            let (Some(fee), Some(eligible)) = (fee_atoms(&fee.atoms), advice.eligible_cec) else {
                return false;
            };
            let principal = if self.requested_leg.asset_hex == hex::encode(cec_nam::note::NATIVE) {
                let Some(amount) = amount else {
                    return false;
                };
                u128::from(amount)
            } else {
                0
            };
            if crate::holding_advice::cec_funding_advice(
                principal,
                fee,
                eligible.atomic().0,
                Some(true),
            )
            .ok()
            .as_ref()
                != Some(advice)
            {
                return false;
            }
        }
        if !self.maximum && amount != Some(request.leg.amount) {
            return false;
        }
        let selected = match (self.input_count, self.change_output_count) {
            (Some(inputs), Some(changes)) => {
                let cec = hex::encode(cec_nam::note::NATIVE);
                let pays_cec_fee = matches!(&self.fee, Availability::Available { value }
                    if fee_atoms(&value.atoms).is_some_and(|fee| fee > 0));
                inputs > 0
                    && usize::from(inputs) <= cec_nam::note::INPUTS
                    && 1 + usize::from(changes) <= cec_nam::note::OUTPUTS
                    && usize::from(changes) == self.changes.len()
                    && self
                        .changes
                        .windows(2)
                        .all(|pair| pair[0].asset_hex < pair[1].asset_hex)
                    && self.changes.iter().all(|change| {
                        (change.asset_hex == self.requested_leg.asset_hex
                            || (change.asset_hex == cec && pays_cec_fee))
                            && Amount::parse_canonical(&change.amount)
                                .and_then(Amount::note)
                                .is_ok()
                    })
                    && amount.is_some()
                    && matches!(self.fee, Availability::Available { .. })
                    && matches!(self.admission, Availability::Available { .. })
                    && !self.constraints.iter().any(|c| {
                        matches!(
                            c,
                            PlanningConstraint::InputsUnavailable
                                | PlanningConstraint::MaximumUnavailable
                                | PlanningConstraint::ResourceCapacityUnavailable
                        )
                    })
            }
            (None, None) if self.changes.is_empty() => false,
            _ => return false,
        };
        if self.input_count.is_some() && !selected {
            return false;
        }
        if self.maximum && amount.is_some() != selected {
            return false;
        }
        match (&self.quote, &self.fee, &self.admission) {
            (
                Some(quote),
                Availability::Available { value: fee },
                Availability::Available { value: admission },
            ) => {
                let Some(amount) = amount else { return false };
                let mut leg = request.leg.clone();
                leg.amount = amount;
                selected
                    && self.sender_valid_until.is_some()
                    && quote.valid()
                    && quote.payments() == vec![leg]
                    && quote.legs[0].bundle_id_hex == self.recipient.bundle_id_hex
                    && quote.legs[0].policy_commitment_hex == self.recipient.policy_commitment_hex
                    && quote.legs[0].bundle_generation == self.recipient.bundle_generation
                    && quote.memo == request.memo
                    && quote.request_id == request.request_id
                    && Some(quote.fee) == fee_atoms(&fee.atoms)
                    && quote.admission == admission.wire
                    && quote.network_hex == hex::encode(self.cut.network)
                    && quote.config_hex == hex::encode(self.cut.config)
                    && quote.profile_hex == hex::encode(self.cut.profile)
                    && quote.genesis_hex == hex::encode(self.cut.genesis)
                    && quote.valid_until > self.planned_at
                    && Some(quote.valid_until) == self.baseline_quote_valid_until
                    && digest_quote(quote).is_ok_and(|id| id == quote.quote_id)
                    && request
                        .previous_quote
                        .as_ref()
                        .is_none_or(|old| old == quote)
            }
            (None, _, _) if selected => {
                self.sender_valid_until.is_none()
                    && self
                        .constraints
                        .contains(&PlanningConstraint::SenderPolicyUnavailable)
                    && request.previous_quote.is_none()
            }
            (None, _, _) => {
                self.input_count.is_none()
                    && self.change_output_count.is_none()
                    && (!self.maximum || self.amount.is_none())
                    && self
                        .constraints
                        .contains(&PlanningConstraint::InputsUnavailable)
            }
            _ => false,
        }
    }

    /// Compare newly acquired DATA against this fixed plan. No input, fee,
    /// deadline, recipient generation, source or allowance may quietly change.
    pub fn same_fixed_plan(&self, other: &Self) -> bool {
        if other.planned_at < self.planned_at || other.planned_at >= self.plan_valid_until {
            return false;
        }
        let mut old = self.clone();
        let mut new = other.clone();
        new.planned_at = old.planned_at;
        if old.quote.is_none() && new.quote.is_none() {
            if new.plan_valid_until < old.plan_valid_until {
                return false;
            }
            // The caller publishes the old fixed result. Re-acquisition may
            // report a later baseline allowance, but cannot renew this handle.
            match (
                old.baseline_quote_valid_until,
                new.baseline_quote_valid_until,
            ) {
                (Some(old_until), Some(new_until)) if new_until >= old_until => {
                    new.baseline_quote_valid_until = Some(old_until);
                    new.plan_valid_until = old.plan_valid_until;
                }
                (None, None) => {}
                _ => return false,
            }
        }
        if let (Some(old_estimate), Some(new_estimate)) = (&mut old.estimate, &mut new.estimate) {
            if new_estimate.estimated_at < old_estimate.estimated_at
                || new_estimate.estimated_at > old_estimate.fresh_until
                || new_estimate.fresh_until != old_estimate.fresh_until
            {
                return false;
            }
            new_estimate.estimated_at = old_estimate.estimated_at;
        }
        old == new
    }

    fn check_fee_freshness(&self) -> Result<()> {
        if matches!(&self.fee, Availability::Available { value } if value.choice == FeeChoice::Suggested)
        {
            let estimate = self.estimate.as_ref().ok_or(WalletError::Artifact)?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| WalletError::History)?
                .as_secs();
            if now < estimate.estimated_at || now > estimate.fresh_until {
                return Err(WalletError::History);
            }
        }
        Ok(())
    }
}

pub(crate) fn plan_send(
    wallet: &mut WalletV2,
    view: &mut VerifiedIncremental,
    contact: &ContactRuntime,
    services: &PndrOwnerServices,
    request: &SendPlanRequest,
    now: u64,
    allow_local: bool,
    deadline: Option<Instant>,
) -> Result<SendPlanData> {
    let mut estimator = |view: &mut VerifiedIncremental, legs: &[PaymentLeg]| {
        services.fee_estimate(
            view,
            legs,
            crate::fee_estimator::MAX_AGE_SECONDS,
            allow_local,
            deadline,
        )
    };
    let result = plan_send_with_estimator(
        wallet,
        view,
        contact,
        request,
        now,
        deadline,
        Some(&mut estimator),
    )?;
    let current = services.trusted_now()?;
    if current < now || current >= result.plan_valid_until {
        return Err(WalletError::ContactExpired);
    }
    result.check_fee_freshness()?;
    Ok(result)
}

/// The locked native reader can pass None instead of launching services. That
/// route has no authenticated configured market observations: Suggested remains
/// unavailable. The selected locked reader still owns all chain/private checks.
pub(crate) fn plan_send_with_estimator(
    wallet: &mut WalletV2,
    view: &mut VerifiedIncremental,
    contact: &ContactRuntime,
    request: &SendPlanRequest,
    now: u64,
    deadline: Option<Instant>,
    mut estimator: Option<
        &mut dyn FnMut(&mut VerifiedIncremental, &[PaymentLeg]) -> Result<FeeEstimate>,
    >,
) -> Result<SendPlanData> {
    if !request.valid() || now == 0 {
        return Err(WalletError::Request);
    }
    check_deadline(deadline)?;
    let (wallet_id, cut) = wallet.ordinary_plan_cut(view)?;
    if request
        .expected_cut
        .as_ref()
        .is_some_and(|expected| expected != &cut)
    {
        return Err(WalletError::JournalRollback);
    }
    let asset: Id = hex::decode(&request.leg.asset_hex)
        .map_err(|_| WalletError::Request)?
        .try_into()
        .map_err(|_| WalletError::Request)?;
    let descriptor = view.network_descriptor().clone();
    let registry = view.nam_registry().map_err(|_| WalletError::History)?;
    // Validate native fee precision independently even for a token principal.
    Denomination::select(&registry, descriptor.nam_context(), cec_nam::note::NATIVE)
        .map_err(|_| WalletError::Request)?;
    let precision = Denomination::select(&registry, descriptor.nam_context(), asset)
        .map_err(|_| WalletError::Request)?
        .precision()
        .digits();
    // Recipient trust and exact request terms do not require source change
    // delivery readiness. They remain authenticated even when no quote exists.
    let context = view.context();
    if context.network != contact.context.network
        || context.config != contact.context.config
        || context.profile != contact.context.profile
        || view.genesis_hash() != contact.context.genesis
    {
        return Err(WalletError::Network);
    }
    let root: Id = hex::decode(&request.leg.root_hex)
        .map_err(|_| WalletError::Request)?
        .try_into()
        .map_err(|_| WalletError::Request)?;
    let recipient = contact.selected(wallet, root, 1, now)?;
    let receiver = recipient.destination();
    let request_valid_until = request
        .request_id
        .as_ref()
        .map(|id| {
            let fixed = contact.check_request(
                wallet,
                id,
                &recipient,
                asset,
                request.leg.amount,
                &request.memo,
                now,
            )?;
            if wallet
                .store
                .pndr_workflow_payment_original(&fixed)?
                .is_some()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            fixed.terms().map(|terms| terms.expires_at)
        })
        .transpose()?;
    // Absence is established by the actual protected contact index. Corrupt,
    // expired, foreign or unverifiable present rows still fail normally.
    let sender = if wallet.store.pndr_contact(&contact.change_root)?.is_none() {
        None
    } else {
        Some(contact.selected(wallet, contact.change_root, 2, now)?)
    };
    let baseline = if sender.is_some() {
        Some(contact.quote(
            wallet,
            view,
            std::slice::from_ref(&request.leg),
            0,
            &request.memo,
            request.request_id.clone(),
            now,
        )?)
    } else {
        None
    };
    if let Some(previous) = &request.previous_quote {
        if now >= previous.valid_until {
            return Err(WalletError::ContactExpired);
        }
        contact.revalidate_current_policy(wallet, view, previous, now)?;
    }
    let admission = select_admission(&descriptor, cut.verified_height, &request.deadline_choice);
    let fallback_admission = SelectedAdmission {
        choice: DeadlineChoice::NoExpiration,
        wire: descriptor
            .admission_deadlines_enabled()
            .then_some(crate::WalletAdmissionPolicy::NoExpiration),
    };
    let selected_admission = match &admission {
        Availability::Available { value } => value,
        Availability::Unavailable { .. } => &fallback_admission,
    };
    let resource_bound = transfer_resource_bound(&descriptor, selected_admission)?;
    let resource_policy = descriptor.resource_policy();
    let resource_policy_id = resource_policy.id().map_err(|_| WalletError::Network)?;
    let resource_capacity = resource_policy.check_capacity(resource_bound).is_ok();
    let mut estimate = if resource_capacity && matches!(request.fee_choice, FeeChoice::Suggested) {
        estimator
            .as_mut()
            .and_then(|estimate| estimate(view, std::slice::from_ref(&request.leg)).ok())
    } else {
        None
    };
    // Fee observation freshness is Unix time, independent of the receiving clock.
    let fee_now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| WalletError::History)?
        .as_secs();
    let fee = select_fee(
        &descriptor,
        fee_now,
        estimate.as_ref(),
        &request.fee_choice,
        selected_admission,
    );
    let mut result = SendPlanData {
        wallet_id,
        cut: cut.clone(),
        planned_at: now,
        requested_leg: request.leg.clone(),
        recipient: QuoteLeg {
            payment: request.leg.clone(),
            bundle_id_hex: hex::encode(recipient.bundle_id()),
            policy_commitment_hex: hex::encode(recipient.policy_commitment()),
            bundle_generation: recipient.generation(),
        },
        recipient_valid_until: recipient.valid_until(),
        sender_valid_until: sender.as_ref().map(|policy| policy.valid_until()),
        request_valid_until,
        baseline_quote_valid_until: baseline.as_ref().map(|quote| {
            request
                .previous_quote
                .as_ref()
                .map_or(quote.valid_until, |old| {
                    old.valid_until.min(quote.valid_until)
                })
        }),
        plan_valid_until: recipient
            .valid_until()
            .min(
                sender
                    .as_ref()
                    .map_or(u64::MAX, |policy| policy.valid_until()),
            )
            .min(request_valid_until.unwrap_or(u64::MAX))
            .min(baseline.as_ref().map_or(u64::MAX, |quote| {
                request
                    .previous_quote
                    .as_ref()
                    .map_or(quote.valid_until, |old| {
                        old.valid_until.min(quote.valid_until)
                    })
            })),
        precision,
        resource_upper_bound: resource_bound.terms(),
        resource_policy_id,
        network_admission_allowed: descriptor.network_admission_allowed(),
        amount: (!request.maximum).then(|| request.leg.amount.to_string()),
        maximum: request.maximum,
        fee_choice: request.fee_choice.clone(),
        deadline_choice: request.deadline_choice.clone(),
        fee,
        admission,
        estimate: None,
        quote: None,
        cec_fee_advice: None,
        input_count: None,
        change_output_count: None,
        changes: Vec::new(),
        constraints: vec![PlanningConstraint::RequiresCurrentSpendingReview],
    };
    if matches!(result.fee, Availability::Unavailable { .. }) {
        result.constraints.push(PlanningConstraint::FeeUnavailable);
    }
    if matches!(result.admission, Availability::Unavailable { .. }) {
        result
            .constraints
            .push(PlanningConstraint::AdmissionUnavailable);
    }
    if !resource_capacity {
        result
            .constraints
            .push(PlanningConstraint::ResourceCapacityUnavailable);
    }
    if sender.is_none() {
        result
            .constraints
            .push(PlanningConstraint::SenderPolicyUnavailable);
    }
    if !result.network_admission_allowed {
        result
            .constraints
            .push(PlanningConstraint::NetworkAdmissionUnavailable);
    }
    if let (
        true,
        Availability::Available { value: fee },
        Availability::Available { value: admission },
    ) = (resource_capacity, &result.fee, &result.admission)
    {
        let fee = fee_atoms(&fee.atoms).ok_or(WalletError::Artifact)?;
        let input_check = wallet.check_send_inputs(
            view,
            asset,
            receiver,
            request.leg.amount,
            fee,
            request.maximum,
            Some(&cut),
            Some(true),
        )?;
        result.cec_fee_advice = input_check.cec_fee_advice;
        match input_check.selection {
            Ok(inputs) => {
                let mut leg = request.leg.clone();
                leg.amount = inputs.amount;
                if sender.is_some() {
                    let quote = if leg == request.leg && fee == 0 {
                        baseline.clone().ok_or(WalletError::Artifact)?
                    } else {
                        contact.quote(
                            wallet,
                            view,
                            std::slice::from_ref(&leg),
                            fee,
                            &request.memo,
                            request.request_id.clone(),
                            now,
                        )?
                    };
                    let mut quote = bind_quote(quote, &descriptor, admission)?;
                    if let Some(previous) = &request.previous_quote {
                        if previous.valid_until > quote.valid_until {
                            return Err(WalletError::RecoveryGuarded);
                        }
                        quote.valid_until = previous.valid_until;
                        quote.quote_id = digest_quote(&quote)?;
                        if &quote != previous {
                            return Err(WalletError::RecoveryGuarded);
                        }
                    }
                    result.baseline_quote_valid_until = Some(quote.valid_until);
                    result.plan_valid_until = result.plan_valid_until.min(quote.valid_until);
                    result.quote = Some(quote);
                }
                // Transfer's established conservative resource mapper uses only
                // descriptor/kind/fee (fee does not change Transfer shape), not
                // principal amount. Rebind only owner-generated amount metadata
                // to the final Max at this unchanged cut. Preserve all observed
                // rates, source identities, policy, bounds and original clocks.
                if let Some(estimate) = &mut estimate {
                    estimate.amounts = debit_totals(std::slice::from_ref(&leg), 0)
                        .ok_or(WalletError::Arithmetic)?
                        .into_iter()
                        .map(|(asset_hex, amount)| AssetAmount {
                            asset_hex,
                            amount: amount.to_string(),
                        })
                        .collect();
                }
                result.amount = Some(inputs.amount.to_string());
                result.input_count = Some(inputs.input_count);
                result.change_output_count =
                    Some(u8::try_from(inputs.changes.len()).map_err(|_| WalletError::Limit)?);
                result.changes = inputs
                    .changes
                    .into_iter()
                    .map(|(asset, amount)| AssetAmount {
                        asset_hex: hex::encode(asset),
                        amount: amount.to_string(),
                    })
                    .collect();
            }
            Err(crate::send_input_plan::InputPlanFailure::InsufficientCecFeeInputs) => result
                .constraints
                .push(PlanningConstraint::InsufficientCecFeeInputs),
            Err(crate::send_input_plan::InputPlanFailure::InsufficientPrincipalInputs) => result
                .constraints
                .push(PlanningConstraint::InsufficientEligibleInputs),
            Err(crate::send_input_plan::InputPlanFailure::InputCapacity) => result
                .constraints
                .push(PlanningConstraint::RequiresConsolidation),
        }
    }
    if result.input_count.is_none() {
        result
            .constraints
            .push(PlanningConstraint::InputsUnavailable);
        if request.maximum {
            result
                .constraints
                .push(PlanningConstraint::MaximumUnavailable);
        }
    }
    result.estimate = estimate;
    if wallet.ordinary_plan_cut(view)? != (wallet_id, cut) {
        return Err(WalletError::JournalRollback);
    }
    check_deadline(deadline)?;
    result.check_fee_freshness()?;
    if !result.valid_for(request) {
        return Err(WalletError::Artifact);
    }
    Ok(result)
}

/// NAM3 finite Transfer adds a fixed-width u64 to the conservative owner's
/// NoExpiration wire budget. The proof shape and all other work are unchanged.
fn transfer_resource_bound(
    descriptor: &cec_ledger::descriptor::NetworkDescriptor,
    admission: &SelectedAdmission,
) -> Result<cec_nam::fees::ResourceUsage> {
    let mut bound = cec_ledger::fee_market::conservative_transfer_resources(descriptor)
        .map_err(|_| WalletError::Limit)?;
    if matches!(
        admission.wire,
        Some(crate::WalletAdmissionPolicy::ThroughHeight(_))
    ) {
        bound.public_bytes = bound
            .public_bytes
            .checked_add(8)
            .ok_or(WalletError::Arithmetic)?;
    }
    Ok(bound)
}

fn fee_atoms(atoms: &str) -> Option<u64> {
    Amount::parse_canonical(atoms).ok()?.fee().ok()
}
fn check_deadline(deadline: Option<Instant>) -> Result<()> {
    if deadline.is_some_and(|end| Instant::now() >= end) {
        Err(WalletError::Limit)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::send_plan_policy::UnavailableReason;

    // Wire DATA only: these tests establish refusal and fixed-result comparison,
    // not authentication, native ownership or actual input eligibility.
    fn unavailable() -> SendPlanData {
        let leg = PaymentLeg {
            root_hex: hex::encode([7; 32]),
            asset_hex: hex::encode(cec_nam::note::NATIVE),
            amount: 1,
        };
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
                public_scan_count: 0,
            },
            planned_at: 1000,
            requested_leg: leg.clone(),
            recipient: QuoteLeg {
                payment: leg,
                bundle_id_hex: hex::encode([8; 32]),
                policy_commitment_hex: hex::encode([9; 32]),
                bundle_generation: 1,
            },
            recipient_valid_until: 2000,
            sender_valid_until: Some(2500),
            request_valid_until: None,
            baseline_quote_valid_until: Some(1300),
            plan_valid_until: 1300,
            precision: 0,
            resource_upper_bound: [100, 1, 1, 1, 1, 1, 1],
            resource_policy_id: [14; 32],
            network_admission_allowed: false,
            amount: Some("1".into()),
            maximum: false,
            fee_choice: FeeChoice::Zero,
            deadline_choice: DeadlineChoice::Default,
            fee: Availability::Available {
                value: SelectedFee {
                    choice: FeeChoice::Zero,
                    atoms: "0".into(),
                },
            },
            admission: Availability::Unavailable {
                reason: UnavailableReason::DefaultDeadlinePolicyUnavailable,
            },
            estimate: None,
            quote: None,
            cec_fee_advice: None,
            input_count: None,
            change_output_count: None,
            changes: Vec::new(),
            constraints: vec![
                PlanningConstraint::RequiresCurrentSpendingReview,
                PlanningConstraint::AdmissionUnavailable,
                PlanningConstraint::InputsUnavailable,
                PlanningConstraint::NetworkAdmissionUnavailable,
            ],
        }
    }

    #[test]
    fn unavailable_recheck_cannot_renew_original_clock_or_change_policy() {
        let original = unavailable();
        assert!(original.valid());
        let mut fresh = original.clone();
        fresh.planned_at += 1;
        fresh.baseline_quote_valid_until = Some(1301);
        fresh.plan_valid_until += 1;
        assert!(original.same_fixed_plan(&fresh));
        assert_eq!(original.baseline_quote_valid_until, Some(1300));
        fresh.planned_at = original.plan_valid_until;
        fresh.baseline_quote_valid_until = Some(1600);
        fresh.plan_valid_until = 1600;
        assert!(!original.same_fixed_plan(&fresh));
        fresh = original.clone();
        fresh.recipient_valid_until += 1;
        assert!(!original.same_fixed_plan(&fresh));
        fresh = original.clone();
        fresh.cut.private_generation += 1;
        assert!(!original.same_fixed_plan(&fresh));
        fresh = original.clone();
        fresh.resource_upper_bound[0] += 8;
        assert!(!original.same_fixed_plan(&fresh));
        fresh = original.clone();
        fresh.resource_policy_id[0] ^= 1;
        assert!(!original.same_fixed_plan(&fresh));
        fresh = original.clone();
        fresh.network_admission_allowed = true;
        assert!(!fresh.valid());
        assert!(!original.same_fixed_plan(&fresh));
    }

    #[test]
    fn missing_sender_can_report_selection_but_never_fabricates_quote_or_max() {
        let mut selected = unavailable();
        selected.sender_valid_until = None;
        selected.baseline_quote_valid_until = None;
        selected.plan_valid_until = selected.recipient_valid_until;
        selected.deadline_choice = DeadlineChoice::NoExpiration;
        selected.admission = Availability::Available {
            value: SelectedAdmission {
                choice: DeadlineChoice::NoExpiration,
                wire: None,
            },
        };
        selected.maximum = true;
        selected.amount = Some("12".into());
        selected.input_count = Some(1);
        selected.change_output_count = Some(0);
        selected.constraints = vec![
            PlanningConstraint::RequiresCurrentSpendingReview,
            PlanningConstraint::NetworkAdmissionUnavailable,
            PlanningConstraint::SenderPolicyUnavailable,
        ];
        assert!(selected.valid());
        assert!(selected.quote.is_none());
        let mut no_flag = selected.clone();
        no_flag.constraints.pop();
        assert!(!no_flag.valid());
        let mut no_inputs = selected.clone();
        no_inputs.input_count = None;
        no_inputs.change_output_count = None;
        assert!(!no_inputs.valid());
        let mut source_appeared = selected.clone();
        source_appeared.sender_valid_until = Some(2500);
        source_appeared.baseline_quote_valid_until = Some(1300);
        source_appeared.plan_valid_until = 1300;
        source_appeared.constraints.pop();
        assert!(!selected.same_fixed_plan(&source_appeared));
    }

    #[test]
    fn fixed_request_max_refuses_at_owner_entry_without_rewriting_terms() {
        let data = unavailable();
        let mut request = SendPlanRequest {
            leg: data.requested_leg,
            memo: "recipient-visible terms".into(),
            request_id: Some(hex::encode([10; 32])),
            fee_choice: FeeChoice::Zero,
            deadline_choice: DeadlineChoice::NoExpiration,
            maximum: false,
            expected_cut: None,
            previous_quote: None,
        };
        assert!(request.valid());
        request.maximum = true;
        assert!(!request.valid());
    }

    #[test]
    fn estimate_recheck_preserves_original_freshness_and_all_source_facts() {
        use crate::fee_estimator::{BlockSample, SourceHistory};
        use cec_nam::fees::{ResourcePolicy, ResourceUsage};
        let policy = ResourcePolicy {
            weights: ResourceUsage::from_terms([1; 7]),
            max_public_bytes: 1000,
            max_work: 1000,
        };
        let usage = ResourceUsage {
            public_bytes: 100,
            ..Default::default()
        };
        let estimate = crate::fee_estimator::estimate(
            [11; 32],
            &policy,
            usage,
            vec![],
            1000,
            60,
            &[[12; 32]],
            &[SourceHistory {
                source: [12; 32],
                blocks: vec![BlockSample {
                    context: [11; 32],
                    policy: policy.id().unwrap(),
                    block: [13; 32],
                    height: 10,
                    time: 995,
                    usage,
                    rates: vec![(2, 100)],
                }],
            }],
        )
        .unwrap();
        let mut original = unavailable();
        original.estimate = Some(estimate);
        let mut fresh = original.clone();
        fresh.planned_at += 1;
        fresh.estimate.as_mut().unwrap().estimated_at += 1;
        assert!(original.same_fixed_plan(&fresh));
        fresh.estimate.as_mut().unwrap().fresh_until += 1;
        assert!(!original.same_fixed_plan(&fresh));
        fresh = original.clone();
        fresh.estimate.as_mut().unwrap().policy_id_hex = hex::encode([99; 32]);
        assert!(!original.same_fixed_plan(&fresh));
        fresh = original.clone();
        fresh.estimate.as_mut().unwrap().estimated_at =
            original.estimate.as_ref().unwrap().fresh_until + 1;
        assert!(!original.same_fixed_plan(&fresh));
    }
}
