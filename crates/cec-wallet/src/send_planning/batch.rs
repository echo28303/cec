//! Ordered complete-leg assessment by the current owning PNDR actor.
use super::*;
use crate::{
    NamPaymentLeg, NamPaymentRequest, WalletAdmissionPolicy,
    pndr_api::{hex_id, memo_valid},
    pndr_send_contact::CheckedReceivingPolicy,
    wallet_v2::pndr_send::{BatchFundingNote, CheckedBatchFunding},
};
use cec_nam::note::{INPUTS, NATIVE, OUTPUTS};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_BATCH_SEND_LEGS: usize = 64;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchSendPlanRequest {
    pub legs: Vec<PaymentLeg>,
    pub memo: String,
    pub fee_choice: FeeChoice,
    pub deadline_choice: DeadlineChoice,
    pub expected_cut: Option<OrdinaryBalanceCut>,
    /// Exclusive end indices in the supplied suffix. The native draft owner
    /// alone may create a protected binding to a partition.
    pub fixed_parts: Option<Vec<usize>>,
    /// Also fixes the expiry of the first part when rechecking consent.
    pub previous_quote: Option<Quote>,
}
impl BatchSendPlanRequest {
    pub fn valid(&self) -> bool {
        !self.legs.is_empty()
            && self.legs.len() <= MAX_BATCH_SEND_LEGS
            && self.legs.iter().all(PaymentLeg::valid)
            && self
                .legs
                .iter()
                .map(|leg| (&leg.root_hex, &leg.asset_hex))
                .collect::<BTreeSet<_>>()
                .len()
                == self.legs.len()
            && memo_valid(&self.memo)
            && !matches!(&self.fee_choice, FeeChoice::Custom { atoms } if atoms.len() > 39)
            && !matches!(&self.deadline_choice, DeadlineChoice::ThroughHeight { height } if height.len() > 39)
            && self.fixed_parts.as_ref().is_none_or(|ends| {
                ends.last() == Some(&self.legs.len())
                    && ends.first().is_some_and(|end| (1..=OUTPUTS).contains(end))
                    && ends
                        .windows(2)
                        .all(|pair| pair[0] < pair[1] && pair[1] - pair[0] <= OUTPUTS)
            })
            && self.previous_quote.as_ref().is_none_or(|quote| {
                let end = quote.legs.len();
                quote.valid()
                    && quote.reviewed_changes.is_none()
                    && self
                        .fixed_parts
                        .as_ref()
                        .and_then(|ends| ends.first())
                        .is_none_or(|first| *first == end)
                    && self
                        .legs
                        .get(..end)
                        .is_some_and(|legs| quote.payments() == legs)
                    && quote.memo == self.memo
                    && quote.request_id.is_none()
            })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchAssessment {
    Ready,
    InputCapacity,
    OutputCapacity,
    InsufficientPrincipal,
    InsufficientCecFee,
    FeeUnavailable,
    AdmissionUnavailable,
    NetworkAdmissionUnavailable,
    ResourceUnavailable,
    SenderPolicyUnavailable,
    ServiceUnavailable,
    NoSafePartition,
    FixedPartition,
}
impl BatchAssessment {
    pub fn is_capacity(self) -> bool {
        matches!(self, Self::InputCapacity | Self::OutputCapacity)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchRecipientPlan {
    pub recipient: QuoteLeg,
    pub destination: Id,
    pub precision: u8,
    pub valid_until: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchChange {
    pub asset: Id,
    #[serde(with = "crate::pndr_api::atomic_note")]
    pub amount: u64,
}

/// Fresh provider-side capacity and signed credit observation at this cut.
/// The original still acquires its own admission when it reaches the provider.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchServiceBasis {
    pub native_publications_observed: usize,
    pub native_publications_planned: usize,
    pub recipient_members: usize,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchPartPlan {
    pub start: usize,
    pub end: usize,
    pub assessment: BatchAssessment,
    pub input_count: Option<u8>,
    pub change_output_count: Option<u8>,
    pub changes: Vec<BatchChange>,
    pub quote: Option<Quote>,
    pub service: Option<BatchServiceBasis>,
    /// A scoped result currently requires disjoint originals. This field
    /// exposes that result directly to a consumer that supports dependencies.
    pub funding_conditional: bool,
}
impl BatchPartPlan {
    fn new(start: usize, end: usize, assessment: BatchAssessment) -> Self {
        Self {
            start,
            end,
            assessment,
            input_count: None,
            change_output_count: None,
            changes: Vec::new(),
            quote: None,
            service: None,
            funding_conditional: false,
        }
    }
    pub fn plan_valid_until(&self) -> Option<u64> {
        self.quote.as_ref().map(|quote| quote.valid_until)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchSendPlanData {
    pub request: BatchSendPlanRequest,
    pub wallet_id: Id,
    pub cut: OrdinaryBalanceCut,
    pub planned_at: u64,
    pub recipients: Vec<BatchRecipientPlan>,
    pub sender_valid_until: Option<u64>,
    pub plan_valid_until: u64,
    pub fee: Availability<SelectedFee>,
    pub admission: Availability<SelectedAdmission>,
    pub estimate: Option<FeeEstimate>,
    pub resource_policy_id: Id,
    pub resource_upper_bound: [u64; 7],
    pub whole: BatchPartPlan,
    pub parts: Vec<BatchPartPlan>,
    pub split_failure: Option<BatchAssessment>,
}
impl BatchSendPlanData {
    pub fn valid(&self) -> bool {
        self.valid_for(&self.request)
    }

    pub fn valid_for(&self, request: &BatchSendPlanRequest) -> bool {
        if request != &self.request
            || !request.valid()
            || self.wallet_id == [0; 32]
            || self.cut.cut_id == [0; 32]
            || self.cut.verified_height != self.cut.private_scan_height
            || request
                .expected_cut
                .as_ref()
                .is_some_and(|cut| cut != &self.cut)
            || self.planned_at == 0
            || self.plan_valid_until <= self.planned_at
            || self
                .sender_valid_until
                .is_some_and(|until| until <= self.planned_at)
            || self.recipients.len() != request.legs.len()
            || self.resource_policy_id == [0; 32]
            || self.estimate.as_ref().is_some_and(|estimate| {
                !estimate.valid()
                    || estimate.policy_id_hex != hex::encode(self.resource_policy_id)
                    || debit_totals(&request.legs, 0).is_none_or(|totals| {
                        totals.len() != estimate.amounts.len()
                            || estimate.amounts.iter().zip(totals).any(
                                |(observed, (asset, amount))| {
                                    observed.asset_hex != asset
                                        || observed.amount != amount.to_string()
                                },
                            )
                    })
            })
            || !self
                .recipients
                .iter()
                .zip(&request.legs)
                .all(|(recipient, leg)| {
                    &recipient.recipient.payment == leg
                        && hex_id(&recipient.recipient.bundle_id_hex, 64)
                        && hex_id(&recipient.recipient.policy_commitment_hex, 64)
                        && recipient.recipient.bundle_generation > 0
                        && cec_nam::note::FieldBytes::new(recipient.destination)
                            .is_ok_and(|field| !field.is_zero())
                        && recipient.precision <= cec_nam::supply::MAX_PRECISION
                        && recipient.valid_until > self.planned_at
                })
            || self.whole.start != 0
            || self.whole.end != request.legs.len()
            || !self.valid_part(&self.whole)
            || self.plan_valid_until != self.expiry().unwrap_or_default()
        {
            return false;
        }
        if let Availability::Available { value } = &self.fee {
            if fee_atoms(&value.atoms).is_none() || value.choice != request.fee_choice {
                return false;
            }
            match &value.choice {
                FeeChoice::Zero if value.atoms != "0" => return false,
                FeeChoice::Custom { atoms } if atoms != &value.atoms => return false,
                FeeChoice::Suggested if !self.estimate.as_ref().is_some_and(|estimate|
                    matches!(&estimate.advice, crate::fee_estimator::Advice::Recent { suggested_fee, .. }
                        if suggested_fee == &value.atoms)) => return false,
                _ => {}
            }
        }
        if let Availability::Available { value } = &self.admission {
            if value.choice != request.deadline_choice
                || !match (&value.choice, value.wire) {
                    (
                        DeadlineChoice::NoExpiration,
                        None | Some(WalletAdmissionPolicy::NoExpiration),
                    ) => true,
                    (
                        DeadlineChoice::ThroughHeight { height },
                        Some(WalletAdmissionPolicy::ThroughHeight(n)),
                    ) => fee_atoms(height) == Some(n) && n > self.cut.verified_height,
                    _ => false,
                }
            {
                return false;
            }
        }

        let fixed = request.fixed_parts.as_deref();
        let partition_needed = fixed.is_some() || self.whole.assessment.is_capacity();
        if self.parts.is_empty() {
            if partition_needed != self.split_failure.is_some() {
                return false;
            }
        } else {
            if !partition_needed
                || self.split_failure.is_some()
                || self.parts.first().is_none_or(|part| part.start != 0)
                || self
                    .parts
                    .last()
                    .is_none_or(|part| part.end != request.legs.len())
                || !self
                    .parts
                    .windows(2)
                    .all(|pair| pair[0].end == pair[1].start)
                || !self
                    .parts
                    .iter()
                    .all(|part| part.assessment == BatchAssessment::Ready && self.valid_part(part))
            {
                return false;
            }
            if let Some(fixed) = fixed {
                if !self
                    .parts
                    .iter()
                    .map(|part| part.end)
                    .eq(fixed.iter().copied())
                {
                    return false;
                }
            } else if self.parts.len() < 2 {
                return false;
            }
        }
        let first_quote = self
            .parts
            .first()
            .and_then(|first| first.quote.as_ref())
            .or(self.whole.quote.as_ref());
        request
            .previous_quote
            .as_ref()
            .is_none_or(|quote| first_quote.is_none_or(|fresh| fresh == quote))
    }

    fn valid_part(&self, part: &BatchPartPlan) -> bool {
        if part.start >= part.end
            || part.end > self.recipients.len()
            || part.funding_conditional
            || part.input_count.is_some() != part.change_output_count.is_some()
            || part
                .change_output_count
                .map(usize::from)
                .unwrap_or_default()
                != part.changes.len()
            || part.changes.iter().any(|change| change.amount == 0)
            || !part
                .changes
                .windows(2)
                .all(|pair| pair[0].asset < pair[1].asset)
            || part.input_count == Some(0)
        {
            return false;
        }
        let outputs = part.end - part.start + part.changes.len();
        let inputs = part.input_count.map(usize::from);
        match part.assessment {
            BatchAssessment::Ready => {
                if !inputs.is_some_and(|inputs| inputs <= INPUTS) || outputs > OUTPUTS {
                    return false;
                }
            }
            BatchAssessment::InputCapacity if inputs.is_some_and(|inputs| inputs <= INPUTS) => {
                return false;
            }
            BatchAssessment::OutputCapacity
                if !inputs.is_some_and(|inputs| inputs <= INPUTS) || outputs <= OUTPUTS =>
            {
                return false;
            }
            _ => {}
        }
        if part.assessment != BatchAssessment::Ready {
            return part.quote.is_none() && part.service.is_none();
        }
        let (
            Some(quote),
            Some(service),
            Some(sender_until),
            Availability::Available { value: fee },
            Availability::Available { value: admission },
        ) = (
            &part.quote,
            &part.service,
            self.sender_valid_until,
            &self.fee,
            &self.admission,
        )
        else {
            return false;
        };
        let quoted = &self.recipients[part.start..part.end];
        quote.valid()
            && quote.reviewed_changes.is_none()
            && digest_quote(quote).is_ok_and(|digest| digest == quote.quote_id)
            && quote.legs.iter().eq(quoted.iter().map(|r| &r.recipient))
            && quote.fee.to_string() == fee.atoms
            && quote.admission == admission.wire
            && quote.memo == self.request.memo
            && quote.request_id.is_none()
            && quote.network_hex == hex::encode(self.cut.network)
            && quote.config_hex == hex::encode(self.cut.config)
            && quote.profile_hex == hex::encode(self.cut.profile)
            && quote.genesis_hex == hex::encode(self.cut.genesis)
            && quote.valid_until > self.planned_at
            && quote.valid_until <= sender_until
            && quoted
                .iter()
                .all(|recipient| quote.valid_until <= recipient.valid_until)
            && part.changes.iter().all(|change| {
                (change.asset == NATIVE && quote.fee > 0)
                    || quote
                        .legs
                        .iter()
                        .any(|leg| leg.payment.asset_hex == hex::encode(change.asset))
            })
            && self.resource_upper_bound[0] > 0
            && service.native_publications_planned > service.native_publications_observed
            && service.recipient_members > 0
    }

    fn expiry(&self) -> Option<u64> {
        let ceiling = self.planned_at.checked_add(300)?;
        Some(
            self.recipients
                .iter()
                .map(|recipient| recipient.valid_until)
                .chain(self.sender_valid_until)
                .chain(self.whole.plan_valid_until())
                .chain(
                    self.parts
                        .iter()
                        .filter_map(BatchPartPlan::plan_valid_until),
                )
                .fold(ceiling, u64::min),
        )
    }

    /// Same immutable inputs and policies, with no renewal of the displayed
    /// quote or review clock by a later observation.
    pub fn same_fixed_plan(&self, other: &Self) -> bool {
        if other.planned_at < self.planned_at
            || other.planned_at >= self.plan_valid_until
            || other.plan_valid_until < self.plan_valid_until
            || self.parts.len() != other.parts.len()
        {
            return false;
        }
        let mut new = other.clone();
        new.planned_at = self.planned_at;
        new.plan_valid_until = self.plan_valid_until;
        new.request.previous_quote = self.request.previous_quote.clone();
        new.request.expected_cut = self.request.expected_cut.clone();
        new.request.fixed_parts = self.request.fixed_parts.clone();
        for (old, new) in std::iter::once(&self.whole)
            .chain(&self.parts)
            .zip(std::iter::once(&mut new.whole).chain(&mut new.parts))
        {
            if let (Some(old), Some(new)) = (&old.quote, &mut new.quote) {
                if new.valid_until < old.valid_until {
                    return false;
                }
                new.valid_until = old.valid_until;
                let Ok(digest) = digest_quote(new) else {
                    return false;
                };
                new.quote_id = digest;
            }
        }
        if let (Some(old), Some(new)) = (&self.estimate, &mut new.estimate) {
            if new.estimated_at < old.estimated_at
                || new.estimated_at > old.fresh_until
                || new.fresh_until != old.fresh_until
            {
                return false;
            }
            new.estimated_at = old.estimated_at;
        }
        self == &new
    }
}

type Debits = BTreeMap<Id, u128>;
type Excluded = BTreeMap<Id, BatchFundingNote>;

fn principal(legs: &[NamPaymentLeg]) -> Result<Debits> {
    let mut totals = BTreeMap::<Id, u128>::new();
    for leg in legs {
        let total = totals.entry(leg.asset).or_default();
        *total = total
            .checked_add(u128::from(leg.amount))
            .ok_or(WalletError::Arithmetic)?;
    }
    Ok(totals)
}

fn add_fee(totals: &mut Debits, fee: u128) -> Result<()> {
    if fee > 0 {
        let native = totals.entry(NATIVE).or_default();
        *native = native.checked_add(fee).ok_or(WalletError::Arithmetic)?;
    }
    Ok(())
}

fn measure(
    legs: &[NamPaymentLeg],
    start: usize,
    end: usize,
    funding: &CheckedBatchFunding,
    excluded: &Excluded,
    fee: u64,
) -> Result<(BatchPartPlan, Vec<BatchFundingNote>)> {
    let mut part = BatchPartPlan::new(start, end, BatchAssessment::Ready);
    let mut required = principal(&legs[start..end])?;
    if required
        .iter()
        .any(|(&asset, &n)| funding.available(asset, excluded) < n)
    {
        part.assessment = BatchAssessment::InsufficientPrincipal;
        return Ok((part, Vec::new()));
    }
    add_fee(&mut required, u128::from(fee))?;
    if funding.available(NATIVE, excluded) < required.get(&NATIVE).copied().unwrap_or_default() {
        part.assessment = BatchAssessment::InsufficientCecFee;
        return Ok((part, Vec::new()));
    }
    let (inputs, changes) = match funding.select(&required, excluded) {
        Ok(selection) => selection,
        // The authenticated totals above were sufficient. The actual capped
        // selector only refused because that principal cannot fit its slots.
        Err(WalletError::Insufficient) => {
            part.assessment = BatchAssessment::InputCapacity;
            return Ok((part, Vec::new()));
        }
        Err(error) => return Err(error),
    };
    part.input_count = Some(u8::try_from(inputs.len()).map_err(|_| WalletError::Limit)?);
    part.change_output_count = Some(u8::try_from(changes.len()).map_err(|_| WalletError::Limit)?);
    part.changes = changes
        .into_iter()
        .map(|(asset, amount)| BatchChange { asset, amount })
        .collect();
    part.assessment = if inputs.len() > INPUTS {
        BatchAssessment::InputCapacity
    } else if end - start + part.changes.len() > OUTPUTS {
        BatchAssessment::OutputCapacity
    } else {
        BatchAssessment::Ready
    };
    Ok((part, inputs))
}

/// Greedy longest-prefix partition that keeps enough original eligible notes
/// for remaining principal and at least one more fee. It only accepts a
/// complete, disjoint result. Other shapes can require manual separate sends.
fn partition(
    legs: &[NamPaymentLeg],
    funding: &CheckedBatchFunding,
    fee: u64,
    fixed: Option<&[usize]>,
    deadline: Option<Instant>,
) -> Result<std::result::Result<Vec<BatchPartPlan>, BatchAssessment>> {
    let mut minimum = principal(legs)?;
    let mut excluded = Excluded::new();
    if minimum
        .iter()
        .any(|(&asset, &amount)| funding.available(asset, &excluded) < amount)
    {
        return Ok(Err(BatchAssessment::InsufficientPrincipal));
    }
    let fee_count = fixed.map_or(2, |ends| ends.len());
    add_fee(&mut minimum, u128::from(fee) * fee_count as u128)?;
    if funding.available(NATIVE, &excluded) < minimum.get(&NATIVE).copied().unwrap_or_default() {
        return Ok(Err(BatchAssessment::InsufficientCecFee));
    }
    let mut start = 0;
    let mut parts = Vec::new();
    while start < legs.len() {
        check_deadline(deadline)?;
        let (least, most) = fixed.map_or((start + 1, (start + OUTPUTS).min(legs.len())), |ends| {
            let end = ends[parts.len()];
            (end, end)
        });
        let mut selected = None;
        for end in (least..=most).rev() {
            let (part, inputs) = measure(legs, start, end, funding, &excluded, fee)?;
            if part.assessment != BatchAssessment::Ready {
                if fixed.is_some() {
                    return Ok(Err(part.assessment));
                }
                continue;
            }
            let mut next = excluded.clone();
            next.extend(inputs.into_iter().map(|note| (note.nullifier, note)));
            if end < legs.len() {
                let mut remainder = principal(&legs[end..])?;
                let remaining_fees = fixed.map_or(1, |ends| ends.len() - parts.len() - 1);
                add_fee(&mut remainder, u128::from(fee) * remaining_fees as u128)?;
                if remainder
                    .iter()
                    .any(|(&asset, &n)| funding.available(asset, &next) < n)
                {
                    continue;
                }
            }
            selected = Some((part, next));
            break;
        }
        let Some((part, next)) = selected else {
            return Ok(Err(BatchAssessment::NoSafePartition));
        };
        start = part.end;
        excluded = next;
        parts.push(part);
    }
    Ok(Ok(parts))
}

struct CheckedProposal<'a> {
    request: &'a BatchSendPlanRequest,
    legs: Vec<NamPaymentLeg>,
    policies: Vec<CheckedReceivingPolicy>,
    sender: Option<CheckedReceivingPolicy>,
    now: u64,
    deadline: Option<Instant>,
}
impl CheckedProposal<'_> {
    fn qualify(
        &self,
        contact: &ContactRuntime,
        services: &PndrOwnerServices,
        descriptor: &cec_ledger::descriptor::NetworkDescriptor,
        part: &mut BatchPartPlan,
        terms: (&SelectedAdmission, u64),
        previous: Option<&Quote>,
    ) -> Result<()> {
        let (admission, fee) = terms;
        let sender = self.sender.as_ref().ok_or(WalletError::Artifact)?;
        let range = part.start..part.end;
        let policies = &self.policies[range.clone()];
        let legs = &self.request.legs[range.clone()];
        check_deadline(self.deadline)?;
        let mut quote = bind_quote(
            contact.assemble_quote(
                legs,
                policies,
                sender,
                fee,
                &self.request.memo,
                None,
                None,
                self.now,
            )?,
            descriptor,
            admission,
        )?;
        if let Some(previous) = previous {
            if self.now >= previous.valid_until {
                return Err(WalletError::ContactExpired);
            }
            if previous.valid_until > quote.valid_until {
                return Err(WalletError::RecoveryGuarded);
            }
            quote.valid_until = previous.valid_until;
            quote.quote_id = digest_quote(&quote)?;
            if &quote != previous {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let native = NamPaymentRequest {
            network: contact.context.network,
            admission: admission.wire,
            legs: self.legs[range].to_vec(),
            fee,
        };
        let probe = decode_id(&quote.quote_id)?;
        match services.preflight_proposed_payment(
            probe,
            &native,
            policies,
            sender,
            part.changes.len(),
        ) {
            Ok(basis)
                if basis.service_credit_authorization_verified
                    && basis.admission_commitment.is_none()
                    && basis.admitted_head.is_none() =>
            {
                part.service = Some(BatchServiceBasis {
                    native_publications_observed: basis.native_publications_observed,
                    native_publications_planned: basis.native_publications_planned,
                    recipient_members: basis.recipient_members,
                });
                part.quote = Some(quote);
            }
            _ => part.assessment = BatchAssessment::ServiceUnavailable,
        }
        check_deadline(self.deadline)
    }
}

pub(crate) fn plan_batch_send(
    wallet: &mut WalletV2,
    view: &mut VerifiedIncremental,
    contact: &ContactRuntime,
    services: &PndrOwnerServices,
    request: &BatchSendPlanRequest,
    now: u64,
    allow_local: bool,
    deadline: Option<Instant>,
) -> Result<BatchSendPlanData> {
    if !request.valid() || now == 0 {
        return Err(WalletError::Request);
    }
    check_deadline(deadline)?;
    if request
        .previous_quote
        .as_ref()
        .is_some_and(|quote| now >= quote.valid_until)
    {
        return Err(WalletError::ContactExpired);
    }
    wallet.pndr_context(view)?;
    let (wallet_id, cut) = wallet.ordinary_plan_cut(view)?;
    if request
        .expected_cut
        .as_ref()
        .is_some_and(|expected| expected != &cut)
    {
        return Err(WalletError::JournalRollback);
    }
    if contact.context.network != cut.network
        || contact.context.config != cut.config
        || contact.context.profile != cut.profile
        || contact.context.genesis != cut.genesis
    {
        return Err(WalletError::Network);
    }
    let descriptor = view.network_descriptor().clone();
    let registry = view.nam_registry().map_err(|_| WalletError::History)?;
    Denomination::select(&registry, descriptor.nam_context(), NATIVE)
        .map_err(|_| WalletError::Request)?;
    let mut by_root = BTreeMap::new();
    let mut recipients = Vec::with_capacity(request.legs.len());
    let mut proposal = CheckedProposal {
        request,
        now,
        deadline,
        legs: Vec::with_capacity(request.legs.len()),
        policies: Vec::with_capacity(request.legs.len()),
        sender: None,
    };
    for leg in &request.legs {
        check_deadline(deadline)?;
        let asset = decode_id(&leg.asset_hex)?;
        let root = decode_id(&leg.root_hex)?;
        if let std::collections::btree_map::Entry::Vacant(entry) = by_root.entry(root) {
            entry.insert(contact.selected(wallet, root, 1, now)?);
        }
        let policy = &by_root[&root];
        let destination = policy.destination();
        let precision = Denomination::select(&registry, descriptor.nam_context(), asset)
            .map_err(|_| WalletError::Request)?
            .precision()
            .digits();
        let native = NamPaymentLeg::new(asset, destination, &leg.amount.to_string())?;
        if native.receiver.is_zero() {
            return Err(WalletError::Request);
        }
        proposal.legs.push(native);
        proposal.policies.push(policy.clone());
        recipients.push(BatchRecipientPlan {
            recipient: QuoteLeg {
                payment: leg.clone(),
                bundle_id_hex: hex::encode(policy.bundle_id()),
                policy_commitment_hex: hex::encode(policy.policy_commitment()),
                bundle_generation: policy.generation(),
            },
            destination,
            precision,
            valid_until: policy.valid_until(),
        });
    }
    if wallet.store.pndr_contact(&contact.change_root)?.is_some() {
        proposal.sender = Some(contact.selected(wallet, contact.change_root, 2, now)?);
    }

    let admission = select_admission(&descriptor, cut.verified_height, &request.deadline_choice);
    let fallback = SelectedAdmission {
        choice: DeadlineChoice::NoExpiration,
        wire: descriptor
            .admission_deadlines_enabled()
            .then_some(WalletAdmissionPolicy::NoExpiration),
    };
    let selected_admission = match &admission {
        Availability::Available { value } => value,
        Availability::Unavailable { .. } => &fallback,
    };
    let bound = transfer_resource_bound(&descriptor, selected_admission).ok();
    let policy = descriptor.resource_policy();
    let resource_policy_id = policy.id().map_err(|_| WalletError::Network)?;
    let resource_ok = bound.is_some_and(|bound| policy.check_capacity(bound).is_ok());
    // The current estimator authenticates one exact offered transaction. S05
    // split fees use the explicitly selected Zero or Custom policy.
    let fixed = request.fixed_parts.as_deref();
    let can_estimate =
        request.legs.len() <= OUTPUTS && fixed.is_none_or(|ends| ends.len() == 1) && resource_ok;
    let estimate = if can_estimate && matches!(request.fee_choice, FeeChoice::Suggested) {
        services
            .fee_estimate(
                view,
                &request.legs,
                crate::fee_estimator::MAX_AGE_SECONDS,
                allow_local,
                deadline,
            )
            .ok()
    } else {
        None
    };
    let fee = select_fee(
        &descriptor,
        unix_now()?,
        estimate.as_ref(),
        &request.fee_choice,
        selected_admission,
    );
    let blocking = if !descriptor.network_admission_allowed() {
        Some(BatchAssessment::NetworkAdmissionUnavailable)
    } else if matches!(&admission, Availability::Unavailable { .. }) {
        Some(BatchAssessment::AdmissionUnavailable)
    } else if matches!(&fee, Availability::Unavailable { .. }) {
        Some(BatchAssessment::FeeUnavailable)
    } else if !resource_ok {
        Some(BatchAssessment::ResourceUnavailable)
    } else if proposal.sender.is_none() {
        Some(BatchAssessment::SenderPolicyUnavailable)
    } else {
        None
    };

    let mut whole = BatchPartPlan::new(0, request.legs.len(), BatchAssessment::Ready);
    let mut parts = Vec::new();
    let mut split_failure = None;
    if let Some(blocked) = blocking {
        whole.assessment = blocked;
        split_failure = fixed.map(|_| blocked);
    } else {
        let Availability::Available { value } = &fee else {
            return Err(WalletError::Artifact);
        };
        let atoms = fee_atoms(&value.atoms).ok_or(WalletError::Artifact)?;
        let mut requirements = principal(&proposal.legs)?;
        add_fee(&mut requirements, u128::from(atoms))?;
        let funding = wallet.pndr_checked_batch_funding(view, &requirements)?;
        whole = measure(
            &proposal.legs,
            0,
            request.legs.len(),
            &funding,
            &Excluded::new(),
            atoms,
        )?
        .0;
        let terms = (selected_admission, atoms);
        if whole.assessment == BatchAssessment::Ready {
            if fixed.is_some_and(|ends| ends.len() > 1) {
                whole.assessment = BatchAssessment::FixedPartition;
            } else {
                proposal.qualify(
                    contact,
                    services,
                    &descriptor,
                    &mut whole,
                    terms,
                    request.previous_quote.as_ref(),
                )?;
                if fixed.is_some() {
                    if whole.assessment == BatchAssessment::Ready {
                        parts.push(whole.clone());
                    } else {
                        split_failure = Some(whole.assessment);
                    }
                }
            }
        }
        if (fixed.is_some() && parts.is_empty() && split_failure.is_none())
            || (fixed.is_none() && whole.assessment.is_capacity())
        {
            if matches!(request.fee_choice, FeeChoice::Suggested) {
                split_failure = Some(BatchAssessment::FeeUnavailable);
            } else {
                match partition(&proposal.legs, &funding, atoms, fixed, deadline)? {
                    Ok(mut selected) => {
                        for (index, part) in selected.iter_mut().enumerate() {
                            let previous = (index == 0)
                                .then_some(request.previous_quote.as_ref())
                                .flatten();
                            proposal.qualify(
                                contact,
                                services,
                                &descriptor,
                                part,
                                terms,
                                previous,
                            )?;
                            if part.assessment != BatchAssessment::Ready {
                                split_failure = Some(part.assessment);
                                break;
                            }
                        }
                        if split_failure.is_none() {
                            parts = selected;
                        }
                    }
                    Err(reason) => split_failure = Some(reason),
                }
            }
        }
    }
    let mut result = BatchSendPlanData {
        request: request.clone(),
        wallet_id,
        cut,
        planned_at: now,
        recipients,
        sender_valid_until: proposal
            .sender
            .as_ref()
            .map(CheckedReceivingPolicy::valid_until),
        plan_valid_until: 0,
        fee,
        admission,
        estimate,
        resource_policy_id,
        resource_upper_bound: bound.map_or([0; 7], |bound| bound.terms()),
        whole,
        parts,
        split_failure,
    };
    result.plan_valid_until = result.expiry().ok_or(WalletError::Arithmetic)?;
    if wallet.ordinary_plan_cut(view)? != (wallet_id, result.cut.clone()) {
        return Err(WalletError::JournalRollback);
    }
    let current = services.trusted_now()?;
    if current < now || current >= result.plan_valid_until {
        return Err(WalletError::ContactExpired);
    }
    if let Availability::Available { value } = &result.fee {
        if matches!(value.choice, FeeChoice::Suggested) {
            let estimate = result.estimate.as_ref().ok_or(WalletError::Artifact)?;
            let now = unix_now()?;
            if now < estimate.estimated_at || now > estimate.fresh_until {
                return Err(WalletError::History);
            }
        }
    }
    check_deadline(deadline)?;
    if !result.valid_for(request) {
        return Err(WalletError::Artifact);
    }
    Ok(result)
}

fn decode_id(value: &str) -> Result<Id> {
    let mut id = [0; 32];
    hex::decode_to_slice(value, &mut id).map_err(|_| WalletError::Request)?;
    Ok(id)
}

fn unix_now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| WalletError::History)?
        .as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: Id = [1; 32];

    fn leg(asset: Id, amount: u64) -> NamPaymentLeg {
        NamPaymentLeg::new(asset, [1; 32], &amount.to_string()).unwrap()
    }

    fn funding(cec: &[u64], token: &[u64]) -> CheckedBatchFunding {
        let mut result = CheckedBatchFunding::default();
        for (asset, notes) in [(NATIVE, cec), (TOKEN, token)] {
            for (index, &amount) in notes.iter().enumerate() {
                let mut id = asset;
                id[31] = u8::try_from(index + 1).unwrap();
                result.observe(asset, amount, id).unwrap();
            }
        }
        result
    }

    #[test]
    fn fragmented_whole_creates_two_disjoint_parts_and_charges_each_fee() {
        let legs = vec![
            leg(NATIVE, 10),
            leg(TOKEN, 30),
            leg(NATIVE, 10),
            leg(TOKEN, 30),
        ];
        let pool = funding(&[11, 11], &[30, 30]);
        let mut used = Excluded::new();
        let (whole, _) = measure(&legs, 0, legs.len(), &pool, &used, 1).unwrap();
        assert_eq!(whole.assessment, BatchAssessment::InputCapacity);
        assert_eq!(whole.input_count, Some(4));

        let guided = partition(&legs, &pool, 1, None, None).unwrap().unwrap();
        assert_eq!(
            guided.iter().map(|part| part.end).collect::<Vec<_>>(),
            [2, 4]
        );
        for part in guided {
            let (checked, inputs) = measure(&legs, part.start, part.end, &pool, &used, 1).unwrap();
            assert_eq!(checked.assessment, BatchAssessment::Ready);
            assert_eq!(checked.input_count, Some(2));
            assert!(checked.changes.is_empty());
            for note in inputs {
                assert!(used.insert(note.nullifier, note).is_none());
            }
        }
        let fee_short = funding(&[10, 11], &[30, 30]);
        assert_eq!(
            partition(&legs, &fee_short, 1, Some(&[2, 4]), None)
                .unwrap()
                .err(),
            Some(BatchAssessment::InsufficientCecFee)
        );
    }

    #[test]
    fn actual_change_and_eligible_totals_distinguish_shape_from_shortage() {
        let mut legs = vec![leg(NATIVE, 1); 5];
        legs.push(leg(TOKEN, 5));
        let pool = funding(&[10], &[10]);
        let (part, _) = measure(&legs, 0, legs.len(), &pool, &Excluded::new(), 1).unwrap();
        assert_eq!(part.assessment, BatchAssessment::OutputCapacity);
        assert_eq!(part.input_count, Some(2));
        assert_eq!(part.change_output_count, Some(2));

        let legs = vec![leg(TOKEN, 4)];
        let fragmented = funding(&[1], &[1, 1, 1, 1]);
        let (part, _) = measure(&legs, 0, 1, &fragmented, &Excluded::new(), 1).unwrap();
        assert_eq!(part.assessment, BatchAssessment::InputCapacity);
        assert_eq!(part.input_count, None);
        let (part, _) = measure(&legs, 0, 1, &fragmented, &Excluded::new(), 2).unwrap();
        assert_eq!(part.assessment, BatchAssessment::InsufficientCecFee);

        let short = funding(&[1], &[1, 1, 1]);
        let (part, _) = measure(&legs, 0, 1, &short, &Excluded::new(), 1).unwrap();
        assert_eq!(part.assessment, BatchAssessment::InsufficientPrincipal);
    }

    #[test]
    fn request_accepts_application_shape_and_refuses_invalid_fixed_ranges() {
        let mut request = BatchSendPlanRequest {
            legs: (1..=MAX_BATCH_SEND_LEGS)
                .map(|index| PaymentLeg {
                    root_hex: hex::encode([u8::try_from(index).unwrap(); 32]),
                    asset_hex: hex::encode(TOKEN),
                    amount: 1,
                })
                .collect(),
            memo: "audience".into(),
            fee_choice: FeeChoice::Custom { atoms: "1".into() },
            deadline_choice: DeadlineChoice::NoExpiration,
            expected_cut: None,
            fixed_parts: None,
            previous_quote: None,
        };
        let command = Command::PlanBatchSend {
            request: request.clone(),
        };
        let round_trip: Command =
            serde_json::from_slice(&serde_json::to_vec(&command).unwrap()).unwrap();
        assert!(request.valid() && command == round_trip);
        request.fixed_parts = Some(vec![1, 1, MAX_BATCH_SEND_LEGS]);
        assert!(!request.valid());
        request.fixed_parts = Some(vec![OUTPUTS + 1, MAX_BATCH_SEND_LEGS]);
        assert!(!request.valid());
        request.fixed_parts = None;
        request.legs.push(request.legs[0].clone());
        assert!(!request.valid());
    }
}
