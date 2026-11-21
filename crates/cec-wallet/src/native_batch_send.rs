//! Managed batch review and organizational linkage for the existing Send owner.
use super::*;
use crate::{
    native_amounts::Amount,
    native_privacy_display::DisplayValue,
    native_send_planning::{NativeApprovedSend, NativeSendPlan, SendApprovalFailure, SendChoices},
    native_session_operation_review::{observed_confirm_operation, original_request_sha256},
    pndr_api::{ActivityItem, FinancialState, InitialProtection, Quote, Response},
    pndr_send_contact::CheckedReceivingPolicy,
    protected_setup::network_store::BatchRecord,
    runtime_client::ClientError,
    runtime_ipc::{ResponseCode, ResponseStatus, RuntimeResponse},
    send_plan_policy::{Availability, FeeChoice, SelectedAdmission, SelectedFee},
    send_planning::{
        BatchAssessment, BatchChange, BatchPartPlan, BatchSendPlanData, BatchSendPlanRequest,
        BatchServiceBasis,
    },
    send_review::{
        BatchFinancialReviewView, BatchReviewChangeInput, BatchReviewInput, BatchReviewLegInput,
        ReviewAmount,
    },
};
use cec_crypto::pndr_nd1::Purpose;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    ops::Range,
    time::{SystemTime, UNIX_EPOCH},
};

/// Selects the existing one-row Send route or the managed multi-row route.
pub enum NativeDraftPaymentPlan {
    Send(NativeSendPlan),
    Batch(NativeBatchPlan),
}

struct BatchOwner<'a> {
    wallet: &'a NativeWallet,
    session: &'a Session,
    account: &'a AccountRoute,
    client: &'a RuntimeClient,
}

#[derive(Clone)]
struct AcquiredPlan {
    source: Id,
    context: AccountContext,
    client: Id,
    token: ViewToken,
    draft: Id,
    revision: Id,
    data: BatchSendPlanData,
}

pub struct NativeBatchPlan {
    acquired: AcquiredPlan,
    displayed: bool,
}

/// The selected disposition conveys no financial approval. Before the first
/// approval it is ephemeral. Afterward the protected store owns its membership.
pub struct NativeBatchSelection {
    record: BatchRecord,
    token: ViewToken,
    initial: Option<AcquiredPlan>,
}

impl NativeBatchSelection {
    pub fn id(&self) -> Id {
        self.record.id
    }

    /// For exact recovery of a possibly completed protected selection write.
    pub fn selection_operation(&self) -> Id {
        self.record.fix_operation()
    }
}

pub struct NativeBatchReview {
    acquired: AcquiredPlan,
    record: BatchRecord,
    part: usize,
    command: Command,
    request_hash: Id,
    preview: ActionPreview,
    summary: BatchPaymentSummary,
    view: BatchFinancialReviewView,
    displayed: bool,
}

impl NativeBatchReview {
    pub fn original_id(&self) -> &str {
        self.command
            .command_id()
            .expect("batch review owns a Confirm")
    }

    pub fn association_operation(&self) -> Id {
        self.record
            .association_operation(self.part, self.request_hash)
            .expect("reviewed batch part")
    }
}

pub enum BatchPartReviewFailure {
    Guarded(WalletError),
    Unavailable(Box<BatchPaymentSummary>),
}

impl From<WalletError> for BatchPartReviewFailure {
    fn from(cause: WalletError) -> Self {
        Self::Guarded(cause)
    }
}

pub struct BatchApprovalFailure {
    pub original: SendApprovalFailure,
    pub selection_operation: Id,
    pub association_operation: Id,
}

redact!(
    NativeBatchPlan,
    NativeBatchSelection,
    NativeBatchReview,
    BatchApprovalFailure,
    BatchPartReviewFailure
);

#[derive(Serialize)]
pub struct BatchPaymentSummary {
    pub source_account: Id,
    pub wallet: Id,
    pub network: Id,
    pub configuration: Id,
    pub profile: Id,
    pub genesis: Id,
    pub draft: Id,
    pub revision: Id,
    pub selected_batch: Option<Id>,
    pub plan_id: Id,
    pub selected_plan_id: Option<Id>,
    pub cut: crate::ordinary_balances::OrdinaryBalanceCut,
    pub plan_valid_until: u64,
    pub fee: Availability<SelectedFee>,
    pub admission: Availability<SelectedAdmission>,
    pub resource_policy_id: Id,
    pub resource_upper_bound: [u64; 7],
    pub distinct_recipients: usize,
    pub transaction_count: Option<usize>,
    pub principal: Vec<ReviewAmount>,
    pub total_cec_fee_atoms: Option<String>,
    pub total_cec_funding_atoms: Option<String>,
    pub whole_assessment: BatchAssessment,
    pub whole_input_count: Option<u8>,
    pub whole_change_output_count: Option<u8>,
    pub split_failure: Option<BatchAssessment>,
    pub proposed_parts: Vec<BatchPaymentPart>,
    pub unqualified_legs: Vec<BatchPaymentLeg>,
    pub fixed_assignment: Option<Vec<Range<usize>>>,
    pub partial_completion_possible: bool,
    pub recipient_message: String,
    pub message_audience: Vec<String>,
}

#[derive(Serialize)]
pub struct BatchPaymentPart {
    pub rows: Range<usize>,
    pub legs: Vec<BatchPaymentLeg>,
    pub fee_atoms: String,
    pub quote_id: String,
    pub quote_valid_until: u64,
    pub terms: BatchTermsStatus,
    pub input_count: Option<u8>,
    pub change_output_count: Option<u8>,
    pub changes: Vec<BatchChange>,
    pub service: Option<BatchServiceBasis>,
    pub funding_conditional: bool,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchTermsStatus {
    CurrentAtReviewedCut,
    ForecastRevalidatedBeforeApproval,
    RetainedOriginal,
}

#[derive(Clone, Serialize)]
pub struct BatchPaymentLeg {
    pub root: String,
    pub destination: String,
    pub bundle: String,
    pub policy: String,
    pub generation: u64,
    pub valid_until: u64,
    pub amount: ReviewAmount,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchOriginalState {
    Unapproved,
    AssociationUncertain,
    Retained,
    Unknown,
    Pending,
    Refused,
    Retired,
    Verified,
}

#[derive(Serialize)]
pub struct BatchObservationView {
    pub batch: Id,
    pub complete: bool,
    pub parts: Vec<BatchOriginalView>,
    pub fees: BatchFeeTotals,
}

#[derive(Serialize)]
pub struct BatchFeeTotals {
    pub approved_cec: Option<DisplayValue<Amount>>,
    pub collected_cec: Option<DisplayValue<Amount>>,
}

#[derive(Serialize)]
pub struct BatchOriginalView {
    pub rows: Range<usize>,
    pub original_id: String,
    pub request_hash: Option<Id>,
    pub state: BatchOriginalState,
    pub historical_transport: Option<ResponseStatus>,
    pub operation: Option<ActivityItem>,
    pub fee_detail: Option<NativeFeeDisplay>,
}

struct BatchProposal {
    legs: Vec<PaymentLeg>,
    memo: String,
    policy: Vec<CheckedReceivingPolicy>,
    selected_fee: Option<u64>,
}

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(refused)
}

fn check_batch_clock(data: &BatchSendPlanData) -> Result<()> {
    let now = now()?;
    if now < data.planned_at || now >= data.plan_valid_until {
        return Err(WalletError::ContactExpired);
    }
    Ok(())
}

fn part_intent(legs: &[PaymentLeg], memo: &str) -> Result<Id> {
    Ok(hash(&encode(&(
        "cec-native-batch-part-intent-v1",
        legs,
        memo,
    ))?))
}

impl BatchOwner<'_> {
    fn identity(&self) -> Result<Id> {
        self.client
            .check_managed_session(&self.wallet.authority, self.session)
            .map_err(refused)?;
        self.client.managed_identity().map_err(refused)
    }
}

impl NativeNetwork {
    /// Enter ordinary Send from a protected editor draft. The one-row variant
    /// uses the same review and original ID as a direct single Send.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_draft_payment(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        id: Id,
        revision: Id,
        inputs: &[SignedInput<'_>],
        choices: SendChoices,
    ) -> Result<NativeDraftPaymentPlan> {
        let token = self.token()?;
        let draft = self.draft(&token, account, id)?;
        require(draft.revision == revision)?;
        if draft.fields.rows.len() == 1 {
            return self
                .plan_send(
                    wallet, session, account, client, id, revision, inputs, choices,
                )
                .map(NativeDraftPaymentPlan::Send);
        }
        self.plan_batch_send(
            wallet, session, account, client, id, revision, inputs, choices,
        )
        .map(NativeDraftPaymentPlan::Batch)
    }

    fn checked_batch_proposal(
        &self,
        token: &ViewToken,
        account: &AccountRoute,
        id: Id,
        revision: Id,
        inputs: &[SignedInput<'_>],
        refresh: bool,
        offset: usize,
        trusted_now: u64,
    ) -> Result<BatchProposal> {
        self.draft_scope(token, account)?;
        let draft = self
            .state
            .drafts
            .iter()
            .find(|draft| {
                draft.id == id && draft.revision == revision && draft.account == account.identity
            })
            .ok_or(WalletError::RecoveryGuarded)?;
        require(
            draft.batch.is_some()
                && draft.fields.rows.len() > 1
                && draft.fields.request_id.is_none()
                && inputs.len() == draft.fields.rows.len(),
        )?;
        let context = account.context();
        let mut checked_policies = BTreeMap::new();
        let mut policy = Vec::with_capacity(inputs.len());
        for (index, (input, row)) in inputs.iter().zip(&draft.fields.rows).enumerate() {
            let SignedInput::Receiving {
                bytes,
                intended_contact,
                expected_delivery,
            } = input
            else {
                return Err(WalletError::Request);
            };
            let root = intended_contact.contact_exchange_bytes();
            require(
                (refresh || *bytes == row.input)
                    && expected_delivery.network() == context.network
                    && expected_delivery.config() == context.configuration
                    && expected_delivery.profile() == context.profile
                    && expected_delivery.genesis() == context.genesis
                    && expected_delivery.purpose() == Purpose::Delivery
                    && input.matches_payment(&row.payment, None, &draft.fields.memo),
            )?;
            let checked = match checked_policies.entry((root, *bytes)) {
                std::collections::btree_map::Entry::Occupied(existing) => {
                    let checked: &CheckedReceivingPolicy = existing.get();
                    require(checked.context() == *expected_delivery)?;
                    checked.clone()
                }
                std::collections::btree_map::Entry::Vacant(entry) => {
                    // The owning plan below establishes current accepted history.
                    // This check authenticates the exact saved bytes and context.
                    let checked = CheckedReceivingPolicy::verify_inner(
                        bytes,
                        root,
                        expected_delivery,
                        trusted_now,
                        false,
                        false,
                    )?;
                    entry.insert(checked.clone());
                    checked
                }
            };
            if index >= offset
                && !(checked.issued_at() <= trusted_now && trusted_now < checked.valid_until())
            {
                return Err(WalletError::ContactExpired);
            }
            policy.push(checked);
        }
        Ok(BatchProposal {
            legs: draft
                .fields
                .rows
                .iter()
                .map(|row| row.payment.clone())
                .collect(),
            memo: draft.fields.memo.clone(),
            policy,
            selected_fee: (!refresh).then(|| draft.selected_fee()).flatten(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn plan_batch_send(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        id: Id,
        revision: Id,
        inputs: &[SignedInput<'_>],
        choices: SendChoices,
    ) -> Result<NativeBatchPlan> {
        let owner = BatchOwner {
            wallet,
            session,
            account,
            client,
        };
        let (token, _, _, _) = self.ordinary_balance_binding(wallet, session, account)?;
        let proposal =
            self.checked_batch_proposal(&token, account, id, revision, inputs, false, 0, now()?)?;
        require(!choices.maximum)?;
        let request = proposal.request(0, choices, None)?;
        let acquired =
            self.acquire_batch_plan(&owner, token, id, revision, &proposal, 0, request)?;
        Ok(NativeBatchPlan {
            acquired,
            displayed: false,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn acquire_batch_plan(
        &self,
        owner: &BatchOwner<'_>,
        token: ViewToken,
        draft: Id,
        revision: Id,
        proposal: &BatchProposal,
        offset: usize,
        request: BatchSendPlanRequest,
    ) -> Result<AcquiredPlan> {
        let (_, source, wallet_id, context) =
            self.ordinary_balance_binding(owner.wallet, owner.session, owner.account)?;
        self.ordinary_balance_cached(&token)?;
        let client = owner.identity()?;
        owner
            .wallet
            .current_chain_observation(owner.session)
            .map_err(refused)?;
        let Response::BatchSendPlan { plan: data } = owner
            .client
            .contact_payment(Command::PlanBatchSend {
                request: request.clone(),
            })
            .map_err(refused)?
        else {
            return Err(WalletError::Request);
        };
        require(
            data.valid_for(&request)
                && data.wallet_id == wallet_id
                && data.cut.network == context.network
                && data.cut.config == context.configuration
                && data.cut.profile == context.profile
                && data.cut.genesis == context.genesis,
        )?;
        owner
            .wallet
            .authority
            .chain_trust()
            .map_err(refused)?
            .ok_or(WalletError::RecoveryGuarded)?
            .check_ordinary_cut(&data.cut)
            .map_err(refused)?;
        owner
            .wallet
            .current_chain_observation(owner.session)
            .map_err(refused)?;
        require(data.recipients.len() == proposal.policy.len() - offset)?;
        for (recipient, policy) in data.recipients.iter().zip(&proposal.policy[offset..]) {
            require(
                recipient.recipient.payment.root_hex == hex::encode(policy.root())
                    && recipient.recipient.bundle_id_hex == hex::encode(policy.bundle_id())
                    && recipient.recipient.policy_commitment_hex
                        == hex::encode(policy.policy_commitment())
                    && recipient.recipient.bundle_generation == policy.generation()
                    && recipient.valid_until == policy.valid_until()
                    && recipient.destination == policy.destination(),
            )?;
        }
        self.ordinary_balance_publish(&token, || check_batch_clock(&data))??;
        Ok(AcquiredPlan {
            source,
            context,
            client,
            token,
            draft,
            revision,
            data,
        })
    }

    fn revalidate_batch_plan(
        &self,
        owner: &BatchOwner<'_>,
        plan: &AcquiredPlan,
        inputs: &[SignedInput<'_>],
        offset: usize,
    ) -> Result<(BatchProposal, AcquiredPlan)> {
        require(owner.identity()? == plan.client)?;
        let proposal = self.checked_batch_proposal(
            &plan.token,
            owner.account,
            plan.draft,
            plan.revision,
            inputs,
            plan.data.request.fixed_parts.is_some(),
            offset,
            now()?,
        )?;
        let mut request = plan.data.request.clone();
        require(request.legs == proposal.legs[offset..] && request.memo == proposal.memo)?;
        request.expected_cut = Some(plan.data.cut.clone());
        request.previous_quote = plan
            .data
            .parts
            .first()
            .unwrap_or(&plan.data.whole)
            .quote
            .clone();
        let current = self.acquire_batch_plan(
            owner,
            plan.token.clone(),
            plan.draft,
            plan.revision,
            &proposal,
            offset,
            request,
        )?;
        require(
            current.source == plan.source
                && current.context == plan.context
                && plan.data.same_fixed_plan(&current.data),
        )?;
        Ok((proposal, current))
    }

    /// Publish current whole-batch facts before asking for a disposition.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_batch_plan<T>(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        plan: &mut NativeBatchPlan,
        inputs: &[SignedInput<'_>],
        publish: impl FnOnce(&BatchPaymentSummary) -> T,
    ) -> Result<T> {
        let owner = BatchOwner {
            wallet,
            session,
            account,
            client,
        };
        self.revalidate_batch_plan(&owner, &plan.acquired, inputs, 0)?;
        let summary = plan.acquired.summary(None, None, &[], 0)?;
        self.ordinary_balance_publish(&plan.acquired.token, || {
            check_batch_clock(&plan.acquired.data)?;
            let result = publish(&summary);
            plan.displayed = true;
            Ok(result)
        })?
    }

    /// Record explicit local disposition choice in an opaque handle. Fixing
    /// protected membership and native consent happen at first approval.
    #[allow(clippy::too_many_arguments)]
    pub fn select_batch_plan(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        plan: NativeBatchPlan,
        inputs: &[SignedInput<'_>],
        allow_split: bool,
    ) -> Result<NativeBatchSelection> {
        require(plan.displayed)?;
        let owner = BatchOwner {
            wallet,
            session,
            account,
            client,
        };
        let (proposal, _) = self.revalidate_batch_plan(&owner, &plan.acquired, inputs, 0)?;
        let data = &plan.acquired.data;
        require(if allow_split {
            data.whole.assessment.is_capacity()
        } else {
            data.whole.assessment == BatchAssessment::Ready
        })?;
        let parts = plan.acquired.parts();
        require(!parts.is_empty() && (!allow_split || parts.len() > 1))?;
        let assignments = parts
            .iter()
            .map(|part| {
                let rows = part.start..part.end;
                Ok((
                    rows.clone(),
                    part_intent(&proposal.legs[rows], &proposal.memo)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let plan_id = plan.acquired.plan_id()?;
        let record = BatchRecord::new(
            plan.acquired.source,
            plan.acquired.draft,
            plan.acquired.revision,
            plan_id,
            proposal.legs.len(),
            data.recipients.iter().map(|r| r.precision).collect(),
            assignments,
        )?;
        require(
            self.batch_record(record.source, record.draft, record.revision)?
                .is_none(),
        )?;
        let token = plan.acquired.token.clone();
        self.ordinary_balance_publish(&token, || NativeBatchSelection {
            record,
            token: token.clone(),
            initial: Some(plan.acquired),
        })
    }

    /// Discover an authenticated pending batch CAS operation after process
    /// loss. Pass the returned ID to the existing exact open_saved recovery.
    pub fn pending_batch_operation(
        directory: &Path,
        vault: Id,
        current: Credential<'_>,
    ) -> Result<Option<Id>> {
        ProtectedSetup::open(directory, vault, current)?.pending_batch_operation()
    }

    /// Reacquire previously fixed membership after a new cut, local mutation
    /// or cold process. There is no payment authority in this handle.
    pub fn open_batch_selection(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        id: Id,
        revision: Id,
    ) -> Result<NativeBatchSelection> {
        let (token, source, _, _) = self.ordinary_balance_binding(wallet, session, account)?;
        let record = self
            .batch_record(source, id, revision)?
            .ok_or(WalletError::RecoveryGuarded)?;
        self.ordinary_balance_publish(&token, || NativeBatchSelection {
            record,
            token: token.clone(),
            initial: None,
        })
    }

    fn batch_record(&self, source: Id, draft: Id, revision: Id) -> Result<Option<BatchRecord>> {
        self.ordinary_balance_sample()?;
        Ok(self
            .snapshot
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?
            .batch(source, draft, revision)
            .cloned())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn review_batch_part(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &Arc<RuntimeClient>,
        selection: &NativeBatchSelection,
        inputs: &[SignedInput<'_>],
        index: usize,
        choices: SendChoices,
    ) -> std::result::Result<NativeBatchReview, BatchPartReviewFailure> {
        let owner = BatchOwner {
            wallet,
            session,
            account,
            client,
        };
        self.ordinary_balance_cached(&selection.token)?;
        let record = &selection.record;
        let prior = self.prior_batch_parts(&owner, client, selection, index)?;
        let offset = record.parts.get(index).ok_or(WalletError::Request)?.start;
        let (proposal, plan) = if let Some(initial) = &selection.initial {
            require(
                index == 0
                    && choices.fee == initial.data.request.fee_choice
                    && choices.deadline == initial.data.request.deadline_choice
                    && !choices.maximum,
            )?;
            let (proposal, _) = self.revalidate_batch_plan(&owner, initial, inputs, 0)?;
            (proposal, initial.clone())
        } else {
            let proposal = self.checked_batch_proposal(
                &selection.token,
                account,
                record.draft,
                record.revision,
                inputs,
                true,
                offset,
                now()?,
            )?;
            require(!choices.maximum)?;
            let ends = record.parts[index..]
                .iter()
                .map(|part| part.end - offset)
                .collect();
            let request = proposal.request(offset, choices, Some(ends))?;
            let plan = self.acquire_batch_plan(
                &owner,
                selection.token.clone(),
                record.draft,
                record.revision,
                &proposal,
                offset,
                request,
            )?;
            (proposal, plan)
        };
        require(plan.source == record.source)?;
        require(
            plan.data
                .recipients
                .iter()
                .map(|r| r.precision)
                .eq(record.precision[offset..].iter().copied()),
        )?;
        let summary = plan.summary(Some(record), Some(&proposal), &prior, offset)?;
        let current_parts = plan.parts();
        if current_parts.is_empty() {
            return self.ordinary_balance_publish(&plan.token, || {
                Err(BatchPartReviewFailure::Unavailable(Box::new(summary)))
            })?;
        }
        require(current_parts.len() == record.parts.len() - index)?;
        for (actual, fixed) in current_parts.iter().zip(&record.parts[index..]) {
            require(
                actual.start + offset == fixed.start
                    && actual.end + offset == fixed.end
                    && part_intent(
                        &plan.data.request.legs[actual.start..actual.end],
                        &plan.data.request.memo,
                    )? == fixed.intent,
            )?;
        }
        let part = &current_parts[0];
        let quote = part.quote.clone().ok_or(WalletError::RecoveryGuarded)?;
        let command_id = record.child_id(index).ok_or(WalletError::Request)?;
        let view = plan.financial_review(&command_id, part, &quote)?;
        let command = Command::Confirm { command_id, quote };
        let request_hash = original_request_sha256(&command)?;
        let preview = wallet.preview_command(
            session,
            &TypedRuntimeCommand::ContactPayment {
                operation: command.clone(),
            },
        )?;
        let token = plan.token.clone();
        Ok(self.ordinary_balance_publish(&token, || NativeBatchReview {
            acquired: plan,
            record: record.clone(),
            part: index,
            command,
            request_hash,
            preview,
            summary,
            view,
            displayed: false,
        })?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn publish_batch_review<T>(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        review: &mut NativeBatchReview,
        inputs: &[SignedInput<'_>],
        publish: impl FnOnce(&BatchPaymentSummary, &BatchFinancialReviewView) -> T,
    ) -> Result<T> {
        let owner = BatchOwner {
            wallet,
            session,
            account,
            client,
        };
        let offset = review.record.parts[review.part].start;
        self.revalidate_batch_plan(&owner, &review.acquired, inputs, offset)?;
        self.ordinary_balance_publish(&review.acquired.token, || {
            check_batch_clock(&review.acquired.data)?;
            let result = publish(&review.summary, &review.view);
            review.displayed = true;
            Ok(result)
        })?
    }

    #[allow(clippy::too_many_arguments)]
    pub fn approve_batch_part(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &Arc<RuntimeClient>,
        review: NativeBatchReview,
        inputs: &[SignedInput<'_>],
    ) -> std::result::Result<NativeApprovedSend, BatchApprovalFailure> {
        let original_id = review.original_id().to_owned();
        let association_operation = review.association_operation();
        let selection_operation = review.record.fix_operation();
        let mut retained_original = None;
        let mut retention_may_have_completed = false;
        let result = (|| {
            require(review.displayed)?;
            let owner = BatchOwner {
                wallet,
                session,
                account,
                client,
            };
            let offset = review.record.parts[review.part].start;
            self.revalidate_batch_plan(&owner, &review.acquired, inputs, offset)?;
            let fixed = self.batch_record(
                review.record.source,
                review.record.draft,
                review.record.revision,
            )?;
            require(
                fixed
                    .as_ref()
                    .map_or(review.part == 0, |record| record == &review.record)
                    && review.record.parts[review.part].request_hash.is_none(),
            )?;
            check_batch_clock(&review.acquired.data)?;
            // The native consent grant stays local until the exact disposition
            // and request association are durable. Invalid previews leave no binding.
            let authorization = wallet.approve(session, &review.preview)?;
            if fixed.is_none() {
                self.commit_batch(|store, parent| store.fix_batch(parent, &review.record))?;
            }
            let request_hash = review.request_hash;
            // The association owns the exact request hash before either local
            // original record is written. An interrupted write never re-arms it.
            retention_may_have_completed = true;
            self.commit_batch(|store, parent| {
                store.associate_batch_original(parent, review.record.id, review.part, request_hash)
            })?;
            let token = self.token()?;
            retained_original = Some(self.retain_managed_original(
                wallet,
                session,
                &token,
                account,
                client,
                TypedRuntimeCommand::ContactPayment {
                    operation: review.command,
                },
            )?);
            require(retained_original.as_ref().is_some_and(|original| {
                original.request_sha256_hex() == hex::encode(request_hash)
            }))?;
            self.ordinary_balance_publish(&token, || check_batch_clock(&review.acquired.data))??;
            Ok(authorization)
        })();
        match result {
            Ok(authorization) => Ok(NativeApprovedSend::from_retained(
                retained_original.expect("approval retained the original"),
                authorization,
            )),
            Err(cause) => Err(BatchApprovalFailure {
                original: SendApprovalFailure {
                    cause,
                    original_id,
                    retained_original,
                    retention_may_have_completed,
                },
                selection_operation,
                association_operation,
            }),
        }
    }

    fn commit_batch(
        &mut self,
        update: impl FnOnce(&NetworkStore, Id) -> Result<NetworkSnapshot>,
    ) -> Result<()> {
        self.ordinary_balance_sample()?;
        self.revoke_public_receiving();
        self.generation = self.generation.checked_add(1).ok_or(WalletError::Limit)?;
        self.uncertain = true;
        let (authority, session) = self.native()?.clone();
        let store = self.store.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let parent = self
            .snapshot
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?
            .digest();
        self.snapshot = Some(
            authority
                .publish_session(&session, || update(store, parent))
                .map_err(refused)??,
        );
        self.uncertain = false;
        self.ordinary_balance_sample()
    }
}

impl NativeNetwork {
    fn prior_batch_parts(
        &self,
        owner: &BatchOwner<'_>,
        client: &Arc<RuntimeClient>,
        selection: &NativeBatchSelection,
        index: usize,
    ) -> Result<Vec<Quote>> {
        let (_, source, _, _) =
            self.ordinary_balance_binding(owner.wallet, owner.session, owner.account)?;
        let record = &selection.record;
        require(
            source == record.source
                && index < record.parts.len()
                && record.parts[index].request_hash.is_none(),
        )?;
        let saved = self.batch_record(record.source, record.draft, record.revision)?;
        match (selection.initial.is_some(), saved.as_ref()) {
            (true, None) if index == 0 => {}
            (false, Some(current)) if current == record => {}
            _ => return Err(WalletError::RecoveryGuarded),
        }
        (0..index)
            .map(|part| {
                let (status, quote) =
                    self.observe_batch_child(owner, client, record, part, None)?;
                require(
                    status.state == BatchOriginalState::Verified
                        && status.operation.as_ref().is_some_and(|operation| {
                            operation.initial_protection == InitialProtection::Established
                        }),
                )?;
                quote.ok_or(WalletError::RecoveryGuarded)
            })
            .collect()
    }

    /// Read the exact protected group and its original owner results. The view
    /// can be reopened without a working draft or an in-memory review handle.
    pub fn observe_batch(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &Arc<RuntimeClient>,
        id: Id,
        revision: Id,
    ) -> Result<BatchObservationView> {
        let owner = BatchOwner {
            wallet,
            session,
            account,
            client,
        };
        let (token, fee_owner) = self.fee_display_owner(wallet, session, account, client)?;
        let record = self
            .batch_record(account.digest()?, id, revision)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let mut parts = Vec::with_capacity(record.parts.len());
        for index in 0..record.parts.len() {
            parts.push(
                self.observe_batch_child(&owner, client, &record, index, Some(&fee_owner))?
                    .0,
            );
        }
        let complete = parts.iter().all(|part| {
            part.state == BatchOriginalState::Verified
                && part.operation.as_ref().is_some_and(|operation| {
                    operation.initial_protection == InitialProtection::Established
                })
        });
        let hidden = self.hide_amounts()?;
        let fees = batch_fee_totals(&parts)?;
        if hidden {
            for part in &mut parts {
                // ActivityItem carries raw amounts inside the exact legs.
                // Publish financial status and redacted fee detail instead.
                part.operation = None;
            }
        }
        self.ordinary_balance_publish(&token, || BatchObservationView {
            batch: record.id,
            complete,
            parts,
            fees,
        })
    }

    fn observe_batch_child(
        &self,
        owner: &BatchOwner<'_>,
        client: &Arc<RuntimeClient>,
        record: &BatchRecord,
        index: usize,
        fee_owner: Option<&super::fee_states::FeeDisplayOwner<'_>>,
    ) -> Result<(BatchOriginalView, Option<Quote>)> {
        let part = &record.parts[index];
        let original_id = record.child_id(index).ok_or(WalletError::RecoveryGuarded)?;
        let mut view = BatchOriginalView {
            rows: part.start..part.end,
            original_id,
            request_hash: part.request_hash,
            state: BatchOriginalState::Unapproved,
            historical_transport: None,
            operation: None,
            fee_detail: None,
        };
        let Some(request_hash) = part.request_hash else {
            return Ok((view, None));
        };
        if client
            .batch_original_incomplete(&view.original_id, request_hash)
            .map_err(refused)?
        {
            view.state = BatchOriginalState::AssociationUncertain;
            return Ok((view, None));
        }
        let route = self.open_original_with_client(
            owner.wallet,
            owner.session,
            owner.account,
            client,
            &view.original_id,
        )?;
        require(route.request_sha256_hex() == hex::encode(request_hash))?;
        let retained = route.load_original().map_err(refused)?;
        let TypedRuntimeCommand::ContactPayment {
            operation: original @ Command::Confirm { command_id, quote },
        } = retained.command()
        else {
            return Err(WalletError::RecoveryGuarded);
        };
        require(
            command_id == &view.original_id
                && quote.request_id.is_none()
                && quote.legs.len() == part.end - part.start
                && part_intent(&quote.payments(), &quote.memo)? == part.intent,
        )?;
        let (receipt, attempted) = match client.recorded_response(&retained) {
            Ok(receipt) => {
                let attempted = receipt.is_some();
                (receipt, attempted)
            }
            Err(ClientError::UnknownQueryOriginal) => (None, true),
            Err(error) => return Err(refused(error)),
        };
        view.historical_transport = attempted.then(|| {
            receipt
                .as_ref()
                .map_or(ResponseStatus::Unknown, |reply| reply.status)
        });
        if !attempted {
            view.state = BatchOriginalState::Retained;
            view.fee_detail = fee_owner
                .map(|owner| owner.observe_retained(&retained, None))
                .transpose()?;
            return Ok((view, Some(quote.clone())));
        }
        let observation = match client.query_original(&retained) {
            Ok(response) => Some(response),
            Err(ClientError::UnknownQueryOriginal) => None,
            Err(error) => return Err(refused(error)),
        };
        let operation = observation
            .as_ref()
            .map(|response| observed_confirm_operation(original, response))
            .transpose()?
            .flatten();
        view.state = classify_batch_child(operation, receipt.as_ref());
        view.operation = operation.cloned();
        view.fee_detail = fee_owner
            .map(|owner| owner.observe_retained(&retained, view.historical_transport))
            .transpose()?;
        Ok((view, Some(quote.clone())))
    }
}

fn batch_fee_totals(parts: &[BatchOriginalView]) -> Result<BatchFeeTotals> {
    let mut totals = BatchFeeTotals {
        approved_cec: None,
        collected_cec: None,
    };
    let Some(details) = parts
        .iter()
        .map(|part| part.fee_detail.as_ref())
        .collect::<Option<Vec<_>>>()
    else {
        return Ok(totals);
    };
    let Some(first) = details.first() else {
        return Ok(totals);
    };
    totals.approved_cec = Some(sum_fees(
        details.iter().map(|child| &child.approved_fee_cec),
    )?);
    let zero = DisplayValue::project(
        cec_nam::amount::Atomic(0).into(),
        first.approved_fee_cec.exact().is_none(),
    );
    if first.owning_cut.is_some()
        && details.iter().all(|child| {
            child.owning_cut == first.owning_cut && child.checkpoint == first.checkpoint
        })
        && let Some(collected) = details
            .iter()
            .map(|child| {
                child
                    .collection
                    .as_ref()
                    .map(|collection| &collection.fee_cec)
                    .or_else(|| child.released_uncollected.as_ref().map(|_| &zero))
            })
            .collect::<Option<Vec<_>>>()
    {
        totals.collected_cec = Some(sum_fees(collected.into_iter())?);
    }
    Ok(totals)
}

fn sum_fees<'a>(
    fees: impl Iterator<Item = &'a DisplayValue<Amount>>,
) -> Result<DisplayValue<Amount>> {
    let mut atoms = 0u128;
    for fee in fees {
        let Some(fee) = fee.exact() else {
            return Ok(DisplayValue::Hidden);
        };
        atoms = atoms
            .checked_add(fee.atomic().0)
            .ok_or(WalletError::Limit)?;
    }
    Ok(DisplayValue::Visible {
        value: cec_nam::amount::Atomic(atoms).into(),
    })
}

pub(crate) fn classify_batch_child(
    operation: Option<&ActivityItem>,
    receipt: Option<&RuntimeResponse>,
) -> BatchOriginalState {
    match operation.map(|value| value.financial) {
        Some(FinancialState::VerifiedFinal) => BatchOriginalState::Verified,
        Some(FinancialState::IntentRetained | FinancialState::Preparing) => {
            BatchOriginalState::Pending
        }
        Some(FinancialState::RetiredUncollected) => BatchOriginalState::Retired,
        // A refusal from the native backend can follow durable admission. Only
        // a recorded refusal at the pre-forward IPC boundary proves this
        // original did not reach its actor on the one permitted attempt.
        None if receipt.is_some_and(|r| {
            r.status == ResponseStatus::Refused
                && matches!(
                    r.error_code,
                    Some(
                        ResponseCode::InvalidFrame
                            | ResponseCode::WrongLane
                            | ResponseCode::UnauthorizedPeer
                            | ResponseCode::ActorUnavailable
                    )
                )
        }) =>
        {
            BatchOriginalState::Refused
        }
        _ => BatchOriginalState::Unknown,
    }
}

impl BatchProposal {
    fn request(
        &self,
        offset: usize,
        choices: SendChoices,
        fixed_parts: Option<Vec<usize>>,
    ) -> Result<BatchSendPlanRequest> {
        if let Some(fee) = self.selected_fee {
            require(match &choices.fee {
                FeeChoice::Zero => fee == 0,
                FeeChoice::Custom { atoms } => atoms == &fee.to_string(),
                FeeChoice::Suggested => false,
            })?;
        }
        Ok(BatchSendPlanRequest {
            legs: self.legs[offset..].to_vec(),
            memo: self.memo.clone(),
            fee_choice: choices.fee,
            deadline_choice: choices.deadline,
            expected_cut: None,
            previous_quote: None,
            fixed_parts,
        })
    }
}

impl AcquiredPlan {
    fn plan_id(&self) -> Result<Id> {
        Ok(hash(&encode(&(
            "cec-native-batch-plan-v1",
            self.source,
            self.draft,
            self.revision,
            &self.data,
        ))?))
    }

    fn parts(&self) -> &[BatchPartPlan] {
        if !self.data.parts.is_empty() {
            &self.data.parts
        } else if self.data.whole.assessment == BatchAssessment::Ready {
            std::slice::from_ref(&self.data.whole)
        } else {
            &[]
        }
    }

    fn financial_review(
        &self,
        command_id: &str,
        part: &BatchPartPlan,
        quote: &Quote,
    ) -> Result<BatchFinancialReviewView> {
        let legs = self.data.recipients[part.start..part.end]
            .iter()
            .map(|recipient| BatchReviewLegInput {
                destination: recipient.destination,
                precision: recipient.precision,
                valid_until: recipient.valid_until,
            })
            .collect::<Vec<_>>();
        let changes = part
            .changes
            .iter()
            .map(|change| BatchReviewChangeInput {
                asset: change.asset,
                atoms: change.amount,
            })
            .collect::<Vec<_>>();
        BatchFinancialReviewView::from_authenticated_plan(
            self.source,
            command_id,
            quote,
            BatchReviewInput {
                wallet_id: self.data.wallet_id,
                cut: &self.data.cut,
                legs: &legs,
                fee_choice: &self.data.request.fee_choice,
                deadline_choice: &self.data.request.deadline_choice,
                resource_policy_id: self.data.resource_policy_id,
                resource_upper_bound: self.data.resource_upper_bound,
                input_count: part.input_count.ok_or(WalletError::RecoveryGuarded)?,
                change_output_count: part
                    .change_output_count
                    .ok_or(WalletError::RecoveryGuarded)?,
                changes: &changes,
                planned_at: self.data.planned_at,
                sender_valid_until: self
                    .data
                    .sender_valid_until
                    .ok_or(WalletError::RecoveryGuarded)?,
                plan_valid_until: part
                    .plan_valid_until()
                    .ok_or(WalletError::RecoveryGuarded)?,
                fee_estimate: self.data.estimate.as_ref(),
            },
        )
    }

    fn summary(
        &self,
        record: Option<&BatchRecord>,
        proposal: Option<&BatchProposal>,
        prior: &[Quote],
        offset: usize,
    ) -> Result<BatchPaymentSummary> {
        let mut proposed_parts = Vec::new();
        for (index, quote) in prior.iter().enumerate() {
            let record = record.ok_or(WalletError::RecoveryGuarded)?;
            let proposal = proposal.ok_or(WalletError::RecoveryGuarded)?;
            let fixed = &record.parts[index];
            let rows = fixed.start..fixed.end;
            let legs = quote
                .legs
                .iter()
                .zip(rows.clone())
                .map(|(leg, row)| {
                    let policy = &proposal.policy[row];
                    require(
                        leg.bundle_id_hex == hex::encode(policy.bundle_id())
                            && leg.bundle_generation == policy.generation()
                            && leg.policy_commitment_hex == hex::encode(policy.policy_commitment()),
                    )?;
                    BatchPaymentLeg::from_policy(
                        leg,
                        policy.destination(),
                        policy.valid_until(),
                        record.precision[row],
                    )
                })
                .collect::<Result<Vec<_>>>()?;
            proposed_parts.push(BatchPaymentPart::new(
                rows,
                legs,
                quote,
                None,
                BatchTermsStatus::RetainedOriginal,
            ));
        }
        let current_legs = self
            .data
            .recipients
            .iter()
            .map(|r| {
                BatchPaymentLeg::from_policy(
                    &r.recipient,
                    r.destination,
                    r.valid_until,
                    r.precision,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        for (index, part) in self.parts().iter().enumerate() {
            require(part.assessment == BatchAssessment::Ready)?;
            let terms = if index == 0 {
                BatchTermsStatus::CurrentAtReviewedCut
            } else {
                BatchTermsStatus::ForecastRevalidatedBeforeApproval
            };
            proposed_parts.push(BatchPaymentPart::new(
                (part.start + offset)..(part.end + offset),
                current_legs[part.start..part.end].to_vec(),
                part.quote.as_ref().ok_or(WalletError::RecoveryGuarded)?,
                Some(part),
                terms,
            ));
        }
        let all_legs = proposed_parts[..prior.len()]
            .iter()
            .flat_map(|part| &part.legs)
            .chain(&current_legs);
        let mut totals = BTreeMap::<_, (u128, u8)>::new();
        let mut audience = std::collections::BTreeSet::new();
        for leg in all_legs {
            audience.insert(leg.root.clone());
            let (total, precision) = totals
                .entry(leg.amount.asset_hex.clone())
                .or_insert((0, leg.amount.precision));
            require(*precision == leg.amount.precision)?;
            *total = total
                .checked_add(leg.amount.atoms.parse().map_err(refused)?)
                .ok_or(WalletError::Limit)?;
        }
        let cec = hex::encode(cec_nam::note::NATIVE);
        let cec_principal = totals.get(&cec).map_or(0, |(amount, _)| *amount);
        let principal = totals
            .into_iter()
            .map(|(asset, (atoms, precision))| ReviewAmount::new(asset, atoms, precision))
            .collect::<Result<Vec<_>>>()?;
        let supported = !self.parts().is_empty();
        let (fee, funding) = if !supported {
            (None, None)
        } else {
            let fee = proposed_parts.iter().try_fold(0u128, |total, part| {
                total
                    .checked_add(part.fee_atoms.parse().map_err(refused)?)
                    .ok_or(WalletError::Limit)
            })?;
            let funding = cec_principal.checked_add(fee).ok_or(WalletError::Limit)?;
            (Some(fee.to_string()), Some(funding.to_string()))
        };
        Ok(BatchPaymentSummary {
            source_account: self.source,
            wallet: self.data.wallet_id,
            network: self.context.network,
            configuration: self.context.configuration,
            profile: self.context.profile,
            genesis: self.context.genesis,
            draft: self.draft,
            revision: self.revision,
            selected_batch: record.map(|record| record.id),
            plan_id: self.plan_id()?,
            selected_plan_id: record.map(|record| record.plan),
            cut: self.data.cut.clone(),
            plan_valid_until: self.data.plan_valid_until,
            fee: self.data.fee.clone(),
            admission: self.data.admission.clone(),
            resource_policy_id: self.data.resource_policy_id,
            resource_upper_bound: self.data.resource_upper_bound,
            distinct_recipients: audience.len(),
            transaction_count: record
                .map(|record| record.parts.len())
                .or_else(|| supported.then_some(proposed_parts.len())),
            principal,
            total_cec_fee_atoms: fee,
            total_cec_funding_atoms: funding,
            whole_assessment: self.data.whole.assessment,
            whole_input_count: self.data.whole.input_count,
            whole_change_output_count: self.data.whole.change_output_count,
            split_failure: self.data.split_failure,
            partial_completion_possible: record
                .map_or(proposed_parts.len(), |record| record.parts.len())
                > 1,
            fixed_assignment: record.map(|record| {
                record
                    .parts
                    .iter()
                    .map(|part| part.start..part.end)
                    .collect()
            }),
            proposed_parts,
            unqualified_legs: if supported { Vec::new() } else { current_legs },
            recipient_message: self.data.request.memo.clone(),
            message_audience: audience.into_iter().collect(),
        })
    }
}

impl BatchPaymentLeg {
    fn from_policy(
        leg: &crate::pndr_api::QuoteLeg,
        destination: Id,
        valid_until: u64,
        precision: u8,
    ) -> Result<Self> {
        let amount = ReviewAmount::new(
            leg.payment.asset_hex.clone(),
            leg.payment.amount.into(),
            precision,
        )?;
        Ok(Self {
            root: leg.payment.root_hex.clone(),
            destination: hex::encode(destination),
            bundle: leg.bundle_id_hex.clone(),
            policy: leg.policy_commitment_hex.clone(),
            generation: leg.bundle_generation,
            valid_until,
            amount,
        })
    }
}

impl BatchPaymentPart {
    fn new(
        rows: Range<usize>,
        legs: Vec<BatchPaymentLeg>,
        quote: &Quote,
        plan: Option<&BatchPartPlan>,
        terms: BatchTermsStatus,
    ) -> Self {
        Self {
            rows,
            legs,
            fee_atoms: quote.fee.to_string(),
            quote_id: quote.quote_id.clone(),
            quote_valid_until: quote.valid_until,
            terms,
            input_count: plan.and_then(|p| p.input_count),
            change_output_count: plan.and_then(|p| p.change_output_count),
            changes: plan.map(|p| p.changes.clone()).unwrap_or_default(),
            service: plan.and_then(|p| p.service.clone()),
            funding_conditional: plan.is_some_and(|p| p.funding_conditional),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_transport_refusal_is_distinct_from_unknown() {
        let refusal = RuntimeResponse::refused(ResponseCode::ActorUnavailable);
        assert_eq!(
            classify_batch_child(None, Some(&refusal)),
            BatchOriginalState::Refused
        );
        let refusal_after_possible_admission =
            RuntimeResponse::refused(ResponseCode::RuntimeRefused);
        assert_eq!(
            classify_batch_child(None, Some(&refusal_after_possible_admission)),
            BatchOriginalState::Unknown
        );
        let unknown = RuntimeResponse::new(ResponseStatus::Unknown);
        assert_eq!(
            classify_batch_child(None, Some(&unknown)),
            BatchOriginalState::Unknown
        );
        assert_ne!(
            classify_batch_child(None, None),
            BatchOriginalState::Unapproved
        );
    }
}
