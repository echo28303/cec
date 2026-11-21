//! Fee terms and financial facts over the existing protected owner and history.
use crate::{
    Id, Result, WalletError,
    pndr_api::{
        Command, ContributionRequest, ContributionReview, ContributionReviewBinding, FeeAmount,
        FeeCollection, FeeContext, FeeCut, FeeFacts, FeeFunding, FeeFundingInput, FeeReserve,
        FeeRetirement, Quote,
    },
    pndr_contact_runtime::ContactRuntime,
    wallet_store::{
        ConditionalRetirementData, pndr_send_store::SignedOutboxData,
        pndr_workflow_store::WorkflowOperation,
    },
    wallet_v2::WalletV2,
};
use cec_abci::incremental::VerifiedIncremental;
use cec_core::conditional::FeeGroup;
use cec_crypto::NativeCrypto;
use cec_nam::{amount::Atomic, operation::Kind};
use sha2::Sha256;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

fn history(_: cec_abci::observer::ReplayError) -> WalletError {
    WalletError::History
}

pub(crate) fn fee_cut(view: &mut VerifiedIncremental, height: u64) -> Result<FeeCut> {
    fee_cut_with_time(view, height).map(|(cut, _)| cut)
}

pub(crate) fn fee_cut_with_time(
    view: &mut VerifiedIncremental,
    height: u64,
) -> Result<(FeeCut, Option<cec_core::block_context::ConsensusTime>)> {
    let (state, block, time) = if height == 0 {
        (view.state_hash_at(height).map_err(history)?, None, None)
    } else {
        let (state, block, time) = view.native_block_anchor_at(height).map_err(history)?;
        (state, Some(hex::encode(block)), time)
    };
    Ok((FeeCut {
        height,
        state_hash_hex: hex::encode(state),
        block_hash_hex: block,
    }, time))
}
fn fee_context(wallet: &mut WalletV2, view: &mut VerifiedIncremental) -> Result<FeeContext> {
    let (wallet_id, cut) = wallet.ordinary_plan_cut(view)?;
    let nam = view.network_descriptor().nam_context();
    Ok(FeeContext {
        wallet_id,
        cut,
        nam_context_hex: hex::encode(nam.identity()),
        proof_hex: hex::encode(nam.proof),
        policy_hex: hex::encode(nam.policy),
    })
}

pub(crate) struct ContributionTerms {
    pub delivery: Quote,
    pub inputs: Vec<FeeFundingInput>,
    pub input_total: u128,
    pub change: u64,
    pub target: Id,
    pub exclusion: Id,
}

impl ContactRuntime {
    /// Fresh owning checks for the projection and first financial acceptance.
    /// A bound review always reproduces the reviewed quote and exact funding.
    pub(crate) fn contribution_review_terms(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        request: &ContributionRequest,
        now: u64,
    ) -> Result<ContributionTerms> {
        let target = WalletV2::pndr_check_contribution_target(view, request)?;
        self.contribution_terms_for_target(wallet, view, request, target, now)
    }

    pub(crate) fn contribution_terms_for_target(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        request: &ContributionRequest,
        target: Id,
        now: u64,
    ) -> Result<ContributionTerms> {
        let Kind::FeeContribution { exclusion, .. } = request.kind()? else {
            return Err(WalletError::Artifact);
        };
        if matches!(request.admission, crate::WalletAdmissionPolicy::ThroughHeight(h) if h <= view.height())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let (inputs, input_total, change) = wallet.pndr_contribution_inputs(view, request)?;
        let delivery = self.contribution_delivery(wallet, view, request, now)?;
        let terms = ContributionTerms {
            delivery,
            inputs,
            input_total,
            change,
            target,
            exclusion,
        };
        if let Some(binding) = &request.review {
            if binding.observed_state_hex
                != hex::encode(
                    view.state_hash_at(binding.observed_height)
                        .map_err(history)?,
                )
                || &self.contribution_review_binding(
                    wallet,
                    request,
                    &terms,
                    binding.observed_height,
                    &binding.observed_state_hex,
                )? != binding
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(terms)
    }

    fn contribution_review_binding(
        &self,
        wallet: &mut WalletV2,
        request: &ContributionRequest,
        terms: &ContributionTerms,
        observed_height: u64,
        observed_state_hex: &str,
    ) -> Result<ContributionReviewBinding> {
        let mut prospective = request.clone();
        prospective.review = None;
        let info = serde_json::to_vec(&(
            self.own_root,
            self.change_root,
            observed_height,
            observed_state_hex,
            &prospective,
            &terms.delivery,
            &terms.inputs,
            Atomic(terms.input_total).to_string(),
            terms.change,
            terms.target,
            terms.exclusion,
        ))
        .map_err(|_| WalletError::Artifact)?;
        let secret = Zeroizing::new(wallet.nam_secret()?.bytes());
        let secret =
            hkdf::Hkdf::<Sha256>::new(Some(b"CEC-WALLET-CONTRIBUTION-REVIEW-v1"), secret.as_ref());
        let mut receipt = [0; 32];
        secret
            .expand(&info, &mut receipt)
            .map_err(|_| WalletError::Crypto)?;
        Ok(ContributionReviewBinding {
            observed_height,
            observed_state_hex: observed_state_hex.to_owned(),
            valid_until: terms.delivery.valid_until,
            receipt_hex: hex::encode(receipt),
        })
    }

    pub(crate) fn contribution_review_projection(
        &self,
        wallet: &mut WalletV2,
        view: &mut VerifiedIncremental,
        request: ContributionRequest,
        terms: ContributionTerms,
        useful: bool,
    ) -> Result<ContributionReview> {
        let context = fee_context(wallet, view)?;
        let observation = fee_cut(view, view.height())?;
        let binding = match &request.review {
            Some(binding) => binding.clone(),
            None => self.contribution_review_binding(
                wallet,
                &request,
                &terms,
                observation.height,
                &observation.state_hash_hex,
            )?,
        };
        Ok(ContributionReview {
            target_id_hex: hex::encode(terms.target),
            exclusion_id_hex: hex::encode(terms.exclusion),
            target_fee: request.target()?.body.fee,
            cutoff_height: match request.admission {
                crate::WalletAdmissionPolicy::NoExpiration => None,
                crate::WalletAdmissionPolicy::ThroughHeight(height) => Some(height),
            },
            request,
            binding,
            context,
            observation,
            inputs: terms.inputs,
            input_total: Atomic(terms.input_total).into(),
            change: terms.change,
            valid_until: terms.delivery.valid_until,
            slot_status: crate::pndr_api::ContributionSlotStatus::Provisional,
            useful,
        })
    }
}

impl WorkflowOperation {
    pub(crate) fn fee_original(&self) -> Result<Command> {
        let command_id = hex::encode(self.command);
        if let Some(approval) = self.contribution() {
            return Ok(Command::Contribute {
                command_id,
                request: approval.request.clone(),
            });
        }
        let quote = self.payment_quote()?.clone();
        Ok(if self.reserve_only() {
            Command::Reserve { command_id, quote }
        } else {
            Command::Confirm { command_id, quote }
        })
    }

    pub(crate) fn fee_original_hash(&self) -> Result<String> {
        crate::native_session_operation_review::original_request_sha256(&self.fee_original()?)
            .map(hex::encode)
    }
}

impl WalletV2 {
    fn retained_fee_inputs(
        &mut self,
        view: &mut VerifiedIncremental,
        inputs: &[Id],
    ) -> Result<Vec<FeeFundingInput>> {
        if inputs.is_empty() {
            return Ok(Vec::new());
        }
        let mut checked = self.pndr_ordinary_validation(view)?;
        inputs
            .iter()
            .map(|nf| {
                let note = self.store.nam_note(nf)?.ok_or(WalletError::Note)?;
                let association = self.store.pndr_association(nf)?.ok_or(WalletError::Note)?;
                let opening = self
                    .pndr_eligible_note_at_cut(view, &note, &association, &mut checked)?
                    .opening;
                Ok(FeeFundingInput {
                    nullifier_hex: hex::encode(nf),
                    asset_hex: hex::encode(opening.asset),
                    amount: opening.amount,
                })
            })
            .collect()
    }

    pub(crate) fn pndr_fee_facts(
        &mut self,
        view: &mut VerifiedIncremental,
        _crypto: &NativeCrypto,
        operation: &WorkflowOperation,
    ) -> Result<FeeFacts> {
        let command = operation.native_command;
        let outbox = self.store.pndr_outbox(&command)?;
        let inclusion = match &outbox {
            Some(row) => self.pndr_retained_inclusion_height(view, row)?
                .map(|height| fee_cut(view, height))
                .transpose()?,
            None => None,
        };
        let retirement = self.store.conditional_retirement(command)?;
        let observation = fee_cut(view, view.height())?;
        self.pndr_fee_facts_at_cut(
            view, operation, outbox.as_ref(), retirement.as_ref(), observation, inclusion,
        )
    }

    /// Project optional private fee details over the already checked public cut.
    pub(crate) fn pndr_fee_facts_at_cut(
        &mut self,
        view: &mut VerifiedIncremental,
        operation: &WorkflowOperation,
        outbox: Option<&SignedOutboxData>,
        retirement: Option<&ConditionalRetirementData>,
        observation: FeeCut,
        inclusion: Option<FeeCut>,
    ) -> Result<FeeFacts> {
        let context = fee_context(self, view)?;
        let command = operation.native_command;
        let original_request_sha256_hex = operation.fee_original_hash()?;
        let target = operation
            .contribution()
            .map(|approval| {
                approval
                    .request
                    .target()?
                    .identity()
                    .map_err(|_| WalletError::Artifact)
            })
            .transpose()?;
        let input_ids = if self.store.intent_state(&command)?.is_some() {
            self.store.intent_data(&command)?.inputs
        } else {
            Vec::new()
        };
        let approved_fee = operation.delivery().fee;
        let saved = self.store.pndr_send_request(&command)?;
        if saved
            .as_ref()
            .is_some_and(|request| request.fee != approved_fee)
        {
            return Err(WalletError::History);
        }
        let guard = outbox.map_or(command, |row| row.tx);
        let mut locked = Vec::new();
        for nf in &input_ids {
            if self
                .store
                .lock_data(nf)?
                .is_some_and(|lock| lock.original == guard)
            {
                locked.push(*nf);
            }
        }
        if retirement.is_some() && !locked.is_empty() {
            return Err(WalletError::RecoveryGuarded);
        }
        let locked_funding = if locked.is_empty() {
            None
        } else {
            if locked != input_ids {
                return Err(WalletError::RecoveryGuarded);
            }
            let saved = saved.as_ref().ok_or(WalletError::Artifact)?;
            let mut principal_totals = BTreeMap::<Id, u128>::new();
            for leg in &saved.legs {
                let amount = principal_totals.entry(leg.asset).or_default();
                *amount = amount
                    .checked_add(u128::from(leg.amount))
                    .ok_or(WalletError::Arithmetic)?;
            }
            let principal = principal_totals
                .into_iter()
                .map(|(asset, amount)| fee_amount(asset, amount))
                .collect();
            let change = saved
                .changes
                .iter()
                .map(|(asset, amount)| fee_amount(*asset, u128::from(*amount)))
                .collect();
            Some(FeeFunding {
                inputs: self.retained_fee_inputs(view, &locked)?,
                principal,
                change,
            })
        };
        let released_uncollected = if let Some(retired) = retirement {
            let checkpoint = fee_cut(view, retired.observed_height)?;
            if Some(retired.target) != target
                || checkpoint.state_hash_hex != hex::encode(retired.observed_state)
                || inclusion.is_some()
            {
                return Err(WalletError::History);
            }
            for nf in &input_ids {
                if let Some(winner) = view.spend(nf).map_err(history)? {
                    let (height, _) = view
                        .applied(&winner)
                        .map_err(history)?
                        .ok_or(WalletError::History)?;
                    if height <= retired.observed_height {
                        return Err(WalletError::RecoveryGuarded);
                    }
                }
            }
            Some(fee_retirement_projection(
                retired,
                checkpoint,
                self.retained_fee_inputs(view, &input_ids)?,
            )?)
        } else {
            None
        };
        let reserve = if let Some(approval) = operation.contribution() {
            self.project_fee_reserve(
                view,
                &approval.request.target_b64,
                &approval.request.reserve_b64,
            )?
        } else if let Some(row) = outbox {
            match self
                .store
                .pndr_fee_release_evidence(&command)?
                .and_then(|e| e.reserve_b64)
            {
                Some(reserve_b64) => {
                    self.project_fee_reserve(view, &cec_api::encode(&row.bytes), &reserve_b64)?
                }
                None => None,
            }
        } else {
            None
        };
        let collected = inclusion.map(|checkpoint| FeeCollection {
            checkpoint,
            fee: approved_fee,
        });
        let outcome_uncertain = collected.is_none()
            && released_uncollected.is_none()
            && (outbox.is_some() || self.pndr_owner_proof_dispatched(command)?);
        Ok(FeeFacts {
            command_id: hex::encode(operation.command),
            native_command_id_hex: hex::encode(command),
            original_request_sha256_hex,
            transaction_id_hex: outbox.map(|row| hex::encode(row.tx)),
            context,
            observation,
            approved_fee,
            quote_valid_until: operation.delivery().valid_until,
            target_id_hex: target.map(hex::encode),
            locked_funding,
            reserve,
            collected,
            released_uncollected,
            outcome_uncertain,
        })
    }

    fn project_fee_reserve(
        &mut self,
        view: &mut VerifiedIncremental,
        target_b64: &str,
        reserve_b64: &str,
    ) -> Result<Option<FeeReserve>> {
        let target = cec_api::decode(target_b64, cec_nam::operation::MAX_CANDIDATE)
            .map_err(|_| WalletError::Artifact)?;
        let reserve = cec_api::decode(reserve_b64, cec_nam::fees::MAX_EXCLUSION_CERTIFICATE_BYTES)
            .map_err(|_| WalletError::Artifact)?;
        let candidate =
            cec_nam::operation::Candidate::decode(&target).map_err(|_| WalletError::Artifact)?;
        // Reserve may be enrolled for other kinds; this view projects the
        // verified ordinary Transfer/fee group obligation.
        if !matches!(candidate.body.kind, Kind::Transfer) {
            return Ok(None);
        }
        let id = candidate.identity().map_err(|_| WalletError::Artifact)?;
        let exclusion =
            cec_nam::fees::exclusion_evidence_id(candidate.body.context.identity(), id, &reserve)
                .map_err(|_| WalletError::Artifact)?;
        let group = FeeGroup {
            target,
            reserve,
            publish: None,
            additions: Vec::new(),
        };
        let group = group.encode().map_err(|_| WalletError::Artifact)?;
        view.verify_fee_group_evidence(&group).map_err(history)?;
        Ok(Some(FeeReserve {
            target_id_hex: hex::encode(id),
            exclusion_id_hex: hex::encode(exclusion),
            reserve_b64: reserve_b64.to_owned(),
        }))
    }
}

/// Build the public financial distinction only after the caller has authenticated
/// the target disposition and the old inputs' unspent-at-retirement evidence.
pub(crate) fn fee_retirement_projection(
    retired: &crate::wallet_store::ConditionalRetirementData,
    checkpoint: FeeCut,
    released_inputs: Vec<FeeFundingInput>,
) -> Result<FeeRetirement> {
    if checkpoint.height != retired.observed_height
        || checkpoint.state_hash_hex != hex::encode(retired.observed_state)
    {
        return Err(WalletError::History);
    }
    Ok(FeeRetirement {
        checkpoint,
        target_id_hex: hex::encode(retired.target),
        target_included_height: retired.included_height,
        invalidating_winner_hex: retired.invalidating_winner.map(hex::encode),
        released_inputs,
    })
}

fn fee_amount(asset: Id, amount: u128) -> FeeAmount {
    FeeAmount {
        asset_hex: hex::encode(asset),
        amount: Atomic(amount).into(),
    }
}
