//! Exact staking review and staged dispatch for the original protected owner.
use super::{ActionPreview, LocalStakingWallet, WireAuthorization, random, refused};
use crate::{
    Result, WalletAdmissionPolicy, WalletError,
    dpos_owner::{Command, DepositRole, OwnerStakeAssociation, OwnerStakeQuote},
    native_network::{AccountRoute, NativeNetwork, ViewToken},
    native_privacy_display::DisplayValue,
    native_staking::StakingPositionSelection,
    native_staking_public::{
        StakingPoolRow, StakingPoolStatus, StakingPublicCut, StakingPublicCutDisplay,
        StakingPublicQuery,
    },
    pndr_owner_backend::ChainDispatch,
    restricted_holdings::StakingPositionAction,
    runtime_ipc::{self, RuntimeRequest, TypedRuntimeCommand},
    wallet_accounts::AccountContext,
    wallet_store::{dpos_owner_store::PlanData, pndr_recovery::staking_position_id},
};
use cec_core::Id;
use cec_nam::dpos::{Class, Metadata};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[path = "native_staking_group.rs"]
mod group;
pub use group::{UnstakeAllPreview, UnstakeAllReview, UnstakeGroupStatus};

/// The host selects the pool and principal. The owner selects eligible CEC funding.
pub struct DelegationRequest {
    pub pool: Id,
    pub principal_atoms: u64,
    pub fee: u64,
    pub admission: WalletAdmissionPolicy,
}

pub enum ExitAmount {
    All,
    Atoms(u64),
}

pub struct ExitRequest {
    pub claim: Id,
    pub amount: ExitAmount,
    pub fee: u64,
    pub admission: WalletAdmissionPolicy,
}

pub enum StakeRealization {
    Entry,
    Exit,
}
pub struct StakeRealizationRequest {
    pub claim: Id,
    pub kind: StakeRealization,
    pub fee: u64,
    pub admission: WalletAdmissionPolicy,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StakeActionKind {
    Delegate,
    RequestExit,
    RealizeEntry,
    RealizeExit,
}

/// Data published only within the exact financial review.
#[derive(Serialize)]
pub struct StakeActionReview {
    pub original: String,
    pub account: String,
    pub wallet: String,
    pub action: StakeActionKind,
    pub cut: StakingPublicCutDisplay,
    pub pool: StakingPoolRow,
    pub claim: Option<String>,
    /// Keyed display identity of the precise consumed owning position.
    pub position: Option<String>,
    pub entry_realization: Option<StakeEntryRealizationReview>,
    pub principal_atoms: Option<String>,
    pub protocol_units: String,
    pub remainder_units: String,
    pub estimated_quanta: String,
    pub quanta_per_atom: u64,
    pub fee_atoms: String,
    pub funding_atoms: String,
    pub funding_sources: Vec<String>,
    pub admission_through_height: Option<String>,
    pub review_expires_unix_ms: String,
    pub epoch_blocks: String,
    pub evidence_seconds: String,
    pub unbonding_seconds: String,
    pub terms: &'static str,
    pub group: Option<String>,
    pub group_estimated_quanta: Option<String>,
}

#[derive(Serialize)]
pub struct StakeEntryRealizationReview {
    pub decision: StakeEntryDecision,
    pub effective_height: String,
    pub outputs: Vec<StakeEntryOutputReview>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StakeEntryDecision {
    Accepted,
    NoEntry,
}

#[derive(Serialize)]
#[serde(tag = "class", rename_all = "snake_case")]
pub enum StakeEntryOutputReview {
    Active { share_units: String },
    EntryResidual { asset_quanta: String },
}

fn entry_realization_review(outputs: Vec<Metadata>) -> Result<StakeEntryRealizationReview> {
    let (decision, effective_height) = match outputs.as_slice() {
        [
            Metadata {
                class: Class::Active,
                effective_height,
                ..
            },
        ]
        | [
            Metadata {
                class: Class::Active,
                effective_height,
                ..
            },
            Metadata {
                class: Class::EntryResidual,
                ..
            },
        ] => (StakeEntryDecision::Accepted, *effective_height),
        [
            Metadata {
                class: Class::EntryResidual,
                effective_height,
                ..
            },
        ] => (StakeEntryDecision::NoEntry, *effective_height),
        _ => return Err(WalletError::History),
    };
    let outputs = outputs
        .into_iter()
        .map(|row| {
            if row.effective_height != effective_height || row.units.get() == 0 {
                return Err(WalletError::History);
            }
            let units = row.units.get().to_string();
            match row.class {
                Class::Active => Ok(StakeEntryOutputReview::Active { share_units: units }),
                Class::EntryResidual => Ok(StakeEntryOutputReview::EntryResidual {
                    asset_quanta: units,
                }),
                _ => Err(WalletError::History),
            }
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(StakeEntryRealizationReview {
        decision,
        effective_height: effective_height.to_string(),
        outputs,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StakeOriginal(Id);
impl StakeOriginal {
    pub fn id(self) -> Id {
        self.0
    }
}

struct Scope {
    token: ViewToken,
    account: Id,
    wallet: Id,
    context: AccountContext,
}
impl Scope {
    fn check(
        &self,
        staking: &LocalStakingWallet<'_>,
        network: &NativeNetwork,
        account: &AccountRoute,
    ) -> Result<()> {
        let (_, current, wallet, context) =
            network.ordinary_balance_binding(staking.native, staking.session, account)?;
        if current != self.account
            || wallet != self.wallet
            || context != self.context
            || network.recipient_trust_context(&self.token, staking.native)? != self.context
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
}

pub struct StakeActionPreview {
    scope: Scope,
    quote: OwnerStakeQuote,
    authority: ActionPreview,
    expires: Instant,
    review: StakeActionReview,
    cut: StakingPublicCut,
    group: Option<OwnerStakeAssociation>,
    displayed: bool,
}
impl StakeActionPreview {
    /// Stable before dispatch. A missing reply is resolved using this ID.
    pub fn original(&self) -> StakeOriginal {
        StakeOriginal(self.quote.plan_id)
    }
}

pub struct ApprovedStakeAction {
    preview: StakeActionPreview,
    authorization: WireAuthorization,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StakeOriginalPhase {
    Reserved,
    ProofStarted,
    ProofRetained,
    SubmittedAwaitingConfirmation,
    SubmissionUnknown,
    Confirmed,
}

#[derive(Serialize)]
pub struct StakeOriginalStatus {
    pub candidate_sha256: Option<String>,
    pub original: String,
    pub phase: StakeOriginalPhase,
    pub transaction: Option<String>,
    pub confirmed_height: Option<String>,
    pub outputs: Vec<String>,
    pub fee_change: Option<String>,
    pub action: StakeActionKind,
    pub pool: String,
    pub fee_atoms: String,
    pub admission_through_height: Option<String>,
    /// Signed inclusion can precede the protected owner's adoption.
    pub signed_inclusion_height: Option<String>,
    /// Retained transport observations are independent of signed inclusion.
    pub submission: Option<StakeSubmissionObservation>,
    pub available_stages: Vec<StakeStage>,
}

/// Audited discovery within the current selected owner. A roster is returned
/// only when enumeration is complete within the acquisition resource bound.
#[derive(Serialize)]
pub struct StakeRoster {
    pub cut: StakingPublicCutDisplay,
    pub originals: Vec<StakeOriginalStatus>,
    pub groups: Vec<UnstakeGroupStatus>,
}

/// Trusted host admission facts. The host keeps these out of renderer DATA,
/// including when the roster is hidden by the current privacy setting.
pub struct StakeRosterAdmission {
    pub unresolved_original: bool,
    pub unfinished_group: bool,
    scope: Scope,
    cut: StakingPublicCut,
    chain: ChainDispatch,
    selection: Id,
    generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StakeStage {
    Prove,
    Check,
    Submit,
    ContinueSubmission,
    Confirm,
}

/// Native transport observation. The original's signed confirmation is read
/// separately from the selected owner's checked history.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StakeSubmissionObservation {
    Pending,
    FinalityReported,
    Deferred,
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn entry_review_preserves_signed_decision_and_output_dimensions() {
        let output = |class, amount, effective_height| Metadata {
            pool: [1; 32],
            role: cec_nam::genesis_partition::Role::Delegation,
            class,
            units: cec_nam::dpos::Shares::new(amount),
            effective_height,
            maturity_seconds: 0,
            reservation: [0; 32],
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![],
        };
        let no_entry = entry_realization_review(vec![output(Class::EntryResidual, 19, 6)]).unwrap();
        assert_eq!(
            json!(no_entry),
            json!({"decision": "no_entry", "effective_height": "6",
            "outputs": [{"class": "entry_residual", "asset_quanta": "19"}]})
        );
        let accepted = entry_realization_review(vec![
            output(Class::Active, 21, 6),
            output(Class::EntryResidual, 4, 6),
        ])
        .unwrap();
        assert_eq!(
            json!(accepted),
            json!({"decision": "accepted", "effective_height": "6",
            "outputs": [{"class": "active", "share_units": "21"},
                {"class": "entry_residual", "asset_quanta": "4"}]})
        );
        assert!(
            entry_realization_review(vec![
                output(Class::Active, 21, 6),
                output(Class::EntryResidual, 4, 7),
            ])
            .is_err()
        );
    }

    #[test]
    fn protected_progress_never_offers_another_proof_or_submit_after_its_barrier() {
        let admission = WalletAdmissionPolicy::ThroughHeight(30);
        let progress = |value: &serde_json::Value, height, included| {
            original_progress(value, admission, height, included)
        };
        assert_eq!(
            progress(&json!({}), Some(20), false),
            (StakeOriginalPhase::Reserved, None, vec![StakeStage::Prove])
        );
        let proof_started = json!({"proof_started": true});
        assert_eq!(
            progress(&proof_started, Some(20), false),
            (StakeOriginalPhase::ProofStarted, None, vec![])
        );
        let retained = json!({"proof_started": true, "candidate_sha256": "digest", "submission_reply": {
            "submission": {"status": "NOT_SUBMITTED", "observation": "PROOF_COMMITTED_NO_SUBMIT"}
        }});
        assert_eq!(
            progress(&retained, Some(20), false),
            (
                StakeOriginalPhase::ProofRetained,
                None,
                vec![StakeStage::Check, StakeStage::Submit]
            )
        );
        assert_eq!(
            progress(&retained, Some(30), false),
            (
                StakeOriginalPhase::ProofRetained,
                None,
                vec![StakeStage::Check]
            )
        );
        let unknown = json!({"proof_started": true, "candidate_sha256": "digest", "submission_reply": {
            "submission": {"status": "UNKNOWN", "observation": "SUBMIT_INTENT_RETAINED"}
        }});
        assert_eq!(
            progress(&unknown, Some(20), false),
            (
                StakeOriginalPhase::SubmissionUnknown,
                Some(StakeSubmissionObservation::Unknown),
                vec![]
            )
        );
        assert_eq!(
            progress(&unknown, Some(30), true),
            (
                StakeOriginalPhase::SubmissionUnknown,
                Some(StakeSubmissionObservation::Unknown),
                vec![StakeStage::Confirm]
            )
        );
        assert!(progress(&unknown, None, false).2.is_empty());
    }

    #[test]
    fn exact_readiness_deferral_is_eligible_only_before_continuation_or_expiry() {
        let mut plan = json!({"candidate_sha256": "digest", "transaction": "transaction", "submission_reply": {
            "submission": {"status": "DEFERRED", "observation": "NATIVE_ERROR_REPLY", "api_code": "NOT_READY"}
        }});
        let admission = WalletAdmissionPolicy::ThroughHeight(30);
        assert_eq!(
            original_progress(&plan, admission, Some(29), false).2,
            vec![StakeStage::ContinueSubmission]
        );
        assert!(
            original_progress(&plan, admission, Some(30), false)
                .2
                .is_empty()
        );
        plan["submission_continuation"] = json!({"result": null});
        assert_eq!(
            original_progress(&plan, admission, Some(29), false),
            (
                StakeOriginalPhase::SubmissionUnknown,
                Some(StakeSubmissionObservation::Unknown),
                vec![]
            )
        );
        plan["submission_continuation"]["result"]["submission"]["status"] = json!("CHECKPOINTED");
        assert_eq!(
            original_progress(&plan, admission, Some(29), false),
            (
                StakeOriginalPhase::SubmittedAwaitingConfirmation,
                Some(StakeSubmissionObservation::FinalityReported),
                vec![]
            )
        );
    }
}
impl StakeSubmissionObservation {
    fn from_status(value: &serde_json::Value) -> Self {
        match value["status"].as_str() {
            Some("PENDING_UNKNOWN") => Self::Pending,
            Some("FINAL_NOT_YET_SPENDABLE" | "CHECKPOINTED") => Self::FinalityReported,
            Some("DEFERRED") => Self::Deferred,
            _ => Self::Unknown,
        }
    }
}

#[derive(Serialize)]
pub struct StakeStageResult {
    pub original: String,
    pub stage: StakeStage,
    pub submission: Option<StakeSubmissionObservation>,
    pub transaction: Option<String>,
    pub confirmed_height: Option<String>,
    pub outputs: Vec<String>,
    pub fee_change: Option<String>,
}

/// A second publication review of the retained bytes after a readiness
/// refusal. The owner consumes at most one continuation for that original.
pub struct StakeContinuation {
    scope: Scope,
    chain: ChainDispatch,
    cut: StakingPublicCut,
    expires: Instant,
    command: Command,
    authority: ActionPreview,
    review: StakeContinuationReview,
    displayed: bool,
}

#[derive(Serialize)]
pub struct StakeContinuationReview {
    pub original: String,
    pub transaction: String,
    pub candidate_sha256: String,
    /// The original offered fee is reused, with no added fee.
    pub fee_atoms: String,
    pub admission_through_height: Option<String>,
    pub cut: StakingPublicCutDisplay,
    pub review_expires_unix_ms: String,
}

fn unexpired(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

fn expiry_stamp(deadline: Instant) -> Result<String> {
    let now = Instant::now();
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(refused)?
        .checked_add(deadline.saturating_duration_since(now))
        .ok_or(WalletError::Arithmetic)?
        .as_millis()
        .to_string())
}

fn id_text(value: &serde_json::Value) -> Result<Option<String>> {
    match value {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::String(value) => {
            let id = cec_api::id(value).map_err(|_| WalletError::Artifact)?;
            if hex::encode(id) != *value {
                return Err(WalletError::Artifact);
            }
            Ok(Some(value.clone()))
        }
        _ => Err(WalletError::Artifact),
    }
}

fn funding_sources(scope: &Scope, quote: &OwnerStakeQuote) -> Vec<String> {
    quote
        .funding_inputs()
        .iter()
        .map(|source| {
            hex::encode(cec_nam::digest(
                b"CEC/W21/S06/funding-source/v1",
                &[&scope.account, source],
            ))
        })
        .collect()
}

struct OriginalTerms {
    action: StakeActionKind,
    pool: Id,
    fee: u64,
    admission: WalletAdmissionPolicy,
}

fn original_terms(plan: &PlanData) -> Result<Option<OriginalTerms>> {
    use cec_nam::{
        dpos::{Action, Class},
        genesis_partition::Role,
    };

    let statement = plan.public()?;
    let (action, required_input) = match statement.action {
        Action::Deposit => (StakeActionKind::Delegate, None),
        Action::RealizeEntry => (StakeActionKind::RealizeEntry, Some(Class::PendingEntry)),
        Action::RequestExit => (StakeActionKind::RequestExit, Some(Class::Active)),
        Action::RealizeExit => (StakeActionKind::RealizeExit, Some(Class::Reserved)),
        _ => return Ok(None),
    };
    match (required_input, statement.inputs.as_slice()) {
        (None, []) => (),
        (Some(class), [input]) if input.class == class && input.role == Role::Delegation => (),
        _ => return Ok(None),
    }
    let Some((_, output)) = statement.outputs.first() else {
        return Ok(None);
    };
    if statement
        .outputs
        .iter()
        .any(|(_, row)| row.role != Role::Delegation)
    {
        return Ok(None);
    }
    if statement
        .outputs
        .iter()
        .any(|(_, row)| row.pool != output.pool)
        || statement.inputs.iter().any(|row| row.pool != output.pool)
    {
        return Err(WalletError::History);
    }
    Ok(Some(OriginalTerms {
        action,
        pool: output.pool,
        fee: plan.fee,
        admission: plan.admission,
    }))
}

fn admission_open(admission: WalletAdmissionPolicy, height: u64) -> bool {
    match admission {
        WalletAdmissionPolicy::NoExpiration => true,
        WalletAdmissionPolicy::ThroughHeight(cutoff) => height < cutoff,
    }
}

fn readiness_deferred(value: &serde_json::Value) -> bool {
    let observation = &value["submission_reply"]["submission"];
    value["confirmed"].is_null()
        && value["submission_continuation"].is_null()
        && observation["status"] == "DEFERRED"
        && observation["observation"] == "NATIVE_ERROR_REPLY"
        && observation["api_code"] == "NOT_READY"
        && !value["transaction"].is_null()
        && !value["candidate_sha256"].is_null()
}

fn original_progress(
    value: &serde_json::Value,
    admission: WalletAdmissionPolicy,
    height: Option<u64>,
    signed_inclusion: bool,
) -> (
    StakeOriginalPhase,
    Option<StakeSubmissionObservation>,
    Vec<StakeStage>,
) {
    let original = &value["submission_reply"]["submission"];
    let continuation = &value["submission_continuation"];
    let proof_retained = continuation.is_null()
        && original["status"] == "NOT_SUBMITTED"
        && original["observation"] == "PROOF_COMMITTED_NO_SUBMIT";
    let submission = if !continuation.is_null() {
        Some(StakeSubmissionObservation::from_status(
            &continuation["result"]["submission"],
        ))
    } else if original.is_null() || proof_retained {
        None
    } else {
        Some(StakeSubmissionObservation::from_status(original))
    };
    let phase = if !value["confirmed"].is_null() {
        StakeOriginalPhase::Confirmed
    } else if proof_retained {
        StakeOriginalPhase::ProofRetained
    } else if submission == Some(StakeSubmissionObservation::FinalityReported) {
        StakeOriginalPhase::SubmittedAwaitingConfirmation
    } else if submission.is_some() || !value["candidate_sha256"].is_null() {
        StakeOriginalPhase::SubmissionUnknown
    } else if value["proof_started"] == true {
        StakeOriginalPhase::ProofStarted
    } else {
        StakeOriginalPhase::Reserved
    };
    let stages = height.map_or_else(Vec::new, |height| {
        let current = admission_open(admission, height);
        if signed_inclusion && phase != StakeOriginalPhase::Confirmed {
            return vec![StakeStage::Confirm];
        }
        match phase {
            StakeOriginalPhase::Reserved if current => vec![StakeStage::Prove],
            StakeOriginalPhase::ProofRetained if current => {
                vec![StakeStage::Check, StakeStage::Submit]
            }
            StakeOriginalPhase::ProofRetained => vec![StakeStage::Check],
            StakeOriginalPhase::SubmissionUnknown if current && readiness_deferred(value) => {
                vec![StakeStage::ContinueSubmission]
            }
            _ => Vec::new(),
        }
    });
    (phase, submission, stages)
}

impl LocalStakingWallet<'_> {
    fn action_scope(&self, network: &NativeNetwork, account: &AccountRoute) -> Result<Scope> {
        self.native.check_account_capability_scope()?;
        let (token, account, wallet, context) =
            network.ordinary_balance_binding(self.native, self.session, account)?;
        let ledger = self.wallet.genesis.ledger();
        let expected = ledger.context();
        if context.network != expected.network
            || context.configuration != expected.config
            || context.profile != expected.profile
            || context.genesis != ledger.genesis_hash()
            || !ledger.descriptor().dpos_s01_candidate()
        {
            return Err(WalletError::Network);
        }
        Ok(Scope {
            token,
            account,
            wallet,
            context,
        })
    }

    fn action_chain(&self) -> Result<ChainDispatch> {
        let chain = self.capture_staking_chain()?;
        chain.check_selected_view(&self.wallet.view)?;
        Ok(chain)
    }

    fn capture_staking_chain(&self) -> Result<ChainDispatch> {
        ChainDispatch::capture_startup(self.native.authority.clone(), self.wallet.genesis.clone())
    }

    fn check_position_selection(
        &self,
        network: &NativeNetwork,
        account: &AccountRoute,
        position: &StakingPositionSelection,
    ) -> Result<()> {
        let selected = self.action_scope(network, account)?;
        let captured = &position.scope;
        if captured.account != selected.account
            || captured.wallet != selected.wallet
            || network.recipient_trust_context(&captured.token, self.native)? != selected.context
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.native
            .authority
            .check_chain_epoch(captured.chain_epoch)
            .map_err(refused)?;
        self.native
            .authority
            .chain_trust()
            .map_err(refused)?
            .ok_or(WalletError::RecoveryGuarded)?
            .with_staking_cut(&captured.cut, || ())
            .map_err(refused)
    }

    /// Prepare an exact exit for a native-selected visible position.
    pub fn preview_position_exit(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        position: &StakingPositionSelection,
        amount: ExitAmount,
        fee: u64,
        admission: WalletAdmissionPolicy,
        deadline: Instant,
    ) -> Result<StakeActionPreview> {
        if position.action != StakingPositionAction::RequestExit {
            return Err(WalletError::Request);
        }
        self.check_position_selection(network, account, position)?;
        self.preview_exit(
            network,
            account,
            ExitRequest {
                claim: position.claim,
                amount,
                fee,
                admission,
            },
            deadline,
        )
    }

    /// The selected native position determines the allowed realization kind.
    pub fn preview_position_realization(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        position: &StakingPositionSelection,
        fee: u64,
        admission: WalletAdmissionPolicy,
        deadline: Instant,
    ) -> Result<StakeActionPreview> {
        let kind = match position.action {
            StakingPositionAction::RequestExit => return Err(WalletError::Request),
            StakingPositionAction::RealizeEntry => StakeRealization::Entry,
            StakingPositionAction::RealizeExit => StakeRealization::Exit,
        };
        self.check_position_selection(network, account, position)?;
        self.preview_stake_realization(
            network,
            account,
            StakeRealizationRequest {
                claim: position.claim,
                kind,
                fee,
                admission,
            },
            deadline,
        )
    }

    pub fn preview_delegation(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        request: DelegationRequest,
        deadline: Instant,
    ) -> Result<StakeActionPreview> {
        let command = Command::Deposit {
            admission: request.admission,
            fee: request.fee,
            pool: hex::encode(request.pool),
            role: DepositRole::Delegation,
            principal_atoms: request.principal_atoms,
            source: hex::encode(random()?),
        };
        let scope = self.action_scope(network, account)?;
        unexpired(deadline)?;
        let chain = self.action_chain()?;
        let quote = self.wallet.preview_staking_action(&command, chain)?;
        self.finish_preview(network, account, scope, quote, None, deadline)
    }

    pub fn preview_exit(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        request: ExitRequest,
        deadline: Instant,
    ) -> Result<StakeActionPreview> {
        let scope = self.action_scope(network, account)?;
        unexpired(deadline)?;
        let chain = self.action_chain()?;
        let quote = self.wallet.preview_staking_exit(
            request.claim,
            match request.amount {
                ExitAmount::All => None,
                ExitAmount::Atoms(atoms) => Some(atoms),
            },
            request.fee,
            request.admission,
            chain,
        )?;
        self.finish_preview(network, account, scope, quote, None, deadline)
    }

    pub fn preview_stake_realization(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        request: StakeRealizationRequest,
        deadline: Instant,
    ) -> Result<StakeActionPreview> {
        let claim = hex::encode(request.claim);
        let command = match request.kind {
            StakeRealization::Entry => Command::RealizeEntry {
                admission: request.admission,
                fee: request.fee,
                claim,
            },
            StakeRealization::Exit => Command::Realize {
                admission: request.admission,
                fee: request.fee,
                claim,
            },
        };
        let scope = self.action_scope(network, account)?;
        unexpired(deadline)?;
        let chain = self.action_chain()?;
        let quote = self.wallet.preview_staking_action(&command, chain)?;
        self.finish_preview(network, account, scope, quote, None, deadline)
    }

    fn finish_preview(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        scope: Scope,
        quote: OwnerStakeQuote,
        group: Option<OwnerStakeAssociation>,
        deadline: Instant,
    ) -> Result<StakeActionPreview> {
        let expires = deadline.min(Instant::now() + Duration::from_secs(120));
        let (action, principal, admission, terms) = match quote.command() {
            Command::Deposit {
                admission,
                principal_atoms,
                role: DepositRole::Delegation,
                ..
            } => (
                StakeActionKind::Delegate,
                Some(*principal_atoms),
                *admission,
                "Delegation enters pending state. Activation and realization require finalized staking history. Active delegation is exposed to applicable slashing. Pool identity and aggregate power are public.",
            ),
            Command::Request { admission, .. } => (
                StakeActionKind::RequestExit,
                None,
                *admission,
                "The exit amount is valued at the reviewed cut. The protocol fixes the exit at its effective height. The stake remains restricted and subject to applicable slashing and evidence holds.",
            ),
            Command::RealizeEntry { admission, .. } => (
                StakeActionKind::RealizeEntry,
                None,
                *admission,
                "Realization records the signed entry decision and creates the listed restricted claims. Active shares remain bonded and exposed to applicable slashing. An entry residual remains restricted until a separate verified payout.",
            ),
            Command::Realize { admission, .. } => (
                StakeActionKind::RealizeExit,
                None,
                *admission,
                "Realization records the effective exit. Maturity and evidence clearance govern a separate settlement. Spendable CEC requires a separate verified payout.",
            ),
            _ => return Err(WalletError::Request),
        };
        let trust = self
            .native
            .authority
            .chain_trust()
            .map_err(refused)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let public = trust
            .staking_public(&StakingPublicQuery::default())
            .map_err(refused)?
            .ok_or(WalletError::Network)?;
        if public.cut.height != quote.height
            || public.cut.state != quote.state_hash
            || public.cut.root != quote.native_root
        {
            return Err(WalletError::History);
        }
        let cut = public.cut.clone();
        let pool = public.into_pool(quote.pool).ok_or(WalletError::History)?;
        if action == StakeActionKind::Delegate
            && (pool.status != StakingPoolStatus::Active
                || pool.active_consensus_key_hex.is_none()
                || pool.operator_hex.is_none()
                || pool
                    .amounts
                    .as_ref()
                    .and_then(|a| a.commission.as_ref())
                    .is_none())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let position = quote
            .claim
            .map(|claim| {
                staking_position_id(self.wallet.wallet.nam_secret()?, claim).map(hex::encode)
            })
            .transpose()?;
        let config = self
            .wallet
            .genesis
            .ledger()
            .staking()
            .ok_or(WalletError::Network)?
            .config();
        let review = StakeActionReview {
            original: hex::encode(quote.plan_id),
            account: hex::encode(scope.account),
            wallet: hex::encode(scope.wallet),
            action,
            cut: cut.display(false),
            pool,
            claim: quote.claim.map(hex::encode),
            position,
            entry_realization: quote
                .entry_outputs()?
                .map(entry_realization_review)
                .transpose()?,
            principal_atoms: principal.map(|v| v.to_string()),
            protocol_units: quote.units.to_string(),
            remainder_units: quote.remainder_units.to_string(),
            estimated_quanta: quote.estimated_quanta.to_string(),
            quanta_per_atom: u64::from(cec_nam::dpos::Q),
            fee_atoms: quote.fee.to_string(),
            funding_atoms: quote.funding_atoms.to_string(),
            funding_sources: funding_sources(&scope, &quote),
            admission_through_height: match admission {
                WalletAdmissionPolicy::NoExpiration => None,
                WalletAdmissionPolicy::ThroughHeight(height) => Some(height.to_string()),
            },
            review_expires_unix_ms: expiry_stamp(expires)?,
            epoch_blocks: config.epoch_blocks().to_string(),
            evidence_seconds: config.evidence_seconds.to_string(),
            unbonding_seconds: config.unbonding_seconds.to_string(),
            terms,
            group: None,
            group_estimated_quanta: None,
        };
        scope.check(self, network, account)?;
        unexpired(expires)?;
        let authority = self
            .native
            .authority
            .preview_staking_action(self.session, &quote.review(group))
            .map_err(refused)?;
        Ok(StakeActionPreview {
            scope,
            quote,
            authority,
            expires,
            review,
            cut,
            group,
            displayed: false,
        })
    }

    fn check_action(
        &self,
        network: &NativeNetwork,
        account: &AccountRoute,
        preview: &StakeActionPreview,
    ) -> Result<()> {
        preview.scope.check(self, network, account)?;
        unexpired(preview.expires)?;
        self.wallet.check_staking_action_quote(&preview.quote)
    }

    pub fn publish_action_review<T>(
        &self,
        network: &NativeNetwork,
        account: &AccountRoute,
        preview: &mut StakeActionPreview,
        publish: impl FnOnce(&StakeActionReview) -> T,
    ) -> Result<T> {
        self.check_action(network, account, preview)?;
        let trust = self
            .native
            .authority
            .chain_trust()
            .map_err(refused)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let value = network.publish_activity(&preview.scope.token, |_| {
            trust
                .with_staking_cut(&preview.cut, || publish(&preview.review))
                .map_err(refused)
        })??;
        preview.displayed = true;
        Ok(value)
    }

    pub fn approve_action(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        preview: StakeActionPreview,
    ) -> Result<ApprovedStakeAction> {
        if !preview.displayed {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_action(network, account, &preview)?;
        self.wallet.check_staking_quote(&preview.quote)?;
        let authorization = self.native.approve(self.session, &preview.authority)?;
        Ok(ApprovedStakeAction {
            preview,
            authorization,
        })
    }

    pub fn dispatch_action(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        approved: ApprovedStakeAction,
        deadline: Instant,
    ) -> Result<StakeOriginal> {
        let ApprovedStakeAction {
            preview,
            authorization,
        } = approved;
        let original = preview.original();
        self.check_action(network, account, &preview)?;
        let deadline = deadline.min(preview.expires);
        let _selection = network.original_protection_lease(&preview.scope.token)?()?;
        unexpired(deadline)?;
        let _deadline = cec_abci::pndr_transport::request_deadline_scope(deadline);
        let response = self.wallet.commit_staking_action(
            &preview.quote,
            &self.native.authority,
            &authorization,
            preview.group,
        )?;
        if id_text(&response["plan"])? != Some(hex::encode(original.0)) {
            return Err(WalletError::History);
        }
        Ok(original)
    }

    /// Sync only to the independently authenticated current cut.
    pub fn sync_stake_history(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        deadline: Instant,
    ) -> Result<u64> {
        let scope = self.action_scope(network, account)?;
        unexpired(deadline)?;
        let height = self.capture_staking_chain()?.height();
        scope.check(self, network, account)?;
        let _selection = network.original_protection_lease(&scope.token)?()?;
        let command = Command::Sync { height };
        let approval = self
            .native
            .approve(self.session, &self.preview(&command)?)?;
        let response = self.execute(command, Some(&approval), deadline)?;
        if response["height"].as_u64() != Some(height) {
            return Err(WalletError::History);
        }
        Ok(height)
    }

    /// Trusted host requests one explicit step on the same protected plan.
    /// The underlying owner controls proof and transport replay barriers.
    pub fn run_stake_stage(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        original: Id,
        stage: StakeStage,
        deadline: Instant,
    ) -> Result<StakeStageResult> {
        let scope = self.action_scope(network, account)?;
        unexpired(deadline)?;
        let chain = self.action_chain()?;
        self.check_stake_original_kind(original)?;
        let plan = hex::encode(original);
        let command = match stage {
            StakeStage::Prove => Command::Prove { plan },
            StakeStage::Check => Command::Check { plan },
            StakeStage::Submit => Command::Submit { plan },
            StakeStage::ContinueSubmission => return Err(WalletError::Request),
            StakeStage::Confirm => Command::Confirm { plan },
        };
        scope.check(self, network, account)?;
        let _selection = network.original_protection_lease(&scope.token)?()?;
        let approval = self
            .native
            .approve(self.session, &self.preview(&command)?)?;
        if matches!(stage, StakeStage::Confirm) {
            let _deadline = cec_abci::pndr_transport::request_deadline_scope(deadline);
            let confirmed = self.wallet.confirm_staking_action(
                original,
                &self.native.authority,
                &approval,
                chain,
            )?;
            return Ok(StakeStageResult {
                original: hex::encode(original),
                stage,
                submission: None,
                transaction: Some(hex::encode(confirmed.transaction)),
                confirmed_height: Some(confirmed.height.to_string()),
                outputs: confirmed.outputs.into_iter().map(hex::encode).collect(),
                fee_change: confirmed.fee_change.map(hex::encode),
            });
        }
        let result = self.execute(command, Some(&approval), deadline)?;
        Ok(StakeStageResult {
            original: hex::encode(original),
            stage,
            submission: matches!(stage, StakeStage::Submit)
                .then(|| StakeSubmissionObservation::from_status(&result["submission"])),
            transaction: id_text(&result["transaction"])?,
            confirmed_height: None,
            outputs: Vec::new(),
            fee_change: None,
        })
    }

    pub fn preview_stake_continuation(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        original: Id,
        deadline: Instant,
    ) -> Result<StakeContinuation> {
        let scope = self.action_scope(network, account)?;
        let expires = deadline.min(Instant::now() + Duration::from_secs(120));
        unexpired(expires)?;
        let chain = self.action_chain()?;
        self.check_stake_original_kind(original)?;
        let value =
            self.wallet
                .lookup_staking_action(original, &self.native.authority, self.session)?;
        let retained_plan = self.wallet.wallet.store.dpos_plan(&original)?;
        let admission_through_height = match retained_plan.admission {
            WalletAdmissionPolicy::NoExpiration => None,
            WalletAdmissionPolicy::ThroughHeight(cutoff) => {
                if cutoff <= chain.height() {
                    return Err(WalletError::Request);
                }
                Some(cutoff.to_string())
            }
        };
        let original = hex::encode(original);
        if value["plan"] != original || value["audited"] != true || !readiness_deferred(&value) {
            return Err(WalletError::RecoveryGuarded);
        }
        let transaction = id_text(&value["transaction"])?.ok_or(WalletError::Artifact)?;
        let candidate_sha256 = id_text(&value["candidate_sha256"])?.ok_or(WalletError::Artifact)?;
        let request = serde_json::to_vec(&RuntimeRequest {
            schema: runtime_ipc::SCHEMA.into(),
            command: TypedRuntimeCommand::Staking {
                operation: Command::Submit {
                    plan: original.clone(),
                },
            },
        })
        .map_err(|_| WalletError::Artifact)?;
        let request_hash: Id = Sha256::digest(&request).into();
        let correction_id = cec_nam::digest(
            b"CEC/W21/S06/continue-staking-submission/v1",
            &[
                &scope.account,
                &scope.context.configuration,
                &request_hash,
                transaction.as_bytes(),
                candidate_sha256.as_bytes(),
            ],
        );
        let command = Command::ContinueSubmission {
            plan: original.clone(),
            original_request_sha256: hex::encode(request_hash),
            transaction: transaction.clone(),
            candidate_sha256: candidate_sha256.clone(),
            correction_id: hex::encode(correction_id),
        };
        let trust = self
            .native
            .authority
            .chain_trust()
            .map_err(refused)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let cut = trust.staking_cut().map_err(refused)?;
        if cut.height != chain.height()
            || cut.state != self.wallet.view.state_hash()
            || cut.root != self.wallet.view.root()
        {
            return Err(WalletError::History);
        }
        scope.check(self, network, account)?;
        chain.check_selected_view(&self.wallet.view)?;
        unexpired(expires)?;
        let authority = self.preview(&command)?;
        let review = StakeContinuationReview {
            original,
            transaction,
            candidate_sha256,
            fee_atoms: retained_plan.fee.to_string(),
            admission_through_height,
            cut: cut.display(false),
            review_expires_unix_ms: expiry_stamp(expires)?,
        };
        Ok(StakeContinuation {
            scope,
            chain,
            cut,
            expires,
            command,
            authority,
            review,
            displayed: false,
        })
    }

    pub fn publish_stake_continuation_review<T>(
        &self,
        network: &NativeNetwork,
        account: &AccountRoute,
        preview: &mut StakeContinuation,
        publish: impl FnOnce(&StakeContinuationReview) -> T,
    ) -> Result<T> {
        preview.scope.check(self, network, account)?;
        preview.chain.check_selected_view(&self.wallet.view)?;
        unexpired(preview.expires)?;
        let trust = self
            .native
            .authority
            .chain_trust()
            .map_err(refused)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let value = network.publish_activity(&preview.scope.token, |_| {
            trust
                .with_staking_cut(&preview.cut, || publish(&preview.review))
                .map_err(refused)
        })??;
        preview.displayed = true;
        Ok(value)
    }

    pub fn continue_stake_submission(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        preview: StakeContinuation,
        deadline: Instant,
    ) -> Result<StakeStageResult> {
        if !preview.displayed {
            return Err(WalletError::RecoveryGuarded);
        }
        preview.scope.check(self, network, account)?;
        preview.chain.check_selected_view(&self.wallet.view)?;
        let deadline = deadline.min(preview.expires);
        unexpired(deadline)?;
        let _selection = network.original_protection_lease(&preview.scope.token)?()?;
        let approval = self.native.approve(self.session, &preview.authority)?;
        let _deadline = cec_abci::pndr_transport::request_deadline_scope(deadline);
        let result = self.wallet.dpos_b10_authorized_command_with_chain(
            preview.command,
            &self.native.authority,
            &approval,
            Some(preview.chain),
        )?;
        let expected = preview.review;
        let transaction = id_text(&result["transaction"])?;
        if transaction
            .as_ref()
            .is_some_and(|actual| actual != &expected.transaction)
            || !result["candidate_sha256"].is_null()
                && result["candidate_sha256"] != expected.candidate_sha256
        {
            return Err(WalletError::History);
        }
        Ok(StakeStageResult {
            original: expected.original,
            transaction,
            stage: StakeStage::ContinueSubmission,
            submission: Some(StakeSubmissionObservation::from_status(
                &result["submission"],
            )),
            confirmed_height: None,
            outputs: Vec::new(),
            fee_change: None,
        })
    }

    fn check_stake_original_kind(&mut self, original: Id) -> Result<()> {
        let plan = self.wallet.wallet.store.dpos_plan(&original)?;
        original_terms(&plan)?
            .map(|_| ())
            .ok_or(WalletError::RecoveryGuarded)
    }

    fn stake_original_status(
        &mut self,
        original: Id,
        deadline: Instant,
    ) -> Result<StakeOriginalStatus> {
        let plan = self.wallet.wallet.store.dpos_plan(&original)?;
        let terms = original_terms(&plan)?.ok_or(WalletError::RecoveryGuarded)?;
        let chain = match self.action_chain() {
            Ok(chain) => Some(chain),
            Err(WalletError::History) => None,
            Err(error) => return Err(error),
        };
        self.read_stake_original(original, terms, chain.as_ref(), deadline)
    }

    fn read_stake_original(
        &mut self,
        original: Id,
        terms: OriginalTerms,
        chain: Option<&ChainDispatch>,
        deadline: Instant,
    ) -> Result<StakeOriginalStatus> {
        unexpired(deadline)?;
        let plan = hex::encode(original);
        let value =
            self.wallet
                .lookup_staking_action(original, &self.native.authority, self.session)?;
        if !crate::dpos_owner::retained_plan_observation(&value, &plan)
            || serde_json::to_value(terms.admission).map_err(|_| WalletError::Artifact)?
                != value["admission"]
        {
            return Err(WalletError::History);
        }
        let transaction = id_text(&value["transaction"])?;
        let signed_inclusion = match (chain, &transaction) {
            (Some(_), Some(transaction)) => self
                .wallet
                .view
                .applied(&cec_api::id(transaction).map_err(|_| WalletError::Artifact)?)
                .map_err(|_| WalletError::History)?,
            _ => None,
        };
        let (phase, submission, available_stages) = original_progress(
            &value,
            terms.admission,
            chain.map(ChainDispatch::height),
            signed_inclusion.is_some(),
        );
        let (confirmed_height, outputs, fee_change) = if phase == StakeOriginalPhase::Confirmed {
            let chain = chain.ok_or(WalletError::History)?.clone();
            let confirmed = self.wallet.staking_confirmed_outputs(original, chain)?;
            if transaction.as_deref() != Some(hex::encode(confirmed.transaction).as_str())
                || signed_inclusion.is_none_or(|(height, _)| height != confirmed.height)
            {
                return Err(WalletError::History);
            }
            (
                Some(confirmed.height.to_string()),
                confirmed.outputs.into_iter().map(hex::encode).collect(),
                confirmed.fee_change.map(hex::encode),
            )
        } else {
            (None, Vec::new(), None)
        };
        if let Some(chain) = chain {
            chain.check_selected_view(&self.wallet.view)?;
        }
        unexpired(deadline)?;
        Ok(StakeOriginalStatus {
            original: plan,
            phase,
            transaction,
            confirmed_height,
            outputs,
            fee_change,
            candidate_sha256: id_text(&value["candidate_sha256"])?,
            action: terms.action,
            pool: hex::encode(terms.pool),
            fee_atoms: terms.fee.to_string(),
            admission_through_height: match terms.admission {
                WalletAdmissionPolicy::NoExpiration => None,
                WalletAdmissionPolicy::ThroughHeight(height) => Some(height.to_string()),
            },
            signed_inclusion_height: signed_inclusion.map(|(height, _)| height.to_string()),
            submission,
            available_stages,
        })
    }

    pub fn publish_stake_original<T>(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        original: Id,
        deadline: Instant,
        publish: impl FnOnce(&DisplayValue<StakeOriginalStatus>) -> T,
    ) -> Result<T> {
        let scope = self.action_scope(network, account)?;
        let status = self.stake_original_status(original, deadline)?;
        scope.check(self, network, account)?;
        network.publish_activity(&scope.token, |hide| {
            publish(&DisplayValue::project(status, hide))
        })
    }

    /// Revalidate the exact owner and signed cut that produced these admission
    /// facts. A reopened writer can use them only while the private head and
    /// wallet generation still match. This authorizes no financial effect.
    pub fn check_stake_roster_admission(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        mark: &StakeRosterAdmission,
    ) -> Result<()> {
        mark.scope.check(self, network, account)?;
        mark.chain.check_selected_view(&self.wallet.view)?;
        let store = &mut self.wallet.wallet.store;
        if self.wallet.view.selection_hash() != mark.selection
            || store.generation() != mark.generation
        {
            return Err(WalletError::RecoveryGuarded);
        }
        store.check_joint_selection(mark.selection)?;
        self.native
            .authority
            .chain_trust()
            .map_err(refused)?
            .ok_or(WalletError::RecoveryGuarded)?
            .with_staking_cut(&mark.cut, || ())
            .map_err(refused)
    }

    /// Discover this account's durable staking originals and groups. This is
    /// a passive read. It cannot allocate plans, prove or submit anything.
    pub fn publish_stake_roster<T>(
        &mut self,
        network: &NativeNetwork,
        account: &AccountRoute,
        deadline: Instant,
        publish: impl FnOnce(&DisplayValue<StakeRoster>, StakeRosterAdmission) -> T,
    ) -> Result<T> {
        const MAX_RECORDS: usize = 256;
        const MAX_GROUPS: usize = 64;

        unexpired(deadline)?;
        let scope = self.action_scope(network, account)?;
        let chain = self.action_chain()?;
        let trust = self
            .native
            .authority
            .chain_trust()
            .map_err(refused)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let cut = trust.staking_cut().map_err(refused)?;
        if (cut.height, cut.state, cut.root)
            != (
                self.wallet.view.height(),
                self.wallet.view.state_hash(),
                self.wallet.view.root(),
            )
        {
            return Err(WalletError::History);
        }
        let selection = self.wallet.view.selection_hash();
        let store = &mut self.wallet.wallet.store;
        store.check_joint_selection(selection)?;
        store.audit_dpos_owner()?;
        let generation = store.generation();
        let mut cursor = None;
        let mut originals = Vec::new();
        let mut phases = BTreeMap::new();
        let mut scanned = 0;
        loop {
            unexpired(deadline)?;
            let page = self
                .wallet
                .wallet
                .store
                .dpos_history_page(cursor.as_ref(), 32)?;
            for plan in page.plans {
                scanned += 1;
                if scanned > MAX_RECORDS {
                    return Err(WalletError::Limit);
                }
                if let Some(terms) = original_terms(&plan)? {
                    let status =
                        self.read_stake_original(plan.id, terms, Some(&chain), deadline)?;
                    if phases.insert(plan.id, status.phase).is_some() {
                        return Err(WalletError::History);
                    }
                    originals.push(status);
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        let mut groups = Vec::new();
        for group in self.wallet.wallet.store.staking_group_ids(MAX_GROUPS)? {
            unexpired(deadline)?;
            groups.push(self.unstake_group_status(&scope, group, deadline, Some(&phases))?);
        }
        scope.check(self, network, account)?;
        chain.check_selected_view(&self.wallet.view)?;
        let store = &mut self.wallet.wallet.store;
        store.check_joint_selection(selection)?;
        if store.generation() != generation {
            return Err(WalletError::RecoveryGuarded);
        }
        let token = scope.token.clone();
        network.publish_activity(&token, |hide| {
            trust
                .with_staking_cut(&cut, || {
                    unexpired(deadline)?;
                    let admission = StakeRosterAdmission {
                        unresolved_original: originals
                            .iter()
                            .any(|original| original.phase != StakeOriginalPhase::Confirmed),
                        unfinished_group: groups.iter().any(|group| !group.complete),
                        scope,
                        cut: cut.clone(),
                        chain,
                        selection,
                        generation,
                    };
                    let roster = StakeRoster {
                        cut: cut.display(false),
                        originals,
                        groups,
                    };
                    Ok(publish(&DisplayValue::project(roster, hide), admission))
                })
                .map_err(refused)
        })??
    }
}
