//! S25 owner-private workflow DATA in the ordinary encrypted wallet index.
//! These rows retain trust events, exact confirmations and replay associations;
//! they never establish monetary finality, recipient retrieval or spendability.
use super::*;
use crate::pndr_api::{ContributionApproval, Quote, SupplyApproval};
use cec_crypto::pndr_contacts::{PaymentRequestBody, RequestContext, SignedPaymentRequest};

#[path = "pndr_fixed_request_store.rs"]
mod fixed_requests;
pub(crate) use fixed_requests::WorkflowFixedRequest;
#[path = "pndr_payment_request.rs"]
mod payment_request;
#[path = "pndr_request_binding_store.rs"]
mod request_binding;
pub(crate) use payment_request::WorkflowPaymentRequest;
#[path = "pndr_contribution_budget.rs"]
mod contribution_budget;

const CONTACT: &[u8] = b"s25-contact/";
const CONTACT_ACCEPTANCE: &[u8] = b"s06-contact-acceptance/";
const OPERATION: &[u8] = b"s25-operation/";
const REQUEST: &[u8] = b"s25-request/";
const REQUEST_IDS: &[u8] = b"s25-request-id/";
const NATIVE: &[u8] = b"s25-native/";
const CREATION: &[u8] = b"s25-creation/";
const ENVELOPE: &[u8] = b"s25-request-envelope/";
const PROTECTED: &[u8] = b"s25-initial-protection/";
const UPLOAD: &[u8] = b"s25-request-upload/";
const STORED_RECEIPT: &[u8] = b"s25-request-stored/";
const DISCOVERY: &[u8] = b"s25-request-discovery/";
const PROOF_DISPATCH: &[u8] = b"s25-proof-dispatch/";
const PROOF_DISPATCH_DOMAIN: &str = "CEC-PNDR-S25-OWNER-PROOF-DISPATCH-v1";
const OWNER_RECOVERY: &[u8] = b"nam-owner-authorized-proof-recovery/";
const OWNER_RECOVERY_DOMAIN: &str = "CEC-NAM-OWNER-AUTHORIZED-RECOVERY-CONSUMED-v1";
const SWAP_CLAIM_RECOVERY: &[u8] = b"p/swap-claim-proof-recovery/";
const SWAP_CLAIM_RECOVERY_STATE: &[u8] = b"swap-claim-proof-recovery-state/";
const SWAP_CLAIM_REISSUE: &[u8] = b"p/swap-claim-proof-recovery-reissue/";
const SWAP_CLAIM_REISSUE_STATE: &[u8] = b"swap-claim-proof-recovery-reissue-state/";
const SWAP_CLAIM_UNKNOWN_REISSUE: &[u8] = b"p/swap-claim-proof-recovery-unknown-reissue/";
const SWAP_CLAIM_UNKNOWN_REISSUE_STATE: &[u8] = b"swap-claim-proof-recovery-unknown-reissue-state/";
const SWAP_CLAIM_UNIT4_REISSUE: &[u8] = b"p/swap-claim-proof-recovery-unit4-reissue/";
const SWAP_CLAIM_UNIT4_REISSUE_STATE: &[u8] = b"swap-claim-proof-recovery-unit4-reissue-state/";
const SWAP_RETAINED_COMPLETION: &[u8] = b"p/swap-retained-candidate-completion/";
const SWAP_PROTECTED_COMPLETION: &[u8] = b"p/swap-protected-candidate-completion/";
const SWAP_UNUSED_HANDOVER_TIME: &[u8] = b"p/swap-unused-handover-time-amendment/";
const SWAP_PROTECTED_HANDOVER_COMPLETION: &[u8] = b"p/swap-protected-handover-completion/";
pub(crate) const OPERATIONAL_BASE_PIN_SHA256: &str =
    "7d123702d61844748d146f21e85f3a5fccc4f7d18449e355a960a94365e93f59";
pub(crate) const OPERATIONAL_BASE_QUERY_SHA256: &str =
    "2cb5d0a893deafa36b04f964db150164cf7aa262e4571f343a4b9fcd3a451008";
const SWAP_OPERATIONAL_EFFECT_LEASE: &[u8] = b"p/swap-operational-effect-lease-run2/";
const SWAP_OPERATIONAL_EFFECT_LEASE_RUN3: &[u8] = b"p/swap-operational-effect-lease-run3/";
const SWAP_OPERATIONAL_EFFECT_LEASE_RUN4: &[u8] = b"p/swap-operational-effect-lease-run4/";
const SWAP_OPERATIONAL_EFFECT_LEASE_RUN5: &[u8] = b"p/swap-operational-effect-lease-run5/";
const SWAP_OPERATIONAL_FURTHER: [&[u8]; 5] = [
    b"p/swap-operational-effect-lease-run6/",
    b"p/swap-operational-effect-lease-run7/",
    b"p/swap-operational-effect-lease-run8/",
    b"p/swap-operational-effect-lease-run9/",
    b"p/swap-operational-effect-lease-run10/",
];
const SWAP_OPERATIONAL_COMPLETION: &[u8] = b"p/swap-operational-claim-completion/";
const SWAP_PROTECTED_RELEASE_COMPLETION: &[u8] = b"p/swap-protected-release-completion/";
const SWAP_PROTECTED_READINESS_COMPLETION: &[u8] = b"p/swap-protected-readiness-completion/";
pub(crate) const ROTATION_RECOVERY_COMMAND: &str = "cfc4740bc9c41ebc24d075b3e9b4b1f7";
pub(crate) const ROTATION_RECOVERY_NATIVE: &str =
    "06aa4c12a272f258c00a02074e113f3fca1e3da2e0bad0eca188c2dc5b47dfc8";
pub(crate) const ROTATION_RECOVERY_REQUEST: &str =
    "bebed9aaff9304236d57415bd7392390d470f4acdd04f5567ea265ede19653c6";
const UPLOAD_PREFIX: usize = 209 + 2048;
const RETAINED: &[u8] = b"p/s25-workflow/";
const PAGE: usize = 32;

fn exact_rotation_recovery(command: [u8; 16], native: Id) -> bool {
    hex::encode(command) == ROTATION_RECOVERY_COMMAND
        && hex::encode(native) == ROTATION_RECOVERY_NATIVE
}

fn owner_recovery_kind_allowed(
    kind: &cec_nam::operation::Kind,
    command: [u8; 16],
    native: Id,
) -> bool {
    matches!(kind, cec_nam::operation::Kind::Mint { .. })
        || (matches!(kind, cec_nam::operation::Kind::Rotate { .. })
            && exact_rotation_recovery(command, native))
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TrustedContact {
    pub root: Id,
    pub label: String,
    // Omission is essential: historic root+label originals keep their exact
    // canonical representation and never acquire destination consent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact: Option<ExactContactAcceptance>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExactContactAcceptance {
    pub request_id: Id,
    pub request_hash: Id,
    pub context: Vec<u8>,
    pub destination: Id,
    pub bundle_id: Id,
    pub bundle_generation: u64,
    pub policy_commitment: Id,
    pub signed_bundle: Vec<u8>,
    pub history: Vec<Vec<u8>>,
    pub history_id: Id,
    pub accepted_at: u64,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkflowOperation {
    /// Private pre-proof choice, committed atomically with request approval.
    /// Missing historical originals remain unbound; never backfill a salt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_association: Option<Vec<u8>>,
    pub command: [u8; 16],
    pub intent: WorkflowIntent,
    pub native_command: Id,
}
/// Immutable facts for one bounded history-reconciliation page. A transaction
/// here remains pending DATA; inclusion and each mutation need their ordinary
/// current public/private checks.
pub(crate) struct WorkflowReconciliationData {
    pub operation: WorkflowOperation,
    pub pending_tx: Option<Id>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "approval",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(crate) enum WorkflowIntent {
    Payment(Quote),
    ReservedPayment(Quote),
    Supply(SupplyApproval),
    Contribution(ContributionApproval),
    Swap(crate::swap_owner::SwapApproval),
}
impl Drop for WorkflowOperation {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.request_association.zeroize();
    }
}
impl WorkflowOperation {
    pub(crate) fn request_association(
        &self,
    ) -> Result<Option<cec_nam::private::RequestAssociation>> {
        self.request_association
            .as_deref()
            .map(cec_nam::private::RequestAssociation::decode)
            .transpose()
            .map_err(|_| WalletError::Artifact)
    }
    pub(crate) fn delivery(&self) -> &Quote {
        match &self.intent {
            WorkflowIntent::Payment(q) | WorkflowIntent::ReservedPayment(q) => q,
            WorkflowIntent::Supply(s) => &s.delivery,
            WorkflowIntent::Contribution(s) => &s.delivery,
            WorkflowIntent::Swap(s) => &s.delivery,
        }
    }
    pub(crate) fn payment_quote(&self) -> Result<&Quote> {
        match &self.intent {
            WorkflowIntent::Payment(q) | WorkflowIntent::ReservedPayment(q) => Ok(q),
            _ => Err(WalletError::Request),
        }
    }
    pub(crate) fn supply(&self) -> Option<&SupplyApproval> {
        match &self.intent {
            WorkflowIntent::Supply(s) => Some(s),
            _ => None,
        }
    }
    pub(crate) fn reserve_only(&self) -> bool {
        matches!(self.intent, WorkflowIntent::ReservedPayment(_))
    }
    pub(crate) fn contribution(&self) -> Option<&ContributionApproval> {
        match &self.intent {
            WorkflowIntent::Contribution(s) => Some(s),
            _ => None,
        }
    }
    pub(crate) fn swap(&self) -> Option<&crate::swap_owner::SwapApproval> {
        match &self.intent {
            WorkflowIntent::Swap(s) => Some(s),
            _ => None,
        }
    }
    pub(crate) fn valid(&self) -> bool {
        match &self.intent {
            WorkflowIntent::Payment(q) | WorkflowIntent::ReservedPayment(q) => q.valid(),
            WorkflowIntent::Supply(s) => s.valid(),
            WorkflowIntent::Contribution(s) => s.valid(),
            WorkflowIntent::Swap(s) => s.valid(),
        }
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofDispatch {
    domain: String,
    command: [u8; 16],
    native_command: Id,
}
/// Exact retained preparation and the selected head observed before consumption.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerRecoveryBinding {
    pub command: [u8; 16],
    pub native_command: Id,
    pub source_head: Id,
    pub preparation: Id,
}
/// Explicit owner acceptance of retrospective evidence, not a system-generated
/// assertion that no handoff occurred. Only the dedicated local fixture accepts
/// this input; ordinary runtime commands cannot construct recovery authority.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerAuthorizedProofRecovery {
    pub binding: OwnerRecoveryBinding,
    pub request_sha256: Id,
    pub native_manifest_sha256: Id,
    pub owner_decision_sha256: Id,
    pub evidence_sha256: Id,
    pub failed_actor_sha256: Id,
    pub recovery_actor_sha256: Id,
}
impl OwnerAuthorizedProofRecovery {
    fn validate(&self) -> Result<()> {
        if self.binding.command == [0; 16]
            || [
                self.binding.native_command,
                self.binding.source_head,
                self.binding.preparation,
                self.request_sha256,
                self.native_manifest_sha256,
                self.owner_decision_sha256,
                self.evidence_sha256,
                self.failed_actor_sha256,
                self.recovery_actor_sha256,
            ]
            .contains(&[0; 32])
            || ((hex::encode(self.binding.command) == ROTATION_RECOVERY_COMMAND
                || hex::encode(self.binding.native_command) == ROTATION_RECOVERY_NATIVE)
                && (!exact_rotation_recovery(self.binding.command, self.binding.native_command)
                    || hex::encode(self.request_sha256) != ROTATION_RECOVERY_REQUEST))
        {
            return Err(WalletError::Request);
        }
        Ok(())
    }
    fn validate_startup_reissue(&self, predecessor: &Self) -> Result<()> {
        self.validate()?;
        predecessor.validate()?;
        if !exact_rotation_recovery(self.binding.command, self.binding.native_command)
            || self.binding.command != predecessor.binding.command
            || self.binding.native_command != predecessor.binding.native_command
            || self.binding.preparation != predecessor.binding.preparation
            || self.binding.source_head == predecessor.binding.source_head
            || self.request_sha256 != predecessor.request_sha256
            || self.native_manifest_sha256 != predecessor.native_manifest_sha256
            || self.failed_actor_sha256 != predecessor.failed_actor_sha256
            || self.owner_decision_sha256 == predecessor.owner_decision_sha256
            || self.evidence_sha256 == predecessor.evidence_sha256
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
}
/// Fixture startup must explicitly distinguish first consumption from the
/// owner-authorized replacement of a lost RAM permit. This is not IPC or DATA.
pub(crate) enum OwnerProofRecoveryRequest {
    SwapClaim(SwapClaimRecoveryGrant),
    /// Fixture-only new owner disposition: base.failed_actor_sha256 identifies
    /// the normally stopped zero-worker actor, and base.evidence_sha256 binds
    /// its no-Continue evidence and the fresh exact original inventory. These
    /// are explicitly accepted retrospective evidence, never inferred proof.
    SwapClaimStartupReissue {
        predecessor: SwapClaimRecoveryGrant,
        grant: SwapClaimRecoveryGrant,
    },
    /// Fixed ordinal 3 owner amendment accepting prior UNKNOWN. This does not
    /// reinterpret the startup-only no-Continue disposition above.
    SwapClaimUnknownReissue {
        predecessor: SwapClaimRecoveryGrant,
        grant: SwapClaimRecoveryGrant,
        query_report_sha256: Id,
    },
    /// One separately authorized fixed Unit4 child of the actual consumed
    /// Unit3 UNKNOWN grant, never a variable retry chain.
    SwapClaimUnit4Reissue {
        predecessor: SwapClaimRecoveryGrant,
        grant: SwapClaimRecoveryGrant,
        query_report_sha256: Id,
    },
    Initial(OwnerAuthorizedProofRecovery),
    StartupReissue {
        predecessor: OwnerAuthorizedProofRecovery,
        grant: OwnerAuthorizedProofRecovery,
    },
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerRecoveryConsumed {
    domain: String,
    grant: OwnerAuthorizedProofRecovery,
    proof_timeout_seconds: u64,
    attempt_timeout_seconds: u64,
}
impl OwnerRecoveryConsumed {
    fn validate(&self, native: &Id) -> Result<()> {
        self.grant.validate()?;
        if self.domain != OWNER_RECOVERY_DOMAIN
            || self.grant.binding.native_command != *native
            || self.proof_timeout_seconds != 1800
            || self.attempt_timeout_seconds != 7200
        {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SwapClaimRecoveryGrant {
    pub base: OwnerAuthorizedProofRecovery,
    pub trade: Id,
    pub prior_completion_digest: Id,
    pub completion: crate::swap_monitor::CompletionGrant,
}
impl SwapClaimRecoveryGrant {
    pub(crate) fn digest(&self) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/SWAP/claim-proof-recovery/v1",
            &[&serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?],
        ))
    }
    fn validate(&self) -> Result<()> {
        self.base.validate()?;
        if self.trade == [0; 32]
            || self.prior_completion_digest == [0; 32]
            || !self.completion.valid()
            || self.base.request_sha256 != self.completion.request_digest
        {
            return Err(WalletError::Request);
        }
        Ok(())
    }
    fn validate_startup_reissue(&self, previous: &Self) -> Result<()> {
        // Existing startup-only zero-worker/no-Continue disposition is unchanged.
        self.validate_same_original_successor(previous)
    }
    fn validate_unknown_reissue(&self, previous: &Self) -> Result<()> {
        // Separate owner amendment accepts UNKNOWN; it authorizes only this
        // unchanged request/preparation and independently selected current head.
        self.validate_same_original_successor(previous)
    }
    fn validate_unit4_reissue(&self, previous: &Self) -> Result<()> {
        self.validate_same_original_successor(previous)
    }
    fn validate_same_original_successor(&self, previous: &Self) -> Result<()> {
        self.validate()?;
        previous.validate()?;
        let old = &previous.completion;
        let new = &self.completion;
        if self.trade != previous.trade
            || self.prior_completion_digest != previous.prior_completion_digest
            || self.base.binding.command != previous.base.binding.command
            || self.base.binding.native_command != previous.base.binding.native_command
            || self.base.binding.preparation != previous.base.binding.preparation
            || self.base.binding.source_head == previous.base.binding.source_head
            || self.base.request_sha256 != previous.base.request_sha256
            || self.base.native_manifest_sha256 != previous.base.native_manifest_sha256
            || self.base.owner_decision_sha256 == previous.base.owner_decision_sha256
            || self.base.evidence_sha256 == previous.base.evidence_sha256
            || new.c1_progress_digest != old.c1_progress_digest
            || new.c1_grant_digest != old.c1_grant_digest
            || new.request_digest != old.request_digest
            || new.intent_digest != old.intent_digest
            || new.public_preimage_digest != old.public_preimage_digest
            || new.authority != old.authority
            || new.supplement == old.supplement
            || new.boot_id != old.boot_id
            || new.started_monotonic_ns <= old.started_monotonic_ns
            || new.bounds.start_unix <= old.bounds.start_unix
            || new.bounds.max_height > old.bounds.max_height
            || new.bounds.max_ticks != old.bounds.max_ticks
            || new.bounds.poll_seconds != old.bounds.poll_seconds
            || new.bounds.max_backoff_seconds != old.bounds.max_backoff_seconds
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SwapClaimRecoveryConsumed {
    pub grant: SwapClaimRecoveryGrant,
    proof_timeout_seconds: u64,
    attempt_timeout_seconds: u64,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SwapClaimRecoveryState {
    grant_digest: Id,
    mode: crate::swap_monitor::Mode,
}
/// Retained effective recovery row and whether it is a fixed retained child.
/// This DATA tuple conveys no permission to resume work.
pub(crate) type SwapClaimRecoveryData = (
    Option<(SwapClaimRecoveryConsumed, SwapClaimRecoveryState)>,
    bool,
);
/// At most one separately retained replacement of a lost startup RAM permit.
/// The original consumed row and its selected mode are never overwritten.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SwapClaimRecoveryReissue {
    pub predecessor: SwapClaimRecoveryGrant,
    pub consumed: SwapClaimRecoveryConsumed,
}
impl SwapClaimRecoveryReissue {
    pub(super) fn check_snapshot(&self, original: &SwapClaimRecoveryConsumed) -> Result<()> {
        self.consumed.check_snapshot()?;
        if self.predecessor != original.grant {
            return Err(WalletError::History);
        }
        self.consumed
            .grant
            .validate_startup_reissue(&self.predecessor)
    }
}
/// Fixed Unit3 retained successor of the first child, never a variable retry chain.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SwapClaimRecoveryUnknownReissue {
    pub ordinal: u8,
    pub predecessor: SwapClaimRecoveryGrant,
    pub query_report_sha256: Id,
    pub consumed: SwapClaimRecoveryConsumed,
}
impl SwapClaimRecoveryUnknownReissue {
    pub(super) fn check_snapshot(&self, previous: &SwapClaimRecoveryReissue) -> Result<()> {
        self.consumed.check_snapshot()?;
        if self.ordinal != 3
            || self.query_report_sha256 == [0; 32]
            || self.predecessor != previous.consumed.grant
        {
            return Err(WalletError::History);
        }
        self.consumed
            .grant
            .validate_unknown_reissue(&self.predecessor)
    }
}
/// One fixed Unit4 child of Unit3, preserving all predecessor records and modes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SwapClaimRecoveryUnit4Reissue {
    pub ordinal: u8,
    pub predecessor: SwapClaimRecoveryGrant,
    pub query_report_sha256: Id,
    pub consumed: SwapClaimRecoveryConsumed,
}
impl SwapClaimRecoveryUnit4Reissue {
    pub(super) fn check_snapshot(&self, previous: &SwapClaimRecoveryUnknownReissue) -> Result<()> {
        self.consumed.check_snapshot()?;
        if self.ordinal != 4
            || self.query_report_sha256 == [0; 32]
            || self.predecessor != previous.consumed.grant
        {
            return Err(WalletError::History);
        }
        self.consumed
            .grant
            .validate_unit4_reissue(&self.predecessor)
    }
}
/// One fixed time authority for the already retained Unit4 signed candidate.
/// This row never creates a proof permit or replaces an outbox or old grant.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RetainedCandidateCompletion {
    pub command: [u8; 16],
    pub native_command: Id,
    pub trade: Id,
    pub consumed_unit4_grant_digest: Id,
    pub transaction: Id,
    pub candidate_sha256: Id,
    pub proof_sha256: Id,
    pub completion: crate::swap_monitor::CompletionGrant,
}
impl RetainedCandidateCompletion {
    pub(crate) fn digest(&self) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/SWAP/retained-candidate-completion/v1",
            &[&serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?],
        ))
    }
    pub(super) fn check_snapshot(&self, previous: &SwapClaimRecoveryUnit4Reissue) -> Result<()> {
        let grant = &previous.consumed.grant;
        if self.command != grant.base.binding.command
            || self.native_command != grant.base.binding.native_command
            || self.trade != grant.trade
            || self.consumed_unit4_grant_digest != grant.digest()?
            || [self.transaction, self.candidate_sha256, self.proof_sha256]
                .iter()
                .any(|id| *id == [0; 32])
        {
            return Err(WalletError::History);
        }
        self.completion.check_retained_successor(&grant.completion)
    }
}
/// One fixed prospective completion window for the same protected candidate.
/// The predecessor supplies the exact candidate and all financial identities.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProtectedCandidateCompletion {
    pub native_command: Id,
    pub previous_retained_completion_digest: Id,
    pub completion: crate::swap_monitor::CompletionGrant,
}
impl ProtectedCandidateCompletion {
    pub(crate) fn digest(&self) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/SWAP/protected-candidate-completion/v1",
            &[&serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?],
        ))
    }
    pub(super) fn check_snapshot(&self, previous: &RetainedCandidateCompletion) -> Result<()> {
        if self.native_command != previous.native_command
            || self.previous_retained_completion_digest != previous.digest()?
        {
            return Err(WalletError::History);
        }
        self.completion
            .check_retained_successor(&previous.completion)
    }
}
/// A fixed successor after the protected attempt stopped in NativeReady.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProtectedReadinessCompletion {
    pub native_command: Id,
    pub previous_protected_completion_digest: Id,
    pub completion: crate::swap_monitor::CompletionGrant,
}
impl ProtectedReadinessCompletion {
    pub(crate) fn digest(&self) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/SWAP/protected-readiness-completion/v1",
            &[&serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?],
        ))
    }
    pub(super) fn check_snapshot(&self, previous: &ProtectedCandidateCompletion) -> Result<()> {
        if self.native_command != previous.native_command
            || self.previous_protected_completion_digest != previous.digest()?
        {
            return Err(WalletError::History);
        }
        self.completion
            .check_retained_successor(&previous.completion)
    }
}
/// A fixed successor after the protected attempt stopped before native release.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProtectedReleaseCompletion {
    pub native_command: Id,
    pub previous_readiness_completion_digest: Id,
    pub completion: crate::swap_monitor::CompletionGrant,
}
impl ProtectedReleaseCompletion {
    pub(crate) fn digest(&self) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/SWAP/protected-release-completion/v1",
            &[&serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?],
        ))
    }
    pub(super) fn check_snapshot(&self, previous: &ProtectedReadinessCompletion) -> Result<()> {
        if self.native_command != previous.native_command
            || self.previous_readiness_completion_digest != previous.digest()?
        {
            return Err(WalletError::History);
        }
        self.completion
            .check_retained_successor(&previous.completion)
    }
}
/// One fixed successor to the retained release row after prequeue refusal.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProtectedHandoverCompletion {
    pub native_command: Id,
    pub previous_release_completion_digest: Id,
    pub completion: crate::swap_monitor::CompletionGrant,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unused_time_predecessor: Option<Box<ProtectedHandoverCompletion>>,
}
impl ProtectedHandoverCompletion {
    pub(crate) fn digest(&self) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/SWAP/protected-handover-completion/v1",
            &[&serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?],
        ))
    }
    pub(super) fn check_snapshot(&self, previous: &ProtectedReleaseCompletion) -> Result<()> {
        if self.native_command != previous.native_command
            || self.previous_release_completion_digest != previous.digest()?
        {
            return Err(WalletError::History);
        }
        if let Some(base) = &self.unused_time_predecessor {
            if base.unused_time_predecessor.is_some()
                || base.native_command != self.native_command
                || base.previous_release_completion_digest
                    != self.previous_release_completion_digest
            {
                return Err(WalletError::History);
            }
            base.check_snapshot(previous)?;
            self.completion.check_retained_successor(&base.completion)
        } else {
            self.completion
                .check_retained_successor(&previous.completion)
        }
    }
    fn check_unused_time_base(&self, base: &Self) -> Result<()> {
        let embedded = self
            .unused_time_predecessor
            .as_ref()
            .ok_or(WalletError::History)?;
        if base.unused_time_predecessor.is_some()
            || embedded.as_ref() != base
            || embedded.digest()? != base.digest()?
        {
            return Err(WalletError::History);
        }
        Ok(())
    }
}
/// A distinct operational successor of the consumed handover. This DATA never
/// renews the old marker or supplies the runtime's new one-use capability.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OperationalClaimCompletion {
    pub native_command: Id,
    pub previous_handover_completion_digest: Id,
    pub operational_extension_identity: Id,
    pub predecessor_consumed_marker_digest: Id,
    pub completion: crate::swap_monitor::CompletionGrant,
}
impl OperationalClaimCompletion {
    pub(crate) fn digest(&self) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/SWAP/operational-claim-completion/v1",
            &[&serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?],
        ))
    }
    pub(crate) fn checked_permit(
        &self,
    ) -> Result<cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension> {
        use cec_core::pndr_swaps_s08_extension::{
            VerifiedOperationalExtension, approved_permit_bytes,
        };
        let permit = VerifiedOperationalExtension::verify(
            &approved_permit_bytes().map_err(|_| WalletError::History)?,
        )
        .map_err(|_| WalletError::History)?;
        self.check_binding(&permit)?;
        Ok(permit)
    }
    fn check_binding(
        &self,
        permit: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    ) -> Result<()> {
        let claim = permit.original_claim();
        if self.native_command != claim.native_command
            || self.operational_extension_identity != permit.identity()
            || self.predecessor_consumed_marker_digest != claim.consumed_marker_sha256
            || self.previous_handover_completion_digest == [0; 32]
        {
            return Err(WalletError::History);
        }
        Ok(())
    }
    pub(crate) fn check_snapshot(
        &self,
        previous: &ProtectedHandoverCompletion,
        permit: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    ) -> Result<()> {
        self.check_binding(permit)?;
        if previous.native_command != self.native_command
            || self.previous_handover_completion_digest != previous.digest()?
        {
            return Err(WalletError::History);
        }
        self.completion
            .check_operational_successor(&previous.completion, permit)
    }
    pub(super) fn check_original(
        &self,
        retained: &RetainedCandidateCompletion,
        permit: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    ) -> Result<()> {
        let claim = permit.original_claim();
        if retained.command != claim.command
            || retained.native_command != claim.native_command
            || retained.trade != claim.trade
            || retained.transaction != claim.transaction
            || retained.candidate_sha256 != claim.candidate_sha256
            || retained.proof_sha256 != claim.proof_sha256
        {
            return Err(WalletError::History);
        }
        Ok(())
    }
}
/// An exact run changes only the effect interval of the original completion.
/// Run 3 is appended separately; an observed Run 2 row is never replaced.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OperationalEffectLease {
    pub native_command: Id,
    pub base_operational_completion_digest: Id,
    pub base_pin_sha256: Id,
    pub base_query_sha256: Id,
    pub operational_extension_identity: Id,
    pub execution_selection_sha256: Id,
    pub predecessor_clock_sha256: Id,
    pub master_authorization_sha256: Id,
    pub run_ordinal: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_effect_lease_digest: Option<Id>,
    pub completion: crate::swap_monitor::CompletionGrant,
}
impl OperationalEffectLease {
    pub(crate) fn digest(&self) -> Result<Id> {
        let domain: &[u8] = match self.run_ordinal {
            2 => b"CEC/SWAP/operational-effect-lease-run2/v1",
            3 => b"CEC/SWAP/operational-effect-lease-run3/v1",
            4 => b"CEC/SWAP/operational-effect-lease-run4/v1",
            5 => b"CEC/SWAP/operational-effect-lease-run5/v1",
            6..=10 => b"CEC/SWAP/operational-effect-lease-further/v1",
            _ => return Err(WalletError::History),
        };
        Ok(cec_nam::digest(
            domain,
            &[&serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?],
        ))
    }
    pub(crate) fn check_base(&self, base: &OperationalClaimCompletion) -> Result<()> {
        let predecessor_matches = match self.run_ordinal {
            2 => {
                self.predecessor_clock_sha256 == base.completion.supplement
                    && self.predecessor_effect_lease_digest.is_none()
            }
            3 | 4 => {
                hex::encode(self.predecessor_clock_sha256)
                    == cec_core::pndr_swaps_s08_extension::RUN3_PREDECESSOR_CLOCK_SHA256
            }
            5 => {
                hex::encode(self.predecessor_clock_sha256)
                    == cec_core::pndr_swaps_s08_extension::RUN5_PREDECESSOR_CLOCK_SHA256
            }
            6..=10 => self.predecessor_clock_sha256 != [0; 32],
            _ => false,
        };
        let successor = if (5..=10).contains(&self.run_ordinal) {
            Some(
                cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension::verify(
                    &cec_core::pndr_swaps_s08_extension::approved_successor_permit_bytes()
                        .map_err(|_| WalletError::History)?,
                )
                .map_err(|_| WalletError::History)?,
            )
        } else {
            None
        };
        if successor.as_ref().is_some_and(|p| {
            p.predecessor().map(|p| p.identity()) != Some(base.operational_extension_identity)
        }) || self.native_command != base.native_command
            || self.base_operational_completion_digest != base.digest()?
            || self.operational_extension_identity
                != successor
                    .as_ref()
                    .map_or(base.operational_extension_identity, |p| p.identity())
            || !predecessor_matches
            || hex::encode(self.master_authorization_sha256)
                != if self.run_ordinal >= 6 {
                    cec_core::pndr_swaps_s08_extension::FURTHER_MASTER_SHA256
                } else {
                    cec_core::pndr_swaps_s08_extension::EFFECT_MASTER_SHA256
                }
            || hex::encode(self.base_pin_sha256) != OPERATIONAL_BASE_PIN_SHA256
            || hex::encode(self.base_query_sha256) != OPERATIONAL_BASE_QUERY_SHA256
            || self.execution_selection_sha256 == [0; 32]
            || self.completion.bounds.max_height
                != successor
                    .as_ref()
                    .map_or(base.completion.bounds.max_height, |p| {
                        p.monitor_max_height()
                    })
        {
            return Err(WalletError::History);
        }
        match successor {
            Some(p) => self
                .completion
                .check_operational_successor(&base.completion, &p),
            None => self.completion.check_retained_successor(&base.completion),
        }
    }
    /// A missing old row is DATA observed under the same selected snapshot.
    /// Its later appearance, disappearance or replacement invalidates Run 3.
    pub(crate) fn check_previous(
        &self,
        base: &OperationalClaimCompletion,
        previous: Option<&Self>,
    ) -> Result<()> {
        self.check_base(base)?;
        if !matches!(self.run_ordinal, 3 | 4)
            || self.predecessor_effect_lease_digest != previous.map(Self::digest).transpose()?
        {
            return Err(WalletError::History);
        }
        if let Some(previous) = previous {
            previous.check_base(base)?;
            if previous.run_ordinal != 2
                || previous.completion.supplement != self.predecessor_clock_sha256
            {
                return Err(WalletError::History);
            }
            self.completion
                .check_retained_successor(&previous.completion)?;
        }
        Ok(())
    }
    pub(crate) fn run5_predecessor_digest(run2: Option<&Self>, run4: Option<&Self>) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/SWAP/operational-run5-wallet-predecessors/v1",
            &[&serde_json::to_vec(&(run2, run4)).map_err(|_| WalletError::Artifact)?],
        ))
    }
    pub(crate) fn check_run5_previous(
        &self,
        base: &OperationalClaimCompletion,
        run2: Option<&Self>,
        run4: Option<&Self>,
    ) -> Result<()> {
        self.check_base(base)?;
        if self.run_ordinal != 5
            || self.predecessor_effect_lease_digest
                != Some(Self::run5_predecessor_digest(run2, run4)?)
        {
            return Err(WalletError::History);
        }
        if let Some(row) = run2 {
            if row.run_ordinal != 2
                || hex::encode(row.completion.supplement)
                    != cec_core::pndr_swaps_s08_extension::RUN4_PREDECESSOR_CLOCK_SHA256
            {
                return Err(WalletError::History);
            }
            row.check_base(base)?;
        }
        if let Some(row) = run4 {
            if row.run_ordinal != 4 || row.completion.supplement != self.predecessor_clock_sha256 {
                return Err(WalletError::History);
            }
            row.check_previous(base, run2)?;
        }
        Ok(())
    }
    pub(crate) fn further_predecessor_digest(
        run2: Option<&Self>,
        run4: Option<&Self>,
        run5: Option<&Self>,
        prior: &[Self],
    ) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/SWAP/operational-further-wallet-predecessors/v1",
            &[&serde_json::to_vec(&(run2, run4, run5, prior))
                .map_err(|_| WalletError::Artifact)?],
        ))
    }
    pub(crate) fn check_further_previous(
        &self,
        base: &OperationalClaimCompletion,
        run2: Option<&Self>,
        run4: Option<&Self>,
        run5: Option<&Self>,
        prior: &[Self],
    ) -> Result<()> {
        self.check_base(base)?;
        if !(6..=10).contains(&self.run_ordinal)
            || prior.len() > 4
            || self.predecessor_effect_lease_digest
                != Some(Self::further_predecessor_digest(run2, run4, run5, prior)?)
        {
            return Err(WalletError::History);
        }
        if let Some(row) = run2 {
            if row.run_ordinal != 2 {
                return Err(WalletError::History);
            }
            row.check_base(base)?;
        }
        if let Some(row) = run4 {
            if row.run_ordinal != 4 {
                return Err(WalletError::History);
            }
            row.check_previous(base, run2)?;
        }
        if let Some(row) = run5 {
            row.check_run5_previous(base, run2, run4)?;
            self.completion.check_retained_successor(&row.completion)?;
        }
        let mut previous = 5;
        for (i, row) in prior.iter().enumerate() {
            if row.run_ordinal <= previous || row.run_ordinal >= self.run_ordinal {
                return Err(WalletError::History);
            }
            row.check_further_previous(base, run2, run4, run5, &prior[..i])?;
            self.completion.check_retained_successor(&row.completion)?;
            previous = row.run_ordinal;
        }
        Ok(())
    }
    pub(crate) fn check_further_collection(
        base: Option<&OperationalClaimCompletion>,
        run2: Option<&Self>,
        run3: Option<&Self>,
        run4: Option<&Self>,
        run5: Option<&Self>,
        rows: &[Self],
    ) -> Result<()> {
        if rows.len() > 5 || (!rows.is_empty() && run3.is_some()) {
            return Err(WalletError::History);
        }
        for (i, row) in rows.iter().enumerate() {
            row.check_further_previous(
                base.ok_or(WalletError::History)?,
                run2,
                run4,
                run5,
                &rows[..i],
            )?;
        }
        Ok(())
    }
    fn storage_key(&self) -> Result<Vec<u8>> {
        Ok(key(
            match self.run_ordinal {
                2 => SWAP_OPERATIONAL_EFFECT_LEASE,
                3 => SWAP_OPERATIONAL_EFFECT_LEASE_RUN3,
                4 => SWAP_OPERATIONAL_EFFECT_LEASE_RUN4,
                5 => SWAP_OPERATIONAL_EFFECT_LEASE_RUN5,
                6..=10 => SWAP_OPERATIONAL_FURTHER[(self.run_ordinal - 6) as usize],
                _ => return Err(WalletError::History),
            },
            &self.native_command,
        ))
    }
    pub(crate) fn check_clock(
        &self,
        clock: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalClock,
    ) -> Result<()> {
        let binding = clock.effect_lease().ok_or(WalletError::RecoveryGuarded)?;
        if binding.master_authorization_sha256 != self.master_authorization_sha256
            || binding.run_ordinal != self.run_ordinal
            || binding.predecessor_clock_sha256 != self.predecessor_clock_sha256
            || clock.selection_digest() != self.execution_selection_sha256
            || !crate::pndr_owner_backend::claim_continuation::completion_operational_interval_matches(clock, &self.completion) {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
}
/// One fixture reconciliation observation of immutable selected DATA. It is
/// deliberately neither serializable nor an effect/authority capability.
#[cfg(test)]
pub(crate) struct RetainedSwapReconciliationData {
    pub child: SwapClaimRecoveryUnit4Reissue,
    pub state: SwapClaimRecoveryState,
    pub retained: Option<RetainedCandidateCompletion>,
    pub protected: Option<ProtectedCandidateCompletion>,
    pub readiness: Option<ProtectedReadinessCompletion>,
    pub release: Option<ProtectedReleaseCompletion>,
    pub handover: Option<ProtectedHandoverCompletion>,
    pub operational_completion: Option<OperationalClaimCompletion>,
    pub operational_effect_lease: Option<OperationalEffectLease>,
    pub operational_effect_lease_run3: Option<OperationalEffectLease>,
    pub operational_effect_lease_run4: Option<OperationalEffectLease>,
    pub operational_effect_lease_run5: Option<OperationalEffectLease>,
    pub operational_further_leases: Vec<OperationalEffectLease>,
    pub operation: WorkflowOperation,
    pub request: super::pndr_send_store::SendRequestData,
    pub intent: IntentData,
    pub trade: super::swap_owner_store::TradeData,
    pub outbox: super::pndr_send_store::SignedOutboxData,
    pub intent_state: Option<IntentState>,
    pub current_state: Option<StateData>,
    pub fee_lock: Option<LockData>,
    pub initial_protection: bool,
    pub proof_dispatched: bool,
    pub frames: Option<Vec<super::pndr_send_store::DeliveryFrames>>,
    pub binding_digests: (Id, Id),
}
impl SwapClaimRecoveryConsumed {
    pub(super) fn check_snapshot(&self) -> Result<()> {
        self.grant.validate()?;
        if self.proof_timeout_seconds != 1800 || self.attempt_timeout_seconds != 7200 {
            return Err(WalletError::History);
        }
        Ok(())
    }
}
impl SwapClaimRecoveryState {
    pub(super) fn enabled(&self) -> bool {
        self.mode == crate::swap_monitor::Mode::Enabled
    }
    pub(super) fn check_snapshot(&self, consumed: &SwapClaimRecoveryConsumed) -> Result<()> {
        if self.grant_digest != consumed.grant.digest()? {
            return Err(WalletError::History);
        }
        Ok(())
    }
}
const CONTACT_TRANSFER_RECOVERY: &[u8] = b"p/contact-transfer-proof-recovery/";
const CONTACT_TRANSFER_RECOVERY_STATE: &[u8] = b"contact-transfer-proof-recovery-state/";
pub(crate) const CONTACT_TRANSFER_OWNER_DECISION: &str =
    "4c78f2ae6261755bf5618cf68955eeeebc6d25646bdb218de227d863169c813b";
pub(crate) struct ContactRecoveryTarget {
    pub command: [u8; 16],
    pub native: Id,
    pub local: [u8; 16],
    pub input: Id,
    pub request_sha: Id,
}
pub(crate) fn contact_recovery_target(raw: &[u8]) -> Result<ContactRecoveryTarget> {
    if raw.len() > 65536 || hex::encode(Sha256::digest(raw)) != CONTACT_TRANSFER_OWNER_DECISION {
        return Err(WalletError::Request);
    }
    let value = cec_core::cj::parse_unique(raw, 65536).map_err(|_| WalletError::Request)?;
    if value["schema"] != "cec-swaps-s08-original-transfer-owner-amendment-v1"
        || value["root"] != cec_core::pndr_swaps_s08_extension::RUN_ROOT
        || value["authorized_run_ordinal"] != 11
        || value["maximum_reconstructions"] != 1
        || value["no_automatic_reissue"] != true
        || value["sole_input_atomic"] != 40
        || value["amount_atomic"] != 39
        || value["fee_atomic"] != 1
        || value["change_atomic"] != 0
        || value["recipient_owner_index"] != 0
    {
        return Err(WalletError::Request);
    }
    fn id<const N: usize>(value: &serde_json::Value) -> Result<[u8; N]> {
        let raw = hex::decode(value.as_str().ok_or(WalletError::Request)?)
            .map_err(|_| WalletError::Request)?;
        let id: [u8; N] = raw.try_into().map_err(|_| WalletError::Request)?;
        if id == [0; N] {
            return Err(WalletError::Request);
        }
        Ok(id)
    }
    Ok(ContactRecoveryTarget {
        command: id(&value["original_owner_command"])?,
        native: id(&value["original_native_command"])?,
        local: id(&value["original_creation_local_command"])?,
        input: id(&value["payout_nullifier"])?,
        request_sha: id(&value["original_confirmation_sha256"])?,
    })
}
fn check_contact_recovery_lookup(
    command: [u8; 16],
    native: Id,
    operation: &WorkflowOperation,
) -> Result<()> {
    if operation.command != command || operation.native_command != native {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}
// Shared immutable preparation eligibility. Success is DATA only; current
// authority, native unspent/witness/locks and atomic consumption remain separate.
fn check_contact_recovery_scope(
    target: &ContactRecoveryTarget,
    operation: &WorkflowOperation,
    saved: &super::pndr_send_store::SendRequestData,
    intent: &IntentData,
    opening: &cec_nam::note::Opening,
    dispatched: bool,
) -> Result<()> {
    let command = operation.command;
    let native = operation.native_command;
    let confirm = crate::runtime_ipc::RuntimeRequest {
        schema: crate::runtime_ipc::SCHEMA.into(),
        command: crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
            operation: crate::pndr_api::Command::Confirm {
                command_id: hex::encode(operation.command),
                quote: operation.payment_quote()?.clone(),
            },
        },
    };
    let confirm_sha: Id =
        Sha256::digest(serde_json::to_vec(&confirm).map_err(|_| WalletError::Artifact)?).into();
    if command != target.command
        || native != target.native
        || saved.local_command != target.local
        || confirm_sha != target.request_sha
        || saved.command != native
        || intent.id != native
        || !matches!(&operation.intent, WorkflowIntent::Payment(_))
        || operation.reserve_only()
        || saved.kind()? != cec_nam::operation::Kind::Transfer
        || saved.swap.is_some()
        || saved.supply.is_some()
        || saved.contribution.is_some()
        || saved.reserve_only
        || !saved.changes.is_empty()
        || saved.fee != 1
        || saved.legs.len() != 1
        || saved.legs[0].asset != cec_nam::note::NATIVE
        || saved.legs[0].amount != 39
        || (intent.inputs.len() != 1 || intent.inputs.first() != Some(&target.input))
        || !saved.matches_intent(&intent)?
        || opening.asset != cec_nam::note::NATIVE
        || opening.amount != 40
        || !dispatched
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}
fn check_contact_recovery_authority(
    expected: &crate::swap_monitor::RecoveredAuthority,
    actual: &crate::swap_monitor::RecoveredAuthority,
) -> Result<()> {
    if expected != actual
        || actual.generation != 2
        || [actual.wallet, actual.pair, actual.session].contains(&[0; 32])
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}
/// Unconsumed owner DATA. Fresh preparation/head are derived inside the actor,
/// after readiness and current checks; an offline selected head is not reused.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContactTransferRecoveryRequest {
    pub owner_amendment: Vec<u8>,
    pub expected_original_preparation_sha256: Id,
    pub native_manifest_sha256: Id,
    pub evidence_sha256: Id,
    pub failed_actor_sha256: Id,
    pub recovery_actor_sha256: Id,
    pub clock: Vec<u8>,
    pub selection_sha256: Id,
}
impl ContactTransferRecoveryRequest {
    pub(crate) fn matches(&self, operation: &WorkflowOperation) -> Result<bool> {
        let target = contact_recovery_target(&self.owner_amendment)?;
        Ok(operation.command == target.command && operation.native_command == target.native)
    }
    pub(crate) fn owner_command(&self) -> Result<[u8; 16]> {
        Ok(contact_recovery_target(&self.owner_amendment)?.command)
    }
    pub(crate) fn native_command(&self) -> Result<Id> {
        Ok(contact_recovery_target(&self.owner_amendment)?.native)
    }
    pub(crate) fn bind(
        &self,
        binding: OwnerRecoveryBinding,
        authority: crate::swap_monitor::RecoveredAuthority,
    ) -> Result<ContactTransferRecoveryGrant> {
        if self.expected_original_preparation_sha256 == [0; 32]
            || binding.preparation != self.expected_original_preparation_sha256
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let target = contact_recovery_target(&self.owner_amendment)?;
        let grant = ContactTransferRecoveryGrant {
            base: OwnerAuthorizedProofRecovery {
                binding,
                request_sha256: target.request_sha,
                native_manifest_sha256: self.native_manifest_sha256,
                owner_decision_sha256: Sha256::digest(&self.owner_amendment).into(),
                evidence_sha256: self.evidence_sha256,
                failed_actor_sha256: self.failed_actor_sha256,
                recovery_actor_sha256: self.recovery_actor_sha256,
            },
            local_command: target.local,
            owner_amendment: self.owner_amendment.clone(),
            authority,
            clock: self.clock.clone(),
            selection_sha256: self.selection_sha256,
        };
        grant.validate()?;
        Ok(grant)
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContactTransferRecoveryGrant {
    pub base: OwnerAuthorizedProofRecovery,
    pub local_command: [u8; 16],
    pub owner_amendment: Vec<u8>,
    pub authority: crate::swap_monitor::RecoveredAuthority,
    pub clock: Vec<u8>,
    pub selection_sha256: Id,
}
impl ContactTransferRecoveryGrant {
    fn validate(&self) -> Result<()> {
        self.base.validate()?;
        let target = contact_recovery_target(&self.owner_amendment)?;
        if self.base.binding.command != target.command
            || self.base.binding.native_command != target.native
            || self.local_command != target.local
            || self.base.request_sha256 != target.request_sha
            || hex::encode(self.base.owner_decision_sha256) != CONTACT_TRANSFER_OWNER_DECISION
            || self.authority.generation != 2
            || [
                self.authority.wallet,
                self.authority.pair,
                self.authority.session,
                self.selection_sha256,
            ]
            .contains(&[0; 32])
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.checked_clock()?;
        Ok(())
    }
    pub(crate) fn checked_clock(
        &self,
    ) -> Result<cec_core::pndr_swaps_s08_extension::VerifiedOperationalClock> {
        use cec_core::pndr_swaps_s08_extension::{
            VerifiedOperationalExtension, approved_tail_successor_permit_bytes,
        };
        let permit = VerifiedOperationalExtension::verify(
            &approved_tail_successor_permit_bytes().map_err(|_| WalletError::Artifact)?,
        )
        .map_err(|_| WalletError::Artifact)?;
        let clock = permit
            .verify_clock_binding(&self.clock, self.selection_sha256)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if clock.effect_lease().is_none_or(|lease| {
            !matches!(lease.run_ordinal, 11 | 12 | 13 | 14)
                || hex::encode(lease.master_authorization_sha256) != CONTACT_TRANSFER_OWNER_DECISION
        }) {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(clock)
    }
    pub(crate) fn check_live(&self) -> Result<()> {
        use cec_core::pndr_swaps_s08_extension::{
            VerifiedOperationalExtension, approved_tail_successor_permit_bytes,
        };
        let permit = VerifiedOperationalExtension::verify(
            &approved_tail_successor_permit_bytes().map_err(|_| WalletError::Artifact)?,
        )
        .map_err(|_| WalletError::Artifact)?;
        self.checked_clock()?
            .check_live(&permit)
            .map_err(|_| WalletError::RecoveryGuarded)
    }
    pub(crate) fn digest(&self) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/S08/explicit-contact-transfer-recovery/v1",
            &[&serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?],
        ))
    }
}
/// A complete NS3 DATA grant for disposable archive fixtures only. This never
/// checks/consumes a live slot or constructs the process-local spending permit.
#[cfg(test)]
pub(crate) fn contact_ns3_archive_fixture_rows(
    store: &mut WalletStore,
    owner: Vec<u8>,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    use cec_core::pndr_swaps_s08_extension::*;
    let target = contact_recovery_target(&owner)?;
    if store.contact_recovery_pair_data(&target.native)?.is_some() {
        return Err(WalletError::RecoveryGuarded);
    }
    let preparation =
        store.pndr_contact_recovery_preparation(target.command, target.native, &owner)?;
    if hex::encode(preparation)
        != "f595332ee3f8dc5ff218dd20ec46f14e345128bdc0c6317b53bfd64953f7b811"
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let head = store.joint_head()?;
    let binding = OwnerRecoveryBinding {
        command: target.command,
        native_command: target.native,
        source_head: head.selection_hash().map_err(|_| WalletError::History)?,
        preparation,
    };
    let selection = [11; 32];
    let start = CONTACT_NS3_AFTER_UNIX + 1;
    let wire = serde_json::json!({
        "schema":CLOCK_CONTACT_NS3_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
        "time_owner_decision_sha256":CONTACT_NS3_TIME_OWNER_SHA256,"selection_sha256":hex::encode(selection),
        "permit_sha256":hex::encode(VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes()
            .map_err(|_| WalletError::Artifact)?).map_err(|_| WalletError::Artifact)?.permit_sha256()),
        "boot_id":"disposable-archive-data-only","started_monotonic_ns":1_000_000_000u64,
        "action_deadline_monotonic_ns":6_601_000_000_000u64,"deadline_monotonic_ns":7_201_000_000_000u64,
        "start_unix":start,"action_deadline_unix":start+6600,"deadline_unix":start+7200,
        "budget_seconds":7200,"cleanup_reserve_seconds":600,"master_authorization_sha256":CONTACT_MASTER_SHA256,
        "run_ordinal":14,"predecessor_clock_sha256":CONTACT_NS3_FAILED_CLOCK_SHA256,
        "failed_clock_sha256":CONTACT_NS3_FAILED_CLOCK_SHA256,"failed_selection_sha256":CONTACT_NS3_FAILED_SELECTION_SHA256,
        "failed_cleanup_sha256":CONTACT_NS3_FAILED_CLEANUP_SHA256,"original_preparation_receipt_sha256":CONTACT_PREPARATION_RECEIPT_SHA256,
        "checkpoint_height":CONTACT_NS3_CHECKPOINT_HEIGHT,"checkpoint_block_hash_hex":CONTACT_NS3_CHECKPOINT_BLOCK_HEX,
        "checkpoint_state_hash_hex":CONTACT_NS3_CHECKPOINT_STATE_HEX
    });
    let request = ContactTransferRecoveryRequest {
        owner_amendment: owner,
        expected_original_preparation_sha256: preparation,
        native_manifest_sha256: [14; 32],
        evidence_sha256: [15; 32],
        failed_actor_sha256: [16; 32],
        recovery_actor_sha256: [17; 32],
        clock: cec_core::cj::encode(&wire).map_err(|_| WalletError::Artifact)?,
        selection_sha256: selection,
    };
    let grant = request.bind(
        binding.clone(),
        crate::swap_monitor::RecoveredAuthority {
            wallet: head.wallet_identity().map_err(|_| WalletError::History)?,
            pair: [21; 32],
            generation: 2,
            session: [22; 32],
        },
    )?;
    let consumed = ContactTransferRecoveryConsumed { grant };
    // Readable consumed DATA can never reconstruct a RAM permit, including a
    // matching new clock/selection or a historical expired row.
    if check_contact_recovery_unused(Some(&consumed), &binding, &consumed.grant).is_ok() {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(vec![
        (
            key(CONTACT_TRANSFER_RECOVERY, &target.native),
            encode(&consumed)?.to_vec(),
        ),
        (
            current_key(CONTACT_TRANSFER_RECOVERY_STATE, &target.native)?
                .as_bytes()
                .to_vec(),
            encode(&consumed)?.to_vec(),
        ),
    ])
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContactTransferRecoveryConsumed {
    pub grant: ContactTransferRecoveryGrant,
}

fn contact_recovery_join(
    retained: Option<ContactTransferRecoveryConsumed>,
    selected: Option<ContactTransferRecoveryConsumed>,
    native: &Id,
) -> Result<Option<ContactTransferRecoveryConsumed>> {
    match (retained, selected) {
        (None, None) => Ok(None),
        (Some(row), Some(current)) if row == current => {
            row.grant.validate()?;
            if row.grant.base.binding.native_command != *native {
                return Err(WalletError::History);
            }
            Ok(Some(row))
        }
        _ => Err(WalletError::History),
    }
}
fn check_contact_recovery_unused(
    existing: Option<&ContactTransferRecoveryConsumed>,
    current: &OwnerRecoveryBinding,
    grant: &ContactTransferRecoveryGrant,
) -> Result<()> {
    if existing.is_some() || current != &grant.base.binding {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}

enum RecoveryConsumed {
    Administrative(OwnerRecoveryConsumed),
    SwapClaim(SwapClaimRecoveryConsumed),
    ContactTransfer(ContactTransferRecoveryConsumed),
}
/// One selected consumption returns one process-local permit. Neither the
/// retained row, an ordinary reopen, nor a report can reconstruct this value.
pub(crate) struct OwnerRecoveryPermit {
    consumed: RecoveryConsumed,
}
impl OwnerRecoveryPermit {
    fn binding(&self) -> &OwnerRecoveryBinding {
        match &self.consumed {
            RecoveryConsumed::Administrative(row) => &row.grant.binding,
            RecoveryConsumed::SwapClaim(row) => &row.grant.base.binding,
            RecoveryConsumed::ContactTransfer(row) => &row.grant.base.binding,
        }
    }
    pub(crate) fn owner_command(&self) -> [u8; 16] {
        self.binding().command
    }
    pub(crate) fn matches(&self, operation: &WorkflowOperation) -> bool {
        self.binding().command == operation.command
            && self.binding().native_command == operation.native_command
    }
    pub(crate) fn is_contact_transfer(&self) -> bool {
        matches!(self.consumed, RecoveryConsumed::ContactTransfer(_))
    }
    pub(crate) fn contact_grant(&self) -> Option<&ContactTransferRecoveryGrant> {
        match &self.consumed {
            RecoveryConsumed::ContactTransfer(row) => Some(&row.grant),
            _ => None,
        }
    }
    pub(crate) fn is_swap_claim(&self) -> bool {
        matches!(self.consumed, RecoveryConsumed::SwapClaim(_))
    }
}
#[derive(Clone, Copy)]
enum RecoveryScope {
    Administrative,
    SwapClaim,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum RequestDisposition {
    Pending,
    Dismissed,
    Approved { command: [u8; 16] },
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkflowRequest {
    pub identity: Id,
    pub signed: Vec<u8>,
    pub creation_command: Option<[u8; 16]>,
    pub disposition: RequestDisposition,
}
impl WorkflowRequest {
    pub(crate) fn parsed(&self) -> Result<SignedPaymentRequest> {
        let request =
            SignedPaymentRequest::parse(&self.signed).map_err(|_| WalletError::Artifact)?;
        request
            .body()
            .requester
            .verify_payment_request(&request)
            .map_err(|_| WalletError::Artifact)?;
        if request_identity(&request) != self.identity {
            return Err(WalletError::Artifact);
        }
        Ok(request)
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestIndex {
    request_id: Id,
    identities: Vec<Id>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestCreation {
    command: [u8; 16],
    body: Vec<u8>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestEnvelope {
    command: [u8; 16],
    bytes: Vec<u8>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestTransportData {
    command: [u8; 16],
    bytes: Vec<u8>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RequestDiscoveryData {
    pub network: Id,
    pub service: Id,
    pub namespace: Id,
    pub catalog: Id,
    pub config: Id,
    pub count: u64,
    pub tail: Id,
    pub known: Vec<Id>,
}
impl RequestDiscoveryData {
    pub(crate) fn floor(&self) -> crate::pndr_request_mailbox::RequestCatalogFloor {
        crate::pndr_request_mailbox::RequestCatalogFloor {
            network: self.network,
            service: self.service,
            namespace: self.namespace,
            catalog: self.catalog,
            config: self.config,
            count: self.count,
            tail: self.tail,
        }
    }
}
fn discovery_id(floor: &crate::pndr_request_mailbox::RequestCatalogFloor) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-S25-REQUEST-CATALOG\x01");
    for id in [
        floor.network,
        floor.service,
        floor.namespace,
        floor.catalog,
        floor.config,
    ] {
        hash.update(id);
    }
    hash.finalize().into()
}
/// Historical checked protection provenance, not current coverage or finality.
/// local_state includes financial metadata at the time of the genuine refresh;
/// immutable_state separately binds the unchanged request/outbox/frame data.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InitialProtection {
    command: Id,
    candidate: Id,
    local_state: Id,
    protection: Id,
    immutable_state: Id,
}
fn command_key(prefix: &[u8], command: &[u8; 16]) -> Result<CurrentIndexKey> {
    let mut suffix = prefix.to_vec();
    suffix.extend(command);
    CurrentIndexKey::new(&suffix)
}
fn retained_key<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-S25-WORKFLOW-OBSERVATION\x01");
    hash.update(&*encode(value)?);
    Ok(key(RETAINED, &hash.finalize().into()))
}
fn put<T: Serialize>(batch: &mut Batch, current: CurrentIndexKey, value: &T) -> Result<()> {
    batch.retained(retained_key(value)?, value)?;
    batch.current(current, value)
}
fn request_identity(request: &SignedPaymentRequest) -> Id {
    let b = request.body();
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-S25-REQUEST-IDENTITY\x01");
    hash.update(b.requester.contact_exchange_bytes());
    for id in [
        b.context.network,
        b.context.config,
        b.context.profile,
        b.context.genesis,
        b.request_id,
    ] {
        hash.update(id);
    }
    hash.finalize().into()
}
fn request_matches_quote(request: &WorkflowRequest, quote: &Quote) -> Result<()> {
    WorkflowPaymentRequest::Legacy(request.clone()).matches_quote(quote)
}
fn request_terms_match_quote(b: &cec_crypto::pndr_contacts::FixedRequestBody, quote: &Quote) -> Result<()> {
    let leg = quote
        .legs
        .first()
        .filter(|_| quote.legs.len() == 1)
        .ok_or(WalletError::Request)?;
    if quote.request_id.as_deref() != Some(hex::encode(b.request_id).as_str())
        || leg.payment.root_hex != hex::encode(b.requester.contact_exchange_bytes())
        || leg.bundle_id_hex != hex::encode(b.receiving_bundle_id)
        || leg.policy_commitment_hex != hex::encode(b.receiving_policy_commitment)
        || leg.bundle_generation != b.receiving_bundle_generation
        || quote.network_hex != hex::encode(b.context.network)
        || quote.config_hex != hex::encode(b.context.config)
        || quote.profile_hex != hex::encode(b.context.profile)
        || quote.genesis_hex != hex::encode(b.context.genesis)
        || leg.payment.asset_hex != hex::encode(b.asset)
        || leg.payment.amount != b.amount
        || quote.memo.as_bytes() != b.memo
        || quote.valid_until > b.expires_at
    {
        return Err(WalletError::Request);
    }
    Ok(())
}
fn supply_sequence_key(approval: &SupplyApproval) -> Result<Vec<u8>> {
    let mut k = b"p/nam-authority-sequence/".to_vec();
    let asset: Id = hex::decode(approval.request.asset_hex())
        .map_err(|_| WalletError::Artifact)?
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    k.extend(asset);
    k.extend(approval.nonce.to_le_bytes());
    Ok(k)
}
impl WalletStore {
    fn workflow_context(&self) -> Result<RequestContext> {
        let binding = self
            .metadata
            .binding
            .as_ref()
            .ok_or(WalletError::NotSynchronized)?;
        Ok(RequestContext {
            network: self.metadata.network,
            config: binding.config,
            profile: self.metadata.profile,
            genesis: binding.genesis,
        })
    }
    fn check_workflow_request(&self, value: &WorkflowRequest) -> Result<SignedPaymentRequest> {
        let request = value.parsed()?;
        if request.body().context != self.workflow_context()? {
            return Err(WalletError::Network);
        }
        Ok(request)
    }
    fn check_workflow_operation(&self, operation: &WorkflowOperation) -> Result<()> {
        if !operation.valid()
            || operation.native_command == [0; 32]
            || (operation.request_association.is_some()
                && operation.delivery().request_id.is_none())
        {
            return Err(WalletError::Artifact);
        }
        let context = self.workflow_context()?;
        let q = operation.delivery();
        if q.network_hex != hex::encode(context.network)
            || q.config_hex != hex::encode(context.config)
            || q.profile_hex != hex::encode(context.profile)
            || q.genesis_hex != hex::encode(context.genesis)
        {
            return Err(WalletError::Network);
        }
        Ok(())
    }
    /// Closed S06 retained domain. Each admitted row is content-addressed and
    /// joins an owning current record; decoding a familiar shape is insufficient.
    pub(crate) fn recovered_payment_workflow_row(&mut self, k: &[u8], raw: &[u8]) -> Result<bool> {
        if let Ok(value) = decode::<TrustedContact>(raw) {
            return Ok(k == retained_key(&value)?
                && !value.label.is_empty()
                && value.label.len() <= 128
                && !value.label.chars().any(char::is_control)
                && if let Some(exact) = &value.exact {
                    self.pndr_workflow_acceptance(&exact.request_id)?.as_ref() == Some(&value)
                } else {
                    self.pndr_workflow_contact(&value.root)?.is_some()
                });
        }
        if let Ok(value) = decode::<WorkflowOperation>(raw) {
            return Ok(k == retained_key(&value)?
                && matches!(value.intent, WorkflowIntent::Payment(_))
                && self.pndr_workflow_operation(&value.command)?.as_ref() == Some(&value));
        }
        if let Ok(value) = decode::<[u8; 16]>(raw) {
            return Ok(k == retained_key(&value)?
                && self
                    .pndr_workflow_operation(&value)?
                    .is_some_and(|op| matches!(op.intent, WorkflowIntent::Payment(_))));
        }
        if let Ok(value) = decode::<ProofDispatch>(raw) {
            return Ok(value.domain == PROOF_DISPATCH_DOMAIN
                && k == retained_key(&value)?
                && self
                    .pndr_workflow_operation(&value.command)?
                    .is_some_and(|op| {
                        op.native_command == value.native_command
                            && matches!(op.intent, WorkflowIntent::Payment(_))
                    })
                && self.pndr_workflow_proof_dispatched(&value.native_command)?);
        }
        if let Ok(value) = decode::<InitialProtection>(raw) {
            let current = self
                .engine
                .read(current_key(PROTECTED, &value.command)?.as_bytes())?;
            return Ok(k == retained_key(&value)?
                && current
                    .as_ref()
                    .is_some_and(|current| current.as_slice() == raw)
                && self.pndr_workflow_initial_protection(&value.command)?);
        }
        Ok(false)
    }
    fn check_workflow_retained<T: Serialize>(&mut self, value: &T) -> Result<()> {
        let raw = self
            .engine
            .read(&retained_key(value)?)?
            .ok_or(WalletError::Artifact)?;
        if raw.as_slice() != encode(value)?.as_slice() {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
    fn check_trusted_contact(&mut self, value: &TrustedContact) -> Result<()> {
        if value.label.is_empty()
            || value.label.len() > 128
            || value.label.chars().any(char::is_control)
        {
            return Err(WalletError::Artifact);
        }
        self.check_workflow_retained(value)?;
        let data = self
            .pndr_contact(&value.root)?
            .ok_or(WalletError::Artifact)?;
        if let Some(exact) = &value.exact {
            crate::pndr_send_contact::audit_contact_acceptance(value.root, exact, &data)?;
        }
        Ok(())
    }
    pub(crate) fn pndr_workflow_contact(&mut self, root: &Id) -> Result<Option<TrustedContact>> {
        self.ensure_committed()?;
        let value: Option<TrustedContact> =
            self.optional(current_key(CONTACT, root)?.as_bytes())?;
        if let Some(value) = &value {
            if value.root != *root {
                return Err(WalletError::Artifact);
            }
            if let Some(exact) = &value.exact {
                let original = self
                    .pndr_workflow_acceptance(&exact.request_id)?
                    .ok_or(WalletError::Artifact)?;
                if original != *value {
                    return Err(WalletError::Artifact);
                }
            } else {
                self.check_trusted_contact(value)?;
            }
        }
        Ok(value)
    }
    /// An immutable command original, independent of the later selected payee.
    pub(crate) fn pndr_workflow_acceptance(
        &mut self,
        request_id: &Id,
    ) -> Result<Option<TrustedContact>> {
        self.ensure_committed()?;
        let value: Option<TrustedContact> =
            self.optional(current_key(CONTACT_ACCEPTANCE, request_id)?.as_bytes())?;
        if let Some(value) = &value {
            if value.exact.as_ref().map(|x| x.request_id) != Some(*request_id) {
                return Err(WalletError::Artifact);
            }
            self.check_trusted_contact(value)?;
        }
        Ok(value)
    }
    /// Historic root+label recording is retained for original callers. It is
    /// deliberately unaccepted and cannot replace an exact acceptance.
    pub(crate) fn pndr_workflow_trust(
        &mut self,
        root: Id,
        label: String,
    ) -> Result<TrustedContact> {
        self.ensure_committed()?;
        if label.is_empty() || label.len() > 128 || label.chars().any(char::is_control) {
            return Err(WalletError::Request);
        }
        if self.pndr_contact(&root)?.is_none() {
            return Err(WalletError::Request);
        }
        let value = TrustedContact {
            root,
            label,
            exact: None,
        };
        if let Some(old) = self.pndr_workflow_contact(&root)? {
            if old == value {
                return Ok(value);
            }
            if old.exact.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let mut batch = self.batch();
        put(&mut batch, current_key(CONTACT, &root)?, &value)?;
        self.commit(batch)?;
        Ok(value)
    }
    /// Only the checked-history owner calls this after authenticated preparation.
    /// The native command identity and its exact offered signed bytes are retained
    /// in the same durable write as the new policy and selected acceptance.
    pub(crate) fn pndr_workflow_accept(
        &mut self,
        checked: &crate::pndr_send_contact::AuthenticatedContactHistory,
        label: String,
        request_id: Id,
        request_hash: Id,
        offered_history: &[Vec<u8>],
    ) -> Result<TrustedContact> {
        self.ensure_committed()?;
        let data = checked.data();
        let policy = checked.policy();
        if label.is_empty()
            || label.len() > 128
            || label.chars().any(char::is_control)
            || request_id == [0; 32]
            || request_hash == [0; 32]
            || policy.root() != data.root
            || data.conflict.is_some()
            || data.history.last().map(Vec::as_slice) != Some(policy.signed_bundle())
        {
            return Err(WalletError::Request);
        }
        policy.valid_at(data.highwater)?;
        if self.pndr_workflow_acceptance(&request_id)?.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let value = TrustedContact {
            root: policy.root(),
            label,
            exact: Some(ExactContactAcceptance {
                request_id,
                request_hash,
                context: data.context.clone(),
                destination: policy.destination(),
                bundle_id: policy.bundle_id(),
                bundle_generation: policy.generation(),
                policy_commitment: policy.policy_commitment(),
                signed_bundle: policy.signed_bundle().to_vec(),
                history: offered_history.to_vec(),
                history_id: crate::pndr_send_contact::contact_history_id(offered_history)?,
                accepted_at: data.highwater,
            }),
        };
        crate::pndr_send_contact::audit_contact_acceptance(
            data.root,
            value.exact.as_ref().ok_or(WalletError::Artifact)?,
            data,
        )?;
        let mut batch = self.batch();
        self.pndr_stage_contacts(std::slice::from_ref(data), &mut batch)?;
        // One retained original serves both indexes. Duplicating `put` would
        // stage the same retained key twice.
        put(&mut batch, current_key(CONTACT, &data.root)?, &value)?;
        batch.current(current_key(CONTACT_ACCEPTANCE, &request_id)?, &value)?;
        self.commit(batch)?;
        Ok(value)
    }
    pub(crate) fn pndr_workflow_operation(
        &mut self,
        command: &[u8; 16],
    ) -> Result<Option<WorkflowOperation>> {
        self.ensure_committed()?;
        let value: Option<WorkflowOperation> =
            self.optional(command_key(OPERATION, command)?.as_bytes())?;
        if let Some(value) = &value {
            self.check_workflow_current_row(command, value)?;
        }
        Ok(value)
    }
    fn check_workflow_current_row(
        &mut self,
        command: &[u8; 16],
        value: &WorkflowOperation,
    ) -> Result<()> {
        if value.command != *command {
            return Err(WalletError::Artifact);
        }
        self.check_workflow_operation(value)?;
        self.check_workflow_retained(value)?;
        if let Some(approval) = value.supply() {
            let selected: Id = self.required(&supply_sequence_key(approval)?)?;
            if selected != value.native_command {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let selected: [u8; 16] =
            self.required(current_key(NATIVE, &value.native_command)?.as_bytes())?;
        if selected != *command {
            return Err(WalletError::Artifact);
        }
        self.check_workflow_retained(&selected)?;
        if value.delivery().request_id.is_some() {
            let request = self.workflow_request_for_quote(value.payment_quote()?)?;
            Self::check_request_association(value, &request)?;
            if request.disposition() != &(RequestDisposition::Approved { command: *command }) {
                return Err(WalletError::Artifact);
            }
        }
        Ok(())
    }
    pub(crate) fn pndr_workflow_native_operation(
        &mut self,
        native: Id,
    ) -> Result<Option<WorkflowOperation>> {
        let command: Option<[u8; 16]> = self.optional(current_key(NATIVE, &native)?.as_bytes())?;
        command
            .map(|c| {
                self.pndr_workflow_operation(&c)?
                    .ok_or(WalletError::Artifact)
            })
            .transpose()
    }
    /// Selected, retained signing history, included in the ordinary financial
    /// archive. Existence is conservative even if worker delivery was lost.
    pub(crate) fn pndr_workflow_proof_dispatched(&mut self, native: &Id) -> Result<bool> {
        self.ensure_committed()?;
        let value: Option<ProofDispatch> =
            self.optional(current_key(PROOF_DISPATCH, native)?.as_bytes())?;
        let Some(value) = value else { return Ok(false) };
        self.check_workflow_retained(&value)?;
        let operation = self
            .pndr_workflow_operation(&value.command)?
            .ok_or(WalletError::Artifact)?;
        if value.domain != PROOF_DISPATCH_DOMAIN
            || value.native_command != *native
            || operation.native_command != *native
        {
            return Err(WalletError::Artifact);
        }
        Ok(true)
    }
    pub(crate) fn pndr_workflow_mark_proof_dispatch(
        &mut self,
        command: [u8; 16],
        native_command: Id,
    ) -> Result<()> {
        self.ensure_committed()?;
        let operation = self
            .pndr_workflow_operation(&command)?
            .ok_or(WalletError::UnknownOperation)?;
        if operation.native_command != native_command
            || self.pndr_workflow_proof_dispatched(&native_command)?
            || self.pndr_send_request(&native_command)?.is_none()
            || self.pndr_outbox(&native_command)?.is_some()
            || !matches!(
                self.intent_state(&native_command)?,
                Some(IntentState::Prepared)
            )
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let value = ProofDispatch {
            domain: PROOF_DISPATCH_DOMAIN.into(),
            command,
            native_command,
        };
        let mut batch = self.batch();
        put(
            &mut batch,
            current_key(PROOF_DISPATCH, &native_command)?,
            &value,
        )?;
        self.commit(batch)
    }
    fn owner_recovery_preparation(&mut self, command: [u8; 16], native: Id) -> Result<Id> {
        let head = self.joint_head()?;
        let wallet = head.wallet_identity().map_err(|_| WalletError::History)?;
        let context = head.expected_context().clone();
        self.owner_recovery_preparation_data(command, native, &context, wallet)
    }
    pub(super) fn check_workflow_audit_context(
        &self,
        expected: &cec_abci::joint_head::Context,
    ) -> Result<()> {
        let context = self.workflow_context()?;
        if context.network != expected.network
            || context.config != expected.config
            || context.profile != expected.profile
            || context.genesis != expected.genesis
        {
            return Err(WalletError::Network);
        }
        Ok(())
    }
    fn owner_recovery_preparation_data(
        &mut self,
        command: [u8; 16],
        native: Id,
        expected: &cec_abci::joint_head::Context,
        wallet: Id,
    ) -> Result<Id> {
        self.owner_recovery_preparation_scoped(
            command,
            native,
            expected,
            wallet,
            RecoveryScope::Administrative,
        )
    }
    fn owner_recovery_preparation_scoped(
        &mut self,
        command: [u8; 16],
        native: Id,
        expected: &cec_abci::joint_head::Context,
        wallet: Id,
        scope: RecoveryScope,
    ) -> Result<Id> {
        self.ensure_committed()?;
        self.check_workflow_audit_context(expected)?;
        let operation = self
            .pndr_workflow_operation(&command)?
            .ok_or(WalletError::Artifact)?;
        let saved = self
            .pndr_send_request(&native)?
            .ok_or(WalletError::Artifact)?;
        let intent = self.intent_data(&native)?;
        if operation.native_command != native
            || saved.command != native
            || saved.local_command != command
            || saved.supply.as_ref() != operation.supply()
            || !match scope {
                RecoveryScope::Administrative => {
                    owner_recovery_kind_allowed(&saved.kind()?, command, native)
                }
                RecoveryScope::SwapClaim => {
                    operation.swap().is_some_and(|plan| plan.branch == 2)
                        && saved.swap.as_ref().is_some_and(|plan| plan.branch == 2)
                        && saved.supply.is_none()
                        && saved.contribution.is_none()
                }
            }
            || !saved.matches_intent(&intent)?
            || !self.pndr_workflow_proof_dispatched(&native)?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let dispatch: ProofDispatch =
            self.required(current_key(PROOF_DISPATCH, &native)?.as_bytes())?;
        let context = self.workflow_context()?;
        let raw = encode(&(
            wallet,
            (
                context.network,
                context.config,
                context.profile,
                context.genesis,
            ),
            operation,
            saved,
            intent,
            dispatch,
        ))?;
        let mut hash = Sha256::new();
        hash.update(b"CEC-NAM-OWNER-RECOVERY-RETAINED-PREPARATION-v1");
        hash.update(&*raw);
        Ok(hash.finalize().into())
    }
    fn owner_recovery_unsigned(&mut self, native: &Id) -> Result<()> {
        if !matches!(self.intent_state(native)?, Some(IntentState::Prepared))
            || self.pndr_outbox(native)?.is_some()
            || self.pndr_workflow_initial_protection(native)?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        // pndr_frames() alone omits partial sets and requires an outbox.
        for output in 0..cec_nam::note::OUTPUTS {
            for purpose in [
                cec_crypto::pndr_nd1::Purpose::Delivery,
                cec_crypto::pndr_nd1::Purpose::Recovery,
            ] {
                if self.pndr_frame(native, output, purpose)?.is_some() {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
        }
        Ok(())
    }
    pub(crate) fn pndr_contact_recovery_preparation(
        &mut self,
        command: [u8; 16],
        native: Id,
        owner_amendment: &[u8],
    ) -> Result<Id> {
        let head = self.joint_head()?;
        let wallet = head.wallet_identity().map_err(|_| WalletError::History)?;
        let context = head.expected_context().clone();
        self.contact_recovery_preparation_data(command, native, owner_amendment, &context, wallet)
    }
    fn contact_recovery_preparation_data(
        &mut self,
        command: [u8; 16],
        native: Id,
        owner_amendment: &[u8],
        expected: &cec_abci::joint_head::Context,
        wallet: Id,
    ) -> Result<Id> {
        self.ensure_committed()?;
        self.check_workflow_audit_context(expected)?;
        let target = contact_recovery_target(owner_amendment)?;
        let operation = self
            .pndr_workflow_operation(&command)?
            .ok_or(WalletError::Artifact)?;
        let saved = self
            .pndr_send_request(&native)?
            .ok_or(WalletError::Artifact)?;
        let intent = self.intent_data(&native)?;
        let note = self.nam_note(&target.input)?.ok_or(WalletError::Artifact)?;
        let opening = note.opening()?;
        check_contact_recovery_lookup(command, native, &operation)?;
        check_contact_recovery_scope(
            &target,
            &operation,
            &saved,
            &intent,
            &opening,
            self.pndr_workflow_proof_dispatched(&native)?,
        )?;
        let dispatch: ProofDispatch =
            self.required(current_key(PROOF_DISPATCH, &native)?.as_bytes())?;
        let raw = encode(&(wallet, expected, operation, saved, intent, dispatch))?;
        Ok(cec_nam::digest(
            b"CEC/S08/ContactTransfer/immutable-preparation/v1",
            &[&raw],
        ))
    }
    pub(crate) fn pndr_contact_recovery_binding(
        &mut self,
        command: [u8; 16],
        native_command: Id,
        owner_amendment: &[u8],
    ) -> Result<OwnerRecoveryBinding> {
        let preparation =
            self.pndr_contact_recovery_preparation(command, native_command, owner_amendment)?;
        self.owner_recovery_unsigned(&native_command)?;
        Ok(OwnerRecoveryBinding {
            command,
            native_command,
            preparation,
            source_head: self
                .joint_head()?
                .selection_hash()
                .map_err(|_| WalletError::History)?,
        })
    }
    fn contact_recovery_data(
        &mut self,
        native: &Id,
        context: &cec_abci::joint_head::Context,
        wallet: Id,
    ) -> Result<Option<ContactTransferRecoveryConsumed>> {
        let Some(row) = self.contact_recovery_pair_data(native)? else {
            return Ok(None);
        };
        if row.grant.authority.wallet != wallet
            || self.contact_recovery_preparation_data(
                row.grant.base.binding.command,
                *native,
                &row.grant.owner_amendment,
                context,
                wallet,
            )? != row.grant.base.binding.preparation
        {
            return Err(WalletError::History);
        }
        Ok(Some(row))
    }
    /// The original native-command-keyed retained and selected rows are one
    /// historical fact. This validates DATA, including the clock's binding,
    /// without checking elapsed time or constructing a runtime permit.
    fn contact_recovery_pair_data(
        &mut self,
        native: &Id,
    ) -> Result<Option<ContactTransferRecoveryConsumed>> {
        let retained = self.optional(&key(CONTACT_TRANSFER_RECOVERY, native))?;
        let selected =
            self.optional(current_key(CONTACT_TRANSFER_RECOVERY_STATE, native)?.as_bytes())?;
        contact_recovery_join(retained, selected, native)
    }
    pub(crate) fn pndr_contact_recovery(
        &mut self,
        native: &Id,
    ) -> Result<Option<ContactTransferRecoveryConsumed>> {
        let head = self.joint_head()?;
        let wallet = head.wallet_identity().map_err(|_| WalletError::History)?;
        let context = head.expected_context().clone();
        self.contact_recovery_data(native, &context, wallet)
    }
    pub(crate) fn pndr_contact_recovered_authority(
        &mut self,
    ) -> Result<crate::swap_monitor::RecoveredAuthority> {
        self.check_native_writable()?;
        let head = self.joint_head()?;
        let authority = head
            .publication_authority()
            .ok_or(WalletError::RecoveryGuarded)?;
        authority
            .check_retained_epoch(head.keyring_directory())
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let tuple = crate::swap_monitor::RecoveredAuthority {
            wallet: head.wallet_identity().map_err(|_| WalletError::History)?,
            pair: authority
                .pair_identity()
                .map_err(|_| WalletError::History)?,
            generation: authority.generation(),
            session: authority.session(),
        };
        if tuple.generation != 2 || [tuple.wallet, tuple.pair, tuple.session].contains(&[0; 32]) {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(tuple)
    }
    fn check_contact_recovery_current(
        &mut self,
        grant: &ContactTransferRecoveryGrant,
    ) -> Result<()> {
        grant.validate()?;
        grant.check_live()?;
        self.check_native_writable()?;
        let head = self.joint_head()?;
        let authority = head
            .publication_authority()
            .ok_or(WalletError::RecoveryGuarded)?;
        authority
            .check_retained_epoch(head.keyring_directory())
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let actual = crate::swap_monitor::RecoveredAuthority {
            wallet: head.wallet_identity().map_err(|_| WalletError::History)?,
            pair: authority
                .pair_identity()
                .map_err(|_| WalletError::History)?,
            generation: authority.generation(),
            session: authority.session(),
        };
        check_contact_recovery_authority(&grant.authority, &actual)?;
        let active =
            crate::pndr_owner_backend::claim_continuation::load_selected_operational_runtime()?
                .ok_or(WalletError::RecoveryGuarded)?;
        if !matches!(active.paths.ordinal, 11 | 12 | 13 | 14)
            || active.clock_selection_digest() != grant.selection_sha256
            || active
                .clock
                .as_ref()
                .is_none_or(|clock| clock.canonical_bytes() != grant.clock.as_slice())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    pub(crate) fn pndr_consume_contact_recovery(
        &mut self,
        grant: ContactTransferRecoveryGrant,
    ) -> Result<OwnerRecoveryPermit> {
        use crate::pndr_owner_backend::{ContactRecoveryStage as Stage, contact_recovery_stage};
        contact_recovery_stage(Stage::ConsumptionCurrentPrecheck, || {
            self.check_contact_recovery_current(&grant)
        })?;
        let native = grant.base.binding.native_command;
        let existing = contact_recovery_stage(Stage::ConsumptionOriginalPair, || {
            self.pndr_contact_recovery(&native)
        })?;
        let current = contact_recovery_stage(Stage::ConsumptionImmutableBinding, || {
            self.pndr_contact_recovery_binding(
                grant.base.binding.command,
                native,
                &grant.owner_amendment,
            )
        })?;
        contact_recovery_stage(Stage::ConsumptionUnused, || {
            check_contact_recovery_unused(existing.as_ref(), &current, &grant)
        })?;
        let result_absent = (|| {
            let operation = self
                .pndr_workflow_operation(&grant.base.binding.command)?
                .ok_or(WalletError::RecoveryGuarded)?;
            if !matches!(
                self.pndr_retained_contact_proof_status(&operation, &grant.owner_amendment)?,
                crate::wallet_v2::pndr_send::ContactRetainedProofStatus::Absent
            ) {
                return Err(WalletError::RecoveryGuarded);
            }
            Ok(())
        })();
        contact_recovery_stage(Stage::ConsumptionResult, || result_absent)?;
        contact_recovery_stage(Stage::ConsumptionCurrentPrecommit, || {
            self.check_contact_recovery_current(&grant)
        })?;
        let consumed = ContactTransferRecoveryConsumed { grant };
        let mut batch = self.batch();
        batch.retained(key(CONTACT_TRANSFER_RECOVERY, &native), &consumed)?;
        batch.current(
            current_key(CONTACT_TRANSFER_RECOVERY_STATE, &native)?,
            &consumed,
        )?;
        contact_recovery_stage(Stage::ConsumptionAtomicCommit, || self.commit(batch))?;
        let readback = self.pndr_contact_recovery(&native).and_then(|row| {
            if row.as_ref() != Some(&consumed) {
                return Err(WalletError::PersistenceUncertain);
            }
            Ok(())
        });
        contact_recovery_stage(Stage::ConsumptionPersistedReadback, || readback)?;
        Ok(OwnerRecoveryPermit {
            consumed: RecoveryConsumed::ContactTransfer(consumed),
        })
    }

    pub(crate) fn pndr_owner_recovery_binding(
        &mut self,
        command: [u8; 16],
        native_command: Id,
    ) -> Result<OwnerRecoveryBinding> {
        let preparation = self.owner_recovery_preparation(command, native_command)?;
        self.owner_recovery_unsigned(&native_command)?;
        Ok(OwnerRecoveryBinding {
            command,
            native_command,
            preparation,
            source_head: self
                .joint_head()?
                .selection_hash()
                .map_err(|_| WalletError::History)?,
        })
    }
    fn owner_recovery_consumed(&mut self, native: &Id) -> Result<Option<OwnerRecoveryConsumed>> {
        let head = self.joint_head()?;
        let wallet = head.wallet_identity().map_err(|_| WalletError::History)?;
        let context = head.expected_context().clone();
        self.owner_recovery_consumed_data(native, &context, wallet)
    }
    fn owner_recovery_consumed_data(
        &mut self,
        native: &Id,
        expected: &cec_abci::joint_head::Context,
        wallet: Id,
    ) -> Result<Option<OwnerRecoveryConsumed>> {
        self.ensure_committed()?;
        self.check_workflow_audit_context(expected)?;
        let value: Option<OwnerRecoveryConsumed> =
            self.optional(current_key(OWNER_RECOVERY, native)?.as_bytes())?;
        if let Some(value) = &value {
            value.validate(native)?;
            self.check_workflow_retained(value)?;
            if self.owner_recovery_preparation_data(
                value.grant.binding.command,
                *native,
                expected,
                wallet,
            )? != value.grant.binding.preparation
            {
                return Err(WalletError::Artifact);
            }
        }
        Ok(value)
    }
    pub(crate) fn pndr_consume_owner_recovery(
        &mut self,
        grant: OwnerAuthorizedProofRecovery,
    ) -> Result<OwnerRecoveryPermit> {
        self.select_owner_recovery(grant, None)
    }
    pub(crate) fn pndr_reissue_owner_recovery(
        &mut self,
        predecessor: &OwnerAuthorizedProofRecovery,
        grant: OwnerAuthorizedProofRecovery,
    ) -> Result<OwnerRecoveryPermit> {
        self.select_owner_recovery(grant, Some(predecessor))
    }
    fn check_owner_recovery_selection(
        &mut self,
        grant: &OwnerAuthorizedProofRecovery,
        predecessor: Option<&OwnerAuthorizedProofRecovery>,
    ) -> Result<()> {
        grant.validate()?;
        let native = grant.binding.native_command;
        let selected = self.owner_recovery_consumed(&native)?;
        if let Some(predecessor) = predecessor {
            grant.validate_startup_reissue(predecessor)?;
            if selected.as_ref().map(|row| &row.grant) != Some(predecessor) {
                return Err(WalletError::RecoveryGuarded);
            }
        } else if selected.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        // Recompute preparation, dispatch, issuer/nonce and authenticated
        // context, and refuse any candidate/outbox, frame or protection. The
        // new grant must bind the CURRENT observed immediately before commit.
        if self.pndr_owner_recovery_binding(grant.binding.command, native)? != grant.binding {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    fn select_owner_recovery(
        &mut self,
        grant: OwnerAuthorizedProofRecovery,
        predecessor: Option<&OwnerAuthorizedProofRecovery>,
    ) -> Result<OwnerRecoveryPermit> {
        self.check_owner_recovery_selection(&grant, predecessor)?;
        let native = grant.binding.native_command;
        let consumed = OwnerRecoveryConsumed {
            domain: OWNER_RECOVERY_DOMAIN.into(),
            grant,
            proof_timeout_seconds: 1800,
            attempt_timeout_seconds: 7200,
        };
        let mut batch = self.batch();
        put(&mut batch, current_key(OWNER_RECOVERY, &native)?, &consumed)?;
        // Authorization and consumption are one selected, retained transaction.
        // Original dispatch, nonce claim and preparation rows are never changed.
        self.commit(batch)?;
        if self.owner_recovery_consumed(&native)?.as_ref() != Some(&consumed) {
            return Err(WalletError::PersistenceUncertain);
        }
        if let Some(predecessor) = predecessor {
            self.check_workflow_retained(&OwnerRecoveryConsumed {
                grant: predecessor.clone(),
                ..consumed.clone()
            })?;
        }
        Ok(OwnerRecoveryPermit {
            consumed: RecoveryConsumed::Administrative(consumed),
        })
    }
    pub(crate) fn pndr_check_owner_recovery_permit(
        &mut self,
        permit: &OwnerRecoveryPermit,
        operation: &WorkflowOperation,
    ) -> Result<()> {
        self.ensure_committed()?;
        if !permit.matches(operation) {
            return Err(WalletError::RecoveryGuarded);
        }
        if matches!(&permit.consumed, RecoveryConsumed::SwapClaim(_))
            && !self.synchronizing()
            && let Some((frozen, context, wallet)) = self.engine.prepare_selected_send_audit()?
        {
            let selected = frozen.selection_hash();
            let generation = frozen.generation();
            frozen.check_swap_claim_recovery_permit(&context, wallet, permit, operation)?;
            self.engine
                .check_selected_send_audit(selected, generation, &context, wallet)?;
            if let RecoveryConsumed::SwapClaim(row) = &permit.consumed
                && row.grant.completion.local_remaining().is_none()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            return Ok(());
        }
        self.check_owner_recovery_permit_rows(permit, operation)
    }
    fn check_owner_recovery_permit_rows(
        &mut self,
        permit: &OwnerRecoveryPermit,
        operation: &WorkflowOperation,
    ) -> Result<()> {
        if !permit.matches(operation)
            || self.pndr_workflow_operation(&operation.command)?.as_ref() != Some(operation)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        match &permit.consumed {
            RecoveryConsumed::Administrative(consumed) => {
                if self
                    .owner_recovery_consumed(&operation.native_command)?
                    .as_ref()
                    != Some(consumed)
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            RecoveryConsumed::ContactTransfer(consumed) => {
                self.check_contact_recovery_current(&consumed.grant)?;
                if self
                    .pndr_contact_recovery(&operation.native_command)?
                    .as_ref()
                    != Some(consumed)
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            RecoveryConsumed::SwapClaim(consumed) => {
                let Some((current, state)) =
                    self.pndr_swap_claim_recovery(&operation.native_command)?
                else {
                    return Err(WalletError::RecoveryGuarded);
                };
                if current != *consumed
                    || state.mode != crate::swap_monitor::Mode::Enabled
                    || consumed.grant.completion.local_remaining().is_none()
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
        }
        self.owner_recovery_unsigned(&operation.native_command)
    }
    pub(crate) fn pndr_swap_claim_recovery_binding(
        &mut self,
        command: [u8; 16],
        native: Id,
    ) -> Result<OwnerRecoveryBinding> {
        self.ensure_committed()?;
        if !self.synchronizing()
            && let Some((frozen, context, wallet)) = self.engine.prepare_selected_send_audit()?
        {
            let selected = frozen.selection_hash();
            let generation = frozen.generation();
            let binding =
                frozen.swap_claim_recovery_binding_data(&context, wallet, command, native)?;
            self.engine
                .check_selected_send_audit(selected, generation, &context, wallet)?;
            return Ok(binding);
        }
        // Unsupported/component readers retain the original live-joint
        // requirement; a historical reader cannot fabricate a selected head.
        let head = self.joint_head()?;
        let wallet = head.wallet_identity().map_err(|_| WalletError::History)?;
        let context = head.expected_context().clone();
        let preparation =
            self.swap_claim_recovery_binding_preparation_rows(command, native, &context, wallet)?;
        Ok(OwnerRecoveryBinding {
            command,
            native_command: native,
            preparation,
            source_head: self
                .joint_head()?
                .selection_hash()
                .map_err(|_| WalletError::History)?,
        })
    }
    fn swap_claim_recovery_binding_preparation_rows(
        &mut self,
        command: [u8; 16],
        native: Id,
        context: &cec_abci::joint_head::Context,
        wallet: Id,
    ) -> Result<Id> {
        let preparation = self.owner_recovery_preparation_scoped(
            command,
            native,
            context,
            wallet,
            RecoveryScope::SwapClaim,
        )?;
        // This finite DATA guard includes all partial frame namespaces; it
        // never signs, releases locks or checks a fabricated writable reader.
        self.owner_recovery_unsigned(&native)?;
        Ok(preparation)
    }
    pub(crate) fn pndr_swap_claim_recovery_original(
        &mut self,
        native: &Id,
    ) -> Result<Option<(SwapClaimRecoveryConsumed, SwapClaimRecoveryState)>> {
        self.ensure_committed()?;
        let row: Option<SwapClaimRecoveryConsumed> =
            self.optional(&key(SWAP_CLAIM_RECOVERY, native))?;
        let state: Option<SwapClaimRecoveryState> =
            self.optional(current_key(SWAP_CLAIM_RECOVERY_STATE, native)?.as_bytes())?;
        match (row, state) {
            (None, None) => Ok(None),
            (Some(row), Some(state)) => {
                row.grant.validate()?;
                if row.proof_timeout_seconds != 1800
                    || row.attempt_timeout_seconds != 7200
                    || row.grant.base.binding.native_command != *native
                    || state.grant_digest != row.grant.digest()?
                {
                    return Err(WalletError::History);
                }
                self.swap_claim_recovery_projection(
                    row.grant.trade,
                    row.grant.prior_completion_digest,
                    &row.grant.completion,
                )?;
                // Read-only authenticated export snapshots carry no writer.
                // The public audit entry separately checks this bound wallet
                // against its independently supplied rooted selection.
                let saved_context = self.workflow_context()?;
                let context = cec_abci::joint_head::Context {
                    network: saved_context.network,
                    config: saved_context.config,
                    profile: saved_context.profile,
                    genesis: saved_context.genesis,
                };
                let wallet = row.grant.completion.authority.wallet;
                if self.owner_recovery_preparation_scoped(
                    row.grant.base.binding.command,
                    *native,
                    &context,
                    wallet,
                    RecoveryScope::SwapClaim,
                )? != row.grant.base.binding.preparation
                {
                    return Err(WalletError::History);
                }
                Ok(Some((row, state)))
            }
            _ => Err(WalletError::History),
        }
    }
    pub(crate) fn pndr_swap_claim_recovery_reissue(
        &mut self,
        native: &Id,
    ) -> Result<Option<(SwapClaimRecoveryReissue, SwapClaimRecoveryState)>> {
        self.ensure_committed()?;
        let row: Option<SwapClaimRecoveryReissue> =
            self.optional(&key(SWAP_CLAIM_REISSUE, native))?;
        let state: Option<SwapClaimRecoveryState> =
            self.optional(current_key(SWAP_CLAIM_REISSUE_STATE, native)?.as_bytes())?;
        match (row, state) {
            (None, None) => Ok(None),
            (Some(row), Some(state)) => {
                let (original, original_state) = self
                    .pndr_swap_claim_recovery_original(native)?
                    .ok_or(WalletError::History)?;
                row.check_snapshot(&original)?;
                state.check_snapshot(&row.consumed)?;
                if original_state.mode != crate::swap_monitor::Mode::Enabled
                    || row.consumed.grant.base.binding.native_command != *native
                {
                    return Err(WalletError::History);
                }
                // Original preparation joins already authenticate immutable
                // request/intent/dispatch. New clocks and live economic state
                // are checked at effects, never while auditing consumed DATA.
                self.swap_claim_recovery_projection(
                    row.consumed.grant.trade,
                    row.consumed.grant.prior_completion_digest,
                    &row.consumed.grant.completion,
                )?;
                Ok(Some((row, state)))
            }
            _ => Err(WalletError::History),
        }
    }
    pub(crate) fn pndr_swap_claim_recovery_unknown_reissue(
        &mut self,
        native: &Id,
    ) -> Result<Option<(SwapClaimRecoveryUnknownReissue, SwapClaimRecoveryState)>> {
        self.ensure_committed()?;
        let row: Option<SwapClaimRecoveryUnknownReissue> =
            self.optional(&key(SWAP_CLAIM_UNKNOWN_REISSUE, native))?;
        let state: Option<SwapClaimRecoveryState> =
            self.optional(current_key(SWAP_CLAIM_UNKNOWN_REISSUE_STATE, native)?.as_bytes())?;
        match (row, state) {
            (None, None) => Ok(None),
            (Some(row), Some(state)) => {
                let (original, original_state) = self
                    .pndr_swap_claim_recovery_reissue(native)?
                    .ok_or(WalletError::History)?;
                row.check_snapshot(&original)?;
                state.check_snapshot(&row.consumed)?;
                if original_state.mode != crate::swap_monitor::Mode::Enabled
                    || row.consumed.grant.base.binding.native_command != *native
                {
                    return Err(WalletError::History);
                }
                // Original preparation joins already authenticate immutable
                // request/intent/dispatch. New clocks and live economic state
                // are checked at effects, never while auditing consumed DATA.
                self.swap_claim_recovery_projection(
                    row.consumed.grant.trade,
                    row.consumed.grant.prior_completion_digest,
                    &row.consumed.grant.completion,
                )?;
                Ok(Some((row, state)))
            }
            _ => Err(WalletError::History),
        }
    }
    pub(crate) fn pndr_swap_claim_recovery_unit4_reissue(
        &mut self,
        native: &Id,
    ) -> Result<Option<(SwapClaimRecoveryUnit4Reissue, SwapClaimRecoveryState)>> {
        self.ensure_committed()?;
        let row: Option<SwapClaimRecoveryUnit4Reissue> =
            self.optional(&key(SWAP_CLAIM_UNIT4_REISSUE, native))?;
        let state: Option<SwapClaimRecoveryState> =
            self.optional(current_key(SWAP_CLAIM_UNIT4_REISSUE_STATE, native)?.as_bytes())?;
        match (row, state) {
            (None, None) => Ok(None),
            (Some(row), Some(state)) => {
                let (original, original_state) = self
                    .pndr_swap_claim_recovery_unknown_reissue(native)?
                    .ok_or(WalletError::History)?;
                row.check_snapshot(&original)?;
                state.check_snapshot(&row.consumed)?;
                if original_state.mode != crate::swap_monitor::Mode::Enabled
                    || row.consumed.grant.base.binding.native_command != *native
                {
                    return Err(WalletError::History);
                }
                // Original preparation joins already authenticate immutable
                // request/intent/dispatch. New clocks and live economic state
                // are checked at effects, never while auditing consumed DATA.
                self.swap_claim_recovery_projection(
                    row.consumed.grant.trade,
                    row.consumed.grant.prior_completion_digest,
                    &row.consumed.grant.completion,
                )?;
                Ok(Some((row, state)))
            }
            _ => Err(WalletError::History),
        }
    }
    /// One fresh selected DATA scope for the fixture's reconciliation reads.
    /// Live history, policies, services, signed-stage and install/effect guards
    /// stay at their existing boundaries outside this observation.
    #[cfg(test)]
    pub(crate) fn pndr_retained_swap_reconciliation_data(
        &mut self,
        command: [u8; 16],
        native: Id,
        trade: Id,
        fee: Id,
    ) -> Result<RetainedSwapReconciliationData> {
        self.ensure_committed()?;
        if !self.synchronizing()
            && let Some((frozen, context, wallet)) = self.engine.prepare_selected_send_audit()?
        {
            let selected = frozen.selection_hash();
            let generation = frozen.generation();
            let data = frozen
                .retained_swap_reconciliation_data(&context, wallet, command, native, trade, fee)?;
            self.engine
                .check_selected_send_audit(selected, generation, &context, wallet)?;
            return Ok(data);
        }
        self.retained_swap_reconciliation_rows(command, native, trade, fee)
    }
    #[cfg(test)]
    fn retained_swap_reconciliation_rows(
        &mut self,
        command: [u8; 16],
        native: Id,
        trade_id: Id,
        fee: Id,
    ) -> Result<RetainedSwapReconciliationData> {
        let (child, state) = self
            .pndr_swap_claim_recovery_unit4_reissue(&native)?
            .ok_or(WalletError::History)?;
        if child.consumed.grant.base.binding.command != command
            || child.consumed.grant.base.binding.native_command != native
            || child.consumed.grant.trade != trade_id
        {
            return Err(WalletError::History);
        }
        let retained = self.swap_retained_candidate_completion_rows(&native)?;
        let protected =
            self.swap_protected_candidate_completion_rows(&native, retained.as_ref())?;
        let readiness =
            self.swap_protected_readiness_completion_rows(&native, protected.as_ref())?;
        let release = self.swap_protected_release_completion_rows(&native, readiness.as_ref())?;
        let handover = self.swap_protected_handover_completion_rows(&native, release.as_ref())?;
        let operational_completion =
            self.swap_operational_completion_rows(&native, handover.as_ref(), retained.as_ref())?;
        let operational_effect_lease =
            self.swap_operational_effect_lease_rows(&native, operational_completion.as_ref())?;
        let operational_effect_lease_run3 = self.swap_operational_effect_lease_run3_rows(
            &native,
            operational_completion.as_ref(),
            operational_effect_lease.as_ref(),
        )?;
        let operational_effect_lease_run4 = self.swap_operational_effect_lease_run4_rows(
            &native,
            operational_completion.as_ref(),
            operational_effect_lease.as_ref(),
        )?;
        let operational_effect_lease_run5 = self.swap_operational_effect_lease_run5_rows(
            &native,
            operational_completion.as_ref(),
            operational_effect_lease.as_ref(),
            operational_effect_lease_run4.as_ref(),
        )?;
        let operational_further_leases = self.swap_operational_further_rows(
            &native,
            operational_completion.as_ref(),
            operational_effect_lease.as_ref(),
            operational_effect_lease_run3.as_ref(),
            operational_effect_lease_run4.as_ref(),
            operational_effect_lease_run5.as_ref(),
        )?;
        let operation = self
            .pndr_workflow_operation(&command)?
            .ok_or(WalletError::History)?;
        let request = self
            .pndr_send_request(&native)?
            .ok_or(WalletError::History)?;
        let intent = self.intent_data(&native)?;
        let trade = self.swap_trade(&trade_id)?;
        let outbox = self.pndr_outbox(&native)?.ok_or(WalletError::History)?;
        let intent_state = self.intent_state(&native)?;
        let current_state = self.state_data(&outbox.tx)?;
        let fee_lock = self.lock_data(&fee)?;
        let initial_protection = self.pndr_workflow_initial_protection(&native)?;
        let proof_dispatched = self.pndr_workflow_proof_dispatched(&native)?;
        let frames = self.pndr_frames(&native)?;
        let binding_digests = self
            .swap_claim_binding_digests(&native)?
            .ok_or(WalletError::History)?;
        Ok(RetainedSwapReconciliationData {
            child,
            state,
            retained,
            protected,
            readiness,
            release,
            handover,
            operational_completion,
            operational_effect_lease,
            operational_effect_lease_run3,
            operational_effect_lease_run4,
            operational_effect_lease_run5,
            operational_further_leases,
            operation,
            request,
            intent,
            trade,
            outbox,
            intent_state,
            current_state,
            fee_lock,
            initial_protection,
            proof_dispatched,
            frames,
            binding_digests,
        })
    }
    pub(crate) fn pndr_swap_retained_candidate_completion(
        &mut self,
        native: &Id,
    ) -> Result<Option<RetainedCandidateCompletion>> {
        self.ensure_committed()?;
        if !self.synchronizing()
            && let Some((frozen, context, wallet)) = self.engine.prepare_selected_send_audit()?
        {
            let selected = frozen.selection_hash();
            let generation = frozen.generation();
            let row = frozen.swap_retained_candidate_completion_data(&context, wallet, native)?;
            self.engine
                .check_selected_send_audit(selected, generation, &context, wallet)?;
            return Ok(row);
        }
        self.swap_retained_candidate_completion_rows(native)
    }
    fn swap_retained_candidate_completion_rows(
        &mut self,
        native: &Id,
    ) -> Result<Option<RetainedCandidateCompletion>> {
        self.ensure_committed()?;
        let row: Option<RetainedCandidateCompletion> =
            self.optional(&key(SWAP_RETAINED_COMPLETION, native))?;
        if let Some(row) = row.as_ref() {
            if row.native_command != *native {
                return Err(WalletError::History);
            }
            let (previous, _) = self
                .pndr_swap_claim_recovery_unit4_reissue(native)?
                .ok_or(WalletError::History)?;
            row.check_snapshot(&previous)?;
            let outbox = self.pndr_outbox(native)?.ok_or(WalletError::History)?;
            let candidate = cec_nam::operation::Candidate::decode(&outbox.bytes)
                .map_err(|_| WalletError::Artifact)?;
            if outbox.tx != row.transaction
                || outbox.command != *native
                || Sha256::digest(&outbox.bytes).as_slice() != row.candidate_sha256
                || Sha256::digest(&candidate.proof).as_slice() != row.proof_sha256
                || !matches!(self.intent_state(native)?,Some(IntentState::Proved{tx}) if tx==row.transaction)
            {
                return Err(WalletError::History);
            }
        }
        Ok(row)
    }
    pub(crate) fn pndr_swap_protected_candidate_completion(
        &mut self,
        native: &Id,
    ) -> Result<Option<ProtectedCandidateCompletion>> {
        self.ensure_committed()?;
        if !self.synchronizing()
            && let Some((frozen, context, wallet)) = self.engine.prepare_selected_send_audit()?
        {
            let selected = frozen.selection_hash();
            let generation = frozen.generation();
            let row = frozen.swap_protected_candidate_completion_data(&context, wallet, native)?;
            self.engine
                .check_selected_send_audit(selected, generation, &context, wallet)?;
            return Ok(row);
        }
        self.swap_protected_candidate_completion_rows(native, None)
    }
    fn swap_protected_candidate_completion_rows(
        &mut self,
        native: &Id,
        previous: Option<&RetainedCandidateCompletion>,
    ) -> Result<Option<ProtectedCandidateCompletion>> {
        self.ensure_committed()?;
        let row: Option<ProtectedCandidateCompletion> =
            self.optional(&key(SWAP_PROTECTED_COMPLETION, native))?;
        if let Some(row) = row.as_ref() {
            if row.native_command != *native {
                return Err(WalletError::History);
            }
            if let Some(previous) = previous {
                row.check_snapshot(previous)?;
            } else {
                let previous = self
                    .swap_retained_candidate_completion_rows(native)?
                    .ok_or(WalletError::History)?;
                row.check_snapshot(&previous)?;
            }
        }
        Ok(row)
    }
    /// The caller checks the genuine protected stage and current services before
    /// installing this window. Only the original pending candidate qualifies.
    pub(crate) fn retain_swap_protected_candidate_completion(
        &mut self,
        row: ProtectedCandidateCompletion,
        view: &mut cec_abci::incremental::VerifiedIncremental,
    ) -> Result<bool> {
        let previous = self.check_protected_candidate_current(&row, view)?;
        self.select_swap_protected_candidate_completion(row, &previous)
    }
    /// Validate the current protected candidate without selecting a new row.
    pub(crate) fn check_protected_candidate_current(
        &mut self,
        row: &ProtectedCandidateCompletion,
        view: &mut cec_abci::incremental::VerifiedIncremental,
    ) -> Result<RetainedCandidateCompletion> {
        self.check_native_writable()?;
        self.check_joint_selection(view.selection_hash())?;
        let previous = self
            .pndr_swap_retained_candidate_completion(&row.native_command)?
            .ok_or(WalletError::History)?;
        row.check_snapshot(&previous)?;
        self.check_protected_candidate_stage(&previous, &row.completion, view)?;
        Ok(previous)
    }
    fn check_protected_candidate_stage(
        &mut self,
        previous: &RetainedCandidateCompletion,
        completion: &crate::swap_monitor::CompletionGrant,
        view: &mut cec_abci::incremental::VerifiedIncremental,
    ) -> Result<()> {
        self.check_retained_completion_install(previous, completion, view, true)?;
        let frames = self
            .pndr_frames(&previous.native_command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let outbox = self
            .pndr_outbox(&previous.native_command)?
            .ok_or(WalletError::History)?;
        if frames.is_empty()
            || frames.len() != outbox.outputs.len()
            || !self.pndr_workflow_proof_dispatched(&previous.native_command)?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_native_writable()?;
        self.check_joint_selection(view.selection_hash())?;
        if completion.local_remaining().is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    fn select_swap_protected_candidate_completion(
        &mut self,
        row: ProtectedCandidateCompletion,
        previous: &RetainedCandidateCompletion,
    ) -> Result<bool> {
        if let Some(old) =
            self.swap_protected_candidate_completion_rows(&row.native_command, Some(previous))?
        {
            if old != row || row.completion.local_remaining().is_none() {
                return Err(WalletError::RecoveryGuarded);
            }
            return Ok(false);
        }
        row.check_snapshot(previous)?;
        let mut batch = self.batch();
        batch.retained(key(SWAP_PROTECTED_COMPLETION, &row.native_command), &row)?;
        if row.completion.local_remaining().is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.commit(batch)?;
        if self
            .pndr_swap_protected_candidate_completion(&row.native_command)?
            .as_ref()
            != Some(&row)
        {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(true)
    }
    pub(crate) fn pndr_swap_protected_readiness_completion(
        &mut self,
        native: &Id,
    ) -> Result<Option<ProtectedReadinessCompletion>> {
        self.ensure_committed()?;
        if !self.synchronizing()
            && let Some((frozen, context, wallet)) = self.engine.prepare_selected_send_audit()?
        {
            let selected = frozen.selection_hash();
            let generation = frozen.generation();
            let row = frozen.swap_protected_readiness_completion_data(&context, wallet, native)?;
            self.engine
                .check_selected_send_audit(selected, generation, &context, wallet)?;
            return Ok(row);
        }
        self.swap_protected_readiness_completion_rows(native, None)
    }
    fn swap_protected_readiness_completion_rows(
        &mut self,
        native: &Id,
        previous: Option<&ProtectedCandidateCompletion>,
    ) -> Result<Option<ProtectedReadinessCompletion>> {
        self.ensure_committed()?;
        let row: Option<ProtectedReadinessCompletion> =
            self.optional(&key(SWAP_PROTECTED_READINESS_COMPLETION, native))?;
        if let Some(row) = row.as_ref() {
            if row.native_command != *native {
                return Err(WalletError::History);
            }
            if let Some(previous) = previous {
                row.check_snapshot(previous)?;
            } else {
                let previous = self
                    .swap_protected_candidate_completion_rows(native, None)?
                    .ok_or(WalletError::History)?;
                row.check_snapshot(&previous)?;
            }
        }
        Ok(row)
    }
    pub(crate) fn check_protected_readiness_current(
        &mut self,
        row: &ProtectedReadinessCompletion,
        view: &mut cec_abci::incremental::VerifiedIncremental,
    ) -> Result<RetainedCandidateCompletion> {
        self.check_native_writable()?;
        self.check_joint_selection(view.selection_hash())?;
        let previous = self
            .pndr_swap_retained_candidate_completion(&row.native_command)?
            .ok_or(WalletError::History)?;
        let protected = self
            .swap_protected_candidate_completion_rows(&row.native_command, Some(&previous))?
            .ok_or(WalletError::History)?;
        row.check_snapshot(&protected)?;
        self.check_protected_candidate_stage(&previous, &row.completion, view)?;
        Ok(previous)
    }
    pub(crate) fn retain_swap_protected_readiness_completion(
        &mut self,
        row: ProtectedReadinessCompletion,
        view: &mut cec_abci::incremental::VerifiedIncremental,
    ) -> Result<bool> {
        self.check_protected_readiness_current(&row, view)?;
        self.select_swap_protected_readiness_completion(row)
    }
    fn select_swap_protected_readiness_completion(
        &mut self,
        row: ProtectedReadinessCompletion,
    ) -> Result<bool> {
        let previous = self
            .swap_protected_candidate_completion_rows(&row.native_command, None)?
            .ok_or(WalletError::History)?;
        row.check_snapshot(&previous)?;
        if row.completion.local_remaining().is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(old) =
            self.swap_protected_readiness_completion_rows(&row.native_command, Some(&previous))?
        {
            return if old == row {
                Ok(false)
            } else {
                Err(WalletError::RecoveryGuarded)
            };
        }
        let mut batch = self.batch();
        batch.retained(
            key(SWAP_PROTECTED_READINESS_COMPLETION, &row.native_command),
            &row,
        )?;
        if row.completion.local_remaining().is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.commit(batch)?;
        if self
            .pndr_swap_protected_readiness_completion(&row.native_command)?
            .as_ref()
            != Some(&row)
        {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(true)
    }
    pub(crate) fn pndr_swap_protected_release_completion(
        &mut self,
        native: &Id,
    ) -> Result<Option<ProtectedReleaseCompletion>> {
        self.ensure_committed()?;
        if !self.synchronizing()
            && let Some((frozen, context, wallet)) = self.engine.prepare_selected_send_audit()?
        {
            let selected = frozen.selection_hash();
            let generation = frozen.generation();
            let row = frozen.swap_protected_release_completion_data(&context, wallet, native)?;
            self.engine
                .check_selected_send_audit(selected, generation, &context, wallet)?;
            return Ok(row);
        }
        self.swap_protected_release_completion_rows(native, None)
    }
    fn swap_protected_release_completion_rows(
        &mut self,
        native: &Id,
        previous: Option<&ProtectedReadinessCompletion>,
    ) -> Result<Option<ProtectedReleaseCompletion>> {
        self.ensure_committed()?;
        let row: Option<ProtectedReleaseCompletion> =
            self.optional(&key(SWAP_PROTECTED_RELEASE_COMPLETION, native))?;
        if let Some(row) = row.as_ref() {
            if row.native_command != *native {
                return Err(WalletError::History);
            }
            if let Some(previous) = previous {
                row.check_snapshot(previous)?;
            } else {
                let previous = self
                    .swap_protected_readiness_completion_rows(native, None)?
                    .ok_or(WalletError::History)?;
                row.check_snapshot(&previous)?;
            }
        }
        Ok(row)
    }
    pub(crate) fn check_protected_release_current(
        &mut self,
        row: &ProtectedReleaseCompletion,
        view: &mut cec_abci::incremental::VerifiedIncremental,
    ) -> Result<RetainedCandidateCompletion> {
        self.check_native_writable()?;
        self.check_joint_selection(view.selection_hash())?;
        let previous = self
            .pndr_swap_retained_candidate_completion(&row.native_command)?
            .ok_or(WalletError::History)?;
        let protected = self
            .swap_protected_readiness_completion_rows(&row.native_command, None)?
            .ok_or(WalletError::History)?;
        row.check_snapshot(&protected)?;
        self.check_protected_candidate_stage(&previous, &row.completion, view)?;
        Ok(previous)
    }
    pub(crate) fn retain_swap_protected_release_completion(
        &mut self,
        row: ProtectedReleaseCompletion,
        view: &mut cec_abci::incremental::VerifiedIncremental,
    ) -> Result<bool> {
        self.check_protected_release_current(&row, view)?;
        self.select_swap_protected_release_completion(row)
    }
    fn select_swap_protected_release_completion(
        &mut self,
        row: ProtectedReleaseCompletion,
    ) -> Result<bool> {
        let previous = self
            .swap_protected_readiness_completion_rows(&row.native_command, None)?
            .ok_or(WalletError::History)?;
        row.check_snapshot(&previous)?;
        if row.completion.local_remaining().is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(old) =
            self.swap_protected_release_completion_rows(&row.native_command, Some(&previous))?
        {
            return if old == row {
                Ok(false)
            } else {
                Err(WalletError::RecoveryGuarded)
            };
        }
        let mut batch = self.batch();
        batch.retained(
            key(SWAP_PROTECTED_RELEASE_COMPLETION, &row.native_command),
            &row,
        )?;
        if row.completion.local_remaining().is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.commit(batch)?;
        if self
            .pndr_swap_protected_release_completion(&row.native_command)?
            .as_ref()
            != Some(&row)
        {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(true)
    }
    pub(crate) fn pndr_swap_protected_handover_completion(
        &mut self,
        native: &Id,
    ) -> Result<Option<ProtectedHandoverCompletion>> {
        self.ensure_committed()?;
        if !self.synchronizing()
            && let Some((frozen, context, wallet)) = self.engine.prepare_selected_send_audit()?
        {
            let selected = frozen.selection_hash();
            let generation = frozen.generation();
            let row = frozen.swap_protected_handover_completion_data(&context, wallet, native)?;
            self.engine
                .check_selected_send_audit(selected, generation, &context, wallet)?;
            return Ok(row);
        }
        self.swap_protected_handover_completion_rows(native, None)
    }
    fn swap_protected_handover_completion_rows(
        &mut self,
        native: &Id,
        previous: Option<&ProtectedReleaseCompletion>,
    ) -> Result<Option<ProtectedHandoverCompletion>> {
        let base = self.swap_protected_handover_base_rows(native, previous)?;
        let amended: Option<ProtectedHandoverCompletion> =
            self.optional(&key(SWAP_UNUSED_HANDOVER_TIME, native))?;
        match (base, amended) {
            (None, None) => Ok(None),
            (Some(base), None) => Ok(Some(base)),
            (Some(base), Some(amended)) => {
                amended.check_unused_time_base(&base)?;
                if amended.native_command != *native {
                    return Err(WalletError::History);
                }
                let release = match previous {
                    Some(row) => row.clone(),
                    None => self
                        .swap_protected_release_completion_rows(native, None)?
                        .ok_or(WalletError::History)?,
                };
                amended.check_snapshot(&release)?;
                Ok(Some(amended))
            }
            (None, Some(_)) => Err(WalletError::History),
        }
    }
    fn swap_protected_handover_base_rows(
        &mut self,
        native: &Id,
        previous: Option<&ProtectedReleaseCompletion>,
    ) -> Result<Option<ProtectedHandoverCompletion>> {
        self.ensure_committed()?;
        let row: Option<ProtectedHandoverCompletion> =
            self.optional(&key(SWAP_PROTECTED_HANDOVER_COMPLETION, native))?;
        if let Some(row) = row.as_ref() {
            if row.native_command != *native || row.unused_time_predecessor.is_some() {
                return Err(WalletError::History);
            }
            if let Some(previous) = previous {
                row.check_snapshot(previous)?;
            } else {
                let previous = self
                    .swap_protected_release_completion_rows(native, None)?
                    .ok_or(WalletError::History)?;
                row.check_snapshot(&previous)?;
            }
        }
        Ok(row)
    }
    pub(crate) fn check_protected_handover_current(
        &mut self,
        row: &ProtectedHandoverCompletion,
        view: &mut cec_abci::incremental::VerifiedIncremental,
    ) -> Result<RetainedCandidateCompletion> {
        self.check_native_writable()?;
        self.check_joint_selection(view.selection_hash())?;
        let previous = self
            .pndr_swap_retained_candidate_completion(&row.native_command)?
            .ok_or(WalletError::History)?;
        let protected = self
            .pndr_swap_protected_release_completion(&row.native_command)?
            .ok_or(WalletError::History)?;
        row.check_snapshot(&protected)?;
        if row.unused_time_predecessor.is_some() {
            check_unused_handover_marker(view)?;
            let current = self
                .pndr_swap_protected_handover_completion(&row.native_command)?
                .ok_or(WalletError::History)?;
            let base = current
                .unused_time_predecessor
                .as_deref()
                .unwrap_or(&current);
            row.check_unused_time_base(base)?;
        }
        self.check_protected_candidate_stage(&previous, &row.completion, view)?;
        if row.unused_time_predecessor.is_some() {
            check_unused_handover_marker(view)?;
        }
        Ok(previous)
    }
    pub(crate) fn retain_swap_protected_handover_completion(
        &mut self,
        row: ProtectedHandoverCompletion,
        view: &mut cec_abci::incremental::VerifiedIncremental,
    ) -> Result<bool> {
        if row.unused_time_predecessor.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_protected_handover_current(&row, view)?;
        self.select_swap_protected_handover_completion(row)
    }
    fn select_swap_protected_handover_completion(
        &mut self,
        row: ProtectedHandoverCompletion,
    ) -> Result<bool> {
        let previous = self
            .swap_protected_release_completion_rows(&row.native_command, None)?
            .ok_or(WalletError::History)?;
        if row.unused_time_predecessor.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        row.check_snapshot(&previous)?;
        if row.completion.local_remaining().is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(old) =
            self.swap_protected_handover_base_rows(&row.native_command, Some(&previous))?
        {
            return if old == row {
                Ok(false)
            } else {
                Err(WalletError::RecoveryGuarded)
            };
        }
        let mut batch = self.batch();
        batch.retained(
            key(SWAP_PROTECTED_HANDOVER_COMPLETION, &row.native_command),
            &row,
        )?;
        if row.completion.local_remaining().is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.commit(batch)?;
        if self
            .pndr_swap_protected_handover_completion(&row.native_command)?
            .as_ref()
            != Some(&row)
        {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(true)
    }
    pub(crate) fn retain_swap_unused_handover_time_amendment(
        &mut self,
        row: ProtectedHandoverCompletion,
        view: &mut cec_abci::incremental::VerifiedIncremental,
    ) -> Result<bool> {
        if row.unused_time_predecessor.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        check_unused_handover_marker(view)?;
        self.check_protected_handover_current(&row, view)?;
        self.select_swap_unused_handover_time_amendment(row, || check_unused_handover_marker(view))
    }
    fn select_swap_unused_handover_time_amendment(
        &mut self,
        row: ProtectedHandoverCompletion,
        unused: impl Fn() -> Result<()>,
    ) -> Result<bool> {
        let current = self
            .pndr_swap_protected_handover_completion(&row.native_command)?
            .ok_or(WalletError::History)?;
        let base = current
            .unused_time_predecessor
            .as_deref()
            .unwrap_or(&current);
        row.check_unused_time_base(base)?;
        let previous = self
            .pndr_swap_protected_release_completion(&row.native_command)?
            .ok_or(WalletError::History)?;
        row.check_snapshot(&previous)?;
        unused()?;
        if row.completion.local_remaining().is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        let old: Option<ProtectedHandoverCompletion> =
            self.optional(&key(SWAP_UNUSED_HANDOVER_TIME, &row.native_command))?;
        if let Some(old) = old {
            return if old == row {
                Ok(false)
            } else {
                Err(WalletError::RecoveryGuarded)
            };
        }
        let mut batch = self.batch();
        batch.retained(key(SWAP_UNUSED_HANDOVER_TIME, &row.native_command), &row)?;
        unused()?;
        if row.completion.local_remaining().is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.commit(batch)?;
        if unused().is_err()
            || self
                .pndr_swap_protected_handover_completion(&row.native_command)?
                .as_ref()
                != Some(&row)
        {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(true)
    }
    pub(crate) fn pndr_swap_operational_completion(
        &mut self,
        native: &Id,
    ) -> Result<Option<OperationalClaimCompletion>> {
        self.ensure_committed()?;
        if !self.synchronizing()
            && let Some((frozen, context, wallet)) = self.engine.prepare_selected_send_audit()?
        {
            let selected = frozen.selection_hash();
            let generation = frozen.generation();
            let row = frozen.swap_operational_completion_data(&context, wallet, native)?;
            self.engine
                .check_selected_send_audit(selected, generation, &context, wallet)?;
            return Ok(row);
        }
        self.swap_operational_completion_rows(native, None, None)
    }
    fn swap_operational_completion_rows(
        &mut self,
        native: &Id,
        previous: Option<&ProtectedHandoverCompletion>,
        retained: Option<&RetainedCandidateCompletion>,
    ) -> Result<Option<OperationalClaimCompletion>> {
        self.ensure_committed()?;
        let row: Option<OperationalClaimCompletion> =
            self.optional(&key(SWAP_OPERATIONAL_COMPLETION, native))?;
        if let Some(row) = row.as_ref() {
            let permit = row.checked_permit()?;
            let context = self.workflow_context()?;
            if row.native_command != *native
                || !permit.matches_context(
                    context.network,
                    context.config,
                    context.profile,
                    context.genesis,
                )
            {
                return Err(WalletError::History);
            }
            let previous = match previous {
                Some(row) => row.clone(),
                None => self
                    .swap_protected_handover_completion_rows(native, None)?
                    .ok_or(WalletError::History)?,
            };
            let retained = match retained {
                Some(row) => row.clone(),
                None => self
                    .swap_retained_candidate_completion_rows(native)?
                    .ok_or(WalletError::History)?,
            };
            row.check_snapshot(&previous, &permit)?;
            row.check_original(&retained, &permit)?;
        }
        Ok(row)
    }
    pub(crate) fn pndr_swap_operational_effect_data(
        &mut self,
        native: &Id,
    ) -> Result<(
        Option<OperationalClaimCompletion>,
        Option<OperationalEffectLease>,
        Option<OperationalEffectLease>,
        Option<OperationalEffectLease>,
        Option<OperationalEffectLease>,
        Vec<OperationalEffectLease>,
    )> {
        self.ensure_committed()?;
        if !self.synchronizing()
            && let Some((frozen, context, wallet)) = self.engine.prepare_selected_send_audit()?
        {
            let selected = frozen.selection_hash();
            let generation = frozen.generation();
            let row = frozen.swap_operational_effect_data(&context, wallet, native)?;
            self.engine
                .check_selected_send_audit(selected, generation, &context, wallet)?;
            return Ok(row);
        }
        let base = self.swap_operational_completion_rows(native, None, None)?;
        let lease = self.swap_operational_effect_lease_rows(native, base.as_ref())?;
        let run3 =
            self.swap_operational_effect_lease_run3_rows(native, base.as_ref(), lease.as_ref())?;
        let run4 =
            self.swap_operational_effect_lease_run4_rows(native, base.as_ref(), lease.as_ref())?;
        let run5 = self.swap_operational_effect_lease_run5_rows(
            native,
            base.as_ref(),
            lease.as_ref(),
            run4.as_ref(),
        )?;
        let further = self.swap_operational_further_rows(
            native,
            base.as_ref(),
            lease.as_ref(),
            run3.as_ref(),
            run4.as_ref(),
            run5.as_ref(),
        )?;
        Ok((base, lease, run3, run4, run5, further))
    }
    pub(crate) fn pndr_swap_operational_effect_lease(
        &mut self,
        native: &Id,
    ) -> Result<Option<OperationalEffectLease>> {
        self.pndr_swap_operational_effect_data(native)
            .map(|row| row.1)
    }
    pub(crate) fn pndr_swap_operational_effect_lease_run3(
        &mut self,
        native: &Id,
    ) -> Result<Option<OperationalEffectLease>> {
        self.pndr_swap_operational_effect_data(native)
            .map(|row| row.2)
    }
    pub(crate) fn pndr_swap_operational_effect_lease_run4(
        &mut self,
        native: &Id,
    ) -> Result<Option<OperationalEffectLease>> {
        self.pndr_swap_operational_effect_data(native)
            .map(|row| row.3)
    }
    pub(crate) fn pndr_swap_operational_effect_lease_run5(
        &mut self,
        native: &Id,
    ) -> Result<Option<OperationalEffectLease>> {
        self.pndr_swap_operational_effect_data(native).map(|r| r.4)
    }
    fn swap_operational_effect_lease_rows(
        &mut self,
        native: &Id,
        base: Option<&OperationalClaimCompletion>,
    ) -> Result<Option<OperationalEffectLease>> {
        self.ensure_committed()?;
        let row: Option<OperationalEffectLease> =
            self.optional(&key(SWAP_OPERATIONAL_EFFECT_LEASE, native))?;
        if let Some(row) = &row {
            let base = match base {
                Some(row) => row.clone(),
                None => self
                    .swap_operational_completion_rows(native, None, None)?
                    .ok_or(WalletError::History)?,
            };
            if row.native_command != *native || row.run_ordinal != 2 {
                return Err(WalletError::History);
            }
            row.check_base(&base)?;
        }
        Ok(row)
    }
    fn swap_operational_effect_lease_run3_rows(
        &mut self,
        native: &Id,
        base: Option<&OperationalClaimCompletion>,
        previous: Option<&OperationalEffectLease>,
    ) -> Result<Option<OperationalEffectLease>> {
        self.ensure_committed()?;
        let row: Option<OperationalEffectLease> =
            self.optional(&key(SWAP_OPERATIONAL_EFFECT_LEASE_RUN3, native))?;
        if let Some(row) = &row {
            if row.native_command != *native || row.run_ordinal != 3 {
                return Err(WalletError::History);
            }
            row.check_previous(base.ok_or(WalletError::History)?, previous)?;
        }
        Ok(row)
    }
    fn swap_operational_effect_lease_run4_rows(
        &mut self,
        native: &Id,
        base: Option<&OperationalClaimCompletion>,
        previous: Option<&OperationalEffectLease>,
    ) -> Result<Option<OperationalEffectLease>> {
        self.ensure_committed()?;
        let row: Option<OperationalEffectLease> =
            self.optional(&key(SWAP_OPERATIONAL_EFFECT_LEASE_RUN4, native))?;
        if let Some(row) = &row {
            if row.native_command != *native || row.run_ordinal != 4 {
                return Err(WalletError::History);
            }
            if self
                .optional::<OperationalEffectLease>(&key(
                    SWAP_OPERATIONAL_EFFECT_LEASE_RUN3,
                    native,
                ))?
                .is_some()
            {
                return Err(WalletError::History);
            }
            row.check_previous(base.ok_or(WalletError::History)?, previous)?;
        }
        Ok(row)
    }
    fn swap_operational_effect_lease_run5_rows(
        &mut self,
        native: &Id,
        base: Option<&OperationalClaimCompletion>,
        run2: Option<&OperationalEffectLease>,
        run4: Option<&OperationalEffectLease>,
    ) -> Result<Option<OperationalEffectLease>> {
        self.ensure_committed()?;
        let row: Option<OperationalEffectLease> =
            self.optional(&key(SWAP_OPERATIONAL_EFFECT_LEASE_RUN5, native))?;
        if let Some(row) = &row {
            if row.native_command != *native
                || self
                    .optional::<OperationalEffectLease>(&key(
                        SWAP_OPERATIONAL_EFFECT_LEASE_RUN3,
                        native,
                    ))?
                    .is_some()
            {
                return Err(WalletError::History);
            }
            row.check_run5_previous(base.ok_or(WalletError::History)?, run2, run4)?;
        }
        Ok(row)
    }
    fn swap_operational_further_rows(
        &mut self,
        native: &Id,
        base: Option<&OperationalClaimCompletion>,
        run2: Option<&OperationalEffectLease>,
        run3: Option<&OperationalEffectLease>,
        run4: Option<&OperationalEffectLease>,
        run5: Option<&OperationalEffectLease>,
    ) -> Result<Vec<OperationalEffectLease>> {
        self.ensure_committed()?;
        let mut rows = Vec::new();
        for (i, prefix) in SWAP_OPERATIONAL_FURTHER.iter().enumerate() {
            if let Some(row) = self.optional::<OperationalEffectLease>(&key(prefix, native))? {
                if row.native_command != *native || row.run_ordinal != i as u8 + 6 || run3.is_some()
                {
                    return Err(WalletError::History);
                }
                row.check_further_previous(
                    base.ok_or(WalletError::History)?,
                    run2,
                    run4,
                    run5,
                    &rows,
                )?;
                rows.push(row);
            }
        }
        Ok(rows)
    }
    pub(crate) fn retain_swap_operational_effect_lease(
        &mut self,
        row: OperationalEffectLease,
        view: &mut cec_abci::incremental::VerifiedIncremental,
        permit: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
        clock: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalClock,
    ) -> Result<bool> {
        let (base, previous, run3, run4, run5, further) =
            self.pndr_swap_operational_effect_data(&row.native_command)?;
        if !(5..=10).contains(&row.run_ordinal) || run3.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let installed = if row.run_ordinal == 5 {
            run5.clone()
        } else {
            further
                .iter()
                .find(|old| old.run_ordinal == row.run_ordinal)
                .cloned()
        };
        let base = base.ok_or(WalletError::History)?;
        if row.run_ordinal == 5 {
            row.check_run5_previous(&base, previous.as_ref(), run4.as_ref())?;
        } else {
            if further.iter().any(|r| r.run_ordinal > row.run_ordinal) {
                return Err(WalletError::RecoveryGuarded);
            }
            let prior: Vec<_> = further
                .iter()
                .filter(|r| r.run_ordinal < row.run_ordinal)
                .cloned()
                .collect();
            row.check_further_previous(
                &base,
                previous.as_ref(),
                run4.as_ref(),
                run5.as_ref(),
                &prior,
            )?;
        }
        row.check_clock(clock)?;
        clock
            .check_live(permit)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        self.check_operational_completion_with_grant(&base, &row.completion, view, permit)?;
        check_unused_operational_marker()?;
        if let Some(old) = installed {
            return if old == row {
                Ok(false)
            } else {
                Err(WalletError::RecoveryGuarded)
            };
        }
        let mut batch = self.batch();
        batch.retained(row.storage_key()?, &row)?;
        self.check_native_writable()?;
        self.check_joint_selection(view.selection_hash())?;
        check_unused_operational_marker()?;
        let selected =
            crate::pndr_owner_backend::claim_continuation::load_selected_operational_runtime()?
                .ok_or(WalletError::RecoveryGuarded)?;
        if selected.permit != *permit
            || selected.clock.as_ref() != Some(clock)
            || selected.selection_digest()? != row.execution_selection_sha256
        {
            return Err(WalletError::RecoveryGuarded);
        }
        clock
            .check_live(permit)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if row.completion.local_remaining().is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.commit(batch)?;
        if check_unused_operational_marker().is_err() {
            return Err(WalletError::PersistenceUncertain);
        }
        let checked = self.pndr_swap_operational_effect_data(&row.native_command)?;
        if (if row.run_ordinal == 5 {
            checked.4.as_ref()
        } else {
            checked.5.iter().find(|r| r.run_ordinal == row.run_ordinal)
        }) != Some(&row)
        {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(true)
    }
    /// Static lineage remains readable after expiry. Installation and effects
    /// separately require the activated permit and the actual current candidate.
    pub(crate) fn check_operational_completion_current(
        &mut self,
        row: &OperationalClaimCompletion,
        view: &mut cec_abci::incremental::VerifiedIncremental,
        permit: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    ) -> Result<RetainedCandidateCompletion> {
        self.check_operational_completion_with_grant(row, &row.completion, view, permit)
    }
    pub(crate) fn check_operational_completion_with_grant(
        &mut self,
        row: &OperationalClaimCompletion,
        grant: &crate::swap_monitor::CompletionGrant,
        view: &mut cec_abci::incremental::VerifiedIncremental,
        permit: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    ) -> Result<RetainedCandidateCompletion> {
        if grant != &row.completion {
            if permit.is_successor() {
                grant.check_operational_successor(&row.completion, permit)?;
            } else {
                grant.check_retained_successor(&row.completion)?;
                if grant.bounds.max_height != row.completion.bounds.max_height {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
        }
        self.check_native_writable()?;
        self.check_joint_selection(view.selection_hash())?;
        view.check_operational_extension(permit)
            .map_err(|_| WalletError::History)?;
        let context = self.workflow_context()?;
        if view.height() < permit.anchor().height
            || !permit.matches_context(
                context.network,
                context.config,
                context.profile,
                context.genesis,
            )
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let previous = self
            .pndr_swap_protected_handover_completion(&row.native_command)?
            .ok_or(WalletError::History)?;
        let retained = self
            .pndr_swap_retained_candidate_completion(&row.native_command)?
            .ok_or(WalletError::History)?;
        row.check_snapshot(&previous, permit.predecessor().unwrap_or(permit))?;
        row.check_original(&retained, permit)?;
        // Do not call check_protected_handover_current: its old UNUSED marker
        // is consumed. The new runtime capability owns the distinct one-use gate.
        self.check_protected_candidate_stage(&retained, grant, view)?;
        if self
            .pndr_swap_operational_completion(&row.native_command)?
            .is_some_and(|old| old != *row)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(retained)
    }
    pub(crate) fn retain_swap_operational_completion(
        &mut self,
        row: OperationalClaimCompletion,
        view: &mut cec_abci::incremental::VerifiedIncremental,
        permit: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    ) -> Result<bool> {
        self.check_operational_completion_current(&row, view, permit)?;
        if let Some(old) = self.pndr_swap_operational_completion(&row.native_command)? {
            return if old == row {
                Ok(false)
            } else {
                Err(WalletError::RecoveryGuarded)
            };
        }
        let mut batch = self.batch();
        batch.retained(key(SWAP_OPERATIONAL_COMPLETION, &row.native_command), &row)?;
        self.check_native_writable()?;
        if row.completion.local_remaining().is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.commit(batch)?;
        if self
            .pndr_swap_operational_completion(&row.native_command)?
            .as_ref()
            != Some(&row)
        {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(true)
    }
    /// The caller first checks the genuine retained signed stage and current
    /// saved policies/service admission. This boundary independently checks
    /// current writer/view, Pending candidate, native spends, locks and expiry.
    pub(crate) fn retain_swap_retained_candidate_completion(
        &mut self,
        row: RetainedCandidateCompletion,
        view: &mut cec_abci::incremental::VerifiedIncremental,
    ) -> Result<bool> {
        self.check_native_writable()?;
        self.check_joint_selection(view.selection_hash())?;
        self.check_retained_completion_install(&row, &row.completion, view, false)?;
        self.select_swap_retained_candidate_completion(row)
    }
    fn check_retained_completion_install(
        &mut self,
        row: &RetainedCandidateCompletion,
        completion: &crate::swap_monitor::CompletionGrant,
        view: &mut cec_abci::incremental::VerifiedIncremental,
        initial_protection: bool,
    ) -> Result<()> {
        let native = row.native_command;
        let (consumed, state) = self
            .pndr_swap_claim_recovery(&native)?
            .ok_or(WalletError::History)?;
        if consumed.grant.digest()? != row.consumed_unit4_grant_digest
            || !state.enabled()
            || completion.local_remaining().is_none()
            || view.height() > completion.bounds.max_height
            || self
                .joint_head()?
                .wallet_identity()
                .map_err(|_| WalletError::History)?
                != completion.authority.wallet
            || self.pndr_workflow_initial_protection(&native)? != initial_protection
            || self
                .state_data(&row.transaction)?
                .is_none_or(|s| s.state != CurrentState::Pending)
            || view
                .applied(&row.transaction)
                .map_err(|_| WalletError::History)?
                .is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let intent = self.intent_data(&native)?;
        let trade = self.swap_trade(&row.trade)?;
        if view
            .spend(&trade.consumption)
            .map_err(|_| WalletError::History)?
            .is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        for nf in &intent.inputs {
            if view.spend(nf).map_err(|_| WalletError::History)?.is_some()
                || self
                    .lock_data(nf)?
                    .is_none_or(|lock| lock.original != row.transaction)
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(())
    }
    fn select_swap_retained_candidate_completion(
        &mut self,
        row: RetainedCandidateCompletion,
    ) -> Result<bool> {
        if let Some(old) = self.pndr_swap_retained_candidate_completion(&row.native_command)? {
            if old != row {
                return Err(WalletError::RecoveryGuarded);
            }
            return Ok(false);
        }
        let (previous, _) = self
            .pndr_swap_claim_recovery_unit4_reissue(&row.native_command)?
            .ok_or(WalletError::History)?;
        row.check_snapshot(&previous)?;
        let outbox = self
            .pndr_outbox(&row.native_command)?
            .ok_or(WalletError::History)?;
        let candidate = cec_nam::operation::Candidate::decode(&outbox.bytes)
            .map_err(|_| WalletError::Artifact)?;
        if outbox.tx != row.transaction
            || Sha256::digest(&outbox.bytes).as_slice() != row.candidate_sha256
            || Sha256::digest(&candidate.proof).as_slice() != row.proof_sha256
            || !matches!(self.intent_state(&row.native_command)?,Some(IntentState::Proved{tx}) if tx==row.transaction)
        {
            return Err(WalletError::History);
        }
        let mut batch = self.batch();
        batch.retained(key(SWAP_RETAINED_COMPLETION, &row.native_command), &row)?;
        if row.completion.local_remaining().is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.commit(batch)?;
        if self
            .pndr_swap_retained_candidate_completion(&row.native_command)?
            .as_ref()
            != Some(&row)
        {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(true)
    }
    pub(super) fn swap_retained_candidate_monitor(
        &mut self,
        old: &crate::swap_monitor::MonitorData,
    ) -> Result<crate::swap_monitor::MonitorData> {
        let retained = self.pndr_swap_retained_candidate_completion(&old.native_command)?;
        let protected =
            self.swap_protected_candidate_completion_rows(&old.native_command, retained.as_ref())?;
        let readiness =
            self.swap_protected_readiness_completion_rows(&old.native_command, protected.as_ref())?;
        let release =
            self.swap_protected_release_completion_rows(&old.native_command, readiness.as_ref())?;
        let handover =
            self.swap_protected_handover_completion_rows(&old.native_command, release.as_ref())?;
        let operational = self.swap_operational_completion_rows(
            &old.native_command,
            handover.as_ref(),
            retained.as_ref(),
        )?;
        let Some(retained) = retained else {
            return Ok(old.clone());
        };
        let mut row = old.clone();
        if row.trade != retained.trade || row.policy.command != retained.command {
            return Err(WalletError::History);
        }
        row.retained_completion = Some(handover.map_or_else(
            || {
                release.map_or_else(
                    || {
                        readiness.map_or_else(
                            || protected.map_or(retained.completion, |row| row.completion),
                            |row| row.completion,
                        )
                    },
                    |row| row.completion,
                )
            },
            |row| row.completion,
        ));
        let lease =
            self.swap_operational_effect_lease_rows(&old.native_command, operational.as_ref())?;
        let run3 = self.swap_operational_effect_lease_run3_rows(
            &old.native_command,
            operational.as_ref(),
            lease.as_ref(),
        )?;
        let run4 = self.swap_operational_effect_lease_run4_rows(
            &old.native_command,
            operational.as_ref(),
            lease.as_ref(),
        )?;
        let run5 = self.swap_operational_effect_lease_run5_rows(
            &old.native_command,
            operational.as_ref(),
            lease.as_ref(),
            run4.as_ref(),
        )?;
        let operational_further_leases = self.swap_operational_further_rows(
            &old.native_command,
            operational.as_ref(),
            lease.as_ref(),
            run3.as_ref(),
            run4.as_ref(),
            run5.as_ref(),
        )?;
        if old
            .operational_effect_lease_run5
            .as_ref()
            .is_some_and(|old| run5.as_ref() != Some(old))
        {
            return Err(WalletError::History);
        }
        if old
            .operational_effect_lease_run4
            .as_ref()
            .is_some_and(|old| run4.as_ref() != Some(old))
        {
            return Err(WalletError::History);
        }
        if old
            .operational_effect_lease
            .as_ref()
            .is_some_and(|old| lease.as_ref() != Some(old))
        {
            return Err(WalletError::History);
        }
        if old
            .operational_effect_lease_run3
            .as_ref()
            .is_some_and(|old| run3.as_ref() != Some(old))
        {
            return Err(WalletError::History);
        }
        row.operational_effect_lease = lease;
        row.operational_effect_lease_run3 = run3;
        row.operational_effect_lease_run4 = run4;
        if old
            .operational_further_leases
            .iter()
            .any(|old| !operational_further_leases.contains(old))
        {
            return Err(WalletError::History);
        }
        row.operational_further_leases = operational_further_leases;
        row.operational_effect_lease_run5 = run5;
        row.operational_completion = operational;
        row.check(&self.swap_trade(&row.trade)?)?;
        Ok(row)
    }
    pub(super) fn audit_swap_retained_completions(&mut self) -> Result<()> {
        let rows = self.engine.prefix(
            SWAP_RETAINED_COMPLETION,
            None,
            65,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if rows.next.is_some() || rows.rows.len() > 64 {
            return Err(WalletError::History);
        }
        for (k, raw) in rows.rows {
            let row: RetainedCandidateCompletion = decode(&raw)?;
            if k != key(SWAP_RETAINED_COMPLETION, &row.native_command)
                || self
                    .pndr_swap_retained_candidate_completion(&row.native_command)?
                    .as_ref()
                    != Some(&row)
            {
                return Err(WalletError::History);
            }
        }
        let protected = self.engine.prefix(
            SWAP_PROTECTED_COMPLETION,
            None,
            65,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if protected.next.is_some() || protected.rows.len() > 64 {
            return Err(WalletError::History);
        }
        for (k, raw) in protected.rows {
            let row: ProtectedCandidateCompletion = decode(&raw)?;
            if k != key(SWAP_PROTECTED_COMPLETION, &row.native_command)
                || self
                    .pndr_swap_protected_candidate_completion(&row.native_command)?
                    .as_ref()
                    != Some(&row)
            {
                return Err(WalletError::History);
            }
        }
        let readiness = self.engine.prefix(
            SWAP_PROTECTED_READINESS_COMPLETION,
            None,
            65,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if readiness.next.is_some() || readiness.rows.len() > 64 {
            return Err(WalletError::History);
        }
        for (k, raw) in readiness.rows {
            let row: ProtectedReadinessCompletion = decode(&raw)?;
            if k != key(SWAP_PROTECTED_READINESS_COMPLETION, &row.native_command)
                || self
                    .pndr_swap_protected_readiness_completion(&row.native_command)?
                    .as_ref()
                    != Some(&row)
            {
                return Err(WalletError::History);
            }
        }
        let release = self.engine.prefix(
            SWAP_PROTECTED_RELEASE_COMPLETION,
            None,
            65,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if release.next.is_some() || release.rows.len() > 64 {
            return Err(WalletError::History);
        }
        for (k, raw) in release.rows {
            let row: ProtectedReleaseCompletion = decode(&raw)?;
            if k != key(SWAP_PROTECTED_RELEASE_COMPLETION, &row.native_command)
                || self
                    .pndr_swap_protected_release_completion(&row.native_command)?
                    .as_ref()
                    != Some(&row)
            {
                return Err(WalletError::History);
            }
        }
        let handover = self.engine.prefix(
            SWAP_PROTECTED_HANDOVER_COMPLETION,
            None,
            65,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if handover.next.is_some() || handover.rows.len() > 64 {
            return Err(WalletError::History);
        }
        for (k, raw) in handover.rows {
            let row: ProtectedHandoverCompletion = decode(&raw)?;
            if k != key(SWAP_PROTECTED_HANDOVER_COMPLETION, &row.native_command)
                || self
                    .swap_protected_handover_base_rows(&row.native_command, None)?
                    .as_ref()
                    != Some(&row)
            {
                return Err(WalletError::History);
            }
        }
        let amendments = self.engine.prefix(
            SWAP_UNUSED_HANDOVER_TIME,
            None,
            65,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if amendments.next.is_some() || amendments.rows.len() > 64 {
            return Err(WalletError::History);
        }
        for (k, raw) in amendments.rows {
            let row: ProtectedHandoverCompletion = decode(&raw)?;
            if k != key(SWAP_UNUSED_HANDOVER_TIME, &row.native_command)
                || self
                    .pndr_swap_protected_handover_completion(&row.native_command)?
                    .as_ref()
                    != Some(&row)
            {
                return Err(WalletError::History);
            }
        }
        let operational = self.engine.prefix(
            SWAP_OPERATIONAL_COMPLETION,
            None,
            65,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if operational.next.is_some() || operational.rows.len() > 64 {
            return Err(WalletError::History);
        }
        for (k, raw) in operational.rows {
            let row: OperationalClaimCompletion = decode(&raw)?;
            if k != key(SWAP_OPERATIONAL_COMPLETION, &row.native_command)
                || self
                    .pndr_swap_operational_completion(&row.native_command)?
                    .as_ref()
                    != Some(&row)
            {
                return Err(WalletError::History);
            }
        }
        for (prefix, ordinal) in [
            (SWAP_OPERATIONAL_EFFECT_LEASE, 2),
            (SWAP_OPERATIONAL_EFFECT_LEASE_RUN3, 3),
            (SWAP_OPERATIONAL_EFFECT_LEASE_RUN4, 4),
            (SWAP_OPERATIONAL_EFFECT_LEASE_RUN5, 5),
        ]
        .into_iter()
        .chain(
            SWAP_OPERATIONAL_FURTHER
                .iter()
                .enumerate()
                .map(|(i, p)| (*p, i as u8 + 6)),
        ) {
            let leases = self
                .engine
                .prefix(prefix, None, 65, indexed_store::MAX_PAGE_BYTES)?;
            if leases.next.is_some() || leases.rows.len() > 64 {
                return Err(WalletError::History);
            }
            for (k, raw) in leases.rows {
                let row: OperationalEffectLease = decode(&raw)?;
                let (_, old, run3, run4, run5, further) =
                    self.pndr_swap_operational_effect_data(&row.native_command)?;
                let expected = match ordinal {
                    2 => old,
                    3 => run3,
                    4 => run4,
                    5 => run5,
                    6..=10 => further.into_iter().find(|r| r.run_ordinal == ordinal),
                    _ => None,
                };
                if row.run_ordinal != ordinal
                    || k != row.storage_key()?
                    || expected.as_ref() != Some(&row)
                {
                    return Err(WalletError::History);
                }
            }
        }
        Ok(())
    }
    pub(crate) fn pndr_swap_claim_recovery(
        &mut self,
        native: &Id,
    ) -> Result<Option<(SwapClaimRecoveryConsumed, SwapClaimRecoveryState)>> {
        self.swap_claim_recovery_data(native).map(|(row, _)| row)
    }
    /// Observe consumed recovery lineage once. Modes, elapsed clocks and
    /// output work do not erase retained consumption or authorize another job.
    pub(crate) fn pndr_swap_claim_recovery_presence(
        &mut self,
        native: &Id,
    ) -> Result<(bool, bool)> {
        self.swap_claim_recovery_data(native)
            .map(|(row, reissued)| (row.is_some(), reissued))
    }
    /// One fresh selected DATA read shared by effective-row and presence
    /// callers. It returns retained facts, never a writer or recovery permit.
    fn swap_claim_recovery_data(&mut self, native: &Id) -> Result<SwapClaimRecoveryData> {
        self.ensure_committed()?;
        if !self.synchronizing()
            && let Some((frozen, context, wallet)) = self.engine.prepare_selected_send_audit()?
        {
            let selected = frozen.selection_hash();
            let generation = frozen.generation();
            let data = frozen.swap_claim_recovery_data(&context, wallet, native)?;
            self.engine
                .check_selected_send_audit(selected, generation, &context, wallet)?;
            return Ok(data);
        }
        self.swap_claim_recovery_data_rows(native, None)
    }
    fn swap_claim_recovery_data_rows(
        &mut self,
        native: &Id,
        expected_wallet: Option<Id>,
    ) -> Result<SwapClaimRecoveryData> {
        // Each child getter validates all its predecessors. Stop after the
        // first present lineage so its preparation is authenticated only once.
        let (consumed, reissued) = if let Some((row, state)) =
            self.pndr_swap_claim_recovery_unit4_reissue(native)?
        {
            (Some((row.consumed, state)), true)
        } else if let Some((row, state)) = self.pndr_swap_claim_recovery_unknown_reissue(native)? {
            (Some((row.consumed, state)), true)
        } else if let Some((row, state)) = self.pndr_swap_claim_recovery_reissue(native)? {
            (Some((row.consumed, state)), true)
        } else {
            (self.pndr_swap_claim_recovery_original(native)?, false)
        };
        if let Some((row, _)) = consumed.as_ref()
            && expected_wallet.is_some_and(|wallet| row.grant.completion.authority.wallet != wallet)
        {
            return Err(WalletError::History);
        }
        Ok((consumed, reissued))
    }
    pub(crate) fn pndr_reissue_swap_claim_recovery(
        &mut self,
        predecessor: &SwapClaimRecoveryGrant,
        grant: SwapClaimRecoveryGrant,
    ) -> Result<OwnerRecoveryPermit> {
        self.check_native_writable()?;
        grant.validate_startup_reissue(predecessor)?;
        let native = grant.base.binding.native_command;
        let (previous, state) = self
            .pndr_swap_claim_recovery_original(&native)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if previous.grant != *predecessor
            || state.mode != crate::swap_monitor::Mode::Enabled
            || self.pndr_swap_claim_recovery_reissue(&native)?.is_some()
            || self
                .joint_head()?
                .wallet_identity()
                .map_err(|_| WalletError::History)?
                != grant.completion.authority.wallet
            || self.pndr_swap_claim_recovery_binding(grant.base.binding.command, native)?
                != grant.base.binding
            || grant.completion.local_remaining().is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let projected = self.swap_claim_recovery_projection(
            grant.trade,
            grant.prior_completion_digest,
            &grant.completion,
        )?;
        if projected.mode != crate::swap_monitor::Mode::Enabled {
            return Err(WalletError::RecoveryGuarded);
        }
        self.select_swap_claim_reissue(predecessor, grant)
    }
    fn select_swap_claim_reissue(
        &mut self,
        predecessor: &SwapClaimRecoveryGrant,
        grant: SwapClaimRecoveryGrant,
    ) -> Result<OwnerRecoveryPermit> {
        grant.validate_startup_reissue(predecessor)?;
        let native = grant.base.binding.native_command;
        let (original, state) = self
            .pndr_swap_claim_recovery_original(&native)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if original.grant != *predecessor
            || state.mode != crate::swap_monitor::Mode::Enabled
            || self.pndr_swap_claim_recovery_reissue(&native)?.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let consumed = SwapClaimRecoveryConsumed {
            grant,
            proof_timeout_seconds: 1800,
            attempt_timeout_seconds: 7200,
        };
        let row = SwapClaimRecoveryReissue {
            predecessor: predecessor.clone(),
            consumed: consumed.clone(),
        };
        let state = SwapClaimRecoveryState {
            grant_digest: consumed.grant.digest()?,
            mode: crate::swap_monitor::Mode::Enabled,
        };
        let mut batch = self.batch();
        batch.retained(key(SWAP_CLAIM_REISSUE, &native), &row)?;
        batch.current(current_key(SWAP_CLAIM_REISSUE_STATE, &native)?, &state)?;
        self.commit(batch)?;
        if self.pndr_swap_claim_recovery(&native)?.as_ref() != Some(&(consumed.clone(), state)) {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(OwnerRecoveryPermit {
            consumed: RecoveryConsumed::SwapClaim(consumed),
        })
    }
    pub(crate) fn pndr_reissue_swap_claim_unknown(
        &mut self,
        predecessor: &SwapClaimRecoveryGrant,
        grant: SwapClaimRecoveryGrant,
        query_report_sha256: Id,
    ) -> Result<OwnerRecoveryPermit> {
        self.check_native_writable()?;
        grant.validate_unknown_reissue(predecessor)?;
        if query_report_sha256 == [0; 32] {
            return Err(WalletError::RecoveryGuarded);
        }
        let native = grant.base.binding.native_command;
        let (previous, state) = self
            .pndr_swap_claim_recovery_reissue(&native)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if previous.consumed.grant != *predecessor
            || state.mode != crate::swap_monitor::Mode::Enabled
            || self
                .pndr_swap_claim_recovery_unknown_reissue(&native)?
                .is_some()
            || self
                .joint_head()?
                .wallet_identity()
                .map_err(|_| WalletError::History)?
                != grant.completion.authority.wallet
            || self.pndr_swap_claim_recovery_binding(grant.base.binding.command, native)?
                != grant.base.binding
            || grant.completion.local_remaining().is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let projected = self.swap_claim_recovery_projection(
            grant.trade,
            grant.prior_completion_digest,
            &grant.completion,
        )?;
        if projected.mode != crate::swap_monitor::Mode::Enabled {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_native_writable()?;
        if self.pndr_swap_claim_recovery_binding(grant.base.binding.command, native)?
            != grant.base.binding
            || grant.completion.local_remaining().is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.select_swap_claim_unknown(predecessor, grant, query_report_sha256)
    }
    fn select_swap_claim_unknown(
        &mut self,
        predecessor: &SwapClaimRecoveryGrant,
        grant: SwapClaimRecoveryGrant,
        query_report_sha256: Id,
    ) -> Result<OwnerRecoveryPermit> {
        grant.validate_unknown_reissue(predecessor)?;
        if query_report_sha256 == [0; 32] {
            return Err(WalletError::RecoveryGuarded);
        }
        let native = grant.base.binding.native_command;
        let (original, state) = self
            .pndr_swap_claim_recovery_reissue(&native)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if original.consumed.grant != *predecessor
            || state.mode != crate::swap_monitor::Mode::Enabled
            || self
                .pndr_swap_claim_recovery_unknown_reissue(&native)?
                .is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let consumed = SwapClaimRecoveryConsumed {
            grant,
            proof_timeout_seconds: 1800,
            attempt_timeout_seconds: 7200,
        };
        let row = SwapClaimRecoveryUnknownReissue {
            ordinal: 3,
            query_report_sha256,
            predecessor: predecessor.clone(),
            consumed: consumed.clone(),
        };
        let state = SwapClaimRecoveryState {
            grant_digest: consumed.grant.digest()?,
            mode: crate::swap_monitor::Mode::Enabled,
        };
        let mut batch = self.batch();
        batch.retained(key(SWAP_CLAIM_UNKNOWN_REISSUE, &native), &row)?;
        batch.current(
            current_key(SWAP_CLAIM_UNKNOWN_REISSUE_STATE, &native)?,
            &state,
        )?;
        // All slow lineage/current-binding work precedes this final expiry
        // check. commit retains the engine's fresh writable/current boundary.
        if row.consumed.grant.completion.local_remaining().is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.commit(batch)?;
        if self.pndr_swap_claim_recovery(&native)?.as_ref() != Some(&(consumed.clone(), state)) {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(OwnerRecoveryPermit {
            consumed: RecoveryConsumed::SwapClaim(consumed),
        })
    }
    pub(crate) fn pndr_reissue_swap_claim_unit4(
        &mut self,
        predecessor: &SwapClaimRecoveryGrant,
        grant: SwapClaimRecoveryGrant,
        query_report_sha256: Id,
    ) -> Result<OwnerRecoveryPermit> {
        self.check_native_writable()?;
        grant.validate_unit4_reissue(predecessor)?;
        if query_report_sha256 == [0; 32] {
            return Err(WalletError::RecoveryGuarded);
        }
        let native = grant.base.binding.native_command;
        let (previous, state) = self
            .pndr_swap_claim_recovery_unknown_reissue(&native)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if previous.consumed.grant != *predecessor
            || state.mode != crate::swap_monitor::Mode::Enabled
            || self
                .pndr_swap_claim_recovery_unit4_reissue(&native)?
                .is_some()
            || self
                .joint_head()?
                .wallet_identity()
                .map_err(|_| WalletError::History)?
                != grant.completion.authority.wallet
            || self.pndr_swap_claim_recovery_binding(grant.base.binding.command, native)?
                != grant.base.binding
            || grant.completion.local_remaining().is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let projected = self.swap_claim_recovery_projection(
            grant.trade,
            grant.prior_completion_digest,
            &grant.completion,
        )?;
        if projected.mode != crate::swap_monitor::Mode::Enabled {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_native_writable()?;
        if self.pndr_swap_claim_recovery_binding(grant.base.binding.command, native)?
            != grant.base.binding
            || grant.completion.local_remaining().is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.select_swap_claim_unit4(predecessor, grant, query_report_sha256)
    }
    fn select_swap_claim_unit4(
        &mut self,
        predecessor: &SwapClaimRecoveryGrant,
        grant: SwapClaimRecoveryGrant,
        query_report_sha256: Id,
    ) -> Result<OwnerRecoveryPermit> {
        grant.validate_unit4_reissue(predecessor)?;
        if query_report_sha256 == [0; 32] {
            return Err(WalletError::RecoveryGuarded);
        }
        let native = grant.base.binding.native_command;
        let (original, state) = self
            .pndr_swap_claim_recovery_unknown_reissue(&native)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if original.consumed.grant != *predecessor
            || state.mode != crate::swap_monitor::Mode::Enabled
            || self
                .pndr_swap_claim_recovery_unit4_reissue(&native)?
                .is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let consumed = SwapClaimRecoveryConsumed {
            grant,
            proof_timeout_seconds: 1800,
            attempt_timeout_seconds: 7200,
        };
        let row = SwapClaimRecoveryUnit4Reissue {
            ordinal: 4,
            query_report_sha256,
            predecessor: predecessor.clone(),
            consumed: consumed.clone(),
        };
        let state = SwapClaimRecoveryState {
            grant_digest: consumed.grant.digest()?,
            mode: crate::swap_monitor::Mode::Enabled,
        };
        let mut batch = self.batch();
        batch.retained(key(SWAP_CLAIM_UNIT4_REISSUE, &native), &row)?;
        batch.current(
            current_key(SWAP_CLAIM_UNIT4_REISSUE_STATE, &native)?,
            &state,
        )?;
        // All slow lineage/current-binding work precedes this final expiry
        // check. commit retains the engine's fresh writable/current boundary.
        if row.consumed.grant.completion.local_remaining().is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.commit(batch)?;
        if self.pndr_swap_claim_recovery(&native)?.as_ref() != Some(&(consumed.clone(), state)) {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(OwnerRecoveryPermit {
            consumed: RecoveryConsumed::SwapClaim(consumed),
        })
    }
    pub(crate) fn pndr_consume_swap_claim_recovery(
        &mut self,
        grant: SwapClaimRecoveryGrant,
    ) -> Result<OwnerRecoveryPermit> {
        self.check_native_writable()?;
        grant.validate()?;
        let native = grant.base.binding.native_command;
        if self
            .joint_head()?
            .wallet_identity()
            .map_err(|_| WalletError::History)?
            != grant.completion.authority.wallet
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if self.pndr_swap_claim_recovery(&native)?.is_some()
            || self.pndr_swap_claim_recovery_binding(grant.base.binding.command, native)?
                != grant.base.binding
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let monitor = self.swap_claim_recovery_projection(
            grant.trade,
            grant.prior_completion_digest,
            &grant.completion,
        )?;
        if monitor.native_command != native
            || monitor.policy.command != grant.base.binding.command
            || monitor.mode != crate::swap_monitor::Mode::Enabled
            || grant.completion.local_remaining().is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.select_swap_claim_recovery(grant, monitor.mode)
    }
    // The caller owns current writer, exact binding, live clock and unsigned
    // checks. Keep the atomic selection and RAM capability in one small path.
    fn select_swap_claim_recovery(
        &mut self,
        grant: SwapClaimRecoveryGrant,
        mode: crate::swap_monitor::Mode,
    ) -> Result<OwnerRecoveryPermit> {
        let native = grant.base.binding.native_command;
        if self.pndr_swap_claim_recovery(&native)?.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let row = SwapClaimRecoveryConsumed {
            grant,
            proof_timeout_seconds: 1800,
            attempt_timeout_seconds: 7200,
        };
        let state = SwapClaimRecoveryState {
            grant_digest: row.grant.digest()?,
            mode,
        };
        let mut batch = self.batch();
        batch.retained(key(SWAP_CLAIM_RECOVERY, &native), &row)?;
        batch.current(current_key(SWAP_CLAIM_RECOVERY_STATE, &native)?, &state)?;
        self.commit(batch)?;
        if self.pndr_swap_claim_recovery(&native)?.as_ref() != Some(&(row.clone(), state)) {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(OwnerRecoveryPermit {
            consumed: RecoveryConsumed::SwapClaim(row),
        })
    }
    pub(crate) fn swap_claim_recovery_monitor(
        &mut self,
        old: &crate::swap_monitor::MonitorData,
    ) -> Result<Option<crate::swap_monitor::MonitorData>> {
        let Some((row, state)) = self.pndr_swap_claim_recovery(&old.native_command)? else {
            return Ok(None);
        };
        let mut projected = self.swap_claim_recovery_projection(
            row.grant.trade,
            row.grant.prior_completion_digest,
            &row.grant.completion,
        )?;
        projected.mode = state.mode;
        Ok(Some(projected))
    }
    pub(crate) fn retain_swap_claim_recovery_mode(
        &mut self,
        row: &crate::swap_monitor::MonitorData,
    ) -> Result<bool> {
        self.check_native_writable()?;
        let Some((consumed, mut state)) = self.pndr_swap_claim_recovery(&row.native_command)?
        else {
            return Err(WalletError::RecoveryGuarded);
        };
        let mut expected = self.swap_claim_recovery_projection(
            consumed.grant.trade,
            consumed.grant.prior_completion_digest,
            &consumed.grant.completion,
        )?;
        expected = self.swap_retained_candidate_monitor(&expected)?;
        expected.mode = row.mode;
        if expected != *row
            || (state.mode == crate::swap_monitor::Mode::Revoked && row.mode != state.mode)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if state.mode == row.mode {
            return Ok(false);
        };
        state.mode = row.mode;
        let mut batch = self.batch();
        let state_namespace = if self
            .pndr_swap_claim_recovery_unit4_reissue(&row.native_command)?
            .is_some()
        {
            SWAP_CLAIM_UNIT4_REISSUE_STATE
        } else if self
            .pndr_swap_claim_recovery_unknown_reissue(&row.native_command)?
            .is_some()
        {
            SWAP_CLAIM_UNKNOWN_REISSUE_STATE
        } else if self
            .pndr_swap_claim_recovery_reissue(&row.native_command)?
            .is_some()
        {
            SWAP_CLAIM_REISSUE_STATE
        } else {
            SWAP_CLAIM_RECOVERY_STATE
        };
        batch.current(current_key(state_namespace, &row.native_command)?, &state)?;
        self.commit(batch)?;
        Ok(true)
    }
    /// Read-only check after normal authenticated reopen. An audit error is not
    /// absence, and no consumed row or mismatched selected head permits reuse.
    #[cfg(test)]
    pub(crate) fn pndr_owner_recovery_check_unconsumed(
        &mut self,
        grant: &OwnerAuthorizedProofRecovery,
    ) -> Result<()> {
        self.check_owner_recovery_selection(grant, None)
    }
    #[cfg(test)]
    pub(crate) fn pndr_owner_recovery_check_reissue(
        &mut self,
        predecessor: &OwnerAuthorizedProofRecovery,
        grant: &OwnerAuthorizedProofRecovery,
    ) -> Result<()> {
        self.check_owner_recovery_selection(grant, Some(predecessor))
    }
    #[cfg(test)]
    pub(crate) fn pndr_owner_recovery_predecessor_matches(
        &mut self,
        predecessor: &OwnerAuthorizedProofRecovery,
    ) -> Result<bool> {
        predecessor.validate()?;
        Ok(self
            .owner_recovery_consumed(&predecessor.binding.native_command)?
            .as_ref()
            .map(|row| &row.grant)
            == Some(predecessor))
    }
    /// These real-preparation refusals must leave the selected head unchanged.
    #[cfg(test)]
    pub(crate) fn pndr_owner_recovery_check_reissue_refusals(
        &mut self,
        predecessor: &OwnerAuthorizedProofRecovery,
        grant: &OwnerAuthorizedProofRecovery,
    ) -> Result<()> {
        self.pndr_owner_recovery_check_reissue(predecessor, grant)?;
        let head = self
            .joint_head()?
            .selection_hash()
            .map_err(|_| WalletError::History)?;
        for field in 0..5 {
            let mut old = predecessor.clone();
            let mut changed = grant.clone();
            match field {
                0 => old.evidence_sha256[0] ^= 1,
                1 => changed.owner_decision_sha256 = predecessor.owner_decision_sha256,
                2 => changed.evidence_sha256 = predecessor.evidence_sha256,
                3 => changed.binding.source_head[0] ^= 1,
                _ => changed.binding.preparation[0] ^= 1,
            }
            if self.pndr_reissue_owner_recovery(&old, changed).is_ok()
                || self
                    .joint_head()?
                    .selection_hash()
                    .map_err(|_| WalletError::History)?
                    != head
            {
                return Err(WalletError::Artifact);
            }
        }
        Ok(())
    }
    /// Reopen checks DATA and refuses both old-grant and duplicate reissue;
    /// neither audit constructs a replacement RAM permit.
    #[cfg(test)]
    pub(crate) fn pndr_owner_recovery_check_reissued(
        &mut self,
        predecessor: &OwnerAuthorizedProofRecovery,
        grant: &OwnerAuthorizedProofRecovery,
    ) -> Result<()> {
        self.pndr_owner_recovery_check_consumed(grant)?;
        self.check_workflow_retained(&OwnerRecoveryConsumed {
            domain: OWNER_RECOVERY_DOMAIN.into(),
            grant: predecessor.clone(),
            proof_timeout_seconds: 1800,
            attempt_timeout_seconds: 7200,
        })?;
        let head = self
            .joint_head()?
            .selection_hash()
            .map_err(|_| WalletError::History)?;
        if !matches!(
            self.pndr_consume_owner_recovery(predecessor.clone()),
            Err(WalletError::RecoveryGuarded)
        ) || !matches!(
            self.pndr_reissue_owner_recovery(predecessor, grant.clone()),
            Err(WalletError::RecoveryGuarded)
        ) || self
            .joint_head()?
            .selection_hash()
            .map_err(|_| WalletError::History)?
            != head
        {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
    /// Focused refusal checks on the already-open genuine preparation. Every
    /// altered grant must fail before a selected write, including foreign IDs.
    #[cfg(test)]
    pub(crate) fn pndr_owner_recovery_check_rejected_bindings(
        &mut self,
        grant: &OwnerAuthorizedProofRecovery,
    ) -> Result<()> {
        if self.pndr_owner_recovery_binding(grant.binding.command, grant.binding.native_command)?
            != grant.binding
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let head = self
            .joint_head()?
            .selection_hash()
            .map_err(|_| WalletError::History)?;
        for field in 0..4 {
            let mut changed = grant.clone();
            match field {
                0 => changed.binding.command[0] ^= 1,
                1 => changed.binding.native_command[0] ^= 1,
                2 => changed.binding.source_head[0] ^= 1,
                _ => changed.binding.preparation[0] ^= 1,
            }
            if self.pndr_consume_owner_recovery(changed).is_ok()
                || self
                    .joint_head()?
                    .selection_hash()
                    .map_err(|_| WalletError::History)?
                    != head
            {
                return Err(WalletError::Artifact);
            }
        }
        Ok(())
    }
    /// This also runs on ordinary authenticated reopen after proof/finality:
    /// the selected record, not a process flag, must refuse a second permit.
    #[cfg(test)]
    pub(crate) fn pndr_owner_recovery_check_consumed(
        &mut self,
        grant: &OwnerAuthorizedProofRecovery,
    ) -> Result<()> {
        if self
            .owner_recovery_consumed(&grant.binding.native_command)?
            .as_ref()
            .map(|row| &row.grant)
            != Some(grant)
        {
            return Err(WalletError::Artifact);
        }
        let head = self
            .joint_head()?
            .selection_hash()
            .map_err(|_| WalletError::History)?;
        if !matches!(
            self.pndr_consume_owner_recovery(grant.clone()),
            Err(WalletError::RecoveryGuarded)
        ) || self
            .joint_head()?
            .selection_hash()
            .map_err(|_| WalletError::History)?
            != head
        {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
    /// This commit precedes native begin-send. It reserves no inputs and grants
    /// no release authority. The actor must validate the quote and native gates.
    pub(crate) fn pndr_workflow_confirm(
        &mut self,
        command: [u8; 16],
        quote: &Quote,
        native_command: Id,
    ) -> Result<(WorkflowOperation, bool)> {
        self.pndr_workflow_confirm_payment(command, quote, native_command, false)
    }
    pub(crate) fn pndr_workflow_confirm_payment(
        &mut self,
        command: [u8; 16],
        quote: &Quote,
        native_command: Id,
        reserve_only: bool,
    ) -> Result<(WorkflowOperation, bool)> {
        self.ensure_committed()?;
        let mut value = WorkflowOperation {
            request_association: None,
            command,
            intent: if reserve_only {
                WorkflowIntent::ReservedPayment(quote.clone())
            } else {
                WorkflowIntent::Payment(quote.clone())
            },
            native_command,
        };
        self.check_workflow_operation(&value)?;
        if let Some(old) = self.pndr_workflow_operation(&command)? {
            value.request_association = old.request_association.clone();
            if old != value {
                return Err(WalletError::Request);
            }
            return Ok((old, false));
        }
        if self
            .engine
            .read(command_key(CREATION, &command)?.as_bytes())?
            .is_some()
            || self
                .engine
                .read(current_key(NATIVE, &native_command)?.as_bytes())?
                .is_some()
        {
            return Err(WalletError::Request);
        }
        for leg in &quote.legs {
            let root: Id = hex::decode(&leg.payment.root_hex)
                .map_err(|_| WalletError::Request)?
                .try_into()
                .map_err(|_| WalletError::Request)?;
            if self.pndr_workflow_contact(&root)?.is_none() {
                return Err(WalletError::Request);
            }
        }
        let mut batch = self.batch();
        if quote.request_id.is_some() {
            let mut request = self.workflow_request_for_quote(quote)?;
            if request.disposition() != &RequestDisposition::Pending {
                return Err(WalletError::RecoveryGuarded);
            }
            let (format, digest, _) = request.association_terms()?;
            value.request_association = Some(
                cec_nam::private::RequestAssociation::new(format, digest)
                    .and_then(|a| a.encode())
                    .map_err(|_| WalletError::Entropy)?
                    .to_vec(),
            );
            request.approve(command);
            request.put(&mut batch)?;
        }
        put(&mut batch, command_key(OPERATION, &command)?, &value)?;
        put(&mut batch, current_key(NATIVE, &native_command)?, &command)?;
        self.commit(batch)?;
        Ok((value, true))
    }
    /// Supply uses the same command mapping, immutable retained audit and proof-dispatch history.
    pub(crate) fn pndr_workflow_confirm_supply(
        &mut self,
        command: [u8; 16],
        approval: &SupplyApproval,
        native_command: Id,
    ) -> Result<(WorkflowOperation, bool)> {
        self.ensure_committed()?;
        let value = WorkflowOperation {
            request_association: None,
            command,
            intent: WorkflowIntent::Supply(approval.clone()),
            native_command,
        };
        self.check_workflow_operation(&value)?;
        if let Some(old) = self.pndr_workflow_operation(&command)? {
            if old != value {
                return Err(WalletError::Request);
            }
            return Ok((old, false));
        }
        if self
            .engine
            .read(command_key(CREATION, &command)?.as_bytes())?
            .is_some()
            || self
                .engine
                .read(current_key(NATIVE, &native_command)?.as_bytes())?
                .is_some()
        {
            return Err(WalletError::Request);
        }
        for leg in &approval.delivery.legs {
            let root: Id = hex::decode(&leg.payment.root_hex)
                .map_err(|_| WalletError::Request)?
                .try_into()
                .map_err(|_| WalletError::Request)?;
            if self.pndr_workflow_contact(&root)?.is_none() {
                return Err(WalletError::Request);
            }
        }
        // A selected per-asset sequence never becomes available merely because
        // this actor restarted or the earlier command has an uncertain reply.
        let sequence_key = supply_sequence_key(approval)?;
        if self.engine.read(&sequence_key)?.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut batch = self.batch();
        batch.retained(sequence_key, &native_command)?;
        put(&mut batch, command_key(OPERATION, &command)?, &value)?;
        put(&mut batch, current_key(NATIVE, &native_command)?, &command)?;
        self.commit(batch)?;
        Ok((value, true))
    }
    pub(crate) fn pndr_workflow_confirm_contribution(
        &mut self,
        command: [u8; 16],
        approval: &ContributionApproval,
        native_command: Id,
        view: Option<&mut cec_abci::incremental::VerifiedIncremental>,
    ) -> Result<(WorkflowOperation, bool)> {
        self.ensure_committed()?;
        let budgeted = match view.as_deref() {
            Some(view) => self.pndr_contribution_scope(view)?,
            #[cfg(test)]
            None => false, // Historical component DATA without an owning native view.
            #[cfg(not(test))]
            None => return Err(WalletError::RecoveryGuarded),
        };
        let value = WorkflowOperation {
            request_association: None,
            command,
            native_command,
            intent: WorkflowIntent::Contribution(approval.clone()),
        };
        self.check_workflow_operation(&value)?;
        if let Some(old) = self.pndr_workflow_operation(&command)? {
            return if old == value {
                if budgeted {
                    self.pndr_require_budgeted_original(&old)?;
                }
                Ok((old, false))
            } else {
                Err(WalletError::Request)
            };
        }
        if self
            .engine
            .read(command_key(CREATION, &command)?.as_bytes())?
            .is_some()
            || self
                .engine
                .read(current_key(NATIVE, &native_command)?.as_bytes())?
                .is_some()
        {
            return Err(WalletError::Request);
        }
        let budget = if budgeted {
            Some(self.pndr_budget_original(view.ok_or(WalletError::RecoveryGuarded)?, &value)?)
        } else {
            None
        };
        let mut batch = self.batch();
        if let Some(budget) = &budget {
            Self::pndr_add_budgeted_original(&mut batch, budget)?;
        }
        put(&mut batch, command_key(OPERATION, &command)?, &value)?;
        put(&mut batch, current_key(NATIVE, &native_command)?, &command)?;
        self.commit(batch)?;
        Ok((value, true))
    }
    pub(crate) fn pndr_workflow_confirm_swap(
        &mut self,
        command: [u8; 16],
        approval: &crate::swap_owner::SwapApproval,
        native_command: Id,
        funding: Option<&super::swap_owner_store::PreparedSwapFunding>,
    ) -> Result<(WorkflowOperation, bool)> {
        self.ensure_committed()?;
        let value = WorkflowOperation {
            request_association: None,
            command,
            native_command,
            intent: WorkflowIntent::Swap(approval.clone()),
        };
        self.check_workflow_operation(&value)?;
        if funding.is_none() {
            self.swap_trade(&approval.trade)?;
        }
        if let Some(old) = self.pndr_workflow_operation(&command)? {
            if funding.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            return if old == value {
                Ok((old, false))
            } else {
                Err(WalletError::Request)
            };
        }
        if self
            .engine
            .read(command_key(CREATION, &command)?.as_bytes())?
            .is_some()
            || self
                .engine
                .read(current_key(NATIVE, &native_command)?.as_bytes())?
                .is_some()
        {
            return Err(WalletError::Request);
        }
        let mut batch = self.batch();
        match funding {
            Some(funding) if approval.branch == 1 && approval.reviewed_inputs.is_some() => {
                funding.stage(&mut batch, native_command, approval.trade)?;
            }
            None if approval.branch != 1 || approval.reviewed_inputs.is_none() => {}
            _ => return Err(WalletError::RecoveryGuarded),
        }
        put(&mut batch, command_key(OPERATION, &command)?, &value)?;
        put(&mut batch, current_key(NATIVE, &native_command)?, &command)?;
        self.commit(batch)?;
        Ok((value, true))
    }
    fn workflow_request_identity(&mut self, identity: &Id) -> Result<Option<WorkflowRequest>> {
        let value: Option<WorkflowRequest> =
            self.optional(current_key(REQUEST, identity)?.as_bytes())?;
        if let Some(value) = &value {
            if value.identity != *identity {
                return Err(WalletError::Artifact);
            }
            self.check_workflow_request(value)?;
            self.check_workflow_retained(value)?;
        }
        Ok(value)
    }
    fn workflow_request_index(&mut self, request_id: &Id) -> Result<Option<RequestIndex>> {
        let value: Option<RequestIndex> =
            self.optional(current_key(REQUEST_IDS, request_id)?.as_bytes())?;
        if let Some(value) = &value {
            if value.request_id != *request_id
                || value.identities.is_empty()
                || value.identities.len() > 128
                || value.identities.windows(2).any(|w| w[0] >= w[1])
            {
                return Err(WalletError::Artifact);
            }
            self.check_workflow_retained(value)?;
        }
        Ok(value)
    }
    pub(crate) fn pndr_workflow_request(
        &mut self,
        request_id: &Id,
    ) -> Result<Option<WorkflowRequest>> {
        self.ensure_committed()?;
        let Some(index) = self.workflow_request_index(request_id)? else {
            return Ok(None);
        };
        if index.identities.len() != 1 {
            return Err(WalletError::Request);
        }
        let value = self
            .workflow_request_identity(&index.identities[0])?
            .ok_or(WalletError::Artifact)?;
        if value.parsed()?.body().request_id != *request_id {
            return Err(WalletError::Artifact);
        }
        Ok(Some(value))
    }
    fn workflow_request_for_quote(&mut self, quote: &Quote) -> Result<WorkflowPaymentRequest> {
        let id: Id = hex::decode(quote.request_id.as_ref().ok_or(WalletError::Request)?)
            .map_err(|_| WalletError::Request)?
            .try_into().map_err(|_| WalletError::Request)?;
        let index = self.workflow_request_index(&id)?.ok_or(WalletError::Request)?;
        let root = quote.legs.first().filter(|_| quote.legs.len() == 1)
            .ok_or(WalletError::Request)?.payment.root_hex.as_str();
        let mut found = None;
        for identity in index.identities {
            let request = self.payment_request_identity(&identity)?;
            let terms = request.terms()?;
            if terms.request_id != id { return Err(WalletError::Artifact); }
            if hex::encode(terms.requester.contact_exchange_bytes()) == root {
                if found.is_some() { return Err(WalletError::Request); }
                request.matches_quote(quote)?;
                found = Some(request);
            }
        }
        found.ok_or(WalletError::Request)
    }

    fn workflow_plan_request(
        &mut self,
        request: &SignedPaymentRequest,
        batch: &mut Batch,
        creation_command: Option<[u8; 16]>,
    ) -> Result<(WorkflowRequest, bool)> {
        let value = WorkflowRequest {
            identity: request_identity(request),
            creation_command,
            signed: request.encode().map_err(|_| WalletError::Request)?.to_vec(),
            disposition: RequestDisposition::Pending,
        };
        self.check_workflow_request(&value)?;
        if let Some(mut old) = self.workflow_request_identity(&value.identity)? {
            if !request
                .check_duplicate(&old.parsed()?)
                .map_err(|_| WalletError::Request)?
            {
                return Err(WalletError::Request);
            }
            if let Some(command) = creation_command {
                match old.creation_command {
                    Some(existing) if existing != command => return Err(WalletError::Request),
                    None => {
                        old.creation_command = Some(command);
                        put(batch, current_key(REQUEST, &old.identity)?, &old)?;
                        return Ok((old, true));
                    }
                    _ => (),
                }
            }
            return Ok((old, false));
        }
        let request_id = request.body().request_id;
        let mut index = self
            .workflow_request_index(&request_id)?
            .unwrap_or(RequestIndex {
                request_id,
                identities: Vec::new(),
            });
        if index.identities.len() >= 128 {
            return Err(WalletError::Limit);
        }
        index.identities.push(value.identity);
        index.identities.sort_unstable();
        put(batch, current_key(REQUEST, &value.identity)?, &value)?;
        put(batch, current_key(REQUEST_IDS, &request_id)?, &index)?;
        Ok((value, true))
    }
    /// Call only after actor-side intended-payer and current-validity checks.
    /// Import itself cannot reserve inputs or approve the request.
    pub(crate) fn pndr_workflow_receive_request(
        &mut self,
        request: &SignedPaymentRequest,
    ) -> Result<(WorkflowRequest, bool)> {
        self.ensure_committed()?;
        let mut batch = self.batch();
        let (value, fresh) = self.workflow_plan_request(request, &mut batch, None)?;
        if fresh {
            self.commit(batch)?;
        }
        Ok((value, fresh))
    }
    fn workflow_creation(&mut self, command: &[u8; 16]) -> Result<Option<RequestCreation>> {
        let value: Option<RequestCreation> =
            self.optional(command_key(CREATION, command)?.as_bytes())?;
        if let Some(value) = &value {
            if value.command != *command {
                return Err(WalletError::Artifact);
            }
            self.check_workflow_retained(value)?;
            let body = PaymentRequestBody::parse(&value.body).map_err(|_| WalletError::Artifact)?;
            if body.context != self.workflow_context()? {
                return Err(WalletError::Network);
            }
        }
        Ok(value)
    }
    /// Persist the unsigned random-ID body before invoking any request signer.
    /// On reconnect only the original user payload is compared; the first random
    /// ID, issuance time and selected receiving bundle remain unchanged.
    pub(crate) fn pndr_workflow_begin_request(
        &mut self,
        command: [u8; 16],
        body: &PaymentRequestBody,
    ) -> Result<(PaymentRequestBody, bool)> {
        self.ensure_committed()?;
        let encoded = body.encode().map_err(|_| WalletError::Request)?;
        if body.context != self.workflow_context()? {
            return Err(WalletError::Network);
        }
        if self.pndr_workflow_operation(&command)?.is_some() {
            return Err(WalletError::Request);
        }
        if let Some(old) = self.workflow_creation(&command)? {
            let old = PaymentRequestBody::parse(&old.body).map_err(|_| WalletError::Artifact)?;
            if old.intended_payer != body.intended_payer
                || old.asset != body.asset
                || old.amount != body.amount
                || old.memo != body.memo
                || old.expires_at != body.expires_at
                || old.requester != body.requester
                || old.context != body.context
            {
                return Err(WalletError::Request);
            }
            return Ok((old, false));
        }
        let value = RequestCreation {
            command,
            body: encoded.to_vec(),
        };
        let mut batch = self.batch();
        put(&mut batch, command_key(CREATION, &command)?, &value)?;
        self.commit(batch)?;
        Ok((body.clone(), true))
    }
    pub(crate) fn pndr_workflow_request_draft(
        &mut self,
        command: &[u8; 16],
    ) -> Result<Option<PaymentRequestBody>> {
        self.ensure_committed()?;
        self.workflow_creation(command)?
            .map(|value| PaymentRequestBody::parse(&value.body).map_err(|_| WalletError::Artifact))
            .transpose()
    }
    /// Pins the first signed bytes, requiring the already committed draft.
    pub(crate) fn pndr_workflow_create_request(
        &mut self,
        command: [u8; 16],
        request: &SignedPaymentRequest,
    ) -> Result<(WorkflowRequest, bool)> {
        self.ensure_committed()?;
        let draft = self
            .workflow_creation(&command)?
            .ok_or(WalletError::Request)?;
        if request
            .body()
            .encode()
            .map_err(|_| WalletError::Request)?
            .as_slice()
            != draft.body
        {
            return Err(WalletError::Request);
        }
        let mut batch = self.batch();
        let (value, fresh) = self.workflow_plan_request(request, &mut batch, Some(command))?;
        if fresh {
            self.commit(batch)?;
        }
        Ok((value, fresh))
    }
    pub(crate) fn pndr_workflow_created_request(
        &mut self,
        command: &[u8; 16],
    ) -> Result<Option<WorkflowRequest>> {
        self.ensure_committed()?;
        let Some(value) = self.workflow_creation(command)? else {
            return Ok(None);
        };
        // Canonical body parsing does not authenticate a signer. It is sufficient
        // only to locate a signed row which independently verifies its signature.
        let mut bytes = value.body.clone();
        bytes.extend_from_slice(&[0; 64]);
        let unsigned = SignedPaymentRequest::parse(&bytes).map_err(|_| WalletError::Artifact)?;
        let request = self.workflow_request_identity(&request_identity(&unsigned))?;
        if let Some(request) = &request {
            if request.creation_command != Some(*command) {
                return Err(WalletError::Artifact);
            }
            if request
                .parsed()?
                .body()
                .encode()
                .map_err(|_| WalletError::Artifact)?
                .as_slice()
                != value.body
            {
                return Err(WalletError::Artifact);
            }
        }
        Ok(request)
    }
    pub(crate) fn pndr_workflow_request_envelope(
        &mut self,
        command: [u8; 16],
        bytes: &[u8],
    ) -> Result<Vec<u8>> {
        self.ensure_committed()?;
        if bytes.is_empty()
            || bytes.len() > 8192
            || self.pndr_workflow_created_request(&command)?.is_none()
        {
            return Err(WalletError::Request);
        }
        if let Some(old) = self.pndr_workflow_retained_request_envelope(&command)? {
            if old != bytes {
                return Err(WalletError::Request);
            }
            return Ok(old);
        }
        let value = RequestEnvelope {
            command,
            bytes: bytes.to_vec(),
        };
        let mut batch = self.batch();
        put(&mut batch, command_key(ENVELOPE, &command)?, &value)?;
        self.commit(batch)?;
        Ok(value.bytes)
    }
    pub(crate) fn pndr_workflow_retained_request_envelope(
        &mut self,
        command: &[u8; 16],
    ) -> Result<Option<Vec<u8>>> {
        self.ensure_committed()?;
        let value: Option<RequestEnvelope> =
            self.optional(command_key(ENVELOPE, command)?.as_bytes())?;
        let Some(value) = value else {
            return Ok(None);
        };
        if value.command != *command || value.bytes.is_empty() || value.bytes.len() > 8192 {
            return Err(WalletError::Artifact);
        }
        self.check_workflow_retained(&value)?;
        if self.pndr_workflow_created_request(command)?.is_none() {
            return Err(WalletError::Artifact);
        }
        Ok(Some(value.bytes))
    }
    pub(crate) fn pndr_workflow_dismiss_request(&mut self, request_id: &Id) -> Result<()> {
        self.ensure_committed()?;
        let mut value = self
            .pndr_workflow_request(request_id)?
            .ok_or(WalletError::Request)?;
        match value.disposition {
            RequestDisposition::Approved { .. } => return Err(WalletError::Request),
            RequestDisposition::Dismissed => return Ok(()),
            RequestDisposition::Pending => (),
        }
        value.disposition = RequestDisposition::Dismissed;
        let mut batch = self.batch();
        put(&mut batch, current_key(REQUEST, &value.identity)?, &value)?;
        self.commit(batch)
    }
    pub(crate) fn pndr_workflow_reconciliation_page(
        &mut self,
        after: Option<[u8; 16]>,
        limit: u16,
    ) -> Result<Vec<WorkflowReconciliationData>> {
        self.ensure_committed()?;
        if limit == 0 || usize::from(limit) > PAGE {
            return Err(WalletError::Limit);
        }
        if !self.synchronizing()
            && let Some((frozen, context, wallet)) = self.engine.prepare_selected_send_audit()?
        {
            let selected = frozen.selection_hash();
            let generation = frozen.generation();
            let result = frozen.workflow_reconciliation_page(&context, wallet, after, limit);
            // A stale or uncertain selection takes precedence even when an
            // immutable row failed validation. No snapshot survives this call.
            self.engine
                .check_selected_send_audit(selected, generation, &context, wallet)?;
            return result;
        }
        self.workflow_reconciliation_rows(after, limit)
    }
    fn workflow_reconciliation_rows(
        &mut self,
        after: Option<[u8; 16]>,
        limit: u16,
    ) -> Result<Vec<WorkflowReconciliationData>> {
        self.pndr_workflow_operations(after, limit)?
            .into_iter()
            .map(|operation| {
                let pending_tx = match self.pndr_outbox(&operation.native_command)? {
                    Some(outbox)
                        if !self.state_data(&outbox.tx)?.is_some_and(|state| {
                            state.state == super::CurrentState::Checkpointed
                        }) =>
                    {
                        Some(outbox.tx)
                    }
                    _ => None,
                };
                Ok(WorkflowReconciliationData {
                    operation,
                    pending_tx,
                })
            })
            .collect()
    }
    pub(crate) fn pndr_workflow_operations(
        &mut self,
        after: Option<[u8; 16]>,
        limit: u16,
    ) -> Result<Vec<WorkflowOperation>> {
        self.pndr_workflow_operation_page(after, limit).map(|(rows, _)| rows)
    }
    pub(crate) fn pndr_workflow_operation_page(
        &mut self,
        after: Option<[u8; 16]>,
        limit: u16,
    ) -> Result<(Vec<WorkflowOperation>, bool)> {
        self.ensure_committed()?;
        if limit == 0 || usize::from(limit) > PAGE {
            return Err(WalletError::Limit);
        }
        let prefix = CurrentIndexKey::new(OPERATION)?;
        let mut lower = match after {
            Some(id) => command_key(OPERATION, &id)?.as_bytes().to_vec(),
            None => prefix.as_bytes().to_vec(),
        };
        if after.is_some() {
            lower.push(0);
        }
        let mut upper = prefix.as_bytes().to_vec();
        *upper.last_mut().ok_or(WalletError::Artifact)? += 1;
        let page = self.engine.range(
            Some(&lower),
            Some(&upper),
            None,
            usize::from(limit),
            indexed_store::MAX_PAGE_BYTES,
        )?;
        let mut values = Vec::with_capacity(page.rows.len());
        for (k, raw) in page.rows {
            let value: WorkflowOperation = decode(&raw)?;
            if k != command_key(OPERATION, &value.command)?.as_bytes() {
                return Err(WalletError::Artifact);
            }
            self.check_workflow_current_row(&value.command, &value)?;
            values.push(value);
        }
        Ok((values, page.next.is_some()))
    }
    fn workflow_protection_binding(&mut self, command: &Id) -> Result<(Id, Id)> {
        let outbox = self
            .pndr_outbox(command)?
            .ok_or(WalletError::UnknownOperation)?;
        let request = self
            .pndr_send_request(command)?
            .ok_or(WalletError::Artifact)?;
        let frames = self.pndr_frames(command)?.ok_or(WalletError::Artifact)?;
        let mut h = Sha256::new();
        h.update(b"CEC-PNDR-S25-IMMUTABLE-PROTECTION-BINDING\x01");
        h.update(command);
        for bytes in [encode(&request)?, encode(&outbox)?, encode(&frames)?] {
            h.update((bytes.len() as u64).to_be_bytes());
            h.update(bytes.as_slice());
        }
        Ok((Sha256::digest(&outbox.bytes).into(), h.finalize().into()))
    }
    /// Called only with the unforgeable result of genuine protection refresh.
    /// Records the first verified two-copy observation, never a paid/final flag.
    pub(crate) fn pndr_workflow_protected(
        &mut self,
        native_command: &Id,
        evidence: &crate::pndr_send_protection::CheckedProtection,
    ) -> Result<()> {
        self.ensure_committed()?;
        let obligation = evidence.obligation();
        let (candidate, immutable_state) = self.workflow_protection_binding(native_command)?;
        if obligation.command != *native_command
            || obligation.candidate != candidate
            || obligation.local_state != self.pndr_send_local_state(native_command)?
            || evidence.identity() == [0; 32]
            || evidence.identity()
                != obligation
                    .identity_for_capacity(evidence.pair().capacity)
                    .map_err(|_| WalletError::RecoveryGuarded)?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let request = self
            .pndr_send_request(native_command)?
            .ok_or(WalletError::Artifact)?;
        use crate::pndr_send_protection::{Role, Scope};
        let expected_contacts = request
            .legs
            .iter()
            .map(|leg| {
                let recipient = &leg.recipient;
                (
                    Scope::Recipient(recipient.recovery_locator),
                    recipient.directory,
                    recipient.arrangement,
                    recipient.receiving_policy,
                )
            })
            .chain(std::iter::once((
                Scope::Sender,
                request.sender_directory,
                request.sender_arrangement,
                request.sender_receiving_policy,
            )));
        for (scope, directory, arrangement, policy) in expected_contacts {
            let enrolled = evidence
                .authorized_contact_references(scope)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            if enrolled.directory != directory
                || enrolled.arrangement != arrangement
                || enrolled.policy != policy
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let frames = self
            .pndr_frames(native_command)?
            .ok_or(WalletError::Artifact)?;
        if obligation
            .nodes
            .iter()
            .filter(|n| matches!(n.role, Role::Note | Role::Escrow))
            .count()
            != frames.len()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let outbox = self
            .pndr_outbox(native_command)?
            .ok_or(WalletError::Artifact)?;
        if outbox.outputs.len() != frames.len() {
            return Err(WalletError::Artifact);
        }
        for (frame, output) in frames.iter().zip(&outbox.outputs) {
            let (scope, raw_context) = match output.role {
                1 | 3 => {
                    let recipient = &output
                        .leg
                        .and_then(|index| request.legs.get(index))
                        .ok_or(WalletError::Artifact)?
                        .recipient;
                    (
                        Scope::Recipient(recipient.recovery_locator),
                        &recipient.context,
                    )
                }
                2 => (Scope::Sender, &request.change_context),
                _ => return Err(WalletError::Artifact),
            };
            let context = cec_crypto::pndr_nd1::Context::decode(raw_context)
                .map_err(|_| WalletError::Artifact)?;
            let digest: Id = Sha256::digest(&frame.note).into();
            if obligation
                .nodes
                .iter()
                .filter(|n| {
                    n.scope == scope
                        && n.role
                            == if output.role == 3 {
                                Role::Escrow
                            } else {
                                Role::Note
                            }
                        && n.digest == digest
                        && n.length as usize == frame.note.len()
                        && n.generation == context.generation()
                })
                .count()
                != 1
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        if self.pndr_workflow_initial_protection(native_command)? {
            return Ok(());
        }
        let value = InitialProtection {
            command: *native_command,
            candidate,
            local_state: obligation.local_state,
            protection: evidence.identity(),
            immutable_state,
        };
        let mut batch = self.batch();
        put(&mut batch, current_key(PROTECTED, native_command)?, &value)?;
        self.commit(batch)
    }
    /// Current provider degradation does not erase this historical observation.
    /// Financial finality must still be independently verified by the actor.
    pub(crate) fn pndr_workflow_initial_protection(&mut self, native_command: &Id) -> Result<bool> {
        self.ensure_committed()?;
        let value: Option<InitialProtection> =
            self.optional(current_key(PROTECTED, native_command)?.as_bytes())?;
        let Some(value) = value else {
            return Ok(false);
        };
        if value.command != *native_command
            || value.local_state == [0; 32]
            || value.protection == [0; 32]
        {
            return Err(WalletError::Artifact);
        }
        self.check_workflow_retained(&value)?;
        let (candidate, immutable_state) = self.workflow_protection_binding(native_command)?;
        if value.candidate != candidate || value.immutable_state != immutable_state {
            return Err(WalletError::Artifact);
        }
        Ok(true)
    }
    fn check_workflow_upload(
        &mut self,
        command: &[u8; 16],
        raw: &[u8],
    ) -> Result<crate::pndr_request_mailbox::RetainedRequestUpload> {
        let upload = crate::pndr_request_mailbox::RetainedRequestUpload::from_retained(raw)
            .map_err(|_| WalletError::Artifact)?;
        let envelope = self
            .pndr_workflow_retained_request_envelope(command)?
            .ok_or(WalletError::Artifact)?;
        let request = self
            .pndr_workflow_created_request(command)?
            .ok_or(WalletError::Artifact)?
            .parsed()?;
        if upload.envelope() != envelope
            || raw[201..209] != request.body().expires_at.to_be_bytes()
            || (upload.has_ticket()
                && raw[UPLOAD_PREFIX + 1 + 10..UPLOAD_PREFIX + 1 + 42] != self.metadata.network)
        {
            return Err(WalletError::Artifact);
        }
        Ok(upload)
    }
    pub(crate) fn pndr_workflow_upload(&mut self, command: &[u8; 16]) -> Result<Option<Vec<u8>>> {
        self.ensure_committed()?;
        let value: Option<RequestTransportData> =
            self.optional(command_key(UPLOAD, command)?.as_bytes())?;
        let Some(value) = value else {
            return Ok(None);
        };
        if value.command != *command {
            return Err(WalletError::Artifact);
        }
        self.check_workflow_retained(&value)?;
        self.check_workflow_upload(command, &value.bytes)?;
        Ok(Some(value.bytes))
    }
    /// Only absent -> prepared -> exact ticket-bearing bytes is permitted.
    /// Neither retry nor reopen changes the original operation/object/envelope.
    pub(crate) fn pndr_workflow_save_upload(
        &mut self,
        command: [u8; 16],
        raw: &[u8],
    ) -> Result<()> {
        self.ensure_committed()?;
        let upload = self.check_workflow_upload(&command, raw)?;
        if let Some(old) = self.pndr_workflow_upload(&command)? {
            if old == raw {
                return Ok(());
            }
            let old_upload =
                crate::pndr_request_mailbox::RetainedRequestUpload::from_retained(&old)
                    .map_err(|_| WalletError::Artifact)?;
            if old_upload.has_ticket()
                || !upload.has_ticket()
                || old[..UPLOAD_PREFIX] != raw[..UPLOAD_PREFIX]
            {
                return Err(WalletError::Request);
            }
        } else if upload.has_ticket() {
            return Err(WalletError::Request);
        }
        let value = RequestTransportData {
            command,
            bytes: raw.to_vec(),
        };
        let mut batch = self.batch();
        put(&mut batch, command_key(UPLOAD, &command)?, &value)?;
        self.commit(batch)
    }
    fn check_workflow_receipt(&mut self, command: &[u8; 16], raw: &[u8]) -> Result<()> {
        let upload = self
            .pndr_workflow_upload(command)?
            .ok_or(WalletError::Artifact)?;
        let parsed = crate::pndr_request_mailbox::RetainedRequestUpload::from_retained(&upload)
            .map_err(|_| WalletError::Artifact)?;
        if !parsed.has_ticket()
            || raw.len() != 318
            || &raw[..10] != b"PNDRS09A\x01\x01"
            || raw[10..42] != self.metadata.network
            || raw[42..74] != upload[41..73]
            || raw[74..106] != upload[9..41]
            || raw[138..170] != upload[105..137]
            || raw[106..138] != upload[UPLOAD_PREFIX + 1 + 170..UPLOAD_PREFIX + 1 + 202]
            || raw[170..202] != upload[137..169]
            || raw[202..206] != 2048u32.to_be_bytes()
            || raw[206..238] != upload[169..201]
            || raw[246..254] != upload[UPLOAD_PREFIX + 1 + 298..UPLOAD_PREFIX + 1 + 306]
            || u64::from_be_bytes(
                raw[238..246]
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?,
            ) == 0
        {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
    pub(crate) fn pndr_workflow_receipt(&mut self, command: &[u8; 16]) -> Result<Option<Vec<u8>>> {
        self.ensure_committed()?;
        let value: Option<RequestTransportData> =
            self.optional(command_key(STORED_RECEIPT, command)?.as_bytes())?;
        let Some(value) = value else {
            return Ok(None);
        };
        if value.command != *command {
            return Err(WalletError::Artifact);
        }
        self.check_workflow_retained(&value)?;
        self.check_workflow_receipt(command, &value.bytes)?;
        Ok(Some(value.bytes))
    }
    /// New receipt bytes require the genuine mailbox wrapper's typed result.
    /// The persisted receipt proves only request storage, never payment/finality.
    pub(crate) fn pndr_workflow_save_receipt(
        &mut self,
        command: [u8; 16],
        receipt: &crate::pndr_request_mailbox::RequestStoredReceipt,
    ) -> Result<()> {
        self.ensure_committed()?;
        let raw = receipt.encoded();
        self.check_workflow_receipt(&command, raw)?;
        if let Some(old) = self.pndr_workflow_receipt(&command)? {
            return if old == raw {
                Ok(())
            } else {
                Err(WalletError::Request)
            };
        }
        let value = RequestTransportData {
            command,
            bytes: raw.to_vec(),
        };
        let mut batch = self.batch();
        put(&mut batch, command_key(STORED_RECEIPT, &command)?, &value)?;
        self.commit(batch)
    }
    fn check_workflow_discovery(&self, value: &RequestDiscoveryData) -> Result<()> {
        if value.network != self.metadata.network
            || value.count > 8
            || value.known.len() > 8
            || value.known.len() as u64 > value.count
            || value.known.windows(2).any(|w| w[0] >= w[1])
            || value.known.contains(&[0; 32])
            || value.tail == [0; 32]
            || [value.service, value.namespace, value.catalog, value.config].contains(&[0; 32])
        {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
    pub(crate) fn pndr_workflow_discovery(
        &mut self,
        binding: &crate::pndr_request_mailbox::RequestCatalogFloor,
    ) -> Result<Option<RequestDiscoveryData>> {
        self.ensure_committed()?;
        let id = discovery_id(binding);
        let value: Option<RequestDiscoveryData> =
            self.optional(current_key(DISCOVERY, &id)?.as_bytes())?;
        if let Some(value) = &value {
            self.check_workflow_discovery(value)?;
            if discovery_id(&value.floor()) != id {
                return Err(WalletError::Artifact);
            }
            self.check_workflow_retained(value)?;
        }
        Ok(value)
    }
    /// First commit every authenticated request; only then select the new
    /// catalog floor/known set. An interrupted intake repeats canonical dedup and
    /// can never skip a request due to a cursor committed ahead of its data.
    pub(crate) fn pndr_workflow_save_discovery(
        &mut self,
        floor: &crate::pndr_request_mailbox::RequestCatalogFloor,
        known: &[Id],
        requests: &[SignedPaymentRequest],
    ) -> Result<()> {
        self.ensure_committed()?;
        if requests.len() > 8 {
            return Err(WalletError::Limit);
        }
        let mut value = RequestDiscoveryData {
            network: floor.network,
            service: floor.service,
            namespace: floor.namespace,
            catalog: floor.catalog,
            config: floor.config,
            count: floor.count,
            tail: floor.tail,
            known: known.to_vec(),
        };
        value.known.sort_unstable();
        self.check_workflow_discovery(&value)?;
        let old = self.pndr_workflow_discovery(floor)?;
        let prior_known = old.as_ref().map_or(&[][..], |old| old.known.as_slice());
        let newly_known = value
            .known
            .iter()
            .filter(|id| !prior_known.contains(id))
            .count();
        if newly_known < requests.len() {
            return Err(WalletError::Request);
        }
        if let Some(old) = &old {
            if old.count > value.count
                || old.count == value.count && old.tail != value.tail
                || old.known.iter().any(|id| !value.known.contains(id))
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        for request in requests {
            self.pndr_workflow_receive_request(request)?;
        }
        if old.as_ref() == Some(&value) {
            return Ok(());
        }
        let mut batch = self.batch();
        put(
            &mut batch,
            current_key(DISCOVERY, &discovery_id(floor))?,
            &value,
        )?;
        self.commit(batch)
    }
    /// Paged full audit at the existing wallet audit boundary, never a sidecar.
    pub(crate) fn audit_pndr_workflow(&mut self) -> Result<()> {
        let head = self.joint_head()?;
        let wallet = head.wallet_identity().map_err(|_| WalletError::History)?;
        let context = head.expected_context().clone();
        self.audit_pndr_workflow_data(&context, wallet)
    }
    /// Read-only archive snapshots have no Joint writer. The caller verifies
    /// this identity/context against the actual prepared/rooted selection.
    pub(crate) fn audit_pndr_workflow_data(
        &mut self,
        expected: &cec_abci::joint_head::Context,
        wallet: Id,
    ) -> Result<()> {
        self.ensure_committed()?;
        self.check_workflow_audit_context(expected)?;
        self.audit_contribution_budget()?;
        let page = self.engine.prefix(
            CONTACT_TRANSFER_RECOVERY,
            None,
            2,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if page.next.is_some() || page.rows.len() > 1 {
            return Err(WalletError::Limit);
        }
        for (key_bytes, raw) in page.rows {
            let value: ContactTransferRecoveryConsumed = decode(&raw)?;
            let native = value.grant.base.binding.native_command;
            if key_bytes != key(CONTACT_TRANSFER_RECOVERY, &native)
                || self
                    .contact_recovery_data(&native, expected, wallet)?
                    .as_ref()
                    != Some(&value)
            {
                return Err(WalletError::History);
            }
        }
        for kind in [
            CONTACT,
            CONTACT_ACCEPTANCE,
            OPERATION,
            REQUEST,
            REQUEST_IDS,
            NATIVE,
            CREATION,
            fixed_requests::FIXED_DISPATCH,
            ENVELOPE,
            PROTECTED,
            UPLOAD,
            STORED_RECEIPT,
            DISCOVERY,
            PROOF_DISPATCH,
            OWNER_RECOVERY,
            CONTACT_TRANSFER_RECOVERY_STATE,
        ] {
            let prefix = CurrentIndexKey::new(kind)?;
            let mut cursor = None;
            loop {
                let page = self.engine.prefix(
                    prefix.as_bytes(),
                    cursor.as_ref(),
                    PAGE,
                    indexed_store::MAX_PAGE_BYTES,
                )?;
                for (k, raw) in page.rows {
                    if kind == CONTACT {
                        let value: TrustedContact = decode(&raw)?;
                        if k != current_key(CONTACT, &value.root)?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                        self.pndr_workflow_contact(&value.root)?
                            .ok_or(WalletError::Artifact)?;
                    } else if kind == CONTACT_ACCEPTANCE {
                        let value: TrustedContact = decode(&raw)?;
                        let id = value
                            .exact
                            .as_ref()
                            .ok_or(WalletError::Artifact)?
                            .request_id;
                        if k != current_key(CONTACT_ACCEPTANCE, &id)?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                        self.pndr_workflow_acceptance(&id)?
                            .ok_or(WalletError::Artifact)?;
                    } else if kind == OPERATION {
                        let value: WorkflowOperation = decode(&raw)?;
                        if k != command_key(OPERATION, &value.command)?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                        self.pndr_workflow_operation(&value.command)?
                            .ok_or(WalletError::Artifact)?;
                    } else if kind == REQUEST {
                        let value: WorkflowRequest = decode(&raw)?;
                        if k != current_key(REQUEST, &value.identity)?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                        if value.signed.starts_with(b"PNDRS25R\x03") {
                            let fixed: WorkflowFixedRequest = decode(&raw)?;
                            self.audit_fixed_request(&fixed)?;
                            continue;
                        }
                        let request = self.check_workflow_request(&value)?;
                        self.check_workflow_retained(&value)?;
                        let index = self
                            .workflow_request_index(&request.body().request_id)?
                            .ok_or(WalletError::Artifact)?;
                        if !index.identities.contains(&value.identity) {
                            return Err(WalletError::Artifact);
                        }
                        if let Some(command) = value.creation_command {
                            let created = self
                                .pndr_workflow_created_request(&command)?
                                .ok_or(WalletError::Artifact)?;
                            if created.identity != value.identity {
                                return Err(WalletError::Artifact);
                            }
                        }
                        if let RequestDisposition::Approved { command } = value.disposition {
                            let operation = self
                                .pndr_workflow_operation(&command)?
                                .ok_or(WalletError::Artifact)?;
                            request_matches_quote(&value, operation.payment_quote()?)?;
                        }
                    } else if kind == REQUEST_IDS {
                        let value: RequestIndex = decode(&raw)?;
                        if k != current_key(REQUEST_IDS, &value.request_id)?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                        self.workflow_request_index(&value.request_id)?
                            .ok_or(WalletError::Artifact)?;
                        for id in value.identities {
                            let bytes = self
                                .engine
                                .read(current_key(REQUEST, &id)?.as_bytes())?
                                .ok_or(WalletError::Artifact)?;
                            let row: WorkflowRequest = decode(&bytes)?;
                            if row.signed.starts_with(b"PNDRS25R\x03") {
                                let fixed: WorkflowFixedRequest = decode(&bytes)?;
                                self.audit_fixed_request(&fixed)?;
                                if fixed.parsed()?.body().request_id != value.request_id {
                                    return Err(WalletError::Artifact);
                                }
                            } else {
                                let request = self
                                    .workflow_request_identity(&id)?
                                    .ok_or(WalletError::Artifact)?;
                                if request.parsed()?.body().request_id != value.request_id {
                                    return Err(WalletError::Artifact);
                                }
                            }
                        }
                    } else if kind == NATIVE {
                        let command: [u8; 16] = decode(&raw)?;
                        self.check_workflow_retained(&command)?;
                        let operation = self
                            .pndr_workflow_operation(&command)?
                            .ok_or(WalletError::Artifact)?;
                        if k != current_key(NATIVE, &operation.native_command)?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                    } else if kind == CREATION {
                        let value: RequestCreation = decode(&raw)?;
                        if k != command_key(CREATION, &value.command)?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                        if value.body.starts_with(b"PNDRS25R\x03") {
                            self.pndr_workflow_fixed_request_draft(&value.command)?
                                .ok_or(WalletError::Artifact)?;
                            self.pndr_workflow_created_fixed_request(&value.command)?;
                        } else {
                            self.workflow_creation(&value.command)?
                                .ok_or(WalletError::Artifact)?;
                            self.pndr_workflow_created_request(&value.command)?;
                        }
                        if self.pndr_workflow_operation(&value.command)?.is_some() {
                            return Err(WalletError::Artifact);
                        }
                    } else if kind == fixed_requests::FIXED_DISPATCH {
                        self.audit_fixed_dispatch(&k, &raw)?;
                    } else if kind == UPLOAD || kind == STORED_RECEIPT {
                        let value: RequestTransportData = decode(&raw)?;
                        if k != command_key(kind, &value.command)?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                        if kind == UPLOAD {
                            self.pndr_workflow_upload(&value.command)?
                                .ok_or(WalletError::Artifact)?;
                        } else {
                            self.pndr_workflow_receipt(&value.command)?
                                .ok_or(WalletError::Artifact)?;
                        }
                    } else if kind == DISCOVERY {
                        let value: RequestDiscoveryData = decode(&raw)?;
                        if k != current_key(DISCOVERY, &discovery_id(&value.floor()))?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                        self.pndr_workflow_discovery(&value.floor())?
                            .ok_or(WalletError::Artifact)?;
                    } else if kind == PROOF_DISPATCH {
                        let value: ProofDispatch = decode(&raw)?;
                        if k != current_key(PROOF_DISPATCH, &value.native_command)?.as_bytes()
                            || !self.pndr_workflow_proof_dispatched(&value.native_command)?
                        {
                            return Err(WalletError::Artifact);
                        }
                    } else if kind == CONTACT_TRANSFER_RECOVERY_STATE {
                        let value: ContactTransferRecoveryConsumed = decode(&raw)?;
                        let native = value.grant.base.binding.native_command;
                        if k != current_key(CONTACT_TRANSFER_RECOVERY_STATE, &native)?.as_bytes()
                            || self
                                .contact_recovery_data(&native, expected, wallet)?
                                .as_ref()
                                != Some(&value)
                        {
                            return Err(WalletError::History);
                        }
                    } else if kind == OWNER_RECOVERY {
                        let value: OwnerRecoveryConsumed = decode(&raw)?;
                        let native = value.grant.binding.native_command;
                        if k != current_key(OWNER_RECOVERY, &native)?.as_bytes()
                            || self
                                .owner_recovery_consumed_data(&native, expected, wallet)?
                                .is_none()
                        {
                            return Err(WalletError::Artifact);
                        }
                    } else if kind == PROTECTED {
                        let value: InitialProtection = decode(&raw)?;
                        if k != current_key(PROTECTED, &value.command)?.as_bytes()
                            || !self.pndr_workflow_initial_protection(&value.command)?
                        {
                            return Err(WalletError::Artifact);
                        }
                    } else {
                        let value: RequestEnvelope = decode(&raw)?;
                        if k != command_key(ENVELOPE, &value.command)?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                        self.pndr_workflow_retained_request_envelope(&value.command)?
                            .ok_or(WalletError::Artifact)?;
                    }
                }
                cursor = page.next;
                if cursor.is_none() {
                    break;
                }
            }
        }
        let recoveries =
            self.engine
                .prefix(SWAP_CLAIM_RECOVERY, None, 65, indexed_store::MAX_PAGE_BYTES)?;
        let states = self.engine.prefix(
            CurrentIndexKey::new(SWAP_CLAIM_RECOVERY_STATE)?.as_bytes(),
            None,
            65,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if recoveries.next.is_some()
            || states.next.is_some()
            || recoveries.rows.len() > 64
            || recoveries.rows.len() != states.rows.len()
        {
            return Err(WalletError::History);
        }
        let mut ids = std::collections::BTreeSet::new();
        for (k, raw) in recoveries.rows {
            let row: SwapClaimRecoveryConsumed = decode(&raw)?;
            let native = row.grant.base.binding.native_command;
            if k != key(SWAP_CLAIM_RECOVERY, &native)
                || row.grant.completion.authority.wallet != wallet
                || !ids.insert(native)
                || self.pndr_swap_claim_recovery_original(&native)?.is_none()
            {
                return Err(WalletError::History);
            }
        }
        for (k, raw) in states.rows {
            let state: SwapClaimRecoveryState = decode(&raw)?;
            let native = ids
                .iter()
                .find(|native| {
                    current_key(SWAP_CLAIM_RECOVERY_STATE, native)
                        .is_ok_and(|key| key.as_bytes() == k)
                })
                .copied()
                .ok_or(WalletError::History)?;
            if self
                .pndr_swap_claim_recovery_original(&native)?
                .as_ref()
                .map(|(_, current)| current)
                != Some(&state)
            {
                return Err(WalletError::History);
            }
            ids.remove(&native);
        }
        let reissues =
            self.engine
                .prefix(SWAP_CLAIM_REISSUE, None, 65, indexed_store::MAX_PAGE_BYTES)?;
        let reissue_states = self.engine.prefix(
            CurrentIndexKey::new(SWAP_CLAIM_REISSUE_STATE)?.as_bytes(),
            None,
            65,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if reissues.next.is_some()
            || reissue_states.next.is_some()
            || reissues.rows.len() > 64
            || reissues.rows.len() != reissue_states.rows.len()
        {
            return Err(WalletError::History);
        }
        let mut reissued = std::collections::BTreeSet::new();
        for (k, raw) in reissues.rows {
            let row: SwapClaimRecoveryReissue = decode(&raw)?;
            let native = row.consumed.grant.base.binding.native_command;
            if k != key(SWAP_CLAIM_REISSUE, &native)
                || row.consumed.grant.completion.authority.wallet != wallet
                || !reissued.insert(native)
                || self.pndr_swap_claim_recovery_reissue(&native)?.is_none()
            {
                return Err(WalletError::History);
            }
        }
        for (k, raw) in reissue_states.rows {
            let state: SwapClaimRecoveryState = decode(&raw)?;
            let native = reissued
                .iter()
                .find(|native| {
                    current_key(SWAP_CLAIM_REISSUE_STATE, native)
                        .is_ok_and(|key| key.as_bytes() == k)
                })
                .copied()
                .ok_or(WalletError::History)?;
            if self
                .pndr_swap_claim_recovery_reissue(&native)?
                .as_ref()
                .map(|(_, current)| current)
                != Some(&state)
            {
                return Err(WalletError::History);
            }
            reissued.remove(&native);
        }

        let reissues = self.engine.prefix(
            SWAP_CLAIM_UNKNOWN_REISSUE,
            None,
            65,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        let reissue_states = self.engine.prefix(
            CurrentIndexKey::new(SWAP_CLAIM_UNKNOWN_REISSUE_STATE)?.as_bytes(),
            None,
            65,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if reissues.next.is_some()
            || reissue_states.next.is_some()
            || reissues.rows.len() > 64
            || reissues.rows.len() != reissue_states.rows.len()
        {
            return Err(WalletError::History);
        }
        let mut reissued = std::collections::BTreeSet::new();
        for (k, raw) in reissues.rows {
            let row: SwapClaimRecoveryUnknownReissue = decode(&raw)?;
            let native = row.consumed.grant.base.binding.native_command;
            if k != key(SWAP_CLAIM_UNKNOWN_REISSUE, &native)
                || row.consumed.grant.completion.authority.wallet != wallet
                || !reissued.insert(native)
                || self
                    .pndr_swap_claim_recovery_unknown_reissue(&native)?
                    .is_none()
            {
                return Err(WalletError::History);
            }
        }
        for (k, raw) in reissue_states.rows {
            let state: SwapClaimRecoveryState = decode(&raw)?;
            let native = reissued
                .iter()
                .find(|native| {
                    current_key(SWAP_CLAIM_UNKNOWN_REISSUE_STATE, native)
                        .is_ok_and(|key| key.as_bytes() == k)
                })
                .copied()
                .ok_or(WalletError::History)?;
            if self
                .pndr_swap_claim_recovery_unknown_reissue(&native)?
                .as_ref()
                .map(|(_, current)| current)
                != Some(&state)
            {
                return Err(WalletError::History);
            }
            reissued.remove(&native);
        }

        let reissues = self.engine.prefix(
            SWAP_CLAIM_UNIT4_REISSUE,
            None,
            65,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        let reissue_states = self.engine.prefix(
            CurrentIndexKey::new(SWAP_CLAIM_UNIT4_REISSUE_STATE)?.as_bytes(),
            None,
            65,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if reissues.next.is_some()
            || reissue_states.next.is_some()
            || reissues.rows.len() > 64
            || reissues.rows.len() != reissue_states.rows.len()
        {
            return Err(WalletError::History);
        }
        let mut reissued = std::collections::BTreeSet::new();
        for (k, raw) in reissues.rows {
            let row: SwapClaimRecoveryUnit4Reissue = decode(&raw)?;
            let native = row.consumed.grant.base.binding.native_command;
            if k != key(SWAP_CLAIM_UNIT4_REISSUE, &native)
                || row.consumed.grant.completion.authority.wallet != wallet
                || !reissued.insert(native)
                || self
                    .pndr_swap_claim_recovery_unit4_reissue(&native)?
                    .is_none()
            {
                return Err(WalletError::History);
            }
        }
        for (k, raw) in reissue_states.rows {
            let state: SwapClaimRecoveryState = decode(&raw)?;
            let native = reissued
                .iter()
                .find(|native| {
                    current_key(SWAP_CLAIM_UNIT4_REISSUE_STATE, native)
                        .is_ok_and(|key| key.as_bytes() == k)
                })
                .copied()
                .ok_or(WalletError::History)?;
            if self
                .pndr_swap_claim_recovery_unit4_reissue(&native)?
                .as_ref()
                .map(|(_, current)| current)
                != Some(&state)
            {
                return Err(WalletError::History);
            }
            reissued.remove(&native);
        }

        self.audit_swap_retained_completions()?;
        Ok(())
    }
}

/// One immutable page, preserving all ordinary operation/outbox/state joins.
pub(crate) fn workflow_reconciliation_page_data(
    reader: crate::indexed_store::IndexedStore,
    context: &cec_abci::joint_head::Context,
    after: Option<[u8; 16]>,
    limit: u16,
) -> Result<Vec<WorkflowReconciliationData>> {
    let mut data = crate::wallet_store::pndr_recovery::retained_projection_store(reader)?;
    data.check_workflow_audit_context(context)?;
    data.workflow_reconciliation_rows(after, limit)
}

/// Immutable DATA for one SwapClaim permit check, never live authority or a cache.
pub(crate) fn check_swap_claim_recovery_permit_data(
    reader: crate::indexed_store::IndexedStore,
    context: &cec_abci::joint_head::Context,
    wallet: Id,
    permit: &OwnerRecoveryPermit,
    operation: &WorkflowOperation,
) -> Result<()> {
    match &permit.consumed {
        RecoveryConsumed::SwapClaim(row) if row.grant.completion.authority.wallet == wallet => {}
        _ => return Err(WalletError::RecoveryGuarded),
    }
    let mut data = crate::wallet_store::pndr_recovery::retained_projection_store(reader)?;
    data.check_workflow_audit_context(context)?;
    data.check_owner_recovery_permit_rows(permit, operation)
}

/// One immutable recovery DATA read; no clock, unsigned-work or permit check.
pub(crate) fn swap_claim_recovery_data(
    reader: crate::indexed_store::IndexedStore,
    context: &cec_abci::joint_head::Context,
    wallet: Id,
    native: &Id,
) -> Result<SwapClaimRecoveryData> {
    let mut data = crate::wallet_store::pndr_recovery::retained_projection_store(reader)?;
    data.check_workflow_audit_context(context)?;
    // Call raw rows, never the fresh-selected public wrapper recursively.
    data.swap_claim_recovery_data_rows(native, Some(wallet))
}

/// Binding DATA uses the exact captured live selection. Only the caller's
/// final identical-head check can return this observation to a live effect.
pub(crate) fn swap_claim_recovery_binding_data(
    reader: crate::indexed_store::IndexedStore,
    context: &cec_abci::joint_head::Context,
    wallet: Id,
    source_head: Id,
    command: [u8; 16],
    native: Id,
) -> Result<OwnerRecoveryBinding> {
    let mut data = crate::wallet_store::pndr_recovery::retained_projection_store(reader)?;
    data.check_workflow_audit_context(context)?;
    let preparation =
        data.swap_claim_recovery_binding_preparation_rows(command, native, context, wallet)?;
    Ok(OwnerRecoveryBinding {
        command,
        native_command: native,
        preparation,
        source_head,
    })
}

pub(crate) fn swap_retained_candidate_completion_data(
    reader: crate::indexed_store::IndexedStore,
    context: &cec_abci::joint_head::Context,
    wallet: Id,
    native: &Id,
) -> Result<Option<RetainedCandidateCompletion>> {
    let mut data = crate::wallet_store::pndr_recovery::retained_projection_store(reader)?;
    data.check_workflow_audit_context(context)?;
    let row = data.swap_retained_candidate_completion_rows(native)?;
    if row
        .as_ref()
        .is_some_and(|row| row.completion.authority.wallet != wallet)
    {
        return Err(WalletError::History);
    }
    Ok(row)
}

pub(crate) fn swap_protected_candidate_completion_data(
    reader: crate::indexed_store::IndexedStore,
    context: &cec_abci::joint_head::Context,
    wallet: Id,
    native: &Id,
) -> Result<Option<ProtectedCandidateCompletion>> {
    let mut data = crate::wallet_store::pndr_recovery::retained_projection_store(reader)?;
    data.check_workflow_audit_context(context)?;
    let row = data.swap_protected_candidate_completion_rows(native, None)?;
    if row
        .as_ref()
        .is_some_and(|row| row.completion.authority.wallet != wallet)
    {
        return Err(WalletError::History);
    }
    Ok(row)
}

pub(crate) fn swap_protected_readiness_completion_data(
    reader: crate::indexed_store::IndexedStore,
    context: &cec_abci::joint_head::Context,
    wallet: Id,
    native: &Id,
) -> Result<Option<ProtectedReadinessCompletion>> {
    let mut data = crate::wallet_store::pndr_recovery::retained_projection_store(reader)?;
    data.check_workflow_audit_context(context)?;
    let row = data.swap_protected_readiness_completion_rows(native, None)?;
    if row
        .as_ref()
        .is_some_and(|row| row.completion.authority.wallet != wallet)
    {
        return Err(WalletError::History);
    }
    Ok(row)
}

pub(crate) fn swap_protected_release_completion_data(
    reader: crate::indexed_store::IndexedStore,
    context: &cec_abci::joint_head::Context,
    wallet: Id,
    native: &Id,
) -> Result<Option<ProtectedReleaseCompletion>> {
    let mut data = crate::wallet_store::pndr_recovery::retained_projection_store(reader)?;
    data.check_workflow_audit_context(context)?;
    let row = data.swap_protected_release_completion_rows(native, None)?;
    if row
        .as_ref()
        .is_some_and(|row| row.completion.authority.wallet != wallet)
    {
        return Err(WalletError::History);
    }
    Ok(row)
}

pub(crate) fn swap_protected_handover_completion_data(
    reader: crate::indexed_store::IndexedStore,
    context: &cec_abci::joint_head::Context,
    wallet: Id,
    native: &Id,
) -> Result<Option<ProtectedHandoverCompletion>> {
    let mut data = crate::wallet_store::pndr_recovery::retained_projection_store(reader)?;
    data.check_workflow_audit_context(context)?;
    let row = data.swap_protected_handover_completion_rows(native, None)?;
    if row
        .as_ref()
        .is_some_and(|row| row.completion.authority.wallet != wallet)
    {
        return Err(WalletError::History);
    }
    Ok(row)
}

pub(crate) fn swap_operational_completion_data(
    reader: crate::indexed_store::IndexedStore,
    context: &cec_abci::joint_head::Context,
    wallet: Id,
    native: &Id,
) -> Result<Option<OperationalClaimCompletion>> {
    let mut data = crate::wallet_store::pndr_recovery::retained_projection_store(reader)?;
    data.check_workflow_audit_context(context)?;
    let row = data.swap_operational_completion_rows(native, None, None)?;
    if row
        .as_ref()
        .is_some_and(|row| row.completion.authority.wallet != wallet)
    {
        return Err(WalletError::History);
    }
    Ok(row)
}

pub(crate) fn swap_operational_effect_data(
    reader: crate::indexed_store::IndexedStore,
    context: &cec_abci::joint_head::Context,
    wallet: Id,
    native: &Id,
) -> Result<(
    Option<OperationalClaimCompletion>,
    Option<OperationalEffectLease>,
    Option<OperationalEffectLease>,
    Option<OperationalEffectLease>,
    Option<OperationalEffectLease>,
    Vec<OperationalEffectLease>,
)> {
    let mut data = crate::wallet_store::pndr_recovery::retained_projection_store(reader)?;
    data.check_workflow_audit_context(context)?;
    let base = data.swap_operational_completion_rows(native, None, None)?;
    let lease = data.swap_operational_effect_lease_rows(native, base.as_ref())?;
    let run3 =
        data.swap_operational_effect_lease_run3_rows(native, base.as_ref(), lease.as_ref())?;
    let run4 =
        data.swap_operational_effect_lease_run4_rows(native, base.as_ref(), lease.as_ref())?;
    let run5 = data.swap_operational_effect_lease_run5_rows(
        native,
        base.as_ref(),
        lease.as_ref(),
        run4.as_ref(),
    )?;
    if base
        .as_ref()
        .is_some_and(|r| r.completion.authority.wallet != wallet)
        || lease
            .as_ref()
            .is_some_and(|r| r.completion.authority.wallet != wallet)
        || run5
            .as_ref()
            .is_some_and(|r| r.completion.authority.wallet != wallet)
        || run4
            .as_ref()
            .is_some_and(|r| r.completion.authority.wallet != wallet)
        || run3
            .as_ref()
            .is_some_and(|r| r.completion.authority.wallet != wallet)
    {
        return Err(WalletError::History);
    }
    let further = data.swap_operational_further_rows(
        native,
        base.as_ref(),
        lease.as_ref(),
        run3.as_ref(),
        run4.as_ref(),
        run5.as_ref(),
    )?;
    if further
        .iter()
        .any(|r| r.completion.authority.wallet != wallet)
    {
        return Err(WalletError::History);
    }
    Ok((base, lease, run3, run4, run5, further))
}
fn check_unused_operational_marker() -> Result<()> {
    let path = std::path::Path::new(cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT)
        .join("swap-s08-operational-extension.used");
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(WalletError::RecoveryGuarded),
    }
}

#[cfg(test)]
pub(crate) fn retained_swap_reconciliation_data(
    reader: crate::indexed_store::IndexedStore,
    context: &cec_abci::joint_head::Context,
    wallet: Id,
    command: [u8; 16],
    native: Id,
    trade: Id,
    fee: Id,
) -> Result<RetainedSwapReconciliationData> {
    let mut data = crate::wallet_store::pndr_recovery::retained_projection_store(reader)?;
    data.check_workflow_audit_context(context)?;
    let result = data.retained_swap_reconciliation_rows(command, native, trade, fee)?;
    if result.child.consumed.grant.completion.authority.wallet != wallet {
        return Err(WalletError::History);
    }
    Ok(result)
}

fn check_unused_handover_marker(view: &cec_abci::incremental::VerifiedIncremental) -> Result<()> {
    if !view.network_descriptor().swaps_s08_local() {
        return Err(WalletError::RecoveryGuarded);
    }
    let path = std::path::Path::new(cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT)
        .join(crate::pndr_owner_backend::claim_continuation::S08_HANDOVER_PIN)
        .with_extension("used");
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(WalletError::RecoveryGuarded),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn admission_policy_survives_encrypted_plan_and_exact_owner_consent_join() {
        use crate::WalletAdmissionPolicy::{NoExpiration, ThroughHeight};
        // Genuine encrypted indexed DATA storage, deliberately no custody,
        // proof generation, signing, network or financial admission.
        let (old_directory, original, context, wallet) = recovery_audit_snapshot(true);
        let metadata = original.metadata.clone();
        drop(original);
        std::fs::remove_dir_all(old_directory).unwrap();
        let (_, mut operation, mut request, mut intent, _) = contact_scope_fixture();
        // The pure recovery-scope fixture omits membership DATA; the real
        // retained intent reader requires one path of the current exact shape.
        // This path is synthetic DATA, never cryptographic spending evidence.
        intent.witnesses = vec![WitnessData {
            position: 0,
            siblings: vec![[0; 32]; 32],
        }];
        assert_ne!(operation.command, request.local_command);
        let WorkflowIntent::Payment(quote) = &mut operation.intent else {
            unreachable!()
        };
        quote.network_hex = hex::encode(context.network);
        quote.config_hex = hex::encode(context.config);
        quote.profile_hex = hex::encode(context.profile);
        quote.genesis_hex = hex::encode(context.genesis);
        let legacy = serde_json::to_value(&request).unwrap();
        assert!(legacy.get("admission").is_none());
        let absent: super::super::pndr_send_store::SendRequestData =
            serde_json::from_value(legacy).unwrap();
        assert_eq!(
            crate::wallet_admission(absent.admission),
            cec_nam::operation::AdmissionPolicy::HistoricalNam2
        );
        let mut unknown = serde_json::to_value(&request).unwrap();
        unknown["admission"] = serde_json::json!({"policy":"unknown"});
        assert!(
            serde_json::from_value::<super::super::pndr_send_store::SendRequestData>(unknown)
                .is_err()
        );

        for selected in [ThroughHeight(7), NoExpiration] {
            let WorkflowIntent::Payment(quote) = &mut operation.intent else {
                unreachable!()
            };
            *quote = quote.clone().with_admission_policy(selected).unwrap();
            let approved_id = quote.quote_id.clone();
            request.admission = Some(selected);
            intent.receiver = request.intent_commitment().unwrap().to_vec();
            let approved_intent = intent.clone();
            for mutation in 0..6 {
                let mut changed_request = request.clone();
                let mut changed_operation = operation.clone();
                let mut changed_intent = approved_intent.clone();
                match mutation {
                    1 => changed_request.admission = Some(ThroughHeight(8)),
                    2 => changed_request.admission = None,
                    3 => {
                        let WorkflowIntent::Payment(q) = &mut changed_operation.intent else {
                            unreachable!()
                        };
                        q.genesis_hex = "ff".repeat(32);
                    }
                    4 => {
                        let WorkflowIntent::Payment(q) = &mut changed_operation.intent else {
                            unreachable!()
                        };
                        q.admission = Some(ThroughHeight(9));
                        changed_request.admission = q.admission;
                        // Keep the old consent ID to test policy-only mutation,
                        // even when request and journal are rebound together.
                        assert_eq!(q.quote_id, approved_id);
                    }
                    5 => {
                        let WorkflowIntent::Payment(q) = &mut changed_operation.intent else {
                            unreachable!()
                        };
                        q.profile_hex = "ff".repeat(32);
                    }
                    _ => (),
                }
                if matches!(mutation, 1 | 2 | 4) {
                    assert!(!changed_request.matches_intent(&changed_intent).unwrap());
                    // Rebinding just the journal cannot replace owner consent.
                    changed_intent.receiver = changed_request.intent_commitment().unwrap().to_vec();
                }
                let mut rows = vec![
                    (
                        key(b"p/nam-send-request/", &request.command),
                        encode(&changed_request).unwrap().to_vec(),
                    ),
                    (
                        key(b"p/intent/", &request.command),
                        encode(&changed_intent).unwrap().to_vec(),
                    ),
                ];
                for (current, raw, retained) in [
                    (
                        command_key(OPERATION, &operation.command).unwrap(),
                        encode(&changed_operation).unwrap(),
                        retained_key(&changed_operation).unwrap(),
                    ),
                    (
                        current_key(NATIVE, &request.command).unwrap(),
                        encode(&operation.command).unwrap(),
                        retained_key(&operation.command).unwrap(),
                    ),
                ] {
                    rows.push((retained, raw.to_vec()));
                    rows.push((current.as_bytes().to_vec(), raw.to_vec()));
                }
                let (directory, engine) = indexed_store::tests::workflow_audit_snapshot(
                    encode(&metadata).unwrap().to_vec(),
                    wallet,
                    Sha256::digest(serde_json::to_vec(&context).unwrap()).into(),
                    rows,
                );
                let mut reopened =
                    super::super::pndr_recovery::retained_projection_store(engine).unwrap();
                let stored = reopened
                    .pndr_send_request(&request.command)
                    .unwrap()
                    .unwrap();
                assert_eq!(stored.admission, changed_request.admission);
                assert!(
                    stored
                        .matches_intent(&reopened.intent_data(&request.command).unwrap())
                        .unwrap()
                );
                let joined = reopened.pndr_check_admission_workflow(&stored);
                assert_eq!(
                    joined.is_ok(),
                    mutation == 0,
                    "mutation {mutation}: {joined:?}"
                );
                if mutation == 0 {
                    let consent = reopened
                        .pndr_workflow_native_operation(request.command)
                        .unwrap()
                        .unwrap();
                    assert_eq!(consent.delivery().admission, Some(selected));
                    assert_eq!(consent.delivery().quote_id, approved_id);
                }
                drop(reopened);
                std::fs::remove_dir_all(directory).unwrap();
            }
        }
    }
    #[test]
    fn contact_transfer_recovery_requires_the_pinned_owner_record() {
        for raw in [
            b"{}".as_slice(),
            b"null".as_slice(),
            b"{\"maximum_reconstructions\":2}".as_slice(),
        ] {
            assert!(contact_recovery_target(raw).is_err());
        }
    }
    #[test]
    fn reviewed_change_refuses_drift_before_native_reservation() {
        use cec_nam::note::NATIVE;

        let (old_directory, original, context, wallet) = recovery_audit_snapshot(true);
        let metadata = encode(&original.metadata).unwrap();
        drop(original);
        std::fs::remove_dir_all(old_directory).unwrap();

        let (_, mut operation, mut request, mut intent, _) = contact_scope_fixture();
        intent.witnesses = vec![WitnessData {
            position: 0,
            siblings: vec![[0; 32]; 32],
        }];
        let native = operation.native_command;
        let command = operation.command;
        let WorkflowIntent::Payment(quote) = &mut operation.intent else {
            unreachable!()
        };
        quote.network_hex = hex::encode(context.network);
        quote.config_hex = hex::encode(context.config);
        quote.profile_hex = hex::encode(context.profile);
        quote.genesis_hex = hex::encode(context.genesis);
        quote.reviewed_changes = Some(vec![crate::fee_estimator::AssetAmount {
            asset_hex: hex::encode(NATIVE),
            amount: "10".into(),
        }]);
        quote.quote_id = crate::pndr_contact_runtime::digest_quote(quote).unwrap();

        let mut rows = Vec::new();
        for (current, raw, retained) in [
            (
                command_key(OPERATION, &command).unwrap(),
                encode(&operation).unwrap(),
                retained_key(&operation).unwrap(),
            ),
            (
                current_key(NATIVE, &native).unwrap(),
                encode(&command).unwrap(),
                retained_key(&command).unwrap(),
            ),
        ] {
            rows.push((retained, raw.to_vec()));
            rows.push((current.as_bytes().to_vec(), raw.to_vec()));
        }
        let (directory, engine) = indexed_store::tests::workflow_audit_snapshot(
            metadata.to_vec(),
            wallet,
            Sha256::digest(serde_json::to_vec(&context).unwrap()).into(),
            rows,
        );
        let mut store = super::super::pndr_recovery::retained_projection_store(engine).unwrap();
        let generation = store.generation();
        for changes in [vec![], vec![(NATIVE, 11)], vec![([1; 32], 10)]] {
            request.changes = changes;
            assert!(matches!(
                store.pndr_reserve_send(intent.clone(), &request, 32768),
                Err(WalletError::Request)
            ));
            assert_eq!(store.generation(), generation);
            assert!(store.lock_data(&intent.inputs[0]).unwrap().is_none());
            assert!(store.intent_state(&native).unwrap().is_none());
            assert!(store.pndr_send_request(&native).unwrap().is_none());
            assert!(!store.pndr_workflow_proof_dispatched(&native).unwrap());
        }
        // The matching prepared request passes this same owning join. The
        // encrypted fixture is a cold reader and supplies no live write lease.
        request.changes = vec![(NATIVE, 10)];
        store.pndr_check_admission_workflow(&request).unwrap();
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    // This is immutable Transfer preparation DATA only. No signed policy,
    // current unspent view, publication authority or consumable permit is made.
    fn contact_scope_fixture() -> (
        ContactRecoveryTarget,
        WorkflowOperation,
        super::super::pndr_send_store::SendRequestData,
        IntentData,
        cec_nam::note::Opening,
    ) {
        use super::super::pndr_send_store::{RecipientData, SendLegData, SendRequestData};
        let command = [51; 16];
        let native = [52; 32];
        let local = [53; 16];
        let input = [54; 32];
        let quote = Quote {
            admission: None,
            quote_id: "55".repeat(32),
            legs: vec![crate::pndr_api::QuoteLeg {
                payment: crate::pndr_api::PaymentLeg {
                    root_hex: "56".repeat(32),
                    asset_hex: hex::encode(cec_nam::note::NATIVE),
                    amount: 39,
                },
                bundle_id_hex: "57".repeat(32),
                policy_commitment_hex: "58".repeat(32),
                bundle_generation: 1,
            }],
            reviewed_changes: None,
            sender_bundle_id_hex: "59".repeat(32),
            sender_policy_commitment_hex: "5a".repeat(32),
            sender_bundle_generation: 1,
            network_hex: "5b".repeat(32),
            config_hex: "5c".repeat(32),
            profile_hex: "5d".repeat(32),
            genesis_hex: "5e".repeat(32),
            fee: 1,
            memo: String::new(),
            request_id: None,
            valid_until: 1000,
            service_allowance: crate::pndr_api::ServiceAllowance::Covered,
        };
        let operation = WorkflowOperation {
            request_association: None,
            command,
            native_command: native,
            intent: WorkflowIntent::Payment(quote.clone()),
        };
        let recipient = RecipientData {
            policy: vec![0; cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64],
            context: vec![0; cec_crypto::pndr_nd1::INFO_LEN],
            key: vec![0; 1216],
            recovery_key: vec![0; 1216],
            until: 1000,
            directory: [60; 32],
            arrangement: [61; 32],
            receiving_policy: [62; 32],
            recovery_locator: [63; 32],
        };
        let saved = SendRequestData {
            admission: None,
            command: native,
            local_command: local,
            legs: vec![SendLegData {
                asset: cec_nam::note::NATIVE,
                amount: 39,
                recipient: recipient.clone(),
            }],
            supply: None,
            contribution: None,
            swap: None,
            reserve_only: false,
            sender_policy: recipient.policy.clone(),
            change_context: recipient.context.clone(),
            sender_key: recipient.key.clone(),
            sender_recovery_key: recipient.recovery_key.clone(),
            changes: Vec::new(),
            memo: Vec::new(),
            fee: 1,
            checked_at: 100,
            sender_until: 1000,
            sender_directory: recipient.directory,
            sender_arrangement: recipient.arrangement,
            sender_receiving_policy: recipient.receiving_policy,
            sender_recovery_locator: recipient.recovery_locator,
            completion_reserve: 32768,
        };
        let intent = IntentData {
            id: native,
            snapshot: CursorData {
                height: 1,
                state_hash: [64; 32],
            },
            anchor: [65; 32],
            inputs: vec![input],
            receiver: saved.intent_commitment().unwrap().to_vec(),
            sequence: 1,
            witnesses: Vec::new(),
            selection_hash: [66; 32],
        };
        let confirm = crate::runtime_ipc::RuntimeRequest {
            schema: crate::runtime_ipc::SCHEMA.into(),
            command: crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Confirm {
                    command_id: hex::encode(command),
                    quote,
                },
            },
        };
        let target = ContactRecoveryTarget {
            command,
            native,
            local,
            input,
            request_sha: Sha256::digest(serde_json::to_vec(&confirm).unwrap()).into(),
        };
        let opening = cec_nam::note::Opening::new(
            cec_nam::note::NATIVE,
            40,
            cec_nam::note::FieldBytes::new([1; 32]).unwrap(),
        )
        .unwrap();
        (target, operation, saved, intent, opening)
    }
    #[test]
    fn contact_transfer_preparation_rejects_changed_money_recipient_ids_and_dispatch() {
        let (target, operation, saved, intent, opening) = contact_scope_fixture();
        check_contact_recovery_scope(&target, &operation, &saved, &intent, &opening, true).unwrap();
        check_contact_recovery_lookup(operation.command, operation.native_command, &operation)
            .unwrap();
        let mut crossed_command = operation.command;
        crossed_command[0] ^= 1;
        let mut crossed_native = operation.native_command;
        crossed_native[0] ^= 1;
        assert!(
            check_contact_recovery_lookup(crossed_command, operation.native_command, &operation)
                .is_err()
        );
        assert!(
            check_contact_recovery_lookup(operation.command, crossed_native, &operation).is_err()
        );
        let original = serde_json::to_vec(&(&operation, &saved, &intent)).unwrap();
        for fault in 0..11 {
            let mut operation = operation.clone();
            let mut saved = saved.clone();
            let mut intent = intent.clone();
            let mut opening = opening.clone();
            let mut dispatched = true;
            match fault {
                0 => intent.inputs[0][0] ^= 1,
                1 => intent.inputs.push([67; 32]),
                2 => saved.fee = 2,
                3 => saved.legs[0].amount = 38,
                4 => saved.changes.push((cec_nam::note::NATIVE, 1)),
                5 => {
                    let end = cec_crypto::pndr_contacts::BUNDLE_DELIVERY_GENERATION_OFFSET;
                    saved.legs[0].recipient.policy[end - 1] ^= 1;
                }
                6 => {
                    let WorkflowIntent::Payment(quote) = &mut operation.intent else {
                        unreachable!()
                    };
                    quote.legs[0].payment.root_hex = "68".repeat(32);
                }
                7 => saved.local_command = operation.command,
                8 => saved.command[0] ^= 1,
                9 => opening.amount = 41,
                10 => dispatched = false,
                _ => unreachable!(),
            }
            assert!(
                check_contact_recovery_scope(
                    &target, &operation, &saved, &intent, &opening, dispatched
                )
                .is_err(),
                "changed preparation {fault}"
            );
        }
        assert_eq!(
            original,
            serde_json::to_vec(&(&operation, &saved, &intent)).unwrap()
        );
        let actual = crate::swap_monitor::RecoveredAuthority {
            wallet: [69; 32],
            pair: [70; 32],
            generation: 2,
            session: [71; 32],
        };
        check_contact_recovery_authority(&actual, &actual).unwrap();
        for fault in 0..4 {
            let mut stale = actual.clone();
            match fault {
                0 => stale.wallet[0] ^= 1,
                1 => stale.pair[0] ^= 1,
                2 => stale.generation += 1,
                3 => stale.session[0] ^= 1,
                _ => unreachable!(),
            }
            assert!(
                check_contact_recovery_authority(&stale, &actual).is_err(),
                "stale authority tuple {fault}"
            );
        }
    }

    /// Every corruption is written only into a NEW disposable encrypted tree.
    /// The production paired reader has no writer/head/actor capability here.
    fn contact_pair_encrypted_snapshot(
        native: Id,
        retained: Option<&ContactTransferRecoveryConsumed>,
        selected: Option<&ContactTransferRecoveryConsumed>,
    ) -> Result<Option<ContactTransferRecoveryConsumed>> {
        let context = cec_abci::joint_head::Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
        };
        let metadata = Metadata {
            schema: DOMAIN.into(),
            seed: [0; 32],
            network: context.network,
            profile: context.profile,
            binding: Some(BindingData {
                config: context.config,
                genesis: context.genesis,
            }),
            seed_only_guard: true,
            contradiction_guard: false,
            contradiction: None,
            observed_floor: None,
            private_floor: None,
            operation_count: 0,
            receipt_count: 0,
            event_count: 0,
            intent_count: 0,
            public_scan_count: 0,
            active_ordinary: 0,
            admission: Admission { ordinary_active: 4 },
            completion: CompletionBudget::default(),
        };
        let mut rows = vec![(
            b"p/contact-diagnostic-fixture".to_vec(),
            encode(&true)?.to_vec(),
        )];
        if let Some(row) = retained {
            rows.push((
                key(CONTACT_TRANSFER_RECOVERY, &native),
                encode(row)?.to_vec(),
            ));
        }
        if let Some(row) = selected {
            rows.push((
                current_key(CONTACT_TRANSFER_RECOVERY_STATE, &native)?
                    .as_bytes()
                    .to_vec(),
                encode(row)?.to_vec(),
            ));
        }
        let (directory, reader) = indexed_store::tests::workflow_audit_snapshot(
            encode(&metadata)?.to_vec(),
            [5; 32],
            Sha256::digest(serde_json::to_vec(&context).unwrap()).into(),
            rows,
        );
        let mut data = super::super::pndr_recovery::retained_projection_store(reader)?;
        assert!(matches!(
            data.check_native_writable(),
            Err(WalletError::Permissions)
        ));
        assert!(data.joint_head().is_err());
        let before = data.engine.count();
        let result = data.contact_recovery_pair_data(&native);
        assert_eq!(data.engine.count(), before);
        drop(data);
        std::fs::remove_dir_all(directory).unwrap();
        result
    }

    #[test]
    fn contact_transfer_encrypted_pair_reader_refuses_missing_crossed_and_invalid_rows() {
        let native = [52; 32];
        assert!(
            contact_pair_encrypted_snapshot(native, None, None)
                .unwrap()
                .is_none()
        );
        // Structurally decoded but unapproved owner DATA must never become a
        // consumed grant, including when both ciphertext records agree.
        let invalid = ContactTransferRecoveryConsumed {
            grant: ContactTransferRecoveryGrant {
                base: recovery_record().grant,
                local_command: [53; 16],
                owner_amendment: b"unapproved fixture DATA".to_vec(),
                authority: crate::swap_monitor::RecoveredAuthority {
                    wallet: [54; 32],
                    pair: [55; 32],
                    generation: 2,
                    session: [56; 32],
                },
                clock: Vec::new(),
                selection_sha256: [57; 32],
            },
        };
        assert!(contact_pair_encrypted_snapshot(native, Some(&invalid), None).is_err());
        assert!(contact_pair_encrypted_snapshot(native, None, Some(&invalid)).is_err());
        let mut crossed = invalid.clone();
        crossed.grant.base.binding.preparation[0] ^= 1;
        assert!(contact_pair_encrypted_snapshot(native, Some(&invalid), Some(&crossed)).is_err());
        assert!(contact_pair_encrypted_snapshot(native, Some(&invalid), Some(&invalid)).is_err());
    }

    /// Static owner DATA only. No original wallet, signing material, provider,
    /// selected-state mutation or real clock record is opened/created here.
    #[test]
    #[ignore = "explicit immutable private owner-record metadata path only"]
    fn contact_transfer_owner_record_binds_distinct_ids_and_clock() {
        use cec_core::pndr_swaps_s08_extension::*;
        let path = std::path::PathBuf::from(
            std::env::var("CEC_SWAPS_S08_CONTACT_OWNER_RECORD").expect("explicit owner metadata"),
        );
        assert_eq!(
            path,
            std::path::Path::new(RUN_ROOT).join(CONTACT_MASTER_FILE)
        );
        let owner = std::fs::read(path).unwrap();
        let target = contact_recovery_target(&owner).unwrap();
        assert_ne!(target.command, target.local);
        let mut mono: libc::timespec = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut mono) },
            0
        );
        let mono = (mono.tv_sec as u64) * 1_000_000_000 + mono.tv_nsec as u64;
        let unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
        let permit =
            VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
                .unwrap();
        let selection = [11; 32];
        let wire = serde_json::json!({"schema":CLOCK_CONTACT_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":CONTACT_MASTER_SHA256,"selection_sha256":hex::encode(selection),
            "permit_sha256":hex::encode(permit.permit_sha256()),"boot_id":boot.trim(),"started_monotonic_ns":mono,
            "action_deadline_monotonic_ns":mono+6_600_000_000_000u64,"deadline_monotonic_ns":mono+7_200_000_000_000u64,
            "start_unix":unix,"action_deadline_unix":unix+6600,"deadline_unix":unix+7200,"budget_seconds":7200,"cleanup_reserve_seconds":600,
            "master_authorization_sha256":CONTACT_MASTER_SHA256,"run_ordinal":11,"predecessor_clock_sha256":CONTACT_PREDECESSOR_CLOCK_SHA256,
            "checkpoint_height":5000,"checkpoint_block_hash_hex":hex::encode([12;32]),"checkpoint_state_hash_hex":hex::encode([13;32])});
        let request = ContactTransferRecoveryRequest {
            owner_amendment: owner.clone(),
            expected_original_preparation_sha256: [19; 32],
            native_manifest_sha256: [14; 32],
            evidence_sha256: [15; 32],
            failed_actor_sha256: [16; 32],
            recovery_actor_sha256: [17; 32],
            clock: cec_core::cj::encode(&wire).unwrap(),
            selection_sha256: selection,
        };
        let binding = OwnerRecoveryBinding {
            command: target.command,
            native_command: target.native,
            source_head: [18; 32],
            preparation: [19; 32],
        };
        let authority = crate::swap_monitor::RecoveredAuthority {
            wallet: [20; 32],
            pair: [21; 32],
            generation: 2,
            session: [22; 32],
        };
        let grant = request.bind(binding.clone(), authority.clone()).unwrap();
        // Only the mutable selected head may advance; original preparation
        // remains pinned independently of the current writer's binding.
        let mut advanced = binding.clone();
        advanced.source_head[0] ^= 1;
        let advanced_grant = request.bind(advanced.clone(), authority.clone()).unwrap();
        assert_eq!(advanced_grant.base.binding.preparation, binding.preparation);
        assert_eq!(
            advanced_grant.base.binding.source_head,
            advanced.source_head
        );
        let mut crossed = binding.clone();
        crossed.preparation[0] ^= 1;
        assert!(request.bind(crossed, authority.clone()).is_err());
        let mut missing = request.clone();
        missing.expected_original_preparation_sha256 = [0; 32];
        assert!(missing.bind(binding.clone(), authority.clone()).is_err());
        let mut crossed = request.clone();
        crossed.expected_original_preparation_sha256[0] ^= 1;
        assert!(crossed.bind(binding.clone(), authority.clone()).is_err());
        let mut old_wire = serde_json::to_value(&request).unwrap();
        old_wire
            .as_object_mut()
            .unwrap()
            .remove("expected_original_preparation_sha256");
        assert!(serde_json::from_value::<ContactTransferRecoveryRequest>(old_wire).is_err());
        grant.check_live().unwrap();
        let encoded = serde_json::to_vec(&grant).unwrap();
        let restored: ContactTransferRecoveryGrant = serde_json::from_slice(&encoded).unwrap();
        restored.validate().unwrap();
        for fault in 0..8 {
            let mut bad = restored.clone();
            match fault {
                0 => bad.base.binding.command[0] ^= 1,
                1 => bad.base.binding.native_command[0] ^= 1,
                2 => bad.local_command[0] ^= 1,
                3 => bad.owner_amendment.push(b' '),
                4 => bad.authority.generation = 3,
                5 => bad.selection_sha256[0] ^= 1,
                6 => bad.base.evidence_sha256 = [0; 32],
                7 => bad.base.request_sha256[0] ^= 1,
                _ => unreachable!(),
            }
            assert!(bad.validate().is_err(), "crossed owner grant {fault}");
        }
        // Paired selected/retained DATA survives reopen; neither readable
        // history nor an identical grant issues another RAM permit.
        let consumed = ContactTransferRecoveryConsumed {
            grant: grant.clone(),
        };
        let retained: ContactTransferRecoveryConsumed =
            serde_json::from_slice(&serde_json::to_vec(&consumed).unwrap()).unwrap();
        assert!(
            contact_recovery_join(
                Some(retained.clone()),
                Some(consumed.clone()),
                &target.native
            )
            .unwrap()
            .is_some()
        );
        assert!(contact_recovery_join(Some(retained.clone()), None, &target.native).is_err());
        assert!(contact_recovery_join(None, Some(consumed.clone()), &target.native).is_err());
        let mut crossed = consumed.clone();
        crossed.grant.base.binding.preparation[0] ^= 1;
        assert!(contact_recovery_join(Some(retained), Some(crossed), &target.native).is_err());
        let (_, _, _, original_intent, _) = contact_scope_fixture();
        let original_dispatch = ProofDispatch {
            domain: PROOF_DISPATCH_DOMAIN.into(),
            command: target.command,
            native_command: target.native,
        };
        let unchanged = serde_json::to_vec(&(&original_intent, &original_dispatch)).unwrap();
        check_contact_recovery_unused(None, &binding, &grant).unwrap();
        for repeated in [
            &grant,
            &serde_json::from_slice::<ContactTransferRecoveryGrant>(&encoded).unwrap(),
        ] {
            assert!(check_contact_recovery_unused(Some(&consumed), &binding, repeated).is_err());
        }
        // A time/artifact successor changes execution identity only. It can use
        // the unused original capability, but an r14 consumption still refuses
        // it after reopen; selection changes cannot replenish financial quota.
        let mut successor_wire = wire.clone();
        successor_wire["schema"] = CLOCK_CONTACT_SUCCESSOR_SCHEMA.into();
        successor_wire["run_ordinal"] = 12.into();
        successor_wire["time_owner_decision_sha256"] = CONTACT_SUCCESSOR_TIME_OWNER_SHA256.into();
        successor_wire["failed_clock_sha256"] = CONTACT_FAILED_CLOCK_SHA256.into();
        successor_wire["failed_selection_sha256"] = CONTACT_FAILED_SELECTION_SHA256.into();
        successor_wire["failed_cleanup_sha256"] = CONTACT_FAILED_CLEANUP_SHA256.into();
        successor_wire["original_preparation_receipt_sha256"] =
            CONTACT_PREPARATION_RECEIPT_SHA256.into();
        successor_wire["checkpoint_height"] = 5001.into();
        successor_wire["checkpoint_block_hash_hex"] =
            "b081a6c4b1fd44c37d64a815df4962f0ea0a25778b7bcebe48ad8440f902361d".into();
        successor_wire["checkpoint_state_hash_hex"] =
            "6b4f98aeacc10bd79fbd3d7f01336da01b5cec1edbd4d09d467b4b805f5d25af".into();
        let mut successor_request = request.clone();
        successor_request.clock = cec_core::cj::encode(&successor_wire).unwrap();
        let successor = successor_request
            .bind(binding.clone(), authority.clone())
            .unwrap();
        successor.check_live().unwrap();
        assert_eq!(
            successor.base.owner_decision_sha256,
            grant.base.owner_decision_sha256
        );
        assert!(successor.base.binding == grant.base.binding);
        check_contact_recovery_unused(None, &binding, &successor).unwrap();
        let reopened: ContactTransferRecoveryConsumed =
            serde_json::from_slice(&serde_json::to_vec(&consumed).unwrap()).unwrap();
        assert!(check_contact_recovery_unused(Some(&reopened), &binding, &successor).is_err());
        let successor_consumed = ContactTransferRecoveryConsumed {
            grant: successor.clone(),
        };
        assert!(
            check_contact_recovery_unused(Some(&successor_consumed), &binding, &grant).is_err()
        );
        let mut ns2_wire = successor_wire.clone();
        ns2_wire["schema"] = CLOCK_CONTACT_NS2_SCHEMA.into();
        ns2_wire["run_ordinal"] = 13.into();
        ns2_wire["time_owner_decision_sha256"] = CONTACT_NS2_TIME_OWNER_SHA256.into();
        ns2_wire["predecessor_clock_sha256"] = CONTACT_NS2_FAILED_CLOCK_SHA256.into();
        ns2_wire["failed_clock_sha256"] = CONTACT_NS2_FAILED_CLOCK_SHA256.into();
        ns2_wire["failed_selection_sha256"] = CONTACT_NS2_FAILED_SELECTION_SHA256.into();
        ns2_wire["failed_cleanup_sha256"] = CONTACT_NS2_FAILED_CLEANUP_SHA256.into();
        ns2_wire["checkpoint_height"] = CONTACT_NS2_CHECKPOINT_HEIGHT.into();
        ns2_wire["checkpoint_block_hash_hex"] = CONTACT_NS2_CHECKPOINT_BLOCK_HEX.into();
        ns2_wire["checkpoint_state_hash_hex"] = CONTACT_NS2_CHECKPOINT_STATE_HEX.into();
        let mut ns2_request = request.clone();
        ns2_request.clock = cec_core::cj::encode(&ns2_wire).unwrap();
        let ns2 = ns2_request
            .bind(binding.clone(), authority.clone())
            .unwrap();
        ns2.check_live().unwrap();
        assert!(ns2.base.binding == grant.base.binding);
        assert_eq!(
            ns2.base.owner_decision_sha256,
            grant.base.owner_decision_sha256
        );
        check_contact_recovery_unused(None, &binding, &ns2).unwrap();
        // Original native-command key owns the one financial quota across all
        // execution selections, including durable consumptions from either run.
        assert!(check_contact_recovery_unused(Some(&reopened), &binding, &ns2).is_err());
        assert!(check_contact_recovery_unused(Some(&successor_consumed), &binding, &ns2).is_err());
        let ns2_consumed: ContactTransferRecoveryConsumed = serde_json::from_slice(
            &serde_json::to_vec(&ContactTransferRecoveryConsumed { grant: ns2.clone() }).unwrap(),
        )
        .unwrap();
        for earlier in [&grant, &successor, &ns2] {
            assert!(check_contact_recovery_unused(Some(&ns2_consumed), &binding, earlier).is_err());
        }
        let mut ns3_wire = ns2_wire.clone();
        ns3_wire["schema"] = CLOCK_CONTACT_NS3_SCHEMA.into();
        ns3_wire["run_ordinal"] = 14.into();
        ns3_wire["time_owner_decision_sha256"] = CONTACT_NS3_TIME_OWNER_SHA256.into();
        ns3_wire["predecessor_clock_sha256"] = CONTACT_NS3_FAILED_CLOCK_SHA256.into();
        ns3_wire["failed_clock_sha256"] = CONTACT_NS3_FAILED_CLOCK_SHA256.into();
        ns3_wire["failed_selection_sha256"] = CONTACT_NS3_FAILED_SELECTION_SHA256.into();
        ns3_wire["failed_cleanup_sha256"] = CONTACT_NS3_FAILED_CLEANUP_SHA256.into();
        ns3_wire["checkpoint_height"] = CONTACT_NS3_CHECKPOINT_HEIGHT.into();
        ns3_wire["checkpoint_block_hash_hex"] = CONTACT_NS3_CHECKPOINT_BLOCK_HEX.into();
        ns3_wire["checkpoint_state_hash_hex"] = CONTACT_NS3_CHECKPOINT_STATE_HEX.into();
        let mut ns3_request = request.clone();
        ns3_request.clock = cec_core::cj::encode(&ns3_wire).unwrap();
        let ns3 = ns3_request
            .bind(binding.clone(), authority.clone())
            .unwrap();
        ns3.check_live().unwrap();
        assert!(ns3.base.binding == grant.base.binding);
        assert_eq!(
            ns3.base.owner_decision_sha256,
            grant.base.owner_decision_sha256
        );
        check_contact_recovery_unused(None, &binding, &ns3).unwrap();
        for previous in [&reopened, &successor_consumed, &ns2_consumed] {
            assert!(check_contact_recovery_unused(Some(previous), &binding, &ns3).is_err());
        }
        // NS4 supplies receiving/publication time only. Even an otherwise
        // valid successor clock cannot bind a new financial recovery grant.
        let mut ns4_wire = ns3_wire.clone();
        ns4_wire["schema"] = CLOCK_CONTACT_NS4_SCHEMA.into();
        ns4_wire["run_ordinal"] = 15.into();
        ns4_wire["time_owner_decision_sha256"] = CONTACT_NS4_TIME_OWNER_SHA256.into();
        ns4_wire["predecessor_clock_sha256"] = CONTACT_NS4_PREDECESSOR_CLOCK_SHA256.into();
        ns4_wire["failed_clock_sha256"] = CONTACT_NS4_PREDECESSOR_CLOCK_SHA256.into();
        ns4_wire["failed_selection_sha256"] = CONTACT_NS4_PREDECESSOR_SELECTION_SHA256.into();
        ns4_wire["failed_cleanup_sha256"] = CONTACT_NS4_PREDECESSOR_CLEANUP_SHA256.into();
        ns4_wire["confirmed_transfer_sha256"] = CONTACT_NS4_CONFIRMED_TRANSFER_SHA256.into();
        ns4_wire["checkpoint_height"] = CONTACT_NS4_CHECKPOINT_HEIGHT.into();
        ns4_wire["checkpoint_block_hash_hex"] = CONTACT_NS4_CHECKPOINT_BLOCK_HEX.into();
        ns4_wire["checkpoint_state_hash_hex"] = CONTACT_NS4_CHECKPOINT_STATE_HEX.into();
        // The core DATA reader accepts it independently of financial lineage.
        let ns4_raw = cec_core::cj::encode(&ns4_wire).unwrap();
        VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
            .unwrap()
            .verify_clock_binding(&ns4_raw, ns3_request.selection_sha256)
            .unwrap();
        let mut ns4_request = ns3_request.clone();
        ns4_request.clock = ns4_raw;
        assert!(
            ns4_request
                .bind(binding.clone(), authority.clone())
                .is_err()
        );
        // NS5 supplies receiving/publication time only. Even an otherwise
        // valid successor clock cannot bind a new financial recovery grant.
        let mut ns5_wire = ns3_wire.clone();
        ns5_wire["schema"] = CLOCK_CONTACT_NS5_SCHEMA.into();
        ns5_wire["run_ordinal"] = 16.into();
        ns5_wire["time_owner_decision_sha256"] = CONTACT_NS5_TIME_OWNER_SHA256.into();
        ns5_wire["predecessor_clock_sha256"] = CONTACT_NS5_PREDECESSOR_CLOCK_SHA256.into();
        ns5_wire["failed_clock_sha256"] = CONTACT_NS5_PREDECESSOR_CLOCK_SHA256.into();
        ns5_wire["failed_selection_sha256"] = CONTACT_NS5_PREDECESSOR_SELECTION_SHA256.into();
        ns5_wire["failed_cleanup_sha256"] = CONTACT_NS5_PREDECESSOR_CLEANUP_SHA256.into();
        ns5_wire["confirmed_transfer_sha256"] = CONTACT_NS5_CONFIRMED_TRANSFER_SHA256.into();
        ns5_wire["checkpoint_height"] = CONTACT_NS5_CHECKPOINT_HEIGHT.into();
        ns5_wire["checkpoint_block_hash_hex"] = CONTACT_NS5_CHECKPOINT_BLOCK_HEX.into();
        ns5_wire["checkpoint_state_hash_hex"] = CONTACT_NS5_CHECKPOINT_STATE_HEX.into();
        // The core DATA reader accepts it independently of financial lineage.
        let ns5_raw = cec_core::cj::encode(&ns5_wire).unwrap();
        VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
            .unwrap()
            .verify_clock_binding(&ns5_raw, ns3_request.selection_sha256)
            .unwrap();
        let mut ns5_request = ns3_request.clone();
        ns5_request.clock = ns5_raw;
        assert!(
            ns5_request
                .bind(binding.clone(), authority.clone())
                .is_err()
        );
        // NS6 supplies receiving/publication time only. Even an otherwise
        // valid successor clock cannot bind a new financial recovery grant.
        let mut ns6_wire = ns3_wire.clone();
        ns6_wire["schema"] = CLOCK_CONTACT_NS6_SCHEMA.into();
        ns6_wire["run_ordinal"] = 17.into();
        ns6_wire["time_owner_decision_sha256"] = CONTACT_NS6_TIME_OWNER_SHA256.into();
        ns6_wire["predecessor_clock_sha256"] = CONTACT_NS6_PREDECESSOR_CLOCK_SHA256.into();
        ns6_wire["failed_clock_sha256"] = CONTACT_NS6_PREDECESSOR_CLOCK_SHA256.into();
        ns6_wire["failed_selection_sha256"] = CONTACT_NS6_PREDECESSOR_SELECTION_SHA256.into();
        ns6_wire["failed_cleanup_sha256"] = CONTACT_NS6_PREDECESSOR_CLEANUP_SHA256.into();
        ns6_wire["confirmed_transfer_sha256"] = CONTACT_NS6_CONFIRMED_TRANSFER_SHA256.into();
        ns6_wire["checkpoint_height"] = CONTACT_NS6_CHECKPOINT_HEIGHT.into();
        ns6_wire["checkpoint_block_hash_hex"] = CONTACT_NS6_CHECKPOINT_BLOCK_HEX.into();
        ns6_wire["checkpoint_state_hash_hex"] = CONTACT_NS6_CHECKPOINT_STATE_HEX.into();
        // The core DATA reader accepts it independently of financial lineage.
        let ns6_raw = cec_core::cj::encode(&ns6_wire).unwrap();
        VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
            .unwrap()
            .verify_clock_binding(&ns6_raw, ns3_request.selection_sha256)
            .unwrap();
        let mut ns6_request = ns3_request.clone();
        ns6_request.clock = ns6_raw;
        assert!(
            ns6_request
                .bind(binding.clone(), authority.clone())
                .is_err()
        );
        // NS7 supplies receiving/publication time only. Even an otherwise
        // valid successor clock cannot bind a new financial recovery grant.
        let mut ns7_wire = ns3_wire.clone();
        ns7_wire["schema"] = CLOCK_CONTACT_NS7_SCHEMA.into();
        ns7_wire["run_ordinal"] = 18.into();
        ns7_wire["time_owner_decision_sha256"] = CONTACT_NS7_TIME_OWNER_SHA256.into();
        ns7_wire["predecessor_clock_sha256"] = CONTACT_NS7_PREDECESSOR_CLOCK_SHA256.into();
        ns7_wire["failed_clock_sha256"] = CONTACT_NS7_PREDECESSOR_CLOCK_SHA256.into();
        ns7_wire["failed_selection_sha256"] = CONTACT_NS7_PREDECESSOR_SELECTION_SHA256.into();
        ns7_wire["failed_cleanup_sha256"] = CONTACT_NS7_PREDECESSOR_CLEANUP_SHA256.into();
        ns7_wire["confirmed_transfer_sha256"] = CONTACT_NS7_CONFIRMED_TRANSFER_SHA256.into();
        ns7_wire["checkpoint_height"] = CONTACT_NS7_CHECKPOINT_HEIGHT.into();
        ns7_wire["checkpoint_block_hash_hex"] = CONTACT_NS7_CHECKPOINT_BLOCK_HEX.into();
        ns7_wire["checkpoint_state_hash_hex"] = CONTACT_NS7_CHECKPOINT_STATE_HEX.into();
        // The core DATA reader accepts it independently of financial lineage.
        let ns7_raw = cec_core::cj::encode(&ns7_wire).unwrap();
        VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
            .unwrap()
            .verify_clock_binding(&ns7_raw, ns3_request.selection_sha256)
            .unwrap();
        let mut ns7_request = ns3_request.clone();
        ns7_request.clock = ns7_raw;
        assert!(
            ns7_request
                .bind(binding.clone(), authority.clone())
                .is_err()
        );
        // NS8 supplies external-accounting/publication time only. Even an otherwise
        // valid successor clock cannot bind a new financial recovery grant.
        let mut ns8_wire = ns3_wire.clone();
        ns8_wire["schema"] = CLOCK_CONTACT_NS8_SCHEMA.into();
        ns8_wire["run_ordinal"] = 19.into();
        ns8_wire["time_owner_decision_sha256"] = CONTACT_NS8_TIME_OWNER_SHA256.into();
        ns8_wire["predecessor_clock_sha256"] = CONTACT_NS8_PREDECESSOR_CLOCK_SHA256.into();
        ns8_wire["failed_clock_sha256"] = CONTACT_NS8_PREDECESSOR_CLOCK_SHA256.into();
        ns8_wire["failed_selection_sha256"] = CONTACT_NS8_PREDECESSOR_SELECTION_SHA256.into();
        ns8_wire["failed_cleanup_sha256"] = CONTACT_NS8_PREDECESSOR_CLEANUP_SHA256.into();
        ns8_wire["confirmed_transfer_sha256"] = CONTACT_NS8_CONFIRMED_TRANSFER_SHA256.into();
        ns8_wire["checkpoint_height"] = CONTACT_NS8_CHECKPOINT_HEIGHT.into();
        ns8_wire["checkpoint_block_hash_hex"] = CONTACT_NS8_CHECKPOINT_BLOCK_HEX.into();
        ns8_wire["checkpoint_state_hash_hex"] = CONTACT_NS8_CHECKPOINT_STATE_HEX.into();
        // The core DATA reader accepts it independently of financial lineage.
        let ns8_raw = cec_core::cj::encode(&ns8_wire).unwrap();
        VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
            .unwrap()
            .verify_clock_binding(&ns8_raw, ns3_request.selection_sha256)
            .unwrap();
        let mut ns8_request = ns3_request.clone();
        ns8_request.clock = ns8_raw;
        assert!(
            ns8_request
                .bind(binding.clone(), authority.clone())
                .is_err()
        );
        // NS8_R1 supplies external-accounting/publication time only. Even an otherwise
        // valid successor clock cannot bind a new financial recovery grant.
        let mut ns8_r1_wire = ns3_wire.clone();
        ns8_r1_wire["schema"] = CLOCK_CONTACT_NS8_R1_SCHEMA.into();
        ns8_r1_wire["run_ordinal"] = 20.into();
        ns8_r1_wire["time_owner_decision_sha256"] = CONTACT_NS8_R1_TIME_OWNER_SHA256.into();
        ns8_r1_wire["predecessor_clock_sha256"] = CONTACT_NS8_R1_PREDECESSOR_CLOCK_SHA256.into();
        ns8_r1_wire["failed_clock_sha256"] = CONTACT_NS8_R1_PREDECESSOR_CLOCK_SHA256.into();
        ns8_r1_wire["failed_selection_sha256"] = CONTACT_NS8_R1_PREDECESSOR_SELECTION_SHA256.into();
        ns8_r1_wire["failed_cleanup_sha256"] = CONTACT_NS8_R1_PREDECESSOR_CLEANUP_SHA256.into();
        ns8_r1_wire["confirmed_transfer_sha256"] = CONTACT_NS8_R1_CONFIRMED_TRANSFER_SHA256.into();
        ns8_r1_wire["checkpoint_height"] = CONTACT_NS8_R1_CHECKPOINT_HEIGHT.into();
        ns8_r1_wire["checkpoint_block_hash_hex"] = CONTACT_NS8_R1_CHECKPOINT_BLOCK_HEX.into();
        ns8_r1_wire["checkpoint_state_hash_hex"] = CONTACT_NS8_R1_CHECKPOINT_STATE_HEX.into();
        // The core DATA reader accepts it independently of financial lineage.
        let ns8_r1_raw = cec_core::cj::encode(&ns8_r1_wire).unwrap();
        VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
            .unwrap()
            .verify_clock_binding(&ns8_r1_raw, ns3_request.selection_sha256)
            .unwrap();
        let mut ns8_r1_request = ns3_request.clone();
        ns8_r1_request.clock = ns8_r1_raw;
        assert!(
            ns8_r1_request
                .bind(binding.clone(), authority.clone())
                .is_err()
        );
        // OBS2 supplies external-accounting/publication time only. Even an otherwise
        // valid successor clock cannot bind a new financial recovery grant.
        let mut obs2_wire = ns3_wire.clone();
        obs2_wire["schema"] = CLOCK_CONTACT_OBS2_SCHEMA.into();
        obs2_wire["run_ordinal"] = 21.into();
        obs2_wire["time_owner_decision_sha256"] = CONTACT_OBS2_TIME_OWNER_SHA256.into();
        obs2_wire["predecessor_clock_sha256"] = CONTACT_OBS2_PREDECESSOR_CLOCK_SHA256.into();
        obs2_wire["failed_clock_sha256"] = CONTACT_OBS2_PREDECESSOR_CLOCK_SHA256.into();
        obs2_wire["failed_selection_sha256"] = CONTACT_OBS2_PREDECESSOR_SELECTION_SHA256.into();
        obs2_wire["failed_cleanup_sha256"] = CONTACT_OBS2_PREDECESSOR_CLEANUP_SHA256.into();
        obs2_wire["confirmed_transfer_sha256"] = CONTACT_OBS2_CONFIRMED_TRANSFER_SHA256.into();
        obs2_wire["checkpoint_height"] = CONTACT_OBS2_CHECKPOINT_HEIGHT.into();
        obs2_wire["checkpoint_block_hash_hex"] = CONTACT_OBS2_CHECKPOINT_BLOCK_HEX.into();
        obs2_wire["checkpoint_state_hash_hex"] = CONTACT_OBS2_CHECKPOINT_STATE_HEX.into();
        // The core DATA reader accepts it independently of financial lineage.
        let obs2_raw = cec_core::cj::encode(&obs2_wire).unwrap();
        VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
            .unwrap()
            .verify_clock_binding(&obs2_raw, ns3_request.selection_sha256)
            .unwrap();
        let mut obs2_request = ns3_request.clone();
        obs2_request.clock = obs2_raw;
        assert!(
            obs2_request
                .bind(binding.clone(), authority.clone())
                .is_err()
        );
        // OBS3 supplies external-accounting/publication time only. Even an otherwise
        // valid successor clock cannot bind a new financial recovery grant.
        let mut obs3_wire = ns3_wire.clone();
        obs3_wire["schema"] = CLOCK_CONTACT_OBS3_SCHEMA.into();
        obs3_wire["run_ordinal"] = 22.into();
        obs3_wire["time_owner_decision_sha256"] = CONTACT_OBS3_TIME_OWNER_SHA256.into();
        obs3_wire["predecessor_clock_sha256"] = CONTACT_OBS3_PREDECESSOR_CLOCK_SHA256.into();
        obs3_wire["failed_clock_sha256"] = CONTACT_OBS3_PREDECESSOR_CLOCK_SHA256.into();
        obs3_wire["failed_selection_sha256"] = CONTACT_OBS3_PREDECESSOR_SELECTION_SHA256.into();
        obs3_wire["failed_cleanup_sha256"] = CONTACT_OBS3_PREDECESSOR_CLEANUP_SHA256.into();
        obs3_wire["confirmed_transfer_sha256"] = CONTACT_OBS3_CONFIRMED_TRANSFER_SHA256.into();
        obs3_wire["checkpoint_height"] = CONTACT_OBS3_CHECKPOINT_HEIGHT.into();
        obs3_wire["checkpoint_block_hash_hex"] = CONTACT_OBS3_CHECKPOINT_BLOCK_HEX.into();
        obs3_wire["checkpoint_state_hash_hex"] = CONTACT_OBS3_CHECKPOINT_STATE_HEX.into();
        // The core DATA reader accepts it independently of financial lineage.
        let obs3_raw = cec_core::cj::encode(&obs3_wire).unwrap();
        VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
            .unwrap()
            .verify_clock_binding(&obs3_raw, ns3_request.selection_sha256)
            .unwrap();
        let mut obs3_request = ns3_request.clone();
        obs3_request.clock = obs3_raw;
        assert!(
            obs3_request
                .bind(binding.clone(), authority.clone())
                .is_err()
        );
        // OBS5 supplies external-accounting/publication time only. Even an otherwise
        // valid successor clock cannot bind a new financial recovery grant.
        let mut obs5_wire = ns3_wire.clone();
        obs5_wire["schema"] = CLOCK_CONTACT_OBS5_SCHEMA.into();
        obs5_wire["run_ordinal"] = 23.into();
        obs5_wire["time_owner_decision_sha256"] = CONTACT_OBS5_TIME_OWNER_SHA256.into();
        obs5_wire["predecessor_clock_sha256"] = CONTACT_OBS5_PREDECESSOR_CLOCK_SHA256.into();
        obs5_wire["failed_clock_sha256"] = CONTACT_OBS5_PREDECESSOR_CLOCK_SHA256.into();
        obs5_wire["failed_selection_sha256"] = CONTACT_OBS5_PREDECESSOR_SELECTION_SHA256.into();
        obs5_wire["failed_cleanup_sha256"] = CONTACT_OBS5_PREDECESSOR_CLEANUP_SHA256.into();
        obs5_wire["confirmed_transfer_sha256"] = CONTACT_OBS5_CONFIRMED_TRANSFER_SHA256.into();
        obs5_wire["checkpoint_height"] = CONTACT_OBS5_CHECKPOINT_HEIGHT.into();
        obs5_wire["checkpoint_block_hash_hex"] = CONTACT_OBS5_CHECKPOINT_BLOCK_HEX.into();
        obs5_wire["checkpoint_state_hash_hex"] = CONTACT_OBS5_CHECKPOINT_STATE_HEX.into();
        // The core DATA reader accepts it independently of financial lineage.
        let obs5_raw = cec_core::cj::encode(&obs5_wire).unwrap();
        VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
            .unwrap()
            .verify_clock_binding(&obs5_raw, ns3_request.selection_sha256)
            .unwrap();
        let mut obs5_request = ns3_request.clone();
        obs5_request.clock = obs5_raw;
        assert!(
            obs5_request
                .bind(binding.clone(), authority.clone())
                .is_err()
        );
        // OBS6 supplies external-accounting/publication time only. Even an otherwise
        // valid successor clock cannot bind a new financial recovery grant.
        let mut obs6_wire = ns3_wire.clone();
        obs6_wire["schema"] = CLOCK_CONTACT_OBS6_SCHEMA.into();
        obs6_wire["run_ordinal"] = 24.into();
        obs6_wire["time_owner_decision_sha256"] = CONTACT_OBS6_TIME_OWNER_SHA256.into();
        obs6_wire["predecessor_clock_sha256"] = CONTACT_OBS6_PREDECESSOR_CLOCK_SHA256.into();
        obs6_wire["failed_clock_sha256"] = CONTACT_OBS6_PREDECESSOR_CLOCK_SHA256.into();
        obs6_wire["failed_selection_sha256"] = CONTACT_OBS6_PREDECESSOR_SELECTION_SHA256.into();
        obs6_wire["failed_cleanup_sha256"] = CONTACT_OBS6_PREDECESSOR_CLEANUP_SHA256.into();
        obs6_wire["confirmed_transfer_sha256"] = CONTACT_OBS6_CONFIRMED_TRANSFER_SHA256.into();
        obs6_wire["checkpoint_height"] = CONTACT_OBS6_CHECKPOINT_HEIGHT.into();
        obs6_wire["checkpoint_block_hash_hex"] = CONTACT_OBS6_CHECKPOINT_BLOCK_HEX.into();
        obs6_wire["checkpoint_state_hash_hex"] = CONTACT_OBS6_CHECKPOINT_STATE_HEX.into();
        // The core DATA reader accepts it independently of financial lineage.
        let obs6_raw = cec_core::cj::encode(&obs6_wire).unwrap();
        VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
            .unwrap()
            .verify_clock_binding(&obs6_raw, ns3_request.selection_sha256)
            .unwrap();
        let mut obs6_request = ns3_request.clone();
        obs6_request.clock = obs6_raw;
        assert!(
            obs6_request
                .bind(binding.clone(), authority.clone())
                .is_err()
        );
        let ns3_consumed = ContactTransferRecoveryConsumed { grant: ns3.clone() };
        for earlier in [&grant, &successor, &ns2, &ns3] {
            assert!(check_contact_recovery_unused(Some(&ns3_consumed), &binding, earlier).is_err());
        }
        // Actual encrypted pair/domain reader, including retained static clock
        // decoding. Equal rows are readable DATA and never issue a new permit.
        assert!(
            contact_pair_encrypted_snapshot(
                target.native,
                Some(&ns3_consumed),
                Some(&ns3_consumed)
            )
            .unwrap()
            .as_ref()
                == Some(&ns3_consumed)
        );
        assert!(contact_pair_encrypted_snapshot(target.native, Some(&ns3_consumed), None).is_err());
        assert!(contact_pair_encrypted_snapshot(target.native, None, Some(&ns3_consumed)).is_err());
        assert!(
            contact_pair_encrypted_snapshot(
                target.native,
                Some(&ns3_consumed),
                Some(&ns2_consumed)
            )
            .is_err()
        );
        for key in [
            "predecessor_clock_sha256",
            "failed_clock_sha256",
            "failed_selection_sha256",
            "time_owner_decision_sha256",
            "checkpoint_state_hash_hex",
        ] {
            let mut bad = ns3_consumed.clone();
            let mut clock = ns3_wire.clone();
            clock[key] = "00".repeat(32).into();
            bad.grant.clock = cec_core::cj::encode(&clock).unwrap();
            assert!(
                contact_pair_encrypted_snapshot(target.native, Some(&bad), Some(&bad)).is_err(),
                "crossed NS3 {key}"
            );
        }
        let mut crossed_successor = successor.clone();
        crossed_successor.selection_sha256[0] ^= 1;
        assert!(crossed_successor.validate().is_err());

        let mut stale_head = binding.clone();
        stale_head.source_head[0] ^= 1;
        assert!(check_contact_recovery_unused(None, &stale_head, &grant).is_err());
        assert_eq!(
            unchanged,
            serde_json::to_vec(&(&original_intent, &original_dispatch)).unwrap()
        );

        // An expired grant stays static history, never live permission.
        let mut expired = wire.clone();
        for key in ["start_unix", "action_deadline_unix", "deadline_unix"] {
            expired[key] = (wire[key].as_u64().unwrap() - 6601).into();
        }
        let mut old = grant;
        old.clock = cec_core::cj::encode(&expired).unwrap();
        old.validate().unwrap();
        assert!(old.check_live().is_err());
        let expired = ContactTransferRecoveryConsumed { grant: old };
        assert!(
            contact_pair_encrypted_snapshot(target.native, Some(&expired), Some(&expired))
                .unwrap()
                .as_ref()
                == Some(&expired)
        );
        assert!(check_contact_recovery_unused(Some(&expired), &binding, &ns2).is_err());
        assert!(contact_pair_encrypted_snapshot(target.native, Some(&expired), None).is_err());
        assert!(contact_pair_encrypted_snapshot(target.native, None, Some(&expired)).is_err());
        let mut crossed = expired.clone();
        crossed.grant.base.binding.preparation[0] ^= 1;
        assert!(
            contact_pair_encrypted_snapshot(target.native, Some(&expired), Some(&crossed)).is_err()
        );
        // Equal rows with a crossed clock selection still fail the genuine
        // grant's retained clock-binding check; expiry itself is accepted DATA.
        crossed = expired.clone();
        crossed.grant.selection_sha256[0] ^= 1;
        assert!(
            contact_pair_encrypted_snapshot(target.native, Some(&crossed), Some(&crossed)).is_err()
        );
    }

    pub(crate) fn reconciliation_operation_rows(
        request: &crate::wallet_store::pndr_send_store::SendRequestData,
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        let approval = request.supply.clone().unwrap();
        let operation = WorkflowOperation {
            request_association: None,
            command: request.local_command,
            native_command: request.command,
            intent: WorkflowIntent::Supply(approval.clone()),
        };
        let mut rows = Vec::new();
        rows.push((
            command_key(OPERATION, &operation.command)
                .unwrap()
                .as_bytes()
                .to_vec(),
            encode(&operation).unwrap().to_vec(),
        ));
        rows.push((
            current_key(NATIVE, &operation.native_command)
                .unwrap()
                .as_bytes()
                .to_vec(),
            encode(&operation.command).unwrap().to_vec(),
        ));
        rows.push((
            retained_key(&operation).unwrap(),
            encode(&operation).unwrap().to_vec(),
        ));
        rows.push((
            retained_key(&operation.command).unwrap(),
            encode(&operation.command).unwrap().to_vec(),
        ));
        rows.push((
            supply_sequence_key(&approval).unwrap(),
            encode(&operation.native_command).unwrap().to_vec(),
        ));
        rows
    }
    fn operational_completion_data() -> (
        cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
        ProtectedHandoverCompletion,
        OperationalClaimCompletion,
    ) {
        use cec_core::pndr_swaps_s08_extension::{
            VerifiedOperationalExtension, approved_permit_bytes,
        };
        let permit =
            VerifiedOperationalExtension::verify(&approved_permit_bytes().unwrap()).unwrap();
        let old = crate::swap_monitor::CompletionGrant {
            c1_progress_digest: [1; 32],
            c1_grant_digest: [2; 32],
            request_digest: [3; 32],
            intent_digest: [4; 32],
            public_preimage_digest: [5; 32],
            authority: crate::swap_monitor::RecoveredAuthority {
                wallet: [6; 32],
                pair: permit.publication_pair_identity(),
                generation: 2,
                session: [7; 32],
            },
            supplement: [8; 32],
            boot_id: "expired-data-fixture".into(),
            started_monotonic_ns: 1,
            action_deadline_monotonic_ns: 2,
            bounds: crate::swap_monitor::Bounds {
                start_unix: 100,
                deadline_unix: 101,
                max_height: 4095,
                max_ticks: 64,
                poll_seconds: 1,
                max_backoff_seconds: 8,
            },
        };
        let claim = permit.original_claim();
        let previous = ProtectedHandoverCompletion {
            native_command: claim.native_command,
            previous_release_completion_digest: [9; 32],
            completion: old.clone(),
            unused_time_predecessor: None,
        };
        let mut completion = old;
        completion.supplement = [10; 32];
        completion.started_monotonic_ns = 3;
        completion.action_deadline_monotonic_ns = 4;
        completion.bounds.start_unix = 102;
        completion.bounds.deadline_unix = 103;
        completion.bounds.max_height = permit.monitor_max_height();
        let row = OperationalClaimCompletion {
            native_command: claim.native_command,
            previous_handover_completion_digest: previous.digest().unwrap(),
            operational_extension_identity: permit.identity(),
            predecessor_consumed_marker_digest: claim.consumed_marker_sha256,
            completion,
        };
        (permit, previous, row)
    }
    #[test]
    fn operational_completion_is_distinct_expired_data_and_preserves_exact_lineage() {
        // Structural DATA only; no original candidate bytes or live capability.
        let (permit, previous, row) = operational_completion_data();
        assert!(row.completion.local_remaining().is_none());
        row.check_snapshot(&previous, &permit).unwrap();
        assert!(
            row.completion
                .check_retained_successor(&previous.completion)
                .is_err()
        );
        let raw = encode(&row).unwrap();
        let reopened: OperationalClaimCompletion = decode(&raw).unwrap();
        assert!(reopened == row);
        assert_eq!(reopened.digest().unwrap(), row.digest().unwrap());
        assert_ne!(
            key(SWAP_OPERATIONAL_COMPLETION, &row.native_command),
            key(SWAP_UNUSED_HANDOVER_TIME, &row.native_command)
        );
        let mut changed = vec![row.clone(); 11];
        changed[0].native_command[0] ^= 1;
        changed[1].previous_handover_completion_digest[0] ^= 1;
        changed[2].operational_extension_identity[0] ^= 1;
        changed[3].predecessor_consumed_marker_digest[0] ^= 1;
        changed[4].completion.bounds.max_height += 1;
        changed[5].completion.bounds.max_ticks += 1;
        changed[6].completion.request_digest[0] ^= 1;
        changed[7].completion.intent_digest[0] ^= 1;
        changed[8].completion.public_preimage_digest[0] ^= 1;
        changed[9].completion.authority.session[0] ^= 1;
        changed[10].completion.bounds.deadline_unix = row.completion.bounds.start_unix + 6601;
        for invalid in changed {
            assert!(invalid.check_snapshot(&previous, &permit).is_err());
        }
        let mut crossed = previous.clone();
        crossed.previous_release_completion_digest[0] ^= 1;
        assert!(row.check_snapshot(&crossed, &permit).is_err());
        let claim = permit.original_claim();
        let retained = RetainedCandidateCompletion {
            command: claim.command,
            native_command: claim.native_command,
            trade: claim.trade,
            consumed_unit4_grant_digest: [11; 32],
            transaction: claim.transaction,
            candidate_sha256: claim.candidate_sha256,
            proof_sha256: claim.proof_sha256,
            completion: previous.completion.clone(),
        };
        row.check_original(&retained, &permit).unwrap();
        for field in 0..3 {
            let mut changed = retained.clone();
            match field {
                0 => changed.transaction[0] ^= 1,
                1 => changed.candidate_sha256[0] ^= 1,
                _ => changed.proof_sha256[0] ^= 1,
            }
            assert!(row.check_original(&changed, &permit).is_err());
        }
    }
    #[test]
    fn operational_effect_lease_preserves_base_and_refuses_crossed_financial_fields() {
        // Structural DATA, not native qualification or a runtime capability.
        let (_, _, base) = operational_completion_data();
        let original = encode(&base).unwrap();
        let mut completion = base.completion.clone();
        completion.supplement = [21; 32];
        completion.started_monotonic_ns += 10;
        completion.action_deadline_monotonic_ns += 10;
        completion.bounds.start_unix += 10;
        completion.bounds.deadline_unix += 10;
        let lease = OperationalEffectLease {
            native_command: base.native_command,
            base_operational_completion_digest: base.digest().unwrap(),
            base_pin_sha256: hex::decode(OPERATIONAL_BASE_PIN_SHA256)
                .unwrap()
                .try_into()
                .unwrap(),
            base_query_sha256: hex::decode(OPERATIONAL_BASE_QUERY_SHA256)
                .unwrap()
                .try_into()
                .unwrap(),
            operational_extension_identity: base.operational_extension_identity,
            execution_selection_sha256: [24; 32],
            predecessor_clock_sha256: base.completion.supplement,
            master_authorization_sha256: hex::decode(
                "6238f3002190fa2006536d3a7564e21f0b50c131b7ea62a70ab1eff5fc9d2da9",
            )
            .unwrap()
            .try_into()
            .unwrap(),
            run_ordinal: 2,
            predecessor_effect_lease_digest: None,
            completion,
        };
        lease.check_base(&base).unwrap();
        assert!(lease.completion.local_remaining().is_none());
        let raw = encode(&lease).unwrap();
        let reopened: OperationalEffectLease = decode(&raw).unwrap();
        assert!(reopened == lease);
        assert!(encode(&base).unwrap() == original);
        assert_ne!(
            key(SWAP_OPERATIONAL_EFFECT_LEASE, &base.native_command),
            key(SWAP_OPERATIONAL_COMPLETION, &base.native_command)
        );
        for field in 0..13 {
            let mut wrong = lease.clone();
            match field {
                0 => wrong.native_command[0] ^= 1,
                1 => wrong.base_operational_completion_digest[0] ^= 1,
                2 => wrong.operational_extension_identity[0] ^= 1,
                3 => wrong.predecessor_clock_sha256[0] ^= 1,
                4 => wrong.master_authorization_sha256[0] ^= 1,
                5 => wrong.run_ordinal = 3,
                6 => wrong.completion.request_digest[0] ^= 1,
                7 => wrong.completion.intent_digest[0] ^= 1,
                8 => wrong.completion.public_preimage_digest[0] ^= 1,
                9 => wrong.completion.authority.session[0] ^= 1,
                10 => wrong.completion.bounds.max_height += 1,
                11 => wrong.completion.bounds.max_ticks += 1,
                _ => {
                    wrong.completion.bounds.deadline_unix =
                        wrong.completion.bounds.start_unix + 6601
                }
            }
            assert!(wrong.check_base(&base).is_err());
        }
        let mut crossed = base.clone();
        crossed.completion.intent_digest[0] ^= 1;
        assert!(lease.check_base(&crossed).is_err());
    }
    #[test]
    fn operational_effect_lease_clock_is_selected_and_expired_data_is_not_authority() {
        use cec_core::pndr_swaps_s08_extension::*;
        let (permit, _, base) = operational_completion_data();
        let selection = [24; 32];
        let wire = serde_json::json!({
            "schema":EFFECT_CLOCK_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":hex::encode([31;32]),"selection_sha256":hex::encode(selection),
            "permit_sha256":hex::encode(permit.permit_sha256()),"boot_id":base.completion.boot_id,
            "started_monotonic_ns":10000000000u64,"action_deadline_monotonic_ns":10210000000000u64,
            "deadline_monotonic_ns":10810000000000u64,"start_unix":200,"action_deadline_unix":10400,
            "deadline_unix":11000,"budget_seconds":10800,"cleanup_reserve_seconds":600,
            "master_authorization_sha256":EFFECT_MASTER_SHA256,"run_ordinal":2,
            "predecessor_clock_sha256":hex::encode(base.completion.supplement),
            "checkpoint_height":EFFECT_CHECKPOINT_HEIGHT,"checkpoint_block_hash_hex":EFFECT_CHECKPOINT_BLOCK_HEX,
            "checkpoint_state_hash_hex":EFFECT_CHECKPOINT_STATE_HEX
        });
        let clock = permit
            .verify_clock_binding(&serde_json::to_vec(&wire).unwrap(), selection)
            .unwrap();
        let mut completion = base.completion.clone();
        crate::pndr_owner_backend::claim_continuation::stamp_operational_inner_clock(
            &mut completion,
            &clock,
            10_000_000_000,
            200,
        )
        .unwrap();
        let lease = OperationalEffectLease {
            native_command: base.native_command,
            base_operational_completion_digest: base.digest().unwrap(),
            base_pin_sha256: hex::decode(OPERATIONAL_BASE_PIN_SHA256)
                .unwrap()
                .try_into()
                .unwrap(),
            base_query_sha256: hex::decode(OPERATIONAL_BASE_QUERY_SHA256)
                .unwrap()
                .try_into()
                .unwrap(),
            operational_extension_identity: permit.identity(),
            execution_selection_sha256: selection,
            predecessor_clock_sha256: base.completion.supplement,
            master_authorization_sha256: hex::decode(EFFECT_MASTER_SHA256)
                .unwrap()
                .try_into()
                .unwrap(),
            run_ordinal: 2,
            predecessor_effect_lease_digest: None,
            completion,
        };
        lease.check_base(&base).unwrap();
        lease.check_clock(&clock).unwrap();
        assert!(clock.check_live(&permit).is_err());
        assert!(lease.completion.local_remaining().is_none());
        let mut crossed = lease.clone();
        crossed.execution_selection_sha256[0] ^= 1;
        assert!(crossed.check_clock(&clock).is_err());
        crossed = lease.clone();
        crossed.completion.supplement[0] ^= 1;
        assert!(crossed.check_clock(&clock).is_err());
        crossed = lease.clone();
        crossed.predecessor_clock_sha256[0] ^= 1;
        assert!(crossed.check_clock(&clock).is_err());
    }
    #[test]
    fn operational_run3_and_run4_lease_preserve_run2_presence_bytes_and_refusals() {
        use cec_core::pndr_swaps_s08_extension::*;
        for ordinal in [3, 4] {
            let (permit, _, base) = operational_completion_data();
            let id = |raw: &str| -> Id { hex::decode(raw).unwrap().try_into().unwrap() };
            let mut previous = OperationalEffectLease {
                native_command: base.native_command,
                base_operational_completion_digest: base.digest().unwrap(),
                base_pin_sha256: id(OPERATIONAL_BASE_PIN_SHA256),
                base_query_sha256: id(OPERATIONAL_BASE_QUERY_SHA256),
                operational_extension_identity: permit.identity(),
                execution_selection_sha256: [24; 32],
                predecessor_clock_sha256: base.completion.supplement,
                master_authorization_sha256: id(EFFECT_MASTER_SHA256),
                run_ordinal: 2,
                predecessor_effect_lease_digest: None,
                completion: base.completion.clone(),
            };
            previous.completion.supplement = id(RUN3_PREDECESSOR_CLOCK_SHA256);
            previous.completion.started_monotonic_ns += 10;
            previous.completion.action_deadline_monotonic_ns += 10;
            previous.completion.bounds.start_unix += 10;
            previous.completion.bounds.deadline_unix += 10;
            previous.check_base(&base).unwrap();
            let previous_bytes = encode(&previous).unwrap();
            assert!(
                !serde_json::to_value(&previous)
                    .unwrap()
                    .as_object()
                    .unwrap()
                    .contains_key("predecessor_effect_lease_digest")
            );
            assert_eq!(
                previous.digest().unwrap(),
                cec_nam::digest(
                    b"CEC/SWAP/operational-effect-lease-run2/v1",
                    &[&serde_json::to_vec(&previous).unwrap()],
                )
            );
            let selection = [25; 32];
            let wire = serde_json::json!({
                "schema":if ordinal == 4 {CLOCK_RUN4_SCHEMA} else {CLOCK_RUN3_SCHEMA},"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
                "time_owner_decision_sha256":hex::encode([31;32]),"selection_sha256":hex::encode(selection),
                "permit_sha256":hex::encode(permit.permit_sha256()),"boot_id":base.completion.boot_id,
                "started_monotonic_ns":30000000000u64,"action_deadline_monotonic_ns":10230000000000u64,
                "deadline_monotonic_ns":10830000000000u64,"start_unix":300,"action_deadline_unix":10500,
                "deadline_unix":11100,"budget_seconds":10800,"cleanup_reserve_seconds":600,
                "master_authorization_sha256":EFFECT_MASTER_SHA256,"run_ordinal":ordinal,
                "predecessor_clock_sha256":RUN3_PREDECESSOR_CLOCK_SHA256,
                "checkpoint_height":RUN3_CHECKPOINT_HEIGHT,"checkpoint_block_hash_hex":RUN3_CHECKPOINT_BLOCK_HEX,
                "checkpoint_state_hash_hex":RUN3_CHECKPOINT_STATE_HEX
            });
            let clock = permit
                .verify_clock_binding(&serde_json::to_vec(&wire).unwrap(), selection)
                .unwrap();
            let mut next = previous.clone();
            next.run_ordinal = ordinal;
            next.execution_selection_sha256 = selection;
            next.predecessor_clock_sha256 = id(RUN3_PREDECESSOR_CLOCK_SHA256);
            next.predecessor_effect_lease_digest = Some(previous.digest().unwrap());
            crate::pndr_owner_backend::claim_continuation::stamp_operational_inner_clock(
                &mut next.completion,
                &clock,
                30_000_000_000,
                300,
            )
            .unwrap();
            next.check_previous(&base, Some(&previous)).unwrap();
            next.check_clock(&clock).unwrap();
            assert!(clock.check_live(&permit).is_err());
            assert!(next.completion.local_remaining().is_none());
            assert_ne!(previous.storage_key().unwrap(), next.storage_key().unwrap());
            assert!(next.check_previous(&base, None).is_err());
            let mut absent = next.clone();
            absent.predecessor_effect_lease_digest = None;
            absent.check_previous(&base, None).unwrap();
            assert!(absent.check_previous(&base, Some(&previous)).is_err());
            let bytes = encode(&next).unwrap();
            let reopened: OperationalEffectLease = decode(&bytes).unwrap();
            reopened.check_previous(&base, Some(&previous)).unwrap();
            assert!(encode(&previous).unwrap() == previous_bytes);
            assert!(encode(&reopened).unwrap() == bytes);
            for field in 0..8 {
                let mut wrong = next.clone();
                match field {
                    0 => wrong.predecessor_effect_lease_digest = Some([0; 32]),
                    1 => wrong.predecessor_clock_sha256[0] ^= 1,
                    2 => wrong.run_ordinal = 5,
                    3 => wrong.completion.request_digest[0] ^= 1,
                    4 => wrong.completion.intent_digest[0] ^= 1,
                    5 => wrong.completion.public_preimage_digest[0] ^= 1,
                    6 => wrong.completion.authority.session[0] ^= 1,
                    _ => wrong.base_operational_completion_digest[0] ^= 1,
                }
                assert!(wrong.check_previous(&base, Some(&previous)).is_err());
            }
            let mut crossed = next;
            crossed.execution_selection_sha256[0] ^= 1;
            assert!(crossed.check_clock(&clock).is_err());
        }
    }
    #[test]
    fn run5_lease_binds_run2_and_optional_run4_without_rewriting_either() {
        use cec_core::pndr_swaps_s08_extension::*;
        let (_, _, base) = operational_completion_data();
        let id = |s: &str| -> Id { hex::decode(s).unwrap().try_into().unwrap() };
        let permit =
            VerifiedOperationalExtension::verify(&approved_successor_permit_bytes().unwrap())
                .unwrap();
        let mut run2 = OperationalEffectLease {
            native_command: base.native_command,
            base_operational_completion_digest: base.digest().unwrap(),
            base_pin_sha256: id(OPERATIONAL_BASE_PIN_SHA256),
            base_query_sha256: id(OPERATIONAL_BASE_QUERY_SHA256),
            operational_extension_identity: base.operational_extension_identity,
            execution_selection_sha256: [24; 32],
            predecessor_clock_sha256: base.completion.supplement,
            master_authorization_sha256: id(EFFECT_MASTER_SHA256),
            run_ordinal: 2,
            predecessor_effect_lease_digest: None,
            completion: base.completion.clone(),
        };
        run2.completion.supplement = id(RUN4_PREDECESSOR_CLOCK_SHA256);
        run2.completion.started_monotonic_ns += 10;
        run2.completion.action_deadline_monotonic_ns += 10;
        run2.completion.bounds.start_unix += 10;
        run2.completion.bounds.deadline_unix += 10;
        let mut run4 = run2.clone();
        run4.run_ordinal = 4;
        run4.predecessor_clock_sha256 = run2.completion.supplement;
        run4.predecessor_effect_lease_digest = Some(run2.digest().unwrap());
        run4.completion.supplement = id(RUN5_PREDECESSOR_CLOCK_SHA256);
        run4.completion.started_monotonic_ns += 10;
        run4.completion.action_deadline_monotonic_ns += 10;
        run4.completion.bounds.start_unix += 10;
        run4.completion.bounds.deadline_unix += 10;
        run4.check_previous(&base, Some(&run2)).unwrap();
        let old2 = encode(&run2).unwrap();
        let old4 = encode(&run4).unwrap();
        let selection = [25; 32];
        let wire = serde_json::json!({"schema":CLOCK_RUN5_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":hex::encode([31;32]),"selection_sha256":hex::encode(selection),"permit_sha256":hex::encode(permit.permit_sha256()),
            "boot_id":base.completion.boot_id,"started_monotonic_ns":30_000_000_000u64,"action_deadline_monotonic_ns":10_230_000_000_000u64,
            "deadline_monotonic_ns":10_830_000_000_000u64,"start_unix":300,"action_deadline_unix":10500,"deadline_unix":11100,
            "budget_seconds":10800,"cleanup_reserve_seconds":600,"master_authorization_sha256":EFFECT_MASTER_SHA256,"run_ordinal":5,
            "predecessor_clock_sha256":RUN5_PREDECESSOR_CLOCK_SHA256,"checkpoint_height":RUN5_CHECKPOINT_HEIGHT,
            "checkpoint_block_hash_hex":RUN5_CHECKPOINT_BLOCK_HEX,"checkpoint_state_hash_hex":RUN5_CHECKPOINT_STATE_HEX});
        let clock = permit
            .verify_clock_binding(&serde_json::to_vec(&wire).unwrap(), selection)
            .unwrap();
        for (old_run2, old_run4) in [
            (None, None),
            (Some(&run2), None),
            (Some(&run2), Some(&run4)),
        ] {
            let mut next = run4.clone();
            next.run_ordinal = 5;
            next.operational_extension_identity = permit.identity();
            next.execution_selection_sha256 = selection;
            next.predecessor_clock_sha256 = id(RUN5_PREDECESSOR_CLOCK_SHA256);
            next.predecessor_effect_lease_digest =
                Some(OperationalEffectLease::run5_predecessor_digest(old_run2, old_run4).unwrap());
            crate::pndr_owner_backend::claim_continuation::stamp_operational_inner_clock(
                &mut next.completion,
                &clock,
                30_000_000_000,
                300,
            )
            .unwrap();
            next.check_run5_previous(&base, old_run2, old_run4).unwrap();
            next.check_clock(&clock).unwrap();
            assert_eq!(next.completion.bounds.max_height, 5119);
            assert!(
                next.completion
                    .check_retained_successor(&base.completion)
                    .is_err()
            );
            assert!(clock.check_live(&permit).is_err());
            assert_ne!(next.storage_key().unwrap(), run2.storage_key().unwrap());
            assert_ne!(next.storage_key().unwrap(), run4.storage_key().unwrap());
            let reopened: OperationalEffectLease = decode(&encode(&next).unwrap()).unwrap();
            reopened
                .check_run5_previous(&base, old_run2, old_run4)
                .unwrap();
            for field in 0..5 {
                let mut wrong = next.clone();
                match field {
                    0 => wrong.completion.bounds.max_height = 5120,
                    1 => wrong.operational_extension_identity = base.operational_extension_identity,
                    2 => wrong.predecessor_effect_lease_digest = None,
                    3 => wrong.completion.request_digest[0] ^= 1,
                    _ => wrong.predecessor_clock_sha256 = id(RUN4_PREDECESSOR_CLOCK_SHA256),
                }
                assert!(
                    wrong
                        .check_run5_previous(&base, old_run2, old_run4)
                        .is_err()
                );
            }
            if old_run2.is_some() {
                assert!(next.check_run5_previous(&base, None, old_run4).is_err());
            }
            if old_run4.is_some() {
                assert!(next.check_run5_previous(&base, old_run2, None).is_err());
            }
            // Five bounded future slots retain every observed old row and
            // each earlier new row, including the observed absence of Run5.
            let mut further = Vec::new();
            for ordinal in 6..=10 {
                let mut wire = wire.clone();
                wire["schema"] = CLOCK_FURTHER_SCHEMA.into();
                wire["master_authorization_sha256"] = FURTHER_MASTER_SHA256.into();
                wire["run_ordinal"] = ordinal.into();
                wire["checkpoint_height"] = FURTHER_CHECKPOINT_HEIGHT.into();
                wire["checkpoint_block_hash_hex"] = FURTHER_CHECKPOINT_BLOCK_HEX.into();
                wire["checkpoint_state_hash_hex"] = FURTHER_CHECKPOINT_STATE_HEX.into();
                wire["predecessor_clock_sha256"] = FURTHER_PREDECESSOR_CLOCK_SHA256.into();
                // Each prospective lease is later than the preceding lease.
                let delta = u64::from(ordinal - 5) * 10;
                for key in ["start_unix", "action_deadline_unix", "deadline_unix"] {
                    wire[key] = (wire[key].as_u64().unwrap() + delta).into();
                }
                for key in [
                    "started_monotonic_ns",
                    "action_deadline_monotonic_ns",
                    "deadline_monotonic_ns",
                ] {
                    wire[key] = (wire[key].as_u64().unwrap() + delta * 1_000_000_000).into();
                }
                let clock = permit
                    .verify_clock_binding(&serde_json::to_vec(&wire).unwrap(), selection)
                    .unwrap();
                let mut row = next.clone();
                row.run_ordinal = ordinal;
                row.master_authorization_sha256 = id(FURTHER_MASTER_SHA256);
                row.predecessor_clock_sha256 = id(FURTHER_PREDECESSOR_CLOCK_SHA256);
                row.predecessor_effect_lease_digest = Some(
                    OperationalEffectLease::further_predecessor_digest(
                        old_run2, old_run4, None, &further,
                    )
                    .unwrap(),
                );
                crate::pndr_owner_backend::claim_continuation::stamp_operational_inner_clock(
                    &mut row.completion,
                    &clock,
                    30_000_000_000 + delta * 1_000_000_000,
                    300 + delta,
                )
                .unwrap();
                row.check_clock(&clock).unwrap();
                row.check_further_previous(&base, old_run2, old_run4, None, &further)
                    .unwrap();
                let bytes = encode(&row).unwrap();
                let reopened: OperationalEffectLease = decode(&bytes).unwrap();
                assert_eq!(encode(&reopened).unwrap(), bytes);
                assert_ne!(row.storage_key().unwrap(), next.storage_key().unwrap());
                if !further.is_empty() {
                    assert!(
                        row.check_further_previous(&base, old_run2, old_run4, None, &[])
                            .is_err()
                    );
                }
                let mut crossed = row.clone();
                crossed.completion.request_digest[0] ^= 1;
                assert!(
                    crossed
                        .check_further_previous(&base, old_run2, old_run4, None, &further)
                        .is_err()
                );
                crossed = row.clone();
                crossed.run_ordinal = 11;
                assert!(crossed.storage_key().is_err());
                further.push(row);
                OperationalEffectLease::check_further_collection(
                    Some(&base),
                    old_run2,
                    None,
                    old_run4,
                    None,
                    &further,
                )
                .unwrap();
            }
            let mut crossed = further.clone();
            crossed.swap(0, 1);
            assert!(
                OperationalEffectLease::check_further_collection(
                    Some(&base),
                    old_run2,
                    None,
                    old_run4,
                    None,
                    &crossed
                )
                .is_err()
            );
        }
        assert_eq!(encode(&run2).unwrap(), old2);
        assert_eq!(encode(&run4).unwrap(), old4);
    }
    fn claim_frozen_case<T>(
        store: &mut WalletStore,
        wallet: Id,
        fault: u8,
        check: impl FnOnce(indexed_store::FrozenExport, &cec_abci::joint_head::Context, Id) -> Result<T>,
    ) -> Result<T> {
        let source = store.workflow_context()?;
        let mut context = cec_abci::joint_head::Context {
            network: source.network,
            config: source.config,
            profile: source.profile,
            genesis: source.genesis,
        };
        let mut rows = Vec::new();
        let mut cursor = None;
        loop {
            let page = store.engine.page(cursor.as_ref(), 128)?;
            rows.extend(page.rows.into_iter().map(|(k, v)| (k, v.to_vec())));
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        if fault == 4 {
            // Change only this disposable encrypted DATA snapshot to a valid
            // expired final clock. Retained live rows and permits stay intact.
            let index = rows
                .iter()
                .position(|(key, _)| key.starts_with(SWAP_CLAIM_UNKNOWN_REISSUE))
                .ok_or(WalletError::Request)?;
            let mut row: SwapClaimRecoveryUnknownReissue = decode(&rows[index].1)?;
            row.consumed.grant.completion.action_deadline_monotonic_ns =
                row.consumed.grant.completion.started_monotonic_ns + 1;
            row.consumed.grant.completion.bounds.deadline_unix =
                row.consumed.grant.completion.bounds.start_unix + 1;
            row.consumed
                .grant
                .validate_unknown_reissue(&row.predecessor)?;
            assert!(row.consumed.grant.completion.local_remaining().is_none());
            let native = row.consumed.grant.base.binding.native_command;
            let state_key = current_key(SWAP_CLAIM_UNKNOWN_REISSUE_STATE, &native)?;
            let state_index = rows
                .iter()
                .position(|(key, _)| key.as_slice() == state_key.as_bytes())
                .ok_or(WalletError::Request)?;
            let mut state: SwapClaimRecoveryState = decode(&rows[state_index].1)?;
            state.grant_digest = row.consumed.grant.digest()?;
            rows[index].1 = encode(&row)?.to_vec();
            rows[state_index].1 = encode(&state)?.to_vec();
        }
        if fault == 5 {
            // Change only this disposable encrypted DATA snapshot to a valid
            // expired Unit4 clock. Retained live rows and permits stay intact.
            let index = rows
                .iter()
                .position(|(key, _)| key.starts_with(SWAP_CLAIM_UNIT4_REISSUE))
                .ok_or(WalletError::Request)?;
            let mut row: SwapClaimRecoveryUnit4Reissue = decode(&rows[index].1)?;
            row.consumed.grant.completion.action_deadline_monotonic_ns =
                row.consumed.grant.completion.started_monotonic_ns + 1;
            row.consumed.grant.completion.bounds.deadline_unix =
                row.consumed.grant.completion.bounds.start_unix + 1;
            row.consumed
                .grant
                .validate_unit4_reissue(&row.predecessor)?;
            assert!(row.consumed.grant.completion.local_remaining().is_none());
            let native = row.consumed.grant.base.binding.native_command;
            let state_key = current_key(SWAP_CLAIM_UNIT4_REISSUE_STATE, &native)?;
            let state_index = rows
                .iter()
                .position(|(key, _)| key.as_slice() == state_key.as_bytes())
                .ok_or(WalletError::Request)?;
            let mut state: SwapClaimRecoveryState = decode(&rows[state_index].1)?;
            state.grant_digest = row.consumed.grant.digest()?;
            rows[index].1 = encode(&row)?.to_vec();
            rows[state_index].1 = encode(&state)?.to_vec();
        }
        if fault == 6 {
            // An orphan Unit4 must not hide its missing retained Unit3 parent.
            rows.retain(|(key, _)| !key.starts_with(SWAP_CLAIM_UNKNOWN_REISSUE));
        }
        if fault == 7 {
            let prefix = CurrentIndexKey::new(b"swap-monitor-state/")?;
            let (mut key, bytes) = rows
                .iter()
                .find(|(key, _)| key.starts_with(prefix.as_bytes()))
                .cloned()
                .ok_or(WalletError::Request)?;
            *key.last_mut().ok_or(WalletError::Request)? ^= 1;
            rows.push((key, bytes));
        }
        if fault == 8 || fault == 9 {
            let (_, bytes) = rows
                .iter()
                .find(|(key, _)| key.starts_with(SWAP_CLAIM_UNIT4_REISSUE))
                .ok_or(WalletError::Request)?;
            let row: SwapClaimRecoveryUnit4Reissue = decode(bytes)?;
            let native = row.consumed.grant.base.binding.native_command;
            if fault == 8 {
                // An incomplete retained frame set without an outbox is still
                // unsigned-history refusal, never absence of output work.
                let mut frame_key = key(b"p/nam-send-frames/", &native);
                frame_key.extend([0, 2]);
                rows.push((frame_key, encode(&vec![1u8])?.to_vec()));
            } else {
                let dispatch_key = current_key(PROOF_DISPATCH, &native)?;
                rows.retain(|(key, _)| key.as_slice() != dispatch_key.as_bytes());
            }
        }
        if fault == 13 {
            rows.retain(|(key, _)| !key.starts_with(SWAP_RETAINED_COMPLETION));
        }
        if fault == 14 {
            let (_, raw) = rows
                .iter_mut()
                .find(|(key, _)| key.starts_with(SWAP_PROTECTED_COMPLETION))
                .ok_or(WalletError::Request)?;
            let mut row: ProtectedCandidateCompletion = decode(raw)?;
            row.completion.action_deadline_monotonic_ns = row.completion.started_monotonic_ns + 1;
            row.completion.bounds.deadline_unix = row.completion.bounds.start_unix + 1;
            *raw = encode(&row)?.to_vec();
        }
        if fault == 21 {
            rows.retain(|(key, _)| !key.starts_with(SWAP_PROTECTED_HANDOVER_COMPLETION));
        }
        if fault == 22 || fault == 23 || fault == 24 {
            let (_, raw) = rows
                .iter_mut()
                .find(|(key, _)| key.starts_with(SWAP_UNUSED_HANDOVER_TIME))
                .ok_or(WalletError::Request)?;
            let mut row: ProtectedHandoverCompletion = decode(raw)?;
            if fault == 22 {
                row.unused_time_predecessor
                    .as_mut()
                    .unwrap()
                    .previous_release_completion_digest[0] ^= 1;
            } else if fault == 23 {
                row.completion.action_deadline_monotonic_ns =
                    row.completion.started_monotonic_ns + 1;
                row.completion.bounds.deadline_unix = row.completion.bounds.start_unix + 1;
            } else {
                let base = row.unused_time_predecessor.clone();
                row.unused_time_predecessor
                    .as_mut()
                    .unwrap()
                    .unused_time_predecessor = base;
            }
            *raw = encode(&row)?.to_vec();
        }
        if fault == 18 {
            rows.retain(|(key, _)| !key.starts_with(SWAP_PROTECTED_RELEASE_COMPLETION));
        }
        if fault == 19 || fault == 20 {
            let (_, raw) = rows
                .iter_mut()
                .find(|(key, _)| key.starts_with(SWAP_PROTECTED_HANDOVER_COMPLETION))
                .ok_or(WalletError::Request)?;
            let mut row: ProtectedHandoverCompletion = decode(raw)?;
            if fault == 19 {
                row.previous_release_completion_digest[0] ^= 1;
            } else {
                row.completion.action_deadline_monotonic_ns =
                    row.completion.started_monotonic_ns + 1;
                row.completion.bounds.deadline_unix = row.completion.bounds.start_unix + 1;
            }
            *raw = encode(&row)?.to_vec();
        }
        if fault == 15 {
            rows.retain(|(key, _)| !key.starts_with(SWAP_PROTECTED_READINESS_COMPLETION));
        }
        if fault == 16 || fault == 17 {
            let (_, raw) = rows
                .iter_mut()
                .find(|(key, _)| key.starts_with(SWAP_PROTECTED_RELEASE_COMPLETION))
                .ok_or(WalletError::Request)?;
            let mut row: ProtectedReleaseCompletion = decode(raw)?;
            if fault == 16 {
                row.previous_readiness_completion_digest[0] ^= 1;
            } else {
                row.completion.action_deadline_monotonic_ns =
                    row.completion.started_monotonic_ns + 1;
                row.completion.bounds.deadline_unix = row.completion.bounds.start_unix + 1;
            }
            *raw = encode(&row)?.to_vec();
        }
        if fault == 10 {
            rows.retain(|(key, _)| !key.starts_with(b"p/nam-send-outbox/"));
        }
        if fault == 25 {
            // Exact static extension DATA cannot attach to another fixture's
            // wallet/context or replace its missing original lineage.
            let (_, _, row) = operational_completion_data();
            rows.push((
                key(SWAP_OPERATIONAL_COMPLETION, &row.native_command),
                encode(&row)?.to_vec(),
            ));
        }
        if fault == 11 || fault == 12 {
            let index = rows
                .iter()
                .position(|(key, _)| key.starts_with(SWAP_RETAINED_COMPLETION))
                .ok_or(WalletError::Request)?;
            let mut row: RetainedCandidateCompletion = decode(&rows[index].1)?;
            if fault == 11 {
                row.candidate_sha256[0] ^= 1;
            } else {
                row.completion.action_deadline_monotonic_ns =
                    row.completion.started_monotonic_ns + 1;
                row.completion.bounds.deadline_unix = row.completion.bounds.start_unix + 1;
            }
            rows[index].1 = encode(&row)?.to_vec();
        }
        let (directory, mut reader) = indexed_store::tests::workflow_audit_snapshot(
            encode(&store.metadata)?.to_vec(),
            wallet,
            Sha256::digest(serde_json::to_vec(&context).unwrap()).into(),
            rows,
        );
        assert!(matches!(
            reader.check_native_writable(),
            Err(WalletError::Permissions)
        ));
        if fault == 2 {
            context.profile[0] ^= 1;
        }
        if fault == 3 {
            for entry in std::fs::read_dir(directory.join("objects")).unwrap() {
                let path = entry.unwrap().path();
                let mut bytes = std::fs::read(&path).unwrap();
                bytes[0] ^= 1;
                std::fs::write(path, bytes).unwrap();
            }
        }
        let result = check(
            indexed_store::tests::send_audit_frozen_snapshot(reader),
            &context,
            if fault == 1 { [99; 32] } else { wallet },
        );
        std::fs::remove_dir_all(directory).unwrap();
        result
    }
    fn claim_permit_frozen_case(
        store: &mut WalletStore,
        permit: &OwnerRecoveryPermit,
        operation: &WorkflowOperation,
        fault: u8,
    ) -> Result<()> {
        let wallet = match &permit.consumed {
            RecoveryConsumed::SwapClaim(row) => row.grant.completion.authority.wallet,
            _ => return Err(WalletError::Request),
        };
        claim_frozen_case(store, wallet, fault, |frozen, context, wallet| {
            frozen.check_swap_claim_recovery_permit(context, wallet, permit, operation)
        })
    }
    fn claim_presence_frozen_case(
        store: &mut WalletStore,
        wallet: Id,
        native: &Id,
        fault: u8,
    ) -> Result<(bool, bool)> {
        let (row, reissued) =
            claim_frozen_case(store, wallet, fault, |frozen, context, wallet| {
                frozen.swap_claim_recovery_data(context, wallet, native)
            })?;
        if fault != 4 && fault != 5 {
            // The fresh-selected DATA result must preserve every consumed and
            // mode field, not merely report matching presence booleans.
            let expected = store.swap_claim_recovery_data_rows(native, Some(wallet))?;
            assert!(row == expected.0 && reissued == expected.1);
            assert!(row == store.pndr_swap_claim_recovery(native)?);
        } else {
            assert!(
                row.as_ref()
                    .unwrap()
                    .0
                    .grant
                    .completion
                    .local_remaining()
                    .is_none()
            );
            assert!(reissued);
        }
        Ok((row.is_some(), reissued))
    }
    fn claim_monitor_frozen_case(
        store: &mut WalletStore,
        wallet: Id,
        trade: &Id,
        fault: u8,
    ) -> Result<Option<crate::swap_monitor::MonitorData>> {
        let row = claim_frozen_case(store, wallet, fault, |frozen, context, wallet| {
            frozen.swap_monitor_data(context, wallet, trade)
        })?;
        if fault == 0 {
            assert!(row == store.swap_monitor(trade)?);
        }
        Ok(row)
    }
    fn claim_projection_frozen_case(
        store: &mut WalletStore,
        wallet: Id,
        grant: &SwapClaimRecoveryGrant,
        fault: u8,
    ) -> Result<()> {
        let expected = store.swap_claim_recovery_projection(
            grant.trade,
            grant.prior_completion_digest,
            &grant.completion,
        )?;
        claim_frozen_case(store, wallet, fault, |frozen, context, wallet| {
            let actual = frozen.swap_claim_recovery_projection_data(
                context,
                wallet,
                grant.trade,
                grant.prior_completion_digest,
                &grant.completion,
            )?;
            assert!(actual == expected);
            Ok(())
        })
    }
    fn claim_audit_frozen_case(store: &mut WalletStore, wallet: Id, fault: u8) -> Result<()> {
        store.audit_swap_owner()?;
        claim_frozen_case(store, wallet, fault, |frozen, context, wallet| {
            frozen.audit_swap_owner_data(context, wallet)
        })
    }
    fn claim_binding_frozen_case(
        store: &mut WalletStore,
        wallet: Id,
        command: [u8; 16],
        native: Id,
        fault: u8,
    ) -> Result<()> {
        let source = store.workflow_context()?;
        let context = cec_abci::joint_head::Context {
            network: source.network,
            config: source.config,
            profile: source.profile,
            genesis: source.genesis,
        };
        let expected = store.owner_recovery_preparation_scoped(
            command,
            native,
            &context,
            wallet,
            RecoveryScope::SwapClaim,
        )?;
        claim_frozen_case(store, wallet, fault, |frozen, context, wallet| {
            let selected = frozen.selection_hash();
            let binding =
                frozen.swap_claim_recovery_binding_data(context, wallet, command, native)?;
            assert!(binding.command == command && binding.native_command == native);
            assert_eq!(binding.preparation, expected);
            assert_eq!(binding.source_head, selected);
            Ok(())
        })
    }
    fn claim_reconciliation_bundle_case(
        store: &mut WalletStore,
        trade_id: Id,
        native: Id,
        wallet: Id,
        refusals: bool,
    ) {
        let (child, state) = store
            .pndr_swap_claim_recovery_unit4_reissue(&native)
            .unwrap()
            .unwrap();
        let command = child.consumed.grant.base.binding.command;
        let intent = store.intent_data(&native).unwrap();
        let fee = intent.inputs[0];
        let outbox = store.pndr_outbox(&native).unwrap().unwrap();
        // Compare every bundled field with the original independent getter.
        let expected = RetainedSwapReconciliationData {
            child,
            state,
            retained: store
                .pndr_swap_retained_candidate_completion(&native)
                .unwrap(),
            protected: store
                .pndr_swap_protected_candidate_completion(&native)
                .unwrap(),
            readiness: store
                .pndr_swap_protected_readiness_completion(&native)
                .unwrap(),
            release: store
                .pndr_swap_protected_release_completion(&native)
                .unwrap(),
            handover: store
                .pndr_swap_protected_handover_completion(&native)
                .unwrap(),
            operational_completion: store.pndr_swap_operational_completion(&native).unwrap(),
            operational_effect_lease: store.pndr_swap_operational_effect_lease(&native).unwrap(),
            operational_effect_lease_run3: store
                .pndr_swap_operational_effect_lease_run3(&native)
                .unwrap(),
            operational_effect_lease_run4: store
                .pndr_swap_operational_effect_lease_run4(&native)
                .unwrap(),
            operational_further_leases: Vec::new(),
            operational_effect_lease_run5: store
                .pndr_swap_operational_effect_lease_run5(&native)
                .unwrap(),
            operation: store.pndr_workflow_operation(&command).unwrap().unwrap(),
            request: store.pndr_send_request(&native).unwrap().unwrap(),
            trade: store.swap_trade(&trade_id).unwrap(),
            intent_state: store.intent_state(&native).unwrap(),
            current_state: store.state_data(&outbox.tx).unwrap(),
            fee_lock: store.lock_data(&fee).unwrap(),
            initial_protection: store.pndr_workflow_initial_protection(&native).unwrap(),
            proof_dispatched: store.pndr_workflow_proof_dispatched(&native).unwrap(),
            frames: store.pndr_frames(&native).unwrap(),
            binding_digests: store.swap_claim_binding_digests(&native).unwrap().unwrap(),
            intent,
            outbox,
        };
        let actual = claim_frozen_case(store, wallet, 0, |frozen, context, wallet| {
            frozen
                .retained_swap_reconciliation_data(context, wallet, command, native, trade_id, fee)
        })
        .unwrap();
        assert!(encode(&actual.child).unwrap() == encode(&expected.child).unwrap());
        assert!(encode(&actual.state).unwrap() == encode(&expected.state).unwrap());
        assert!(encode(&actual.retained).unwrap() == encode(&expected.retained).unwrap());
        assert!(encode(&actual.protected).unwrap() == encode(&expected.protected).unwrap());
        assert!(encode(&actual.readiness).unwrap() == encode(&expected.readiness).unwrap());
        assert!(encode(&actual.release).unwrap() == encode(&expected.release).unwrap());
        assert!(encode(&actual.handover).unwrap() == encode(&expected.handover).unwrap());
        assert!(
            encode(&actual.operational_completion).unwrap()
                == encode(&expected.operational_completion).unwrap()
        );
        assert!(
            encode(&actual.operational_effect_lease).unwrap()
                == encode(&expected.operational_effect_lease).unwrap()
        );
        assert!(
            encode(&actual.operational_effect_lease_run3).unwrap()
                == encode(&expected.operational_effect_lease_run3).unwrap()
        );
        assert!(
            encode(&actual.operational_effect_lease_run4).unwrap()
                == encode(&expected.operational_effect_lease_run4).unwrap()
        );
        assert!(encode(&actual.operation).unwrap() == encode(&expected.operation).unwrap());
        assert!(encode(&actual.request).unwrap() == encode(&expected.request).unwrap());
        assert!(encode(&actual.intent).unwrap() == encode(&expected.intent).unwrap());
        assert!(encode(&actual.trade).unwrap() == encode(&expected.trade).unwrap());
        assert!(encode(&actual.outbox).unwrap() == encode(&expected.outbox).unwrap());
        assert!(encode(&actual.intent_state).unwrap() == encode(&expected.intent_state).unwrap());
        assert!(encode(&actual.current_state).unwrap() == encode(&expected.current_state).unwrap());
        assert!(encode(&actual.fee_lock).unwrap() == encode(&expected.fee_lock).unwrap());
        assert!(
            encode(&actual.initial_protection).unwrap()
                == encode(&expected.initial_protection).unwrap()
        );
        assert!(
            encode(&actual.proof_dispatched).unwrap()
                == encode(&expected.proof_dispatched).unwrap()
        );
        assert!(encode(&actual.frames).unwrap() == encode(&expected.frames).unwrap());
        assert!(
            encode(&actual.binding_digests).unwrap() == encode(&expected.binding_digests).unwrap()
        );
        if refusals {
            assert!(
                claim_frozen_case(store, wallet, 0, |frozen, context, wallet| {
                    frozen.swap_operational_completion_data(context, wallet, &native)
                })
                .unwrap()
                .is_none()
            );
            for fault in [1, 2, 3] {
                assert!(
                    claim_frozen_case(store, wallet, fault, |frozen, context, wallet| {
                        frozen.swap_operational_completion_data(context, wallet, &native)
                    })
                    .is_err()
                );
            }
            let (_, _, operational) = operational_completion_data();
            assert!(
                claim_frozen_case(store, wallet, 25, |frozen, context, wallet| {
                    frozen.swap_operational_completion_data(
                        context,
                        wallet,
                        &operational.native_command,
                    )
                })
                .is_err()
            );
            for fault in [1, 2, 3, 6, 9, 10, 18, 19] {
                assert!(
                    claim_frozen_case(store, wallet, fault, |frozen, context, wallet| frozen
                        .retained_swap_reconciliation_data(
                            context, wallet, command, native, trade_id, fee
                        ))
                    .is_err()
                );
            }
            let expired = claim_frozen_case(store, wallet, 20, |frozen, context, wallet| {
                frozen.retained_swap_reconciliation_data(
                    context, wallet, command, native, trade_id, fee,
                )
            })
            .unwrap();
            assert!(
                expired
                    .handover
                    .unwrap()
                    .completion
                    .local_remaining()
                    .is_none()
            );
            assert!(encode(&expired.outbox).unwrap() == encode(&expected.outbox).unwrap());
            assert!(
                claim_frozen_case(store, wallet, 0, |frozen, context, wallet| frozen
                    .retained_swap_reconciliation_data(
                        context, wallet, [0; 16], native, trade_id, fee
                    ))
                .is_err()
            );
        }
    }
    fn claim_retained_time_data_case(
        store: &mut WalletStore,
        trade: &crate::wallet_store::swap_owner_store::TradeData,
        previous: &SwapClaimRecoveryUnit4Reissue,
        wallet: Id,
    ) -> ProtectedHandoverCompletion {
        use crate::wallet_store::pndr_send_store::{
            ExposurePresumption, RetainedOutput, SignedOutboxData,
        };
        let native = previous.consumed.grant.base.binding.native_command;
        let request = store.pndr_send_request(&native).unwrap().unwrap();
        let plan = request.swap.as_ref().unwrap();
        assert_eq!(
            request.legs.len() + request.changes.len(),
            plan.ordinary_outputs().unwrap().len()
        );
        let (approved, _) = trade.restore(&trade.native, trade.owner).unwrap();
        // The existing fixture is structural DATA: these exact openings and
        // contexts are real, but the one-byte proof is never a native proof or
        // monetary acceptance claim. The authorized native run owns that case.
        let candidate = cec_nam::operation::Candidate {
            body: plan
                .public()
                .unwrap()
                .body(
                    approved.intent().context.clone(),
                    cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                )
                .unwrap(),
            proof: vec![1],
            signature: None,
        };
        let tx = candidate.identity().unwrap();
        let mut outputs = Vec::new();
        for (index, opening) in plan.ordinary_outputs().unwrap() {
            let (context, key, recovery_key, role, leg) = if (index as usize) < request.legs.len() {
                let leg = &request.legs[index as usize];
                (
                    &leg.recipient.context,
                    &leg.recipient.key,
                    &leg.recipient.recovery_key,
                    1,
                    Some(index as usize),
                )
            } else {
                (
                    &request.change_context,
                    &request.sender_key,
                    &request.sender_recovery_key,
                    2,
                    None,
                )
            };
            let context = cec_crypto::pndr_nd1::Context::decode(context).unwrap();
            let payload = cec_nam::private::Payload {
                request: None,
                context: candidate.body.context.identity(),
                transaction: tx,
                output_index: index,
                association: cec_nam::private::Association {
                    recipient: opening.owner.bytes(),
                    delivery_key: cec_crypto::pndr_nd1::key_id(key).unwrap(),
                    recovery_key: cec_crypto::pndr_nd1::key_id(recovery_key).unwrap(),
                    generation: context.generation(),
                    purpose: cec_nam::private::KeyPurpose::Delivery,
                },
                opening,
            };
            outputs.push(RetainedOutput {
                payload: payload.encode().unwrap().to_vec(),
                role,
                leg,
            });
        }
        let outbox = SignedOutboxData {
            command: native,
            tx,
            bytes: candidate.encode().unwrap(),
            outputs,
            exposure: ExposurePresumption::PotentialExternalExposure,
        };
        let mut batch = store.batch();
        batch
            .retained(key(b"p/nam-send-outbox/", &native), &outbox)
            .unwrap();
        batch
            .current(
                current_key(b"proof-intent/", &native).unwrap(),
                &IntentState::Proved { tx },
            )
            .unwrap();
        batch
            .current(
                state_key(&tx).unwrap(),
                &StateData {
                    state: CurrentState::Pending,
                    latest_event: 0,
                },
            )
            .unwrap();
        let intent = store.intent_data(&native).unwrap();
        for nf in &intent.inputs {
            batch
                .current(lock_key(nf).unwrap(), &LockData { original: tx })
                .unwrap();
        }
        store.commit(batch).unwrap();
        store.pndr_outbox(&native).unwrap().unwrap();
        let mut completion = previous.consumed.grant.completion.clone();
        completion.supplement = [131; 32];
        completion.started_monotonic_ns += 1;
        completion.action_deadline_monotonic_ns += 1;
        completion.bounds.start_unix += 1;
        completion.bounds.deadline_unix += 1;
        let retained = RetainedCandidateCompletion {
            command: previous.consumed.grant.base.binding.command,
            native_command: native,
            trade: trade.id,
            consumed_unit4_grant_digest: previous.consumed.grant.digest().unwrap(),
            transaction: tx,
            candidate_sha256: Sha256::digest(&outbox.bytes).into(),
            proof_sha256: Sha256::digest(&candidate.proof).into(),
            completion,
        };
        retained.check_snapshot(previous).unwrap();
        for field in 0..4 {
            let mut crossed = retained.clone();
            match field {
                0 => crossed.completion.request_digest[0] ^= 1,
                1 => crossed.completion.authority.wallet[0] ^= 1,
                2 => crossed.completion.bounds.max_height += 1,
                _ => crossed.completion.supplement = previous.consumed.grant.completion.supplement,
            }
            assert!(crossed.check_snapshot(previous).is_err());
        }
        let mut expired = retained.clone();
        expired.completion.action_deadline_monotonic_ns =
            expired.completion.started_monotonic_ns + 1;
        expired.completion.bounds.deadline_unix = expired.completion.bounds.start_unix + 1;
        assert!(
            store
                .select_swap_retained_candidate_completion(expired)
                .is_err()
        );
        assert!(
            store
                .pndr_swap_retained_candidate_completion(&native)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .select_swap_retained_candidate_completion(retained.clone())
                .unwrap()
        );
        assert!(
            !store
                .select_swap_retained_candidate_completion(retained.clone())
                .unwrap()
        );
        for field in 0..4 {
            let mut crossed = retained.clone();
            match field {
                0 => crossed.transaction[0] ^= 1,
                1 => crossed.candidate_sha256[0] ^= 1,
                2 => crossed.consumed_unit4_grant_digest[0] ^= 1,
                _ => crossed.completion.supplement[0] ^= 1,
            }
            assert!(
                store
                    .select_swap_retained_candidate_completion(crossed)
                    .is_err()
            );
        }
        for fault in [0, 1, 2, 3, 6, 10, 11] {
            let result = claim_frozen_case(store, wallet, fault, |frozen, context, wallet| {
                frozen.swap_retained_candidate_completion_data(context, wallet, &native)
            });
            if fault == 0 {
                assert!(result.unwrap().as_ref() == Some(&retained));
            } else {
                assert!(result.is_err());
            }
        }
        let expired = claim_frozen_case(store, wallet, 12, |frozen, context, wallet| {
            frozen.swap_retained_candidate_completion_data(context, wallet, &native)
        })
        .unwrap()
        .unwrap();
        assert!(expired.completion.local_remaining().is_none());
        let absent_time = claim_monitor_frozen_case(store, wallet, &trade.id, 13)
            .unwrap()
            .unwrap();
        assert!(absent_time.retained_completion.is_none());
        assert!(absent_time.action_bounds() == &previous.consumed.grant.completion.bounds);
        let expired_monitor = claim_monitor_frozen_case(store, wallet, &trade.id, 12)
            .unwrap()
            .unwrap();
        assert!(expired_monitor.local_action_remaining().is_none());
        assert!(!expired_monitor.permits_action(retained.completion.bounds.start_unix, 0));
        let old_bytes = store
            .engine
            .read(&key(SWAP_RETAINED_COMPLETION, &native))
            .unwrap()
            .unwrap();
        let mut completion = retained.completion.clone();
        completion.supplement = [132; 32];
        completion.started_monotonic_ns += 1;
        completion.action_deadline_monotonic_ns += 1;
        completion.bounds.start_unix += 1;
        completion.bounds.deadline_unix += 1;
        let protected = ProtectedCandidateCompletion {
            native_command: native,
            previous_retained_completion_digest: retained.digest().unwrap(),
            completion,
        };
        // Component DATA selects through the private storage kernel. The live
        // installer separately requires verified current protected stage and inputs.
        let mut crossed = protected.clone();
        crossed.previous_retained_completion_digest[0] ^= 1;
        assert!(
            store
                .select_swap_protected_candidate_completion(crossed, &retained)
                .is_err()
        );
        let mut expired = protected.clone();
        expired.completion.action_deadline_monotonic_ns =
            expired.completion.started_monotonic_ns + 1;
        expired.completion.bounds.deadline_unix = expired.completion.bounds.start_unix + 1;
        assert!(
            store
                .select_swap_protected_candidate_completion(expired, &retained)
                .is_err()
        );
        assert!(
            store
                .pndr_swap_protected_candidate_completion(&native)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .select_swap_protected_candidate_completion(protected.clone(), &retained)
                .unwrap()
        );
        assert!(
            !store
                .select_swap_protected_candidate_completion(protected.clone(), &retained)
                .unwrap()
        );
        let mut replacement = protected.clone();
        replacement.completion.supplement[0] ^= 1;
        assert!(
            store
                .select_swap_protected_candidate_completion(replacement, &retained)
                .is_err()
        );
        assert_eq!(
            store
                .engine
                .read(&key(SWAP_RETAINED_COMPLETION, &native))
                .unwrap()
                .unwrap()
                .as_slice(),
            old_bytes.as_slice()
        );
        for fault in [0, 10, 12, 13, 14] {
            let observed = claim_frozen_case(store, wallet, fault, |frozen, context, wallet| {
                frozen.swap_protected_candidate_completion_data(context, wallet, &native)
            });
            match fault {
                0 => assert!(observed.unwrap().as_ref() == Some(&protected)),
                14 => assert!(
                    observed
                        .unwrap()
                        .unwrap()
                        .completion
                        .local_remaining()
                        .is_none()
                ),
                _ => assert!(observed.is_err()),
            }
        }
        let protected_key = key(SWAP_PROTECTED_COMPLETION, &native);
        let protected_bytes = store.engine.read(&protected_key).unwrap().unwrap();
        let mut completion = protected.completion.clone();
        completion.supplement = [133; 32];
        completion.started_monotonic_ns += 1;
        completion.action_deadline_monotonic_ns += 1;
        completion.bounds.start_unix += 1;
        completion.bounds.deadline_unix += 1;
        let readiness = ProtectedReadinessCompletion {
            native_command: native,
            previous_protected_completion_digest: protected.digest().unwrap(),
            completion,
        };
        let mut crossed = readiness.clone();
        crossed.previous_protected_completion_digest[0] ^= 1;
        assert!(
            store
                .select_swap_protected_readiness_completion(crossed)
                .is_err()
        );
        assert!(
            store
                .select_swap_protected_readiness_completion(readiness.clone())
                .unwrap()
        );
        assert!(
            !store
                .select_swap_protected_readiness_completion(readiness.clone())
                .unwrap()
        );
        assert_eq!(
            store
                .engine
                .read(&protected_key)
                .unwrap()
                .unwrap()
                .as_slice(),
            protected_bytes.as_slice()
        );
        assert!(
            claim_frozen_case(store, wallet, 0, |frozen, context, wallet| {
                frozen.swap_protected_readiness_completion_data(context, wallet, &native)
            })
            .unwrap()
            .as_ref()
                == Some(&readiness)
        );
        let readiness_key = key(SWAP_PROTECTED_READINESS_COMPLETION, &native);
        let readiness_bytes = store.engine.read(&readiness_key).unwrap().unwrap();
        let mut completion = readiness.completion.clone();
        completion.supplement = [134; 32];
        completion.started_monotonic_ns += 1;
        completion.action_deadline_monotonic_ns += 1;
        completion.bounds.start_unix += 1;
        completion.bounds.deadline_unix += 1;
        let release = ProtectedReleaseCompletion {
            native_command: native,
            previous_readiness_completion_digest: readiness.digest().unwrap(),
            completion,
        };
        let mut crossed = release.clone();
        crossed.previous_readiness_completion_digest[0] ^= 1;
        assert!(
            store
                .select_swap_protected_release_completion(crossed)
                .is_err()
        );
        let mut expired = release.clone();
        expired.completion.action_deadline_monotonic_ns =
            expired.completion.started_monotonic_ns + 1;
        expired.completion.bounds.deadline_unix = expired.completion.bounds.start_unix + 1;
        assert!(
            store
                .select_swap_protected_release_completion(expired)
                .is_err()
        );
        assert!(
            store
                .select_swap_protected_release_completion(release.clone())
                .unwrap()
        );
        assert!(
            !store
                .select_swap_protected_release_completion(release.clone())
                .unwrap()
        );
        let mut replacement = release.clone();
        replacement.completion.supplement[0] ^= 1;
        assert!(
            store
                .select_swap_protected_release_completion(replacement)
                .is_err()
        );
        assert_eq!(
            store
                .engine
                .read(&readiness_key)
                .unwrap()
                .unwrap()
                .as_slice(),
            readiness_bytes.as_slice()
        );
        for fault in [0, 1, 2, 3, 6, 10, 11, 13, 15, 16, 17] {
            let read = claim_frozen_case(store, wallet, fault, |frozen, context, wallet| {
                frozen.swap_protected_release_completion_data(context, wallet, &native)
            });
            match fault {
                0 => assert!(read.unwrap().as_ref() == Some(&release)),
                17 => assert!(
                    read.unwrap()
                        .unwrap()
                        .completion
                        .local_remaining()
                        .is_none()
                ),
                _ => assert!(read.is_err()),
            }
        }
        let release_key = key(SWAP_PROTECTED_RELEASE_COMPLETION, &native);
        let release_bytes = store.engine.read(&release_key).unwrap().unwrap();
        let mut completion = release.completion.clone();
        completion.supplement = [135; 32];
        completion.started_monotonic_ns += 1;
        completion.action_deadline_monotonic_ns += 1;
        completion.bounds.start_unix += 1;
        completion.bounds.deadline_unix += 1;
        let handover = ProtectedHandoverCompletion {
            native_command: native,
            previous_release_completion_digest: release.digest().unwrap(),
            completion,
            unused_time_predecessor: None,
        };
        let mut crossed = handover.clone();
        crossed.previous_release_completion_digest[0] ^= 1;
        assert!(
            store
                .select_swap_protected_handover_completion(crossed)
                .is_err()
        );
        let mut expired = handover.clone();
        expired.completion.action_deadline_monotonic_ns =
            expired.completion.started_monotonic_ns + 1;
        expired.completion.bounds.deadline_unix = expired.completion.bounds.start_unix + 1;
        assert!(
            store
                .select_swap_protected_handover_completion(expired)
                .is_err()
        );
        assert!(
            store
                .select_swap_protected_handover_completion(handover.clone())
                .unwrap()
        );
        assert!(
            !store
                .select_swap_protected_handover_completion(handover.clone())
                .unwrap()
        );
        let mut replacement = handover.clone();
        replacement.completion.supplement[0] ^= 1;
        assert!(
            store
                .select_swap_protected_handover_completion(replacement)
                .is_err()
        );
        assert_eq!(
            store.engine.read(&release_key).unwrap().unwrap().as_slice(),
            release_bytes.as_slice()
        );
        for fault in [0, 1, 2, 3, 6, 10, 11, 13, 15, 16, 18, 19, 20] {
            let read = claim_frozen_case(store, wallet, fault, |frozen, context, wallet| {
                frozen.swap_protected_handover_completion_data(context, wallet, &native)
            });
            match fault {
                0 => assert!(read.unwrap().as_ref() == Some(&handover)),
                20 => assert!(
                    read.unwrap()
                        .unwrap()
                        .completion
                        .local_remaining()
                        .is_none()
                ),
                _ => assert!(read.is_err()),
            }
        }
        claim_reconciliation_bundle_case(store, trade.id, native, wallet, true);
        let base_key = key(SWAP_PROTECTED_HANDOVER_COMPLETION, &native);
        let base_bytes = store.engine.read(&base_key).unwrap().unwrap();
        let base_digest = handover.digest().unwrap();
        let base_json = serde_json::to_value(&handover).unwrap();
        assert!(
            !base_json
                .as_object()
                .unwrap()
                .contains_key("unused_time_predecessor")
        );
        let reopened_base: ProtectedHandoverCompletion = serde_json::from_value(base_json).unwrap();
        assert!(encode(&reopened_base).unwrap().as_slice() == base_bytes.as_slice());
        assert_eq!(reopened_base.digest().unwrap(), base_digest);
        let mut completion = handover.completion.clone();
        completion.supplement = [136; 32];
        completion.started_monotonic_ns += 1;
        completion.action_deadline_monotonic_ns += 1;
        completion.bounds.start_unix += 1;
        completion.bounds.deadline_unix += 1;
        let amended = ProtectedHandoverCompletion {
            native_command: native,
            previous_release_completion_digest: handover.previous_release_completion_digest,
            completion,
            unused_time_predecessor: Some(Box::new(handover.clone())),
        };
        assert!(
            store
                .select_swap_unused_handover_time_amendment(amended.clone(), || Err(
                    WalletError::RecoveryGuarded
                ))
                .is_err()
        );
        assert!(
            store
                .engine
                .read(&key(SWAP_UNUSED_HANDOVER_TIME, &native))
                .unwrap()
                .is_none()
        );
        let mut crossed = amended.clone();
        crossed
            .unused_time_predecessor
            .as_mut()
            .unwrap()
            .completion
            .supplement[0] ^= 1;
        assert!(
            store
                .select_swap_unused_handover_time_amendment(crossed, || Ok(()))
                .is_err()
        );
        let mut expired = amended.clone();
        expired.completion.action_deadline_monotonic_ns =
            expired.completion.started_monotonic_ns + 1;
        expired.completion.bounds.deadline_unix = expired.completion.bounds.start_unix + 1;
        assert!(
            store
                .select_swap_unused_handover_time_amendment(expired, || Ok(()))
                .is_err()
        );
        assert!(
            store
                .select_swap_unused_handover_time_amendment(amended.clone(), || Ok(()))
                .unwrap()
        );
        assert!(
            !store
                .select_swap_unused_handover_time_amendment(amended.clone(), || Ok(()))
                .unwrap()
        );
        let mut replacement = amended.clone();
        replacement.completion.supplement[0] ^= 1;
        assert!(
            store
                .select_swap_unused_handover_time_amendment(replacement, || Ok(()))
                .is_err()
        );
        assert!(store.engine.read(&base_key).unwrap().unwrap().as_slice() == base_bytes.as_slice());
        for fault in [0, 21, 22, 23, 24] {
            let result = claim_frozen_case(store, wallet, fault, |frozen, context, wallet| {
                frozen.swap_protected_handover_completion_data(context, wallet, &native)
            });
            match fault {
                0 => assert!(result.unwrap().as_ref() == Some(&amended)),
                23 => assert!(
                    result
                        .unwrap()
                        .unwrap()
                        .completion
                        .local_remaining()
                        .is_none()
                ),
                _ => assert!(result.is_err()),
            }
        }
        let handover = amended;
        let mut batch = store.batch();
        batch
            .current(
                state_key(&tx).unwrap(),
                &StateData {
                    state: CurrentState::Final,
                    latest_event: 0,
                },
            )
            .unwrap();
        for nf in &intent.inputs {
            batch.removed.push(lock_key(nf).unwrap());
        }
        store.commit(batch).unwrap();
        assert!(
            store
                .pndr_swap_retained_candidate_completion(&native)
                .unwrap()
                .as_ref()
                == Some(&retained)
        );
        assert!(
            claim_frozen_case(store, wallet, 0, |frozen, context, wallet| frozen
                .swap_retained_candidate_completion_data(context, wallet, &native))
            .unwrap()
            .as_ref()
                == Some(&retained)
        );
        assert!(
            store
                .pndr_swap_protected_candidate_completion(&native)
                .unwrap()
                .as_ref()
                == Some(&protected)
        );
        assert!(
            store
                .pndr_swap_protected_release_completion(&native)
                .unwrap()
                .as_ref()
                == Some(&release)
        );
        assert!(
            store
                .pndr_swap_protected_handover_completion(&native)
                .unwrap()
                .as_ref()
                == Some(&handover)
        );
        claim_reconciliation_bundle_case(store, trade.id, native, wallet, false);
        claim_recovery_snapshot_case(store, trade, native);
        handover
    }
    fn claim_recovery_snapshot_case(
        store: &mut WalletStore,
        trade: &crate::wallet_store::swap_owner_store::TradeData,
        native: Id,
    ) {
        use crate::wallet_store::swap_owner_store::{NativeRecoveryCommand, NativeRecoveryState};
        fn json<T: Serialize>(row: &T) -> String {
            cec_api::encode(&serde_json::to_vec(row).unwrap())
        }
        let intent = store.intent_data(&native).unwrap();
        let command = NativeRecoveryCommand {
            command: native,
            request: json(&store.pndr_send_request(&native).unwrap().unwrap()),
            intent: json(&intent),
            workflow: json(&store.pndr_workflow_native_operation(native).unwrap()),
            intent_state: json(&store.intent_state(&native).unwrap()),
            outbox: json(&store.pndr_outbox(&native).unwrap()),
            reservation: store
                .optional(&key(b"p/swap-consumption/", &native))
                .unwrap(),
            exposure: store.optional(&key(b"p/swap-exposure/", &native)).unwrap(),
            input_locks: intent
                .inputs
                .iter()
                .map(|nf| json(&store.lock_data(nf).unwrap()))
                .collect(),
            proof_dispatched: store.pndr_workflow_proof_dispatched(&native).unwrap(),
        };
        let (original, original_state) = store
            .pndr_swap_claim_recovery_original(&native)
            .unwrap()
            .unwrap();
        let (first, first_state) = store
            .pndr_swap_claim_recovery_reissue(&native)
            .unwrap()
            .unwrap();
        let (unit3, unit3_state) = store
            .pndr_swap_claim_recovery_unknown_reissue(&native)
            .unwrap()
            .unwrap();
        let (unit4, unit4_state) = store
            .pndr_swap_claim_recovery_unit4_reissue(&native)
            .unwrap()
            .unwrap();
        // Structural snapshot DATA from the existing component, not a native
        // checkpoint or a current provider/writer qualification.
        let snapshot = NativeRecoveryState {
            schema: "cec-swap-native-recovery-state-v1".into(),
            owner: trade.owner,
            generation: store.generation(),
            native_head: [127; 32],
            observed_floor: store.metadata.observed_floor.clone(),
            private_floor: store.metadata.private_floor.clone(),
            trade: trade.clone(),
            approval: trade.approval_data(),
            handoff: store.swap_handoff(&trade.id).unwrap(),
            external: store
                .required(&key(b"p/swap-external-history/", &trade.id))
                .unwrap(),
            monitor_enrollment: store.optional(&key(b"p/swap-monitor/", &trade.id)).unwrap(),
            monitor: store.swap_monitor_original(&trade.id).unwrap(),
            monitor_successor_enrollment: store
                .optional(&key(b"p/swap-monitor-successor/", &trade.id))
                .unwrap(),
            monitor_successor: store.swap_monitor_successor(&trade.id).unwrap(),
            public_preimage: store.swap_public_preimage(&native).unwrap(),
            monitor_completion_enrollment: store
                .optional(&key(b"p/swap-monitor-completion/", &trade.id))
                .unwrap(),
            monitor_completion: store.swap_monitor_completion(&trade.id).unwrap(),
            claim_recovery: Some(original),
            claim_recovery_state: Some(original_state),
            claim_recovery_reissue: Some(first),
            claim_recovery_reissue_state: Some(first_state),
            claim_recovery_unknown_reissue: Some(unit3),
            claim_recovery_unknown_reissue_state: Some(unit3_state),
            claim_recovery_unit4_reissue: Some(unit4.clone()),
            claim_recovery_unit4_reissue_state: Some(unit4_state.clone()),
            retained_candidate_completion: store
                .pndr_swap_retained_candidate_completion(&native)
                .unwrap(),
            protected_candidate_completion: store
                .pndr_swap_protected_candidate_completion(&native)
                .unwrap(),
            protected_readiness_completion: store
                .pndr_swap_protected_readiness_completion(&native)
                .unwrap(),
            protected_release_completion: store
                .pndr_swap_protected_release_completion(&native)
                .unwrap(),
            protected_handover_completion: store
                .pndr_swap_protected_handover_completion(&native)
                .unwrap(),
            operational_completion: store.pndr_swap_operational_completion(&native).unwrap(),
            operational_effect_lease: store.pndr_swap_operational_effect_lease(&native).unwrap(),
            operational_effect_lease_run3: store
                .pndr_swap_operational_effect_lease_run3(&native)
                .unwrap(),
            operational_effect_lease_run4: store
                .pndr_swap_operational_effect_lease_run4(&native)
                .unwrap(),
            operational_further_leases: Vec::new(),
            operational_effect_lease_run5: store
                .pndr_swap_operational_effect_lease_run5(&native)
                .unwrap(),
            bitcoin_approval: None,
            bitcoin_reservations: vec![],
            funding: vec![],
            commands: vec![command],
        };
        let raw = snapshot.canonical_bytes().unwrap();
        let reopened = NativeRecoveryState::from_canonical(&raw).unwrap();
        assert!(reopened.operational_completion.is_none());
        assert!(reopened.operational_effect_lease.is_none());
        assert!(reopened.operational_effect_lease_run3.is_none());
        assert!(reopened.operational_effect_lease_run4.is_none());
        assert!(reopened.operational_effect_lease_run5.is_none());
        assert!(
            !serde_json::from_slice::<serde_json::Value>(&raw)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("operational_effect_lease_run5")
        );
        assert!(
            !serde_json::from_slice::<serde_json::Value>(&raw)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("operational_effect_lease_run4")
        );
        assert!(
            !serde_json::from_slice::<serde_json::Value>(&raw)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("operational_effect_lease_run3")
        );
        assert!(
            !serde_json::to_value(&reopened)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("operational_effect_lease")
        );
        assert!(
            !serde_json::from_slice::<serde_json::Value>(&raw)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("operational_completion")
        );
        let (_, _, operational) = operational_completion_data();
        let mut orphan = snapshot.clone();
        orphan.operational_completion = Some(operational);
        orphan.protected_handover_completion = None;
        assert!(orphan.validate().is_err());
        assert!(reopened.claim_recovery_unit4_reissue.as_ref() == Some(&unit4));
        assert!(reopened.claim_recovery_unit4_reissue_state.as_ref() == Some(&unit4_state));
        assert!(reopened.protected_candidate_completion == snapshot.protected_candidate_completion);
        assert!(reopened.protected_readiness_completion == snapshot.protected_readiness_completion);
        assert!(reopened.protected_release_completion == snapshot.protected_release_completion);
        assert!(reopened.protected_handover_completion == snapshot.protected_handover_completion);
        if reopened.protected_handover_completion.is_some() {
            let mut missing = reopened.clone();
            missing.protected_release_completion = None;
            assert!(missing.validate().is_err());
            let mut crossed = reopened.clone();
            crossed
                .protected_handover_completion
                .as_mut()
                .unwrap()
                .previous_release_completion_digest[0] ^= 1;
            assert!(crossed.validate().is_err());
        } else {
            assert!(
                !serde_json::to_value(&reopened)
                    .unwrap()
                    .as_object()
                    .unwrap()
                    .contains_key("protected_handover_completion")
            );
        }
        if reopened.protected_release_completion.is_some() {
            let mut missing = reopened.clone();
            missing.protected_readiness_completion = None;
            assert!(missing.validate().is_err());
            let mut crossed = reopened.clone();
            crossed
                .protected_release_completion
                .as_mut()
                .unwrap()
                .previous_readiness_completion_digest[0] ^= 1;
            assert!(crossed.validate().is_err());
        } else {
            assert!(
                !serde_json::to_value(&reopened)
                    .unwrap()
                    .as_object()
                    .unwrap()
                    .contains_key("protected_release_completion")
            );
        }
        if reopened.protected_readiness_completion.is_some() {
            let mut crossed = reopened.clone();
            crossed.protected_candidate_completion = None;
            assert!(crossed.validate().is_err());
        }
        if reopened.protected_candidate_completion.is_some() {
            let mut missing = reopened.clone();
            missing.retained_candidate_completion = None;
            assert!(missing.validate().is_err());
        } else {
            assert!(
                !serde_json::to_value(&reopened)
                    .unwrap()
                    .as_object()
                    .unwrap()
                    .contains_key("protected_candidate_completion")
            );
        }
        assert_eq!(
            reopened.canonical_bytes().unwrap().as_slice(),
            raw.as_slice()
        );
        for fault in 0..4 {
            let mut broken = reopened.clone();
            match fault {
                0 => broken.claim_recovery_unknown_reissue = None,
                1 => broken.claim_recovery_unit4_reissue_state = None,
                2 => {
                    broken
                        .claim_recovery_unit4_reissue
                        .as_mut()
                        .unwrap()
                        .predecessor
                        .base
                        .binding
                        .preparation[0] ^= 1
                }
                _ => {
                    broken
                        .claim_recovery_unknown_reissue_state
                        .as_mut()
                        .unwrap()
                        .mode = crate::swap_monitor::Mode::Paused
                }
            }
            assert!(broken.validate().is_err());
        }
    }
    pub(crate) fn claim_recovery_data_case(
        store: &mut WalletStore,
        trade: &crate::wallet_store::swap_owner_store::TradeData,
        old: crate::swap_monitor::MonitorData,
        completion: crate::swap_monitor::CompletionGrant,
        prior: Id,
    ) {
        let native = old.native_command;
        let context = cec_abci::joint_head::Context {
            network: trade.native.network,
            config: trade.native.configuration,
            profile: trade.native.nam.proof,
            genesis: trade.native.nam.genesis,
        };
        let mut base = recovery_record().grant;
        base.binding.command = old.policy.command;
        base.binding.native_command = native;
        base.binding.preparation = store
            .owner_recovery_preparation_scoped(
                old.policy.command,
                native,
                &context,
                completion.authority.wallet,
                RecoveryScope::SwapClaim,
            )
            .unwrap();
        base.request_sha256 = completion.request_digest;
        let grant = SwapClaimRecoveryGrant {
            base,
            trade: trade.id,
            prior_completion_digest: prior,
            completion,
        };
        grant.validate().unwrap();
        let before = encode(&old).unwrap();
        let old_json = serde_json::to_vec(&old).unwrap();
        let old_digest = old.progress_digest().unwrap();
        assert!(
            !serde_json::to_value(&old)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("retained_completion")
        );
        let reopened: crate::swap_monitor::MonitorData = serde_json::from_slice(&old_json).unwrap();
        assert_eq!(serde_json::to_vec(&reopened).unwrap(), old_json);
        assert_eq!(reopened.progress_digest().unwrap(), old_digest);
        // Component DATA is deliberately no current writer. The public
        // consumption boundary must refuse it; only its atomic storage kernel
        // is selected below to test durable joins and the opaque RAM result.
        assert!(
            store
                .pndr_consume_swap_claim_recovery(grant.clone())
                .is_err()
        );
        let wallet = grant.completion.authority.wallet;
        assert_eq!(
            store.pndr_swap_claim_recovery_presence(&native).unwrap(),
            (false, false)
        );
        assert_eq!(
            claim_presence_frozen_case(store, wallet, &native, 0).unwrap(),
            (false, false)
        );
        let permit = store
            .select_swap_claim_recovery(grant.clone(), crate::swap_monitor::Mode::Enabled)
            .unwrap();
        let operation = store
            .pndr_workflow_operation(&old.policy.command)
            .unwrap()
            .unwrap();
        assert!(permit.is_swap_claim() && permit.matches(&operation));
        store
            .pndr_check_owner_recovery_permit(&permit, &operation)
            .unwrap();
        let mut crossed = operation.clone();
        crossed.native_command[0] ^= 1;
        assert!(
            store
                .pndr_check_owner_recovery_permit(&permit, &crossed)
                .is_err()
        );
        assert!(
            store
                .select_swap_claim_recovery(grant.clone(), crate::swap_monitor::Mode::Enabled)
                .is_err()
        );
        let selected = store.swap_monitor(&trade.id).unwrap().unwrap();
        assert!(selected.recovery_completion.as_ref() == Some(&grant.completion));
        assert_eq!(selected.ticks, 4);
        assert_eq!(
            store
                .swap_monitor_original(&trade.id)
                .unwrap()
                .unwrap()
                .ticks,
            3
        );
        assert_eq!(
            encode(&store.swap_monitor_completion(&trade.id).unwrap().unwrap()).unwrap(),
            before
        );
        let (row, state) = store.pndr_swap_claim_recovery(&native).unwrap().unwrap();
        assert_eq!(
            store.pndr_swap_claim_recovery_presence(&native).unwrap(),
            (true, false)
        );
        assert_eq!(
            claim_presence_frozen_case(store, wallet, &native, 0).unwrap(),
            (true, false)
        );
        let mut paused = selected.clone();
        paused.mode = crate::swap_monitor::Mode::Paused;
        store.retain_swap_monitor(&paused).unwrap();
        assert!(
            store
                .pndr_check_owner_recovery_permit(&permit, &operation)
                .is_err()
        );
        store.retain_swap_monitor(&selected).unwrap();
        store
            .pndr_check_owner_recovery_permit(&permit, &operation)
            .unwrap();
        let mut expired = grant.completion.clone();
        expired.started_monotonic_ns = 0;
        expired.action_deadline_monotonic_ns = 1;
        assert!(expired.valid() && expired.local_remaining().is_none());
        let mut expired_monitor = selected.clone();
        expired_monitor.recovery_completion = Some(expired);
        expired_monitor.check(trade).unwrap();
        assert!(!expired_monitor.permits_action(grant.completion.bounds.start_unix, 10));
        // A historical consumed row remains readable once output/protection
        // work exists. Those are active-permit checks, not archive audit gates.
        let mut batch = store.batch();
        batch
            .current(
                current_key(b"proof-intent/", &native).unwrap(),
                &IntentState::Proved { tx: [97; 32] },
            )
            .unwrap();
        store.commit(batch).unwrap();
        assert!(store.pndr_swap_claim_recovery(&native).unwrap().is_some());
        assert!(claim_binding_frozen_case(store, wallet, old.policy.command, native, 0).is_err());
        assert_eq!(
            store.pndr_swap_claim_recovery_presence(&native).unwrap(),
            (true, false)
        );
        assert_eq!(
            claim_presence_frozen_case(store, wallet, &native, 0).unwrap(),
            (true, false)
        );
        assert!(
            store
                .pndr_check_owner_recovery_permit(&permit, &operation)
                .is_err()
        );
        let mut batch = store.batch();
        batch
            .current(
                current_key(b"proof-intent/", &native).unwrap(),
                &IntentState::Prepared,
            )
            .unwrap();
        store.commit(batch).unwrap();
        let mut batch = store.batch();
        batch
            .removed
            .push(current_key(SWAP_CLAIM_RECOVERY_STATE, &native).unwrap());
        store.commit(batch).unwrap();
        assert!(store.pndr_swap_claim_recovery(&native).is_err());
        assert!(store.pndr_swap_claim_recovery_presence(&native).is_err());
        assert!(claim_presence_frozen_case(store, wallet, &native, 0).is_err());
        assert!(store.swap_monitor(&trade.id).is_err());
        let mut batch = store.batch();
        batch
            .current(
                current_key(SWAP_CLAIM_RECOVERY_STATE, &native).unwrap(),
                &state,
            )
            .unwrap();
        store.commit(batch).unwrap();
        assert!(
            store.pndr_swap_claim_recovery(&native).unwrap().as_ref()
                == Some(&(row.clone(), state.clone()))
        );
        let mut changed = grant.clone();
        changed.base.request_sha256[0] ^= 1;
        assert!(changed.validate().is_err());
        assert!(
            store
                .pndr_consume_swap_claim_recovery(grant.clone())
                .is_err()
        );
        let original_bytes = encode(&row).unwrap();
        let original_state_bytes = encode(&state).unwrap();
        let mut replacement = grant.clone();
        replacement.base.binding.source_head = [101; 32];
        replacement.base.owner_decision_sha256 = [102; 32];
        replacement.base.evidence_sha256 = [103; 32];
        replacement.completion.supplement = [104; 32];
        replacement.completion.started_monotonic_ns += 1;
        replacement.completion.action_deadline_monotonic_ns += 1;
        replacement.completion.bounds.start_unix += 1;
        replacement.completion.bounds.deadline_unix += 1;
        // An explicit prospective supersession may begin before the old clock
        // expires. It never changes that old record or inherits its decision.
        replacement.validate_startup_reissue(&grant).unwrap();
        assert!(replacement.completion.bounds.start_unix < grant.completion.bounds.deadline_unix);
        for field in 0..10 {
            let mut crossed = replacement.clone();
            match field {
                0 => crossed.base.owner_decision_sha256 = grant.base.owner_decision_sha256,
                1 => crossed.base.evidence_sha256 = grant.base.evidence_sha256,
                2 => crossed.base.binding.preparation[0] ^= 1,
                3 => crossed.base.binding.native_command[0] ^= 1,
                4 => crossed.completion.public_preimage_digest[0] ^= 1,
                5 => crossed.completion.supplement = grant.completion.supplement,
                6 => crossed.completion.authority.generation += 1,
                7 => crossed.completion.bounds.max_height += 1,
                8 => {
                    crossed.completion.started_monotonic_ns = grant.completion.started_monotonic_ns
                }
                _ => crossed.prior_completion_digest[0] ^= 1,
            }
            assert!(crossed.validate_startup_reissue(&grant).is_err());
        }
        assert!(
            store
                .pndr_reissue_swap_claim_recovery(&grant, replacement.clone())
                .is_err()
        );
        let reissued = store
            .select_swap_claim_reissue(&grant, replacement.clone())
            .unwrap();
        let (disposition, reissue_state) = store
            .pndr_swap_claim_recovery_reissue(&native)
            .unwrap()
            .unwrap();
        disposition.check_snapshot(&row).unwrap();
        reissue_state.check_snapshot(&disposition.consumed).unwrap();
        assert_eq!(
            store.pndr_swap_claim_recovery_presence(&native).unwrap(),
            (true, true)
        );
        assert_eq!(
            claim_presence_frozen_case(store, wallet, &native, 0).unwrap(),
            (true, true)
        );
        assert!(
            store
                .pndr_check_owner_recovery_permit(&permit, &operation)
                .is_err()
        );
        store
            .pndr_check_owner_recovery_permit(&reissued, &operation)
            .unwrap();
        assert!(
            store
                .select_swap_claim_reissue(&grant, replacement.clone())
                .is_err()
        );
        assert!(
            store
                .select_swap_claim_reissue(&replacement, replacement.clone())
                .is_err()
        );
        let (still_original, still_state) = store
            .pndr_swap_claim_recovery_original(&native)
            .unwrap()
            .unwrap();
        assert_eq!(encode(&still_original).unwrap(), original_bytes);
        assert_eq!(encode(&still_state).unwrap(), original_state_bytes);
        let mut crossed_state = state.clone();
        crossed_state.mode = crate::swap_monitor::Mode::Paused;
        let mut crossed = store.batch();
        crossed
            .current(
                current_key(SWAP_CLAIM_RECOVERY_STATE, &native).unwrap(),
                &crossed_state,
            )
            .unwrap();
        store.commit(crossed).unwrap();
        assert!(store.pndr_swap_claim_recovery(&native).is_err());
        assert!(store.pndr_swap_claim_recovery_presence(&native).is_err());
        assert!(claim_presence_frozen_case(store, wallet, &native, 0).is_err());
        let mut restore = store.batch();
        restore
            .current(
                current_key(SWAP_CLAIM_RECOVERY_STATE, &native).unwrap(),
                &state,
            )
            .unwrap();
        store.commit(restore).unwrap();
        assert_eq!(
            encode(&store.swap_monitor_completion(&trade.id).unwrap().unwrap()).unwrap(),
            before
        );
        let mut missing = store.batch();
        missing
            .removed
            .push(current_key(SWAP_CLAIM_REISSUE_STATE, &native).unwrap());
        store.commit(missing).unwrap();
        assert!(store.pndr_swap_claim_recovery(&native).is_err());
        assert!(store.pndr_swap_claim_recovery_presence(&native).is_err());
        assert!(claim_presence_frozen_case(store, wallet, &native, 0).is_err());
        let mut rollback = store.batch();
        rollback
            .current(
                current_key(SWAP_CLAIM_REISSUE_STATE, &native).unwrap(),
                &state,
            )
            .unwrap();
        store.commit(rollback).unwrap();
        assert!(store.pndr_swap_claim_recovery(&native).is_err());
        assert!(store.pndr_swap_claim_recovery_presence(&native).is_err());
        assert!(claim_presence_frozen_case(store, wallet, &native, 0).is_err());
        let mut restore = store.batch();
        restore
            .current(
                current_key(SWAP_CLAIM_REISSUE_STATE, &native).unwrap(),
                &reissue_state,
            )
            .unwrap();
        store.commit(restore).unwrap();
        let mut missing = store.batch();
        missing
            .removed
            .push(current_key(SWAP_CLAIM_RECOVERY_STATE, &native).unwrap());
        store.commit(missing).unwrap();
        assert!(store.pndr_swap_claim_recovery(&native).is_err());
        assert!(store.pndr_swap_claim_recovery_presence(&native).is_err());
        assert!(claim_presence_frozen_case(store, wallet, &native, 0).is_err());
        let mut restore = store.batch();
        restore
            .current(
                current_key(SWAP_CLAIM_RECOVERY_STATE, &native).unwrap(),
                &state,
            )
            .unwrap();
        store.commit(restore).unwrap();
        // A separate final amendment accepts UNKNOWN without rewriting either
        // the original selection or the first startup-only child.
        let first_child_bytes = encode(&disposition).unwrap();
        let first_mode_bytes = encode(&reissue_state).unwrap();
        let mut final_grant = replacement.clone();
        final_grant.base.binding.source_head = [111; 32];
        final_grant.base.owner_decision_sha256 = [112; 32];
        final_grant.base.evidence_sha256 = [113; 32];
        final_grant.completion.supplement = [114; 32];
        final_grant.completion.started_monotonic_ns += 1;
        final_grant.completion.action_deadline_monotonic_ns += 1;
        final_grant.completion.bounds.start_unix += 1;
        final_grant.completion.bounds.deadline_unix += 1;
        final_grant.validate_unknown_reissue(&replacement).unwrap();
        assert!(
            store
                .pndr_reissue_swap_claim_unknown(&replacement, final_grant.clone(), [115; 32])
                .is_err()
        );
        let mut expired = final_grant.clone();
        expired.completion.action_deadline_monotonic_ns =
            expired.completion.started_monotonic_ns + 1;
        expired.completion.bounds.deadline_unix = expired.completion.bounds.start_unix + 1;
        expired.validate_unknown_reissue(&replacement).unwrap();
        assert!(expired.completion.local_remaining().is_none());
        assert!(
            store
                .select_swap_claim_unknown(&replacement, expired, [115; 32])
                .is_err()
        );
        assert!(
            store
                .pndr_swap_claim_recovery_unknown_reissue(&native)
                .unwrap()
                .is_none()
        );
        let final_permit = store
            .select_swap_claim_unknown(&replacement, final_grant.clone(), [115; 32])
            .unwrap();
        let (final_row, final_mode) = store
            .pndr_swap_claim_recovery_unknown_reissue(&native)
            .unwrap()
            .unwrap();
        final_row.check_snapshot(&disposition).unwrap();
        assert_eq!(
            store.pndr_swap_claim_recovery_presence(&native).unwrap(),
            (true, true)
        );
        for fault in 0..4 {
            let presence = claim_presence_frozen_case(store, wallet, &native, fault);
            if fault == 0 {
                assert_eq!(presence.unwrap(), (true, true));
            } else {
                assert!(presence.is_err());
            }
        }
        assert!(
            store
                .pndr_check_owner_recovery_permit(&reissued, &operation)
                .is_err()
        );
        store
            .pndr_check_owner_recovery_permit(&final_permit, &operation)
            .unwrap();
        assert!(
            store
                .select_swap_claim_unknown(&replacement, final_grant.clone(), [115; 32])
                .is_err()
        );
        assert!(
            store
                .select_swap_claim_unknown(&grant, final_grant.clone(), [115; 32])
                .is_err()
        );
        for fault in 0..4 {
            let result = claim_permit_frozen_case(store, &final_permit, &operation, fault);
            if fault == 0 {
                result.unwrap();
            } else {
                assert!(result.is_err());
            }
        }
        assert!(claim_permit_frozen_case(store, &reissued, &operation, 0).is_err());
        assert_eq!(
            claim_presence_frozen_case(store, wallet, &native, 4).unwrap(),
            (true, true)
        );
        assert!(claim_permit_frozen_case(store, &final_permit, &operation, 4).is_err());
        let mut crossed = final_row.clone();
        crossed.ordinal = 2;
        assert!(crossed.check_snapshot(&disposition).is_err());
        crossed = final_row.clone();
        crossed.query_report_sha256 = [0; 32];
        assert!(crossed.check_snapshot(&disposition).is_err());
        crossed = final_row.clone();
        crossed.predecessor = grant.clone();
        assert!(crossed.check_snapshot(&disposition).is_err());
        let mut missing = store.batch();
        missing
            .removed
            .push(current_key(SWAP_CLAIM_UNKNOWN_REISSUE_STATE, &native).unwrap());
        store.commit(missing).unwrap();
        assert!(store.pndr_swap_claim_recovery(&native).is_err());
        assert!(store.pndr_swap_claim_recovery_presence(&native).is_err());
        assert!(claim_presence_frozen_case(store, wallet, &native, 0).is_err());
        let mut rollback = store.batch();
        rollback
            .current(
                current_key(SWAP_CLAIM_UNKNOWN_REISSUE_STATE, &native).unwrap(),
                &reissue_state,
            )
            .unwrap();
        store.commit(rollback).unwrap();
        assert!(store.pndr_swap_claim_recovery(&native).is_err());
        assert!(store.pndr_swap_claim_recovery_presence(&native).is_err());
        assert!(claim_presence_frozen_case(store, wallet, &native, 0).is_err());
        let mut restore = store.batch();
        restore
            .current(
                current_key(SWAP_CLAIM_UNKNOWN_REISSUE_STATE, &native).unwrap(),
                &final_mode,
            )
            .unwrap();
        store.commit(restore).unwrap();
        let (unchanged_first, unchanged_mode) = store
            .pndr_swap_claim_recovery_reissue(&native)
            .unwrap()
            .unwrap();
        assert_eq!(encode(&unchanged_first).unwrap(), first_child_bytes);
        assert_eq!(encode(&unchanged_mode).unwrap(), first_mode_bytes);
        // Unit4 is one fixed append-only child of this actual Unit3 grant.
        // A fresh UNKNOWN query is a binding, never a zero-worker assertion.
        let unit3_bytes = encode(&final_row).unwrap();
        let unit3_mode_bytes = encode(&final_mode).unwrap();
        let mut unit4_grant = final_grant.clone();
        unit4_grant.base.binding.source_head = [121; 32];
        unit4_grant.base.owner_decision_sha256 = [122; 32];
        unit4_grant.base.evidence_sha256 = [123; 32];
        unit4_grant.base.failed_actor_sha256 = [124; 32];
        unit4_grant.completion.supplement = [125; 32];
        unit4_grant.completion.started_monotonic_ns += 1;
        unit4_grant.completion.action_deadline_monotonic_ns += 1;
        unit4_grant.completion.bounds.start_unix += 1;
        unit4_grant.completion.bounds.deadline_unix += 1;
        unit4_grant.validate_unit4_reissue(&final_grant).unwrap();
        assert!(
            store
                .pndr_reissue_swap_claim_unit4(&final_grant, unit4_grant.clone(), [126; 32])
                .is_err()
        );
        let mut expired = unit4_grant.clone();
        expired.completion.action_deadline_monotonic_ns =
            expired.completion.started_monotonic_ns + 1;
        expired.completion.bounds.deadline_unix = expired.completion.bounds.start_unix + 1;
        assert!(expired.completion.local_remaining().is_none());
        assert!(
            store
                .select_swap_claim_unit4(&final_grant, expired, [126; 32])
                .is_err()
        );
        assert!(
            store
                .pndr_swap_claim_recovery_unit4_reissue(&native)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .select_swap_claim_unit4(&final_grant, unit4_grant.clone(), [0; 32])
                .is_err()
        );
        assert!(
            store
                .select_swap_claim_unit4(&replacement, unit4_grant.clone(), [126; 32])
                .is_err()
        );
        let unit4_permit = store
            .select_swap_claim_unit4(&final_grant, unit4_grant.clone(), [126; 32])
            .unwrap();
        let (unit4_row, unit4_mode) = store
            .pndr_swap_claim_recovery_unit4_reissue(&native)
            .unwrap()
            .unwrap();
        unit4_row.check_snapshot(&final_row).unwrap();
        claim_recovery_snapshot_case(store, trade, native);
        assert!(
            store
                .pndr_check_owner_recovery_permit(&final_permit, &operation)
                .is_err()
        );
        assert!(claim_permit_frozen_case(store, &final_permit, &operation, 0).is_err());
        store
            .pndr_check_owner_recovery_permit(&unit4_permit, &operation)
            .unwrap();
        claim_permit_frozen_case(store, &unit4_permit, &operation, 0).unwrap();
        for fault in 0..4 {
            let result = claim_presence_frozen_case(store, wallet, &native, fault);
            let monitor = claim_monitor_frozen_case(store, wallet, &trade.id, fault);
            let projection = claim_projection_frozen_case(store, wallet, &unit4_grant, fault);
            let audit = claim_audit_frozen_case(store, wallet, fault);
            let binding =
                claim_binding_frozen_case(store, wallet, old.policy.command, native, fault);
            if fault == 0 {
                assert_eq!(result.unwrap(), (true, true));
                assert!(monitor.unwrap().is_some());
                projection.unwrap();
                audit.unwrap();
                binding.unwrap();
            } else {
                assert!(result.is_err());
                assert!(monitor.is_err());
                assert!(projection.is_err());
                assert!(audit.is_err());
                assert!(binding.is_err());
            }
        }
        assert_eq!(
            claim_presence_frozen_case(store, wallet, &native, 5).unwrap(),
            (true, true)
        );
        assert!(
            claim_monitor_frozen_case(store, wallet, &trade.id, 5)
                .unwrap()
                .unwrap()
                .recovery_completion
                .unwrap()
                .local_remaining()
                .is_none()
        );
        assert!(claim_permit_frozen_case(store, &unit4_permit, &operation, 5).is_err());
        assert!(claim_presence_frozen_case(store, wallet, &native, 6).is_err());
        assert!(claim_monitor_frozen_case(store, wallet, &trade.id, 6).is_err());
        assert!(claim_audit_frozen_case(store, wallet, 7).is_err());
        assert!(claim_binding_frozen_case(store, wallet, old.policy.command, native, 8).is_err());
        assert!(claim_binding_frozen_case(store, wallet, old.policy.command, native, 9).is_err());
        assert!(
            store
                .select_swap_claim_unit4(&final_grant, unit4_grant.clone(), [126; 32])
                .is_err()
        );
        let mut crossed = unit4_row.clone();
        crossed.ordinal = 5;
        assert!(crossed.check_snapshot(&final_row).is_err());
        crossed = unit4_row.clone();
        crossed.query_report_sha256 = [0; 32];
        assert!(crossed.check_snapshot(&final_row).is_err());
        crossed = unit4_row.clone();
        crossed.predecessor = replacement.clone();
        assert!(crossed.check_snapshot(&final_row).is_err());
        for bad_state in [None, Some(final_mode.clone())] {
            let mut batch = store.batch();
            if let Some(state) = bad_state {
                batch
                    .current(
                        current_key(SWAP_CLAIM_UNIT4_REISSUE_STATE, &native).unwrap(),
                        &state,
                    )
                    .unwrap();
            } else {
                batch
                    .removed
                    .push(current_key(SWAP_CLAIM_UNIT4_REISSUE_STATE, &native).unwrap());
            }
            store.commit(batch).unwrap();
            assert!(store.pndr_swap_claim_recovery(&native).is_err());
            assert!(claim_presence_frozen_case(store, wallet, &native, 0).is_err());
        }
        let mut restore = store.batch();
        restore
            .current(
                current_key(SWAP_CLAIM_UNIT4_REISSUE_STATE, &native).unwrap(),
                &unit4_mode,
            )
            .unwrap();
        store.commit(restore).unwrap();
        let mut paused_unit3 = final_mode.clone();
        paused_unit3.mode = crate::swap_monitor::Mode::Paused;
        let mut batch = store.batch();
        batch
            .current(
                current_key(SWAP_CLAIM_UNKNOWN_REISSUE_STATE, &native).unwrap(),
                &paused_unit3,
            )
            .unwrap();
        store.commit(batch).unwrap();
        assert!(store.pndr_swap_claim_recovery(&native).is_err());
        let mut restore = store.batch();
        restore
            .current(
                current_key(SWAP_CLAIM_UNKNOWN_REISSUE_STATE, &native).unwrap(),
                &final_mode,
            )
            .unwrap();
        store.commit(restore).unwrap();
        let (still_unit3, still_unit3_mode) = store
            .pndr_swap_claim_recovery_unknown_reissue(&native)
            .unwrap()
            .unwrap();
        assert_eq!(encode(&still_unit3).unwrap(), unit3_bytes);
        assert_eq!(encode(&still_unit3_mode).unwrap(), unit3_mode_bytes);
        let (still_first, still_first_mode) = store
            .pndr_swap_claim_recovery_reissue(&native)
            .unwrap()
            .unwrap();
        assert_eq!(encode(&still_first).unwrap(), first_child_bytes);
        assert_eq!(encode(&still_first_mode).unwrap(), first_mode_bytes);
        let (still_original, still_original_mode) = store
            .pndr_swap_claim_recovery_original(&native)
            .unwrap()
            .unwrap();
        assert_eq!(encode(&still_original).unwrap(), original_bytes);
        assert_eq!(encode(&still_original_mode).unwrap(), original_state_bytes);
        let retained_time = claim_retained_time_data_case(store, trade, &unit4_row, wallet);
        assert_eq!(
            encode(
                &store
                    .pndr_swap_claim_recovery_unit4_reissue(&native)
                    .unwrap()
                    .unwrap()
                    .0
            )
            .unwrap(),
            encode(&unit4_row).unwrap()
        );
        let reissued = unit4_permit;
        let replacement = unit4_grant;
        let mut projected = store.swap_monitor(&trade.id).unwrap().unwrap();
        assert!(projected.recovery_completion.as_ref() == Some(&replacement.completion));
        let mut historical_progress = projected.clone();
        historical_progress.next_due_unix = replacement.completion.bounds.start_unix;
        historical_progress.last_check_unix = Some(replacement.completion.bounds.start_unix);
        historical_progress.last_verified_height = Some(10);
        historical_progress.check(trade).unwrap();
        assert!(
            historical_progress.retained_completion.as_ref() == Some(&retained_time.completion)
        );
        projected.mode = crate::swap_monitor::Mode::Paused;
        store.retain_swap_monitor(&projected).unwrap();
        assert!(
            claim_monitor_frozen_case(store, wallet, &trade.id, 0)
                .unwrap()
                .as_ref()
                == Some(&projected)
        );
        assert_eq!(
            store.pndr_swap_claim_recovery_presence(&native).unwrap(),
            (true, true)
        );
        assert_eq!(
            claim_presence_frozen_case(store, wallet, &native, 0).unwrap(),
            (true, true)
        );
        assert!(
            store
                .pndr_check_owner_recovery_permit(&reissued, &operation)
                .is_err()
        );
        assert!(claim_permit_frozen_case(store, &reissued, &operation, 0).is_err());
        projected.mode = crate::swap_monitor::Mode::Enabled;
        store.retain_swap_monitor(&projected).unwrap();
        assert_eq!(
            store.pndr_swap_claim_recovery_presence(&native).unwrap(),
            (true, true)
        );
        assert_eq!(
            claim_presence_frozen_case(store, wallet, &native, 0).unwrap(),
            (true, true)
        );
        assert!(
            store
                .pndr_check_owner_recovery_permit(&reissued, &operation)
                .is_err()
        );
        assert!(
            store
                .swap_monitor(&trade.id)
                .unwrap()
                .unwrap()
                .retained_completion
                .as_ref()
                == Some(&retained_time.completion)
        );
        projected.mode = crate::swap_monitor::Mode::Revoked;
        store.retain_swap_monitor(&projected).unwrap();
        assert!(
            claim_monitor_frozen_case(store, wallet, &trade.id, 0)
                .unwrap()
                .as_ref()
                == Some(&projected)
        );
        assert_eq!(
            store.pndr_swap_claim_recovery_presence(&native).unwrap(),
            (true, true)
        );
        assert_eq!(
            claim_presence_frozen_case(store, wallet, &native, 0).unwrap(),
            (true, true)
        );
        assert!(
            store
                .pndr_check_owner_recovery_permit(&reissued, &operation)
                .is_err()
        );
        projected.mode = crate::swap_monitor::Mode::Enabled;
        assert!(store.retain_swap_monitor(&projected).is_err());
        drop((permit, reissued));
        assert!(
            store
                .pndr_reissue_swap_claim_recovery(&grant, replacement)
                .is_err()
        );
    }
    #[test]
    fn owner_recovery_audits_encrypted_data_snapshot_without_joint() {
        owner_recovery_audit_snapshot(false);
    }
    #[test]
    fn exact_rotation_recovery_audits_encrypted_data_snapshot_without_joint() {
        owner_recovery_audit_snapshot(true);
    }
    fn owner_recovery_audit_snapshot(rotation: bool) {
        let (directory, mut store, expected, wallet, consumed) =
            recovery_audit_snapshot_data(rotation);
        let native = consumed.grant.binding.native_command;
        let before = store.engine.count();
        assert!(matches!(
            store.joint_head(),
            Err(WalletError::NotSynchronized)
        ));
        store.audit_pndr_workflow_data(&expected, wallet).unwrap();
        assert!(matches!(
            store.audit_pndr_workflow(),
            Err(WalletError::NotSynchronized)
        ));
        assert!(matches!(
            store.audit_pndr_workflow_data(&expected, [99; 32]),
            Err(WalletError::Artifact)
        ));
        for field in 0..4 {
            let mut changed = expected.clone();
            match field {
                0 => changed.network[0] ^= 1,
                1 => changed.config[0] ^= 1,
                2 => changed.profile[0] ^= 1,
                _ => changed.genesis[0] ^= 1,
            }
            assert!(matches!(
                store.audit_pndr_workflow_data(&changed, wallet),
                Err(WalletError::Network)
            ));
        }
        assert!(matches!(
            store.pndr_owner_recovery_check_unconsumed(&consumed.grant),
            Err(WalletError::NotSynchronized)
        ));
        assert_eq!(store.engine.count(), before);
        assert!(
            store
                .owner_recovery_consumed_data(&native, &expected, wallet)
                .unwrap()
                .as_ref()
                == Some(&consumed)
        );
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }
    pub(crate) fn recovery_audit_snapshot(
        rotation: bool,
    ) -> (
        std::path::PathBuf,
        WalletStore,
        cec_abci::joint_head::Context,
        Id,
    ) {
        let (directory, store, context, wallet, _) = recovery_audit_snapshot_data(rotation);
        (directory, store, context, wallet)
    }
    fn recovery_audit_snapshot_data(
        rotation: bool,
    ) -> (
        std::path::PathBuf,
        WalletStore,
        cec_abci::joint_head::Context,
        Id,
        OwnerRecoveryConsumed,
    ) {
        use super::super::pndr_send_store::{RecipientData, SendLegData, SendRequestData};
        use crate::pndr_api::{PaymentLeg, QuoteLeg, ServiceAllowance, SupplyRequest};
        // Synthetic domain DATA in the genuine encrypted snapshot reader. No
        // signing, native replay or financial acceptance is claimed by this test.
        let expected = cec_abci::joint_head::Context {
            network: [1; 32],
            config: [3; 32],
            profile: [2; 32],
            genesis: [4; 32],
        };
        let wallet = [12; 32];
        let mut consumed = recovery_record();
        if rotation {
            consumed.grant.binding.command = hex::decode(ROTATION_RECOVERY_COMMAND)
                .unwrap()
                .try_into()
                .unwrap();
            consumed.grant.binding.native_command = hex::decode(ROTATION_RECOVERY_NATIVE)
                .unwrap()
                .try_into()
                .unwrap();
            consumed.grant.request_sha256 = hex::decode(ROTATION_RECOVERY_REQUEST)
                .unwrap()
                .try_into()
                .unwrap();
        }
        let command = consumed.grant.binding.command;
        let native = consumed.grant.binding.native_command;
        let payment = PaymentLeg {
            root_hex: "11".repeat(32),
            asset_hex: "09".repeat(32),
            amount: 7,
        };
        let mut approval = SupplyApproval {
            format_version: 1,
            request: SupplyRequest::Mint {
                admission: crate::WalletAdmissionPolicy::NoExpiration,
                asset_hex: payment.asset_hex.clone(),
                legs: vec![payment.clone()],
                fee: 0,
            },
            signer_hex: "44".repeat(32),
            nonce: 1,
            delivery: Quote {
                admission: None,
                quote_id: "55".repeat(32),
                legs: vec![QuoteLeg {
                    payment,
                    bundle_id_hex: "66".repeat(32),
                    policy_commitment_hex: "77".repeat(32),
                    bundle_generation: 1,
                }],
                reviewed_changes: None,
                sender_bundle_id_hex: "88".repeat(32),
                sender_policy_commitment_hex: "99".repeat(32),
                sender_bundle_generation: 1,
                network_hex: hex::encode(expected.network),
                config_hex: hex::encode(expected.config),
                profile_hex: hex::encode(expected.profile),
                genesis_hex: hex::encode(expected.genesis),
                fee: 0,
                memo: String::new(),
                request_id: None,
                valid_until: 1000,
                service_allowance: ServiceAllowance::Covered,
            },
        };
        if rotation {
            approval.request = SupplyRequest::Rotate {
                admission: crate::WalletAdmissionPolicy::NoExpiration,
                asset_hex: "03".repeat(32),
                new_issuer_hex: hex::encode(
                    ed25519_dalek::SigningKey::from_bytes(&[2; 32])
                        .verifying_key()
                        .to_bytes(),
                ),
                fee: 0,
            };
            approval.delivery.legs.clear();
        }
        assert!(approval.valid());
        let operation = WorkflowOperation {
            request_association: None,
            command,
            native_command: native,
            intent: WorkflowIntent::Supply(approval.clone()),
        };
        let recipient = RecipientData {
            policy: vec![0; cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64],
            context: vec![0; cec_crypto::pndr_nd1::INFO_LEN],
            key: vec![0; 1216],
            recovery_key: vec![0; 1216],
            until: 1000,
            directory: [5; 32],
            arrangement: [6; 32],
            receiving_policy: [7; 32],
            recovery_locator: [8; 32],
        };
        let mut request = SendRequestData {
            admission: None,
            swap: None,
            command: native,
            local_command: command,
            legs: vec![SendLegData {
                asset: [9; 32],
                amount: 7,
                recipient: recipient.clone(),
            }],
            supply: Some(approval.clone()),
            contribution: None,
            reserve_only: false,
            sender_policy: recipient.policy.clone(),
            change_context: recipient.context.clone(),
            sender_key: recipient.key.clone(),
            sender_recovery_key: recipient.recovery_key.clone(),
            changes: Vec::new(),
            memo: Vec::new(),
            fee: 0,
            checked_at: 100,
            sender_until: 1000,
            sender_directory: recipient.directory,
            sender_arrangement: recipient.arrangement,
            sender_receiving_policy: recipient.receiving_policy,
            sender_recovery_locator: recipient.recovery_locator,
            completion_reserve: 32768,
        };
        if rotation {
            request.legs.clear();
        }
        let intent = IntentData {
            id: native,
            snapshot: CursorData {
                height: 6,
                state_hash: [10; 32],
            },
            anchor: if rotation { [0; 32] } else { [11; 32] },
            inputs: Vec::new(),
            receiver: request.intent_commitment().unwrap().to_vec(),
            sequence: 1,
            witnesses: Vec::new(),
            selection_hash: [13; 32],
        };
        let dispatch = ProofDispatch {
            domain: PROOF_DISPATCH_DOMAIN.into(),
            command,
            native_command: native,
        };
        // Preserve the exact original preparation encoding, independent of the
        // new snapshot entry point: wallet, four context IDs, and retained rows.
        let mut h = Sha256::new();
        h.update(b"CEC-NAM-OWNER-RECOVERY-RETAINED-PREPARATION-v1");
        h.update(
            encode(&(
                wallet,
                (
                    expected.network,
                    expected.config,
                    expected.profile,
                    expected.genesis,
                ),
                &operation,
                &request,
                &intent,
                &dispatch,
            ))
            .unwrap()
            .as_slice(),
        );
        consumed.grant.binding.preparation = h.finalize().into();
        let metadata = Metadata {
            schema: DOMAIN.into(),
            seed: [0; 32],
            network: expected.network,
            profile: expected.profile,
            binding: Some(BindingData {
                config: expected.config,
                genesis: expected.genesis,
            }),
            seed_only_guard: true,
            contradiction_guard: false,
            contradiction: None,
            observed_floor: None,
            private_floor: None,
            operation_count: 0,
            receipt_count: 0,
            event_count: 0,
            intent_count: 1,
            public_scan_count: 0,
            active_ordinary: 0,
            admission: Admission { ordinary_active: 4 },
            completion: CompletionBudget::default(),
        };
        let mut rows = vec![
            (
                key(b"p/nam-send-request/", &native),
                encode(&request).unwrap().to_vec(),
            ),
            (
                key(b"p/intent/", &native),
                encode(&intent).unwrap().to_vec(),
            ),
            (
                supply_sequence_key(&approval).unwrap(),
                encode(&native).unwrap().to_vec(),
            ),
        ];
        fn workflow_row<T: Serialize>(
            rows: &mut Vec<(Vec<u8>, Vec<u8>)>,
            current: CurrentIndexKey,
            value: &T,
        ) {
            let raw = encode(value).unwrap().to_vec();
            rows.push((retained_key(value).unwrap(), raw.clone()));
            rows.push((current.as_bytes().to_vec(), raw));
        }
        workflow_row(
            &mut rows,
            command_key(OPERATION, &command).unwrap(),
            &operation,
        );
        workflow_row(&mut rows, current_key(NATIVE, &native).unwrap(), &command);
        workflow_row(
            &mut rows,
            current_key(PROOF_DISPATCH, &native).unwrap(),
            &dispatch,
        );
        workflow_row(
            &mut rows,
            current_key(OWNER_RECOVERY, &native).unwrap(),
            &consumed,
        );
        let context_hash = Sha256::digest(serde_json::to_vec(&expected).unwrap()).into();
        let (directory, engine) = indexed_store::tests::workflow_audit_snapshot(
            encode(&metadata).unwrap().to_vec(),
            wallet,
            context_hash,
            rows,
        );
        let store = WalletStore {
            engine,
            metadata,
            committed_metadata: None,
            #[cfg(feature = "pndr-send-candidate")]
            dpos_owner_checked_generation: None,
            committed_generation: 0,
            final_operation_failure: None,
            intent_reservation_failure: None,
        };
        (directory, store, expected, wallet, consumed)
    }
    fn recovery_record() -> OwnerRecoveryConsumed {
        OwnerRecoveryConsumed {
            domain: OWNER_RECOVERY_DOMAIN.into(),
            grant: OwnerAuthorizedProofRecovery {
                binding: OwnerRecoveryBinding {
                    command: [1; 16],
                    native_command: [2; 32],
                    source_head: [3; 32],
                    preparation: [4; 32],
                },
                request_sha256: [5; 32],
                native_manifest_sha256: [6; 32],
                owner_decision_sha256: [7; 32],
                evidence_sha256: [8; 32],
                failed_actor_sha256: [9; 32],
                recovery_actor_sha256: [10; 32],
            },
            proof_timeout_seconds: 1800,
            attempt_timeout_seconds: 7200,
        }
    }
    #[test]
    fn rotation_recovery_refuses_other_commands_kinds_and_request_hashes() {
        let command = hex::decode(ROTATION_RECOVERY_COMMAND)
            .unwrap()
            .try_into()
            .unwrap();
        let native = hex::decode(ROTATION_RECOVERY_NATIVE)
            .unwrap()
            .try_into()
            .unwrap();
        let rotation = cec_nam::operation::Kind::Rotate {
            asset: [3; 32],
            new_issuer: [4; 32],
            nonce: 3,
        };
        assert!(owner_recovery_kind_allowed(&rotation, command, native));
        let mut wrong_command = command;
        wrong_command[0] ^= 1;
        let mut wrong_native = native;
        wrong_native[0] ^= 1;
        assert!(!owner_recovery_kind_allowed(
            &rotation,
            wrong_command,
            native
        ));
        assert!(!owner_recovery_kind_allowed(
            &rotation,
            command,
            wrong_native
        ));
        assert!(!owner_recovery_kind_allowed(
            &cec_nam::operation::Kind::Burn {
                asset: [3; 32],
                amount: 20,
                nonce: 3,
            },
            command,
            native
        ));
        let mut record = recovery_record();
        record.grant.binding.command = command;
        record.grant.binding.native_command = native;
        record.grant.request_sha256 = hex::decode(ROTATION_RECOVERY_REQUEST)
            .unwrap()
            .try_into()
            .unwrap();
        record.validate(&native).unwrap();
        for field in 0..3 {
            let mut wrong = record.clone();
            match field {
                0 => wrong.grant.binding.command = wrong_command,
                1 => wrong.grant.binding.native_command = wrong_native,
                _ => wrong.grant.request_sha256[0] ^= 1,
            }
            assert!(wrong.validate(&wrong.grant.binding.native_command).is_err());
        }
        let reopened: OwnerRecoveryConsumed = decode(&encode(&record).unwrap()).unwrap();
        assert!(reopened == record);
        let old_mint = recovery_record();
        old_mint
            .validate(&old_mint.grant.binding.native_command)
            .unwrap();
    }
    #[test]
    fn owner_recovery_record_is_exact_closed_consumed_data() {
        let record = recovery_record();
        record
            .validate(&record.grant.binding.native_command)
            .unwrap();
        let raw = encode(&record).unwrap();
        let reopened: OwnerRecoveryConsumed = decode(&raw).unwrap();
        assert!(reopened == record);
        // A retained record is audit DATA; decoding it never returns a permit.
        for field in ["domain", "proof_timeout_seconds", "attempt_timeout_seconds"] {
            let mut value = serde_json::to_value(&record).unwrap();
            if field == "domain" {
                value[field] = serde_json::json!("SYSTEM-PROVED-NO-HANDOFF");
            } else {
                value[field] = serde_json::json!(value[field].as_u64().unwrap() + 1);
            }
            let changed: OwnerRecoveryConsumed = serde_json::from_value(value).unwrap();
            assert!(
                changed
                    .validate(&record.grant.binding.native_command)
                    .is_err()
            );
        }
        assert!(record.validate(&[11; 32]).is_err());
        let mut extra = serde_json::to_value(&record).unwrap();
        extra["reusable"] = serde_json::json!(true);
        assert!(serde_json::from_value::<OwnerRecoveryConsumed>(extra).is_err());
    }
    #[test]
    fn startup_reissue_preserves_original_and_requires_distinct_owner_evidence() {
        let mut old = recovery_record();
        old.grant.binding.command = hex::decode(ROTATION_RECOVERY_COMMAND)
            .unwrap()
            .try_into()
            .unwrap();
        old.grant.binding.native_command = hex::decode(ROTATION_RECOVERY_NATIVE)
            .unwrap()
            .try_into()
            .unwrap();
        old.grant.request_sha256 = hex::decode(ROTATION_RECOVERY_REQUEST)
            .unwrap()
            .try_into()
            .unwrap();
        let original = encode(&old).unwrap();
        let mut new = old.clone();
        new.grant.binding.source_head = [14; 32];
        new.grant.owner_decision_sha256 = [15; 32];
        new.grant.evidence_sha256 = [16; 32];
        new.grant.recovery_actor_sha256 = [17; 32];
        new.grant.validate_startup_reissue(&old.grant).unwrap();
        new.validate(&new.grant.binding.native_command).unwrap();
        assert!(retained_key(&new).unwrap() != retained_key(&old).unwrap());
        assert_eq!(&*encode(&old).unwrap(), &*original);
        for field in 0..9 {
            let mut changed = new.grant.clone();
            match field {
                0 => changed.binding.command[0] ^= 1,
                1 => changed.binding.native_command[0] ^= 1,
                2 => changed.binding.preparation[0] ^= 1,
                3 => changed.request_sha256[0] ^= 1,
                4 => changed.native_manifest_sha256[0] ^= 1,
                5 => changed.failed_actor_sha256[0] ^= 1,
                6 => changed.owner_decision_sha256 = old.grant.owner_decision_sha256,
                7 => changed.evidence_sha256 = old.grant.evidence_sha256,
                _ => changed.binding.source_head = old.grant.binding.source_head,
            }
            assert!(changed.validate_startup_reissue(&old.grant).is_err());
        }
        // Initial Mint recovery remains supported, but gains no reissue path.
        assert!(
            recovery_record()
                .grant
                .validate_startup_reissue(&recovery_record().grant)
                .is_err()
        );
    }
    #[test]
    fn owner_recovery_evidence_and_binding_all_change_retained_identity() {
        let record = recovery_record();
        let key = retained_key(&record).unwrap();
        for field in [
            "request_sha256",
            "native_manifest_sha256",
            "owner_decision_sha256",
            "evidence_sha256",
            "failed_actor_sha256",
            "recovery_actor_sha256",
        ] {
            let mut value = serde_json::to_value(&record).unwrap();
            value["grant"][field] = serde_json::to_value([42u8; 32]).unwrap();
            let changed: OwnerRecoveryConsumed = serde_json::from_value(value).unwrap();
            assert!(retained_key(&changed).unwrap() != key);
            let mut value = serde_json::to_value(&record).unwrap();
            value["grant"][field] = serde_json::to_value([0u8; 32]).unwrap();
            let changed: OwnerRecoveryConsumed = serde_json::from_value(value).unwrap();
            assert!(
                changed
                    .validate(&record.grant.binding.native_command)
                    .is_err()
            );
        }
        for field in ["command", "native_command", "source_head", "preparation"] {
            let mut value = serde_json::to_value(&record).unwrap();
            value["grant"]["binding"][field][0] = serde_json::json!(42);
            let changed: OwnerRecoveryConsumed = serde_json::from_value(value).unwrap();
            assert!(retained_key(&changed).unwrap() != key);
        }
    }
    use cec_crypto::pndr_contacts::{ContactIssuer, PaymentRequestBody};
    fn request(issuer: &ContactIssuer, payer: &ContactIssuer) -> PaymentRequestBody {
        PaymentRequestBody {
            context: RequestContext {
                network: [1; 32],
                config: [3; 32],
                profile: [2; 32],
                genesis: [4; 32],
            },
            requester: issuer.public_key(),
            intended_payer: payer.public_key(),
            receiving_bundle_id: [5; 32],
            receiving_bundle_generation: 1,
            receiving_policy_commitment: [6; 32],
            destination: crate::nam_owner_from_seed(&[7; 32]).unwrap(),
            asset: [9; 32],
            amount: 23,
            memo: b"private request".to_vec(),
            request_id: [8; 32],
            issued_at: 100,
            expires_at: 200,
        }
    }
    #[test]
    fn request_quote_binding_rejects_material_changes() {
        let issuer = ContactIssuer::generate().unwrap();
        let payer = ContactIssuer::generate().unwrap();
        let body = request(&issuer, &payer);
        let signed = issuer.sign_payment_request(body.clone()).unwrap();
        let row = WorkflowRequest {
            identity: request_identity(&signed),
            signed: signed.encode().unwrap().to_vec(),
            creation_command: None,
            disposition: RequestDisposition::Pending,
        };
        let quote = Quote {
            admission: None,
            quote_id: "aa".repeat(32),
            legs: vec![crate::pndr_api::QuoteLeg {
                payment: crate::pndr_api::PaymentLeg {
                    root_hex: hex::encode(body.requester.contact_exchange_bytes()),
                    asset_hex: hex::encode(body.asset),
                    amount: body.amount,
                },
                bundle_id_hex: hex::encode(body.receiving_bundle_id),
                policy_commitment_hex: hex::encode(body.receiving_policy_commitment),
                bundle_generation: body.receiving_bundle_generation,
            }],
            reviewed_changes: None,
            sender_bundle_id_hex: "11".repeat(32),
            sender_policy_commitment_hex: "22".repeat(32),
            sender_bundle_generation: 1,
            network_hex: hex::encode(body.context.network),
            config_hex: hex::encode(body.context.config),
            profile_hex: hex::encode(body.context.profile),
            genesis_hex: hex::encode(body.context.genesis),
            fee: 7,
            memo: String::from_utf8(body.memo.clone()).unwrap(),
            request_id: Some(hex::encode(body.request_id)),
            valid_until: body.expires_at,
            service_allowance: crate::pndr_api::ServiceAllowance::Covered,
        };
        request_matches_quote(&row, &quote).unwrap();
        let mut altered = quote.clone();
        altered.legs[0].payment.amount += 1;
        assert!(request_matches_quote(&row, &altered).is_err());
        altered = quote.clone();
        altered.legs[0].payment.asset_hex = "ee".repeat(32);
        assert!(request_matches_quote(&row, &altered).is_err());
        altered = quote.clone();
        altered.memo.push('!');
        assert!(request_matches_quote(&row, &altered).is_err());
        altered = quote.clone();
        altered.legs[0].bundle_id_hex = "bb".repeat(32);
        assert!(request_matches_quote(&row, &altered).is_err());
        altered = quote;
        altered.valid_until += 1;
        assert!(request_matches_quote(&row, &altered).is_err());
    }
}
