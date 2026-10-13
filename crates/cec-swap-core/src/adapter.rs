//! Trusted adapter boundary: implementations verify actual chain history,
//! descriptor, templates, payees, amounts and native branches independently.
//! A JSON/RPC status copied into Observation is not a conforming adapter.
use crate::{
    Hash, Result, Secret,
    terms::{Agreement, ExternalNetwork},
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    FundCec,
    FundExternal,
    ClaimExternal,
    ClaimCec,
    RefundCec,
    RefundExternal,
    /// Exact beneficiary-authorized payout destination, bound into intent.
    WithdrawExternal {
        destination: [u8; 20],
    },
}
impl Action {
    /// Stable v1 tags are retained; withdrawal has a new tag and signed intent data.
    pub fn tag(self) -> u8 {
        match self {
            Self::FundCec => 0,
            Self::FundExternal => 1,
            Self::ClaimExternal => 2,
            Self::ClaimCec => 3,
            Self::RefundCec => 4,
            Self::RefundExternal => 5,
            Self::WithdrawExternal { .. } => 6,
        }
    }
    pub fn is_withdrawal(self) -> bool {
        matches!(self, Self::WithdrawExternal { .. })
    }

    pub fn carries_secret(self) -> bool {
        matches!(self, Self::ClaimExternal | Self::ClaimCec)
    }
}

/// Storage authority for one bounded acquisition needed by an exact protective
/// command. This is not a monetary, signing or body-write permit. Only the
/// engine can create it from its retained unresolved obligation.
pub struct RecoveryObservationPermit {
    agreement: Hash,
    policy: Hash,
    action: Action,
    intent: Hash,
    budget: crate::public_store::SharedRoleBudget,
    issued: std::time::Instant,
    claimed: std::sync::atomic::AtomicBool,
}
impl RecoveryObservationPermit {
    pub(crate) fn new(
        agreement: &Agreement,
        action: Action,
        intent: Hash,
        budget: crate::public_store::SharedRoleBudget,
    ) -> Result<Self> {
        let permit = Self {
            agreement: agreement.digest()?,
            policy: crate::public_policy::PolicyVersion::from_agreement(agreement)?.digest(),
            action,
            intent,
            budget,
            issued: std::time::Instant::now(),
            claimed: std::sync::atomic::AtomicBool::new(false),
        };
        permit.check(agreement, &permit.budget)?;
        Ok(permit)
    }
    pub fn action(&self) -> Action {
        self.action
    }
    pub fn intent(&self) -> Hash {
        self.intent
    }
    pub fn check(
        &self,
        agreement: &Agreement,
        budget: &crate::public_store::SharedRoleBudget,
    ) -> Result<()> {
        if agreement.digest()? != self.agreement
            || crate::public_policy::PolicyVersion::from_agreement(agreement)?.digest()
                != self.policy
            || !self.budget.same_budget(budget)
        {
            return Err(crate::Error::Intent);
        }
        let identity = budget.identity()?;
        if identity.2 != self.agreement || identity.3 != self.policy {
            return Err(crate::Error::Network);
        }
        if self.issued.elapsed() >= std::time::Duration::from_secs(30) {
            return Err(crate::Error::Deadline);
        }
        Ok(())
    }
    /// The 2048 bound is the existing certificate catch-up limit. A caller
    /// cannot reuse a capability for another acquisition or another role store.
    pub fn claim_headers(
        &self,
        agreement: &Agreement,
        budget: &crate::public_store::SharedRoleBudget,
        headers: usize,
    ) -> Result<()> {
        self.check(agreement, budget)?;
        if headers > 2048 {
            return Err(crate::Error::Limit);
        }
        self.claimed
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .map_err(|_| crate::Error::Intent)?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Assurance {
    Unconfirmed,
    BitcoinConfirmations {
        count: u32,
        required: u32,
    },
    CanonicalFinalized,
    /// Trusted endpoint claim, cross-checked locally; never light-client proof.
    ProviderReportedFinalizedLocallyCrossChecked,
    LocalDevelopment,
}
impl Assurance {
    pub fn accepted(&self) -> bool {
        match self {
            Self::Unconfirmed => false,
            Self::BitcoinConfirmations { count, required } => *required > 0 && count >= required,
            Self::CanonicalFinalized
            | Self::ProviderReportedFinalizedLocallyCrossChecked
            | Self::LocalDevelopment => true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub height: u64,
    pub block_hash: Hash,
    pub parent_hash: Hash,
    pub native_time: u64,
    pub undo_digest: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FundedLeg {
    pub agreement_digest: Hash,
    pub locator: Vec<u8>,
    pub assurance: Assurance,
    pub block_hash: Hash,
    /// CEC adapters MUST return the exact two saved branch hashes here.
    pub cec_branches: Option<[Hash; 2]>,
}

/// Resolution is permanent on the observed canonical chain, independently of payment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExternalResolution {
    Claim,
    Refund,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum WithdrawalState {
    Unpaid,
    Pending { locator: Vec<u8> },
    Failed { locator: Vec<u8> },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LegState {
    Unfunded,
    Preparing,
    FundingPending {
        locator: Vec<u8>,
    },
    Funded(FundedLeg),
    ClaimPending {
        locator: Vec<u8>,
    },
    Claimed {
        locator: Vec<u8>,
        assurance: Assurance,
    },
    RefundEligible,
    RefundPending {
        locator: Vec<u8>,
    },
    Refunded {
        locator: Vec<u8>,
        assurance: Assurance,
    },
    WithdrawalCredit {
        /// Original claim/refund resolution transaction, not a payment receipt.
        locator: Vec<u8>,
        assurance: Assurance,
        beneficiary: [u8; 20],
        #[serde(with = "crate::amount")]
        amount: u128,
        resolution: ExternalResolution,
        withdrawal: WithdrawalState,
    },
    Reorged {
        previous_locator: Vec<u8>,
    },
    Unknown,
    Attention,
}
impl LegState {
    pub fn terminal(&self) -> bool {
        matches!(self, Self::Claimed { assurance, .. } | Self::Refunded { assurance, .. } if assurance.accepted())
    }
}

/// Secret-bearing evidence deliberately has no Debug implementation. Adapters
/// MUST derive it from independently fetched public bytes (including reverted
/// Base calldata or removed/evicted BTC claims), never a local signed payload.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicDisclosure {
    pub secret: Secret,
    pub transaction: Vec<u8>,
    pub evidence_digest: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssumptionFailureKind {
    IssuerPaused,
    RecipientDenied,
    TransferFailed,
}

/// Diagnostic evidence, never execution or disclosure authority. A Base
/// adapter independently verifies a failed exact public claim's canonical
/// receipt, pinned token/escrow identity and issuer restriction. The cursor
/// identifies that receipt's block; hashes contain no private claim bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssumptionFailureEvidence {
    pub kind: AssumptionFailureKind,
    pub agreement_digest: Hash,
    pub cursor: Cursor,
    pub transaction_hash: Hash,
    pub evidence_digest: Hash,
    pub public_claim_digest: Hash,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub agreement_digest: Hash,
    pub cec: LegState,
    pub external: LegState,
    pub cec_cursor: Cursor,
    pub external_cursor: Cursor,
    /// Verified clock envelope, not a UI or caller-supplied wall clock.
    pub common_now_latest: u64,
    pub observed_at: u64,
    pub public_disclosure: Option<PublicDisclosure>,
    /// At most one evidence item per supported kind (three total).
    #[serde(default)]
    pub assumption_failures: Vec<AssumptionFailureEvidence>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerRef {
    pub provider: String,
    pub key_reference: String,
    pub scheme: SignerScheme,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignerScheme {
    CecNative,
    BitcoinP2wshV1,
    EvmTransaction,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerCapabilities {
    pub reference: SignerRef,
    pub actions: Vec<Action>,
    pub max_fee: u128,
    pub available_fee_reserve: u128,
}

impl SignerCapabilities {
    /// Withdrawal capability covers payout destinations. Beneficiary ownership
    /// and the exact authorized destination are checked by the engine/adapter;
    /// the engine intent never treats distinct destinations as equivalent.
    pub fn supports(&self, action: Action) -> bool {
        self.actions.iter().any(|allowed| {
            *allowed == action || (allowed.is_withdrawal() && action.is_withdrawal())
        })
    }
}

pub trait SignerProvider {
    fn capabilities(&mut self, reference: &SignerRef) -> Result<SignerCapabilities>;
}

/// Constructible only by the durable engine AFTER exposure intent commits.
/// This scoped token prevents ordinary wallet/UI code from exporting a secret
/// claim without taking the write-before-disclosure path. It grants no bypass
/// of the fresh-state/reveal-cutoff checks on a later execution attempt.
pub struct ExposurePermit<'a> {
    pub(crate) secret: &'a Secret,
    pub(crate) agreement: Hash,
    pub(crate) journal_sequence: u64,
    pub(crate) intent: Hash,
    pub(crate) cutoff: Option<u64>,
    pub(crate) fresh_until: Option<u64>,
    pub(crate) common_anchor: u64,
    pub(crate) issued: std::time::Instant,
    pub(crate) clock_uncertainty: u64,
    pub(crate) public_native_storage: Option<crate::public_policy::NativePublicStoragePermit>,
}

/// Opaque, nonsecret authorization for the originally accepted funding action.
/// Expiration covers both signed cutoffs and captured observation freshness.
/// Adapters MUST check it at each actual signing/export/broadcast boundary.
pub struct FundingPermit {
    pub(crate) agreement: Hash,
    pub(crate) intent: Hash,
    pub(crate) action: Action,
    pub(crate) cutoff: u64,
    pub(crate) fresh_until: u64,
    pub(crate) common_anchor: u64,
    pub(crate) issued: std::time::Instant,
    pub(crate) clock_uncertainty: u64,
    pub(crate) public_native_storage: Option<crate::public_policy::NativePublicStoragePermit>,
}
impl FundingPermit {
    pub fn public_native_storage(
        &self,
    ) -> Option<&crate::public_policy::NativePublicStoragePermit> {
        self.public_native_storage.as_ref()
    }
    pub fn agreement_digest(&self) -> Hash {
        self.agreement
    }
    pub fn intent(&self) -> Hash {
        self.intent
    }
    pub fn action(&self) -> Action {
        self.action
    }
    /// Refusal-only upper bound for queued work. Serializing this timestamp
    /// does not preserve or confer the opaque permit's funding authority.
    pub fn valid_until(&self) -> u64 {
        self.cutoff.min(self.fresh_until)
    }
    pub fn check_funding_time(&self) -> Result<()> {
        let elapsed = self.issued.elapsed();
        let elapsed_ceil = elapsed
            .as_secs()
            .saturating_add(u64::from(elapsed.subsec_nanos() != 0));
        let latest = crate::engine::safety_time()?
            .saturating_add(self.clock_uncertainty)
            .max(self.common_anchor.saturating_add(elapsed_ceil));
        if latest >= self.cutoff {
            return Err(crate::Error::Deadline);
        }
        if latest >= self.fresh_until {
            return Err(crate::Error::Stale);
        }
        if let Some(public) = &self.public_native_storage {
            public.check()?;
        }
        Ok(())
    }
}
impl ExposurePermit<'_> {
    pub fn public_native_storage(
        &self,
    ) -> Option<&crate::public_policy::NativePublicStoragePermit> {
        self.public_native_storage.as_ref()
    }
    pub fn secret(&self) -> &[u8; 32] {
        self.secret.as_bytes()
    }
    pub fn agreement_digest(&self) -> Hash {
        self.agreement
    }
    pub fn journal_sequence(&self) -> u64 {
        self.journal_sequence
    }
    pub fn intent(&self) -> Hash {
        self.intent
    }
    /// Refusal-only first-disclosure cutoff/freshness cap for queued work.
    /// `None` identifies observed-public recovery; this timestamp never grants
    /// disclosure authority or reconstructs an opaque permit.
    pub fn valid_until(&self) -> Option<u64> {
        self.cutoff
            .map(|cutoff| cutoff.min(self.fresh_until.unwrap_or(cutoff)))
    }
    /// Must be called at EVERY secret-bearing remote/sign/export boundary,
    /// after intervening nonce/gas/fsync work. A permit is not an indefinite
    /// capability; an observed-public recovery permit alone has no first cutoff.
    pub fn check_disclosure_time(&self) -> Result<()> {
        if let Some(cutoff) = self.cutoff {
            let elapsed = self.issued.elapsed();
            let elapsed_ceil = elapsed
                .as_secs()
                .saturating_add(u64::from(elapsed.subsec_nanos() != 0));
            let wall = crate::engine::safety_time()?.saturating_add(self.clock_uncertainty);
            let latest = wall.max(self.common_anchor.saturating_add(elapsed_ceil));
            if latest >= cutoff {
                return Err(crate::Error::Deadline);
            }
            if self.fresh_until.is_some_and(|fresh| latest >= fresh) {
                return Err(crate::Error::Stale);
            }
        }
        if let Some(public) = &self.public_native_storage {
            public.check()?;
        }
        Ok(())
    }
}

/// Exact serialized effect, including signatures/nonces/input reservations.
/// No Debug: it may contain a secret. Persisted before submit, reused verbatim.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedEffect {
    pub action: Action,
    pub agreement_digest: Hash,
    pub adapter_version: u32,
    pub payload: Vec<u8>,
    pub payload_digest: Hash,
    pub signer: SignerRef,
    pub fee: u128,
    pub replacement_of: Option<Hash>,
}
impl Drop for PreparedEffect {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.payload.zeroize();
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub locator: Vec<u8>,
    pub payload_digest: Hash,
}

/// Ownership of pre-socket attempt audit for an already acknowledged exact
/// outbox. An unchanged ACK is never canonical monetary confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicSubmissionAudit {
    /// The engine must conservatively retain an essential retry audit.
    EngineRequired,
    /// Every actual body attempt is independently persisted before writing by
    /// the protected adapter journal; engine health/identical ACK polls may coalesce.
    ProtectedAdapterJournal,
}

/// Full pair adapter, normally a composition of CEC and BTC/Base adapters.
/// `observe` and `validate_effect` must be secret-free independent verification.
/// `prepare` may invoke a remote signer; a secret is supplied ONLY with permit.
pub trait ChainAdapter {
    fn external_network(&self) -> ExternalNetwork;
    fn public_submission_audit(&self, _action: Action) -> PublicSubmissionAudit {
        PublicSubmissionAudit::EngineRequired
    }
    fn version(&self) -> u32;
    fn observe(&mut self, agreement: &Agreement) -> Result<Observation>;
    /// Independent public-byte collection commits before a potentially failing
    /// two-chain observation. Never substitute local signed/private payloads.
    fn collect_public_disclosure(
        &mut self,
        _agreement: &Agreement,
    ) -> Result<Option<PublicDisclosure>> {
        Ok(None)
    }
    /// Admission must sample genuine mutable native roots under their original
    /// writer lease using this exact role budget. Cached bindings do not suffice.
    fn refresh_public_exposure_census(
        &mut self,
        _agreement: &Agreement,
        _budget: &crate::public_store::SharedRoleBudget,
    ) -> Result<()> {
        Err(crate::Error::ProductionDisabled)
    }
    fn observe_public(
        &mut self,
        _agreement: &Agreement,
    ) -> Result<crate::public_policy::PublicObservation> {
        Err(crate::Error::ProductionDisabled)
    }
    fn observe_public_for_recovery(
        &mut self,
        agreement: &Agreement,
        _permit: &RecoveryObservationPermit,
    ) -> Result<crate::public_policy::PublicObservation> {
        self.observe_public(agreement)
    }
    fn prepare_with_public_permit(
        &mut self,
        _agreement: &Agreement,
        _action: Action,
        _intent: Hash,
        _signer: &SignerRef,
        _permit: &crate::public_policy::PublicPermit<'_>,
    ) -> Result<PreparedEffect> {
        Err(crate::Error::ProductionDisabled)
    }
    #[allow(clippy::too_many_arguments)]
    fn prepare_replacement_with_public_permit(
        &mut self,
        _agreement: &Agreement,
        _previous: &PreparedEffect,
        _new_fee: u128,
        _intent: Hash,
        _signer: &SignerRef,
        _permit: &crate::public_policy::PublicPermit<'_>,
    ) -> Result<PreparedEffect> {
        Err(crate::Error::ProductionDisabled)
    }
    fn submit_with_public_permit(
        &mut self,
        _effect: &PreparedEffect,
        _permit: &crate::public_policy::PublicPermit<'_>,
    ) -> Result<Receipt> {
        Err(crate::Error::ProductionDisabled)
    }
    fn canonically_failed_public_effect(
        &mut self,
        _agreement: &Agreement,
        _effect: &PreparedEffect,
        _observation: &crate::public_policy::PublicObservation,
    ) -> Result<bool> {
        Ok(false)
    }
    /// Authenticate an already durable preparation when the engine has not yet
    /// received its signed effect. This loans only that exact intent's local
    /// overlay; the final signing/submission guards remain mandatory.
    fn retained_public_preparation_matches(
        &mut self,
        _agreement: &Agreement,
        _intent: Hash,
        _action: Action,
        _signer: &SignerRef,
    ) -> Result<bool> {
        Ok(false)
    }
    fn retained_public_intent_nonce(
        &mut self,
        _agreement: &Agreement,
        _intent: Hash,
    ) -> Result<u64> {
        Err(crate::Error::ProductionDisabled)
    }
    fn prepare_retained_public_intent(
        &mut self,
        _agreement: &Agreement,
        _intent: Hash,
        _signer: &SignerRef,
        _permit: &crate::public_policy::PublicPermit<'_>,
    ) -> Result<PreparedEffect> {
        Err(crate::Error::ProductionDisabled)
    }
    /// Decode the retained exact signed transaction, not an adopted live nonce.
    fn retained_public_nonce(&mut self, _effect: &PreparedEffect) -> Result<u64> {
        Err(crate::Error::ProductionDisabled)
    }
    /// Storage-purpose evidence for an exact signed, unresolved current nonce.
    /// Historical preparation or an acknowledgment alone never qualifies.
    fn retained_recovery_observation_intent(
        &self,
        _agreement: &Agreement,
        _intent: Hash,
    ) -> Result<Option<Action>> {
        Ok(None)
    }
    /// Exact canonical retained receipt (success OR failure) and nonce
    /// consumption. This closes dispatch uncertainty, never monetary state.
    fn confirmed_public_effect(
        &mut self,
        _agreement: &Agreement,
        _effect: &PreparedEffect,
        _observation: &crate::public_policy::PublicObservation,
    ) -> Result<Option<Receipt>> {
        Ok(None)
    }

    fn validate_artifacts(
        &mut self,
        agreement: &Agreement,
        claim: &[u8],
        refund: &[u8],
    ) -> Result<()>;
    fn validate_lock(&mut self, agreement: &Agreement, lock: &[u8]) -> Result<()>;
    fn prepare(
        &mut self,
        agreement: &Agreement,
        action: Action,
        intent: Hash,
        signer: &SignerRef,
        permit: Option<&ExposurePermit<'_>>,
    ) -> Result<PreparedEffect>;
    /// Default refuses fee replacement. Implementations must preserve exact
    /// outputs/minimum net amounts, payees, input/nonce ownership and context.
    fn prepare_replacement(
        &mut self,
        _agreement: &Agreement,
        _previous: &PreparedEffect,
        _new_fee: u128,
        _intent: Hash,
        _signer: &SignerRef,
        _permit: Option<&ExposurePermit<'_>>,
    ) -> Result<PreparedEffect> {
        Err(crate::Error::Adapter)
    }
    fn validate_effect(&mut self, agreement: &Agreement, effect: &PreparedEffect) -> Result<()>;
    /// Read-only recovery of an already retained exact effect. Return a receipt
    /// ONLY after independently binding these exact bytes to the observed
    /// canonical accepted outcome and original locator. Never sign, simulate,
    /// export private payloads, or submit here; no effect authority is supplied.
    fn confirmed_effect(
        &mut self,
        _agreement: &Agreement,
        _effect: &PreparedEffect,
        _observation: &Observation,
    ) -> Result<Option<Receipt>> {
        Ok(None)
    }
    fn prepare_with_funding_guard(
        &mut self,
        _agreement: &Agreement,
        _action: Action,
        _intent: Hash,
        _signer: &SignerRef,
        _permit: &FundingPermit,
    ) -> Result<PreparedEffect> {
        Err(crate::Error::Adapter)
    }
    #[allow(clippy::too_many_arguments)]
    fn prepare_replacement_with_funding_guard(
        &mut self,
        _agreement: &Agreement,
        _previous: &PreparedEffect,
        _new_fee: u128,
        _intent: Hash,
        _signer: &SignerRef,
        _permit: &FundingPermit,
    ) -> Result<PreparedEffect> {
        Err(crate::Error::Adapter)
    }
    fn submit_with_funding_guard(
        &mut self,
        _effect: &PreparedEffect,
        _permit: &FundingPermit,
    ) -> Result<Receipt> {
        Err(crate::Error::Adapter)
    }
    fn submit(
        &mut self,
        effect: &PreparedEffect,
        permit: Option<&ExposurePermit<'_>>,
    ) -> Result<Receipt>;
}

/// Native half of a pair adapter. Implemented by cec-wallet; shared by the
/// Bitcoin and Base pair composers, without a dependency back to the wallet.
/// Owned scope retained through ETH signing, request guards and persistence.
/// Implementations can retain their original native writer and cache ownership.
pub trait PublicNativeOperationScope {
    fn check(&self) -> Result<()>;
}
pub trait NativeCecLeg {
    fn begin_public_operation(
        &mut self,
        _agreement: &Agreement,
        _budget: &crate::public_store::SharedRoleBudget,
        _class: crate::public_store::WriteClass,
    ) -> Result<Option<Box<dyn PublicNativeOperationScope>>> {
        Ok(None)
    }

    fn observe_native(&mut self, agreement: &Agreement) -> Result<(LegState, Cursor, u64, u64)>;
    /// Genuine authenticated native time and recipient spendability, separate
    /// from the historical second-only local observer wire contract.
    fn observe_native_public(
        &mut self,
        _agreement: &Agreement,
    ) -> Result<(crate::public_policy::CecVerifiedEvidence, u64)> {
        Err(crate::Error::ProductionDisabled)
    }

    /// Refresh and durably debit the complete live native roots under their
    /// original writer lease. A cached census or caller assertion is insufficient.
    fn refresh_native_public_census(
        &mut self,
        _agreement: &Agreement,
        _budget: &crate::public_store::SharedRoleBudget,
        _class: crate::public_store::WriteClass,
    ) -> Result<()> {
        Err(crate::Error::ProductionDisabled)
    }

    fn validate_native_artifacts(
        &mut self,
        agreement: &Agreement,
        claim: &[u8],
        refund: &[u8],
    ) -> Result<()>;
    fn validate_native_lock(&mut self, agreement: &Agreement, lock: &[u8]) -> Result<()>;
    /// Reuse genuine native execution with a chain-scoped durable public token.
    /// Legacy guards remain opaque and bound to this token's short expiry.
    fn prepare_native_with_public_permit(
        &mut self,
        agreement: &Agreement,
        action: Action,
        intent: Hash,
        signer: &SignerRef,
        permit: &crate::public_policy::PublicPermit<'_>,
    ) -> Result<PreparedEffect> {
        permit.check_native_binding(agreement, action, intent)?;
        self.refresh_native_public_census(agreement, &permit.budget(), permit.write_class())?;
        permit.check()?;
        if action == Action::FundCec {
            let guard = permit.native_funding_guard()?;
            self.prepare_native_with_funding_guard(agreement, action, intent, signer, &guard)
        } else {
            let guard = permit.native_exposure_guard()?;
            self.prepare_native(agreement, action, intent, signer, guard.as_ref())
        }
    }
    fn submit_native_with_public_permit(
        &mut self,
        effect: &PreparedEffect,
        permit: &crate::public_policy::PublicPermit<'_>,
    ) -> Result<Receipt> {
        if permit.authorization().chain != crate::public_policy::RecoveryChain::Cec
            || permit.action() != effect.action
            || permit.agreement_digest() != effect.agreement_digest
        {
            return Err(crate::Error::Intent);
        }
        self.refresh_native_public_census(
            permit.agreement_terms(),
            &permit.budget(),
            permit.write_class(),
        )?;
        permit.check()?;
        if effect.action == Action::FundCec {
            let guard = permit.native_funding_guard()?;
            self.submit_native_with_funding_guard(effect, &guard)
        } else {
            let guard = permit.native_exposure_guard()?;
            self.submit_native(effect, guard.as_ref())
        }
    }
    fn prepare_native(
        &mut self,
        agreement: &Agreement,
        action: Action,
        intent: Hash,
        signer: &SignerRef,
        permit: Option<&ExposurePermit<'_>>,
    ) -> Result<PreparedEffect>;
    fn validate_native_effect(
        &mut self,
        agreement: &Agreement,
        effect: &PreparedEffect,
    ) -> Result<()>;
    /// Secret-free confirmation of the exact retained native control against
    /// independently verified protected finality and its original lock locator.
    fn confirmed_native_effect(
        &mut self,
        _agreement: &Agreement,
        _effect: &PreparedEffect,
        _observed: &LegState,
    ) -> Result<Option<Receipt>> {
        Ok(None)
    }
    fn prepare_native_with_funding_guard(
        &mut self,
        _agreement: &Agreement,
        _action: Action,
        _intent: Hash,
        _signer: &SignerRef,
        _permit: &FundingPermit,
    ) -> Result<PreparedEffect> {
        Err(crate::Error::Adapter)
    }
    fn submit_native_with_funding_guard(
        &mut self,
        _effect: &PreparedEffect,
        _permit: &FundingPermit,
    ) -> Result<Receipt> {
        Err(crate::Error::Adapter)
    }
    fn submit_native(
        &mut self,
        effect: &PreparedEffect,
        permit: Option<&ExposurePermit<'_>>,
    ) -> Result<Receipt>;
}

#[cfg(test)]
mod recovery_observation_tests {
    use super::*;
    use crate::{
        Error,
        engine::public_tests::{Dirs, bind_fixture_accounts},
        public_policy::{PolicyVersion, tests::fixture},
        terms::Role,
    };

    #[test]
    fn recovery_observation_capability_is_single_use_bound_and_finite() {
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            let (_, mut a, mut o) = fixture(1000);
            a.confirmation_policy = version.digest();
            let fees = version.action_fee();
            a.fees.external_funding_max = fees[0];
            a.fees.external_claim_max = fees[1];
            a.fees.external_refund_max = fees[2];
            a.fees.external_withdrawal_max = fees[3];
            let d = Dirs::new();
            bind_fixture_accounts(&d, &mut a, &mut o);
            let budget = d.budget(&a, Role::ExternalContributor);
            let permit =
                RecoveryObservationPermit::new(&a, Action::RefundExternal, [1; 32], budget.clone())
                    .unwrap();
            assert_eq!(
                permit.claim_headers(&a, &budget, 2049).err(),
                Some(Error::Limit)
            );
            let mut wrong = a.clone();
            wrong.nonce = [92; 32];
            assert_eq!(
                permit.claim_headers(&wrong, &budget, 1).err(),
                Some(Error::Intent)
            );
            let other = Dirs::new();
            let mut other_a = a.clone();
            let mut other_o = o.clone();
            bind_fixture_accounts(&other, &mut other_a, &mut other_o);
            let other_budget = other.budget(&other_a, Role::ExternalContributor);
            assert_eq!(
                permit.claim_headers(&a, &other_budget, 1).err(),
                Some(Error::Intent)
            );
            permit.claim_headers(&a, &budget, 2048).unwrap();
            assert_eq!(
                permit.claim_headers(&a, &budget, 1).err(),
                Some(Error::Intent)
            );
            let mut expired =
                RecoveryObservationPermit::new(&a, Action::RefundExternal, [2; 32], budget.clone())
                    .unwrap();
            expired.issued = std::time::Instant::now() - std::time::Duration::from_secs(31);
            assert_eq!(
                expired.claim_headers(&a, &budget, 1).err(),
                Some(Error::Deadline)
            );
        }
    }
}
