//! Exact native review and submission over the selected resident swap owner.
use super::{
    ActionPreview, NativeSwapQuoteContext, NativeWallet, Session, SwapQuoteReadError,
    SwapQuoteReview, WireAuthorization, random,
};
use crate::{
    Id, WalletError,
    interactive_authority::{
        ActionClass, NativeSwapLeaseCheck, NativeSwapSelectionLease, native_swap_class,
    },
    native_network::{AccountRoute, NativeNetwork, ViewToken},
    native_swap_action_review::{Request, Review},
    native_swap_quote::FixedSwapQuote,
    native_swap_timeline::{
        BitcoinTimeline, CecSwapAction, NativeOriginalObservation, SwapOfferHandle,
        SwapOriginalHandle, SwapOriginalScope, SwapTimeline, SwapTradeHandle,
    },
    pndr_owner_runtime::{NativeReadyHook, OwnerRuntimeConfig, OwnerRuntimeReport, PinnedFile},
    protected_setup::{Credential, current_read_lease},
    runtime_client::{ClientError, RetainedCommand, RuntimeClient},
    runtime_ipc::{ResponseStatus, RuntimeResponse, StatusPayload, TypedRuntimeCommand},
    swap_owner::{Command, ExternalCommand},
};
use cec_swap_btc::{
    bitcoin::{Address, Network, OutPoint},
    nam::{
        Accounting, CanonicalCharge, ExternalAction as BitcoinAction, FeeClass, SelectedLocalPolicy,
    },
};
use cec_swap_core::{
    nam_intent::{ApprovedNativeIntent, native_intent},
    nam_terms::{Beneficiaries, External, Fees, NativeContext, Role, Timing},
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum NativeSwapActionError {
    #[error(transparent)]
    Native(#[from] WalletError),
    #[error(transparent)]
    Quote(#[from] SwapQuoteReadError),
    #[error(transparent)]
    Client(#[from] ClientError),
}

type Result<T> = std::result::Result<T, NativeSwapActionError>;

/// Bound to the actual started socket, encrypted client state and native
/// selection. Reopening from the same protected owner yields a new handle.
pub struct NativeSwapRuntime {
    session: Session,
    lease: NativeSwapLeaseCheck,
    selection: ViewToken,
    account: Id,
    owner: Id,
    native: NativeContext,
    external: External,
    role: Role,
    bitcoin_policy: SelectedLocalPolicy,
    bitcoin_funding: (OutPoint, u64),
    client: RuntimeClient,
}

pub struct NativeSwapActions<'a> {
    runtime: &'a NativeSwapRuntime,
    wallet: &'a NativeWallet,
    network: &'a NativeNetwork,
    account: &'a AccountRoute,
}

#[derive(Serialize)]
pub struct NativeSwapRoster {
    pub offers: Vec<SwapOfferHandle>,
    pub offers_complete: bool,
    pub trades: Vec<SwapTradeHandle>,
    pub originals: Vec<SwapOriginalHandle>,
    pub originals_next: Option<[u8; 16]>,
}

#[derive(Serialize)]
pub struct NativeSwapTermsReview {
    pub offer: Id,
    pub advertisement: Id,
    pub terms: Id,
    pub approval: Id,
    pub native: NativeContext,
    pub external: External,
    pub role: Role,
    pub pay_atoms: String,
    pub receive_atoms: String,
    pub beneficiaries: Beneficiaries,
    pub signed_fees: Fees,
    pub deadlines: Timing,
    pub reveal_before: u64,
    pub cooperative_scope: &'static str,
    pub funded_duties: &'static str,
}

/// A scoped approval for a new Bitcoin step, or explicit continuation of the
/// exact original. If needed, the trusted native caller supplies its owned
/// preimage lexically without putting it into any display data.
pub enum NativeBitcoinSwapAction {
    Prepare(BitcoinAction),
    Sign {
        attempt: Id,
        preimage: Option<Zeroizing<Id>>,
    },
    Submit {
        attempt: Id,
    },
    ContinueOriginal {
        attempt: Id,
    },
}

#[derive(Serialize)]
pub struct NativeBitcoinSwapReview {
    pub step: &'static str,
    pub action: FeeClass,
    pub genesis: Id,
    pub trade: Id,
    pub terms: Id,
    pub amount_sats: String,
    pub fee_sats: String,
    pub fee_ceiling_sats: String,
    pub fee_payer: Role,
    pub destination: String,
    pub funding_inputs: Vec<String>,
    pub funding_input_sats: Option<String>,
    pub change_sats: Option<String>,
    pub change_destination: Option<String>,
    pub attempt: Option<Id>,
    pub transaction: Option<Id>,
    pub quote_deadline: u64,
    pub reveal_deadline: u64,
    pub bitcoin_refund_after_mtp: u64,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NativeSwapActionReview {
    Terms(Box<NativeSwapTermsReview>),
    Native {
        original: [u8; 16],
        review: Box<Review>,
    },
    Bitcoin(Box<NativeBitcoinSwapReview>),
    ImportEscrow {
        approval: Id,
        funding_transaction: Id,
        validated_funder: Id,
    },
    Reconcile {
        original: Option<[u8; 16]>,
        trade: Option<Id>,
        operation: &'static str,
    },
}

/// The quote reference is used again on approval and delivery so expiry or
/// withdrawal of the installed source cannot authorize fresh exposure.
enum QuoteBinding<'a> {
    Borrowed(&'a NativeSwapQuoteContext, &'a SwapQuoteReview),
    Owned(Arc<NativeSwapQuoteContext>, Arc<SwapQuoteReview>),
}

impl QuoteBinding<'_> {
    fn parts(&self) -> (&NativeSwapQuoteContext, &SwapQuoteReview) {
        match self {
            Self::Borrowed(context, review) => (context, review),
            Self::Owned(context, review) => (context, review),
        }
    }
}

pub struct NativeSwapActionPreview<'q> {
    operation: TypedRuntimeCommand,
    authority: ActionPreview,
    deadline: Instant,
    review: NativeSwapActionReview,
    quote: Option<QuoteBinding<'q>>,
    shown: bool,
    client: Id,
}

pub struct ApprovedNativeSwap<'q> {
    preview: NativeSwapActionPreview<'q>,
    authorization: WireAuthorization,
    retained: RetainedCommand,
}

impl ApprovedNativeSwap<'_> {
    #[cfg(test)]
    pub(crate) fn retained_id(&self) -> &str {
        self.retained.local_request_id()
    }

    pub fn original(&self) -> Option<[u8; 16]> {
        self.retained.command_id().and_then(local_id)
    }
}

#[derive(Serialize)]
pub struct NativeSwapReceipt {
    pub original: Option<[u8; 16]>,
    pub status: ResponseStatus,
    pub approval: Option<Id>,
    pub trade: Option<Id>,
    pub native_command: Option<Id>,
    pub transaction: Option<Id>,
    pub bitcoin_attempt: Option<Id>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bitcoin_canonical_charge: Option<CanonicalCharge>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bitcoin_accounting: Option<[Accounting; 3]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_evidence: Option<NativeOriginalObservation>,
}

fn can_reconcile_observed_original(receipt: &NativeSwapReceipt, role: Role) -> bool {
    let Some(evidence) = &receipt.original_evidence else {
        return false;
    };
    let original = &evidence.original;
    receipt.status == ResponseStatus::Observed
        && evidence.retained
        && receipt.original == Some(original.command)
        && !original.acknowledged
        && original.inclusion.is_none()
        && (!original.proof_dispatched || original.transaction.is_some())
        && (!original.historical_protection
            || (original.transaction.is_some()
                && original.action == CecSwapAction::Claim
                && role == Role::ExternalContributor))
}

#[cfg(test)]
#[test]
fn exact_original_reconcile_refuses_unresolved_dispatch_and_final_observation() {
    use crate::native_swap_timeline::{CecCut, CecInclusion, CecOriginal};

    let command = [1; 16];
    let candidate = [2; 32];
    let cut = CecCut {
        height: 8,
        state_hash: [3; 32],
        block_hash: Some([4; 32]),
        consensus_seconds: Some(100),
    };
    let mut original = CecOriginal {
        command,
        native_command: [5; 32],
        action: CecSwapAction::Claim,
        fee_atoms: "1".into(),
        prepared: true,
        proof_dispatched: false,
        transaction: None,
        acknowledged: false,
        historical_protection: false,
        possibly_exposed: true,
        inclusion: None,
        receiving: None,
    };
    let mut receipt = receipt(Some(command), RuntimeResponse::new(ResponseStatus::Observed));
    let observed = |receipt: &mut NativeSwapReceipt, original: &CecOriginal, role| {
        receipt.original_evidence = Some(NativeOriginalObservation {
            retained: true,
            trade_id_hex: hex::encode([6; 32]),
            native_command_hex: hex::encode(original.native_command),
            transaction_id_hex: original.transaction.map(hex::encode),
            original_stage: original.stage(),
            request_sha256_hex: hex::encode([7; 32]),
            cut: cut.clone(),
            original: original.clone(),
        });
        can_reconcile_observed_original(receipt, role)
    };
    assert!(!can_reconcile_observed_original(&receipt, Role::ExternalContributor));
    assert!(observed(&mut receipt, &original, Role::ExternalContributor));
    original.proof_dispatched = true;
    assert!(!observed(&mut receipt, &original, Role::ExternalContributor));
    original.transaction = Some(candidate);
    assert!(observed(&mut receipt, &original, Role::ExternalContributor));
    original.historical_protection = true;
    assert!(observed(&mut receipt, &original, Role::ExternalContributor));
    assert!(!observed(&mut receipt, &original, Role::NativeContributor));
    original.action = CecSwapAction::Refund;
    assert!(!observed(&mut receipt, &original, Role::ExternalContributor));
    original.action = CecSwapAction::Claim;
    original.acknowledged = true;
    assert!(!observed(&mut receipt, &original, Role::ExternalContributor));
    original.acknowledged = false;
    original.inclusion = Some(CecInclusion {
        transaction: candidate,
        cut: cut.clone(),
        successor: None,
    });
    assert!(!observed(&mut receipt, &original, Role::ExternalContributor));
    original.inclusion = None;
    receipt.status = ResponseStatus::Accepted;
    assert!(!observed(&mut receipt, &original, Role::ExternalContributor));
    receipt.status = ResponseStatus::Observed;
    receipt.original = Some([8; 16]);
    assert!(!observed(&mut receipt, &original, Role::ExternalContributor));
}

#[cfg(test)]
#[derive(Serialize)]
pub(crate) struct FixtureBitcoinClaimRetry {
    pub(crate) trade: Id,
    pub(crate) original_reply_sha256: Id,
    pub(crate) attempt: cec_swap_btc::nam::RetainedAttemptStatus,
    pub(crate) cec_cut: crate::native_swap_timeline::CecCut,
    pub(crate) cec_observed_at: u64,
    pub(crate) bitcoin_tip: cec_swap_btc::nam::BitcoinStatusTip,
    pub(crate) bitcoin_funding: cec_swap_btc::nam::CanonicalCharge,
}

fn local_id(text: &str) -> Option<[u8; 16]> {
    let id: [u8; 16] = hex::decode(text).ok()?.try_into().ok()?;
    (hex::encode(id) == text).then_some(id)
}

fn fresh_id() -> Result<String> {
    let id = random()?;
    Ok(hex::encode(&id[..16]))
}

fn quote_deadline(quote: &FixedSwapQuote, review: &SwapQuoteReview) -> Result<Instant> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(super::refused)?;
    let left = Duration::from_secs(review.valid_until())
        .checked_sub(now)
        .filter(|duration| !duration.is_zero())
        .ok_or(WalletError::RecoveryGuarded)?;
    if quote.native_asset != [0; 32] || !matches!(quote.external, External::Bitcoin { .. }) {
        return Err(WalletError::Network.into());
    }
    Ok(Instant::now() + left.min(Duration::from_secs(120)))
}

impl NativeWallet {
    /// Start the sole selected, protected Bitcoin/CEC swap owner. The exact
    /// installed Bitcoin policy and S07 custody are checked before startup.
    /// The caller supplies native configuration through its trusted host.
    #[allow(clippy::too_many_arguments)]
    pub fn start_native_bitcoin_swaps(
        &mut self,
        session: &Session,
        config: OwnerRuntimeConfig,
        deadline: Instant,
        network: &NativeNetwork,
        account: &AccountRoute,
        native: &NativeContext,
        role: Role,
        bitcoin_policy: &PinnedFile,
        credential: Credential<'_>,
    ) -> Result<NativeSwapRuntime> {
        self.start_native_bitcoin_swaps_inner(
            session,
            config,
            deadline,
            network,
            account,
            native,
            role,
            bitcoin_policy,
            credential,
            None,
        )
    }

    /// Install validator readiness scheduling for the selected local GUI Bob
    /// owner. The hook runs only in the guarded local transport before connect.
    /// The signed owner, policy, account custody, and each write are still checked.
    #[allow(clippy::too_many_arguments)]
    pub fn start_native_bitcoin_swaps_with_gui_ready(
        &mut self,
        session: &Session,
        config: OwnerRuntimeConfig,
        deadline: Instant,
        network: &NativeNetwork,
        account: &AccountRoute,
        native: &NativeContext,
        role: Role,
        bitcoin_policy: &PinnedFile,
        credential: Credential<'_>,
        ready: impl Fn() -> cec_api::Result<()> + Send + Sync + 'static,
    ) -> Result<NativeSwapRuntime> {
        if role != Role::ExternalContributor || !config.is_gui_s09_swap_owner() {
            return Err(WalletError::Network.into());
        }
        self.start_native_bitcoin_swaps_inner(
            session,
            config,
            deadline,
            network,
            account,
            native,
            role,
            bitcoin_policy,
            credential,
            Some(Arc::new(ready)),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_native_bitcoin_swaps_inner(
        &mut self,
        session: &Session,
        config: OwnerRuntimeConfig,
        deadline: Instant,
        network: &NativeNetwork,
        account: &AccountRoute,
        native: &NativeContext,
        role: Role,
        bitcoin_policy: &PinnedFile,
        credential: Credential<'_>,
        ready: Option<NativeReadyHook>,
    ) -> Result<NativeSwapRuntime> {
        self.check_account_capability_scope()?;
        if self.runtime.is_some() || self.cleanup_failed || Instant::now() >= deadline {
            return Err(WalletError::RecoveryGuarded.into());
        }
        let selection = network.token()?;
        let (account_id, owner) =
            network.external_swap_binding(&selection, self, session, account)?;
        let (_, selected_owner, selected_context) = self.ordinary_balance_source(session)?;
        if owner != selected_owner || selected_context != account.context() {
            return Err(WalletError::RecoveryGuarded.into());
        }
        let bitcoin = self.selected_bitcoin_runtime(
            session,
            network,
            account,
            native,
            credential,
            bitcoin_policy,
            role,
        )?;
        let (_, external) = bitcoin.roster_scope()?;
        let bitcoin_funding = bitcoin.funding_candidate();
        let selected_pin = bitcoin_policy.clone();
        let bitcoin_policy = bitcoin.policy().clone();
        let check_network = network.original_protection_lease(&selection)?;
        let directory = self.directory.clone();
        let lease: NativeSwapLeaseCheck = Arc::new(move || {
            let current = current_read_lease(&directory)?;
            let network = check_network()?;
            selected_pin.private_bytes(32768).map_err(super::refused)?;
            Ok(NativeSwapSelectionLease::new(current, network))
        });
        let socket = config.socket.clone();
        let state = config.owner_root.join("client");
        let selected = self.selected_for_managed_start(session)?;
        match std::fs::symlink_metadata(&state) {
            Ok(_) => crate::secret_store::private_dir(&state)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                crate::secret_store::create_private_dir(&state)?;
            }
            Err(_) => return Err(WalletError::Io.into()),
        }
        self.authority
            .bind_native_swap_selection(session, lease.clone())
            .map_err(super::refused)?;
        let handle = match selected.start_managed_swap(
            config,
            deadline,
            self.authority.clone(),
            bitcoin,
            ready,
        ) {
            Ok(handle) => handle,
            Err(error) => {
                let _ = self.authority.retire_native_swap_selection(session, &lease);
                return Err(super::managed_start_error(error).into());
            }
        };
        let client = match self.runtime_client(session, &socket, &state) {
            Ok(client) => client,
            Err(error) => {
                let _ = self.authority.retire_native_swap_selection(session, &lease);
                self.cleanup_failed |= !handle.stop().is_ok_and(|report| {
                    report.terminal_error.is_none() && report.unfinished_workers == 0
                });
                return Err(error.into());
            }
        };
        self.runtime = Some(handle);
        Ok(NativeSwapRuntime {
            session: session.clone(),
            lease,
            selection,
            account: account_id,
            owner,
            native: native.clone(),
            external,
            role,
            bitcoin_policy,
            bitcoin_funding,
            client,
        })
    }

    /// Retire this exact swap lane before changing presentation scope. The
    /// original wallet remains unlocked after its owned actor stops.
    pub fn stop_native_bitcoin_swaps(
        &mut self,
        session: &Session,
        runtime: NativeSwapRuntime,
    ) -> Result<Option<OwnerRuntimeReport>> {
        self.check_managed_client(session, &runtime.client)?;
        let retirement = self
            .authority
            .retire_native_swap_selection(session, &runtime.lease)
            .map_err(super::refused)?;
        if let Err(error) = self.authority.retire_chain_grants() {
            self.authority.revoke();
            self.cleanup_failed = true;
            return Err(super::refused(error).into());
        }
        let Some(handle) = self.runtime.take() else {
            self.authority.revoke();
            self.cleanup_failed = true;
            return Err(WalletError::RecoveryGuarded.into());
        };
        match handle.stop_retired_native_swap(retirement) {
            Ok(report) if report.terminal_error.is_none() && report.unfinished_workers == 0 => {
                Ok(Some(report))
            }
            _ => {
                self.authority.revoke();
                self.cleanup_failed = true;
                Err(WalletError::RecoveryGuarded.into())
            }
        }
    }
}

impl NativeSwapRuntime {
    pub fn actions<'a>(
        &'a self,
        wallet: &'a NativeWallet,
        network: &'a NativeNetwork,
        account: &'a AccountRoute,
    ) -> Result<NativeSwapActions<'a>> {
        let actions = NativeSwapActions {
            runtime: self,
            wallet,
            network,
            account,
        };
        actions.check()?;
        Ok(actions)
    }
}

impl NativeSwapActions<'_> {
    fn check(&self) -> Result<()> {
        self.wallet.check_account_capability_scope()?;
        if self.wallet.runtime_is_finished() {
            return Err(WalletError::RecoveryGuarded.into());
        }
        self.wallet
            .authority
            .check_native_swap_selection(&self.runtime.session, &self.runtime.lease)
            .map_err(super::refused)?;
        self.wallet
            .check_managed_client(&self.runtime.session, &self.runtime.client)?;
        let binding = self.network.external_swap_binding(
            &self.runtime.selection,
            self.wallet,
            &self.runtime.session,
            self.account,
        )?;
        if binding != (self.runtime.account, self.runtime.owner) {
            return Err(WalletError::RecoveryGuarded.into());
        }
        self.publish(|| ())?;
        Ok(())
    }

    fn publish<T>(&self, release: impl FnOnce() -> T) -> Result<T> {
        let _current = current_read_lease(&self.wallet.directory)?;
        self.network
            .publish_activity(&self.runtime.selection, |hidden| {
                if hidden {
                    return Err(WalletError::RecoveryGuarded);
                }
                Ok(release())
            })?
            .map_err(Into::into)
    }

    fn preview<'q>(
        &self,
        operation: Command,
        review: NativeSwapActionReview,
        quote: Option<QuoteBinding<'q>>,
        deadline: Instant,
    ) -> Result<NativeSwapActionPreview<'q>> {
        self.check()?;
        if !operation.valid() || Instant::now() >= deadline {
            return Err(WalletError::Request.into());
        }
        let digest = match &review {
            NativeSwapActionReview::Native { review, .. } => Some(review.consent_digest()?),
            _ => None,
        };
        let operation = TypedRuntimeCommand::Swap { operation };
        let authority = self
            .wallet
            .authority
            .preview_native_swap(&self.runtime.session, &operation, deadline, digest)
            .map_err(super::refused)?;
        Ok(NativeSwapActionPreview {
            operation,
            authority,
            deadline,
            review,
            quote,
            shown: false,
            client: self.runtime.client.managed_identity()?,
        })
    }

    pub fn preview_terms<'q>(
        &self,
        context: &'q NativeSwapQuoteContext,
        review: &'q SwapQuoteReview,
    ) -> Result<NativeSwapActionPreview<'q>> {
        self.preview_terms_bound(QuoteBinding::Borrowed(context, review))
    }

    /// Retain the exact native quote across distinct desktop review calls.
    pub fn preview_terms_owned(
        &self,
        context: Arc<NativeSwapQuoteContext>,
        review: Arc<SwapQuoteReview>,
    ) -> Result<NativeSwapActionPreview<'static>> {
        self.preview_terms_bound(QuoteBinding::Owned(context, review))
    }

    fn preview_terms_bound<'q>(
        &self,
        binding: QuoteBinding<'q>,
    ) -> Result<NativeSwapActionPreview<'q>> {
        self.check()?;
        let (context, review) = binding.parts();
        let (operation, display, deadline) = context.with_fixed_agreement(
            self.wallet, self.network, self.account, review, |quote, material| {
                let deadline = quote_deadline(quote, review).map_err(|_| WalletError::RecoveryGuarded)?;
                if quote.native != self.runtime.native
                    || quote.external != self.runtime.external
                    || quote.role != self.runtime.role
                {
                    return Err(WalletError::RecoveryGuarded.into());
                }
                let terms = &material.signed.offer.terms;
                let supplied = native_intent(terms).map_err(super::refused)?;
                let intent = ApprovedNativeIntent::approve(
                    &material.signed, &material.expected, &self.runtime.native, &supplied,
                    SystemTime::now().duration_since(UNIX_EPOCH).map_err(super::refused)?.as_secs(),
                ).map_err(super::refused)?;
                let approval = intent.intent().digest().map_err(super::refused)?;
                let agreement = material.signed.canonical().map_err(super::refused)?;
                Ok((
                    Command::Approve {
                        agreement_b64: cec_api::encode(&agreement),
                        expected_b64: cec_api::encode(&material.expected.encode_private()),
                        role: quote.role,
                        identity_hex: hex::encode(material.expected.identity()),
                    },
                    NativeSwapTermsReview {
                        offer: quote.offer_id, advertisement: quote.advertisement_digest,
                        terms: quote.terms_digest, approval, native: quote.native.clone(),
                        external: quote.external.clone(), role: quote.role,
                        pay_atoms: quote.pay_atoms.clone(), receive_atoms: quote.receive_atoms.clone(),
                        beneficiaries: terms.beneficiaries.clone(), signed_fees: terms.fees.clone(),
                        deadlines: terms.timing.clone(), reveal_before: quote.reveal_before,
                        cooperative_scope: "Local regtest only. Timely cooperation is required.",
                        funded_duties: "Once funded, watch both chains and act before the signed deadlines. Lock and offline time leave those deadlines running.",
                    },
                    deadline,
                ))
            },
        )?;
        let roster = self.runtime.client.swap_roster()?;
        if roster.native != self.runtime.native
            || roster.role != self.runtime.role
            || !roster.offers_complete
            || !roster.offers.iter().any(|offer| {
                offer.offer == display.offer
                    && offer.advertisement == display.advertisement
                    && offer.terms == Some(display.terms)
                    && offer.agreement_complete
            })
        {
            return Err(WalletError::RecoveryGuarded.into());
        }
        self.preview(
            operation,
            NativeSwapActionReview::Terms(Box::new(display)),
            Some(binding),
            deadline,
        )
    }

    pub fn preview_fund<'q>(
        &self,
        context: &'q NativeSwapQuoteContext,
        quote: &'q SwapQuoteReview,
        approval: Id,
        claimant_root: Id,
        fee: u64,
    ) -> Result<NativeSwapActionPreview<'q>> {
        self.preview_fund_bound(
            QuoteBinding::Borrowed(context, quote),
            approval,
            claimant_root,
            fee,
        )
    }

    /// Retain the exact native quote across distinct desktop review calls.
    pub fn preview_fund_owned(
        &self,
        context: Arc<NativeSwapQuoteContext>,
        quote: Arc<SwapQuoteReview>,
        approval: Id,
        claimant_root: Id,
        fee: u64,
    ) -> Result<NativeSwapActionPreview<'static>> {
        self.preview_fund_bound(QuoteBinding::Owned(context, quote), approval, claimant_root, fee)
    }

    fn preview_fund_bound<'q>(
        &self,
        binding: QuoteBinding<'q>,
        approval: Id,
        claimant_root: Id,
        fee: u64,
    ) -> Result<NativeSwapActionPreview<'q>> {
        self.check()?;
        let (context, quote) = binding.parts();
        let review = self
            .runtime
            .client
            .review_native_swap_action(Request::Fund {
                approval,
                claimant_root,
                fee,
            })?;
        let deadline = context.with_fixed_agreement(
            self.wallet,
            self.network,
            self.account,
            quote,
            |fixed, _| {
                if fixed.native != self.runtime.native
                    || fixed.native != review.native
                    || fixed.external != self.runtime.external
                    || fixed.role != self.runtime.role
                    || fixed.role != Role::NativeContributor
                    || (
                        fixed.offer_id,
                        fixed.advertisement_digest,
                        fixed.terms_digest,
                    ) != (review.offer, review.advertisement, review.terms)
                {
                    return Err(WalletError::RecoveryGuarded.into());
                }
                quote_deadline(fixed, quote).map_err(|_| WalletError::RecoveryGuarded.into())
            },
        )?;
        let command_id = fresh_id()?;
        let original = local_id(&command_id).ok_or(WalletError::Entropy)?;
        self.preview(
            Command::Fund {
                admission: None,
                command_id,
                approval_id_hex: hex::encode(approval),
                claimant_root_hex: hex::encode(claimant_root),
                fee,
            },
            NativeSwapActionReview::Native {
                original,
                review: Box::new(review),
            },
            Some(binding),
            deadline,
        )
    }

    pub fn preview_claim(&self, trade: Id, fee: u64) -> Result<NativeSwapActionPreview<'static>> {
        self.preview_resolution(trade, fee, false)
    }

    pub fn preview_refund(&self, trade: Id, fee: u64) -> Result<NativeSwapActionPreview<'static>> {
        self.preview_resolution(trade, fee, true)
    }

    fn preview_resolution(
        &self,
        trade: Id,
        fee: u64,
        refund: bool,
    ) -> Result<NativeSwapActionPreview<'static>> {
        self.check()?;
        let request = if refund {
            Request::Refund { trade, fee }
        } else {
            Request::Claim { trade, fee }
        };
        let review = self.runtime.client.review_native_swap_action(request)?;
        if review.native != self.runtime.native {
            return Err(WalletError::RecoveryGuarded.into());
        }
        let trade_id_hex = hex::encode(trade);
        let command_id = fresh_id()?;
        let original = local_id(&command_id).ok_or(WalletError::Entropy)?;
        let operation = if refund {
            Command::Refund {
                admission: None,
                command_id,
                trade_id_hex,
                fee,
            }
        } else {
            Command::ProtectiveClaim {
                admission: None,
                command_id,
                trade_id_hex,
                fee,
            }
        };
        self.preview(
            operation,
            NativeSwapActionReview::Native {
                original,
                review: Box::new(review),
            },
            None,
            Instant::now() + Duration::from_secs(120),
        )
    }

    fn check_preview(&self, preview: &NativeSwapActionPreview<'_>) -> Result<()> {
        self.check()?;
        if Instant::now() >= preview.deadline
            || preview.client != self.runtime.client.managed_identity()?
        {
            return Err(WalletError::RecoveryGuarded.into());
        }
        if let Some(binding) = &preview.quote {
            let (context, review) = binding.parts();
            context.publish_preview(self.wallet, self.network, self.account, review, |_| ())?;
        }
        Ok(())
    }

    /// The callback runs while visibility scope is held and must only render.
    pub fn publish_preview<T>(
        &self,
        preview: &mut NativeSwapActionPreview<'_>,
        show: impl FnOnce(&NativeSwapActionReview) -> T,
    ) -> Result<T> {
        self.check_preview(preview)?;
        let value = self.publish(|| show(&preview.review))?;
        preview.shown = true;
        Ok(value)
    }

    fn authorize_preview(
        &self,
        preview: &NativeSwapActionPreview<'_>,
        credential: Credential<'_>,
    ) -> Result<WireAuthorization> {
        self.check_preview(preview)?;
        if !preview.shown {
            return Err(WalletError::RecoveryGuarded.into());
        }
        let TypedRuntimeCommand::Swap { operation } = &preview.operation else {
            return Err(WalletError::Request.into());
        };
        let authorization = if native_swap_class(operation) == ActionClass::Sensitive {
            self.wallet
                .authority
                .pending_sensitive_deadline(&self.runtime.session, &preview.authority)
                .map_err(super::refused)?;
            self.wallet.authorize_sensitive(
                &self.runtime.session,
                &preview.authority,
                credential,
            )?
        } else {
            self.wallet
                .approve(&self.runtime.session, &preview.authority)?
        };
        self.check_preview(preview)?;
        Ok(authorization)
    }

    pub fn approve<'q>(
        &self,
        preview: NativeSwapActionPreview<'q>,
        credential: Credential<'_>,
    ) -> Result<ApprovedNativeSwap<'q>> {
        let authorization = self.authorize_preview(&preview, credential)?;
        let TypedRuntimeCommand::Swap { operation } = &preview.operation else {
            return Err(WalletError::Request.into());
        };
        let retained = match operation {
            Command::Continue { command_id } => self.runtime.client.load(command_id)?,
            _ => self.runtime.client.retain(preview.operation.clone())?,
        };
        Ok(ApprovedNativeSwap {
            preview,
            authorization,
            retained,
        })
    }

    pub fn deliver(&self, action: ApprovedNativeSwap<'_>) -> Result<NativeSwapReceipt> {
        self.deliver_inner(action, false)
            .map(|(original, response)| receipt(original, response))
    }

    fn deliver_inner(
        &self,
        action: ApprovedNativeSwap<'_>,
        lose_reply: bool,
    ) -> Result<(Option<[u8; 16]>, RuntimeResponse)> {
        self.check_preview(&action.preview)?;
        let original = action.original();
        #[cfg(test)]
        if lose_reply {
            crate::runtime_client::test_drop_native_swap_reply(
                original.ok_or(WalletError::Request)?,
            )?;
        }
        #[cfg(not(test))]
        debug_assert!(!lose_reply);
        let response = if matches!(
            action.preview.operation,
            TypedRuntimeCommand::Swap {
                operation: Command::Continue { .. },
            }
        ) {
            self.runtime
                .client
                .continue_original_swap_authorized(&action.retained, &action.authorization)?
        } else {
            self.runtime
                .client
                .deliver_once_authorized(&action.retained, &action.authorization)?
        };
        let response = self.publish(|| response)?;
        Ok((original, response))
    }

    // The actual selected private integration harness records exact signed
    // handoff and accounting responses. This interface is absent from host builds.
    #[cfg(test)]
    pub(crate) fn deliver_fixture(
        &self,
        action: ApprovedNativeSwap<'_>,
        lose_reply: bool,
    ) -> Result<RuntimeResponse> {
        self.deliver_inner(action, lose_reply)
            .map(|(_, response)| response)
    }

    /// A definite refusal can be revisited by the disposable W21 fixture
    /// only while the exact claim candidate remains unsigned and unexposed.
    #[cfg(test)]
    pub(crate) fn inspect_fixture_bitcoin_claim_retry(
        &self,
        original: &RetainedCommand,
        maximum_cec_age: u64,
    ) -> Result<FixtureBitcoinClaimRetry> {
        use crate::native_swap_timeline::CecSwapAction;
        use sha2::{Digest, Sha256};

        self.check()?;
        let retained = self.runtime.client.load(original.local_request_id())?;
        let TypedRuntimeCommand::Swap {
            operation:
                Command::External {
                    trade_id_hex,
                    operation:
                        ExternalCommand::SignBitcoin {
                            attempt_id_hex,
                            preimage_hex: Some(_),
                        },
                },
        } = retained.command()
        else {
            return Err(WalletError::Request.into());
        };
        if retained.request_sha256_hex() != original.request_sha256_hex()
            || self.runtime.role != Role::NativeContributor
        {
            return Err(WalletError::RecoveryGuarded.into());
        }
        let refusal = self
            .runtime
            .client
            .recorded_response(&retained)?
            .filter(|response| {
                response.status == ResponseStatus::Refused
                    && response.error_code
                        == Some(crate::runtime_ipc::ResponseCode::AuthorityGuarded)
                    && response.command_id.is_none()
                    && response.swap.is_none()
            })
            .ok_or(WalletError::RecoveryGuarded)?;
        let original_reply_sha256 =
            Sha256::digest(serde_json::to_vec(&refusal).map_err(super::refused)?).into();
        let trade = cec_api::id(trade_id_hex).map_err(super::refused)?;
        let attempt_id = cec_api::id(attempt_id_hex).map_err(super::refused)?;
        let timeline = self.timeline(trade)?;
        let cec = timeline.cec;
        let cec_observed_at = cec.observed_at.ok_or(WalletError::RecoveryGuarded)?;
        if timeline.role != self.runtime.role
            || cec.context != self.runtime.native
            || cec.action_guarded
            || cec.resolution_transaction.is_some()
            || cec_observed_at >= timeline.deadlines.reveal_before
            || !cec.originals.iter().any(|entry| {
                entry.action == CecSwapAction::Fund
                    && entry.historical_protection
                    && entry
                        .inclusion
                        .as_ref()
                        .is_some_and(|funding| funding.successor.is_some())
            })
            || !cec.cut.consensus_seconds.is_some_and(|seconds| {
                cec_observed_at
                    .checked_sub(seconds)
                    .is_some_and(|age| age <= maximum_cec_age)
            })
        {
            return Err(WalletError::RecoveryGuarded.into());
        }
        let BitcoinTimeline::Retained(bitcoin) = timeline.bitcoin else {
            return Err(WalletError::RecoveryGuarded.into());
        };
        if !bitcoin.attempts_complete
            || bitcoin.possibly_exposed
            || bitcoin.retained_public_claim_transaction.is_some()
            || bitcoin.terms != timeline.terms
            || bitcoin.genesis != timeline.bitcoin_genesis
        {
            return Err(WalletError::RecoveryGuarded.into());
        }
        let mut claims = bitcoin
            .attempts
            .into_iter()
            .filter(|attempt| attempt.action == FeeClass::Claim);
        let attempt = claims.next().ok_or(WalletError::RecoveryGuarded)?;
        if claims.next().is_some()
            || attempt.attempt != attempt_id
            || attempt.candidate == [0; 32]
            || attempt.transaction.is_some()
            || attempt.dispatch_attempted
            || attempt.observed_in_mempool
            || attempt.historical_confirmation.is_some()
            || attempt.current_confirmation.is_some()
            || attempt.fee_sats == 0
            || u128::from(attempt.fee_sats) > timeline.fees.external_claim.ceiling
        {
            return Err(WalletError::RecoveryGuarded.into());
        }
        Ok(FixtureBitcoinClaimRetry {
            trade,
            original_reply_sha256,
            attempt,
            cec_cut: cec.cut,
            cec_observed_at,
            bitcoin_tip: bitcoin.tip.ok_or(WalletError::RecoveryGuarded)?,
            bitcoin_funding: bitcoin.funding.ok_or(WalletError::RecoveryGuarded)?,
        })
    }

    #[cfg(test)]
    pub(crate) fn retry_fixture_bitcoin_claim_sign(
        &self,
        original: &RetainedCommand,
        maximum_cec_age: u64,
        credential: Credential<'_>,
        retain_retry: impl FnOnce(&FixtureBitcoinClaimRetry) -> crate::Result<()>,
    ) -> Result<RuntimeResponse> {
        let before = self.inspect_fixture_bitcoin_claim_retry(original, maximum_cec_age)?;
        let TypedRuntimeCommand::Swap { operation } = original.command() else {
            return Err(WalletError::Request.into());
        };
        let mut preview = self.preview_fixture_owner_command(operation.clone())?;
        self.publish_preview(&mut preview, |_| ())?;
        let authorization = self.authorize_preview(&preview, credential)?;
        let current = self.inspect_fixture_bitcoin_claim_retry(original, maximum_cec_age)?;
        if before.trade != current.trade
            || before.original_reply_sha256 != current.original_reply_sha256
            || before.attempt.attempt != current.attempt.attempt
            || before.attempt.candidate != current.attempt.candidate
            || before.attempt.fee_sats != current.attempt.fee_sats
            || before.bitcoin_funding.transaction != current.bitcoin_funding.transaction
            || current.cec_cut.height < before.cec_cut.height
        {
            return Err(WalletError::RecoveryGuarded.into());
        }
        self.check_preview(&preview)?;
        retain_retry(&current)?;
        // This sends the exact retained bytes with a new one-use grant without
        // changing either the original request or its definite refused receipt.
        let response = self
            .runtime
            .client
            .managed_call(original.command().clone(), Some(&authorization))?;
        if !response.valid_for(original.command()) {
            return Err(WalletError::RecoveryGuarded.into());
        }
        if response.status == ResponseStatus::Observed {
            let trade = hex::encode(current.trade);
            let transaction = hex::encode(current.attempt.candidate);
            if response.swap.as_ref().is_none_or(|swap| {
                swap["trade_id_hex"].as_str() != Some(trade.as_str())
                    || swap["transaction_id_hex"].as_str() != Some(transaction.as_str())
                    || swap["possibly_exposed"] != true
            }) {
                return Err(WalletError::RecoveryGuarded.into());
            }
        }
        self.publish(|| response)
    }

    #[cfg(test)]
    pub(crate) fn preview_fixture_owner_command(
        &self,
        operation: Command,
    ) -> Result<NativeSwapActionPreview<'static>> {
        let read_id = |value: &str| cec_api::id(value).map_err(super::refused);
        match operation {
            Command::ImportEscrow {
                approval_id_hex,
                funder_root_hex,
                funding_tx_hex,
                frame_b64,
            } => {
                let frame = Zeroizing::new(
                    cec_api::decode(&frame_b64, cec_crypto::pndr_escrow::ENVELOPE_LEN)
                        .map_err(super::refused)?,
                );
                self.preview_import_escrow(
                    read_id(&approval_id_hex)?,
                    read_id(&funding_tx_hex)?,
                    read_id(&funder_root_hex)?,
                    &frame,
                )
            }
            Command::External {
                trade_id_hex,
                operation,
            } => {
                let trade = read_id(&trade_id_hex)?;
                let action = match operation {
                    ExternalCommand::PrepareBitcoin { action } => {
                        NativeBitcoinSwapAction::Prepare(action)
                    }
                    ExternalCommand::SignBitcoin {
                        attempt_id_hex,
                        preimage_hex,
                    } => {
                        let preimage = preimage_hex
                            .as_deref()
                            .map(read_id)
                            .transpose()?
                            .map(Zeroizing::new);
                        NativeBitcoinSwapAction::Sign {
                            attempt: read_id(&attempt_id_hex)?,
                            preimage,
                        }
                    }
                    ExternalCommand::Submit { attempt_id_hex } => NativeBitcoinSwapAction::Submit {
                        attempt: read_id(&attempt_id_hex)?,
                    },
                    ExternalCommand::ContinueOriginal { attempt_id_hex } => {
                        NativeBitcoinSwapAction::ContinueOriginal {
                            attempt: read_id(&attempt_id_hex)?,
                        }
                    }
                    observation => return self.preview_external_observation(trade, observation),
                };
                self.preview_bitcoin_action(trade, action)
            }
            Command::Offer { .. } => self.preview(
                operation,
                NativeSwapActionReview::Reconcile {
                    original: None,
                    trade: None,
                    operation: "Complete the selected signed offer step",
                },
                None,
                Instant::now() + Duration::from_secs(120),
            ),
            _ => Err(WalletError::Request.into()),
        }
    }

    /// Query the original remembered by the host before dispatch. A transport
    /// gap is surfaced as uncertainty and can never create a replacement.
    pub fn query_original(&self, original: [u8; 16]) -> Result<NativeSwapReceipt> {
        self.query_original_bound(original)
            .map(|(observation, _)| observation)
    }

    #[cfg(test)]
    pub(crate) fn query_original_fixture(&self, original: [u8; 16]) -> Result<RuntimeResponse> {
        self.query_original_bound(original)
            .map(|(_, response)| response)
    }

    fn query_original_bound(
        &self,
        original: [u8; 16],
    ) -> Result<(NativeSwapReceipt, RuntimeResponse)> {
        let response = self.query_original_inner(original)?;
        let evidence = response
            .swap
            .as_ref()
            .map(|value| serde_json::from_value::<NativeOriginalObservation>(value.clone()))
            .transpose()
            .map_err(super::refused)?;
        let mut observation = receipt(Some(original), response.clone());
        observation.original_evidence = evidence;
        Ok((observation, response))
    }

    fn query_original_inner(&self, original: [u8; 16]) -> Result<RuntimeResponse> {
        self.check()?;
        let retained = self.runtime.client.load(&hex::encode(original))?;
        if !matches!(
            retained.command(),
            TypedRuntimeCommand::Swap {
                operation: Command::Fund { .. }
                    | Command::ProtectiveClaim { .. }
                    | Command::Refund { .. },
            }
        ) {
            return Err(WalletError::Request.into());
        }
        let response = self.runtime.client.query_native_swap_original(&retained)?;
        self.publish(|| response)
    }

    /// Rediscover the selected protected offer, trade and original handles on
    /// cold open. No signer, request retention, lookup or repair is activated.
    pub fn roster(&self) -> Result<NativeSwapRoster> {
        self.roster_after(None)
    }

    /// Original handles are paged over the protected client journal. When
    /// present, use the exact native cursor returned by the preceding page.
    pub fn roster_after(&self, after: Option<[u8; 16]>) -> Result<NativeSwapRoster> {
        self.check()?;
        let roster = self.runtime.client.swap_roster()?;
        if roster.native != self.runtime.native || roster.role != self.runtime.role {
            return Err(WalletError::RecoveryGuarded.into());
        }
        let after = after.map(hex::encode);
        let (mut originals, next) = self.runtime.client.swap_original_roster(after.as_deref())?;
        originals.retain(|original| match original.scope {
            SwapOriginalScope::Approval { approval } => {
                roster.offers.iter().any(|row| row.approval == Some(approval))
                    || roster.trades.iter().any(|row| row.approval == approval)
            }
            SwapOriginalScope::Trade { trade } => roster.trades.iter().any(|row| row.trade == trade),
        });
        let originals_next = next
            .as_deref()
            .map(|value| local_id(value).ok_or(WalletError::Artifact))
            .transpose()?;
        self.publish(|| NativeSwapRoster {
            offers: roster.offers,
            offers_complete: roster.offers_complete,
            trades: roster.trades,
            originals,
            originals_next,
        })
    }

    /// Explicitly queue the usual protected CEC history verification and
    /// private scan. The returned status does not mean it has completed.
    pub fn sync(&self) -> Result<ResponseStatus> {
        self.check()?;
        let retained = self.runtime.client.sync()?;
        let preview = self
            .wallet
            .preview_command(&self.runtime.session, retained.command())?;
        let authorization = self.wallet.approve(&self.runtime.session, &preview)?;
        self.check()?;
        let response = self
            .runtime
            .client
            .deliver_once_authorized(&retained, &authorization)?;
        self.publish(|| response.status)
    }

    /// Report the actual owner cuts without queuing Sync or observations.
    pub fn sync_status(&self) -> Result<StatusPayload> {
        self.check()?;
        let status = self.runtime.client.status_details()?;
        self.publish(|| status)
    }

    /// Direct owner read: no retained request, signer, or reconciliation.
    pub fn timeline(&self, trade: Id) -> Result<SwapTimeline> {
        self.check()?;
        let timeline = self.runtime.client.swap_timeline(trade)?;
        let external = External::Bitcoin {
            genesis: timeline.bitcoin_genesis,
            script_template: timeline.bitcoin_script_template,
        };
        if timeline.role != self.runtime.role
            || timeline.cec.context != self.runtime.native
            || external != self.runtime.external
        {
            return Err(WalletError::RecoveryGuarded.into());
        }
        self.publish(|| timeline)
    }

    /// Screen the authenticated result of `query_original` for an explicit
    /// continuation. This managed local route can carry its protected original
    /// only for the ExternalContributor's Claim. The owner still checks the
    /// current signed cut, authority and deadline at delivery.
    pub fn can_reconcile(&self, observed: &NativeSwapReceipt) -> bool {
        can_reconcile_observed_original(observed, self.runtime.role)
    }

    /// Explicit selection of an owning read/repair. Preserve the originally
    /// retained financial terms and fee when continuing a native original.
    pub fn preview_reconcile(
        &self,
        original: [u8; 16],
    ) -> Result<NativeSwapActionPreview<'static>> {
        let observation = self.query_original(original)?;
        if !self.can_reconcile(&observation) {
            return Err(WalletError::RecoveryGuarded.into());
        }
        self.preview(
            Command::Continue {
                command_id: hex::encode(original),
            },
            NativeSwapActionReview::Reconcile {
                original: Some(original),
                trade: None,
                operation: "Continue this exact retained native operation",
            },
            None,
            Instant::now() + Duration::from_secs(120),
        )
    }

    /// Prepare or authorize one exact Bitcoin step of the selected trade.
    /// The owning adapter independently rechecks selected UTXOs and timing.
    pub fn preview_bitcoin_action(
        &self,
        trade: Id,
        action: NativeBitcoinSwapAction,
    ) -> Result<NativeSwapActionPreview<'static>> {
        let timeline = self.timeline(trade)?;
        if timeline.role != self.runtime.role
            || timeline.cec.context != self.runtime.native
            || timeline.cec.action_guarded
        {
            return Err(WalletError::RecoveryGuarded.into());
        }
        let principal = timeline
            .bitcoin_sats
            .parse::<u64>()
            .map_err(super::refused)?;
        let policy = &self.runtime.bitcoin_policy;
        let (operation, step, class, fee, inputs, attempt, transaction, funding) = match action {
            NativeBitcoinSwapAction::Prepare(action) => {
                let (class, fee, inputs, funding) = match &action {
                    BitcoinAction::Fund {
                        inputs,
                        fee_sats,
                        change_script,
                    } => {
                        let (input, selected_fee) = self.runtime.bitcoin_funding;
                        if inputs.len() != 1
                            || inputs[0].outpoint() != input
                            || *fee_sats != selected_fee
                        {
                            return Err(WalletError::RecoveryGuarded.into());
                        }
                        let funding = policy
                            .preview_funding(
                                principal,
                                timeline.fees.external_funding.ceiling,
                                inputs,
                                change_script,
                                *fee_sats,
                            )
                            .map_err(super::refused)?;
                        (
                            FeeClass::Funding,
                            *fee_sats,
                            vec![input.to_string()],
                            Some(funding),
                        )
                    }
                    BitcoinAction::Claim { fee_coin, fee_sats } => (
                        FeeClass::Claim,
                        *fee_sats,
                        vec![fee_coin.outpoint().to_string()],
                        None,
                    ),
                    BitcoinAction::Refund { fee_coin, fee_sats } => (
                        FeeClass::Refund,
                        *fee_sats,
                        vec![fee_coin.outpoint().to_string()],
                        None,
                    ),
                };
                let candidate = funding.as_ref().map(|facts| facts.candidate);
                (
                    ExternalCommand::PrepareBitcoin { action },
                    "prepare",
                    class,
                    fee,
                    inputs,
                    None,
                    candidate,
                    funding,
                )
            }
            operation => {
                let (attempt, step) = match &operation {
                    NativeBitcoinSwapAction::Sign { attempt, .. } => (*attempt, "sign"),
                    NativeBitcoinSwapAction::Submit { attempt } => (*attempt, "submit"),
                    NativeBitcoinSwapAction::ContinueOriginal { attempt } => {
                        (*attempt, "continue_original")
                    }
                    NativeBitcoinSwapAction::Prepare(_) => unreachable!(),
                };
                let attempt_id_hex = hex::encode(attempt);
                let BitcoinTimeline::Retained(status) = &timeline.bitcoin else {
                    return Err(WalletError::RecoveryGuarded.into());
                };
                let original = status
                    .attempts
                    .iter()
                    .find(|original| original.attempt == attempt)
                    .ok_or(WalletError::RecoveryGuarded)?;
                let operation = match operation {
                    NativeBitcoinSwapAction::Sign { preimage, .. } => {
                        if original.transaction.is_some()
                            || (original.action == FeeClass::Claim) != preimage.is_some()
                            || preimage.as_ref().is_some_and(|secret| {
                                let hash: Id = Sha256::digest(secret.as_slice()).into();
                                hash != self.runtime.bitcoin_policy.escrow.hash
                            })
                        {
                            return Err(WalletError::RecoveryGuarded.into());
                        }
                        ExternalCommand::SignBitcoin {
                            attempt_id_hex,
                            preimage_hex: preimage.map(|secret| hex::encode(*secret)),
                        }
                    }
                    NativeBitcoinSwapAction::Submit { .. } => {
                        if original.transaction != Some(original.candidate)
                            || original.dispatch_attempted
                        {
                            return Err(WalletError::RecoveryGuarded.into());
                        }
                        ExternalCommand::Submit { attempt_id_hex }
                    }
                    NativeBitcoinSwapAction::ContinueOriginal { .. } => {
                        if original.transaction != Some(original.candidate)
                            || !original.dispatch_attempted
                        {
                            return Err(WalletError::RecoveryGuarded.into());
                        }
                        ExternalCommand::ContinueOriginal { attempt_id_hex }
                    }
                    NativeBitcoinSwapAction::Prepare(_) => unreachable!(),
                };
                let (inputs, funding) = match original.action {
                    FeeClass::Funding => {
                        let (input, fee) = self.runtime.bitcoin_funding;
                        if fee != original.fee_sats {
                            return Err(WalletError::RecoveryGuarded.into());
                        }
                        let funding = original
                            .funding_review
                            .clone()
                            .filter(|facts| {
                                facts.candidate == original.candidate
                                    && facts.input_outpoints.as_slice() == &[input]
                            })
                            .ok_or(WalletError::RecoveryGuarded)?;
                        (vec![input.to_string()], Some(funding))
                    }
                    FeeClass::Claim => (vec![policy.claim_fee_reserve.to_string()], None),
                    FeeClass::Refund => (vec![policy.refund_fee_reserve.to_string()], None),
                };
                (
                    operation,
                    step,
                    original.action,
                    original.fee_sats,
                    inputs,
                    Some(attempt),
                    Some(original.candidate),
                    funding,
                )
            }
        };
        let (funding_input_sats, change_sats, change_destination) = if let Some(funding) = funding {
            let change_sats = funding
                .change
                .as_ref()
                .map_or(0, |change| change.value.to_sat());
            if funding
                .input_sats
                .checked_sub(principal)
                .and_then(|left| left.checked_sub(fee))
                != Some(change_sats)
            {
                return Err(WalletError::History.into());
            }
            let change_destination = if let Some(change) = funding.change {
                if change.script_pubkey != policy.refund_script().map_err(super::refused)? {
                    return Err(WalletError::RecoveryGuarded.into());
                }
                Some(
                    Address::from_script(&change.script_pubkey, Network::Regtest)
                        .map_err(super::refused)?
                        .to_string(),
                )
            } else {
                None
            };
            (
                Some(funding.input_sats.to_string()),
                Some(change_sats.to_string()),
                change_destination,
            )
        } else {
            (None, None, None)
        };
        let (signed_fee, destination, expires) = match class {
            FeeClass::Funding => (
                &timeline.fees.external_funding,
                policy.escrow.script_pubkey().map_err(super::refused)?,
                Some(
                    timeline
                        .deadlines
                        .last_new_exposure
                        .min(timeline.deadlines.quote_expiry),
                ),
            ),
            FeeClass::Claim => (
                &timeline.fees.external_claim,
                policy.claim_script().map_err(super::refused)?,
                Some(timeline.deadlines.reveal_before),
            ),
            FeeClass::Refund => {
                if !matches!(&timeline.bitcoin, BitcoinTimeline::Retained(status)
                    if status.tip.as_ref().is_some_and(|tip| tip.refund_time_reached))
                {
                    return Err(WalletError::RecoveryGuarded.into());
                }
                (
                    &timeline.fees.external_refund,
                    policy.refund_script().map_err(super::refused)?,
                    None,
                )
            }
        };
        if signed_fee.payer != timeline.role || u128::from(fee) > signed_fee.ceiling {
            return Err(WalletError::RecoveryGuarded.into());
        }
        let expires = expires.filter(|_| step != "continue_original");
        let deadline = if let Some(expires) = expires {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(super::refused)?;
            let duration = Duration::from_secs(expires)
                .checked_sub(now)
                .ok_or(WalletError::RecoveryGuarded)?;
            Instant::now() + duration.min(Duration::from_secs(120))
        } else {
            Instant::now() + Duration::from_secs(120)
        };
        let destination = Address::from_script(&destination, Network::Regtest)
            .map_err(super::refused)?
            .to_string();
        self.preview(
            Command::External {
                trade_id_hex: hex::encode(trade),
                operation,
            },
            NativeSwapActionReview::Bitcoin(Box::new(NativeBitcoinSwapReview {
                step,
                action: class,
                genesis: timeline.bitcoin_genesis,
                trade,
                terms: timeline.terms,
                amount_sats: timeline.bitcoin_sats,
                fee_sats: fee.to_string(),
                fee_ceiling_sats: signed_fee.ceiling.to_string(),
                fee_payer: signed_fee.payer,
                destination,
                funding_inputs: inputs,
                funding_input_sats,
                change_sats,
                change_destination,
                attempt,
                transaction,
                quote_deadline: timeline
                    .deadlines
                    .last_new_exposure
                    .min(timeline.deadlines.quote_expiry),
                reveal_deadline: timeline.deadlines.reveal_before,
                bitcoin_refund_after_mtp: timeline.deadlines.bitcoin_refund_after_mtp,
            })),
            None,
            deadline,
        )
    }

    /// Hand off only the exact protected escrow frame held by the native host.
    /// The wallet verifies its participant, binding and signed CEC inclusion.
    pub fn preview_import_escrow(
        &self,
        approval: Id,
        funding_transaction: Id,
        funder_root: Id,
        frame: &[u8],
    ) -> Result<NativeSwapActionPreview<'static>> {
        if self.runtime.role != Role::ExternalContributor {
            return Err(WalletError::RecoveryGuarded.into());
        }
        self.preview(
            Command::ImportEscrow {
                approval_id_hex: hex::encode(approval),
                funder_root_hex: hex::encode(funder_root),
                funding_tx_hex: hex::encode(funding_transaction),
                frame_b64: cec_api::encode(frame),
            },
            NativeSwapActionReview::ImportEscrow {
                approval,
                funding_transaction,
                validated_funder: funder_root,
            },
            None,
            Instant::now() + Duration::from_secs(120),
        )
    }

    pub fn preview_external_observation(
        &self,
        trade: Id,
        operation: ExternalCommand,
    ) -> Result<NativeSwapActionPreview<'static>> {
        let label = match operation {
            ExternalCommand::Abort => "Check unresolved original funding and return duties",
            ExternalCommand::TrackFunding { .. } => {
                "Authenticate and retain this exact observed Bitcoin funding transaction"
            }
            ExternalCommand::VerifyDelivery { .. } => "Authenticate the selected Bitcoin delivery",
            ExternalCommand::Observe => {
                "Check and retain independently observed public Bitcoin claim evidence"
            }
            ExternalCommand::Status => "Reconcile this trade's retained Bitcoin attempts",
            ExternalCommand::Query { .. } => "Reconcile the selected retained Bitcoin attempt",
            _ => return Err(WalletError::Request.into()),
        };
        self.preview(
            Command::External {
                trade_id_hex: hex::encode(trade),
                operation,
            },
            NativeSwapActionReview::Reconcile {
                original: None,
                trade: Some(trade),
                operation: label,
            },
            None,
            Instant::now() + Duration::from_secs(120),
        )
    }
}

fn receipt(original: Option<[u8; 16]>, response: RuntimeResponse) -> NativeSwapReceipt {
    let id = |key| {
        response
            .swap
            .as_ref()?
            .get(key)?
            .as_str()
            .and_then(|value| {
                let id = cec_api::id(value).ok()?;
                (hex::encode(id) == value).then_some(id)
            })
    };
    let operation_transaction = match &response.contact_payment {
        Some(crate::pndr_api::Response::Operation { operation })
            if response.command_id == operation.command_id =>
        {
            operation
                .transaction_id_hex
                .as_deref()
                .and_then(|value| cec_api::id(value).ok())
        }
        _ => None,
    };
    let bitcoin = response
        .swap
        .as_ref()
        .filter(|swap| swap.get("backend").and_then(|backend| backend.as_str()) == Some("bitcoin"));
    let bitcoin_canonical_charge = bitcoin
        .and_then(|swap| swap.get("canonical_charge"))
        .and_then(|value| serde_json::from_value(value.clone()).ok());
    let bitcoin_accounting = bitcoin
        .and_then(|swap| swap.get("accounting"))
        .and_then(|value| serde_json::from_value(value.clone()).ok());
    NativeSwapReceipt {
        original,
        status: response.status,
        approval: id("approval_id_hex"),
        trade: id("trade_id_hex"),
        native_command: id("native_command_hex"),
        transaction: id("transaction_id_hex").or(operation_transaction),
        bitcoin_attempt: id("attempt_id_hex"),
        bitcoin_canonical_charge,
        bitcoin_accounting,
        original_evidence: None,
    }
}
