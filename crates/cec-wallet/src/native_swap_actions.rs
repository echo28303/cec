//! Exact native review and submission over the selected resident swap owner.
use super::{
    ActionPreview, NativeSwapQuoteContext, NativeWallet, Session, SwapQuoteReadError,
    SwapQuoteReview, WireAuthorization, random,
};
use crate::{
    Id, WalletError,
    interactive_authority::{ActionClass, NativeSwapSelectionLease, native_swap_class},
    native_network::{AccountRoute, NativeNetwork, ViewToken},
    native_swap_action_review::{Request, Review},
    native_swap_quote::FixedSwapQuote,
    native_swap_timeline::{BitcoinTimeline, NativeOriginalObservation, SwapTimeline},
    pndr_owner_runtime::{NativeReadyHook, OwnerRuntimeConfig, PinnedFile},
    protected_setup::{Credential, current_read_lease},
    runtime_client::{ClientError, RetainedCommand, RuntimeClient},
    runtime_ipc::{ResponseStatus, RuntimeResponse, TypedRuntimeCommand},
    swap_owner::{Command, ExternalCommand},
};
use cec_swap_btc::{
    bitcoin::{Address, Network},
    nam::{ExternalAction as BitcoinAction, FeeClass, SelectedLocalPolicy},
};
use cec_swap_core::{
    nam_intent::{ApprovedNativeIntent, native_intent},
    nam_terms::{Beneficiaries, External, Fees, NativeContext, Role, Timing},
};
use serde::Serialize;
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
    selection: ViewToken,
    account: Id,
    owner: Id,
    native: NativeContext,
    role: Role,
    bitcoin_policy: SelectedLocalPolicy,
    client: RuntimeClient,
}

pub struct NativeSwapActions<'a> {
    runtime: &'a NativeSwapRuntime,
    wallet: &'a NativeWallet,
    network: &'a NativeNetwork,
    account: &'a AccountRoute,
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
type QuoteBinding<'a> = (&'a NativeSwapQuoteContext, &'a SwapQuoteReview);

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
    pub original_evidence: Option<NativeOriginalObservation>,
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
        if self.runtime.is_some() || Instant::now() >= deadline {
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
        let selected_pin = bitcoin_policy.clone();
        let bitcoin_policy = bitcoin.policy().clone();
        let check_network = network.original_protection_lease(&selection)?;
        let directory = self.directory.clone();
        let lease = Arc::new(move || {
            let current = current_read_lease(&directory)?;
            let network = check_network()?;
            selected_pin.private_bytes(32768).map_err(super::refused)?;
            Ok(NativeSwapSelectionLease::new(current, network))
        });
        self.authority
            .bind_native_swap_selection(session, lease)
            .map_err(super::refused)?;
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
        let handle = selected
            .start_managed_swap(config, deadline, self.authority.clone(), bitcoin, ready)
            .map_err(super::managed_start_error)?;
        let client = match self.runtime_client(session, &socket, &state) {
            Ok(client) => client,
            Err(error) => {
                let _ = handle.stop();
                return Err(error.into());
            }
        };
        self.runtime = Some(handle);
        Ok(NativeSwapRuntime {
            session: session.clone(),
            selection,
            account: account_id,
            owner,
            native: native.clone(),
            role,
            bitcoin_policy,
            client,
        })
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
        if self.wallet.runtime_is_finished() || !self.wallet.authority.has_native_swap_selection() {
            return Err(WalletError::RecoveryGuarded.into());
        }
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
        self.check()?;
        let (operation, display, deadline) = context.with_fixed_agreement(
            self.wallet, self.network, self.account, review, |quote, material| {
                let deadline = quote_deadline(quote, review).map_err(|_| WalletError::RecoveryGuarded)?;
                if quote.native != self.runtime.native || quote.role != self.runtime.role {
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
        self.preview(
            operation,
            NativeSwapActionReview::Terms(Box::new(display)),
            Some((context, review)),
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
        self.check()?;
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
            Some((context, quote)),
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
        if let Some((context, review)) = preview.quote {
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

    /// Direct owner read: no retained request, signer, or reconciliation.
    pub fn timeline(&self, trade: Id) -> Result<SwapTimeline> {
        self.check()?;
        let timeline = self.runtime.client.swap_timeline(trade)?;
        self.publish(|| timeline)
    }

    /// Explicit selection of an owning read/repair. Preserve the originally
    /// retained financial terms and fee when continuing a native original.
    pub fn preview_reconcile(
        &self,
        original: [u8; 16],
    ) -> Result<NativeSwapActionPreview<'static>> {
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
        let observation = self.runtime.client.query_native_swap_original(&retained)?;
        let command_id = hex::encode(original);
        if observation.command_id.as_deref() != Some(command_id.as_str())
            || !matches!(
                observation.status,
                ResponseStatus::Observed | ResponseStatus::Accepted
            )
        {
            return Err(WalletError::RecoveryGuarded.into());
        }
        self.preview(
            Command::Continue { command_id },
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
        let (operation, step, class, fee, inputs, attempt, transaction) = match action {
            NativeBitcoinSwapAction::Prepare(action) => {
                let (class, fee, inputs) = match &action {
                    BitcoinAction::Fund {
                        inputs, fee_sats, ..
                    } => (
                        FeeClass::Funding,
                        *fee_sats,
                        inputs
                            .iter()
                            .map(|input| input.outpoint().to_string())
                            .collect(),
                    ),
                    BitcoinAction::Claim { fee_coin, fee_sats } => (
                        FeeClass::Claim,
                        *fee_sats,
                        vec![fee_coin.outpoint().to_string()],
                    ),
                    BitcoinAction::Refund { fee_coin, fee_sats } => (
                        FeeClass::Refund,
                        *fee_sats,
                        vec![fee_coin.outpoint().to_string()],
                    ),
                };
                (
                    ExternalCommand::PrepareBitcoin { action },
                    "prepare",
                    class,
                    fee,
                    inputs,
                    None,
                    None,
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
                (
                    operation,
                    step,
                    original.action,
                    original.fee_sats,
                    Vec::new(),
                    Some(attempt),
                    Some(original.candidate),
                )
            }
        };
        let policy = &self.runtime.bitcoin_policy;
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
    NativeSwapReceipt {
        original,
        status: response.status,
        approval: id("approval_id_hex"),
        trade: id("trade_id_hex"),
        native_command: id("native_command_hex"),
        transaction: id("transaction_id_hex").or(operation_transaction),
        bitcoin_attempt: id("attempt_id_hex"),
        original_evidence: None,
    }
}
