//! Protected single-Send planning and exact native financial consent.
//! Planning remains non-spending; only a fresh managed-owner quote can enter
//! the separate complete review, explicit approval and durable original path.
use crate::{
    Id, Result, WalletError,
    interactive_authority::{ActionPreview, InteractiveAuthority, Session, WireAuthorization},
    native_network::{AccountRoute, NativeNetwork, ViewToken},
    native_network_input::SignedInput,
    native_session::NativeWallet,
    pndr_api::{Command, QuoteLeg, Response},
    runtime_client::{OriginalCommandRoute, RuntimeClient},
    runtime_ipc::{IpcError, RuntimeResponse, TypedRuntimeCommand},
    send_plan_policy::{DeadlineChoice, FeeChoice},
    send_planning::{SendPlanData, SendPlanRequest},
    send_review::{FinancialRequestReview, FinancialReviewView, SendDisposition},
    wallet_accounts::AccountContext,
};
use sha2::{Digest, Sha256};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(serde::Serialize)]
pub struct SendPlanView<'a> {
    pub source_account: String,
    pub draft_id: String,
    pub draft_revision: String,
    pub currentness: &'static str,
    pub message_audience: &'static str,
    pub recipient_message: &'a str,
    pub plan: &'a SendPlanData,
}

#[derive(Clone)]
pub struct SendChoices {
    /// Deliberate calculation at this cut, never a live balance subscription.
    pub maximum: bool,
    pub fee: FeeChoice,
    pub deadline: DeadlineChoice,
}

/// No Serialize, Deserialize, financial authorization or command conversion.
pub struct NativeSendPlan {
    authority: Arc<InteractiveAuthority>,
    session: Session,
    token: ViewToken,
    account: Id,
    client: Option<Id>,
    reader: Option<Id>,
    draft: Id,
    revision: Id,
    context: AccountContext,
    choices: SendChoices,
    acquired_at: u64,
    request: SendPlanRequest,
    data: SendPlanData,
}

/// A current exact native review. Neither the displayed DATA nor a caller hash
/// can reconstruct this session-bound, nonserializable consent capability.
pub struct NativeSendReview {
    plan: NativeSendPlan,
    command: TypedRuntimeCommand,
    preview: ActionPreview,
    view: FinancialReviewView,
    displayed: bool,
}

/// The original has already been durably retained. Editing or discarding the
/// unapproved draft cannot rewrite it. Dispatch consumes this local handle;
/// the existing client and actor additionally enforce durable at-most-once work.
pub struct NativeApprovedSend {
    original: OriginalCommandRoute,
    authorization: WireAuthorization,
}

/// Return the original even when the transport result is uncertain or refused.
/// A missing response always reconciles this route, never a replacement Send.
pub struct SendDispatch {
    pub original: OriginalCommandRoute,
    pub result: crate::runtime_client::Result<RuntimeResponse>,
}

/// A local write can complete before Lock or another final check refuses.
/// Preserve the chosen original even on error; this carries no dispatch grant.
pub struct SendApprovalFailure {
    pub cause: WalletError,
    pub original_id: String,
    pub retained_original: Option<OriginalCommandRoute>,
    pub retention_may_have_completed: bool,
}

impl NativeSendReview {
    pub fn original_id(&self) -> &str {
        &self.view.command_id
    }
}

impl NativeApprovedSend {
    pub(crate) fn from_retained(
        original: OriginalCommandRoute,
        authorization: WireAuthorization,
    ) -> Self {
        Self {
            original,
            authorization,
        }
    }

    pub fn original(&self) -> &OriginalCommandRoute {
        &self.original
    }
    pub fn deliver_once(self, client: &RuntimeClient) -> SendDispatch {
        let result = self
            .original
            .deliver_with_client(client, &self.authorization);
        SendDispatch {
            original: self.original,
            result,
        }
    }
}

macro_rules! redacted {
    ($($ty:ty),* $(,)?) => {$(
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($ty), "([REDACTED])"))
            }
        }
    )*};
}
redacted!(
    NativeSendReview,
    NativeApprovedSend,
    SendDispatch,
    SendApprovalFailure
);

pub(crate) fn draft_original_id(account: Id, draft: Id, revision: Id) -> String {
    let mut digest = Sha256::new();
    digest.update(b"CEC-NATIVE-SINGLE-SEND-ORIGINAL-v1");
    digest.update(account);
    digest.update(draft);
    digest.update(revision);
    // Match the existing owner's 128-bit command-ID grammar. A second review
    // of this same protected revision must resolve or conflict with this ID,
    // rather than minting another payment after a double acquisition/click.
    hex::encode(&digest.finalize()[..16])
}

pub(crate) fn fixed_request_original_id(account: Id, issuer: Id, request_id: Id) -> String {
    let mut digest = Sha256::new();
    digest.update(b"CEC-NATIVE-FIXED-REQUEST-SEND-ORIGINAL-v1");
    digest.update(account);
    digest.update(issuer);
    digest.update(request_id);
    // The signed identity is stable across fee choices and draft revisions.
    // Including content here would give conflicting terms a second slot.
    hex::encode(&digest.finalize()[..16])
}

#[cfg(test)]
#[test]
fn fixed_request_original_binds_owner_and_issuer_in_a_separate_domain() {
    let (account, issuer, request_id) = ([1; 32], [2; 32], [3; 32]);
    let original = fixed_request_original_id(account, issuer, request_id);
    assert_eq!(original.len(), 32);
    assert_ne!(original, draft_original_id(account, issuer, request_id));
    assert_ne!(
        original,
        fixed_request_original_id([9; 32], issuer, request_id)
    );
    assert_ne!(
        original,
        fixed_request_original_id(account, [9; 32], request_id)
    );
    assert_ne!(
        original,
        fixed_request_original_id(account, issuer, [9; 32])
    );
}

pub(crate) fn issuer_request_original(
    client: &RuntimeClient,
    issuer: Id,
    request_id: Id,
) -> Result<(Option<String>, Option<String>)> {
    let Response::IssuerRequestOriginal {
        content_id_hex,
        original_command_id,
        ..
    } = client
        .contact_payment(Command::IssuerRequestOriginal {
            request_id: hex::encode(request_id),
            issuer_root_hex: hex::encode(issuer),
        })
        .map_err(refused)?
    else {
        return Err(WalletError::RecoveryGuarded);
    };
    Ok((content_id_hex, original_command_id))
}

fn recipient_destination(
    plan: &SendPlanData,
    inputs: &[SignedInput<'_>],
    trusted_now: u64,
) -> Result<Id> {
    let [input] = inputs else {
        return Err(WalletError::Request);
    };
    if matches!(input, SignedInput::FixedRequestEnvelope(_)) {
        let proposal = input.verify_fixed_request_envelope(trusted_now)?;
        let request = proposal.fixed_request().ok_or(WalletError::Request)?;
        if plan.request_valid_until != Some(request.request().body().expires_at) {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    checked_recipient_destination(
        &plan.recipient,
        plan.recipient_valid_until,
        input,
        trusted_now,
    )
}

pub(crate) fn checked_recipient_destination(
    recipient: &QuoteLeg,
    valid_until: u64,
    input: &SignedInput<'_>,
    trusted_now: u64,
) -> Result<Id> {
    let policy = input.receiving_policy(trusted_now)?;
    // The managed owner returns its accepted/hydrated policy. Its signed
    // bundle ID commits the delivery context and destination. Never adopt
    // the owner's different policy by contact root alone.
    if hex::encode(policy.root()) != recipient.payment.root_hex
        || hex::encode(policy.bundle_id()) != recipient.bundle_id_hex
        || hex::encode(policy.policy_commitment()) != recipient.policy_commitment_hex
        || policy.generation() != recipient.bundle_generation
        || policy.valid_until() != valid_until
    {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(policy.destination())
}
impl std::fmt::Debug for NativeSendPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeSendPlan([REDACTED])")
    }
}
impl NativeSendPlan {
    fn view(&self) -> SendPlanView<'_> {
        SendPlanView {
            source_account: hex::encode(self.account),
            draft_id: hex::encode(self.draft),
            draft_revision: hex::encode(self.revision),
            currentness: if self.reader.is_some() {
                "authenticated_retained_owner_cut_requires_current_spending_review"
            } else {
                "native_observation_at_owner_cut_requires_current_spending_review"
            },
            message_audience: if self.request.request_id.is_some() {
                "Signed by the requester for the selected payer audience. This payment does not deliver the requester memo."
            } else {
                "Message intended for the recipient. This payment cannot deliver message text. The private note stays in the local encrypted draft."
            },
            recipient_message: &self.request.memo,
            plan: &self.data,
        }
    }
}
fn refused<T>(_: T) -> WalletError {
    WalletError::RecoveryGuarded
}
fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(refused)
}
fn check_plan_clock(plan: &SendPlanData) -> Result<()> {
    let time = now()?;
    if time < plan.planned_at
        || time >= plan.plan_valid_until
        || plan
            .baseline_quote_valid_until
            .is_some_and(|until| time >= until)
        || time >= plan.recipient_valid_until
        || plan.sender_valid_until.is_some_and(|until| time >= until)
        || plan.request_valid_until.is_some_and(|until| time >= until)
        || (matches!(plan.fee_choice, FeeChoice::Suggested)
            && plan.estimate.as_ref().is_some_and(|estimate| {
                time < estimate.estimated_at || time > estimate.fresh_until
            }))
    {
        return Err(WalletError::ContactExpired);
    }
    Ok(())
}
impl NativeNetwork {
    /// Import the exact fixed envelope from the current unapproved draft only
    /// after the managed owner has accepted its receiving policy. Admission of
    /// the proposal index is separate from financial Review and approval.
    #[allow(clippy::too_many_arguments)]
    pub fn import_fixed_request_for_send(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &Arc<RuntimeClient>,
        id: Id,
        revision: Id,
        input: SignedInput<'_>,
        permit_write: impl FnMut() -> std::result::Result<(), IpcError>,
    ) -> Result<()> {
        wallet.check_managed_client(session, client)?;
        let token = self.token()?;
        let inputs = [input];
        let time = now()?;
        self.checked_draft(&token, account, id, revision, &inputs, time)?;
        self.check_fixed_request_payer(wallet, session, account, &inputs)?;
        self.require_open_send_revision(&token, account, id, revision, Some(client))?;
        let proposal = inputs[0].verify_fixed_request_envelope(time)?;
        let request = proposal
            .fixed_request()
            .ok_or(WalletError::Request)?
            .request();
        let body = request.body();
        let issuer = body.requester.contact_exchange_bytes();
        let content = hex::encode(body.content_id().map_err(refused)?);
        let current_index = || -> Result<bool> {
            let (known, original) = issuer_request_original(client, issuer, body.request_id)?;
            match (known.as_deref(), original) {
                (Some(known), None) if known == content => Ok(true),
                (None, None) => Ok(false),
                _ => Err(WalletError::RecoveryGuarded),
            }
        };
        if !current_index()? {
            let signed_request_b64 = cec_api::encode(&request.encode().map_err(refused)?);
            let command = TypedRuntimeCommand::ContactPayment {
                operation: Command::ImportFixedRequest {
                    signed_request_b64: signed_request_b64.clone(),
                },
            };
            let preview = wallet.preview_command(session, &command)?;
            let authorization = wallet.approve(session, &preview)?;
            let reply = client.import_fixed_request_authorized(
                signed_request_b64,
                &authorization,
                permit_write,
            );
            // Only the exact owning index can recover a committed import
            // whose acknowledgement was lost. A prior original always guards.
            if matches!(reply, Ok(Some(_))) || !current_index()? {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        self.checked_draft(&token, account, id, revision, &inputs, now()?)?;
        self.ordinary_balance_publish(&token, || ())
    }

    /// Acquire one complete financial review from the actual managed current
    /// owner. A saved-cut plan cannot enter this route. The sole original ID is
    /// fixed by the protected draft revision and full source account, and is
    /// part of the full native command preview. Reacquisition cannot mint a
    /// second original for the same revision, even after cold reopening.
    #[allow(clippy::too_many_arguments)]
    pub fn review_send(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &Arc<RuntimeClient>,
        plan: NativeSendPlan,
        inputs: &[SignedInput<'_>],
    ) -> Result<NativeSendReview> {
        self.review_send_with_disposition(
            wallet,
            session,
            account,
            client,
            plan,
            inputs,
            SendDisposition::Confirm,
        )
    }

    /// Explicit initial Reserve-only review for the isolated native caller.
    /// This shares the exact draft-revision original with ordinary Confirm.
    #[allow(clippy::too_many_arguments)]
    pub fn review_reserve_send(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &Arc<RuntimeClient>,
        plan: NativeSendPlan,
        inputs: &[SignedInput<'_>],
    ) -> Result<NativeSendReview> {
        self.review_send_with_disposition(
            wallet,
            session,
            account,
            client,
            plan,
            inputs,
            SendDisposition::ReserveOnly,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn review_send_with_disposition(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &Arc<RuntimeClient>,
        plan: NativeSendPlan,
        inputs: &[SignedInput<'_>],
        disposition: SendDisposition,
    ) -> Result<NativeSendReview> {
        let destination = recipient_destination(&plan.data, inputs, now()?)?;
        let command_id = self.send_original_id(&plan.token, account, plan.draft, plan.revision)?;
        let mut view =
            self.publish_send_plan(wallet, session, account, client, &plan, inputs, |_| {
                FinancialReviewView::from_authenticated_plan(
                    plan.account,
                    &command_id,
                    &plan.data,
                    destination,
                )
            })??;
        view.disposition = disposition;
        if let [input @ SignedInput::FixedRequestEnvelope(_)] = inputs {
            let proposal = input.verify_fixed_request_envelope(now()?)?;
            let request = proposal.fixed_request().ok_or(WalletError::Request)?;
            view.request = Some(FinancialRequestReview::from_signed(
                request.request().body(),
            )?);
            view.message_audience =
                "Signed by the requester for the selected payer audience. This payment does not deliver the requester memo."
                    .into();
        }
        let quote = plan
            .data
            .quote
            .clone()
            .ok_or(WalletError::RecoveryGuarded)?;
        let operation = match disposition {
            SendDisposition::Confirm => Command::Confirm { command_id, quote },
            SendDisposition::ReserveOnly => Command::Reserve { command_id, quote },
        };
        let command = TypedRuntimeCommand::ContactPayment { operation };
        let preview = wallet.preview_command(session, &command)?;
        let token = plan.token.clone();
        self.require_open_send_revision(&token, account, plan.draft, plan.revision, Some(client))?;
        self.ordinary_balance_publish(&token, || NativeSendReview {
            plan,
            command,
            preview,
            view,
            displayed: false,
        })
    }

    /// Display the complete exact projection while this selected draft and
    /// financial owner still match. There is no Hide Amounts variant. The
    /// callback receives DATA only and cannot approve or dispatch the original.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_send_review<T>(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        review: &mut NativeSendReview,
        inputs: &[SignedInput<'_>],
        publish: impl FnOnce(&FinancialReviewView) -> T,
    ) -> Result<T> {
        recipient_destination(&review.plan.data, inputs, now()?)?;
        let NativeSendReview {
            plan,
            view,
            displayed,
            ..
        } = review;
        self.publish_send_plan(wallet, session, account, client, plan, inputs, |_| {
            let result = publish(view);
            *displayed = true;
            result
        })
    }

    /// One explicit ordinary unlocked-session approval of the displayed terms.
    /// Revalidation refuses material drift instead of silently refreshing them.
    /// No credential prompt, financial engine or second operation journal is
    /// added. The protected request/route is durable before dispatch is possible.
    #[allow(clippy::too_many_arguments)]
    pub fn approve_send(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &Arc<RuntimeClient>,
        review: NativeSendReview,
        inputs: &[SignedInput<'_>],
    ) -> std::result::Result<NativeApprovedSend, SendApprovalFailure> {
        let original_id = review.original_id().to_owned();
        let mut retained_original = None;
        let mut retention_may_have_completed = false;
        let result = (|| {
            if !review.displayed {
                return Err(WalletError::RecoveryGuarded);
            }
            recipient_destination(&review.plan.data, inputs, now()?)?;
            self.publish_send_plan(
                wallet,
                session,
                account,
                client,
                &review.plan,
                inputs,
                |_| (),
            )?;
            let retention = self.begin_receiving_send_retention(
                &review.plan.token,
                account,
                review.plan.draft,
                review.plan.revision,
                client,
            )?;
            let authorization = wallet.approve(session, &review.preview)?;
            // Managed calls take their own lifecycle lock. Never make this call
            // inside ordinary_balance_publish's native publication mutex.
            retention_may_have_completed = true;
            let retained = if retention.is_some() {
                self.retain_managed_original_at_snapshot(
                    wallet,
                    session,
                    &review.plan.token,
                    account,
                    client,
                    review.command,
                )
            } else {
                self.retain_managed_original(
                    wallet,
                    session,
                    &review.plan.token,
                    account,
                    client,
                    review.command,
                )
            }?;
            retained_original = Some(retained);
            drop(retention);
            self.checked_draft(
                &review.plan.token,
                account,
                review.plan.draft,
                review.plan.revision,
                inputs,
                now()?,
            )?;
            self.ordinary_balance_publish(&review.plan.token, || {
                check_plan_clock(&review.plan.data)
            })??;
            Ok(authorization)
        })();
        match result {
            Ok(authorization) => Ok(NativeApprovedSend::from_retained(
                retained_original.expect("retained original before dispatch grant"),
                authorization,
            )),
            Err(cause) => Err(SendApprovalFailure {
                cause,
                original_id,
                retained_original,
                retention_may_have_completed,
            }),
        }
    }

    /// Open no service or financial actor. The caller supplies its already
    /// authenticated locked recipient owner and independently selected genesis.
    /// This path proves eligibility at the retained owner cut; S03 must acquire
    /// current chain/service authority before any spending review.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_saved_send(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        reader: &mut crate::native_session::RecipientTrust,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        id: Id,
        revision: Id,
        inputs: &[SignedInput<'_>],
        choices: SendChoices,
    ) -> Result<NativeSendPlan> {
        let time = now()?;
        let (token, account_id, source, context, request) = self.planning_request(
            wallet, session, account, None, id, revision, inputs, &choices, time,
        )?;
        wallet.check_recipient_trust(session, reader, self, &token)?;
        let data = reader.plan_send_at_cut(genesis, &request, time)?;
        let data = self.checked_planning_response(
            wallet,
            session,
            &token,
            source,
            context,
            &request,
            Response::SendPlan { plan: data },
            inputs,
            false,
        )?;
        wallet.check_recipient_trust(session, reader, self, &token)?;
        self.checked_draft(&token, account, id, revision, inputs, now()?)?;
        self.require_open_send_revision(&token, account, id, revision, None)?;
        self.ordinary_balance_publish(&token, || NativeSendPlan {
            authority: wallet.authority.clone(),
            session: session.clone(),
            token: token.clone(),
            account: account_id,
            client: None,
            reader: Some(reader.planning_identity()),
            draft: id,
            revision,
            context,
            choices,
            acquired_at: time,
            request,
            data,
        })
    }
    /// Rechecks this same locked reader, protected revision and fixed plan.
    /// Cold reopen requires a deliberate new plan; an old handle never revives.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_saved_send_plan<T>(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        reader: &mut crate::native_session::RecipientTrust,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        plan: &NativeSendPlan,
        inputs: &[SignedInput<'_>],
        publish: impl FnOnce(&SendPlanView<'_>) -> T,
    ) -> Result<T> {
        self.ordinary_balance_cached(&plan.token)?;
        plan.authority
            .check_session(&plan.session)
            .map_err(refused)?;
        if !Arc::ptr_eq(&wallet.authority, &plan.authority)
            || now()? < plan.acquired_at
            || plan.reader != Some(reader.planning_identity())
            || plan.client.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let (token, account_id, source, context, mut request) = self.planning_request(
            wallet,
            session,
            account,
            None,
            plan.draft,
            plan.revision,
            inputs,
            &plan.choices,
            now()?,
        )?;
        if account_id != plan.account || context != plan.context || request != plan.request {
            return Err(WalletError::RecoveryGuarded);
        }
        wallet.check_recipient_trust(session, reader, self, &token)?;
        request.expected_cut = Some(plan.data.cut.clone());
        request.previous_quote = plan.data.quote.clone();
        let data = reader.plan_send_at_cut(genesis, &request, now()?)?;
        let current = self.checked_planning_response(
            wallet,
            session,
            &token,
            source,
            context,
            &request,
            Response::SendPlan { plan: data },
            inputs,
            false,
        )?;
        if !plan.data.same_fixed_plan(&current) {
            return Err(WalletError::RecoveryGuarded);
        }
        wallet.check_recipient_trust(session, reader, self, &plan.token)?;
        self.checked_draft(
            &plan.token,
            account,
            plan.draft,
            plan.revision,
            inputs,
            now()?,
        )?;
        self.require_open_send_revision(&plan.token, account, plan.draft, plan.revision, None)?;
        self.ordinary_balance_publish(&plan.token, || {
            check_plan_clock(&plan.data)?;
            Ok(publish(&plan.view()))
        })?
    }
    fn planning_request(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: Option<&RuntimeClient>,
        id: Id,
        revision: Id,
        inputs: &[SignedInput<'_>],
        choices: &SendChoices,
        time: u64,
    ) -> Result<(ViewToken, Id, Id, AccountContext, SendPlanRequest)> {
        if client.is_none() && matches!(inputs, [SignedInput::FixedRequestEnvelope(_)]) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.require_open_send_revision(&self.token()?, account, id, revision, client)?;
        let (token, account_id, source, context) =
            self.ordinary_balance_binding(wallet, session, account)?;
        if let Some(client) = client {
            client
                .check_managed_session(&wallet.authority, session)
                .map_err(refused)?;
            wallet.current_chain_observation(session).map_err(refused)?;
            self.check_fixed_request_payer(wallet, session, account, inputs)?;
        }
        let Command::Quote {
            legs,
            memo,
            request_id,
            ..
        } = self.checked_draft(&token, account, id, revision, inputs, time)?
        else {
            return Err(WalletError::Request);
        };
        if legs.len() != 1 || (choices.maximum && request_id.is_some()) {
            // A signed fixed request cannot be silently rewritten by Max.
            return Err(WalletError::Request);
        }
        if matches!(inputs, [SignedInput::ReceivingEnvelope(_)]) && !memo.is_empty() {
            // The ordinary payment payload cannot deliver draft message text.
            return Err(WalletError::Request);
        }
        let request = SendPlanRequest {
            leg: legs[0].clone(),
            memo,
            request_id,
            fee_choice: choices.fee.clone(),
            deadline_choice: choices.deadline.clone(),
            maximum: choices.maximum,
            expected_cut: None,
            previous_quote: None,
        };
        Ok((token, account_id, source, context, request))
    }
    fn checked_planning_response(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        token: &ViewToken,
        source: Id,
        context: AccountContext,
        request: &SendPlanRequest,
        response: Response,
        inputs: &[SignedInput<'_>],
        live_chain: bool,
    ) -> Result<SendPlanData> {
        let Response::SendPlan { plan } = response else {
            return Err(WalletError::Request);
        };
        check_plan_clock(&plan)?;
        if !plan.valid_for(request)
            || plan.wallet_id != source
            || plan.cut.network != context.network
            || plan.cut.config != context.configuration
            || plan.cut.profile != context.profile
            || plan.cut.genesis != context.genesis
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if matches!(
            inputs,
            [SignedInput::ReceivingEnvelope(_) | SignedInput::FixedRequestEnvelope(_)]
        ) {
            recipient_destination(&plan, inputs, now()?)?;
        }
        if live_chain {
            wallet.current_chain_observation(session).map_err(refused)?;
            wallet
                .authority
                .chain_trust()
                .map_err(refused)?
                .ok_or(WalletError::RecoveryGuarded)?
                .check_ordinary_cut(&plan.cut)
                .map_err(refused)?;
        }
        self.ordinary_balance_publish(token, || ())?;
        Ok(plan)
    }
    /// A new invocation is a deliberate fresh calculation. No draft mutation,
    /// approval, original, input reservation, proof or dispatch is performed.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_send(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        id: Id,
        revision: Id,
        inputs: &[SignedInput<'_>],
        choices: SendChoices,
    ) -> Result<NativeSendPlan> {
        let time = now()?;
        let (token, account_id, source, context, request) = self.planning_request(
            wallet,
            session,
            account,
            Some(client),
            id,
            revision,
            inputs,
            &choices,
            time,
        )?;
        let response = client
            .contact_payment(Command::PlanSend {
                request: request.clone(),
            })
            .map_err(refused)?;
        let data = self.checked_planning_response(
            wallet, session, &token, source, context, &request, response, inputs, true,
        )?;
        // Recheck the protected draft and selected route after the owner call.
        let (after, current_account, current_source, current_context, current_request) = self
            .planning_request(
                wallet,
                session,
                account,
                Some(client),
                id,
                revision,
                inputs,
                &choices,
                now()?,
            )?;
        self.ordinary_balance_cached(&token)?;
        if current_account != account_id
            || current_source != source
            || current_context != context
            || current_request != request
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let client_id = client.managed_identity().map_err(refused)?;
        self.ordinary_balance_publish(&after, || NativeSendPlan {
            authority: wallet.authority.clone(),
            session: session.clone(),
            token,
            account: account_id,
            client: Some(client_id),
            reader: None,
            draft: id,
            revision,
            context,
            choices,
            acquired_at: time,
            request,
            data,
        })
    }
    /// Fresh owner revalidation at use. A changed cut/policy/estimate/amount or
    /// deadline refuses; this never silently refreshes a fixed Max or fee.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_send_plan<T>(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        plan: &NativeSendPlan,
        inputs: &[SignedInput<'_>],
        publish: impl FnOnce(&SendPlanView<'_>) -> T,
    ) -> Result<T> {
        self.ordinary_balance_cached(&plan.token)?;
        plan.authority
            .check_session(&plan.session)
            .map_err(refused)?;
        if !Arc::ptr_eq(&wallet.authority, &plan.authority)
            || now()? < plan.acquired_at
            || Some(client.managed_identity().map_err(refused)?) != plan.client
            || plan.reader.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let (token, account_id, source, context, mut request) = self.planning_request(
            wallet,
            session,
            account,
            Some(client),
            plan.draft,
            plan.revision,
            inputs,
            &plan.choices,
            now()?,
        )?;
        if account_id != plan.account || context != plan.context || request != plan.request {
            return Err(WalletError::RecoveryGuarded);
        }
        request.expected_cut = Some(plan.data.cut.clone());
        request.previous_quote = plan.data.quote.clone();
        let response = client
            .contact_payment(Command::PlanSend {
                request: request.clone(),
            })
            .map_err(refused)?;
        let current = self.checked_planning_response(
            wallet, session, &token, source, context, &request, response, inputs, true,
        )?;
        if !plan.data.same_fixed_plan(&current) {
            return Err(WalletError::RecoveryGuarded);
        }
        // The owner query may have raced a local edit; publication checks the
        // original token and draft again rather than trusting a response DTO.
        self.checked_draft(
            &plan.token,
            account,
            plan.draft,
            plan.revision,
            inputs,
            now()?,
        )?;
        self.require_open_send_revision(
            &plan.token,
            account,
            plan.draft,
            plan.revision,
            Some(client),
        )?;
        self.ordinary_balance_publish(&plan.token, || {
            check_plan_clock(&plan.data)?;
            Ok(publish(&plan.view()))
        })?
    }
}
