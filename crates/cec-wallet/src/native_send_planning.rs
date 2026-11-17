//! Explicit, non-spending planning over the selected protected draft and owner.
//! The opaque RAM handle cannot be imported, approved, signed or dispatched.
use crate::{
    Id, Result, WalletError,
    interactive_authority::{InteractiveAuthority, Session},
    native_network::{AccountRoute, NativeNetwork, ViewToken},
    native_network_input::SignedInput,
    native_session::NativeWallet,
    pndr_api::{Command, Response},
    runtime_client::RuntimeClient,
    send_plan_policy::{DeadlineChoice, FeeChoice},
    send_planning::{SendPlanData, SendPlanRequest},
    wallet_accounts::AccountContext,
};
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
            message_audience: "memo_is_recipient_visible_private_note_stays_in_local_encrypted_draft",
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
            false,
        )?;
        wallet.check_recipient_trust(session, reader, self, &token)?;
        self.checked_draft(&token, account, id, revision, inputs, now()?)?;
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
        let (token, account_id, source, context) =
            self.ordinary_balance_binding(wallet, session, account)?;
        if let Some(client) = client {
            client
                .check_managed_session(&wallet.authority, session)
                .map_err(refused)?;
            wallet.current_chain_observation(session).map_err(refused)?;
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
            wallet, session, &token, source, context, &request, response, true,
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
            wallet, session, &token, source, context, &request, response, true,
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
        self.ordinary_balance_publish(&plan.token, || {
            check_plan_clock(&plan.data)?;
            Ok(publish(&plan.view()))
        })?
    }
}
