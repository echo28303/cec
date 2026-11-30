//! Native exact recipient review over the selected encrypted wallet index.
//! Retained-cut planning restores authenticated public state without opening a
//! service or issuing a financial command or spending capability.
use super::*;
use crate::{
    native_network::{NativeNetwork, ViewToken},
    pndr_api::{ContactAcceptanceState, ContactReview, ContactView},
    pndr_contact_runtime::ContactRuntime,
    pndr_send_contact::PinnedContactWorker,
    protected_setup::recipient_trust::RecipientTrustCustody,
};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct RecipientTrust {
    custody: RecipientTrustCustody,
    runtime: ContactRuntime,
    authority: Arc<InteractiveAuthority>,
    session: Session,
    id: Id,
    clock_floor: u64,
    planner_view: Option<cec_abci::incremental::VerifiedIncremental>,
}
impl RecipientTrust {
    pub(crate) fn planning_identity(&self) -> Id {
        self.id
    }

    /// Plan at this locked owner's authenticated retained cut. This does not
    /// observe a current chain, open services or issue spending authority.
    pub(crate) fn plan_send_at_cut(
        &mut self,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        request: &crate::send_planning::SendPlanRequest,
        time: u64,
    ) -> Result<crate::send_planning::SendPlanData> {
        self.authority
            .check_session(&self.session)
            .map_err(refused)?;
        self.custody.check_current()?;
        if time == 0 || time < self.clock_floor {
            return Err(WalletError::RecoveryGuarded);
        }
        self.clock_floor = time;
        self.refresh_saved_cut(genesis)?;
        let expected = &self.custody.context;
        let view = self.planner_view.as_mut().ok_or(WalletError::History)?;
        let plan = crate::send_planning::plan_send_with_estimator(
            &mut self.custody.wallet,
            view,
            &self.runtime,
            request,
            time,
            None,
            false,
            None,
        )?;
        if plan.wallet_id != self.custody.wallet_id
            || plan.cut.network != expected.network
            || plan.cut.config != expected.config
            || plan.cut.profile != expected.profile
            || plan.cut.genesis != expected.genesis
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.custody.check_current()?;
        self.authority
            .publish_session(&self.session, || plan)
            .map_err(refused)
    }

    fn refresh_saved_cut(&mut self, genesis: &cec_abci::genesis::ApplicationGenesis) -> Result<()> {
        let expected = &self.custody.context;
        let actual = genesis.ledger().context();
        if actual.network != expected.network
            || actual.config != expected.config
            || actual.profile != expected.profile
            || genesis.ledger().genesis_hash() != expected.genesis
        {
            return Err(WalletError::Network);
        }
        let head = self.custody.wallet.store.joint_head()?;
        let selected = head.expected_context();
        if head.wallet_identity().map_err(|_| WalletError::History)? != self.custody.wallet_id
            || selected.network != expected.network
            || selected.config != expected.config
            || selected.profile != expected.profile
            || selected.genesis != expected.genesis
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if self.planner_view.is_none() {
            let pages = head
                .keyring_directory()
                .parent()
                .ok_or(WalletError::RecoveryGuarded)?
                .join("public-pages");
            self.planner_view = Some(
                cec_abci::incremental::VerifiedIncremental::restore(genesis, head, &pages)
                    .map_err(|_| WalletError::History)?,
            );
        }
        let view = self.planner_view.as_mut().ok_or(WalletError::History)?;
        // Private contact maintenance can advance this owning store. Refresh
        // reuses the already checked public pages only when their exact public
        // record, context and wallet remain unchanged; public drift refuses.
        self.custody.wallet.refresh_view(view)?;
        Ok(())
    }

    /// Registry and resource policy from the same authenticated retained cut
    /// used by native planning, without preparing or requesting a quote.
    pub(crate) fn batch_registry(
        &mut self,
        genesis: &cec_abci::genesis::ApplicationGenesis,
    ) -> Result<(cec_nam::registry::Registry, cec_ledger::NetworkDescriptor)> {
        self.refresh_saved_cut(genesis)?;
        let view = self.planner_view.as_ref().ok_or(WalletError::History)?;
        Ok((
            view.nam_registry().map_err(|_| WalletError::History)?,
            view.network_descriptor().clone(),
        ))
    }

    pub(crate) fn batch_selection(&self) -> Result<Id> {
        self.custody.check_current()?;
        self.custody
            .wallet
            .store
            .joint_head()?
            .selection_hash()
            .map_err(|_| WalletError::History)
    }

    pub(crate) fn batch_receiving(
        &mut self,
        root: Id,
        time: u64,
    ) -> Result<crate::pndr_send_contact::CheckedReceivingPolicy> {
        self.runtime
            .selected(&mut self.custody.wallet, root, 1, time)
    }

    pub(crate) fn request_owner(&self) -> Id {
        self.custody.owner
    }
    pub(crate) fn request_scope(&self) -> (Id, Id, cec_crypto::pndr_contacts::RequestContext) {
        (self.id, self.custody.own_root, self.custody.context.clone())
    }
    pub(crate) fn request_now(&mut self) -> Result<u64> {
        now(self)
    }
}

/// Captured signed history and native review. Presentation DTOs cannot be
/// deserialized into this action or used to replace its selected policy bytes.
pub struct ContactAcceptance {
    authority: Arc<InteractiveAuthority>,
    session: Session,
    trust: Id,
    token: ViewToken,
    request_id: Id,
    review: ContactReview,
    state: ContactAcceptanceState,
    label: String,
    history: Vec<String>,
    generation: u64,
    binding: Id,
    approval: ActionPreview,
    deadline: Instant,
}
impl ContactAcceptance {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}
impl std::fmt::Debug for RecipientTrust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecipientTrust([REDACTED])")
    }
}
impl std::fmt::Debug for ContactAcceptance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ContactAcceptance([REDACTED])")
    }
}
fn now(trust: &mut RecipientTrust) -> Result<u64> {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| WalletError::RecoveryGuarded)?
        .as_secs();
    if time < trust.clock_floor {
        return Err(WalletError::RecoveryGuarded);
    }
    trust.clock_floor = time;
    Ok(time)
}
fn binding(
    trust: &RecipientTrust,
    command: &crate::pndr_api::Command,
    generation: u64,
) -> Result<Id> {
    let mut h = Sha256::new();
    h.update(b"CEC-W11-W15-EXACT-RECIPIENT-NATIVE-v1\0");
    h.update(trust.custody.wallet_id);
    h.update(trust.custody.owner);
    h.update(generation.to_be_bytes());
    h.update(serde_json::to_vec(command).map_err(|_| WalletError::Artifact)?);
    Ok(h.finalize().into())
}
impl NativeWallet {
    /// Open an already initialized owner solely for protected recipient trust.
    /// Missing initialization refuses; this never creates or enrolls a wallet.
    pub fn open_recipient_trust(
        &self,
        session: &Session,
        current: Credential<'_>,
        worker: &Path,
        worker_sha256: Id,
    ) -> Result<RecipientTrust> {
        self.authority.check_session(session).map_err(refused)?;
        if self.recovery_only {
            return Err(WalletError::RecoveryGuarded);
        }
        let setup =
            ProtectedSetup::open(&self.directory, self.vault_id, borrow_credential(&current))?;
        if setup.generation() != self.configuration_generation {
            return Err(WalletError::JournalRollback);
        }
        let custody = setup.open_recipient_trust(current)?;
        let runtime = ContactRuntime {
            own_root: custody.own_root,
            change_root: custody.change_root,
            context: custody.context.clone(),
            worker: PinnedContactWorker::pin(worker, worker_sha256)?,
        };
        drop(setup);
        let id = random()?;
        self.authority
            .publish_session(session, || RecipientTrust {
                custody,
                runtime,
                authority: self.authority.clone(),
                session: session.clone(),
                id,
                clock_floor: 0,
                planner_view: None,
            })
            .map_err(refused)
    }
    pub(crate) fn check_recipient_trust(
        &self,
        session: &Session,
        trust: &RecipientTrust,
        network: &NativeNetwork,
        token: &ViewToken,
    ) -> Result<()> {
        if !Arc::ptr_eq(&self.authority, &trust.authority) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority.check_session(session).map_err(refused)?;
        self.authority
            .check_session(&trust.session)
            .map_err(refused)?;
        trust.custody.check_current()?;
        let selected = network.recipient_trust_context(token, self)?;
        let expected = &trust.custody.context;
        if selected.network != expected.network
            || selected.configuration != expected.config
            || selected.profile != expected.profile
            || selected.genesis != expected.genesis
        {
            return Err(WalletError::Network);
        }
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    pub fn recipient_contact_preview(
        &self,
        session: &Session,
        trust: &mut RecipientTrust,
        network: &NativeNetwork,
        token: &ViewToken,
        request_id: Id,
        root_hex: &str,
        label: &str,
        history_b64: &[String],
    ) -> Result<ContactAcceptance> {
        self.check_recipient_trust(session, trust, network, token)?;
        if request_id == [0; 32] {
            return Err(WalletError::Request);
        }
        let time = now(trust)?;
        let (review, state) = trust.runtime.preview_contact(
            &mut trust.custody.wallet,
            root_hex,
            label,
            history_b64,
            time,
        )?;
        self.check_recipient_trust(session, trust, network, token)?;
        let generation = trust
            .custody
            .wallet
            .store
            .joint_head()?
            .generation()
            .map_err(crate::indexed_store::joint_error)?;
        let command = crate::pndr_api::Command::AcceptContact {
            acceptance_id_hex: hex::encode(request_id),
            review: review.clone(),
            label: label.into(),
            history_b64: history_b64.into(),
        };
        let binding = binding(trust, &command, generation)?;
        let approval = self
            .authority
            .preview_recipient_acceptance(session, &binding)
            .map_err(refused)?;
        let deadline = self
            .authority
            .pending_recipient_acceptance_deadline(session, &approval, &binding)
            .map_err(refused)?;
        self.authority
            .publish_session(session, || ContactAcceptance {
                authority: self.authority.clone(),
                session: session.clone(),
                trust: trust.id,
                token: token.clone(),
                request_id,
                review,
                state,
                label: label.into(),
                history: history_b64.into(),
                generation,
                binding,
                approval,
                deadline,
            })
            .map_err(refused)
    }
    pub fn recipient_contact_display(
        &self,
        session: &Session,
        trust: &RecipientTrust,
        network: &NativeNetwork,
        action: &ContactAcceptance,
    ) -> Result<(ContactReview, ContactAcceptanceState)> {
        self.check_recipient_action(session, trust, network, action)?;
        if SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| WalletError::RecoveryGuarded)?
            .as_secs()
            >= action.review.valid_until
        {
            return Err(WalletError::ContactExpired);
        }
        self.authority
            .publish_session(session, || (action.review.clone(), action.state))
            .map_err(refused)
    }
    fn check_recipient_action(
        &self,
        session: &Session,
        trust: &RecipientTrust,
        network: &NativeNetwork,
        action: &ContactAcceptance,
    ) -> Result<()> {
        if !Arc::ptr_eq(&self.authority, &action.authority) || action.trust != trust.id {
            return Err(WalletError::RecoveryGuarded);
        }
        self.authority
            .check_session(&action.session)
            .map_err(refused)?;
        self.check_recipient_trust(session, trust, network, &action.token)
    }
    pub fn accept_recipient_contact(
        &self,
        session: &Session,
        trust: &mut RecipientTrust,
        network: &NativeNetwork,
        action: &ContactAcceptance,
        authorization: &WireAuthorization,
    ) -> Result<ContactReview> {
        self.check_recipient_action(session, trust, network, action)?;
        // An authenticated immutable original is a lookup, never renewed
        // consent and never authority to change the later selected payee.
        if trust
            .custody
            .wallet
            .store
            .pndr_workflow_acceptance(&action.request_id)?
            .is_some()
        {
            return self.recipient_acceptance_original(
                session,
                trust,
                network,
                &action.token,
                action.request_id,
                &action.review,
                &action.label,
                &action.history,
            );
        }
        self.authority
            .check_preview_authorization(session, &action.approval, authorization)
            .map_err(refused)?;
        let generation = trust
            .custody
            .wallet
            .store
            .joint_head()?
            .generation()
            .map_err(crate::indexed_store::joint_error)?;
        if generation != action.generation {
            return Err(WalletError::RecoveryGuarded);
        }
        let time = now(trust)?;
        self.authority
            .consume_recipient_acceptance(authorization, &action.binding)
            .map_err(refused)?;
        let current = trust.custody.current_guard();
        let result = trust.runtime.accept_contact_guarded(
            &mut trust.custody.wallet,
            &hex::encode(action.request_id),
            &action.review,
            &action.label,
            &action.history,
            time,
            |commit| {
                let actual_time = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| WalletError::RecoveryGuarded)?
                    .as_secs();
                if actual_time < time || Instant::now() >= action.deadline {
                    return Err(WalletError::RecoveryGuarded);
                }
                if actual_time >= action.review.valid_until {
                    return Err(WalletError::ContactExpired);
                }
                if !current() {
                    return Err(WalletError::RecoveryGuarded);
                }
                network.recipient_trust_context(&action.token, self)?;
                self.authority
                    .publish_session(session, commit)
                    .map_err(refused)?
            },
        )?;
        self.check_recipient_action(session, trust, network, action)?;
        self.authority
            .publish_session(session, || result)
            .map_err(refused)
    }
    pub fn maintain_recipient_contact(
        &self,
        session: &Session,
        trust: &mut RecipientTrust,
        network: &NativeNetwork,
        token: &ViewToken,
        root_hex: &str,
        label: &str,
        history_b64: &[String],
    ) -> Result<ContactView> {
        self.check_recipient_trust(session, trust, network, token)?;
        let time = now(trust)?;
        let current = trust.custody.current_guard();
        let result = trust.runtime.verify_contact_guarded(
            &mut trust.custody.wallet,
            root_hex,
            label,
            history_b64,
            time,
            |valid_until, commit| {
                let actual_time = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| WalletError::RecoveryGuarded)?
                    .as_secs();
                if actual_time < time {
                    return Err(WalletError::RecoveryGuarded);
                }
                if actual_time >= valid_until {
                    return Err(WalletError::ContactExpired);
                }
                if !current() {
                    return Err(WalletError::RecoveryGuarded);
                }
                network.recipient_trust_context(token, self)?;
                self.authority
                    .publish_session(session, commit)
                    .map_err(refused)?
            },
        )?;
        self.check_recipient_trust(session, trust, network, token)?;
        self.authority
            .publish_session(session, || result)
            .map_err(refused)
    }
    pub fn recipient_contact(
        &self,
        session: &Session,
        trust: &mut RecipientTrust,
        network: &NativeNetwork,
        token: &ViewToken,
        root_hex: &str,
    ) -> Result<Option<ContactView>> {
        self.check_recipient_trust(session, trust, network, token)?;
        let time = now(trust)?;
        let result = trust
            .runtime
            .lookup_contact(&mut trust.custody.wallet, root_hex, time)?;
        self.check_recipient_trust(session, trust, network, token)?;
        self.authority
            .publish_session(session, || result)
            .map_err(refused)
    }
    /// Reconcile only the already retained exact original. Supplied bytes and
    /// label must match its original request hash; this cannot appoint a payee.
    #[allow(clippy::too_many_arguments)]
    pub fn recipient_acceptance_original(
        &self,
        session: &Session,
        trust: &mut RecipientTrust,
        network: &NativeNetwork,
        token: &ViewToken,
        request_id: Id,
        expected: &ContactReview,
        label: &str,
        history_b64: &[String],
    ) -> Result<ContactReview> {
        self.check_recipient_trust(session, trust, network, token)?;
        if trust
            .custody
            .wallet
            .store
            .pndr_workflow_acceptance(&request_id)?
            .is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let time = now(trust)?;
        let result = trust.runtime.accept_contact_guarded(
            &mut trust.custody.wallet,
            &hex::encode(request_id),
            expected,
            label,
            history_b64,
            time,
            |_| Err(WalletError::RecoveryGuarded),
        )?;
        self.check_recipient_trust(session, trust, network, token)?;
        self.authority
            .publish_session(session, || result)
            .map_err(refused)
    }
}
