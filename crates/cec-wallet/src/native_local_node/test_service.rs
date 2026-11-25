//! Opt-in native host adapter for a new, private S01 test fixture.
//! Linked only into the explicitly selected local lifecycle qualification.

use cec_node::operator::OperatorNode;
pub use cec_node::operator::{Action, NetworkContext, Observation, Phase, Preflight, Selection};

use crate::{
    Id, Result, WalletError,
    interactive_authority::{
        ActionPreview, AuthorityError, LocalAction, Session, WireAuthorization,
    },
    native_network::{AccountRoute, NativeNetwork},
    native_session::NativeWallet,
    wallet_accounts::AccountContext,
};

pub(crate) struct Selected {
    pub(super) owner: OperatorNode,
    pub(super) context: NetworkContext,
    pub(super) account: Id,
    // Only the S11 lane is enrolled against an exact network-store revision.
    pub(super) signer_selection: Option<Id>,
}

/// Host-renderable, ephemeral review. The displayed facts confer no authority.
pub struct Review {
    action: Action,
    facts: Preflight,
    selection: Id,
    owner: Id,
    approval: ActionPreview,
    signer: bool,
}

impl Review {
    pub fn action(&self) -> Action {
        self.action
    }

    pub fn facts(&self) -> &Preflight {
        &self.facts
    }

    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}

pub(super) fn refused<T>(_: T) -> WalletError {
    WalletError::RecoveryGuarded
}

pub(super) fn same_context(wallet: AccountContext, node: &NetworkContext) -> bool {
    wallet.network == node.network
        && wallet.configuration == node.configuration
        && wallet.profile == node.profile
        && wallet.genesis == node.genesis
}

fn action_digest(selection: Id, owner: Id) -> Id {
    cec_nam::digest(b"CEC/S10/local-node-action/v1", &[&selection, &owner])
}

fn lifecycle_action(signer: bool) -> LocalAction {
    if signer {
        LocalAction::LocalSignerLifecycle
    } else {
        LocalAction::LocalNodeLifecycle
    }
}

impl Selected {
    pub(super) fn check(
        &self,
        signer: bool,
        selection: Id,
        account: Id,
        context: AccountContext,
    ) -> Result<()> {
        if self.account != account
            || !same_context(context, &self.context)
            || self.signer_selection != signer.then_some(selection)
        {
            return Err(WalletError::Network);
        }
        Ok(())
    }
}

impl NativeWallet {
    /// Register the native harness's independently selected private installation.
    /// This reads its pins and records the selection in memory. It does not
    /// enable the service, open a signer, or create a lifecycle marker.
    pub fn select_local_test_node(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        selection: Selection,
    ) -> Result<NetworkContext> {
        self.check_account_capability_scope()?;
        let (_, account, context) = network.local_node_selection(self, session, account)?;
        if !selection.disjoint_from(&self.directory).map_err(refused)? {
            return Err(WalletError::RecoveryGuarded);
        }
        let native = selection.context();
        if !same_context(context, &native) {
            return Err(WalletError::Network);
        }
        let _vault = crate::protected_setup::current_read_lease(&self.directory)?;
        self.authority
            .publish_session(session, || {
                let _network = network.lease_local_node_selection()?;
                let mut selected = self.local_node.try_lock().map_err(|_| WalletError::Busy)?;
                if selected.is_some() {
                    return Err(WalletError::Busy);
                }
                *selected = Some(Selected {
                    owner: OperatorNode::new(selection),
                    context: native,
                    account,
                    signer_selection: None,
                });
                Ok(native)
            })
            .map_err(refused)?
    }

    /// A passive panel may sample only the already selected owner.
    pub fn local_test_node_status(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
    ) -> Result<Option<Observation>> {
        self.check_account_capability_scope()?;
        let (selection, account_id, context) =
            network.local_node_selection(self, session, account)?;
        let observation = {
            let mut selected = self.local_node.try_lock().map_err(|_| WalletError::Busy)?;
            selected
                .as_mut()
                .map(|node| -> Result<_> {
                    node.check(false, selection, account_id, context)?;
                    Ok(node.owner.observe())
                })
                .transpose()?
        };
        let _vault = crate::protected_setup::current_read_lease(&self.directory)?;
        self.authority
            .publish_session(session, || {
                let _network = network.lease_local_node_selection()?;
                Ok(observation)
            })
            .map_err(refused)?
    }

    pub fn preview_local_test_node(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        action: Action,
    ) -> Result<Review> {
        self.preview_operator(session, network, account, action, false)
    }

    pub(super) fn preview_operator(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        action: Action,
        signer: bool,
    ) -> Result<Review> {
        self.check_account_capability_scope()?;
        let (selection, account_id, context) =
            network.local_node_selection(self, session, account)?;
        let (owner, facts) = {
            let mut selected = self.local_node.try_lock().map_err(|_| WalletError::Busy)?;
            let selected = selected.as_mut().ok_or(WalletError::RecoveryGuarded)?;
            selected.check(signer, selection, account_id, context)?;
            if action == Action::Stop && selected.owner.s12_operator() {
                return Err(WalletError::RecoveryGuarded);
            }
            let owner = selected.owner.action_binding(action).map_err(refused)?;
            let facts = selected.owner.preflight_for(action).map_err(refused)?;
            (owner, facts)
        };
        let _vault = crate::protected_setup::current_read_lease(&self.directory)?;
        let _network = network.lease_local_node_selection()?;
        let approval = self
            .authority
            .preview_local(
                session,
                lifecycle_action(signer),
                &action_digest(selection, owner),
            )
            .map_err(refused)?;
        Ok(Review {
            action,
            facts,
            selection,
            owner,
            approval,
            signer,
        })
    }

    /// Apply the exact locally reauthenticated action once. CURRENT and the
    /// authenticated network revision are leased through native dispatch.
    pub fn apply_local_test_node(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        review: Review,
        grant: &WireAuthorization,
    ) -> Result<()> {
        self.apply_operator(session, network, account, review, grant, false, || true)
    }

    pub(super) fn apply_operator(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        review: Review,
        grant: &WireAuthorization,
        signer: bool,
        current: impl Fn() -> bool,
    ) -> Result<()> {
        self.check_account_capability_scope()?;
        let (selection, account_id, context) =
            network.local_node_selection(self, session, account)?;
        if review.selection != selection || review.signer != signer {
            return Err(WalletError::RecoveryGuarded);
        }
        let _vault = crate::protected_setup::current_read_lease(&self.directory)?;
        let mut admitted = None;
        self.authority
            .consume_local_if(
                grant,
                lifecycle_action(signer),
                &action_digest(selection, review.owner),
                || {
                    let denied = |_| AuthorityError::Refused;
                    let network = network.lease_local_node_selection().map_err(denied)?;
                    let slot = self
                        .local_node
                        .try_lock()
                        .map_err(|_| AuthorityError::Unavailable)?;
                    let selected = slot.as_ref().ok_or(AuthorityError::Refused)?;
                    if review.action == Action::Stop && selected.owner.s12_operator() {
                        return Err(AuthorityError::Refused);
                    }
                    selected
                        .check(signer, selection, account_id, context)
                        .map_err(|_| AuthorityError::Refused)?;
                    if !current() {
                        return Err(AuthorityError::Refused);
                    }
                    admitted = Some((network, slot));
                    Ok(())
                },
            )
            .map_err(refused)?;
        let (_network, mut slot) = admitted.ok_or(WalletError::RecoveryGuarded)?;
        let selected = slot.as_mut().ok_or(WalletError::RecoveryGuarded)?;
        selected
            .owner
            .apply_cancellable(review.action, review.owner, || {
                self.local_node_cancelled() || !current()
            })
            .map_err(refused)
    }

    pub(crate) fn stop_local_node_for_lock(&mut self) -> Result<()> {
        if let Some(selected) = self.local_node.get_mut().map_err(refused)?.as_mut() {
            selected.owner.stop_for_lock().map_err(refused)?;
        }
        Ok(())
    }
}
