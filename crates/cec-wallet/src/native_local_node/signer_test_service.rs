//! Deliberately enrolled, independent consensus custody in the isolated Linux
//! host. Native consensus alone can request a signature.

pub use cec_node::operator::{
    NetworkContext, Preflight, SignerObservation, SignerSelection as Selection, SignerState,
    SignerStatus,
};

use cec_node::operator::{Action as NodeAction, OperatorNode};
use std::time::Instant;

use super::test_service::{self, Selected, refused, same_context};
use crate::{
    Id, Result, WalletError,
    interactive_authority::{
        ActionPreview, AuthorityError, LocalAction, Session, WireAuthorization,
    },
    native_network::{AccountRoute, NativeNetwork},
    native_session::NativeWallet,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Enable,
    Start,
    Stop,
    Resume,
}

impl From<Action> for NodeAction {
    fn from(action: Action) -> Self {
        match action {
            Action::Enable => Self::Enable,
            Action::Start => Self::Start,
            Action::Stop => Self::Stop,
            Action::Resume => Self::Resume,
        }
    }
}

pub struct SetupReview {
    selected: Selected,
    facts: Preflight,
    approval: ActionPreview,
}

impl SetupReview {
    pub fn facts(&self) -> &Preflight {
        &self.facts
    }

    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}

pub struct Review {
    action: Action,
    node: test_service::Review,
}

impl Review {
    pub fn action(&self) -> Action {
        self.action
    }

    pub fn facts(&self) -> &Preflight {
        self.node.facts()
    }

    pub fn authorization_preview(&self) -> &ActionPreview {
        self.node.authorization_preview()
    }
}

fn setup_binding(owner: &OperatorNode, selection: Id) -> Result<Id> {
    let native = owner.setup_signer_binding().map_err(refused)?;
    Ok(cec_nam::digest(
        b"CEC/S11/local-signer-setup/v1",
        &[&selection, &native],
    ))
}

impl NativeWallet {
    /// Review the installer-selected original. This opens no signer or writer.
    pub fn preview_local_test_signer_setup(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        selection: Selection,
    ) -> Result<SetupReview> {
        self.check_account_capability_scope()?;
        let (pin, account, context) = network.local_node_selection(self, session, account)?;
        if !selection.disjoint_from(&self.directory).map_err(refused)? {
            return Err(WalletError::RecoveryGuarded);
        }
        let native = selection.context();
        if !same_context(context, &native) {
            return Err(WalletError::Network);
        }
        if self
            .local_node
            .try_lock()
            .map_err(|_| WalletError::Busy)?
            .is_some()
        {
            return Err(WalletError::Busy);
        }
        let mut owner = OperatorNode::new_signer(selection);
        let facts = owner.preflight_for(NodeAction::Enable).map_err(refused)?;
        let binding = setup_binding(&owner, pin)?;
        let _vault = crate::protected_setup::current_read_lease(&self.directory)?;
        let _network = network.lease_local_node_selection()?;
        if self
            .local_node
            .try_lock()
            .map_err(|_| WalletError::Busy)?
            .is_some()
        {
            return Err(WalletError::Busy);
        }
        let approval = self
            .authority
            .preview_local(session, LocalAction::LocalSignerSetup, &binding)
            .map_err(refused)?;
        Ok(SetupReview {
            selected: Selected {
                owner,
                context: native,
                account,
                signer_selection: Some(pin),
            },
            facts,
            approval,
        })
    }

    pub fn apply_local_test_signer_setup(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        review: SetupReview,
        grant: &WireAuthorization,
    ) -> Result<()> {
        self.apply_local_test_signer_setup_guarded(session, network, account, review, grant, || {
            true
        })
    }

    /// The desktop opening must still be current when enrollment is published.
    pub fn apply_local_test_signer_setup_guarded(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        review: SetupReview,
        grant: &WireAuthorization,
        current: impl Fn() -> bool,
    ) -> Result<()> {
        self.check_account_capability_scope()?;
        let (pin, account, context) = network.local_node_selection(self, session, account)?;
        review.selected.check(true, pin, account, context)?;
        let binding = setup_binding(&review.selected.owner, pin)?;
        let _vault = crate::protected_setup::current_read_lease(&self.directory)?;
        // Publish the enrollment under the same local authority barrier that
        // spends the consent. It grants no process or signing lease.
        self.authority
            .consume_local_if(grant, LocalAction::LocalSignerSetup, &binding, || {
                let _network = network
                    .lease_local_node_selection()
                    .map_err(|_| AuthorityError::Refused)?;
                let mut slot = self
                    .local_node
                    .try_lock()
                    .map_err(|_| AuthorityError::Unavailable)?;
                if slot.is_some() || !current() {
                    return Err(AuthorityError::Refused);
                }
                *slot = Some(review.selected);
                Ok(())
            })
            .map_err(refused)
    }

    pub fn local_test_signer_status(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
    ) -> Result<SignerStatus> {
        self.check_account_capability_scope()?;
        let (pin, account, context) = network.local_node_selection(self, session, account)?;
        let (mut status, generation, sampled_at) = {
            let mut slot = self.local_node.try_lock().map_err(|_| WalletError::Busy)?;
            if let Some(selected) = slot.as_mut().filter(|s| s.signer_selection.is_some()) {
                selected.check(true, pin, account, context)?;
                (
                    selected.owner.observe_signer(),
                    Some(selected.owner.signer_owner_generation()),
                    Instant::now(),
                )
            } else {
                (
                    SignerStatus {
                        state: SignerState::NotEnrolled,
                        network: None,
                        enrolled_profile_hex: None,
                        public_key_hex: None,
                        current: None,
                        last_stop: None,
                    },
                    None,
                    Instant::now(),
                )
            }
        };
        let _vault = crate::protected_setup::current_read_lease(&self.directory)?;
        self.authority
            .publish_session(session, || {
                let _network = network.lease_local_node_selection()?;
                let slot = self.local_node.try_lock().map_err(|_| WalletError::Busy)?;
                let current_generation = slot
                    .as_ref()
                    .filter(|s| s.signer_selection.is_some())
                    .map(|s| s.owner.signer_owner_generation());
                if current_generation != generation {
                    return Err(WalletError::Busy);
                }
                if status.current.as_ref().is_some_and(|current| {
                    sampled_at.elapsed().as_millis() > u128::from(current.fresh_for_ms)
                }) {
                    status.state = SignerState::Unknown;
                    status.current = None;
                }
                Ok(status)
            })
            .map_err(refused)?
    }

    pub fn preview_local_test_signer(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        action: Action,
    ) -> Result<Review> {
        let node = self.preview_operator(session, network, account, action.into(), true)?;
        Ok(Review { action, node })
    }

    pub fn apply_local_test_signer(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        review: Review,
        grant: &WireAuthorization,
    ) -> Result<()> {
        self.apply_local_test_signer_guarded(session, network, account, review, grant, || true)
    }

    /// Check the desktop opening again at the native lifecycle boundaries.
    pub fn apply_local_test_signer_guarded(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        review: Review,
        grant: &WireAuthorization,
        current: impl Fn() -> bool,
    ) -> Result<()> {
        self.apply_operator(session, network, account, review.node, grant, true, current)
    }
}
