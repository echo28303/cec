//! Read-only acquisition of the selected owner's authenticated receiving policy.
//! Retained setup, policy validity and present services are separate.
use crate::{
    Id, Result, WalletError,
    interactive_authority::{InteractiveAuthority, Session},
    native_network::{AccountRoute, NativeNetwork, ViewToken},
    native_session::{NativeWallet, borrow_credential},
    pndr_owner_setup::SetupState,
    protected_setup::{Credential, ProtectedSetup, owner::ReceivingObservation},
    receiving_package::ReceivingPackage,
    wallet_accounts::AccountContext,
};
use cec_crypto::{
    pndr_contacts::ContactPublicKey,
    pndr_nd1::{Context, Purpose},
};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(feature = "pndr-local-network-candidate")]
#[path = "native_receiving_successor.rs"]
pub(crate) mod successor;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OriginalSetup {
    AwaitingProtection,
    SaveRecoveryKit,
    CheckSavedKit,
    Completed,
    ServiceUnavailable,
    MissingRecoveryFactor,
    RecoveryNeedsAttention,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyValidity {
    Missing,
    NotYetValid,
    ValidAtObservedTime,
    Expired,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceAvailability {
    NotChecked,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointDependency {
    NotEstablished,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicySource {
    OriginalEnrollment,
    ManagedSuccessor,
}

/// Identifiers from the owning retained issuance. The package digest covers
/// the canonical complete sharing envelope copied by the native host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManagedReceivingResult {
    pub proposal_sha256: Id,
    pub package_sha256: Id,
    pub bundle_id: Id,
    pub result_id: Id,
}

/// Only deliberately public identifiers and qualified local observations.
/// No serde input can construct an acquired owning result.
#[derive(Clone)]
pub struct ReceivingView {
    pub account: Id,
    pub network: Id,
    pub configuration: Id,
    pub profile: Id,
    pub genesis: Id,
    pub contact_root: Id,
    pub destination: Id,
    pub original_setup: OriginalSetup,
    pub original_protection_retained: bool,
    pub policy_validity: PolicyValidity,
    pub policy_source: PolicySource,
    pub managed_successor: Option<ManagedReceivingResult>,
    pub bundle_id: Option<Id>,
    pub delivery_generation: Option<u64>,
    pub generation: Option<u64>,
    pub parent: Option<Id>,
    pub issued_at: Option<u64>,
    pub valid_until: Option<u64>,
    pub acquired_at: u64,
    pub observed_at: u64,
    pub services: ServiceAvailability,
    pub receiver_endpoint: EndpointDependency,
}
/// Native RAM result bound to the original session and selection. No worker,
/// custody, endpoint, signing key or protection handle survives acquisition.
pub struct ReceivingDetails {
    authority: Arc<InteractiveAuthority>,
    session: Session,
    token: ViewToken,
    account: Id,
    view: ReceivingView,
    package: Option<ReceivingPackage>,
    sources: crate::protected_setup::ReceivingSources,
}
impl std::fmt::Debug for ReceivingDetails {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReceivingDetails([REDACTED])")
    }
}
impl std::fmt::Debug for ReceivingView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReceivingView([PUBLIC DATA REDACTED])")
    }
}
pub(crate) fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| WalletError::RecoveryGuarded)
}
fn refused<T>(_: T) -> WalletError {
    WalletError::RecoveryGuarded
}
impl NativeWallet {
    /// Requires a genuinely selected enrolled owner. This never initializes,
    /// protects, signs, enrolls, renews or starts any actor/service. A method-only
    /// or imported viewing session cannot fabricate an owning receiving route.
    pub fn acquire_receiving(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
    ) -> Result<ReceivingDetails> {
        let (token, account_id, binding, owner) =
            network.receiving_binding(self, session, account)?;
        let observation = self.selected(session)?.receiving_observation()?;
        if observation.destination != owner {
            return Err(WalletError::RecoveryGuarded);
        }
        self.receiving_details(
            session,
            network,
            account,
            token,
            account_id,
            binding.context,
            observation,
        )
    }
    /// Read actual enrolled original custody under fresh current credentials,
    /// without constructing a financial/runtime owner or loading monetary proof
    /// material. Only the authenticated public observation escapes this call.
    pub fn acquire_receiving_read_only(
        &self,
        session: &Session,
        current: Credential<'_>,
        network: &NativeNetwork,
        account: &AccountRoute,
    ) -> Result<ReceivingDetails> {
        let (token, account_id, binding, owner) =
            network.receiving_binding(self, session, account)?;
        let custody =
            ProtectedSetup::open(&self.directory, self.vault_id, borrow_credential(&current))?;
        if custody.generation() != self.configuration_generation {
            return Err(WalletError::JournalRollback);
        }
        let observation = custody.receiving_observation_for_account(current, &binding)?;
        if observation.destination != owner {
            return Err(WalletError::RecoveryGuarded);
        }
        drop(custody);
        self.receiving_details(
            session,
            network,
            account,
            token,
            account_id,
            binding.context,
            observation,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn receiving_details(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        token: ViewToken,
        account_id: Id,
        context: AccountContext,
        observation: ReceivingObservation,
    ) -> Result<ReceivingDetails> {
        let acquired_at = now()?;
        let wallet_id: Id = observation.original[128..].try_into().map_err(refused)?;
        let original_context: Vec<u8> = [
            context.network,
            context.configuration,
            context.profile,
            context.genesis,
            wallet_id,
        ]
        .concat();
        if observation.original.as_slice() != original_context {
            return Err(WalletError::RecoveryGuarded);
        }
        let expected = Context::new(
            context.network,
            context.configuration,
            context.profile,
            context.genesis,
            Purpose::Delivery,
            1,
            1,
        )
        .map_err(refused)?;
        // Protection can persist the signed candidate before its original saved
        // kit/card passes semantic verification. Do not issue or project that
        // candidate as receiving data until the owning read establishes Ready.
        let original_package = observation
            .bundle
            .as_ref()
            .filter(|_| observation.setup_state == SetupState::ReadyToReceive)
            .map(|bytes| {
                ReceivingPackage::authenticate_retained(
                    bytes,
                    ContactPublicKey::parse(observation.root).map_err(refused)?,
                    &expected,
                    observation.destination,
                    acquired_at,
                )
            })
            .transpose()?;
        #[cfg(feature = "pndr-local-network-candidate")]
        let (package, managed_successor) = match observation.managed_successor.as_deref() {
            Some(record) => {
                let original = original_package.ok_or(WalletError::RecoveryGuarded)?;
                let (package, result) = successor::authenticate(
                    record,
                    account_id,
                    &observation.original,
                    original.export(),
                    ContactPublicKey::parse(observation.root).map_err(refused)?,
                    &expected,
                    observation.destination,
                    acquired_at,
                )?;
                (Some(package), Some(result))
            }
            None => (original_package, None),
        };
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let (package, managed_successor) = (original_package, None);
        let original_setup = match observation.setup_state {
            SetupState::AwaitingServiceProtection => OriginalSetup::AwaitingProtection,
            SetupState::SaveRecoveryKit => OriginalSetup::SaveRecoveryKit,
            SetupState::CheckSavedKit => OriginalSetup::CheckSavedKit,
            SetupState::ReadyToReceive => OriginalSetup::Completed,
            SetupState::ServiceUnavailable => OriginalSetup::ServiceUnavailable,
            SetupState::MissingRecoveryFactor => OriginalSetup::MissingRecoveryFactor,
            SetupState::RecoveryNeedsAttention => OriginalSetup::RecoveryNeedsAttention,
        };
        let view = ReceivingView {
            account: account_id,
            network: context.network,
            configuration: context.configuration,
            profile: context.profile,
            genesis: context.genesis,
            contact_root: observation.root,
            destination: observation.destination,
            original_setup,
            original_protection_retained: observation.protection_retained,
            policy_validity: PolicyValidity::Missing,
            policy_source: if managed_successor.is_some() {
                PolicySource::ManagedSuccessor
            } else {
                PolicySource::OriginalEnrollment
            },
            managed_successor,
            bundle_id: package.as_ref().map(|p| p.bundle_id()),
            delivery_generation: package.as_ref().map(ReceivingPackage::delivery_generation),
            generation: package.as_ref().map(|p| p.generation()),
            parent: package.as_ref().map(|p| p.parent()),
            issued_at: package.as_ref().map(|p| p.issued_at()),
            valid_until: package.as_ref().map(|p| p.valid_until()),
            acquired_at,
            observed_at: acquired_at,
            services: ServiceAvailability::NotChecked,
            receiver_endpoint: EndpointDependency::NotEstablished,
        };
        // Post-acquisition CURRENT/account and external selector revision check.
        let (_, after_account, after_binding, after_owner) =
            network.receiving_binding(self, session, account)?;
        if after_account != account_id
            || after_owner != observation.destination
            || after_binding.context != context
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let details = ReceivingDetails {
            authority: self.authority.clone(),
            session: session.clone(),
            token: token.clone(),
            account: account_id,
            view,
            package,
            sources: observation.sources,
        };
        details
            .sources
            .with_current(|| network.publish_selected(&token, || ()))??;
        Ok(details)
    }
}
impl ReceivingDetails {
    /// Pure RAM/time projection. Host must explicitly sample CURRENT and use
    /// publish before presenting/copying/exporting; no I/O occurs in render loops.
    pub fn cached_view(&self, network: &NativeNetwork) -> Result<ReceivingView> {
        self.authority
            .check_session(&self.session)
            .map_err(refused)?;
        network.ordinary_balance_cached(&self.token)?;
        let time = now()?;
        if time < self.view.acquired_at {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut view = self.view.clone();
        view.observed_at = time;
        view.policy_validity = match (view.issued_at, view.valid_until) {
            (Some(issued), _) if time < issued => PolicyValidity::NotYetValid,
            (_, Some(until)) if time >= until => PolicyValidity::Expired,
            (Some(_), Some(_)) => PolicyValidity::ValidAtObservedTime,
            _ => PolicyValidity::Missing,
        };
        Ok(view)
    }
    /// Rechecks selection (including external A→B→A), current account and Lock
    /// immediately before explicit publication. Closure must not reenter native
    /// authority. Export bytes are prepared public DATA, never a trust grant.
    pub fn publish<T>(
        &self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        publish: impl FnOnce(&ReceivingView, Option<&[u8]>) -> T,
    ) -> Result<T> {
        self.publish_package(network, wallet, session, account, |view, package| {
            publish(view, package.map(ReceivingPackage::export))
        })
    }

    /// Includes the authenticated structured package for a native composition
    /// such as sharing a retained signed request. The existing source lease
    /// covers both its exact policy and original bytes.
    pub fn publish_package<T>(
        &self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        publish: impl FnOnce(&ReceivingView, Option<&ReceivingPackage>) -> T,
    ) -> Result<T> {
        if !Arc::ptr_eq(&self.authority, &wallet.authority) {
            return Err(WalletError::RecoveryGuarded);
        }
        let (_, account_id, binding, owner) =
            network.receiving_binding(wallet, session, account)?;
        if account_id != self.account
            || owner != self.view.destination
            || binding.context
                != (AccountContext {
                    network: self.view.network,
                    configuration: self.view.configuration,
                    profile: self.view.profile,
                    genesis: self.view.genesis,
                })
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let view = self.cached_view(network)?;
        self.sources.with_current(|| {
            network.publish_selected(&self.token, || publish(&view, self.package.as_ref()))
        })?
    }
}
