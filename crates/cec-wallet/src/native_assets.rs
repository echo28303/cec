//! Session-bound, display-only asset acquisition. The opaque native cache owns
//! the exact follow/detail selection; rendering retained values performs no I/O.
use crate::{
    Id, Result, WalletError,
    asset_activity::AssetActivityPage,
    assets::{AssetReadSelection, AssetSnapshot},
    interactive_authority::{InteractiveAuthority, Session},
    native_balances::{BalanceAcquisition, BalanceFreshness},
    native_network::{AccountRoute, NativeNetwork, ViewToken},
    native_retained_activity::{NativeRetainedActivityOwner, NativeRetainedActivityRead},
    native_session::NativeWallet,
    pndr_api::{FeeCut, OwnerPaymentObservationContext, SupplyRequest},
    runtime_client::{ClientError, RuntimeClient},
    wallet_accounts::AccountContext,
};
use cec_abci::{
    joint_head::{StoppedSelectionLease, lease_stopped_retained_selection},
    observer::VerifiedReplay,
};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

/// Native-only exact DATA; renderer callers use `cached_display` / `publish_display`.
/// Last verified DATA at its original cut, never spending or issuer authority.
#[derive(Clone)]
pub struct NativeAssetView {
    pub account: Id,
    pub freshness: BalanceFreshness,
    pub snapshot: Option<AssetSnapshot>,
    pub latest_acquisition: BalanceAcquisition,
}
#[derive(Default)]
struct CacheState {
    successful: Option<AssetSnapshot>,
    latest: Option<BalanceAcquisition>,
    retained: Option<RetainedAssetFence>,
}

#[derive(Clone, PartialEq, Eq)]
struct RetainedAssetFence {
    directory: PathBuf,
    keyring: PathBuf,
    selection: Id,
    chain_epoch: Option<u64>,
    context: OwnerPaymentObservationContext,
    cut: FeeCut,
}

pub(crate) struct NativeRetainedAssetActivity {
    pub(crate) page: AssetActivityPage,
    pub(crate) cut: FeeCut,
    fence: RetainedAssetFence,
}

impl RetainedAssetFence {
    fn chain_epoch(authority: &InteractiveAuthority) -> Result<Option<u64>> {
        authority
            .chain_trust()
            .map_err(refused)?
            .map(|_| authority.chain_epoch().map_err(refused))
            .transpose()
    }

    fn lease(&self, authority: &InteractiveAuthority) -> Result<StoppedSelectionLease> {
        if self.chain_epoch != Self::chain_epoch(authority)? {
            return Err(WalletError::RecoveryGuarded);
        }
        let lease = lease_stopped_retained_selection(&self.keyring, self.selection)
            .map_err(crate::indexed_store::joint_error)?;
        if let Some(chain) = authority.chain_trust().map_err(refused)? {
            chain
                .check_presentation_activity_cut(&self.context, &self.cut)
                .map_err(refused)?;
        }
        Ok(lease)
    }
}
/// Opaque RAM owner. No deserialize, renderer result setter, or conversion into
/// a financial command or issuer authorization is provided.
pub struct NativeAssetCache {
    authority: Arc<InteractiveAuthority>,
    session: Session,
    token: ViewToken,
    account: Id,
    wallet: Id,
    context: AccountContext,
    selection: AssetReadSelection,
    client: Option<Id>,
    state: Arc<Mutex<CacheState>>,
    on_revoke: Arc<dyn Fn() + Send + Sync>,
}

impl Drop for NativeAssetCache {
    fn drop(&mut self) {
        self.authority.remove_revoke(&self.on_revoke);
    }
}
fn refused<T>(_: T) -> WalletError {
    WalletError::RecoveryGuarded
}
impl NativeNetwork {
    /// Captures the operational account, native session and selected protected
    /// follow revision. A changed detail or follow selection needs a new cache.
    pub fn asset_cache(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        detail: Option<Id>,
    ) -> Result<NativeAssetCache> {
        self.asset_read_cache(wallet, session, account, detail, None)
    }
    /// Read-only prerequisites for one exact existing issuer review. This
    /// request remains DATA; it never dispatches, reserves or grants signing.
    pub fn asset_issuer_cache(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        request: SupplyRequest,
    ) -> Result<NativeAssetCache> {
        if !request.valid() || matches!(&request, SupplyRequest::Register { .. }) {
            return Err(WalletError::Request);
        }
        let asset: Id = hex::decode(request.asset_hex())
            .map_err(refused)?
            .try_into()
            .map_err(refused)?;
        self.asset_read_cache(wallet, session, account, Some(asset), Some(request))
    }
    fn asset_read_cache(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        detail: Option<Id>,
        issuer_request: Option<SupplyRequest>,
    ) -> Result<NativeAssetCache> {
        let (token, account, source, context) =
            self.ordinary_balance_binding(wallet, session, account)?;
        let selection = AssetReadSelection {
            followed: self.followed_assets()?,
            detail,
            issuer_request,
        };
        self.ordinary_balance_cached(&token)?;
        NativeAssetCache::bound(
            wallet.authority.clone(),
            session.clone(),
            token,
            account,
            source,
            context,
            selection,
        )
    }
}
impl NativeAssetCache {
    fn bound(
        authority: Arc<InteractiveAuthority>,
        session: Session,
        token: ViewToken,
        account: Id,
        wallet: Id,
        context: AccountContext,
        selection: AssetReadSelection,
    ) -> Result<Self> {
        authority.check_session(&session).map_err(refused)?;
        if !selection.valid() {
            return Err(WalletError::RecoveryGuarded);
        }
        let state = Arc::new(Mutex::new(CacheState::default()));
        let weak = Arc::downgrade(&state);
        let on_revoke: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            if let Some(state) = weak.upgrade()
                && let Ok(mut state) = state.lock()
            {
                state.successful = None;
                state.latest = Some(BalanceAcquisition::Refused);
                state.retained = None;
            }
        });
        authority.on_revoke(on_revoke.clone()).map_err(refused)?;
        Ok(Self {
            authority,
            session,
            token,
            account,
            wallet,
            context,
            selection,
            client: None,
            state,
            on_revoke,
        })
    }
    fn discard(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.successful = None;
            state.latest = Some(BalanceAcquisition::Refused);
            state.retained = None;
        }
    }
    fn capture_scope(
        &self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
    ) -> Result<()> {
        network.ordinary_balance_cached(&self.token)?;
        self.authority
            .check_session(&self.session)
            .map_err(refused)?;
        if !Arc::ptr_eq(&self.authority, &wallet.authority) {
            return Err(WalletError::RecoveryGuarded);
        }
        let (_, account, source, context) =
            network.ordinary_balance_binding(wallet, session, account)?;
        if account != self.account
            || source != self.wallet
            || context != self.context
            || network.followed_assets()? != self.selection.followed
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    fn capture_matches(
        &self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
    ) -> Result<Id> {
        self.capture_scope(network, wallet, session, account)?;
        if self.state.lock().map_err(refused)?.retained.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        client
            .check_managed_session(&self.authority, &self.session)
            .map_err(refused)?;
        let identity = client.managed_identity().map_err(refused)?;
        if self.client.is_some_and(|original| original != identity) {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(identity)
    }

    /// Move the ordinary managed read within the native owner after the caller
    /// proves a privacy-only successor. Check the captured DATA under the
    /// caller's held private head lease before modifying either cache.
    pub(crate) fn reuse_privacy_snapshot(
        &mut self,
        prior: &mut Self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        validate_cut: impl FnOnce(&AssetSnapshot) -> Result<()>,
    ) -> Result<()> {
        let identity = self.capture_matches(network, wallet, session, account, client)?;
        client
            .check_managed_session(&prior.authority, &prior.session)
            .map_err(refused)?;
        if !Arc::ptr_eq(&self.authority, &prior.authority)
            || prior.client != Some(identity)
            || self.account != prior.account
            || self.wallet != prior.wallet
            || self.context != prior.context
            || self.selection != prior.selection
            || self.selection.detail.is_some()
            || self.selection.issuer_request.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut previous = prior.state.lock().map_err(refused)?;
        if previous.latest != Some(BalanceAcquisition::Succeeded) || previous.retained.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        validate_cut(
            previous
                .successful
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?,
        )?;
        let mut current = self.state.lock().map_err(refused)?;
        current.successful = previous.successful.take();
        current.latest = Some(BalanceAcquisition::Succeeded);
        self.client = Some(identity);
        Ok(())
    }

    /// Explicit bounded read through the selected existing managed client.
    /// Creates no financial original, discovery, signing, proof or reservation.
    pub fn acquire(
        &mut self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
    ) -> Result<()> {
        let result = (|| {
            let identity = self.capture_matches(network, wallet, session, account, client)?;
            wallet.current_chain_observation(session).map_err(refused)?;
            let response = client.assets(self.selection.clone());
            self.capture_matches(network, wallet, session, account, client)?;
            wallet.current_chain_observation(session).map_err(refused)?;
            if let Ok(value) = &response {
                self.authority
                    .chain_trust()
                    .map_err(refused)?
                    .ok_or(WalletError::RecoveryGuarded)?
                    .check_ordinary_cut(&value.balances.cut)
                    .map_err(refused)?;
            }
            self.complete(network, response)?;
            self.client = Some(identity);
            Ok(())
        })();
        if result.is_err() {
            self.discard();
        }
        result
    }
    /// Separately acquired bounded activity for this cache's explicit detail.
    /// Its cursor/coverage describe that page, independently of the balance cut.
    pub fn activity(
        &mut self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        after: Option<String>,
        limit: u16,
    ) -> Result<AssetActivityPage> {
        let result = (|| {
            let asset = self.selection.detail.ok_or(WalletError::RecoveryGuarded)?;
            let identity = self.capture_matches(network, wallet, session, account, client)?;
            wallet.current_chain_observation(session).map_err(refused)?;
            let page = client
                .asset_activity(asset, after, limit)
                .map_err(refused)?;
            self.capture_matches(network, wallet, session, account, client)?;
            wallet.current_chain_observation(session).map_err(refused)?;
            // The callback only moves DATA. Activity never modifies or supplies
            // the coherent balances/registry snapshot held in this cache.
            let page = network.ordinary_balance_publish(&self.token, || page)?;
            self.client = Some(identity);
            Ok(page)
        })();
        if result.is_err() {
            self.discard();
        }
        result
    }
    /// Read this cache's existing asset selection from a stopped ordinary
    /// protected owner. The trusted native host supplies an independent
    /// replay with its selected genesis, signature verifier and signed history.
    /// The result is last verified at the exact retained cut.
    #[allow(clippy::too_many_arguments)]
    pub fn acquire_retained(
        &mut self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        owner: &NativeRetainedActivityOwner<'_>,
        replay: &VerifiedReplay,
    ) -> Result<()> {
        let result = (|| {
            if self.selection.issuer_request.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            let (value, cut, fence) =
                self.read_retained(network, wallet, session, account, owner, replay, |read| {
                    read.assets(owner.genesis(), &self.selection)
                })?;
            if value.owner_checkpoint.as_ref() != Some(&cut) {
                return Err(WalletError::History);
            }
            let _current = crate::protected_setup::current_read_lease(&wallet.directory)?;
            network.publish_activity(&self.token, |_| {
                let _head = fence.lease(&self.authority)?;
                self.install_snapshot(value, Some(fence))
            })?
        })();
        if result.is_err() {
            self.discard();
        }
        result
    }

    /// A bounded exact asset-filtered page, independently acquired and fenced.
    /// The private ActivityItem payload stays in the native presentation path.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn retained_activity(
        &self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        owner: &NativeRetainedActivityOwner<'_>,
        replay: &VerifiedReplay,
        after: Option<String>,
        limit: u16,
    ) -> Result<NativeRetainedAssetActivity> {
        let asset = self.selection.detail.ok_or(WalletError::Request)?;
        let (page, cut, fence) =
            self.read_retained(network, wallet, session, account, owner, replay, |read| {
                read.asset_activity(asset, after, limit)
            })?;
        Ok(NativeRetainedAssetActivity { page, cut, fence })
    }

    #[allow(clippy::too_many_arguments)]
    fn read_retained<T>(
        &self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        owner: &NativeRetainedActivityOwner<'_>,
        replay: &VerifiedReplay,
        read: impl FnOnce(&mut NativeRetainedActivityRead) -> Result<T>,
    ) -> Result<(T, FeeCut, RetainedAssetFence)> {
        if self.client.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.capture_scope(network, wallet, session, account)?;
        owner.check_scope(wallet, session)?;
        let chain_epoch = RetainedAssetFence::chain_epoch(&self.authority)?;
        let keyring = wallet.selected(session)?.financial_keyring();
        let data = owner.with_read(|source| {
            let (context, cut) = source.independent_asset_cut(owner.genesis(), replay)?;
            if context.wallet_id != self.wallet {
                return Err(WalletError::RecoveryGuarded);
            }
            let selection = source.selection_hash();
            let value = read(source)?;
            Ok((
                value,
                cut.clone(),
                RetainedAssetFence {
                    directory: wallet.directory.clone(),
                    keyring,
                    selection,
                    chain_epoch,
                    context,
                    cut,
                },
            ))
        })?;
        self.capture_scope(network, wallet, session, account)?;
        Ok(data)
    }

    /// An internal publication fence for already staged native data. Call
    /// under CURRENT/session/network publication and keep the returned lease
    /// until the outer callback returns.
    pub(crate) fn lease_retained_publication(&self) -> Result<Option<StoppedSelectionLease>> {
        let state = self.state.lock().map_err(refused)?;
        state
            .retained
            .as_ref()
            .map(|fence| fence.lease(&self.authority))
            .transpose()
    }

    /// Join just the publication leases, leaving each observation's cut
    /// separately labeled. If the private head has changed, reacquire the page.
    pub(crate) fn lease_retained_activity_publication(
        &self,
        activity: &NativeRetainedAssetActivity,
    ) -> Result<StoppedSelectionLease> {
        let state = self.state.lock().map_err(refused)?;
        if state.retained.as_ref() != Some(&activity.fence)
            || self.selection.detail != Some(activity.page.asset)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        activity.fence.lease(&self.authority)
    }

    fn accepts(&self, value: &AssetSnapshot, previous: Option<&AssetSnapshot>) -> bool {
        let cut = &value.balances.cut;
        value.valid_for(&self.selection)
            && value.balances.wallet_id == self.wallet
            && cut.cut_id != [0; 32]
            && cut.network == self.context.network
            && cut.config == self.context.configuration
            && cut.profile == self.context.profile
            && cut.genesis == self.context.genesis
            && previous.is_none_or(|old| {
                let previous = &old.balances.cut;
                cut.verified_height >= previous.verified_height
                    && cut.private_generation >= previous.private_generation
                    && cut.public_scan_count >= previous.public_scan_count
                    && (cut.verified_height != previous.verified_height
                        || cut.private_generation != previous.private_generation
                        || (cut.cut_id == previous.cut_id && value.nam_context == old.nam_context))
            })
    }
    fn install_snapshot(
        &self,
        value: AssetSnapshot,
        retained: Option<RetainedAssetFence>,
    ) -> Result<()> {
        let mut state = self.state.lock().map_err(refused)?;
        if !self.accepts(&value, state.successful.as_ref()) {
            state.successful = None;
            state.latest = Some(BalanceAcquisition::Refused);
            state.retained = None;
            return Err(WalletError::RecoveryGuarded);
        }
        state.successful = Some(value);
        state.latest = Some(BalanceAcquisition::Succeeded);
        state.retained = retained;
        Ok(())
    }

    // Shared by actual acquisition and the private producer-to-native DATA
    // fixture; there is no public installation route for constructed values.
    fn complete(
        &self,
        network: &NativeNetwork,
        response: std::result::Result<AssetSnapshot, ClientError>,
    ) -> Result<()> {
        if let Err(error) = network.ordinary_balance_publish(&self.token, || ()) {
            self.discard();
            return Err(error);
        }
        match response {
            Ok(value) => self
                .authority
                .publish_session(&self.session, || self.install_snapshot(value, None))
                .map_err(refused)?,
            Err(ClientError::Io | ClientError::Busy | ClientError::Deferred) => self
                .authority
                .publish_session(&self.session, || {
                    let mut state = self.state.lock().map_err(refused)?;
                    state.latest = Some(BalanceAcquisition::TransientUnavailable);
                    Ok(())
                })
                .map_err(refused)?,
            Err(_) => {
                self.discard();
                Err(WalletError::RecoveryGuarded)
            }
        }
    }
    /// RAM-only rendering. Hosts deliver lifecycle events and explicitly publish
    /// before showing values after possible external configuration changes.
    pub fn cached_view(&self, network: &NativeNetwork) -> Result<NativeAssetView> {
        network.ordinary_balance_cached(&self.token)?;
        self.authority
            .publish_session_cached(&self.session, || {
                let state = self.state.lock().map_err(refused)?;
                Ok(NativeAssetView {
                    account: self.account,
                    freshness: if state.successful.is_some() {
                        BalanceFreshness::LastVerifiedAtCut
                    } else {
                        BalanceFreshness::Unavailable
                    },
                    snapshot: state.successful.clone().map(|mut snapshot| {
                        if snapshot.issuer_advice == Some(crate::asset_actions::IssuerActionAdvice::CanOpenExistingReview) {
                            snapshot.issuer_advice = Some(crate::asset_actions::IssuerActionAdvice::RequiresCurrentProtectedOwner);
                        }
                        snapshot
                    }),
                    latest_acquisition: state.latest.unwrap_or(BalanceAcquisition::NotAcquired),
                })
            })
            .map_err(refused)?
    }
    /// RAM-only ordinary renderer DATA. All nested monetary facts, balances and
    /// restrictions follow the installation setting; exact command inputs never
    /// enter this DTO. Use publish_display before external publication.
    pub fn cached_display(
        &self,
        network: &NativeNetwork,
    ) -> Result<crate::native_privacy_display::NativeAssetDisplay> {
        let hide = network.hide_amounts()?;
        Ok(crate::native_privacy_display::NativeAssetDisplay::project(
            self.cached_view(network)?,
            hide,
        ))
    }
    /// Session/CURRENT-checked passive display, never issuer review authority.
    pub fn publish_display<T>(
        &self,
        network: &NativeNetwork,
        publish: impl FnOnce(crate::native_privacy_display::NativeAssetDisplay) -> T,
    ) -> Result<T> {
        self.publish_inner(network, |view, hide| {
            publish(crate::native_privacy_display::NativeAssetDisplay::project(
                view, hide,
            ))
        })
    }
    /// Explicit CURRENT/selection/session publication. The callback must not
    /// reenter native authority; hosts conceal their own copies on Lock.
    pub fn publish<T>(
        &self,
        network: &NativeNetwork,
        publish: impl FnOnce(NativeAssetView) -> T,
    ) -> Result<T> {
        self.publish_inner(network, |view, _| publish(view))
    }

    fn publish_inner<T>(
        &self,
        network: &NativeNetwork,
        publish: impl FnOnce(NativeAssetView, bool) -> T,
    ) -> Result<T> {
        let mut view = self.cached_view(network)?;
        let advice = self
            .state
            .lock()
            .map_err(refused)?
            .successful
            .as_ref()
            .and_then(|v| v.issuer_advice);
        if advice == Some(crate::asset_actions::IssuerActionAdvice::CanOpenExistingReview) {
            let check = (|| {
                self.authority
                    .check_session(&self.session)
                    .map_err(refused)?;
                let chain = self
                    .authority
                    .chain_trust()
                    .map_err(refused)?
                    .ok_or(WalletError::RecoveryGuarded)?;
                let snapshot = view.snapshot.as_mut().ok_or(WalletError::RecoveryGuarded)?;
                chain
                    .check_ordinary_cut(&snapshot.balances.cut)
                    .map_err(refused)?;
                snapshot.issuer_advice = advice;
                Ok(())
            })();
            if let Err(error) = check {
                self.discard();
                return Err(error);
            }
        }
        let result = (|| {
            let directory = self
                .state
                .lock()
                .map_err(refused)?
                .retained
                .as_ref()
                .map(|fence| fence.directory.clone());
            let _current = directory
                .as_deref()
                .map(crate::protected_setup::current_read_lease)
                .transpose()?;
            network.publish_activity(&self.token, |hide| {
                let _head = self.lease_retained_publication()?;
                Ok(publish(view, hide))
            })?
        })();
        match result {
            Ok(value) => Ok(value),
            Err(error) => {
                self.discard();
                Err(error)
            }
        }
    }
}

/// Genuine selected-owner join for the fresh signed S04 read component.
/// The actor invokes the owning collector during public acquisition; no caller
/// constructs its response. Trust is independently selected by the producer.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_connected_asset_publication(
    native: &mut NativeWallet,
    session: &Session,
    account: &AccountRoute,
    network: &NativeNetwork,
    owning: &mut crate::wallet_v2::WalletV2,
    view: &mut cec_abci::incremental::VerifiedIncremental,
    scratch: &std::path::Path,
    trust: crate::native_balances::NativePublicationTrust<'_>,
) -> AssetSnapshot {
    use crate::{
        native_chain_trust::{NativeTrustInput, test_bootstrap_clock},
        runtime_ipc::{self, ResponseStatus, RuntimeResponse, TypedRuntimeCommand, UnixServer},
    };
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        io::Write,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
        sync::atomic::{AtomicU64, Ordering},
        time::Duration,
    };
    let root = scratch.join("native-connected-assets");
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let state = native
        .selected(session)
        .unwrap()
        .directory()
        .join("runtime-client");
    if !state.exists() {
        fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    }
    crate::secret_store::private_dir(&state).unwrap();
    let socket = root.join("read.sock");
    let (channels, inbox) = runtime_ipc::bounded_actor_channels();
    let server =
        UnixServer::bind_authorized(&socket, channels, Some(native.authority.clone())).unwrap();
    let client = native.runtime_client(session, &socket, &state).unwrap();
    // The fresh S04 B03 fixture's admitted token identity is selected explicitly,
    // never discovered from labels or accepted from a renderer response.
    let default_cache = network
        .asset_cache(native, session, account, Some([1; 32]))
        .unwrap();
    assert!(default_cache.selection.issuer_request.is_none());
    let issuer_request = SupplyRequest::Burn {
        admission: crate::WalletAdmissionPolicy::NoExpiration,
        asset_hex: hex::encode([1; 32]),
        amount: 1,
        fee: 0,
    };
    let mut cache = network
        .asset_issuer_cache(native, session, account, issuer_request.clone())
        .unwrap();
    // A genuinely allocated account from another protected custody is not the
    // selected operational owner. No backend/enrollment or monetary action is
    // needed to establish this new factory's account-route refusal.
    let foreign_directory = root.join("foreign-account");
    let foreign_credential = || crate::protected_setup::Credential::Password {
        slot: [151; 16],
        password: b"S04 disposable foreign account",
    };
    let mut foreign_custody = crate::protected_setup::ProtectedSetup::create(
        &foreign_directory,
        [152; 32],
        crate::protected_setup::Protection::Password {
            slot: [151; 16],
            password: b"S04 disposable foreign account",
        },
        [153; 32],
        [154; 32],
        "S04 foreign account refusal",
    )
    .unwrap();
    foreign_custody
        .allocate_initial_catalog(foreign_credential())
        .unwrap();
    let context = account.context();
    let foreign_binding = crate::wallet_accounts::AccountBinding {
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: [155; 32],
            version: 1,
            genesis: context.genesis,
            configuration: context.configuration,
            profile: context.profile,
        },
        context,
    };
    let foreign_account = AccountRoute::authenticate(&foreign_custody, &foreign_binding).unwrap();
    drop(foreign_custody);
    assert!(
        network
            .asset_cache(native, session, &foreign_account, Some([1; 32]))
            .is_err()
    );
    assert!(
        network
            .asset_issuer_cache(native, session, &foreign_account, issuer_request.clone())
            .is_err()
    );
    assert!(
        cache
            .capture_matches(network, native, session, &foreign_account, &client)
            .is_err()
    );
    assert!(
        cache
            .acquire(network, native, session, &foreign_account, &client)
            .is_err()
    );
    assert!(
        inbox.normal.try_recv().is_err(),
        "foreign account reached IPC"
    );
    assert!(native.authority.chain_trust().unwrap().is_none());
    assert!(
        cache
            .acquire(network, native, session, account, &client)
            .is_err()
    );
    assert!(
        inbox.normal.try_recv().is_err(),
        "missing trust must precede IPC"
    );
    assert!(cache.cached_view(network).unwrap().snapshot.is_none());

    // Digest/complete genesis are supplied independently before this candidate
    // pin is opened. The COMPONENT clock is the existing bounded fixture seam.
    let expected_pin = Sha256::digest(trust.pin_bytes).into();
    let pin_path = root.join("independent-pin.json");
    let mut pin = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&pin_path)
        .unwrap();
    pin.write_all(trust.pin_bytes).unwrap();
    pin.sync_all().unwrap();
    drop(pin);
    let input = NativeTrustInput::new(
        expected_pin,
        "S04 offline producer transcript selected before native pin decoding".into(),
        pin_path,
        trust.helper.to_owned(),
        trust.engine.to_owned(),
        trust.blocks.to_owned(),
        root.join("chain-continuity"),
        cec_abci::client_trust::GuardMode::Create,
    )
    .unwrap();
    let collector_genesis = trust.genesis.clone();
    let owning_genesis = trust.genesis.ledger().clone();
    test_bootstrap_clock(trust.evaluated_at, || {
        native
            .provision_chain_trust(session, trust.genesis, &input, trust.deadline)
            .unwrap();
    });
    native.current_chain_observation(session).unwrap();
    let generation = owning.store.generation();
    let selected = view.selection_hash();
    let before = owning.store.work();
    let status_before = owning.runtime_status().unwrap().0;
    let financial_records = || {
        let mut records: Vec<_> = fs::read_dir(&state)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        records.sort();
        records
    };
    let records_before = financial_records();
    let calls = AtomicU64::new(0);
    let normal = inbox.normal;
    let (original, normal) = std::thread::scope(|scope| {
        let calls = &calls;
        let owning = &mut *owning;
        let view = &mut *view;
        let issuer_request = &issuer_request;
        let peer = scope.spawn(move || {
            let request = normal.recv_timeout(Duration::from_secs(5)).unwrap();
            let TypedRuntimeCommand::Assets { selection } = &request.command else {
                panic!("expected bounded asset read");
            };
            assert_eq!(selection.detail, Some([1; 32]));
            assert!(selection.issuer_request.as_ref() == Some(issuer_request));
            calls.fetch_add(1, Ordering::AcqRel);
            let value = owning
                .assets(view, Some(collector_genesis.ledger()), selection)
                .unwrap();
            let mut response = RuntimeResponse::new(ResponseStatus::Observed);
            response.assets = Some(value.clone());
            assert!(response.valid_for(&request.command));
            request.reply.send(response).unwrap();
            (value, normal)
        });
        let acquisition_started = std::time::Instant::now();
        let acquired = cache.acquire(network, native, session, account, &client);
        let acquisition_seconds = acquisition_started.elapsed().as_secs_f64();
        let (original, normal) = peer.join().unwrap();
        acquired.unwrap();
        eprintln!("S04_PUBLIC_ASSET_ACQUIRE_PASS seconds={acquisition_seconds:.9}");
        let published = cache.publish(network, |snapshot| snapshot).unwrap();
        assert_eq!(published.snapshot.as_ref().unwrap(), &original);
        assert!(matches!(
            published.snapshot.as_ref().unwrap().issuer_advice,
            Some(crate::asset_actions::IssuerActionAdvice::CanOpenExistingReview)
        ));
        assert_eq!(published.freshness, BalanceFreshness::LastVerifiedAtCut);
        assert_eq!(published.latest_acquisition, BalanceAcquisition::Succeeded);
        (original, normal)
    });
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert!(normal.try_recv().is_err());
    assert!(inbox.control.try_recv().is_err());
    assert!(inbox.emergency.try_recv().is_err());
    assert_eq!(
        owning.store.generation(),
        generation,
        "read changed private state"
    );
    assert_eq!(
        view.selection_hash(),
        selected,
        "read changed selected history"
    );
    let after = owning.store.work();
    assert_eq!(after.objects_written, before.objects_written);
    assert_eq!(after.ciphertext_written, before.ciphertext_written);
    assert_eq!(after.encryption_calls, before.encryption_calls);
    assert_eq!(after.syncs, before.syncs);
    let status_after = owning.runtime_status().unwrap().0;
    assert_eq!(status_after.active_ordinary, status_before.active_ordinary);
    assert_eq!(status_after.operation_count, status_before.operation_count);
    assert_eq!(status_after.receipt_count, status_before.receipt_count);
    assert_eq!(status_after.intent_count, status_before.intent_count);
    assert_eq!(
        financial_records(),
        records_before,
        "read retained a financial command"
    );

    let checks = Arc::new(AtomicU64::new(0));
    native
        .authority
        .count_configuration_checks(checks.clone())
        .unwrap();
    let reads = owning.store.work();
    let mut cached_expected = original.clone();
    cached_expected.issuer_advice =
        Some(crate::asset_actions::IssuerActionAdvice::RequiresCurrentProtectedOwner);
    let cached_started = std::time::Instant::now();
    for _ in 0..32 {
        let snapshot = cache.cached_view(network).unwrap();
        assert_eq!(snapshot.snapshot.as_ref().unwrap(), &cached_expected);
    }
    eprintln!(
        "S04_CACHED_ASSET_VIEWS_PASS count=32 seconds={:.9}",
        cached_started.elapsed().as_secs_f64()
    );
    assert_eq!(
        checks.load(Ordering::Acquire),
        0,
        "cached view sampled CURRENT"
    );
    assert_eq!(
        calls.load(Ordering::Acquire),
        1,
        "cached view called collector"
    );
    let cached = owning.store.work();
    assert_eq!(cached.objects_read, reads.objects_read);
    assert_eq!(cached.ciphertext_read, reads.ciphertext_read);
    cache.publish(network, |_| ()).unwrap();
    assert!(checks.load(Ordering::Acquire) > 0);

    // Exercise the public guarded Activity adapter independently of the balance
    // cut. This empty production codec page is transport evidence only; it does
    // not claim complete owner history or derive a balance from Activity.
    let (page, normal) = std::thread::scope(|scope| {
        let peer = scope.spawn(move || {
            let request = normal.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(matches!(
                &request.command,
                TypedRuntimeCommand::ContactPayment {
                    operation: crate::pndr_api::Command::Activity {
                        after: None,
                        limit: 1
                    }
                }
            ));
            let mut response = RuntimeResponse::new(ResponseStatus::Observed);
            response.contact_payment = Some(crate::pndr_api::Response::Activity {
                items: vec![],
                next_after: None,
            });
            assert!(response.valid_for(&request.command));
            request.reply.send(response).unwrap();
            normal
        });
        let page = cache
            .activity(network, native, session, account, &client, None, 1)
            .unwrap();
        (page, peer.join().unwrap())
    });
    assert_eq!(page.asset, [1; 32]);
    assert!(page.items.is_empty());
    assert_eq!(page.scanned_items, 0);
    assert_eq!(
        cache.cached_view(network).unwrap().snapshot.as_ref(),
        Some(&cached_expected)
    );
    assert_eq!(financial_records(), records_before);

    let chain = native.authority.chain_trust().unwrap().unwrap();
    let mut foreign_cut = original.balances.cut.clone();
    foreign_cut.network[0] ^= 1;
    assert!(chain.check_ordinary_cut(&foreign_cut).is_err());
    let expired = cec_core::block_context::ConsensusTime {
        seconds: trust
            .evaluated_at
            .seconds
            .checked_add(cec_abci::client_trust::TRUST_SECONDS + 1)
            .unwrap(),
        nanos: trust.evaluated_at.nanos,
    };
    chain.set_test_time(Some(expired)).unwrap();
    assert!(native.current_chain_observation(session).is_err());
    assert!(
        cache.publish(network, |_| ()).is_err(),
        "stale trust cannot publish a review hook"
    );
    assert!(
        cache
            .acquire(network, native, session, account, &client)
            .is_err()
    );
    assert!(cache.cached_view(network).unwrap().snapshot.is_none());
    assert_eq!(
        calls.load(Ordering::Acquire),
        1,
        "stale trust reached collector"
    );
    assert!(normal.try_recv().is_err(), "stale trust must precede IPC");
    drop(client);
    drop(server);
    original
}

/// Method-only producer-to-native DATA join. The supplied value is the exact
/// owning collector output; this fixture does not establish operational account
/// admission, current-chain trust or successful public acquisition.
#[cfg(test)]
pub(crate) fn verify_asset_publication_data(
    value: AssetSnapshot,
    expected_wallet: Id,
    expected_context: AccountContext,
    scratch: &std::path::Path,
) {
    use crate::{
        native_network::{InstalledNetwork, NetworkConfiguration, NetworkKind, ReleaseDefault},
        protected_setup::{Credential, ProtectedSetup, Protection},
        runtime_ipc::{self, ResponseStatus, RuntimeResponse, TypedRuntimeCommand, UnixServer},
    };
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        sync::atomic::{AtomicU64, Ordering},
        time::Duration,
    };
    assert!(value.valid());
    let root = scratch.join("native-asset-publication");
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let directory = root.join("custody");
    let vault = [71; 32];
    let slot = [72; 16];
    let credential = || Credential::Password {
        slot,
        password: b"S04 disposable native publication",
    };
    let mut custody = ProtectedSetup::create(
        &directory,
        vault,
        Protection::Password {
            slot,
            password: b"S04 disposable native publication",
        },
        [73; 32],
        [74; 32],
        "S04 asset publication component",
    )
    .unwrap();
    custody.allocate_initial_catalog(credential()).unwrap();
    let mut alternate = expected_context;
    alternate.network[0] ^= 1;
    let configuration = || {
        NetworkConfiguration::new(
            vec![
                InstalledNetwork {
                    id: [1; 32],
                    label: "S04 fixture cut".into(),
                    context: expected_context,
                    kind: NetworkKind::Mainnet,
                    enabled: true,
                    release_qualified: true,
                },
                InstalledNetwork {
                    id: [2; 32],
                    label: "S04 alternate selection".into(),
                    context: alternate,
                    kind: NetworkKind::Testnet,
                    enabled: true,
                    release_qualified: true,
                },
            ],
            ReleaseDefault::Production { mainnet: [1; 32] },
        )
        .unwrap()
    };
    let key = custody.exchange_record_key().unwrap();
    let mut network = NativeNetwork::open(&mut custody, credential(), configuration()).unwrap();
    drop(custody);
    let (mut wallet, session) =
        NativeWallet::open_methods(&directory, vault, credential()).unwrap();
    network.attach_native(&wallet, &session).unwrap();
    // Provision precisely the producer's local preference selection. This is
    // protected metadata only, separately from the financial read below.
    for (index, asset) in value.selection.followed.iter().enumerate() {
        let mut operation = [75; 32];
        operation[..8].copy_from_slice(&(index as u64).to_le_bytes());
        network
            .set_asset_follow(&network.token().unwrap(), operation, *asset, true)
            .unwrap();
    }
    let selection = value.selection.clone();
    let bind = |network: &NativeNetwork| {
        NativeAssetCache::bound(
            wallet.authority.clone(),
            session.clone(),
            network.token().unwrap(),
            expected_wallet,
            expected_wallet,
            expected_context,
            selection.clone(),
        )
        .unwrap()
    };
    let cache = bind(&network);
    // Repeated context/detail visits must release their revocation hooks.
    for _ in 0..64 {
        drop(bind(&network));
    }
    let socket = root.join("read.sock");
    let state_directory = directory.join("client");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&state_directory)
        .unwrap();
    let (channels, inbox) = runtime_ipc::bounded_actor_channels();
    let server =
        UnixServer::bind_authorized(&socket, channels, Some(wallet.authority.clone())).unwrap();
    let client = RuntimeClient::open_protected_managed(
        &socket,
        &state_directory,
        key,
        wallet.authority.clone(),
        session.clone(),
    )
    .unwrap();
    client
        .check_managed_session(&wallet.authority, &session)
        .unwrap();
    let original = value.clone();
    let peer = std::thread::spawn(move || {
        let request = inbox.normal.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(
            &request.command,
            TypedRuntimeCommand::Assets { selection } if selection == &value.selection
        ));
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.assets = Some(value);
        assert!(response.valid_for(&request.command));
        request.reply.send(response).unwrap();
        inbox
    });
    let response = client.assets(original.selection.clone());
    let inbox = peer.join().unwrap();
    cache.complete(&network, response).unwrap();
    let view = cache.publish(&network, |view| view).unwrap();
    assert_eq!(view.snapshot.as_ref().unwrap(), &original);
    assert_eq!(view.freshness, BalanceFreshness::LastVerifiedAtCut);
    assert_eq!(view.latest_acquisition, BalanceAcquisition::Succeeded);
    let polls = Arc::new(AtomicU64::new(0));
    wallet
        .authority
        .count_configuration_checks(polls.clone())
        .unwrap();
    for _ in 0..32 {
        let view = cache.cached_view(&network).unwrap();
        assert_eq!(view.snapshot.as_ref().unwrap(), &original);
    }
    assert_eq!(
        polls.load(Ordering::Acquire),
        0,
        "cached view polled CURRENT"
    );
    assert!(
        inbox.normal.try_recv().is_err(),
        "cached view called collector"
    );
    assert!(inbox.control.try_recv().is_err());
    assert!(inbox.emergency.try_recv().is_err());
    cache.publish(&network, |_| ()).unwrap();
    assert!(polls.load(Ordering::Acquire) > 0);
    cache
        .complete(&network, Err(ClientError::Deferred))
        .unwrap();
    let view = cache.cached_view(&network).unwrap();
    assert_eq!(view.snapshot.as_ref().unwrap(), &original);
    assert_eq!(
        view.latest_acquisition,
        BalanceAcquisition::TransientUnavailable
    );

    let mut foreign = original.clone();
    foreign.balances.wallet_id[0] ^= 1;
    assert!(cache.complete(&network, Ok(foreign)).is_err());
    assert!(cache.cached_view(&network).unwrap().snapshot.is_none());
    cache.complete(&network, Ok(original.clone())).unwrap();
    let mut changed = original.clone();
    changed.balances.cut.cut_id[0] ^= 1;
    assert!(cache.complete(&network, Ok(changed)).is_err());
    assert!(cache.cached_view(&network).unwrap().snapshot.is_none());
    cache.complete(&network, Ok(original.clone())).unwrap();
    let mut foreign_context = original.clone();
    foreign_context.balances.cut.network[0] ^= 1;
    assert!(cache.complete(&network, Ok(foreign_context)).is_err());
    cache.complete(&network, Ok(original.clone())).unwrap();
    let mut foreign_detail = original.clone();
    foreign_detail.selection.detail = Some([76; 32]);
    if foreign_detail.selection.detail == original.selection.detail {
        foreign_detail.selection.detail = None;
    }
    assert!(cache.complete(&network, Ok(foreign_detail)).is_err());
    cache.complete(&network, Ok(original.clone())).unwrap();
    let mut foreign_request = original.clone();
    foreign_request.selection.issuer_request = if original.selection.issuer_request.is_some() {
        None
    } else {
        Some(SupplyRequest::Burn {
            admission: crate::WalletAdmissionPolicy::NoExpiration,
            asset_hex: hex::encode([1; 32]),
            amount: 1,
            fee: 0,
        })
    };
    assert!(cache.complete(&network, Ok(foreign_request)).is_err());
    cache.complete(&network, Ok(original.clone())).unwrap();

    // A follow A→B→A revision cannot restore an older result even though its
    // final list and selected context are byte-for-byte equal again.
    let toggled_asset = original
        .selection
        .followed
        .first()
        .copied()
        .unwrap_or([77; 32]);
    let followed = !original.selection.followed.is_empty();
    network
        .set_asset_follow(
            &network.token().unwrap(),
            [78; 32],
            toggled_asset,
            !followed,
        )
        .unwrap();
    network
        .set_asset_follow(&network.token().unwrap(), [79; 32], toggled_asset, followed)
        .unwrap();
    assert!(cache.complete(&network, Ok(original.clone())).is_err());
    assert!(cache.cached_view(&network).is_err());
    let selected = bind(&network);
    selected.complete(&network, Ok(original.clone())).unwrap();
    network.enable_testnet([80; 32], true).unwrap();
    network.select([81; 32], [2; 32]).unwrap();
    network.select([82; 32], [1; 32]).unwrap();
    assert!(selected.complete(&network, Ok(original.clone())).is_err());
    assert!(selected.cached_view(&network).is_err());

    let latest = bind(&network);
    latest.complete(&network, Ok(original.clone())).unwrap();
    let mut external =
        NativeNetwork::open_saved(&directory, vault, credential(), configuration(), None).unwrap();
    external.attach_native(&wallet, &session).unwrap();
    external.select([83; 32], [2; 32]).unwrap();
    external.select([84; 32], [1; 32]).unwrap();
    assert!(
        latest.cached_view(&network).is_ok(),
        "cache watches no external files"
    );
    assert!(latest.publish(&network, |_| ()).is_err());
    assert!(latest.cached_view(&network).unwrap().snapshot.is_none());
    let locked = bind(&external);
    locked.complete(&external, Ok(original.clone())).unwrap();
    wallet
        .lifecycle_handle()
        .notify(crate::native_session::LifecycleEvent::ScreenLock)
        .unwrap();
    assert!(locked.complete(&external, Ok(original)).is_err());
    assert!(locked.cached_view(&external).is_err());
    assert!(locked.state.lock().unwrap().successful.is_none());
    wallet.finish_pending_cleanup().unwrap();
    drop(client);
    drop(server);
}

// DATA-only test adapter: never an owner/chain/provider acquisition claim.
#[cfg(test)]
pub(crate) fn privacy_display_data_cache(
    wallet: &NativeWallet,
    session: &Session,
    network: &NativeNetwork,
    value: AssetSnapshot,
) -> Result<NativeAssetCache> {
    let context = AccountContext {
        network: value.balances.cut.network,
        configuration: value.balances.cut.config,
        profile: value.balances.cut.profile,
        genesis: value.balances.cut.genesis,
    };
    let cache = NativeAssetCache::bound(
        wallet.authority.clone(),
        session.clone(),
        network.token()?,
        value.balances.wallet_id,
        value.balances.wallet_id,
        context,
        value.selection.clone(),
    )?;
    cache.complete(network, Ok(value))?;
    Ok(cache)
}
#[cfg(test)]
impl NativeAssetCache {
    pub(crate) fn privacy_display_data_cleared(&self) -> bool {
        self.state.lock().unwrap().successful.is_none()
    }
    pub(crate) fn privacy_display_late_data(
        &self,
        network: &NativeNetwork,
        value: AssetSnapshot,
    ) -> Result<()> {
        self.complete(network, Ok(value))
    }
}
