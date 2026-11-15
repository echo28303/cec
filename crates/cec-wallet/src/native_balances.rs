//! Session-bound, display-only ordinary balance cache. Acquisitions use the
//! selected managed client; cached rendering performs no external I/O.
use crate::{
    Id, Result, WalletError,
    interactive_authority::{InteractiveAuthority, Session},
    native_network::{AccountRoute, NativeNetwork, ViewToken},
    native_session::NativeWallet,
    ordinary_balances::{
        OrdinaryAssetBalance, OrdinaryBalanceCut, OrdinaryBalances, OrdinaryCoverage,
    },
    runtime_client::{ClientError, RuntimeClient},
    wallet_accounts::AccountContext,
};
use std::sync::{Arc, Mutex};

/// These are observations of the latest explicit acquisition, never permissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BalanceAcquisition {
    NotAcquired,
    Succeeded,
    TransientUnavailable,
    Refused,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BalanceFreshness {
    Unavailable,
    LastVerifiedAtCut,
}
/// All cached values are last verified at this original cut. They never claim
/// completion at an unsigned tip, whole-wallet coverage, or spend authority.
#[derive(Clone)]
pub struct OrdinaryBalanceView {
    pub account: Id,
    pub freshness: BalanceFreshness,
    pub cut: Option<OrdinaryBalanceCut>,
    pub assets: Option<Vec<OrdinaryAssetBalance>>,
    pub coverage: Option<OrdinaryCoverage>,
    pub latest_acquisition: BalanceAcquisition,
}
#[derive(Default)]
struct CacheState {
    successful: Option<OrdinaryBalances>,
    latest: Option<BalanceAcquisition>,
}
/// Opaque native RAM owner. There is deliberately no deserialize, public result
/// setter, or conversion into financial command/authorization types.
pub struct OrdinaryBalanceCache {
    authority: Arc<InteractiveAuthority>,
    session: Session,
    token: ViewToken,
    account: Id,
    wallet: Id,
    context: AccountContext,
    client: Option<Id>,
    state: Arc<Mutex<CacheState>>,
}
fn refused<T>(_: T) -> WalletError {
    WalletError::RecoveryGuarded
}
impl NativeNetwork {
    /// Requires the actual operational selected owner, not just local metadata
    /// custody. The originating native session and view generation remain fixed.
    pub fn ordinary_balance_cache(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
    ) -> Result<OrdinaryBalanceCache> {
        let (token, account, source, context) =
            self.ordinary_balance_binding(wallet, session, account)?;
        OrdinaryBalanceCache::bound(
            wallet.authority.clone(),
            session.clone(),
            token,
            account,
            source,
            context,
        )
    }
}
impl OrdinaryBalanceCache {
    fn bound(
        authority: Arc<InteractiveAuthority>,
        session: Session,
        token: ViewToken,
        account: Id,
        wallet: Id,
        context: AccountContext,
    ) -> Result<Self> {
        authority.check_session(&session).map_err(refused)?;
        let state = Arc::new(Mutex::new(CacheState::default()));
        let weak = Arc::downgrade(&state);
        authority
            .on_revoke(Arc::new(move || {
                if let Some(state) = weak.upgrade() {
                    if let Ok(mut state) = state.lock() {
                        state.successful = None;
                        state.latest = Some(BalanceAcquisition::Refused);
                    }
                }
            }))
            .map_err(refused)?;
        Ok(Self {
            authority,
            session,
            token,
            account,
            wallet,
            context,
            client: None,
            state,
        })
    }
    fn discard(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.successful = None;
            state.latest = Some(BalanceAcquisition::Refused);
        }
    }
    fn capture_matches(
        &self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
    ) -> Result<Id> {
        network.ordinary_balance_cached(&self.token)?;
        self.authority
            .check_session(&self.session)
            .map_err(refused)?;
        if !Arc::ptr_eq(&self.authority, &wallet.authority) {
            return Err(WalletError::RecoveryGuarded);
        }
        let (_, account, source, context) =
            network.ordinary_balance_binding(wallet, session, account)?;
        if account != self.account || source != self.wallet || context != self.context {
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
    /// Explicit bounded read only. No provider/discovery, actor startup, financial
    /// original, fresh signing authority or reservation release is created here.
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
            // Missing or stale independently provisioned trust is a refusal.
            wallet.current_chain_observation(session).map_err(refused)?;
            let response = client.ordinary_balances();
            self.capture_matches(network, wallet, session, account, client)?;
            wallet.current_chain_observation(session).map_err(refused)?;
            if let Ok(value) = &response {
                self.authority
                    .chain_trust()
                    .map_err(refused)?
                    .ok_or(WalletError::RecoveryGuarded)?
                    .check_ordinary_cut(&value.cut)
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
    fn accepts(&self, value: &OrdinaryBalances, previous: Option<&OrdinaryBalances>) -> bool {
        let cut = &value.cut;
        value.valid()
            && value.wallet_id == self.wallet
            && cut.cut_id != [0; 32]
            && cut.network == self.context.network
            && cut.config == self.context.configuration
            && cut.profile == self.context.profile
            && cut.genesis == self.context.genesis
            && cut.private_scan_height <= cut.verified_height
            && previous.is_none_or(|old| {
                cut.verified_height >= old.cut.verified_height
                    && cut.private_generation >= old.cut.private_generation
                    && cut.public_scan_count >= old.cut.public_scan_count
                    && (cut.verified_height != old.cut.verified_height
                        || cut.private_generation != old.cut.private_generation
                        || cut.cut_id == old.cut.cut_id)
            })
    }
    // The same completion gate is used by actual managed acquisition and the
    // private owning fixture; no caller can submit renderer-asserted money.
    fn complete(
        &self,
        network: &NativeNetwork,
        response: std::result::Result<OrdinaryBalances, ClientError>,
    ) -> Result<()> {
        if let Err(error) = network.ordinary_balance_publish(&self.token, || ()) {
            self.discard();
            return Err(error);
        }
        match response {
            Ok(value) => self
                .authority
                .publish_session(&self.session, || {
                    let mut state = self.state.lock().map_err(refused)?;
                    if !self.accepts(&value, state.successful.as_ref()) {
                        state.successful = None;
                        state.latest = Some(BalanceAcquisition::Refused);
                        return Err(WalletError::RecoveryGuarded);
                    }
                    state.successful = Some(value);
                    state.latest = Some(BalanceAcquisition::Succeeded);
                    Ok(())
                })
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
    /// I/O-free rendering. The trusted host must deliver lifecycle events and
    /// use publish before showing these private values after external changes.
    pub fn cached_view(&self, network: &NativeNetwork) -> Result<OrdinaryBalanceView> {
        network.ordinary_balance_cached(&self.token)?;
        self.authority
            .publish_session_cached(&self.session, || {
                let state = self.state.lock().map_err(refused)?;
                Ok(OrdinaryBalanceView {
                    account: self.account,
                    freshness: if state.successful.is_some() {
                        BalanceFreshness::LastVerifiedAtCut
                    } else {
                        BalanceFreshness::Unavailable
                    },
                    cut: state.successful.as_ref().map(|v| v.cut.clone()),
                    assets: state.successful.as_ref().map(|v| v.assets.clone()),
                    coverage: state.successful.as_ref().map(|v| v.coverage.clone()),
                    latest_acquisition: state.latest.unwrap_or(BalanceAcquisition::NotAcquired),
                })
            })
            .map_err(refused)?
    }
    /// Explicit CURRENT/selection/session publication boundary. The callback
    /// must not reenter native authority; hosts conceal their copies on Lock.
    pub fn publish<T>(
        &self,
        network: &NativeNetwork,
        publish: impl FnOnce(OrdinaryBalanceView) -> T,
    ) -> Result<T> {
        let view = self.cached_view(network)?;
        match network.ordinary_balance_publish(&self.token, || publish(view)) {
            Ok(value) => Ok(value),
            Err(error) => {
                self.discard();
                Err(error)
            }
        }
    }
}

/// Independent producer-to-native fixture inputs, never a renderer surface.
#[cfg(test)]
pub(crate) struct NativePublicationTrust<'a> {
    pub genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
    pub helper: &'a std::path::Path,
    pub engine: &'a std::path::Path,
    pub blocks: &'a std::path::Path,
    pub pin_bytes: &'a [u8],
    pub evaluated_at: cec_core::block_context::ConsensusTime,
    pub deadline: std::time::Instant,
}

/// Offline test-only join. The fixture supplies independently known wallet and
/// context expectations, and a genuine collector result. Local method custody
/// and the managed typed socket path are real. Chain trust uses the production
/// verifier with the existing test-only native clock and independently selected
/// producer pin. Operational account selection/factory/full acquire remain
/// unexercised; no live wall-clock freshness is claimed.
#[cfg(test)]
pub(crate) fn verify_owning_publication(
    value: OrdinaryBalances,
    expected_wallet: Id,
    expected_context: AccountContext,
    scratch: &std::path::Path,
    trust: NativePublicationTrust<'_>,
) {
    verify_publication_data(
        value,
        expected_wallet,
        expected_context,
        scratch,
        Some(trust),
    );
}

// Shared private test mechanism. None exercises only transport/cache DATA;
// it never qualifies owner admission, current trust, or public acquire.
#[cfg(test)]
fn verify_publication_data(
    value: OrdinaryBalances,
    expected_wallet: Id,
    expected_context: AccountContext,
    scratch: &std::path::Path,
    trust: Option<NativePublicationTrust<'_>>,
) {
    use crate::{
        native_chain_trust::{NativeTrustInput, test_bootstrap_clock},
        native_network::{InstalledNetwork, NetworkConfiguration, NetworkKind, ReleaseDefault},
        protected_setup::{Credential, ProtectedSetup, Protection},
        runtime_ipc::{self, ResponseStatus, RuntimeResponse, TypedRuntimeCommand, UnixServer},
    };
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        io::Write,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
        time::Duration,
    };
    let root = scratch.join("native-publication");
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let directory = root.join("custody");
    let vault = [61; 32];
    let slot = [62; 16];
    let credential = || Credential::Password {
        slot,
        password: b"S02 disposable native publication",
    };
    let mut custody = ProtectedSetup::create(
        &directory,
        vault,
        Protection::Password {
            slot,
            password: b"S02 disposable native publication",
        },
        [63; 32],
        [64; 32],
        "S02 publication component",
    )
    .unwrap();
    custody.allocate_initial_catalog(credential()).unwrap();
    // Exact full-acquire qualification blocker: fresh authorized scratch is not
    // an admitted operational-worker root. This refusal precedes executable
    // lookup, so no historical authority or worker process is touched.
    let operational_root = directory.join("account");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&operational_root)
        .unwrap();
    assert!(matches!(
        crate::wallet_store::pndr_recovery::PinnedArchiveWorker::pin_protected(
            &root.join("absent-worker"),
            [0; 32],
            &operational_root
        ),
        Err(WalletError::Permissions)
    ));
    let mut alternate = expected_context;
    alternate.network[0] ^= 1;
    let configuration = || {
        NetworkConfiguration::new(
            vec![
                InstalledNetwork {
                    id: [1; 32],
                    label: "S02 fixture cut".into(),
                    context: expected_context,
                    kind: NetworkKind::Mainnet,
                    enabled: true,
                    release_qualified: true,
                },
                InstalledNetwork {
                    id: [2; 32],
                    label: "S02 alternate selection".into(),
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
    // The expectation is selected from the fixture's independently retained
    // producer channel before the candidate pin file is decoded by the host.
    let has_trust = trust.is_some();
    if let Some(trust) = trust {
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
            "S02 offline producer transcript selected before native pin decoding".into(),
            pin_path,
            trust.helper.to_owned(),
            trust.engine.to_owned(),
            trust.blocks.to_owned(),
            root.join("chain-continuity"),
            cec_abci::client_trust::GuardMode::Create,
        )
        .unwrap();
        test_bootstrap_clock(trust.evaluated_at, || {
            wallet
                .provision_chain_trust(&session, trust.genesis, &input, trust.deadline)
                .unwrap();
        });
        wallet.current_chain_observation(&session).unwrap();
    }
    let token = network.token().unwrap();
    let cache = OrdinaryBalanceCache::bound(
        wallet.authority.clone(),
        session.clone(),
        token,
        expected_wallet,
        expected_wallet,
        expected_context,
    )
    .unwrap();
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
    let original = value.clone();
    let peer = std::thread::spawn(move || {
        let request = inbox.normal.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(
            request.command,
            TypedRuntimeCommand::OrdinaryBalances
        ));
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.ordinary_balances = Some(value);
        assert!(response.valid_for(&request.command));
        request.reply.send(response).unwrap();
    });
    let response = client.ordinary_balances();
    peer.join().unwrap();
    if has_trust {
        wallet.current_chain_observation(&session).unwrap();
        let chain = wallet.authority.chain_trust().unwrap().unwrap();
        chain
            .check_ordinary_cut(&response.as_ref().unwrap().cut)
            .unwrap();
        let mut wrong_cut = response.as_ref().unwrap().cut.clone();
        wrong_cut.verified_height -= 1;
        wrong_cut.private_scan_height -= 1;
        assert!(
            chain.check_ordinary_cut(&wrong_cut).is_err(),
            "current native replay must refuse a different verified cut height"
        );
    }
    cache.complete(&network, response).unwrap();
    let view = cache.publish(&network, |view| view).unwrap();
    assert_eq!(view.cut.as_ref().unwrap().cut_id, original.cut.cut_id);
    assert_eq!(view.assets.as_ref().unwrap(), &original.assets);
    assert_eq!(view.freshness, BalanceFreshness::LastVerifiedAtCut);
    let polls = Arc::new(std::sync::atomic::AtomicU64::new(0));
    wallet
        .authority
        .count_configuration_checks(polls.clone())
        .unwrap();
    for _ in 0..32 {
        let view = cache.cached_view(&network).unwrap();
        assert_eq!(view.cut.as_ref().unwrap(), &original.cut);
    }
    assert_eq!(
        polls.load(std::sync::atomic::Ordering::Acquire),
        0,
        "cached rendering must not poll CURRENT or launch owner work"
    );
    cache.publish(&network, |_| ()).unwrap();
    assert!(
        polls.load(std::sync::atomic::Ordering::Acquire) > 0,
        "explicit publication must sample native CURRENT"
    );
    cache
        .complete(&network, Err(ClientError::Deferred))
        .unwrap();
    let view = cache.cached_view(&network).unwrap();
    assert_eq!(
        view.latest_acquisition,
        BalanceAcquisition::TransientUnavailable
    );
    assert_eq!(view.cut.as_ref().unwrap(), &original.cut);
    let mut foreign = original.clone();
    foreign.wallet_id[0] ^= 1;
    assert!(cache.complete(&network, Ok(foreign)).is_err());
    assert!(cache.cached_view(&network).unwrap().assets.is_none());
    cache.complete(&network, Ok(original.clone())).unwrap();
    let mut changed = original.clone();
    changed.cut.cut_id[0] ^= 1;
    assert!(cache.complete(&network, Ok(changed)).is_err());
    assert!(cache.cached_view(&network).unwrap().assets.is_none());
    cache.complete(&network, Ok(original.clone())).unwrap();
    network.enable_testnet([65; 32], true).unwrap();
    network.select([66; 32], [2; 32]).unwrap();
    network.select([67; 32], [1; 32]).unwrap();
    assert!(cache.complete(&network, Ok(original.clone())).is_err());
    assert!(cache.cached_view(&network).is_err());
    let latest = OrdinaryBalanceCache::bound(
        wallet.authority.clone(),
        session.clone(),
        network.token().unwrap(),
        expected_wallet,
        expected_wallet,
        expected_context,
    )
    .unwrap();
    latest.complete(&network, Ok(original.clone())).unwrap();
    let mut external =
        NativeNetwork::open_saved(&directory, vault, credential(), configuration(), None).unwrap();
    external.attach_native(&wallet, &session).unwrap();
    external.select([68; 32], [2; 32]).unwrap();
    external.select([69; 32], [1; 32]).unwrap();
    assert!(
        latest.cached_view(&network).is_ok(),
        "pure cache does not watch external files"
    );
    assert!(
        latest.publish(&network, |_| ()).is_err(),
        "explicit publication must reject an external A→B→A revision"
    );
    assert!(
        latest.cached_view(&network).unwrap().assets.is_none(),
        "a known hard selection contradiction cannot fall back to old values"
    );
    let locked = OrdinaryBalanceCache::bound(
        wallet.authority.clone(),
        session.clone(),
        external.token().unwrap(),
        expected_wallet,
        expected_wallet,
        expected_context,
    )
    .unwrap();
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

#[cfg(test)]
#[test]
#[ignore = "S02 pure DATA/native cache component; primary selects fresh private root and 120s watchdog"]
fn data_native_cache_transport_boundaries() {
    use crate::ordinary_balances::{
        DiscoveryCoverage, OrdinaryAssetBalance, OrdinaryBalanceCut, OrdinaryCoverage,
    };
    use cec_nam::amount::Atomic;
    use std::{fs, os::unix::fs::DirBuilderExt};
    let parent = std::path::PathBuf::from(std::env::var_os("CEC_W11_W15_S02_ROOT").unwrap());
    let root = parent.join("native-data");
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let context = AccountContext {
        network: [11; 32],
        configuration: [12; 32],
        profile: [13; 32],
        genesis: [14; 32],
    };
    let wallet = [15; 32];
    let value = OrdinaryBalances {
        wallet_id: wallet,
        cut: OrdinaryBalanceCut {
            cut_id: [16; 32],
            network: context.network,
            config: context.configuration,
            profile: context.profile,
            genesis: context.genesis,
            verified_height: 7,
            private_scan_height: 7,
            private_generation: 3,
            public_scan_count: 0,
        },
        assets: vec![OrdinaryAssetBalance {
            asset: [0; 32],
            precision: Some(0),
            ordinary_held: Atomic(u64::MAX as u128 + 1).into(),
            reserved_inputs: Atomic(1).into(),
            available_at_cut: Atomic(u64::MAX as u128).into(),
        }],
        coverage: OrdinaryCoverage {
            local_enumeration_complete: true,
            scan_coherent: true,
            enumerated_notes: 2,
            spent_notes: 0,
            retained_delivered: 4,
            retained_reconciled: 3,
            retained_completed: 4,
            discovery: DiscoveryCoverage::Unknown,
            restricted_included: false,
        },
    };
    assert!(value.valid());
    verify_publication_data(value, wallet, context, &root, None);
}
