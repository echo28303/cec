//! Selected remote service calls. Owns one bounded signed-history read, with no
//! default discovery, financial dispatch, provider writes or private inputs.
use super::{
    AccountIdentity, AccountRoute, Id, NativeNetwork, NativeWallet, Result, Session, State,
    ViewToken, WalletError, context_valid, encode, hash, random, require,
};
use crate::{private_network, wallet_accounts::AccountContext};
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_api::{
    Code, Request,
    checkpoints::{self, Decoded, Replay},
    http::{
        post_checkpoint_blocking_challenged_direct_until,
        post_checkpoints_blocking_guarded_private_until,
    },
    private_transport::PrivateTorConfig,
};
pub use cec_core::pndr_private_routes::Binding as HistoryDirectoryBinding;
use cec_core::pndr_private_routes::{self as manifests, RouteRole};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    os::unix::ffi::OsStrExt,
    path::Path,
    time::{Duration, Instant},
};

const MAX_CHOICES: usize = 8;
const MAX_PREFERENCES: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const DIRECT_ENROLLMENT: &[u8] = b"CEC-DIRECT-HISTORY-ENROLLMENT-V1\0";
const DIRECT_RESPONSE: &[u8] = b"CEC-DIRECT-HISTORY-RESPONSE-V1\0";
const DIRECT_ROLE_FIELDS: usize = 32 + 8 + 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServicePurpose {
    PublicHistory,
    Directory,
    ReceivingBundle,
    Delivery,
    Provider,
    Recovery,
    InternalChange,
    Submission,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceTransport {
    Direct,
    TorRequired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceOperation {
    GetCheckpoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceRouteStatus {
    Qualified,
    UnsupportedPurpose,
    NoQualifiedDefault,
    SavedRouteUnavailable,
    RouteExpired,
    TransportUnavailable,
    Verified,
}

/// Safe native display data. Identity is the enrolled public key. This
/// projection never contains endpoint details.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ServiceRouteView {
    pub context: AccountContext,
    pub purpose: ServicePurpose,
    pub transport: ServiceTransport,
    pub operation: Option<ServiceOperation>,
    pub status: ServiceRouteStatus,
    pub selection: Option<Id>,
    pub service_identity: Option<Id>,
    pub original_binding: Option<Id>,
    pub manifest_revision: Option<u64>,
    pub last_verified_height: Option<u64>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ServicePreference {
    account: AccountIdentity,
    transport: ServiceTransport,
    route: Id,
}

impl ServicePreference {
    pub(super) fn new(account: &AccountRoute, transport: ServiceTransport, route: Id) -> Self {
        Self {
            account: account.identity.clone(),
            transport,
            route,
        }
    }

    pub(super) fn intent(&self) -> Result<Id> {
        Ok(hash(&encode(&("service-route-v1", self))?))
    }

    fn matches_owner(&self, custody: Id, owner: Id, context: AccountContext) -> bool {
        self.account.custody == custody
            && self.account.owner == owner
            && self.account.context == context.into()
    }

    pub(super) fn apply(self, state: &mut State) {
        state
            .history_routes
            .retain(|saved| !saved.account.same_source(&self.account));
        state.history_routes.push(self);
    }
}

pub(super) fn validate_preferences(preferences: &[ServicePreference]) -> Result<()> {
    require(preferences.len() <= MAX_PREFERENCES)?;
    for (index, preference) in preferences.iter().enumerate() {
        let account = &preference.account;
        require(
            preference.route != [0; 32]
                && context_valid(account.context.into())
                && [
                    account.custody,
                    account.wallet,
                    account.origin,
                    account.owner,
                    account.allocation,
                ]
                .iter()
                .all(|id| *id != [0; 32])
                && preferences[..index]
                    .iter()
                    .all(|earlier| !earlier.account.same_source(account)),
        )?;
    }
    Ok(())
}

/// Called only on the independently authenticated installation snapshot. Match
/// its actual owner/context even if the host's backend descriptor was replaced.
pub(crate) fn stored_tor_required(
    snapshot_bytes: &[u8],
    custody: Id,
    owner: Id,
    context: AccountContext,
) -> Result<bool> {
    let state = stored_service_state(snapshot_bytes)?;
    Ok(state.history_routes.iter().any(|preference| {
        preference.matches_owner(custody, owner, context)
            && preference.transport == ServiceTransport::TorRequired
    }))
}

/// Scope the live Direct binding to the authenticated route-changing intents.
/// A later selection of the same network or preference has a new operation ID.
#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) fn stored_direct_service_binding(
    snapshot_bytes: &[u8],
    custody: Id,
    owner: Id,
    context: AccountContext,
    last_operation: impl Fn(Id) -> Option<Id>,
) -> Result<Id> {
    let state = stored_service_state(snapshot_bytes)?;
    require(state.selected.context == context.into())?;
    let selection = state.selected.intent()?;
    let mut preferences = Vec::new();
    for preference in state
        .history_routes
        .iter()
        .filter(|preference| preference.matches_owner(custody, owner, context))
    {
        if preference.transport != ServiceTransport::Direct {
            return Err(WalletError::ServiceTransportRequired);
        }
        let intent = preference.intent()?;
        preferences.push((intent, last_operation(intent)));
    }
    Ok(hash(&encode(&(
        "installed-live-direct-v1",
        selection,
        last_operation(selection),
        preferences,
    ))?))
}

fn stored_service_state(snapshot_bytes: &[u8]) -> Result<State> {
    let state: State =
        serde_json::from_slice(snapshot_bytes).map_err(|_| WalletError::RecoveryGuarded)?;
    state.validate()?;
    require(encode(&state)? == snapshot_bytes)?;
    Ok(state)
}

fn context(genesis: &ApplicationGenesis) -> AccountContext {
    let ledger = genesis.ledger();
    let context = ledger.context();
    AccountContext {
        network: context.network,
        configuration: context.config,
        profile: context.profile,
        genesis: ledger.genesis_hash(),
    }
}

enum HistoryTransport {
    Direct {
        address: SocketAddr,
        binding: manifests::Binding,
        signer: VerifyingKey,
        not_before: u64,
        expires_at: u64,
    },
    Tor {
        socks: PrivateTorConfig,
        context: Id,
        route: manifests::Route,
        not_before: u64,
        expires_at: u64,
    },
}

/// A trusted host supplies the original pins through its independently
/// authenticated configuration. No constructor accepts a fetched latest record.
pub struct HistoryRoute {
    context: AccountContext,
    genesis_engine: Id,
    id: Id,
    service: Id,
    original: Id,
    transport: HistoryTransport,
}

impl HistoryRoute {
    /// Provision an originally enrolled direct public-history endpoint. Its
    /// signed record and independent binding/digest come from host trust.
    pub fn direct(
        genesis: &ApplicationGenesis,
        address: SocketAddr,
        binding: manifests::Binding,
        original_enrollment: &[u8],
        expected_enrollment: Id,
    ) -> Result<Self> {
        let context = context(genesis);
        let genesis_engine = genesis.engine_sha256();
        let mut prefix = DIRECT_ENROLLMENT.to_vec();
        append_binding_address(&mut prefix, &binding, address);
        require(
            binding.network == context.network
                && binding.context == private_network::context_identity(genesis)
                && original_enrollment.len() == prefix.len() + DIRECT_ROLE_FIELDS + 64
                && original_enrollment.starts_with(&prefix)
                && hash(original_enrollment) == expected_enrollment,
        )?;
        let (message, signature) = original_enrollment.split_at(original_enrollment.len() - 64);
        let fields = &message[prefix.len()..];
        let service = fields[..32].try_into().map_err(|_| WalletError::Artifact)?;
        let not_before = u64::from_be_bytes(
            fields[32..40]
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        );
        let expires_at =
            u64::from_be_bytes(fields[40..].try_into().map_err(|_| WalletError::Artifact)?);
        Self::direct_enrollment_message(&binding, address, service, not_before, expires_at)?;
        let signature =
            Signature::from_bytes(signature.try_into().map_err(|_| WalletError::Artifact)?);
        checked_key(&binding.directory_key)?
            .verify_strict(message, &signature)
            .map_err(|_| WalletError::Network)?;
        let signer = checked_key(&service)?;
        let now = private_network::now().map_err(|_| WalletError::Network)?;
        require(now >= not_before && now < expires_at)?;
        let id = hash(&encode(&("CEC-HISTORY-DIRECT-V1", expected_enrollment))?);
        Ok(Self {
            context,
            genesis_engine,
            id,
            service,
            original: expected_enrollment,
            transport: HistoryTransport::Direct {
                address,
                binding,
                signer,
                not_before,
                expires_at,
            },
        })
    }

    /// Canonical bytes for the original directory to sign for this fixed role.
    pub fn direct_enrollment_message(
        binding: &manifests::Binding,
        address: SocketAddr,
        service_key: Id,
        not_before: u64,
        expires_at: u64,
    ) -> Result<Vec<u8>> {
        manifests::Trust::new(binding.clone()).map_err(|_| WalletError::Network)?;
        checked_key(&service_key)?;
        require(
            address.port() != 0
                && !address.ip().is_unspecified()
                && !address.ip().is_multicast()
                && expires_at.checked_sub(not_before).is_some_and(|duration| {
                    (1..=manifests::MAX_LIFETIME_SECONDS).contains(&duration)
                }),
        )?;
        let mut message = DIRECT_ENROLLMENT.to_vec();
        append_binding_address(&mut message, binding, address);
        message.extend(service_key);
        message.extend(not_before.to_be_bytes());
        message.extend(expires_at.to_be_bytes());
        Ok(message)
    }

    /// The exact public response transcript signed by the enrolled service.
    pub fn direct_response_message(
        binding: &manifests::Binding,
        enrollment_digest: Id,
        address: SocketAddr,
        height: u64,
        challenge: Id,
        response_body: &[u8],
    ) -> Vec<u8> {
        let mut message = DIRECT_RESPONSE.to_vec();
        append_binding_address(&mut message, binding, address);
        message.extend(enrollment_digest);
        message.extend(height.to_be_bytes());
        message.extend(challenge);
        message.extend(hash(response_body));
        message
    }

    pub fn onion_context(genesis: &ApplicationGenesis) -> Id {
        private_network::context_identity(genesis)
    }

    /// Check the original signed manifest for one enrolled native checkpoint
    /// operation. Other signed roles in the same manifest confer no access here.
    #[allow(clippy::too_many_arguments)]
    pub fn tor_required(
        genesis: &ApplicationGenesis,
        binding: manifests::Binding,
        original_manifest: &[u8],
        expected_original: Id,
        service_key: Id,
        alias: &str,
        socks_socket: &Path,
        connect_timeout: Duration,
    ) -> Result<Self> {
        let context = context(genesis);
        let genesis_engine = genesis.engine_sha256();
        require(
            binding.network == context.network
                && binding.context == Self::onion_context(genesis)
                && connect_timeout >= Duration::from_millis(1)
                && connect_timeout <= Duration::from_secs(120),
        )?;
        let mut trust = manifests::Trust::new(binding.clone()).map_err(|_| WalletError::Network)?;
        let now = private_network::now().map_err(|_| WalletError::Network)?;
        let original = trust
            .verify(original_manifest, now)
            .map_err(|_| WalletError::Network)?;
        let (_, operation) = private_network::operation(&Request::GetCheckpoint { height: 1 })
            .map_err(|_| WalletError::Network)?;
        require(original.manifest().sequence == 1 && original.digest() == expected_original)?;
        let route = original
            .route(
                RouteRole::PublicHistory,
                &service_key,
                alias,
                operation,
                now,
            )
            .map_err(|_| WalletError::Network)?;
        require(
            manifests::onion_identity(&route.onion).map_err(|_| WalletError::Network)?
                == service_key,
        )?;
        let socks = PrivateTorConfig::new(socks_socket, connect_timeout)
            .map_err(|_| WalletError::Network)?;
        let id = hash(&encode(&(
            "CEC-HISTORY-TOR-V1",
            binding.context,
            binding.enrollment,
            binding.directory_key,
            expected_original,
            service_key,
            alias,
            socks_socket.as_os_str().as_bytes(),
            connect_timeout,
        ))?);
        Ok(Self {
            context,
            genesis_engine,
            id,
            service: service_key,
            original: expected_original,
            transport: HistoryTransport::Tor {
                socks,
                context: binding.context,
                route: route.clone(),
                not_before: original.manifest().not_before,
                expires_at: original.manifest().expires_at,
            },
        })
    }

    pub fn id(&self) -> Id {
        self.id
    }

    fn mode(&self) -> ServiceTransport {
        match self.transport {
            HistoryTransport::Direct { .. } => ServiceTransport::Direct,
            HistoryTransport::Tor { .. } => ServiceTransport::TorRequired,
        }
    }

    fn fresh(&self) -> bool {
        let (not_before, expires_at) = match &self.transport {
            HistoryTransport::Direct {
                not_before,
                expires_at,
                ..
            }
            | HistoryTransport::Tor {
                not_before,
                expires_at,
                ..
            } => (*not_before, *expires_at),
        };
        private_network::now().is_ok_and(|now| now >= not_before && now < expires_at)
    }

    fn view(&self) -> ServiceRouteView {
        let status = if !self.fresh() {
            ServiceRouteStatus::RouteExpired
        } else if matches!(&self.transport, HistoryTransport::Tor { socks, .. }
            if socks.check_socket_available().is_err())
        {
            ServiceRouteStatus::TransportUnavailable
        } else {
            ServiceRouteStatus::Qualified
        };
        ServiceRouteView {
            context: self.context,
            purpose: ServicePurpose::PublicHistory,
            transport: self.mode(),
            operation: Some(ServiceOperation::GetCheckpoint),
            status,
            selection: Some(self.id),
            service_identity: Some(self.service),
            original_binding: Some(self.original),
            manifest_revision: Some(1),
            last_verified_height: None,
        }
    }

    fn read(
        &self,
        height: u64,
        deadline: Instant,
        mut guard: impl FnMut() -> cec_api::Result<()>,
    ) -> cec_api::Result<Decoded> {
        let request = Request::GetCheckpoint { height };
        let guard = || {
            if !self.fresh() {
                return Err(Code::Unavailable);
            }
            guard()
        };
        match &self.transport {
            HistoryTransport::Direct {
                address,
                binding,
                signer,
                ..
            } => {
                let challenge = random().map_err(|_| Code::Unavailable)?;
                let response = post_checkpoint_blocking_challenged_direct_until(
                    *address,
                    height,
                    challenge,
                    checkpoints::MAX_BODY,
                    IO_TIMEOUT,
                    deadline,
                    guard,
                )?;
                let message = Self::direct_response_message(
                    binding,
                    self.original,
                    *address,
                    height,
                    challenge,
                    &response.body,
                );
                signer
                    .verify_strict(&message, &Signature::from_bytes(&response.signature))
                    .map_err(|_| Code::InvalidAuthorization)?;
                checkpoints::decode_response(response.body, checkpoints::Operation::Get { height })
            }
            HistoryTransport::Tor {
                socks,
                context,
                route,
                ..
            } => {
                let endpoint = private_network::native_api_endpoint(*context, route, &request)?;
                post_checkpoints_blocking_guarded_private_until(
                    socks,
                    &endpoint,
                    &request,
                    checkpoints::MAX_BODY,
                    IO_TIMEOUT,
                    deadline,
                    guard,
                )
            }
        }
    }
}

fn checked_key(bytes: &Id) -> Result<VerifyingKey> {
    let key = VerifyingKey::from_bytes(bytes).map_err(|_| WalletError::Network)?;
    require(
        !key.is_weak()
            && key.to_edwards().is_torsion_free()
            && key.to_edwards().compress().to_bytes() == *bytes,
    )?;
    Ok(key)
}

fn append_binding_address(
    message: &mut Vec<u8>,
    binding: &manifests::Binding,
    address: SocketAddr,
) {
    for id in [
        binding.network,
        binding.context,
        binding.enrollment,
        binding.directory_key,
    ] {
        message.extend(id);
    }
    match address {
        SocketAddr::V4(address) => {
            message.push(4);
            message.extend(address.ip().octets());
        }
        SocketAddr::V6(address) => {
            message.push(6);
            message.extend(address.ip().octets());
            message.extend(address.flowinfo().to_be_bytes());
            message.extend(address.scope_id().to_be_bytes());
        }
    }
    message.extend(address.port().to_be_bytes());
}

/// Bounded current host configuration. There is no lookup or failover when a
/// saved selection disappears, expires or fails to connect.
pub struct ServiceRoutes {
    identity: Id,
    default_history: Option<HistoryRoute>,
    alternatives: Vec<HistoryRoute>,
}

impl ServiceRoutes {
    pub fn new(
        default_history: Option<HistoryRoute>,
        alternatives: Vec<HistoryRoute>,
    ) -> Result<Self> {
        require(
            default_history
                .as_ref()
                .is_none_or(|route| route.mode() == ServiceTransport::Direct)
                && alternatives.len() <= MAX_CHOICES
                && alternatives.iter().enumerate().all(|(index, route)| {
                    default_history
                        .as_ref()
                        .is_none_or(|default| default.id != route.id)
                        && !alternatives[..index]
                            .iter()
                            .any(|earlier| earlier.id == route.id)
                }),
        )?;
        let identity = hash(&encode(&(
            "native-service-catalog-v1",
            default_history.as_ref().map(HistoryRoute::id),
            alternatives
                .iter()
                .map(HistoryRoute::id)
                .collect::<Vec<_>>(),
        ))?);
        Ok(Self {
            identity,
            default_history,
            alternatives,
        })
    }

    fn route(&self, id: Id) -> Option<&HistoryRoute> {
        self.default_history
            .iter()
            .chain(&self.alternatives)
            .find(|route| route.id == id)
    }
}

/// The exact signed historical checkpoint the selected service may return.
/// Construction requires authenticated replay and its signed successor.
pub struct HistoryCheckpoint {
    context: AccountContext,
    engine: Id,
    height: u64,
    block: Id,
    commit: Id,
    replay: Replay,
}

impl HistoryCheckpoint {
    pub fn authenticate(
        genesis: &ApplicationGenesis,
        replay: &VerifiedReplay,
        helper: &Path,
        engine: &Path,
        blocks: &Path,
        deadline: Instant,
    ) -> Result<Self> {
        let ledger = replay.ledger();
        let tip = replay.tip_evidence().ok_or(WalletError::History)?;
        if ledger.context() != genesis.ledger().context()
            || ledger.genesis_hash() != genesis.ledger().genesis_hash()
            || replay.engine_genesis_sha256() != genesis.engine_sha256()
            || tip.state_hash != ledger.state_hash()
        {
            return Err(WalletError::History);
        }
        replay
            .verify_follow_on_until(genesis, helper, engine, blocks, deadline)
            .map_err(|_| WalletError::History)?;
        Ok(Self {
            context: context(genesis),
            engine: genesis.engine_sha256(),
            height: tip.height,
            block: tip.block_file_sha256,
            commit: tip.commit_file_sha256,
            replay: Replay {
                state_hash: tip.state_hash,
                root: ledger.root(),
                tree_size: ledger.tree_size(),
                engine_block_hash: tip.block_hash,
            },
        })
    }

    fn verify(&self, decoded: Decoded) -> Result<()> {
        let page = decoded.result.map_err(|_| WalletError::Network)?;
        let [checkpoint] = page.checkpoints.as_slice() else {
            return Err(WalletError::History);
        };
        if checkpoint.height != self.height
            || checkpoint.replay != self.replay
            || hash(&checkpoint.block) != self.block
            || hash(&checkpoint.commit) != self.commit
        {
            return Err(WalletError::History);
        }
        Ok(())
    }
}

/// One exact choice shown by the trusted host before an explicit save.
pub struct ServiceRouteChoice {
    token: ViewToken,
    account: Id,
    view: ServiceRouteView,
}

impl ServiceRouteChoice {
    pub fn view(&self) -> &ServiceRouteView {
        &self.view
    }
}

/// Live retained proof of one remote read. Present it only through
/// `publish_service_checkpoint`, which rechecks the selected route and epoch.
pub struct ServiceCheckpoint {
    token: ViewToken,
    account: Id,
    view: ServiceRouteView,
}

impl NativeNetwork {
    /// Attach the independently installed native service catalog once per
    /// network view. Per-request configuration cannot replace its default.
    pub fn bind_service_routes(&mut self, routes: &ServiceRoutes) -> Result<()> {
        self.require_writable()?;
        self.ordinary_balance_sample()?;
        require(self.installed_service_routes.is_none())?;
        self.installed_service_routes = Some(routes.identity);
        Ok(())
    }

    #[cfg(all(
        test,
        feature = "pndr-local-network-candidate",
        feature = "local-fault-tests"
    ))]
    pub(crate) fn selected_snapshot_revision(&self) -> Result<u64> {
        let token = self.token()?;
        let snapshot = self.snapshot.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        self.publish_selected(&token, || snapshot.revision())
    }

    /// Identify the exact operation already written by the stopped selector.
    /// The catalog may since be absent or expired, so recovery checks the
    /// saved intent and exact state transition without choosing another route.
    pub(crate) fn recognize_interrupted_service_selection(
        selected: &[u8],
        candidate: &[u8],
        account: &AccountRoute,
        expected_network: Id,
        intent: Id,
    ) -> Result<bool> {
        let mut before: State =
            serde_json::from_slice(selected).map_err(|_| WalletError::RecoveryGuarded)?;
        let after: State =
            serde_json::from_slice(candidate).map_err(|_| WalletError::RecoveryGuarded)?;
        if let Some(preference) = after.history_routes.last()
            && preference.intent()? == intent
        {
            before.validate()?;
            after.validate()?;
            require(
                encode(&before)? == selected
                    && before.selected.id == expected_network
                    && before.selected.context == account.identity.context
                    && preference.account == account.identity,
            )?;
            preference.clone().apply(&mut before);
            require(encode(&before)? == candidate)?;
            return Ok(true);
        }
        if before.history_routes != after.history_routes {
            return Err(WalletError::PersistenceUncertain);
        }
        Ok(false)
    }

    fn service_preference(&self, account: &AccountIdentity) -> Option<&ServicePreference> {
        self.state
            .history_routes
            .iter()
            .find(|preference| preference.account.same_source(account))
    }

    fn service_policy<'a>(
        &self,
        account: &AccountRoute,
        routes: &'a ServiceRoutes,
        purpose: ServicePurpose,
    ) -> (ServiceRouteView, Option<&'a HistoryRoute>) {
        let preference = self.service_preference(&account.identity);
        let transport = preference.map_or(ServiceTransport::Direct, |saved| saved.transport);
        let (status, selected) = match preference {
            Some(saved) => (
                ServiceRouteStatus::SavedRouteUnavailable,
                routes
                    .route(saved.route)
                    .filter(|route| saved.account == account.identity && route.mode() == transport),
            ),
            None => (
                ServiceRouteStatus::NoQualifiedDefault,
                routes.default_history.as_ref(),
            ),
        };
        if purpose == ServicePurpose::PublicHistory {
            if let Some(route) = selected.filter(|route| route.context == account.context()) {
                let view = route.view();
                return (
                    view,
                    (view.status == ServiceRouteStatus::Qualified).then_some(route),
                );
            }
        }
        (
            ServiceRouteView {
                context: account.context(),
                purpose,
                transport,
                operation: None,
                status: if purpose == ServicePurpose::PublicHistory {
                    status
                } else {
                    ServiceRouteStatus::UnsupportedPurpose
                },
                selection: preference.map(|saved| saved.route),
                service_identity: None,
                original_binding: None,
                manifest_revision: None,
                last_verified_height: None,
            },
            None,
        )
    }

    fn service_scope(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        routes: &ServiceRoutes,
    ) -> Result<(ViewToken, Id)> {
        require(self.installed_service_routes == Some(routes.identity))?;
        wallet.check_account_capability_scope()?;
        let (token, account, _, _) = self.ordinary_balance_binding(wallet, session, account)?;
        Ok((token, account))
    }

    pub fn service_route(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        routes: &ServiceRoutes,
        purpose: ServicePurpose,
    ) -> Result<ServiceRouteView> {
        let (token, _) = self.service_scope(wallet, session, account, routes)?;
        self.publish_selected(&token, || self.service_policy(account, routes, purpose).0)
    }

    pub fn review_service_route(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        routes: &ServiceRoutes,
        id: Id,
    ) -> Result<ServiceRouteChoice> {
        self.require_writable()?;
        let (token, account_id) = self.service_scope(wallet, session, account, routes)?;
        let route = routes.route(id).ok_or(WalletError::Network)?;
        require(route.context == account.context() && route.fresh())?;
        let view = self.publish_selected(&token, || route.view())?;
        require(view.status == ServiceRouteStatus::Qualified)?;
        Ok(ServiceRouteChoice {
            token,
            account: account_id,
            view,
        })
    }

    /// Commit the exact choice after the host obtains deliberate confirmation.
    /// Never rewrites an original provider, route or financial journal.
    pub fn select_service_route(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        routes: &ServiceRoutes,
        operation: Id,
        choice: ServiceRouteChoice,
    ) -> Result<()> {
        let (_, current_account) = self.service_scope(wallet, session, account, routes)?;
        self.token_matches(&choice.token)?;
        let route = routes
            .route(choice.view.selection.ok_or(WalletError::Network)?)
            .ok_or(WalletError::Network)?;
        require(
            current_account == choice.account
                && route.context == account.context()
                && route.view() == choice.view,
        )?;
        let preference = ServicePreference::new(account, route.mode(), route.id);
        let intent = preference.intent()?;
        let mut state = self.state.clone();
        preference.apply(&mut state);
        let result =
            wallet.with_stopped_service_owner(session, || self.update(operation, intent, state));
        if result.is_err() && self.uncertain {
            Err(WalletError::PersistenceUncertain)
        } else {
            result
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn read_service_checkpoint(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        routes: &ServiceRoutes,
        expected: &HistoryCheckpoint,
        deadline: Instant,
    ) -> Result<ServiceCheckpoint> {
        self.read_service_checkpoint_guarded(
            wallet,
            session,
            account,
            routes,
            expected,
            deadline,
            || true,
        )
    }

    /// The trusted host can retire a navigation without blocking on transport.
    /// Check that lease before every transport reentry and after the response.
    #[allow(clippy::too_many_arguments)]
    pub fn read_service_checkpoint_guarded(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        routes: &ServiceRoutes,
        expected: &HistoryCheckpoint,
        deadline: Instant,
        current: impl Fn() -> bool,
    ) -> Result<ServiceCheckpoint> {
        require(current())?;
        let (token, account_id) = self.service_scope(wallet, session, account, routes)?;
        let (mut view, route) = self.service_policy(account, routes, ServicePurpose::PublicHistory);
        let route = route.ok_or(WalletError::Network)?;
        require(route.context == expected.context && route.genesis_engine == expected.engine)?;
        let store = self.store.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let snapshot = self.snapshot.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        // The shared protected lease orders socket admission before any new
        // transport selection. Session Lock and CURRENT checks stay live.
        let lease = store.lease_snapshot(snapshot)?;
        let guard = || {
            wallet
                .authority
                .check_session(session)
                .map_err(|_| Code::LocalAuthRequired)?;
            account.check().map_err(|_| Code::LocalAuthRequired)?;
            self.sample_current().map_err(|_| Code::LocalAuthRequired)?;
            if !current() {
                return Err(Code::LocalAuthRequired);
            }
            Ok(())
        };
        let deadline = deadline.min(Instant::now() + Duration::from_secs(130));
        let decoded = route
            .read(expected.height, deadline, guard)
            .map_err(|code| match code {
                Code::LocalAuthRequired => WalletError::RecoveryGuarded,
                Code::Malformed => WalletError::History,
                _ => WalletError::Network,
            })?;
        require(current())?;
        expected.verify(decoded)?;
        account.check_wallet(wallet, session)?;
        require(Instant::now() < deadline && route.fresh())?;
        drop(lease);
        view.status = ServiceRouteStatus::Verified;
        view.last_verified_height = Some(expected.height);
        self.publish_selected(&token, || ())?;
        Ok(ServiceCheckpoint {
            token,
            account: account_id,
            view,
        })
    }

    pub fn publish_service_checkpoint<T>(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        routes: &ServiceRoutes,
        result: &ServiceCheckpoint,
        publish: impl FnOnce(&ServiceRouteView) -> T,
    ) -> Result<T> {
        let (_, account_id) = self.service_scope(wallet, session, account, routes)?;
        let (_, route) = self.service_policy(account, routes, ServicePurpose::PublicHistory);
        require(
            account_id == result.account
                && route.is_some_and(|route| Some(route.id) == result.view.selection),
        )?;
        self.publish_selected(&result.token, || publish(&result.view))
    }
}

redact!(
    HistoryRoute,
    ServiceRoutes,
    ServiceRouteView,
    HistoryCheckpoint,
    ServiceCheckpoint,
    ServiceRouteChoice
);
