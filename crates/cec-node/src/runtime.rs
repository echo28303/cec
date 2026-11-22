//! Local process assembly. Ordinary signing requires native-engine synchronization.
//! The exact B06 financial snapshot service instead freshly verifies signed
//! F/F+1 history against the original writer and exposes no consensus service.
use crate::{
    Node, anchor_sync, collector, engine::Engine, error, live_a7, metrics::Metrics, peer,
    publication,
};
use cec_abci::{
    application::CecApplication,
    cli::NamProfileFiles,
    genesis::ApplicationGenesis,
    transport::{TransportLimits, start_loopback_with_limits},
};
use cec_api::{Code, Result};
use cec_network::fixed::{self, NetworkConfig};
use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig, WriterResourceLimits};
use libp2p::{Multiaddr, PeerId, identity, multiaddr::Protocol};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::SocketAddr,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub peer_id: String,
    pub address: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Explicit local S18 opt-in. Absent for every ordinary production config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pndr_local_authorization: Option<PathBuf>,
    /// Exact B06 financial service over freshly authenticated signed history.
    /// No native engine, consensus callback or extra continuity store is selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpos_b06_financial_history: Option<crate::B06FinancialHistory>,
    /// Exact B04 counterpart; the two selections are mutually exclusive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpos_b04_financial_history: Option<crate::B04FinancialHistory>,
    /// Current inactive configuration's optional independent-history snapshot
    /// service. This uses the existing financial authority, never a new one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_financial_history: Option<crate::B06FinancialHistory>,
    /// The exact closed S08 native-entry fixture. This enables no client API.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dpos_operational_entry: bool,
    /// Exact closed B07 native service; the selected permit remains mandatory.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dpos_b07_local_service: bool,
    /// Exact fresh B08 synthetic service; its checked permit binds all limits.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dpos_b08_local_service: bool,
    pub schema: String,
    pub engine_genesis: PathBuf,
    pub engine_genesis_sha256_hex: String,
    pub config_hash_hex: String,
    pub native_observer: PathBuf,
    pub profile_dir: PathBuf,
    pub database: PathBuf,
    pub identity: PathBuf,
    pub transport_key: PathBuf,
    pub metrics_token: PathBuf,
    pub abci_address: SocketAddr,
    pub api_address: SocketAddr,
    /// Explicit owner-private public API backend for an exact onion mapping.
    /// When selected, the ordinary API TCP listener is not opened. This never
    /// selects or exports owner/guard/consensus IPC, and grants no API authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_api_unix: Option<PathBuf>,
    pub engine_rpc: SocketAddr,
    pub engine_node_id: String,
    pub anchor_sync: anchor_sync::Config,
    pub routes: Vec<Route>,
    pub verification_workers: usize,
    pub proof_threads: usize,
    pub collector_workers: usize,
    pub max_pending: usize,
    pub max_per_peer: usize,
    pub request_timeout_ms: u64,
    #[serde(default = "default_free_disk")]
    pub minimum_free_disk_bytes: u64,
}
impl Config {
    pub(crate) fn selected_financial_history(&self) -> Result<Option<&crate::B06FinancialHistory>> {
        let mut selected = None;
        for history in [
            self.dpos_b06_financial_history.as_ref(),
            self.dpos_b04_financial_history.as_ref(),
            self.current_financial_history.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if selected.replace(history).is_some() {
                return Err(Code::WrongProfile);
            }
        }
        Ok(selected)
    }
}
fn default_free_disk() -> u64 {
    1024 * 1024 * 1024
}

/// Pure preflight shared by process startup and bounded fixture preparation.
/// The HTTP aggregate request allocation remains at most 32 MiB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApiAdmissionLimits {
    pub max_body_bytes: usize,
    pub max_connections: usize,
}
pub fn api_admission_limits(
    max_frame_bytes: usize,
    max_pending: usize,
) -> Result<ApiAdmissionLimits> {
    const AGGREGATE_REQUEST_BYTES: usize = 32 * 1024 * 1024;
    if max_frame_bytes == 0 || max_pending == 0 {
        return Err(Code::Malformed);
    }
    let max_body_bytes = max_frame_bytes
        .checked_mul(2)
        .and_then(|bytes| bytes.checked_add(1024))
        .ok_or(Code::Malformed)?;
    let max_connections = max_pending
        .min(32)
        .min(AGGREGATE_REQUEST_BYTES / max_body_bytes);
    if max_connections == 0 {
        return Err(Code::Malformed);
    }
    Ok(ApiAdmissionLimits {
        max_body_bytes,
        max_connections,
    })
}
#[cfg(test)]
#[test]
fn api_admission_limits_preserve_aggregate_cap_at_boundaries() {
    assert_eq!(
        api_admission_limits(1024 * 1024, 1024),
        Ok(ApiAdmissionLimits {
            max_body_bytes: 2 * 1024 * 1024 + 1024,
            max_connections: 15
        })
    );
    assert_eq!(
        api_admission_limits(65_536, 1024),
        Ok(ApiAdmissionLimits {
            max_body_bytes: 132_096,
            max_connections: 32
        })
    );
    assert_eq!(api_admission_limits(65_536, 8).unwrap().max_connections, 8);
    let last_frame = (32 * 1024 * 1024 - 1024) / 2;
    assert_eq!(
        api_admission_limits(last_frame, 32),
        Ok(ApiAdmissionLimits {
            max_body_bytes: 32 * 1024 * 1024,
            max_connections: 1
        })
    );
    for (frame, pending) in [(0, 1), (1, 0), (last_frame + 1, 32), (usize::MAX, 1)] {
        assert_eq!(api_admission_limits(frame, pending), Err(Code::Malformed));
    }
}
pub fn read_config(path: &Path) -> Result<Config> {
    if fs::metadata(path).map_err(|_| Code::Malformed)?.len() > 1024 * 1024 {
        return Err(Code::Malformed);
    }
    let raw = fs::read(path).map_err(|_| Code::Malformed)?;
    let config: Config = serde_json::from_slice(&raw).map_err(|_| Code::Malformed)?;
    if config.engine_node_id.len() != 40
        || !config
            .engine_node_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || config.schema != "cec-node-config-v1"
        || config.anchor_sync.run_id.len() != 32
        || !config
            .anchor_sync
            .run_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || !config.anchor_sync.guard_directory.is_absolute()
        || !(1..=4).contains(&config.proof_threads)
        || !(1..=4).contains(&config.verification_workers)
        || !(1..=4).contains(&config.collector_workers)
        || config.max_pending == 0
        || config.max_pending > 1024
        || config.max_per_peer == 0
        || config.max_per_peer > config.max_pending
        || !(100..=120_000).contains(&config.request_timeout_ms)
        || config.minimum_free_disk_bytes == 0
        || [
            &config.abci_address,
            &config.api_address,
            &config.engine_rpc,
        ]
        .iter()
        .any(|a| !a.ip().is_loopback() || a.port() == 0)
    {
        return Err(Code::Malformed);
    }
    let distinct = BTreeSet::from([config.abci_address, config.api_address, config.engine_rpc]);
    if distinct.len() != 3 {
        return Err(Code::Malformed);
    }
    if let Some(path) = &config.private_api_unix {
        cec_api::http::validate_unix_listener_path(path)?;
    }
    anchor_sync::peer_hint::validate_sources(
        &config.anchor_sync.sources,
        &config.engine_node_id,
        config.engine_rpc,
    )?;
    Ok(config)
}
pub(crate) fn private(path: &Path, max: u64) -> Result<Vec<u8>> {
    let m = fs::symlink_metadata(path).map_err(|_| Code::StorageFailure)?;
    let status = fs::read_to_string("/proc/self/status").map_err(|_| Code::StorageFailure)?;
    let uid = status
        .lines()
        .find(|s| s.starts_with("Uid:"))
        .and_then(|s| s.split_whitespace().nth(2))
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or(Code::StorageFailure)?;
    if !m.is_file()
        || m.file_type().is_symlink()
        || m.permissions().mode() & 0o077 != 0
        || m.uid() != uid
        || m.len() > max
    {
        return Err(Code::StorageFailure);
    }
    fs::read(path).map_err(|_| Code::StorageFailure)
}
async fn synchronized(
    engine: &Engine,
    writer: &Arc<DurableWriter>,
    application: &CecApplication,
    readers: Arc<Semaphore>,
) -> Option<cec_store::CommittedHead> {
    tokio::time::timeout(
        Duration::from_secs(12),
        synchronized_inner(engine, writer, application, readers),
    )
    .await
    .unwrap_or(None)
}
async fn synchronized_inner(
    engine: &Engine,
    writer: &Arc<DurableWriter>,
    application: &CecApplication,
    readers: Arc<Semaphore>,
) -> Option<cec_store::CommittedHead> {
    if !application.handshake_observed() {
        return None;
    }
    let first = writer.clone();
    let Ok(head) = storage_read(readers.clone(), move || {
        first.committed_head().map_err(error::store)
    })
    .await
    else {
        return None;
    };
    if head.height == 0 || engine.synchronized(&head).await != Ok(true) {
        return None;
    }
    let last = writer.clone();
    let expected = head.clone();
    storage_read(readers, move || {
        Ok(last.committed_head().map_err(error::store)? == expected)
    })
    .await
    .ok()
    .filter(|same| *same)
    .map(|_| head)
}

/// Bounded disk reads stay off the I/O executor. Ownership of the permit moves
/// into the blocking closure so cancelling its caller never lifts the bound.
pub(crate) async fn storage_read<T, F>(readers: Arc<Semaphore>, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let permit = readers.try_acquire_owned().map_err(|_| Code::Busy)?;
    let lease = crate::admission::current_lease();
    tokio::task::spawn_blocking(move || {
        let _lease = lease;
        let _permit = permit;
        f()
    })
    .await
    .map_err(|_| Code::StorageFailure)?
}
fn outbox_id(node: &Node, kind: u8, body: &[u8]) -> Option<u64> {
    if !matches!(kind, 2 | 4) {
        return None;
    }
    let vote = cec_core::certificate::Vote::decode(body).ok()?;
    node.writer
        .pending_votes()
        .ok()?
        .into_iter()
        .find(|p| p.vote == vote)
        .map(|p| p.id)
}
/// Read-only startup admission check; opens no writer, queues or listeners.
pub fn preflight(config: &Config) -> Result<()> {
    let profile = NamProfileFiles::load(&config.profile_dir).map_err(|_| Code::SafetyHalt)?;
    let genesis = load_admitted_genesis(config, &profile)?;
    if genesis.ledger().descriptor().dpos_native_financial() {
        crate::dpos_p5::preflight(
            api_admission_limits(
                genesis.ledger().descriptor().limits().max_frame_bytes,
                config.max_pending,
            )?
            .max_body_bytes,
        )?;
    }
    Ok(())
}

pub async fn run(config: Config, create: bool) -> Result<()> {
    run_inner(config, create, |application| application).await
}

/// Dedicated test composition only; the production entry always uses identity.
#[cfg(test)]
pub(crate) async fn run_with_application<App, Wrap>(
    config: Config,
    create: bool,
    wrap: Wrap,
) -> Result<()>
where
    App: cec_abci::NativeApplication,
    Wrap: FnOnce(CecApplication) -> App,
{
    run_inner(config, create, wrap).await
}

fn operational_entry_local_route(route: &Route) -> bool {
    let Ok(address) = route.address.parse::<Multiaddr>() else {
        return false;
    };
    let mut protocols = address.iter();
    let loopback = match protocols.next() {
        Some(Protocol::Ip4(ip)) => ip.is_loopback(),
        Some(Protocol::Ip6(ip)) => ip.is_loopback(),
        _ => false,
    };
    loopback
        && matches!(protocols.next(), Some(Protocol::Tcp(port)) if port != 0)
        && protocols.next().is_none()
}

/// Production startup's complete native-genesis and descriptor admission seam.
/// No durable state, command queue, transport or listener is opened here.
fn load_admitted_genesis(
    config: &Config,
    profile: &NamProfileFiles,
) -> Result<Arc<ApplicationGenesis>> {
    if config.pndr_local_authorization.is_none()
        && [
            "CEC_SWAPS_S08_OPERATIONAL_EXTENSION",
            "CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION",
            "CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK",
        ]
        .iter()
        .any(|name| std::env::var_os(name).is_some())
    {
        return Err(Code::WrongNetwork);
    }
    if config.dpos_b07_local_service || config.dpos_b08_local_service {
        if (config.dpos_b07_local_service && config.dpos_b08_local_service)
            || config.dpos_operational_entry
            || config.selected_financial_history()?.is_some()
            || !config.routes.iter().all(operational_entry_local_route)
        {
            return Err(Code::WrongProfile);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            let authorization = private(
                config
                    .pndr_local_authorization
                    .as_deref()
                    .ok_or(Code::WrongProfile)?,
                cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES as u64,
            )?;
            let loader = if config.dpos_b08_local_service {
                ApplicationGenesis::load_dpos_b08_local_with_cancel
            } else {
                ApplicationGenesis::load_dpos_b07_local_with_cancel
            };
            let genesis = loader(
                &config.native_observer,
                &config.engine_genesis,
                &format!("http://{}", config.engine_rpc),
                cec_api::id(&config.engine_genesis_sha256_hex)?,
                cec_api::id(&config.config_hash_hex)?,
                profile.artifacts(),
                profile.trust(),
                &authorization,
                Arc::new(AtomicBool::new(false)),
                Instant::now() + cec_abci::cli::PUBLIC_NATIVE_WAIT,
            )
            .map(Arc::new)
            .map_err(|_| Code::SafetyHalt)?;
            crate::local_authorization::validate_configuration(config, &genesis)?;
            return Ok(genesis);
        }
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        return Err(Code::FastPathDisabled);
    }
    if config.dpos_operational_entry {
        if config.pndr_local_authorization.is_some()
            || [config.abci_address, config.api_address, config.engine_rpc]
                .iter()
                .any(|address| !address.ip().is_loopback() || address.port() == 0)
            || !config.routes.iter().all(operational_entry_local_route)
        {
            return Err(Code::WrongProfile);
        }
        return ApplicationGenesis::load_operational_entry(
            &config.native_observer,
            &config.engine_genesis,
            &format!("http://{}", config.engine_rpc),
            cec_api::id(&config.engine_genesis_sha256_hex)?,
            cec_api::id(&config.config_hash_hex)?,
            profile.artifacts(),
            profile.trust(),
        )
        .map(Arc::new)
        .map_err(|_| Code::SafetyHalt);
    }
    if let Some(path) = &config.pndr_local_authorization {
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            let authorization = private(path, cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES as u64)?;
            let manifest =
                cec_core::cj::parse(&authorization, cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES)
                    .map_err(|_| Code::WrongProfile)?;
            let a7 = manifest["schema_version"]
                == cec_core::pndr_dpos_b10_a7_binding::AUTHORIZATION_SCHEMA;
            let a8 = manifest["schema_version"]
                == cec_core::pndr_dpos_b10_a8_binding::AUTHORIZATION_SCHEMA;
            use cec_core::dpos_synthetic_candidate::SyntheticCandidate;
            let synthetic_candidate = manifest["schema_version"]
                .as_str()
                .and_then(SyntheticCandidate::from_authorization_schema);
            if a7 || a8 || synthetic_candidate.is_some() {
                let root = path.parent().ok_or(Code::WrongProfile)?;
                if path != &root.join("authorization.json")
                    || !(if let Some(candidate) = synthetic_candidate {
                        cec_abci::genesis::dpos_synthetic_configured_root(
                            &config.engine_genesis,
                            candidate,
                        )
                        .ok() == Some(root)
                    } else if a8 {
                        cec_core::pndr_dpos_b10_a8_binding::checked_run_root(root)
                    } else {
                        cec_core::pndr_dpos_b10_a7_binding::checked_run_root(root)
                    })
                    || config.selected_financial_history()?.is_some()
                    || !config.routes.iter().all(operational_entry_local_route)
                {
                    return Err(Code::WrongProfile);
                }
                let loader = if synthetic_candidate == Some(SyntheticCandidate::S02) {
                    ApplicationGenesis::load_dpos_s02_candidate_with_cancel
                } else if synthetic_candidate == Some(SyntheticCandidate::S01) {
                    ApplicationGenesis::load_dpos_s01_candidate_with_cancel
                } else if a8 {
                    ApplicationGenesis::load_dpos_b10_a8_live_local_with_cancel
                } else {
                    ApplicationGenesis::load_dpos_b10_a7_live_local_with_cancel
                };
                let genesis = loader(
                    &config.native_observer,
                    &config.engine_genesis,
                    &format!("http://{}", config.engine_rpc),
                    cec_api::id(&config.engine_genesis_sha256_hex)?,
                    cec_api::id(&config.config_hash_hex)?,
                    profile.artifacts(),
                    profile.trust(),
                    &authorization,
                    root,
                    Arc::new(AtomicBool::new(false)),
                    Instant::now() + cec_abci::cli::PUBLIC_NATIVE_WAIT,
                )
                .map_err(|_| Code::SafetyHalt)?;
                crate::local_authorization::validate_configuration(config, &genesis)?;
                return Ok(Arc::new(genesis));
            }
            let genesis = profile
                .load_application(
                    &config.native_observer,
                    &config.engine_genesis,
                    cec_api::id(&config.engine_genesis_sha256_hex)?,
                    cec_api::id(&config.config_hash_hex)?,
                    Some(&authorization),
                    std::time::Instant::now() + cec_abci::cli::PUBLIC_NATIVE_WAIT,
                )
                .map_err(|_| Code::SafetyHalt)?;
            let genesis = Arc::new(crate::local_authorization::attach_selected_extension(
                config, genesis,
            )?);
            crate::local_authorization::validate_configuration(config, &genesis)?;
            return Ok(genesis);
        }
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        {
            let _ = path;
            return Err(Code::FastPathDisabled);
        }
    }
    let genesis = Arc::new(
        ApplicationGenesis::load_nam(
            &config.native_observer,
            &config.engine_genesis,
            cec_api::id(&config.engine_genesis_sha256_hex)?,
            cec_api::id(&config.config_hash_hex)?,
            profile.artifacts(),
            profile.trust(),
        )
        .map_err(|_| Code::SafetyHalt)?,
    );
    crate::require_network_admission(genesis.ledger().descriptor())?;
    Ok(genesis)
}

/// Complete the admitted application's native-evidence join once. The original
/// configuration was authenticated by load_admitted_genesis before this seam.
fn assemble_application(
    config: &Config,
    writer: Arc<DurableWriter>,
    genesis: Arc<ApplicationGenesis>,
) -> Result<CecApplication> {
    if genesis.ledger().descriptor().dpos_b07_local()
        || genesis.ledger().descriptor().dpos_b08_local()
        || genesis.ledger().descriptor().dpos_b10_retained_live_local()
    {
        CecApplication::new_dpos_authority_continuity(
            writer,
            genesis,
            &config.engine_genesis,
            &format!("http://{}", config.engine_rpc),
        )
    } else if genesis.ledger().descriptor().dpos_operational_entry() {
        CecApplication::new_dpos_operational_entry(
            writer,
            genesis,
            &config.engine_genesis,
            &format!("http://{}", config.engine_rpc),
        )
    } else if genesis.ledger().descriptor().nam_fee_local() {
        CecApplication::new_nam_fee_local(
            writer,
            genesis,
            &config.engine_genesis,
            &format!("http://{}", config.engine_rpc),
        )
    } else if genesis.ledger().descriptor().dpos_share_recovery() {
        CecApplication::new_dpos_p11(
            writer,
            genesis,
            &config.engine_genesis,
            &format!("http://{}", config.engine_rpc),
        )
    } else if genesis.ledger().descriptor().dpos_reserve_recovery() {
        CecApplication::new_dpos_p10(
            writer,
            genesis,
            &config.engine_genesis,
            &format!("http://{}", config.engine_rpc),
        )
    } else if genesis.ledger().descriptor().dpos_reserve_capture() {
        CecApplication::new_dpos_p9(
            writer,
            genesis,
            &config.engine_genesis,
            &format!("http://{}", config.engine_rpc),
        )
    } else if genesis.ledger().descriptor().dpos_commission_share() {
        CecApplication::new_dpos_p7(
            writer,
            genesis,
            &config.engine_genesis,
            &format!("http://{}", config.engine_rpc),
        )
    } else if genesis.ledger().descriptor().dpos_owner_transfer() {
        CecApplication::new_dpos_p6(
            writer,
            genesis,
            &config.engine_genesis,
            &format!("http://{}", config.engine_rpc),
        )
    } else if genesis.ledger().descriptor().dpos_native_financial() {
        CecApplication::new_dpos_p5(
            writer,
            genesis,
            &config.engine_genesis,
            &format!("http://{}", config.engine_rpc),
        )
    } else if genesis.ledger().descriptor().dpos_reward_only() {
        CecApplication::new_dpos_p3(
            writer,
            genesis,
            &config.engine_genesis,
            &format!("http://{}", config.engine_rpc),
        )
    } else if genesis.ledger().descriptor().dpos_enabled() {
        CecApplication::new_dpos_i5(
            writer,
            genesis,
            &config.engine_genesis,
            &format!("http://{}", config.engine_rpc),
        )
    } else {
        CecApplication::new(writer, genesis)
    }
    .map_err(error::store)
}

/// The bounded wallet operator and its ordinary node child share this root
/// check. Both select an S01 installation in the active local namespace.
pub(crate) fn local_operator_root_name(root: &Path) -> Option<&str> {
    let name = root.file_name()?.to_str()?;
    (name.len() > 4
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && cec_core::dpos_s01_candidate::checked_run_root(root))
    .then_some(name)
}

async fn run_inner<App, Wrap>(config: Config, create: bool, wrap: Wrap) -> Result<()>
where
    App: cec_abci::NativeApplication,
    Wrap: FnOnce(CecApplication) -> App,
{
    let mut quiesce = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())
        .map_err(|_| Code::Unavailable)?;
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| Code::Unavailable)?;
    let publish_owner_startup = std::env::var_os("CEC_S10_LOCAL_NODE_OWNER")
        .is_some_and(|value| value == "1")
        && config
            .pndr_local_authorization
            .as_deref()
            .and_then(Path::parent)
            .is_some_and(|root| {
                local_operator_root_name(root)
                    .is_some_and(|name| ["s10-", "s11-", "s12-"].iter().any(|p| name.starts_with(p)))
                    && config.anchor_sync.guard_directory == root.join("v3/guard")
            });
    if publish_owner_startup {
        println!("{{\"event\":\"S10_SIGNAL_HANDLERS_ARMED\"}}");
    }
    // The native parent supplies only its remaining finite startup allowance.
    // Carry one deadline through genesis loading, writer replay and history work.
    let b06_verification_deadline = config
        .selected_financial_history()?
        .map(|selected| {
            if !(100..=60_000).contains(&selected.verification_budget_ms) {
                return Err(Code::WrongProfile);
            }
            Ok(Instant::now() + Duration::from_millis(selected.verification_budget_ms))
        })
        .transpose()?;
    // Fail before opening durable state if an explicitly selected private API
    // backend cannot be created safely. There is no TCP fallback on failure.
    if let Some(path) = &config.private_api_unix {
        cec_api::http::validate_unix_listener_path(path)?;
    }
    let profile = NamProfileFiles::load(&config.profile_dir).map_err(|_| Code::SafetyHalt)?;
    let genesis = load_admitted_genesis(&config, &profile)?;
    let descriptor = genesis.ledger().descriptor().clone();
    #[cfg(feature = "pndr-local-network-candidate")]
    let synthetic_candidate = descriptor.synthetic_candidate();
    let live_membership = descriptor.dpos_b10_live_membership_local();
    let retained_live = descriptor.dpos_b10_retained_live_local();
    let membership = live_a7::membership::Selection::for_configuration(&config, &descriptor)?;
    let enrolled_role = membership.as_ref().filter(|selection| {
        selection.role.slot() == cec_core::pndr_dpos_b10_a8_binding::FINANCIAL_SLOT
    });
    if config.dpos_b06_financial_history.is_some() != descriptor.dpos_b06_local()
        || config.dpos_b04_financial_history.is_some()
            != genesis.ledger().descriptor().dpos_b04_local()
        || config.current_financial_history.is_some()
            && !genesis.ledger().descriptor().dpos_b10_unified_local()
        || retained_live && config.selected_financial_history()?.is_some()
        || retained_live && create && enrolled_role.is_none_or(|s| s.role.index != s.role.slot())
        || config.selected_financial_history()?.is_some()
            && (create || !genesis.ledger().descriptor().network_admission_allowed())
    {
        return Err(Code::WrongProfile);
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    let operational_launch = crate::local_authorization::operational_launch(&config, &genesis)?;
    if create && genesis.operational_extension().is_some() {
        return Err(Code::WrongNetwork);
    }
    // Prepare the unchanged claim verifier before this admitted I5 node serves
    // requests. First-use setup must not consume a submit response deadline.
    // S08 rejects every DPoS claim at admission, so its claim verifier/proving
    // keys cannot serve an admitted operation and need no startup setup.
    if genesis.ledger().descriptor().dpos_enabled()
        && !genesis.ledger().descriptor().dpos_reward_only()
        && !genesis.ledger().descriptor().swaps_s08_local()
        && !genesis.ledger().descriptor().swaps_s09_local()
    {
        cec_nam::dpos::Artifacts::shared().map_err(|_| Code::SafetyHalt)?;
    }
    // Prepare the same compiled swap verifier before serving the five-block
    // S06 profile. Cold key setup must not consume the short handover window
    // in admission and every peer's first Reserve; all ordinary per-request
    // proof and authenticated-context checks still run.
    if genesis.ledger().descriptor().swaps_s06_local()
        || genesis.ledger().descriptor().swaps_s08_local()
        || genesis.ledger().descriptor().swaps_s18_local()
        || genesis.ledger().descriptor().swaps_s09_local()
        || genesis.ledger().descriptor().swaps_s07_local()
    {
        cec_nam::swap::Artifacts::shared(genesis.ledger().descriptor().nam_artifacts())
            .map_err(|_| Code::SafetyHalt)?;
    }
    // Select the finite guard-aware HTTP window only after the existing local
    // authorization and pinned configuration have passed admission. Merely
    // setting an option in untrusted config cannot widen the server window.
    #[cfg(feature = "pndr-local-network-candidate")]
    let guarded_local_http = config.pndr_local_authorization.is_some()
        && genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .is_some();
    #[cfg(not(feature = "pndr-local-network-candidate"))]
    let guarded_local_http = false;
    // Reject incompatible readers before opening durable state or listeners.
    let engine_response_bytes = crate::engine::rpc_response_bytes(genesis.native_block_bytes())?;
    let resources = WriterResourceLimits {
        proof_workers: config.verification_workers,
        queued_verifications: config.max_pending,
        // The distinctly bound P5 domain retains eight complete all-four
        // handovers. Its prospective completion credit exceeds the ordinary
        // writer's 16GiB budget; no other profile's limit changes.
        max_journal_bytes: if genesis.ledger().descriptor().dpos_b10_unified_local() {
            // P6/P7 use the selected sixteen-GiB budget of their original
            // writers. No older domain's larger execution allowance is inherited.
            WriterResourceLimits::default().max_journal_bytes
        } else if genesis.ledger().descriptor().dpos_native_financial()
            || genesis.ledger().descriptor().dpos_operational_entry()
        {
            64 * 1024 * 1024 * 1024
        } else {
            WriterResourceLimits::default().max_journal_bytes
        },
        ..Default::default()
    };
    let resources = if membership.is_some() {
        resources.with_a8_local_financial_facts()
    } else {
        resources
    };
    let readers = Arc::new(Semaphore::new(2));
    anchor_sync::peer_hint::validate_sources(
        &config.anchor_sync.sources,
        &config.engine_node_id,
        config.engine_rpc,
    )?;
    if if config.current_financial_history.is_some() {
        !config.anchor_sync.sources.is_empty()
    } else if membership.is_some() {
        config.anchor_sync.sources.len() + 1 != cec_core::pndr_dpos_b10_a8_binding::ROLE_COUNT
    } else {
        config.anchor_sync.sources.len() + 1 != genesis.ledger().descriptor().members().len()
    } {
        return Err(Code::WrongNetwork);
    }
    let shared_sync = anchor_sync::Shared::new()?;
    let sync_directory = config.anchor_sync.guard_directory.clone();
    let sync_context = anchor_sync::control::Context {
        run_id: config.anchor_sync.run_id.clone(),
        cec_config_hash: config.config_hash_hex.clone(),
        genesis_sha256: config.engine_genesis_sha256_hex.clone(),
        node_id: config.engine_node_id.clone(),
    };
    let sync_readers = readers.clone();
    let sync_control = if config.selected_financial_history()?.is_some() {
        None
    } else {
        Some(
            tokio::time::timeout(
                Duration::from_secs(2),
                storage_read(readers.clone(), move || {
                    anchor_sync::control::Client::open(&sync_directory, sync_context, sync_readers)
                }),
            )
            .await
            .map_err(|_| Code::Unavailable)??,
        )
    };
    let writer_config = WriterConfig {
        database: config.database.clone(),
        identity: config.identity.clone(),
    };
    let key = identity::Keypair::from_protobuf_encoding(&private(&config.transport_key, 4096)?)
        .map_err(|_| Code::Malformed)?;
    let own_peer = key.public().to_peer_id();
    if membership.as_ref().is_some_and(|s| s.role.peer != own_peer) {
        return Err(Code::WrongNetwork);
    }
    let token =
        String::from_utf8(private(&config.metrics_token, 64)?).map_err(|_| Code::Malformed)?;
    cec_api::id(&token)?;
    let mut enrollment = None;
    let writer = Arc::new(
        if retained_live {
            let root = config
                .pndr_local_authorization
                .as_deref()
                .and_then(Path::parent)
                .ok_or(Code::WrongProfile)?;
            let replay = genesis
                .ledger()
                .replay_history_verifier(&root.join("history"))
                .map_err(error::ledger)?;
            if let Some(selection) = enrolled_role {
                let admission = selection.admission(genesis.ledger(), &replay)?;
                let writer = if create {
                    let identity = ProvisionedIdentity::open_unbound(&config.identity)
                        .map_err(error::store)?;
                    DurableWriter::create_nam_enrolled(
                        writer_config,
                        identity,
                        &admission,
                        resources,
                    )
                } else {
                    DurableWriter::open_nam_enrolled_with_history_verifier(
                        writer_config,
                        &admission,
                        resources,
                        &replay,
                    )
                };
                enrollment = Some(Arc::new(admission));
                writer
            } else {
                DurableWriter::open_nam_with_limits_and_replay_history(
                    writer_config,
                    genesis.ledger().clone(),
                    resources,
                    &replay,
                )
            }
        } else if create {
            let identity =
                ProvisionedIdentity::open_unbound(&config.identity).map_err(error::store)?;
            DurableWriter::create_nam_with_limits(
                writer_config,
                identity,
                genesis.ledger().clone(),
                resources,
            )
        } else if genesis.ledger().descriptor().dpos_b10_unified_local() {
            let selected = config
                .current_financial_history
                .as_ref()
                .ok_or(Code::WrongProfile)?;
            let replay = genesis
                .ledger()
                .replay_history_verifier(&selected.blocks)
                .map_err(error::ledger)?;
            DurableWriter::open_nam_with_limits_and_replay_history(
                writer_config,
                genesis.ledger().clone(),
                resources,
                &replay,
            )
        } else if genesis.ledger().descriptor().dpos_b07_local()
            || genesis.ledger().descriptor().dpos_b08_local()
        {
            let root = if genesis.ledger().descriptor().dpos_b08_local() {
                cec_core::pndr_dpos_b08_binding::RUN_ROOT
            } else {
                cec_core::pndr_dpos_b07_binding::RUN_ROOT
            };
            let replay = genesis
                .ledger()
                .replay_history_verifier(&Path::new(root).join("history"))
                .map_err(error::ledger)?;
            DurableWriter::open_nam_with_limits_and_replay_history(
                writer_config,
                genesis.ledger().clone(),
                resources,
                &replay,
            )
        } else {
            DurableWriter::open_nam_with_operational_extension(
                writer_config,
                genesis.ledger().clone(),
                resources,
                genesis.operational_extension().cloned(),
            )
        }
        .map_err(error::store)?,
    );
    // Original writer replay has completed. The store owns the exact anchor,
    // eight completed handovers, empty pending slot and funded-reservation join.
    #[cfg(feature = "pndr-local-network-candidate")]
    if let Some(selected) = &operational_launch {
        selected.check_live()?;
        let clock = selected
            .extension
            .verify_clock_binding(&selected.clock, selected.selection_digest)
            .map_err(error::core)?;
        // A new height permit must append its guarded activation even in a
        // later finite slot. Only the same already-installed permit can renew
        // a lease; the writer authenticates both ancestry and the exact anchor.
        let installed = writer.operational_extension().map_err(error::store)?;
        if clock.effect_lease().is_some() && installed.as_ref() == Some(&selected.extension) {
            writer
                .renew_operational_effect_lease(
                    &selected.extension,
                    &selected.clock,
                    selected.selection_digest,
                )
                .map_err(error::store)?;
        } else {
            writer
                .activate_operational_extension(
                    &selected.extension,
                    &selected.clock,
                    selected.selection_digest,
                )
                .map_err(error::store)?;
        }
    }
    let context = genesis.ledger().context();
    let api_limits = api_admission_limits(descriptor.limits().max_frame_bytes, config.max_pending)?;
    if descriptor.dpos_native_financial() {
        crate::dpos_p5::preflight(api_limits.max_body_bytes)?;
    }
    let peers = config
        .routes
        .iter()
        .map(|r| {
            Ok((
                r.peer_id.parse::<PeerId>().map_err(|_| Code::Malformed)?,
                r.address
                    .parse::<Multiaddr>()
                    .map_err(|_| Code::Malformed)?,
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    if peers.len() != config.routes.len()
        || peers.keys().copied().collect::<BTreeSet<_>>()
            != live_a7::membership::transport_routes(&descriptor)?
                .into_iter()
                .map(|(_, peer)| peer)
                .collect()
        || !peers.contains_key(&own_peer)
    {
        return Err(Code::WrongNetwork);
    }
    let signer = writer.signer_index().map_err(error::store)? as usize;
    let owns_slot = if let Some(selection) = &membership {
        selection.role.slot() == signer
            && selection.role.financial_key == writer.public_key().map_err(error::store)?
    } else {
        descriptor
            .members()
            .get(signer)
            .is_some_and(|member| member.transport_peer_id == own_peer)
    };
    if !owns_slot {
        return Err(Code::WrongNetwork);
    }
    let b06_financial = if config.selected_financial_history()?.is_some() {
        let selected = Arc::new(crate::b06_local::Selection::open(
            &config,
            &genesis,
            &writer,
            b06_verification_deadline.ok_or(Code::WrongProfile)?,
        )?);
        writer
            .bind_b06_financial_authority(selected.clone())
            .map_err(error::store)?;
        Some(selected)
    } else {
        None
    };
    let (observed_application, abci_server) = if b06_financial.is_none() {
        let application = assemble_application(&config, writer.clone(), genesis.clone())?;
        let limits = TransportLimits {
            max_frame_bytes: genesis.transport_frame_bytes(),
            ..Default::default()
        };
        let abci = config.abci_address;
        let observed_application = application.clone();
        let application = wrap(application);
        let server =
            start_loopback_with_limits(abci, application, limits).map_err(|_| Code::Unavailable)?;
        if publish_owner_startup {
            println!(
                "{}",
                serde_json::json!({"event":"S10_ABCI_BOUND","abci_address":abci,
                "config_hash_hex":hex::encode(context.config)})
            );
        }
        (Some(observed_application), Some(server))
    } else {
        (None, None)
    };
    let engine = Engine {
        address: config.engine_rpc,
        max_response: engine_response_bytes,
        expected_chain_id: genesis.ledger().chain_id(),
        expected_node_id: config.engine_node_id.clone(),
    };
    let live_authority = retained_live.then(|| {
        Arc::new(live_a7::FinancialAuthority::new(
            enrolled_role.map(|selection| selection.role.native_key),
        ))
    });
    let mut authority_bound = false;
    if let Some(selected) = &b06_financial {
        selected.check(&writer)?;
    } else {
        let startup = tokio::time::timeout(Duration::from_secs(90), async {
            loop {
                if let Some(synchronized) = synchronized(
                    &engine,
                    &writer,
                    observed_application.as_ref().unwrap(),
                    readers.clone(),
                )
                .await
                    && let Ok(status) = sync_control
                        .as_ref()
                        .unwrap()
                        .status(None, Duration::from_secs(2))
                        .await
                    && let Some(height) = status.usable_height()
                {
                    let observed = writer.clone();
                    if let Ok(Ok((head, _))) = tokio::time::timeout(
                        Duration::from_secs(2),
                        storage_read(readers.clone(), move || {
                            observed
                                .committed_anchor_membership(&[])
                                .map_err(error::store)
                        }),
                    )
                    .await
                        && head == synchronized
                        && head.height == height
                        && status.app_hash == hex::encode(head.state_hash)
                    {
                        if let Some(authority) = &live_authority {
                            if !authority.observe(Some((&head, &status))) {
                                continue;
                            }
                            if !authority_bound {
                                match writer.bind_b06_financial_authority(authority.clone()) {
                                    Ok(()) => authority_bound = true,
                                    Err(cec_store::StoreError::FastPathDisabled)
                                        if live_membership
                                            && enrolled_role.is_none()
                                            && live_a7::membership::awaiting_entrant(
                                                &writer,
                                                &head,
                                                cec_api::id(&status.block_id_hash)?,
                                            )? =>
                                    {
                                        // Export can serve this exact authenticated parent while
                                        // every financial effect still requires a live binding.
                                        break;
                                    }
                                    Err(cec_store::StoreError::FastPathDisabled) => continue,
                                    Err(e) => return Err(error::store(e)),
                                }
                            }
                            if let Some(admission) = &enrollment {
                                let enrolling = writer.clone();
                                let admission = admission.clone();
                                match storage_read(readers.clone(), move || {
                                    Ok(enrolling.finish_enrollment_bootstrap(&admission))
                                })
                                .await?
                                {
                                    Ok(()) => {}
                                    Err(cec_store::StoreError::FastPathDisabled) => continue,
                                    Err(e) => return Err(error::store(e)),
                                }
                            }
                        }
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Ok(())
        });
        let startup_stop = tokio::select! {
            result = startup => { result.map_err(|_| Code::NotReady)??; None },
            _ = terminate.recv(), if publish_owner_startup => Some(false),
            _ = quiesce.recv(), if publish_owner_startup => Some(true),
        };
        if let Some(hold_abci) = startup_stop {
            // API, workers and collectors have not been started. When the
            // selected guard may own signing, hold ABCI until that owner exits.
            // A cancelled startup waiter can still own blocking reader work.
            let startup_reader_barrier = readers
                .clone()
                .acquire_many_owned(2)
                .await
                .map_err(|_| Code::SafetyHalt)?;
            drop(startup_reader_barrier);
            if hold_abci {
                println!("{{\"event\":\"S10_STARTUP_DRAINED\"}}");
                let _ = terminate.recv().await;
            }
            if let Some(server) = abci_server {
                tokio::task::spawn_blocking(move || server.shutdown())
                    .await
                    .map_err(|_| Code::SafetyHalt)?
                    .map_err(|_| Code::Unavailable)?;
            }
            return Ok(());
        }
    }
    let mut network = fixed::start_with_publish_reference(
        key,
        NetworkConfig {
            context,
            peers,
            max_frame: descriptor.limits().max_frame_bytes,
            max_inflight: config.max_pending,
            max_per_peer: config.max_per_peer,
            request_timeout: Duration::from_millis(config.request_timeout_ms),
        },
    )
    .await
    .map_err(error::network)?;
    let admission =
        crate::admission::Registry::new(&descriptor, config.max_pending, config.collector_workers)?;
    let coordinator = sync_control.as_ref().map(|control| {
        anchor_sync::Coordinator::new(
            shared_sync.clone(),
            control.clone(),
            writer.clone(),
            readers.clone(),
            config.anchor_sync.sources.clone(),
            genesis.ledger().chain_id(),
        )
    });
    admission.service.arm(retained_live)?;
    let node = Arc::new(Node {
        writer,
        genesis,
        descriptor,
        context,
        own_peer,
        network: network.handle.clone(),
        engine,
        ready: AtomicBool::new(true),
        b06_financial,
        awaiting_a8_financial_binding: AtomicBool::new(
            live_authority.is_some() && !authority_bound,
        ),
        workers: Arc::new(Semaphore::new(config.verification_workers)),
        readers,
        fee_collectors: Arc::new(Semaphore::new(1)),
        admission,
        failures: Mutex::new(BTreeMap::new()),
        metrics: Metrics::default(),
        metrics_authorization: format!("Bearer {token}"),
        run_id: config.anchor_sync.run_id.clone(),
        provenance: {
            #[cfg(feature = "pndr-local-network-candidate")]
            {
                match &operational_launch {
                    Some(selected) => selected.provenance.clone(),
                    None if synthetic_candidate.is_some() => {
                        use cec_core::dpos_synthetic_candidate::SyntheticCandidate;
                        use cec_ledger::native_verifier::{DPOS_S01_OBSERVER_LOCK, DPOS_S02_OBSERVER_LOCK};
                        let lock = match synthetic_candidate.expect("selected synthetic candidate") {
                            SyntheticCandidate::S01 => DPOS_S01_OBSERVER_LOCK,
                            SyntheticCandidate::S02 => DPOS_S02_OBSERVER_LOCK,
                        };
                        crate::health::provenance_with_observer_lock(lock)?
                    }
                    None if live_membership => crate::health::provenance_with_observer_lock(
                        include_bytes!("../../../artifacts/abci-observer-b10-a8-lock.json"),
                    )?,
                    None if retained_live => crate::health::provenance_with_observer_lock(
                        include_bytes!("../../../artifacts/abci-observer-b10-a7-lock.json"),
                    )?,
                    None => crate::health::provenance()?,
                }
            }
            #[cfg(not(feature = "pndr-local-network-candidate"))]
            {
                crate::health::provenance()?
            }
        },
        #[cfg(feature = "pndr-local-network-candidate")]
        operational_launch,
        database: config.database.clone(),
        minimum_free_disk_bytes: config.minimum_free_disk_bytes,
        anchor_sync: shared_sync,
        p5_stage: Mutex::new(None),
    });
    let api_node = node.clone();
    // Select exactly one public API transport, preserving the aggregate request
    // allocation/concurrency bound across TCP development and private Unix mode.
    let (api, private_api) = if let Some(path) = &config.private_api_unix {
        let private_api = if guarded_local_http {
            cec_api::http::serve_unix_guarded_local(
                path,
                api_limits.max_body_bytes,
                api_limits.max_connections,
                move |request, authorization| api_node.clone().api(request, authorization),
            )
            .await?
        } else {
            cec_api::http::serve_unix(
                path,
                api_limits.max_body_bytes,
                api_limits.max_connections,
                move |request, authorization| api_node.clone().api(request, authorization),
            )
            .await?
        };
        (None, Some(private_api))
    } else {
        let api = if guarded_local_http {
            cec_api::http::serve_guarded_local(
                config.api_address,
                api_limits.max_body_bytes,
                api_limits.max_connections,
                move |request, authorization| api_node.clone().api(request, authorization),
            )
            .await?
        } else {
            cec_api::http::serve(
                config.api_address,
                api_limits.max_body_bytes,
                api_limits.max_connections,
                move |request, authorization| api_node.clone().api(request, authorization),
            )
            .await?
        };
        (Some(api), None)
    };
    let mut tasks = tokio::task::JoinSet::new();
    let mut collectors = tokio::task::JoinSet::new();
    let publication_relay = tokio::spawn(publication::run(node.clone()));
    let anchor_coordinator = coordinator.map(|coordinator| tokio::spawn(coordinator.run()));
    let monitor_node = node.clone();
    let monitor = tokio::spawn(async move {
        loop {
            let Ok(epoch) = monitor_node.admission.service.ticket() else {
                break;
            };
            if monitor_node.admission.service.closing() {
                break;
            }
            if let Some(selected) = &monitor_node.b06_financial {
                let ready = selected.check(&monitor_node.writer).is_ok();
                let _ = monitor_node
                    .admission
                    .service
                    .observe(epoch, ready, None, None);
                let _ = monitor_node.set_ready(ready);
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
            let sync_control = sync_control
                .as_ref()
                .expect("normal native synchronization");
            let observed_application = observed_application
                .as_ref()
                .expect("normal ABCI application");
            let recovery = monitor_node.anchor_sync.admission.recovery_token();
            let barrier = sync_control.status(None, Duration::from_secs(2)).await.ok();
            let synchronized = synchronized(
                &monitor_node.engine,
                &monitor_node.writer,
                observed_application,
                monitor_node.readers.clone(),
            )
            .await;
            let cut = synchronized
                .as_ref()
                .zip(barrier.as_ref())
                .filter(|(head, status)| {
                    status.usable_height() == Some(head.height)
                        && status.app_hash == hex::encode(head.state_hash)
                });
            let ready = match &live_authority {
                Some(authority) => authority.observe(cut),
                None => cut.is_some(),
            };
            if ready
                && !authority_bound
                && let Some(authority) = &live_authority
            {
                match monitor_node
                    .writer
                    .bind_b06_financial_authority(authority.clone())
                {
                    Ok(()) => {
                        authority_bound = true;
                        monitor_node
                            .awaiting_a8_financial_binding
                            .store(false, Ordering::Release);
                    }
                    Err(cec_store::StoreError::FastPathDisabled) => {}
                    Err(error) => {
                        let _ = monitor_node
                            .admission
                            .service
                            .observe(epoch, false, None, None);
                        let _ = monitor_node.set_ready(false);
                        eprintln!(
                            "live financial authority binding refused: {}",
                            error::store(error)
                        );
                        break;
                    }
                }
            }
            if ready
                && let (Some(token), Some(status)) = (recovery, barrier.as_ref())
                && let Some(height) = status.usable_height()
                && let Ok(Ok(head)) = tokio::time::timeout(
                    Duration::from_secs(2),
                    monitor_node.read(|node| {
                        node.writer
                            .committed_anchor_membership(&[])
                            .map(|value| value.0)
                            .map_err(error::store)
                    }),
                )
                .await
                && head.height == height
                && status.app_hash == hex::encode(head.state_hash)
            {
                // STATUS invalidates all not-yet-evaluated prior-epoch catch
                // requests. The generation check also rejects stale monitor
                // work that overlaps a newer request in this Rust process.
                monitor_node.anchor_sync.admission.resume(token);
            }
            let guard = barrier.as_ref().map(|status| serde_json::json!({
                "committed_height":status.native_height,
                "block_id_hash":status.block_id_hash,
                "app_hash":status.app_hash,
                "private_signing_height":status.private_signing_height.as_ref().filter(|h|!h.is_empty()),
                "signer_usable":status.signer_usable,
                "signer_reason":status.signer_reason,
                "block_sync":status.block_sync,
                "transition_pending":status.transition_pending,
                "control_epoch":status.control_epoch
            }));
            let _ = monitor_node.admission.service.observe(
                epoch,
                ready,
                cut.map(|(head, _)| head.height),
                guard,
            );
            let _ = monitor_node.set_ready(ready);
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    });
    let relay_node = node.clone();
    let relay = tokio::spawn(async move {
        let mut after = None;
        // Doc06 availability relay continues until inclusion. Memory, each
        // page, request deadline and backoff are bounded; no input is unlocked.
        // Only independently committed IDs leave this retry cache.
        let mut attempts = BTreeMap::<cec_core::Id, (u8, Instant)>::new();
        loop {
            if relay_node.b06_financial.is_none()
                && !relay_node
                    .awaiting_a8_financial_binding
                    .load(Ordering::Acquire)
                && relay_node.ready.load(Ordering::Acquire)
                && !relay_node.descriptor.dpos_reward_only()
                && relay_node.descriptor.network_admission_allowed()
            {
                let ids = attempts.keys().copied().collect::<Vec<_>>();
                let writer = relay_node.writer.clone();
                if let Ok(committed) = relay_node
                    .read(move |_| {
                        ids.into_iter()
                            .filter_map(|id| match writer.artifact("checkpoint_tx", &id) {
                                Ok(Some(_)) => Some(Ok(id)),
                                Ok(None) => None,
                                Err(e) => Some(Err(error::store(e))),
                            })
                            .collect::<Result<Vec<_>>>()
                    })
                    .await
                {
                    for id in committed {
                        attempts.remove(&id);
                    }
                }
                if let Ok(page) = relay_node
                    .read(move |node| {
                        node.writer
                            .pending_checkpoint_entries(after, 8)
                            .map_err(error::store)
                    })
                    .await
                {
                    after = page.next;
                    for (tx, entry) in page.entries {
                        if !attempts.contains_key(&tx) && attempts.len() >= config.max_pending {
                            continue;
                        }
                        let state = attempts.entry(tx).or_insert((0, Instant::now()));
                        if Instant::now() < state.1 {
                            continue;
                        }
                        state.0 = state.0.saturating_add(1).min(5);
                        let mut jitter = [0];
                        let _ = getrandom::fill(&mut jitter);
                        state.1 = Instant::now()
                            + Duration::from_millis(
                                (500_u64 << state.0.min(5)) + u64::from(jitter[0]),
                            );
                        let _ = relay_node.engine.submit(&entry).await;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    println!(
        "{}",
        serde_json::json!({"status":"READY","api_address":api.as_ref().map(|server| server.address),"private_api_unix_enabled":private_api.is_some(),"config_hash_hex":hex::encode(node.context.config),"mode":if node.descriptor.dpos_b10_unified_local()&&node.b06_financial.is_some(){"current-inactive-financial-snapshot"}else if node.descriptor.dpos_b04_local(){"b04-local-financial-snapshot"}else if node.b06_financial.is_some(){"b06-local-financial-snapshot"}else{"cec"},"consensus_ready":node.b06_financial.is_none()&&node.admission.service.consensus_ready()})
    );
    let final_requested = loop {
        tokio::select! {
            _=tokio::signal::ctrl_c()=>break true,
            _=terminate.recv()=>break true,
            _=quiesce.recv()=>break false,
            _=tasks.join_next(),if !tasks.is_empty()=>{},
            _=collectors.join_next(),if !collectors.is_empty()=>{},
            // Keep admitted, not-yet-started work in the bounded queue while a
            // committed-state handoff temporarily pauses local admission. A
            // checkpoint must not drain that queue into readiness failures.
            // Collectors still recheck readiness and current state before any
            // durable reservation or signing operation.
            admission=node.next_admitted(),if collectors.len()<config.collector_workers=>{
                let Ok(lease)=admission else {tokio::time::sleep(Duration::from_millis(250)).await;continue;};
                let node=node.clone();collectors.spawn(async move {
                    let tx=lease.checked().id;
                    let payment=lease.checked().bytes.to_vec();
                    let result=crate::admission::ACTIVE_LEASE.scope(lease.clone(),collector::collect(node.clone(),payment)).await;
                    if let Ok(mut failed)=node.failures.lock(){if let Err(code)=result{if failed.len()>=128{failed.pop_first();}failed.insert(tx,code);}else{failed.remove(&tx);}}
                });
            },
            Some(incoming)=network.incoming.recv()=>{
                if node.awaiting_a8_financial_binding.load(Ordering::Acquire) {let _=incoming.respond(10,&(Code::NotReady as u16).to_le_bytes());continue;}
                if tasks.len()>=config.max_pending {let _=incoming.respond(10,&(Code::Busy as u16).to_le_bytes());continue;}
                let node=node.clone();tasks.spawn(async move {
                    let bytes=incoming.bytes.clone();let worker=node.clone();
                    let checked=node.blocking(move||{
                        let handled=peer::handle(worker.clone(),&bytes);
                        let hint=if matches!(&handled,Err(Code::UnknownAnchor)){peer::unknown_anchor_hint(&worker,&bytes)}else{None};
                        let result=handled.map(|(kind,body)|{let pending=outbox_id(&worker,kind,&body);(kind,body,pending)});
                        Ok((result,hint))
                    }).await;
                    let result=checked.and_then(|value|node.finish_validation(value));
                    let (mut kind,mut body,mut pending)=match result {Ok(response)=>response,Err(code)=>(10,(code as u16).to_le_bytes().to_vec(),None)};
                    // A seal/authority change may have happened after the
                    // blocking worker returned its durable cached response.
                    let emission=peer::validate_response_emission(&node.context,node.descriptor.limits().max_frame_bytes,
                        &incoming.bytes,kind,&body,|vote|node.writer.validate_signed_vote_emission(vote).map_err(error::store));
                    if let Err(code)=if node.admission.service.closing(){Err(Code::NotReady)}else{emission} {kind=10;body=(code as u16).to_le_bytes().to_vec();pending=None;}
                    if incoming.respond_confirmed(kind,&body).await.is_ok()&& let Some(id)=pending{let writer=node.writer.clone();let _=node.blocking(move||writer.mark_delivered(id).map_err(error::store)).await;}
                });
            }
        }
    };
    node.admission.close()?;
    node.set_ready(false)?;
    println!(
        "{}",
        serde_json::json!({"event":"SERVICE_QUIESCING","native_signing_barrier":false,"queued_collectors":node.admission.counts()?.0,"active_collectors":node.admission.counts()?.1})
    );
    crate::work::close(&node.workers)?;
    if let Some(api) = api {
        api.shutdown().await;
    }
    if let Some(private_api) = private_api {
        private_api.shutdown().await;
    }
    node.anchor_sync.close();
    if let Some(anchor_coordinator) = anchor_coordinator {
        anchor_coordinator.abort();
        let _ = anchor_coordinator.await;
    }
    publication_relay.abort();
    let _ = publication_relay.await;
    relay.abort();
    let _ = relay.await;
    monitor.abort();
    let _ = monitor.await;
    collectors.abort_all();
    tasks.abort_all();
    while collectors.join_next().await.is_some() {}
    while tasks.join_next().await.is_some() {}
    crate::work::close_and_drain(&node.workers).await?;
    node.admission.idle().await;
    network.shutdown().await;
    // Join cancelled disk readers as well as proof/writer work. All producers
    // using these reader permits are stopped; ABCI remains independently live.
    let reader_barrier = node
        .readers
        .clone()
        .acquire_many_owned(2)
        .await
        .map_err(|_| Code::SafetyHalt)?;
    drop(reader_barrier);
    node.admission.service.drained()?;
    let drained_status = node
        .read(|node| node.writer.status().map_err(error::store))
        .await?;
    println!(
        "{}",
        serde_json::json!({"event":"FINANCIAL_DRAIN_BARRIER","scope":"node-api-peer-collector-workers; ABCI remains live","financial_signing_barrier":false,"api_available":false,"durable_sequence":drained_status.durable_sequence,"signing_halted":drained_status.signing_halted,"reserve_count":drained_status.reserve_count,"active_workers":crate::work::snapshot(&node.workers)?.active,"active_collectors":node.admission.counts()?.1,"native_signing_barrier":false,"abci_available":node.b06_financial.is_none()})
    );
    if !final_requested {
        loop {
            tokio::select! { _=terminate.recv()=>break, _=tokio::signal::ctrl_c()=>break, _=quiesce.recv()=>{} }
        }
    }
    // API tasks and monitor/coordinator are now gone. Acquiring the entire
    // reader capacity joins any blocking reads abandoned by cancelled waiters.
    let _readers = node
        .readers
        .clone()
        .acquire_many_owned(2)
        .await
        .map_err(|_| Code::SafetyHalt)?;
    if let Some(abci) = abci_server {
        tokio::task::spawn_blocking(move || abci.shutdown())
            .await
            .map_err(|_| Code::SafetyHalt)?
            .map_err(|_| Code::Unavailable)?;
    }
    node.admission.service.stopped()?;
    // All callback and blocking owners have joined. The external owner stops
    // native signing before requesting this final stage; this receipt names
    // only the writer boundary actually owned by this process.
    let stopped_health = node.writer.health_snapshot().map_err(error::store)?;
    let stopped_status = stopped_health.status;
    println!(
        "{}",
        serde_json::json!({"event":"APPLICATION_STOPPED","native_signing_barrier":false,
            "application_signing_barrier":true,"durable_sequence":stopped_status.durable_sequence,
            "reserve_count":stopped_status.reserve_count,"signing_halted":stopped_status.signing_halted,
            "pending_payments":stopped_health.payment_backlog.pending_total,
            "active_workers":crate::work::snapshot(&node.workers)?.active,
            "active_collectors":node.admission.counts()?.1,"abci_joined":true})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_reader_accepts_bounded_large_pending_profiles_and_rejects_one_over() {
        let file = std::env::temp_dir().join(format!("cec-nsr-config-{}.json", std::process::id()));
        let mut config = serde_json::json!({
            "schema":"cec-node-config-v1",
            "engine_genesis":"unused-public-test-genesis",
            "engine_genesis_sha256_hex":"00".repeat(32),
            "config_hash_hex":"00".repeat(32),
            "native_observer":"unused-public-test-observer",
            "profile_dir":"unused-public-test-profile",
            "database":"unused-public-test-database",
            "identity":"unused-public-test-identity",
            "transport_key":"unused-public-test-transport",
            "metrics_token":"unused-public-test-metrics",
            "abci_address":"127.0.0.1:10101",
            "api_address":"127.0.0.1:10102",
            "engine_rpc":"127.0.0.1:10103",
            "engine_node_id":"00".repeat(20),
            "anchor_sync":{"run_id":"00".repeat(16),"guard_directory":"/unused-public-test-guard","sources":[]},
            "routes":[],"verification_workers":1,"proof_threads":1,"collector_workers":1,
            "max_pending":1024,"max_per_peer":1024,"request_timeout_ms":1000
        });
        // Current history is an operational selection, exclusive with each
        // exact historical service. Never silently prefer one incoming field.
        let mut selection: Config = serde_json::from_value(config.clone()).unwrap();
        assert!(selection.selected_financial_history().unwrap().is_none());
        let history = crate::B06FinancialHistory {
            schema: "cec-dpos-b10-integrated-financial-history-v1".into(),
            acquisition_source: "native-selected-independent-header-pin".into(),
            blocks: PathBuf::from(cec_core::pndr_dpos_b10_p6_binding::RUN_ROOT)
                .join("public/blocks"),
            independent_pin: PathBuf::from(cec_core::pndr_dpos_b10_p6_binding::RUN_ROOT)
                .join("independent-pin-21.json"),
            independent_pin_sha256_hex: "01".repeat(32),
            expected_anchor_height: 21,
            verification_budget_ms: 60_000,
        };
        selection.current_financial_history = Some(history.clone());
        assert!(selection.selected_financial_history().unwrap().is_some());
        selection.dpos_b06_financial_history = Some(history.clone());
        assert!(selection.selected_financial_history().is_err());
        selection.dpos_b06_financial_history = None;
        selection.dpos_b04_financial_history = Some(history);
        assert!(selection.selected_financial_history().is_err());
        for (pending, per_peer, accepted) in [
            (1, 1, true),
            (256, 256, true),
            (1024, 1024, true),
            (1025, 1024, false),
            (1024, 1025, false),
            (0, 1, false),
            (usize::MAX, 1, false),
        ] {
            config["max_pending"] = pending.into();
            config["max_per_peer"] = per_peer.into();
            fs::write(&file, serde_json::to_vec(&config).unwrap()).unwrap();
            let result = read_config(&file);
            fs::remove_file(&file).unwrap();
            assert_eq!(
                result.is_ok(),
                accepted,
                "pending={pending},per_peer={per_peer}"
            );
        }
    }

    #[tokio::test]
    async fn stalled_disk_read_keeps_io_live_and_cancellation_does_not_release_capacity() {
        let readers = Arc::new(Semaphore::new(1));
        let (entered, observed) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::sync_channel(1);
        let limits = readers.clone();
        let job = tokio::spawn(async move {
            storage_read(limits, move || {
                let _ = entered.send(());
                blocked
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|_| Code::StorageFailure)?;
                Ok(())
            })
            .await
        });
        observed.await.unwrap();
        assert_eq!(
            storage_read(readers.clone(), || Ok(())).await,
            Err(Code::Busy)
        );
        job.abort();
        assert!(job.await.unwrap_err().is_cancelled());
        assert_eq!(readers.available_permits(), 0);
        // This test uses one I/O worker. A blocking DB read on that worker
        // would prevent this independent timer from completing promptly.
        let started = Instant::now();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(started.elapsed() < Duration::from_secs(1));
        release.send(()).unwrap();
        let permit = tokio::time::timeout(Duration::from_secs(1), readers.acquire())
            .await
            .unwrap()
            .unwrap();
        drop(permit);
        assert_eq!(readers.available_permits(), 1);
    }
}
/// The same selected current native genesis validates with its explicit local
/// permit and refuses without it before any writer or listener is opened.
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
#[ignore = "requires selected current NAM native configuration"]
fn nam_runtime_startup_requires_exact_local_permit_before_state_or_listener() {
    let path = PathBuf::from(std::env::var_os("CEC_NAM_NODE_CONFIG").expect("NAM_NODE_CONFIG"));
    let mut config = read_config(&path).unwrap();
    let profile = NamProfileFiles::load(&config.profile_dir).unwrap();
    let selected = load_admitted_genesis(&config, &profile).unwrap();
    assert!(selected.ledger().descriptor().network_admission_allowed());
    config.pndr_local_authorization = None;
    assert!(matches!(
        load_admitted_genesis(&config, &profile),
        Err(Code::FastPathDisabled)
    ));
}

/// The actual retained I5 genesis must reach the production admission seam;
/// an ordinary NAM loader or absent permit cannot admit that same context.
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
#[ignore = "requires selected original I5 native configuration; read-only"]
fn dpos_i5_runtime_startup_requires_distinct_original_permit() {
    let path =
        PathBuf::from(std::env::var_os("CEC_DPOS_I5_NODE_CONFIG").expect("DPOS_NODE_CONFIG"));
    let mut config = read_config(&path).unwrap();
    let profile = NamProfileFiles::load(&config.profile_dir).unwrap();
    let selected = load_admitted_genesis(&config, &profile).unwrap();
    assert!(selected.ledger().descriptor().dpos_enabled());
    assert!(selected.ledger().descriptor().network_admission_allowed());
    let authorization = private(
        config.pndr_local_authorization.as_ref().unwrap(),
        cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES as u64,
    )
    .unwrap();
    assert!(
        ApplicationGenesis::load_nam_local(
            &config.native_observer,
            &config.engine_genesis,
            cec_api::id(&config.engine_genesis_sha256_hex).unwrap(),
            cec_api::id(&config.config_hash_hex).unwrap(),
            profile.artifacts(),
            profile.trust(),
            &authorization,
        )
        .is_err()
    );
    config.pndr_local_authorization = None;
    assert!(matches!(
        load_admitted_genesis(&config, &profile),
        Err(Code::FastPathDisabled)
    ));
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
#[ignore = "requires original I5 writer; no engine, signing or financial operation"]
fn dpos_i5_retained_application_joins_original_native_evidence_source() {
    use sha2::{Digest, Sha256};
    let path =
        PathBuf::from(std::env::var_os("CEC_DPOS_I5_NODE_CONFIG").expect("DPOS_NODE_CONFIG"));
    let config = read_config(&path).unwrap();
    let profile = NamProfileFiles::load(&config.profile_dir).unwrap();
    let genesis = load_admitted_genesis(&config, &profile).unwrap();
    assert!(genesis.ledger().descriptor().dpos_enabled());
    let continuity = config.identity.join("cec-continuity.bin");
    let before = Sha256::digest(fs::read(&continuity).unwrap());
    let writer = Arc::new(
        DurableWriter::open_nam_with_limits(
            WriterConfig {
                database: config.database.clone(),
                identity: config.identity.clone(),
            },
            genesis.ledger().clone(),
            WriterResourceLimits {
                proof_workers: config.verification_workers,
                queued_verifications: config.max_pending,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    assert_eq!(writer.committed_head().unwrap().height, 0);
    assert!(matches!(
        CecApplication::new(writer.clone(), genesis.clone()),
        Err(cec_store::StoreError::Configuration)
    ));
    let application = assemble_application(&config, writer.clone(), genesis).unwrap();
    assert_eq!(writer.committed_head().unwrap().height, 0);
    drop(application);
    drop(writer);
    assert_eq!(Sha256::digest(fs::read(continuity).unwrap()), before);
}

#[cfg(test)]
#[test]
#[ignore = "one-thread setup-only deadline diagnostic; no proof, state or service"]
fn dpos_i5_cold_claim_artifacts_setup_diagnostic() {
    assert_eq!(std::env::var("RAYON_NUM_THREADS").unwrap(), "1");
    let started = Instant::now();
    let cold = cec_nam::dpos::Artifacts::shared().unwrap();
    let cold_elapsed = started.elapsed();
    let started = Instant::now();
    let warm = cec_nam::dpos::Artifacts::shared().unwrap();
    let warm_elapsed = started.elapsed();
    assert!(Arc::ptr_eq(&cold, &warm));
    assert_eq!(cold.setup.len(), 4);
    eprintln!(
        "DPOS_I5_SETUP_DIAGNOSTIC threads=1 cold_ms={} warm_us={} fits_30000ms={} profile={}",
        cold_elapsed.as_millis(),
        warm_elapsed.as_micros(),
        cold_elapsed < Duration::from_secs(30),
        hex::encode(cec_nam::dpos::Artifacts::profile()),
    );
    for (inputs, outputs, elapsed) in &cold.setup {
        eprintln!(
            "DPOS_I5_SETUP_SHAPE inputs={inputs} outputs={outputs} elapsed_ms={}",
            elapsed.as_millis()
        );
    }
}
