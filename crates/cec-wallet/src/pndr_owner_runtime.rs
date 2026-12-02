//! Public, default-off headless entry point for an already enrolled PNDR owner.
//!
//! The private launch configuration selects exact local artifacts and enrolled
//! authorities. Payment commands carry no signing material or provider inputs.
//! Opening unpublished and published state are explicit separate operations;
//! failure never triggers enrollment, bootstrap, reset or a different opener.

use crate::{
    pndr_contact_runtime::ContactRuntime,
    pndr_import_history,
    pndr_owner_backend::{PndrOwnerBackend, PndrOwnerBackendConfig, ReleaseTarget},
    pndr_owner_services::{OwnerServiceConfig, PndrOwnerServices, WorkerPin},
    pndr_request_mailbox::{PinnedRequestMailboxWorker, RequestCatalogFloor},
    pndr_request_runtime::{RequestMailboxConfig, RequestRuntime, RequestRuntimeConfig},
    pndr_request_worker::PinnedRequestWorker,
    pndr_seal::PinnedSealWorker,
    pndr_send_contact::PinnedContactWorker,
    runtime_actor::{ActorError, ActorReport, RuntimeActor},
    wallet_store::pndr_workflow_store::{
        ContactTransferRecoveryRequest, OwnerProofRecoveryRequest,
    },
    wallet_v2::WalletV2,
};
use cec_abci::genesis::ApplicationGenesis;
use cec_core::Id;
use cec_crypto::pndr_contacts::RequestContext;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool, mpsc::SyncSender},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[cfg(test)]
pub(crate) use crate::pndr_owner_backend::test_hold_b06_proof_completion;

#[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
#[doc(hidden)]
pub mod s22_funding;

pub const SCHEMA: &str = "cec-pndr-owner-runtime-v3";
pub(crate) const RESTORE_INCOMPLETE_MARKER: &str = "pndr-restore-incomplete";

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedFile {
    pub path: PathBuf,
    pub sha256_hex: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContextBinding {
    pub network_hex: String,
    pub config_hex: String,
    pub profile_hex: String,
    pub genesis_hex: String,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenMode {
    Unpublished,
    Published,
}

/// Explicit fixture release has no remote transport. Private release consumes
/// the existing original-manifest selection, including its normal trust checks.
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReleaseSettings {
    OfflineFixture {
        path: PathBuf,
    },
    Private {
        selection: PinnedFile,
        maximum_response_bytes: usize,
        timeout_ms: u64,
    },
    #[cfg(feature = "pndr-local-network-candidate")]
    Local {
        authorization: PinnedFile,
        api_address: String,
        maximum_response_bytes: usize,
        timeout_ms: u64,
    },
}

#[cfg(all(
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    target_os = "linux"
))]
pub(crate) use crate::native_session::swap_custody::SelectedBitcoinRuntime;
#[cfg(not(all(
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    target_os = "linux"
)))]
pub(crate) type SelectedBitcoinRuntime = std::convert::Infallible;

/// Optional in-process scheduling only; no serialized financial authority.
pub(crate) type NativeReadyHook = Arc<dyn Fn() -> cec_api::Result<()> + Send + Sync>;
type OwnedContactStartup<'a> =
    &'a dyn Fn(&mut WalletV2, &ApplicationGenesis, &PndrOwnerServices) -> crate::Result<()>;
enum S18StartupUse<'a> {
    Change(OwnedContactStartup<'a>),
    PeerIntake(OwnedContactStartup<'a>),
}
struct S18ServiceStartup<'a> {
    valid_until: u64,
    require_reviewed_change: bool,
    admit: &'a dyn Fn() -> crate::Result<()>,
    purpose: S18StartupUse<'a>,
}
pub(crate) type NativeResponseHook =
    Arc<dyn Fn(&cec_api::Response) -> cec_api::Result<()> + Send + Sync>;

/// This is constructed only from a genesis with its checked local permit.
/// It cannot reinterpret a selected Tor route or accept a caller's allow flag.
#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) struct CheckedLocalSelection {
    context: cec_core::wire::Context,
    genesis: Id,
    engine: Id,
    authorization: Id,
    address: std::net::SocketAddr,
    pin: Vec<u8>,
    deadline: Option<Instant>,
    native_ready: Option<NativeReadyHook>,
    native_response: Option<NativeResponseHook>,
}

#[cfg(feature = "pndr-local-network-candidate")]
fn local_api_endpoint(
    manifest: &serde_json::Value,
    selected: &str,
) -> Result<std::net::SocketAddr> {
    let address: std::net::SocketAddr = selected.parse().map_err(|_| Error::Configuration)?;
    let nodes = manifest["nodes"].as_array().ok_or(Error::Configuration)?;
    if !address.ip().is_loopback()
        || address.port() == 0
        || address.to_string() != selected
        || if manifest["schema_version"] == cec_core::dpos_s02_candidate::AUTHORIZATION_SCHEMA {
            nodes.len() != cec_core::pndr_dpos_b10_a8_binding::ROLE_COUNT
        } else if manifest["schema_version"] == "cec-dpos-i5-local-network-authorization-v1" {
            nodes.len() != 1
        } else if manifest["schema_version"]
            == cec_core::pndr_dpos_b10_a1_binding::AUTHORIZATION_SCHEMA
            || manifest["schema_version"]
                == cec_core::pndr_dpos_b10_a6_binding::AUTHORIZATION_SCHEMA
            || manifest["schema_version"]
                == cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_AUTHORIZATION_SCHEMA
        {
            nodes.is_empty() || nodes.len() > cec_core::pndr_dpos_b10_p6_binding::MEMBERS
        } else if manifest["schema_version"]
            == cec_core::pndr_dpos_b10_p7_binding::AUTHORIZATION_SCHEMA
        {
            nodes.is_empty() || nodes.len() > cec_core::pndr_dpos_b10_p7_binding::MEMBERS
        } else if manifest["schema_version"]
            == cec_core::pndr_dpos_b10_p6_binding::AUTHORIZATION_SCHEMA
        {
            nodes.is_empty() || nodes.len() > cec_core::pndr_dpos_b10_p6_binding::MEMBERS
        } else if manifest["schema_version"]
            == cec_core::pndr_dpos_b10_p5_binding::AUTHORIZATION_SCHEMA
        {
            nodes.is_empty() || nodes.len() > cec_core::pndr_dpos_b10_p5_binding::MEMBERS
        } else if matches!(
            manifest["schema_version"].as_str(),
            Some(
                "cec-swaps-s04-local-network-authorization-v1"
                    | "cec-swaps-s05-local-network-authorization-v1"
                    | "cec-swaps-s09-local-network-authorization-v1"
                    | "cec-swaps-s18-local-network-authorization-v1"
                    | "cec-dpos-s06-local-network-authorization-v3"
                    | cec_core::pndr_dpos_s06_binding::GUI_S18_AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_installed_binding::AUTHORIZATION_SCHEMA
                    | cec_core::pndr_dpos_b04_binding::AUTHORIZATION_SCHEMA
                    | cec_core::pndr_dpos_b06_binding::AUTHORIZATION_SCHEMA
                    | "cec-wallet-w04-w05-s01b-local-network-authorization-v1"
                    | "cec-wallet-w04-w05-s02-local-network-authorization-v1"
                    | cec_core::pndr_wallet_s08_binding::AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_s09_binding::AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_s10_binding::AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_s05b_binding::AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_gui_s11_binding::AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_gui_s25_binding::AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_w06_s06_binding::AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_w06_s06_r2_binding::PRIMARY_AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT_AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_w06_s06_r2_binding::R3_AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY_AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY_AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT_AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT_AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL_AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL_AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_w06_s09_binding::PRIMARY_AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_w06_s09_binding::REPLACEMENT_AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_w06_s09_binding::FINAL_AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_w06_s09_binding::R2_PRIMARY_AUTHORIZATION_SCHEMA
                    | cec_core::pndr_wallet_w06_s09_binding::R2_REPLACEMENT_AUTHORIZATION_SCHEMA
                    | "cec-dpos-s05-p6-local-network-authorization-v1"
                    | "cec-dpos-s05-p7-local-network-authorization-v1"
                    | "cec-dpos-s05-p9-local-network-authorization-v1"
                    | "cec-dpos-s05-p10-local-network-authorization-v1"
                    | "cec-dpos-s05-p11-local-network-authorization-v1"
                    | "cec-nam-s10-local-network-authorization-v1"
                    | "cec-nam-s12-local-network-authorization-v1"
            )
        ) {
            nodes.len() != 4
        } else {
            !matches!(nodes.len(), 4 | 9)
        }
        || nodes
            .iter()
            .filter(|node| node["api_address"].as_str() == Some(selected))
            .count()
            != 1
    {
        return Err(Error::Configuration);
    }
    Ok(address)
}

/// Route the saved local API selection to the same member's public native
/// engine. The owning loader still authenticates the complete permit/context.
pub(crate) fn s02_native_endpoint(
    manifest: &serde_json::Value,
    selected: &str,
) -> Result<(PathBuf, std::net::SocketAddr)> {
    use cec_core::{dpos_s02_candidate as s02, pndr_dpos_b10_a8_binding as a8};
    let run = Path::new(manifest["run_root"].as_str().ok_or(Error::Configuration)?);
    let nodes = manifest["nodes"].as_array().ok_or(Error::Configuration)?;
    let address: std::net::SocketAddr = selected.parse().map_err(|_| Error::Configuration)?;
    if manifest["schema_version"] != s02::AUTHORIZATION_SCHEMA
        || !s02::checked_run_root(run)
        || nodes.len() != a8::ROLE_COUNT
        || !address.ip().is_loopback()
        || address.port() == 0
        || address.to_string() != selected
    {
        return Err(Error::Configuration);
    }
    let mut selected_nodes = nodes
        .iter()
        .enumerate()
        .filter(|(_, node)| node["api_address"].as_str() == Some(selected));
    let (index, node) = selected_nodes.next().ok_or(Error::Configuration)?;
    let engine = run
        .join(a8::role_home(index).ok_or(Error::Configuration)?)
        .join("engine/config/genesis.json");
    let rpc: std::net::SocketAddr = node["engine_rpc"]
        .as_str()
        .ok_or(Error::Configuration)?
        .parse()
        .map_err(|_| Error::Configuration)?;
    if selected_nodes.next().is_some()
        || node["engine_config_path"].as_str() != engine.with_file_name("config.toml").to_str()
        || !rpc.ip().is_loopback()
        || rpc.port() == 0
    {
        return Err(Error::Configuration);
    }
    Ok((engine, rpc))
}

/// Select only the already checked local capability. Parsing raw JSON never
/// creates this value; the genesis loader owns context, root and finite bounds.
#[cfg(feature = "pndr-local-network-candidate")]
fn retained_runtime_schema(
    permit: &cec_ledger::local_authorization::LocalPndrAuthorization,
) -> Result<&'static str> {
    if permit.b10_owner().is_none() || permit.retained_execution_limit().is_none() {
        return Err(Error::Configuration);
    }
    if permit.retained_owner_frontier_authorization().is_some()
        && permit.manifest()["capability"] == "inactive-synthetic-local-only"
    {
        return Ok(cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_AUTHORIZATION_SCHEMA);
    }
    if permit.manifest()["schema_version"]
        == cec_core::pndr_dpos_b10_a6_binding::AUTHORIZATION_SCHEMA
        && permit.manifest()["capability"] == "inactive-synthetic-local-only"
    {
        Ok(cec_core::pndr_dpos_b10_a6_binding::AUTHORIZATION_SCHEMA)
    } else if permit.manifest()["schema_version"]
        == cec_core::pndr_dpos_b10_a1_binding::AUTHORIZATION_SCHEMA
        && permit.retained_execution_limit()
            == Some(cec_core::pndr_dpos_b10_a1_binding::PRIMARY_MAX_HEIGHT)
        && permit.manifest()["run_root"].as_str()
            == Some(cec_core::pndr_dpos_b10_a1_binding::RUN_ROOT)
    {
        Ok(cec_core::pndr_dpos_b10_a1_binding::AUTHORIZATION_SCHEMA)
    } else {
        Err(Error::Configuration)
    }
}

/// Derive from the configured pinned engine file, never the permit's claimed
/// run_root. The owning genesis loader repeats canonical root/path validation.
#[cfg(feature = "pndr-local-network-candidate")]
fn retained_configured_root(engine: &Path) -> Result<&Path> {
    let root = engine.ancestors().nth(3).ok_or(Error::Configuration)?;
    if !root.is_absolute() || engine != root.join("engine/config/genesis.json") {
        return Err(Error::Configuration);
    }
    Ok(root)
}

#[cfg(feature = "pndr-local-network-candidate")]
fn local_selection_pin(
    context: cec_core::wire::Context,
    genesis: Id,
    engine: Id,
    authorization: Id,
    address: std::net::SocketAddr,
) -> Vec<u8> {
    let mut pin = b"CEC-PNDR-LOCAL-LOOPBACK-v1\0".to_vec();
    for binding in [
        context.network,
        context.config,
        context.profile,
        genesis,
        engine,
        authorization,
    ] {
        pin.extend_from_slice(&binding);
    }
    pin.extend_from_slice(address.to_string().as_bytes());
    pin
}

#[cfg(feature = "pndr-local-network-candidate")]
impl CheckedLocalSelection {
    pub(crate) fn check(
        genesis: &ApplicationGenesis,
        authorization: Id,
        selected: &str,
    ) -> Result<Self> {
        let permit = genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .ok_or(Error::Configuration)?;
        let descriptor = genesis.ledger().descriptor();
        let expected_schema = if descriptor.dpos_s02_candidate() {
            if !descriptor.network_admission_allowed()
                || permit.retained_live().is_none()
                || permit.b10_owner().is_none()
            {
                return Err(Error::Configuration);
            }
            cec_core::pndr_dpos_s02_binding::verify_manifest(permit.manifest())
                .map_err(|_| Error::Configuration)?;
            cec_core::dpos_s02_candidate::AUTHORIZATION_SCHEMA
        } else if descriptor.dpos_b10_retained_local() {
            if !descriptor.network_admission_allowed() {
                return Err(Error::Configuration);
            }
            retained_runtime_schema(permit)?
        } else if descriptor.dpos_b10_lifetime_local() {
            if !descriptor.network_admission_allowed() || permit.b10_owner().is_none() {
                return Err(Error::Configuration);
            }
            cec_core::pndr_dpos_b10_p7_binding::AUTHORIZATION_SCHEMA
        } else if descriptor.dpos_b10_integrated_local() {
            if !descriptor.network_admission_allowed() || permit.b10_owner().is_none() {
                return Err(Error::Configuration);
            }
            cec_core::pndr_dpos_b10_p6_binding::AUTHORIZATION_SCHEMA
        } else if descriptor.native_swap_admission() {
            if !descriptor.network_admission_allowed() || permit.b10_owner().is_none() {
                return Err(Error::Configuration);
            }
            cec_core::pndr_dpos_b10_p5_binding::AUTHORIZATION_SCHEMA
        } else if descriptor.swaps_s18_local() {
            if !descriptor.dpos_enabled()
                || !descriptor.nam_genesis().partition().is_dpos()
                || !descriptor.network_admission_allowed()
            {
                return Err(Error::Configuration);
            }
            cec_core::pndr_swaps_s18_binding::verify(&permit.manifest()["pndr_binding"])
                .map_err(|_| Error::Configuration)?;
            "cec-swaps-s18-local-network-authorization-v1"
        } else if descriptor.swaps_s09_local() {
            if !descriptor.dpos_enabled()
                || !descriptor.nam_genesis().partition().is_dpos()
                || !descriptor.network_admission_allowed()
            {
                return Err(Error::Configuration);
            }
            cec_core::pndr_swaps_s09_binding::verify(&permit.manifest()["pndr_binding"])
                .map_err(|_| Error::Configuration)?;
            "cec-swaps-s09-local-network-authorization-v1"
        } else if descriptor.swaps_s08_local() {
            if !descriptor.dpos_enabled()
                || !descriptor.nam_genesis().partition().is_dpos()
                || !descriptor.network_admission_allowed()
            {
                return Err(Error::Configuration);
            }
            cec_core::pndr_swaps_s08_binding::verify(&permit.manifest()["pndr_binding"])
                .map_err(|_| Error::Configuration)?;
            "cec-swaps-s08-local-network-authorization-v1"
        } else if descriptor.swaps_s07_local() {
            if !descriptor.dpos_enabled()
                || !descriptor.nam_genesis().partition().is_dpos()
                || !descriptor.network_admission_allowed()
            {
                return Err(Error::Configuration);
            }
            cec_core::pndr_swaps_s07_binding::verify(&permit.manifest()["pndr_binding"])
                .map_err(|_| Error::Configuration)?;
            "cec-swaps-s07-local-network-authorization-v1"
        } else if descriptor.swaps_s06_local() {
            if !descriptor.dpos_enabled()
                || !descriptor.nam_genesis().partition().is_dpos()
                || !descriptor.network_admission_allowed()
            {
                return Err(Error::Configuration);
            }
            cec_core::pndr_swaps_s06_binding::verify(&permit.manifest()["pndr_binding"])
                .map_err(|_| Error::Configuration)?;
            "cec-swaps-s06-local-network-authorization-v1"
        } else if descriptor.swaps_s05_local() {
            if !descriptor.dpos_enabled()
                || !descriptor.nam_genesis().partition().is_dpos()
                || !descriptor.network_admission_allowed()
            {
                return Err(Error::Configuration);
            }
            cec_core::pndr_swaps_s05_binding::verify(&permit.manifest()["pndr_binding"])
                .map_err(|_| Error::Configuration)?;
            "cec-swaps-s05-local-network-authorization-v1"
        } else if descriptor.swaps_s04_local() {
            if !descriptor.dpos_enabled()
                || !descriptor.nam_genesis().partition().is_dpos()
                || !descriptor.network_admission_allowed()
            {
                return Err(Error::Configuration);
            }
            cec_core::pndr_swaps_s04_binding::verify(&permit.manifest()["pndr_binding"])
                .map_err(|_| Error::Configuration)?;
            "cec-swaps-s04-local-network-authorization-v1"
        } else if descriptor.dpos_enabled() {
            if !descriptor.nam_genesis().partition().is_dpos()
                || !descriptor.network_admission_allowed()
            {
                return Err(Error::Configuration);
            }
            let raw: serde_json::Value =
                serde_json::from_slice(descriptor.bytes()).map_err(|_| Error::Configuration)?;
            if descriptor.dpos_b04_local() {
                cec_core::pndr_dpos_b04_binding::verify(&permit.manifest()["pndr_binding"])
                    .map_err(|_| Error::Configuration)?;
                cec_core::pndr_dpos_b04_binding::AUTHORIZATION_SCHEMA
            } else if descriptor.dpos_b06_local() {
                cec_core::pndr_dpos_b06_binding::verify(&permit.manifest()["pndr_binding"])
                    .map_err(|_| Error::Configuration)?;
                cec_core::pndr_dpos_b06_binding::AUTHORIZATION_SCHEMA
            } else if raw["schema_version"] == "cec-network-dpos-s06-local-v3" {
                cec_core::pndr_dpos_s06_binding::verify(&permit.manifest()["pndr_binding"])
                    .map_err(|_| Error::Configuration)?;
                if let Some(route) = permit.manifest()["schema_version"]
                    .as_str()
                    .and_then(cec_core::pndr_wallet_w06_s09_binding::for_authorization)
                {
                    cec_core::pndr_wallet_w06_s09_binding::verify_manifest(permit.manifest())
                        .map_err(|_| Error::Configuration)?;
                    route.authorization
                } else if let Some(route) = permit.manifest()["schema_version"]
                    .as_str()
                    .and_then(cec_core::pndr_wallet_w06_s06_r2_binding::for_authorization)
                {
                    cec_core::pndr_wallet_w06_s06_r2_binding::verify_manifest(permit.manifest())
                        .map_err(|_| Error::Configuration)?;
                    route.authorization
                } else if permit.manifest()["schema_version"]
                    == cec_core::pndr_wallet_w06_s06_binding::AUTHORIZATION_SCHEMA
                {
                    cec_core::pndr_wallet_w06_s06_binding::verify(
                        &permit.manifest()["pndr_binding"],
                    )
                    .map_err(|_| Error::Configuration)?;
                    cec_core::pndr_wallet_w06_s06_binding::AUTHORIZATION_SCHEMA
                } else if permit.manifest()["schema_version"]
                    == cec_core::pndr_wallet_s05b_binding::AUTHORIZATION_SCHEMA
                {
                    cec_core::pndr_wallet_s05b_binding::verify(&permit.manifest()["pndr_binding"])
                        .map_err(|_| Error::Configuration)?;
                    cec_core::pndr_wallet_s05b_binding::AUTHORIZATION_SCHEMA
                } else if permit.manifest()["schema_version"]
                    == cec_core::pndr_wallet_gui_s11_binding::AUTHORIZATION_SCHEMA
                {
                    cec_core::pndr_wallet_gui_s11_binding::verify(&permit.manifest()["pndr_binding"])
                        .map_err(|_| Error::Configuration)?;
                    cec_core::pndr_wallet_gui_s11_binding::AUTHORIZATION_SCHEMA
                } else if permit.manifest()["schema_version"]
                    == cec_core::pndr_wallet_s10_binding::AUTHORIZATION_SCHEMA
                {
                    cec_core::pndr_wallet_s10_binding::verify(&permit.manifest()["pndr_binding"])
                        .map_err(|_| Error::Configuration)?;
                    cec_core::pndr_wallet_s10_binding::AUTHORIZATION_SCHEMA
                } else if permit.manifest()["schema_version"]
                    == cec_core::pndr_wallet_s09_binding::AUTHORIZATION_SCHEMA
                {
                    cec_core::pndr_wallet_s09_binding::verify(&permit.manifest()["pndr_binding"])
                        .map_err(|_| Error::Configuration)?;
                    cec_core::pndr_wallet_s09_binding::AUTHORIZATION_SCHEMA
                } else if permit.manifest()["schema_version"]
                    == cec_core::pndr_wallet_s08_binding::AUTHORIZATION_SCHEMA
                {
                    cec_core::pndr_wallet_s08_binding::verify(&permit.manifest()["pndr_binding"])
                        .map_err(|_| Error::Configuration)?;
                    cec_core::pndr_wallet_s08_binding::AUTHORIZATION_SCHEMA
                } else if permit.manifest()["schema_version"]
                    == "cec-wallet-w04-w05-s02-local-network-authorization-v1"
                {
                    cec_core::pndr_wallet_s02_binding::verify(&permit.manifest()["pndr_binding"])
                        .map_err(|_| Error::Configuration)?;
                    "cec-wallet-w04-w05-s02-local-network-authorization-v1"
                } else if permit.manifest()["schema_version"]
                    == "cec-wallet-w04-w05-s01b-local-network-authorization-v1"
                {
                    cec_core::pndr_wallet_s01b_binding::verify(&permit.manifest()["pndr_binding"])
                        .map_err(|_| Error::Configuration)?;
                    "cec-wallet-w04-w05-s01b-local-network-authorization-v1"
                } else if permit.manifest()["schema_version"]
                    == cec_core::pndr_wallet_gui_s25_binding::AUTHORIZATION_SCHEMA
                {
                    cec_core::pndr_wallet_gui_s25_binding::verify_manifest(permit.manifest())
                        .map_err(|_| Error::Configuration)?;
                    cec_core::pndr_wallet_gui_s25_binding::AUTHORIZATION_SCHEMA
                } else if permit.manifest()["schema_version"]
                    == cec_core::pndr_dpos_s06_binding::GUI_S18_AUTHORIZATION_SCHEMA
                {
                    cec_core::pndr_dpos_s06_binding::verify(&permit.manifest()["pndr_binding"])
                        .map_err(|_| Error::Configuration)?;
                    cec_core::pndr_dpos_s06_binding::GUI_S18_AUTHORIZATION_SCHEMA
                } else if permit.manifest()["schema_version"]
                    == cec_core::pndr_wallet_installed_binding::AUTHORIZATION_SCHEMA
                {
                    cec_core::pndr_wallet_installed_binding::verify_manifest(permit.manifest())
                        .map_err(|_| Error::Configuration)?;
                    cec_core::pndr_wallet_installed_binding::AUTHORIZATION_SCHEMA
                } else {
                    "cec-dpos-s06-local-network-authorization-v3"
                }
            } else if raw["schema_version"] == "cec-network-nam-s12-local-v1" {
                cec_core::pndr_nam_s12_binding::verify(&permit.manifest()["pndr_binding"])
                    .map_err(|_| Error::Configuration)?;
                "cec-nam-s12-local-network-authorization-v1"
            } else if raw["schema_version"] == "cec-network-nam-s10-local-v1" {
                cec_core::pndr_nam_s10_binding::verify(&permit.manifest()["pndr_binding"])
                    .map_err(|_| Error::Configuration)?;
                "cec-nam-s10-local-network-authorization-v1"
            } else if raw["schema_version"] == "cec-network-dpos-s05-p11-local-v1" {
                cec_core::pndr_p11_binding::verify(&permit.manifest()["pndr_binding"])
                    .map_err(|_| Error::Configuration)?;
                "cec-dpos-s05-p11-local-network-authorization-v1"
            } else if raw["schema_version"] == "cec-network-dpos-s05-p10-local-v1" {
                cec_core::pndr_p10_binding::verify(&permit.manifest()["pndr_binding"])
                    .map_err(|_| Error::Configuration)?;
                "cec-dpos-s05-p10-local-network-authorization-v1"
            } else if raw["schema_version"] == "cec-network-dpos-s05-p9-local-v1" {
                cec_core::pndr_p9_binding::verify(&permit.manifest()["pndr_binding"])
                    .map_err(|_| Error::Configuration)?;
                "cec-dpos-s05-p9-local-network-authorization-v1"
            } else if raw["schema_version"] == "cec-network-dpos-s05-p6-local-v1" {
                cec_core::pndr_p6_binding::verify(&permit.manifest()["pndr_binding"])
                    .map_err(|_| Error::Configuration)?;
                "cec-dpos-s05-p6-local-network-authorization-v1"
            } else if raw["schema_version"] == "cec-network-dpos-s05-p7-local-v1" {
                cec_core::pndr_p7_binding::verify(&permit.manifest()["pndr_binding"])
                    .map_err(|_| Error::Configuration)?;
                "cec-dpos-s05-p7-local-network-authorization-v1"
            } else {
                "cec-dpos-i5-local-network-authorization-v1"
            }
        } else {
            "cec-nam-local-network-authorization-v1"
        };
        if permit.manifest()["schema_version"] != expected_schema {
            return Err(Error::Configuration);
        }
        let raw = cec_core::cj::encode(permit.manifest()).map_err(|_| Error::Configuration)?;
        if <Id>::from(Sha256::digest(&raw)) != authorization {
            return Err(Error::ArtifactPin);
        }
        let address = local_api_endpoint(permit.manifest(), selected)?;
        let context = genesis.ledger().context();
        let genesis_hash = genesis.ledger().genesis_hash();
        let engine = genesis.engine_sha256();
        Ok(Self {
            context,
            genesis: genesis_hash,
            engine,
            authorization,
            address,
            pin: local_selection_pin(context, genesis_hash, engine, authorization, address),
            deadline: None,
            native_ready: None,
            native_response: None,
        })
    }
    pub(crate) fn durable_pin(&self) -> &[u8] {
        &self.pin
    }
    /// Original in-process parent only; never serialized or refreshed by IPC.
    pub(crate) fn request_deadline(&self) -> Option<Instant> {
        match (
            self.deadline,
            cec_abci::pndr_transport::current_request_deadline(),
        ) {
            (Some(explicit), Some(current)) => Some(explicit.min(current)),
            (explicit, current) => explicit.or(current),
        }
    }
    pub(crate) fn matches_genesis(&self, genesis: &ApplicationGenesis) -> bool {
        self.context == genesis.ledger().context()
            && self.genesis == genesis.ledger().genesis_hash()
            && self.engine == genesis.engine_sha256()
            && genesis
                .ledger()
                .descriptor()
                .local_pndr_authorization()
                .is_some_and(|permit| {
                    cec_core::cj::encode(permit.manifest()).is_ok_and(|raw| {
                        <Id>::from(Sha256::digest(&raw)) == self.authorization
                            && local_api_endpoint(permit.manifest(), &self.address.to_string())
                                .is_ok()
                    })
                })
    }
    pub(crate) fn native_ready(&self) -> Option<NativeReadyHook> {
        self.native_ready.clone()
    }

    /// Schedule the isolated installed owner's ordinary payment against the
    /// selected node's live financial readiness. Every actual submission still
    /// runs the existing protected write guard and the node's admission check.
    pub(crate) fn wait_for_gui_s18_submission_readiness(
        &self,
        allowance: Duration,
        check_current_owner: impl Fn() -> cec_api::Result<()>,
    ) -> cec_api::Result<Duration> {
        use cec_api::Code;

        let started = Instant::now();
        let end = started.checked_add(allowance).ok_or(Code::Unavailable)?;
        if self.request_deadline().is_some_and(|parent| end > parent) {
            return Err(Code::Unavailable);
        }
        let remaining = || {
            end.checked_duration_since(Instant::now())
                .filter(|time| !time.is_zero())
                .ok_or(Code::Unavailable)
        };
        let config = hex::encode(self.context.config);
        let profile = hex::encode(self.context.profile);
        loop {
            check_current_owner()?;
            let health = cec_api::http::post_blocking(
                self.address,
                &cec_api::Request::GetHealth,
                64 * 1024,
                remaining()?,
            )?
            .into_result()?;
            if health["config_hash_hex"] != config || health["profile_id_hex"] != profile {
                return Err(Code::WrongProfile);
            }
            let ready = health["ready"].as_bool().ok_or(Code::Malformed)?;
            let consensus = health["consensus_ready"].as_bool().ok_or(Code::Malformed)?;
            let financial = health["financial"]["ready"].as_bool().ok_or(Code::Malformed)?;
            let halted = health["signing_halted"].as_bool().ok_or(Code::Malformed)?;
            if halted {
                return Err(Code::SafetyHalt);
            }
            if ready && consensus && financial {
                check_current_owner()?;
                eprintln!(
                    "PNDR_SUBMIT stage=NATIVE_ADMISSION_READY elapsed_ms={}",
                    started.elapsed().as_millis()
                );
                return remaining();
            }
            std::thread::sleep(Duration::from_millis(250).min(remaining()?));
        }
    }

    /// Observe the exact contribution artifact already retained by the node.
    /// This route cannot certify, submit or install a transport binding.
    pub(crate) fn read_fee_contribution<F: FnMut() -> cec_api::Result<()>>(
        &self,
        transaction_id: &str,
        maximum: usize,
        timeout: Duration,
        guard: F,
    ) -> cec_api::Result<cec_api::Response> {
        cec_api::http::post_blocking_guarded_local_accounted(
            self.address,
            &cec_api::Request::GetFeeContribution {
                tx_id_hex: transaction_id.into(),
            },
            maximum,
            timeout,
            self.request_deadline(),
            guard,
            None::<fn() -> cec_api::Result<()>>,
        )
        .map(|(response, _)| response)
    }

    pub(crate) fn read_fee_group(
        &self,
        target_id_hex: String,
        timeout: Duration,
    ) -> cec_api::Result<serde_json::Value> {
        // Public observation uses the authenticated loopback selection and its
        // existing budget. It must not invoke either financial release hook.
        let request = cec_api::Request::GetFeeGroup { target_id_hex };
        let maximum = cec_core::conditional::MAX_GROUP_BYTES.div_ceil(3) * 4 + 1024;
        let response = if let Some(deadline) = self.request_deadline() {
            cec_api::http::post_blocking_guarded_local_until(
                self.address, &request, maximum, timeout, deadline, || Ok(()),
            )?
        } else {
            cec_api::http::post_blocking(self.address, &request, maximum, timeout)?
        };
        response.into_result()
    }

    pub(crate) fn post_guarded<F: FnMut() -> cec_api::Result<()>>(
        &self,
        request: &cec_api::Request,
        maximum: usize,
        timeout: Duration,
        guard: F,
    ) -> cec_api::Result<cec_api::Response> {
        self.post_guarded_accounted(request, maximum, timeout, guard)
            .map(|(response, _)| response)
    }

    pub(crate) fn post_guarded_accounted<F: FnMut() -> cec_api::Result<()>>(
        &self,
        request: &cec_api::Request,
        maximum: usize,
        timeout: Duration,
        mut guard: F,
    ) -> cec_api::Result<(cec_api::Response, Duration)> {
        if !matches!(
            request,
            cec_api::Request::SubmitPayment { .. }
                | cec_api::Request::ReservePayment { .. }
                | cec_api::Request::SubmitFeeContribution { .. }
                | cec_api::Request::CertifyFeeContribution { .. }
        ) {
            return Err(cec_api::Code::Malformed);
        }
        if (self.native_ready.is_some() || self.native_response.is_some())
            && self.deadline.is_none()
        {
            return Err(cec_api::Code::Unavailable);
        }
        let deadline = self.request_deadline();
        if deadline.is_some_and(|deadline| {
            deadline
                .checked_duration_since(Instant::now())
                .is_none_or(|left| left < timeout)
        }) {
            return Err(cec_api::Code::Unavailable);
        }
        let checked_guard = || {
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(cec_api::Code::Unavailable);
            }
            guard()
        };
        let (response, remaining) = cec_api::http::post_blocking_guarded_local_accounted(
            self.address,
            request,
            maximum,
            timeout,
            deadline,
            checked_guard,
            self.native_ready.as_ref().map(|ready| move || ready()),
        )?;
        self.observe_native_response(request, &response, deadline)?;
        Ok((response, remaining))
    }

    fn observe_native_response(
        &self,
        request: &cec_api::Request,
        response: &cec_api::Response,
        deadline: Option<Instant>,
    ) -> cec_api::Result<()> {
        let Some(observe) = &self.native_response else {
            return Ok(());
        };
        let check_deadline = || {
            if deadline.is_none_or(|end| Instant::now() >= end) {
                Err(cec_api::Code::Unavailable)
            } else {
                Ok(())
            }
        };
        check_deadline()?;
        let payment_b64 = match request {
            cec_api::Request::SubmitPayment { payment_b64 }
            | cec_api::Request::SubmitFeeContribution { payment_b64, .. }
            | cec_api::Request::CertifyFeeContribution { payment_b64, .. } => payment_b64,
            _ => return Err(cec_api::Code::Malformed),
        };
        let payment = Zeroizing::new(cec_api::decode(
            payment_b64,
            cec_nam::operation::MAX_CANDIDATE,
        )?);
        let candidate = cec_nam::operation::Candidate::decode(&payment)
            .map_err(|_| cec_api::Code::Malformed)?;
        let id = candidate.identity().map_err(|_| cec_api::Code::Malformed)?;
        // Only this decoded prequeue refusal can reach the sender's existing
        // bounded retry policy. It has no successful reply to observe or lose.
        if matches!(request, cec_api::Request::SubmitPayment { .. })
            && !response.ok
            && response.code == Some(cec_api::Code::NotReady)
            && response.data.is_none()
        {
            return check_deadline();
        }
        let data = response.clone().into_result()?;
        let expected = match request {
            cec_api::Request::SubmitPayment { .. } => serde_json::json!({
                "tx_id_hex":hex::encode(id),"status":"PENDING_UNKNOWN"
            }),
            cec_api::Request::SubmitFeeContribution {
                target_b64,
                reserve_b64,
                slot,
                ..
            }
            | cec_api::Request::CertifyFeeContribution {
                target_b64,
                reserve_b64,
                slot,
                ..
            } => {
                let target = cec_api::decode(target_b64, cec_nam::operation::MAX_CANDIDATE)?;
                let reserve =
                    cec_api::decode(reserve_b64, cec_core::conditional::MAX_CERTIFICATE_BYTES)?;
                let target_candidate = cec_nam::operation::Candidate::decode(&target)
                    .map_err(|_| cec_api::Code::Malformed)?;
                cec_nam::fees::check_group_shape(
                    &target_candidate,
                    std::slice::from_ref(&candidate),
                )
                .map_err(|_| cec_api::Code::Malformed)?;
                let cec_nam::operation::Kind::FeeContribution {
                    target: target_id,
                    exclusion,
                } = candidate.body.kind
                else {
                    return Err(cec_api::Code::Malformed);
                };
                if cec_nam::fees::exclusion_evidence_id(
                    candidate.body.context.identity(),
                    target_id,
                    &reserve,
                )
                .map_err(|_| cec_api::Code::Malformed)?
                    != exclusion
                {
                    return Err(cec_api::Code::Malformed);
                }
                let binding = cec_core::conditional::ConditionalBinding {
                    context: candidate.body.context.identity(),
                    target: target_id,
                    contribution: id,
                    exclusion,
                    slot: *slot,
                };
                let group_b64 = data
                    .get("group_b64")
                    .and_then(serde_json::Value::as_str)
                    .ok_or(cec_api::Code::Malformed)?;
                let raw = cec_api::decode(group_b64, cec_core::conditional::MAX_GROUP_BYTES)?;
                let group = cec_core::conditional::FeeGroup::decode(&raw)
                    .map_err(|_| cec_api::Code::Malformed)?;
                if group.target != target
                    || group.reserve != reserve
                    || group.publish.is_some()
                    || group.additions.len() != 1
                    || group.additions[0].payment != *payment
                    || group.additions[0].binding != binding
                {
                    return Err(cec_api::Code::Malformed);
                }
                // Exact response association only. Quorum/current eligibility
                // remain the ordinary wallet/native verifier's responsibility.
                serde_json::json!({
                    "tx_id_hex":hex::encode(id),"target_id_hex":hex::encode(target_id),
                    "status":if matches!(request,cec_api::Request::SubmitFeeContribution { .. }) {"ACCEPTED"} else {"CERTIFIED_NOT_SUBMITTED"},
                    "binding_b64":cec_api::encode(&binding.encode().map_err(|_| cec_api::Code::Malformed)?),
                    "certificate_b64":cec_api::encode(&group.additions[0].certificate),
                    "group_b64":group_b64
                })
            }
            _ => unreachable!(),
        };
        if data != expected {
            return Err(cec_api::Code::Malformed);
        }
        // Availability scheduling only, after the actual decoded queue reply.
        // Preserve the exact response; finality still requires authenticated replay.
        observe(response)?;
        check_deadline()
    }
}

/// Archive envelope admission is an explicit local deployment selection.
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveCodecSettings {
    S28LocalV1,
    #[serde(rename = "dpos_i5_local_v1")]
    DposI5LocalV1,
}
impl From<ArchiveCodecSettings> for cec_abci::pndr_transport::ArchiveCodec {
    fn from(value: ArchiveCodecSettings) -> Self {
        match value {
            ArchiveCodecSettings::S28LocalV1 => Self::S28LocalV1,
            ArchiveCodecSettings::DposI5LocalV1 => Self::DposI5LocalV1,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecipientServiceSettings {
    pub enrollment: PinnedFile,
    pub key_cipher: PinnedFile,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSettings {
    pub archive_codec: ArchiveCodecSettings,
    #[serde(default)]
    pub current_local_plan: Option<PinnedFile>,
    pub endpoint_root: PathBuf,
    pub enrollment: PinnedFile,
    /// Independently protected incoming receiving arrangement, separate from the onward route.
    pub receive_enrollment: PinnedFile,
    pub writer_context: PinnedFile,
    pub original: PinnedFile,
    /// Original-kit authenticated replacement authority, never a current route
    /// assertion supplied by the selected provider.
    #[serde(default)]
    pub replacement_bootstrap: Option<PinnedFile>,
    pub recovery_backend: PinnedFile,
    pub clock: PathBuf,
    pub recipients: BTreeMap<String, RecipientServiceSettings>,
    pub sender_key_cipher: PinnedFile,
    pub discovery_original: PinnedFile,
    pub discovery_key_cipher: PinnedFile,
    pub archive_worker: PinnedFile,
    pub archive_verifier: PinnedFile,
    pub envelope_worker: PinnedFile,
    pub provider_worker: PinnedFile,
    /// Explicit maintained reader for current replacement directories or the
    /// exact NAM own-receive arrangement. The enrolled provider pin remains immutable.
    #[serde(default)]
    pub current_discovery_worker: Option<PinnedFile>,
    pub required_until: u64,
}

/// Original public catalog coordinates, retained independently with enrollment.
/// The request worker still authenticates the actual catalog/head/page evidence.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestFloor {
    pub network_hex: String,
    pub service_hex: String,
    pub namespace_hex: String,
    pub catalog_hex: String,
    pub config_hex: String,
    pub count: u64,
    pub tail_hex: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestSettings {
    pub signer_worker: PinnedFile,
    pub authority_file: PinnedFile,
    /// Absent for portable sign-only requests. All mailbox fields must either
    /// retain the existing complete v2 configuration or be absent together.
    #[serde(default)]
    pub mailbox_worker: Option<PinnedFile>,
    #[serde(default)]
    pub incoming_kit: Option<PinnedFile>,
    /// Full independently trusted contact root -> original scoped mailbox kit.
    #[serde(default)]
    pub outgoing_kits: BTreeMap<String, PinnedFile>,
    #[serde(default)]
    pub incoming_floor: Option<RequestFloor>,
    pub timeout_ms: u64,
}

/// Owner-only launch DATA. It opens enrolled software-backed state and never
/// provisions a new identity, wallet, recovery backend, grant or route.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerRuntimeConfig {
    pub schema: String,
    pub owner_root: PathBuf,
    pub wallet_directory: PathBuf,
    /// Explicit restored archive layout. The publication-aware opener still
    /// authenticates the selected head and current writer; DATA grants no lease.
    #[serde(default)]
    pub restored_indexed_directory: Option<PathBuf>,
    pub keyring_directory: PathBuf,
    pub socket: PathBuf,
    pub open_mode: OpenMode,
    /// Restrict this actor to authenticated receiving/history intake. This can
    /// only remove capabilities; it grants no signing or financial authority.
    #[serde(default)]
    pub receive_only: bool,
    /// Optional exact read-only external Abort observation; no other external
    /// command or trade becomes reachable in a receiving-only actor.
    #[serde(default)]
    pub receive_only_external_abort_trade_hex: Option<String>,
    pub expected: ContextBinding,
    pub own_contact_root_hex: String,
    pub own_change_root_hex: String,
    pub engine_genesis: PinnedFile,
    /// Independently reviewed current proof material and complete initialization pins.
    pub profile_directory: PathBuf,
    pub history_helper: PinnedFile,
    pub history_blocks: PathBuf,
    pub public_pages: PathBuf,
    pub contact_history_worker: PinnedFile,
    pub seal_worker: PinnedFile,
    /// Exact S04 participant-envelope worker; selected before original enrollment.
    pub escrow_worker: Option<PinnedFile>,
    /// Independently selected local S05 deployment, signer and fee reserve.
    #[serde(default)]
    pub swap_external: Option<PinnedFile>,
    /// One exact owner-selected S05 original protected Claim continuation.
    #[serde(default)]
    pub swap_claim_continuation: Option<PinnedFile>,
    /// Independent exact S06 r2 original protected Fund continuation.
    #[serde(default)]
    pub swap_fund_continuation: Option<PinnedFile>,
    pub services: ServiceSettings,
    /// Exact signed initial funding selected by an isolated paying owner.
    #[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s22_initial_funding: Option<PinnedFile>,
    pub release: ReleaseSettings,
    pub requests: Option<RequestSettings>,
    pub startup_timeout_seconds: u64,
    pub proof_timeout_seconds: u64,
    pub seal_timeout_ms: u64,
    /// Only the native replay target; the configured signed history establishes
    /// finality independently. Omit when history is advanced by another caller.
    pub history_target: Option<u64>,
    #[cfg(feature = "pndr-local-network-candidate")]
    #[serde(skip)]
    pub(crate) gui_s18_receiver_discovery: Option<crate::pndr_owner_services::GuiS18ReceiverDiscovery>,
}

#[cfg(feature = "pndr-local-network-candidate")]
impl OwnerRuntimeConfig {
    /// Only the installed owner admission can select this read-only adjunct.
    pub(crate) fn set_gui_s18_receiver_discovery(
        &mut self,
        worker: PinnedFile,
        evidence: Vec<u8>,
        evidence_digest: Id,
    ) -> crate::Result<()> {
        let worker = worker.worker().map_err(|_| crate::WalletError::Artifact)?;
        self.gui_s18_receiver_discovery =
            Some(crate::pndr_owner_services::GuiS18ReceiverDiscovery {
                worker,
                evidence: Arc::new(zeroize::Zeroizing::new(evidence)),
                evidence_digest,
            });
        Ok(())
    }

    pub(crate) fn is_gui_s09_swap_owner(&self) -> bool {
        self.owner_root.as_os_str()
            == Path::new(cec_core::pndr_swaps_s09_binding::GUI_S09_ROOT)
                .join("w/q/account")
                .as_os_str()
            && matches!(&self.release, ReleaseSettings::Local { .. })
    }
}

/// P6, P7 and P9 select the distinct ND1 grammars and contact role from their exact
/// checked native permit. An I5 archive-codec label alone grants no authority.
#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) fn check_selected_runtime_workers(
    genesis: &ApplicationGenesis,
    config: &OwnerRuntimeConfig,
) -> Result<()> {
    check_selected_runtime_workers_with_custody(genesis, config, None)
}

#[cfg(feature = "pndr-local-network-candidate")]
fn check_selected_runtime_workers_with_custody(
    genesis: &ApplicationGenesis,
    config: &OwnerRuntimeConfig,
    custody: Option<&dyn ProtectedRuntimeCustody>,
) -> Result<()> {
    let descriptor = genesis.ledger().descriptor();
    if descriptor.dpos_s02_candidate() {
        let selected = custody.ok_or(Error::Configuration)?;
        let permit = descriptor
            .local_pndr_authorization()
            .filter(|permit| {
                descriptor.network_admission_allowed() && permit.retained_live().is_some()
            })
            .ok_or(Error::Configuration)?;
        let binding = cec_core::pndr_dpos_s02_binding::verify_manifest(permit.manifest())
            .map_err(|_| Error::Configuration)?;
        let owner = &binding.owners[0];
        let run = cec_core::pndr_dpos_s02_binding::run_for_endpoint(&owner.endpoint_root)
            .ok_or(Error::Configuration)?;
        if !matches!(config.open_mode, OpenMode::Published)
            || !matches!(config.release, ReleaseSettings::Local { .. })
            || config.services.endpoint_root != owner.endpoint_root
            || !matches!(
                config.services.archive_codec,
                ArchiveCodecSettings::DposI5LocalV1
            )
            || config.services.replacement_bootstrap.is_some()
            || config.escrow_worker.is_some()
        {
            return Err(Error::Configuration);
        }
        if selected.restored_inputs().is_some() {
            if config.services.current_local_plan.is_some() {
                return Err(Error::Configuration);
            }
            check_protected_wallet_restored_runtime(genesis, config, selected)?;
        } else if selected.directory() != owner.owner_root
            || config.owner_root != owner.owner_root
            || config.wallet_directory != owner.owner_root.join("wallet")
            || config.keyring_directory != owner.owner_root.join("keyring")
            || config.history_blocks != run.join("history")
            || config.restored_indexed_directory.is_some()
            || config
                .services
                .current_local_plan
                .as_ref()
                .map(|plan| plan.path.as_path())
                != Some(run.join("provider-setup-plan-p").as_path())
        {
            return Err(Error::Configuration);
        }
        for (role, pin) in [
            ("provider", &config.services.provider_worker),
            ("archive", &config.services.archive_worker),
            ("envelope", &config.services.envelope_worker),
            ("seal", &config.seal_worker),
            ("contact", &config.contact_history_worker),
            ("verifier", &config.services.archive_verifier),
            (
                "current_discovery",
                config
                    .services
                    .current_discovery_worker
                    .as_ref()
                    .ok_or(Error::Configuration)?,
            ),
        ] {
            let expected = &binding.workers[role];
            if pin.path != expected.path || pin.sha256_hex != hex::encode(expected.sha256) {
                return Err(Error::ArtifactPin);
            }
        }
        return Ok(());
    }
    if descriptor.dpos_b10_unified_local() {
        let permit = descriptor
            .local_pndr_authorization()
            .filter(|_| descriptor.network_admission_allowed())
            .ok_or(Error::Configuration)?;
        let expected_schema = if descriptor.dpos_b10_retained_local() {
            if !descriptor.network_admission_allowed() {
                return Err(Error::Configuration);
            }
            retained_runtime_schema(permit)?
        } else if descriptor.dpos_b10_lifetime_local() {
            cec_core::pndr_dpos_b10_p7_binding::AUTHORIZATION_SCHEMA
        } else {
            cec_core::pndr_dpos_b10_p6_binding::AUTHORIZATION_SCHEMA
        };
        if permit.manifest()["schema_version"] != expected_schema
            || permit.b10_owner().is_none()
            || !["owner_root", "claimant_root"].iter().any(|field| {
                permit.manifest()[*field].as_str().is_some_and(|root| {
                    config.owner_root == Path::new(root)
                        && config.wallet_directory == Path::new(root).join("wallet")
                        && config.keyring_directory == Path::new(root).join("keyring")
                })
            })
            || !matches!(config.release, ReleaseSettings::Local { .. })
            || config.swap_external.is_some()
            || config.swap_claim_continuation.is_some()
            || config.swap_fund_continuation.is_some()
        {
            return Err(Error::Configuration);
        }
        // This authenticates the selected namespace before service setup.
        // The opened wallet's actual NAM owner key is checked independently by
        // check_native_owner; a configured path cannot appoint an owner.
    }
    if !(descriptor.swaps_local() || descriptor.native_swap_admission())
        && config.escrow_worker.is_some()
    {
        return Err(Error::Configuration);
    }
    let value: serde_json::Value =
        serde_json::from_slice(descriptor.bytes()).map_err(|_| Error::Configuration)?;
    if let Some(restored) = crate::pndr_owner_services::nam_restore_layout(
        &config.services.original.path,
        &config.services.endpoint_root,
        &config.services.writer_context.path,
        &config.owner_root,
    ) {
        if descriptor.dpos_enabled()
            || !matches!(
                config.services.archive_codec,
                ArchiveCodecSettings::S28LocalV1
            )
            || config.services.current_local_plan.is_some()
            || config.restored_indexed_directory.as_ref() != Some(&restored.join("restored/data"))
            || config.keyring_directory != restored.join("restored/keyring")
            || config.history_blocks != restored.join("history-cache")
            || !["public-pages", "public-pages-resume-01"]
                .iter()
                .any(|name| config.public_pages.as_os_str() == restored.join(name).as_os_str())
        {
            return Err(Error::Configuration);
        }
        let original: [u8; 160] = config
            .services
            .original
            .private_bytes(160)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Configuration)?;
        let history = crate::pndr_owner_restore::NamHistorySourceV1::decode(
            &crate::pndr_owner_restore::read(
                &restored.join("original-inputs/history-trust"),
                crate::pndr_owner_restore::MAX_HISTORY_SOURCE_BYTES,
            )
            .map_err(|_| Error::Configuration)?,
            &original,
        )
        .map_err(|_| Error::Configuration)?;
        if config.history_helper.path != history.history_helper_path
            || config.history_helper.sha256_hex != history.history_helper_sha256_hex
        {
            return Err(Error::ArtifactPin);
        }
        let binding = cec_core::pndr_nam_binding::verify(&history.binding)
            .map_err(|_| Error::Configuration)?;
        for (role, selected) in [
            ("seal", &config.seal_worker),
            ("contact", &config.contact_history_worker),
        ] {
            let expected = &binding.workers[role];
            if selected.path != expected.path || selected.sha256_hex != hex::encode(expected.sha256)
            {
                return Err(Error::ArtifactPin);
            }
        }
        return Ok(());
    }
    let s10 = value["schema_version"] == "cec-network-nam-s10-local-v1";
    let s12 = value["schema_version"] == "cec-network-nam-s12-local-v1";
    let s06 = value["schema_version"] == "cec-network-dpos-s06-local-v3";
    let b04 = descriptor.dpos_b04_local();
    let b06 = descriptor.dpos_b06_local();
    let swaps_s04 = value["schema_version"] == "cec-network-swaps-s04-local-v1";
    let swaps_s05 = value["schema_version"] == "cec-network-swaps-s05-local-v1";
    let swaps_s08 = value["schema_version"] == "cec-network-swaps-s08-local-v1";
    let swaps_s18 = value["schema_version"] == "cec-network-swaps-s18-local-v1";
    let swaps_s07 = value["schema_version"] == "cec-network-swaps-s07-local-v1";
    let swaps_s06 = value["schema_version"] == "cec-network-swaps-s06-local-v1";
    let p7 = value["schema_version"] == "cec-network-dpos-s05-p7-local-v1";
    let p9 = value["schema_version"] == "cec-network-dpos-s05-p9-local-v1";
    let p10 = value["schema_version"] == "cec-network-dpos-s05-p10-local-v1";
    let p11 = value["schema_version"] == "cec-network-dpos-s05-p11-local-v1";
    let recovery = p10
        || p11
        || s12
        || s06
        || b04
        || b06
        || swaps_s04
        || swaps_s05
        || swaps_s06
        || swaps_s08
        || swaps_s18
        || swaps_s07;
    if !s10
        && !p7
        && !p9
        && !recovery
        && value["schema_version"] != "cec-network-dpos-s05-p6-local-v1"
    {
        return Ok(());
    }
    let permit = descriptor
        .local_pndr_authorization()
        .ok_or(Error::Configuration)?;
    let binding = if swaps_s18 {
        cec_core::pndr_swaps_s18_binding::verify(&permit.manifest()["pndr_binding"])
    } else if swaps_s08 {
        cec_core::pndr_swaps_s08_binding::verify(&permit.manifest()["pndr_binding"])
    } else if swaps_s07 {
        cec_core::pndr_swaps_s07_binding::verify(&permit.manifest()["pndr_binding"])
    } else if swaps_s06 {
        cec_core::pndr_swaps_s06_binding::verify(&permit.manifest()["pndr_binding"])
    } else if swaps_s05 {
        cec_core::pndr_swaps_s05_binding::verify(&permit.manifest()["pndr_binding"])
    } else if swaps_s04 {
        cec_core::pndr_swaps_s04_binding::verify(&permit.manifest()["pndr_binding"])
    } else if b04 {
        cec_core::pndr_dpos_b04_binding::verify(&permit.manifest()["pndr_binding"])
    } else if b06 {
        cec_core::pndr_dpos_b06_binding::verify(&permit.manifest()["pndr_binding"])
    } else if s06 {
        cec_core::pndr_dpos_s06_binding::verify(&permit.manifest()["pndr_binding"])
    } else if s12 {
        cec_core::pndr_nam_s12_binding::verify(&permit.manifest()["pndr_binding"])
    } else if s10 {
        cec_core::pndr_nam_s10_binding::verify(&permit.manifest()["pndr_binding"])
    } else if p11 {
        cec_core::pndr_p11_binding::verify(&permit.manifest()["pndr_binding"])
    } else if p10 {
        cec_core::pndr_p10_binding::verify(&permit.manifest()["pndr_binding"])
    } else if p9 {
        cec_core::pndr_p9_binding::verify(&permit.manifest()["pndr_binding"])
    } else if p7 {
        cec_core::pndr_p7_binding::verify(&permit.manifest()["pndr_binding"])
    } else {
        cec_core::pndr_p6_binding::verify(&permit.manifest()["pndr_binding"])
    }
    .map_err(|_| Error::Configuration)?;
    let selected_binding = &permit.manifest()["pndr_binding"];
    use cec_core::pndr_dpos_s06_binding::{
        GUI_S04_R1_ROOT, GUI_S04_SERVICE_SECONDS,
        gui_mixed_service_seconds, gui_runtime_role_root, gui_s04_request_signer,
    };
    let gui_s25_recovered = cec_core::pndr_wallet_gui_s25_binding::is_restored_owner_root(&config.owner_root)
        && permit.manifest()["schema_version"] == cec_core::pndr_wallet_gui_s25_binding::AUTHORIZATION_SCHEMA;
    if let Some(root) = gui_runtime_role_root(&selected_binding["schema_version"])
        .filter(|_| s06 && !gui_s25_recovered)
    {
        // Binding verification above authenticates the exact run and role
        // map. Selected service setup also checks the custody's real owner key
        // against this same binding before the actor is opened.
        let selected = custody.ok_or(Error::Configuration)?;
        let owner = binding
            .owners
            .iter()
            .find(|owner| {
                owner.owner_root == config.owner_root
                    && owner.owner_root == selected.directory()
                    && owner.endpoint_root == config.services.endpoint_root
            })
            .ok_or(Error::Configuration)?;
        let role = owner
            .endpoint_root
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(Error::Configuration)?;
        let receive_only = match selected_binding["runtime_roles"][role].as_str() {
            Some("ordinary") => false,
            Some("receive_only") => true,
            _ => return Err(Error::Configuration),
        };
        let correct_requests = match (root == Path::new(GUI_S04_R1_ROOT), role, &config.requests) {
            (true, "q", Some(requests)) => {
                let signer = gui_s04_request_signer(selected_binding).map_err(|_| Error::Configuration)?;
                let funding_origin = crate::secret_store::read_private(&root.join("funding-origin"), 8)
                    .map_err(|_| Error::PrivateState)?;
                let origin = u64::from_be_bytes(funding_origin.as_slice().try_into().map_err(|_| Error::PrivateState)?);
                requests.portable_only()
                    && requests.signer_worker.path == signer.path
                    && requests.signer_worker.sha256_hex == hex::encode(signer.sha256)
                    && requests.authority_file.path == root.join("request-signer/authority")
                    && origin.checked_add(GUI_S04_SERVICE_SECONDS) == Some(config.services.required_until)
            }
            (true, "q", None) => false,
            (_, _, None) => true,
            _ => false,
        };
        if let Some(seconds) = gui_mixed_service_seconds(root) {
            let origin = crate::secret_store::read_private(&root.join("funding-origin"), 8)
                .map_err(|_| Error::PrivateState)?;
            let origin = u64::from_be_bytes(origin.as_slice().try_into().map_err(|_| Error::PrivateState)?);
            if origin.checked_add(seconds) != Some(config.services.required_until) {
                return Err(Error::Configuration);
            }
        }
        if !descriptor.network_admission_allowed()
            || selected.restored_inputs().is_some()
            || !matches!(config.open_mode, OpenMode::Published)
            || !matches!(config.release, ReleaseSettings::Local { .. })
            || config.receive_only != receive_only
            || config.receive_only_external_abort_trade_hex.is_some()
            || !correct_requests
            || config.history_blocks != root.join("history")
            || config.services.clock != root.join("clock")
        {
            return Err(Error::Configuration);
        }
    }
    if swaps_s04 || swaps_s05 || swaps_s06 || swaps_s08 || swaps_s07 || swaps_s18 {
        let selected = config.escrow_worker.as_ref().ok_or(Error::Configuration)?;
        let expected = binding.workers.get("escrow").ok_or(Error::Configuration)?;
        if selected.path != expected.path || selected.sha256_hex != hex::encode(expected.sha256) {
            return Err(Error::ArtifactPin);
        }
    }
    if !matches!(
        config.services.archive_codec,
        ArchiveCodecSettings::DposI5LocalV1
    ) || config.services.replacement_bootstrap.is_some()
        || (!recovery && config.restored_indexed_directory.is_some())
    {
        return Err(Error::Configuration);
    }
    if recovery && config.restored_indexed_directory.is_some() {
        if let Some(selected) = custody.filter(|selected| selected.restored_inputs().is_some()) {
            check_protected_wallet_restored_runtime(genesis, config, selected)?;
        } else {
            let layout = crate::pndr_owner_services::recovery_same_pair_restore_layout;
            let restored = layout(
                &config.services.original.path,
                &config.services.endpoint_root,
                &config.services.writer_context.path,
                &config.owner_root,
            )
            .ok_or(Error::Configuration)?;
            if config.restored_indexed_directory.as_ref() != Some(&restored.join("restored/data"))
                || config.keyring_directory != restored.join("restored/keyring")
                || !["public-pages", "public-pages-resume-01"]
                    .iter()
                    .any(|name| config.public_pages.as_os_str() == restored.join(name).as_os_str())
                || config.history_blocks != restored.join("history-cache")
            {
                return Err(Error::Configuration);
            }
            let original: [u8; 160] = config
                .services
                .original
                .private_bytes(160)?
                .as_slice()
                .try_into()
                .map_err(|_| Error::Configuration)?;
            let raw = crate::pndr_owner_restore::read(
                &restored.join("original-inputs/history-trust"),
                crate::pndr_owner_restore::MAX_HISTORY_SOURCE_BYTES,
            )
            .map_err(|_| Error::Configuration)?;
            let history = crate::pndr_owner_restore::RecoveryProfile::from_destination(&restored)
                .and_then(|profile| profile.history(&raw, &original))
                .map_err(|_| Error::Configuration)?;
            if config.history_helper.path != history.history_helper_path
                || config.history_helper.sha256_hex != history.history_helper_sha256_hex
            {
                return Err(Error::ArtifactPin);
            }
        }
    }
    for (role, selected) in [
        ("seal", &config.seal_worker),
        ("contact", &config.contact_history_worker),
    ] {
        let expected = &binding.workers[role];
        if selected.path != expected.path || selected.sha256_hex != hex::encode(expected.sha256) {
            return Err(Error::ArtifactPin);
        }
    }
    Ok(())
}

/// The two named protected-wallet purposes share one isolated layout. The
/// authorization purpose and its binding must agree; unknown or mixed inputs
/// never select a predecessor/legacy interpretation.
#[cfg(feature = "pndr-local-network-candidate")]
fn protected_wallet_binding(
    manifest: &serde_json::Value,
) -> Result<cec_core::pndr_wallet_s01b_binding::Binding> {
    match manifest["schema_version"].as_str() {
        Some(
            cec_core::pndr_wallet_w06_s09_binding::PRIMARY_AUTHORIZATION_SCHEMA
            | cec_core::pndr_wallet_w06_s09_binding::REPLACEMENT_AUTHORIZATION_SCHEMA
            | cec_core::pndr_wallet_w06_s09_binding::FINAL_AUTHORIZATION_SCHEMA
            | cec_core::pndr_wallet_w06_s09_binding::R2_PRIMARY_AUTHORIZATION_SCHEMA
            | cec_core::pndr_wallet_w06_s09_binding::R2_REPLACEMENT_AUTHORIZATION_SCHEMA,
        ) => cec_core::pndr_wallet_w06_s09_binding::verify_manifest(manifest),
        Some(cec_core::pndr_swaps_s18_binding::AUTHORIZATION_SCHEMA) => {
            cec_core::pndr_swaps_s18_binding::verify(&manifest["pndr_binding"])
        }
        Some(cec_core::pndr_dpos_b04_binding::AUTHORIZATION_SCHEMA) => {
            cec_core::pndr_dpos_b04_binding::verify(&manifest["pndr_binding"])
        }
        Some(cec_core::pndr_dpos_b06_binding::AUTHORIZATION_SCHEMA) => {
            cec_core::pndr_dpos_b06_binding::verify(&manifest["pndr_binding"])
        }
        Some(cec_core::dpos_s02_candidate::AUTHORIZATION_SCHEMA) => {
            cec_core::pndr_dpos_s02_binding::verify_manifest(manifest)
        }
        Some("cec-wallet-w04-w05-s01b-local-network-authorization-v1") => {
            cec_core::pndr_wallet_s01b_binding::verify(&manifest["pndr_binding"])
        }
        Some(cec_core::pndr_wallet_s02_binding::AUTHORIZATION_SCHEMA) => {
            cec_core::pndr_wallet_s02_binding::verify(&manifest["pndr_binding"])
        }
        Some(cec_core::pndr_wallet_s05b_binding::AUTHORIZATION_SCHEMA) => {
            cec_core::pndr_wallet_s05b_binding::verify(&manifest["pndr_binding"])
        }
        Some(cec_core::pndr_wallet_gui_s11_binding::AUTHORIZATION_SCHEMA) => {
            cec_core::pndr_wallet_gui_s11_binding::verify(&manifest["pndr_binding"])
        }
        Some(cec_core::pndr_wallet_gui_s25_binding::AUTHORIZATION_SCHEMA) => {
            cec_core::pndr_wallet_gui_s25_binding::verify_manifest(manifest)
        }
        Some(
            cec_core::pndr_wallet_w06_s06_r2_binding::PRIMARY_AUTHORIZATION_SCHEMA
            | cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT_AUTHORIZATION_SCHEMA
            | cec_core::pndr_wallet_w06_s06_r2_binding::R3_AUTHORIZATION_SCHEMA
            | cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY_AUTHORIZATION_SCHEMA
            | cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY_AUTHORIZATION_SCHEMA
            | cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT_AUTHORIZATION_SCHEMA
            | cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT_AUTHORIZATION_SCHEMA
            | cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL_AUTHORIZATION_SCHEMA
            | cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL_AUTHORIZATION_SCHEMA,
        ) => cec_core::pndr_wallet_w06_s06_r2_binding::verify_manifest(manifest),
        Some(cec_core::pndr_wallet_w06_s06_binding::AUTHORIZATION_SCHEMA) => {
            cec_core::pndr_wallet_w06_s06_binding::verify(&manifest["pndr_binding"])
        }
        Some(cec_core::pndr_wallet_s10_binding::AUTHORIZATION_SCHEMA) => {
            cec_core::pndr_wallet_s10_binding::verify(&manifest["pndr_binding"])
        }
        Some(cec_core::pndr_wallet_s09_binding::AUTHORIZATION_SCHEMA) => {
            cec_core::pndr_wallet_s09_binding::verify(&manifest["pndr_binding"])
        }
        Some(cec_core::pndr_wallet_s08_binding::AUTHORIZATION_SCHEMA) => {
            cec_core::pndr_wallet_s08_binding::verify(&manifest["pndr_binding"])
        }
        _ => return Err(Error::Configuration),
    }
    .map_err(|_| Error::Configuration)
}

/// The completed protected restore has its own authenticated geometry and
/// encrypted original inputs. Only its issued capability can select this route;
/// caller-declared restored paths never alter the legacy reconstruction checks.
#[cfg(feature = "pndr-local-network-candidate")]
fn check_protected_wallet_restored_runtime(
    genesis: &ApplicationGenesis,
    config: &OwnerRuntimeConfig,
    selected: &dyn ProtectedRuntimeCustody,
) -> Result<()> {
    selected
        .check_config(config)
        .map_err(|_| Error::Configuration)?;
    let descriptor = genesis.ledger().descriptor();
    let permit = descriptor
        .local_pndr_authorization()
        .ok_or(Error::Configuration)?;
    if !(descriptor.dpos_s06_local()
        || descriptor.dpos_b06_local()
        || descriptor.dpos_b04_local()
        || descriptor.dpos_s02_candidate()
        || descriptor.swaps_s18_local())
    {
        return Err(Error::Configuration);
    }
    let binding = protected_wallet_binding(permit.manifest())?;
    let dest = if descriptor.dpos_s02_candidate() {
        let run =
            cec_core::pndr_dpos_s02_binding::run_for_endpoint(&binding.owners[0].endpoint_root)
                .ok_or(Error::Configuration)?;
        let dest = selected.directory();
        if dest.as_os_str() != cec_core::pndr_dpos_s02_binding::restored_root(run).as_os_str() {
            return Err(Error::Configuration);
        }
        dest
    } else if descriptor.swaps_s18_local() {
        let root = binding
            .owners
            .first()
            .and_then(|owner| owner.endpoint_root.parent())
            .ok_or(Error::Configuration)?;
        Path::new(
            cec_core::pndr_swaps_s18_binding::for_root(root)
                .ok_or(Error::Configuration)?
                .restored,
        )
    } else if descriptor.dpos_b04_local() {
        Path::new(cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT)
    } else if descriptor.dpos_b06_local() {
        Path::new(cec_core::pndr_dpos_b06_binding::RESTORED_OWNER_ROOT)
    } else if let Some(route) = permit.manifest()["schema_version"]
        .as_str()
        .and_then(cec_core::pndr_wallet_w06_s09_binding::for_authorization)
    {
        let dest = selected.directory();
        if dest != Path::new(route.restored)
            && cec_core::pndr_wallet_w06_s09_binding::for_shared_destination(dest) != Some(route)
        {
            return Err(Error::Configuration);
        }
        dest
    } else if let Some(route) = permit.manifest()["schema_version"]
        .as_str()
        .and_then(cec_core::pndr_wallet_w06_s06_r2_binding::for_authorization)
    {
        Path::new(route.restored)
    } else if permit.manifest()["schema_version"]
        == cec_core::pndr_wallet_w06_s06_binding::AUTHORIZATION_SCHEMA
    {
        Path::new(cec_core::pndr_wallet_w06_s06_binding::RESTORED_OWNER_ROOT)
    } else if permit.manifest()["schema_version"]
        == cec_core::pndr_wallet_s05b_binding::AUTHORIZATION_SCHEMA
    {
        Path::new(cec_core::pndr_wallet_s05b_binding::RESTORED_OWNER_ROOT)
    } else if permit.manifest()["schema_version"]
        == cec_core::pndr_wallet_gui_s11_binding::AUTHORIZATION_SCHEMA
    {
        Path::new(cec_core::pndr_wallet_gui_s11_binding::RESTORED_OWNER_ROOT)
    } else if permit.manifest()["schema_version"]
        == cec_core::pndr_wallet_gui_s25_binding::AUTHORIZATION_SCHEMA
    {
        Path::new(cec_core::pndr_wallet_gui_s25_binding::RESTORED_OWNER_ROOT)
    } else if permit.manifest()["schema_version"]
        == cec_core::pndr_wallet_s10_binding::AUTHORIZATION_SCHEMA
    {
        Path::new(cec_core::pndr_wallet_s10_binding::RESTORED_OWNER_ROOT)
    } else if permit.manifest()["schema_version"]
        == cec_core::pndr_wallet_s09_binding::AUTHORIZATION_SCHEMA
    {
        Path::new(cec_core::pndr_wallet_s09_binding::RESTORED_OWNER_ROOT)
    } else if permit.manifest()["schema_version"]
        == cec_core::pndr_wallet_s08_binding::AUTHORIZATION_SCHEMA
    {
        let dest = selected.directory();
        if !cec_core::pndr_wallet_s08_binding::is_destination(dest) {
            return Err(Error::Configuration);
        }
        dest
    } else {
        Path::new(cec_core::pndr_wallet_s01b_binding::RESTORED_OWNER_ROOT)
    };
    let inputs = dest.join("owner");
    if selected.directory() != dest
        || selected.restored_inputs() != Some(inputs.as_path())
        || config.owner_root != dest
        || config.wallet_directory != dest.join("reconstruction/restored")
        || config.restored_indexed_directory.as_ref()
            != Some(&dest.join("reconstruction/restored/data"))
        || config.keyring_directory != dest.join("reconstruction/restored/keyring")
        || config.history_blocks != dest.join("history-cache")
        || config.public_pages.parent() != Some(dest)
        || config.services.original.path != inputs.join("original")
        || config.services.writer_context.path != dest.join("writer-context")
        || if cec_core::pndr_wallet_gui_s25_binding::is_restored_owner_root(dest) {
            !descriptor.network_admission_allowed()
                || config.services.endpoint_root != binding.owners[1].endpoint_root
                || !matches!(config.release, ReleaseSettings::Local { .. })
                || config.receive_only
                || config.receive_only_external_abort_trade_hex.is_some()
                || config.requests.is_some()
        } else if descriptor.swaps_s18_local() {
            !binding.owners.iter().any(|owner| {
                owner.owner == "bob" && config.services.endpoint_root == owner.endpoint_root
            })
        } else if descriptor.dpos_b04_local() {
            !binding.owners.iter().any(|owner| {
                owner.owner == "alice" && config.services.endpoint_root == owner.endpoint_root
            })
        } else {
            binding.owners.len() != 1
                || config.services.endpoint_root != binding.owners[0].endpoint_root
        }
    {
        return Err(Error::Configuration);
    }
    let original: [u8; 160] = selected
        .read_pin(&config.services.original, 160)
        .map_err(|_| Error::Configuration)?
        .as_slice()
        .try_into()
        .map_err(|_| Error::Configuration)?;
    let native = genesis.ledger().context();
    if original[..128]
        != [
            native.network,
            native.config,
            native.profile,
            genesis.ledger().genesis_hash(),
        ]
        .concat()
    {
        return Err(Error::Configuration);
    }
    let pin = selected
        .restored_history_pin()
        .map_err(|_| Error::Configuration)?
        .ok_or(Error::Configuration)?;
    if pin.path != inputs.join("history-trust") {
        return Err(Error::Configuration);
    }
    let raw = selected
        .read_pin(&pin, crate::pndr_owner_restore::MAX_HISTORY_SOURCE_BYTES)
        .map_err(|_| Error::Configuration)?;
    let history = crate::pndr_owner_restore::decode_protected_wallet_history(&raw, &original)
        .map_err(|_| Error::Configuration)?;
    let original_authorization = history
        .history
        .authorization()
        .map_err(|_| Error::Configuration)?;
    let original_permit = cec_core::cj::parse(
        &original_authorization,
        crate::pndr_owner_restore::MAX_HISTORY_SOURCE_BYTES,
    )
    .map_err(|_| Error::Configuration)?;
    protected_wallet_binding(&original_permit)?;
    if original_permit["schema_version"] != permit.manifest()["schema_version"]
        || original_permit["pndr_binding"] != permit.manifest()["pndr_binding"]
        || (descriptor.dpos_s02_candidate()
            || cec_core::pndr_wallet_gui_s25_binding::is_restored_owner_root(dest))
            && original_permit != *permit.manifest()
        || config.history_helper.path != history.history_helper_path
        || config.history_helper.sha256_hex != history.history_helper_sha256_hex
    {
        return Err(Error::ArtifactPin);
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, thiserror::Error, Debug)]
pub enum Error {
    #[error("PNDR_OWNER_CONFIGURATION")]
    Configuration,
    #[error("SELECTED_SERVICE_TRANSPORT_REQUIRED")]
    ServiceTransportRequired,
    #[error("PNDR_OWNER_PRIVATE_STATE")]
    PrivateState,
    #[error("PNDR_OWNER_ARTIFACT_PIN")]
    ArtifactPin,
    #[error("PNDR_OWNER_NATIVE_GENESIS")]
    Genesis,
    #[error("PNDR_OWNER_WALLET_OPEN")]
    Wallet,
    #[error("PNDR_OWNER_ACTOR")]
    Actor,
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerOutcome {
    Stopped,
    Failed,
}

/// Runtime counters only, never a payment result, amount or recipient identifier.
#[derive(Serialize)]
pub struct OwnerRuntimeReport {
    pub schema: &'static str,
    pub outcome: OwnerOutcome,
    pub terminal_error: Option<&'static str>,
    pub terminal_stage: Option<&'static str>,
    pub terminal_wallet_error: Option<&'static str>,
    pub proof_jobs_started: u64,
    pub network_jobs_started: u64,
    pub proof_max_concurrency: usize,
    pub network_max_concurrency: usize,
    pub stale_results_retained: u64,
    pub deferred_results_retained: u64,
    pub worker_failures: u64,
    pub queue_deferrals: u64,
    pub unfinished_workers: u64,
}

/// Dropping the handle uses the common actor's orderly worker cleanup. Explicit
/// stop/join also returns the actual final counters and terminal actor outcome.
pub struct OwnerRuntimeHandle {
    actor: Option<RuntimeActor>,
    contact_recovery: Option<SyncSender<ContactTransferRecoveryRequest>>,
    #[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
    s22_initial_funding: Option<Arc<PndrOwnerServices>>,
}

fn id(raw: &str) -> Result<Id> {
    if !crate::pndr_api::hex_id(raw, 64) {
        return Err(Error::Configuration);
    }
    hex::decode(raw)
        .map_err(|_| Error::Configuration)?
        .try_into()
        .map_err(|_| Error::Configuration)
}

fn canonical(path: &Path) -> Result<()> {
    if !path.is_absolute()
        || path.components().any(|part| {
            matches!(
                part,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
        || path.canonicalize().map_err(|_| Error::PrivateState)? != path
    {
        return Err(Error::PrivateState);
    }
    Ok(())
}

fn private_directory(path: &Path) -> Result<()> {
    canonical(path)?;
    let metadata = fs::symlink_metadata(path).map_err(|_| Error::PrivateState)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o700
    {
        return Err(Error::PrivateState);
    }
    Ok(())
}

fn check_restore_guard(keyring: &Path) -> Result<()> {
    for name in [
        RESTORE_INCOMPLETE_MARKER,
        crate::pndr_owner_handoff::INCOMPLETE_MARKER,
        #[cfg(all(
            feature = "wallet-accounts-candidate",
            feature = "pndr-local-network-candidate",
            target_os = "linux"
        ))]
        crate::native_session::shared_writer::INCOMPLETE,
    ] {
        match fs::symlink_metadata(keyring.join(name)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            // Restore or handoff can retain a genuine durable FENCE and active
            // publication marker. Its maintained continuation must finish
            // before the ordinary owner is available again.
            Ok(_) | Err(_) => return Err(Error::PrivateState),
        }
    }
    Ok(())
}

impl PinnedFile {
    pub(crate) fn worker(&self) -> Result<WorkerPin> {
        canonical(&self.path)?;
        let hash = id(&self.sha256_hex)?;
        PinnedSealWorker::pin(&self.path, hash).map_err(|_| Error::ArtifactPin)?;
        Ok(WorkerPin {
            path: self.path.clone(),
            sha256: hash,
        })
    }
    pub(crate) fn private_bytes(&self, maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
        canonical(&self.path)?;
        let bytes = Zeroizing::new(
            crate::secret_store::read_private(&self.path, maximum)
                .map_err(|_| Error::PrivateState)?,
        );
        if <Id>::from(Sha256::digest(bytes.as_slice())) != id(&self.sha256_hex)? {
            return Err(Error::ArtifactPin);
        }
        Ok(bytes)
    }
    pub(crate) fn private_path(&self, maximum: usize) -> Result<PathBuf> {
        self.private_bytes(maximum)?;
        Ok(self.path.clone())
    }
}

impl RequestSettings {
    pub fn portable_only(&self) -> bool {
        self.mailbox_worker.is_none()
            && self.incoming_kit.is_none()
            && self.outgoing_kits.is_empty()
            && self.incoming_floor.is_none()
    }

    fn checked(self, network: Id) -> Result<RequestRuntime> {
        if self.timeout_ms == 0 || self.timeout_ms > 120_000 {
            return Err(Error::Configuration);
        }
        // Preserve the old JSON field names and complete v2 configuration. A
        // portable signer cannot synthesize any of its delivery capabilities.
        let mailbox = match (self.mailbox_worker, self.incoming_kit, self.incoming_floor) {
            (None, None, None) if self.outgoing_kits.is_empty() => None,
            (Some(worker), Some(incoming_kit), Some(floor)) => {
                let worker = worker.worker()?;
                let mut outgoing_kits = BTreeMap::new();
                for (root, kit) in self.outgoing_kits {
                    let root = id(&root)?;
                    cec_crypto::pndr_contacts::ContactPublicKey::parse(root)
                        .map_err(|_| Error::Configuration)?;
                    if outgoing_kits
                        .insert(root, kit.private_path(16384)?)
                        .is_some()
                    {
                        return Err(Error::Configuration);
                    }
                }
                let floor = RequestCatalogFloor {
                    network: id(&floor.network_hex)?,
                    service: id(&floor.service_hex)?,
                    namespace: id(&floor.namespace_hex)?,
                    catalog: id(&floor.catalog_hex)?,
                    config: id(&floor.config_hex)?,
                    count: floor.count,
                    tail: id(&floor.tail_hex)?,
                };
                if floor.network != network {
                    return Err(Error::Configuration);
                }
                Some(RequestMailboxConfig {
                    worker: Arc::new(
                        PinnedRequestMailboxWorker::pin(&worker.path, worker.sha256)
                            .map_err(|_| Error::ArtifactPin)?,
                    ),
                    incoming_kit: incoming_kit.private_path(16384)?,
                    outgoing_kits,
                    incoming_floor: floor,
                })
            }
            _ => return Err(Error::Configuration),
        };
        let signer = self.signer_worker.worker()?;
        RequestRuntime::new(RequestRuntimeConfig {
            signer: Arc::new(
                PinnedRequestWorker::pin(&signer.path, signer.sha256)
                    .map_err(|_| Error::ArtifactPin)?,
            ),
            authority_file: self.authority_file.private_path(16384)?,
            authority_sha256: id(&self.authority_file.sha256_hex)?,
            mailbox,
            timeout: Duration::from_millis(self.timeout_ms),
        })
        .map_err(|_| Error::Configuration)
    }
}

#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
fn check_derived_runtime_paths(
    service_root: &Path,
    selected: &Path,
    wallet: &Path,
    keyring: &Path,
    pages: &Path,
    restored: bool,
) -> Result<()> {
    if !selected.starts_with(service_root)
        || wallet != selected.join("wallet")
        || keyring != selected.join("keyring")
        || pages != selected.join("public-pages")
        || restored
    {
        return Err(Error::Configuration);
    }
    Ok(())
}

/// Private bridge; runtime accepts no serialized restored identity authority.
pub(crate) trait RestoredIdentity {
    fn check_runtime_config(&self, config: &OwnerRuntimeConfig) -> crate::Result<()>;
    fn check_store(&self, store: &mut crate::wallet_store::WalletStore) -> crate::Result<()>;
}

/// In-process selected authority, issued after authenticated vault/Catalog checks.
/// No serialized configuration or managed marker can implement this boundary.
pub(crate) trait ProtectedRuntimeCustody {
    fn directory(&self) -> &Path;
    fn check_config(&self, config: &OwnerRuntimeConfig) -> crate::Result<()>;
    fn setup_lease(&self) -> crate::Result<fs::File>;
    fn check_start_service_policy(&self) -> crate::Result<()> {
        Ok(())
    }
    fn check_store(&self, store: &mut crate::wallet_store::WalletStore) -> crate::Result<()>;
    fn read_pin(&self, pin: &PinnedFile, max: usize) -> crate::Result<Zeroizing<Vec<u8>>>;
    fn identity(&self) -> &age::x25519::Identity;
    fn restored_inputs(&self) -> Option<&Path>;
    fn recovered_start_admitted(&self) -> bool {
        true
    }
    fn recovered_observation_only(&self) -> bool {
        false
    }
    /// Called by the owning backend before any actor/scheduler can run.
    /// Ordinary custody has no recovered obligations; recovered custody must
    /// rederive its complete current inventory under the actual writer lease.
    fn check_effect_capable_start(
        &self,
        _store: &mut crate::wallet_store::WalletStore,
        _view: &mut cec_abci::incremental::VerifiedIncremental,
        _contact: Id,
    ) -> crate::Result<()> {
        Ok(())
    }
    /// Recovered native custody can join its admitted genesis to the final
    /// inventory check. Existing custody keeps its original admission rule.
    fn check_effect_capable_start_with_genesis(
        &self,
        store: &mut crate::wallet_store::WalletStore,
        view: &mut cec_abci::incremental::VerifiedIncremental,
        contact: Id,
        _genesis: &ApplicationGenesis,
    ) -> crate::Result<()> {
        self.check_effect_capable_start(store, view, contact)
    }
    fn shared_writer_epoch(&self) -> Option<[u8; 40]> {
        None
    }
    fn restored_history_pin(&self) -> crate::Result<Option<PinnedFile>>;
    fn service_custody(
        &self,
        settings: &ServiceSettings,
    ) -> crate::Result<crate::pndr_owner_services::SelectedServiceCustody>;
}

/// An external original writer context is admitted only by the actual selected
/// protected account and its checked exact-purpose permit. Enclosing legacy/restored
/// layouts retain their existing rule; no failed read selects another route.
fn check_runtime_writer_context(
    genesis: &ApplicationGenesis,
    config: &OwnerRuntimeConfig,
    custody: Option<&dyn ProtectedRuntimeCustody>,
) -> Result<()> {
    if config
        .services
        .writer_context
        .path
        .starts_with(&config.owner_root)
    {
        return Ok(());
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    if let Some(selected) = custody {
        let descriptor = genesis.ledger().descriptor();
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(Error::Configuration)?;
        if descriptor.dpos_s02_candidate() {
            let binding = cec_core::pndr_dpos_s02_binding::verify_manifest(permit.manifest())
                .map_err(|_| Error::Configuration)?;
            let owner = &binding.owners[0];
            return if selected.directory() == owner.owner_root
                && config.services.writer_context.path == owner.endpoint_root.join("writer-context")
            {
                Ok(())
            } else {
                Err(Error::Configuration)
            };
        }
        if selected.directory() != config.owner_root
            || !(descriptor.dpos_s06_local() || descriptor.dpos_b06_local() || descriptor.dpos_b04_local() || descriptor.swaps_s09_local() || descriptor.swaps_s18_local())
            || !matches!(
                permit.manifest()["schema_version"].as_str(),
                Some(
                    "cec-wallet-w04-w05-s01b-local-network-authorization-v1"
                        | cec_core::pndr_dpos_s06_binding::GUI_S18_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_installed_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_swaps_s09_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_swaps_s18_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_dpos_b04_binding::AUTHORIZATION_SCHEMA
                    | cec_core::pndr_dpos_b06_binding::AUTHORIZATION_SCHEMA
                        | "cec-wallet-w04-w05-s02-local-network-authorization-v1"
                        | cec_core::pndr_wallet_s09_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_s10_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_s05b_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_gui_s11_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_gui_s25_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_r2_binding::PRIMARY_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_r2_binding::R3_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s09_binding::PRIMARY_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s09_binding::REPLACEMENT_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s09_binding::FINAL_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s09_binding::R2_PRIMARY_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s09_binding::R2_REPLACEMENT_AUTHORIZATION_SCHEMA
                )
            )
        {
            return Err(Error::Configuration);
        }
        let operational = permit.manifest()["schema_version"]
            == cec_core::pndr_wallet_installed_binding::AUTHORIZATION_SCHEMA;
        let binding = if operational {
            if !descriptor.dpos_s06_local() || !descriptor.network_admission_allowed() {
                return Err(Error::Configuration);
            }
            cec_core::pndr_wallet_installed_binding::verify_manifest(permit.manifest())
        } else if permit.manifest()["schema_version"]
            == cec_core::pndr_wallet_gui_s25_binding::AUTHORIZATION_SCHEMA
        {
            if !descriptor.dpos_s06_local() || !descriptor.network_admission_allowed() {
                return Err(Error::Configuration);
            }
            cec_core::pndr_wallet_gui_s25_binding::verify_manifest(permit.manifest())
        } else if permit.manifest()["schema_version"]
            == cec_core::pndr_dpos_s06_binding::GUI_S18_AUTHORIZATION_SCHEMA
        {
            let binding = &permit.manifest()["pndr_binding"];
            if !descriptor.dpos_s06_local()
                || !descriptor.network_admission_allowed()
                || binding["schema_version"]
                    != cec_core::pndr_dpos_s06_binding::GUI_S18_R1_BINDING_SCHEMA
            {
                return Err(Error::Configuration);
            }
            cec_core::pndr_dpos_s06_binding::verify(binding)
        } else if descriptor.swaps_s18_local() {
            if permit.manifest()["schema_version"]
                != cec_core::pndr_swaps_s18_binding::AUTHORIZATION_SCHEMA
            {
                return Err(Error::Configuration);
            }
            cec_core::pndr_swaps_s18_binding::verify(&permit.manifest()["pndr_binding"])
        } else if descriptor.swaps_s09_local() {
            if permit.manifest()["schema_version"]
                != cec_core::pndr_swaps_s09_binding::AUTHORIZATION_SCHEMA
            {
                return Err(Error::Configuration);
            }
            cec_core::pndr_swaps_s09_binding::verify(&permit.manifest()["pndr_binding"])
        } else if descriptor.dpos_b04_local() {
            cec_core::pndr_dpos_b04_binding::verify(&permit.manifest()["pndr_binding"])
        } else if descriptor.dpos_b06_local() {
            cec_core::pndr_dpos_b06_binding::verify(&permit.manifest()["pndr_binding"])
        } else if permit.manifest()["schema_version"]
            .as_str()
            .and_then(cec_core::pndr_wallet_w06_s09_binding::for_authorization)
            .is_some()
        {
            cec_core::pndr_wallet_w06_s09_binding::verify_manifest(permit.manifest())
        } else if permit.manifest()["schema_version"]
            .as_str()
            .and_then(cec_core::pndr_wallet_w06_s06_r2_binding::for_authorization)
            .is_some()
        {
            cec_core::pndr_wallet_w06_s06_r2_binding::verify_manifest(permit.manifest())
        } else if permit.manifest()["schema_version"]
            == cec_core::pndr_wallet_w06_s06_binding::AUTHORIZATION_SCHEMA
        {
            cec_core::pndr_wallet_w06_s06_binding::verify(&permit.manifest()["pndr_binding"])
        } else if permit.manifest()["schema_version"]
            == cec_core::pndr_wallet_s05b_binding::AUTHORIZATION_SCHEMA
        {
            cec_core::pndr_wallet_s05b_binding::verify(&permit.manifest()["pndr_binding"])
        } else if permit.manifest()["schema_version"]
            == cec_core::pndr_wallet_gui_s11_binding::AUTHORIZATION_SCHEMA
        {
            cec_core::pndr_wallet_gui_s11_binding::verify(&permit.manifest()["pndr_binding"])
        } else if permit.manifest()["schema_version"]
            == cec_core::pndr_wallet_s10_binding::AUTHORIZATION_SCHEMA
        {
            cec_core::pndr_wallet_s10_binding::verify(&permit.manifest()["pndr_binding"])
        } else if permit.manifest()["schema_version"]
            == cec_core::pndr_wallet_s09_binding::AUTHORIZATION_SCHEMA
        {
            cec_core::pndr_wallet_s09_binding::verify(&permit.manifest()["pndr_binding"])
        } else if permit.manifest()["schema_version"]
            == "cec-wallet-w04-w05-s02-local-network-authorization-v1"
        {
            cec_core::pndr_wallet_s02_binding::verify(&permit.manifest()["pndr_binding"])
        } else {
            cec_core::pndr_wallet_s01b_binding::verify(&permit.manifest()["pndr_binding"])
        }
        .map_err(|_| Error::Configuration)?;
        let owner = binding
            .owners
            .iter()
            .find(|owner| owner.owner_root == config.owner_root)
            .ok_or(Error::Configuration)?;
        if config.services.endpoint_root != owner.endpoint_root
            || config.services.writer_context.path != owner.endpoint_root.join("writer-context")
        {
            return Err(Error::Configuration);
        }
        if !operational {
            crate::protected_worker::require_tmpfs(&owner.endpoint_root)
                .map_err(|_| Error::Configuration)?;
        }
        return Ok(());
    }
    let _ = (genesis, custody);
    Err(Error::Configuration)
}

/// Checked constructor composition only. This carries no cached authorization:
/// production rebuilds it on each startup at the original validation boundary.
struct ComposedConfiguration {
    receive_only_external_abort_trade: Option<Id>,
    contact: ContactRuntime,
    escrow_worker: Option<Arc<PinnedRequestWorker>>,
    staking_config: Option<crate::cli::Config>,
    services: Arc<PndrOwnerServices>,
    release: ReleaseTarget,
    seal_pin: WorkerPin,
}

#[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
pub(crate) fn fixture_stopped_s05_services(
    config: &OwnerRuntimeConfig,
    genesis: Arc<ApplicationGenesis>,
    selected: &dyn ProtectedRuntimeCustody,
    deadline: Instant,
) -> Result<Arc<PndrOwnerServices>> {
    selected.check_config(config).map_err(|_| Error::Configuration)?;
    check_runtime_configuration_modes(config, true, false, false, false)?;
    let context = RequestContext {
        network: id(&config.expected.network_hex)?,
        config: id(&config.expected.config_hex)?,
        profile: id(&config.expected.profile_hex)?,
        genesis: id(&config.expected.genesis_hex)?,
    };
    let helper = config.history_helper.worker()?;
    // Compose the same pinned recipient services used by managed Start.
    // Nothing starts the wallet runtime or consumes its release target.
    Ok(compose_after_genesis(
        config,
        genesis,
        context,
        helper,
        Some(deadline),
        None,
        None,
        None,
        Some(selected),
        None,
        None,
    )?
    .services)
}

fn startup_configuration_diagnostic(stage: &'static str, error: impl std::fmt::Display) {
    // Callers pass closed error classes only. Never print configuration or paths.
    #[cfg(test)]
    eprintln!("PNDR_OWNER_STARTUP stage={stage} class={error}");
    #[cfg(not(test))]
    let _ = (stage, error);
}

pub(crate) fn wallet_escrow_worker_required(
    descriptor: &cec_ledger::descriptor::NetworkDescriptor,
) -> bool {
    // The selected S02 owner permit supplies only the fee runtime workers.
    !descriptor.dpos_s02_candidate()
        && (descriptor.swaps_local() || descriptor.native_swap_admission())
}

fn check_runtime_configuration_modes(
    config: &OwnerRuntimeConfig,
    has_parent: bool,
    has_ready: bool,
    has_response: bool,
    has_recovery: bool,
) -> Result<()> {
    if !config.receive_only && config.receive_only_external_abort_trade_hex.is_some() {
        return Err(Error::Configuration);
    }
    if config.receive_only && (has_recovery || has_ready || has_response) {
        return Err(Error::Configuration);
    }
    if has_ready || has_response {
        if !has_parent {
            return Err(Error::Configuration);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if !matches!(&config.release, ReleaseSettings::Local { .. }) {
            return Err(Error::Configuration);
        }
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        return Err(Error::Configuration);
    }
    if config.schema != SCHEMA
        || config.startup_timeout_seconds == 0
        || config.startup_timeout_seconds > 1800
        || config.proof_timeout_seconds == 0
        || config.proof_timeout_seconds > 1800
        || config.seal_timeout_ms == 0
        || config.seal_timeout_ms > 120_000
    {
        return Err(Error::Configuration);
    }
    Ok(())
}

/// Path DATA only. The optional restored geometry is projected exclusively from
/// exact-S18 typed protected custody by compose_after_genesis, never launch DATA.
fn swap_external_selection_path(
    owner: &Path,
    wallet: &Path,
    indexed: Option<&Path>,
    protected_s18: Option<(&Path, &Path)>,
) -> Result<PathBuf> {
    Ok(
        swap_backend_owner_directory(owner, wallet, indexed, protected_s18)?
            .join("swap-external-selection.json"),
    )
}

fn swap_backend_owner_directory(
    owner: &Path,
    wallet: &Path,
    indexed: Option<&Path>,
    protected_s18: Option<(&Path, &Path)>,
) -> Result<PathBuf> {
    if let Some((directory, inputs)) = protected_s18 {
        let route = cec_core::pndr_swaps_s18_binding::for_restored(directory)
            .ok_or(Error::Configuration)?;
        let expected = Path::new(route.restored);
        if directory.as_os_str() != expected.as_os_str()
            || owner.as_os_str() != expected.as_os_str()
            || inputs.as_os_str() != expected.join("owner").as_os_str()
            || wallet.as_os_str() != expected.join("reconstruction/restored").as_os_str()
            || indexed.map(Path::as_os_str)
                != Some(expected.join("reconstruction/restored/data").as_os_str())
        {
            return Err(Error::Configuration);
        }
        return Ok(expected.to_path_buf());
    }
    Ok(wallet.parent().ok_or(Error::Configuration)?.to_path_buf())
}

fn compose_after_genesis(
    config: &OwnerRuntimeConfig,
    genesis: Arc<ApplicationGenesis>,
    expected_context: RequestContext,
    helper: WorkerPin,
    parent: Option<Instant>,
    native_ready: Option<NativeReadyHook>,
    native_response: Option<NativeResponseHook>,
    supplemental_auditor: Option<WorkerPin>,
    protected: Option<&dyn ProtectedRuntimeCustody>,
    assurance: Option<crate::pndr_owner_services::EnrolledProtectionAssurance>,
    reviewed_service_until: Option<u64>,
) -> Result<ComposedConfiguration> {
    let receive_only_external_abort_trade = config
        .receive_only_external_abort_trade_hex
        .as_deref()
        .map(id)
        .transpose()?;
    if receive_only_external_abort_trade.is_some_and(|trade| {
        genesis
            .operational_extension()
            .is_none_or(|selected| selected.original_claim().trade != trade)
    }) {
        return Err(Error::Configuration);
    }
    if genesis.operational_extension().is_some() && supplemental_auditor.is_none() {
        return Err(Error::Configuration);
    }
    let context = genesis.ledger().context();
    if context.network != expected_context.network
        || context.config != expected_context.config
        || context.profile != expected_context.profile
        || genesis.ledger().genesis_hash() != expected_context.genesis
    {
        return Err(Error::Genesis);
    }
    let contact_pin = config.contact_history_worker.worker()?;
    #[cfg(feature = "pndr-local-network-candidate")]
    check_selected_runtime_workers_with_custody(&genesis, &config, protected).inspect_err(
        |_error| {
            #[cfg(test)]
            eprintln!("PNDR_OWNER_STARTUP stage=LOCAL_WORKER_BINDING class={_error}");
        },
    )?;
    if !(genesis.ledger().descriptor().swaps_local()
        || genesis.ledger().descriptor().native_swap_admission())
        && config.escrow_worker.is_some()
    {
        return Err(Error::Configuration);
    }
    let escrow_worker = config
        .escrow_worker
        .as_ref()
        .map(|selected| {
            let pin = selected.worker()?;
            PinnedRequestWorker::pin(&pin.path, pin.sha256)
                .map(Arc::new)
                .map_err(|_| Error::ArtifactPin)
        })
        .transpose()?;
    if escrow_worker.is_some() != wallet_escrow_worker_required(genesis.ledger().descriptor()) {
        return Err(Error::Configuration);
    }
    if let Some(selected) = &config.swap_external {
        if !(genesis.ledger().descriptor().swaps_s05_local()
            || genesis.ledger().descriptor().swaps_s06_local()
            || genesis.ledger().descriptor().swaps_s08_local()
            || genesis.ledger().descriptor().swaps_s09_local()
            || genesis.ledger().descriptor().swaps_s18_local()
            || genesis.ledger().descriptor().swaps_s07_local())
            || selected.path
                != swap_external_selection_path(
                    &config.owner_root,
                    &config.wallet_directory,
                    config.restored_indexed_directory.as_deref(),
                    if genesis.ledger().descriptor().swaps_s18_local() {
                        protected.and_then(|custody| {
                            custody
                                .restored_inputs()
                                .map(|inputs| (custody.directory(), inputs))
                        })
                    } else {
                        None
                    },
                )?
        {
            return Err(Error::Configuration);
        }
        match protected {
            Some(custody) => {
                custody
                    .read_pin(selected, 32768)
                    .map_err(|_| Error::PrivateState)?;
            }
            None => {
                selected.private_bytes(32768)?;
            }
        }
    }
    let seal_pin = config.seal_worker.worker()?;
    let own_root = id(&config.own_contact_root_hex)?;
    let change_root = id(&config.own_change_root_hex)?;
    cec_crypto::pndr_contacts::ContactPublicKey::parse(own_root)
        .map_err(|_| Error::Configuration)?;
    cec_crypto::pndr_contacts::ContactPublicKey::parse(change_root)
        .map_err(|_| Error::Configuration)?;
    if own_root == [0; 32] || change_root == [0; 32] {
        return Err(Error::Configuration);
    }
    let contact = ContactRuntime {
        own_root,
        change_root,
        context: expected_context,
        worker: PinnedContactWorker::pin(&contact_pin.path, contact_pin.sha256)
            .map_err(|_| Error::ArtifactPin)?,
    };
    #[cfg(feature = "pndr-local-network-candidate")]
    let staking_config =
        if crate::pndr_owner_backend::requires_staking_config(genesis.ledger().descriptor()) {
            let ReleaseSettings::Local { api_address, .. } = &config.release else {
                return Err(Error::Configuration);
            };
            Some(crate::cli::Config {
                wallet_dir: config.wallet_directory.clone(),
                api_address: api_address.parse().map_err(|_| Error::Configuration)?,
                native_observer: helper.path.clone(),
                engine_genesis_file: config.engine_genesis.path.clone(),
                history_cache: config.history_blocks.clone(),
                public_pages_v2: Some(config.public_pages.clone()),
            })
        } else {
            None
        };
    #[cfg(not(feature = "pndr-local-network-candidate"))]
    let staking_config = None;
    check_runtime_writer_context(&genesis, &config, protected).inspect_err(|_error| {
        #[cfg(test)]
        eprintln!("PNDR_OWNER_STARTUP stage=WRITER_CONTEXT_BINDING class={_error}");
    })?;
    let service = config.services.clone();
    let nam_restored_receive = matches!(service.archive_codec, ArchiveCodecSettings::S28LocalV1)
        && crate::pndr_owner_services::nam_restore_layout(
            &service.original.path,
            &service.endpoint_root,
            &service.writer_context.path,
            &config.owner_root,
        )
        .is_some_and(|restored| {
            service.receive_enrollment.path == restored.join("original-inputs/enrollment")
        });
    let restored_receive = protected
        .and_then(|p| p.restored_inputs())
        .is_some_and(|inputs| {
            inputs == config.owner_root.join("owner")
                && service.receive_enrollment.path == inputs.join("enrollment")
        })
        || nam_restored_receive
        || matches!(service.archive_codec, ArchiveCodecSettings::DposI5LocalV1)
            && service.current_local_plan.is_none()
            && service.replacement_bootstrap.is_none()
            && (crate::pndr_owner_services::i5_same_pair_restore_layout(
                &service.original.path,
                &service.endpoint_root,
                &service.writer_context.path,
                &config.owner_root,
            )
            .or_else(|| {
                crate::pndr_owner_services::recovery_same_pair_restore_layout(
                    &service.original.path,
                    &service.endpoint_root,
                    &service.writer_context.path,
                    &config.owner_root,
                )
            }))
            .is_some_and(|restored| {
                service.receive_enrollment.path == restored.join("original-inputs/enrollment")
            });
    let receiver_enrollment = protected
        .and_then(|selected| selected.restored_inputs())
        .is_some_and(|inputs| {
            crate::receiver_endpoint::selected(&config.owner_root)
                && inputs == config.owner_root.join("owner")
                && service.enrollment.path == inputs.join("enrollment")
                && service.receive_enrollment.path == inputs.join("enrollment")
        });
    if (!receiver_enrollment && service.enrollment.path != service.endpoint_root.join("enrollment"))
        || (!restored_receive
            && service.receive_enrollment.path
                != service.endpoint_root.join("own-receive-enrollment"))
    {
        return Err(Error::Configuration);
    }
    let private_bytes = |pin: &PinnedFile, max| match protected {
        Some(selected) => selected.read_pin(pin, max).map_err(|_| Error::PrivateState),
        None => pin.private_bytes(max),
    };
    let private_path = |pin: &PinnedFile, max| -> Result<PathBuf> {
        private_bytes(pin, max)?;
        Ok(pin.path.clone())
    };
    private_bytes(&service.enrollment, 16384)?;
    private_bytes(&service.receive_enrollment, 16384)?;
    let writer_context = private_bytes(&service.writer_context, 40)?;
    let writer_epoch = protected.and_then(|selected| selected.shared_writer_epoch());
    #[cfg(feature = "pndr-local-network-candidate")]
    let writer_epoch = if genesis.ledger().descriptor().dpos_s02_candidate() {
        let local = protected.ok_or(Error::PrivateState)?;
        let epoch: [u8; 40] = writer_context.as_slice().try_into()
            .map_err(|_| Error::PrivateState)?;
        if writer_epoch.is_some()
            || (local.restored_inputs().is_none() && epoch[..8] != 1u64.to_be_bytes())
        {
            return Err(Error::PrivateState);
        }
        // The already admitted exact current local capacity verifies the
        // signed original grants and restored FENCE/current epoch.
        Some(epoch)
    } else if genesis.ledger().descriptor().dpos_b06_local()
        || genesis.ledger().descriptor().dpos_b04_local()
    {
        let local = protected.ok_or(Error::PrivateState)?;
        let permit = genesis.ledger().descriptor().local_pndr_authorization()
            .ok_or(Error::Configuration)?;
        let b04 = genesis.ledger().descriptor().dpos_b04_local();
        let schema = if b04 {
            cec_core::pndr_dpos_b04_binding::AUTHORIZATION_SCHEMA
        } else {
            cec_core::pndr_dpos_b06_binding::AUTHORIZATION_SCHEMA
        };
        if permit.manifest()["schema_version"] != schema {
            return Err(Error::Configuration);
        }
        let binding = protected_wallet_binding(permit.manifest())?;
        let restored_root = if b04 {
            cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT
        } else {
            cec_core::pndr_dpos_b06_binding::RESTORED_OWNER_ROOT
        };
        let epoch: [u8; 40] = writer_context.as_slice().try_into()
            .map_err(|_| Error::PrivateState)?;
        let expected_path = if local.restored_inputs().is_some() {
            if local.directory() != Path::new(restored_root)
                || writer_epoch.is_none()
            {
                return Err(Error::PrivateState);
            }
            local.directory().join("writer-context")
        } else {
            let owner = binding.owners.iter().find(|owner| owner.owner_root == local.directory())
                .ok_or(Error::PrivateState)?;
            if writer_epoch.is_none() && epoch[..8] != 1u64.to_be_bytes() {
                return Err(Error::PrivateState);
            }
            owner.endpoint_root.join("writer-context")
        };
        if service.writer_context.path != expected_path {
            return Err(Error::PrivateState);
        }
        Some(writer_epoch.unwrap_or(epoch))
    } else if genesis.ledger().descriptor().local_pndr_authorization()
        .is_some_and(|permit| {
            permit.manifest()["schema_version"]
                == cec_core::pndr_wallet_gui_s25_binding::AUTHORIZATION_SCHEMA
        })
    {
        use cec_core::pndr_wallet_gui_s25_binding as s25;
        let local = protected.ok_or(Error::PrivateState)?;
        let epoch: [u8; 40] = writer_context.as_slice().try_into().map_err(|_| Error::PrivateState)?;
        let generation = u64::from_be_bytes(epoch[..8].try_into().map_err(|_| Error::PrivateState)?);
        let wrong_writer_epoch = if s25::is_restored_owner_root(local.directory()) {
            writer_epoch != Some(epoch)
                || local.restored_inputs().is_none()
                || service.writer_context.path != local.directory().join("writer-context")
                || generation < 2
        } else {
            writer_epoch.is_some() || local.restored_inputs().is_some() || generation != 1
        };
        if wrong_writer_epoch {
            return Err(Error::PrivateState);
        }
        Some(epoch)
    } else if genesis
        .ledger()
        .descriptor()
        .local_pndr_authorization()
        .is_some_and(|permit| {
            matches!(
                permit.manifest()["schema_version"].as_str(),
                Some(
                    cec_core::pndr_wallet_s08_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_s09_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_s10_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_s05b_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_gui_s11_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_binding::AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_r2_binding::PRIMARY_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_r2_binding::R3_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s09_binding::PRIMARY_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s09_binding::REPLACEMENT_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s09_binding::FINAL_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s09_binding::R2_PRIMARY_AUTHORIZATION_SCHEMA
                        | cec_core::pndr_wallet_w06_s09_binding::R2_REPLACEMENT_AUTHORIZATION_SCHEMA
                )
            )
        }) {
        let local = protected.ok_or(Error::PrivateState)?;
        let epoch: [u8; 40] = writer_context
            .as_slice()
            .try_into()
            .map_err(|_| Error::PrivateState)?;
        if service.writer_context.path != local.directory().join("writer-context")
            || (writer_epoch.is_none() && epoch[..8] != 1u64.to_be_bytes())
        {
            return Err(Error::PrivateState);
        }
        Some(writer_epoch.unwrap_or(epoch))
    } else {
        writer_epoch
    };
    if writer_epoch.is_some_and(|expected| writer_context.as_slice() != expected) {
        return Err(Error::PrivateState);
    }
    let replacement_discovery =
        service.replacement_bootstrap.is_some() && service.current_discovery_worker.is_some();
    let custody = protected
        .map(|p| p.service_custody(&service))
        .transpose()
        .map_err(|_| Error::PrivateState)?;
    let service_config = OwnerServiceConfig {
        current_local_plan: service.current_local_plan,
        archive_codec: service.archive_codec.into(),
        owner_root: config.owner_root.clone(),
        original: private_path(&service.original, 160)?,
        replacement_bootstrap: service
            .replacement_bootstrap
            .map(|bootstrap| private_path(&bootstrap, 262144))
            .transpose()?,
        recovery_backend: private_path(&service.recovery_backend, 16384)?,
        endpoint_root: service.endpoint_root,
        receive_enrollment: service.receive_enrollment.path,
        writer_context: service.writer_context.path,
        clock: service.clock,
        recipients: service
            .recipients
            .into_iter()
            .map(|(route, setting)| {
                Ok((
                    id(&route)?,
                    crate::pndr_owner_services::RecipientServiceConfig {
                        enrollment: private_path(&setting.enrollment, 16384)?,
                        key_cipher: private_path(&setting.key_cipher, 65536)?,
                    },
                ))
            })
            .collect::<std::result::Result<_, Error>>()?,
        sender_key_cipher: private_path(&service.sender_key_cipher, 65536)?,
        discovery_original: private_path(&service.discovery_original, 16384)?,
        discovery_key_cipher: private_path(&service.discovery_key_cipher, 65536)?,
        archive_worker: service.archive_worker.worker()?,
        archive_verifier: service.archive_verifier.worker()?,
        envelope_worker: service.envelope_worker.worker()?,
        provider_worker: service.provider_worker.worker()?,
        directory_floor: replacement_discovery.then(|| {
            config
                .keyring_directory
                .join(crate::pndr_owner_replacement::DIRECTORY_FLOOR)
        }),
        current_discovery_worker: service
            .current_discovery_worker
            .as_ref()
            .map(PinnedFile::worker)
            .transpose()?,
        history_helper: helper,
        engine_genesis: config.engine_genesis.path.clone(),
        history_blocks: config.history_blocks.clone(),
        public_pages: config.public_pages.clone(),
        required_until: reviewed_service_until.unwrap_or(service.required_until),
    };
    let services = match custody {
        Some(custody) => PndrOwnerServices::new_protected(service_config, genesis.clone(), custody),
        None => PndrOwnerServices::new(service_config, genesis.clone()),
    }
    .map_err(|error| {
        startup_configuration_diagnostic("SERVICES_NEW", error);
        Error::Configuration
    })?;
    let services = match writer_epoch {
        Some(epoch) => services
            .with_pinned_writer(epoch)
            .map_err(|_| Error::PrivateState)?,
        None => services,
    };
    let services = services.with_enrolled_protection_assurance(assurance);
    #[cfg(feature = "pndr-local-network-candidate")]
    let services = if let Some(discovery) = &config.gui_s18_receiver_discovery {
        services
            .with_gui_s18_receiver_discovery(discovery)
            .map_err(|error| {
                startup_configuration_diagnostic("INSTALLED_RECEIVER_EVIDENCE", error);
                Error::Configuration
            })?
    } else {
        services
    };
    #[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
    let services = if let Some(pin) = &config.s22_initial_funding {
        if protected.is_none()
            || config.restored_indexed_directory.is_some()
            || reviewed_service_until.is_some()
            || config.receive_only
            || !matches!(config.release, ReleaseSettings::Local { .. })
        {
            return Err(Error::Configuration);
        }
        services
            .with_s22_initial_funding(config, pin, &contact.context)
            .map_err(|error| {
                startup_configuration_diagnostic("S22_INITIAL_FUNDING", error);
                Error::Configuration
            })?
    } else {
        services
    };
    let services = Arc::new(match supplemental_auditor {
        Some(auditor) => services
            .with_supplemental_archive_verifier(auditor)
            .map_err(|error| {
                startup_configuration_diagnostic("SUPPLEMENTAL_ARCHIVE_VERIFIER", error);
                Error::Configuration
            })?,
        None => services,
    });
    let release = match config.release.clone() {
        ReleaseSettings::OfflineFixture { path } => {
            if !path.starts_with(&config.owner_root) {
                return Err(Error::Configuration);
            }
            ReleaseTarget::Offline { path }
        }
        ReleaseSettings::Private {
            selection,
            maximum_response_bytes,
            timeout_ms,
        } => {
            let raw = selection.private_bytes(32768)?;
            let selection: crate::private_network::Selection =
                serde_json::from_slice(&raw).map_err(|_| Error::Configuration)?;
            let checked = match config.open_mode {
                OpenMode::Unpublished => selection.check(&genesis),
                OpenMode::Published => selection.check_retained(&genesis),
            }
            .map_err(|_| Error::Configuration)?;
            ReleaseTarget::Private {
                selection: Arc::new(checked),
                maximum: maximum_response_bytes,
                timeout: Duration::from_millis(timeout_ms),
            }
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        ReleaseSettings::Local {
            authorization,
            api_address,
            maximum_response_bytes,
            timeout_ms,
        } => {
            // Re-read the selected pin after service setup. The admitted
            // in-memory permit must still match these exact canonical bytes.
            authorization.private_bytes(cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES)?;
            let mut checked = CheckedLocalSelection::check(
                &genesis,
                id(&authorization.sha256_hex)?,
                &api_address,
            )?;
            checked.deadline = parent;
            checked.native_ready = native_ready;
            checked.native_response = native_response;
            ReleaseTarget::Local {
                selection: Arc::new(checked),
                maximum: maximum_response_bytes,
                timeout: Duration::from_millis(timeout_ms),
            }
        }
    };
    Ok(ComposedConfiguration {
        receive_only_external_abort_trade,
        contact,
        escrow_worker,
        staking_config,
        services,
        release,
        seal_pin,
    })
}

/// Non-effecting receiving and exact restored-Abort constructor check for tests.
/// It never acquires setup/wallet leases, opens a wallet, creates an actor, or
/// calls a release target. Restored discovery/replacement routes may query
/// capacity IPC and are deliberately outside this boundary.
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
pub(crate) fn preflight_receiving_configuration(
    config: &OwnerRuntimeConfig,
    genesis: Arc<ApplicationGenesis>,
    supplemental_auditor: Option<WorkerPin>,
) -> Result<()> {
    let restored = Path::new(cec_core::pndr_swaps_s08_binding::RESTORED_OWNER_ROOT);
    let layout = crate::pndr_owner_services::recovery_same_pair_restore_layout(
        &config.services.original.path,
        &config.services.endpoint_root,
        &config.services.writer_context.path,
        &config.owner_root,
    );
    let original_receiving = config.restored_indexed_directory.is_none()
        && config.services.current_local_plan.is_some()
        && config.receive_only_external_abort_trade_hex.is_none()
        && layout.is_none();
    // External Abort uses the original change route, which has no discovery
    // worker. Its constructor never enters current-capacity IPC. A receiving
    // Bob snapshot is a distinct route and remains outside this offline check.
    let restored_abort = config.owner_root == restored
        && layout.as_deref() == Some(restored)
        && config.wallet_directory == restored.join("restored/data")
        && config.restored_indexed_directory.as_ref() == Some(&config.wallet_directory)
        && config.keyring_directory == restored.join("restored/keyring")
        && config.services.current_local_plan.is_none()
        && config.services.current_discovery_worker.is_none()
        && config.services.discovery_original.path
            == restored.join("original-inputs/change-discovery")
        && config.services.discovery_key_cipher.path
            == restored.join("original-inputs/change-key-cipher")
        && config
            .receive_only_external_abort_trade_hex
            .as_deref()
            .and_then(|raw| id(raw).ok())
            .zip(
                genesis
                    .operational_extension()
                    .map(|extension| extension.original_claim().trade),
            )
            .is_some_and(|(selected, original)| selected == original);
    if !config.receive_only
        || config.requests.is_some()
        || config.swap_claim_continuation.is_some()
        || config.swap_fund_continuation.is_some()
        || config.services.replacement_bootstrap.is_some()
        || !matches!(
            config.services.archive_codec,
            ArchiveCodecSettings::DposI5LocalV1
        )
        || !genesis.ledger().descriptor().swaps_s08_local()
        || !matches!(config.release, ReleaseSettings::Local { .. })
        || !(original_receiving || restored_abort)
    {
        return Err(Error::Configuration);
    }
    check_runtime_configuration_modes(config, false, false, false, false)?;
    let expected_context = RequestContext {
        network: id(&config.expected.network_hex)?,
        config: id(&config.expected.config_hex)?,
        profile: id(&config.expected.profile_hex)?,
        genesis: id(&config.expected.genesis_hex)?,
    };
    let parent = restored_abort.then(|| Instant::now() + Duration::from_secs(60));
    let composed = compose_after_genesis(
        config,
        genesis,
        expected_context,
        config.history_helper.worker()?,
        parent,
        None,
        None,
        supplemental_auditor,
        None,
        None,
        None,
    )?;
    if let Some(parent) = parent {
        let selected = crate::pndr_owner_backend::selected_abort_reply_parent(
            config.receive_only,
            composed.receive_only_external_abort_trade,
            Some(parent),
        );
        let expected = config
            .receive_only_external_abort_trade_hex
            .clone()
            .map(|trade| (trade, parent));
        if selected != expected
            || !matches!(&composed.release, ReleaseTarget::Local { selection, .. }
                if selection.deadline == Some(parent))
        {
            return Err(Error::Configuration);
        }
    }
    Ok(())
}

impl OwnerRuntimeHandle {
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub(crate) fn start_protected(
        config: OwnerRuntimeConfig,
        selected: &dyn ProtectedRuntimeCustody,
        deadline: Instant,
        authority: Arc<crate::interactive_authority::InteractiveAuthority>,
    ) -> Result<Self> {
        Self::start_protected_with_assurance(config, selected, deadline, authority, None)
    }

    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub(crate) fn start_protected_with_assurance(
        config: OwnerRuntimeConfig,
        selected: &dyn ProtectedRuntimeCustody,
        deadline: Instant,
        authority: Arc<crate::interactive_authority::InteractiveAuthority>,
        assurance: Option<crate::pndr_owner_services::EnrolledProtectionAssurance>,
    ) -> Result<Self> {
        Self::start_protected_selected(
            config, selected, deadline, authority, None, None, assurance, None,
        )
    }

    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub(crate) fn start_protected_with_native_ready(
        config: OwnerRuntimeConfig,
        selected: &dyn ProtectedRuntimeCustody,
        deadline: Instant,
        authority: Arc<crate::interactive_authority::InteractiveAuthority>,
        ready: NativeReadyHook,
    ) -> Result<Self> {
        Self::start_protected_selected(
            config,
            selected,
            deadline,
            authority,
            Some(ready),
            None,
            None,
            None,
        )
    }

    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    pub(crate) fn start_protected_swap(
        config: OwnerRuntimeConfig,
        selected: &dyn ProtectedRuntimeCustody,
        deadline: Instant,
        authority: Arc<crate::interactive_authority::InteractiveAuthority>,
        bitcoin: SelectedBitcoinRuntime,
        ready: Option<NativeReadyHook>,
    ) -> Result<Self> {
        if config.swap_external.is_some()
            || config.swap_claim_continuation.is_some()
            || config.swap_fund_continuation.is_some()
            || config.receive_only
            || config.receive_only_external_abort_trade_hex.is_some()
            || config.restored_indexed_directory.is_some()
            || selected.restored_inputs().is_some()
            || !matches!(config.release, ReleaseSettings::Local { .. })
        {
            return Err(Error::Configuration);
        }
        Self::start_protected_selected(
            config,
            selected,
            deadline,
            authority,
            ready,
            Some(bitcoin),
            None,
            None,
        )
    }

    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    pub(crate) fn start_protected_s18_contact(
        config: OwnerRuntimeConfig,
        selected: &crate::protected_setup::SelectedOwner,
        deadline: Instant,
        authority: Arc<crate::interactive_authority::InteractiveAuthority>,
        review: &crate::installed_setup::ManagedSuccessorView,
        peer_intake: bool,
        admit: impl Fn() -> crate::Result<()>,
    ) -> Result<Self> {
        use cec_core::pndr_dpos_s06_binding::{GUI_S18_R1_ROOT, financial_owner_root};
        let role = if peer_intake { "p" } else { "q" };
        let (not_before, valid_until) = (review.not_before, review.valid_until);
        if ![GUI_S18_R1_ROOT, cec_core::pndr_wallet_installed_binding::RUN_ROOT]
            .into_iter()
            .any(|root| selected.directory().as_os_str() == financial_owner_root(Path::new(root), role).as_os_str())
        {
            return Err(Error::Configuration);
        }
        if not_before < config.services.required_until || valid_until <= not_before {
            return Err(Error::Configuration);
        }
        let rotate =
            |wallet: &mut WalletV2, genesis: &ApplicationGenesis, services: &PndrOwnerServices| {
                crate::pndr_owner_setup::retain_s18_change_successor(
                    selected,
                    wallet,
                    genesis,
                    not_before,
                    valid_until,
                    services.trusted_now()?,
                    &admit,
                )
            };
        let check_peer =
            |_: &mut WalletV2, genesis: &ApplicationGenesis, services: &PndrOwnerServices| {
                admit()?;
                crate::pndr_owner_setup::read_s18_peer_receiving_successor(
                    selected,
                    genesis,
                    review,
                    services.trusted_now()?,
                )
            };
        Self::start_protected_selected(
            config,
            selected,
            deadline,
            authority,
            None,
            None,
            None,
            Some(S18ServiceStartup {
                valid_until,
                require_reviewed_change: !peer_intake && review.require_reviewed_change,
                admit: &admit,
                purpose: if peer_intake {
                    S18StartupUse::PeerIntake(&check_peer)
                } else {
                    S18StartupUse::Change(&rotate)
                },
            }),
        )
    }

    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    fn start_protected_selected(
        config: OwnerRuntimeConfig,
        selected: &dyn ProtectedRuntimeCustody,
        deadline: Instant,
        authority: Arc<crate::interactive_authority::InteractiveAuthority>,
        ready: Option<NativeReadyHook>,
        bitcoin: Option<SelectedBitcoinRuntime>,
        assurance: Option<crate::pndr_owner_services::EnrolledProtectionAssurance>,
        contact_startup: Option<S18ServiceStartup<'_>>,
    ) -> Result<Self> {
        if !authority.has_configuration_check() || !selected.recovered_start_admitted() {
            return Err(Error::Configuration);
        }
        Self::start_inner_with_custody(
            config,
            Some(deadline),
            ready,
            None,
            None,
            None,
            crate::pndr_owner_setup::SetupIdentity::Legacy,
            None,
            Some(selected),
            Some(authority),
            bitcoin,
            assurance,
            contact_startup,
        )
    }
    pub fn start_file(configuration: &Path) -> Result<Self> {
        cec_abci::local_custody::refuse_legacy(configuration).map_err(|_| Error::Configuration)?;
        canonical(configuration)?;
        let raw = Zeroizing::new(
            crate::secret_store::read_private(configuration, 128 * 1024)
                .map_err(|_| Error::PrivateState)?,
        );
        let config = serde_json::from_slice(&raw).map_err(|_| Error::Configuration)?;
        Self::start(config)
    }

    pub fn start(config: OwnerRuntimeConfig) -> Result<Self> {
        Self::start_inner(
            config,
            None,
            None,
            None,
            None,
            None,
            crate::pndr_owner_setup::SetupIdentity::Legacy,
            None,
        )
    }

    pub(crate) fn start_until(config: OwnerRuntimeConfig, deadline: Instant) -> Result<Self> {
        Self::start_inner(
            config,
            Some(deadline),
            None,
            None,
            None,
            None,
            crate::pndr_owner_setup::SetupIdentity::Legacy,
            None,
        )
    }

    pub(crate) fn start_until_with_native_ready(
        config: OwnerRuntimeConfig,
        deadline: Instant,
        ready: NativeReadyHook,
        response: Option<NativeResponseHook>,
    ) -> Result<Self> {
        Self::start_inner(
            config,
            Some(deadline),
            Some(ready),
            response,
            None,
            None,
            crate::pndr_owner_setup::SetupIdentity::Legacy,
            None,
        )
    }

    /// Explicit fixture-only owner recovery. Ordinary configuration and IPC
    /// cannot supply this authority, and reopen cannot recreate its RAM permit.
    #[cfg(test)]
    pub(crate) fn start_fixture_with_supplemental_auditor(
        config: OwnerRuntimeConfig,
        parent: Option<Instant>,
        ready: Option<NativeReadyHook>,
        recovery: Option<OwnerProofRecoveryRequest>,
        auditor: WorkerPin,
    ) -> Result<Self> {
        if recovery.is_some() && (parent.is_none() || ready.is_none()) {
            return Err(Error::Configuration);
        }
        Self::start_inner(
            config,
            parent,
            ready,
            None,
            recovery,
            Some(auditor),
            crate::pndr_owner_setup::SetupIdentity::Legacy,
            None,
        )
    }

    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub(crate) fn start_derived(
        config: OwnerRuntimeConfig,
        identity: &crate::pndr_owner_setup::DerivedSetupIdentity<'_>,
    ) -> Result<Self> {
        Self::start_inner(
            config,
            None,
            None,
            None,
            None,
            None,
            crate::pndr_owner_setup::SetupIdentity::Derived(identity),
            None,
        )
    }
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub(crate) fn start_derived_until(
        config: OwnerRuntimeConfig,
        identity: &crate::pndr_owner_setup::DerivedSetupIdentity<'_>,
        deadline: Instant,
    ) -> Result<Self> {
        Self::start_inner(
            config,
            Some(deadline),
            None,
            None,
            None,
            None,
            crate::pndr_owner_setup::SetupIdentity::Derived(identity),
            None,
        )
    }
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub(crate) fn start_derived_until_with_native_ready(
        config: OwnerRuntimeConfig,
        identity: &crate::pndr_owner_setup::DerivedSetupIdentity<'_>,
        deadline: Instant,
        ready: NativeReadyHook,
        response: Option<NativeResponseHook>,
    ) -> Result<Self> {
        Self::start_inner(
            config,
            Some(deadline),
            Some(ready),
            response,
            None,
            None,
            crate::pndr_owner_setup::SetupIdentity::Derived(identity),
            None,
        )
    }

    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    /// Only an authenticated package selection can enter restored-derived mode.
    /// No original setup-command/secrets are manufactured at the new path.
    pub(crate) fn start_restored_selected(
        config: OwnerRuntimeConfig,
        selected: &crate::wallet_recovery_package::SelectedRecoveryAccount,
        deadline: Instant,
        ready: Option<NativeReadyHook>,
        response: Option<NativeResponseHook>,
    ) -> Result<Self> {
        Self::start_inner(
            config,
            Some(deadline),
            ready,
            response,
            None,
            None,
            crate::pndr_owner_setup::SetupIdentity::Legacy,
            Some(selected),
        )
    }

    fn start_inner(
        config: OwnerRuntimeConfig,
        parent: Option<Instant>,
        native_ready: Option<NativeReadyHook>,
        native_response: Option<NativeResponseHook>,
        recovery: Option<OwnerProofRecoveryRequest>,
        supplemental_auditor: Option<WorkerPin>,
        identity: crate::pndr_owner_setup::SetupIdentity<'_>,
        restored: Option<&dyn RestoredIdentity>,
    ) -> Result<Self> {
        Self::start_inner_with_custody(
            config,
            parent,
            native_ready,
            native_response,
            recovery,
            supplemental_auditor,
            identity,
            restored,
            None,
            None,
            None,
            None,
            None,
        )
    }

    fn start_inner_with_custody(
        config: OwnerRuntimeConfig,
        parent: Option<Instant>,
        native_ready: Option<NativeReadyHook>,
        native_response: Option<NativeResponseHook>,
        recovery: Option<OwnerProofRecoveryRequest>,
        supplemental_auditor: Option<WorkerPin>,
        identity: crate::pndr_owner_setup::SetupIdentity<'_>,
        restored: Option<&dyn RestoredIdentity>,
        protected: Option<&dyn ProtectedRuntimeCustody>,
        authority: Option<Arc<crate::interactive_authority::InteractiveAuthority>>,
        bitcoin: Option<SelectedBitcoinRuntime>,
        assurance: Option<crate::pndr_owner_services::EnrolledProtectionAssurance>,
        contact_startup: Option<S18ServiceStartup<'_>>,
    ) -> Result<Self> {
        if protected.is_some() != authority.is_some() || (bitcoin.is_some() && protected.is_none())
        {
            return Err(Error::Configuration);
        }
        if let Some(selected) = protected {
            selected.check_config(&config).map_err(|_| {
                #[cfg(test)]
                eprintln!("PNDR_OWNER_STARTUP stage=SELECTED_CONFIG_REFUSED");
                Error::Configuration
            })?;
        } else {
            for path in [
                &config.owner_root,
                &config.wallet_directory,
                &config.keyring_directory,
                &config.socket,
                &config.public_pages,
                &config.history_blocks,
            ] {
                cec_abci::local_custody::refuse_legacy(path).map_err(|_| Error::Configuration)?;
            }
            if let Some(path) = &config.restored_indexed_directory {
                cec_abci::local_custody::refuse_legacy(path).map_err(|_| Error::Configuration)?;
            }
        }

        let swap_original_continuation =
            crate::pndr_owner_backend::claim_continuation::OriginalContinuation::load(&config)
                .map_err(|_| Error::Configuration)?;
        let parent = match swap_original_continuation.as_ref() {
            Some(selected) => {
                Some(parent.map_or(selected.deadline(), |old| old.min(selected.deadline())))
            }
            None => parent,
        };
        if parent.is_some_and(|end| Instant::now() >= end) {
            return Err(Error::Configuration);
        }
        // Acquisition order is catalog (bridge only), setup, then actual
        // financial writer. The actor never reenters setup or the catalog.
        // owner_root scopes service workers and endpoints. The selected
        // account's immutable setup destination is a separate, exact binding.
        let setup_directory = if let Some(selected) = protected {
            selected.directory()
        } else {
            match identity {
                #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
                crate::pndr_owner_setup::SetupIdentity::Derived(expected) => expected.directory,
                _ => config.owner_root.as_path(),
            }
        };
        let setup_lease = if let Some(selected) = protected {
            let lease = selected.setup_lease().map_err(|_| Error::PrivateState)?;
            selected
                .check_start_service_policy()
                .map_err(|error| match error {
                    crate::WalletError::ServiceTransportRequired => Error::ServiceTransportRequired,
                    _ => Error::Configuration,
                })?;
            Some(lease)
        } else if let Some(selected) = restored {
            selected
                .check_runtime_config(&config)
                .map_err(|_| Error::Configuration)?;
            None
        } else {
            Some(
                crate::pndr_owner_setup::runtime_setup_lease(setup_directory, identity).map_err(
                    |_error| {
                        #[cfg(test)]
                        eprintln!("PNDR_OWNER_STARTUP stage=SETUP_LEASE class={_error}");
                        Error::PrivateState
                    },
                )?,
            )
        };
        if protected.is_none()
            && restored.is_none()
            && matches!(identity, crate::pndr_owner_setup::SetupIdentity::Legacy)
        {
            // An ancestor owner_root cannot disguise a derived account behind
            // independently configurable wallet/keyring directories.
            for path in [&config.wallet_directory, &config.keyring_directory] {
                crate::pndr_owner_setup::refuse_derived(path.parent().ok_or(Error::Configuration)?)
                    .map_err(|_| Error::PrivateState)?;
            }
        }
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        if matches!(identity, crate::pndr_owner_setup::SetupIdentity::Derived(_)) {
            check_derived_runtime_paths(
                &config.owner_root,
                setup_directory,
                &config.wallet_directory,
                &config.keyring_directory,
                &config.public_pages,
                config.restored_indexed_directory.is_some(),
            )?;
        }
        check_runtime_configuration_modes(
            &config,
            parent.is_some(),
            native_ready.is_some(),
            native_response.is_some(),
            recovery.is_some(),
        )?;
        for directory in [
            &config.owner_root,
            &config.wallet_directory,
            &config.keyring_directory,
            &config.public_pages,
            &config.history_blocks,
        ] {
            private_directory(directory)?;
        }
        check_restore_guard(&config.keyring_directory)?;
        let socket_parent = config.socket.parent().ok_or(Error::PrivateState)?;
        private_directory(socket_parent)?;
        if !config.socket.is_absolute()
            || config.socket.components().any(|part| {
                matches!(
                    part,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return Err(Error::PrivateState);
        }
        let helper = config.history_helper.worker()?;
        let engine_sha = id(&config.engine_genesis.sha256_hex)?;
        config.engine_genesis.private_bytes(32 * 1024 * 1024)?;
        let expected_context = RequestContext {
            network: id(&config.expected.network_hex)?,
            config: id(&config.expected.config_hex)?,
            profile: id(&config.expected.profile_hex)?,
            genesis: id(&config.expected.genesis_hex)?,
        };
        if !config.profile_directory.is_absolute()
            || !config.profile_directory.is_dir()
            || config
                .profile_directory
                .canonicalize()
                .map_err(|_| Error::ArtifactPin)?
                != config.profile_directory
        {
            return Err(Error::ArtifactPin);
        }
        let profile = cec_abci::cli::NamProfileFiles::load(&config.profile_directory)
            .map_err(|_| Error::ArtifactPin)?;
        let genesis = {
            let startup = Instant::now() + Duration::from_secs(config.startup_timeout_seconds);
            let deadline = parent.map_or(startup, |parent| parent.min(startup));
            if Instant::now() >= deadline {
                return Err(Error::Genesis);
            }
            #[cfg(feature = "pndr-local-network-candidate")]
            if let ReleaseSettings::Local {
                authorization,
                api_address,
                ..
            } = &config.release
            {
                let raw =
                    authorization.private_bytes(cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES)?;
                let manifest: serde_json::Value =
                    serde_json::from_slice(&raw).map_err(|_| Error::Configuration)?;
                if manifest["schema_version"] == cec_core::dpos_s02_candidate::AUTHORIZATION_SCHEMA {
                    protected.ok_or(Error::Configuration)?;
                    let (engine, rpc) = s02_native_endpoint(&manifest, api_address)?;
                    let root = cec_abci::genesis::dpos_s02_configured_root(&engine)
                        .map_err(|_| Error::Configuration)?;
                    if config.engine_genesis.path.as_os_str() != engine.as_os_str() {
                        return Err(Error::Configuration);
                    }
                    ApplicationGenesis::load_dpos_s02_candidate_with_cancel(
                        &helper.path,
                        &engine,
                        &format!("http://{rpc}"),
                        engine_sha,
                        expected_context.config,
                        profile.artifacts(),
                        profile.trust(),
                        &raw,
                        root,
                        Arc::new(AtomicBool::new(false)),
                        deadline,
                    )
                } else if manifest["schema_version"]
                    == cec_core::pndr_dpos_b10_a1_binding::AUTHORIZATION_SCHEMA
                    || manifest["schema_version"]
                        == cec_core::pndr_dpos_b10_a6_binding::AUTHORIZATION_SCHEMA
                    || manifest["schema_version"]
                        == cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_AUTHORIZATION_SCHEMA
                {
                    let expected_root = if manifest["schema_version"]
                        == cec_core::pndr_dpos_b10_a6_binding::AUTHORIZATION_SCHEMA
                        || manifest["schema_version"]
                            == cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_AUTHORIZATION_SCHEMA
                    {
                        retained_configured_root(&config.engine_genesis.path)?
                    } else {
                        Path::new(cec_core::pndr_dpos_b10_a1_binding::RUN_ROOT)
                    };
                    let load = if manifest["schema_version"]
                        == cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_AUTHORIZATION_SCHEMA
                    {
                        ApplicationGenesis::load_b10_owner_frontier_local_with_cancel
                    } else {
                        ApplicationGenesis::load_b10_retained_local_with_cancel
                    };
                    load(
                        &helper.path,
                        &config.engine_genesis.path,
                        engine_sha,
                        expected_context.config,
                        profile.artifacts(),
                        profile.trust(),
                        &raw,
                        expected_root,
                        Arc::new(AtomicBool::new(false)),
                        deadline,
                    )
                } else if manifest["schema_version"]
                    == cec_core::pndr_dpos_b10_p7_binding::AUTHORIZATION_SCHEMA
                {
                    ApplicationGenesis::load_b10_lifetime_local_with_cancel(
                        &helper.path,
                        &config.engine_genesis.path,
                        engine_sha,
                        expected_context.config,
                        profile.artifacts(),
                        profile.trust(),
                        &raw,
                        Path::new(cec_core::pndr_dpos_b10_p7_binding::RUN_ROOT),
                        Arc::new(AtomicBool::new(false)),
                        deadline,
                    )
                } else if manifest["schema_version"]
                    == cec_core::pndr_dpos_b10_p6_binding::AUTHORIZATION_SCHEMA
                {
                    ApplicationGenesis::load_b10_integrated_local_with_cancel(
                        &helper.path,
                        &config.engine_genesis.path,
                        engine_sha,
                        expected_context.config,
                        profile.artifacts(),
                        profile.trust(),
                        &raw,
                        Path::new(cec_core::pndr_dpos_b10_p6_binding::RUN_ROOT),
                        Arc::new(AtomicBool::new(false)),
                        deadline,
                    )
                } else {
                    let load = if manifest["schema_version"]
                        == "cec-swaps-s18-local-network-authorization-v1"
                    {
                        ApplicationGenesis::load_swaps_s18_local_with_cancel
                    } else if manifest["schema_version"]
                        == "cec-swaps-s09-local-network-authorization-v1"
                    {
                        ApplicationGenesis::load_swaps_s09_local_with_cancel
                    } else if manifest["schema_version"]
                        == "cec-swaps-s08-local-network-authorization-v1"
                    {
                        ApplicationGenesis::load_swaps_s08_local_with_cancel
                    } else if manifest["schema_version"]
                        == "cec-swaps-s07-local-network-authorization-v1"
                    {
                        ApplicationGenesis::load_swaps_s07_local_with_cancel
                    } else if manifest["schema_version"]
                        == "cec-swaps-s06-local-network-authorization-v1"
                    {
                        ApplicationGenesis::load_swaps_s06_local_with_cancel
                    } else if manifest["schema_version"]
                        == "cec-swaps-s05-local-network-authorization-v1"
                    {
                        ApplicationGenesis::load_swaps_s05_local_with_cancel
                    } else if manifest["schema_version"]
                        == "cec-swaps-s04-local-network-authorization-v1"
                    {
                        ApplicationGenesis::load_swaps_s04_local_with_cancel
                    } else if manifest["schema_version"] == cec_core::pndr_dpos_b04_binding::AUTHORIZATION_SCHEMA {
                        ApplicationGenesis::load_dpos_b04_local_with_cancel
                    } else if manifest["schema_version"] == cec_core::pndr_dpos_b06_binding::AUTHORIZATION_SCHEMA {
                        ApplicationGenesis::load_dpos_b06_local_with_cancel
                    } else if matches!(
                        manifest["schema_version"].as_str(),
                        Some(
                            "cec-dpos-s06-local-network-authorization-v3"
                                | cec_core::pndr_dpos_s06_binding::GUI_S18_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_installed_binding::AUTHORIZATION_SCHEMA
                                | "cec-wallet-w04-w05-s01b-local-network-authorization-v1"
                                | "cec-wallet-w04-w05-s02-local-network-authorization-v1"
                                | cec_core::pndr_wallet_s08_binding::AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_s09_binding::AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_s10_binding::AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_s05b_binding::AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_gui_s11_binding::AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_gui_s25_binding::AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_binding::AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_r2_binding::PRIMARY_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_r2_binding::R3_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s09_binding::PRIMARY_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s09_binding::REPLACEMENT_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s09_binding::FINAL_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s09_binding::R2_PRIMARY_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s09_binding::R2_REPLACEMENT_AUTHORIZATION_SCHEMA
                        )
                    ) {
                        ApplicationGenesis::load_dpos_s06_local_with_cancel
                    } else if manifest["schema_version"] == "cec-nam-s12-local-network-authorization-v1"
                    {
                        ApplicationGenesis::load_nam_s12_local_with_cancel
                    } else if manifest["schema_version"] == "cec-nam-s10-local-network-authorization-v1"
                    {
                        ApplicationGenesis::load_nam_s10_local_with_cancel
                    } else if manifest["schema_version"]
                        == "cec-dpos-s05-p11-local-network-authorization-v1"
                    {
                        ApplicationGenesis::load_dpos_p11_local_with_cancel
                    } else if manifest["schema_version"]
                        == "cec-dpos-s05-p10-local-network-authorization-v1"
                    {
                        ApplicationGenesis::load_dpos_p10_local_with_cancel
                    } else if manifest["schema_version"]
                        == "cec-dpos-s05-p9-local-network-authorization-v1"
                    {
                        ApplicationGenesis::load_dpos_p9_local_with_cancel
                    } else if manifest["schema_version"]
                        == "cec-dpos-s05-p6-local-network-authorization-v1"
                    {
                        ApplicationGenesis::load_dpos_p6_local_with_cancel
                    } else if manifest["schema_version"]
                        == "cec-dpos-s05-p7-local-network-authorization-v1"
                    {
                        ApplicationGenesis::load_dpos_p7_local_with_cancel
                    } else if matches!(
                        config.services.archive_codec,
                        ArchiveCodecSettings::DposI5LocalV1
                    ) {
                        ApplicationGenesis::load_dpos_i5_local_with_cancel
                    } else {
                        ApplicationGenesis::load_nam_local_with_cancel
                    };
                    load(
                        &helper.path,
                        &config.engine_genesis.path,
                        engine_sha,
                        expected_context.config,
                        profile.artifacts(),
                        profile.trust(),
                        &raw,
                        Arc::new(AtomicBool::new(false)),
                        deadline,
                    )
                }
            } else {
                ApplicationGenesis::load_nam_with_cancel(
                    &helper.path,
                    &config.engine_genesis.path,
                    engine_sha,
                    expected_context.config,
                    profile.artifacts(),
                    profile.trust(),
                    Arc::new(AtomicBool::new(false)),
                    deadline,
                )
            }
            #[cfg(not(feature = "pndr-local-network-candidate"))]
            ApplicationGenesis::load_nam_with_cancel(
                &helper.path,
                &config.engine_genesis.path,
                engine_sha,
                expected_context.config,
                profile.artifacts(),
                profile.trust(),
                Arc::new(AtomicBool::new(false)),
                deadline,
            )
        }
        .map_err(|_| Error::Genesis)?;
        let genesis =
            match crate::pndr_owner_backend::claim_continuation::load_selected_operational_runtime()
                .map_err(|_| Error::Configuration)?
            {
                Some(selected) => genesis
                    .with_operational_extension(selected.permit)
                    .map_err(|_| Error::Genesis)?,
                None => genesis,
            };
        let genesis = Arc::new(genesis);
        #[cfg(all(
            feature = "wallet-accounts-candidate",
            feature = "pndr-local-network-candidate",
            target_os = "linux"
        ))]
        if let Some(bitcoin) = &bitcoin {
            if genesis.operational_extension().is_some() {
                return Err(Error::Configuration);
            }
            bitcoin
                .check_runtime(genesis.ledger().descriptor(), &config.owner_root)
                .map_err(|_| Error::Configuration)?;
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        let managed_gui_swap = bitcoin.is_some()
            && genesis.ledger().descriptor().swaps_s09_local()
            && config.is_gui_s09_swap_owner();
        // The selected custody already checked the untouched original kit term.
        // Apply the current reviewed term only in operational service composition,
        // after rechecking admission under the same protected setup lease.
        let reviewed_service_until = if let Some(successor) = &contact_startup {
            #[cfg(feature = "pndr-local-network-candidate")]
            if !genesis
                .ledger()
                .descriptor()
                .local_pndr_authorization()
                .is_some_and(|permit| {
                    matches!(permit.manifest()["schema_version"].as_str(), Some(
                        cec_core::pndr_dpos_s06_binding::GUI_S18_AUTHORIZATION_SCHEMA
                            | cec_core::pndr_wallet_installed_binding::AUTHORIZATION_SCHEMA
                    ))
                })
            {
                return Err(Error::Configuration);
            }
            (successor.admit)().map_err(|_| Error::Configuration)?;
            Some(successor.valid_until)
        } else {
            None
        };
        let ComposedConfiguration {
            receive_only_external_abort_trade,
            contact,
            escrow_worker,
            staking_config,
            mut services,
            mut release,
            seal_pin,
        } = compose_after_genesis(
            &config,
            genesis.clone(),
            expected_context,
            helper,
            parent,
            native_ready,
            native_response,
            supplemental_auditor,
            protected,
            assurance,
            reviewed_service_until,
        )
        .inspect_err(|error| {
            if genesis.ledger().descriptor().dpos_s02_candidate() {
                startup_configuration_diagnostic("S02_COMPOSE", error);
            }
        })?;
        #[cfg(feature = "pndr-local-network-candidate")]
        let recovered_s25_payment = protected.is_some_and(|selected| {
            cec_core::pndr_wallet_gui_s25_binding::is_restored_owner_root(selected.directory())
                && selected.restored_inputs().is_some()
                && selected.recovered_start_admitted()
                && !selected.recovered_observation_only()
                && genesis.ledger().descriptor().local_pndr_authorization().is_some_and(|permit| {
                    cec_core::pndr_wallet_gui_s25_binding::verify_manifest(permit.manifest()).is_ok()
                })
        });
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let recovered_s25_payment = false;
        if recovered_s25_payment || contact_startup
            .as_ref()
            .is_some_and(|startup| startup.require_reviewed_change)
        {
            let deadline = parent.ok_or(Error::Configuration)?;
            Arc::get_mut(&mut services)
                .ok_or(Error::Configuration)?
                .enable_reviewed_change(deadline)
                .map_err(|error| {
                    startup_configuration_diagnostic("REVIEWED_CHANGE_VERIFIER", error);
                    Error::Configuration
                })?;
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        let observation_deadline = if recovered_s25_payment || managed_gui_swap {
            // Opening and actor admission still use the startup parent. The
            // checked resident term binds all later owner work and release.
            let (stage, resident) = if recovered_s25_payment {
                (
                    "GUI_S25_RECOVERED_SERVICE_DEADLINE",
                    services.gui_s25_recovered_service_deadline(),
                )
            } else {
                ("GUI_SWAP_SERVICE_DEADLINE", services.gui_swap_service_deadline())
            };
            let deadline = resident.map_err(|error| {
                startup_configuration_diagnostic(stage, error);
                Error::Configuration
            })?;
            let ReleaseTarget::Local { selection, .. } = &mut release else {
                return Err(Error::Configuration);
            };
            Arc::get_mut(selection).ok_or(Error::Configuration)?.deadline = Some(deadline);
            Some(deadline)
        } else {
            parent
        };
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let observation_deadline = parent;
        let backend_owner_directory = swap_backend_owner_directory(
            &config.owner_root,
            &config.wallet_directory,
            config.restored_indexed_directory.as_deref(),
            if genesis.ledger().descriptor().swaps_s18_local() {
                protected.and_then(|custody| {
                    custody
                        .restored_inputs()
                        .map(|inputs| (custody.directory(), inputs))
                })
            } else {
                None
            },
        )?;
        let context = genesis.ledger().context();
        #[allow(unused_mut)]
        let mut startup_native_use: Option<cec_abci::pndr_publication::B06NativeUseGuard> = None;
        let (mut wallet, mut view) = match config.open_mode {
            OpenMode::Unpublished if config.restored_indexed_directory.is_some() => {
                return Err(Error::Configuration);
            }
            OpenMode::Unpublished => (if let Some(selected) = protected {
                pndr_import_history::reopen_with_identity(
                    &config.wallet_directory,
                    &config.keyring_directory,
                    &genesis,
                    &config.public_pages,
                    selected.identity(),
                )
            } else {
                pndr_import_history::reopen(
                    &config.wallet_directory,
                    &config.keyring_directory,
                    &genesis,
                    &config.public_pages,
                )
            })
            .map_err(|_error| {
                #[cfg(test)]
                eprintln!("PNDR_OWNER_STARTUP stage=REOPEN_UNPUBLISHED class={_error}");
                Error::Wallet
            })?,
            OpenMode::Published => {
                let identity = crate::secret_store::read_private(
                    &config.keyring_directory.join("llwr-wallet-id"),
                    32,
                )
                .map_err(|_| Error::PrivateState)?;
                let identity: Id = identity.try_into().map_err(|_| Error::PrivateState)?;
                let indexed = match config.restored_indexed_directory {
                    Some(path) => {
                        private_directory(&path)?;
                        if !path.starts_with(&config.owner_root) {
                            return Err(Error::Configuration);
                        }
                        path
                    }
                    None => config.wallet_directory.join("indexed-objects-v2"),
                };
                #[cfg(feature = "pndr-local-network-candidate")]
                let opened = if genesis.ledger().descriptor().dpos_b06_local()
                    || genesis.ledger().descriptor().dpos_b04_local()
                    || genesis.ledger().descriptor().dpos_s02_candidate()
                {
                    let chain = crate::pndr_owner_backend::ChainDispatch::capture_startup(
                        authority.as_ref().ok_or(Error::Configuration)?.clone(),
                        genesis.clone(),
                    )
                    .map_err(|error| {
                        startup_configuration_diagnostic("GUARDED_REOPEN_TRUST", error);
                        Error::Configuration
                    })?;
                    let (opened, scope) = services
                        .reopen_b06_for_start(
                            &indexed,
                            &config.keyring_directory,
                            identity,
                            parent.ok_or(Error::Configuration)?,
                            chain,
                        )
                        .map_err(|error| {
                            startup_configuration_diagnostic("GUARDED_REOPEN", error);
                            Error::Wallet
                        })?;
                    startup_native_use = Some(scope);
                    Ok(opened)
                } else {
                    services.reopen_published(&indexed, &config.keyring_directory, identity, parent)
                };
                #[cfg(not(feature = "pndr-local-network-candidate"))]
                let opened = services.reopen_published(
                    &indexed,
                    &config.keyring_directory,
                    identity,
                    parent,
                );
                opened.map_err(|_error| {
                    #[cfg(test)]
                    eprintln!("PNDR_OWNER_STARTUP stage=REOPEN_PUBLISHED class={_error}");
                    Error::Wallet
                })?
            }
        };
        // Recheck while holding the actual wallet writer. Genesis loading and
        // remote authority checks above may have overlapped a finishing or
        // failed restore after the initial inexpensive refusal check.
        check_restore_guard(&config.keyring_directory)?;
        if let Some(selected) = protected {
            selected
                .check_store(&mut wallet.store)
                .map_err(|_| Error::Wallet)?;
        } else if let Some(selected) = restored {
            selected.check_store(&mut wallet.store).map_err(|_error| {
                #[cfg(test)]
                eprintln!("PNDR_OWNER_STARTUP stage=CHECK_SELECTED_STORE_IDENTITY class={_error}");
                Error::Wallet
            })?;
        } else {
            crate::pndr_owner_setup::check_identity_locked(setup_directory, identity, false)
                .map_err(|_error| {
                    #[cfg(test)]
                    eprintln!("PNDR_OWNER_STARTUP stage=CHECK_SETUP_IDENTITY class={_error}");
                    Error::PrivateState
                })?;
            crate::pndr_owner_setup::check_store_identity(&mut wallet.store, identity).map_err(
                |_error| {
                    #[cfg(test)]
                    eprintln!("PNDR_OWNER_STARTUP stage=CHECK_STORE_IDENTITY class={_error}");
                    Error::Wallet
                },
            )?;
        }
        #[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
        let s22_initial_funding = config.s22_initial_funding.is_some().then(|| services.clone());
        let s18_peer_intake = if let Some(successor) = contact_startup {
            match successor.purpose {
                S18StartupUse::Change(rotate) => {
                    rotate(&mut wallet, &genesis, &services).map_err(|error| {
                        eprintln!("S18_CONTACT_STARTUP stage=ROTATE class={error}");
                        Error::Wallet
                    })?;
                    wallet.refresh_view(&mut view).map_err(|_| Error::Wallet)?;
                    false
                }
                S18StartupUse::PeerIntake(check) => {
                    check(&mut wallet, &genesis, &services)
                        .map_err(|_| Error::Configuration)?;
                    true
                }
            }
        } else {
            false
        };
        let receive_only = config.receive_only || s18_peer_intake;
        drop(setup_lease);
        #[cfg(feature = "pndr-local-network-candidate")]
        if genesis.ledger().descriptor().dpos_b06_local()
            || genesis.ledger().descriptor().dpos_b04_local()
            || genesis.ledger().descriptor().dpos_s02_candidate()
        {
            let chain = crate::pndr_owner_backend::ChainDispatch::capture_startup(
                authority.as_ref().ok_or(Error::Configuration)?.clone(),
                genesis.clone(),
            )
            .map_err(|error| {
                startup_configuration_diagnostic("GUARDED_CATCHUP_TRUST", error);
                Error::Configuration
            })?;
            services
                .advance_b06_startup_history(
                    &mut wallet,
                    &mut view,
                    chain,
                    parent.ok_or(Error::Configuration)?,
                    startup_native_use.as_ref().ok_or(Error::Configuration)?,
                )
                .map_err(|error| {
                    startup_configuration_diagnostic("GUARDED_CATCHUP", error);
                    Error::Wallet
                })?;
        }

        let requests = config
            .requests
            .map(|request| request.checked(context.network))
            .transpose()?;
        let installed_chain = recovered_s25_payment || (protected.is_some()
            && authority.is_some()
            && genesis
                .ledger()
                .descriptor()
                .local_pndr_authorization()
                .is_some_and(|permit| {
                    use cec_core::pndr_dpos_s06_binding::{financial_owner_root, installed_payment_root};
                    installed_payment_root(permit.manifest()).is_some_and(|root| {
                        config.owner_root == financial_owner_root(root, "q")
                    })
                }));
        let mut backend = PndrOwnerBackend::new_protected(
            wallet,
            view,
            contact,
            services,
            PndrOwnerBackendConfig {
                receive_only,
                s18_peer_intake,
                receive_only_external_abort_trade,
                crypto: genesis.crypto(),
                staking_config,
                staking_genesis: genesis.clone(),
                seal_worker: Arc::new(
                    PinnedSealWorker::pin(&seal_pin.path, seal_pin.sha256)
                        .map_err(|_| Error::ArtifactPin)?,
                ),
                seal_timeout: Duration::from_millis(config.seal_timeout_ms),
                proof_timeout: Duration::from_secs(config.proof_timeout_seconds),
                release,
                history_target: config.history_target,
                observation_deadline,
                managed_gui_swap,
                recovered_s25_payment,
                installed_chain,
                requests,
                escrow_worker,
                swap_external: config.swap_external.clone(),
                swap_original_continuation,
                owner_directory: backend_owner_directory,
            },
            protected,
            bitcoin,
        )
        .map_err(|_error| {
            #[cfg(test)]
            eprintln!("PNDR_OWNER_STARTUP stage=BACKEND_NEW class={_error}");
            Error::Wallet
        })?;
        if let Some(authority) = authority {
            backend.require_authority(authority);
        }
        backend
            .check_chain_start()
            .map_err(|_| Error::Configuration)?;
        drop(startup_native_use);
        let contact_recovery = if receive_only {
            None
        } else {
            Some(
                backend
                    .contact_recovery_channel()
                    .map_err(|_| Error::Wallet)?,
            )
        };
        let actor = if let Some(recovery) = recovery {
            // Keep the owner error classification while the actor owns both
            // bound endpoints and the backend's startup-cancellation guard.
            let mut preparation_error = None;
            RuntimeActor::start_with_preparation(&config.socket, backend, |backend| {
                // Reopening authenticated state may have exhausted the parent.
                // Refuse before spending recovery authority as well as after it.
                if parent.is_some_and(|end| Instant::now() >= end) {
                    preparation_error = Some(Error::Configuration);
                    return Err(ActorError::Backend);
                }
                if let Err(_error) = backend.consume_owner_authorized_proof_recovery(recovery) {
                    #[cfg(test)]
                    eprintln!("PNDR_OWNER_STARTUP stage=RECOVERY_PREPARATION class={_error}");
                    preparation_error = Some(Error::Wallet);
                    return Err(ActorError::Backend);
                }
                if parent.is_some_and(|end| Instant::now() >= end) {
                    preparation_error = Some(Error::Configuration);
                    return Err(ActorError::Backend);
                }
                Ok(())
            })
            .map_err(|_| preparation_error.unwrap_or(Error::Actor))?
        } else {
            if parent.is_some_and(|end| Instant::now() >= end) {
                return Err(Error::Configuration);
            }
            RuntimeActor::start(&config.socket, backend).map_err(|_| Error::Actor)?
        };
        Ok(Self {
            actor: Some(actor),
            contact_recovery,
            #[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
            s22_initial_funding,
        })
    }

    #[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
    pub(crate) fn check_s22_initial_funding_command(
        &self,
        command: &crate::runtime_ipc::TypedRuntimeCommand,
    ) -> crate::Result<()> {
        use crate::{pndr_api::Command, runtime_ipc::TypedRuntimeCommand, WalletError};
        let Some(services) = &self.s22_initial_funding else {
            return Ok(());
        };
        match command {
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Confirm { command_id, quote },
            } => services.check_s22_funding_confirm(command_id, quote, services.trusted_now()?),
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Reserve { .. },
            } => Err(WalletError::RecoveryGuarded),
            _ => Ok(()),
        }
    }

    /// Private owner DATA, never an IPC grant or startup side effect. The caller
    /// first queries the original operation through the running actor, attaches
    /// this disposition, then sends that operation's exact Continue. Only that
    /// Continue may derive the current binding and consume the one-use grant.
    pub(crate) fn attach_contact_transfer_recovery(
        &self,
        request: ContactTransferRecoveryRequest,
    ) -> Result<()> {
        if self.is_finished() {
            return Err(Error::Actor);
        }
        self.contact_recovery_sender()?
            .try_send(request)
            .map_err(|_| Error::Configuration)
    }

    fn contact_recovery_sender(&self) -> Result<&SyncSender<ContactTransferRecoveryRequest>> {
        self.contact_recovery.as_ref().ok_or(Error::Configuration)
    }

    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub(crate) fn preview_contribution(
        &self,
        authority: &crate::interactive_authority::InteractiveAuthority,
        session: &crate::interactive_authority::Session,
        command: &crate::runtime_ipc::TypedRuntimeCommand,
    ) -> crate::Result<crate::interactive_authority::ActionPreview> {
        use crate::pndr_api::{Command, Response};
        use crate::runtime_ipc::{ActorMessage, ResponseCode, ResponseStatus, TypedRuntimeCommand};
        use crate::WalletError;

        let TypedRuntimeCommand::ContactPayment {
            operation: Command::Contribute { command_id, request },
        } = command
        else {
            return Err(WalletError::Request);
        };
        let actor = self.actor.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let operation = Command::PreviewBudgetedContribution {
            command_id: command_id.clone(),
            request: request.clone(),
        };
        if !operation.valid() {
            return Err(WalletError::Request);
        }
        let review = TypedRuntimeCommand::ContactPayment { operation };
        let wire = authority
            .session_wire(session)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let (reply, received) = std::sync::mpsc::sync_channel(1);
        actor
            .channels()
            .normal
            .try_send(ActorMessage {
                authorization: Some(wire),
                command: review.clone(),
                reply,
            })
            .map_err(|_| WalletError::Busy)?;
        let response = received
            .recv_timeout(crate::runtime_ipc::command_reply_waits(&review).0)
            .map_err(|_| WalletError::Busy)?;
        if response.error_code == Some(ResponseCode::FeeAccelerationUnavailable) {
            return Err(WalletError::FeeAccelerationUnavailable);
        }
        if response.status != ResponseStatus::Observed || !response.valid_for(&review) {
            #[cfg(test)]
            eprintln!(
                "S02_CONTRIBUTION_PREVIEW {}",
                serde_json::json!({"status": response.status, "code": response.error_code})
            );
            return Err(WalletError::RecoveryGuarded);
        }
        let Some(Response::BudgetedContributionPreview { terms, .. }) = response.contact_payment
        else {
            return Err(WalletError::Artifact);
        };
        authority
            .preview_contribution(session, command, terms)
            .map_err(|_| WalletError::RecoveryGuarded)
    }

    /// Nonblocking actor liveness observation. It creates no work or authority.
    pub fn is_finished(&self) -> bool {
        self.actor.as_ref().is_none_or(RuntimeActor::is_finished)
    }

    pub(crate) fn request_stop(&self) {
        if let Some(actor) = &self.actor {
            actor.request_stop();
        }
    }
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    pub(crate) fn stop_for_writer_handoff<T: Send + 'static>(
        mut self,
        handoff: impl FnOnce(crate::native_session::shared_writer::Source) -> crate::Result<T>
        + Send
        + 'static,
    ) -> crate::Result<T> {
        self.actor
            .take()
            .ok_or(crate::WalletError::RecoveryGuarded)?
            .shutdown_for_writer_handoff(handoff)
    }

    pub fn stop(mut self) -> Result<OwnerRuntimeReport> {
        let report = self
            .actor
            .take()
            .ok_or(Error::Actor)?
            .shutdown()
            .map_err(|_| Error::Actor)?;
        Ok(finish(report))
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn stop_retired_native_swap(
        mut self,
        retirement: crate::interactive_authority::RetiredNativeSwap,
    ) -> Result<OwnerRuntimeReport> {
        let report = self
            .actor
            .take()
            .ok_or(Error::Actor)?
            .shutdown_for_retired_native_swap(retirement)
            .map_err(|_| Error::Actor)?;
        Ok(finish(report))
    }

    pub fn join(mut self) -> Result<OwnerRuntimeReport> {
        let report = self
            .actor
            .take()
            .ok_or(Error::Actor)?
            .join()
            .map_err(|_| Error::Actor)?;
        Ok(finish(report))
    }
}

#[cfg(test)]
#[test]
fn receive_only_runtime_has_no_recovery_injection_channel() {
    let handle = OwnerRuntimeHandle {
        actor: None,
        contact_recovery: None,
        #[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
        s22_initial_funding: None,
    };
    assert!(matches!(
        handle.contact_recovery_sender(),
        Err(Error::Configuration)
    ));
}

fn finish(report: ActorReport) -> OwnerRuntimeReport {
    let (terminal_error, terminal_stage, terminal_wallet_error) = match report.result {
        Ok(()) => (None, None, None),
        Err(ActorError::BackendAt { stage, class }) => (Some("backend"), Some(stage), Some(class)),
        Err(ActorError::Ipc) => (Some("ipc"), None, None),
        Err(ActorError::Thread) => (Some("thread"), None, None),
        Err(ActorError::Backend) => (Some("backend"), None, None),
        Err(ActorError::Worker) => (Some("worker"), None, None),
        Err(ActorError::Panic) => (Some("panic"), None, None),
        Err(ActorError::Counter) => (Some("counter"), None, None),
    };
    OwnerRuntimeReport {
        terminal_error,
        terminal_stage,
        terminal_wallet_error,
        schema: SCHEMA,
        outcome: if report.result.is_ok() {
            OwnerOutcome::Stopped
        } else {
            OwnerOutcome::Failed
        },
        proof_jobs_started: report.stats.proof_jobs_started,
        network_jobs_started: report.stats.network_jobs_started,
        proof_max_concurrency: report.stats.proof_max_concurrency,
        network_max_concurrency: report.stats.network_max_concurrency,
        stale_results_retained: report.stats.stale_results_retained,
        deferred_results_retained: report.stats.deferred_results_retained,
        worker_failures: report.stats.worker_failures,
        queue_deferrals: report.stats.queue_deferrals,
        unfinished_workers: report.stats.unfinished_workers,
    }
}

#[cfg(test)]
mod archive_codec_settings_tests {
    use super::*;

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn protected_restored_worker_binding_keeps_exact_named_purpose() {
        use cec_core::pndr_wallet_s01b_binding::{
            OWNER_ROOT, RESTORED_OWNER_ROOT, ROLES, RUN_ROOT, abi,
        };
        let mut manifest = serde_json::json!({"schema_version":cec_core::pndr_wallet_s02_binding::AUTHORIZATION_SCHEMA,
            "pndr_binding":{"schema_version":cec_core::pndr_wallet_s02_binding::SCHEMA,"restored_owner_root":RESTORED_OWNER_ROOT,
            "capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "owners":[{"owner":"alice","owner_key_hex":hex::encode([1;32]),"owner_root":OWNER_ROOT,"endpoint_root":format!("{RUN_ROOT}/p")}],
            "workers":ROLES.into_iter().enumerate().map(|(i,role)|(role.to_owned(),serde_json::json!({
                "path":format!("/immutable/{role}"),"sha256_hex":hex::encode([i as u8+10;32]),"abi":abi(role)}))).collect::<serde_json::Map<_,_>>()}});
        assert!(protected_wallet_binding(&manifest).is_ok());
        manifest["schema_version"] =
            serde_json::json!("cec-wallet-w04-w05-s01b-local-network-authorization-v1");
        assert!(protected_wallet_binding(&manifest).is_err());
        manifest["pndr_binding"]["schema_version"] =
            serde_json::json!(cec_core::pndr_wallet_s01b_binding::SCHEMA);
        assert!(protected_wallet_binding(&manifest).is_ok());
        manifest["schema_version"] =
            serde_json::json!(cec_core::pndr_wallet_s02_binding::AUTHORIZATION_SCHEMA);
        assert!(protected_wallet_binding(&manifest).is_err());
        manifest["schema_version"] = serde_json::json!("unsupported-protected-wallet-purpose");
        assert!(protected_wallet_binding(&manifest).is_err());
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    #[ignore = "explicit current restored P10 published configuration; public genesis and imported trust only"]
    fn p10_published_loader_refuses_open_worker_as_sealer() {
        published_loader_refuses_open_worker_as_sealer(
            "CEC_PNDR_P10_PUBLISHED_CONFIG",
            crate::pndr_owner_restore::RecoveryProfile::ReserveP10,
        );
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    #[ignore = "explicit current restored P11 published configuration; public genesis and imported trust only"]
    fn p11_published_loader_refuses_open_worker_as_sealer() {
        published_loader_refuses_open_worker_as_sealer(
            "CEC_PNDR_P11_PUBLISHED_CONFIG",
            crate::pndr_owner_restore::RecoveryProfile::ShareP11,
        );
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    fn published_loader_refuses_open_worker_as_sealer(
        variable: &str,
        selected: crate::pndr_owner_restore::RecoveryProfile,
    ) {
        let path = PathBuf::from(std::env::var_os(variable).expect("EXPLICIT_PUBLISHED_CONFIG"));
        let restored = selected.restored_root();
        canonical(&path).unwrap();
        assert!(path.starts_with(restored));
        let mut config: OwnerRuntimeConfig =
            serde_json::from_slice(&crate::secret_store::read_private(&path, 1024 * 1024).unwrap())
                .unwrap();
        assert_eq!(config.schema, SCHEMA);
        assert!(matches!(config.open_mode, OpenMode::Published));
        assert_eq!(config.owner_root, restored);
        assert_eq!(
            config.restored_indexed_directory,
            Some(restored.join("restored/data")),
        );
        assert_eq!(
            config.services.original.path,
            restored.join("original-inputs/original"),
        );
        let ReleaseSettings::Local { authorization, .. } = &config.release else {
            panic!("P10_LOCAL_AUTHORIZATION_REQUIRED");
        };
        let native = selected.run_root().join("native");
        assert_eq!(
            authorization.path,
            native.join("pndr-local-authorization.json")
        );
        assert_eq!(
            config.engine_genesis.path,
            native.join("engine-genesis.json")
        );
        assert_eq!(config.profile_directory, native.join("profile"));
        assert!(config.history_helper.path.starts_with(native.join("bin")));
        let authorization = authorization
            .private_bytes(cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES)
            .unwrap();
        let helper = config.history_helper.worker().unwrap();
        config
            .engine_genesis
            .private_bytes(32 * 1024 * 1024)
            .unwrap();
        let profile = cec_abci::cli::NamProfileFiles::load(&config.profile_directory).unwrap();
        let load = match selected {
            crate::pndr_owner_restore::RecoveryProfile::ReserveP10 => {
                ApplicationGenesis::load_dpos_p10_local
            }
            crate::pndr_owner_restore::RecoveryProfile::ShareP11 => {
                ApplicationGenesis::load_dpos_p11_local
            }
            _ => panic!("retained staking fixture required"),
        };
        let genesis = load(
            &helper.path,
            &config.engine_genesis.path,
            id(&config.engine_genesis.sha256_hex).unwrap(),
            id(&config.expected.config_hex).unwrap(),
            profile.artifacts(),
            profile.trust(),
            &authorization,
        )
        .unwrap();
        assert!(match selected {
            crate::pndr_owner_restore::RecoveryProfile::ReserveP10 =>
                genesis.ledger().descriptor().dpos_reserve_recovery(),
            crate::pndr_owner_restore::RecoveryProfile::ShareP11 =>
                genesis.ledger().descriptor().dpos_share_recovery(),
            _ => false,
        });
        let context = genesis.ledger().context();
        assert_eq!(context.network, id(&config.expected.network_hex).unwrap());
        assert_eq!(context.profile, id(&config.expected.profile_hex).unwrap());
        assert_eq!(
            genesis.ledger().genesis_hash(),
            id(&config.expected.genesis_hex).unwrap(),
        );

        // This is the real published-loader check, before any wallet open or
        // service dispatch. It reads only imported original/history trust.
        assert_eq!(check_selected_runtime_workers(&genesis, &config), Ok(()));
        assert_ne!(
            config.seal_worker.path,
            config.services.envelope_worker.path
        );
        config.seal_worker.path = config.services.envelope_worker.path.clone();
        config.seal_worker.sha256_hex = config.services.envelope_worker.sha256_hex.clone();
        assert_eq!(
            check_selected_runtime_workers(&genesis, &config),
            Err(Error::ArtifactPin),
        );
    }

    #[test]
    fn incomplete_restore_refuses_regular_dangling_and_unreadable_marker_paths() {
        let root = std::env::temp_dir().join(format!(
            "cec-owner-restore-guard-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        fs::create_dir(&root).unwrap();
        assert_eq!(check_restore_guard(&root), Ok(()));
        for name in [
            RESTORE_INCOMPLETE_MARKER,
            crate::pndr_owner_handoff::INCOMPLETE_MARKER,
        ] {
            let marker = root.join(name);
            fs::write(&marker, b"incomplete").unwrap();
            assert_eq!(check_restore_guard(&root), Err(Error::PrivateState));
            // A non-directory parent produces an unreadable marker path too.
            assert_eq!(check_restore_guard(&marker), Err(Error::PrivateState));
            fs::remove_file(&marker).unwrap();
            std::os::unix::fs::symlink(root.join("absent"), &marker).unwrap();
            assert_eq!(check_restore_guard(&root), Err(Error::PrivateState));
            fs::remove_file(&marker).unwrap();
            assert_eq!(check_restore_guard(&root), Ok(()));
        }
        fs::remove_dir(&root).unwrap();
    }

    #[test]
    fn local_release_selection_is_explicit_and_feature_gated() {
        let raw = r#"{"mode":"local","authorization":{"path":"/public-test/authorization.json","sha256_hex":"1111111111111111111111111111111111111111111111111111111111111111"},"api_address":"127.0.0.1:40000","maximum_response_bytes":65536,"timeout_ms":1000}"#;
        #[cfg(feature = "pndr-local-network-candidate")]
        assert!(matches!(
            serde_json::from_str::<ReleaseSettings>(raw).unwrap(),
            ReleaseSettings::Local { .. }
        ));
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        assert!(serde_json::from_str::<ReleaseSettings>(raw).is_err());
        assert!(serde_json::from_str::<ReleaseSettings>(r#"{"mode":"private","api_address":"127.0.0.1:40000","maximum_response_bytes":65536,"timeout_ms":1000}"#).is_err());
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[tokio::test]
    async fn gui_s18_submission_waits_for_financial_readiness_within_original_budget() {
        use cec_api::{Code, Request, Response, http::ServerResponse};
        use std::cell::Cell;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let reads = Arc::new(AtomicUsize::new(0));
        let recorded = reads.clone();
        let server = cec_api::http::serve("127.0.0.1:0".parse().unwrap(), 4096, 2, move |request, _| {
            let recorded = recorded.clone();
            async move {
                assert!(matches!(request, Request::GetHealth));
                let observation = recorded.fetch_add(1, Ordering::SeqCst);
                let ready = observation == 1;
                ServerResponse::Json(Response::success(serde_json::json!({
                    "ready": ready,
                    "consensus_ready": true,
                    "financial": {"ready": ready},
                    "signing_halted": false,
                    "config_hash_hex": hex::encode(if observation == 2 { [9; 32] } else { [2; 32] }),
                    "profile_id_hex": hex::encode([3; 32]),
                })))
            }
        })
        .await
        .unwrap();
        let address = server.address;
        tokio::task::spawn_blocking(move || {
            let mut selected = CheckedLocalSelection {
                context: cec_core::wire::Context {
                    network: [1; 32],
                    config: [2; 32],
                    profile: [3; 32],
                },
                genesis: [4; 32],
                engine: [5; 32],
                authorization: [6; 32],
                address,
                pin: Vec::new(),
                deadline: Some(Instant::now() + Duration::from_secs(5)),
                native_ready: None,
                native_response: None,
            };
            let allowance = Duration::from_secs(2);
            let remaining = selected
                .wait_for_gui_s18_submission_readiness(allowance, || Ok(()))
                .unwrap();
            assert_eq!(reads.load(Ordering::SeqCst), 2);
            assert!(remaining <= allowance - Duration::from_millis(250));
            assert_eq!(
                selected.wait_for_gui_s18_submission_readiness(allowance, || Ok(())),
                Err(Code::WrongProfile)
            );
            assert_eq!(reads.load(Ordering::SeqCst), 3);
            let checks = Cell::new(0);
            assert_eq!(
                selected.wait_for_gui_s18_submission_readiness(allowance, || {
                    checks.set(checks.get() + 1);
                    if checks.get() == 1 {
                        Ok(())
                    } else {
                        Err(Code::RecoveryGuarded)
                    }
                }),
                Err(Code::RecoveryGuarded)
            );
            assert_eq!(reads.load(Ordering::SeqCst), 4);
            selected.deadline = Some(Instant::now());
            assert_eq!(
                selected.wait_for_gui_s18_submission_readiness(allowance, || Ok(())),
                Err(Code::Unavailable)
            );
            assert_eq!(reads.load(Ordering::SeqCst), 4);
        })
        .await
        .unwrap();
        server.shutdown().await;
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn local_selection_preserves_earliest_original_parent_and_refuses_expiry() {
        let now = Instant::now();
        // Deadline observation/refusal only; never used as a checked genesis,
        // payment or release fixture.
        let mut selected = CheckedLocalSelection {
            context: cec_core::wire::Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
            },
            genesis: [4; 32],
            engine: [5; 32],
            authorization: [6; 32],
            address: "127.0.0.1:1".parse().unwrap(),
            pin: Vec::new(),
            deadline: Some(now + Duration::from_secs(5)),
            native_ready: None,
            native_response: None,
        };
        assert_eq!(selected.request_deadline(), selected.deadline);
        {
            let _scope =
                cec_abci::pndr_transport::request_deadline_scope(now + Duration::from_secs(10));
            assert_eq!(selected.request_deadline(), selected.deadline);
        }
        {
            let earlier = now + Duration::from_secs(2);
            let _scope = cec_abci::pndr_transport::request_deadline_scope(earlier);
            assert_eq!(selected.request_deadline(), Some(earlier));
        }
        assert_eq!(selected.request_deadline(), selected.deadline);
        selected.deadline = Some(now);
        let mut checked = false;
        let refused = selected.post_guarded(
            &cec_api::Request::SubmitPayment {
                payment_b64: String::new(),
            },
            1024,
            Duration::from_secs(1),
            || {
                checked = true;
                Ok(())
            },
        );
        assert_eq!(refused.unwrap_err(), cec_api::Code::Unavailable);
        assert!(!checked);
        selected.deadline = None;
        selected.native_ready = Some(Arc::new(|| panic!("parentless readiness must never run")));
        let _scope = cec_abci::pndr_transport::request_deadline_scope(now + Duration::from_secs(5));
        let refused = selected.post_guarded(
            &cec_api::Request::SubmitPayment {
                payment_b64: String::new(),
            },
            1024,
            Duration::from_secs(1),
            || {
                checked = true;
                Ok(())
            },
        );
        assert_eq!(refused.unwrap_err(), cec_api::Code::Unavailable);
        assert!(!checked);
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn native_response_hook_follows_http_and_binds_exact_queue_reply() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
            sync::Mutex,
        };
        // Transport scheduling fixture only: these bytes are never submitted
        // to a native node or represented as a cryptographically valid payment.
        let candidate = cec_nam::operation::Candidate {
            body: cec_nam::operation::Body {
                context: cec_nam::operation::Context {
                    bootstrap: [1; 32],
                    genesis: [2; 32],
                    proof: [3; 32],
                    policy: [4; 32],
                },
                admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                kind: cec_nam::operation::Kind::Transfer,
                root: cec_nam::note::FieldBytes::new([1; 32]).unwrap(),
                nullifiers: vec![cec_nam::note::FieldBytes::new([2; 32]).unwrap()],
                outputs: vec![cec_nam::note::FieldBytes::new([3; 32]).unwrap()],
                fee: 0,
            },
            proof: vec![1],
            signature: None,
        };
        let payment = candidate.encode().unwrap();
        let request = cec_api::Request::SubmitPayment {
            payment_b64: cec_api::encode(&payment),
        };
        let response = cec_api::Response::success(serde_json::json!({
            "tx_id_hex":hex::encode(candidate.identity().unwrap()),
            "status":"PENDING_UNKNOWN"
        }));
        let events = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let raw = serde_json::to_vec(&response).unwrap();
        let server_events = events.clone();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut received = Vec::new();
            loop {
                let mut bytes = [0; 16384];
                let n = stream.read(&mut bytes).unwrap();
                assert!(n > 0);
                received.extend_from_slice(&bytes[..n]);
                if let Some(end) = received.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = std::str::from_utf8(&received[..end]).unwrap();
                    let size: usize = headers
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|n| n.trim().parse().unwrap())
                        })
                        .unwrap();
                    if received.len() >= end + 4 + size {
                        break;
                    }
                }
            }
            server_events.lock().unwrap().push("http_reply");
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                raw.len()
            )
            .unwrap();
            stream.write_all(&raw).unwrap();
        });
        let ready_events = events.clone();
        let response_events = events.clone();
        let mut selected = CheckedLocalSelection {
            context: cec_core::wire::Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
            },
            genesis: [4; 32],
            engine: [5; 32],
            authorization: [6; 32],
            address,
            pin: Vec::new(),
            deadline: Some(Instant::now() + Duration::from_secs(10)),
            native_ready: Some(Arc::new(move || {
                ready_events.lock().unwrap().push("ready");
                Ok(())
            })),
            native_response: Some(Arc::new(move |_| {
                response_events.lock().unwrap().push("response");
                Ok(())
            })),
        };
        let guard_events = events.clone();
        let actual = selected
            .post_guarded(&request, 4096, Duration::from_secs(5), || {
                guard_events.lock().unwrap().push("guard");
                Ok(())
            })
            .unwrap();
        server.join().unwrap();
        assert_eq!(
            serde_json::to_vec(&actual).unwrap(),
            serde_json::to_vec(&response).unwrap()
        );
        let observed = events.lock().unwrap().clone();
        assert_eq!(observed.first(), Some(&"guard"));
        let ready = observed.iter().position(|v| *v == "ready").unwrap();
        let reply = observed.iter().position(|v| *v == "http_reply").unwrap();
        assert!(observed[ready + 1..reply].contains(&"guard"));
        assert_eq!(observed.last(), Some(&"response"));
        events.lock().unwrap().clear();
        let not_ready = cec_api::Response::error(cec_api::Code::NotReady);
        assert_eq!(
            selected.observe_native_response(&request, &not_ready, selected.deadline),
            Ok(())
        );
        assert!(events.lock().unwrap().is_empty());
        let mut malformed_not_ready = not_ready.clone();
        malformed_not_ready.data = Some(serde_json::json!({}));
        assert_eq!(
            selected.observe_native_response(&request, &malformed_not_ready, selected.deadline),
            Err(cec_api::Code::Malformed)
        );
        assert_eq!(
            selected.observe_native_response(&request, &not_ready, Some(Instant::now())),
            Err(cec_api::Code::Unavailable)
        );
        let mut wrong = response.clone();
        wrong.data.as_mut().unwrap()["tx_id_hex"] = serde_json::json!("00".repeat(32));
        assert_eq!(
            selected.observe_native_response(&request, &wrong, selected.deadline),
            Err(cec_api::Code::Malformed)
        );
        assert_eq!(
            selected.observe_native_response(
                &request,
                &cec_api::Response::error(cec_api::Code::Busy),
                selected.deadline
            ),
            Err(cec_api::Code::Busy)
        );
        assert_eq!(
            selected.observe_native_response(&request, &response, Some(Instant::now())),
            Err(cec_api::Code::Unavailable)
        );
        assert!(events.lock().unwrap().is_empty());
        selected.native_response = Some(Arc::new(|_| Err(cec_api::Code::Unavailable)));
        assert_eq!(
            selected.observe_native_response(&request, &response, selected.deadline),
            Err(cec_api::Code::Unavailable)
        );
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn native_response_hook_binds_conditional_reply_before_deliberate_loss() {
        use cec_core::conditional::{ConditionalBinding, ConditionalEntry, FeeGroup};
        use cec_nam::{
            note::FieldBytes,
            operation::{Body, Candidate, Context, Kind},
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        // Response-association fixture only: no proof/certificate verification,
        // financial dispatch, native finality or private wallet writes claimed.
        let context = Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        };
        let target = Candidate {
            body: Body {
                context: context.clone(),
                admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                kind: Kind::Transfer,
                root: FieldBytes::new([1; 32]).unwrap(),
                nullifiers: vec![FieldBytes::new([2; 32]).unwrap()],
                outputs: vec![FieldBytes::new([3; 32]).unwrap()],
                fee: 0,
            },
            proof: vec![1],
            signature: None,
        };
        let target_id = target.identity().unwrap();
        let reserve = vec![7];
        let exclusion =
            cec_nam::fees::exclusion_evidence_id(context.identity(), target_id, &reserve).unwrap();
        let contribution = Candidate {
            body: Body {
                context: context.clone(),
                admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                kind: Kind::FeeContribution {
                    target: target_id,
                    exclusion,
                },
                root: FieldBytes::new([1; 32]).unwrap(),
                nullifiers: vec![FieldBytes::new([4; 32]).unwrap()],
                outputs: vec![],
                fee: 1,
            },
            proof: vec![1],
            signature: None,
        };
        let binding = ConditionalBinding {
            context: context.identity(),
            target: target_id,
            contribution: contribution.identity().unwrap(),
            exclusion,
            slot: 0,
        };
        let group = FeeGroup {
            target: target.encode().unwrap(),
            reserve: reserve.clone(),
            publish: None,
            additions: vec![ConditionalEntry {
                payment: contribution.encode().unwrap(),
                binding,
                certificate: vec![8],
            }],
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let selected = CheckedLocalSelection {
            context: cec_core::wire::Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
            },
            genesis: [4; 32],
            engine: [5; 32],
            authorization: [6; 32],
            address: "127.0.0.1:1".parse().unwrap(),
            pin: vec![],
            deadline: Some(Instant::now() + Duration::from_secs(30)),
            native_ready: None,
            native_response: Some(Arc::new(move |_| {
                observed.fetch_add(1, Ordering::SeqCst);
                Err(cec_api::Code::Unavailable)
            })),
        };
        for submit in [false, true] {
            let request = if submit {
                cec_api::Request::SubmitFeeContribution {
                    target_b64: cec_api::encode(&group.target),
                    reserve_b64: cec_api::encode(&reserve),
                    payment_b64: cec_api::encode(&group.additions[0].payment),
                    slot: 0,
                }
            } else {
                cec_api::Request::CertifyFeeContribution {
                    target_b64: cec_api::encode(&group.target),
                    reserve_b64: cec_api::encode(&reserve),
                    payment_b64: cec_api::encode(&group.additions[0].payment),
                    slot: 0,
                }
            };
            let data = serde_json::json!({"tx_id_hex":hex::encode(binding.contribution),"target_id_hex":hex::encode(target_id),
                "status":if submit {"ACCEPTED"} else {"CERTIFIED_NOT_SUBMITTED"},"binding_b64":cec_api::encode(&binding.encode().unwrap()),
                "certificate_b64":cec_api::encode(&group.additions[0].certificate),"group_b64":cec_api::encode(&group.encode().unwrap())});
            let response = cec_api::Response::success(data.clone());
            let before = calls.load(Ordering::SeqCst);
            assert_eq!(
                selected.observe_native_response(&request, &response, selected.deadline),
                Err(cec_api::Code::Unavailable)
            );
            assert_eq!(calls.load(Ordering::SeqCst), before + 1);
            for field in [
                "tx_id_hex",
                "target_id_hex",
                "status",
                "binding_b64",
                "certificate_b64",
                "group_b64",
            ] {
                let mut wrong = data.clone();
                wrong[field] = serde_json::json!("foreign");
                assert_eq!(
                    selected.observe_native_response(
                        &request,
                        &cec_api::Response::success(wrong),
                        selected.deadline
                    ),
                    Err(cec_api::Code::Malformed)
                );
            }
            for change in 0..4 {
                let mut wrong = group.clone();
                match change {
                    0 => wrong.target[0] ^= 1,
                    1 => wrong.reserve.push(1),
                    2 => wrong.additions[0].binding.slot = 1,
                    _ => wrong.additions[0].payment[0] ^= 1,
                }
                let mut wrong_data = data.clone();
                wrong_data["group_b64"] =
                    serde_json::json!(cec_api::encode(&wrong.encode().unwrap()));
                assert_eq!(
                    selected.observe_native_response(
                        &request,
                        &cec_api::Response::success(wrong_data),
                        selected.deadline
                    ),
                    Err(cec_api::Code::Malformed)
                );
            }
            assert_eq!(
                selected.observe_native_response(
                    &request,
                    &cec_api::Response::error(cec_api::Code::Busy),
                    selected.deadline
                ),
                Err(cec_api::Code::Busy)
            );
            assert_eq!(
                selected.observe_native_response(&request, &response, Some(Instant::now())),
                Err(cec_api::Code::Unavailable)
            );
            assert_eq!(calls.load(Ordering::SeqCst), before + 1);
        }
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn local_selection_requires_exact_member_endpoint_and_immutable_full_binding() {
        for count in [4, 9] {
            let mut manifest = serde_json::json!({"nodes":(0..count).map(|i|
                serde_json::json!({"api_address":format!("127.0.0.1:{}",40000+i)}))
                .collect::<Vec<_>>()});
            let address = local_api_endpoint(&manifest, "127.0.0.1:40000").unwrap();
            for wrong in [
                "127.0.0.1:40099",
                "localhost:40000",
                "0.0.0.0:40000",
                "192.0.2.1:40000",
                "127.0.0.1:0",
            ] {
                assert!(local_api_endpoint(&manifest, wrong).is_err(), "{wrong}");
            }
            manifest["nodes"][1] = manifest["nodes"][0].clone();
            assert!(local_api_endpoint(&manifest, "127.0.0.1:40000").is_err());
            let context = cec_core::wire::Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
            };
            let pin = local_selection_pin(context, [4; 32], [5; 32], [6; 32], address);
            for changed in [
                cec_core::wire::Context {
                    network: [9; 32],
                    ..context
                },
                cec_core::wire::Context {
                    config: [9; 32],
                    ..context
                },
                cec_core::wire::Context {
                    profile: [9; 32],
                    ..context
                },
            ] {
                assert_ne!(
                    pin,
                    local_selection_pin(changed, [4; 32], [5; 32], [6; 32], address)
                );
            }
            assert_ne!(
                pin,
                local_selection_pin(context, [9; 32], [5; 32], [6; 32], address)
            );
            assert_ne!(
                pin,
                local_selection_pin(context, [4; 32], [9; 32], [6; 32], address)
            );
            assert_ne!(
                pin,
                local_selection_pin(context, [4; 32], [5; 32], [9; 32], address)
            );
            assert_ne!(
                pin,
                local_selection_pin(
                    context,
                    [4; 32],
                    [5; 32],
                    [6; 32],
                    "127.0.0.1:40001".parse().unwrap()
                )
            );
        }
    }

    #[test]
    fn terminal_report_preserves_closed_stage_and_wallet_class() {
        let report = finish(ActorReport {
            stats: Default::default(),
            result: Err(ActorError::BackendAt {
                stage: "execute_after_refresh",
                class: "recovery_guarded",
            }),
        });
        assert!(matches!(report.outcome, OwnerOutcome::Failed));
        assert_eq!(report.terminal_error, Some("backend"));
        assert_eq!(report.terminal_stage, Some("execute_after_refresh"));
        assert_eq!(report.terminal_wallet_error, Some("recovery_guarded"));
        let stopped = finish(ActorReport {
            stats: Default::default(),
            result: Ok(()),
        });
        assert_eq!(stopped.terminal_error, None);
        let panic = finish(ActorReport {
            stats: Default::default(),
            result: Err(ActorError::Panic),
        });
        assert_eq!(panic.terminal_error, Some("panic"));
    }

    #[test]
    fn archive_codec_is_explicit_and_refuses_retired_readers() {
        use cec_abci::pndr_transport::ArchiveCodec;
        for old in ["j3", "j4", "j5", "j6", "unknown"] {
            assert!(serde_json::from_str::<ArchiveCodecSettings>(&format!("\"{old}\"")).is_err());
        }
        let nam: ArchiveCodecSettings = serde_json::from_str("\"s28_local_v1\"").unwrap();
        assert_eq!(ArchiveCodec::from(nam), ArchiveCodec::S28LocalV1);
        let dpos: ArchiveCodecSettings = serde_json::from_str("\"dpos_i5_local_v1\"").unwrap();
        assert_eq!(ArchiveCodec::from(dpos), ArchiveCodec::DposI5LocalV1);
    }
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod dpos_i5_local_selection_tests {
    use super::*;
    #[test]
    fn b10_integrated_route_requires_its_bounded_unique_selected_loopback_endpoint() {
        let mut manifest = serde_json::json!({
            "schema_version":cec_core::pndr_dpos_b10_p6_binding::AUTHORIZATION_SCHEMA,
            "nodes":[{"api_address":"127.0.0.1:44000"}]
        });
        assert!(local_api_endpoint(&manifest, "127.0.0.1:44000").is_ok());
        for selected in ["127.0.0.1:44001", "192.0.2.1:44000", "127.0.0.1:0"] {
            assert!(local_api_endpoint(&manifest, selected).is_err());
        }
        manifest["nodes"] = serde_json::json!([]);
        assert!(local_api_endpoint(&manifest, "127.0.0.1:44000").is_err());
        manifest["nodes"] = serde_json::json!([
            {"api_address":"127.0.0.1:44000"}, {"api_address":"127.0.0.1:44000"}
        ]);
        assert!(local_api_endpoint(&manifest, "127.0.0.1:44000").is_err());
        manifest["nodes"] = serde_json::json!([
            {"api_address":"127.0.0.1:44000"}, {"api_address":"127.0.0.1:44001"},
            {"api_address":"127.0.0.1:44002"}, {"api_address":"127.0.0.1:44003"},
            {"api_address":"127.0.0.1:44004"}
        ]);
        assert!(local_api_endpoint(&manifest, "127.0.0.1:44000").is_err());
    }

    #[test]
    fn p6_route_requires_exact_four_endpoints_and_distinct_selected_loopback() {
        let mut manifest = serde_json::json!({"schema_version":"cec-dpos-s05-p6-local-network-authorization-v1", "nodes":[
            {"api_address":"127.0.0.1:41000"}, {"api_address":"127.0.0.1:41001"},
            {"api_address":"127.0.0.1:41002"}, {"api_address":"127.0.0.1:41003"}
        ]});
        assert!(local_api_endpoint(&manifest, "127.0.0.1:41000").is_ok());
        assert!(local_api_endpoint(&manifest, "127.0.0.1:41004").is_err());
        manifest["nodes"][1]["api_address"] = serde_json::json!("127.0.0.1:41000");
        assert!(local_api_endpoint(&manifest, "127.0.0.1:41000").is_err());
        manifest["nodes"] = serde_json::json!([{"api_address":"127.0.0.1:41000"}]);
        assert!(local_api_endpoint(&manifest, "127.0.0.1:41000").is_err());
    }
    #[test]
    fn p7_route_requires_exact_four_selected_loopback_endpoints() {
        let mut manifest = serde_json::json!({"schema_version":"cec-dpos-s05-p7-local-network-authorization-v1", "nodes":[
            {"api_address":"127.0.0.1:42000"}, {"api_address":"127.0.0.1:42001"},
            {"api_address":"127.0.0.1:42002"}, {"api_address":"127.0.0.1:42003"}
        ]});
        assert!(local_api_endpoint(&manifest, "127.0.0.1:42000").is_ok());
        assert!(local_api_endpoint(&manifest, "127.0.0.1:42004").is_err());
        manifest["nodes"].as_array_mut().unwrap().pop();
        assert!(local_api_endpoint(&manifest, "127.0.0.1:42000").is_err());
    }
    #[test]
    fn p9_route_requires_exact_four_selected_loopback_endpoints() {
        let mut manifest = serde_json::json!({"schema_version":"cec-dpos-s05-p9-local-network-authorization-v1", "nodes":[
            {"api_address":"127.0.0.1:43000"}, {"api_address":"127.0.0.1:43001"},
            {"api_address":"127.0.0.1:43002"}, {"api_address":"127.0.0.1:43003"}
        ]});
        assert!(local_api_endpoint(&manifest, "127.0.0.1:43000").is_ok());
        for selected in ["127.0.0.1:43004", "192.0.2.1:43000", "127.0.0.1:0"] {
            assert!(local_api_endpoint(&manifest, selected).is_err());
        }
        manifest["nodes"][1]["api_address"] = serde_json::json!("127.0.0.1:43000");
        assert!(local_api_endpoint(&manifest, "127.0.0.1:43000").is_err());
        manifest["nodes"][1]["api_address"] = serde_json::json!("127.0.0.1:43001");
        manifest["nodes"].as_array_mut().unwrap().pop();
        assert!(local_api_endpoint(&manifest, "127.0.0.1:43000").is_err());
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn inactive_synthetic_runtime_uses_configured_engine_and_exact_loopback_member() {
        let root = Path::new("/tmp/explicit-synthetic-selection");
        assert_eq!(
            retained_configured_root(&root.join("engine/config/genesis.json")).unwrap(),
            root
        );
        for path in [
            "relative/engine/config/genesis.json",
            "/tmp/explicit-synthetic-selection/genesis.json",
            "/tmp/explicit-synthetic-selection/engine/other/genesis.json",
        ] {
            assert!(retained_configured_root(Path::new(path)).is_err(), "{path}");
        }
        let mut manifest = serde_json::json!({"schema_version":cec_core::pndr_dpos_b10_a6_binding::AUTHORIZATION_SCHEMA,"nodes":[{"api_address":"127.0.0.1:44000"}]});
        assert!(local_api_endpoint(&manifest, "127.0.0.1:44000").is_ok());
        for address in [
            "127.0.0.1:44001",
            "0.0.0.0:44000",
            "192.0.2.1:44000",
            "localhost:44000",
        ] {
            assert!(local_api_endpoint(&manifest, address).is_err());
        }
        manifest["nodes"] = serde_json::json!([]);
        assert!(local_api_endpoint(&manifest, "127.0.0.1:44000").is_err());
        manifest["nodes"] = serde_json::json!([{"api_address":"127.0.0.1:44000"},{"api_address":"127.0.0.1:44000"}]);
        assert!(local_api_endpoint(&manifest, "127.0.0.1:44000").is_err());
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn owner_frontier_v2_runtime_endpoint_keeps_current_closed_topology() {
        let mut manifest = serde_json::json!({"schema_version":cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_AUTHORIZATION_SCHEMA,"nodes":[{"api_address":"127.0.0.1:44000"}]});
        assert!(local_api_endpoint(&manifest, "127.0.0.1:44000").is_ok());
        assert!(local_api_endpoint(&manifest, "192.0.2.1:44000").is_err());
        manifest["nodes"] = serde_json::json!([]);
        assert!(local_api_endpoint(&manifest, "127.0.0.1:44000").is_err());
        manifest["nodes"] = serde_json::json!([{"api_address":"127.0.0.1:44000"},{"api_address":"127.0.0.1:44000"}]);
        assert!(local_api_endpoint(&manifest, "127.0.0.1:44000").is_err());
    }
    #[test]
    fn single_endpoint_requires_explicit_i5_manifest_shape_and_loopback() {
        let mut manifest = serde_json::json!({"schema_version":"cec-dpos-i5-local-network-authorization-v1","nodes":[{"api_address":"127.0.0.1:40000"}]});
        assert!(local_api_endpoint(&manifest, "127.0.0.1:40000").is_ok());
        manifest["schema_version"] = serde_json::json!("cec-nam-local-network-authorization-v1");
        assert!(local_api_endpoint(&manifest, "127.0.0.1:40000").is_err());
        manifest["schema_version"] =
            serde_json::json!("cec-dpos-i5-local-network-authorization-v1");
        manifest["nodes"] = serde_json::json!([{"api_address":"127.0.0.1:40000"},{"api_address":"127.0.0.1:40001"}]);
        assert!(local_api_endpoint(&manifest, "127.0.0.1:40000").is_err());
        manifest["nodes"] = serde_json::json!([{"api_address":"192.0.2.1:40000"}]);
        assert!(local_api_endpoint(&manifest, "192.0.2.1:40000").is_err());
        manifest["nodes"] = serde_json::json!([{"api_address":"127.0.0.1:0"}]);
        assert!(local_api_endpoint(&manifest, "127.0.0.1:0").is_err());
        let codec: ArchiveCodecSettings = serde_json::from_str("\"dpos_i5_local_v1\"").unwrap();
        assert_eq!(
            cec_abci::pndr_transport::ArchiveCodec::from(codec),
            cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1
        );
    }
}

#[cfg(all(test, feature = "wallet-accounts-candidate", target_os = "linux"))]
#[test]
fn derived_account_directory_is_distinct_from_enclosing_service_scope() {
    let scope = Path::new("/synthetic/fixture");
    let selected = scope.join("w/p");
    let wallet = selected.join("wallet");
    let keyring = selected.join("keyring");
    let pages = selected.join("public-pages");
    assert!(
        check_derived_runtime_paths(scope, &selected, &wallet, &keyring, &pages, false).is_ok()
    );
    // Selecting an enclosing service scope must not change any financial path.
    assert!(check_derived_runtime_paths(scope, scope, &wallet, &keyring, &pages, false).is_err());
    for sibling in [scope.join("w/r"), PathBuf::from("/another/fixture/w/p")] {
        assert!(
            check_derived_runtime_paths(
                scope,
                &selected,
                &sibling.join("wallet"),
                &keyring,
                &pages,
                false
            )
            .is_err()
        );
        assert!(
            check_derived_runtime_paths(
                scope,
                &selected,
                &wallet,
                &sibling.join("keyring"),
                &pages,
                false
            )
            .is_err()
        );
    }
    assert!(
        check_derived_runtime_paths(
            Path::new("/another/fixture"),
            &selected,
            &wallet,
            &keyring,
            &pages,
            false
        )
        .is_err()
    );
    assert!(
        check_derived_runtime_paths(scope, &selected, &wallet, &keyring, &pages, true).is_err()
    );
}

#[cfg(test)]
mod s08_request_settings_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn s08_request_settings_portable_and_legacy_mailbox_are_explicit() {
        // Relative placeholders deliberately fail before touching any file. The
        // error distinguishes a valid capability selection from a partial one.
        let pin = json!({"path":"not-a-worker", "sha256_hex":hex::encode([1;32])});
        let portable = json!({"signer_worker":pin, "authority_file":pin, "timeout_ms":1000});
        let parsed: RequestSettings = serde_json::from_value(portable.clone()).unwrap();
        assert!(
            parsed.mailbox_worker.is_none()
                && parsed.incoming_kit.is_none()
                && parsed.incoming_floor.is_none()
                && parsed.outgoing_kits.is_empty()
        );
        assert!(matches!(parsed.checked([2; 32]), Err(Error::PrivateState)));
        let floor = json!({"network_hex":hex::encode([2;32]), "service_hex":hex::encode([3;32]),
            "namespace_hex":hex::encode([4;32]), "catalog_hex":hex::encode([5;32]),
            "config_hex":hex::encode([6;32]), "count":0, "tail_hex":hex::encode([0;32])});
        // Existing v2 field names and nesting remain unchanged. Deserializing
        // old launch DATA never converts or writes a new representation.
        let mut legacy = portable.clone();
        legacy["mailbox_worker"] = pin.clone();
        legacy["incoming_kit"] = pin.clone();
        legacy["incoming_floor"] = floor.clone();
        legacy["outgoing_kits"] = json!({});
        let parsed: RequestSettings = serde_json::from_value(legacy.clone()).unwrap();
        assert!(
            parsed.mailbox_worker.is_some()
                && parsed.incoming_kit.is_some()
                && parsed.incoming_floor.is_some()
        );
        assert!(matches!(parsed.checked([2; 32]), Err(Error::PrivateState)));
        for missing in ["mailbox_worker", "incoming_kit", "incoming_floor"] {
            let mut partial = legacy.clone();
            partial.as_object_mut().unwrap().remove(missing);
            let parsed: RequestSettings = serde_json::from_value(partial).unwrap();
            assert!(matches!(parsed.checked([2; 32]), Err(Error::Configuration)));
        }
        let mut partial = portable.clone();
        partial["outgoing_kits"] = json!({(hex::encode([7;32])):pin});
        let parsed: RequestSettings = serde_json::from_value(partial).unwrap();
        assert!(matches!(parsed.checked([2; 32]), Err(Error::Configuration)));
        let mut invented = portable;
        invented["public_mailbox"] = json!(true);
        assert!(serde_json::from_value::<RequestSettings>(invented).is_err());
    }
}

#[test]
fn s18_protected_external_selection_keeps_exact_owner_geometry() {
    for route in cec_core::pndr_swaps_s18_binding::ROUTES {
        let owner = Path::new(route.restored);
        let wallet = owner.join("reconstruction/restored");
        let indexed = wallet.join("data");
        let inputs = owner.join("owner");
        let selected = owner.join("swap-external-selection.json");
        assert_eq!(
            swap_backend_owner_directory(owner, &wallet, Some(&indexed), Some((owner, &inputs)))
                .unwrap(),
            owner
        );
        assert_eq!(
            swap_external_selection_path(owner, &wallet, Some(&indexed), Some((owner, &inputs)))
                .unwrap(),
            selected
        );
        // No protected custody keeps the original wallet-parent rule. Naming the
        // restored owner in launch DATA cannot select the exception.
        assert_eq!(
            swap_backend_owner_directory(owner, &wallet, Some(&indexed), None).unwrap(),
            owner.join("reconstruction")
        );
        assert_eq!(
            swap_external_selection_path(owner, &wallet, Some(&indexed), None).unwrap(),
            owner.join("reconstruction/swap-external-selection.json")
        );
        assert_ne!(
            swap_external_selection_path(owner, &wallet, Some(&indexed), None).unwrap(),
            selected
        );
        let source_owner = Path::new("/component/original");
        assert_eq!(
            swap_backend_owner_directory(source_owner, &source_owner.join("account"), None, None,)
                .unwrap(),
            source_owner
        );
        assert_eq!(
            swap_external_selection_path(source_owner, &source_owner.join("account"), None, None)
                .unwrap(),
            source_owner.join("swap-external-selection.json")
        );
        for crossed in cec_core::pndr_swaps_s18_binding::ROUTES
            .into_iter()
            .filter(|other| *other != route)
        {
            assert!(
                swap_backend_owner_directory(
                    owner,
                    &wallet,
                    Some(&indexed),
                    Some((Path::new(crossed.restored), &inputs))
                )
                .is_err()
            );
            assert!(
                swap_external_selection_path(
                    owner,
                    &wallet,
                    Some(&indexed),
                    Some((Path::new(crossed.restored), &inputs))
                )
                .is_err()
            );
        }
        let foreign = Path::new("/component/foreign");
        for (
            directory,
            configured_owner,
            configured_wallet,
            configured_indexed,
            configured_inputs,
        ) in [
            (
                foreign,
                owner.to_owned(),
                wallet.clone(),
                Some(indexed.clone()),
                inputs.clone(),
            ),
            (
                owner,
                foreign.to_owned(),
                wallet.clone(),
                Some(indexed.clone()),
                inputs.clone(),
            ),
            (
                owner,
                owner.to_owned(),
                foreign.join("reconstruction/restored"),
                Some(indexed.clone()),
                inputs.clone(),
            ),
            (
                owner,
                owner.to_owned(),
                wallet.clone(),
                Some(foreign.join("data")),
                inputs.clone(),
            ),
            (
                owner,
                owner.to_owned(),
                wallet.clone(),
                None,
                inputs.clone(),
            ),
            (
                owner,
                owner.to_owned(),
                wallet.clone(),
                Some(indexed.clone()),
                foreign.join("owner"),
            ),
            (
                owner,
                owner.join("../bob"),
                wallet.clone(),
                Some(indexed.clone()),
                inputs.clone(),
            ),
        ] {
            assert!(matches!(
                swap_backend_owner_directory(
                    &configured_owner,
                    &configured_wallet,
                    configured_indexed.as_deref(),
                    Some((directory, &configured_inputs))
                ),
                Err(Error::Configuration)
            ));
            assert!(matches!(
                swap_external_selection_path(
                    &configured_owner,
                    &configured_wallet,
                    configured_indexed.as_deref(),
                    Some((directory, &configured_inputs))
                ),
                Err(Error::Configuration)
            ));
        }
    }
}
