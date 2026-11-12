//! Local-only launch configuration preflight. Validate the actual pinned engine
//! configuration files, not merely fields advertised by a launcher.
use crate::runtime::Config;
use cec_abci::genesis::ApplicationGenesis;
use cec_api::{Code, Result};
use libp2p::identity;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};

fn text(value: &Value) -> Result<&str> {
    value.as_str().ok_or(Code::WrongNetwork)
}

/// A deliberately narrow reader for the single-line Comet configuration emitted
/// by the maintained launcher. No generic TOML interpretation or silent fallback:
/// multiline strings, quoted/dotted keys/tables and duplicate keys are refused.
/// This prevents text inside a multiline value from impersonating a checked key.
fn settings(raw: &[u8]) -> Result<BTreeMap<(String, String), String>> {
    let raw = std::str::from_utf8(raw).map_err(|_| Code::WrongNetwork)?;
    if raw.contains("\"\"\"") || raw.contains("'''") {
        return Err(Code::WrongNetwork);
    }
    let mut table = String::new();
    let mut result = BTreeMap::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            let inner = line
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .ok_or(Code::WrongNetwork)?;
            if inner.is_empty()
                || !inner
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Err(Code::WrongNetwork);
            }
            table = inner.into();
            continue;
        }
        let (key, value) = line.split_once('=').ok_or(Code::WrongNetwork)?;
        let key = key.trim();
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || result
                .insert((table.clone(), key.into()), value.trim().into())
                .is_some()
        {
            return Err(Code::WrongNetwork);
        }
    }
    Ok(result)
}

/// Pure preflight, also callable by focused tests and launcher preparation.
pub fn validate_engine_configuration(raw: &[u8], nodes: &[Value], own: usize) -> Result<()> {
    let node = nodes.get(own).ok_or(Code::WrongNetwork)?;
    let values = settings(raw)?;
    let peers = nodes
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != own)
        .map(|(_, n)| {
            Ok(format!(
                "{}@{}",
                text(&n["engine_node_id"])?,
                text(&n["engine_p2p_address"])?
            ))
        })
        .collect::<Result<Vec<_>>>()?
        .join(",");
    let required = [
        (
            "",
            "proxy_app",
            serde_json::json!(format!("tcp://{}", text(&node["abci_address"])?)).to_string(),
        ),
        ("", "priv_validator_laddr", "\"\"".into()),
        (
            "rpc",
            "laddr",
            serde_json::json!(format!("tcp://{}", text(&node["engine_rpc"])?)).to_string(),
        ),
        ("rpc", "grpc_laddr", "\"\"".into()),
        ("rpc", "pprof_laddr", "\"\"".into()),
        ("rpc", "unsafe", "false".into()),
        ("rpc", "cors_allowed_origins", "[]".into()),
        (
            "p2p",
            "laddr",
            serde_json::json!(format!("tcp://{}", text(&node["engine_p2p_address"])?)).to_string(),
        ),
        (
            "p2p",
            "persistent_peers",
            serde_json::json!(peers).to_string(),
        ),
        ("p2p", "external_address", "\"\"".into()),
        ("p2p", "seeds", "\"\"".into()),
        ("p2p", "pex", "false".into()),
        ("p2p", "seed_mode", "false".into()),
        ("statesync", "enable", "false".into()),
        ("statesync", "rpc_servers", "\"\"".into()),
        ("instrumentation", "prometheus", "false".into()),
        (
            "instrumentation",
            "prometheus_listen_addr",
            "\"127.0.0.1:0\"".into(),
        ),
    ];
    for (table, key, expected) in required {
        if values.get(&(table.into(), key.into())) != Some(&expected) {
            return Err(Code::WrongNetwork);
        }
    }
    Ok(())
}

fn validate_topology_routes(
    routes: &[crate::runtime::Route],
    sources: &[crate::anchor_sync::peer_hint::Source],
    nodes: &[Value],
    own: usize,
    authenticated_dpos: bool,
    reward_only: bool,
) -> Result<()> {
    let supported_count = if reward_only {
        nodes.len() == 4
    } else if authenticated_dpos {
        nodes.len() == 1
    } else {
        matches!(nodes.len(), 4 | 9)
    };
    if !supported_count || own >= nodes.len() {
        return Err(Code::WrongNetwork);
    }
    let configured_routes = routes
        .iter()
        .map(|r| (r.peer_id.as_str(), r.address.as_str()))
        .collect::<BTreeSet<_>>();
    let expected = nodes
        .iter()
        .map(|n| {
            Ok((
                text(&n["transport_peer_id"])?,
                text(&n["transport_address"])?,
            ))
        })
        .collect::<Result<BTreeSet<_>>>()?;
    if expected.len() != nodes.len()
        || configured_routes.len() != nodes.len()
        || routes.len() != nodes.len()
        || configured_routes != expected
    {
        return Err(Code::WrongNetwork);
    }
    let expected_sources = nodes
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != own)
        .map(|(_, n)| Ok((text(&n["engine_node_id"])?, text(&n["engine_rpc"])?)))
        .collect::<Result<BTreeSet<_>>>()?;
    let configured_sources = sources
        .iter()
        .map(|s| (s.node_id.as_str(), s.rpc.to_string()))
        .collect::<Vec<_>>();
    let actual_sources = configured_sources
        .iter()
        .map(|(id, a)| (*id, a.as_str()))
        .collect::<BTreeSet<_>>();
    if expected_sources.len() != nodes.len() - 1
        || sources.len() != nodes.len() - 1
        || actual_sources != expected_sources
    {
        return Err(Code::WrongNetwork);
    }
    Ok(())
}

pub(crate) fn validate_configuration(config: &Config, genesis: &ApplicationGenesis) -> Result<()> {
    let descriptor = genesis.ledger().descriptor();
    let manifest = descriptor
        .local_pndr_authorization()
        .ok_or(Code::FastPathDisabled)?
        .manifest();
    let nodes = manifest["nodes"].as_array().ok_or(Code::WrongNetwork)?;
    if descriptor.dpos_s06_local() || descriptor.swaps_local() {
        let binding = if descriptor.swaps_s08_local() {
            cec_core::pndr_swaps_s08_binding::verify(&manifest["pndr_binding"])
        } else if descriptor.swaps_s07_local() {
            cec_core::pndr_swaps_s07_binding::verify(&manifest["pndr_binding"])
        } else if descriptor.swaps_s06_local() {
            cec_core::pndr_swaps_s06_binding::verify(&manifest["pndr_binding"])
        } else if descriptor.swaps_s05_local() {
            cec_core::pndr_swaps_s05_binding::verify(&manifest["pndr_binding"])
        } else if descriptor.swaps_s04_local() {
            cec_core::pndr_swaps_s04_binding::verify(&manifest["pndr_binding"])
        } else {
            cec_core::pndr_dpos_s06_binding::verify(&manifest["pndr_binding"])
        }
        .map_err(|_| Code::WrongProfile)?;
        let root = binding.owners[0]
            .endpoint_root
            .parent()
            .ok_or(Code::WrongProfile)?;
        let native = root.join("native");
        if config.engine_genesis != native.join("engine-genesis.json")
            || config.profile_dir != native.join("profile")
            || !config.database.starts_with(native.join("validators"))
            || !config.identity.starts_with(native.join("validators"))
            || !config.transport_key.starts_with(native.join("validators"))
        {
            return Err(Code::WrongProfile);
        }
    }

    if text(&manifest["run_id"])? != config.anchor_sync.run_id {
        return Err(Code::WrongNetwork);
    }
    let own = nodes
        .iter()
        .position(|n| n["engine_node_id"] == config.engine_node_id)
        .ok_or(Code::WrongNetwork)?;
    let node = &nodes[own];
    if text(&node["api_address"])? != config.api_address.to_string()
        || text(&node["abci_address"])? != config.abci_address.to_string()
        || text(&node["engine_rpc"])? != config.engine_rpc.to_string()
    {
        return Err(Code::WrongNetwork);
    }
    validate_topology_routes(
        &config.routes,
        &config.anchor_sync.sources,
        nodes,
        own,
        descriptor.dpos_enabled(),
        descriptor.dpos_reward_only() || descriptor.dpos_native_financial(),
    )?;
    let key = identity::Keypair::from_protobuf_encoding(&super::runtime::private(
        &config.transport_key,
        4096,
    )?)
    .map_err(|_| Code::WrongNetwork)?;
    if key.public().to_peer_id().to_string() != text(&node["transport_peer_id"])? {
        return Err(Code::WrongNetwork);
    }
    for (index, node) in nodes.iter().enumerate() {
        let path = Path::new(text(&node["engine_config_path"])?);
        let meta = fs::symlink_metadata(path).map_err(|_| Code::WrongNetwork)?;
        if !meta.is_file()
            || meta.file_type().is_symlink()
            || meta.len() > 1024 * 1024
            || meta.permissions().mode() & 0o022 != 0
            || meta.uid() != rustix::process::geteuid().as_raw()
            || path.canonicalize().map_err(|_| Code::WrongNetwork)? != path
        {
            return Err(Code::WrongNetwork);
        }
        let raw = fs::read(path).map_err(|_| Code::WrongNetwork)?;
        if hex::encode(Sha256::digest(&raw)) != text(&node["engine_config_sha256_hex"])? {
            return Err(Code::WrongNetwork);
        }
        validate_engine_configuration(&raw, nodes, index)?;
    }
    Ok(())
}

const S08_EXTENSION_ENV: &str = "CEC_SWAPS_S08_OPERATIONAL_EXTENSION";
const S08_EXTENSION_SELECTION_ENV: &str = "CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION";
const S08_EXTENSION_CLOCK_ENV: &str = "CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK";
const S08_EXECUTION_ADOPTION_ENV: &str = "CEC_SWAPS_S08_OPERATIONAL_EXECUTION_ADOPTION";
const S08_RUN3_SELECTION: &str = "1f12f75a8c25efcda50b7ed796660099f57cb85ac3e9eb0a38a4519d54d5917e";
const S08_RUN3_CLOCK: &str = "71f33f586009f77af346dac705f0a6859bdec95d0de8f0b43da50f9db13fd40d";
const S08_EXTENSION_DECISION: &str =
    "0f4c532d8615eea6af51e1f548c61afda415a5b58e4d3ed2f5e3538d5fb73bc8";
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtensionPin {
    path: std::path::PathBuf,
    sha256_hex: String,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtensionSelection {
    schema: String,
    root: std::path::PathBuf,
    owner_decision_sha256: String,
    permit: ExtensionPin,
    roles: ExtensionPin,
    node: ExtensionPin,
    generator: ExtensionPin,
    source_head: String,
    stopped_reconciliation_sha256: String,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutionAdoption {
    schema: String,
    root: std::path::PathBuf,
    base_selection_sha256: String,
    clock_sha256: String,
    permit_sha256: String,
    master_authorization_sha256: String,
    run_ordinal: u8,
    base_source_head: String,
    corrected_source_head: String,
    node: ExtensionPin,
    driver: ExtensionPin,
    generator: ExtensionPin,
    node_sources_sha256: BTreeMap<String, String>,
    terminal_receipt: ExtensionPin,
    build_metadata: ExtensionPin,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutionStoppedReceipt {
    schema: String,
    root: std::path::PathBuf,
    base_selection_sha256: String,
    clock_sha256: String,
    run_ordinal: u8,
    normal_stop: bool,
    engines_started: bool,
    claim_query_started: bool,
    journal_file_images_unchanged: bool,
    checkpoint_height: u64,
    checkpoint_block_hash_hex: String,
    checkpoint_state_hash_hex: String,
    failure: ExtensionPin,
    cleanup: ExtensionPin,
    stopped_metadata: ExtensionPin,
}
fn check_execution_adoption(
    adoption: &ExecutionAdoption,
    selected: &ExtensionSelection,
    root: &Path,
    selection_digest: cec_core::Id,
    permit_sha256: cec_core::Id,
    clock_digest: cec_core::Id,
) -> Result<()> {
    let source = |head: &str| {
        head.len() == 40
            && head
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    };
    let sources = BTreeMap::from([
        (
            "crates/cec-node/src/runtime.rs".to_owned(),
            hex::encode(Sha256::digest(include_bytes!("runtime.rs"))),
        ),
        (
            "crates/cec-node/src/local_authorization.rs".to_owned(),
            hex::encode(Sha256::digest(include_bytes!("local_authorization.rs"))),
        ),
    ]);
    if adoption.schema != "cec-swaps-s08-operational-run3-execution-adoption-v1"
        || adoption.root != root
        || adoption.base_selection_sha256 != S08_RUN3_SELECTION
        || adoption.base_selection_sha256 != hex::encode(selection_digest)
        || adoption.clock_sha256 != S08_RUN3_CLOCK
        || adoption.clock_sha256 != hex::encode(clock_digest)
        || adoption.permit_sha256 != hex::encode(permit_sha256)
        || adoption.master_authorization_sha256
            != cec_core::pndr_swaps_s08_extension::EFFECT_MASTER_SHA256
        || adoption.run_ordinal != 3
        || adoption.base_source_head != selected.source_head
        || !source(&adoption.corrected_source_head)
        || adoption.corrected_source_head == adoption.base_source_head
        || adoption.node.sha256_hex == selected.node.sha256_hex
        || adoption.generator.sha256_hex == selected.generator.sha256_hex
        || adoption.node_sources_sha256 != sources
        || adoption.terminal_receipt.path
            != root.join("s08-operational-extension-run3-cold-start-stopped.json")
        || adoption.terminal_receipt.sha256_hex
            != "6b634fa8618daee0842253927eec8f6ea2a4daaf2eafea3e5516f8627cb5eb78"
    {
        return Err(Code::WrongNetwork);
    }
    Ok(())
}
fn check_execution_stopped(receipt: &ExecutionStoppedReceipt, root: &Path) -> Result<()> {
    if receipt.schema != "cec-swaps-s08-operational-run3-cold-start-stopped-v1"
        || receipt.root != root
        || receipt.base_selection_sha256 != S08_RUN3_SELECTION
        || receipt.clock_sha256 != S08_RUN3_CLOCK
        || receipt.run_ordinal != 3
        || !receipt.normal_stop
        || receipt.engines_started
        || receipt.claim_query_started
        || !receipt.journal_file_images_unchanged
        || receipt.checkpoint_height != 4064
        || receipt.checkpoint_block_hash_hex
            != "a3e681dcf70f993e368a93c3aa49d844e20c94f51772806ad7efba3b0672a831"
        || receipt.checkpoint_state_hash_hex
            != "6ea9f3a055e1e74cfd102ed7ef23233a82f289c2ec1817039cc3e5f6b889529e"
    {
        return Err(Code::WrongNetwork);
    }
    Ok(())
}
// Verify each execution/evidence file once at owned startup; keep its exact
// immutable image at every effect boundary without rehashing large executables.
struct ExecutionImage {
    path: std::path::PathBuf,
    image: (u64, u64, u64, i64, i64, i64, i64, u32, u32),
}
impl ExecutionImage {
    fn image(meta: &fs::Metadata) -> (u64, u64, u64, i64, i64, i64, i64, u32, u32) {
        (
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
            meta.mode(),
            meta.uid(),
        )
    }
    fn verified(pin: &ExtensionPin, maximum: u64, executable: bool) -> Result<Self> {
        let before = fs::symlink_metadata(&pin.path).map_err(|_| Code::WrongNetwork)?;
        if executable && before.mode() & 0o222 != 0 {
            return Err(Code::WrongNetwork);
        }
        check_pin(pin, maximum)?;
        let value = Self {
            path: pin.path.clone(),
            image: Self::image(&before),
        };
        value.check()?;
        Ok(value)
    }
    fn check(&self) -> Result<()> {
        let current = fs::symlink_metadata(&self.path).map_err(|_| Code::WrongNetwork)?;
        if !current.is_file()
            || current.file_type().is_symlink()
            || Self::image(&current) != self.image
            || self.path.canonicalize().map_err(|_| Code::WrongNetwork)? != self.path
        {
            return Err(Code::WrongNetwork);
        }
        Ok(())
    }
}
fn load_execution_adoption(
    root: &Path,
    selected: &ExtensionSelection,
    selection_digest: cec_core::Id,
    permit_sha256: cec_core::Id,
    clock_digest: cec_core::Id,
) -> Result<Option<(ExtensionPin, Vec<ExecutionImage>)>> {
    if std::env::var_os(S08_EXECUTION_ADOPTION_ENV).is_none() {
        return Ok(None);
    }
    let path = root.join("s08-operational-extension-run3-execution-adoption.json");
    selected_path(S08_EXECUTION_ADOPTION_ENV, &path)?;
    let raw = super::runtime::private(&path, 131072)?;
    cec_core::cj::parse_unique(&raw, 131072).map_err(|_| Code::WrongNetwork)?;
    let adoption: ExecutionAdoption =
        serde_json::from_slice(&raw).map_err(|_| Code::WrongNetwork)?;
    check_execution_adoption(
        &adoption,
        selected,
        root,
        selection_digest,
        permit_sha256,
        clock_digest,
    )?;
    let receipt_raw = check_pin(&adoption.terminal_receipt, 131072)?;
    cec_core::cj::parse_unique(&receipt_raw, 131072).map_err(|_| Code::WrongNetwork)?;
    let receipt: ExecutionStoppedReceipt =
        serde_json::from_slice(&receipt_raw).map_err(|_| Code::WrongNetwork)?;
    check_execution_stopped(&receipt, root)?;
    let sidecar_pin = ExtensionPin {
        path,
        sha256_hex: hex::encode(Sha256::digest(&raw)),
    };
    let mut images = Vec::new();
    for pin in [
        &sidecar_pin,
        &adoption.terminal_receipt,
        &adoption.build_metadata,
        &receipt.failure,
        &receipt.cleanup,
        &receipt.stopped_metadata,
    ] {
        images.push(ExecutionImage::verified(pin, 16 * 1024 * 1024, false)?);
    }
    // The host owns driver/generator verification. This process verifies its
    // actual executable once below through health::provenance; reading the
    // selected node here would hash those same bytes a second time.
    cec_api::id(&adoption.driver.sha256_hex)?;
    Ok(Some((adoption.node, images)))
}
fn extension_root(config: &Config) -> Result<std::path::PathBuf> {
    let root = std::path::PathBuf::from(cec_core::pndr_swaps_s08_binding::RUN_ROOT);
    if config.pndr_local_authorization.as_deref()
        != Some(root.join("native/pndr-local-authorization.json").as_path())
        || !config.database.starts_with(root.join("native/validators"))
    {
        return Err(Code::WrongNetwork);
    }
    Ok(root)
}
fn selected_path(name: &str, expected: &Path) -> Result<()> {
    if std::env::var_os(name).as_deref() != Some(expected.as_os_str())
        || expected.canonicalize().map_err(|_| Code::WrongNetwork)? != expected
    {
        return Err(Code::WrongNetwork);
    }
    Ok(())
}
fn check_pin(pin: &ExtensionPin, maximum: u64) -> Result<Vec<u8>> {
    if pin.path.canonicalize().map_err(|_| Code::WrongNetwork)? != pin.path {
        return Err(Code::WrongNetwork);
    }
    let metadata = fs::symlink_metadata(&pin.path).map_err(|_| Code::WrongNetwork)?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > maximum
        || metadata.mode() & 0o022 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(Code::WrongNetwork);
    }
    let raw = fs::read(&pin.path).map_err(|_| Code::WrongNetwork)?;
    if cec_api::id(&pin.sha256_hex)? != <[u8; 32]>::from(Sha256::digest(&raw)) {
        return Err(Code::WrongNetwork);
    }
    Ok(raw)
}
/// Pure checked DATA attachment. No journal activation or live authority here.
pub(crate) fn attach_selected_extension(
    config: &Config,
    genesis: ApplicationGenesis,
) -> Result<ApplicationGenesis> {
    if std::env::var_os(S08_EXTENSION_ENV).is_none() {
        if std::env::var_os(S08_EXTENSION_SELECTION_ENV).is_some()
            || std::env::var_os(S08_EXTENSION_CLOCK_ENV).is_some()
            || std::env::var_os(S08_EXECUTION_ADOPTION_ENV).is_some()
        {
            return Err(Code::WrongNetwork);
        }
        return Ok(genesis);
    }
    let root = extension_root(config)?;
    let path = root.join("s08-operational-extension-permit.json");
    selected_path(S08_EXTENSION_ENV, &path)?;
    let raw = super::runtime::private(&path, 131072)?;
    let extension = cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension::verify(&raw)
        .map_err(|_| Code::WrongNetwork)?;
    genesis
        .with_operational_extension(extension)
        .map_err(|_| Code::WrongNetwork)
}
/// Process selection is separate from original enrollment. These immutable
/// files and actual executable remain pinned across every live effect check.
pub(crate) struct OperationalLaunch {
    pub extension: cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    pub clock: Vec<u8>,
    pub selection_digest: cec_core::Id,
    pub provenance: Value,
    selection: ExtensionPin,
    permit: ExtensionPin,
    clock_pin: ExtensionPin,
    roles: ExtensionPin,
    evidence: Vec<ExtensionPin>,
    execution_images: Vec<ExecutionImage>,
}
impl OperationalLaunch {
    pub(crate) fn check_live(&self) -> Result<()> {
        for image in &self.execution_images {
            image.check()?;
        }
        check_pin(&self.selection, 1048576)?;
        check_pin(&self.permit, 131072)?;
        check_pin(&self.roles, 1048576)?;
        for pin in &self.evidence {
            check_pin(pin, 131072)?;
        }
        if check_pin(&self.clock_pin, 65536)? != self.clock {
            return Err(Code::WrongNetwork);
        }
        self.extension
            .check_live_clock(&self.clock, self.selection_digest)
            .map_err(|_| Code::LocalAuthRequired)
    }
}
pub(crate) fn operational_launch(
    config: &Config,
    genesis: &ApplicationGenesis,
) -> Result<Option<OperationalLaunch>> {
    let Some(extension) = genesis.operational_extension() else {
        return Ok(None);
    };
    let root = extension_root(config)?;
    let selection_path = root.join("s08-operational-extension-selection-r6.json");
    let clock_path = root.join("s08-operational-extension-started-r6.json");
    selected_path(S08_EXTENSION_SELECTION_ENV, &selection_path)?;
    selected_path(S08_EXTENSION_CLOCK_ENV, &clock_path)?;
    let selection_raw = super::runtime::private(&selection_path, 1048576)?;
    let selection_digest: cec_core::Id = Sha256::digest(&selection_raw).into();
    let selected: ExtensionSelection =
        serde_json::from_slice(&selection_raw).map_err(|_| Code::WrongNetwork)?;
    if selected.schema != "cec-swaps-s08-operational-extension-selection-v1"
        || selected.root != root
        || selected.owner_decision_sha256 != S08_EXTENSION_DECISION
        || selected.permit.path != root.join("s08-operational-extension-permit.json")
        || selected.source_head.len() != 40
        || !selected
            .source_head
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Code::WrongNetwork);
    }
    cec_api::id(&selected.stopped_reconciliation_sha256)?;
    let permit_raw = check_pin(&selected.permit, 131072)?;
    let actual =
        cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension::verify(&permit_raw)
            .map_err(|_| Code::WrongNetwork)?;
    if actual.identity() != extension.identity() {
        return Err(Code::WrongNetwork);
    }
    let roles: Value = serde_json::from_slice(&check_pin(&selected.roles, 1048576)?)
        .map_err(|_| Code::WrongNetwork)?;
    for (name, pin) in [("node", &selected.node), ("generator", &selected.generator)] {
        if roles[name]["path"].as_str() != pin.path.to_str()
            || roles[name]["sha256_hex"] != pin.sha256_hex
        {
            return Err(Code::WrongNetwork);
        }
    }
    let clock = super::runtime::private(&clock_path, 65536)?;
    // Preserve the original Run3 selection digest for all clock/journal checks.
    extension
        .check_live_clock(&clock, selection_digest)
        .map_err(|_| Code::LocalAuthRequired)?;
    let adopted = load_execution_adoption(
        &root,
        &selected,
        selection_digest,
        extension.permit_sha256(),
        Sha256::digest(&clock).into(),
    )?;
    let (effective_node, mut execution_images) =
        adopted.unwrap_or_else(|| (selected.node.clone(), Vec::new()));
    let executable = fs::metadata("/proc/self/exe").map_err(|_| Code::WrongNetwork)?;
    let selected_executable = fs::metadata(&effective_node.path).map_err(|_| Code::WrongNetwork)?;
    if executable.dev() != selected_executable.dev()
        || executable.ino() != selected_executable.ino()
        || !selected_executable.is_file()
        || selected_executable.mode() & 0o222 != 0
    {
        return Err(Code::WrongNetwork);
    }
    let provenance = crate::health::provenance()?;
    if provenance["node_binary_sha256"] != effective_node.sha256_hex {
        return Err(Code::WrongNetwork);
    }
    let node_image = ExecutionImage {
        path: effective_node.path,
        image: ExecutionImage::image(&selected_executable),
    };
    node_image.check()?;
    execution_images.push(node_image);
    let original = extension.original_claim();
    let mut evidence = vec![
        ExtensionPin {
            path: root.join("protected-claim-operational-extension-owner-decision.json"),
            sha256_hex: S08_EXTENSION_DECISION.to_owned(),
        },
        ExtensionPin {
            path: root.join("restored/bob/swap-s08-protected-claim-handover.used"),
            sha256_hex: hex::encode(original.consumed_marker_sha256),
        },
        ExtensionPin {
            path: root.join("restored/bob/swap-s08-protected-claim-handover-time.json"),
            sha256_hex: hex::encode(original.consumed_pin_sha256),
        },
    ];
    let checked = extension
        .verify_clock_binding(&clock, selection_digest)
        .map_err(|_| Code::WrongNetwork)?;
    let lease = checked.effect_lease().ok_or(Code::WrongNetwork)?;
    let old_clock_sha = cec_core::pndr_swaps_s08_extension::RUN3_PREDECESSOR_CLOCK_SHA256;
    if lease.run_ordinal != 3 || lease.predecessor_clock_sha256 != cec_api::id(old_clock_sha)? {
        return Err(Code::WrongNetwork);
    }
    let clock_value: Value = serde_json::from_slice(&clock).map_err(|_| Code::WrongNetwork)?;
    let time_decision = clock_value["time_owner_decision_sha256"]
        .as_str()
        .ok_or(Code::WrongNetwork)?;
    cec_api::id(time_decision)?;
    evidence.extend([
        ExtensionPin {
            path: root.join("s08-five-additional-runs-owner-decision.json"),
            sha256_hex: cec_core::pndr_swaps_s08_extension::EFFECT_MASTER_SHA256.to_owned(),
        },
        ExtensionPin {
            path: root.join("s08-operational-extension-started-r5.json"),
            sha256_hex: old_clock_sha.to_owned(),
        },
        ExtensionPin {
            path: root.join("protected-claim-operational-extension-time-owner-decision-r6.json"),
            sha256_hex: time_decision.to_owned(),
        },
    ]);
    let clock_digest = hex::encode(Sha256::digest(&clock));
    let launch = OperationalLaunch {
        extension: extension.clone(),
        clock,
        selection_digest,
        provenance,
        selection: ExtensionPin {
            path: selection_path,
            sha256_hex: hex::encode(selection_digest),
        },
        permit: selected.permit,
        roles: selected.roles,
        evidence,
        execution_images,
        clock_pin: ExtensionPin {
            path: clock_path,
            sha256_hex: clock_digest,
        },
    };
    launch.check_live()?;
    Ok(Some(launch))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn run3_execution_adoption_binds_original_clock_and_compiled_sources() {
        let root = Path::new(cec_core::pndr_swaps_s08_binding::RUN_ROOT);
        let pin = |label: &str| serde_json::json!({"path":format!("/isolated/{label}"),"sha256_hex":hex::encode(Sha256::digest(label.as_bytes()))});
        let selected: ExtensionSelection = serde_json::from_value(serde_json::json!({
            "schema":"cec-swaps-s08-operational-extension-selection-v1","root":root,
            "owner_decision_sha256":S08_EXTENSION_DECISION,"permit":pin("permit"),
            "roles":pin("roles"),"node":pin("old-node"),"generator":pin("old-generator"),
            "source_head":"1".repeat(40),"stopped_reconciliation_sha256":hex::encode([7;32])
        }))
        .unwrap();
        let raw = serde_json::json!({
            "schema":"cec-swaps-s08-operational-run3-execution-adoption-v1","root":root,
            "base_selection_sha256":S08_RUN3_SELECTION,"clock_sha256":S08_RUN3_CLOCK,
            "permit_sha256":hex::encode([8;32]),
            "master_authorization_sha256":cec_core::pndr_swaps_s08_extension::EFFECT_MASTER_SHA256,
            "run_ordinal":3,"base_source_head":selected.source_head,"corrected_source_head":"2".repeat(40),
            "node":pin("new-node"),"driver":pin("new-driver"),"generator":pin("new-generator"),
            "node_sources_sha256":{
                "crates/cec-node/src/runtime.rs":hex::encode(Sha256::digest(include_bytes!("runtime.rs"))),
                "crates/cec-node/src/local_authorization.rs":hex::encode(Sha256::digest(include_bytes!("local_authorization.rs")))
            },
            "terminal_receipt":{"path":root.join("s08-operational-extension-run3-cold-start-stopped.json"),"sha256_hex":"6b634fa8618daee0842253927eec8f6ea2a4daaf2eafea3e5516f8627cb5eb78"},
            "build_metadata":pin("build")
        });
        let check = |value: Value, selection, clock| {
            let adoption: ExecutionAdoption =
                serde_json::from_value(value).map_err(|_| Code::WrongNetwork)?;
            check_execution_adoption(&adoption, &selected, root, selection, [8; 32], clock)
        };
        let selection = cec_api::id(S08_RUN3_SELECTION).unwrap();
        let clock = cec_api::id(S08_RUN3_CLOCK).unwrap();
        assert!(check(raw.clone(), selection, clock).is_ok());
        assert!(check(raw.clone(), [0; 32], clock).is_err());
        assert!(check(raw.clone(), selection, [0; 32]).is_err());
        for (key, value) in [
            ("run_ordinal", serde_json::json!(4)),
            ("base_source_head", serde_json::json!("3".repeat(40))),
            (
                "corrected_source_head",
                serde_json::json!(selected.source_head),
            ),
            (
                "master_authorization_sha256",
                serde_json::json!(hex::encode([0; 32])),
            ),
            ("clock_sha256", serde_json::json!(hex::encode([0; 32]))),
            ("permit_sha256", serde_json::json!(hex::encode([0; 32]))),
            ("node", pin("old-node")),
            ("generator", pin("old-generator")),
            ("node_sources_sha256", serde_json::json!({})),
        ] {
            let mut crossed = raw.clone();
            crossed[key] = value;
            assert!(check(crossed, selection, clock).is_err(), "{key}");
        }
        let mut missing = raw.clone();
        missing.as_object_mut().unwrap().remove("terminal_receipt");
        assert!(check(missing, selection, clock).is_err());
        let mut extra = raw;
        extra["new_clock"] = serde_json::json!(true);
        assert!(check(extra, selection, clock).is_err());
    }
    #[test]
    fn run3_execution_stopped_receipt_refuses_uncertainty_or_changed_checkpoint() {
        let root = Path::new(cec_core::pndr_swaps_s08_binding::RUN_ROOT);
        let pin = serde_json::json!({"path":"/isolated/evidence","sha256_hex":hex::encode([7;32])});
        let raw = serde_json::json!({
            "schema":"cec-swaps-s08-operational-run3-cold-start-stopped-v1","root":root,
            "base_selection_sha256":S08_RUN3_SELECTION,"clock_sha256":S08_RUN3_CLOCK,
            "run_ordinal":3,"normal_stop":true,"engines_started":false,"claim_query_started":false,
            "journal_file_images_unchanged":true,"checkpoint_height":4064,
            "checkpoint_block_hash_hex":"a3e681dcf70f993e368a93c3aa49d844e20c94f51772806ad7efba3b0672a831",
            "checkpoint_state_hash_hex":"6ea9f3a055e1e74cfd102ed7ef23233a82f289c2ec1817039cc3e5f6b889529e",
            "failure":pin,"cleanup":pin,"stopped_metadata":pin
        });
        let check = |v| {
            let receipt: ExecutionStoppedReceipt =
                serde_json::from_value(v).map_err(|_| Code::WrongNetwork)?;
            check_execution_stopped(&receipt, root)
        };
        assert!(check(raw.clone()).is_ok());
        for (key, value) in [
            ("normal_stop", serde_json::json!(false)),
            ("engines_started", serde_json::json!(true)),
            ("claim_query_started", serde_json::json!(true)),
            ("journal_file_images_unchanged", serde_json::json!(false)),
            ("checkpoint_height", serde_json::json!(4065)),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!(hex::encode([0; 32])),
            ),
        ] {
            let mut crossed = raw.clone();
            crossed[key] = value;
            assert!(check(crossed).is_err(), "{key}");
        }
    }
    #[test]
    fn operational_extension_file_pin_refuses_missing_changed_and_writable_metadata() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = std::env::temp_dir().join(format!(
            "cec-s08-pin-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("pin.json");
        let raw = b"{\"bound\":true}\n";
        let pin = ExtensionPin {
            path: path.clone(),
            sha256_hex: hex::encode(Sha256::digest(raw)),
        };
        assert!(check_pin(&pin, 128).is_err());
        fs::write(&path, raw).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(check_pin(&pin, 128).unwrap(), raw);
        let image = ExecutionImage::verified(&pin, 128, false).unwrap();
        assert!(image.check().is_ok());
        assert!(ExecutionImage::verified(&pin, 128, true).is_err());
        assert!(check_pin(&pin, 1).is_err());
        fs::write(&path, b"changed").unwrap();
        assert!(image.check().is_err());
        assert!(check_pin(&pin, 128).is_err());
        fs::write(&path, raw).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(check_pin(&pin, 128).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let alias = root.join("alias.json");
        symlink(&path, &alias).unwrap();
        assert!(
            check_pin(
                &ExtensionPin {
                    path: alias,
                    sha256_hex: pin.sha256_hex.clone()
                },
                128
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn guarded_settings_refuse_ambiguous_toml() {
        for raw in [
            "[rpc]\nladdr=\"a\"\nladdr=\"b\"",
            "[\"rpc\"]\nladdr=\"a\"",
            "x=\"\"\"\n[rpc]\nladdr=\"a\"\n\"\"\"",
            "rpc.laddr=\"a\"",
        ] {
            assert!(settings(raw.as_bytes()).is_err());
        }
        assert!(settings(b"[rpc]\nexperimental-disable-websocket = false\n").is_ok());
        assert!(
            settings(b"proxy_app = \"tcp://127.0.0.1:1\"\n[rpc]\nladdr = \"tcp://127.0.0.1:2\"\n")
                .is_ok()
        );
    }
    #[test]
    fn explicit_topology_requires_complete_distinct_routes_and_other_sources() {
        for count in [4, 9] {
            let nodes = (0..count)
                .map(|i| {
                    serde_json::json!({
                        "transport_peer_id":identity::Keypair::generate_ed25519().public().to_peer_id().to_string(),
                        "transport_address":format!("/ip4/127.0.0.1/tcp/{}",42000+i),
                        "engine_node_id":format!("{:040x}",i+1),
                        "engine_rpc":format!("127.0.0.1:{}",43000+i),
                    })
                })
                .collect::<Vec<_>>();
            let routes = nodes
                .iter()
                .map(|node| crate::runtime::Route {
                    peer_id: text(&node["transport_peer_id"]).unwrap().into(),
                    address: text(&node["transport_address"]).unwrap().into(),
                })
                .collect::<Vec<_>>();
            for own in [0, count - 1] {
                let sources = nodes
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != own)
                    .map(|(_, node)| crate::anchor_sync::peer_hint::Source {
                        node_id: text(&node["engine_node_id"]).unwrap().into(),
                        rpc: text(&node["engine_rpc"]).unwrap().parse().unwrap(),
                    })
                    .collect::<Vec<_>>();
                let check =
                    |routes: &[crate::runtime::Route],
                     sources: &[crate::anchor_sync::peer_hint::Source]| {
                        validate_topology_routes(routes, sources, &nodes, own, false, false)
                    };
                assert_eq!(check(&routes, &sources), Ok(()));
                assert_eq!(
                    validate_topology_routes(&routes, &sources, &nodes, own, true, true),
                    if count == 4 {
                        Ok(())
                    } else {
                        Err(Code::WrongNetwork)
                    }
                );
                assert_eq!(
                    check(&routes[..count - 1], &sources),
                    Err(Code::WrongNetwork)
                );
                assert_eq!(
                    check(&routes, &sources[..count - 2]),
                    Err(Code::WrongNetwork)
                );
                let mut wrong = routes.clone();
                wrong.push(routes[0].clone());
                assert_eq!(check(&wrong, &sources), Err(Code::WrongNetwork));
                wrong = routes.clone();
                wrong[1] = routes[0].clone();
                assert_eq!(check(&wrong, &sources), Err(Code::WrongNetwork));
                wrong = routes.clone();
                wrong[0].address = "/ip4/192.0.2.1/tcp/42000".into();
                assert_eq!(check(&wrong, &sources), Err(Code::WrongNetwork));
                let mut wrong = sources.clone();
                wrong.push(sources[0].clone());
                assert_eq!(check(&routes, &wrong), Err(Code::WrongNetwork));
                wrong = sources.clone();
                wrong[1] = sources[0].clone();
                assert_eq!(check(&routes, &wrong), Err(Code::WrongNetwork));
                wrong = sources.clone();
                wrong[0].node_id = text(&nodes[own]["engine_node_id"]).unwrap().into();
                assert_eq!(check(&routes, &wrong), Err(Code::WrongNetwork));
                wrong = sources.clone();
                wrong[0].rpc = "192.0.2.1:43000".parse().unwrap();
                assert_eq!(check(&routes, &wrong), Err(Code::WrongNetwork));
            }
        }
    }
    #[test]
    fn dpos_topology_requires_authenticated_single_member_and_exact_route() {
        let nodes = vec![serde_json::json!({
            "transport_peer_id": identity::Keypair::generate_ed25519().public().to_peer_id().to_string(),
            "transport_address": "/ip4/127.0.0.1/tcp/42000",
            "engine_node_id": "0000000000000000000000000000000000000001",
            "engine_rpc": "127.0.0.1:43000",
        })];
        let routes = vec![crate::runtime::Route {
            peer_id: text(&nodes[0]["transport_peer_id"]).unwrap().into(),
            address: text(&nodes[0]["transport_address"]).unwrap().into(),
        }];
        assert_eq!(
            validate_topology_routes(&routes, &[], &nodes, 0, true, false),
            Ok(())
        );
        for (routes, nodes, own, dpos) in [
            (&routes[..], &nodes[..], 0, false),
            (&routes[..], &nodes[..], 1, true),
            (&routes[..0], &nodes[..], 0, true),
            (&routes[..0], &nodes[..0], 0, true),
        ] {
            assert_eq!(
                validate_topology_routes(routes, &[], nodes, own, dpos, false),
                Err(Code::WrongNetwork)
            );
        }
        let mut wrong = routes.clone();
        wrong[0].address = "/ip4/192.0.2.1/tcp/42000".into();
        assert_eq!(
            validate_topology_routes(&wrong, &[], &nodes, 0, true, false),
            Err(Code::WrongNetwork)
        );
        for count in [2, 4, 9] {
            let wrong_count = vec![nodes[0].clone(); count];
            assert_eq!(
                validate_topology_routes(&routes, &[], &wrong_count, 0, true, false),
                Err(Code::WrongNetwork)
            );
        }
        let sources = [crate::anchor_sync::peer_hint::Source {
            node_id: text(&nodes[0]["engine_node_id"]).unwrap().into(),
            rpc: text(&nodes[0]["engine_rpc"]).unwrap().parse().unwrap(),
        }];
        assert_eq!(
            validate_topology_routes(&routes, &sources, &nodes, 0, true, false),
            Err(Code::WrongNetwork)
        );
    }
    #[test]
    fn explicit_engine_preflight_positive_and_external_transport_negatives() {
        for count in [4, 9] {
            let nodes = (0..count)
                .map(|i| {
                    serde_json::json!({
                        "engine_node_id":format!("{:040x}", i+1),
                        "abci_address":format!("127.0.0.1:{}",41000+i*3),
                        "engine_rpc":format!("127.0.0.1:{}",41001+i*3),
                        "engine_p2p_address":format!("127.0.0.1:{}",41002+i*3),
                    })
                })
                .collect::<Vec<_>>();
            let peers = nodes
                .iter()
                .skip(1)
                .map(|n| {
                    format!(
                        "{}@{}",
                        n["engine_node_id"].as_str().unwrap(),
                        n["engine_p2p_address"].as_str().unwrap()
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            let raw = format!(
                r#"proxy_app = "tcp://127.0.0.1:41000"
priv_validator_laddr = ""
[rpc]
laddr = "tcp://127.0.0.1:41001"
grpc_laddr = ""
pprof_laddr = ""
unsafe = false
cors_allowed_origins = []
[p2p]
laddr = "tcp://127.0.0.1:41002"
persistent_peers = "{peers}"
external_address = ""
seeds = ""
pex = false
seed_mode = false
[statesync]
enable = false
rpc_servers = ""
[instrumentation]
prometheus = false
prometheus_listen_addr = "127.0.0.1:0"
"#
            );
            assert_eq!(
                validate_engine_configuration(raw.as_bytes(), &nodes, 0),
                Ok(())
            );
            for (from, to) in [
                ("tcp://127.0.0.1:41001", "tcp://0.0.0.0:41001"),
                ("pex = false", "pex = true"),
                ("seed_mode = false", "seed_mode = true"),
                ("enable = false", "enable = true"),
                (
                    "rpc_servers = \"\"",
                    "rpc_servers = \"http://198.51.100.1:26657\"",
                ),
                ("seeds = \"\"", "seeds = \"external\""),
            ] {
                let wrong = raw.replace(from, to);
                assert_ne!(wrong, raw);
                assert_eq!(
                    validate_engine_configuration(wrong.as_bytes(), &nodes, 0),
                    Err(Code::WrongNetwork)
                );
            }
            let wrong = raw.replace(
                &peers,
                &peers.split(',').skip(1).collect::<Vec<_>>().join(","),
            );
            assert_eq!(
                validate_engine_configuration(wrong.as_bytes(), &nodes, 0),
                Err(Code::WrongNetwork)
            );
        }
    }
}
