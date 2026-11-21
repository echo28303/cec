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
    io::Read,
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
    if !supported_count {
        return Err(Code::WrongNetwork);
    }
    validate_selected_routes(routes, sources, nodes, own)
}

fn validate_selected_routes(
    routes: &[crate::runtime::Route],
    sources: &[crate::anchor_sync::peer_hint::Source],
    nodes: &[Value],
    own: usize,
) -> Result<()> {
    if own >= nodes.len() {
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

/// The current financial snapshot service has no live engine topology in its
/// permit. This public configuration check never opens a key or writer; startup
/// separately joins the actual opened signer and transport key before serving.
fn validate_current_snapshot_configuration(
    config: &Config,
    genesis: &ApplicationGenesis,
    manifest: &Value,
) -> Result<()> {
    let descriptor = genesis.ledger().descriptor();
    let retained = if descriptor.dpos_b10_retained_frontier_local() {
        Some(crate::b06_local::checked_retained_selection(
            config, genesis,
        )?)
    } else {
        None
    };
    let (run_root, authorization_schema, history_schema, members) =
        if let Some((root, _)) = &retained {
            use cec_core::pndr_dpos_b10_a6_binding as selected;
            (
                root.to_str().ok_or(Code::WrongProfile)?,
                selected::OWNER_FRONTIER_AUTHORIZATION_SCHEMA,
                selected::OWNER_FRONTIER_FINANCIAL_HISTORY_SCHEMA,
                cec_core::pndr_dpos_b10_p6_binding::MEMBERS,
            )
        } else if descriptor.dpos_b10_lifetime_local() {
            use cec_core::pndr_dpos_b10_p7_binding as selected;
            (
                selected::RUN_ROOT,
                selected::AUTHORIZATION_SCHEMA,
                "cec-dpos-b10-lifetime-financial-history-v1",
                selected::MEMBERS,
            )
        } else if descriptor.dpos_b10_integrated_local() {
            use cec_core::pndr_dpos_b10_p6_binding as selected;
            (
                selected::RUN_ROOT,
                selected::AUTHORIZATION_SCHEMA,
                "cec-dpos-b10-integrated-financial-history-v1",
                selected::MEMBERS,
            )
        } else {
            return Err(Code::WrongProfile);
        };
    let root = Path::new(run_root);
    let history = config
        .current_financial_history
        .as_ref()
        .ok_or(Code::WrongProfile)?;
    if let Some((root, maximum)) = &retained {
        history.check_retained_selection(root, *maximum)?;
    } else {
        history.check_selection(run_root, history_schema)?;
    }
    cec_api::id(&history.independent_pin_sha256_hex)?;
    if !descriptor.dpos_b10_unified_local()
        || !descriptor.network_admission_allowed()
        || descriptor.members().len() != members
        || manifest["schema_version"] != authorization_schema
        || manifest["run_root"].as_str() != root.to_str()
        || config.current_financial_history.is_none()
        || config.dpos_b04_financial_history.is_some()
        || config.dpos_b06_financial_history.is_some()
        || config.dpos_b07_local_service
        || config.dpos_b08_local_service
        || config.dpos_operational_entry
        || genesis.operational_extension().is_some()
        || config.private_api_unix.is_some()
        || config.engine_genesis != root.join("engine/config/genesis.json")
        || config.profile_dir != root.join("proof-profile")
        || config.pndr_local_authorization.as_deref()
            != Some(root.join("authorization.json").as_path())
        || cec_api::id(&config.engine_genesis_sha256_hex)? != genesis.engine_sha256()
        || cec_api::id(&config.config_hash_hex)? != genesis.ledger().context().config
    {
        return Err(Code::WrongProfile);
    }
    let own = (0..descriptor.members().len())
        .find(|index| config.identity == root.join(format!("writer-v{index}")))
        .ok_or(Code::WrongProfile)?;
    if config.database != root.join(format!("db-v{own}"))
        || config.transport_key != root.join(format!("genesis-signing/transport-key-{own}.request"))
        || config.metrics_token != root.join(format!("metrics-v{own}.token"))
        || config.anchor_sync.guard_directory != root.join(format!("guard-v{own}"))
    {
        return Err(Code::WrongProfile);
    }
    let nodes = manifest["nodes"].as_array().ok_or(Code::WrongNetwork)?;
    let api_address = config.api_address.to_string();
    if nodes.is_empty()
        || nodes.len() > members
        || nodes
            .iter()
            .filter(|node| node["api_address"].as_str() == Some(api_address.as_str()))
            .count()
            != 1
        || [config.api_address, config.abci_address, config.engine_rpc]
            .iter()
            .any(|address| !address.ip().is_loopback() || address.port() == 0)
    {
        return Err(Code::WrongNetwork);
    }
    let mut routes = BTreeMap::new();
    let mut route_addresses = BTreeSet::new();
    for route in &config.routes {
        let peer = route
            .peer_id
            .parse::<libp2p::PeerId>()
            .map_err(|_| Code::WrongNetwork)?;
        let address = route
            .address
            .parse::<libp2p::Multiaddr>()
            .map_err(|_| Code::WrongNetwork)?;
        let mut protocols = address.iter();
        let loopback = match protocols.next() {
            Some(libp2p::multiaddr::Protocol::Ip4(ip)) => ip.is_loopback(),
            Some(libp2p::multiaddr::Protocol::Ip6(ip)) => ip.is_loopback(),
            _ => false,
        };
        if !loopback
            || !matches!(protocols.next(), Some(libp2p::multiaddr::Protocol::Tcp(port)) if port != 0)
            || protocols.next().is_some()
        {
            return Err(Code::WrongNetwork);
        }
        drop(protocols);
        if !route_addresses.insert(address.clone()) || routes.insert(peer, address).is_some() {
            return Err(Code::WrongNetwork);
        }
    }
    if routes.keys().copied().collect::<BTreeSet<_>>()
        != descriptor
            .members()
            .iter()
            .map(|member| member.transport_peer_id)
            .collect()
        || !config.anchor_sync.sources.is_empty()
    {
        return Err(Code::WrongNetwork);
    }
    // No source node IDs are present in this API-only permit. Keep the own
    // engine ID's ordinary diagnostic grammar, but obtain current authority
    // exclusively from the independently pinned signed history.
    crate::anchor_sync::peer_hint::validate_sources(
        &config.anchor_sync.sources,
        &config.engine_node_id,
        config.engine_rpc,
    )?;
    Ok(())
}

const A7_NODE_REVISION_ENV: &str = "CEC_A7_NODE_REVISION_SHA256";
const A8_NODE_REVISION_ENV: &str = "CEC_A8_NODE_REVISION_SHA256";
const S02_NODE_REVISION_ENV: &str = "CEC_S02_NODE_REVISION_SHA256";

fn retained_live_node_role_revision(
    root: &Path,
    selection_sha256: &str,
    original_authorization: cec_core::Id,
    original_node: &str,
    schema: &str,
) -> Result<String> {
    use rustix::fs::{Mode, OFlags, open, openat};

    const MAX_RECORD: u64 = 4096;
    const FIELDS: &[&str] = &[
        "schema_version",
        "run_root",
        "original_authorization_sha256_hex",
        "original_node_sha256_hex",
        "node_sha256_hex",
        "source_commit",
        "build_id",
        "source_delta_sha256_hex",
    ];

    let pin = cec_api::id(selection_sha256)?;
    let owner = rustix::process::geteuid().as_raw();
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let directory =
        open(root, flags | OFlags::DIRECTORY, Mode::empty()).map_err(|_| Code::WrongNetwork)?;
    let revisions = fs::File::from(
        openat(
            &directory,
            "role-revisions",
            flags | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .map_err(|_| Code::WrongNetwork)?,
    );
    let metadata = revisions.metadata().map_err(|_| Code::WrongNetwork)?;
    if metadata.uid() != owner || metadata.mode() & 0o7777 != 0o700 {
        return Err(Code::WrongNetwork);
    }
    let record = fs::File::from(
        openat(
            &revisions,
            format!("{selection_sha256}.json").as_str(),
            flags | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| Code::WrongNetwork)?,
    );
    let metadata = record.metadata().map_err(|_| Code::WrongNetwork)?;
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.mode() & 0o7777 != 0o600
        || metadata.len() == 0
        || metadata.len() > MAX_RECORD
    {
        return Err(Code::WrongNetwork);
    }
    let mut raw = Vec::with_capacity(metadata.len() as usize);
    record
        .take(MAX_RECORD + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Code::WrongNetwork)?;
    if <cec_core::Id>::from(Sha256::digest(&raw)) != pin {
        return Err(Code::WrongNetwork);
    }
    let value = cec_core::cj::parse(&raw, MAX_RECORD as usize).map_err(|_| Code::WrongNetwork)?;
    let record = cec_core::cj::exact_fields(&value, FIELDS).map_err(|_| Code::WrongNetwork)?;
    let new_node = text(&record["node_sha256_hex"])?;
    let source = text(&record["source_commit"])?;
    if record["schema_version"] != schema
        || Some(text(&record["run_root"])?) != root.to_str()
        || cec_api::id(text(&record["original_authorization_sha256_hex"])?)?
            != original_authorization
        || text(&record["original_node_sha256_hex"])? != original_node
        || new_node == original_node
        || cec_api::id(new_node)? == [0; 32]
        || source.len() != 40
        || !source
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || cec_api::id(text(&record["build_id"])?)? == [0; 32]
        || cec_api::id(text(&record["source_delta_sha256_hex"])?)? == [0; 32]
    {
        return Err(Code::WrongNetwork);
    }
    Ok(new_node.to_owned())
}

pub(crate) fn validate_configuration(config: &Config, genesis: &ApplicationGenesis) -> Result<()> {
    let descriptor = genesis.ledger().descriptor();
    let permit = descriptor
        .local_pndr_authorization()
        .ok_or(Code::FastPathDisabled)?;
    let manifest = permit.manifest();
    let retained_live = descriptor.dpos_b10_retained_live_local();
    let membership = descriptor.dpos_b10_live_membership_local();
    let a7_revision = std::env::var_os(A7_NODE_REVISION_ENV);
    let a8_revision = std::env::var_os(A8_NODE_REVISION_ENV);
    let s02_revision = std::env::var_os(S02_NODE_REVISION_ENV);
    if a7_revision.is_some() && !descriptor.dpos_b10_a7_live_local()
        || a8_revision.is_some() && !descriptor.dpos_b10_a8_live_local()
        || s02_revision.is_some() && !descriptor.dpos_s02_candidate()
    {
        return Err(Code::WrongProfile);
    }
    let node_revision = a7_revision.or(a8_revision).or(s02_revision);
    let (revision_schema, revision_prefix) = if descriptor.dpos_s02_candidate() {
        ("cec-dpos-s02-node-role-revision-v1", "node-s02")
    } else if membership {
        ("cec-dpos-b10-a8-node-role-revision-v1", "node-a8")
    } else {
        ("cec-dpos-b10-a7-node-role-revision-v1", "node-a7")
    };
    if !retained_live
        && (descriptor.dpos_b10_unified_local() || config.current_financial_history.is_some())
    {
        return validate_current_snapshot_configuration(config, genesis, manifest);
    }
    let nodes = manifest["nodes"].as_array().ok_or(Code::WrongNetwork)?;
    let b06_snapshot = config.selected_financial_history()?.is_some();
    if config.dpos_b06_financial_history.is_some() && !descriptor.dpos_b06_local()
        || config.dpos_b04_financial_history.is_some() && !descriptor.dpos_b04_local()
    {
        return Err(Code::WrongProfile);
    }
    let own = nodes
        .iter()
        .position(|n| n["engine_node_id"] == config.engine_node_id)
        .ok_or(Code::WrongNetwork)?;
    if retained_live {
        use cec_core::pndr_dpos_b10_a8_binding as a8;
        let selected = permit.retained_live().ok_or(Code::WrongProfile)?;
        selected.check_clock().map_err(crate::error::ledger)?;
        let root = Path::new(text(&manifest["run_root"])?);
        let owner = if membership {
            root.join(a8::role_home(own).ok_or(Code::WrongProfile)?)
        } else {
            root.join(format!("v{own}"))
        };
        let writer = if membership && own > a8::FINANCIAL_SLOT {
            root.join(a8::role_home(a8::FINANCIAL_SLOT).ok_or(Code::WrongProfile)?)
        } else {
            owner.clone()
        };
        if config.engine_genesis != owner.join("engine/config/genesis.json")
            || config.database != writer.join("writer/db")
            || config.identity != writer.join("writer/identity")
            || config.transport_key != owner.join("transport.key")
            || config.metrics_token != owner.join("metrics.token")
            || config.profile_dir != root.join("profile")
            || config.native_observer != root.join("bin/helper")
            || config.anchor_sync.guard_directory != owner.join("guard")
            || config.pndr_local_authorization.as_deref()
                != Some(root.join("authorization.json").as_path())
            || config.private_api_unix.is_some()
            || config.dpos_operational_entry
            || config.dpos_b07_local_service
            || config.dpos_b08_local_service
            || b06_snapshot
        {
            return Err(Code::WrongProfile);
        }
        let metadata = fs::symlink_metadata(root).map_err(|_| Code::WrongNetwork)?;
        if !metadata.is_dir()
            || metadata.uid() != rustix::process::geteuid().as_raw()
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(Code::WrongNetwork);
        }
        let (min_bytes, min_inodes) = selected.resource_floor();
        let disk = rustix::fs::statvfs(root).map_err(|_| Code::StorageFailure)?;
        if disk
            .f_bavail
            .checked_mul(disk.f_frsize)
            .ok_or(Code::StorageFailure)?
            < min_bytes
            || disk.f_favail < min_inodes
        {
            return Err(Code::CapacityExhausted);
        }
        let original_node = text(&manifest["native_artifacts"]["node_sha256_hex"])?;
        let revision = node_revision
            .as_ref()
            .map(|digest| {
                retained_live_node_role_revision(
                    root,
                    digest.to_str().ok_or(Code::WrongNetwork)?,
                    permit
                        .retained_owner_frontier_authorization()
                        .ok_or(Code::WrongProfile)?,
                    original_node,
                    revision_schema,
                )
            })
            .transpose()?;
        let selected_node = root.join(match &revision {
            Some(digest) => format!("bin/{revision_prefix}-{digest}"),
            None => "bin/node".into(),
        });
        let current = fs::metadata("/proc/self/exe").map_err(|_| Code::WrongNetwork)?;
        let metadata = fs::symlink_metadata(&selected_node).map_err(|_| Code::WrongNetwork)?;
        if !metadata.is_file()
            || metadata.mode() & 0o222 != 0
            || (revision.is_some()
                && (metadata.mode() & 0o7777 != 0o500
                    || metadata.uid() != rustix::process::geteuid().as_raw()))
            || metadata.dev() != current.dev()
            || metadata.ino() != current.ino()
            || selected_node
                .canonicalize()
                .map_err(|_| Code::WrongNetwork)?
                != selected_node
        {
            return Err(Code::WrongNetwork);
        }
        if crate::health::executable_hash()? != revision.as_deref().unwrap_or(original_node) {
            return Err(Code::WrongNetwork);
        }
    }
    if descriptor.dpos_b08_local() || descriptor.dpos_b07_local() {
        let root = Path::new(if descriptor.dpos_b08_local() {
            cec_core::pndr_dpos_b08_binding::RUN_ROOT
        } else {
            cec_core::pndr_dpos_b07_binding::RUN_ROOT
        });
        let owner = root.join(format!("v{own}"));
        if (if descriptor.dpos_b08_local() {
            !config.dpos_b08_local_service || config.dpos_b07_local_service
        } else {
            !config.dpos_b07_local_service || config.dpos_b08_local_service
        }) || config.selected_financial_history()?.is_some()
            || config.engine_genesis != owner.join("engine/config/genesis.json")
            || config.database != owner.join("writer/db")
            || config.identity != owner.join("writer/identity")
            || config.transport_key != owner.join("transport.key")
            || config.metrics_token != owner.join("metrics.token")
            || config.profile_dir != root.join("profile")
            || config.native_observer != root.join("bin/helper")
            || config.anchor_sync.guard_directory != owner.join("guard")
            || config.pndr_local_authorization.as_deref()
                != Some(root.join("authorization.json").as_path())
            || config.private_api_unix.is_some()
        {
            return Err(Code::WrongProfile);
        }
    }
    if descriptor.dpos_b04_local()
        || descriptor.dpos_b06_local()
        || descriptor.dpos_s06_local()
        || descriptor.swaps_local()
    {
        let binding = if descriptor.dpos_b04_local() {
            cec_core::pndr_dpos_b04_binding::verify(&manifest["pndr_binding"])
        } else if descriptor.dpos_b06_local() {
            cec_core::pndr_dpos_b06_binding::verify(&manifest["pndr_binding"])
        } else if descriptor.swaps_s08_local() {
            cec_core::pndr_swaps_s08_binding::verify(&manifest["pndr_binding"])
        } else if descriptor.swaps_s18_local() {
            cec_core::pndr_swaps_s18_binding::verify(&manifest["pndr_binding"])
        } else if descriptor.swaps_s09_local() {
            cec_core::pndr_swaps_s09_binding::verify(&manifest["pndr_binding"])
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
            || if b06_snapshot {
                config.database.as_os_str()
                    != native
                        .join(format!("cec-certificates/db-{own}"))
                        .as_os_str()
                    || config.identity.as_os_str()
                        != native
                            .join(format!("cec-certificates/identity-{own}"))
                            .as_os_str()
                    || config.transport_key.as_os_str()
                        != native
                            .join(format!("validators/v{own}/transport-key"))
                            .as_os_str()
                    || config.metrics_token.as_os_str()
                        != native
                            .join(format!("validators/v{own}/metrics-token"))
                            .as_os_str()
            } else {
                !config.database.starts_with(native.join("validators"))
                    || !config.identity.starts_with(native.join("validators"))
                    || !config.transport_key.starts_with(native.join("validators"))
            }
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
    // The own address is the listener; remote addresses pass through the exact
    // test-owned byte relays admitted in this B07 permit. Relays grant no votes.
    let mut route_nodes = nodes.clone();
    if descriptor.dpos_b08_local() || descriptor.dpos_b07_local() {
        for (index, route_node) in route_nodes.iter_mut().enumerate() {
            if index != own {
                let endpoint: std::net::SocketAddr = text(&route_node["financial_proxy_address"])?
                    .parse()
                    .map_err(|_| Code::WrongNetwork)?;
                route_node["transport_address"] = serde_json::json!(match endpoint.ip() {
                    std::net::IpAddr::V4(ip) => format!("/ip4/{ip}/tcp/{}", endpoint.port()),
                    std::net::IpAddr::V6(ip) => format!("/ip6/{ip}/tcp/{}", endpoint.port()),
                });
            }
        }
    }
    if membership {
        validate_selected_routes(
            &config.routes,
            &config.anchor_sync.sources,
            &route_nodes,
            own,
        )?;
    } else {
        validate_topology_routes(
            &config.routes,
            &config.anchor_sync.sources,
            &route_nodes,
            own,
            descriptor.dpos_enabled(),
            descriptor.dpos_reward_only() || descriptor.dpos_native_financial(),
        )?;
    }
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
        if b06_snapshot {
            // This exact retained configuration selects signed history, not a
            // live Comet process. Its bytes and paths remain independently pinned.
            let expected: &[u8] = if descriptor.dpos_b04_local() {
                b"B04 finite signed offline history; cadence_ms=12000; epoch_blocks=5\n"
            } else {
                b"B06-F1 finite signed offline history; cadence_ms=12000; epoch_blocks=5\n"
            };
            if raw != expected {
                return Err(Code::WrongNetwork);
            }
        } else {
            validate_engine_configuration(&raw, nodes, index)?;
            if retained_live {
                let settings = settings(&raw)?;
                let interval = cec_core::pndr_dpos_b10_a7_binding::BLOCK_INTERVAL_MS;
                if settings.get(&("consensus".into(), "timeout_commit".into()))
                    != Some(&format!("\"{interval}ms\""))
                    || settings
                        .get(&("consensus".into(), "skip_timeout_commit".into()))
                        .map(String::as_str)
                        != Some("false")
                {
                    return Err(Code::WrongNetwork);
                }
            }
        }
    }
    Ok(())
}

const S08_EXTENSION_ENV: &str = "CEC_SWAPS_S08_OPERATIONAL_EXTENSION";
const S08_EXTENSION_SELECTION_ENV: &str = "CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION";
const S08_EXTENSION_CLOCK_ENV: &str = "CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK";
const S08_EXTENSION_DECISION: &str =
    "0f4c532d8615eea6af51e1f548c61afda415a5b58e4d3ed2f5e3538d5fb73bc8";
#[derive(Clone, serde::Deserialize)]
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
fn operational_master_evidence(
    root: &Path,
    ordinal: u8,
    master_authorization_sha256: cec_core::Id,
) -> Result<ExtensionPin> {
    let file = match ordinal {
        5 => "s08-five-additional-runs-owner-decision.json",
        6..=10 => "s08-five-further-runs-owner-decision.json",
        11 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24 => {
            cec_core::pndr_swaps_s08_extension::CONTACT_MASTER_FILE
        }
        _ => return Err(Code::WrongNetwork),
    };
    Ok(ExtensionPin {
        path: root.join(file),
        sha256_hex: hex::encode(master_authorization_sha256),
    })
}
/// The successor changes execution time/artifacts, never the original financial
/// amendment or its one-use recovery lineage. This constructor is also exercised
/// offline against the selected metadata without opening any native writer.
fn operational_successor_evidence(
    root: &Path,
    paths: &cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths,
    selected: &ExtensionSelection,
    roles: &Value,
) -> Result<Vec<ExtensionPin>> {
    use cec_core::pndr_swaps_s08_extension as extension;
    if !matches!(
        paths.ordinal,
        12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24
    ) {
        return Ok(Vec::new());
    }
    if selected.schema != "cec-swaps-s08-operational-extension-selection-v1"
        || selected.root != root
        || selected.owner_decision_sha256 != S08_EXTENSION_DECISION
        || selected.permit.path != root.join(paths.permit_file())
        || selected.roles.path != root.join(&paths.roles)
        || selected.source_head.len() != 40
        || !selected
            .source_head
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || selected.node.sha256_hex
            == "7b4defd87896cc569b8e7066111670617129c5b24616c9082a0c5ff09488411e"
    {
        return Err(Code::WrongNetwork);
    }
    for (name, pin) in [("node", &selected.node), ("generator", &selected.generator)] {
        if roles[name]["path"].as_str() != pin.path.to_str()
            || roles[name]["sha256_hex"] != pin.sha256_hex
        {
            return Err(Code::WrongNetwork);
        }
    }
    let obs6 = paths.ordinal == 24;
    let obs5 = paths.ordinal == 23;
    let obs3 = paths.ordinal == 22;
    let obs2 = paths.ordinal == 21;
    let ns8_r1 = paths.ordinal == 20;
    let ns8 = paths.ordinal == 19;
    let ns7 = paths.ordinal == 18;
    let ns6 = paths.ordinal == 17;
    let ns5 = paths.ordinal == 16;
    let ns4 = paths.ordinal == 15;
    let ns3 = paths.ordinal == 14;
    let ns2 = paths.ordinal == 13;
    let mut pins = [
        (
            if obs6 {
                "s08-operational-extension-started-r26.json"
            } else if obs5 {
                "s08-operational-extension-started-r25.json"
            } else if obs3 {
                "s08-operational-extension-started-r24.json"
            } else if obs2 {
                "s08-operational-extension-started-r23.json"
            } else if ns8_r1 {
                "s08-operational-extension-started-r22.json"
            } else if ns8 {
                "s08-operational-extension-started-r21.json"
            } else if ns7 {
                "s08-operational-extension-started-r20.json"
            } else if ns6 {
                "s08-operational-extension-started-r19.json"
            } else if ns5 {
                "s08-operational-extension-started-r18.json"
            } else if ns4 {
                "s08-operational-extension-started-r17.json"
            } else if ns3 {
                "s08-operational-extension-started-r16.json"
            } else if ns2 {
                "s08-operational-extension-started-r15.json"
            } else {
                "s08-operational-extension-started-r14.json"
            },
            if obs6 {
                extension::CONTACT_OBS6_PREDECESSOR_CLOCK_SHA256
            } else if obs5 {
                extension::CONTACT_OBS5_PREDECESSOR_CLOCK_SHA256
            } else if obs3 {
                extension::CONTACT_OBS3_PREDECESSOR_CLOCK_SHA256
            } else if obs2 {
                extension::CONTACT_OBS2_PREDECESSOR_CLOCK_SHA256
            } else if ns8_r1 {
                extension::CONTACT_NS8_R1_PREDECESSOR_CLOCK_SHA256
            } else if ns8 {
                extension::CONTACT_NS8_PREDECESSOR_CLOCK_SHA256
            } else if ns7 {
                extension::CONTACT_NS7_PREDECESSOR_CLOCK_SHA256
            } else if ns6 {
                extension::CONTACT_NS6_PREDECESSOR_CLOCK_SHA256
            } else if ns5 {
                extension::CONTACT_NS5_PREDECESSOR_CLOCK_SHA256
            } else if ns4 {
                extension::CONTACT_NS4_PREDECESSOR_CLOCK_SHA256
            } else if ns3 {
                extension::CONTACT_NS3_FAILED_CLOCK_SHA256
            } else if ns2 {
                extension::CONTACT_NS2_FAILED_CLOCK_SHA256
            } else {
                extension::CONTACT_FAILED_CLOCK_SHA256
            },
        ),
        (
            if obs6 {
                "s08-operational-extension-selection-r26-checked.json"
            } else if obs5 {
                "s08-operational-extension-selection-r25-checked.json"
            } else if obs3 {
                "s08-operational-extension-selection-r24-checked.json"
            } else if obs2 {
                "s08-operational-extension-selection-r23-checked.json"
            } else if ns8_r1 {
                "s08-operational-extension-selection-r22-checked.json"
            } else if ns8 {
                "s08-operational-extension-selection-r21-checked.json"
            } else if ns7 {
                "s08-operational-extension-selection-r20-checked.json"
            } else if ns6 {
                "s08-operational-extension-selection-r19-checked.json"
            } else if ns5 {
                "s08-operational-extension-selection-r18-checked.json"
            } else if ns4 {
                "s08-operational-extension-selection-r17-ready.json"
            } else if ns3 {
                "s08-operational-extension-selection-r16.json"
            } else if ns2 {
                "s08-operational-extension-selection-r15-store-corrected.json"
            } else {
                "s08-operational-extension-selection-r14.json"
            },
            if obs6 {
                extension::CONTACT_OBS6_PREDECESSOR_SELECTION_SHA256
            } else if obs5 {
                extension::CONTACT_OBS5_PREDECESSOR_SELECTION_SHA256
            } else if obs3 {
                extension::CONTACT_OBS3_PREDECESSOR_SELECTION_SHA256
            } else if obs2 {
                extension::CONTACT_OBS2_PREDECESSOR_SELECTION_SHA256
            } else if ns8_r1 {
                extension::CONTACT_NS8_R1_PREDECESSOR_SELECTION_SHA256
            } else if ns8 {
                extension::CONTACT_NS8_PREDECESSOR_SELECTION_SHA256
            } else if ns7 {
                extension::CONTACT_NS7_PREDECESSOR_SELECTION_SHA256
            } else if ns6 {
                extension::CONTACT_NS6_PREDECESSOR_SELECTION_SHA256
            } else if ns5 {
                extension::CONTACT_NS5_PREDECESSOR_SELECTION_SHA256
            } else if ns4 {
                extension::CONTACT_NS4_PREDECESSOR_SELECTION_SHA256
            } else if ns3 {
                extension::CONTACT_NS3_FAILED_SELECTION_SHA256
            } else if ns2 {
                extension::CONTACT_NS2_FAILED_SELECTION_SHA256
            } else {
                extension::CONTACT_FAILED_SELECTION_SHA256
            },
        ),
        (
            if obs6 {
                extension::CONTACT_OBS6_PREDECESSOR_CLEANUP_FILE
            } else if obs5 {
                extension::CONTACT_OBS5_PREDECESSOR_CLEANUP_FILE
            } else if obs3 {
                extension::CONTACT_OBS3_PREDECESSOR_CLEANUP_FILE
            } else if obs2 {
                extension::CONTACT_OBS2_PREDECESSOR_CLEANUP_FILE
            } else if ns8_r1 {
                extension::CONTACT_NS8_R1_PREDECESSOR_CLEANUP_FILE
            } else if ns8 {
                extension::CONTACT_NS8_PREDECESSOR_CLEANUP_FILE
            } else if ns7 {
                extension::CONTACT_NS7_PREDECESSOR_CLEANUP_FILE
            } else if ns6 {
                extension::CONTACT_NS6_PREDECESSOR_CLEANUP_FILE
            } else if ns5 {
                extension::CONTACT_NS5_PREDECESSOR_CLEANUP_FILE
            } else if ns4 {
                extension::CONTACT_NS4_PREDECESSOR_CLEANUP_FILE
            } else if ns3 {
                extension::CONTACT_NS3_FAILED_CLEANUP_FILE
            } else if ns2 {
                extension::CONTACT_NS2_FAILED_CLEANUP_FILE
            } else {
                "cleanup-1794496015748363570.json"
            },
            if obs6 {
                extension::CONTACT_OBS6_PREDECESSOR_CLEANUP_SHA256
            } else if obs5 {
                extension::CONTACT_OBS5_PREDECESSOR_CLEANUP_SHA256
            } else if obs3 {
                extension::CONTACT_OBS3_PREDECESSOR_CLEANUP_SHA256
            } else if obs2 {
                extension::CONTACT_OBS2_PREDECESSOR_CLEANUP_SHA256
            } else if ns8_r1 {
                extension::CONTACT_NS8_R1_PREDECESSOR_CLEANUP_SHA256
            } else if ns8 {
                extension::CONTACT_NS8_PREDECESSOR_CLEANUP_SHA256
            } else if ns7 {
                extension::CONTACT_NS7_PREDECESSOR_CLEANUP_SHA256
            } else if ns6 {
                extension::CONTACT_NS6_PREDECESSOR_CLEANUP_SHA256
            } else if ns5 {
                extension::CONTACT_NS5_PREDECESSOR_CLEANUP_SHA256
            } else if ns4 {
                extension::CONTACT_NS4_PREDECESSOR_CLEANUP_SHA256
            } else if ns3 {
                extension::CONTACT_NS3_FAILED_CLEANUP_SHA256
            } else if ns2 {
                extension::CONTACT_NS2_FAILED_CLEANUP_SHA256
            } else {
                extension::CONTACT_FAILED_CLEANUP_SHA256
            },
        ),
        (
            "s08-original-transfer-preparation-r14.json",
            extension::CONTACT_PREPARATION_RECEIPT_SHA256,
        ),
        (
            if obs6 {
                extension::CONTACT_OBS6_TIME_OWNER_FILE
            } else if obs5 {
                extension::CONTACT_OBS5_TIME_OWNER_FILE
            } else if obs3 {
                extension::CONTACT_OBS3_TIME_OWNER_FILE
            } else if obs2 {
                extension::CONTACT_OBS2_TIME_OWNER_FILE
            } else if ns8_r1 {
                extension::CONTACT_NS8_R1_TIME_OWNER_FILE
            } else if ns8 {
                extension::CONTACT_NS8_TIME_OWNER_FILE
            } else if ns7 {
                extension::CONTACT_NS7_TIME_OWNER_FILE
            } else if ns6 {
                extension::CONTACT_NS6_TIME_OWNER_FILE
            } else if ns5 {
                extension::CONTACT_NS5_TIME_OWNER_FILE
            } else if ns4 {
                extension::CONTACT_NS4_TIME_OWNER_FILE
            } else if ns3 {
                extension::CONTACT_NS3_TIME_OWNER_FILE
            } else if ns2 {
                extension::CONTACT_NS2_TIME_OWNER_FILE
            } else {
                extension::CONTACT_SUCCESSOR_TIME_OWNER_FILE
            },
            if obs6 {
                extension::CONTACT_OBS6_TIME_OWNER_SHA256
            } else if obs5 {
                extension::CONTACT_OBS5_TIME_OWNER_SHA256
            } else if obs3 {
                extension::CONTACT_OBS3_TIME_OWNER_SHA256
            } else if obs2 {
                extension::CONTACT_OBS2_TIME_OWNER_SHA256
            } else if ns8_r1 {
                extension::CONTACT_NS8_R1_TIME_OWNER_SHA256
            } else if ns8 {
                extension::CONTACT_NS8_TIME_OWNER_SHA256
            } else if ns7 {
                extension::CONTACT_NS7_TIME_OWNER_SHA256
            } else if ns6 {
                extension::CONTACT_NS6_TIME_OWNER_SHA256
            } else if ns5 {
                extension::CONTACT_NS5_TIME_OWNER_SHA256
            } else if ns4 {
                extension::CONTACT_NS4_TIME_OWNER_SHA256
            } else if ns3 {
                extension::CONTACT_NS3_TIME_OWNER_SHA256
            } else if ns2 {
                extension::CONTACT_NS2_TIME_OWNER_SHA256
            } else {
                extension::CONTACT_SUCCESSOR_TIME_OWNER_SHA256
            },
        ),
        (
            extension::CONTACT_MASTER_FILE,
            extension::CONTACT_MASTER_SHA256,
        ),
    ]
    .into_iter()
    .map(|(name, digest)| ExtensionPin {
        path: root.join(name),
        sha256_hex: digest.to_owned(),
    })
    .collect::<Vec<_>>();
    if paths.is_store_corrected() {
        if selected.node.sha256_hex == extension::STORE_CORRECTION_FAILED_NODE_SHA256 {
            return Err(Code::WrongNetwork);
        }
        pins.extend(
            [
                (
                    extension::STORE_CORRECTION_AUTHORITY_FILE,
                    extension::STORE_CORRECTION_AUTHORITY_SHA256,
                ),
                (
                    "s08-operational-extension-started-r15.json",
                    extension::STORE_CORRECTION_CLOCK_SHA256,
                ),
                (
                    "s08-operational-extension-selection-r15.json",
                    extension::STORE_CORRECTION_ORIGINAL_SELECTION_SHA256,
                ),
                (
                    extension::STORE_CORRECTION_CLEANUP_FILE,
                    extension::STORE_CORRECTION_CLEANUP_SHA256,
                ),
            ]
            .into_iter()
            .map(|(name, digest)| ExtensionPin {
                path: root.join(name),
                sha256_hex: digest.to_owned(),
            }),
        );
    }
    for pin in &pins {
        check_pin(pin, 131072)?;
    }
    Ok(pins)
}
/// Pure checked DATA attachment. No journal activation or live authority here.
pub(crate) fn attach_selected_extension(
    config: &Config,
    genesis: ApplicationGenesis,
) -> Result<ApplicationGenesis> {
    if std::env::var_os("CEC_SWAPS_S08_OPERATIONAL_EXECUTION_ADOPTION").is_some() {
        return Err(Code::WrongNetwork);
    }
    if std::env::var_os(S08_EXTENSION_ENV).is_none() {
        if std::env::var_os(S08_EXTENSION_SELECTION_ENV).is_some()
            || std::env::var_os(S08_EXTENSION_CLOCK_ENV).is_some()
        {
            return Err(Code::WrongNetwork);
        }
        return Ok(genesis);
    }
    let root = extension_root(config)?;
    let paths = cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::selected()
        .map_err(|_| Code::WrongNetwork)?;
    let path = root.join(paths.permit_file());
    selected_path(S08_EXTENSION_ENV, &path)?;
    let raw = super::runtime::private(&path, 131072)?;
    let extension = cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension::verify(&raw)
        .map_err(|_| Code::WrongNetwork)?;
    let genesis = genesis
        .with_operational_extension(extension.clone())
        .map_err(|_| Code::WrongNetwork)?;
    if !matches!(
        paths.ordinal,
        10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24
    ) {
        return Ok(genesis);
    }
    if !extension.is_tail_successor() {
        return Err(Code::WrongNetwork);
    }
    // Original genesis admission above keeps its enrolled observer. The live
    // tail reader is independently selected and pinned only after that check.
    let selection_raw = super::runtime::private(&root.join(&paths.selection), 1048576)?;
    let selected: ExtensionSelection =
        serde_json::from_slice(&selection_raw).map_err(|_| Code::WrongNetwork)?;
    if selected.schema != "cec-swaps-s08-operational-extension-selection-v1"
        || selected.root != root
        || selected.owner_decision_sha256 != S08_EXTENSION_DECISION
        || selected.permit.path != path
        || check_pin(&selected.permit, 131072)? != raw
    {
        return Err(Code::WrongNetwork);
    }
    let roles: Value = serde_json::from_slice(&check_pin(&selected.roles, 1048576)?)
        .map_err(|_| Code::WrongNetwork)?;
    let helper: ExtensionPin =
        serde_json::from_value(roles["helper"].clone()).map_err(|_| Code::WrongNetwork)?;
    let build: ExtensionPin =
        serde_json::from_value(roles["_build_metadata"]["native_observer_build"].clone())
            .map_err(|_| Code::WrongNetwork)?;
    let compiled = cec_ledger::native_verifier::swaps_s08_tail_build_lock();
    let lock: Value = serde_json::from_slice(compiled).map_err(|_| Code::WrongNetwork)?;
    if build.path != root.join("s08-native-observer-tail-build.json")
        || check_pin(&build, 262144)? != compiled
        || lock["binary_sha256"] != helper.sha256_hex
        || helper.path.canonicalize().map_err(|_| Code::WrongNetwork)? != helper.path
    {
        return Err(Code::WrongNetwork);
    }
    let metadata = fs::symlink_metadata(&helper.path).map_err(|_| Code::WrongNetwork)?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.mode() & 0o222 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(Code::WrongNetwork);
    }
    genesis
        .with_swaps_s08_tail_observer(
            &helper.path,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            std::time::Instant::now() + cec_abci::cli::PUBLIC_NATIVE_WAIT,
        )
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
}
impl OperationalLaunch {
    pub(crate) fn check_live(&self) -> Result<()> {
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
    let paths = cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::selected()
        .map_err(|_| Code::WrongNetwork)?;
    if !(5..=24).contains(&paths.ordinal) {
        return Err(Code::WrongNetwork);
    }
    let selection_path = root.join(&paths.selection);
    let clock_path = root.join(&paths.clock);
    selected_path(S08_EXTENSION_SELECTION_ENV, &selection_path)?;
    selected_path(S08_EXTENSION_CLOCK_ENV, &clock_path)?;
    let selection_raw = super::runtime::private(&selection_path, 1048576)?;
    let actual_selection_digest: cec_core::Id = Sha256::digest(&selection_raw).into();
    let selection_digest = paths
        .clock_selection_digest(&selection_raw)
        .map_err(|_| Code::WrongNetwork)?;
    let selected: ExtensionSelection =
        serde_json::from_slice(&selection_raw).map_err(|_| Code::WrongNetwork)?;
    if selected.schema != "cec-swaps-s08-operational-extension-selection-v1"
        || selected.root != root
        || selected.owner_decision_sha256 != S08_EXTENSION_DECISION
        || selected.permit.path != root.join(paths.permit_file())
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
    let executable = fs::metadata("/proc/self/exe").map_err(|_| Code::WrongNetwork)?;
    let selected_executable = fs::metadata(&selected.node.path).map_err(|_| Code::WrongNetwork)?;
    if executable.dev() != selected_executable.dev()
        || executable.ino() != selected_executable.ino()
        || !selected_executable.is_file()
        || selected_executable.mode() & 0o222 != 0
    {
        return Err(Code::WrongNetwork);
    }
    let provenance = crate::health::provenance()?;
    if provenance["node_binary_sha256"] != selected.node.sha256_hex {
        return Err(Code::WrongNetwork);
    }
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
    if matches!(
        paths.ordinal,
        10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24
    ) {
        let build: ExtensionPin =
            serde_json::from_value(roles["_build_metadata"]["native_observer_build"].clone())
                .map_err(|_| Code::WrongNetwork)?;
        if build.path != root.join("s08-native-observer-tail-build.json") {
            return Err(Code::WrongNetwork);
        }
        evidence.push(build);
    }
    evidence.extend(operational_successor_evidence(
        &root, &paths, &selected, &roles,
    )?);
    let clock = super::runtime::private(&clock_path, 65536)?;
    let checked = extension
        .verify_clock_binding(&clock, selection_digest)
        .map_err(|_| Code::WrongNetwork)?;
    let lease = checked.effect_lease().ok_or(Code::WrongNetwork)?;
    if lease.run_ordinal != paths.ordinal {
        return Err(Code::WrongNetwork);
    }
    let old_clock_sha = hex::encode(lease.predecessor_clock_sha256);
    let prior_path = if paths.ordinal == 5 {
        if old_clock_sha != cec_core::pndr_swaps_s08_extension::RUN5_PREDECESSOR_CLOCK_SHA256 {
            return Err(Code::WrongNetwork);
        }
        root.join("s08-operational-extension-started-r7.json")
    } else {
        let mut found = None;
        for ordinal in 5..paths.ordinal {
            let candidate = root.join(
                cec_core::pndr_swaps_s08_extension::OperationalExecutionPaths::for_ordinal(ordinal)
                    .map_err(|_| Code::WrongNetwork)?
                    .clock,
            );
            if candidate.exists() {
                let raw = super::runtime::private(&candidate, 65536)?;
                if hex::encode(Sha256::digest(&raw)) == old_clock_sha {
                    if found.is_some() {
                        return Err(Code::WrongNetwork);
                    }
                    found = Some(candidate);
                }
            }
        }
        found.ok_or(Code::WrongNetwork)?
    };
    let clock_value: Value = serde_json::from_slice(&clock).map_err(|_| Code::WrongNetwork)?;
    let time_decision = clock_value["time_owner_decision_sha256"]
        .as_str()
        .ok_or(Code::WrongNetwork)?;
    cec_api::id(time_decision)?;
    evidence.extend([
        operational_master_evidence(&root, paths.ordinal, lease.master_authorization_sha256)?,
        ExtensionPin {
            path: prior_path,
            sha256_hex: old_clock_sha,
        },
        ExtensionPin {
            path: root.join(&paths.time_owner),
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
            sha256_hex: hex::encode(actual_selection_digest),
        },
        permit: selected.permit,
        roles: selected.roles,
        evidence,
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
    fn operational_master_evidence_checks_contact_file_and_keeps_historical_masters() {
        let root = std::env::temp_dir().join(format!(
            "cec-s08-master-pin-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        // Opaque file DATA tests the production evidence-path/hash join only.
        let files = [
            (
                "s08-five-additional-runs-owner-decision.json",
                b"additional".as_slice(),
            ),
            (
                "s08-five-further-runs-owner-decision.json",
                b"further".as_slice(),
            ),
            (
                cec_core::pndr_swaps_s08_extension::CONTACT_MASTER_FILE,
                b"contact".as_slice(),
            ),
        ];
        for (file, raw) in files {
            let path = root.join(file);
            fs::write(&path, raw).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        for ordinal in 5..=24 {
            let raw = if matches!(
                ordinal,
                11 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24
            ) {
                b"contact".as_slice()
            } else if ordinal >= 6 {
                b"further".as_slice()
            } else {
                b"additional".as_slice()
            };
            let pin =
                operational_master_evidence(&root, ordinal, Sha256::digest(raw).into()).unwrap();
            assert_eq!(check_pin(&pin, 128).unwrap(), raw);
        }
        let crossed =
            operational_master_evidence(&root, 11, Sha256::digest(b"further").into()).unwrap();
        assert_eq!(check_pin(&crossed, 128), Err(Code::WrongNetwork));
        for ordinal in [4, 25] {
            assert!(operational_master_evidence(&root, ordinal, [1; 32]).is_err());
        }
        fs::remove_dir_all(root).unwrap();
    }
    /// Runs after immutable selected execution preparation, before its live clock.
    /// Reads only small public metadata; never constructs a runtime or writer.
    #[test]
    #[ignore = "requires the actual retained selected metadata; non-effect offline preflight"]
    fn operational_successor_actual_selected_metadata_preflight() {
        use cec_core::pndr_swaps_s08_extension as extension;
        let root = Path::new(extension::RUN_ROOT);
        let paths = if std::env::var_os("CEC_SWAPS_S08_OBS6_PREFLIGHT").is_some() {
            extension::OperationalExecutionPaths::for_ordinal(24).unwrap()
        } else if std::env::var_os("CEC_SWAPS_S08_OBS5_PREFLIGHT").is_some() {
            extension::OperationalExecutionPaths::for_ordinal(23).unwrap()
        } else if std::env::var_os("CEC_SWAPS_S08_OBS3_PREFLIGHT").is_some() {
            extension::OperationalExecutionPaths::for_ordinal(22).unwrap()
        } else if std::env::var_os("CEC_SWAPS_S08_OBS2_PREFLIGHT").is_some() {
            extension::OperationalExecutionPaths::for_ordinal(21).unwrap()
        } else if std::env::var_os("CEC_SWAPS_S08_NS8_R1_PREFLIGHT").is_some() {
            extension::OperationalExecutionPaths::for_ordinal(20).unwrap()
        } else if std::env::var_os("CEC_SWAPS_S08_NS8_PREFLIGHT").is_some() {
            extension::OperationalExecutionPaths::for_ordinal(19).unwrap()
        } else if std::env::var_os("CEC_SWAPS_S08_NS7_PREFLIGHT").is_some() {
            extension::OperationalExecutionPaths::for_ordinal(18).unwrap()
        } else if std::env::var_os("CEC_SWAPS_S08_NS6_PREFLIGHT").is_some() {
            extension::OperationalExecutionPaths::for_ordinal(17).unwrap()
        } else if std::env::var_os("CEC_SWAPS_S08_NS5_PREFLIGHT").is_some() {
            extension::OperationalExecutionPaths::for_ordinal(16).unwrap()
        } else if std::env::var_os("CEC_SWAPS_S08_NS4_PREFLIGHT").is_some() {
            extension::OperationalExecutionPaths::for_ordinal(15).unwrap()
        } else if std::env::var_os("CEC_SWAPS_S08_NS3_PREFLIGHT").is_some() {
            extension::OperationalExecutionPaths::for_ordinal(14).unwrap()
        } else if std::env::var_os("CEC_SWAPS_S08_NS2_PREFLIGHT").is_some() {
            extension::OperationalExecutionPaths::for_ordinal(13).unwrap()
        } else if std::env::var_os("CEC_SWAPS_S08_STORE_CORRECTION_PREFLIGHT").is_some() {
            extension::OperationalExecutionPaths::store_corrected()
        } else {
            extension::OperationalExecutionPaths::for_ordinal(12).unwrap()
        };
        let selected_raw =
            super::super::runtime::private(&root.join(&paths.selection), 1048576).unwrap();
        let financial_selection = paths.clock_selection_digest(&selected_raw).unwrap();
        if paths.is_store_corrected() {
            assert_eq!(
                hex::encode(financial_selection),
                extension::STORE_CORRECTION_ORIGINAL_SELECTION_SHA256
            );
        }
        let selected: ExtensionSelection = serde_json::from_slice(
            &super::super::runtime::private(&root.join(&paths.selection), 1048576).unwrap(),
        )
        .unwrap();
        let roles_raw = check_pin(&selected.roles, 1048576).unwrap();
        let roles: Value = serde_json::from_slice(&roles_raw).unwrap();
        if paths.is_store_corrected() {
            let authority =
                fs::read(root.join(extension::STORE_CORRECTION_AUTHORITY_FILE)).unwrap();
            let clock = fs::read(root.join(&paths.clock)).unwrap();
            let previous =
                fs::read(root.join("s08-operational-extension-selection-r15.json")).unwrap();
            let cleanup = fs::read(root.join(extension::STORE_CORRECTION_CLEANUP_FILE)).unwrap();
            let validate = |a: &[u8], c: &[u8], old: &[u8], end: &[u8], roles: &[u8]| {
                extension::store_corrected_clock_selection(&selected_raw, a, c, old, end, roles)
            };
            assert_eq!(
                validate(&authority, &clock, &previous, &cleanup, &roles_raw).unwrap(),
                financial_selection
            );
            for invalid in [
                validate(
                    b"changed authority",
                    &clock,
                    &previous,
                    &cleanup,
                    &roles_raw,
                ),
                validate(
                    &authority,
                    b"renewed clock",
                    &previous,
                    &cleanup,
                    &roles_raw,
                ),
                validate(
                    &authority,
                    &clock,
                    b"crossed selection",
                    &cleanup,
                    &roles_raw,
                ),
                validate(
                    &authority,
                    &clock,
                    &previous,
                    b"crossed cleanup",
                    &roles_raw,
                ),
                validate(&authority, &clock, &previous, &cleanup, b"{}"),
            ] {
                assert!(invalid.is_err());
            }
        }
        let evidence = operational_successor_evidence(root, &paths, &selected, &roles).unwrap();
        assert_eq!(
            evidence.len(),
            if paths.is_store_corrected() { 10 } else { 6 }
        );
        let master = operational_master_evidence(
            root,
            paths.ordinal,
            cec_api::id(extension::CONTACT_MASTER_SHA256).unwrap(),
        )
        .unwrap();
        assert_eq!(master.path, root.join(extension::CONTACT_MASTER_FILE));
        check_pin(&master, 131072).unwrap();
        let crossed_master = operational_master_evidence(
            root,
            paths.ordinal,
            cec_api::id(extension::FURTHER_MASTER_SHA256).unwrap(),
        )
        .unwrap();
        assert!(check_pin(&crossed_master, 131072).is_err());
        let mut crossed_roles = roles.clone();
        crossed_roles["node"]["sha256_hex"] = serde_json::json!("00".repeat(32));
        assert!(operational_successor_evidence(root, &paths, &selected, &crossed_roles).is_err());
        let mut faulty = selected;
        faulty.node.sha256_hex =
            "7b4defd87896cc569b8e7066111670617129c5b24616c9082a0c5ff09488411e".into();
        let mut old_roles = roles;
        old_roles["node"]["sha256_hex"] = serde_json::json!(faulty.node.sha256_hex);
        assert!(operational_successor_evidence(root, &paths, &faulty, &old_roles).is_err());
        let old_raw = super::super::runtime::private(
            &root.join("s08-operational-extension-selection-r14.json"),
            1048576,
        )
        .unwrap();
        let old: ExtensionSelection = serde_json::from_slice(&old_raw).unwrap();
        assert!(operational_successor_evidence(root, &paths, &old, &old_roles).is_err());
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
        assert!(check_pin(&pin, 1).is_err());
        fs::write(&path, b"changed").unwrap();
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
