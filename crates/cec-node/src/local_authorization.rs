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

#[cfg(test)]
mod tests {
    use super::*;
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
