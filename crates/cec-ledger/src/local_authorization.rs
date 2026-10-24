//! Explicit isolated local-network authority. Never part of descriptor bytes,
//! consensus hashes or public replay state; reconstructed against verified
//! genesis at each startup. Compilation and caller assertions grant no permit.
use crate::{Ledger, LedgerError, Result, descriptor};
use cec_core::{Id, cj};
use serde_json::Value;
use std::{collections::BTreeSet, net::SocketAddr, path::Path, sync::Arc};

#[derive(Clone, Debug)]
pub struct LocalPndrAuthorization {
    manifest: Value,
}
impl LocalPndrAuthorization {
    /// Immutable, public configuration pins. Contains no signing material.
    pub fn manifest(&self) -> &Value {
        &self.manifest
    }
}

fn endpoint(value: &Value) -> Result<SocketAddr> {
    let address: SocketAddr = descriptor::text(value)?
        .parse()
        .map_err(|_| LedgerError::Descriptor)?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err(LedgerError::Descriptor);
    }
    Ok(address)
}

impl Ledger {
    /// Install a checked, non-serializable permit on a freshly verified genesis
    /// ledger. Reopened writers receive this genesis ledger and replay their
    /// complete original signing history; they never reset history to opt in.
    pub fn authorize_pndr_local(&mut self, raw: &[u8], native_genesis_sha256: Id) -> Result<()> {
        let authorization = LocalPndrAuthorization::verify(
            raw,
            self.descriptor(),
            self.context().config,
            self.genesis_hash(),
            native_genesis_sha256,
            self.height(),
        )?;
        Arc::make_mut(&mut self.descriptor).local_authorization = Some(Arc::new(authorization));
        Ok(())
    }
}

impl LocalPndrAuthorization {
    fn verify(
        raw: &[u8],
        descriptor: &crate::NetworkDescriptor,
        config: Id,
        genesis: Id,
        native_genesis_sha256: Id,
        height: u64,
    ) -> Result<Self> {
        let manifest = cj::parse(raw, descriptor::MAX_DESCRIPTOR_BYTES)?;
        let m = cj::exact_fields(
            &manifest,
            &[
                "schema_version",
                "run_id",
                "network_id_hex",
                "config_hash_hex",
                "genesis_hash_hex",
                "engine_genesis_sha256_hex",
                "base_profile_id_hex",
                "payment_profile_id_hex",
                "nodes",
            ],
        )?;
        let run_id = descriptor::text(&m["run_id"])?;
        if m["schema_version"] != "cec-pndr-local-network-authorization-v1"
            || run_id.len() != 32
            || !run_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || height != 0
            || !descriptor.is_pndr_public_candidate()
            || !matches!(descriptor.members().len(), 4 | 9)
            || descriptor.recovery_enabled()
            || descriptor.recovery_v2_enabled()
            || descriptor.swaps_enabled()
            || descriptor::hex_id(&m["network_id_hex"])? != descriptor.network_id()
            || descriptor::hex_id(&m["config_hash_hex"])? != config
            || descriptor::hex_id(&m["genesis_hash_hex"])? != genesis
            || descriptor::hex_id(&m["engine_genesis_sha256_hex"])? != native_genesis_sha256
            || descriptor::hex_id(&m["base_profile_id_hex"])? != descriptor.base_profile_id()
            || descriptor::hex_id(&m["payment_profile_id_hex"])? != descriptor.profile_id()
        {
            return Err(LedgerError::Descriptor);
        }
        let nodes = m["nodes"]
            .as_array()
            .filter(|n| n.len() == descriptor.members().len())
            .ok_or(LedgerError::Descriptor)?;
        let mut addresses = BTreeSet::new();
        let mut engine_ids = BTreeSet::new();
        let mut config_paths = BTreeSet::new();
        for (node, member) in nodes.iter().zip(descriptor.members()) {
            let n = cj::exact_fields(
                node,
                &[
                    "cec_public_key_hex",
                    "comet_public_key_hex",
                    "transport_peer_id",
                    "engine_node_id",
                    "api_address",
                    "abci_address",
                    "engine_rpc",
                    "engine_p2p_address",
                    "transport_address",
                    "engine_config_path",
                    "engine_config_sha256_hex",
                ],
            )?;
            let engine_id = descriptor::text(&n["engine_node_id"])?;
            let path = descriptor::text(&n["engine_config_path"])?;
            if descriptor::hex_id(&n["cec_public_key_hex"])? != member.cec_public_key
                || descriptor::hex_id(&n["comet_public_key_hex"])? != member.comet_public_key
                || descriptor::text(&n["transport_peer_id"])?
                    != member.transport_peer_id.to_string()
                || engine_id.len() != 40
                || !engine_id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || !engine_ids.insert(engine_id)
                || !Path::new(path).is_absolute()
                || Path::new(path).components().any(|c| {
                    matches!(
                        c,
                        std::path::Component::ParentDir | std::path::Component::CurDir
                    )
                })
                || !config_paths.insert(path)
            {
                return Err(LedgerError::Descriptor);
            }
            descriptor::hex_id(&n["engine_config_sha256_hex"])?;
            for name in [
                "api_address",
                "abci_address",
                "engine_rpc",
                "engine_p2p_address",
            ] {
                if !addresses.insert(endpoint(&n[name])?) {
                    return Err(LedgerError::Descriptor);
                }
            }
            let transport = descriptor::text(&n["transport_address"])?;
            let parts = transport.split('/').collect::<Vec<_>>();
            let address = match parts.as_slice() {
                ["", "ip4", ip, "tcp", port] => format!("{ip}:{port}"),
                ["", "ip6", ip, "tcp", port] => format!("[{ip}]:{port}"),
                _ => return Err(LedgerError::Descriptor),
            };
            if !addresses.insert(endpoint(&Value::String(address))?) {
                return Err(LedgerError::Descriptor);
            }
        }
        Ok(Self { manifest })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_candidate_endpoints_are_concrete_loopback_only() {
        for raw in ["127.0.0.1:1", "[::1]:65535"] {
            assert!(endpoint(&Value::String(raw.into())).is_ok());
        }
        for raw in [
            "0.0.0.0:1",
            "127.0.0.1:0",
            "192.0.2.1:1",
            "localhost:1",
            "[::]:1",
        ] {
            assert!(endpoint(&Value::String(raw.into())).is_err());
        }
    }
}

#[cfg(test)]
mod binding_tests {
    use super::*;
    use serde_json::json;
    fn candidate_descriptor(count: usize) -> crate::NetworkDescriptor {
        let mut value: Value = serde_json::from_slice(include_bytes!(
            "../../../artifacts/ledger-vectors/network-descriptor.json"
        ))
        .unwrap();
        value["schema_version"] = json!("cec-network-descriptor-pndr-public-v1");
        value["profile_id_hex"] = json!(hex::encode(cec_crypto::pndr_public::descriptor_id()));
        value["base_profile_id_hex"] = json!(hex::encode(cec_crypto::reference_profile_id()));
        value["consensus_limits"]["max_transaction_bytes"] = json!(cec_crypto::pndr_public::T_LEN);
        value["roster"] = json!(
            (0..count)
                .map(|i| {
                    let cec = ed25519_dalek::SigningKey::from_bytes(&[1 + i as u8; 32]);
                    let comet = ed25519_dalek::SigningKey::from_bytes(&[65 + i as u8; 32]);
                    let peer = libp2p_identity::Keypair::generate_ed25519()
                        .public()
                        .to_peer_id();
                    json!({"cec_public_key_hex":hex::encode(cec.verifying_key().as_bytes()),
                "comet_public_key_hex":hex::encode(comet.verifying_key().as_bytes()),
                "transport_peer_id":peer.to_string()})
                })
                .collect::<Vec<_>>()
        );
        let bytes = cj::encode(&value).unwrap();
        assert!(crate::NetworkDescriptor::parse(&bytes).is_err());
        crate::NetworkDescriptor::parse_pndr_evaluation(&bytes).unwrap()
    }
    fn candidate_manifest(descriptor: &crate::NetworkDescriptor) -> Value {
        assert!(!descriptor.network_admission_allowed());
        let nodes = descriptor.members().iter().enumerate().map(|(i,m)| {
            let port = 40000 + i*5;
            json!({"cec_public_key_hex":hex::encode(m.cec_public_key), "comet_public_key_hex":hex::encode(m.comet_public_key),
                "transport_peer_id":m.transport_peer_id.to_string(), "engine_node_id":format!("{:040x}",i+1),
                "api_address":format!("127.0.0.1:{}",port), "abci_address":format!("127.0.0.1:{}",port+1),
                "engine_rpc":format!("127.0.0.1:{}",port+2), "engine_p2p_address":format!("127.0.0.1:{}",port+3),
                "transport_address":format!("/ip4/127.0.0.1/tcp/{}",port+4),
                "engine_config_path":format!("/public-test/config-{i}.toml"), "engine_config_sha256_hex":hex::encode([4;32])})
        }).collect::<Vec<_>>();
        json!({"schema_version":"cec-pndr-local-network-authorization-v1", "run_id":"11".repeat(16),
            "network_id_hex":hex::encode(descriptor.network_id()), "config_hash_hex":hex::encode([1;32]),
            "genesis_hash_hex":hex::encode([2;32]), "engine_genesis_sha256_hex":hex::encode([3;32]),
            "base_profile_id_hex":hex::encode(descriptor.base_profile_id()), "payment_profile_id_hex":hex::encode(descriptor.profile_id()),
            "nodes":nodes})
    }
    #[test]
    fn explicit_local_candidate_manifest_binds_every_admission_input() {
        for count in [4, 9] {
            let mut descriptor = candidate_descriptor(count);
            let bytes = descriptor.bytes().to_vec();
            let manifest = candidate_manifest(&descriptor);
            let verify = |m: &Value| {
                LocalPndrAuthorization::verify(
                    &cj::encode(m).unwrap(),
                    &descriptor,
                    [1; 32],
                    [2; 32],
                    [3; 32],
                    0,
                )
            };
            assert!(verify(&manifest).is_ok());
            for field in [
                "network_id_hex",
                "config_hash_hex",
                "genesis_hash_hex",
                "engine_genesis_sha256_hex",
                "base_profile_id_hex",
                "payment_profile_id_hex",
            ] {
                let mut wrong = manifest.clone();
                wrong[field] = json!(hex::encode([9; 32]));
                assert!(verify(&wrong).is_err(), "{field}");
            }
            for field in [
                "api_address",
                "abci_address",
                "engine_rpc",
                "engine_p2p_address",
            ] {
                let mut wrong = manifest.clone();
                wrong["nodes"][0][field] = json!("0.0.0.0:40000");
                assert!(verify(&wrong).is_err(), "{field}");
            }
            for field in [
                "cec_public_key_hex",
                "comet_public_key_hex",
                "transport_peer_id",
                "engine_node_id",
            ] {
                let mut wrong = manifest.clone();
                wrong["nodes"][0][field] = json!("wrong");
                assert!(verify(&wrong).is_err(), "{field}");
            }
            let mut wrong = manifest.clone();
            wrong["nodes"].as_array_mut().unwrap().pop();
            assert!(verify(&wrong).is_err());
            let mut wrong = manifest.clone();
            wrong["nodes"]
                .as_array_mut()
                .unwrap()
                .push(manifest["nodes"][0].clone());
            assert!(verify(&wrong).is_err());
            for field in [
                "cec_public_key_hex",
                "comet_public_key_hex",
                "transport_peer_id",
                "engine_node_id",
                "engine_config_path",
                "api_address",
                "abci_address",
                "engine_rpc",
                "engine_p2p_address",
                "transport_address",
            ] {
                let mut wrong = manifest.clone();
                wrong["nodes"][1][field] = manifest["nodes"][0][field].clone();
                assert!(verify(&wrong).is_err(), "duplicate {field}");
            }
            let mut wrong = manifest.clone();
            wrong["nodes"][0]["transport_address"] = json!("/ip4/192.0.2.1/tcp/40004");
            assert!(verify(&wrong).is_err());
            let permit = verify(&manifest).unwrap();
            descriptor.local_authorization = Some(Arc::new(permit));
            assert!(descriptor.network_admission_allowed());
            // Neither the bytes nor an unrelated parser acquire the in-memory permit.
            assert_eq!(descriptor.bytes(), bytes);
            assert!(
                !crate::NetworkDescriptor::parse_pndr_evaluation(&bytes)
                    .unwrap()
                    .network_admission_allowed()
            );
            assert!(crate::NetworkDescriptor::parse(&bytes).is_err());
        }
    }
    #[test]
    fn otherwise_valid_unsupported_topologies_do_not_acquire_local_authority() {
        for count in [1, 3, 5, 8, 10, 16] {
            let descriptor = candidate_descriptor(count);
            let manifest = candidate_manifest(&descriptor);
            assert!(
                LocalPndrAuthorization::verify(
                    &cj::encode(&manifest).unwrap(),
                    &descriptor,
                    [1; 32],
                    [2; 32],
                    [3; 32],
                    0
                )
                .is_err(),
                "{count}"
            );
            assert!(!descriptor.network_admission_allowed());
        }
    }
}
