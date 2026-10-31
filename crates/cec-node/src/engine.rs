//! Loopback-only native RPC access. Returned blocks remain untrusted until the
//! independent pinned native verifier and deterministic ledger replay accept.
use cec_api::{Code, Result};
use serde_json::{Value, json};
use std::{net::SocketAddr, time::Duration};
pub(crate) const MAX_RPC_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const RPC_HEADER_BYTES: usize = 1024 * 1024;

fn base64_bytes(bytes: usize) -> Option<usize> {
    bytes.checked_add(2)?.checked_div(3)?.checked_mul(4)
}

/// Sanity-check a complete fixed-member export as untrusted public DATA.
/// The pinned native verifier must still authenticate its header hash, current
/// and next powers, and commit; this parser never establishes finality.
#[cfg(test)]
fn validators_data(height: u64, raw: &[u8], expected_key: &[u8; 32]) -> Result<Value> {
    validators_members_data(height, raw, &[*expected_key])
}
fn validators_members_data(height: u64, raw: &[u8], expected_keys: &[[u8; 32]]) -> Result<Value> {
    if raw.len() > cec_api::MAX_NATIVE_VALIDATORS {
        return Err(Code::Busy);
    }
    if height == 0 {
        return Err(Code::Malformed);
    }
    let value: Value = serde_json::from_slice(raw).map_err(|_| Code::Malformed)?;
    if !value["error"].is_null() || value["result"].is_null() {
        return Err(Code::NotFound);
    }
    let result = &value["result"];
    let number = |name: &str| {
        result[name]
            .as_str()
            .and_then(|value| value.parse::<u64>().ok())
    };
    let validators = result["validators"].as_array().ok_or(Code::Malformed)?;
    if expected_keys.is_empty()
        || expected_keys.len() > 32
        || validators.len() != expected_keys.len()
        || number("block_height") != Some(height)
        || number("count") != Some(expected_keys.len() as u64)
        || number("total") != Some(expected_keys.len() as u64)
    {
        return Err(Code::Malformed);
    }
    let expected = expected_keys
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    if expected.len() != expected_keys.len() {
        return Err(Code::Malformed);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut total = 0i64;
    for validator in validators {
        let key = &validator["pub_key"];
        let exported_key: [u8; 32] =
            cec_api::decode(key["value"].as_str().ok_or(Code::Malformed)?, 32)?
                .try_into()
                .map_err(|_| Code::Malformed)?;
        let power = validator["voting_power"]
            .as_str()
            .and_then(|value| value.parse::<i64>().ok())
            .ok_or(Code::Malformed)?;
        total = total.checked_add(power).ok_or(Code::Malformed)?;
        if key["type"] != "tendermint/PubKeyEd25519"
            || !expected.contains(&exported_key)
            || !seen.insert(exported_key)
            || power <= 0
            || total > i64::MAX / 8
        {
            return Err(Code::Malformed);
        }
        // Preserve exact native ordering and bytes. The independent verifier
        // subsequently binds these keys and powers to the signed header hash.
        if expected_keys.len() > 1 {
            use sha2::{Digest, Sha256};
            if validator["address"].as_str()
                != Some(hex::encode_upper(&Sha256::digest(exported_key)[..20]).as_str())
            {
                return Err(Code::Malformed);
            }
        }
    }
    Ok(value)
}

pub(crate) fn rpc_response_bytes(native_block_bytes: usize) -> Result<usize> {
    let response = base64_bytes(native_block_bytes)
        .and_then(|bytes| bytes.checked_add(RPC_HEADER_BYTES))
        .filter(|bytes| *bytes <= MAX_RPC_RESPONSE_BYTES)
        .ok_or(Code::Malformed)?;
    Ok(response)
}

/// Original RPC bytes before the node attaches a durable committed record.
#[derive(Debug)]
pub(crate) struct RawPair {
    height: u64,
    block: Vec<u8>,
    commit: Vec<u8>,
}
impl RawPair {
    #[cfg(test)]
    fn from_rpc(height: u64, block: &[u8], commit: &[u8]) -> Result<Self> {
        Self::from_raw(height, block.to_vec(), commit.to_vec())
    }
    fn from_raw(height: u64, block: Vec<u8>, commit: Vec<u8>) -> Result<Self> {
        cec_api::checkpoints::checked_page_len(
            cec_api::checkpoints::HEADER_BYTES,
            block.len(),
            commit.len(),
        )?;
        for raw in [&block, &commit] {
            let v: Value = serde_json::from_slice(raw).map_err(|_| Code::Malformed)?;
            if !v["error"].is_null() || v["result"].is_null() {
                return Err(Code::NotFound);
            }
        }
        Ok(Self {
            height,
            block,
            commit,
        })
    }
    pub(crate) fn with_replay(
        self,
        record: &cec_store::CheckpointRecord,
    ) -> cec_api::checkpoints::Checkpoint {
        cec_api::checkpoints::Checkpoint {
            height: self.height,
            block: self.block.into(),
            commit: self.commit.into(),
            replay: cec_api::checkpoints::Replay {
                state_hash: record.state_hash,
                root: record.root,
                tree_size: record.tree_size,
                engine_block_hash: record.engine_block_hash,
            },
        }
    }
}

/// Assemble the existing bounded page with an injectable checkpoint fetch.
/// Fetch errors propagate even after accepted entries; only aggregate overflow
/// returns a partial page with its next checkpoint still unconsumed.
pub(crate) async fn checkpoint_page<F, Fut>(
    from_height: u64,
    limit: u16,
    tip: u64,
    mut fetch: F,
) -> Result<cec_api::checkpoints::Page>
where
    F: FnMut(u64) -> Fut,
    Fut: std::future::Future<Output = Result<cec_api::checkpoints::Checkpoint>>,
{
    if from_height == 0 || limit == 0 || limit > 16 {
        return Err(Code::Malformed);
    }
    let mut page = Vec::new();
    let mut bytes = cec_api::checkpoints::HEADER_BYTES;
    let mut next = from_height;
    for _ in 0..limit {
        if next > tip {
            break;
        }
        let checkpoint = fetch(next).await?;
        // A malformed candidate is an error even after accepted records. Only
        // exhaustion of the aggregate page allowance permits partial success.
        cec_api::checkpoints::checked_page_len(
            cec_api::checkpoints::HEADER_BYTES,
            checkpoint.block.len(),
            checkpoint.commit.len(),
        )?;
        let Ok(total) = cec_api::checkpoints::checked_page_len(
            bytes,
            checkpoint.block.len(),
            checkpoint.commit.len(),
        ) else {
            if page.is_empty() {
                return Err(Code::Busy);
            }
            break;
        };
        bytes = total;
        page.push(checkpoint);
        next = next.checked_add(1).ok_or(Code::Malformed)?;
    }
    Ok(cec_api::checkpoints::Page {
        checkpoints: page,
        next_height: next,
        tip_height: tip,
    })
}

#[derive(Clone)]
pub struct Engine {
    pub address: SocketAddr,
    pub max_response: usize,
    pub expected_chain_id: String,
    pub expected_node_id: String,
}
impl Engine {
    pub async fn raw(&self, method: &str, params: Value) -> Result<Vec<u8>> {
        if !matches!(
            method,
            "status" | "broadcast_tx_sync" | "block" | "commit" | "abci_info" | "validators"
        ) {
            return Err(Code::Malformed);
        }
        let body =
            serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
                .map_err(|_| Code::Malformed)?;
        cec_api::http::post_raw(
            self.address,
            "/",
            body,
            match method {
                "block" => self.max_response.min(cec_api::checkpoints::MAX_BLOCK),
                "commit" => self.max_response.min(cec_api::checkpoints::MAX_COMMIT),
                "validators" => self.max_response.min(cec_api::MAX_NATIVE_VALIDATORS),
                _ => self.max_response,
            },
            Duration::from_secs(5),
            None,
        )
        .await
    }
    pub async fn query(&self, method: &str, params: Value) -> Result<Value> {
        let value: Value = serde_json::from_slice(&self.raw(method, params).await?)
            .map_err(|_| Code::Malformed)?;
        if !value["error"].is_null() || value["result"].is_null() {
            return Err(Code::Unavailable);
        }
        Ok(value["result"].clone())
    }
    pub async fn submit(&self, entry: &[u8]) -> Result<()> {
        let response = self
            .query("broadcast_tx_sync", json!({"tx":cec_api::encode(entry)}))
            .await?;
        if response["code"].as_u64() != Some(0) {
            return Err(Code::Malformed);
        }
        Ok(())
    }
    pub async fn synchronized(&self, head: &cec_store::CommittedHead) -> Result<bool> {
        let status = self.query("status", json!({})).await?;
        let info = self.query("abci_info", json!({})).await?;
        Ok(sync_matches(
            &status,
            &info,
            head,
            &self.expected_chain_id,
            &self.expected_node_id,
        ))
    }
    pub(crate) async fn checkpoint_raw(&self, height: u64) -> Result<RawPair> {
        if height == 0 {
            return Err(Code::Malformed);
        }
        let block = self
            .raw("block", json!({"height":height.to_string()}))
            .await?;
        let commit = self
            .raw("commit", json!({"height":height.to_string()}))
            .await?;
        RawPair::from_raw(height, block, commit)
    }
    pub(crate) async fn validators_raw(
        &self,
        height: u64,
        expected_key: &[u8; 32],
    ) -> Result<Value> {
        self.validators_raw_members(height, &[*expected_key]).await
    }
    pub(crate) async fn validators_raw_members(
        &self,
        height: u64,
        expected_keys: &[[u8; 32]],
    ) -> Result<Value> {
        if height == 0 || expected_keys.is_empty() || expected_keys.len() > 32 {
            return Err(Code::Malformed);
        }
        let raw = self.raw("validators", json!({"height":height.to_string(),"page":"1","per_page":expected_keys.len().to_string()})).await?;
        validators_members_data(height, &raw, expected_keys)
    }
}

fn sync_matches(
    status: &Value,
    info: &Value,
    head: &cec_store::CommittedHead,
    chain: &str,
    node: &str,
) -> bool {
    let status_height = status["sync_info"]["latest_block_height"]
        .as_str()
        .and_then(|s| s.parse::<u64>().ok());
    let response = &info["response"];
    let app_height = response["last_block_height"]
        .as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| {
            if response["last_block_height"].is_null() {
                Some(0)
            } else {
                None
            }
        });
    let app_hash = response["last_block_app_hash"]
        .as_str()
        .and_then(|s| cec_api::decode(s, 32).ok());
    status["node_info"]["network"].as_str() == Some(chain)
        && status["node_info"]["id"].as_str() == Some(node)
        && status["sync_info"]["catching_up"].as_bool() == Some(false)
        && status_height == Some(head.height)
        && app_height == Some(head.height)
        && app_hash.as_deref() == Some(head.state_hash.as_slice())
        && response["data"].as_str() == Some("cec-v0-reference")
}
#[cfg(test)]
mod tests {
    use super::*;

    fn validators_export(height: u64, key: &[u8; 32], power: i64) -> Value {
        json!({"jsonrpc":"2.0","id":1,"result":{
            "block_height":height.to_string(),"count":"1","total":"1",
            "validators":[{"pub_key":{"type":"tendermint/PubKeyEd25519","value":cec_api::encode(key)},"voting_power":power.to_string()}]
        }})
    }

    #[test]
    fn dpos_p3_native_validators_data_checks_all_members_and_bounds() {
        use sha2::{Digest, Sha256};
        let keys = [[1; 32], [2; 32], [3; 32], [4; 32]];
        let validators = keys
            .iter()
            .enumerate()
            .map(|(i, key)| {
                json!({
                    "address": hex::encode_upper(&Sha256::digest(key)[..20]),
                    "pub_key":{"type":"tendermint/PubKeyEd25519", "value":cec_api::encode(key)},
                    "voting_power": (40-i*10).to_string()
                })
            })
            .collect::<Vec<_>>();
        let valid = json!({"result":{"block_height":"242","count":"4","total":"4","validators":validators}});
        let parse =
            |v: &Value| validators_members_data(242, &serde_json::to_vec(v).unwrap(), &keys);
        assert_eq!(parse(&valid), Ok(valid.clone()));
        // This is public DATA: preserve array ordering for the actual native
        // verifier, which authenticates the signed hash and canonical order.
        let mut reordered = valid.clone();
        reordered["result"]["validators"]
            .as_array_mut()
            .unwrap()
            .reverse();
        assert_eq!(parse(&reordered), Ok(reordered.clone()));
        for (path, value) in [
            (
                "/result/validators/3/pub_key/value",
                json!(cec_api::encode(&[9; 32])),
            ),
            ("/result/validators/3/address", json!("00")),
            ("/result/validators/3/voting_power", json!("0")),
            (
                "/result/validators/3/voting_power",
                json!((i64::MAX / 8).to_string()),
            ),
            ("/result/total", json!("5")),
            ("/result/block_height", json!("241")),
        ] {
            let mut bad = valid.clone();
            *bad.pointer_mut(path).unwrap() = value;
            assert_eq!(parse(&bad), Err(Code::Malformed));
        }
        let mut duplicate = valid.clone();
        duplicate["result"]["validators"][3] = duplicate["result"]["validators"][2].clone();
        assert_eq!(parse(&duplicate), Err(Code::Malformed));
        let mut exact = valid.clone();
        exact["result"]["validators"][3]["voting_power"] = json!((i64::MAX / 8 - 90).to_string());
        assert!(parse(&exact).is_ok());
    }

    #[test]
    fn native_validators_data_requires_complete_exact_height_original_key() {
        let key = [7; 32];
        for power in [1, i64::MAX / 8] {
            let value = validators_export(242, &key, power);
            assert_eq!(
                validators_data(242, &serde_json::to_vec(&value).unwrap(), &key).unwrap(),
                value
            );
        }
        let valid = validators_export(242, &key, 17);
        for (pointer, replacement) in [
            ("/result/block_height", json!("241")),
            ("/result/block_height", json!(242)),
            ("/result/count", json!("0")),
            ("/result/count", json!("2")),
            ("/result/count", Value::Null),
            ("/result/total", json!("2")),
            ("/result/validators", json!([])),
            (
                "/result/validators",
                json!(vec![valid["result"]["validators"][0].clone(); 2]),
            ),
            (
                "/result/validators/0/pub_key/type",
                json!("tendermint/PubKeySecp256k1"),
            ),
            (
                "/result/validators/0/pub_key/value",
                json!(cec_api::encode(&[8; 32])),
            ),
            (
                "/result/validators/0/pub_key/value",
                json!(cec_api::encode(&[7; 31])),
            ),
            ("/result/validators/0/voting_power", json!("0")),
            ("/result/validators/0/voting_power", json!("-1")),
            (
                "/result/validators/0/voting_power",
                json!((i64::MAX / 8 + 1).to_string()),
            ),
        ] {
            let mut bad = valid.clone();
            *bad.pointer_mut(pointer).unwrap() = replacement;
            assert_eq!(
                validators_data(242, &serde_json::to_vec(&bad).unwrap(), &key),
                Err(Code::Malformed),
                "{pointer}"
            );
        }
        assert_eq!(validators_data(242, b"{", &key), Err(Code::Malformed));
        assert_eq!(validators_data(242, b"{}", &key), Err(Code::NotFound));
        assert_eq!(
            validators_data(242, br#"{"error":{"code":-1},"result":{}}"#, &key),
            Err(Code::NotFound)
        );
    }

    #[test]
    fn native_validators_data_keeps_original_export_bound() {
        let key = [7; 32];
        let value = validators_export(242, &key, 17);
        let mut raw = serde_json::to_vec(&value).unwrap();
        raw.resize(cec_api::MAX_NATIVE_VALIDATORS, b' ');
        assert_eq!(validators_data(242, &raw, &key).unwrap(), value);
        raw.push(b' ');
        assert_eq!(validators_data(242, &raw, &key), Err(Code::Busy));
        assert_eq!(validators_data(0, b"{}", &key), Err(Code::Malformed));
    }

    #[tokio::test]
    async fn native_validators_source_refuses_before_unbound_fetch() {
        let engine = Engine {
            address: "127.0.0.1:0".parse().unwrap(),
            max_response: cec_api::MAX_NATIVE_VALIDATORS,
            expected_chain_id: String::new(),
            expected_node_id: String::new(),
        };
        assert_eq!(
            engine.validators_raw(0, &[7; 32]).await,
            Err(Code::Malformed)
        );
        assert_eq!(
            engine.raw("validators_raw", json!({})).await,
            Err(Code::Malformed)
        );
        let unbound = Engine {
            address: "192.0.2.1:26657".parse().unwrap(),
            ..engine
        };
        assert_eq!(
            unbound.validators_raw(1, &[7; 32]).await,
            Err(Code::Malformed)
        );
    }

    #[test]
    fn current_native_rpc_checkpoint_budget_remains_checked_and_finite() {
        assert!(rpc_response_bytes(32 * 1024 * 1024).unwrap() > 43 * 1024 * 1024);
        assert!(rpc_response_bytes(64 * 1024 * 1024).is_err());
        assert!(rpc_response_bytes(usize::MAX).is_err());
        assert_eq!(base64_bytes(0), Some(0));
        for size in 1..=16 {
            assert_eq!(
                base64_bytes(size),
                Some(cec_api::encode(&vec![0; size]).len())
            );
        }
    }

    #[test]
    fn readiness_requires_owned_engine_chain_height_and_exact_application_state() {
        let head = cec_store::CommittedHead {
            height: 7,
            state_hash: [1; 32],
            root: [2; 32],
            tree_size: 4,
            history: [3; 32],
        };
        let status = json!({"node_info":{"id":"node","network":"chain"},"sync_info":{"catching_up":false,"latest_block_height":"7"}});
        let info = json!({"response":{"data":"cec-v0-reference","last_block_height":"7","last_block_app_hash":cec_api::encode(&[1;32])}});
        assert!(sync_matches(&status, &info, &head, "chain", "node"));
        for (pointer, replacement) in [
            ("/node_info/id", json!("other")),
            ("/node_info/network", json!("other")),
            ("/sync_info/catching_up", json!(true)),
            ("/sync_info/latest_block_height", json!("6")),
        ] {
            let mut bad = status.clone();
            *bad.pointer_mut(pointer).unwrap() = replacement;
            assert!(!sync_matches(&bad, &info, &head, "chain", "node"));
        }
        for (pointer, replacement) in [
            ("/response/last_block_height", json!("6")),
            (
                "/response/last_block_app_hash",
                json!(cec_api::encode(&[4; 32])),
            ),
            ("/response/data", json!("other")),
        ] {
            let mut bad = info.clone();
            *bad.pointer_mut(pointer).unwrap() = replacement;
            assert!(!sync_matches(&status, &bad, &head, "chain", "node"));
        }
    }
}

#[cfg(test)]
mod checkpoint_tests;
