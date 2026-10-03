//! Loopback-only native RPC access. Returned blocks remain untrusted until the
//! independent pinned native verifier and deterministic ledger replay accept.
use cec_api::{Code, Result};
use serde_json::{Value, json};
use std::{net::SocketAddr, time::Duration};
pub(crate) const MAX_RPC_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_CHECKPOINT_PAGE_BYTES: usize = 64 * 1024 * 1024;
// Reserve page, replay and API response metadata before base64 expansion.
const CHECKPOINT_METADATA_BYTES: usize = 64 * 1024;
const MAX_BLOCK_COMMIT_BYTES: usize = 48 * 1024 * 1024 - CHECKPOINT_METADATA_BYTES;
const RPC_HEADER_BYTES: usize = 1024 * 1024;

fn base64_bytes(bytes: usize) -> Option<usize> {
    bytes.checked_add(2)?.checked_div(3)?.checked_mul(4)
}

pub(crate) fn rpc_response_bytes(native_block_bytes: usize) -> Result<usize> {
    let response = base64_bytes(native_block_bytes)
        .and_then(|bytes| bytes.checked_add(RPC_HEADER_BYTES))
        .filter(|bytes| *bytes <= MAX_RPC_RESPONSE_BYTES)
        .ok_or(Code::Malformed)?;
    // Block JSON plus a bounded commit must survive the second base64 layer
    // in the node API and its metadata, within the same finite reader ceiling.
    let combined = response
        .checked_add(RPC_HEADER_BYTES)
        .ok_or(Code::Malformed)?;
    if combined > MAX_BLOCK_COMMIT_BYTES {
        return Err(Code::Malformed);
    }
    Ok(response)
}

fn check_block_commit_bytes(block: usize, commit: usize) -> Result<()> {
    if block
        .checked_add(commit)
        .is_none_or(|n| n > MAX_BLOCK_COMMIT_BYTES)
    {
        return Err(Code::Busy);
    }
    Ok(())
}

pub(crate) fn checkpoint_page_bytes(current: usize, next: usize) -> Option<usize> {
    current
        .checked_add(next)?
        .checked_add(1)
        .filter(|bytes| *bytes <= MAX_CHECKPOINT_PAGE_BYTES - CHECKPOINT_METADATA_BYTES)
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
            "status" | "broadcast_tx_sync" | "block" | "commit" | "abci_info"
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
            self.max_response,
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
    pub async fn checkpoint(&self, height: u64) -> Result<Value> {
        if height == 0 {
            return Err(Code::Malformed);
        }
        let block = self
            .raw("block", json!({"height":height.to_string()}))
            .await?;
        let commit = self
            .raw("commit", json!({"height":height.to_string()}))
            .await?;
        check_block_commit_bytes(block.len(), commit.len())?;
        for raw in [&block, &commit] {
            let v: Value = serde_json::from_slice(raw).map_err(|_| Code::Malformed)?;
            if !v["error"].is_null() || v["result"].is_null() {
                return Err(Code::NotFound);
            }
        }
        let checkpoint = json!({"height":height,"block_json_b64":cec_api::encode(&block),"commit_json_b64":cec_api::encode(&commit)});
        let size = serde_json::to_vec(&checkpoint)
            .map_err(|_| Code::Malformed)?
            .len();
        checkpoint_page_bytes(0, size).ok_or(Code::Busy)?;
        Ok(checkpoint)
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
    #[test]
    fn rpc_and_nested_checkpoint_envelopes_are_checked_and_finite() {
        assert!(rpc_response_bytes(32 * 1024 * 1024).unwrap() > 43 * 1024 * 1024);
        assert!(rpc_response_bytes(64 * 1024 * 1024).is_err());
        assert!(rpc_response_bytes(usize::MAX).is_err());
        assert_eq!(check_block_commit_bytes(MAX_BLOCK_COMMIT_BYTES, 0), Ok(()));
        assert_eq!(
            check_block_commit_bytes(MAX_BLOCK_COMMIT_BYTES, 1),
            Err(Code::Busy)
        );
        assert_eq!(check_block_commit_bytes(usize::MAX, 1), Err(Code::Busy));
        let maximum = MAX_CHECKPOINT_PAGE_BYTES - CHECKPOINT_METADATA_BYTES;
        assert_eq!(checkpoint_page_bytes(0, maximum - 1), Some(maximum));
        assert_eq!(checkpoint_page_bytes(0, maximum), None);
        assert_eq!(checkpoint_page_bytes(usize::MAX, 1), None);
        assert_eq!(base64_bytes(0), Some(0));
        for size in 1..=16 {
            assert_eq!(
                base64_bytes(size),
                Some(cec_api::encode(&vec![0; size]).len())
            );
        }
    }

    #[test]
    fn serialized_sixteen_mib_checkpoint_survives_both_base64_layers() {
        // Serializer coverage only: bytes are not genuine CEC payment proofs.
        let payload = vec![0; 16 * 1024 * 1024];
        let block = serde_json::to_vec(
            &json!({"result":{"block":{"data":{"txs":[cec_api::encode(&payload)]}}}}),
        )
        .unwrap();
        let commit =
            serde_json::to_vec(&json!({"result":{"signed_header":{"commit":{"signatures":[]}}}}))
                .unwrap();
        assert!(block.len() < rpc_response_bytes(32 * 1024 * 1024).unwrap());
        check_block_commit_bytes(block.len(), commit.len()).unwrap();
        let checkpoint = json!({"height":1,"block_json_b64":cec_api::encode(&block),"commit_json_b64":cec_api::encode(&commit),"replay":{"state_hash_hex":"00".repeat(32),"root_hex":"00".repeat(32),"tree_size":1000,"engine_block_hash_hex":"00".repeat(32)}});
        let serialized = serde_json::to_vec(&checkpoint).unwrap();
        assert!(serialized.len() > 28 * 1024 * 1024);
        checkpoint_page_bytes(0, serialized.len()).unwrap();
        let page = json!({"checkpoints":[checkpoint],"next_height":2,"tip_height":1});
        assert!(
            serde_json::to_vec(&cec_api::Response::success(page))
                .unwrap()
                .len()
                < MAX_CHECKPOINT_PAGE_BYTES
        );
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
