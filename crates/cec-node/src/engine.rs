//! Loopback-only native RPC access. Returned blocks remain untrusted until the
//! independent pinned native verifier and deterministic ledger replay accept.
use cec_api::{Code, Result};
use serde_json::{Value, json};
use std::{net::SocketAddr, time::Duration};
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
        if block
            .len()
            .checked_add(commit.len())
            .is_none_or(|n| n > 8 * 1024 * 1024)
        {
            return Err(Code::Busy);
        }
        for raw in [&block, &commit] {
            let v: Value = serde_json::from_slice(raw).map_err(|_| Code::Malformed)?;
            if !v["error"].is_null() || v["result"].is_null() {
                return Err(Code::NotFound);
            }
        }
        Ok(
            json!({"height":height,"block_json_b64":cec_api::encode(&block),"commit_json_b64":cec_api::encode(&commit)}),
        )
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
