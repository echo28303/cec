use super::*;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use std::fmt;

pub(super) fn request_depth(v: &Value, depth: usize) -> Result<(), RpcError> {
    let mut nodes = REQUEST_CAP;
    depth_with_budget(v, depth, &mut nodes)
}
fn depth_with_budget(v: &Value, depth: usize, nodes: &mut usize) -> Result<(), RpcError> {
    if *nodes == 0 {
        return Err(RpcError::RequestLimit);
    }
    *nodes -= 1;
    if depth > JSON_DEPTH {
        return Err(RpcError::DepthLimit);
    }
    match v {
        Value::Array(items) => {
            for item in items {
                depth_with_budget(item, depth + 1, nodes)?;
            }
        }
        Value::Object(items) => {
            for item in items.values() {
                depth_with_budget(item, depth + 1, nodes)?;
            }
        }
        _ => {}
    }
    Ok(())
}

// Reject duplicate keys during parsing, before Value can discard evidence.
struct Seed(usize);
impl<'de> DeserializeSeed<'de> for Seed {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        if self.0 > JSON_DEPTH {
            return Err(de::Error::custom("depth"));
        }
        d.deserialize_any(JsonVisitor(self.0))
    }
}
struct JsonVisitor(usize);
impl<'de> Visitor<'de> for JsonVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("bounded JSON")
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("number"))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = seq.next_element_seed(Seed(self.0 + 1))? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = serde_json::Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if out.contains_key(&k) {
                return Err(de::Error::custom("duplicate"));
            }
            let v = map.next_value_seed(Seed(self.0 + 1))?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

pub(super) fn response(body: &[u8], id: u64, method: RpcMethod) -> Result<Value, RpcError> {
    if body.len() > RESPONSE_CAP {
        return Err(RpcError::ResponseLimit);
    }
    let mut d = serde_json::Deserializer::from_slice(body);
    let v = Seed(0).deserialize(&mut d).map_err(|e| {
        // Only fixed parser labels are inspected; the input is never returned.
        let label = e.to_string();
        if label.starts_with("duplicate") {
            RpcError::DuplicateKey
        } else if label.starts_with("depth") {
            RpcError::DepthLimit
        } else {
            RpcError::Malformed
        }
    })?;
    d.end().map_err(|_| RpcError::Malformed)?;
    let envelope = v.as_object().ok_or(RpcError::Envelope)?;
    if envelope.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || envelope.get("id").and_then(Value::as_u64) != Some(id)
        || envelope.contains_key("result") == envelope.contains_key("error")
        || envelope
            .keys()
            .any(|k| !["jsonrpc", "id", "result", "error"].contains(&k.as_str()))
    {
        return Err(RpcError::Envelope);
    }
    if let Some(error) = envelope.get("error") {
        let error = error.as_object().ok_or(RpcError::Envelope)?;
        let code = error
            .get("code")
            .and_then(Value::as_i64)
            .ok_or(RpcError::Envelope)?;
        if !error.get("message").is_some_and(Value::is_string) {
            return Err(RpcError::Envelope);
        }
        return Err(if [-32601, -32602].contains(&code) {
            RpcError::CapabilityUnsupported
        } else {
            RpcError::Remote { code }
        });
    }
    let result = envelope.get("result").ok_or(RpcError::Envelope)?.clone();
    if result.is_null()
        && !matches!(
            method,
            RpcMethod::GetTransactionByHash | RpcMethod::GetTransactionReceipt
        )
    {
        return Err(RpcError::UnexpectedNull);
    }
    quantities(&result, None)?;
    match method {
        RpcMethod::ChainId
        | RpcMethod::GetBalance
        | RpcMethod::GetTransactionCount
        | RpcMethod::EstimateGas => {
            canonical_quantity(&result)?;
        }
        RpcMethod::GetLogs => {
            let logs = result.as_array().ok_or(RpcError::Malformed)?;
            if logs.len() > LOG_CAP {
                return Err(RpcError::CountLimit);
            }
        }
        RpcMethod::GetBlockByHash | RpcMethod::GetBlockByNumber => {
            let txs = result
                .get("transactions")
                .and_then(Value::as_array)
                .ok_or(RpcError::Malformed)?;
            if txs.len() > TRANSACTION_CAP {
                return Err(RpcError::CountLimit);
            }
        }
        RpcMethod::GetTransactionReceipt if !result.is_null() => {
            let logs = result
                .get("logs")
                .and_then(Value::as_array)
                .ok_or(RpcError::Malformed)?;
            if logs.len() > LOG_CAP {
                return Err(RpcError::CountLimit);
            }
        }
        RpcMethod::TxpoolContentFrom => {
            let map = result.as_object().ok_or(RpcError::Malformed)?;
            if map.len() != 2 || !map.contains_key("pending") || !map.contains_key("queued") {
                return Err(RpcError::Malformed);
            }
            let mut total = 0usize;
            for category in ["pending", "queued"] {
                let nonces = map[category].as_object().ok_or(RpcError::Malformed)?;
                for (nonce, tx) in nonces {
                    // Geth serializes decimal nonce keys, including zero.
                    if nonce.is_empty()
                        || nonce.len() > 1 && nonce.starts_with('0')
                        || !nonce.bytes().all(|b| b.is_ascii_digit())
                        || nonce.parse::<u64>().is_err()
                        || !tx.is_object()
                    {
                        return Err(RpcError::Malformed);
                    }
                    total = total.checked_add(1).ok_or(RpcError::CountLimit)?;
                    if total > POOL_CAP {
                        return Err(RpcError::CountLimit);
                    }
                }
            }
        }
        _ => {}
    }
    Ok(result)
}
fn quantities(v: &Value, key: Option<&str>) -> Result<(), RpcError> {
    const KEYS: &[&str] = &[
        "number",
        "timestamp",
        "nonce",
        "gas",
        "gasPrice",
        "maxFeePerGas",
        "maxPriorityFeePerGas",
        "value",
        "blockNumber",
        "transactionIndex",
        "logIndex",
        "status",
        "gasUsed",
        "cumulativeGasUsed",
        "effectiveGasPrice",
        "baseFeePerGas",
        "oldestBlock",
        "currentBlock",
        "highestBlock",
        "startingBlock",
        "type",
        "chainId",
        "blobGasUsed",
        "excessBlobGas",
        "blobGasPrice",
        "difficulty",
        "totalDifficulty",
        "size",
        "gasLimit",
    ];
    if key.is_some_and(|k| KEYS.contains(&k)) && !v.is_null() {
        match v {
            Value::Array(items) => {
                for n in items {
                    canonical_quantity(n)?;
                }
            }
            _ => {
                canonical_quantity(v)?;
            }
        }
        return Ok(());
    }
    if key == Some("reward") {
        let rows = v.as_array().ok_or(RpcError::Malformed)?;
        for row in rows {
            for n in row.as_array().ok_or(RpcError::Malformed)? {
                canonical_quantity(n)?;
            }
        }
        return Ok(());
    }
    match v {
        Value::Object(map) => {
            for (k, v) in map {
                quantities(v, Some(k))?;
            }
        }
        Value::Array(items) => {
            for v in items {
                quantities(v, None)?;
            }
        }
        _ => {}
    }
    Ok(())
}
