//! Bounded fixed-source routing checks and a one-height native commit hint.
//! Neither HTTP response is payment validity or committed-root authority.

use super::control::MAX_COMMIT;
use cec_api::{Code, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{collections::BTreeSet, net::SocketAddr, time::Duration};

const STATUS_BYTES: usize = 64 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub node_id: String,
    pub rpc: SocketAddr,
}

pub fn validate_sources(sources: &[Source], own_id: &str, own_rpc: SocketAddr) -> Result<()> {
    let valid_id = |value: &str| {
        value.len() == 40
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if sources.len() > 15 || !valid_id(own_id) || !own_rpc.ip().is_loopback() || own_rpc.port() == 0
    {
        return Err(Code::Malformed);
    }
    let mut ids = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    for source in sources {
        if !valid_id(&source.node_id)
            || source.node_id == own_id
            || !source.rpc.ip().is_loopback()
            || source.rpc.port() == 0
            || source.rpc == own_rpc
            || !ids.insert(&source.node_id)
            || !addresses.insert(source.rpc)
        {
            return Err(Code::Malformed);
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusEnvelope {
    jsonrpc: String,
    id: u64,
    result: StatusResult,
}

#[derive(Deserialize)]
struct StatusResult {
    node_info: NodeInfo,
    sync_info: SyncInfo,
}

#[derive(Deserialize)]
struct NodeInfo {
    id: String,
    network: String,
}

#[derive(Deserialize)]
struct SyncInfo {
    latest_block_height: String,
    catching_up: bool,
}

fn status_ahead(raw: &[u8], source: &Source, chain: &str, height: u64) -> Result<bool> {
    if raw.is_empty() || raw.len() > STATUS_BYTES {
        return Err(Code::Malformed);
    }
    let envelope: StatusEnvelope = serde_json::from_slice(raw).map_err(|_| Code::Malformed)?;
    let node = envelope.result.node_info;
    let progress = envelope.result.sync_info;
    let remote_height = progress
        .latest_block_height
        .parse::<u64>()
        .map_err(|_| Code::Malformed)?;
    if envelope.jsonrpc != "2.0"
        || envelope.id != 1
        || node.id != source.node_id
        || node.network != chain
        || remote_height.to_string() != progress.latest_block_height
        || remote_height >= i64::MAX as u64
    {
        return Err(Code::Malformed);
    }
    Ok(!progress.catching_up && remote_height > height)
}

async fn request(
    source: &Source,
    method: &str,
    params: serde_json::Value,
    maximum: usize,
    remaining: Duration,
) -> Result<Vec<u8>> {
    let timeout = remaining.min(REQUEST_TIMEOUT);
    if timeout.is_zero() {
        return Err(Code::Unavailable);
    }
    let body = serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
        .map_err(|_| Code::Malformed)?;
    cec_api::http::post_raw(source.rpc, "/", body, maximum, timeout, None).await
}

/// Claim one scheduler HTTP slot before calling. This only decides whether a
/// configured peer is a useful source; the following signed hint remains untrusted.
pub async fn is_ahead(
    source: &Source,
    chain: &str,
    height: u64,
    remaining: Duration,
) -> Result<bool> {
    let raw = request(source, "status", json!({}), STATUS_BYTES, remaining).await?;
    status_ahead(&raw, source, chain, height)
}

/// Claim a second HTTP slot. Fetch exactly H+1; there is no recursive fetch,
/// peer discovery or endpoint taken from a payment or response. Preserve bytes
/// for the native strict full-commit verifier, which alone gates lifecycle work.
pub async fn next_commit(source: &Source, height: u64, remaining: Duration) -> Result<Vec<u8>> {
    let next = height
        .checked_add(1)
        .filter(|next| *next <= i64::MAX as u64)
        .ok_or(Code::Malformed)?;
    request(
        source,
        "commit",
        json!({"height":next.to_string()}),
        MAX_COMMIT,
        remaining,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    fn source() -> Source {
        Source {
            node_id: "11".repeat(20),
            rpc: "127.0.0.1:12345".parse().unwrap(),
        }
    }
    fn status() -> serde_json::Value {
        json!({"jsonrpc":"2.0","id":1,"result":{"node_info":{"id":"11".repeat(20),"network":"chain","other":"ignored native routing field"},"sync_info":{"latest_block_height":"8","catching_up":false}}})
    }

    #[test]
    fn routing_status_is_exactly_bound_but_never_a_proof() {
        let parse = |value: &serde_json::Value| {
            status_ahead(&serde_json::to_vec(value).unwrap(), &source(), "chain", 7)
        };
        assert_eq!(parse(&status()), Ok(true));
        for (pointer, replacement) in [
            ("/id", json!(2)),
            ("/result/node_info/id", json!("22".repeat(20))),
            ("/result/node_info/network", json!("wrong")),
            ("/result/sync_info/latest_block_height", json!("08")),
            (
                "/result/sync_info/latest_block_height",
                json!("9223372036854775807"),
            ),
        ] {
            let mut value = status();
            *value.pointer_mut(pointer).unwrap() = replacement;
            assert_eq!(parse(&value), Err(Code::Malformed));
        }
        for (pointer, replacement) in [
            ("/result/sync_info/catching_up", json!(true)),
            ("/result/sync_info/latest_block_height", json!("7")),
        ] {
            let mut value = status();
            *value.pointer_mut(pointer).unwrap() = replacement;
            assert_eq!(parse(&value), Ok(false));
        }
    }

    #[test]
    fn peers_cannot_be_duplicated_self_selected_or_nonlocal() {
        let own = "22".repeat(20);
        let rpc = "127.0.0.1:12346".parse().unwrap();
        assert!(validate_sources(&[], &own, rpc).is_ok());
        assert!(validate_sources(&[source()], &own, rpc).is_ok());
        assert!(validate_sources(&[source(), source()], &own, rpc).is_err());
        assert!(validate_sources(&[source()], &source().node_id, rpc).is_err());
        for address in ["192.0.2.1:12345", "127.0.0.1:0", "127.0.0.1:12346"] {
            let mut peer = source();
            peer.rpc = address.parse().unwrap();
            assert!(validate_sources(&[peer], &own, rpc).is_err());
        }
    }

    #[tokio::test]
    async fn no_budget_or_height_overflow_performs_no_fetch() {
        assert_eq!(
            is_ahead(&source(), "chain", 7, Duration::ZERO).await,
            Err(Code::Unavailable)
        );
        assert_eq!(
            next_commit(&source(), 7, Duration::ZERO).await,
            Err(Code::Unavailable)
        );
        assert_eq!(
            next_commit(&source(), u64::MAX, REQUEST_TIMEOUT).await,
            Err(Code::Malformed)
        );
    }

    #[tokio::test]
    async fn actual_loopback_requests_use_fixed_methods_and_exact_next_height() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = source();
        peer.rpc = listener.local_addr().unwrap();
        let commit = b" {\n\"public_synthetic_hint_only\":true} ";
        let server = tokio::spawn(async move {
            for method in ["status", "commit"] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    assert!(header.len() < 4096);
                    header.push(stream.read_u8().await.unwrap());
                }
                let text = std::str::from_utf8(&header).unwrap();
                assert!(text.starts_with("POST / HTTP/1.1\r\n"));
                let length = text
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap();
                assert!(length < 1024);
                let mut body = vec![0; length];
                stream.read_exact(&mut body).await.unwrap();
                let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(request["method"], method);
                assert_eq!(request["id"], 1);
                let response = if method == "status" {
                    serde_json::to_vec(&status()).unwrap()
                } else {
                    assert_eq!(request["params"], json!({"height":"8"}));
                    commit.to_vec()
                };
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    response.len()
                );
                stream.write_all(header.as_bytes()).await.unwrap();
                stream.write_all(&response).await.unwrap();
            }
        });
        assert!(is_ahead(&peer, "chain", 7, REQUEST_TIMEOUT).await.unwrap());
        assert_eq!(
            next_commit(&peer, 7, REQUEST_TIMEOUT).await.unwrap(),
            commit
        );
        tokio::time::timeout(REQUEST_TIMEOUT, server)
            .await
            .unwrap()
            .unwrap();
    }
}
