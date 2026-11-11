//! Bounded loopback-only JSON-RPC observer for the actual local Anvil integration.
//! Synthetic `latest` assurance is explicit and cannot be used on public profiles.
use crate::*;
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};

pub struct LocalRpc {
    endpoint: SocketAddr,
}
impl LocalRpc {
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }
    /// Restores a retained local observer without network access. This confers
    /// no write authority; adapters must independently verify chain and genesis.
    pub fn retained(endpoint: SocketAddr) -> Result<Self, Error> {
        if !endpoint.ip().is_loopback() {
            return Err(Error::Identity);
        }
        Ok(Self { endpoint })
    }
    pub fn new(endpoint: SocketAddr) -> Result<Self, Error> {
        if !endpoint.ip().is_loopback() {
            return Err(Error::Identity);
        }
        let rpc = Self { endpoint };
        if rpc.chain_id()? != LOCAL_CHAIN {
            return Err(Error::Identity);
        }
        Ok(rpc)
    }
    pub fn call(&self, method: &str, params: Value) -> Result<Value, Error> {
        self.call_with_guard(method, params, || true)
    }
    /// Rechecks an ephemeral disclosure guard after serialization/connection and
    /// immediately before writing the secret-bearing body to the socket.
    pub fn call_with_guard(
        &self,
        method: &str,
        params: Value,
        guard: impl FnOnce() -> bool,
    ) -> Result<Value, Error> {
        let body =
            serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
                .map_err(|_| Error::Rpc)?;
        if body.len() > 1_048_576 {
            return Err(Error::Rpc);
        }
        let mut stream = TcpStream::connect_timeout(&self.endpoint, Duration::from_secs(10))
            .map_err(|_| Error::Rpc)?;
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|_| Error::Rpc)?;
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .map_err(|_| Error::Rpc)?;
        write!(stream,"POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",self.endpoint,body.len()).map_err(|_|Error::Rpc)?;
        if !guard() {
            return Err(Error::DisclosureDeadline);
        }
        stream.write_all(&body).map_err(|_| Error::Rpc)?;
        let mut response = vec![];
        stream
            .take(16_777_217)
            .read_to_end(&mut response)
            .map_err(|_| Error::Rpc)?;
        if response.len() > 16_777_216 {
            return Err(Error::Rpc);
        }
        let boundary = response
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(Error::Rpc)?;
        let headers = std::str::from_utf8(&response[..boundary]).map_err(|_| Error::Rpc)?;
        if !headers.starts_with("HTTP/1.1 200 ")
            || headers.to_ascii_lowercase().contains("transfer-encoding")
        {
            return Err(Error::Rpc);
        }
        let value: Value =
            serde_json::from_slice(&response[boundary + 4..]).map_err(|_| Error::Rpc)?;
        if method == "eth_call" && value["error"]["code"].as_i64() == Some(3) {
            return Err(Error::CallReverted);
        }
        if value.get("error").is_some() {
            return Err(Error::Rpc);
        }
        value.get("result").cloned().ok_or(Error::Rpc)
    }
    pub fn identity(
        &self,
        token: Address,
        escrow: Address,
        expected_decimals: u8,
    ) -> Result<Identity, Error> {
        let at = self.finalized()?.hash;
        Ok(Identity {
            chain: LOCAL_CHAIN,
            token,
            escrow,
            token_code_hash: code_hash(&self.code(token, at)?),
            escrow_code_hash: code_hash(&self.code(escrow, at)?),
            implementation: None,
            local_fixture: true,
            expected_decimals,
        })
    }
}
fn bytes(v: &Value) -> Result<Vec<u8>, Error> {
    let s = v.as_str().ok_or(Error::Rpc)?;
    hex::decode(s.strip_prefix("0x").ok_or(Error::Rpc)?).map_err(|_| Error::Rpc)
}
fn hash(v: &Value) -> Result<Hash, Error> {
    bytes(v)?.try_into().map_err(|_| Error::Rpc)
}
fn address(v: &Value) -> Result<Address, Error> {
    bytes(v)?.try_into().map_err(|_| Error::Rpc)
}
fn num(v: &Value) -> Result<u64, Error> {
    let s = v.as_str().ok_or(Error::Rpc)?;
    u64::from_str_radix(s.strip_prefix("0x").ok_or(Error::Rpc)?, 16).map_err(|_| Error::Rpc)
}
fn hexbytes(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
fn block(v: &Value) -> Result<Header, Error> {
    Ok(Header {
        number: num(&v["number"])?,
        hash: hash(&v["hash"])?,
        parent: hash(&v["parentHash"])?,
        timestamp: num(&v["timestamp"])?,
    })
}
fn at(h: Hash) -> Value {
    json!({"blockHash":hexbytes(&h),"requireCanonical":true})
}
impl BaseRpc for LocalRpc {
    fn chain_id(&self) -> Result<u64, Error> {
        num(&self.call("eth_chainId", json!([]))?)
    }
    fn code(&self, address: Address, h: Hash) -> Result<Vec<u8>, Error> {
        bytes(&self.call("eth_getCode", json!([hexbytes(&address), at(h)]))?)
    }
    fn storage(&self, address: Address, slot: Hash, h: Hash) -> Result<Hash, Error> {
        hash(&self.call(
            "eth_getStorageAt",
            json!([hexbytes(&address), hexbytes(&slot), at(h)]),
        )?)
    }
    fn decimals(&self, token: Address, h: Hash) -> Result<u8, Error> {
        let result = bytes(&self.call(
            "eth_call",
            json!([{"to":hexbytes(&token),"data":"0x313ce567"},at(h)]),
        )?)?;
        if result.len() != 32 || result[..31] != [0; 31] {
            return Err(Error::Identity);
        }
        Ok(result[31])
    }
    fn finalized(&self) -> Result<Header, Error> {
        block(&self.call("eth_getBlockByNumber", json!(["latest", false]))?)
    }
    fn header(&self, h: Hash) -> Result<Header, Error> {
        let header = block(&self.call("eth_getBlockByHash", json!([hexbytes(&h), false]))?)?;
        if header.hash != h {
            return Err(Error::Canonical);
        }
        Ok(header)
    }
    fn canonical_header(&self, n: u64) -> Result<Header, Error> {
        let header =
            block(&self.call("eth_getBlockByNumber", json!([format!("0x{n:x}"), false]))?)?;
        if header.number != n {
            return Err(Error::Canonical);
        }
        Ok(header)
    }
    fn receipt(&self, tx: Hash) -> Result<Receipt, Error> {
        let v = self.call("eth_getTransactionReceipt", json!([hexbytes(&tx)]))?;
        let h = hash(&v["blockHash"])?;
        let logs = v["logs"].as_array().ok_or(Error::Rpc)?;
        if logs.len() > 4096 {
            return Err(Error::Rpc);
        }
        let mut parsed = Vec::with_capacity(logs.len());
        for l in logs {
            if l["removed"].as_bool() == Some(true)
                || hash(&l["blockHash"])? != h
                || hash(&l["transactionHash"])? != tx
            {
                return Err(Error::Canonical);
            }
            let topics = l["topics"].as_array().ok_or(Error::Rpc)?;
            if topics.len() > 4 {
                return Err(Error::Rpc);
            }
            parsed.push(Log {
                address: address(&l["address"])?,
                topics: topics.iter().map(hash).collect::<Result<_, _>>()?,
                data: bytes(&l["data"])?,
            });
        }
        Ok(Receipt {
            transaction: hash(&v["transactionHash"])?,
            block: self.header(h)?,
            success: num(&v["status"])? == 1,
            logs: parsed,
        })
    }
    fn record(&self, escrow: Address, id: Hash, h: Hash) -> Result<Record, Error> {
        let d = calldata("swaps(bytes32)", &[id]);
        let result = bytes(&self.call(
            "eth_call",
            json!([{"to":hexbytes(&escrow),"data":hexbytes(&d)},at(h)]),
        )?)?;
        if result.len() != 256 {
            return Err(Error::Rpc);
        }
        let words: Vec<&[u8]> = result.chunks_exact(32).collect();
        if words[0][..12] != [0; 12]
            || words[1][..12] != [0; 12]
            || words[2][..16] != [0; 16]
            || words[4][..24] != [0; 24]
            || words[7][..31] != [0; 31]
            || words[7][31] > 3
        {
            return Err(Error::Rpc);
        }
        Ok(Record {
            terms: Terms {
                funder: words[0][12..].try_into().map_err(|_| Error::Rpc)?,
                recipient: words[1][12..].try_into().map_err(|_| Error::Rpc)?,
                amount: u128::from_be_bytes(words[2][16..].try_into().map_err(|_| Error::Rpc)?),
                hashlock: words[3].try_into().map_err(|_| Error::Rpc)?,
                refund_at: u64::from_be_bytes(words[4][24..].try_into().map_err(|_| Error::Rpc)?),
                nonce: words[5].try_into().map_err(|_| Error::Rpc)?,
                offer: words[6].try_into().map_err(|_| Error::Rpc)?,
            },
            state: words[7][31],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn header_lookups_bind_requested_hash_and_height() {
        for by_hash in [true, false] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut connection, _) = listener.accept().unwrap();
                let mut request = vec![];
                loop {
                    let mut chunk = [0; 1024];
                    let count = connection.read(&mut chunk).unwrap();
                    assert_ne!(count, 0);
                    request.extend_from_slice(&chunk[..count]);
                    if let Some(boundary) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = std::str::from_utf8(&request[..boundary]).unwrap();
                        let length: usize = headers
                            .lines()
                            .find_map(|line| {
                                line.to_lowercase()
                                    .strip_prefix("content-length: ")
                                    .map(str::to_owned)
                            })
                            .unwrap()
                            .parse()
                            .unwrap();
                        if request.len() >= boundary + 4 + length {
                            break;
                        }
                    }
                }
                let body = json!({"jsonrpc":"2.0","id":1,"result": {
                    "number":"0x2","hash":hexbytes(&[9;32]),
                    "parentHash":hexbytes(&[0;32]),"timestamp":"0x64"
                }})
                .to_string();
                write!(
                    connection,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .unwrap();
            });
            let rpc = LocalRpc { endpoint };
            let result = if by_hash {
                rpc.header([7; 32])
            } else {
                rpc.canonical_header(1)
            };
            assert_eq!(result, Err(Error::Canonical));
            server.join().unwrap();
        }
    }
    #[test]
    fn disclosure_guard_runs_at_body_write_after_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            let mut request = vec![];
            connection.read_to_end(&mut request).unwrap();
            let boundary = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            assert!(request[boundary + 4..].is_empty());
        });
        let rpc = LocalRpc { endpoint };
        assert_eq!(
            rpc.call_with_guard(
                "eth_signTransaction",
                json!([{"data":"test-only-body"}]),
                || false
            ),
            Err(Error::DisclosureDeadline)
        );
        server.join().unwrap();
    }
}
