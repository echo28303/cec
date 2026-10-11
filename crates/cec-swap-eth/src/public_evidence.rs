//! Trusted-provider evidence, kept distinct from submission permission. No
//! receipt-trie or consensus proof is claimed by these certificates.
use crate::public_rpc::{RpcMethod, RpcTransport};
use crate::{
    Address, Hash, Header, Terms, at, calldata, digest, domain, hh, hx, quantity, raw, word,
};
use cec_swap_core::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, time::Instant};

pub const SEPOLIA: u64 = 11_155_111;
pub const GENESIS: Hash = [
    0x25, 0xa5, 0xcc, 0x10, 0x6e, 0xea, 0x71, 0x38, 0xac, 0xab, 0x33, 0x23, 0x1d, 0x71, 0x60, 0xd6,
    0x9c, 0xb7, 0x77, 0xee, 0x0c, 0x2c, 0x55, 0x3f, 0xcd, 0xdf, 0x51, 0x38, 0x99, 0x3e, 0x6d, 0xd9,
];

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeploymentPins {
    pub chain: u64,
    pub genesis: Hash,
    pub escrow: Address,
    pub deployment_transaction: Hash,
    pub deployment: Header,
    pub creation_input: Vec<u8>,
    pub creation_value: u128,
    pub runtime: Vec<u8>,
    pub build_provenance: Hash,
}
impl DeploymentPins {
    pub fn validate(&self) -> Result<()> {
        let artifact: Value = serde_json::from_str(include_str!(
            "../../../contracts/native-eth-swap/artifacts/NativeEthSwap.bytecode.json"
        ))
        .map_err(|_| Error::Network)?;
        if self.chain != SEPOLIA
            || self.genesis != GENESIS
            || self.escrow == [0; 20]
            || self.deployment_transaction == [0; 32]
            || self.deployment.hash == [0; 32]
            || self.build_provenance
                != digest(include_bytes!(
                    "../../../contracts/native-eth-swap/artifacts/build-provenance.json"
                ))
            || self.creation_value != 0
            || self.runtime != raw(&artifact["runtime"])?
            || self.creation_input != raw(&artifact["creation"])?
        {
            return Err(Error::Network);
        }
        Ok(())
    }
    /// Every shipped activation path remains closed, independently of pins.
    pub fn activate(&self) -> Result<()> {
        self.validate()?;
        Err(Error::ProductionDisabled)
    }
}

pub(crate) fn request<T: RpcTransport>(
    rpc: &T,
    method: RpcMethod,
    params: Value,
    deadline: Instant,
) -> Result<Value> {
    rpc.request(method, params, deadline, &mut || true)
        .map_err(|_| Error::Adapter)
}
pub(crate) fn parse_header(v: &Value) -> Result<Header> {
    Ok(Header {
        number: quantity(&v["number"])?
            .try_into()
            .map_err(|_| Error::Observation)?,
        hash: hh(&v["hash"])?,
        parent: hh(&v["parentHash"])?,
        timestamp: quantity(&v["timestamp"])?
            .try_into()
            .map_err(|_| Error::Observation)?,
    })
}
pub(crate) fn header_number<T: RpcTransport>(rpc: &T, n: u64, d: Instant) -> Result<Header> {
    parse_header(&request(
        rpc,
        RpcMethod::GetBlockByNumber,
        json!([format!("0x{n:x}"), false]),
        d,
    )?)
}
pub(crate) fn header_tag<T: RpcTransport>(rpc: &T, tag: &str, d: Instant) -> Result<Header> {
    parse_header(&request(
        rpc,
        RpcMethod::GetBlockByNumber,
        json!([tag, false]),
        d,
    )?)
}
pub(crate) fn contract<T: RpcTransport>(
    rpc: &T,
    p: &DeploymentPins,
    sig: &str,
    w: &[Hash],
    h: Hash,
    d: Instant,
) -> Result<Vec<u8>> {
    raw(&request(
        rpc,
        RpcMethod::Call,
        json!([{"to":hx(&p.escrow),"data":hx(&calldata(sig,w))},at(h)]),
        d,
    )?)
}
pub(crate) fn number<T: RpcTransport>(
    rpc: &T,
    p: &DeploymentPins,
    sig: &str,
    w: &[Hash],
    h: Hash,
    d: Instant,
) -> Result<u128> {
    let b = contract(rpc, p, sig, w, h, d)?;
    if b.len() != 32 || b[..16] != [0; 16] {
        return Err(Error::Observation);
    }
    Ok(u128::from_be_bytes(
        b[16..].try_into().map_err(|_| Error::Observation)?,
    ))
}
pub fn verify_identity<T: RpcTransport>(
    rpc: &T,
    p: &DeploymentPins,
    h: Hash,
    d: Instant,
) -> Result<()> {
    p.validate()?;
    if quantity(&request(rpc, RpcMethod::ChainId, json!([]), d)?)? != SEPOLIA as u128
        || header_number(rpc, 0, d)?.hash != GENESIS
        || raw(&request(
            rpc,
            RpcMethod::GetCode,
            json!([hx(&p.escrow), at(h)]),
            d,
        )?)? != p.runtime
        || contract(rpc, p, "DOMAIN()", &[], h, d)? != domain()
        || contract(rpc, p, "VERSION()", &[], h, d)? != word(1)
    {
        return Err(Error::Network);
    }
    Ok(())
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublicHeads {
    pub latest: Header,
    pub safe: Header,
    pub finalized: Header,
    pub started_at: u64,
    pub ended_at: u64,
}
impl PublicHeads {
    pub fn fresh_latest(&self, n: u64) -> bool {
        self.ended_at >= self.started_at
            && self.ended_at - self.started_at <= 30
            && n >= self.ended_at
            && n - self.ended_at <= 30
            && n >= self.latest.timestamp
            && n - self.latest.timestamp <= 90
    }
    pub fn fresh_finalized(&self, n: u64) -> bool {
        n >= self.finalized.timestamp && n - self.finalized.timestamp <= 1800
    }
}

/// Complete retained links start at the owner-approved deployment. Old receipt
/// facts use these links; the per-job 2048 bound never expires earlier evidence.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificates {
    pub headers: BTreeMap<u64, Header>,
    #[serde(default)]
    pub retained_header_count: u64,
    pub accepted_finalized: Option<Header>,
    pub scan_next: u64,
    pub quarantined: bool,
    pub contradictions: Vec<Hash>,
}
impl Certificates {
    pub fn anchored(deployment: Header) -> Self {
        let n = deployment.number;
        Self {
            headers: BTreeMap::from([(n, deployment)]),
            retained_header_count: 1,
            scan_next: n,
            ..Self::default()
        }
    }
    pub fn extends(&self, a: &Header, b: &Header) -> bool {
        if a.number > b.number {
            return false;
        }
        let mut previous = a;
        for n in a.number..=b.number {
            let Some(h) = self.headers.get(&n) else {
                return false;
            };
            if n == a.number {
                if h != a {
                    return false;
                }
            } else if h.parent != previous.hash || h.timestamp < previous.timestamp {
                return false;
            }
            previous = h;
        }
        previous == b
    }
    pub fn catch_up<T: RpcTransport>(
        &mut self,
        rpc: &T,
        target: &Header,
        d: Instant,
    ) -> Result<bool> {
        if self.quarantined {
            return Err(Error::Observation);
        }
        let Some(mut last) = self.headers.values().next_back().cloned() else {
            return Err(Error::Observation);
        };
        // Rebuild the nonfinal tail from the immutable finalized anchor after a fork.
        if header_number(rpc, last.number, d)? != last {
            let anchor = self
                .accepted_finalized
                .as_ref()
                .unwrap_or(self.headers.values().next().ok_or(Error::Observation)?)
                .clone();
            if header_number(rpc, anchor.number, d)? != anchor {
                self.quarantined = true;
                self.contradictions.push(target.hash);
                return Err(Error::Observation);
            }
            self.headers.retain(|n, _| *n <= anchor.number);
            self.scan_next = self.scan_next.min(anchor.number + 1);
            last = anchor;
        }
        if target.number < last.number {
            return Ok(self.headers.get(&target.number) == Some(target));
        }
        let end = last
            .number
            .checked_add(2048)
            .ok_or(Error::Limit)?
            .min(target.number);
        let mut new = Vec::new();
        for page in ((last.number + 1)..=end).collect::<Vec<_>>().chunks(256) {
            for n in page {
                let h = header_number(rpc, *n, d)?;
                if h.number != *n || h.parent != last.hash || h.timestamp < last.timestamp {
                    return Err(Error::Observation);
                }
                last = h.clone();
                new.push(h);
            }
        }
        let retained = self
            .retained_header_count
            .checked_add(new.len() as u64)
            .ok_or(Error::Limit)?;
        if retained > 131072 {
            return Err(Error::Limit);
        }
        self.retained_header_count = retained;
        for h in new {
            self.headers.insert(h.number, h);
        }
        Ok(last == *target)
    }
    pub fn accept_finalized(&mut self, f: &Header) -> Result<()> {
        if let Some(old) = &self.accepted_finalized {
            if !self.extends(old, f) {
                self.quarantined = true;
                self.contradictions.push(f.hash);
                return Err(Error::Observation);
            }
        }
        self.accepted_finalized = Some(f.clone());
        Ok(())
    }
    pub fn coherent<T: RpcTransport>(
        &mut self,
        rpc: &T,
        heads: &PublicHeads,
        d: Instant,
    ) -> Result<bool> {
        let complete = self.catch_up(rpc, &heads.latest, d)?;
        if !complete {
            return Ok(false);
        }
        if !self.extends(&heads.finalized, &heads.safe) || !self.extends(&heads.safe, &heads.latest)
        {
            return Err(Error::Observation);
        }
        self.accept_finalized(&heads.finalized)?;
        self.recheck(rpc, heads, d)?;
        Ok(true)
    }
    pub fn recheck<T: RpcTransport>(&mut self, rpc: &T, h: &PublicHeads, d: Instant) -> Result<()> {
        for captured in [&h.latest, &h.safe, &h.finalized] {
            if header_number(rpc, captured.number, d)? != *captured {
                return Err(Error::Observation);
            }
        }
        let f = header_tag(rpc, "finalized", d)?;
        if f != h.finalized && !self.extends(&h.finalized, &f) {
            return Err(Error::Observation);
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptCertificate {
    pub transaction: Hash,
    pub block: Header,
    pub success: bool,
    pub gas_used: u64,
    pub effective_gas_price: u128,
    pub logs: Vec<CertifiedLog>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertifiedLog {
    pub address: Address,
    pub topics: Vec<Hash>,
    pub data: Vec<u8>,
}
impl ReceiptCertificate {
    pub fn gas_cost(&self) -> Result<u128> {
        (self.gas_used as u128)
            .checked_mul(self.effective_gas_price)
            .ok_or(Error::Fee)
    }
    pub fn finalized(&self, c: &Certificates, f: &Header) -> bool {
        c.extends(&self.block, f)
    }
}
pub fn receipt<T: RpcTransport>(
    rpc: &T,
    tx: Hash,
    c: &Certificates,
    l: &Header,
    d: Instant,
) -> Result<Option<ReceiptCertificate>> {
    let v = request(rpc, RpcMethod::GetTransactionReceipt, json!([hx(&tx)]), d)?;
    if v.is_null() {
        return Ok(None);
    }
    let height: u64 = quantity(&v["blockNumber"])?
        .try_into()
        .map_err(|_| Error::Observation)?;
    let block = c.headers.get(&height).ok_or(Error::Observation)?.clone();
    if hh(&v["transactionHash"])? != tx
        || hh(&v["blockHash"])? != block.hash
        || !c.extends(&block, l)
        || header_number(rpc, height, d)? != block
    {
        return Err(Error::Observation);
    }
    let status = quantity(&v["status"])?;
    if status > 1 {
        return Err(Error::Observation);
    }
    let mut logs = Vec::new();
    for log in v["logs"].as_array().ok_or(Error::Observation)? {
        if log["removed"].as_bool() == Some(true)
            || hh(&log["transactionHash"])? != tx
            || hh(&log["blockHash"])? != block.hash
        {
            return Err(Error::Observation);
        }
        let topics = log["topics"]
            .as_array()
            .ok_or(Error::Observation)?
            .iter()
            .map(hh)
            .collect::<Result<Vec<_>>>()?;
        logs.push(CertifiedLog {
            address: raw(&log["address"])?
                .try_into()
                .map_err(|_| Error::Observation)?,
            topics,
            data: raw(&log["data"])?,
        });
    }
    Ok(Some(ReceiptCertificate {
        transaction: tx,
        block,
        success: status == 1,
        gas_used: quantity(&v["gasUsed"])?
            .try_into()
            .map_err(|_| Error::Observation)?,
        effective_gas_price: quantity(&v["effectiveGasPrice"])?,
        logs,
    }))
}
pub(crate) fn exact_transaction<T: RpcTransport>(
    rpc: &T,
    tx: Hash,
    p: &DeploymentPins,
    from: Address,
    input: &[u8],
    value: u128,
    d: Instant,
) -> Result<Value> {
    let v = request(rpc, RpcMethod::GetTransactionByHash, json!([hx(&tx)]), d)?;
    if hh(&v["hash"])? != tx
        || raw(&v["from"])? != from
        || raw(&v["to"])? != p.escrow
        || raw(&v["input"])? != input
        || quantity(&v["value"])? != value
    {
        return Err(Error::Observation);
    }
    Ok(v)
}

pub(crate) fn decode_record(bytes: &[u8]) -> Result<crate::Record> {
    if bytes.len() != 288 {
        return Err(Error::Observation);
    }
    let w: Vec<_> = bytes.chunks_exact(32).collect();
    if w[..3].iter().any(|v| v[..12] != [0; 12])
        || w[3][..16] != [0; 16]
        || w[5][..24] != [0; 24]
        || w[8][..31] != [0; 31]
        || w[8][31] > 3
    {
        return Err(Error::Observation);
    }
    Ok(crate::Record {
        terms: Terms {
            funder: w[0][12..].try_into().map_err(|_| Error::Observation)?,
            recipient: w[1][12..].try_into().map_err(|_| Error::Observation)?,
            refund_recipient: w[2][12..].try_into().map_err(|_| Error::Observation)?,
            amount: u128::from_be_bytes(w[3][16..].try_into().map_err(|_| Error::Observation)?),
            hashlock: w[4].try_into().map_err(|_| Error::Observation)?,
            refund_at: u64::from_be_bytes(w[5][24..].try_into().map_err(|_| Error::Observation)?),
            nonce: w[6].try_into().map_err(|_| Error::Observation)?,
            offer: w[7].try_into().map_err(|_| Error::Observation)?,
        },
        state: w[8][31],
    })
}
