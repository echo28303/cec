//! Native ETH escrow, restricted to a pinned local Anvil deployment. `latest`
//! is a local qualification assumption; no public Ethereum finality is asserted.
pub mod pair;
pub mod public_account;
pub mod public_adapter;
pub mod public_evidence;
pub mod public_monitor;
#[cfg(test)]
mod public_policy;
pub mod public_rpc;
use cec_swap_base::BaseRpc;
pub use cec_swap_base::local_rpc::LocalRpc;
pub use cec_swap_base::{
    Address, Hash, Header, Log, NonceBook, Receipt, TransactionPlan, calldata, claim_calldata,
    code_hash, hash_secret, refund_calldata,
};
use cec_swap_core::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const LOCAL_CHAIN: u64 = 31337;
pub fn domain() -> Hash {
    code_hash(b"CEC-NATIVE-ETH-SWAP-V1")
}
pub(crate) fn digest(v: &[u8]) -> Hash {
    Sha256::digest(v).into()
}
pub(crate) fn word(n: u128) -> Hash {
    let mut w = [0; 32];
    w[16..].copy_from_slice(&n.to_be_bytes());
    w
}
pub(crate) fn addr(a: Address) -> Hash {
    let mut w = [0; 32];
    w[12..].copy_from_slice(&a);
    w
}
pub(crate) fn hx(v: &[u8]) -> String {
    format!("0x{}", hex::encode(v))
}
pub(crate) fn raw(v: &Value) -> Result<Vec<u8>> {
    hex::decode(
        v.as_str()
            .and_then(|s| s.strip_prefix("0x"))
            .ok_or(Error::Adapter)?,
    )
    .map_err(|_| Error::Adapter)
}
pub(crate) fn hh(v: &Value) -> Result<Hash> {
    raw(v)?.try_into().map_err(|_| Error::Adapter)
}
pub(crate) fn quantity(v: &Value) -> Result<u128> {
    u128::from_str_radix(
        v.as_str()
            .and_then(|s| s.strip_prefix("0x"))
            .ok_or(Error::Adapter)?,
        16,
    )
    .map_err(|_| Error::Adapter)
}
pub(crate) fn adapter_error(e: cec_swap_base::Error) -> Error {
    match e {
        cec_swap_base::Error::DisclosureDeadline => Error::Deadline,
        cec_swap_base::Error::Nonce => Error::NonceConflict,
        _ => Error::Adapter,
    }
}
pub(crate) fn at(h: Hash) -> Value {
    json!({"blockHash":hx(&h),"requireCanonical":true})
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Terms {
    pub funder: Address,
    pub recipient: Address,
    pub refund_recipient: Address,
    pub amount: u128,
    pub hashlock: Hash,
    pub refund_at: u64,
    pub nonce: Hash,
    pub offer: Hash,
}
impl Terms {
    pub fn validate(&self, escrow: Address, now: u64) -> Result<()> {
        if [self.funder, self.recipient, self.refund_recipient]
            .iter()
            .any(|a| *a == [0; 20] || *a == escrow)
            || self.amount == 0
            || self.hashlock == [0; 32]
            || self.nonce == [0; 32]
            || self.offer == [0; 32]
            || self.refund_at <= now
        {
            return Err(Error::Terms);
        }
        Ok(())
    }
    pub fn id(&self, chain: u64, escrow: Address) -> Hash {
        code_hash(
            &[
                domain(),
                word(1),
                word(chain as u128),
                addr(escrow),
                addr(self.funder),
                addr(self.recipient),
                addr(self.refund_recipient),
                word(self.amount),
                self.hashlock,
                word(self.refund_at as u128),
                self.nonce,
                self.offer,
            ]
            .concat(),
        )
    }
    pub fn fund_calldata(&self) -> Vec<u8> {
        calldata(
            "fund(address,address,uint256,bytes32,uint64,bytes32,bytes32)",
            &[
                addr(self.recipient),
                addr(self.refund_recipient),
                word(self.amount),
                self.hashlock,
                word(self.refund_at as u128),
                self.nonce,
                self.offer,
            ],
        )
    }
    pub fn funding_event(&self, chain: u64, escrow: Address) -> (Vec<Hash>, Vec<u8>) {
        (vec![code_hash(b"Funded(bytes32,address,address,address,uint256,bytes32,uint64,bytes32,bytes32)"),self.id(chain,escrow),addr(self.funder),addr(self.recipient)],[addr(self.refund_recipient),word(self.amount),self.hashlock,word(self.refund_at as u128),self.nonce,self.offer].concat())
    }
}
pub fn withdraw_calldata(id: Hash, destination: Address) -> Vec<u8> {
    calldata("withdrawTo(bytes32,address)", &[id, addr(destination)])
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub chain: u64,
    pub genesis: Hash,
    pub escrow: Address,
    pub escrow_code_hash: Hash,
    pub local_fixture: bool,
}
impl Identity {
    pub fn from_rpc(rpc: &LocalRpc, escrow: Address) -> Result<Self> {
        identity(rpc, escrow)
    }
    pub fn validate(&self) -> Result<()> {
        if self.chain != LOCAL_CHAIN || !self.local_fixture {
            return Err(Error::ProductionDisabled);
        }
        if self.genesis == [0; 32] || self.escrow == [0; 20] || self.escrow_code_hash == [0; 32] {
            return Err(Error::Network);
        }
        Ok(())
    }
    pub fn permit_write(&self) -> Result<()> {
        self.validate()
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalityPolicy {
    pub maximum_head_age: u64,
    pub maximum_ancestry: u64,
    pub synthetic_local: bool,
}
impl FinalityPolicy {
    pub fn digest(&self, chain: u64) -> Hash {
        let mut v = b"CEC-NATIVE-ETH-FINALITY-POLICY-V1\0".to_vec();
        v.extend(chain.to_be_bytes());
        v.push(u8::from(self.synthetic_local));
        v.extend(self.maximum_head_age.to_be_bytes());
        v.extend(self.maximum_ancestry.to_be_bytes());
        digest(&v)
    }
    pub fn validate(&self) -> Result<()> {
        if !self.synthetic_local
            || self.maximum_head_age == 0
            || self.maximum_ancestry == 0
            || self.maximum_ancestry > 8192
        {
            return Err(Error::Observation);
        }
        Ok(())
    }
}
impl Default for FinalityPolicy {
    fn default() -> Self {
        Self {
            maximum_head_age: 60,
            maximum_ancestry: 8192,
            synthetic_local: true,
        }
    }
}

pub fn identity(rpc: &LocalRpc, escrow: Address) -> Result<Identity> {
    let head = rpc.finalized().map_err(adapter_error)?;
    let id = Identity {
        chain: rpc.chain_id().map_err(adapter_error)?,
        genesis: rpc.canonical_header(0).map_err(adapter_error)?.hash,
        escrow,
        escrow_code_hash: code_hash(&rpc.code(escrow, head.hash).map_err(adapter_error)?),
        local_fixture: true,
    };
    verify_identity(rpc, &id, head.hash)?;
    Ok(id)
}
pub fn verify_identity(rpc: &LocalRpc, id: &Identity, h: Hash) -> Result<()> {
    id.validate()?;
    if rpc.chain_id().map_err(adapter_error)? != id.chain
        || rpc.canonical_header(0).map_err(adapter_error)?.hash != id.genesis
    {
        return Err(Error::Network);
    }
    let code = rpc.code(id.escrow, h).map_err(adapter_error)?;
    if code.is_empty() || code_hash(&code) != id.escrow_code_hash {
        return Err(Error::Network);
    }
    if contract_call(rpc, id.escrow, "DOMAIN()", &[], h)? != domain()
        || contract_call(rpc, id.escrow, "VERSION()", &[], h)? != word(1)
    {
        return Err(Error::Network);
    }
    Ok(())
}
pub(crate) fn contract_call(
    rpc: &LocalRpc,
    to: Address,
    sig: &str,
    words: &[Hash],
    h: Hash,
) -> Result<Vec<u8>> {
    raw(&rpc
        .call(
            "eth_call",
            json!([{"to":hx(&to),"data":hx(&calldata(sig,words))},at(h)]),
        )
        .map_err(adapter_error)?)
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub terms: Terms,
    pub state: u8,
}
pub fn record(rpc: &LocalRpc, id: &Identity, swap: Hash, h: Hash) -> Result<Record> {
    let bytes = contract_call(rpc, id.escrow, "swaps(bytes32)", &[swap], h)?;
    if bytes.len() != 288 {
        return Err(Error::Observation);
    }
    let w: Vec<&[u8]> = bytes.chunks_exact(32).collect();
    if w[..3].iter().any(|w| w[..12] != [0; 12])
        || w[3][..16] != [0; 16]
        || w[5][..24] != [0; 24]
        || w[8][..31] != [0; 31]
        || w[8][31] > 3
    {
        return Err(Error::Observation);
    }
    Ok(Record {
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
pub(crate) fn contract_number(
    rpc: &LocalRpc,
    id: &Identity,
    sig: &str,
    words: &[Hash],
    h: Hash,
) -> Result<u128> {
    let v = contract_call(rpc, id.escrow, sig, words, h)?;
    if v.len() != 32 || v[..16] != [0; 16] {
        return Err(Error::Observation);
    }
    Ok(u128::from_be_bytes(
        v[16..].try_into().map_err(|_| Error::Observation)?,
    ))
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Accounting {
    pub balance: u128,
    pub active_liabilities: u128,
    pub unpaid_credits: u128,
    pub donations: u128,
}
pub fn accounting_at(rpc: &LocalRpc, id: &Identity, h: Hash) -> Result<Accounting> {
    verify_identity(rpc, id, h)?;
    let balance = quantity(
        &rpc.call("eth_getBalance", json!([hx(&id.escrow), at(h)]))
            .map_err(adapter_error)?,
    )?;
    let active_liabilities = contract_number(rpc, id, "activeLiabilities()", &[], h)?;
    let unpaid_credits = contract_number(rpc, id, "totalCredits()", &[], h)?;
    let owed = active_liabilities
        .checked_add(unpaid_credits)
        .ok_or(Error::Observation)?;
    let donations = balance.checked_sub(owed).ok_or(Error::Observation)?;
    Ok(Accounting {
        balance,
        active_liabilities,
        unpaid_credits,
        donations,
    })
}
pub(crate) fn canonical_receipt(
    rpc: &LocalRpc,
    tx: Hash,
    head: &Header,
    policy: &FinalityPolicy,
) -> Result<Receipt> {
    policy.validate()?;
    let r = rpc.receipt(tx).map_err(adapter_error)?;
    if r.transaction != tx
        || r.block.number > head.number
        || head.number - r.block.number > policy.maximum_ancestry
    {
        return Err(Error::Observation);
    }
    let mut cursor = head.clone();
    while cursor.number > r.block.number {
        let p = rpc.header(cursor.parent).map_err(adapter_error)?;
        if p.number.checked_add(1) != Some(cursor.number)
            || p.hash != cursor.parent
            || p.timestamp > cursor.timestamp
        {
            return Err(Error::Observation);
        }
        cursor = p;
    }
    if cursor != r.block
        || rpc.canonical_header(cursor.number).map_err(adapter_error)? != cursor
        || rpc.canonical_header(head.number).map_err(adapter_error)? != *head
    {
        return Err(Error::Observation);
    }
    Ok(r)
}
pub fn verify_funding_at(
    rpc: &LocalRpc,
    id: &Identity,
    terms: &Terms,
    tx: Hash,
    policy: &FinalityPolicy,
    head: &Header,
    now: u64,
) -> Result<Receipt> {
    policy.validate()?;
    if head.timestamp > now || now - head.timestamp > policy.maximum_head_age {
        return Err(Error::Stale);
    }
    verify_identity(rpc, id, head.hash)?;
    let r = canonical_receipt(rpc, tx, head, policy)?;
    if !r.success || r.block.timestamp >= terms.refund_at {
        return Err(Error::Observation);
    }
    let rec = record(rpc, id, terms.id(id.chain, id.escrow), head.hash)?;
    if rec.terms != *terms || !(1..=3).contains(&rec.state) {
        return Err(Error::Observation);
    }
    let (topics, data) = terms.funding_event(id.chain, id.escrow);
    if r.logs
        .iter()
        .filter(|l| l.address == id.escrow && l.topics == topics && l.data == data)
        .count()
        != 1
    {
        return Err(Error::Observation);
    }
    Ok(r)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod public_adapter_qualification;
