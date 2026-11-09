//! Fixed-token escrow verification and bounded transaction planning.
//! RPC transport/signing is deliberately supplied by the wallet. No production defaults.
#[cfg(feature = "engine-boundary")]
pub mod evm_guards;
pub mod local_rpc;
#[cfg(feature = "engine-boundary")]
pub mod nam;
#[cfg(feature = "engine-boundary")]
pub mod native_eth;
#[cfg(feature = "engine-boundary")]
pub mod transaction;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use thiserror::Error;
pub type Address = [u8; 20];
pub type Hash = [u8; 32];
pub const LOCAL_CHAIN: u64 = 31337;
pub const BASE_CHAIN: u64 = 8453;
pub const SEPOLIA_CHAIN: u64 = 84532;
pub const BASE_TOKEN: Address = hex_literal_address("833589fcd6edb6e08f4c7c32d4f71b54bda02913");
pub const SEPOLIA_TOKEN: Address = hex_literal_address("036cbd53842c5426634e7929541ec2318f3dcf7e");
/// Circle FiatTokenProxy's actual legacy slot, NOT EIP-1967.
pub const CIRCLE_IMPLEMENTATION_SLOT: Hash =
    hex_literal_hash("7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3");
const fn nibble(c: u8) -> u8 {
    if c <= b'9' { c - b'0' } else { c - b'a' + 10 }
}
const fn hex_literal_address(s: &str) -> Address {
    let b = s.as_bytes();
    let mut a = [0; 20];
    let mut i = 0;
    while i < 20 {
        a[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    a
}
const fn hex_literal_hash(s: &str) -> Hash {
    let b = s.as_bytes();
    let mut a = [0; 32];
    let mut i = 0;
    while i < 32 {
        a[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    a
}
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("BASE_IDENTITY")]
    Identity,
    #[error("BASE_IMPLEMENTATION_CHANGED")]
    ImplementationChanged,
    #[error("BASE_FINALITY_UNAVAILABLE")]
    Finality,
    #[error("BASE_STALE_HEAD")]
    Stale,
    #[error("BASE_NONCANONICAL")]
    Canonical,
    #[error("BASE_FUNDING_MISMATCH")]
    Funding,
    #[error("BASE_FEE_RESERVE")]
    Reserve,
    #[error("BASE_NONCE_CONFLICT")]
    Nonce,
    #[error("BASE_REPLACEMENT_POLICY")]
    Replacement,
    #[error("BASE_INVALID_TERMS")]
    Terms,
    #[error("BASE_MAINNET_DISABLED")]
    MainnetDisabled,
    #[error("BASE_PUBLIC_EXECUTION_DISABLED")]
    PublicDisabled,
    #[error("BASE_PREIMAGE_LENGTH")]
    Preimage,
    #[error("BASE_RPC")]
    Rpc,
    #[error("BASE_PUBLIC_CALL_REVERTED")]
    CallReverted,
    #[error("BASE_DISCLOSURE_DEADLINE")]
    DisclosureDeadline,
}
pub fn hash_secret(secret: &[u8]) -> Result<Hash, Error> {
    if secret.len() != 32 {
        return Err(Error::Preimage);
    }
    Ok(Sha256::digest(secret).into())
}
pub fn code_hash(code: &[u8]) -> Hash {
    Keccak256::digest(code).into()
}
fn word(n: u128) -> Hash {
    let mut w = [0; 32];
    w[16..].copy_from_slice(&n.to_be_bytes());
    w
}
fn addr(a: Address) -> Hash {
    let mut w = [0; 32];
    w[12..].copy_from_slice(&a);
    w
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Terms {
    pub funder: Address,
    pub recipient: Address,
    pub amount: u128,
    pub hashlock: Hash,
    pub refund_at: u64,
    pub nonce: Hash,
    pub offer: Hash,
}
impl Terms {
    pub fn validate(&self, escrow: Address, now: u64) -> Result<(), Error> {
        if self.funder == [0; 20]
            || self.recipient == [0; 20]
            || self.funder == escrow
            || self.recipient == escrow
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
    /// Frozen S05 V1 ID derivation retained for historical readers only.
    /// Current profiles use `id_for_precision`; never reinterpret old IDs.
    pub fn id(&self, chain: u64, escrow: Address, token: Address) -> Hash {
        let words = [
            code_hash(b"CEC-BASE-USDC-SWAP-V1"),
            word(1),
            word(chain as u128),
            addr(escrow),
            addr(token),
            addr(self.funder),
            addr(self.recipient),
            word(self.amount),
            self.hashlock,
            word(self.refund_at as u128),
            self.nonce,
            self.offer,
        ];
        code_hash(&words.concat())
    }
    /// Current V2 exact-token ID, matching Solidity including selected precision.
    pub fn id_for_precision(
        &self,
        chain: u64,
        escrow: Address,
        token: Address,
        expected_decimals: u8,
    ) -> Hash {
        let words = [
            code_hash(b"CEC-FIXED-TOKEN-SWAP-V2"),
            word(2),
            word(chain as u128),
            addr(escrow),
            addr(token),
            word(expected_decimals as u128),
            addr(self.funder),
            addr(self.recipient),
            word(self.amount),
            self.hashlock,
            word(self.refund_at as u128),
            self.nonce,
            self.offer,
        ];
        code_hash(&words.concat())
    }
    pub fn fund_calldata(&self) -> Vec<u8> {
        calldata(
            "fund(address,uint256,bytes32,uint64,bytes32,bytes32)",
            &[
                addr(self.recipient),
                word(self.amount),
                self.hashlock,
                word(self.refund_at as u128),
                self.nonce,
                self.offer,
            ],
        )
    }
}
pub fn calldata(signature: &str, words: &[Hash]) -> Vec<u8> {
    let mut out = code_hash(signature.as_bytes())[..4].to_vec();
    out.extend(words.concat());
    out
}
pub fn refund_calldata(id: Hash) -> Vec<u8> {
    calldata("refund(bytes32)", &[id])
}
/// Caller must obtain a durably committed disclosure permit from the shared engine BEFORE
/// passing this buffer to a remote transport, signer, simulation or logging facility.
pub fn claim_calldata(id: Hash, secret: &[u8]) -> Result<Vec<u8>, Error> {
    hash_secret(secret)?;
    let mut s = [0; 32];
    s.copy_from_slice(secret);
    Ok(calldata("claim(bytes32,bytes32)", &[id, s]))
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Identity {
    pub chain: u64,
    pub token: Address,
    pub escrow: Address,
    pub token_code_hash: Hash,
    pub escrow_code_hash: Hash,
    pub implementation: Option<(Address, Hash)>,
    pub local_fixture: bool,
    /// Required independent selection. Metadata never rescales approved atoms.
    pub expected_decimals: u8,
}
impl Identity {
    pub fn validate(&self) -> Result<(), Error> {
        let canonical = match self.chain {
            BASE_CHAIN => self.token == BASE_TOKEN,
            SEPOLIA_CHAIN => self.token == SEPOLIA_TOKEN,
            LOCAL_CHAIN => self.local_fixture,
            _ => false,
        };
        if !matches!(self.expected_decimals, 6 | 18)
            || (self.chain != LOCAL_CHAIN && self.expected_decimals != 6)
            || !canonical
            || self.escrow == [0; 20]
            || self.token == [0; 20]
            || self.token == self.escrow
            || self.escrow_code_hash == [0; 32]
            || self.token_code_hash == [0; 32]
            || (self.chain != LOCAL_CHAIN && (self.local_fixture || self.implementation.is_none()))
        {
            return Err(Error::Identity);
        }
        Ok(())
    }
    pub fn permit_write(&self) -> Result<(), Error> {
        self.validate()?;
        match self.chain {
            LOCAL_CHAIN => Ok(()),
            BASE_CHAIN => Err(Error::MainnetDisabled),
            _ => Err(Error::PublicDisabled),
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Header {
    pub number: u64,
    pub hash: Hash,
    pub parent: Hash,
    pub timestamp: u64,
}
#[derive(Clone, Debug)]
pub struct Log {
    pub address: Address,
    pub topics: Vec<Hash>,
    pub data: Vec<u8>,
}
#[derive(Clone, Debug)]
pub struct Receipt {
    pub transaction: Hash,
    pub block: Header,
    pub success: bool,
    pub logs: Vec<Log>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub terms: Terms,
    pub state: u8,
}
/// All reads for identity/record must use the requested canonical block hash (EIP-1898),
/// not a separately moving latest head. Errors and raw responses must never log secrets.
pub trait BaseRpc {
    fn chain_id(&self) -> Result<u64, Error>;
    fn code(&self, address: Address, at: Hash) -> Result<Vec<u8>, Error>;
    fn storage(&self, address: Address, slot: Hash, at: Hash) -> Result<Hash, Error>;
    fn decimals(&self, token: Address, at: Hash) -> Result<u8, Error>;
    fn finalized(&self) -> Result<Header, Error>;
    fn header(&self, hash: Hash) -> Result<Header, Error>;
    fn canonical_header(&self, number: u64) -> Result<Header, Error>;
    fn receipt(&self, tx: Hash) -> Result<Receipt, Error>;
    fn record(&self, escrow: Address, id: Hash, at: Hash) -> Result<Record, Error>;
}
pub fn verify_identity(rpc: &impl BaseRpc, id: &Identity, at: Hash) -> Result<(), Error> {
    id.validate()?;
    if rpc.chain_id()? != id.chain || rpc.decimals(id.token, at)? != id.expected_decimals {
        return Err(Error::Identity);
    }
    let tc = rpc.code(id.token, at)?;
    let ec = rpc.code(id.escrow, at)?;
    if tc.is_empty()
        || ec.is_empty()
        || code_hash(&tc) != id.token_code_hash
        || code_hash(&ec) != id.escrow_code_hash
    {
        return Err(Error::Identity);
    }
    if let Some((implementation, pin)) = id.implementation {
        let slot = rpc.storage(id.token, CIRCLE_IMPLEMENTATION_SLOT, at)?;
        if slot[..12] != [0; 12] || slot[12..] != implementation || implementation == [0; 20] {
            return Err(Error::ImplementationChanged);
        }
        let code = rpc.code(implementation, at)?;
        if code.is_empty() || code_hash(&code) != pin {
            return Err(Error::ImplementationChanged);
        }
    }
    Ok(())
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FinalityPolicy {
    pub maximum_head_age: u64,
    pub maximum_ancestry: u64,
    pub synthetic_local: bool,
}
impl FinalityPolicy {
    pub fn digest(&self, chain: u64) -> Hash {
        let mut bytes = b"CEC-BASE-FINALITY-POLICY-v1\0".to_vec();
        bytes.extend(chain.to_be_bytes());
        bytes.push(u8::from(self.synthetic_local));
        bytes.extend(self.maximum_head_age.to_be_bytes());
        bytes.extend(self.maximum_ancestry.to_be_bytes());
        // Common/native clock uncertainty and settlement envelopes remain separately signed
        // in Agreement.deadlines; this transcript binds the adapter's exact observation mode.
        Sha256::digest(bytes).into()
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifiedFunding {
    pub id: Hash,
    pub transaction: Hash,
    pub block: Header,
    pub finalized: Header,
    pub synthetic_local: bool,
}
pub fn verify_funding(
    rpc: &impl BaseRpc,
    id: &Identity,
    terms: &Terms,
    tx: Hash,
    policy: &FinalityPolicy,
    now: u64,
) -> Result<VerifiedFunding, Error> {
    validate_finality_policy(id, policy)?;
    let head = rpc.finalized()?;
    verify_funding_at(rpc, id, terms, tx, policy, &head, now)
}
fn validate_finality_policy(id: &Identity, policy: &FinalityPolicy) -> Result<(), Error> {
    if policy.maximum_head_age == 0
        || policy.maximum_ancestry == 0
        || policy.maximum_ancestry > 8192
        || policy.synthetic_local != (id.chain == LOCAL_CHAIN)
    {
        return Err(Error::Finality);
    }
    Ok(())
}
/// Verify one coherent observation at an already captured head. Canonical
/// lookup, ancestry, freshness, identity, exact record and receipt checks still
/// authenticate that head; a forward advance never changes this snapshot.
pub(crate) fn verify_funding_at(
    rpc: &impl BaseRpc,
    id: &Identity,
    terms: &Terms,
    tx: Hash,
    policy: &FinalityPolicy,
    head: &Header,
    now: u64,
) -> Result<VerifiedFunding, Error> {
    validate_finality_policy(id, policy)?;
    if head.timestamp > now || now - head.timestamp > policy.maximum_head_age {
        return Err(Error::Stale);
    }
    verify_identity(rpc, id, head.hash)?;
    let receipt = rpc.receipt(tx)?;
    let swap = terms.id_for_precision(id.chain, id.escrow, id.token, id.expected_decimals);
    if !receipt.success || receipt.transaction != tx || receipt.block.number > head.number {
        return Err(Error::Funding);
    }
    if head.number - receipt.block.number > policy.maximum_ancestry {
        return Err(Error::Finality);
    }
    let mut cursor = head.clone();
    while cursor.number > receipt.block.number {
        let parent = rpc.header(cursor.parent)?;
        if parent.number.checked_add(1) != Some(cursor.number)
            || parent.hash != cursor.parent
            || parent.timestamp > cursor.timestamp
        {
            return Err(Error::Canonical);
        }
        cursor = parent;
    }
    if cursor != receipt.block
        || rpc.canonical_header(cursor.number)? != cursor
        || rpc.canonical_header(head.number)? != *head
    {
        return Err(Error::Canonical);
    }
    if rpc.record(id.escrow, swap, head.hash)?
        != (Record {
            terms: terms.clone(),
            state: 1,
        })
    {
        return Err(Error::Funding);
    }
    let expected_topics = vec![
        code_hash(b"Funded(bytes32,address,address,uint256,bytes32,uint64,bytes32,bytes32)"),
        swap,
        addr(terms.funder),
        addr(terms.recipient),
    ];
    let expected_data = [
        word(terms.amount),
        terms.hashlock,
        word(terms.refund_at as u128),
        terms.nonce,
        terms.offer,
    ]
    .concat();
    if receipt
        .logs
        .iter()
        .filter(|l| {
            l.address == id.escrow && l.topics == expected_topics && l.data == expected_data
        })
        .count()
        != 1
    {
        return Err(Error::Funding);
    }
    Ok(VerifiedFunding {
        id: swap,
        transaction: tx,
        block: cursor,
        finalized: head.clone(),
        synthetic_local: policy.synthetic_local,
    })
}
/// Explicit reset-to-zero handles leftover allowances; funding never accepts unlimited approval.
pub fn approval_plan(
    token: Address,
    escrow: Address,
    current: u128,
    amount: u128,
) -> Result<Vec<(Address, Vec<u8>)>, Error> {
    if amount == 0 || token == [0; 20] || escrow == [0; 20] {
        return Err(Error::Terms);
    }
    if current == amount {
        return Ok(vec![]);
    }
    let mut calls = vec![];
    if current != 0 {
        calls.push((
            token,
            calldata("approve(address,uint256)", &[addr(escrow), word(0)]),
        ));
    }
    calls.push((
        token,
        calldata("approve(address,uint256)", &[addr(escrow), word(amount)]),
    ));
    Ok(calls)
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransactionPlan {
    pub chain: u64,
    pub signer: Address,
    pub to: Address,
    pub value: u128,
    pub nonce: u64,
    /// SHA-256 of exact calldata; private claim calldata is persisted in encrypted engine state.
    pub calldata_digest: Hash,
    pub gas: u64,
    pub max_fee: u128,
    pub priority_fee: u128,
    pub l1_fee_cap: u128,
}
impl TransactionPlan {
    pub fn maximum_cost(&self) -> Result<u128, Error> {
        if self.gas == 0 || self.priority_fee > self.max_fee {
            return Err(Error::Reserve);
        }
        (self.gas as u128)
            .checked_mul(self.max_fee)
            .and_then(|n| n.checked_add(self.l1_fee_cap))
            .and_then(|n| n.checked_add(self.value))
            .ok_or(Error::Reserve)
    }
    fn same_intent(&self, o: &Self) -> bool {
        self.chain == o.chain
            && self.signer == o.signer
            && self.to == o.to
            && self.value == o.value
            && self.nonce == o.nonce
            && self.calldata_digest == o.calldata_digest
            && self.gas == o.gas
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NonceBook {
    pub pending: BTreeMap<u64, TransactionPlan>,
}
impl NonceBook {
    /// The resulting book must be durably committed BEFORE signing/broadcast.
    pub fn reserve(
        &mut self,
        plan: TransactionPlan,
        observed_pending_nonce: u64,
        balance: u128,
        recovery_reserve: u128,
    ) -> Result<(), Error> {
        if let Some(old) = self.pending.get(&plan.nonce) {
            return if old == &plan {
                Ok(())
            } else {
                Err(Error::Nonce)
            };
        }
        if self
            .pending
            .values()
            .any(|p| p.chain != plan.chain || p.signer != plan.signer)
        {
            return Err(Error::Nonce);
        }
        if plan.nonce < observed_pending_nonce
            || plan.nonce
                != self
                    .pending
                    .keys()
                    .next_back()
                    .map_or(observed_pending_nonce, |n| {
                        n.saturating_add(1).max(observed_pending_nonce)
                    })
        {
            return Err(Error::Nonce);
        }
        let mut needed = recovery_reserve;
        for p in self.pending.values().chain(std::iter::once(&plan)) {
            needed = needed
                .checked_add(p.maximum_cost()?)
                .ok_or(Error::Reserve)?;
        }
        if balance < needed {
            return Err(Error::Reserve);
        }
        self.pending.insert(plan.nonce, plan);
        Ok(())
    }
    pub fn replace(
        &mut self,
        plan: TransactionPlan,
        bump_bps: u32,
        fee_cap: u128,
        balance: u128,
        recovery_reserve: u128,
    ) -> Result<(), Error> {
        let old = self.pending.get(&plan.nonce).ok_or(Error::Nonce)?;
        if !(1000..=10000).contains(&bump_bps) || !old.same_intent(&plan) || plan.max_fee > fee_cap
        {
            return Err(Error::Replacement);
        }
        let bumped = |n: u128| {
            n.checked_mul(10000 + bump_bps as u128)
                .and_then(|v| v.checked_add(9999))
                .map(|v| v / 10000)
        };
        let minimum_max = bumped(old.max_fee).ok_or(Error::Replacement)?;
        let minimum_priority = bumped(old.priority_fee).ok_or(Error::Replacement)?;
        if plan.max_fee <= old.max_fee
            || plan.priority_fee <= old.priority_fee
            || plan.l1_fee_cap < old.l1_fee_cap
            || plan.max_fee < minimum_max
            || plan.priority_fee < minimum_priority
        {
            return Err(Error::Replacement);
        }
        let mut needed = recovery_reserve;
        for (nonce, p) in &self.pending {
            needed = needed
                .checked_add(if *nonce == plan.nonce {
                    plan.maximum_cost()?
                } else {
                    p.maximum_cost()?
                })
                .ok_or(Error::Reserve)?;
        }
        if balance < needed {
            return Err(Error::Reserve);
        }
        self.pending.insert(plan.nonce, plan);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn terms() -> Terms {
        Terms {
            funder: [1; 20],
            recipient: [2; 20],
            amount: 1_000_000,
            hashlock: hash_secret(&[0; 32]).unwrap(),
            refund_at: 200,
            nonce: [3; 32],
            offer: [4; 32],
        }
    }
    fn identity() -> Identity {
        Identity {
            chain: LOCAL_CHAIN,
            token: [5; 20],
            escrow: [6; 20],
            token_code_hash: code_hash(b"token"),
            escrow_code_hash: code_hash(b"escrow"),
            implementation: None,
            local_fixture: true,
            expected_decimals: 6,
        }
    }
    struct Fixture {
        id: Identity,
        terms: Terms,
        headers: Vec<Header>,
        receipt: Receipt,
        record: Record,
        implementation_word: Hash,
        implementation_code: Vec<u8>,
        decimals: u8,
    }
    impl Fixture {
        fn new() -> Self {
            let id = identity();
            let t = terms();
            let first = Header {
                number: 10,
                hash: [10; 32],
                parent: [9; 32],
                timestamp: 100,
            };
            let second = Header {
                number: 11,
                hash: [11; 32],
                parent: first.hash,
                timestamp: 101,
            };
            let swap = t.id_for_precision(id.chain, id.escrow, id.token, id.expected_decimals);
            let log = Log {
                address: id.escrow,
                topics: vec![
                    code_hash(
                        b"Funded(bytes32,address,address,uint256,bytes32,uint64,bytes32,bytes32)",
                    ),
                    swap,
                    addr(t.funder),
                    addr(t.recipient),
                ],
                data: [
                    word(t.amount),
                    t.hashlock,
                    word(t.refund_at as u128),
                    t.nonce,
                    t.offer,
                ]
                .concat(),
            };
            Self {
                id,
                terms: t.clone(),
                headers: vec![first.clone(), second],
                receipt: Receipt {
                    transaction: [7; 32],
                    block: first,
                    success: true,
                    logs: vec![log],
                },
                record: Record { terms: t, state: 1 },
                implementation_word: addr([8; 20]),
                implementation_code: b"implementation".to_vec(),
                decimals: 6,
            }
        }
        fn verify(&self) -> Result<VerifiedFunding, Error> {
            verify_funding(
                self,
                &self.id,
                &self.terms,
                [7; 32],
                &FinalityPolicy {
                    maximum_head_age: 10,
                    maximum_ancestry: 20,
                    synthetic_local: true,
                },
                105,
            )
        }
    }
    impl BaseRpc for Fixture {
        fn chain_id(&self) -> Result<u64, Error> {
            Ok(self.id.chain)
        }
        fn code(&self, a: Address, _: Hash) -> Result<Vec<u8>, Error> {
            Ok(if a == self.id.token {
                b"token".to_vec()
            } else if a == self.id.escrow {
                b"escrow".to_vec()
            } else {
                self.implementation_code.clone()
            })
        }
        fn storage(&self, _: Address, s: Hash, _: Hash) -> Result<Hash, Error> {
            assert_eq!(s, CIRCLE_IMPLEMENTATION_SLOT);
            Ok(self.implementation_word)
        }
        fn decimals(&self, _: Address, _: Hash) -> Result<u8, Error> {
            Ok(self.decimals)
        }
        fn finalized(&self) -> Result<Header, Error> {
            Ok(self.headers.last().unwrap().clone())
        }
        fn header(&self, h: Hash) -> Result<Header, Error> {
            self.headers
                .iter()
                .find(|b| b.hash == h)
                .cloned()
                .ok_or(Error::Canonical)
        }
        fn canonical_header(&self, n: u64) -> Result<Header, Error> {
            self.headers
                .iter()
                .find(|b| b.number == n)
                .cloned()
                .ok_or(Error::Canonical)
        }
        fn receipt(&self, _: Hash) -> Result<Receipt, Error> {
            Ok(self.receipt.clone())
        }
        fn record(&self, _: Address, _: Hash, at: Hash) -> Result<Record, Error> {
            assert_eq!(at, self.headers.last().unwrap().hash);
            Ok(self.record.clone())
        }
    }
    struct AdvancedFixture {
        fixture: Fixture,
        latest_reads: std::cell::Cell<usize>,
    }
    impl AdvancedFixture {
        fn new() -> Self {
            let mut fixture = Fixture::new();
            fixture.headers.push(Header {
                number: 12,
                hash: [12; 32],
                parent: [11; 32],
                timestamp: 102,
            });
            Self {
                fixture,
                latest_reads: std::cell::Cell::new(0),
            }
        }
        fn at(&self, head: &Header, now: u64) -> Result<VerifiedFunding, Error> {
            verify_funding_at(
                self,
                &self.fixture.id,
                &self.fixture.terms,
                [7; 32],
                &FinalityPolicy {
                    maximum_head_age: 10,
                    maximum_ancestry: 20,
                    synthetic_local: true,
                },
                head,
                now,
            )
        }
    }
    impl BaseRpc for AdvancedFixture {
        fn chain_id(&self) -> Result<u64, Error> {
            self.fixture.chain_id()
        }
        fn code(&self, a: Address, at: Hash) -> Result<Vec<u8>, Error> {
            self.fixture.code(a, at)
        }
        fn storage(&self, a: Address, s: Hash, at: Hash) -> Result<Hash, Error> {
            self.fixture.storage(a, s, at)
        }
        fn decimals(&self, a: Address, at: Hash) -> Result<u8, Error> {
            self.fixture.decimals(a, at)
        }
        fn finalized(&self) -> Result<Header, Error> {
            self.latest_reads.set(self.latest_reads.get() + 1);
            self.fixture.finalized()
        }
        fn header(&self, h: Hash) -> Result<Header, Error> {
            self.fixture.header(h)
        }
        fn canonical_header(&self, n: u64) -> Result<Header, Error> {
            self.fixture.canonical_header(n)
        }
        fn receipt(&self, tx: Hash) -> Result<Receipt, Error> {
            self.fixture.receipt(tx)
        }
        fn record(&self, _: Address, _: Hash, at: Hash) -> Result<Record, Error> {
            let mut record = self.fixture.record.clone();
            record.state = if at == self.fixture.headers[1].hash {
                1
            } else if at == self.fixture.headers[2].hash {
                2
            } else {
                return Err(Error::Canonical);
            };
            Ok(record)
        }
    }
    #[test]
    fn pinned_funding_preserves_snapshot_and_refuses_terminal_fork_stale_or_corrupt_evidence() {
        let f = AdvancedFixture::new();
        let captured = f.fixture.headers[1].clone();
        let verified = f.at(&captured, 105).unwrap();
        assert_eq!(verified.finalized, captured);
        assert_eq!(
            f.latest_reads.get(),
            0,
            "pinned verifier must not acquire another head"
        );
        assert_eq!(
            f.at(&f.fixture.headers[2], 105).unwrap_err(),
            Error::Funding,
            "terminal record at captured head is never reported funded"
        );
        assert_eq!(
            verify_funding(
                &f,
                &f.fixture.id,
                &f.fixture.terms,
                [7; 32],
                &FinalityPolicy {
                    maximum_head_age: 10,
                    maximum_ancestry: 20,
                    synthetic_local: true
                },
                105
            )
            .unwrap_err(),
            Error::Funding
        );
        assert_eq!(
            f.latest_reads.get(),
            1,
            "fresh wrapper still obtains the current head"
        );
        assert_eq!(f.at(&captured, 120).unwrap_err(), Error::Stale);
        assert_eq!(f.at(&captured, 100).unwrap_err(), Error::Stale);
        let mut fork = AdvancedFixture::new();
        fork.fixture.headers[1].hash = [42; 32];
        assert_eq!(fork.at(&captured, 105).unwrap_err(), Error::Canonical);
        let mut broken = captured.clone();
        broken.parent = [42; 32];
        assert_eq!(f.at(&broken, 105).unwrap_err(), Error::Canonical);
        let mut identity = AdvancedFixture::new();
        identity.fixture.decimals = 18;
        assert_eq!(identity.at(&captured, 105).unwrap_err(), Error::Identity);
        let mut record = AdvancedFixture::new();
        record.fixture.record.terms.amount += 1;
        assert_eq!(record.at(&captured, 105).unwrap_err(), Error::Funding);
        let mut receipt = AdvancedFixture::new();
        receipt.fixture.receipt.success = false;
        assert_eq!(receipt.at(&captured, 105).unwrap_err(), Error::Funding);
        let mut log = AdvancedFixture::new();
        log.fixture.receipt.logs[0].address = [42; 20];
        assert_eq!(log.at(&captured, 105).unwrap_err(), Error::Funding);
    }
    #[test]
    fn cross_language_hash_and_malformed_lengths() {
        assert_eq!(
            hex::encode(hash_secret(&[0; 32]).unwrap()),
            "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"
        );
        assert_eq!(hash_secret(&[0; 31]), Err(Error::Preimage));
        assert_eq!(
            hash_secret(b"0000000000000000000000000000000000000000000000000000000000000000"),
            Err(Error::Preimage)
        );
    }
    #[test]
    fn domain_changes_change_id() {
        let t = terms();
        let id = t.id(31337, [6; 20], [5; 20]);
        assert_ne!(id, t.id(84532, [6; 20], [5; 20]));
        assert_ne!(id, t.id(31337, [7; 20], [5; 20]));
        let mut changed = t.clone();
        changed.funder = [9; 20];
        assert_ne!(id, changed.id(31337, [6; 20], [5; 20]));
    }
    #[test]
    fn explicit_precision_binds_v2_id_and_large_atoms_round_trip() {
        let mut t = terms();
        t.amount = 100_000_000_000_000_000_000;
        let encoded = serde_json::to_vec(&t).unwrap();
        assert_eq!(serde_json::from_slice::<Terms>(&encoded).unwrap(), t);
        let six = t.id_for_precision(LOCAL_CHAIN, [6; 20], [5; 20], 6);
        let eighteen = t.id_for_precision(LOCAL_CHAIN, [6; 20], [5; 20], 18);
        assert_ne!(six, eighteen);
        assert_ne!(six, t.id(LOCAL_CHAIN, [6; 20], [5; 20]));
        let oversized = String::from_utf8(encoded).unwrap().replace(
            "100000000000000000000",
            "340282366920938463463374607431768211456",
        );
        assert!(serde_json::from_str::<Terms>(&oversized).is_err());
        let mut fixture = Fixture::new();
        fixture.id.expected_decimals = 18;
        fixture.decimals = 18;
        fixture.terms = t.clone();
        fixture.record.terms = t.clone();
        fixture.receipt.logs[0].topics[1] =
            t.id_for_precision(fixture.id.chain, fixture.id.escrow, fixture.id.token, 18);
        fixture.receipt.logs[0].data[..32].copy_from_slice(&word(t.amount));
        assert!(fixture.verify().is_ok());
        fixture.id.expected_decimals = 6;
        assert_eq!(fixture.verify().unwrap_err(), Error::Identity);
        let mut missing = serde_json::to_value(identity()).unwrap();
        missing.as_object_mut().unwrap().remove("expected_decimals");
        assert!(serde_json::from_value::<Identity>(missing).is_err());
    }
    #[test]
    fn canonical_funding_requires_ancestry_record_and_log() {
        let f = Fixture::new();
        assert!(f.verify().unwrap().synthetic_local);
        let mut bad = Fixture::new();
        bad.receipt.block.hash = [42; 32];
        assert_eq!(bad.verify().unwrap_err(), Error::Canonical);
        let mut bad = Fixture::new();
        bad.receipt.logs[0].address = [42; 20];
        assert_eq!(bad.verify().unwrap_err(), Error::Funding);
        let mut bad = Fixture::new();
        bad.record.terms.amount += 1;
        assert_eq!(bad.verify().unwrap_err(), Error::Funding);
    }
    #[test]
    fn stale_head_and_missing_parent_block_new_risk() {
        let mut bad = Fixture::new();
        bad.headers[1].timestamp = 90;
        assert_eq!(bad.verify().unwrap_err(), Error::Stale);
        let mut bad = Fixture::new();
        bad.headers[1].parent = [42; 32];
        assert_eq!(bad.verify().unwrap_err(), Error::Canonical);
    }
    #[test]
    fn wrong_token_decimals_and_implementation_refused() {
        let mut f = Fixture::new();
        f.decimals = 18;
        assert_eq!(f.verify().unwrap_err(), Error::Identity);
        let mut f = Fixture::new();
        f.id.implementation = Some(([8; 20], code_hash(b"implementation")));
        assert!(f.verify().is_ok());
        f.implementation_word = addr([9; 20]);
        assert_eq!(f.verify().unwrap_err(), Error::ImplementationChanged);
        f.implementation_word = addr([8; 20]);
        f.implementation_code = b"upgraded".to_vec();
        assert_eq!(f.verify().unwrap_err(), Error::ImplementationChanged);
    }
    #[test]
    fn canonical_token_and_public_writes_fail_closed() {
        let mut id = identity();
        id.chain = SEPOLIA_CHAIN;
        id.local_fixture = false;
        id.token = BASE_TOKEN;
        id.implementation = Some(([8; 20], [9; 32]));
        assert_eq!(id.validate(), Err(Error::Identity));
        id.token = SEPOLIA_TOKEN;
        assert_eq!(id.permit_write(), Err(Error::PublicDisabled));
        id.chain = BASE_CHAIN;
        id.token = BASE_TOKEN;
        assert_eq!(id.permit_write(), Err(Error::MainnetDisabled));
    }
    fn plan() -> TransactionPlan {
        TransactionPlan {
            chain: 31337,
            signer: [1; 20],
            to: [2; 20],
            value: 0,
            nonce: 4,
            calldata_digest: [3; 32],
            gas: 100,
            max_fee: 100,
            priority_fee: 10,
            l1_fee_cap: 20,
        }
    }
    #[test]
    fn nonce_reserves_and_replacements_preserve_exact_intent() {
        let mut book = NonceBook::default();
        let p = plan();
        assert_eq!(book.reserve(p.clone(), 4, 10000, 1000), Err(Error::Reserve));
        book.reserve(p.clone(), 4, 50000, 1000).unwrap();
        book.reserve(p.clone(), 4, 50000, 1000).unwrap();
        let mut replacement = p.clone();
        replacement.max_fee = 110;
        replacement.priority_fee = 11;
        book.replace(replacement.clone(), 1000, 200, 50000, 1000)
            .unwrap();
        replacement.to = [4; 20];
        replacement.max_fee = 121;
        replacement.priority_fee = 13;
        assert_eq!(
            book.replace(replacement, 1000, 200, 50000, 1000),
            Err(Error::Replacement)
        );
        let mut next = p;
        next.nonce = 6;
        assert_eq!(book.reserve(next, 4, 50000, 1000), Err(Error::Nonce));
    }
    #[test]
    fn replacement_overflow_and_missing_l1_reserve_rejected() {
        let mut p = plan();
        p.max_fee = u128::MAX;
        assert_eq!(p.maximum_cost(), Err(Error::Reserve));
        let mut book = NonceBook::default();
        book.reserve(plan(), 4, 50000, 1000).unwrap();
        let mut r = plan();
        r.max_fee = 110;
        r.priority_fee = 11;
        assert_eq!(book.replace(r, 1000, 200, 11020, 1000), Err(Error::Reserve));
    }
    #[test]
    fn signed_finality_policy_binds_mode_chain_age_and_ancestry() {
        let p = FinalityPolicy {
            maximum_head_age: 60,
            maximum_ancestry: 8192,
            synthetic_local: true,
        };
        let digest = p.digest(LOCAL_CHAIN);
        let mut changed = p.clone();
        changed.synthetic_local = false;
        assert_ne!(digest, changed.digest(LOCAL_CHAIN));
        changed = p.clone();
        changed.maximum_head_age = 120;
        assert_ne!(digest, changed.digest(LOCAL_CHAIN));
        changed = p.clone();
        changed.maximum_ancestry = 8191;
        assert_ne!(digest, changed.digest(LOCAL_CHAIN));
        assert_ne!(digest, p.digest(SEPOLIA_CHAIN));
    }
    #[test]
    fn allowance_plan_never_increases_unlimited_allowance() {
        assert_eq!(
            approval_plan([5; 20], [6; 20], u128::MAX, 1_000_000)
                .unwrap()
                .len(),
            2
        );
        assert!(
            approval_plan([5; 20], [6; 20], 1_000_000, 1_000_000)
                .unwrap()
                .is_empty()
        );
    }
}
