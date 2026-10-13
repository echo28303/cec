//! Test-only, owned loopback EVM execution for the composed public candidate.
//!
//! Transactions, EVM state, receipts, code, balances and nonces come from Anvil.
//! Only the Sepolia genesis identity and safe/finalized tags are synthetic. This
//! fixture supplies no Ethereum consensus or public-network acceptance evidence.
#![cfg(test)]

use cec_swap_base::transaction::address_for_key;
use cec_swap_core::{
    Secret,
    public_policy::{EXTRA_RESERVE, ROLE_FEE},
    terms::Role,
};
use cec_swap_eth::{
    Address, Hash, Header,
    public_evidence::{DeploymentPins, GENESIS, SEPOLIA},
    public_rpc::{REQUEST_CAP, RESPONSE_CAP, RpcError, RpcMethod, RpcTransport},
};
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, RpcError>;

struct OwnedEvm {
    child: Mutex<Child>,
    endpoint: SocketAddr,
    real_genesis: Mutex<Hash>,
    ids: AtomicU64,
    flight: Mutex<()>,
    counts: Mutex<BTreeMap<String, u64>>,
    submitted: Mutex<Vec<Hash>>,
    synthetic_finality: Mutex<Option<Header>>,
}
impl Drop for OwnedEvm {
    fn drop(&mut self) {
        let child = self.child.get_mut().unwrap_or_else(|p| p.into_inner());
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// No endpoint constructor exists: every instance owns a freshly spawned node
/// bound to the literal IPv4 loopback address. Clones retain its process lease.
#[derive(Clone)]
pub(crate) struct LoopbackEvmTransport(Arc<OwnedEvm>);

pub(crate) struct LocalEvm {
    rpc: LoopbackEvmTransport,
    pins: DeploymentPins,
    keys: [Zeroizing<[u8; 32]>; 2],
    addresses: [Address; 2],
    alternate: Address,
    deployer: Address,
    relayer: Address,
    relayer_initial_balance: u128,
    auxiliary_transactions: Mutex<Vec<Hash>>,
    external_preimage: Option<Secret>,
}

/// An owned chain checkpoint, never a wallet/signing-history checkpoint. Its
/// private node lease prevents applying a token to another disposable fixture.
pub(crate) struct OwnedEvmReorgPoint {
    rpc: LoopbackEvmTransport,
    snapshot: Value,
    head: Header,
    finalized: Header,
}

const FIXTURE_PRINCIPAL: u128 = 1_000_000_000_000_000_000;
fn initial_provision(role: Role) -> u128 {
    ROLE_FEE[role_index(role)]
        + EXTRA_RESERVE
        + if role == Role::ExternalContributor {
            FIXTURE_PRINCIPAL
        } else {
            0
        }
}

impl LocalEvm {
    pub(crate) fn spawn(timestamp: u64) -> Result<Self> {
        let (a_key, _) = random_account()?;
        let (b_key, _) = random_account()?;
        Self::spawn_with_keys(timestamp, [a_key, b_key])
    }
    /// Consume the exact original LAB actor EOA keys; no replacement key or
    /// reconstructed post-swap identity is generated for the monetary roles.
    pub(crate) fn spawn_with_keys(timestamp: u64, keys: [Zeroizing<[u8; 32]>; 2]) -> Result<Self> {
        Self::spawn_with_material(timestamp, keys, None)
    }
    /// A prospective adversarial initial condition: a fresh third party knows
    /// this preimage from inception, before any actor state/agreement persists.
    /// Ordinary private scenarios never install such external material.
    pub(crate) fn spawn_with_keys_and_external_preimage(
        timestamp: u64,
        keys: [Zeroizing<[u8; 32]>; 2],
        external_preimage: Secret,
    ) -> Result<Self> {
        Self::spawn_with_material(timestamp, keys, Some(external_preimage))
    }
    fn spawn_with_material(
        timestamp: u64,
        keys: [Zeroizing<[u8; 32]>; 2],
        external_preimage: Option<Secret>,
    ) -> Result<Self> {
        let a = address_for_key(&keys[0]).map_err(|_| RpcError::Authentication)?;
        let b = address_for_key(&keys[1]).map_err(|_| RpcError::Authentication)?;
        if a == b {
            return Err(RpcError::Authentication);
        }
        let reservation =
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| RpcError::Endpoint)?;
        let endpoint = reservation.local_addr().map_err(|_| RpcError::Endpoint)?;
        drop(reservation);
        let child = Command::new("anvil")
            .args([
                "--host",
                "127.0.0.1",
                "--port",
                &endpoint.port().to_string(),
                "--chain-id",
                &SEPOLIA.to_string(),
                "--hardfork",
                "cancun",
                "--timestamp",
                &timestamp.to_string(),
                "--accounts",
                "2",
                "--mnemonic-random",
                "24",
                "--threads",
                "2",
                "--silent",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| RpcError::Disconnected)?;
        let rpc = LoopbackEvmTransport(Arc::new(OwnedEvm {
            child: Mutex::new(child),
            endpoint,
            real_genesis: Mutex::new([0; 32]),
            ids: AtomicU64::new(1),
            flight: Mutex::new(()),
            counts: Mutex::new(BTreeMap::new()),
            submitted: Mutex::new(Vec::new()),
            synthetic_finality: Mutex::new(None),
        }));
        let deadline = Instant::now() + Duration::from_secs(10);
        let accounts = loop {
            if rpc
                .0
                .child
                .lock()
                .map_err(|_| RpcError::Disconnected)?
                .try_wait()
                .map_err(|_| RpcError::Disconnected)?
                .is_some()
            {
                return Err(RpcError::Disconnected);
            }
            match rpc.setup("eth_accounts", json!([])) {
                Ok(value) => break value,
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
                Err(_) => return Err(RpcError::Timeout),
            }
        };
        let actual_chain = rpc.setup("eth_chainId", json!([]))?;
        if number(&actual_chain)? != SEPOLIA as u128 {
            return Err(RpcError::Envelope);
        }
        let deployer = bytes(&accounts[0])?;
        let relayer = bytes(&accounts[1])?;
        if [a, b].contains(&deployer) || [a, b, deployer].contains(&relayer) {
            return Err(RpcError::Authentication);
        }
        let relayer_initial_balance =
            number(&rpc.read(RpcMethod::GetBalance, json!([hx(&relayer), "latest"]))?)?;
        let genesis = rpc.setup("eth_getBlockByNumber", json!(["0x0", false]))?;
        *rpc.0
            .real_genesis
            .lock()
            .map_err(|_| RpcError::Disconnected)? = bytes(&genesis["hash"])?;
        let (_alternate_key, alternate) = random_account()?;
        // Set fixture-only provision before the first real mined block, so
        // finalized account reads use actual persisted Anvil block state.
        for (address, role) in [(a, Role::CecContributor), (b, Role::ExternalContributor)] {
            rpc.setup(
                "anvil_setBalance",
                json!([hx(&address), format!("0x{:x}", initial_provision(role))]),
            )?;
        }
        let artifact: Value = serde_json::from_str(include_str!(
            "../../../contracts/native-eth-swap/artifacts/NativeEthSwap.bytecode.json"
        ))
        .map_err(|_| RpcError::Malformed)?;
        let deployment = rpc.setup(
            "eth_sendTransaction",
            json!([{
                "from": accounts[0], "data": artifact["creation"], "gas": "0x1e8480", "value": "0x0"
            }]),
        )?;
        let deployment_transaction = bytes(&deployment)?;
        let receipt = rpc.wait_receipt(deployment_transaction)?;
        if number(&receipt["status"])? != 1 {
            return Err(RpcError::Envelope);
        }
        let escrow = bytes(&receipt["contractAddress"])?;
        let deployment_header = rpc.read(
            RpcMethod::GetBlockByHash,
            json!([receipt["blockHash"], false]),
        )?;
        let runtime = rpc.read(RpcMethod::GetCode, json!([hx(&escrow), "latest"]))?;
        if runtime != artifact["runtime"] {
            return Err(RpcError::Envelope);
        }
        let pins = DeploymentPins {
            chain: SEPOLIA,
            genesis: GENESIS,
            escrow,
            deployment_transaction,
            deployment: header(&deployment_header)?,
            creation_input: vector(&artifact["creation"])?,
            creation_value: 0,
            runtime: vector(&runtime)?,
            build_provenance: Sha256::digest(include_bytes!(
                "../../../contracts/native-eth-swap/artifacts/build-provenance.json"
            ))
            .into(),
        };
        pins.validate().map_err(|_| RpcError::Envelope)?;
        // The candidate requires five actual fee-history samples, including
        // empty blocks. Do not manufacture reward or base-fee observations.
        for _ in 0..4 {
            rpc.setup("evm_mine", json!([]))?;
        }
        for (address, role) in [(a, Role::CecContributor), (b, Role::ExternalContributor)] {
            let pool = rpc.read(RpcMethod::TxpoolContentFrom, json!([hx(&address)]))?;
            if number(&rpc.read(
                RpcMethod::GetTransactionCount,
                json!([hx(&address), "latest"]),
            )?)? != 0
                || number(&rpc.read(
                    RpcMethod::GetTransactionCount,
                    json!([hx(&address), "pending"]),
                )?)? != 0
                || !vector(&rpc.read(RpcMethod::GetCode, json!([hx(&address), "latest"]))?)?
                    .is_empty()
                || number(&rpc.read(RpcMethod::GetBalance, json!([hx(&address), "latest"]))?)?
                    != initial_provision(role)
                || ["pending", "queued"].into_iter().any(|kind| {
                    pool[kind]
                        .as_object()
                        .is_none_or(|entries| !entries.is_empty())
                })
            {
                return Err(RpcError::Envelope);
            }
        }
        Ok(Self {
            rpc,
            pins,
            keys,
            addresses: [a, b],
            alternate,
            deployer,
            relayer,
            relayer_initial_balance,
            auxiliary_transactions: Mutex::new(vec![deployment_transaction]),
            external_preimage,
        })
    }
    pub(crate) fn rpc(&self) -> LoopbackEvmTransport {
        self.rpc.clone()
    }
    pub(crate) fn pins(&self) -> DeploymentPins {
        self.pins.clone()
    }
    pub(crate) fn role_key(&self, role: Role) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.keys[role_index(role)])
    }
    pub(crate) fn role_address(&self, role: Role) -> Address {
        self.addresses[role_index(role)]
    }
    pub(crate) fn alternate_address(&self) -> Address {
        self.alternate
    }
    pub(crate) fn initial_provision(&self, role: Role) -> u128 {
        initial_provision(role)
    }
    pub(crate) fn relayer_address(&self) -> Address {
        self.relayer
    }
    pub(crate) fn relayer_initial_balance(&self) -> u128 {
        self.relayer_initial_balance
    }
    pub(crate) fn auxiliary_transactions(&self) -> Result<Vec<Hash>> {
        Ok(self
            .auxiliary_transactions
            .lock()
            .map_err(|_| RpcError::Disconnected)?
            .clone())
    }
    /// A disjoint random-mnemonic Anvil signer executes this real public claim.
    /// Neither role key is imported/unlocked; its gas and nonce are separate
    /// fixture-network resources, observable through the ordinary RPC methods.
    pub(crate) fn relay_claim(&self, swap: Hash, secret: &Secret) -> Result<Value> {
        let input = cec_swap_eth::claim_calldata(swap, secret.as_bytes())
            .map_err(|_| RpcError::Malformed)?;
        self.relay_input(&input, 200_000)
    }
    /// A separate fixture-network signer resolves the real expired escrow.
    /// Role B keeps its original nonce and signed refund versions, enabling an
    /// actual canonical retirement without substituting a synthetic receipt.
    pub(crate) fn relay_refund(&self, swap: Hash) -> Result<Value> {
        self.relay_input(&cec_swap_eth::refund_calldata(swap), 150_000)
    }
    fn relay_input(&self, input: &[u8], gas: u64) -> Result<Value> {
        self.relay_input_status(input, gas, 1)
    }
    /// Publish genuine independently owned bytes through an actual reverted
    /// transaction. No role secret is accepted after the fixture's inception.
    pub(crate) fn publish_external_claim_when_absent(&self, swap: Hash) -> Result<Value> {
        let secret = self
            .external_preimage
            .as_ref()
            .ok_or(RpcError::Authentication)?;
        let record = self.rpc.read(
            RpcMethod::Call,
            json!([{"to":hx(&self.pins.escrow),"data":hx(&cec_swap_eth::calldata("swaps(bytes32)", &[swap]))},"latest"]),
        )?;
        let record = vector(&record)?;
        if record.len() != 9 * 32 || record.iter().any(|byte| *byte != 0) {
            return Err(RpcError::Envelope);
        }
        let input = cec_swap_eth::claim_calldata(swap, secret.as_bytes())
            .map_err(|_| RpcError::Malformed)?;
        self.relay_input_status(&input, 200_000, 0)
    }
    fn relay_input_status(&self, input: &[u8], gas: u64, expected_status: u128) -> Result<Value> {
        let original_nonces = [
            self.nonce(self.addresses[0])?,
            self.nonce(self.addresses[1])?,
        ];
        let transaction = self.rpc.setup(
            "eth_sendTransaction",
            json!([{
                "from":hx(&self.relayer), "to":hx(&self.pins.escrow), "data":hx(&input),
                "value":"0x0", "gas":format!("0x{gas:x}"), "type":"0x2",
                "maxFeePerGas":"0x2540be400", "maxPriorityFeePerGas":"0x3b9aca00"
            }]),
        )?;
        let transaction = bytes(&transaction)?;
        self.auxiliary_transactions
            .lock()
            .map_err(|_| RpcError::Disconnected)?
            .push(transaction);
        let receipt = self.receipt(transaction)?;
        let block = self.rpc.read(
            RpcMethod::GetBlockByNumber,
            json!([receipt["blockNumber"], false]),
        )?;
        if number(&receipt["status"])? != expected_status
            || bytes::<32>(&receipt["transactionHash"])? != transaction
            || bytes::<20>(&receipt["from"])? != self.relayer
            || bytes::<20>(&receipt["to"])? != self.pins.escrow
            || receipt["blockHash"] != block["hash"]
            || original_nonces
                != [
                    self.nonce(self.addresses[0])?,
                    self.nonce(self.addresses[1])?,
                ]
        {
            return Err(RpcError::Envelope);
        }
        Ok(receipt)
    }
    /// Deploy an actual rejection fixture with immutable owner() bound to the
    /// beneficiary. Its payable fallback always reverts, so an authorized real
    /// withdrawal fails while the escrow's beneficiary credit remains intact.
    pub(crate) fn rejecting_destination(&self, beneficiary: Role) -> Result<Address> {
        let mut runtime = hex::decode("5f3560e01c638da5cb5b146011575f5ffd5b73")
            .map_err(|_| RpcError::Malformed)?;
        runtime.extend_from_slice(&self.role_address(beneficiary));
        runtime.extend_from_slice(&hex::decode("5f5260205ff3").map_err(|_| RpcError::Malformed)?);
        let length: u8 = runtime.len().try_into().map_err(|_| RpcError::Overflow)?;
        // PUSH1 len, PUSH1 12, PUSH1 0, CODECOPY, PUSH1 len, PUSH1 0, RETURN.
        let mut creation = vec![
            0x60, length, 0x60, 12, 0x60, 0, 0x39, 0x60, length, 0x60, 0, 0xf3,
        ];
        creation.extend_from_slice(&runtime);
        let transaction = self.rpc.setup(
            "eth_sendTransaction",
            json!([{
                "from":hx(&self.deployer), "data":hx(&creation), "value":"0x0", "gas":"0x186a0"
            }]),
        )?;
        let transaction = bytes(&transaction)?;
        self.auxiliary_transactions
            .lock()
            .map_err(|_| RpcError::Disconnected)?
            .push(transaction);
        let receipt = self.receipt(transaction)?;
        if number(&receipt["status"])? != 1 {
            return Err(RpcError::Envelope);
        }
        let address = bytes(&receipt["contractAddress"])?;
        if vector(
            &self
                .rpc
                .read(RpcMethod::GetCode, json!([hx(&address), "latest"]))?,
        )? != runtime
        {
            return Err(RpcError::Envelope);
        }
        let mut expected = [0u8; 32];
        expected[12..].copy_from_slice(&self.role_address(beneficiary));
        let owner = self.rpc.read(
            RpcMethod::Call,
            json!([{"to":hx(&address), "data":"0x8da5cb5b"}, "latest"]),
        )?;
        if bytes::<32>(&owner)? != expected {
            return Err(RpcError::Envelope);
        }
        Ok(address)
    }
    pub(crate) fn now(&self) -> Result<u64> {
        let block = self
            .rpc
            .read(RpcMethod::GetBlockByNumber, json!(["latest", false]))?;
        number(&block["timestamp"])?
            .try_into()
            .map_err(|_| RpcError::Overflow)
    }
    pub(crate) fn mine_at(&self, timestamp: u64) -> Result<()> {
        self.set_next_timestamp(timestamp)?;
        self.mine()
    }
    pub(crate) fn set_next_timestamp(&self, timestamp: u64) -> Result<()> {
        if timestamp <= self.now()? {
            return Err(RpcError::Quantity);
        }
        self.rpc
            .setup("evm_setNextBlockTimestamp", json!([timestamp]))?;
        Ok(())
    }
    /// Exercise contract expiry equality after the candidate has authenticated
    /// an actual head at exactly that timestamp. Anvil accepts equal consecutive
    /// block timestamps without a command-line flag. This test-chain schedule
    /// does not change the policy clock or assert Ethereum consensus validity.
    pub(crate) fn next_transaction_at_current_timestamp(&self, expected: u64) -> Result<()> {
        if self.now()? != expected {
            return Err(RpcError::Quantity);
        }
        self.rpc
            .setup("evm_setNextBlockTimestamp", json!([expected]))?;
        Ok(())
    }
    pub(crate) fn mine(&self) -> Result<()> {
        self.rpc.setup("evm_mine", json!([]))?;
        Ok(())
    }
    pub(crate) fn set_automine(&self, enabled: bool) -> Result<()> {
        self.rpc.setup("evm_setAutomine", json!([enabled]))?;
        Ok(())
    }
    fn latest_header(&self) -> Result<Header> {
        header(
            &self
                .rpc
                .read(RpcMethod::GetBlockByNumber, json!(["latest", false]))?,
        )
    }
    fn check_finalized_anchor(&self, anchor: &Header) -> Result<()> {
        let current = self.rpc.read(
            RpcMethod::GetBlockByNumber,
            json!([format!("0x{:x}", anchor.number), false]),
        )?;
        if header(&current)? != *anchor {
            return Err(RpcError::Envelope);
        }
        Ok(())
    }
    /// Safe/finalized remain explicitly synthetic; their pinned header is a
    /// real ancestor that every subsequent controlled reorg must preserve.
    pub(crate) fn pin_finality_to_current_head(&self) -> Result<Header> {
        let head = self.latest_header()?;
        let previous = self
            .rpc
            .0
            .synthetic_finality
            .lock()
            .map_err(|_| RpcError::Disconnected)?
            .clone();
        if let Some(previous) = previous {
            self.check_finalized_anchor(&previous)?;
            if head.number < previous.number {
                return Err(RpcError::Envelope);
            }
        }
        *self
            .rpc
            .0
            .synthetic_finality
            .lock()
            .map_err(|_| RpcError::Disconnected)? = Some(head.clone());
        Ok(head)
    }
    pub(crate) fn capture_reorg_point(&self) -> Result<OwnedEvmReorgPoint> {
        let finalized = self
            .rpc
            .0
            .synthetic_finality
            .lock()
            .map_err(|_| RpcError::Disconnected)?
            .clone()
            .ok_or(RpcError::Envelope)?;
        self.check_finalized_anchor(&finalized)?;
        let head = self.latest_header()?;
        let snapshot = self.rpc.setup("evm_snapshot", json!([]))?;
        number(&snapshot)?;
        Ok(OwnedEvmReorgPoint {
            rpc: self.rpc.clone(),
            snapshot,
            head,
            finalized,
        })
    }
    /// Restores only the real disposable chain. Original actor journals,
    /// signing history, budgets and immutable signed bytes remain untouched.
    pub(crate) fn revert_to_owned_reorg_point(&self, point: OwnedEvmReorgPoint) -> Result<Header> {
        if !Arc::ptr_eq(&self.rpc.0, &point.rpc.0)
            || self
                .rpc
                .0
                .synthetic_finality
                .lock()
                .map_err(|_| RpcError::Disconnected)?
                .as_ref()
                != Some(&point.finalized)
        {
            return Err(RpcError::Authentication);
        }
        self.check_finalized_anchor(&point.finalized)?;
        if self.rpc.setup("evm_revert", json!([point.snapshot]))? != true {
            return Err(RpcError::Envelope);
        }
        let head = self.latest_header()?;
        if head != point.head || head.number < point.finalized.number {
            return Err(RpcError::Envelope);
        }
        self.check_finalized_anchor(&point.finalized)?;
        Ok(head)
    }
    /// Restore the fixture's ordinary synthetic tags only after preserving the
    /// held finality anchor. This permits no later reorg token at that anchor.
    pub(crate) fn resume_finality_at_latest(&self) -> Result<Header> {
        let previous = self
            .rpc
            .0
            .synthetic_finality
            .lock()
            .map_err(|_| RpcError::Disconnected)?
            .clone()
            .ok_or(RpcError::Envelope)?;
        self.check_finalized_anchor(&previous)?;
        let head = self.latest_header()?;
        if head.number < previous.number {
            return Err(RpcError::Envelope);
        }
        *self
            .rpc
            .0
            .synthetic_finality
            .lock()
            .map_err(|_| RpcError::Disconnected)? = None;
        Ok(head)
    }
    fn check_previously_submitted(&self, transaction: Hash) -> Result<()> {
        if !self
            .rpc
            .0
            .submitted
            .lock()
            .map_err(|_| RpcError::Disconnected)?
            .contains(&transaction)
        {
            return Err(RpcError::Authentication);
        }
        Ok(())
    }
    /// Network relay of exact bytes already genuinely ACKed by this fixture;
    /// no new signature, effect, nonce, transaction plan or funding authority.
    pub(crate) fn relay_previously_submitted(&self, raw: &[u8]) -> Result<Hash> {
        let expected = cec_swap_eth::code_hash(raw);
        self.check_previously_submitted(expected)?;
        let actual = bytes(&self.rpc.request_guarded(
            RpcMethod::SendRawTransaction,
            json!([hx(raw)]),
            &mut || self.check_previously_submitted(expected).is_ok(),
        )?)?;
        if actual != expected {
            return Err(RpcError::Envelope);
        }
        Ok(actual)
    }
    pub(crate) fn drop_previously_submitted(&self, transaction: Hash) -> Result<bool> {
        self.check_previously_submitted(transaction)?;
        let dropped = self
            .rpc
            .setup("anvil_dropTransaction", json!([hx(&transaction)]))?;
        if dropped.is_null() {
            return Ok(false);
        }
        if bytes::<32>(&dropped)? != transaction {
            return Err(RpcError::Envelope);
        }
        Ok(true)
    }
    pub(crate) fn balance(&self, address: Address) -> Result<u128> {
        number(
            &self
                .rpc
                .read(RpcMethod::GetBalance, json!([hx(&address), "latest"]))?,
        )
    }
    pub(crate) fn nonce(&self, address: Address) -> Result<u64> {
        number(&self.rpc.read(
            RpcMethod::GetTransactionCount,
            json!([hx(&address), "latest"]),
        )?)?
        .try_into()
        .map_err(|_| RpcError::Overflow)
    }
    pub(crate) fn pending_nonce(&self, address: Address) -> Result<u64> {
        number(&self.rpc.read(
            RpcMethod::GetTransactionCount,
            json!([hx(&address), "pending"]),
        )?)?
        .try_into()
        .map_err(|_| RpcError::Overflow)
    }
    pub(crate) fn receipt(&self, transaction: Hash) -> Result<Value> {
        self.rpc.wait_receipt(transaction)
    }
    pub(crate) fn receipt_block_timestamp(&self, transaction: Hash) -> Result<u64> {
        let receipt = self.receipt(transaction)?;
        let block = self.rpc.read(
            RpcMethod::GetBlockByHash,
            json!([receipt["blockHash"], false]),
        )?;
        if block["hash"] != receipt["blockHash"] {
            return Err(RpcError::Envelope);
        }
        number(&block["timestamp"])?
            .try_into()
            .map_err(|_| RpcError::Overflow)
    }
    pub(crate) fn method_counts(&self) -> Result<BTreeMap<String, u64>> {
        Ok(self
            .rpc
            .0
            .counts
            .lock()
            .map_err(|_| RpcError::Disconnected)?
            .clone())
    }
    pub(crate) fn submissions(&self) -> Result<Vec<Hash>> {
        Ok(self
            .rpc
            .0
            .submitted
            .lock()
            .map_err(|_| RpcError::Disconnected)?
            .clone())
    }
}

impl LoopbackEvmTransport {
    fn setup(&self, method: &str, params: Value) -> Result<Value> {
        self.wire(
            method,
            params,
            Instant::now() + Duration::from_secs(3),
            &mut || true,
        )
    }
    fn wait_receipt(&self, transaction: Hash) -> Result<Value> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let receipt = self.read(RpcMethod::GetTransactionReceipt, json!([hx(&transaction)]))?;
            if !receipt.is_null() {
                return Ok(receipt);
            }
            if Instant::now() >= deadline {
                return Err(RpcError::Timeout);
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
    fn wire(
        &self,
        method: &str,
        params: Value,
        deadline: Instant,
        guard: &mut dyn FnMut() -> bool,
    ) -> Result<Value> {
        let _flight = self.0.flight.lock().map_err(|_| RpcError::Disconnected)?;
        let remaining = || {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(RpcError::Timeout)
        };
        let id = self.0.ids.fetch_add(1, Ordering::SeqCst);
        let body = Zeroizing::new(
            serde_json::to_vec(
                &json!({"jsonrpc":"2.0", "id":id, "method":method, "params":params}),
            )
            .map_err(|_| RpcError::Malformed)?,
        );
        if body.len() > REQUEST_CAP {
            return Err(RpcError::RequestLimit);
        }
        let mut stream = TcpStream::connect_timeout(&self.0.endpoint, remaining()?)
            .map_err(|_| RpcError::Disconnected)?;
        stream
            .set_read_timeout(Some(remaining()?))
            .map_err(|_| RpcError::Disconnected)?;
        stream
            .set_write_timeout(Some(remaining()?))
            .map_err(|_| RpcError::Disconnected)?;
        write!(stream, "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.0.endpoint, body.len()).map_err(|_| RpcError::Disconnected)?;
        // The candidate's durable submission/disclosure guard executes at the
        // actual body-write boundary, after connect and request serialization.
        remaining()?;
        if !guard() {
            return Err(RpcError::GuardRejected);
        }
        stream.write_all(&body).map_err(|_| {
            if method == "eth_sendRawTransaction" {
                RpcError::SubmissionUnknown
            } else {
                RpcError::Disconnected
            }
        })?;
        *self
            .0
            .counts
            .lock()
            .map_err(|_| RpcError::Disconnected)?
            .entry(method.to_owned())
            .or_default() += 1;
        let mut response = Zeroizing::new(Vec::new());
        stream
            .take(RESPONSE_CAP as u64 + 1)
            .read_to_end(&mut response)
            .map_err(|_| {
                if method == "eth_sendRawTransaction" {
                    RpcError::SubmissionUnknown
                } else {
                    RpcError::Disconnected
                }
            })?;
        remaining()?;
        if response.len() > RESPONSE_CAP {
            return Err(RpcError::ResponseLimit);
        }
        let boundary = response
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(RpcError::Malformed)?;
        let headers =
            std::str::from_utf8(&response[..boundary]).map_err(|_| RpcError::Malformed)?;
        if !headers.starts_with("HTTP/1.1 200 ")
            || headers.to_ascii_lowercase().contains("transfer-encoding")
        {
            return Err(RpcError::Envelope);
        }
        let value: Value =
            serde_json::from_slice(&response[boundary + 4..]).map_err(|_| RpcError::Malformed)?;
        if value["id"] != id || value["jsonrpc"] != "2.0" {
            return Err(RpcError::Envelope);
        }
        if let Some(error) = value.get("error") {
            return Err(RpcError::Remote {
                code: error["code"].as_i64().ok_or(RpcError::Envelope)?,
            });
        }
        value.get("result").cloned().ok_or(RpcError::Envelope)
    }
    fn map_selector(&self, value: &mut Value) -> Result<()> {
        if value["blockHash"] == hx(&GENESIS) {
            value["blockHash"] = json!(hx(&*self
                .0
                .real_genesis
                .lock()
                .map_err(|_| RpcError::Disconnected)?));
        }
        if value == "safe" || value == "finalized" {
            *value = match self
                .0
                .synthetic_finality
                .lock()
                .map_err(|_| RpcError::Disconnected)?
                .as_ref()
            {
                Some(header) => json!(format!("0x{:x}", header.number)),
                None => json!("latest"),
            };
        }
        Ok(())
    }
    fn map_header(&self, value: &mut Value) -> Result<()> {
        if value.is_null() {
            return Ok(());
        }
        match number(&value["number"])? {
            0 => value["hash"] = json!(hx(&GENESIS)),
            1 => value["parentHash"] = json!(hx(&GENESIS)),
            _ => {}
        }
        Ok(())
    }
}

impl RpcTransport for LoopbackEvmTransport {
    #[cfg(feature = "local-fault-tests")]
    fn qualification_endpoint(&self) -> Option<SocketAddr> {
        Some(self.0.endpoint)
    }

    fn request(
        &self,
        method: RpcMethod,
        mut params: Value,
        deadline: Instant,
        guard: &mut dyn FnMut() -> bool,
    ) -> Result<Value> {
        if !params.is_array() || Instant::now() >= deadline {
            return Err(RpcError::Malformed);
        }
        let requested_finality = if method == RpcMethod::GetBlockByNumber
            && (params[0] == "safe" || params[0] == "finalized")
        {
            self.0
                .synthetic_finality
                .lock()
                .map_err(|_| RpcError::Disconnected)?
                .clone()
        } else {
            None
        };
        match method {
            RpcMethod::GetBlockByNumber => self.map_selector(&mut params[0])?,
            RpcMethod::GetBlockByHash if params[0] == hx(&GENESIS) => {
                params[0] = json!(hx(&*self
                    .0
                    .real_genesis
                    .lock()
                    .map_err(|_| RpcError::Disconnected)?));
            }
            RpcMethod::GetCode
            | RpcMethod::GetBalance
            | RpcMethod::GetTransactionCount
            | RpcMethod::Call
            | RpcMethod::EstimateGas
            | RpcMethod::FeeHistory => self.map_selector(&mut params[1])?,
            _ => {}
        }
        if method == RpcMethod::TxpoolContentFrom {
            // Anvil exposes the complete pool. Filter to exactly the dedicated
            // EOA; do not synthesize an empty pool or suppress foreign nonces.
            let own = params[0]
                .as_str()
                .ok_or(RpcError::Malformed)?
                .to_ascii_lowercase();
            let pool = self.wire("txpool_content", json!([]), deadline, guard)?;
            let mut filtered = json!({"pending": {}, "queued": {}});
            for kind in ["pending", "queued"] {
                for (address, entries) in pool[kind].as_object().ok_or(RpcError::Malformed)? {
                    if address.eq_ignore_ascii_case(&own) {
                        filtered[kind] = entries.clone();
                    }
                }
            }
            return Ok(filtered);
        }
        let mut value = self.wire(method.as_str(), params, deadline, guard)?;
        if matches!(
            method,
            RpcMethod::GetBlockByNumber | RpcMethod::GetBlockByHash
        ) {
            self.map_header(&mut value)?;
        }
        if let Some(expected) = requested_finality {
            if header(&value)? != expected {
                return Err(RpcError::Envelope);
            }
        }
        if method == RpcMethod::SendRawTransaction {
            self.0
                .submitted
                .lock()
                .map_err(|_| RpcError::Disconnected)?
                .push(bytes(&value)?);
        }
        Ok(value)
    }
}

fn role_index(role: Role) -> usize {
    match role {
        Role::CecContributor => 0,
        Role::ExternalContributor => 1,
    }
}
fn random_account() -> Result<(Zeroizing<[u8; 32]>, Address)> {
    for _ in 0..8 {
        let mut key = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(&mut *key);
        if let Ok(address) = address_for_key(&key) {
            return Ok((key, address));
        }
    }
    Err(RpcError::Authentication)
}
fn hx(value: &[u8]) -> String {
    format!("0x{}", hex::encode(value))
}
fn vector(value: &Value) -> Result<Vec<u8>> {
    hex::decode(
        value
            .as_str()
            .and_then(|s| s.strip_prefix("0x"))
            .ok_or(RpcError::Malformed)?,
    )
    .map_err(|_| RpcError::Malformed)
}
fn bytes<const N: usize>(value: &Value) -> Result<[u8; N]> {
    vector(value)?.try_into().map_err(|_| RpcError::Malformed)
}
fn number(value: &Value) -> Result<u128> {
    cec_swap_eth::public_rpc::canonical_quantity(value)
}
fn header(value: &Value) -> Result<Header> {
    Ok(Header {
        number: number(&value["number"])?
            .try_into()
            .map_err(|_| RpcError::Overflow)?,
        hash: bytes(&value["hash"])?,
        parent: bytes(&value["parentHash"])?,
        timestamp: number(&value["timestamp"])?
            .try_into()
            .map_err(|_| RpcError::Overflow)?,
    })
}

#[cfg(test)]
mod relay_tests {
    use super::*;

    #[test]
    #[ignore = "owned loopback Anvil component qualification; no combined/native acceptance"]
    fn previously_acked_exact_raw_relay_survives_owned_reorg_and_rejects_unknown_bytes() {
        let evm = LocalEvm::spawn(1_800_000_000).expect("owned fixture starts");
        let role_nonces = [
            evm.nonce(evm.addresses[0]).expect("role A nonce"),
            evm.nonce(evm.addresses[1]).expect("role B nonce"),
        ];
        let role_balances = [
            evm.balance(evm.addresses[0]).expect("role A balance"),
            evm.balance(evm.addresses[1]).expect("role B balance"),
        ];
        let relayer_nonce = evm.nonce(evm.relayer).expect("auxiliary nonce");
        let finalized = evm
            .pin_finality_to_current_head()
            .expect("real pinned synthetic finality anchor");
        let point = evm.capture_reorg_point().expect("owned chain checkpoint");

        // Only the separate fixture-network account signs this zero-value
        // transfer. No role key, role signing authority or claim preimage is used.
        let raw = Zeroizing::new(
            vector(
                &evm.rpc
                    .setup(
                        "eth_signTransaction",
                        json!([{
                            "from":hx(&evm.relayer), "to":hx(&evm.alternate),
                            "nonce":format!("0x{relayer_nonce:x}"), "value":"0x0",
                            "gas":"0x5208", "data":"0x", "type":"0x2",
                            "chainId":format!("0x{SEPOLIA:x}"),
                            "maxFeePerGas":"0x2540be400",
                            "maxPriorityFeePerGas":"0x3b9aca00"
                        }]),
                    )
                    .expect("auxiliary local signature"),
            )
            .expect("bounded signed transaction bytes"),
        );
        let transaction = cec_swap_eth::code_hash(&raw);
        let before = evm.method_counts().expect("RPC counts");
        assert_eq!(
            evm.relay_previously_submitted(&[0x02]),
            Err(RpcError::Authentication)
        );
        assert_eq!(
            evm.relay_previously_submitted(&raw),
            Err(RpcError::Authentication)
        );
        assert_eq!(evm.method_counts().expect("RPC counts"), before);
        assert!(evm.submissions().expect("ACK history").is_empty());
        // The production read-only contract stays closed to transaction sends.
        assert_eq!(
            evm.rpc
                .read(RpcMethod::SendRawTransaction, json!([hx(&raw)])),
            Err(RpcError::MethodForbidden)
        );

        let acknowledged = bytes::<32>(
            &evm.rpc
                .request_guarded(
                    RpcMethod::SendRawTransaction,
                    json!([hx(&raw)]),
                    &mut || true,
                )
                .expect("first genuine raw submission ACK"),
        )
        .expect("exact ACK hash");
        assert_eq!(acknowledged, transaction);
        evm.auxiliary_transactions
            .lock()
            .expect("auxiliary accounting")
            .push(transaction);
        let original = evm
            .receipt(transaction)
            .expect("original canonical receipt");
        assert_eq!(number(&original["status"]).expect("status"), 1);
        assert_eq!(bytes::<20>(&original["from"]).expect("sender"), evm.relayer);
        assert_eq!(
            bytes::<32>(&original["transactionHash"]).expect("hash"),
            transaction
        );
        let first_time = evm
            .receipt_block_timestamp(transaction)
            .expect("actual first block time");
        assert_eq!(
            evm.nonce(evm.relayer).expect("consumed auxiliary nonce"),
            relayer_nonce + 1
        );

        assert_eq!(
            evm.revert_to_owned_reorg_point(point)
                .expect("owned prefinality reorg"),
            finalized
        );
        assert!(
            evm.rpc
                .read(RpcMethod::GetTransactionReceipt, json!([hx(&transaction)]))
                .expect("current receipt after reorg")
                .is_null()
        );
        assert_eq!(
            evm.nonce(evm.relayer).expect("rewound chain nonce"),
            relayer_nonce
        );
        assert_eq!(
            evm.submissions().expect("retained ACK history"),
            vec![transaction]
        );
        for tag in ["safe", "finalized"] {
            assert_eq!(
                header(
                    &evm.rpc
                        .read(RpcMethod::GetBlockByNumber, json!([tag, false]))
                        .expect("held real ancestor header"),
                )
                .expect("header"),
                finalized
            );
        }
        evm.set_next_timestamp(first_time + 2)
            .expect("distinct canonical replay block");
        assert_eq!(
            evm.relay_previously_submitted(&raw)
                .expect("guarded exact prior-ACK network relay reaches Anvil"),
            transaction
        );
        let replay = evm.receipt(transaction).expect("real replay receipt");
        assert_eq!(number(&replay["status"]).expect("status"), 1);
        assert_eq!(
            bytes::<32>(&replay["transactionHash"]).expect("hash"),
            transaction
        );
        assert_eq!(bytes::<20>(&replay["from"]).expect("sender"), evm.relayer);
        assert_ne!(replay["blockHash"], original["blockHash"]);
        assert_eq!(
            evm.nonce(evm.relayer).expect("replayed nonce"),
            relayer_nonce + 1
        );
        assert_eq!(
            [
                evm.nonce(evm.addresses[0]).unwrap(),
                evm.nonce(evm.addresses[1]).unwrap()
            ],
            role_nonces
        );
        assert_eq!(
            [
                evm.balance(evm.addresses[0]).unwrap(),
                evm.balance(evm.addresses[1]).unwrap()
            ],
            role_balances
        );
        assert_eq!(
            evm.submissions().expect("both genuine ACKs"),
            vec![transaction, transaction]
        );
        assert_eq!(
            evm.method_counts()
                .expect("actual sends")
                .get("eth_sendRawTransaction"),
            Some(&2)
        );
    }
}
