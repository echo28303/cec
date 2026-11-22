//! Two disposable chain fixtures for the native custody caller. Only the
//! regular adapter constructors create journals. There is no trade dispatch.
use super::*;
use crate::native_session::ExternalSwapAccounts;
use cec_swap_base::{BaseRpc, local_rpc::LocalRpc, nam as evm, native_eth};
use cec_swap_btc::{
    Cursor, Escrow, SoftwareSigner,
    bitcoin::{OutPoint, Txid, secp256k1::SecretKey},
    nam as btc,
    rpc::CoreRpc,
};
use cec_swap_core::nam_terms::{
    Beneficiaries, ExternalFee, Fees, Format, NativeContext, NativeFee, Protocol, SignedOffer,
    Timing,
};
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use std::{
    fs::{self, DirBuilder, OpenOptions},
    net::{SocketAddr, TcpListener},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const BITCOIND: &str = "c2e73c31a0b371bd0721bc8bb6d199736fa1f3d2bb45edb7c8056eab3cec168a";
const BITCOIN_CLI: &str = "cbf9e57b8aa71f337bd790e8a6a3eac8739da00e476e0c0b646961599ee3b936";
const ANVIL: &str = "76c6f71ea90d71b0dca7d9f64cca4178d4abd80ba7337258e1a31d36fafa8a46";
const WALLET: &str = "s07-custody-fixture";
const ESCROW: cec_swap_base::Address = [0x82; 20];
const ETH_BOUND_ROOT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contracts/native-eth-swap"
);

pub(crate) struct FixtureOriginal {
    pub(crate) journal: EncryptedJournal,
    pub(crate) policy: PreFundSwapPolicy,
    pub(crate) intended: PreFundSwapExpectation,
}

pub(crate) struct OriginalFixture {
    root: PathBuf,
    _bitcoind: ChildProcess,
    _anvil: ChildProcess,
    bitcoin_rpc: CoreRpc,
    bitcoind_path: PathBuf,
    evm_rpc: LocalRpc,
    evm_identity: native_eth::Identity,
    evm_runtime: Vec<u8>,
}

impl OriginalFixture {
    pub(crate) fn start(root: &Path) -> Self {
        assert!(root.is_absolute());
        DirBuilder::new().mode(0o700).create(root).unwrap();
        assert_eq!(root.canonicalize().unwrap(), root);
        let bitcoin_dir = root.join("bitcoin");
        DirBuilder::new().mode(0o700).create(&bitcoin_dir).unwrap();
        fs::write(
            bitcoin_dir.join("bitcoin.conf"),
            "dustrelayfee=0.00003000\n",
        )
        .unwrap();
        let bitcoind_path = tool("CEC_S07_BITCOIND", BITCOIND);
        let bitcoin_rpc = CoreRpc {
            bitcoin_cli: tool("CEC_S07_BITCOIN_CLI", BITCOIN_CLI),
            datadir: bitcoin_dir,
            port: local_port(),
        };
        let bitcoind = ChildProcess::spawn(
            Command::new(&bitcoind_path).args([
                "-regtest",
                "-server=1",
                "-listen=0",
                "-discover=0",
                "-dnsseed=0",
                "-connect=0",
                "-txindex=1",
                "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1",
                &format!("-rpcport={}", bitcoin_rpc.port),
                &format!("-datadir={}", bitcoin_rpc.datadir.display()),
            ]),
            &root.join("bitcoind.log"),
        );
        wait_local(|| bitcoin_rpc.call("getblockcount", &[], None).ok());
        assert_eq!(bitcoin_rpc.call("getblockcount", &[], None).unwrap(), 0);
        assert_eq!(
            btc_setup(&bitcoin_rpc, "createwallet", &[WALLET])["name"],
            WALLET
        );

        let evm_port = local_port();
        let evm_endpoint = SocketAddr::from(([127, 0, 0, 1], evm_port));
        let anvil = ChildProcess::spawn(
            Command::new(tool("CEC_S07_ANVIL", ANVIL)).args([
                "--host",
                "127.0.0.1",
                "--port",
                &evm_port.to_string(),
                "--chain-id",
                "31337",
                "--accounts",
                "0",
                "--hardfork",
                "cancun",
                "--no-mining",
                "--silent",
            ]),
            &root.join("anvil.log"),
        );
        let evm_rpc = wait_local(|| LocalRpc::new(evm_endpoint).ok());
        let artifact: Value = serde_json::from_slice(
            &fs::read(Path::new(ETH_BOUND_ROOT).join("artifacts/NativeEthSwap.bytecode.json"))
                .unwrap(),
        )
        .unwrap();
        let provenance: Value = serde_json::from_slice(
            &fs::read(Path::new(ETH_BOUND_ROOT).join("artifacts/build-provenance.json")).unwrap(),
        )
        .unwrap();
        let runtime_hex = artifact["runtime"].as_str().unwrap();
        let evm_runtime = hex::decode(runtime_hex.strip_prefix("0x").unwrap()).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&evm_runtime)),
            provenance["runtime_sha256"]
        );
        assert_eq!(
            hex::encode(Sha256::digest(
                fs::read(Path::new(ETH_BOUND_ROOT).join("src/NativeEthSwap.sol")).unwrap()
            )),
            provenance["source_sha256"],
        );
        let expected_code_hash = cec_swap_base::code_hash(&evm_runtime);
        assert_eq!(
            evm_hex(&expected_code_hash),
            provenance["runtime_keccak256"]
        );
        let genesis = evm_rpc.canonical_header(0).unwrap().hash;
        evm_rpc
            .call("anvil_setCode", json!([evm_hex(&ESCROW), runtime_hex]))
            .unwrap();
        evm_rpc.call("evm_mine", json!([])).unwrap();
        let evm_identity = native_eth::Identity::from_rpc(&evm_rpc, ESCROW).unwrap();
        assert_eq!(evm_identity.genesis, genesis);
        assert_eq!(evm_identity.escrow_code_hash, expected_code_hash);
        Self {
            root: root.to_owned(),
            _bitcoind: bitcoind,
            _anvil: anvil,
            bitcoin_rpc,
            bitcoind_path,
            evm_rpc,
            evm_identity,
            evm_runtime,
        }
    }

    pub(crate) fn evm_chain(&self) -> ExternalChain {
        ExternalChain::EvmLocal {
            identity: self.evm_identity.clone(),
        }
    }

    pub(crate) fn evm_runtime(&self) -> &[u8] {
        &self.evm_runtime
    }

    pub(crate) fn prepare(
        &self,
        accounts: &ExternalSwapAccounts,
        bitcoin: &ExternalSigner,
        evm_signer: &ExternalSigner,
        native: &NativeContext,
    ) -> [FixtureOriginal; 2] {
        assert_eq!(accounts.evm.chain, self.evm_chain());
        assert_eq!(accounts.bitcoin.chain, ExternalChain::bitcoin_regtest());
        let [btc, evm] = [
            self.prepare_bitcoin(accounts, bitcoin, native),
            self.prepare_evm(accounts, evm_signer, native),
        ];
        assert_eq!(
            self.bitcoin_rpc.call("getrawmempool", &[], None).unwrap(),
            json!([]),
        );
        assert_eq!(
            self.bitcoin_rpc.call("getblockcount", &[], None).unwrap(),
            2
        );
        for tag in ["0x0", "0x1", "pending"] {
            assert_eq!(
                self.evm_rpc
                    .call("eth_getBlockTransactionCountByNumber", json!([tag]))
                    .unwrap(),
                "0x0",
            );
        }
        [btc, evm]
    }

    fn prepare_bitcoin(
        &self,
        accounts: &ExternalSwapAccounts,
        signer: &ExternalSigner,
        native: &NativeContext,
    ) -> FixtureOriginal {
        let peer = ExternalSigner::generate().unwrap();
        let bitcoin = &accounts.bitcoin;
        assert_eq!(
            signer.identity(accounts.source, &bitcoin.chain).unwrap(),
            *bitcoin
        );
        let peer_identity = peer.identity([0x29; 32], &bitcoin.chain).unwrap();
        let ExternalAddress::BitcoinP2wpkh {
            address: claim_address,
            ..
        } = peer_identity.address
        else {
            panic!("fixture BTC claim address");
        };
        let ExternalAddress::BitcoinP2wpkh {
            address: refund_address,
            ..
        } = &bitcoin.address
        else {
            panic!("fixture BTC refund address");
        };
        let (claim_fee_reserve, _) = self.bitcoin_fee_reserve(&claim_address);
        let (refund_fee_reserve, anchor) = self.bitcoin_fee_reserve(&refund_address);
        wait_local(|| self.bitcoin_rpc.verify_network().ok());
        let now = timestamp();
        let hashlock = fixture_hashlock();
        let policy = btc::SelectedLocalPolicy {
            escrow: Escrow {
                hash: hashlock,
                claim_key: peer.bitcoin_public_key().unwrap(),
                refund_key: signer.bitcoin_public_key().unwrap(),
                expiry: (now + 1000).try_into().unwrap(),
            },
            bitcoind: self.bitcoind_path.clone(),
            bitcoind_sha256: hex::decode(BITCOIND).unwrap().try_into().unwrap(),
            bitcoin_cli: self.bitcoin_rpc.bitcoin_cli.clone(),
            bitcoin_cli_sha256: hex::decode(BITCOIN_CLI).unwrap().try_into().unwrap(),
            core_version: 280100,
            datadir: self.bitcoin_rpc.datadir.clone(),
            port: self.bitcoin_rpc.port,
            wallet: WALLET.into(),
            wallet_descriptor_sha256: btc::wallet_descriptor_digest(
                &self
                    .bitcoin_rpc
                    .call("listdescriptors", &[], Some(WALLET))
                    .unwrap(),
            )
            .unwrap(),
            anchor,
            claim_fee_reserve,
            refund_fee_reserve,
            confirmations: 1,
            maximum_tip_age: 60,
            maximum_scan_blocks: 128,
            minimum_sat_vbyte: 1,
            dust_relay_sat_kvb: 3000,
            incremental_relay_sat_kvb: 1000,
        };
        let ExternalChain::BitcoinRegtest { genesis } = bitcoin.chain else {
            panic!("fixture BTC genesis");
        };
        let (signed, expected, inputs) = fixture_approval(
            Backend::Bitcoin,
            accounts.owner,
            native,
            now,
            hashlock,
            External::Bitcoin {
                genesis,
                script_template: policy.script_template().unwrap(),
            },
            ExternalDestination::BitcoinScript(policy.claim_script().unwrap().into_bytes()),
            ExternalDestination::BitcoinScript(policy.refund_script().unwrap().into_bytes()),
            100_000,
            20_000,
            0,
            policy.execution_digest(),
            policy.finality_digest(),
            btc::SelectedLocalPolicy::asset_behavior_digest(),
        );
        let journal = self.root.join("bitcoin-original");
        let keyring = self.root.join("bitcoin-original-keyring");
        let mut key = SecretKey::from_slice(signer.protected_bytes()).unwrap();
        let software = SoftwareSigner::new(key);
        key.non_secure_erase();
        let adapter = btc::LocalNamAdapter::create(
            self.bitcoin_rpc.clone(),
            &signed,
            &expected,
            native,
            policy.clone(),
            Some(software),
            &journal,
            &keyring,
        )
        .expect("genuine Bitcoin original creation");
        let checkpoint = adapter.capture_history().unwrap().checkpoint().unwrap();
        drop(adapter);
        open_original(
            journal,
            keyring,
            inputs,
            checkpoint,
            PreFundSwapPolicy::Bitcoin(policy),
        )
    }

    fn bitcoin_fee_reserve(&self, address: &str) -> (OutPoint, Cursor) {
        let mined = btc_setup(&self.bitcoin_rpc, "generatetoaddress", &["1", address]);
        let hash = mined[0].as_str().unwrap();
        let block = self
            .bitcoin_rpc
            .call("getblock", &[hash.into(), "1".into()], None)
            .unwrap();
        let transactions = block["tx"].as_array().unwrap();
        assert_eq!(transactions.len(), 1, "one fixture coinbase");
        let txid = transactions[0].as_str().unwrap().parse::<Txid>().unwrap();
        let reserve = OutPoint { txid, vout: 0 };
        let output = self
            .bitcoin_rpc
            .call("gettxout", &[txid.to_string(), "0".into()], None)
            .unwrap();
        assert_eq!(output["coinbase"], true);
        assert_eq!(output["scriptPubKey"]["address"], address);
        let cursor = Cursor {
            height: block["height"].as_u64().unwrap().try_into().unwrap(),
            hash: hash.parse().unwrap(),
        };
        (reserve, cursor)
    }

    fn prepare_evm(
        &self,
        accounts: &ExternalSwapAccounts,
        signer: &ExternalSigner,
        native: &NativeContext,
    ) -> FixtureOriginal {
        let peer = ExternalSigner::generate().unwrap();
        let evm_account = &accounts.evm;
        assert_eq!(
            signer
                .identity(accounts.source, &evm_account.chain)
                .unwrap(),
            *evm_account
        );
        let peer_identity = peer.identity([0x29; 32], &evm_account.chain).unwrap();
        let ExternalAddress::Evm { address: claim } = peer_identity.address else {
            panic!("fixture EVM claim address");
        };
        let ExternalAddress::Evm { address: refund } = evm_account.address else {
            panic!("fixture EVM refund address");
        };
        for tag in ["latest", "pending"] {
            assert_eq!(
                self.evm_rpc
                    .call("eth_getTransactionCount", json!([evm_hex(&refund), tag]))
                    .unwrap(),
                "0x0",
            );
        }
        let identity = &self.evm_identity;
        let policy = evm::SelectedLocalPolicy {
            route: evm::LocalRoute::NativeEth,
            genesis: identity.genesis,
            token: [0; 20],
            token_code_hash: [0; 32],
            escrow: identity.escrow,
            escrow_code_hash: identity.escrow_code_hash,
            maximum_head_age: 60,
            maximum_ancestry: 128,
        };
        let (signed, expected, inputs) = fixture_approval(
            Backend::LocalEvm,
            accounts.owner,
            native,
            timestamp(),
            fixture_hashlock(),
            External::Evm {
                chain_id: identity.chain,
                genesis: identity.genesis,
                asset: EvmAsset::NativeCoin {},
                escrow: identity.escrow,
                escrow_code_hash: identity.escrow_code_hash,
                template: policy.selected_template(),
            },
            ExternalDestination::EvmAddress(claim),
            ExternalDestination::EvmAddress(refund),
            10u128.pow(17),
            10u128.pow(16),
            10u128.pow(16),
            policy.selected_execution_digest(),
            policy.selected_finality_digest(),
            policy.selected_asset_behavior_digest(),
        );
        let journal = self.root.join("evm-original");
        let keyring = self.root.join("evm-original-keyring");
        let reserve = 10u128.pow(16);
        let adapter = evm::LocalNamAdapter::create(
            LocalRpc::new(self.evm_rpc.endpoint()).unwrap(),
            &signed,
            &expected,
            native,
            policy.clone(),
            refund,
            reserve,
            &journal,
            &keyring,
        )
        .expect("genuine EVM original creation");
        let checkpoint = adapter.capture_history().unwrap().checkpoint().unwrap();
        drop(adapter);
        open_original(
            journal,
            keyring,
            inputs,
            checkpoint,
            PreFundSwapPolicy::Evm {
                policy,
                emergency_reserve: reserve,
            },
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn fixture_approval(
    backend: Backend,
    owner: Id,
    native: &NativeContext,
    now: u64,
    hashlock: Id,
    external: External,
    external_claim: ExternalDestination,
    external_refund: ExternalDestination,
    external_atoms: u128,
    fee: u128,
    withdrawal_fee: u128,
    execution_policy: Id,
    finality_policy: Id,
    asset_behavior_policy: Id,
) -> (SignedTerms, ExpectedTerms, CaptureInputs) {
    let native_signer = SigningKey::from_bytes(&random_bytes());
    let external_signer = SigningKey::from_bytes(&random_bytes());
    let native_role = Role::NativeContributor;
    let external_role = Role::ExternalContributor;
    let native_fee = |payer| NativeFee { ceiling: 1, payer };
    let external_fee = |payer, ceiling| ExternalFee { ceiling, payer };
    let mut native_refund = [0; 32];
    native_refund[0] = 2;
    assert_ne!(native_refund, owner);
    let terms = Terms {
        format: Format::V1,
        protocol: Protocol::WholeSha256Htlc,
        context: native.clone(),
        native_asset: [0; 32],
        native_atoms: 100,
        external,
        external_atoms,
        external_minimum: external_atoms,
        native_identity: native_signer.verifying_key().to_bytes(),
        external_identity: external_signer.verifying_key().to_bytes(),
        beneficiaries: Beneficiaries {
            native_claim: owner,
            native_refund,
            external_claim,
            external_refund,
        },
        fees: Fees {
            native_funding: native_fee(native_role),
            native_claim: native_fee(external_role),
            native_refund: native_fee(native_role),
            external_funding: external_fee(external_role, fee),
            external_claim: external_fee(native_role, fee),
            external_refund: external_fee(external_role, fee),
            external_withdrawal: external_fee(native_role, withdrawal_fee),
        },
        timing: Timing {
            quote_expiry: now + 300,
            last_new_exposure: now + 300,
            native_refund: now + 10_000,
            external_refund: now + 1000,
            native_clock_lag: 60,
            external_clock_lag: 60,
            clock_uncertainty: 1,
            max_observation_age: 60,
            external_resolution: 10,
            secret_observation: 10,
            native_claim: 10,
            native_recovery: 10,
            external_claim: 10,
            safety_margin: 10,
        },
        hashlock,
        nonce: *random_bytes(),
        execution_policy,
        finality_policy,
        asset_behavior_policy,
    };
    let trade = terms.digest().expect("exact fixture terms");
    let peer = ExpectedTerms::new(&terms, native_role, terms.native_identity).unwrap();
    let expected = ExpectedTerms::new(&terms, external_role, terms.external_identity).unwrap();
    let signed = SignedOffer::create(terms, &native_signer, &peer, now)
        .unwrap()
        .countersign(&external_signer, &expected, now)
        .unwrap();
    let inputs = CaptureInputs {
        backend,
        owner,
        trade,
        role: external_role,
        identity: expected.identity(),
        signed_terms: signed.canonical().unwrap(),
        expected_terms: expected.encode_private(),
        native_context: native.clone(),
    };
    (signed, expected, inputs)
}

fn open_original(
    journal_path: PathBuf,
    keyring: PathBuf,
    inputs: CaptureInputs,
    checkpoint: JournalCheckpoint,
    policy: PreFundSwapPolicy,
) -> FixtureOriginal {
    assert_eq!(checkpoint.sequence, 1);
    let (journal, _payload) = EncryptedJournal::open(&journal_path, &keyring).unwrap();
    assert_eq!(journal.sequence(), checkpoint.sequence);
    assert_eq!(journal.head(), checkpoint.head);
    let policy_digest = policy.digest().unwrap();
    let intended = PreFundSwapExpectation {
        inputs,
        policy_digest,
        journal: checkpoint,
    };
    FixtureOriginal {
        journal,
        policy,
        intended,
    }
}

fn random_bytes() -> Zeroizing<Id> {
    let mut result = Zeroizing::new([0; 32]);
    OsRng.try_fill_bytes(&mut *result).unwrap();
    result
}

fn fixture_hashlock() -> Id {
    Sha256::digest(random_bytes().as_slice()).into()
}

fn timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn evm_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn tool(variable: &str, expected_sha256: &str) -> PathBuf {
    let path =
        PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| panic!("set {variable}")));
    let path = path.canonicalize().unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(fs::read(&path).unwrap())),
        expected_sha256
    );
    path
}

fn local_port() -> u16 {
    TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_local<T>(mut operation: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(result) = operation() {
            return result;
        }
        assert!(
            Instant::now() < deadline,
            "disposable chain startup timeout"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn btc_setup(rpc: &CoreRpc, method: &str, args: &[&str]) -> Value {
    // Fixture-only public setup. No signed transaction or keys pass through CLI.
    assert!(matches!(method, "createwallet" | "generatetoaddress"));
    let result = Command::new(&rpc.bitcoin_cli)
        .args([
            "-regtest",
            "-rpcconnect=127.0.0.1",
            "-rpcclienttimeout=2",
            &format!("-rpcport={}", rpc.port),
            &format!("-datadir={}", rpc.datadir.display()),
            method,
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(result.status.success(), "Core setup {method}");
    serde_json::from_slice(&result.stdout).unwrap()
}

struct ChildProcess(Child);
impl ChildProcess {
    fn spawn(command: &mut Command, log: &Path) -> Self {
        let log = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(log)
            .unwrap();
        let stderr = log.try_clone().unwrap();
        Self(
            command
                .stdin(Stdio::null())
                .stdout(log)
                .stderr(stderr)
                .spawn()
                .unwrap(),
        )
    }
}
impl Drop for ChildProcess {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            unsafe {
                libc::kill(self.0.id() as libc::pid_t, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if self.0.try_wait().ok().flatten().is_some() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
