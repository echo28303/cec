//! Test-only DIAG6 external source. Uses a fresh, isolated, fully validating Core
//! process because `LocalNamAdapter::check_identity` authenticates its executable,
//! argv, config and descriptor wallet. No fake process/opaque capability or RPC
//! result substitutes for that boundary. All blocks/coins below are fixture setup;
//! the observation lane never signs or broadcasts a trade transaction.
use cec_swap_btc::{
    Cursor, Escrow, SoftwareSigner,
    bitcoin::{self, hashes::Hash, secp256k1::SecretKey},
    nam::{LocalNamAdapter, SelectedLocalPolicy},
    rpc::CoreRpc,
};
use cec_swap_core::nam_terms::{
    ExpectedTerms, External, ExternalDestination, NativeContext, Role, SignedTerms, Terms,
};
use rand_core::RngCore;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    net::TcpListener,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    str::FromStr,
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn private_file(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?)
}

fn secret_key() -> Zeroizing<[u8; 32]> {
    loop {
        let mut bytes = Zeroizing::new([0; 32]);
        rand_core::OsRng.try_fill_bytes(bytes.as_mut()).unwrap();
        if SecretKey::from_slice(bytes.as_ref()).is_ok() {
            return bytes;
        }
    }
}

/// Owns only the newly spawned fixture daemon. Its finite stop never targets an
/// original daemon by name or PID lookup. Drop retains its private diagnostics.
struct OwnedCore {
    child: Child,
    rpc: CoreRpc,
}
impl OwnedCore {
    fn setup_call(&self, method: &str, args: &[String], wallet: Option<&str>) -> Result<Value> {
        // These additional setup effects are unavailable through CoreRpc's
        // read-only production interface. Keep the exact fixture operation set.
        if !matches!(
            method,
            "getblockchaininfo"
                | "getblockhash"
                | "getblock"
                | "getblockheader"
                | "getnetworkinfo"
                | "getindexinfo"
                | "listdescriptors"
                | "createwallet"
                | "getnewaddress"
                | "setmocktime"
                | "generatetoaddress"
                | "stop"
        ) {
            return Err("unsupported DIAG6 fixture setup method".into());
        }
        if args
            .iter()
            .any(|arg| arg.contains('\n') || arg.contains('\r'))
        {
            return Err("invalid fixture CLI argument".into());
        }
        let mut command = Command::new(&self.rpc.bitcoin_cli);
        command
            .args([
                "-regtest",
                "-rpcconnect=127.0.0.1",
                "-stdin",
                "-rpcclienttimeout=2",
            ])
            .arg(format!("-datadir={}", self.rpc.datadir.display()))
            .arg(format!("-rpcport={}", self.rpc.port));
        if let Some(wallet) = wallet {
            command.arg(format!("-rpcwallet={wallet}"));
        }
        let mut child = command
            .arg(method)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut write = || -> Result<()> {
            let mut input = child.stdin.take().ok_or("fixture CLI stdin unavailable")?;
            for arg in args {
                writeln!(input, "{arg}")?;
            }
            Ok(())
        };
        if let Err(error) = write() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err("fixture CLI request failed".into());
        }
        if output.stdout.iter().all(u8::is_ascii_whitespace) {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            Value::String(String::from_utf8_lossy(&output.stdout).trim().to_owned())
        }))
    }

    fn stop(&mut self) {
        if self.child.try_wait().is_ok_and(|s| s.is_some()) {
            return;
        }
        let _ = self.setup_call("stop", &[], None);
        let end = Instant::now() + Duration::from_secs(10);
        while Instant::now() < end {
            if self.child.try_wait().is_ok_and(|s| s.is_some()) {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        // A fresh test daemon owns no original key/signing history. This only
        // reaps the Child handle created by this fixture if graceful stop fails.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Drop for OwnedCore {
    fn drop(&mut self) {
        self.stop();
    }
}

pub(super) struct BitcoinFixture {
    pub(super) policy: SelectedLocalPolicy,
    pub(super) rpc: CoreRpc,
    pub(super) root: PathBuf,
    /// Coinbase blocks are setup effects, not an external swap/payment/proof.
    pub(super) setup_blocks: u32,
    pub(super) source_time: u64,
    core: OwnedCore,
    claim_key: Zeroizing<[u8; 32]>,
    refund_key: Zeroizing<[u8; 32]>,
    mining_address: String,
}
impl BitcoinFixture {
    /// `root` must not exist. Binary paths must be selected explicitly by the
    /// sandbox launcher; no original runtime/manifest/datadir is discovered.
    /// `source_time` is the new fixture's mock time only, never host/original time.
    pub(super) fn new(root: &Path, source_time: u64) -> Result<Self> {
        if source_time < 1_700_000_000 || source_time > u32::MAX as u64 - 20_000 {
            return Err("DIAG6 fixture timestamp outside supported range".into());
        }
        let bitcoind = PathBuf::from(
            std::env::var_os("CEC_DIAG6_BITCOIND").ok_or("select fixture bitcoind explicitly")?,
        )
        .canonicalize()?;
        let bitcoin_cli = PathBuf::from(
            std::env::var_os("CEC_DIAG6_BITCOIN_CLI")
                .ok_or("select fixture bitcoin-cli explicitly")?,
        )
        .canonicalize()?;
        fs::DirBuilder::new().mode(0o700).create(root)?;
        let root = root.canonicalize()?;
        let datadir = root.join("core");
        fs::DirBuilder::new().mode(0o700).create(&datadir)?;
        private_file(&datadir.join("bitcoin.conf"))?.write_all(
            b"regtest=1\nserver=1\ntxindex=1\nlisten=0\ndiscover=0\ndnsseed=0\ndustrelayfee=0.00003000\nminrelaytxfee=0.00001000\nincrementalrelayfee=0.00001000\n[regtest]\nconnect=0\n",
        )?;
        // Select an unused loopback RPC port before spawning our one daemon.
        let probe = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let port = probe.local_addr()?.port();
        drop(probe);
        let child = Command::new(&bitcoind)
            .arg("-regtest")
            .arg(format!("-datadir={}", datadir.display()))
            .arg(format!("-rpcport={port}"))
            .arg("-rpcbind=127.0.0.1")
            .arg("-rpcallowip=127.0.0.1")
            .arg("-printtoconsole=1")
            .stdout(Stdio::from(private_file(&root.join("core.stdout"))?))
            .stderr(Stdio::from(private_file(&root.join("core.stderr"))?))
            .spawn()?;
        let rpc = CoreRpc {
            bitcoin_cli: bitcoin_cli.clone(),
            datadir: datadir.clone(),
            port,
        };
        let mut core = OwnedCore {
            child,
            rpc: rpc.clone(),
        };
        let ready_end = Instant::now() + Duration::from_secs(60);
        loop {
            if core.child.try_wait()?.is_some() {
                return Err("new DIAG6 Core exited during startup".into());
            }
            if core.setup_call("getblockchaininfo", &[], None).is_ok() {
                break;
            }
            if Instant::now() >= ready_end {
                return Err("new DIAG6 Core startup exceeded sixty seconds".into());
            }
            thread::sleep(Duration::from_millis(100));
        }
        let wallet = "diag6-component".to_owned();
        core.setup_call("createwallet", &[wallet.clone()], None)?;
        let mining_address = core
            .setup_call("getnewaddress", &[], Some(&wallet))?
            .as_str()
            .ok_or("fixture mining address missing")?
            .to_owned();
        let mut hashes = Vec::new();
        // Twelve actual regtest PoW blocks keep MTP within five seconds of the
        // chosen fresh source time and make observe_abort scan eleven blocks.
        for offset in 0..12 {
            core.setup_call(
                "setmocktime",
                &[(source_time - 11 + offset).to_string()],
                None,
            )?;
            let result = core.setup_call(
                "generatetoaddress",
                &["1".into(), mining_address.clone()],
                None,
            )?;
            hashes.push(
                result[0]
                    .as_str()
                    .ok_or("mined fixture hash missing")?
                    .to_owned(),
            );
        }
        let indexes_end = Instant::now() + Duration::from_secs(30);
        loop {
            if core.setup_call("getindexinfo", &[], None)?["txindex"]["synced"] == true {
                break;
            }
            if Instant::now() >= indexes_end {
                return Err("fixture txindex did not synchronize".into());
            }
            thread::sleep(Duration::from_millis(50));
        }
        let claim_key = secret_key();
        let refund_key = secret_key();
        let claim = SoftwareSigner::new(SecretKey::from_slice(claim_key.as_ref())?);
        let refund = SoftwareSigner::new(SecretKey::from_slice(refund_key.as_ref())?);
        let first = core.setup_call("getblock", &[hashes[0].clone(), "1".into()], None)?;
        let second = core.setup_call("getblock", &[hashes[1].clone(), "1".into()], None)?;
        let reserve = |block: &Value| -> Result<bitcoin::OutPoint> {
            Ok(bitcoin::OutPoint {
                txid: bitcoin::Txid::from_str(
                    block["tx"][0].as_str().ok_or("fixture coinbase missing")?,
                )?,
                vout: 0,
            })
        };
        let descriptors = core.setup_call("listdescriptors", &[], Some(&wallet))?;
        let network = core.setup_call("getnetworkinfo", &[], None)?;
        let policy = SelectedLocalPolicy {
            escrow: Escrow {
                hash: Sha256::digest([42; 32]).into(),
                claim_key: claim.public_key(),
                refund_key: refund.public_key(),
                expiry: u32::try_from(source_time + 10_000)?,
            },
            bitcoind_sha256: Sha256::digest(fs::read(&bitcoind)?).into(),
            bitcoind,
            bitcoin_cli_sha256: Sha256::digest(fs::read(&bitcoin_cli)?).into(),
            bitcoin_cli,
            core_version: network["version"]
                .as_u64()
                .ok_or("fixture Core version missing")?,
            datadir,
            port,
            wallet,
            wallet_descriptor_sha256: cec_swap_btc::nam::wallet_descriptor_digest(&descriptors)?,
            anchor: Cursor {
                height: 1,
                hash: bitcoin::BlockHash::from_str(&hashes[0])?,
            },
            claim_fee_reserve: reserve(&first)?,
            refund_fee_reserve: reserve(&second)?,
            confirmations: 1,
            maximum_tip_age: 300,
            maximum_scan_blocks: 64,
            minimum_sat_vbyte: 1,
            dust_relay_sat_kvb: 3_000,
            incremental_relay_sat_kvb: 1_000,
        };
        LocalNamAdapter::verify_selected_service(&rpc, &policy)?;
        // Sanitized immutable setup evidence: no wallet descriptors or key bytes.
        private_file(&root.join("setup.json"))?.write_all(&serde_json::to_vec(&json!({
            "scope":"fresh synthetic Core fixture; no original runtime",
            "setup_coinbase_blocks":12,
            "source_time":source_time,
            "anchor_height":1,
            "tip_height":12,
            "tip_hash":hashes.last(),
            "bitcoind_sha256":hex::encode(policy.bitcoind_sha256),
            "bitcoin_cli_sha256":hex::encode(policy.bitcoin_cli_sha256),
            "native_proofs":0,"external_trade_transactions":0,
            "currentness":"Core fixture time; not original/live acceptance"
        }))?)?;
        Ok(Self {
            policy,
            rpc,
            root,
            setup_blocks: 12,
            source_time,
            core,
            claim_key,
            refund_key,
            mining_address,
        })
    }

    /// Mutate unsigned terms before independent approval/signatures are made.
    /// The native fixture must supply its own actual context, identities and
    /// native economics and keep native_refund later than this external expiry.
    pub(super) fn apply_to_terms(&self, terms: &mut Terms) -> Result<()> {
        terms.external = External::Bitcoin {
            genesis: bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
                .block_hash()
                .to_byte_array(),
            script_template: self.policy.script_template()?,
        };
        terms.external_atoms = 100_000;
        terms.external_minimum = 100_000;
        terms.hashlock = self.policy.escrow.hash;
        terms.beneficiaries.external_claim =
            ExternalDestination::BitcoinScript(self.policy.claim_script()?.into_bytes());
        terms.beneficiaries.external_refund =
            ExternalDestination::BitcoinScript(self.policy.refund_script()?.into_bytes());
        terms.timing.external_refund = u64::from(self.policy.escrow.expiry);
        terms.timing.native_clock_lag = 300;
        terms.timing.external_clock_lag = 300;
        terms.timing.max_observation_age = 300;
        terms.timing.clock_uncertainty = 2;
        terms.execution_policy = self.policy.execution_digest();
        terms.finality_policy = self.policy.finality_digest();
        terms.asset_behavior_policy = SelectedLocalPolicy::asset_behavior_digest();
        self.policy.check(terms)?;
        Ok(())
    }

    pub(super) fn signer(&self, role: Role) -> Result<SoftwareSigner> {
        let bytes = match role {
            Role::NativeContributor => &self.claim_key,
            Role::ExternalContributor => &self.refund_key,
        };
        Ok(SoftwareSigner::new(SecretKey::from_slice(bytes.as_ref())?))
    }

    pub(super) fn create_adapter(
        &self,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        native: &NativeContext,
        directory: &Path,
        keyring: &Path,
    ) -> Result<LocalNamAdapter> {
        Ok(LocalNamAdapter::create(
            self.rpc.clone(),
            signed,
            expected,
            native,
            self.policy.clone(),
            Some(self.signer(expected.role())?),
            directory,
            keyring,
        )?)
    }

    pub(super) fn open_adapter(
        &self,
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        native: &NativeContext,
        directory: &Path,
        keyring: &Path,
    ) -> Result<LocalNamAdapter> {
        Ok(LocalNamAdapter::open_retained(
            self.rpc.clone(),
            signed,
            expected,
            native,
            self.policy.clone(),
            None,
            directory,
            keyring,
        )?)
    }

    /// Genuine fixture-only successor block. Parent tests may call it between
    /// reads to demonstrate changed-tip refusal or to obtain a fresh BTC source.
    pub(super) fn mine_suffix(&mut self, source_time: u64) -> Result<Cursor> {
        self.core
            .setup_call("setmocktime", &[source_time.to_string()], None)?;
        self.core.setup_call(
            "generatetoaddress",
            &["1".into(), self.mining_address.clone()],
            None,
        )?;
        self.setup_blocks = self
            .setup_blocks
            .checked_add(1)
            .ok_or("fixture block count overflow")?;
        self.source_time = source_time;
        let info = self.rpc.call("getblockchaininfo", &[], None)?;
        Ok(Cursor {
            height: u32::try_from(info["blocks"].as_u64().ok_or("fixture height missing")?)?,
            hash: bitcoin::BlockHash::from_str(
                info["bestblockhash"]
                    .as_str()
                    .ok_or("fixture tip missing")?,
            )?,
        })
    }

    /// Refresh this fixture's MTP as well as its head. These are fresh synthetic
    /// coinbase blocks under this component's setup authority, never the original
    /// six-block permission. Count them separately from observation publications.
    pub(super) fn mine_fresh_suffix(&mut self, source_time: u64) -> Result<Cursor> {
        if source_time <= self.source_time + 5 {
            return Err("fixture fresh suffix must advance source time".into());
        }
        let mut tip = None;
        for offset in 0..6 {
            tip = Some(self.mine_suffix(source_time - 5 + offset)?);
        }
        Ok(tip.expect("six-block fixture suffix"))
    }

    pub(super) fn late_schedule_descriptor(&self) -> Value {
        json!({"bitcoin_cli":self.rpc.bitcoin_cli,"datadir":self.rpc.datadir,
            "port":self.rpc.port,"mining_address":self.mining_address,
            "policy":{"maximum_tip_age":300}})
    }

    pub(super) fn stop(&mut self) {
        self.core.stop();
    }
}
