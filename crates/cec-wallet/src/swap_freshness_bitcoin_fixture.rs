//! Test-only DIAG6 external source. Uses a fresh, isolated, fully validating Core
//! process because `LocalNamAdapter::check_identity` authenticates its executable,
//! argv, config and descriptor wallet. No fake process/opaque capability or RPC
//! result substitutes for that boundary. All blocks/coins below are fixture setup;
//! the observation lane never signs or broadcasts a trade transaction. OBS1 uses
//! an explicit funded setup lane with fresh real Fund/Claim attempts beforehand.
use cec_swap_btc::{
    Cursor, Escrow, FundingCoin, SoftwareSigner,
    bitcoin::{self, hashes::Hash, secp256k1::SecretKey},
    nam::{
        ExternalAbortState, ExternalAction, FeeClass, LocalNamAdapter, NativeFunding,
        SelectedLocalPolicy,
    },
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
                | "sendtoaddress"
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
            .stderr(Stdio::piped())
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
            // A closed method, exit/RPC codes and a fixed class are sufficient
            // for setup diagnosis. Never return Core stderr, arguments, wallet
            // descriptors, destinations or other response contents in logs.
            let diagnostic = String::from_utf8_lossy(&output.stderr);
            let mut lines = diagnostic.lines();
            let rpc_code = lines
                .find(|line| line.trim() == "error code:")
                .and_then(|_| lines.next())
                .and_then(|line| line.trim().parse::<i64>().ok());
            let class = if diagnostic.contains("Fee estimation failed")
                || diagnostic.contains("fallbackfee")
            {
                "fee_estimation_unavailable"
            } else if diagnostic.contains("Insufficient funds") {
                "insufficient_fixture_funds"
            } else if diagnostic.contains("Could not connect")
                || diagnostic.contains("couldn't connect")
            {
                "fixture_rpc_unavailable"
            } else if diagnostic.contains("Loading block index") {
                "fixture_rpc_initializing"
            } else {
                "unclassified"
            };
            return Err(format!(
                "fixture CLI method={method} exit={:?} rpc_code={rpc_code:?} class={class}",
                output.status.code()
            )
            .into());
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
    funded_coins: Option<FundedCoins>,
}

struct FundedCoins {
    funding: FundingCoin,
    claim: FundingCoin,
    refund: FundingCoin,
}

/// Setup-only public/accounting evidence; no secret, signing authority or native
/// view is returned. The two independent adapters retain their own journals.
pub(super) struct FundedClaimedFixture {
    pub(super) fund_attempt: [u8; 32],
    pub(super) claim_attempt: [u8; 32],
    pub(super) funding_transaction: [u8; 32],
    pub(super) claim_transaction: [u8; 32],
    pub(super) evidence: Value,
}
impl BitcoinFixture {
    /// `root` must not exist. Binary paths must be selected explicitly by the
    /// sandbox launcher; no original runtime/manifest/datadir is discovered.
    /// `source_time` is the new fixture's mock time only, never host/original time.
    pub(super) fn new(root: &Path, source_time: u64) -> Result<Self> {
        if source_time < 1_700_000_000 {
            return Err("DIAG6 fixture timestamp outside supported range".into());
        }
        Self::new_inner(root, source_time)
    }

    fn new_inner(root: &Path, source_time: u64) -> Result<Self> {
        if source_time < 1_700_000_000 - 112 || source_time > u32::MAX as u64 - 20_000 {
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
        // Fresh isolated coinbase-only chains have no fee estimates. Pin the
        // setup-wallet fallback to the already selected 1 sat/vbyte relay rate.
        private_file(&datadir.join("bitcoin.conf"))?.write_all(
            b"regtest=1\nserver=1\ntxindex=1\nfallbackfee=0.00001000\nlisten=0\ndiscover=0\ndnsseed=0\ndustrelayfee=0.00003000\nminrelaytxfee=0.00001000\nincrementalrelayfee=0.00001000\n[regtest]\nconnect=0\n",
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
        // Descriptor birthdays must precede these synthetic blocks. Creating
        // the wallet at host time and only then moving Core to fixture time can
        // make the wallet ignore every coinbase as older than its descriptors.
        core.setup_call("setmocktime", &[(source_time - 11).to_string()], None)?;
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
            funded_coins: None,
        })
    }

    /// Opt-in OBS1 setup: mature only fresh fixture coins, then pay the exact
    /// signer-owned scripts before approval pins the policy. The original DIAG6
    /// constructor and its NoFunding workload remain unchanged.
    pub(super) fn new_funded(root: &Path, source_time: u64) -> Result<Self> {
        let started = Instant::now();
        if source_time < 1_700_000_000 {
            return Err("OBS1 fixture timestamp outside supported range".into());
        }
        let mut fixture = Self::new_inner(
            root,
            source_time
                .checked_sub(112)
                .ok_or("fixture time underflow")?,
        )?;
        for offset in 0..100 {
            fixture.mine_suffix(source_time - 111 + offset)?;
        }
        let anchor_info = fixture.rpc.call("getblockchaininfo", &[], None)?;
        fixture.policy.anchor = Cursor {
            height: u32::try_from(anchor_info["blocks"].as_u64().ok_or("height missing")?)?,
            hash: bitcoin::BlockHash::from_str(
                anchor_info["bestblockhash"].as_str().ok_or("tip missing")?,
            )?,
        };
        let refund_script = fixture.policy.refund_script()?;
        let claim_script = fixture.policy.claim_script()?;
        let mut parents = Vec::new();
        for (script, btc) in [
            (&refund_script, "0.00200000"),
            (&claim_script, "0.00050000"),
            (&refund_script, "0.00050000"),
        ] {
            let address = bitcoin::Address::from_script(script, bitcoin::Network::Regtest)?;
            let txid = fixture.core.setup_call(
                "sendtoaddress",
                &[address.to_string(), btc.into()],
                Some(&fixture.policy.wallet),
            )?;
            parents.push(
                txid.as_str()
                    .ok_or("fixture setup txid missing")?
                    .to_owned(),
            );
        }
        // H113 contains all three setup payments. Twelve final blocks give a
        // coherent fresh MTP; the observation scan starts at the H112 anchor.
        for offset in 0..12 {
            fixture.mine_suffix(source_time - 11 + offset)?;
        }
        let coin = |id: &str, script: &bitcoin::ScriptBuf, sats: u64| -> Result<FundingCoin> {
            let raw = fixture
                .rpc
                .call("getrawtransaction", &[id.into(), "false".into()], None)?;
            let parent: bitcoin::Transaction = bitcoin::consensus::deserialize(&hex::decode(
                raw.as_str().ok_or("fixture parent bytes missing")?,
            )?)?;
            let matches: Vec<_> = parent
                .output
                .iter()
                .enumerate()
                .filter(|(_, output)| {
                    output.script_pubkey == *script && output.value.to_sat() == sats
                })
                .collect();
            if matches.len() != 1 {
                return Err("fixture setup parent output mismatch".into());
            }
            let vout = u32::try_from(matches[0].0)?;
            Ok(FundingCoin { parent, vout })
        };
        let funding = coin(&parents[0], &refund_script, 200_000)?;
        let claim = coin(&parents[1], &claim_script, 50_000)?;
        let refund = coin(&parents[2], &refund_script, 50_000)?;
        fixture.policy.claim_fee_reserve = claim.outpoint();
        fixture.policy.refund_fee_reserve = refund.outpoint();
        fixture.funded_coins = Some(FundedCoins {
            funding,
            claim,
            refund,
        });
        LocalNamAdapter::verify_selected_service(&fixture.rpc, &fixture.policy)?;
        private_file(&fixture.root.join("funded-coins-setup.json"))?.write_all(
            &serde_json::to_vec(&json!({
                "scope":"fresh OBS1 fixture setup; no original state",
                "elapsed_seconds":started.elapsed().as_secs_f64(),
                "coinbase_blocks":fixture.setup_blocks,
                "setup_payments":3,"anchor_height":fixture.policy.anchor.height,
                "tip_height":fixture.setup_blocks,"source_time":fixture.source_time,
                "funding_input_sats":200000,"claim_reserve_sats":50000,
                "refund_reserve_sats":50000,"trade_attempts":0
            }))?,
        )?;
        Ok(fixture)
    }

    /// Use the ordinary financial authority only during fresh fixture setup.
    /// `native` must be a genuine protected selected, funded, UNCONSUMED native
    /// view. No replay/observation result is accepted as funding authority here.
    /// The external-contributor journal retains exactly one original Fund attempt.
    pub(super) fn fund_and_claim(
        &mut self,
        external: &mut LocalNamAdapter,
        native_contributor: &mut LocalNamAdapter,
        native: &NativeFunding<'_>,
    ) -> Result<FundedClaimedFixture> {
        let started = Instant::now();
        let rpc_before = cec_swap_btc::rpc::metrics_snapshot();
        let coins = self
            .funded_coins
            .as_ref()
            .ok_or("funded constructor required")?;
        let funding_coin = coins.funding.clone();
        let claim_coin = coins.claim.clone();
        let refund_coin = coins.refund.clone();
        if !external.attempt_ids().is_empty() || !native_contributor.attempt_ids().is_empty() {
            return Err("fresh fixture adapters required".into());
        }
        let fund_attempt = external.prepare(
            ExternalAction::Fund {
                inputs: vec![funding_coin.clone()],
                change_script: self.policy.refund_script()?,
                fee_sats: 1_000,
            },
            Some(native),
        )?;
        let funding_transaction = external.sign_original(fund_attempt, None, Some(native))?;
        if external.submit_original(fund_attempt, Some(native))? != funding_transaction {
            return Err("fixture Fund dispatch mismatch".into());
        }
        self.mine_suffix(self.source_time)?;
        let fund = external
            .query_original(fund_attempt)?
            .ok_or("Fund not canonical")?;
        if fund.transaction != funding_transaction || fund.paid != 1_000 {
            return Err("fixture Fund accounting mismatch".into());
        }
        let funding = native_contributor.track_funding(funding_transaction)?;
        let raw = &funding.transaction;
        if raw.input.len() != 1
            || raw.input[0].previous_output != funding_coin.outpoint()
            || raw.output.len() != 2
            || raw.output[0].value.to_sat() != 100_000
            || raw.output[0].script_pubkey != self.policy.escrow.script_pubkey()?
            || raw.output[1].value.to_sat() != 99_000
            || raw.output[1].script_pubkey != self.policy.refund_script()?
        {
            return Err("fixture Fund principal/change mismatch".into());
        }
        let claim_attempt = native_contributor.prepare(
            ExternalAction::Claim {
                fee_coin: claim_coin.clone(),
                fee_sats: 1_000,
            },
            Some(native),
        )?;
        let claim_transaction =
            native_contributor.sign_original(claim_attempt, Some(&[42; 32]), Some(native))?;
        if native_contributor.submit_original(claim_attempt, Some(native))? != claim_transaction {
            return Err("fixture Claim dispatch mismatch".into());
        }
        self.mine_suffix(self.source_time)?;
        let claim = native_contributor
            .query_original(claim_attempt)?
            .ok_or("Claim not canonical")?;
        let delivered = external.verify_delivery(claim_transaction, FeeClass::Claim)?;
        if claim.transaction != claim_transaction
            || claim.paid != 1_000
            || delivered.principal_sats != 100_000
            || delivered.paid != 1_000
            || delivered.path != Some(cec_swap_btc::Path::Claim)
        {
            return Err("fixture Claim delivery mismatch".into());
        }
        let claim_raw = self.rpc.call(
            "getrawtransaction",
            &[
                bitcoin::Txid::from_byte_array(claim_transaction).to_string(),
                "false".into(),
            ],
            None,
        )?;
        let claim_raw: bitcoin::Transaction = bitcoin::consensus::deserialize(&hex::decode(
            claim_raw.as_str().ok_or("Claim bytes missing")?,
        )?)?;
        let claim_script = self.policy.claim_script()?;
        if claim_raw.output.len() != 2
            || claim_raw.output[0].value.to_sat() != 100_000
            || claim_raw.output[1].value.to_sat() != 49_000
            || claim_raw
                .output
                .iter()
                .any(|o| o.script_pubkey != claim_script)
            || claim_raw.input.len() != 2
            || claim_raw.input[0].previous_output != funding.outpoint
            || claim_raw.input[1].previous_output != claim_coin.outpoint()
        {
            return Err("fixture Claim principal/change mismatch".into());
        }
        let reserve = self.rpc.call(
            "gettxout",
            &[
                refund_coin.outpoint().txid.to_string(),
                refund_coin.vout.to_string(),
                "true".into(),
            ],
            None,
        )?;
        if reserve.is_null() || refund_coin.output()?.value.to_sat() != 50_000 {
            return Err("fixture refund reserve consumed".into());
        }
        let observed = external.observe_abort()?;
        external.check_abort_observation(&observed)?;
        if observed.state != ExternalAbortState::Claimed
            || external.attempt_ids() != vec![fund_attempt]
            || native_contributor.attempt_ids() != vec![claim_attempt]
        {
            return Err("fixture retained Fund/Claim winner mismatch".into());
        }
        let funding_accounting = external.accounting(FeeClass::Funding)?;
        let claim_accounting = native_contributor.accounting(FeeClass::Claim)?;
        let refund_accounting = external.accounting(FeeClass::Refund)?;
        if funding_accounting.canonical_paid != 1_000
            || funding_accounting.unresolved_reserved != 0
            || claim_accounting.canonical_paid != 1_000
            || claim_accounting.unresolved_reserved != 0
            || refund_accounting.canonical_paid != 0
            || refund_accounting.unresolved_reserved != 0
        {
            return Err("fixture fee reservation mismatch".into());
        }
        let evidence = json!({
            "scope":"fresh genuine financial fixture setup; no original operation",
            "elapsed_seconds":started.elapsed().as_secs_f64(),
            "rpc":cec_swap_btc::rpc::metrics_snapshot().delta_since(rpc_before),
            "fund_attempt":hex::encode(fund_attempt),"claim_attempt":hex::encode(claim_attempt),
            "funding_transaction":hex::encode(funding_transaction),
            "claim_transaction":hex::encode(claim_transaction),
            "retained_external_fund_attempts":1,"retained_native_claim_attempts":1,
            "funding_principal_sats":100000,"funding_fee_sats":1000,
            "funding_change_sats":99000,"claim_principal_sats":100000,
            "claim_fee_sats":1000,"claim_fee_change_sats":49000,
            "unspent_refund_reserve_sats":50000,
            "funding_accounting":funding_accounting,"claim_accounting":claim_accounting,
            "refund_accounting":refund_accounting,"observed":observed,
            "funding_bytes":bitcoin::consensus::serialize(raw).len(),
            "claim_bytes":bitcoin::consensus::serialize(&claim_raw).len(),
            "setup_trade_signatures":2,"setup_trade_submissions":2,
            "setup_confirmation_blocks":2
        });
        private_file(&self.root.join("funded-claimed-setup.json"))?
            .write_all(&serde_json::to_vec(&evidence)?)?;
        Ok(FundedClaimedFixture {
            fund_attempt,
            claim_attempt,
            funding_transaction,
            claim_transaction,
            evidence,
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
        if self.funded_coins.is_some() {
            terms.fees.external_funding.ceiling = 1_000;
            terms.fees.external_claim.ceiling = 1_000;
            terms.fees.external_refund.ceiling = 1_000;
        }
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
