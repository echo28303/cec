//! Actual BTC/engine guard tests with an explicitly mocked CEC leg.
//! This fixture can never qualify native CEC or a full pair integration.
use bitcoin::{Network, consensus, hashes::Hash};
use cec_swap_btc::{
    Escrow, SoftwareSigner,
    pair::{ConfirmationPolicy, PairAdapter},
    rpc::CoreRpc,
};
use cec_swap_core::{
    Error, Result, Secret,
    adapter::*,
    engine::{BranchArtifacts, LocalPolicy, SwapEngine},
    terms::{Agreement, DeadlinePolicy, ExternalNetwork, FeePolicy, Role, SignedAgreement},
};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn branches() -> BranchArtifacts {
    BranchArtifacts {
        claim: vec![1; 32],
        refund: vec![2; 32],
        lock: vec![3; 96],
    }
}
/// Native evidence is mocked ONLY in this private test binary. Every native
/// monetary action refuses; only external Core behavior/engine guards are tested.
pub(super) struct ComponentNative {
    pub(super) funded: bool,
}
impl NativeCecLeg for ComponentNative {
    fn observe_native(&mut self, a: &Agreement) -> Result<(LegState, Cursor, u64, u64)> {
        let clock = now();
        let state = if self.funded {
            LegState::Funded(FundedLeg {
                agreement_digest: a.digest()?,
                locator: b"MOCK-NATIVE-COMPONENT-ONLY".to_vec(),
                assurance: Assurance::LocalDevelopment,
                block_hash: [0; 32],
                cec_branches: Some(branches().hashes()),
            })
        } else {
            LegState::Unfunded
        };
        Ok((
            state,
            Cursor {
                height: 0,
                block_hash: [0; 32],
                parent_hash: [0; 32],
                native_time: clock,
                undo_digest: [0; 32],
            },
            clock + 120,
            clock.saturating_sub(1),
        ))
    }
    fn validate_native_artifacts(&mut self, _: &Agreement, c: &[u8], r: &[u8]) -> Result<()> {
        if c == branches().claim && r == branches().refund {
            Ok(())
        } else {
            Err(Error::Adapter)
        }
    }
    fn validate_native_lock(&mut self, _: &Agreement, l: &[u8]) -> Result<()> {
        if l == branches().lock {
            Ok(())
        } else {
            Err(Error::Adapter)
        }
    }
    fn prepare_native(
        &mut self,
        _: &Agreement,
        _: Action,
        _: [u8; 32],
        _: &SignerRef,
        _: Option<&ExposurePermit<'_>>,
    ) -> Result<PreparedEffect> {
        Err(Error::Adapter)
    }
    fn validate_native_effect(&mut self, _: &Agreement, _: &PreparedEffect) -> Result<()> {
        Err(Error::Adapter)
    }
    fn confirmed_native_effect(
        &mut self,
        _: &Agreement,
        _: &PreparedEffect,
        _: &LegState,
    ) -> Result<Option<Receipt>> {
        Err(Error::Signature)
    }
    fn submit_native(
        &mut self,
        _: &PreparedEffect,
        _: Option<&ExposurePermit<'_>>,
    ) -> Result<Receipt> {
        Err(Error::Adapter)
    }
}
pub(super) struct Signers;
struct NoReserve;
impl SignerProvider for NoReserve {
    fn capabilities(&mut self, s: &SignerRef) -> Result<SignerCapabilities> {
        let mut cap = Signers.capabilities(s)?;
        cap.available_fee_reserve = 0;
        Ok(cap)
    }
}
impl SignerProvider for Signers {
    fn capabilities(&mut self, s: &SignerRef) -> Result<SignerCapabilities> {
        Ok(SignerCapabilities {
            reference: s.clone(),
            actions: if s.scheme == SignerScheme::CecNative {
                vec![Action::ClaimCec, Action::RefundCec]
            } else {
                vec![
                    Action::FundExternal,
                    Action::RefundExternal,
                    Action::ClaimExternal,
                ]
            },
            max_fee: 100000,
            available_fee_reserve: 200000,
        })
    }
}
/// Fail at irreversible boundaries after the genuine adapter has persisted its
/// bytes. Returned failures never broadcast; later attempts reuse real journal.
struct FaultBoundary {
    pair: PairAdapter<ComponentNative>,
    fail_prepare: bool,
    fail_submit: bool,
    delay_submit: bool,
    captured: Option<PreparedEffect>,
    replacement: Option<PreparedEffect>,
}
impl ChainAdapter for FaultBoundary {
    fn external_network(&self) -> ExternalNetwork {
        self.pair.external_network()
    }
    fn version(&self) -> u32 {
        1
    }
    fn observe(&mut self, a: &Agreement) -> Result<Observation> {
        self.pair.observe(a)
    }
    fn validate_artifacts(&mut self, a: &Agreement, c: &[u8], r: &[u8]) -> Result<()> {
        self.pair.validate_artifacts(a, c, r)
    }
    fn validate_lock(&mut self, a: &Agreement, l: &[u8]) -> Result<()> {
        self.pair.validate_lock(a, l)
    }
    fn prepare(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: [u8; 32],
        s: &SignerRef,
        p: Option<&ExposurePermit<'_>>,
    ) -> Result<PreparedEffect> {
        self.pair.prepare(a, action, intent, s, p)
    }
    fn prepare_with_funding_guard(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: [u8; 32],
        s: &SignerRef,
        p: &FundingPermit,
    ) -> Result<PreparedEffect> {
        let e = self
            .pair
            .prepare_with_funding_guard(a, action, intent, s, p)?;
        if let Some(old) = &self.captured {
            assert_eq!(old.payload, e.payload)
        };
        self.captured = Some(e.clone());
        if self.fail_prepare {
            self.fail_prepare = false;
            return Err(Error::Adapter);
        };
        Ok(e)
    }
    fn prepare_replacement_with_funding_guard(
        &mut self,
        a: &Agreement,
        e: &PreparedEffect,
        fee: u128,
        intent: [u8; 32],
        s: &SignerRef,
        p: &FundingPermit,
    ) -> Result<PreparedEffect> {
        let effect = self
            .pair
            .prepare_replacement_with_funding_guard(a, e, fee, intent, s, p)?;
        self.replacement = Some(effect.clone());
        Ok(effect)
    }
    fn prepare_replacement(
        &mut self,
        a: &Agreement,
        e: &PreparedEffect,
        fee: u128,
        intent: [u8; 32],
        s: &SignerRef,
        p: Option<&ExposurePermit<'_>>,
    ) -> Result<PreparedEffect> {
        self.pair.prepare_replacement(a, e, fee, intent, s, p)
    }
    fn validate_effect(&mut self, a: &Agreement, e: &PreparedEffect) -> Result<()> {
        self.pair.validate_effect(a, e)
    }
    fn submit_with_funding_guard(
        &mut self,
        e: &PreparedEffect,
        p: &FundingPermit,
    ) -> Result<Receipt> {
        if self.fail_submit {
            self.pair.stage_funding_submission(e)?;
            self.fail_submit = false;
            return Err(Error::Adapter);
        };
        if self.delay_submit {
            self.delay_submit = false;
            std::thread::sleep(Duration::from_secs(4));
        }
        self.pair.submit_with_funding_guard(e, p)
    }
    fn submit(&mut self, e: &PreparedEffect, p: Option<&ExposurePermit<'_>>) -> Result<Receipt> {
        self.pair.submit(e, p)
    }
}
pub(super) fn signed_fixture(
    v: &Value,
    escrow: &Escrow,
) -> std::result::Result<(Agreement, SigningKey, SigningKey), Box<dyn std::error::Error>> {
    let expiry = u64::from(escrow.expiry);
    let script = escrow.witness_script()?;
    let destination = hex::decode(v["destination"].as_str().ok_or("destination")?)?;
    let network = ExternalNetwork::Bitcoin {
        genesis: bitcoin::blockdata::constants::genesis_block(Network::Regtest)
            .block_hash()
            .to_byte_array(),
        script_template: Sha256::digest(script.as_bytes()).into(),
    };
    let cec_key = SigningKey::from_bytes(&[10; 32]);
    let external_key = SigningKey::from_bytes(&[11; 32]);
    let agreement = Agreement {
        schema: 1,
        protocol: 1,
        cec_genesis: [1; 32],
        cec_network: [2; 32],
        cec_configuration: [3; 32],
        native_suite: 1,
        native_profile: [4; 32],
        external: network.clone(),
        cec_fee_policy: [12; 32],
        cec_activation_cutoff: expiry - 300,
        cec_minimum_remaining: 100,
        cec_gross: 110,
        cec_min_receive: 100,
        external_gross: 1000000,
        external_min_receive: 980000,
        fees: FeePolicy {
            cec_native_fee: 10,
            external_funding_max: 100000,
            external_claim_max: 10000,
            external_refund_max: 10000,
            external_withdrawal_max: 0,
            cec_payer: Role::CecContributor,
            external_payer: Role::ExternalContributor,
        },
        cec_claim_destination: vec![1],
        cec_refund_destination: vec![2],
        external_claim_destination: destination.clone(),
        external_refund_destination: destination,
        hashlock: escrow.hash,
        cec_expiry: expiry + 10000,
        external_expiry: expiry,
        quote_expiry: expiry - 300,
        confirmation_policy: ConfirmationPolicy::local(2).digest(),
        deadlines: DeadlinePolicy {
            cec_refund_earliest: expiry + 9760,
            external_refund_earliest: expiry - 239,
            external_refund_latest: expiry + 7201,
            external_resolution_budget: 10,
            secret_observation_budget: 10,
            cec_claim_budget: 10,
            cec_recovery_budget: 10,
            external_claim_budget: 10,
            safety_margin: 10,
            max_observation_age: 124,
            cec_clock_lag_max: 7200,
            external_clock_lag_max: 7200,
            clock_uncertainty: 120,
            latest_new_exposure: expiry - 300,
        },
        nonce: [9; 32],
        cec_identity: cec_key.verifying_key().to_bytes(),
        external_identity: external_key.verifying_key().to_bytes(),
        adapter_version: 1,
    };
    Ok((agreement, cec_key, external_key))
}
pub fn run(
    v: &Value,
    mut escrow: Escrow,
    refund: SoftwareSigner,
) -> std::result::Result<Value, Box<dyn std::error::Error>> {
    let rpc = CoreRpc {
        bitcoin_cli: PathBuf::from(v["cli"].as_str().ok_or("cli")?),
        datadir: PathBuf::from(v["datadir"].as_str().ok_or("datadir")?),
        port: v["port"].as_u64().ok_or("port")?.try_into()?,
    };
    let mine = v["mine_address"].as_str().ok_or("address")?.to_owned();
    escrow.expiry = (rpc.call("getblockchaininfo", &[], None)?["mediantime"]
        .as_u64()
        .ok_or("time")?
        + 3000)
        .try_into()?;
    escrow.hash = hex::decode(v["component_hash"].as_str().ok_or("hash")?)?
        .try_into()
        .map_err(|_| "hash")?;
    let (agreement, cec_key, external_key) = signed_fixture(v, &escrow)?;
    let expiry = u64::from(escrow.expiry);
    let network = agreement.external.clone();
    let signer_ref = SignerRef {
        provider: "qualified-local-software".into(),
        key_reference: refund.public_key().to_string(),
        scheme: SignerScheme::BitcoinP2wshV1,
    };
    let unsupported = SignerRef {
        provider: "unsupported-EVM-for-BTC".into(),
        key_reference: "wrong-signer-class".into(),
        scheme: SignerScheme::EvmTransaction,
    };
    let root = PathBuf::from(v["state_root"].as_str().ok_or("state")?);
    let journal = root.join("journal");
    let keyring = root.join("keyring");
    eprintln!("btc_component_stage:create_adapter");
    let pair = PairAdapter::create(
        ComponentNative { funded: false },
        rpc.clone(),
        escrow.clone(),
        Some(refund),
        signer_ref.clone(),
        "funder".into(),
        2,
        &journal,
        &keyring,
        agreement.digest().map_err(|e| {
            eprintln!("btc_component_terms_error:{e}");
            e
        })?,
    )
    .map_err(|e| {
        eprintln!("btc_component_create_error:{e}");
        e
    })?;
    let mut boundary = FaultBoundary {
        pair,
        fail_prepare: true,
        fail_submit: true,
        delay_submit: true,
        captured: None,
        replacement: None,
    };
    let engine_dir = root.join("engine");
    let engine_key = root.join("engine-key");
    let policy = LocalPolicy {
        cec_genesis: agreement.cec_genesis,
        cec_network: agreement.cec_network,
        cec_configuration: agreement.cec_configuration,
        native_profile: agreement.native_profile,
        external: network,
    };
    let mut engine = SwapEngine::create(&engine_dir, &engine_key, policy.clone())?;
    let quote = SignedAgreement::sign(agreement.clone(), &cec_key, &external_key)?;
    eprintln!("btc_component_stage:accept_engine");
    let id = engine
        .accept(
            engine.version(),
            [10; 32],
            quote,
            Role::ExternalContributor,
            None,
            Secret::from_bytes([8; 32]),
            branches(),
            vec![
                signer_ref.clone(),
                unsupported.clone(),
                SignerRef {
                    provider: "MOCK-NATIVE-COMPONENT-ONLY".into(),
                    key_reference: "mock-recovery-capability".into(),
                    scheme: SignerScheme::CecNative,
                },
            ],
            &mut boundary,
        )
        .map_err(|e| {
            eprintln!("btc_component_accept_error:{e}");
            e
        })?;
    boundary.pair.native.funded = true;
    if let Some(case) = v["closure_case"].as_str() {
        let tip = rpc.call("getbestblockhash", &[], None)?;
        let pool = rpc.call("getrawmempool", &[], None)?;
        let locked = rpc.call("listlockunspent", &[], Some("funder"))?;
        let result = if case == "btc07" {
            engine.execute(
                engine.version(),
                [77; 32],
                id,
                Action::FundExternal,
                &signer_ref,
                &mut boundary,
                &mut NoReserve,
            )
        } else if case == "btc12" {
            engine.execute(
                engine.version(),
                [78; 32],
                id,
                Action::FundExternal,
                &unsupported,
                &mut boundary,
                &mut Signers,
            )
        } else {
            return Err("closure".into());
        };
        assert_eq!(
            result.err(),
            Some(if case == "btc07" {
                Error::Fee
            } else {
                Error::Signer
            })
        );
        assert!(boundary.captured.is_none());
        assert_eq!(tip, rpc.call("getbestblockhash", &[], None)?);
        assert_eq!(pool, rpc.call("getrawmempool", &[], None)?);
        assert_eq!(locked, rpc.call("listlockunspent", &[], Some("funder"))?);
        eprintln!("btc_closure_stage:{case}:before_funding_refusal");
        return Ok(
            json!({"status":"PASS","case":case,"scope":"actual-Core-and-engine-funding-refusal; native-CEC-explicitly-mocked","cases":1}),
        );
    }
    // Normal unguarded monetary APIs fail even with otherwise approved bytes.
    assert!(
        boundary
            .pair
            .prepare(&agreement, Action::FundExternal, [1; 32], &signer_ref, None)
            .is_err()
    );
    boundary.pair.policy.confirmations = 1;
    assert!(boundary.observe(&agreement).is_err());
    boundary.pair.policy.confirmations = 2;
    let private_signer = boundary.pair.signer.take();
    assert!(
        engine
            .execute(
                engine.version(),
                [1; 32],
                id,
                Action::FundExternal,
                &signer_ref,
                &mut boundary,
                &mut Signers
            )
            .is_err()
    );
    boundary.pair.signer = private_signer;
    eprintln!("btc_component_stage:guarded_prepare_fault");
    let preparation_result = engine.execute(
        engine.version(),
        [1; 32],
        id,
        Action::FundExternal,
        &signer_ref,
        &mut boundary,
        &mut Signers,
    );
    if let Err(e) = &preparation_result {
        eprintln!("btc_component_prepare_error:{e}");
    }
    assert!(preparation_result.is_err());
    let original = boundary.captured.as_ref().ok_or("capture")?.clone();
    let private_signer = boundary.pair.signer.take();
    drop(boundary);
    drop(engine);
    let pair = PairAdapter::open(
        ComponentNative { funded: true },
        rpc.clone(),
        escrow.clone(),
        private_signer,
        signer_ref.clone(),
        "funder".into(),
        2,
        &journal,
        &keyring,
    )?;
    let mut boundary = FaultBoundary {
        pair,
        fail_prepare: false,
        fail_submit: true,
        delay_submit: true,
        captured: Some(original.clone()),
        replacement: None,
    };
    let mut engine = SwapEngine::open(&engine_dir, &engine_key, policy.clone())?;
    eprintln!("btc_component_stage:guarded_before_broadcast_fault");
    assert!(
        engine
            .execute(
                engine.version(),
                [1; 32],
                id,
                Action::FundExternal,
                &signer_ref,
                &mut boundary,
                &mut Signers
            )
            .is_err()
    );
    assert!(matches!(
        boundary.observe(&agreement)?.external,
        LegState::FundingPending { .. }
    ));
    let tx: bitcoin::Transaction = consensus::deserialize(&original.payload)?;
    assert!(
        rpc.call("getrawtransaction", &[tx.compute_txid().to_string()], None)
            .is_err()
    );
    eprintln!("btc_component_stage:guarded_slow_send_refused");
    assert!(
        engine
            .execute(
                engine.version(),
                [1; 32],
                id,
                Action::FundExternal,
                &signer_ref,
                &mut boundary,
                &mut Signers
            )
            .is_err()
    );
    assert!(
        rpc.call("getrawtransaction", &[tx.compute_txid().to_string()], None)
            .is_err()
    );
    let private_signer = boundary.pair.signer.take();
    drop(boundary);
    drop(engine);
    let pair = PairAdapter::open(
        ComponentNative { funded: true },
        rpc.clone(),
        escrow.clone(),
        private_signer,
        signer_ref.clone(),
        "funder".into(),
        2,
        &journal,
        &keyring,
    )?;
    let mut boundary = FaultBoundary {
        pair,
        fail_prepare: false,
        fail_submit: false,
        delay_submit: false,
        captured: Some(original.clone()),
        replacement: None,
    };
    let mut engine = SwapEngine::open(&engine_dir, &engine_key, policy)?;
    eprintln!("btc_component_stage:guarded_exact_resubmit");
    engine
        .execute(
            engine.version(),
            [1; 32],
            id,
            Action::FundExternal,
            &signer_ref,
            &mut boundary,
            &mut Signers,
        )
        .map_err(|e| {
            eprintln!("btc_component_resubmit_error:{e}");
            e
        })?;
    eprintln!("btc_component_stage:guarded_replacement");
    engine
        .replace(
            engine.version(),
            [3; 32],
            id,
            original.payload_digest,
            original.fee + 3000,
            &signer_ref,
            &mut boundary,
            &mut Signers,
        )
        .map_err(|e| {
            eprintln!("btc_component_replacement_error:{e}");
            e
        })?;
    eprintln!("btc_component_stage:funding_confirmations");
    rpc.call("generatetoaddress", &["2".into(), mine.clone()], None)?;
    assert!(matches!(
        boundary.observe(&agreement)?.external,
        LegState::Funded(_)
    ));
    let funded_observation = boundary.observe(&agreement)?;
    let canonical_funding = boundary.replacement.as_ref().ok_or("replacement")?.clone();
    let signing_key = boundary.pair.signer.take();
    assert!(
        boundary
            .pair
            .confirmed_effect(&agreement, &original, &funded_observation)?
            .is_none()
    );
    let funding_head = std::fs::read(keyring.join("current-head"))?;
    assert_eq!(
        boundary
            .pair
            .confirmed_effect(&agreement, &canonical_funding, &funded_observation)?
            .ok_or("fundreceipt")?
            .payload_digest,
        canonical_funding.payload_digest
    );
    assert_eq!(funding_head, std::fs::read(keyring.join("current-head"))?);
    boundary.pair.signer = signing_key;
    // Change the genuine canonical chain during the funding RPC sequence. The
    // first tip and confirmations describe two blocks; gettxout runs after an
    // actual invalidateblock removes the last confirmation. No RPC result is
    // fabricated, and mixed snapshots must refuse before assurance is returned.
    let pinned_tip = rpc
        .call("getbestblockhash", &[], None)?
        .as_str()
        .ok_or("tip")?
        .to_owned();
    let wrapper = root.join("tip-race-cli");
    let code = format!(
        "#!/usr/bin/env python3\nimport subprocess,sys\ncli={}\ntip={}\na=sys.argv[1:]\ndata=sys.stdin.buffer.read()\nif a[-1]=='gettxout':\n opts=[x for x in a if x.startswith('-') and x!='-stdin']\n subprocess.run([cli]+opts+['invalidateblock',tip],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\np=subprocess.run([cli]+a,input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)\nsys.stdout.buffer.write(p.stdout)\nsys.exit(p.returncode)\n",
        serde_json::to_string(&rpc.bitcoin_cli.to_string_lossy())?,
        serde_json::to_string(&pinned_tip)?,
    );
    std::fs::write(&wrapper, code)?;
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700))?;
    boundary.pair.rpc.bitcoin_cli = wrapper;
    eprintln!("btc_component_stage:actual_mid_observation_tip_change");
    assert!(boundary.observe(&agreement).is_err());
    assert_ne!(rpc.call("getbestblockhash", &[], None)?, json!(pinned_tip));
    boundary.pair.rpc.bitcoin_cli = rpc.bitcoin_cli.clone();
    rpc.call("reconsiderblock", &[pinned_tip], None)?;
    assert!(matches!(
        boundary.observe(&agreement)?.external,
        LegState::Funded(_)
    ));
    // Advance the real chain's MTP for refund; wall time alone cannot mature it.
    rpc.call("setmocktime", &[(expiry + 1).to_string()], None)?;
    for _ in 0..6 {
        rpc.call("generatetoaddress", &["1".into(), mine.clone()], None)?;
    }
    let spend = boundary.pair.prepare(
        &agreement,
        Action::RefundExternal,
        [2; 32],
        &signer_ref,
        None,
    )?;
    boundary.pair.validate_effect(&agreement, &spend)?;
    boundary.pair.submit(&spend, None)?;
    let bumped =
        boundary
            .pair
            .prepare_replacement(&agreement, &spend, 3000, [4; 32], &signer_ref, None)?;
    boundary.pair.submit(&bumped, None)?;
    rpc.call("generatetoaddress", &["2".into(), mine], None)?;
    assert!(matches!(
        boundary.observe(&agreement)?.external,
        LegState::Refunded { .. }
    ));
    let refunded_observation = boundary.observe(&agreement)?;
    boundary.pair.signer = None;
    let refund_head = std::fs::read(keyring.join("current-head"))?;
    assert_eq!(
        boundary
            .pair
            .confirmed_effect(&agreement, &canonical_funding, &refunded_observation)?
            .ok_or("historicalfundreceipt")?
            .payload_digest,
        canonical_funding.payload_digest
    );
    assert!(
        boundary
            .pair
            .confirmed_effect(&agreement, &spend, &refunded_observation)?
            .is_none()
    );
    assert_eq!(
        boundary
            .pair
            .confirmed_effect(&agreement, &bumped, &refunded_observation)?
            .ok_or("refundreceipt")?
            .payload_digest,
        bumped.payload_digest
    );
    let mut native_effect = bumped.clone();
    native_effect.action = Action::RefundCec;
    assert!(matches!(
        boundary
            .pair
            .confirmed_effect(&agreement, &native_effect, &refunded_observation),
        Err(Error::Signature)
    ));
    assert_eq!(refund_head, std::fs::read(keyring.join("current-head"))?);
    drop(boundary);
    drop(engine);
    let mut reopened = PairAdapter::open(
        ComponentNative { funded: true },
        rpc,
        escrow,
        None,
        signer_ref,
        "funder".into(),
        2,
        &journal,
        &keyring,
    )?;
    assert!(matches!(
        reopened.observe(&agreement)?.external,
        LegState::Refunded { .. }
    ));
    Ok(
        json!({"status":"PASS","scope":"real-BTC-and-engine-guards; CEC-explicitly-mocked","cases":14}),
    )
}

/// Signed synthetic Bitcoin policy fixture only; no native leg is executed.
pub fn resolution_policy(
    v: &Value,
    escrow: &Escrow,
) -> std::result::Result<Value, Box<dyn std::error::Error>> {
    let (mut a, ca, cb) = signed_fixture(v, escrow)?;
    let expiry = u64::from(escrow.expiry);
    a.deadlines.clock_uncertainty = 2;
    a.deadlines.external_clock_lag_max = 2;
    a.deadlines.external_refund_earliest = expiry - 3;
    a.deadlines.external_refund_latest = expiry + 3;
    a.deadlines.external_resolution_budget = 20;
    a.deadlines.cec_refund_earliest = expiry + 9996;
    a.confirmation_policy = ConfirmationPolicy {
        confirmations: 2,
        max_tip_lag_seconds: 2,
        mtp_uncertainty_seconds: 2,
    }
    .digest();
    let q = SignedAgreement::sign(a.clone(), &ca, &cb)?;
    let order = q.verify()?;
    let mut zero = a.clone();
    zero.deadlines.external_resolution_budget = 0;
    assert!(zero.validate().is_err());
    let mut omitted = a.clone();
    omitted.deadlines.cec_refund_earliest = a.deadlines.external_refund_latest + 41;
    assert!(omitted.validate().is_err());
    Ok(
        json!({"scope":"signed-synthetic-BTC-policy-only; native-CEC-NOT_RUN","signed_agreement":q,"agreement_digest":hex::encode(order),"policy_digest":hex::encode(a.confirmation_policy),"external_refund_latest":a.deadlines.external_refund_latest,"resolution_budget":a.deadlines.external_resolution_budget,"resolution_end":a.deadlines.external_refund_latest+a.deadlines.external_resolution_budget,"required_confirmations":2,"zero_budget_rejected":true,"omitted_settlement_margin_rejected":true}),
    )
}
