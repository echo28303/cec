//! Genuine Core lost-ack recovery; native CEC evidence is explicitly mocked.
use super::pair_component::{ComponentNative, Signers, signed_fixture};
use bitcoin::{Address, Network, Transaction, consensus};
use cec_swap_btc::{Escrow, SoftwareSigner, pair::PairAdapter, rpc::CoreRpc};
use cec_swap_core::{
    Error, Result, Secret,
    adapter::*,
    engine::{BranchArtifacts, LocalPolicy, SwapEngine},
    terms::{Agreement, Role, SignedAgreement},
};
use serde_json::{Value, json};
use std::path::PathBuf;
struct NoSigners;
impl SignerProvider for NoSigners {
    fn capabilities(&mut self, _: &SignerRef) -> Result<SignerCapabilities> {
        Err(Error::Signer)
    }
}
struct LoseAck {
    pair: PairAdapter<ComponentNative>,
    rpc: CoreRpc,
    mine: String,
    effect: Option<PreparedEffect>,
}
impl ChainAdapter for LoseAck {
    fn external_network(&self) -> cec_swap_core::terms::ExternalNetwork {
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
    fn validate_effect(&mut self, a: &Agreement, e: &PreparedEffect) -> Result<()> {
        self.pair.validate_effect(a, e)
    }
    fn confirmed_effect(
        &mut self,
        a: &Agreement,
        e: &PreparedEffect,
        o: &Observation,
    ) -> Result<Option<Receipt>> {
        self.pair.confirmed_effect(a, e, o)
    }
    fn submit(&mut self, e: &PreparedEffect, p: Option<&ExposurePermit<'_>>) -> Result<Receipt> {
        self.effect = Some(e.clone());
        self.pair.submit(e, p)?;
        self.rpc
            .call("generatetoaddress", &["2".into(), self.mine.clone()], None)
            .map_err(|_| Error::Adapter)?;
        Err(Error::Adapter) // Real send and canonical finality precede lost response.
    }
}
pub fn run(
    v: &Value,
    mut escrow: Escrow,
    signer: SoftwareSigner,
) -> std::result::Result<Value, Box<dyn std::error::Error>> {
    let rpc = CoreRpc {
        bitcoin_cli: PathBuf::from(v["cli"].as_str().ok_or("cli")?),
        datadir: PathBuf::from(v["datadir"].as_str().ok_or("datadir")?),
        port: v["port"].as_u64().ok_or("port")?.try_into()?,
    };
    escrow.expiry = (rpc.call("getblockchaininfo", &[], None)?["mediantime"]
        .as_u64()
        .ok_or("time")?
        + 3000)
        .try_into()?;
    let (a, ka, kb) = signed_fixture(v, &escrow)?;
    let reference = SignerRef {
        provider: "qualified-local-software".into(),
        key_reference: signer.public_key().to_string(),
        scheme: SignerScheme::BitcoinP2wshV1,
    };
    let native = SignerRef {
        provider: "MOCK-NATIVE-COMPONENT-ONLY".into(),
        key_reference: "mock-recovery-capability".into(),
        scheme: SignerScheme::CecNative,
    };
    let root = PathBuf::from(v["state_root"].as_str().ok_or("state")?);
    let pair = PairAdapter::create(
        ComponentNative { funded: false },
        rpc.clone(),
        escrow.clone(),
        Some(signer),
        reference.clone(),
        "funder".into(),
        2,
        &root.join("adapter"),
        &root.join("adapter-key"),
        a.digest()?,
    )?;
    let mine = v["mine_address"].as_str().ok_or("mine")?.to_owned();
    let mut boundary = LoseAck {
        pair,
        rpc: rpc.clone(),
        mine: mine.clone(),
        effect: None,
    };
    let policy = LocalPolicy {
        cec_genesis: a.cec_genesis,
        cec_network: a.cec_network,
        cec_configuration: a.cec_configuration,
        native_profile: a.native_profile,
        external: a.external.clone(),
    };
    let mut engine = SwapEngine::create(&root.join("engine"), &root.join("engine-key"), policy)?;
    let secret: [u8; 32] = hex::decode(v["secret"].as_str().ok_or("secret")?)?
        .try_into()
        .map_err(|_| "secret")?;
    let swap = engine.accept(
        engine.version(),
        [91; 32],
        SignedAgreement::sign(a.clone(), &ka, &kb)?,
        Role::CecContributor,
        Some(Secret::from_bytes(secret)),
        Secret::from_bytes([93; 32]),
        BranchArtifacts {
            claim: vec![1; 32],
            refund: vec![2; 32],
            lock: vec![3; 96],
        },
        vec![reference.clone(), native],
        &mut boundary,
    )?;
    boundary.pair.native.funded = true;
    let address = Address::p2wsh(&escrow.witness_script()?, Network::Regtest).to_string();
    let id = rpc
        .call(
            "sendtoaddress",
            &[address, "0.01000000".into()],
            Some("funder"),
        )?
        .as_str()
        .ok_or("funding")?
        .to_owned();
    rpc.call("generatetoaddress", &["2".into(), mine], None)?;
    let raw = rpc.call("getrawtransaction", &[id], None)?;
    let funding: Transaction = consensus::deserialize(&hex::decode(raw.as_str().ok_or("raw")?)?)?;
    boundary.pair.track_funding(funding.clone(), &a)?;
    let closure = v["closure_case"].as_str();
    let open_observer = || {
        PairAdapter::open(
            ComponentNative { funded: true },
            rpc.clone(),
            escrow.clone(),
            None,
            reference.clone(),
            "funder".into(),
            2,
            &root.join("observer"),
            &root.join("observer-key"),
        )
    };
    let preoffline_head = if closure.is_some() {
        let mut observer = PairAdapter::create(
            ComponentNative { funded: true },
            rpc.clone(),
            escrow.clone(),
            None,
            reference.clone(),
            "funder".into(),
            2,
            &root.join("observer"),
            &root.join("observer-key"),
            a.digest()?,
        )?;
        observer.track_funding(funding, &a)?;
        let before = observer.observe(&a)?;
        assert!(matches!(before.external, LegState::Funded(ref f) if f.assurance.accepted()));
        assert!(before.public_disclosure.is_none());
        Some(std::fs::read(root.join("observer-key/current-head"))?)
    } else {
        None
    };
    eprintln!("btc_confirmed_stage:canonical_claim_before_ack_loss");
    assert!(
        engine
            .execute(
                engine.version(),
                [92; 32],
                swap,
                Action::ClaimExternal,
                &reference,
                &mut boundary,
                &mut Signers
            )
            .is_err()
    );
    let effect = boundary.effect.as_ref().ok_or("effect")?.clone();
    if let Some(case) = closure {
        assert_eq!(
            preoffline_head.unwrap(),
            std::fs::read(root.join("observer-key/current-head"))?
        );
        let mut observer = open_observer()?;
        let observed = observer.observe(&a)?;
        assert!(
            matches!(observed.external,LegState::Claimed{ref assurance,..} if assurance.accepted())
        );
        let public = observed
            .public_disclosure
            .as_ref()
            .ok_or("public disclosure")?;
        assert_eq!(public.secret.hashlock(), a.hashlock);
        assert_eq!(public.transaction, effect.payload);
        drop(observer);
        if case == "btc08" {
            return Ok(
                json!({"status":"PASS","scope":"actual-Core durable preoffline cursor and coldstart block scan; native-CEC-explicitly-mocked","cases":3}),
            );
        }
        assert_eq!(case, "btc09");
        let tx: Transaction = consensus::deserialize(&effect.payload)?;
        let info = rpc.call(
            "getrawtransaction",
            &[tx.compute_txid().to_string(), "true".into()],
            None,
        )?;
        let block = info["blockhash"].as_str().ok_or("claim block")?.to_owned();
        rpc.call("invalidateblock", &[block.clone()], None)?;
        for _ in 0..2 {
            let mut observer = open_observer()?;
            let reorged = observer.observe(&a)?;
            assert!(!matches!(reorged.external, LegState::Claimed { .. }));
            assert!(matches!(
                reorged.external,
                LegState::ClaimPending { .. } | LegState::Reorged { .. }
            ));
            let public = reorged
                .public_disclosure
                .as_ref()
                .ok_or("durable disclosure")?;
            assert_eq!(public.secret.hashlock(), a.hashlock);
            assert_eq!(public.transaction, effect.payload);
        }
        rpc.call("reconsiderblock", &[block], None)?;
        let mut observer = open_observer()?;
        let restored = observer.observe(&a)?;
        assert!(
            matches!(restored.external,LegState::Claimed{ref assurance,..} if assurance.accepted())
        );
        assert_eq!(
            restored
                .public_disclosure
                .as_ref()
                .ok_or("restored disclosure")?
                .secret
                .hashlock(),
            a.hashlock
        );
        return Ok(
            json!({"status":"PASS","scope":"actual-Core secret-bearing spend invalidate/coldstart/reconsider; same durable observer and original outpoint; native-CEC-explicitly-mocked","cases":4}),
        );
    }
    let observation = boundary.observe(&a)?;
    assert!(
        matches!(observation.external,LegState::Claimed{ref assurance,..} if assurance.accepted())
    );
    let tip = rpc.call("getbestblockhash", &[], None)?;
    let pool = rpc.call("getrawmempool", &[], None)?;
    let head = std::fs::read(root.join("adapter-key/current-head"))?;
    boundary.pair.signer = None;
    eprintln!("btc_confirmed_stage:exact_readonly_receipt_without_signer");
    let receipt = boundary
        .confirmed_effect(&a, &effect, &observation)?
        .ok_or("receipt")?;
    assert_eq!(receipt.payload_digest, effect.payload_digest);
    let tx: Transaction = consensus::deserialize(&effect.payload)?;
    assert_eq!(receipt.locator, tx.compute_txid().to_string().as_bytes());
    let mut wrong = observation.clone();
    wrong.external = LegState::Claimed {
        locator: b"wrong".to_vec(),
        assurance: Assurance::BitcoinConfirmations {
            count: 2,
            required: 2,
        },
    };
    assert!(boundary.confirmed_effect(&a, &effect, &wrong)?.is_none());
    wrong.external = LegState::ClaimPending {
        locator: receipt.locator.clone(),
    };
    assert!(boundary.confirmed_effect(&a, &effect, &wrong)?.is_none());
    let mut mutated = effect.clone();
    mutated.payload_digest = [0; 32];
    assert!(
        boundary
            .confirmed_effect(&a, &mutated, &observation)
            .is_err()
    );
    assert_eq!(head, std::fs::read(root.join("adapter-key/current-head"))?);
    assert_eq!(tip, rpc.call("getbestblockhash", &[], None)?);
    assert_eq!(pool, rpc.call("getrawmempool", &[], None)?);
    eprintln!("btc_confirmed_stage:engine_ack_before_fee_or_prepare_submit");
    let recovered = engine.execute(
        engine.version(),
        [92; 32],
        swap,
        Action::ClaimExternal,
        &reference,
        &mut boundary,
        &mut NoSigners,
    )?;
    assert_eq!(recovered.payload_digest, effect.payload_digest);
    assert_eq!(tip, rpc.call("getbestblockhash", &[], None)?);
    assert_eq!(pool, rpc.call("getrawmempool", &[], None)?);
    Ok(
        json!({"status":"PASS","scope":"actual-BTC-canonical-lost-ack; native-CEC-explicitly-mocked","cases":6}),
    )
}
