//! Reviewer-driven adapter-only crash regression. Native CEC is explicitly a
//! fixture and never prepares/submits; this cannot satisfy pair integration.
use cec_swap_base::{
    local_rpc::LocalRpc,
    pair::{LocalFault, PairAdapter},
    *,
};
use cec_swap_core::{
    Error as CoreError, Secret,
    adapter::*,
    engine::{BranchArtifacts, DisclosureState, LocalPolicy, SwapEngine},
    terms::*,
};
use serde::Deserialize;
use sha2::Digest;
use std::{
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    endpoint: std::net::SocketAddr,
    identity: Identity,
    signer: Address,
    directory: PathBuf,
    keyring: PathBuf,
    phase: String,
    prepared_digest_file: PathBuf,
    clock: u64,
}
struct NoNative {
    time: u64,
}
impl NativeCecLeg for NoNative {
    fn observe_native(
        &mut self,
        _: &Agreement,
    ) -> cec_swap_core::Result<(LegState, Cursor, u64, u64)> {
        Ok((
            LegState::Unfunded,
            Cursor {
                height: 0,
                block_hash: [1; 32],
                parent_hash: [0; 32],
                native_time: self.time,
                undo_digest: [0; 32],
            },
            self.time,
            self.time,
        ))
    }
    fn validate_native_artifacts(
        &mut self,
        _: &Agreement,
        claim: &[u8],
        refund: &[u8],
    ) -> cec_swap_core::Result<()> {
        if claim == [11] && refund == [12] {
            Ok(())
        } else {
            Err(CoreError::Adapter)
        }
    }
    fn validate_native_lock(&mut self, _: &Agreement, lock: &[u8]) -> cec_swap_core::Result<()> {
        if lock == [10] {
            Ok(())
        } else {
            Err(CoreError::Adapter)
        }
    }
    fn prepare_native(
        &mut self,
        _: &Agreement,
        _: Action,
        _: Hash,
        _: &SignerRef,
        _: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<PreparedEffect> {
        Err(CoreError::Adapter)
    }
    fn validate_native_effect(
        &mut self,
        _: &Agreement,
        _: &PreparedEffect,
    ) -> cec_swap_core::Result<()> {
        Err(CoreError::Adapter)
    }
    fn submit_native(
        &mut self,
        _: &PreparedEffect,
        _: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<cec_swap_core::adapter::Receipt> {
        Err(CoreError::Adapter)
    }
}
fn run() -> cec_swap_core::Result<()> {
    let input: Input = serde_json::from_reader(std::io::stdin()).map_err(|_| CoreError::Terms)?;
    let policy = FinalityPolicy {
        maximum_head_age: 60,
        maximum_ancestry: 8192,
        synthetic_local: true,
    };
    let now = input.clock;
    let network = ExternalNetwork::BaseUsdc {
        chain_id: 31337,
        token: input.identity.token,
        contract: input.identity.escrow,
        bytecode: input.identity.escrow_code_hash,
        template: code_hash(b"CEC-BASE-USDC-SWAP-V1"),
    };
    let a = Agreement {
        schema: 1,
        protocol: 1,
        cec_genesis: [1; 32],
        cec_network: [2; 32],
        cec_configuration: [3; 32],
        native_suite: 1,
        native_profile: [4; 32],
        external: network,
        cec_gross: 100,
        cec_min_receive: 99,
        external_gross: 1000000,
        external_min_receive: 1000000,
        fees: FeePolicy {
            cec_native_fee: 1,
            external_funding_max: 1_000_000_000_000_000_000,
            external_claim_max: 1_000_000_000_000_000_000,
            external_refund_max: 1_000_000_000_000_000_000,
            external_withdrawal_max: 0,
            cec_payer: Role::CecContributor,
            external_payer: Role::ExternalContributor,
        },
        cec_claim_destination: vec![1; 43],
        cec_refund_destination: vec![2; 43],
        external_claim_destination: [2; 20].to_vec(),
        external_refund_destination: input.signer.to_vec(),
        hashlock: hash_secret(&[0; 32]).map_err(|_| CoreError::Adapter)?,
        cec_expiry: now + 1000,
        cec_activation_cutoff: now + 10,
        cec_minimum_remaining: 900,
        cec_fee_policy: [5; 32],
        external_expiry: now + 300,
        quote_expiry: now + 250,
        confirmation_policy: policy.digest(31337),
        deadlines: DeadlinePolicy {
            cec_refund_earliest: now + 990,
            external_refund_earliest: now + 290,
            external_refund_latest: now + 310,
            external_resolution_budget: 30,
            secret_observation_budget: 10,
            cec_claim_budget: 30,
            cec_recovery_budget: 30,
            external_claim_budget: 30,
            safety_margin: 10,
            max_observation_age: 60,
            clock_uncertainty: 5,
            cec_clock_lag_max: 10,
            external_clock_lag_max: 10,
            latest_new_exposure: now + 245,
        },
        nonce: [3; 32],
        // Public Ed25519 fixture identities from the named public test seeds below.
        cec_identity: [
            138, 136, 227, 221, 116, 9, 241, 149, 253, 82, 219, 45, 60, 186, 93, 114, 202, 103, 9,
            191, 29, 148, 18, 27, 243, 116, 136, 1, 180, 15, 111, 92,
        ],
        external_identity: [
            129, 57, 119, 14, 168, 125, 23, 95, 86, 163, 84, 102, 195, 76, 126, 204, 203, 141, 138,
            145, 180, 238, 55, 162, 93, 246, 15, 91, 143, 201, 179, 148,
        ],
        adapter_version: 1,
    };
    a.validate()?;
    let terms = Terms {
        funder: input.signer,
        recipient: [2; 20],
        amount: 1000000,
        hashlock: a.hashlock,
        refund_at: a.external_expiry,
        nonce: a.nonce,
        offer: a.digest()?,
    };
    let signer = SignerRef {
        provider: "local-anvil-unlocked".into(),
        key_reference: format!("0x{}", hex::encode(input.signer)),
        scheme: SignerScheme::EvmTransaction,
    };
    let rpc = LocalRpc::new(input.endpoint).map_err(|_| CoreError::Adapter)?;
    let native = NoNative { time: now };
    let mut pair = if input.phase == "before-sign" {
        PairAdapter::create(
            native,
            rpc,
            input.identity,
            terms,
            signer.clone(),
            input.signer,
            1_000_000_000_000_000,
            &input.directory,
            &input.keyring,
            a.digest()?,
        )?
    } else {
        PairAdapter::open(
            native,
            rpc,
            input.identity,
            terms,
            signer.clone(),
            input.signer,
            1_000_000_000_000_000,
            &input.directory,
            &input.keyring,
        )?
    };
    let engine_directory = input.directory.with_extension("engine");
    let engine_keyring = input.keyring.with_extension("engine");
    let engine_policy = LocalPolicy {
        cec_genesis: a.cec_genesis,
        cec_network: a.cec_network,
        cec_configuration: a.cec_configuration,
        native_profile: a.native_profile,
        external: a.external.clone(),
    };
    let mut engine = if input.phase == "before-sign" {
        let mut engine = SwapEngine::create(&engine_directory, &engine_keyring, engine_policy)?;
        // Public disposable test seeds, unrelated to real/native identities.
        engine.accept(
            engine.version(),
            [42; 32],
            SignedAgreement::sign_from_private_bytes(a.clone(), &[1; 32], &[2; 32])?,
            Role::ExternalContributor,
            None,
            Secret::from_bytes([43; 32]),
            BranchArtifacts {
                claim: vec![11],
                refund: vec![12],
                lock: vec![10],
            },
            vec![signer.clone()],
            &mut pair,
        )?;
        engine
    } else {
        SwapEngine::open(&engine_directory, &engine_keyring, engine_policy)?
    };
    let intent = [41; 32];
    if input.phase == "before-sign" {
        pair.inject_fault(LocalFault::BeforeSign);
        match pair.prepare_fixture_funding(&a, intent, &signer) {
            Err(CoreError::Io) => {}
            Err(error) => return Err(error),
            Ok(_) => return Err(CoreError::State),
        }
        std::process::exit(88);
    }
    if input.phase == "after-signed" {
        pair.inject_fault(LocalFault::AfterSignedPersistence);
        match pair.prepare_fixture_funding(&a, intent, &signer) {
            Err(CoreError::Io) => {}
            Err(error) => return Err(error),
            Ok(_) => return Err(CoreError::State),
        }
        std::process::exit(88);
    }
    if input.phase == "pending" {
        let observed = pair.observe(&a)?;
        assert!(matches!(observed.external, LegState::FundingPending { .. }));
        let effect = pair.prepare_fixture_funding(&a, intent, &signer)?;
        assert!(pair.confirmed_effect(&a, &effect, &observed)?.is_none());
        if observed.public_disclosure.is_some() {
            let status = engine.reconcile(engine.version(), a.digest()?, &mut pair)?;
            assert_eq!(status.disclosure, DisclosureState::ObservedPublic);
        }
        println!(
            "{{\"status\":\"PASS\",\"assertion\":\"pre-send locator stays pending\",\"native_cec\":\"FIXTURE_ONLY\"}}"
        );
        return Ok(());
    }
    if input.phase == "confirmed-reorged" {
        let observed = pair.observe(&a)?;
        assert!(matches!(observed.external, LegState::Reorged { .. }));
        let effect = pair.prepare_fixture_funding(&a, intent, &signer)?;
        assert!(pair.confirmed_effect(&a, &effect, &observed)?.is_none());
        println!(
            "{{\"status\":\"PASS\",\"assertion\":\"original receipt recognition refuses canonical removal\",\"native_cec\":\"FIXTURE_ONLY\"}}"
        );
        return Ok(());
    }
    if input.phase.starts_with("public-") || input.phase == "identity-change" {
        let observed = pair.observe(&a)?;
        if input.phase == "identity-change" {
            assert!(matches!(observed.external, LegState::Attention));
        } else {
            let effect = pair.prepare_fixture_funding(&a, intent, &signer)?;
            let confirmed = pair
                .confirmed_effect(&a, &effect, &observed)?
                .ok_or(CoreError::Observation)?;
            assert_eq!(confirmed.payload_digest, effect.payload_digest);
            assert_eq!(confirmed.locator, code_hash(&effect.payload));
        }
        let disclosure = observed.public_disclosure.ok_or(CoreError::Observation)?;
        assert_eq!(disclosure.secret.hashlock(), a.hashlock);
        assert_eq!(
            disclosure.evidence_digest,
            <Hash>::from(sha2::Sha256::digest(&disclosure.transaction))
        );
        let status = engine.reconcile(engine.version(), a.digest()?, &mut pair)?;
        assert_eq!(status.disclosure, DisclosureState::ObservedPublic);
        assert!(status.secret_exposed);
        println!(
            "{{\"status\":\"PASS\",\"assertion\":\"independently fetched public claim evidence accepted by real SwapEngine reconcile\",\"native_cec\":\"FIXTURE_ONLY\"}}"
        );
        return Ok(());
    }
    let effect = pair.prepare_fixture_funding(&a, intent, &signer)?;
    if input.phase == "before-broadcast" {
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&input.prepared_digest_file)
            .map_err(|_| CoreError::Io)?;
        file.write_all(&effect.payload_digest)
            .map_err(|_| CoreError::Io)?;
        file.sync_all().map_err(|_| CoreError::Io)?;
        pair.inject_fault(LocalFault::BeforeBroadcast);
        assert!(matches!(
            pair.submit_fixture_funding(&effect),
            Err(CoreError::Io)
        ));
        std::process::exit(88);
    }
    if input.phase != "finish" {
        return Err(CoreError::Terms);
    }
    let mut original = vec![];
    std::fs::File::open(&input.prepared_digest_file)
        .map_err(|_| CoreError::Io)?
        .read_to_end(&mut original)
        .map_err(|_| CoreError::Io)?;
    assert_eq!(original, effect.payload_digest);
    let receipt = pair.submit_fixture_funding(&effect)?;
    let repeated = pair.submit_fixture_funding(&effect)?;
    assert_eq!(receipt.locator, repeated.locator);
    let observed = pair.observe(&a)?;
    assert!(matches!(observed.external, LegState::Funded(_)));
    let confirmed = pair
        .confirmed_effect(&a, &effect, &observed)?
        .ok_or(CoreError::Observation)?;
    assert_eq!(confirmed.payload_digest, effect.payload_digest);
    assert_eq!(confirmed.locator, receipt.locator);
    let mut corrupt = effect.clone();
    corrupt.payload[0] ^= 1;
    assert!(pair.confirmed_effect(&a, &corrupt, &observed).is_err());
    println!(
        "{{\"status\":\"PASS\",\"assertion\":\"exact signed payload survives three process crashes; original rebroadcast and duplicate settle one escrow\",\"native_cec\":\"FIXTURE_ONLY\",\"funding\":\"{}\"}}",
        hex::encode(receipt.locator)
    );
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1)
    }
}
