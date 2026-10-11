//! Named local coverage closure. Native CEC proof is explicitly synthetic.
//! No native preparation/submission or Circle/Base-finality evidence.
use cec_swap_base::{local_rpc::LocalRpc, pair::PairAdapter, *};
use cec_swap_core::{
    Error as CoreError, Secret,
    adapter::*,
    engine::{BranchArtifacts, DisclosureState, LocalPolicy, SwapEngine},
    terms::*,
};
use serde::Deserialize;
use sha2::Digest;
use std::path::PathBuf;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    endpoint: std::net::SocketAddr,
    identity: Identity,
    signer: Address,
    directory: PathBuf,
    keyring: PathBuf,
    phase: String,
    clock: u64,
    previous: Option<Hash>,
    new_fee: Option<u128>,
    expected_failures: Option<usize>,
}
struct NoNative {
    time: u64,
    funded: std::sync::Arc<std::sync::atomic::AtomicBool>,
}
impl NativeCecLeg for NoNative {
    fn observe_native(
        &mut self,
        a: &Agreement,
    ) -> cec_swap_core::Result<(LegState, Cursor, u64, u64)> {
        Ok((
            if self.funded.load(std::sync::atomic::Ordering::SeqCst) {
                LegState::Funded(FundedLeg {
                    agreement_digest: a.digest()?,
                    locator: vec![10],
                    assurance: Assurance::LocalDevelopment,
                    block_hash: [1; 32],
                    cec_branches: Some([
                        sha2::Sha256::digest([11]).into(),
                        sha2::Sha256::digest([12]).into(),
                    ]),
                })
            } else {
                LegState::Unfunded
            },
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
    let mut a = Agreement {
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
    if input.phase == "strict" {
        a.confirmation_policy = FinalityPolicy {
            synthetic_local: false,
            ..policy.clone()
        }
        .digest(31337);
    }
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
    let native_signer = SignerRef {
        provider: "explicit-native-observation-fixture".into(),
        key_reference: "NO_NATIVE_SUBMISSION".into(),
        scheme: SignerScheme::CecNative,
    };
    let rpc = LocalRpc::new(input.endpoint).map_err(|_| CoreError::Adapter)?;
    let creating = matches!(
        input.phase.as_str(),
        "start" | "strict" | "reserve-negative"
    );
    let funded = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(!creating));
    let native = NoNative {
        time: now,
        funded: funded.clone(),
    };
    let mut pair = if creating {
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
    // Even a matching caller-configured strict policy cannot turn LocalRpc's
    // latest-only transport into finalized assurance.
    if input.phase == "strict" {
        pair.finality_policy.synthetic_local = false;
    }
    let engine_directory = input.directory.with_extension("engine");
    let engine_keyring = input.keyring.with_extension("engine");
    let engine_policy = LocalPolicy {
        cec_genesis: a.cec_genesis,
        cec_network: a.cec_network,
        cec_configuration: a.cec_configuration,
        native_profile: a.native_profile,
        external: a.external.clone(),
    };
    let mut engine = if creating {
        let mut engine = SwapEngine::create(&engine_directory, &engine_keyring, engine_policy)?;
        // Public disposable test seeds, unrelated to real/native identities.
        let accepted = engine.accept(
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
            vec![signer.clone(), native_signer],
            &mut pair,
        );
        if input.phase == "strict" {
            assert!(matches!(accepted, Err(CoreError::Terms)));
            println!(
                "{}",
                serde_json::json!({"status":"PASS","assertion":"signed finalized policy rejected by actual latest-only PairAdapter before funding or exposure","native_cec":"FIXTURE_ONLY"})
            );
            return Ok(());
        }
        accepted?;
        funded.store(true, std::sync::atomic::Ordering::SeqCst);
        engine
    } else {
        SwapEngine::open(&engine_directory, &engine_keyring, engine_policy)?
    };
    struct LocalSigner;
    impl SignerProvider for LocalSigner {
        fn capabilities(&mut self, r: &SignerRef) -> cec_swap_core::Result<SignerCapabilities> {
            Ok(SignerCapabilities {
                reference: r.clone(),
                actions: if r.scheme == SignerScheme::CecNative {
                    vec![Action::ClaimCec]
                } else {
                    vec![Action::FundExternal, Action::RefundExternal]
                },
                max_fee: 1_000_000_000_000_000_000,
                available_fee_reserve: 1_000_000_000_000_000_000_000_000,
            })
        }
    }
    let swap = a.digest()?;
    let mut provider = LocalSigner;
    match input.phase.as_str() {
        "start" => {
            let receipt = engine.execute(
                engine.version(),
                [41; 32],
                swap,
                Action::FundExternal,
                &signer,
                &mut pair,
                &mut provider,
            )?;
            println!(
                "{}",
                serde_json::json!({"status":"PASS","payload_digest":receipt.payload_digest,"locator":receipt.locator,"native_cec":"FIXTURE_ONLY"})
            );
        }
        "replace" => {
            assert!(matches!(
                engine.replace(
                    engine.version(),
                    [45; 32],
                    swap,
                    input.previous.ok_or(CoreError::Terms)?,
                    a.fees.external_funding_max + 1,
                    &signer,
                    &mut pair,
                    &mut provider
                ),
                Err(CoreError::Fee)
            ));
            let receipt = engine.replace(
                engine.version(),
                [44; 32],
                swap,
                input.previous.ok_or(CoreError::Terms)?,
                input.new_fee.ok_or(CoreError::Terms)?,
                &signer,
                &mut pair,
                &mut provider,
            )?;
            println!(
                "{}",
                serde_json::json!({"status":"PASS","payload_digest":receipt.payload_digest,"locator":receipt.locator,"native_cec":"FIXTURE_ONLY"})
            );
        }
        "reserve-negative" => {
            pair.emergency_reserve = u128::MAX;
            assert!(
                engine
                    .execute(
                        engine.version(),
                        [41; 32],
                        swap,
                        Action::FundExternal,
                        &signer,
                        &mut pair,
                        &mut provider
                    )
                    .is_err()
            );
            println!(
                "{}",
                serde_json::json!({"status":"PASS","assertion":"actual ETH balance cannot cover emergency reserve; no signing or funding","native_cec":"FIXTURE_ONLY"})
            );
        }
        "observe" => {
            let status = engine.reconcile(engine.version(), swap, &mut pair)?;
            assert!(matches!(status.external, LegState::Funded(_)));
            let original = if let Some(previous) = input.previous {
                engine.replace(
                    engine.version(),
                    [44; 32],
                    swap,
                    previous,
                    input.new_fee.ok_or(CoreError::Terms)?,
                    &signer,
                    &mut pair,
                    &mut provider,
                )?
            } else {
                engine.execute(
                    engine.version(),
                    [41; 32],
                    swap,
                    Action::FundExternal,
                    &signer,
                    &mut pair,
                    &mut provider,
                )?
            };
            println!(
                "{}",
                serde_json::json!({"status":"PASS","payload_digest":original.payload_digest,"locator":original.locator,"native_cec":"FIXTURE_ONLY"})
            );
        }
        "public-pending" | "proxy-change" => {
            let status = engine.reconcile(engine.version(), swap, &mut pair)?;
            assert_eq!(status.disclosure, DisclosureState::ObservedPublic);
            assert!(status.secret_exposed);
            assert_eq!(status.next_action, Some(Action::ClaimCec));
            if input.phase == "proxy-change" {
                assert!(matches!(status.external, LegState::Attention));
            }
            println!(
                "{}",
                serde_json::json!({"status":"PASS","assertion":"actual proxy identity change retains public disclosure and protective CEC recovery hint","native_cec":"FIXTURE_ONLY"})
            );
        }
        "issuer-failure" | "issuer-clear" => {
            let status = engine.reconcile(engine.version(), swap, &mut pair)?;
            assert_eq!(status.disclosure, DisclosureState::ObservedPublic);
            assert!(status.secret_exposed);
            assert_eq!(status.next_action, Some(Action::ClaimCec));
            assert!(matches!(status.external, LegState::Funded(_)));
            assert_eq!(
                status.assumption_failures.len(),
                input.expected_failures.ok_or(CoreError::Terms)?
            );
            assert_eq!(
                status.reason,
                "EXTERNAL_ISSUER_RESTRICTION_ASSUMPTION_FAILURE"
            );
            println!(
                "{}",
                serde_json::json!({"status":"PASS","assertion":"operator assumption failure remains explicit; original funding and exposure retained","native_cec":"FIXTURE_ONLY"})
            );
        }
        _ => return Err(CoreError::Terms),
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1)
    }
}
