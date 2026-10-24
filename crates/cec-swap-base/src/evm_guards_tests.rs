use super::*;
use cec_swap_core::{
    adapter::*,
    engine::{BranchArtifacts, LocalPolicy, SwapEngine},
    terms::{Agreement, DeadlinePolicy, ExternalNetwork, FeePolicy, Role, SignedAgreement},
};
use serde_json::json;
use std::{
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn directory() -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local/efficiency-phase2/evm-guards")
        .join(format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    root
}

struct Probe {
    action: Action,
    enabled: bool,
    delay: bool,
    stale: bool,
    calls: usize,
}
impl ChainAdapter for Probe {
    fn external_network(&self) -> ExternalNetwork {
        network()
    }
    fn version(&self) -> u32 {
        1
    }
    fn observe(&mut self, a: &Agreement) -> Result<Observation> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cursor = Cursor {
            height: 1,
            block_hash: [1; 32],
            parent_hash: [0; 32],
            native_time: now,
            undo_digest: [1; 32],
        };
        let funded = |cec| {
            LegState::Funded(FundedLeg {
                agreement_digest: a.digest().unwrap(),
                locator: vec![9],
                assurance: Assurance::CanonicalFinalized,
                block_hash: [1; 32],
                cec_branches: if cec { Some(branches().hashes()) } else { None },
            })
        };
        Ok(Observation {
            assumption_failures: vec![],
            agreement_digest: a.digest()?,
            cec: if self.enabled && self.action != Action::FundCec {
                funded(true)
            } else {
                LegState::Unfunded
            },
            external: if self.enabled && self.action == Action::ClaimExternal {
                funded(false)
            } else {
                LegState::Unfunded
            },
            cec_cursor: cursor.clone(),
            external_cursor: cursor,
            common_now_latest: now,
            observed_at: now,
            public_disclosure: None,
        })
    }
    fn validate_artifacts(&mut self, _: &Agreement, _: &[u8], _: &[u8]) -> Result<()> {
        Ok(())
    }
    fn validate_lock(&mut self, _: &Agreement, _: &[u8]) -> Result<()> {
        Ok(())
    }
    fn validate_effect(&mut self, _: &Agreement, _: &PreparedEffect) -> Result<()> {
        unreachable!()
    }
    fn submit(&mut self, _: &PreparedEffect, _: Option<&ExposurePermit<'_>>) -> Result<Receipt> {
        unreachable!()
    }
    fn prepare_with_funding_guard(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        _: &SignerRef,
        p: &FundingPermit,
    ) -> Result<PreparedEffect> {
        self.calls += 1;
        assert_eq!(p.action(), action);
        assert_eq!(
            funding_guard(Action::RefundExternal, intent, a.digest()?, None),
            Ok(())
        );
        assert_eq!(
            funding_guard(Action::FundExternal, intent, a.digest()?, None),
            Err(Error::State)
        );
        if action == Action::FundCec {
            assert_eq!(
                funding_guard(Action::FundExternal, intent, a.digest()?, Some(p)),
                Err(Error::Terms)
            );
        } else {
            assert_eq!(funding_guard(action, intent, a.digest()?, Some(p)), Ok(()));
            assert!(funding_body_allowed(action, Some(p)));
            for (intent, agreement) in [([99; 32], a.digest()?), (intent, [99; 32])] {
                assert_eq!(
                    funding_guard(action, intent, agreement, Some(p)),
                    Err(Error::Terms)
                );
            }
            if self.delay {
                std::thread::sleep(Duration::from_millis(3500));
                assert_eq!(
                    funding_guard(action, intent, a.digest()?, Some(p)),
                    Err(if self.stale {
                        Error::Stale
                    } else {
                        Error::Deadline
                    })
                );
                assert!(!funding_body_allowed(action, Some(p)));
                assert_eq!(
                    funding_guard(action, [99; 32], a.digest()?, Some(p)),
                    Err(Error::Terms)
                );
            }
        }
        Err(Error::Adapter) // Stop before any external effect; actual engine intent is retained.
    }
    fn prepare(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        _: &SignerRef,
        p: Option<&ExposurePermit<'_>>,
    ) -> Result<PreparedEffect> {
        self.calls += 1;
        assert_eq!(action, Action::ClaimExternal);
        assert_eq!(
            disclosure_guard(
                Action::RefundExternal,
                intent,
                a.digest()?,
                a.hashlock,
                None
            ),
            Ok(())
        );
        assert_eq!(
            disclosure_guard(action, intent, a.digest()?, a.hashlock, None),
            Err(Error::State)
        );
        assert_eq!(
            disclosure_guard(action, intent, a.digest()?, a.hashlock, p),
            Ok(())
        );
        assert!(disclosure_body_allowed(action, p));
        for (intent, agreement, hashlock) in [
            ([99; 32], a.digest()?, a.hashlock),
            (intent, [99; 32], a.hashlock),
            (intent, a.digest()?, [99; 32]),
        ] {
            assert_eq!(
                disclosure_guard(action, intent, agreement, hashlock, p),
                Err(Error::Terms)
            );
        }
        if self.delay {
            std::thread::sleep(Duration::from_millis(3500));
            assert_eq!(
                disclosure_guard(action, intent, a.digest()?, a.hashlock, p),
                Err(Error::Deadline)
            );
            assert!(!disclosure_body_allowed(action, p));
            assert_eq!(
                disclosure_guard(action, [99; 32], a.digest()?, [99; 32], p),
                Err(Error::Terms)
            );
        }
        Err(Error::Adapter)
    }
}

#[test]
fn opaque_engine_permits_preserve_binding_time_and_error_order() {
    for (action, stale) in [
        (Action::FundCec, false),
        (Action::FundExternal, false),
        (Action::ClaimExternal, false),
        (Action::FundExternal, true),
    ] {
        let root = directory();
        let mut terms = quote().terms;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        if stale {
            terms.deadlines.max_observation_age = 4;
        } else if action != Action::FundCec {
            terms.deadlines.latest_new_exposure = now + 4;
        }
        let signed = SignedAgreement::sign_from_private_bytes(terms, &[1; 32], &[2; 32]).unwrap();
        let mut engine =
            SwapEngine::create(&root.join("journal"), &root.join("keyring"), policy()).unwrap();
        let mut probe = Probe {
            action,
            enabled: false,
            delay: true,
            stale,
            calls: 0,
        };
        let role = if action == Action::FundExternal {
            Role::ExternalContributor
        } else {
            Role::CecContributor
        };
        let secret = if role == Role::CecContributor {
            Some(Secret::from_bytes([7; 32]))
        } else {
            None
        };
        let external = signer(SignerScheme::BitcoinP2wshV1);
        let native = signer(SignerScheme::CecNative);
        let id = engine
            .accept(
                engine.version(),
                [10; 32],
                signed,
                role,
                secret,
                Secret::from_bytes([8; 32]),
                branches(),
                vec![external.clone(), native.clone()],
                &mut probe,
            )
            .unwrap();
        probe.enabled = true;
        let selected = if action == Action::FundCec {
            &native
        } else {
            &external
        };
        assert_eq!(
            engine
                .execute(
                    engine.version(),
                    [11; 32],
                    id,
                    action,
                    selected,
                    &mut probe,
                    &mut Signers
                )
                .unwrap_err(),
            Error::Adapter,
            "action={action:?} stale={stale} callback_calls={}",
            probe.calls
        );
        assert_eq!(probe.calls, 1);
    }
}

#[test]
fn claim_recognition_preserves_exact_evidence_and_rejections() {
    let escrow = [0xab; 20];
    let prefix = crate::calldata("claim(bytes32,bytes32)", &[[2; 32]]);
    let secret = [7; 32];
    let lock = hash_secret(&secret).unwrap();
    let input = [prefix.clone(), secret.to_vec()].concat();
    let valid = json!({"to":format!("0x{}",hex::encode_upper(escrow)),"input":format!("0x{}",hex::encode(&input))});
    let disclosure = recognize_claim(&valid, escrow, &prefix, lock)
        .unwrap()
        .unwrap();
    assert_eq!(disclosure.secret.as_bytes(), &secret);
    assert_eq!(disclosure.transaction, input);
    assert_eq!(
        disclosure.evidence_digest,
        <Hash>::from(Sha256::digest(&input))
    );
    for transaction in [
        json!({}),
        json!({"to":"0x00","input":"malformed"}),
        json!({"to":null,"input":"malformed"}),
    ] {
        assert!(
            recognize_claim(&transaction, escrow, &prefix, lock)
                .unwrap()
                .is_none()
        );
    }
    for bad in [json!(null), json!("zz"), json!("0xzz"), json!("0X01")] {
        let mut transaction = valid.clone();
        transaction["input"] = bad;
        assert!(matches!(
            recognize_claim(&transaction, escrow, &prefix, lock),
            Err(Error::Adapter)
        ));
    }
    for offset in [0, 4, 36] {
        let mut changed = input.clone();
        changed[offset] ^= 1;
        let mut transaction = valid.clone();
        transaction["input"] = json!(format!("0x{}", hex::encode(changed)));
        assert!(
            recognize_claim(&transaction, escrow, &prefix, lock)
                .unwrap()
                .is_none()
        );
    }
    for length in [0, 36, 67, 69] {
        let mut transaction = valid.clone();
        transaction["input"] = json!(format!("0x{}", hex::encode(vec![0; length])));
        assert!(
            recognize_claim(&transaction, escrow, &prefix, lock)
                .unwrap()
                .is_none()
        );
    }
    assert!(!funding_body_allowed(Action::FundExternal, None));
    assert!(!disclosure_body_allowed(Action::ClaimExternal, None));
    assert!(funding_body_allowed(Action::ClaimExternal, None));
    assert!(disclosure_body_allowed(Action::FundExternal, None));
}

fn network() -> ExternalNetwork {
    ExternalNetwork::Bitcoin {
        genesis: hex::decode("06226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f")
            .unwrap()
            .try_into()
            .unwrap(),
        script_template: [4; 32],
    }
}
fn epoch() -> u64 {
    thread_local! {
        static EPOCH: std::cell::OnceCell<u64> = const { std::cell::OnceCell::new() };
    }
    EPOCH.with(|epoch| {
        *epoch.get_or_init(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                - 10
        })
    })
}
fn quote() -> SignedAgreement {
    let terms = Agreement {
        schema: 1,
        protocol: 1,
        cec_genesis: [1; 32],
        cec_network: [2; 32],
        cec_configuration: [3; 32],
        native_suite: 1,
        native_profile: [4; 32],
        external: network(),
        cec_gross: 100,
        cec_min_receive: 99,
        external_gross: 1000,
        external_min_receive: 900,
        fees: FeePolicy {
            cec_native_fee: 1,
            external_funding_max: 10,
            external_claim_max: 10,
            external_refund_max: 10,
            external_withdrawal_max: 0,
            cec_payer: Role::CecContributor,
            external_payer: Role::ExternalContributor,
        },
        cec_claim_destination: vec![1; 43],
        cec_refund_destination: vec![2; 43],
        external_claim_destination: vec![3; 22],
        external_refund_destination: vec![4; 22],
        hashlock: Secret::from_bytes([7; 32]).hashlock(),
        cec_expiry: epoch() + 500,
        cec_activation_cutoff: epoch() + 100,
        cec_minimum_remaining: 200,
        cec_fee_policy: [5; 32],
        external_expiry: epoch() + 200,
        quote_expiry: epoch() + 100,
        confirmation_policy: [5; 32],
        deadlines: DeadlinePolicy {
            cec_refund_earliest: epoch() + 498,
            external_refund_earliest: epoch() + 199,
            external_refund_latest: epoch() + 231,
            external_resolution_budget: 30,
            secret_observation_budget: 10,
            cec_claim_budget: 20,
            cec_recovery_budget: 20,
            external_claim_budget: 10,
            safety_margin: 5,
            max_observation_age: 10,
            cec_clock_lag_max: 60,
            external_clock_lag_max: 30,
            clock_uncertainty: 1,
            latest_new_exposure: epoch() + 180,
        },
        nonce: [6; 32],
        cec_identity: hex::decode(
            "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",
        )
        .unwrap()
        .try_into()
        .unwrap(),
        external_identity: hex::decode(
            "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394",
        )
        .unwrap()
        .try_into()
        .unwrap(),
        adapter_version: 1,
    };
    SignedAgreement::sign_from_private_bytes(terms, &[1; 32], &[2; 32]).unwrap()
}
fn policy() -> LocalPolicy {
    LocalPolicy {
        cec_genesis: [1; 32],
        cec_network: [2; 32],
        cec_configuration: [3; 32],
        native_profile: [4; 32],
        external: network(),
    }
}
fn branches() -> BranchArtifacts {
    BranchArtifacts {
        claim: vec![1; 32],
        refund: vec![2; 32],
        lock: vec![3; 96],
    }
}
fn signer(scheme: SignerScheme) -> SignerRef {
    SignerRef {
        provider: "disposable-test".into(),
        key_reference: "public-reference".into(),
        scheme,
    }
}
struct Signers;
impl SignerProvider for Signers {
    fn capabilities(&mut self, s: &SignerRef) -> Result<SignerCapabilities> {
        Ok(SignerCapabilities {
            reference: s.clone(),
            actions: vec![
                Action::FundCec,
                Action::FundExternal,
                Action::ClaimExternal,
                Action::ClaimCec,
                Action::RefundCec,
                Action::RefundExternal,
                Action::WithdrawExternal {
                    destination: [3; 20],
                },
            ],
            max_fee: 100,
            available_fee_reserve: 100,
        })
    }
}
