//! Deterministic fixtures exercise the actual durable engine, not a simulator.
use super::*;
use crate::public_policy::{
    tests::{credit, fixture, funded},
    *,
};
use std::{
    fs,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::PathBuf,
};
pub(crate) struct Dirs {
    pub(crate) role: PathBuf,
    pub(crate) journal: PathBuf,
    pub(crate) keys: PathBuf,
    pub(crate) budget_dir: PathBuf,
    pub(crate) budget_keys: PathBuf,
}
impl Dirs {
    pub(crate) fn new() -> Self {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.local/eth-public-policy-v1/core-tests")
            .join(hex::encode(Secret::generate().unwrap().hashlock()));
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let role = root.join("role");
        fs::create_dir(&role).unwrap();
        fs::set_permissions(&role, fs::Permissions::from_mode(0o700)).unwrap();
        Self {
            journal: role.join("engine"),
            keys: root.join("keys"),
            budget_dir: role.join("budget"),
            budget_keys: root.join("budget-keys"),
            role,
        }
    }
    pub(crate) fn budget(&self, a: &Agreement, role: Role) -> SharedRoleBudget {
        let address = if role == Role::CecContributor {
            a.external_claim_destination.as_slice().try_into().unwrap()
        } else {
            a.external_refund_destination.as_slice().try_into().unwrap()
        };
        let budget = SharedRoleBudget::create(
            &self.role,
            &self.budget_dir,
            &self.budget_keys,
            policy_digest(),
            Usage::default(),
            crate::public_store::RoleLease::acquire(CHAIN_ID, address).unwrap(),
            a.digest().unwrap(),
        )
        .unwrap();
        // Component-only encrypted native roots. These are real measured
        // physical files, but carry no genuine native protected-history claim.
        let native = self.role.join("mock-native-encrypted");
        let native_keys = self.role.join("mock-native-keyring");
        let journal = crate::store::EncryptedJournal::create(
            &native,
            &native_keys,
            b"CEC-PUBLIC-COMPONENT-MOCK-NATIVE-CENSUS-v1",
        )
        .unwrap();
        drop(journal);
        let roots = [
            crate::public_store::NativeCensusRoot {
                member: "mock-native-encrypted".into(),
                domain: crate::public_store::NativeCensusDomain::Native,
            },
            crate::public_store::NativeCensusRoot {
                member: "mock-native-keyring".into(),
                domain: crate::public_store::NativeCensusDomain::Metadata,
            },
        ];
        let measured =
            crate::public_store::measure_live_native_census(&self.role, &roots, 0).unwrap();
        assert!(measured.usage.native_bytes > 0);
        assert!(measured.usage.files > 0);
        let mut binding = b"CEC-MOCK-MEASURED-NATIVE-ROOTS-NOT-GENUINE-ADMISSION-v1".to_vec();
        binding.extend(a.digest().unwrap());
        budget
            .observe_live_native_census(measured.usage, hash(&binding), &roots, WriteClass::Routine)
            .unwrap();
        budget
    }
}
pub(crate) fn bind_fixture_accounts(d: &Dirs, a: &mut Agreement, o: &mut PublicObservation) {
    let h = hash(d.role.to_string_lossy().as_bytes());
    a.external_claim_destination = h[..20].to_vec();
    let h = hash(&h);
    a.external_refund_destination = h[..20].to_vec();
    o.agreement_digest = a.digest().unwrap();
}
pub(crate) struct Adapter {
    pub(crate) observation: PublicObservation,
    network: ExternalNetwork,
    pub(crate) disclosure: Option<PublicDisclosure>,
    pub(crate) fail_observe: bool,
    fail_submit: bool,
    fail_prepare: bool,
    pub(crate) prepared: usize,
    pub(crate) submitted: usize,
    seen_sequence: u64,
    seen_secret: bool,
    last_payload: Option<Hash>,
    failed: Option<Hash>,
    crash_stage: Option<&'static str>,
    canonical_receipt: Option<Receipt>,
}
impl Adapter {
    pub(crate) fn new(o: PublicObservation, a: &Agreement) -> Self {
        Self {
            observation: o,
            network: a.external.clone(),
            disclosure: None,
            fail_observe: false,
            fail_submit: false,
            fail_prepare: false,
            prepared: 0,
            submitted: 0,
            seen_sequence: 0,
            seen_secret: false,
            last_payload: None,
            failed: None,
            crash_stage: None,
            canonical_receipt: None,
        }
    }
}
impl ChainAdapter for Adapter {
    fn public_submission_audit(&self, _: Action) -> PublicSubmissionAudit {
        // Component fixture submits no external body. Counts below are dispatch
        // calls; real adapters must independently persist actual body attempts.
        PublicSubmissionAudit::ProtectedAdapterJournal
    }
    fn external_network(&self) -> ExternalNetwork {
        self.network.clone()
    }
    fn version(&self) -> u32 {
        1
    }
    fn observe(&mut self, _: &Agreement) -> Result<Observation> {
        panic!("public path must never use collapsed local clock")
    }
    fn collect_public_disclosure(&mut self, _: &Agreement) -> Result<Option<PublicDisclosure>> {
        Ok(self.disclosure.clone())
    }
    fn refresh_public_exposure_census(
        &mut self,
        a: &Agreement,
        budget: &SharedRoleBudget,
    ) -> Result<()> {
        // Test-only component adapter owns these encrypted mock roots. Physical
        // measurement is real; no protected native-history claim is inferred.
        let (root, _, _) = budget.paths()?;
        let (binding, roots, _) = budget.live_native_census()?.ok_or(Error::State)?;
        let (_, _, agreement, policy) = budget.identity()?;
        if agreement != a.digest()? || policy != policy_digest() {
            return Err(Error::Intent);
        }
        let measured = crate::public_store::measure_live_native_census(&root, &roots, 0)?;
        budget.observe_live_native_census(measured.usage, binding, &roots, WriteClass::Routine)
    }
    fn observe_public(&mut self, _: &Agreement) -> Result<PublicObservation> {
        if self.fail_observe {
            Err(Error::Adapter)
        } else {
            Ok(self.observation.clone())
        }
    }
    fn validate_artifacts(&mut self, _: &Agreement, _: &[u8], _: &[u8]) -> Result<()> {
        Ok(())
    }
    fn validate_lock(&mut self, _: &Agreement, _: &[u8]) -> Result<()> {
        Ok(())
    }
    fn prepare(
        &mut self,
        _: &Agreement,
        _: Action,
        _: Hash,
        _: &SignerRef,
        _: Option<&ExposurePermit<'_>>,
    ) -> Result<PreparedEffect> {
        panic!("local prepare")
    }
    fn validate_effect(&mut self, _: &Agreement, _: &PreparedEffect) -> Result<()> {
        Ok(())
    }
    fn submit(&mut self, _: &PreparedEffect, _: Option<&ExposurePermit<'_>>) -> Result<Receipt> {
        panic!("local submit")
    }
    fn prepare_with_public_permit(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        signer: &SignerRef,
        p: &PublicPermit<'_>,
    ) -> Result<PreparedEffect> {
        p.check()?;
        assert_eq!(p.intent(), intent);
        assert_eq!(p.action(), action);
        assert_eq!(p.agreement_digest(), a.digest()?);
        self.prepared += 1;
        self.seen_sequence = p.journal_sequence();
        self.seen_secret = p.secret().is_some();
        if self.crash_stage == Some("before_sign") {
            panic!("test-only crash before signer returns prepared bytes");
        }
        if self.fail_prepare {
            return Err(Error::Adapter);
        }
        let payload = vec![action.tag(), self.prepared as u8, 3];
        let digest = hash(&payload);
        self.last_payload = Some(digest);
        Ok(PreparedEffect {
            action,
            agreement_digest: a.digest()?,
            adapter_version: 1,
            payload,
            payload_digest: digest,
            signer: signer.clone(),
            fee: if matches!(action, Action::ClaimCec | Action::RefundCec) {
                0
            } else {
                1
            },
            replacement_of: None,
        })
    }
    fn submit_with_public_permit(
        &mut self,
        e: &PreparedEffect,
        p: &PublicPermit<'_>,
    ) -> Result<Receipt> {
        p.check()?;
        assert_eq!(e.action, p.action());
        assert_eq!(e.agreement_digest, p.agreement_digest());
        if self.crash_stage == Some("signed") {
            panic!("test-only crash after signed outbox persistence before body");
        }
        self.submitted += 1;
        if self.crash_stage == Some("broadcast") {
            panic!("test-only crash after body before acknowledgement");
        }
        if self.fail_submit {
            return Err(Error::Adapter);
        }
        let receipt = Receipt {
            locator: vec![e.action.tag() + 1],
            payload_digest: e.payload_digest,
        };
        if self.crash_stage == Some("receipt") {
            panic!("test-only crash after acknowledgement before engine receipt persistence");
        }
        Ok(receipt)
    }
    fn confirmed_public_effect(
        &mut self,
        _: &Agreement,
        e: &PreparedEffect,
        _: &PublicObservation,
    ) -> Result<Option<Receipt>> {
        Ok(self
            .canonical_receipt
            .as_ref()
            .filter(|r| r.payload_digest == e.payload_digest)
            .cloned())
    }
    fn canonically_failed_public_effect(
        &mut self,
        _: &Agreement,
        e: &PreparedEffect,
        _: &PublicObservation,
    ) -> Result<bool> {
        Ok(self.failed == Some(e.payload_digest))
    }
    fn retained_public_intent_nonce(&mut self, _: &Agreement, _: Hash) -> Result<u64> {
        Ok(0)
    }
    fn prepare_retained_public_intent(
        &mut self,
        a: &Agreement,
        intent: Hash,
        signer: &SignerRef,
        p: &PublicPermit<'_>,
    ) -> Result<PreparedEffect> {
        assert_eq!(p.authorization().purpose, PermitPurpose::NonceRetirement);
        self.prepare_with_public_permit(a, p.action(), intent, signer, p)
    }
    fn prepare_replacement_with_public_permit(
        &mut self,
        a: &Agreement,
        previous: &PreparedEffect,
        fee: u128,
        intent: Hash,
        signer: &SignerRef,
        p: &PublicPermit<'_>,
    ) -> Result<PreparedEffect> {
        let mut e = self.prepare_with_public_permit(a, previous.action, intent, signer, p)?;
        e.replacement_of = Some(previous.payload_digest);
        e.fee = fee;
        Ok(e)
    }
    fn retained_public_nonce(&mut self, _: &PreparedEffect) -> Result<u64> {
        Ok(0)
    }
}
pub(crate) struct Signers;
impl SignerProvider for Signers {
    fn capabilities(&mut self, s: &SignerRef) -> Result<SignerCapabilities> {
        Ok(SignerCapabilities {
            reference: s.clone(),
            actions: vec![
                Action::FundCec,
                Action::FundExternal,
                Action::ClaimCec,
                Action::ClaimExternal,
                Action::RefundCec,
                Action::RefundExternal,
                Action::WithdrawExternal {
                    destination: [9; 20],
                },
            ],
            max_fee: u128::MAX,
            available_fee_reserve: u128::MAX,
        })
    }
}
pub(crate) fn refs() -> Vec<SignerRef> {
    vec![
        SignerRef {
            provider: "native-test".into(),
            key_reference: "fixture-native".into(),
            scheme: SignerScheme::CecNative,
        },
        SignerRef {
            provider: "eth-test".into(),
            key_reference: "fixture-eth".into(),
            scheme: SignerScheme::EvmTransaction,
        },
    ]
}
pub(crate) fn accept(
    engine: &mut SwapEngine,
    a: Agreement,
    role: Role,
    adapter: &mut Adapter,
) -> Hash {
    let quote = SignedAgreement::sign_from_private_bytes(a, &[14; 32], &[15; 32]).unwrap();
    engine
        .accept(
            engine.version(),
            [1; 32],
            quote,
            role,
            if role == Role::CecContributor {
                Some(Secret::from_bytes([11; 32]))
            } else {
                None
            },
            Secret::from_bytes([30; 32]),
            BranchArtifacts {
                claim: b"claim".to_vec(),
                refund: b"refund".to_vec(),
                lock: b"lock".to_vec(),
            },
            refs(),
            adapter,
        )
        .unwrap()
}
pub(crate) fn set_funded(adapter: &mut Adapter, a: &Agreement) {
    let c = adapter.observation.cec_verified.as_mut().unwrap();
    c.state = funded(a, true, c.branches);
    let e = adapter.observation.eth.as_mut().unwrap();
    e.latest_state = funded(a, false, c.branches);
    e.finalized_state = e.latest_state.clone();
}
fn current_at(adapter: &mut Adapter, a: &Agreement, now: u64) {
    let (_, _, mut o) = fixture(now);
    o.agreement_digest = a.digest().unwrap();
    adapter.observation = o;
}

#[test]
fn public_engine_cec_only_refund_requires_complete_current_absence_and_spendability() {
    let (p, mut a, mut o) = fixture(1000);
    let d = Dirs::new();
    bind_fixture_accounts(&d, &mut a, &mut o);
    let b = d.budget(&a, Role::CecContributor);
    let mut engine =
        SwapEngine::create_public_fixture(&d.journal, &d.keys, p.clone(), b.clone()).unwrap();
    let mut adapter = Adapter::new(o, &a);
    let swap = accept(&mut engine, a.clone(), Role::CecContributor, &mut adapter);
    engine
        .execute(
            engine.version(),
            [70; 32],
            swap,
            Action::FundCec,
            &refs()[0],
            &mut adapter,
            &mut Signers,
        )
        .unwrap();
    current_at(&mut adapter, &a, a.cec_expiry - 1);
    let c = adapter.observation.cec_verified.as_mut().unwrap();
    c.state = funded(&a, true, c.branches);
    assert_eq!(
        engine
            .execute(
                engine.version(),
                [71; 32],
                swap,
                Action::RefundCec,
                &refs()[0],
                &mut adapter,
                &mut Signers
            )
            .err(),
        Some(Error::Deadline)
    );
    current_at(&mut adapter, &a, a.cec_expiry);
    let c = adapter.observation.cec_verified.as_mut().unwrap();
    c.state = funded(&a, true, c.branches);
    engine
        .execute(
            engine.version(),
            [71; 32],
            swap,
            Action::RefundCec,
            &refs()[0],
            &mut adapter,
            &mut Signers,
        )
        .unwrap();
    let c = adapter.observation.cec_verified.as_mut().unwrap();
    c.state = LegState::Refunded {
        locator: vec![71],
        assurance: Assurance::CanonicalFinalized,
    };
    engine
        .reconcile(engine.version(), swap, &mut adapter)
        .unwrap();
    assert_ne!(
        engine.status(swap).unwrap().workflow,
        Workflow::CecRefundedExternalUnfunded,
        "native terminal enum does not prove spendability"
    );
    adapter
        .observation
        .cec_verified
        .as_mut()
        .unwrap()
        .recipient_spendable = true;
    for kind in 0..6 {
        let mut absent = adapter.observation.clone();
        match kind {
            0 => absent.scan_coverage.complete = false,
            1 => absent.eth = None,
            2 => absent.eth.as_mut().unwrap().unresolved_obligations = 1,
            3 => absent.eth.as_mut().unwrap().observed_at = a.cec_expiry - 31,
            4 => absent.eth.as_mut().unwrap().finalized.native_time = a.external_expiry - 1,
            _ => absent.eth.as_mut().unwrap().coherent = false,
        }
        let saved = adapter.observation.clone();
        adapter.observation = absent;
        engine
            .reconcile(engine.version(), swap, &mut adapter)
            .unwrap();
        assert_ne!(
            engine.status(swap).unwrap().workflow,
            Workflow::CecRefundedExternalUnfunded,
            "absence kind {kind}"
        );
        adapter.observation = saved;
    }
    engine
        .reconcile(engine.version(), swap, &mut adapter)
        .unwrap();
    assert_eq!(
        engine.status(swap).unwrap().workflow,
        Workflow::CecRefundedExternalUnfunded
    );
    drop(engine);
    let restored = SwapEngine::open_public_fixture(&d.journal, &d.keys, p, b).unwrap();
    assert_eq!(
        restored.status(swap).unwrap().workflow,
        Workflow::CecRefundedExternalUnfunded
    );
}

#[test]
fn public_engine_retained_unsigned_eth_funding_intent_forbids_absence() {
    let (p, mut a, mut o) = fixture(1000);
    let d = Dirs::new();
    bind_fixture_accounts(&d, &mut a, &mut o);
    let b = d.budget(&a, Role::ExternalContributor);
    let mut engine =
        SwapEngine::create_public_fixture(&d.journal, &d.keys, p.clone(), b.clone()).unwrap();
    let mut adapter = Adapter::new(o, &a);
    let swap = accept(
        &mut engine,
        a.clone(),
        Role::ExternalContributor,
        &mut adapter,
    );
    let c = adapter.observation.cec_verified.as_mut().unwrap();
    c.state = funded(&a, true, c.branches);
    adapter.fail_prepare = true;
    assert!(
        engine
            .execute(
                engine.version(),
                [72; 32],
                swap,
                Action::FundExternal,
                &refs()[1],
                &mut adapter,
                &mut Signers
            )
            .is_err()
    );
    assert!(engine.public_operations(swap).unwrap().is_empty());
    assert!(engine.state.intents.contains_key(&[72; 32]));
    current_at(&mut adapter, &a, a.cec_expiry);
    let c = adapter.observation.cec_verified.as_mut().unwrap();
    c.state = LegState::Refunded {
        locator: vec![73],
        assurance: Assurance::CanonicalFinalized,
    };
    c.recipient_spendable = true;
    engine
        .reconcile(engine.version(), swap, &mut adapter)
        .unwrap();
    assert_ne!(
        engine.status(swap).unwrap().workflow,
        Workflow::CecRefundedExternalUnfunded
    );
    drop(engine);
    let restored = SwapEngine::open_public_fixture(&d.journal, &d.keys, p, b).unwrap();
    assert!(restored.state.intents.contains_key(&[72; 32]));
    assert_ne!(
        restored.status(swap).unwrap().workflow,
        Workflow::CecRefundedExternalUnfunded
    );
}

#[test]
fn public_engine_both_funded_refund_credit_requires_payment_for_both_roles() {
    for role in [Role::CecContributor, Role::ExternalContributor] {
        let (p, mut a, mut o) = fixture(1000);
        let d = Dirs::new();
        bind_fixture_accounts(&d, &mut a, &mut o);
        let b = d.budget(&a, role);
        let mut engine =
            SwapEngine::create_public_fixture(&d.journal, &d.keys, p.clone(), b.clone()).unwrap();
        let mut adapter = Adapter::new(o, &a);
        let swap = accept(&mut engine, a.clone(), role, &mut adapter);
        let (action, signer, expiry) = if role == Role::CecContributor {
            (Action::RefundCec, refs()[0].clone(), a.cec_expiry)
        } else {
            (Action::RefundExternal, refs()[1].clone(), a.external_expiry)
        };
        current_at(&mut adapter, &a, expiry - 1);
        set_funded(&mut adapter, &a);
        assert_eq!(
            engine
                .execute(
                    engine.version(),
                    [74; 32],
                    swap,
                    action,
                    &signer,
                    &mut adapter,
                    &mut Signers
                )
                .err(),
            Some(Error::Deadline)
        );
        current_at(&mut adapter, &a, expiry);
        set_funded(&mut adapter, &a);
        engine
            .execute(
                engine.version(),
                [74; 32],
                swap,
                action,
                &signer,
                &mut adapter,
                &mut Signers,
            )
            .unwrap();
        assert_ne!(
            engine.status(swap).unwrap().workflow,
            Workflow::Refunded,
            "refund ACK is not terminal"
        );
        current_at(&mut adapter, &a, a.cec_expiry);
        let c = adapter.observation.cec_verified.as_mut().unwrap();
        c.state = LegState::Refunded {
            locator: vec![74],
            assurance: Assurance::CanonicalFinalized,
        };
        c.recipient_spendable = true;
        let eth = adapter.observation.eth.as_mut().unwrap();
        eth.latest_state = credit(&a, false);
        eth.finalized_state = eth.latest_state.clone();
        engine
            .reconcile(engine.version(), swap, &mut adapter)
            .unwrap();
        assert_ne!(
            engine.status(swap).unwrap().workflow,
            Workflow::Refunded,
            "refund credit is unpaid"
        );
        if role == Role::ExternalContributor {
            engine
                .execute(
                    engine.version(),
                    [75; 32],
                    swap,
                    Action::WithdrawExternal {
                        destination: a.external_refund_destination.as_slice().try_into().unwrap(),
                    },
                    &refs()[1],
                    &mut adapter,
                    &mut Signers,
                )
                .unwrap();
            assert_ne!(
                engine.status(swap).unwrap().workflow,
                Workflow::Refunded,
                "withdrawal ACK is not payment"
            );
        }
        let eth = adapter.observation.eth.as_mut().unwrap();
        eth.latest_state = LegState::Refunded {
            locator: vec![75],
            assurance: Assurance::ProviderReportedFinalizedLocallyCrossChecked,
        };
        eth.finalized_state = eth.latest_state.clone();
        eth.canonical_payment = true;
        engine
            .reconcile(engine.version(), swap, &mut adapter)
            .unwrap();
        assert_eq!(engine.status(swap).unwrap().workflow, Workflow::Refunded);
        drop(engine);
        let restored = SwapEngine::open_public_fixture(&d.journal, &d.keys, p, b).unwrap();
        assert_eq!(restored.status(swap).unwrap().workflow, Workflow::Refunded);
    }
}

#[test]
fn public_engine_restart_at_sign_outbox_body_and_receipt_boundaries_both_roles() {
    for role in [Role::CecContributor, Role::ExternalContributor] {
        for stage in ["before_sign", "signed", "broadcast", "receipt"] {
            let (p, mut a, mut o) = fixture(1000);
            let d = Dirs::new();
            bind_fixture_accounts(&d, &mut a, &mut o);
            let b = d.budget(&a, role);
            let mut engine =
                SwapEngine::create_public_fixture(&d.journal, &d.keys, p.clone(), b.clone())
                    .unwrap();
            let mut adapter = Adapter::new(o, &a);
            let swap = accept(&mut engine, a.clone(), role, &mut adapter);
            set_funded(&mut adapter, &a);
            let (action, signer) = if role == Role::CecContributor {
                (Action::ClaimExternal, refs()[1].clone())
            } else {
                adapter.disclosure = Some(PublicDisclosure {
                    secret: Secret::from_bytes([11; 32]),
                    transaction: vec![40, 41],
                    evidence_digest: hash(&[40, 41]),
                });
                (Action::ClaimCec, refs()[0].clone())
            };
            adapter.crash_stage = Some(stage);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                engine.execute(
                    engine.version(),
                    [76; 32],
                    swap,
                    action,
                    &signer,
                    &mut adapter,
                    &mut Signers,
                )
            }));
            assert!(result.is_err(), "injected {stage} interruption");
            assert!(engine.state.intents.contains_key(&[76; 32]));
            let retained = engine.public_operations(swap).unwrap();
            assert_eq!(retained.len(), usize::from(stage != "before_sign"));
            if let Some(op) = retained.first() {
                assert!(!op.acknowledged);
                assert_eq!(Some(op.payload_digest), adapter.last_payload);
            }
            assert_eq!(
                adapter.submitted,
                usize::from(matches!(stage, "broadcast" | "receipt"))
            );
            let state_digest = engine.fixture_state_digest().unwrap();
            let trusted_head = engine.public_retained_head().unwrap();
            drop(engine);
            let mut engine = SwapEngine::open_public_fixture_trusted_head(
                &d.journal,
                &d.keys,
                p,
                b,
                trusted_head,
            )
            .unwrap();
            assert_eq!(engine.fixture_state_digest().unwrap(), state_digest);
            assert_eq!(
                engine.state.records[&swap]
                    .secret
                    .as_ref()
                    .unwrap()
                    .hashlock(),
                a.hashlock
            );
            assert_eq!(
                engine.state.records[&swap].disclosure,
                if role == Role::CecContributor {
                    DisclosureState::PossibleExposure
                } else {
                    DisclosureState::ObservedPublic
                }
            );
            adapter.crash_stage = None;
            // A newly available exact canonical receipt closes the retained
            // operation without re-signing or another body. It is separate
            // synthetic inclusion evidence, never inferred from the lost ACK.
            if stage == "receipt" {
                adapter.canonical_receipt = Some(Receipt {
                    locator: vec![action.tag() + 1],
                    payload_digest: retained[0].payload_digest,
                });
            }
            engine
                .execute(
                    engine.version(),
                    [76; 32],
                    swap,
                    action,
                    &signer,
                    &mut adapter,
                    &mut Signers,
                )
                .unwrap();
            assert_eq!(adapter.prepared, if stage == "before_sign" { 2 } else { 1 });
            let after = engine.public_operations(swap).unwrap();
            assert_eq!(after.len(), 1);
            assert_eq!(after[0].intent, [76; 32]);
            assert!(after[0].acknowledged);
            if let Some(old) = retained.first() {
                assert_eq!(after[0].payload_digest, old.payload_digest);
            }
            if stage == "receipt" {
                assert_eq!(
                    adapter.submitted, 1,
                    "canonical receipt must avoid rebroadcast"
                );
            }
            assert!(!matches!(
                engine.status(swap).unwrap().workflow,
                Workflow::Completed | Workflow::Refunded
            ));
        }
    }
}
#[test]
fn public_engine_disabled_shipped_entrypoints_and_mainnet() {
    let (p, mut a, mut o) = fixture(1000);
    let d = Dirs::new();
    bind_fixture_accounts(&d, &mut a, &mut o);
    let b = d.budget(&a, Role::CecContributor);
    assert!(matches!(
        SwapEngine::create_public(&d.journal, &d.keys, p.clone(), b.clone()),
        Err(Error::ProductionDisabled)
    ));
    assert!(matches!(
        SwapEngine::open_public(&d.journal, &d.keys, p.clone(), b),
        Err(Error::ProductionDisabled)
    ));
    let mut p = p;
    if let ExternalNetwork::EthereumEth { chain_id, .. } = &mut p.external {
        *chain_id = 1;
    }
    assert_eq!(p.validate(), Err(Error::Network));
    assert!(!d.journal.exists());
}
#[test]
fn public_engine_readonly_snapshot_codec_validates_before_normalizing() {
    let (p, mut a, mut o) = fixture(1000);
    let d = Dirs::new();
    bind_fixture_accounts(&d, &mut a, &mut o);
    let mut engine = SwapEngine::create_public_fixture(
        &d.journal,
        &d.keys,
        p.clone(),
        d.budget(&a, Role::CecContributor),
    )
    .unwrap();
    let mut adapter = Adapter::new(o, &a);
    accept(&mut engine, a, Role::CecContributor, &mut adapter);
    let original = encode(&engine.state).unwrap();
    let mut reordered: serde_json::Value = serde_json::from_slice(&original).unwrap();
    let input = serde_json::to_vec(&reordered).unwrap();
    let normalized = SwapEngine::canonicalize_public_recovery_state(&input, &p).unwrap();
    assert_eq!(normalized.as_slice(), original.as_slice());
    assert_eq!(hash(&normalized), hash(&original));
    // Normalization must never turn an unsigned or wrong-profile snapshot into
    // an admissible state, nor modify the retained source journal.
    let before = engine.version();
    reordered["records"][0][1]["quote"]["terms"]["nonce"][0] = serde_json::json!(99);
    let tampered = serde_json::to_vec(&reordered).unwrap();
    assert!(SwapEngine::canonicalize_public_recovery_state(&tampered, &p).is_err());
    assert_eq!(engine.version(), before);
    assert_eq!((adapter.prepared, adapter.submitted), (0, 0));
}
#[test]
fn public_engine_both_roles_actual_path_credit_then_payment() {
    for role in [Role::CecContributor, Role::ExternalContributor] {
        let (p, mut a, mut o) = fixture(1000);
        let d = Dirs::new();
        bind_fixture_accounts(&d, &mut a, &mut o);
        let b = d.budget(&a, role);
        let mut engine = SwapEngine::create_public_fixture(&d.journal, &d.keys, p, b).unwrap();
        let mut adapter = Adapter::new(o, &a);
        let swap = accept(&mut engine, a.clone(), role, &mut adapter);
        let signers = refs();
        if role == Role::CecContributor {
            engine
                .execute(
                    engine.version(),
                    [2; 32],
                    swap,
                    Action::FundCec,
                    &signers[0],
                    &mut adapter,
                    &mut Signers,
                )
                .unwrap();
        } else {
            let c = adapter.observation.cec_verified.as_mut().unwrap();
            c.state = funded(&a, true, c.branches);
            engine
                .execute(
                    engine.version(),
                    [2; 32],
                    swap,
                    Action::FundExternal,
                    &signers[1],
                    &mut adapter,
                    &mut Signers,
                )
                .unwrap();
        }
        set_funded(&mut adapter, &a);
        let action = if role == Role::CecContributor {
            Action::ClaimExternal
        } else {
            adapter.disclosure = Some(PublicDisclosure {
                secret: Secret::from_bytes([11; 32]),
                transaction: vec![40, 41],
                evidence_digest: hash(&[40, 41]),
            });
            Action::ClaimCec
        };
        let signer = if role == Role::CecContributor {
            &signers[1]
        } else {
            &signers[0]
        };
        engine
            .execute(
                engine.version(),
                [3; 32],
                swap,
                action,
                signer,
                &mut adapter,
                &mut Signers,
            )
            .unwrap();
        assert!(adapter.seen_sequence > 1);
        assert!(adapter.seen_secret);
        let e = adapter.observation.eth.as_mut().unwrap();
        e.latest_state = credit(&a, true);
        e.finalized_state = e.latest_state.clone();
        if let LegState::WithdrawalCredit { assurance, .. } = &mut e.finalized_state {
            *assurance = Assurance::ProviderReportedFinalizedLocallyCrossChecked;
        }
        engine
            .reconcile(engine.version(), swap, &mut adapter)
            .unwrap();
        assert_eq!(
            engine.status(swap).unwrap().workflow,
            Workflow::WithdrawalRequired
        );
        if role == Role::CecContributor {
            engine
                .execute(
                    engine.version(),
                    [4; 32],
                    swap,
                    Action::WithdrawExternal {
                        destination: a.external_claim_destination.as_slice().try_into().unwrap(),
                    },
                    &signers[1],
                    &mut adapter,
                    &mut Signers,
                )
                .unwrap();
            assert_eq!(
                engine.status(swap).unwrap().workflow,
                Workflow::WithdrawalRequired,
                "ACK is not payment"
            );
        }
        let c = adapter.observation.cec_verified.as_mut().unwrap();
        c.state = LegState::Claimed {
            locator: vec![1],
            assurance: Assurance::CanonicalFinalized,
        };
        c.recipient_spendable = true;
        let e = adapter.observation.eth.as_mut().unwrap();
        e.finalized_state = LegState::Claimed {
            locator: vec![2],
            assurance: Assurance::ProviderReportedFinalizedLocallyCrossChecked,
        };
        e.latest_state = e.finalized_state.clone();
        e.canonical_payment = true;
        let status = engine
            .reconcile(engine.version(), swap, &mut adapter)
            .unwrap();
        assert_eq!(status.workflow, Workflow::Completed);
        adapter.observation.eth = None;
        adapter.observation.cec_verified = None;
        let saved = engine
            .reconcile(engine.version(), swap, &mut adapter)
            .unwrap();
        assert_eq!(
            saved.workflow,
            Workflow::Completed,
            "saved finalized payment survives outage without a new assertion"
        );
        engine
            .reconcile(engine.version(), swap, &mut adapter)
            .unwrap();
        let EngineJournal::Public(j) = &engine.journal else {
            panic!()
        };
        assert!(j.usage().observation_records > 0);
        assert!(j.usage().snapshots > 0);
    }
}
#[test]
fn public_engine_disclosure_survives_failed_other_chain_and_restore() {
    let (p, mut a, mut o) = fixture(1000);
    let d = Dirs::new();
    bind_fixture_accounts(&d, &mut a, &mut o);
    let b = d.budget(&a, Role::ExternalContributor);
    let mut engine =
        SwapEngine::create_public_fixture(&d.journal, &d.keys, p.clone(), b.clone()).unwrap();
    let mut adapter = Adapter::new(o, &a);
    let swap = accept(&mut engine, a, Role::ExternalContributor, &mut adapter);
    adapter.disclosure = Some(PublicDisclosure {
        secret: Secret::from_bytes([11; 32]),
        transaction: vec![40, 41],
        evidence_digest: hash(&[40, 41]),
    });
    adapter.fail_observe = true;
    assert!(matches!(
        engine.reconcile(engine.version(), swap, &mut adapter),
        Err(Error::Adapter)
    ));
    assert_eq!(
        engine.status(swap).unwrap().disclosure,
        DisclosureState::ObservedPublic
    );
    let version = engine.version();
    drop(engine);
    let engine =
        SwapEngine::open_public_fixture(&d.journal, &d.keys, p.clone(), b.clone()).unwrap();
    assert_eq!(engine.version(), version);
    assert_eq!(
        engine.status(swap).unwrap().disclosure,
        DisclosureState::ObservedPublic
    );
    drop(engine);
    assert!(SwapEngine::validate_public_recovery(&d.journal, &d.keys, p, b).is_ok());
}
#[test]
fn public_engine_secret_intent_before_prepare_failure_then_exact_retry() {
    let (p, mut a, mut o) = fixture(1000);
    let d = Dirs::new();
    bind_fixture_accounts(&d, &mut a, &mut o);
    let b = d.budget(&a, Role::CecContributor);
    let mut engine =
        SwapEngine::create_public_fixture(&d.journal, &d.keys, p.clone(), b.clone()).unwrap();
    let mut adapter = Adapter::new(o, &a);
    let swap = accept(&mut engine, a.clone(), Role::CecContributor, &mut adapter);
    set_funded(&mut adapter, &a);
    adapter.fail_prepare = true;
    let signer = refs().remove(1);
    assert!(matches!(
        engine.execute(
            engine.version(),
            [3; 32],
            swap,
            Action::ClaimExternal,
            &signer,
            &mut adapter,
            &mut Signers
        ),
        Err(Error::Adapter)
    ));
    assert_eq!(
        engine.status(swap).unwrap().disclosure,
        DisclosureState::PossibleExposure
    );
    assert!(engine.state.intents.contains_key(&[3; 32]));
    let exposure_digest = engine.fixture_state_digest().unwrap();
    assert!(matches!(
        engine.cancel_unfunded(engine.version(), swap, &mut adapter),
        Err(Error::ProductionDisabled)
    ));
    assert_eq!(engine.fixture_state_digest().unwrap(), exposure_digest);
    let trusted_head = engine.public_retained_head().unwrap();
    drop(engine);
    let mut engine =
        SwapEngine::open_public_fixture_trusted_head(&d.journal, &d.keys, p, b, trusted_head)
            .unwrap();
    assert_eq!(engine.fixture_state_digest().unwrap(), exposure_digest);
    assert_eq!(
        engine.status(swap).unwrap().disclosure,
        DisclosureState::PossibleExposure
    );
    adapter.fail_prepare = false;
    engine
        .execute(
            0,
            [3; 32],
            swap,
            Action::ClaimExternal,
            &signer,
            &mut adapter,
            &mut Signers,
        )
        .unwrap();
    assert_eq!(engine.state.records[&swap].outbox.len(), 1);
    let digest = adapter.last_payload;
    adapter.fail_submit = true;
    assert!(matches!(
        engine.execute(
            0,
            [3; 32],
            swap,
            Action::ClaimExternal,
            &signer,
            &mut adapter,
            &mut Signers
        ),
        Err(Error::Adapter)
    ));
    assert_eq!(adapter.last_payload, digest);
    assert_eq!(engine.state.records[&swap].outbox.len(), 1);
}
#[test]
fn public_engine_scoped_cec_refund_when_eth_unavailable_at_equality() {
    let (p, mut a, mut o) = fixture(1000);
    let d = Dirs::new();
    bind_fixture_accounts(&d, &mut a, &mut o);
    let mut engine = SwapEngine::create_public_fixture(
        &d.journal,
        &d.keys,
        p,
        d.budget(&a, Role::CecContributor),
    )
    .unwrap();
    let mut adapter = Adapter::new(o, &a);
    let swap = accept(&mut engine, a.clone(), Role::CecContributor, &mut adapter);
    let (_, _, mut mature) = fixture(86400);
    mature.agreement_digest = a.digest().unwrap();
    mature.eth = None;
    mature.health.endpoint_quarantined = true;
    let c = mature.cec_verified.as_mut().unwrap();
    c.state = funded(&a, true, c.branches);
    adapter.observation = mature;
    engine
        .execute(
            engine.version(),
            [5; 32],
            swap,
            Action::RefundCec,
            &refs()[0],
            &mut adapter,
            &mut Signers,
        )
        .unwrap();
    assert_eq!(adapter.submitted, 1);
    assert_eq!(engine.status(swap).unwrap().external, LegState::Unknown);
}

#[test]
fn public_engine_one_fresh_attempt_only_after_current_canonical_failure() {
    let (p, mut a, mut o) = fixture(1000);
    let d = Dirs::new();
    bind_fixture_accounts(&d, &mut a, &mut o);
    let mut engine = SwapEngine::create_public_fixture(
        &d.journal,
        &d.keys,
        p,
        d.budget(&a, Role::CecContributor),
    )
    .unwrap();
    let mut adapter = Adapter::new(o, &a);
    let swap = accept(&mut engine, a.clone(), Role::CecContributor, &mut adapter);
    set_funded(&mut adapter, &a);
    let signer = refs().remove(1);
    engine
        .execute(
            engine.version(),
            [40; 32],
            swap,
            Action::ClaimExternal,
            &signer,
            &mut adapter,
            &mut Signers,
        )
        .unwrap();
    assert!(matches!(
        engine.execute(
            engine.version(),
            [41; 32],
            swap,
            Action::ClaimExternal,
            &signer,
            &mut adapter,
            &mut Signers
        ),
        Err(Error::Intent)
    ));
    adapter.failed = adapter.last_payload;
    engine
        .execute(
            engine.version(),
            [41; 32],
            swap,
            Action::ClaimExternal,
            &signer,
            &mut adapter,
            &mut Signers,
        )
        .unwrap();
    adapter.failed = adapter.last_payload;
    assert!(matches!(
        engine.execute(
            engine.version(),
            [42; 32],
            swap,
            Action::ClaimExternal,
            &signer,
            &mut adapter,
            &mut Signers
        ),
        Err(Error::Limit)
    ));
    assert_eq!(engine.public_operations(swap).unwrap().len(), 2);
}
#[test]
fn public_engine_retirement_unsigned_retained_plan_and_fee_only_replacement() {
    let (p, mut a, mut o) = fixture(1000);
    let d = Dirs::new();
    bind_fixture_accounts(&d, &mut a, &mut o);
    let mut engine = SwapEngine::create_public_fixture(
        &d.journal,
        &d.keys,
        p,
        d.budget(&a, Role::CecContributor),
    )
    .unwrap();
    let mut adapter = Adapter::new(o, &a);
    let swap = accept(&mut engine, a.clone(), Role::CecContributor, &mut adapter);
    set_funded(&mut adapter, &a);
    let signer = refs().remove(1);
    adapter.fail_prepare = true;
    assert!(
        engine
            .execute(
                engine.version(),
                [50; 32],
                swap,
                Action::ClaimExternal,
                &signer,
                &mut adapter,
                &mut Signers
            )
            .is_err()
    );
    assert!(engine.public_operations(swap).unwrap().is_empty());
    let (_, _, mut o) = fixture(43210);
    o.agreement_digest = a.digest().unwrap();
    o.cec_verified = None;
    let e = o.eth.as_mut().unwrap();
    e.latest_state = credit(&a, true);
    adapter.observation = o;
    adapter.fail_prepare = false;
    assert_eq!(
        engine
            .retire_public_nonce(engine.version(), [51; 32], swap, [50; 32], &mut adapter)
            .err(),
        Some(Error::State)
    );
    adapter.disclosure = Some(PublicDisclosure {
        secret: Secret::from_bytes([11; 32]),
        transaction: vec![40, 41],
        evidence_digest: hash(&[40, 41]),
    });
    engine
        .retire_public_nonce(engine.version(), [51; 32], swap, [50; 32], &mut adapter)
        .unwrap();
    let ops = engine.public_operations(swap).unwrap();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].action, Action::ClaimExternal);
    engine
        .replace_retired_public_nonce(engine.version(), [52; 32], swap, [50; 32], 2, &mut adapter)
        .unwrap();
    assert_eq!(engine.public_operations(swap).unwrap().len(), 2);
    assert_ne!(ops[0].payload_digest, adapter.last_payload.unwrap());
    assert!(
        !matches!(
            engine.status(swap).unwrap().workflow,
            Workflow::Completed | Workflow::Refunded
        ),
        "retirement ACK does not prove payment"
    );
}

#[test]
fn public_engine_projection_freezes_private_exposure_but_keeps_cec_recovery() {
    let (p, mut a, mut o) = fixture(1000);
    let d = Dirs::new();
    bind_fixture_accounts(&d, &mut a, &mut o);
    let b = d.budget(&a, Role::CecContributor);
    let mut engine =
        SwapEngine::create_public_fixture(&d.journal, &d.keys, p.clone(), b.clone()).unwrap();
    let mut adapter = Adapter::new(o, &a);
    let swap = accept(&mut engine, a.clone(), Role::CecContributor, &mut adapter);
    set_funded(&mut adapter, &a);
    engine
        .reconcile(engine.version(), swap, &mut adapter)
        .unwrap();
    let basis = engine.public_projection_basis(swap).unwrap();
    b.increase_forecast(Usage {
        observation_records: 65536,
        ..Usage::default()
    })
    .unwrap();
    let before = engine.version();
    assert_eq!(
        engine
            .execute(
                before,
                [60; 32],
                swap,
                Action::ClaimExternal,
                &refs()[1],
                &mut adapter,
                &mut Signers
            )
            .err(),
        Some(Error::Limit)
    );
    assert_eq!(engine.version(), before);
    assert_eq!(
        engine.state.records[&swap].disclosure,
        DisclosureState::Private
    );
    assert_eq!((adapter.prepared, adapter.submitted), (0, 0));
    // Authenticated conservative test-only precharge reaches the real routine
    // count partition; this is a quota fault fixture, not measured workload.
    let used = b.usage().unwrap().observation_records;
    b.test_pressure_observation_records(61440 - used).unwrap();
    let (_, _, mut current) = fixture(a.cec_expiry);
    current.agreement_digest = a.digest().unwrap();
    current.eth = None;
    let c = current.cec_verified.as_mut().unwrap();
    c.state = funded(&a, true, c.branches);
    adapter.observation = current;
    let before_poll = engine.version();
    engine
        .reconcile(engine.version(), swap, &mut adapter)
        .unwrap();
    assert_eq!(
        engine.version(),
        before_poll,
        "routine health poll coalesces"
    );
    assert_eq!(b.usage().unwrap().observation_records, 61440);
    assert!(
        !engine
            .public_observation(swap)
            .unwrap()
            .health
            .exposure_capacity
    );
    engine
        .execute(
            engine.version(),
            [61; 32],
            swap,
            Action::RefundCec,
            &refs()[0],
            &mut adapter,
            &mut Signers,
        )
        .unwrap();
    assert_eq!((adapter.prepared, adapter.submitted), (1, 1));
    drop(engine);
    let restored = SwapEngine::open_public_fixture(&d.journal, &d.keys, p, b).unwrap();
    assert_eq!(restored.public_projection_basis(swap).unwrap(), basis);
    assert_eq!(restored.public_operations(swap).unwrap().len(), 1);
    assert!(restored.public_observation(swap).unwrap().eth.is_none());
}

#[test]
fn public_engine_repeated_identical_recovery_ack_uses_deltas_and_preserves_audit() {
    let (p, mut a, mut o) = fixture(1000);
    let d = Dirs::new();
    bind_fixture_accounts(&d, &mut a, &mut o);
    let b = d.budget(&a, Role::CecContributor);
    let mut engine =
        SwapEngine::create_public_fixture(&d.journal, &d.keys, p.clone(), b.clone()).unwrap();
    let mut adapter = Adapter::new(o, &a);
    let swap = accept(&mut engine, a.clone(), Role::CecContributor, &mut adapter);
    let baseline = b.usage().unwrap();
    for n in 0..301 {
        current_at(&mut adapter, &a, a.cec_expiry + n);
        let c = adapter.observation.cec_verified.as_mut().unwrap();
        c.state = funded(&a, true, c.branches);
        engine
            .execute(
                engine.version(),
                [80; 32],
                swap,
                Action::RefundCec,
                &refs()[0],
                &mut adapter,
                &mut Signers,
            )
            .unwrap();
    }
    assert_eq!((adapter.prepared, adapter.submitted), (1, 301));
    let operations = engine.public_operations(swap).unwrap();
    assert_eq!(operations.len(), 1);
    assert_eq!(operations[0].intent, [80; 32]);
    let usage = b.usage().unwrap();
    assert_eq!(
        usage.snapshots - baseline.snapshots,
        3,
        "initial intent/outbox/ACK only"
    );
    assert_eq!(
        usage.observation_records - baseline.observation_records,
        600,
        "retain actual retry and identicalACK audit deltas"
    );
    assert!(!matches!(
        engine.status(swap).unwrap().workflow,
        Workflow::Refunded | Workflow::CecRefundedExternalUnfunded
    ));
    let digest = engine.fixture_state_digest().unwrap();
    drop(engine);
    let restored = SwapEngine::open_public_fixture(&d.journal, &d.keys, p, b).unwrap();
    assert_eq!(restored.fixture_state_digest().unwrap(), digest);
}

#[test]
fn public_engine_reopen_refuses_missing_signing_link_keyring_or_head() {
    for missing in ["signing_link", "keyring", "head"] {
        let (p, mut a, mut o) = fixture(1000);
        let d = Dirs::new();
        bind_fixture_accounts(&d, &mut a, &mut o);
        let b = d.budget(&a, Role::CecContributor);
        let mut engine =
            SwapEngine::create_public_fixture(&d.journal, &d.keys, p.clone(), b.clone()).unwrap();
        let mut adapter = Adapter::new(o, &a);
        let swap = accept(&mut engine, a.clone(), Role::CecContributor, &mut adapter);
        set_funded(&mut adapter, &a);
        adapter.fail_submit = true;
        assert!(
            engine
                .execute(
                    engine.version(),
                    [81; 32],
                    swap,
                    Action::ClaimExternal,
                    &refs()[1],
                    &mut adapter,
                    &mut Signers
                )
                .is_err()
        );
        assert_eq!(engine.public_operations(swap).unwrap().len(), 1);
        let digest = engine.fixture_state_digest().unwrap();
        let target = match missing {
            "signing_link" => {
                let EngineJournal::Public(j) = &engine.journal else {
                    panic!("public fixture")
                };
                d.journal.join(format!("{}.age", hex::encode(j.head())))
            }
            "keyring" => d.keys.join("identity.txt"),
            _ => d.keys.join("current-head"),
        };
        drop(engine);
        let retained = d.role.join(format!("retained-missing-{missing}"));
        fs::rename(&target, &retained).unwrap();
        assert!(
            SwapEngine::open_public_fixture(&d.journal, &d.keys, p.clone(), b.clone()).is_err(),
            "missing {missing} must refuse fullstream reopen"
        );
        // Restore original retained bytes; no signing history/key material is
        // rebuilt, deleted or substituted to make the positive control pass.
        fs::rename(&retained, &target).unwrap();
        let restored = SwapEngine::open_public_fixture(&d.journal, &d.keys, p, b).unwrap();
        assert_eq!(restored.fixture_state_digest().unwrap(), digest);
    }
}

#[test]
fn public_engine_raw_older_valid_backup_stays_diagnostic_until_trusted_latest_head() {
    let (p, mut a, mut o) = fixture(1000);
    let d = Dirs::new();
    bind_fixture_accounts(&d, &mut a, &mut o);
    let b = d.budget(&a, Role::CecContributor);
    let mut engine =
        SwapEngine::create_public_fixture(&d.journal, &d.keys, p.clone(), b.clone()).unwrap();
    let mut adapter = Adapter::new(o, &a);
    let swap = accept(&mut engine, a.clone(), Role::CecContributor, &mut adapter);
    assert!(engine.public_eth_signing_ready());
    // Independently retained original anchor BEFORE hidden signing. An older
    // valid authenticated head remains cryptographically coherent afterward.
    let old_head_bytes = fs::read(d.keys.join("current-head")).unwrap();
    let old_head = engine.public_retained_head().unwrap();
    set_funded(&mut adapter, &a);
    adapter.fail_submit = true;
    assert!(matches!(
        engine.execute(
            engine.version(),
            [82; 32],
            swap,
            Action::ClaimExternal,
            &refs()[1],
            &mut adapter,
            &mut Signers
        ),
        Err(Error::Adapter)
    ));
    assert_eq!(engine.public_operations(swap).unwrap().len(), 1);
    let trusted_latest_head = engine.public_retained_head().unwrap();
    let latest_head_bytes = fs::read(d.keys.join("current-head")).unwrap();
    let full_digest = engine.fixture_state_digest().unwrap();
    assert_ne!(trusted_latest_head, old_head);
    // A changed live anchor is detectable; a coherent old backup cannot prove
    // no hidden signatures merely from chain/pool equality.
    fs::write(d.keys.join("current-head"), &old_head_bytes).unwrap();
    assert!(matches!(engine.status(swap), Err(Error::Rollback)));
    drop(engine);
    let mut diagnostic =
        SwapEngine::open_public_fixture(&d.journal, &d.keys, p.clone(), b.clone()).unwrap();
    assert!(!diagnostic.public_eth_signing_ready());
    assert!(diagnostic.public_operations(swap).unwrap().is_empty());
    assert_eq!(diagnostic.public_retained_head().unwrap(), old_head);
    let before = (adapter.prepared, adapter.submitted);
    adapter.fail_submit = false;
    // Synthetic coherent current account/escrow facts are deliberately the same
    // as before. They cannot establish complete private signing history.
    for (action, signer) in [
        (Action::ClaimExternal, refs()[1].clone()),
        (Action::FundCec, refs()[0].clone()),
    ] {
        assert!(matches!(
            diagnostic.execute(
                diagnostic.version(),
                [83; 32],
                swap,
                action,
                &signer,
                &mut adapter,
                &mut Signers
            ),
            Err(Error::SigningHistory)
        ));
    }
    assert_eq!((adapter.prepared, adapter.submitted), before);
    drop(diagnostic);
    assert!(matches!(
        SwapEngine::open_public_fixture_trusted_head(
            &d.journal,
            &d.keys,
            p.clone(),
            b.clone(),
            trusted_latest_head
        ),
        Err(Error::Rollback)
    ));
    // Restore the exact original current anchor and complete retained history;
    // only the independent expected latest head grants the candidate resume.
    fs::write(d.keys.join("current-head"), &latest_head_bytes).unwrap();
    let mut resumed = SwapEngine::open_public_fixture_trusted_head(
        &d.journal,
        &d.keys,
        p,
        b,
        trusted_latest_head,
    )
    .unwrap();
    assert!(resumed.public_eth_signing_ready());
    assert_eq!(resumed.fixture_state_digest().unwrap(), full_digest);
    resumed
        .execute(
            resumed.version(),
            [82; 32],
            swap,
            Action::ClaimExternal,
            &refs()[1],
            &mut adapter,
            &mut Signers,
        )
        .unwrap();
    assert_eq!(
        adapter.prepared, before.0,
        "resume reuses exact retained signed outbox"
    );
    assert_eq!(adapter.submitted, before.1 + 1);
}

#[test]
fn public_engine_diagnostic_raw_restore_keeps_independent_cec_protection() {
    let (p, mut a, mut o) = fixture(1000);
    let d = Dirs::new();
    bind_fixture_accounts(&d, &mut a, &mut o);
    let b = d.budget(&a, Role::CecContributor);
    let mut engine =
        SwapEngine::create_public_fixture(&d.journal, &d.keys, p.clone(), b.clone()).unwrap();
    let mut adapter = Adapter::new(o, &a);
    let swap = accept(&mut engine, a.clone(), Role::CecContributor, &mut adapter);
    drop(engine);
    let mut diagnostic = SwapEngine::open_public_fixture(&d.journal, &d.keys, p, b).unwrap();
    assert!(!diagnostic.public_eth_signing_ready());
    current_at(&mut adapter, &a, a.cec_expiry);
    adapter.observation.eth = None;
    let c = adapter.observation.cec_verified.as_mut().unwrap();
    c.state = funded(&a, true, c.branches);
    diagnostic
        .execute(
            diagnostic.version(),
            [84; 32],
            swap,
            Action::RefundCec,
            &refs()[0],
            &mut adapter,
            &mut Signers,
        )
        .unwrap();
    assert_eq!((adapter.prepared, adapter.submitted), (1, 1));
    assert!(!diagnostic.public_eth_signing_ready());
    assert!(!matches!(
        diagnostic.status(swap).unwrap().workflow,
        Workflow::Refunded
    ));
}

#[test]
fn public_engine_known_ack_pressure_polls_preserve_essential_recovery_capacity() {
    let (p, mut a, mut o) = fixture(1000);
    let d = Dirs::new();
    bind_fixture_accounts(&d, &mut a, &mut o);
    let b = d.budget(&a, Role::CecContributor);
    let mut engine = SwapEngine::create_public_fixture(&d.journal, &d.keys, p, b.clone()).unwrap();
    let mut adapter = Adapter::new(o, &a);
    let swap = accept(&mut engine, a.clone(), Role::CecContributor, &mut adapter);
    current_at(&mut adapter, &a, a.cec_expiry);
    let c = adapter.observation.cec_verified.as_mut().unwrap();
    c.state = funded(&a, true, c.branches);
    engine
        .execute(
            engine.version(),
            [85; 32],
            swap,
            Action::RefundCec,
            &refs()[0],
            &mut adapter,
            &mut Signers,
        )
        .unwrap();
    let original_payload = engine.public_operations(swap).unwrap()[0].payload_digest;
    b.test_pressure_observation_records(61440).unwrap();
    let before = b.usage().unwrap();
    for n in 1..=301 {
        current_at(&mut adapter, &a, a.cec_expiry + n);
        let c = adapter.observation.cec_verified.as_mut().unwrap();
        c.state = funded(&a, true, c.branches);
        engine
            .execute(
                engine.version(),
                [85; 32],
                swap,
                Action::RefundCec,
                &refs()[0],
                &mut adapter,
                &mut Signers,
            )
            .unwrap();
    }
    assert_eq!(
        b.usage().unwrap(),
        before,
        "unchanged known ACK/current polls coalesce, never spend reserved records or bytes"
    );
    assert_eq!(adapter.prepared, 1);
    assert_eq!(
        adapter.submitted, 302,
        "synthetic dispatch calls, zero external body writes"
    );
    assert_eq!(
        engine.public_operations(swap).unwrap()[0].payload_digest,
        original_payload
    );
    // Current canonical failure permits exactly one new protective attempt.
    // Its intent/signing outbox/new ACK remain strictly durable in the reserve.
    adapter.failed = Some(original_payload);
    engine
        .execute(
            engine.version(),
            [86; 32],
            swap,
            Action::RefundCec,
            &refs()[0],
            &mut adapter,
            &mut Signers,
        )
        .unwrap();
    let after = b.usage().unwrap();
    assert!(after.snapshots > before.snapshots);
    assert_eq!(after.observation_records, before.observation_records);
    assert_eq!(adapter.prepared, 2);
    assert_eq!(engine.public_operations(swap).unwrap().len(), 2);
    assert!(!matches!(
        engine.status(swap).unwrap().workflow,
        Workflow::Refunded
    ));
}

#[test]
fn public_engine_post_mint_native_growth_refreshes_original_forecast_before_exposure() {
    for midpoint_clock in [false, true] {
        let (p, mut a, mut o) = fixture(1000);
        let d = Dirs::new();
        bind_fixture_accounts(&d, &mut a, &mut o);
        let b = d.budget(&a, Role::CecContributor);
        let mut engine =
            SwapEngine::create_public_fixture(&d.journal, &d.keys, p, b.clone()).unwrap();
        let mut adapter = Adapter::new(o, &a);
        let swap = accept(&mut engine, a.clone(), Role::CecContributor, &mut adapter);
        set_funded(&mut adapter, &a);
        adapter.fail_prepare = true;
        assert!(matches!(
            engine.execute(
                engine.version(),
                [87; 32],
                swap,
                Action::ClaimExternal,
                &refs()[1],
                &mut adapter,
                &mut Signers
            ),
            Err(Error::Adapter)
        ));
        let record = engine.state.records[&swap].clone();
        let mut permit = engine
            .public_permit(&record, [87; 32], Action::ClaimExternal)
            .unwrap();
        let basis = permit.projection;
        let (root, _, _) = b.paths().unwrap();
        let (binding, roots, _) = b.live_native_census().unwrap().unwrap();
        // Sparse local component file: measure its real logical length, matching
        // the conservative live census byte counter. No protected native proof.
        let growth = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("mock-native-encrypted/measured-growth"))
            .unwrap();
        growth
            .set_len(if midpoint_clock {
                3 * 1024 * 1024 * 1024
            } else {
                64 * 1024
            })
            .unwrap();
        growth.sync_all().unwrap();
        let measured = crate::public_store::measure_live_native_census(&root, &roots, 0).unwrap();
        b.observe_live_native_census(measured.usage, binding, &roots, WriteClass::Routine)
            .unwrap();
        assert!(
            b.exposure_capacity().unwrap(),
            "current native growth fits; oldforecast alone misses future growth"
        );
        let now = if midpoint_clock {
            basis.1 + (basis.2 - basis.1) / 2
        } else {
            basis.1 + 1
        };
        permit.test_clock = Some(now);
        assert!(matches!(permit.check(), Err(Error::Limit)));
        assert_eq!(
            permit.projection, basis,
            "immutable accepted basis/horizon never reset"
        );
        assert!(b.forecast().unwrap().native_bytes >= 6 * 1024 * 1024 * 1024);
        assert!(!b.exposure_capacity().unwrap());
        if midpoint_clock {
            assert!(
                matches!(
                    permit.check_at(now, permit.action(), swap, permit.intent()),
                    Err(Error::Deadline)
                ),
                "mid-horizon clock is independently too late for private exposure"
            );
        } else {
            permit
                .check_at(now, permit.action(), swap, permit.intent())
                .unwrap();
        }
        assert_eq!(adapter.submitted, 0);
    }
}
