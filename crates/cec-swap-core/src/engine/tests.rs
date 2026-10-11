use super::*;
use ed25519_dalek::SigningKey;
use std::{fs, os::unix::process::ExitStatusExt, path::PathBuf, process::Command};

struct Fixture {
    root: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "cec-swap-core-test-{}-{}",
            std::process::id(),
            hex::encode(Secret::generate().unwrap().as_bytes())
        ));
        fs::create_dir(&root).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        Self { root }
    }
    fn dirs(&self) -> (PathBuf, PathBuf) {
        (self.root.join("journal"), self.root.join("keyring"))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            fs::remove_dir_all(&self.root).unwrap();
        }
    }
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
            if let Ok(value) = std::env::var("CEC_SWAP_TEST_EPOCH") {
                return value.parse().unwrap();
            }
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                - 10
        })
    })
}
fn quote() -> SignedAgreement {
    let cec = SigningKey::from_bytes(&[1; 32]);
    let external = SigningKey::from_bytes(&[2; 32]);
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
        cec_identity: cec.verifying_key().to_bytes(),
        external_identity: external.verifying_key().to_bytes(),
        adapter_version: 1,
    };
    SignedAgreement::sign(terms, &cec, &external).unwrap()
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
struct Mock {
    network_override: Option<ExternalNetwork>,
    assumption_failures: Vec<AssumptionFailureEvidence>,
    now: u64,
    funded: bool,
    public: bool,
    prepare_fails: bool,
    prepares: usize,
    submits: usize,
    observations: usize,
    expire_on_observation: Option<usize>,
    lost_response: bool,
    payloads: Vec<Hash>,
    external_override: Option<LegState>,
    cec_override: Option<LegState>,
    cec_time_override: Option<u64>,
    external_cursor_override: Option<Cursor>,
    delay_secret_ms: u64,
    secret_export_address: Option<std::net::SocketAddr>,
    secret_exports: usize,
    delay_funding_ms: u64,
    confirmation_digest_override: Option<Hash>,
    receipt_locator: Vec<u8>,
    validations: usize,
}
impl Mock {
    fn new() -> Self {
        Self {
            network_override: None,
            assumption_failures: Vec::new(),
            now: epoch() + 10,
            funded: false,
            public: false,
            prepare_fails: false,
            prepares: 0,
            submits: 0,
            observations: 0,
            expire_on_observation: None,
            lost_response: false,
            payloads: Vec::new(),
            external_override: None,
            cec_override: None,
            cec_time_override: None,
            external_cursor_override: None,
            delay_secret_ms: 0,
            secret_export_address: None,
            secret_exports: 0,
            delay_funding_ms: 0,
            confirmation_digest_override: None,
            receipt_locator: vec![9],
            validations: 0,
        }
    }
}
impl ChainAdapter for Mock {
    fn external_network(&self) -> ExternalNetwork {
        self.network_override.clone().unwrap_or_else(network)
    }
    fn version(&self) -> u32 {
        1
    }
    fn observe(&mut self, a: &Agreement) -> Result<Observation> {
        self.observations += 1;
        if self.expire_on_observation == Some(self.observations) {
            self.now = epoch() + 180;
        }
        let cursor = Cursor {
            height: 1,
            block_hash: [1; 32],
            parent_hash: [0; 32],
            native_time: self.now,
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
        let transaction = vec![8; 80];
        Ok(Observation {
            assumption_failures: self.assumption_failures.clone(),
            agreement_digest: a.digest()?,
            cec: if let Some(leg) = &self.cec_override {
                leg.clone()
            } else if self.funded {
                funded(true)
            } else {
                LegState::Unfunded
            },
            external: if let Some(leg) = &self.external_override {
                leg.clone()
            } else if self.funded {
                funded(false)
            } else {
                LegState::Unfunded
            },
            cec_cursor: Cursor {
                native_time: self.cec_time_override.unwrap_or(self.now),
                ..cursor.clone()
            },
            external_cursor: self.external_cursor_override.clone().unwrap_or(cursor),
            common_now_latest: self.now,
            observed_at: self.now,
            public_disclosure: if self.public {
                Some(PublicDisclosure {
                    secret: Secret::from_bytes([7; 32]),
                    evidence_digest: hash(&transaction),
                    transaction,
                })
            } else {
                None
            },
        })
    }
    fn validate_artifacts(&mut self, _: &Agreement, c: &[u8], r: &[u8]) -> Result<()> {
        if c != branches().claim || r != branches().refund {
            return Err(Error::Observation);
        }
        Ok(())
    }
    fn validate_lock(&mut self, _: &Agreement, l: &[u8]) -> Result<()> {
        if l != branches().lock {
            return Err(Error::Observation);
        }
        Ok(())
    }
    fn prepare(
        &mut self,
        a: &Agreement,
        action: Action,
        _intent: Hash,
        signer: &SignerRef,
        permit: Option<&ExposurePermit<'_>>,
    ) -> Result<PreparedEffect> {
        self.prepares += 1;
        if std::env::var_os("CEC_SWAP_TEST_KILL_PREPARE").is_some() {
            unsafe {
                libc::raise(libc::SIGKILL);
            }
        }
        if self.prepare_fails {
            return Err(Error::Adapter);
        }
        let mut payload = vec![action.tag()];
        if let Action::WithdrawExternal { destination } = action {
            payload.extend(destination);
        }
        if action.carries_secret() {
            let p = permit.ok_or(Error::State)?;
            let mut stream = self
                .secret_export_address
                .map(|address| std::net::TcpStream::connect(address).unwrap());
            if self.delay_secret_ms > 0 {
                std::thread::sleep(std::time::Duration::from_millis(self.delay_secret_ms));
            }
            p.check_disclosure_time()?;
            if let Some(stream) = &mut stream {
                use std::io::Write;
                stream.write_all(p.secret()).unwrap();
                self.secret_exports += 1;
            }
            assert_eq!(p.agreement_digest(), a.digest()?);
            assert!(p.journal_sequence() > 1);
            payload.extend(p.secret());
        }
        Ok(PreparedEffect {
            action,
            agreement_digest: a.digest()?,
            adapter_version: 1,
            payload_digest: hash(&payload),
            payload,
            signer: signer.clone(),
            fee: fee_for(a, action).min(2),
            replacement_of: None,
        })
    }
    fn validate_effect(&mut self, _: &Agreement, _: &PreparedEffect) -> Result<()> {
        self.validations += 1;
        Ok(())
    }
    fn confirmed_effect(
        &mut self,
        a: &Agreement,
        effect: &PreparedEffect,
        o: &Observation,
    ) -> Result<Option<Receipt>> {
        if o.agreement_digest != a.digest()?
            || !self.payloads.contains(&effect.payload_digest)
            || !effect_observed_at_assurance(o, effect.action)
        {
            return Ok(None);
        }
        Ok(Some(Receipt {
            locator: vec![9],
            payload_digest: self
                .confirmation_digest_override
                .unwrap_or(effect.payload_digest),
        }))
    }
    fn prepare_with_funding_guard(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        signer: &SignerRef,
        p: &FundingPermit,
    ) -> Result<PreparedEffect> {
        if self.delay_funding_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(self.delay_funding_ms));
        }
        p.check_funding_time()?;
        assert_eq!(p.agreement_digest(), a.digest()?);
        assert_eq!(p.intent(), intent);
        assert_eq!(p.action(), action);
        self.prepare(a, action, intent, signer, None)
    }
    fn prepare_replacement_with_funding_guard(
        &mut self,
        a: &Agreement,
        old: &PreparedEffect,
        fee: u128,
        intent: Hash,
        signer: &SignerRef,
        p: &FundingPermit,
    ) -> Result<PreparedEffect> {
        p.check_funding_time()?;
        self.prepare_replacement(a, old, fee, intent, signer, None)
    }
    fn submit_with_funding_guard(
        &mut self,
        e: &PreparedEffect,
        p: &FundingPermit,
    ) -> Result<Receipt> {
        p.check_funding_time()?;
        self.submit(e, None)
    }
    fn prepare_replacement(
        &mut self,
        a: &Agreement,
        old: &PreparedEffect,
        fee: u128,
        intent: Hash,
        signer: &SignerRef,
        permit: Option<&ExposurePermit<'_>>,
    ) -> Result<PreparedEffect> {
        let mut e = self.prepare(a, old.action, intent, signer, permit)?;
        e.fee = fee;
        e.payload.extend(fee.to_be_bytes());
        e.payload_digest = hash(&e.payload);
        e.replacement_of = Some(old.payload_digest);
        Ok(e)
    }
    fn submit(
        &mut self,
        p: &PreparedEffect,
        permit: Option<&ExposurePermit<'_>>,
    ) -> Result<Receipt> {
        if p.action.carries_secret() {
            permit.ok_or(Error::State)?.check_disclosure_time()?;
        }
        self.submits += 1;
        self.payloads.push(p.payload_digest);
        if self.lost_response {
            self.lost_response = false;
            return Err(Error::Adapter);
        }
        Ok(Receipt {
            locator: self.receipt_locator.clone(),
            payload_digest: p.payload_digest,
        })
    }
}
fn accepted(f: &Fixture, role: Role) -> (SwapEngine, Hash, Mock) {
    accepted_quote(f, role, quote())
}

#[test]
fn native_refund_external_unfunded_status_is_advisory_and_survives_reopen() {
    for role in [Role::CecContributor, Role::ExternalContributor] {
        let f = Fixture::new();
        let (mut e, id, mut a) = accepted(&f, role);
        a.cec_override = Some(LegState::Refunded {
            locator: vec![9],
            assurance: Assurance::CanonicalFinalized,
        });
        e.reconcile(e.version(), id, &mut a).unwrap();
        drop(e);
        let (dir, key) = f.dirs();
        let mut e = SwapEngine::open(&dir, &key, policy()).unwrap();
        let version = e.version();
        let status = e.status(id).unwrap();
        assert_eq!(status.workflow, Workflow::CecRefundedExternalUnfunded);
        assert_eq!(
            status.reason,
            "CEC_REFUND_AT_ASSURANCE_EXTERNAL_UNFUNDED_OBSERVATION"
        );
        assert!(matches!(status.cec, LegState::Refunded { .. }));
        assert_eq!(status.external, LegState::Unfunded);
        assert_eq!(status.pending_effects, 0);
        assert_eq!(status.next_action, None);
        assert_eq!(
            gates(e.state.records.get(&id).unwrap(), Action::FundExternal),
            Err(Error::State)
        );
        assert_eq!(e.version(), version);
        assert_eq!(
            serde_json::to_value(status).unwrap()["workflow"],
            "CecRefundedExternalUnfunded"
        );
        #[cfg(feature = "local-fault-tests")]
        assert!(!completed_record(e.state.records.get(&id).unwrap()));

        // A subsequent actual reconcile remains available and must replace the
        // advisory if independent monitoring finds uncertain external liability.
        a.external_override = Some(LegState::FundingPending { locator: vec![8] });
        let status = e.reconcile(e.version(), id, &mut a).unwrap();
        assert_eq!(status.workflow, Workflow::Confirming);
        assert!(matches!(status.external, LegState::FundingPending { .. }));
    }
}

#[test]
fn native_refund_advisory_excludes_exposure_pending_and_historical_funding() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted(&f, Role::ExternalContributor);
    a.cec_override = Some(LegState::Refunded {
        locator: vec![9],
        assurance: Assurance::CanonicalFinalized,
    });
    e.reconcile(e.version(), id, &mut a).unwrap();
    let baseline = e.state.clone();
    let mut cases = Vec::new();
    for external in [
        LegState::Unknown,
        LegState::Attention,
        LegState::Preparing,
        LegState::FundingPending { locator: vec![8] },
        LegState::Reorged {
            previous_locator: vec![8],
        },
        LegState::RefundEligible,
        LegState::ClaimPending { locator: vec![8] },
        LegState::RefundPending { locator: vec![8] },
        LegState::Refunded {
            locator: vec![8],
            assurance: Assurance::Unconfirmed,
        },
    ] {
        let mut next = baseline.clone();
        next.records
            .get_mut(&id)
            .unwrap()
            .observation
            .as_mut()
            .unwrap()
            .external = external;
        cases.push(next);
    }
    let mut next = baseline.clone();
    next.records
        .get_mut(&id)
        .unwrap()
        .observation
        .as_mut()
        .unwrap()
        .cec = LegState::Refunded {
        locator: vec![9],
        assurance: Assurance::Unconfirmed,
    };
    cases.push(next);
    for disclosure in [
        DisclosureState::PossibleExposure,
        DisclosureState::RestoreUncertain,
        DisclosureState::ObservedPublic,
    ] {
        let mut next = baseline.clone();
        next.records.get_mut(&id).unwrap().disclosure = disclosure;
        cases.push(next);
    }
    let effect = a
        .prepare(
            &quote().terms,
            Action::RefundExternal,
            [12; 32],
            &signer(SignerScheme::BitcoinP2wshV1),
            None,
        )
        .unwrap();
    let mut next = baseline.clone();
    next.records.get_mut(&id).unwrap().outbox.push(Outbox {
        intent: [12; 32],
        effect: effect.clone(),
        receipt: None,
    });
    cases.push(next);
    let mut next = baseline.clone();
    let mut funding = effect.clone();
    funding.action = Action::FundExternal;
    next.records.get_mut(&id).unwrap().outbox.push(Outbox {
        intent: [13; 32],
        receipt: Some(Receipt {
            locator: vec![8],
            payload_digest: funding.payload_digest,
        }),
        effect: funding,
    });
    cases.push(next);
    let mut next = baseline.clone();
    next.intents.insert(
        [14; 32],
        Intent {
            digest: [15; 32],
            swap: id,
            action: Some(Action::FundExternal),
        },
    );
    cases.push(next);
    for next in cases {
        e.commit(next).unwrap();
        assert_ne!(
            e.status(id).unwrap().workflow,
            Workflow::CecRefundedExternalUnfunded
        );
    }
    // A completed non-funding outbox and another swap's funding intent do not
    // fabricate liability for this record or suppress its last-observed status.
    let mut next = baseline;
    next.records.get_mut(&id).unwrap().outbox.push(Outbox {
        intent: [12; 32],
        receipt: Some(Receipt {
            locator: vec![9],
            payload_digest: effect.payload_digest,
        }),
        effect,
    });
    next.intents.insert(
        [14; 32],
        Intent {
            digest: [15; 32],
            swap: [16; 32],
            action: Some(Action::FundExternal),
        },
    );
    e.commit(next).unwrap();
    drop(e);
    let (dir, key) = f.dirs();
    let e = SwapEngine::open(&dir, &key, policy()).unwrap();
    assert_eq!(
        e.status(id).unwrap().workflow,
        Workflow::CecRefundedExternalUnfunded
    );
}
fn accepted_quote(f: &Fixture, role: Role, quote: SignedAgreement) -> (SwapEngine, Hash, Mock) {
    let (dir, key) = f.dirs();
    let mut local = policy();
    local.external = quote.terms.external.clone();
    let external_signer = match local.external {
        ExternalNetwork::Bitcoin { .. } => SignerScheme::BitcoinP2wshV1,
        ExternalNetwork::BaseUsdc { .. } | ExternalNetwork::EthereumEth { .. } => {
            SignerScheme::EvmTransaction
        }
    };
    let mut engine = SwapEngine::create(&dir, &key, local).unwrap();
    let mut adapter = Mock::new();
    adapter.network_override = Some(quote.terms.external.clone());
    let s = if role == Role::CecContributor {
        Some(Secret::from_bytes([7; 32]))
    } else {
        None
    };
    let id = engine
        .accept(
            engine.version(),
            [10; 32],
            quote,
            role,
            s,
            Secret::from_bytes([8; 32]),
            branches(),
            vec![signer(external_signer), signer(SignerScheme::CecNative)],
            &mut adapter,
        )
        .unwrap();
    (engine, id, adapter)
}

#[test]
fn distinct_quotes_reject_retained_hashlock_nonce_and_salt_reuse() {
    assert_eq!(
        hex::encode(Secret::from_bytes([0; 32]).hashlock()),
        "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"
    );
    for length in [0, 31, 33] {
        assert!(
            serde_json::from_slice::<Secret>(&serde_json::to_vec(&vec![0u8; length]).unwrap())
                .is_err()
        );
    }
    let f = Fixture::new();
    let (mut e, original, mut a) = accepted(&f, Role::CecContributor);
    e.cancel_unfunded(e.version(), original, &mut a).unwrap();
    drop(e);
    let (dir, key) = f.dirs();
    let mut e = SwapEngine::open(&dir, &key, policy()).unwrap();
    let observations = a.observations;
    for (index, reused) in ["hashlock", "nonce", "salt"].into_iter().enumerate() {
        let mut terms = quote().terms;
        terms.hashlock = Secret::from_bytes([9; 32]).hashlock();
        terms.nonce = [10; 32];
        let mut salt = [11; 32];
        match reused {
            "hashlock" => terms.hashlock = quote().terms.hashlock,
            "nonce" => terms.nonce = quote().terms.nonce,
            "salt" => salt = [8; 32],
            _ => unreachable!(),
        }
        let q = SignedAgreement::sign_from_private_bytes(terms, &[1; 32], &[2; 32]).unwrap();
        assert_ne!(q.verify().unwrap(), original);
        let version = e.version();
        assert_eq!(
            e.accept(
                version,
                [20 + index as u8; 32],
                q,
                Role::ExternalContributor,
                None,
                Secret::from_bytes(salt),
                branches(),
                vec![
                    signer(SignerScheme::BitcoinP2wshV1),
                    signer(SignerScheme::CecNative)
                ],
                &mut a
            )
            .unwrap_err(),
            Error::Terms
        );
        assert_eq!(e.version(), version);
        assert_eq!(e.list().unwrap().len(), 1);
    }
    assert_eq!(a.observations, observations);
    let mut terms = quote().terms;
    terms.hashlock = Secret::from_bytes([9; 32]).hashlock();
    terms.nonce = [10; 32];
    let q = SignedAgreement::sign_from_private_bytes(terms, &[1; 32], &[2; 32]).unwrap();
    e.accept(
        e.version(),
        [30; 32],
        q,
        Role::ExternalContributor,
        None,
        Secret::from_bytes([11; 32]),
        branches(),
        vec![
            signer(SignerScheme::BitcoinP2wshV1),
            signer(SignerScheme::CecNative),
        ],
        &mut a,
    )
    .unwrap();
    assert_eq!(e.list().unwrap().len(), 2);
}

#[test]
fn older_export_retains_a_and_explicitly_cannot_recover_later_funded_b() {
    let f = Fixture::new();
    let (mut e, original, mut a) = accepted(&f, Role::CecContributor);
    let archive = f.root.join("before-b.age");
    e.export_recovery(&archive).unwrap();
    let mut terms = quote().terms;
    terms.hashlock = Secret::from_bytes([9; 32]).hashlock();
    terms.nonce = [10; 32];
    let q = SignedAgreement::sign_from_private_bytes(terms, &[1; 32], &[2; 32]).unwrap();
    let later = e
        .accept(
            e.version(),
            [30; 32],
            q,
            Role::ExternalContributor,
            None,
            Secret::from_bytes([11; 32]),
            branches(),
            vec![
                signer(SignerScheme::BitcoinP2wshV1),
                signer(SignerScheme::CecNative),
            ],
            &mut a,
        )
        .unwrap();
    a.funded = true;
    a.external_override = Some(LegState::Unfunded);
    e.execute(
        e.version(),
        [31; 32],
        later,
        Action::FundExternal,
        &signer(SignerScheme::BitcoinP2wshV1),
        &mut a,
        &mut Signers,
    )
    .unwrap();
    a.external_override = None;
    e.reconcile(e.version(), later, &mut a).unwrap();
    assert!(assured_funding(&e.status(later).unwrap().external));
    drop(e);
    let (_, source_key) = f.dirs();
    let mut restored = SwapEngine::import_recovery(
        &f.root.join("older-restored"),
        &f.root.join("older-key"),
        &source_key,
        &archive,
        policy(),
    )
    .unwrap();
    assert_eq!(restored.list().unwrap().len(), 1);
    assert_eq!(
        restored.status(original).unwrap().disclosure,
        DisclosureState::RestoreUncertain
    );
    assert_eq!(restored.status(later).unwrap_err(), Error::Unknown);
    let version = restored.version();
    assert_eq!(
        restored.reconcile(version, later, &mut a).unwrap_err(),
        Error::Unknown
    );
    assert_eq!(restored.version(), version);
    restored.reconcile(version, original, &mut a).unwrap();
    assert_eq!(
        restored.status(original).unwrap().disclosure,
        DisclosureState::RestoreUncertain
    );
    let fresh = Fixture::new();
    let (dir, key) = fresh.dirs();
    let empty = SwapEngine::create(&dir, &key, policy()).unwrap();
    assert!(empty.list().unwrap().is_empty());
    assert_eq!(empty.status(original).unwrap_err(), Error::Unknown);
    assert_eq!(empty.status(later).unwrap_err(), Error::Unknown);
}

#[test]
fn encrypted_persistence_intent_cas_and_single_writer() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted(&f, Role::CecContributor);
    let (dir, key) = f.dirs();
    assert!(matches!(
        SwapEngine::open(&dir, &key, policy()),
        Err(Error::Busy)
    ));
    let version = e.version();
    let retry = e
        .accept(
            0,
            [10; 32],
            quote(),
            Role::CecContributor,
            Some(Secret::from_bytes([7; 32])),
            Secret::from_bytes([8; 32]),
            branches(),
            vec![
                signer(SignerScheme::BitcoinP2wshV1),
                signer(SignerScheme::CecNative),
            ],
            &mut a,
        )
        .unwrap();
    assert_eq!(id, retry);
    assert_eq!(version, e.version());
    assert_eq!(e.reconcile(0, id, &mut a).unwrap_err(), Error::Cas);
    a.funded = true;
    let receipt = e
        .execute(
            version,
            [11; 32],
            id,
            Action::ClaimExternal,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers,
        )
        .unwrap();
    assert_eq!(a.submits, 1);
    let again = e
        .execute(
            0,
            [11; 32],
            id,
            Action::ClaimExternal,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers,
        )
        .unwrap();
    assert_eq!(again.payload_digest, receipt.payload_digest);
    assert_eq!(a.submits, 1);
    assert_eq!(
        e.execute(
            e.version(),
            [11; 32],
            id,
            Action::RefundExternal,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Intent
    );
    assert_eq!(
        e.status(id).unwrap().disclosure,
        DisclosureState::PossibleExposure
    );
    drop(e);
    let reopened = SwapEngine::open(&dir, &key, policy()).unwrap();
    assert_eq!(
        reopened.status(id).unwrap().disclosure,
        DisclosureState::PossibleExposure
    );
    for entry in fs::read_dir(&dir).unwrap() {
        let bytes = fs::read(entry.unwrap().path()).unwrap();
        assert!(bytes.starts_with(b"age-encryption.org/v1\n"));
        assert!(!bytes.windows(32).any(|w| w == [7; 32]));
    }
}

#[test]
fn stale_backup_is_uncertain_and_never_enables_late_first_disclosure() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted(&f, Role::CecContributor);
    let archive = f.root.join("recovery.age");
    e.export_recovery(&archive).unwrap();
    a.funded = true;
    a.prepare_fails = true;
    assert_eq!(
        e.execute(
            e.version(),
            [11; 32],
            id,
            Action::ClaimExternal,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Adapter
    );
    assert_eq!(
        e.status(id).unwrap().disclosure,
        DisclosureState::PossibleExposure
    );
    drop(e);
    let (_, source_key) = f.dirs();
    let mut restored = SwapEngine::import_recovery(
        &f.root.join("restored"),
        &f.root.join("restored-key"),
        &source_key,
        &archive,
        policy(),
    )
    .unwrap();
    assert_eq!(
        restored.status(id).unwrap().disclosure,
        DisclosureState::RestoreUncertain
    );
    a.now = epoch() + 180;
    a.prepare_fails = false;
    a.prepares = 0;
    assert_eq!(
        restored
            .execute(
                restored.version(),
                [12; 32],
                id,
                Action::ClaimExternal,
                &signer(SignerScheme::BitcoinP2wshV1),
                &mut a,
                &mut Signers
            )
            .unwrap_err(),
        Error::Deadline
    );
    assert_eq!(a.prepares, 0);
    assert_eq!(a.submits, 0);
    a.public = true;
    restored
        .execute(
            restored.version(),
            [12; 32],
            id,
            Action::ClaimExternal,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers,
        )
        .unwrap();
    assert_eq!(
        restored.status(id).unwrap().disclosure,
        DisclosureState::ObservedPublic
    );
    a.public = false;
    restored.reconcile(restored.version(), id, &mut a).unwrap();
    assert_eq!(
        restored.status(id).unwrap().disclosure,
        DisclosureState::ObservedPublic
    );
}

#[test]
fn actual_process_crash_after_exposure_commit_before_prepare_or_send() {
    let f = Fixture::new();
    let (e, id, _) = accepted(&f, Role::CecContributor);
    drop(e);
    let result = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "engine::tests::crash_worker", "--ignored"])
        .env("CEC_SWAP_TEST_ROOT", &f.root)
        .env("CEC_SWAP_TEST_EPOCH", epoch().to_string())
        .env("CEC_SWAP_TEST_KILL_PREPARE", "1")
        .output()
        .unwrap();
    assert_eq!(result.status.signal(), Some(libc::SIGKILL));
    let (dir, key) = f.dirs();
    let mut e = SwapEngine::open(&dir, &key, policy()).unwrap();
    assert_eq!(
        e.status(id).unwrap().disclosure,
        DisclosureState::PossibleExposure
    );
    let mut a = Mock::new();
    a.funded = true;
    a.now = epoch() + 181;
    assert_eq!(
        e.execute(
            0,
            [11; 32],
            id,
            Action::ClaimExternal,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Deadline
    );
    assert_eq!(a.prepares, 0);
    assert_eq!(a.submits, 0);
}
#[test]
#[ignore = "subprocess crash worker; explicitly invoked by parent persistent crash test"]
fn crash_worker() {
    let root = PathBuf::from(std::env::var_os("CEC_SWAP_TEST_ROOT").unwrap());
    let mut e = SwapEngine::open(&root.join("journal"), &root.join("keyring"), policy()).unwrap();
    let id = quote().verify().unwrap();
    let mut a = Mock::new();
    a.funded = true;
    #[cfg(feature = "local-fault-tests")]
    if std::env::var_os("CEC_SWAP_TEST_COMPLETE").is_some() {
        let claimed = LegState::Claimed {
            locator: vec![1],
            assurance: Assurance::CanonicalFinalized,
        };
        a.cec_override = Some(claimed.clone());
        e.reconcile(e.version(), id, &mut a).unwrap();
        assert_ne!(e.status(id).unwrap().workflow, Workflow::Completed);
        a.external_override = Some(claimed);
        e.reconcile(e.version(), id, &mut a).unwrap();
        return;
    }
    e.execute(
        e.version(),
        [11; 32],
        id,
        Action::ClaimExternal,
        &signer(SignerScheme::BitcoinP2wshV1),
        &mut a,
        &mut Signers,
    )
    .unwrap();
    panic!("worker did not terminate at configured failpoint");
}

#[test]
fn append_failure_poison_reopens_committed_head_and_preserves_orphan_evidence() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted(&f, Role::CecContributor);
    let version = e.version();
    e.journal.fail_after_append = true;
    assert_eq!(
        e.reconcile(version, id, &mut a).unwrap_err(),
        Error::Persistence
    );
    assert_eq!(e.status(id).unwrap_err(), Error::Persistence);
    drop(e);
    let (dir, key) = f.dirs();
    let mut e = SwapEngine::open(&dir, &key, policy()).unwrap();
    assert_eq!(e.version(), version);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), version as usize + 1);
    e.reconcile(version, id, &mut a).unwrap();
    assert_eq!(e.version(), version + 1);
}

#[test]
fn quote_whole_order_mutations_strict_parser_and_salted_commitment() {
    let q = quote();
    let bytes = serde_json::to_vec(&q).unwrap();
    SignedAgreement::from_json(&bytes).unwrap();
    let mut mutations = vec![];
    macro_rules! mutate {
        ($f:expr) => {{
            let mut m = q.clone();
            $f(&mut m.terms);
            mutations.push(m);
        }};
    }
    mutate!(|a: &mut Agreement| a.cec_gross += 1);
    mutate!(|a: &mut Agreement| a.external_gross += 1);
    mutate!(|a: &mut Agreement| a.external_min_receive += 1);
    mutate!(|a: &mut Agreement| a.cec_claim_destination[0] ^= 1);
    mutate!(|a: &mut Agreement| a.cec_refund_destination[0] ^= 1);
    mutate!(|a: &mut Agreement| a.external_claim_destination[0] ^= 1);
    mutate!(|a: &mut Agreement| a.external_refund_destination[0] ^= 1);
    mutate!(|a: &mut Agreement| a.hashlock[0] ^= 1);
    mutate!(|a: &mut Agreement| a.cec_expiry += 1);
    mutate!(|a: &mut Agreement| a.external_expiry += 1);
    mutate!(|a: &mut Agreement| a.cec_activation_cutoff += 1);
    mutate!(|a: &mut Agreement| a.cec_minimum_remaining += 1);
    mutate!(|a: &mut Agreement| a.cec_fee_policy[0] ^= 1);
    mutate!(|a: &mut Agreement| a.cec_genesis[0] ^= 1);
    mutate!(|a: &mut Agreement| a.cec_network[0] ^= 1);
    mutate!(|a: &mut Agreement| a.cec_configuration[0] ^= 1);
    mutate!(|a: &mut Agreement| a.native_profile[0] ^= 1);
    mutate!(|a: &mut Agreement| a.native_suite += 1);
    mutate!(|a: &mut Agreement| a.confirmation_policy[0] ^= 1);
    mutate!(|a: &mut Agreement| a.nonce[0] ^= 1);
    mutate!(|a: &mut Agreement| a.deadlines.external_resolution_budget += 1);
    mutate!(|a: &mut Agreement| a.fees.external_claim_max += 1);
    for m in mutations {
        assert!(m.verify().is_err());
    }
    let text = String::from_utf8(bytes).unwrap();
    assert!(
        SignedAgreement::from_json(
            text.replacen("\"schema\":1", "\"schema\":1,\"schema\":1", 1)
                .as_bytes()
        )
        .is_err()
    );
    assert!(
        SignedAgreement::from_json(
            text.replacen("\"schema\":1", "\"schema\":1,\"unknown_critical\":7", 1)
                .as_bytes()
        )
        .is_err()
    );
    assert!(
        SignedAgreement::from_json(
            text.replacen("\"cec_gross\":100", "\"cec_gross\":100.0", 1)
                .as_bytes()
        )
        .is_err()
    );
    assert_ne!(
        q.terms
            .private_commitment(&Secret::from_bytes([8; 32]))
            .unwrap(),
        q.terms
            .private_commitment(&Secret::from_bytes([9; 32]))
            .unwrap()
    );
    let mut p = q.terms.deadlines.clone();
    p.external_resolution_budget = 0;
    assert_eq!(p.validate().unwrap_err(), Error::Deadline);
}

#[test]
fn queued_refusal_caps_preserve_freshness_and_first_disclosure_distinctions() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted(&f, Role::CecContributor);
    let r = e.state.records.get(&id).unwrap();
    let p = e.funding_permit(r, id, [11; 32], Action::FundCec).unwrap();
    assert_eq!(p.valid_until(), epoch() + 20);
    assert_eq!(
        e.permit(r, id, [12; 32], Action::ClaimExternal)
            .unwrap()
            .valid_until(),
        Some(epoch() + 20)
    );
    a.funded = true;
    a.prepare_fails = true;
    assert_eq!(
        e.execute(
            e.version(),
            [12; 32],
            id,
            Action::ClaimExternal,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Adapter
    );
    let r = e.state.records.get(&id).unwrap();
    assert_eq!(r.disclosure, DisclosureState::PossibleExposure);
    assert!(
        e.permit(r, id, [12; 32], Action::ClaimExternal)
            .unwrap()
            .valid_until()
            .is_some()
    );
    a.public = true;
    e.reconcile(e.version(), id, &mut a).unwrap();
    let r = e.state.records.get(&id).unwrap();
    assert_eq!(r.disclosure, DisclosureState::ObservedPublic);
    assert_eq!(
        e.permit(r, id, [12; 32], Action::ClaimExternal)
            .unwrap()
            .valid_until(),
        None
    );

    let f = Fixture::new();
    let mut terms = quote().terms;
    terms.quote_expiry = epoch() + 18;
    let q = SignedAgreement::sign_from_private_bytes(terms, &[1; 32], &[2; 32]).unwrap();
    let (e, id, _) = accepted_quote(&f, Role::CecContributor, q);
    let r = e.state.records.get(&id).unwrap();
    assert_eq!(
        e.funding_permit(r, id, [11; 32], Action::FundCec)
            .unwrap()
            .valid_until(),
        epoch() + 18
    );
}

#[test]
fn status_refund_suggestion_uses_authenticated_maturity_and_accepted_funding() {
    for role in [Role::CecContributor, Role::ExternalContributor] {
        let f = Fixture::new();
        let (mut e, id, mut a) = accepted(&f, role);
        a.funded = true;
        let expiry = match role {
            Role::CecContributor => epoch() + 500,
            Role::ExternalContributor => epoch() + 200,
        };
        a.now = expiry;
        a.cec_time_override = Some(expiry.saturating_sub(1));
        e.reconcile(e.version(), id, &mut a).unwrap();
        assert!(!matches!(
            e.status(id).unwrap().next_action,
            Some(Action::RefundCec | Action::RefundExternal)
        ));
        a.now = expiry + 1;
        a.cec_time_override = Some(expiry);
        e.reconcile(e.version(), id, &mut a).unwrap();
        let expected = match role {
            Role::CecContributor => Action::RefundCec,
            Role::ExternalContributor => Action::RefundExternal,
        };
        let status = e.status(id).unwrap();
        assert_eq!(status.next_action, Some(expected));
        assert!(matches!(status.cec, LegState::Funded(_)));
        assert!(matches!(status.external, LegState::Funded(_)));
        let o = e
            .state
            .records
            .get(&id)
            .unwrap()
            .observation
            .as_ref()
            .unwrap();
        let mut unconfirmed = match role {
            Role::CecContributor => o.cec.clone(),
            Role::ExternalContributor => o.external.clone(),
        };
        if let LegState::Funded(f) = &mut unconfirmed {
            f.assurance = Assurance::Unconfirmed;
        }
        match role {
            Role::CecContributor => a.cec_override = Some(unconfirmed),
            Role::ExternalContributor => a.external_override = Some(unconfirmed),
        }
        e.reconcile(e.version(), id, &mut a).unwrap();
        assert_ne!(e.status(id).unwrap().next_action, Some(expected));
    }
}

#[test]
fn role_mapping_refund_mtp_strict_boundary_and_production_disabled() {
    let mut display =
        hex::decode("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206").unwrap();
    display.reverse();
    if let ExternalNetwork::Bitcoin { genesis, .. } = policy().external {
        assert_eq!(genesis.as_slice(), display);
    }
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted(&f, Role::ExternalContributor);
    a.funded = true;
    a.now = epoch() + 200;
    assert_eq!(
        e.execute(
            e.version(),
            [11; 32],
            id,
            Action::RefundExternal,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Deadline
    );
    a.now = epoch() + 201;
    e.execute(
        e.version(),
        [11; 32],
        id,
        Action::RefundExternal,
        &signer(SignerScheme::BitcoinP2wshV1),
        &mut a,
        &mut Signers,
    )
    .unwrap();
    assert_eq!(e.status(id).unwrap().disclosure, DisclosureState::Private);
    assert_eq!(
        e.execute(
            e.version(),
            [12; 32],
            id,
            Action::ClaimExternal,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::State
    );
    let mut p = policy();
    p.external = ExternalNetwork::Bitcoin {
        genesis: [0; 32],
        script_template: [4; 32],
    };
    assert_eq!(p.validate().unwrap_err(), Error::ProductionDisabled);
}

#[test]
fn exact_finalized_effect_retry_and_import_need_no_signer_or_new_submission() {
    struct Unavailable;
    impl SignerProvider for Unavailable {
        fn capabilities(&mut self, _: &SignerRef) -> Result<SignerCapabilities> {
            panic!("historical confirmation attempted to access a signer")
        }
    }
    for action in [
        Action::FundCec,
        Action::FundExternal,
        Action::ClaimCec,
        Action::ClaimExternal,
        Action::RefundCec,
        Action::RefundExternal,
    ] {
        for imported in [false, true] {
            let role = match action {
                Action::FundCec | Action::ClaimExternal | Action::RefundCec => Role::CecContributor,
                _ => Role::ExternalContributor,
            };
            let scheme = match action {
                Action::FundCec | Action::ClaimCec | Action::RefundCec => SignerScheme::CecNative,
                _ => SignerScheme::BitcoinP2wshV1,
            };
            let f = Fixture::new();
            let (mut e, id, mut a) = accepted(&f, role);
            a.funded = action != Action::FundCec;
            if action == Action::FundExternal {
                a.external_override = Some(LegState::Unfunded);
            }
            if action == Action::ClaimCec {
                a.public = true;
            }
            if action == Action::RefundCec {
                a.now = epoch() + 500;
            }
            if action == Action::RefundExternal {
                a.now = epoch() + 201;
            }
            a.lost_response = true;
            assert_eq!(
                e.execute(
                    e.version(),
                    [11; 32],
                    id,
                    action,
                    &signer(scheme),
                    &mut a,
                    &mut Signers
                )
                .unwrap_err(),
                Error::Adapter
            );
            assert_eq!(e.status(id).unwrap().pending_effects, 1);
            let digest = e.state.records[&id].outbox[0].effect.payload_digest;
            let archive = f.root.join("exact-pending.age");
            e.export_recovery(&archive).unwrap();
            drop(e);
            let (dir, key) = f.dirs();
            let mut e = if imported {
                SwapEngine::import_recovery(
                    &f.root.join("imported"),
                    &f.root.join("imported-key"),
                    &key,
                    &archive,
                    policy(),
                )
                .unwrap()
            } else {
                SwapEngine::open(&dir, &key, policy()).unwrap()
            };
            a.now = epoch() + 601;
            a.funded = true;
            a.public = false;
            a.external_override = None;
            let terminal = |refund| {
                if refund {
                    LegState::Refunded {
                        locator: vec![9],
                        assurance: Assurance::CanonicalFinalized,
                    }
                } else {
                    LegState::Claimed {
                        locator: vec![9],
                        assurance: Assurance::CanonicalFinalized,
                    }
                }
            };
            match action {
                Action::ClaimCec => a.cec_override = Some(terminal(false)),
                Action::ClaimExternal => a.external_override = Some(terminal(false)),
                Action::RefundCec => a.cec_override = Some(terminal(true)),
                Action::RefundExternal => a.external_override = Some(terminal(true)),
                _ => (),
            }
            let counts = (a.prepares, a.submits, a.validations);
            let receipt = e
                .execute(
                    0,
                    [11; 32],
                    id,
                    action,
                    &signer(scheme),
                    &mut a,
                    &mut Unavailable,
                )
                .unwrap();
            assert_eq!(receipt.payload_digest, digest);
            assert_eq!(receipt.locator, vec![9]);
            assert_eq!((a.prepares, a.submits, a.validations), counts);
            assert_eq!(e.status(id).unwrap().pending_effects, 0);
            if imported {
                assert_eq!(
                    e.status(id).unwrap().disclosure,
                    DisclosureState::RestoreUncertain
                );
            }
            let version = e.version();
            drop(e);
            let (dir, key) = if imported {
                (f.root.join("imported"), f.root.join("imported-key"))
            } else {
                (dir, key)
            };
            let mut e = SwapEngine::open(&dir, &key, policy()).unwrap();
            assert_eq!(
                e.execute(
                    0,
                    [11; 32],
                    id,
                    action,
                    &signer(scheme),
                    &mut a,
                    &mut Unavailable
                )
                .unwrap()
                .payload_digest,
                digest
            );
            assert_eq!(e.version(), version);
            assert_eq!((a.prepares, a.submits, a.validations), counts);
        }
    }
}

#[test]
fn funded_observation_alone_and_wrong_confirmation_digest_never_finish_an_intent() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted(&f, Role::CecContributor);
    a.lost_response = true;
    assert_eq!(
        e.execute(
            e.version(),
            [11; 32],
            id,
            Action::FundCec,
            &signer(SignerScheme::CecNative),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Adapter
    );
    a.funded = true;
    let original = a.payloads.clone();
    a.payloads.clear();
    let version = e.version();
    assert_eq!(
        e.execute(
            0,
            [11; 32],
            id,
            Action::FundCec,
            &signer(SignerScheme::CecNative),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::State
    );
    assert_eq!(e.version(), version);
    assert_eq!(e.status(id).unwrap().pending_effects, 1);
    a.payloads = original;
    a.confirmation_digest_override = Some([0; 32]);
    assert_eq!(
        e.execute(
            0,
            [11; 32],
            id,
            Action::FundCec,
            &signer(SignerScheme::CecNative),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Adapter
    );
    assert_eq!(e.version(), version);
    assert_eq!(e.status(id).unwrap().pending_effects, 1);
    assert_eq!(
        e.execute(
            version,
            [12; 32],
            id,
            Action::FundCec,
            &signer(SignerScheme::CecNative),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Intent
    );
    assert_eq!((a.prepares, a.submits), (1, 1));
    let mut unconfirmed = a.observe(&quote().terms).unwrap().cec;
    if let LegState::Funded(f) = &mut unconfirmed {
        f.assurance = Assurance::Unconfirmed;
    }
    a.cec_override = Some(unconfirmed);
    a.confirmation_digest_override = None;
    assert_eq!(
        e.execute(
            0,
            [11; 32],
            id,
            Action::FundCec,
            &signer(SignerScheme::CecNative),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::State
    );
    assert_eq!(e.version(), version);
    assert_eq!(e.status(id).unwrap().pending_effects, 1);
    assert_eq!((a.prepares, a.submits), (1, 1));
}

#[test]
fn public_disclosure_digest_binds_observed_bytes_without_granting_settlement_assurance() {
    let mut a = Mock::new();
    a.public = true;
    let q = quote();
    let mut o = a.observe(&q.terms).unwrap();
    let mut calldata = vec![0x42; 36];
    calldata.extend([7; 32]);
    let evidence = o.public_disclosure.as_mut().unwrap();
    evidence.transaction = vec![1; 32];
    evidence.evidence_digest = hash(&calldata);
    assert_eq!(
        validate_observation(&q.terms, &branches(), &o).unwrap_err(),
        Error::Observation
    );
    o.public_disclosure.as_mut().unwrap().transaction = calldata;
    validate_observation(&q.terms, &branches(), &o).unwrap();
    assert!(!effect_observed_at_assurance(&o, Action::ClaimExternal));
    assert_eq!(o.external, LegState::Unfunded);
}

#[test]
fn lost_rpc_response_reopens_and_retries_exact_outbox_without_new_preparation() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted(&f, Role::CecContributor);
    a.funded = true;
    a.lost_response = true;
    assert_eq!(
        e.execute(
            e.version(),
            [11; 32],
            id,
            Action::ClaimExternal,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Adapter
    );
    assert_eq!(e.status(id).unwrap().pending_effects, 1);
    drop(e);
    let (dir, key) = f.dirs();
    let mut e = SwapEngine::open(&dir, &key, policy()).unwrap();
    e.execute(
        0,
        [11; 32],
        id,
        Action::ClaimExternal,
        &signer(SignerScheme::BitcoinP2wshV1),
        &mut a,
        &mut Signers,
    )
    .unwrap();
    assert_eq!(a.prepares, 1);
    assert_eq!(a.submits, 2);
    assert_eq!(a.payloads[0], a.payloads[1]);
}

#[test]
fn deadline_crossed_during_exposure_fsync_blocks_remote_prepare() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted(&f, Role::CecContributor);
    a.funded = true;
    a.now = epoch() + 10;
    a.expire_on_observation = Some(3);
    assert_eq!(
        e.execute(
            e.version(),
            [11; 32],
            id,
            Action::ClaimExternal,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Deadline
    );
    assert_eq!(a.prepares, 0);
    assert_eq!(a.submits, 0);
    assert_eq!(
        e.status(id).unwrap().disclosure,
        DisclosureState::PossibleExposure
    );
}

#[test]
fn replacements_pin_predecessor_and_preserve_late_disclosure_cutoff() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted(&f, Role::CecContributor);
    a.funded = true;
    let old = e
        .execute(
            e.version(),
            [11; 32],
            id,
            Action::ClaimExternal,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers,
        )
        .unwrap();
    a.now = epoch() + 180;
    assert_eq!(
        e.replace(
            e.version(),
            [12; 32],
            id,
            old.payload_digest,
            5,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Deadline
    );
    a.public = true;
    a.external_override = Some(LegState::RefundEligible);
    a.now = epoch() + 205;
    let new = e
        .replace(
            e.version(),
            [12; 32],
            id,
            old.payload_digest,
            5,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers,
        )
        .unwrap();
    assert_ne!(old.payload_digest, new.payload_digest);
    assert_eq!(a.submits, 2);
    e.replace(
        0,
        [12; 32],
        id,
        old.payload_digest,
        5,
        &signer(SignerScheme::BitcoinP2wshV1),
        &mut a,
        &mut Signers,
    )
    .unwrap();
    assert_eq!(a.submits, 2);
    assert_eq!(
        e.replace(
            e.version(),
            [13; 32],
            id,
            old.payload_digest,
            6,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Intent
    );
    assert_eq!(
        e.replace(
            e.version(),
            [12; 32],
            id,
            old.payload_digest,
            6,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Intent
    );
}

#[test]
fn concurrent_openers_and_distinct_cas_intents_cannot_both_write() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted(&f, Role::CecContributor);
    let (dir, key) = f.dirs();
    std::thread::scope(|scope| {
        let mut threads = Vec::new();
        for _ in 0..8 {
            let d = dir.clone();
            let k = key.clone();
            threads.push(
                scope.spawn(move || matches!(SwapEngine::open(&d, &k, policy()), Err(Error::Busy))),
            );
        }
        for t in threads {
            assert!(t.join().unwrap());
        }
    });
    let version = e.version();
    e.reconcile(version, id, &mut a).unwrap();
    assert_eq!(e.reconcile(version, id, &mut a).unwrap_err(), Error::Cas);
}

#[test]
fn stagnant_adapter_tips_cannot_authorize_new_exposure_and_do_not_block_reconcile() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted(&f, Role::CecContributor);
    a.funded = true;
    a.now = epoch() - 100;
    assert_eq!(
        e.execute(
            e.version(),
            [11; 32],
            id,
            Action::ClaimExternal,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Stale
    );
    assert_eq!(a.prepares, 0);
    assert_eq!(a.submits, 0);
    e.reconcile(e.version(), id, &mut a).unwrap();
    assert_eq!(e.status(id).unwrap().disclosure, DisclosureState::Private);
}

#[test]
fn actual_prepare_delay_past_cutoff_is_rejected_by_opaque_boundary_guard() {
    let f = Fixture::new();
    let mut t = quote().terms;
    t.deadlines.latest_new_exposure = safety_time().unwrap() + 4;
    let q = SignedAgreement::sign_from_private_bytes(t, &[1; 32], &[2; 32]).unwrap();
    let (mut e, id, mut a) = accepted_quote(&f, Role::CecContributor, q);
    a.funded = true;
    a.delay_secret_ms = 3500;
    assert_eq!(
        e.execute(
            e.version(),
            [11; 32],
            id,
            Action::ClaimExternal,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Deadline
    );
    assert_eq!(a.prepares, 1);
    assert_eq!(a.submits, 0);
    assert_eq!(
        e.status(id).unwrap().disclosure,
        DisclosureState::PossibleExposure
    );
}

#[test]
fn exact_retained_funding_outbox_resumes_preparing_after_process_restart() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted(&f, Role::CecContributor);
    a.lost_response = true;
    assert_eq!(
        e.execute(
            e.version(),
            [11; 32],
            id,
            Action::FundCec,
            &signer(SignerScheme::CecNative),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Adapter
    );
    drop(e);
    let (dir, key) = f.dirs();
    let mut e = SwapEngine::open(&dir, &key, policy()).unwrap();
    a.cec_override = Some(LegState::Preparing);
    e.execute(
        0,
        [11; 32],
        id,
        Action::FundCec,
        &signer(SignerScheme::CecNative),
        &mut a,
        &mut Signers,
    )
    .unwrap();
    assert_eq!(a.prepares, 1);
    assert_eq!(a.payloads[0], a.payloads[1]);
    assert_eq!(
        e.execute(
            e.version(),
            [12; 32],
            id,
            Action::FundCec,
            &signer(SignerScheme::CecNative),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Intent
    );
}

#[test]
fn misleading_common_deadline_envelopes_and_unsupported_fee_roles_are_rejected() {
    let q = quote();
    let mut t = q.terms.clone();
    t.cec_expiry = epoch() + 150;
    t.cec_minimum_remaining = 1;
    assert_eq!(t.deadlines.validate(), Ok(()));
    assert_eq!(t.validate(), Err(Error::Deadline));
    let mut t = q.terms.clone();
    t.external_expiry = epoch() + 800;
    assert_eq!(t.deadlines.validate(), Ok(()));
    assert_eq!(t.validate(), Err(Error::Deadline));
    let mut t = q.terms.clone();
    t.native_suite = 2;
    assert_eq!(t.validate(), Err(Error::Terms));
    let mut t = q.terms.clone();
    t.fees.cec_payer = Role::ExternalContributor;
    assert_eq!(t.validate(), Err(Error::Terms));
    let mut t = q.terms.clone();
    t.fees.external_payer = Role::CecContributor;
    assert_eq!(t.validate(), Err(Error::Terms));
}

#[test]
fn cancellation_retains_tombstone_and_watch_export_omits_spending_material() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted(&f, Role::CecContributor);
    let watchkey = age::x25519::Identity::generate();
    let path = f.root.join("watch.age");
    e.export_watch_only(&path, &watchkey.to_public()).unwrap();
    let bytes = fs::read(path).unwrap();
    let d = age::Decryptor::new_buffered(bytes.as_slice()).unwrap();
    let mut r = d
        .decrypt(std::iter::once(&watchkey as &dyn age::Identity))
        .unwrap();
    let mut raw = zeroize::Zeroizing::new(Vec::new());
    use std::io::Read;
    r.read_to_end(&mut raw).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(v["kind"], "CEC-SWAP-WATCH-ONLY-v1");
    let record = v["records"][0].as_object().unwrap();
    for field in ["secret", "salt", "outbox", "signers"] {
        assert!(!record.contains_key(field));
    }
    assert!(decode(&raw).is_err());
    e.cancel_unfunded(e.version(), id, &mut a).unwrap();
    assert_eq!(e.status(id).unwrap().workflow, Workflow::Cancelled);
    assert_eq!(e.list().unwrap().len(), 1);
    assert_eq!(
        e.execute(
            e.version(),
            [11; 32],
            id,
            Action::FundCec,
            &signer(SignerScheme::CecNative),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::State
    );
}

fn delayed_funding_boundary(role: Role, action: Action, scheme: SignerScheme) {
    let f = Fixture::new();
    let mut t = quote().terms;
    t.deadlines.latest_new_exposure = safety_time().unwrap() + 4;
    let q = SignedAgreement::sign_from_private_bytes(t, &[1; 32], &[2; 32]).unwrap();
    let (mut e, id, mut a) = accepted_quote(&f, role, q);
    if role == Role::ExternalContributor {
        a.funded = true;
        a.external_override = Some(LegState::Unfunded);
    }
    a.delay_funding_ms = 3500;
    assert_eq!(
        e.execute(
            e.version(),
            [11; 32],
            id,
            action,
            &signer(scheme),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Deadline
    );
    assert_eq!(a.prepares, 0);
    assert_eq!(a.submits, 0);
    assert_eq!(e.status(id).unwrap().disclosure, DisclosureState::Private);
}
#[test]
fn actual_cec_funding_delay_past_cutoff_never_creates_funding_effect() {
    delayed_funding_boundary(
        Role::CecContributor,
        Action::FundCec,
        SignerScheme::CecNative,
    );
}
#[test]
fn actual_external_funding_delay_past_cutoff_never_creates_funding_effect() {
    delayed_funding_boundary(
        Role::ExternalContributor,
        Action::FundExternal,
        SignerScheme::BitcoinP2wshV1,
    );
}

#[test]
fn funding_guard_expires_captured_head_freshness_even_with_far_future_deadline() {
    let f = Fixture::new();
    let mut t = quote().terms;
    t.deadlines.max_observation_age = 4;
    let q = SignedAgreement::sign_from_private_bytes(t, &[1; 32], &[2; 32]).unwrap();
    let (mut e, id, mut a) = accepted_quote(&f, Role::CecContributor, q);
    a.delay_funding_ms = 3500;
    assert_eq!(
        e.execute(
            e.version(),
            [11; 32],
            id,
            Action::FundCec,
            &signer(SignerScheme::CecNative),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Stale
    );
    assert_eq!(a.prepares, 0);
    assert_eq!(a.submits, 0);
}

#[cfg(feature = "local-fault-tests")]
#[test]
fn completion_markers_bracket_both_assured_legs_and_preserve_first_terminal_commit() {
    struct ChildLease(std::process::Child);
    impl Drop for ChildLease {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    for (point, completed) in [("completion-before", false), ("completion-after", true)] {
        let f = Fixture::new();
        let (e, id, _) = accepted(&f, Role::CecContributor);
        drop(e);
        let marker = f.root.join("completion-marker.json");
        let mut child = ChildLease(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "engine::tests::crash_worker", "--ignored"])
                .env("CEC_SWAP_TEST_ROOT", &f.root)
                .env("CEC_SWAP_TEST_EPOCH", epoch().to_string())
                .env("CEC_SWAP_TEST_COMPLETE", "1")
                .env("CEC_SWAP_LOCAL_FAULT_POINT", point)
                .env("CEC_SWAP_LOCAL_FAULT_MARKER", &marker)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !marker.exists() {
            assert!(child.0.try_wait().unwrap().is_none());
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        child.0.kill().unwrap();
        assert_eq!(child.0.wait().unwrap().signal(), Some(libc::SIGKILL));
        let body: serde_json::Value = serde_json::from_slice(&fs::read(&marker).unwrap()).unwrap();
        assert_eq!(body["point"], point);
        assert!(body["action"].is_null());
        let (dir, key) = f.dirs();
        let e = SwapEngine::open(&dir, &key, policy()).unwrap();
        let status = e.status(id).unwrap();
        assert!(matches!(status.cec, LegState::Claimed { .. }));
        assert_eq!(status.workflow == Workflow::Completed, completed);
        assert_eq!(
            completed_record(e.state.records.get(&id).unwrap()),
            completed
        );
        if !completed {
            assert!(matches!(status.external, LegState::Funded(_)));
        }
        let mut r = e.state.records.get(&id).unwrap().clone();
        for (cec_refund, external_refund) in
            [(false, false), (true, true), (false, true), (true, false)]
        {
            let leg = |refund| {
                if refund {
                    LegState::Refunded {
                        locator: vec![1],
                        assurance: Assurance::CanonicalFinalized,
                    }
                } else {
                    LegState::Claimed {
                        locator: vec![1],
                        assurance: Assurance::CanonicalFinalized,
                    }
                }
            };
            let o = r.observation.as_mut().unwrap();
            o.cec = leg(cec_refund);
            o.external = leg(external_refund);
            assert!(completed_record(&r));
            let o = r.observation.as_mut().unwrap();
            o.external = LegState::Refunded {
                locator: vec![1],
                assurance: Assurance::Unconfirmed,
            };
            assert!(!completed_record(&r));
        }
        r.observation.as_mut().unwrap().external = LegState::Unfunded;
        assert!(!completed_record(&r));
    }
}

#[cfg(feature = "local-fault-tests")]
#[test]
fn gated_scheduler_markers_survive_actual_sigkill_on_both_sides_of_exposure_commit() {
    struct ChildLease(std::process::Child);
    impl Drop for ChildLease {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    for (point, expected) in [
        ("exposure-before", DisclosureState::Private),
        ("exposure-after", DisclosureState::PossibleExposure),
    ] {
        let f = Fixture::new();
        let (e, id, _) = accepted(&f, Role::CecContributor);
        drop(e);
        let marker = f.root.join("fault-marker.json");
        let mut child = ChildLease(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "engine::tests::crash_worker", "--ignored"])
                .env("CEC_SWAP_TEST_ROOT", &f.root)
                .env("CEC_SWAP_TEST_EPOCH", epoch().to_string())
                .env("CEC_SWAP_LOCAL_FAULT_POINT", point)
                .env("CEC_SWAP_LOCAL_FAULT_MARKER", &marker)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !marker.exists() {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "fault actor stopped before marker"
            );
            assert!(
                std::time::Instant::now() < deadline,
                "fault marker deadline"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // Marker publication is directory-synchronized before the actor parks.
        unsafe {
            libc::kill(child.0.id() as i32, libc::SIGKILL);
        }
        assert_eq!(child.0.wait().unwrap().signal(), Some(libc::SIGKILL));
        let body: serde_json::Value = serde_json::from_slice(&fs::read(&marker).unwrap()).unwrap();
        assert_eq!(body["point"], point);
        assert_eq!(body["action"], "ClaimExternal");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&marker).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let (dir, key) = f.dirs();
        let e = SwapEngine::open(&dir, &key, policy()).unwrap();
        assert_eq!(e.status(id).unwrap().disclosure, expected);
    }
}

fn base_quote() -> SignedAgreement {
    let mut terms = quote().terms;
    terms.external = ExternalNetwork::BaseUsdc {
        chain_id: 31337,
        token: [11; 20],
        contract: [12; 20],
        bytecode: [13; 32],
        template: [14; 32],
    };
    terms.deadlines.external_refund_earliest = epoch() + 198;
    SignedAgreement::sign_from_private_bytes(terms, &[1; 32], &[2; 32]).unwrap()
}
fn assumption_evidence(o: &Observation, kind: AssumptionFailureKind) -> AssumptionFailureEvidence {
    AssumptionFailureEvidence {
        kind,
        agreement_digest: o.agreement_digest,
        cursor: o.external_cursor.clone(),
        transaction_hash: [21; 32],
        evidence_digest: [22; 32],
        public_claim_digest: hash(&[8; 80]),
    }
}

#[test]
fn issuer_failure_persists_without_rewriting_legs_or_protective_claim_authority() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted_quote(&f, Role::ExternalContributor, base_quote());
    a.funded = true;
    let q = e.state.records[&id].quote.clone();
    let o = a.observe(&q.terms).unwrap();
    a.assumption_failures = vec![assumption_evidence(&o, AssumptionFailureKind::IssuerPaused)];
    let version = e.version();
    // An issuer restriction marker alone is not public preimage evidence.
    assert_eq!(
        e.reconcile(version, id, &mut a).unwrap_err(),
        Error::Observation
    );
    assert_eq!(e.version(), version);
    assert_eq!(e.status(id).unwrap().disclosure, DisclosureState::Private);
    assert!(e.status(id).unwrap().assumption_failures.is_empty());
    a.public = true;
    let status = e.reconcile(e.version(), id, &mut a).unwrap();
    assert_eq!(
        status.reason,
        "EXTERNAL_ISSUER_RESTRICTION_ASSUMPTION_FAILURE"
    );
    assert_eq!(status.disclosure, DisclosureState::ObservedPublic);
    assert!(matches!(status.external, LegState::Funded(_)));
    assert_eq!(status.next_action, Some(Action::ClaimCec));
    let retained = status.assumption_failures;
    // Historical diagnostics remain valid history after their formerly
    // canonical receipt block disappears, without claiming current assurance.
    a.public = false;
    a.external_override = Some(LegState::Reorged {
        previous_locator: vec![9],
    });
    for height in [0, 1] {
        let mut cursor = o.external_cursor.clone();
        cursor.height = height;
        cursor.block_hash = [30; 32];
        a.external_cursor_override = Some(cursor);
        let status = e.reconcile(e.version(), id, &mut a).unwrap();
        assert_eq!(status.assumption_failures, retained);
        assert_eq!(status.disclosure, DisclosureState::ObservedPublic);
        assert_eq!(status.external, a.external_override.clone().unwrap());
        assert_eq!(status.next_action, Some(Action::ClaimCec));
    }
    let local = e.policy.clone();
    drop(e);
    let (dir, key) = f.dirs();
    let mut e = SwapEngine::open(&dir, &key, local).unwrap();
    assert_eq!(
        e.status(id).unwrap().external_cursor.unwrap().block_hash,
        [30; 32]
    );
    assert_eq!(e.status(id).unwrap().assumption_failures, retained);
    // Unpause, a later reorg and disappearance of public transaction bytes do
    // not erase the first restriction evidence or the known public preimage.
    a.public = false;
    a.assumption_failures.clear();
    a.external_override = Some(LegState::Reorged {
        previous_locator: vec![9],
    });
    let status = e.reconcile(e.version(), id, &mut a).unwrap();
    assert_eq!(status.assumption_failures, retained);
    assert_eq!(status.disclosure, DisclosureState::ObservedPublic);
    assert_eq!(status.next_action, Some(Action::ClaimCec));
    let archive = f.root.join("issuer-recovery.age");
    e.export_recovery(&archive).unwrap();
    let local = e.policy.clone();
    drop(e);
    let (dir, key) = f.dirs();
    let e = SwapEngine::open(&dir, &key, local.clone()).unwrap();
    assert_eq!(e.status(id).unwrap().assumption_failures, retained);
    drop(e);
    let mut restored = SwapEngine::import_recovery(
        &f.root.join("restored"),
        &f.root.join("restored-key"),
        &key,
        &archive,
        local,
    )
    .unwrap();
    assert_eq!(restored.status(id).unwrap().assumption_failures, retained);
    assert_eq!(
        restored.status(id).unwrap().disclosure,
        DisclosureState::RestoreUncertain
    );
    assert_eq!(restored.status(id).unwrap().external, LegState::Unknown);
    // A stale archive retains historical diagnostics, never chain assurance.
    restored
        .execute(
            restored.version(),
            [29; 32],
            id,
            Action::ClaimCec,
            &signer(SignerScheme::CecNative),
            &mut a,
            &mut Signers,
        )
        .unwrap();
    assert_eq!(a.prepares, 1);
    assert_eq!(a.submits, 1);
    assert_eq!(restored.status(id).unwrap().assumption_failures, retained);
}

#[test]
fn assumption_evidence_rejects_foreign_unbound_and_unbounded_inputs() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted_quote(&f, Role::ExternalContributor, base_quote());
    a.funded = true;
    a.public = true;
    let q = e.state.records[&id].quote.clone();
    let o = a.observe(&q.terms).unwrap();
    let valid = assumption_evidence(&o, AssumptionFailureKind::RecipientDenied);
    for mutate in 0..7 {
        let mut bad = valid.clone();
        match mutate {
            0 => bad.agreement_digest = [0; 32],
            1 => bad.public_claim_digest = [0; 32],
            2 => bad.public_claim_digest = [24; 32],
            3 => bad.evidence_digest = [0; 32],
            4 => bad.cursor.height += 1,
            5 => bad.cursor.block_hash = [24; 32],
            _ => bad.transaction_hash = [0; 32],
        }
        a.assumption_failures = vec![bad];
        let version = e.version();
        assert_eq!(
            e.reconcile(version, id, &mut a).unwrap_err(),
            Error::Observation
        );
        assert_eq!(e.version(), version);
        assert!(e.status(id).unwrap().assumption_failures.is_empty());
    }
    a.assumption_failures = vec![valid.clone(), valid.clone()];
    assert_eq!(
        e.reconcile(e.version(), id, &mut a).unwrap_err(),
        Error::Observation
    );
    a.assumption_failures.push(valid.clone());
    a.assumption_failures.push(valid.clone());
    assert_eq!(
        e.reconcile(e.version(), id, &mut a).unwrap_err(),
        Error::Limit
    );
    a.assumption_failures = vec![valid];
    e.reconcile(e.version(), id, &mut a).unwrap();
    let mut paused = a.assumption_failures[0].clone();
    paused.kind = AssumptionFailureKind::IssuerPaused;
    let mut transfer = paused.clone();
    transfer.kind = AssumptionFailureKind::TransferFailed;
    a.assumption_failures.extend([paused, transfer]);
    e.reconcile(e.version(), id, &mut a).unwrap();
    let first = e.status(id).unwrap().assumption_failures;
    assert_eq!(first.len(), 3);
    // Repeated new diagnostics of the same kind cannot grow the journal marker
    // list or overwrite its original receipt evidence.
    a.assumption_failures[0].evidence_digest = [25; 32];
    e.reconcile(e.version(), id, &mut a).unwrap();
    assert_eq!(e.status(id).unwrap().assumption_failures, first);
    let bitcoin = quote().terms;
    let mut o = Mock::new().observe(&bitcoin).unwrap();
    let mut wrong_network = first[0].clone();
    wrong_network.agreement_digest = bitcoin.digest().unwrap();
    o.assumption_failures = vec![wrong_network];
    assert_eq!(
        validate_observation(&bitcoin, &branches(), &o).unwrap_err(),
        Error::Observation
    );
}

#[test]
fn old_observation_and_encrypted_record_decode_default_empty_diagnostics() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted(&f, Role::ExternalContributor);
    let o = a.observe(&quote().terms).unwrap();
    let mut raw = serde_json::to_value(&o).unwrap();
    raw.as_object_mut().unwrap().remove("assumption_failures");
    let decoded: Observation = serde_json::from_value(raw).unwrap();
    assert!(decoded.assumption_failures.is_empty());
    let raw = encode(&e.state).unwrap();
    let mut old: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let record = old["records"][0][1].as_object_mut().unwrap();
    record.remove("assumption_failures");
    record
        .get_mut("observation")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("assumption_failures");
    let old = serde_json::to_vec(&old).unwrap();
    e.journal.append(e.version(), &old).unwrap();
    drop(e);
    let (dir, key) = f.dirs();
    let e = SwapEngine::open(&dir, &key, policy()).unwrap();
    assert!(e.status(id).unwrap().assumption_failures.is_empty());
    assert_eq!(e.status(id).unwrap().disclosure, DisclosureState::Private);
}

#[test]
fn delayed_first_secret_export_expires_freshness_far_before_reveal_cutoff() {
    use std::{
        io::Read,
        net::TcpListener,
        time::{Duration, Instant},
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(error) => panic!("bounded fixture connection failed: {}", error.kind()),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).unwrap();
        bytes.len()
    });
    let f = Fixture::new();
    let mut terms = quote().terms;
    terms.deadlines.max_observation_age = 4;
    let cutoff = terms.deadlines.latest_new_exposure;
    let q = SignedAgreement::sign_from_private_bytes(terms, &[1; 32], &[2; 32]).unwrap();
    let (mut e, id, mut a) = accepted_quote(&f, Role::CecContributor, q);
    a.funded = true;
    a.delay_secret_ms = 3500;
    a.secret_export_address = Some(address);
    assert_eq!(
        e.execute(
            e.version(),
            [31; 32],
            id,
            Action::ClaimExternal,
            &signer(SignerScheme::BitcoinP2wshV1),
            &mut a,
            &mut Signers
        )
        .unwrap_err(),
        Error::Stale
    );
    assert!(safety_time().unwrap() + 100 < cutoff);
    assert_eq!(a.secret_exports, 0);
    assert_eq!(a.submits, 0);
    assert_eq!(server.join().unwrap(), 0);
    assert_eq!(
        e.status(id).unwrap().disclosure,
        DisclosureState::PossibleExposure
    );
    assert_eq!(e.status(id).unwrap().pending_effects, 0);
    drop(e);
    let (dir, key) = f.dirs();
    let e = SwapEngine::open(&dir, &key, policy()).unwrap();
    assert_eq!(
        e.status(id).unwrap().disclosure,
        DisclosureState::PossibleExposure
    );
    assert_eq!(e.status(id).unwrap().pending_effects, 0);
}

#[test]
fn first_exposure_caps_each_signed_freshness_bound_and_public_recovery_is_exempt() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted(&f, Role::CecContributor);
    a.funded = true;
    e.reconcile(e.version(), id, &mut a).unwrap();
    let original = e.state.records[&id].clone();
    for which in 0..3 {
        let mut r = original.clone();
        let o = r.observation.as_mut().unwrap();
        match which {
            0 => o.observed_at = epoch() + 9,
            1 => o.cec_cursor.native_time = epoch() - 41,
            _ => o.external_cursor.native_time = epoch() - 11,
        }
        let expected = epoch() + 19;
        let p = e.permit(&r, id, [32; 32], Action::ClaimExternal).unwrap();
        assert_eq!(p.valid_until(), Some(expected));
        assert_eq!(p.fresh_until, Some(expected));
    }
    let mut public = original;
    public.public_evidence = Some([44; 32]);
    public.disclosure = DisclosureState::ObservedPublic;
    let o = public.observation.as_mut().unwrap();
    o.common_now_latest = epoch() + 1000;
    o.observed_at = epoch() - 100;
    o.cec_cursor.native_time = epoch() - 100;
    o.external_cursor.native_time = epoch() - 100;
    let p = e
        .permit(&public, id, [33; 32], Action::ClaimExternal)
        .unwrap();
    assert_eq!(p.valid_until(), None);
    assert_eq!(p.fresh_until, None);
    p.check_disclosure_time().unwrap();
    // Restore uncertainty cannot reconstruct the public-recovery exemption.
    public.public_evidence = None;
    public.disclosure = DisclosureState::RestoreUncertain;
    assert!(matches!(
        e.permit(&public, id, [33; 32], Action::ClaimExternal),
        Err(Error::Stale)
    ));
}

fn eth_quote() -> SignedAgreement {
    let mut a = quote().terms;
    a.schema = 2;
    a.external = ExternalNetwork::EthereumEth {
        chain_id: 31337,
        genesis: [10; 32],
        contract: [11; 20],
        bytecode: [12; 32],
        template: [13; 32],
    };
    a.external_min_receive = a.external_gross;
    a.fees.external_withdrawal_max = 10;
    a.external_claim_destination = vec![3; 20];
    a.external_refund_destination = vec![4; 20];
    a.deadlines.external_refund_earliest = epoch() + 198;
    SignedAgreement::sign(
        a,
        &SigningKey::from_bytes(&[1; 32]),
        &SigningKey::from_bytes(&[2; 32]),
    )
    .unwrap()
}
fn credit(resolution: ExternalResolution, withdrawal: WithdrawalState) -> LegState {
    LegState::WithdrawalCredit {
        locator: vec![9],
        assurance: Assurance::LocalDevelopment,
        beneficiary: match resolution {
            ExternalResolution::Claim => [3; 20],
            ExternalResolution::Refund => [4; 20],
        },
        amount: 1000,
        resolution,
        withdrawal,
    }
}

#[test]
fn static_historical_btc_base_canonical_signatures_and_archive_bytes_unchanged() {
    for (signed, canonical, archive) in [
        (
            include_bytes!("../../fixtures/btc-v1-signed.json").as_slice(),
            include_str!("../../fixtures/btc-v1-canonical.hex"),
            include_bytes!("../../fixtures/btc-v1-archive.json").as_slice(),
        ),
        (
            include_bytes!("../../fixtures/base-v1-signed.json").as_slice(),
            include_str!("../../fixtures/base-v1-canonical.hex"),
            include_bytes!("../../fixtures/base-v1-archive.json").as_slice(),
        ),
    ] {
        let q = SignedAgreement::from_json(signed).unwrap();
        assert_eq!(q.terms.schema, 1);
        assert_eq!(q.terms.fees.external_withdrawal_max, 0);
        assert_eq!(hex::encode(q.terms.canonical().unwrap()), canonical);
        assert_eq!(serde_json::to_vec(&q).unwrap(), signed);
        let state = decode(archive).unwrap();
        assert_eq!(&*encode(&state).unwrap(), archive);
        assert_eq!(
            state.records.keys().next().copied(),
            Some(q.verify().unwrap())
        );
        for r in state.records.values() {
            assert_eq!(r.quote.verify().unwrap(), q.verify().unwrap());
        }
    }
    for (action, tag) in [
        (Action::FundCec, 0),
        (Action::FundExternal, 1),
        (Action::ClaimExternal, 2),
        (Action::ClaimCec, 3),
        (Action::RefundCec, 4),
        (Action::RefundExternal, 5),
    ] {
        assert_eq!(action.tag(), tag);
    }
}

#[test]
fn eth_schema_fee_and_same_chain_id_lane_deployment_binding() {
    let q = eth_quote();
    let mut local = policy();
    local.external = q.terms.external.clone();
    assert!(local.accepts(&q.terms).is_ok());
    assert!(
        q.terms
            .canonical()
            .unwrap()
            .starts_with(b"CEC-SWAP-WHOLE-ORDER-v2\0")
    );
    let mut altered = q.clone();
    altered.terms.fees.external_withdrawal_max += 1;
    assert_eq!(altered.verify(), Err(Error::Signature));
    let mut altered = q.clone();
    altered.terms.schema = 1;
    assert_eq!(altered.terms.validate(), Err(Error::Terms));
    let mut old = quote();
    old.terms.fees.external_withdrawal_max = 1;
    assert_eq!(old.terms.validate(), Err(Error::Terms));
    old.terms.fees.external_withdrawal_max = 0;
    old.terms.schema = 2;
    assert_eq!(old.terms.validate(), Err(Error::Terms));
    let mut base = q.terms.clone();
    base.schema = 1;
    base.fees.external_withdrawal_max = 0;
    base.external = ExternalNetwork::BaseUsdc {
        chain_id: 31337,
        token: [5; 20],
        contract: [11; 20],
        bytecode: [12; 32],
        template: [13; 32],
    };
    assert!(base.validate().is_ok());
    assert_eq!(local.accepts(&base), Err(Error::Network));
    assert_ne!(q.terms.digest().unwrap(), base.digest().unwrap());
    for changed in [
        ExternalNetwork::EthereumEth {
            chain_id: 31337,
            genesis: [20; 32],
            contract: [11; 20],
            bytecode: [12; 32],
            template: [13; 32],
        },
        ExternalNetwork::EthereumEth {
            chain_id: 31337,
            genesis: [10; 32],
            contract: [21; 20],
            bytecode: [12; 32],
            template: [13; 32],
        },
        ExternalNetwork::EthereumEth {
            chain_id: 31337,
            genesis: [10; 32],
            contract: [11; 20],
            bytecode: [22; 32],
            template: [13; 32],
        },
        ExternalNetwork::EthereumEth {
            chain_id: 31337,
            genesis: [10; 32],
            contract: [11; 20],
            bytecode: [12; 32],
            template: [23; 32],
        },
    ] {
        let mut altered = q.clone();
        altered.terms.external = changed;
        assert_eq!(altered.verify(), Err(Error::Signature));
        assert_eq!(local.accepts(&altered.terms), Err(Error::Network));
    }
    for denied in [
        ExternalNetwork::EthereumEth {
            chain_id: 1,
            genesis: [10; 32],
            contract: [11; 20],
            bytecode: [12; 32],
            template: [13; 32],
        },
        ExternalNetwork::EthereumEth {
            chain_id: 31337,
            genesis: [0; 32],
            contract: [11; 20],
            bytecode: [12; 32],
            template: [13; 32],
        },
    ] {
        local.external = denied;
        assert_eq!(local.validate(), Err(Error::ProductionDisabled));
    }
}

#[test]
fn eth_credit_resolution_requires_delivery_and_authorizes_only_beneficiary_role() {
    for (role, resolution, destination) in [
        (Role::CecContributor, ExternalResolution::Claim, [3; 20]),
        (
            Role::ExternalContributor,
            ExternalResolution::Refund,
            [4; 20],
        ),
    ] {
        let f = Fixture::new();
        let (mut e, id, mut a) = accepted_quote(&f, role, eth_quote());
        a.funded = true;
        a.public = true;
        a.external_override = Some(credit(resolution, WithdrawalState::Unpaid));
        let status = e.reconcile(e.version(), id, &mut a).unwrap();
        assert_eq!(status.workflow, Workflow::WithdrawalRequired);
        assert!(!status.external.terminal());
        assert_eq!(
            status.next_action,
            Some(Action::WithdrawExternal { destination })
        );
        let r = e.state.records.get(&id).unwrap();
        assert!(
            gates(
                r,
                Action::WithdrawExternal {
                    destination: [8; 20]
                }
            )
            .is_ok()
        );
        assert_eq!(
            gates(
                r,
                Action::WithdrawExternal {
                    destination: [0; 20]
                }
            ),
            Err(Error::State)
        );
        let mut other = r.clone();
        other.role = if role == Role::CecContributor {
            Role::ExternalContributor
        } else {
            Role::CecContributor
        };
        assert_eq!(
            gates(&other, Action::WithdrawExternal { destination }),
            Err(Error::State)
        );
        assert!(gates(&other, Action::ClaimCec).is_ok() || role == Role::ExternalContributor);
        assert!(
            gates(
                r,
                if resolution == ExternalResolution::Claim {
                    Action::ClaimExternal
                } else {
                    Action::RefundExternal
                }
            )
            .is_err()
        );
        let mut invalid = a.observe(&r.quote.terms).unwrap();
        if let LegState::WithdrawalCredit { beneficiary, .. } = &mut invalid.external {
            *beneficiary = [8; 20];
        }
        assert_eq!(
            validate_observation(&r.quote.terms, &r.branches, &invalid),
            Err(Error::Observation)
        );
        invalid = a.observe(&r.quote.terms).unwrap();
        if let LegState::WithdrawalCredit { amount, .. } = &mut invalid.external {
            *amount = 999;
        }
        assert_eq!(
            validate_observation(&r.quote.terms, &r.branches, &invalid),
            Err(Error::Observation)
        );
        a.external_override = Some(if resolution == ExternalResolution::Claim {
            LegState::Claimed {
                locator: vec![10],
                assurance: Assurance::LocalDevelopment,
            }
        } else {
            LegState::Refunded {
                locator: vec![10],
                assurance: Assurance::LocalDevelopment,
            }
        });
        a.cec_override = a.external_override.clone();
        let status = e.reconcile(e.version(), id, &mut a).unwrap();
        assert_eq!(
            status.workflow,
            if resolution == ExternalResolution::Claim {
                Workflow::Completed
            } else {
                Workflow::Refunded
            }
        );
    }
}

#[test]
fn eth_original_claim_retry_confirms_credit_without_reclaim_or_signer() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted_quote(&f, Role::CecContributor, eth_quote());
    a.funded = true;
    a.lost_response = true;
    assert_eq!(
        e.execute(
            e.version(),
            [21; 32],
            id,
            Action::ClaimExternal,
            &signer(SignerScheme::EvmTransaction),
            &mut a,
            &mut Signers
        )
        .err(),
        Some(Error::Adapter)
    );
    let prepares = a.prepares;
    let submits = a.submits;
    a.external_override = Some(credit(ExternalResolution::Claim, WithdrawalState::Unpaid));
    a.public = true;
    struct Offline;
    impl SignerProvider for Offline {
        fn capabilities(&mut self, _: &SignerRef) -> Result<SignerCapabilities> {
            Err(Error::Signer)
        }
    }
    let receipt = e
        .execute(
            0,
            [21; 32],
            id,
            Action::ClaimExternal,
            &signer(SignerScheme::EvmTransaction),
            &mut a,
            &mut Offline,
        )
        .unwrap();
    assert_eq!(receipt.locator, vec![9]);
    assert_eq!(a.prepares, prepares);
    assert_eq!(a.submits, submits);
    assert_eq!(e.status(id).unwrap().workflow, Workflow::WithdrawalRequired);
}

#[test]
fn eth_failed_withdrawal_requires_exact_reconciliation_before_alternate_intent() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted_quote(&f, Role::CecContributor, eth_quote());
    a.funded = true;
    a.public = true;
    a.external_override = Some(credit(ExternalResolution::Claim, WithdrawalState::Unpaid));
    e.reconcile(e.version(), id, &mut a).unwrap();
    a.lost_response = true;
    let action = Action::WithdrawExternal {
        destination: [3; 20],
    };
    let alternate = Action::WithdrawExternal {
        destination: [8; 20],
    };
    assert_eq!(
        e.execute(
            e.version(),
            [31; 32],
            id,
            action,
            &signer(SignerScheme::EvmTransaction),
            &mut a,
            &mut Signers
        )
        .err(),
        Some(Error::Adapter)
    );
    a.external_override = Some(credit(
        ExternalResolution::Claim,
        WithdrawalState::Failed { locator: vec![9] },
    ));
    assert_eq!(
        e.execute(
            e.version(),
            [32; 32],
            id,
            alternate,
            &signer(SignerScheme::EvmTransaction),
            &mut a,
            &mut Signers
        )
        .err(),
        Some(Error::Intent)
    );
    let submits = a.submits;
    e.execute(
        0,
        [31; 32],
        id,
        action,
        &signer(SignerScheme::EvmTransaction),
        &mut a,
        &mut Signers,
    )
    .unwrap();
    assert_eq!(a.submits, submits);
    assert_eq!(
        e.execute(
            e.version(),
            [31; 32],
            id,
            alternate,
            &signer(SignerScheme::EvmTransaction),
            &mut a,
            &mut Signers
        )
        .err(),
        Some(Error::Intent)
    );
    e.execute(
        e.version(),
        [32; 32],
        id,
        alternate,
        &signer(SignerScheme::EvmTransaction),
        &mut a,
        &mut Signers,
    )
    .unwrap();
    assert_eq!(a.submits, submits + 1);
    a.external_override = Some(credit(
        ExternalResolution::Claim,
        WithdrawalState::Pending { locator: vec![10] },
    ));
    e.reconcile(e.version(), id, &mut a).unwrap();
    assert_eq!(e.status(id).unwrap().next_action, None);
    assert_eq!(
        e.execute(
            e.version(),
            [33; 32],
            id,
            action,
            &signer(SignerScheme::EvmTransaction),
            &mut a,
            &mut Signers
        )
        .err(),
        Some(Error::Intent)
    );
    assert_eq!(
        e.status(id).unwrap().external,
        credit(
            ExternalResolution::Claim,
            WithdrawalState::Pending { locator: vec![10] }
        )
    );
}

#[test]
fn eth_withdrawal_credit_portable_restore_preserves_exact_outbox_and_exposure() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted_quote(&f, Role::CecContributor, eth_quote());
    a.funded = true;
    a.public = true;
    a.external_override = Some(credit(ExternalResolution::Claim, WithdrawalState::Unpaid));
    e.reconcile(e.version(), id, &mut a).unwrap();
    a.lost_response = true;
    let action = Action::WithdrawExternal {
        destination: [8; 20],
    };
    assert!(
        e.execute(
            e.version(),
            [31; 32],
            id,
            action,
            &signer(SignerScheme::EvmTransaction),
            &mut a,
            &mut Signers
        )
        .is_err()
    );
    let archive = f.root.join("recovery.age");
    e.export_recovery(&archive).unwrap();
    let digest = e.state.records[&id].outbox[0].effect.payload_digest;
    let policy = e.policy.clone();
    drop(e);
    let (_, key) = f.dirs();
    let mut restored = SwapEngine::import_recovery(
        &f.root.join("restored-journal"),
        &f.root.join("restored-keyring"),
        &key,
        &archive,
        policy,
    )
    .unwrap();
    assert_eq!(restored.state.schema, 2);
    assert_eq!(
        restored.state.records[&id].outbox[0].effect.payload_digest,
        digest
    );
    assert_eq!(restored.state.records[&id].outbox[0].effect.action, action);
    assert!(restored.status(id).unwrap().secret_exposed);
    let prepares = a.prepares;
    restored
        .execute(
            0,
            [31; 32],
            id,
            action,
            &signer(SignerScheme::EvmTransaction),
            &mut a,
            &mut Signers,
        )
        .unwrap();
    assert_eq!(a.prepares, prepares);
    assert_eq!(
        restored.status(id).unwrap().workflow,
        Workflow::WithdrawalRequired
    );
}

#[test]
fn eth_funding_reserves_resolution_plus_delivery_gas_without_principal_reduction() {
    struct Limited {
        reserve: u128,
        withdrawal: bool,
    }
    impl SignerProvider for Limited {
        fn capabilities(&mut self, reference: &SignerRef) -> Result<SignerCapabilities> {
            let mut cap = Signers.capabilities(reference)?;
            cap.available_fee_reserve = self.reserve;
            if !self.withdrawal {
                cap.actions.retain(|a| !a.is_withdrawal());
            }
            Ok(cap)
        }
    }
    for (role, required) in [(Role::CecContributor, 20), (Role::ExternalContributor, 30)] {
        let f = Fixture::new();
        let (e, id, _) = accepted_quote(&f, role, eth_quote());
        let r = &e.state.records[&id];
        assert_eq!(
            validate_recovery_signers(
                r,
                &mut Limited {
                    reserve: required - 1,
                    withdrawal: true
                }
            ),
            Err(Error::Signer)
        );
        assert!(
            validate_recovery_signers(
                r,
                &mut Limited {
                    reserve: required,
                    withdrawal: true
                }
            )
            .is_ok()
        );
        assert_eq!(
            validate_recovery_signers(
                r,
                &mut Limited {
                    reserve: 100,
                    withdrawal: false
                }
            ),
            Err(Error::Signer)
        );
        assert_eq!(r.quote.terms.external_gross, 1000);
        assert_eq!(r.quote.terms.external_min_receive, 1000);
    }
}

#[test]
fn eth_resolution_execution_keeps_delivery_gas_when_reserve_falls_after_funding() {
    struct Limited;
    impl SignerProvider for Limited {
        fn capabilities(&mut self, reference: &SignerRef) -> Result<SignerCapabilities> {
            let mut cap = Signers.capabilities(reference)?;
            cap.available_fee_reserve = 19;
            Ok(cap)
        }
    }
    for (role, action) in [
        (Role::CecContributor, Action::ClaimExternal),
        (Role::ExternalContributor, Action::RefundExternal),
    ] {
        let f = Fixture::new();
        let (mut e, id, mut a) = accepted_quote(&f, role, eth_quote());
        a.funded = true;
        let version = e.version();
        assert_eq!(
            e.execute(
                version,
                [81; 32],
                id,
                action,
                &signer(SignerScheme::EvmTransaction),
                &mut a,
                &mut Limited
            )
            .err(),
            Some(Error::Fee)
        );
        assert_eq!(a.prepares, 0);
        assert_eq!(a.submits, 0);
        assert_eq!(e.version(), version);
    }
}

#[test]
fn review_original_failed_after_replacement_allows_alternate_but_not_stale_operation() {
    let f = Fixture::new();
    let (mut e, id, mut a) = accepted_quote(&f, Role::CecContributor, eth_quote());
    a.funded = true;
    a.public = true;
    a.external_override = Some(credit(ExternalResolution::Claim, WithdrawalState::Unpaid));
    e.reconcile(e.version(), id, &mut a).unwrap();
    let original = Action::WithdrawExternal {
        destination: [3; 20],
    };
    let alternate = Action::WithdrawExternal {
        destination: [8; 20],
    };
    let signer = signer(SignerScheme::EvmTransaction);
    e.execute(
        e.version(),
        [61; 32],
        id,
        original,
        &signer,
        &mut a,
        &mut Signers,
    )
    .unwrap();
    let digest = e.state.records[&id].outbox[0].effect.payload_digest;
    a.external_override = Some(credit(
        ExternalResolution::Claim,
        WithdrawalState::Pending { locator: vec![9] },
    ));
    a.receipt_locator = vec![10];
    e.replace(
        e.version(),
        [62; 32],
        id,
        digest,
        5,
        &signer,
        &mut a,
        &mut Signers,
    )
    .unwrap();
    assert_eq!(
        e.state.records[&id].outbox[1].effect.replacement_of,
        Some(digest)
    );
    // The original version is canonically mined and fails; the higher-fee
    // replacement has only a submission acknowledgement, never a payment.
    a.external_override = Some(credit(
        ExternalResolution::Claim,
        WithdrawalState::Failed { locator: vec![9] },
    ));
    a.receipt_locator = vec![11];
    e.execute(
        e.version(),
        [63; 32],
        id,
        alternate,
        &signer,
        &mut a,
        &mut Signers,
    )
    .unwrap();
    assert_eq!(e.state.records[&id].outbox[2].effect.replacement_of, None);
    // Even if an observation retained the old failed receipt, it cannot
    // authorize another operation while the newer distinct operation exists.
    assert_eq!(
        e.execute(
            e.version(),
            [64; 32],
            id,
            original,
            &signer,
            &mut a,
            &mut Signers
        )
        .err(),
        Some(Error::Intent)
    );
    a.external_override = Some(credit(
        ExternalResolution::Claim,
        WithdrawalState::Pending { locator: vec![11] },
    ));
    assert_eq!(
        e.execute(
            e.version(),
            [65; 32],
            id,
            original,
            &signer,
            &mut a,
            &mut Signers
        )
        .err(),
        Some(Error::Intent)
    );
}

#[test]
fn review_full_u128_eth_status_credit_and_archive_roundtrip_losslessly() {
    for amount in [
        u64::MAX as u128,
        u64::MAX as u128 + 1,
        100_000_000_000_000_000_000,
        u128::MAX,
    ] {
        let f = Fixture::new();
        let mut q = eth_quote();
        q.terms.external_gross = amount;
        q.terms.external_min_receive = amount;
        let q = SignedAgreement::sign(
            q.terms,
            &SigningKey::from_bytes(&[1; 32]),
            &SigningKey::from_bytes(&[2; 32]),
        )
        .unwrap();
        let (mut e, id, mut a) = accepted_quote(&f, Role::CecContributor, q);
        let mut credit = credit(ExternalResolution::Claim, WithdrawalState::Unpaid);
        if let LegState::WithdrawalCredit {
            amount: credited, ..
        } = &mut credit
        {
            *credited = amount;
        }
        a.external_override = Some(credit.clone());
        e.reconcile(e.version(), id, &mut a).unwrap();
        let status = e.status(id).unwrap();
        let value = serde_json::to_value(&status).unwrap();
        let wrapped = serde_json::json!({"status": status});
        assert_eq!(wrapped["status"], value);
        if amount <= u64::MAX as u128 {
            assert_eq!(value["external_gross"].as_u64(), Some(amount as u64));
            assert_eq!(
                value["external"]["WithdrawalCredit"]["amount"].as_u64(),
                Some(amount as u64)
            );
        } else {
            assert_eq!(
                value["external_gross"].as_str(),
                Some(amount.to_string().as_str())
            );
            assert_eq!(
                value["external_min_receive"].as_str(),
                Some(amount.to_string().as_str())
            );
            assert_eq!(
                value["external"]["WithdrawalCredit"]["amount"].as_str(),
                Some(amount.to_string().as_str())
            );
        }
        let decoded: Status = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.external_gross, amount);
        assert_eq!(decoded.external_min_receive, amount);
        assert_eq!(decoded.external, credit);
        let raw = encode(&e.state).unwrap();
        let archived = decode(&raw).unwrap();
        assert_eq!(archived.records[&id].quote.terms.external_gross, amount);
        assert_eq!(
            archived.records[&id].observation.as_ref().unwrap().external,
            credit
        );
        assert_eq!(&*encode(&archived).unwrap(), &*raw);
        let json = serde_json::to_vec(&credit).unwrap();
        assert_eq!(serde_json::from_slice::<LegState>(&json).unwrap(), credit);
    }
}

#[test]
fn review_v1_large_status_stays_numeric_and_amount_codec_rejects_lossy_inputs() {
    let f = Fixture::new();
    let mut q = quote().terms;
    q.external = ExternalNetwork::BaseUsdc {
        chain_id: 31337,
        token: [11; 20],
        contract: [12; 20],
        bytecode: [13; 32],
        template: [14; 32],
    };
    q.external_gross = u128::MAX;
    q.external_min_receive = u128::MAX;
    q.deadlines.external_refund_earliest = epoch() + 198;
    let q = SignedAgreement::sign(
        q,
        &SigningKey::from_bytes(&[1; 32]),
        &SigningKey::from_bytes(&[2; 32]),
    )
    .unwrap();
    let (e, id, _) = accepted_quote(&f, Role::CecContributor, q);
    let status = e.status(id).unwrap();
    let bytes = serde_json::to_vec(&status).unwrap();
    let json = std::str::from_utf8(&bytes).unwrap();
    assert!(json.contains(&format!("\"external_gross\":{}", u128::MAX)));
    assert!(json.contains(&format!("\"external_min_receive\":{}", u128::MAX)));
    let decoded: Status = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(decoded.schema, 1);
    assert_eq!(decoded.external_gross, u128::MAX);
    assert_eq!(serde_json::to_vec(&decoded).unwrap(), bytes);

    let base =
        serde_json::to_value(credit(ExternalResolution::Claim, WithdrawalState::Unpaid)).unwrap();
    for rejected in [
        serde_json::json!(1.0),
        serde_json::json!(1e20),
        serde_json::json!(-1),
        serde_json::json!(true),
        serde_json::Value::Null,
        serde_json::json!(""),
        serde_json::json!("00"),
        serde_json::json!("+1"),
        serde_json::json!("-1"),
        serde_json::json!("1.0"),
        serde_json::json!(" 1"),
        serde_json::json!("1 "),
        serde_json::json!("340282366920938463463374607431768211456"),
    ] {
        let mut value = base.clone();
        value["WithdrawalCredit"]["amount"] = rejected;
        assert!(serde_json::from_value::<LegState>(value).is_err());
    }
    for accepted in [serde_json::json!(1000), serde_json::json!("1000")] {
        let mut value = base.clone();
        value["WithdrawalCredit"]["amount"] = accepted;
        assert_eq!(
            serde_json::from_value::<LegState>(value).unwrap(),
            credit(ExternalResolution::Claim, WithdrawalState::Unpaid)
        );
    }
}
