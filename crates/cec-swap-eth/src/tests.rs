use super::*;
use cec_swap_base::transaction::{address_for_key, sign_local, verify_signed};
use cec_swap_core::adapter::{Action, SignerRef, SignerScheme};

fn terms() -> Terms {
    Terms {
        funder: [1; 20],
        recipient: [2; 20],
        refund_recipient: [3; 20],
        amount: 100,
        hashlock: hash_secret(&[7; 32]).unwrap(),
        refund_at: 200,
        nonce: [4; 32],
        offer: [5; 32],
    }
}
#[test]
fn native_eth_identifier_binds_all_terms_and_domain() {
    let t = terms();
    let id = t.id(31337, [6; 20]);
    let mut variants = vec![];
    for n in 0..8 {
        let mut v = t.clone();
        match n {
            0 => v.funder[0] ^= 1,
            1 => v.recipient[0] ^= 1,
            2 => v.refund_recipient[0] ^= 1,
            3 => v.amount += 1,
            4 => v.hashlock[0] ^= 1,
            5 => v.refund_at += 1,
            6 => v.nonce[0] ^= 1,
            7 => v.offer[0] ^= 1,
            _ => unreachable!(),
        }
        variants.push(v)
    }
    for v in variants {
        assert_ne!(id, v.id(31337, [6; 20]))
    }
    assert_ne!(id, t.id(1, [6; 20]));
    assert_ne!(id, t.id(31337, [8; 20]));
    let base = cec_swap_base::Terms {
        funder: t.funder,
        recipient: t.recipient,
        amount: t.amount,
        hashlock: t.hashlock,
        refund_at: t.refund_at,
        nonce: t.nonce,
        offer: t.offer,
    };
    assert_ne!(id, base.id(31337, [6; 20], [9; 20]));
    assert_eq!(t.fund_calldata().len(), 228);
    assert_eq!(withdraw_calldata(id, [8; 20]).len(), 68);
}
#[test]
fn native_eth_public_networks_and_empty_identity_fail_closed() {
    let local = Identity {
        chain: 31337,
        genesis: [1; 32],
        escrow: [2; 20],
        escrow_code_hash: [3; 32],
        local_fixture: true,
    };
    assert!(local.permit_write().is_ok());
    for chain in [1, 11155111, 8453, 84532, 0] {
        let mut i = local.clone();
        i.chain = chain;
        assert_eq!(i.permit_write(), Err(Error::ProductionDisabled));
    }
    let mut i = local.clone();
    i.genesis = [0; 32];
    assert_eq!(i.validate(), Err(Error::Network));
    let mut i = local;
    i.local_fixture = false;
    assert_eq!(i.validate(), Err(Error::ProductionDisabled));
    assert!(
        FinalityPolicy {
            synthetic_local: false,
            ..FinalityPolicy::default()
        }
        .validate()
        .is_err()
    );
    assert_ne!(
        FinalityPolicy::default().digest(31337),
        cec_swap_base::FinalityPolicy {
            maximum_head_age: 60,
            maximum_ancestry: 8192,
            synthetic_local: true
        }
        .digest(31337)
    );
}
#[test]
fn native_principal_and_recovery_gas_have_exact_checked_reservations() {
    let key = [7; 32];
    let signer = address_for_key(&key).unwrap();
    let input = terms().fund_calldata();
    let plan = TransactionPlan {
        chain: 31337,
        signer,
        to: [8; 20],
        value: 100,
        nonce: 0,
        calldata_digest: digest(&input),
        gas: 50,
        max_fee: 2,
        priority_fee: 1,
        l1_fee_cap: 0,
    };
    assert_eq!(plan.maximum_cost().unwrap(), 200);
    let mut book = NonceBook::default();
    assert!(book.reserve(plan.clone(), 0, 249, 50).is_err());
    assert!(book.reserve(plan.clone(), 0, 250, 50).is_ok());
    assert!(book.reserve(plan.clone(), 0, 250, 50).is_ok());
    assert_eq!(book.pending.len(), 1);
    let signed = sign_local(&plan, &input, &key).unwrap();
    assert!(verify_signed(&signed, &plan, &input).is_ok());
    for n in 0..8 {
        let mut changed = plan.clone();
        match n {
            0 => changed.chain += 1,
            1 => changed.signer[0] ^= 1,
            2 => changed.to[0] ^= 1,
            3 => changed.value += 1,
            4 => changed.nonce += 1,
            5 => changed.gas += 1,
            6 => changed.max_fee += 1,
            7 => changed.priority_fee += 1,
            _ => unreachable!(),
        }
        assert!(verify_signed(&signed, &changed, &input).is_err());
    }
    let mut changed = input.clone();
    changed[10] ^= 1;
    assert!(verify_signed(&signed, &plan, &changed).is_err());
    let mut overflow = plan;
    overflow.value = u128::MAX;
    assert!(overflow.maximum_cost().is_err());
}
#[test]
fn terms_enforce_nonzero_exact_principal_and_expiry() {
    let t = terms();
    assert!(t.validate([6; 20], 199).is_ok());
    assert_eq!(t.validate([6; 20], 200), Err(Error::Terms));
    let mut zero = t;
    zero.amount = 0;
    assert_eq!(zero.validate([6; 20], 100), Err(Error::Terms));
    assert!(hash_secret(&[1; 31]).is_err());
    assert!(hash_secret(&[1; 33]).is_err());
}

#[cfg(feature = "local-fault-tests")]
mod local {
    use super::*;
    use crate::pair::{LocalFault, PairAdapter};
    use cec_swap_core::{
        Secret,
        adapter::*,
        engine::{BranchArtifacts, LocalPolicy, SwapEngine},
        terms::*,
    };
    use std::{
        fs::File,
        io::Read,
        net::{SocketAddr, TcpListener},
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        time::{Duration, SystemTime, UNIX_EPOCH},
    };
    struct OwnedAnvil(Child);
    impl Drop for OwnedAnvil {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    struct NativeFixture {
        funded: bool,
    }
    impl NativeCecLeg for NativeFixture {
        fn observe_native(&mut self, a: &Agreement) -> Result<(LegState, Cursor, u64, u64)> {
            let now = now();
            Ok((
                if self.funded {
                    LegState::Funded(FundedLeg {
                        agreement_digest: a.digest()?,
                        locator: vec![10],
                        assurance: Assurance::LocalDevelopment,
                        block_hash: [1; 32],
                        cec_branches: Some([digest(&[11]), digest(&[12])]),
                    })
                } else {
                    LegState::Unfunded
                },
                Cursor {
                    height: 1,
                    block_hash: [1; 32],
                    parent_hash: [0; 32],
                    native_time: now,
                    undo_digest: [0; 32],
                },
                now,
                now,
            ))
        }
        fn validate_native_artifacts(&mut self, _: &Agreement, c: &[u8], r: &[u8]) -> Result<()> {
            if c == [11] && r == [12] {
                Ok(())
            } else {
                Err(Error::Adapter)
            }
        }
        fn validate_native_lock(&mut self, _: &Agreement, b: &[u8]) -> Result<()> {
            if b == [10] {
                Ok(())
            } else {
                Err(Error::Adapter)
            }
        }
        fn prepare_native(
            &mut self,
            _: &Agreement,
            _: Action,
            _: Hash,
            _: &SignerRef,
            _: Option<&ExposurePermit<'_>>,
        ) -> Result<PreparedEffect> {
            Err(Error::Adapter)
        }
        fn validate_native_effect(&mut self, _: &Agreement, _: &PreparedEffect) -> Result<()> {
            Err(Error::Adapter)
        }
        fn submit_native(
            &mut self,
            _: &PreparedEffect,
            _: Option<&ExposurePermit<'_>>,
        ) -> Result<cec_swap_core::adapter::Receipt> {
            Err(Error::Adapter)
        }
    }
    struct Signers;
    impl SignerProvider for Signers {
        fn capabilities(&mut self, s: &SignerRef) -> Result<SignerCapabilities> {
            Ok(SignerCapabilities {
                reference: s.clone(),
                actions: vec![
                    Action::ClaimExternal,
                    Action::WithdrawExternal {
                        destination: [0; 20],
                    },
                ],
                max_fee: 10_000_000_000_000_000,
                available_fee_reserve: 1_000_000_000_000_000_000,
            })
        }
    }
    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }
    fn fresh_key() -> Secret {
        let mut b = [0; 32];
        File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut b)
            .unwrap();
        Secret::from_bytes(b)
    }
    fn signer(address: Address) -> SignerRef {
        SignerRef {
            provider: "local-eth-software".into(),
            key_reference: hx(&address),
            scheme: SignerScheme::EvmTransaction,
        }
    }
    fn rpc(endpoint: SocketAddr) -> LocalRpc {
        LocalRpc::new(endpoint).unwrap()
    }
    fn receipt(rpc: &LocalRpc, tx: Hash) -> serde_json::Value {
        let start = std::time::Instant::now();
        loop {
            let v = rpc
                .call("eth_getTransactionReceipt", json!([hx(&tx)]))
                .unwrap();
            if !v.is_null() {
                return v;
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "component receipt timeout"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    fn deploy(rpc: &LocalRpc, faucet: Address, code: &str) -> Address {
        let tx = hh(&rpc
            .call(
                "eth_sendTransaction",
                json!([{"from":hx(&faucet),"data":code,"gas":"0x600000"}]),
            )
            .unwrap())
        .unwrap();
        let v = receipt(rpc, tx);
        assert_eq!(quantity(&v["status"]).unwrap(), 1);
        raw(&v["contractAddress"]).unwrap().try_into().unwrap()
    }
    fn age_objects(path: &Path) -> usize {
        std::fs::read_dir(path)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .path()
                    .extension()
                    .is_some_and(|s| s == "age")
            })
            .count()
    }
    fn make_pair(
        endpoint: SocketAddr,
        id: &Identity,
        t: &Terms,
        addr: Address,
        key: &Secret,
        path: &Path,
    ) -> PairAdapter<NativeFixture> {
        std::fs::create_dir_all(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut p = PairAdapter::create(
            NativeFixture { funded: false },
            rpc(endpoint),
            id.clone(),
            t.clone(),
            signer(addr),
            addr,
            0,
            &path.join("journal"),
            &path.join("keyring"),
            t.offer,
        )
        .unwrap();
        p.set_signer_key(key.clone()).unwrap();
        p
    }
    fn agreement(id: &Identity, funder: Address, recipient: Address) -> Agreement {
        let n = now();
        Agreement {
            schema: 2,
            protocol: 1,
            cec_genesis: [1; 32],
            cec_network: [2; 32],
            cec_configuration: [3; 32],
            native_suite: 1,
            native_profile: [4; 32],
            external: ExternalNetwork::EthereumEth {
                chain_id: 31337,
                genesis: id.genesis,
                contract: id.escrow,
                bytecode: id.escrow_code_hash,
                template: domain(),
            },
            cec_gross: 100,
            cec_min_receive: 99,
            external_gross: 100_000_000_000_000_000,
            external_min_receive: 100_000_000_000_000_000,
            fees: FeePolicy {
                cec_native_fee: 1,
                external_funding_max: 10_000_000_000_000_000,
                external_claim_max: 10_000_000_000_000_000,
                external_refund_max: 10_000_000_000_000_000,
                external_withdrawal_max: 10_000_000_000_000_000,
                cec_payer: Role::CecContributor,
                external_payer: Role::ExternalContributor,
            },
            cec_claim_destination: vec![1; 43],
            cec_refund_destination: vec![2; 43],
            external_claim_destination: recipient.to_vec(),
            external_refund_destination: funder.to_vec(),
            hashlock: hash_secret(&[0; 32]).unwrap(),
            cec_expiry: n + 1000,
            cec_activation_cutoff: n + 100,
            cec_minimum_remaining: 900,
            cec_fee_policy: [5; 32],
            external_expiry: n + 300,
            quote_expiry: n + 250,
            confirmation_policy: FinalityPolicy::default().digest(31337),
            deadlines: DeadlinePolicy {
                cec_refund_earliest: n + 990,
                external_refund_earliest: n + 290,
                external_refund_latest: n + 310,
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
                latest_new_exposure: n + 245,
            },
            nonce: [3; 32],
            cec_identity: [
                138, 136, 227, 221, 116, 9, 241, 149, 253, 82, 219, 45, 60, 186, 93, 114, 202, 103,
                9, 191, 29, 148, 18, 27, 243, 116, 136, 1, 180, 15, 111, 92,
            ],
            external_identity: [
                129, 57, 119, 14, 168, 125, 23, 95, 86, 163, 84, 102, 195, 76, 126, 204, 203, 141,
                138, 145, 180, 238, 55, 162, 93, 246, 15, 91, 143, 201, 179, 148,
            ],
            adapter_version: 1,
        }
    }
    #[test]
    #[ignore = "actual Anvil native ETH component; CEC leg explicitly fixture"]
    fn actual_anvil_crash_credit_withdrawal_restore_and_reorg() {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.local/native-eth-swaps-v1/adapter")
            .join(format!(
                "component-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        drop(listener);
        let log = File::create(base.join("anvil.log")).unwrap();
        let child = Command::new("anvil")
            .args([
                "--host",
                "127.0.0.1",
                "--port",
                &endpoint.port().to_string(),
                "--chain-id",
                "31337",
                "--silent",
            ])
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        let _owned = OwnedAnvil(child);
        let start = std::time::Instant::now();
        let observer = loop {
            if let Ok(r) = LocalRpc::new(endpoint) {
                break r;
            }
            assert!(start.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(50));
        };
        let accounts = observer.call("eth_accounts", json!([])).unwrap();
        let faucet: Address = raw(&accounts[0]).unwrap().try_into().unwrap();
        let artifact: Value = serde_json::from_reader(
            File::open(
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../contracts/native-eth-swap/artifacts/NativeEthSwap.bytecode.json"),
            )
            .unwrap(),
        )
        .unwrap();
        let escrow = deploy(&observer, faucet, artifact["creation"].as_str().unwrap());
        let id = Identity::from_rpc(&observer, escrow).unwrap();
        let funder_key = fresh_key();
        let recipient_key = fresh_key();
        let funder = address_for_key(funder_key.as_bytes()).unwrap();
        let recipient = address_for_key(recipient_key.as_bytes()).unwrap();
        for target in [funder, recipient] {
            let tx = hh(&observer
                .call(
                    "eth_sendTransaction",
                    json!([{"from":hx(&faucet),"to":hx(&target),"value":"0xde0b6b3a7640000"}]),
                )
                .unwrap())
            .unwrap();
            receipt(&observer, tx);
        }
        let a = agreement(&id, funder, recipient);
        a.validate().unwrap();
        let swap = a.digest().unwrap();
        let t = Terms {
            funder,
            recipient,
            refund_recipient: funder,
            amount: a.external_gross,
            hashlock: a.hashlock,
            refund_at: a.external_expiry,
            nonce: a.nonce,
            offer: swap,
        };
        let mut fund = make_pair(endpoint, &id, &t, funder, &funder_key, &base.join("funder"));
        let mut receive = make_pair(
            endpoint,
            &id,
            &t,
            recipient,
            &recipient_key,
            &base.join("recipient"),
        );
        let initial_objects = age_objects(&base.join("recipient/journal"));
        for _ in 0..40 {
            assert!(matches!(
                receive.observe(&a).unwrap().external,
                LegState::Unfunded
            ))
        }
        assert_eq!(
            age_objects(&base.join("recipient/journal")),
            initial_objects
        );
        let mut engine = SwapEngine::create(
            &base.join("engine"),
            &base.join("engine-keyring"),
            LocalPolicy {
                cec_genesis: a.cec_genesis,
                cec_network: a.cec_network,
                cec_configuration: a.cec_configuration,
                native_profile: a.native_profile,
                external: a.external.clone(),
            },
        )
        .unwrap();
        engine
            .accept(
                engine.version(),
                [42; 32],
                SignedAgreement::sign_from_private_bytes(a.clone(), &[1; 32], &[2; 32]).unwrap(),
                Role::CecContributor,
                Some(Secret::from_bytes([0; 32])),
                Secret::from_bytes([43; 32]),
                BranchArtifacts {
                    claim: vec![11],
                    refund: vec![12],
                    lock: vec![10],
                },
                vec![signer(recipient)],
                &mut receive,
            )
            .unwrap();
        fund.inject_fault(LocalFault::BeforeSign);
        match fund.prepare_fixture_funding(&a, [1; 32], &signer(funder)) {
            Err(e) => assert_eq!(e, Error::Io),
            Ok(_) => panic!("fault not reached"),
        };
        drop(fund);
        let mut fund = PairAdapter::open(
            NativeFixture { funded: false },
            rpc(endpoint),
            id.clone(),
            t.clone(),
            signer(funder),
            funder,
            0,
            &base.join("funder/journal"),
            &base.join("funder/keyring"),
        )
        .unwrap();
        fund.set_signer_key(funder_key.clone()).unwrap();
        let opened_objects = age_objects(&base.join("funder/journal"));
        for _ in 0..40 {
            assert!(matches!(
                fund.observe(&a).unwrap().external,
                LegState::Unfunded
            ))
        }
        assert_eq!(age_objects(&base.join("funder/journal")), opened_objects);
        fund.inject_fault(LocalFault::AfterSignedPersistence);
        match fund.prepare_fixture_funding(&a, [1; 32], &signer(funder)) {
            Err(e) => assert_eq!(e, Error::Io),
            Ok(_) => panic!("fault not reached"),
        };
        let retained = fund.recovery_bytes().unwrap();
        drop(fund);
        std::fs::create_dir(base.join("funder-restored")).unwrap();
        std::fs::set_permissions(
            base.join("funder-restored"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let mut fund = PairAdapter::restore(
            NativeFixture { funded: false },
            rpc(endpoint),
            id.clone(),
            t.clone(),
            signer(funder),
            funder,
            0,
            &base.join("funder-restored/journal"),
            &base.join("funder-restored/keyring"),
            swap,
            &retained,
        )
        .unwrap();
        fund.set_signer_key(funder_key.clone()).unwrap();
        let effect = fund
            .prepare_fixture_funding(&a, [1; 32], &signer(funder))
            .unwrap();

        assert!(effect.fee < t.amount);
        observer.call("evm_setAutomine", json!([false])).unwrap();
        let injected = TransactionPlan {
            chain: 31337,
            signer: funder,
            to: [99; 20],
            value: 1,
            nonce: 3,
            calldata_digest: digest(&[]),
            gas: 21000,
            max_fee: 10_000_000_000,
            priority_fee: 2_000_000_000,
            l1_fee_cap: 0,
        };
        let injected = sign_local(&injected, &[], funder_key.as_bytes()).unwrap();
        observer
            .call("eth_sendRawTransaction", json!([hx(&injected)]))
            .unwrap();
        assert!(matches!(
            fund.submit_fixture_funding(&effect),
            Err(Error::NonceConflict)
        ));
        observer
            .call("anvil_dropTransaction", json!([hx(&code_hash(&injected))]))
            .unwrap();
        // Anvil's dropTransaction leaves this nonce-gap transaction in its
        // pool; remove only this deliberately injected test account's pool.
        observer
            .call("anvil_removePoolTransactions", json!([hx(&funder)]))
            .unwrap();
        observer.call("evm_setAutomine", json!([true])).unwrap();
        fund.inject_fault(LocalFault::BeforeBroadcast);
        assert!(matches!(
            fund.submit_fixture_funding(&effect),
            Err(Error::Io)
        ));
        assert!(matches!(
            fund.observe(&a).unwrap().external,
            LegState::FundingPending { .. }
        ));
        observer.call("evm_setAutomine", json!([false])).unwrap();
        let first_submission = fund.submit_fixture_funding(&effect).unwrap();
        assert!(matches!(
            fund.observe(&a).unwrap().external,
            LegState::FundingPending { .. }
        ));
        let previous = effect;
        let effect = fund
            .prepare_fixture_replacement(
                &a,
                &previous,
                previous.fee.checked_mul(2).unwrap(),
                [9; 32],
                &signer(funder),
            )
            .unwrap();
        assert_eq!(effect.replacement_of, Some(previous.payload_digest));
        let funding = fund.submit_fixture_funding(&effect).unwrap();
        assert_ne!(funding.locator, first_submission.locator);
        observer.call("evm_mine", json!([])).unwrap();
        observer.call("evm_setAutomine", json!([true])).unwrap();
        receipt(&observer, funding.locator.clone().try_into().unwrap());
        assert!(matches!(
            receive.observe(&a).unwrap().external,
            LegState::Funded(_)
        ));
        assert!(matches!(
            fund.observe(&a).unwrap().external,
            LegState::Funded(_)
        ));
        let funded_objects = age_objects(&base.join("funder-restored/journal"));
        for _ in 0..40 {
            assert!(matches!(
                fund.observe(&a).unwrap().external,
                LegState::Funded(_)
            ))
        }
        assert_eq!(
            age_objects(&base.join("funder-restored/journal")),
            funded_objects
        );
        let accounting = fund.external_accounting().unwrap();
        assert_eq!(accounting.active_liabilities, t.amount);
        assert_eq!(accounting.unpaid_credits, 0);
        receive.native.funded = true;
        fund.native.funded = true;
        receive.inject_fault(LocalFault::AfterBroadcast);
        assert!(matches!(
            engine.execute(
                engine.version(),
                [2; 32],
                swap,
                Action::ClaimExternal,
                &signer(recipient),
                &mut receive,
                &mut Signers
            ),
            Err(Error::Io)
        ));
        let state: Value = serde_json::from_slice(&receive.recovery_bytes().unwrap()).unwrap();
        let claim: PreparedEffect = serde_json::from_value(
            state["prepared"]
                .as_object()
                .unwrap()
                .values()
                .find(|v| v["action"] == json!("ClaimExternal"))
                .unwrap()["signed"]
                .clone(),
        )
        .unwrap();
        receipt(&observer, code_hash(&claim.payload));
        let submitted = engine
            .execute(
                engine.version(),
                [2; 32],
                swap,
                Action::ClaimExternal,
                &signer(recipient),
                &mut receive,
                &mut Signers,
            )
            .unwrap();
        assert_eq!(submitted.locator, code_hash(&claim.payload));
        let credit = receive.observe(&a).unwrap();
        assert!(
            matches!(credit.external,LegState::WithdrawalCredit{amount,resolution:ExternalResolution::Claim,withdrawal:WithdrawalState::Unpaid,..} if amount==t.amount)
        );
        let ac = receive.external_accounting().unwrap();
        assert_eq!(ac.active_liabilities, 0);
        assert_eq!(ac.unpaid_credits, t.amount);
        let reject = deploy(&observer, faucet, "0x6005600c60003960056000f360006000fd");
        let submitted = engine
            .execute(
                engine.version(),
                [3; 32],
                swap,
                Action::WithdrawExternal {
                    destination: reject,
                },
                &signer(recipient),
                &mut receive,
                &mut Signers,
            )
            .unwrap();
        receipt(&observer, submitted.locator.try_into().unwrap());
        let failed = receive.observe(&a).unwrap();
        assert!(matches!(
            failed.external,
            LegState::WithdrawalCredit {
                withdrawal: WithdrawalState::Failed { .. },
                ..
            }
        ));
        let raw_recovery = receive.recovery_bytes().unwrap();
        drop(receive);
        std::fs::create_dir(base.join("recipient-restored")).unwrap();
        std::fs::set_permissions(
            base.join("recipient-restored"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let mut receive = PairAdapter::restore(
            NativeFixture { funded: false },
            rpc(endpoint),
            id.clone(),
            t.clone(),
            signer(recipient),
            recipient,
            0,
            &base.join("recipient-restored/journal"),
            &base.join("recipient-restored/keyring"),
            swap,
            &raw_recovery,
        )
        .unwrap();
        receive.set_signer_key(recipient_key.clone()).unwrap();
        assert!(matches!(
            receive.observe(&a).unwrap().external,
            LegState::WithdrawalCredit {
                withdrawal: WithdrawalState::Failed { .. },
                ..
            }
        ));
        // Dedicated EOA scope rejects creating a second journal after any
        // signed nonce has been consumed, even if the account remains funded.
        assert!(matches!(
            PairAdapter::create(
                NativeFixture { funded: false },
                rpc(endpoint),
                id.clone(),
                t.clone(),
                signer(recipient),
                recipient,
                0,
                &base.join("reused/journal"),
                &base.join("reused/keyring"),
                swap
            ),
            Err(Error::NonceConflict)
        ));
        let snapshot = observer.call("evm_snapshot", json!([])).unwrap();
        let destination = [0x12; 20];
        let before = quantity(
            &observer
                .call("eth_getBalance", json!([hx(&destination), "latest"]))
                .unwrap(),
        )
        .unwrap();
        let submitted = engine
            .execute(
                engine.version(),
                [4; 32],
                swap,
                Action::WithdrawExternal { destination },
                &signer(recipient),
                &mut receive,
                &mut Signers,
            )
            .unwrap();
        receipt(&observer, submitted.locator.try_into().unwrap());
        assert!(matches!(
            receive.observe(&a).unwrap().external,
            LegState::Claimed { .. }
        ));
        let after = quantity(
            &observer
                .call("eth_getBalance", json!([hx(&destination), "latest"]))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(after - before, t.amount);
        assert_eq!(receive.external_accounting().unwrap().unpaid_credits, 0);
        assert_eq!(
            observer.call("evm_revert", json!([snapshot])).unwrap(),
            json!(true)
        );
        let reorg = receive.observe(&a).unwrap();
        assert!(matches!(
            reorg.external,
            LegState::WithdrawalCredit {
                withdrawal: WithdrawalState::Pending { .. },
                ..
            }
        ));
        assert!(reorg.public_disclosure.is_some());
        assert_eq!(
            receive.external_accounting().unwrap().unpaid_credits,
            t.amount
        );
        // Exact original signed funding bytes reconcile through a public locator.
        let observed = fund.observe(&a).unwrap();
        assert!(
            fund.confirmed_effect(&a, &effect, &observed)
                .unwrap()
                .is_some()
        );
        assert_eq!(funding.locator, code_hash(&effect.payload));
        // Re-broadcasting the exact original withdrawal after receipt removal
        // restores payment without allocating a new nonce/business intent.
        let state: Value = serde_json::from_slice(&receive.recovery_bytes().unwrap()).unwrap();
        let withdrawal: PreparedEffect = serde_json::from_value(
            state["prepared"]
                .as_object()
                .unwrap()
                .values()
                .find(|v| v["action"] == json!({"WithdrawExternal":{"destination":destination}}))
                .unwrap()["signed"]
                .clone(),
        )
        .unwrap();
        let resend = receive.submit(&withdrawal, None).unwrap();
        receipt(&observer, resend.locator.try_into().unwrap());
        assert!(matches!(
            receive.observe(&a).unwrap().external,
            LegState::Claimed { .. }
        ));
        // A new independently funded escrow is claimed through a contract relay;
        // the top-level input has no claim selector. Canonical event catch-up
        // must persist its preimage for the offline CEC protective path.
        let relay_key = fresh_key();
        let relay_recipient = address_for_key(relay_key.as_bytes()).unwrap();
        let mut relay_a = a.clone();
        relay_a.nonce = [20; 32];
        relay_a.hashlock = hash_secret(&[21; 32]).unwrap();
        relay_a.external_refund_destination = faucet.to_vec();
        relay_a.external_claim_destination = relay_recipient.to_vec();
        let relay_swap = relay_a.digest().unwrap();
        let relay_terms = Terms {
            funder: faucet,
            recipient: relay_recipient,
            refund_recipient: faucet,
            nonce: relay_a.nonce,
            hashlock: relay_a.hashlock,
            offer: relay_swap,
            ..t.clone()
        };
        let mut offline = make_pair(
            endpoint,
            &id,
            &relay_terms,
            relay_recipient,
            &relay_key,
            &base.join("relay-offline"),
        );
        let fund_tx=hh(&observer.call("eth_sendTransaction",json!([{"from":hx(&faucet),"to":hx(&escrow),"data":hx(&relay_terms.fund_calldata()),"value":format!("0x{:x}",t.amount),"gas":"0x600000"}])).unwrap()).unwrap();
        assert_eq!(quantity(&receipt(&observer, fund_tx)["status"]).unwrap(), 1);
        let runtime = format!(
            "0x36600060003760006000366000600073{}5af15000",
            hex::encode(escrow)
        );
        let runtime_bytes = raw(&json!(runtime)).unwrap();
        let creation = format!(
            "0x60{:02x}600c60003960{:02x}6000f3{}",
            runtime_bytes.len(),
            runtime_bytes.len(),
            hex::encode(runtime_bytes)
        );
        let relay = deploy(&observer, faucet, &creation);
        let relay_claim = claim_calldata(relay_terms.id(31337, escrow), &[21; 32]).unwrap();
        let relay_tx=hh(&observer.call("eth_sendTransaction",json!([{"from":hx(&faucet),"to":hx(&relay),"data":hx(&relay_claim),"gas":"0x600000"}])).unwrap()).unwrap();
        assert_eq!(
            quantity(&receipt(&observer, relay_tx)["status"]).unwrap(),
            1
        );
        let caught = offline.observe(&relay_a).unwrap();
        assert!(matches!(caught.external, LegState::WithdrawalCredit { .. }));
        assert_eq!(
            caught.public_disclosure.unwrap().secret.as_bytes(),
            &[21; 32]
        );
        // Independently scanned reverted direct claim calldata reveals even
        // when there is no funded escrow, no successful event, or later receipt.
        let failed_key = fresh_key();
        let failed_recipient = address_for_key(failed_key.as_bytes()).unwrap();
        let mut failed_a = a.clone();
        failed_a.external_claim_destination = failed_recipient.to_vec();
        failed_a.nonce = [26; 32];
        failed_a.hashlock = hash_secret(&[27; 32]).unwrap();
        let failed_swap = failed_a.digest().unwrap();
        let failed_terms = Terms {
            recipient: failed_recipient,
            nonce: failed_a.nonce,
            hashlock: failed_a.hashlock,
            offer: failed_swap,
            ..t.clone()
        };
        let mut failed_observer = make_pair(
            endpoint,
            &id,
            &failed_terms,
            failed_recipient,
            &failed_key,
            &base.join("failed-public-claim"),
        );
        let failed_snapshot = observer.call("evm_snapshot", json!([])).unwrap();
        let reverted_input = claim_calldata(failed_terms.id(31337, escrow), &[27; 32]).unwrap();
        let reverted_tx=hh(&observer.call("eth_sendTransaction",json!([{"from":hx(&faucet),"to":hx(&escrow),"data":hx(&reverted_input),"gas":"0x600000"}])).unwrap()).unwrap();
        assert_eq!(
            quantity(&receipt(&observer, reverted_tx)["status"]).unwrap(),
            0
        );
        let observed = failed_observer.observe(&failed_a).unwrap();
        assert!(matches!(observed.external, LegState::Unfunded));
        assert_eq!(
            observed.public_disclosure.unwrap().secret.as_bytes(),
            &[27; 32]
        );
        assert_eq!(
            observer
                .call("evm_revert", json!([failed_snapshot]))
                .unwrap(),
            json!(true)
        );
        assert_eq!(
            failed_observer
                .observe(&failed_a)
                .unwrap()
                .public_disclosure
                .unwrap()
                .secret
                .as_bytes(),
            &[27; 32]
        );
        // A foreign queued transaction beyond the current pending nonce is an
        // outstanding obligation too. Refuse it even though pending count0.
        observer.call("evm_setAutomine", json!([false])).unwrap();
        let foreign_nonce = quantity(
            &observer
                .call("eth_getTransactionCount", json!([hx(&recipient), "latest"]))
                .unwrap(),
        )
        .unwrap() as u64;
        let foreign_plan = TransactionPlan {
            chain: 31337,
            signer: recipient,
            to: [42; 20],
            value: 1,
            nonce: foreign_nonce + 2,
            calldata_digest: digest(&[]),
            gas: 21000,
            max_fee: 10_000_000_000,
            priority_fee: 2_000_000_000,
            l1_fee_cap: 0,
        };
        let foreign = sign_local(&foreign_plan, &[], recipient_key.as_bytes()).unwrap();
        observer
            .call("eth_sendRawTransaction", json!([hx(&foreign)]))
            .unwrap();
        assert!(matches!(
            receive.observe(&a).unwrap().external,
            LegState::Attention
        ));
        assert!(matches!(
            receive.prepare(
                &a,
                Action::WithdrawExternal {
                    destination: [43; 20]
                },
                [55; 32],
                &signer(recipient),
                None
            ),
            Err(Error::NonceConflict)
        ));
        observer
            .call("anvil_dropTransaction", json!([hx(&code_hash(&foreign))]))
            .unwrap();
        observer
            .call("anvil_removePoolTransactions", json!([hx(&recipient)]))
            .unwrap();
        let foreign_plan = TransactionPlan {
            nonce: foreign_nonce,
            ..foreign_plan
        };
        let foreign = sign_local(&foreign_plan, &[], recipient_key.as_bytes()).unwrap();
        observer
            .call("eth_sendRawTransaction", json!([hx(&foreign)]))
            .unwrap();
        assert!(matches!(
            receive.observe(&a).unwrap().external,
            LegState::Attention
        ));
        observer.call("evm_mine", json!([])).unwrap();
        observer.call("evm_setAutomine", json!([true])).unwrap();
        receipt(&observer, code_hash(&foreign));
        assert!(matches!(
            receive.observe(&a).unwrap().external,
            LegState::Attention
        ));
        assert!(matches!(
            receive.prepare(
                &a,
                Action::WithdrawExternal {
                    destination: [43; 20]
                },
                [56; 32],
                &signer(recipient),
                None
            ),
            Err(Error::NonceConflict)
        ));

        eprintln!("NATIVE_ETH_COMPONENT_PASS (CEC_FIXTURE_ONLY)");
    }
}
