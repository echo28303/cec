//! Qualification fixtures for the actual disabled public adapter. Synthetic
//! provider observations are never labelled native CEC checkpoint evidence.
use crate::{public_account::*, public_adapter::*, public_evidence::*, public_rpc::*, *};
use cec_swap_core::{Secret, adapter::*, public_policy::*, public_store::*, terms::*};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

pub(crate) const T0: u64 = 1_700_000_000;
pub(crate) static CLOCK: AtomicU64 = AtomicU64::new(T0);
pub(crate) static TEST_CLOCK: Mutex<()> = Mutex::new(());
pub(crate) fn clock() -> u64 {
    CLOCK.load(Ordering::SeqCst)
}
pub(crate) fn block_hash(n: u64) -> Hash {
    let mut h = [0x71; 32];
    h[24..].copy_from_slice(&n.to_be_bytes());
    h
}
pub(crate) fn header(n: u64) -> Header {
    Header {
        number: n,
        hash: if n == 0 {
            crate::public_evidence::GENESIS
        } else {
            block_hash(n)
        },
        parent: if n == 1 {
            crate::public_evidence::GENESIS
        } else {
            block_hash(n.saturating_sub(1))
        },
        timestamp: T0 + n.saturating_sub(1) * 15,
    }
}
fn header_json(h: &Header) -> Value {
    json!({"number":format!("0x{:x}",h.number),"hash":hx(&h.hash),"parentHash":hx(&h.parent),"timestamp":format!("0x{:x}",h.timestamp),"transactions":[]})
}

#[derive(Clone)]
pub(crate) struct MockRpc(pub Arc<Mutex<RpcState>>);
pub(crate) struct RpcState {
    pub latest: u64,
    pub safe: u64,
    pub finalized: u64,
    pub pins: DeploymentPins,
    pub record: Vec<u8>,
    pub receipts: BTreeMap<String, Value>,
    pub transactions: BTreeMap<String, Value>,
    pub block_transactions: BTreeMap<u64, Vec<Value>>,
    pub pending_transactions: Vec<Value>,
    pub logs: BTreeMap<u64, Vec<Value>>,
    pub code: BTreeMap<String, Vec<u8>>,
    pub nonce: u64,
    pub finalized_nonce: u64,
    pub pending_nonce: u64,
    pub pool: Value,
    pub balance: u128,
    pub credit: u128,
    pub estimate: u64,
    pub fail: Option<RpcMethod>,
    pub rate_limit: Option<RpcMethod>,
    pub calls: u64,
    pub submissions: u64,
}
impl MockRpc {
    pub fn advance(&self, height: u64, now: u64) {
        let mut s = self.0.lock().unwrap();
        s.latest = height;
        s.safe = height;
        s.finalized = height;
        CLOCK.store(now, Ordering::SeqCst);
    }
}
impl RpcTransport for MockRpc {
    fn request(
        &self,
        m: RpcMethod,
        p: Value,
        d: Instant,
        g: &mut dyn FnMut() -> bool,
    ) -> std::result::Result<Value, RpcError> {
        if Instant::now() >= d {
            return Err(RpcError::Timeout);
        }
        let mut s = self.0.lock().unwrap();
        s.calls += 1;
        if s.rate_limit == Some(m) {
            return Err(RpcError::RateLimited {
                retry_at: Instant::now() + std::time::Duration::from_secs(3600),
            });
        }
        if s.fail == Some(m) {
            return Err(RpcError::Disconnected);
        }
        if p.as_array().is_some_and(|a| {
            a.iter().any(|v| {
                v.get("blockHash").and_then(Value::as_str) == Some(hx(&[0xff; 32]).as_str())
            })
        }) {
            return Err(RpcError::Remote { code: -32001 });
        }
        let quantity_value = |n: u128| json!(format!("0x{n:x}"));
        Ok(match m {
            RpcMethod::ChainId => quantity_value(SEPOLIA as u128),
            RpcMethod::Syncing => json!(false),
            RpcMethod::GetBlockByNumber => {
                let tag = p[0].as_str().ok_or(RpcError::Malformed)?;
                let n = match tag {
                    "latest" => s.latest,
                    "pending" => s.latest,
                    "safe" => s.safe,
                    "finalized" => s.finalized,
                    t => u64::from_str_radix(t.strip_prefix("0x").ok_or(RpcError::Malformed)?, 16)
                        .map_err(|_| RpcError::Malformed)?,
                };
                if n > s.latest {
                    Value::Null
                } else {
                    let mut block = header_json(&header(n));
                    if p[1].as_bool().ok_or(RpcError::Malformed)? {
                        block["transactions"] = json!(if tag == "pending" {
                            s.pending_transactions.clone()
                        } else {
                            s.block_transactions.get(&n).cloned().unwrap_or_default()
                        });
                    }
                    block
                }
            }
            RpcMethod::GetBlockByHash => {
                let hash = hh(&p[0]).map_err(|_| RpcError::Malformed)?;
                if hash == crate::public_evidence::GENESIS {
                    header_json(&header(0))
                } else {
                    let n = u64::from_be_bytes(hash[24..].try_into().unwrap());
                    if hash == block_hash(n) && n <= s.latest {
                        header_json(&header(n))
                    } else {
                        Value::Null
                    }
                }
            }
            RpcMethod::GetCode => {
                let a = p[0].as_str().ok_or(RpcError::Malformed)?;
                let before =
                    p[1]["blockHash"].as_str() == Some(hx(&s.pins.deployment.parent).as_str());
                json!(hx(if a == hx(&s.pins.escrow) && !before {
                    &s.pins.runtime
                } else {
                    s.code.get(a).map(Vec::as_slice).unwrap_or(&[])
                }))
            }
            RpcMethod::GetBalance => quantity_value(s.balance),
            RpcMethod::GetTransactionCount => quantity_value(if p[1] == json!("pending") {
                s.pending_nonce
            } else if p[1]["blockHash"] == json!(hx(&header(s.finalized).hash)) {
                s.finalized_nonce
            } else {
                s.nonce
            } as u128),
            RpcMethod::Call => {
                let data = raw(&p[0]["data"]).map_err(|_| RpcError::Malformed)?;
                if data.starts_with(&calldata("DOMAIN()", &[])[..4]) {
                    json!(hx(&domain()))
                } else if data.starts_with(&calldata("VERSION()", &[])[..4]) {
                    json!(hx(&word(1)))
                } else if data.starts_with(&calldata("credits(bytes32)", &[])[..4]) {
                    json!(hx(&word(s.credit)))
                } else if data.starts_with(&calldata("activeLiabilities()", &[])[..4])
                    || data.starts_with(&calldata("totalCredits()", &[])[..4])
                {
                    json!(hx(&word(0)))
                } else {
                    json!(hx(&s.record))
                }
            }
            RpcMethod::GetTransactionReceipt => {
                let id = p[0].as_str().ok_or(RpcError::Malformed)?;
                if id == hx(&s.pins.deployment_transaction) {
                    json!({"status":"0x1","blockHash":hx(&s.pins.deployment.hash),"contractAddress":hx(&s.pins.escrow)})
                } else {
                    s.receipts.get(id).cloned().unwrap_or(Value::Null)
                }
            }
            RpcMethod::GetTransactionByHash => {
                let id = p[0].as_str().ok_or(RpcError::Malformed)?;
                if id == hx(&s.pins.deployment_transaction) {
                    json!({"hash":id,"to":Value::Null,"input":hx(&s.pins.creation_input),"value":"0x0"})
                } else {
                    s.transactions.get(id).cloned().unwrap_or(Value::Null)
                }
            }
            RpcMethod::GetLogs => {
                let hash = hh(&p[0]["blockHash"]).map_err(|_| RpcError::Malformed)?;
                let n = u64::from_be_bytes(hash[24..].try_into().unwrap());
                let topic = p[0]["topics"][0].clone();
                json!(
                    s.logs
                        .get(&n)
                        .into_iter()
                        .flatten()
                        .filter(|l| l["topics"][0] == topic)
                        .cloned()
                        .collect::<Vec<_>>()
                )
            }
            RpcMethod::TxpoolContentFrom => s.pool.clone(),
            RpcMethod::EstimateGas => quantity_value(s.estimate as u128),
            RpcMethod::FeeHistory => {
                json!({"baseFeePerGas":["0x3b9aca00","0x3b9aca00","0x3b9aca00","0x3b9aca00","0x3b9aca00","0x3b9aca00"],"reward":[["0x3b9aca00"],["0x3b9aca00"],["0x3b9aca00"],["0x3b9aca00"],["0x3b9aca00"]]})
            }
            RpcMethod::SendRawTransaction => {
                if !g() {
                    return Err(RpcError::GuardRejected);
                }
                s.submissions += 1;
                json!(hx(&code_hash(
                    &raw(&p[0]).map_err(|_| RpcError::Malformed)?
                )))
            }
        })
    }
}

#[derive(Clone)]
pub(crate) struct NativeMock {
    pub state: LegState,
    pub fail: bool,
    pub height: u64,
    pub nanoseconds: u32,
}
impl NativeCecLeg for NativeMock {
    fn observe_native_public(
        &mut self,
        a: &Agreement,
    ) -> cec_swap_core::Result<(CecVerifiedEvidence, u64)> {
        let (state, cursor, common, observed_at) = self.observe_native(a)?;
        let branches = match &state {
            LegState::Funded(f) => f.cec_branches.unwrap_or([[0; 32]; 2]),
            _ => [[0; 32]; 2],
        };
        let recipient_spendable =
            matches!(state, LegState::Claimed { .. } | LegState::Refunded { .. });
        Ok((
            CecVerifiedEvidence {
                time: NativeTime {
                    seconds: cursor.native_time,
                    nanoseconds: self.nanoseconds,
                },
                evidence_ref: digest(&cursor.block_hash),
                cursor,
                state,
                observed_at,
                branches,
                recipient_spendable,
            },
            common,
        ))
    }
    fn observe_native(
        &mut self,
        _: &Agreement,
    ) -> cec_swap_core::Result<(LegState, Cursor, u64, u64)> {
        if self.fail {
            return Err(cec_swap_core::Error::Observation);
        }
        let now = clock();
        Ok((
            self.state.clone(),
            Cursor {
                height: self.height,
                block_hash: block_hash(self.height),
                native_time: now,
                parent_hash: block_hash(self.height.saturating_sub(1)),
                undo_digest: [0; 32],
            },
            now,
            now,
        ))
    }
    fn validate_native_artifacts(
        &mut self,
        _: &Agreement,
        _: &[u8],
        _: &[u8],
    ) -> cec_swap_core::Result<()> {
        Ok(())
    }
    fn validate_native_lock(&mut self, _: &Agreement, _: &[u8]) -> cec_swap_core::Result<()> {
        Ok(())
    }
    fn prepare_native(
        &mut self,
        _: &Agreement,
        _: Action,
        _: Hash,
        _: &SignerRef,
        _: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<PreparedEffect> {
        Err(cec_swap_core::Error::ProductionDisabled)
    }
    fn validate_native_effect(
        &mut self,
        _: &Agreement,
        _: &PreparedEffect,
    ) -> cec_swap_core::Result<()> {
        Err(cec_swap_core::Error::ProductionDisabled)
    }
    fn submit_native(
        &mut self,
        _: &PreparedEffect,
        _: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<cec_swap_core::adapter::Receipt> {
        Err(cec_swap_core::Error::ProductionDisabled)
    }
}
#[derive(Default)]
pub(crate) struct MemoryPersistence {
    pub transitions: Vec<Vec<u8>>,
    pub headers: Vec<Header>,
    pub disclosures: Vec<Vec<u8>>,
    pub fail: bool,
}
impl AdapterPersistence for MemoryPersistence {
    fn exposure_capacity(&self) -> cec_swap_core::Result<bool> {
        // Explicit synthetic capacity for injected component evidence only.
        // Real encrypted stores require a measured, authenticated native census.
        Ok(!self.fail)
    }
    fn transition(&mut self, b: &[u8]) -> cec_swap_core::Result<()> {
        if self.fail {
            return Err(cec_swap_core::Error::Persistence);
        }
        self.transitions.push(b.to_vec());
        Ok(())
    }
    fn headers(&mut self, h: &[Header]) -> cec_swap_core::Result<()> {
        if self.fail {
            return Err(cec_swap_core::Error::Persistence);
        }
        self.headers.extend_from_slice(h);
        Ok(())
    }
    fn disclosure(&mut self, b: &[u8]) -> cec_swap_core::Result<()> {
        if self.fail {
            return Err(cec_swap_core::Error::Persistence);
        }
        self.disclosures.push(b.to_vec());
        Ok(())
    }
    fn check(&self) -> cec_swap_core::Result<()> {
        if self.fail {
            Err(cec_swap_core::Error::Persistence)
        } else {
            Ok(())
        }
    }
}
pub(crate) struct Fixture {
    pub agreement: Agreement,
    pub recovery: AdapterRecovery,
    pub rpc: MockRpc,
    pub native: NativeMock,
    pub certificates: Certificates,
}
impl Fixture {
    pub fn new() -> Self {
        Self::new_for(PolicyVersion::V1)
    }
    pub fn new_for(version: PolicyVersion) -> Self {
        CLOCK.store(T0, Ordering::SeqCst);
        let artifact: Value = serde_json::from_str(include_str!(
            "../../../contracts/native-eth-swap/artifacts/NativeEthSwap.bytecode.json"
        ))
        .unwrap();
        let pins = DeploymentPins {
            chain: SEPOLIA,
            genesis: crate::public_evidence::GENESIS,
            escrow: [6; 20],
            deployment_transaction: [7; 32],
            deployment: header(1),
            creation_input: raw(&artifact["creation"]).unwrap(),
            creation_value: 0,
            runtime: raw(&artifact["runtime"]).unwrap(),
            build_provenance: digest(include_bytes!(
                "../../../contracts/native-eth-swap/artifacts/build-provenance.json"
            )),
        };
        let deadlines = deadline_profile(T0).unwrap();
        let key = Secret::generate().unwrap();
        let owner = cec_swap_base::transaction::address_for_key(key.as_bytes()).unwrap();
        let fees = version.action_fee();
        let agreement = Agreement {
            schema: 2,
            protocol: 1,
            cec_genesis: [1; 32],
            cec_network: [2; 32],
            cec_configuration: [3; 32],
            native_suite: 1,
            native_profile: [4; 32],
            external: ExternalNetwork::EthereumEth {
                chain_id: SEPOLIA,
                genesis: crate::public_evidence::GENESIS,
                contract: pins.escrow,
                bytecode: code_hash(&pins.runtime),
                template: domain(),
            },
            cec_gross: 100,
            cec_min_receive: 99,
            external_gross: 1000,
            external_min_receive: 1000,
            fees: FeePolicy {
                cec_native_fee: 1,
                external_funding_max: fees[0],
                external_claim_max: fees[1],
                external_refund_max: fees[2],
                external_withdrawal_max: fees[3],
                cec_payer: Role::CecContributor,
                external_payer: Role::ExternalContributor,
            },
            cec_claim_destination: vec![7; 43],
            cec_refund_destination: vec![8; 43],
            external_claim_destination: owner.to_vec(),
            external_refund_destination: vec![10; 20],
            hashlock: Secret::from_bytes([11; 32]).hashlock(),
            cec_expiry: deadlines.cec_expiry,
            cec_activation_cutoff: deadlines.activation,
            cec_minimum_remaining: deadlines.minimum_remaining,
            cec_fee_policy: [12; 32],
            external_expiry: deadlines.external_expiry,
            quote_expiry: deadlines.activation,
            confirmation_policy: version.digest(),
            deadlines: deadlines.deadlines,
            nonce: [13; 32],
            cec_identity: ed25519_dalek::SigningKey::from_bytes(&[14; 32])
                .verifying_key()
                .to_bytes(),
            external_identity: ed25519_dalek::SigningKey::from_bytes(&[15; 32])
                .verifying_key()
                .to_bytes(),
            adapter_version: 1,
        };
        let id = agreement.digest().unwrap();
        let terms = Terms {
            funder: [10; 20],
            recipient: owner,
            refund_recipient: [10; 20],
            amount: 1000,
            hashlock: agreement.hashlock,
            refund_at: agreement.external_expiry,
            nonce: agreement.nonce,
            offer: id,
        };
        let account = PublicAccount::initialize_for(
            version,
            owner,
            Role::CecContributor,
            id,
            0,
            0,
            0,
            true,
            true,
            u128::MAX / 2,
            u128::MAX / 2,
            0,
        )
        .unwrap();
        let recovery = AdapterRecovery {
            schema: 2,
            policy: version.digest(),
            agreement: id,
            pins: pins.clone(),
            terms,
            account,
            signer: SignerRef {
                provider: "public-eth-software-candidate".into(),
                key_reference: hx(&owner),
                scheme: SignerScheme::EvmTransaction,
            },
            public_disclosure: None,
            funding: None,
            funding_proven: false,
            initial_provision_verified: true,
            accepted_finalized: None,
            quarantined: false,
            contradictions: vec![],
            finalized_progress_at: T0,
            retained_safety_high_water: T0,
            scan_next: 1,
            events: BTreeMap::new(),
            key: Some(key),
        };
        assert_eq!(PolicyVersion::from_agreement(&agreement).unwrap(), version);
        assert_eq!(recovery.policy, version.digest());
        assert_eq!(recovery.agreement, agreement.digest().unwrap());
        assert_eq!(recovery.account.policy_version, version);
        assert_eq!(recovery.account.agreement, recovery.agreement);
        assert_eq!(recovery.terms.offer, recovery.agreement);
        let rpc = MockRpc(Arc::new(Mutex::new(RpcState {
            latest: 1,
            safe: 1,
            finalized: 1,
            pins,
            record: vec![0; 288],
            receipts: BTreeMap::new(),
            transactions: BTreeMap::new(),
            block_transactions: BTreeMap::new(),
            pending_transactions: vec![],
            logs: BTreeMap::new(),
            code: BTreeMap::new(),
            nonce: 0,
            finalized_nonce: 0,
            pending_nonce: 0,
            pool: json!({"pending":{},"queued":{}}),
            balance: u128::MAX / 2,
            credit: 0,
            estimate: 278069,
            fail: None,
            rate_limit: None,
            calls: 0,
            submissions: 0,
        })));
        Self {
            agreement,
            recovery,
            rpc,
            native: NativeMock {
                state: LegState::Unfunded,
                fail: false,
                height: 1,
                nanoseconds: 0,
            },
            certificates: Certificates::anchored(header(1)),
        }
    }
}

pub(crate) mod maximum_history;
mod old_receipts;

#[test]
fn actual_disabled_adapter_fixture_observes_distinct_heads() {
    let _clock = TEST_CLOCK.lock().unwrap();
    let f = Fixture::new();
    let mut adapter = PublicPairAdapter::candidate(
        f.native,
        f.rpc.clone(),
        MemoryPersistence::default(),
        f.recovery,
        f.certificates,
        clock,
    )
    .unwrap();
    let first = adapter.observe_public(&f.agreement).unwrap();
    assert!(first.eth.as_ref().is_some_and(|e| e.coherent));
    f.rpc.advance(3, T0 + 30);
    let next = adapter.observe_public(&f.agreement).unwrap();
    assert_eq!(next.eth.as_ref().unwrap().latest.height, 3);
    assert_ne!(
        first.eth.unwrap().latest.block_hash,
        next.eth.unwrap().latest.block_hash
    );
    assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
}

/// This is the ETH observation/persistence slice of L22, not a substitute for
/// native proof workload, monetary transitions, or the full portable role bundle.
#[test]
#[ignore = "explicit L22: 7560 changing actual-adapter polls, signed maximum role history and retirement; CEC_PUBLIC_VECTOR_SIGNER required"]
fn l22_changing_48h_actual_adapter_encrypted_replay() {
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };
    let _clock = TEST_CLOCK.lock().unwrap();
    let mut f = Fixture::new();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join(".local/eth-public-policy-v1")
        .join(format!(
            "l22-adapter-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&root)
        .unwrap();
    let pending_intent = maximum_history::install(&root, &mut f);
    let (topics, data) = f
        .recovery
        .terms
        .funding_event(SEPOLIA, f.recovery.pins.escrow);
    old_receipts::add_event(
        &f,
        2,
        [0x31; 32],
        topics,
        data,
        f.recovery.terms.funder,
        f.recovery.terms.fund_calldata(),
        f.recovery.terms.amount,
    );
    f.rpc.0.lock().unwrap().record = old_receipts::record(&f.recovery.terms, 1);
    let terms = f.recovery.terms.clone();
    let forecast = Usage {
        observation_bytes: 7560 * 64 * 1024,
        snapshot_bytes: 256 * 4 * 1024 * 1024,
        native_bytes: 11520 * 256 * 1024,
        metadata_bytes: 1024 * 1024,
        observation_records: 30000,
        snapshots: 256,
        audit_entries: 40000,
        files: 65000,
        native_heights: 11520,
        ..Usage::default()
    };
    let lease = RoleLease::acquire(SEPOLIA, f.recovery.account.address).unwrap();
    let budget = SharedRoleBudget::create(
        &root,
        &root.join("budget"),
        &root.join("budget-keyring"),
        policy_digest(),
        forecast,
        lease,
        f.recovery.agreement,
    )
    .unwrap();
    // Retained private emitter inputs are test setup, but conservatively count
    // their exact files and bytes in the same measured role allowance.
    for name in [
        "private-signature-request.json",
        "private-signature-output.json",
    ] {
        let path = root.join(name);
        budget
            .register_file(
                &path,
                Usage {
                    metadata_bytes: fs::metadata(&path).unwrap().len(),
                    files: 1,
                    ..Usage::default()
                },
                WriteClass::Routine,
            )
            .unwrap();
    }
    let recovery = serde_json::to_vec(&f.recovery).unwrap();
    let persistence = PublicAdapterPersistence::create(
        &root.join("adapter"),
        &root.join("adapter-keyring"),
        &recovery,
        forecast,
        budget.clone(),
    )
    .unwrap();
    let mut adapter = PublicPairAdapter::candidate(
        f.native,
        f.rpc.clone(),
        persistence,
        f.recovery,
        f.certificates,
        clock,
    )
    .unwrap();
    let start = Instant::now();
    let mut polls = 0u64;
    let mut elapsed = 0u64;
    let mut oracle = Value::Null;
    let mut retired = false;
    let mut retirement_height = 0;
    for (interval, number) in [(30u64, 5400u64), (5, 2160)] {
        for _ in 0..number {
            elapsed += interval;
            let height = 1 + elapsed / 15;
            f.rpc.advance(height, T0 + elapsed);
            adapter.native.height = height;
            if elapsed == 7200 {
                let id = terms.id(SEPOLIA, f.rpc.0.lock().unwrap().pins.escrow);
                // Independent provider event/input, rather than this role's
                // private knowledge or PossibleExposure, supplies the bytes.
                let event_fixture = Fixture {
                    agreement: f.agreement.clone(),
                    recovery: serde_json::from_slice(&adapter.recovery_bytes().unwrap()).unwrap(),
                    rpc: f.rpc.clone(),
                    native: adapter.native.clone(),
                    certificates: Certificates::anchored(header(1)),
                };
                old_receipts::add_event(
                    &event_fixture,
                    height,
                    [0x32; 32],
                    vec![code_hash(b"Claimed(bytes32,bytes32)"), id],
                    vec![11; 32],
                    [0x45; 20],
                    claim_calldata(id, &[11; 32]).unwrap(),
                    0,
                );
                let mut rpc = f.rpc.0.lock().unwrap();
                rpc.record = old_receipts::record(&terms, 2);
                rpc.credit = terms.amount;
            }
            let o = adapter.observe_public(&f.agreement).unwrap();
            assert!(
                o.eth
                    .as_ref()
                    .is_some_and(|e| e.coherent && e.exact_identity)
            );
            assert_eq!(o.eth.as_ref().unwrap().latest.height, height);
            assert_eq!(o.eth.as_ref().unwrap().finalized.height, height);
            if elapsed >= 7200 && !retired {
                use crate::public_monitor::MonitorAdapter;
                assert!(
                    adapter
                        .monitor_extra_candidates(clock())
                        .unwrap()
                        .iter()
                        .any(|candidate| candidate.operation_key == pending_intent
                            && matches!(
                                candidate.action,
                                crate::public_monitor::RecoveryAction::RetireNonce { .. }
                            )),
                    "ACTUAL_ADAPTER_RETIREMENT_PROPOSAL_REQUIRED"
                );
                let mut state: AdapterRecovery =
                    serde_json::from_slice(&adapter.recovery_bytes().unwrap()).unwrap();
                let public = state
                    .public_disclosure
                    .as_ref()
                    .expect("INDEPENDENT_PUBLIC_BYTES_REQUIRED");
                let original = state.account.prepared[&hex::encode(pending_intent)].clone();
                let retirement = state
                    .account
                    .retirement(
                        pending_intent,
                        Some(public.secret.as_bytes()),
                        terms.hashlock,
                        terms.amount,
                        terms.amount,
                        terms.recipient,
                        true,
                        header(height).timestamp,
                        terms.refund_at,
                        true,
                    )
                    .unwrap();
                assert!(
                    retirement.plan == original.plan
                        && retirement.input == original.input
                        && retirement.signed == original.signed,
                    "RETIREMENT_EXACT_ORIGINAL_BYTES"
                );
                state
                    .account
                    .prepared
                    .insert(hex::encode(pending_intent), retirement);
                state.account.validate_restore().unwrap();
                let raw = serde_json::to_vec(&state).unwrap();
                adapter.persistence.transition(&raw).unwrap();
                let retained = (2..=height).map(header).collect::<Vec<_>>();
                let certificates = restore_certificates(&state, &retained).unwrap();
                adapter = PublicPairAdapter::candidate(
                    adapter.native,
                    f.rpc.clone(),
                    adapter.persistence,
                    state,
                    certificates,
                    clock,
                )
                .unwrap();
                retired = true;
                retirement_height = height;
            }
            oracle = serde_json::from_slice(&adapter.recovery_bytes().unwrap()).unwrap();
            polls += 1;
        }
    }
    assert_eq!((polls, elapsed), (7560, 48 * 3600));
    assert!(retired);
    let run_ms = start.elapsed().as_millis();
    let calls = f.rpc.0.lock().unwrap().calls;
    assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
    let original_budget_usage = budget.usage().unwrap();
    let original_budget_head = budget.head().unwrap();
    let original_budget_forecast = budget.forecast().unwrap();
    let role_address = serde_json::from_value::<AdapterRecovery>(oracle.clone())
        .unwrap()
        .account
        .address;
    drop(adapter);
    drop(budget);
    let start = Instant::now();
    let lease = RoleLease::acquire(SEPOLIA, role_address).unwrap();
    let budget = SharedRoleBudget::open(
        &root,
        &root.join("budget"),
        &root.join("budget-keyring"),
        policy_digest(),
        lease,
        f.agreement.digest().unwrap(),
    )
    .unwrap();
    let budget_replay_ms = start.elapsed().as_millis();
    assert_eq!(budget.usage().unwrap(), original_budget_usage);
    assert_eq!(budget.head().unwrap(), original_budget_head);
    assert_eq!(budget.forecast().unwrap(), original_budget_forecast);
    let (restored, headers) = PublicAdapterPersistence::open(
        &root.join("adapter"),
        &root.join("adapter-keyring"),
        budget.clone(),
    )
    .unwrap();
    let restart_ms = start.elapsed().as_millis();
    let restored_state: Value =
        serde_json::from_slice(&restored.recovery_bytes().unwrap()).unwrap();
    assert!(oracle == restored_state, "FULL_STATE_ORACLE_MISMATCH");
    let restored_recovery: AdapterRecovery = serde_json::from_value(restored_state).unwrap();
    restored_recovery.account.validate_restore().unwrap();
    assert_eq!(restored_recovery.account.prepared.len(), 16);
    assert!(restored_recovery.account.prepared[&hex::encode(pending_intent)].retirement);
    assert_eq!(headers.len(), 11520);
    assert_eq!(headers.last().unwrap().number, 11521);
    let usage = budget.usage().unwrap();
    usage.admission().unwrap();
    let report = json!({"schema":"cec-eth-public-l22-adapter-measure-v1","status":"PASS_ETH_OBSERVATION_SLICE_ONLY","polls":polls,"normal_poll_seconds":30,"normal_polls":5400,"urgent_poll_seconds":5,"urgent_polls":2160,"injected_elapsed_seconds":elapsed,"new_retained_eth_headers":headers.len(),"rpc_reads":calls,"submissions":0,"actual_append_execution_ms":run_ms,"actual_full_authenticated_restart_ms":restart_ms,"actual_full_budget_replay_ms":budget_replay_ms,"budget_full_stream_and_counters_equal":true,"measured_role_usage":usage,"full_state_oracle_equal":true,"native_cec_evidence":"NOT_RUN_IN_THIS_SELECTOR","maximum_role_history":{"role":"A","nonces":4,"signed_versions":16,"all_production_verified":true,"failed_provider_receipts":3,"pending_original_claim_retired":true,"retirement_height":retirement_height,"independent_public_provider_input_and_event":true,"retirement_submission":"NOT_RUN_NO_PUBLIC_BROADCAST"},"portable_bundle_export_import":"NOT_RUN_IN_THIS_SELECTOR"});
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("measurement.json"))
        .unwrap();
    output
        .write_all(&serde_json::to_vec_pretty(&report).unwrap())
        .unwrap();
    output.sync_all().unwrap();
    println!(
        "L22_ADAPTER_MEASUREMENT {}",
        root.join("measurement.json").display()
    );
    assert!(start.elapsed() < Duration::from_secs(1800));
}
