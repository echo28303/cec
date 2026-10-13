//! Actual private ETH operation helpers with checked recovery-only test authority.
//! Opaque engine permit minting remains separately tested in core. No live EVM.
use super::*;
use crate::public_policy::{CLOCK, Fixture, MockRpc, T0, TEST_CLOCK, clock, header};
use cec_swap_core::public_store::{RoleLease, SharedRoleBudget, Usage, WriteClass};
use std::{
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::PathBuf,
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

#[derive(Clone)]
struct RecoveryAuthority {
    authorization: PublicAuthorization,
    agreement: Agreement,
    action: Action,
    intent: Hash,
    value: u128,
    public: Option<Hash>,
    root: PathBuf,
}
impl RecoveryAuthority {
    fn checked<C: NativeCecLeg, T: RpcTransport, S: AdapterPersistence>(
        adapter: &PublicPairAdapter<C, T, S>,
        a: &Agreement,
        action: Action,
        intent: Hash,
        o: &PublicObservation,
        retire: bool,
        root: PathBuf,
    ) -> Result<Self> {
        adapter.check(a)?;
        let authorization = if retire {
            let retained = adapter
                .recovery
                .account
                .prepared
                .get(&hex::encode(intent))
                .ok_or(Error::Intent)?;
            if retained.action != action {
                return Err(Error::Intent);
            }
            authorize_nonce_retirement(
                &adapter.policy(a),
                a,
                adapter.recovery.account.role,
                action,
                o,
                false,
                retained.plan.nonce,
            )?
        } else {
            authorize(
                &adapter.policy(a),
                a,
                adapter.recovery.account.role,
                action,
                o,
                false,
            )?
        };
        if authorization.chain != RecoveryChain::Ethereum
            || authorization.purpose == PermitPurpose::Exposure
        {
            return Err(Error::ProductionDisabled);
        }
        Ok(Self {
            authorization,
            agreement: a.clone(),
            action,
            intent,
            value: if action == Action::FundExternal {
                a.external_gross
            } else {
                0
            },
            public: o.public_disclosure.as_ref().map(|p| *p.secret.as_bytes()),
            root,
        })
    }
}
fn fixture_signature(
    root: &Path,
    plan: &TransactionPlan,
    input: &[u8],
    key: &Hash,
) -> Result<Vec<u8>> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let request = root.join(format!("private-request-{n}.json"));
    let output = root.join(format!("private-output-{n}.json"));
    let bytes = Zeroizing::new(
        serde_json::to_vec(&json!({"key":key,"plans":[{"plan":plan,"input":input}]}))
            .map_err(|_| Error::Adapter)?,
    );
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&request)
        .map_err(|_| Error::Persistence)?;
    f.write_all(&bytes).map_err(|_| Error::Persistence)?;
    f.sync_all().map_err(|_| Error::Persistence)?;
    drop(f);
    let signer = std::env::var_os("CEC_PUBLIC_VECTOR_SIGNER").ok_or(Error::Signer)?;
    let answer = Command::new(signer)
        .arg("transaction::tests::emit_public_policy_signature_vectors")
        .arg("--exact")
        .env("CEC_PUBLIC_VECTOR_REQUEST", request)
        .env("CEC_PUBLIC_VECTOR_OUTPUT", &output)
        .output()
        .map_err(|_| Error::Signer)?;
    if !answer.status.success() {
        return Err(Error::Signer);
    }
    let raw = Zeroizing::new(fs::read(output).map_err(|_| Error::Persistence)?);
    let v: Value = serde_json::from_slice(&raw).map_err(|_| Error::Signer)?;
    let signed: Vec<u8> =
        serde_json::from_value(v["plans"][0]["signed"].clone()).map_err(|_| Error::Signer)?;
    cec_swap_base::transaction::verify_signed(&signed, plan, input).map_err(adapter_error)?;
    Ok(signed)
}
impl EthOperationAuthority for RecoveryAuthority {
    fn check(&self) -> Result<()> {
        if clock() >= self.authorization.absolute_expiry {
            Err(Error::Deadline)
        } else {
            Ok(())
        }
    }
    fn authorization(&self) -> &PublicAuthorization {
        &self.authorization
    }
    fn action(&self) -> Action {
        self.action
    }
    fn intent(&self) -> Hash {
        self.intent
    }
    fn agreement_digest(&self) -> Hash {
        self.agreement.digest().unwrap()
    }
    fn policy_digest(&self) -> Hash {
        self.agreement.confirmation_policy
    }
    fn journal_sequence(&self) -> u64 {
        1
    }
    fn value(&self) -> u128 {
        self.value
    }
    fn secret(&self) -> Option<&Hash> {
        self.public.as_ref()
    }
    fn write_class(&self) -> WriteClass {
        WriteClass::EssentialRecovery
    }
    fn sign(
        &self,
        plan: &TransactionPlan,
        input: &[u8],
        key: &Hash,
        a: &Agreement,
    ) -> Result<Vec<u8>> {
        self.check()?;
        if a.digest()? != self.agreement_digest()
            || plan.nonce != self.authorization.nonce.ok_or(Error::Intent)?
            || plan.chain != SEPOLIA
            || plan.to
                != match &a.external {
                    ExternalNetwork::EthereumEth { contract, .. } => *contract,
                    _ => return Err(Error::Terms),
                }
            || plan.value != self.value
            || plan.calldata_digest != digest(input)
        {
            return Err(Error::Intent);
        }
        fixture_signature(&self.root, plan, input, key)
    }
    fn refresh<C: NativeCecLeg, T: RpcTransport, S: AdapterPersistence>(
        &self,
        _: &mut PublicPairAdapter<C, T, S>,
    ) -> Result<()> {
        self.check()
    }
}
struct TrackedStore {
    real: PublicAdapterPersistence,
    last: Arc<Mutex<AdapterRecovery>>,
}
impl AdapterPersistence for TrackedStore {
    fn transition(&mut self, b: &[u8]) -> Result<()> {
        self.real.transition(b)?;
        *self.last.lock().unwrap() = serde_json::from_slice(b).map_err(|_| Error::Adapter)?;
        Ok(())
    }
    fn transition_with_class(&mut self, b: &[u8], class: WriteClass) -> Result<()> {
        self.real.transition_with_class(b, class)?;
        *self.last.lock().unwrap() = serde_json::from_slice(b).map_err(|_| Error::Adapter)?;
        Ok(())
    }
    fn disclosure(&mut self, b: &[u8]) -> Result<()> {
        self.real.disclosure(b)
    }
    fn headers(&mut self, h: &[Header]) -> Result<()> {
        self.real.headers(h)
    }
    fn check(&self) -> Result<()> {
        self.real.check()
    }
    fn exposure_capacity(&self) -> Result<bool> {
        self.real.exposure_capacity()
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum WireMode {
    Normal,
    BeforeBody,
    AfterBody,
    LostAckKnown,
}
#[derive(Clone)]
struct Rpc {
    inner: MockRpc,
    times: Arc<Mutex<BTreeMap<u64, u64>>>,
    last: Arc<Mutex<AdapterRecovery>>,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
    attempts: Arc<Mutex<Vec<Vec<u8>>>>,
    calls: Arc<Mutex<Vec<(RpcMethod, Value, Instant)>>>,
    mode: WireMode,
}
impl RpcTransport for Rpc {
    fn request(
        &self,
        m: RpcMethod,
        p: Value,
        d: Instant,
        g: &mut dyn FnMut() -> bool,
    ) -> std::result::Result<Value, crate::public_rpc::RpcError> {
        use crate::public_rpc::RpcError;
        self.calls.lock().unwrap().push((m, p.clone(), d));
        if m == RpcMethod::FeeHistory {
            let n = quantity(&p[1]).map_err(|_| RpcError::Malformed)?;
            return Ok(
                json!({"oldestBlock":format!("0x{:x}",n-4),"baseFeePerGas":vec!["0x3b9aca00";6],"reward":vec![vec!["0x3b9aca00"];5]}),
            );
        }
        if m == RpcMethod::SendRawTransaction {
            if !g() {
                return Err(RpcError::GuardRejected);
            }
            let bytes = raw(&p[0]).map_err(|_| RpcError::Malformed)?;
            let state = self.last.lock().unwrap();
            let own = state
                .account
                .prepared
                .values()
                .find(|x| x.signed.as_ref() == Some(&bytes))
                .expect("DURABLE_SIGNED_INTENT_BEFORE_BODY");
            assert!(own.broadcast_attempts > 0, "DURABLE_ATTEMPT_BEFORE_BODY");
            cec_swap_base::transaction::verify_signed(&bytes, &own.plan, &own.input).unwrap();
            if own.retirement && own.action == Action::ClaimExternal {
                assert!(
                    state.public_disclosure.is_some(),
                    "INDEPENDENT_PUBLIC_BEFORE_RETIREMENT"
                );
            }
            let retained = own.clone();
            drop(state);
            let mut attempts = self.attempts.lock().unwrap();
            attempts.push(bytes.clone());
            let first = attempts.len() == 1;
            drop(attempts);
            if first && self.mode == WireMode::BeforeBody {
                return Err(RpcError::Disconnected);
            }
            self.sent.lock().unwrap().push(bytes);
            let answer = self.inner.request(m, p, d, g)?;
            if first && self.mode == WireMode::LostAckKnown {
                let mut tx = tx_json(&retained, &header(1));
                tx["blockHash"] = Value::Null;
                self.inner
                    .0
                    .lock()
                    .unwrap()
                    .transactions
                    .insert(hx(&retained.transaction().unwrap()), tx);
                return Err(RpcError::Disconnected);
            }
            if first && self.mode == WireMode::AfterBody {
                return Err(RpcError::Disconnected);
            }
            return Ok(answer);
        }
        let mut v = self.inner.request(m, p, d, g)?;
        if matches!(m, RpcMethod::GetBlockByNumber | RpcMethod::GetBlockByHash) && !v.is_null() {
            let n = quantity(&v["number"]).map_err(|_| RpcError::Malformed)? as u64;
            if let Some(t) = self.times.lock().unwrap().get(&n) {
                v["timestamp"] = json!(format!("0x{t:x}"));
            }
        }
        Ok(v)
    }
}
fn rec(t: &Terms, state: u128) -> Vec<u8> {
    [
        addr(t.funder).as_slice(),
        addr(t.recipient).as_slice(),
        addr(t.refund_recipient).as_slice(),
        word(t.amount).as_slice(),
        t.hashlock.as_slice(),
        word(t.refund_at as u128).as_slice(),
        t.nonce.as_slice(),
        t.offer.as_slice(),
        word(state).as_slice(),
    ]
    .concat()
}
fn h(n: u64, times: &BTreeMap<u64, u64>) -> Header {
    let mut v = header(n);
    if let Some(t) = times.get(&n) {
        v.timestamp = *t;
    }
    v
}
fn tx_json(p: &PublicPreparation, block: &Header) -> Value {
    json!({"hash":hx(&p.transaction().unwrap()),"from":hx(&p.plan.signer),"to":hx(&p.plan.to),"input":hx(&p.input),"value":format!("0x{:x}",p.plan.value),"nonce":format!("0x{:x}",p.plan.nonce),"gas":format!("0x{:x}",p.plan.gas),"maxFeePerGas":format!("0x{:x}",p.plan.max_fee),"maxPriorityFeePerGas":format!("0x{:x}",p.plan.priority_fee),"chainId":format!("0x{SEPOLIA:x}"),"blockHash":hx(&block.hash)})
}
fn event(
    f: &Fixture,
    block: &Header,
    tx: Hash,
    topics: Vec<Hash>,
    data: Vec<u8>,
    input: Vec<u8>,
    from: Address,
    value: u128,
) {
    let log = json!({"address":hx(&f.recovery.pins.escrow),"topics":topics.iter().map(|t|hx(t)).collect::<Vec<_>>(),"data":hx(&data),"removed":false,"blockNumber":format!("0x{:x}",block.number),"blockHash":hx(&block.hash),"transactionHash":hx(&tx)});
    let mut r = f.rpc.0.lock().unwrap();
    r.logs.entry(block.number).or_default().push(log.clone());
    r.receipts.insert(hx(&tx),json!({"transactionHash":hx(&tx),"blockNumber":format!("0x{:x}",block.number),"blockHash":hx(&block.hash),"status":"0x1","gasUsed":"0x186a0","effectiveGasPrice":"0x3b9aca00","logs":[log]}));
    r.transactions.insert(hx(&tx),json!({"hash":hx(&tx),"from":hx(&from),"to":hx(&f.recovery.pins.escrow),"input":hx(&input),"value":format!("0x{value:x}")}));
}
fn assert_preserved_credit(o: &PublicObservation, owner: [u8; 20], amount: u128) {
    assert!(o.eth.as_ref().is_some_and(|e| matches!(
        e.latest_state,
        LegState::WithdrawalCredit { beneficiary, amount: credit, withdrawal: WithdrawalState::Unpaid, .. }
        if beneficiary == owner && credit == amount
    )), "RETIREMENT_PRESERVES_UNPAID_CREDIT");
}

fn assert_job(calls: &[(RpcMethod, Value, Instant)], start: Instant, end: Instant) {
    assert!(!calls.is_empty());
    let deadline = calls[0].2;
    assert!(
        calls.iter().all(|x| x.2 == deadline),
        "NO_NESTED_DEADLINE_RENEWAL"
    );
    // Allocation occurs inside the measured operation; clock brackets prove
    // exactly one 30-second job budget, not one renewed budget per read.
    assert!(deadline >= start + Duration::from_secs(30));
    assert!(deadline <= end + Duration::from_secs(30));
}
fn scenario(action: Action) {
    scenario_mode(action, WireMode::Normal)
}
fn scenario_mode(action: Action, mode: WireMode) {
    scenario_mode_for(action, mode, PolicyVersion::V1)
}
fn scenario_mode_for(action: Action, mode: WireMode, version: PolicyVersion) {
    let _lock = TEST_CLOCK.lock().unwrap();
    let mut f = Fixture::new_for(version);
    let owner = f.recovery.account.address;
    let role = if action == Action::ClaimExternal {
        Role::CecContributor
    } else {
        Role::ExternalContributor
    };
    if role == Role::ExternalContributor {
        f.agreement.external_refund_destination = owner.to_vec();
        f.recovery.terms.funder = owner;
        f.recovery.terms.refund_recipient = owner;
    }
    let agreement = f.agreement.clone();
    let agr = agreement.digest().unwrap();
    f.recovery.agreement = agr;
    f.recovery.terms.offer = agr;
    f.recovery.account.agreement = agr;
    f.recovery.account.role = role;
    let root = std::env::current_dir()
        .unwrap()
        .join(".local/eth-public-policy-v1/retirement-bridge")
        .join(hex::encode(owner));
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let input = match action {
        Action::ClaimExternal => claim_calldata(
            f.recovery.terms.id(SEPOLIA, f.recovery.pins.escrow),
            &[11; 32],
        )
        .unwrap(),
        Action::RefundExternal => {
            refund_calldata(f.recovery.terms.id(SEPOLIA, f.recovery.pins.escrow))
        }
        Action::FundExternal => f.recovery.terms.fund_calldata(),
        _ => unreachable!(),
    };
    let plan = TransactionPlan {
        chain: SEPOLIA,
        signer: owner,
        to: f.recovery.pins.escrow,
        value: if action == Action::FundExternal {
            agreement.external_gross
        } else {
            0
        },
        nonce: 0,
        calldata_digest: digest(&input),
        gas: version.gas()[action_index(action).unwrap()],
        max_fee: 3_000_000_000,
        priority_fee: 1_000_000_000,
        l1_fee_cap: 0,
    };
    let signed = fixture_signature(
        &root,
        &plan,
        &input,
        f.recovery.key.as_ref().unwrap().as_bytes(),
    )
    .unwrap();
    let original = PublicPreparation {
        intent: [0x71; 32],
        action,
        plan,
        input,
        signed: Some(signed),
        replacement_of: None,
        created_at: T0,
        last_replacement_at: T0,
        broadcast_attempts: 0,
        possible_exposure: action == Action::ClaimExternal,
        retirement: false,
        receipt: None,
        historical_receipts: vec![],
        finalized: false,
    };
    f.recovery
        .account
        .allocate(original.clone(), f.rpc.0.lock().unwrap().balance)
        .unwrap();
    let e = agreement.external_expiry;
    let base = if action == Action::FundExternal {
        e - 1
    } else {
        e
    };
    let times = BTreeMap::from([(5, base), (6, base + 15), (7, base + 30), (8, base + 45)]);
    if action != Action::FundExternal {
        let (t, d) = f
            .recovery
            .terms
            .funding_event(SEPOLIA, f.recovery.pins.escrow);
        event(
            &f,
            &header(2),
            [0x51; 32],
            t,
            d,
            f.recovery.terms.fund_calldata(),
            f.recovery.terms.funder,
            agreement.external_gross,
        );
        let claim = action == Action::ClaimExternal;
        let n = if claim { 3 } else { 5 };
        let signature = if claim {
            b"Claimed(bytes32,bytes32)".as_slice()
        } else {
            b"Refunded(bytes32)".as_slice()
        };
        event(
            &f,
            &h(n, &times),
            [0x52; 32],
            vec![
                code_hash(signature),
                f.recovery.terms.id(SEPOLIA, f.recovery.pins.escrow),
            ],
            if claim { vec![11; 32] } else { vec![] },
            original.input.clone(),
            [0x55; 20],
            0,
        );
        let mut r = f.rpc.0.lock().unwrap();
        r.record = rec(&f.recovery.terms, if claim { 2 } else { 3 });
        r.credit = agreement.external_gross;
    }
    let budget = SharedRoleBudget::create(
        &root,
        &root.join("budget"),
        &root.join("budget-keyring"),
        version.digest(),
        Usage::default(),
        RoleLease::acquire(SEPOLIA, owner).unwrap(),
        agr,
    )
    .unwrap();
    let real = PublicAdapterPersistence::create(
        &root.join("adapter"),
        &root.join("adapter-keyring"),
        &serde_json::to_vec(&f.recovery).unwrap(),
        Usage::default(),
        budget,
    )
    .unwrap();
    let last = Arc::new(Mutex::new(f.recovery.clone()));
    let sent = Arc::new(Mutex::new(vec![]));
    let rpc = Rpc {
        inner: f.rpc.clone(),
        times: Arc::new(Mutex::new(times.clone())),
        last: last.clone(),
        sent: sent.clone(),
        attempts: Arc::new(Mutex::new(vec![])),
        calls: Arc::new(Mutex::new(vec![])),
        mode,
    };
    let mut a = PublicPairAdapter::candidate(
        f.native.clone(),
        rpc,
        TrackedStore { real, last },
        f.recovery.clone(),
        f.certificates.clone(),
        clock,
    )
    .unwrap();
    f.rpc.advance(5, base);
    let mut observation = a.observe_public(&agreement).unwrap();
    assert!(observation.eth.is_some(), "CURRENT_ETH_REQUIRED");
    if action == Action::FundExternal {
        assert!(
            RecoveryAuthority::checked(
                &a,
                &agreement,
                action,
                original.intent,
                &observation,
                true,
                root.clone()
            )
            .is_err(),
            "BEFORE_FINALIZED_EXPIRY_REFUSED"
        );
        // Advance to a new finalized header exactly at E, preserving old F.
        a.rpc.times.lock().unwrap().insert(6, e);
        f.rpc.advance(6, e);
        observation = a.observe_public(&agreement).unwrap();
    }
    if action != Action::FundExternal {
        assert_preserved_credit(&observation, owner, agreement.external_gross);
    }
    let auth = RecoveryAuthority::checked(
        &a,
        &agreement,
        action,
        original.intent,
        &observation,
        true,
        root.clone(),
    )
    .unwrap();
    assert!(
        RecoveryAuthority::checked(
            &a,
            &agreement,
            Action::RefundExternal,
            [0xee; 32],
            &observation,
            true,
            root.clone()
        )
        .is_err()
    );
    let mut wrong_nonce = observation.clone();
    wrong_nonce.eth.as_mut().unwrap().own_nonce = 1;
    assert!(
        RecoveryAuthority::checked(
            &a,
            &agreement,
            action,
            original.intent,
            &wrong_nonce,
            true,
            root.clone()
        )
        .is_err()
    );
    if action == Action::ClaimExternal {
        let mut private = observation.clone();
        private.public_disclosure = None;
        assert!(
            RecoveryAuthority::checked(
                &a,
                &agreement,
                action,
                original.intent,
                &private,
                true,
                root.clone()
            )
            .is_err()
        );
    }
    let signer = a.recovery.signer.clone();
    let effect = a
        .prepare_retained_eth_impl(&agreement, original.intent, &signer, &auth)
        .unwrap();
    assert!(effect.payload == *original.signed.as_ref().unwrap());
    let mut wrong = effect.clone();
    wrong.action = Action::WithdrawExternal { destination: owner };
    assert!(a.submit_eth_impl(&wrong, &auth).is_err());
    let mut nonce_mismatch = auth.clone();
    nonce_mismatch.authorization.nonce = Some(1);
    assert!(a.submit_eth_impl(&effect, &nonce_mismatch).is_err());
    let mut intent_mismatch = auth.clone();
    intent_mismatch.intent = [0xee; 32];
    assert!(a.submit_eth_impl(&effect, &intent_mismatch).is_err());
    assert!(sent.lock().unwrap().is_empty());
    let reservations = serde_json::to_vec(&a.recovery.account.nonces).unwrap();
    let authority_cost = a.recovery.account.cumulative(None, 0).unwrap();
    let start = Instant::now();
    a.rpc.calls.lock().unwrap().clear();
    let result = a.submit_eth_impl(&effect, &auth);
    assert_job(&a.rpc.calls.lock().unwrap(), start, Instant::now());
    if mode == WireMode::Normal {
        result.unwrap();
    } else {
        assert!(result.is_err());
        assert_eq!(
            a.recovery.account.prepared[&hex::encode(original.intent)].broadcast_attempts,
            1
        );
        assert!(serde_json::to_vec(&a.recovery.account.nonces).unwrap() == reservations);
        assert_eq!(
            a.recovery.account.cumulative(None, 0).unwrap(),
            authority_cost
        );
        let start = Instant::now();
        a.rpc.calls.lock().unwrap().clear();
        a.submit_eth_impl(&effect, &auth).unwrap();
        let calls = a.rpc.calls.lock().unwrap();
        assert_job(&calls, start, Instant::now());
        let exact_hash = json!([hx(&original.transaction().unwrap())]);
        let reconciliation = calls
            .iter()
            .position(|(m, p, _)| *m == RpcMethod::GetTransactionByHash && *p == exact_hash)
            .expect("EXACT_HASH_BEFORE_RETRY");
        if let Some(send) = calls
            .iter()
            .position(|(m, _, _)| *m == RpcMethod::SendRawTransaction)
        {
            assert!(reconciliation < send);
        } else {
            assert!(mode == WireMode::LostAckKnown);
        }
        drop(calls);
        assert!(serde_json::to_vec(&a.recovery.account.nonces).unwrap() == reservations);
        assert_eq!(
            a.recovery.account.cumulative(None, 0).unwrap(),
            authority_cost
        );
        if mode != WireMode::LostAckKnown {
            assert!(
                a.submit_eth_impl(&effect, &auth).is_err(),
                "TWO_ATTEMPTS_ONLY"
            );
        }
    }
    let retirement_bodies = if mode == WireMode::AfterBody { 2 } else { 1 };
    let retirement_attempts = if matches!(mode, WireMode::BeforeBody | WireMode::AfterBody) {
        2
    } else {
        1
    };
    assert_eq!(sent.lock().unwrap().len(), retirement_bodies);
    let attempts = a.rpc.attempts.lock().unwrap();
    assert_eq!(attempts.len(), retirement_attempts);
    assert!(
        attempts
            .iter()
            .all(|bytes| bytes == original.signed.as_ref().unwrap()),
        "EXACT_BYTES_NO_CANCEL_PAYLOAD"
    );
    drop(attempts);
    assert!(a.recovery.account.prepared[&hex::encode(original.intent)].plan == original.plan);
    assert!(a.recovery.account.prepared[&hex::encode(original.intent)].input == original.input);
    assert!(sent.lock().unwrap()[0] == *original.signed.as_ref().unwrap());
    assert!(a.recovery.account.prepared[&hex::encode(original.intent)].retirement);
    assert_eq!(a.recovery.account.latest_nonce, 0);
    let withdraw = Action::WithdrawExternal { destination: owner };
    let withdrawal_intent = [0x72; 32];
    if action != Action::FundExternal {
        let w = RecoveryAuthority::checked(
            &a,
            &agreement,
            withdraw,
            withdrawal_intent,
            &observation,
            false,
            root.clone(),
        )
        .unwrap();
        assert!(
            a.prepare_eth_impl(&agreement, withdraw, withdrawal_intent, &signer, &w)
                .is_err(),
            "ACK_NOT_NONCE_CONSUMPTION"
        );
    }
    let mined_height = if action == Action::FundExternal { 7 } else { 6 };
    let block = h(mined_height, &times);
    {
        let mut r = f.rpc.0.lock().unwrap();
        r.nonce = 1;
        r.finalized_nonce = 1;
        r.pending_nonce = 1;
        r.transactions.insert(
            hx(&original.transaction().unwrap()),
            tx_json(&original, &block),
        );
        r.receipts.insert(hx(&original.transaction().unwrap()),json!({"transactionHash":hx(&original.transaction().unwrap()),"blockNumber":format!("0x{mined_height:x}"),"blockHash":hx(&block.hash),"status":"0x0","gasUsed":"0x5208","effectiveGasPrice":"0x3b9aca00","logs":[]}));
    }
    f.rpc.advance(mined_height, block.timestamp);
    {
        let mut r = f.rpc.0.lock().unwrap();
        r.safe = mined_height - 1;
        r.finalized = mined_height - 1;
        r.finalized_nonce = 0;
    }
    observation = a.observe_public(&agreement).unwrap();
    assert!(
        observation.eth.is_some(),
        "PROVISIONAL_EXACT_RECEIPT_REQUIRED"
    );
    if action != Action::FundExternal {
        assert_preserved_credit(&observation, owner, agreement.external_gross);
    }
    assert_eq!(a.recovery.account.latest_nonce, 1);
    assert_eq!(a.recovery.account.finalized_nonce, 0);
    assert!(!a.recovery.account.prepared[&hex::encode(original.intent)].finalized);
    assert!(a.recovery.account.nonces.pending.is_empty());
    assert_eq!(
        a.recovery.account.cumulative(None, 0).unwrap(),
        gas_cost(&original.plan).unwrap(),
        "FEE_AUTHORITY_RESERVED_UNTIL_F"
    );
    assert!(
        a.confirmed_public_effect(&agreement, &effect, &observation)
            .unwrap()
            .is_none()
    );
    f.rpc.advance(mined_height, block.timestamp);
    f.rpc.0.lock().unwrap().finalized_nonce = 1;
    observation = a.observe_public(&agreement).unwrap();
    assert_eq!(
        a.recovery.account.cumulative(None, 0).unwrap(),
        21_000 * 1_000_000_000u128,
        "CANONICAL_ACTUAL_GAS_ONCE"
    );
    assert!(
        observation.eth.is_some(),
        "FAILED_EXACT_RETIREMENT_RECEIPT_REQUIRED"
    );
    if action != Action::FundExternal {
        assert_preserved_credit(&observation, owner, agreement.external_gross);
    }
    assert_eq!(a.recovery.account.latest_nonce, 1);
    assert!(a.recovery.account.prepared[&hex::encode(original.intent)].finalized);
    assert!(a.recovery.account.nonces.pending.is_empty());
    assert!(
        a.confirmed_public_effect(&agreement, &effect, &observation)
            .unwrap()
            .is_some()
    );
    if action == Action::FundExternal {
        assert!(
            RecoveryAuthority::checked(
                &a,
                &agreement,
                withdraw,
                withdrawal_intent,
                &observation,
                false,
                root
            )
            .is_err()
        );
        assert_eq!(sent.lock().unwrap().len(), retirement_bodies);
        assert_eq!(original.plan.value, agreement.external_gross);
        return;
    }
    let w = RecoveryAuthority::checked(
        &a,
        &agreement,
        withdraw,
        withdrawal_intent,
        &observation,
        false,
        root.clone(),
    )
    .unwrap();
    let start = Instant::now();
    a.rpc.calls.lock().unwrap().clear();
    let payment = a
        .prepare_eth_impl(&agreement, withdraw, withdrawal_intent, &signer, &w)
        .unwrap();
    let calls = a.rpc.calls.lock().unwrap();
    assert_job(&calls, start, Instant::now());
    assert!(calls.iter().any(|(m, _, _)| *m == RpcMethod::FeeHistory));
    assert!(calls.iter().any(|(m, _, _)| *m == RpcMethod::GetCode));
    assert!(
        calls
            .iter()
            .filter(|(m, _, _)| *m == RpcMethod::GetBlockByNumber)
            .count()
            >= 2
    );
    drop(calls);
    let prepared = a.recovery.account.prepared[&hex::encode(withdrawal_intent)].clone();
    assert_eq!(prepared.plan.nonce, 1);
    assert!(prepared.input == withdraw_calldata(a.id(), owner));
    a.submit_eth_impl(&payment, &w).unwrap();
    assert_eq!(sent.lock().unwrap().len(), retirement_bodies + 1);
    let block = h(mined_height + 1, &times);
    event(
        &f,
        &block,
        prepared.transaction().unwrap(),
        vec![
            code_hash(b"Withdrawn(bytes32,address,address,uint256)"),
            a.id(),
            addr(owner),
            addr(owner),
        ],
        word(agreement.external_gross).to_vec(),
        prepared.input.clone(),
        owner,
        0,
    );
    {
        let mut r = f.rpc.0.lock().unwrap();
        r.transactions.insert(
            hx(&prepared.transaction().unwrap()),
            tx_json(&prepared, &block),
        );
        r.nonce = 2;
        r.finalized_nonce = 2;
        r.pending_nonce = 2;
        r.credit = 0;
    }
    f.rpc.advance(block.number, block.timestamp);
    let paid = a.observe_public(&agreement).unwrap();
    assert!(
        paid.eth.as_ref().is_some_and(|e| matches!(
            e.finalized_state,
            LegState::Claimed { .. } | LegState::Refunded { .. }
        )),
        "EXACT_CANONICAL_WITHDRAWAL_PROOF_REQUIRED"
    );
    assert_eq!(a.recovery.account.latest_nonce, 2);
    assert!(
        a.confirmed_public_effect(&agreement, &payment, &paid)
            .unwrap()
            .is_some()
    );
    assert!(a.recovery.account.nonces.pending.is_empty());
    CLOCK.store(w.authorization.absolute_expiry, Ordering::SeqCst);
    assert!(a.submit_eth_impl(&payment, &w).is_err());
    assert_eq!(sent.lock().unwrap().len(), retirement_bodies + 1);
    let durable: AdapterRecovery =
        serde_json::from_slice(&a.persistence.real.recovery_bytes().unwrap()).unwrap();
    durable.account.validate_restore().unwrap();
    assert_eq!(durable.account.latest_nonce, 2);
}
#[test]
#[ignore = "explicit injected operation bridge; frozen CEC_PUBLIC_VECTOR_SIGNER required"]
fn actual_relayed_claim_retirement_consumes_original_nonce_then_withdraws() {
    scenario(Action::ClaimExternal)
}
#[test]
#[ignore = "explicit injected operation bridge; frozen CEC_PUBLIC_VECTOR_SIGNER required"]
fn actual_relayed_refund_retirement_consumes_original_nonce_then_withdraws() {
    scenario(Action::RefundExternal)
}
#[test]
#[ignore = "explicit injected operation bridge; frozen CEC_PUBLIC_VECTOR_SIGNER required"]
fn actual_funding_retirement_requires_finalized_expiry_and_consumes_exact_original() {
    scenario(Action::FundExternal)
}

#[test]
#[ignore = "explicit exact-hash retry operation bridge; frozen CEC_PUBLIC_VECTOR_SIGNER required"]
fn actual_unknown_submit_before_after_body_bounded_exact_retry_and_deadline() {
    scenario_mode(Action::ClaimExternal, WireMode::BeforeBody);
    scenario_mode(Action::ClaimExternal, WireMode::AfterBody);
}
#[test]
#[ignore = "explicit lost-ACK operation bridge; frozen CEC_PUBLIC_VECTOR_SIGNER required"]
fn actual_lost_ack_known_hash_reconciles_without_rebroadcast_or_nonce_debit() {
    scenario_mode(Action::ClaimExternal, WireMode::LostAckKnown);
}

#[test]
#[ignore = "explicit injected operation bridge; frozen CEC_PUBLIC_VECTOR_SIGNER required"]
fn policy_v11_actual_relayed_claim_retirement_consumes_original_nonce_then_withdraws() {
    scenario_mode_for(Action::ClaimExternal, WireMode::Normal, PolicyVersion::V1_1)
}
#[test]
#[ignore = "explicit injected operation bridge; frozen CEC_PUBLIC_VECTOR_SIGNER required"]
fn policy_v11_actual_relayed_refund_retirement_consumes_original_nonce_then_withdraws() {
    scenario_mode_for(
        Action::RefundExternal,
        WireMode::Normal,
        PolicyVersion::V1_1,
    )
}
#[test]
#[ignore = "explicit injected operation bridge; frozen CEC_PUBLIC_VECTOR_SIGNER required"]
fn policy_v11_actual_funding_retirement_requires_finalized_expiry_and_consumes_exact_original() {
    scenario_mode_for(Action::FundExternal, WireMode::Normal, PolicyVersion::V1_1)
}
#[test]
#[ignore = "explicit exact-hash retry operation bridge; frozen CEC_PUBLIC_VECTOR_SIGNER required"]
fn policy_v11_actual_unknown_submit_before_after_body_bounded_exact_retry_and_deadline() {
    scenario_mode_for(
        Action::ClaimExternal,
        WireMode::BeforeBody,
        PolicyVersion::V1_1,
    );
    scenario_mode_for(
        Action::ClaimExternal,
        WireMode::AfterBody,
        PolicyVersion::V1_1,
    );
}
#[test]
#[ignore = "explicit lost-ACK operation bridge; frozen CEC_PUBLIC_VECTOR_SIGNER required"]
fn policy_v11_actual_lost_ack_known_hash_reconciles_without_rebroadcast_or_nonce_debit() {
    scenario_mode_for(
        Action::ClaimExternal,
        WireMode::LostAckKnown,
        PolicyVersion::V1_1,
    )
}
