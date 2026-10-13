//! Bounded mutation fixtures through PublicPairAdapter and its real RPC decoder.
//! Native fixture observations remain synthetic, never native qualification.
use super::*;
use crate::public_policy::{
    Fixture, MemoryPersistence, MockRpc, NativeMock, T0, TEST_CLOCK, clock, header,
};
use crate::public_rpc::RpcError;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
enum Mutation {
    None,
    Identity(&'static str),
    Capability(&'static str),
    Fork(u64),
}
#[derive(Clone)]
struct VariantRpc {
    inner: MockRpc,
    mutation: Arc<Mutex<Mutation>>,
    views: Arc<Mutex<BTreeMap<u64, (Vec<u8>, u128)>>>,
}
impl VariantRpc {
    fn new(inner: MockRpc) -> Self {
        Self {
            inner,
            mutation: Arc::new(Mutex::new(Mutation::None)),
            views: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }
    fn set(&self, mutation: Mutation) {
        *self.mutation.lock().unwrap() = mutation;
    }
    fn view(&self, n: u64, terms: &Terms, state: u8, credit: u128) {
        self.views
            .lock()
            .unwrap()
            .insert(n, (record(terms, state), credit));
    }
}
fn fork_hash(n: u64) -> Hash {
    let mut h = [0xa6; 32];
    h[24..].copy_from_slice(&n.to_be_bytes());
    h
}
impl RpcTransport for VariantRpc {
    fn request(
        &self,
        m: RpcMethod,
        mut p: Value,
        d: Instant,
        g: &mut dyn FnMut() -> bool,
    ) -> std::result::Result<Value, RpcError> {
        let mutation = self.mutation.lock().unwrap().clone();
        if let Mutation::Capability(id) = mutation {
            if m == RpcMethod::GetBlockByNumber
                && ((id == "missing_safe" && p[0] == "safe")
                    || (id == "missing_finalized" && p[0] == "finalized"))
            {
                return Err(RpcError::Remote { code: -32602 });
            }
            if id == "coherent_alias"
                && m == RpcMethod::GetBlockByNumber
                && (p[0] == "safe" || p[0] == "finalized")
            {
                p[0] = json!("latest");
            }
            if id == "ignored_hash_selector"
                && p.as_array()
                    .is_some_and(|a| a.iter().any(|v| v["blockHash"] == json!(hx(&[0xff; 32]))))
            {
                p[1] = at(header(1).hash);
            }
            if id == "pruned_historical_call"
                && m == RpcMethod::Call
                && p[1]["blockHash"] == json!(hx(&header(1).hash))
            {
                return Err(RpcError::Remote { code: -32001 });
            }
            if id == "pruned_historical_receipt" && m == RpcMethod::GetTransactionReceipt {
                return Ok(Value::Null);
            }
            if id == "nonexistent_hash"
                && m == RpcMethod::GetBlockByHash
                && p[0] == json!(hx(&[0xff; 32]))
            {
                return Ok(json!({"hash":hx(&[0xff;32])}));
            }
        }
        let mut fork_by_hash = None;
        if let Mutation::Fork(from) = mutation {
            if m == RpcMethod::GetBlockByHash {
                if let Ok(hash) = hh(&p[0]) {
                    let n = u64::from_be_bytes(hash[24..].try_into().unwrap());
                    if hash == fork_hash(n) && n >= from {
                        p[0] = json!(hx(&header(n).hash));
                        fork_by_hash = Some(n);
                    }
                }
            }
        }
        let mut result = self.inner.request(m, p.clone(), d, g)?;
        if let Mutation::Capability(id) = mutation {
            if m == RpcMethod::GetBlockByNumber && p[0] == "safe" {
                if id == "ignored_safe_finalized" {
                    result["hash"] = json!(hx(&header(3).hash));
                }
                if id == "malformed_safe" {
                    result["hash"] = json!("0xabc");
                }
            }
        }

        if let Mutation::Identity(id) = mutation {
            match id {
                "wrong_chain" if m == RpcMethod::ChainId => result = json!("0x1"),
                "wrong_genesis" if m == RpcMethod::GetBlockByNumber && p[0] == "0x0" => {
                    result["hash"] = json!(hx(&[0xb1; 32]))
                }
                "wrong_deployment" if m == RpcMethod::GetTransactionReceipt => {
                    result["contractAddress"] = json!(hx(&[0xb2; 20]))
                }
                "wrong_runtime"
                    if m == RpcMethod::GetCode
                        && p[0] == json!(hx(&self.inner.0.lock().unwrap().pins.escrow)) =>
                {
                    result = json!("0x00")
                }
                "wrong_domain" | "wrong_version" if m == RpcMethod::Call => {
                    let data = raw(&p[0]["data"]).map_err(|_| RpcError::Malformed)?;
                    if id == "wrong_domain" && data.starts_with(&calldata("DOMAIN()", &[])[..4]) {
                        result = json!(hx(&[0xb3; 32]));
                    }
                    if id == "wrong_version" && data.starts_with(&calldata("VERSION()", &[])[..4]) {
                        result = json!(hx(&word(2)));
                    }
                }
                _ => {}
            }
        }
        if let Mutation::Fork(from) = mutation {
            if (m == RpcMethod::GetBlockByNumber || m == RpcMethod::GetBlockByHash)
                && !result.is_null()
            {
                let n = fork_by_hash.unwrap_or(
                    quantity(&result["number"]).map_err(|_| RpcError::Malformed)? as u64,
                );
                if n >= from {
                    result["hash"] = json!(hx(&fork_hash(n)));
                    result["parentHash"] = json!(hx(&if n > from {
                        fork_hash(n - 1)
                    } else {
                        header(n - 1).hash
                    }));
                }
            }
        }
        if m == RpcMethod::Call {
            let data = raw(&p[0]["data"]).map_err(|_| RpcError::Malformed)?;
            if let Ok(hash) = hh(&p[1]["blockHash"]) {
                let n = u64::from_be_bytes(hash[24..].try_into().unwrap());
                if let Some((record, credit)) = self.views.lock().unwrap().get(&n) {
                    if data.starts_with(&calldata("swaps(bytes32)", &[])[..4]) {
                        result = json!(hx(record));
                    }
                    if data.starts_with(&calldata("credits(bytes32)", &[])[..4]) {
                        result = json!(hx(&word(*credit)));
                    }
                }
            }
        }
        Ok(result)
    }
}
fn adapter(
    f: &Fixture,
    rpc: VariantRpc,
) -> PublicPairAdapter<NativeMock, VariantRpc, MemoryPersistence> {
    PublicPairAdapter::candidate(
        f.native.clone(),
        rpc,
        MemoryPersistence::default(),
        f.recovery.clone(),
        f.certificates.clone(),
        clock,
    )
    .unwrap()
}
fn record(t: &Terms, state: u8) -> Vec<u8> {
    [
        addr(t.funder).as_slice(),
        addr(t.recipient).as_slice(),
        addr(t.refund_recipient).as_slice(),
        word(t.amount).as_slice(),
        t.hashlock.as_slice(),
        word(t.refund_at as u128).as_slice(),
        t.nonce.as_slice(),
        t.offer.as_slice(),
        word(state as u128).as_slice(),
    ]
    .concat()
}
fn add_event(
    f: &Fixture,
    n: u64,
    tx: Hash,
    topics: Vec<Hash>,
    data: Vec<u8>,
    from: Address,
    input: Vec<u8>,
    value: u128,
) {
    let h = header(n);
    let escrow = f.recovery.pins.escrow;
    let log = json!({"address":hx(&escrow),"topics":topics.iter().map(|h|hx(h)).collect::<Vec<_>>(),"data":hx(&data),"removed":false,"blockNumber":format!("0x{n:x}"),"blockHash":hx(&h.hash),"transactionHash":hx(&tx)});
    let mut s = f.rpc.0.lock().unwrap();
    s.logs.entry(n).or_default().push(log.clone());
    s.receipts.insert(hx(&tx),json!({"transactionHash":hx(&tx),"blockNumber":format!("0x{n:x}"),"blockHash":hx(&h.hash),"status":"0x1","gasUsed":"0x186a0","effectiveGasPrice":"0x3b9aca00","logs":[log]}));
    s.transactions.insert(hx(&tx),json!({"hash":hx(&tx),"from":hx(&from),"to":hx(&escrow),"input":hx(&input),"value":format!("0x{value:x}")}));
}
fn funded(f: &Fixture) {
    let t = &f.recovery.terms;
    let (topics, data) = t.funding_event(SEPOLIA, f.recovery.pins.escrow);
    add_event(
        f,
        2,
        [0xc1; 32],
        topics,
        data,
        t.funder,
        t.fund_calldata(),
        t.amount,
    );
}

#[test]
fn l04_identity_provider_and_record_mutations() {
    l04_identity_provider_and_record_mutations_for(PolicyVersion::V1)
}
fn l04_identity_provider_and_record_mutations_for(version: PolicyVersion) {
    let _clock = TEST_CLOCK.lock().unwrap();
    for id in [
        "wrong_chain",
        "wrong_genesis",
        "wrong_deployment",
        "wrong_runtime",
        "wrong_domain",
        "wrong_version",
    ] {
        let f = Fixture::new_for(version);
        let rpc = VariantRpc::new(f.rpc.clone());
        rpc.set(Mutation::Identity(id));
        let mut a = adapter(&f, rpc);
        let o = a.observe_public(&f.agreement).unwrap();
        assert!(o.eth.is_none(), "{id}: invalid identity recognized");
        assert!(o.cec_verified.is_some(), "{id}: independent CEC lost");
        assert!(!a.fresh_eth_observation);
        assert!(
            a.certificates.quarantined,
            "{id}: invalid provider not quarantined"
        );
        assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
        println!(
            "VARIANT L04 {id} PASS actual_adapter identity_refused independent_cec retained no_submission"
        );
    }
    for id in [
        "wrong_funder",
        "wrong_beneficiary",
        "wrong_principal",
        "wrong_nonce",
        "wrong_expiry",
    ] {
        let f = Fixture::new_for(version);
        funded(&f);
        let mut bad = f.recovery.terms.clone();
        match id {
            "wrong_funder" => bad.funder = [0xe1; 20],
            "wrong_beneficiary" => bad.recipient = [0xe2; 20],
            "wrong_principal" => bad.amount += 1,
            "wrong_nonce" => bad.nonce[0] ^= 1,
            "wrong_expiry" => bad.refund_at += 1,
            _ => unreachable!(),
        };
        f.rpc.0.lock().unwrap().record = record(&bad, 1);
        f.rpc.advance(2, T0 + 15);
        let rpc = VariantRpc::new(f.rpc.clone());
        let mut a = adapter(&f, rpc);
        let o = a.observe_public(&f.agreement).unwrap();
        let e = o.eth.unwrap();
        assert!(matches!(e.latest_state, LegState::Unknown), "{id}");
        assert!(matches!(e.finalized_state, LegState::Unknown), "{id}");
        assert!(!e.canonical_payment);
        assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
        println!("VARIANT L04 {id} PASS actual_adapter mismatched_record_unknown no_success");
    }
}
#[test]
fn l04_wrong_cec_profile_preserves_exact_adapter_agreement_binding() {
    l04_wrong_cec_profile_preserves_exact_adapter_agreement_binding_for(PolicyVersion::V1)
}
fn l04_wrong_cec_profile_preserves_exact_adapter_agreement_binding_for(version: PolicyVersion) {
    let _clock = TEST_CLOCK.lock().unwrap();
    let f = Fixture::new_for(version);
    let mut a = adapter(&f, VariantRpc::new(f.rpc.clone()));
    let mut wrong = f.agreement.clone();
    wrong.native_profile[0] ^= 1;
    assert!(matches!(a.observe_public(&wrong), Err(Error::Terms)));
    assert!(
        a.observe_public(&f.agreement)
            .unwrap()
            .cec_verified
            .is_some()
    );
    assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
    println!(
        "VARIANT L04 wrong_cec_profile PASS actual_adapter agreement_digest_refusal original_preserved"
    );
}
/// Inject a branch mismatch in the native provider certificate, while preserving
/// the actual adapter path and real policy validation. No native proof is claimed.
struct MismatchedBranchNative(NativeMock);
impl NativeCecLeg for MismatchedBranchNative {
    fn observe_native(&mut self, a: &Agreement) -> Result<(LegState, Cursor, u64, u64)> {
        self.0.observe_native(a)
    }
    fn observe_native_public(&mut self, a: &Agreement) -> Result<(CecVerifiedEvidence, u64)> {
        let (mut c, n) = self.0.observe_native_public(a)?;
        c.branches = [[0xb1; 32], [0xb2; 32]];
        Ok((c, n))
    }
    fn validate_native_artifacts(&mut self, a: &Agreement, c: &[u8], r: &[u8]) -> Result<()> {
        self.0.validate_native_artifacts(a, c, r)
    }
    fn validate_native_lock(&mut self, a: &Agreement, l: &[u8]) -> Result<()> {
        self.0.validate_native_lock(a, l)
    }
    fn prepare_native(
        &mut self,
        a: &Agreement,
        k: Action,
        i: Hash,
        s: &SignerRef,
        p: Option<&ExposurePermit<'_>>,
    ) -> Result<PreparedEffect> {
        self.0.prepare_native(a, k, i, s, p)
    }
    fn validate_native_effect(&mut self, a: &Agreement, e: &PreparedEffect) -> Result<()> {
        self.0.validate_native_effect(a, e)
    }
    fn submit_native(
        &mut self,
        e: &PreparedEffect,
        p: Option<&ExposurePermit<'_>>,
    ) -> Result<adapter::Receipt> {
        self.0.submit_native(e, p)
    }
}
#[test]
fn l04_wrong_cec_branch_recovery_evidence_refused_by_actual_policy() {
    l04_wrong_cec_branch_recovery_evidence_refused_by_actual_policy_for(PolicyVersion::V1)
}
fn l04_wrong_cec_branch_recovery_evidence_refused_by_actual_policy_for(version: PolicyVersion) {
    let _clock = TEST_CLOCK.lock().unwrap();
    let mut f = Fixture::new_for(version);
    f.native.state = LegState::Funded(FundedLeg {
        agreement_digest: f.agreement.digest().unwrap(),
        locator: vec![1],
        assurance: Assurance::CanonicalFinalized,
        block_hash: header(1).hash,
        cec_branches: Some([[0xa1; 32], [0xa2; 32]]),
    });
    let mut a = PublicPairAdapter::candidate(
        MismatchedBranchNative(f.native.clone()),
        VariantRpc::new(f.rpc.clone()),
        MemoryPersistence::default(),
        f.recovery.clone(),
        f.certificates.clone(),
        clock,
    )
    .unwrap();
    let o = a.observe_public(&f.agreement).unwrap();
    assert!(matches!(
        authorize(
            &a.policy(&f.agreement),
            &f.agreement,
            Role::CecContributor,
            Action::RefundCec,
            &o,
            false
        ),
        Err(Error::Observation)
    ));
    assert!(matches!(
        authorize(
            &a.policy(&f.agreement),
            &f.agreement,
            Role::ExternalContributor,
            Action::FundExternal,
            &o,
            false
        ),
        Err(Error::Observation)
    ));
    assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
    println!(
        "VARIANT L04 wrong_cec_branch PASS actual_adapter_observation core_policy_nonmissing_branch_mismatch_refused"
    );
}
#[test]
fn l05_capability_mutation_table_and_equal_valid_heads() {
    l05_capability_mutation_table_and_equal_valid_heads_for(PolicyVersion::V1)
}
fn l05_capability_mutation_table_and_equal_valid_heads_for(version: PolicyVersion) {
    let _clock = TEST_CLOCK.lock().unwrap();
    for id in [
        "missing_safe",
        "missing_finalized",
        "ignored_hash_selector",
        "nonexistent_hash",
        "pruned_historical_call",
        "pruned_historical_receipt",
    ] {
        let f = Fixture::new_for(version);
        let rpc = VariantRpc::new(f.rpc.clone());
        rpc.set(Mutation::Capability(id));
        let mut a = adapter(&f, rpc);
        assert!(
            a.probe_capabilities(Instant::now() + Duration::from_secs(30))
                .is_err(),
            "{id}"
        );
        assert!(!a.capabilities_ready);
        assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
        println!("VARIANT L05 {id} PASS actual_adapter capability_refused no_fallback");
    }
    for id in ["ignored_safe_finalized", "malformed_safe"] {
        let f = Fixture::new_for(version);
        f.rpc.advance(3, T0 + 30);
        {
            let mut s = f.rpc.0.lock().unwrap();
            s.safe = 1;
            s.finalized = 1;
        }
        let rpc = VariantRpc::new(f.rpc.clone());
        rpc.set(Mutation::Capability(id));
        let mut a = adapter(&f, rpc);
        let o = a.observe_public(&f.agreement).unwrap();
        assert!(
            o.eth.is_none(),
            "{id}: inconsistent or malformed tag recognized"
        );
        assert!(o.cec_verified.is_some());
        assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
        println!(
            "VARIANT L05 {id} PASS detectable_inconsistent_or_malformed_tag_refused independent_cec"
        );
    }
    let f = Fixture::new_for(version);
    let mut a = adapter(&f, VariantRpc::new(f.rpc.clone()));
    a.probe_capabilities(Instant::now() + Duration::from_secs(30))
        .unwrap();
    let o = a.observe_public(&f.agreement).unwrap();
    let e = o.eth.unwrap();
    assert_eq!(e.latest.block_hash, e.safe.block_hash);
    assert_eq!(e.safe.block_hash, e.finalized.block_hash);
    println!("VARIANT L05 equal_valid_heads PASS actual_adapter accepts_equal_coherent_tags");
}
#[test]
fn l05_coherent_ignored_tags_are_observationally_equal_to_valid_equal_heads() {
    l05_coherent_ignored_tags_are_observationally_equal_to_valid_equal_heads_for(PolicyVersion::V1)
}
fn l05_coherent_ignored_tags_are_observationally_equal_to_valid_equal_heads_for(
    version: PolicyVersion,
) {
    let _clock = TEST_CLOCK.lock().unwrap();
    let f = Fixture::new_for(version);
    f.rpc.advance(3, T0 + 30);
    {
        let mut s = f.rpc.0.lock().unwrap();
        s.safe = 1;
        s.finalized = 1;
    }
    let rpc = VariantRpc::new(f.rpc.clone());
    rpc.set(Mutation::Capability("coherent_alias"));
    let mut a = adapter(&f, rpc);
    a.probe_capabilities(Instant::now() + Duration::from_secs(30))
        .unwrap();
    let o = a.observe_public(&f.agreement).unwrap();
    let e = o.eth.unwrap();
    assert_eq!(e.latest.height, 3);
    assert_eq!(e.safe.height, 3);
    assert_eq!(e.finalized.height, 3);
    assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
    println!(
        "VARIANT L05 ignored_safe_finalized NOT_PROVABLE coherent_alias_is_indistinguishable_from_equal_valid_heads; no rejection claim"
    );
}
#[test]
fn l09_replacement_conflict_lag_and_coherent_original_recovery() {
    l09_replacement_conflict_lag_and_coherent_original_recovery_for(PolicyVersion::V1)
}
fn l09_replacement_conflict_lag_and_coherent_original_recovery_for(version: PolicyVersion) {
    let _clock = TEST_CLOCK.lock().unwrap();
    for conflict in [false, true] {
        let f = Fixture::new_for(version);
        f.rpc.advance(3, T0 + 30);
        let original = VariantRpc::new(f.rpc.clone());
        let mut a = adapter(&f, original.clone());
        let first = a.observe_public(&f.agreement).unwrap();
        assert_eq!(first.eth.unwrap().finalized.height, 3);
        let anchor = a.certificates.accepted_finalized.clone().unwrap();
        let replacement = VariantRpc::new(f.rpc.clone());
        if conflict {
            replacement.set(Mutation::Fork(2));
        } else {
            let mut s = f.rpc.0.lock().unwrap();
            s.latest = 2;
            s.safe = 2;
            s.finalized = 2;
        }
        a.reconnect("replacement".into(), replacement).unwrap();
        let bad = a.observe_public(&f.agreement).unwrap();
        assert!(bad.eth.is_none());
        assert_eq!(a.certificates.accepted_finalized.as_ref().unwrap(), &anchor);
        assert!(bad.cec_verified.is_some());
        assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
        if conflict {
            assert!(a.certificates.quarantined);
            println!(
                "VARIANT L09 replacement_provider_conflict PASS finalized_anchor_retained quarantine independent_cec"
            );
        } else {
            assert!(!a.certificates.quarantined);
            println!("VARIANT L09 replacement_provider_lag PASS lag_never_rewinds_anchor");
            f.rpc.advance(4, T0 + 45);
            a.reconnect("original".into(), original).unwrap();
            let good = a.observe_public(&f.agreement).unwrap();
            assert_eq!(good.eth.unwrap().finalized.height, 4);
            assert_eq!(a.certificates.headers[&3], anchor);
            println!(
                "VARIANT L09 coherent_original_recovery PASS original_continuity_restored retained_anchor"
            );
        }
    }
}
#[test]
fn l10_nonfinal_funding_resolution_withdrawal_reorgs() {
    l10_nonfinal_funding_resolution_withdrawal_reorgs_for(PolicyVersion::V1)
}
fn l10_nonfinal_funding_resolution_withdrawal_reorgs_for(version: PolicyVersion) {
    let _clock = TEST_CLOCK.lock().unwrap();
    for id in ["funding_reorg", "resolution_reorg", "withdrawal_reorg"] {
        let f = Fixture::new_for(version);
        funded(&f);
        let t = &f.recovery.terms;
        let swap = t.id(SEPOLIA, f.recovery.pins.escrow);
        let rpc = VariantRpc::new(f.rpc.clone());
        rpc.view(1, t, 0, 0);
        rpc.view(2, t, 1, 0);
        if id != "funding_reorg" {
            add_event(
                &f,
                3,
                [0xc2; 32],
                vec![code_hash(b"Claimed(bytes32,bytes32)"), swap],
                vec![11; 32],
                [0xee; 20],
                claim_calldata(swap, &[11; 32]).unwrap(),
                0,
            );
            rpc.view(3, t, 2, t.amount);
        }
        if id == "withdrawal_reorg" {
            let dest = t.recipient;
            add_event(
                &f,
                4,
                [0xc3; 32],
                vec![
                    code_hash(b"Withdrawn(bytes32,address,address,uint256)"),
                    swap,
                    addr(dest),
                    addr(dest),
                ],
                word(t.amount).to_vec(),
                dest,
                withdraw_calldata(swap, dest),
                0,
            );
            rpc.view(4, t, 2, 0);
        }
        let height = match id {
            "funding_reorg" => 2,
            "resolution_reorg" => 3,
            _ => 4,
        };
        f.rpc.advance(height, T0 + (height - 1) * 15);
        {
            let mut s = f.rpc.0.lock().unwrap();
            s.finalized = height - 1;
            s.safe = height - 1;
        }
        let mut a = adapter(&f, rpc.clone());
        let before = a.observe_public(&f.agreement).unwrap();
        let e = before.eth.as_ref().unwrap();
        assert!(!e.canonical_payment);
        match id {
            "funding_reorg" => assert!(matches!(e.latest_state, LegState::Funded(_))),
            "resolution_reorg" => {
                assert!(matches!(e.latest_state, LegState::WithdrawalCredit { .. }))
            }
            _ => assert!(matches!(
                e.latest_state,
                LegState::Claimed {
                    assurance: Assurance::Unconfirmed,
                    ..
                }
            )),
        };
        let anchor = a.certificates.accepted_finalized.clone().unwrap();
        rpc.set(Mutation::Fork(height));
        rpc.view(
            height,
            t,
            if id == "funding_reorg" {
                0
            } else if id == "resolution_reorg" {
                1
            } else {
                2
            },
            if id == "withdrawal_reorg" {
                t.amount
            } else {
                0
            },
        );
        {
            let mut s = f.rpc.0.lock().unwrap();
            s.logs.remove(&height);
            s.receipts.remove(&hx(&if height == 2 {
                [0xc1; 32]
            } else if height == 3 {
                [0xc2; 32]
            } else {
                [0xc3; 32]
            }));
        }
        let after = a.observe_public(&f.agreement).unwrap();
        let e = after.eth.unwrap();
        assert!(!e.canonical_payment);
        assert_eq!(a.certificates.accepted_finalized.as_ref().unwrap(), &anchor);
        assert!(!a.certificates.quarantined);
        match id {
            "funding_reorg" => assert!(!matches!(
                e.latest_state,
                LegState::Funded(_) | LegState::Claimed { .. }
            )),
            "resolution_reorg" => assert!(matches!(e.latest_state, LegState::Funded(_))),
            _ => assert!(matches!(
                e.latest_state,
                LegState::WithdrawalCredit {
                    withdrawal: WithdrawalState::Unpaid,
                    ..
                }
            )),
        };
        if id != "funding_reorg" {
            assert!(after.public_disclosure.is_some());
        }
        assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
        println!(
            "VARIANT L10 {id} PASS actual_adapter nonfinal_fact_invalidated finalized_anchor_retained disclosure_monotonic no_payment"
        );
    }
}

// Fresh v1.1 bindings exercise the same original component tables.
#[test]
fn policy_v11_l04_identity_provider_and_record_mutations() {
    l04_identity_provider_and_record_mutations_for(PolicyVersion::V1_1)
}

#[test]
fn policy_v11_l04_wrong_cec_profile_preserves_exact_adapter_agreement_binding() {
    l04_wrong_cec_profile_preserves_exact_adapter_agreement_binding_for(PolicyVersion::V1_1)
}

#[test]
fn policy_v11_l04_wrong_cec_branch_recovery_evidence_refused_by_actual_policy() {
    l04_wrong_cec_branch_recovery_evidence_refused_by_actual_policy_for(PolicyVersion::V1_1)
}

#[test]
fn policy_v11_l05_capability_mutation_table_and_equal_valid_heads() {
    l05_capability_mutation_table_and_equal_valid_heads_for(PolicyVersion::V1_1)
}

#[test]
fn policy_v11_l05_coherent_ignored_tags_are_observationally_equal_to_valid_equal_heads() {
    l05_coherent_ignored_tags_are_observationally_equal_to_valid_equal_heads_for(
        PolicyVersion::V1_1,
    )
}

#[test]
fn policy_v11_l09_replacement_conflict_lag_and_coherent_original_recovery() {
    l09_replacement_conflict_lag_and_coherent_original_recovery_for(PolicyVersion::V1_1)
}

#[test]
fn policy_v11_l10_nonfinal_funding_resolution_withdrawal_reorgs() {
    l10_nonfinal_funding_resolution_withdrawal_reorgs_for(PolicyVersion::V1_1)
}
