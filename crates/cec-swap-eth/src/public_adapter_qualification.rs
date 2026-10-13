//! Finite component qualification through the real public candidate adapter.
use crate::{public_adapter::*, public_evidence::*, public_policy::*, public_rpc::*, *};
use cec_swap_core::{Error, adapter::*, public_policy::*};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
fn adapter(f: &Fixture) -> PublicPairAdapter<NativeMock, MockRpc, MemoryPersistence> {
    PublicPairAdapter::candidate(
        f.native.clone(),
        f.rpc.clone(),
        MemoryPersistence::default(),
        f.recovery.clone(),
        f.certificates.clone(),
        clock,
    )
    .unwrap()
}
#[test]
fn l04_l08_identity_failure_keeps_native_recovery_and_public_bytes() {
    l04_l08_identity_failure_keeps_native_recovery_and_public_bytes_for(PolicyVersion::V1)
}
fn l04_l08_identity_failure_keeps_native_recovery_and_public_bytes_for(version: PolicyVersion) {
    let _guard = TEST_CLOCK.lock().unwrap();
    let f = Fixture::new_for(version);
    let mut a = adapter(&f);
    let tx = [0x44; 32];
    let input = claim_calldata(
        f.recovery.terms.id(SEPOLIA, f.recovery.pins.escrow),
        &[11; 32],
    )
    .unwrap();
    f.rpc.0.lock().unwrap().transactions.insert(
        hx(&tx),
        json!({"hash":hx(&tx),"to":hx(&f.recovery.pins.escrow),"input":hx(&input)}),
    );
    a.collect_locator(tx).unwrap();
    f.rpc.0.lock().unwrap().pins.runtime.push(0);
    let o = a.observe_public(&f.agreement).unwrap();
    assert!(o.eth.is_none());
    assert!(o.cec_verified.is_some());
    assert_eq!(o.public_disclosure.unwrap().secret.as_bytes(), &[11; 32]);
    assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
}
#[test]
fn l13_l14_independent_public_claim_persists_before_failed_native_observer() {
    l13_l14_independent_public_claim_persists_before_failed_native_observer_for(PolicyVersion::V1)
}
fn l13_l14_independent_public_claim_persists_before_failed_native_observer_for(
    version: PolicyVersion,
) {
    let _guard = TEST_CLOCK.lock().unwrap();
    let f = Fixture::new_for(version);
    let mut a = adapter(&f);
    let tx = [0x45; 32];
    let input = claim_calldata(
        f.recovery.terms.id(SEPOLIA, f.recovery.pins.escrow),
        &[11; 32],
    )
    .unwrap();
    f.rpc.0.lock().unwrap().transactions.insert(
        hx(&tx),
        json!({"hash":hx(&tx),"to":hx(&f.recovery.pins.escrow),"input":hx(&input)}),
    );
    a.collect_locator(tx).unwrap();
    assert_eq!(a.persistence.disclosures.len(), 1);
    a.native.fail = true;
    f.rpc.0.lock().unwrap().fail = Some(RpcMethod::GetBlockByNumber);
    let o = a.observe_public(&f.agreement).unwrap();
    assert!(o.eth.is_none());
    assert!(o.cec_verified.is_none());
    assert!(o.public_disclosure.is_some());
    let saved: AdapterRecovery = serde_json::from_slice(&a.recovery_bytes().unwrap()).unwrap();
    assert!(saved.public_disclosure.is_some());
    assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
}
#[test]
fn l13_private_locally_retained_secret_is_never_public_disclosure() {
    l13_private_locally_retained_secret_is_never_public_disclosure_for(PolicyVersion::V1)
}
fn l13_private_locally_retained_secret_is_never_public_disclosure_for(version: PolicyVersion) {
    let _guard = TEST_CLOCK.lock().unwrap();
    let f = Fixture::new_for(version);
    let mut a = adapter(&f);
    assert!(
        a.observe_public(&f.agreement)
            .unwrap()
            .public_disclosure
            .is_none()
    );
    let tx = [0x46; 32];
    let bad = claim_calldata(
        f.recovery.terms.id(SEPOLIA, f.recovery.pins.escrow),
        &[12; 32],
    )
    .unwrap();
    f.rpc.0.lock().unwrap().transactions.insert(
        hx(&tx),
        json!({"hash":hx(&tx),"to":hx(&f.recovery.pins.escrow),"input":hx(&bad)}),
    );
    a.collect_locator(tx).unwrap();
    assert!(a.persistence.disclosures.is_empty());
}

#[test]
fn l13_relayed_claimed_event_independently_discloses_before_native_failure() {
    l13_relayed_claimed_event_independently_discloses_before_native_failure_for(PolicyVersion::V1)
}
fn l13_relayed_claimed_event_independently_discloses_before_native_failure_for(
    version: PolicyVersion,
) {
    let _guard = TEST_CLOCK.lock().unwrap();
    let f = Fixture::new_for(version);
    let mut a = adapter(&f);
    let id = f.recovery.terms.id(SEPOLIA, f.recovery.pins.escrow);
    let (fund_topics, fund_data) = f
        .recovery
        .terms
        .funding_event(SEPOLIA, f.recovery.pins.escrow);
    let add = |n: u64,
               tx: [u8; 32],
               topics: Vec<[u8; 32]>,
               data: Vec<u8>,
               from: [u8; 20],
               input: Vec<u8>,
               value: u128| {
        let h = header(n);
        let log = json!({"address":hx(&f.recovery.pins.escrow),"topics":topics.iter().map(|t|hx(t)).collect::<Vec<_>>(),"data":hx(&data),"removed":false,"blockNumber":format!("0x{n:x}"),"blockHash":hx(&h.hash),"transactionHash":hx(&tx)});
        let mut rpc = f.rpc.0.lock().unwrap();
        rpc.logs.entry(n).or_default().push(log.clone());
        rpc.receipts.insert(hx(&tx),json!({"transactionHash":hx(&tx),"blockNumber":format!("0x{n:x}"),"blockHash":hx(&h.hash),"status":"0x1","gasUsed":"0x186a0","effectiveGasPrice":"0x3b9aca00","logs":[log]}));
        rpc.transactions.insert(hx(&tx),json!({"hash":hx(&tx),"from":hx(&from),"to":hx(&f.recovery.pins.escrow),"input":hx(&input),"value":format!("0x{value:x}")}));
    };
    add(
        2,
        [0x81; 32],
        fund_topics,
        fund_data,
        f.recovery.terms.funder,
        f.recovery.terms.fund_calldata(),
        f.recovery.terms.amount,
    );
    let relayer = [0x82; 20];
    assert_ne!(relayer, f.recovery.terms.funder);
    assert_ne!(relayer, f.recovery.terms.recipient);
    add(
        3,
        [0x83; 32],
        vec![code_hash(b"Claimed(bytes32,bytes32)"), id],
        vec![11; 32],
        relayer,
        claim_calldata(id, &[11; 32]).unwrap(),
        0,
    );
    {
        let mut rpc = f.rpc.0.lock().unwrap();
        rpc.record = [
            addr(f.recovery.terms.funder).as_slice(),
            addr(f.recovery.terms.recipient).as_slice(),
            addr(f.recovery.terms.refund_recipient).as_slice(),
            word(f.recovery.terms.amount).as_slice(),
            f.recovery.terms.hashlock.as_slice(),
            word(f.recovery.terms.refund_at as u128).as_slice(),
            f.recovery.terms.nonce.as_slice(),
            f.recovery.terms.offer.as_slice(),
            word(2).as_slice(),
        ]
        .concat();
        rpc.credit = f.recovery.terms.amount;
        // Neither latest nor pending full-block input supplies the secret.
        rpc.block_transactions.clear();
        rpc.pending_transactions.clear();
    }
    f.rpc.advance(3, header(3).timestamp);
    a.native.fail = true;
    let observed = a.observe_public(&f.agreement).unwrap();
    assert!(observed.cec_verified.is_none());
    let public = observed.public_disclosure.unwrap();
    assert_eq!(public.secret.as_bytes(), &[11; 32]);
    assert_eq!(public.transaction, vec![11; 32]);
    assert_eq!(a.persistence.disclosures.len(), 1);
    assert!(matches!(
        observed.eth.unwrap().finalized_state,
        LegState::WithdrawalCredit {
            resolution: ExternalResolution::Claim,
            ..
        }
    ));
    let restored: AdapterRecovery = serde_json::from_slice(&a.recovery_bytes().unwrap()).unwrap();
    assert_eq!(
        restored.public_disclosure.unwrap().secret.as_bytes(),
        &[11; 32]
    );
    assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
}
#[test]
fn l08_l09_equal_heads_supported_stale_finalized_and_partial_rpc_do_not_zero() {
    l08_l09_equal_heads_supported_stale_finalized_and_partial_rpc_do_not_zero_for(PolicyVersion::V1)
}
fn l08_l09_equal_heads_supported_stale_finalized_and_partial_rpc_do_not_zero_for(
    version: PolicyVersion,
) {
    let _guard = TEST_CLOCK.lock().unwrap();
    let f = Fixture::new_for(version);
    let mut a = adapter(&f);
    let equal = a.observe_public(&f.agreement).unwrap();
    let e = equal.eth.unwrap();
    assert_eq!(e.latest.block_hash, e.safe.block_hash);
    assert_eq!(e.safe.block_hash, e.finalized.block_hash);
    f.rpc.advance(130, T0 + 1935);
    {
        let mut state = f.rpc.0.lock().unwrap();
        state.finalized = 1;
        state.safe = 129;
    }
    let next = a.observe_public(&f.agreement).unwrap();
    let e = next.eth.unwrap();
    assert_eq!(e.finalized.height, 1);
    assert_eq!(e.latest.height, 130);
    assert!(matches!(e.finalized_state, LegState::Unfunded));
    f.rpc.0.lock().unwrap().fail = Some(RpcMethod::GetCode);
    let partial = a.observe_public(&f.agreement).unwrap();
    assert!(partial.eth.is_none());
    assert!(partial.cec_verified.is_some());
}
struct FaultRpc {
    inner: MockRpc,
    wrong_height: Option<u64>,
    ignore_missing: bool,
}
impl RpcTransport for FaultRpc {
    fn request(
        &self,
        m: RpcMethod,
        mut params: Value,
        d: Instant,
        g: &mut dyn FnMut() -> bool,
    ) -> std::result::Result<Value, RpcError> {
        if self.ignore_missing
            && m == RpcMethod::GetCode
            && params[1]["blockHash"] == json!(hx(&[0xff; 32]))
        {
            params[1] = at(header(1).hash);
        }
        let mut result = self.inner.request(m, params.clone(), d, g)?;
        if m == RpcMethod::GetBlockByNumber
            && self
                .wrong_height
                .is_some_and(|n| params[0] == json!(format!("0x{n:x}")))
        {
            result["hash"] = json!(hx(&[0xab; 32]));
        }
        Ok(result)
    }
}
#[test]
fn l05_ignored_hash_selector_rejected_without_latest_downgrade() {
    l05_ignored_hash_selector_rejected_without_latest_downgrade_for(PolicyVersion::V1)
}
fn l05_ignored_hash_selector_rejected_without_latest_downgrade_for(version: PolicyVersion) {
    let _guard = TEST_CLOCK.lock().unwrap();
    let f = Fixture::new_for(version);
    let rpc = FaultRpc {
        inner: f.rpc.clone(),
        wrong_height: None,
        ignore_missing: true,
    };
    let mut a = PublicPairAdapter::candidate(
        f.native,
        rpc,
        MemoryPersistence::default(),
        f.recovery,
        f.certificates,
        clock,
    )
    .unwrap();
    assert!(
        a.probe_capabilities(Instant::now() + Duration::from_secs(30))
            .is_err()
    );
}
#[test]
fn l09_l10_finalized_reversal_quarantines_preserving_original_anchor() {
    l09_l10_finalized_reversal_quarantines_preserving_original_anchor_for(PolicyVersion::V1)
}
fn l09_l10_finalized_reversal_quarantines_preserving_original_anchor_for(version: PolicyVersion) {
    let _guard = TEST_CLOCK.lock().unwrap();
    let f = Fixture::new_for(version);
    let mut certs = Certificates::anchored(header(1));
    certs.accept_finalized(&header(1)).unwrap();
    let rpc = FaultRpc {
        inner: f.rpc,
        wrong_height: Some(1),
        ignore_missing: false,
    };
    assert!(
        certs
            .catch_up(&rpc, &header(2), Instant::now() + Duration::from_secs(30))
            .is_err()
    );
    assert!(certs.quarantined);
    assert_eq!(certs.accepted_finalized, Some(header(1)));
    assert_eq!(certs.headers[&1], header(1));
}
#[test]
fn l22_old_receipt_over_8192_remains_linked_by_incremental_certificates() {
    l22_old_receipt_over_8192_remains_linked_by_incremental_certificates_for(PolicyVersion::V1)
}
fn l22_old_receipt_over_8192_remains_linked_by_incremental_certificates_for(
    version: PolicyVersion,
) {
    let _guard = TEST_CLOCK.lock().unwrap();
    let f = Fixture::new_for(version);
    f.rpc.advance(9001, T0 + 9000 * 15);
    let mut c = Certificates::anchored(header(1));
    for _ in 0..5 {
        c.catch_up(
            &f.rpc,
            &header(9001),
            Instant::now() + Duration::from_secs(30),
        )
        .unwrap();
    }
    assert!(c.extends(&header(1), &header(9001)));
    c.accept_finalized(&header(9001)).unwrap();
    let tx = [0x49; 32];
    f.rpc.0.lock().unwrap().receipts.insert(hx(&tx),json!({"transactionHash":hx(&tx),"blockHash":hx(&header(1).hash),"blockNumber":"0x1","status":"0x1","gasUsed":"0x5208","effectiveGasPrice":"0x3b9aca00","logs":[]}));
    let r = crate::public_evidence::receipt(
        &f.rpc,
        tx,
        &c,
        &header(9001),
        Instant::now() + Duration::from_secs(30),
    )
    .unwrap()
    .unwrap();
    assert!(r.finalized(&c, &header(9001)));
    assert_eq!(r.block.number, 1);
}
#[test]
fn shipped_adapter_and_mainnet_activation_always_reject() {
    shipped_adapter_and_mainnet_activation_always_reject_for(PolicyVersion::V1)
}
fn shipped_adapter_and_mainnet_activation_always_reject_for(version: PolicyVersion) {
    let _guard = TEST_CLOCK.lock().unwrap();
    let f = Fixture::new_for(version);
    assert!(matches!(
        PublicPairAdapter::activate(
            f.native.clone(),
            f.rpc.clone(),
            MemoryPersistence::default(),
            f.recovery.clone()
        ),
        Err(Error::ProductionDisabled)
    ));
    assert!(matches!(
        f.recovery.pins.activate(),
        Err(Error::ProductionDisabled)
    ));
    let mut mainnet = f.recovery.pins;
    mainnet.chain = 1;
    assert!(mainnet.validate().is_err());
}

#[test]
fn l13_l14_automatic_failed_pending_and_removed_claim_inputs_remain_public() {
    l13_l14_automatic_failed_pending_and_removed_claim_inputs_remain_public_for(PolicyVersion::V1)
}
fn l13_l14_automatic_failed_pending_and_removed_claim_inputs_remain_public_for(
    version: PolicyVersion,
) {
    let _guard = TEST_CLOCK.lock().unwrap();
    for pending in [false, true] {
        let f = Fixture::new_for(version);
        let mut a = adapter(&f);
        let tx = [0x61; 32];
        let input = claim_calldata(
            f.recovery.terms.id(SEPOLIA, f.recovery.pins.escrow),
            &[11; 32],
        )
        .unwrap();
        let transaction = json!({"hash":hx(&tx),"to":hx(&f.recovery.pins.escrow),"from":hx(&[0x62;20]),"input":hx(&input),"value":"0x0"});
        {
            let mut rpc = f.rpc.0.lock().unwrap();
            if pending {
                rpc.pending_transactions.push(transaction);
            } else {
                rpc.block_transactions.insert(1, vec![transaction]);
                rpc.receipts.insert(hx(&tx), json!({"status":"0x0"}));
            }
        }
        a.native.fail = true;
        let observed = a.observe_public(&f.agreement).unwrap();
        assert!(observed.cec_verified.is_none());
        assert_eq!(
            observed.public_disclosure.unwrap().secret.as_bytes(),
            &[11; 32]
        );
        assert_eq!(a.persistence.disclosures.len(), 1);
        {
            let mut rpc = f.rpc.0.lock().unwrap();
            rpc.block_transactions.clear();
            rpc.pending_transactions.clear();
            rpc.receipts.clear();
            rpc.fail = Some(RpcMethod::GetBlockByNumber);
        }
        let removed = a.observe_public(&f.agreement).unwrap();
        assert!(removed.eth.is_none());
        assert_eq!(
            removed.public_disclosure.unwrap().secret.as_bytes(),
            &[11; 32]
        );
        let restored: AdapterRecovery =
            serde_json::from_slice(&a.recovery_bytes().unwrap()).unwrap();
        assert_eq!(
            restored.public_disclosure.unwrap().secret.as_bytes(),
            &[11; 32]
        );
        assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
    }
}

#[test]
fn l14_header_retry_after_3600_prevents_every_early_eth_read_keeps_cec() {
    l14_header_retry_after_3600_prevents_every_early_eth_read_keeps_cec_for(PolicyVersion::V1)
}
fn l14_header_retry_after_3600_prevents_every_early_eth_read_keeps_cec_for(version: PolicyVersion) {
    use crate::public_monitor::MonitorAdapter;
    let _guard = TEST_CLOCK.lock().unwrap();
    let f = Fixture::new_for(version);
    let mut a = adapter(&f);
    f.rpc.0.lock().unwrap().rate_limit = Some(RpcMethod::GetBlockByNumber);
    let observed = a.observe_public(&f.agreement).unwrap();
    assert!(observed.eth.is_none());
    assert!(observed.cec_verified.is_some());
    let retry = a.monitor_retry_after().unwrap();
    assert!(retry >= T0 + 3599);
    let calls = f.rpc.0.lock().unwrap().calls;
    f.rpc.0.lock().unwrap().rate_limit = None;
    CLOCK.store(T0 + 60, std::sync::atomic::Ordering::SeqCst);
    let early = a.observe_public(&f.agreement).unwrap();
    assert!(early.cec_verified.is_some());
    assert!(early.eth.is_none());
    assert!(a.monitor_extra_candidates(T0 + 60).unwrap().is_empty());
    assert_eq!(f.rpc.0.lock().unwrap().calls, calls);
}

#[test]
fn l14_prior_good_heads_then_eth_outage_extra_candidates_do_not_call_rpc() {
    l14_prior_good_heads_then_eth_outage_extra_candidates_do_not_call_rpc_for(PolicyVersion::V1)
}
fn l14_prior_good_heads_then_eth_outage_extra_candidates_do_not_call_rpc_for(
    version: PolicyVersion,
) {
    use crate::public_monitor::MonitorAdapter;
    let _guard = TEST_CLOCK.lock().unwrap();
    let f = Fixture::new_for(version);
    let mut a = adapter(&f);
    assert!(a.observe_public(&f.agreement).unwrap().eth.is_some());
    f.rpc.0.lock().unwrap().fail = Some(RpcMethod::GetCode);
    let partial = a.observe_public(&f.agreement).unwrap();
    assert!(partial.eth.is_none());
    assert!(partial.cec_verified.is_some());
    let calls = f.rpc.0.lock().unwrap().calls;
    assert!(a.monitor_extra_candidates(T0).unwrap().is_empty());
    assert_eq!(f.rpc.0.lock().unwrap().calls, calls);
}

#[test]
fn l08_l14_unrelated_pruned_scan_keeps_mature_direct_eth_refund_evidence() {
    l08_l14_unrelated_pruned_scan_keeps_mature_direct_eth_refund_evidence_for(PolicyVersion::V1)
}
fn l08_l14_unrelated_pruned_scan_keeps_mature_direct_eth_refund_evidence_for(
    version: PolicyVersion,
) {
    let _guard = TEST_CLOCK.lock().unwrap();
    let f = Fixture::new_for(version);
    let mut a = adapter(&f);
    let tx = [0x71; 32];
    let escrow = f.recovery.pins.escrow;
    let terms = &f.recovery.terms;
    let (topics, data) = terms.funding_event(SEPOLIA, escrow);
    let log = json!({"address":hx(&escrow),"topics":topics.iter().map(|h|hx(h)).collect::<Vec<_>>(),"data":hx(&data),"removed":false,"blockNumber":"0x2","blockHash":hx(&header(2).hash),"transactionHash":hx(&tx)});
    {
        let mut rpc = f.rpc.0.lock().unwrap();
        rpc.logs.insert(2, vec![log.clone()]);
        rpc.receipts.insert(hx(&tx),json!({"transactionHash":hx(&tx),"blockNumber":"0x2","blockHash":hx(&header(2).hash),"status":"0x1","gasUsed":"0x186a0","effectiveGasPrice":"0x3b9aca00","logs":[log]}));
        rpc.transactions.insert(hx(&tx),json!({"hash":hx(&tx),"from":hx(&terms.funder),"to":hx(&escrow),"input":hx(&terms.fund_calldata()),"value":format!("0x{:x}",terms.amount)}));
        rpc.record = [
            addr(terms.funder).as_slice(),
            addr(terms.recipient).as_slice(),
            addr(terms.refund_recipient).as_slice(),
            word(terms.amount).as_slice(),
            terms.hashlock.as_slice(),
            word(terms.refund_at as u128).as_slice(),
            terms.nonce.as_slice(),
            terms.offer.as_slice(),
            word(1).as_slice(),
        ]
        .concat();
    }
    f.rpc.advance(2, T0 + 15);
    let funded = a.observe_public(&f.agreement).unwrap();
    assert!(matches!(
        funded.eth.unwrap().finalized_state,
        LegState::Funded(_)
    ));
    {
        let mut rpc = f.rpc.0.lock().unwrap();
        rpc.receipts.clear();
        rpc.transactions.clear();
        rpc.fail = Some(RpcMethod::GetLogs);
    }
    let mature_height = 1 + (f.agreement.external_expiry - T0) / 15;
    f.rpc.advance(mature_height, f.agreement.external_expiry);
    let first = a.observe_public(&f.agreement).unwrap();
    assert!(first.eth.is_none()); // Full retained-F to L continuity still required.
    let direct = a.observe_public(&f.agreement).unwrap();
    let eth = direct
        .eth
        .as_ref()
        .expect("current evidence independent of scan RPC");
    assert!(matches!(eth.latest_state, LegState::Funded(_)));
    assert!(eth.latest.native_time >= f.agreement.external_expiry);
    assert!(!direct.scan_coverage.complete);
    assert!(
        cec_swap_core::public_policy::authorize(
            &PublicPolicy {
                cec_genesis: f.agreement.cec_genesis,
                cec_network: f.agreement.cec_network,
                cec_configuration: f.agreement.cec_configuration,
                native_profile: f.agreement.native_profile,
                external: f.agreement.external.clone()
            },
            &f.agreement,
            cec_swap_core::terms::Role::ExternalContributor,
            Action::RefundExternal,
            &direct,
            false
        )
        .is_ok()
    );
    assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
}

// Fresh v1.1 bindings exercise the same original component tables.
#[test]
fn policy_v11_l04_l08_identity_failure_keeps_native_recovery_and_public_bytes() {
    l04_l08_identity_failure_keeps_native_recovery_and_public_bytes_for(PolicyVersion::V1_1)
}

#[test]
fn policy_v11_l13_l14_independent_public_claim_persists_before_failed_native_observer() {
    l13_l14_independent_public_claim_persists_before_failed_native_observer_for(PolicyVersion::V1_1)
}

#[test]
fn policy_v11_l13_private_locally_retained_secret_is_never_public_disclosure() {
    l13_private_locally_retained_secret_is_never_public_disclosure_for(PolicyVersion::V1_1)
}

#[test]
fn policy_v11_l13_relayed_claimed_event_independently_discloses_before_native_failure() {
    l13_relayed_claimed_event_independently_discloses_before_native_failure_for(PolicyVersion::V1_1)
}

#[test]
fn policy_v11_l08_l09_equal_heads_supported_stale_finalized_and_partial_rpc_do_not_zero() {
    l08_l09_equal_heads_supported_stale_finalized_and_partial_rpc_do_not_zero_for(
        PolicyVersion::V1_1,
    )
}

#[test]
fn policy_v11_l05_ignored_hash_selector_rejected_without_latest_downgrade() {
    l05_ignored_hash_selector_rejected_without_latest_downgrade_for(PolicyVersion::V1_1)
}

#[test]
fn policy_v11_l09_l10_finalized_reversal_quarantines_preserving_original_anchor() {
    l09_l10_finalized_reversal_quarantines_preserving_original_anchor_for(PolicyVersion::V1_1)
}

#[test]
fn policy_v11_l22_old_receipt_over_8192_remains_linked_by_incremental_certificates() {
    l22_old_receipt_over_8192_remains_linked_by_incremental_certificates_for(PolicyVersion::V1_1)
}

#[test]
fn policy_v11_shipped_adapter_and_mainnet_activation_always_reject() {
    shipped_adapter_and_mainnet_activation_always_reject_for(PolicyVersion::V1_1)
}

#[test]
fn policy_v11_l13_l14_automatic_failed_pending_and_removed_claim_inputs_remain_public() {
    l13_l14_automatic_failed_pending_and_removed_claim_inputs_remain_public_for(PolicyVersion::V1_1)
}

#[test]
fn policy_v11_l14_header_retry_after_3600_prevents_every_early_eth_read_keeps_cec() {
    l14_header_retry_after_3600_prevents_every_early_eth_read_keeps_cec_for(PolicyVersion::V1_1)
}

#[test]
fn policy_v11_l14_prior_good_heads_then_eth_outage_extra_candidates_do_not_call_rpc() {
    l14_prior_good_heads_then_eth_outage_extra_candidates_do_not_call_rpc_for(PolicyVersion::V1_1)
}

#[test]
fn policy_v11_l08_l14_unrelated_pruned_scan_keeps_mature_direct_eth_refund_evidence() {
    l08_l14_unrelated_pruned_scan_keeps_mature_direct_eth_refund_evidence_for(PolicyVersion::V1_1)
}
