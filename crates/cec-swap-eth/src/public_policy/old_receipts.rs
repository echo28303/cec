use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn add_event(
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
pub(super) fn record(t: &Terms, state: u8) -> Vec<u8> {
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

#[test]
fn l22_actual_adapter_retains_old_finalized_funding_and_payment_over_8192() {
    let _clock = TEST_CLOCK.lock().unwrap();
    for payment in [false, true] {
        let f = Fixture::new();
        let id = f.recovery.terms.id(SEPOLIA, f.recovery.pins.escrow);
        let (t, d) = f
            .recovery
            .terms
            .funding_event(SEPOLIA, f.recovery.pins.escrow);
        add_event(
            &f,
            2,
            [0x31; 32],
            t,
            d,
            f.recovery.terms.funder,
            f.recovery.terms.fund_calldata(),
            f.recovery.terms.amount,
        );
        if payment {
            let secret = [11; 32];
            add_event(
                &f,
                3,
                [0x32; 32],
                vec![code_hash(b"Claimed(bytes32,bytes32)"), id],
                secret.to_vec(),
                [0x45; 20],
                claim_calldata(id, &secret).unwrap(),
                0,
            );
            let destination = f.recovery.terms.recipient;
            add_event(
                &f,
                4,
                [0x33; 32],
                vec![
                    code_hash(b"Withdrawn(bytes32,address,address,uint256)"),
                    id,
                    addr(destination),
                    addr(destination),
                ],
                word(f.recovery.terms.amount).to_vec(),
                destination,
                withdraw_calldata(id, destination),
                0,
            );
        }
        f.rpc.0.lock().unwrap().record = record(&f.recovery.terms, if payment { 2 } else { 1 });
        f.rpc.advance(11521, T0 + 172800);
        let mut adapter = PublicPairAdapter::candidate(
            f.native,
            f.rpc.clone(),
            MemoryPersistence::default(),
            f.recovery,
            f.certificates,
            clock,
        )
        .unwrap();
        let start = Instant::now();
        let mut jobs = 0;
        let observed = loop {
            let o = adapter.observe_public(&f.agreement).unwrap();
            jobs += 1;
            if o.scan_coverage.complete && o.eth.as_ref().is_some_and(|e| e.coherent) {
                break o;
            }
            assert!(jobs < 64, "OLD_RECEIPT_BOUNDED_CATCHUP");
        };
        let eth = observed.eth.unwrap();
        assert_eq!(eth.finalized.height, 11521);
        if payment {
            assert!(matches!(
                eth.finalized_state,
                LegState::Claimed {
                    assurance: Assurance::ProviderReportedFinalizedLocallyCrossChecked,
                    ..
                }
            ));
            assert!(eth.canonical_payment);
            assert!(observed.public_disclosure.is_some());
        } else {
            assert!(matches!(eth.finalized_state, LegState::Funded(_)));
            assert!(!eth.canonical_payment);
        }
        assert!(11521 - 4 > 8192);
        assert_eq!(f.rpc.0.lock().unwrap().submissions, 0);
        println!(
            "L22_OLD_RECEIPT payment={} distance={} catchup_jobs={} actual_catchup_ms={}",
            payment,
            11521 - if payment { 4 } else { 2 },
            jobs,
            start.elapsed().as_millis()
        );
    }
}
