// Shared native swap producer helpers; no test registrations.
pub(crate) fn select(mut f: Fixture) -> Fixture {
    let mut descriptor: serde_json::Value = serde_json::from_slice(&f.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-swaps-s03-core-v1");
    descriptor["staking"]["local_profile_hex"] =
        json!(hex::encode(cec_ledger::native_context::swap_core_profile()));
    f.descriptor = cj::encode(&descriptor).unwrap();
    f.trust.descriptor = cec_ledger::descriptor_digest(&f.descriptor);
    f
}
pub(crate) fn bind(f: &Fixture, raw: &[u8]) -> Ledger {
    let mut ledger = f.ledger(&NativeCrypto::new());
    let binding =
        NativeGenesisBinding::verify_bytes(raw, Sha256::digest(raw).into(), &ledger).unwrap();
    ledger.bind_native_genesis(binding).unwrap();
    ledger
}
fn synthetic_genesis(f: &Fixture) -> Vec<u8> {
    let ledger = f.ledger(&NativeCrypto::new());
    let app = EngineAppState {
        network_descriptor: f.descriptor.clone(),
        nam_genesis: f.genesis_bytes.clone(),
        config_hash: ledger.context().config,
    };
    serde_json::to_vec(&json!({"chain_id":ledger.chain_id(),"app_state":serde_json::from_slice::<serde_json::Value>(&app.encode().unwrap()).unwrap(),"fixture_only":"SYNTHETIC_NATIVE_PARAMETERS"})).unwrap()
}
pub(crate) fn escrow(ledger: &Ledger, asset: Id, deadline: u64, nonce: u8) -> EscrowOpening {
    EscrowOpening::new(NativeIntent {
        context: ledger.descriptor().nam_context().clone(),
        terms: [5; 32],
        nonce: [nonce; 32],
        asset,
        principal: 100,
        claim_owner: owner(22),
        refund_owner: owner(33),
        condition: Sha256::digest([77; 32]).into(),
        refund_after: deadline,
        funding_fee_cap: 9,
        claim_fee_cap: 8,
        refund_fee_cap: 7,
        native_bindings: ledger.descriptor().swap_native_bindings().unwrap(),
        external_bindings: [9; 32],
    })
    .unwrap()
}
pub(crate) fn spend(
    ledger: &Ledger,
    opening: &Opening,
    secret: u64,
    position: u64,
) -> SpendWitness {
    SpendWitness::new(
        opening.clone(),
        field(secret).field(),
        ledger.tree().nam_witness(position).unwrap(),
    )
    .unwrap()
}
/// Explicit approval in this local fixture: original CEC owner funds payer22's
/// own note17 before any claim. This transfer independently pays fee2.
pub(crate) fn bootstrap(f: &Fixture, ledger: &Ledger) -> (Vec<u8>, Vec<Opening>) {
    bootstrap_with_principal(f, ledger, 120)
}
pub(crate) fn bootstrap_with_principal(
    f: &Fixture,
    ledger: &Ledger,
    principal: u64,
) -> (Vec<u8>, Vec<Opening>) {
    assert!(principal >= 100 && principal <= 947);
    assert!(
        !f.genesis
            .allocations()
            .allocations()
            .iter()
            .any(|a| a.asset == NATIVE && a.owner == owner(22))
    );
    let outs = vec![
        output(NATIVE, 17, 22),
        output(NATIVE, principal, 11),
        output(NATIVE, 17, 44),
        output(NATIVE, 17, 33),
        output(NATIVE, 947 - principal, 11),
    ];
    let raw = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            installed_spends(ledger, &f.genesis, &[0]),
            &outs,
            2,
        )
        .unwrap();
    (raw, outs)
}
pub(crate) fn funding(
    f: &Fixture,
    ledger: &Ledger,
    prover: &swap::Prover,
    e: &EscrowOpening,
    boot: &[Opening],
    start: u64,
) -> Candidate {
    let (principal, secret, pos, change) = if e.intent().asset == NATIVE {
        (boot[1].clone(), 11, start + 1, boot[1].amount - 100)
    } else {
        let i = (0..f.genesis.commitments().len())
            .find(|i| f.genesis.opening(*i).unwrap().asset == e.intent().asset)
            .unwrap();
        let note = f.genesis.opening(i).unwrap();
        let change = note.amount - 100;
        (
            note.clone(),
            [11, 77, 88, 44]
                .into_iter()
                .find(|s| owner(*s) == note.owner)
                .unwrap(),
            i as u64,
            change,
        )
    };
    prover
        .fund(
            cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            e,
            spend(ledger, &principal, secret, pos),
            vec![spend(ledger, &boot[2], 44, start + 2)],
            (change > 0).then(|| output(e.intent().asset, change, secret)),
            &[output(NATIVE, 12, 44)],
            5,
        )
        .unwrap()
}
pub(crate) fn resolutions(
    ledger: &Ledger,
    prover: &swap::Prover,
    e: &EscrowOpening,
    boot: &[Opening],
    start: u64,
    cpos: u64,
) -> (Candidate, Candidate) {
    let membership = ledger.tree().nam_witness(cpos).unwrap();
    let claim = prover
        .resolve(
            cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            e,
            Branch::Claim,
            membership.clone(),
            vec![spend(ledger, &boot[0], 22, start)],
            &output(e.intent().asset, 100, 22),
            &[output(NATIVE, 12, 22)],
            5,
            Some([77; 32]),
        )
        .unwrap();
    let refund = prover
        .resolve(
            cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            e,
            Branch::Refund,
            membership,
            vec![spend(ledger, &boot[3], 33, start + 3)],
            &output(e.intent().asset, 100, 33),
            &[output(NATIVE, 12, 33)],
            5,
            None,
        )
        .unwrap();
    (claim, refund)
}
pub(crate) fn certified(writers: &[DurableWriter], bytes: &[u8]) -> Vec<u8> {
    super::financial_handover::certified_entry(writers, bytes)
}
