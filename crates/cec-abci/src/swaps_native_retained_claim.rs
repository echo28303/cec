//! Focused original core signing-history reopen. This is not PNDR kit restore.
use super::*;
use cec_core::{certificate::Certificate, wire::Phase};
use cec_nam::operation::Candidate;
use cec_store::StoreError;

fn conflict(writer: &DurableWriter, refund: &[u8]) {
    let before = writer.status().unwrap();
    let state = writer.snapshot().unwrap().state_hash();
    assert!(matches!(
        writer.reserve(refund),
        Err(StoreError::Core(
            cec_core::Error::ReservationConflict | cec_core::Error::CertifiedConflict
        ))
    ));
    assert_eq!(writer.status().unwrap(), before);
    assert_eq!(writer.snapshot().unwrap().state_hash(), state);
}
#[allow(clippy::too_many_arguments)]
pub(super) fn run(
    driver: &mut Driver,
    genesis: &ApplicationGenesis,
    helper: &Path,
    native_root: &Path,
    root: &Path,
    writers: Vec<DurableWriter>,
    mut pages: PagedLedger,
    replay: VerifiedReplay,
    initial: Ledger,
    claim: Candidate,
    refund: Candidate,
) {
    let early = replay.ledger();
    let crypto = NativeCrypto::new();
    assert_eq!(early.height(), 2);
    assert_eq!(early.block_context().time.unwrap().seconds, 101);
    let claim_raw = claim.encode().unwrap();
    let refund_raw = refund.encode().unwrap();
    let claim_tx = claim.identity().unwrap();
    let refund_tx = refund.identity().unwrap();
    let cec_nam::operation::Kind::Swap { statement } = &refund.body.kind else {
        panic!("refund swap expected")
    };
    let statement = swap::Statement::decode(statement).unwrap();
    let consumption = statement.consumption.bytes();
    assert_eq!(statement.refund_after, 103);
    let overlap = claim
        .body
        .nullifiers
        .iter()
        .filter(|nf| refund.body.nullifiers.contains(nf))
        .map(|nf| nf.bytes())
        .collect::<Vec<_>>();
    assert_eq!(
        overlap,
        vec![consumption],
        "only protected N overlaps, ordinary fee inputs are independent"
    );
    early.verify_payment_admission(&crypto, &claim_raw).unwrap();
    early.verify_payment(&crypto, &refund_raw).unwrap();
    assert!(
        early
            .verify_payment_admission(&crypto, &refund_raw)
            .is_err()
    );
    assert!(writers[0].reserve(&refund_raw).is_err());
    // Genuine reserve AND publish promises are durably retained before native
    // maturity. The claim candidate is deliberately never included in a block.
    let entry = swaps::certified(&writers, &claim_raw);
    let roster = early.cec_roster_at(3).unwrap();
    let mut outer = cec_core::wire::Reader::new(&entry, 1024 * 1024).unwrap();
    let receipt = outer.bytes(1024 * 1024).unwrap();
    outer.finish().unwrap();
    let mut reader = cec_core::wire::Reader::new(receipt, 1024 * 1024).unwrap();
    assert_eq!(
        reader.bytes(cec_nam::operation::MAX_CANDIDATE).unwrap(),
        claim_raw
    );
    let rc = Certificate::decode(reader.bytes(65536).unwrap(), &roster).unwrap();
    rc.verify(&early.context(), &roster).unwrap();
    assert_eq!(rc.phase(), Phase::Reserve);
    let pc = Certificate::decode(reader.bytes(65536).unwrap(), &roster).unwrap();
    pc.verify(&early.context(), &roster).unwrap();
    assert_eq!(pc.phase(), Phase::Publish);
    for writer in &writers {
        assert!(
            writer
                .financial_candidate_status(claim_tx)
                .unwrap()
                .restriction_count
                > 0
        );
        assert!(
            !writer
                .snapshot()
                .unwrap()
                .spends()
                .contains_key(&consumption)
        );
    }
    let replay = apply_signed(
        driver,
        genesis,
        helper,
        native_root,
        &writers,
        &mut pages,
        Some(replay),
        &[],
    );
    assert_eq!(replay.ledger().block_context().time.unwrap().seconds, 102);
    let replay = apply_signed(
        driver,
        genesis,
        helper,
        native_root,
        &writers,
        &mut pages,
        Some(replay),
        &[],
    );
    let mature = replay.ledger();
    assert_eq!(mature.height(), 4);
    assert_eq!(mature.block_context().time.unwrap().seconds, 103);
    // Independently authenticated native state now admits the exact original
    // refund proof. Local retained claim signing history is the refusal cause.
    mature
        .verify_payment_admission(&crypto, &refund_raw)
        .unwrap();
    assert!(!mature.spends().contains_key(&consumption));
    assert!(!mature.applied().contains_key(&claim_tx));
    assert!(!mature.applied().contains_key(&refund_tx));
    for writer in &writers {
        conflict(writer, &refund_raw);
    }
    let retained = writers[0].financial_candidate_status(claim_tx).unwrap();
    let status = writers[0].status().unwrap();
    let state = mature.state_hash();
    assert_eq!(mature.staking().unwrap().funded_fee_atoms(), 7);
    driver.call(
        json!({"op":"block","height":5,"header_app_hash_hex":hex::encode(state),"entries_hex":[]}),
    );
    let successor = replay
        .verify_follow_on_until(
            genesis,
            helper,
            &native_root.join("engine-genesis.json"),
            &native_root.join("blocks"),
            Instant::now() + Duration::from_secs(60),
        )
        .unwrap();
    assert_eq!(successor.height, 5);
    driver.finish();
    let head = pages.descriptor();
    drop(pages);
    let pages = PagedLedger::open_from_genesis(&root.join("pages"), &initial, &head).unwrap();
    assert_eq!(pages.state_hash(), state);
    drop(writers);
    let continuity = fs::read(config(root, 0).identity.join("cec-continuity.bin")).unwrap();
    let writer = DurableWriter::open_nam_with_limits(
        config(root, 0),
        initial,
        cec_store::WriterResourceLimits {
            max_journal_bytes: 64 * 1024 * 1024 * 1024,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        fs::read(config(root, 0).identity.join("cec-continuity.bin")).unwrap(),
        continuity
    );
    assert_eq!(writer.status().unwrap(), status);
    assert_eq!(writer.snapshot().unwrap().state_hash(), state);
    assert_eq!(
        writer.financial_candidate_status(claim_tx).unwrap(),
        retained
    );
    writer
        .snapshot()
        .unwrap()
        .verify_payment_admission(&crypto, &refund_raw)
        .unwrap();
    conflict(&writer, &refund_raw);
    assert!(
        !writer
            .snapshot()
            .unwrap()
            .spends()
            .contains_key(&consumption)
    );
    println!(
        "S04 CORE SIGNING-HISTORY PASS original_claim_RC=true original_claim_PC=true original_promise_clock=(101,123) authenticated_refund_clock=(103,123) deadline=(103,0) refund_proof_admitted=true refund_reserve_refused_before_after_original_writer_reopen=true cut=4 signed_successor=5 resolved_effects=0 fees_setup_funding=7 state={} engine_genesis={}",
        hex::encode(state),
        hex::encode(genesis.engine_sha256())
    );
}
