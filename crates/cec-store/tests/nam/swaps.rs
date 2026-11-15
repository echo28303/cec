//! Genuine local settlement evidence. This store fixture's native inputs are
//! synthetic; the separate ABCI S03 fixture authenticates signed native history.
use super::financial_handover::{certificate, config, context, limits, native, vote};
use super::*;
use cec_ledger::native_context::{EngineAppState, NativeGenesisBinding};
use cec_nam::swap::{self, Branch, EscrowOpening, NativeIntent};
use sha2::{Digest, Sha256};

include!("swaps_fixture.rs");
include!("swaps_s18_handover.rs");

fn advance(
    writers: &[DurableWriter],
    pages: &mut PagedLedger,
    entries: &[Vec<u8>],
) -> (BlockContext, cec_ledger::NativeBlockInput) {
    let before = writers[0].snapshot().unwrap();
    let ctx = context(before.height() + 1);
    let n = native(&before, ctx.height);
    let crypto = NativeCrypto::new();
    let memory = before
        .prepare_with_native_context(&crypto, ctx, entries, &n)
        .unwrap();
    let paged = pages
        .prepare_with_native_context(&crypto, ctx, entries, &n)
        .unwrap();
    assert_eq!(memory.state_hash(), paged.state_hash());
    for writer in writers {
        let staged = writer
            .prepare_checkpoint_with_native_context(ctx, entries, ctx.engine_hash.unwrap(), &n)
            .unwrap();
        writer
            .commit_checkpoint(ctx.height, staged.input_hash)
            .unwrap();
        assert_eq!(writer.snapshot().unwrap().state_hash(), memory.state_hash());
    }
    pages.activate(&paged).unwrap();
    (ctx, n)
}
fn check_fees(ledger: &Ledger, height: u64, expected: u64) {
    let funded = ledger.staking().unwrap().funding_record(height).unwrap();
    assert_eq!(funded.fee_atoms, expected);
    assert_eq!(
        funded
            .allocations
            .values()
            .map(|a| a.allocation_atoms)
            .sum::<u64>(),
        funded.reward_atoms + expected
    );
    assert_eq!(
        ledger
            .fee_holding(&ledger.block_context().engine_hash.unwrap())
            .unwrap()
            .amount,
        0
    );
    assert_eq!(
        ledger.registry().native().future_issued,
        ledger.staking().unwrap().funded_subsidy_atoms()
    );
}
fn stage_child() {
    let root = PathBuf::from(std::env::var("CEC_SWAPS_S03_STAGE_CHILD").unwrap());
    let pins = std::env::var("CEC_SWAPS_S03_PINS")
        .unwrap()
        .split(',')
        .map(|s| hex::decode(s).unwrap().try_into().unwrap())
        .collect::<Vec<Id>>();
    let trust = InitializationTrust {
        genesis: Trust {
            artifact: pins[0],
            proof: pins[1],
            policy: pins[2],
        },
        descriptor: pins[3],
    };
    let crypto = NativeCrypto::new();
    let mut ledger = Ledger::initialize_nam(
        &crypto,
        Arc::new(Artifacts::derive().unwrap()),
        &std::fs::read(root.join("descriptor.json")).unwrap(),
        &std::fs::read(root.join("genesis.bin")).unwrap(),
        &trust,
    )
    .unwrap();
    let raw = std::fs::read(root.join("engine-genesis.json")).unwrap();
    ledger
        .bind_native_genesis(
            NativeGenesisBinding::verify_bytes(&raw, Sha256::digest(&raw).into(), &ledger).unwrap(),
        )
        .unwrap();
    let writer = DurableWriter::open_nam_with_limits(config(&root, 0), ledger, limits()).unwrap();
    let ledger = writer.snapshot().unwrap();
    let ctx = context(ledger.height() + 1);
    let n = native(&ledger, ctx.height);
    let entry = std::fs::read(root.join("entry.bin")).unwrap();
    writer
        .prepare_checkpoint_with_native_context(ctx, &[entry], ctx.engine_hash.unwrap(), &n)
        .unwrap();
    std::process::exit(74);
}
#[test]
#[ignore = "S03 genuine four-store native swaps, prior fee bootstrap, exact Stage interruption and common replay"]
fn native_settlement_fees_stage_retry_reopen() {
    if std::env::var_os("CEC_SWAPS_S03_STAGE_CHILD").is_some() {
        stage_child();
    }
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let swaps = swap::Artifacts::shared(artifacts.clone()).unwrap();
    let prover = swap::Prover::new(swaps.clone()).unwrap();
    for (case, asset, branch) in [
        (0, NATIVE, Branch::Claim),
        (1, NATIVE, Branch::Refund),
        (2, A, Branch::Claim),
        (3, A, Branch::Refund),
    ] {
        let directory = Directory::new();
        let ids = (0..4)
            .map(|i| ProvisionedIdentity::provision(&config(&directory.0, i).identity).unwrap())
            .collect::<Vec<_>>();
        let public = ids
            .iter()
            .map(ProvisionedIdentity::public_key)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let f = select(super::financial_handover::fixture_with_shared(
            &public,
            artifacts.clone(),
        ));
        let native_genesis = synthetic_genesis(&f);
        let initial = bind(&f, &native_genesis);
        let crypto = NativeCrypto::new();
        assert!(!initial.descriptor().network_admission_allowed());
        let start = initial.tree_size();
        let mut pages = PagedLedger::import_genesis(&directory.0.join("pages"), &initial).unwrap();
        let mut writers = ids
            .into_iter()
            .enumerate()
            .map(|(i, id)| {
                DurableWriter::create_nam_with_limits(
                    config(&directory.0, i),
                    id,
                    initial.clone(),
                    limits(),
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let (boot, outs) = bootstrap(&f, &initial);
        let entry = certified(&writers, &boot);
        let mut journal = vec![];
        let (ctx, n) = advance(&writers, &mut pages, &[entry.clone()]);
        journal.push((ctx, vec![entry], n));
        check_fees(&writers[0].snapshot().unwrap(), 1, 2);
        let funded_before = writers[0].snapshot().unwrap();
        let e = escrow(&funded_before, asset, 4, case + 1);
        let fund = funding(&f, &funded_before, &prover, &e, &outs, start);
        let fraw = fund.encode().unwrap();
        let entry = certified(&writers, &fraw);
        let cpos = funded_before.tree_size();
        let (ctx, n) = advance(&writers, &mut pages, &[entry.clone()]);
        journal.push((ctx, vec![entry], n));
        let funded = writers[0].snapshot().unwrap();
        check_fees(&funded, 2, 5);
        assert_eq!(
            funded.commitments()[cpos as usize],
            e.commitment().unwrap().bytes()
        );
        assert!(
            !funded
                .spends()
                .contains_key(&e.consumption().unwrap().bytes())
        );
        assert!(matches!(
            writers[0].reserve(&fraw),
            Ok(cec_store::VoteOutcome::AlreadyCheckpointed)
        ));
        let (claim, refund) = resolutions(&funded, &prover, &e, &outs, start, cpos);
        let cr = claim.encode().unwrap();
        let rr = refund.encode().unwrap();
        // Both are immutable proof-valid. Only the committed prior clock owns maturity.
        funded.verify_payment(&crypto, &cr).unwrap();
        funded.verify_payment(&crypto, &rr).unwrap();
        let status = writers[0].status().unwrap();
        assert!(writers[0].reserve(&rr).is_err());
        assert_eq!(writers[0].status().unwrap(), status);
        let later = BlockContext {
            time: Some(cec_ledger::ConsensusTime {
                seconds: 999,
                nanos: 0,
            }),
            ..context(3)
        };
        assert!(
            cec_ledger::state_view::Evaluator::new(
                &mut pages,
                funded.descriptor(),
                funded.context()
            )
            .with_block_context(later)
            .validate_candidate(&crypto, &rr)
            .is_err()
        );
        assert!(funded.verify_payment_admission(&crypto, &rr).is_err());
        // A candidate using an invented root containing newly created change has no backing authority.
        let fake = cec_nam::proof::NoteTree::new(&[
            e.commitment().unwrap(),
            output(NATIVE, 17, 22).commitment().unwrap(),
        ])
        .unwrap();
        assert!(!funded.accepted_roots().contains(&fake.root().bytes()));
        while writers[0].snapshot().unwrap().height() < 4 {
            let (ctx, n) = advance(&writers, &mut pages, &[]);
            journal.push((ctx, vec![], n));
        }
        let mature = writers[0].snapshot().unwrap();
        mature.verify_payment_admission(&crypto, &cr).unwrap();
        mature.verify_payment_admission(&crypto, &rr).unwrap();
        let chosen = if branch == Branch::Claim { &cr } else { &rr };
        let other = if branch == Branch::Claim { &rr } else { &cr };
        let entry = certified(&writers, chosen);
        let before = mature.state_hash();
        if case == 3 {
            std::fs::write(directory.0.join("descriptor.json"), &f.descriptor).unwrap();
            std::fs::write(directory.0.join("genesis.bin"), &f.genesis_bytes).unwrap();
            std::fs::write(directory.0.join("engine-genesis.json"), &native_genesis).unwrap();
            std::fs::write(directory.0.join("entry.bin"), &entry).unwrap();
            drop(writers.remove(0));
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "swaps::native_settlement_fees_stage_retry_reopen",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("CEC_SWAPS_S03_STAGE_CHILD", &directory.0)
                .env(
                    "CEC_SWAPS_S03_PINS",
                    [
                        f.trust.genesis.artifact,
                        f.trust.genesis.proof,
                        f.trust.genesis.policy,
                        f.trust.descriptor,
                    ]
                    .map(hex::encode)
                    .join(","),
                )
                .output()
                .unwrap();
            assert_eq!(
                child.status.code(),
                Some(74),
                "{}",
                String::from_utf8_lossy(&child.stderr)
            );
            writers.insert(
                0,
                DurableWriter::open_nam_with_limits(
                    config(&directory.0, 0),
                    initial.clone(),
                    limits(),
                )
                .unwrap(),
            );
            assert_eq!(writers[0].snapshot().unwrap().state_hash(), before);
        }
        let (ctx, n) = advance(&writers, &mut pages, &[entry.clone()]);
        journal.push((ctx, vec![entry.clone()], n.clone()));
        let settled = writers[0].snapshot().unwrap();
        check_fees(&settled, 5, 5);
        let tx = Candidate::decode(chosen).unwrap().identity().unwrap();
        assert_eq!(
            settled.spends().get(&e.consumption().unwrap().bytes()),
            Some(&tx)
        );
        assert_eq!(
            settled.fees(),
            0,
            "S+F already consumed the exact F=12; funded_fee_atoms below is cumulative"
        );
        assert_eq!(settled.staking().unwrap().funded_fee_atoms(), 12);
        let receipt = settled
            .committed_payments()
            .iter()
            .find(|p| p.payment().tx_id() == &tx)
            .unwrap();
        assert_eq!(receipt.first_position(), mature.tree_size());
        assert_eq!(
            settled.commitments()[receipt.first_position() as usize],
            Candidate::decode(chosen).unwrap().body.outputs[0].bytes()
        );
        for writer in &writers {
            assert!(matches!(
                writer.reserve(other),
                Err(_) | Ok(cec_store::VoteOutcome::AlreadyCheckpointed)
            ));
            let retry = writer
                .prepare_checkpoint_with_native_context(
                    ctx,
                    &[entry.clone()],
                    ctx.engine_hash.unwrap(),
                    &n,
                )
                .unwrap();
            assert!(retry.committed);
            assert_eq!(
                writer.snapshot().unwrap().state_hash(),
                settled.state_hash()
            );
        }
        let head = pages.descriptor();
        drop(pages);
        let mut pages =
            PagedLedger::open_from_genesis(&directory.0.join("pages"), &initial, &head).unwrap();
        assert_eq!(pages.state_hash(), settled.state_hash());
        assert_eq!(
            pages.commitment(receipt.first_position()).unwrap(),
            settled.commitments()[receipt.first_position() as usize]
        );
        drop(writers);
        let reopened =
            DurableWriter::open_nam_with_limits(config(&directory.0, 0), initial.clone(), limits())
                .unwrap();
        assert_eq!(
            reopened.snapshot().unwrap().state_hash(),
            settled.state_hash()
        );
        let mut replay = initial;
        for (ctx, entries, n) in journal {
            let prepared = replay
                .prepare_with_native_context(&crypto, ctx, &entries, &n)
                .unwrap();
            replay.activate(&prepared).unwrap();
        }
        assert_eq!(replay.state_hash(), settled.state_hash());
        println!(
            "S03 store asset_high={} winner={branch:?} principal=100 prior_fee_credit=17 fee=5 change=12 total_F=12 final_height=5 state={}",
            asset[31],
            hex::encode(settled.state_hash())
        );
    }
}

#[test]
#[ignore = "S03 genuine reserved claim through one H+2 financial transition"]
fn retained_claim_survives_financial_h2() {
    use cec_core::handover::{Completion, Manifest};
    let directory = Directory::new();
    let ids = (0..4)
        .map(|i| ProvisionedIdentity::provision(&config(&directory.0, i).identity).unwrap())
        .collect::<Vec<_>>();
    let public = ids
        .iter()
        .map(ProvisionedIdentity::public_key)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let sa = swap::Artifacts::shared(artifacts.clone()).unwrap();
    let prover = swap::Prover::new(sa).unwrap();
    let f = select(super::financial_handover::fixture_with_shared(
        &public, artifacts,
    ));
    let raw = synthetic_genesis(&f);
    let initial = bind(&f, &raw);
    let crypto = NativeCrypto::new();
    let writers = ids
        .into_iter()
        .enumerate()
        .map(|(i, id)| {
            DurableWriter::create_nam_with_limits(
                config(&directory.0, i),
                id,
                initial.clone(),
                limits(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let mut journal = vec![];
    let (boot, outs) = bootstrap(&f, &initial);
    let entry = certified(&writers, &boot);
    let (ctx, n) = super::financial_handover::advance(&writers, &[entry.clone()]);
    journal.push((ctx, vec![entry], n));
    let l = writers[0].snapshot().unwrap();
    let e = escrow(&l, A, 4, 8);
    let fund = funding(&f, &l, &prover, &e, &outs, initial.tree_size());
    let entry = certified(&writers, &fund.encode().unwrap());
    let cpos = l.tree_size();
    let (ctx, n) = super::financial_handover::advance(&writers, &[entry.clone()]);
    journal.push((ctx, vec![entry], n));
    let l = writers[0].snapshot().unwrap();
    let old = l.cec_roster_at(l.height() + 1).unwrap();
    let (claim, refund) = resolutions(&l, &prover, &e, &outs, initial.tree_size(), cpos);
    let cr = claim.encode().unwrap();
    let rr = refund.encode().unwrap();
    let tx = claim.identity().unwrap();
    let old_vote = vote(writers[0].reserve(&cr).unwrap());
    let rc = certificate(&l, &old, Phase::Reserve, &[old_vote]);
    let rc_bytes = rc.encode().unwrap();
    for writer in &writers {
        writer.learn_reservation(&cr, &rc_bytes).unwrap();
    }
    super::financial_handover::request_exits(&f, &writers, &mut journal);
    while writers[0].snapshot().unwrap().height() < 241 {
        let (ctx, n) = super::financial_handover::advance(&writers, &[]);
        journal.push((ctx, vec![], n));
    }
    let before = writers[0].snapshot().unwrap();
    before.verify_payment_admission(&crypto, &rr).unwrap();
    let target = before.cec_roster_at(before.height() + 1).unwrap();
    assert_ne!(old.authority_tag(), target.authority_tag());
    for writer in &writers {
        assert!(writer.reserve(&rr).is_err());
        assert!(writer.reserve(&cr).is_err());
    }
    let transition = writers[0].handover_transition().unwrap();
    let reports = writers
        .iter()
        .map(|w| w.seal_financial(&transition).unwrap())
        .collect();
    let manifest = Manifest::new(reports, &old, &target).unwrap();
    let acks = writers
        .iter()
        .map(|w| w.install_financial(&manifest).unwrap())
        .collect();
    let completion = Completion { manifest, acks };
    for writer in &writers {
        writer.release_financial(&completion).unwrap();
        assert!(writer.financial_handover_status().unwrap().ready);
        assert!(writer.reserve(&rr).is_err());
        assert!(
            writer
                .financial_candidate_status(tx)
                .unwrap()
                .restriction_count
                > 0
        );
    }
    // Original candidate and historical RC are retained byte for byte. New
    // authority signs continuation; elapsed time never retires the old promise.
    let continued = vote(
        writers[1]
            .continue_financial(Phase::Reserve, &cr, None)
            .unwrap(),
    );
    target.verify_vote(&l.context(), &continued).unwrap();
    let published = vote(
        writers[1]
            .continue_financial(Phase::Publish, &cr, Some(&rc_bytes))
            .unwrap(),
    );
    let pc = certificate(&before, &target, Phase::Publish, &[published]);
    let receipt = Receipt::encode_selected(&cr, &rc, &pc, ReceiptProfile::Nam).unwrap();
    let mut entry = vec![];
    put_bytes(&mut entry, &receipt).unwrap();
    let (ctx, n) = super::financial_handover::advance(&writers, &[entry.clone()]);
    journal.push((ctx, vec![entry], n));
    let settled = writers[0].snapshot().unwrap();
    assert_eq!(
        settled.spends().get(&e.consumption().unwrap().bytes()),
        Some(&tx)
    );
    assert_eq!(settled.staking().unwrap().funded_fee_atoms(), 12);
    for writer in &writers {
        assert!(matches!(
            writer.reserve(&rr),
            Err(_) | Ok(cec_store::VoteOutcome::AlreadyCheckpointed)
        ));
    }
    let mut replay = initial;
    for (ctx, entries, n) in journal {
        let p = replay
            .prepare_with_native_context(&crypto, ctx, &entries, &n)
            .unwrap();
        replay.activate(&p).unwrap();
    }
    assert_eq!(replay.state_hash(), settled.state_hash());
    println!(
        "S03 H+2 original_claim={} old={:?} target={:?} final_height={} prior_clock={} refund_deadline=4 F=12",
        hex::encode(tx),
        old.authority_tag(),
        target.authority_tag(),
        settled.height(),
        before.block_context().time.unwrap().seconds
    );
}
