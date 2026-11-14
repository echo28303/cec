//! P7 finalized-prefix claims through genuine proofs and the guarded signer/store.
//! Blocks are synthetic authenticated core inputs, not a native qualification.
use super::*;
use cec_core::{
    certificate::Roster,
    handover::{Completion, Manifest},
    protocol::AuthorityClaim,
};
use cec_ledger::{
    ConsensusTime, NativeBlockInput, NativePower,
    staking::{CommissionCredit, CommissionKind, State},
};
use cec_nam::dpos::{self, Units, Witness};
use cec_store::{VoteOutcome, WriterResourceLimits};

type Journal = Vec<(BlockContext, Vec<Vec<u8>>, NativeBlockInput)>;
fn config(root: &std::path::Path, i: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("db-{i}")),
        identity: root.join(format!("identity-{i}")),
    }
}
fn limits() -> WriterResourceLimits {
    WriterResourceLimits {
        max_journal_bytes: 64 * 1024 * 1024 * 1024,
        ..Default::default()
    }
}
fn context(height: u64) -> BlockContext {
    BlockContext {
        time: Some(ConsensusTime {
            seconds: height as i64,
            nanos: 31,
        }),
        ..block(height)
    }
}
fn native(ledger: &Ledger, height: u64) -> NativeBlockInput {
    let powers = |h| {
        let mut ps = ledger
            .staking()
            .unwrap()
            .authority_at(h)
            .unwrap()
            .into_iter()
            .map(|p| NativePower {
                consensus: p.consensus,
                power: p.power,
            })
            .collect::<Vec<_>>();
        ps.sort_by_key(|p| p.consensus);
        ps
    };
    NativeBlockInput {
        current: powers(height),
        next: powers(height + 1),
        evidence_hash: [187; 32],
        evidence: vec![],
    }
}
fn vote(result: VoteOutcome) -> Vote {
    match result {
        VoteOutcome::Vote(pending) => pending.vote,
        other => panic!("durable vote expected: {other:?}"),
    }
}
fn candidate(ledger: &Ledger, proof: &dpos::Evidence) -> Vec<u8> {
    Candidate {
        body: cec_nam::operation::Body {
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            context: ledger.descriptor().nam_context().clone(),
            root: proof.statement.native_root,
            nullifiers: proof.statement.nullifiers.clone(),
            outputs: proof.statement.payout_commitment.into_iter().collect(),
            fee: 0,
            kind: Kind::DposClaim {
                statement: proof.statement.encode().unwrap(),
            },
        },
        proof: proof.proof.clone(),
        signature: None,
    }
    .encode()
    .unwrap()
}
fn adoption(ledger: &Ledger, credit: &CommissionCredit, secret: u64) -> Witness {
    let state = ledger.staking().unwrap();
    Witness::adoption(
        state.binding(),
        state.checkpoint(),
        credit.identity,
        field(secret).field(),
        credit.metadata.clone(),
        ledger.descriptor().nam_context().identity(),
        FieldBytes::new(ledger.root()).unwrap(),
    )
    .unwrap()
    .with_commission_selection(credit.selection())
    .unwrap()
}
fn certificate(ledger: &Ledger, roster: &Roster, phase: Phase, votes: &[Vote]) -> Certificate {
    Certificate::collect(&ledger.context(), roster, phase, votes[0].tx, votes).unwrap()
}
fn certified_entry(
    writers: &[DurableWriter],
    bytes: &[u8],
    carried: Option<&Certificate>,
) -> Vec<u8> {
    let ledger = writers[0].snapshot().unwrap();
    let roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
    let rc = if let Some(carried) = carried {
        carried.clone()
    } else {
        let votes = writers
            .iter()
            .map(|writer| vote(writer.reserve(bytes).unwrap()))
            .collect::<Vec<_>>();
        certificate(&ledger, &roster, Phase::Reserve, &votes)
    };
    let votes = writers
        .iter()
        .map(|writer| {
            vote(
                if carried.is_some() {
                    writer.continue_financial(Phase::Publish, bytes, Some(&rc.encode().unwrap()))
                } else {
                    writer.publish(bytes, &rc.encode().unwrap())
                }
                .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let pc = certificate(&ledger, &roster, Phase::Publish, &votes);
    let raw = Receipt::encode_selected(bytes, &rc, &pc, ReceiptProfile::Nam).unwrap();
    let mut entry = vec![];
    put_bytes(&mut entry, &raw).unwrap();
    entry
}
fn apply(
    crypto: &NativeCrypto,
    memory: &mut Ledger,
    paged: &mut PagedLedger,
    writers: &[DurableWriter],
    journal: &mut Journal,
    entries: Vec<Vec<u8>>,
) {
    let h = memory.height() + 1;
    let ctx = context(h);
    let n = native(memory, h);
    let expected = memory
        .prepare_with_native_context(crypto, ctx, &entries, &n)
        .unwrap();
    let pages = paged
        .prepare_with_native_context(crypto, ctx, &entries, &n)
        .unwrap();
    assert_eq!(pages.state_hash(), expected.state_hash());
    for writer in writers {
        let record = writer
            .prepare_checkpoint_with_native_context(ctx, &entries, ctx.engine_hash.unwrap(), &n)
            .unwrap();
        writer.commit_checkpoint(h, record.input_hash).unwrap();
        let stored = writer.snapshot().unwrap();
        assert_eq!(stored.state_hash(), expected.state_hash());
        assert_eq!(
            stored.staking().unwrap().encode().unwrap(),
            expected.staking().unwrap().encode().unwrap()
        );
    }
    memory.activate(&expected).unwrap();
    paged.activate(&pages).unwrap();
    assert_eq!(
        paged.staking().unwrap().encode().unwrap(),
        memory.staking().unwrap().encode().unwrap()
    );
    journal.push((ctx, entries, n));
}
fn same_economics(a: &State, b: &State) {
    assert_eq!(a.current(), b.current());
    for pool in a.pool_ids() {
        assert_eq!(a.pool_for(pool).unwrap(), b.pool_for(pool).unwrap());
        let mut a = a.diagnostics_for(pool).unwrap();
        let mut b = b.diagnostics_for(pool).unwrap();
        // Only ownership representation and its prepaid completion slots differ.
        a.commission_materialized_units = Units::ZERO.into();
        b.commission_materialized_units = Units::ZERO.into();
        a.claim_count = 0;
        b.claim_count = 0;
        a.reserved_slots = 0;
        b.reserved_slots = 0;
        assert_eq!(a, b);
    }
}
fn child() -> bool {
    let Ok(root) = std::env::var("CEC_S05_P7_STAGE_CHILD") else {
        return false;
    };
    let root = PathBuf::from(root);
    let pins = std::env::var("CEC_S05_P7_PINS")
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
    let genesis = Ledger::initialize_nam(
        &NativeCrypto::new(),
        Arc::new(Artifacts::derive().unwrap()),
        &std::fs::read(root.join("descriptor.json")).unwrap(),
        &std::fs::read(root.join("genesis.bin")).unwrap(),
        &trust,
    )
    .unwrap();
    let writer = DurableWriter::open_nam_with_limits(config(&root, 0), genesis, limits()).unwrap();
    let snapshot = writer.snapshot().unwrap();
    let h = snapshot.height() + 1;
    let entry = std::fs::read(root.join("prefix-entry.bin")).unwrap();
    let record = writer
        .prepare_checkpoint_with_native_context(
            context(h),
            &[entry],
            context(h).engine_hash.unwrap(),
            &native(&snapshot, h),
        )
        .unwrap();
    assert!(!record.committed);
    assert_eq!(
        writer.snapshot().unwrap().state_hash(),
        snapshot.state_hash()
    );
    std::process::exit(73);
}

#[test]
#[ignore = "P7 genuine prefixes, four-store source exclusion, H01 import and Stage interruption; optimized core test"]
fn genuine_finalized_prefix_exclusion_and_durable_replay() {
    if child() {
        unreachable!();
    }
    let directory = Directory::new();
    let identities = (0..4)
        .map(|i| ProvisionedIdentity::provision(&config(&directory.0, i).identity).unwrap())
        .collect::<Vec<_>>();
    let public: [Id; 4] = identities
        .iter()
        .map(ProvisionedIdentity::public_key)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let f = financial_handover::commissioned_fixture(&public);
    let crypto = NativeCrypto::new();
    let mut memory = f.ledger(&crypto);
    let initial_pools = memory
        .staking()
        .unwrap()
        .pool_ids()
        .into_iter()
        .map(|pool| {
            (
                pool,
                memory
                    .staking()
                    .unwrap()
                    .diagnostics_for(pool)
                    .unwrap()
                    .backing,
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut paged = PagedLedger::import_genesis(&directory.0.join("pages"), &memory).unwrap();
    let mut writers = identities
        .into_iter()
        .enumerate()
        .map(|(i, identity)| {
            DurableWriter::create_nam_with_limits(
                config(&directory.0, i),
                identity,
                f.ledger(&crypto),
                limits(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let mut journal = vec![];
    for _ in 0..2 {
        apply(
            &crypto,
            &mut memory,
            &mut paged,
            &writers,
            &mut journal,
            vec![],
        );
    }
    let state = memory.staking().unwrap();
    let pool = state
        .pool_ids()
        .into_iter()
        .find(|p| state.commission_rate(*p).unwrap() == 250_000)
        .unwrap();
    let other = state
        .pool_ids()
        .into_iter()
        .find(|p| state.commission_rate(*p).unwrap() == 500_000)
        .unwrap();
    assert!(state.financial_owner(pool).unwrap() == state.financial_owner(other).unwrap());
    let c1 = state.commission_credit_through(pool, 1).unwrap();
    let overlap = state.commission_credit_through(pool, 2).unwrap();
    assert_ne!(c1.identity, overlap.identity);
    assert!(overlap.metadata.units > c1.metadata.units);
    assert_eq!(
        c1.selection().source(state.binding(), pool),
        overlap.selection().source(state.binding(), pool)
    );
    assert!(state.commission_credit_through(pool, 0).is_err());
    assert!(state.commission_credit_through(pool, 3).is_err());
    let artifacts = dpos::Artifacts::derive().unwrap();
    let proof1 = artifacts.prove(&adoption(&memory, &c1, 88)).unwrap();
    let proof_overlap = artifacts.prove(&adoption(&memory, &overlap, 88)).unwrap();
    for proof in [&proof1, &proof_overlap] {
        artifacts.verify(proof).unwrap();
        state.check(&proof.statement).unwrap();
    }
    let one = candidate(&memory, &proof1);
    let alternate = candidate(&memory, &proof_overlap);
    let one_tx = Candidate::decode(&one).unwrap().identity().unwrap();
    assert_ne!(
        one_tx,
        Candidate::decode(&alternate).unwrap().identity().unwrap()
    );
    assert!(proof1.statement.outputs[0].0 != proof_overlap.statement.outputs[0].0);
    let checked1 = memory.verify_payment(&crypto, &one).unwrap();
    let checked_overlap = memory.verify_payment(&crypto, &alternate).unwrap();
    let lane = AuthorityClaim::Entitlement {
        identity: c1.selection().source(state.binding(), pool),
    };
    assert_eq!(cec_ledger::authority_claim(&checked1), Some(lane));
    assert_eq!(cec_ledger::authority_claim(&checked_overlap), Some(lane));
    // Valid owner associations are not economic authority: wrong owner, inflated
    // units and same-owner/cross-pool relabelling all pass crypto and refuse state.
    let foreign = artifacts.prove(&adoption(&memory, &c1, 77)).unwrap();
    artifacts.verify(&foreign).unwrap();
    assert!(state.check(&foreign.statement).is_err());
    let mut inflated = c1.clone();
    inflated.metadata.units = inflated
        .metadata
        .units
        .checked_add(Units::new(1).unwrap())
        .unwrap();
    inflated.metadata.exposures[0].basis = inflated.metadata.units;
    let inflated = artifacts.prove(&adoption(&memory, &inflated, 88)).unwrap();
    artifacts.verify(&inflated).unwrap();
    assert!(state.check(&inflated.statement).is_err());
    let mut crossed = c1.clone();
    crossed.metadata.pool = other;
    let crossed = artifacts.prove(&adoption(&memory, &crossed, 88)).unwrap();
    artifacts.verify(&crossed).unwrap();
    assert!(state.check(&crossed.statement).is_err());
    for variant in 0..5 {
        let mut bad = proof1.statement.clone();
        match variant {
            0 => bad.nam_context[0] ^= 1,
            1 => bad.profile[0] ^= 1,
            2 => bad.commission_selection.as_mut().unwrap().predecessor = 1,
            3 => bad.commission_selection.as_mut().unwrap().through_height = 3,
            _ => bad.outputs[0].1.units = Units::ZERO.into(),
        }
        assert!(state.check(&bad).is_err());
    }
    let mut corrupt = Candidate::decode(&one).unwrap();
    corrupt.proof[0] ^= 1;
    assert!(
        memory
            .verify_payment(&crypto, &corrupt.encode().unwrap())
            .is_err()
    );
    let original = match writers[0].reserve(&one).unwrap() {
        VoteOutcome::Vote(v) => v,
        other => panic!("{other:?}"),
    };
    writers[0].validate_vote_emission(&original).unwrap();
    assert_eq!(vote(writers[0].reserve(&one).unwrap()), original.vote);
    assert!(writers[0].reserve(&alternate).is_err());
    let old = memory.cec_roster_at(3).unwrap();
    // The original heavy signer has a sufficient old certificate. All remaining
    // genuine guarded votes for the alternate still cannot make a competing one.
    let old_rc = certificate(
        &memory,
        &old,
        Phase::Reserve,
        std::slice::from_ref(&original.vote),
    );
    let alternate_votes = writers[1..]
        .iter()
        .map(|writer| vote(writer.reserve(&alternate).unwrap()))
        .collect::<Vec<_>>();
    let alternate_tx = Candidate::decode(&alternate).unwrap().identity().unwrap();
    assert!(
        Certificate::collect(
            &memory.context(),
            &old,
            Phase::Reserve,
            alternate_tx,
            &alternate_votes
        )
        .is_err()
    );
    let bytes_before = one.clone();
    while memory.height() < 241 {
        apply(
            &crypto,
            &mut memory,
            &mut paged,
            &writers,
            &mut journal,
            vec![],
        );
    }
    state_check(&memory, &proof1);
    assert_eq!(one, bytes_before);
    let target = memory.cec_roster_at(242).unwrap();
    assert_ne!(old.authority_tag(), target.authority_tag());
    // At E itself the prospective owner fold must retain the immutable update
    // emitted at H240, while refusing to invent an actual E242 history record.
    // Real fixture signatures make this an adversarial core receipt only; no
    // guarded financial operation occurs before sealing the original H01 cut.
    let boundary_keys = (0..4)
        .map(|i| {
            SigningKey::from_bytes(
                &std::fs::read(config(&directory.0, i).identity.join("cec-signing-key.bin"))
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let boundary_entry = terminal_entry_at(&memory, &one, &boundary_keys, 241);
    let emitted = memory.staking().unwrap().authority_snapshot(242).unwrap();
    assert_eq!(emitted.effective_height, 242);
    let before_boundary = memory.state_hash();
    let prepared_boundary = memory
        .proposal_candidates_with_context(
            &crypto,
            BlockContext {
                engine_hash: None,
                ..context(242)
            },
            vec![boundary_entry.clone()],
        )
        .prepare_selected(&[0])
        .unwrap();
    let processed_boundary = memory
        .prepare_with_context(&crypto, context(242), &[boundary_entry])
        .unwrap();
    for preview in [&prepared_boundary, &processed_boundary] {
        assert!(!preview.native_authenticated());
        assert!(preview.native_block_input().unwrap().is_none());
        let state = preview.staking().unwrap();
        let projected = state.authority_snapshot(242).unwrap();
        assert_eq!(projected.effective_height, emitted.effective_height);
        assert_eq!(projected.identity, emitted.identity);
        assert_eq!(projected.powers, emitted.powers);
        assert!(state.historical(242).is_err());
        assert_eq!(state.funded_subsidy_atoms(), 241 * 4_000_000);
        assert!(state.encode().is_err());
        let mut would_activate = memory.clone();
        assert!(would_activate.activate(preview).is_err());
        assert_eq!(would_activate.state_hash(), before_boundary);
    }
    assert_eq!(memory.height(), 241);
    assert_eq!(memory.state_hash(), before_boundary);
    let transition = writers[0].handover_transition().unwrap();
    let reports = writers
        .iter()
        .map(|w| w.seal_financial(&transition).unwrap())
        .collect::<Vec<_>>();
    assert!(
        reports[0]
            .projection
            .payment_facts()
            .iter()
            .any(|facts| facts.tx == one_tx && facts.authority == Some(lane))
    );
    let manifest = Manifest::new(reports, &old, &target).unwrap();
    let acks = writers
        .iter()
        .map(|w| w.install_financial(&manifest).unwrap())
        .collect();
    let completion = Completion { manifest, acks };
    completion.verify(&old, &target).unwrap();
    for writer in &writers {
        writer.release_financial(&completion).unwrap();
        assert!(writer.financial_handover_status().unwrap().ready);
        assert!(writer.reserve(&alternate).is_err());
    }
    apply(
        &crypto,
        &mut memory,
        &mut paged,
        &writers,
        &mut journal,
        vec![],
    );
    assert_eq!(memory.height(), 242);
    let entry1 = certified_entry(&writers, &one, Some(&old_rc));
    // Exercise both ABCI proposal interfaces before genuine native FinalizeBlock.
    // Preparing a valid old prefix may project its cursor/claim, but it cannot
    // manufacture native funding history or become a persistable ledger state.
    let proposal_context = BlockContext {
        engine_hash: None,
        ..context(243)
    };
    let process_context = context(243);
    let proposal =
        memory.proposal_candidates_with_context(&crypto, proposal_context, vec![entry1.clone()]);
    assert!(proposal.iter().all(|(_, _, checked)| checked.is_ok()));
    let prepared = proposal.prepare_selected(&[0]).unwrap();
    let processed = memory
        .prepare_with_context(&crypto, process_context, std::slice::from_ref(&entry1))
        .unwrap();
    for preview in [&prepared, &processed] {
        assert!(!preview.native_authenticated());
        assert!(preview.native_block_input().unwrap().is_none());
        let projected = preview.staking().unwrap();
        assert!(projected.encode().is_err());
        assert_eq!(
            projected.commission_credits(pool).unwrap()[&c1.identity].applied_height,
            243
        );
        assert_eq!(projected.funded_subsidy_atoms(), 242 * 4_000_000);
        let mut would_activate = memory.clone();
        assert!(would_activate.activate(preview).is_err());
        assert_eq!(would_activate.state_hash(), memory.state_hash());
    }
    assert!(matches!(
        writers[0].stage_checkpoint(processed, process_context.engine_hash.unwrap()),
        Err(StoreError::Configuration)
    ));
    assert!(writers[0].checkpoint_record(243).unwrap().is_none());
    assert!(!writers[0].status().unwrap().signing_halted);
    // This deliberately adversarial envelope uses real fixture signatures, not
    // guarded authorization: the earlier guarded votes already proved that a
    // conflicting sufficient alternate certificate cannot actually be emitted.
    // It tests the reducer's same-source overlap check without another ZK proof.
    let adversarial_keys = (0..4)
        .map(|i| {
            SigningKey::from_bytes(
                &std::fs::read(config(&directory.0, i).identity.join("cec-signing-key.bin"))
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let alternate_entry = terminal_entry(&memory, &alternate, &adversarial_keys);
    let mut overlap_entries = vec![entry1.clone(), alternate_entry];
    overlap_entries.sort_by_key(|entry| memory.entry_id(entry).unwrap());
    let offered =
        memory.proposal_candidates_with_context(&crypto, proposal_context, overlap_entries.clone());
    assert!(offered.iter().all(|(_, _, checked)| checked.is_ok()));
    assert!(offered.prepare_selected(&[0, 1]).is_err());
    assert!(
        memory
            .prepare_with_context(&crypto, process_context, &overlap_entries)
            .is_err()
    );
    let duplicate_entries = vec![entry1.clone(), entry1.clone()];
    assert!(
        memory
            .proposal_candidates_with_context(&crypto, proposal_context, duplicate_entries.clone())
            .prepare_selected(&[0, 1])
            .is_err()
    );
    assert!(
        memory
            .prepare_with_context(&crypto, process_context, &duplicate_entries)
            .is_err()
    );
    assert!(
        memory
            .staking()
            .unwrap()
            .commission_credits(pool)
            .unwrap()
            .is_empty()
    );
    let before = memory.state_hash();
    let empty = memory
        .prepare_with_native_context(&crypto, context(243), &[], &native(&memory, 243))
        .unwrap();
    std::fs::write(directory.0.join("descriptor.json"), &f.descriptor).unwrap();
    std::fs::write(directory.0.join("genesis.bin"), &f.genesis_bytes).unwrap();
    std::fs::write(directory.0.join("prefix-entry.bin"), &entry1).unwrap();
    drop(writers.remove(0));
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "dpos_prefix::genuine_finalized_prefix_exclusion_and_durable_replay",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_S05_P7_STAGE_CHILD", &directory.0)
        .env(
            "CEC_S05_P7_PINS",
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
        Some(73),
        "Stage child: {}",
        String::from_utf8_lossy(&child.stderr)
    );
    writers.insert(
        0,
        DurableWriter::open_nam_with_limits(config(&directory.0, 0), f.ledger(&crypto), limits())
            .unwrap(),
    );
    assert_eq!(writers[0].snapshot().unwrap().state_hash(), before);
    let stage = writers[0].checkpoint_record(243).unwrap().unwrap();
    assert!(!stage.committed);
    apply(
        &crypto,
        &mut memory,
        &mut paged,
        &writers,
        &mut journal,
        vec![entry1.clone()],
    );
    same_economics(memory.staking().unwrap(), empty.staking().unwrap());
    assert_eq!(
        memory.issued(),
        supply::GENESIS_CEC + u128::from(memory.height()) * 4_000_000
    );
    assert_eq!(memory.collected_fees(), 0);
    assert_eq!(memory.root(), empty.root());
    let state = memory.staking().unwrap();
    let recorded = &state.commission_credits(pool).unwrap()[&c1.identity];
    assert_eq!(recorded.applied_height, 243);
    assert_eq!(recorded.through_height, 1);
    assert!(!recorded.after_reward);
    assert_eq!(
        state
            .diagnostics_for(pool)
            .unwrap()
            .commission_materialized_units,
        c1.metadata.units
    );
    assert!(state.check(&proof1.statement).is_err());
    assert!(state.check(&proof_overlap.statement).is_err());
    assert!(matches!(
        writers[0].reserve(&one).unwrap(),
        VoteOutcome::AlreadyCheckpointed
    ));
    assert!(writers[0].reserve(&alternate).is_err());
    let retry = writers[0]
        .prepare_checkpoint_with_native_context(
            context(243),
            &[entry1],
            context(243).engine_hash.unwrap(),
            &journal.last().unwrap().2,
        )
        .unwrap();
    assert!(retry.committed);
    let c2 = state.commission_credit_through(pool, 243).unwrap();
    assert_eq!(c2.from_height, 2);
    assert_eq!(c2.through_height, 243);
    assert_ne!(
        c1.selection().source(state.binding(), pool),
        c2.selection().source(state.binding(), pool)
    );
    // P11 continuation uses a NEW consumed predecessor, not only the initial
    // c0 lane tested above. Both completed cutoffs are genuine owner claims;
    // different selection/output/proof bytes must still share its exclusion.
    let c2_overlap = state.commission_credit_through(pool, 242).unwrap();
    assert_eq!(c2.selection().predecessor, c1.through_height);
    assert_eq!(c2_overlap.selection().predecessor, c1.through_height);
    assert_eq!(c2_overlap.from_height, c2.from_height);
    assert!(c2_overlap.metadata.units > Units::ZERO);
    assert!(c2_overlap.metadata.units < c2.metadata.units);
    let proof2 = artifacts.prove(&adoption(&memory, &c2, 88)).unwrap();
    let proof2_overlap = artifacts
        .prove(&adoption(&memory, &c2_overlap, 88))
        .unwrap();
    for proof in [&proof2, &proof2_overlap] {
        artifacts.verify(proof).unwrap();
        state.check(&proof.statement).unwrap();
    }
    assert_ne!(proof2.proof, proof2_overlap.proof);
    assert!(proof2.statement.outputs[0].0 != proof2_overlap.statement.outputs[0].0);
    let two = candidate(&memory, &proof2);
    let two_alternate = candidate(&memory, &proof2_overlap);
    let two_tx = Candidate::decode(&two).unwrap().identity().unwrap();
    let two_alternate_tx = Candidate::decode(&two_alternate)
        .unwrap()
        .identity()
        .unwrap();
    assert_ne!(two_tx, two_alternate_tx);
    let new_lane = AuthorityClaim::Entitlement {
        identity: c2.selection().source(state.binding(), pool),
    };
    assert_ne!(new_lane, lane);
    for bytes in [&two, &two_alternate] {
        let checked = memory.verify_payment(&crypto, bytes).unwrap();
        assert_eq!(cec_ledger::authority_claim(&checked), Some(new_lane));
    }
    let new_votes = writers
        .iter()
        .map(|writer| vote(writer.reserve(&two).unwrap()))
        .collect::<Vec<_>>();
    let current_roster = memory.cec_roster_at(244).unwrap();
    let new_rc = certificate(&memory, &current_roster, Phase::Reserve, &new_votes);
    assert_eq!(new_rc.tx_id(), two_tx);
    // Reopening retains the current predecessor's durable lane and exact vote.
    drop(writers.remove(0));
    writers.insert(
        0,
        DurableWriter::open_nam_with_limits(config(&directory.0, 0), f.ledger(&crypto), limits())
            .unwrap(),
    );
    for (writer, original_vote) in writers.iter().zip(&new_votes) {
        assert_eq!(vote(writer.reserve(&two).unwrap()), *original_vote);
        assert!(writer.reserve(&two_alternate).is_err());
        assert!(writer.reserve(&alternate).is_err());
    }
    assert!(
        Certificate::collect(
            &memory.context(),
            &current_roster,
            Phase::Reserve,
            two_alternate_tx,
            &[],
        )
        .is_err()
    );
    // Normal certification reuses those exact durable reservations; no second
    // candidate/source or synthetic financial signature settles the continuation.
    let entry2 = certified_entry(&writers, &two, None);
    let empty = memory
        .prepare_with_native_context(&crypto, context(244), &[], &native(&memory, 244))
        .unwrap();
    apply(
        &crypto,
        &mut memory,
        &mut paged,
        &writers,
        &mut journal,
        vec![entry2],
    );
    same_economics(memory.staking().unwrap(), empty.staking().unwrap());
    let state = memory.staking().unwrap();
    let materialized = c1.metadata.units.checked_add(c2.metadata.units).unwrap();
    assert_eq!(
        state
            .diagnostics_for(pool)
            .unwrap()
            .commission_materialized_units,
        materialized
    );
    assert_eq!(state.commission_credits(pool).unwrap().len(), 2);
    assert!(state.check(&proof2_overlap.statement).is_err());
    for writer in &writers {
        assert!(writer.reserve(&two_alternate).is_err());
    }
    assert_eq!(
        state.commission_credits(pool).unwrap()[&c2.identity].applied_height,
        244
    );
    let later = state.commission_credit_through(pool, 244).unwrap();
    assert_eq!(later.from_height, 244);
    assert_eq!(
        materialized.checked_add(later.metadata.units).unwrap(),
        state.diagnostics_for(pool).unwrap().commission_units
    );
    let mut aggregate_assets = 0u128;
    for p in state.pool_ids() {
        let d = state.diagnostics_for(p).unwrap();
        let assets = u128::from(d.backing.get())
            + u128::from(d.commission_reserve.get())
            + u128::from(d.held_reserve.get())
            + d.paid_native;
        assert_eq!(
            assets,
            u128::from(initial_pools[&p].get()) + d.funded_rewards
        );
        assert_eq!(
            d.operator_units.checked_add(d.delegator_units).unwrap(),
            state.pool_for(p).unwrap().supply
        );
        assert_eq!(d.commission_materialized_reserve, Units::ZERO);
        assert_eq!(d.held_reserve, Units::ZERO);
        assert_eq!(d.paid_native, 0);
        let outstanding = state
            .commission_credit_through(p, memory.height())
            .map(|c| c.metadata.units)
            .unwrap_or(Units::ZERO.into());
        assert_eq!(
            d.commission_materialized_units
                .checked_add(outstanding)
                .unwrap(),
            d.commission_units
        );
        aggregate_assets += assets;
    }
    assert_eq!(
        aggregate_assets,
        initial_pools
            .values()
            .map(|v| u128::from(v.get()))
            .sum::<u128>()
            + u128::from(memory.height()) * 4_000_000 * u128::from(dpos::Q)
    );
    assert_eq!(state.funded_fee_atoms(), 0);
    assert_eq!(memory.collected_fees(), 0);
    let mut replay = f.ledger(&crypto);
    for (ctx, entries, n) in &journal {
        let p = replay
            .prepare_with_native_context(&crypto, *ctx, entries, n)
            .unwrap();
        replay.activate(&p).unwrap();
    }
    assert_eq!(replay.state_hash(), memory.state_hash());
    assert_eq!(
        replay.staking().unwrap().encode().unwrap(),
        state.encode().unwrap()
    );
    let encoded = state.encode().unwrap();
    assert_eq!(
        State::decode(&f.genesis, &f.trust.genesis, state.config(), &encoded)
            .unwrap()
            .encode()
            .unwrap(),
        encoded
    );
    drop(writers.remove(0));
    let reopened =
        DurableWriter::open_nam_with_limits(config(&directory.0, 0), f.ledger(&crypto), limits())
            .unwrap();
    assert_eq!(
        reopened.snapshot().unwrap().state_hash(),
        memory.state_hash()
    );
    assert!(reopened.reserve(&alternate).is_err());
    let head = paged.descriptor();
    drop(paged);
    let pages = f.reopen(&directory, &head);
    assert_eq!(pages.state_hash(), memory.state_hash());
    assert_eq!(pages.staking().unwrap().encode().unwrap(), encoded);
    // A contradictory FinalizeBlock replay is a durable integrity halt, not a
    // harmless probe. Test it only after all requested financial continuations
    // have completed; preserve the original history and never clear the halt.
    assert!(!reopened.status().unwrap().signing_halted);
    let (ctx, entries, n) = journal
        .iter()
        .find(|(ctx, _, _)| ctx.height == 243)
        .unwrap();
    let exact = reopened
        .prepare_checkpoint_with_native_context(*ctx, entries, ctx.engine_hash.unwrap(), n)
        .unwrap();
    assert!(exact.committed);
    let final_head = reopened.committed_head().unwrap();
    assert!(matches!(
        reopened.prepare_checkpoint_with_native_context(*ctx, &[], ctx.engine_hash.unwrap(), n),
        Err(StoreError::ReplayMismatch)
    ));
    assert!(reopened.status().unwrap().signing_halted);
    assert_eq!(reopened.committed_head().unwrap(), final_head);
    assert_eq!(
        reopened
            .snapshot()
            .unwrap()
            .staking()
            .unwrap()
            .encode()
            .unwrap(),
        encoded
    );
    assert!(matches!(
        reopened.reserve(&two),
        Err(StoreError::SigningHalted)
    ));
    drop(reopened);
    let halted =
        DurableWriter::open_nam_with_limits(config(&directory.0, 0), f.ledger(&crypto), limits())
            .unwrap();
    assert!(halted.status().unwrap().signing_halted);
    assert_eq!(halted.committed_head().unwrap(), final_head);
    assert_eq!(
        halted
            .snapshot()
            .unwrap()
            .staking()
            .unwrap()
            .encode()
            .unwrap(),
        encoded
    );
    // One full-lifetime capacity projection is enough. It uses the ordinary
    // common evaluator in memory; it does not repeat 4096 guarded/native blocks
    // or claim that the bounded eight-handover signer domain covers this trace.
    // Both earlier optional prefixes remain installed while rewards continue.
    let mut terminal = memory.clone();
    let last = cec_ledger::staking::MAX_BLOCKS as u64;
    while terminal.height() < last - 1 {
        let h = terminal.height() + 1;
        let p = terminal
            .prepare_with_native_context(&crypto, context(h), &[], &native(&terminal, h))
            .unwrap();
        terminal.activate(&p).unwrap();
    }
    let before = terminal.staking().unwrap();
    assert_eq!(before.commission_credits(pool).unwrap().len(), 2);
    let before_capacity = before.diagnostics();
    let final_native = native(&terminal, last);
    let quote = terminal
        .prepare_with_native_context(&crypto, context(last), &[], &final_native)
        .unwrap();
    let quoted_state = quote.staking().unwrap();
    let signing_keys = (0..4)
        .map(|i| {
            SigningKey::from_bytes(
                &std::fs::read(config(&directory.0, i).identity.join("cec-signing-key.bin"))
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let mut final_entries = vec![];
    let mut final_credits = vec![];
    let mut all_pools = std::collections::BTreeSet::new();
    for p in quoted_state.pool_ids() {
        all_pools.insert(p);
        let rate = quoted_state.commission_rate(p).unwrap();
        for kind in [CommissionKind::Shares, CommissionKind::Reserve] {
            let right = quoted_state.commission_credit_after_reward(p, kind);
            if rate == 0 {
                assert!(right.is_err());
                continue;
            }
            let credit = match right {
                Ok(credit) => credit,
                Err(_) => {
                    let d = quoted_state.diagnostics_for(p).unwrap();
                    // A zero reserve creates no fabricated credit; SHARE units
                    // at all three positive rates must really exist here.
                    assert_eq!(kind, CommissionKind::Reserve);
                    assert_eq!(d.commission_reserve, Units::ZERO);
                    continue;
                }
            };
            let mut witness = Witness::commission_adoption(
                before.binding(),
                before.checkpoint(),
                credit.identity,
                field(88).field(),
                credit.metadata.clone(),
                terminal.descriptor().nam_context().identity(),
                FieldBytes::new(terminal.root()).unwrap(),
            )
            .unwrap();
            if kind == CommissionKind::Shares {
                witness = witness
                    .with_commission_selection(credit.selection())
                    .unwrap();
                let historical = before.commission_credit_through(p, last - 1).unwrap();
                // A terminal selection cannot evade the same live predecessor's
                // historical-source financial exclusion by changing its action.
                assert_eq!(
                    historical.selection().source(before.binding(), p),
                    credit.selection().source(before.binding(), p)
                );
            }
            let proof = artifacts.prove(&witness).unwrap();
            artifacts.verify(&proof).unwrap();
            let bytes = candidate(&terminal, &proof);
            final_entries.push(terminal_entry(&terminal, &bytes, &signing_keys));
            final_credits.push((p, credit));
        }
    }
    assert_eq!(all_pools.len(), 4);
    assert_eq!(
        final_credits
            .iter()
            .filter(|(_, c)| c.kind == CommissionKind::Shares)
            .count(),
        3
    );
    final_entries.sort_by_key(|entry| terminal.entry_id(entry).unwrap());
    assert!(final_entries.len() <= terminal.descriptor().limits().max_checkpoint_transactions);
    let final_bytes = final_entries.iter().map(Vec::len).sum::<usize>();
    assert!(final_bytes <= terminal.descriptor().limits().max_checkpoint_bytes);
    let final_checkpoint = terminal
        .prepare_with_native_context(&crypto, context(last), &final_entries, &final_native)
        .unwrap();
    terminal.activate(&final_checkpoint).unwrap();
    assert_eq!(terminal.height(), last);
    assert_eq!(
        terminal.issued(),
        supply::GENESIS_CEC + u128::from(last) * 4_000_000
    );
    assert_eq!(terminal.collected_fees(), 0);
    assert_eq!(terminal.root(), quote.root());
    let state = terminal.staking().unwrap();
    assert_eq!(
        state.diagnostics().claim_count,
        before_capacity.claim_count + final_credits.len()
    );
    assert!(
        state.diagnostics().claim_count + state.diagnostics().reserved_slots as usize
            <= dpos::MAX_CLAIMS
    );
    for p in state.pool_ids() {
        let actual = state.diagnostics_for(p).unwrap();
        let expected = quoted_state.diagnostics_for(p).unwrap();
        assert_eq!(
            state.pool_for(p).unwrap(),
            quoted_state.pool_for(p).unwrap()
        );
        assert_eq!(actual.operator_units, expected.operator_units);
        assert_eq!(actual.delegator_units, expected.delegator_units);
        assert_eq!(actual.commission_rate_carry, expected.commission_rate_carry);
        assert_eq!(
            actual.commission_units,
            actual.commission_materialized_units
        );
        assert_eq!(actual.commission_reserve, Units::ZERO);
        assert_eq!(actual.held_reserve, expected.commission_reserve);
        assert_eq!(
            actual.commission_materialized_reserve,
            expected.commission_reserve
        );
        assert_eq!(actual.paid_native, 0);
        let assets = u128::from(actual.backing.get()) + u128::from(actual.held_reserve.get());
        assert_eq!(
            assets,
            u128::from(initial_pools[&p].get()) + actual.funded_rewards
        );
        for kind in [CommissionKind::Shares, CommissionKind::Reserve] {
            assert!(state.commission_credit(p, kind).is_err());
        }
    }
    for (p, credit) in &final_credits {
        let stored = &state.commission_credits(*p).unwrap()[&credit.identity];
        assert_eq!(stored.applied_height, last);
        assert_eq!(stored.through_height, last);
        assert!(stored.after_reward);
    }
    assert_eq!(
        state.commission_credits(pool).unwrap()[&c1.identity].through_height,
        1
    );
    assert_eq!(
        state.commission_credits(pool).unwrap()[&c2.identity].through_height,
        243
    );
    let final_encoded = state.encode().unwrap();
    assert!(final_encoded.len() <= state.maximum_encoded_bytes().unwrap());
    assert!(state.maximum_encoded_bytes().unwrap() <= 16 * 1024 * 1024);
    assert_eq!(
        State::decode(&f.genesis, &f.trust.genesis, state.config(), &final_encoded)
            .unwrap()
            .encode()
            .unwrap(),
        final_encoded
    );
    println!(
        "P7 four-pool terminal PASS: height={last} actual terminal proof constructions={} share proofs=3 reserve proofs={} bytes={final_bytes} state_bytes={} maximum_state_bytes={}; two optional prefixes retained; full-lifetime memory reducer only",
        final_credits.len(),
        final_credits
            .iter()
            .filter(|(_, c)| c.kind == CommissionKind::Reserve)
            .count(),
        final_encoded.len(),
        state.maximum_encoded_bytes().unwrap()
    );
    println!(
        "P7 core joined PASS: 2 genuine setup-owner proofs + 7 prefix/refusal claim proofs + {} terminal claim proofs; initial and new-predecessor overlapping-cutoff lanes (all-four durable refusal/reopen/idempotent vote at h1), foreign/inflated/same-owner-crosspool refusals, unchanged C1 h1 -> H240/E242/k243, H01 imported exclusion, C2 h243/k244, real Stage exit73/reopen/retry/conflict, 4 stores/memory/pages/replay; native/PNDR not exercised by this test",
        final_credits.len()
    );
}
// Explicit synthetic core terminal signatures match the existing capacity test
// construction. No signing-history/authority-transfer claim is made for the
// memory-only blocks after the four-store sequence above.
fn terminal_entry(ledger: &Ledger, bytes: &[u8], keys: &[SigningKey]) -> Vec<u8> {
    terminal_entry_at(ledger, bytes, keys, ledger.height() + 1)
}
fn terminal_entry_at(
    ledger: &Ledger,
    bytes: &[u8],
    keys: &[SigningKey],
    authority_height: u64,
) -> Vec<u8> {
    let tx = Candidate::decode(bytes).unwrap().identity().unwrap();
    let roster = ledger.cec_roster_at(authority_height).unwrap();
    let cert = |phase| {
        let votes = roster
            .keys()
            .enumerate()
            .filter(|(i, _)| roster.power(*i as u32) > 0)
            .map(|(i, public)| {
                let key = keys
                    .iter()
                    .find(|key| key.verifying_key().to_bytes() == public)
                    .unwrap();
                Vote {
                    phase,
                    tx,
                    signer: i as u32,
                    signature: key
                        .sign(&roster.statement(&ledger.context(), phase, tx))
                        .to_bytes(),
                }
            })
            .collect::<Vec<_>>();
        Certificate::collect(&ledger.context(), &roster, phase, tx, &votes).unwrap()
    };
    let raw = Receipt::encode_selected(
        bytes,
        &cert(Phase::Reserve),
        &cert(Phase::Publish),
        ReceiptProfile::Nam,
    )
    .unwrap();
    let mut entry = vec![];
    put_bytes(&mut entry, &raw).unwrap();
    entry
}
fn state_check(ledger: &Ledger, proof: &dpos::Evidence) {
    ledger.staking().unwrap().check(&proof.statement).unwrap();
}
