//! S05-P8 genuine owner proofs and four independent guarded stores.
//! Public block hashes/times/powers are synthetic core inputs, not native finality.
use super::*;
use cec_core::{
    certificate::Roster,
    handover::{Completion, Manifest},
    protocol::AuthorityClaim,
};
use cec_ledger::{
    ConsensusTime, NativeBlockInput, NativePower,
    staking::{CommissionKind, State},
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
            nanos: 37,
        }),
        ..block(height)
    }
}
fn native(ledger: &Ledger, height: u64) -> NativeBlockInput {
    let powers = |h| {
        let mut powers = ledger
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
        powers.sort_by_key(|p| p.consensus);
        powers
    };
    NativeBlockInput {
        current: powers(height),
        next: powers(height + 1),
        evidence_hash: [188; 32],
        evidence: vec![],
    }
}
fn fixture(public: &[Id; 4]) -> Fixture {
    let mut f = financial_handover::commissioned_fixture_scaled(public, 100_000_000);
    let mut descriptor: serde_json::Value = serde_json::from_slice(&f.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-dpos-s05-p8-core-v1");
    descriptor["staking"]["local_profile_hex"] =
        json!(hex::encode(cec_ledger::staking::reserve_core_profile()));
    f.descriptor = cj::encode(&descriptor).unwrap();
    f.trust.descriptor = cec_ledger::descriptor_digest(&f.descriptor);
    f
}
fn vote(outcome: VoteOutcome) -> Vote {
    match outcome {
        VoteOutcome::Vote(v) => v.vote,
        other => panic!("durable vote expected: {other:?}"),
    }
}
fn candidate(ledger: &Ledger, proof: &dpos::Evidence) -> Vec<u8> {
    let bytes = Candidate {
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
    .unwrap();
    let usage = cec_nam::fees::candidate_resources(&Candidate::decode(&bytes).unwrap()).unwrap();
    assert_eq!(usage.monetary_proofs, 1);
    assert_eq!(usage.output_appends, 0); // Claim append is not a native payout.
    assert_eq!(usage.auth_signatures, 0); // Owner proof, not an admin signature.
    if let Some(path) = std::env::var_os("CEC_P8_PUBLIC_EVIDENCE") {
        let path = std::path::PathBuf::from(path);
        std::fs::create_dir_all(&path).unwrap();
        let id = Candidate::decode(&bytes).unwrap().identity().unwrap();
        std::fs::write(path.join(format!("{}.candidate", hex::encode(id))), &bytes).unwrap();
    }
    bytes
}
fn capture(ledger: &Ledger, pool: Id, secret: u64) -> Witness {
    let state = ledger.staking().unwrap();
    Witness::reserve_capture(
        state.binding(),
        state.checkpoint(),
        state.reserve_selection(pool).unwrap(),
        field(secret).field(),
        ledger.descriptor().nam_context().identity(),
        FieldBytes::new(ledger.root()).unwrap(),
    )
    .unwrap()
}
fn realization(ledger: &Ledger, result: Id, secret: u64) -> Witness {
    let state = ledger.staking().unwrap();
    Witness::reserve_realization(
        state.binding(),
        state.checkpoint(),
        result,
        field(secret).field(),
        state.reserve_realization_metadata(result).unwrap(),
        ledger.descriptor().nam_context().identity(),
        FieldBytes::new(ledger.root()).unwrap(),
    )
    .unwrap()
}
fn prove(artifacts: &dpos::Artifacts, witness: &Witness, count: &mut usize) -> dpos::Evidence {
    let proof = artifacts.prove(witness).unwrap();
    *count += 1;
    artifacts.verify(&proof).unwrap();
    proof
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
    let rc = carried.cloned().unwrap_or_else(|| {
        certificate(
            &ledger,
            &roster,
            Phase::Reserve,
            &writers
                .iter()
                .map(|w| vote(w.reserve(bytes).unwrap()))
                .collect::<Vec<_>>(),
        )
    });
    let votes = writers
        .iter()
        .map(|w| {
            vote(
                if carried.is_some() {
                    w.continue_financial(Phase::Publish, bytes, Some(&rc.encode().unwrap()))
                } else {
                    w.publish(bytes, &rc.encode().unwrap())
                }
                .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let pc = certificate(&ledger, &roster, Phase::Publish, &votes);
    let mut entry = vec![];
    put_bytes(
        &mut entry,
        &Receipt::encode_selected(bytes, &rc, &pc, ReceiptProfile::Nam).unwrap(),
    )
    .unwrap();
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
        assert_eq!(
            writer.snapshot().unwrap().state_hash(),
            expected.state_hash()
        );
        assert_eq!(
            writer
                .snapshot()
                .unwrap()
                .staking()
                .unwrap()
                .encode()
                .unwrap(),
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
fn proposals(crypto: &NativeCrypto, ledger: &Ledger, writer: &DurableWriter, entry: &[u8]) {
    let h = ledger.height() + 1;
    let prepared = ledger
        .proposal_candidates_with_context(
            crypto,
            BlockContext {
                engine_hash: None,
                ..context(h)
            },
            vec![entry.to_vec()],
        )
        .prepare_selected(&[0])
        .unwrap();
    let processed = ledger
        .prepare_with_context(crypto, context(h), &[entry.to_vec()])
        .unwrap();
    for preview in [&prepared, &processed] {
        assert!(!preview.native_authenticated());
        assert!(preview.native_block_input().unwrap().is_none());
        assert!(preview.staking().unwrap().encode().is_err());
        assert_eq!(
            preview.staking().unwrap().funded_subsidy_atoms(),
            ledger.staking().unwrap().funded_subsidy_atoms()
        );
        let mut unchanged = ledger.clone();
        assert!(unchanged.activate(preview).is_err());
        assert_eq!(unchanged.state_hash(), ledger.state_hash());
    }
    assert!(matches!(
        writer.stage_checkpoint(processed, context(h).engine_hash.unwrap()),
        Err(StoreError::Configuration)
    ));
    assert!(writer.checkpoint_record(h).unwrap().is_none());
}
fn conservation(state: &State, initial: &std::collections::BTreeMap<Id, Units>) {
    let mut assets = 0u128;
    for pool in state.pool_ids() {
        let d = state.diagnostics_for(pool).unwrap();
        let actual = u128::from(d.backing.get())
            + u128::from(d.held_reserve.get())
            + u128::from(d.commission_reserve.get())
            + d.paid_native;
        assert_eq!(actual, u128::from(initial[&pool].get()) + d.funded_rewards);
        assert_eq!(
            d.operator_units.checked_add(d.delegator_units).unwrap(),
            state.pool_for(pool).unwrap().supply
        );
        assert_eq!(d.paid_native, 0);
        assets += actual;
    }
    assert_eq!(
        assets,
        initial.values().map(|u| u128::from(u.get())).sum::<u128>()
            + (state.funded_subsidy_atoms() + state.funded_fee_atoms()) * u128::from(dpos::Q)
    );
}
// Remove delegated backing through actual owner authorization and existing
// RequestExit scheduling, so H240/E242 makes B genuinely newly sufficient.
fn request_delegation_exits(
    f: &Fixture,
    crypto: &NativeCrypto,
    memory: &mut Ledger,
    paged: &mut PagedLedger,
    writers: &[DurableWriter],
    journal: &mut Journal,
    artifacts: &dpos::Artifacts,
    proofs: &mut usize,
) {
    let entitlements = f
        .genesis
        .partition()
        .entitlements()
        .iter()
        .filter(|e| e.role == Role::Delegation)
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(entitlements.len(), 3);
    for entitlement in entitlements {
        let state = memory.staking().unwrap();
        let witness = Witness::adoption(
            state.binding(),
            state.checkpoint(),
            entitlement.identity,
            field(77).field(),
            state.initial_metadata(entitlement.identity).unwrap(),
            memory.descriptor().nam_context().identity(),
            FieldBytes::new(memory.root()).unwrap(),
        )
        .unwrap();
        let retained = witness.output_claims()[0].clone();
        let proof = prove(artifacts, &witness, proofs);
        let entry = certified_entry(writers, &candidate(memory, &proof), None);
        apply(crypto, memory, paged, writers, journal, vec![entry]);
        let state = memory.staking().unwrap();
        let request = retained
            .nullifier(
                state.binding(),
                dpos::Artifacts::profile(),
                field(77).field(),
            )
            .unwrap()
            .bytes();
        let requested = state
            .requested_metadata(&retained.metadata, retained.metadata.units, request)
            .unwrap();
        let tree = cec_nam::proof::NoteTree::new(state.commitments()).unwrap();
        let commitment = retained
            .commitment(state.binding(), dpos::Artifacts::profile())
            .unwrap();
        let position = state
            .commitments()
            .iter()
            .position(|c| *c == commitment)
            .unwrap();
        let witness = Witness::continuation(
            state.binding(),
            state.checkpoint(),
            tree.root(),
            &[retained],
            vec![tree.membership(position as u32).unwrap()],
            field(77).field(),
            requested,
            dpos::Action::RequestExit,
            None,
            memory.descriptor().nam_context().identity(),
            FieldBytes::new(memory.root()).unwrap(),
        )
        .unwrap();
        let proof = prove(artifacts, &witness, proofs);
        let entry = certified_entry(writers, &candidate(memory, &proof), None);
        apply(crypto, memory, paged, writers, journal, vec![entry]);
    }
}

fn child() -> bool {
    let Ok(root) = std::env::var("CEC_S05_P8_STAGE_CHILD") else {
        return false;
    };
    let root = PathBuf::from(root);
    let pins = std::env::var("CEC_S05_P8_PINS")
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
    let ledger = writer.snapshot().unwrap();
    let h = ledger.height() + 1;
    let entry = std::fs::read(root.join("result-entry.bin")).unwrap();
    let record = writer
        .prepare_checkpoint_with_native_context(
            context(h),
            &[entry],
            context(h).engine_hash.unwrap(),
            &native(&ledger, h),
        )
        .unwrap();
    assert!(!record.committed);
    assert_eq!(writer.snapshot().unwrap().state_hash(), ledger.state_hash());
    std::process::exit(73);
}

#[test]
#[ignore = "P8 genuine owner reserve request/result, four-store H01 and durable Stage interruption; optimized core test"]
fn genuine_capture_realization_exclusion_and_durable_replay() {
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
    let f = fixture(&public);
    let crypto = NativeCrypto::new();
    let mut memory = f.ledger(&crypto);
    let initial = memory
        .staking()
        .unwrap()
        .pool_ids()
        .into_iter()
        .map(|p| {
            (
                p,
                memory
                    .staking()
                    .unwrap()
                    .diagnostics_for(p)
                    .unwrap()
                    .backing,
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut paged = PagedLedger::import_genesis(&directory.0.join("pages"), &memory).unwrap();
    let mut writers = identities
        .into_iter()
        .enumerate()
        .map(|(i, id)| {
            DurableWriter::create_nam_with_limits(
                config(&directory.0, i),
                id,
                f.ledger(&crypto),
                limits(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let mut journal = vec![];
    let artifacts = dpos::Artifacts::derive().unwrap();
    let mut proofs = 0;
    let pools = memory.staking().unwrap().pool_ids();
    let pool = *pools
        .iter()
        .find(|p| memory.staking().unwrap().commission_rate(**p).unwrap() == 250_000)
        .unwrap();
    // A non-first positive-rate pool makes EMPTY replay/tamper coverage independent
    // of the first pool's implementation and later earns genuine commission.
    let empty_pool = *pools
        .iter()
        .skip(1)
        .find(|p| **p != pool && memory.staking().unwrap().commission_rate(**p).unwrap() > 0)
        .unwrap();
    let empty_source = memory
        .staking()
        .unwrap()
        .reserve_source(empty_pool)
        .unwrap();
    let empty_proof = prove(&artifacts, &capture(&memory, empty_pool, 88), &mut proofs);
    let empty_bytes = candidate(&memory, &empty_proof);
    memory.verify_payment(&crypto, &empty_bytes).unwrap();
    let empty_entry = certified_entry(&writers, &empty_bytes, None);
    proposals(&crypto, &memory, &writers[0], &empty_entry);
    apply(
        &crypto,
        &mut memory,
        &mut paged,
        &writers,
        &mut journal,
        vec![empty_entry],
    );
    let empty_result = memory
        .staking()
        .unwrap()
        .reserve_result(empty_pool, empty_source)
        .unwrap()
        .clone();
    assert_eq!(empty_result.amount, Units::ZERO);
    assert!(empty_result.metadata().is_err());
    assert_eq!(
        memory
            .staking()
            .unwrap()
            .diagnostics_for(empty_pool)
            .unwrap()
            .commission_pending_reserve,
        Units::ZERO
    );
    assert_ne!(
        memory
            .staking()
            .unwrap()
            .reserve_source(empty_pool)
            .unwrap(),
        empty_source
    );
    request_delegation_exits(
        &f,
        &crypto,
        &mut memory,
        &mut paged,
        &writers,
        &mut journal,
        &artifacts,
        &mut proofs,
    );
    assert_eq!(memory.height(), 7);
    let selection = memory.staking().unwrap().reserve_selection(pool).unwrap();
    let displayed = memory
        .staking()
        .unwrap()
        .diagnostics_for(pool)
        .unwrap()
        .commission_reserve;
    let original_proof = prove(&artifacts, &capture(&memory, pool, 88), &mut proofs);
    let original = candidate(&memory, &original_proof);
    let original_bytes = original.clone();
    // Real ordinary native payment funds a normal fee holding/reward allocation.
    let payment = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            installed_spends(&memory, &f.genesis, &[0]),
            &[output(NATIVE, 100, 22), output(NATIVE, 893, 11)],
            7,
        )
        .unwrap();
    Verifier::new(f.genesis.context().clone(), f.artifacts.clone())
        .unwrap()
        .verify(&payment)
        .unwrap();
    let payment_entry = certified_entry(&writers, &payment, None);
    apply(
        &crypto,
        &mut memory,
        &mut paged,
        &writers,
        &mut journal,
        vec![payment_entry],
    );
    apply(
        &crypto,
        &mut memory,
        &mut paged,
        &writers,
        &mut journal,
        vec![],
    );
    // The maintained rounding path at this prospectively scaled genesis has
    // R=0 at h7 and R=1 quantum after h47. Every intervening reward is funded.
    while memory.height() < 47 {
        apply(
            &crypto,
            &mut memory,
            &mut paged,
            &writers,
            &mut journal,
            vec![],
        );
    }
    assert_eq!(memory.height(), 47);
    assert_eq!(displayed, Units::ZERO);
    assert_eq!(original, original_bytes);
    let state = memory.staking().unwrap();
    state.check(&original_proof.statement).unwrap();
    let actual = state.diagnostics_for(pool).unwrap().commission_reserve;
    assert_eq!(actual, Units::new(1).unwrap());
    assert_ne!(actual, displayed);
    let credit = state
        .commission_credit(pool, CommissionKind::Reserve)
        .unwrap();
    let direct_witness = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        credit.identity,
        field(88).field(),
        credit.metadata.clone(),
        memory.descriptor().nam_context().identity(),
        FieldBytes::new(memory.root()).unwrap(),
    )
    .unwrap()
    .with_reserve_selection(selection)
    .unwrap();
    let direct_proof = prove(&artifacts, &direct_witness, &mut proofs);
    let direct = candidate(&memory, &direct_proof);
    state.check(&direct_proof.statement).unwrap();
    let checked = memory.verify_payment(&crypto, &original).unwrap();
    let checked_direct = memory.verify_payment(&crypto, &direct).unwrap();
    let lane = AuthorityClaim::Entitlement {
        identity: selection.source(state.binding()),
    };
    assert_eq!(cec_ledger::authority_claim(&checked), Some(lane));
    assert_eq!(cec_ledger::authority_claim(&checked_direct), Some(lane));
    let wrong_owner = prove(&artifacts, &capture(&memory, pool, 77), &mut proofs);
    assert!(state.check(&wrong_owner.statement).is_err());
    // Real administrator/consensus signatures cannot replace the owner proof.
    for seed in [111, 121] {
        let mut key_only = Candidate::decode(&original).unwrap();
        key_only.proof.clear();
        key_only.signature = Some(
            SigningKey::from_bytes(&[seed; 32])
                .sign(&key_only.authorization_message().unwrap())
                .to_bytes(),
        );
        assert!(key_only.encode().is_err());
    }
    for kind in 0..4 {
        let mut bad = original_proof.statement.clone();
        match kind {
            0 => bad.nam_context[0] ^= 1,
            1 => bad.reserve_selection.as_mut().unwrap().predecessor += 1,
            2 => bad.reserve_selection.as_mut().unwrap().pool = empty_pool,
            _ => bad.action = dpos::Action::Adopt,
        }
        assert!(state.check(&bad).is_err());
    }
    let source = selection.source(state.binding());
    let original_entry = certified_entry(&writers, &original, None);
    // All independent guarded stores have admitted the genuine capture lane.
    // The valid direct Reserve consumer cannot receive even one competing vote.
    for writer in &writers {
        assert!(writer.reserve(&direct).is_err());
    }
    proposals(&crypto, &memory, &writers[0], &original_entry);
    let control = memory
        .prepare_with_native_context(&crypto, context(48), &[], &native(&memory, 48))
        .unwrap();
    apply(
        &crypto,
        &mut memory,
        &mut paged,
        &writers,
        &mut journal,
        vec![original_entry],
    );
    let result = memory
        .staking()
        .unwrap()
        .reserve_result(pool, source)
        .unwrap()
        .clone();
    assert_eq!(result.amount, actual);
    assert_eq!(result.applied_height, 48);
    assert_eq!(result.block, context(48).engine_hash.unwrap());
    assert!(result.realized_height.is_none());
    let d = memory.staking().unwrap().diagnostics_for(pool).unwrap();
    assert_eq!(d.held_reserve, actual);
    assert_eq!(d.commission_pending_reserve, actual);
    assert_eq!(d.commission_materialized_reserve, Units::ZERO);
    assert_eq!(memory.issued(), supply::GENESIS_CEC + 48 * 4_000_000);
    assert_eq!(memory.root(), control.root());
    assert_eq!(memory.tree_size(), control.tree_size());
    conservation(memory.staking().unwrap(), &initial);
    let blocked = prove(&artifacts, &capture(&memory, pool, 88), &mut proofs);
    assert!(memory.staking().unwrap().check(&blocked.statement).is_err());
    for writer in &writers {
        assert!(writer.reserve(&candidate(&memory, &blocked)).is_err());
    }
    // SHARE materialization and rewards continue while the positive result waits.
    let state = memory.staking().unwrap();
    let share = state.commission_credit_through(pool, 48).unwrap();
    let share_witness = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        share.identity,
        field(88).field(),
        share.metadata.clone(),
        memory.descriptor().nam_context().identity(),
        FieldBytes::new(memory.root()).unwrap(),
    )
    .unwrap()
    .with_commission_selection(share.selection())
    .unwrap();
    let share_proof = prove(&artifacts, &share_witness, &mut proofs);
    let share_entry = certified_entry(&writers, &candidate(&memory, &share_proof), None);
    apply(
        &crypto,
        &mut memory,
        &mut paged,
        &writers,
        &mut journal,
        vec![share_entry],
    );
    apply(
        &crypto,
        &mut memory,
        &mut paged,
        &writers,
        &mut journal,
        vec![],
    );
    assert_eq!(
        memory
            .staking()
            .unwrap()
            .reserve_result(pool, result.source)
            .unwrap(),
        &result
    );
    let realization_proof = prove(
        &artifacts,
        &realization(&memory, result.identity, 88),
        &mut proofs,
    );
    let alternate_proof = prove(
        &artifacts,
        &realization(&memory, result.identity, 88),
        &mut proofs,
    );
    let realize = candidate(&memory, &realization_proof);
    let alternate = candidate(&memory, &alternate_proof);
    memory.verify_payment(&crypto, &realize).unwrap();
    memory.verify_payment(&crypto, &alternate).unwrap();
    assert!(realization_proof.statement.outputs[0].0 != alternate_proof.statement.outputs[0].0);
    assert_eq!(
        cec_ledger::authority_claim(&memory.verify_payment(&crypto, &realize).unwrap()),
        Some(AuthorityClaim::Entitlement {
            identity: result.identity
        })
    );
    let mut inflated = realization(&memory, result.identity, 88);
    inflated.statement.outputs[0].1.units =
        actual.checked_add(Units::new(1).unwrap()).unwrap().into();
    // Generate an internally consistent new witness for a proof-valid forged amount.
    let bad_metadata = inflated.statement.outputs[0].1.clone();
    let wrong_amount = prove(
        &artifacts,
        &Witness::reserve_realization(
            memory.staking().unwrap().binding(),
            memory.staking().unwrap().checkpoint(),
            result.identity,
            field(88).field(),
            bad_metadata,
            memory.descriptor().nam_context().identity(),
            FieldBytes::new(memory.root()).unwrap(),
        )
        .unwrap(),
        &mut proofs,
    );
    assert!(
        memory
            .staking()
            .unwrap()
            .check(&wrong_amount.statement)
            .is_err()
    );
    let mut cross = result.metadata().unwrap();
    cross.pool = empty_pool;
    let wrong_pool = prove(
        &artifacts,
        &Witness::reserve_realization(
            memory.staking().unwrap().binding(),
            memory.staking().unwrap().checkpoint(),
            result.identity,
            field(88).field(),
            cross,
            memory.descriptor().nam_context().identity(),
            FieldBytes::new(memory.root()).unwrap(),
        )
        .unwrap(),
        &mut proofs,
    );
    assert!(
        memory
            .staking()
            .unwrap()
            .check(&wrong_pool.statement)
            .is_err()
    );
    assert_eq!(memory.height(), 50);
    let old = memory.cec_roster_at(51).unwrap();
    let total = old
        .keys()
        .enumerate()
        .map(|(i, _)| u128::from(old.power(i as u32)))
        .sum::<u128>();
    assert!(
        u128::from(old.power(1)) * 3 <= total * 2,
        "B must be insufficient in original authority"
    );
    let original_vote = vote(writers[0].reserve(&realize).unwrap());
    let carried = certificate(
        &memory,
        &old,
        Phase::Reserve,
        std::slice::from_ref(&original_vote),
    );
    assert!(writers[0].reserve(&alternate).is_err());
    let alternate_votes = writers[1..]
        .iter()
        .map(|w| vote(w.reserve(&alternate).unwrap()))
        .collect::<Vec<_>>();
    assert!(
        Certificate::collect(
            &memory.context(),
            &old,
            Phase::Reserve,
            Candidate::decode(&alternate).unwrap().identity().unwrap(),
            &alternate_votes
        )
        .is_err()
    );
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
    assert_eq!(
        memory
            .staking()
            .unwrap()
            .reserve_result(pool, result.source)
            .unwrap(),
        &result
    );
    let target = memory.cec_roster_at(242).unwrap();
    assert_ne!(old.authority_tag(), target.authority_tag());
    let total = target
        .keys()
        .enumerate()
        .map(|(i, _)| u128::from(target.power(i as u32)))
        .sum::<u128>();
    assert!(
        u128::from(target.power(1)) * 3 > total * 2,
        "B must become genuinely sufficient after delegation exits"
    );
    println!(
        "P8 H01 authority: old powers={:?}, target powers={:?}; B alone newly sufficient",
        (0..4).map(|i| old.power(i)).collect::<Vec<_>>(),
        (0..4).map(|i| target.power(i)).collect::<Vec<_>>()
    );
    println!(
        "P8 H01 threshold: old_B={} old_total={} target_B={} target_total={}",
        old.power(1),
        old.keys()
            .enumerate()
            .map(|(i, _)| u128::from(old.power(i as u32)))
            .sum::<u128>(),
        target.power(1),
        total
    );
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
            .any(|f| f.authority
                == Some(AuthorityClaim::Entitlement {
                    identity: result.identity
                }))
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
    assert!(writers[1].reserve(&alternate).is_err());
    let b_vote = vote(
        writers[1]
            .continue_financial(Phase::Publish, &realize, Some(&carried.encode().unwrap()))
            .unwrap(),
    );
    let target = memory.cec_roster_at(243).unwrap();
    let b_certificate = certificate(
        &memory,
        &target,
        Phase::Publish,
        std::slice::from_ref(&b_vote),
    );
    assert_eq!(
        b_certificate.tx_id(),
        Candidate::decode(&realize).unwrap().identity().unwrap()
    );
    let realization_entry = certified_entry(&writers, &realize, Some(&carried));
    proposals(&crypto, &memory, &writers[0], &realization_entry);
    // Lose the Stage reply in a real child, then reopen the original guard/key.
    std::fs::write(directory.0.join("descriptor.json"), &f.descriptor).unwrap();
    std::fs::write(directory.0.join("genesis.bin"), &f.genesis_bytes).unwrap();
    std::fs::write(directory.0.join("result-entry.bin"), &realization_entry).unwrap();
    let before = memory.state_hash();
    drop(writers.remove(0));
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "dpos_reserve::genuine_capture_realization_exclusion_and_durable_replay",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_S05_P8_STAGE_CHILD", &directory.0)
        .env(
            "CEC_S05_P8_PINS",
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
    assert!(
        !writers[0]
            .checkpoint_record(243)
            .unwrap()
            .unwrap()
            .committed
    );
    let held_before_realization = memory
        .staking()
        .unwrap()
        .diagnostics_for(pool)
        .unwrap()
        .held_reserve;
    apply(
        &crypto,
        &mut memory,
        &mut paged,
        &writers,
        &mut journal,
        vec![realization_entry.clone()],
    );
    let d = memory.staking().unwrap().diagnostics_for(pool).unwrap();
    assert_eq!(d.held_reserve, held_before_realization);
    assert_eq!(d.commission_materialized_reserve, actual);
    assert_eq!(d.commission_pending_reserve, Units::ZERO);
    assert_eq!(
        memory
            .staking()
            .unwrap()
            .reserve_result(pool, result.source)
            .unwrap()
            .realized_height,
        Some(243)
    );
    assert!(
        memory
            .staking()
            .unwrap()
            .check(&alternate_proof.statement)
            .is_err()
    );
    assert!(matches!(
        writers[0].reserve(&realize).unwrap(),
        VoteOutcome::AlreadyCheckpointed
    ));
    assert!(writers[0].reserve(&alternate).is_err());
    let retried = writers[0]
        .prepare_checkpoint_with_native_context(
            context(243),
            &[realization_entry],
            context(243).engine_hash.unwrap(),
            &journal.last().unwrap().2,
        )
        .unwrap();
    assert!(retried.committed);
    let empty_after = memory
        .staking()
        .unwrap()
        .reserve_result(empty_pool, empty_source)
        .unwrap();
    assert_eq!(empty_after, &empty_result);
    assert!(
        memory
            .staking()
            .unwrap()
            .diagnostics_for(empty_pool)
            .unwrap()
            .commission_units
            > Units::ZERO
    );
    assert!(matches!(
        writers[0].reserve(&empty_bytes).unwrap(),
        VoteOutcome::AlreadyCheckpointed
    ));
    let second_selection = memory.staking().unwrap().reserve_selection(pool).unwrap();
    assert_ne!(second_selection, selection);
    let second_proof = prove(&artifacts, &capture(&memory, pool, 88), &mut proofs);
    let second_bytes = candidate(&memory, &second_proof);
    while memory
        .staking()
        .unwrap()
        .diagnostics_for(pool)
        .unwrap()
        .commission_reserve
        == Units::ZERO
    {
        assert!(
            memory.height() < 479,
            "second reserve must be available within this financial epoch"
        );
        apply(
            &crypto,
            &mut memory,
            &mut paged,
            &writers,
            &mut journal,
            vec![],
        );
    }
    memory
        .staking()
        .unwrap()
        .check(&second_proof.statement)
        .unwrap();
    let second_capture_height = memory.height() + 1;
    let second_entry = certified_entry(&writers, &second_bytes, None);
    let second_amount = memory
        .staking()
        .unwrap()
        .diagnostics_for(pool)
        .unwrap()
        .commission_reserve;
    assert!(second_amount > Units::ZERO);
    apply(
        &crypto,
        &mut memory,
        &mut paged,
        &writers,
        &mut journal,
        vec![second_entry],
    );
    let second = memory
        .staking()
        .unwrap()
        .reserve_result(
            pool,
            second_selection.source(memory.staking().unwrap().binding()),
        )
        .unwrap()
        .clone();
    assert_eq!(second.amount, second_amount);
    assert_ne!(second.identity, result.identity);
    assert!(second.realized_height.is_none());
    // The common reducer has already debited the fee holding into staking.
    assert_eq!(memory.collected_fees(), 0);
    assert_eq!(memory.staking().unwrap().funded_fee_atoms(), 7);
    conservation(memory.staking().unwrap(), &initial);
    let encoded = memory.staking().unwrap().encode().unwrap();
    let mut replay = f.ledger(&crypto);
    for (ctx, entries, n) in &journal {
        let p = replay
            .prepare_with_native_context(&crypto, *ctx, entries, n)
            .unwrap();
        replay.activate(&p).unwrap();
    }
    assert_eq!(replay.state_hash(), memory.state_hash());
    assert_eq!(replay.staking().unwrap().encode().unwrap(), encoded);
    let mut tampered = encoded.clone();
    let at = tampered
        .windows(32)
        .position(|b| b == empty_result.identity)
        .unwrap();
    tampered[at] ^= 1;
    assert!(
        State::decode(
            &f.genesis,
            &f.trust.genesis,
            memory.staking().unwrap().config(),
            &tampered
        )
        .is_err()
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
    let paged = f.reopen(&directory, &head);
    assert_eq!(paged.state_hash(), memory.state_hash());
    assert_eq!(paged.staking().unwrap().encode().unwrap(), encoded);
    // Final contradiction is isolated after every requested continuation. It
    // preserves a durable halt; no lock or signing history is cleared.
    let (ctx, entries, n) = journal
        .iter()
        .find(|(ctx, _, _)| ctx.height == 243)
        .unwrap();
    assert!(
        reopened
            .prepare_checkpoint_with_native_context(*ctx, entries, ctx.engine_hash.unwrap(), n)
            .unwrap()
            .committed
    );
    let old_head = reopened.committed_head().unwrap();
    assert!(matches!(
        reopened.prepare_checkpoint_with_native_context(*ctx, &[], ctx.engine_hash.unwrap(), n),
        Err(StoreError::ReplayMismatch)
    ));
    assert!(reopened.status().unwrap().signing_halted);
    assert_eq!(reopened.committed_head().unwrap(), old_head);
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
    drop(reopened);
    let halted =
        DurableWriter::open_nam_with_limits(config(&directory.0, 0), f.ledger(&crypto), limits())
            .unwrap();
    assert!(halted.status().unwrap().signing_halted);
    assert_eq!(halted.committed_head().unwrap(), old_head);
    // The finite lifetime extension is a real common-evaluator memory-only
    // construction. Normal page durability is proved above; this does not claim
    // 4096 native blocks or extra H01 signers.
    let mut terminal = memory.clone();
    let last = cec_ledger::staking::MAX_BLOCKS as u64;
    while terminal.height() < last - 1 {
        let h = terminal.height() + 1;
        let p = terminal
            .prepare_with_native_context(&crypto, context(h), &[], &native(&terminal, h))
            .unwrap();
        terminal.activate(&p).unwrap();
    }
    let before = terminal.staking().unwrap().clone();
    assert_eq!(before.reserve_result(pool, second.source).unwrap(), &second);
    let final_native = native(&terminal, last);
    let quote = terminal
        .prepare_with_native_context(&crypto, context(last), &[], &final_native)
        .unwrap();
    let quote_state = quote.staking().unwrap();
    let keys = (0..4)
        .map(|i| {
            SigningKey::from_bytes(
                &std::fs::read(config(&directory.0, i).identity.join("cec-signing-key.bin"))
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let final_realization = prove(
        &artifacts,
        &realization(&terminal, second.identity, 88),
        &mut proofs,
    );
    let final_bytes = candidate(&terminal, &final_realization);
    let mut final_sources = std::collections::BTreeSet::new();
    assert!(
        final_sources.insert(
            cec_ledger::authority_claim(&terminal.verify_payment(&crypto, &final_bytes).unwrap())
                .unwrap()
        )
    );
    let mut final_entries = vec![terminal_entry(&terminal, &final_bytes, &keys)];
    let mut final_credits = vec![];
    for pool in quote_state.pool_ids() {
        for kind in [CommissionKind::Shares, CommissionKind::Reserve] {
            let Ok(credit) = quote_state.commission_credit_after_reward(pool, kind) else {
                continue;
            };
            let witness = Witness::commission_adoption(
                before.binding(),
                before.checkpoint(),
                credit.identity,
                field(88).field(),
                credit.metadata.clone(),
                terminal.descriptor().nam_context().identity(),
                FieldBytes::new(terminal.root()).unwrap(),
            )
            .unwrap();
            let witness = if kind == CommissionKind::Shares {
                witness
                    .with_commission_selection(credit.selection())
                    .unwrap()
            } else {
                witness
                    .with_reserve_selection(before.reserve_selection(pool).unwrap())
                    .unwrap()
            };
            let proof = prove(&artifacts, &witness, &mut proofs);
            let bytes = candidate(&terminal, &proof);
            assert!(
                final_sources.insert(
                    cec_ledger::authority_claim(&terminal.verify_payment(&crypto, &bytes).unwrap())
                        .unwrap()
                )
            );
            final_entries.push(terminal_entry(&terminal, &bytes, &keys));
            final_credits.push((pool, credit));
        }
    }
    assert_eq!(
        final_credits
            .iter()
            .filter(|(_, c)| c.kind == CommissionKind::Shares)
            .count(),
        3
    );
    final_entries.sort_by_key(|e| terminal.entry_id(e).unwrap());
    let bytes = final_entries.iter().map(Vec::len).sum::<usize>();
    assert!(bytes <= terminal.descriptor().limits().max_checkpoint_bytes);
    assert!(final_entries.len() <= terminal.descriptor().limits().max_checkpoint_transactions);
    assert_eq!(final_sources.len(), final_entries.len());
    let final_checkpoint = terminal
        .prepare_with_native_context(&crypto, context(last), &final_entries, &final_native)
        .unwrap();
    terminal.activate(&final_checkpoint).unwrap();
    let state = terminal.staking().unwrap();
    assert_eq!(
        state.reserve_result(pool, second.source).unwrap().amount,
        second_amount
    );
    assert_eq!(
        state
            .reserve_result(pool, second.source)
            .unwrap()
            .realized_height,
        Some(last)
    );
    assert_eq!(
        terminal.issued(),
        supply::GENESIS_CEC + u128::from(last) * 4_000_000
    );
    assert_eq!(terminal.root(), quote.root());
    for pool in state.pool_ids() {
        let actual = state.diagnostics_for(pool).unwrap();
        let quoted = quote_state.diagnostics_for(pool).unwrap();
        assert_eq!(
            state.pool_for(pool).unwrap(),
            quote_state.pool_for(pool).unwrap()
        );
        assert_eq!(actual.operator_units, quoted.operator_units);
        assert_eq!(actual.delegator_units, quoted.delegator_units);
        assert_eq!(
            actual.commission_units,
            actual.commission_materialized_units
        );
        assert_eq!(actual.commission_reserve, Units::ZERO);
        assert_eq!(actual.commission_pending_reserve, Units::ZERO);
        let old = before.diagnostics_for(pool).unwrap();
        assert_eq!(
            actual.held_reserve,
            old.held_reserve
                .checked_add(quoted.commission_reserve)
                .unwrap()
        );
        let newly_realized = if pool == second.pool {
            second.amount
        } else {
            Units::ZERO
        };
        assert_eq!(
            actual.commission_materialized_reserve,
            old.commission_materialized_reserve
                .checked_add(newly_realized)
                .unwrap()
                .checked_add(quoted.commission_reserve)
                .unwrap()
        );
    }
    conservation(state, &initial);
    assert!(
        state.diagnostics().claim_count + state.diagnostics().reserved_slots as usize
            <= dpos::MAX_CLAIMS
    );
    let final_encoded = state.encode().unwrap();
    assert!(final_encoded.len() <= state.maximum_encoded_bytes().unwrap());
    assert_eq!(
        State::decode(&f.genesis, &f.trust.genesis, state.config(), &final_encoded)
            .unwrap()
            .encode()
            .unwrap(),
        final_encoded
    );
    println!(
        "P8 source profile={} first_capture_height={} first_q={} second_capture_height={} second_q={}",
        hex::encode(state.config().local_profile),
        result.applied_height,
        result.amount.get(),
        second.applied_height,
        second.amount.get()
    );
    println!(
        "P8 core PASS: setup-owner proofs=2 monetary payment proofs=1 claim proofs={proofs}; fee=7; positive request prepared h7 capture h48; EMPTY non-first pool h1; six genuine delegation adoption/exit proofs; newly sufficient B; pending result/H01 E242/realize h243; second capture h{second_capture_height}/final realization h{last}; guarded capture/direct and realization-randomness conflicts; Stage exit73/reopen/retry/halt; four stores/memory/pages/full replay. Synthetic block inputs, no native/PNDR qualification."
    );
    println!(
        "P8 terminal PASS: all four pools, earlier pending amount={}, terminal operations={}, proofs={}, framed_bytes={bytes}, state_bytes={}, maximum_state_bytes={}; final live Reserve separate, native payout=0",
        second_amount.get(),
        final_entries.len(),
        final_entries.len(),
        final_encoded.len(),
        state.maximum_encoded_bytes().unwrap()
    );
}
// Real fixture signatures deliberately isolate terminal resource/economic checks
// from the finite guarded H01 authority domain used by the earlier four stores.
fn terminal_entry(ledger: &Ledger, bytes: &[u8], keys: &[SigningKey]) -> Vec<u8> {
    let tx = Candidate::decode(bytes).unwrap().identity().unwrap();
    let roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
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
    let mut entry = vec![];
    put_bytes(
        &mut entry,
        &Receipt::encode_selected(
            bytes,
            &cert(Phase::Reserve),
            &cert(Phase::Publish),
            ReceiptProfile::Nam,
        )
        .unwrap(),
    )
    .unwrap();
    entry
}
