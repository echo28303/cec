//! Synthetic core blocks, genuine monetary/owner proofs, actual guarded writer.
use super::*;
use cec_ledger::{
    ConsensusTime, NativeBlockInput, NativePower,
    staking::{CommissionKind, State},
};
use cec_nam::dpos::{self, Units, Witness};

fn only(st: &State) -> Id {
    let ids = st.pool_ids();
    assert_eq!(ids.len(), 1);
    ids[0]
}
fn context(height: u64) -> BlockContext {
    BlockContext {
        time: Some(ConsensusTime {
            seconds: height as i64,
            nanos: 17,
        }),
        ..block(height)
    }
}
fn native(ledger: &Ledger, height: u64) -> NativeBlockInput {
    let state = ledger.staking().unwrap();
    let powers = |h| {
        let mut ps = state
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
        evidence_hash: [97; 32],
        evidence: vec![],
    }
}
fn claim_entry(ledger: &Ledger, evidence: &dpos::Evidence, key: &SigningKey) -> Vec<u8> {
    let candidate = Candidate {
        body: cec_nam::operation::Body {
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            context: ledger.descriptor().nam_context().clone(),
            root: FieldBytes::new(ledger.root()).unwrap(),
            nullifiers: evidence.statement.nullifiers.clone(),
            outputs: evidence.statement.payout_commitment.into_iter().collect(),
            fee: 0,
            kind: Kind::DposClaim {
                statement: evidence.statement.encode().unwrap(),
            },
        },
        proof: evidence.proof.clone(),
        signature: None,
    };
    let bytes = candidate.encode().unwrap();
    let tx = candidate.identity().unwrap();
    let roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
    let cert = |phase| {
        Certificate::collect(
            &ledger.context(),
            &roster,
            phase,
            tx,
            &[Vote {
                phase,
                tx,
                signer: 0,
                signature: key
                    .sign(&roster.statement(&ledger.context(), phase, tx))
                    .to_bytes(),
            }],
        )
        .unwrap()
    };
    let receipt = Receipt::encode_selected(
        &bytes,
        &cert(Phase::Reserve),
        &cert(Phase::Publish),
        ReceiptProfile::Nam,
    )
    .unwrap();
    let mut framed = Vec::new();
    put_bytes(&mut framed, &receipt).unwrap();
    framed
}
fn payment_entry(ledger: &Ledger, bytes: &[u8], key: &SigningKey) -> Vec<u8> {
    let tx = Candidate::decode(bytes).unwrap().identity().unwrap();
    let roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
    let cert = |phase| {
        Certificate::collect(
            &ledger.context(),
            &roster,
            phase,
            tx,
            &[Vote {
                phase,
                tx,
                signer: 0,
                signature: key
                    .sign(&roster.statement(&ledger.context(), phase, tx))
                    .to_bytes(),
            }],
        )
        .unwrap()
    };
    let receipt = Receipt::encode_selected(
        bytes,
        &cert(Phase::Reserve),
        &cert(Phase::Publish),
        ReceiptProfile::Nam,
    )
    .unwrap();
    let mut framed = Vec::new();
    put_bytes(&mut framed, &receipt).unwrap();
    framed
}
fn child() -> bool {
    let Ok(root) = std::env::var("CEC_S05_P1_STAGE_CHILD") else {
        return false;
    };
    let root = PathBuf::from(root);
    let pins = std::env::var("CEC_S05_P1_PUBLIC_PINS")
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
    let ledger = Ledger::initialize_nam(
        &NativeCrypto::new(),
        Arc::new(Artifacts::derive().unwrap()),
        &std::fs::read(root.join("descriptor.json")).unwrap(),
        &std::fs::read(root.join("genesis.bin")).unwrap(),
        &trust,
    )
    .unwrap();
    let writer = DurableWriter::open_nam(
        WriterConfig {
            database: root.join("db"),
            identity: root.join("identity"),
        },
        ledger,
    )
    .unwrap();
    let snapshot = writer.snapshot().unwrap();
    let n = native(&snapshot, 1);
    let record = writer
        .prepare_checkpoint_with_native_context(
            context(1),
            &[std::fs::read(root.join("entry.bin")).unwrap()],
            block(1).engine_hash.unwrap(),
            &n,
        )
        .unwrap();
    assert!(!record.committed);
    assert_eq!(writer.snapshot().unwrap().height(), 0);
    std::process::exit(73);
}
#[test]
#[ignore = "S05-P1 genuine joined commission, claims and process interruption; optimized core test"]
fn genuine_commission_fee_owner_and_durable_replay() {
    if child() {
        unreachable!()
    }
    let directory = Directory::new();
    let config = WriterConfig {
        database: directory.0.join("db"),
        identity: directory.0.join("identity"),
    };
    let identity = ProvisionedIdentity::provision(&config.identity).unwrap();
    let key = SigningKey::from_bytes(
        &std::fs::read(config.identity.join("cec-signing-key.bin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(key.verifying_key().to_bytes(), identity.public_key());
    let (f, _, _, _) = dpos_fixture_mode(identity.public_key(), true);
    let crypto = NativeCrypto::new();
    let mut memory = f.ledger(&crypto);
    let mut replay = f.ledger(&crypto);
    let mut paged = PagedLedger::import_genesis(&directory.0.join("pages"), &memory).unwrap();
    let writer = DurableWriter::create_nam(config.clone(), identity, f.ledger(&crypto)).unwrap();
    let before = memory.staking().unwrap().diagnostics();
    let issued = memory.issued();
    let initial_hash = memory.state_hash();
    assert_eq!(
        memory
            .staking()
            .unwrap()
            .commission_rate(only(memory.staking().unwrap()))
            .unwrap(),
        100_000
    );
    assert_eq!(before.backing, Units::from_atoms(4).unwrap());
    // Real 1000 -> 100+893 with fee7 through the existing NAM verifier/evaluator.
    let bytes = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            installed_spends(&memory, &f.genesis, &[0]),
            &[output(NATIVE, 100, 22), output(NATIVE, 893, 11)],
            7,
        )
        .unwrap();
    let verifier = Verifier::new(f.genesis.context().clone(), f.artifacts.clone()).unwrap();
    verifier.verify(&bytes).unwrap();
    let entry = payment_entry(&memory, &bytes, &key);
    let n = native(&memory, 1);
    let mut bad = Candidate::decode(&bytes).unwrap();
    bad.proof[0] ^= 1;
    let bad_entry = payment_entry(&memory, &bad.encode().unwrap(), &key);
    assert!(
        writer
            .prepare_checkpoint_with_native_context(
                context(1),
                &[bad_entry],
                block(1).engine_hash.unwrap(),
                &n
            )
            .is_err()
    );
    assert_eq!(writer.snapshot().unwrap().state_hash(), initial_hash);
    let preview = memory
        .prepare_with_context(&crypto, context(1), std::slice::from_ref(&entry))
        .unwrap();
    assert!(!preview.native_authenticated());
    assert!(memory.activate(&preview).is_err());
    let mut wrong = n.clone();
    wrong.current[0].power -= 1;
    assert!(
        memory
            .prepare_with_native_context(&crypto, context(1), std::slice::from_ref(&entry), &wrong)
            .is_err()
    );
    let prepared = memory
        .prepare_with_native_context(&crypto, context(1), std::slice::from_ref(&entry), &n)
        .unwrap();
    let pp = paged
        .prepare_with_native_context(&crypto, context(1), std::slice::from_ref(&entry), &n)
        .unwrap();
    assert_eq!(prepared.state_hash(), pp.state_hash());
    std::fs::write(directory.0.join("descriptor.json"), &f.descriptor).unwrap();
    std::fs::write(directory.0.join("genesis.bin"), &f.genesis_bytes).unwrap();
    std::fs::write(directory.0.join("entry.bin"), &entry).unwrap();
    drop(writer);
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "dpos_commission::genuine_commission_fee_owner_and_durable_replay",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_S05_P1_STAGE_CHILD", &directory.0)
        .env(
            "CEC_S05_P1_PUBLIC_PINS",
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
        result.status.code(),
        Some(73),
        "child {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let writer = DurableWriter::open_nam(config.clone(), f.ledger(&crypto)).unwrap();
    assert_eq!(writer.snapshot().unwrap().state_hash(), initial_hash);
    let stage = writer.checkpoint_record(1).unwrap().unwrap();
    assert!(!stage.committed);
    assert_eq!(
        writer
            .prepare_checkpoint_with_native_context(
                context(1),
                std::slice::from_ref(&entry),
                block(1).engine_hash.unwrap(),
                &n
            )
            .unwrap(),
        stage
    );
    assert!(
        writer
            .prepare_checkpoint_with_native_context(
                context(1),
                &[],
                block(1).engine_hash.unwrap(),
                &n
            )
            .is_err()
    );
    writer.commit_checkpoint(1, stage.input_hash).unwrap();
    memory.activate(&prepared).unwrap();
    paged.activate(&pp).unwrap();
    let rp = replay
        .prepare_with_native_context(&crypto, context(1), std::slice::from_ref(&entry), &n)
        .unwrap();
    replay.activate(&rp).unwrap();
    assert_eq!(replay.state_hash(), memory.state_hash());
    assert_eq!(writer.snapshot().unwrap().state_hash(), memory.state_hash());
    assert_eq!(memory.issued(), issued + 4_000_000);
    assert_eq!(memory.collected_fees(), 0);
    assert_eq!(memory.fees(), 0);
    assert_eq!(
        memory
            .fee_holding(&block(1).engine_hash.unwrap())
            .unwrap()
            .amount,
        0
    );
    let after = memory.staking().unwrap().diagnostics();
    assert_eq!(
        after.backing.get() + after.commission_reserve.get(),
        before.backing.get() + 4_000_007 * dpos::Q
    );
    assert_eq!(
        after.operator_units,
        before
            .operator_units
            .checked_add(after.commission_units)
            .unwrap()
    );
    assert_eq!(after.delegator_units, before.delegator_units);
    assert_eq!(after.commission_rate_carry, 200_000);
    assert!(after.commission_reserve > Units::ZERO);
    assert_eq!(memory.staking().unwrap().funded_subsidy_atoms(), 4_000_000);
    assert_eq!(memory.staking().unwrap().funded_fee_atoms(), 7);
    let committed = writer.committed_head().unwrap();
    assert_eq!(
        writer.commit_checkpoint(1, stage.input_hash).unwrap(),
        committed
    );
    let repeated = writer
        .prepare_checkpoint_with_native_context(
            context(1),
            std::slice::from_ref(&entry),
            block(1).engine_hash.unwrap(),
            &n,
        )
        .unwrap();
    assert!(repeated.committed);
    assert_eq!(
        writer.snapshot().unwrap().staking().unwrap().diagnostics(),
        after
    );
    assert!(writer.commit_checkpoint(1, [0; 32]).is_err());
    drop(writer);
    let writer = DurableWriter::open_nam(config.clone(), f.ledger(&crypto)).unwrap();
    assert_eq!(writer.snapshot().unwrap().state_hash(), memory.state_hash());
    // A genuine foreign-owner proof passes cryptography and fails current economic authority.
    let claims = dpos::Artifacts::derive().unwrap();
    let st = memory.staking().unwrap();
    let shares = st
        .commission_credit(only(st), CommissionKind::Shares)
        .unwrap();
    let adoption = |state: &State,
                    credit: &cec_ledger::staking::CommissionCredit,
                    secret: u64,
                    ledger: &Ledger| {
        let witness = Witness::adoption(
            state.binding(),
            state.checkpoint(),
            credit.identity,
            field(secret).field(),
            credit.metadata.clone(),
            ledger.descriptor().nam_context().identity(),
            FieldBytes::new(ledger.root()).unwrap(),
        )
        .unwrap();
        if credit.kind == CommissionKind::Shares {
            witness
                .with_commission_selection(credit.selection())
                .unwrap()
        } else {
            witness
        }
    };
    let foreign = claims.prove(&adoption(st, &shares, 44, &memory)).unwrap();
    claims.verify(&foreign).unwrap();
    assert!(st.check(&foreign.statement).is_err());
    let valid = claims.prove(&adoption(st, &shares, 77, &memory)).unwrap();
    claims.verify(&valid).unwrap();
    st.check(&valid.statement).unwrap();
    let mut amount = valid.statement.clone();
    amount.outputs[0].1.units = Units::new(shares.metadata.units.get() + 1).unwrap().into();
    assert!(st.check(&amount).is_err());
    let mut wrong_owner = valid.statement.clone();
    wrong_owner.genesis_owner = owner(71);
    assert!(st.check(&wrong_owner).is_err());
    let mut wrong_context = valid.statement.clone();
    wrong_context.nam_context[0] ^= 1;
    assert!(st.check(&wrong_context).is_err());
    let retry_proof = claims.prove(&adoption(st, &shares, 77, &memory)).unwrap();
    claims.verify(&retry_proof).unwrap();
    let mut journal = vec![(context(1), vec![entry], n)];
    for (h, evidence, credit) in [(2, valid, shares)] {
        let e = claim_entry(&memory, &evidence, &key);
        let n = native(&memory, h);
        let p = memory
            .prepare_with_native_context(&crypto, context(h), std::slice::from_ref(&e), &n)
            .unwrap();
        let pp = paged
            .prepare_with_native_context(&crypto, context(h), std::slice::from_ref(&e), &n)
            .unwrap();
        assert_eq!(p.state_hash(), pp.state_hash());
        let r = writer
            .prepare_checkpoint_with_native_context(
                context(h),
                std::slice::from_ref(&e),
                block(h).engine_hash.unwrap(),
                &n,
            )
            .unwrap();
        writer.commit_checkpoint(h, r.input_hash).unwrap();
        memory.activate(&p).unwrap();
        paged.activate(&pp).unwrap();
        assert_eq!(
            memory
                .staking()
                .unwrap()
                .diagnostics()
                .commission_materialized_units,
            credit.metadata.units
        );
        assert!(
            memory
                .staking()
                .unwrap()
                .check(&retry_proof.statement)
                .is_err()
        );
        journal.push((context(h), vec![e], n));
    }
    let st = memory.staking().unwrap();
    let reserve = st
        .commission_credit(only(st), CommissionKind::Reserve)
        .unwrap();
    let frozen = reserve.metadata.units;
    let valid = claims.prove(&adoption(st, &reserve, 77, &memory)).unwrap();
    claims.verify(&valid).unwrap();
    st.check(&valid.statement).unwrap();
    let e = claim_entry(&memory, &valid, &key);
    let n = native(&memory, 3);
    let p = memory
        .prepare_with_native_context(&crypto, context(3), std::slice::from_ref(&e), &n)
        .unwrap();
    let pp = paged
        .prepare_with_native_context(&crypto, context(3), std::slice::from_ref(&e), &n)
        .unwrap();
    assert_eq!(p.state_hash(), pp.state_hash());
    let r = writer
        .prepare_checkpoint_with_native_context(
            context(3),
            std::slice::from_ref(&e),
            block(3).engine_hash.unwrap(),
            &n,
        )
        .unwrap();
    writer.commit_checkpoint(3, r.input_hash).unwrap();
    memory.activate(&p).unwrap();
    paged.activate(&pp).unwrap();
    journal.push((context(3), vec![e], n));
    assert_eq!(
        memory
            .staking()
            .unwrap()
            .diagnostics()
            .commission_materialized_reserve,
        frozen
    );
    assert_eq!(memory.staking().unwrap().diagnostics().held_reserve, frozen);
    assert!(memory.staking().unwrap().check(&valid.statement).is_err());
    // A separate genuine fee0 payment spends an untouched synthetic genesis allocation.
    let zero = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            installed_spends(&memory, &f.genesis, &[1]),
            &[output(NATIVE, 30 * gp::TRILLION - 1003, 77)],
            0,
        )
        .unwrap();
    verifier.verify(&zero).unwrap();
    let e = payment_entry(&memory, &zero, &key);
    let n = native(&memory, 4);
    let p = memory
        .prepare_with_native_context(&crypto, context(4), std::slice::from_ref(&e), &n)
        .unwrap();
    let pp = paged
        .prepare_with_native_context(&crypto, context(4), std::slice::from_ref(&e), &n)
        .unwrap();
    assert_eq!(p.state_hash(), pp.state_hash());
    let r = writer
        .prepare_checkpoint_with_native_context(
            context(4),
            std::slice::from_ref(&e),
            block(4).engine_hash.unwrap(),
            &n,
        )
        .unwrap();
    writer.commit_checkpoint(4, r.input_hash).unwrap();
    memory.activate(&p).unwrap();
    paged.activate(&pp).unwrap();
    journal.push((context(4), vec![e], n));
    assert_eq!(memory.collected_fees(), 0);
    assert_eq!(memory.staking().unwrap().funded_fee_atoms(), 7);
    assert_eq!(memory.issued(), issued + 16_000_000);
    // Exact post-reward projections bind economics, not their own containing block hash.
    let n = native(&memory, 5);
    let quote = memory
        .prepare_with_native_context(&crypto, context(5), &[], &n)
        .unwrap();
    let mut entries = Vec::new();
    for kind in [CommissionKind::Shares, CommissionKind::Reserve] {
        let credit = quote
            .staking()
            .unwrap()
            .commission_credit_after_reward(only(quote.staking().unwrap()), kind)
            .unwrap();
        let witness = Witness::commission_adoption(
            memory.staking().unwrap().binding(),
            memory.staking().unwrap().checkpoint(),
            credit.identity,
            field(77).field(),
            credit.metadata.clone(),
            memory.descriptor().nam_context().identity(),
            FieldBytes::new(memory.root()).unwrap(),
        )
        .unwrap();
        let witness = if kind == CommissionKind::Shares {
            witness
                .with_commission_selection(credit.selection())
                .unwrap()
        } else {
            witness
        };
        let evidence = claims.prove(&witness).unwrap();
        claims.verify(&evidence).unwrap();
        entries.push(claim_entry(&memory, &evidence, &key));
    }
    let entry_id = |entry: &Vec<u8>| {
        let mut outer = Reader::new(entry, 2 * cec_nam::operation::MAX_CANDIDATE).unwrap();
        let raw = outer.bytes(2 * cec_nam::operation::MAX_CANDIDATE).unwrap();
        let mut inner = Reader::new(raw, 2 * cec_nam::operation::MAX_CANDIDATE).unwrap();
        Candidate::decode(inner.bytes(cec_nam::operation::MAX_CANDIDATE).unwrap())
            .unwrap()
            .identity()
            .unwrap()
    };
    entries.sort_by_key(entry_id);
    let p = memory
        .prepare_with_native_context(&crypto, context(5), &entries, &n)
        .unwrap();
    let pp = paged
        .prepare_with_native_context(&crypto, context(5), &entries, &n)
        .unwrap();
    assert_eq!(p.state_hash(), pp.state_hash());
    let r = writer
        .prepare_checkpoint_with_native_context(
            context(5),
            &entries,
            block(5).engine_hash.unwrap(),
            &n,
        )
        .unwrap();
    writer.commit_checkpoint(5, r.input_hash).unwrap();
    memory.activate(&p).unwrap();
    paged.activate(&pp).unwrap();
    assert_eq!(
        memory.staking().unwrap().diagnostics().commission_units,
        memory
            .staking()
            .unwrap()
            .diagnostics()
            .commission_materialized_units
    );
    assert_eq!(
        memory.staking().unwrap().diagnostics().commission_reserve,
        Units::ZERO
    );
    assert_eq!(memory.issued(), issued + 20_000_000);
    assert_eq!(memory.staking().unwrap().funded_subsidy_atoms(), 20_000_000);
    journal.push((context(5), entries, n));
    // Replay all actual bytes through the same common evaluator and compare every encoded economic field.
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
        memory.staking().unwrap().encode().unwrap()
    );
    assert_eq!(writer.snapshot().unwrap().state_hash(), memory.state_hash());
    drop(writer);
    let writer = DurableWriter::open_nam(config, f.ledger(&crypto)).unwrap();
    assert_eq!(writer.snapshot().unwrap().state_hash(), memory.state_hash());
    let head = paged.descriptor();
    drop(paged);
    let reopened = f.reopen(&directory, &head);
    assert_eq!(reopened.state_hash(), memory.state_hash());
    assert_eq!(
        reopened.staking().unwrap().encode().unwrap(),
        memory.staking().unwrap().encode().unwrap()
    );
    let encoded = memory.staking().unwrap().encode().unwrap();
    let recovered = State::decode(
        &f.genesis,
        &f.trust.genesis,
        memory.staking().unwrap().config(),
        &encoded,
    )
    .unwrap();
    assert_eq!(recovered.encode().unwrap(), encoded);
    println!(
        "S05-P1 joined PASS: 3 genuine genesis owner proofs, 2 NAM payments (fee7 and fee0), 6 genuine claim proofs (foreign refusal, valid shares, randomized duplicate refusal, valid reserve, two post-reward claims); stage child exit73, exact/conflicting retry, common replay and writer reopen; NAM={} claim={} core={}",
        hex::encode(f.artifacts.identity()),
        hex::encode(dpos::Artifacts::profile()),
        hex::encode(cec_ledger::staking::commission_core_profile())
    );
}
