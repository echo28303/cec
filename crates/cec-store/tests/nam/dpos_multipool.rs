//! Three authenticated pools through the actual NAM evaluator and guarded store.
//! Block evidence is synthetic core data; no native/BFT admission is exercised.
use super::*;
use cec_ledger::{
    ConsensusTime, NativeBlockInput, NativePower,
    staking::{CommissionKind, State},
};
use cec_nam::dpos::{self, Action, Units, Witness};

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
    let powers = |h| {
        let mut result = ledger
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
        result.sort_by_key(|p| p.consensus);
        result
    };
    NativeBlockInput {
        current: powers(height),
        next: powers(height + 1),
        evidence_hash: [97; 32],
        evidence: vec![],
    }
}
fn entry(ledger: &Ledger, bytes: &[u8], keys: &[SigningKey]) -> Vec<u8> {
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
                    .find(|k| k.verifying_key().to_bytes() == public)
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
    let receipt = Receipt::encode_selected(
        bytes,
        &cert(Phase::Reserve),
        &cert(Phase::Publish),
        ReceiptProfile::Nam,
    )
    .unwrap();
    let mut framed = vec![];
    put_bytes(&mut framed, &receipt).unwrap();
    framed
}
fn claim_entry(ledger: &Ledger, evidence: &dpos::Evidence, keys: &[SigningKey]) -> Vec<u8> {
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
    entry(ledger, &candidate.encode().unwrap(), keys)
}
fn adoption(
    state: &State,
    credit: &cec_ledger::staking::CommissionCredit,
    secret: u64,
    ledger: &Ledger,
) -> Witness {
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
}
fn owner_secret(f: &Fixture, pool: Id) -> u64 {
    let owner = f
        .genesis
        .partition()
        .pools()
        .iter()
        .find(|p| p.registration.pool == pool)
        .unwrap()
        .registration
        .financial_owner;
    [77, 44, 66]
        .into_iter()
        .find(|s| super::owner(*s) == owner)
        .unwrap()
}
type Journal = Vec<(BlockContext, Vec<Vec<u8>>, NativeBlockInput)>;
fn apply(
    _f: &Fixture,
    crypto: &NativeCrypto,
    memory: &mut Ledger,
    paged: &mut PagedLedger,
    writer: &DurableWriter,
    journal: &mut Journal,
    entries: Vec<Vec<u8>>,
) {
    let h = memory.height() + 1;
    let ctx = context(h);
    let n = native(memory, h);
    let p = memory
        .prepare_with_native_context(crypto, ctx, &entries, &n)
        .unwrap();
    let pp = paged
        .prepare_with_native_context(crypto, ctx, &entries, &n)
        .unwrap();
    assert_eq!(p.state_hash(), pp.state_hash());
    let r = writer
        .prepare_checkpoint_with_native_context(ctx, &entries, ctx.engine_hash.unwrap(), &n)
        .unwrap();
    writer.commit_checkpoint(h, r.input_hash).unwrap();
    memory.activate(&p).unwrap();
    paged.activate(&pp).unwrap();
    let stored = writer.snapshot().unwrap();
    assert_eq!(stored.state_hash(), memory.state_hash());
    assert_eq!(paged.state_hash(), memory.state_hash());
    assert_eq!(
        stored.staking().unwrap().encode().unwrap(),
        memory.staking().unwrap().encode().unwrap()
    );
    assert_eq!(
        paged.staking().unwrap().encode().unwrap(),
        memory.staking().unwrap().encode().unwrap()
    );
    assert_eq!(
        stored.registry().encode().unwrap(),
        memory.registry().encode().unwrap()
    );
    assert_eq!(stored.genesis_rights_bytes(), memory.genesis_rights_bytes());
    journal.push((ctx, entries, n));
}
fn child() -> bool {
    let Ok(root) = std::env::var("CEC_S05_P2_STAGE_CHILD") else {
        return false;
    };
    let root = PathBuf::from(root);
    let pins = std::env::var("CEC_S05_P2_PUBLIC_PINS")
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
#[ignore = "S05-P2 genuine three-pool financial join and durable process interruption; optimized core test"]
fn genuine_multipool_fee_claims_and_durable_replay() {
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
    let keys = vec![
        key,
        SigningKey::from_bytes(&[82; 32]),
        SigningKey::from_bytes(&[83; 32]),
    ];
    let (f, _, _, _) = dpos_fixture_config(identity.public_key(), true, true);
    let crypto = NativeCrypto::new();
    // Admission refuses unsupported terminal envelopes and incomplete authenticated
    // candidate/key bindings before a writer, fee debit or obligation exists.
    for boundary in 0..3 {
        let mut descriptor: serde_json::Value = serde_json::from_slice(&f.descriptor).unwrap();
        match boundary {
            0 => descriptor["consensus_limits"]["max_checkpoint_transactions"] = json!(5),
            1 => {
                descriptor["roster"].as_array_mut().unwrap().pop();
            }
            _ => descriptor["schema_version"] = json!("cec-network-dpos-s05-p1-core-v1"),
        }
        let raw = cj::encode(&descriptor).unwrap();
        let mut trust = f.trust.clone();
        trust.descriptor = cec_ledger::descriptor_digest(&raw);
        assert!(
            Ledger::initialize_nam(&crypto, f.artifacts.clone(), &raw, &f.genesis_bytes, &trust)
                .is_err()
        );
    }
    let mut memory = f.ledger(&crypto);
    let initial_hash = memory.state_hash();
    let issued = memory.issued();
    let mut paged = PagedLedger::import_genesis(&directory.0.join("pages"), &memory).unwrap();
    let writer = DurableWriter::create_nam(config.clone(), identity, f.ledger(&crypto)).unwrap();
    let st = memory.staking().unwrap();
    let pools = st.pool_ids();
    assert_eq!(pools.len(), 3);
    let by_rate = |rate| {
        pools
            .iter()
            .copied()
            .find(|p| st.commission_rate(*p).unwrap() == rate)
            .unwrap()
    };
    let zero_pool = by_rate(0);
    let positive_pool = by_rate(250_000);
    let full_pool = by_rate(1_000_000);
    assert_eq!(st.current().iter().map(|p| p.power).sum::<u64>(), 20);
    let before = pools
        .iter()
        .map(|id| (*id, st.diagnostics_for(*id).unwrap()))
        .collect::<std::collections::BTreeMap<_, _>>();
    let totals = f.genesis.partition().totals();
    assert_eq!(totals.issued, supply::GENESIS_CEC);
    assert_eq!(totals.bonded, 20);
    assert_eq!(totals.liquid + totals.bonded + totals.locked, totals.issued);
    assert!(totals.locked > 0);
    assert_eq!(
        memory.registry().tokens().get(&A).unwrap().lifetime_issued,
        555
    );
    // Genuine 1000 -> 100+893+fee7; invalid proof leaves every account unchanged.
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
    let payment = entry(&memory, &bytes, &keys);
    let n = native(&memory, 1);
    let mut bad = Candidate::decode(&bytes).unwrap();
    bad.proof[0] ^= 1;
    assert!(
        writer
            .prepare_checkpoint_with_native_context(
                context(1),
                &[entry(&memory, &bad.encode().unwrap(), &keys)],
                block(1).engine_hash.unwrap(),
                &n
            )
            .is_err()
    );
    assert_eq!(writer.snapshot().unwrap().state_hash(), initial_hash);
    let preview = memory
        .prepare_with_context(&crypto, context(1), std::slice::from_ref(&payment))
        .unwrap();
    assert!(!preview.native_authenticated());
    assert!(memory.activate(&preview).is_err());
    let mut wrong = n.clone();
    wrong.current[1].power -= 1;
    assert!(
        memory
            .prepare_with_native_context(
                &crypto,
                context(1),
                std::slice::from_ref(&payment),
                &wrong
            )
            .is_err()
    );
    std::fs::write(directory.0.join("descriptor.json"), &f.descriptor).unwrap();
    std::fs::write(directory.0.join("genesis.bin"), &f.genesis_bytes).unwrap();
    std::fs::write(directory.0.join("entry.bin"), &payment).unwrap();
    drop(writer);
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "dpos_multipool::genuine_multipool_fee_claims_and_durable_replay",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_S05_P2_STAGE_CHILD", &directory.0)
        .env(
            "CEC_S05_P2_PUBLIC_PINS",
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
    let stage = writer.checkpoint_record(1).unwrap().unwrap();
    assert!(!stage.committed);
    assert_eq!(writer.snapshot().unwrap().state_hash(), initial_hash);
    assert_eq!(
        writer
            .prepare_checkpoint_with_native_context(
                context(1),
                std::slice::from_ref(&payment),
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
    let mut journal = vec![];
    apply(
        &f,
        &crypto,
        &mut memory,
        &mut paged,
        &writer,
        &mut journal,
        vec![payment.clone()],
    );
    assert_eq!(memory.issued(), issued + 4_000_000);
    assert_eq!(memory.collected_fees(), 0);
    assert_eq!(memory.staking().unwrap().funded_subsidy_atoms(), 4_000_000);
    assert_eq!(memory.staking().unwrap().funded_fee_atoms(), 7);
    assert_eq!(
        memory
            .fee_holding(&block(1).engine_hash.unwrap())
            .unwrap()
            .amount,
        0
    );
    let st = memory.staking().unwrap();
    let mut allocated = vec![];
    for id in &pools {
        let d = st.diagnostics_for(*id).unwrap();
        let increase = d.funded_rewards - before[id].funded_rewards;
        allocated.push(increase);
        assert_eq!(
            d.backing.get() + d.commission_reserve.get(),
            before[id].backing.get() + increase as u64
        );
        assert_eq!(d.delegator_units, before[id].delegator_units);
        assert_eq!(
            d.operator_units,
            before[id]
                .operator_units
                .checked_add(d.commission_units)
                .unwrap()
        );
    }
    assert_eq!(
        allocated.iter().sum::<u128>(),
        4_000_007 * u128::from(dpos::Q)
    );
    allocated.sort();
    allocated.dedup();
    assert_eq!(allocated.len(), 3);
    assert_eq!(
        st.diagnostics_for(zero_pool).unwrap().commission_units,
        Units::ZERO
    );
    assert!(st.diagnostics_for(positive_pool).unwrap().commission_units > Units::ZERO);
    assert!(st.diagnostics_for(full_pool).unwrap().commission_units > Units::ZERO);
    let repeated = writer
        .prepare_checkpoint_with_native_context(
            context(1),
            std::slice::from_ref(&payment),
            block(1).engine_hash.unwrap(),
            &n,
        )
        .unwrap();
    assert!(repeated.committed);
    assert!(writer.commit_checkpoint(1, [0; 32]).is_err());
    // Genuine proofs establish cryptographic validity separately from current accounting refusal.
    let claims = dpos::Artifacts::derive().unwrap();
    let shares = st
        .commission_credit(positive_pool, CommissionKind::Shares)
        .unwrap();
    let secret = owner_secret(&f, positive_pool);
    let foreign = claims.prove(&adoption(st, &shares, 77, &memory)).unwrap();
    claims.verify(&foreign).unwrap();
    assert!(st.check(&foreign.statement).is_err());
    let mut forged = shares.clone();
    forged.metadata.units = Units::new(shares.metadata.units.get() + 1).unwrap().into();
    let forged = claims
        .prove(&adoption(st, &forged, secret, &memory))
        .unwrap();
    claims.verify(&forged).unwrap();
    assert!(st.check(&forged.statement).is_err());
    let mut crossed = shares.clone();
    crossed.metadata.pool = full_pool;
    let crossed = claims
        .prove(&adoption(st, &crossed, secret, &memory))
        .unwrap();
    claims.verify(&crossed).unwrap();
    assert!(st.check(&crossed.statement).is_err());
    let valid = claims
        .prove(&adoption(st, &shares, secret, &memory))
        .unwrap();
    claims.verify(&valid).unwrap();
    st.check(&valid.statement).unwrap();
    let duplicate = claims
        .prove(&adoption(st, &shares, secret, &memory))
        .unwrap();
    claims.verify(&duplicate).unwrap();
    let e = claim_entry(&memory, &valid, &keys);
    apply(
        &f,
        &crypto,
        &mut memory,
        &mut paged,
        &writer,
        &mut journal,
        vec![e],
    );
    assert!(
        memory
            .staking()
            .unwrap()
            .check(&duplicate.statement)
            .is_err()
    );
    // A reserve and another pool's shares are materialized under their genuine owners.
    for (pool, kind) in [
        (positive_pool, CommissionKind::Reserve),
        (full_pool, CommissionKind::Shares),
    ] {
        let st = memory.staking().unwrap();
        let credit = st.commission_credit(pool, kind).unwrap();
        let valid = claims
            .prove(&adoption(st, &credit, owner_secret(&f, pool), &memory))
            .unwrap();
        claims.verify(&valid).unwrap();
        st.check(&valid.statement).unwrap();
        let e = claim_entry(&memory, &valid, &keys);
        apply(
            &f,
            &crypto,
            &mut memory,
            &mut paged,
            &writer,
            &mut journal,
            vec![e],
        );
        assert!(memory.staking().unwrap().check(&valid.statement).is_err());
    }
    // An untouched original liquid allocation pays fee0; token/locked accounting stays separate.
    let zero = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            installed_spends(&memory, &f.genesis, &[1]),
            &[output(NATIVE, 20 * gp::TRILLION - 1003, 77)],
            0,
        )
        .unwrap();
    verifier.verify(&zero).unwrap();
    let e = entry(&memory, &zero, &keys);
    apply(
        &f,
        &crypto,
        &mut memory,
        &mut paged,
        &writer,
        &mut journal,
        vec![e],
    );
    assert_eq!(memory.staking().unwrap().funded_fee_atoms(), 7);
    assert_eq!(memory.issued(), issued + 20_000_000);
    // Several pools share the legitimate pre-block anchor for post-reward rights.
    let h = memory.height() + 1;
    let n = native(&memory, h);
    let quote = memory
        .prepare_with_native_context(&crypto, context(h), &[], &n)
        .unwrap();
    let mut entries = vec![];
    let mut correct_share_entries = std::collections::BTreeMap::new();
    for (pool, kind) in [
        (positive_pool, CommissionKind::Shares),
        (positive_pool, CommissionKind::Reserve),
        (full_pool, CommissionKind::Shares),
    ] {
        let credit = quote
            .staking()
            .unwrap()
            .commission_credit_after_reward(pool, kind)
            .unwrap();
        let witness = Witness::commission_adoption(
            memory.staking().unwrap().binding(),
            memory.staking().unwrap().checkpoint(),
            credit.identity,
            field(owner_secret(&f, pool)).field(),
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
        let valid = claims.prove(&witness).unwrap();
        claims.verify(&valid).unwrap();
        let entry = claim_entry(&memory, &valid, &keys);
        if kind == CommissionKind::Shares {
            correct_share_entries.insert(pool, memory.entry_id(&entry).unwrap());
        }
        entries.push(entry);
    }
    entries.sort_by_key(|entry| memory.entry_id(entry).unwrap());
    // Cryptographically valid owner association for an incorrect post-reward
    // projection: exact current allocation/accounting must reject it atomically.
    let target = if positive_pool != pools[0] {
        positive_pool
    } else {
        full_pool
    };
    let mut projected = quote
        .staking()
        .unwrap()
        .commission_credit_after_reward(target, CommissionKind::Shares)
        .unwrap();
    projected.metadata.units = projected
        .metadata
        .units
        .checked_add(Units::new(1).unwrap())
        .unwrap();
    projected.metadata.exposures[0].basis = projected.metadata.units;
    let witness = Witness::commission_adoption(
        memory.staking().unwrap().binding(),
        memory.staking().unwrap().checkpoint(),
        projected.identity,
        field(owner_secret(&f, target)).field(),
        projected.metadata.clone(),
        memory.descriptor().nam_context().identity(),
        FieldBytes::new(memory.root()).unwrap(),
    )
    .unwrap();
    let witness = witness
        .with_commission_selection(projected.selection())
        .unwrap();
    let incorrect = claims.prove(&witness).unwrap();
    claims.verify(&incorrect).unwrap();
    let mut wrong_projection = entries
        .iter()
        .filter(|e| memory.entry_id(e).unwrap() != correct_share_entries[&target])
        .cloned()
        .collect::<Vec<_>>();
    wrong_projection.push(claim_entry(&memory, &incorrect, &keys));
    wrong_projection.sort_by_key(|e| memory.entry_id(e).unwrap());
    let before_projection = memory.state_hash();
    assert!(matches!(
        memory.prepare_with_native_context(&crypto, context(h), &wrong_projection, &n),
        Err(cec_ledger::LedgerError::Staking(dpos::Reject::Context))
    ));
    assert_eq!(memory.state_hash(), before_projection);
    let mut late = entries.clone();
    // A second use within the same prepared batch cannot partially consume any pool.
    late.push(entries[0].clone());
    late.sort_by_key(|entry| memory.entry_id(entry).unwrap());
    let hash = memory.state_hash();
    assert!(
        memory
            .prepare_with_native_context(&crypto, context(h), &late, &n)
            .is_err()
    );
    assert_eq!(memory.state_hash(), hash);
    apply(
        &f,
        &crypto,
        &mut memory,
        &mut paged,
        &writer,
        &mut journal,
        entries,
    );
    // A genuine delegation claim and request flow through the same evaluator.
    let entitlement = f
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.role == Role::Delegation && e.pool == zero_pool)
        .unwrap();
    let state = memory.staking().unwrap();
    let witness = Witness::adoption(
        state.binding(),
        state.checkpoint(),
        entitlement.identity,
        field(44).field(),
        state.initial_metadata(entitlement.identity).unwrap(),
        memory.descriptor().nam_context().identity(),
        FieldBytes::new(memory.root()).unwrap(),
    )
    .unwrap();
    let retained = witness.output_claims()[0].clone();
    let evidence = claims.prove(&witness).unwrap();
    claims.verify(&evidence).unwrap();
    let e = claim_entry(&memory, &evidence, &keys);
    apply(
        &f,
        &crypto,
        &mut memory,
        &mut paged,
        &writer,
        &mut journal,
        vec![e],
    );
    let state = memory.staking().unwrap();
    let request = retained
        .nullifier(
            state.binding(),
            dpos::Artifacts::profile(),
            field(44).field(),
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
        .position(|cm| *cm == commitment)
        .unwrap();
    let witness = Witness::continuation(
        state.binding(),
        state.checkpoint(),
        tree.root(),
        &[retained],
        vec![tree.membership(position as u32).unwrap()],
        field(44).field(),
        requested,
        Action::RequestExit,
        None,
        memory.descriptor().nam_context().identity(),
        FieldBytes::new(memory.root()).unwrap(),
    )
    .unwrap();
    let evidence = claims.prove(&witness).unwrap();
    claims.verify(&evidence).unwrap();
    let e = claim_entry(&memory, &evidence, &keys);
    apply(
        &f,
        &crypto,
        &mut memory,
        &mut paged,
        &writer,
        &mut journal,
        vec![e],
    );
    let old = memory.staking().unwrap().current();
    while memory.height() < 240 {
        apply(
            &f,
            &crypto,
            &mut memory,
            &mut paged,
            &writer,
            &mut journal,
            vec![],
        );
    }
    let state = memory.staking().unwrap();
    assert_eq!(state.authority_at(240).unwrap(), old);
    assert_eq!(state.authority_at(241).unwrap(), old);
    let scheduled = state.authority_at(242).unwrap();
    assert_ne!(scheduled, old);
    assert!(state.result(request).is_none());
    apply(
        &f,
        &crypto,
        &mut memory,
        &mut paged,
        &writer,
        &mut journal,
        vec![],
    );
    assert_eq!(memory.staking().unwrap().current(), old);
    apply(
        &f,
        &crypto,
        &mut memory,
        &mut paged,
        &writer,
        &mut journal,
        vec![],
    );
    let state = memory.staking().unwrap();
    assert_eq!(state.current(), scheduled);
    let result = state.result(request).unwrap();
    assert_eq!(result.effective_height, 242);
    assert_eq!(result.effective_seconds, 242);
    assert_eq!(result.effective_nanos, 17);
    assert_eq!(result.requested_units, Units::from_atoms(1).unwrap());
    assert_eq!(result.metadata.maturity_seconds, 250);
    assert_eq!(
        state.diagnostics_for(zero_pool).unwrap().delegator_units,
        Units::ZERO
    );
    assert_eq!(state.funded_fee_atoms(), 7);
    assert_eq!(state.funded_subsidy_atoms(), 242 * 4_000_000);
    assert_eq!(memory.registry().native().eligible_rewards, 242);
    // Every actual block is replayed, including all fee and owner proof bytes.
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
    assert_eq!(
        replay.registry().encode().unwrap(),
        memory.registry().encode().unwrap()
    );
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
    // Terminal availability is exercised in memory through the same full evaluator.
    // The durable/page/replay sequence above ends at E242; no 4096-block store campaign.
    let mut terminal = memory.clone();
    let last = cec_ledger::staking::MAX_BLOCKS as u64;
    while terminal.height() < last - 1 {
        let h = terminal.height() + 1;
        let n = native(&terminal, h);
        let p = terminal
            .prepare_with_native_context(&crypto, context(h), &[], &n)
            .unwrap();
        terminal.activate(&p).unwrap();
    }
    let n = native(&terminal, last);
    let quote = terminal
        .prepare_with_native_context(&crypto, context(last), &[], &n)
        .unwrap();
    let mut entries = vec![];
    let mut terminal_pools = std::collections::BTreeSet::new();
    for pool in &pools {
        for kind in [CommissionKind::Shares, CommissionKind::Reserve] {
            let Ok(credit) = quote
                .staking()
                .unwrap()
                .commission_credit_after_reward(*pool, kind)
            else {
                continue;
            };
            let witness = Witness::commission_adoption(
                terminal.staking().unwrap().binding(),
                terminal.staking().unwrap().checkpoint(),
                credit.identity,
                field(owner_secret(&f, *pool)).field(),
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
            };
            let evidence = claims.prove(&witness).unwrap();
            claims.verify(&evidence).unwrap();
            entries.push(claim_entry(&terminal, &evidence, &keys));
            terminal_pools.insert(*pool);
        }
    }
    assert_eq!(terminal_pools.len(), 2);
    assert!(entries.len() >= 3);
    entries.sort_by_key(|entry| terminal.entry_id(entry).unwrap());
    let terminal_proofs = entries.len();
    let terminal_bytes = entries.iter().map(Vec::len).sum::<usize>();
    assert!(terminal_bytes <= terminal.descriptor().limits().max_checkpoint_bytes);
    let final_checkpoint = terminal
        .prepare_with_native_context(&crypto, context(last), &entries, &n)
        .unwrap();
    terminal.activate(&final_checkpoint).unwrap();
    assert_eq!(terminal.height(), last);
    for pool in &pools {
        let state = terminal.staking().unwrap();
        for kind in [CommissionKind::Shares, CommissionKind::Reserve] {
            assert!(state.commission_credit(*pool, kind).is_err());
        }
        let d = state.diagnostics_for(*pool).unwrap();
        assert_eq!(d.commission_units, d.commission_materialized_units);
        assert_eq!(d.commission_reserve, Units::ZERO);
    }
    assert_eq!(
        terminal
            .staking()
            .unwrap()
            .result(request)
            .unwrap()
            .identity()
            .unwrap(),
        memory
            .staking()
            .unwrap()
            .result(request)
            .unwrap()
            .identity()
            .unwrap()
    );
    println!(
        "S05-P2 terminal full-evaluator PASS: height={last} claims={terminal_proofs} pools={} bytes={terminal_bytes}; in-memory advancement from persisted E242",
        terminal_pools.len()
    );
    println!(
        "S05-P2 joined PASS: 3 genuine genesis-owner proofs, 2 NAM proofs, 13 claim proofs; 3 pools (0/25/100 percent), fee7 and fee0, foreign/crosspool/forged/duplicate refusals, share/reserve rights across pools, Stage exit73/reopen/retry/conflict, memory/page/store/replay equality; genuine delegation request and H240/H241/E242 timing. Core synthetic blocks only; native/BFT/PNDR NOT_RUN"
    );
}
