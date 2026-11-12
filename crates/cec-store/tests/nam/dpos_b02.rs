//! B02 joined common-writer integration. Native coordinates and observations
//! below are DATA, not native selection, finality, or B03 financial authority.
use super::*;
use cec_ledger::{ConsensusTime, NativeBlockInput, NativePower, staking::State};
use cec_nam::dpos::{
    self, Units, Witness,
    admin::{ControlAction, ControlRequest},
};

type Journal = Vec<(BlockContext, Vec<Vec<u8>>, NativeBlockInput)>;

fn data_context(height: u64) -> BlockContext {
    BlockContext {
        time: Some(ConsensusTime {
            seconds: (height * 12) as i64,
            nanos: 0,
        }),
        ..block(height)
    }
}
fn data_native(ledger: &Ledger, height: u64) -> NativeBlockInput {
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
        evidence_hash: [202; 32],
        evidence: vec![],
    }
}
// Genuine signatures by the prospectively configured four financial identities.
// No fifth signer or pool-to-financial-slot mapping is invented here.
fn entry(ledger: &Ledger, bytes: &[u8], keys: &[SigningKey]) -> Vec<u8> {
    let tx = Candidate::decode(bytes).unwrap().identity().unwrap();
    let roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
    let certificate = |phase| {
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
    let mut framed = vec![];
    put_bytes(
        &mut framed,
        &Receipt::encode_selected(
            bytes,
            &certificate(Phase::Reserve),
            &certificate(Phase::Publish),
            ReceiptProfile::Nam,
        )
        .unwrap(),
    )
    .unwrap();
    framed
}
fn sign(mut candidate: Candidate, key: &SigningKey) -> Vec<u8> {
    candidate.signature = Some(
        key.sign(&candidate.authorization_message().unwrap())
            .to_bytes(),
    );
    candidate.encode().unwrap()
}
fn request(ledger: &Ledger, pool: Id, sequence: u64, action: ControlAction) -> ControlRequest {
    ControlRequest {
        context: ledger
            .descriptor()
            .retirement_context(ledger.staking().unwrap()),
        nam_context: ledger.descriptor().nam_context().identity(),
        pool,
        request_id: [200 + sequence as u8; 32],
        sequence,
        action,
    }
}
fn zero(f: &Fixture, ledger: &Ledger, request: &ControlRequest, key: &SigningKey) -> Vec<u8> {
    sign(
        f.prover
            .funded(
                ledger.descriptor().nam_context(),
                Kind::DposAdmin {
                    statement: request.encode().unwrap(),
                },
                vec![],
                &[],
                0,
                FieldBytes::new(ledger.root()).unwrap(),
            )
            .unwrap(),
        key,
    )
}
fn same(memory: &Ledger, pages: &mut PagedLedger, writer: Option<&DurableWriter>) {
    assert_same(memory, pages);
    let encoded = memory.staking().unwrap().encode().unwrap();
    assert_eq!(pages.staking().unwrap().encode().unwrap(), encoded);
    if let Some(writer) = writer {
        let stored = writer.snapshot().unwrap();
        assert_eq!(stored.state_hash(), memory.state_hash());
        assert_eq!(stored.staking().unwrap().encode().unwrap(), encoded);
    }
}
fn apply(
    crypto: &NativeCrypto,
    memory: &mut Ledger,
    pages: &mut PagedLedger,
    writer: Option<&DurableWriter>,
    journal: &mut Journal,
    entries: Vec<Vec<u8>>,
) {
    let h = memory.height() + 1;
    let ctx = data_context(h);
    let native = data_native(memory, h);
    let prepared = memory
        .prepare_with_native_context(crypto, ctx, &entries, &native)
        .unwrap();
    let paged = pages
        .prepare_with_native_context(crypto, ctx, &entries, &native)
        .unwrap();
    assert_eq!(prepared.state_hash(), paged.state_hash());
    if let Some(writer) = writer {
        let record = writer
            .prepare_checkpoint_with_native_context(
                ctx,
                &entries,
                ctx.engine_hash.unwrap(),
                &native,
            )
            .unwrap();
        writer.commit_checkpoint(h, record.input_hash).unwrap();
    }
    memory.activate(&prepared).unwrap();
    pages.activate(&paged).unwrap();
    same(memory, pages, writer);
    journal.push((ctx, entries, native));
}
fn refuse(
    crypto: &NativeCrypto,
    memory: &Ledger,
    pages: &mut PagedLedger,
    writer: &DurableWriter,
    keys: &[SigningKey],
    bytes: &[u8],
) {
    let before = memory.state_hash();
    let h = memory.height() + 1;
    let ctx = data_context(h);
    let native = data_native(memory, h);
    let framed = vec![entry(memory, bytes, keys)];
    assert!(
        memory
            .prepare_with_native_context(crypto, ctx, &framed, &native)
            .is_err()
    );
    assert!(
        pages
            .prepare_with_native_context(crypto, ctx, &framed, &native)
            .is_err()
    );
    assert!(
        writer
            .prepare_checkpoint_with_native_context(ctx, &framed, ctx.engine_hash.unwrap(), &native)
            .is_err()
    );
    assert_eq!(memory.state_hash(), before);
    assert_eq!(pages.state_hash(), before);
    assert_eq!(writer.snapshot().unwrap().state_hash(), before);
}

#[test]
#[ignore = "B02 genuine registration/admin, joined fee and owned self-bond; DATA native coordinates"]
fn genuine_live_registry_fee_selfbond_and_durable_replay() {
    let directory = PathBuf::from(
        std::env::var_os("CEC_B02_PRIVATE_DIR")
            .expect("CEC_B02_PRIVATE_DIR must name a fresh retained private root"),
    );
    std::fs::DirBuilder::new().mode(0o700).create(&directory)
        .expect("refusing existing B02 private state; reconcile retained instance before any continuation");
    eprintln!("B02 retained private root: {}", directory.display());
    let config = WriterConfig {
        database: directory.join("db"),
        identity: directory.join("identity"),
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
        SigningKey::from_bytes(&[84; 32]),
    ];
    let public = keys
        .iter()
        .map(|k| k.verifying_key().to_bytes())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let mut f = financial_handover::fixture(&public);
    // Prospectively select the closed source-bound offline domain. Genesis
    // partition signatures/proofs and all immutable allocation rights stay exact.
    let mut descriptor: serde_json::Value = serde_json::from_slice(&f.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-dpos-b02-live-registry-core-v1");
    descriptor["staking"]["local_profile_hex"] =
        json!(hex::encode(cec_ledger::staking::live_registry_profile()));
    descriptor["staking"]["trust_seconds"] = json!(cec_ledger::staking::TRUST_SECONDS);
    descriptor["staking"]["evidence_seconds"] = json!(cec_ledger::staking::EVIDENCE_SECONDS);
    descriptor["staking"]["unbonding_seconds"] = json!(cec_ledger::staking::UNBONDING_SECONDS);
    f.descriptor = cj::encode(&descriptor).unwrap();
    f.trust.descriptor = cec_ledger::descriptor_digest(&f.descriptor);
    std::fs::write(directory.join("descriptor.json"), &f.descriptor).unwrap();
    std::fs::write(directory.join("genesis.bin"), &f.genesis_bytes).unwrap();
    std::fs::write(
        directory.join("initialization-pins.txt"),
        [
            f.trust.genesis.artifact,
            f.trust.genesis.proof,
            f.trust.genesis.policy,
            f.trust.descriptor,
        ]
        .map(hex::encode)
        .join("\n"),
    )
    .unwrap();
    eprintln!(
        "B02 milestone: genuine keys and authenticated fixture initialized; native coordinates DATA"
    );
    let crypto = NativeCrypto::new();
    let mut memory = f.ledger(&crypto);
    assert!(memory.staking().unwrap().config().pr01_h());
    assert_eq!(memory.staking().unwrap().config().epoch_blocks(), 5);
    assert_eq!(memory.staking().unwrap().max_native_height(), 128);
    let rights = memory.genesis_rights_bytes().to_vec();
    let mut pages = PagedLedger::import_genesis(&directory.join("pages"), &memory).unwrap();
    let mut writer =
        DurableWriter::create_nam(config.clone(), identity, f.ledger(&crypto)).unwrap();
    let admin = SigningKey::from_bytes(&[171; 32]);
    let consensus = SigningKey::from_bytes(&[172; 32]);
    let pool = gp::stable_pool_id(
        memory.descriptor().network_id(),
        admin.verifying_key().to_bytes(),
    );
    let registration = gp::Registration {
        pool,
        operator: admin.verifying_key().to_bytes(),
        consensus: consensus.verifying_key().to_bytes(),
        financial_owner: owner(77),
        initial_commission: 100_000,
        commission: 100_000,
        maximum_commission: 200_000,
        self_bond_minimum: 1,
        metadata: "B02 optional description; no endpoint required".into(),
        sequence: 0,
        paused: false,
        retired: false,
    };
    assert!(
        !f.genesis
            .partition()
            .pools()
            .iter()
            .any(|p| p.registration.pool == pool)
    );
    assert!(memory.staking().unwrap().candidate(pool).is_none());
    let mut register = request(
        &memory,
        pool,
        1,
        ControlAction::Register {
            registration: registration.clone(),
            consensus_pop: [0; 64],
        },
    );
    let pop = consensus
        .sign(&register.registration_pop_message().unwrap())
        .to_bytes();
    if let ControlAction::Register { consensus_pop, .. } = &mut register.action {
        *consensus_pop = pop;
    }
    assert!(!memory.descriptor().network_admission_allowed());
    let mut supplied_evidence = data_native(&memory, 1);
    supplied_evidence
        .evidence
        .push(cec_ledger::staking::ObservedEvidence {
            identity: [9; 32],
            validator: None,
            offense_height: 1,
            offense_seconds: 12,
            offense_nanos: 0,
            finalized_height: 1,
            finalized_seconds: 12,
            finalized_nanos: 0,
            kind: 1,
        });
    assert!(matches!(
        memory.prepare_with_native_context(&crypto, data_context(1), &[], &supplied_evidence),
        Err(cec_ledger::LedgerError::UnsupportedKind)
    ));
    let register_bytes = zero(&f, &memory, &register, &admin);
    let advisory = cec_ledger::fee_market::conservative_operation_resources(
        memory.descriptor(),
        &Candidate::decode(&register_bytes).unwrap().body.kind,
        0,
    )
    .unwrap();
    assert_eq!(advisory.monetary_proofs, 0);
    assert!(advisory.auth_signatures >= 2);
    std::fs::write(directory.join("register.candidate"), &register_bytes).unwrap();
    refuse(
        &crypto,
        &memory,
        &mut pages,
        &writer,
        &keys,
        &zero(&f, &memory, &register, &consensus),
    );
    let mut wrong = register.clone();
    wrong.context.configuration[0] ^= 1;
    refuse(
        &crypto,
        &memory,
        &mut pages,
        &writer,
        &keys,
        &zero(&f, &memory, &wrong, &admin),
    );
    let mut no_pop = register.clone();
    if let ControlAction::Register { consensus_pop, .. } = &mut no_pop.action {
        *consensus_pop = [0; 64];
    }
    refuse(
        &crypto,
        &memory,
        &mut pages,
        &writer,
        &keys,
        &zero(&f, &memory, &no_pop, &admin),
    );
    let mut financial_key_collision = register.clone();
    if let ControlAction::Register { registration, .. } = &mut financial_key_collision.action {
        registration.consensus = keys[0].verifying_key().to_bytes();
    }
    let pop = keys[0]
        .sign(&financial_key_collision.registration_pop_message().unwrap())
        .to_bytes();
    if let ControlAction::Register { consensus_pop, .. } = &mut financial_key_collision.action {
        *consensus_pop = pop;
    }
    refuse(
        &crypto,
        &memory,
        &mut pages,
        &writer,
        &keys,
        &zero(&f, &memory, &financial_key_collision, &admin),
    );
    let mut journal = vec![];
    let framed = entry(&memory, &register_bytes, &keys);
    apply(
        &crypto,
        &mut memory,
        &mut pages,
        Some(&writer),
        &mut journal,
        vec![framed],
    );
    assert!(memory.staking().unwrap().candidate(pool).unwrap().origin == registration);
    assert_eq!(
        memory
            .staking()
            .unwrap()
            .diagnostics_for(pool)
            .unwrap()
            .funded_deposits,
        0
    );
    assert!(
        !memory
            .staking()
            .unwrap()
            .current()
            .iter()
            .any(|p| p.pool == pool)
    );

    assert_eq!(
        memory
            .staking()
            .unwrap()
            .candidate(pool)
            .unwrap()
            .registered_height,
        1
    );
    eprintln!(
        "B02 milestone: registration committed with genuine admin signature and consensus PoP"
    );

    // The current codec must reject future receipts and crossed capability bytes.
    let encoded = memory.staking().unwrap().encode().unwrap();
    let receipt = encoded
        .windows(register_bytes.len())
        .position(|w| w == register_bytes)
        .unwrap();
    let mut future = encoded.clone();
    future[receipt + register_bytes.len()..receipt + register_bytes.len() + 8]
        .copy_from_slice(&2u64.to_le_bytes());
    let staking_config = memory.staking().unwrap().config();
    assert!(State::decode(&f.genesis, &f.trust.genesis, staking_config, &future).is_err());
    let mut crossed = encoded;
    crossed[6] = 0x11;
    assert!(State::decode(&f.genesis, &f.trust.genesis, staking_config, &crossed).is_err());

    // Independent owner11 funds this exact completed administrator intent.
    // Owner77 will separately prove the candidate's actual self-bond below.
    let metadata = request(
        &memory,
        pool,
        2,
        ControlAction::Metadata {
            metadata: "updated optional description".into(),
        },
    );
    let change = output(NATIVE, 993, 11);
    let funded = f
        .prover
        .funded(
            memory.descriptor().nam_context(),
            Kind::DposAdmin {
                statement: metadata.encode().unwrap(),
            },
            installed_spends(&memory, &f.genesis, &[0]),
            &[change.clone()],
            7,
            FieldBytes::new(memory.root()).unwrap(),
        )
        .unwrap();
    let mut invalid_proof = funded.clone();
    invalid_proof.proof[0] ^= 1;
    refuse(
        &crypto,
        &memory,
        &mut pages,
        &writer,
        &keys,
        &sign(invalid_proof, &admin),
    );
    refuse(
        &crypto,
        &memory,
        &mut pages,
        &writer,
        &keys,
        &sign(funded.clone(), &consensus),
    );
    let paid = sign(funded, &admin);
    std::fs::write(directory.join("fee-metadata.candidate"), &paid).unwrap();
    let paid_id = Candidate::decode(&paid).unwrap().identity().unwrap();
    let paid_entry = entry(&memory, &paid, &keys);
    let before = memory.state_hash();
    let ctx = data_context(2);
    let native = data_native(&memory, 2);
    let staged = writer
        .prepare_checkpoint_with_native_context(
            ctx,
            &[paid_entry.clone()],
            ctx.engine_hash.unwrap(),
            &native,
        )
        .unwrap();
    assert!(!staged.committed);
    assert_eq!(writer.snapshot().unwrap().state_hash(), before);
    drop(writer);
    writer = DurableWriter::open_nam(config.clone(), f.ledger(&crypto)).unwrap();
    assert_eq!(writer.snapshot().unwrap().state_hash(), before);
    assert_eq!(
        writer
            .prepare_checkpoint_with_native_context(
                ctx,
                &[paid_entry.clone()],
                ctx.engine_hash.unwrap(),
                &native
            )
            .unwrap(),
        staged
    );
    apply(
        &crypto,
        &mut memory,
        &mut pages,
        Some(&writer),
        &mut journal,
        vec![paid_entry.clone()],
    );
    assert!(
        writer
            .prepare_checkpoint_with_native_context(
                ctx,
                &[paid_entry],
                ctx.engine_hash.unwrap(),
                &native
            )
            .unwrap()
            .committed
    );
    assert_eq!(memory.staking().unwrap().funded_fee_atoms(), 7);
    assert_eq!(memory.collected_fees(), 0); // shared reducer moved fee into staking
    assert_eq!(memory.spends().len(), 1);
    assert_eq!(
        memory.commitments().last().copied(),
        Some(change.commitment().unwrap().bytes())
    );
    assert!(memory.staking().unwrap().control_receipt(paid_id).is_some());
    assert_eq!(
        memory.staking().unwrap().candidate(pool).unwrap().sequence,
        2
    );
    assert_eq!(
        memory.staking().unwrap().candidate(pool).unwrap().metadata,
        "updated optional description"
    );

    let receipt = memory.staking().unwrap().control_receipt(paid_id).unwrap();
    assert_eq!(receipt.candidate, paid);
    assert_eq!(receipt.accepted_height, 2);
    assert_eq!(receipt.request().unwrap().sequence, 2);
    eprintln!(
        "B02 milestone: fee7/change993 committed exactly once after same-writer Stage/reopen/retry"
    );

    // Accepted voluntary status/minimum changes grant no stake or power. Return
    // clears only pause and leaves the genuine self-bond shortfall intact.
    for (sequence, action) in [
        (3, ControlAction::Pause),
        (4, ControlAction::HigherMinimum { minimum: 100 }),
        (5, ControlAction::Return),
    ] {
        let request = request(&memory, pool, sequence, action);
        let bytes = zero(&f, &memory, &request, &admin);
        assert!(Candidate::decode(&bytes).unwrap().proof.is_empty());
        let promised = memory.staking().unwrap().next();
        let framed = entry(&memory, &bytes, &keys);
        apply(
            &crypto,
            &mut memory,
            &mut pages,
            Some(&writer),
            &mut journal,
            vec![framed],
        );
        let live = memory.staking().unwrap().candidate(pool).unwrap();
        assert_eq!(live.paused, sequence != 5);
        assert_eq!(live.sequence, sequence);
        assert!(live.origin == registration);
        assert_eq!(
            memory
                .staking()
                .unwrap()
                .authority_at(memory.height())
                .unwrap(),
            promised
        );
        assert!(
            !memory
                .staking()
                .unwrap()
                .next()
                .iter()
                .any(|p| p.pool == pool)
        );
        let diagnostics = memory.staking().unwrap().diagnostics_for(pool).unwrap();
        assert_eq!(diagnostics.funded_rewards, 0);
        assert_eq!(diagnostics.funded_deposits, 0);
    }
    assert_eq!(
        memory.staking().unwrap().candidate(pool).unwrap().minimum,
        100
    );
    let decrease = request(
        &memory,
        pool,
        6,
        ControlAction::HigherMinimum { minimum: 99 },
    );
    refuse(
        &crypto,
        &memory,
        &mut pages,
        &writer,
        &keys,
        &zero(&f, &memory, &decrease, &admin),
    );

    // Genuine independent owner77 input and DPoS owner proof, joined to the
    // self-bond deposit. Registration alone never demonstrated this ownership.
    let source = [221; 32];
    let state = memory.staking().unwrap();
    let pending = state
        .pending_entry_metadata(
            pool,
            Role::SelfBond,
            Units::from_atoms(100).unwrap(),
            source,
        )
        .unwrap();
    let witness = Witness::deposit(
        state.binding(),
        state.checkpoint(),
        source,
        field(77).field(),
        pending,
        memory.descriptor().nam_context().identity(),
        FieldBytes::new(memory.root()).unwrap(),
    )
    .unwrap();
    let artifacts = dpos::Artifacts::derive().unwrap();
    let opening = f.genesis.opening(1).unwrap();
    assert!(opening.owner == registration.financial_owner);
    assert!(opening.owner != change.owner);
    let deposit = f
        .prover
        .fund_claim(
            memory.descriptor().nam_context(),
            &artifacts,
            &witness,
            installed_spends(&memory, &f.genesis, &[1]),
            &[output(NATIVE, opening.amount - 100, 77)],
            0,
        )
        .unwrap()
        .encode()
        .unwrap();
    std::fs::write(directory.join("selfbond.candidate"), &deposit).unwrap();
    eprintln!("B02 milestone: genuine self-bond owner/funding proofs completed");
    let mut invalid = Candidate::decode(&deposit).unwrap();
    invalid.proof[0] ^= 1;
    refuse(
        &crypto,
        &memory,
        &mut pages,
        &writer,
        &keys,
        &invalid.encode().unwrap(),
    );
    let framed = entry(&memory, &deposit, &keys);
    apply(
        &crypto,
        &mut memory,
        &mut pages,
        Some(&writer),
        &mut journal,
        vec![framed],
    );
    let state = memory.staking().unwrap();
    assert_eq!(state.entry_record(source).unwrap().accepted_height, 6);
    assert_eq!(state.entry_record(source).unwrap().effective_height, None);
    assert_eq!(
        state.diagnostics_for(pool).unwrap().funded_deposits,
        100 * u128::from(dpos::Q)
    );
    assert_eq!(state.diagnostics_for(pool).unwrap().funded_rewards, 0);
    assert!(!state.current().iter().any(|p| p.pool == pool));
    eprintln!("B02 milestone: owned self-bond100 accepted pending; no premature power/reward");
    while memory.height() < 9 {
        apply(
            &crypto,
            &mut memory,
            &mut pages,
            Some(&writer),
            &mut journal,
            vec![],
        );
    }
    let old = memory.staking().unwrap().authority_at(10).unwrap();
    apply(
        &crypto,
        &mut memory,
        &mut pages,
        Some(&writer),
        &mut journal,
        vec![],
    );
    let state = memory.staking().unwrap();
    assert_eq!(state.authority_at(10).unwrap(), old);
    assert_eq!(state.authority_at(11).unwrap(), old);
    assert_eq!(
        state.entry_record(source).unwrap().effective_height,
        Some(12)
    );
    assert!(
        state
            .authority_at(12)
            .unwrap()
            .iter()
            .any(|p| p.pool == pool && p.power > 0)
    );
    assert_eq!(state.diagnostics_for(pool).unwrap().funded_rewards, 0);
    assert!(memory.cec_roster_at(12).is_err()); // exact fixed-four B03 boundary

    // Retain the actual refused writer boundary. The valid DATA-native fifth
    // authority cannot appoint a fifth financial slot or authorize its quorum.
    let ctx = data_context(11);
    let native = data_native(&memory, 11);
    let before = writer.snapshot().unwrap().state_hash();
    let record = writer
        .prepare_checkpoint_with_native_context(ctx, &[], ctx.engine_hash.unwrap(), &native)
        .unwrap();
    assert!(writer.commit_checkpoint(11, record.input_hash).is_err());
    assert_eq!(writer.snapshot().unwrap().state_hash(), before);
    assert_eq!(writer.snapshot().unwrap().height(), 10);
    assert!(!writer.checkpoint_record(11).unwrap().unwrap().committed);
    eprintln!(
        "B02 milestone: guarded h11 activation refused at B03 fifth-financial-slot boundary; original Stage retained"
    );
    let writer_hash = before;
    drop(writer);
    let writer = DurableWriter::open_nam(config, f.ledger(&crypto)).unwrap();
    assert_eq!(writer.snapshot().unwrap().state_hash(), writer_hash);
    assert_eq!(
        writer
            .snapshot()
            .unwrap()
            .staking()
            .unwrap()
            .funded_fee_atoms(),
        7
    );
    // Offline common evaluator/pages continue only with explicit DATA inputs;
    // this is not a claim that guarded financial activation has succeeded.
    apply(&crypto, &mut memory, &mut pages, None, &mut journal, vec![]);
    apply(&crypto, &mut memory, &mut pages, None, &mut journal, vec![]);
    assert!(
        memory
            .staking()
            .unwrap()
            .current()
            .iter()
            .any(|p| p.pool == pool && p.power > 0)
    );
    assert_eq!(memory.genesis_rights_bytes(), rights);
    assert!(memory.staking().unwrap().registration(pool).unwrap() == &registration);
    let encoded = memory.staking().unwrap().encode().unwrap();
    assert_eq!(
        State::decode(
            &f.genesis,
            &f.trust.genesis,
            memory.staking().unwrap().config(),
            &encoded
        )
        .unwrap()
        .encode()
        .unwrap(),
        encoded
    );
    let head = pages.descriptor();
    drop(pages);
    let mut pages = PagedLedger::open_nam(
        &directory.join("pages"),
        &f.descriptor,
        &f.genesis_bytes,
        &f.trust,
        f.artifacts.clone(),
        &head,
    )
    .unwrap();
    let mut replay = f.ledger(&crypto);
    for (ctx, entries, native) in journal {
        let prepared = replay
            .prepare_with_native_context(&crypto, ctx, &entries, &native)
            .unwrap();
        replay.activate(&prepared).unwrap();
    }
    same(&replay, &mut pages, None);
    assert_eq!(replay.state_hash(), memory.state_hash());
    assert_eq!(memory.staking().unwrap().funded_fee_atoms(), 7);
    println!(
        "B02 genuine admin/PoP and joined fee7/change993 + owned selfbond100; writer Stage/reopen/exact retry through h10; memory/pages/codec/replay DATA snapshot H10 -> E12; guarded h11 activation REFUSED at unmapped fifth financial slot; native/B03 NOT_RUN; D02 BLOCKED"
    );
}
