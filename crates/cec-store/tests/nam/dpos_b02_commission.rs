//! B02-F1: fresh fixed-four offline writer; native coordinates are DATA.
//! Reuses genesis/administration primitives, without repeating B02 enrollment.
use super::*;
use cec_ledger::{ConsensusTime, NativeBlockInput, NativePower, staking::State};
use cec_nam::dpos::admin::{ControlAction, ControlRequest};
use rand_core::{OsRng, RngCore};
use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, path::Path};

type Journal = Vec<(BlockContext, Vec<Vec<u8>>, NativeBlockInput)>;

fn fresh_bytes(root: &Path, name: &str) -> Id {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    private_write(root, name, &bytes);
    bytes
}
fn private_write(root: &Path, name: &str, bytes: &[u8]) {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join(name))
        .unwrap()
        .write_all(bytes)
        .unwrap();
}
fn fresh_secret(root: &Path, name: &str) -> FieldBytes {
    loop {
        let mut bytes = [0; 32];
        OsRng.fill_bytes(&mut bytes);
        if let Ok(secret) = FieldBytes::new(bytes) {
            if note::owner(secret.field()).is_ok() {
                private_write(root, name, &bytes);
                return secret;
            }
        }
    }
}
fn context(height: u64) -> BlockContext {
    BlockContext {
        time: Some(ConsensusTime {
            seconds: (height * 12) as i64,
            nanos: 0,
        }),
        ..block(height)
    }
}
fn native(ledger: &Ledger, h: u64) -> NativeBlockInput {
    let powers = |height| {
        let mut powers = ledger
            .staking()
            .unwrap()
            .authority_at(height)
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
        current: powers(h),
        next: powers(h + 1),
        evidence_hash: [203; 32],
        evidence: vec![],
    }
}
fn entry(ledger: &Ledger, bytes: &[u8], keys: &[SigningKey]) -> Vec<u8> {
    let tx = Candidate::decode(bytes).unwrap().identity().unwrap();
    let roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
    assert_eq!(roster.keys().count(), 4);
    let certificate = |phase| {
        let votes = roster
            .keys()
            .enumerate()
            .filter(|(i, _)| roster.power(*i as u32) > 0)
            .map(|(i, public)| Vote {
                phase,
                tx,
                signer: i as u32,
                signature: keys
                    .iter()
                    .find(|k| k.verifying_key().to_bytes() == public)
                    .unwrap()
                    .sign(&roster.statement(&ledger.context(), phase, tx))
                    .to_bytes(),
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
fn request(ledger: &Ledger, pool: Id, sequence: u64, action: ControlAction) -> ControlRequest {
    ControlRequest {
        context: ledger
            .descriptor()
            .retirement_context(ledger.staking().unwrap()),
        nam_context: ledger.descriptor().nam_context().identity(),
        pool,
        request_id: [sequence as u8 + 210; 32],
        sequence,
        action,
    }
}
fn sign(mut candidate: Candidate, key: &SigningKey) -> Vec<u8> {
    candidate.signature = Some(
        key.sign(&candidate.authorization_message().unwrap())
            .to_bytes(),
    );
    candidate.encode().unwrap()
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
fn retain(root: &Path, name: &str, request: &ControlRequest, bytes: &[u8]) {
    private_write(root, &format!("{name}.request"), &request.encode().unwrap());
    private_write(root, &format!("{name}.candidate"), bytes);
}
fn same(f: &Fixture, memory: &Ledger, pages: &mut PagedLedger, writer: &DurableWriter) {
    assert_same(memory, pages);
    let state = memory.staking().unwrap();
    let encoded = state.encode().unwrap();
    assert_eq!(pages.staking().unwrap().encode().unwrap(), encoded);
    let stored = writer.snapshot().unwrap();
    assert_eq!(stored.state_hash(), memory.state_hash());
    assert_eq!(stored.staking().unwrap().encode().unwrap(), encoded);
    assert_eq!(
        State::decode(&f.genesis, &f.trust.genesis, state.config(), &encoded)
            .unwrap()
            .encode()
            .unwrap(),
        encoded
    );
}
fn apply(
    f: &Fixture,
    crypto: &NativeCrypto,
    root: &Path,
    memory: &mut Ledger,
    pages: &mut PagedLedger,
    writer: &DurableWriter,
    journal: &mut Journal,
    entries: Vec<Vec<u8>>,
) {
    let h = memory.height() + 1;
    let prior = memory
        .staking()
        .unwrap()
        .pool_ids()
        .into_iter()
        .map(|pool| {
            (
                pool,
                memory.staking().unwrap().diagnostics_for(pool).unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let ctx = context(h);
    let n = native(memory, h);
    // Retain the exact certified input before any durable effect.
    let mut retained = vec![];
    for e in &entries {
        put_bytes(&mut retained, e).unwrap();
    }
    private_write(root, &format!("height-{h}.entries"), &retained);
    let prepared = memory
        .prepare_with_native_context(crypto, ctx, &entries, &n)
        .unwrap();
    let paged = pages
        .prepare_with_native_context(crypto, ctx, &entries, &n)
        .unwrap();
    assert_eq!(prepared.state_hash(), paged.state_hash());
    let record = writer
        .prepare_checkpoint_with_native_context(ctx, &entries, ctx.engine_hash.unwrap(), &n)
        .unwrap();
    writer.commit_checkpoint(h, record.input_hash).unwrap();
    memory.activate(&prepared).unwrap();
    pages.activate(&paged).unwrap();
    same(f, memory, pages, writer);
    let state = memory.staking().unwrap();
    let funding = state.funding_record(h).unwrap();
    for (pool, before) in prior {
        let after = state.diagnostics_for(pool).unwrap();
        let gross =
            u128::from(funding.allocations[&pool].allocation_atoms) * u128::from(cec_nam::dpos::Q);
        let a = &funding.allocations[&pool];
        assert_eq!(
            u128::from(after.backing.get()),
            u128::from(a.quote_backing.get()) + gross - u128::from(a.commission.get())
                + u128::from(a.cost.get())
        );
        assert_eq!(
            u128::from(after.commission_reserve.get()),
            u128::from(a.reserve_before.get()) + u128::from(a.commission.get())
                - u128::from(a.cost.get())
        );
        assert_eq!(
            u128::from(after.backing.get()) + u128::from(after.commission_reserve.get()),
            u128::from(before.backing.get()) + u128::from(before.commission_reserve.get()) + gross
        );
    }
    if h == 6 {
        private_write(root, "height-6.staking", &state.encode().unwrap());
    }
    journal.push((ctx, entries, n));
}
fn refuse(
    crypto: &NativeCrypto,
    root: &Path,
    name: &str,
    memory: &Ledger,
    pages: &mut PagedLedger,
    writer: &DurableWriter,
    keys: &[SigningKey],
    bytes: &[u8],
) {
    private_write(root, &format!("{name}.candidate"), bytes);
    let framed = vec![entry(memory, bytes, keys)];
    private_write(root, &format!("{name}.entry"), &framed[0]);
    let before = memory.state_hash();
    let ctx = context(memory.height() + 1);
    let n = native(memory, ctx.height);
    assert!(
        memory
            .prepare_with_native_context(crypto, ctx, &framed, &n)
            .is_err(),
        "{name}"
    );
    assert!(
        pages
            .prepare_with_native_context(crypto, ctx, &framed, &n)
            .is_err(),
        "{name}"
    );
    assert!(
        writer
            .prepare_checkpoint_with_native_context(ctx, &framed, ctx.engine_hash.unwrap(), &n)
            .is_err(),
        "{name}"
    );
    assert_eq!(memory.state_hash(), before);
    assert_eq!(pages.state_hash(), before);
    assert_eq!(writer.snapshot().unwrap().state_hash(), before);
}
/// Integer oracle for rate/carry only; gross allocations come from the actual
/// accountant record. The test does not implement another reward allocator.
fn rewards(ledger: &Ledger, pool: Id, through: u64) {
    let state = ledger.staking().unwrap();
    let mut carry = 0u128;
    for h in 1..=through {
        let record = state.funding_record(h).unwrap();
        assert!(record.reward_atoms > 0);
        assert_eq!(record.allocations.len(), 4);
        assert_eq!(
            record
                .allocations
                .values()
                .map(|a| a.allocation_atoms)
                .sum::<u64>(),
            record.reward_atoms + record.fee_atoms
        );
        let a = &record.allocations[&pool];
        assert!(a.allocation_atoms > 0);
        let rate = if h < 7 {
            50_000
        } else if h < 12 {
            20_000
        } else {
            10_000
        };
        let terms = state.commission_terms_at(pool, h).unwrap();
        assert_eq!(terms.current, rate);
        assert_eq!(
            terms.maximum,
            if h < 7 {
                50_000
            } else if h < 12 {
                30_000
            } else {
                10_000
            }
        );
        let gross = u128::from(a.allocation_atoms) * u128::from(cec_nam::dpos::Q);
        let numerator = gross * u128::from(rate) + carry;
        assert_eq!(
            u128::from(a.commission.get()),
            numerator / 1_000_000,
            "commission h{h}"
        );
        carry = numerator % 1_000_000;
        assert_eq!(u128::from(a.rate_carry), carry, "carry h{h}");
    }
    let d = state.diagnostics_for(pool).unwrap();
    assert_eq!(u128::from(d.commission_rate_carry), carry);
    assert_eq!(
        d.operator_units.checked_add(d.delegator_units).unwrap(),
        state.pool_for(pool).unwrap().supply
    );
}

#[test]
#[ignore = "B02-F1 genuine four-slot commission, fee proof, Stage/reopen/retry; native DATA only"]
fn genuine_decrease_only_commission_fee_and_durable_replay() {
    let root = PathBuf::from(
        std::env::var_os("CEC_B02_F1_PRIVATE_DIR")
            .expect("CEC_B02_F1_PRIVATE_DIR must name a fresh retained private root"),
    );
    std::fs::DirBuilder::new().mode(0o700).create(&root)
        .expect("existing F1 state: query retained final DB/Stage first; do not create another root or candidate");
    eprintln!("B02-F1 retained private root: {}", root.display());
    let config = WriterConfig {
        database: root.join("db"),
        identity: root.join("identity"),
    };
    let identity = ProvisionedIdentity::provision(&config.identity).unwrap();
    let first = SigningKey::from_bytes(
        &std::fs::read(config.identity.join("cec-signing-key.bin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let keys = vec![
        first,
        SigningKey::from_bytes(&fresh_bytes(&root, "financial-1.seed")),
        SigningKey::from_bytes(&fresh_bytes(&root, "financial-2.seed")),
        SigningKey::from_bytes(&fresh_bytes(&root, "financial-3.seed")),
    ];
    let public: [Id; 4] = keys
        .iter()
        .map(|k| k.verifying_key().to_bytes())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let operators: [SigningKey; 4] = std::array::from_fn(|i| {
        SigningKey::from_bytes(&fresh_bytes(&root, &format!("operator-{i}.seed")))
    });
    let natives: [SigningKey; 4] = std::array::from_fn(|i| {
        SigningKey::from_bytes(&fresh_bytes(&root, &format!("native-{i}.seed")))
    });
    let finalizer = SigningKey::from_bytes(&fresh_bytes(&root, "finalizer.seed"));
    let bond_secret = fresh_secret(&root, "bond-owner.secret");
    let liquid_secret = fresh_secret(&root, "liquid-owner.secret");
    let liquid_owner = FieldBytes::from_field(note::owner(liquid_secret.field()).unwrap());
    let fresh = financial_handover::OperationalEntryFixtureKeys {
        operators: &operators,
        finalizer: &finalizer,
        bond_secret,
        network: fresh_bytes(&root, "network.id"),
    };
    let mut f = financial_handover::fixture_with_live_commission_keys(
        &public,
        Arc::new(Artifacts::derive().unwrap()),
        &natives,
        &fresh,
        liquid_owner,
    );
    let mut descriptor: serde_json::Value = serde_json::from_slice(&f.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-dpos-b02-live-registry-core-v1");
    descriptor["staking"]["local_profile_hex"] =
        json!(hex::encode(cec_ledger::staking::live_registry_profile()));
    descriptor["staking"]["trust_seconds"] = json!(cec_ledger::staking::TRUST_SECONDS);
    descriptor["staking"]["evidence_seconds"] = json!(cec_ledger::staking::EVIDENCE_SECONDS);
    descriptor["staking"]["unbonding_seconds"] = json!(cec_ledger::staking::UNBONDING_SECONDS);
    f.descriptor = cj::encode(&descriptor).unwrap();
    f.trust.descriptor = cec_ledger::descriptor_digest(&f.descriptor);
    private_write(&root, "descriptor.json", &f.descriptor);
    private_write(&root, "genesis.bin", &f.genesis_bytes);
    private_write(
        &root,
        "initialization-pins.txt",
        [
            f.trust.genesis.artifact,
            f.trust.genesis.proof,
            f.trust.genesis.policy,
            f.trust.descriptor,
        ]
        .map(hex::encode)
        .join("\n")
        .as_bytes(),
    );
    eprintln!(
        "B02-F1 milestone: fresh four-member genesis signed/proved prospectively at 5%; native DATA"
    );
    let crypto = NativeCrypto::new();
    let mut memory = f.ledger(&crypto);
    assert_eq!(memory.staking().unwrap().config().epoch_blocks(), 5);
    assert_eq!(memory.staking().unwrap().max_native_height(), 128);
    assert!(!memory.descriptor().network_admission_allowed());
    let rights = memory.genesis_rights_bytes().to_vec();
    let initial = memory.staking().unwrap().current().to_vec();
    assert_eq!(initial.len(), 4);
    let pool = gp::stable_pool_id(fresh.network, operators[0].verifying_key().to_bytes());
    let admin = &operators[0];
    let origin = memory
        .staking()
        .unwrap()
        .candidate(pool)
        .unwrap()
        .origin
        .clone();
    assert_eq!(origin.initial_commission, 50_000);
    assert_eq!(origin.maximum_commission, 50_000);
    let mut pages = PagedLedger::import_genesis(&root.join("pages"), &memory).unwrap();
    let mut writer =
        DurableWriter::create_nam(config.clone(), identity, f.ledger(&crypto)).unwrap();
    let mut journal = vec![];
    apply(
        &f,
        &crypto,
        &root,
        &mut memory,
        &mut pages,
        &writer,
        &mut journal,
        vec![],
    );

    // Exactly one independent liquid-funded commission intent at R2, H5, E7.
    let edit = request(
        &memory,
        pool,
        1,
        ControlAction::Commission {
            current: 20_000,
            maximum: 30_000,
        },
    );
    let opening = f.genesis.opening(0).unwrap();
    assert_eq!(opening.amount, 1000);
    assert!(opening.owner == liquid_owner);
    let spend = SpendWitness::new(
        opening,
        liquid_secret.field(),
        memory.tree().nam_witness(0).unwrap(),
    )
    .unwrap();
    let change = Opening::new(NATIVE, 993, liquid_owner).unwrap();
    let funded = f
        .prover
        .funded(
            memory.descriptor().nam_context(),
            Kind::DposAdmin {
                statement: edit.encode().unwrap(),
            },
            vec![spend],
            &[change.clone()],
            7,
            FieldBytes::new(memory.root()).unwrap(),
        )
        .unwrap();
    let mut tampered = funded.clone();
    let mut changed = edit.clone();
    changed.action = ControlAction::Commission {
        current: 10_000,
        maximum: 30_000,
    };
    tampered.body.kind = Kind::DposAdmin {
        statement: changed.encode().unwrap(),
    };
    refuse(
        &crypto,
        &root,
        "proof-bound-terms",
        &memory,
        &mut pages,
        &writer,
        &keys,
        &sign(tampered, admin),
    );
    refuse(
        &crypto,
        &root,
        "wrong-operator",
        &memory,
        &mut pages,
        &writer,
        &keys,
        &sign(funded.clone(), &natives[0]),
    );
    let mut wrong_context = edit.clone();
    wrong_context.context.configuration[0] ^= 1;
    refuse(
        &crypto,
        &root,
        "wrong-context",
        &memory,
        &mut pages,
        &writer,
        &keys,
        &zero(&f, &memory, &wrong_context, admin),
    );
    let mut bad_signature = Candidate::decode(&sign(funded.clone(), admin)).unwrap();
    bad_signature.signature.as_mut().unwrap()[0] ^= 1;
    refuse(
        &crypto,
        &root,
        "wrong-signature",
        &memory,
        &mut pages,
        &writer,
        &keys,
        &bad_signature.encode().unwrap(),
    );
    let paid = sign(funded, admin);
    retain(&root, "commission-R2", &edit, &paid);
    let paid_id = Candidate::decode(&paid).unwrap().identity().unwrap();
    let e = entry(&memory, &paid, &keys);
    private_write(&root, "commission-R2.entry", &e);
    let ctx = context(2);
    let n = native(&memory, 2);
    let before = memory.state_hash();
    let staged = writer
        .prepare_checkpoint_with_native_context(ctx, &[e.clone()], ctx.engine_hash.unwrap(), &n)
        .unwrap();
    assert!(!staged.committed);
    assert_eq!(writer.snapshot().unwrap().state_hash(), before);
    drop(writer);
    writer = DurableWriter::open_nam(config.clone(), f.ledger(&crypto)).unwrap();
    assert_eq!(writer.snapshot().unwrap().state_hash(), before);
    assert_eq!(
        writer
            .prepare_checkpoint_with_native_context(ctx, &[e.clone()], ctx.engine_hash.unwrap(), &n)
            .unwrap(),
        staged
    );
    apply(
        &f,
        &crypto,
        &root,
        &mut memory,
        &mut pages,
        &writer,
        &mut journal,
        vec![e.clone()],
    );
    assert!(
        writer
            .prepare_checkpoint_with_native_context(ctx, &[e], ctx.engine_hash.unwrap(), &n)
            .unwrap()
            .committed
    );
    assert_eq!(memory.staking().unwrap().funded_fee_atoms(), 7);
    assert_eq!(memory.collected_fees(), 0);
    assert_eq!(memory.spends().len(), 1);
    assert_eq!(
        memory.commitments().last().copied(),
        Some(change.commitment().unwrap().bytes())
    );
    let first_change = memory
        .staking()
        .unwrap()
        .pending_commission(pool)
        .unwrap()
        .unwrap();
    assert_eq!(first_change.request, paid_id);
    assert_eq!(first_change.terms.current, 20_000);
    assert_eq!(first_change.terms.maximum, 30_000);
    assert_eq!(
        (
            first_change.accepted_height,
            first_change.snapshot_height,
            first_change.effective_height
        ),
        (2, 5, 7)
    );
    let receipt = memory.staking().unwrap().control_receipt(paid_id).unwrap();
    assert_eq!(receipt.accepted_height, 2);
    assert_eq!(receipt.candidate, paid);
    assert_eq!(
        memory.staking().unwrap().commission_rate(pool).unwrap(),
        50_000
    );
    let row = memory.staking().unwrap().candidate(pool).unwrap();
    assert_eq!(row.accepted_commission, 20_000);
    assert_eq!(row.accepted_maximum_commission, 30_000);
    assert_eq!(row.commission_effective_height, 7);
    eprintln!(
        "B02-F1 milestone: fee7/change993 at R2; Stage/reopen/exact retry; H5/E7 promise retained"
    );

    // Pending edits cannot overwrite either an accepted decrease or its promise.
    for (name, current, maximum) in [
        ("pending-lower", 10_000, 20_000),
        ("pending-raise", 40_000, 50_000),
    ] {
        let r = request(
            &memory,
            pool,
            2,
            ControlAction::Commission { current, maximum },
        );
        refuse(
            &crypto,
            &root,
            name,
            &memory,
            &mut pages,
            &writer,
            &keys,
            &zero(&f, &memory, &r, admin),
        );
        assert_eq!(
            memory
                .staking()
                .unwrap()
                .pending_commission(pool)
                .unwrap()
                .unwrap(),
            first_change
        );
    }
    // Pause and return before H5 preserve every original slot and lower commitment.
    for (sequence, action) in [(2, ControlAction::Pause), (3, ControlAction::Return)] {
        let r = request(&memory, pool, sequence, action);
        let bytes = zero(&f, &memory, &r, admin);
        retain(&root, &format!("status-{sequence}"), &r, &bytes);
        let e = entry(&memory, &bytes, &keys);
        apply(
            &f,
            &crypto,
            &root,
            &mut memory,
            &mut pages,
            &writer,
            &mut journal,
            vec![e],
        );
        let row = memory.staking().unwrap().candidate(pool).unwrap();
        assert_eq!(row.paused, sequence == 2);
        assert_eq!(row.accepted_commission, 20_000);
        assert!(row.origin == origin);
    }
    while memory.height() < 7 {
        apply(
            &f,
            &crypto,
            &root,
            &mut memory,
            &mut pages,
            &writer,
            &mut journal,
            vec![],
        );
    }
    assert!(
        memory
            .staking()
            .unwrap()
            .pending_commission(pool)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        memory.staking().unwrap().commission_rate(pool).unwrap(),
        20_000
    );
    rewards(&memory, pool, 7);
    for (name, current, maximum) in [
        ("restore-five", 50_000, 50_000),
        ("restore-valid-pair", 25_000, 30_000),
        ("raise-maximum", 20_000, 40_000),
    ] {
        let r = request(
            &memory,
            pool,
            4,
            ControlAction::Commission { current, maximum },
        );
        refuse(
            &crypto,
            &root,
            name,
            &memory,
            &mut pages,
            &writer,
            &keys,
            &zero(&f, &memory, &r, admin),
        );
    }
    let inconsistent = request(
        &memory,
        pool,
        4,
        ControlAction::Commission {
            current: 20_000,
            maximum: 10_000,
        },
    );
    assert!(inconsistent.encode().is_err());
    let out_of_range = request(
        &memory,
        pool,
        4,
        ControlAction::Commission {
            current: 1_000_001,
            maximum: 1_000_001,
        },
    );
    assert!(out_of_range.encode().is_err());
    while memory.height() < 9 {
        apply(
            &f,
            &crypto,
            &root,
            &mut memory,
            &mut pages,
            &writer,
            &mut journal,
            vec![],
        );
    }
    let second = request(
        &memory,
        pool,
        4,
        ControlAction::Commission {
            current: 10_000,
            maximum: 10_000,
        },
    );
    let bytes = zero(&f, &memory, &second, admin);
    retain(&root, "commission-R10", &second, &bytes);
    let e = entry(&memory, &bytes, &keys);
    apply(
        &f,
        &crypto,
        &root,
        &mut memory,
        &mut pages,
        &writer,
        &mut journal,
        vec![e],
    );
    let second_change = memory
        .staking()
        .unwrap()
        .pending_commission(pool)
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            second_change.accepted_height,
            second_change.snapshot_height,
            second_change.effective_height
        ),
        (10, 10, 12)
    );
    assert_eq!(
        memory.staking().unwrap().commission_rate(pool).unwrap(),
        20_000
    );
    while memory.height() < 12 {
        apply(
            &f,
            &crypto,
            &root,
            &mut memory,
            &mut pages,
            &writer,
            &mut journal,
            vec![],
        );
    }
    assert_eq!(
        memory.staking().unwrap().commission_rate(pool).unwrap(),
        10_000
    );
    assert!(
        memory
            .staking()
            .unwrap()
            .pending_commission(pool)
            .unwrap()
            .is_none()
    );
    rewards(&memory, pool, 12);
    assert_eq!(memory.genesis_rights_bytes(), rights);
    assert!(memory.staking().unwrap().candidate(pool).unwrap().origin == origin);
    assert_eq!(
        memory
            .staking()
            .unwrap()
            .current()
            .iter()
            .map(|p| p.pool)
            .collect::<Vec<_>>(),
        initial.iter().map(|p| p.pool).collect::<Vec<_>>()
    );
    let head = pages.descriptor();
    drop(pages);
    drop(writer);
    let mut pages = PagedLedger::open_nam(
        &root.join("pages"),
        &f.descriptor,
        &f.genesis_bytes,
        &f.trust,
        f.artifacts.clone(),
        &head,
    )
    .unwrap();
    let writer = DurableWriter::open_nam(config, f.ledger(&crypto)).unwrap();
    same(&f, &memory, &mut pages, &writer);
    let stored = writer.snapshot().unwrap();
    rewards(&stored, pool, 12);
    let mut replay = f.ledger(&crypto);
    for (ctx, entries, n) in journal {
        let p = replay
            .prepare_with_native_context(&crypto, ctx, &entries, &n)
            .unwrap();
        replay.activate(&p).unwrap();
    }
    same(&f, &replay, &mut pages, &writer);
    rewards(&replay, pool, 12);
    assert_eq!(replay.state_hash(), memory.state_hash());
    assert_eq!(replay.staking().unwrap().funded_fee_atoms(), 7);
    assert_eq!(
        replay
            .staking()
            .unwrap()
            .control_receipt(paid_id)
            .unwrap()
            .accepted_height,
        2
    );
    private_write(
        &root,
        "final-staking.bin",
        &replay.staking().unwrap().encode().unwrap(),
    );
    private_write(
        &root,
        "final-state-hash.txt",
        hex::encode(replay.state_hash()).as_bytes(),
    );
    println!(
        "B02-F1 genuine four-slot commission: R2/H5/E7 and R10/H10/E12, fee7 once, Stage/reopen/exact retry, refusals, memory/pages/codec/reopen/replay PASS; native/provider/B03 NOT_RUN"
    );
}
