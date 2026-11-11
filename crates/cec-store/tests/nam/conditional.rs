//! COMPONENT DATA: genuine funded NAM proofs/certificates and guarded databases;
//! synthetic native block inputs, never a native-network qualification claim.
use super::financial_handover::{advance, certificate, config, context, limits, native, vote};
use super::*;
use cec_core::{
    conditional::{ConditionalBinding, ConditionalEntry, FeeGroup},
    handover::{Completion, Manifest},
};
use cec_store::VoteOutcome;

fn fixture(public: &[Id; 4]) -> Fixture {
    fee_profile(super::financial_handover::fixture(public))
}
fn fee_profile(mut f: Fixture) -> Fixture {
    let mut descriptor: serde_json::Value = serde_json::from_slice(&f.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-nam-s10-local-v1");
    descriptor["staking"]["local_profile_hex"] = json!(hex::encode(
        cec_core::pndr_s28_capacity::NamS10Local::identity()
    ));
    f.descriptor = cj::encode(&descriptor).unwrap();
    f.trust.descriptor = cec_ledger::descriptor_digest(&f.descriptor);
    f
}

fn spend(f: &Fixture, ledger: &Ledger, position: usize, secret: u64) -> SpendWitness {
    SpendWitness::new(
        f.genesis.opening(position).unwrap(),
        field(secret).field(),
        ledger.tree().nam_witness(position as u64).unwrap(),
    )
    .unwrap()
}
fn source(f: &Fixture, secret: u64) -> usize {
    f.genesis
        .commitments()
        .iter()
        .enumerate()
        .find_map(|(i, _)| {
            let note = f.genesis.opening(i).unwrap();
            (note.asset == NATIVE && note.owner == owner(secret)).then_some(i)
        })
        .unwrap()
}
fn pins(f: &Fixture) -> String {
    [
        f.trust.genesis.artifact,
        f.trust.genesis.proof,
        f.trust.genesis.policy,
        f.trust.descriptor,
    ]
    .into_iter()
    .map(hex::encode)
    .collect::<Vec<_>>()
    .join(",")
}
fn interruption_child() {
    let root = PathBuf::from(std::env::var("CEC_NAM_S10_STAGE_CHILD").unwrap());
    let pins = std::env::var("CEC_NAM_S10_PINS")
        .unwrap()
        .split(',')
        .map(|v| hex::decode(v).unwrap().try_into().unwrap())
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
    let ledger = Ledger::initialize_nam(
        &crypto,
        Arc::new(Artifacts::derive().unwrap()),
        &std::fs::read(root.join("descriptor.json")).unwrap(),
        &std::fs::read(root.join("genesis.bin")).unwrap(),
        &trust,
    )
    .unwrap();
    let writer = DurableWriter::open_nam_with_limits(config(&root, 0), ledger, limits()).unwrap();
    let ledger = writer.snapshot().unwrap();
    let h = ledger.height() + 1;
    let ctx = context(h);
    let n = native(&ledger, h);
    let entry = std::fs::read(root.join("group-entry.bin")).unwrap();
    writer
        .prepare_checkpoint_with_native_context(ctx, &[entry], ctx.engine_hash.unwrap(), &n)
        .unwrap();
    // Abrupt exit after the genuine atomic Stage and before activation or reply.
    // No Rust/RocksDB destructor runs; parent reopens the SAME stores.
    std::process::exit(74);
}

#[test]
#[ignore = "S10 genuine conditional proofs, four guarded writers, H01 and Stage process interruption"]
fn genuine_conditional_group_handover_stage_reopen_and_retired_funding_reuse() {
    if std::env::var_os("CEC_NAM_S10_STAGE_CHILD").is_some() {
        interruption_child();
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
    let initial = f.ledger(&crypto);
    std::fs::write(directory.0.join("descriptor.json"), &f.descriptor).unwrap();
    std::fs::write(directory.0.join("genesis.bin"), &f.genesis_bytes).unwrap();
    std::fs::write(directory.0.join("pins.txt"), pins(&f)).unwrap();
    eprintln!("S10 COMPONENT: fresh four-writer fixture constructed");
    assert!(!initial.descriptor().network_admission_allowed());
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
    let pos_t = source(&f, 11);
    let pos_c = source(&f, 77);
    let pos_l = source(&f, 88);
    let target = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            vec![spend(&f, &initial, pos_t, 11)],
            &[output(
                NATIVE,
                f.genesis.opening(pos_t).unwrap().amount - 1,
                22,
            )],
            1,
        )
        .unwrap();
    let target_id = Candidate::decode(&target).unwrap().identity().unwrap();
    let old = initial.cec_roster_at(1).unwrap();
    let votes = writers
        .iter()
        .map(|w| vote(w.reserve(&target).unwrap()))
        .collect::<Vec<_>>();
    let reserve = certificate(&initial, &old, Phase::Reserve, &votes);
    let reserve_bytes = reserve.encode().unwrap();
    std::fs::write(directory.0.join("target.bin"), &target).unwrap();
    std::fs::write(directory.0.join("target-reserve.bin"), &reserve_bytes).unwrap();
    let exclusion = cec_nam::fees::exclusion_evidence_id(
        f.genesis.context().identity(),
        target_id,
        &reserve_bytes,
    )
    .unwrap();
    let make = |position, secret, fee, slot| {
        let bytes = f
            .prover
            .build(
                f.genesis.context(),
                TransferKind::Contribution {
                    target: target_id,
                    exclusion,
                },
                vec![spend(&f, &initial, position, secret)],
                &[output(
                    NATIVE,
                    f.genesis.opening(position).unwrap().amount - fee,
                    secret,
                )],
                fee,
            )
            .unwrap();
        let id = Candidate::decode(&bytes).unwrap().identity().unwrap();
        let binding = ConditionalBinding {
            context: f.genesis.context().identity(),
            target: target_id,
            contribution: id,
            exclusion,
            slot,
        };
        let pending = writers
            .iter()
            .map(|w| {
                match w
                    .conditional_publish(&target, &bytes, &reserve_bytes, binding)
                    .unwrap()
                {
                    VoteOutcome::Vote(v) => v,
                    _ => panic!("conditional vote missing"),
                }
            })
            .collect::<Vec<_>>();
        let votes = pending.iter().map(|v| v.vote.clone()).collect::<Vec<_>>();
        let cert = certificate(&initial, &old, Phase::ConditionalPublish, &votes);
        std::fs::write(directory.0.join(format!("contribution-{slot}.bin")), &bytes).unwrap();
        std::fs::write(
            directory.0.join(format!("binding-{slot}.bin")),
            binding.encode().unwrap(),
        )
        .unwrap();
        std::fs::write(
            directory.0.join(format!("conditional-{slot}.bin")),
            cert.encode().unwrap(),
        )
        .unwrap();
        (bytes, binding, cert, pending)
    };
    let (addition, binding, conditional, original_votes) = make(pos_c, 77, 9, 0);
    let (late, late_binding, late_certificate, late_votes) = make(pos_l, 88, 5, 1);
    eprintln!("S10 COMPONENT: original target/C/L proofs and conditional votes retained");
    let original = writers[0]
        .conditional_publish(&target, &addition, &reserve_bytes, binding)
        .unwrap();
    assert_eq!(original, VoteOutcome::Vote(original_votes[0].clone()));
    assert!(writers[0].reserve(&addition).is_err());
    assert!(writers[0].publish(&addition, &reserve_bytes).is_err());
    let mut wrong = binding;
    wrong.slot = 1;
    assert!(
        writers[0]
            .conditional_publish(&target, &addition, &reserve_bytes, wrong)
            .is_err()
    );
    let c_nf = Candidate::decode(&addition).unwrap().body.nullifiers[0].bytes();
    let l_nf = Candidate::decode(&late).unwrap().body.nullifiers[0].bytes();
    assert!(!initial.spends().contains_key(&c_nf));
    assert!(!initial.spends().contains_key(&l_nf));
    // Ordinary own-database reopen retains exact pending signatures and locks.
    drop(writers.remove(0));
    writers.insert(
        0,
        DurableWriter::open_nam_with_limits(config(&directory.0, 0), f.ledger(&crypto), limits())
            .unwrap(),
    );
    assert_eq!(
        writers[0]
            .conditional_publish(&target, &addition, &reserve_bytes, binding)
            .unwrap(),
        original
    );
    // The maintained deterministic epoch snapshot changes authority even when
    // powers are unchanged. No new stake claim or membership action is created.
    while writers[0].snapshot().unwrap().height() < 241 {
        advance(&writers, &[]);
    }
    let before = writers[0].snapshot().unwrap();
    let current = before.cec_roster_at(before.height() + 1).unwrap();
    assert_ne!(old.authority_tag(), current.authority_tag());
    eprintln!("S10 COMPONENT: supported unchanged-power epoch transition reached");
    let transition = writers[0].handover_transition().unwrap();
    let reports = writers
        .iter()
        .map(|w| w.seal_financial(&transition).unwrap())
        .collect::<Vec<_>>();
    for report in &reports {
        assert!(report.projection.conditional.contains(&binding));
        assert!(report.projection.conditional.contains(&late_binding));
        assert!(report.projection.facts.iter().any(|p| p.tx == target_id));
    }
    let manifest = Manifest::new(reports, &old, &current).unwrap();
    let acks = writers
        .iter()
        .map(|w| w.install_financial(&manifest).unwrap())
        .collect::<Vec<_>>();
    drop(writers.remove(0));
    writers.insert(
        0,
        DurableWriter::open_nam_with_limits(config(&directory.0, 0), f.ledger(&crypto), limits())
            .unwrap(),
    );
    assert!(!writers[0].financial_handover_status().unwrap().ready);
    // The admission reader sees the exact carried H01 target and its bounded
    // conditional slots after install/reopen, without acquiring signing rights.
    writers[0]
        .with_admission_view(
            &[cec_store::WriterAdmissionCandidate {
                tx: target_id,
                payment: &target,
            }],
            |view| {
                assert!(!view.financial_ready);
                let entry = &view.entries[&target_id];
                assert_eq!(entry.class, cec_store::WriterAdmissionClass::Duty);
                assert!(!entry.terminal);
                assert!(entry.conditional.contains(&binding));
                assert!(entry.conditional.contains(&late_binding));
            },
        )
        .unwrap();
    let completion = Completion { manifest, acks };
    for w in &writers {
        w.release_financial(&completion).unwrap();
    }
    let resumed = writers[0]
        .continue_conditional_publish(&target, &addition, &reserve_bytes, binding)
        .unwrap();
    assert_eq!(vote(resumed).tx, binding.statement_id().unwrap());
    assert!(
        writers[0]
            .validate_vote_emission(&original_votes[0])
            .is_err()
    );
    let group = FeeGroup {
        target: target.clone(),
        reserve: reserve_bytes.clone(),
        publish: None,
        additions: vec![ConditionalEntry {
            payment: addition.clone(),
            binding,
            certificate: conditional.encode().unwrap(),
        }],
    };
    let group_bytes = group.encode().unwrap();
    let mut framed = vec![];
    put_bytes(&mut framed, &group_bytes).unwrap();
    assert!(initial.verify_payment(&crypto, &addition).is_err());
    assert!(
        initial
            .verify_payment_admission(&crypto, &addition)
            .is_err()
    );
    assert!(
        initial
            .validate_retained_payment(&crypto, &addition)
            .is_err()
    );
    // Historical contribution DATA must not gain ordinary receipt/checkpoint
    // authority, even when paired with genuine conditional evidence.
    let mut ordinary = Vec::new();
    put_bytes(&mut ordinary, &addition).unwrap();
    put_bytes(&mut ordinary, &reserve_bytes).unwrap();
    put_bytes(&mut ordinary, &conditional.encode().unwrap()).unwrap();
    let mut orphan = Vec::new();
    put_bytes(&mut orphan, &ordinary).unwrap();
    assert!(initial.validate_entry(&crypto, &orphan).is_err());
    // Reuse this fixture's real proofs/certificates with a fresh public paged
    // prestate. Engine inputs are synthetic component data, not native replay.
    let mut pages =
        PagedLedger::import_genesis(&directory.0.join("row-boundary"), &initial).unwrap();
    let before = pages.public_root_descriptor().unwrap();
    let row_context = context(1);
    let row_native = native(&initial, 1);
    assert!(
        pages
            .prepare_with_native_context(&crypto, row_context, &[orphan], &row_native)
            .is_err()
    );
    assert_eq!(pages.public_root_descriptor().unwrap(), before);
    let rows = pages
        .prepare_with_native_context(&crypto, row_context, &[framed.clone()], &row_native)
        .unwrap();
    pages.activate(&rows).unwrap();
    let settled_summary = pages.public_root_descriptor().unwrap();
    assert!(pages.audit_public_storage(0).is_err());
    assert_eq!(pages.public_root_descriptor().unwrap(), settled_summary);
    pages.audit_public_storage(10_000).unwrap();
    let t = pages.payment(0).unwrap();
    let mut c = pages.payment(1).unwrap();
    assert_eq!(t.payment, target);
    assert_eq!(c.payment, addition);
    assert_eq!(t.checked_identity(initial.descriptor()).unwrap(), target_id);
    assert_eq!(
        c.checked_identity(initial.descriptor()).unwrap(),
        binding.contribution
    );
    assert_eq!(t.output_positions.len(), 1);
    assert_eq!(c.output_positions.len(), 1);
    c.tx[0] ^= 1;
    assert!(c.checked_identity(initial.descriptor()).is_err());
    let mut foreign = Candidate::decode(&addition).unwrap();
    foreign.body.context.genesis[0] ^= 1;
    c.payment = foreign.encode().unwrap();
    c.tx = foreign.identity().unwrap();
    assert!(c.checked_identity(initial.descriptor()).is_err());
    for w in &writers {
        w.learn_fee_group(&group_bytes).unwrap();
    }
    assert_eq!(
        writers[0].artifact("fee_group", &target_id).unwrap(),
        Some(group_bytes.clone())
    );
    eprintln!("S10 COMPONENT: conditional H01 seal/install/reopen/release completed");
    let pre_stage = writers[0].snapshot().unwrap();
    std::fs::write(directory.0.join("descriptor.json"), &f.descriptor).unwrap();
    std::fs::write(directory.0.join("genesis.bin"), &f.genesis_bytes).unwrap();
    std::fs::write(directory.0.join("group-entry.bin"), &framed).unwrap();
    drop(writers.remove(0));
    let status=std::process::Command::new(std::env::current_exe().unwrap()).arg("conditional::genuine_conditional_group_handover_stage_reopen_and_retired_funding_reuse").arg("--exact").arg("--ignored").arg("--nocapture").env("CEC_NAM_S10_STAGE_CHILD",&directory.0).env("CEC_NAM_S10_PINS",pins(&f)).status().unwrap();
    assert_eq!(status.code(), Some(74));
    writers.insert(
        0,
        DurableWriter::open_nam_with_limits(config(&directory.0, 0), f.ledger(&crypto), limits())
            .unwrap(),
    );
    assert_eq!(
        writers[0].snapshot().unwrap().state_hash(),
        pre_stage.state_hash()
    );
    assert!(!writers[0].snapshot().unwrap().spends().contains_key(&c_nf));
    assert!(!writers[0].snapshot().unwrap().spends().contains_key(&l_nf));
    let h = pre_stage.height() + 1;
    let ctx = context(h);
    let n = native(&pre_stage, h);
    let mut expected = None;
    for w in &writers {
        let stage = w
            .prepare_checkpoint_with_native_context(
                ctx,
                &[framed.clone()],
                ctx.engine_hash.unwrap(),
                &n,
            )
            .unwrap();
        let again = w
            .prepare_checkpoint_with_native_context(
                ctx,
                &[framed.clone()],
                ctx.engine_hash.unwrap(),
                &n,
            )
            .unwrap();
        assert_eq!(stage.input_hash, again.input_hash);
        w.commit_checkpoint(h, stage.input_hash).unwrap();
        w.commit_checkpoint(h, stage.input_hash).unwrap();
        let ledger = w.snapshot().unwrap();
        if let Some(hash) = expected {
            assert_eq!(ledger.state_hash(), hash);
        } else {
            expected = Some(ledger.state_hash());
        }
        assert_eq!(ledger.collected_fees(), 0);
        assert_eq!(ledger.tree_size(), initial.tree_size() + 2);
        assert!(ledger.spends().contains_key(&c_nf));
        assert!(!ledger.spends().contains_key(&l_nf));
        // A valid group has populated the committed-payment cache. Ordinary
        // verification must still refuse its contribution before consulting it.
        assert!(ledger.verify_payment(&crypto, &addition).is_err());
        assert!(ledger.verify_payment_admission(&crypto, &addition).is_err());
        assert!(
            ledger
                .validate_retained_payment(&crypto, &addition)
                .is_err()
        );
        let funding = ledger.staking().unwrap().funding_record(h).unwrap();
        assert_eq!(funding.fee_atoms, 10);
        assert_eq!(
            funding
                .allocations
                .values()
                .map(|p| p.allocation_atoms)
                .sum::<u64>(),
            funding.reward_atoms + 10
        );
        assert!(
            w.conditional_publish(&target, &late, &reserve_bytes, late_binding)
                .is_err()
        );
        assert!(
            w.validate_vote_emission(&late_votes[w.signer_index().unwrap() as usize])
                .is_err()
        );
    }
    eprintln!("S10 COMPONENT: interrupted Stage/reopen/exact commit and fee10 pool join completed");
    let settled = writers[0].snapshot().unwrap();
    let reuse = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            vec![spend(&f, &settled, pos_l, 88)],
            &[
                output(NATIVE, 10, 22),
                output(NATIVE, f.genesis.opening(pos_l).unwrap().amount - 10, 88),
            ],
            0,
        )
        .unwrap();
    assert_eq!(
        Candidate::decode(&reuse).unwrap().body.nullifiers[0].bytes(),
        l_nf
    );
    let roster = settled.cec_roster_at(settled.height() + 1).unwrap();
    let rc = certificate(
        &settled,
        &roster,
        Phase::Reserve,
        &writers
            .iter()
            .map(|w| vote(w.reserve(&reuse).unwrap()))
            .collect::<Vec<_>>(),
    );
    let pc = certificate(
        &settled,
        &roster,
        Phase::Publish,
        &writers
            .iter()
            .map(|w| vote(w.publish(&reuse, &rc.encode().unwrap()).unwrap()))
            .collect::<Vec<_>>(),
    );
    let raw = Receipt::encode_selected(&reuse, &rc, &pc, ReceiptProfile::Nam).unwrap();
    let mut reuse_entry = vec![];
    put_bytes(&mut reuse_entry, &raw).unwrap();
    advance(&writers, &[reuse_entry]);
    let mut late_group = group;
    late_group.additions = vec![ConditionalEntry {
        payment: late,
        binding: late_binding,
        certificate: late_certificate.encode().unwrap(),
    }];
    for (i, w) in writers.iter().enumerate() {
        let state = w.snapshot().unwrap();
        assert!(state.spends().contains_key(&l_nf));
        assert_eq!(state.tree_size(), initial.tree_size() + 4);
        assert!(w.learn_fee_group(&late_group.encode().unwrap()).is_err());
        let hash = state.state_hash();
        assert!(
            w.conditional_publish(&target, &addition, &reserve_bytes, binding)
                .is_err()
        );
        assert_eq!(w.snapshot().unwrap().state_hash(), hash);
        drop(
            DurableWriter::open_nam_with_limits(
                config(&directory.0, i),
                f.ledger(&crypto),
                limits(),
            )
            .err()
            .expect("live identity must remain locked"),
        );
    }
}

/// Separate selector fixture: three genuine proofs and durable quorum evidence,
/// no H01/Stage or owner journey is repeated merely to obtain candidates.
#[test]
#[ignore = "S10 three-proof public candidate fixture for actual ABCI selector callbacks"]
fn genuine_public_selector_fixture() {
    export_public_selector_fixture(false);
}

#[test]
#[ignore = "S10 four-proof public selector fixture with a genuine low-rate addition"]
fn genuine_public_selector_fixture_with_low_rate_addition() {
    export_public_selector_fixture(true);
}

fn export_public_selector_fixture(include_low_rate: bool) {
    let export = PathBuf::from(
        std::env::var_os("CEC_NAM_S10_PUBLIC_FIXTURE_ROOT")
            .expect("explicit owned public-fixture destination"),
    );
    if include_low_rate {
        std::fs::create_dir_all(export.parent().unwrap()).unwrap();
        // A new independently signed experiment never overwrites a preceding
        // successful or failed fixture, nor reconstructs its signing history.
        std::fs::create_dir(&export).unwrap();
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
    // Primary's measured development policy, selected before this fixture's
    // genesis, signing authority or monetary candidates exist.
    let policy = ResourcePolicy {
        weights: ResourceUsage {
            public_bytes: 1,
            decode_items: 63,
            monetary_proofs: 884499,
            auth_signatures: 812,
            state_queries: 1349,
            nullifier_writes: 84929,
            output_appends: 134442,
        },
        max_public_bytes: 131072,
        max_work: 40000000,
    };
    let f = fee_profile(super::financial_handover::fee_fixture(&public, policy));
    let crypto = NativeCrypto::new();
    let initial = f.ledger(&crypto);
    std::fs::write(directory.0.join("descriptor.json"), &f.descriptor).unwrap();
    std::fs::write(directory.0.join("genesis.bin"), &f.genesis_bytes).unwrap();
    std::fs::write(directory.0.join("pins.txt"), pins(&f)).unwrap();
    let writers = identities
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
    let target = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            vec![spend(&f, &initial, source(&f, 11), 11)],
            &[output(NATIVE, 999, 22)],
            1,
        )
        .unwrap();
    let u = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            vec![spend(&f, &initial, source(&f, 99), 99)],
            &[output(NATIVE, 10, 11), output(NATIVE, 18, 99)],
            2,
        )
        .unwrap();
    let roster = initial.cec_roster_at(1).unwrap();
    let rc = |bytes: &[u8]| {
        certificate(
            &initial,
            &roster,
            Phase::Reserve,
            &writers
                .iter()
                .map(|w| vote(w.reserve(bytes).unwrap()))
                .collect::<Vec<_>>(),
        )
    };
    let reserve = rc(&target).encode().unwrap();
    let u_reserve = rc(&u).encode().unwrap();
    let target_id = Candidate::decode(&target).unwrap().identity().unwrap();
    let exclusion =
        cec_nam::fees::exclusion_evidence_id(f.genesis.context().identity(), target_id, &reserve)
            .unwrap();
    let position = source(&f, 77);
    let addition = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Contribution {
                target: target_id,
                exclusion,
            },
            vec![spend(&f, &initial, position, 77)],
            &[output(
                NATIVE,
                f.genesis.opening(position).unwrap().amount - 9,
                77,
            )],
            9,
        )
        .unwrap();
    let binding = ConditionalBinding {
        context: f.genesis.context().identity(),
        target: target_id,
        contribution: Candidate::decode(&addition).unwrap().identity().unwrap(),
        exclusion,
        slot: 0,
    };
    let cert = certificate(
        &initial,
        &roster,
        Phase::ConditionalPublish,
        &writers
            .iter()
            .map(|w| {
                vote(
                    w.conditional_publish(&target, &addition, &reserve, binding)
                        .unwrap(),
                )
            })
            .collect::<Vec<_>>(),
    )
    .encode()
    .unwrap();
    let group = FeeGroup {
        target: target.clone(),
        reserve: reserve.clone(),
        publish: None,
        additions: vec![ConditionalEntry {
            payment: addition,
            binding,
            certificate: cert,
        }],
    };
    let low_group = if include_low_rate {
        let u_id = Candidate::decode(&u).unwrap().identity().unwrap();
        let exclusion =
            cec_nam::fees::exclusion_evidence_id(f.genesis.context().identity(), u_id, &u_reserve)
                .unwrap();
        let position = source(&f, 88);
        let payment = f
            .prover
            .build(
                f.genesis.context(),
                TransferKind::Contribution {
                    target: u_id,
                    exclusion,
                },
                vec![spend(&f, &initial, position, 88)],
                &[output(
                    NATIVE,
                    f.genesis.opening(position).unwrap().amount - 1,
                    88,
                )],
                1,
            )
            .unwrap();
        let binding = ConditionalBinding {
            context: f.genesis.context().identity(),
            target: u_id,
            contribution: Candidate::decode(&payment).unwrap().identity().unwrap(),
            exclusion,
            slot: 0,
        };
        let cert = certificate(
            &initial,
            &roster,
            Phase::ConditionalPublish,
            &writers
                .iter()
                .map(|w| {
                    vote(
                        w.conditional_publish(&u, &payment, &u_reserve, binding)
                            .unwrap(),
                    )
                })
                .collect::<Vec<_>>(),
        )
        .encode()
        .unwrap();
        Some(FeeGroup {
            target: u.clone(),
            reserve: u_reserve.clone(),
            publish: None,
            additions: vec![ConditionalEntry {
                payment,
                binding,
                certificate: cert,
            }],
        })
    } else {
        None
    };
    std::fs::create_dir_all(&export).unwrap();
    std::fs::write(export.join("descriptor.json"), &f.descriptor).unwrap();
    std::fs::write(export.join("genesis.bin"), &f.genesis_bytes).unwrap();
    std::fs::write(export.join("pins.txt"), pins(&f)).unwrap();
    std::fs::write(export.join("trust.json"),serde_json::to_vec_pretty(&json!({"artifact":hex::encode(f.trust.genesis.artifact),"proof":hex::encode(f.trust.genesis.proof),"policy":hex::encode(f.trust.genesis.policy),"descriptor":hex::encode(f.trust.descriptor)})).unwrap()).unwrap();
    let mut groups = vec![
        (
            "target-only-entry.bin",
            FeeGroup {
                target,
                reserve,
                publish: None,
                additions: vec![],
            },
        ),
        ("group-entry.bin", group),
        (
            "u-only-entry.bin",
            FeeGroup {
                target: u,
                reserve: u_reserve,
                publish: None,
                additions: vec![],
            },
        ),
    ];
    if let Some(low_group) = low_group {
        groups.push(("low-group-entry.bin", low_group));
    }
    for (name, g) in groups {
        let mut framed = vec![];
        put_bytes(&mut framed, &g.encode().unwrap()).unwrap();
        initial
            .validate_checkpoint_entry_with_context(&crypto, initial.block_context(), &framed)
            .unwrap();
        if include_low_rate {
            // Real quorum data retained by every actual writer must remain
            // unqueued until the owner explicitly submits the exact group.
            let raw = g.encode().unwrap();
            for writer in &writers {
                writer.learn_fee_group(&raw).unwrap();
            }
            for writer in &writers {
                assert!(
                    writer
                        .pending_checkpoint_entries(None, 64)
                        .unwrap()
                        .entries
                        .is_empty()
                );
            }
        }
        std::fs::write(export.join(name), framed).unwrap();
    }
    eprintln!(
        "S10 COMPONENT: {} genuine candidate proofs/certificates exported; no private openings or keys",
        if include_low_rate { 4 } else { 3 }
    );
    if include_low_rate {
        eprintln!(
            "S10 COMPONENT: retaining original private writer state at {}",
            directory.0.display()
        );
        std::fs::write(
            export
                .parent()
                .unwrap()
                .join("selector-fixture-02-private-location.txt"),
            directory.0.as_os_str().as_encoded_bytes(),
        )
        .unwrap();
        std::mem::forget(directory);
    }
}

#[test]
#[ignore = "S06 D2 genuine NAM funding and SelfBond exit proofs over independent guarded stores"]
fn genuine_subset_removal_carries_conditional_funding_and_reopens_sparse_targets() {
    use cec_nam::dpos::{Action, Artifacts as ClaimArtifacts, Witness};
    let directory = Directory::new();
    let identities = (0..4)
        .map(|i| ProvisionedIdentity::provision(&config(&directory.0, i).identity).unwrap())
        .collect::<Vec<_>>();
    let public = identities
        .iter()
        .map(ProvisionedIdentity::public_key)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    // Select S06 explicitly: NAM S10 intentionally has no operator exit right.
    // This component fixture's original prospective clock remains 5:6:7 seconds;
    // no native network startup or existing profile permission is widened.
    let mut f = fixture(&public);
    let mut descriptor: serde_json::Value = serde_json::from_slice(&f.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-dpos-s06-local-v3");
    descriptor["staking"]["local_profile_hex"] = json!(hex::encode(
        cec_core::pndr_s28_capacity::DposS06Local::identity()
    ));
    f.descriptor = cj::encode(&descriptor).unwrap();
    f.trust.descriptor = cec_ledger::descriptor_digest(&f.descriptor);
    let crypto = NativeCrypto::new();
    let initial = f.ledger(&crypto);
    let old = initial.cec_roster_at(1).unwrap();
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
    let position = source(&f, 11);
    let target = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            vec![spend(&f, &initial, position, 11)],
            &[output(
                NATIVE,
                f.genesis.opening(position).unwrap().amount - 1,
                22,
            )],
            1,
        )
        .unwrap();
    let target_id = Candidate::decode(&target).unwrap().identity().unwrap();
    let original_reserves = writers
        .iter()
        .map(|w| vote(w.reserve(&target).unwrap()))
        .collect::<Vec<_>>();
    let reserve = certificate(&initial, &old, Phase::Reserve, &original_reserves);
    let reserve_bytes = reserve.encode().unwrap();
    let exclusion = cec_nam::fees::exclusion_evidence_id(
        f.genesis.context().identity(),
        target_id,
        &reserve_bytes,
    )
    .unwrap();
    let position = source(&f, 77);
    let contribution = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Contribution {
                target: target_id,
                exclusion,
            },
            vec![spend(&f, &initial, position, 77)],
            &[output(
                NATIVE,
                f.genesis.opening(position).unwrap().amount - 9,
                77,
            )],
            9,
        )
        .unwrap();
    let contribution_id = Candidate::decode(&contribution)
        .unwrap()
        .identity()
        .unwrap();
    let binding = ConditionalBinding {
        context: f.genesis.context().identity(),
        target: target_id,
        contribution: contribution_id,
        exclusion,
        slot: 0,
    };
    let original_conditional = writers
        .iter()
        .map(|w| {
            vote(
                w.conditional_publish(&target, &contribution, &reserve_bytes, binding)
                    .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let old_conditional = certificate(
        &initial,
        &old,
        Phase::ConditionalPublish,
        &original_conditional,
    );

    // Genuine owner proofs remove one original middle slot. The financial owner,
    // operator admin key and consensus key remain distinct in this fixture.
    let removed = 1usize;
    let pool = initial
        .staking()
        .unwrap()
        .authority_snapshot(1)
        .unwrap()
        .powers
        .iter()
        .find(|p| p.consensus == initial.descriptor().members()[removed].comet_public_key)
        .unwrap()
        .pool;
    let entitlement = f
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.role == gp::Role::SelfBond && e.pool == pool)
        .unwrap()
        .clone();
    let artifacts = ClaimArtifacts::derive().unwrap();
    let ledger = writers[0].snapshot().unwrap();
    let staking = ledger.staking().unwrap();
    let adoption = Witness::adoption(
        staking.binding(),
        staking.checkpoint(),
        entitlement.identity,
        field(88).field(),
        staking.initial_metadata(entitlement.identity).unwrap(),
        ledger.descriptor().nam_context().identity(),
        FieldBytes::new(ledger.root()).unwrap(),
    )
    .unwrap();
    let retained = adoption.output_claims()[0].clone();
    let certify = |bytes: &[u8]| {
        let ledger = writers[0].snapshot().unwrap();
        let roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
        let votes = writers
            .iter()
            .map(|w| vote(w.reserve(bytes).unwrap()))
            .collect::<Vec<_>>();
        let rc = certificate(&ledger, &roster, Phase::Reserve, &votes);
        let votes = writers
            .iter()
            .map(|w| vote(w.publish(bytes, &rc.encode().unwrap()).unwrap()))
            .collect::<Vec<_>>();
        let pc = certificate(&ledger, &roster, Phase::Publish, &votes);
        let receipt = Receipt::encode_selected(bytes, &rc, &pc, ReceiptProfile::Nam).unwrap();
        let mut framed = vec![];
        put_bytes(&mut framed, &receipt).unwrap();
        framed
    };
    let adoption_bytes = f
        .prover
        .fund_claim(f.genesis.context(), &artifacts, &adoption, vec![], &[], 0)
        .unwrap()
        .encode()
        .unwrap();
    let adoption_entry = certify(&adoption_bytes);
    advance(&writers, &[adoption_entry]);
    let ledger = writers[0].snapshot().unwrap();
    let staking = ledger.staking().unwrap();
    let request = retained
        .nullifier(
            staking.binding(),
            ClaimArtifacts::profile(),
            field(88).field(),
        )
        .unwrap()
        .bytes();
    let requested = staking
        .requested_metadata(&retained.metadata, retained.metadata.units, request)
        .unwrap();
    let tree = cec_nam::proof::NoteTree::new(staking.commitments()).unwrap();
    let commitment = retained
        .commitment(staking.binding(), ClaimArtifacts::profile())
        .unwrap();
    let position = staking
        .commitments()
        .iter()
        .position(|cm| *cm == commitment)
        .unwrap();
    let exit = Witness::continuation(
        staking.binding(),
        staking.checkpoint(),
        tree.root(),
        &[retained],
        vec![tree.membership(position as u32).unwrap()],
        field(88).field(),
        requested,
        Action::RequestExit,
        None,
        ledger.descriptor().nam_context().identity(),
        FieldBytes::new(ledger.root()).unwrap(),
    )
    .unwrap();
    let exit_bytes = f
        .prover
        .fund_claim(f.genesis.context(), &artifacts, &exit, vec![], &[], 0)
        .unwrap()
        .encode()
        .unwrap();
    let exit_entry = certify(&exit_bytes);
    advance(&writers, &[exit_entry]);
    // A genuinely certified claim remains deliberately unpublished. Only one
    // old caller initially retains the complete RC; every signer still owns
    // its original private reserve history, without reconstructing another's.
    let held_ledger = writers[0].snapshot().unwrap();
    let held_staking = held_ledger.staking().unwrap();
    let held_entitlement = f
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.role == gp::Role::Delegation)
        .unwrap();
    let held = Witness::adoption(
        held_staking.binding(),
        held_staking.checkpoint(),
        held_entitlement.identity,
        field(77).field(),
        held_staking
            .initial_metadata(held_entitlement.identity)
            .unwrap(),
        held_ledger.descriptor().nam_context().identity(),
        FieldBytes::new(held_ledger.root()).unwrap(),
    )
    .unwrap();
    let held_bytes = f
        .prover
        .fund_claim(f.genesis.context(), &artifacts, &held, vec![], &[], 0)
        .unwrap()
        .encode()
        .unwrap();
    let held_id = Candidate::decode(&held_bytes).unwrap().identity().unwrap();
    let held_votes = writers
        .iter()
        .map(|w| vote(w.reserve(&held_bytes).unwrap()))
        .collect::<Vec<_>>();
    let held_rc = certificate(&held_ledger, &old, Phase::Reserve, &held_votes)
        .encode()
        .unwrap();
    let before_learning = writers[0].status().unwrap();
    let pending_before = writers[0].pending_votes().unwrap();
    let mut forged = held_rc.clone();
    *forged.last_mut().unwrap() ^= 1;
    let mut wrong_context = Candidate::decode(&target).unwrap();
    wrong_context.body.context.policy[0] ^= 1;
    for (payment, rc) in [
        (held_bytes.clone(), forged),
        (held_bytes.clone(), reserve_bytes.clone()),
        (held_bytes.clone(), old_conditional.encode().unwrap()),
        (target.clone(), held_rc.clone()),
        (wrong_context.encode().unwrap(), held_rc.clone()),
    ] {
        assert!(writers[0].learn_reservation(&payment, &rc).is_err());
    }
    assert_eq!(
        writers[0].status().unwrap().durable_sequence,
        before_learning.durable_sequence
    );
    writers[0].learn_reservation(&held_bytes, &held_rc).unwrap();
    assert_eq!(
        writers[0].status().unwrap().reserve_count,
        before_learning.reserve_count
    );
    assert_eq!(writers[0].pending_votes().unwrap(), pending_before);
    let learned_sequence = writers[0].status().unwrap().durable_sequence;
    writers[0].learn_reservation(&held_bytes, &held_rc).unwrap();
    assert_eq!(
        writers[0].status().unwrap().durable_sequence,
        learned_sequence
    );
    assert!(
        writers[0]
            .artifacts(ArtifactKind::ReservationCertificate, held_id, 8)
            .unwrap()
            .contains(&held_rc)
    );
    for writer in &writers[1..] {
        assert!(
            writer
                .artifacts(ArtifactKind::ReservationCertificate, held_id, 8)
                .unwrap()
                .is_empty()
        );
    }
    drop(writers.remove(0));
    writers.insert(
        0,
        DurableWriter::open_nam_with_limits(config(&directory.0, 0), f.ledger(&crypto), limits())
            .unwrap(),
    );
    assert_eq!(
        writers[0].status().unwrap().reserve_count,
        before_learning.reserve_count
    );
    assert_eq!(writers[0].pending_votes().unwrap(), pending_before);
    assert_eq!(
        vote(writers[0].reserve(&held_bytes).unwrap()),
        held_votes[0]
    );
    // Commit an unrelated genuine claim after A's RC was learned. This changes
    // the staking execution checkpoint, while A's certificate remains public
    // safety knowledge that every target must import before acknowledging.
    let unrelated_ledger = writers[0].snapshot().unwrap();
    let unrelated_staking = unrelated_ledger.staking().unwrap();
    let other = f
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.role == gp::Role::Delegation && e.identity != held_entitlement.identity)
        .unwrap();
    let unrelated = Witness::adoption(
        unrelated_staking.binding(),
        unrelated_staking.checkpoint(),
        other.identity,
        field(77).field(),
        unrelated_staking.initial_metadata(other.identity).unwrap(),
        unrelated_ledger.descriptor().nam_context().identity(),
        FieldBytes::new(unrelated_ledger.root()).unwrap(),
    )
    .unwrap();
    let unrelated = f
        .prover
        .fund_claim(f.genesis.context(), &artifacts, &unrelated, vec![], &[], 0)
        .unwrap()
        .encode()
        .unwrap();
    let votes = writers
        .iter()
        .map(|w| vote(w.reserve(&unrelated).unwrap()))
        .collect::<Vec<_>>();
    let rc = certificate(&unrelated_ledger, &old, Phase::Reserve, &votes);
    let votes = writers
        .iter()
        .map(|w| vote(w.publish(&unrelated, &rc.encode().unwrap()).unwrap()))
        .collect::<Vec<_>>();
    let pc = certificate(&unrelated_ledger, &old, Phase::Publish, &votes);
    let mut unrelated_entry = vec![];
    put_bytes(
        &mut unrelated_entry,
        &Receipt::encode_selected(&unrelated, &rc, &pc, ReceiptProfile::Nam).unwrap(),
    )
    .unwrap();
    advance(&writers, &[unrelated_entry]);
    assert!(
        writers[0]
            .snapshot()
            .unwrap()
            .staking()
            .unwrap()
            .check(&held.statement)
            .is_err()
    );
    let after_unrelated = writers[0].status().unwrap().durable_sequence;
    writers[0].learn_reservation(&held_bytes, &held_rc).unwrap();
    assert_eq!(
        writers[0].status().unwrap().durable_sequence,
        after_unrelated
    );
    while writers[0].snapshot().unwrap().height() < 241 {
        advance(&writers, &[]);
    }
    let ledger = writers[0].snapshot().unwrap();
    let current = ledger.cec_roster_at(ledger.height() + 1).unwrap();
    assert_eq!(current.len(), 4);
    assert_eq!(current.power(removed as u32), 0);
    assert_eq!(
        (0..4).filter(|i| current.power(*i) > 0).collect::<Vec<_>>(),
        [0, 2, 3]
    );
    let transition = writers[0].handover_transition().unwrap();
    assert_eq!(
        transition.target.active_signers().collect::<Vec<_>>(),
        [0, 2, 3]
    );
    let reports = writers
        .iter()
        .map(|w| w.seal_financial(&transition).unwrap())
        .collect::<Vec<_>>();
    assert!(Manifest::new(reports[..3].to_vec(), &old, &current).is_err());
    let manifest = Manifest::new(reports, &old, &current).unwrap();
    for report in &manifest.reports {
        assert!(report.projection.conditional.contains(&binding));
        assert!(report.projection.facts.iter().any(|p| p.tx == target_id));
        assert!(
            report
                .projection
                .facts
                .iter()
                .any(|p| p.tx == contribution_id)
        );
    }
    assert!(writers[removed].install_financial(&manifest).is_err());
    let mut acks = vec![];
    for i in [0, 2] {
        acks.push(writers[i].install_financial(&manifest).unwrap());
        assert!(
            writers[i]
                .snapshot()
                .unwrap()
                .staking()
                .unwrap()
                .check(&held.statement)
                .is_err()
        );
        assert!(
            writers[i]
                .artifacts(ArtifactKind::ReservationCertificate, held_id, 8)
                .unwrap()
                .contains(&held_rc)
        );
    }
    // Native history and scheduled removal continue with the final target ACK
    // absent. No financial timeout unlock or synthetic readiness flag exists.
    advance(&writers, &[]);
    for w in &writers {
        assert!(!w.financial_handover_status().unwrap().ready);
    }
    let incomplete = Completion {
        manifest: manifest.clone(),
        acks: acks.clone(),
    };
    assert!(incomplete.verify(&old, &current).is_err());
    assert!(writers[0].release_financial(&incomplete).is_err());
    acks.push(writers[3].install_financial(&manifest).unwrap());
    assert!(
        writers[3]
            .artifacts(ArtifactKind::ReservationCertificate, held_id, 8)
            .unwrap()
            .contains(&held_rc)
    );
    // Reopen the actual original database and private continuity journal after
    // installation but before release. The removed participant is then stopped.
    drop(writers.remove(3));
    writers.push(
        DurableWriter::open_nam_with_limits(config(&directory.0, 3), f.ledger(&crypto), limits())
            .unwrap(),
    );
    assert!(
        writers[3]
            .artifacts(ArtifactKind::ReservationCertificate, held_id, 8)
            .unwrap()
            .contains(&held_rc)
    );
    let completion = Completion { manifest, acks };
    completion.verify(&old, &current).unwrap();
    for i in [0, 2, 3] {
        writers[i].release_financial(&completion).unwrap();
        writers[i].release_financial(&completion).unwrap();
        assert!(writers[i].financial_handover_status().unwrap().ready);
        assert!(
            writers[i]
                .validate_signed_vote_emission(&original_reserves[i])
                .is_err()
        );
        assert!(
            writers[i]
                .validate_signed_vote_emission(&original_conditional[i])
                .is_err()
        );
    }
    assert!(writers[removed].release_financial(&completion).is_err());
    assert!(writers[removed].reserve(&target).is_err());
    let mut remaining = vec![];
    for (i, writer) in writers.into_iter().enumerate() {
        if i == removed {
            drop(writer);
        } else {
            remaining.push(writer);
        }
    }
    let continued_reserve = remaining
        .iter()
        .map(|w| vote(w.continue_financial(Phase::Reserve, &target, None).unwrap()))
        .collect::<Vec<_>>();
    let continued_reserve = certificate(&ledger, &current, Phase::Reserve, &continued_reserve);
    assert_eq!(
        Certificate::authority_tag_from_bytes(&continued_reserve.encode().unwrap()).unwrap(),
        current.authority_tag()
    );
    assert_eq!(reserve.encode().unwrap(), reserve_bytes);
    let publish = remaining
        .iter()
        .map(|w| {
            vote(
                w.continue_financial(Phase::Publish, &target, Some(&reserve_bytes))
                    .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let publish = certificate(&ledger, &current, Phase::Publish, &publish);
    let conditional = remaining
        .iter()
        .map(|w| {
            vote(
                w.continue_conditional_publish(&target, &contribution, &reserve_bytes, binding)
                    .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        conditional.iter().map(|v| v.signer).collect::<Vec<_>>(),
        [0, 2, 3]
    );
    let conditional = certificate(&ledger, &current, Phase::ConditionalPublish, &conditional);
    assert_eq!(
        Certificate::authority_tag_from_bytes(&old_conditional.encode().unwrap()).unwrap(),
        old.authority_tag()
    );
    let group = FeeGroup {
        target: target.clone(),
        reserve: reserve_bytes,
        publish: Some(publish.encode().unwrap()),
        additions: vec![ConditionalEntry {
            payment: contribution.clone(),
            binding,
            certificate: conditional.encode().unwrap(),
        }],
    };
    let mut entry = vec![];
    put_bytes(&mut entry, &group.encode().unwrap()).unwrap();
    assert!(
        remaining[0]
            .snapshot()
            .unwrap()
            .verify_payment(&crypto, &contribution)
            .is_err()
    );
    advance(&remaining, &[entry.clone()]);
    for writer in &remaining {
        let ledger = writer.snapshot().unwrap();
        assert!(ledger.applied().contains_key(&target_id));
        assert!(ledger.applied().contains_key(&contribution_id));
        assert_eq!(ledger.staking().unwrap().funded_fee_atoms(), 10);
        assert!(
            writer
                .conditional_publish(&target, &contribution, &group.reserve, binding)
                .is_err()
        );
    }
    let height = remaining[0].snapshot().unwrap().height() + 1;
    assert!(
        remaining[0]
            .prepare_checkpoint_with_native_context(
                context(height),
                &[entry],
                context(height).engine_hash.unwrap(),
                &native(&remaining[0].snapshot().unwrap(), height)
            )
            .is_err()
    );
}

#[test]
#[ignore = "genuine claim proofs, reachable S06 handovers and original guarded-store replay"]
fn genuine_prepaid_public_completion_after_reachable_s06_handovers_keeps_ordinary_open() {
    use cec_core::handover::Capacity;
    use cec_nam::dpos::{Action, Artifacts as ClaimArtifacts, Witness};
    let directory = Directory::new();
    let identities = (0..4)
        .map(|i| ProvisionedIdentity::provision(&config(&directory.0, i).identity).unwrap())
        .collect::<Vec<_>>();
    let public = identities
        .iter()
        .map(ProvisionedIdentity::public_key)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let mut f = fixture(&public);
    let mut descriptor: serde_json::Value = serde_json::from_slice(&f.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-dpos-s06-local-v3");
    descriptor["staking"]["local_profile_hex"] = json!(hex::encode(
        cec_core::pndr_s28_capacity::DposS06Local::identity()
    ));
    f.descriptor = cj::encode(&descriptor).unwrap();
    f.trust.descriptor = cec_ledger::descriptor_digest(&f.descriptor);
    let crypto = NativeCrypto::new();
    let initial = f.ledger(&crypto);
    let mut authority = initial.cec_roster_at(1).unwrap();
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
    let artifacts = ClaimArtifacts::derive().unwrap();
    let claim_bytes = |witness: &Witness| {
        f.prover
            .fund_claim(f.genesis.context(), &artifacts, witness, vec![], &[], 0)
            .unwrap()
            .encode()
            .unwrap()
    };
    let certify = |writers: &[DurableWriter], bytes: &[u8]| {
        let ledger = writers[0].snapshot().unwrap();
        let roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
        let reserves = writers
            .iter()
            .map(|w| vote(w.reserve(bytes).unwrap()))
            .collect::<Vec<_>>();
        let rc = certificate(&ledger, &roster, Phase::Reserve, &reserves);
        let publishes = writers
            .iter()
            .map(|w| vote(w.publish(bytes, &rc.encode().unwrap()).unwrap()))
            .collect::<Vec<_>>();
        let pc = certificate(&ledger, &roster, Phase::Publish, &publishes);
        let mut entry = vec![];
        put_bytes(
            &mut entry,
            &Receipt::encode_selected(bytes, &rc, &pc, ReceiptProfile::Nam).unwrap(),
        )
        .unwrap();
        entry
    };
    // Delegation exits keep all four operators active. Three fresh Reserve
    // votes can then certify completion while the fourth tests Publish-only.
    let entitlements = f
        .genesis
        .partition()
        .entitlements()
        .iter()
        .filter(|e| e.role == gp::Role::Delegation)
        .cloned()
        .collect::<Vec<_>>();
    let adoption_for = |ledger: &Ledger, entitlement: &gp::Entitlement| {
        let staking = ledger.staking().unwrap();
        Witness::adoption(
            staking.binding(),
            staking.checkpoint(),
            entitlement.identity,
            field(77).field(),
            staking.initial_metadata(entitlement.identity).unwrap(),
            ledger.descriptor().nam_context().identity(),
            FieldBytes::new(ledger.root()).unwrap(),
        )
        .unwrap()
    };
    let adoption = adoption_for(&initial, &entitlements[0]);
    let active = adoption.output_claims()[0].clone();
    let bytes = claim_bytes(&adoption);
    advance(&writers, &[certify(&writers, &bytes)]);
    let ledger = writers[0].snapshot().unwrap();
    let staking = ledger.staking().unwrap();
    let tree = cec_nam::proof::NoteTree::new(staking.commitments()).unwrap();
    let cm = active
        .commitment(staking.binding(), ClaimArtifacts::profile())
        .unwrap();
    let position = staking.commitments().iter().position(|c| *c == cm).unwrap();
    let nf = active
        .nullifier(
            staking.binding(),
            ClaimArtifacts::profile(),
            field(77).field(),
        )
        .unwrap();
    let request = Witness::continuation(
        staking.binding(),
        staking.checkpoint(),
        tree.root(),
        &[active.clone()],
        vec![tree.membership(position as u32).unwrap()],
        field(77).field(),
        staking
            .requested_metadata(&active.metadata, active.metadata.units, nf.bytes())
            .unwrap(),
        Action::RequestExit,
        None,
        ledger.descriptor().nam_context().identity(),
        FieldBytes::new(ledger.root()).unwrap(),
    )
    .unwrap();
    let pending = request.output_claims()[0].clone();
    let bytes = claim_bytes(&request);
    advance(&writers, &[certify(&writers, &bytes)]);
    let capacity = Capacity::DposS06Local;
    // Sample 17 sparse cuts every 240 blocks inside the native domain. This
    // conditional-obligation scenario does not exercise all E5 epochs or T50.
    // Core's signed-context tests separately cover selected 50 and refusal 51.
    let sample_stride = 240;
    let sampled_transitions = (cec_ledger::staking::MAX_BLOCKS as u64 - 2) / sample_stride;
    assert_eq!(sampled_transitions, 17);
    assert!(sampled_transitions < u64::from(capacity.max_transitions()));
    for transition_number in 1..=sampled_transitions {
        let boundary = transition_number * sample_stride + 1;
        while writers[0].snapshot().unwrap().height() < boundary {
            advance(&writers, &[]);
        }
        let ledger = writers[0].snapshot().unwrap();
        let target = ledger.cec_roster_at(ledger.height() + 1).unwrap();
        let transition = writers[0].handover_transition().unwrap();
        assert_eq!(transition.old.tag, authority.authority_tag().unwrap());
        assert_eq!(transition.target.tag, target.authority_tag().unwrap());
        assert_eq!(transition.target.active_signers().count(), 4);
        let reports = writers
            .iter()
            .map(|w| w.seal_financial(&transition).unwrap())
            .collect();
        let manifest = Manifest::new_with_capacity(reports, &authority, &target, capacity).unwrap();
        let acks = writers
            .iter()
            .map(|w| w.install_financial(&manifest).unwrap())
            .collect();
        let completion = Completion { manifest, acks };
        completion
            .verify_with_capacity(&authority, &target, capacity)
            .unwrap();
        for writer in &writers {
            writer.release_financial(&completion).unwrap();
            assert!(writer.financial_handover_status().unwrap().ready);
        }
        authority = target;
    }
    let ledger = writers[0].snapshot().unwrap();
    assert_eq!(ledger.height(), sampled_transitions * sample_stride + 1);
    let staking = ledger.staking().unwrap();
    let fees_before = staking.funded_fee_atoms();
    let paid_before = staking
        .diagnostics_for(pending.metadata.pool)
        .unwrap()
        .paid_native;
    let tree = cec_nam::proof::NoteTree::new(staking.commitments()).unwrap();
    let cm = pending
        .commitment(staking.binding(), ClaimArtifacts::profile())
        .unwrap();
    let position = staking.commitments().iter().position(|c| *c == cm).unwrap();
    let realized = staking.realized_metadata(&pending.metadata).unwrap();
    let realization = Witness::continuation(
        staking.binding(),
        staking.checkpoint(),
        tree.root(),
        &[pending],
        vec![tree.membership(position as u32).unwrap()],
        field(77).field(),
        vec![realized],
        Action::RealizeExit,
        None,
        ledger.descriptor().nam_context().identity(),
        FieldBytes::new(ledger.root()).unwrap(),
    )
    .unwrap();
    let completion_bytes = claim_bytes(&realization);
    let tx = Candidate::decode(&completion_bytes)
        .unwrap()
        .identity()
        .unwrap();
    // A genuine ordinary Transfer needs no future staking epoch. The selected
    // 18-cut envelope is not exhausted at the final reachable cut 17.
    let position = source(&f, 88);
    let ordinary = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            vec![spend(&f, &ledger, position, 88)],
            &[output(
                NATIVE,
                f.genesis.opening(position).unwrap().amount - 1,
                88,
            )],
            1,
        )
        .unwrap();
    let mut forged = Candidate::decode(&completion_bytes).unwrap();
    forged.proof[0] ^= 1;
    let forged = forged.encode().unwrap();
    let before = writers[0].status().unwrap();
    assert!(writers[0].reserve(&forged).is_err());
    assert_eq!(
        writers[0].status().unwrap().durable_sequence,
        before.durable_sequence
    );
    assert_eq!(
        writers[0].status().unwrap().reserve_count,
        before.reserve_count
    );
    let ordinary_vote = vote(writers[0].reserve(&ordinary).unwrap());
    assert_eq!(
        ordinary_vote.tx,
        Candidate::decode(&ordinary).unwrap().identity().unwrap()
    );
    let reserves = writers[..3]
        .iter()
        .map(|w| vote(w.reserve(&completion_bytes).unwrap()))
        .collect::<Vec<_>>();
    let rc = certificate(&ledger, &authority, Phase::Reserve, &reserves);
    // Reopen the SAME guard/database and recover the exact emitted signature.
    drop(writers.remove(0));
    writers.insert(
        0,
        DurableWriter::open_nam_with_limits(config(&directory.0, 0), f.ledger(&crypto), limits())
            .unwrap(),
    );
    assert_eq!(
        vote(writers[0].reserve(&completion_bytes).unwrap()),
        reserves[0]
    );
    let publish_only_before = writers[3].status().unwrap().reserve_count;
    assert!(
        !writers[3]
            .financial_candidate_status(tx)
            .unwrap()
            .payment_known
    );
    let publish_only = vote(
        writers[3]
            .publish(&completion_bytes, &rc.encode().unwrap())
            .unwrap(),
    );
    assert_eq!(
        writers[3].status().unwrap().reserve_count,
        publish_only_before
    );
    let mut publishes = writers[..3]
        .iter()
        .map(|w| vote(w.publish(&completion_bytes, &rc.encode().unwrap()).unwrap()))
        .collect::<Vec<_>>();
    publishes.push(publish_only);
    let pc = certificate(&ledger, &authority, Phase::Publish, &publishes);
    let mut entry = vec![];
    put_bytes(
        &mut entry,
        &Receipt::encode_selected(&completion_bytes, &rc, &pc, ReceiptProfile::Nam).unwrap(),
    )
    .unwrap();
    advance(&writers, &[entry]);
    for writer in &writers {
        let after = writer.snapshot().unwrap();
        assert!(after.applied().contains_key(&tx));
        assert_eq!(after.staking().unwrap().funded_fee_atoms(), fees_before);
        assert_eq!(
            after
                .staking()
                .unwrap()
                .diagnostics_for(realization.statement.outputs[0].1.pool)
                .unwrap()
                .paid_native,
            paid_before
        );
    }
    drop(writers.remove(3));
    let reopened =
        DurableWriter::open_nam_with_limits(config(&directory.0, 3), f.ledger(&crypto), limits())
            .unwrap();
    assert!(reopened.snapshot().unwrap().applied().contains_key(&tx));
    assert_eq!(
        reopened.financial_handover_status().unwrap().financial,
        authority.authority_tag()
    );
}
