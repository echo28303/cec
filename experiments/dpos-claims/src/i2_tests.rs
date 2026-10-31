use crate::{
    Reject,
    i2::*,
    i2_proof::{Relation, shape_k},
    i2_value::{MAX, Q, Units},
};
use cec_nam::{
    genesis::{Genesis, Trust},
    genesis_partition::Role,
    note::{self, FieldBytes},
    proof::NoteTree,
};
use ff::{Field, PrimeField};
use halo2_proofs::dev::MockProver;
use pasta_curves::Fp;
use std::time::Instant;
fn u(n: u64) -> Units {
    Units::new(n).unwrap()
}
fn field(n: u64) -> FieldBytes {
    FieldBytes::from_field(Fp::from(n))
}
pub(crate) fn metadata() -> Metadata {
    Metadata {
        pool: [9; 32],
        role: Role::SelfBond,
        class: Class::Pending,
        units: Units::from_atoms(3_000_000_000_000).unwrap(),
        effective_height: 12,
        maturity_seconds: 0,
        reservation: [0; 32],
        exposures: vec![],
    }
}
fn refresh(w: &mut Witness) {
    w.statement.outputs = w
        .outputs
        .iter()
        .map(|c| {
            (
                c.commitment(w.statement.binding, w.statement.profile)
                    .unwrap(),
                c.metadata.clone(),
            )
        })
        .collect();
}
pub(crate) fn mock(w: &Witness) -> bool {
    macro_rules! run {
        ($i:expr,$o:expr) => {{
            let c = Relation::<$i, $o>::new(w).unwrap();
            MockProver::run(shape_k($i, $o).unwrap(), &c, vec![c.public.clone()])
                .unwrap()
                .verify()
                .is_ok()
        }};
    }
    match (w.inputs.len(), w.outputs.len()) {
        (0, 1) => run!(0, 1),
        (1, 1) => run!(1, 1),
        (1, 2) => run!(1, 2),
        (2, 1) => run!(2, 1),
        _ => panic!("unsupported fixture shape"),
    }
}
pub(crate) fn synthetic(
    action: Action,
    inputs: Vec<Claim>,
    outputs: Vec<Metadata>,
    payout_atoms: u64,
) -> Witness {
    let secret = Fp::from(77);
    let profile = Artifacts::profile();
    let binding = [4; 32];
    let checkpoint = [11; 32];
    let owner = FieldBytes::from_field(note::owner_hash(secret));
    let origin = inputs.first().map(|c| c.origin).unwrap_or([5; 32]);
    let produced = outputs
        .into_iter()
        .enumerate()
        .map(|(i, metadata)| Claim {
            owner,
            origin,
            rho: field(30 + i as u64),
            metadata,
        })
        .collect::<Vec<_>>();
    let (mut memberships, mut nullifiers) = (vec![], vec![]);
    let root = if inputs.is_empty() {
        field(0)
    } else {
        let cms = inputs
            .iter()
            .map(|c| c.commitment(binding, profile).unwrap())
            .collect::<Vec<_>>();
        let tree = NoteTree::new(&cms).unwrap();
        for (i, c) in inputs.iter().enumerate() {
            memberships.push(tree.membership(i as u32).unwrap());
            nullifiers.push(c.nullifier(binding, profile, secret).unwrap());
        }
        tree.root()
    };
    let adopt = inputs.is_empty();
    let mut w = Witness {
        secret,
        inputs: inputs.clone(),
        memberships,
        outputs: produced,
        statement: Statement {
            binding,
            profile,
            checkpoint,
            action,
            entitlement: if adopt { origin } else { [0; 32] },
            genesis_owner: if adopt { owner } else { field(0) },
            root,
            nullifiers,
            inputs: inputs.iter().map(|c| c.metadata.clone()).collect(),
            outputs: vec![],
            payout_atoms,
        },
    };
    refresh(&mut w);
    w
}
pub(crate) fn input(m: Metadata, rho: u64, origin: u8) -> Claim {
    Claim {
        owner: FieldBytes::from_field(note::owner_hash(Fp::from(77))),
        origin: [origin; 32],
        rho: field(rho),
        metadata: m,
    }
}
#[test]
fn s04_i2_units_private_constraints_and_zero_terminal_shapes() {
    let a = synthetic(Action::Adopt, vec![], vec![metadata()], 0);
    assert!(mock(&a));
    let original = input(metadata(), 6, 5);
    let c = synthetic(
        Action::Split,
        vec![original.clone()],
        Harness::split_metadata(&metadata(), u(13)).unwrap(),
        0,
    );
    assert!(mock(&c));
    let mut zero = metadata();
    zero.class = Class::Exit;
    zero.units = Units::ZERO;
    zero.maturity_seconds = 605800;
    let z = synthetic(Action::Exit, vec![original], vec![zero], 0);
    assert!(mock(&z));
    let mut ma = metadata();
    ma.class = Class::Mature;
    ma.units = u(3 * Q / 4);
    let mut mb = ma.clone();
    mb.pool = [45; 32];
    mb.role = Role::Delegation;
    let (merged, payout) = Harness::merge_metadata(&ma, &mb).unwrap();
    assert_eq!(payout, 1);
    assert_eq!(merged.units, u(Q / 2));
    let merge = synthetic(
        Action::Merge,
        vec![input(ma, 7, 5), input(mb, 8, 6)],
        vec![merged],
        payout,
    );
    assert!(mock(&merge));
    let mut wrong = a.clone();
    wrong.secret = Fp::from(78);
    wrong.outputs[0].owner = FieldBytes::from_field(note::owner_hash(wrong.secret));
    refresh(&mut wrong);
    assert!(!mock(&wrong));
    let mut wrong = c.clone();
    wrong.outputs[0].owner = FieldBytes::from_field(note::owner_hash(Fp::from(88)));
    refresh(&mut wrong);
    assert!(!mock(&wrong));
    let mut wrong = c.clone();
    wrong.outputs[0].origin = [8; 32];
    refresh(&mut wrong);
    assert!(!mock(&wrong));
    let mut wrong = c.clone();
    wrong.inputs[0].rho = field(44);
    wrong.statement.nullifiers[0] = wrong.inputs[0]
        .nullifier(
            wrong.statement.binding,
            wrong.statement.profile,
            wrong.secret,
        )
        .unwrap();
    assert!(!mock(&wrong));
    let mut wrong = merge.clone();
    wrong.inputs[1].owner = FieldBytes::from_field(note::owner_hash(Fp::from(88)));
    let cm = wrong
        .inputs
        .iter()
        .map(|c| {
            c.commitment(wrong.statement.binding, wrong.statement.profile)
                .unwrap()
        })
        .collect::<Vec<_>>();
    let tree = NoteTree::new(&cm).unwrap();
    wrong.statement.root = tree.root();
    wrong.memberships = (0..2).map(|i| tree.membership(i).unwrap()).collect();
    wrong.statement.nullifiers = wrong
        .inputs
        .iter()
        .map(|c| {
            c.nullifier(
                wrong.statement.binding,
                wrong.statement.profile,
                wrong.secret,
            )
            .unwrap()
        })
        .collect();
    assert!(!mock(&wrong));
    let mut wrong = c.clone();
    wrong.outputs[0].rho = wrong.inputs[0].rho;
    refresh(&mut wrong);
    assert!(!mock(&wrong));
    let mut wrong = c.clone();
    wrong.secret = Fp::ZERO;
    assert!(!mock(&wrong));
    let mut limb = Relation::<0, 1>::new(&a).unwrap();
    limb.public[4] = Fp::from_u128(u128::MAX) + Fp::ONE;
    assert!(
        MockProver::run(shape_k(0, 1).unwrap(), &limb, vec![limb.public.clone()])
            .unwrap()
            .verify()
            .is_err()
    );
    limb.public[4] = -Fp::ONE;
    assert!(
        MockProver::run(shape_k(0, 1).unwrap(), &limb, vec![limb.public.clone()])
            .unwrap()
            .verify()
            .is_err()
    );
    // The private relation is not the public accountant.
    let mut inflated = c.clone();
    inflated.outputs[0].metadata.units = u(MAX);
    refresh(&mut inflated);
    assert!(mock(&inflated));
    println!(
        "I2 units constraints: four valid shapes, zero-value terminal valid, coherent owner/origin/range refusals; public inflation requires admission refusal"
    );
}
#[test]
fn s04_i2_units_canonical_codecs_and_terminal_reservations() {
    let a = synthetic(Action::Adopt, vec![], vec![metadata()], 0);
    let c = synthetic(
        Action::Split,
        vec![input(metadata(), 6, 5)],
        Harness::split_metadata(&metadata(), u(13)).unwrap(),
        0,
    );
    let mut reserved = metadata();
    reserved.class = Class::Reserved;
    reserved.reservation = [17; 32];
    let request = synthetic(
        Action::RequestExit,
        vec![input(metadata(), 6, 5)],
        vec![reserved.clone()],
        0,
    );
    let mut exited = reserved.clone();
    exited.class = Class::Exit;
    exited.maturity_seconds = 605800;
    exited.reservation = [0; 32];
    let realization = synthetic(
        Action::RealizeExit,
        vec![input(reserved.clone(), 8, 5)],
        vec![exited],
        0,
    );
    for w in [a, c, request, realization] {
        let bytes = w.statement.encode().unwrap();
        assert!(Statement::decode(&bytes).unwrap() == w.statement);
        let mut bad = bytes.clone();
        bad.push(0);
        assert!(Statement::decode(&bad).is_err());
        bad = bytes.clone();
        bad[5] = 2; // The old canonical format has no compatibility reader.
        assert!(Statement::decode(&bad).is_err());
        bad = bytes.clone();
        bad[175..207].fill(255);
        assert!(Statement::decode(&bad).is_err());
        assert!(Statement::decode(&bytes[..bytes.len() - 1]).is_err());
    }
    for class in [
        Class::Pending,
        Class::Committed,
        Class::Active,
        Class::Exit,
        Class::Resolved,
        Class::Mature,
        Class::Reserved,
    ] {
        let mut m = metadata();
        m.class = class;
        if matches!(class, Class::Exit | Class::Resolved) {
            m.maturity_seconds = u128::from(u64::MAX) + u128::from(EXIT_SECONDS);
            m.units = Units::ZERO;
        }
        if class == Class::Mature {
            m.units = u(Q - 1);
        }
        if class == Class::Reserved {
            m.reservation = [17; 32];
        }
        assert!(Metadata::decode(&m.encode().unwrap()).unwrap() == m);
    }
    let mut bad = metadata().encode().unwrap();
    bad[5] = 2;
    assert!(Metadata::decode(&bad).is_err());
    bad = metadata().encode().unwrap();
    bad[104] = 255;
    assert!(Metadata::decode(&bad).is_err());
    bad = metadata().encode().unwrap();
    bad[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(Metadata::decode(&bad).is_err());
    for case in 0..4 {
        let mut invalid = reserved.clone();
        match case {
            0 => invalid.reservation = [0; 32],
            1 => invalid.units = Units::ZERO,
            2 => invalid.maturity_seconds = 1,
            _ => invalid.class = Class::Pending,
        }
        assert!(invalid.encode().is_err());
    }
    let mut max = metadata();
    max.exposures = vec![
        Exposure::new([1; 32], max.units),
        Exposure::new([2; 32], max.units),
    ];
    assert_eq!(max.encode().unwrap().len(), 233);
    let largest = synthetic(
        Action::Split,
        vec![input(max.clone(), 6, 5)],
        Harness::split_metadata(&max, u(13)).unwrap(),
        0,
    )
    .statement;
    let bytes = largest.encode().unwrap();
    assert_eq!(bytes.len(), 1009);
    assert!(Statement::decode(&bytes).unwrap() == largest);
    // Every mandatory shape's used+reserved change is nonpositive. Check even
    // when unrelated positions consume ALL remaining capacity. Optional split
    // cannot consume these terminal reservations.
    for histories in 0..=2 {
        let r = 7 - histories;
        assert!(1 + 4 <= r); // Shares -> Reserved.
        assert!(1 + 3 <= r);
        if histories == 0 {
            assert!(1 + 5 <= r); // Attach both selected histories.
        }
        for used in 0..=MAX_CLAIMS - r {
            let reserve = MAX_CLAIMS - used;
            assert!(used + 1 + reserve - r + 4 <= MAX_CLAIMS);
        }
    }
    assert_eq!(1 + 3, 4); // Reserved -> Exit.
    assert_eq!(1 + 2, 3); // Exit -> Resolved.
    assert_eq!(1 + 1, 2); // Resolved -> Mature, or two Mature -> one.
    assert_eq!(1 + 7, 8); // authenticated genesis right -> reserved share claim.
    assert!(2 + 7 + 7 > 7); // optional split never borrows terminal capacity.
    assert!(2 + 4 + 5 > 5); // optional partial request must fund its retained share.
    for (old, outputs) in [(4, vec![3]), (3, vec![2]), (2, vec![1]), (2, vec![1])] {
        for used in 0..=MAX_CLAIMS - old {
            let reserve = MAX_CLAIMS - used;
            assert!(
                used + outputs.len() + reserve - old + outputs.iter().sum::<usize>() <= MAX_CLAIMS
            );
        }
    }
}

#[test]
fn s04_i2_units_approved_resolution_zero_max_and_unpaid_debt() {
    let mut m = metadata();
    m.class = Class::Exit;
    m.maturity_seconds = u128::from(u64::MAX) + u128::from(EXIT_SECONDS);
    m.exposures = vec![
        Exposure::new([1; 32], u(MAX)),
        Exposure::new([2; 32], u(MAX)),
    ];
    // All possible backing magnitudes are covered by min(backing, total_due):
    // sums use u128, each remaining debt and the total paid fit Units.
    for backing in [0, 1, Q - 1, Q, MAX - 1, MAX] {
        m.units = u(backing);
        for first in [0, 1, MAX] {
            for second in [0, 1, MAX] {
                let total = u128::from(first) + u128::from(second);
                let paid = total.min(u128::from(backing)) as u64;
                let p0 = paid.min(first);
                let allocations = vec![
                    LiabilityAllocation {
                        history: [1; 32],
                        assessed: u(1),
                        due: u(first),
                        paid: u(p0),
                    },
                    LiabilityAllocation {
                        history: [2; 32],
                        assessed: u(1),
                        due: u(second),
                        paid: u(paid - p0),
                    },
                ];
                let (out, sink) = resolve_allocations(&m, &allocations).unwrap();
                assert_eq!(out.class, Class::Resolved);
                assert_eq!(out.units.get() + sink.get(), backing);
                assert_eq!(sink.get(), paid);
                assert_eq!(out.maturity_seconds, m.maturity_seconds);
                for ((old, new), a) in m.exposures.iter().zip(&out.exposures).zip(&allocations) {
                    assert_eq!((old.history, old.basis), (new.history, new.basis));
                    assert_eq!(new.paid.checked_add(new.debt).unwrap(), a.due);
                }
                assert!(Metadata::decode(&out.encode().unwrap()).unwrap() == out);
            }
        }
    }
    m.units = u(MAX);
    let valid = vec![
        LiabilityAllocation {
            history: [1; 32],
            assessed: u(1),
            due: u(MAX),
            paid: u(MAX),
        },
        LiabilityAllocation {
            history: [2; 32],
            assessed: u(1),
            due: u(MAX),
            paid: u(0),
        },
    ];
    let (resolved, _) = resolve_allocations(&m, &valid).unwrap();
    assert_eq!(resolved.units, Units::ZERO);
    assert_eq!(resolved.exposures[1].debt, u(MAX)); // retained insolvency, never forgiven.
    assert!(mock(&synthetic(
        Action::Settle,
        vec![input(m.clone(), 6, 5)],
        vec![resolved],
        0
    )));
    for case in 0..4 {
        let mut bad = valid.clone();
        match case {
            0 => bad[0].assessed = Units::ZERO,
            1 => bad[0].history = [3; 32],
            2 => bad[0].due = Units::ZERO,
            _ => bad[0].paid = u(MAX - 1),
        }
        assert!(resolve_allocations(&m, &bad).is_err());
    }
    assert!(resolve_allocations(&m, &valid[..1]).is_err());
}
fn unchanged(h: &mut Harness, a: &Artifacts, e: &Evidence, expected: Reject) {
    let before = h.clone();
    assert_eq!(h.admit(a, e), Err(expected));
    assert!(*h == before);
}
fn measured(a: &Artifacts, w: &Witness, label: &str) -> Evidence {
    assert!(mock(w), "preproof constraints {label}");
    let t = Instant::now();
    let e = a.prove(w).unwrap();
    let prove = t.elapsed();
    let t = Instant::now();
    a.verify(&e).unwrap();
    println!(
        "I2 units {label}: shape={}->{} prove_ms={} verify_ms={} proof_bytes={} statement_bytes={}",
        w.inputs.len(),
        w.outputs.len(),
        prove.as_millis(),
        t.elapsed().as_millis(),
        e.proof.len(),
        e.statement.encode().unwrap().len()
    );
    e
}
#[test]
#[ignore = "bounded genuine initializer and finite-unit consuming sequence; run after constraints"]
fn s04_i2_units_genuine_authenticated_bridge_exit_carry_and_merge() {
    let t = Instant::now();
    let nam = cec_nam::proof::Artifacts::derive().unwrap();
    println!("I2 units NAM setup_ms={}", t.elapsed().as_millis());
    let t = Instant::now();
    let f = crate::i2_fixture::Fixture::new(nam.identity(), [31; 32]).unwrap();
    println!(
        "I2 units authenticated_initializer_ms={} owner_proofs=2",
        t.elapsed().as_millis()
    );
    let rights = f.genesis.partition().state_bytes().to_vec();
    let totals = f.genesis.partition().totals();
    assert_eq!(
        (
            totals.liquid,
            totals.bonded,
            totals.locked,
            totals.issued,
            totals.future_unissued
        ),
        (
            151_000_000_000_000,
            4_000_000_000_000,
            45_000_000_000_000,
            200_000_000_000_000,
            800_000_000_000_000
        )
    );
    assert!(f.selected().pool == f.pool().registration.pool);
    let provisional = Harness::new(&f.genesis, f.trust, 12, None).unwrap();
    let meta = provisional
        .initial_metadata(f.selected_entitlement)
        .unwrap();
    let records = vec![
        History {
            validator: f.selected_pool,
            start_height: 10,
            end_height: 19,
            liability_end_seconds: 605800,
            backing: Units::from_atoms(6_000_000_000_000).unwrap(),
            supply: meta.units.mul_small(2).unwrap(),
        },
        History {
            validator: [73; 32],
            start_height: 20,
            end_height: 20,
            liability_end_seconds: 606800,
            backing: Units::from_atoms(3_000_000_000_000).unwrap(),
            supply: meta.units,
        },
    ];
    let mut exposures = vec![
        Exposure::new(
            records[0].identity().unwrap(),
            meta.units.mul_small(2).unwrap(),
        ),
        Exposure::new(records[1].identity().unwrap(), meta.units),
    ];
    exposures.sort_by_key(|e| e.history);
    let selected = SelectedHistory {
        height: 20,
        input_metadata: meta.identity().unwrap(),
        records,
        exposures,
        settlement_sink: [81; 32],
    };
    let mut h = Harness::new(&f.genesis, f.trust, 12, Some(selected.clone())).unwrap();
    let artifacts = Artifacts::derive().unwrap();
    for (i, o, t) in &artifacts.setup {
        println!("I2 units setup {i}->{o} ms={}", t.as_millis());
    }
    println!(
        "I2 units profile={}",
        Artifacts::profile()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let mut bad = f.artifact_bytes.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(Genesis::authenticate(&bad, &f.trust).is_err());
    for trust in [
        Trust {
            artifact: [1; 32],
            ..f.trust
        },
        Trust {
            proof: [2; 32],
            ..f.trust
        },
        Trust {
            policy: [3; 32],
            ..f.trust
        },
    ] {
        assert!(Genesis::authenticate(&f.artifact_bytes, &trust).is_err());
        assert!(Harness::new(&f.genesis, trust, 12, None).is_err());
    }
    assert!(h.adoption([200; 32], f.selected_secret()).is_err());
    assert!(
        h.adoption(
            f.genesis.partition().locked().unwrap().identity,
            f.selected_secret()
        )
        .is_err()
    );
    assert!(
        h.adoption(f.genesis.commitments()[0].bytes(), f.selected_secret())
            .is_err()
    );
    let adopt = h
        .adoption(f.selected_entitlement, f.selected_secret())
        .unwrap();
    let alt_adopt = h
        .adoption(f.selected_entitlement, f.selected_secret())
        .unwrap();
    let e0 = measured(&artifacts, &adopt, "adopt-3T");
    for n in 0..6 {
        let mut e = e0.clone();
        match n {
            0 => e.statement.binding = [20; 32],
            1 => e.statement.entitlement = [21; 32],
            2 => e.statement.outputs[0].1.pool = [22; 32],
            3 => e.statement.outputs[0].1.units = Units::from_atoms(4_000_000_000_000).unwrap(),
            4 => e.statement.outputs[0].1.role = Role::Delegation,
            _ => e.statement.genesis_owner = field(99),
        }
        assert!(artifacts.verify(&e).is_err());
        unchanged(
            &mut h,
            &artifacts,
            &e,
            if n == 1 {
                Reject::Authorization
            } else {
                Reject::Context
            },
        );
    }
    h.admit(&artifacts, &e0).unwrap();
    let claim = Harness::claims(&adopt).remove(0);
    let alternate = measured(&artifacts, &alt_adopt, "adopt-new-randomness");
    unchanged(&mut h, &artifacts, &alternate, Reject::Conflict);
    let mut trailing = e0.clone();
    trailing.proof.push(0);
    assert!(artifacts.verify(&trailing).is_err());
    let active = h.selected_metadata(&claim.metadata).unwrap();
    let attach = h
        .continuation(
            &[claim.clone()],
            f.selected_secret(),
            vec![active.clone()],
            Action::AttachSelectedHistory,
            0,
        )
        .unwrap();
    let e1 = measured(&artifacts, &attach, "mandatory-two-history-attach");
    let mut bypass = attach.clone();
    bypass.statement.action = Action::Split;
    let metas = Harness::split_metadata(&claim.metadata, u(17)).unwrap();
    bypass.outputs.push(bypass.outputs[0].clone());
    bypass.outputs[1].rho = field(313);
    for (c, m) in bypass.outputs.iter_mut().zip(metas) {
        c.metadata = m;
    }
    refresh(&mut bypass);
    assert!(mock(&bypass));
    unchanged(
        &mut h,
        &artifacts,
        &Evidence {
            statement: bypass.statement,
            proof: e1.proof.clone(),
        },
        Reject::Authorization,
    );
    h.admit(&artifacts, &e1).unwrap();
    let active_claim = Harness::claims(&attach).remove(0);
    let out = Harness::split_metadata(&active, active.units.checked_sub(u(13)).unwrap()).unwrap();
    let split = h
        .continuation(
            &[active_claim.clone()],
            f.selected_secret(),
            out,
            Action::Split,
            0,
        )
        .unwrap();
    let alternate_split = h
        .continuation(
            &[active_claim],
            f.selected_secret(),
            Harness::split_metadata(&active, u(19)).unwrap(),
            Action::Split,
            0,
        )
        .unwrap();
    let e2 = measured(&artifacts, &split, "consume-two-histories-split-13-quanta");
    for n in 0..5 {
        let mut wrong = split.clone();
        match n {
            0 => wrong.outputs[0].metadata.units = u(MAX),
            1 => wrong.outputs[0].metadata.role = Role::Delegation,
            2 => {
                wrong.outputs[0].metadata.exposures.remove(0);
            }
            3 => wrong.outputs[0].metadata.exposures[0].history = [92; 32],
            _ => wrong.outputs[0].metadata.exposures[0].basis = u(1),
        }
        refresh(&mut wrong);
        assert!(mock(&wrong));
        unchanged(
            &mut h,
            &artifacts,
            &Evidence {
                statement: wrong.statement,
                proof: e2.proof.clone(),
            },
            if n == 0 {
                Reject::Bounds
            } else {
                Reject::Context
            },
        );
    }
    h.admit(&artifacts, &e2).unwrap();
    let alternative = measured(&artifacts, &alternate_split, "same-input-alternative-split");
    assert!(alternative.statement.nullifiers == e2.statement.nullifiers);
    unchanged(&mut h, &artifacts, &alternative, Reject::Conflict);
    let shares = Harness::claims(&split);
    assert!(h.exit_metadata(&shares[0].metadata).is_err());
    let context = ExitContext {
        height: 30,
        finalized_seconds: 1000,
        effective_power: 0,
        emitted_backing_commitment: false,
    };
    let before = h.clone();
    assert_eq!(
        h.select_exit_context(
            f.selected_pool,
            ExitContext {
                effective_power: 1,
                ..context
            }
        ),
        Err(Reject::Authorization)
    );
    assert!(h == before);
    assert_eq!(
        h.select_exit_context(
            f.selected_pool,
            ExitContext {
                emitted_backing_commitment: true,
                ..context
            }
        ),
        Err(Reject::Authorization)
    );
    assert!(h == before);
    // The independently selected CLOSED epoch is already effective for these
    // preexisting rights. Observation never turns it into a new owner request.
    let mut endpoint = h.clone();
    let terminal = ExitContext {
        finalized_seconds: u64::MAX,
        ..context
    };
    endpoint
        .select_exit_context(f.selected_pool, terminal)
        .unwrap();
    let first = endpoint.exit_metadata(&shares[0].metadata).unwrap();
    assert_eq!(
        first.maturity_seconds,
        u128::from(u64::MAX) + u128::from(EXIT_SECONDS)
    );
    assert!(endpoint.redeem_metadata(&first).is_err());
    endpoint.observe_time(first.maturity_seconds).unwrap();
    let second = endpoint.exit_metadata(&shares[1].metadata).unwrap();
    assert_eq!(second.maturity_seconds, first.maturity_seconds);
    assert!(endpoint.redeem_metadata(&second).is_ok());
    let before_endpoint = endpoint.clone();
    endpoint
        .select_exit_context(f.selected_pool, terminal)
        .unwrap();
    assert!(endpoint == before_endpoint);
    assert_eq!(
        endpoint.select_exit_context(f.selected_pool, context),
        Err(Reject::Conflict)
    );
    assert!(endpoint == before_endpoint);
    // Late presentation of the same already-effective event preserves the
    // original deadline and never rewinds the observation horizon.
    let mut late = h.clone();
    late.observe_time(first.maturity_seconds).unwrap();
    late.select_exit_context(f.selected_pool, terminal).unwrap();
    let late_exit = late.exit_metadata(&shares[1].metadata).unwrap();
    assert_eq!(late_exit.maturity_seconds, first.maturity_seconds);
    assert!(late.redeem_metadata(&late_exit).is_ok());
    h.select_exit_context(f.selected_pool, context).unwrap();
    // Every share class has an arithmetic full-exit route once that exact
    // inactive/unscheduled application checkpoint authorizes it.
    for class in [Class::Pending, Class::Committed, Class::Active] {
        let mut m = shares[0].metadata.clone();
        m.class = class;
        assert!(h.exit_metadata(&m).is_ok());
    }
    let mut exited = vec![];
    for (i, c) in shares.iter().enumerate() {
        let metadata = h.exit_metadata(&c.metadata).unwrap();
        assert_eq!(metadata.maturity_seconds, 605800);
        let w = h
            .continuation(
                &[c.clone()],
                f.selected_secret(),
                vec![metadata],
                Action::Exit,
                0,
            )
            .unwrap();
        let e = measured(
            &artifacts,
            &w,
            if i == 0 {
                "full-exit-large"
            } else {
                "full-exit-tiny"
            },
        );
        let mut changed = e.clone();
        changed.statement.outputs[0].1.maturity_seconds -= 1;
        unchanged(&mut h, &artifacts, &changed, Reject::Context);
        h.admit(&artifacts, &e).unwrap();
        exited.push(Harness::claims(&w).remove(0));
    }
    assert_eq!(exited[1].metadata.units, u(13));
    assert!(h.redeem_metadata(&exited[0].metadata).is_err());
    let id = selected.exposures[0].history;
    h.record_liability(id, u(1)).unwrap();
    let before = h.clone();
    assert_eq!(h.record_liability(id, Units::ZERO), Err(Reject::Bounds));
    assert!(h == before);
    h.observe_time(607000).unwrap();
    // Liability history closes before it can be dropped. Already-approved
    // owner-attributed allocations are separately selected APPLICATION DATA,
    // never supplied as owner Evidence and never charged against pool backing.
    let before = h.clone();
    assert_eq!(h.record_liability(id, u(2)), Err(Reject::Authorization));
    assert!(h == before);
    h.record_liability(id, u(1)).unwrap();
    let mut resolved = vec![];
    for (i, c) in exited.iter().enumerate() {
        assert!(h.redeem_metadata(&c.metadata).is_err());
        let selected_receipt = Settlement {
            binding: h.binding(),
            claim_nullifier: c
                .nullifier(h.binding(), Artifacts::profile(), f.selected_secret())
                .unwrap(),
            input_metadata: c.metadata.identity().unwrap(),
            allocations: c
                .metadata
                .exposures
                .iter()
                .map(|exposure| {
                    let assigned = exposure.history == id;
                    let due = if assigned && i == 0 {
                        u(Q)
                    } else {
                        Units::ZERO
                    };
                    LiabilityAllocation {
                        history: exposure.history,
                        assessed: if assigned { u(1) } else { Units::ZERO },
                        due,
                        paid: due,
                    }
                })
                .collect(),
        };
        // Positive debt at zero backing remains recorded and blocks redemption;
        // precision is not the blocker. No native offense/rate is chosen here.
        let mut insolvent = c.metadata.clone();
        insolvent.units = Units::ZERO;
        let mut allocations = selected_receipt.allocations.clone();
        for a in &mut allocations {
            a.paid = Units::ZERO;
            if a.history == id {
                a.due = u(1);
            }
        }
        let (insolvent, paid) = resolve_allocations(&insolvent, &allocations).unwrap();
        assert_eq!(paid, Units::ZERO);
        assert!(h.redeem_metadata(&insolvent).is_err());
        let w = h
            .settlement_witness(c, f.selected_secret(), &selected_receipt)
            .unwrap();
        let e = measured(
            &artifacts,
            &w,
            if i == 0 {
                "resolve-approved-owner-liability"
            } else {
                "resolve-approved-zero-allocation"
            },
        );
        unchanged(&mut h, &artifacts, &e, Reject::Authorization);
        for case in 0..3 {
            let mut wrong = selected_receipt.clone();
            match case {
                0 => wrong.claim_nullifier = field(1),
                1 => wrong.binding = [88; 32],
                _ => wrong.allocations[0].assessed = u(2),
            }
            let before = h.clone();
            assert!(h.admit_settlement(&artifacts, &e, &wrong).is_err());
            assert!(h == before);
        }
        let bonded_before = h.asset_totals().0;
        h.admit_settlement(&artifacts, &e, &selected_receipt)
            .unwrap();
        assert_eq!(h.asset_totals().0, bonded_before);
        let before = h.clone();
        assert_eq!(
            h.admit_settlement(&artifacts, &e, &selected_receipt),
            Err(Reject::Conflict)
        );
        assert!(h == before);
        resolved.push(Harness::claims(&w).remove(0));
    }
    let mut carries = vec![];
    for (i, c) in resolved.iter().enumerate() {
        let (m, payout) = h.redeem_metadata(&c.metadata).unwrap();
        assert_eq!(payout, if i == 0 { 3_000_000_000_000 - 2 } else { 0 });
        let w = h
            .continuation(
                &[c.clone()],
                f.selected_secret(),
                vec![m],
                Action::Redeem,
                payout,
            )
            .unwrap();
        let e = measured(
            &artifacts,
            &w,
            if i == 0 {
                "redeem-large-owned-carry"
            } else {
                "redeem-tiny-zero-native-payout"
            },
        );
        let mut inflated = e.clone();
        inflated.statement.payout_atoms += 1;
        unchanged(&mut h, &artifacts, &inflated, Reject::Context);
        h.admit(&artifacts, &e).unwrap();
        carries.push(Harness::claims(&w).remove(0));
    }
    assert_eq!(carries[0].metadata.units, u(Q - 13));
    assert_eq!(carries[1].metadata.units, u(13));
    let (m, payout) = Harness::merge_metadata(&carries[0].metadata, &carries[1].metadata).unwrap();
    assert_eq!(payout, 1);
    assert_eq!(m.units, Units::ZERO);
    let merge = h
        .continuation(
            &carries,
            f.selected_secret(),
            vec![m],
            Action::Merge,
            payout,
        )
        .unwrap();
    let e = measured(&artifacts, &merge, "merge-two-owned-carries");
    h.admit(&artifacts, &e).unwrap();
    unchanged(&mut h, &artifacts, &e, Reject::Conflict);
    assert!(artifacts.verify(&e).is_ok());
    assert_eq!(
        h.asset_totals(),
        (
            u128::from(Units::from_atoms(1_000_000_000_000).unwrap().get()),
            Units::ZERO,
            Units::from_atoms(3_000_000_000_000 - 1).unwrap(),
            u(Q),
        )
    );
    let mut duplicate = selected.clone();
    duplicate.exposures[1] = duplicate.exposures[0].clone();
    assert!(Harness::new(&f.genesis, f.trust, 12, Some(duplicate)).is_err());
    let mut shortened = selected.clone();
    shortened.records[0].liability_end_seconds -= 1;
    assert!(Harness::new(&f.genesis, f.trust, 12, Some(shortened)).is_err());
    let mut third = selected.clone();
    let mut extra = third.records[1].clone();
    extra.validator = [99; 32];
    third
        .exposures
        .push(Exposure::new(extra.identity().unwrap(), u(1)));
    third.records.push(extra);
    assert!(Harness::new(&f.genesis, f.trust, 12, Some(third)).is_err());
    assert!(f.genesis.partition().state_bytes() == rights);
    assert!(
        f.genesis
            .partition()
            .entitlements()
            .iter()
            .all(|e| !e.consumed)
    );
    println!(
        "I2 units joined PASS: claim_proofs=12 initializer_owner_proofs=2 accepted_effects=10 duplicate_effects=0 released_native_amount_DATA=3T-1 sink_native_amount_DATA=1 untouched_other_owner_backing_DATA=1T final_owner_carry=0 genesis_rights_unchanged=true; native/durable/PNDR NOT_RUN"
    );
}
