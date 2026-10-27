use crate::{
    Reject,
    i2::*,
    i2_proof::{ADOPTION_K, CONTINUATION_K, Relation},
    i2_value::Rational as R,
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

fn field(x: u64) -> FieldBytes {
    FieldBytes::from_field(Fp::from(x))
}
fn metadata() -> Metadata {
    Metadata {
        pool: [9; 32],
        role: Role::SelfBond,
        class: Class::Pending,
        value: R::integer(3_000_000_000_000).unwrap(),
        effective_height: 12,
        maturity_seconds: 0,
        exposures: vec![],
    }
}
fn split(input: &Metadata, tiny: R) -> [Metadata; 2] {
    let mut a = input.clone();
    let mut b = input.clone();
    a.value = input.value.checked_sub(tiny).unwrap();
    b.value = tiny;
    // This fixture deliberately has source basis10/11 and destination basis1.
    // The consumer independently checks the exact proportion for every record.
    for (old, (x, y)) in input
        .exposures
        .iter()
        .zip(a.exposures.iter_mut().zip(&mut b.exposures))
    {
        let divisor = if old.basis == input.value {
            (1, 1)
        } else {
            (10, 11)
        };
        x.basis = a.value.mul_ratio(divisor.0, divisor.1).unwrap();
        y.basis = b.value.mul_ratio(divisor.0, divisor.1).unwrap();
    }
    [a, b]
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
fn mock(w: &Witness) -> bool {
    if w.statement.action == Action::Adopt {
        let c = Relation::<true>::new(w).unwrap();
        MockProver::run(ADOPTION_K, &c, vec![c.public.clone()])
            .unwrap()
            .verify()
            .is_ok()
    } else {
        let c = Relation::<false>::new(w).unwrap();
        MockProver::run(CONTINUATION_K, &c, vec![c.public.clone()])
            .unwrap()
            .verify()
            .is_ok()
    }
}
fn synthetic_witnesses() -> (Witness, Witness) {
    let secret = Fp::from(77);
    let profile = Artifacts::profile();
    let binding = [4; 32];
    let claim = Claim {
        owner: FieldBytes::from_field(note::owner_hash(secret)),
        origin: [5; 32],
        rho: field(6),
        metadata: metadata(),
    };
    let cm = claim.commitment(binding, profile).unwrap();
    let adoption = Witness {
        secret,
        input: None,
        membership: None,
        outputs: vec![claim.clone()],
        statement: Statement {
            binding,
            profile,
            action: Action::Adopt,
            entitlement: claim.origin,
            genesis_owner: claim.owner,
            root: field(0),
            nullifier: field(0),
            input: None,
            outputs: vec![(cm, claim.metadata.clone())],
        },
    };
    let tree = NoteTree::new(&[cm]).unwrap();
    let out = split(&claim.metadata, R::new(1, 13).unwrap())
        .into_iter()
        .enumerate()
        .map(|(i, m)| Claim {
            owner: claim.owner,
            origin: claim.origin,
            rho: field(10 + i as u64),
            metadata: m,
        })
        .collect::<Vec<_>>();
    let mut continuation = Witness {
        secret,
        input: Some(claim.clone()),
        membership: Some(tree.membership(0).unwrap()),
        outputs: out,
        statement: Statement {
            binding,
            profile,
            action: Action::Split,
            entitlement: [0; 32],
            genesis_owner: field(0),
            root: tree.root(),
            nullifier: claim.nullifier(binding, profile, secret).unwrap(),
            input: Some(claim.metadata.clone()),
            outputs: vec![],
        },
    };
    refresh(&mut continuation);
    (adoption, continuation)
}

#[test]
fn s04_i2_constraints_coherent_witnesses_and_integer_limbs() {
    // Synthetic relation checks only; genuine provenance is tested separately.
    let (a, c) = synthetic_witnesses();
    assert!(mock(&a));
    assert!(mock(&c));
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
    wrong.input.as_mut().unwrap().rho = field(44);
    wrong.statement.nullifier = wrong
        .input
        .as_ref()
        .unwrap()
        .nullifier(
            wrong.statement.binding,
            wrong.statement.profile,
            wrong.secret,
        )
        .unwrap();
    assert!(!mock(&wrong));
    let mut wrong = c.clone();
    wrong.outputs[0].rho = wrong.input.as_ref().unwrap().rho;
    refresh(&mut wrong);
    assert!(!mock(&wrong));
    let mut wrong = c.clone();
    wrong.secret = Fp::ZERO;
    assert!(!mock(&wrong));
    let mut limb = Relation::<true>::new(&a).unwrap();
    limb.public[0] = Fp::from_u128(u128::MAX) + Fp::ONE;
    assert!(
        MockProver::run(ADOPTION_K, &limb, vec![limb.public.clone()])
            .unwrap()
            .verify()
            .is_err()
    );
    limb.public[0] = -Fp::ONE;
    assert!(
        MockProver::run(ADOPTION_K, &limb, vec![limb.public.clone()])
            .unwrap()
            .verify()
            .is_err()
    );
    // Public money correctness belongs to admission, not this private relation.
    let mut inflation = c.clone();
    inflation.outputs[0].metadata.value = R::integer(4_000_000_000_000).unwrap();
    refresh(&mut inflation);
    assert!(mock(&inflation));
    println!(
        "I2 CONSTRAINTS: valid2, coherent-private/range refusals8, public-inflation private-relation PASS (admission must refuse)"
    );
}

#[test]
fn s04_i2_canonical_metadata_statement_and_classes() {
    for class in [Class::Pending, Class::Committed, Class::Active, Class::Exit] {
        let mut m = metadata();
        m.class = class;
        m.maturity_seconds = if class == Class::Exit { 604_900 } else { 0 };
        assert!(Metadata::decode(&m.encode().unwrap()).unwrap() == m);
    }
    let (a, c) = synthetic_witnesses();
    for w in [a, c] {
        let bytes = w.statement.encode().unwrap();
        assert!(Statement::decode(&bytes).unwrap() == w.statement);
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(Statement::decode(&trailing).is_err());
        let mut unsupported = bytes.clone();
        unsupported[5] = 2;
        assert!(Statement::decode(&unsupported).is_err());
        let mut field_wrap = bytes.clone();
        field_wrap[135..167].fill(255);
        assert!(Statement::decode(&field_wrap).is_err());
        assert!(Statement::decode(&bytes[..bytes.len() - 1]).is_err());
    }
    let mut b = metadata().encode().unwrap();
    b[80] = 255;
    assert!(Metadata::decode(&b).is_err());
    let mut b = metadata().encode().unwrap();
    b[40..56].copy_from_slice(&2u128.to_le_bytes());
    b[56..64].copy_from_slice(&2u64.to_le_bytes());
    assert!(Metadata::decode(&b).is_err());
    let mut b = metadata().encode().unwrap();
    b[56..64].fill(0);
    assert!(Metadata::decode(&b).is_err());
}

fn unchanged(h: &mut Harness, a: &Artifacts, e: &Evidence, expected: Reject) {
    let before = h.clone();
    assert_eq!(h.admit(a, e), Err(expected));
    assert!(*h == before);
}
fn measured(a: &Artifacts, w: &Witness, label: &str) -> Evidence {
    assert!(mock(w), "pre-proof constraints {label}");
    let started = Instant::now();
    let proof = a.prove(w).unwrap();
    let prove = started.elapsed();
    let started = Instant::now();
    a.verify(&proof).unwrap();
    let verify = started.elapsed();
    println!(
        "I2 {label}: prove_ms={} verify_ms={} proof_bytes={} statement_bytes={}",
        prove.as_millis(),
        verify.as_millis(),
        proof.proof.len(),
        proof.statement.encode().unwrap().len()
    );
    proof
}

#[test]
#[ignore = "bounded genuine initializer and joined proof sequence; run explicitly after constraints"]
fn s04_i2_genuine_authenticated_bridge_continuations_and_refusals() {
    let started = Instant::now();
    let nam = cec_nam::proof::Artifacts::derive().unwrap();
    println!("I2 NAM identity setup_ms={}", started.elapsed().as_millis());
    let started = Instant::now();
    let fixture = crate::i2_fixture::Fixture::new(nam.identity(), [31; 32]).unwrap();
    println!(
        "I2 authenticated initializer_ms={} owner_proofs=2",
        started.elapsed().as_millis()
    );
    assert!(fixture.selected().amount >= 1_000_000_000_000);
    assert!(fixture.selected().pool == fixture.pool().registration.pool);
    assert!(fixture.selected_pool == fixture.selected().pool);
    let totals = fixture.genesis.partition().totals();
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
    let rights_before = fixture.genesis.partition().state_bytes().to_vec();
    let mut base = Harness::new(&fixture.genesis, fixture.trust, 12, None).unwrap();
    let meta = base.initial_metadata(fixture.selected_entitlement).unwrap();
    let first_out = split(&meta, R::new(1, 13).unwrap());
    let selected_value = first_out[0].value;
    let records = vec![
        History {
            validator: fixture.selected_pool,
            start_height: 10,
            end_height: 19,
            liability_end_seconds: 605_800,
            total_basis: R::integer(3_000_000_000_000).unwrap(),
        },
        History {
            validator: [73; 32],
            start_height: 20,
            end_height: 20,
            liability_end_seconds: 606_800,
            total_basis: R::integer(3_000_000_000_000).unwrap(),
        },
    ];
    let mut exposures = vec![
        Exposure {
            history: records[0].identity().unwrap(),
            basis: selected_value.mul_ratio(10, 11).unwrap(),
        },
        Exposure {
            history: records[1].identity().unwrap(),
            basis: selected_value,
        },
    ];
    exposures.sort_by_key(|e| e.history);
    let selected = SelectedHistory {
        height: 20,
        input_metadata: first_out[0].identity().unwrap(),
        records,
        exposures,
    };
    base = Harness::new(&fixture.genesis, fixture.trust, 12, Some(selected.clone())).unwrap();
    let artifacts = Artifacts::derive().unwrap();
    println!(
        "I2 setup: adoption_ms={} continuation_ms={} profile={}",
        artifacts.adoption_setup.as_millis(),
        artifacts.continuation_setup.as_millis(),
        Artifacts::profile()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );

    // Artifact/context provenance is checked against separately retained pins.
    let mut bad = fixture.artifact_bytes.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(Genesis::authenticate(&bad, &fixture.trust).is_err());
    for trust in [
        Trust {
            artifact: [1; 32],
            ..fixture.trust
        },
        Trust {
            proof: [2; 32],
            ..fixture.trust
        },
        Trust {
            policy: [3; 32],
            ..fixture.trust
        },
    ] {
        assert!(Genesis::authenticate(&fixture.artifact_bytes, &trust).is_err());
        assert!(Harness::new(&fixture.genesis, trust, 12, None).is_err());
    }
    assert!(base.adoption([200; 32], fixture.selected_secret()).is_err());
    assert!(
        base.adoption(
            fixture.genesis.partition().locked().unwrap().identity,
            fixture.selected_secret()
        )
        .is_err()
    );
    let before = base.clone();
    let adopt = base
        .adoption(fixture.selected_entitlement, fixture.selected_secret())
        .unwrap();
    let alternate_adopt = base
        .adoption(fixture.selected_entitlement, fixture.selected_secret())
        .unwrap();
    let e0 = measured(&artifacts, &adopt, "adopt-3T");
    for mutation in 0..6 {
        let mut e = e0.clone();
        match mutation {
            0 => e.statement.binding = [20; 32],
            1 => e.statement.entitlement = [21; 32],
            2 => e.statement.outputs[0].1.pool = [22; 32],
            3 => e.statement.outputs[0].1.value = R::integer(4_000_000_000_000).unwrap(),
            4 => e.statement.outputs[0].1.role = Role::Delegation,
            _ => e.statement.genesis_owner = field(99),
        }
        assert!(artifacts.verify(&e).is_err());
        unchanged(
            &mut base,
            &artifacts,
            &e,
            if mutation == 1 {
                Reject::Authorization
            } else {
                Reject::Context
            },
        );
    }
    base.admit(&artifacts, &e0).unwrap();
    assert!(before != base);
    let claim = Harness::claims(&adopt).remove(0);
    let alternative = measured(&artifacts, &alternate_adopt, "adopt-new-randomness");
    assert!(alternative.proof != e0.proof);
    unchanged(&mut base, &artifacts, &alternative, Reject::Conflict);
    let mut invalid = e0.clone();
    invalid.proof.push(0);
    assert!(artifacts.verify(&invalid).is_err());

    let before_split = base.clone();
    let w1 = base
        .continuation(
            &claim,
            fixture.selected_secret(),
            first_out.clone(),
            Action::Split,
        )
        .unwrap();
    let alt = base
        .continuation(
            &claim,
            fixture.selected_secret(),
            split(&meta, R::new(1, 19).unwrap()),
            Action::Split,
        )
        .unwrap();
    let e1 = measured(&artifacts, &w1, "consume-adopted-split-13");
    // Coherent public inflation/self-bond/maturity is not owner authorization.
    for mutation in 0..5 {
        let mut wrong = w1.clone();
        match mutation {
            0 => wrong.outputs[0].metadata.value = R::integer(4_000_000_000_000).unwrap(),
            1 => wrong.outputs[0].metadata.role = Role::Delegation,
            2 => wrong.outputs[0].metadata.pool = [88; 32],
            3 => {
                wrong.outputs[0].metadata.class = Class::Exit;
                wrong.outputs[0].metadata.maturity_seconds = 1;
            }
            _ => wrong.outputs[0].metadata.effective_height = 11,
        }
        refresh(&mut wrong);
        assert!(mock(&wrong));
        unchanged(
            &mut base,
            &artifacts,
            &Evidence {
                statement: wrong.statement,
                proof: e1.proof.clone(),
            },
            if mutation == 0 {
                Reject::Bounds
            } else {
                Reject::Context
            },
        );
    }
    base.admit(&artifacts, &e1).unwrap();
    let alternative = measured(&artifacts, &alt, "same-input-different-split-19");
    assert!(e1.statement.nullifier == alternative.statement.nullifier);
    unchanged(&mut base, &artifacts, &alternative, Reject::Conflict);
    assert!(before_split != base);
    let retained = Harness::claims(&w1).remove(0);

    let mut active = retained.metadata.clone();
    active.class = Class::Active;
    active.exposures = selected.exposures.clone();
    let half = active.value.mul_ratio(1, 2).unwrap();
    let w2 = base
        .continuation(
            &retained,
            fixture.selected_secret(),
            split(&active, half),
            Action::AttachSelectedHistory,
        )
        .unwrap();
    let e2 = measured(&artifacts, &w2, "selected-two-exposure-attachment");
    // A different action cannot consume the selected input before attaching its
    // already-binding histories. The private proof relation itself is valid.
    let mut bypass = w2.clone();
    bypass.statement.action = Action::Split;
    for (out, m) in bypass
        .outputs
        .iter_mut()
        .zip(split(&retained.metadata, R::new(1, 17).unwrap()))
    {
        out.metadata = m;
    }
    refresh(&mut bypass);
    assert!(mock(&bypass));
    assert!(matches!(
        base.continuation(
            &retained,
            fixture.selected_secret(),
            split(&retained.metadata, R::new(1, 17).unwrap()),
            Action::Split
        ),
        Err(Reject::Authorization)
    ));
    unchanged(
        &mut base,
        &artifacts,
        &Evidence {
            statement: bypass.statement,
            proof: e2.proof.clone(),
        },
        Reject::Authorization,
    );
    // Selected history is authoritative DATA; owner substitutions cannot appoint
    // shorter windows or a later entrant record, even with coherent commitments.
    for mutation in 0..4 {
        let mut wrong = w2.clone();
        match mutation {
            0 => {
                wrong.outputs[0].metadata.exposures.remove(0);
            }
            1 => wrong.outputs[0].metadata.exposures[0].history = [92; 32],
            2 => wrong.outputs[0].metadata.exposures[0].basis = R::integer(1).unwrap(),
            _ => wrong.outputs[0].metadata.class = Class::Committed,
        }
        refresh(&mut wrong);
        assert!(mock(&wrong));
        unchanged(
            &mut base,
            &artifacts,
            &Evidence {
                statement: wrong.statement,
                proof: e2.proof.clone(),
            },
            if mutation == 1 || mutation == 2 {
                Reject::Bounds
            } else {
                Reject::Context
            },
        );
    }
    base.admit(&artifacts, &e2).unwrap();
    let exposed = Harness::claims(&w2).remove(0);
    assert_eq!(exposed.metadata.exposures.len(), 2);
    let w3 = base
        .continuation(
            &exposed,
            fixture.selected_secret(),
            split(&exposed.metadata, R::new(1, 17).unwrap()),
            Action::Split,
        )
        .unwrap();
    let e3 = measured(&artifacts, &w3, "consume-two-exposures-split-17");
    base.admit(&artifacts, &e3).unwrap();
    unchanged(&mut base, &artifacts, &e3, Reject::Conflict);
    assert!(artifacts.verify(&e3).is_ok()); // valid old proof; current state refuses.

    // Canonical history duplicates and shortened/rebound records refuse before
    // state changes. Earlier selected height cannot convert future power early.
    let mut duplicate = selected.clone();
    duplicate.exposures[1] = duplicate.exposures[0].clone();
    assert!(Harness::new(&fixture.genesis, fixture.trust, 12, Some(duplicate)).is_err());
    let mut shortened = selected.clone();
    shortened.records[0].liability_end_seconds -= 1;
    assert!(Harness::new(&fixture.genesis, fixture.trust, 12, Some(shortened)).is_err());
    let mut later = selected.clone();
    later.records[0].start_height = 18;
    assert!(Harness::new(&fixture.genesis, fixture.trust, 12, Some(later)).is_err());
    let mut early = selected.clone();
    early.height = 11;
    assert!(Harness::new(&fixture.genesis, fixture.trust, 12, Some(early)).is_err());
    assert!(fixture.genesis.partition().state_bytes() == rights_before);
    assert!(
        fixture
            .genesis
            .partition()
            .entitlements()
            .iter()
            .all(|e| !e.consumed)
    );
    assert_eq!(
        fixture.genesis.partition().totals().bonded,
        4_000_000_000_000
    );
    println!(
        "I2 joined PASS: genuine_claim_proofs=6 initializer_owner_proofs=2 successful_effects=4 duplicate_effects=0 backing_change=0 issuance_change=0; A01 finite reward closure BLOCKED; native/durability/PNDR NOT_RUN"
    );
}
