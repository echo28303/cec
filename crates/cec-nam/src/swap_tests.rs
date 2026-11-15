use super::*;
use crate::proof::NoteTree;
use ff::PrimeField;
use halo2_proofs::dev::MockProver;
use sha2::{Digest, Sha256};
fn own(n: u64) -> FieldBytes {
    FieldBytes::from_field(note::owner(Fp::from(n)).unwrap())
}
fn intent(proof: Id, asset: Id, nonce: u8) -> NativeIntent {
    NativeIntent {
        context: Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof,
            policy: [4; 32],
        },
        terms: [5; 32],
        nonce: [nonce; 32],
        asset,
        principal: 100,
        claim_owner: own(22),
        refund_owner: own(33),
        condition: Sha256::digest([77; 32]).into(),
        refund_after: 500,
        funding_fee_cap: 9,
        claim_fee_cap: 8,
        refund_fee_cap: 7,
        native_bindings: [8; 32],
        external_bindings: [9; 32],
    }
}
fn ordinary(asset: Id, amount: u64, secret: u64) -> Opening {
    Opening::new(asset, amount, own(secret)).unwrap()
}
fn witness(opening: Opening, secret: u64, tree: &NoteTree, index: u32) -> SpendWitness {
    SpendWitness::new(opening, Fp::from(secret), tree.membership(index).unwrap()).unwrap()
}
fn fixture(branch: Branch, asset: Id) -> (Statement, ComponentCircuit, EscrowOpening, Opening) {
    let escrow = EscrowOpening::new(intent([3; 32], asset, 6)).unwrap();
    let principal = ordinary(asset, 120, 11);
    let fee = ordinary(note::NATIVE, 17, 44);
    let backing = if branch == Branch::Funding {
        principal.commitment().unwrap()
    } else {
        escrow.commitment().unwrap()
    };
    let tree = NoteTree::new(&[backing, fee.commitment().unwrap()]).unwrap();
    let mut p = crate::proof::empty();
    p.unknown = false;
    if branch == Branch::Funding {
        assign_spend(&mut p, 0, &witness(principal, 11, &tree, 0)).unwrap();
        p.outputs[0] = escrow.note();
        p.outputs[1] = crate::proof::circuit_note(&ordinary(asset, 20, 11));
        p.outputs[2] = crate::proof::circuit_note(&ordinary(note::NATIVE, 12, 44));
    } else {
        let m = tree.membership(0).unwrap();
        p.inputs[0] = Spend {
            note: escrow.note(),
            secret: Fp::ZERO,
            siblings: m.siblings.map(FieldBytes::field),
            right: [Fp::ZERO; 32],
        };
        p.outputs[0] = crate::proof::circuit_note(&ordinary(
            asset,
            100,
            if branch == Branch::Claim { 22 } else { 33 },
        ));
        p.outputs[1] = crate::proof::circuit_note(&ordinary(note::NATIVE, 12, 44));
    }
    assign_spend(&mut p, 1, &witness(fee, 44, &tree, 1)).unwrap();
    let payout = Opening {
        asset,
        amount: 100,
        owner: if branch == Branch::Claim {
            own(22)
        } else {
            own(33)
        },
        rho: FieldBytes::from_field(p.outputs[0].rho),
    };
    let (s, c) = assemble(
        AdmissionPolicy::HistoricalNam2,
        &escrow,
        branch,
        tree.root(),
        p,
        5,
        if branch == Branch::Claim {
            Some([77; 32])
        } else {
            None
        },
        [10; 32],
    )
    .unwrap();
    (s, c, escrow, payout)
}
fn instances(s: &Statement, c: &ComponentCircuit) -> Vec<Fp> {
    let mut p = s.public([0; 32]).unwrap();
    p[12..14].copy_from_slice(&c.payment.intent);
    p
}
fn satisfied(s: &Statement, c: &ComponentCircuit) -> bool {
    MockProver::run(K, c, vec![instances(s, c)])
        .unwrap()
        .verify()
        .is_ok()
}
#[test]
fn protected_constraint_boundaries() {
    let mut token = [0; 32];
    token[31] = 128;
    for branch in [Branch::Funding, Branch::Claim, Branch::Refund] {
        let (s, c, _, _) = fixture(branch, token);
        assert!(satisfied(&s, &c), "positive {branch:?}");
    }
}
fn rebind(s: &mut Statement, c: &mut ComponentCircuit) {
    c.payment.refresh_effects();
    if s.branch == Branch::Funding {
        c.payment.commitments[0] = s.escrow.field();
    } else {
        c.payment.nullifiers[0] = s.consumption.field();
    }
    s.nullifiers = c
        .payment
        .nullifiers
        .iter()
        .take_while(|x| **x != Fp::ZERO)
        .map(|x| FieldBytes::from_field(*x))
        .collect();
    s.outputs = c
        .payment
        .commitments
        .iter()
        .map(|x| FieldBytes::from_field(*x))
        .collect();
    while s.outputs.last().is_some_and(|x| x.is_zero()) {
        s.outputs.pop();
    }
    c.payment.intent = [Fp::ONE; 2];
}
#[test]
fn adversarial_witnesses_reach_constraints() {
    let mut asset = [0; 32];
    asset[31] = 128;
    let (s, c, _, _) = fixture(Branch::Claim, asset);
    let cases: Vec<(&str, Box<dyn Fn(&mut ComponentCircuit)>)> = vec![
        (
            "wrong beneficiary",
            Box::new(|c| c.payment.outputs[0].owner = own(99).field()),
        ),
        (
            "principal deduction",
            Box::new(|c| {
                c.payment.outputs[0].amount -= Fp::ONE;
                c.payment.outputs[1].amount += Fp::ONE;
            }),
        ),
        (
            "fee deficit",
            Box::new(|c| c.payment.outputs[1].amount += Fp::ONE),
        ),
        (
            "high asset bytes",
            Box::new(|c| c.payment.outputs[0].asset[1] += Fp::ONE),
        ),
        (
            "negative amount",
            Box::new(|c| c.payment.outputs[0].amount = -Fp::ONE),
        ),
        (
            "oversized asset limb",
            Box::new(|c| c.payment.outputs[0].asset[1] = Fp::from_u128(u128::MAX) + Fp::ONE),
        ),
        ("changed escrow rho", Box::new(|c| c.escrow.rho += Fp::ONE)),
        (
            "changed signed deadline",
            Box::new(|c| c.escrow.intent.refund_after += 1),
        ),
        (
            "changed native context",
            Box::new(|c| c.escrow.intent.context.policy[31] ^= 1),
        ),
        (
            "changed principal",
            Box::new(|c| c.escrow.intent.principal += 1),
        ),
        (
            "unconstrained equality",
            Box::new(|c| c.payment.equality_override = Some(Fp::ZERO)),
        ),
        (
            "ordinary backing substitution",
            Box::new(|c| {
                c.payment.inputs[0].note.owner = own(11).field();
                c.payment.inputs[0].secret = Fp::from(11);
            }),
        ),
    ];
    for (label, mutate) in cases {
        let mut bad = c.clone();
        let mut statement = s.clone();
        mutate(&mut bad);
        rebind(&mut statement, &mut bad);
        assert!(!satisfied(&statement, &bad), "{label}");
    }
    let mut public = instances(&s, &c);
    public[26] = Fp::from(Branch::Refund as u64);
    assert!(
        MockProver::run(K, &c, vec![public])
            .unwrap()
            .verify()
            .is_err(),
        "fixed branch instance"
    );
    let mut duplicate = c.clone();
    duplicate.payment.inputs[2] = duplicate.payment.inputs[1].clone();
    duplicate.payment.outputs[1].amount += Fp::from(17);
    let mut public = instances(&s, &c);
    public[4] = public[3];
    public[2 + INPUTS + 1] = duplicate.payment.outputs[1].commitment();
    assert!(
        MockProver::run(K, &duplicate, vec![public])
            .unwrap()
            .verify()
            .is_err(),
        "duplicate input nullifier"
    );
    let (mut sf, mut cf, _, _) = fixture(Branch::Funding, note::NATIVE);
    cf.payment.outputs[1].amount -= Fp::ONE;
    cf.payment.outputs[2].amount += Fp::ONE;
    rebind(&mut sf, &mut cf);
    assert!(!satisfied(&sf, &cf), "principal cannot pay fee group");
    let (mut sc, mut cc, _, _) = fixture(Branch::Claim, note::NATIVE);
    cc.payment.outputs[0].amount -= Fp::ONE;
    cc.payment.outputs[1].amount += Fp::ONE;
    rebind(&mut sc, &mut cc);
    assert!(
        !satisfied(&sc, &cc),
        "CEC principal deduction despite total conservation"
    );
    println!(
        "direct adversarial witness refusals: 16 (12 mutations, fixed mode, duplicate, funding group, CEC deduction)"
    );
}
#[test]
fn ordinary_transfer_cannot_create_or_spend_protected_backing() {
    let (s, c, escrow, _) = fixture(Branch::Funding, [0; 32]);
    // Attacker has all private funding inputs/secrets and the protected opening.
    let mut ordinary = c.payment.clone();
    ordinary.intent = [Fp::ONE, Fp::ONE];
    let mut public = ordinary.public();
    public[2 + INPUTS] = escrow.commitment().unwrap().field();
    assert!(
        MockProver::run(crate::circuit::K, &ordinary, vec![public])
            .unwrap()
            .verify()
            .is_err(),
        "ordinary creation must use ordinary commitment domain"
    );
    let (_, mut c, escrow, _) = fixture(Branch::Claim, [0; 32]);
    c.payment.inputs[0].note.owner = own(11).field();
    c.payment.inputs[0].secret = Fp::from(11);
    c.payment.intent = [Fp::ONE, Fp::ONE];
    c.payment.refresh_effects();
    assert!(
        MockProver::run(crate::circuit::K, &c.payment, vec![c.payment.public()])
            .unwrap()
            .verify()
            .is_err(),
        "known funder secret cannot open protected leaf under ordinary domain"
    );
    assert!(s.escrow != FieldBytes::from_field(ordinary.outputs[0].commitment()));
    assert!(
        escrow.consumption().unwrap()
            != FieldBytes::from_field(note::nullifier_hash(
                Fp::from(11),
                escrow.commitment().unwrap().field()
            ))
    );
}
#[test]
fn receipt_opening_is_an_ordinary_beneficiary_spend() {
    let mut asset = [0; 32];
    asset[31] = 128;
    for branch in [Branch::Claim, Branch::Refund] {
        let (s, _, _, payout) = fixture(branch, asset);
        assert!(payout.commitment().unwrap() == s.outputs[0]);
        let tree = NoteTree::new(&[s.outputs[0]]).unwrap();
        let secret = if branch == Branch::Claim { 22 } else { 33 };
        let input = witness(payout.clone(), secret, &tree, 0);
        let output = ordinary(asset, 100, 55);
        let mut payment = crate::proof::empty();
        payment.unknown = false;
        assign_spend(&mut payment, 0, &input).unwrap();
        payment.outputs[0] = crate::proof::circuit_note(&output);
        payment.root = tree.root().field();
        payment.intent = [Fp::ONE, Fp::ONE];
        payment.refresh_effects();
        MockProver::run(crate::circuit::K, &payment, vec![payment.public()])
            .unwrap()
            .assert_satisfied();
    }
}

#[test]
fn canonical_native_effect_projection() {
    let (s, _, _, _) = fixture(Branch::Funding, [0; 32]);
    let context = intent([3; 32], [0; 32], 6).context;
    let body = s
        .body(context.clone(), AdmissionPolicy::HistoricalNam2)
        .unwrap();
    body.validate().unwrap();
    let bytes = Candidate {
        body: body.clone(),
        proof: vec![7; 32],
        signature: None,
    }
    .encode()
    .unwrap();
    assert!(Candidate::decode(&bytes).is_ok());
    let mut malformed = bytes.clone();
    malformed.push(0);
    assert!(Candidate::decode(&malformed).is_err());
    assert!(Candidate::decode(b"NAM-swap-proof1").is_err());
    let mut old = s.encode().unwrap();
    old[13] = b'1';
    assert!(Statement::decode(&old).is_err());
    let mut omitted = s.clone();
    omitted.outputs[1] = FieldBytes::from_field(Fp::ZERO);
    let b = omitted
        .body(context.clone(), AdmissionPolicy::HistoricalNam2)
        .unwrap();
    assert!(b.outputs == vec![s.outputs[0], s.outputs[2]]);
    assert_eq!(b.outputs.len(), 2);
    b.validate().unwrap();
    for mutate in [0, 1, 2, 3] {
        let mut bad = body.clone();
        match mutate {
            0 => {
                bad.outputs.swap(0, 1);
            }
            1 => {
                bad.nullifiers.pop();
            }
            2 => {
                bad.outputs.push(bad.outputs[0]);
            }
            _ => {
                bad.fee += 1;
            }
        }
        assert!(bad.validate().is_err());
    }
    let mut bad = s.clone();
    bad.preimage = Some([77; 32]);
    assert!(bad.encode().is_err());
    let mut bad = s.clone();
    bad.nullifiers.push(s.nullifiers[0]);
    assert!(bad.encode().is_err());
    let mut bad = s.clone();
    bad.refund_after = MAX_REFUND_SECONDS + 1;
    assert!(bad.encode().is_err());
}
/// Recompute valid I/C/N and membership from hostile private intent, retaining
/// the original public predicate. This tests the new equality constraints rather
/// than rejection of a stale commitment or malformed serialized witness.
#[test]
fn hostile_private_intents_cannot_appoint_public_predicates() {
    for which in 0..7 {
        let (mut s, mut c, _, _) = fixture(Branch::Claim, [0; 32]);
        match which {
            0 => c.escrow.intent.context.policy[31] ^= 1,
            1 => c.escrow.intent.native_bindings[31] ^= 1,
            2 => c.escrow.intent.refund_after += 1,
            3 => c.escrow.intent.condition[31] ^= 1,
            4 => c.escrow.intent.claim_fee_cap = 4,
            5 => c.escrow.intent.terms = [0; 32],
            _ => c.escrow.intent.nonce = [0; 32],
        }
        // Direct circuit hash avoids host validate() for zero terms/nonce.
        let mut fields = [Fp::ZERO; 22];
        fields[0] = Fp::from(INTENT_TAG);
        fields[1..].copy_from_slice(&c.escrow.intent.fields());
        s.intent = FieldBytes::from_field(note::hash(fields));
        s.escrow = FieldBytes::from_field(note::hash([
            Fp::from(ESCROW_TAG),
            s.intent.field(),
            c.escrow.rho,
        ]));
        s.consumption =
            FieldBytes::from_field(note::hash([Fp::from(CONSUME_TAG), s.escrow.field()]));
        let fee_cm = FieldBytes::from_field(c.payment.inputs[1].note.commitment());
        let tree = NoteTree::new(&[s.escrow, fee_cm]).unwrap();
        s.root = tree.root();
        c.payment.root = s.root.field();
        for i in 0..2 {
            let m = tree.membership(i as u32).unwrap();
            c.payment.inputs[i].siblings = m.siblings.map(FieldBytes::field);
            c.payment.inputs[i].right =
                std::array::from_fn(|j| Fp::from(((m.position >> j) & 1) as u64));
        }
        c.payment.refresh_effects();
        c.payment.nullifiers[0] = s.consumption.field();
        s.nullifiers = c
            .payment
            .nullifiers
            .iter()
            .filter(|n| **n != Fp::ZERO)
            .map(|n| FieldBytes::from_field(*n))
            .collect();
        // Even when the attacker can select a new exact body intent, it cannot
        // supply a mismatching public predicate or a wrapped private cap deficit.
        c.payment.intent = [Fp::ONE; 2];
        assert!(!satisfied(&s, &c), "hostile predicate {which}");
    }
}
#[test]
#[ignore = "genuine native Halo2 proofs; selected explicitly for S03"]
fn real_native_public_paths() {
    use std::time::Instant;
    let start = Instant::now();
    let artifacts =
        Artifacts::shared(Arc::new(crate::proof::Artifacts::derive().unwrap())).unwrap();
    let prover = Prover::new(artifacts.clone()).unwrap();
    println!(
        "S03 setup_ms={} NAM={} swap={} source={} public_fields=34",
        start.elapsed().as_millis(),
        hex(artifacts.nam.identity()),
        hex(artifacts.identity),
        hex(artifacts.source)
    );
    let mut high = [0; 32];
    high[31] = 128;
    let mut count = 0;
    for asset in [note::NATIVE, high] {
        for branch in [Branch::Claim, Branch::Refund] {
            let intent = intent(artifacts.nam.identity(), asset, count + 1);
            let verifier =
                crate::proof::Verifier::new(intent.context.clone(), artifacts.nam.clone())
                    .unwrap()
                    .with_swap_bindings(intent.native_bindings);
            let escrow = EscrowOpening::new(intent).unwrap();
            let principal = ordinary(asset, 100, 11);
            let funding_fee = ordinary(note::NATIVE, 17, 44);
            let resolution_fee = ordinary(note::NATIVE, 17, 55);
            let mut cms = vec![
                principal.commitment().unwrap(),
                funding_fee.commitment().unwrap(),
                resolution_fee.commitment().unwrap(),
            ];
            let tree = NoteTree::new(&cms).unwrap();
            let fee_change = ordinary(note::NATIVE, 12, 44);
            let start = Instant::now();
            let funding = prover
                .fund(
                    AdmissionPolicy::HistoricalNam2,
                    &escrow,
                    witness(principal, 11, &tree, 0),
                    vec![witness(funding_fee, 44, &tree, 1)],
                    None,
                    &[fee_change],
                    5,
                )
                .unwrap();
            let bytes = funding.encode().unwrap();
            verifier.verify(&bytes).unwrap();
            assert_eq!(
                funding.body.outputs.len(),
                2,
                "zero placeholder must not append"
            );
            assert!(funding.body.outputs[0] == escrow.commitment().unwrap());
            assert!(
                !funding
                    .body
                    .nullifiers
                    .contains(&escrow.consumption().unwrap())
            );
            cms.extend(funding.body.outputs.iter());
            let funded = NoteTree::new(&cms).unwrap();
            let payout = ordinary(asset, 100, if branch == Branch::Claim { 22 } else { 33 });
            let resolution = prover
                .resolve(
                    AdmissionPolicy::HistoricalNam2,
                    &escrow,
                    branch,
                    funded.membership(3).unwrap(),
                    vec![witness(resolution_fee, 55, &funded, 2)],
                    &payout,
                    &[ordinary(note::NATIVE, 12, 55)],
                    5,
                    if branch == Branch::Claim {
                        Some([77; 32])
                    } else {
                        None
                    },
                )
                .unwrap();
            let raw = resolution.encode().unwrap();
            verifier.verify(&raw).unwrap();
            assert!(resolution.body.outputs[0] == payout.commitment().unwrap());
            assert!(
                resolution
                    .body
                    .nullifiers
                    .contains(&escrow.consumption().unwrap())
            );
            println!(
                "S03 branch={branch:?} high={} funding_proof={} resolution_proof={} wire={} prove_verify_ms={}",
                asset[31],
                funding.proof.len(),
                resolution.proof.len(),
                raw.len(),
                start.elapsed().as_millis()
            );
            let mut bad = resolution.clone();
            bad.body.kind = Kind::Transfer;
            assert!(verifier.verify(&bad.encode().unwrap()).is_err());
            let mut bad = resolution.clone();
            bad.proof.push(0);
            assert!(verifier.verify(&bad.encode().unwrap()).is_err());
            let mut bad = resolution.clone();
            bad.proof[0] ^= 1;
            assert!(verifier.verify(&bad.encode().unwrap()).is_err());
            let mut s = if let Kind::Swap { statement } = &resolution.body.kind {
                Statement::decode(statement).unwrap()
            } else {
                unreachable!()
            };
            s.refund_after += 1;
            let bad = Candidate {
                body: s
                    .body(
                        resolution.body.context.clone(),
                        AdmissionPolicy::HistoricalNam2,
                    )
                    .unwrap(),
                proof: resolution.proof.clone(),
                signature: None,
            };
            assert!(verifier.verify(&bad.encode().unwrap()).is_err());
            count += 2;
        }
    }
    println!("S03 genuine proofs={count}; backend tamper refusals=16");
}
fn hex(id: Id) -> String {
    id.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn unsorted_relation_slots_bind_sorted_native_union() {
    // Whole fresh fixtures make each ordering an independent half-probability
    // event. The bound prevents an accidental unbounded randomized test.
    let (s, c) = (0..64)
        .find_map(|_| {
            let (s, c, _, _) = fixture(Branch::Funding, note::NATIVE);
            (s.nullifiers[0].bytes() > s.nullifiers[1].bytes()).then_some((s, c))
        })
        .expect("fresh nullifier ordering fixture");
    let body = s
        .body(
            c.escrow.intent.context.clone(),
            AdmissionPolicy::HistoricalNam2,
        )
        .unwrap();
    assert!(body.nullifiers[0].bytes() < body.nullifiers[1].bytes());
    assert!(body.nullifiers[0] == s.nullifiers[1]);
    body.validate().unwrap();
    assert!(satisfied(&s, &c));
}

/// Codec and full-projection coverage only; proof validity belongs to the
/// genuine producer/verifier case below.
#[test]
fn native_admission_policy_projection_and_codec() {
    for branch in [Branch::Funding, Branch::Claim, Branch::Refund] {
        let (statement, _, escrow, _) = fixture(branch, note::NATIVE);
        let context = escrow.intent.context.clone();
        let historical = statement
            .body(context.clone(), AdmissionPolicy::HistoricalNam2)
            .unwrap();
        let policy_offset =
            historical.encode().unwrap().len() - 4 - statement.encode().unwrap().len();
        for admission in [
            AdmissionPolicy::NoExpiration,
            AdmissionPolicy::ThroughHeight(1),
            AdmissionPolicy::ThroughHeight(u64::MAX),
        ] {
            let body = statement.body(context.clone(), admission).unwrap();
            body.validate().unwrap();
            assert_ne!(historical.intent().unwrap(), body.intent().unwrap());
            let candidate = Candidate {
                body,
                proof: vec![1],
                signature: None,
            };
            let raw = candidate.encode().unwrap();
            assert_eq!(Candidate::decode(&raw).unwrap().body.admission, admission);
            let mut unknown = raw.clone();
            unknown[policy_offset] = 2;
            assert!(Candidate::decode(&unknown).is_err());
            let mut missing = raw.clone();
            missing.remove(policy_offset);
            assert!(Candidate::decode(&missing).is_err());
            if matches!(admission, AdmissionPolicy::ThroughHeight(_)) {
                let mut overflow = raw;
                overflow.insert(policy_offset + 9, 1);
                assert!(Candidate::decode(&overflow).is_err());
            }
            // Reconstructing the exact body must continue comparing every
            // contextual field and the complete ordered economic projection.
            for field in 0..5 {
                let mut bad = candidate.body.clone();
                match field {
                    0 => bad.context.policy[0] ^= 1,
                    1 => bad.root = FieldBytes::from_field(bad.root.field() + Fp::ONE),
                    2 => bad.nullifiers.clear(),
                    3 => bad.outputs.reverse(),
                    _ => bad.fee += 1,
                }
                assert!(statement.check_body(&bad, admission).is_err());
            }
        }
        assert!(
            statement
                .body(context, AdmissionPolicy::ThroughHeight(0))
                .is_err()
        );
    }
}

/// Genuine body-intent binding for each current policy and every branch. The
/// zero-fee resolutions have no ordinary ownership proof that could accidentally
/// supply the binding. Backing here is a synthetic component tree, not settlement.
#[test]
#[ignore = "B10-P5 genuine native admission-policy proofs; select explicitly"]
fn real_native_admission_policy_paths() {
    let artifacts =
        Artifacts::shared(Arc::new(crate::proof::Artifacts::derive().unwrap())).unwrap();
    let prover = Prover::new(artifacts.clone()).unwrap();
    for (index, admission) in [
        AdmissionPolicy::NoExpiration,
        AdmissionPolicy::ThroughHeight(9),
    ]
    .into_iter()
    .enumerate()
    {
        let intent = intent(artifacts.nam.identity(), note::NATIVE, index as u8 + 1);
        let verifier = crate::proof::Verifier::new(intent.context.clone(), artifacts.nam.clone())
            .unwrap()
            .with_swap_bindings(intent.native_bindings);
        let escrow = EscrowOpening::new(intent).unwrap();
        let principal = ordinary(note::NATIVE, 100, 11);
        let tree = NoteTree::new(&[principal.commitment().unwrap()]).unwrap();
        let funding = prover
            .fund(
                admission,
                &escrow,
                witness(principal, 11, &tree, 0),
                vec![],
                None,
                &[],
                0,
            )
            .unwrap();
        assert_policy_proof_binding(&verifier, &funding, admission);
        let funded = NoteTree::new(&[escrow.commitment().unwrap()]).unwrap();
        for branch in [Branch::Claim, Branch::Refund] {
            let payout = ordinary(
                note::NATIVE,
                100,
                if branch == Branch::Claim { 22 } else { 33 },
            );
            let resolution = prover
                .resolve(
                    admission,
                    &escrow,
                    branch,
                    funded.membership(0).unwrap(),
                    vec![],
                    &payout,
                    &[],
                    0,
                    (branch == Branch::Claim).then_some([77; 32]),
                )
                .unwrap();
            assert_eq!(resolution.body.fee, 0);
            assert!(resolution.body.nullifiers == vec![escrow.consumption().unwrap()]);
            assert!(resolution.body.outputs == vec![payout.commitment().unwrap()]);
            assert_policy_proof_binding(&verifier, &resolution, admission);
        }
    }
}
fn assert_policy_proof_binding(
    verifier: &crate::proof::Verifier,
    candidate: &Candidate,
    admission: AdmissionPolicy,
) {
    assert_eq!(candidate.body.admission, admission);
    let original = candidate.encode().unwrap();
    let decoded = Candidate::decode(&original).unwrap();
    assert_eq!(decoded.body.admission, admission);
    verifier.verify(&original).unwrap();
    for changed in [
        AdmissionPolicy::HistoricalNam2,
        AdmissionPolicy::NoExpiration,
        AdmissionPolicy::ThroughHeight(1),
        AdmissionPolicy::ThroughHeight(8),
        AdmissionPolicy::ThroughHeight(10),
        AdmissionPolicy::ThroughHeight(u64::MAX),
    ] {
        if changed == admission {
            continue;
        }
        let mut mutated = candidate.clone();
        mutated.body.admission = changed;
        // The shape is still valid. Only genuine proof verification owns the
        // refusal of a removed, extended, shortened or relabeled policy.
        let bytes = mutated.encode().unwrap();
        assert_ne!(
            candidate.body.intent().unwrap(),
            mutated.body.intent().unwrap()
        );
        assert_eq!(verifier.verify(&bytes).err(), Some(Reject::Proof));
    }
    let mut zero = candidate.clone();
    zero.body.admission = AdmissionPolicy::ThroughHeight(0);
    assert_eq!(zero.encode(), Err(Reject::Shape));
}
