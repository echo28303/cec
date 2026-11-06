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
fn satisfied(s: &Statement, c: &ComponentCircuit) -> bool {
    MockProver::run(K, c, vec![s.public().unwrap()])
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
    c.payment.intent = note::asset_limbs(digest(b"NAM/swap-statement", &[&s.encode().unwrap()]));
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
    let mut public = s.public().unwrap();
    public[23] = Fp::from(Branch::Refund as u64);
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
    let mut public = s.public().unwrap();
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
fn canonical_component_encoding_refusals() {
    let (s, _, _, _) = fixture(Branch::Claim, [0; 32]);
    let e = Evidence {
        statement: s.clone(),
        proof: vec![7; 32],
    };
    let bytes = e.encode().unwrap();
    assert!(Evidence::decode(&bytes).is_ok());
    let mut malformed = bytes.clone();
    malformed.push(0);
    assert!(Evidence::decode(&malformed).is_err());
    assert!(Evidence::decode(&bytes[..bytes.len() - 1]).is_err());
    let mut malformed = bytes.clone();
    malformed[14] = b'2';
    assert!(Evidence::decode(&malformed).is_err());
    let mut malformed = s.encode().unwrap();
    malformed[14 + 64..14 + 96].fill(255);
    assert!(Statement::decode(&malformed).is_err());
    let mut malformed = s.clone();
    malformed.preimage = None;
    assert!(malformed.encode().is_err());
    let mut malformed = s.clone();
    malformed.nullifiers.push(s.nullifiers[0]);
    assert!(malformed.encode().is_err());
    let mut malformed = s;
    malformed.outputs.push(FieldBytes::from_field(Fp::ZERO));
    assert!(malformed.encode().is_err());
    assert!(
        Evidence {
            statement: fixture(Branch::Funding, [0; 32]).0,
            proof: vec![]
        }
        .encode()
        .is_err()
    );
}
fn hex(id: Id) -> String {
    id.iter().map(|x| format!("{x:02x}")).collect()
}
fn check_output_receipt(output: &Opening, secret: u64) {
    let tree = NoteTree::new(&[output.commitment().unwrap()]).unwrap();
    let input = witness(
        Opening::decode(&output.encode().unwrap()).unwrap(),
        secret,
        &tree,
        0,
    );
    let mut p = crate::proof::empty();
    p.unknown = false;
    assign_spend(&mut p, 0, &input).unwrap();
    p.outputs[0] = crate::proof::circuit_note(&ordinary(output.asset, output.amount, 55));
    p.root = tree.root().field();
    p.intent = [Fp::ONE, Fp::ONE];
    p.refresh_effects();
    MockProver::run(crate::circuit::K, &p, vec![p.public()])
        .unwrap()
        .assert_satisfied();
}
#[test]
#[ignore = "genuine Halo2 component proofs and measurements; explicitly selected for S02"]
fn real_component_paths() {
    use std::time::Instant;
    let start = Instant::now();
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let prover = Prover::new(artifacts.clone()).unwrap();
    println!(
        "SETUP ms={} K={} inputs={} outputs={} depth={} public_fields=24",
        start.elapsed().as_millis(),
        K,
        INPUTS,
        OUTPUTS,
        note::DEPTH
    );
    println!(
        "SWAP_ARTIFACT={} SWAP_SOURCE={} NAM_ARTIFACT={} NAM_SOURCE={}",
        hex(artifacts.identity()),
        hex(artifacts.source_identity()),
        hex(artifacts.nam.identity()),
        hex(artifacts.nam.source_identity())
    );
    println!(
        "LAYOUT_ID={} PARAMETER_BYTES={} PARAMETER_ID={}",
        hex(digest(b"NAM/swap-layout", &[LAYOUT])),
        artifacts.nam.parameter_bytes().len(),
        hex(digest(
            b"NAM/swap-parameters",
            &[artifacts.nam.parameter_bytes()]
        ))
    );
    let mut token = [0; 32];
    token[31] = 128;
    let mut real_proofs = 0;
    let mut verifier_negatives = 0;
    for asset in [note::NATIVE, token] {
        for branch in [Branch::Claim, Branch::Refund] {
            // Distinct synthetic histories for each terminal branch: fresh escrow,
            // funding inputs, fee inputs and local roots. No accepted ledger state.
            let intent = intent(artifacts.nam.identity(), asset, branch as u8 + 20);
            let escrow = EscrowOpening::new(intent.clone()).unwrap();
            let principal = ordinary(asset, 120, 11);
            let fee_input = ordinary(note::NATIVE, 17, 44);
            let tree = NoteTree::new(&[
                principal.commitment().unwrap(),
                fee_input.commitment().unwrap(),
            ])
            .unwrap();
            let change = ordinary(asset, 20, 11);
            let fee_change = ordinary(note::NATIVE, 12, 44);
            let begin = Instant::now();
            let funding = prover
                .fund(
                    &escrow,
                    witness(principal, 11, &tree, 0),
                    vec![witness(fee_input, 44, &tree, 1)],
                    Some(change),
                    &[fee_change],
                    5,
                )
                .unwrap();
            let proving = begin.elapsed();
            let bytes = funding.encode().unwrap();
            let verifier = Verifier::new(intent.context.clone(), artifacts.clone()).unwrap();
            let expected = Expectations {
                root: tree.root(),
                escrow: escrow.commitment().unwrap(),
                branch: Branch::Funding,
                native_time: 100,
            };
            let begin = Instant::now();
            let checked = verifier.verify(&bytes, &intent, &expected).unwrap();
            let verifying = begin.elapsed();
            assert!(checked.bytes() == bytes);
            assert!(checked.statement().escrow == escrow.commitment().unwrap());
            println!(
                "CASE {} funding-for-{branch:?} proof_bytes={} component_bytes={} prove_ms={} verify_ms={}",
                if asset == note::NATIVE {
                    "CEC"
                } else {
                    "HIGH-TOKEN"
                },
                funding.proof.len(),
                bytes.len(),
                proving.as_millis(),
                verifying.as_millis()
            );
            real_proofs += 1;
            // Only public protected commitment comes from verified funding. The
            // local tree below is explicitly fixture provenance, not finality.
            let resolution_fee = ordinary(note::NATIVE, 17, 44);
            let tree = NoteTree::new(&[
                checked.statement().escrow,
                resolution_fee.commitment().unwrap(),
            ])
            .unwrap();
            let recipient = if branch == Branch::Claim { 22 } else { 33 };
            let payout = ordinary(asset, 100, recipient);
            let change = ordinary(note::NATIVE, 12, 44);
            let begin = Instant::now();
            let resolution = prover
                .resolve(
                    &escrow,
                    branch,
                    tree.membership(0).unwrap(),
                    vec![witness(resolution_fee, 44, &tree, 1)],
                    &payout,
                    &[change],
                    5,
                    if branch == Branch::Claim {
                        Some([77; 32])
                    } else {
                        None
                    },
                )
                .unwrap();
            let proving = begin.elapsed();
            let bytes = resolution.encode().unwrap();
            let expected = Expectations {
                root: tree.root(),
                escrow: escrow.commitment().unwrap(),
                branch,
                native_time: if branch == Branch::Claim { 499 } else { 500 },
            };
            let begin = Instant::now();
            let checked = verifier.verify(&bytes, &intent, &expected).unwrap();
            let verifying = begin.elapsed();
            assert!(checked.bytes() == bytes);
            assert!(checked.statement().outputs[0] == payout.commitment().unwrap());
            assert!(checked.statement().consumption == funding.statement.consumption);
            check_output_receipt(&payout, recipient);
            println!(
                "CASE {} {branch:?} proof_bytes={} component_bytes={} prove_ms={} verify_ms={} principal=100 fee=5 fee_change=12",
                if asset == note::NATIVE {
                    "CEC"
                } else {
                    "HIGH-TOKEN"
                },
                resolution.proof.len(),
                bytes.len(),
                proving.as_millis(),
                verifying.as_millis()
            );
            real_proofs += 1;
            let wrong = Expectations {
                native_time: if branch == Branch::Claim { 500 } else { 499 },
                ..expected
            };
            assert!(verifier.verify(&bytes, &intent, &wrong).is_err());
            verifier_negatives += 1;
            if asset == note::NATIVE && branch == Branch::Claim {
                let check_bad = |e: Evidence| {
                    assert!(
                        verifier
                            .verify(&e.encode().unwrap(), &intent, &expected)
                            .is_err()
                    );
                };
                let clone = || Evidence {
                    statement: resolution.statement.clone(),
                    proof: resolution.proof.clone(),
                };
                let mut over_cap = clone();
                over_cap.statement.fee = intent.claim_fee_cap + 1;
                assert!(matches!(
                    verifier.verify(&over_cap.encode().unwrap(), &intent, &expected),
                    Err(Reject::Bounds)
                ));
                verifier_negatives += 1;
                let mut bad = clone();
                bad.statement.fee += 1;
                check_bad(bad);
                verifier_negatives += 1;
                let mut bad = clone();
                bad.statement.outputs[0] = ordinary(note::NATIVE, 100, 99).commitment().unwrap();
                check_bad(bad);
                verifier_negatives += 1;
                let mut bad = clone();
                bad.proof[0] ^= 1;
                check_bad(bad);
                verifier_negatives += 1;
                let mut bad = clone();
                bad.proof.pop();
                check_bad(bad);
                verifier_negatives += 1;
                let mut bad = clone();
                bad.proof.push(0);
                check_bad(bad);
                verifier_negatives += 1;
                let mut bad = clone();
                bad.statement.preimage = Some([76; 32]);
                check_bad(bad);
                verifier_negatives += 1;
                let mut bad = clone();
                bad.statement.profile[0] ^= 1;
                check_bad(bad);
                verifier_negatives += 1;
                let mut bad = clone();
                bad.statement.context[0] ^= 1;
                check_bad(bad);
                verifier_negatives += 1;
                let wrong = Expectations {
                    root: FieldBytes::from_field(Fp::ONE),
                    ..expected
                };
                assert!(verifier.verify(&bytes, &intent, &wrong).is_err());
                verifier_negatives += 1;
                let mut wrong = intent.clone();
                wrong.asset[31] ^= 1;
                assert!(verifier.verify(&bytes, &wrong, &expected).is_err());
                verifier_negatives += 1;
                let mut bad = clone();
                bad.statement.branch = Branch::Refund;
                bad.statement.preimage = None;
                let wrong = Expectations {
                    branch: Branch::Refund,
                    native_time: 500,
                    ..expected
                };
                assert!(
                    verifier
                        .verify(&bad.encode().unwrap(), &intent, &wrong)
                        .is_err()
                );
                verifier_negatives += 1;
                let mut bad = clone();
                bad.statement.consumption = FieldBytes::from_field(Fp::ONE);
                bad.statement.nullifiers[0] = bad.statement.consumption;
                check_bad(bad);
                verifier_negatives += 1;
                assert!(
                    crate::proof::Verifier::new(intent.context.clone(), artifacts.nam.clone())
                        .unwrap()
                        .verify(&bytes)
                        .is_err()
                );
                verifier_negatives += 1;
                let mut nfs = funding.statement.nullifiers.clone();
                nfs.sort_by_key(|x| x.bytes());
                let ordinary_candidate = crate::operation::Candidate {
                    body: crate::operation::Body {
                        context: intent.context.clone(),
                        root: funding.statement.root,
                        nullifiers: nfs,
                        outputs: funding.statement.outputs.clone(),
                        fee: 5,
                        kind: crate::operation::Kind::Transfer,
                    },
                    proof: funding.proof.clone(),
                    signature: None,
                };
                assert!(
                    crate::proof::Verifier::new(intent.context.clone(), artifacts.nam.clone())
                        .unwrap()
                        .verify(&ordinary_candidate.encode().unwrap())
                        .is_err()
                );
                verifier_negatives += 1;
                // Same intent, different rho, both leaves under one fixture root.
                let other = EscrowOpening::new(intent.clone()).unwrap();
                let fee = ordinary_note_fee();
                let shared = NoteTree::new(&[
                    escrow.commitment().unwrap(),
                    other.commitment().unwrap(),
                    fee.commitment().unwrap(),
                ])
                .unwrap();
                let evidence = prover
                    .resolve(
                        &other,
                        Branch::Claim,
                        shared.membership(1).unwrap(),
                        vec![witness(fee, 44, &shared, 2)],
                        &payout,
                        &[ordinary(note::NATIVE, 12, 44)],
                        5,
                        Some([77; 32]),
                    )
                    .unwrap();
                let alternate_bytes = evidence.encode().unwrap();
                let matching = Expectations {
                    root: shared.root(),
                    escrow: other.commitment().unwrap(),
                    ..expected
                };
                assert!(
                    verifier
                        .verify(&alternate_bytes, &intent, &matching)
                        .is_ok()
                );
                let mismatched = Expectations {
                    escrow: escrow.commitment().unwrap(),
                    ..matching
                };
                assert!(
                    verifier
                        .verify(&alternate_bytes, &intent, &mismatched)
                        .is_err()
                );
                verifier_negatives += 1;
                real_proofs += 1;
                // A canonical exact-principal funding may omit principal change;
                // its distinguished output1 zero is bound by the proof statement.
                let exact = ordinary(asset, 100, 11);
                let fee = ordinary_note_fee();
                let t = NoteTree::new(&[exact.commitment().unwrap(), fee.commitment().unwrap()])
                    .unwrap();
                let exact_escrow = EscrowOpening::new(intent.clone()).unwrap();
                let f = prover
                    .fund(
                        &exact_escrow,
                        witness(exact, 11, &t, 0),
                        vec![witness(fee, 44, &t, 1)],
                        None,
                        &[ordinary(note::NATIVE, 12, 44)],
                        5,
                    )
                    .unwrap();
                assert!(f.statement.outputs[1].is_zero());
                let expect = Expectations {
                    root: t.root(),
                    escrow: exact_escrow.commitment().unwrap(),
                    branch: Branch::Funding,
                    native_time: 100,
                };
                assert!(
                    verifier
                        .verify(&f.encode().unwrap(), &intent, &expect)
                        .is_ok()
                );
                real_proofs += 1;
            }
        }
    }
    println!(
        "REAL_PROOFS={real_proofs} COMPLETE_VERIFIER_REFUSALS={verifier_negatives}; fixture roots and synthetic native times only; no ledger settlement"
    );
}
fn ordinary_note_fee() -> Opening {
    ordinary(note::NATIVE, 17, 44)
}
#[test]
fn exact_backing_membership_and_common_consumption() {
    let (mut s, mut c, escrow, _) = fixture(Branch::Claim, note::NATIVE);
    let mut ordinary_leaf = c.payment.inputs[0].note.clone();
    ordinary_leaf.owner = own(11).field();
    let tree = NoteTree::new(&[
        FieldBytes::from_field(ordinary_leaf.commitment()),
        FieldBytes::from_field(c.payment.inputs[1].note.commitment()),
    ])
    .unwrap();
    for i in 0..2 {
        let m = tree.membership(i as u32).unwrap();
        c.payment.inputs[i].siblings = m.siblings.map(FieldBytes::field);
        c.payment.inputs[i].right =
            std::array::from_fn(|l| Fp::from(((m.position >> l) & 1) as u64));
    }
    s.root = tree.root();
    c.payment.root = tree.root().field();
    rebind(&mut s, &mut c);
    assert!(
        !satisfied(&s, &c),
        "ordinary leaf cannot back a protected opening even with exact principal and valid fee membership"
    );
    let (mut s, mut c, _, _) = fixture(Branch::Claim, note::NATIVE);
    assert!(satisfied(&s, &c));
    let before = s.consumption;
    let old_root = s.root;
    let new_tree = NoteTree::new(&[
        s.escrow,
        FieldBytes::from_field(c.payment.inputs[1].note.commitment()),
        ordinary(note::NATIVE, 1, 66).commitment().unwrap(),
    ])
    .unwrap();
    for i in 0..2 {
        let m = new_tree.membership(i as u32).unwrap();
        c.payment.inputs[i].siblings = m.siblings.map(FieldBytes::field);
        c.payment.inputs[i].right =
            std::array::from_fn(|l| Fp::from(((m.position >> l) & 1) as u64));
    }
    s.root = new_tree.root();
    c.payment.root = s.root.field();
    assert!(s.root != old_root);
    s.fee = 4;
    c.payment.fee = Fp::from(4);
    c.payment.outputs[1].amount += Fp::ONE;
    c.escrow.branch = Branch::Refund;
    s.branch = Branch::Refund;
    s.preimage = None;
    c.payment.outputs[0].owner = c.escrow.intent.refund_owner.field();
    c.payment.outputs[0].rho += Fp::ONE;
    rebind(&mut s, &mut c);
    assert!(satisfied(&s, &c));
    assert!(s.consumption == before);
    // Commitment-derived identity is independent of branch, output randomness,
    // proof randomness, fee and observation tree. The ledger exclusion is S03.
    let identity = escrow.consumption().unwrap();
    let cm = escrow.commitment().unwrap();
    assert!(identity == FieldBytes::from_field(note::hash([Fp::from(CONSUME_TAG), cm.field()])));
}
