//! Direct joined-relation diagnostics. Synthetic secrets only; no builder or
//! parser can mask the enforcing circuit boundary in these cases.
use crate::circuit::{K, Note, Payment, Spend};
use crate::note::{DEPTH, INPUTS, OUTPUTS, TREE_TAG, hash, owner_hash as owner};
use ff::{Field, PrimeField};
use halo2_proofs::dev::MockProver;
use pasta_curves::Fp;
use rand::{rand_core::UnwrapErr, rngs::SysRng};

fn random() -> Fp {
    Fp::random(&mut UnwrapErr(SysRng))
}
pub fn note(asset: [Fp; 2], amount: u64, recipient: Fp) -> Note {
    Note {
        active: Fp::ONE,
        asset,
        amount: Fp::from(amount),
        owner: owner(recipient),
        rho: random(),
    }
}
pub fn tree(p: &mut Payment) {
    let mut nodes: Vec<_> = p
        .inputs
        .iter()
        .map(|s| {
            if s.note.active == Fp::ONE {
                s.note.commitment()
            } else {
                Fp::ZERO
            }
        })
        .collect();
    nodes.push(Fp::ZERO);
    let mut empty = Fp::ZERO;
    for level in 0..DEPTH {
        for i in 0..INPUTS {
            let index = i >> level;
            p.inputs[i].siblings[level] = nodes.get(index ^ 1).copied().unwrap_or(empty);
            p.inputs[i].right[level] = Fp::from((index & 1) as u64);
        }
        nodes = (0..nodes.len().div_ceil(2))
            .map(|i| {
                hash([
                    Fp::from(TREE_TAG),
                    Fp::from(level as u64),
                    nodes[2 * i],
                    nodes.get(2 * i + 1).copied().unwrap_or(empty),
                ])
            })
            .collect();
        empty = hash([Fp::from(TREE_TAG), Fp::from(level as u64), empty, empty]);
    }
    p.root = nodes[0];
    p.refresh_effects();
}
fn payment(ins: Vec<Note>, outs: Vec<Note>, fee: u64, secret: Fp) -> Payment {
    let mut p = Payment {
        inputs: std::array::from_fn(|i| Spend {
            note: ins.get(i).cloned().unwrap_or_default(),
            secret: if i < ins.len() { secret } else { Fp::ZERO },
            siblings: [Fp::ZERO; DEPTH],
            right: [Fp::ZERO; DEPTH],
        }),
        outputs: std::array::from_fn(|i| outs.get(i).cloned().unwrap_or_default()),
        fee: Fp::from(fee),
        stake_principal: Fp::ZERO,
        stake_owner: Fp::ZERO,
        stake_blinding: Fp::ZERO,
        stake_public_owner: Fp::ZERO,
        root: Fp::ZERO,
        nullifiers: [Fp::ZERO; INPUTS],
        commitments: [Fp::ZERO; OUTPUTS],
        intent: [Fp::from(1), Fp::from(2)],
        contribution: Fp::ZERO,
        mint: Fp::ZERO,
        burn: Fp::ZERO,
        supply_asset: [Fp::ZERO; 2],
        supply_delta: Fp::ZERO,
        equality_override: None,
        unknown: false,
    };
    tree(&mut p);
    p
}
pub fn mixed() -> Payment {
    let s = Fp::from(11);
    let r1 = Fp::from(22);
    let r2 = Fp::from(33);
    let c = [Fp::ZERO; 2];
    let a = [Fp::from(101), Fp::from(1234)];
    let b = [Fp::from(202), Fp::from(5678)];
    payment(
        vec![note(c, 1000, s), note(a, 700, s), note(b, 900, s)],
        vec![
            note(c, 100, r1),
            note(c, 893, s),
            note(a, 200, r1),
            note(a, 150, r2),
            note(a, 350, s),
            note(b, 300, r1),
            note(b, 600, s),
        ],
        7,
        s,
    )
}
pub fn fragmented() -> Payment {
    let s = Fp::from(44);
    let r1 = Fp::from(55);
    let r2 = Fp::from(66);
    let a = [Fp::from(101), Fp::from(1234)];
    let b = [Fp::from(202), Fp::from(5678)];
    payment(
        vec![note(a, 300, s), note(a, 400, s), note(b, 900, s)],
        vec![
            note(a, 200, r1),
            note(a, 150, r2),
            note(a, 350, s),
            note(b, 300, r1),
            note(b, 600, s),
        ],
        0,
        s,
    )
}
pub fn contribution() -> Payment {
    let s = Fp::from(77);
    let c = [Fp::ZERO; 2];
    let mut p = payment(vec![note(c, 100, s)], vec![note(c, 97, s)], 3, s);
    p.contribution = Fp::ONE;
    p
}
pub struct Case {
    pub name: &'static str,
    pub payment: Payment,
    pub constraints: bool,
}
pub fn cases() -> Vec<Case> {
    let m = mixed();
    let z = fragmented();
    let f = contribution();
    let mut cases = vec![
        Case {
            name: "mixed",
            payment: m.clone(),
            constraints: true,
        },
        Case {
            name: "fragmented-zero-fee",
            payment: z.clone(),
            constraints: true,
        },
        Case {
            name: "separate-contribution",
            payment: f.clone(),
            constraints: true,
        },
    ];
    let mut add = |name, payment, constraints| {
        cases.push(Case {
            name,
            payment,
            constraints,
        })
    };
    let mut p = m.clone();
    p.outputs[4].amount -= Fp::ONE;
    p.outputs[6].amount += Fp::ONE;
    p.refresh_effects();
    add("cross-asset-inflation", p, false);
    let mut p = m.clone();
    p.outputs[6].asset = [Fp::from(999), Fp::from(888)];
    p.refresh_effects();
    add("output-only-asset", p, false);
    let mut p = m.clone();
    p.inputs[1].note.asset[0] += Fp::ONE;
    add("substituted-input-asset", p, false);
    let mut p = m.clone();
    p.inputs[1].note.amount += Fp::ONE;
    add("substituted-input-amount", p, false);
    let mut p = m.clone();
    p.inputs[1].note.amount += Fp::ONE;
    p.outputs[4].amount += Fp::ONE;
    p.refresh_effects();
    add("balanced-substituted-input-amount", p, false);
    let mut p = m.clone();
    let old = p.inputs[1].note.asset;
    let new = [Fp::from(777), Fp::from(888)];
    p.inputs[1].note.asset = new;
    for n in &mut p.outputs {
        if n.asset == old {
            n.asset = new;
        }
    }
    p.refresh_effects();
    add("balanced-substituted-input-asset", p, false);
    let mut p = m.clone();
    p.inputs[1].secret += Fp::ONE;
    p.refresh_effects();
    add("wrong-owner-secret", p, false);
    let mut p = m.clone();
    p.root += Fp::ONE;
    add("wrong-root", p, false);
    let mut p = m.clone();
    p.inputs[1].siblings[17] += Fp::ONE;
    add("wrong-membership-path", p, false);
    let mut p = m.clone();
    p.inputs[1].right[17] = Fp::from(2);
    add("nonboolean-path", p, false);
    let mut p = m.clone();
    p.outputs[2].asset[0] += Fp::ONE;
    add("unbound-output-asset", p, false);
    let mut p = m.clone();
    p.outputs[2].amount += Fp::ONE;
    add("unbound-output-amount", p, false);
    let mut p = m.clone();
    p.outputs[2].owner += Fp::ONE;
    add("unbound-output-owner", p, false);
    let mut p = m.clone();
    p.outputs[1].amount += Fp::from(7);
    p.outputs[4].amount -= Fp::from(7);
    p.refresh_effects();
    add("token-funded-cec-fee", p, false);
    let mut p = m.clone();
    p.outputs[1].amount += Fp::ONE;
    p.refresh_effects();
    add("cec-deficit", p, false);
    let mut p = z.clone();
    p.fee = Fp::ONE;
    p.outputs[2].amount -= Fp::ONE;
    p.refresh_effects();
    add("no-cec-token-funded-fee", p, false);
    let mut p = m.clone();
    p.fee = Fp::from_u128(1u128 << 64);
    add("oversized-fee", p, false);
    let mut p = f.clone();
    p.inputs[0].note.amount = Fp::from(u64::MAX);
    p.outputs[0].amount = Fp::from(u64::MAX - 3);
    tree(&mut p);
    add("maximum-amount", p, true);
    let mut p = f.clone();
    p.inputs[0].note.amount = Fp::from(u64::MAX);
    p.outputs[0] = Note::default();
    p.fee = Fp::from(u64::MAX);
    tree(&mut p);
    add("maximum-fee", p, true);
    let mut p = f.clone();
    p.inputs[0].note.amount = -Fp::ONE;
    p.outputs[0].amount = -Fp::from(4);
    tree(&mut p);
    add("negative-modular-balance", p, false);
    let mut p = f.clone();
    p.inputs[0].note.amount = Fp::from_u128(1u128 << 64);
    p.outputs[0].amount = p.inputs[0].note.amount - Fp::from(3);
    tree(&mut p);
    add("oversized-modular-balance", p, false);
    let mut p = z.clone();
    for s in &mut p.inputs {
        s.note.amount = Fp::from(u64::MAX);
    }
    p.outputs[0].amount = Fp::from(u64::MAX);
    p.outputs[1].amount = Fp::from(u64::MAX - 1);
    p.outputs[2].amount = Fp::ONE;
    p.outputs[3].amount = Fp::from(u64::MAX - 1);
    p.outputs[4].amount = Fp::ONE;
    tree(&mut p);
    add("aggregate-above-u64", p, true);
    let mut p = m.clone();
    p.equality_override = Some(Fp::ZERO);
    add("inconsistent-equality-bit", p, false);
    let mut p = m.clone();
    p.outputs[2].active = Fp::ZERO;
    p.refresh_effects();
    add("omitted-output-selector", p, false);
    let mut p = z.clone();
    p.outputs[5].amount = Fp::ONE;
    p.refresh_effects();
    add("dummy-hidden-value", p, false);
    let mut p = z.clone();
    p.commitments[5] = Fp::from(12);
    add("dummy-spendable-effect", p, false);
    let mut p = m.clone();
    p.inputs[0].note.active = Fp::ZERO;
    p.refresh_effects();
    add("inactive-input-bypass", p, false);
    let mut p = m.clone();
    p.outputs[0].active = Fp::from(2);
    add("nonboolean-selector", p, false);
    let mut p = m.clone();
    p.nullifiers[0] += Fp::ONE;
    add("chosen-nullifier", p, false);
    let mut p = z.clone();
    p.inputs[1] = p.inputs[0].clone();
    p.outputs[2].amount = Fp::from(250);
    tree(&mut p);
    add("duplicate-input-circuit-only", p, false);
    let mut p = m.clone();
    p.outputs[2].owner = owner(Fp::from(987));
    p.outputs[2].rho = random();
    p.outputs[1].amount -= Fp::ONE;
    p.fee += Fp::ONE;
    p.refresh_effects();
    assert_eq!(p.nullifiers, m.nullifiers);
    add("same-input-new-recipients-fee", p, true);
    let mut p = m.clone();
    p.inputs[0].siblings[31] += Fp::ONE;
    // All three paths have the same outer sibling; updates the current root without changing leaves.
    for i in 1..INPUTS {
        p.inputs[i].siblings[31] = p.inputs[0].siblings[31];
    }
    let mut node = p.inputs[0].note.commitment();
    for level in 0..DEPTH {
        node = hash([
            Fp::from(TREE_TAG),
            Fp::from(level as u64),
            node,
            p.inputs[0].siblings[level],
        ]);
    }
    p.root = node;
    p.refresh_effects();
    assert_eq!(p.nullifiers, m.nullifiers);
    add("same-input-alternate-root", p, true);
    let mut p = z.clone();
    p.outputs[5] = note([Fp::from(999), Fp::from(888)], 0, Fp::from(1));
    p.refresh_effects();
    add("zero-value-asset-invention", p, false);
    let mut p = m.clone();
    let old = p.inputs[1].note.asset;
    let new = [Fp::from_u128(u128::MAX), Fp::from_u128(u128::MAX)];
    p.inputs[1].note.asset = new;
    for n in &mut p.outputs {
        if n.asset == old {
            n.asset = new;
        }
    }
    tree(&mut p);
    add("other-full-width-private-id", p, true);
    let mut p = m.clone();
    p.outputs[4].asset[1] += Fp::ONE;
    p.refresh_effects();
    add("high-limb-asset-distinction", p, false);
    let mut p = m.clone();
    p.inputs[1].note.asset[0] = Fp::from_u128(1u128 << 127) * Fp::from(2);
    for n in &mut p.outputs {
        if n.asset == m.inputs[1].note.asset {
            n.asset = p.inputs[1].note.asset;
        }
    }
    tree(&mut p);
    add("oversized-asset-limb", p, false);
    let mut p = z.clone();
    p.outputs.swap(4, 5);
    p.refresh_effects();
    add("output-padding-hole", p, false);
    let mut p = f.clone();
    p.inputs.swap(0, 1);
    tree(&mut p);
    add("input-padding-hole", p, false);
    let mut p = f.clone();
    p.contribution = Fp::from(2);
    add("nonboolean-contribution-kind", p, false);
    let mut p = m.clone();
    p.contribution = Fp::ONE;
    add("contribution-carries-token-value", p, false);
    let mut p = f.clone();
    p.inputs[0].secret = Fp::ZERO;
    p.inputs[0].note.owner = owner(Fp::ZERO);
    tree(&mut p);
    add("self-consistent-zero-spending-secret", p, false);
    let mut p = m.clone();
    p.inputs[1].note.owner += Fp::ONE;
    p.refresh_effects();
    add("detached-input-owner", p, false);
    let mut p = m.clone();
    p.outputs[2].rho += Fp::ONE;
    add("detached-output-randomness", p, false);
    cases
}

#[test]
fn direct_joined_relation_witnesses() {
    let cases = cases();
    assert_eq!(cases.len(), 46);
    let mut accepted = 0;
    let mut refused = 0;
    for case in cases {
        // No convenience constructor validation or outer signature intervenes.
        let result = MockProver::run(K, &case.payment, vec![case.payment.public()])
            .expect("selected complete circuit fits its retained row bound")
            .verify();
        assert_eq!(
            result.is_ok(),
            case.constraints,
            "case {}: {:?}",
            case.name,
            result
        );
        accepted += usize::from(case.constraints);
        refused += usize::from(!case.constraints);
    }
    println!("direct joined witnesses: {accepted} satisfied, {refused} refused");
}

#[test]
fn intent_instances_are_copy_bound() {
    let p = mixed();
    for index in [2 + INPUTS + OUTPUTS, 3 + INPUTS + OUTPUTS] {
        let mut public = p.public();
        public[index] += Fp::ONE;
        assert!(
            MockProver::run(K, &p, vec![public])
                .unwrap()
                .verify()
                .is_err()
        );
    }
}

fn supply_mint() -> Payment {
    let a = [Fp::from_u128(u128::MAX), Fp::from_u128(u128::MAX)];
    let mut p = payment(vec![], vec![note(a, 80, Fp::from(22))], 0, Fp::ZERO);
    p.mint = Fp::ONE;
    p.supply_asset = a;
    p.supply_delta = Fp::from(80);
    p
}
fn supply_burn() -> Payment {
    let a = supply_mint().supply_asset;
    let s = Fp::from(11);
    let mut p = payment(
        vec![note(a, 30, s), note([Fp::ZERO; 2], 1000, s)],
        vec![note(a, 10, s), note([Fp::ZERO; 2], 993, s)],
        7,
        s,
    );
    p.burn = Fp::ONE;
    p.supply_asset = a;
    p.supply_delta = Fp::from(20);
    p
}
#[test]
fn direct_supply_relation_witnesses() {
    let mint = supply_mint();
    let burn = supply_burn();
    let mut cases = vec![
        ("mint-zero-input", mint.clone(), true),
        ("burn-token-cec-change", burn.clone(), true),
    ];
    let mut add = |name, p, valid| cases.push((name, p, valid));
    let mut p = burn.clone();
    p.inputs[1] = Spend {
        note: Note::default(),
        secret: Fp::ZERO,
        siblings: [Fp::ZERO; DEPTH],
        right: [Fp::ZERO; DEPTH],
    };
    p.outputs = std::array::from_fn(|_| Note::default());
    p.fee = Fp::ZERO;
    p.supply_delta = Fp::from(30);
    tree(&mut p);
    add("full-burn-no-output", p.clone(), true);
    let full = p;
    let mut p = mint.clone();
    p.supply_asset[1] -= Fp::ONE;
    add("mint-wrong-high-asset-limb", p, false);
    let mut p = mint.clone();
    p.supply_delta += Fp::ONE;
    add("mint-public-hidden-delta", p, false);
    let mut p = mint.clone();
    p.mint = Fp::ZERO;
    add("mint-relabeled-transfer", p, false);
    let mut p = mint.clone();
    p.mint = Fp::ZERO;
    p.burn = Fp::ONE;
    add("mint-relabeled-burn", p, false);
    let mut p = mint.clone();
    p.outputs[0].asset = [Fp::ZERO; 2];
    p.supply_asset = [Fp::ZERO; 2];
    p.refresh_effects();
    add("native-mint", p, false);
    let mut p = mint.clone();
    p.inputs[0] = burn.inputs[0].clone();
    tree(&mut p);
    add("mint-inactive-spend-bypass", p, false);
    let mut p = mint.clone();
    p.outputs[1] = note([Fp::from(99), Fp::from(88)], 1, Fp::from(22));
    p.refresh_effects();
    add("mint-unrelated-token", p, false);
    let mut p = mint.clone();
    p.fee = Fp::ONE;
    add("unfunded-mint-fee", p, false);
    let mut p = mint.clone();
    p.supply_delta = -Fp::ONE;
    add("negative-public-delta", p, false);
    let mut p = mint.clone();
    p.supply_delta = Fp::from_u128(1u128 << 127) * Fp::from(2);
    add("oversized-public-delta", p, false);
    let mut p = mint.clone();
    p.outputs[0].amount = Fp::from_u128(1u128 << 64);
    p.supply_delta = p.outputs[0].amount;
    p.refresh_effects();
    add("u64-output-truncation", p, false);
    let mut p = mint.clone();
    p.outputs[0].amount = Fp::ZERO;
    p.supply_delta = Fp::ZERO;
    p.refresh_effects();
    add("zero-note-zero-delta", p, false);
    let mut p = mint.clone();
    p.outputs[1] = p.outputs[0].clone();
    p.supply_delta = Fp::from(160);
    p.refresh_effects();
    add("duplicate-minted-output", p, false);
    let mut p = mint.clone();
    p.outputs[1].amount = Fp::ONE;
    p.refresh_effects();
    add("inactive-mint-output-value", p, false);
    let mut p = mint.clone();
    p.outputs[0].amount = Fp::from(u64::MAX);
    p.outputs[1] = note(p.supply_asset, u64::MAX, Fp::from(22));
    p.supply_delta = Fp::from_u128(2 * u64::MAX as u128);
    p.refresh_effects();
    add("mint-public-above-u64", p, true);
    let mut p = burn.clone();
    p.supply_asset[0] -= Fp::ONE;
    add("burn-unrelated-public-asset", p, false);
    let mut p = burn.clone();
    p.inputs[0].secret += Fp::ONE;
    p.refresh_effects();
    add("burn-wrong-spending-secret", p, false);
    let mut p = burn.clone();
    p.inputs[0].siblings[12] += Fp::ONE;
    add("burn-wrong-membership", p, false);
    let mut p = burn.clone();
    p.nullifiers[0] += Fp::ONE;
    add("burn-chosen-nullifier", p, false);
    let mut p = burn.clone();
    p.outputs[1].amount += Fp::from(7);
    p.outputs[0].amount -= Fp::from(7);
    p.refresh_effects();
    add("burn-token-funds-cec-fee", p, false);
    let mut p = full.clone();
    p.supply_delta = Fp::from(31);
    add("full-burn-public-hidden-delta", p, false);
    let mut p = full.clone();
    p.inputs[1] = p.inputs[0].clone();
    p.supply_delta = Fp::from(60);
    tree(&mut p);
    add("duplicate-burn-input", p, false);
    let mut p = burn.clone();
    p.burn = Fp::ZERO;
    add("burn-relabeled-transfer", p, false);
    let mut p = burn.clone();
    p.burn = Fp::from(2);
    add("nonboolean-burn-mode", p, false);
    let mut p = burn.clone();
    p.mint = Fp::ONE;
    add("simultaneous-mint-burn", p, false);
    let mut p = mint.clone();
    p.contribution = Fp::ONE;
    add("supply-contribution-overlap", p, false);
    let mut p = mint.clone();
    p.supply_asset[1] = Fp::from_u128(1u128 << 127) * Fp::from(2);
    p.outputs[0].asset = p.supply_asset;
    p.refresh_effects();
    add("oversized-supply-asset-limb", p, false);
    let mut p = full;
    p.inputs[0].note.amount = Fp::from(u64::MAX);
    p.supply_delta = Fp::from(u64::MAX);
    tree(&mut p);
    add("full-burn-maximum-note", p, true);
    for (name, payment, valid) in cases {
        let result = MockProver::run(K, &payment, vec![payment.public()])
            .unwrap()
            .verify();
        assert_eq!(result.is_ok(), valid, "{name}: {result:?}");
        println!(
            "supply constraint {name}: {}",
            if valid { "satisfied" } else { "refused" }
        );
    }
}

#[test]
fn supply_instances_are_copy_bound() {
    let p = supply_mint();
    for index in (5 + INPUTS + OUTPUTS)..(10 + INPUTS + OUTPUTS) {
        let mut public = p.public();
        public[index] += Fp::ONE;
        assert!(
            MockProver::run(K, &p, vec![public])
                .unwrap()
                .verify()
                .is_err(),
            "supply instance {index}"
        );
    }
}

#[test]
fn staking_principal_is_native_owned_and_separate_from_exact_fee() {
    let secret = Fp::from(77);
    let native = [Fp::ZERO; 2];
    let mut funded = payment(
        vec![note(native, 100, secret)],
        vec![note(native, 37, secret)],
        3,
        secret,
    );
    funded.contribution = Fp::ONE;
    funded.stake_principal = Fp::from(60);
    funded.stake_blinding = random();
    funded.stake_owner = hash([
        Fp::from(crate::dpos::ENTRY_OWNER_TAG),
        owner(secret),
        funded.stake_blinding,
    ]);
    MockProver::run(K, &funded, vec![funded.public()])
        .unwrap()
        .assert_satisfied();
    let mut zero_fee = funded.clone();
    zero_fee.fee = Fp::ZERO;
    zero_fee.outputs[0].amount = Fp::from(40);
    zero_fee.refresh_effects();
    MockProver::run(K, &zero_fee, vec![zero_fee.public()])
        .unwrap()
        .assert_satisfied();
    let mut self_bond = funded.clone();
    self_bond.stake_public_owner = Fp::ONE;
    self_bond.stake_owner = owner(secret);
    MockProver::run(K, &self_bond, vec![self_bond.public()])
        .unwrap()
        .assert_satisfied();
    let mut refused = vec![];
    let mut p = funded.clone();
    p.stake_principal += Fp::ONE;
    refused.push(p);
    let mut p = funded.clone();
    p.fee += Fp::ONE;
    refused.push(p);
    let mut p = funded.clone();
    p.stake_owner = owner(secret);
    refused.push(p);
    let mut p = funded.clone();
    p.stake_blinding += Fp::ONE;
    refused.push(p);
    let mut p = funded.clone();
    p.stake_public_owner = Fp::ONE;
    refused.push(p);
    let mut p = funded.clone();
    p.inputs[0].note.asset = [Fp::ONE, Fp::ZERO];
    tree(&mut p);
    refused.push(p);
    let mut p = funded.clone();
    p.inputs[0].note.owner = owner(Fp::from(88));
    tree(&mut p);
    refused.push(p);
    let mut p = funded;
    p.stake_principal = Fp::from(u64::MAX) + Fp::ONE;
    refused.push(p);
    for p in refused {
        assert!(
            MockProver::run(K, &p, vec![p.public()])
                .unwrap()
                .verify()
                .is_err()
        );
    }
}
