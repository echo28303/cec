//! Fresh synthetic current-NAM notes; never reads predecessor or wallet state.
use super::*;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use serde_json::{Value as Json, json};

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
        root: Fp::ZERO,
        nullifiers: [Fp::ZERO; INPUTS],
        commitments: [Fp::ZERO; OUTPUTS],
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
    payment(vec![note(c, 100, s)], vec![note(c, 97, s)], 3, s)
}
pub struct Case {
    pub name: &'static str,
    pub payment: Payment,
    pub constraints: bool,
    pub arithmetic: bool,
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
            arithmetic: true,
        },
        Case {
            name: "fragmented-zero-fee",
            payment: z.clone(),
            constraints: true,
            arithmetic: true,
        },
        Case {
            name: "separate-contribution",
            payment: f.clone(),
            constraints: true,
            arithmetic: true,
        },
    ];
    let mut add = |name, payment, constraints, arithmetic| {
        cases.push(Case {
            name,
            payment,
            constraints,
            arithmetic,
        })
    };
    let mut p = m.clone();
    p.outputs[4].amount -= Fp::ONE;
    p.outputs[6].amount += Fp::ONE;
    p.refresh_effects();
    add("cross-asset-inflation", p, false, false);
    let mut p = m.clone();
    p.outputs[6].asset = [Fp::from(999), Fp::from(888)];
    p.refresh_effects();
    add("output-only-asset", p, false, false);
    let mut p = m.clone();
    p.inputs[1].note.asset[0] += Fp::ONE;
    add("substituted-input-asset", p, false, false);
    let mut p = m.clone();
    p.inputs[1].note.amount += Fp::ONE;
    add("substituted-input-amount", p, false, false);
    let mut p = m.clone();
    p.inputs[1].note.amount += Fp::ONE;
    p.outputs[4].amount += Fp::ONE;
    p.refresh_effects();
    add("balanced-substituted-input-amount", p, false, true);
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
    add("balanced-substituted-input-asset", p, false, true);
    let mut p = m.clone();
    p.inputs[1].secret += Fp::ONE;
    p.refresh_effects();
    add("wrong-owner-secret", p, false, true);
    let mut p = m.clone();
    p.root += Fp::ONE;
    add("wrong-root", p, false, true);
    let mut p = m.clone();
    p.inputs[1].siblings[17] += Fp::ONE;
    add("wrong-membership-path", p, false, true);
    let mut p = m.clone();
    p.inputs[1].right[17] = Fp::from(2);
    add("nonboolean-path", p, false, true);
    let mut p = m.clone();
    p.outputs[2].asset[0] += Fp::ONE;
    add("unbound-output-asset", p, false, false);
    let mut p = m.clone();
    p.outputs[2].amount += Fp::ONE;
    add("unbound-output-amount", p, false, false);
    let mut p = m.clone();
    p.outputs[2].owner += Fp::ONE;
    add("unbound-output-owner", p, false, true);
    let mut p = m.clone();
    p.outputs[1].amount += Fp::from(7);
    p.outputs[4].amount -= Fp::from(7);
    p.refresh_effects();
    add("token-funded-cec-fee", p, false, false);
    let mut p = m.clone();
    p.outputs[1].amount += Fp::ONE;
    p.refresh_effects();
    add("cec-deficit", p, false, false);
    let mut p = z.clone();
    p.fee = Fp::ONE;
    p.outputs[2].amount -= Fp::ONE;
    p.refresh_effects();
    add("no-cec-token-funded-fee", p, false, false);
    let mut p = m.clone();
    p.fee = Fp::from_u128(1u128 << 64);
    add("oversized-fee", p, false, false);
    let mut p = f.clone();
    p.inputs[0].note.amount = Fp::from(u64::MAX);
    p.outputs[0].amount = Fp::from(u64::MAX - 3);
    tree(&mut p);
    add("maximum-amount", p, true, true);
    let mut p = f.clone();
    p.inputs[0].note.amount = Fp::from(u64::MAX);
    p.outputs[0] = Note::default();
    p.fee = Fp::from(u64::MAX);
    tree(&mut p);
    add("maximum-fee", p, true, true);
    let mut p = f.clone();
    p.inputs[0].note.amount = -Fp::ONE;
    p.outputs[0].amount = -Fp::from(4);
    tree(&mut p);
    add("negative-modular-balance", p, false, false);
    let mut p = f.clone();
    p.inputs[0].note.amount = Fp::from_u128(1u128 << 64);
    p.outputs[0].amount = p.inputs[0].note.amount - Fp::from(3);
    tree(&mut p);
    add("oversized-modular-balance", p, false, false);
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
    add("aggregate-above-u64", p, true, true);
    let mut p = m.clone();
    p.equality_override = Some(Fp::ZERO);
    add("inconsistent-equality-bit", p, false, true);
    let mut p = m.clone();
    p.outputs[2].active = Fp::ZERO;
    p.refresh_effects();
    add("omitted-output-selector", p, false, false);
    let mut p = z.clone();
    p.outputs[5].amount = Fp::ONE;
    p.refresh_effects();
    add("dummy-hidden-value", p, false, false);
    let mut p = z.clone();
    p.commitments[5] = Fp::from(12);
    add("dummy-spendable-effect", p, false, true);
    let mut p = m.clone();
    p.inputs[0].note.active = Fp::ZERO;
    p.refresh_effects();
    add("inactive-input-bypass", p, false, false);
    let mut p = m.clone();
    p.outputs[0].active = Fp::from(2);
    add("nonboolean-selector", p, false, false);
    let mut p = m.clone();
    p.nullifiers[0] += Fp::ONE;
    add("chosen-nullifier", p, false, true);
    let mut p = z.clone();
    p.inputs[1] = p.inputs[0].clone();
    p.outputs[2].amount = Fp::from(250);
    tree(&mut p);
    add("duplicate-input-circuit-only", p, true, true);
    let mut p = m.clone();
    p.outputs[2].owner = owner(Fp::from(987));
    p.outputs[2].rho = random();
    p.outputs[1].amount -= Fp::ONE;
    p.fee += Fp::ONE;
    p.refresh_effects();
    assert_eq!(p.nullifiers, m.nullifiers);
    add("same-input-new-recipients-fee", p, true, true);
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
    add("same-input-alternate-root", p, true, true);
    let mut p = z.clone();
    p.outputs[5] = note([Fp::from(999), Fp::from(888)], 0, Fp::from(1));
    p.refresh_effects();
    add("zero-value-asset-invention", p, false, false);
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
    add("other-full-width-private-id", p, true, true);
    let mut p = m.clone();
    p.outputs[4].asset[1] += Fp::ONE;
    p.refresh_effects();
    add("high-limb-asset-distinction", p, false, false);
    let mut p = m.clone();
    p.inputs[1].note.asset[0] = Fp::from_u128(1u128 << 127) * Fp::from(2);
    for n in &mut p.outputs {
        if n.asset == m.inputs[1].note.asset {
            n.asset = p.inputs[1].note.asset;
        }
    }
    tree(&mut p);
    add("oversized-asset-limb", p, false, false);
    cases
}
/// Canonical field representative as decimal, for the independent Python oracle.
fn decimal(v: Fp) -> String {
    let mut bytes = v.to_repr().as_ref().to_vec();
    let mut digits = vec![];
    while bytes.iter().any(|b| *b != 0) {
        let mut carry = 0u16;
        for b in bytes.iter_mut().rev() {
            let x = carry * 256 + u16::from(*b);
            *b = (x / 10) as u8;
            carry = x % 10;
        }
        digits.push((b'0' + carry as u8) as char);
    }
    if digits.is_empty() {
        "0".into()
    } else {
        digits.iter().rev().collect()
    }
}
fn arithmetic_note(n: &Note) -> Json {
    json!({"active":decimal(n.active),"asset":n.asset.map(decimal),"amount":decimal(n.amount)})
}
pub fn oracle_cases(cases: &[Case]) -> Json {
    json!({"cases":cases.iter().map(|c|json!({"name":c.name,"expected":c.arithmetic,"inputs":c.payment.inputs.iter().map(|s|arithmetic_note(&s.note)).collect::<Vec<_>>(),"outputs":c.payment.outputs.iter().map(arithmetic_note).collect::<Vec<_>>(),"fee":decimal(c.payment.fee)})).collect::<Vec<_>>()})
}
