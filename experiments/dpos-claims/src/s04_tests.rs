//! Selected public component fixtures. Reproducible keys are TEST ONLY. Block
//! records and later economic inputs are selected DATA, not native chain history.
use crate::genesis_plan::{self as gp, InitializationPlan, PlanTrust, Role};
use crate::registry::{
    FinancialMapping, Funded, Lifecycle, Registry, Request, SignedRequest, stable_id,
};
use crate::{effective::*, *};
use ed25519_dalek::{Signer, SigningKey};
use std::collections::{BTreeMap, BTreeSet};
fn sk(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn pk(n: u8) -> Id {
    sk(n).verifying_key().to_bytes()
}
fn signed(r: Request, n: u8, c: u8) -> SignedRequest {
    SignedRequest {
        admin_signature: sk(n).sign(&r.admin_message().unwrap()).to_bytes(),
        consensus_pop: sk(c).sign(&r.pop_message().unwrap()).to_bytes(),
        request: r,
    }
}
fn candidate(n: u8) -> Request {
    let pool = stable_id([1; 32], pk(n));
    Request {
        network: [1; 32],
        context: [2; 32],
        pool,
        operator: pk(n),
        consensus_algorithm: 1,
        consensus: pk(n + 100),
        financial: FinancialMapping::new(
            pool,
            FieldBytes::from_field(note::owner(Fp::from(n as u64 + 1)).unwrap()),
            FieldBytes::from_field(Fp::from(n as u64 + 90)),
        )
        .unwrap(),
        initial_commission: 0,
        commission: 0,
        maximum_commission: 0,
        self_bond_minimum: 1,
        metadata: String::new(),
        sequence: 0,
        paused: false,
        retired: false,
    }
}
fn setup(funding: &[(u8, u128, u128)], liquid: u128) -> Reducer {
    let mut r = Registry::new([1; 32], [2; 32], pk(250), 1).unwrap();
    let mut f = BTreeMap::new();
    for &(n, s, d) in funding {
        let q = candidate(n);
        let id = q.pool;
        r.apply(&signed(q, n, n + 100)).unwrap();
        f.insert(
            id,
            Funded {
                self_bond: s,
                delegation: d,
            },
        );
    }
    Reducer::selected_fixture(r, EpochClock { initial_height: 1 }, f, liquid).unwrap()
}
fn pool(n: u8) -> Id {
    stable_id([1; 32], pk(n))
}
fn pos(n: u8, r: Role) -> Id {
    Reducer::fixture_position(pool(n), r)
}
fn event(n: u8, operation: Operation) -> Event {
    Event {
        id: [n; 32],
        operation,
    }
}
fn selected(s: &Reducer, events: Vec<Event>) -> ComponentBlock {
    let h = s.height() + 1;
    ComponentBlock {
        network: [1; 32],
        context: s.context(),
        height: h,
        block: digest(b"S04/selected-test-block", &[&h.to_le_bytes()]),
        state: s.state_binding(),
        maturity_time: 10_000 + h,
        events,
    }
}
fn run(s: &mut Reducer, events: Vec<Event>) -> (ComponentBlock, Outcome) {
    let b = selected(s, events);
    let o = s.apply_selected_block(&b).unwrap();
    (b, o)
}
fn advance(s: &mut Reducer, h: u64) {
    while s.height() < h {
        run(s, vec![]);
    }
}
fn removal(n: u8, seq: u32, tombstone: bool) -> Lifecycle {
    let mut x = Lifecycle {
        network: [1; 32],
        context: [2; 32],
        pool: pool(n),
        sequence: seq,
        tombstone,
        signature: [0; 64],
    };
    x.signature = sk(250).sign(&x.message()).to_bytes();
    x
}
fn power(r: &Roster, n: u8) -> Option<i64> {
    r.members()
        .iter()
        .find(|m| m.pool == pool(n))
        .map(|m| m.power)
}
fn refuses(s: &mut Reducer, b: &ComponentBlock) {
    let old = s.clone();
    assert!(s.apply_selected_block(b).is_err());
    assert!(*s == old);
}
fn signatures(m: &ComponentMessage, ns: &[u8]) -> Vec<(Id, [u8; 64])> {
    ns.iter()
        .map(|n| (pk(*n), sk(*n).sign(&m.bytes()).to_bytes()))
        .collect()
}

#[test]
fn s04_checked_plan_exact_selection_and_refusals() {
    // Actual checked S03 public preparation: genuine financial-owner proofs,
    // canonical instructions and selected finalizer/pins, not a desired roster.
    let auth = owner_auth::OwnerArtifacts::derive().unwrap();
    let (mut prep, r, a, b) = gp::tests::fixture();
    let instructions = [
        (
            7,
            gp::tests::instruction(
                0,
                1,
                vec![
                    gp::tests::leg(a, gp::TRILLION, Role::Delegation),
                    gp::tests::leg(b, 7 * gp::TRILLION / 4, Role::Delegation),
                ],
            ),
        ),
        (
            8,
            gp::tests::instruction(
                1,
                1,
                vec![gp::tests::leg(b, gp::TRILLION / 4, Role::SelfBond)],
            ),
        ),
        (
            10,
            gp::tests::instruction(3, 1, vec![gp::tests::leg(a, gp::TRILLION, Role::SelfBond)]),
        ),
    ];
    for (secret, i) in instructions {
        let proof = auth
            .prove(Fp::from(secret), prep.instruction_digest(&i).unwrap())
            .unwrap();
        prep.submit(&r, &auth, &i, &proof).unwrap();
    }
    let signature = sk(240)
        .sign(&digest(
            b"DPoS/S03/finalize",
            &[&prep.manifest(&r).unwrap()],
        ))
        .to_bytes();
    let frozen = prep.freeze(&r, signature).unwrap();
    let trust = PlanTrust {
        artifact: gp::plan_identity(frozen.plan_bytes()),
        preparation: frozen.preparation(),
    };
    let plan = InitializationPlan::authenticate(frozen.plan_bytes(), &trust, &frozen).unwrap();
    assert_eq!(plan.totals().bonded, 4_000_000_000_000);
    assert_eq!(plan.totals().liquid, 151_000_000_000_000);
    assert_eq!(plan.totals().locked, 45_000_000_000_000);
    let clock = EpochClock { initial_height: 10 };
    let mut state = Reducer::from_plan(&plan, &trust, r.clone(), clock).unwrap();
    let checked_initial = state.clone();
    let mut checked_stream = vec![];
    assert!(plan.install_native().is_err());
    assert_eq!(state.positions().len(), 4);
    assert_eq!(
        state.backing(a).unwrap(),
        Fraction::atoms(2 * gp::TRILLION as u128)
    );
    for field in 0..2 {
        let mut bad = PlanTrust {
            artifact: trust.artifact,
            preparation: trust.preparation,
        };
        if field == 0 {
            bad.artifact[0] ^= 1;
        } else {
            bad.preparation[0] ^= 1;
        }
        assert!(Reducer::from_plan(&plan, &bad, r.clone(), clock).is_err());
    }
    let mut changed = r.clone();
    let mut lifecycle = Lifecycle {
        network: [1; 32],
        context: [2; 32],
        pool: a,
        sequence: 1,
        tombstone: false,
        signature: [0; 64],
    };
    lifecycle.signature = sk(250).sign(&lifecycle.message()).to_bytes();
    changed.lifecycle(&lifecycle).unwrap();
    assert!(Reducer::from_plan(&plan, &trust, changed, clock).is_err());
    assert_eq!(clock.first_snapshot(), Ok(249));
    assert!(!clock.is_snapshot(248).unwrap());
    assert!(clock.is_snapshot(489).unwrap());
    assert_eq!(EpochClock::activation(u64::MAX - 1), Err(Reject::Bounds));
    assert!(
        EpochClock {
            initial_height: u64::MAX - 238
        }
        .first_snapshot()
        .is_err()
    );
    // A joined non-boundary block remains old authority. A malformed selected
    // state/context/height or operation is refused with every field unchanged.
    let mut block = selected(&state, vec![]);
    block.height = 10;
    block.block = [90; 32];
    state.apply_selected_block(&block).unwrap();
    checked_stream.push(block.clone());
    for kind in 0..4 {
        let mut bad = selected(&state, vec![]);
        match kind {
            0 => bad.context[0] ^= 1,
            1 => bad.network[0] ^= 1,
            2 => bad.state[0] ^= 1,
            _ => bad.height += 1,
        };
        refuses(&mut state, &bad);
    }
    let bad = selected(
        &state,
        vec![event(
            90,
            Operation::Deposit {
                pool: [99; 32],
                role: Role::Delegation,
                amount: Fraction::atoms(1),
            },
        )],
    );
    refuses(&mut state, &bad);
    for amount in [
        Fraction::ZERO,
        Fraction::new(1, 2).unwrap(),
        Fraction::atoms(u128::MAX),
    ] {
        let bad = selected(
            &state,
            vec![event(
                91,
                Operation::Deposit {
                    pool: a,
                    role: Role::Delegation,
                    amount,
                },
            )],
        );
        refuses(&mut state, &bad);
    }
    assert!(Fraction::signed(-1, 1).is_err());
    assert!(Fraction::new(1, 0).is_err());

    // Joined trace reuses this exact checked S03 plan; later selected deposit and
    // blocks are component DATA. Replay reproduces every state/history/update.
    while state.height() < 248 {
        checked_stream.push(run(&mut state, vec![]).0);
    }
    let (b, h) = run(
        &mut state,
        vec![event(
            92,
            Operation::Deposit {
                pool: a,
                role: Role::Delegation,
                amount: Fraction::atoms(gp::TRILLION as u128),
            },
        )],
    );
    checked_stream.push(b);
    assert_eq!(h.update.as_ref().unwrap().effective_at, 251);
    assert_eq!(
        h.update
            .as_ref()
            .unwrap()
            .roster()
            .members()
            .iter()
            .find(|m| m.pool == a)
            .unwrap()
            .power,
        3 * gp::TRILLION as i64
    );
    checked_stream.push(run(&mut state, vec![]).0);
    checked_stream.push(run(&mut state, vec![]).0);
    let mut checked_replay = checked_initial;
    for b in &checked_stream {
        checked_replay.apply_selected_block(b).unwrap();
    }
    assert!(checked_replay == state);

    // Complete set:33 tied eligible candidates plus an underfloor candidate.
    let mut reg = Registry::new([1; 32], [2; 32], pk(250), 10).unwrap();
    let mut funds = BTreeMap::new();
    for n in 1..=34 {
        let mut q = candidate(n);
        q.self_bond_minimum = 10;
        let id = q.pool;
        reg.apply(&signed(q, n, n + 100)).unwrap();
        funds.insert(
            id,
            Funded {
                self_bond: if n == 34 { 9 } else { 10 },
                delegation: 100,
            },
        );
    }
    let mut ids: Vec<_> = funds.keys().filter(|p| **p != pool(34)).copied().collect();
    ids.sort();
    let incumbent = *ids.last().unwrap();
    let chosen = reg
        .select_with_incumbents(&funds, &BTreeSet::from([incumbent]))
        .unwrap();
    assert_eq!(chosen.len(), 32);
    assert_eq!(chosen[0].pool, incumbent);
    assert_eq!(chosen.iter().map(|s| s.power).sum::<u128>(), 3520);
    assert!(!chosen.iter().any(|s| s.pool == ids[31]));
    let mut paused = candidate(1);
    paused.sequence = 1;
    paused.self_bond_minimum = 10;
    paused.paused = true;
    reg.apply(&signed(paused, 1, 101)).unwrap();
    assert!(
        !reg.select_with_incumbents(&funds, &BTreeSet::from([pool(1)]))
            .unwrap()
            .iter()
            .any(|s| s.pool == pool(1))
    );
    let mut invalid = funds.clone();
    invalid.insert(
        [99; 32],
        Funded {
            self_bond: 10,
            delegation: 0,
        },
    );
    assert!(reg.select_initial(&invalid).is_err());
    for amount in [
        u128::MAX,
        i64::MAX as u128 + 1,
        cec_nam::supply::TOTAL_CEC + 1,
    ] {
        let invalid = BTreeMap::from([(
            pool(2),
            Funded {
                self_bond: amount,
                delegation: 1,
            },
        )]);
        assert!(reg.select_initial(&invalid).is_err());
    }
    assert!(reg.select_initial(&BTreeMap::new()).is_err());
    assert!(
        reg.select_initial(&BTreeMap::from([(pool(2), Funded::default())]))
            .is_err()
    );
    let aggregate = BTreeMap::from([
        (
            pool(2),
            Funded {
                self_bond: cec_nam::supply::TOTAL_CEC / 2 + 1,
                delegation: 0,
            },
        ),
        (
            pool(3),
            Funded {
                self_bond: cec_nam::supply::TOTAL_CEC / 2 + 1,
                delegation: 0,
            },
        ),
    ]);
    assert!(reg.select_initial(&aggregate).is_err());
    let sole = reg
        .select_initial(&BTreeMap::from([(
            pool(2),
            Funded {
                self_bond: cec_nam::supply::TOTAL_CEC,
                delegation: 0,
            },
        )]))
        .unwrap();
    assert_eq!(sole.len(), 1);
    assert_eq!(sole[0].power, cec_nam::supply::TOTAL_CEC);
    println!(
        "S04_A01_PASS genuine_S03_owner_proofs=3; checked_plan_4T_only; exact_top32_incumbent; bounds/status/unknown/pin/empty/nonintegral_refusals"
    );
}

#[test]
fn s04_growth_timing_replay_and_entitlements() {
    let mut s = setup(&[(1, 80, 20)], 100);
    let initial = s.clone();
    let mut stream = vec![];
    while s.height() < 239 {
        stream.push(run(&mut s, vec![]).0);
    }
    let exit = event(
        40,
        Operation::Exit {
            position: pos(1, Role::Delegation),
            shares: Fraction::atoms(20),
        },
    );
    let deposit = event(
        41,
        Operation::Deposit {
            pool: pool(1),
            role: Role::Delegation,
            amount: Fraction::atoms(30),
        },
    );
    let b = selected(&s, vec![exit, deposit]);
    let before = s.clone();
    let preview = s.prepare(&b).unwrap();
    assert!(s == before);
    let h = s.apply_selected_block(&b).unwrap();
    assert_eq!(preview, h);
    stream.push(b.clone());
    let frozen = h.update.clone().unwrap();
    assert_eq!(frozen.effective_at, 242);
    assert_eq!(power(frozen.roster(), 1), Some(110));
    assert_eq!(power(s.historical_roster(240).unwrap(), 1), Some(100));
    assert!(!h.reward_positions.contains(&[41; 32]));
    let state = s.clone();
    assert_eq!(s.apply_selected_block(&b).unwrap(), h);
    assert!(s == state);
    let mut conflict = b;
    conflict.block[0] ^= 1;
    refuses(&mut s, &conflict);
    let (b, h1) = run(
        &mut s,
        vec![
            event(
                42,
                Operation::NetReward {
                    pool: pool(1),
                    amount: Fraction::atoms(10),
                },
            ),
            event(
                43,
                Operation::Deposit {
                    pool: pool(1),
                    role: Role::Delegation,
                    amount: Fraction::atoms(5),
                },
            ),
        ],
    );
    stream.push(b);
    assert_eq!(
        s.position_value(pos(1, Role::Delegation)).unwrap(),
        Fraction::atoms(22)
    );
    assert_eq!(
        s.position_value(pos(1, Role::SelfBond)).unwrap(),
        Fraction::atoms(88)
    );
    assert!(!s.positions().contains_key(&[41; 32]));
    assert_eq!(h1.reward_roster, h.reward_roster);
    assert_eq!(h1.next_roster, frozen.roster().id());
    assert_eq!(s.scheduled().get(&242), Some(&frozen));
    let (b, h2) = run(&mut s, vec![]);
    stream.push(b);
    assert_eq!(h2.reward_roster, frozen.roster().id());
    assert_eq!(h2.last_commit_roster, Some(h.reward_roster));
    assert!(h2.reward_positions.contains(&[41; 32]));
    assert!(!h2.reward_positions.contains(&pos(1, Role::Delegation)));
    assert!(!h2.reward_positions.contains(&[43; 32]));
    let exited = s.exited([40; 32]).unwrap();
    assert_eq!(exited.value, Fraction::atoms(22));
    assert_eq!(exited.effective_height, 242);
    assert_eq!(exited.started_at, 10_242);
    assert_eq!(exited.mature_at, 10_242 + EXIT_SECONDS);
    assert_eq!(
        s.positions()[&[41; 32]].shares,
        Fraction::new(300, 11).unwrap()
    );
    assert_eq!(
        s.total_shares(pool(1)).unwrap(),
        Fraction::new(1180, 11).unwrap()
    );
    assert_eq!(s.backing(pool(1)).unwrap(), Fraction::atoms(118));
    assert_eq!(s.deferred_power(pool(1)).unwrap(), Fraction::atoms(8));
    assert_eq!(s.pending_count(), 1);
    let (b, h3) = run(&mut s, vec![]);
    stream.push(b);
    assert_eq!(h3.last_commit_roster, Some(h2.reward_roster));
    let mut replay = initial;
    for b in &stream {
        replay.apply_selected_block(b).unwrap();
    }
    assert!(replay == s);
    // An already-inactive (underfloor) exit is effective at request finality,
    // using supplied maturity DATA, never height*15 or a backdated inactive time.
    let mut inactive = setup(&[(1, 100, 0), (2, 0, 20)], 10);
    let b = selected(
        &inactive,
        vec![event(
            44,
            Operation::Exit {
                position: pos(2, Role::Delegation),
                shares: Fraction::atoms(20),
            },
        )],
    );
    inactive.apply_selected_block(&b).unwrap();
    let e = inactive.exited([44; 32]).unwrap();
    assert_eq!(e.effective_height, 1);
    assert_eq!(e.started_at, b.maturity_time);
    assert_eq!(e.mature_at, b.maturity_time + EXIT_SECONDS);
    let repeat = selected(
        &s,
        vec![event(
            42,
            Operation::NetReward {
                pool: pool(1),
                amount: Fraction::atoms(1),
            },
        )],
    );
    refuses(&mut s, &repeat);
    let mut collision = selected(
        &s,
        vec![event(
            45,
            Operation::Deposit {
                pool: pool(1),
                role: Role::Delegation,
                amount: Fraction::atoms(1),
            },
        )],
    );
    collision.events[0].id = pos(1, Role::SelfBond);
    refuses(&mut s, &collision);
    // Actual unsupported fractional pool-to-power snapshot, not merely a
    // fractional deposit parser case: no desired floor299/3 is silently selected.
    let mut fractional = setup(&[(1, 100, 0)], 10);
    advance(&mut fractional, 239);
    let b = selected(
        &fractional,
        vec![event(
            46,
            Operation::Exit {
                position: pos(1, Role::SelfBond),
                shares: Fraction::new(1, 3).unwrap(),
            },
        )],
    );
    refuses(&mut fractional, &b);
    println!(
        "S04_GROWTH_PASS PROPOSED_COMPONENT:100+30,exit20,reward10=>exit22,backing118,frozen110,deferred8,shares300/11,total1180/11; old/new entitlements and exact full replay; native claims NOT_RUN"
    );
}

#[test]
fn s04_future_removals_rotation_and_redelegation() {
    // Routine H emits powers derived from funded redelegation; removal finalized
    // H+1 removes atH+3 against the pending H+2 roster, without rewriting it.
    let mut s = setup(&[(1, 60, 10), (2, 20, 0), (3, 10, 0)], 20);
    advance(&mut s, 239);
    let (_, h) = run(
        &mut s,
        vec![event(
            50,
            Operation::Redelegate {
                position: pos(1, Role::Delegation),
                shares: Fraction::atoms(10),
                destination: pool(2),
            },
        )],
    );
    let emitted = h.update.unwrap();
    assert_eq!(power(emitted.roster(), 1), Some(60));
    assert_eq!(power(emitted.roster(), 2), Some(30));
    let (_, h1) = run(
        &mut s,
        vec![event(51, Operation::SecurityRemoval(removal(1, 1, true)))],
    );
    assert_eq!(h1.update.as_ref().unwrap().effective_at, 243);
    assert_eq!(s.scheduled().get(&242), Some(&emitted));
    assert_eq!(power(s.historical_roster(241).unwrap(), 1), Some(70));
    let (_, h2) = run(&mut s, vec![]);
    assert_eq!(power(s.historical_roster(242).unwrap(), 1), Some(60));
    assert!(h2.reward_positions.contains(&[50; 32]));
    assert!(!h2.reward_positions.contains(&pos(1, Role::Delegation)));
    assert_eq!(s.position_value([50; 32]).unwrap(), Fraction::atoms(10));
    run(&mut s, vec![]);
    assert_eq!(power(s.historical_roster(243).unwrap(), 1), None);
    assert_eq!(power(s.historical_roster(242).unwrap(), 1), Some(60));
    // Emergency before routine: registry exclusion is used in future selection,
    // so a stale routine plan cannot resurrect the removed stable identity.
    let mut s = setup(&[(1, 70, 0), (2, 20, 0), (3, 10, 0)], 20);
    advance(&mut s, 238);
    run(
        &mut s,
        vec![event(52, Operation::SecurityRemoval(removal(1, 1, false)))],
    );
    let (_, h) = run(&mut s, vec![]);
    assert_eq!(power(h.update.as_ref().unwrap().roster(), 1), None);
    run(&mut s, vec![]);
    assert_eq!(power(s.historical_roster(241).unwrap(), 1), None);
    run(&mut s, vec![]);
    assert_eq!(power(s.historical_roster(242).unwrap(), 1), None);
    // Genuine S03 admin/PoP rotation keeps key101 through241. A subsequent
    // expedited removal targets replacement key180 projected at243.
    let mut s = setup(&[(1, 70, 0), (2, 30, 0)], 20);
    advance(&mut s, 239);
    let mut rotation = candidate(1);
    rotation.sequence = 1;
    rotation.consensus = pk(180);
    let (_, h) = run(
        &mut s,
        vec![event(
            53,
            Operation::Registration(signed(rotation.clone(), 1, 180)),
        )],
    );
    let update = h.update.unwrap();
    assert!(update.deltas.contains(&Delta {
        key: pk(101),
        power: 0
    }));
    assert!(update.deltas.contains(&Delta {
        key: pk(180),
        power: 70
    }));
    let (_, h1) = run(
        &mut s,
        vec![event(54, Operation::SecurityRemoval(removal(1, 1, true)))],
    );
    assert!(h1.update.as_ref().unwrap().deltas.contains(&Delta {
        key: pk(180),
        power: 0
    }));
    assert!(
        s.historical_roster(241)
            .unwrap()
            .members()
            .iter()
            .any(|m| m.key == pk(101))
    );
    run(&mut s, vec![]);
    assert!(
        s.historical_roster(242)
            .unwrap()
            .members()
            .iter()
            .any(|m| m.key == pk(180))
    );
    run(&mut s, vec![]);
    assert_eq!(power(s.historical_roster(243).unwrap(), 1), None);
    // Same-block composition derives one canonical result, in either ordering.
    for reverse in [false, true] {
        let mut s = setup(&[(1, 70, 0), (2, 30, 0)], 20);
        advance(&mut s, 239);
        let mut ops = vec![
            event(
                55,
                Operation::Registration(signed(rotation.clone(), 1, 180)),
            ),
            event(56, Operation::SecurityRemoval(removal(1, 1, false))),
        ];
        if reverse {
            ops.reverse();
        }
        let (_, h) = run(&mut s, ops);
        let u = h.update.unwrap();
        assert_eq!(power(u.roster(), 1), None);
        assert!(u.deltas.contains(&Delta {
            key: pk(101),
            power: 0
        }));
        assert!(!u.deltas.iter().any(|d| d.key == pk(180) && d.power > 0));
    }
    let mut s = setup(&[(1, 100, 0)], 20);
    advance(&mut s, 239);
    let bad = selected(
        &s,
        vec![event(57, Operation::SecurityRemoval(removal(1, 1, true)))],
    );
    refuses(&mut s, &bad);
    // Projected self-bond can satisfy a new candidate, while withdrawing current
    // self-bond removes proposed eligibility. Jail is not cleared by new funding.
    let mut s = setup(&[(1, 100, 0), (2, 0, 0)], 50);
    advance(&mut s, 239);
    let (_, h) = run(
        &mut s,
        vec![event(
            58,
            Operation::Deposit {
                pool: pool(2),
                role: Role::SelfBond,
                amount: Fraction::atoms(10),
            },
        )],
    );
    assert_eq!(power(s.historical_roster(240).unwrap(), 2), None);
    assert_eq!(power(h.update.unwrap().roster(), 2), Some(10));
    // Outgoing self-bond cannot sustain proposed eligibility; a fresh deposit
    // cannot clear an independently selected jail restriction.
    let mut outgoing = setup(&[(1, 70, 0), (2, 30, 0)], 20);
    advance(&mut outgoing, 239);
    let (_, h) = run(
        &mut outgoing,
        vec![event(
            59,
            Operation::Exit {
                position: pos(1, Role::SelfBond),
                shares: Fraction::atoms(70),
            },
        )],
    );
    assert_eq!(power(h.update.unwrap().roster(), 1), None);
    let mut jailed = setup(&[(1, 70, 0), (2, 30, 0)], 20);
    advance(&mut jailed, 239);
    let (_, h) = run(
        &mut jailed,
        vec![
            event(61, Operation::SecurityRemoval(removal(1, 1, false))),
            event(
                62,
                Operation::Deposit {
                    pool: pool(1),
                    role: Role::SelfBond,
                    amount: Fraction::atoms(10),
                },
            ),
        ],
    );
    assert_eq!(power(h.update.unwrap().roster(), 1), None);
    // A new emergency exactly on the routine activation block must retain the
    // newly effective A key180, rather than basing H+4 on yesterday's key101.
    let mut exact = setup(&[(1, 70, 0), (2, 20, 0), (3, 10, 0)], 20);
    advance(&mut exact, 239);
    run(
        &mut exact,
        vec![event(
            63,
            Operation::Registration(signed(rotation.clone(), 1, 180)),
        )],
    );
    run(&mut exact, vec![]);
    let (_, h2) = run(
        &mut exact,
        vec![event(64, Operation::SecurityRemoval(removal(2, 1, false)))],
    );
    let target = h2.update.unwrap();
    assert_eq!(target.effective_at, 244);
    assert!(target.roster().members().iter().any(|m| m.key == pk(180)));
    assert!(!target.roster().members().iter().any(|m| m.key == pk(101)));
    println!(
        "S04_FUTURE_PASS routine/emergency both orderings; same-block composition; old/new key history; projected replacement removal; redelegation single entitlement; empty-set refusal. amended30C.1 committed exits use routine scheduling"
    );
}

#[test]
fn s04_weighted_history_current_boundary_and_obligations() {
    let mut s = setup(&[(1, 70, 0), (2, 10, 0), (3, 10, 0), (4, 10, 0)], 20);
    advance(&mut s, 1);
    let roster = s.historical_roster(1).unwrap().clone();
    let message = roster.message(1, [81; 32], [82; 32]);
    s.attribute_historical(&message, &signatures(&message, &[101]))
        .unwrap();
    assert!(
        s.attribute_historical(&message, &signatures(&message, &[102, 103, 104]))
            .is_err()
    );
    let sig = signatures(&message, &[101]);
    for field in 0..6 {
        let mut bad = message.clone();
        match field {
            0 => bad.network[0] ^= 1,
            1 => bad.context[0] ^= 1,
            2 => bad.height += 1,
            3 => bad.roster[0] ^= 1,
            4 => bad.purpose[0] ^= 1,
            _ => bad.payload[0] ^= 1,
        };
        assert!(s.attribute_historical(&bad, &sig).is_err());
    }
    let mut duplicate = sig.clone();
    duplicate.extend(sig.clone());
    assert!(s.attribute_historical(&message, &duplicate).is_err());
    assert!(
        s.attribute_historical(&message, &signatures(&message, &[180]))
            .is_err()
    );
    let mut malformed = sig.clone();
    malformed[0].1[0] ^= 1;
    assert!(s.attribute_historical(&message, &malformed).is_err());
    s.record_current_example(&message, &sig, [81; 32], [82; 32], [83; 32])
        .unwrap();
    let old = s.clone();
    assert!(
        s.record_current_example(&message, &sig, [81; 32], [82; 32], [83; 32])
            .is_err()
    );
    assert!(s == old);
    advance(&mut s, 239);
    let mut rotation = candidate(1);
    rotation.sequence = 1;
    rotation.consensus = pk(180);
    run(
        &mut s,
        vec![event(60, Operation::Registration(signed(rotation, 1, 180)))],
    );
    advance(&mut s, 242);
    s.attribute_historical(&message, &sig).unwrap();
    let old = s.clone();
    assert!(
        s.record_current_example(&message, &sig, [81; 32], [82; 32], [84; 32])
            .is_err()
    );
    assert!(s == old);
    let current = s
        .historical_roster(242)
        .unwrap()
        .message(242, [81; 32], [85; 32]);
    assert!(
        s.attribute_historical(&current, &signatures(&current, &[101]))
            .is_err()
    );
    s.attribute_historical(&current, &signatures(&current, &[180]))
        .unwrap();
    assert!(s.obligations().contains(&[83; 32]));
    assert_eq!(s.obligations().len(), 1);
    let mut two = setup(&[(1, 2, 0), (2, 1, 0)], 1);
    advance(&mut two, 1);
    let m = two
        .historical_roster(1)
        .unwrap()
        .message(1, [81; 32], [82; 32]);
    assert!(
        two.attribute_historical(&m, &signatures(&m, &[101]))
            .is_err()
    );
    two.attribute_historical(&m, &signatures(&m, &[101, 102]))
        .unwrap();
    println!(
        "S04_WEIGHTED_PASS strict weighted70/10/10/10 and exact2/3 refusal; genuine signatures; historical attribution survives rotation; retired-current/wrong height/context/purpose/payload/replay refused; outstanding obligation reference retained, native cross-roster enforcement NOT_RUN"
    );
}

#[test]
fn s04_amended_inactive_exit_preserves_emitted_backing_and_recovers() {
    // The original BLOCKED trace remains in source52d4c46/supportdcba969.
    // Owner-amended30C.1 commits P's stake at emission, so an authorized exit
    // declared by this component fixture waits for the ordinary reduction.
    let mut s = setup(&[(1, 100, 0), (2, 0, 100)], 500);
    advance(&mut s, 239);
    let past = s.historical_roster(239).unwrap().clone();
    let obligation_message = past.message(239, [81; 32], [82; 32]);
    s.record_current_example(
        &obligation_message,
        &signatures(&obligation_message, &[101]),
        [81; 32],
        [82; 32],
        [83; 32],
    )
    .unwrap();
    let initial = s.clone();
    let mut stream = vec![];
    let (block, h) = run(
        &mut s,
        vec![event(
            70,
            Operation::Deposit {
                pool: pool(2),
                role: Role::SelfBond,
                amount: Fraction::atoms(1),
            },
        )],
    );
    stream.push(block);
    let activation = h.update.unwrap();
    assert_eq!(power(activation.roster(), 2), Some(101));
    assert_eq!(activation.effective_at, 242);
    assert_eq!(power(s.historical_roster(240).unwrap(), 2), None);
    let b = selected(
        &s,
        vec![event(
            71,
            Operation::Exit {
                position: pos(2, Role::Delegation),
                shares: Fraction::atoms(100),
            },
        )],
    );
    let before = s.clone();
    let preview = s.prepare(&b).unwrap();
    assert!(s == before);
    let h1 = s.apply_selected_block(&b).unwrap();
    assert_eq!(preview, h1);
    assert!(h1.update.is_none());
    assert!(!h1.reward_positions.contains(&pos(2, Role::Delegation)));
    assert!(s.exited([71; 32]).is_none());
    assert_eq!(s.pending_count(), 2); // committed deposit + requested exit
    assert_eq!(s.backing(pool(2)).unwrap(), Fraction::atoms(100));
    assert_eq!(s.scheduled().get(&242), Some(&activation));
    let once = s.clone();
    assert_eq!(s.apply_selected_block(&b).unwrap(), h1);
    assert!(s == once);
    let mut conflicting = b.clone();
    conflicting.block[0] ^= 1;
    refuses(&mut s, &conflicting);
    stream.push(b);
    let (block, h2) = run(
        &mut s,
        vec![event(
            78,
            Operation::NetReward {
                pool: pool(2),
                amount: Fraction::atoms(101),
            },
        )],
    );
    stream.push(block);
    assert!(h2.update.is_none()); // activation consumes exactly the emitted plan
    assert_eq!(power(s.historical_roster(242).unwrap(), 2), Some(101));
    assert!(h2.reward_positions.contains(&pos(2, Role::Delegation)));
    assert!(s.exited([71; 32]).is_none());
    assert_eq!(
        s.position_value(pos(2, Role::Delegation)).unwrap(),
        Fraction::atoms(200)
    );
    assert_eq!(s.backing(pool(2)).unwrap(), Fraction::atoms(202));
    assert_eq!(s.pending_count(), 1);
    while s.height() < 479 {
        let (block, outcome) = run(&mut s, vec![]);
        assert!(outcome.update.is_none());
        assert!(s.exited([71; 32]).is_none());
        stream.push(block);
    }
    let (block, routine) = run(&mut s, vec![]);
    stream.push(block);
    let reduction = routine.update.unwrap();
    assert_eq!(reduction.effective_at, 482);
    assert_eq!(power(reduction.roster(), 2), Some(2));
    assert!(s.exited([71; 32]).is_none());
    let (block, last_reward) = run(
        &mut s,
        vec![event(
            79,
            Operation::NetReward {
                pool: pool(2),
                amount: Fraction::atoms(101),
            },
        )],
    );
    stream.push(block);
    assert!(last_reward.update.is_none());
    assert!(
        last_reward
            .reward_positions
            .contains(&pos(2, Role::Delegation))
    );
    assert_eq!(s.scheduled().get(&482), Some(&reduction));
    assert_eq!(
        s.position_value(pos(2, Role::Delegation)).unwrap(),
        Fraction::atoms(300)
    );
    let mut effective = selected(
        &s,
        vec![event(
            80,
            Operation::NetReward {
                pool: pool(2),
                amount: Fraction::atoms(3),
            },
        )],
    );
    effective.maturity_time = 9_000_000; // selected finalized-time DATA, not height*15
    let effective_result = s.apply_selected_block(&effective).unwrap();
    stream.push(effective.clone());
    assert!(
        !effective_result
            .reward_positions
            .contains(&pos(2, Role::Delegation))
    );
    assert_eq!(power(s.historical_roster(482).unwrap(), 2), Some(2));
    let exit = s.exited([71; 32]).unwrap();
    assert_eq!(exit.value, Fraction::atoms(300));
    assert_eq!(exit.effective_height, 482);
    assert_eq!(exit.started_at, effective.maturity_time);
    assert_eq!(exit.mature_at, effective.maturity_time + EXIT_SECONDS);
    assert_eq!(s.backing(pool(2)).unwrap(), Fraction::atoms(6));
    assert_eq!(s.pending_count(), 0);
    assert!(s.obligations().contains(&[83; 32]));
    assert_eq!(s.historical_roster(239).unwrap(), &past);
    assert_eq!(power(s.historical_roster(481).unwrap(), 2), Some(101));
    // Every accepted block plus retained obligation context replays exactly.
    let mut replay = initial;
    for block in &stream {
        replay.apply_selected_block(block).unwrap();
    }
    assert!(replay == s);
    let once = s.clone();
    assert_eq!(
        s.apply_selected_block(&effective).unwrap(),
        effective_result
    );
    assert!(s == once);

    // Truly inactive, unscheduled stake still exits at request-finality time.
    let mut inactive = setup(&[(1, 100, 0), (2, 0, 20)], 10);
    let mut request = selected(
        &inactive,
        vec![event(
            81,
            Operation::Exit {
                position: pos(2, Role::Delegation),
                shares: Fraction::atoms(20),
            },
        )],
    );
    request.maturity_time = 777_000;
    let outcome = inactive.apply_selected_block(&request).unwrap();
    assert!(outcome.update.is_none());
    assert!(inactive.scheduled().is_empty());
    assert_eq!(inactive.pending_count(), 0);
    let exit = inactive.exited([81; 32]).unwrap();
    assert_eq!(exit.effective_height, 1);
    assert_eq!(exit.started_at, request.maturity_time);
    assert_eq!(exit.mature_at, request.maturity_time + EXIT_SECONDS);

    // Prior aggregate counterexample: committed outgoing20 and selfbond1 must
    // activate unchanged even after two independent6-share exit requests.
    let mut aggregate = setup(&[(1, 100, 0), (2, 0, 100)], 100);
    advance(&mut aggregate, 239);
    run(
        &mut aggregate,
        vec![
            event(
                72,
                Operation::Deposit {
                    pool: pool(2),
                    role: Role::Delegation,
                    amount: Fraction::atoms(10),
                },
            ),
            event(
                73,
                Operation::Deposit {
                    pool: pool(2),
                    role: Role::Delegation,
                    amount: Fraction::atoms(10),
                },
            ),
        ],
    );
    advance(&mut aggregate, 479);
    let (_, h) = run(
        &mut aggregate,
        vec![
            event(
                74,
                Operation::Redelegate {
                    position: pos(2, Role::Delegation),
                    shares: Fraction::atoms(20),
                    destination: pool(1),
                },
            ),
            event(
                75,
                Operation::Deposit {
                    pool: pool(2),
                    role: Role::SelfBond,
                    amount: Fraction::atoms(1),
                },
            ),
        ],
    );
    let activation = h.update.unwrap();
    assert_eq!(power(activation.roster(), 2), Some(101));
    let (_, pending) = run(
        &mut aggregate,
        vec![
            event(
                76,
                Operation::Exit {
                    position: [72; 32],
                    shares: Fraction::atoms(6),
                },
            ),
            event(
                77,
                Operation::Exit {
                    position: [73; 32],
                    shares: Fraction::atoms(6),
                },
            ),
        ],
    );
    assert!(pending.update.is_none());
    assert_eq!(aggregate.scheduled().get(&482), Some(&activation));
    assert_eq!(aggregate.backing(pool(2)).unwrap(), Fraction::atoms(120));
    assert!(aggregate.exited([76; 32]).is_none());
    assert!(aggregate.exited([77; 32]).is_none());
    advance(&mut aggregate, 482);
    assert_eq!(aggregate.backing(pool(2)).unwrap(), Fraction::atoms(101));
    assert_eq!(
        power(aggregate.historical_roster(482).unwrap(), 2),
        Some(101)
    );
    assert_eq!(aggregate.pending_count(), 2);
    advance(&mut aggregate, 719);
    let (_, next) = run(&mut aggregate, vec![]);
    assert_eq!(power(next.update.as_ref().unwrap().roster(), 2), Some(89));
    advance(&mut aggregate, 722);
    assert_eq!(aggregate.backing(pool(2)).unwrap(), Fraction::atoms(89));
    assert_eq!(
        power(aggregate.historical_roster(722).unwrap(), 2),
        Some(89)
    );
    assert_eq!(aggregate.pending_count(), 0);
    for id in [[76; 32], [77; 32]] {
        let exit = aggregate.exited(id).unwrap();
        assert_eq!(exit.value, Fraction::atoms(6));
        assert_eq!(exit.effective_height, 722);
        assert_eq!(exit.started_at, 10_722);
        assert_eq!(exit.mature_at, 10_722 + EXIT_SECONDS);
    }
    println!(
        "S04_A02_CONTINUATION_PASS amended30C.1 pending241->activation242->snapshot480->exit482; rewards and exact replay; aggregate481->activation482->snapshot720->exit722; truly inactive immediate; original BLOCKED evidence retained"
    );
}
