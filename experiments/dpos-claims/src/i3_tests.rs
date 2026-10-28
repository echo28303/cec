use super::*;
use crate::i2_tests::{input, metadata, mock, synthetic};
use std::time::Instant;
fn u(n: u64) -> Units {
    Units::new(n).unwrap()
}
fn atoms(n: u64) -> Units {
    Units::from_atoms(n).unwrap()
}
fn field(n: u64) -> FieldBytes {
    FieldBytes::from_field(Fp::from(n))
}

#[test]
fn s04_i3_request_constraints_unit_reservation_and_projection_bounds() {
    let secret = Fp::from(77);
    let c = input(metadata(), 6, 5);
    let id = c
        .nullifier([4; 32], Artifacts::profile(), secret)
        .unwrap()
        .bytes();
    for quantity in [u(13), c.metadata.units] {
        let out = requested_outputs(&c.metadata, quantity, id).unwrap();
        let w = synthetic(Action::RequestExit, vec![c.clone()], out, 0);
        assert!(mock(&w));
        let pending = w.outputs.last().unwrap();
        assert_eq!(pending.metadata.reservation, id);
        assert_eq!(pending.metadata.reserved_slots(), 4);
        let mut stolen = w.clone();
        stolen.outputs.last_mut().unwrap().owner = field(123);
        stolen.statement.outputs = stolen
            .outputs
            .iter()
            .map(|o| {
                (
                    o.commitment([4; 32], Artifacts::profile()).unwrap(),
                    o.metadata.clone(),
                )
            })
            .collect();
        assert!(!mock(&stolen));
        let mut exited = pending.metadata.clone();
        exited.class = Class::Exit;
        exited.reservation = [0; 32];
        exited.units = Units::ZERO;
        exited.maturity_seconds = u128::from(u64::MAX) + u128::from(EXIT_SECONDS);
        let mut realization =
            synthetic(Action::RealizeExit, vec![pending.clone()], vec![exited], 0);
        realization.outputs[0].rho = field(50);
        realization.statement.outputs[0].0 = realization.outputs[0]
            .commitment([4; 32], Artifacts::profile())
            .unwrap();
        assert!(mock(&realization));
    }
    assert!(requested_outputs(&c.metadata, Units::ZERO, id).is_err());
    assert!(
        requested_outputs(&c.metadata, c.metadata.units.checked_add(u(1)).unwrap(), id).is_err()
    );
    let mut exposed = c.metadata.clone();
    exposed.units = u(3);
    exposed.exposures = vec![Exposure::new([7; 32], u(1))];
    assert!(requested_outputs(&exposed, u(1), id).is_err()); // optional indivisible partial
    assert!(requested_outputs(&exposed, u(3), id).is_ok()); // whole right never divided
    // Full request -> pending -> realization -> settlement -> redemption -> merge.
    // Even with all other append capacity occupied, every mandatory step fits.
    for (old, outputs) in [
        (5, vec![4]),
        (4, vec![3]),
        (3, vec![2]),
        (2, vec![1]),
        (2, vec![1]),
    ] {
        for used in 0..=MAX_CLAIMS - old {
            let reserve = MAX_CLAIMS - used;
            assert!(
                used + outputs.len() + reserve - old + outputs.iter().sum::<usize>() <= MAX_CLAIMS
            );
        }
    }
    for n in [0, 1, 4_000_000_000_000, cec_nam::supply::TOTAL_CEC as u64] {
        let p = Pool::new(atoms(n), atoms(n)).unwrap();
        assert_eq!(native_role_atoms(p, atoms(n)).unwrap(), u128::from(n));
    }
    let p = Pool::new(atoms(1), u(2)).unwrap();
    assert!(native_role_atoms(p, u(1)).is_err()); // no silent fractional vote rounding
    assert_eq!(native_role_atoms(p, u(2)), Ok(1)); // aggregate role is integral
    assert_eq!(
        native_role_atoms(Pool::new(u(MAX), u(MAX)).unwrap(), u(MAX)),
        Ok(cec_nam::supply::TOTAL_CEC)
    );
}

fn block(s: &Bridge, height: u64, time: u64, events: Vec<Event>) -> ComponentBlock {
    ComponentBlock {
        network: s.network(),
        context: s.context(),
        height,
        block: digest(
            b"I3/test-only/selected-block",
            &[&height.to_le_bytes(), &time.to_le_bytes()],
        ),
        state: s.binding(),
        maturity_time: time,
        events,
    }
}
fn apply(
    s: &mut Bridge,
    a: &Artifacts,
    time: u64,
    events: Vec<Event>,
) -> (ComponentBlock, Outcome) {
    let b = block(s, s.height() + 1, time, events);
    let o = s.apply_block(a, &b).unwrap();
    (b, o)
}
fn advance(s: &mut Bridge, a: &Artifacts, to: u64, mut time: u64) {
    while s.height() < to {
        time += 1;
        apply(s, a, time, vec![]);
    }
}
fn proof(a: &Artifacts, w: &Witness, label: &str) -> Evidence {
    assert!(mock(w), "valid private constraints {label}");
    let start = Instant::now();
    let e = a.prove(w).unwrap();
    let proving = start.elapsed();
    let start = Instant::now();
    a.verify(&e).unwrap();
    println!(
        "I3 {label}: shape={}->{} prove_ms={} verify_ms={} proof_bytes={} statement_bytes={}",
        w.inputs.len(),
        w.outputs.len(),
        proving.as_millis(),
        start.elapsed().as_millis(),
        e.proof.len(),
        e.statement.encode().unwrap().len()
    );
    e
}
fn refused_block(s: &mut Bridge, a: &Artifacts, b: &ComponentBlock) {
    let old = s.clone();
    assert!(s.apply_block(a, b).is_err());
    assert!(*s == old);
}
fn reward(id: u8, pool: Id, n: u64) -> Event {
    Event {
        id: [id; 32],
        operation: effective::Operation::NetReward {
            pool,
            amount: Fraction::atoms(u128::from(n)),
        },
    }
}
fn claim(w: &Witness, i: usize) -> Claim {
    w.outputs[i].clone()
}

#[test]
#[ignore = "fresh genuine owner request and offline effective-exit/late-realization sequence"]
fn s04_i3_genuine_active_partial_then_full_exit() {
    let start = Instant::now();
    let nam = cec_nam::proof::Artifacts::derive().unwrap();
    println!("I3 NAM setup_ms={}", start.elapsed().as_millis());
    let start = Instant::now();
    let f = crate::i2_fixture::Fixture::new(nam.identity(), [31; 32]).unwrap();
    println!(
        "I3 initializer_ms={} owner_proofs=2",
        start.elapsed().as_millis()
    );
    let initial_rights = f.genesis.partition().state_bytes().to_vec();
    let entitlement = f
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.role == Role::Delegation)
        .unwrap();
    assert_eq!(entitlement.amount, 1_000_000_000_000);
    let secret = f.secret_for_owner(entitlement.owner).unwrap();
    let pool = entitlement.pool;
    let provisional = Harness::new(&f.genesis, f.trust, 1, None).unwrap();
    let initial_meta = provisional.initial_metadata(entitlement.identity).unwrap();
    let histories = vec![
        History {
            validator: pool,
            start_height: 1,
            end_height: 19,
            liability_end_seconds: 9_500_000,
            backing: atoms(4_000_000_000_000),
            supply: atoms(4_000_000_000_000),
        },
        History {
            validator: [73; 32],
            start_height: 20,
            end_height: 20,
            liability_end_seconds: 9_600_000,
            backing: atoms(2_000_000_000_000),
            supply: atoms(2_000_000_000_000),
        },
    ];
    let mut exposures = histories
        .iter()
        .map(|h| Exposure::new(h.identity().unwrap(), initial_meta.units))
        .collect::<Vec<_>>();
    exposures.sort_by_key(|e| e.history);
    let selected = SelectedHistory {
        height: 20,
        input_metadata: initial_meta.identity().unwrap(),
        records: histories,
        exposures,
        settlement_sink: [81; 32],
    };
    let mut s = Bridge::new(
        &f.genesis,
        f.trust,
        &f.plan,
        effective::EpochClock { initial_height: 1 },
        Some(selected.clone()),
        23,
    )
    .unwrap();
    assert_eq!(
        s.pool(pool).unwrap(),
        Pool::new(atoms(4_000_000_000_000), atoms(4_000_000_000_000)).unwrap()
    );
    let mut wrong_plan = f.plan.clone();
    wrong_plan.config.protocol_self_bond_minimum += 1;
    assert!(
        Bridge::new(
            &f.genesis,
            f.trust,
            &wrong_plan,
            effective::EpochClock { initial_height: 1 },
            None,
            23
        )
        .is_err()
    );
    assert!(
        Bridge::new(
            &f.genesis,
            Trust {
                artifact: [99; 32],
                ..f.trust
            },
            &f.plan,
            effective::EpochClock { initial_height: 1 },
            None,
            23
        )
        .is_err()
    );
    let artifacts = Artifacts::derive().unwrap();
    println!(
        "I3 profile={}",
        Artifacts::profile()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    for (i, o, t) in &artifacts.setup {
        println!("I3 setup {i}->{o} ms={}", t.as_millis());
    }
    let operator_adoption = s
        .adoption(f.selected_entitlement, f.selected_secret())
        .unwrap();
    let operator_evidence = proof(
        &artifacts,
        &operator_adoption,
        "adopt-authenticated-3T-operator",
    );
    s.admit_claim(&artifacts, &operator_evidence).unwrap();
    let operator_claim = claim(&operator_adoption, 0);
    let adoption = s.adoption(entitlement.identity, secret).unwrap();
    let e = proof(&artifacts, &adoption, "adopt-authenticated-1T-delegator");
    s.admit_claim(&artifacts, &e).unwrap();
    let owned = claim(&adoption, 0);
    let old = s.clone();
    assert!(s.admit_claim(&artifacts, &e).is_err());
    assert!(s == old);
    advance(&mut s, &artifacts, 20, 0);
    let active = s.selected_metadata(&owned.metadata).unwrap();
    let attach = s
        .continuation(
            &[owned],
            secret,
            vec![active],
            Action::AttachSelectedHistory,
            0,
        )
        .unwrap();
    let e = proof(&artifacts, &attach, "bind-two-histories");
    s.admit_claim(&artifacts, &e).unwrap();
    let active = claim(&attach, 0);
    advance(&mut s, &artifacts, 238, 20);
    let assessed = selected.exposures[0].history;
    s.record_liability(assessed, u(1)).unwrap();
    let before_request = s.clone();
    // Coherent private requests outside the qualified power/selection envelope
    // refuse during host preflight, before cryptographic admission or reservation.
    for (c, key, quantity, expected) in [
        (&active, secret, u(1), Reject::Bounds),
        (
            &operator_claim,
            f.selected_secret(),
            operator_claim.metadata.units,
            Reject::State,
        ),
    ] {
        let w = s.request_witness(c, key, quantity).unwrap();
        assert!(mock(&w));
        let evidence = Evidence {
            statement: w.statement,
            proof: vec![0], // nonempty frame reaches host preflight, not a valid proof
        };
        let b = block(
            &s,
            239,
            8_999_000,
            vec![Bridge::request_event(&evidence).unwrap()],
        );
        assert_eq!(s.apply_block(&artifacts, &b), Err(expected));
        assert!(s == before_request);
    }
    let request = s
        .request_witness(&active, secret, atoms(500_000_000_000))
        .unwrap();
    let e = proof(&artifacts, &request, "authorize-partial-unit-exit");
    let request_id = e.statement.nullifiers[0].bytes();
    let retained = claim(&request, 0);
    let pending = claim(&request, 1);
    let request_event = Bridge::request_event(&e).unwrap();
    let request_block = block(&s, 239, 8_999_000, vec![request_event.clone()]);
    let mut bad_reward = request_block.clone();
    bad_reward.events.push(reward(89, pool, 1));
    assert_eq!(s.apply_block(&artifacts, &bad_reward), Err(Reject::Bounds));
    assert!(s == before_request);
    // Preview validates everything but cannot create a finalized reservation.
    let preview = s.prepare(&artifacts, &request_block).unwrap();
    assert!(s == before_request);
    assert!(s.result(request_id).is_none());
    for case in 0..5 {
        let mut b = request_block.clone();
        if let effective::Operation::AuthorizedExit {
            units,
            statement,
            proof,
            ..
        } = &mut b.events[0].operation
        {
            let mut changed = Statement::decode(statement).unwrap();
            match case {
                0 => *units = units.checked_add(u(1)).unwrap(),
                1 => changed.outputs.last_mut().unwrap().1.role = Role::SelfBond,
                2 => changed.outputs.last_mut().unwrap().1.exposures[0].basis = u(1),
                3 => changed.checkpoint = [88; 32],
                _ => proof.push(0),
            }
            *statement = changed.encode().unwrap();
        }
        refused_block(&mut s, &artifacts, &b);
    }
    assert!(s.reducer.apply_selected_block(&request_block).is_err());
    assert!(s == before_request);
    let actual = s.apply_block(&artifacts, &request_block).unwrap();
    assert_eq!(actual, preview);
    assert_eq!(s.pending_count(), 1);
    assert!(s.result(request_id).is_none());
    assert_eq!(s.pool(pool).unwrap().backing, atoms(4_000_000_000_000));
    // Another genuine, differently randomized request cannot spend reserved units.
    let alternative = before_request
        .request_witness(&active, secret, atoms(250_000_000_000))
        .unwrap();
    let alt = proof(
        &artifacts,
        &alternative,
        "alternate-request-same-consumed-input",
    );
    let b = block(
        &s,
        240,
        8_999_100,
        vec![Bridge::request_event(&alt).unwrap()],
    );
    refused_block(&mut s, &artifacts, &b);
    let split = before_request
        .continuation(
            &[active.clone()],
            secret,
            Harness::split_metadata(&active.metadata, atoms(250_000_000_000)).unwrap(),
            Action::Split,
            0,
        )
        .unwrap();
    // Private relation still valid, but the action-independent consumed NF blocks it.
    assert!(mock(&split));
    let old = s.clone();
    assert!(
        s.admit_claim(
            &artifacts,
            &Evidence {
                statement: split.statement,
                proof: vec![]
            }
        )
        .is_err()
    );
    assert!(s == old);
    let mut blocks = vec![request_block];
    let (b, h) = apply(&mut s, &artifacts, 8_999_100, vec![reward(90, pool, 8)]);
    blocks.push(b);
    let frozen = h.update.unwrap();
    assert_eq!(frozen.effective_at, 242);
    assert_eq!(frozen.roster().members()[0].power, 3_500_000_000_007);
    let bad_reward = block(&s, 241, 8_999_200, vec![reward(89, pool, 1)]);
    let protected = s.clone();
    assert_eq!(s.apply_block(&artifacts, &bad_reward), Err(Reject::Bounds));
    assert!(s == protected);
    let (b, _) = apply(&mut s, &artifacts, 8_999_200, vec![reward(91, pool, 8)]);
    blocks.push(b);
    assert!(s.result(request_id).is_none());
    assert_eq!(s.pool(pool).unwrap().backing, atoms(4_000_000_000_016));
    assert_eq!(s.scheduled().get(&242).unwrap(), &frozen);
    // Owner is offline: actual E settlement needs no new owner proof.
    let (b, outcome) = apply(&mut s, &artifacts, 9_000_000, vec![reward(92, pool, 7)]);
    blocks.push(b);
    let result = s.result(request_id).unwrap().clone();
    assert_eq!(result.metadata.units, atoms(500_000_000_002));
    assert_eq!(result.quote_backing, atoms(4_000_000_000_016));
    assert_eq!(
        result
            .quote_backing
            .checked_sub(result.metadata.units)
            .unwrap(),
        atoms(3_500_000_000_014)
    );
    assert_eq!(result.metadata.maturity_seconds, 9_604_800);
    assert_eq!(s.pool(pool).unwrap().backing, atoms(3_500_000_000_021));
    assert_eq!(
        s.role_atoms(pool, Role::SelfBond).unwrap(),
        3_000_000_000_018
    );
    assert_eq!(
        s.role_atoms(pool, Role::Delegation).unwrap(),
        500_000_000_003
    );
    assert_eq!(s.roster(242).unwrap().members()[0].power, 3_500_000_000_007);
    assert_eq!(s.pending_count(), 0);
    assert!(outcome.reward_positions.contains(&role_id(pool, 2)));
    // The same genuine request also qualifies a separate maximum-time selected
    // trace. There is no extra owner proof at E. Wider observation is reserved
    // for completion after every accepted pending exit has become effective.
    let mut terminal = before_request.clone();
    apply(
        &mut terminal,
        &artifacts,
        u64::MAX - 2,
        vec![request_event.clone()],
    );
    let before_horizon = terminal.clone();
    assert_eq!(
        terminal.observe_terminal_maturity(u128::from(u64::MAX) + u128::from(EXIT_SECONDS)),
        Err(Reject::State)
    );
    assert!(terminal == before_horizon);
    apply(&mut terminal, &artifacts, u64::MAX - 1, vec![]);
    apply(&mut terminal, &artifacts, u64::MAX, vec![]);
    apply(&mut terminal, &artifacts, u64::MAX, vec![]);
    let terminal_result = terminal.result(request_id).unwrap().clone();
    assert_eq!(
        terminal_result.metadata.maturity_seconds,
        u128::from(u64::MAX) + u128::from(EXIT_SECONDS)
    );
    assert!(terminal.redeem_metadata(&terminal_result.metadata).is_err());
    terminal
        .observe_terminal_maturity(terminal_result.metadata.maturity_seconds)
        .unwrap();
    assert!(mock(
        &terminal
            .realization_witness(&pending, secret, &terminal_result)
            .unwrap()
    ));
    let allocations = terminal_result
        .metadata
        .exposures
        .iter()
        .map(|e| LiabilityAllocation {
            history: e.history,
            assessed: if e.history == assessed {
                u(1)
            } else {
                Units::ZERO
            },
            due: Units::ZERO,
            paid: Units::ZERO,
        })
        .collect::<Vec<_>>();
    let (resolved, _) = resolve_allocations(&terminal_result.metadata, &allocations).unwrap();
    assert!(terminal.redeem_metadata(&resolved).is_ok());
    let mut replay = before_request.clone();
    for b in &blocks {
        replay.apply_block(&artifacts, b).unwrap();
    }
    assert!(replay == s);
    let old = s.clone();
    s.apply_block(&artifacts, &blocks[0]).unwrap();
    assert!(s == old);
    let mut conflict = blocks.last().unwrap().clone();
    conflict.maturity_time += 1;
    refused_block(&mut s, &artifacts, &conflict);
    apply(&mut s, &artifacts, 9_600_000, vec![]);
    for case in 0..7 {
        let mut bad = result.clone();
        match case {
            0 => bad.source_state = [12; 32],
            1 => bad.transition = [13; 32],
            2 => bad.metadata.units = bad.metadata.units.checked_add(u(1)).unwrap(),
            3 => bad.effective_height -= 1,
            4 => bad.effective_seconds -= 1,
            5 => bad.metadata.maturity_seconds -= 1,
            _ => bad.metadata.exposures.pop().map(|_| ()).unwrap(),
        };
        assert!(s.realization_witness(&pending, secret, &bad).is_err());
    }
    let late = s.realization_witness(&pending, secret, &result).unwrap();
    let e = proof(&artifacts, &late, "late-realization-preserves-E-price-time");
    let assets_before = s.asset_totals();
    s.admit_realization(&artifacts, &e, &result).unwrap();
    assert_eq!(s.asset_totals(), assets_before);
    let exiting = claim(&late, 0);
    let old = s.clone();
    assert!(s.admit_realization(&artifacts, &e, &result).is_err());
    assert!(s == old);
    assert!(s.redeem_metadata(&exiting.metadata).is_err());
    // Full remaining successor exits independently; operator stays active.
    let full = s
        .request_witness(&retained, secret, retained.metadata.units)
        .unwrap();
    let e = proof(&artifacts, &full, "authorize-full-retained-successor-exit");
    let full_id = e.statement.nullifiers[0].bytes();
    let full_pending = claim(&full, 0);
    apply(
        &mut s,
        &artifacts,
        9_600_001,
        vec![Bridge::request_event(&e).unwrap()],
    );
    apply(&mut s, &artifacts, 9_604_800, vec![]);
    assert!(s.redeem_metadata(&exiting.metadata).is_err()); // outstanding liability, despite maturity
    let receipt = Settlement {
        binding: s.book().claims.binding,
        claim_nullifier: exiting
            .nullifier(s.book().claims.binding, Artifacts::profile(), secret)
            .unwrap(),
        input_metadata: exiting.metadata.identity().unwrap(),
        allocations: exiting
            .metadata
            .exposures
            .iter()
            .map(|e| {
                let positive = e.history == assessed;
                LiabilityAllocation {
                    history: e.history,
                    assessed: if positive { u(1) } else { Units::ZERO },
                    due: if positive { u(Q) } else { Units::ZERO },
                    paid: if positive { u(Q) } else { Units::ZERO },
                }
            })
            .collect(),
    };
    let settled = s.settlement_witness(&exiting, secret, &receipt).unwrap();
    let e = proof(&artifacts, &settled, "approved-owner-debt-DATA");
    s.admit_settlement(&artifacts, &e, &receipt).unwrap();
    let settled_claim = claim(&settled, 0);
    let (m, payout) = s.redeem_metadata(&settled_claim.metadata).unwrap();
    assert_eq!(payout, 500_000_000_001);
    let redeem = s
        .continuation(&[settled_claim], secret, vec![m], Action::Redeem, payout)
        .unwrap();
    let e = proof(&artifacts, &redeem, "redeem-at-original-maturity-DATA");
    s.admit_claim(&artifacts, &e).unwrap();
    let first_carry = claim(&redeem, 0);
    advance(&mut s, &artifacts, 479, 9_604_800);
    let (_, h) = apply(&mut s, &artifacts, 9_999_998, vec![]);
    assert_eq!(
        h.update.unwrap().roster().members()[0].power,
        3_000_000_000_018
    );
    apply(&mut s, &artifacts, 9_999_999, vec![]);
    apply(&mut s, &artifacts, 10_000_000, vec![]);
    let full_result = s.result(full_id).unwrap().clone();
    assert_eq!(full_result.metadata.units, atoms(500_000_000_003));
    assert_eq!(full_result.metadata.maturity_seconds, 10_604_800);
    assert_eq!(s.role_units(pool, Role::Delegation), Units::ZERO);
    assert_eq!(s.pool(pool).unwrap().backing, atoms(3_000_000_000_018));
    assert_eq!(s.roster(482).unwrap().members()[0].power, 3_000_000_000_018);
    apply(&mut s, &artifacts, 10_600_000, vec![]);
    let full_late = s
        .realization_witness(&full_pending, secret, &full_result)
        .unwrap();
    let e = proof(&artifacts, &full_late, "late-full-exit-realization");
    s.admit_realization(&artifacts, &e, &full_result).unwrap();
    let full_claim = claim(&full_late, 0);
    let receipt = Settlement {
        binding: s.book().claims.binding,
        claim_nullifier: full_claim
            .nullifier(s.book().claims.binding, Artifacts::profile(), secret)
            .unwrap(),
        input_metadata: full_claim.metadata.identity().unwrap(),
        allocations: full_claim
            .metadata
            .exposures
            .iter()
            .map(|e| LiabilityAllocation {
                history: e.history,
                assessed: if e.history == assessed {
                    u(1)
                } else {
                    Units::ZERO
                },
                due: Units::ZERO,
                paid: Units::ZERO,
            })
            .collect(),
    };
    let zero = s.settlement_witness(&full_claim, secret, &receipt).unwrap();
    let e = proof(&artifacts, &zero, "approved-zero-allocation-DATA");
    s.admit_settlement(&artifacts, &e, &receipt).unwrap();
    let zero_claim = claim(&zero, 0);
    assert!(s.redeem_metadata(&zero_claim.metadata).is_err());
    apply(&mut s, &artifacts, 10_604_800, vec![]);
    let (m, payout) = s.redeem_metadata(&zero_claim.metadata).unwrap();
    assert_eq!(payout, 500_000_000_003);
    let redeem = s
        .continuation(&[zero_claim], secret, vec![m], Action::Redeem, payout)
        .unwrap();
    let e = proof(&artifacts, &redeem, "full-successor-redemption-DATA");
    s.admit_claim(&artifacts, &e).unwrap();
    let second_carry = claim(&redeem, 0);
    let (m, payout) =
        Harness::merge_metadata(&first_carry.metadata, &second_carry.metadata).unwrap();
    assert_eq!(payout, 0);
    assert_eq!(m.units, Units::ZERO);
    let merge = s
        .continuation(
            &[first_carry, second_carry],
            secret,
            vec![m],
            Action::Merge,
            payout,
        )
        .unwrap();
    let e = proof(&artifacts, &merge, "merge-terminal-owner-carries");
    s.admit_claim(&artifacts, &e).unwrap();
    assert_eq!(
        s.asset_totals(),
        (
            u128::from(atoms(3_000_000_000_018).get()),
            Units::ZERO,
            atoms(1_000_000_000_004),
            atoms(1),
            Units::ZERO
        )
    );
    assert!(f.genesis.partition().state_bytes() == initial_rights);
    assert!(
        f.genesis
            .partition()
            .entitlements()
            .iter()
            .all(|e| !e.consumed)
    );
    println!(
        "I3 joined PASS: claim_proofs=13 initializer_owner_proofs=2 accepted_claim_effects=12 effective_reservations=2 partial_R239_H240_E242 full_R244_H480_E482 request_effects=2 duplicate_effects=0 released_DATA=1T+4 sink_DATA=1 operator_backing=3T+18 funded_reward_DATA=23 retained_carry=0; native/durable/PNDR NOT_RUN"
    );
}
