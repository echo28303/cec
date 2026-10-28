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
fn s04_i3_request_constraints_and_terminal_capacity() {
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
    genuine_active_partial_then_full_exit(false);
}

#[test]
#[ignore = "genuine fractional exits, tiny optional exit, and late owner realization"]
fn s04_i4_genuine_fractional_partial_full_and_one_quantum_exit() {
    genuine_active_partial_then_full_exit(true);
}

// Keep the original I3 8/8/7 regression and I4 domain extension on one actual
// initializer/owner/scheduler journey. Each test derives its artifacts only once.
fn genuine_active_partial_then_full_exit(fractional: bool) {
    let rewards = if fractional { [1, 1, 1] } else { [8, 8, 7] };
    let source = rewards.iter().sum();
    let partial_assets = if fractional {
        u(2_048_000_000_001_024)
    } else {
        atoms(500_000_000_002)
    };
    let full_assets = if fractional {
        u(2_048_000_000_001_609)
    } else {
        atoms(500_000_000_003)
    };
    let operator_backing = if fractional {
        u(12_288_000_000_009_655)
    } else {
        atoms(3_000_000_000_018)
    };
    let snapshot_power = if fractional {
        3_500_000_000_000
    } else {
        3_500_000_000_007
    };
    let final_power = i64::try_from(operator_backing.get() / Q).unwrap();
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
        source,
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
            source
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
            source
        )
        .is_err()
    );
    // The joined source snapshot must reject malformed role attribution and
    // asset funding before it can supply authenticated selection inputs.
    if fractional {
        let good = s.book().clone();
        let mut bad_roles = good.clone();
        bad_roles.roles.insert(
            (pool, 2),
            s.role_units(pool, Role::Delegation)
                .checked_sub(u(1))
                .unwrap(),
        );
        assert!(bad_roles.funded().is_err());
        assert!(bad_roles.conserved().is_err());
        let mut bad_funding = good.clone();
        bad_funding.claims.source_assets =
            bad_funding.claims.source_assets.checked_add(u(1)).unwrap();
        assert!(bad_funding.conserved().is_err());
        assert!(s.book() == &good);
    }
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
    if fractional {
        // Independently funded 4M reward DATA uses the real joined accountant.
        // This branch has no owner operation and requires no extra claim proof.
        let mut reward_only = Bridge::new(
            &f.genesis,
            f.trust,
            &f.plan,
            effective::EpochClock { initial_height: 1 },
            None,
            4_000_000,
        )
        .unwrap();
        advance(&mut reward_only, &artifacts, 239, 0);
        let unfunded = block(&reward_only, 240, 1_000, vec![reward(85, pool, 4_000_001)]);
        refused_block(&mut reward_only, &artifacts, &unfunded);
        let (_, h) = apply(
            &mut reward_only,
            &artifacts,
            1_000,
            vec![reward(86, pool, 4_000_000)],
        );
        let frozen = h.update.unwrap();
        assert_eq!(frozen.roster().members()[0].power, 4_000_004_000_000);
        assert_eq!(
            reward_only.pool(pool).unwrap().backing,
            atoms(4_000_004_000_000)
        );
        assert_eq!(reward_only.asset_totals().4, Units::ZERO);
        apply(&mut reward_only, &artifacts, 1_001, vec![]);
        assert_eq!(reward_only.scheduled().get(&242).unwrap(), &frozen);
        apply(&mut reward_only, &artifacts, 1_002, vec![]);
        assert_eq!(
            reward_only.roster(242).unwrap().members()[0].power,
            4_000_004_000_000
        );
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
    if fractional {
        genuine_one_quantum_exit(s.clone(), &artifacts, &active, secret, pool);
    }
    // The whole operator exit still violates the independent nonempty-roster
    // domain. This is host preflight evidence, with a coherent private relation.
    let w = s
        .request_witness(
            &operator_claim,
            f.selected_secret(),
            operator_claim.metadata.units,
        )
        .unwrap();
    assert!(mock(&w));
    let evidence = Evidence {
        statement: w.statement,
        proof: vec![0],
    };
    let b = block(
        &s,
        239,
        8_999_000,
        vec![Bridge::request_event(&evidence).unwrap()],
    );
    assert_eq!(s.apply_block(&artifacts, &b), Err(Reject::State));
    assert!(s == before_request);
    // A different private key cannot authorize the initialized owner's claim.
    let thief = s
        .request_witness(&active, f.selected_secret(), atoms(500_000_000_000))
        .unwrap();
    assert!(!mock(&thief));
    let bad = Evidence {
        statement: thief.statement,
        proof: vec![0],
    };
    let b = block(
        &s,
        239,
        8_999_000,
        vec![Bridge::request_event(&bad).unwrap()],
    );
    refused_block(&mut s, &artifacts, &b);
    let request = s
        .request_witness(&active, secret, atoms(500_000_000_000))
        .unwrap();
    let e = proof(&artifacts, &request, "authorize-partial-unit-exit");
    let request_id = e.statement.nullifiers[0].bytes();
    let retained = claim(&request, 0);
    let pending = claim(&request, 1);
    let request_event = Bridge::request_event(&e).unwrap();
    let request_block = block(&s, 239, 8_999_000, vec![request_event.clone()]);
    // A funded reward1 is now accepted even before the snapshot. A cloned
    // branch keeps the main arithmetic trace on the declared 1/1/1 rewards.
    if fractional {
        let mut small = request_block.clone();
        small.events.push(reward(89, pool, 1));
        let mut branch = s.clone();
        branch.apply_block(&artifacts, &small).unwrap();
        assert_eq!(branch.pool(pool).unwrap().backing, atoms(4_000_000_000_001));
        assert_eq!(branch.pending_count(), 1);
        assert!(s == before_request);
    }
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
    // Mutation cases above protect context/proof integrity. They do not claim
    // stale proofs exercise host arithmetic; genuine competing requests below do.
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
    let (b, h) = apply(
        &mut s,
        &artifacts,
        8_999_100,
        vec![reward(90, pool, rewards[0])],
    );
    blocks.push(b);
    let frozen = h.update.unwrap();
    assert_eq!(frozen.effective_at, 242);
    assert_eq!(frozen.roster().members()[0].power, snapshot_power);
    let (b, _) = apply(
        &mut s,
        &artifacts,
        8_999_200,
        vec![reward(91, pool, rewards[1])],
    );
    blocks.push(b);
    assert!(s.result(request_id).is_none());
    assert_eq!(
        s.pool(pool).unwrap().backing,
        atoms(4_000_000_000_000 + rewards[0] + rewards[1])
    );
    assert_eq!(s.scheduled().get(&242).unwrap(), &frozen);
    // Owner is offline: actual E settlement needs no new owner proof.
    let (b, outcome) = apply(
        &mut s,
        &artifacts,
        9_000_000,
        vec![reward(92, pool, rewards[2])],
    );
    blocks.push(b);
    let result = s.result(request_id).unwrap().clone();
    assert_eq!(result.metadata.units, partial_assets);
    assert_eq!(
        result.quote_backing,
        atoms(4_000_000_000_000 + rewards[0] + rewards[1])
    );
    assert_eq!(
        result
            .quote_backing
            .checked_sub(result.metadata.units)
            .unwrap(),
        atoms(4_000_000_000_000 + rewards[0] + rewards[1])
            .checked_sub(partial_assets)
            .unwrap()
    );
    assert_eq!(result.metadata.maturity_seconds, 9_604_800);
    assert_eq!(
        s.pool(pool).unwrap().backing,
        atoms(4_000_000_000_000 + source)
            .checked_sub(partial_assets)
            .unwrap()
    );
    assert_role_value(
        &s,
        pool,
        Role::SelfBond,
        if fractional {
            (42_000_000_000_033, 14)
        } else {
            (3_000_000_000_018, 1)
        },
    );
    assert_role_value(
        &s,
        pool,
        Role::Delegation,
        if fractional {
            (14_000_000_000_011, 28)
        } else {
            (500_000_000_003, 1)
        },
    );
    assert_eq!(s.roster(242).unwrap().members()[0].power, snapshot_power);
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
                    due: if positive && !fractional {
                        u(Q)
                    } else {
                        Units::ZERO
                    },
                    paid: if positive && !fractional {
                        u(Q)
                    } else {
                        Units::ZERO
                    },
                }
            })
            .collect(),
    };
    // This is explicit selected owner-allocation DATA against a positive
    // recorded assessment. Omitting that assessment cannot default debt to zero.
    if fractional {
        assert!(receipt.allocations.iter().any(|a| a.assessed == u(1)));
        assert!(
            receipt
                .allocations
                .iter()
                .all(|a| a.due == Units::ZERO && a.paid == Units::ZERO)
        );
        let old = s.clone();
        let mut missing = receipt.clone();
        missing
            .allocations
            .iter_mut()
            .for_each(|a| a.assessed = Units::ZERO);
        assert!(s.settlement_witness(&exiting, secret, &missing).is_err());
        assert!(s == old);
    }
    let settled = s.settlement_witness(&exiting, secret, &receipt).unwrap();
    let e = proof(&artifacts, &settled, "approved-owner-debt-DATA");
    s.admit_settlement(&artifacts, &e, &receipt).unwrap();
    let settled_claim = claim(&settled, 0);
    let (m, payout) = s.redeem_metadata(&settled_claim.metadata).unwrap();
    assert_eq!(
        payout,
        if fractional {
            500_000_000_000
        } else {
            500_000_000_001
        }
    );
    let redeem = s
        .continuation(&[settled_claim], secret, vec![m], Action::Redeem, payout)
        .unwrap();
    let e = proof(&artifacts, &redeem, "redeem-at-original-maturity-DATA");
    s.admit_claim(&artifacts, &e).unwrap();
    let first_carry = claim(&redeem, 0);
    assert_eq!(
        first_carry.metadata.units,
        if fractional { u(1024) } else { Units::ZERO }
    );
    advance(&mut s, &artifacts, 479, 9_604_800);
    let (_, h) = apply(&mut s, &artifacts, 9_999_998, vec![]);
    assert_eq!(h.update.unwrap().roster().members()[0].power, final_power);
    apply(&mut s, &artifacts, 9_999_999, vec![]);
    apply(&mut s, &artifacts, 10_000_000, vec![]);
    let full_result = s.result(full_id).unwrap().clone();
    assert_eq!(full_result.metadata.units, full_assets);
    assert_eq!(full_result.metadata.maturity_seconds, 10_604_800);
    assert_eq!(s.role_units(pool, Role::Delegation), Units::ZERO);
    assert_eq!(s.pool(pool).unwrap().backing, operator_backing);
    assert_eq!(s.roster(482).unwrap().members()[0].power, final_power);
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
    assert_eq!(
        payout,
        if fractional {
            500_000_000_000
        } else {
            500_000_000_003
        }
    );
    let redeem = s
        .continuation(&[zero_claim], secret, vec![m], Action::Redeem, payout)
        .unwrap();
    let e = proof(&artifacts, &redeem, "full-successor-redemption-DATA");
    s.admit_claim(&artifacts, &e).unwrap();
    let second_carry = claim(&redeem, 0);
    assert_eq!(
        second_carry.metadata.units,
        if fractional { u(1609) } else { Units::ZERO }
    );
    let (m, payout) =
        Harness::merge_metadata(&first_carry.metadata, &second_carry.metadata).unwrap();
    assert_eq!(payout, 0);
    assert_eq!(m.units, if fractional { u(2633) } else { Units::ZERO });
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
            u128::from(operator_backing.get()),
            if fractional { u(2633) } else { Units::ZERO },
            atoms(if fractional {
                1_000_000_000_000
            } else {
                1_000_000_000_004
            }),
            if fractional { Units::ZERO } else { atoms(1) },
            Units::ZERO
        )
    );
    let (backing, held, released, sink, remaining_source) = s.asset_totals();
    assert_eq!(
        backing
            + u128::from(held.get())
            + u128::from(released.get())
            + u128::from(sink.get())
            + u128::from(remaining_source.get()),
        u128::from(atoms(4_000_000_000_000 + source).get())
    );
    assert!(f.genesis.partition().state_bytes() == initial_rights);
    assert!(
        f.genesis
            .partition()
            .entitlements()
            .iter()
            .all(|e| !e.consumed)
    );
    if fractional {
        println!(
            "I4 joined PASS: actual initialized3T/1T rewards1/1/1 partial_reserve_quanta=2048000000001024 full_reserve_quanta=2048000000001609 carries=1024+1609=2633 released_DATA=1T sink_DATA=0 operator_backing_quanta=12288000000009655; native/durable/PNDR NOT_RUN"
        );
    } else {
        println!(
            "I3 joined PASS: claim_proofs=13 initializer_owner_proofs=2 accepted_claim_effects=12 effective_reservations=2 partial_R239_H240_E242 full_R244_H480_E482 request_effects=2 duplicate_effects=0 released_DATA=1T+4 sink_DATA=1 operator_backing=3T+18 funded_reward_DATA=23 retained_carry=0; native/durable/PNDR NOT_RUN"
        );
    }
}

fn assert_role_value(s: &Bridge, pool: Id, role: Role, expected: (u128, u128)) {
    let (numerator, denominator) = s.role_value(pool, role).unwrap();
    assert_eq!(
        numerator.checked_mul(expected.1).unwrap(),
        denominator.checked_mul(expected.0).unwrap()
    );
}

// This optional branch spends the actual attached 1T successor. Both selected
// history bases equal its units, so a one-quantum split is exactly representable.
// It reuses the initializer/artifacts and preserves required history attachment.
fn genuine_one_quantum_exit(
    mut s: Bridge,
    artifacts: &Artifacts,
    owned: &Claim,
    secret: Fp,
    pool: Id,
) {
    assert_eq!(owned.metadata.exposures.len(), 2);
    assert!(
        owned
            .metadata
            .exposures
            .iter()
            .all(|e| e.basis == owned.metadata.units)
    );
    let initial = s.pool(pool).unwrap();
    advance(&mut s, artifacts, 238, 20);
    let request = s.request_witness(owned, secret, u(1)).unwrap();
    let evidence = proof(
        artifacts,
        &request,
        "one-quantum-from-actual-attached-successor",
    );
    let request_id = evidence.statement.nullifiers[0].bytes();
    let retained = claim(&request, 0);
    let pending = claim(&request, 1);
    assert_eq!(
        retained.metadata.units,
        owned.metadata.units.checked_sub(u(1)).unwrap()
    );
    let before_request = s.clone();
    let (request_block, _) = apply(
        &mut s,
        artifacts,
        8_999_000,
        vec![Bridge::request_event(&evidence).unwrap()],
    );
    assert_eq!(s.pending_count(), 1);
    assert_eq!(s.pool(pool).unwrap(), initial); // pending units remain backed
    let (_, outcome) = apply(&mut s, artifacts, 8_999_100, vec![reward(93, pool, 1)]);
    let frozen = outcome.update.unwrap();
    assert_eq!(frozen.effective_at, 242);
    assert_eq!(frozen.roster().members()[0].power, 4_000_000_000_000);
    assert_role_value(&s, pool, Role::SelfBond, (12_000_000_000_003, 4));
    assert_role_value(&s, pool, Role::Delegation, (4_000_000_000_001, 4));
    let projected = s.pool(pool).unwrap().exit(u(1)).unwrap();
    assert_eq!(projected.1, u(1));
    assert_eq!(projected.0.backing.get() / Q, 4_000_000_000_000);
    apply(&mut s, artifacts, 8_999_200, vec![reward(94, pool, 1)]);
    assert_eq!(s.scheduled().get(&242).unwrap(), &frozen);
    assert!(s.result(request_id).is_none());
    assert_eq!(s.pending_count(), 1);
    assert_eq!(s.pool(pool).unwrap().supply, initial.supply);
    // No owner proof or presence at E, and no recurring fractional deferral.
    apply(&mut s, artifacts, 9_000_000, vec![]);
    let result = s.result(request_id).unwrap().clone();
    assert_eq!(s.pending_count(), 0);
    assert_eq!(result.effective_height, 242);
    assert_eq!(result.effective_seconds, 9_000_000);
    assert_eq!(result.metadata.maturity_seconds, 9_604_800);
    assert_eq!(result.requested_units, u(1));
    assert_eq!(result.metadata.units, u(1));
    assert_eq!(
        result.quote_backing,
        initial.backing.checked_add(atoms(2)).unwrap()
    );
    assert_eq!(
        s.pool(pool).unwrap().backing,
        initial
            .backing
            .checked_add(atoms(2))
            .unwrap()
            .checked_sub(u(1))
            .unwrap()
    );
    assert_eq!(
        s.pool(pool).unwrap().supply,
        initial.supply.checked_sub(u(1)).unwrap()
    );
    assert_eq!(
        s.role_units(pool, Role::Delegation),
        retained.metadata.units
    );
    assert_eq!(s.roster(242).unwrap().members()[0].power, 4_000_000_000_000);
    let after_effective = s.clone();
    s.apply_block(artifacts, &request_block).unwrap();
    assert!(s == after_effective);
    let mut conflict = request_block.clone();
    conflict.maturity_time += 1;
    refused_block(&mut s, artifacts, &conflict);
    // An initial-state replay authorizes the same actual retained successor.
    let mut replay = before_request;
    replay.apply_block(artifacts, &request_block).unwrap();
    assert_eq!(replay.pending_count(), 1);
    apply(&mut s, artifacts, 9_600_000, vec![]);
    let old = s.clone();
    assert!(s.realization_witness(&retained, secret, &result).is_err());
    let mut substituted = result.clone();
    substituted.metadata.units = u(2);
    assert!(
        s.realization_witness(&pending, secret, &substituted)
            .is_err()
    );
    assert!(s == old);
    let late = s.realization_witness(&pending, secret, &result).unwrap();
    let evidence = proof(
        artifacts,
        &late,
        "one-quantum-late-realization-original-price-time",
    );
    let assets = s.asset_totals();
    s.admit_realization(artifacts, &evidence, &result).unwrap();
    assert_eq!(s.asset_totals(), assets);
    let exiting = claim(&late, 0);
    assert_eq!(exiting.metadata.maturity_seconds, 9_604_800);
    assert_eq!(exiting.metadata.units, u(1));
    assert!(exiting.metadata.exposures.iter().all(|e| e.basis == u(1)));
    assert!(s.redeem_metadata(&exiting.metadata).is_err());
    let old = s.clone();
    assert!(s.admit_realization(artifacts, &evidence, &result).is_err());
    assert!(s == old);
    apply(&mut s, artifacts, 9_604_800, vec![]);
    // Maturity does not erase the two histories or their selected assessment.
    // Main journey below separately proves settlement/redemption/owned carries.
    assert!(s.redeem_metadata(&exiting.metadata).is_err());
    assert_eq!(s.asset_totals().1, u(1));
    println!(
        "I4 one-quantum PASS: actual attached successor with exact history bases, R239/H240/E242, H/H+1 reward1, reserve=1quanta, late realization, original maturity=9604800, retained owner reserve=1quanta, unresolved liability still holds; native/durable/PNDR NOT_RUN"
    );
}
