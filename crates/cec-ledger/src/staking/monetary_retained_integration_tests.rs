//! COMPONENT DATA through the actual MonetaryBook retained dispatch. The legacy
//! reference audit is additional test work, not native timing or financial proof.
use super::super::monetary_population::Limits as PopulationLimits;
use super::*;
use std::path::PathBuf;
static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn id(n: u64) -> Id {
    let mut bytes = [0; 32];
    bytes[24..].copy_from_slice(&n.to_be_bytes());
    bytes
}
fn u(n: u64) -> Units {
    Units::new(n).unwrap()
}
fn limits() -> Limits {
    Limits {
        pools: 32,
        origins: 64,
        branches: 256,
        events: 64,
        liabilities: 4096,
    }
}
fn base_branch(identity: Id, role: Role, quantity: Units, assets: Units) -> Branch {
    Branch {
        parent: None,
        domain: identity,
        origin: identity,
        pool: id(90),
        kind: BranchKind::Bonded(role),
        shares: quantity,
        economic_shares: quantity,
        lag_reward_weight: Units::ZERO,
        assets,
    }
}
fn context() -> crate::page_store::Context {
    crate::page_store::Context {
        network: id(301),
        config: id(302),
        genesis: id(303),
        profile: id(304),
    }
}
fn pair() -> (PathBuf, MonetaryBook, MonetaryBook) {
    let mut legacy = MonetaryBook::new(limits());
    for (n, role, amount) in [(1, Role::SelfBond, 1000), (2, Role::Delegation, 2000)] {
        legacy
            .add_origin(
                id(n),
                Origin {
                    kind: OriginKind::Genesis,
                    accepted_height: 1,
                },
                id(n),
                base_branch(id(n), role, u(amount), u(amount)),
            )
            .unwrap();
    }
    let directory = std::env::temp_dir().join(format!(
        "cec-retained-money-integration-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    assert!(!directory.exists());
    let retained = RetainedBook::open(
        &directory,
        id(305),
        context(),
        id(306),
        PopulationLimits {
            max_buckets: 64,
            max_count_queries: 32768,
        },
    )
    .unwrap();
    let mut actual = legacy.clone();
    actual.begin_retained_candidate();
    actual.enable_retained(retained).unwrap();
    (directory, legacy, actual)
}
fn equivalent(legacy: &MonetaryBook, actual: &MonetaryBook) {
    for role in [None, Some(Role::SelfBond), Some(Role::Delegation)] {
        assert_eq!(
            actual.pool_assets(id(90), role),
            legacy.pool_assets(id(90), role)
        );
        assert_eq!(
            actual.pool_shares(id(90), role),
            legacy.pool_shares(id(90), role)
        );
    }
    assert_eq!(
        actual.pool_economic_shares(id(90)),
        legacy.pool_economic_shares(id(90))
    );
    assert_eq!(actual.stock(), legacy.stock());
    assert_eq!(actual.treasury, legacy.treasury);
    assert_eq!(actual.events, legacy.events);
    assert_eq!(actual.penalty_outflows, legacy.penalty_outflows);
    assert_eq!(actual.held_penalty_outflows, legacy.held_penalty_outflows);
    assert_eq!(actual.reserved_branches, legacy.reserved_branches);
    for (identity, expected) in &legacy.branches {
        let observed = actual
            .branches
            .get(identity)
            .cloned()
            .or_else(|| actual.retained_branch(*identity).unwrap());
        assert_eq!(observed.as_ref(), Some(expected), "branch {:?}", identity);
    }
    legacy.validate().unwrap();
    actual.validate().unwrap();
}
fn commissions(legacy: &mut MonetaryBook, actual: &mut MonetaryBook) {
    for n in 10..16 {
        // One shared allocation for the whole candidate, not per sub-operation.
        actual.begin_retained_candidate();
        assert_eq!(actual.reward(id(90), u(90)), legacy.reward(id(90), u(90)));
        equivalent(legacy, actual);
        let before_supply = legacy.pool_economic_shares(id(90)).unwrap();
        let before_backing = legacy.pool_assets(id(90), None).unwrap();
        assert!(before_backing > before_supply);
        // Incoming1 would mint0 at the old price, invoking actual QN01.
        let quote = legacy.issuance_quote(id(90), u(1)).unwrap();
        assert_eq!(actual.issuance_quote(id(90), u(1)).unwrap(), quote);
        assert_eq!(quote.0.backing, quote.0.supply);
        equivalent(legacy, actual);
        let origin = Origin {
            kind: OriginKind::Commission,
            accepted_height: n,
        };
        let branch = base_branch(id(n), Role::SelfBond, quote.1.units, quote.1.cost);
        legacy
            .add_origin(id(n), origin.clone(), id(n), branch.clone())
            .unwrap();
        actual.add_origin(id(n), origin, id(n), branch).unwrap();
        equivalent(legacy, actual);
        legacy.revalue(id(90)).unwrap();
        actual.revalue(id(90)).unwrap();
        if n % 2 == 0 {
            legacy.rebase(id(90)).unwrap();
            actual.rebase(id(90)).unwrap();
        }
        equivalent(legacy, actual);
    }
}
#[test]
fn retained_actual_book_reward_split_payout_evidence_and_reopen_match_legacy() {
    let (directory, mut legacy, mut actual) = pair();
    commissions(&mut legacy, &mut actual);
    assert_eq!(actual.origins.len(), 2);
    assert_eq!(actual.branches.len(), 2);
    assert_eq!(
        actual
            .retained
            .as_ref()
            .unwrap()
            .implicit_member_count(id(90))
            .unwrap(),
        6
    );
    let bytes = actual.encode(super::super::MAX_STATE_BYTES).unwrap();
    assert_eq!(actual.snapshot(id(90)), Err(Reject::Bounds));
    assert_eq!(actual.encode(super::super::MAX_STATE_BYTES).unwrap(), bytes);
    actual.begin_retained_candidate();
    legacy.reserve_branches(2).unwrap();
    actual.reserve_branches(2).unwrap();
    assert_eq!(
        actual.split_branch(
            id(1),
            id(101),
            id(102),
            u(333),
            id(90),
            id(400),
            BranchKind::Held,
            true
        ),
        legacy.split_branch(
            id(1),
            id(101),
            id(102),
            u(333),
            id(90),
            id(400),
            BranchKind::Held,
            true
        )
    );
    equivalent(&legacy, &actual);
    let residual = legacy.branches[&id(101)].shares;
    legacy
        .relocate(
            id(101),
            id(90),
            id(401),
            BranchKind::Bonded(Role::SelfBond),
            residual,
        )
        .unwrap();
    actual
        .relocate(
            id(101),
            id(90),
            id(401),
            BranchKind::Bonded(Role::SelfBond),
            residual,
        )
        .unwrap();
    equivalent(&legacy, &actual);
    assert_eq!(actual.pay(id(102)), legacy.pay(id(102)));
    equivalent(&legacy, &actual);
    // Whole departure exercises frozen valuation without an implicit revalue.
    actual.begin_retained_candidate();
    actual.promote_retained(id(12)).unwrap();
    let whole = legacy.branches[&id(12)].shares;
    legacy
        .relocate(id(12), id(90), id(402), BranchKind::Held, whole)
        .unwrap();
    actual
        .relocate(id(12), id(90), id(402), BranchKind::Held, whole)
        .unwrap();
    equivalent(&legacy, &actual);
    assert_eq!(actual.pay(id(12)), legacy.pay(id(12)));
    equivalent(&legacy, &actual);
    actual.begin_retained_candidate();
    for n in 10..16 {
        actual.promote_retained(id(n)).unwrap();
    }
    equivalent(&legacy, &actual);
    assert_eq!(
        actual
            .retained
            .as_ref()
            .unwrap()
            .implicit_member_count(id(90))
            .unwrap(),
        0
    );
    let snapshot = legacy.snapshot(id(90)).unwrap();
    assert_eq!(actual.snapshot(id(90)).unwrap(), snapshot);
    let input = AssessmentInput {
        paged: None,
        order: EventOrder {
            finalized_height: 100,
            identity: id(500),
        },
        validator: id(90),
        reference_height: 99,
        basis: snapshot.basis,
        scopes: snapshot.scopes,
    };
    actual.begin_retained_candidate();
    let expected = legacy.assess_batch(vec![input.clone()]).unwrap();
    assert!(expected > Units::ZERO);
    assert_eq!(actual.assess_batch(vec![input]).unwrap(), expected);
    equivalent(&legacy, &actual);
    assert_eq!(actual.collect(), legacy.collect());
    equivalent(&legacy, &actual);
    assert_eq!(actual.reward(id(90), u(17)), legacy.reward(id(90), u(17)));
    equivalent(&legacy, &actual);
    let raw = actual.encode(super::super::MAX_STATE_BYTES).unwrap();
    let restored =
        MonetaryBook::decode_retained(&raw, limits(), &directory, id(305), context(), id(306))
            .unwrap();
    assert_eq!(restored.encode(super::super::MAX_STATE_BYTES).unwrap(), raw);
    assert_eq!(restored, actual);
    equivalent(&legacy, &restored);
    let mut wrong = context();
    wrong.config[0] ^= 1;
    assert!(
        MonetaryBook::decode_retained(&raw, limits(), &directory, id(305), wrong, id(306)).is_err()
    );
    drop(restored);
    drop(actual);
    std::fs::remove_dir_all(directory).unwrap();
}
#[test]
fn retained_actual_book_budget_refusal_keeps_selected_money_and_roots() {
    let (directory, mut legacy, mut actual) = pair();
    commissions(&mut legacy, &mut actual);
    let raw = actual.encode(super::super::MAX_STATE_BYTES).unwrap();
    let before = actual.clone();
    actual.candidate_work.0 = Work {
        reads: 0,
        writes: 0,
        new_bytes: 0,
    };
    assert_eq!(actual.reward(id(90), u(1)), Err(Reject::Bounds));
    assert_eq!(actual, before);
    assert_eq!(actual.encode(super::super::MAX_STATE_BYTES).unwrap(), raw);
    equivalent(&legacy, &actual);
    drop(before);
    drop(actual);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn a2_real_retained_book_matches_positive_reserve_preflight_without_keys() {
    use super::super::rewards::accrue;
    use cec_nam::dpos::{Pool, Q};
    // The actual retained economic dispatch and ordinary quantized accrual
    // must agree before any A2 genesis, financial proof or signer exists.
    let mut dense = MonetaryBook::new(limits());
    dense
        .add_origin(
            id(1),
            Origin {
                kind: OriginKind::Genesis,
                accepted_height: 1,
            },
            id(1),
            base_branch(id(1), Role::SelfBond, u(10 * Q), u(10 * Q)),
        )
        .unwrap();
    let directory =
        std::env::temp_dir().join(format!("cec-a2-money-preflight-{}", std::process::id()));
    assert!(!directory.exists());
    let retained = RetainedBook::open(
        &directory,
        id(305),
        context(),
        id(306),
        PopulationLimits {
            max_buckets: 64,
            max_count_queries: 32768,
        },
    )
    .unwrap();
    let mut actual = dense.clone();
    actual.begin_retained_candidate();
    actual.enable_retained(retained).unwrap();
    let mut pool = Pool::new(u(10 * Q), u(10 * Q)).unwrap();
    let mut reserve = Units::ZERO;
    for height in 1..=22 {
        let quote = accrue(pool, reserve, u(1_000_000 * Q), 250_000, 0).unwrap();
        for book in [&mut dense, &mut actual] {
            book.begin_retained_candidate();
            assert_eq!(book.reward(id(90), u(750_000 * Q)).unwrap(), Units::ZERO);
            let (price, entry) = book
                .issuance_quote(id(90), reserve.checked_add(u(250_000 * Q)).unwrap())
                .unwrap();
            assert_eq!(entry.units, quote.minted);
            assert_eq!(entry.cost, quote.cost);
            assert_eq!(entry.carry, quote.reserve);
            let identity = id(100 + height);
            book.add_origin(
                identity,
                Origin {
                    kind: OriginKind::Commission,
                    accepted_height: height,
                },
                identity,
                base_branch(identity, Role::SelfBond, entry.units, entry.cost),
            )
            .unwrap();
            book.revalue(id(90)).unwrap();
            assert_eq!(book.pool_assets(id(90), None).unwrap(), quote.pool.backing);
            assert_eq!(
                book.pool_economic_shares(id(90)).unwrap(),
                quote.pool.supply
            );
            assert_eq!(
                price.backing.checked_add(entry.cost).unwrap(),
                quote.pool.backing
            );
        }
        equivalent(&dense, &actual);
        pool = quote.pool;
        reserve = quote.reserve;
    }
    assert_eq!(reserve.atoms_and_carry(), (81, u(2718)));
    drop(actual);
    drop(dense);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn paged_whole65_exact_departure_rounding_payment_and_refusals() {
    // Monetary COMPONENT DATA. The plain reference uses the pre-existing exact
    // origin/branch evaluator; only the production book has the64 resident cap.
    let mut selected_context = context();
    selected_context.profile = cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile();
    let directory = std::env::temp_dir().join(format!(
        "cec-wide-held-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let mut actual = MonetaryBook::new(limits());
    actual
        .enable_retained(
            super::super::monetary_retained::RetainedBook::open(
                &directory,
                id(500),
                selected_context,
                id(501),
                PopulationLimits {
                    max_buckets: 64,
                    max_count_queries: 32768,
                },
            )
            .unwrap(),
        )
        .unwrap();
    let mut reference = MonetaryBook::new(Limits {
        origins: 1024,
        branches: 2048,
        ..limits()
    });
    for (n, role) in [(1, Role::SelfBond), (2, Role::Delegation)] {
        let origin = Origin {
            kind: OriginKind::Genesis,
            accepted_height: 1,
        };
        let branch = base_branch(id(n), role, u(1000), u(1000));
        actual
            .add_origin(id(n), origin.clone(), id(n), branch.clone())
            .unwrap();
        reference.add_origin(id(n), origin, id(n), branch).unwrap();
    }
    // An untouched implicit origin makes role totals insufficient to prove
    // correct rounding after the other65 depart.
    actual.begin_retained_candidate();
    let untouched = Origin {
        kind: OriginKind::Commission,
        accepted_height: 99,
    };
    let untouched_branch = base_branch(id(99), Role::SelfBond, u(1), u(1));
    actual
        .add_origin(id(99), untouched.clone(), id(99), untouched_branch.clone())
        .unwrap();
    reference
        .add_origin(id(99), untouched, id(99), untouched_branch)
        .unwrap();
    actual.revalue(id(90)).unwrap();
    for n in 100..165 {
        actual.begin_retained_candidate();
        let origin = Origin {
            kind: OriginKind::Commission,
            accepted_height: n,
        };
        let branch = base_branch(id(n), Role::SelfBond, u(1 + n % 3), u(1 + n % 3));
        actual
            .add_origin(id(n), origin.clone(), id(n), branch.clone())
            .unwrap();
        reference.add_origin(id(n), origin, id(n), branch).unwrap();
        actual.revalue(id(90)).unwrap();
    }
    actual.begin_retained_candidate();
    actual.reward(id(90), u(713)).unwrap();
    reference.reward(id(90), u(713)).unwrap();
    let pool = id(90);
    let domain = id(900);
    let selection = id(901);
    for n in 100..165 {
        actual
            .check_paged_origin(id(n), pool, u(1 + n % 3))
            .unwrap();
    }
    actual
        .reserve_paged_exit(pool, domain, selection, 65)
        .unwrap();
    assert_eq!(actual.paged_completion_origins(), 65);
    let source = actual.encode(super::super::MAX_STATE_BYTES).unwrap();
    let stock = actual.stock().unwrap();
    let mut exhausted = actual.clone();
    exhausted.candidate_work.0.reads = 0;
    assert!(
        exhausted
            .take_paged_exit(pool, domain, selection, 65, true, |_, _| Ok(Units::ZERO))
            .is_err()
    );
    assert_eq!(
        exhausted.encode(super::super::MAX_STATE_BYTES).unwrap(),
        source
    );
    assert!(
        actual
            .take_paged_exit(pool, domain, id(902), 65, true, |_, _| panic!(
                "wrong selection must refuse before origin work"
            ))
            .is_err()
    );
    assert_eq!(
        actual.encode(super::super::MAX_STATE_BYTES).unwrap(),
        source
    );
    actual.begin_retained_candidate();
    let initial = actual.candidate_work.0;
    let held = actual
        .take_paged_exit(pool, domain, selection, 65, true, |book, quote| {
            let mut assets = Units::ZERO;
            for n in 100..165 {
                assets = assets.checked_add(book.take_paged_origin(
                    id(n),
                    pool,
                    domain,
                    u(1 + n % 3),
                    quote,
                )?)?;
            }
            Ok(assets)
        })
        .unwrap();
    let remaining = actual.candidate_work.0;
    for n in 100..165 {
        reference
            .relocate(id(n), pool, domain, BranchKind::Held, u(1 + n % 3))
            .unwrap();
    }
    assert_eq!(actual.paged_held(pool), held);
    assert_eq!(actual.paged_domain_assets(pool, domain).unwrap(), held);
    assert_eq!(actual.stock().unwrap(), stock);
    assert_eq!(reference.stock().unwrap(), stock);
    assert_eq!(actual.origins.len(), 2);
    assert_eq!(actual.branches.len(), 2);
    // QN01 BEFORE another global valuation must not resurrect removed origins
    // or redistribute their old rounding bonuses to innocent remaining owners.
    let quote = actual.issuance_quote(pool, u(1)).unwrap();
    let expected_quote = reference.issuance_quote(pool, u(1)).unwrap();
    assert!(quote == expected_quote);
    assert_eq!(reference.branches[&id(1)].economic_shares, u(1335));
    assert_eq!(reference.branches[&id(2)].economic_shares, u(1334));
    assert_eq!(reference.branches[&id(99)].economic_shares, u(1));
    assert_eq!(
        actual
            .retained_branch(id(99))
            .unwrap()
            .unwrap()
            .economic_shares,
        u(1)
    );
    assert_eq!(actual.branches[&id(1)].economic_shares, u(1335));
    assert_eq!(actual.branches[&id(2)].economic_shares, u(1334));
    actual.reward(pool, u(7)).unwrap();
    reference.reward(pool, u(7)).unwrap();
    for role in [None, Some(Role::SelfBond), Some(Role::Delegation)] {
        assert_eq!(
            actual.pool_assets(pool, role).unwrap(),
            reference.pool_assets(pool, role).unwrap()
        );
        assert_eq!(
            actual.pool_shares(pool, role).unwrap(),
            reference.pool_shares(pool, role).unwrap()
        );
    }
    assert_eq!(
        actual.pool_economic_shares(pool).unwrap(),
        reference.pool_economic_shares(pool).unwrap()
    );
    let encoded = actual.encode(super::super::MAX_STATE_BYTES).unwrap();
    let mut reopened = MonetaryBook::decode_retained(
        &encoded,
        limits(),
        &directory,
        id(500),
        selected_context,
        id(501),
    )
    .unwrap();
    assert!(reopened == actual);
    let old_context = context();
    assert!(
        MonetaryBook::decode_retained(
            &encoded,
            limits(),
            &directory,
            id(500),
            old_context,
            id(501)
        )
        .is_err()
    );
    reopened.begin_retained_candidate();
    let objects = directory.join("objects");
    let hidden = directory.join("objects-held");
    std::fs::rename(&objects, &hidden).unwrap();
    let before_refusal = reopened.encode(super::super::MAX_STATE_BYTES).unwrap();
    assert!(reopened.pay_paged_exit(pool, domain).is_err());
    assert_eq!(
        reopened.encode(super::super::MAX_STATE_BYTES).unwrap(),
        before_refusal
    );
    std::fs::rename(&hidden, &objects).unwrap();
    assert_eq!(reopened.pay_paged_exit(pool, domain).unwrap(), Some(held));
    let paid = (100..165)
        .try_fold(Units::ZERO, |sum, n| sum.checked_add(reference.pay(id(n))?))
        .unwrap();
    assert_eq!(paid, held);
    assert_eq!(reopened.stock().unwrap(), reference.stock().unwrap());
    assert_eq!(reopened.paged_held(pool), Units::ZERO);
    assert_eq!(reopened.paged_completion_origins(), 0);
    assert!(reopened.pay_paged_exit(pool, domain).is_err());
    assert_eq!(reopened.origins.len(), 2);
    assert_eq!(reopened.branches.len(), 2);
    println!(
        "wide65 production monetary DATA: dense_origins=2 dense_branches=2 reads={} writes={} logical_bytes={} held_quanta={}",
        initial.reads - remaining.reads,
        initial.writes - remaining.writes,
        initial.new_bytes - remaining.new_bytes,
        held.get()
    );
    drop(reopened);
    drop(actual);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn paged_partial65_fractional_assets_preserve_residuals_untouched_price_and_reopen() {
    let mut selected = context();
    selected.profile = cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile();
    let directory = std::env::temp_dir().join(format!(
        "cec-wide-partial-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let scope = id(501);
    let mut actual = MonetaryBook::new(limits());
    actual
        .enable_retained(
            RetainedBook::open(
                &directory,
                id(500),
                selected,
                scope,
                PopulationLimits {
                    max_buckets: 64,
                    max_count_queries: 32768,
                },
            )
            .unwrap(),
        )
        .unwrap();
    let mut reference = MonetaryBook::new(Limits {
        origins: 1024,
        branches: 2048,
        ..limits()
    });
    // Every current origin owns assets5/shares3. Taking1 share must floor
    // selected assets to1 and leave assets4/economic4 with its residual.
    for n in 99..165 {
        actual.begin_retained_candidate();
        let origin = Origin {
            kind: OriginKind::Commission,
            accepted_height: n,
        };
        let branch = base_branch(id(n), Role::SelfBond, u(3), u(5));
        actual
            .add_origin(id(n), origin.clone(), id(n), branch.clone())
            .unwrap();
        reference.add_origin(id(n), origin, id(n), branch).unwrap();
    }
    actual.begin_retained_candidate();
    actual.revalue(id(90)).unwrap();
    reference.revalue(id(90)).unwrap();
    let before = actual.stock().unwrap();
    let domain = id(700);
    let selection = id(701);
    actual.reserve_branches(130).unwrap();
    reference.reserve_branches(130).unwrap();
    actual
        .reserve_paged_exit(id(90), domain, selection, 65)
        .unwrap();
    let held = actual
        .take_paged_selection(id(90), domain, selection, 65, true, |book, quote| {
            let mut sum = Units::ZERO;
            for n in 100..165 {
                let (amount, partial) =
                    book.take_paged_portion(id(n), id(90), domain, u(1), quote)?;
                assert!(partial);
                assert_eq!(amount, u(1));
                sum = sum.checked_add(amount)?;
            }
            Ok((sum, true))
        })
        .unwrap();
    assert_eq!(held, u(65));
    for n in 100..165 {
        let residual = cec_nam::digest(
            b"CEC/DPoS/economic-retained/v1",
            &[&scope, &domain, &id(n), &id(n)],
        );
        let child = cec_nam::digest(
            b"CEC/DPoS/economic-exit/v1",
            &[&scope, &domain, &id(n), &id(n)],
        );
        assert_eq!(
            reference.split_branch(
                id(n),
                residual,
                child,
                u(1),
                id(90),
                domain,
                BranchKind::Held,
                true
            ),
            Ok(u(1))
        );
        let observed = actual.retained_branch(id(n)).unwrap().unwrap();
        let expected = &reference.branches[&residual];
        assert_eq!(observed, *expected);
        assert_eq!(observed.assets, u(4));
        assert_eq!(observed.economic_shares, u(4));
    }
    assert_eq!(actual.stock(), Ok(before));
    assert_eq!(actual.reserved_branches, 0);
    assert_eq!(actual.paged_domain_assets(id(90), domain), Ok(u(65)));
    assert_eq!(
        actual.retained_branch(id(99)).unwrap().unwrap().assets,
        u(5)
    );
    actual.begin_retained_candidate();
    actual.reward(id(90), u(133)).unwrap();
    reference.reward(id(90), u(133)).unwrap();
    for n in 99..165 {
        let expected = reference
            .branches
            .values()
            .find(|b| b.origin == id(n) && b.kind == BranchKind::Bonded(Role::SelfBond))
            .unwrap();
        assert_eq!(
            actual.retained_branch(id(n)).unwrap().as_ref(),
            Some(expected)
        );
    }
    let encoded = actual.encode(super::super::MAX_STATE_BYTES).unwrap();
    let mut reopened =
        MonetaryBook::decode_retained(&encoded, limits(), &directory, id(500), selected, scope)
            .unwrap();
    assert_eq!(reopened, actual);
    reopened.begin_retained_candidate();
    assert_eq!(reopened.pay_paged_exit(id(90), domain), Ok(Some(u(65))));
    assert_eq!(reopened.paged_held(id(90)), Units::ZERO);
    assert_eq!(
        reopened.stock().unwrap().checked_add(u(65)).unwrap(),
        actual.stock().unwrap()
    );
    std::fs::remove_dir_all(directory).unwrap();
}
