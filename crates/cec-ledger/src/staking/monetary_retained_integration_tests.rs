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
