//! Owning monetary COMPONENT cases; no signing/proof/native completion claim.
use super::super::monetary_population::Limits as PopulationLimits;
use super::*;
use std::path::PathBuf;
static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn id(n: u64) -> Id {
    let mut id = [0; 32];
    id[24..].copy_from_slice(&n.to_be_bytes());
    id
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
fn branch(origin: Id, role: Role, amount: u64) -> Branch {
    Branch {
        parent: None,
        domain: origin,
        origin,
        pool: id(90),
        kind: BranchKind::Bonded(role),
        shares: u(amount),
        economic_shares: u(amount),
        lag_reward_weight: Units::ZERO,
        assets: u(amount),
    }
}
fn pair() -> (
    PathBuf,
    MonetaryBook,
    MonetaryBook,
    crate::page_store::Context,
) {
    let directory = std::env::temp_dir().join(format!(
        "cec-a6-paged-evidence-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    assert!(!directory.exists());
    let context = crate::page_store::Context {
        network: id(301),
        config: id(302),
        genesis: id(303),
        profile: cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile(),
    };
    let mut actual = MonetaryBook::new(limits());
    actual
        .enable_retained(
            RetainedBook::open(
                &directory,
                id(305),
                context,
                id(306),
                PopulationLimits {
                    max_buckets: 64,
                    max_count_queries: 32768,
                },
            )
            .unwrap(),
        )
        .unwrap();
    let reference = MonetaryBook::new(Limits {
        origins: 1024,
        branches: 4096,
        ..limits()
    });
    (directory, actual, reference, context)
}
fn add_pair(
    actual: &mut MonetaryBook,
    reference: &mut MonetaryBook,
    n: u64,
    kind: OriginKind,
    role: Role,
    amount: u64,
) {
    actual.begin_retained_candidate();
    let origin = Origin {
        kind,
        accepted_height: n.max(1),
    };
    let branch = branch(id(n), role, amount);
    reference
        .add_origin(id(n), origin.clone(), id(n), branch.clone())
        .unwrap();
    actual.add_origin(id(n), origin, id(n), branch).unwrap();
}
fn assess_input(snapshot: Snapshot, tag: u64) -> AssessmentInput {
    AssessmentInput {
        order: EventOrder {
            finalized_height: 300,
            identity: id(tag),
        },
        validator: id(90),
        reference_height: 200,
        basis: snapshot.basis,
        scopes: snapshot.scopes,
        paged: snapshot.paged,
    }
}
fn compare(reference: &MonetaryBook, actual: &MonetaryBook) {
    assert_eq!(actual.stock(), reference.stock());
    assert_eq!(actual.treasury, reference.treasury);
    assert_eq!(actual.penalty_outflows, reference.penalty_outflows);
    assert_eq!(
        actual.held_penalty_outflows,
        reference.held_penalty_outflows
    );
    for role in [None, Some(Role::SelfBond), Some(Role::Delegation)] {
        assert_eq!(
            actual.pool_assets(id(90), role),
            reference.pool_assets(id(90), role)
        );
        assert_eq!(
            actual.pool_shares(id(90), role),
            reference.pool_shares(id(90), role)
        );
    }
    assert_eq!(
        actual.pool_economic_shares(id(90)),
        reference.pool_economic_shares(id(90))
    );
    for (id, expected) in &reference.branches {
        let observed = actual
            .branches
            .get(id)
            .cloned()
            .or_else(|| actual.retained_branch(*id).unwrap());
        assert_eq!(observed.as_ref(), Some(expected), "origin {id:?}");
    }
    let expected = reference.events.values().next().unwrap();
    let observed = actual.events.values().next().unwrap();
    assert_eq!(observed.basis, expected.basis);
    assert_eq!(observed.nominal, expected.nominal);
    assert_eq!(observed.collected(), expected.collected());
    assert_eq!(observed.shortfall(), expected.shortfall());
    assert_eq!(observed.status(), expected.status());
    actual.validate().unwrap();
}
#[test]
fn retained_wide65_evidence_global_rounding_collection_retry_and_reopen() {
    let (directory, mut actual, mut reference, context) = pair();
    add_pair(
        &mut actual,
        &mut reference,
        1,
        OriginKind::Genesis,
        Role::SelfBond,
        10000,
    );
    add_pair(
        &mut actual,
        &mut reference,
        2,
        OriginKind::Genesis,
        Role::Delegation,
        20000,
    );
    for n in 100..165 {
        add_pair(
            &mut actual,
            &mut reference,
            n,
            OriginKind::Commission,
            Role::SelfBond,
            21 + n % 7,
        );
    }
    actual.begin_retained_candidate();
    reference.reward(id(90), u(17)).unwrap();
    actual.reward(id(90), u(17)).unwrap();
    let input = assess_input(actual.snapshot(id(90)).unwrap(), 700);
    let reference_input = assess_input(reference.snapshot(id(90)).unwrap(), 700);
    assert!(input.paged.is_some());
    assert_eq!(input.basis.len(), 2);
    // Later positive commission owns no earlier liability or historical basis.
    actual.begin_retained_candidate();
    let quote = actual.issuance_quote(id(90), u(113)).unwrap();
    let expected_quote = reference.issuance_quote(id(90), u(113)).unwrap();
    assert!(quote == expected_quote);
    let origin = Origin {
        kind: OriginKind::Commission,
        accepted_height: 250,
    };
    let mut late = branch(id(250), Role::SelfBond, quote.1.units.get());
    late.assets = quote.1.cost;
    reference
        .add_origin(id(250), origin.clone(), id(250), late.clone())
        .unwrap();
    actual.add_origin(id(250), origin, id(250), late).unwrap();
    reference.revalue(id(90)).unwrap();
    actual.revalue(id(90)).unwrap();
    actual.begin_retained_candidate();
    let before = actual.stock().unwrap();
    let remaining = actual.candidate_work.0;
    let expected = reference
        .assess_batch(vec![reference_input.clone()])
        .unwrap();
    assert_eq!(actual.assess_batch(vec![input.clone()]), Ok(expected));
    assert_eq!(actual.stock(), Ok(before));
    assert_eq!(actual.origins.len(), 2);
    assert_eq!(actual.events.values().next().unwrap().groups.len(), 2);
    assert!(
        actual.candidate_work.0.reads < remaining.reads
            && actual.candidate_work.0.writes < remaining.writes
    );
    compare(&reference, &actual);
    actual.begin_retained_candidate();
    assert_eq!(actual.assess_batch(vec![input]), Ok(Units::ZERO));
    compare(&reference, &actual);
    let bytes = actual.encode(super::super::MAX_STATE_BYTES).unwrap();
    let restored =
        MonetaryBook::decode_retained(&bytes, limits(), &directory, id(305), context, id(306))
            .unwrap();
    assert_eq!(restored, actual);
    let mut crossed = context;
    crossed.genesis = id(999);
    assert!(
        MonetaryBook::decode_retained(&bytes, limits(), &directory, id(305), crossed, id(306))
            .is_err()
    );
    drop(restored);
    drop(actual);
    drop(reference);
    std::fs::remove_dir_all(directory).unwrap();
}
#[test]
fn retained_wide65_evidence_budget_refusal_leaves_selected_book_unchanged() {
    let (directory, mut actual, mut reference, _) = pair();
    add_pair(
        &mut actual,
        &mut reference,
        1,
        OriginKind::Genesis,
        Role::SelfBond,
        1000,
    );
    for n in 100..165 {
        add_pair(
            &mut actual,
            &mut reference,
            n,
            OriginKind::Commission,
            Role::SelfBond,
            20,
        );
    }
    actual.revalue(id(90)).unwrap();
    let input = assess_input(actual.snapshot(id(90)).unwrap(), 701);
    let before = actual.encode(super::super::MAX_STATE_BYTES).unwrap();
    actual.candidate_work.0.reads = 1;
    assert_eq!(actual.assess_batch(vec![input]), Err(Reject::Bounds));
    assert_eq!(
        actual.encode(super::super::MAX_STATE_BYTES).unwrap(),
        before
    );
    assert_eq!(actual.origins.len(), 1);
    drop(actual);
    drop(reference);
    std::fs::remove_dir_all(directory).unwrap();
}
#[test]
fn retained_wide65_historical_debt_zero_net_lag_rewards_match_dense() {
    let (directory, mut actual, mut reference, _) = pair();
    add_pair(
        &mut actual,
        &mut reference,
        1,
        OriginKind::Genesis,
        Role::Delegation,
        100,
    );
    for n in 100..165 {
        add_pair(
            &mut actual,
            &mut reference,
            n,
            OriginKind::Commission,
            Role::SelfBond,
            100,
        );
    }
    actual.revalue(id(90)).unwrap();
    let input = assess_input(actual.snapshot(id(90)).unwrap(), 702);
    let reference_input = assess_input(reference.snapshot(id(90)).unwrap(), 702);
    // Actual accepted monetary partition primitives move/pay earlier branches.
    // Only one tiny still-bonded residual remains to fund its old liability.
    // This is component accounting; no native evidence/maturity claim is made.
    let domain = id(811);
    let selection = id(812);
    actual.begin_retained_candidate();
    actual.reserve_branches(2).unwrap();
    reference.reserve_branches(2).unwrap();
    actual
        .reserve_paged_exit(id(90), domain, selection, 65)
        .unwrap();
    actual.begin_retained_candidate();
    actual
        .take_paged_selection(id(90), domain, selection, 65, true, |book, quote| {
            let mut assets = Units::ZERO;
            let mut partial = false;
            for n in 100..165 {
                let shares = if n == 100 { u(99) } else { u(100) };
                let (value, split) =
                    book.take_paged_portion(id(n), id(90), domain, shares, quote)?;
                assets = assets.checked_add(value)?;
                partial |= split;
            }
            Ok((assets, partial))
        })
        .unwrap();
    let residual = cec_nam::digest(
        b"CEC/DPoS/economic-retained/v1",
        &[&id(306), &domain, &id(100), &id(100)],
    );
    let held = cec_nam::digest(
        b"CEC/DPoS/economic-exit/v1",
        &[&id(306), &domain, &id(100), &id(100)],
    );
    reference
        .split_branch(
            id(100),
            residual,
            held,
            u(99),
            id(90),
            domain,
            BranchKind::Held,
            true,
        )
        .unwrap();
    for n in 101..165 {
        reference
            .relocate(id(n), id(90), domain, BranchKind::Held, u(100))
            .unwrap();
    }
    actual.begin_retained_candidate();
    let paid = actual.pay_paged_exit(id(90), domain).unwrap().unwrap();
    let mut expected_paid = reference.pay(held).unwrap();
    for n in 101..165 {
        expected_paid = expected_paid
            .checked_add(reference.pay(id(n)).unwrap())
            .unwrap();
    }
    assert_eq!(paid, expected_paid);
    actual
        .relocate(id(1), id(90), id(813), BranchKind::Held, u(100))
        .unwrap();
    reference
        .relocate(id(1), id(90), id(813), BranchKind::Held, u(100))
        .unwrap();
    assert_eq!(actual.pay(id(1)), reference.pay(id(1)));
    // A zeroed estate without effective authority cannot later acquire an
    // empty fallback marker merely because a batch has no new assessment.
    let mut no_authority = actual.clone();
    no_authority.begin_retained_candidate();
    no_authority
        .assess_batch_with_lag(vec![input.clone()], &BTreeSet::new())
        .unwrap();
    assert!(!no_authority.has_lag_reward_beneficiaries(id(90)).unwrap());
    no_authority.begin_retained_candidate();
    no_authority
        .assess_batch_with_lag(Vec::new(), &BTreeSet::from([id(90)]))
        .unwrap();
    assert!(!no_authority.lag_reward_pools.contains(&id(90)));
    drop(no_authority);
    actual.begin_retained_candidate();
    assert_eq!(
        actual
            .assess_batch_with_lag(vec![input], &BTreeSet::from([id(90)]))
            .unwrap(),
        reference
            .assess_batch_with_lag(vec![reference_input], &BTreeSet::from([id(90)]))
            .unwrap()
    );
    assert_eq!(actual.pool_economic_shares(id(90)), Ok(Units::ZERO));
    assert!(actual.has_lag_reward_beneficiaries(id(90)).unwrap());
    for reward in [u(2), u(5)] {
        actual.begin_retained_candidate();
        reference.reward(id(90), reward).unwrap();
        actual.reward(id(90), reward).unwrap();
        assert_eq!(actual.stock(), reference.stock());
        assert_eq!(actual.treasury, reference.treasury);
        for role in [None, Some(Role::SelfBond), Some(Role::Delegation)] {
            assert_eq!(
                actual.pool_assets(id(90), role),
                reference.pool_assets(id(90), role)
            );
            assert_eq!(
                actual.pool_shares(id(90), role),
                reference.pool_shares(id(90), role)
            );
        }
        assert_eq!(
            actual.pool_economic_shares(id(90)),
            reference.pool_economic_shares(id(90))
        );
        assert_eq!(
            actual.events.values().next().unwrap().shortfall(),
            reference.events.values().next().unwrap().shortfall()
        );
        let mut inspection_work = super::super::retained_work::Limits::selected().candidate;
        let inspection_quotes = actual.source_quotes(id(90), &mut inspection_work).unwrap();
        assert_eq!(
            actual
                .retained_priced_origin(id(100), &inspection_quotes, &mut inspection_work)
                .unwrap()
                .unwrap(),
            (residual, reference.branches[&residual].clone())
        );
        actual.validate().unwrap();
    }
    drop(actual);
    drop(reference);
    std::fs::remove_dir_all(directory).unwrap();
}
