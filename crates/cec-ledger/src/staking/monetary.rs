//! Owned net-asset partition for historical monetary assessments.
//!
//! Origins are accepted economic history, never private owners or note IDs. A
//! private share split does not change this book. Public exits/moves partition a
//! branch, retaining its origin; debt belongs to the origin across all branches.
//! There is no gross asset balance alongside these net balances. The enclosing
//! reducer supplies authenticated history and stages this book with the ledger.
use super::{
    monetary_population::Work,
    monetary_retained::{
        RetainedBook,
        evidence::{EvidenceSnapshot, PagedAssessment},
    },
    retained_work,
};

#[path = "monetary_retained_projection.rs"]
mod projection;

#[cfg(test)]
#[path = "monetary_retained_evidence_tests.rs"]
mod retained_evidence_tests;
#[cfg(test)]
#[path = "monetary_retained_integration_tests.rs"]
mod retained_integration_tests;
use cec_nam::{
    Id,
    dpos::{Reject, Result, Units},
    genesis_partition::Role,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug)]
struct CandidateWork(Work, u64);
impl Default for CandidateWork {
    fn default() -> Self {
        Self(
            retained_work::Limits::selected().candidate,
            retained_work::Limits::selected().candidate_rows,
        )
    }
}
// A local consumable work allocation is not canonical state or decoded trust.
impl PartialEq for CandidateWork {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for CandidateWork {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OriginKind {
    Genesis,
    Funding,
    Commission,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> Id {
        [byte; 32]
    }
    fn u(value: u64) -> Units {
        Units::new(value).unwrap()
    }
    fn book() -> MonetaryBook {
        MonetaryBook::new(Limits {
            pools: 16,
            origins: 16,
            branches: 32,
            events: 8,
            liabilities: 64,
        })
    }
    fn add(book: &mut MonetaryBook, origin: u8, branch: u8, amount: u64, kind: BranchKind) {
        book.add_origin(
            id(origin),
            Origin {
                kind: OriginKind::Genesis,
                accepted_height: 1,
            },
            id(branch),
            Branch {
                parent: None,
                domain: id(80),
                origin: id(origin),
                pool: id(90),
                kind,
                shares: u(amount),
                economic_shares: u(amount),
                lag_reward_weight: Units::ZERO,
                assets: u(amount),
            },
        )
        .unwrap();
    }
    fn event(height: u64, identity: u8, validator: u8, basis: &[(u8, u64)]) -> AssessmentInput {
        AssessmentInput {
            paged: None,
            order: EventOrder {
                finalized_height: height,
                identity: id(identity),
            },
            validator: id(validator),
            reference_height: 1,
            basis: basis
                .iter()
                .map(|(origin, value)| (id(*origin), u(*value)))
                .collect(),
            scopes: basis
                .iter()
                .map(|(origin, _)| (id(*origin), [id(*origin + 10)].into_iter().collect()))
                .collect(),
        }
    }

    #[test]
    fn a1_role_totals_require_exact_origin_remainders() {
        // DATA witness for the actual owning monetary reducer, not native
        // inclusion or a proof that no richer bounded representation exists.
        let mut left = book();
        let mut right = book();
        for (origin, role, l, r) in [
            (1, Role::SelfBond, 1, 2),
            (2, Role::SelfBond, 3, 2),
            (3, Role::Delegation, 2, 1),
            (4, Role::Delegation, 2, 3),
        ] {
            add(&mut left, origin, origin + 10, l, BranchKind::Bonded(role));
            add(&mut right, origin, origin + 10, r, BranchKind::Bonded(role));
        }
        for role in [Role::SelfBond, Role::Delegation] {
            assert_eq!(left.pool_assets(id(90), Some(role)).unwrap(), u(4));
            assert_eq!(right.pool_assets(id(90), Some(role)).unwrap(), u(4));
        }
        assert_eq!(left.pool_economic_shares(id(90)).unwrap(), u(8));
        assert_eq!(right.pool_economic_shares(id(90)).unwrap(), u(8));
        assert_eq!(left.origins.len(), right.origins.len());
        assert_eq!(left.reward(id(90), u(1)).unwrap(), Units::ZERO);
        assert_eq!(right.reward(id(90), u(1)).unwrap(), Units::ZERO);
        assert_eq!(
            left.pool_assets(id(90), Some(Role::SelfBond)).unwrap(),
            u(5)
        );
        assert_eq!(
            right.pool_assets(id(90), Some(Role::SelfBond)).unwrap(),
            u(4)
        );
        assert_eq!(left.pool_assets(id(90), None).unwrap(), u(9));
        assert_eq!(right.pool_assets(id(90), None).unwrap(), u(9));
        left.validate().unwrap();
        right.validate().unwrap();
    }

    #[test]
    fn qn01_repeated_issuance_departure_and_private_split() {
        use cec_nam::dpos::{Class, Exposure, Metadata, Shares, split_metadata};
        let mut b = book();
        add(&mut b, 1, 11, 8, BranchKind::Bonded(Role::Delegation));
        let m = Metadata {
            pool: id(90),
            role: Role::Delegation,
            class: Class::Active,
            units: u(8).into(),
            effective_height: 1,
            maturity_seconds: 0,
            reservation: [0; 32],
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![Exposure::new(id(1), u(8))],
        };
        let halves = split_metadata(&m, u(3)).unwrap();
        assert_eq!(
            halves[0].units.checked_add(halves[1].units).unwrap(),
            m.units
        );
        for n in 2..=9 {
            b.reward(id(90), u(10)).unwrap();
            let before = b.clone();
            let (price, q) = b.issuance_quote(id(90), u(1)).unwrap();
            assert_eq!(price.backing, price.supply); // actual zero-unit trigger each time
            assert_eq!((q.units, q.cost, q.carry), (u(1), u(1), u(0)));
            assert_eq!(b.stock(), before.stock());
            for (id, branch) in &before.branches {
                let mut expected = branch.clone();
                if matches!(branch.kind, BranchKind::Bonded(_)) {
                    expected.economic_shares = branch.assets;
                }
                assert_eq!(b.branches[id], expected);
            }
            b.add_origin(
                id(n),
                Origin {
                    kind: OriginKind::Funding,
                    accepted_height: u64::from(n),
                },
                id(n + 10),
                Branch {
                    parent: None,
                    domain: id(n),
                    origin: id(n),
                    pool: id(90),
                    kind: BranchKind::Bonded(Role::Delegation),
                    shares: q.units,
                    economic_shares: q.units,
                    lag_reward_weight: u(0),
                    assets: q.cost,
                },
            )
            .unwrap();
            b.revalue(id(90)).unwrap();
            let weight = b.pool_economic_shares(id(90)).unwrap();
            assert!(weight <= b.pool_assets(id(90), None).unwrap());
            b.relocate(id(n + 10), id(90), id(n), BranchKind::Held, q.units)
                .unwrap();
            assert!(b.pool_economic_shares(id(90)).unwrap() <= weight);
            // Private partitioning changes neither public origins nor tie IDs.
            let assets = b.branches[&id(11)].assets;
            let left = Shares::from(assets)
                .proportional(halves[0].units, m.units)
                .unwrap()
                .0;
            let right = Shares::from(assets)
                .proportional(halves[1].units, m.units)
                .unwrap()
                .0;
            let selected = left.checked_add(right).unwrap();
            assert!(selected <= assets && u128::from(assets.get()) - selected.get() <= 1);
            assert_eq!(b.branches[&id(11)].shares, u(8));
            assert_eq!(b.stock().unwrap(), u(8 + u64::from(n - 1) * 11));
        }
    }

    #[test]
    fn qn01_next_issuance_bounds_and_quantization() {
        use cec_nam::dpos::{MAX, Shares};
        let wide = Shares::new(u128::from(MAX) * 4096);
        assert!(wide.get() > u128::from(u64::MAX));
        assert_eq!(wide.exact_split(wide, wide), Ok(wide));
        assert_eq!(
            Shares::from(u(MAX))
                .exact_split(wide, wide)
                .unwrap()
                .units(),
            Ok(u(MAX))
        );
        assert_eq!(wide.proportional(wide, wide), Ok((wide, false)));
        assert_eq!(wide.units(), Err(Reject::Bounds));
        let mut b = book();
        add(&mut b, 1, 11, 1, BranchKind::Bonded(Role::Delegation));
        add(&mut b, 2, 12, 2, BranchKind::Bonded(Role::Delegation));
        // Book DATA for the already retained full-departure ratio partition.
        b.branches.get_mut(&id(11)).unwrap().assets = u(0);
        b.branches.get_mut(&id(12)).unwrap().assets = u(1);
        let before = b.clone();
        assert_eq!(b.issuance_quote(id(90), u(0)), Err(Reject::State));
        assert!(b == before);
        assert_eq!(b.issuance_quote(id(90), u(MAX)), Err(Reject::Bounds));
        assert!(b == before); // Rejected normalized issuance rolls back its weights.
        let (p, entry) = b.issuance_quote(id(90), u(2)).unwrap();
        assert_eq!(
            (p.backing, p.supply, entry.units, entry.cost, entry.carry),
            (u(1), u(1), u(2), u(2), u(0))
        );
        let mut expected = before;
        expected.branches.get_mut(&id(11)).unwrap().economic_shares = u(0);
        expected.branches.get_mut(&id(12)).unwrap().economic_shares = u(1);
        assert!(b == expected); // Includes every asset/private/history/lag field.
        assert_eq!(b.issuance_quote(id(90), u(MAX)), Err(Reject::Bounds));
        assert!(b == expected); // Failed issuance commits no normalization.
        add(&mut b, 3, 13, 2, BranchKind::Bonded(Role::Delegation));
        b.revalue(id(90)).unwrap();
        b.reward(id(90), u(3)).unwrap();
        assert_eq!(b.branches[&id(11)].assets, u(0));
        assert_eq!(b.branches[&id(11)].shares, u(1));
        assert_eq!(b.branches[&id(12)].assets, u(2));
        assert_eq!(b.branches[&id(13)].assets, u(4));
        assert_eq!(b.stock().unwrap(), u(6)); // Approved zero-weight future participation.
    }

    /// Falsify only the proposed S<2B preservation lemma using the maintained
    /// book. This is arithmetic DATA, not a signed/admitted scheduler history.
    /// Canonical scaling is applied on a clone because no production change is
    /// justified until its future representation envelope is established.
    #[test]
    fn rs01_local_weight_envelope_is_not_closed_under_full_departures() {
        use cec_nam::dpos::{MAX, Pool, Q};
        let mut book = book();
        for n in 1..=3 {
            add(
                &mut book,
                n,
                n + 10,
                8 * Q,
                BranchKind::Bonded(Role::Delegation),
            );
        }
        book.reward(id(90), u(Q)).unwrap();
        let b = book.pool_assets(id(90), None).unwrap();
        let s = book.pool_economic_shares(id(90)).unwrap();
        assert_eq!((b.get(), s.get()), (25 * Q, 24 * Q));
        assert!(u128::from(s.get()) < u128::from(b.get())); // trigger X=1
        let k = b.get().div_ceil(s.get());
        assert_eq!(k, 2);
        let before = book.clone();
        for branch in book.branches.values_mut() {
            branch.economic_shares = branch.economic_shares.mul_small(k).unwrap();
        }
        for (key, branch) in &before.branches {
            let mut expected = branch.clone();
            expected.economic_shares = expected.economic_shares.mul_small(k).unwrap();
            assert_eq!(book.branches[key], expected);
        }
        book.validate().unwrap();
        let enter = |book: &mut MonetaryBook, n: u8, x: u64| {
            let p = Pool::new(
                book.pool_assets(id(90), None).unwrap(),
                book.pool_economic_shares(id(90)).unwrap(),
            )
            .unwrap();
            let v = u64::try_from(
                u128::from(x) * u128::from(p.supply.get()) / u128::from(p.backing.get()),
            )
            .unwrap();
            let (_, q) = p.deposit_units(u(v), u(x)).unwrap();
            assert_eq!(q.cost, u(x));
            assert_eq!(q.carry, Units::ZERO);
            book.add_origin(
                id(n),
                Origin {
                    kind: OriginKind::Funding,
                    accepted_height: 2,
                },
                id(n + 10),
                Branch {
                    parent: None,
                    domain: id(n),
                    origin: id(n),
                    pool: id(90),
                    kind: BranchKind::Bonded(Role::Delegation),
                    shares: u(v),
                    economic_shares: u(v),
                    lag_reward_weight: Units::ZERO,
                    assets: q.cost,
                },
            )
            .unwrap();
            book.revalue(id(90)).unwrap();
            v
        };
        assert_eq!(enter(&mut book, 4, 1), 1);
        assert_eq!(enter(&mut book, 5, 2), 3);
        assert_eq!(book.pool_assets(id(90), None).unwrap(), u(25 * Q + 3));
        assert_eq!(book.pool_economic_shares(id(90)).unwrap(), u(48 * Q + 4));
        for n in 1..=3 {
            assert_eq!(book.branches[&id(n + 10)].assets, u(34_134));
        }
        assert_eq!(book.branches[&id(14)].assets, Units::ZERO);
        assert_eq!(book.branches[&id(15)].assets, u(1));
        assert_eq!(book.branches[&id(15)].economic_shares, u(3));
        let stock = book.stock().unwrap();
        // Same full-branch relocation used by economic_take: no public partial
        // split, so its approved rounded-asset rebase is not invoked.
        for n in 1..=4 {
            let shares = book.branches[&id(n + 10)].shares;
            book.relocate(id(n + 10), id(90), id(n + 30), BranchKind::Held, shares)
                .unwrap();
        }
        assert_eq!(book.stock().unwrap(), stock);
        assert_eq!(book.pool_assets(id(90), None).unwrap(), u(1));
        assert_eq!(book.pool_economic_shares(id(90)).unwrap(), u(3));
        // Even positive B does not preserve the local 2B invariant. A hypothetical further
        // entry within asset-cap arithmetic can exceed the proposed 2M range.
        let x = MAX - stock.get();
        let v = u128::from(x) * 3;
        assert!(v > 2 * u128::from(MAX));
        assert!(u128::from(stock.get()) + u128::from(x) <= u128::from(MAX));
        eprintln!(
            "RS01_DATA full-departure B=1 S=3; asset-cap-arithmetic X={x} would issue v={v}>2M; funding/scheduler reachability NOT_ESTABLISHED"
        );
    }

    #[test]
    fn zero_net_lag_reward_preserves_origin_weights_debt_priority_and_stock() {
        let mut b = book();
        add(&mut b, 1, 11, 2, BranchKind::Bonded(Role::SelfBond));
        add(&mut b, 2, 12, 3, BranchKind::Bonded(Role::Delegation));
        add(&mut b, 3, 13, 100, BranchKind::Pending);
        add(&mut b, 4, 14, 100, BranchKind::Held);
        // Historical basis exceeds today's estate. The first five are actual
        // collections; the remaining five are debt, never Treasury assets.
        assert_eq!(
            b.assess_batch_with_lag(
                vec![event(2, 31, 41, &[(1, 80), (2, 120)])],
                &BTreeSet::from([id(90)]),
            ),
            Ok(u(5))
        );
        assert_eq!(b.pool_economic_shares(id(90)), Ok(u(0)));
        assert_eq!(
            b.lag_beneficiaries(id(90)).unwrap(),
            BTreeMap::from([(id(11), u(2)), (id(12), u(3))])
        );
        assert_eq!(b.stock(), Ok(u(205)));
        assert_eq!(b.reward(id(90), u(5)), Ok(u(0)));
        assert_eq!(b.treasury, u(10));
        assert_eq!(b.pool_assets(id(90), None), Ok(u(0)));
        assert_eq!(b.pool_economic_shares(id(90)), Ok(u(0)));
        assert_eq!(b.reward(id(90), u(5)), Ok(u(0)));
        assert_eq!(b.branches[&id(11)].assets, u(2));
        assert_eq!(b.branches[&id(12)].assets, u(3));
        assert_eq!(b.branches[&id(13)].assets, u(100));
        assert_eq!(b.branches[&id(14)].assets, u(100));
        assert_eq!(b.pool_economic_shares(id(90)), Ok(u(5)));
        assert_eq!(b.stock(), Ok(u(215)));
        let bytes = b.encode(8192).unwrap();
        assert_eq!(MonetaryBook::decode(&bytes, b.limits, 8192), Ok(b.clone()));
        b.reward(id(90), u(5)).unwrap(); // normal positive-net pricing resumes
        assert_eq!(b.branches[&id(11)].assets, u(4));
        assert_eq!(b.branches[&id(12)].assets, u(6));
        let mut invalid = b.clone();
        invalid.lag_reward_pools.clear();
        assert_eq!(invalid.validate(), Err(Reject::State));
    }

    #[test]
    fn zero_net_lag_partial_exit_retains_only_surviving_beneficial_weight() {
        let mut b = book();
        add(&mut b, 1, 11, 2, BranchKind::Bonded(Role::SelfBond));
        add(&mut b, 2, 12, 3, BranchKind::Bonded(Role::Delegation));
        b.assess_batch_with_lag(
            vec![event(2, 31, 41, &[(1, 40), (2, 60)])],
            &BTreeSet::from([id(90)]),
        )
        .unwrap();
        b.reserve_branches(2).unwrap();
        b.split_branch(
            id(11),
            id(15),
            id(16),
            u(1),
            id(90),
            id(81),
            BranchKind::Held,
            true,
        )
        .unwrap();
        assert_eq!(b.branches[&id(15)].lag_reward_weight, u(1));
        assert_eq!(b.branches[&id(16)].lag_reward_weight, u(1));
        assert_eq!(
            sum(b.branches.values().map(|b| b.lag_reward_weight)),
            Ok(u(5))
        );
        assert_eq!(b.reward(id(90), u(4)), Ok(u(0)));
        assert_eq!(b.branches[&id(15)].assets, u(1));
        assert_eq!(b.branches[&id(12)].assets, u(3));
        assert_eq!(b.branches[&id(16)].assets, u(0));
        assert_eq!(b.pay(id(16)), Ok(u(0)));
        assert_eq!(b.stock(), Ok(u(9)));
    }

    #[test]
    fn zero_net_lag_missing_authority_or_beneficiaries_cannot_invent_rights() {
        let mut b = book();
        add(&mut b, 1, 11, 1, BranchKind::Bonded(Role::SelfBond));
        add(&mut b, 2, 12, 1, BranchKind::Bonded(Role::Delegation));
        b.assess_batch_with_lag(
            vec![event(2, 31, 41, &[(1, 20), (2, 20)])],
            &BTreeSet::new(),
        )
        .unwrap();
        assert!(!b.has_lag_reward_beneficiaries(id(90)).unwrap());
        let before = b.clone();
        assert_eq!(b.reward(id(90), u(1)), Ok(u(1)));
        assert!(b == before);
        let mut entitled = book();
        add(&mut entitled, 1, 11, 1, BranchKind::Bonded(Role::SelfBond));
        add(
            &mut entitled,
            2,
            12,
            1,
            BranchKind::Bonded(Role::Delegation),
        );
        entitled
            .assess_batch_with_lag(
                vec![event(2, 31, 41, &[(1, 20), (2, 20)])],
                &BTreeSet::from([id(90)]),
            )
            .unwrap();
        entitled.reward(id(90), u(1)).unwrap(); // immutable origin ID wins tie
        assert_eq!(entitled.branches[&id(11)].assets, u(1));
        assert_eq!(entitled.branches[&id(12)].assets, u(0));
        // Complete zero-valued exits cannot leave fallback rights to revive.
        let mut zero = before;
        zero.lag_reward_pools.insert(id(90));
        zero.branches.get_mut(&id(11)).unwrap().lag_reward_weight = u(1);
        zero.branches.get_mut(&id(12)).unwrap().lag_reward_weight = u(1);
        zero.relocate(id(11), id(90), id(81), BranchKind::Held, u(1))
            .unwrap();
        zero.relocate(id(12), id(90), id(82), BranchKind::Held, u(1))
            .unwrap();
        assert!(!zero.has_lag_reward_beneficiaries(id(90)).unwrap());
        assert_eq!(zero.reward(id(90), u(2)), Ok(u(2)));
    }

    #[test]
    fn historical_old_1000_new_1000_net_rewards_and_partial_exit() {
        let mut b = book();
        add(&mut b, 1, 11, 1000, BranchKind::Bonded(Role::SelfBond));
        let old_snapshot = b.snapshot(id(90)).unwrap();
        add(&mut b, 2, 12, 1000, BranchKind::Bonded(Role::Delegation));
        let input = AssessmentInput {
            paged: None,
            basis: old_snapshot.basis,
            scopes: old_snapshot.scopes,
            ..event(3, 31, 41, &[])
        };
        assert_eq!(b.assess_batch(vec![input.clone()]), Ok(u(50)));
        assert_eq!(b.branches[&id(11)].assets, u(950));
        assert_eq!(b.branches[&id(12)].assets, u(1000));
        assert_eq!(b.pool_assets(id(90), Some(Role::SelfBond)), Ok(u(950)));
        assert_eq!(b.reward(id(90), u(195)), Ok(u(0)));
        assert_eq!(b.branches[&id(11)].assets, u(1045));
        assert_eq!(b.branches[&id(12)].assets, u(1100));
        let before = b.clone();
        assert_eq!(
            b.split_branch(
                id(11),
                id(14),
                id(13),
                u(500),
                id(90),
                id(81),
                BranchKind::Held,
                false
            ),
            Err(Reject::Bounds)
        );
        assert!(b == before); // optional fractional split cannot shed its remainder
        b.reserve_branches(2).unwrap();
        assert_eq!(
            b.split_branch(
                id(11),
                id(14),
                id(13),
                u(500),
                id(90),
                id(81),
                BranchKind::Held,
                true
            ),
            Ok(u(522))
        );
        assert_eq!(b.branches[&id(14)].assets, u(523));
        assert_eq!(b.pool_assets(id(90), Some(Role::SelfBond)), Ok(u(523)));
        assert_eq!(b.pay(id(13)), Ok(u(522)));
        assert_eq!(b.pay(id(13)), Err(Reject::State));
        assert_eq!(b.branches[&id(13)].kind, BranchKind::Paid);
        assert_eq!(b.assess_batch(vec![input]), Ok(u(0)));
        assert_eq!(b.treasury, u(50));
        assert_eq!(b.stock(), Ok(u(1673)));
        assert_eq!(b.stock().unwrap().checked_add(u(522)), Ok(u(2195)));
    }

    #[test]
    fn exact_estate_largest_remainder_and_one_event_floor() {
        let weights = [(id(3), u(1)), (id(2), u(1)), (id(1), u(1))]
            .into_iter()
            .collect();
        let values = apportion(u(10), &weights).unwrap();
        assert_eq!(
            values,
            [(id(1), u(4)), (id(2), u(3)), (id(3), u(3))]
                .into_iter()
                .collect()
        );
        assert_eq!(sum(values.values().copied()), Ok(u(10)));
        let mut b = book();
        for (origin, amount) in [(1, 7), (2, 7), (3, 6)] {
            add(
                &mut b,
                origin,
                origin + 10,
                amount,
                BranchKind::Bonded(Role::Delegation),
            );
        }
        assert_eq!(
            b.assess_batch(vec![event(2, 31, 41, &[(3, 6), (2, 7), (1, 7)])]),
            Ok(u(1))
        );
        let e = &b.events[&EventOrder {
            finalized_height: 2,
            identity: id(31),
        }];
        assert_eq!(e.nominal, u(1)); // not three independent floors of zero
        assert_eq!(e.groups[&id(1)].assessed, u(1));
        assert_eq!(e.groups[&id(2)].assessed, u(0));
        assert_eq!(e.groups[&id(3)].assessed, u(0));
        assert_eq!(b.branches[&id(11)].assets, u(6));
        assert_eq!(e.status(), Ok(CollectionStatus::FullyCollected));
        let mut zero = book();
        add(&mut zero, 1, 11, 19, BranchKind::Bonded(Role::Delegation));
        zero.assess_batch(vec![event(2, 31, 41, &[(1, 19)])])
            .unwrap();
        let e = zero.events.values().next().unwrap();
        assert_eq!(e.uncharged_twentieths, 19);
        assert_eq!(e.nominal, u(0));
        assert_eq!(e.status(), Ok(CollectionStatus::FullyCollected));
        assert_eq!(
            zero.assess_batch(vec![event(3, 32, 41, &[(1, 19)])]),
            Err(Reject::Conflict)
        );
    }

    #[test]
    fn moved_destination_and_residual_share_one_obligation() {
        let mut b = book();
        add(&mut b, 1, 11, 1000, BranchKind::Bonded(Role::Delegation));
        b.split_branch(
            id(11),
            id(14),
            id(12),
            u(400),
            id(91),
            id(81),
            BranchKind::Bonded(Role::Delegation),
            false,
        )
        .unwrap();
        add(&mut b, 2, 13, 1000, BranchKind::Bonded(Role::Delegation));
        assert_eq!(
            b.assess_batch(vec![event(3, 31, 41, &[(1, 1000)])]),
            Ok(u(50))
        );
        assert_eq!(b.branches[&id(14)].assets, u(570));
        assert_eq!(b.branches[&id(12)].assets, u(380));
        assert_eq!(b.branches[&id(13)].assets, u(1000));
        assert_eq!(b.treasury, u(50));
        assert_eq!(b.events.values().next().unwrap().groups.len(), 1);
        // Destination snapshot has its actual entry value, not source shares.
        assert_eq!(b.snapshot(id(91)).unwrap().basis[&id(1)], u(380));
        b.relocate(id(12), id(91), id(81), BranchKind::Held, u(900))
            .unwrap();
        assert_eq!(b.pay(id(12)), Ok(u(380)));
        assert_eq!(b.collect(), Ok(u(0)));
        assert_eq!(b.treasury, u(50));
    }

    /// P6 arithmetic DATA, not an accepted owner/evidence/scheduler history.
    /// Start with actual at-par assets, use only maintained monetary writers,
    /// and assess the actual earlier snapshot (never an enlarged basis).
    #[test]
    fn s07_p6_rounding_and_covered_last_quantum_data() {
        use cec_nam::dpos::Q;

        // Even supported e<=a does not make each Hamilton allocation monotone.
        // The nested floor, rather than a previous rounded award, is the bound.
        let mut allocation = book();
        for (index, atoms) in [1500, 1500, 900, 500, 500, 200].into_iter().enumerate() {
            add(
                &mut allocation,
                index as u8 + 1,
                index as u8 + 11,
                atoms * Q,
                BranchKind::Bonded(Role::Delegation),
            );
        }
        allocation.reward(id(90), u(25)).unwrap();
        let rounded = allocation.branches[&id(14)].assets;
        assert_eq!(rounded, u(500 * Q + 3));
        allocation.reward(id(90), u(1)).unwrap();
        assert_eq!(allocation.branches[&id(14)].assets, u(500 * Q + 2));
        assert_eq!(allocation.branches[&id(14)].shares, u(500 * Q));
        // A one-unit private portion stays at one here, despite the asset loss.
        assert_eq!(rounded.get() / (500 * Q), 1);
        assert_eq!(allocation.branches[&id(14)].assets.get() / (500 * Q), 1);

        let mut b = MonetaryBook::new(Limits {
            branches: 40,
            ..book().limits
        });
        let original = 20 * Q;
        add(&mut b, 1, 11, original, BranchKind::Bonded(Role::SelfBond));
        let snapshot = b.snapshot(id(90)).unwrap();
        let input = AssessmentInput {
            paged: None,
            order: EventOrder {
                finalized_height: 3,
                identity: id(31),
            },
            validator: id(41),
            reference_height: 1,
            basis: snapshot.basis,
            scopes: snapshot.scopes,
        };
        let mut unsplit = b.clone();
        unsplit.assess_batch(vec![input.clone()]).unwrap();
        assert_eq!(unsplit.branches[&id(11)].assets, u(19 * Q));
        // Positive branch assets still floor a one-unit private portion to zero.
        assert_eq!(unsplit.branches[&id(11)].assets.get() / original, 0);

        // An independent operator origin can lose its Bonded allocation. This
        // is below H's operator minimum, not an emitted-destination witness.
        // Keep all original cash collectible, but leave one bonded quantum and
        // nineteen held siblings. All debit remainders are 1/20; canonical ID
        // order assigns the last debit quantum to that bonded branch.
        let mut source = id(11);
        for index in 0..19 {
            let residual = if index == 18 { id(1) } else { id(50 + index) };
            let child = id(100 + index);
            let amount = if index == 0 { original - 19 } else { 1 };
            b.split_branch(
                source,
                residual,
                child,
                u(amount),
                id(90),
                child,
                BranchKind::Held,
                false,
            )
            .unwrap();
            source = residual;
        }
        assert_eq!(b.pool_assets(id(90), None), Ok(u(1)));
        assert_eq!(b.stock(), Ok(u(original)));
        b.assess_batch(vec![input]).unwrap();
        let assessment = b.events.values().next().unwrap();
        assert_eq!(assessment.basis, u(original));
        assert_eq!(assessment.nominal, u(Q));
        assert_eq!(assessment.collected(), Ok(u(Q)));
        assert_eq!(assessment.groups[&id(1)].shortfall(), Ok(u(0)));
        assert_eq!(b.pool_assets(id(90), None), Ok(u(0)));
        assert_eq!(b.pool_economic_shares(id(90)), Ok(u(0)));
        assert_eq!(b.branches[&id(1)].shares, u(1)); // zero cash erases no private right
        assert_eq!(b.branches[&id(100)].assets, u(original - 19 - (Q - 1)));
        assert_eq!(sum(b.branches.values().map(|b| b.assets)), Ok(u(19 * Q)));
        assert_eq!(b.stock(), Ok(u(original))); // stock already includes Treasury
        let before = b.clone();
        assert_eq!(b.collect(), Ok(u(0)));
        assert!(b == before); // one debt, not one copy per descendant
    }

    #[test]
    fn historical_scope_excludes_sibling_that_exited_before_offense() {
        let mut b = book();
        add(&mut b, 1, 11, 100, BranchKind::Bonded(Role::Delegation));
        b.split_branch(
            id(11),
            id(14),
            id(12),
            u(50),
            id(90),
            id(81),
            BranchKind::Held,
            false,
        )
        .unwrap();
        let snapshot = b.snapshot(id(90)).unwrap();
        assert_eq!(snapshot.basis[&id(1)], u(50));
        assert_eq!(snapshot.scopes[&id(1)], BTreeSet::from([id(14)]));
        // The actually exposed remainder was lawfully released before evidence
        // inclusion. The earlier held sibling is still available but exempt.
        b.relocate(id(14), id(90), id(82), BranchKind::Held, u(50))
            .unwrap();
        assert_eq!(b.pay(id(14)), Ok(u(50)));
        let input = AssessmentInput {
            paged: None,
            basis: snapshot.basis,
            scopes: snapshot.scopes,
            ..event(3, 31, 41, &[])
        };
        assert_eq!(b.assess_batch(vec![input]), Ok(u(0)));
        assert_eq!(b.branches[&id(12)].assets, u(50));
        assert_eq!(b.events.values().next().unwrap().shortfall(), Ok(u(2)));
        assert_eq!(b.treasury, u(0));
        assert_eq!(b.pay(id(12)), Ok(u(50)));
    }

    #[test]
    fn independent_events_canonical_priority_shortfall_and_zero_completion() {
        let mut b = book();
        // Historical basis is 1000; only 30 remains attributable now.
        add(&mut b, 1, 11, 30, BranchKind::Reserve);
        add(&mut b, 2, 12, 1000, BranchKind::Reserve);
        let first = event(3, 31, 41, &[(1, 1000)]);
        let second = event(3, 32, 42, &[(1, 1000)]);
        assert_eq!(
            b.assess_batch(vec![second.clone(), first.clone()]),
            Ok(u(30))
        );
        assert_eq!(b.events[&first.order].shortfall(), Ok(u(20)));
        assert_eq!(b.events[&second.order].shortfall(), Ok(u(50)));
        assert_eq!(
            b.events[&first.order].status(),
            Ok(CollectionStatus::PartiallyCollected)
        );
        assert_eq!(
            b.events[&second.order].status(),
            Ok(CollectionStatus::Assessed)
        );
        assert_eq!(b.branches[&id(12)].assets, u(1000));
        assert_eq!(b.accrue(id(11), u(25)), Ok(u(25)));
        assert_eq!(b.events[&first.order].shortfall(), Ok(u(0)));
        assert_eq!(b.events[&second.order].shortfall(), Ok(u(45)));
        assert_eq!(b.treasury, u(55));
        assert_eq!(b.pay(id(11)), Ok(u(0)));
        assert_eq!(b.branches[&id(11)].kind, BranchKind::Terminal);
        let closed = b.clone();
        assert_eq!(b.accrue(id(11), u(100)), Err(Reject::State));
        assert_eq!(b, closed);
        add(&mut b, 3, 13, 100, BranchKind::Reserve);
        assert_eq!(b.collect(), Ok(u(0)));
        assert_eq!(b.events[&second.order].shortfall(), Ok(u(45)));
        assert_eq!(b.branches[&id(13)].assets, u(100));
        assert_eq!(
            b.assess_batch(vec![event(2, 30, 43, &[(1, 1000)])]),
            Err(Reject::Conflict)
        );
        assert_eq!(b.assess_batch(vec![second, first]), Ok(u(0)));
    }

    #[test]
    fn canonical_branch_rounding_and_private_split_invariance() {
        let mut original = book();
        add(&mut original, 1, 11, 21, BranchKind::Reserve);
        original
            .split_branch(
                id(11),
                id(14),
                id(12),
                u(7),
                id(91),
                id(81),
                BranchKind::Reserve,
                false,
            )
            .unwrap();
        original
            .split_branch(
                id(14),
                id(15),
                id(13),
                u(7),
                id(92),
                id(82),
                BranchKind::Reserve,
                false,
            )
            .unwrap();
        let input = event(2, 31, 41, &[(1, 21)]);
        let mut reordered = original.clone();
        // A private split changes no public aggregate. Reinsert map rows in a
        // different order to check that iteration/insertion order is immaterial.
        reordered.branches = reordered
            .branches
            .iter()
            .rev()
            .map(|(id, b)| (*id, b.clone()))
            .collect();
        original.assess_batch(vec![input.clone()]).unwrap();
        reordered.assess_batch(vec![input]).unwrap();
        assert_eq!(original, reordered);
        assert_eq!(original.branches[&id(12)].assets, u(6));
        assert_eq!(original.branches[&id(15)].assets, u(7));
        assert_eq!(original.branches[&id(13)].assets, u(7));
        assert_eq!(original.stock(), Ok(u(21)));
        for branch in [12, 13, 15] {
            original.pay(id(branch)).unwrap();
        }
        assert_eq!(original.treasury, u(1));
        assert_eq!(
            original.events.values().next().unwrap().shortfall(),
            Ok(u(0))
        );
    }

    #[test]
    fn maximum_units_and_capacity_reservations_are_atomic() {
        let maximum = cec_nam::dpos::MAX;
        let mut b = book();
        add(&mut b, 1, 11, maximum, BranchKind::Bonded(Role::SelfBond));
        let weights = [(id(1), u(maximum - 1)), (id(2), u(1))]
            .into_iter()
            .collect();
        assert_eq!(apportion(u(maximum), &weights), Ok(weights));
        b.assess_batch(vec![event(2, 31, 41, &[(1, maximum)])])
            .unwrap();
        assert_eq!(b.treasury, u(maximum / 20));
        assert_eq!(b.stock(), Ok(u(maximum)));
        let before = b.clone();
        assert_eq!(b.reward(id(90), u(1)), Err(Reject::Bounds));
        assert!(b == before);

        let mut capped = MonetaryBook::new(Limits {
            pools: 2,
            origins: 2,
            branches: 3,
            events: 1,
            liabilities: 1,
        });
        add(&mut capped, 1, 11, 20, BranchKind::Reserve);
        capped.reserve_branches(2).unwrap();
        let before = capped.clone();
        assert_eq!(capped.reserve_branches(1), Err(Reject::Bounds));
        assert_eq!(capped, before);
        assert_eq!(
            capped.add_origin(
                id(2),
                Origin {
                    kind: OriginKind::Funding,
                    accepted_height: 2
                },
                id(12),
                Branch {
                    parent: None,
                    domain: id(80),
                    origin: id(2),
                    pool: id(90),
                    kind: BranchKind::Reserve,
                    shares: u(1),
                    economic_shares: u(1),
                    lag_reward_weight: Units::ZERO,
                    assets: u(1),
                }
            ),
            Err(Reject::Bounds)
        );
        assert_eq!(capped, before);
        capped
            .split_branch(
                id(11),
                id(13),
                id(12),
                u(10),
                id(90),
                id(81),
                BranchKind::Reserve,
                true,
            )
            .unwrap();
        assert_eq!(capped.reserved_branches, 0);
        capped
            .assess_batch(vec![event(2, 31, 41, &[(1, 20)])])
            .unwrap();
        let before = capped.clone();
        assert_eq!(
            capped.assess_batch(vec![event(3, 32, 42, &[(1, 20)])]),
            Err(Reject::Bounds)
        );
        assert_eq!(capped, before);
        assert_eq!(
            capped.assess_batch(vec![event(2, 31, 41, &[(1, 21)])]),
            Err(Reject::Conflict)
        );
        assert_eq!(capped, before);
    }

    #[test]
    fn canonical_codec_preserves_ancestry_scopes_debt_and_actual_outflows() {
        let mut b = book();
        add(&mut b, 1, 11, 21, BranchKind::Reserve);
        b.split_branch(
            id(11),
            id(13),
            id(12),
            u(7),
            id(91),
            id(81),
            BranchKind::Reserve,
            false,
        )
        .unwrap();
        b.assess_batch(vec![event(2, 31, 41, &[(1, 1000)])])
            .unwrap();
        assert_eq!(b.treasury, u(21));
        assert_eq!(
            b.penalty_outflows,
            [(id(90), u(14)), (id(91), u(7))].into_iter().collect()
        );
        assert_eq!(b.held_penalty_outflows, b.penalty_outflows);
        b.pay(id(12)).unwrap();
        b.reserve_branches(2).unwrap();
        let bytes = b.encode(4096).unwrap();
        assert_eq!(bytes.len(), b.encoded_len().unwrap());
        assert_eq!(
            MonetaryBook::decode(&bytes, b.limits, bytes.len()),
            Ok(b.clone())
        );
        assert_eq!(b.encode(bytes.len() - 1), Err(Reject::Bounds));
        assert_eq!(
            MonetaryBook::decode(&bytes, b.limits, bytes.len() - 1),
            Err(Reject::Bounds)
        );
        for end in [0, 8, 23, bytes.len() - 1] {
            assert!(MonetaryBook::decode(&bytes[..end], b.limits, 4096).is_err());
        }
        let mut altered = bytes.clone();
        altered.push(0);
        assert_eq!(
            MonetaryBook::decode(&altered, b.limits, 4096),
            Err(Reject::Encoding)
        );
        altered = bytes.clone();
        altered[8] ^= 1; // Treasury must equal both actual collections and outflows.
        assert_eq!(
            MonetaryBook::decode(&altered, b.limits, 4096),
            Err(Reject::State)
        );
        let mut invalid_held = b.clone();
        invalid_held.held_penalty_outflows.insert(id(90), u(15));
        assert_eq!(invalid_held.encode(4096), Err(Reject::State));
        altered = bytes.clone();
        altered[56] = 9; // Unknown origin-kind encoding.
        assert_eq!(
            MonetaryBook::decode(&altered, b.limits, 4096),
            Err(Reject::Encoding)
        );
        // Duplicate origin rows cannot be normalized into a map silently.
        altered = bytes[..20].to_vec();
        altered.extend(2_u32.to_le_bytes());
        altered.extend(&bytes[24..65]);
        altered.extend(&bytes[24..65]);
        altered.extend(&bytes[65..]);
        assert_eq!(
            MonetaryBook::decode(&altered, b.limits, 4096),
            Err(Reject::Encoding)
        );
        let mut too_small = b.limits;
        too_small.origins = 0;
        assert_eq!(
            MonetaryBook::decode(&bytes, too_small, 4096),
            Err(Reject::Bounds)
        );
    }

    #[test]
    fn pending_and_released_carry_are_exempt_bounded_codec_stock() {
        let mut b = book();
        b.limits.pools = 1;
        add(&mut b, 1, 11, 21, BranchKind::Pending);
        b.credit_carry(id(90), Role::Delegation, u(7)).unwrap();
        assert_eq!(b.stock(), Ok(u(28)));
        assert!(b.snapshot(id(90)).unwrap().basis.is_empty());
        assert_eq!(b.reward(id(90), u(10)), Ok(u(10)));
        assert_eq!(
            b.assess_batch(vec![event(2, 31, 41, &[(1, 1000)])]),
            Ok(u(0))
        );
        assert_eq!(b.events.values().next().unwrap().shortfall(), Ok(u(50)));
        assert_eq!(b.stock(), Ok(u(28)));
        let bytes = b.encode(4096).unwrap();
        assert_eq!(MonetaryBook::decode(&bytes, b.limits, 4096), Ok(b.clone()));
        let mut old = bytes.clone();
        old[6] = 1;
        assert_eq!(
            MonetaryBook::decode(&old, b.limits, 4096),
            Err(Reject::Encoding)
        );
        let mut invalid = bytes;
        // The empty lag-pool marker set adds its four-byte count after the
        // retained carry/partition tail in CECMON05.
        let role_offset = invalid.len() - 21;
        assert_eq!(invalid[role_offset], 2);
        invalid[role_offset] = 3;
        assert_eq!(
            MonetaryBook::decode(&invalid, b.limits, 4096),
            Err(Reject::Encoding)
        );
        let before = b.clone();
        assert_eq!(
            b.debit_carry(id(90), Role::Delegation, u(8)),
            Err(Reject::Bounds)
        );
        assert!(b == before);
        assert_eq!(
            b.credit_carry(id(90), Role::Delegation, u(cec_nam::dpos::MAX)),
            Err(Reject::Bounds)
        );
        assert!(b == before);
        b.credit_carry(id(90), Role::SelfBond, u(1)).unwrap();
        let before = b.clone();
        assert_eq!(
            b.credit_carry(id(91), Role::SelfBond, u(1)),
            Err(Reject::Bounds)
        );
        assert!(b == before);
        b.debit_carry(id(90), Role::Delegation, u(7)).unwrap();
        assert!(!b.released_carries.contains_key(&(id(90), 2)));
        assert_eq!(b.pay(id(11)), Ok(u(21)));
        assert_eq!(b.treasury, u(0));
        assert_eq!(b.stock(), Ok(u(1)));
    }

    #[test]
    fn common_share_valuation_then_net_reward_after_first_bonded_debit() {
        let mut b = book();
        add(&mut b, 1, 11, 1, BranchKind::Bonded(Role::SelfBond));
        add(&mut b, 2, 12, 2, BranchKind::Bonded(Role::Delegation));
        b.reward(id(90), u(1)).unwrap();
        b.reward(id(90), u(1)).unwrap();
        assert_eq!(b.branches[&id(11)].assets, u(2));
        assert_eq!(b.branches[&id(12)].assets, u(3));
        assert!(b.partitioned_pools.is_empty());
        b.assess_batch(vec![event(2, 31, 41, &[(1, 20)])]).unwrap();
        assert_eq!(b.branches[&id(11)].assets, u(1));
        assert_eq!(b.partitioned_pools, BTreeSet::from([id(90)]));
        let before = b.clone();
        b.revalue(id(90)).unwrap();
        assert!(b == before);
        b.reward(id(90), u(4)).unwrap();
        assert_eq!(b.branches[&id(11)].assets, u(2));
        assert_eq!(b.branches[&id(12)].assets, u(6));
        let bytes = b.encode(4096).unwrap();
        assert_eq!(MonetaryBook::decode(&bytes, b.limits, 4096), Ok(b));
    }

    #[test]
    fn economic_price_survives_tiny_rewards_and_priced_commission_entry() {
        let mut b = book();
        add(&mut b, 1, 11, 1, BranchKind::Bonded(Role::SelfBond));
        add(&mut b, 2, 12, 2, BranchKind::Bonded(Role::Delegation));
        b.reward(id(90), u(1)).unwrap();
        b.reward(id(90), u(1)).unwrap();
        b.assess_batch(vec![event(2, 31, 41, &[(1, 20)])]).unwrap();
        assert_eq!(b.branches[&id(11)].economic_shares, u(1));
        assert_eq!(b.branches[&id(12)].economic_shares, u(3));
        assert_eq!(b.pool_economic_shares(id(90)), Ok(u(4)));
        assert_eq!(b.pool_shares(id(90), None).unwrap(), u(3));
        b.reward(id(90), u(1)).unwrap();
        b.reward(id(90), u(1)).unwrap();
        assert_eq!(b.branches[&id(11)].assets, u(2));
        assert_eq!(b.branches[&id(12)].assets, u(4));
        // A cost3 commission at B6/S4 receives two economic shares. It has
        // its own canonical accrual origin and cannot fund the old event.
        b.add_origin(
            id(3),
            Origin {
                kind: OriginKind::Commission,
                accepted_height: 3,
            },
            id(13),
            Branch {
                parent: None,
                domain: id(83),
                origin: id(3),
                pool: id(90),
                kind: BranchKind::Bonded(Role::SelfBond),
                shares: u(2),
                economic_shares: u(2),
                lag_reward_weight: Units::ZERO,
                assets: u(3),
            },
        )
        .unwrap();
        b.revalue(id(90)).unwrap();
        b.reward(id(90), u(1)).unwrap();
        b.reward(id(90), u(1)).unwrap();
        assert_eq!(b.branches[&id(11)].assets, u(2));
        assert_eq!(b.branches[&id(12)].assets, u(5));
        assert_eq!(b.branches[&id(13)].assets, u(4));
        assert_eq!(b.pool_economic_shares(id(90)), Ok(u(6)));
        assert_eq!(b.treasury, u(1));
        assert!(b.held_penalty_outflows.is_empty());
        assert_eq!(b.stock(), Ok(u(12)));
        let bytes = b.encode(4096).unwrap();
        assert_eq!(MonetaryBook::decode(&bytes, b.limits, 4096), Ok(b));
    }

    #[test]
    fn mandatory_partial_public_exit_preserves_innocent_priced_assets() {
        let mut b = book();
        for (origin, branch, public) in [(1, 11, 3), (2, 12, 1)] {
            b.add_origin(
                id(origin),
                Origin {
                    kind: OriginKind::Genesis,
                    accepted_height: 1,
                },
                id(branch),
                Branch {
                    parent: None,
                    domain: id(80),
                    origin: id(origin),
                    pool: id(90),
                    kind: BranchKind::Bonded(Role::Delegation),
                    shares: u(public),
                    economic_shares: u(1),
                    lag_reward_weight: Units::ZERO,
                    assets: u(1000),
                },
            )
            .unwrap();
        }
        let mut rebased = b.clone();
        rebased.rebase(id(90)).unwrap();
        assert_eq!(rebased.stock(), b.stock());
        assert_eq!(rebased.treasury, b.treasury);
        assert_eq!(rebased.events, b.events);
        assert_eq!(rebased.penalty_outflows, b.penalty_outflows);
        assert_eq!(rebased.held_penalty_outflows, b.held_penalty_outflows);
        for branch in [11, 12] {
            assert_eq!(
                rebased.branches[&id(branch)].assets,
                b.branches[&id(branch)].assets
            );
            assert_eq!(
                rebased.branches[&id(branch)].shares,
                b.branches[&id(branch)].shares
            );
        }
        // The unmodified source has only one economic unit. Splitting that unit
        // first would leave zero for the exit and socialize 167 of its value.
        b.reserve_branches(2).unwrap();
        assert_eq!(
            b.split_branch(
                id(11),
                id(13),
                id(14),
                u(1),
                id(90),
                id(81),
                BranchKind::Held,
                true
            ),
            Ok(u(333))
        );
        assert_eq!(b.branches[&id(13)].assets, u(667));
        assert_eq!(b.branches[&id(13)].economic_shares, u(667));
        assert_eq!(b.branches[&id(14)].assets, u(333));
        assert_eq!(b.branches[&id(14)].economic_shares, u(333));
        assert_eq!(b.branches[&id(12)].assets, u(1000));
        assert_eq!(b.pool_economic_shares(id(90)), Ok(u(1667)));
        b.revalue(id(90)).unwrap();
        assert_eq!(b.branches[&id(12)].assets, u(1000));
        b.reward(id(90), u(1)).unwrap();
        assert_eq!(b.branches[&id(13)].assets, u(667));
        assert_eq!(b.branches[&id(12)].assets, u(1001));
        // At B1668/S1667, 1000 priced economic units cost ceil(...)=1001.
        b.add_origin(
            id(3),
            Origin {
                kind: OriginKind::Funding,
                accepted_height: 3,
            },
            id(15),
            Branch {
                parent: None,
                domain: id(83),
                origin: id(3),
                pool: id(90),
                kind: BranchKind::Bonded(Role::Delegation),
                shares: u(1000),
                economic_shares: u(1000),
                lag_reward_weight: Units::ZERO,
                assets: u(1001),
            },
        )
        .unwrap();
        b.revalue(id(90)).unwrap();
        assert_eq!(b.branches[&id(13)].assets, u(667));
        assert_eq!(b.branches[&id(12)].assets, u(1001));
        assert_eq!(b.branches[&id(15)].assets, u(1001));
        b.reward(id(90), u(1)).unwrap();
        assert_eq!(b.branches[&id(13)].assets, u(668));
        assert_eq!(b.branches[&id(12)].assets, u(1001));
        assert_eq!(b.branches[&id(15)].assets, u(1001));
        assert_eq!(b.branches[&id(14)].assets, u(333));
        assert_eq!(b.pool_economic_shares(id(90)), Ok(u(2667)));
        assert_eq!(b.stock(), Ok(u(3003)));
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Origin {
    pub kind: OriginKind,
    pub accepted_height: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum BranchKind {
    Bonded(Role),
    /// Accepted funded principal awaiting effective entry or refund. It has
    /// never participated in effective signing and cannot collateralize debt.
    Pending,
    Held,
    Reserve,
    /// A lawfully paid branch remains recorded and cannot collateralize debt.
    Paid,
    /// Zero-backed completion retains its origin and event shortfall history.
    Terminal,
}

impl std::fmt::Debug for BranchKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Bonded(Role::SelfBond) => "Bonded(SelfBond)",
            Self::Bonded(Role::Delegation) => "Bonded(Delegation)",
            Self::Pending => "Pending",
            Self::Held => "Held",
            Self::Reserve => "Reserve",
            Self::Paid => "Paid",
            Self::Terminal => "Terminal",
        })
    }
}

impl BranchKind {
    fn available(self) -> bool {
        !matches!(self, Self::Paid | Self::Terminal)
    }

    pub(in crate::staking) fn collateral(self) -> bool {
        matches!(self, Self::Bonded(_) | Self::Held | Self::Reserve)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Branch {
    /// Immutable public economic ancestry; private note splits add no node.
    pub parent: Option<Id>,
    /// Current accepted economic bucket, independent of origin and private note identity.
    pub domain: Id,
    pub origin: Id,
    pub pool: Id,
    pub kind: BranchKind,
    /// Group aggregate shares. Private descendants partition these shares only.
    pub shares: Units,
    /// Internal finite pricing units, distinct from immutable public rights.
    /// Rebased at an actual bonded penalty or public partial economic split.
    pub economic_shares: Units,
    /// Frozen pre-deduction allocation weight, never an asset or public claim.
    /// Only this still-bonded branch in the marked pool may receive a fallback.
    pub lag_reward_weight: Units,
    /// Sole owned balance, already reduced by actual collections.
    pub assets: Units,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct EventOrder {
    pub finalized_height: u64,
    pub identity: Id,
}

/// Internal DATA, not a misconduct-verification authority token. The enclosing
/// reducer must join this to its selected sealed verdict and canonical BOB state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AssessmentInput {
    pub order: EventOrder,
    pub validator: Id,
    pub reference_height: u64,
    pub basis: BTreeMap<Id, Units>,
    pub scopes: BTreeMap<Id, BTreeSet<Id>>,
    pub paged: Option<EvidenceSnapshot>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Snapshot {
    pub basis: BTreeMap<Id, Units>,
    pub scopes: BTreeMap<Id, BTreeSet<Id>>,
    pub paged: Option<EvidenceSnapshot>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Liability {
    /// Branches actually participating at the historical cut, not all root funding siblings.
    pub roots: BTreeSet<Id>,
    pub basis: Units,
    pub assessed: Units,
    pub collected: Units,
}

impl Liability {
    pub fn shortfall(&self) -> Result<Units> {
        self.assessed.checked_sub(self.collected)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CollectionStatus {
    NoMonetaryEligibility,
    FullyCollected,
    PartiallyCollected,
    Assessed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct EventAssessment {
    pub validator: Id,
    pub reference_height: u64,
    pub basis: Units,
    pub nominal: Units,
    /// B mod 20 stays in beneficial holdings; it is never a treasury receivable.
    pub uncharged_twentieths: u8,
    pub groups: BTreeMap<Id, Liability>,
    pub paged: Option<PagedAssessment>,
}

impl EventAssessment {
    pub fn collected(&self) -> Result<Units> {
        sum(self.groups.values().map(|l| l.collected))?
            .checked_add(self.paged.as_ref().map_or(Units::ZERO, |p| p.collected))
    }

    pub fn shortfall(&self) -> Result<Units> {
        self.nominal.checked_sub(self.collected()?)
    }

    pub fn status(&self) -> Result<CollectionStatus> {
        Ok(if self.basis == Units::ZERO {
            CollectionStatus::NoMonetaryEligibility
        } else if self.shortfall()? == Units::ZERO {
            CollectionStatus::FullyCollected
        } else if self.collected()? == Units::ZERO {
            CollectionStatus::Assessed
        } else {
            CollectionStatus::PartiallyCollected
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Limits {
    pub pools: usize,
    pub origins: usize,
    pub branches: usize,
    pub events: usize,
    pub liabilities: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct MonetaryBook {
    retained: Option<RetainedBook>,
    candidate_work: CandidateWork,
    pub origins: BTreeMap<Id, Origin>,
    pub branches: BTreeMap<Id, Branch>,
    pub events: BTreeMap<EventOrder, EventAssessment>,
    pub treasury: Units,
    /// Historical actual debit by current collateral location, not an asset.
    pub penalty_outflows: BTreeMap<Id, Units>,
    /// Actual penalties collected from Held/Reserve, excluded from bonded
    /// price rebasing and recorded separately for dimensional conservation.
    pub held_penalty_outflows: BTreeMap<Id, Units>,
    /// Lawfully released sub-atom holdings, authenticated by private Mature
    /// claims. These public pool/role totals are never old-event collateral.
    pub released_carries: BTreeMap<(Id, u8), Units>,
    /// Audit marker: a positive bonded debit rebased this pool's economic
    /// shares at least once. It never selects a different reward algorithm.
    pub partitioned_pools: BTreeSet<Id>,
    /// Audit marker for pools whose pre-deduction weights were frozen. It
    /// prevents a later cohort from creating a replacement fallback reference.
    /// Actual weights live inside their already-authenticated branch records.
    pub lag_reward_pools: BTreeSet<Id>,
    pub limits: Limits,
    /// Accepted requests reserve their mandatory public completion branches.
    pub reserved_branches: usize,
}

fn sum(values: impl IntoIterator<Item = Units>) -> Result<Units> {
    values.into_iter().try_fold(Units::ZERO, Units::checked_add)
}

fn descendant(branches: &BTreeMap<Id, Branch>, mut branch: Id, roots: &BTreeSet<Id>) -> bool {
    for _ in 0..=branches.len() {
        if roots.contains(&branch) {
            return true;
        }
        match branches.get(&branch).and_then(|b| b.parent) {
            Some(parent) => branch = parent,
            None => return false,
        }
    }
    false
}

/// Exact rational quota arithmetic, with less than one quantum valuation error
/// per row. The sum equals `total` exactly. Assessment allocation has its own
/// separate <1 quantum per-origin error, after the single event-level floor.
/// Zero weights are retained as zero, and origin-ID bytes break remainder ties.
pub(super) fn apportion(
    total: Units,
    weights: &BTreeMap<Id, Units>,
) -> Result<BTreeMap<Id, Units>> {
    let denominator = sum(weights.values().copied())?;
    if denominator == Units::ZERO {
        if total != Units::ZERO {
            return Err(Reject::Bounds);
        }
        return Ok(weights.keys().map(|id| (*id, Units::ZERO)).collect());
    }
    let denominator = u128::from(denominator.get());
    let mut rows = Vec::with_capacity(weights.len());
    let mut assigned = Units::ZERO;
    for (id, weight) in weights {
        let product = u128::from(total.get()) * u128::from(weight.get());
        let floor = Units::new(u64::try_from(product / denominator).map_err(|_| Reject::Bounds)?)?;
        assigned = assigned.checked_add(floor)?;
        rows.push((*id, floor, product % denominator));
    }
    let remainder = total.checked_sub(assigned)?.get();
    if remainder > rows.len() as u64 {
        return Err(Reject::State);
    }
    rows.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
    for row in rows.iter_mut().take(remainder as usize) {
        row.1 = row.1.checked_add(Units::new(1)?)?;
    }
    Ok(rows.into_iter().map(|(id, value, _)| (id, value)).collect())
}

const MAGIC: &[u8; 8] = b"CECMON\x05\x00";
const PAGED_MAGIC: &[u8; 8] = b"CECMON\x06\x00";

fn put_count(bytes: &mut Vec<u8>, count: usize) -> Result<()> {
    bytes.extend(
        u32::try_from(count)
            .map_err(|_| Reject::Bounds)?
            .to_le_bytes(),
    );
    Ok(())
}

fn ordered<T: Copy + Ord>(previous: &mut Option<T>, value: T) -> Result<()> {
    if previous.is_some_and(|old| old >= value) {
        return Err(Reject::Encoding);
    }
    *previous = Some(value);
    Ok(())
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl Reader<'_> {
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        let end = self.position.checked_add(N).ok_or(Reject::Bounds)?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or(Reject::Encoding)?
            .try_into()
            .map_err(|_| Reject::Encoding)?;
        self.position = end;
        Ok(value)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.fixed::<1>()?[0])
    }
    fn number(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.fixed()?))
    }
    fn units(&mut self) -> Result<Units> {
        Units::new(self.number()?)
    }
    fn count(&mut self, maximum: usize) -> Result<usize> {
        let count = u32::from_le_bytes(self.fixed()?) as usize;
        if count > maximum {
            return Err(Reject::Bounds);
        }
        Ok(count)
    }
}

impl MonetaryBook {
    pub(super) fn retained_enabled(&self) -> bool {
        self.retained.is_some()
    }
    pub(super) fn begin_retained_candidate(&mut self) {
        self.candidate_work = CandidateWork::default();
    }
    pub(super) fn charge_retained_history_index(
        &mut self,
        charge: retained_work::Charge,
    ) -> Result<()> {
        let work = &self.candidate_work.0;
        let next = Work {
            reads: work.reads.checked_sub(charge.reads).ok_or(Reject::Bounds)?,
            writes: work
                .writes
                .checked_sub(charge.writes)
                .ok_or(Reject::Bounds)?,
            new_bytes: work
                .new_bytes
                .checked_sub(charge.new_bytes)
                .ok_or(Reject::Bounds)?,
        };
        self.candidate_work.0 = next;
        Ok(())
    }
    pub(super) fn sync_retained(&mut self) -> Result<()> {
        if let Some(retained) = self.retained.as_mut() {
            retained.sync(&self.origins, &self.branches, &mut self.candidate_work.0)?;
        }
        Ok(())
    }
    pub(super) fn enable_retained(&mut self, mut retained: RetainedBook) -> Result<()> {
        if self.retained.is_some() {
            return Err(Reject::Context);
        }
        retained.sync(&self.origins, &self.branches, &mut self.candidate_work.0)?;
        self.retained = Some(retained);
        Ok(())
    }
    pub(super) fn set_retained_publication_budget(
        &self,
        budget: Option<crate::page_store::PublicationBudget>,
    ) -> Result<()> {
        self.retained
            .as_ref()
            .ok_or(Reject::Context)?
            .set_publication_budget(budget)
    }
    pub(super) fn paged_held_enabled(&self) -> bool {
        self.retained
            .as_ref()
            .is_some_and(RetainedBook::paged_enabled)
    }
    pub(super) fn paged_completion_origins(&self) -> u64 {
        self.retained
            .as_ref()
            .map_or(0, RetainedBook::paged_completion_origins)
    }
    pub(super) fn paged_held(&self, pool: Id) -> Units {
        self.retained
            .as_ref()
            .map_or(Units::ZERO, |retained| retained.paged_held(pool))
    }
    pub(super) fn paged_domain_assets(&self, pool: Id, domain: Id) -> Result<Units> {
        self.retained
            .as_ref()
            .map(|retained| {
                retained.paged_domain_assets(
                    pool,
                    domain,
                    &mut retained_work::Limits::selected().candidate,
                )
            })
            .transpose()
            .map(|value| value.unwrap_or(Units::ZERO))
    }
    pub(super) fn economic_debit_records(&self) -> Result<super::monetary_records::DebitRecords> {
        Ok(self
            .retained
            .as_ref()
            .ok_or(Reject::Context)?
            .economic_debit_records())
    }
    pub(super) fn economic_debits_at(
        &self,
        height: u64,
    ) -> Result<Vec<super::monetary_state::EconomicDebit>> {
        self.retained
            .as_ref()
            .ok_or(Reject::Context)?
            .economic_debits_at(height)
    }
    pub(super) fn economic_debit_count(&self) -> Result<u64> {
        self.retained
            .as_ref()
            .ok_or(Reject::Context)?
            .economic_debit_count()
    }
    pub(super) fn append_economic_debit(
        &mut self,
        debit: &super::monetary_state::EconomicDebit,
    ) -> Result<()> {
        self.transaction(|book| {
            book.candidate_work.1 = book.candidate_work.1.checked_sub(1).ok_or(Reject::Bounds)?;
            book.retained
                .as_mut()
                .ok_or(Reject::Context)?
                .append_economic_debit(debit, &mut book.candidate_work.0)
        })
    }
    pub(super) fn with_retained_candidate_work<T>(
        &mut self,
        f: impl FnOnce(&mut super::monetary_population::Work, &mut u64) -> Result<T>,
    ) -> Result<T> {
        f(&mut self.candidate_work.0, &mut self.candidate_work.1)
    }
    pub(super) fn check_paged_origin(&mut self, id: Id, pool: Id, shares: Units) -> Result<()> {
        self.candidate_work.1 = self.candidate_work.1.checked_sub(1).ok_or(Reject::Bounds)?;
        self.retained
            .as_ref()
            .ok_or(Reject::Context)?
            .check_paged_origin(id, pool, shares, &mut self.candidate_work.0)
    }
    pub(super) fn reserve_paged_exit(
        &mut self,
        pool: Id,
        domain: Id,
        selection: Id,
        origins: u64,
    ) -> Result<()> {
        self.candidate_work.1 = self.candidate_work.1.checked_sub(1).ok_or(Reject::Bounds)?;
        self.retained
            .as_mut()
            .ok_or(Reject::Context)?
            .reserve_paged_exit(pool, domain, selection, origins, &mut self.candidate_work.0)
    }
    pub(super) fn take_paged_exit<F>(
        &mut self,
        pool: Id,
        domain: Id,
        selection: Id,
        origins: u64,
        required: bool,
        mut visit: F,
    ) -> Result<Units>
    where
        F: FnMut(&mut Self, &super::monetary_population::FrozenValuation) -> Result<Units>,
    {
        self.take_paged_selection(pool, domain, selection, origins, required, |book, quote| {
            visit(book, quote).map(|assets| (assets, false))
        })
    }
    pub(super) fn take_paged_selection<F>(
        &mut self,
        pool: Id,
        domain: Id,
        selection: Id,
        origins: u64,
        required: bool,
        mut visit: F,
    ) -> Result<Units>
    where
        F: FnMut(&mut Self, &super::monetary_population::FrozenValuation) -> Result<(Units, bool)>,
    {
        self.transaction(|book| {
            book.collect_inner()?;
            book.retained
                .as_ref()
                .ok_or(Reject::Context)?
                .check_paged_exit(
                    pool,
                    domain,
                    selection,
                    origins,
                    required,
                    &mut book.candidate_work.0,
                )?;
            let quote = book
                .retained
                .as_ref()
                .ok_or(Reject::Context)?
                .frozen_exit_quote(pool, &mut book.candidate_work.0)?;
            let (assets, partial) = visit(book, &quote)?;
            if partial {
                book.retained
                    .as_mut()
                    .ok_or(Reject::Context)?
                    .finish_paged_partial(
                        pool,
                        domain,
                        &book.origins,
                        &mut book.branches,
                        &mut book.candidate_work.0,
                    )?;
            }
            book.candidate_work.1 = book.candidate_work.1.checked_sub(1).ok_or(Reject::Bounds)?;
            book.retained
                .as_mut()
                .ok_or(Reject::Context)?
                .finish_paged_exit(
                    pool,
                    domain,
                    selection,
                    origins,
                    assets,
                    required,
                    &mut book.candidate_work.0,
                )?;
            Ok(assets)
        })
    }
    pub(super) fn take_paged_origin(
        &mut self,
        id: Id,
        pool: Id,
        domain: Id,
        shares: Units,
        quote: &super::monetary_population::FrozenValuation,
    ) -> Result<Units> {
        self.candidate_work.1 = self.candidate_work.1.checked_sub(3).ok_or(Reject::Bounds)?;
        self.retained
            .as_mut()
            .ok_or(Reject::Context)?
            .withdraw_paged_origin(id, pool, domain, shares, quote, &mut self.candidate_work.0)
    }
    pub(super) fn take_paged_portion(
        &mut self,
        id: Id,
        pool: Id,
        domain: Id,
        shares: Units,
        quote: &super::monetary_population::FrozenValuation,
    ) -> Result<(Units, bool)> {
        self.candidate_work.1 = self.candidate_work.1.checked_sub(6).ok_or(Reject::Bounds)?;
        let result = self
            .retained
            .as_mut()
            .ok_or(Reject::Context)?
            .withdraw_paged_portion(id, pool, domain, shares, quote, &mut self.candidate_work.0)?;
        if result.1 {
            self.reserved_branches = self
                .reserved_branches
                .checked_sub(2)
                .ok_or(Reject::Bounds)?;
        }
        Ok(result)
    }
    pub(super) fn source_quotes(
        &self,
        pool: Id,
        work: &mut super::monetary_population::Work,
    ) -> Result<BTreeMap<Id, super::monetary_population::FrozenValuation>> {
        let mut quotes = BTreeMap::new();
        if let Some(retained) = &self.retained {
            if let Some(quote) = retained.frozen_pool_quote(pool, work)? {
                quotes.insert(pool, quote);
            }
        }
        Ok(quotes)
    }
    pub(super) fn retained_priced_origin(
        &self,
        id: Id,
        quotes: &BTreeMap<Id, super::monetary_population::FrozenValuation>,
        work: &mut super::monetary_population::Work,
    ) -> Result<Option<(Id, Branch)>> {
        self.retained
            .as_ref()
            .map(|r| r.priced_implicit_with_quotes(id, quotes, work))
            .transpose()
            .map(Option::flatten)
    }
    pub(super) fn with_source_work<T>(
        &mut self,
        f: impl FnOnce(&Self, &mut super::monetary_population::Work) -> Result<T>,
    ) -> Result<T> {
        let mut work = self.candidate_work.0;
        let result = f(self, &mut work);
        self.candidate_work.0 = work;
        result
    }
    pub(super) fn pay_paged_exit(&mut self, pool: Id, domain: Id) -> Result<Option<Units>> {
        if !self.paged_held_enabled() {
            return Ok(None);
        }
        self.transaction(|book| {
            book.collect_inner()?;
            let origins = book
                .retained
                .as_ref()
                .ok_or(Reject::Context)?
                .paged_exit_origins(pool, domain, &mut book.candidate_work.0)?;
            if let Some(origins) = origins {
                book.candidate_work.1 = book
                    .candidate_work
                    .1
                    .checked_sub(
                        origins
                            .checked_mul(2)
                            .and_then(|n| n.checked_add(1))
                            .ok_or(Reject::Bounds)?,
                    )
                    .ok_or(Reject::Bounds)?;
            }
            book.retained
                .as_mut()
                .ok_or(Reject::Context)?
                .pay_paged_exit(pool, domain, &mut book.candidate_work.0)
        })
    }
    pub(super) fn promote_retained(&mut self, id: Id) -> Result<()> {
        if self.origins.contains_key(&id) {
            return Ok(());
        }
        if self.origins.len() >= self.limits.origins || self.branches.len() >= self.limits.branches
        {
            return Err(Reject::Bounds);
        }
        let retained = self.retained.as_mut().ok_or(Reject::Context)?;
        retained.promote(
            id,
            &mut self.origins,
            &mut self.branches,
            &mut self.candidate_work.0,
        )
    }
    #[cfg(test)]
    pub(super) fn retained_anchor(&self, id: Id) -> Result<Option<Branch>> {
        self.retained
            .as_ref()
            .map(|retained| {
                retained
                    .projection_branch(id, &mut retained_work::Limits::selected().candidate)
                    .map(|row| row.map(|anchor| anchor.branch))
            })
            .transpose()
            .map(Option::flatten)
    }
    pub(super) fn retained_branch(&self, id: Id) -> Result<Option<Branch>> {
        match &self.retained {
            Some(retained) => {
                let mut work = retained_work::Limits::selected().candidate;
                if let Some((_, branch)) = retained.simple(id, &mut work)? {
                    return Ok(Some(branch));
                }
                if retained.paged_enabled() {
                    return retained
                        .projection_branch(id, &mut work)
                        .map(|row| row.map(|anchor| anchor.branch));
                }
                Ok(None)
            }
            None => Ok(None),
        }
    }
    pub(super) fn decode_retained(
        raw: &[u8],
        limits: Limits,
        directory: &std::path::Path,
        store_id: Id,
        context: crate::page_store::Context,
        scope: Id,
    ) -> Result<Self> {
        let mut reader = cec_core::wire::Reader::new(raw, super::MAX_STATE_BYTES)
            .map_err(|_| Reject::Encoding)?;
        if reader.take(8).map_err(|_| Reject::Encoding)? != b"CECRMB01" {
            return Err(Reject::Encoding);
        }
        let dense = reader
            .bytes(super::MAX_STATE_BYTES)
            .map_err(|_| Reject::Encoding)?;
        let paged_format =
            context.profile == cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile();
        if dense.get(..8)
            != Some(if paged_format {
                PAGED_MAGIC.as_slice()
            } else {
                MAGIC.as_slice()
            })
        {
            return Err(Reject::Context);
        }
        let mut book = Self::decode_inner(dense, limits, super::MAX_STATE_BYTES, true)?;
        let descriptor = reader
            .bytes(super::MAX_STATE_BYTES)
            .map_err(|_| Reject::Encoding)?;
        let work_limits = retained_work::Limits::selected();
        book.retained = Some(RetainedBook::decode_data(
            directory,
            store_id,
            context,
            scope,
            super::monetary_population::Limits {
                max_buckets: work_limits.weight_classes,
                max_count_queries: work_limits.hamilton_queries,
            },
            descriptor,
            &book.origins,
            &book.branches,
            &mut book.candidate_work.0,
        )?);
        reader.finish().map_err(|_| Reject::Encoding)?;
        for event in book.events.values() {
            if let Some(paged) = &event.paged {
                book.retained
                    .as_ref()
                    .ok_or(Reject::Context)?
                    .authenticate_evidence_root(paged, &mut book.candidate_work.0)?;
            }
        }
        book.validate()?;
        if book.encode(super::MAX_STATE_BYTES)?.as_slice() != raw {
            return Err(Reject::Encoding);
        }
        Ok(book)
    }
    /// Exact canonical layout: magic8, treasury8, reserved4; then eight u32-
    /// counted collections: origins, branches, events, penalty outflows,
    /// released carries, partitioned pools, held penalty outflows, lag pool markers.
    /// Origin = ID32/kind1/height8. Branch = ID32/parent-option1[ID32]/
    /// domain32/origin32/pool32/kind1/public-shares8/economic-shares8/lag-weight8/assets8.
    /// Event = height8/ID32/
    /// validator32/reference8/basis8/nominal8/remainder1/group-count4.
    /// Group = origin32/basis8/assessed8/collected8/root-count4/root-IDs32.
    /// Outflow = pool32/actual-debit8; carry = pool32/role1/value8;
    /// partitioned pool = ID32; held outflow = pool32/actual-debit8. Every map/set is strictly ascending;
    /// caps and external byte budget are authenticated construction, not bytes.
    /// A root accrual costs origin41 + branch162 =203 bytes; its one-root
    /// liability costs92 more, for295 bytes before shared map/event framing.
    pub fn encoded_len(&self) -> Result<usize> {
        let dense = self.encoded_len_dense()?;
        match &self.retained {
            Some(retained) => dense
                .checked_add(retained.encode()?.len())
                .and_then(|n| n.checked_add(16))
                .ok_or(Reject::Bounds),
            None => Ok(dense),
        }
    }
    fn encoded_len_dense(&self) -> Result<usize> {
        self.validate()?;
        let mut length = 8_usize + 8 + 4 + 8 * 4;
        let mut add = |amount: usize| -> Result<()> {
            length = length.checked_add(amount).ok_or(Reject::Bounds)?;
            Ok(())
        };
        for count in [
            self.origins.len(),
            self.branches.len(),
            self.events.len(),
            self.penalty_outflows.len(),
            self.released_carries.len(),
            self.partitioned_pools.len(),
            self.held_penalty_outflows.len(),
            self.lag_reward_pools.len(),
            self.reserved_branches,
        ] {
            u32::try_from(count).map_err(|_| Reject::Bounds)?;
        }
        add(self.origins.len().checked_mul(41).ok_or(Reject::Bounds)?)?;
        for branch in self.branches.values() {
            add(162 + if branch.parent.is_some() { 32 } else { 0 })?;
        }
        for event in self.events.values() {
            u32::try_from(event.groups.len()).map_err(|_| Reject::Bounds)?;
            add(101 + usize::from(self.paged_held_enabled()))?;
            if let Some(paged) = &event.paged {
                if !self.paged_held_enabled() {
                    return Err(Reject::Context);
                }
                add(4 + paged.encode()?.len())?;
            }
            for liability in event.groups.values() {
                u32::try_from(liability.roots.len()).map_err(|_| Reject::Bounds)?;
                add(60_usize
                    .checked_add(
                        liability
                            .roots
                            .len()
                            .checked_mul(32)
                            .ok_or(Reject::Bounds)?,
                    )
                    .ok_or(Reject::Bounds)?)?;
            }
        }
        add(self
            .penalty_outflows
            .len()
            .checked_mul(40)
            .ok_or(Reject::Bounds)?)?;
        add(self
            .released_carries
            .len()
            .checked_mul(41)
            .ok_or(Reject::Bounds)?)?;
        add(self
            .partitioned_pools
            .len()
            .checked_mul(32)
            .ok_or(Reject::Bounds)?)?;
        add(self
            .held_penalty_outflows
            .len()
            .checked_mul(40)
            .ok_or(Reject::Bounds)?)?;
        add(self
            .lag_reward_pools
            .len()
            .checked_mul(32)
            .ok_or(Reject::Bounds)?)?;
        Ok(length)
    }

    pub fn encode(&self, max_bytes: usize) -> Result<Vec<u8>> {
        let length = self.encoded_len_dense()?;
        if self.encoded_len()? > max_bytes {
            return Err(Reject::Bounds);
        }
        let mut bytes = Vec::with_capacity(length);
        let paged_format = self.paged_held_enabled();
        bytes.extend(if paged_format { PAGED_MAGIC } else { MAGIC });
        bytes.extend(self.treasury.encode());
        put_count(&mut bytes, self.reserved_branches)?;
        put_count(&mut bytes, self.origins.len())?;
        for (id, origin) in &self.origins {
            bytes.extend(id);
            bytes.push(match origin.kind {
                OriginKind::Genesis => 1,
                OriginKind::Funding => 2,
                OriginKind::Commission => 3,
            });
            bytes.extend(origin.accepted_height.to_le_bytes());
        }
        put_count(&mut bytes, self.branches.len())?;
        for (id, branch) in &self.branches {
            bytes.extend(id);
            bytes.push(u8::from(branch.parent.is_some()));
            if let Some(parent) = branch.parent {
                bytes.extend(parent);
            }
            bytes.extend(branch.domain);
            bytes.extend(branch.origin);
            bytes.extend(branch.pool);
            bytes.push(match branch.kind {
                BranchKind::Bonded(Role::SelfBond) => 1,
                BranchKind::Bonded(Role::Delegation) => 2,
                BranchKind::Held => 3,
                BranchKind::Reserve => 4,
                BranchKind::Paid => 5,
                BranchKind::Terminal => 6,
                BranchKind::Pending => 7,
            });
            bytes.extend(branch.shares.encode());
            bytes.extend(branch.economic_shares.encode());
            bytes.extend(branch.lag_reward_weight.encode());
            bytes.extend(branch.assets.encode());
        }
        put_count(&mut bytes, self.events.len())?;
        for (order, event) in &self.events {
            bytes.extend(order.finalized_height.to_le_bytes());
            bytes.extend(order.identity);
            bytes.extend(event.validator);
            bytes.extend(event.reference_height.to_le_bytes());
            bytes.extend(event.basis.encode());
            bytes.extend(event.nominal.encode());
            bytes.push(event.uncharged_twentieths);
            if paged_format {
                bytes.push(u8::from(event.paged.is_some()));
                if let Some(paged) = &event.paged {
                    let raw = paged.encode()?;
                    put_count(&mut bytes, raw.len())?;
                    bytes.extend(raw);
                }
            }
            put_count(&mut bytes, event.groups.len())?;
            for (origin, liability) in &event.groups {
                bytes.extend(origin);
                bytes.extend(liability.basis.encode());
                bytes.extend(liability.assessed.encode());
                bytes.extend(liability.collected.encode());
                put_count(&mut bytes, liability.roots.len())?;
                for root in &liability.roots {
                    bytes.extend(root);
                }
            }
        }
        put_count(&mut bytes, self.penalty_outflows.len())?;
        for (pool, debit) in &self.penalty_outflows {
            bytes.extend(pool);
            bytes.extend(debit.encode());
        }
        put_count(&mut bytes, self.released_carries.len())?;
        for ((pool, role), carry) in &self.released_carries {
            bytes.extend(pool);
            bytes.push(*role);
            bytes.extend(carry.encode());
        }
        put_count(&mut bytes, self.partitioned_pools.len())?;
        for pool in &self.partitioned_pools {
            bytes.extend(pool);
        }
        put_count(&mut bytes, self.held_penalty_outflows.len())?;
        for (pool, debit) in &self.held_penalty_outflows {
            bytes.extend(pool);
            bytes.extend(debit.encode());
        }
        put_count(&mut bytes, self.lag_reward_pools.len())?;
        for pool in &self.lag_reward_pools {
            bytes.extend(pool);
        }
        if bytes.len() != length {
            return Err(Reject::State);
        }
        if let Some(retained) = &self.retained {
            let mut framed = b"CECRMB01".to_vec();
            put_count(&mut framed, bytes.len())?;
            framed.extend(bytes);
            let descriptor = retained.encode()?;
            put_count(&mut framed, descriptor.len())?;
            framed.extend(descriptor);
            return Ok(framed);
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8], limits: Limits, max_bytes: usize) -> Result<Self> {
        Self::decode_inner(bytes, limits, max_bytes, false)
    }
    fn decode_inner(
        bytes: &[u8],
        limits: Limits,
        max_bytes: usize,
        retained_data: bool,
    ) -> Result<Self> {
        if bytes.len() > max_bytes {
            return Err(Reject::Bounds);
        }
        let mut reader = Reader { bytes, position: 0 };
        let magic = reader.fixed::<8>()?;
        let paged_format = if magic == *MAGIC {
            false
        } else if magic == *PAGED_MAGIC && retained_data {
            true
        } else {
            return Err(Reject::Encoding);
        };
        let mut book = Self::new(limits);
        book.treasury = reader.units()?;
        book.reserved_branches = reader.count(limits.branches)?;
        let mut previous = None;
        for _ in 0..reader.count(limits.origins)? {
            let id = reader.fixed()?;
            ordered(&mut previous, id)?;
            let kind = match reader.byte()? {
                1 => OriginKind::Genesis,
                2 => OriginKind::Funding,
                3 => OriginKind::Commission,
                _ => return Err(Reject::Encoding),
            };
            book.origins.insert(
                id,
                Origin {
                    kind,
                    accepted_height: reader.number()?,
                },
            );
        }
        let mut previous = None;
        for _ in 0..reader.count(limits.branches.saturating_sub(book.reserved_branches))? {
            let id = reader.fixed()?;
            ordered(&mut previous, id)?;
            let parent = match reader.byte()? {
                0 => None,
                1 => Some(reader.fixed()?),
                _ => return Err(Reject::Encoding),
            };
            let domain = reader.fixed()?;
            let origin = reader.fixed()?;
            let pool = reader.fixed()?;
            let kind = match reader.byte()? {
                1 => BranchKind::Bonded(Role::SelfBond),
                2 => BranchKind::Bonded(Role::Delegation),
                3 => BranchKind::Held,
                4 => BranchKind::Reserve,
                5 => BranchKind::Paid,
                6 => BranchKind::Terminal,
                7 => BranchKind::Pending,
                _ => return Err(Reject::Encoding),
            };
            book.branches.insert(
                id,
                Branch {
                    parent,
                    domain,
                    origin,
                    pool,
                    kind,
                    shares: reader.units()?,
                    economic_shares: reader.units()?,
                    lag_reward_weight: reader.units()?,
                    assets: reader.units()?,
                },
            );
        }
        let mut previous = None;
        let mut liabilities_left = limits.liabilities;
        for _ in 0..reader.count(limits.events)? {
            let order = EventOrder {
                finalized_height: reader.number()?,
                identity: reader.fixed()?,
            };
            ordered(&mut previous, order)?;
            let validator = reader.fixed()?;
            let reference_height = reader.number()?;
            let basis = reader.units()?;
            let nominal = reader.units()?;
            let uncharged_twentieths = reader.byte()?;
            let paged = if paged_format {
                match reader.byte()? {
                    0 => None,
                    1 => {
                        let length = reader.count(8256)?;
                        let end = reader.position.checked_add(length).ok_or(Reject::Bounds)?;
                        let raw = reader
                            .bytes
                            .get(reader.position..end)
                            .ok_or(Reject::Encoding)?;
                        reader.position = end;
                        Some(PagedAssessment::decode(raw)?)
                    }
                    _ => return Err(Reject::Encoding),
                }
            } else {
                None
            };
            let mut groups = BTreeMap::new();
            let count = reader.count(liabilities_left)?;
            liabilities_left = liabilities_left.checked_sub(count).ok_or(Reject::Bounds)?;
            let mut previous = None;
            for _ in 0..count {
                let origin = reader.fixed()?;
                ordered(&mut previous, origin)?;
                let basis = reader.units()?;
                let assessed = reader.units()?;
                let collected = reader.units()?;
                let mut roots = BTreeSet::new();
                let mut previous = None;
                for _ in 0..reader.count(limits.branches)? {
                    let root = reader.fixed()?;
                    ordered(&mut previous, root)?;
                    roots.insert(root);
                }
                groups.insert(
                    origin,
                    Liability {
                        roots,
                        basis,
                        assessed,
                        collected,
                    },
                );
            }
            book.events.insert(
                order,
                EventAssessment {
                    validator,
                    reference_height,
                    basis,
                    nominal,
                    uncharged_twentieths,
                    groups,
                    paged,
                },
            );
        }
        let mut previous = None;
        for _ in 0..reader.count(limits.pools)? {
            let pool = reader.fixed()?;
            ordered(&mut previous, pool)?;
            book.penalty_outflows.insert(pool, reader.units()?);
        }
        let mut previous = None;
        for _ in 0..reader.count(limits.pools.checked_mul(2).ok_or(Reject::Bounds)?)? {
            let pool = reader.fixed()?;
            let role = reader.byte()?;
            if !matches!(role, 1 | 2) {
                return Err(Reject::Encoding);
            }
            let key = (pool, role);
            ordered(&mut previous, key)?;
            book.released_carries.insert(key, reader.units()?);
        }
        let mut previous = None;
        for _ in 0..reader.count(limits.pools)? {
            let pool = reader.fixed()?;
            ordered(&mut previous, pool)?;
            book.partitioned_pools.insert(pool);
        }
        let mut previous = None;
        for _ in 0..reader.count(limits.pools)? {
            let pool = reader.fixed()?;
            ordered(&mut previous, pool)?;
            book.held_penalty_outflows.insert(pool, reader.units()?);
        }
        let mut previous = None;
        for _ in 0..reader.count(limits.pools)? {
            let pool = reader.fixed()?;
            ordered(&mut previous, pool)?;
            book.lag_reward_pools.insert(pool);
        }
        if reader.position != bytes.len() {
            return Err(Reject::Encoding);
        }
        if !retained_data && book.events.values().any(|event| event.paged.is_some()) {
            return Err(Reject::Context);
        }
        if !retained_data {
            book.validate()?;
        }
        if !retained_data && book.encoded_len()? != bytes.len() {
            return Err(Reject::Encoding);
        }
        Ok(book)
    }
}

impl MonetaryBook {
    pub fn new(limits: Limits) -> Self {
        Self {
            retained: None,
            candidate_work: CandidateWork::default(),
            origins: BTreeMap::new(),
            branches: BTreeMap::new(),
            events: BTreeMap::new(),
            treasury: Units::ZERO,
            penalty_outflows: BTreeMap::new(),
            held_penalty_outflows: BTreeMap::new(),
            released_carries: BTreeMap::new(),
            partitioned_pools: BTreeSet::new(),
            lag_reward_pools: BTreeSet::new(),
            limits,
            reserved_branches: 0,
        }
    }

    /// Mutations are checked on a bounded candidate, then swapped atomically.
    fn transaction<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let mut next = self.clone();
        let result = f(&mut next)?;
        next.sync_retained()?;
        if projection::retire(&mut next)? {
            next.sync_retained()?;
        }
        next.validate_candidate()?;
        *self = next;
        Ok(result)
    }

    fn validate_candidate(&mut self) -> Result<()> {
        self.with_source_work(|book, work| book.validate_with_work(work))
    }
    pub fn validate(&self) -> Result<()> {
        self.validate_with_work(&mut retained_work::Limits::selected().candidate)
    }
    fn validate_with_work(&self, work: &mut Work) -> Result<()> {
        let liabilities = self.events.values().try_fold(0_usize, |n, e| {
            n.checked_add(e.groups.len()).ok_or(Reject::Bounds)
        })?;
        if self.origins.len() > self.limits.origins
            || self
                .branches
                .len()
                .checked_add(self.reserved_branches)
                .ok_or(Reject::Bounds)?
                > self.limits.branches
            || self.events.len() > self.limits.events
            || liabilities > self.limits.liabilities
            || self.penalty_outflows.len() > self.limits.pools
            || self.held_penalty_outflows.len() > self.limits.pools
            || self.released_carries.len()
                > self.limits.pools.checked_mul(2).ok_or(Reject::Bounds)?
            || self.partitioned_pools.len() > self.limits.pools
            || self.lag_reward_pools.len() > self.limits.pools
        {
            return Err(Reject::Bounds);
        }
        let mut validators = BTreeSet::new();
        for (order, event) in &self.events {
            if !validators.insert(event.validator)
                || event.reference_height == 0
                || event.reference_height > order.finalized_height
                || event.basis
                    != sum(event.groups.values().map(|l| l.basis))?
                        .checked_add(event.paged.as_ref().map_or(Units::ZERO, |p| p.basis))?
                || event.nominal.get() != event.basis.get() / 20
                || event.uncharged_twentieths != (event.basis.get() % 20) as u8
                || event.nominal
                    != sum(event.groups.values().map(|l| l.assessed))?
                        .checked_add(event.paged.as_ref().map_or(Units::ZERO, |p| p.assessed))?
            {
                return Err(Reject::State);
            }
            let dense_basis: BTreeMap<_, _> =
                event.groups.iter().map(|(id, l)| (*id, l.basis)).collect();
            let expected = if let Some(paged) = &event.paged {
                let allocated = event
                    .groups
                    .iter()
                    .map(|(id, l)| (*id, l.assessed))
                    .collect();
                if PagedAssessment::dense_commitment(&dense_basis, &allocated)?
                    != paged.dense_commitment
                    || paged.collected > paged.assessed
                {
                    return Err(Reject::State);
                }
                allocated
            } else {
                apportion(event.nominal, &dense_basis)?
            };
            for (origin, liability) in &event.groups {
                if projection::origin(self, *origin, work)?.is_none()
                    || liability.collected > liability.assessed
                    || expected[origin] != liability.assessed
                    || liability.roots.is_empty()
                {
                    return Err(Reject::State);
                }
                for root in &liability.roots {
                    if projection::branch(self, *root, work)?.is_none_or(|b| b.origin != *origin) {
                        return Err(Reject::State);
                    }
                    let others = liability
                        .roots
                        .iter()
                        .filter(|id| *id != root)
                        .copied()
                        .collect();
                    if projection::descendant(
                        &self.branches,
                        self.retained.as_ref(),
                        *origin,
                        *root,
                        &others,
                        work,
                    )? {
                        return Err(Reject::State);
                    }
                }
            }
        }
        if self.treasury
            != sum(self
                .events
                .values()
                .map(EventAssessment::collected)
                .collect::<Result<Vec<_>>>()?)?
        {
            return Err(Reject::State);
        }
        if self.penalty_outflows.values().any(|v| *v == Units::ZERO)
            || self.treasury != sum(self.penalty_outflows.values().copied())?
            || self
                .released_carries
                .iter()
                .any(|((_, role), value)| !matches!(role, 1 | 2) || *value == Units::ZERO)
            || self
                .partitioned_pools
                .iter()
                .any(|pool| !self.penalty_outflows.contains_key(pool))
        {
            return Err(Reject::State);
        }
        if self.held_penalty_outflows.iter().any(|(pool, amount)| {
            *amount == Units::ZERO
                || self
                    .penalty_outflows
                    .get(pool)
                    .is_none_or(|total| amount > total)
        }) {
            return Err(Reject::State);
        }
        if self
            .lag_reward_pools
            .iter()
            .any(|pool| !self.partitioned_pools.contains(pool))
        {
            return Err(Reject::State);
        }
        for pool in &self.lag_reward_pools {
            sum(self
                .branches
                .values()
                .filter(|b| b.pool == *pool)
                .map(|b| b.lag_reward_weight))?;
        }
        let mut origin_roots = BTreeMap::new();
        for (id, branch) in &self.branches {
            if !self.origins.contains_key(&branch.origin)
                || (branch.lag_reward_weight != Units::ZERO
                    && !self.lag_reward_pools.contains(&branch.pool))
                || (!branch.kind.available()
                    && (branch.assets != Units::ZERO
                        || branch.shares != Units::ZERO
                        || branch.economic_shares != Units::ZERO))
                || (matches!(branch.kind, BranchKind::Bonded(_)) && branch.shares == Units::ZERO)
            {
                return Err(Reject::State);
            }
            if branch.parent.is_none() {
                let count = origin_roots.entry(branch.origin).or_insert(0_usize);
                *count = count.checked_add(1).ok_or(Reject::Bounds)?;
            }
            if self.paged_held_enabled() {
                projection::check_branch(self, *id, branch, work)?;
                continue;
            }
            let mut visited = BTreeSet::from([*id]);
            let mut parent = branch.parent;
            while let Some(id) = parent {
                if !visited.insert(id) {
                    return Err(Reject::State);
                }
                let ancestor = self.branches.get(&id).ok_or(Reject::State)?;
                if ancestor.origin != branch.origin || ancestor.kind != BranchKind::Terminal {
                    return Err(Reject::State);
                }
                parent = ancestor.parent;
            }
        }
        if !self.paged_held_enabled()
            && self
                .origins
                .keys()
                .any(|origin| origin_roots.get(origin) != Some(&1))
        {
            return Err(Reject::State);
        }
        if let Some(retained) = &self.retained {
            retained.validate_implicit_lag_markers(&self.lag_reward_pools)?;
        }
        self.stock()?;
        for pool in self
            .branches
            .values()
            .filter(|b| matches!(b.kind, BranchKind::Bonded(_)))
            .map(|b| b.pool)
            .collect::<BTreeSet<_>>()
        {
            self.pool_economic_shares(pool)?;
        }
        Ok(())
    }

    /// Accountable assets plus actual locked receipts, each counted once.
    pub fn stock(&self) -> Result<Units> {
        self.treasury
            .checked_add(sum(self.branches.values().map(|b| b.assets))?)
            .and_then(|assets| assets.checked_add(sum(self.released_carries.values().copied())?))
            .and_then(|assets| {
                assets.checked_add(
                    self.retained
                        .as_ref()
                        .map(RetainedBook::implicit_stock)
                        .transpose()?
                        .unwrap_or(Units::ZERO),
                )
            })
    }

    pub fn credit_carry(&mut self, pool: Id, role: Role, value: Units) -> Result<()> {
        self.transaction(|book| {
            if value == Units::ZERO {
                return Ok(());
            }
            let key = (
                pool,
                match role {
                    Role::SelfBond => 1,
                    Role::Delegation => 2,
                },
            );
            let owned = book.released_carries.entry(key).or_insert(Units::ZERO);
            *owned = owned.checked_add(value)?;
            Ok(())
        })
    }

    pub fn debit_carry(&mut self, pool: Id, role: Role, value: Units) -> Result<()> {
        self.transaction(|book| {
            if value == Units::ZERO {
                return Ok(());
            }
            let key = (
                pool,
                match role {
                    Role::SelfBond => 1,
                    Role::Delegation => 2,
                },
            );
            let owned = book
                .released_carries
                .get(&key)
                .copied()
                .unwrap_or(Units::ZERO)
                .checked_sub(value)?;
            if owned == Units::ZERO {
                book.released_carries.remove(&key);
            } else {
                book.released_carries.insert(key, owned);
            }
            Ok(())
        })
    }

    pub fn reserve_branches(&mut self, count: usize) -> Result<()> {
        self.transaction(|book| {
            book.reserved_branches = book
                .reserved_branches
                .checked_add(count)
                .ok_or(Reject::Bounds)?;
            Ok(())
        })
    }

    pub fn release_branches(&mut self, count: usize) -> Result<()> {
        self.transaction(|book| {
            book.reserved_branches = book
                .reserved_branches
                .checked_sub(count)
                .ok_or(Reject::Bounds)?;
            Ok(())
        })
    }

    pub fn add_origin(
        &mut self,
        id: Id,
        origin: Origin,
        branch_id: Id,
        branch: Branch,
    ) -> Result<()> {
        self.transaction(|book| {
            if branch.origin != id
                || branch.parent.is_some()
                || book.origins.contains_key(&id)
                || book.branches.contains_key(&branch_id)
            {
                return Err(Reject::Conflict);
            }
            if book.paged_held_enabled() {
                book.with_source_work(|current, work| {
                    projection::fresh_origin(current, id, work)?;
                    projection::fresh_branch(current, branch_id, work)
                })?;
            }
            if origin.kind == OriginKind::Commission
                && matches!(branch.kind, BranchKind::Bonded(Role::SelfBond))
                && let Some(retained) = book.retained.as_mut()
            {
                return retained.simple_add(
                    id,
                    origin,
                    branch_id,
                    branch,
                    &mut book.candidate_work.0,
                );
            }
            book.origins.insert(id, origin);
            book.branches.insert(branch_id, branch);
            Ok(())
        })
    }

    pub fn pool_assets(&self, pool: Id, role: Option<Role>) -> Result<Units> {
        if let Some(retained) = &self.retained {
            return retained.pool_assets(pool, role, &self.branches);
        }
        sum(self
            .branches
            .values()
            .filter(|branch| {
                branch.pool == pool
                    && match branch.kind {
                        BranchKind::Bonded(actual) => role.is_none_or(|wanted| wanted == actual),
                        _ => false,
                    }
            })
            .map(|b| b.assets))
    }

    pub fn pool_shares(&self, pool: Id, role: Option<Role>) -> Result<cec_nam::dpos::Shares> {
        if let Some(retained) = &self.retained {
            return retained.pool_shares(pool, role, &self.branches);
        }
        self.branches
            .values()
            .filter(|branch| {
                branch.pool == pool
                    && match branch.kind {
                        BranchKind::Bonded(actual) => role.is_none_or(|wanted| wanted == actual),
                        _ => false,
                    }
            })
            .try_fold(cec_nam::dpos::Shares::ZERO, |sum, b| {
                sum.checked_add(b.shares)
            })
    }

    pub fn pool_economic_shares(&self, pool: Id) -> Result<Units> {
        if let Some(retained) = &self.retained {
            return retained.pool_economic_shares(pool, &self.branches);
        }
        sum(self
            .branches
            .values()
            .filter(|branch| branch.pool == pool && matches!(branch.kind, BranchKind::Bonded(_)))
            .map(|branch| branch.economic_shares))
    }

    /// Run against the canonical beginning-of-height book, not its later state.
    pub fn snapshot(&self, pool: Id) -> Result<Snapshot> {
        let paged = self
            .retained
            .as_ref()
            .map(|r| r.evidence_snapshot(pool))
            .transpose()?
            .flatten();
        let mut basis = BTreeMap::new();
        let mut scopes: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
        for branch in self
            .branches
            .values()
            .filter(|b| b.pool == pool && matches!(b.kind, BranchKind::Bonded(_)))
        {
            let value = basis.entry(branch.origin).or_insert(Units::ZERO);
            *value = value.checked_add(branch.assets)?;
        }
        for (id, branch) in &self.branches {
            if branch.pool == pool && matches!(branch.kind, BranchKind::Bonded(_)) {
                scopes.entry(branch.origin).or_default().insert(*id);
            }
        }
        Ok(Snapshot {
            basis,
            scopes,
            paged,
        })
    }

    /// Assess a complete inclusion batch before owner closures. Retry is exact;
    /// older newly inserted events are refused rather than changing priority.
    pub fn assess_batch(&mut self, inputs: Vec<AssessmentInput>) -> Result<Units> {
        self.assess_batch_with_lag(inputs, &BTreeSet::new())
    }

    /// The reducer authenticates the effective pool set at this inclusion.
    /// Capture before the destructive deduction, and retain only zeroed pools.
    pub fn assess_batch_with_lag(
        &mut self,
        mut inputs: Vec<AssessmentInput>,
        effective: &BTreeSet<Id>,
    ) -> Result<Units> {
        self.transaction(|book| {
            let mut paged_candidates = BTreeMap::new();
            for pool in effective {
                if !book.lag_reward_pools.contains(pool)
                    && book.pool_economic_shares(*pool)? != Units::ZERO
                {
                    if let Some(population) =
                        book.retained.as_ref().and_then(|r| r.lag_population(*pool))
                    {
                        paged_candidates.insert(*pool, population);
                    }
                }
            }
            let candidates: BTreeMap<_, BTreeMap<_, _>> = effective
                .iter()
                .filter_map(|pool| {
                    if book.lag_reward_pools.contains(pool) {
                        return None;
                    }
                    let weights: BTreeMap<_, _> = book
                        .branches
                        .iter()
                        .filter(|(_, b)| {
                            b.pool == *pool
                                && matches!(b.kind, BranchKind::Bonded(_))
                                && b.economic_shares != Units::ZERO
                        })
                        .map(|(id, b)| (*id, b.economic_shares))
                        .collect();
                    (!weights.is_empty()).then_some((*pool, weights))
                })
                .collect();
            inputs.sort_by_key(|input| input.order);
            if inputs.windows(2).any(|pair| pair[0].order == pair[1].order) {
                return Err(Reject::Conflict);
            }
            for input in inputs {
                if input.basis.keys().ne(input.scopes.keys()) {
                    return Err(Reject::Context);
                }
                let dense_basis = sum(input.basis.values().copied())?;
                let (allocated, paged) = if let Some(snapshot) = &input.paged {
                    let (allocation, paged) = book
                        .retained
                        .as_ref()
                        .ok_or(Reject::Context)?
                        .prepare_evidence(snapshot, &input.basis, &mut book.candidate_work.0)?;
                    (allocation, Some(paged))
                } else {
                    (
                        apportion(Units::new(dense_basis.get() / 20)?, &input.basis)?,
                        None,
                    )
                };
                let basis =
                    dense_basis.checked_add(paged.as_ref().map_or(Units::ZERO, |p| p.basis))?;
                let nominal = Units::new(basis.get() / 20)?;
                let assessment = EventAssessment {
                    validator: input.validator,
                    reference_height: input.reference_height,
                    basis,
                    nominal,
                    uncharged_twentieths: (basis.get() % 20) as u8,
                    paged,
                    groups: input
                        .basis
                        .into_iter()
                        .map(|(origin, basis)| {
                            Ok((
                                origin,
                                Liability {
                                    roots: input
                                        .scopes
                                        .get(&origin)
                                        .ok_or(Reject::Context)?
                                        .clone(),
                                    basis,
                                    assessed: allocated[&origin],
                                    collected: Units::ZERO,
                                },
                            ))
                        })
                        .collect::<Result<_>>()?,
                };
                if let Some(old) = book.events.get(&input.order) {
                    let mut original = old.clone();
                    for liability in original.groups.values_mut() {
                        liability.collected = Units::ZERO;
                    }
                    if let Some(paged) = original.paged.as_mut() {
                        paged.root = paged.initial_root.clone();
                        paged.collected = Units::ZERO;
                    }
                    if original != assessment {
                        return Err(Reject::Conflict);
                    }
                    continue;
                }
                if book
                    .events
                    .keys()
                    .next_back()
                    .is_some_and(|last| *last >= input.order)
                    || book
                        .events
                        .values()
                        .any(|old| old.validator == input.validator)
                {
                    return Err(Reject::Conflict);
                }
                book.events.insert(input.order, assessment);
            }
            let collected = book.collect_inner()?;
            for (pool, population) in paged_candidates {
                if book.pool_economic_shares(pool)? == Units::ZERO
                    && book.partitioned_pools.contains(&pool)
                {
                    book.retained
                        .as_mut()
                        .ok_or(Reject::Context)?
                        .activate_implicit_lag(pool, population)?;
                    book.lag_reward_pools.insert(pool);
                }
            }
            for (pool, weights) in candidates {
                if book.pool_economic_shares(pool)? == Units::ZERO
                    && book.partitioned_pools.contains(&pool)
                {
                    book.lag_reward_pools.insert(pool);
                    for (branch, weight) in weights {
                        book.branches
                            .get_mut(&branch)
                            .ok_or(Reject::State)?
                            .lag_reward_weight = weight;
                    }
                }
            }
            Ok(collected)
        })
    }

    pub fn collect(&mut self) -> Result<Units> {
        self.transaction(Self::collect_inner)
    }

    fn collect_inner(&mut self) -> Result<Units> {
        let mut total = Units::ZERO;
        for event in self.events.values_mut() {
            let mut rebased_pools = BTreeSet::new();
            for (origin, liability) in &mut event.groups {
                let mut weights = BTreeMap::new();
                for (id, branch) in &self.branches {
                    if branch.origin == *origin
                        && branch.kind.collateral()
                        && projection::descendant(
                            &self.branches,
                            self.retained.as_ref(),
                            *origin,
                            *id,
                            &liability.roots,
                            &mut self.candidate_work.0,
                        )?
                    {
                        weights.insert(*id, branch.assets);
                    }
                }
                let debit = liability.shortfall()?.min(sum(weights.values().copied())?);
                for (branch, amount) in apportion(debit, &weights)? {
                    let branch = self.branches.get_mut(&branch).ok_or(Reject::State)?;
                    branch.assets = branch.assets.checked_sub(amount)?;
                    if amount != Units::ZERO {
                        if matches!(branch.kind, BranchKind::Bonded(_)) {
                            self.partitioned_pools.insert(branch.pool);
                            rebased_pools.insert(branch.pool);
                        } else if matches!(branch.kind, BranchKind::Held | BranchKind::Reserve) {
                            let held = self
                                .held_penalty_outflows
                                .entry(branch.pool)
                                .or_insert(Units::ZERO);
                            *held = held.checked_add(amount)?;
                        }
                        let outflow = self
                            .penalty_outflows
                            .entry(branch.pool)
                            .or_insert(Units::ZERO);
                        *outflow = outflow.checked_add(amount)?;
                    }
                }
                liability.collected = liability.collected.checked_add(debit)?;
                self.treasury = self.treasury.checked_add(debit)?;
                total = total.checked_add(debit)?;
            }
            if let Some(paged) = event.paged.as_mut() {
                let (debit, outflows, held, bonded) = self
                    .retained
                    .as_mut()
                    .ok_or(Reject::Context)?
                    .collect_evidence(
                        paged,
                        &self.origins,
                        &mut self.branches,
                        &mut self.candidate_work.0,
                    )?;
                for (pool, amount) in outflows {
                    let value = self.penalty_outflows.entry(pool).or_insert(Units::ZERO);
                    *value = value.checked_add(amount)?;
                }
                for (pool, amount) in held {
                    let value = self
                        .held_penalty_outflows
                        .entry(pool)
                        .or_insert(Units::ZERO);
                    *value = value.checked_add(amount)?;
                }
                self.partitioned_pools.extend(bonded.iter().copied());
                rebased_pools.extend(bonded);
                self.treasury = self.treasury.checked_add(debit)?;
                total = total.checked_add(debit)?;
            }
            // One approved quantization boundary after this event's complete
            // debit, including every origin sharing the affected pool price.
            for pool in rebased_pools {
                if let Some(retained) = self.retained.as_mut() {
                    retained.rebase_after_dense_change(
                        pool,
                        &self.origins,
                        &mut self.branches,
                        &mut self.candidate_work.0,
                    )?;
                } else {
                    for branch in self
                        .branches
                        .values_mut()
                        .filter(|b| b.pool == pool && matches!(b.kind, BranchKind::Bonded(_)))
                    {
                        branch.economic_shares = branch.assets;
                    }
                }
            }
        }
        Ok(total)
    }

    /// Revalue the whole post-reward estate from finite economic shares, first
    /// by immutable origin, then by public branch. Each origin valuation error
    /// is <1 quantum; conditional branch allocation adds <1 quantum. Successive
    /// rewards preserve one cumulative B/S price instead of compounding rounded
    /// asset increments. Rewards and new commission never rebase economic shares.
    pub fn reward(&mut self, pool: Id, amount: Units) -> Result<Units> {
        self.transaction(|book| {
            book.collect_inner()?;
            if book.pool_economic_shares(pool)? == Units::ZERO {
                if amount == Units::ZERO {
                    return Ok(Units::ZERO);
                }
                if book.retained.as_ref().is_some_and(|r| r.paged_enabled())
                    && book.lag_reward_pools.contains(&pool)
                {
                    if book
                        .retained
                        .as_mut()
                        .ok_or(Reject::Context)?
                        .reward_implicit_lag(
                            pool,
                            amount,
                            &mut book.branches,
                            &mut book.candidate_work.0,
                        )?
                    {
                        book.collect_inner()?;
                        book.rebase_inner(pool)?;
                        return Ok(Units::ZERO);
                    }
                    return Ok(amount);
                }
                let weights = book.lag_beneficiaries(pool)?;
                if weights.is_empty() {
                    return Ok(amount);
                }
                let mut origins = BTreeMap::new();
                for (id, weight) in &weights {
                    let origin = book.branches[id].origin;
                    let total = origins.entry(origin).or_insert(Units::ZERO);
                    *total = total.checked_add(*weight)?;
                }
                for (origin, value) in apportion(amount, &origins)? {
                    let branches = weights
                        .iter()
                        .filter(|(id, _)| book.branches[*id].origin == origin)
                        .map(|(id, weight)| (*id, *weight))
                        .collect();
                    for (id, value) in apportion(value, &branches)? {
                        let branch = book.branches.get_mut(&id).ok_or(Reject::State)?;
                        branch.assets = branch.assets.checked_add(value)?;
                    }
                }
                book.collect_inner()?;
                book.rebase_inner(pool)?;
                return Ok(Units::ZERO);
            }
            let post_reward = book.pool_assets(pool, None)?.checked_add(amount)?;
            book.revalue_total(pool, post_reward)?;
            book.collect_inner()?;
            Ok(Units::ZERO)
        })
    }

    fn lag_beneficiaries(&self, pool: Id) -> Result<BTreeMap<Id, Units>> {
        if !self.lag_reward_pools.contains(&pool) {
            return Ok(BTreeMap::new());
        }
        Ok(self
            .branches
            .iter()
            .filter(|(_, b)| {
                b.pool == pool
                    && matches!(b.kind, BranchKind::Bonded(_))
                    && b.lag_reward_weight != Units::ZERO
            })
            .map(|(id, b)| (*id, b.lag_reward_weight))
            .collect())
    }

    pub fn has_lag_reward_beneficiaries(&self, pool: Id) -> Result<bool> {
        if self.retained.as_ref().is_some_and(|r| r.paged_enabled()) {
            return self
                .retained
                .as_ref()
                .ok_or(Reject::Context)?
                .has_implicit_lag(pool);
        }
        Ok(!self.lag_beneficiaries(pool)?.is_empty())
    }

    /// Entry and commission conversion change total backing and economic supply
    /// at the current price. Use the same valuation without creating a reward.
    pub fn revalue(&mut self, pool: Id) -> Result<()> {
        self.transaction(|book| book.revalue_total(pool, book.pool_assets(pool, None)?))
    }

    /// Quantize an actual public economic split boundary without moving money.
    /// Private note splits do not call this. Assets, treasury, liabilities and
    /// outflows remain unchanged; rewards and new entries retain their price.
    pub fn rebase(&mut self, pool: Id) -> Result<()> {
        self.transaction(|book| {
            book.rebase_inner(pool)?;
            Ok(())
        })
    }

    /// QN01: quote an actual funded positive-backed issuance on a candidate
    /// book. Quantization preserves recorded assets/private claims/lag rights,
    /// but deliberately changes future fractional reward participation. The
    /// enclosing entry/move/reward transaction commits this with issuance.
    pub(super) fn issuance_quote(
        &mut self,
        pool: Id,
        incoming: Units,
    ) -> Result<(cec_nam::dpos::Pool, cec_nam::dpos::Entry)> {
        self.transaction(|book| {
            let backing = book.pool_assets(pool, None)?;
            let mut supply = book.pool_economic_shares(pool)?;
            if incoming == Units::ZERO || backing == Units::ZERO || supply == Units::ZERO {
                return Err(Reject::State);
            }
            // Both factors are <=M<2^62. Check S>B before multiplication.
            if supply > backing
                || u128::from(incoming.get()) * u128::from(supply.get()) < u128::from(backing.get())
            {
                book.rebase_inner(pool)?;
                supply = backing;
            }
            let units = Units::new(
                u64::try_from(
                    u128::from(incoming.get()) * u128::from(supply.get())
                        / u128::from(backing.get()),
                )
                .map_err(|_| Reject::Bounds)?,
            )?;
            let quote = cec_nam::dpos::Pool::new(backing, supply)?;
            let (_, entry) = quote.deposit_units(units, incoming)?;
            Ok((quote, entry))
        })
    }

    fn rebase_inner(&mut self, pool: Id) -> Result<()> {
        if let Some(retained) = self.retained.as_mut() {
            return retained.rebase(
                pool,
                &self.origins,
                &mut self.branches,
                &mut self.candidate_work.0,
            );
        }
        for branch in self
            .branches
            .values_mut()
            .filter(|b| b.pool == pool && matches!(b.kind, BranchKind::Bonded(_)))
        {
            branch.economic_shares = branch.assets;
        }
        Ok(())
    }

    fn revalue_total(&mut self, pool: Id, total: Units) -> Result<()> {
        if let Some(retained) = self.retained.as_mut() {
            return retained.project(
                pool,
                total,
                &self.origins,
                &mut self.branches,
                &mut self.candidate_work.0,
            );
        }
        let mut origins = BTreeMap::new();
        for branch in self
            .branches
            .values()
            .filter(|b| b.pool == pool && matches!(b.kind, BranchKind::Bonded(_)))
        {
            let shares = origins.entry(branch.origin).or_insert(Units::ZERO);
            *shares = shares.checked_add(branch.economic_shares)?;
        }
        for (origin, assets) in apportion(total, &origins)? {
            let shares = self
                .branches
                .iter()
                .filter(|(_, b)| {
                    b.origin == origin && b.pool == pool && matches!(b.kind, BranchKind::Bonded(_))
                })
                .map(|(id, b)| (*id, b.economic_shares))
                .collect();
            for (id, assets) in apportion(assets, &shares)? {
                self.branches.get_mut(&id).ok_or(Reject::State)?.assets = assets;
            }
        }
        Ok(())
    }

    /// Explicit same-lineage accrual only. Unrelated funding must add an origin;
    /// paid/terminal rights cannot be revived to fund an historical deficit.
    pub fn accrue(&mut self, branch: Id, amount: Units) -> Result<Units> {
        self.transaction(|book| {
            let branch = book.branches.get_mut(&branch).ok_or(Reject::State)?;
            if !branch.kind.available() {
                return Err(Reject::State);
            }
            branch.assets = branch.assets.checked_add(amount)?;
            book.collect_inner()
        })
    }

    /// An optional split refuses a fractional asset quantum; mandatory accepted
    /// completions use a reserved slot and assign the exact floor to the child,
    /// leaving all residual quanta with the source. Debt is never split/floored.
    pub fn split_branch(
        &mut self,
        source: Id,
        residual: Id,
        child: Id,
        shares: Units,
        pool: Id,
        domain: Id,
        kind: BranchKind,
        reserved: bool,
    ) -> Result<Units> {
        self.transaction(|book| {
            book.collect_inner()?;
            if residual == child
                || residual == source
                || child == source
                || book.branches.contains_key(&child)
                || book.branches.contains_key(&residual)
                || !kind.available()
                || shares == Units::ZERO
            {
                return Err(Reject::Conflict);
            }
            if book.paged_held_enabled() {
                book.with_source_work(|current, work| {
                    projection::fresh_branch(current, residual, work)?;
                    projection::fresh_branch(current, child, work)
                })?;
            }
            let original = book.branches.get(&source).ok_or(Reject::State)?.clone();
            if !original.kind.available() || shares > original.shares {
                return Err(Reject::Bounds);
            }
            if matches!(original.kind, BranchKind::Bonded(_)) && shares < original.shares {
                // This public source/residual split must retain the priced
                // assets of innocent pool interests even if one old economic
                // unit now represents many quanta. Rebase once at this actual
                // boundary, then partition without refusing mandatory work.
                book.rebase_inner(original.pool)?;
            }
            let original = book.branches.get(&source).ok_or(Reject::State)?.clone();
            let product = u128::from(original.assets.get()) * u128::from(shares.get());
            let denominator = u128::from(original.shares.get());
            if !reserved && product % denominator != 0 {
                return Err(Reject::Bounds);
            }
            let assets =
                Units::new(u64::try_from(product / denominator).map_err(|_| Reject::Bounds)?)?;
            let economic_product =
                u128::from(original.economic_shares.get()) * u128::from(shares.get());
            let economic_shares = Units::new(
                u64::try_from(economic_product / denominator).map_err(|_| Reject::Bounds)?,
            )?;
            let remaining_assets = original.assets.checked_sub(assets)?;
            let remaining_shares = original.shares.checked_sub(shares)?;
            let remaining_economic_shares =
                original.economic_shares.checked_sub(economic_shares)?;
            let parent = book.branches.get_mut(&source).ok_or(Reject::State)?;
            parent.assets = Units::ZERO;
            parent.shares = Units::ZERO;
            parent.economic_shares = Units::ZERO;
            parent.lag_reward_weight = Units::ZERO;
            parent.kind = BranchKind::Terminal;
            if reserved {
                book.reserved_branches = book
                    .reserved_branches
                    .checked_sub(2)
                    .ok_or(Reject::Bounds)?;
            }
            let child_weight = Units::new(
                u64::try_from(
                    u128::from(original.lag_reward_weight.get()) * u128::from(shares.get())
                        / u128::from(original.shares.get()),
                )
                .map_err(|_| Reject::Bounds)?,
            )?;
            let residual_weight = original.lag_reward_weight.checked_sub(child_weight)?;
            book.branches.insert(
                residual,
                Branch {
                    parent: Some(source),
                    domain: original.domain,
                    origin: original.origin,
                    pool: original.pool,
                    kind: if remaining_shares == Units::ZERO {
                        BranchKind::Terminal
                    } else {
                        original.kind
                    },
                    shares: remaining_shares,
                    economic_shares: remaining_economic_shares,
                    lag_reward_weight: residual_weight,
                    assets: remaining_assets,
                },
            );
            book.branches.insert(
                child,
                Branch {
                    parent: Some(source),
                    domain,
                    origin: original.origin,
                    pool,
                    kind,
                    shares,
                    economic_shares,
                    lag_reward_weight: if pool == original.pool {
                        child_weight
                    } else {
                        Units::ZERO
                    },
                    assets,
                },
            );
            Ok(assets)
        })
    }

    /// Public effective transition retaining the same origin and all its debt.
    pub fn relocate(
        &mut self,
        branch: Id,
        pool: Id,
        domain: Id,
        kind: BranchKind,
        shares: Units,
    ) -> Result<()> {
        self.transaction(|book| {
            book.collect_inner()?;
            let branch = book.branches.get_mut(&branch).ok_or(Reject::State)?;
            if !branch.kind.available() || !kind.available() || shares == Units::ZERO {
                return Err(Reject::State);
            }
            if pool != branch.pool
                || !matches!(branch.kind, BranchKind::Bonded(_))
                || !matches!(kind, BranchKind::Bonded(_))
            {
                branch.lag_reward_weight = Units::ZERO;
            }
            branch.economic_shares = if matches!(kind, BranchKind::Bonded(_)) {
                if matches!(branch.kind, BranchKind::Bonded(_)) && branch.pool == pool {
                    branch.economic_shares
                } else {
                    shares
                }
            } else {
                Units::ZERO
            };
            branch.pool = pool;
            branch.domain = domain;
            branch.kind = kind;
            branch.shares = shares;
            Ok(())
        })
    }

    /// Current claim-specific history/maturity checks belong to the reducer.
    /// This checked debit retains a consumed record even for zero-value rights.
    pub fn pay(&mut self, branch: Id) -> Result<Units> {
        self.transaction(|book| {
            book.collect_inner()?;
            let paged = book.paged_held_enabled();
            let branch = book.branches.get_mut(&branch).ok_or(Reject::State)?;
            if !branch.kind.available() || matches!(branch.kind, BranchKind::Bonded(_)) {
                return Err(Reject::State);
            }
            let paid = branch.assets;
            branch.assets = Units::ZERO;
            branch.shares = Units::ZERO;
            branch.economic_shares = Units::ZERO;
            if paged {
                branch.lag_reward_weight = Units::ZERO;
            }
            branch.kind = if paid == Units::ZERO {
                BranchKind::Terminal
            } else {
                BranchKind::Paid
            };
            Ok(paid)
        })
    }
}
