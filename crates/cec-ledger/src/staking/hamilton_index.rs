//! Exact Hamilton projection from authenticated economic-weight buckets.
//!
//! Origin IDs remain in their owning paged sets. This planner does not read or
//! materialize all origins, change rounding, or confer authority on decoded
//! counts. The caller owns root/context authentication, origin/role uniqueness,
//! fresh authorization, durable mutation and the per-block work allocation.
//!
//! Canonical genesis starts each bonded branch at assets == economic_shares.
//! Rewards at T>=S preserve assets>=economic_shares, including nested branch
//! apportionment. A positive bonded penalty rebases the touched pool before
//! collection returns; partial bonded splits rebase before partitioning, and
//! canonical funded issuance costs at least its economic units. Departures
//! remove nonnegative surplus; lag reward rebases after collection. These owning
//! transitions establish T>=S for canonical QN01. It is not a serialized trusted
//! flag: generic component books with T<S retain their existing evaluator.
use super::*;

#[derive(Clone, Copy, Debug)]
pub(super) struct Bucket {
    pub weight: Units,
    pub self_count: u64,
    pub delegation_count: u64,
}
#[derive(Clone, Copy)]
pub(super) struct WorkBudget {
    pub max_buckets: usize,
    pub max_count_queries: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Winners {
    None,
    All,
    /// Inclusive global origin-ID cutoff within the cutoff remainder class.
    ThroughId(Id),
}
#[derive(Clone, Debug)]
pub(super) struct BucketPlan {
    pub old_weight: Units,
    pub floor: Units,
    pub winners: Winners,
    pub self_count: u64,
    pub delegation_count: u64,
    pub self_winners: u64,
    pub delegation_winners: u64,
}
#[derive(Clone, Debug)]
pub(super) struct Plan {
    pub denominator: Units,
    pub total: Units,
    /// Same index order as the input buckets.
    pub buckets: Vec<BucketPlan>,
    pub self_assets: Units,
    pub delegation_assets: Units,
    pub count_queries: usize,
}

impl Plan {
    /// For T>=S the occupied images of DISTINCT old weights cannot collide.
    /// If floor(Tw2/S)-floor(Tw1/S)>=2, even a lost bonus leaves strict order.
    /// The only remaining adjacent case has q=1 and no fractional floor carry;
    /// the larger weight has strictly larger remainder. If the smaller gets a
    /// bonus, every larger-weight origin gets one too. T=S has no bonuses.
    /// Therefore rebase needs ID-set splits/rekeys, never interleaved set union.
    pub(super) fn ensure_injective_rebase(&self) -> Result<()> {
        if self.total < self.denominator {
            return Err(Reject::Bounds);
        }
        let mut occupied = Vec::with_capacity(self.buckets.len());
        for bucket in &self.buckets {
            let count = bucket
                .self_count
                .checked_add(bucket.delegation_count)
                .ok_or(Reject::Bounds)?;
            if count == 0 {
                continue;
            }
            let winners = bucket
                .self_winners
                .checked_add(bucket.delegation_winners)
                .ok_or(Reject::Bounds)?;
            if winners > count {
                return Err(Reject::State);
            }
            let low = bucket
                .floor
                .checked_add(Units::new(u64::from(winners == count))?)?;
            let high = bucket
                .floor
                .checked_add(Units::new(u64::from(winners != 0))?)?;
            occupied.push((bucket.old_weight, low, high));
        }
        occupied.sort_by_key(|row| row.0);
        if occupied
            .windows(2)
            .any(|pair| pair[0].0 == pair[1].0 || pair[0].2 >= pair[1].1)
        {
            return Err(Reject::State);
        }
        Ok(())
    }
}

/// The callback is a READ-ONLY count in a root-bound origin-ID set, inclusive
/// of `id`. It must count the requested role in the supplied bucket exactly.
/// Work refusal produces no plan and authorizes no partial monetary mutation.
pub(super) fn plan(
    total: Units,
    buckets: &[Bucket],
    budget: WorkBudget,
    mut count_leq: impl FnMut(usize, Role, Id) -> Result<u64>,
) -> Result<Plan> {
    if buckets.len() > budget.max_buckets {
        return Err(Reject::Bounds);
    }
    let mut weights = BTreeSet::new();
    let mut denominator = 0u128;
    let mut counts = Vec::with_capacity(buckets.len());
    for bucket in buckets {
        if !weights.insert(bucket.weight) {
            return Err(Reject::Conflict);
        }
        let count = bucket
            .self_count
            .checked_add(bucket.delegation_count)
            .ok_or(Reject::Bounds)?;
        denominator = denominator
            .checked_add(u128::from(bucket.weight.get()) * u128::from(count))
            .ok_or(Reject::Bounds)?;
        counts.push(count);
    }
    let denominator = Units::new(denominator)?;
    if denominator == Units::ZERO && total != Units::ZERO {
        return Err(Reject::Bounds);
    }
    let mut result = Plan {
        denominator,
        total,
        buckets: Vec::with_capacity(buckets.len()),
        self_assets: Units::ZERO,
        delegation_assets: Units::ZERO,
        count_queries: 0,
    };
    let mut assigned = 0u128;
    let mut order = Vec::with_capacity(buckets.len());
    for (index, bucket) in buckets.iter().enumerate() {
        let product = u128::from(total.get()) * u128::from(bucket.weight.get());
        let (floor, remainder) = if denominator == Units::ZERO {
            (0, 0)
        } else {
            (
                product / u128::from(denominator.get()),
                product % u128::from(denominator.get()),
            )
        };
        assigned = assigned
            .checked_add(floor * u128::from(counts[index]))
            .ok_or(Reject::Bounds)?;
        result.self_assets = result
            .self_assets
            .checked_add(Units::new(floor * u128::from(bucket.self_count))?)?;
        result.delegation_assets = result
            .delegation_assets
            .checked_add(Units::new(floor * u128::from(bucket.delegation_count))?)?;
        result.buckets.push(BucketPlan {
            old_weight: bucket.weight,
            floor: Units::new(floor)?,
            winners: Winners::None,
            self_count: bucket.self_count,
            delegation_count: bucket.delegation_count,
            self_winners: 0,
            delegation_winners: 0,
        });
        order.push((remainder, index));
    }
    let mut remaining = u128::from(total.get())
        .checked_sub(assigned)
        .ok_or(Reject::State)?;
    order.sort_by(|left, right| right.0.cmp(&left.0));
    let mut start = 0;
    while remaining != 0 && start < order.len() {
        let mut end = start + 1;
        while end < order.len() && order[end].0 == order[start].0 {
            end += 1;
        }
        let class_count = order[start..end]
            .iter()
            .try_fold(0u128, |sum, (_, index)| {
                sum.checked_add(u128::from(counts[*index]))
                    .ok_or(Reject::Bounds)
            })?;
        if remaining >= class_count {
            for (_, index) in &order[start..end] {
                let bucket = &mut result.buckets[*index];
                bucket.winners = Winners::All;
                bucket.self_winners = bucket.self_count;
                bucket.delegation_winners = bucket.delegation_count;
            }
            remaining -= class_count;
        } else {
            let class = &order[start..end];
            let mut selected = [0u8; 32];
            let mut last_probe = [0u8; 32];
            let mut last_counts = Vec::with_capacity(2 * class.len());
            // At most 256 binary prefix decisions over fixed 256-bit IDs.
            for bit in 0..256 {
                let byte = bit / 8;
                let mask = 1u8 << (7 - bit % 8);
                let mut probe = selected;
                probe[byte] |= mask - 1;
                probe[byte + 1..].fill(255);
                let observed = probe_class(
                    class,
                    buckets,
                    probe,
                    budget,
                    &mut result.count_queries,
                    &mut count_leq,
                    &mut last_counts,
                )?;
                if observed < remaining {
                    selected[byte] |= mask;
                }
                last_probe = probe;
            }
            if last_probe != selected {
                probe_class(
                    class,
                    buckets,
                    selected,
                    budget,
                    &mut result.count_queries,
                    &mut count_leq,
                    &mut last_counts,
                )?;
            }
            let observed = last_counts.iter().try_fold(0u128, |sum, (_, _, count)| {
                sum.checked_add(u128::from(*count)).ok_or(Reject::Bounds)
            })?;
            // Unique origin identities make each rank jump exactly one.
            if observed != remaining {
                return Err(Reject::State);
            }
            for (_, index) in class {
                result.buckets[*index].winners = Winners::ThroughId(selected);
            }
            for (index, role, count) in last_counts {
                let bucket = &mut result.buckets[index];
                match role {
                    Role::SelfBond => bucket.self_winners = count,
                    Role::Delegation => bucket.delegation_winners = count,
                }
            }
            remaining = 0;
        }
        start = end;
    }
    if remaining != 0 {
        return Err(Reject::State);
    }
    for bucket in &result.buckets {
        result.self_assets = result
            .self_assets
            .checked_add(Units::new(bucket.self_winners)?)?;
        result.delegation_assets = result
            .delegation_assets
            .checked_add(Units::new(bucket.delegation_winners)?)?;
    }
    if result.self_assets.checked_add(result.delegation_assets)? != total {
        return Err(Reject::State);
    }
    Ok(result)
}
fn probe_class(
    class: &[(u128, usize)],
    buckets: &[Bucket],
    id: Id,
    budget: WorkBudget,
    queries: &mut usize,
    count_leq: &mut impl FnMut(usize, Role, Id) -> Result<u64>,
    counts: &mut Vec<(usize, Role, u64)>,
) -> Result<u128> {
    counts.clear();
    let mut total = 0u128;
    for (_, index) in class {
        for (role, maximum) in [
            (Role::SelfBond, buckets[*index].self_count),
            (Role::Delegation, buckets[*index].delegation_count),
        ] {
            if maximum == 0 {
                continue;
            }
            if *queries >= budget.max_count_queries {
                return Err(Reject::Bounds);
            }
            *queries = queries.checked_add(1).ok_or(Reject::Bounds)?;
            let count = count_leq(*index, role, id)?;
            if count > maximum {
                return Err(Reject::State);
            }
            total = total.checked_add(u128::from(count)).ok_or(Reject::Bounds)?;
            counts.push((*index, role, count));
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::super::monetary;
    use super::*;
    fn u(value: u64) -> Units {
        Units::new(value).unwrap()
    }
    fn id(value: u64) -> Id {
        let mut id = [0; 32];
        id[24..].copy_from_slice(&value.to_be_bytes());
        id
    }
    fn budget() -> WorkBudget {
        WorkBudget {
            max_buckets: 64,
            max_count_queries: 64 * 2 * 257,
        }
    }
    fn compare(total: u64, origins: &[(u64, u64, Role)]) -> Plan {
        let mut grouped: BTreeMap<u64, Vec<(Id, Role)>> = BTreeMap::new();
        let mut weights = BTreeMap::new();
        let mut roles = BTreeMap::new();
        for (identity, weight, role) in origins {
            grouped
                .entry(*weight)
                .or_default()
                .push((id(*identity), *role));
            assert!(weights.insert(id(*identity), u(*weight)).is_none());
            roles.insert(id(*identity), *role);
        }
        let sets = grouped.values().cloned().collect::<Vec<_>>();
        let buckets = grouped
            .iter()
            .map(|(weight, rows)| Bucket {
                weight: u(*weight),
                self_count: rows
                    .iter()
                    .filter(|(_, role)| *role == Role::SelfBond)
                    .count() as u64,
                delegation_count: rows
                    .iter()
                    .filter(|(_, role)| *role == Role::Delegation)
                    .count() as u64,
            })
            .collect::<Vec<_>>();
        let expected = monetary::apportion(u(total), &weights).unwrap();
        let actual = plan(u(total), &buckets, budget(), |index, role, through| {
            Ok(sets[index]
                .iter()
                .filter(|(identity, actual)| *actual == role && *identity <= through)
                .count() as u64)
        })
        .unwrap();
        let mut self_assets = Units::ZERO;
        let mut delegation_assets = Units::ZERO;
        for (identity, assets) in &expected {
            match roles[identity] {
                Role::SelfBond => self_assets = self_assets.checked_add(*assets).unwrap(),
                Role::Delegation => {
                    delegation_assets = delegation_assets.checked_add(*assets).unwrap()
                }
            }
        }
        assert_eq!(
            (actual.self_assets, actual.delegation_assets),
            (self_assets, delegation_assets)
        );
        for (index, rows) in sets.iter().enumerate() {
            let selected = &actual.buckets[index];
            for (identity, _) in rows {
                let bonus = match selected.winners {
                    Winners::None => false,
                    Winners::All => true,
                    Winners::ThroughId(through) => *identity <= through,
                };
                assert_eq!(
                    expected[identity],
                    selected.floor.checked_add(u(u64::from(bonus))).unwrap()
                );
            }
        }
        if actual.total >= actual.denominator {
            actual.ensure_injective_rebase().unwrap();
        } else {
            assert_eq!(actual.ensure_injective_rebase(), Err(Reject::Bounds));
        }
        actual
    }
    #[test]
    fn exact_histogram_matches_actual_origin_apportionment_and_rebase() {
        for seed in 0..24u64 {
            let mut random = seed + 1;
            let mut origins = Vec::new();
            for row in 0..16u64 {
                random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
                origins.push((
                    row * 17 + seed + 1,
                    (random >> 32) % 9,
                    if random & 1 == 0 {
                        Role::SelfBond
                    } else {
                        Role::Delegation
                    },
                ));
            }
            for total in [0, 1, 7, 31, 64, 127, 255] {
                compare(total, &origins);
            }
        }
    }
    #[test]
    fn global_remainder_ties_cross_weight_buckets_in_origin_id_order() {
        // T=6,S=12 gives weights1 and3 equal positive remainder. Distinct
        // bucket order must not take precedence over the global origin ID.
        let origins = [
            (7, 1, Role::SelfBond),
            (1, 3, Role::Delegation),
            (5, 3, Role::SelfBond),
            (2, 5, Role::Delegation),
        ];
        let actual = compare(6, &origins);
        assert!(
            actual
                .buckets
                .iter()
                .any(|b| matches!(b.winners, Winners::ThroughId(_)))
        );
        compare(18, &origins).ensure_injective_rebase().unwrap();
    }
    #[test]
    fn exact_histogram_preserves_four_origin_role_counterexample() {
        let left = compare(
            9,
            &[
                (1, 1, Role::SelfBond),
                (2, 3, Role::SelfBond),
                (3, 2, Role::Delegation),
                (4, 2, Role::Delegation),
            ],
        );
        let right = compare(
            9,
            &[
                (1, 2, Role::SelfBond),
                (2, 2, Role::SelfBond),
                (3, 1, Role::Delegation),
                (4, 3, Role::Delegation),
            ],
        );
        assert_eq!((left.self_assets, right.self_assets), (u(5), u(4)));
    }
    #[test]
    fn exact_histogram_large_counts_do_not_expand_origins() {
        let count = 1u64 << 40;
        let bucket = Bucket {
            weight: u(1),
            self_count: count,
            delegation_count: count,
        };
        let actual = plan(u(2 * count + 1), &[bucket], budget(), |_, role, through| {
            let marker = match role {
                Role::SelfBond => 1,
                Role::Delegation => 2,
            };
            let mut first = [0u8; 32];
            first[0] = marker;
            let mut last = first;
            last[24..].copy_from_slice(&(count - 1).to_be_bytes());
            Ok(if through < first {
                0
            } else if through >= last {
                count
            } else {
                u64::from_be_bytes(through[24..].try_into().unwrap()) + 1
            })
        })
        .unwrap();
        assert_eq!(
            (actual.self_assets, actual.delegation_assets),
            (u(count + 1), u(count))
        );
        assert!(actual.count_queries <= 514);
        actual.ensure_injective_rebase().unwrap();
    }
    #[test]
    fn exact_histogram_work_and_arithmetic_refusals_produce_no_plan() {
        let buckets = [Bucket {
            weight: u(1),
            self_count: 1,
            delegation_count: 1,
        }];
        let mut calls = 0;
        let error = plan(
            u(3),
            &buckets,
            WorkBudget {
                max_buckets: 1,
                max_count_queries: 3,
            },
            |_, _, _| {
                calls += 1;
                Ok(0)
            },
        )
        .unwrap_err();
        assert_eq!(error, Reject::Bounds);
        assert_eq!(calls, 3);
        assert!(
            plan(
                u(1),
                &buckets,
                WorkBudget {
                    max_buckets: 0,
                    max_count_queries: 0
                },
                |_, _, _| panic!("no queries")
            )
            .is_err()
        );
        assert!(
            plan(
                u(1),
                &[Bucket {
                    weight: u(0),
                    self_count: 1,
                    delegation_count: 0
                }],
                budget(),
                |_, _, _| panic!("no queries")
            )
            .is_err()
        );
        assert!(
            plan(
                u(0),
                &[Bucket {
                    weight: u(1),
                    self_count: u64::MAX,
                    delegation_count: 1
                }],
                budget(),
                |_, _, _| panic!("no queries")
            )
            .is_err()
        );
        assert!(
            plan(u(1), &[buckets[0], buckets[0]], budget(), |_, _, _| panic!(
                "no queries"
            ))
            .is_err()
        );
    }
}
