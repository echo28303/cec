//! Reserve the remaining mandatory S07 monetary bytes before optional work.
//! Bounds come from the existing native horizon, claim budget and 16 MiB state
//! envelope. No new capacity or tunable policy is introduced here.
use super::*;
use monetary::{MonetaryBook, OriginKind};

const ORIGIN_AND_ROOT: usize = 41 + 162;
const GROUP_AND_ONE_ROOT: usize = 60 + 32;
const FUTURE_COMMISSION: usize = ORIGIN_AND_ROOT + GROUP_AND_ONE_ROOT;
const PARENTED_BRANCH: usize = 162 + 32;

fn product(left: usize, right: usize) -> Result<usize> {
    left.checked_mul(right).ok_or(Reject::Bounds)
}

/// Rates come from the immutable authenticated registration population, not
/// the current selected set: a later eligible pool can still earn commission.
fn commission_population(rates: impl Iterator<Item = u32>) -> (usize, usize) {
    let positive = rates.filter(|rate| *rate != 0).count();
    (
        positive,
        positive.min(cec_core::pndr_s28_capacity::DposP3Local::MEMBERS),
    )
}

/// Shared exact-fit/one-over arithmetic; callers cannot hide overflow in a
/// saturating sum or in a separately tested, smaller estimate.
fn bounded_sum(terms: impl IntoIterator<Item = usize>, maximum: usize) -> Result<usize> {
    let total = terms
        .into_iter()
        .try_fold(0_usize, |sum, n| sum.checked_add(n).ok_or(Reject::Bounds))?;
    if total > maximum {
        return Err(Reject::Bounds);
    }
    Ok(total)
}

/// Existing verdict/event envelope, tightened only to the actual possible
/// offender population. The retained conservative 175-byte verdict body and
/// 186-byte selected reference bounds include the attribution-height fields.
pub(super) fn s07_evidence_capacity_bytes(pool_count: usize) -> Result<usize> {
    let offenders = pool_count.min(MAX_EVIDENCE_OFFENDERS);
    let verdict = bounded_sum([8, 175, product(offenders, 48)?], usize::MAX)?;
    bounded_sum(
        [
            8,
            product(MAX_CLAIMS, verdict)?,
            product(pool_count, 186)?,
            // At most one expedited removal per identity; every retained
            // effective set has the existing 32-member native bound.
            product(pool_count.min(32), 8 + 4 + 72 * 32)?,
        ],
        MAX_STATE_BYTES,
    )
}

impl State {
    /// Quote only the resident complex projection and its already selected
    /// descendants. Historical simple origins stay in pages and are never
    /// converted into another lifetime-height or16MiB history allowance.
    fn retained_monetary_reserved_bytes(&self, book: &MonetaryBook) -> Result<usize> {
        self.retained_monetary_quote(book).map(|(_, bytes)| bytes)
    }
    /// Same checked owning quote, with its work plan retained by the candidate
    /// coordinator rather than reconstructed for every individual mutation.
    pub(super) fn retained_monetary_quote(
        &self,
        book: &MonetaryBook,
    ) -> Result<(super::retained_work::WorkPlan, usize)> {
        if !self.config.retained_history() {
            return Err(Reject::Context);
        }
        use super::retained_work::{Charge, Limits, Phase, WorkPlan};
        let limits = Limits::selected();
        // Check counts before traversing any dense collection. These are
        // working-set refusals, not a cap on records retained in PageStore.
        limits.check_dense(
            book.origins.len(),
            book.branches.len(),
            book.reserved_branches,
            book.events.len(),
            0,
        )?;
        let liabilities = book.events.values().try_fold(0usize, |n, e| {
            n.checked_add(e.groups.len()).ok_or(Reject::Bounds)
        })?;
        limits.check_dense(
            book.origins.len(),
            book.branches.len(),
            book.reserved_branches,
            book.events.len(),
            liabilities,
        )?;
        let actual_roots = book.events.values().try_fold(0usize, |n, e| {
            e.groups.values().try_fold(n, |n, l| {
                if l.roots.len() > limits.branches {
                    return Err(Reject::Bounds);
                }
                n.checked_add(l.roots.len()).ok_or(Reject::Bounds)
            })
        })?;
        if actual_roots
            > limits
                .branches
                .checked_mul(limits.events)
                .ok_or(Reject::Bounds)?
        {
            return Err(Reject::Bounds);
        }
        if self.pools.len() > MAX_LIVE_POOLS || self.live.len() > MAX_LIVE_POOLS {
            return Err(Reject::Bounds);
        }
        let pending = self.in_progress.is_some();
        let committed = self
            .height
            .checked_sub(u64::from(pending))
            .ok_or(Reject::Bounds)?;
        let phase = if pending {
            Phase::Unfinished {
                height: self.height,
            }
        } else {
            Phase::Committed
        };
        let selected_end = self.retained_selected_end().ok_or(Reject::Context)?;
        let commission_pools = self
            .live
            .values()
            .filter(|row| row.origin.commission != 0)
            .count();
        let possible = if self.config.live_registry() {
            32
        } else {
            commission_pools.min(self.current.len())
        };
        // Even an empty current Reserve is a latent capture right. Keep all
        // registered possible recipients and original carry slots, rather than
        // inferring that an empty queue/subsidy exhaustion removes them.
        let carries = self.pools.values().try_fold(0u64, |n, p| {
            p.completion_carries
                .iter()
                .try_fold(n, |n, c| n.checked_add(u64::from(*c)).ok_or(Reject::Bounds))
        })?;
        let latent_carry_rows = self
            .pools
            .len()
            .checked_mul(2)
            .and_then(|n| n.checked_sub(book.released_carries.len()))
            .ok_or(Reject::Bounds)?;
        let carries = carries
            .checked_add(latent_carry_rows as u64)
            .ok_or(Reject::Bounds)?;
        // Population COW plus exact Hamilton rank/split upper work is supplied
        // here conservatively. Actual candidate operations debit their one
        // shared Work; this interval quote is not charged as one native step.
        let population = Charge {
            reads: (limits.hamilton_queries as u64)
                .checked_mul(1057)
                .and_then(|n| n.checked_add(102))
                .ok_or(Reject::Bounds)?,
            writes: (limits.weight_classes as u64)
                .checked_mul(136)
                .and_then(|n| n.checked_add(68))
                .ok_or(Reject::Bounds)?,
            new_bytes: (limits.weight_classes as u64)
                .checked_mul(4 * 1024 * 1024)
                .and_then(|n| n.checked_add(2 * 1024 * 1024))
                .ok_or(Reject::Bounds)?,
            rows: 1,
        };
        let mut plan = WorkPlan::new(
            committed,
            phase,
            selected_end,
            possible as u64,
            commission_pools as u64,
            carries,
            book.reserved_branches as u64,
            population,
            limits,
        )?;
        plan.provision_paged_completion(book.paged_completion_origins(), population)?;
        plan.provision_candidate_interval()?;
        plan.bind_dense(
            book.origins.len(),
            book.branches.len(),
            book.reserved_branches,
            book.events.len(),
            liabilities,
        )?;
        let assessed = book.events.len();
        let unassessed = self
            .pools
            .len()
            .checked_sub(assessed)
            .ok_or(Reject::State)?;
        // Existing projected origins can still be attributed to unassessed
        // validators. Parent/child branch reservations retain every possible
        // scope root, including Move residual/destination branches.
        let groups = book
            .origins
            .len()
            .checked_mul(unassessed)
            .and_then(|n| n.checked_mul(60))
            .ok_or(Reject::Bounds)?;
        let roots = book
            .branches
            .len()
            .checked_add(book.reserved_branches)
            .and_then(|n| n.checked_mul(unassessed))
            .and_then(|n| n.checked_mul(32))
            .ok_or(Reject::Bounds)?;
        let branches = book
            .reserved_branches
            .checked_mul(PARENTED_BRANCH)
            .ok_or(Reject::Bounds)?;
        let future = bounded_sum([4, groups, roots, branches], usize::MAX)?;
        // This returns resident bytes, not the growing PageStore/DB/WAL bill.
        let bytes = plan.resident_bytes(book.encoded_len()?, 0, future)?;
        Ok((plan, bytes))
    }
    /// Current encoded book plus every already-promised future record. The
    /// returned amount includes the outer u32 byte-string prefix. Every count
    /// prefix for carries and partitioned pools is already in encoded_len().
    pub(super) fn monetary_reserved_bytes(&self, book: &MonetaryBook) -> Result<usize> {
        if self.config.retained_history() {
            return self.retained_monetary_reserved_bytes(book);
        }
        if !self.config.pr01_h() {
            return Err(Reject::Authorization);
        }
        let actual = book.encoded_len()?;
        let assessed: BTreeSet<_> = book.events.values().map(|e| e.validator).collect();
        if assessed.iter().any(|pool| !self.pools.contains_key(pool))
            || book
                .penalty_outflows
                .keys()
                .any(|pool| !self.pools.contains_key(pool))
            || book
                .partitioned_pools
                .iter()
                .any(|pool| !self.pools.contains_key(pool))
            || book
                .released_carries
                .keys()
                .any(|(pool, role)| !self.pools.contains_key(pool) || !matches!(role, 1 | 2))
        {
            return Err(Reject::State);
        }
        let unassessed = self
            .pools
            .len()
            .checked_sub(assessed.len())
            .ok_or(Reject::Bounds)?;

        // Each retained node could be a historical snapshot root. New children
        // remain covered by an assessed ancestor without enlarging its roots,
        // but a not-yet-selected event may refer to any later canonical cut.
        // This includes the PR01-H source bridge: its physical destination and
        // residual roots keep the original noncommission origin, and this
        // reservation covers that origin at EVERY unassessed validator even
        // when no current branch remains in the source pool. Reconstructed
        // historical cuts are not a second serialized snapshot map.
        let mut nodes: BTreeMap<Id, usize> = BTreeMap::new();
        let mut original_pools = BTreeMap::new();
        for branch in book.branches.values() {
            let count = nodes.entry(branch.origin).or_default();
            *count = count.checked_add(1).ok_or(Reject::Bounds)?;
            if branch.parent.is_none() {
                original_pools.insert(branch.origin, branch.pool);
            }
        }
        let mut future_groups = 0_usize;
        for (id, origin) in &book.origins {
            let reserve = match origin.kind {
                OriginKind::Commission => {
                    // Self-bond commission cannot move to another validator.
                    // At a cut it has at most one active branch; older held
                    // siblings are not newly participating snapshot roots.
                    let pool = original_pools.get(id).ok_or(Reject::State)?;
                    if !self.pools.contains_key(pool) {
                        return Err(Reject::State);
                    }
                    if assessed.contains(pool) {
                        0
                    } else {
                        GROUP_AND_ONE_ROOT
                    }
                }
                OriginKind::Genesis | OriginKind::Funding => {
                    let roots = product(*nodes.get(id).ok_or(Reject::State)?, 32)?;
                    product(unassessed, bounded_sum([60, roots], usize::MAX)?)?
                }
            };
            future_groups = future_groups.checked_add(reserve).ok_or(Reject::Bounds)?;
        }

        // The current native row is inserted before rewards. Include its full
        // remaining commission obligation while the block is unfinished; an
        // in-progress proposal without a native row is already in future_rows.
        let pending_current = usize::from(
            self.history_record(self.height)?
                .is_some_and(|block| self.in_progress.is_some() || block.allocations.is_empty()),
        );
        let future_rows = (self.lifetime_native_height() as usize)
            .checked_sub(usize::try_from(self.history_count()?).map_err(|_| Reject::Bounds)?)
            .and_then(|n| n.checked_add(pending_current))
            .ok_or(Reject::Bounds)?;
        // No current action changes registration commission rates. A zero-rate
        // pool begins with zero Reserve/carry and cannot create either, so no
        // future commission origin or final capture is promised for that pool.
        // Count all positive-rate registrations, including currently ineligible
        // candidates, and only then apply the existing concurrent member bound.
        let (commission_pools, selected_commission) = if self.config.live_registry() {
            // Admission must prepay every possible selected reward recipient,
            // including candidates registered after this reservation.
            (
                self.live
                    .values()
                    .filter(|row| row.origin.commission != 0)
                    .count(),
                32,
            )
        } else {
            commission_population(
                self.genesis
                    .partition()
                    .pools()
                    .iter()
                    .map(|pool| pool.registration.commission),
            )
        };
        let future_commission = product(
            product(future_rows, selected_commission)?,
            FUTURE_COMMISSION,
        )?;

        // An accepted funded entry may not have its effective origin yet. Its
        // initial node and each possible future event are already mandatory.
        let mut pending_entries = 0_usize;
        for entry in self.entries.values() {
            let needs_origin = !book.origins.contains_key(&entry.pending.reservation);
            pending_entries = pending_entries
                .checked_add(usize::from(needs_origin))
                .ok_or(Reject::Bounds)?;
        }
        let entry_bytes = product(
            pending_entries,
            bounded_sum(
                [ORIGIN_AND_ROOT, product(unassessed, GROUP_AND_ONE_ROOT)?],
                usize::MAX,
            )?,
        )?;

        // Reservations may concern any movable origin. Prepay parented node
        // bytes and every still-possible event's extra root, before acceptance.
        // H settlement consumes two reservations into at most two children.
        // Their 194-byte records and per-validator roots merely replace these
        // prepaid terms; adding a separate 124-byte bridge term double-counts
        // the same future group and physical roots. Assessed event groups stay
        // in actual after E and are never retired with the bridge's height.
        let branch_bytes = product(
            book.reserved_branches,
            bounded_sum([PARENTED_BRANCH, product(unassessed, 32)?], usize::MAX)?,
        )?;
        let carries = product(self.pools.len(), 2)?
            .checked_sub(book.released_carries.len())
            .ok_or(Reject::Bounds)?;
        let missing_outflows = self
            .pools
            .len()
            .checked_sub(book.penalty_outflows.len())
            .ok_or(Reject::Bounds)?;
        let missing_partitioned = self
            .pools
            .len()
            .checked_sub(book.partitioned_pools.len())
            .ok_or(Reject::Bounds)?;
        let missing_held_outflows = self
            .pools
            .len()
            .checked_sub(book.held_penalty_outflows.len())
            .ok_or(Reject::Bounds)?;
        // Each branch's eight-byte lag weight is already included in actual
        // and the mandatory origin/branch constants. Only pool markers add a
        // distinct future record; no repeated branch key or secondary map.
        let lag_markers = self
            .pools
            .len()
            .checked_sub(book.lag_reward_pools.len())
            .ok_or(Reject::Bounds)?;
        bounded_sum(
            [
                4,
                actual,
                product(lag_markers, 32)?,
                future_groups,
                future_commission,
                entry_bytes,
                branch_bytes,
                product(unassessed, 101)?,
                product(missing_outflows, 40)?,
                product(missing_held_outflows, 40)?,
                product(carries, 41)?,
                product(missing_partitioned, 32)?,
                // Each commission-capable pool's unconverted Reserve remains
                // an already-owned final capture right, even when it is empty
                // now or that candidate is not currently selected.
                product(commission_pools, FUTURE_COMMISSION)?,
            ],
            MAX_STATE_BYTES,
        )
    }

    pub(super) fn check_monetary_capacity(&self, book: &MonetaryBook) -> Result<()> {
        if self.config.retained_history() {
            // This is the bounded resident complex projection only. The new
            // codec owns the actual complete compact-state/descriptor16MiB
            // check; paged retention and provisioning are separate owners.
            self.retained_monetary_reserved_bytes(book)?;
            return Ok(());
        }
        let base = codec::capacity_bytes_with_max(
            if self.config.live_registry() {
                self.pools.len().max(32)
            } else {
                self.pools.len()
            },
            self.genesis.partition().entitlements().len(),
            if self.config.live_registry() {
                32
            } else if self.config.reserve_withdrawal() {
                cec_core::pndr_s28_capacity::DposP3Local::MEMBERS
            } else {
                self.pools.len().min(32)
            },
            self.config.epoch_blocks(),
            if self.config.live_registry() {
                self.lifetime_native_height() as usize
            } else {
                MAX_BLOCKS
            },
        )?;
        bounded_sum(
            [
                base,
                if self.config.live_registry() {
                    self.live_registry_capacity_bytes()?
                } else {
                    0
                },
                s07_evidence_capacity_bytes(self.pools.len())?,
                self.monetary_reserved_bytes(book)?,
                // Every journalled owner operation appends at least one claim
                // output. Reserve its maximal 167-byte missing-facts record.
                4 + MAX_CLAIMS * 167,
            ],
            MAX_STATE_BYTES,
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s07_bridge_children_and_retained_events_share_reserved_high_water() {
        // RESOURCE DATA: actual authenticated four-pool genesis and serialized
        // monetary records. This does not claim owner-proof move acceptance.
        let mut state = crate::staking::redelegation_fixture();
        state.config.local_profile = s07_profile();
        let mut book = state.initial_monetary_book().unwrap();
        state.monetary = Some(book.clone());
        let initial = state.maximum_encoded_bytes().unwrap();
        assert_eq!(book.origins.len(), 5);
        assert_eq!(book.encoded_len().unwrap(), 1067);
        assert_eq!(initial, 11_012_205);
        assert_eq!(MAX_STATE_BYTES - initial, 5_765_011);

        let (&source, original) = book
            .branches
            .iter()
            .find(|(_, branch)| branch.kind == monetary::BranchKind::Bonded(Role::Delegation))
            .unwrap();
        let original = original.clone();
        let destination = state
            .pool_ids()
            .into_iter()
            .find(|pool| *pool != original.pool)
            .unwrap();
        let residual = [221; 32];
        let moved = [222; 32];
        book.reserve_branches(2).unwrap();
        let high_water = state.monetary_reserved_bytes(&book).unwrap();
        assert_eq!(
            high_water
                - state
                    .monetary_reserved_bytes(state.monetary.as_ref().unwrap())
                    .unwrap(),
            2 * (PARENTED_BRANCH + 4 * 32)
        );
        book.split_branch(
            source,
            residual,
            moved,
            Units::new(original.shares.get() / 2).unwrap(),
            destination,
            [223; 32],
            monetary::BranchKind::Bonded(Role::Delegation),
            true,
        )
        .unwrap();
        // Two physical children replace their prepaid records and future roots
        // exactly, even though one child's pool differs from its origin's pool.
        assert_eq!(state.monetary_reserved_bytes(&book).unwrap(), high_water);
        assert_eq!(
            book.encode(MAX_STATE_BYTES).unwrap().len(),
            book.encoded_len().unwrap()
        );

        let mut source_cut = book.snapshot(original.pool).unwrap();
        source_cut.basis.insert(original.origin, original.assets);
        source_cut
            .scopes
            .insert(original.origin, BTreeSet::from([residual, moved]));
        let destination_cut = book.snapshot(destination).unwrap();
        book.assess_batch(vec![
            monetary::AssessmentInput {
                paged: None,
                order: monetary::EventOrder {
                    finalized_height: 8,
                    identity: [224; 32],
                },
                validator: original.pool,
                reference_height: 6,
                basis: source_cut.basis,
                scopes: source_cut.scopes,
            },
            monetary::AssessmentInput {
                paged: None,
                order: monetary::EventOrder {
                    finalized_height: 8,
                    identity: [225; 32],
                },
                validator: destination,
                reference_height: 6,
                basis: destination_cut.basis,
                scopes: destination_cut.scopes,
            },
        ])
        .unwrap();
        assert!(state.monetary_reserved_bytes(&book).unwrap() <= high_water);
        state.check_monetary_capacity(&book).unwrap();
        assert_eq!(book.events.len(), 2);

        // Exercise the real combined guard with the retained overlapping
        // assessments, rather than testing only a synthetic additive offset.
        let mut lower = 0;
        let mut upper = book.limits.branches - book.branches.len();
        while lower < upper {
            let middle = lower + (upper - lower + 1) / 2;
            book.reserved_branches = middle;
            if state.check_monetary_capacity(&book).is_ok() {
                lower = middle;
            } else {
                upper = middle - 1;
            }
        }
        assert!(lower > 0);
        book.reserved_branches = lower;
        state.check_monetary_capacity(&book).unwrap();
        book.reserved_branches += 1;
        book.validate().unwrap();
        assert_eq!(state.check_monetary_capacity(&book), Err(Reject::Bounds));
    }

    #[test]
    fn s07_immutable_zero_rates_do_not_reserve_impossible_commission_origins() {
        let rates = [0, 100_000, 1_000_000, 0];
        let (population, selected) = commission_population(rates.into_iter());
        assert_eq!((population, selected), (2, 2));
        let rewards = product(product(MAX_BLOCKS, selected).unwrap(), FUTURE_COMMISSION).unwrap();
        let captures = product(population, FUTURE_COMMISSION).unwrap();
        assert_eq!(rewards, 2_416_640);
        assert_eq!(captures, 590);
        let impossible_all_four = (MAX_BLOCKS * 4 + 4) * FUTURE_COMMISSION;
        assert_eq!(impossible_all_four - rewards - captures, 2_417_230);
        let (zero_population, zero_selected) = commission_population([0, 0, 0, 0].into_iter());
        assert_eq!((zero_population, zero_selected), (0, 0));
        let zero_promises = (MAX_BLOCKS * zero_selected + zero_population) * FUTURE_COMMISSION;
        assert_eq!(zero_promises, 0);
        assert_eq!(impossible_all_four - zero_promises, 4_834_460);
        // Eligible candidates can rotate; retain all five final-capture rights
        // even though at most four can accrue in a single native height.
        assert_eq!(commission_population([1, 1, 1, 1, 1].into_iter()), (5, 4));
    }

    #[test]
    fn s07_lag_weights_share_mandatory_commission_lifetime_envelope() {
        let pools = cec_core::pndr_s28_capacity::DposP3Local::MEMBERS;
        let base = codec::capacity_bytes(pools, 8, pools, 5).unwrap();
        let future_origins = MAX_BLOCKS * pools;
        let commission_and_lag = future_origins * FUTURE_COMMISSION;
        let fixed = base + s07_evidence_capacity_bytes(pools).unwrap() + 4 + MAX_CLAIMS * 167;
        assert!(fixed + commission_and_lag < MAX_STATE_BYTES);
        // Each root includes the non-asset weight once, within its record.
        assert_eq!(ORIGIN_AND_ROOT, 41 + 162);
        assert_eq!(FUTURE_COMMISSION, ORIGIN_AND_ROOT + GROUP_AND_ONE_ROOT);
    }

    #[test]
    fn s07_monetary_reserved_byte_exact_fit_one_over_and_overflow() {
        let mandatory = FUTURE_COMMISSION * 4 + PARENTED_BRANCH * 2 + GROUP_AND_ONE_ROOT;
        assert_eq!(
            bounded_sum([MAX_STATE_BYTES - mandatory, mandatory], MAX_STATE_BYTES),
            Ok(MAX_STATE_BYTES)
        );
        assert_eq!(
            bounded_sum([MAX_STATE_BYTES - mandatory, mandatory, 1], MAX_STATE_BYTES),
            Err(Reject::Bounds)
        );
        assert_eq!(
            bounded_sum([usize::MAX, 1], usize::MAX),
            Err(Reject::Bounds)
        );
        assert_eq!(product(usize::MAX, 2), Err(Reject::Bounds));
        assert_eq!(FUTURE_COMMISSION, 295);
    }
}
