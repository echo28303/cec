//! Reserve the remaining mandatory S07 monetary bytes before optional work.
//! Bounds come from the existing native horizon, claim budget and 16 MiB state
//! envelope. No new capacity or tunable policy is introduced here.
use super::*;
use monetary::{MonetaryBook, OriginKind};

const ORIGIN_AND_ROOT: usize = 41 + 154;
const GROUP_AND_ONE_ROOT: usize = 60 + 32;
const FUTURE_COMMISSION: usize = ORIGIN_AND_ROOT + GROUP_AND_ONE_ROOT;
const PARENTED_BRANCH: usize = 154 + 32;

fn product(left: usize, right: usize) -> Result<usize> {
    left.checked_mul(right).ok_or(Reject::Bounds)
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
        [8, product(MAX_CLAIMS, verdict)?, product(pool_count, 186)?],
        MAX_STATE_BYTES,
    )
}

impl State {
    /// Current encoded book plus every already-promised future record. The
    /// returned amount includes the outer u32 byte-string prefix. Every count
    /// prefix for carries and partitioned pools is already in encoded_len().
    pub(super) fn monetary_reserved_bytes(&self, book: &MonetaryBook) -> Result<usize> {
        if self.config.local_profile != s07_profile() {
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
            self.blocks
                .get(&self.height)
                .is_some_and(|block| self.in_progress.is_some() || block.allocations.is_empty()),
        );
        let future_rows = MAX_BLOCKS
            .checked_sub(self.blocks.len())
            .and_then(|n| n.checked_add(pending_current))
            .ok_or(Reject::Bounds)?;
        let selected = cec_core::pndr_s28_capacity::DposP3Local::MEMBERS.min(self.pools.len());
        let future_commission = product(product(future_rows, selected)?, FUTURE_COMMISSION)?;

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
        bounded_sum(
            [
                4,
                actual,
                future_groups,
                future_commission,
                entry_bytes,
                branch_bytes,
                product(unassessed, 101)?,
                product(missing_outflows, 40)?,
                product(missing_held_outflows, 40)?,
                product(carries, 41)?,
                product(missing_partitioned, 32)?,
                // Each pool's unconverted reserve remains an already-owned
                // final capture right even if all current commissions converted.
                product(self.pools.len(), FUTURE_COMMISSION)?,
            ],
            MAX_STATE_BYTES,
        )
    }

    pub(super) fn check_monetary_capacity(&self, book: &MonetaryBook) -> Result<()> {
        let base = codec::capacity_bytes(
            self.pools.len(),
            self.genesis.partition().entitlements().len(),
            if self.config.reserve_withdrawal() {
                cec_core::pndr_s28_capacity::DposP3Local::MEMBERS
            } else {
                self.pools.len().min(32)
            },
            self.config.epoch_blocks(),
        )?;
        bounded_sum(
            [
                base,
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
        assert_eq!(FUTURE_COMMISSION, 287);
    }
}
