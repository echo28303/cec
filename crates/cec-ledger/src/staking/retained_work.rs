//! Finite provisioning/work intervals for retained history. Nothing here caps
//! total history, renews an original, grants global admission, reserves physical
//! space exclusively, or changes economic clocks/fees.
use super::{monetary_population::Work, *};
const MIB: u64 = 1024 * 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    Committed,
    Unfinished { height: u64 },
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Charge {
    pub reads: u64,
    pub writes: u64,
    pub new_bytes: u64,
    pub rows: u64,
}
impl Charge {
    pub(super) fn checked_add(self, other: Self) -> Result<Self> {
        Ok(Self {
            reads: self.reads.checked_add(other.reads).ok_or(Reject::Bounds)?,
            writes: self
                .writes
                .checked_add(other.writes)
                .ok_or(Reject::Bounds)?,
            new_bytes: self
                .new_bytes
                .checked_add(other.new_bytes)
                .ok_or(Reject::Bounds)?,
            rows: self.rows.checked_add(other.rows).ok_or(Reject::Bounds)?,
        })
    }
    pub(super) fn checked_mul(self, n: u64) -> Result<Self> {
        Ok(Self {
            reads: self.reads.checked_mul(n).ok_or(Reject::Bounds)?,
            writes: self.writes.checked_mul(n).ok_or(Reject::Bounds)?,
            new_bytes: self.new_bytes.checked_mul(n).ok_or(Reject::Bounds)?,
            rows: self.rows.checked_mul(n).ok_or(Reject::Bounds)?,
        })
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Limits {
    pub candidate: Work,
    pub candidate_rows: u64,
    pub complex_origins: usize,
    pub branches: usize,
    pub events: usize,
    pub liabilities: usize,
    pub resident_bytes: usize,
    pub weight_classes: usize,
    pub hamilton_queries: usize,
}
impl Limits {
    pub(super) fn selected() -> Self {
        use cec_core::pndr_dpos_b10_a1_binding as a1;
        Self {
            candidate: Work {
                reads: a1::MONETARY_READS,
                writes: a1::MONETARY_WRITES,
                new_bytes: a1::MONETARY_NEW_BYTES,
            },
            candidate_rows: (cec_core::pndr_dpos_b10_p6_binding::MAX_CHECKPOINT_TRANSACTIONS
                * cec_core::pndr_dpos_b10_a1_binding::HISTORY_STEP_ROWS)
                as u64,
            complex_origins: a1::MONETARY_COMPLEX_ORIGINS,
            branches: a1::MONETARY_RESIDENT_BRANCHES,
            events: MAX_LIVE_POOLS,
            liabilities: 64 * MAX_LIVE_POOLS,
            resident_bytes: MAX_STATE_BYTES,
            weight_classes: a1::MONETARY_WEIGHT_CLASSES,
            hamilton_queries: a1::MONETARY_COUNT_QUERIES,
        }
    }
    pub(super) fn check_dense(
        &self,
        origins: usize,
        branches: usize,
        reserved: usize,
        events: usize,
        liabilities: usize,
    ) -> Result<()> {
        if origins > self.complex_origins
            || branches.checked_add(reserved).ok_or(Reject::Bounds)? > self.branches
            || events > self.events
            || liabilities > self.liabilities
        {
            return Err(Reject::Bounds);
        }
        Ok(())
    }
}
// Base allowances from the original, unindexed Records layout: one origin
// plus active root branch =5 COW changes and3 lookups. These are conservative
// duty estimates, not V2 publication counts. The component-wise candidate
// interval floor below also covers V2 ancestry, debit and evidence indexes.
pub(super) const RECORD_ORIGIN: Charge = Charge {
    reads: 612,
    writes: 340,
    new_bytes: 10 * MIB,
    rows: 2,
};
pub(super) const RECORD_BRANCH: Charge = Charge {
    reads: 476,
    writes: 272,
    new_bytes: 8 * MIB,
    rows: 1,
};
// One additional sparse commission-history point publication per positive
// minted origin. Includes the record and worst-case COW path/alias work.
pub(super) const MINT_INDEX_ROW: Charge = Charge {
    reads: 136,
    writes: 68,
    new_bytes: 2 * MIB,
    rows: 1,
};
// Original whole-origin completion allowance: Held publication, membership
// removal, Paid publication and manifest phases. V2 partial/lineage work shares
// the full candidate interval floor; this base estimate never enlarges or
// resets the existing per-candidate execution budget.
pub(super) const PAGED_COMPLETION_ORIGIN: Charge = Charge {
    reads: 12_000,
    writes: 1_020,
    new_bytes: 30 * MIB,
    rows: 4,
};
// One authenticated history append, current manifest/root and summary update.
// These are finite upper allowances, never claims of actual retained bytes.
const HISTORY_ROW: Charge = Charge {
    reads: 408,
    writes: 272,
    new_bytes: 8 * MIB,
    rows: 4,
};
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct WorkPlan {
    pub committed_cut: u64,
    pub phase: Phase,
    pub selected_end: u64,
    pub remaining_native_rows: u64,
    pub automatic_origins: u64,
    pub latent_captures: u64,
    pub carry_branches: u64,
    pub completion_branches: u64,
    pub resident_branches: u64,
    pub provisioned: Charge,
    pub limits: Limits,
    pub remaining: Work,
    pub remaining_rows: u64,
}
impl WorkPlan {
    /// All counts are authenticated owning summaries, not an explicit queue or
    /// a subsidy-derived bound. `possible_selected_positive` includes fee-only
    /// rewards and currently unselected registered candidates; zero captures
    /// and original carry branches remain charged separately.
    pub(super) fn new(
        committed_cut: u64,
        phase: Phase,
        selected_end: u64,
        possible_selected_positive: u64,
        latent_captures: u64,
        carry_branches: u64,
        completion_branches: u64,
        population_per_origin: Charge,
        limits: Limits,
    ) -> Result<Self> {
        let unfinished = match phase {
            Phase::Committed => None,
            Phase::Unfinished { height } => Some(height),
        };
        if selected_end % cec_core::pndr_dpos_b10_a1_binding::SEGMENT_BLOCKS != 0
            || possible_selected_positive > 32
            || unfinished.is_some_and(|height| {
                committed_cut.checked_add(1) != Some(height) || height > selected_end
            })
        {
            return Err(Reject::Context);
        }
        let rows = selected_end
            .checked_sub(committed_cut)
            .ok_or(Reject::Bounds)?;
        let automatic_origins = rows
            .checked_mul(possible_selected_positive)
            .ok_or(Reject::Bounds)?;
        let starts = automatic_origins
            .checked_add(latent_captures)
            .ok_or(Reject::Bounds)?;
        let descendants = carry_branches
            .checked_add(completion_branches)
            .ok_or(Reject::Bounds)?;
        let provisioned = RECORD_ORIGIN
            .checked_add(population_per_origin)?
            .checked_mul(starts)?
            .checked_add(RECORD_BRANCH.checked_mul(descendants)?)?
            .checked_add(HISTORY_ROW.checked_mul(rows)?)?
            .checked_add(MINT_INDEX_ROW.checked_mul(automatic_origins)?)?;
        Ok(Self {
            committed_cut,
            phase,
            selected_end,
            remaining_native_rows: rows,
            automatic_origins,
            latent_captures,
            carry_branches,
            completion_branches,
            resident_branches: 0,
            provisioned,
            limits,
            remaining: limits.candidate,
            remaining_rows: limits.candidate_rows,
        })
    }
    pub(super) fn provision_paged_completion(
        &mut self,
        origins: u64,
        population: Charge,
    ) -> Result<()> {
        self.provisioned = self.provisioned.checked_add(
            PAGED_COMPLETION_ORIGIN
                .checked_add(population)?
                .checked_mul(origins)?,
        )?;
        Ok(())
    }
    /// Every accepted monetary fold shares these exact candidate counters,
    /// including debit/lineage/evidence publications. This is a logical
    /// interval floor; physical amplification and abandoned speculative
    /// publications are separately provisioned by their owning stores.
    pub(super) fn provision_candidate_interval(&mut self) -> Result<()> {
        let envelope = Charge {
            reads: self.limits.candidate.reads,
            writes: self.limits.candidate.writes,
            new_bytes: self.limits.candidate.new_bytes,
            rows: self.limits.candidate_rows,
        }
        .checked_mul(self.remaining_native_rows)?;
        self.provisioned = Charge {
            reads: self.provisioned.reads.max(envelope.reads),
            writes: self.provisioned.writes.max(envelope.writes),
            new_bytes: self.provisioned.new_bytes.max(envelope.new_bytes),
            rows: self.provisioned.rows.max(envelope.rows),
        };
        Ok(())
    }
    /// Bind current bounded resident counts before reserving more descendants.
    /// This checks original reservations in addition to occupied branches.
    pub(super) fn bind_dense(
        &mut self,
        origins: usize,
        branches: usize,
        reserved: usize,
        events: usize,
        liabilities: usize,
    ) -> Result<()> {
        self.limits
            .check_dense(origins, branches, reserved, events, liabilities)?;
        if reserved as u64 != self.completion_branches {
            return Err(Reject::Context);
        }
        self.resident_branches = branches as u64;
        Ok(())
    }
    pub(super) fn charge(&mut self, used: Charge) -> Result<()> {
        let next = Work {
            reads: self
                .remaining
                .reads
                .checked_sub(used.reads)
                .ok_or(Reject::Bounds)?,
            writes: self
                .remaining
                .writes
                .checked_sub(used.writes)
                .ok_or(Reject::Bounds)?,
            new_bytes: self
                .remaining
                .new_bytes
                .checked_sub(used.new_bytes)
                .ok_or(Reject::Bounds)?,
        };
        let rows = self
            .remaining_rows
            .checked_sub(used.rows)
            .ok_or(Reject::Bounds)?;
        self.remaining = next;
        self.remaining_rows = rows;
        Ok(())
    }
    /// Reserve every selected descendant before the admission which promises
    /// it. The caller consumes/releases this original reservation exactly once;
    /// segment selection or a lost reply must never mint a fresh reservation.
    pub(super) fn reserve_completion(
        &mut self,
        branches: u64,
        population_per_branch: Charge,
    ) -> Result<()> {
        let next = self
            .completion_branches
            .checked_add(branches)
            .ok_or(Reject::Bounds)?;
        if self
            .resident_branches
            .checked_add(next)
            .ok_or(Reject::Bounds)?
            > self.limits.branches as u64
        {
            return Err(Reject::Bounds);
        }
        let provisioned = self.provisioned.checked_add(
            RECORD_BRANCH
                .checked_add(population_per_branch)?
                .checked_mul(branches)?,
        )?;
        self.completion_branches = next;
        self.provisioned = provisioned;
        Ok(())
    }
    pub(super) fn resident_bytes(
        &self,
        actual_dense: usize,
        descriptor_bytes: usize,
        reserved_branch_bytes: usize,
    ) -> Result<usize> {
        actual_dense
            .checked_add(descriptor_bytes)
            .and_then(|n| n.checked_add(reserved_branch_bytes))
            .filter(|n| *n <= self.limits.resident_bytes)
            .ok_or(Reject::Bounds)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn plan(cut: u64, phase: Phase, end: u64) -> WorkPlan {
        WorkPlan::new(
            cut,
            phase,
            end,
            32,
            4,
            2,
            3,
            Charge::default(),
            Limits::selected(),
        )
        .unwrap()
    }
    #[test]
    fn phases_price_current_reward_once_and_repeat_without_terminal_height() {
        let b = cec_core::pndr_dpos_b10_a1_binding::SEGMENT_BLOCKS;
        assert_eq!(plan(b - 1, Phase::Committed, b).remaining_native_rows, 1);
        assert_eq!(
            plan(b - 1, Phase::Unfinished { height: b }, b).automatic_origins,
            32
        );
        assert_eq!(plan(b, Phase::Committed, b).automatic_origins, 0);
        assert_eq!(plan(b, Phase::Committed, 2 * b).automatic_origins, 32 * b);
        let large = b.checked_mul(4096).unwrap();
        assert_eq!(
            plan(large, Phase::Committed, large + b).automatic_origins,
            32 * b
        );
        // Zero commission/queue counts do not remove existing Genesis,
        // Target, Entry or debit/evidence work. One shared native-candidate
        // envelope still covers every remaining height, including current H.
        let mut all_families = WorkPlan::new(
            0,
            Phase::Unfinished { height: 1 },
            b,
            0,
            0,
            0,
            0,
            Charge::default(),
            Limits::selected(),
        )
        .unwrap();
        all_families.provision_candidate_interval().unwrap();
        let limits = Limits::selected();
        assert_eq!(
            all_families.provisioned,
            Charge {
                reads: limits.candidate.reads * b,
                writes: limits.candidate.writes * b,
                new_bytes: limits.candidate.new_bytes * b,
                rows: limits.candidate_rows * b,
            }
        );
        let p = plan(b, Phase::Committed, b);
        assert!(p.provisioned.new_bytes > 0);
        assert_eq!(p.latent_captures, 4);
        assert!(matches!(
            WorkPlan::new(
                b - 1,
                Phase::Unfinished { height: b + 1 },
                b,
                1,
                0,
                0,
                0,
                Charge::default(),
                Limits::selected()
            ),
            Err(Reject::Context)
        ));
        assert!(matches!(
            WorkPlan::new(
                b + 1,
                Phase::Committed,
                b,
                1,
                0,
                0,
                0,
                Charge::default(),
                Limits::selected()
            ),
            Err(Reject::Bounds)
        ));
    }
    #[test]
    fn work_and_resident_exact_fit_one_over_preserve_failed_plan() {
        let b = cec_core::pndr_dpos_b10_a1_binding::SEGMENT_BLOCKS;
        let mut p = plan(b - 1, Phase::Committed, b);
        let original = p.clone();
        assert_eq!(
            p.charge(Charge {
                reads: p.remaining.reads + 1,
                ..Charge::default()
            }),
            Err(Reject::Bounds)
        );
        assert_eq!(p, original);
        p.charge(Charge {
            reads: p.remaining.reads,
            writes: p.remaining.writes,
            new_bytes: p.remaining.new_bytes,
            rows: p.remaining_rows,
        })
        .unwrap();
        assert_eq!(
            p.remaining,
            Work {
                reads: 0,
                writes: 0,
                new_bytes: 0
            }
        );
        assert_eq!(
            p.charge(Charge {
                reads: 1,
                ..Charge::default()
            }),
            Err(Reject::Bounds)
        );
        let mut p = original;
        let limit = p.limits.branches as u64;
        p.reserve_completion(limit - p.completion_branches, Charge::default())
            .unwrap();
        let saved = p.clone();
        assert_eq!(
            p.reserve_completion(1, Charge::default()),
            Err(Reject::Bounds)
        );
        assert_eq!(p, saved);
        assert_eq!(
            p.resident_bytes(MAX_STATE_BYTES - 2, 1, 1),
            Ok(MAX_STATE_BYTES)
        );
        assert_eq!(
            p.resident_bytes(MAX_STATE_BYTES - 2, 1, 2),
            Err(Reject::Bounds)
        );
        assert_eq!(p.limits.check_dense(64, 250, 6, 0, 0), Ok(()));
        assert_eq!(p.limits.check_dense(64, 250, 7, 0, 0), Err(Reject::Bounds));
        assert_eq!(RECORD_ORIGIN.checked_mul(u64::MAX), Err(Reject::Bounds));
    }
}
