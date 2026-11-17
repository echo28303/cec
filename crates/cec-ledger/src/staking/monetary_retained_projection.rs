//! Resource-bounded ACTIVE projection of the exact V2 monetary records.
//! Removing a zero terminal row from this map never removes its authenticated
//! branch, origin, debit, ancestry or event liability from retained history.
use super::*;

fn terminal(branch: &Branch) -> bool {
    matches!(branch.kind, BranchKind::Paid | BranchKind::Terminal)
        && branch.assets == Units::ZERO
        && branch.shares == Units::ZERO
        && branch.economic_shares == Units::ZERO
        && branch.lag_reward_weight == Units::ZERO
}

/// Called only after sync_retained has published the exact changed base rows.
/// All reads use the SAME owning candidate Work; no per-origin reset.
pub(super) fn retire(book: &mut MonetaryBook) -> Result<bool> {
    if !book.paged_held_enabled() {
        return Ok(false);
    }
    let retained = book.retained.as_ref().ok_or(Reject::Context)?;
    let mut remove = Vec::new();
    for (id, branch) in &book.branches {
        if !terminal(branch) {
            continue;
        }
        book.candidate_work.1 = book.candidate_work.1.checked_sub(1).ok_or(Reject::Bounds)?;
        let record = retained
            .projection_branch(*id, &mut book.candidate_work.0)?
            .ok_or(Reject::State)?;
        if record.branch != *branch {
            return Err(Reject::State);
        }
        remove.push(*id);
    }
    let mut changed = !remove.is_empty();
    for id in remove {
        book.branches.remove(&id);
    }
    let mut origins = Vec::new();
    for (id, origin) in &book.origins {
        if book.branches.values().any(|branch| branch.origin == *id) {
            continue;
        }
        // An origin can also have paged live Held/Bonded descendants. The
        // authenticated active index, not just the resident map, owns this test.
        if retained.projection_active(*id, &mut book.candidate_work.0)? {
            continue;
        }
        book.candidate_work.1 = book.candidate_work.1.checked_sub(1).ok_or(Reject::Bounds)?;
        if retained
            .projection_origin(*id, &mut book.candidate_work.0)?
            .as_ref()
            != Some(origin)
        {
            return Err(Reject::State);
        }
        origins.push(*id);
    }
    changed |= !origins.is_empty();
    for id in origins {
        book.origins.remove(&id);
    }
    Ok(changed)
}

pub(super) fn origin(book: &MonetaryBook, id: Id, work: &mut Work) -> Result<Option<Origin>> {
    if let Some(origin) = book.origins.get(&id) {
        return Ok(Some(origin.clone()));
    }
    match &book.retained {
        Some(retained) if retained.paged_enabled() => retained.projection_origin(id, work),
        _ => Ok(None),
    }
}

pub(super) fn branch(book: &MonetaryBook, id: Id, work: &mut Work) -> Result<Option<Branch>> {
    if let Some(branch) = book.branches.get(&id) {
        return Ok(Some(branch.clone()));
    }
    match &book.retained {
        Some(retained) if retained.paged_enabled() => retained
            .projection_branch(id, work)
            .map(|row| row.map(|row| row.branch)),
        _ => Ok(None),
    }
}

/// All available descendants remain in their existing dense or paged current
/// populations. Historical ancestors are exact point reads through <=64 jumps.
pub(super) fn descendant(
    branches: &BTreeMap<Id, Branch>,
    retained: Option<&RetainedBook>,
    origin: Id,
    current: Id,
    roots: &BTreeSet<Id>,
    work: &mut Work,
) -> Result<bool> {
    match retained {
        Some(retained) if retained.paged_enabled() => {
            retained.projection_descendant(origin, current, roots, work)
        }
        _ => Ok(super::descendant(branches, current, roots)),
    }
}

pub(super) fn check_branch(
    book: &MonetaryBook,
    id: Id,
    branch: &Branch,
    work: &mut Work,
) -> Result<()> {
    let retained = book
        .retained
        .as_ref()
        .filter(|retained| retained.paged_enabled())
        .ok_or(Reject::Context)?;
    retained.projection_check_lineage(id, branch, work)
}

/// A retired identifier is still used. The absence of a resident row cannot
/// grant a second funding, replace an old branch or revive a paid right.
pub(super) fn fresh_origin(book: &MonetaryBook, id: Id, work: &mut Work) -> Result<()> {
    if origin(book, id, work)?.is_some() {
        return Err(Reject::Conflict);
    }
    Ok(())
}
pub(super) fn fresh_branch(book: &MonetaryBook, id: Id, work: &mut Work) -> Result<()> {
    if branch(book, id, work)?.is_some() {
        return Err(Reject::Conflict);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::staking::monetary_population::Limits as PopulationLimits;
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn id(n: u64) -> Id {
        let mut id = [0; 32];
        id[24..].copy_from_slice(&n.to_be_bytes());
        id
    }
    fn u(n: u64) -> Units {
        Units::new(n).unwrap()
    }
    fn context() -> crate::page_store::Context {
        crate::page_store::Context {
            network: id(900),
            config: id(901),
            genesis: id(902),
            profile: cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile(),
        }
    }
    fn empty() -> (PathBuf, MonetaryBook) {
        let directory = std::env::temp_dir().join(format!(
            "cec-money-active-projection-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let selected = retained_work::Limits::selected();
        let mut book = MonetaryBook::new(Limits {
            pools: crate::staking::MAX_LIVE_POOLS,
            origins: selected.complex_origins,
            branches: selected.branches,
            events: selected.events,
            liabilities: selected.liabilities,
        });
        let retained = RetainedBook::open(
            &directory,
            id(903),
            context(),
            id(904),
            PopulationLimits {
                max_buckets: selected.weight_classes,
                max_count_queries: selected.hamilton_queries,
            },
        )
        .unwrap();
        book.enable_retained(retained).unwrap();
        (directory, book)
    }
    fn funding(origin: Id, amount: u64, kind: BranchKind) -> Branch {
        Branch {
            parent: None,
            origin,
            pool: id(90),
            domain: origin,
            kind,
            shares: u(amount),
            economic_shares: if matches!(kind, BranchKind::Bonded(_)) {
                u(amount)
            } else {
                Units::ZERO
            },
            lag_reward_weight: Units::ZERO,
            assets: u(amount),
        }
    }
    fn reopen(directory: &std::path::Path, book: &MonetaryBook) -> MonetaryBook {
        let raw = book.encode(super::super::super::MAX_STATE_BYTES).unwrap();
        let decoded = MonetaryBook::decode_retained(
            &raw,
            book.limits,
            directory,
            id(903),
            context(),
            id(904),
        )
        .unwrap();
        assert_eq!(
            decoded
                .encode(super::super::super::MAX_STATE_BYTES)
                .unwrap(),
            raw
        );
        decoded
    }

    #[test]
    fn sequential_funding65_paid_history_recycles_active_slots_and_refuses_revival() {
        let (directory, mut book) = empty();
        book.add_origin(
            id(500),
            Origin {
                kind: OriginKind::Funding,
                accepted_height: 1,
            },
            id(500),
            funding(id(500), 40, BranchKind::Bonded(Role::Delegation)),
        )
        .unwrap();
        let old = book.snapshot(id(90)).unwrap();
        book.relocate(id(500), id(90), id(500), BranchKind::Held, u(40))
            .unwrap();
        assert_eq!(book.pay(id(500)).unwrap(), u(40));
        assert!(book.origins.is_empty());
        assert!(book.branches.is_empty());
        book.begin_retained_candidate();
        assert_eq!(
            book.assess_batch(vec![AssessmentInput {
                order: EventOrder {
                    finalized_height: 2,
                    identity: id(501)
                },
                validator: id(502),
                reference_height: 1,
                basis: old.basis,
                scopes: old.scopes,
                paged: old.paged,
            }])
            .unwrap(),
            Units::ZERO
        );
        let event = book.events.clone();
        assert_eq!(
            event.values().next().unwrap().groups[&id(500)]
                .shortfall()
                .unwrap(),
            u(2)
        );
        let original = funding(id(1), 7, BranchKind::Pending);
        let mut peak = 0;
        for n in 1..=65 {
            // Separate genuine candidate intervals; add+pay share ONE budget.
            book.begin_retained_candidate();
            book.add_origin(
                id(n),
                Origin {
                    kind: OriginKind::Funding,
                    accepted_height: n + 2,
                },
                id(n),
                funding(id(n), 7, BranchKind::Pending),
            )
            .unwrap();
            peak = peak.max(book.origins.len());
            assert_eq!(book.pay(id(n)).unwrap(), u(7));
            assert!(book.origins.is_empty());
            assert!(book.branches.is_empty());
            assert_eq!(book.stock().unwrap(), Units::ZERO);
            assert_eq!(
                book.events, event,
                "old unpaid debt cannot borrow from a later origin"
            );
        }
        assert_eq!(peak, 1);
        let mut work = retained_work::Limits::selected().candidate;
        assert!(origin(&book, id(1), &mut work).unwrap().is_some());
        let paid = branch(&book, id(1), &mut work).unwrap().unwrap();
        assert!(paid.kind == BranchKind::Paid);
        assert_eq!(paid.assets, Units::ZERO);
        assert_eq!(book.retained_branch(id(1)).unwrap(), Some(paid));
        let before = book.encode(super::super::super::MAX_STATE_BYTES).unwrap();
        assert_eq!(
            book.add_origin(
                id(1),
                Origin {
                    kind: OriginKind::Funding,
                    accepted_height: 3
                },
                id(1),
                original
            ),
            Err(Reject::Conflict)
        );
        assert_eq!(book.pay(id(1)), Err(Reject::State));
        assert_eq!(
            book.encode(super::super::super::MAX_STATE_BYTES).unwrap(),
            before
        );
        let decoded = reopen(&directory, &book);
        assert!(origin(&decoded, id(65), &mut work).unwrap().is_some());
        assert_eq!(decoded.events, event);
        drop(decoded);
        drop(book);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn terminal_ancestors257_recycle_preserving_late_debt_antichain_and_rounding() {
        let (directory, mut book) = empty();
        book.add_origin(
            id(1),
            Origin {
                kind: OriginKind::Funding,
                accepted_height: 1,
            },
            id(1),
            funding(id(1), 1000, BranchKind::Bonded(Role::Delegation)),
        )
        .unwrap();
        let snapshot = book.snapshot(id(90)).unwrap();
        let mut source = id(1);
        for n in 0..129 {
            book.begin_retained_candidate();
            let child = id(100 + 2 * n);
            let residual = id(101 + 2 * n);
            assert_eq!(
                book.split_branch(
                    source,
                    residual,
                    child,
                    u(1),
                    id(90),
                    child,
                    BranchKind::Held,
                    false
                )
                .unwrap(),
                u(1)
            );
            assert_eq!(book.pay(child).unwrap(), u(1));
            assert_eq!(book.branches.len(), 1);
            assert_eq!(book.origins.len(), 1);
            source = residual;
        }
        book.begin_retained_candidate();
        // Arbitrary historical ancestor root (not just the origin root) and
        // a sibling paid root exercise exact forest membership/refusal.
        let mut work = retained_work::Limits::selected().candidate;
        assert!(
            descendant(
                &book.branches,
                book.retained.as_ref(),
                id(1),
                source,
                &BTreeSet::from([id(101)]),
                &mut work
            )
            .unwrap()
        );
        assert!(
            !descendant(
                &book.branches,
                book.retained.as_ref(),
                id(1),
                source,
                &BTreeSet::from([id(100)]),
                &mut work
            )
            .unwrap()
        );
        assert_eq!(
            book.assess_batch(vec![AssessmentInput {
                order: EventOrder {
                    finalized_height: 200,
                    identity: id(500)
                },
                validator: id(501),
                reference_height: 1,
                basis: snapshot.basis,
                scopes: snapshot.scopes,
                paged: snapshot.paged
            }])
            .unwrap(),
            u(50)
        );
        assert_eq!(book.treasury, u(50));
        assert_eq!(book.branches[&source].assets, u(821));
        assert_eq!(book.stock().unwrap(), u(871));
        let decoded = reopen(&directory, &book);
        assert_eq!(decoded.events, book.events);
        assert_eq!(decoded.branches, book.branches);
        drop(decoded);
        drop(book);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
