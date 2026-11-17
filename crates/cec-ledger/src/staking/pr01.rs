//! PR01-H: one actual post-H move batch, followed by ordinary E projections.
//! The caller commits this candidate only when its final authority is nonempty.
use super::*;
use cec_nam::dpos::Q;
use redelegation::MoveRefusal;
use scheduler::RequestMode;

pub(super) struct Candidate {
    /// Actual H economics. Entry/exit projections below must never replace it.
    pub accounts: BTreeMap<Id, PoolAccount>,
    pub monetary: monetary::MonetaryBook,
    pub results: BTreeMap<Id, MoveResult>,
    pub entries: entry::Projection,
    pub powers: Vec<Power>,
    /// Only ordinary exits are activated at E; move economics already happened.
    pub scheduled: Vec<Id>,
}

/// Check the complete accepted touched set after every trial. Thus a later move
/// cannot erase a beneficiary or operator anchor on which an earlier move relied.
/// Entries are absent from this preview: prospective principal is no H anchor.
fn admission(
    state: &State,
    book: &monetary::MonetaryBook,
    accounts: &BTreeMap<Id, PoolAccount>,
    sources: &BTreeSet<Id>,
    touched: &BTreeSet<Id>,
    promised: &[Power],
    ids: &[Id],
    height: u64,
) -> Result<bool> {
    let preview = exit_preview(state, book, ids, height)?;
    for pool in touched {
        let p = accounts.get(pool).ok_or(Reject::State)?;
        // A tombstoned source has no E power. No other operator exception is
        // available, including one based on a future self-bond deposit.
        if !(sources.contains(pool) && state.excluded_at(*pool, height))
            && u128::from(preview.pool_assets(*pool, Some(Role::SelfBond))?.get())
                < u128::from(p.minimum) * u128::from(Q)
        {
            return Ok(false);
        }
        let beneficiaries = preview.has_lag_reward_beneficiaries(*pool)?;
        if book.lag_reward_pools.contains(pool) && !beneficiaries {
            return Ok(false);
        }
        if sources.contains(pool)
            && promised.iter().any(|p| p.pool == *pool && p.power != 0)
            && (preview.pool_assets(*pool, None)? == Units::ZERO
                || preview.pool_economic_shares(*pool)? == Units::ZERO)
            && !beneficiaries
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn exit_preview(
    state: &State,
    book: &monetary::MonetaryBook,
    ids: &[Id],
    height: u64,
) -> Result<monetary::MonetaryBook> {
    let effective = height.checked_add(2).ok_or(Reject::Bounds)?;
    let mut preview = book.clone();
    for id in ids {
        let request = state.requests.get(id).ok_or(Reject::State)?;
        if matches!(request.mode, RequestMode::Move(_)) {
            continue;
        }
        let context = state.history_record(height)?.ok_or(Reject::Context)?;
        let quote = Pool::new(
            preview.pool_assets(request.pending.pool, None)?,
            preview.pool_economic_shares(request.pending.pool)?,
        )?;
        state.economic_exit(
            &mut preview,
            *id,
            request,
            quote,
            effective,
            context.seconds,
            context.nanos,
            context.block,
        )?;
    }
    Ok(preview)
}

pub(super) fn candidate(
    state: &State,
    accounts: &BTreeMap<Id, PoolAccount>,
    current: &[Power],
    entry_ids: &[Id],
    ids: &[Id],
    height: u64,
) -> Result<Candidate> {
    if !state.config.pr01_h()
        || ids.windows(2).any(|w| w[0] >= w[1])
        || entry_ids.windows(2).any(|w| w[0] >= w[1])
    {
        return Err(Reject::State);
    }
    // The closed P6 proposal clone has no block row. With no owner work to
    // materialize, the same authority projection needs neither a timestamp
    // nor a block identity. All finalized candidates and other profiles still
    // require their retained block context.
    if !state.history_record(height)?.is_some()
        && !(state.config.operational_native()
            && state.in_progress.is_some()
            && state.height == height
            && entry_ids.is_empty()
            && ids.is_empty())
    {
        return Err(Reject::Context);
    }
    let reward_height = height.checked_add(1).ok_or(Reject::Bounds)?;
    // Use chronological schedules supplied by the caller, including replay.
    let promised = state
        .schedules
        .range(..=reward_height)
        .next_back()
        .map_or(current, |(_, scheduled)| scheduled.powers.as_slice());
    let mut book = state.monetary.clone().ok_or(Reject::State)?;
    book.collect()?;
    let mut accounts = accounts.clone();
    state.economic_sync(&book, &mut accounts)?;
    let mut results = BTreeMap::new();
    let mut sources = BTreeSet::new();
    let mut destinations = BTreeSet::new();
    let mut touched = BTreeSet::new();
    for id in ids {
        let request = state.requests.get(id).ok_or(Reject::State)?;
        let RequestMode::Move(movement) = &request.mode else {
            continue;
        };
        let context = state.history_record(height)?.ok_or(Reject::Context)?;
        if request.pending.class != Class::MoveReserved
            || request.pending.role != Role::Delegation
            || request.pending.reservation != *id
            || request.pending.pool == movement.destination
            || request.requested_height > height
            || request.finished()
            || request.effective_height.is_some()
        {
            return Err(Reject::Authorization);
        }
        let destination = accounts.get(&movement.destination).ok_or(Reject::State)?;
        accounts.get(&request.pending.pool).ok_or(Reject::State)?;
        let reason = if !state.claim_evidence_clear(&request.pending, height)? {
            Some(MoveRefusal::Evidence)
        } else if destinations.contains(&request.pending.pool)
            || sources.contains(&movement.destination)
        {
            Some(MoveRefusal::Disjoint)
        } else if !state.config.reserve_withdrawal()
            || !(current.iter().any(|p| p.pool == request.pending.pool)
                || state.excluded_at(request.pending.pool, height))
            || !current.iter().any(|p| p.pool == movement.destination)
            || state.excluded_at(movement.destination, height)
            || state.key_excluded_at(destination.consensus, height)?
        {
            Some(MoveRefusal::Admission)
        } else {
            None
        };
        let mut refusal = reason;
        if refusal.is_none() {
            let mut trial = book.clone();
            let (_, _, result) = state.economic_move(
                &mut trial,
                *id,
                request,
                height,
                context.seconds,
                context.nanos,
                context.block,
            )?;
            if result.quote.is_none() {
                // The economic refusal already released its branch reservation.
                book = trial;
                results.insert(*id, result);
                continue;
            }
            let mut trial_accounts = accounts.clone();
            state.economic_sync(&trial, &mut trial_accounts)?;
            let mut trial_sources = sources.clone();
            trial_sources.insert(request.pending.pool);
            let mut trial_touched = touched.clone();
            trial_touched.extend([request.pending.pool, movement.destination]);
            if admission(
                state,
                &trial,
                &trial_accounts,
                &trial_sources,
                &trial_touched,
                promised,
                ids,
                height,
            )? {
                book = trial;
                accounts = trial_accounts;
                sources = trial_sources;
                touched = trial_touched;
                destinations.insert(movement.destination);
                results.insert(*id, result);
                continue;
            }
            refusal = Some(MoveRefusal::Admission);
        }
        // Refusing a trial cannot retain its extraction, quantization or split.
        // Release only this request's completion reservation on the current book.
        book.release_branches(2)?;
        let mut result = redelegation::make_result(
            *id,
            request,
            height,
            context.seconds,
            context.nanos,
            context.block,
            None,
            state.config,
            state.binding,
        )?;
        result.refusal = refusal;
        results.insert(*id, result);
    }
    state.economic_sync(&book, &mut accounts)?;
    // This is an invariant assertion, not a batch-wide cancellation policy.
    // Every retained trial already checked the same complete touched set.
    if !admission(
        state, &book, &accounts, &sources, &touched, promised, ids, height,
    )? {
        return Err(Reject::State);
    }
    let mut projected_state = state.clone();
    projected_state.monetary = Some(book.clone());
    projected_state.pools = accounts.clone();
    let entries = entry::projection(&projected_state, &accounts, current, entry_ids, ids, height)?;
    let projected = exit_preview(
        &projected_state,
        entries.monetary.as_ref().ok_or(Reject::State)?,
        ids,
        height,
    )?;
    let mut projected_accounts = entries.accounts.clone();
    state.economic_sync(&projected, &mut projected_accounts)?;
    let net_operator = projected_accounts
        .keys()
        .map(|pool| Ok((*pool, projected.pool_assets(*pool, Some(Role::SelfBond))?)))
        .collect::<Result<BTreeMap<_, _>>>()?;
    let mut powers = registry::select_all_with_operator_assets(
        &projected_accounts,
        &current.iter().map(|p| p.pool).collect(),
        &state.live,
        &net_operator,
        state.security_transition_at(height),
    )?;
    state.exclude_tombstones(&mut powers, height)?;
    if !powers.is_empty() || !state.security_transition_at(height) {
        registry::validate(&powers)?;
    }
    let vector = redelegation::vector_digest(&powers);
    for result in results.values_mut() {
        result.vector = vector;
    }
    let scheduled = ids
        .iter()
        .filter(|id| !matches!(state.requests[*id].mode, RequestMode::Move(_)))
        .copied()
        .collect();
    Ok(Candidate {
        accounts,
        monetary: book,
        results,
        entries,
        powers,
        scheduled,
    })
}

#[cfg(test)]
#[path = "pr01_tests.rs"]
mod tests;
