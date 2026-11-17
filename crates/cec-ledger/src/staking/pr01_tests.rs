//! COMPONENT DATA: fresh matched authenticated genesis plus public reducer seams.
//! Synthetic requests, exclusions and assessment basis do not establish owner
//! proof acceptance, reachable emitted-zero history or native finality.
use super::*;
use cec_nam::dpos::Exposure;
use monetary::{AssessmentInput, BranchKind, EventOrder};
use scheduler::{Request, RequestMode};

fn u(value: impl TryInto<u64>) -> Units {
    Units::new(value).unwrap()
}

fn fixture() -> (State, Metadata, Id) {
    let mut state = crate::staking::pr01_fixture();
    let entitlement = state
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.role == Role::Delegation)
        .unwrap()
        .identity;
    let source = state.initial_metadata(entitlement).unwrap();
    let destination = state
        .current
        .iter()
        .find(|p| p.pool != source.pool)
        .unwrap()
        .pool;
    // One actual reducer block supplies the H observation; no owner operation.
    state
        .begin_finalized(1, 1, 0, [1; 32], [99; 32], &[])
        .unwrap();
    state.finish_finalized(0, 0).unwrap();
    (state, source, destination)
}

fn stage_move(
    state: &mut State,
    source: &Metadata,
    units: Units,
    destination: Id,
    tag: u8,
    split: bool,
) -> Id {
    let id = [tag; 32];
    let mut pending = source.clone();
    pending.class = Class::MoveReserved;
    pending.units = units.into();
    pending.exposures = vec![Exposure::new(source.exposures[0].history, units)];
    pending.reservation = id;
    state.requests.insert(
        id,
        Request {
            mode: RequestMode::Move(redelegation::MoveRecord {
                accepted_operation: 0,
                destination,
                result: None,
            }),
            statement: [tag.wrapping_add(1); 32],
            pending,
            requested_height: 1,
            requested_seconds: 1,
            effective_height: None,
            result: None,
            realized: false,
        },
    );
    state
        .monetary
        .as_mut()
        .unwrap()
        .reserve_branches(2 + 2 * usize::from(split))
        .unwrap();
    id
}

fn stage_exit(state: &mut State, source: &Metadata, units: Units, tag: u8) -> Id {
    let id = [tag; 32];
    let mut pending = source.clone();
    pending.class = Class::Reserved;
    pending.units = units.into();
    pending.exposures = vec![Exposure::new(source.exposures[0].history, units)];
    pending.reservation = id;
    state.requests.insert(
        id,
        Request {
            mode: RequestMode::Fixed,
            statement: [tag.wrapping_add(1); 32],
            pending,
            requested_height: 1,
            requested_seconds: 1,
            effective_height: None,
            result: None,
            realized: false,
        },
    );
    if units < source.units {
        state
            .monetary
            .as_mut()
            .unwrap()
            .reserve_branches(2)
            .unwrap();
    }
    id
}

fn sync(state: &mut State) {
    let mut accounts = state.pools.clone();
    state
        .economic_sync(state.monetary.as_ref().unwrap(), &mut accounts)
        .unwrap();
    state.pools = accounts;
}

/// Exhaust the supplied real branches using synthetic historical basis. This
/// exercises actual collection/capture; it is not evidence-verifier authority.
fn exhaust(book: &mut monetary::MonetaryBook, pool: Id, tag: u8) {
    let snapshot = book.snapshot(pool).unwrap();
    let basis = snapshot
        .basis
        .iter()
        .map(|(origin, assets)| (*origin, u(assets.get() * 20)))
        .collect();
    book.assess_batch_with_lag(
        vec![AssessmentInput {
            paged: None,
            order: EventOrder {
                finalized_height: 1,
                identity: [tag; 32],
            },
            validator: pool,
            reference_height: 1,
            basis,
            scopes: snapshot.scopes,
        }],
        &BTreeSet::from([pool]),
    )
    .unwrap();
    assert_eq!(book.pool_assets(pool, None), Ok(Units::ZERO));
    assert!(book.has_lag_reward_beneficiaries(pool).unwrap());
}

#[test]
fn data_h_conversion_is_actual_conserved_and_vector_finalized() {
    let (mut state, source, destination) = fixture();
    let id = stage_move(
        &mut state,
        &source,
        source.units.units().unwrap(),
        destination,
        20,
        false,
    );
    let before = state.monetary.as_ref().unwrap().clone();
    let candidate = candidate(&state, &state.pools, &state.current, &[], &[id], 1).unwrap();
    let result = &candidate.results[&id];
    let quote = result.quote.as_ref().unwrap();
    assert_eq!(result.settled_height, 1);
    assert_eq!(result.effective_height, 3);
    assert_eq!(result.refusal, None);
    assert_eq!(
        result.vector,
        redelegation::vector_digest(&candidate.powers)
    );
    assert_eq!(candidate.monetary.stock(), before.stock());
    assert_eq!(candidate.monetary.treasury, before.treasury);
    assert_eq!(
        candidate.monetary.pool_assets(source.pool, None).unwrap(),
        before
            .pool_assets(source.pool, None)
            .unwrap()
            .checked_sub(quote.assets)
            .unwrap()
    );
    assert_eq!(
        candidate.monetary.pool_assets(destination, None).unwrap(),
        before
            .pool_assets(destination, None)
            .unwrap()
            .checked_add(quote.cost)
            .unwrap()
    );
    assert!(candidate.scheduled.is_empty());
    assert_eq!(state.monetary.as_ref(), Some(&before));
    let retry = super::candidate(&state, &state.pools, &state.current, &[], &[id], 1).unwrap();
    assert_eq!(retry.results[&id].body_identity(), result.body_identity());
    assert_eq!(retry.monetary, candidate.monetary);
}

#[test]
fn data_zero_and_empty_destination_refuse_without_changing_owned_rights() {
    for zero_source in [true, false] {
        let (mut state, source, destination) = fixture();
        let depleted = if zero_source {
            source.pool
        } else {
            destination
        };
        exhaust(state.monetary.as_mut().unwrap(), depleted, 40);
        sync(&mut state);
        let id = stage_move(
            &mut state,
            &source,
            source.units.units().unwrap(),
            destination,
            21,
            false,
        );
        let mut expected = state.monetary.as_ref().unwrap().clone();
        expected.release_branches(2).unwrap();
        let candidate = candidate(&state, &state.pools, &state.current, &[], &[id], 1).unwrap();
        assert!(candidate.results[&id].quote.is_none());
        assert_eq!(
            candidate.results[&id].refusal,
            Some(if zero_source {
                MoveRefusal::ZeroValue
            } else {
                MoveRefusal::Destination
            })
        );
        assert_eq!(candidate.monetary, expected);
        assert!(candidate.results[&id].source == state.requests[&id].pending);
        assert!(candidate.scheduled.is_empty());
    }
}

#[test]
fn data_later_trial_cannot_remove_last_armed_beneficiary() {
    let (mut state, source, destination) = fixture();
    let original_assets = state
        .monetary
        .as_ref()
        .unwrap()
        .pool_assets(source.pool, None)
        .unwrap();
    let book = state.monetary.as_mut().unwrap();
    exhaust(book, source.pool, 41);
    book.reward(source.pool, original_assets).unwrap();
    // Synthetic old-operator departure and replacement funding. The old Bonded
    // cohort's sole remaining lag beneficiary is the delegation being moved.
    // This uses the real relocate/add-origin operations, without asserting an
    // authenticated history for this specially arranged reducer boundary.
    let operator = book
        .branches
        .iter()
        .find(|(_, b)| b.pool == source.pool && b.kind == BranchKind::Bonded(Role::SelfBond))
        .map(|(id, b)| (*id, b.clone()))
        .unwrap();
    book.relocate(
        operator.0,
        source.pool,
        [210; 32],
        BranchKind::Held,
        operator.1.shares,
    )
    .unwrap();
    book.add_origin(
        [211; 32],
        monetary::Origin {
            kind: monetary::OriginKind::Funding,
            accepted_height: 1,
        },
        [211; 32],
        monetary::Branch {
            parent: None,
            domain: [211; 32],
            origin: [211; 32],
            pool: source.pool,
            kind: BranchKind::Bonded(Role::SelfBond),
            shares: operator.1.assets,
            economic_shares: operator.1.assets,
            lag_reward_weight: Units::ZERO,
            assets: operator.1.assets,
        },
    )
    .unwrap();
    sync(&mut state);
    let half = u(source.units.get() / 2);
    let first = stage_move(&mut state, &source, half, destination, 22, true);
    let second = stage_move(
        &mut state,
        &source,
        source.units.units().unwrap().checked_sub(half).unwrap(),
        destination,
        23,
        false,
    );
    let before_stock = state.monetary.as_ref().unwrap().stock();
    let candidate = candidate(
        &state,
        &state.pools,
        &state.current,
        &[],
        &[first, second],
        1,
    )
    .unwrap();
    assert!(candidate.results[&first].quote.is_some());
    assert_eq!(
        candidate.results[&second].refusal,
        Some(MoveRefusal::Admission)
    );
    assert!(candidate.results[&second].quote.is_none());
    assert!(
        candidate
            .monetary
            .has_lag_reward_beneficiaries(source.pool)
            .unwrap()
    );
    assert_eq!(candidate.monetary.stock(), before_stock);
    assert_eq!(candidate.monetary.reserved_branches, 0);
    assert!(
        candidate
            .monetary
            .branches
            .values()
            .filter(|b| b.pool == destination && b.origin == source.exposures[0].history)
            .all(|b| b.lag_reward_weight == Units::ZERO)
    );
    let reversed = super::candidate(
        &state,
        &state.pools,
        &state.current,
        &[],
        &[second, first],
        1,
    );
    assert!(matches!(reversed, Err(Reject::State)));
}

fn exclude_source_data(state: &mut State, pool: Id) {
    state.serious_events.insert(
        pool,
        SeriousEventReference {
            identity: [50; 32],
            validator: pool,
            evidence: [51; 32],
            category: EvidenceCategory::DuplicateVote,
            reference_height: 1,
            attribution_height: 1,
            historical_consensus: state.pools[&pool].consensus,
            finalized_height: 1,
            finalized_block: [1; 32],
        },
    );
}

#[test]
fn data_exit_preview_covers_new_capture_partial_survivor_and_final_departure() {
    let (mut state, source, destination) = fixture();
    exclude_source_data(&mut state, source.pool);
    let operator_entitlement = state
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == source.pool && e.role == Role::SelfBond)
        .unwrap()
        .identity;
    let operator = state.initial_metadata(operator_entitlement).unwrap();
    let operator_exit = stage_exit(&mut state, &operator, operator.units.units().unwrap(), 24);
    let partial_exit = stage_exit(&mut state, &source, u(source.units.get() - 1), 25);
    let ids = [operator_exit, partial_exit];
    let touched = BTreeSet::from([source.pool, destination]);
    let sources = BTreeSet::from([source.pool]);
    // No armed marker yet: known exits leave a positive real book, and an
    // intervening deduction can capture only the surviving Bonded interest.
    assert!(
        admission(
            &state,
            state.monetary.as_ref().unwrap(),
            &state.pools,
            &sources,
            &touched,
            &state.current,
            &ids,
            1
        )
        .unwrap()
    );
    let mut preview = exit_preview(&state, state.monetary.as_ref().unwrap(), &ids, 1).unwrap();
    assert_eq!(preview.pool_assets(source.pool, None), Ok(u(1)));
    exhaust(&mut preview, source.pool, 42);
    assert!(preview.has_lag_reward_beneficiaries(source.pool).unwrap());
    assert_eq!(
        preview
            .branches
            .values()
            .filter(|b| b.pool == source.pool && matches!(b.kind, BranchKind::Bonded(_)))
            .map(|b| b.lag_reward_weight.get())
            .sum::<u64>(),
        1
    );
    // Already-armed path: a proper partial exit retains ceil(w*(U-v)/U)=1,
    // while the full exit of every other branch cannot supply a beneficiary.
    exhaust(state.monetary.as_mut().unwrap(), source.pool, 43);
    sync(&mut state);
    assert!(
        admission(
            &state,
            state.monetary.as_ref().unwrap(),
            &state.pools,
            &sources,
            &touched,
            &state.current,
            &ids,
            1
        )
        .unwrap()
    );
    let full = state.requests.get_mut(&partial_exit).unwrap();
    full.pending.units = source.units;
    full.pending.exposures = source.exposures.clone();
    assert!(
        !admission(
            &state,
            state.monetary.as_ref().unwrap(),
            &state.pools,
            &sources,
            &touched,
            &state.current,
            &ids,
            1
        )
        .unwrap()
    );
    // The armed-marker requirement also applies without promised source power.
    assert!(
        !admission(
            &state,
            state.monetary.as_ref().unwrap(),
            &state.pools,
            &sources,
            &touched,
            &[],
            &ids,
            1
        )
        .unwrap()
    );
}

#[test]
fn data_future_self_bond_cannot_rescue_h_operator_anchor() {
    let (mut state, source, destination) = fixture();
    let entry_id = [60; 32];
    let pending = state
        .pending_entry_metadata(
            source.pool,
            Role::SelfBond,
            Units::from_atoms(10).unwrap(),
            entry_id,
        )
        .unwrap();
    state.accept_entry(entry_id, [61; 32], pending).unwrap();
    let operator_entitlement = state
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == source.pool && e.role == Role::SelfBond)
        .unwrap()
        .identity;
    let operator = state.initial_metadata(operator_entitlement).unwrap();
    let exit = stage_exit(&mut state, &operator, operator.units.units().unwrap(), 26);
    let movement = stage_move(
        &mut state,
        &source,
        source.units.units().unwrap(),
        destination,
        27,
        false,
    );
    let candidate = candidate(
        &state,
        &state.pools,
        &state.current,
        &[entry_id],
        &[exit, movement],
        1,
    )
    .unwrap();
    assert_eq!(
        candidate.results[&movement].refusal,
        Some(MoveRefusal::Admission)
    );
    assert!(candidate.results[&movement].quote.is_none());
    assert!(candidate.entries.scheduled.is_empty());
    assert_eq!(candidate.entries.refused, vec![entry_id]);
    assert_eq!(candidate.scheduled, vec![exit]);
    assert!(!candidate.powers.iter().any(|p| p.pool == source.pool));
}

#[test]
fn data_guard_refusal_keeps_context_and_resource_errors_distinct() {
    let (mut state, source, destination) = fixture();
    let id = stage_move(
        &mut state,
        &source,
        source.units.units().unwrap(),
        destination,
        28,
        false,
    );
    let mut corrupt = state.clone();
    corrupt.requests.get_mut(&id).unwrap().pending.exposures[0].accounted = u(1);
    assert!(matches!(
        candidate(&corrupt, &corrupt.pools, &corrupt.current, &[], &[id], 1),
        Err(Reject::Context)
    ));
    let mut unreserved = state.clone();
    unreserved
        .monetary
        .as_mut()
        .unwrap()
        .release_branches(2)
        .unwrap();
    let before = unreserved.monetary.clone();
    assert!(matches!(
        candidate(
            &unreserved,
            &unreserved.pools,
            &unreserved.current,
            &[],
            &[id],
            1
        ),
        Err(Reject::Bounds)
    ));
    assert_eq!(unreserved.monetary, before);
    state.evidence.push(ObservedEvidence {
        identity: [70; 32],
        validator: None,
        offense_height: 1,
        offense_seconds: 1,
        offense_nanos: 0,
        finalized_height: 1,
        finalized_seconds: 1,
        finalized_nanos: 0,
        kind: 0,
    });
    let before = state.monetary.as_ref().unwrap().clone();
    let candidate = candidate(&state, &state.pools, &state.current, &[], &[id], 1).unwrap();
    assert_eq!(candidate.results[&id].refusal, Some(MoveRefusal::Evidence));
    assert_eq!(candidate.monetary.stock(), before.stock());
    assert_eq!(candidate.monetary.branches, before.branches);
}

fn funded_active_data(state: &mut State, pool: Id) -> Metadata {
    let id = [72; 32];
    let pending = state
        .pending_entry_metadata(pool, Role::Delegation, Units::from_atoms(10).unwrap(), id)
        .unwrap();
    state.accept_entry(id, [73; 32], pending.clone()).unwrap();
    let mut book = state.monetary.as_ref().unwrap().clone();
    let mut accounts = state.pools.clone();
    let quote = entry::apply_entry(&mut accounts, &pending, Some(&mut book)).unwrap();
    let result = entry::make_result(id, &state.entries[&id], 1, 1, 0, [1; 32], Some(quote));
    state.economic_activate_entry(&mut book, &result).unwrap();
    let active = result.active_metadata().unwrap().unwrap();
    let record = state.entries.get_mut(&id).unwrap();
    record.effective_height = Some(1);
    record.result = Some(result);
    // This fixture supplies an already-materialized Active input. Match the
    // ordinary entry history guard; economic activation alone is insufficient.
    // This marker is reducer DATA, not an owner realization proof.
    record.realized_height = Some(1);
    state.monetary = Some(book);
    sync(state);
    state.check_cohort(&active).unwrap();
    active
}

#[test]
fn data_canonical_source_destination_disjointness_refuses_later_trial() {
    let (mut state, source, destination) = fixture();
    let funded = funded_active_data(&mut state, destination);
    let third = state
        .current
        .iter()
        .find(|p| p.pool != source.pool && p.pool != destination)
        .unwrap()
        .pool;
    let first = stage_move(
        &mut state,
        &source,
        source.units.units().unwrap(),
        destination,
        30,
        false,
    );
    let second = stage_move(
        &mut state,
        &funded,
        funded.units.units().unwrap(),
        third,
        31,
        false,
    );
    let candidate = candidate(
        &state,
        &state.pools,
        &state.current,
        &[],
        &[first, second],
        1,
    )
    .unwrap();
    assert!(candidate.results[&first].quote.is_some());
    assert_eq!(
        candidate.results[&second].refusal,
        Some(MoveRefusal::Disjoint)
    );
    assert_eq!(
        state.economic_assets(&candidate.monetary, &funded),
        Ok(Units::from_atoms(10).unwrap())
    );
}
