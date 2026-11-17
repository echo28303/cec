//! COMPONENT checks through authenticated genesis, real State funding/reducer,
//! and exact retained-page queries. No native signing or owner proof is claimed.
use super::*;
use std::time::Instant;
static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn state() -> (std::path::PathBuf, State, Trust) {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    let fixture = FIXTURE.get_or_init(|| {
        build_fixture_schedule(
            100_000,
            false,
            4,
            false,
            1,
            gp::Schedule {
                origin_height: 0,
                interval_blocks: 1,
            },
        )
    });
    let config = Config {
        local_profile: cec_core::pndr_dpos_b10_a1_binding::profile(),
        trust_seconds: TRUST_SECONDS,
        evidence_seconds: EVIDENCE_SECONDS,
        unbonding_seconds: UNBONDING_SECONDS,
        ..fixture.state.config
    };
    let directory = std::env::temp_dir().join(format!(
        "cec-history-receipt-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let context = State::retained_page_context(&fixture.state.genesis, config);
    let state = State::initialize_retained(
        &fixture.state.genesis,
        &fixture.trust,
        config,
        &directory,
        context,
    )
    .unwrap();
    (directory, state, fixture.trust.clone())
}
fn append(state: &mut State, height: u64) {
    state
        .begin_finalized(height, 12 * height, 0, [height as u8; 32], [99; 32], &[])
        .unwrap();
    state.finish_finalized(4_000_000_000_000, 0).unwrap();
}
fn complete(
    mut preparation: HistoricalPreparation<'_>,
    budget: usize,
) -> (CheckedHistoricalRead, usize) {
    let mut steps = 1;
    while !preparation.step(budget).unwrap() {
        steps += 1;
    }
    (preparation.finish().unwrap(), steps)
}
#[test]
fn retained_history_receipt_exact_scope_refusals_and_short_long_work() {
    let (directory, mut state, trust) = state();
    for height in 1..=4 {
        append(&mut state, height);
    }
    let pool = state
        .pool_ids()
        .into_iter()
        .find(|p| state.account(*p).unwrap().commission.minted != Units::ZERO)
        .unwrap();
    let expected_short = state.clone().commission_credit_through(pool, 4).unwrap();
    let bytes_before = state.encode().unwrap();
    let hash_before = state.state_hash().unwrap();
    let started = Instant::now();
    let (short, short_steps) = complete(
        state
            .prepare_commission_history(pool, CommissionKind::Shares, 4, false)
            .unwrap(),
        1,
    );
    let short_us = started.elapsed().as_micros();
    state.require_history_receipts(true);
    assert!(state.commission_credit_through(pool, 4).is_err());
    state.accept_history_receipt(short).unwrap();
    assert!(state.commission_credit_through(pool, 4).unwrap() == expected_short);
    assert!(state.commission_credit_through(pool, 3).is_err());
    state.require_history_receipts(false);
    assert_eq!(state.encode().unwrap(), bytes_before);
    assert_eq!(state.state_hash().unwrap(), hash_before);
    let (_, incomplete_steps) = complete(
        state
            .prepare_commission_history(pool, CommissionKind::Shares, 4, false)
            .unwrap(),
        HISTORY_WORK_ROWS,
    );
    assert_eq!(incomplete_steps, 1); // Completed immutable-prefix work is reused.
    assert!(
        state
            .prepare_commission_history(pool, CommissionKind::Shares, 3, false)
            .unwrap()
            .finish()
            .is_err()
    );
    let mut bad_budget = state
        .prepare_commission_history(pool, CommissionKind::Shares, 4, false)
        .unwrap();
    assert_eq!(bad_budget.step(0), Err(Reject::Bounds));
    assert_eq!(bad_budget.step(HISTORY_WORK_ROWS + 1), Err(Reject::Bounds));
    drop(bad_budget);
    let (stale, _) = complete(
        state
            .prepare_commission_history(pool, CommissionKind::Shares, 4, false)
            .unwrap(),
        HISTORY_WORK_ROWS,
    );
    append(&mut state, 5);
    assert_eq!(state.accept_history_receipt(stale), Err(Reject::Context));
    state.require_history_receipts(true);
    assert_eq!(
        state.commission_credit_through(pool, 4).unwrap().identity,
        expected_short.identity
    );
    assert!(state.commission_credit_through(pool, 5).is_err());
    state.require_history_receipts(false);
    for height in 6..=16 {
        append(&mut state, height);
    }
    let expected_long = state.clone().commission_credit_through(pool, 16).unwrap();
    let started = Instant::now();
    let (long, long_steps) = complete(
        state
            .prepare_commission_history(pool, CommissionKind::Shares, 16, false)
            .unwrap(),
        1,
    );
    let long_us = started.elapsed().as_micros();
    assert!(long_steps > short_steps);
    state.accept_history_receipt(long).unwrap();
    state.require_history_receipts(true);
    assert!(state.commission_credit_through(pool, 16).unwrap() == expected_long);
    state.require_history_receipts(false);
    let encoded = state.encode().unwrap();
    let (different_reader, _) = complete(
        state
            .prepare_commission_history(pool, CommissionKind::Shares, 16, false)
            .unwrap(),
        HISTORY_WORK_ROWS,
    );
    let mut decoded = State::decode_retained(
        &state.genesis,
        &trust,
        state.config,
        &encoded,
        &directory,
        State::retained_page_context(&state.genesis, state.config),
    )
    .unwrap();
    assert_eq!(
        decoded.accept_history_receipt(different_reader),
        Err(Reject::Context)
    );
    decoded.require_history_receipts(true);
    assert!(decoded.commission_credit_through(pool, 16).is_err());
    println!(
        "exact-history COMPONENT DATA: short_rows=4 short_steps={short_steps} short_us={short_us} long_rows=16 long_steps={long_steps} long_us={long_us}; total historical work grows; step ceiling={HISTORY_WORK_ROWS}"
    );
    drop(decoded);
    drop(state);
    std::fs::remove_dir_all(directory).unwrap();
}
#[test]
fn retained_reserve_receipt_preserves_exact_identity_and_query_lineage() {
    let (directory, mut state, _) = state();
    for height in 1..=4 {
        append(&mut state, height);
    }
    let pool = state.pool_ids()[0];
    let expected = state.clone().reserve_origin(pool, 0, 4).unwrap();
    let (receipt, steps) = complete(state.prepare_reserve_history(pool, 0, 4).unwrap(), 1);
    assert!(steps > 4);
    state.accept_history_receipt(receipt).unwrap();
    state.require_history_receipts(true);
    assert_eq!(state.reserve_origin(pool, 0, 4).unwrap(), expected);
    assert!(state.reserve_origin(pool, 1, 4).is_err());
    assert!(state.reserve_origin(pool, 0, 3).is_err());
    state.require_history_receipts(false);
    let (crossed, _) = complete(
        state.prepare_reserve_history(pool, 0, 4).unwrap(),
        HISTORY_WORK_ROWS,
    );
    let mut wrong = state.clone();
    wrong.binding[0] ^= 1;
    assert_eq!(wrong.accept_history_receipt(crossed), Err(Reject::Context));
    let (changed, _) = complete(
        state.prepare_reserve_history(pool, 0, 4).unwrap(),
        HISTORY_WORK_ROWS,
    );
    let mut row = state.blocks[&4].clone();
    row.block[0] ^= 1;
    state.blocks.insert(4, row);
    assert!(state.accept_history_receipt(changed).is_err());
    drop(wrong);
    drop(state);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn divergent_appends_reject_other_fork_receipt_and_reuse_common_prefix() {
    let (directory, mut common, _) = state();
    for height in 1..=4 {
        append(&mut common, height);
    }
    let pool = common
        .pool_ids()
        .into_iter()
        .find(|pool| common.account(*pool).unwrap().commission.minted != Units::ZERO)
        .unwrap();
    let (receipt, _) = complete(
        common
            .prepare_commission_history(pool, CommissionKind::Shares, 4, false)
            .unwrap(),
        HISTORY_WORK_ROWS,
    );
    common.accept_history_receipt(receipt).unwrap();
    let shared = common
        .clone()
        .commission_credit_through(pool, 4)
        .unwrap()
        .identity;
    let mut fork_a = common.clone();
    let mut fork_b = common.clone();
    append(&mut fork_a, 5);
    fork_b
        .begin_finalized(5, 60, 0, [205; 32], [99; 32], &[])
        .unwrap();
    fork_b.finish_finalized(4_000_000_000_000, 0).unwrap();
    assert_ne!(
        fork_a.retained_history_root(),
        fork_b.retained_history_root()
    );
    for fork in [&mut fork_a, &mut fork_b] {
        fork.require_history_receipts(true);
        assert_eq!(
            fork.commission_credit_through(pool, 4).unwrap().identity,
            shared
        );
        let (_, steps) = complete(
            fork.prepare_commission_history(pool, CommissionKind::Shares, 4, false)
                .unwrap(),
            1,
        );
        assert_eq!(steps, 1);
        fork.require_history_receipts(false);
    }
    let (a_receipt, _) = complete(
        fork_a
            .prepare_commission_history(pool, CommissionKind::Shares, 5, false)
            .unwrap(),
        HISTORY_WORK_ROWS,
    );
    assert_eq!(
        fork_b.accept_history_receipt(a_receipt),
        Err(Reject::Context)
    );
    fork_b.require_history_receipts(true);
    assert!(fork_b.commission_credit_through(pool, 5).is_err());
    drop(common);
    drop(fork_a);
    drop(fork_b);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn pending_registered_cutoff_survives_proven_append_without_crossing_forks() {
    use crate::history_work::{Executor, Poll};
    use std::{sync::mpsc, time::Duration};
    let (directory, mut common, _) = state();
    for height in 1..=4 {
        append(&mut common, height);
    }
    let pool = common
        .pool_ids()
        .into_iter()
        .find(|pool| common.account(*pool).unwrap().commission.minted != Units::ZERO)
        .unwrap();
    let expected = common
        .clone()
        .commission_credit_through(pool, 4)
        .unwrap()
        .identity;
    let (selected, snapshot) = mpsc::sync_channel(1);
    let executor = Executor::new(1).unwrap();
    let mut pending = executor
        .start(move || {
            common.register_pending_history_work().unwrap();
            // Same deep-copy boundary used by the locked owning writer snapshot.
            selected.send(common.clone()).unwrap();
            complete(
                common
                    .prepare_commission_history(pool, CommissionKind::Shares, 4, false)
                    .unwrap(),
                1,
            )
            .0
        })
        .unwrap();
    let selected = snapshot.recv_timeout(Duration::from_secs(3)).unwrap();
    let mut fork_a = selected.clone();
    let mut fork_b = selected.clone();
    let mut expired = selected.clone();
    append(&mut fork_a, 5);
    append(&mut expired, 5);
    fork_b
        .begin_finalized(5, 60, 0, [205; 32], [99; 32], &[])
        .unwrap();
    fork_b.finish_finalized(4_000_000_000_000, 0).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let receipt = loop {
        match pending.poll() {
            Poll::Ready(receipt) => break receipt,
            Poll::Pending => {
                assert!(Instant::now() < deadline);
                pending.wait_for_progress(Duration::from_millis(10));
            }
            _ => panic!("registered exact work failed"),
        }
    };
    // Both append transitions prove the SAME H4 bytes, regardless of H5.
    for fork in [&mut fork_a, &mut fork_b] {
        fork.accept_history_receipt(receipt.clone()).unwrap();
        fork.require_history_receipts(true);
        assert_eq!(
            fork.commission_credit_through(pool, 4).unwrap().identity,
            expected
        );
        assert!(fork.commission_credit_through(pool, 5).is_err());
        fork.require_history_receipts(false);
    }
    let (a_only, _) = complete(
        fork_a
            .prepare_commission_history(pool, CommissionKind::Shares, 5, false)
            .unwrap(),
        HISTORY_WORK_ROWS,
    );
    assert_eq!(fork_b.accept_history_receipt(a_only), Err(Reject::Context));
    drop(pending);
    assert_eq!(
        expired.accept_history_receipt(receipt),
        Err(Reject::Context),
        "retired local task cannot renew its registration"
    );
    drop(selected);
    drop(expired);
    drop(fork_a);
    drop(fork_b);
    std::fs::remove_dir_all(directory).unwrap();
}
