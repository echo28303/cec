//! One fresh A1 financial primary. Ignored unless explicitly selected by the owning controller.
use super::*;
use cec_core::pndr_dpos_b10_a1_binding as a1;
#[path="dpos_b10_a6_enrollment_public_audit.rs"]
mod enrollment_public_audit;
#[path = "dpos_b10_a6_enrollment_resume.rs"]
mod enrollment_resume;
#[path = "dpos_b10_a6_wide_resume.rs"]
mod wide_resume;
#[path = "dpos_b10_a6_admission.rs"]
mod admission_fixture;
#[path = "dpos_b10_a6_application_audit.rs"]
mod application_audit;
#[path = "dpos_b10_a6_cold_audit.rs"]
mod cold_audit;
#[path = "dpos_b10_a6_current_fixture.rs"]
mod current_fixture;
#[path = "dpos_b10_a5_fixture.rs"]
mod descendants_fixture;
#[path = "dpos_b10_a6_enrollment_fixture.rs"]
mod enrollment_fixture;
#[path = "dpos_b10_a6_h17_resume.rs"]
mod h17_resume;
#[path = "dpos_b10_a1_materialized_resume.rs"]
mod materialized_resume;
#[path = "dpos_b10_a4_fixture.rs"]
mod move_fixture;
#[path = "dpos_native_projection_check.rs"]
mod native_projection_check;
#[path = "dpos_b10_a6_owner_resume.rs"]
mod owner_resume;
#[path = "dpos_b10_a3_fixture.rs"]
mod partial_fixture;
#[path = "dpos_b10_a6_quote_audit.rs"]
mod quote_audit;
#[path = "dpos_b10_a2_fixture.rs"]
mod reserve_fixture;
#[path = "dpos_b10_a1_resume.rs"]
mod resume;
#[path = "dpos_b10_a1_tail_resume.rs"]
mod tail_resume;
#[path = "dpos_b10_a6_fixture.rs"]
mod target_fixture;
#[path = "dpos_b10_a6_wide_fixture.rs"]
mod wide_fixture;
pub(super) fn diagnose_reserve() {
    reserve_fixture::diagnose();
}
pub(super) fn completed_partial_owner_payout_reopen() {
    partial_fixture::completed_owner_payout_reopen();
}
pub(super) async fn run_reserve_primary() {
    if reserve_fixture::retained_h26() || reserve_fixture::retained_h22() {
        reserve_fixture::run_retained().await;
        return;
    }
    run_fresh_primary(Primary::Reserve).await;
}

fn seconds(height: u64, age_offset: u64) -> u64 {
    100 + 12 * (height - 1) + age_offset
}

fn preflight(h: &A1History) {
    use cec_core::handover::Capacity;
    let capacity = Capacity::DposB03Local;
    let ledger = h.inner.writers[0].snapshot().unwrap();
    assert_eq!(ledger.height(), 10);
    let optional = 2usize; // Original Transfer and one commission association.
    let originals = 6usize; // Plus Request, Realize, Close, and Redeem.
    let markers = 1usize;
    let cuts = 34 / 5;
    assert!(optional <= a1::PRIMARY_MAX_FRESH_WORK);
    assert!(originals <= a1::PRIMARY_MAX_ORIGINALS && markers <= a1::PRIMARY_MAX_ADMISSION_MARKERS);
    assert!(cuts <= u64::from(capacity.max_transitions()));
    // The existing owner-association padding is preserved at optional admission.
    // Once the exact full exit is requested its four completion facts replace
    // that optional padding; no independent second Active/right is selected.
    let owner_padding = 3 * cec_core::handover::SIGNERS;
    let local_peak = (optional + owner_padding).max(originals + 1); // One retained dust carry.
    let global_peak = optional + owner_padding * cec_core::handover::SIGNERS;
    assert!(local_peak <= capacity.max_local_payments());
    assert!(global_peak <= capacity.max_payments());
    let cert = Certificate::max_size(&ledger.cec_roster_at(11).unwrap()).unwrap();
    let per = cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * cert + 128;
    assert!(local_peak.checked_mul(per).unwrap() <= capacity.max_origin_dependency_bytes());
    assert!(local_peak.checked_mul(per).unwrap() <= capacity.local_dependency_bytes());
    assert!(global_peak.checked_mul(per).unwrap() <= capacity.global_dependency_bytes());
    for writer in &h.inner.writers {
        let status = writer.financial_handover_status().unwrap();
        assert!(status.ready && status.lifetime_known_originals == 0);
        assert!(
            status.remaining_handovers
                >= usize::try_from(cuts).unwrap()
                    - usize::try_from(status.completed_handovers).unwrap()
        );
        assert!(status.reserved_journal_bytes < status.max_journal_bytes);
    }
    retain_json(
        &h.inner.root.join("financial-preflight.json"),
        &json!({"optional_originals":optional,
        "selected_originals":originals,"selected_markers":markers,"private_epoch_cuts":cuts,
        "local_fact_peak":local_peak,"global_fact_peak":global_peak,"per_dependency_bytes":per,
        "local_dependency_peak":local_peak*per,"global_dependency_peak":global_peak*per,
        "scope":"selected trace and owning current admission guards; not all-right lifetime provisioning"}),
    );
}

async fn run_commission_tail(
    h: &mut A1History,
    owner: &mut CurrentWallet,
    pool: [u8; 32],
    deadline: Instant,
) {
    let (commission, _, _) = execute(
        owner,
        h,
        Command::Commission {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            pool: hex::encode(pool),
            through_height: a1::SEGMENT_BLOCKS + 1,
        },
        a1::SEGMENT_BLOCKS + 3,
        0,
    )
    .await;
    run_materialized_commission_tail(h, owner, pool, commission, None, deadline).await;
}

async fn run_materialized_commission_tail(
    h: &mut A1History,
    owner: &mut CurrentWallet,
    pool: [u8; 32],
    commission: cec_nam::dpos::Statement,
    prepared_request: Option<String>,
    deadline: Instant,
) {
    use cec_nam::dpos::{Action, Class};
    // Ordinary historical Shares adoption is Adopt + commission_selection.
    // AdoptCommission is the separate current-height after-reward core action.
    assert_eq!(commission.action, Action::Adopt);
    assert_eq!(commission.commission_selection.unwrap().through_height, 21);
    assert_eq!(commission.outputs.len(), 1);
    let checked = owner.view.staking().unwrap().unwrap();
    let credit = checked
        .commission_credits(pool)
        .unwrap()
        .get(&commission.entitlement)
        .unwrap();
    assert_eq!(credit.kind, cec_ledger::staking::CommissionKind::Shares);
    assert_eq!(credit.identity, commission.entitlement);
    assert_eq!(credit.selection(), commission.commission_selection.unwrap());
    assert_eq!(credit.through_height, 21);
    assert!(!credit.after_reward);
    assert!(credit.metadata == commission.outputs[0].1);
    let claim = hex::encode(commission.outputs[0].0.bytes());
    let units = commission.outputs[0].1.units.get();
    assert!(units > 0);
    let (request, _, _) = if let Some(plan) = prepared_request {
        // A failed Reserve keeps the original plan, proof and protected inputs.
        // Only certification is retried; preparation/proving is never repeated.
        execute_plan(owner, h, &plan, a1::SEGMENT_BLOCKS + 5, 0).await
    } else {
        execute(
            owner,
            h,
            Command::Request {
                admission: WalletAdmissionPolicy::NoExpiration,
                fee: 0,
                claim,
                units,
            },
            a1::SEGMENT_BLOCKS + 5,
            0,
        )
        .await
    };
    let pending = request.outputs.last().unwrap();
    assert_eq!(pending.1.class, Class::Reserved);
    let request_id = pending.1.reservation;
    // Observe the actual emitted result instead of replacing E with a desired
    // coordinate. Only empty genuine blocks advance this scheduler.
    while h.inner.writers[0]
        .snapshot()
        .unwrap()
        .staking()
        .unwrap()
        .result(request_id)
        .is_none()
    {
        assert!(
            h.height() < 30,
            "unexpected scheduler/maturity plan; retain original"
        );
        h.advance(vec![], false, None);
    }
    let observed = h.inner.writers[0].snapshot().unwrap();
    let effective = observed
        .staking()
        .unwrap()
        .result(request_id)
        .unwrap()
        .clone();
    assert_eq!(effective.effective_height, 27);
    h.advance(vec![], false, None); // Signed E+1 independently authenticates E.
    owner
        .advance_to_until(
            &NativeCrypto::new(),
            effective.effective_height,
            None,
            deadline,
        )
        .unwrap();
    let maturity = u64::try_from(effective.metadata.maturity_seconds).unwrap();
    let clearance = effective
        .liability_deadline
        .checked_add(1)
        .unwrap()
        .max(maturity);
    let realize_height = effective.effective_height + 2;
    let age_offset = clearance.saturating_sub(seconds(realize_height, 0));
    retain_json(
        &h.inner.root.join("effective-and-component-aging.json"),
        &json!({
        "E":effective.effective_height,"E_seconds":effective.effective_seconds,
        "liability_deadline":effective.liability_deadline,"maturity_seconds":maturity,
        "first_aged_height":realize_height,"age_offset":age_offset,
        "scope":"scripted signed-offline component coordinates; not elapsed live time"}),
    );
    let (exit, _, _) = execute(
        owner,
        h,
        Command::Realize {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(pending.0.bytes()),
        },
        realize_height,
        age_offset,
    )
    .await;
    // Realize observes an authenticated E-result; realized_metadata does not
    // waive maturity or inspect wall time. Close/Redeem are prepared only from
    // the newly authenticated aged native state, under their ordinary guards.
    assert_eq!(exit.action, Action::RealizeExit);
    let (resolved, _, _) = execute(
        owner,
        h,
        Command::Close {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(exit.outputs[0].0.bytes()),
        },
        realize_height + 2,
        age_offset,
    )
    .await;
    assert_eq!(resolved.outputs[0].1.class, Class::Resolved);
    let (redeem, confirmed, bytes) = execute(
        owner,
        h,
        Command::Redeem {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(resolved.outputs[0].0.bytes()),
        },
        realize_height + 4,
        age_offset,
    )
    .await;
    assert_eq!(redeem.action, Action::Redeem);
    assert!(redeem.payout_atoms > 0);
    assert_eq!(confirmed["payout_atoms"], redeem.payout_atoms);
    audit_commission_payout(
        h,
        owner,
        &redeem,
        &bytes,
        realize_height,
        age_offset,
        deadline,
    );
}

fn audit_commission_payout(
    h: &mut A1History,
    owner: &mut CurrentWallet,
    redeem: &cec_nam::dpos::Statement,
    bytes: &[u8],
    realize_height: u64,
    age_offset: u64,
    deadline: Instant,
) {
    audit_native_payout(
        h,
        owner,
        redeem,
        bytes,
        realize_height,
        age_offset,
        deadline,
        true,
    );
}

fn audit_native_payout(
    h: &mut A1History,
    owner: &mut CurrentWallet,
    redeem: &cec_nam::dpos::Statement,
    bytes: &[u8],
    realize_height: u64,
    age_offset: u64,
    deadline: Instant,
    transfer_fee: bool,
) {
    audit_native_payout_with_count(
        h,
        owner,
        redeem,
        bytes,
        realize_height,
        age_offset,
        deadline,
        transfer_fee,
        6,
    );
}

fn audit_native_payout_with_count(
    h: &mut A1History,
    owner: &mut CurrentWallet,
    redeem: &cec_nam::dpos::Statement,
    bytes: &[u8],
    realize_height: u64,
    age_offset: u64,
    deadline: Instant,
    transfer_fee: bool,
    expected_transactions: usize,
) {
    let finalized_height = realize_height + 5;
    let candidate = Candidate::decode(&bytes).unwrap();
    let tx = candidate.identity().unwrap();
    let notes = owner.wallet.store.nam_notes(None, 128).unwrap();
    let payout = notes
        .iter()
        .find(|note| note.origin == tx && note.output_index == 0)
        .unwrap();
    let opening = payout.opening().unwrap();
    assert_eq!(opening.amount, redeem.payout_atoms);
    assert_eq!(opening.asset, NATIVE);
    assert_eq!(
        opening
            .nullifier(owner.wallet.nam_secret().unwrap().field())
            .unwrap()
            .bytes(),
        payout.nullifier
    );
    assert!(Some(opening.commitment().unwrap()) == redeem.payout_commitment);
    let final_state = h.inner.writers[0].snapshot().unwrap();
    assert_eq!(
        final_state.commitment_checked(payout.position).unwrap(),
        payout.commitment
    );
    let initial = h.inner.genesis.ledger();
    let subsidy =
        final_state.registry().native().future_issued - initial.registry().native().future_issued;
    // fees() is the current unallocated holding. Native finalization funds
    // that holding into staking in the same block; it is not lifetime volume.
    // Only this finite trace's new checked public payment rows are retained
    // for the accounting pass; no lifetime resident history container is used.
    let payments = (initial.payment_count()..final_state.payment_count())
        .map(|index| {
            let row = final_state.public_payment(index).unwrap();
            let candidate = Candidate::decode(&row.payment).unwrap();
            assert_eq!(candidate.identity().unwrap(), row.tx);
            assert_eq!(
                final_state.applied_checked(&row.tx).unwrap(),
                Some((row.height, row.index))
            );
            (row, candidate)
        })
        .collect::<Vec<_>>();
    let fees = payments
        .iter()
        .try_fold(0u128, |sum, (_, c)| sum.checked_add(u128::from(c.body.fee)))
        .unwrap();
    for (row, c) in &payments {
        assert_eq!(
            c.body.fee,
            if transfer_fee && row.height == 21 {
                1
            } else {
                0
            }
        );
    }
    let funded_fees = final_state
        .staking()
        .unwrap()
        .funded_fee_atoms()
        .checked_sub(initial.staking().unwrap().funded_fee_atoms())
        .unwrap();
    assert_eq!(fees, funded_fees.checked_add(final_state.fees()).unwrap());
    assert_eq!(initial.fees(), 0);
    assert_eq!(final_state.fees(), 0);
    let mut native_fee_volume = 0u128;
    let mut native_subsidy_volume = 0u128;
    for height in initial.height() + 1..=final_state.height() {
        let funding = final_state
            .staking()
            .unwrap()
            .funding_record(height)
            .unwrap();
        assert_eq!(
            funding.fee_atoms,
            if transfer_fee && height == 21 { 1 } else { 0 }
        );
        native_fee_volume = native_fee_volume
            .checked_add(u128::from(funding.fee_atoms))
            .unwrap();
        native_subsidy_volume = native_subsidy_volume
            .checked_add(u128::from(funding.reward_atoms))
            .unwrap();
    }
    assert_eq!(native_fee_volume, fees);
    assert_eq!(native_subsidy_volume, subsidy);
    assert!(final_state.registry().tokens() == initial.registry().tokens());
    assert_eq!(
        final_state.registry().native().genesis_issued,
        initial.registry().native().genesis_issued
    );
    assert_eq!(
        final_state.issued() - initial.issued(),
        subsidy,
        "fees do not issue subsidy"
    );
    for height in initial.height() + 1..=final_state.height() {
        let record = h.inner.writers[0]
            .checkpoint_record(height)
            .unwrap()
            .unwrap();
        let holding = final_state
            .fee_holding_checked(&record.engine_block_hash)
            .unwrap()
            .unwrap();
        assert_eq!(holding.height, height);
        assert_eq!(holding.amount, 0);
    }
    assert_eq!(fees, u128::from(transfer_fee));
    assert_eq!(
        final_state.payment_count() - initial.payment_count(),
        u64::try_from(expected_transactions).unwrap()
    );
    let mut received = 0u128;
    let mut paid = 0u128;
    for pool in final_state.staking().unwrap().pool_ids() {
        let old = initial.staking().unwrap().diagnostics_for(pool).unwrap();
        let now = final_state
            .staking()
            .unwrap()
            .diagnostics_for(pool)
            .unwrap();
        let assets = |row: &cec_ledger::staking::Diagnostics| {
            u128::from(row.backing.get())
                + u128::from(row.commission_reserve.get())
                + u128::from(row.held_reserve.get())
                + u128::from(row.unbonded.get())
                + row.paid_native
        };
        let funded = now.funded_rewards - old.funded_rewards;
        assert_eq!(assets(&now) - assets(&old), funded);
        received = received.checked_add(funded).unwrap();
        paid = paid.checked_add(now.paid_native - old.paid_native).unwrap();
    }
    assert_eq!(
        received,
        u128::from(
            cec_nam::dpos::Units::from_atoms(u64::try_from(subsidy + fees).unwrap())
                .unwrap()
                .get()
        )
    );
    assert_eq!(
        paid,
        u128::from(
            cec_nam::dpos::Units::from_atoms(redeem.payout_atoms)
                .unwrap()
                .get()
        )
    );
    assert_eq!(
        final_state.staking().unwrap().funded_subsidy_atoms(),
        subsidy
    );
    assert_eq!(final_state.staking().unwrap().funded_fee_atoms(), fees);
    let mut public_inputs = std::collections::BTreeSet::new();
    let mut public_outputs = std::collections::BTreeSet::new();
    for (row, c) in &payments {
        for nf in &row.nullifiers {
            assert!(public_inputs.insert(*nf));
            assert_eq!(final_state.spend_checked(nf).unwrap(), Some(row.tx));
        }
        for cm in &c.body.outputs {
            assert!(public_outputs.insert(cm.bytes()));
        }
    }
    assert_eq!(
        final_state.spent_count() - initial.spent_count(),
        u64::try_from(public_inputs.len()).unwrap()
    );
    assert_eq!(
        final_state.tree_size() - initial.tree_size(),
        u64::try_from(public_outputs.len()).unwrap()
    );
    retain_json(
        &h.inner.root.join("exact-accounting.json"),
        &json!({"subsidy_atoms":subsidy.to_string(),
        "fee_atoms":fees.to_string(),"pool_funded_units":received.to_string(),"pool_paid_units":paid.to_string(),
        "ordinary_payout_atoms":redeem.payout_atoms,"transactions":expected_transactions,"native_inputs":public_inputs.len(),
        "native_outputs":public_outputs.len(),"all_origin_claim_nullifiers_spent":true}),
    );
    assert!(owner.view.spend(&payout.nullifier).unwrap().is_none());
    for nullifier in &redeem.nullifiers {
        assert!(final_state
            .staking()
            .unwrap()
            .claim_spent_checked(nullifier.bytes())
            .unwrap());
    }
    let record = h.inner.writers[0]
        .checkpoint_record(realize_height + 4)
        .unwrap()
        .unwrap();
    for writer in &h.inner.writers {
        let sequence = writer.status().unwrap().durable_sequence;
        writer
            .commit_checkpoint(realize_height + 4, record.input_hash)
            .unwrap();
        assert_eq!(writer.status().unwrap().durable_sequence, sequence);
    }
    retain_json(
        &h.inner.root.join("ordinary-payout.json"),
        &json!({"transaction":hex::encode(tx),
        "amount":opening.amount,"position":payout.position,"output_index":payout.output_index,
        "verified_owning_intake":true,"exact_commit_replay_no_sequence":true}),
    );
    audit_replay(h, finalized_height, age_offset, deadline);
}

fn audit_replay(h: &mut A1History, finalized_height: u64, age_offset: u64, deadline: Instant) {
    let final_state = h.inner.writers[0].snapshot().unwrap();
    let follow_height = finalized_height + 1;
    assert_eq!(h.height(), finalized_height);
    let previous = powers(&final_state, finalized_height);
    let current = powers(&final_state, follow_height);
    let next = powers(&final_state, follow_height + 1);
    let mut follow = signed::BlockRequest::new(follow_height, final_state.state_hash(), &[]);
    follow.previous_validators = Some(&previous);
    follow.current_validators = Some(&current);
    follow.next_validators = Some(&next);
    follow.time = Some((seconds(follow_height, age_offset), 123));
    let signed = if current_fixture::selected(&h.inner.root) {
        h.lookahead(vec![], Some(seconds(follow_height, age_offset)));
        current_fixture::response(h, &[], seconds(follow_height, age_offset))
    } else {
        h.inner.driver.block(follow)
    };
    retain_json(
        &h.inner
            .root
            .join(format!("independent-anchor-{follow_height}.json")),
        &signed,
    );
    let replay_genesis = ApplicationGenesis::load_b10_retained_local(
        &h.inner.helper,
        &h.inner.engine,
        &h.inner.root.join("public/blocks"),
        h.inner.genesis.engine_sha256(),
        h.inner.genesis.ledger().context().config,
        h.inner.genesis.ledger().descriptor().nam_artifacts(),
        h.inner.genesis.initialization_trust(),
        &fs::read(h.inner.root.join("authorization.json")).unwrap(),
        &h.inner.root,
    )
    .unwrap();
    use cec_abci::client_trust::{
        ClientClock, ClientTrust, ClientTrustError, IndependentHeaderPin,
    };
    struct ComponentClock(cec_core::block_context::ConsensusTime);
    impl ClientClock for ComponentClock {
        fn now(
            &mut self,
        ) -> std::result::Result<cec_core::block_context::ConsensusTime, ClientTrustError> {
            Ok(self.0)
        }
    }
    let descriptor = h.inner.genesis.ledger().descriptor();
    let pin_bytes=serde_json::to_vec(&json!({"schema":"cec-s07-independent-header-pin-v1",
        "chain_id":h.inner.genesis.ledger().chain_id(),"engine_genesis_sha256":hex::encode(h.inner.genesis.engine_sha256()),
        "cec_genesis_hash":hex::encode(h.inner.genesis.ledger().genesis_hash()),
        "descriptor":hex::encode(cec_ledger::descriptor_digest(descriptor.bytes())),
        "config_hash":hex::encode(h.inner.genesis.ledger().context().config),"local_profile":hex::encode(h.inner.genesis.ledger().staking().unwrap().config().local_profile),
        "header_height":follow_height,"header_hash":signed["block_hash_hex"]})).unwrap();
    retain(
        &h.inner
            .root
            .join(format!("independent-pin-{follow_height}.json")),
        &pin_bytes,
    );
    let pin = IndependentHeaderPin::from_json(&pin_bytes).unwrap();
    let mut clock = ComponentClock(cec_core::block_context::ConsensusTime {
        seconds: seconds(follow_height, age_offset) as i64,
        nanos: 124,
    });
    let mut trust = ClientTrust::bootstrap_b10_retained_local(
        &replay_genesis,
        &h.inner.helper,
        &h.inner.engine,
        &h.inner.root.join("public/blocks"),
        pin,
        &mut clock,
        deadline,
    )
    .unwrap();
    retain_json(
        &h.inner.root.join("current-component-trust.json"),
        &serde_json::to_value(trust.observe(&mut clock).unwrap()).unwrap(),
    );
    let mut expired = ComponentClock(cec_core::block_context::ConsensusTime {
        seconds: clock.0.seconds + 432000,
        nanos: clock.0.nanos,
    });
    let invoked = std::cell::Cell::new(false);
    assert!(matches!(
        trust.with_current(&mut expired, |_| invoked.set(true)),
        Err(ClientTrustError::Expired)
    ));
    assert!(!invoked.get());
    let replay = VerifiedReplay::replay_until(
        &replay_genesis,
        &h.inner.helper,
        &h.inner.engine,
        &h.inner.root.join("public/blocks"),
        finalized_height,
        deadline,
    )
    .unwrap();
    assert_eq!(replay.ledger().state_hash(), final_state.state_hash());
    assert_eq!(
        replay
            .verify_follow_on_until(
                &replay_genesis,
                &h.inner.helper,
                &h.inner.engine,
                &h.inner.root.join("public/blocks"),
                deadline
            )
            .unwrap()
            .height,
        follow_height
    );
}

/// Every candidate is prepared/proved once by the owning encrypted wallet.
/// Confirmation authenticates its actual next signed header before its output
/// can become the input of a later operation.
async fn execute(
    owner: &mut CurrentWallet,
    h: &mut A1History,
    operation: Command,
    inclusion: u64,
    age_offset: u64,
) -> (cec_nam::dpos::Statement, Value, Vec<u8>) {
    if current_fixture::selected(&h.inner.root) {
        return current_fixture::execute(owner, h, operation, inclusion, age_offset).await;
    }
    assert_eq!(h.height() + 1, inclusion);
    let prepared = command(owner, operation);
    let plan = prepared["plan"].as_str().unwrap().to_owned();
    command(owner, Command::Prove { plan: plan.clone() });
    execute_plan(owner, h, &plan, inclusion, age_offset).await
}

async fn execute_plan(
    owner: &mut CurrentWallet,
    h: &mut A1History,
    plan: &str,
    inclusion: u64,
    age_offset: u64,
) -> (cec_nam::dpos::Statement, Value, Vec<u8>) {
    if current_fixture::selected(&h.inner.root) {
        return current_fixture::execute_plan(owner, h, plan, inclusion, age_offset).await;
    }
    assert_eq!(h.height() + 1, inclusion);
    let bytes = candidate(owner, &plan);
    assert!(
        bytes.len() <= cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES,
        "actual claim exceeds its owning prepaid dependency envelope; retain original"
    );
    retain(
        &h.inner.root.join(format!("requests/{plan}.candidate")),
        &bytes,
    );
    let c = Candidate::decode(&bytes).unwrap();
    let Kind::DposClaim { statement } = &c.body.kind else {
        panic!("claim operation")
    };
    let statement = cec_nam::dpos::Statement::decode(statement).unwrap();
    if wide_fixture::selected(&h.inner.root) {
        let generation = owner.wallet.store.generation();
        wide_fixture::check_capacity(h, &bytes, statement.action);
        assert_eq!(owner.wallet.store.generation(), generation);
        assert_eq!(candidate(owner, plan), bytes);
    }
    if target_fixture::selected(&h.inner.root) {
        target_fixture::check_capacity(h, &bytes, statement.action);
    }
    if descendants_fixture::selected(&h.inner.root) {
        descendants_fixture::check_capacity(h, &bytes, statement.action);
    }
    let receipt_path = h.inner.root.join(format!("requests/{plan}.receipt"));
    let a4_request = (h.inner.root == Path::new(cec_core::pndr_dpos_b10_a4_binding::RUN_ROOT)
        || h.inner.root == Path::new(cec_core::pndr_dpos_b10_a5_binding::RUN_ROOT))
        && statement.action == cec_nam::dpos::Action::RequestMove;
    let a3_request = h.inner.root == Path::new(cec_core::pndr_dpos_b10_a3_binding::RUN_ROOT)
        && statement.action == cec_nam::dpos::Action::RequestExit;
    if a3_request {
        assert_eq!(inclusion, 20);
        if partial_fixture::retained_h18() {
            assert!(
                receipt_path.is_file(),
                "original H18 Request receipt is mandatory; no recertification"
            );
        }
    }
    if h.inner.root == Path::new(cec_core::pndr_dpos_b10_a2_binding::RUN_ROOT)
        && statement.action == cec_nam::dpos::Action::CaptureReserve
    {
        let generation = owner.wallet.store.generation();
        reserve_fixture::low_space_refuses(&h.inner, &bytes);
        assert_eq!(owner.wallet.store.generation(), generation);
        assert_eq!(candidate(owner, plan), bytes);
    }
    if a3_request && !receipt_path.exists() {
        let generation = owner.wallet.store.generation();
        partial_fixture::low_space_refuses(&h.inner, &bytes);
        assert_eq!(owner.wallet.store.generation(), generation);
        assert_eq!(candidate(owner, plan), bytes);
    }
    let entry = if ((h.inner.root == Path::new(cec_core::pndr_dpos_b10_a2_binding::RUN_ROOT)
        && statement.action == cec_nam::dpos::Action::CaptureReserve)
        || a3_request
        || a4_request
        || target_fixture::selected(&h.inner.root)
        || wide_fixture::selected(&h.inner.root))
        && receipt_path.exists()
    {
        // A stopped proposal already owns this exact certificate. Authenticate
        // it against the original current roster; never create another duty.
        let raw = fs::read(&receipt_path).unwrap();
        let ledger = h.inner.writers[0].snapshot().unwrap();
        let receipt = Receipt::decode_selected(
            &raw,
            &ledger.context(),
            &ledger.cec_roster_at(inclusion).unwrap(),
            ledger.descriptor().limits().max_transaction_bytes,
            ledger.descriptor().receipt_profile(),
        )
        .unwrap();
        assert_eq!(receipt.payment, bytes);
        let mut entry = Vec::new();
        put_bytes(&mut entry, &raw).unwrap();
        entry
    } else {
        let queue = SubmissionQueue::new();
        let connected = cluster(&h.inner, &queue).await;
        let ledger = h.inner.writers[0].snapshot().unwrap();
        let (receipt, entry) = if h.inner.root
            == Path::new(cec_core::pndr_dpos_b10_a3_binding::RUN_ROOT)
            || h.inner.root == Path::new(cec_core::pndr_dpos_b10_a4_binding::RUN_ROOT)
            || h.inner.root == Path::new(cec_core::pndr_dpos_b10_a5_binding::RUN_ROOT)
            || target_fixture::selected(&h.inner.root)
            || wide_fixture::selected(&h.inner.root)
        {
            partial_fixture::certify_all(&connected.nodes, &ledger, &bytes).await
        } else {
            certify(&connected.nodes, &ledger, &bytes, None).await
        };
        retain(&receipt_path, &receipt);
        connected.shutdown().await.unwrap();
        drop(queue);
        entry
    };
    let offered = vec![entry];
    h.advance(
        offered,
        h.inner.root == Path::new(a1::RUN_ROOT),
        Some(seconds(inclusion, age_offset)),
    );
    if a4_request {
        move_fixture::observe_h_and_h_plus_one(&h.inner, &statement);
    }
    if target_fixture::selected(&h.inner.root) && inclusion == 40 {
        assert_eq!(h.height(), 40);
        for writer in &h.inner.writers {
            writer.select_retained_segment().unwrap();
        }
        for index in 0..4 {
            h.inner.reopen(index);
        }
    }
    if a3_request
        || a4_request
        || (target_fixture::selected(&h.inner.root)
            && statement.action == cec_nam::dpos::Action::RequestTarget)
    {
        assert_eq!(h.height(), 20);
        for writer in &h.inner.writers {
            writer.select_retained_segment().unwrap();
        }
        for index in 0..4 {
            h.inner.reopen(index);
        }
    }
    h.advance(vec![], false, Some(seconds(inclusion + 1, age_offset)));
    owner
        .advance_to_until(
            &NativeCrypto::new(),
            inclusion,
            None,
            lifetime_work_deadline(),
        )
        .unwrap();
    let confirmed = command(
        owner,
        Command::Confirm {
            plan: plan.to_owned(),
        },
    );
    assert_eq!(confirmed["height"], inclusion);
    assert_eq!(candidate(owner, &plan), bytes);
    (statement, confirmed, bytes)
}

async fn run_trace(
    mut h: A1History,
    seed: [u8; 32],
    finalizer: SigningKey,
    issuer: SigningKey,
    target_seed: [u8; 32],
    started: Instant,
    api: TcpListener,
) {
    let root = h.inner.root.clone();
    let genesis = h.inner.genesis.clone();
    let blocks = root.join("public/blocks");
    let deadline = lifetime_work_deadline();
    let paths = caller::History {
        helper: &h.inner.helper,
        engine_genesis: &h.inner.engine,
        blocks: &blocks,
    };
    let mut target_owner = caller::Caller::create(
        &root.join("claimant"),
        &genesis,
        &paths,
        workers(&root),
        target_seed,
        finalizer.to_bytes(),
        issuer.to_bytes(),
        9,
        1_800_000_000,
        1_800_086_400,
    );
    let target = target_owner.prepare_transfer(
        [6; 16],
        vec![crate::pndr_api::PaymentLeg {
            root_hex: target_owner.receive_root_hex(),
            asset_hex: hex::encode(NATIVE),
            amount: 99,
        }],
        1,
        WalletAdmissionPolicy::ThroughHeight(11),
        deadline,
    );
    retain(&root.join("requests/target.candidate"), &target.bytes);
    let original_inputs = target_owner
        .wallet
        .store
        .intent_data(&target.native)
        .unwrap()
        .inputs;
    let original_locks = original_inputs
        .iter()
        .map(|nf| {
            target_owner
                .wallet
                .store
                .lock_data(nf)
                .unwrap()
                .unwrap()
                .original
        })
        .collect::<Vec<_>>();
    let owner = caller::Caller::create(
        &root.join("owner"),
        &genesis,
        &paths,
        workers(&root),
        seed,
        finalizer.to_bytes(),
        issuer.to_bytes(),
        9,
        1_800_000_000,
        1_800_086_400,
    );
    let mut owner = CurrentWallet {
        wallet: owner.wallet,
        view: owner.view,
        config: crate::cli::Config {
            wallet_dir: root.join("owner/wallet"),
            api_address: api.local_addr().unwrap(),
            native_observer: h.inner.helper.clone(),
            engine_genesis_file: h.inner.engine.clone(),
            history_cache: blocks.clone(),
            public_pages_v2: Some(root.join("owner/public-pages")),
        },
        genesis: genesis.clone(),
    };
    h.advance(
        vec![cec_ledger::admission::encode(&target.bytes).unwrap()],
        false,
        None,
    );
    let queue = SubmissionQueue::new();
    let connected = cluster(&h.inner, &queue).await;
    let partial = component_fixture::peer_vote(&connected.nodes[0], &target.bytes, None)
        .await
        .unwrap();
    retain(
        &root.join("requests/target.partial-v0.vote"),
        &partial.encode(),
    );
    connected.shutdown().await.unwrap();
    drop(queue);
    let before_space = h.inner.writers[1].status().unwrap();
    let before_duties = h.inner.writers[1]
        .historical_payment_duties(target.tx)
        .unwrap();
    let before_hash = h.inner.writers[1].snapshot().unwrap().state_hash();
    h.inner.writers[1]
        .test_set_retained_space_unavailable(true)
        .unwrap();
    assert!(matches!(
        h.inner.writers[1].continue_financial(Phase::Reserve, &target.bytes, None),
        Err(cec_store::StoreError::Busy)
    ));
    let after_space = h.inner.writers[1].status().unwrap();
    assert_eq!(after_space.durable_sequence, before_space.durable_sequence);
    assert_eq!(after_space.reserve_count, before_space.reserve_count);
    assert_eq!(after_space.reserve_budget, before_space.reserve_budget);
    assert_eq!(
        h.inner.writers[1].snapshot().unwrap().state_hash(),
        before_hash
    );
    assert!(
        h.inner.writers[1]
            .historical_payment_duties(target.tx)
            .unwrap()
            == before_duties
    );
    h.inner.writers[1]
        .test_set_retained_space_unavailable(false)
        .unwrap();
    retain_json(
        &root.join("same-original-low-space-refusal.json"),
        &json!({
            "trigger":"local fault in actual free-space observation, not altered resource limits",
            "result":"BUSY-before-effects","original":hex::encode(target.tx),
            "durable_sequence":before_space.durable_sequence,
            "unchanged_ledger_duties_reservations":true
        }),
    );
    while h.height() < a1::SEGMENT_BLOCKS - 2 {
        h.advance(vec![], false, None);
    }
    let cut = h.inner.writers[0].snapshot().unwrap();
    let prior = h.inner.writers[0]
        .checkpoint_record(a1::SEGMENT_BLOCKS - 2)
        .unwrap()
        .unwrap();
    let native = cec_ledger::NativeBlockInput {
        current: powers(&cut, a1::SEGMENT_BLOCKS - 1),
        next: powers(&cut, a1::SEGMENT_BLOCKS),
        evidence_hash: prior.native_input.as_ref().unwrap().evidence_hash,
        evidence: vec![],
    };
    let selection = cec_ledger::retained_lifetime::Transition::prepare(&cut, &native).unwrap();
    let selected_entry = selection.encode().unwrap();
    retain(
        &root.join("requests/segment-selection.entry"),
        &selected_entry,
    );
    h.advance(vec![selected_entry], true, None);
    h.advance(vec![], false, None);
    h.inner.writers[0]
        .test_interrupt_retained_selection_after_database()
        .unwrap();
    assert!(h.inner.writers[0].select_retained_segment().is_err());
    h.inner.reopen(0);
    for index in 1..4 {
        h.inner.writers[index].select_retained_segment().unwrap();
        h.inner.reopen(index);
    }
    target_owner = target_owner.reopen(&genesis);
    target.assert_same(&target_owner.lookup_transfer([6; 16]));
    assert_eq!(
        target_owner
            .wallet
            .store
            .intent_data(&target.native)
            .unwrap()
            .inputs,
        original_inputs
    );
    for (nf, lock) in original_inputs.iter().zip(&original_locks) {
        assert_eq!(
            &target_owner
                .wallet
                .store
                .lock_data(nf)
                .unwrap()
                .unwrap()
                .original,
            lock
        );
    }
    assert_eq!(
        fs::read(root.join("requests/target.partial-v0.vote")).unwrap(),
        partial.encode()
    );
    assert_eq!(
        fs::read(root.join("requests/target.candidate")).unwrap(),
        target.bytes
    );
    let queue = SubmissionQueue::new();
    let connected = cluster(&h.inner, &queue).await;
    // Original partial bytes remain excluded after the actual ambiguous write.
    assert!(h.inner.writers[0]
        .historical_payment_duties(target.tx)
        .unwrap()
        .has_duty());
    let current = h.inner.writers[0].snapshot().unwrap();
    let reserve_votes = h
        .inner
        .writers
        .iter()
        .take(3)
        .map(|writer| {
            financial::vote(
                writer
                    .continue_financial(Phase::Reserve, &target.bytes, None)
                    .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let rc = certificate(&current, Phase::Reserve, &reserve_votes);
    let raw = rc.encode().unwrap();
    let mut votes = vec![];
    for node in connected.nodes.iter().take(3) {
        votes.push(
            component_fixture::peer_vote(node, &target.bytes, Some(&raw))
                .await
                .unwrap(),
        );
    }
    let pc = certificate(&current, Phase::Publish, &votes);
    let (receipt, entry) = receipt(&target.bytes, &rc, &pc);
    retain(&root.join("requests/target.receipt"), &receipt);
    connected.shutdown().await.unwrap();
    drop(queue);
    h.advance(vec![entry.clone()], true, None); // Exact original after D11 and the selected storage boundary.
    let settled = h.inner.writers[0].snapshot().unwrap();
    assert_eq!(
        settled.applied().get(&target.tx).unwrap().0,
        a1::SEGMENT_BLOCKS + 1
    );
    dry_refuses(&settled, &entry);
    target_owner = target_owner.reopen(&genesis);
    target.assert_same(&target_owner.lookup_transfer([6; 16]));
    // The native successor must exist before an owning wallet observes the
    // completed cutoff. No pre-confirmation shortcut is used.
    h.advance(vec![], false, None);
    owner
        .advance_to_until(&NativeCrypto::new(), a1::SEGMENT_BLOCKS + 1, None, deadline)
        .unwrap();
    let pool = settled
        .descriptor()
        .nam_genesis()
        .partition()
        .pools()
        .iter()
        .find(|pool| {
            pool.registration.financial_owner.bytes() == owner.wallet.nam_owner().unwrap().bytes()
        })
        .unwrap()
        .registration
        .pool;
    run_commission_tail(&mut h, &mut owner, pool, deadline).await;
    assert!(started.elapsed() < Duration::from_secs(1500));
    let final_state = h.inner.writers[0].snapshot().unwrap();
    for i in 0..4 {
        h.inner.reopen(i);
        assert_eq!(
            h.inner.writers[i].snapshot().unwrap().state_hash(),
            final_state.state_hash()
        );
    }
    h.inner.driver.finish();
    retain_json(
        &root.join("RESULT.json"),
        &json!({"status":"A1_FINANCIAL_TRACE_COMPLETED_REQUIRES_JOINED_AUDIT",
        "F":final_state.height(),"target":hex::encode(target.tx),"original_deadline":11,"target_settlement":a1::SEGMENT_BLOCKS+1,
        "component_time_only":true,"seconds":started.elapsed().as_secs_f64()}),
    );
}

fn worker_role(value: &Value) -> caller::Role {
    // This is the immutable artifact selector's current record format. The
    // older P4 fixture's hand-written `sha256` rows are a different input.
    caller::Role {
        path: value["path"].as_str().expect("selected worker path").into(),
        sha256: id(&value["sha256_hex"]),
    }
}

#[test]
fn retained_worker_roles_use_artifact_selection_digest() {
    let row = json!({"path":"/immutable/worker","sha256_hex":hex::encode([73u8; 32]),"bytes":123});
    let selected = worker_role(&row);
    assert_eq!(selected.path, PathBuf::from("/immutable/worker"));
    assert_eq!(selected.sha256, [73u8; 32]);
}

fn workers(root: &Path) -> caller::Workers {
    static VERIFIED: std::sync::OnceLock<(PathBuf, caller::Workers)> = std::sync::OnceLock::new();
    let role_path = if root == Path::new(cec_core::pndr_dpos_b10_a3_binding::RUN_ROOT)
        && partial_fixture::retained_h18()
    {
        assert!(!partial_fixture::retained_h10());
        assert_eq!(
            PathBuf::from(std::env::var_os("CEC_B10_A3_INVOCATION_PATH").unwrap()),
            root.join("invocations/04.json")
        );
        root.join("worker-roles-04.json")
    } else {
        root.join("worker-roles.json")
    };
    let (selected, workers) = VERIFIED.get_or_init(|| {
        let roles: Value = serde_json::from_slice(&fs::read(&role_path).unwrap()).unwrap();
        (
            role_path.clone(),
            caller::Workers {
                fixture: worker_role(&roles["pndr-nd1-fixture"]),
                contact: worker_role(&roles["pndr-contact-history-worker"]),
                seal: worker_role(&roles["pndr-nd1-seal-worker"]),
                open: worker_role(&roles["pndr-nd1-worker"]),
            },
        )
    });
    // One immutable artifact selection per invocation; private owner contexts
    // and their current authority/signing checks remain independent.
    assert_eq!(selected, &role_path);
    workers.clone()
}
fn command(owner: &mut CurrentWallet, operation: Command) -> Value {
    let gate =
        crate::interactive_authority::InteractiveAuthority::new([91; 32], false, [92; 32]).unwrap();
    let stamp = gate.authentication_stamp().unwrap();
    let session = gate.open_session_if(&stamp).unwrap();
    let typed = TypedRuntimeCommand::Staking {
        operation: operation.clone(),
    };
    let wire = match crate::interactive_authority::classify(&typed) {
        crate::interactive_authority::ActionClass::Read => gate.session_wire(&session).unwrap(),
        crate::interactive_authority::ActionClass::Ordinary => {
            let preview = gate.preview_runtime(&session, &typed).unwrap();
            gate.approve_ordinary(&session, &preview).unwrap()
        }
        _ => panic!("unselected owner action"),
    };
    tokio::task::block_in_place(|| owner.dpos_b10_authorized_command(operation, &gate, &wire))
        .unwrap()
}
fn candidate(owner: &mut CurrentWallet, plan: &str) -> Vec<u8> {
    let row = owner
        .wallet
        .store
        .dpos_candidate(&hex::decode(plan).unwrap().try_into().unwrap())
        .unwrap()
        .unwrap();
    cec_api::decode(&row.bytes, cec_nam::operation::MAX_CANDIDATE).unwrap()
}

struct A1History {
    inner: History,
    current: current_fixture::State,
}
impl A1History {
    fn height(&self) -> u64 {
        self.inner.writers[0].snapshot().unwrap().height()
    }
    fn audit_native_history(&self) {
        let ledger = self.inner.writers[0].snapshot().unwrap();
        if ledger.staking().unwrap().config().local_profile
            != cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile()
        {
            return;
        }
        assert!(ledger.native_history_directory().is_some());
        assert_eq!(ledger.resident_history_entries(), 0);
        assert_eq!(ledger.root_count(), ledger.height() + 1);
        assert!(ledger.accepted_root_checked(&ledger.root()).unwrap());
        let initial = self.inner.genesis.ledger();
        assert!(ledger.accepted_root_checked(&initial.root()).unwrap());
        let cm = initial.commitment_checked(0).unwrap();
        assert_eq!(ledger.commitment_checked(0).unwrap(), cm);
        let witness = ledger.nam_witness_checked(0).unwrap();
        assert_eq!(
            witness.root(FieldBytes::new(cm).unwrap()).bytes(),
            ledger.root()
        );
        if ledger.height() > 0 {
            let record = self.inner.writers[0]
                .checkpoint_record(ledger.height())
                .unwrap()
                .unwrap();
            let holding = ledger
                .fee_holding_checked(&record.engine_block_hash)
                .unwrap()
                .unwrap();
            assert_eq!(holding.height, ledger.height());
            assert_eq!(holding.amount, 0);
        }
    }
    fn normalize_offered(&self, height: u64, offered: &mut Vec<Vec<u8>>) {
        if current_fixture::selected(&self.inner.root)
            && target_fixture::selected(&self.inner.root)
            && offered.is_empty()
            && matches!(height, 19 | 39)
        {
            offered.push(target_fixture::segment_entry(self));
        }
        if target_fixture::selected(&self.inner.root) {
            target_fixture::check_offered_shape_for(&self.inner.root, height, offered);
        }
        if enrollment_fixture::selected(&self.inner.root) {
            enrollment_fixture::prepare_offered(self, height, offered);
        }
        if wide_fixture::selected(&self.inner.root) {
            wide_fixture::prepare_offered(self, height, offered);
        }
    }
    fn lookahead(&mut self, mut offered: Vec<Vec<u8>>, selected_seconds: Option<u64>) {
        assert!(current_fixture::selected(&self.inner.root));
        let height = self.height() + 1;
        assert!(
            height
                <= if wide_fixture::selected(&self.inner.root) {
                    cec_core::pndr_dpos_b10_a6_binding::WIDE_MAX_HEIGHT
                } else {
                    a1::PRIMARY_MAX_HEIGHT
                }
        );
        self.normalize_offered(height, &mut offered);
        let seconds = selected_seconds.unwrap_or(100 + 12 * (height - 1));
        // This is a known exact empty/selector/proposer-held body, checked by
        // the normal proposal boundary again before its eventual commit.
        current_fixture::sign(self, &offered, seconds);
    }
    fn advance(
        &mut self,
        mut offered: Vec<Vec<u8>>,
        reopen_stage: bool,
        selected_seconds: Option<u64>,
    ) {
        work_budget();
        let before = self.inner.writers[0].snapshot().unwrap();
        let height = before.height() + 1;
        self.normalize_offered(height, &mut offered);
        assert!(
            height
                <= if wide_fixture::selected(&self.inner.root) {
                    cec_core::pndr_dpos_b10_a6_binding::WIDE_MAX_HEIGHT
                } else {
                    a1::PRIMARY_MAX_HEIGHT
                }
        );
        println!("B10_CHECKPOINT_BEGIN H{height}");
        if before.descriptor().conditional_admission() && !offered.is_empty() {
            // Explicit bounded local proposal opportunity; restart stays closed.
            // This affects optional selection only, never native validity or duty.
            self.inner.writers[0]
                .set_nam_s10_fee_window(Some(height))
                .unwrap();
        }
        let app = CecApplication::new_dpos_authority_continuity(
            self.inner.writers[0].clone(),
            self.inner.genesis.clone(),
            &self.inner.engine,
            &self.inner.rpc.url(),
        )
        .unwrap();
        for entry in &offered {
            assert_eq!(
                app.check_tx(RequestCheckTx {
                    tx: entry.clone().into(),
                    ..Default::default()
                })
                .code,
                0
            );
        }
        let seconds = selected_seconds.unwrap_or(100 + 12 * (height - 1));
        let time = tendermint_proto::google::protobuf::Timestamp {
            seconds: seconds as i64,
            nanos: 123,
        };
        let proposed = app.prepare_proposal(RequestPrepareProposal {
            height: height as i64,
            time: Some(time.clone()),
            max_tx_bytes: 2_097_152,
            txs: offered.iter().cloned().map(Into::into).collect(),
            ..Default::default()
        });
        let entries = proposed.txs.iter().map(|e| e.to_vec()).collect::<Vec<_>>();
        let mut actual = entries.clone();
        actual.sort();
        let mut expected = offered;
        expected.sort();
        assert_eq!(
            actual, expected,
            "ordinary proposal retains all eligible exact entries"
        );
        let previous = powers(&before, height.saturating_sub(1).max(1));
        let current = powers(&before, height);
        let next = powers(&before, height + 1);
        let mut block = signed::BlockRequest::new(height, before.state_hash(), &entries);
        block.previous_validators = Some(&previous);
        block.current_validators = Some(&current);
        block.next_validators = Some(&next);
        block.time = Some((seconds, 123));
        let signed = if current_fixture::selected(&self.inner.root) {
            current_fixture::sign(self, &entries, seconds);
            current_fixture::response(self, &entries, seconds)
        } else {
            self.inner.driver.block(block)
        };
        let hash = id(&signed["block_hash_hex"]);
        if height == 12
            && self.inner.root
                == Path::new(cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_RUN_ROOT)
        {
            admission_fixture::normal_live_selection(self, height, hash);
        }

        assert_eq!(
            app.process_proposal(RequestProcessProposal {
                height: height as i64,
                time: Some(time.clone()),
                hash: hash.to_vec().into(),
                txs: proposed.txs,
                ..Default::default()
            })
            .status,
            response_process_proposal::ProposalStatus::Accept as i32
        );
        let finalized = app.finalize_block(RequestFinalizeBlock {
            height: height as i64,
            time: Some(time),
            hash: hash.to_vec().into(),
            txs: entries.iter().cloned().map(Into::into).collect(),
            ..Default::default()
        });
        assert_eq!(finalized.tx_results.len(), entries.len());
        assert!(finalized.tx_results.iter().all(|r| r.code == 0));
        assert_eq!(
            self.inner.writers[0].snapshot().unwrap().height(),
            height - 1
        );
        let record = self.inner.writers[0]
            .checkpoint_record(height)
            .unwrap()
            .unwrap();
        assert!(!record.committed);
        println!("B10_CHECKPOINT_STAGED H{height} writer0");
        let context = cec_ledger::BlockContext {
            height,
            time: record.time,
            engine_hash: Some(hash),
        };
        for entry in &entries {
            if entry.len() > 4 && cec_ledger::admission::is_body(&entry[4..]) {
                let candidate = cec_ledger::admission::decode_body(&entry[4..]).unwrap();
                assert!(
                    !self.inner.writers[0]
                        .reservation_admitted(candidate)
                        .unwrap(),
                    "Stage grants no private Reserve permission"
                );
            }
        }
        let native = record.native_input.as_ref().unwrap();
        if reopen_stage {
            let duplicate = self.inner.writers[0]
                .prepare_checkpoint_with_native_context(context, &entries, hash, native)
                .unwrap();
            assert_eq!(duplicate.input_hash, record.input_hash);
            assert!(!duplicate.committed);
            assert_eq!(
                self.inner.writers[0].snapshot().unwrap().height(),
                height - 1
            );
        }
        // Reuse the actual finalized input; each distinct signer still owns
        // its separate full guarded history and native-validation boundary.
        for writer in self.inner.writers.iter().skip(1) {
            assert_eq!(
                writer
                    .prepare_checkpoint_with_native_context(context, &entries, hash, native)
                    .unwrap()
                    .input_hash,
                record.input_hash
            );
        }
        if reopen_stage {
            drop(app);
            self.inner.reopen(0);
            assert!(
                !self.inner.writers[0]
                    .checkpoint_record(height)
                    .unwrap()
                    .unwrap()
                    .committed
            );
            self.inner.writers[0]
                .commit_checkpoint(height, record.input_hash)
                .unwrap();
        } else {
            app.commit();
            // Periodic segment reopen needs exclusive Guard ownership.
            drop(app);
        }
        for writer in self.inner.writers.iter().skip(1) {
            writer.commit_checkpoint(height, record.input_hash).unwrap();
        }
        let after = self.inner.writers[0].snapshot().unwrap();
        assert_eq!(after.height(), height);
        println!("B10_CHECKPOINT_COMMITTED H{height} writers4");
        for writer in &self.inner.writers {
            assert_eq!(writer.snapshot().unwrap().state_hash(), after.state_hash());
        }
        let mut observation = json!({"height":height,"block":hex::encode(hash),"state":hex::encode(after.state_hash()),
            "financial_ready":self.inner.writers[0].financial_handover_status().unwrap().ready,"signed_offline":true});

        retain_json(
            &self.inner.root.join(format!("observed-H{height}.json")),
            &observation,
        );

        if current_fixture::selected(&self.inner.root) {
            current_fixture::consumed(self, height);
        } else if enrollment_fixture::selected(&self.inner.root) {
            enrollment_fixture::finish_existing(self);
        } else {
            finish_handover(&self.inner);
        }
        if wide_fixture::selected(&self.inner.root) && height % 20 == 0 {
            for writer in &self.inner.writers {
                writer.select_retained_segment().unwrap();
            }
            for i in 0..4 {
                self.inner.reopen(i);
            }
        }
        if height == 10 || height % 20 == 0 || height == 45 || height == 79 {
            self.audit_native_history();
        }
    }
}
pub(super) async fn run_primary() {
    match std::env::var("CEC_B10_A1_CONTINUE_MATERIALIZED").as_deref() {
        Err(std::env::VarError::NotPresent) => {}
        Ok("1") => {
            for name in [
                "CEC_B10_A1_CONTINUE_H10",
                "CEC_B10_A1_CONTINUE_H22",
                "CEC_B10_A1_ZERO_INIT",
                "CEC_B10_A1_REMAINING_WORK_SECONDS",
                "CEC_B10_A1_EXECUTION_RESET_SHA256",
                "CEC_B10_A1_EXECUTION_RESET_SEQUENCE",
                "CEC_B10_A1_H10_CORRECTION_SHA256",
                "CEC_B10_A1_H10_CORRECTION_SEQUENCE",
                "CEC_B10_A1_H22_CORRECTION_SHA256",
                "CEC_B10_A1_H22_CORRECTION_SEQUENCE",
            ] {
                assert!(std::env::var_os(name).is_none());
            }
            materialized_resume::run().await;
            return;
        }
        _ => panic!("unsupported materialized A1 continuation selection"),
    }
    match std::env::var("CEC_B10_A1_CONTINUE_H22").as_deref() {
        Err(std::env::VarError::NotPresent) => {}
        Ok("1") => {
            for name in [
                "CEC_B10_A1_CONTINUE_H10",
                "CEC_B10_A1_ZERO_INIT",
                "CEC_B10_A1_REMAINING_WORK_SECONDS",
                "CEC_B10_A1_H10_CORRECTION_SHA256",
                "CEC_B10_A1_H10_CORRECTION_SEQUENCE",
            ] {
                assert!(std::env::var_os(name).is_none());
            }
            tail_resume::run().await;
            return;
        }
        _ => panic!("unsupported A1 H22 continuation selection"),
    }
    match std::env::var("CEC_B10_A1_CONTINUE_H10").as_deref() {
        Err(std::env::VarError::NotPresent) => {}
        Ok("1") => {
            assert!(std::env::var_os("CEC_B10_A1_ZERO_INIT").is_none());
            assert!(std::env::var_os("CEC_B10_A1_REMAINING_WORK_SECONDS").is_none());
            resume::run().await;
            return;
        }
        _ => panic!("unsupported A1 continuation selection"),
    }
    run_fresh_primary(Primary::Shares).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Primary {
    Shares,
    Reserve,
    PartialDelegation,
    Move,
    MoveDescendants,
    Target,
    TargetOwnerFrontier,
    TargetCurrentAuthority,
    TargetCurrentHistory,
    TargetCurrentReplay,
    TargetOwnerHistory,
    WideCommission,
    Enrollment,
}
pub(super) fn audit_target_replay_public_owner_gate() {
    current_fixture::audit_retained_public_owner_gate();
}
pub(super) fn audit_target_h20_application() {
    application_audit::run();
}
pub(super) async fn audit_target_h19_no_signing_recovery() {
    h17_resume::run_h19(true).await;
}
pub(super) async fn continue_target_h19() {
    h17_resume::run_h19(false).await;
}
pub(super) async fn audit_target_h18_no_signing_recovery() {
    h17_resume::run_h18(true).await;
}
pub(super) async fn continue_target_h18() {
    h17_resume::run_h18(false).await;
}
pub(super) fn audit_target_h18_quote() {
    quote_audit::run();
}
pub(super) async fn audit_target_h17_no_signing_recovery() {
    h17_resume::run(true).await;
}
pub(super) async fn continue_target_h17() {
    h17_resume::run(false).await;
}
pub(super) async fn run_target_owner_history_primary() {
    run_fresh_primary(Primary::TargetOwnerHistory).await;
}
pub(super) async fn audit_target_owner_history_cold_process() {
    cold_audit::run_owner_history().await;
}
pub(super) async fn run_target_replay_primary() {
    run_fresh_primary(Primary::TargetCurrentReplay).await;
}
pub(super) async fn audit_target_replay_cold_process() {
    cold_audit::run_replay().await;
}
pub(super) async fn run_target_history_primary() {
    run_fresh_primary(Primary::TargetCurrentHistory).await;
}
pub(super) async fn audit_target_history_cold_process() {
    cold_audit::run_history().await;
}
pub(super) async fn run_target_current_primary() {
    run_fresh_primary(Primary::TargetCurrentAuthority).await;
}
pub(super) async fn audit_target_current_cold_process() {
    cold_audit::run(true).await;
}
pub(super) async fn run_enrollment_primary() {
    run_fresh_primary(Primary::Enrollment).await;
}
pub(super) async fn run_wide_primary() {
    run_fresh_primary(Primary::WideCommission).await;
}
pub(super) async fn audit_target_cold_process() {
    cold_audit::run(false).await;
}
pub(super) async fn run_target_owner_frontier_primary() {
    run_fresh_primary(Primary::TargetOwnerFrontier).await;
}
pub(super) async fn run_target_primary() {
    run_fresh_primary(Primary::Target).await;
}
pub(super) async fn run_move_descendants_primary() {
    run_fresh_primary(Primary::MoveDescendants).await;
}
pub(super) async fn run_move_primary() {
    run_fresh_primary(Primary::Move).await;
}
pub(super) async fn run_partial_primary() {
    if partial_fixture::retained_h18() {
        partial_fixture::run_retained_h18().await;
        return;
    }
    if partial_fixture::retained_h10() {
        partial_fixture::run_retained_h10().await;
        return;
    }
    run_fresh_primary(Primary::PartialDelegation).await;
}
async fn run_fresh_primary(kind: Primary) {
    let current_selection = match kind {
        Primary::TargetCurrentAuthority => Some(target_fixture::V3),
        Primary::TargetCurrentHistory => Some(target_fixture::V4),
        Primary::TargetCurrentReplay => Some(target_fixture::V5),
        Primary::TargetOwnerHistory => Some(target_fixture::V6),
        _ => None,
    };
    let current_target_fixture = current_selection.is_some();
    let enrollment_fixture = kind == Primary::Enrollment;
    let wide_fixture = kind == Primary::WideCommission;
    let owner_frontier_fixture = kind == Primary::TargetOwnerFrontier
        || current_target_fixture
        || wide_fixture
        || enrollment_fixture;
    let target_fixture =
        kind == Primary::Target || kind == Primary::TargetOwnerFrontier || current_target_fixture;
    let reserve_fixture = kind == Primary::Reserve;
    let partial_fixture = kind == Primary::PartialDelegation;
    let descendants_fixture = kind == Primary::MoveDescendants;
    let move_fixture = kind == Primary::Move || descendants_fixture;
    let delegation_fixture = partial_fixture || move_fixture || target_fixture;
    assert_eq!(
        a1::SEGMENT_BLOCKS,
        20,
        "financial chronology requires selected storage interval20"
    );
    let zero_init = match std::env::var("CEC_B10_A1_ZERO_INIT").as_deref() {
        Err(std::env::VarError::NotPresent) => false,
        Ok("1") => true,
        _ => panic!("unsupported zero-init mode"),
    };
    assert!(kind == Primary::Shares || !zero_init);
    let a2_h0 = reserve_fixture && reserve_fixture::retained_h0();
    let retained = zero_init || a2_h0;
    let remaining = if let Some(selected) = current_selection {
        target_fixture::remaining_selected_work(selected)
    } else if enrollment_fixture {
        enrollment_fixture::remaining_work()
    } else if wide_fixture {
        wide_fixture::remaining_work()
    } else if target_fixture {
        target_fixture::remaining_work(owner_frontier_fixture)
    } else if descendants_fixture {
        descendants_fixture::remaining_work()
    } else if move_fixture {
        move_fixture::remaining_work()
    } else if partial_fixture {
        partial_fixture::remaining_work()
    } else if reserve_fixture {
        reserve_fixture::remaining_work()
    } else if zero_init {
        let remaining = std::env::var("CEC_B10_A1_REMAINING_WORK_SECONDS")
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!((1..=1500).contains(&remaining));
        remaining
    } else {
        assert!(std::env::var_os("CEC_B10_A1_REMAINING_WORK_SECONDS").is_none());
        1500
    };
    let started = Instant::now();
    WORK_END
        .set(started + Duration::from_secs(remaining))
        .unwrap();
    let prefix = if let Some(selected) = current_selection {
        selected.prefix
    } else if enrollment_fixture {
        "CEC_B10_A6_ENROLLMENT"
    } else if wide_fixture {
        "CEC_B10_A6_WIDE"
    } else if owner_frontier_fixture {
        "CEC_B10_A6_V2"
    } else if target_fixture {
        "CEC_B10_A6"
    } else if descendants_fixture {
        "CEC_B10_A5"
    } else if move_fixture {
        "CEC_B10_A4"
    } else if partial_fixture {
        "CEC_B10_A3"
    } else if reserve_fixture {
        "CEC_B10_A2"
    } else {
        "CEC_B10_A1"
    };
    let root = PathBuf::from(std::env::var_os(format!("{prefix}_AREA")).expect("selected primary"));
    let run_root = if let Some(selected) = current_selection {
        selected.root
    } else if enrollment_fixture {
        cec_core::pndr_dpos_b10_a6_binding::ENROLLMENT_RUN_ROOT
    } else if wide_fixture {
        cec_core::pndr_dpos_b10_a6_binding::WIDE_RUN_ROOT
    } else if owner_frontier_fixture {
        cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_RUN_ROOT
    } else if target_fixture {
        cec_core::pndr_dpos_b10_a6_binding::RUN_ROOT
    } else if descendants_fixture {
        cec_core::pndr_dpos_b10_a5_binding::RUN_ROOT
    } else if move_fixture {
        cec_core::pndr_dpos_b10_a4_binding::RUN_ROOT
    } else if partial_fixture {
        cec_core::pndr_dpos_b10_a3_binding::RUN_ROOT
    } else if reserve_fixture {
        cec_core::pndr_dpos_b10_a2_binding::RUN_ROOT
    } else {
        a1::RUN_ROOT
    };
    let schema = if owner_frontier_fixture {
        cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_DESCRIPTOR_SCHEMA
    } else {
        a1::DESCRIPTOR_SCHEMA
    };
    let permit_schema = if owner_frontier_fixture {
        cec_core::pndr_dpos_b10_a6_binding::OWNER_FRONTIER_AUTHORIZATION_SCHEMA
    } else if target_fixture {
        cec_core::pndr_dpos_b10_a6_binding::AUTHORIZATION_SCHEMA
    } else {
        a1::AUTHORIZATION_SCHEMA
    };
    let profile = if owner_frontier_fixture {
        cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile()
    } else {
        a1::profile()
    };
    assert_eq!(root, Path::new(run_root));
    assert_eq!(root.canonicalize().unwrap(), root);
    let metadata = fs::symlink_metadata(&root).unwrap();
    assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
    assert_eq!(metadata.mode() & 0o777, 0o700);
    // Reject a malformed role selection before custody provisioning, native
    // initialization, or any block/signature work consumes this invocation.
    if !enrollment_fixture {
        let _ = workers(&root);
    }
    let helper = PathBuf::from(std::env::var_os(format!("{prefix}_HELPER")).unwrap());
    let producer = PathBuf::from(std::env::var_os(format!("{prefix}_FIXTURE_BIN")).unwrap());

    let addresses = a2_h0.then(reserve_fixture::h0_addresses);
    let api_listener =
        TcpListener::bind(addresses.map_or("127.0.0.1:0".parse().unwrap(), |pair| pair.0)).unwrap();
    let api_address = api_listener.local_addr().unwrap();
    let proxy_listener =
        TcpListener::bind(addresses.map_or("127.0.0.1:0".parse().unwrap(), |pair| pair.1)).unwrap();
    let proxy_address = proxy_listener.local_addr().unwrap();
    let max_candidate = cec_nam::operation::MAX_CANDIDATE;
    let max_marker = 2 * max_candidate + cec_core::conditional::MAX_CERTIFICATE_BYTES + 24;
    if a2_h0 {
        reserve_fixture::validate_h0(&root);
    } else if zero_init {
        for absent in [
            "engine",
            "public/engine-genesis.json",
            "public/blocks",
            "native-init-result.json",
            "authorization.json",
            "owner",
            "claimant",
        ] {
            assert!(
                !root.join(absent).exists(),
                "zero-init requires absence of native/financial effects"
            );
        }
        let names = fs::read_dir(root.join("public"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(names, vec![std::ffi::OsString::from("staking")]);
        let decisions = fs::read_dir(root.join("driver-decisions"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(
            decisions,
            vec![std::ffi::OsString::from("0000-request.json")]
        );
        assert!(root.join("EXECUTION-STARTED.json").is_file());
        let bounds: Value =
            serde_json::from_slice(&fs::read(root.join("EXECUTION-BOUNDS.json")).unwrap()).unwrap();
        assert_eq!(bounds["profile"], hex::encode(profile));
        assert_eq!(bounds["work_seconds"], 1500);
        assert_eq!(bounds["cleanup_seconds"], 300);
    } else {
        retain_json(
            &root.join("EXECUTION-STARTED.json"),
            &json!({"schema":"cec-b10-a1-fresh-v1","runtime_seconds":1800,"cleanup_seconds":300,"scope":"signed-offline component, not live consensus","helper_sha256":hex::encode(Sha256::digest(fs::read(&helper).unwrap())),"producer_sha256":hex::encode(Sha256::digest(fs::read(&producer).unwrap()))}),
        );
        retain_json(
            &root.join("EXECUTION-BOUNDS.json"),
            &json!({"profile":hex::encode(profile),"work_seconds":1500,"cleanup_seconds":300,"scope":"signed scripted component; no live elapsed maturity"}),
        );
        for name in [
            "custody",
            "genesis-signing",
            "requests",
            "controls",
            "public",
        ] {
            private_dir(&root.join(name));
        }
    }
    let custody = root.join("custody");
    let identities = (0..4)
        .map(|i| {
            if retained {
                ProvisionedIdentity::open_unbound(&config(&root, i).identity).unwrap()
            } else {
                ProvisionedIdentity::provision(&config(&root, i).identity).unwrap()
            }
        })
        .collect::<Vec<_>>();
    let public: [_; 4] = std::array::from_fn(|i| identities[i].public_key());
    let retained_seed = |name: &str| -> [u8; 32] {
        if retained {
            let path = custody.join(name);
            let meta = fs::symlink_metadata(&path).unwrap();
            assert!(meta.is_file() && !meta.file_type().is_symlink() && meta.mode() & 0o077 == 0);
            fs::read(path).unwrap().try_into().unwrap()
        } else {
            fresh(&custody, name)
        }
    };

    let native: [_; 4] = std::array::from_fn(|i| {
        SigningKey::from_bytes(&retained_seed(&format!("native-{i}.seed")))
    });
    let operators: [_; 4] = std::array::from_fn(|i| {
        SigningKey::from_bytes(&retained_seed(&format!("operator-{i}.seed")))
    });
    let finalizer = SigningKey::from_bytes(&retained_seed("finalizer.seed"));
    let issuer = SigningKey::from_bytes(&retained_seed("issuer.seed"));
    let target_seed = retained_seed("target-owner.seed");
    let successor = SigningKey::from_bytes(&retained_seed("unused-successor.seed"));
    let seed = zeroize::Zeroizing::new(retained_seed("owner.seed"));
    let spend = crate::nam_spending_secret(&seed).unwrap();
    let bond_seed =
        delegation_fixture.then(|| zeroize::Zeroizing::new(retained_seed("bond-owner.seed")));
    let bond = crate::nam_spending_secret(bond_seed.as_deref().unwrap_or(&seed)).unwrap();
    retain(&custody.join("bond.secret"), &bond.bytes());
    let owner = FieldBytes::from_field(note::owner(spend.field()).unwrap());
    let keys = financial::OperationalEntryFixtureKeys {
        operators: &operators,
        finalizer: &finalizer,
        bond_secret: bond,
        network: retained_seed("network.id"),
    };
    let saved_profile = retained
        .then(|| cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap());
    let artifacts = if let Some(profile) = &saved_profile {
        profile.artifacts()
    } else {
        Arc::new(Artifacts::derive().unwrap())
    };
    let mut sink = |purpose: &str, public: [u8; 32], message: &[u8], signature: Option<&[u8]>| {
        let suffix = if signature.is_some() {
            "response"
        } else {
            "request"
        };
        if purpose.starts_with("transport-key-") && signature.is_none() {
            retain(
                &root.join(format!("genesis-signing/{purpose}.{suffix}")),
                message,
            );
        } else {
            work_budget();
            retain_json(
                &root.join(format!("genesis-signing/{purpose}.{suffix}")),
                &json!({"public":hex::encode(public),"message":hex::encode(message),"signature":signature.map(hex::encode)}),
            );
        }
    };
    let target_owner = FieldBytes::from_field(
        note::owner(crate::nam_spending_secret(&target_seed).unwrap().field()).unwrap(),
    );
    let (mut fixture, plan) = if retained {
        let profile = saved_profile.as_ref().unwrap();
        let genesis_bytes = fs::read(root.join("nam-genesis.bin")).unwrap();
        let trust = profile.trust().clone();
        let genesis =
            cec_nam::genesis::Genesis::authenticate(&genesis_bytes, &trust.genesis).unwrap();
        let descriptor = fs::read(root.join("descriptor.json")).unwrap();
        assert_eq!(cec_ledger::descriptor_digest(&descriptor), trust.descriptor);
        let plan_bytes = fs::read(root.join("partition-plan.bin")).unwrap();
        // Genesis authentication above owns all signatures and proofs. Locate
        // its exact already-authenticated embedded plan without proving again.
        let mut r =
            cec_core::wire::Reader::new(&genesis_bytes, cec_nam::genesis::MAX_ARTIFACT_BYTES)
                .unwrap();
        assert_eq!(r.take(5).unwrap(), b"NAMI2");
        for _ in 0..3 {
            r.bytes(cec_nam::genesis::MAX_ARTIFACT_BYTES).unwrap();
        }
        r.fixed::<32>().unwrap();
        r.fixed::<32>().unwrap();
        assert_eq!(
            r.bytes(cec_nam::genesis::MAX_ARTIFACT_BYTES).unwrap(),
            plan_bytes.as_slice()
        );
        let plan = base::gp::Plan::decode(&plan_bytes).unwrap();
        (
            base::Fixture {
                artifacts: artifacts.clone(),
                prover: base::Prover::new(artifacts.clone()).unwrap(),
                genesis,
                genesis_bytes,
                trust,
                descriptor,
            },
            plan,
        )
    } else if delegation_fixture {
        financial::fixture_with_retained_delegation_funding(
            &public,
            artifacts.clone(),
            &native,
            &keys,
            owner,
            target_owner,
            spend,
            &mut sink,
        )
    } else if wide_fixture {
        financial::fixture_with_retained_commission_rates(
            &public,
            artifacts.clone(),
            &native,
            &keys,
            owner,
            target_owner,
            1_000_000,
            &mut sink,
        )
    } else {
        financial::fixture_with_retained_commission_funding(
            &public,
            artifacts.clone(),
            &native,
            &keys,
            owner,
            target_owner,
            &mut sink,
        )
    };
    assert_eq!(fixture.genesis.partition().pools().len(), 4);
    for pool in fixture.genesis.partition().pools() {
        let rate = if wide_fixture { 1_000_000 } else { 250_000 };
        assert_eq!(pool.registration.initial_commission, rate);
        assert_eq!(pool.registration.commission, rate);
        assert_eq!(pool.registration.maximum_commission, rate);
    }
    if retained {
        let descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
        assert_eq!(descriptor["schema_version"], schema);
        assert_eq!(
            descriptor["staking"]["local_profile_hex"],
            hex::encode(profile)
        );
    } else {
        let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
        descriptor["schema_version"] = json!(schema);
        descriptor["staking"]["local_profile_hex"] = json!(hex::encode(profile));
        descriptor["staking"]["trust_seconds"] = json!(5 * 86400);
        descriptor["staking"]["evidence_seconds"] = json!(6 * 86400);
        descriptor["staking"]["unbonding_seconds"] = json!(7 * 86400);
        fixture.descriptor = cec_core::cj::encode(&descriptor).unwrap();
        fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
    }
    retain(&root.join("descriptor.json"), &fixture.descriptor);
    retain(&root.join("nam-genesis.bin"), &fixture.genesis_bytes);
    retain(&root.join("partition-plan.bin"), &plan.encode().unwrap());
    retain_json(
        &root.join("initialization-trust.json"),
        &json!({
            "genesis_artifact":hex::encode(fixture.trust.genesis.artifact),
            "proof":hex::encode(fixture.trust.genesis.proof),
            "policy":hex::encode(fixture.trust.genesis.policy),
            "descriptor":hex::encode(fixture.trust.descriptor)
        }),
    );

    let profile_root = root.join("proof-profile");
    if !retained {
        private_dir(&profile_root);
    } else {
        assert!(profile_root.is_dir());
    }
    retain_json(
        &profile_root.join("initialization-trust.json"),
        &json!({"schema":"cec-nam-initialization-trust-v1",
                "genesis_artifact":hex::encode(fixture.trust.genesis.artifact),
                "proof":hex::encode(fixture.trust.genesis.proof),
                "policy":hex::encode(fixture.trust.genesis.policy),
                "descriptor":hex::encode(fixture.trust.descriptor)}),
    );
    retain(
        &profile_root.join("nam-parameters.bin"),
        artifacts.parameter_bytes(),
    );
    retain(
        &profile_root.join("nam-verifier.bin"),
        artifacts.verifier_bytes(),
    );
    retain(
        &profile_root.join("Cargo.lock"),
        include_bytes!("../../../Cargo.lock"),
    );

    let initial = Ledger::initialize_nam_retained(
        &NativeCrypto::new(),
        artifacts.clone(),
        &fixture.descriptor,
        &fixture.genesis_bytes,
        &fixture.trust,
        &root.join("public/staking"),
    )
    .unwrap();
    assert_eq!(
        initial.staking().unwrap().config().epoch_blocks(),
        selected::EPOCH_BLOCKS
    );
    let entitlement_count = fixture.genesis.partition().entitlements().len();
    let pool_count = fixture.genesis.partition().pools().len();
    let prepaid_claim_slots = 8 * entitlement_count + 16 * pool_count;
    assert_eq!(entitlement_count, if delegation_fixture { 7 } else { 4 });
    assert_eq!(pool_count, 4);
    assert_eq!(
        initial.staking().unwrap().native_completion_reserve(),
        prepaid_claim_slots
    );
    assert!(max_marker <= initial.descriptor().limits().max_checkpoint_bytes);
    assert_eq!(selected::MAX_ORIGINALS, 12);
    assert_eq!(selected::MAX_ADMISSION_MARKERS, 8);
    assert_eq!(selected::BLOCK_INTERVAL_MS, 12000);
    assert!(max_candidate <= initial.descriptor().limits().max_transaction_bytes);
    // The complete actual contextual entry is checked against the unchanged
    // frame ceiling before native signing; grammar ceilings are not a promise
    // to fit two worst-case standalone candidates in a single native frame.
    let mut permit = json!({"schema_version":permit_schema,"run_root":run_root,"local_profile_hex":hex::encode(profile),
        "network_id_hex":hex::encode(initial.descriptor().network_id()),"config_hash_hex":hex::encode(initial.context().config),"genesis_hash_hex":hex::encode(initial.genesis_hash()),
        "proof_profile_id_hex":hex::encode(initial.descriptor().profile_id()),"genesis_artifact_hex":hex::encode(fixture.genesis.artifact_identity()),
        "resource_policy_id_hex":hex::encode(initial.descriptor().nam_context().policy),"descriptor_id_hex":hex::encode(fixture.trust.descriptor),"owner_root":root.join("owner").to_str().unwrap(),"owner_key_hex":hex::encode(owner.bytes()),"nodes":[{"api_address":api_address.to_string()},{"api_address":proxy_address.to_string()}]});

    if target_fixture || wide_fixture || enrollment_fixture {
        permit["capability"] = json!("inactive-synthetic-local-only");
    }
    permit["claimant_root"] = json!(root.join("claimant").to_str().unwrap());
    permit["claimant_key_hex"] = json!(hex::encode(target_owner.bytes()));

    let initial_powers = powers(&initial, 1);
    let validators = native.iter().map(|key| json!({"seed_hex":hex::encode(key.to_bytes()),"power":initial_powers.iter().find(|p| p.consensus == key.verifying_key().to_bytes()).unwrap().power})).collect::<Vec<_>>();
    let app_state = EngineAppState {
        network_descriptor: fixture.descriptor.clone(),
        nam_genesis: fixture.genesis_bytes.clone(),
        config_hash: initial.context().config,
    };
    let init_request = json!({"op":"init","chain_id":initial.chain_id(),"app_state_hex":hex::encode(app_state.encode().unwrap()),"app_hash_hex":hex::encode(initial.state_hash()),
        "validators":validators,"successor_seed_hex":hex::encode(successor.to_bytes())});
    if enrollment_fixture {
        enrollment_fixture::retain_execution(&root, &init_request, &app_state.encode().unwrap());
    } else if wide_fixture {
        wide_fixture::retain_execution(&root, &init_request, &app_state.encode().unwrap());
    } else if target_fixture {
        target_fixture::retain_execution(&root, &init_request, &app_state.encode().unwrap());
    } else if descendants_fixture {
        descendants_fixture::retain_execution(&root, &init_request, &app_state.encode().unwrap());
    } else if move_fixture {
        move_fixture::retain_execution(&root, &init_request, &app_state.encode().unwrap());
    }
    if partial_fixture {
        partial_fixture::retain_execution(&root, &init_request, &app_state.encode().unwrap());
    }
    let (mut driver, init) = if a2_h0 {
        let driver = signed::Driver::with_a2_h0_continuation(
            &producer,
            &root.join("public"),
            Duration::from_secs(remaining),
        );
        let init: Value =
            serde_json::from_slice(&fs::read(root.join("native-init-result.json")).unwrap())
                .unwrap();
        (driver, init)
    } else {
        // The Go producer requires a genuinely empty public root at first init.
        // Park only this still-pristine H0 public page directory; retain its exact
        // inodes and return it immediately after the unchanged original init.
        assert_eq!(initial.height(), 0);
        let public_names = fs::read_dir(root.join("public"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(public_names, vec![std::ffi::OsString::from("staking")]);
        let parked = root.join("pristine-staking-init");
        assert!(!parked.exists());
        fs::rename(root.join("public/staking"), &parked).unwrap();
        fs::File::open(root.join("public"))
            .unwrap()
            .sync_all()
            .unwrap();
        fs::File::open(&root).unwrap().sync_all().unwrap();
        let mut driver = if zero_init {
            signed::Driver::with_a1_zero_sign_init(
                &producer,
                &root.join("public"),
                Duration::from_secs(remaining),
            )
        } else {
            signed::Driver::with_retained_timeout(
                &producer,
                &root.join("public"),
                Duration::from_secs(remaining),
            )
        };
        let init = driver.call(init_request);
        fs::rename(&parked, root.join("public/staking")).unwrap();
        fs::File::open(root.join("public"))
            .unwrap()
            .sync_all()
            .unwrap();
        fs::File::open(&root).unwrap().sync_all().unwrap();
        (driver, init)
    };
    retain_json(&root.join("native-init-result.json"), &init);
    if !a2_h0 {
        private_dir(&root.join("engine"));
        private_dir(&root.join("engine/config"));
    }
    let engine = root.join("engine/config/genesis.json");
    retain(
        &engine,
        &fs::read(root.join("public/engine-genesis.json")).unwrap(),
    );
    permit["engine_genesis_sha256"] = init["genesis_sha256"].clone();
    permit["execution"] = json!({"max_native_height":if wide_fixture { cec_core::pndr_dpos_b10_a6_binding::WIDE_MAX_HEIGHT } else { 64 },"max_fresh_work":if enrollment_fixture { 3 } else { 2 },"max_originals":12,"max_admission_markers":8,"work_seconds":1500,"cleanup_seconds":300});
    let authorization = cec_core::cj::encode(&permit).unwrap();
    retain(&root.join("authorization.json"), &authorization);
    let rpc = signed::PublicRpc::new(root.join("public/blocks"));
    // The offline verifier remains separately selected for signed replay;
    // actual ABCI callbacks use only the pinned local signed-history RPC.
    let mut operational_genesis = ApplicationGenesis::load_b10_retained_local(
        &helper,
        &engine,
        &root.join("public/blocks"),
        id(&init["genesis_sha256"]),
        initial.context().config,
        artifacts.clone(),
        &fixture.trust,
        &authorization,
        &root,
    )
    .unwrap();
    operational_genesis
        .bind_b10_local_rpc(&engine, id(&init["genesis_sha256"]), &rpc.url())
        .unwrap();
    let genesis = Arc::new(operational_genesis);
    let writers = identities
        .into_iter()
        .enumerate()
        .map(|(i, identity)| {
            Arc::new(
                DurableWriter::create_nam_with_limits(
                    config(&root, i),
                    identity,
                    genesis.ledger().clone(),
                    limits(),
                )
                .unwrap(),
            )
        })
        .collect();
    let mut history = History {
        root: root.clone(),
        engine,
        helper,
        genesis: genesis.clone(),
        rpc,
        driver,
        writers,
    };
    assert!(history
        .writers
        .iter()
        .all(|writer| writer.financial_handover_status().unwrap().ready));
    for (i, writer) in history.writers.iter().enumerate() {
        let status = writer.financial_handover_status().unwrap();
        assert!(
            status
                .reserved_journal_bytes
                .checked_add(16 * 1024 * 1024)
                .unwrap()
                <= status.max_journal_bytes
        );
        retain_json(
            &root.join(format!("writer-v{i}-completion-headroom.json")),
            &json!({
                "reserved_completion_bytes":status.reserved_journal_bytes,"max_journal_bytes":status.max_journal_bytes,
                "anticipated_write_bound_bytes":16 * 1024 * 1024,"remaining_handovers":status.remaining_handovers
            }),
        );
    }

    let mut h = A1History {
        inner: history,
        current: Default::default(),
    };
    h.audit_native_history();
    // Observe actual canonical mint increments while executing the cheap basic
    // gates. This is readiness inspection, not an owner cutoff/pin selection.
    let mut previous_minted = std::collections::BTreeMap::new();
    for pool in h.inner.writers[0]
        .snapshot()
        .unwrap()
        .staking()
        .unwrap()
        .pool_ids()
    {
        previous_minted.insert(pool, cec_nam::dpos::Shares::ZERO);
    }
    for gate in [1, 5, 10] {
        let observed = Instant::now();
        while h.height() < gate {
            h.advance(vec![], false, None);
            let checked = h.inner.writers[0].snapshot().unwrap();
            let state = checked.staking().unwrap();
            for (pool, previous) in &mut previous_minted {
                assert!(state.commission_rate(*pool).unwrap() > 0);
                let minted = state.diagnostics_for(*pool).unwrap().commission_units;
                assert!(
                    minted > *previous,
                    "actual signed basic block minted no commission Shares"
                );
                *previous = minted;
            }
            assert!(observed.elapsed() < Duration::from_secs(180));
        }
        retain_json(
            &root.join(format!("basic-H{gate}.json")),
            &json!({"height":gate,"elapsed_seconds":observed.elapsed().as_secs_f64()}),
        );
    }
    if enrollment_fixture {
        enrollment_fixture::run_trace(h, fixture, *seed, started).await;
        return;
    }
    if wide_fixture {
        wide_fixture::run_trace(h, *seed, finalizer, issuer, started, api_listener).await;
        return;
    }
    if target_fixture {
        target_fixture::run_trace(h, *seed, finalizer, issuer, started, api_listener).await;
        return;
    }
    if move_fixture {
        move_fixture::run_trace(h, *seed, finalizer, issuer, started, api_listener).await;
        return;
    }
    if partial_fixture {
        partial_fixture::run_trace(h, *seed, finalizer, issuer, started, api_listener).await;
        return;
    }
    if reserve_fixture {
        reserve_fixture::run_trace(h, *seed, finalizer, issuer, started, api_listener).await;
        return;
    }
    preflight(&h);
    run_trace(
        h,
        *seed,
        finalizer,
        issuer,
        target_seed,
        started,
        api_listener,
    )
    .await;
}

pub(super) fn audit_target_current_public_bootstrap() {
    current_fixture::audit_retained_public_bootstrap();
}

pub(super) fn audit_target_history_public_full_replay() {
    current_fixture::audit_retained_public_full_replay();
}

pub(super) async fn audit_wide_h20_no_signing_recovery() {
    wide_resume::run(true).await;
}
pub(super) async fn continue_wide_h20() {
    wide_resume::run(false).await;
}

pub(super) async fn audit_wide_h65_no_signing_recovery() {
    wide_resume::run_h65(true).await;
}
pub(super) async fn continue_wide_h65() {
    wide_resume::run_h65(false).await;
}

pub(super) async fn audit_wide_published_h65_no_signing_recovery() {
    wide_resume::run_published_h65(true).await;
}
pub(super) async fn continue_wide_published_h65() {
    wide_resume::run_published_h65(false).await;
}

pub(super) async fn audit_wide_h72_no_signing_recovery() {
    wide_resume::run_h72(true).await;
}
pub(super) async fn continue_wide_h72() {
    wide_resume::run_h72(false).await;
}

pub(super) async fn audit_enrollment_h20_pending21_no_signing_recovery() {enrollment_resume::run(true).await;}
pub(super) async fn continue_enrollment_h20_pending21() {enrollment_resume::run(false).await;}

pub(super) fn audit_enrollment_public_current() {enrollment_public_audit::run();}

pub(super) async fn audit_enrollment_h21_signed22_no_signing_recovery() {
    enrollment_resume::run_h21(true).await;
}
pub(super) async fn continue_enrollment_h21_signed22() {
    enrollment_resume::run_h21(false).await;
}
