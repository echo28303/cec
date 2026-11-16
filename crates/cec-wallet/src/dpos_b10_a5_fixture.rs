//! One independently authorized A5 cross-pool Move. Original custody and
//! immutable H settlement are retained through E and ordinary owner realization.
use super::*;
use cec_core::pndr_dpos_b10_a5_binding as a5;
use cec_nam::dpos::{Action, Class, Units};
const FAILED_INVOCATION_01: &str =
    "42dac39c664dc999850d863e6fd72f8a53377e84b89a1452608bba851723f0ec";
const FAILED_TERMINAL_01: &str = "25786951e8685e7ca04d2875f1fd5f1ea239abc855a2d09d0559f83ab6c81f69";
const ZERO_EFFECT_02: &str = "8a934ca778b347642d4db3fd81818f814080327c6ce0d2aff47e54cf2e614660";
fn private_digest(path: &Path) -> String {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .unwrap();
    let meta = file.metadata().unwrap();
    assert!(
        meta.is_file()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o777 == 0o600
            && meta.nlink() == 1
            && meta.len() <= 8192
    );
    let mut raw = Vec::new();
    file.read_to_end(&mut raw).unwrap();
    hex::encode(Sha256::digest(raw))
}
pub(super) fn remaining_work() -> u64 {
    let path = PathBuf::from(std::env::var_os("CEC_B10_A5_INVOCATION_PATH").unwrap());
    let root = Path::new(a5::RUN_ROOT);
    let sequence = if path == root.join("invocations/02.json") {
        2
    } else {
        1
    };
    if sequence == 2 {
        assert_eq!(
            std::env::var("CEC_B10_A5_ZERO_EFFECT_02").unwrap(),
            ZERO_EFFECT_02
        );
        assert_eq!(
            private_digest(&root.join("invocations/01.json")),
            FAILED_INVOCATION_01
        );
        assert_eq!(
            private_digest(&root.parent().unwrap().join("control/native01-end.json")),
            FAILED_TERMINAL_01
        );
        // First invocation refused its schema before any custody or INIT. Only
        // this unchanged unused root can start the sole primary in invocation02.
        let mut names = fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(
            names,
            vec![
                std::ffi::OsString::from("invocations"),
                std::ffi::OsString::from("worker-roles.json")
            ]
        );
    }
    assert_eq!(path, root.join(format!("invocations/{sequence:02}.json")));
    let meta = fs::symlink_metadata(&path).unwrap();
    assert!(meta.is_file() && !meta.file_type().is_symlink());
    assert_eq!(meta.mode() & 0o777, 0o600);
    assert_eq!(meta.nlink(), 1);
    assert_eq!(meta.uid(), unsafe { libc::geteuid() });
    let raw = fs::read(path).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&raw)),
        std::env::var("CEC_B10_A5_INVOCATION_SHA256").unwrap()
    );
    let value = cec_core::cj::parse(&raw, 8192).unwrap();
    assert_eq!(cec_core::cj::encode(&value).unwrap(), raw);
    let fields = cec_core::cj::exact_fields(
        &value,
        &[
            "schema",
            "run_root",
            "source_commit",
            "sequence",
            "not_before_unix",
            "work_expires_unix",
            "expires_unix",
            "max_native_height",
            "max_fresh_work",
            "max_originals",
            "max_admission_markers",
            "max_handovers",
        ],
    )
    .unwrap();
    assert_eq!(fields["schema"], "cec-dpos-b10-a5-invocation-v1");
    assert_eq!(fields["run_root"], a5::RUN_ROOT);
    assert_eq!(
        fields["source_commit"],
        std::env::var("CEC_B10_A5_SOURCE_COMMIT").unwrap()
    );
    assert_eq!(fields["sequence"], sequence);
    for (key, expected) in [
        ("max_native_height", 64),
        ("max_fresh_work", 2),
        ("max_originals", 12),
        ("max_admission_markers", 8),
        ("max_handovers", 8),
    ] {
        assert_eq!(fields[key], expected);
    }
    let start = fields["not_before_unix"].as_u64().unwrap();
    let end = fields["work_expires_unix"].as_u64().unwrap();
    let absolute = fields["expires_unix"].as_u64().unwrap();
    assert!(end > start && end - start <= 1500);
    assert_eq!(end - start, 1500);
    assert_eq!(absolute.checked_sub(end), Some(300));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(now >= start && now < end);
    let remaining = end.checked_sub(now).unwrap().saturating_sub(1);
    assert!(remaining > 0);
    preflight_shape();
    remaining
}

fn preflight_shape() {
    let cap = cec_core::handover::Capacity::DposB03Local;
    // Adopt + Move + realization + destination exit4 + legitimate source residual2.
    let facts = 9usize;
    let certificate = 41
        + cec_core::certificate::AuthorityTag::SIZE
        + cap.max_slots().div_ceil(8)
        + cap.max_slots() * 64;
    let per = cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * certificate + 128;
    assert_eq!(per, 22_911);
    assert!(facts <= cap.max_local_payments() && facts <= cap.max_payments());
    assert!(facts * per <= cap.max_origin_dependency_bytes());
    assert!(
        facts * per <= cap.local_dependency_bytes() && facts * per <= cap.global_dependency_bytes()
    );
    assert!(2 <= a5::PRIMARY_MAX_FRESH_WORK && 3 <= a5::PRIMARY_MAX_ORIGINALS);
    assert!(41 <= a5::PRIMARY_MAX_HEIGHT && 7 <= cap.max_transitions());
    assert!(9 <= a5::PRIMARY_MAX_ORIGINALS);
    assert!(9 <= crate::wallet_store::dpos_owner_store::MAX_PLANS);
    assert!(7 + 2 < a1::MONETARY_COMPLEX_ORIGINS);
    assert!(7 + 2 < a1::MONETARY_RESIDENT_BRANCHES);
}
#[test]
fn a5_selected_dual_closure_shape_fits_unchanged_limits() {
    preflight_shape();
}

pub(super) fn retain_execution(root: &Path, init: &Value, app: &[u8]) {
    let value = json!({"schema":"cec-dpos-b10-a5-execution-v1","run_root":a5::RUN_ROOT,
      "source_commit":std::env::var("CEC_B10_A5_SOURCE_COMMIT").unwrap(),
      "local_profile_hex":hex::encode(a1::profile()),
      "init_request_sha256":hex::encode(Sha256::digest(serde_json::to_vec(init).unwrap())),
      "app_state_sha256":hex::encode(Sha256::digest(app)),"max_native_height":64,
      "max_fresh_work":2,"max_originals":12,"max_admission_markers":8,"max_handovers":8});
    retain(
        &root.join("execution.json"),
        &cec_core::cj::encode(&value).unwrap(),
    );
}

pub(super) fn selected(root: &Path) -> bool {
    root == Path::new(a5::RUN_ROOT)
}

pub(super) fn check_capacity(h: &A1History, bytes: &[u8], action: Action) {
    let completion = !matches!(action, Action::Adopt | Action::RequestMove);
    if action == Action::RequestExit {
        partial_fixture::low_space_refuses(&h.inner, bytes);
    }
    let tx = Candidate::decode(bytes).unwrap().identity().unwrap();
    let mut quotes = Vec::new();
    for writer in &h.inner.writers {
        let retained_original = writer.financial_candidate_status(tx).unwrap().payment_known;
        let (future, padding, cap, refusal, fresh) =
            writer.test_retained_claim_capacity_quote(bytes).unwrap();
        assert_eq!(cap, 16);
        assert!(refusal.is_none());
        assert_eq!(
            fresh,
            !completion && !retained_original,
            "Move descendants must be prepaid before certification"
        );
        assert!(!padding);
        let status = writer.financial_handover_status().unwrap();
        assert!(status.ready && status.lifetime_known_originals + future <= cap);
        assert!(
            status
                .reserved_journal_bytes
                .checked_add(16 * 1024 * 1024)
                .unwrap()
                <= status.max_journal_bytes
        );
        quotes.push(
            json!({"future":future,"fresh":fresh,"retained_original":retained_original,"known":status.lifetime_known_originals,
            "reserved_bytes":status.reserved_journal_bytes,"max_bytes":status.max_journal_bytes,
            "remaining_handovers":status.remaining_handovers}),
        );
    }
    retain_json(
        &h.inner.root.join(format!(
            "capacity-before-{}-{}.json",
            h.height() + 1,
            action as u8
        )),
        &json!({"action":action as u8,"prepaid":completion,"writers":quotes}),
    );
}

fn claim(owner: &mut CurrentWallet, id: &cec_nam::note::FieldBytes) -> cec_nam::dpos::Claim {
    owner
        .wallet
        .store
        .dpos_claim(&id.bytes())
        .unwrap()
        .opening()
        .unwrap()
}

fn refuses(
    owner: &mut CurrentWallet,
    input: &cec_nam::note::FieldBytes,
    action: Action,
    units: Option<u128>,
) {
    let state = owner.view.staking().unwrap().unwrap();
    assert!(
        crate::dpos_owner::continuation_witness(
            &state,
            owner.wallet.nam_secret().unwrap(),
            vec![claim(owner, input)],
            action,
            units,
            owner.genesis.ledger().descriptor().nam_context().identity(),
            owner.view.root()
        )
        .is_err()
    );
}

pub(super) async fn complete(
    mut h: A1History,
    mut owner: CurrentWallet,
    started: Instant,
    lot: cec_ledger::staking::MoveResult,
    realized: cec_nam::dpos::Statement,
    activation: cec_ledger::staking::MoveActivation,
) {
    let root = h.inner.root.clone();
    let deadline = lifetime_work_deadline();
    preflight_shape();
    let dest = realized
        .outputs
        .iter()
        .find(|(_, m)| m.pool == lot.destination && m.class == Class::Active)
        .unwrap()
        .clone();
    let source = realized
        .outputs
        .iter()
        .find(|(_, m)| m.pool == lot.source.pool && m.class == Class::Exit)
        .unwrap()
        .clone();
    let q = lot.quote.as_ref().unwrap();
    assert_eq!(realized.outputs.len(), 2);
    assert!(q.residual.get() >= 4096);
    assert_eq!(source.1.maturity_seconds, activation.maturity_seconds);
    assert_eq!(source.1.effective_height, activation.effective_height);
    refuses(&mut owner, &source.0, Action::Settle, None);
    refuses(
        &mut owner,
        &source.0,
        Action::RequestExit,
        Some(source.1.units.get()),
    );
    refuses(&mut owner, &dest.0, Action::RealizeExit, None);
    refuses(&mut owner, &dest.0, Action::Redeem, None);
    // First scripted jump lets the original source mature. Destination E32 is
    // subsequently authenticated at its own actual signed time; no clock reset.
    let clear = u64::try_from(activation.maturity_seconds)
        .unwrap()
        .max(activation.liability_deadline + 1);
    let age1 = clear.checked_sub(seconds(27, 0)).unwrap();
    let (request, _, _) = execute(
        &mut owner,
        &mut h,
        Command::Request {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(dest.0.bytes()),
            units: dest.1.units.get(),
        },
        27,
        age1,
    )
    .await;
    assert_eq!(request.action, Action::RequestExit);
    assert_eq!(request.outputs.len(), 1);
    let pending = request.outputs[0].clone();
    refuses(&mut owner, &pending.0, Action::RealizeExit, None);
    let (source_closed, _, _) = execute(
        &mut owner,
        &mut h,
        Command::Close {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(source.0.bytes()),
        },
        29,
        age1,
    )
    .await;
    assert!(source_closed.inputs[0] == source.1);
    let (source_redeem, _, source_bytes) = execute(
        &mut owner,
        &mut h,
        Command::Redeem {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(source_closed.outputs[0].0.bytes()),
        },
        31,
        age1,
    )
    .await;
    assert!(source_redeem.payout_atoms > 0);
    // H32 is E; H33 authenticates it for the normal owner before any new proof.
    h.advance(vec![], false, Some(seconds(33, age1)));
    owner
        .advance_to_until(&NativeCrypto::new(), 32, None, deadline)
        .unwrap();
    let e = owner.view.staking().unwrap().unwrap();
    let exit = e.result(pending.1.reservation).unwrap().clone();
    assert_eq!(exit.effective_height, 32);
    assert_eq!(exit.effective_seconds, seconds(32, age1));
    assert_eq!(exit.metadata.move_lineage, dest.1.move_lineage);
    assert!(e.closure_metadata(&exit.metadata).is_err());
    assert!(e.redeemed_metadata(&exit.metadata).is_err());
    let clear2 = u64::try_from(exit.metadata.maturity_seconds)
        .unwrap()
        .max(exit.liability_deadline + 1);
    let age2 = clear2.checked_sub(seconds(34, 0)).unwrap();
    assert!(age2 > age1);
    let (exit_realized, _, _) = execute(
        &mut owner,
        &mut h,
        Command::Realize {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(pending.0.bytes()),
        },
        34,
        age2,
    )
    .await;
    assert!(exit_realized.outputs[0].1 == exit.metadata);
    let (dest_closed, _, _) = execute(
        &mut owner,
        &mut h,
        Command::Close {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(exit_realized.outputs[0].0.bytes()),
        },
        36,
        age2,
    )
    .await;
    let (dest_redeem, _, dest_bytes) = execute(
        &mut owner,
        &mut h,
        Command::Redeem {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(dest_closed.outputs[0].0.bytes()),
        },
        38,
        age2,
    )
    .await;
    assert!(dest_redeem.payout_atoms > 0);
    assert_eq!(h.height(), 39);
    audit_accounting(&h, &lot, &source_redeem, &dest_redeem, &exit);
    audit_replay(&mut h, 39, age2, deadline);
    owner
        .advance_to_until(&NativeCrypto::new(), 39, None, deadline)
        .unwrap();
    let plans = owner.wallet.store.dpos_plans().unwrap();
    assert_eq!(plans.len(), 9);
    let saved = plans
        .iter()
        .map(|p| {
            let id = hex::encode(p.id);
            (
                id.clone(),
                command(&mut owner, Command::LookupPlan { plan: id.clone() }),
                command(&mut owner, Command::LookupConfirmation { plan: id.clone() }),
                candidate(&mut owner, &id),
            )
        })
        .collect::<Vec<_>>();
    owner = move_fixture::reopen_owner(owner, &root);
    assert_eq!(owner.view.height(), 39);
    let final_state = h.inner.writers[0].snapshot().unwrap();
    let mut transactions = Vec::new();
    for (id, prepared, confirmed, raw) in &saved {
        assert_eq!(
            command(&mut owner, Command::LookupPlan { plan: id.clone() }),
            *prepared
        );
        assert_eq!(
            command(&mut owner, Command::LookupConfirmation { plan: id.clone() }),
            *confirmed
        );
        assert_eq!(candidate(&mut owner, id), *raw);
        transactions.push(Candidate::decode(raw).unwrap().identity().unwrap());
        let c = Candidate::decode(raw).unwrap();
        let Kind::DposClaim { statement } = c.body.kind else {
            panic!("claim")
        };
        let s = cec_nam::dpos::Statement::decode(&statement).unwrap();
        for nf in &s.nullifiers {
            assert!(final_state.staking().unwrap().claim_spent(nf.bytes()));
        }
        // Duplicate original/descendant proposals cannot create a second effect.
        assert!(final_state.staking().unwrap().check(&s).is_err());
    }
    let mut payouts = Vec::new();
    for (branch, redeem, raw) in [
        ("source", &source_redeem, &source_bytes),
        ("destination", &dest_redeem, &dest_bytes),
    ] {
        payouts.push(audit_payout(&mut owner, &final_state, branch, redeem, raw));
    }
    let mut counts = Vec::new();
    let mut writer_final = Vec::new();
    for i in 0..4 {
        let status = h.inner.writers[i].financial_handover_status().unwrap();
        assert_eq!(status.lifetime_known_originals, 9);
        assert_eq!(status.completed_handovers, 7);
        assert_eq!(status.remaining_handovers, 1);
        let duties = transactions
            .iter()
            .map(|tx| h.inner.writers[i].historical_payment_duties(*tx).unwrap())
            .collect::<Vec<_>>();
        h.inner.reopen(i);
        assert_eq!(
            h.inner.writers[i].snapshot().unwrap().state_hash(),
            final_state.state_hash()
        );
        assert_eq!(
            h.inner.writers[i]
                .financial_handover_status()
                .unwrap()
                .lifetime_known_originals,
            status.lifetime_known_originals
        );
        for (tx, duty) in transactions.iter().zip(duties) {
            assert!(h.inner.writers[i].historical_payment_duties(*tx).unwrap() == duty);
        }
        let durable = h.inner.writers[i].status().unwrap();
        writer_final.push(json!({"writer":i,"originals":status.lifetime_known_originals,
            "handovers":status.completed_handovers,"remaining_handovers":status.remaining_handovers,
            "reserve_count":durable.reserve_count,"reserve_budget":durable.reserve_budget,
            "durable_sequence":durable.durable_sequence,"reserved_completion_bytes":status.reserved_journal_bytes}));
        counts.push(status.lifetime_known_originals);
    }
    for height in [31, 38] {
        let record = h.inner.writers[0]
            .checkpoint_record(height)
            .unwrap()
            .unwrap();
        for w in &h.inner.writers {
            let before = w.status().unwrap().durable_sequence;
            w.commit_checkpoint(height, record.input_hash).unwrap();
            assert_eq!(w.status().unwrap().durable_sequence, before);
            assert_eq!(w.snapshot().unwrap().state_hash(), final_state.state_hash());
        }
    }
    h.inner.driver.finish();
    retain_json(
        &root.join("ordinary-payouts.json"),
        &json!({"payouts":payouts,"writers":writer_final,"owner_F":39,"durable_reopen":true,"no_private_openings_exported":true}),
    );
    retain_json(
        &root.join("RESULT.json"),
        &json!({"status":"A5_RETAINED_MOVE_DESCENDANTS_DUAL_PAYOUT_PASS",
        "H":20,"H_plus_1":21,"Move_E":22,"Move_E_seconds":activation.effective_seconds,
        "Move_maturity":activation.maturity_seconds.to_string(),"Move_liability_deadline":activation.liability_deadline,
        "RealizeMove":25,"destination_RequestExit":27,"source_Close":29,"source_Redeem":31,
        "destination_E":32,"destination_E_seconds":exit.effective_seconds,"destination_maturity":exit.metadata.maturity_seconds.to_string(),
        "destination_liability_deadline":exit.liability_deadline,"destination_Realize":34,"destination_Close":36,"destination_Redeem":38,
        "F":39,"signed_follow_on":40,"next_authority":41,"component_age_offsets":[age1,age2],"component_time_only":true,
        "owner_originals":9,"writer_original_counts":counts,"source_residual_quanta":q.residual.get(),
        "source_payout_atoms":source_redeem.payout_atoms,"source_carry_quanta":source_redeem.outputs[0].1.units.get().to_string(),
        "destination_exit_quanta":exit.metadata.units.get().to_string(),"destination_payout_atoms":dest_redeem.payout_atoms,
        "destination_carry_quanta":dest_redeem.outputs[0].1.units.get().to_string(),"seconds":started.elapsed().as_secs_f64()}),
    );
}

fn audit_payout(
    owner: &mut CurrentWallet,
    state: &Ledger,
    branch: &str,
    redeem: &cec_nam::dpos::Statement,
    raw: &[u8],
) -> Value {
    let tx = Candidate::decode(raw).unwrap().identity().unwrap();
    let notes = owner.wallet.store.nam_notes(None, 128).unwrap();
    let note = notes
        .iter()
        .find(|n| n.origin == tx && n.output_index == 0)
        .unwrap();
    let opening = note.opening().unwrap();
    assert_eq!(opening.amount, redeem.payout_atoms);
    assert_eq!(opening.asset, NATIVE);
    assert!(opening.owner == owner.wallet.nam_owner().unwrap());
    assert!(
        opening
            .nullifier(owner.wallet.nam_secret().unwrap().field())
            .unwrap()
            .bytes()
            == note.nullifier
    );
    assert!(Some(opening.commitment().unwrap()) == redeem.payout_commitment);
    assert!(state.commitments()[note.position as usize] == note.commitment);
    assert!(owner.view.spend(&note.nullifier).unwrap().is_none());
    assert!(
        !owner
            .wallet
            .store
            .lock_data(&note.nullifier)
            .unwrap()
            .is_some()
    );
    let carry = claim(owner, &redeem.outputs[0].0);
    assert!(carry.metadata == redeem.outputs[0].1);
    assert!(carry.metadata.class == Class::Mature);
    let nf = carry
        .nullifier(
            state.staking().unwrap().binding(),
            cec_nam::dpos::Artifacts::profile(),
            owner.wallet.nam_secret().unwrap().field(),
        )
        .unwrap();
    assert!(!state.staking().unwrap().claim_spent(nf.bytes()));
    assert!(!owner.wallet.store.dpos_claim_locked(&nf.bytes()).unwrap());
    json!({"branch":branch,"amount":opening.amount,"position":note.position,"carry_quanta":carry.metadata.units.get().to_string(),
        "native_asset_owner_commitment_nullifier_unspent_unlocked":true,"carry_owned_unspent_unlocked":true})
}

fn audit_accounting(
    h: &A1History,
    lot: &cec_ledger::staking::MoveResult,
    source: &cec_nam::dpos::Statement,
    dest: &cec_nam::dpos::Statement,
    exit: &cec_ledger::staking::ExitResult,
) {
    let state = h.inner.writers[0].snapshot().unwrap();
    let initial = h.inner.genesis.ledger();
    assert_eq!(state.height(), 39);
    assert_eq!(state.applied().len() - initial.applied().len(), 9);
    assert_eq!(
        state.committed_payments().len() - initial.committed_payments().len(),
        9
    );
    let paid_atoms = source.payout_atoms.checked_add(dest.payout_atoms).unwrap();
    let q = lot.quote.as_ref().unwrap();
    assert_eq!(q.cost.checked_add(q.residual).unwrap(), q.assets);
    assert_eq!(
        u128::from(source.payout_atoms) * 4096 + source.outputs[0].1.units.get(),
        u128::from(q.residual.get())
    );
    assert_eq!(
        u128::from(dest.payout_atoms) * 4096 + dest.outputs[0].1.units.get(),
        exit.metadata.units.get()
    );
    let subsidy =
        state.registry().native().future_issued - initial.registry().native().future_issued;
    assert_eq!(subsidy, 39 * 4_000_000);
    assert_eq!(state.issued() - initial.issued(), subsidy);
    assert!(state.registry().tokens() == initial.registry().tokens());
    assert_eq!(
        state.registry().native().genesis_issued,
        initial.registry().native().genesis_issued
    );
    assert_eq!(state.fees(), 0);
    assert!(state.fee_holdings().values().all(|h| h.amount == 0));
    let mut funded = 0u128;
    let mut paid = 0u128;
    let mut pools = Vec::new();
    for pool in state.staking().unwrap().pool_ids() {
        let before = initial.staking().unwrap().diagnostics_for(pool).unwrap();
        let after = state.staking().unwrap().diagnostics_for(pool).unwrap();
        let assets = |d: &cec_ledger::staking::Diagnostics| {
            u128::from(d.backing.get())
                + u128::from(d.commission_reserve.get())
                + u128::from(d.held_reserve.get())
                + u128::from(d.unbonded.get())
                + d.paid_native
        };
        let reward = after.funded_rewards - before.funded_rewards;
        let transfer_in = after.transfer_in - before.transfer_in;
        let transfer_out = after.transfer_out - before.transfer_out;
        assert_eq!(
            assets(&after) + transfer_out,
            assets(&before) + reward + transfer_in
        );
        assert_eq!(
            transfer_in,
            if pool == lot.destination {
                u128::from(q.cost.get())
            } else {
                0
            }
        );
        assert_eq!(
            transfer_out,
            if pool == lot.source.pool {
                u128::from(q.cost.get())
            } else {
                0
            }
        );
        let delta_paid = after.paid_native - before.paid_native;
        if pool == lot.source.pool {
            assert_eq!(delta_paid, u128::from(source.payout_atoms) * 4096);
        } else if pool == lot.destination {
            assert_eq!(delta_paid, u128::from(dest.payout_atoms) * 4096);
        } else {
            assert_eq!(delta_paid, 0);
        }
        funded += reward;
        paid += delta_paid;
        pools.push(json!({"pool":hex::encode(pool),"backing":after.backing.get(),"supply":after.operator_units.get()+after.delegator_units.get()+after.commission_units.get(),"funded_quanta":reward.to_string(),"paid_quanta":delta_paid.to_string(),"transfer_in":transfer_in.to_string(),"transfer_out":transfer_out.to_string()}));
    }
    assert_eq!(funded, subsidy * 4096);
    assert_eq!(paid, u128::from(paid_atoms) * 4096);
    assert_eq!(state.staking().unwrap().funded_subsidy_atoms(), subsidy);
    assert_eq!(state.staking().unwrap().funded_fee_atoms(), 0);
    for height in 1..=39 {
        let f = state.staking().unwrap().funding_record(height).unwrap();
        assert_eq!(f.reward_atoms, 4_000_000);
        assert_eq!(f.fee_atoms, 0);
    }
    let mut inputs = std::collections::BTreeSet::new();
    let mut outputs = std::collections::BTreeSet::new();
    for committed in state
        .committed_payments()
        .iter()
        .skip(initial.committed_payments().len())
    {
        let p = committed.payment();
        assert_eq!(p.fee(), 0);
        for nf in p.nullifiers() {
            assert!(inputs.insert(*nf));
            assert_eq!(state.spends().get(nf), Some(p.tx_id()));
        }
        for cm in p.commitments() {
            assert!(outputs.insert(*cm));
        }
    }
    assert_eq!(inputs.len(), 8);
    assert_eq!(outputs.len(), 2);
    assert_eq!(state.spends().len() - initial.spends().len(), inputs.len());
    assert_eq!(
        state.tree_size() - initial.tree_size(),
        outputs.len() as u64
    );
    retain_json(
        &h.inner.root.join("exact-accounting.json"),
        &json!({"transactions":9,"native_inputs":8,"native_outputs":2,
        "subsidy_atoms":subsidy.to_string(),"fee_atoms":0,"funded_quanta":funded.to_string(),"paid_quanta":paid.to_string(),
        "move_assets":q.assets.get(),"destination_cost":q.cost.get(),"source_residual":q.residual.get(),"pools":pools,
        "claim_appends":state.staking().unwrap().commitments().len(),
        "retained_native_completion_slots":state.staking().unwrap().native_completion_reserve(),
        "retained_block_completion_debt":state.staking().unwrap().completion_block_reserve().unwrap(),
        "source_payout_plus_carry_equals_residual":true,"destination_payout_plus_carry_equals_exit":true}),
    );
}
