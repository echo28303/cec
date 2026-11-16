//! One independently authorized A4 cross-pool Move. Original custody and
//! immutable H settlement are retained through E and ordinary owner realization.
use super::*;
use cec_core::pndr_dpos_b10_a4_binding as a4;
use cec_nam::dpos::{Action, Class, Units};
pub(super) fn remaining_work() -> u64 {
    let path = PathBuf::from(std::env::var_os("CEC_B10_A4_INVOCATION_PATH").unwrap());
    let root = Path::new(a4::RUN_ROOT);
    let sequence = 1; // Later invocations need a diagnosed exact-original route.
    assert_eq!(path, root.join(format!("invocations/{sequence:02}.json")));
    let meta = fs::symlink_metadata(&path).unwrap();
    assert!(meta.is_file() && !meta.file_type().is_symlink());
    assert_eq!(meta.mode() & 0o777, 0o600);
    assert_eq!(meta.nlink(), 1);
    assert_eq!(meta.uid(), unsafe { libc::geteuid() });
    let raw = fs::read(path).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&raw)),
        std::env::var("CEC_B10_A4_INVOCATION_SHA256").unwrap()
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
    assert_eq!(fields["schema"], "cec-dpos-b10-a4-invocation-v1");
    assert_eq!(fields["run_root"], a4::RUN_ROOT);
    assert_eq!(
        fields["source_commit"],
        std::env::var("CEC_B10_A4_SOURCE_COMMIT").unwrap()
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
    assert!(2 <= a4::PRIMARY_MAX_FRESH_WORK && 3 <= a4::PRIMARY_MAX_ORIGINALS);
    assert!(28 <= a4::PRIMARY_MAX_HEIGHT && 5 <= cap.max_transitions());
    assert!(7 + 2 < a1::MONETARY_COMPLEX_ORIGINS);
    assert!(7 + 2 < a1::MONETARY_RESIDENT_BRANCHES);
}
#[test]
fn a4_selected_full_shape_fits_unchanged_limits() {
    preflight_shape();
}

pub(super) fn retain_execution(root: &Path, init: &Value, app: &[u8]) {
    let value = json!({"schema":"cec-dpos-b10-a4-execution-v1","run_root":a4::RUN_ROOT,
      "source_commit":std::env::var("CEC_B10_A4_SOURCE_COMMIT").unwrap(),
      "local_profile_hex":hex::encode(a1::profile()),
      "init_request_sha256":hex::encode(Sha256::digest(serde_json::to_vec(init).unwrap())),
      "app_state_sha256":hex::encode(Sha256::digest(app)),"max_native_height":64,
      "max_fresh_work":2,"max_originals":12,"max_admission_markers":8,"max_handovers":8});
    retain(
        &root.join("execution.json"),
        &cec_core::cj::encode(&value).unwrap(),
    );
}

pub(super) async fn run_trace(
    h: A1History,
    seed: [u8; 32],
    finalizer: SigningKey,
    issuer: SigningKey,
    started: Instant,
    api: TcpListener,
) {
    let root = h.inner.root.clone();
    assert!(root == Path::new(a4::RUN_ROOT) || descendants_fixture::selected(&root));
    let genesis = h.inner.genesis.clone();
    let blocks = root.join("public/blocks");
    let deadline = lifetime_work_deadline();
    // This zero-fee staking path has no contacted recipient. Use normal
    // protected creation directly; contact setup cannot grant staking rights.
    private_dir(&root.join("owner"));
    let (mut wallet, mut view) = crate::pndr_import_history::create_fresh_local_network_until(
        &root.join("owner/wallet"),
        &root.join("owner/keyring"),
        zeroize::Zeroizing::new(seed),
        &genesis,
        &crate::pndr_import_history::HistoryPaths {
            helper: &h.inner.helper,
            engine_genesis: &h.inner.engine,
            blocks: &blocks,
            pages: &root.join("owner/public-pages"),
        },
        9,
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
        deadline,
    )
    .unwrap();
    wallet
        .provision_nam_authority(crate::NamAuthorityPurpose::Admission, finalizer.to_bytes())
        .unwrap();
    wallet
        .provision_nam_authority(crate::NamAuthorityPurpose::Issuer, issuer.to_bytes())
        .unwrap();
    wallet.refresh_view(&mut view).unwrap();
    let owner = CurrentWallet {
        wallet,
        view,
        config: crate::cli::Config {
            wallet_dir: root.join("owner/wallet"),
            api_address: api.local_addr().unwrap(),
            native_observer: h.inner.helper.clone(),
            engine_genesis_file: h.inner.engine.clone(),
            history_cache: blocks,
            public_pages_v2: Some(root.join("owner/public-pages")),
        },
        genesis,
    };
    run_owner_trace(h, owner, started).await;
}

async fn run_owner_trace(mut h: A1History, mut owner: CurrentWallet, started: Instant) {
    let root = h.inner.root.clone();
    let deadline = lifetime_work_deadline();
    preflight_shape();
    let initial = h.inner.writers[0].snapshot().unwrap();
    let own = owner.wallet.nam_owner().unwrap();
    let entitlement = initial
        .descriptor()
        .nam_genesis()
        .partition()
        .entitlements()
        .iter()
        .filter(|e| e.owner == own && e.role == cec_nam::genesis_partition::Role::Delegation)
        .max_by_key(|e| e.amount)
        .unwrap()
        .clone();
    assert_eq!(entitlement.amount, 69);
    assert!(
        initial
            .staking()
            .unwrap()
            .financial_owner(entitlement.pool)
            .unwrap()
            != own
    );
    let (adopt, _, _) = execute(
        &mut owner,
        &mut h,
        Command::Adopt {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            entitlement: hex::encode(entitlement.identity),
        },
        11,
        0,
    )
    .await;
    let original = adopt.outputs[0].clone();
    assert_eq!(adopt.outputs.len(), 1);
    assert_eq!(original.1.class, Class::Active);
    assert_eq!(original.1.units.get(), 282_624);
    while h.height() < 18 {
        h.advance(vec![], false, None);
    }
    owner
        .advance_to_until(&NativeCrypto::new(), 17, None, deadline)
        .unwrap();
    let checked = owner.view.staking().unwrap().unwrap();
    let state = h.inner.writers[0].snapshot().unwrap();
    let destination = checked
        .authority_at(19)
        .unwrap()
        .iter()
        .map(|p| p.pool)
        .find(|p| {
            *p != original.1.pool
                && state
                    .staking()
                    .unwrap()
                    .diagnostics_for(*p)
                    .unwrap()
                    .delegator_units
                    .get()
                    == 0
        })
        .unwrap();
    let opening = owner
        .wallet
        .store
        .dpos_claim(&original.0.bytes())
        .unwrap()
        .opening()
        .unwrap();
    assert!(opening.metadata == original.1);
    let secret = owner.wallet.nam_secret().unwrap();
    let nf = opening
        .nullifier(
            checked.binding(),
            cec_nam::dpos::Artifacts::profile(),
            secret.field(),
        )
        .unwrap();
    assert!(!checked.claim_spent(nf.bytes()));
    assert!(!owner.wallet.store.dpos_claim_locked(&nf.bytes()).unwrap());
    let witness = crate::dpos_move::prepare_dpos_move_request(
        &checked,
        secret,
        opening,
        original.1.units.units().unwrap(),
        destination,
        state.descriptor().nam_context().identity(),
        owner.view.root(),
    )
    .unwrap();
    checked.check(&witness.statement).unwrap();
    let forecast = checked
        .retained_move_component_forecast(&witness.statement, 20, 4_000_000)
        .unwrap();
    let expected = forecast
        .quote
        .clone()
        .expect("positive destination required before Move proof");
    assert!(forecast.refusal.is_none());
    assert!(expected.assets > Units::ZERO && expected.destination_units > Units::ZERO);
    assert_eq!(
        expected.cost.checked_add(expected.residual).unwrap(),
        expected.assets
    );
    assert_eq!(forecast.settled_height, 20);
    assert_eq!(forecast.effective_height, 22);
    for writer in &h.inner.writers {
        let status = writer.financial_handover_status().unwrap();
        assert!(status.ready && status.lifetime_known_originals == 1);
        assert!(status.remaining_handovers >= 2);
        assert!(
            status
                .reserved_journal_bytes
                .checked_add(16 * 1024 * 1024)
                .unwrap()
                <= status.max_journal_bytes
        );
    }
    retain_json(
        &root.join("owned-move-preflight.json"),
        &json!({
        "owned_current_F":17,"claim_units":original.1.units.get(),"genesis_atoms":69,
        "noncommission_delegator":true,"distinct_eligible_destination":true,
        "source":hex::encode(original.1.pool),"destination":hex::encode(destination),
        "source_backing":expected.source_backing.get(),"source_supply":expected.source_supply.get(),
        "destination_backing":expected.destination_backing.get(),"destination_supply":expected.destination_supply.get(),
        "assets":expected.assets.get(),"destination_units":expected.destination_units.get(),
        "cost":expected.cost.get(),"source_residual":expected.residual.get(),
        "future_fact_peak":9,"dependency_bytes":206199,"local_cap":16,"per_origin_bytes":524288,
        "scope":"component forecast from authenticated current owner; accepted native lot checked separately"}),
    );
    if descendants_fixture::selected(&root) {
        assert!(
            expected.residual.get() >= 4096,
            "two positive payouts required before proving"
        );
    }
    let operation = Command::Move {
        admission: WalletAdmissionPolicy::NoExpiration,
        fee: 0,
        claim: hex::encode(original.0.bytes()),
        units: original.1.units.get(),
        destination: hex::encode(destination),
    };
    let prepared = command(&mut owner, operation.clone());
    let plan = prepared["plan"].as_str().unwrap().to_owned();
    command(&mut owner, Command::Prove { plan: plan.clone() });
    let bytes = candidate(&mut owner, &plan);
    for writer in &h.inner.writers {
        let (future, padding, cap, refusal, fresh) =
            writer.test_retained_claim_capacity_quote(&bytes).unwrap();
        assert!(future <= 7 && !padding && cap == 16 && refusal.is_none() && fresh);
    }
    low_space_refuses(&h.inner, &bytes);
    let queue = SubmissionQueue::new();
    let cluster = cluster(&h.inner, &queue).await;
    let (receipt, _) = partial_fixture::certify_all(&cluster.nodes, &state, &bytes).await;
    retain(&root.join(format!("requests/{plan}.receipt")), &receipt);
    // Simulate a reply lost after certification. Exact-original lookup and
    // repeated peer reads must retain the same duty, certificate and locks.
    let before = h
        .inner
        .writers
        .iter()
        .map(|w| w.status().unwrap().durable_sequence)
        .collect::<Vec<_>>();
    let (same, _) = partial_fixture::certify_all(&cluster.nodes, &state, &bytes).await;
    assert_eq!(same, receipt);
    for (w, seq) in h.inner.writers.iter().zip(before) {
        assert_eq!(w.status().unwrap().durable_sequence, seq);
    }
    cluster.shutdown().await.unwrap();
    drop(queue);
    let lookup = command(
        &mut owner,
        Command::LookupPreparation {
            original: Box::new(operation.clone()),
        },
    );
    let original_plan = command(&mut owner, Command::LookupPlan { plan: plan.clone() });
    assert!(owner.wallet.store.dpos_claim_locked(&nf.bytes()).unwrap());
    owner = reopen_owner(owner, &root);
    assert_eq!(
        command(
            &mut owner,
            Command::LookupPreparation {
                original: Box::new(operation)
            }
        ),
        lookup
    );
    assert_eq!(
        command(&mut owner, Command::LookupPlan { plan: plan.clone() }),
        original_plan
    );
    assert_eq!(candidate(&mut owner, &plan), bytes);
    assert!(owner.wallet.store.dpos_claim_locked(&nf.bytes()).unwrap());
    retain_json(
        &root.join("certified-original-reopen.json"),
        &json!({
        "same_original":true,"same_candidate_proof_receipt":true,
        "retained_lock":true,"duplicate_peer_reply_no_new_sequence":true}),
    );
    select_h19(&mut h);
    let (request, _, _) = execute_plan(&mut owner, &mut h, &plan, 20, 0).await;
    assert_eq!(request.action, Action::RequestMove);
    assert_eq!(request.outputs.len(), 1);
    let pending = request.outputs[0].clone();
    assert_eq!(pending.1.units, original.1.units);
    let request_id = pending.1.reservation;
    let at_h1 = h.inner.writers[0].snapshot().unwrap();
    let lot = at_h1
        .staking()
        .unwrap()
        .move_result(request_id)
        .unwrap()
        .clone();
    assert_eq!(lot.settled_height, 20);
    assert_eq!(lot.effective_height, 22);
    assert_eq!(lot.destination, destination);
    assert!(lot.source == pending.1 && lot.refusal.is_none());
    assert_eq!(lot.quote.as_ref(), Some(&expected));
    assert!(
        at_h1
            .staking()
            .unwrap()
            .move_activation(request_id)
            .unwrap()
            .is_none()
    );
    assert!(
        crate::dpos_move::prepare_dpos_move_realization(
            at_h1.staking().unwrap(),
            owner.wallet.nam_secret().unwrap(),
            owner
                .wallet
                .store
                .dpos_claim(&pending.0.bytes())
                .unwrap()
                .opening()
                .unwrap(),
            state.descriptor().nam_context().identity(),
            owner.view.root()
        )
        .is_err()
    );
    let immutable = lot.body_identity().unwrap();
    h.advance(vec![], false, None); // Actual authenticated E22.
    let at_e = h.inner.writers[0].snapshot().unwrap();
    let activation = at_e
        .staking()
        .unwrap()
        .move_activation(request_id)
        .unwrap()
        .unwrap();
    assert_eq!(activation.effective_height, 22);
    assert_eq!(activation.effective_seconds, seconds(22, 0));
    assert_eq!(activation.effective_nanos, 123);
    assert_eq!(
        at_e.staking()
            .unwrap()
            .move_result(request_id)
            .unwrap()
            .body_identity()
            .unwrap(),
        immutable
    );
    while h.height() < 24 {
        h.advance(vec![], false, None);
    }
    owner
        .advance_to_until(&NativeCrypto::new(), 23, None, deadline)
        .unwrap();
    let (realized, _, realized_bytes) = execute(
        &mut owner,
        &mut h,
        Command::RealizeMove {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(pending.0.bytes()),
        },
        25,
        0,
    )
    .await;
    assert_eq!(realized.action, Action::RealizeMove);
    let dest = realized
        .outputs
        .iter()
        .find(|(_, m)| m.pool == destination && m.class == Class::Active)
        .unwrap()
        .clone();
    assert_eq!(dest.1.units.get(), expected.destination_units.get() as u128);
    assert_eq!(dest.1.move_lineage, lot.identity().unwrap());
    if expected.residual > Units::ZERO {
        let residual = realized
            .outputs
            .iter()
            .find(|(_, m)| m.pool == original.1.pool && m.class == Class::Exit)
            .unwrap();
        assert_eq!(residual.1.units.get(), expected.residual.get() as u128);
        assert_eq!(residual.1.maturity_seconds, activation.maturity_seconds);
        assert_eq!(residual.1.move_lineage, lot.identity().unwrap());
        assert_eq!(realized.outputs.len(), 2);
    } else {
        assert_eq!(realized.outputs.len(), 1);
    }
    let committed = h.inner.writers[0].snapshot().unwrap();
    assert_eq!(committed.height(), 26);
    for output in &realized.outputs {
        let row = owner.wallet.store.dpos_claim(&output.0.bytes()).unwrap();
        let claim = row.opening().unwrap();
        assert!(claim.metadata == output.1);
        let nullifier = claim
            .nullifier(
                row.binding,
                row.profile,
                owner.wallet.nam_secret().unwrap().field(),
            )
            .unwrap();
        assert!(!committed.staking().unwrap().claim_spent(nullifier.bytes()));
        assert!(
            !owner
                .wallet
                .store
                .dpos_claim_locked(&nullifier.bytes())
                .unwrap()
        );
        assert!(
            committed
                .staking()
                .unwrap()
                .owned_assets(&output.1)
                .unwrap()
                > Units::ZERO
        );
    }
    assert!(
        committed
            .staking()
            .unwrap()
            .realized_move_metadata(&pending.1)
            .is_err()
    );
    let record = h.inner.writers[0].checkpoint_record(25).unwrap().unwrap();
    for writer in &h.inner.writers {
        let seq = writer.status().unwrap().durable_sequence;
        writer.commit_checkpoint(25, record.input_hash).unwrap();
        assert_eq!(writer.status().unwrap().durable_sequence, seq);
        assert_eq!(
            writer.snapshot().unwrap().state_hash(),
            committed.state_hash()
        );
    }
    if descendants_fixture::selected(&root) {
        descendants_fixture::complete(h, owner, started, lot, realized, activation).await;
        return;
    }
    audit_accounting(&h, &lot, &realized);
    audit_replay(&mut h, 26, 0, deadline);
    owner
        .advance_to_until(&NativeCrypto::new(), 26, None, deadline)
        .unwrap();
    let plans = owner.wallet.store.dpos_plans().unwrap();
    assert_eq!(plans.len(), 3);
    let saved = plans
        .iter()
        .map(|p| {
            let plan = hex::encode(p.id);
            let prepared = command(&mut owner, Command::LookupPlan { plan: plan.clone() });
            let confirmed = command(
                &mut owner,
                Command::LookupConfirmation { plan: plan.clone() },
            );
            let bytes = candidate(&mut owner, &plan);
            (plan, prepared, confirmed, bytes)
        })
        .collect::<Vec<_>>();
    owner = reopen_owner(owner, &root);
    assert_eq!(owner.view.height(), 26);
    for (plan, prepared, confirmed, raw) in &saved {
        assert_eq!(
            command(&mut owner, Command::LookupPlan { plan: plan.clone() }),
            *prepared
        );
        assert_eq!(
            command(
                &mut owner,
                Command::LookupConfirmation { plan: plan.clone() }
            ),
            *confirmed
        );
        assert_eq!(candidate(&mut owner, plan), *raw);
    }
    let current = owner.view.staking().unwrap().unwrap();
    let row = owner.wallet.store.dpos_claim(&dest.0.bytes()).unwrap();
    let usable = crate::dpos_owner::continuation_witness(
        &current,
        owner.wallet.nam_secret().unwrap(),
        vec![row.opening().unwrap()],
        Action::RequestExit,
        Some(dest.1.units.get()),
        committed.descriptor().nam_context().identity(),
        owner.view.root(),
    )
    .unwrap();
    current.check(&usable.statement).unwrap(); // No second destination operation/proof/payout.
    let txs = saved
        .iter()
        .map(|(_, _, _, raw)| Candidate::decode(raw).unwrap().identity().unwrap())
        .collect::<Vec<_>>();
    let mut counts = vec![];
    for i in 0..4 {
        let counts_before = h.inner.writers[i]
            .financial_handover_status()
            .unwrap()
            .lifetime_known_originals;
        let duties = txs
            .iter()
            .map(|tx| h.inner.writers[i].historical_payment_duties(*tx).unwrap())
            .collect::<Vec<_>>();
        h.inner.reopen(i);
        assert_eq!(
            h.inner.writers[i].snapshot().unwrap().state_hash(),
            committed.state_hash()
        );
        assert_eq!(
            h.inner.writers[i]
                .financial_handover_status()
                .unwrap()
                .lifetime_known_originals,
            counts_before
        );
        for (tx, duty) in txs.iter().zip(duties) {
            assert!(h.inner.writers[i].historical_payment_duties(*tx).unwrap() == duty);
        }
        counts.push(counts_before);
    }
    assert!(
        txs.contains(
            &Candidate::decode(&realized_bytes)
                .unwrap()
                .identity()
                .unwrap()
        )
    );
    h.inner.driver.finish();
    retain_json(
        &root.join("RESULT.json"),
        &json!({"status":"A4_RETAINED_CROSS_POOL_MOVE_PASS",
        "H":20,"attribution_H_plus_1":21,"E":22,"E_seconds":activation.effective_seconds,
        "E_nanos":activation.effective_nanos,"maturity_seconds":activation.maturity_seconds.to_string(),
        "liability_deadline":activation.liability_deadline,"RealizeMove":25,
        "F":26,"signed_follow_on":27,"next_authority":28,"original_shares":original.1.units.get().to_string(),
        "destination_shares":expected.destination_units.get(),"source_residual_quanta":expected.residual.get(),
        "assets_quanta":expected.assets.get(),"destination_cost_quanta":expected.cost.get(),
        "owner_F":owner.view.height(),"owner_originals":3,"writer_original_counts":counts,
        "component_time_only":true,"new_payouts":0,"seconds":started.elapsed().as_secs_f64()}),
    );
}

pub(super) fn reopen_owner(owner: CurrentWallet, root: &Path) -> CurrentWallet {
    let CurrentWallet {
        wallet,
        view,
        config,
        genesis,
    } = owner;
    drop(view);
    drop(wallet);
    let (wallet, view) = crate::pndr_import_history::reopen(
        &root.join("owner/wallet"),
        &root.join("owner/keyring"),
        &genesis,
        &root.join("owner/public-pages"),
    )
    .unwrap();
    CurrentWallet {
        wallet,
        view,
        config,
        genesis,
    }
}

fn select_h19(h: &mut A1History) {
    let cut = h.inner.writers[0].snapshot().unwrap();
    assert_eq!(cut.height(), 18);
    let prior = h.inner.writers[0].checkpoint_record(18).unwrap().unwrap();
    let native = cec_ledger::NativeBlockInput {
        current: powers(&cut, 19),
        next: powers(&cut, 20),
        evidence_hash: prior.native_input.as_ref().unwrap().evidence_hash,
        evidence: vec![],
    };
    let entry = cec_ledger::retained_lifetime::Transition::prepare(&cut, &native)
        .unwrap()
        .encode()
        .unwrap();
    retain(
        &h.inner.root.join("requests/segment-selection.entry"),
        &entry,
    );
    h.advance(vec![entry], false, None);
}

fn low_space_refuses(history: &History, bytes: &[u8]) {
    let writer = &history.writers[1];
    let tx = Candidate::decode(bytes).unwrap().identity().unwrap();
    let before = writer.status().unwrap();
    let hash = writer.snapshot().unwrap().state_hash();
    let duties = writer.historical_payment_duties(tx).unwrap();
    writer.test_set_retained_space_unavailable(true).unwrap();
    assert!(matches!(
        writer.continue_financial(Phase::Reserve, bytes, None),
        Err(cec_store::StoreError::Busy)
    ));
    writer.test_set_retained_space_unavailable(false).unwrap();
    assert_eq!(
        writer.status().unwrap().durable_sequence,
        before.durable_sequence
    );
    assert_eq!(writer.status().unwrap().reserve_count, before.reserve_count);
    assert_eq!(
        writer.status().unwrap().reserve_budget,
        before.reserve_budget
    );
    assert_eq!(writer.snapshot().unwrap().state_hash(), hash);
    assert!(writer.historical_payment_duties(tx).unwrap() == duties);
    retain_json(
        &history.root.join("move-low-space-refusal.json"),
        &json!({"before_effects":true,
        "state_duties_reservations_unchanged":true,"durable_sequence":before.durable_sequence}),
    );
}

fn audit_accounting(
    h: &A1History,
    lot: &cec_ledger::staking::MoveResult,
    realized: &cec_nam::dpos::Statement,
) {
    let final_state = h.inner.writers[0].snapshot().unwrap();
    let initial = h.inner.genesis.ledger();
    assert_eq!(final_state.applied().len() - initial.applied().len(), 3);
    assert_eq!(
        final_state.committed_payments().len() - initial.committed_payments().len(),
        3
    );
    assert_eq!(final_state.tree_size(), initial.tree_size());
    assert_eq!(final_state.spends().len(), initial.spends().len() + 2);
    assert_eq!(final_state.fees(), 0);
    let subsidy =
        final_state.registry().native().future_issued - initial.registry().native().future_issued;
    assert_eq!(subsidy, 26 * 4_000_000);
    assert_eq!(final_state.issued() - initial.issued(), subsidy);
    assert!(final_state.registry().tokens() == initial.registry().tokens());
    assert_eq!(
        final_state.registry().native().genesis_issued,
        initial.registry().native().genesis_issued
    );
    let mut funded = 0u128;
    let mut before_assets = 0u128;
    let mut after_assets = 0u128;
    for pool in final_state.staking().unwrap().pool_ids() {
        let old = initial.staking().unwrap().diagnostics_for(pool).unwrap();
        let now = final_state
            .staking()
            .unwrap()
            .diagnostics_for(pool)
            .unwrap();
        let assets = |d: &cec_ledger::staking::Diagnostics| {
            u128::from(d.backing.get())
                + u128::from(d.commission_reserve.get())
                + u128::from(d.held_reserve.get())
                + u128::from(d.unbonded.get())
                + d.paid_native
        };
        before_assets += assets(&old);
        after_assets += assets(&now);
        funded += now.funded_rewards - old.funded_rewards;
        assert_eq!(now.paid_native - old.paid_native, 0);
    }
    assert_eq!(after_assets - before_assets, funded);
    assert_eq!(funded, subsidy * 4096);
    assert_eq!(
        final_state.staking().unwrap().funded_subsidy_atoms(),
        subsidy
    );
    assert_eq!(final_state.staking().unwrap().funded_fee_atoms(), 0);
    for height in 1..=26 {
        let row = final_state
            .staking()
            .unwrap()
            .funding_record(height)
            .unwrap();
        assert_eq!(row.reward_atoms, 4_000_000);
        assert_eq!(row.fee_atoms, 0);
    }
    for payment in final_state.committed_payments() {
        assert_eq!(payment.payment().fee(), 0);
    }
    for nf in &realized.nullifiers {
        assert!(final_state.staking().unwrap().claim_spent(nf.bytes()));
    }
    let q = lot.quote.as_ref().unwrap();
    assert_eq!(q.cost.checked_add(q.residual).unwrap(), q.assets);
    retain_json(
        &h.inner.root.join("exact-accounting.json"),
        &json!({"transactions":3,
        "native_inputs":2,"native_outputs":0,"subsidy_atoms":subsidy.to_string(),"fee_atoms":0,
        "pool_funded_quanta":funded.to_string(),"pool_paid_quanta":0,
        "move_assets":q.assets.get(),"destination_cost":q.cost.get(),"source_residual":q.residual.get(),
        "once_only_branch_conservation":true}),
    );
}

/// Inspect the actual native committed H lot before the next signature.
pub(super) fn observe_h_and_h_plus_one(history: &History, request: &cec_nam::dpos::Statement) {
    let ledger = history.writers[0].snapshot().unwrap();
    let state = ledger.staking().unwrap();
    let id = request.nullifiers[0].bytes();
    let lot = state.move_result(id).unwrap();
    let quote = lot.quote.as_ref().unwrap();
    let (source, destination, scopes) = state.retained_move_component_attribution(id).unwrap();
    assert_eq!(source, quote.assets);
    assert_eq!(destination, quote.cost);
    assert_eq!(scopes, 1 + usize::from(quote.residual != Units::ZERO));
    assert!(state.move_activation(id).unwrap().is_none());
    retain_json(
        &history.root.join("native-H-H-plus-one-attribution.json"),
        &json!({
        "H":lot.settled_height,"H_plus_1":lot.settled_height+1,"E":lot.effective_height,
        "source_original_basis":source.get(),"destination_basis":destination.get(),
        "original_physical_scopes":scopes,"no_E_activation_yet":true,
        "selected_pool_height_rows":2*lot.settled_height,
        "scope":"owning production attribution over actual native H lot; complete bounded S/D origin projection"}),
    );
}
