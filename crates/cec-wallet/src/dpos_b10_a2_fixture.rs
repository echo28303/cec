//! A2 uses A1's checked native, owner, accounting and replay mechanisms once.
//! Its custody, authority, exact operations and invocation are independently bound.
use super::*;
use cec_core::pndr_dpos_b10_a2_binding as a2;
use cec_nam::dpos::{Action, Class, Q, Units};

pub(super) fn retained_h26() -> bool {
    match std::env::var("CEC_B10_A2_RETAINED_H26").as_deref() {
        Err(std::env::VarError::NotPresent) => false,
        Ok("1") => {
            assert!(!retained_h0() && !retained_h22());
            true
        }
        _ => panic!("unselected A2 retained phase"),
    }
}

pub(super) fn retained_h22() -> bool {
    match std::env::var("CEC_B10_A2_RETAINED_H22").as_deref() {
        Err(std::env::VarError::NotPresent) => false,
        Ok("1") => {
            assert!(!retained_h0());
            true
        }
        _ => panic!("unselected A2 retained phase"),
    }
}

pub(super) fn retained_h0() -> bool {
    match std::env::var("CEC_B10_A2_RETAINED_H0").as_deref() {
        Err(std::env::VarError::NotPresent) => false,
        Ok("1") => true,
        _ => panic!("unselected A2 retained phase"),
    }
}

pub(super) fn h0_addresses() -> (SocketAddr, SocketAddr) {
    let permit: Value = serde_json::from_slice(
        &fs::read(Path::new(a2::RUN_ROOT).join("authorization.json")).unwrap(),
    )
    .unwrap();
    (
        permit["nodes"][0]["api_address"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap(),
        permit["nodes"][1]["api_address"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap(),
    )
}

pub(super) fn validate_h0(root: &Path) {
    for name in ["owner", "claimant", "db-v0", "db-v1", "db-v2", "db-v3"] {
        assert!(
            !root.join(name).exists(),
            "H0 restore forbids later financial state"
        );
    }
    for name in ["public/blocks", "requests", "controls"] {
        assert!(fs::read_dir(root.join(name)).unwrap().next().is_none());
    }
    let old: Value =
        serde_json::from_slice(&fs::read(root.join("invocation-01-result.json")).unwrap()).unwrap();
    assert_eq!(old["exit_code"], 101);
    assert_eq!(old["remaining_group_members"], json!([]));
}

pub(super) fn remaining_work() -> u64 {
    let path = PathBuf::from(std::env::var_os("CEC_B10_A2_INVOCATION_PATH").unwrap());
    let root = Path::new(a2::RUN_ROOT);
    let sequence = if retained_h26() {
        5
    } else if retained_h22() {
        match path.file_name().and_then(|name| name.to_str()) {
            Some("03.json") => 3,
            Some("04.json") => 4,
            _ => panic!("unselected H22 continuation"),
        }
    } else if retained_h0() {
        2
    } else {
        1
    };
    assert_eq!(path, root.join(format!("invocations/{sequence:02}.json")));
    let meta = fs::symlink_metadata(&path).unwrap();
    assert!(meta.is_file() && !meta.file_type().is_symlink());
    assert_eq!(meta.mode() & 0o777, 0o600);
    assert_eq!(meta.nlink(), 1);
    assert_eq!(meta.uid(), unsafe { libc::geteuid() });
    let raw = fs::read(path).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&raw)),
        std::env::var("CEC_B10_A2_INVOCATION_SHA256").unwrap()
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
    assert_eq!(fields["schema"], "cec-dpos-b10-a2-invocation-v1");
    assert_eq!(fields["run_root"], a2::RUN_ROOT);
    assert_eq!(
        fields["source_commit"],
        std::env::var("CEC_B10_A2_SOURCE_COMMIT").unwrap()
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
    use cec_core::handover::Capacity;
    let cap = Capacity::DposB03Local;
    let optional = 1usize;
    let originals = 6usize;
    let local = originals + 1; // Full chain plus a possible same-owner carry Merge.
    let global = local; // One shared source; signer copies do not create new originals.
    // Price future certificate slots with the same bound as the owning writer.
    let slots = cap.max_slots();
    let cert = 41 + cec_core::certificate::AuthorityTag::SIZE + slots.div_ceil(8) + slots * 64;
    let per = cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * cert + 128;
    assert!(optional <= a2::PRIMARY_MAX_FRESH_WORK && originals <= a2::PRIMARY_MAX_ORIGINALS);
    assert!(local <= cap.max_local_payments() && global <= cap.max_payments());
    assert!(local * per <= cap.max_origin_dependency_bytes());
    assert!(
        local * per <= cap.local_dependency_bytes()
            && global * per <= cap.global_dependency_bytes()
    );
    assert!(34 / 5 <= u64::from(cap.max_transitions()));
    assert!(35 < a2::PRIMARY_MAX_HEIGHT); // Signed F+1 and real F+2 roster fit.
    // Four original genesis rights and latent Shares/Reserve rights are priced
    // by the unchanged actual monetary quote at every transition. The selected
    // Reserve adds one complex origin and no share-origin expansion.
    assert!(4 + 1 <= a1::MONETARY_COMPLEX_ORIGINS);
    assert!(4 + 8 + 8 <= a1::MONETARY_RESIDENT_BRANCHES);
}

#[test]
fn a2_selected_shape_fits_unchanged_completion_resources() {
    preflight_shape();
}

pub(super) async fn run_trace(
    mut h: A1History,
    seed: [u8; 32],
    finalizer: SigningKey,
    issuer: SigningKey,
    started: Instant,
    api: TcpListener,
) {
    preflight_shape();
    let root = h.inner.root.clone();
    assert_eq!(root, Path::new(a2::RUN_ROOT));
    let genesis = h.inner.genesis.clone();
    let blocks = root.join("public/blocks");
    let deadline = lifetime_work_deadline();
    let paths = caller::History {
        helper: &h.inner.helper,
        engine_genesis: &h.inner.engine,
        blocks: &blocks,
    };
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
    for writer in &h.inner.writers {
        let status = writer.financial_handover_status().unwrap();
        assert!(status.ready && status.lifetime_known_originals == 0);
        assert!(status.remaining_handovers >= 4);
        assert!(status.reserved_journal_bytes + 16 * 1024 * 1024 <= status.max_journal_bytes);
    }
    while h.height() < 18 {
        h.advance(vec![], false, None);
    }
    let cut = h.inner.writers[0].snapshot().unwrap();
    let previous = h.inner.writers[0].checkpoint_record(18).unwrap().unwrap();
    let native = cec_ledger::NativeBlockInput {
        current: powers(&cut, 19),
        next: powers(&cut, 20),
        evidence_hash: previous.native_input.as_ref().unwrap().evidence_hash,
        evidence: vec![],
    };
    let selection = cec_ledger::retained_lifetime::Transition::prepare(&cut, &native).unwrap();
    let entry = selection.encode().unwrap();
    retain(&root.join("requests/segment-selection.entry"), &entry);
    h.advance(vec![entry], false, None);
    h.advance(vec![], false, None);
    for writer in &h.inner.writers {
        writer.select_retained_segment().unwrap();
    }
    while h.height() < 22 {
        h.advance(vec![], false, None);
    }
    owner
        .advance_to_until(&NativeCrypto::new(), 21, None, deadline)
        .unwrap();
    run_tail(h, owner, started, None).await;
}

async fn run_tail(
    mut h: A1History,
    mut owner: CurrentWallet,
    started: Instant,
    original_capture: Option<String>,
) {
    let root = h.inner.root.clone();
    assert_eq!(h.height(), 22);
    let state = h.inner.writers[0].snapshot().unwrap();
    let staking = state.staking().unwrap();
    let pool = staking
        .pool_ids()
        .into_iter()
        .find(|pool| staking.financial_owner(*pool).unwrap() == owner.wallet.nam_owner().unwrap())
        .unwrap();
    let before = staking.diagnostics_for(pool).unwrap();
    assert_eq!(before.commission_reserve.get(), 334_494);
    assert_eq!(before.backing.get(), 90_111_706_466);
    assert_eq!(before.reserve_predecessor, 0);
    assert_eq!(before.held_reserve, Units::ZERO);
    retain_json(
        &root.join("reserve-preflight.json"),
        &json!({"pool":hex::encode(pool),
        "first_positive_height":1,"selected_prefix_through":22,"predecessor":0,
        "reserve_quanta":before.commission_reserve.get(),"payout_atoms":81,"carry_quanta":2718,
        "source":hex::encode(staking.reserve_source(pool).unwrap()),"fee_atoms":0,
        "selected_originals":6,"fresh_originals":1,"segment_boundary":20,
        "scope":"actual unchanged signed native funded state; no positive amount manufactured"}),
    );
    let (capture, _, _) = if let Some(plan) = original_capture {
        execute_plan(&mut owner, &mut h, &plan, 23, 0).await
    } else {
        execute(
            &mut owner,
            &mut h,
            Command::CaptureReserve {
                admission: WalletAdmissionPolicy::NoExpiration,
                fee: 0,
                pool: hex::encode(pool),
            },
            23,
            0,
        )
        .await
    };
    assert_eq!(capture.action, Action::CaptureReserve);
    let captured = h.inner.writers[0].snapshot().unwrap();
    let result = captured
        .staking()
        .unwrap()
        .reserve_result(pool, capture.entitlement)
        .unwrap()
        .clone();
    assert_eq!(result.amount, before.commission_reserve);
    assert_eq!(result.predecessor, 0);
    assert_eq!(result.applied_height, 23);
    assert_eq!(result.source, capture.entitlement);
    assert_eq!(
        captured
            .staking()
            .unwrap()
            .diagnostics_for(pool)
            .unwrap()
            .held_reserve,
        result.amount
    );
    assert!(captured.staking().unwrap().source_consumed(result.source));
    assert!(captured.staking().unwrap().check(&capture).is_err());
    let (materialized, _, _) = execute(
        &mut owner,
        &mut h,
        Command::RealizeReserve {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            result: hex::encode(result.identity),
        },
        25,
        0,
    )
    .await;
    assert_eq!(materialized.action, Action::RealizeReserve);
    assert!(materialized.outputs[0].1 == result.metadata().unwrap());
    run_after_materialized(h, owner, started, result, materialized, None).await;
}

async fn run_after_materialized(
    mut h: A1History,
    mut owner: CurrentWallet,
    started: Instant,
    result: cec_ledger::staking::ReserveResult,
    materialized: cec_nam::dpos::Statement,
    original_withdraw: Option<String>,
) {
    let root = h.inner.root.clone();
    let genesis = h.inner.genesis.clone();
    let deadline = lifetime_work_deadline();
    let pool = result.pool;
    assert_eq!(h.height(), 26);
    assert_eq!(result.amount.get(), 334_494);
    assert_eq!(result.predecessor, 0);
    assert_eq!(result.applied_height, 23);
    let (withdraw, _, _) = if let Some(plan) = original_withdraw {
        execute_plan(&mut owner, &mut h, &plan, 27, 0).await
    } else {
        execute(
            &mut owner,
            &mut h,
            Command::WithdrawReserve {
                admission: WalletAdmissionPolicy::NoExpiration,
                fee: 0,
                claim: hex::encode(materialized.outputs[0].0.bytes()),
            },
            27,
            0,
        )
        .await
    };
    assert_eq!(withdraw.action, Action::RequestReserve);
    let pending = &withdraw.outputs[0];
    assert_eq!(pending.1.class, Class::ReserveReserved);
    let at_e = h.inner.writers[0].snapshot().unwrap();
    let effective = at_e
        .staking()
        .unwrap()
        .result(pending.1.reservation)
        .unwrap()
        .clone();
    assert_eq!(effective.effective_height, 27);
    assert_eq!(effective.requested_units, result.amount);
    let maturity = u64::try_from(effective.metadata.maturity_seconds).unwrap();
    let clearance = maturity.max(effective.liability_deadline.checked_add(1).unwrap());
    let age_offset = clearance.saturating_sub(seconds(29, 0));
    retain_json(
        &root.join("effective-and-component-aging.json"),
        &json!({
        "E":effective.effective_height,"E_seconds":effective.effective_seconds,"E_nanos":effective.effective_nanos,
        "maturity_seconds":maturity,"liability_deadline":effective.liability_deadline,
        "first_aged_height":29,"age_offset":age_offset,"scope":"signed-offline component coordinates; not elapsed live time"}),
    );
    let (exit, _, _) = execute(
        &mut owner,
        &mut h,
        Command::Realize {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(pending.0.bytes()),
        },
        29,
        age_offset,
    )
    .await;
    let (closed, _, _) = execute(
        &mut owner,
        &mut h,
        Command::Close {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(exit.outputs[0].0.bytes()),
        },
        31,
        age_offset,
    )
    .await;
    let (redeem, confirmed, bytes) = execute(
        &mut owner,
        &mut h,
        Command::Redeem {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            claim: hex::encode(closed.outputs[0].0.bytes()),
        },
        33,
        age_offset,
    )
    .await;
    assert_eq!(redeem.payout_atoms, 81);
    assert_eq!(confirmed["payout_atoms"], 81);
    assert_eq!(redeem.outputs[0].1.units, Units::new(2718).unwrap());
    audit_native_payout(
        &mut h, &mut owner, &redeem, &bytes, 29, age_offset, deadline, false,
    );
    let final_state = h.inner.writers[0].snapshot().unwrap();
    let final_pool = final_state
        .staking()
        .unwrap()
        .diagnostics_for(pool)
        .unwrap();
    assert_eq!(final_pool.held_reserve.get(), 2718);
    assert_eq!(final_pool.commission_materialized_reserve, result.amount);
    assert_eq!(final_pool.reserve_predecessor, 1);
    let plans = owner.wallet.store.dpos_plans().unwrap();
    assert_eq!(plans.len(), 6);
    let original = plans
        .iter()
        .map(|plan| {
            let id = hex::encode(plan.id);
            let prepared = command(&mut owner, Command::LookupPlan { plan: id.clone() });
            let confirmed = command(&mut owner, Command::LookupConfirmation { plan: id.clone() });
            (id.clone(), prepared, confirmed, candidate(&mut owner, &id))
        })
        .collect::<Vec<_>>();
    let CurrentWallet {
        wallet,
        view,
        config,
        genesis: owner_genesis,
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
    owner = CurrentWallet {
        wallet,
        view,
        config,
        genesis: owner_genesis,
    };
    for (plan, prepared, confirmed, bytes) in original {
        assert_eq!(
            command(&mut owner, Command::LookupPlan { plan: plan.clone() }),
            prepared
        );
        assert_eq!(
            command(
                &mut owner,
                Command::LookupConfirmation { plan: plan.clone() }
            ),
            confirmed
        );
        assert_eq!(candidate(&mut owner, &plan), bytes);
    }
    let payout_tx = Candidate::decode(&bytes).unwrap().identity().unwrap();
    let notes = owner.wallet.store.nam_notes(None, 128).unwrap();
    let payout = notes
        .iter()
        .find(|note| note.origin == payout_tx && note.output_index == 0)
        .unwrap();
    assert_eq!(payout.opening().unwrap().amount, 81);
    assert!(owner.view.spend(&payout.nullifier).unwrap().is_none());
    retain_json(
        &root.join("owner-reopen-original-lookup.json"),
        &json!({"plans":6,
        "candidates_and_confirmations_unchanged":true,"payout_atoms":81,"unspent":true,
        "scope":"normal same-custody protected owner reopen, no proof or effect repeated"}),
    );
    let transactions = plans
        .iter()
        .map(|plan| {
            Candidate::decode(&candidate(&mut owner, &hex::encode(plan.id)))
                .unwrap()
                .identity()
                .unwrap()
        })
        .collect::<Vec<_>>();
    let mut private_counts = Vec::new();
    for i in 0..4 {
        // Bind this fixture's actual private knowledge and duties. A1's counts
        // cannot appoint knowledge at an A2 writer through public inclusion.
        let before_count = h.inner.writers[i]
            .financial_handover_status()
            .unwrap()
            .lifetime_known_originals;
        let before_duties = transactions
            .iter()
            .map(|tx| h.inner.writers[i].historical_payment_duties(*tx).unwrap())
            .collect::<Vec<_>>();
        h.inner.reopen(i);
        assert_eq!(
            h.inner.writers[i]
                .financial_handover_status()
                .unwrap()
                .lifetime_known_originals,
            before_count
        );
        let after_duties = transactions
            .iter()
            .map(|tx| h.inner.writers[i].historical_payment_duties(*tx).unwrap())
            .collect::<Vec<_>>();
        assert!(before_duties == after_duties);
        private_counts.push(before_count);
        assert_eq!(
            h.inner.writers[i].snapshot().unwrap().state_hash(),
            final_state.state_hash()
        );
    }
    retain_json(
        &root.join("private-continuity-counts.json"),
        &json!({
            "known_originals_per_writer":private_counts,"all_six_original_duties_unchanged_after_full_reopen":true
        }),
    );
    h.inner.driver.finish();
    retain_json(
        &root.join("RESULT.json"),
        &json!({"status":"A2_NATIVE_RESERVE_PAYOUT_PASS",
        "F":34,"signed_follow_on":35,"next_authority":36,"reserve_result":hex::encode(result.identity),
        "reserve_origin":hex::encode(result.origin),"reserve_quanta":result.amount.get(),
        "payout_atoms":81,"unspent":true,"held_carry_quanta":2718,"fee_atoms":0,
        "writer_reopens":4,"component_time_only":true,"seconds":started.elapsed().as_secs_f64()}),
    );
}

pub(super) fn low_space_refuses(history: &History, bytes: &[u8]) {
    let writer = &history.writers[1];
    let tx = Candidate::decode(bytes).unwrap().identity().unwrap();
    if history.root.join("capture-low-space-refusal.json").exists() {
        let retained: Value = serde_json::from_slice(
            &fs::read(history.root.join("capture-low-space-refusal.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(retained["candidate"], hex::encode(tx));
        assert_eq!(retained["before_effects"], true);
        return;
    }
    let before = writer.status().unwrap();
    let state = writer.snapshot().unwrap().state_hash();
    let duties = writer.historical_payment_duties(tx).unwrap();
    writer.test_set_retained_space_unavailable(true).unwrap();
    assert!(matches!(
        writer.continue_financial(Phase::Reserve, bytes, None),
        Err(cec_store::StoreError::Busy)
    ));
    writer.test_set_retained_space_unavailable(false).unwrap();
    let after = writer.status().unwrap();
    assert_eq!(before.durable_sequence, after.durable_sequence);
    assert_eq!(before.reserve_count, after.reserve_count);
    assert_eq!(before.reserve_budget, after.reserve_budget);
    assert_eq!(writer.snapshot().unwrap().state_hash(), state);
    assert!(writer.historical_payment_duties(tx).unwrap() == duties);
    retain_json(
        &history.root.join("capture-low-space-refusal.json"),
        &json!({
        "candidate":hex::encode(tx),"before_effects":true,"durable_sequence":before.durable_sequence,
        "state_duties_reservations_unchanged":true,"original_proof_and_wallet_retained":true,
        "trigger":"actual owning free-space callback refusal; limits unchanged"}),
    );
}

pub(super) fn diagnose() {
    assert_eq!(std::env::var("CEC_B10_A2_STOPPED_DIAGNOSIS").unwrap(), "1");
    let withdraw = std::env::var("CEC_B10_A2_STOPPED_WITHDRAW").as_deref() == Ok("1");
    let height = if withdraw { 26 } else { 22 };
    let root = Path::new(a2::RUN_ROOT);
    assert!(root.join("invocation-02-result.json").is_file());
    let profile = cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap();
    let permit = fs::read(root.join("authorization.json")).unwrap();
    let fields: Value = serde_json::from_slice(&permit).unwrap();
    let helper = PathBuf::from(std::env::var_os("CEC_B10_A2_HELPER").unwrap());
    let mut genesis = ApplicationGenesis::load_b10_retained_local(
        &helper,
        &root.join("engine/config/genesis.json"),
        &root.join("public/blocks"),
        id(&fields["engine_genesis_sha256"]),
        id(&fields["config_hash_hex"]),
        profile.artifacts(),
        profile.trust(),
        &permit,
        root,
    )
    .unwrap();
    let rpc = signed::PublicRpc::new(root.join("public/blocks"));
    genesis
        .bind_b10_local_rpc(
            &root.join("engine/config/genesis.json"),
            id(&fields["engine_genesis_sha256"]),
            &rpc.url(),
        )
        .unwrap();
    let (mut wallet, _view) = crate::pndr_import_history::reopen(
        &root.join("owner/wallet"),
        &root.join("owner/keyring"),
        &genesis,
        &root.join("owner/public-pages"),
    )
    .unwrap();
    let plans = wallet.store.dpos_plans().unwrap();
    assert_eq!(plans.len(), if withdraw { 3 } else { 1 });
    let action = if withdraw {
        Action::RequestReserve
    } else {
        Action::CaptureReserve
    };
    let plan = plans
        .iter()
        .find(|plan| plan.public().unwrap().action == action)
        .unwrap();
    let candidate = wallet.store.dpos_candidate(&plan.id).unwrap().unwrap();
    let bytes = cec_api::decode(&candidate.bytes, cec_nam::operation::MAX_CANDIDATE).unwrap();
    let tx = Candidate::decode(&bytes).unwrap().identity().unwrap();
    let replay = genesis
        .ledger()
        .replay_history_verifier(&root.join("public/blocks"))
        .unwrap();
    let mut facts = Vec::new();
    for i in 0..4 {
        let writer = DurableWriter::open_nam_with_limits_and_replay_history(
            config(root, i),
            genesis.ledger().clone(),
            limits(),
            &replay,
        )
        .unwrap();
        let ledger = writer.snapshot().unwrap();
        assert_eq!(ledger.height(), height);
        assert!(!ledger.applied().contains_key(&tx));
        let status = writer.status().unwrap();
        let duties = writer.historical_payment_duties(tx).unwrap();
        let quote = writer.test_retained_claim_capacity_quote(&bytes).unwrap();
        assert_eq!(
            writer.status().unwrap().durable_sequence,
            status.durable_sequence
        );
        assert_eq!(writer.snapshot().unwrap().state_hash(), ledger.state_hash());
        assert!(writer.historical_payment_duties(tx).unwrap() == duties);
        facts.push(json!({"writer":i,"height":height,"known_originals":writer.financial_handover_status().unwrap().lifetime_known_originals,
          "original_has_duty":duties.has_duty(),"completion_remaining":quote.0,"generic_padding":quote.1,
          "local_limit":quote.2,"capacity_refusal":quote.3,"durable_sequence":status.durable_sequence,"fresh_optional":quote.4}));
    }
    let receipt = if withdraw {
        if facts.iter().all(|row| row["capacity_refusal"].is_null()) {
            "stopped-withdraw-corrected.json"
        } else {
            "stopped-withdraw-diagnosis.json"
        }
    } else if facts.iter().all(|row| row["capacity_refusal"].is_null()) {
        "stopped-capacity-corrected.json"
    } else {
        "stopped-capacity-diagnosis.json"
    };
    retain_json(
        &root.join(receipt),
        &json!({"candidate":hex::encode(tx),
        "plan":hex::encode(plan.id),"proof_sha256":hex::encode(Sha256::digest(&bytes)),"writers":facts,
        "signatures":0,"financial_effects":0,"scope":"normal locked original opens and prospective capacity on clones"}),
    );
}

pub(super) async fn run_retained() {
    let height = if retained_h26() {
        26
    } else {
        assert!(retained_h22());
        22
    };
    let started = Instant::now();
    let remaining = remaining_work();
    WORK_END
        .set(started + Duration::from_secs(remaining))
        .unwrap();
    let root = PathBuf::from(a2::RUN_ROOT);
    let profile = cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap();
    let permit = fs::read(root.join("authorization.json")).unwrap();
    let fields: Value = serde_json::from_slice(&permit).unwrap();
    let helper = PathBuf::from(std::env::var_os("CEC_B10_A2_HELPER").unwrap());
    let producer = PathBuf::from(std::env::var_os("CEC_B10_A2_FIXTURE_BIN").unwrap());
    let engine = root.join("engine/config/genesis.json");
    let blocks = root.join("public/blocks");
    let mut loaded = ApplicationGenesis::load_b10_retained_local(
        &helper,
        &engine,
        &blocks,
        id(&fields["engine_genesis_sha256"]),
        id(&fields["config_hash_hex"]),
        profile.artifacts(),
        profile.trust(),
        &permit,
        &root,
    )
    .unwrap();
    let rpc = signed::PublicRpc::new(blocks.clone());
    loaded
        .bind_b10_local_rpc(&engine, id(&fields["engine_genesis_sha256"]), &rpc.url())
        .unwrap();
    let replay = loaded.ledger().replay_history_verifier(&blocks).unwrap();
    let genesis = Arc::new(loaded);
    let observed: Value =
        serde_json::from_slice(&fs::read(root.join(format!("observed-H{height}.json"))).unwrap())
            .unwrap();
    let writers = (0..4)
        .map(|i| {
            Arc::new(
                DurableWriter::open_nam_with_limits_and_replay_history(
                    config(&root, i),
                    genesis.ledger().clone(),
                    limits(),
                    &replay,
                )
                .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    for writer in &writers {
        assert_eq!(writer.snapshot().unwrap().height(), height);
        assert_eq!(
            hex::encode(writer.snapshot().unwrap().state_hash()),
            observed["state"]
        );
        assert!(writer.financial_handover_status().unwrap().ready);
    }
    let (wallet, view) = crate::pndr_import_history::reopen(
        &root.join("owner/wallet"),
        &root.join("owner/keyring"),
        &genesis,
        &root.join("owner/public-pages"),
    )
    .unwrap();
    let mut owner = CurrentWallet {
        wallet,
        view,
        config: crate::cli::Config {
            wallet_dir: root.join("owner/wallet"),
            api_address: h0_addresses().0,
            native_observer: helper.clone(),
            engine_genesis_file: engine.clone(),
            history_cache: blocks,
            public_pages_v2: Some(root.join("owner/public-pages")),
        },
        genesis: genesis.clone(),
    };
    let plans = owner.wallet.store.dpos_plans().unwrap();
    assert_eq!(plans.len(), if height == 26 { 3 } else { 1 });
    let action = if height == 26 {
        Action::RequestReserve
    } else {
        Action::CaptureReserve
    };
    let original = plans
        .iter()
        .find(|plan| plan.public().unwrap().action == action)
        .unwrap();
    for prior in plans.iter().filter(|plan| plan.id != original.id) {
        let confirmed = command(
            &mut owner,
            Command::LookupConfirmation {
                plan: hex::encode(prior.id),
            },
        );
        let included = if prior.public().unwrap().action == Action::CaptureReserve {
            23
        } else {
            25
        };
        assert_eq!(confirmed["height"], included);
        assert!(writers.iter().all(|writer| {
            writer.snapshot().unwrap().applied().contains_key(
                &Candidate::decode(&candidate(&mut owner, &hex::encode(prior.id)))
                    .unwrap()
                    .identity()
                    .unwrap(),
            )
        }));
    }
    assert!(
        owner
            .wallet
            .store
            .dpos_status(&original.id)
            .unwrap()
            .confirmed
            .is_none()
    );
    let plan = hex::encode(original.id);
    let original_bytes = candidate(&mut owner, &plan);
    assert!(original_bytes == fs::read(root.join(format!("requests/{plan}.candidate"))).unwrap());
    let tx = Candidate::decode(&original_bytes)
        .unwrap()
        .identity()
        .unwrap();
    let original_pin: Value = serde_json::from_slice(
        &fs::read(root.join(if height == 26 {
            "stopped-withdraw-corrected.json"
        } else {
            "stopped-capacity-diagnosis.json"
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(original_pin["candidate"], hex::encode(tx));
    assert_eq!(original_pin["plan"], plan);
    assert_eq!(
        original_pin["proof_sha256"],
        hex::encode(Sha256::digest(&original_bytes))
    );
    for writer in &writers {
        assert!(!writer.snapshot().unwrap().applied().contains_key(&tx));
    }
    command(&mut owner, Command::LookupPlan { plan: plan.clone() });
    let remaining = lifetime_work_deadline()
        .saturating_duration_since(Instant::now())
        .as_secs();
    assert!(remaining > 0);
    let driver = signed::Driver::with_a2_retained_continuation(
        &producer,
        &root.join("public"),
        Duration::from_secs(remaining),
        id(&fields["engine_genesis_sha256"]),
        id(&observed["block"]),
        height,
        &writers,
    );
    let h = A1History {
        current: Default::default(),
        inner: History {
            root,
            engine,
            helper,
            genesis,
            rpc,
            driver,
            writers,
        },
    };
    if height == 26 {
        let p = plans
            .iter()
            .find(|p| p.public().unwrap().action == Action::RealizeReserve)
            .unwrap();
        let bytes = candidate(&mut owner, &hex::encode(p.id));
        let Kind::DposClaim { statement } = Candidate::decode(&bytes).unwrap().body.kind else {
            panic!("claim")
        };
        let materialized = cec_nam::dpos::Statement::decode(&statement).unwrap();
        let result = h.inner.writers[0]
            .snapshot()
            .unwrap()
            .staking()
            .unwrap()
            .reserve_result_by_identity(materialized.entitlement)
            .unwrap()
            .clone();
        assert_eq!(result.realized_height, Some(25));
        assert!(materialized.outputs[0].1 == result.metadata().unwrap());
        run_after_materialized(h, owner, started, result, materialized, Some(plan)).await;
    } else {
        run_tail(h, owner, started, Some(plan)).await;
    }
}
