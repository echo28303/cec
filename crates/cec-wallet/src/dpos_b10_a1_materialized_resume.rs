//! Resume the same already-materialized historical Shares claim without reissuing it.
use super::resume::private_file;
use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) async fn run() {
    let started = Instant::now();
    let finalize_payout = match std::env::var("CEC_B10_A1_FINALIZE_PAYOUT").as_deref() {
        Err(std::env::VarError::NotPresent) => false,
        Ok("1") => true,
        _ => panic!("unsupported A1 payout audit selection"),
    };
    let height = if finalize_payout { 34 } else { 24 };
    let expected_counts = if finalize_payout {
        [6, 6, 6, 5]
    } else {
        [2, 2, 2, 1]
    };
    let root = PathBuf::from(std::env::var_os("CEC_B10_A1_AREA").unwrap());
    assert_eq!(root, Path::new(a1::RUN_ROOT));
    assert_eq!(root.canonicalize().unwrap(), root);
    let m = fs::symlink_metadata(&root).unwrap();
    assert!(m.is_dir() && !m.file_type().is_symlink());
    assert_eq!(m.uid(), unsafe { libc::geteuid() });
    assert_eq!(m.mode() & 0o777, 0o700);
    let permit_path = PathBuf::from(std::env::var_os("CEC_B10_A1_EXACT_PERMIT_PATH").unwrap());
    assert_eq!(permit_path.parent(), Some(root.as_path()));
    let suffix = permit_path
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .strip_prefix("continuation-exact-prefix-")
        .unwrap()
        .strip_suffix(".json")
        .unwrap();
    assert!(suffix.len() == 2 && suffix.bytes().all(|b| b.is_ascii_digit()));
    assert!((1..=16).contains(&suffix.parse::<u8>().unwrap()));
    let raw = private_file(&permit_path, 8192);
    let expected: [u8; 32] = hex::decode(std::env::var("CEC_B10_A1_EXACT_PERMIT_SHA256").unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(<[u8; 32]>::from(Sha256::digest(&raw)), expected);
    let permit: Value = serde_json::from_slice(&raw).unwrap();
    assert!(cec_core::cj::encode(&permit).unwrap() == raw);
    assert_eq!(
        permit["schema"],
        "cec-dpos-b10-a1-exact-prefix-continuation-v1"
    );
    assert_eq!(permit["run_root"], a1::RUN_ROOT);
    assert_eq!(permit["height"], height);
    assert_eq!(permit["known_originals"], expected_counts[0]);
    assert_eq!(permit["known_originals_per_writer"], json!(expected_counts));
    assert_eq!(permit["local_profile_hex"], hex::encode(a1::profile()));
    let source: [u8; 20] =
        hex::decode(std::env::var("CEC_B10_A1_CONTINUATION_SOURCE_COMMIT").unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(permit["source_commit"], hex::encode(source));
    let authority_bytes = private_file(
        &root.join(format!("continuation-exact-prefix-authority-{suffix}.json")),
        8192,
    );
    assert_eq!(
        permit["owner_authority_sha256"],
        hex::encode(Sha256::digest(&authority_bytes))
    );
    let authority: Value = serde_json::from_slice(&authority_bytes).unwrap();
    assert!(cec_core::cj::encode(&authority).unwrap() == authority_bytes);
    assert_eq!(
        authority["schema"],
        "cec-dpos-b10-a1-exact-prefix-execution-authority-v1"
    );
    assert_eq!(authority["new_primary_authorized"], false);
    for field in [
        "run_root",
        "engine_genesis_sha256",
        "authorization_sha256",
        "original_execution_sha256",
        "not_before_unix",
        "work_expires_unix",
        "expires_unix",
        "max_native_height",
        "max_fresh_work",
        "max_originals",
        "max_admission_markers",
        "max_handovers",
    ] {
        assert_eq!(authority[field], permit[field]);
    }
    assert_eq!(
        permit["original_execution_sha256"],
        hex::encode(Sha256::digest(private_file(
            &root.join("EXECUTION-STARTED.json"),
            8192
        )))
    );
    let begin = permit["not_before_unix"].as_u64().unwrap();
    let work = permit["work_expires_unix"].as_u64().unwrap();
    let absolute = permit["expires_unix"].as_u64().unwrap();
    assert!((1..=1500).contains(&work.checked_sub(begin).unwrap()));
    assert_eq!(absolute.checked_sub(work), Some(300));
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    assert!(begin <= now.as_secs() && now.as_secs() < work);
    let budget = Duration::from_secs(work - now.as_secs())
        .checked_sub(Duration::from_nanos(u64::from(now.subsec_nanos())))
        .unwrap();
    WORK_END.set(Instant::now() + budget).unwrap();
    // This old record is DATA for the original payment, not current execution authority.
    let target_reference: Value =
        serde_json::from_slice(&private_file(&root.join("continuation-h22-01.json"), 8192))
            .unwrap();
    for name in ["owner", "claimant"] {
        let m = fs::symlink_metadata(root.join(name)).unwrap();
        assert!(m.is_dir() && !m.file_type().is_symlink());
        assert_eq!(m.uid(), unsafe { libc::geteuid() });
        assert_eq!(m.mode() & 0o777, 0o700);
    }
    assert!(!root.join("RESULT.json").exists());
    let target_bytes = private_file(
        &root.join("requests/target.candidate"),
        cec_nam::operation::MAX_CANDIDATE,
    );
    let target = Candidate::decode(&target_bytes)
        .unwrap()
        .identity()
        .unwrap();
    assert_eq!(target_reference["target_tx_hex"], hex::encode(target));
    let target_receipt = private_file(&root.join("requests/target.receipt"), 2 * 1024 * 1024);
    assert_eq!(
        target_reference["target_receipt_sha256"],
        hex::encode(Sha256::digest(&target_receipt))
    );
    let helper = PathBuf::from(std::env::var_os("CEC_B10_A1_HELPER").unwrap());
    let producer = PathBuf::from(std::env::var_os("CEC_B10_A1_FIXTURE_BIN").unwrap());
    let material = cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap();
    let trust = *material.trust();
    let authorization = private_file(&root.join("authorization.json"), 64 * 1024);
    assert_eq!(
        permit["authorization_sha256"],
        hex::encode(Sha256::digest(&authorization))
    );
    let authorization_value: Value = serde_json::from_slice(&authorization).unwrap();
    let address = |i: usize| {
        let address = authorization_value["nodes"][i]["api_address"]
            .as_str()
            .unwrap()
            .parse::<SocketAddr>()
            .unwrap();
        assert!(address.ip().is_loopback());
        address
    };
    let api = TcpListener::bind(address(0)).unwrap();
    let _proxy = TcpListener::bind(address(1)).unwrap();
    let init: Value = serde_json::from_slice(&private_file(
        &root.join("native-init-result.json"),
        64 * 1024,
    ))
    .unwrap();
    assert_eq!(permit["engine_genesis_sha256"], init["genesis_sha256"]);
    let engine = root.join("engine/config/genesis.json");
    let blocks = root.join("public/blocks");
    let mut loaded = ApplicationGenesis::load_b10_retained_local(
        &helper,
        &engine,
        &blocks,
        id(&init["genesis_sha256"]),
        id(&authorization_value["config_hash_hex"]),
        material.artifacts(),
        &trust,
        &authorization,
        &root,
    )
    .unwrap();
    let rpc = signed::PublicRpc::new(blocks.clone());
    loaded
        .bind_b10_local_rpc(&engine, id(&init["genesis_sha256"]), &rpc.url())
        .unwrap();
    let replay = loaded.ledger().replay_history_verifier(&blocks).unwrap();
    let genesis = Arc::new(loaded);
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
    let state = writers[0].snapshot().unwrap();
    assert_eq!(state.height(), height);
    assert_eq!(hex::encode(state.state_hash()), permit["state_hash_hex"]);
    assert_eq!(state.applied().len(), if finalize_payout { 6 } else { 2 });
    assert_eq!(state.applied().get(&target).unwrap().0, 21);
    for (i, writer) in writers.iter().enumerate() {
        assert_eq!(writer.snapshot().unwrap().state_hash(), state.state_hash());
        let status = writer.financial_handover_status().unwrap();
        let expected_known = expected_counts[i];
        assert!(
            status.ready,
            "writer {i} is not financially ready: {status:?}"
        );
        assert_eq!(
            status.lifetime_known_originals, expected_known,
            "writer {i}"
        );
        assert!(
            writer
                .financial_candidate_status(target)
                .unwrap()
                .payment_known
        );
    }
    // The A1 fixture retained the original opening in this protected intent,
    // never in a separate plaintext native-custody file. Its normal owning
    // opener authenticates the saved wallet before the producer can restore.
    let mut target_owner = caller::Caller::open(
        &root.join("claimant"),
        &genesis,
        workers(&root),
        1_800_000_000,
    );
    let retained_target = target_owner.lookup_transfer([6; 16]);
    assert!(retained_target.bytes == target_bytes);
    assert_eq!(retained_target.tx, target);
    assert_eq!(retained_target.openings().len(), 1);
    work_budget();
    let remaining = lifetime_work_deadline()
        .saturating_duration_since(Instant::now())
        .as_secs();
    assert!(remaining > 0);
    let driver = signed::Driver::with_a1_exact_prefix_continuation(
        &producer,
        &root.join("public"),
        &permit_path,
        expected,
        source,
        Duration::from_secs(remaining),
        &writers,
    );
    let mut h = A1History {
        current: Default::default(),
        inner: History {
            root: root.clone(),
            engine,
            helper,
            genesis: genesis.clone(),
            rpc,
            driver,
            writers,
        },
    };
    let mut caller =
        caller::Caller::open(&root.join("owner"), &genesis, workers(&root), 1_800_000_000);
    if finalize_payout {
        audit_saved_payout(&mut h, caller, api.local_addr().unwrap());
        finish_trace(&mut h, target, height, started);
        return;
    }
    let plans = caller.wallet.store.dpos_plans().unwrap();
    assert_eq!(
        plans.len(),
        2,
        "only the confirmed Shares adoption and its original proved Request may exist"
    );
    let plan = plans
        .iter()
        .find(|plan| plan.public().unwrap().action == cec_nam::dpos::Action::Adopt)
        .unwrap();
    let status = caller.wallet.store.dpos_status(&plan.id).unwrap();
    assert_eq!(status.confirmed.unwrap().0, 23);
    let adopted = plan.public().unwrap();
    assert_eq!(adopted.action, cec_nam::dpos::Action::Adopt);
    assert_eq!(adopted.commission_selection.unwrap().through_height, 21);
    let retained_candidate = caller
        .wallet
        .store
        .dpos_candidate(&plan.id)
        .unwrap()
        .unwrap();
    let adopted_bytes =
        cec_api::decode(&retained_candidate.bytes, cec_nam::operation::MAX_CANDIDATE).unwrap();
    assert!(
        adopted_bytes
            == private_file(
                &root.join(format!("requests/{}.candidate", hex::encode(plan.id))),
                cec_nam::operation::MAX_CANDIDATE
            )
    );
    let adopted_tx = Candidate::decode(&adopted_bytes)
        .unwrap()
        .identity()
        .unwrap();
    assert_eq!(state.applied().get(&adopted_tx).unwrap().0, 23);
    let request_plan = plans.iter().find(|p| p.id != plan.id).unwrap();
    let request = request_plan.public().unwrap();
    assert_eq!(request.action, cec_nam::dpos::Action::RequestExit);
    assert!(request.inputs == vec![adopted.outputs[0].1.clone()]);
    assert_eq!(request.outputs.len(), 1);
    assert_eq!(request.outputs[0].1.units, request.inputs[0].units);
    assert!(
        caller
            .wallet
            .store
            .dpos_status(&request_plan.id)
            .unwrap()
            .confirmed
            .is_none()
    );
    let retained_request = caller
        .wallet
        .store
        .dpos_candidate(&request_plan.id)
        .unwrap()
        .unwrap();
    let request_bytes =
        cec_api::decode(&retained_request.bytes, cec_nam::operation::MAX_CANDIDATE).unwrap();
    assert!(
        request_bytes
            == private_file(
                &root.join(format!(
                    "requests/{}.candidate",
                    hex::encode(request_plan.id)
                )),
                cec_nam::operation::MAX_CANDIDATE,
            )
    );
    let request_tx = Candidate::decode(&request_bytes)
        .unwrap()
        .identity()
        .unwrap();
    assert!(!state.applied().contains_key(&request_tx));
    // Private knowledge follows the actual three-writer certificate. Applying
    // its public block does not grant the fourth writer an authored dependency.
    for (i, writer) in h.inner.writers.iter().enumerate() {
        assert!(
            writer
                .financial_candidate_status(target)
                .unwrap()
                .payment_known
        );
        assert_eq!(
            writer
                .financial_candidate_status(adopted_tx)
                .unwrap()
                .payment_known,
            i < 3,
            "writer {i} must retain exactly its original adoption duty"
        );
        assert!(
            !writer
                .financial_candidate_status(request_tx)
                .unwrap()
                .payment_known
        );
        assert!(
            !writer
                .historical_payment_duties(request_tx)
                .unwrap()
                .has_duty()
        );
    }
    let mut owner = CurrentWallet {
        wallet: caller.wallet,
        view: caller.view,
        config: crate::cli::Config {
            wallet_dir: root.join("owner/wallet"),
            api_address: api.local_addr().unwrap(),
            native_observer: h.inner.helper.clone(),
            engine_genesis_file: h.inner.engine.clone(),
            history_cache: blocks,
            public_pages_v2: Some(root.join("owner/public-pages")),
        },
        genesis: genesis.clone(),
    };
    owner
        .advance_to_until(&NativeCrypto::new(), 23, None, lifetime_work_deadline())
        .unwrap();
    let pool = state
        .descriptor()
        .nam_genesis()
        .partition()
        .pools()
        .iter()
        .find(|p| {
            p.registration.financial_owner.bytes() == owner.wallet.nam_owner().unwrap().bytes()
        })
        .unwrap()
        .registration
        .pool;
    run_materialized_commission_tail(
        &mut h,
        &mut owner,
        pool,
        adopted,
        Some(hex::encode(request_plan.id)),
        lifetime_work_deadline(),
    )
    .await;
    finish_trace(&mut h, target, height, started);
}

fn finish_trace(h: &mut A1History, target: [u8; 32], resumed_from: u64, started: Instant) {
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
        &h.inner.root.join("RESULT.json"),
        &json!({"status":"A1_FINANCIAL_TRACE_COMPLETED_REQUIRES_JOINED_AUDIT","F":final_state.height(),"target":hex::encode(target),"original_deadline":11,"target_settlement":21,"component_time_only":true,"resumed_from":resumed_from,"seconds":started.elapsed().as_secs_f64()}),
    );
}

fn audit_saved_payout(h: &mut A1History, mut caller: caller::Caller, api_address: SocketAddr) {
    use cec_nam::dpos::Action;
    let state = h.inner.writers[0].snapshot().unwrap();
    let plans = caller.wallet.store.dpos_plans().unwrap();
    assert_eq!(plans.len(), 5, "exact completed owner lineage only");
    let mut previous: Option<cec_nam::dpos::Statement> = None;
    let mut payout = None;
    for (action, inclusion) in [
        (Action::Adopt, 23),
        (Action::RequestExit, 25),
        (Action::RealizeExit, 29),
        (Action::Settle, 31),
        (Action::Redeem, 33),
    ] {
        let matching = plans
            .iter()
            .filter(|plan| plan.public().unwrap().action == action)
            .collect::<Vec<_>>();
        assert_eq!(matching.len(), 1);
        let plan = matching[0];
        let statement = plan.public().unwrap();
        assert_eq!(
            caller
                .wallet
                .store
                .dpos_status(&plan.id)
                .unwrap()
                .confirmed
                .unwrap()
                .0,
            inclusion
        );
        let row = caller
            .wallet
            .store
            .dpos_candidate(&plan.id)
            .unwrap()
            .unwrap();
        let bytes = cec_api::decode(&row.bytes, cec_nam::operation::MAX_CANDIDATE).unwrap();
        assert!(
            bytes
                == private_file(
                    &h.inner
                        .root
                        .join(format!("requests/{}.candidate", hex::encode(plan.id))),
                    cec_nam::operation::MAX_CANDIDATE
                )
        );
        let candidate = Candidate::decode(&bytes).unwrap();
        let tx = candidate.identity().unwrap();
        assert_eq!(state.applied().get(&tx).unwrap().0, inclusion);
        let Kind::DposClaim { statement: encoded } = &candidate.body.kind else {
            panic!("exact claim lineage");
        };
        assert!(statement.encode().unwrap() == *encoded);
        for (index, writer) in h.inner.writers.iter().enumerate() {
            // The H31 handover to effective32 imported Close H31 as well.
            // Redeem H33 was certified by the first three writers only.
            assert_eq!(
                writer.financial_candidate_status(tx).unwrap().payment_known,
                index < 3 || inclusion <= 31
            );
        }
        if let Some(parent) = &previous {
            assert!(
                statement.inputs
                    == parent
                        .outputs
                        .iter()
                        .map(|(_, metadata)| metadata.clone())
                        .collect::<Vec<_>>()
            );
            for nullifier in &statement.nullifiers {
                assert!(state.staking().unwrap().claim_spent(nullifier.bytes()));
            }
        } else {
            assert_eq!(statement.commission_selection.unwrap().through_height, 21);
            assert!(statement.inputs.is_empty());
        }
        if action == Action::Redeem {
            payout = Some((statement.clone(), bytes));
        }
        previous = Some(statement);
    }
    let mut owner = CurrentWallet {
        wallet: caller.wallet,
        view: caller.view,
        config: crate::cli::Config {
            wallet_dir: h.inner.root.join("owner/wallet"),
            api_address,
            native_observer: h.inner.helper.clone(),
            engine_genesis_file: h.inner.engine.clone(),
            history_cache: h.inner.root.join("public/blocks"),
            public_pages_v2: Some(h.inner.root.join("owner/public-pages")),
        },
        genesis: h.inner.genesis.clone(),
    };
    owner
        .advance_to_until(&NativeCrypto::new(), 33, None, lifetime_work_deadline())
        .unwrap();
    let aged: Value = serde_json::from_slice(&private_file(
        &h.inner.root.join("effective-and-component-aging.json"),
        8192,
    ))
    .unwrap();
    assert_eq!(aged["E"], 27);
    assert_eq!(aged["first_aged_height"], 29);
    let (redeem, bytes) = payout.unwrap();
    audit_commission_payout(
        h,
        &mut owner,
        &redeem,
        &bytes,
        29,
        aged["age_offset"].as_u64().unwrap(),
        lifetime_work_deadline(),
    );
}
