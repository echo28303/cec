//! Closed target06 continuations at committed H17 or H18/signed19. Recovery
//! audits create no key, original, plan or proof; the selected later economic
//! tail retains its normal RealizeTarget/Close/Redeem continuation work.
use super::*;
use cec_core::pndr_dpos_b10_a6_binding as a6;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) async fn run(audit_only: bool) {
    run_cut(audit_only, 17).await;
}
pub(super) async fn run_h18(audit_only: bool) {
    run_cut(audit_only, 18).await;
}
pub(super) async fn run_h19(audit_only: bool) {
    run_cut(audit_only, 19).await;
}
async fn run_cut(audit_only: bool, selected: u8) {
    let started = Instant::now();
    let (cut, owner_cut, phase, permit_name, schema, count) = if selected == 19 {
        (
            19,
            17,
            "H19",
            "continuation-h19-signed20-03.json",
            "cec-dpos-b10-a6-target06-h19-signed20-continuation-v1",
            24,
        )
    } else if selected == 18 {
        (
            18,
            17,
            "H18",
            "continuation-h18-signed19-02.json",
            "cec-dpos-b10-a6-target06-h18-signed19-continuation-v1",
            24,
        )
    } else {
        (
            17,
            16,
            "H17",
            "continuation-h17-01.json",
            "cec-dpos-b10-a6-target06-h17-continuation-v1",
            21,
        )
    };
    assert_eq!(
        std::env::var(format!("CEC_B10_A6_V6_CONTINUE_{phase}")).unwrap(),
        "1"
    );
    let root = PathBuf::from(std::env::var_os("CEC_B10_A6_V6_AREA").unwrap());
    assert_eq!(root, Path::new(a6::OWNER_HISTORY_RUN_ROOT));
    assert_eq!(root.canonicalize().unwrap(), root);
    let root_meta = fs::symlink_metadata(&root).unwrap();
    assert!(root_meta.is_dir() && !root_meta.file_type().is_symlink());
    assert_eq!(root_meta.mode() & 0o777, 0o700);
    assert_eq!(root_meta.uid(), unsafe { libc::geteuid() });
    let raw = resume::private_file(&root.join(permit_name), 8192);
    let permit_sha =
        hex::decode(std::env::var(format!("CEC_B10_A6_V6_{phase}_PERMIT_SHA256")).unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(<[u8; 32]>::from(Sha256::digest(&raw)), permit_sha);
    let permit: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(cec_core::cj::encode(&permit).unwrap(), raw);
    assert_eq!(permit.as_object().unwrap().len(), count);
    assert_eq!(permit["schema"], schema);
    assert_eq!(permit["run_root"], a6::OWNER_HISTORY_RUN_ROOT);
    assert_eq!(permit["height"], cut);
    assert_eq!(
        permit["known_originals"],
        if selected == 19 { 2 } else { 1 }
    );
    assert_eq!(
        permit["original_fresh_work_used"],
        if selected == 19 { 2 } else { 1 }
    );
    assert_eq!(
        permit["local_profile_hex"],
        hex::encode(a6::owner_frontier_profile())
    );
    for (field, value) in [
        ("max_native_height", 64),
        ("max_fresh_work", 2),
        ("max_originals", 12),
        ("max_admission_markers", 8),
        ("max_handovers", 8),
    ] {
        assert_eq!(permit[field].as_u64(), Some(value));
    }
    let source: [u8; 20] =
        hex::decode(std::env::var(format!("CEC_B10_A6_V6_{phase}_SOURCE_COMMIT")).unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(permit["source_commit"], hex::encode(source));
    if selected == 19 {
        if let Ok(pin) = std::env::var("CEC_B10_A6_V6_H19_CORRECTION_SHA256") {
            let bytes = resume::private_file(
                &root.join("continuation-h19-signed20-03-correction-01.json"),
                8192,
            );
            assert_eq!(hex::encode(Sha256::digest(&bytes)), pin);
            let correction: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(cec_core::cj::encode(&correction).unwrap(), bytes);
            assert_eq!(correction.as_object().unwrap().len(), 8);
            assert_eq!(
                correction["schema"],
                "cec-dpos-b10-a6-h19-source-correction-v1"
            );
            assert_eq!(correction["run_root"], a6::OWNER_HISTORY_RUN_ROOT);
            assert_eq!(correction["permit_sha256"], hex::encode(permit_sha));
            assert_eq!(correction["authority_source_commit"], hex::encode(source));
            let executed = std::env::var("CEC_B10_A6_V6_H19_EXECUTED_SOURCE_COMMIT").unwrap();
            assert_eq!(hex::decode(&executed).unwrap().len(), 20);
            assert_ne!(executed, hex::encode(source));
            assert_eq!(correction["executed_source_commit"], executed);
            for field in ["work_expires_unix", "expires_unix"] {
                assert_eq!(correction[field], permit[field]);
            }
            let audit =
                resume::private_file(&root.join("driver-decisions/0023-request.json"), 8192);
            let expected = json!({"op":"resume_b10_a6_v6_h19_signed20","purpose":"same-target06-h19-exact-published-target20","height":20,"genesis_sha256":permit["engine_genesis_sha256"],"tip_block_hash_hex":permit["signed_tip_block_hash_hex"],"permit_sha256":hex::encode(permit_sha),"source_commit":hex::encode(source)});
            let mut expected_bytes = serde_json::to_vec(&expected).unwrap();
            expected_bytes.push(b'\n');
            assert_eq!(audit, expected_bytes);
            assert_eq!(
                correction["original_audit_request_sha256"],
                hex::encode(Sha256::digest(&audit))
            );
        } else if let Ok(executed) = std::env::var("CEC_B10_A6_V6_H19_EXECUTED_SOURCE_COMMIT") {
            assert_eq!(executed, hex::encode(source));
        }
    }
    for (name, field) in [
        ("execution.json", "original_execution_sha256"),
        ("invocations/01.json", "original_invocation_sha256"),
        ("authorization.json", "authorization_sha256"),
    ] {
        let bytes = resume::private_file(&root.join(name), 262144);
        assert_eq!(hex::encode(Sha256::digest(bytes)), permit[field]);
    }
    if selected >= 18 {
        let prior = resume::private_file(
            &root.join(if selected == 19 {
                "continuation-h18-signed19-02.json"
            } else {
                "continuation-h17-01.json"
            }),
            8192,
        );
        assert_eq!(
            permit["prior_continuation_sha256"],
            hex::encode(Sha256::digest(prior))
        );
        assert_eq!(permit["signed_height"], cut + 1);
    }
    let not_before = permit["not_before_unix"].as_u64().unwrap();
    let work = permit["work_expires_unix"].as_u64().unwrap();
    let expires = permit["expires_unix"].as_u64().unwrap();
    assert_eq!(work.checked_sub(not_before), Some(1500));
    assert_eq!(expires.checked_sub(work), Some(300));
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    assert!(not_before <= now.as_secs() && now.as_secs() < work);
    let remaining = Duration::from_secs(work - now.as_secs())
        .checked_sub(Duration::from_nanos(u64::from(now.subsec_nanos())))
        .unwrap();
    WORK_END.set(Instant::now() + remaining).unwrap();
    assert!(!root.join("RESULT.json").exists());
    let first_new = if selected >= 18 { cut + 2 } else { 18 };
    for absent in [
        format!("block-{first_new}.json"),
        format!("commit-{first_new}.json"),
        format!("validators-{}.json", first_new + 1),
    ] {
        assert!(!root.join("public/blocks").join(absent).exists());
    }
    let helper = PathBuf::from(std::env::var_os("CEC_B10_A6_V6_HELPER").unwrap());
    let producer = PathBuf::from(std::env::var_os("CEC_B10_A6_V6_FIXTURE_BIN").unwrap());
    let engine = root.join("engine/config/genesis.json");
    let blocks = root.join("public/blocks");
    let authorization = resume::private_file(&root.join("authorization.json"), 262144);
    let fields: Value = serde_json::from_slice(&authorization).unwrap();
    let profile = cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap();
    let mut loaded = profile
        .load_application(
            &helper,
            &engine,
            id(&permit["engine_genesis_sha256"]),
            id(&fields["config_hash_hex"]),
            Some(&authorization),
            lifetime_work_deadline(),
        )
        .unwrap();
    let rpc = signed::PublicRpc::new(blocks.clone());
    loaded
        .bind_b10_local_rpc(&engine, id(&permit["engine_genesis_sha256"]), &rpc.url())
        .unwrap();
    let replay = loaded.ledger().replay_history_verifier(&blocks).unwrap();
    let genesis = Arc::new(loaded);
    let mut writers = Vec::new();
    let mut writer_audit = Vec::new();
    for index in 0..4 {
        let writer = Arc::new(
            DurableWriter::open_nam_with_limits_and_replay_history(
                config(&root, index),
                genesis.ledger().clone(),
                limits(),
                &replay,
            )
            .unwrap(),
        );
        let state = writer.snapshot().unwrap();
        assert_eq!(state.height(), cut);
        assert_eq!(hex::encode(state.state_hash()), permit["state_hash_hex"]);
        assert_eq!(state.payment_count(), 1);
        assert_eq!(state.root_count(), cut + 1);
        let financial = writer.financial_handover_status().unwrap();
        if selected < 19 {
            assert!(financial.ready && !financial.sealed);
        }
        assert_eq!(
            financial.lifetime_known_originals,
            if selected == 19 { 2 } else { 1 }
        );
        let status = writer.status().unwrap();
        assert_eq!(status.active_verifications, 0);
        assert_eq!(status.queued_verifications, 0);
        let tip = writer.checkpoint_record(cut).unwrap().unwrap();
        assert_eq!(
            hex::encode(tip.engine_block_hash),
            permit["tip_block_hash_hex"]
        );
        writer_audit.push(json!({"writer":index,"height":cut,"state_hash":hex::encode(state.state_hash()),"known_originals":financial.lifetime_known_originals,"ready":financial.ready,"sealed":financial.sealed,"durable_sequence":status.durable_sequence,"reserve_count":status.reserve_count,"completed_handovers":financial.completed_handovers}));
        writers.push(writer);
    }
    let (driver, cached) = if selected == 19 {
        let (driver, request, response) = signed::Driver::with_a6_h19_signed20_continuation(
            &producer,
            &root.join("public"),
            Duration::from_secs(remaining.as_secs().max(1)),
            id(&permit["engine_genesis_sha256"]),
            id(&permit["signed_tip_block_hash_hex"]),
            permit_sha,
            source,
            work,
            expires,
        );
        (driver, Some((request, response)))
    } else if selected == 18 {
        let (driver, request, response) = signed::Driver::with_a6_h18_signed19_continuation(
            &producer,
            &root.join("public"),
            Duration::from_secs(remaining.as_secs().max(1)),
            id(&permit["engine_genesis_sha256"]),
            id(&permit["signed_tip_block_hash_hex"]),
            permit_sha,
            source,
            work,
            expires,
        );
        (driver, Some((request, response)))
    } else {
        (
            signed::Driver::with_a6_h17_continuation(
                &producer,
                &root.join("public"),
                Duration::from_secs(remaining.as_secs().max(1)),
                id(&permit["engine_genesis_sha256"]),
                id(&permit["tip_block_hash_hex"]),
                permit_sha,
                source,
                work,
                expires,
            ),
            None,
        )
    };
    let mut h = A1History {
        inner: History {
            root: root.clone(),
            engine,
            helper,
            genesis,
            rpc,
            driver,
            writers,
        },
        current: Default::default(),
    };
    h.audit_native_history();
    let api_address: SocketAddr = fields["nodes"][0]["api_address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let owner_opened = Instant::now();
    let mut owner = owner_resume::open_stopped(
        &root,
        h.inner.genesis.clone(),
        &h.inner.helper,
        &h.inner.engine,
        &h.inner.writers,
        api_address,
        cut,
        owner_cut,
    )
    .unwrap();
    let owner_reopen_seconds = owner_opened.elapsed().as_secs_f64();
    if let Some((request, response)) = cached {
        assert_eq!(
            response["block_hash_hex"],
            permit["signed_tip_block_hash_hex"]
        );
        if selected == 19 {
            current_fixture::restore_signed20(&mut h, request, response, &owner.raw);
        } else {
            current_fixture::restore_signed19(&mut h, request, response);
        }
    }
    owner.check_unchanged().unwrap();
    let mut capacity_quotes = Vec::new();
    if selected == 18 {
        for (index, writer) in h.inner.writers.iter().enumerate() {
            let before = writer.status().unwrap();
            let financial = writer.financial_handover_status().unwrap();
            let state = writer.snapshot().unwrap().state_hash();
            let (future, padding, cap, refusal, fresh) = writer
                .test_retained_claim_capacity_quote(&owner.raw)
                .unwrap();
            assert_eq!(
                (future, padding, cap, refusal.as_deref(), fresh),
                (8, false, 16, None, true)
            );
            assert_eq!(writer.status().unwrap(), before);
            assert_eq!(writer.financial_handover_status().unwrap(), financial);
            assert_eq!(writer.snapshot().unwrap().state_hash(), state);
            capacity_quotes.push(json!({"writer":index,"future":future,"padding":padding,"cap":cap,"refusal":refusal,"fresh":fresh}));
        }
        owner.check_unchanged().unwrap();
    }
    let owner_audit = owner.audit_record();
    if audit_only {
        let path = root.join(format!("h{cut}-no-signing-recovery-audit.json"));
        let record = json!({"status":format!("A6_H{cut}_ORIGINAL_RECOVERY_NO_SIGNING_PASS"),"root":root,"native_height":cut,"first_new_signature_must_be":first_new,"new_signatures":0,"new_plans":0,"proofs_generated":0,"original_invocation_unchanged":true,"goal_authorized_operational_continuation":true,"writers":writer_audit,"protected_owner":owner_audit,"capacity_quotes":capacity_quotes,"cached_signed_selector":if selected>=18{Some(cut+1)}else{None},"seconds":started.elapsed().as_secs_f64()});
        if path.exists() {
            let original: Value =
                serde_json::from_slice(&resume::private_file(&path, 65536)).unwrap();
            for field in [
                "status",
                "root",
                "native_height",
                "first_new_signature_must_be",
                "new_signatures",
                "new_plans",
                "proofs_generated",
                "original_invocation_unchanged",
                "goal_authorized_operational_continuation",
                "writers",
                "protected_owner",
                "capacity_quotes",
                "cached_signed_selector",
            ] {
                assert_eq!(
                    original[field], record[field],
                    "replayed no-sign audit differs"
                );
            }
        } else {
            retain_json(&path, &record);
        }
        // Drop stops the restored producer without finish/export/signature work.
        drop(owner);
        drop(h);
        return;
    }
    retain_json(
        &root.join(format!("h{cut}-exact-original-continuation-start.json")),
        &json!({"native_height":cut,"native_originals_already_applied":1,"known_originals":if selected==19{2}else{1},"new_signatures_before_recovery":0,"original_invocation_unchanged":true,"goal_authorized_operational_continuation":true,"writers":writer_audit,"protected_owner":owner_audit}),
    );
    if selected == 19 {
        target_fixture::resume_published_owner_trace(h, owner, started, owner_reopen_seconds).await;
    } else if selected == 18 {
        target_fixture::resume_admitted_owner_trace(h, owner, started).await;
    } else {
        target_fixture::resume_owner_trace(h, owner, started).await;
    }
}
