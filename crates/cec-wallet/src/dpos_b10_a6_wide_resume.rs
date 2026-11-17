//! Same Wide01 at four exact stopped cuts, preserving every existing original.
//! Normal private openers own recovery; this file creates no seed or plan.
use super::*;
use crate::wallet_store::dpos_owner_store::{CandidateData, PlanData, StatusData};
use cec_core::pndr_dpos_b10_a6_binding as a6;
use cec_store::ArtifactKind;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) async fn run(audit_only: bool) {
    run_cut(audit_only, Cut::H20).await;
}

pub(super) async fn run_h65(audit_only: bool) {
    run_cut(audit_only, Cut::H65).await;
}

pub(super) async fn run_published_h65(audit_only: bool) {
    run_cut(audit_only, Cut::PublishedH65).await;
}

pub(super) async fn run_h72(audit_only: bool) {
    run_cut(audit_only, Cut::H72).await;
}

#[derive(Clone, Copy)]
enum Cut {
    H20,
    H65,
    PublishedH65,
    H72,
}

async fn run_cut(audit_only: bool, cut: Cut) {
    let started = Instant::now();
    let published = matches!(cut, Cut::PublishedH65);
    let h65 = !matches!(cut, Cut::H20);
    let applied = matches!(cut, Cut::H72);
    let known = if applied { 2 } else { u64::from(published) };
    let used = u64::from(published || applied);
    let (height, owner_height, phase, permit_name, schema, first_new) = match cut {
        Cut::H20 => (
            20,
            9,
            "H20",
            "continuation-h20-01.json",
            "cec-dpos-b10-a6-wide-h20-continuation-v1",
            21,
        ),
        Cut::H65 => (
            65,
            65,
            "H65",
            "continuation-h65-signed66-02.json",
            "cec-dpos-b10-a6-wide-h65-signed66-continuation-v1",
            67,
        ),
        Cut::PublishedH65 => (
            65,
            65,
            "PUBLISHED_H65",
            "continuation-h65-published-adopt-03.json",
            "cec-dpos-b10-a6-wide-h65-published-adopt-continuation-v1",
            67,
        ),
        Cut::H72 => (
            72,
            72,
            "H72",
            "continuation-h72-signed73-04.json",
            "cec-dpos-b10-a6-wide-h72-signed73-continuation-v1",
            74,
        ),
    };
    assert_eq!(
        std::env::var(format!("CEC_B10_A6_WIDE_CONTINUE_{phase}")).unwrap(),
        "1"
    );
    let root = PathBuf::from(std::env::var_os("CEC_B10_A6_WIDE_AREA").unwrap());
    assert_eq!(root, Path::new(a6::WIDE_RUN_ROOT));
    assert_eq!(root.canonicalize().unwrap(), root);
    let meta = fs::symlink_metadata(&root).unwrap();
    assert!(meta.is_dir() && !meta.file_type().is_symlink());
    assert_eq!(meta.uid(), unsafe { libc::geteuid() });
    assert_eq!(meta.mode() & 0o777, 0o700);
    let raw = resume::private_file(&root.join(permit_name), 8192);
    let permit_sha: [u8; 32] =
        hex::decode(std::env::var(format!("CEC_B10_A6_WIDE_{phase}_PERMIT_SHA256")).unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(<[u8; 32]>::from(Sha256::digest(&raw)), permit_sha);
    let permit = cec_core::cj::parse(&raw, 8192).unwrap();
    assert_eq!(cec_core::cj::encode(&permit).unwrap(), raw);
    let mut exact_fields = vec![
        "schema",
        "run_root",
        "height",
        "known_originals",
        "original_fresh_work_used",
        "local_profile_hex",
        "max_native_height",
        "max_fresh_work",
        "max_originals",
        "max_admission_markers",
        "max_handovers",
        "source_commit",
        "original_execution_sha256",
        "original_invocation_sha256",
        "authorization_sha256",
        "engine_genesis_sha256",
        "state_hash_hex",
        "tip_block_hash_hex",
        "not_before_unix",
        "work_expires_unix",
        "expires_unix",
    ];
    if h65 {
        exact_fields.extend([
            "prior_continuation_sha256",
            "signed_height",
            "signed_tip_block_hash_hex",
        ]);
    }
    cec_core::cj::exact_fields(&permit, &exact_fields).unwrap();
    assert_eq!(permit["schema"], schema);
    assert_eq!(permit["run_root"], a6::WIDE_RUN_ROOT);
    assert_eq!(permit["height"], height);
    assert_eq!(permit["known_originals"], known);
    assert_eq!(permit["original_fresh_work_used"], used);
    assert_eq!(
        permit["local_profile_hex"],
        hex::encode(a6::owner_frontier_profile())
    );
    for (field, value) in [
        ("max_native_height", a6::WIDE_MAX_HEIGHT),
        ("max_fresh_work", 2),
        ("max_originals", 12),
        ("max_admission_markers", 8),
        ("max_handovers", a6::WIDE_MAX_HANDOVERS as u64),
    ] {
        assert_eq!(permit[field].as_u64(), Some(value));
    }
    let source: [u8; 20] =
        hex::decode(std::env::var(format!("CEC_B10_A6_WIDE_{phase}_SOURCE_COMMIT")).unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(permit["source_commit"], hex::encode(source));
    let mut authorization = None;
    for (path, field) in [
        ("execution.json", "original_execution_sha256"),
        ("invocations/01.json", "original_invocation_sha256"),
        ("authorization.json", "authorization_sha256"),
    ] {
        let bytes = resume::private_file(&root.join(path), 262144);
        assert_eq!(hex::encode(Sha256::digest(&bytes)), permit[field]);
        if path == "authorization.json" {
            authorization = Some(bytes);
        } else {
            let original = cec_core::cj::parse(&bytes, 262144).unwrap();
            assert_eq!(cec_core::cj::encode(&original).unwrap(), bytes);
            assert_eq!(
                original["source_commit"],
                std::env::var("CEC_B10_A6_WIDE_SOURCE_COMMIT").unwrap()
            );
        }
    }
    assert_eq!(
        PathBuf::from(std::env::var_os("CEC_B10_A6_WIDE_INVOCATION_PATH").unwrap()),
        root.join("invocations/01.json")
    );
    assert_eq!(
        permit["original_invocation_sha256"],
        std::env::var("CEC_B10_A6_WIDE_INVOCATION_SHA256").unwrap()
    );
    if h65 {
        let prior = resume::private_file(
            &root.join(if applied {
                "continuation-h65-published-adopt-03.json"
            } else if published {
                "continuation-h65-signed66-02.json"
            } else {
                "continuation-h20-01.json"
            }),
            8192,
        );
        assert_eq!(
            permit["prior_continuation_sha256"],
            hex::encode(Sha256::digest(prior))
        );
        assert_eq!(permit["signed_height"], height + 1);
        id(&permit["signed_tip_block_hash_hex"]);
    }
    let begin = permit["not_before_unix"].as_u64().unwrap();
    let work = permit["work_expires_unix"].as_u64().unwrap();
    let expires = permit["expires_unix"].as_u64().unwrap();
    assert_eq!(work.checked_sub(begin), Some(1500));
    assert_eq!(expires.checked_sub(work), Some(300));
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    assert!(begin <= now.as_secs() && now.as_secs() < work);
    let remaining = Duration::from_secs(work - now.as_secs())
        .checked_sub(Duration::from_nanos(u64::from(now.subsec_nanos())))
        .unwrap();
    WORK_END.set(Instant::now() + remaining).unwrap();
    assert!(!root.join("RESULT.json").exists());
    for name in [
        format!("block-{first_new}.json"),
        format!("commit-{first_new}.json"),
        format!("validators-{}.json", first_new + 1),
    ] {
        assert!(!root.join("public/blocks").join(name).exists());
    }
    let helper = PathBuf::from(std::env::var_os("CEC_B10_A6_WIDE_HELPER").unwrap());
    let producer = PathBuf::from(std::env::var_os("CEC_B10_A6_WIDE_FIXTURE_BIN").unwrap());
    let engine = root.join("engine/config/genesis.json");
    let blocks = root.join("public/blocks");
    let authorization = authorization.unwrap();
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
    let mut before = Vec::new();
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
        assert_eq!(state.height(), height);
        assert_eq!(hex::encode(state.state_hash()), permit["state_hash_hex"]);
        assert_eq!(state.payment_count(), if applied { 2 } else { 0 });
        assert_eq!(state.root_count(), height + 1);
        let financial = writer.financial_handover_status().unwrap();
        assert_eq!(financial.lifetime_known_originals as u64, known);
        let status = writer.status().unwrap();
        assert_eq!(status.active_verifications, 0);
        assert_eq!(status.queued_verifications, 0);
        let tip = writer.checkpoint_record(height).unwrap().unwrap();
        assert_eq!(
            hex::encode(tip.engine_block_hash),
            permit["tip_block_hash_hex"]
        );
        writer_audit.push(json!({"writer":index,"height":height,"state_hash":hex::encode(state.state_hash()),
            "known_originals":known,"durable_sequence":status.durable_sequence,"reserve_count":status.reserve_count,
            "ready":financial.ready,"sealed":financial.sealed,"completed_handovers":financial.completed_handovers}));
        before.push((status, financial, state.state_hash()));
        writers.push(writer);
    }
    let descriptor = genesis.ledger().descriptor();
    assert!(
        descriptor.dpos_b10_retained_frontier_local() && descriptor.network_admission_allowed()
    );
    let (owner_key, owner_root) = descriptor
        .local_pndr_authorization()
        .unwrap()
        .b10_owner()
        .unwrap();
    assert_eq!(Path::new(owner_root), root.join("owner"));
    let api_address: SocketAddr = fields["nodes"][0]["api_address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(api_address.ip().is_loopback());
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
            api_address,
            native_observer: helper.clone(),
            engine_genesis_file: engine.clone(),
            history_cache: blocks,
            public_pages_v2: Some(root.join("owner/public-pages")),
        },
        genesis: genesis.clone(),
    };
    assert_eq!(owner.view.height(), owner_height);
    assert_eq!(owner.wallet.nam_owner().unwrap().bytes(), owner_key);
    owner
        .wallet
        .store
        .check_joint_selection(owner.view.selection_hash())
        .unwrap();
    owner.wallet.store.check_native_writable().unwrap();
    owner
        .wallet
        .store
        .check_dpos_owner_format(&genesis)
        .unwrap();
    let generation = owner.wallet.store.generation();
    owner.wallet.store.audit_dpos_owner().unwrap();
    let plans = owner.wallet.store.dpos_history_page(None, 3).unwrap();
    assert!(plans.next.is_none());
    assert_eq!(plans.plans.len() as u64, known);
    let (retained_plans, pending) = if applied {
        let (saved, pending) = check_applied_pair(&root, &mut owner, &writers, plans.plans);
        (saved, Some(pending))
    } else if published {
        let plan = plans.plans.into_iter().next().unwrap();
        (
            vec![check_published_adopt(&root, &mut owner, &writers, plan)],
            None,
        )
    } else {
        (Vec::new(), None)
    };
    let metadata = owner.wallet.store.metadata().unwrap();
    assert_eq!(
        (
            metadata.operation_count,
            metadata.receipt_count,
            metadata.intent_count,
            metadata.active_ordinary
        ),
        (0, 0, 0, 0)
    );
    assert!(owner.wallet.store.inspection_locks().unwrap().is_empty());
    assert_eq!(owner.wallet.store.generation(), generation);
    let (driver, cached) = if applied {
        let (driver, request, response) = signed::Driver::with_a6_wide_h72_signed73_continuation(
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
    } else if published {
        let (driver, request, response) = signed::Driver::with_a6_wide_h65_published_continuation(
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
    } else if h65 {
        let (driver, request, response) = signed::Driver::with_a6_wide_h65_signed66_continuation(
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
        let driver = signed::Driver::with_a6_wide_h20_continuation(
            &producer,
            &root.join("public"),
            Duration::from_secs(remaining.as_secs().max(1)),
            id(&permit["engine_genesis_sha256"]),
            id(&permit["tip_block_hash_hex"]),
            permit_sha,
            source,
            work,
            expires,
        );
        (driver, None)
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
    if let Some((request, response)) = cached {
        assert_eq!(
            response["block_hash_hex"],
            permit["signed_tip_block_hash_hex"]
        );
        // Restore the exact retained signed successor and genuine B06; no handover or
        // new signature is permitted merely to inspect this stopped boundary.
        if applied {
            current_fixture::restore_wide_signed73(&mut h, request, response);
        } else {
            current_fixture::restore_wide_signed66(&mut h, request, response);
        }
    }
    for (writer, (status, financial, state)) in h.inner.writers.iter().zip(&before) {
        assert_eq!(&writer.status().unwrap(), status);
        assert_eq!(&writer.financial_handover_status().unwrap(), financial);
        assert_eq!(&writer.snapshot().unwrap().state_hash(), state);
    }
    assert_eq!(owner.wallet.store.generation(), generation);
    assert_eq!(owner.view.height(), owner_height);
    for (plan, status, candidate) in &retained_plans {
        assert!(owner.wallet.store.dpos_plan(&plan.id).unwrap() == *plan);
        assert!(owner.wallet.store.dpos_status(&plan.id).unwrap() == *status);
        assert!(
            owner
                .wallet
                .store
                .dpos_candidate(&plan.id)
                .unwrap()
                .as_ref()
                == Some(candidate)
        );
    }
    if audit_only {
        let path = root.join(if published {
            "h65-published-adopt-no-signing-recovery-audit.json".to_owned()
        } else {
            format!("h{height}-no-signing-recovery-audit.json")
        });
        let mut record = json!({"status":format!("A6_WIDE_H{height}_ORIGINAL_RECOVERY_NO_SIGNING_PASS"),"root":root,
            "native_height":height,"protected_owner_height":owner_height,"first_new_signature_must_be":first_new,
            "retained_plans":0,"owner_receipts":0,"owner_locks":0,"new_signatures":0,
            "new_plans":0,"proofs_generated":0,"original_invocation_unchanged":true,
            "goal_authorized_operational_continuation":true,"writers":writer_audit});
        if h65 {
            record["cached_signed_selector"] = json!(height + 1);
        }
        if published {
            record["status"] = json!("A6_WIDE_H65_PUBLISHED_ADOPT_RECOVERY_NO_SIGNING_PASS");
            record["retained_plans"] = json!(1);
            record["owner_locks"] = json!(1);
            record["owner_credit_locks"] = json!(1);
            record["owner_ordinary_funding_locks"] = json!(0);
            record["retained_reserve_and_publish_quorums"] = json!(true);
        }
        if applied {
            record["retained_plans"] = json!(2);
            record["applied_original_heights"] = json!([67, 69]);
            record["owner_locks"] = json!(2);
            record["owner_credit_locks"] = json!(1);
            record["owner_claim_locks"] = json!(1);
            record["owner_ordinary_funding_locks"] = json!(0);
            record["reserved_effective_height"] = json!(72);
            record["retained_reserve_and_publish_quorums"] = json!(true);
        }
        if path.exists() {
            let original: Value =
                serde_json::from_slice(&resume::private_file(&path, 65536)).unwrap();
            assert_eq!(original, record);
        } else {
            retain_json(&path, &record);
        }
        drop(owner);
        drop(h);
        return;
    }
    if let Some(pending) = pending {
        wide_fixture::resume_applied_owner_trace(h, owner, pending, started).await;
    } else if let Some((plan, _, _)) = retained_plans.into_iter().next() {
        wide_fixture::resume_published_owner_trace(h, owner, hex::encode(plan.id), started).await;
    } else {
        wide_fixture::resume_owner_trace(h, owner, started).await;
    }
}

/// Existing private plan readers and Guard replay own this original. The
/// externally retained receipt supplies historical DATA, never retry authority.
fn check_published_adopt(
    root: &Path,
    owner: &mut CurrentWallet,
    writers: &[Arc<DurableWriter>],
    plan: PlanData,
) -> (PlanData, StatusData, CandidateData) {
    let status = owner.wallet.store.dpos_status(&plan.id).unwrap();
    let candidate = owner
        .wallet
        .store
        .dpos_candidate(&plan.id)
        .unwrap()
        .unwrap();
    let raw = cec_api::decode(&candidate.bytes, cec_nam::operation::MAX_CANDIDATE).unwrap();
    let parsed = Candidate::decode(&raw).unwrap();
    plan.check_candidate(&parsed).unwrap();
    assert!(parsed.body.context == *owner.genesis.ledger().descriptor().nam_context());
    assert_eq!(parsed.identity().unwrap(), candidate.id);
    assert!(status.proof_started && status.tx == Some(candidate.id) && status.confirmed.is_none());
    assert!(owner.view.applied(&candidate.id).unwrap().is_none());
    assert!(plan.inputs.is_empty() && plan.funding.is_empty() && plan.fee == 0);
    assert_eq!(plan.admission, WalletAdmissionPolicy::NoExpiration);
    let command: Command = serde_json::from_str(&plan.owner_command).unwrap();
    let Command::Commission {
        admission: WalletAdmissionPolicy::NoExpiration,
        fee: 0,
        pool,
        through_height: 65,
    } = command
    else {
        panic!("stopped Wide original must be Commission65");
    };
    let pool = id(&json!(pool));
    let owner_key = owner.wallet.nam_owner().unwrap();
    let expected_pool = owner
        .genesis
        .ledger()
        .descriptor()
        .nam_genesis()
        .partition()
        .pools()
        .iter()
        .find(|p| p.registration.financial_owner == owner_key)
        .unwrap()
        .registration
        .pool;
    assert_eq!(pool, expected_pool);
    let statement = plan.public().unwrap();
    let preview = owner
        .view
        .staking()
        .unwrap()
        .unwrap()
        .commission_credit_through(pool, 65)
        .unwrap();
    assert_eq!(statement.action, cec_nam::dpos::Action::Adopt);
    assert_eq!(statement.entitlement, preview.identity);
    assert_eq!(statement.outputs.len(), 1);
    assert!(statement.outputs[0].1 == preview.metadata);
    let selection = statement.commission_selection.unwrap();
    assert_eq!(selection.through_height, 65);
    let source = crate::wallet_store::dpos_owner_store::financial_source(&statement)
        .unwrap()
        .unwrap();
    assert!(owner.wallet.store.dpos_source_locked(&source).unwrap());
    assert!(owner.wallet.store.dpos_source_plans(source).unwrap() == vec![plan.clone()]);
    assert!(
        owner
            .wallet
            .store
            .dpos_original_plans(&plan.owner_command)
            .unwrap()
            == vec![plan.clone()]
    );
    for nf in &statement.nullifiers {
        assert!(owner.wallet.store.dpos_claim_successor(nf.bytes()).unwrap() == Some(plan.clone()));
    }
    let name = hex::encode(plan.id);
    assert!(
        resume::private_file(
            &root.join(format!("requests/{name}.candidate")),
            cec_nam::operation::MAX_CANDIDATE
        ) == raw
    );
    let snapshot = writers[0].snapshot().unwrap();
    let roster = snapshot.cec_roster_at(66).unwrap();
    assert_eq!(roster.len(), 4);
    let max_receipt = cec_nam::operation::MAX_CANDIDATE
        .checked_add(
            Certificate::max_size(&roster)
                .unwrap()
                .checked_mul(2)
                .unwrap(),
        )
        .and_then(|n| n.checked_add(12))
        .unwrap();
    let bytes = resume::private_file(&root.join(format!("requests/{name}.receipt")), max_receipt);
    let receipt = Receipt::decode(
        &bytes,
        &snapshot.context(),
        &roster,
        cec_nam::operation::MAX_CANDIDATE,
    )
    .unwrap();
    assert!(receipt.payment == raw);
    assert_eq!(receipt.reserve.tx_id(), candidate.id);
    assert_eq!(receipt.publish.tx_id(), candidate.id);
    assert_eq!(receipt.reserve.certificate().signature_count(), 4);
    assert_eq!(receipt.publish.certificate().signature_count(), 4);
    let reserve = receipt.reserve.certificate().encode().unwrap();
    let mut signers = Vec::new();
    for writer in writers {
        let duties = writer.historical_payment_duties(candidate.id).unwrap();
        assert_eq!(
            (
                duties.ordinary_intents,
                duties.ordinary_votes,
                duties.outbox_rows
            ),
            (2, 2, 2)
        );
        assert_eq!(
            (
                duties.ordinary_unsigned_intents,
                duties.financial_continuations,
                duties.financial_unsigned_continuations,
                duties.financial_votes
            ),
            (0, 0, 0, 0)
        );
        assert!(duties.local_reservation && duties.financial_dependency);
        assert!(
            writer
                .artifacts(ArtifactKind::Payment, candidate.id, 1)
                .unwrap()
                == vec![raw.clone()]
        );
        let certificates = writer
            .artifacts(ArtifactKind::ReservationCertificate, candidate.id, 64)
            .unwrap();
        assert!(certificates.contains(&reserve));
        for bytes in certificates {
            let checked = Certificate::decode(&bytes, &roster)
                .unwrap()
                .verify(&snapshot.context(), &roster)
                .unwrap();
            assert_eq!(checked.phase(), Phase::Reserve);
            assert_eq!(checked.tx_id(), candidate.id);
        }
        signers.push(writer.signer_index().unwrap());
    }
    signers.sort_unstable();
    assert_eq!(signers, vec![0, 1, 2, 3]);
    (plan, status, candidate)
}

/// The two completed originals remain immutable history. Their native rows,
/// private claims and exact receipts are checked without re-admitting either.
fn check_applied_pair(
    root: &Path,
    owner: &mut CurrentWallet,
    writers: &[Arc<DurableWriter>],
    plans: Vec<PlanData>,
) -> (
    Vec<(PlanData, StatusData, CandidateData)>,
    (FieldBytes, cec_nam::dpos::Metadata),
) {
    use cec_nam::dpos::{Action, Class};
    let owner_key = owner.wallet.nam_owner().unwrap();
    let expected_pool = owner
        .genesis
        .ledger()
        .descriptor()
        .nam_genesis()
        .partition()
        .pools()
        .iter()
        .find(|p| p.registration.financial_owner == owner_key)
        .unwrap()
        .registration
        .pool;
    let mut saved = Vec::new();
    let mut adopt = None;
    let mut request = None;
    for plan in plans {
        let status = owner.wallet.store.dpos_status(&plan.id).unwrap();
        let candidate = owner
            .wallet
            .store
            .dpos_candidate(&plan.id)
            .unwrap()
            .unwrap();
        let raw = cec_api::decode(&candidate.bytes, cec_nam::operation::MAX_CANDIDATE).unwrap();
        let parsed = Candidate::decode(&raw).unwrap();
        plan.check_candidate(&parsed).unwrap();
        assert!(parsed.body.context == *owner.genesis.ledger().descriptor().nam_context());
        assert_eq!(parsed.identity().unwrap(), candidate.id);
        assert!(status.proof_started && status.tx == Some(candidate.id));
        assert!(plan.funding.is_empty() && plan.fee == 0);
        assert_eq!(plan.admission, WalletAdmissionPolicy::NoExpiration);
        let statement = plan.public().unwrap();
        let command: Command = serde_json::from_str(&plan.owner_command).unwrap();
        let (height, payment_position) = match command {
            Command::Commission {
                admission: WalletAdmissionPolicy::NoExpiration,
                fee: 0,
                pool,
                through_height: 65,
            } => {
                assert!(adopt.is_none() && statement.action == Action::Adopt);
                assert!(plan.inputs.is_empty() && statement.outputs.len() == 1);
                assert_eq!(statement.commission_selection.unwrap().through_height, 65);
                assert_eq!(id(&json!(pool)), expected_pool);
                assert_eq!(statement.outputs[0].1.pool, expected_pool);
                adopt = Some((plan.id, statement.clone()));
                (67, 0)
            }
            Command::Request {
                admission: WalletAdmissionPolicy::NoExpiration,
                fee: 0,
                claim,
                units,
            } => {
                assert!(request.is_none() && statement.action == Action::RequestExit);
                assert!(plan.inputs.len() == 1 && statement.inputs.len() == 1);
                request = Some((plan.id, statement.clone(), claim, units));
                (69, 1)
            }
            _ => panic!("unexpected original at stopped Wide72"),
        };
        assert_eq!(status.confirmed, Some((height, 0)));
        assert_eq!(owner.view.applied(&candidate.id).unwrap(), status.confirmed);
        assert!(
            owner
                .wallet
                .store
                .dpos_original_plans(&plan.owner_command)
                .unwrap()
                == vec![plan.clone()]
        );
        if let Some(source) =
            crate::wallet_store::dpos_owner_store::financial_source(&statement).unwrap()
        {
            assert!(owner.wallet.store.dpos_source_locked(&source).unwrap());
            assert!(owner.wallet.store.dpos_source_plans(source).unwrap() == vec![plan.clone()]);
        }
        for nf in &statement.nullifiers {
            assert!(
                owner.wallet.store.dpos_claim_successor(nf.bytes()).unwrap() == Some(plan.clone())
            );
        }
        for ((cm, _), claim) in statement.outputs.iter().zip(&plan.outputs) {
            let retained = owner.wallet.store.dpos_claim(&cm.bytes()).unwrap();
            assert!(retained.plan == plan.id && retained.claim == *claim);
        }
        let name = hex::encode(plan.id);
        assert!(
            resume::private_file(
                &root.join(format!("requests/{name}.candidate")),
                cec_nam::operation::MAX_CANDIDATE
            ) == raw
        );
        let snapshot = writers[0].snapshot().unwrap();
        let roster = snapshot.cec_roster_at(73).unwrap();
        let max_receipt = cec_nam::operation::MAX_CANDIDATE
            .checked_add(
                Certificate::max_size(&roster)
                    .unwrap()
                    .checked_mul(2)
                    .unwrap(),
            )
            .and_then(|n| n.checked_add(12))
            .unwrap();
        let bytes =
            resume::private_file(&root.join(format!("requests/{name}.receipt")), max_receipt);
        let receipt = Receipt::decode_selected_resolved(
            &bytes,
            &snapshot.context(),
            &roster,
            cec_nam::operation::MAX_CANDIDATE,
            snapshot.descriptor().receipt_profile(),
            |tag| {
                let original = snapshot
                    .cec_roster_at(tag.effective_height)
                    .map_err(|_| cec_core::Error::InvalidCertificate)?;
                if original.authority_tag() != Some(tag) {
                    return Err(cec_core::Error::InvalidCertificate);
                }
                Ok(original)
            },
        )
        .unwrap();
        assert!(receipt.payment == raw);
        assert_eq!(receipt.reserve.tx_id(), candidate.id);
        assert_eq!(receipt.publish.tx_id(), candidate.id);
        assert_eq!(receipt.reserve.certificate().signature_count(), 4);
        assert_eq!(receipt.publish.certificate().signature_count(), 4);
        let reserve = receipt.reserve.certificate().encode().unwrap();
        for writer in writers {
            let state = writer.snapshot().unwrap();
            assert_eq!(
                state.applied_checked(&candidate.id).unwrap(),
                status.confirmed
            );
            let committed = state.public_payment(payment_position).unwrap();
            assert!(
                committed.tx == candidate.id
                    && committed.height == height
                    && committed.index == 0
                    && committed.payment == raw
            );
            let duties = writer.historical_payment_duties(candidate.id).unwrap();
            assert!(duties.has_duty());
            assert_eq!(duties.ordinary_unsigned_intents, 0);
            assert_eq!(duties.financial_unsigned_continuations, 0);
            assert_eq!(duties.ordinary_votes, 2);
            assert!(
                writer
                    .artifacts(ArtifactKind::Payment, candidate.id, 1)
                    .unwrap()
                    == vec![raw.clone()]
            );
            assert!(
                writer
                    .artifacts(ArtifactKind::ReservationCertificate, candidate.id, 64)
                    .unwrap()
                    .contains(&reserve)
            );
        }
        saved.push((plan, status, candidate));
    }
    let (adopt_id, adopt) = adopt.unwrap();
    let (request_id, request, claim, units) = request.unwrap();
    let active = adopt.outputs[0].clone();
    assert_eq!(claim, hex::encode(active.0.bytes()));
    assert_eq!(units, active.1.units.get());
    assert!(request.inputs.as_slice() == std::slice::from_ref(&active.1));
    let adopted_claim = owner.wallet.store.dpos_claim(&active.0.bytes()).unwrap();
    assert_eq!(adopted_claim.plan, adopt_id);
    let request_plan = saved.iter().find(|(p, _, _)| p.id == request_id).unwrap();
    assert!(request_plan.0.inputs.as_slice() == std::slice::from_ref(&adopted_claim.claim));
    let pending = request.outputs.last().unwrap().clone();
    assert_eq!(pending.1.class, Class::Reserved);
    let pending_claim = owner.wallet.store.dpos_claim(&pending.0.bytes()).unwrap();
    assert_eq!(pending_claim.plan, request_id);
    let result = owner
        .view
        .staking()
        .unwrap()
        .unwrap()
        .result_checked(pending.1.reservation)
        .unwrap()
        .unwrap();
    assert_eq!(result.request, pending.1.reservation);
    assert_eq!(result.effective_height, 72);
    assert_eq!(result.requested_units.get(), pending.1.units.get());
    for writer in writers {
        let state = writer.snapshot().unwrap();
        assert!(
            state
                .staking()
                .unwrap()
                .result_checked(pending.1.reservation)
                .unwrap()
                .unwrap()
                == result
        );
    }
    (saved, pending)
}
